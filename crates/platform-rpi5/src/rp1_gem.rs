//! Raspberry Pi 5 RP1 サウスブリッジ内蔵 `Cadence GEM (MACB)` (`0x1f_0010_0000`) 有線LANドライバ
//!
//! Circle (`rsta2/circle` `lib/macb.cpp` & `lib/bcmpciehostbridge.cpp` & `lib/gpiopin2712.cpp`) の
//! 実機検証済みシーケンスに完全準拠:
//! 1. BCM2712 PCIe2 (`0x10_0012_0000`) の Inbound DMA Window (`RC_BAR2` = `0x10_0000_0000`, 64GB)
//!    および RP1 Endpoint (Bus 1, Dev 0, Fn 0) の `PCI_COMMAND` (Memory + Bus Master) を明示的に有効化
//! 2. RP1 GPIO 32 (Bank 1, Pin 4) によるオンボード Ethernet PHY ハードウェアリセット解除
//! 3. DTB (`ethernet@100000` -> `local-mac-address`) / Mailbox からの純正 MAC アドレス取得
//! 4. `GEM_DCFG1` からの AXI データバス幅 (`DBW`) 自動選択、`GEM_USRIO = RGMII` 設定、
//!    および `GEM_DCFG6` マルチキュー (Queue 1..N) へのダミーディスクリプタ登録
//! 5. MDIO による PHY (`BCM54213PE` / `MXL86110`) 自動検出とリンク速度動的追従

use crate::fb_console::query_board_mac_address;
use crate::timer::Rpi5TimerClock;
use alloc::vec;
use alloc::vec::Vec;
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{Ordering, fence};
use kernel_os::sync::SpinMutex;
use server_core::hal::Clock;
use server_core::kinfo;
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::time::Instant;

// BCM2712 Onboard RP1 PCIe Root Complex
const PCIE2_RC_BASE: usize = 0x10_0012_0000;
const PCIE_RC_CFG_CMD: usize = 0x0004;
const PCIE_MISC_MISC_CTRL: usize = 0x4008;
const PCIE_MISC_RC_BAR1_CONFIG_LO: usize = 0x402C;
const PCIE_MISC_RC_BAR2_CONFIG_LO: usize = 0x4034;
const PCIE_MISC_RC_BAR2_CONFIG_HI: usize = 0x4038;
const PCIE_MISC_RC_BAR3_CONFIG_LO: usize = 0x403C;
const PCIE_MISC_UBUS_CTRL: usize = 0x40A4;
const PCIE_MISC_UBUS_BAR2_CONFIG_REMAP: usize = 0x40B4;
const PCIE_MISC_UBUS_BAR2_CONFIG_REMAP_HI: usize = 0x40B8;
const PCIE_MISC_AXI_READ_ERROR_DATA: usize = 0x4170;
const PCIE_EXT_CFG_DATA: usize = 0x8000;
const PCIE_EXT_CFG_INDEX: usize = 0x9000;

/// CPU PA `0x00_xxxx_xxxx` -> RP1 PCIe Inbound Bus Address `0x10_xxxx_xxxx`
const RP1_PCIE_DMA_OFFSET: u64 = 0x10_0000_0000;

// RP1 GPIO0 (GPIO 32 = Bank 1, Pin 4 = PHY_RESET active-low)
const RP1_GPIO0_IO_BASE: usize = 0x1f_000d_0000;
const RP1_GPIO0_RIO_BASE: usize = 0x1f_000e_0000;
const RP1_GPIO0_PADS_BASE: usize = 0x1f_000f_0000;

// RP1 Cadence GEM (MACB)
const RP1_GEM_BASE: usize = 0x1f_0010_0000;

const GEM_NCR: usize = 0x000;
const GEM_NCFGR: usize = 0x004;
const GEM_NSR: usize = 0x008;
const GEM_USRIO: usize = 0x00C;
const GEM_DMACFG: usize = 0x010;
const GEM_TSR: usize = 0x014;
const GEM_RBQP: usize = 0x018;
const GEM_TBQP: usize = 0x01C;
const GEM_RSR: usize = 0x020;
const GEM_IDR: usize = 0x02C;
const GEM_MAN: usize = 0x034;
const GEM_SA1B: usize = 0x088;
const GEM_SA1T: usize = 0x08C;
const GEM_SA2B: usize = 0x090;
const GEM_SA2T: usize = 0x094;
const GEM_SA3B: usize = 0x098;
const GEM_SA3T: usize = 0x09C;
const GEM_SA4B: usize = 0x0A0;
const GEM_SA4T: usize = 0x0A4;
const GEM_DCFG1: usize = 0x280;
const GEM_DCFG6: usize = 0x294;
const GEM_TBQPH: usize = 0x4C8;
const GEM_RBQPH: usize = 0x4D4;

#[inline]
const fn gem_queue_tbqp(hw_q: usize) -> usize {
    0x0440 + (hw_q << 2)
}
#[inline]
const fn gem_queue_rbqp(hw_q: usize) -> usize {
    0x0480 + (hw_q << 2)
}
#[inline]
const fn gem_queue_idr(hw_q: usize) -> usize {
    0x0620 + (hw_q << 2)
}

// NCR ビット
const NCR_RE: u32 = 1 << 2;
const NCR_TE: u32 = 1 << 3;
const NCR_MPE: u32 = 1 << 4;
const NCR_CLRSTAT: u32 = 1 << 5;
const NCR_TSTART: u32 = 1 << 9;
const NCR_THALT: u32 = 1 << 10;

// NCFGR ビット
const NCFGR_SPD_100: u32 = 1 << 0;
const NCFGR_FD: u32 = 1 << 1;
const NCFGR_GBE: u32 = 1 << 10;
const NCFGR_DRFCS: u32 = 1 << 17;
const NCFGR_CLK_DIV96: u32 = 5 << 18; // PCLK 200MHz 用

// USRIO ビット
const USRIO_RGMII: u32 = 1 << 0;

// DMACFG ビット
const DMACFG_FBLDO_16: u32 = 16;
const DMACFG_ENDIA_DESC: u32 = 1 << 6;
const DMACFG_ENDIA_PKT: u32 = 1 << 7;
const DMACFG_RXBMS_FULL: u32 = 3 << 8;
const DMACFG_TXPBMS: u32 = 1 << 10;
const DMACFG_ADDR64: u32 = 1 << 30;

const RX_RING_LEN: usize = 64;
const TX_RING_LEN: usize = 16;
/// Circle と同じ 2の累乗・64の倍数バッファサイズ (2048B)
const GEM_BUF_STRIDE: usize = 2048;
const MAX_ETH_FRAME: usize = 1536;

#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct GemDesc64 {
    addr_lo: u32,
    ctrl: u32,
    addr_hi: u32,
    unused: u32,
}

const RX_USED: u32 = 1 << 0;
const RX_WRAP: u32 = 1 << 1;
const RX_SOF: u32 = 1 << 14;
const RX_EOF: u32 = 1 << 15;
const RX_FRMLEN_MASK: u32 = 0x0FFF;

const TX_LAST: u32 = 1 << 15;
const TX_WRAP: u32 = 1 << 30;
const TX_USED: u32 = 1 << 31;
const TX_FRMLEN_MASK: u32 = 0x07FF;

#[repr(C, align(4096))]
struct GemDmaMemory {
    rx_ring: [GemDesc64; RX_RING_LEN],
    tx_ring: [GemDesc64; TX_RING_LEN],
    dummy_tx_desc: GemDesc64,
    dummy_rx_desc: GemDesc64,
    rx_bufs: [[u8; GEM_BUF_STRIDE]; RX_RING_LEN],
    tx_bufs: [[u8; GEM_BUF_STRIDE]; TX_RING_LEN],
}

#[unsafe(link_section = ".dma_uncached")]
static mut GEM_DMA: GemDmaMemory = GemDmaMemory {
    rx_ring: [GemDesc64 {
        addr_lo: 0,
        ctrl: 0,
        addr_hi: 0,
        unused: 0,
    }; RX_RING_LEN],
    tx_ring: [GemDesc64 {
        addr_lo: 0,
        ctrl: TX_USED,
        addr_hi: 0,
        unused: 0,
    }; TX_RING_LEN],
    dummy_tx_desc: GemDesc64 {
        addr_lo: 0,
        ctrl: TX_USED | TX_WRAP,
        addr_hi: 0,
        unused: 0,
    },
    dummy_rx_desc: GemDesc64 {
        addr_lo: RX_USED | RX_WRAP,
        ctrl: 0,
        addr_hi: 0,
        unused: 0,
    },
    rx_bufs: [[0; GEM_BUF_STRIDE]; RX_RING_LEN],
    tx_bufs: [[0; GEM_BUF_STRIDE]; TX_RING_LEN],
};

static GEM_INITIALIZED: SpinMutex<bool> = SpinMutex::new(false);

pub struct Rp1CadenceGem {
    mac: [u8; 6],
    phy_addr: u8,
    link_up: bool,
    speed_mbps: u16,
    full_duplex: bool,
    last_phy_check_ms: u64,
    rx_idx: usize,
    tx_idx: usize,
}

impl Rp1CadenceGem {
    pub fn init(timer: &Rpi5TimerClock, dtb_phys_addr: usize) -> Result<Self, &'static str> {
        let mut guard = GEM_INITIALIZED.lock();
        if *guard {
            return Err("Rp1CadenceGem already initialized");
        }

        // 1. BCM2712 PCIe2 Inbound DMA Window (RC_BAR2) & RP1 Endpoint BusMaster の確実な有効化
        let (rc_cmd, ep_cmd, bar2_lo, bar2_hi) = ensure_pcie2_rp1_dma_enabled();
        kinfo!(
            "PCIe2 RP1 DMA: RC_CMD=0x{:04x} EP_CMD=0x{:04x} BAR2=0x{:08x}_{:08x}",
            rc_cmd,
            ep_cmd,
            bar2_hi,
            bar2_lo
        );

        // 2. MAC アドレス決定（レジスタクリアやリセットの前に取得）
        let mac = detect_or_assign_mac(dtb_phys_addr)?;

        // 3. コントローラを安全に停止し、全割り込みマスク & 統計クリア
        macb_halt();
        gem_write32(GEM_IDR, 0xFFFF_FFFF);
        for q in 0..7 {
            gem_write32(gem_queue_idr(q), 0xFFFF_FFFF);
        }
        gem_write32(GEM_TSR, 0xFFFF_FFFF);
        gem_write32(GEM_RSR, 0xFFFF_FFFF);

        // 4. MAC アドレス登録 & 未使用フィルタクリア
        write_mac_address(&mac);

        // 5. DCFG1 からハードウェア推奨 AXI バス幅 (32/64/128-bit) を読み取って基本 NCFGR を設定
        let ncfgr_base = NCFGR_CLK_DIV96 | detect_gem_dbw_bits() | NCFGR_DRFCS;
        gem_write32(GEM_NCFGR, ncfgr_base);

        // 6. 64-bit DMA ディスクリプタリングの構築
        let dma_ptr = &raw mut GEM_DMA;
        for i in 0..RX_RING_LEN {
            let buf_cpu_pa =
                unsafe { (&raw const (*dma_ptr).rx_bufs[i]) as *const u8 as usize as u64 };
            let mut paddr = cpu_to_rp1_dma(buf_cpu_pa);
            if i == RX_RING_LEN - 1 {
                paddr |= RX_WRAP as u64;
            }
            unsafe {
                write_volatile(&raw mut (*dma_ptr).rx_ring[i].ctrl, 0);
                write_volatile(&raw mut (*dma_ptr).rx_ring[i].addr_hi, (paddr >> 32) as u32);
                dma_mb();
                write_volatile(&raw mut (*dma_ptr).rx_ring[i].addr_lo, paddr as u32);
            }
        }

        for i in 0..TX_RING_LEN {
            let mut ctrl = TX_USED;
            if i == TX_RING_LEN - 1 {
                ctrl |= TX_WRAP;
            }
            unsafe {
                write_volatile(&raw mut (*dma_ptr).tx_ring[i].addr_hi, 0);
                write_volatile(&raw mut (*dma_ptr).tx_ring[i].addr_lo, 0);
                dma_mb();
                write_volatile(&raw mut (*dma_ptr).tx_ring[i].ctrl, ctrl);
            }
        }
        dma_mb();

        let rx_ring_dma =
            cpu_to_rp1_dma(unsafe { (&raw const (*dma_ptr).rx_ring) as *const u8 as usize as u64 });
        let tx_ring_dma =
            cpu_to_rp1_dma(unsafe { (&raw const (*dma_ptr).tx_ring) as *const u8 as usize as u64 });

        gem_write32(GEM_RBQP, rx_ring_dma as u32);
        gem_write32(GEM_TBQP, tx_ring_dma as u32);
        gem_write32(GEM_RBQPH, (rx_ring_dma >> 32) as u32);
        gem_write32(GEM_TBQPH, (tx_ring_dma >> 32) as u32);

        // 7. GEM_DMACFG の設定 (64-bit addressing, 2048B RX buffer, little-endian, burst=16)
        configure_gem_dmacfg();

        // 8. マルチキュー (Queue 1..N) に USED ダミーディスクリプタを設定 (HRESP DMA停止防止!)
        let num_queues = init_multi_queues_dummy(dma_ptr);

        // 9. RGMII モード有効化 (`GEM_USRIO`)
        gem_write32(GEM_USRIO, USRIO_RGMII);

        // 10. RP1 GPIO 32 で PHY をリセット解除し、MDIO で PHY 検出 & オートネゴシエーション開始
        reset_phy_via_rp1_gpio32(timer);
        let (phy_addr, phy_id1, phy_id2) =
            find_phy().ok_or("RP1 Ethernet PHY not found on MDIO bus")?;
        kinfo!(
            "RP1 GEM: queues={} PHY@{} ID={:04x}:{:04x}",
            num_queues,
            phy_addr,
            phy_id1,
            phy_id2
        );

        start_phy_autoneg(phy_addr);

        let mut dev = Self {
            mac,
            phy_addr,
            link_up: false,
            speed_mbps: 1000,
            full_duplex: true,
            last_phy_check_ms: 0,
            rx_idx: 0,
            tx_idx: 0,
        };

        // 起動時に最大 4.5 秒間リンクアップを待機（未接続でも後から自動追従）
        for _ in 0..450 {
            if dev.poll_and_apply_phy_status() && dev.link_up {
                break;
            }
            timer.delay_us(10_000);
        }

        // 11. 送受信イネーブル (NCR = TE | RE)
        gem_write32(GEM_NCR, NCR_TE | NCR_RE);
        dev.last_phy_check_ms = timer.monotonic_ms();

        *guard = true;
        Ok(dev)
    }

    pub fn mac_address(&self) -> [u8; 6] {
        self.mac
    }

    /// 定期的（1秒おき）に PHY リンク状態を確認し、速度やDuplexが変化していれば NCFGR を更新する
    pub fn maintain_link(&mut self, now_ms: u64) {
        if now_ms.saturating_sub(self.last_phy_check_ms) >= 1_000 {
            self.last_phy_check_ms = now_ms;
            let _ = self.poll_and_apply_phy_status();
        }
    }

    fn poll_and_apply_phy_status(&mut self) -> bool {
        // BMSR (Reg 1) はラッチされるため2回読む
        let _ = mdio_read(self.phy_addr, 1);
        let bmsr = mdio_read(self.phy_addr, 1);
        if (bmsr & 0x0004) == 0 {
            if self.link_up {
                self.link_up = false;
                kinfo!("Ethernet link DOWN");
            }
            return false;
        }

        // オートネゴシエーション完了確認 (bit 5)
        if (bmsr & 0x0020) == 0 {
            return false;
        }

        let stat1000 = mdio_read(self.phy_addr, 0x0A);
        let ctrl1000 = mdio_read(self.phy_addr, 0x09);
        let common_gb = stat1000 & (ctrl1000 << 2);

        let (speed, duplex) = if (common_gb & (0x0800 | 0x0400)) != 0 {
            (1000u16, (common_gb & 0x0800) != 0)
        } else {
            let adv = mdio_read(self.phy_addr, 0x04);
            let lpa = mdio_read(self.phy_addr, 0x05);
            let common = adv & lpa;
            if (common & (0x0100 | 0x0080)) != 0 {
                (100u16, (common & 0x0100) != 0)
            } else {
                (10u16, (common & 0x0040) != 0)
            }
        };

        if !self.link_up || self.speed_mbps != speed || self.full_duplex != duplex {
            self.link_up = true;
            self.speed_mbps = speed;
            self.full_duplex = duplex;

            let mut ncfgr = gem_read32(GEM_NCFGR) & !(NCFGR_SPD_100 | NCFGR_FD | NCFGR_GBE);
            if speed == 1000 {
                ncfgr |= NCFGR_GBE;
            } else if speed == 100 {
                ncfgr |= NCFGR_SPD_100;
            }
            if duplex {
                ncfgr |= NCFGR_FD;
            }
            gem_write32(GEM_NCFGR, ncfgr);

            kinfo!(
                "Ethernet link UP: {} Mbps {}-Duplex (NCFGR=0x{:08x})",
                speed,
                if duplex { "Full" } else { "Half" },
                ncfgr
            );
        }

        true
    }
}

pub struct GemRxToken {
    frame: Vec<u8>,
}

impl RxToken for GemRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.frame)
    }
}

pub struct GemTxToken<'a> {
    dev: &'a mut Rp1CadenceGem,
}

impl TxToken for GemTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let capped = len.min(MAX_ETH_FRAME);
        let idx = self.dev.tx_idx;
        let dma_ptr = &raw mut GEM_DMA;

        let buf_raw = unsafe { (&raw mut (*dma_ptr).tx_bufs[idx]) as *mut u8 };
        let result = unsafe { f(core::slice::from_raw_parts_mut(buf_raw, capped)) };

        unsafe {
            let buf_cpu_pa = buf_raw as usize as u64;
            let buf_dma = cpu_to_rp1_dma(buf_cpu_pa);
            let mut ctrl = ((capped as u32) & TX_FRMLEN_MASK) | TX_LAST;
            if idx == TX_RING_LEN - 1 {
                ctrl |= TX_WRAP;
            }

            write_volatile(&raw mut (*dma_ptr).tx_ring[idx].addr_hi, (buf_dma >> 32) as u32);
            dma_mb();
            write_volatile(&raw mut (*dma_ptr).tx_ring[idx].addr_lo, buf_dma as u32);
            dma_mb();
            write_volatile(&raw mut (*dma_ptr).tx_ring[idx].ctrl, ctrl);
            dma_mb();
        }

        self.dev.tx_idx = (idx + 1) % TX_RING_LEN;
        let ncr = gem_read32(GEM_NCR);
        gem_write32(GEM_NCR, ncr | NCR_TSTART);

        result
    }
}

impl Device for Rp1CadenceGem {
    type RxToken<'a> = GemRxToken;
    type TxToken<'a> = GemTxToken<'a>;

    fn receive(&mut self, timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        self.maintain_link(timestamp.total_millis().max(0) as u64);

        dma_mb();
        let dma_ptr = &raw mut GEM_DMA;
        let addr_lo = unsafe { read_volatile(&raw const (*dma_ptr).rx_ring[self.rx_idx].addr_lo) };
        if (addr_lo & RX_USED) == 0 {
            return None;
        }

        // TX スロット空き確認
        let tx_ctrl = unsafe { read_volatile(&raw const (*dma_ptr).tx_ring[self.tx_idx].ctrl) };
        if (tx_ctrl & TX_USED) == 0 {
            return None;
        }

        dma_mb();
        let ctrl = unsafe { read_volatile(&raw const (*dma_ptr).rx_ring[self.rx_idx].ctrl) };
        let idx = self.rx_idx;
        self.rx_idx = (idx + 1) % RX_RING_LEN;

        let is_complete_frame = (ctrl & (RX_SOF | RX_EOF)) == (RX_SOF | RX_EOF);
        let pkt_len = (ctrl & RX_FRMLEN_MASK) as usize;

        let frame = if is_complete_frame && pkt_len > 0 && pkt_len <= MAX_ETH_FRAME {
            let mut v = vec![0u8; pkt_len];
            unsafe {
                core::ptr::copy_nonoverlapping(
                    (&raw const (*dma_ptr).rx_bufs[idx]) as *const u8,
                    v.as_mut_ptr(),
                    pkt_len,
                );
            }
            Some(v)
        } else {
            None
        };

        // RX ディスクリプタをハードウェア所有 (RX_USED = 0) に戻す
        unsafe {
            let mut new_lo = addr_lo & !RX_USED;
            if idx == RX_RING_LEN - 1 {
                new_lo |= RX_WRAP;
            }
            write_volatile(&raw mut (*dma_ptr).rx_ring[idx].ctrl, 0);
            dma_mb();
            write_volatile(&raw mut (*dma_ptr).rx_ring[idx].addr_lo, new_lo);
            dma_mb();
        }
        gem_write32(GEM_RSR, 0x0F);

        frame.map(|f| (GemRxToken { frame: f }, GemTxToken { dev: self }))
    }

    fn transmit(&mut self, timestamp: Instant) -> Option<Self::TxToken<'_>> {
        self.maintain_link(timestamp.total_millis().max(0) as u64);

        dma_mb();
        let dma_ptr = &raw mut GEM_DMA;
        let tx_ctrl = unsafe { read_volatile(&raw const (*dma_ptr).tx_ring[self.tx_idx].ctrl) };
        if (tx_ctrl & TX_USED) != 0 {
            Some(GemTxToken { dev: self })
        } else {
            None
        }
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.max_transmission_unit = 1500;
        caps.max_burst_size = Some(RX_RING_LEN);
        caps.medium = Medium::Ethernet;
        caps
    }
}

/// BCM2712 PCIe2 Root Complex の Inbound Window (`RC_BAR2`) と RP1 Endpoint の Bus Master を有効化する
fn ensure_pcie2_rp1_dma_enabled() -> (u16, u16, u32, u32) {
    unsafe {
        // 1. Inbound BAR2: PCIe 0x10_0000_0000 -> CPU 0x00_0000_0000 (size 64GB = 2^36 -> ibar_size = 36 - 15 = 21 = 0x15)
        let cur_bar2_lo = pcie_read32(PCIE_MISC_RC_BAR2_CONFIG_LO);
        let cur_bar2_hi = pcie_read32(PCIE_MISC_RC_BAR2_CONFIG_HI);
        if (cur_bar2_lo & 0x1F) == 0 || cur_bar2_hi != 0x0000_0010 {
            pcie_write32(PCIE_MISC_RC_BAR2_CONFIG_LO, 0x0000_0015);
            pcie_write32(PCIE_MISC_RC_BAR2_CONFIG_HI, 0x0000_0010);
        }

        // UBUS BAR2 Remap: CPU物理ベース 0x0 + ACCESS_ENABLE (bit 0)
        let remap_lo = pcie_read32(PCIE_MISC_UBUS_BAR2_CONFIG_REMAP);
        if (remap_lo & 1) == 0 {
            pcie_write32(PCIE_MISC_UBUS_BAR2_CONFIG_REMAP, 0x0000_0001);
            pcie_write32(PCIE_MISC_UBUS_BAR2_CONFIG_REMAP_HI, 0x0000_0000);
        }

        // MISC_CTRL: SCB_ACCESS_EN (bit 12) + SCB0_SIZE (bits 31:27, 64GB window = 21)
        let mut misc = pcie_read32(PCIE_MISC_MISC_CTRL);
        misc |= 1 << 12; // SCB_ACCESS_EN
        if (misc >> 27) == 0 {
            misc |= 21 << 27;
        }
        pcie_write32(PCIE_MISC_MISC_CTRL, misc);

        // AXI エラー応答抑止 (Circle bcmpciehostbridge.cpp 準拠)
        let ubus_ctrl = pcie_read32(PCIE_MISC_UBUS_CTRL);
        pcie_write32(PCIE_MISC_UBUS_CTRL, ubus_ctrl | (1 << 13) | (1 << 19));
        pcie_write32(PCIE_MISC_AXI_READ_ERROR_DATA, 0xFFFF_FFFF);

        // 未使用の RC_BAR1 / RC_BAR3 が邪魔しないよう確認（MSI用のBAR1が既に設定されていれば維持、未設定なら0）
        let bar3 = pcie_read32(PCIE_MISC_RC_BAR3_CONFIG_LO);
        if (bar3 & 0x1F) != 0 {
            pcie_write32(PCIE_MISC_RC_BAR3_CONFIG_LO, bar3 & !0x1F);
        }
        let _ = PCIE_MISC_RC_BAR1_CONFIG_LO;

        // 2. Root Complex (Bus 0) の PCI_COMMAND に Memory + BusMaster + Parity + SERR (0x0146) をセット
        let rc_cmd_stat = pcie_read32(PCIE_RC_CFG_CMD);
        let new_rc_cmd = (rc_cmd_stat & 0xFFFF_0000) | ((rc_cmd_stat & 0xFFFF) | 0x0146);
        pcie_write32(PCIE_RC_CFG_CMD, new_rc_cmd);

        // 3. RP1 Endpoint (Bus 1, Slot 0, Func 0 -> EXT_CFG_INDEX = 1 << 20) の PCI_COMMAND に BusMaster をセット!
        pcie_write32(PCIE_EXT_CFG_INDEX, 1 << 20);
        dma_mb();
        let ep_cmd_stat = pcie_read32(PCIE_EXT_CFG_DATA + PCIE_RC_CFG_CMD);
        let new_ep_cmd = (ep_cmd_stat & 0xFFFF_0000) | ((ep_cmd_stat & 0xFFFF) | 0x0146);
        pcie_write32(PCIE_EXT_CFG_DATA + PCIE_RC_CFG_CMD, new_ep_cmd);
        dma_mb();

        let final_rc_cmd = (pcie_read32(PCIE_RC_CFG_CMD) & 0xFFFF) as u16;
        let final_ep_cmd = (pcie_read32(PCIE_EXT_CFG_DATA + PCIE_RC_CFG_CMD) & 0xFFFF) as u16;
        let final_b2_lo = pcie_read32(PCIE_MISC_RC_BAR2_CONFIG_LO);
        let final_b2_hi = pcie_read32(PCIE_MISC_RC_BAR2_CONFIG_HI);
        (final_rc_cmd, final_ep_cmd, final_b2_lo, final_b2_hi)
    }
}

/// RP1 GPIO 32 (Bank 1, Pin 4) を叩いてオンボード Ethernet PHY をハードウェアリセット解除する
fn reset_phy_via_rp1_gpio32(timer: &Rpi5TimerClock) {
    const BANK: usize = 1;
    const PIN: usize = 4; // GPIO 32 - 28 = 4
    const PIN_BIT: u32 = 1 << PIN;

    let pads_reg = RP1_GPIO0_PADS_BASE + BANK * 0x4000 + 4 + PIN * 4;
    let ctrl_reg = RP1_GPIO0_IO_BASE + BANK * 0x4000 + PIN * 8 + 4;
    let rio_out_set = RP1_GPIO0_RIO_BASE + BANK * 0x4000 + 0x2000;
    let rio_out_clr = RP1_GPIO0_RIO_BASE + BANK * 0x4000 + 0x3000;
    let rio_oe_set = RP1_GPIO0_RIO_BASE + BANK * 0x4000 + 0x2000 + 4;

    unsafe {
        // Pads: OD=0, IE=1, PDE=0, PUE=0
        let mut pads = read_volatile(pads_reg as *const u32);
        pads &= !((1 << 7) | (1 << 2) | (1 << 3));
        pads |= 1 << 6;
        write_volatile(pads_reg as *mut u32, pads);

        // Ctrl: FUNCSEL = 5 (RIO GPIO), overrides = 0
        let mut ctrl = read_volatile(ctrl_reg as *const u32);
        ctrl &= !((0x1F) | (3 << 12) | (3 << 14) | (3 << 16));
        ctrl |= 5;
        write_volatile(ctrl_reg as *mut u32, ctrl);

        // Output Enable = 1, 初期値 HIGH -> LOW (10ms) -> HIGH (20ms)
        write_volatile(rio_out_set as *mut u32, PIN_BIT);
        write_volatile(rio_oe_set as *mut u32, PIN_BIT);
        dma_mb();
        timer.delay_us(2_000);

        write_volatile(rio_out_clr as *mut u32, PIN_BIT);
        dma_mb();
        timer.delay_us(12_000);

        write_volatile(rio_out_set as *mut u32, PIN_BIT);
        dma_mb();
        timer.delay_us(25_000);
    }
}

fn macb_halt() {
    let ncr = gem_read32(GEM_NCR);
    gem_write32(GEM_NCR, ncr | NCR_THALT);
    let mut spins = 0u32;
    while (gem_read32(GEM_TSR) & (1 << 3)) != 0 {
        spins += 1;
        if spins > 2_000_000 {
            break;
        }
        core::hint::spin_loop();
    }
    gem_write32(GEM_NCR, NCR_CLRSTAT);
}

fn detect_gem_dbw_bits() -> u32 {
    let dcfg1 = gem_read32(GEM_DCFG1);
    let dbwdef = (dcfg1 >> 25) & 0x07;
    match dbwdef {
        4 => 2 << 21, // 128-bit AXI
        2 => 1 << 21, // 64-bit AXI
        _ => 0,       // 32-bit AXI
    }
}

fn configure_gem_dmacfg() {
    let rxbs = (GEM_BUF_STRIDE / 64) as u32; // 2048 / 64 = 32
    let mut dmacfg = gem_read32(GEM_DMACFG);
    dmacfg &= !((0xFF << 16) | 0x1F | DMACFG_ENDIA_PKT | DMACFG_ENDIA_DESC);
    dmacfg |= (rxbs << 16) | DMACFG_FBLDO_16 | DMACFG_TXPBMS | DMACFG_RXBMS_FULL | DMACFG_ADDR64;
    gem_write32(GEM_DMACFG, dmacfg);
}

fn init_multi_queues_dummy(dma_ptr: *mut GemDmaMemory) -> usize {
    let queue_mask = (gem_read32(GEM_DCFG6) & 0xFF) | 0x01;
    let mut num_queues = 1usize;
    for i in 1..8 {
        if (queue_mask & (1 << i)) != 0 {
            num_queues += 1;
        }
    }

    let dummy_tx_pa =
        unsafe { (&raw const (*dma_ptr).dummy_tx_desc) as *const u8 as usize as u64 };
    let dummy_rx_pa =
        unsafe { (&raw const (*dma_ptr).dummy_rx_desc) as *const u8 as usize as u64 };
    let dummy_tx_dma = cpu_to_rp1_dma(dummy_tx_pa);
    let dummy_rx_dma = cpu_to_rp1_dma(dummy_rx_pa);

    unsafe {
        write_volatile(
            &raw mut (*dma_ptr).dummy_tx_desc,
            GemDesc64 {
                addr_lo: 0,
                ctrl: TX_USED | TX_WRAP,
                addr_hi: 0,
                unused: 0,
            },
        );
        write_volatile(
            &raw mut (*dma_ptr).dummy_rx_desc,
            GemDesc64 {
                addr_lo: RX_USED | RX_WRAP,
                ctrl: 0,
                addr_hi: 0,
                unused: 0,
            },
        );
    }
    dma_mb();

    for i in 1..num_queues {
        gem_write32(gem_queue_tbqp(i - 1), dummy_tx_dma as u32);
        gem_write32(gem_queue_rbqp(i - 1), dummy_rx_dma as u32);
    }
    num_queues
}

fn write_mac_address(mac: &[u8; 6]) {
    let sa_bot = u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]);
    let sa_top = u32::from_le_bytes([mac[4], mac[5], 0, 0]);
    gem_write32(GEM_SA1B, sa_bot);
    gem_write32(GEM_SA1T, sa_top);
    gem_write32(GEM_SA2B, 0);
    gem_write32(GEM_SA2T, 0);
    gem_write32(GEM_SA3B, 0);
    gem_write32(GEM_SA3T, 0);
    gem_write32(GEM_SA4B, 0);
    gem_write32(GEM_SA4T, 0);
}

fn detect_or_assign_mac(dtb_pa: usize) -> Result<[u8; 6], &'static str> {
    let valid = |mac: &[u8; 6]| *mac != [0; 6] && mac[0] & 1 == 0;
    if let Some(dtb_mac) = parse_mac_from_dtb(dtb_pa).filter(valid) {
        return Ok(dtb_mac);
    }
    let b = gem_read32(GEM_SA1B);
    let t = gem_read32(GEM_SA1T);
    let existing = [
        (b & 0xFF) as u8,
        ((b >> 8) & 0xFF) as u8,
        ((b >> 16) & 0xFF) as u8,
        ((b >> 24) & 0xFF) as u8,
        (t & 0xFF) as u8,
        ((t >> 8) & 0xFF) as u8,
    ];
    if valid(&existing) {
        return Ok(existing);
    }
    if let Some(mbox_mac) = query_board_mac_address().filter(valid) {
        return Ok(mbox_mac);
    }
    let mut mac = [0; 6];
    server_core::entropy::fill_random_bytes(&mut mac).map_err(|_| "MAC fallback requires RNG")?;
    mac[0] = (mac[0] & 0xfc) | 0x02; // locally administered, unicast
    Ok(mac)
}

/// DTB の `ethernet@100000` ノードから 6バイトの `local-mac-address` プロパティを取得する
fn parse_mac_from_dtb(dtb_pa: usize) -> Option<[u8; 6]> {
    if dtb_pa == 0 || dtb_pa >= 0x4000_0000 || (dtb_pa & 0x3) != 0 {
        return None;
    }
    unsafe {
        let hdr = core::slice::from_raw_parts(dtb_pa as *const u8, 40);
        if u32::from_be_bytes(hdr[0..4].try_into().ok()?) != 0xD00D_FEED {
            return None;
        }
        let total_size = u32::from_be_bytes(hdr[4..8].try_into().ok()?) as usize;
        if !(64..=2 * 1024 * 1024).contains(&total_size) {
            return None;
        }
        let off_struct = u32::from_be_bytes(hdr[8..12].try_into().ok()?) as usize;
        let off_strings = u32::from_be_bytes(hdr[12..16].try_into().ok()?) as usize;
        if off_struct >= total_size || off_strings >= total_size {
            return None;
        }

        let blob = core::slice::from_raw_parts(dtb_pa as *const u8, total_size);
        let mut pos = off_struct;
        let mut in_eth_node = false;
        let mut eth_depth = 0usize;
        let mut depth = 0usize;

        while pos + 4 <= total_size {
            let token = u32::from_be_bytes(blob[pos..pos + 4].try_into().ok()?);
            pos += 4;
            match token {
                1 => {
                    depth += 1;
                    let name_end = blob[pos..].iter().position(|&b| b == 0)?;
                    let name = core::str::from_utf8(&blob[pos..pos + name_end]).unwrap_or("");
                    pos = (pos + name_end + 1 + 3) & !3;
                    if name == "ethernet@100000" {
                        in_eth_node = true;
                        eth_depth = depth;
                    }
                }
                2 => {
                    if in_eth_node && depth == eth_depth {
                        in_eth_node = false;
                    }
                    depth = depth.saturating_sub(1);
                }
                3 => {
                    if pos + 8 > total_size {
                        return None;
                    }
                    let len = u32::from_be_bytes(blob[pos..pos + 4].try_into().ok()?) as usize;
                    let nameoff =
                        u32::from_be_bytes(blob[pos + 4..pos + 8].try_into().ok()?) as usize;
                    pos += 8;
                    if pos + len > total_size || off_strings + nameoff >= total_size {
                        return None;
                    }
                    let val = &blob[pos..pos + len];
                    pos = (pos + len + 3) & !3;

                    if in_eth_node && depth == eth_depth && len == 6 {
                        let s_slice = &blob[off_strings + nameoff..];
                        let s_end = s_slice.iter().position(|&b| b == 0)?;
                        let prop_name = core::str::from_utf8(&s_slice[..s_end]).unwrap_or("");
                        if prop_name == "local-mac-address" || prop_name == "mac-address" {
                            let mut mac = [0u8; 6];
                            mac.copy_from_slice(val);
                            if mac != [0; 6] && mac != [0xFF; 6] {
                                return Some(mac);
                            }
                        }
                    }
                }
                4 => {}
                9 => break,
                _ => return None,
            }
        }
    }
    None
}

fn find_phy() -> Option<(u8, u16, u16)> {
    // まず Pi 5 標準の PHY アドレス 1 を確認し、見つからなければ 0..32 をスキャン
    let candidates = [1u8]
        .into_iter()
        .chain(0u8..32u8);
    for addr in candidates {
        let id1 = mdio_read(addr, 2);
        if id1 != 0xFFFF && id1 != 0x0000 {
            let id2 = mdio_read(addr, 3);
            return Some((addr, id1, id2));
        }
    }
    None
}

fn start_phy_autoneg(phy_addr: u8) {
    // 10/100 Full/Half + CSMA 広告 (Reg 4)
    mdio_write(phy_addr, 0x04, 0x01E1);
    // 1000BASE-T Full/Half 広告 (Reg 9)
    let ctrl1000 = mdio_read(phy_addr, 0x09);
    mdio_write(phy_addr, 0x09, ctrl1000 | 0x0300);
    // Auto-Neg Enable (1<<12) | Restart Auto-Neg (1<<9)
    mdio_write(phy_addr, 0x00, 0x1200);
}

fn mdio_read(phy_adr: u8, reg: u8) -> u16 {
    let saved_ncr = gem_read32(GEM_NCR);
    gem_write32(GEM_NCR, saved_ncr | NCR_MPE);

    let frame = (1 << 30)
        | (2 << 28)
        | (((phy_adr as u32) & 0x1F) << 23)
        | (((reg as u32) & 0x1F) << 18)
        | (2 << 16);
    gem_write32(GEM_MAN, frame);

    let mut spins = 0u32;
    while (gem_read32(GEM_NSR) & (1 << 2)) == 0 {
        spins += 1;
        if spins > 2_000_000 {
            break;
        }
        core::hint::spin_loop();
    }
    let val = (gem_read32(GEM_MAN) & 0xFFFF) as u16;
    gem_write32(GEM_NCR, saved_ncr);
    val
}

fn mdio_write(phy_adr: u8, reg: u8, data: u16) {
    let saved_ncr = gem_read32(GEM_NCR);
    gem_write32(GEM_NCR, saved_ncr | NCR_MPE);

    let frame = (1 << 30)
        | (1 << 28)
        | (((phy_adr as u32) & 0x1F) << 23)
        | (((reg as u32) & 0x1F) << 18)
        | (2 << 16)
        | (data as u32);
    gem_write32(GEM_MAN, frame);

    let mut spins = 0u32;
    while (gem_read32(GEM_NSR) & (1 << 2)) == 0 {
        spins += 1;
        if spins > 2_000_000 {
            break;
        }
        core::hint::spin_loop();
    }
    gem_write32(GEM_NCR, saved_ncr);
}

#[inline]
const fn cpu_to_rp1_dma(cpu_pa: u64) -> u64 {
    cpu_pa | RP1_PCIE_DMA_OFFSET
}

#[inline]
fn dma_mb() {
    fence(Ordering::SeqCst);
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("dsb sy", options(nostack, preserves_flags));
    }
}

#[inline]
unsafe fn pcie_read32(off: usize) -> u32 {
    unsafe { read_volatile((PCIE2_RC_BASE + off) as *const u32) }
}

#[inline]
unsafe fn pcie_write32(off: usize, val: u32) {
    unsafe { write_volatile((PCIE2_RC_BASE + off) as *mut u32, val) }
}

#[inline]
fn gem_read32(off: usize) -> u32 {
    unsafe { read_volatile((RP1_GEM_BASE + off) as *const u32) }
}

#[inline]
fn gem_write32(off: usize, val: u32) {
    unsafe { write_volatile((RP1_GEM_BASE + off) as *mut u32, val) }
}
