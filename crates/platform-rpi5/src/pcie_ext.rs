//! Raspberry Pi 5 (BCM2712) 外部 PCIe x1 ホストブリッジ (`0x10_0011_0000`) 初期化 & NVMe 検出ドライバ
//!
//! DTB (`/axi/pcie@1000110000`) および Circle (`bcmpciehostbridge.cpp`) の BCM2712 初期化手順に準拠:
//! - Reset ID `43` のみを個別制御（オンボード RP1 用の Reset ID `44` には一切触れない）
//! - 54MHz XOSC リファレンスクロック向け SERDES MDIO PLL 設定 (`pcie_munge_pll`) と Gen2 (5.0 GT/s) リンク確立
//! - Outbound Window 0: CPU `0x1B_8000_0000` -> PCIe `0x8000_0000` (2 GiB)
//! - Inbound DMA Window (`RC_BAR2`): PCIe `0x10_0000_0000` -> CPU `0x00_0000_0000` (64 GiB)
//! - NVMe HAT / SSD 未接続時は ~200ms 以内にリンクダウンを検出して `None` を返し、即座に microSD 単独モードへフォールバックする

use crate::timer::Rpi5TimerClock;
use core::ptr::{read_volatile, write_volatile};
use server_core::{kinfo, kwarn};

/// BCM2712 外部 PCIe x1 コントローラ MMIO ベースアドレス
const PCIE_EXT_BASE: usize = 0x10_0011_0000;
/// SATA/PCIe 共通抵抗キャリブレーション (RESCAL) ベースアドレス
const ARM_RESET_RESCAL_BASE: usize = 0x10_0011_9500;
/// BCM2712 `brcmstb` ソフトウェアリセットコントローラベース
const ARM_RESET_BASE: usize = 0x10_0150_4318;
/// 外部 PCIe x1 ブリッジ専用のリセット ID (※ 44 は RP1 用なので厳禁)
const RESET_ID_PCIE_EXT: u32 = 43;

/// CPU から NVMe BAR0 をアクセスする物理ベースアドレス
pub const PCIE_EXT_CPU_MEM_BASE: usize = 0x1B_8000_0000;
/// PCIe バス上の Outbound BAR0 割り当てアドレス
const PCIE_EXT_BUS_MEM_BASE: u64 = 0x00_8000_0000;
/// Outbound Window サイズ (2 GiB)
const PCIE_EXT_MEM_SIZE: u64 = 0x00_8000_0000;

/// NVMe コントローラが CPU RAM (`0x0`) へ DMA する際の PCIe Inbound バスオフセット (`dma-ranges`)
pub const PCIE_EXT_DMA_OFFSET: u64 = 0x10_0000_0000;
/// Inbound DMA ウィンドウサイズ (64 GiB = 2^36 -> `encode_ibar_size` = `0x15`)
const PCIE_EXT_DMA_SIZE_ENCODED: u32 = 0x15;
const PCIE_EXT_SCB0_SIZE_VAL: u32 = 21; // ilog2(64 GiB) - 15 = 21

// PCI 標準コンフィグ・ケイパビリティオフセット
const PCI_COMMAND: usize = 0x0004;
const PCI_CLASS_REVISION: usize = 0x0008;
const PCI_CACHE_LINE_HEADER: usize = 0x000C;
const PCI_BASE_ADDRESS_0: usize = 0x0010;
const PCI_BASE_ADDRESS_1: usize = 0x0014;
const PCI_PRIMARY_SEC_SUB_BUS: usize = 0x0018;
const PCI_MEMORY_BASE_LIMIT: usize = 0x0020;
const PCI_INTERRUPT_BRIDGE_CTRL: usize = 0x003C;

const PCI_CLASS_BRIDGE_PCI: u32 = 0x060400;
const PCI_CLASS_STORAGE_NVME: u32 = 0x010802;
const PCI_CMD_MEM_MASTER_PAR_SERR: u32 = 0x0146;
const PCI_BAR0_MEM_TYPE_64: u32 = 0x0000_0004;

// Broadcom PCIe Root Complex 拡張レジスタ
const BRCM_PCIE_CAP_REGS: usize = 0x00AC;
const PCI_EXP_LNKCAP: usize = 0x000C;
const PCI_EXP_LNKSTA_CTL: usize = 0x0010;
const PCI_EXP_RTCTL: usize = 0x001C;
const PCI_EXP_LNKCTL2: usize = 0x0030;

const PCIE_RC_CFG_VENDOR_SPECIFIC_REG1: usize = 0x0188;
const PCIE_RC_CFG_PRIV1_ID_VAL3: usize = 0x043C;
const PCIE_RC_CFG_PRIV1_LINK_CAPABILITY: usize = 0x04DC;
const PCIE_RC_TL_VDM_CTL1: usize = 0x0A0C;
const PCIE_RC_TL_VDM_CTL0: usize = 0x0A20;
const PCIE_RC_DL_MDIO_ADDR: usize = 0x1100;
const PCIE_RC_DL_MDIO_WR_DATA: usize = 0x1104;
const PCIE_RC_PL_PHY_CTL_15: usize = 0x184C;

const PCIE_MISC_MISC_CTRL: usize = 0x4008;
const PCIE_MISC_CPU_2_PCIE_MEM_WIN0_LO: usize = 0x400C;
const PCIE_MISC_CPU_2_PCIE_MEM_WIN0_HI: usize = 0x4010;
const PCIE_MISC_RC_BAR1_CONFIG_LO: usize = 0x402C;
const PCIE_MISC_RC_BAR1_CONFIG_HI: usize = 0x4030;
const PCIE_MISC_RC_BAR2_CONFIG_LO: usize = 0x4034;
const PCIE_MISC_RC_BAR2_CONFIG_HI: usize = 0x4038;
const PCIE_MISC_RC_BAR3_CONFIG_LO: usize = 0x403C;
const PCIE_MISC_RC_CONFIG_RETRY_TIMEOUT: usize = 0x405C;
const PCIE_MISC_PCIE_CTRL: usize = 0x4064;
const PCIE_MISC_PCIE_STATUS: usize = 0x4068;
const PCIE_MISC_CPU_2_PCIE_MEM_WIN0_BASE_LIMIT: usize = 0x4070;
const PCIE_MISC_CPU_2_PCIE_MEM_WIN0_BASE_HI: usize = 0x4080;
const PCIE_MISC_CPU_2_PCIE_MEM_WIN0_LIMIT_HI: usize = 0x4084;
const PCIE_MISC_CTRL_1: usize = 0x40A0;
const PCIE_MISC_UBUS_CTRL: usize = 0x40A4;
const PCIE_MISC_UBUS_TIMEOUT: usize = 0x40A8;
const PCIE_MISC_UBUS_BAR1_CONFIG_REMAP: usize = 0x40AC;
const PCIE_MISC_UBUS_BAR1_CONFIG_REMAP_HI: usize = 0x40B0;
const PCIE_MISC_UBUS_BAR2_CONFIG_REMAP: usize = 0x40B4;
const PCIE_MISC_UBUS_BAR2_CONFIG_REMAP_HI: usize = 0x40B8;
const PCIE_MISC_VDM_PRIORITY_TO_QOS_MAP_HI: usize = 0x4164;
const PCIE_MISC_VDM_PRIORITY_TO_QOS_MAP_LO: usize = 0x4168;
const PCIE_MISC_AXI_INTF_CTRL: usize = 0x416C;
const PCIE_MISC_AXI_READ_ERROR_DATA: usize = 0x4170;
const PCIE_MISC_HARD_PCIE_HARD_DEBUG: usize = 0x4304;

const PCIE_EXT_CFG_DATA: usize = 0x8000;
const PCIE_EXT_CFG_INDEX: usize = 0x9000;

/// 外部 PCIe x1 バスを初期化し、NVMe SSD が接続されていれば `(BAR0 CPUアドレス, PCIe DMAオフセット)` を返す
pub fn probe_external_nvme_bar0(clock: &Rpi5TimerClock) -> Option<(usize, u64)> {
    // 1. RESCAL キャリブレーション解除（ファームウェア側で実施済みの場合はタイムアウトしても継続可）
    rescal_reset_deassert(clock);

    // 2. 外部 PCIe x1 ブリッジ (Reset ID 43) のみリセット・デアサート
    reset_assert(RESET_ID_PCIE_EXT);
    clock.delay_us(200);
    reset_deassert(RESET_ID_PCIE_EXT, clock);

    // 3. SERDES_IDDQ (bit 27) を解除して PHY アナログ部を起動
    let mut hard_dbg = rc_read32(PCIE_MISC_HARD_PCIE_HARD_DEBUG);
    hard_dbg &= !0x0800_0000;
    rc_write32(PCIE_MISC_HARD_PCIE_HARD_DEBUG, hard_dbg);
    let _ = rc_read32(PCIE_MISC_HARD_PCIE_HARD_DEBUG);
    clock.delay_us(200);

    // 4. BCM2712 54MHz XOSC リファレンスクロック向け MDIO PLL 設定 & L1SS PM クロック周期補正
    pcie_munge_pll(clock);
    let mut phy_ctl15 = rc_read32(PCIE_RC_PL_PHY_CTL_15);
    phy_ctl15 = (phy_ctl15 & !0xFF) | 0x12;
    rc_write32(PCIE_RC_PL_PHY_CTL_15, phy_ctl15);

    // 5. MISC_CTRL 設定 (SCB_ACCESS_EN=1, CFG_READ_UR_MODE=1, MAX_BURST_SIZE=256B[1], RCB_MPS_MODE=1, SCB0_SIZE=64GB[21])
    let mut misc = rc_read32(PCIE_MISC_MISC_CTRL);
    misc |= (1 << 12) | (1 << 13) | (1 << 10);
    misc = (misc & !(0x3 << 20)) | (1 << 20);
    misc = (misc & !(0x1F << 27)) | (PCIE_EXT_SCB0_SIZE_VAL << 27);
    rc_write32(PCIE_MISC_MISC_CTRL, misc);

    // 6. BCM2712 Traffic Class / VDM QoS 初期化
    pcie_set_tc_qos();

    // 7. Inbound DMA Window (RC_BAR2: PCIe 0x10_0000_0000 -> CPU 0x00_0000_0000, 64 GiB)
    rc_write32(PCIE_MISC_RC_BAR2_CONFIG_LO, PCIE_EXT_DMA_SIZE_ENCODED);
    rc_write32(
        PCIE_MISC_RC_BAR2_CONFIG_HI,
        (PCIE_EXT_DMA_OFFSET >> 32) as u32,
    );
    let bar2_remap = rc_read32(PCIE_MISC_UBUS_BAR2_CONFIG_REMAP) | 1;
    rc_write32(PCIE_MISC_UBUS_BAR2_CONFIG_REMAP, bar2_remap);
    rc_write32(PCIE_MISC_UBUS_BAR2_CONFIG_REMAP_HI, 0);

    // AXI バスエラー抑止（未接続スロット読み出し時に Data Abort せず 0xFFFF_FFFF を返す）とタイムアウト設定
    let ubus_ctrl = rc_read32(PCIE_MISC_UBUS_CTRL) | (1 << 13) | (1 << 19);
    rc_write32(PCIE_MISC_UBUS_CTRL, ubus_ctrl);
    rc_write32(PCIE_MISC_AXI_READ_ERROR_DATA, 0xFFFF_FFFF);
    rc_write32(PCIE_MISC_UBUS_TIMEOUT, 0x0B2D_0000);
    rc_write32(PCIE_MISC_RC_CONFIG_RETRY_TIMEOUT, 0x0ABA_0000);

    // RC_BAR3 無効化、RC_BAR1 は DTB (`dma-ranges`) の MIP1 領域 (`0xFF_FFFF_F000` -> `0x10_0013_1000`, 4KB) に設定
    let bar3_lo = rc_read32(PCIE_MISC_RC_BAR3_CONFIG_LO) & !0x1F;
    rc_write32(PCIE_MISC_RC_BAR3_CONFIG_LO, bar3_lo);
    rc_write32(PCIE_MISC_RC_BAR1_CONFIG_LO, 0xFFFF_F000 | 0x1C);
    rc_write32(PCIE_MISC_RC_BAR1_CONFIG_HI, 0x0000_00FF);
    rc_write32(PCIE_MISC_UBUS_BAR1_CONFIG_REMAP, 0x0013_1000 | 1);
    rc_write32(PCIE_MISC_UBUS_BAR1_CONFIG_REMAP_HI, 0x0000_0010);

    // 8. ASPM (L0s+L1)、Gen2 (5.0 GT/s) リンク上限、PCI-PCI Bridge Class (`0x060400`) 設定
    let mut priv_lnk = rc_read32(PCIE_RC_CFG_PRIV1_LINK_CAPABILITY);
    priv_lnk = (priv_lnk & !0x0C00) | (0x3 << 10);
    rc_write32(PCIE_RC_CFG_PRIV1_LINK_CAPABILITY, priv_lnk);

    set_pcie_gen(2);

    let mut id_val3 = rc_read32(PCIE_RC_CFG_PRIV1_ID_VAL3);
    id_val3 = (id_val3 & !0x00FF_FFFF) | PCI_CLASS_BRIDGE_PCI;
    rc_write32(PCIE_RC_CFG_PRIV1_ID_VAL3, id_val3);

    // 9. Outbound Window 0 設定 (CPU `0x1B_8000_0000` -> PCIe `0x8000_0000`, 2 GiB)
    configure_outbound_win0(
        PCIE_EXT_CPU_MEM_BASE as u64,
        PCIE_EXT_BUS_MEM_BASE,
        PCIE_EXT_MEM_SIZE,
    );

    // Little-Endian BAR2 モード
    let mut vendor_reg1 = rc_read32(PCIE_RC_CFG_VENDOR_SPECIFIC_REG1);
    vendor_reg1 &= !0x0C;
    rc_write32(PCIE_RC_CFG_VENDOR_SPECIFIC_REG1, vendor_reg1);

    // 10. PERST# デアサート (`PCIE_PERSTB` = bit 2 を 1 にセット) & PCIe CEM 仕様の 100ms 待機
    let ctrl = rc_read32(PCIE_MISC_PCIE_CTRL) | 0x04;
    rc_write32(PCIE_MISC_PCIE_CTRL, ctrl);
    clock.delay_us(100_000);

    // 最大 120ms リンクアップをポーリング (未接続時はここでクリーンに `None` を返して microSD へフォールバック)
    let mut waited_ms = 0u32;
    while !pcie_link_up() && waited_ms < 120 {
        clock.delay_us(5_000);
        waited_ms += 5;
    }
    if !pcie_link_up() {
        kinfo!("External PCIe x1 link down (no M.2 NVMe SSD detected)");
        return None;
    }

    // CLKREQ 設定完了
    let mut hd2 = rc_read32(PCIE_MISC_HARD_PCIE_HARD_DEBUG);
    hd2 &= !(0x2 | 0x0020_0000);
    rc_write32(PCIE_MISC_HARD_PCIE_HARD_DEBUG, hd2);

    let lnksta = (rc_read32(BRCM_PCIE_CAP_REGS + PCI_EXP_LNKSTA_CTL) >> 16) as u16;
    let speed_gen = lnksta & 0xF;
    let width = (lnksta >> 4) & 0x3F;
    kinfo!(
        "External PCIe x1 link UP (Gen{} x{})",
        speed_gen,
        width
    );

    // 11. Root Complex Bridge (Bus 0) 有効化
    if !enable_rc_bridge() {
        kwarn!("External PCIe RC bridge header verification failed");
        return None;
    }

    // 12. Bus 1, Slot 0, Func 0 のエンドポイントが NVMe (`0x010802`) であることを確認して BAR0 割り当て
    if !enable_nvme_endpoint() {
        kwarn!("External PCIe device on Bus 1 is not an NVMe controller");
        return None;
    }

    Some((PCIE_EXT_CPU_MEM_BASE, PCIE_EXT_DMA_OFFSET))
}

fn enable_rc_bridge() -> bool {
    let class_rev = rc_read32(PCI_CLASS_REVISION);
    let hdr = (rc_read32(PCI_CACHE_LINE_HEADER) >> 16) & 0x7F;
    if (class_rev >> 8) != PCI_CLASS_BRIDGE_PCI || hdr != 0x01 {
        return false;
    }

    // Cache Line Size = 16 dwords (64B), Header Type = Bridge (RO)
    let cl_hdr = (rc_read32(PCI_CACHE_LINE_HEADER) & !0xFF) | 16;
    rc_write32(PCI_CACHE_LINE_HEADER, cl_hdr);

    // Primary=0, Secondary=1, Subordinate=1
    rc_write32(PCI_PRIMARY_SEC_SUB_BUS, 0x0001_0100);

    // Memory Base = 0x8000 (0x8000_0000), Memory Limit = 0xFFF0 (0xFFFF_FFFF)
    rc_write32(PCI_MEMORY_BASE_LIMIT, 0xFFF0_8000);

    // Bridge Control = Parity Error Response Enable (0x0001)
    let br_ctrl = (rc_read32(PCI_INTERRUPT_BRIDGE_CTRL) & 0x0000_FFFF) | (0x0001 << 16);
    rc_write32(PCI_INTERRUPT_BRIDGE_CTRL, br_ctrl);

    // CRS Software Visibility Enable (0x0010)
    let rtctl = (rc_read32(BRCM_PCIE_CAP_REGS + PCI_EXP_RTCTL) & !0xFFFF) | 0x0010;
    rc_write32(BRCM_PCIE_CAP_REGS + PCI_EXP_RTCTL, rtctl);

    // Command: Memory + Bus Master + Parity + SERR
    rc_write32(PCI_COMMAND, PCI_CMD_MEM_MASTER_PAR_SERR);
    true
}

fn enable_nvme_endpoint() -> bool {
    // Bus 1, Slot 0, Func 0 を EXT_CFG ウィンドウにマップ
    let cfg_idx = 1u32 << 20;
    rc_write32(PCIE_EXT_CFG_INDEX, cfg_idx);
    let _ = rc_read32(PCIE_EXT_CFG_INDEX);

    let vendor_dev = ep_read32(0x00);
    if vendor_dev == 0xFFFF_FFFF || vendor_dev == 0 {
        return false;
    }
    let class_code = ep_read32(PCI_CLASS_REVISION) >> 8;
    let hdr_type = (ep_read32(PCI_CACHE_LINE_HEADER) >> 16) & 0x7F;
    if class_code != PCI_CLASS_STORAGE_NVME || hdr_type != 0x00 {
        return false;
    }

    let cl = (ep_read32(PCI_CACHE_LINE_HEADER) & !0xFF) | 16;
    ep_write32(PCI_CACHE_LINE_HEADER, cl);

    // 64-bit Memory BAR0 = PCIe 0x0000_0000_8000_0000 (CPU 0x1B_8000_0000)
    ep_write32(
        PCI_BASE_ADDRESS_0,
        (PCIE_EXT_BUS_MEM_BASE as u32) | PCI_BAR0_MEM_TYPE_64,
    );
    ep_write32(PCI_BASE_ADDRESS_1, (PCIE_EXT_BUS_MEM_BASE >> 32) as u32);

    // Command: Memory + Bus Master + Parity + SERR
    ep_write32(PCI_COMMAND, PCI_CMD_MEM_MASTER_PAR_SERR);
    let _ = ep_read32(PCI_COMMAND);
    true
}

fn configure_outbound_win0(cpu_addr: u64, pcie_addr: u64, size: u64) {
    rc_write32(PCIE_MISC_CPU_2_PCIE_MEM_WIN0_LO, pcie_addr as u32);
    rc_write32(PCIE_MISC_CPU_2_PCIE_MEM_WIN0_HI, (pcie_addr >> 32) as u32);

    let cpu_addr_mb = cpu_addr >> 20;
    let limit_addr_mb = (cpu_addr + size - 1) >> 20;

    let base_limit =
        (((limit_addr_mb as u32) & 0xFFF) << 20) | (((cpu_addr_mb as u32) & 0xFFF) << 4);
    rc_write32(PCIE_MISC_CPU_2_PCIE_MEM_WIN0_BASE_LIMIT, base_limit);
    rc_write32(
        PCIE_MISC_CPU_2_PCIE_MEM_WIN0_BASE_HI,
        ((cpu_addr_mb >> 12) as u32) & 0xFF,
    );
    rc_write32(
        PCIE_MISC_CPU_2_PCIE_MEM_WIN0_LIMIT_HI,
        ((limit_addr_mb >> 12) as u32) & 0xFF,
    );
}

fn set_pcie_gen(target_gen: u32) {
    let lnkcap = (rc_read32(BRCM_PCIE_CAP_REGS + PCI_EXP_LNKCAP) & !0xF) | (target_gen & 0xF);
    rc_write32(BRCM_PCIE_CAP_REGS + PCI_EXP_LNKCAP, lnkcap);

    let lnkctl2 = (rc_read32(BRCM_PCIE_CAP_REGS + PCI_EXP_LNKCTL2) & !0xF) | (target_gen & 0xF);
    rc_write32(BRCM_PCIE_CAP_REGS + PCI_EXP_LNKCTL2, lnkctl2);
}

fn pcie_set_tc_qos() {
    let mut axi = rc_read32(PCIE_MISC_AXI_INTF_CTRL);
    axi &= !(1 << 7); // AXI_REQFIFO_EN_QOS_PROPAGATION を無効化 (BCM2712 エラッタ対策)
    rc_write32(PCIE_MISC_AXI_INTF_CTRL, axi);

    let mut ctl1 = rc_read32(PCIE_MISC_CTRL_1);
    ctl1 &= !(1 << 5);
    rc_write32(PCIE_MISC_CTRL_1, ctl1);
    ctl1 |= 1 << 5;
    rc_write32(PCIE_MISC_CTRL_1, ctl1);

    let qos_map = 0xBBAA_9888;
    rc_write32(PCIE_MISC_VDM_PRIORITY_TO_QOS_MAP_LO, qos_map);
    rc_write32(PCIE_MISC_VDM_PRIORITY_TO_QOS_MAP_HI, qos_map);

    rc_write32(PCIE_RC_TL_VDM_CTL1, 0);
    let vdm0 = rc_read32(PCIE_RC_TL_VDM_CTL0) | 0x0007_0000;
    rc_write32(PCIE_RC_TL_VDM_CTL0, vdm0);
}

fn pcie_munge_pll(clock: &Rpi5TimerClock) {
    const REGS: [u8; 7] = [0x16, 0x17, 0x18, 0x19, 0x1B, 0x1C, 0x1E];
    const VALS: [u16; 7] = [0x50B9, 0xBDA1, 0x0094, 0x97B4, 0x5030, 0x5030, 0x0007];

    let _ = pcie_mdio_write(0, 0x1F, 0x1600, clock);
    for i in 0..REGS.len() {
        let _ = pcie_mdio_write(0, REGS[i], VALS[i], clock);
    }
    clock.delay_us(200);
}

fn pcie_mdio_write(port: u8, regad: u8, wrdata: u16, clock: &Rpi5TimerClock) -> bool {
    // Circle / Linux pcie-brcmstb: MDIO_PORT_SHIFT=0x16, MDIO_CMD_SHIFT=0x14, MDIO_CMD_WRITE=0
    let pkt = ((port as u32) << 0x16) | (regad as u32);
    rc_write32(PCIE_RC_DL_MDIO_ADDR, pkt);
    let _ = rc_read32(PCIE_RC_DL_MDIO_ADDR);

    rc_write32(PCIE_RC_DL_MDIO_WR_DATA, 0x8000_0000 | (wrdata as u32));
    for _ in 0..20 {
        let v = rc_read32(PCIE_RC_DL_MDIO_WR_DATA);
        if (v & 0x8000_0000) == 0 {
            return true;
        }
        clock.delay_us(10);
    }
    false
}

fn pcie_link_up() -> bool {
    let st = rc_read32(PCIE_MISC_PCIE_STATUS);
    let dl_active = (st & 0x20) != 0;
    let phy_linkup = (st & 0x10) != 0;
    dl_active && phy_linkup
}

fn rescal_reset_deassert(clock: &Rpi5TimerClock) {
    unsafe {
        let start_ptr = ARM_RESET_RESCAL_BASE as *mut u32;
        let status_ptr = (ARM_RESET_RESCAL_BASE + 0x08) as *const u32;

        let reg = read_volatile(start_ptr);
        write_volatile(start_ptr, reg | 1);
        if (read_volatile(start_ptr) & 1) == 0 {
            return;
        }
        for _ in 0..100 {
            if (read_volatile(status_ptr) & 1) != 0 {
                break;
            }
            clock.delay_us(50);
        }
        let reg2 = read_volatile(start_ptr);
        write_volatile(start_ptr, reg2 & !1);
    }
}

fn reset_assert(id: u32) {
    let bank_off = ((id >> 5) as usize) * 0x18;
    let bit = 1u32 << (id & 0x1F);
    unsafe {
        write_volatile((ARM_RESET_BASE + bank_off) as *mut u32, bit);
    }
}

fn reset_deassert(id: u32, clock: &Rpi5TimerClock) {
    let bank_off = ((id >> 5) as usize) * 0x18;
    let bit = 1u32 << (id & 0x1F);
    unsafe {
        write_volatile((ARM_RESET_BASE + bank_off + 0x04) as *mut u32, bit);
    }
    clock.delay_us(200);
}

#[inline]
fn rc_read32(off: usize) -> u32 {
    unsafe { read_volatile((PCIE_EXT_BASE + off) as *const u32) }
}

#[inline]
fn rc_write32(off: usize, val: u32) {
    unsafe { write_volatile((PCIE_EXT_BASE + off) as *mut u32, val) }
}

#[inline]
fn ep_read32(off: usize) -> u32 {
    unsafe { read_volatile((PCIE_EXT_BASE + PCIE_EXT_CFG_DATA + off) as *const u32) }
}

#[inline]
fn ep_write32(off: usize, val: u32) {
    unsafe { write_volatile((PCIE_EXT_BASE + PCIE_EXT_CFG_DATA + off) as *mut u32, val) }
}
