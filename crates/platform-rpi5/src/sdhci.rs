//! BCM2712 microSD `SDHCI` (`0x10_00ff_f000`) PIO ブロックドライバ & MBR パーティション2 スライサ

use crate::timer::Rpi5TimerClock;
use core::ptr::{read_volatile, write_volatile};
use server_core::hal::{BlockDevice, BlockError, SECTOR_SIZE};

const SDHCI_BASE: usize = 0x10_00ff_f000;

// 標準 SDHCI レジスタオフセット (32-bit アラインアクセス互換: BCM2712 brcmstb 仕様)
const SDHCI_BLOCK_SIZE_COUNT: usize = 0x04;
const SDHCI_ARGUMENT: usize = 0x08;
const SDHCI_TRANSFER_COMMAND: usize = 0x0C;
const SDHCI_RESPONSE_0: usize = 0x10;
const SDHCI_BUFFER: usize = 0x20;
const SDHCI_PRESENT_STATE: usize = 0x24;
const SDHCI_HOST_POWER_BG_WUP: usize = 0x28;
const SDHCI_CLOCK_TIMEOUT_RESET: usize = 0x2C;
const SDHCI_INT_STATUS: usize = 0x30;
const SDHCI_INT_ENABLE: usize = 0x34;
const SDHCI_SIGNAL_ENABLE: usize = 0x38;

// Present State フラグ
const STATE_CMD_INHIBIT: u32 = 1 << 0;
const STATE_DAT_INHIBIT: u32 = 1 << 1;
const STATE_BUF_WRITE_EN: u32 = 1 << 10;
const STATE_BUF_READ_EN: u32 = 1 << 11;

// Interrupt Status フラグ
const INT_CMD_COMPLETE: u32 = 1 << 0;
const INT_DATA_END: u32 = 1 << 1;
const INT_WRITE_READY: u32 = 1 << 4;
const INT_READ_READY: u32 = 1 << 5;
const INT_ERROR_MASK: u32 = 0xFFFF_8000;

// Transfer Mode フラグ (下位16bit)
const TM_BLK_CNT_EN: u32 = 1 << 1;
const TM_AUTO_CMD12: u32 = 1 << 2;
const TM_DATA_READ: u32 = 1 << 4;
const TM_MULTI_BLOCK: u32 = 1 << 5;

/// 1回の CMD18/CMD25 で連続転送する最大セクタ数 (256セクタ = 128 KiB)
const MAX_MULTI_BLOCKS: usize = 256;

// Command フラグ (上位16bit側、シフト前の値)
const CMD_RESP_NONE: u16 = 0x00;
const CMD_RESP_136: u16 = 0x01;
const CMD_RESP_48: u16 = 0x02;
const CMD_RESP_48_BUSY: u16 = 0x03;
const CMD_CRC_CHECK: u16 = 1 << 3;
const CMD_IDX_CHECK: u16 = 1 << 4;
const CMD_DATA_PRESENT: u16 = 1 << 5;

/// カスタム A/B KVS パーティション識別用 MBR パーティションタイプ (`0xDA` = Non-FS Data)
pub const MBR_PART_TYPE_AB_KVS: u8 = 0xDA;

pub struct Bcm2712Sdhci {
    is_sdhc: bool,
    rca: u32,
}

impl Bcm2712Sdhci {
    pub fn init(timer: &Rpi5TimerClock) -> Result<Self, &'static str> {
        // 1. コントローラソフトリセット (ALL = bit 24)
        let rst = sdhci_read32(SDHCI_CLOCK_TIMEOUT_RESET);
        sdhci_write32(SDHCI_CLOCK_TIMEOUT_RESET, rst | (1 << 24));
        let mut t = 0u32;
        while (sdhci_read32(SDHCI_CLOCK_TIMEOUT_RESET) & (1 << 24)) != 0 {
            t += 1;
            if t > 5_000_000 {
                return Err("SDHCI controller reset timeout");
            }
            core::hint::spin_loop();
        }

        // 2. 電源ON (3.3V = 0x0F << 8) & タイムアウト最大値 (0x0E << 16)
        let pwr = sdhci_read32(SDHCI_HOST_POWER_BG_WUP) & !0x0000_FF00;
        sdhci_write32(SDHCI_HOST_POWER_BG_WUP, pwr | (0x0F << 8));
        timer.delay_us(2_000);

        // 初期識別用 400kHz クロック設定 (Base ~200MHz / 512)
        set_sd_clock(250)?;
        timer.delay_us(2_000);

        // 全ステータスビットを有効化（CPU割り込み通知はすべてマスク = ポーリング駆動）
        sdhci_write32(SDHCI_INT_ENABLE, 0x02FF_00FF);
        sdhci_write32(SDHCI_SIGNAL_ENABLE, 0);
        sdhci_write32(SDHCI_INT_STATUS, 0xFFFF_FFFF);

        let mut dev = Self {
            is_sdhc: true,
            rca: 0,
        };

        // CMD0: GO_IDLE_STATE
        dev.send_cmd(0, 0, CMD_RESP_NONE, 0)?;
        timer.delay_us(2_000);

        // CMD8: SEND_IF_COND (2.7-3.6V, check pattern 0xAA)
        let _ = dev.send_cmd(8, 0x0000_01AA, CMD_RESP_48 | CMD_CRC_CHECK | CMD_IDX_CHECK, 0);

        // ACMD41: SD_SEND_OP_COND (HCS = bit 30, 3.2-3.4V)
        let mut ready = false;
        for _ in 0..1000 {
            dev.send_cmd(55, 0, CMD_RESP_48 | CMD_CRC_CHECK | CMD_IDX_CHECK, 0)?;
            let ocr = dev.send_cmd(41, 0x40FF_8000, CMD_RESP_48, 0)?;
            if (ocr & (1 << 31)) != 0 {
                dev.is_sdhc = (ocr & (1 << 30)) != 0;
                ready = true;
                break;
            }
            timer.delay_us(1_000);
        }
        if !ready {
            return Err("SD card ACMD41 initialization timeout");
        }

        // CMD2: ALL_SEND_CID
        dev.send_cmd(2, 0, CMD_RESP_136 | CMD_CRC_CHECK, 0)?;

        // CMD3: SEND_RELATIVE_ADDR
        let r6 = dev.send_cmd(3, 0, CMD_RESP_48 | CMD_CRC_CHECK | CMD_IDX_CHECK, 0)?;
        dev.rca = r6 & 0xFFFF_0000;

        // 通常転送用 25MHz クロックへ引き上げ
        set_sd_clock(4)?;
        timer.delay_us(1_000);

        // CMD7: SELECT_CARD
        dev.send_cmd(
            7,
            dev.rca,
            CMD_RESP_48_BUSY | CMD_CRC_CHECK | CMD_IDX_CHECK,
            0,
        )?;

        // CMD16: SET_BLOCKLEN = 512
        dev.send_cmd(16, 512, CMD_RESP_48 | CMD_CRC_CHECK | CMD_IDX_CHECK, 0)?;

        // 4-bit バス幅有効化 (ACMD6)
        if dev
            .send_cmd(55, dev.rca, CMD_RESP_48 | CMD_CRC_CHECK | CMD_IDX_CHECK, 0)
            .is_ok()
            && dev
                .send_cmd(6, 2, CMD_RESP_48 | CMD_CRC_CHECK | CMD_IDX_CHECK, 0)
                .is_ok()
        {
            let hctl = sdhci_read32(SDHCI_HOST_POWER_BG_WUP);
            sdhci_write32(SDHCI_HOST_POWER_BG_WUP, hctl | (1 << 1));
        }

        Ok(dev)
    }

    fn wait_inhibit(&self, mask: u32) -> Result<(), &'static str> {
        let mut spins = 0u32;
        while (sdhci_read32(SDHCI_PRESENT_STATE) & mask) != 0 {
            spins += 1;
            if spins > 20_000_000 {
                return Err("SDHCI bus inhibit timeout");
            }
            core::hint::spin_loop();
        }
        Ok(())
    }

    fn send_cmd(
        &mut self,
        cmd_idx: u16,
        arg: u32,
        cmd_flags: u16,
        transfer_mode: u32,
    ) -> Result<u32, &'static str> {
        let need_dat = (cmd_flags & CMD_DATA_PRESENT) != 0 || (cmd_flags & 0x03) == CMD_RESP_48_BUSY;
        let inhibit_mask = if need_dat {
            STATE_CMD_INHIBIT | STATE_DAT_INHIBIT
        } else {
            STATE_CMD_INHIBIT
        };
        self.wait_inhibit(inhibit_mask)?;

        sdhci_write32(SDHCI_INT_STATUS, 0xFFFF_FFFF);
        sdhci_write32(SDHCI_ARGUMENT, arg);

        let cmd_reg = (((cmd_idx & 0x3F) << 8) | cmd_flags) as u32;
        let combined = (cmd_reg << 16) | (transfer_mode & 0xFFFF);
        sdhci_write32(SDHCI_TRANSFER_COMMAND, combined);

        let mut spins = 0u32;
        loop {
            let st = sdhci_read32(SDHCI_INT_STATUS);
            if (st & INT_ERROR_MASK) != 0 {
                reset_cmd_and_dat_lines();
                return Err("SDHCI command error interrupt");
            }
            if (st & INT_CMD_COMPLETE) != 0 {
                sdhci_write32(SDHCI_INT_STATUS, INT_CMD_COMPLETE);
                break;
            }
            spins += 1;
            if spins > 20_000_000 {
                reset_cmd_and_dat_lines();
                return Err("SDHCI command completion timeout");
            }
            core::hint::spin_loop();
        }

        Ok(sdhci_read32(SDHCI_RESPONSE_0))
    }

    pub fn read_single_sector(&mut self, lba: u64, dest: &mut [u8; SECTOR_SIZE]) -> Result<(), BlockError> {
        self.read_blocks(lba, dest)
    }

    /// 1セクタ (`CMD17`) または複数セクタ連続 (`CMD18` + `Auto-CMD12`) で高速に読み出す (H4/M4対策)
    pub fn read_blocks(&mut self, start_lba: u64, dest: &mut [u8]) -> Result<(), BlockError> {
        if !dest.len().is_multiple_of(SECTOR_SIZE) {
            return Err(BlockError::UnalignedBuffer);
        }
        let total_blocks = dest.len() / SECTOR_SIZE;
        if total_blocks == 0 {
            return Ok(());
        }

        let mut done = 0usize;
        while done < total_blocks {
            let chunk_blocks = (total_blocks - done).min(MAX_MULTI_BLOCKS);
            let lba = start_lba + (done as u64);
            let addr = if self.is_sdhc {
                u32::try_from(lba).map_err(|_| BlockError::OutOfBounds)?
            } else {
                u32::try_from(lba * (SECTOR_SIZE as u64)).map_err(|_| BlockError::OutOfBounds)?
            };

            sdhci_write32(SDHCI_BLOCK_SIZE_COUNT, ((chunk_blocks as u32) << 16) | 512);
            let (cmd_idx, tm) = if chunk_blocks > 1 {
                (
                    18,
                    TM_DATA_READ | TM_MULTI_BLOCK | TM_BLK_CNT_EN | TM_AUTO_CMD12,
                )
            } else {
                (17, TM_DATA_READ)
            };
            self.send_cmd(
                cmd_idx,
                addr,
                CMD_RESP_48 | CMD_CRC_CHECK | CMD_IDX_CHECK | CMD_DATA_PRESENT,
                tm,
            )
            .map_err(|_| BlockError::IoError)?;

            for blk in 0..chunk_blocks {
                let mut spins = 0u32;
                loop {
                    let st = sdhci_read32(SDHCI_INT_STATUS);
                    if (st & INT_ERROR_MASK) != 0 {
                        reset_cmd_and_dat_lines();
                        return Err(BlockError::IoError);
                    }
                    if (st & INT_READ_READY) != 0
                        || (sdhci_read32(SDHCI_PRESENT_STATE) & STATE_BUF_READ_EN) != 0
                    {
                        sdhci_write32(SDHCI_INT_STATUS, INT_READ_READY);
                        break;
                    }
                    spins += 1;
                    if spins > 30_000_000 {
                        reset_cmd_and_dat_lines();
                        return Err(BlockError::DeviceNotReady);
                    }
                    core::hint::spin_loop();
                }

                let sec_off = (done + blk) * SECTOR_SIZE;
                for word_chunk in dest[sec_off..sec_off + SECTOR_SIZE].chunks_exact_mut(4) {
                    let w = sdhci_read32(SDHCI_BUFFER);
                    word_chunk.copy_from_slice(&w.to_le_bytes());
                }
            }

            let mut spins = 0u32;
            while (sdhci_read32(SDHCI_INT_STATUS) & INT_DATA_END) == 0 {
                if (sdhci_read32(SDHCI_INT_STATUS) & INT_ERROR_MASK) != 0 {
                    reset_cmd_and_dat_lines();
                    return Err(BlockError::IoError);
                }
                spins += 1;
                if spins > 30_000_000 {
                    reset_cmd_and_dat_lines();
                    return Err(BlockError::DeviceNotReady);
                }
                core::hint::spin_loop();
            }
            sdhci_write32(SDHCI_INT_STATUS, INT_DATA_END);
            crate::watchdog::start_or_feed(crate::watchdog::WATCHDOG_DEFAULT_SECS);
            done += chunk_blocks;
        }
        Ok(())
    }

    /// 1セクタ (`CMD24`) または複数セクタ連続 (`ACMD23` 事前消去ヒント + `CMD25` + `Auto-CMD12`) で高速に書き込む (H4対策)
    pub fn write_blocks(&mut self, start_lba: u64, src: &[u8]) -> Result<(), BlockError> {
        if !src.len().is_multiple_of(SECTOR_SIZE) {
            return Err(BlockError::UnalignedBuffer);
        }
        let total_blocks = src.len() / SECTOR_SIZE;
        if total_blocks == 0 {
            return Ok(());
        }

        let mut done = 0usize;
        while done < total_blocks {
            let chunk_blocks = (total_blocks - done).min(MAX_MULTI_BLOCKS);
            let lba = start_lba + (done as u64);
            let addr = if self.is_sdhc {
                u32::try_from(lba).map_err(|_| BlockError::OutOfBounds)?
            } else {
                u32::try_from(lba * (SECTOR_SIZE as u64)).map_err(|_| BlockError::OutOfBounds)?
            };

            if chunk_blocks > 1 {
                // ACMD23 (SET_WR_BLK_ERASE_COUNT): フラッシュコントローラの事前消去最適化ヒント（失敗しても無視可）
                if self
                    .send_cmd(55, self.rca, CMD_RESP_48 | CMD_CRC_CHECK | CMD_IDX_CHECK, 0)
                    .is_ok()
                {
                    let _ = self.send_cmd(
                        23,
                        chunk_blocks as u32,
                        CMD_RESP_48 | CMD_CRC_CHECK | CMD_IDX_CHECK,
                        0,
                    );
                }
            }

            sdhci_write32(SDHCI_BLOCK_SIZE_COUNT, ((chunk_blocks as u32) << 16) | 512);
            let (cmd_idx, tm) = if chunk_blocks > 1 {
                (25, TM_MULTI_BLOCK | TM_BLK_CNT_EN | TM_AUTO_CMD12)
            } else {
                (24, 0)
            };
            self.send_cmd(
                cmd_idx,
                addr,
                CMD_RESP_48 | CMD_CRC_CHECK | CMD_IDX_CHECK | CMD_DATA_PRESENT,
                tm,
            )
            .map_err(|_| BlockError::IoError)?;

            for blk in 0..chunk_blocks {
                let mut spins = 0u32;
                loop {
                    let st = sdhci_read32(SDHCI_INT_STATUS);
                    if (st & INT_ERROR_MASK) != 0 {
                        reset_cmd_and_dat_lines();
                        return Err(BlockError::IoError);
                    }
                    if (st & INT_WRITE_READY) != 0
                        || (sdhci_read32(SDHCI_PRESENT_STATE) & STATE_BUF_WRITE_EN) != 0
                    {
                        sdhci_write32(SDHCI_INT_STATUS, INT_WRITE_READY);
                        break;
                    }
                    spins += 1;
                    if spins > 30_000_000 {
                        reset_cmd_and_dat_lines();
                        return Err(BlockError::DeviceNotReady);
                    }
                    core::hint::spin_loop();
                }

                let sec_off = (done + blk) * SECTOR_SIZE;
                for word_chunk in src[sec_off..sec_off + SECTOR_SIZE].chunks_exact(4) {
                    let w = u32::from_le_bytes(word_chunk.try_into().unwrap());
                    sdhci_write32(SDHCI_BUFFER, w);
                }
            }

            let mut spins = 0u32;
            while (sdhci_read32(SDHCI_INT_STATUS) & INT_DATA_END) == 0 {
                if (sdhci_read32(SDHCI_INT_STATUS) & INT_ERROR_MASK) != 0 {
                    reset_cmd_and_dat_lines();
                    return Err(BlockError::IoError);
                }
                spins += 1;
                if spins > 80_000_000 {
                    reset_cmd_and_dat_lines();
                    return Err(BlockError::DeviceNotReady);
                }
                core::hint::spin_loop();
            }
            sdhci_write32(SDHCI_INT_STATUS, INT_DATA_END);
            crate::watchdog::start_or_feed(crate::watchdog::WATCHDOG_DEFAULT_SECS);
            done += chunk_blocks;
        }

        self.wait_card_programming_done()
    }

    /// CMD13 (`SEND_STATUS`) をポーリングし、SDカードの内部フラッシュ書き込み (`PRG` 状態) が完了して `READY_FOR_DATA` になるまで待機する
    pub fn wait_card_programming_done(&mut self) -> Result<(), BlockError> {
        self.wait_inhibit(STATE_CMD_INHIBIT | STATE_DAT_INHIBIT)
            .map_err(|_| BlockError::DeviceNotReady)?;
        for _ in 0..500_000 {
            let r1 = self
                .send_cmd(13, self.rca, CMD_RESP_48 | CMD_CRC_CHECK | CMD_IDX_CHECK, 0)
                .map_err(|_| BlockError::IoError)?;
            let ready_for_data = (r1 & (1 << 8)) != 0;
            let current_state = (r1 >> 9) & 0x0F; // 4 = TRAN, 7 = PRG
            if ready_for_data && current_state != 7 {
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err(BlockError::DeviceNotReady)
    }
}

/// MBR から検出した第2パーティション（A/B KVS 領域）のみを論理セクタ 0 始まりで見せるラッパー
pub struct MbrPartitionSlice {
    sd: Bcm2712Sdhci,
    start_lba: u64,
    sector_count: u64,
}

impl MbrPartitionSlice {
    pub fn open_ab_kvs_partition(mut sd: Bcm2712Sdhci) -> Result<Self, &'static str> {
        let mut mbr = [0u8; SECTOR_SIZE];
        sd.read_single_sector(0, &mut mbr)
            .map_err(|_| "Failed to read MBR sector 0 from microSD")?;
        if mbr[510] != 0x55 || mbr[511] != 0xAA {
            return Err("Invalid MBR signature on microSD");
        }

        // 4つのプライマリパーティションエントリから type == 0xDA (または Partition 2) を探索
        for idx in 0..4 {
            let off = 446 + idx * 16;
            let ptype = mbr[off + 4];
            let lba_start = u32::from_le_bytes(mbr[off + 8..off + 12].try_into().unwrap()) as u64;
            let sectors = u32::from_le_bytes(mbr[off + 12..off + 16].try_into().unwrap()) as u64;
            if ptype == MBR_PART_TYPE_AB_KVS && lba_start > 0 && sectors >= 64 {
                return Ok(Self {
                    sd,
                    start_lba: lba_start,
                    sector_count: sectors,
                });
            }
        }
        Err("A/B KVS partition (type 0xDA) not found in microSD MBR")
    }
}

impl BlockDevice for MbrPartitionSlice {
    fn sector_count(&self) -> u64 {
        self.sector_count
    }

    fn read_sectors(&mut self, start_sector: u64, buf: &mut [u8]) -> Result<(), BlockError> {
        if !buf.len().is_multiple_of(SECTOR_SIZE) {
            return Err(BlockError::UnalignedBuffer);
        }
        let count = (buf.len() / SECTOR_SIZE) as u64;
        if start_sector.saturating_add(count) > self.sector_count {
            return Err(BlockError::OutOfBounds);
        }
        self.sd.read_blocks(self.start_lba + start_sector, buf)
    }

    fn write_sectors(&mut self, start_sector: u64, buf: &[u8]) -> Result<(), BlockError> {
        if !buf.len().is_multiple_of(SECTOR_SIZE) {
            return Err(BlockError::UnalignedBuffer);
        }
        let count = (buf.len() / SECTOR_SIZE) as u64;
        if start_sector.saturating_add(count) > self.sector_count {
            return Err(BlockError::OutOfBounds);
        }
        self.sd.write_blocks(self.start_lba + start_sector, buf)
    }

    fn flush(&mut self) -> Result<(), BlockError> {
        self.sd.wait_card_programming_done()
    }
}

fn set_sd_clock(div_half: u32) -> Result<(), &'static str> {
    // SD Clock 出力を一旦停止してから分周比を変更
    let timeout_bits = 0x0Eu32 << 16;
    sdhci_write32(SDHCI_CLOCK_TIMEOUT_RESET, timeout_bits);

    let lo = (div_half & 0xFF) << 8;
    let hi = ((div_half >> 8) & 0x03) << 6;
    let mut clk = timeout_bits | lo | hi | (1 << 0); // Internal Clock Enable
    sdhci_write32(SDHCI_CLOCK_TIMEOUT_RESET, clk);

    let mut spins = 0u32;
    while (sdhci_read32(SDHCI_CLOCK_TIMEOUT_RESET) & (1 << 1)) == 0 {
        spins += 1;
        if spins > 5_000_000 {
            return Err("SDHCI internal clock failed to stabilize");
        }
        core::hint::spin_loop();
    }

    clk |= 1 << 2; // SD Clock Enable
    sdhci_write32(SDHCI_CLOCK_TIMEOUT_RESET, clk);
    Ok(())
}

fn reset_cmd_and_dat_lines() {
    let cur = sdhci_read32(SDHCI_CLOCK_TIMEOUT_RESET);
    sdhci_write32(SDHCI_CLOCK_TIMEOUT_RESET, cur | (1 << 25) | (1 << 26));
    let mut spins = 0u32;
    while (sdhci_read32(SDHCI_CLOCK_TIMEOUT_RESET) & ((1 << 25) | (1 << 26))) != 0 {
        spins += 1;
        if spins > 1_000_000 {
            break;
        }
        core::hint::spin_loop();
    }
    sdhci_write32(SDHCI_INT_STATUS, 0xFFFF_FFFF);
}

#[inline]
fn sdhci_read32(off: usize) -> u32 {
    unsafe { read_volatile((SDHCI_BASE + off) as *const u32) }
}

#[inline]
fn sdhci_write32(off: usize, val: u32) {
    unsafe { write_volatile((SDHCI_BASE + off) as *mut u32, val) }
}
