//! ポータブル PCIe NVMe (1.0〜2.x) ポーリング型ブロックデバイスドライバ
//!
//! - QEMU (`virt` Generic PCIe ECAM) と Raspberry Pi 5 (`BCM2712` External PCIe x1 `0x10_0011_0000`) で共通利用
//! - MSI/MSI-X 割り込みを使わず、Completion Queue の Phase Tag 反転ポーリングで確実に動作
//! - 4KB アラインされた非キャッシュ DMA バウンスバッファ (4096B) により、全転送が単一 `PRP1` で完結（境界跨ぎバグを構造的に排除）
//! - 512B LBA (`LBADS=9`) および 4096B LBA (`LBADS=12`) の両フォーマットに透過対応

use crate::hal::{BlockDevice, BlockError, Clock, SECTOR_SIZE};
use alloc::string::String;
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{Ordering, fence};

const NVME_PAGE_SIZE: usize = 4096;
const QUEUE_ENTRIES: usize = 32;

// NVMe Controller Registers (BAR0 オフセット)
const REG_CAP_LO: usize = 0x0000;
const REG_CAP_HI: usize = 0x0004;
const REG_VS: usize = 0x0008;
const REG_INTMS: usize = 0x000C;
const REG_CC: usize = 0x0014;
const REG_CSTS: usize = 0x001C;
const REG_AQA: usize = 0x0024;
const REG_ASQ_LO: usize = 0x0028;
const REG_ASQ_HI: usize = 0x002C;
const REG_ACQ_LO: usize = 0x0030;
const REG_ACQ_HI: usize = 0x0034;
const REG_DOORBELL_BASE: usize = 0x1000;

const CC_EN: u32 = 1 << 0;
const CC_IOSQES_64B: u32 = 6 << 16;
const CC_IOCQES_16B: u32 = 4 << 20;

const CSTS_RDY: u32 = 1 << 0;
const CSTS_CFS: u32 = 1 << 1;

// Admin Opcodes
const ADMIN_OPC_CREATE_IO_SQ: u8 = 0x01;
const ADMIN_OPC_CREATE_IO_CQ: u8 = 0x05;
const ADMIN_OPC_IDENTIFY: u8 = 0x06;

// NVM I/O Opcodes
const IO_OPC_FLUSH: u8 = 0x00;
const IO_OPC_WRITE: u8 = 0x01;
const IO_OPC_READ: u8 = 0x02;

/// NVMe コントローラが必要とする 4KB アライン非キャッシュ DMA メモリレイアウト (合計 20 KiB)
#[repr(C, align(4096))]
pub struct NvmeDmaRegion {
    admin_sq: [NvmeSqEntry; QUEUE_ENTRIES], // 32 * 64 = 2048B, padded to 4KB below
    _pad_asq: [u8; 2048],
    admin_cq: [NvmeCqEntry; QUEUE_ENTRIES], // 32 * 16 = 512B
    _pad_acq: [u8; 3584],
    io_sq: [NvmeSqEntry; QUEUE_ENTRIES], // 2048B
    _pad_iosq: [u8; 2048],
    io_cq: [NvmeCqEntry; QUEUE_ENTRIES], // 512B
    _pad_iocq: [u8; 3584],
    bounce_page: [u8; NVME_PAGE_SIZE], // 4096B data / identify DMA page
}

impl NvmeDmaRegion {
    pub const fn zeroed() -> Self {
        Self {
            admin_sq: [NvmeSqEntry::zeroed(); QUEUE_ENTRIES],
            _pad_asq: [0; 2048],
            admin_cq: [NvmeCqEntry::zeroed(); QUEUE_ENTRIES],
            _pad_acq: [0; 3584],
            io_sq: [NvmeSqEntry::zeroed(); QUEUE_ENTRIES],
            _pad_iosq: [0; 2048],
            io_cq: [NvmeCqEntry::zeroed(); QUEUE_ENTRIES],
            _pad_iocq: [0; 3584],
            bounce_page: [0; NVME_PAGE_SIZE],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct NvmeSqEntry {
    opc: u8,
    flags: u8,
    cid: u16,
    nsid: u32,
    rsvd2: u64,
    mptr: u64,
    prp1: u64,
    prp2: u64,
    cdw10: u32,
    cdw11: u32,
    cdw12: u32,
    cdw13: u32,
    cdw14: u32,
    cdw15: u32,
}

impl NvmeSqEntry {
    const fn zeroed() -> Self {
        Self {
            opc: 0,
            flags: 0,
            cid: 0,
            nsid: 0,
            rsvd2: 0,
            mptr: 0,
            prp1: 0,
            prp2: 0,
            cdw10: 0,
            cdw11: 0,
            cdw12: 0,
            cdw13: 0,
            cdw14: 0,
            cdw15: 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct NvmeCqEntry {
    dw0: u32,
    dw1: u32,
    sq_head: u16,
    sq_id: u16,
    cid: u16,
    status: u16,
}

impl NvmeCqEntry {
    const fn zeroed() -> Self {
        Self {
            dw0: 0,
            dw1: 0,
            sq_head: 0,
            sq_id: 0,
            cid: 0,
            status: 0,
        }
    }
}

struct QueueState {
    qid: usize,
    sq_ptr: *mut NvmeSqEntry,
    cq_ptr: *mut NvmeCqEntry,
    sq_tail: usize,
    cq_head: usize,
    cq_phase: u16,
    next_cid: u16,
}

pub struct NvmeBlockDevice {
    bar0_base: usize,
    doorbell_stride: usize,
    admin_q: QueueState,
    io_q: QueueState,
    bounce_ptr: *mut u8,
    bounce_pci_dma: u64,
    nsid: u32,
    lba_size: usize,
    total_512_sectors: u64,
    model: String,
    version_major: u16,
    version_minor: u8,
}

unsafe impl Send for NvmeBlockDevice {}

impl NvmeBlockDevice {
    /// マップ済みの NVMe BAR0 MMIO アドレスと非キャッシュ DMA 領域を使って NVMe SSD を初期化する
    ///
    /// - `bar0_base`: CPU から見た NVMe コントローラ BAR0 の仮想/物理アドレス
    /// - `dma_region`: `.dma_uncached` 等に置かれた `NvmeDmaRegion` への排他ポインタ
    /// - `pci_dma_offset`: CPU アドレスから PCIe Inbound DMA アドレスへの加算/ORオフセット
    ///   （Raspberry Pi 5 External PCIe なら `0x10_0000_0000`、QEMU なら `0`）
    pub unsafe fn init<C: Clock>(
        bar0_base: usize,
        dma_region: *mut NvmeDmaRegion,
        pci_dma_offset: u64,
        clock: &C,
    ) -> Result<Self, &'static str> {
        unsafe {
            core::ptr::write_bytes(dma_region as *mut u8, 0, core::mem::size_of::<NvmeDmaRegion>());
        }

        let vs = mmio_read32(bar0_base, REG_VS);
        if vs == 0 || vs == 0xFFFF_FFFF {
            return Err("NVMe BAR0 registers unreadable");
        }
        let version_major = ((vs >> 16) & 0xFFFF) as u16;
        let version_minor = ((vs >> 8) & 0xFF) as u8;
        if !(1..=3).contains(&version_major) {
            return Err("Unsupported NVMe specification major version");
        }

        let cap_lo = mmio_read32(bar0_base, REG_CAP_LO) as u64;
        let cap_hi = mmio_read32(bar0_base, REG_CAP_HI) as u64;
        let cap = (cap_hi << 32) | cap_lo;

        // MPSMIN (bits 51:48): 0 (4KB page) がサポートされていることを確認
        let mps_min = (cap >> 48) & 0xF;
        if mps_min > 0 {
            return Err("NVMe controller requires >4KB minimum page size");
        }

        let dstrd = ((cap >> 32) & 0xF) as usize;
        let doorbell_stride = 4usize << dstrd;
        let cap_to_ms = (((cap >> 24) & 0xFF) * 500).clamp(1_000, 10_000);

        // 1. 全割り込みマスク & コントローラ無効化リセット (CC.EN = 0 -> CSTS.RDY == 0 待機)
        mmio_write32(bar0_base, REG_INTMS, 0xFFFF_FFFF);
        let cur_cc = mmio_read32(bar0_base, REG_CC);
        if (cur_cc & CC_EN) != 0 {
            mmio_write32(bar0_base, REG_CC, cur_cc & !CC_EN);
        }
        wait_csts_ready(bar0_base, false, cap_to_ms, clock)?;

        // 2. Admin Queue (QID 0) アドレス設定
        let asq_ptr = unsafe { (&raw mut (*dma_region).admin_sq) as *mut NvmeSqEntry };
        let acq_ptr = unsafe { (&raw mut (*dma_region).admin_cq) as *mut NvmeCqEntry };
        let iosq_ptr = unsafe { (&raw mut (*dma_region).io_sq) as *mut NvmeSqEntry };
        let iocq_ptr = unsafe { (&raw mut (*dma_region).io_cq) as *mut NvmeCqEntry };
        let bounce_ptr = unsafe { (&raw mut (*dma_region).bounce_page) as *mut u8 };

        let to_pci = |p: usize| -> u64 { (p as u64) + pci_dma_offset };
        let asq_dma = to_pci(asq_ptr as usize);
        let acq_dma = to_pci(acq_ptr as usize);
        let iosq_dma = to_pci(iosq_ptr as usize);
        let iocq_dma = to_pci(iocq_ptr as usize);
        let bounce_pci_dma = to_pci(bounce_ptr as usize);

        let aqa = (((QUEUE_ENTRIES as u32) - 1) << 16) | ((QUEUE_ENTRIES as u32) - 1);
        mmio_write32(bar0_base, REG_AQA, aqa);
        mmio_write32(bar0_base, REG_ASQ_LO, asq_dma as u32);
        mmio_write32(bar0_base, REG_ASQ_HI, (asq_dma >> 32) as u32);
        mmio_write32(bar0_base, REG_ACQ_LO, acq_dma as u32);
        mmio_write32(bar0_base, REG_ACQ_HI, (acq_dma >> 32) as u32);

        // 3. コントローライネーブル (MPS=0 [4KB], CSS=0 [NVM], IOSQES=64B, IOCQES=16B, EN=1)
        let cc = CC_IOSQES_64B | CC_IOCQES_16B | CC_EN;
        mmio_write32(bar0_base, REG_CC, cc);
        wait_csts_ready(bar0_base, true, cap_to_ms, clock)?;
        mmio_write32(bar0_base, REG_INTMS, 0xFFFF_FFFF);

        let mut dev = Self {
            bar0_base,
            doorbell_stride,
            admin_q: QueueState {
                qid: 0,
                sq_ptr: asq_ptr,
                cq_ptr: acq_ptr,
                sq_tail: 0,
                cq_head: 0,
                cq_phase: 1,
                next_cid: 1,
            },
            io_q: QueueState {
                qid: 1,
                sq_ptr: iosq_ptr,
                cq_ptr: iocq_ptr,
                sq_tail: 0,
                cq_head: 0,
                cq_phase: 1,
                next_cid: 100,
            },
            bounce_ptr,
            bounce_pci_dma,
            nsid: 1,
            lba_size: 512,
            total_512_sectors: 0,
            model: String::new(),
            version_major,
            version_minor,
        };

        // 4. Identify Controller (CNS = 0x01)
        dev.zero_bounce();
        let mut id_ctrl_cmd = NvmeSqEntry::zeroed();
        id_ctrl_cmd.opc = ADMIN_OPC_IDENTIFY;
        id_ctrl_cmd.prp1 = dev.bounce_pci_dma;
        id_ctrl_cmd.cdw10 = 0x01; // CNS = Identify Controller
        dev.submit_and_poll_admin(id_ctrl_cmd)?;

        let id_slice = unsafe { core::slice::from_raw_parts(dev.bounce_ptr, NVME_PAGE_SIZE) };
        let raw_model = core::str::from_utf8(&id_slice[24..64]).unwrap_or("NVMe SSD");
        dev.model = String::from(raw_model.trim());

        // 5. Identify Namespace 1 (CNS = 0x00, NSID = 1)
        dev.zero_bounce();
        let mut id_ns_cmd = NvmeSqEntry::zeroed();
        id_ns_cmd.opc = ADMIN_OPC_IDENTIFY;
        id_ns_cmd.nsid = 1;
        id_ns_cmd.prp1 = dev.bounce_pci_dma;
        id_ns_cmd.cdw10 = 0x00; // CNS = Identify Namespace
        dev.submit_and_poll_admin(id_ns_cmd)?;

        let ns_slice = unsafe { core::slice::from_raw_parts(dev.bounce_ptr, NVME_PAGE_SIZE) };
        let nsze_lbas = u64::from_le_bytes(ns_slice[0..8].try_into().unwrap());
        if nsze_lbas == 0 {
            return Err("NVMe Namespace 1 has zero size");
        }
        let flbas_idx = (ns_slice[26] & 0x0F) as usize;
        let lbaf_off = 128 + flbas_idx * 4;
        let lbaf = u32::from_le_bytes(ns_slice[lbaf_off..lbaf_off + 4].try_into().unwrap());
        let ms = lbaf & 0xFFFF;
        let lbads = ((lbaf >> 16) & 0xFF) as u32;
        if ms != 0 {
            return Err("NVMe Namespace with out-of-band metadata is unsupported");
        }
        if lbads != 9 && lbads != 12 {
            return Err("NVMe LBA size must be 512B or 4096B");
        }
        dev.lba_size = 1usize << lbads;
        dev.total_512_sectors = (nsze_lbas * (dev.lba_size as u64)) / (SECTOR_SIZE as u64);

        // 6. Create I/O Completion Queue (QID = 1, PC = 1 [Physically Contiguous], IEN = 0)
        let mut create_cq = NvmeSqEntry::zeroed();
        create_cq.opc = ADMIN_OPC_CREATE_IO_CQ;
        create_cq.prp1 = iocq_dma;
        create_cq.cdw10 = (((QUEUE_ENTRIES as u32) - 1) << 16) | 1; // QSIZE | QID=1
        create_cq.cdw11 = 1; // PC = 1, IEN = 0
        dev.submit_and_poll_admin(create_cq)?;

        // 7. Create I/O Submission Queue (QID = 1, CQID = 1, PC = 1)
        let mut create_sq = NvmeSqEntry::zeroed();
        create_sq.opc = ADMIN_OPC_CREATE_IO_SQ;
        create_sq.prp1 = iosq_dma;
        create_sq.cdw10 = (((QUEUE_ENTRIES as u32) - 1) << 16) | 1; // QSIZE | QID=1
        create_sq.cdw11 = (1 << 16) | 1; // CQID=1 | PC=1
        dev.submit_and_poll_admin(create_sq)?;

        Ok(dev)
    }

    pub fn model_name(&self) -> &str {
        &self.model
    }

    pub fn nvme_version(&self) -> (u16, u8) {
        (self.version_major, self.version_minor)
    }

    pub fn lba_size(&self) -> usize {
        self.lba_size
    }

    pub fn capacity_mib(&self) -> u64 {
        (self.total_512_sectors * (SECTOR_SIZE as u64)) / (1024 * 1024)
    }

    fn zero_bounce(&mut self) {
        unsafe {
            core::ptr::write_bytes(self.bounce_ptr, 0, NVME_PAGE_SIZE);
        }
    }

    fn submit_and_poll_admin(&mut self, cmd: NvmeSqEntry) -> Result<(), &'static str> {
        Self::submit_and_poll_queue(self.bar0_base, self.doorbell_stride, &mut self.admin_q, cmd)
    }

    fn submit_and_poll_io(&mut self, cmd: NvmeSqEntry) -> Result<(), BlockError> {
        Self::submit_and_poll_queue(self.bar0_base, self.doorbell_stride, &mut self.io_q, cmd)
            .map_err(|_| BlockError::IoError)
    }

    fn submit_and_poll_queue(
        bar0_base: usize,
        stride: usize,
        q: &mut QueueState,
        mut cmd: NvmeSqEntry,
    ) -> Result<(), &'static str> {
        let cid = q.next_cid;
        q.next_cid = q.next_cid.wrapping_add(1).max(1);
        cmd.cid = cid;

        let sqe_ptr = unsafe { q.sq_ptr.add(q.sq_tail) as *mut u32 };
        let sqe_words: [u32; 16] = unsafe { core::mem::transmute(cmd) };
        for (i, &w) in sqe_words.iter().enumerate() {
            unsafe {
                write_volatile(sqe_ptr.add(i), w);
            }
        }
        dma_barrier();

        q.sq_tail = (q.sq_tail + 1) % QUEUE_ENTRIES;
        let sq_db_off = REG_DOORBELL_BASE + (2 * q.qid) * stride;
        mmio_write32(bar0_base, sq_db_off, q.sq_tail as u32);

        let cqe_ptr = unsafe { q.cq_ptr.add(q.cq_head) };
        let mut spins = 0u64;
        let observed_status = loop {
            let st = unsafe { read_volatile(core::ptr::addr_of!((*cqe_ptr).status)) };
            if (st & 1) == q.cq_phase {
                break st;
            }
            spins += 1;
            if spins > 80_000_000 {
                return Err("NVMe command completion timeout");
            }
            core::hint::spin_loop();
        };

        // Phase Tag 反転を観測した後に必ず Acquire/DSB バリアを張り、CQE 内の cid 等が古い値で投機読み出しされるのを防ぐ
        dma_barrier();
        let observed_cid = unsafe { read_volatile(core::ptr::addr_of!((*cqe_ptr).cid)) };

        q.cq_head += 1;
        if q.cq_head >= QUEUE_ENTRIES {
            q.cq_head = 0;
            q.cq_phase ^= 1;
        }
        let cq_db_off = REG_DOORBELL_BASE + (2 * q.qid + 1) * stride;
        mmio_write32(bar0_base, cq_db_off, q.cq_head as u32);

        let status_code = (observed_status >> 1) & 0x7FFF;
        if observed_cid != cid || status_code != 0 {
            return Err("NVMe command returned error status");
        }
        Ok(())
    }

    fn io_rw_lbas(&mut self, opc: u8, start_lba: u64, lba_count: u16) -> Result<(), BlockError> {
        let mut cmd = NvmeSqEntry::zeroed();
        cmd.opc = opc;
        cmd.nsid = self.nsid;
        cmd.prp1 = self.bounce_pci_dma;
        cmd.prp2 = 0; // 4KB アラインされた 1 ページ以下の転送のため常に PRP1 のみで完結
        cmd.cdw10 = start_lba as u32;
        cmd.cdw11 = (start_lba >> 32) as u32;
        cmd.cdw12 = (lba_count.saturating_sub(1)) as u32;
        self.submit_and_poll_io(cmd)
    }
}

impl BlockDevice for NvmeBlockDevice {
    fn sector_count(&self) -> u64 {
        self.total_512_sectors
    }

    fn read_sectors(&mut self, start_sector: u64, buf: &mut [u8]) -> Result<(), BlockError> {
        if !buf.len().is_multiple_of(SECTOR_SIZE) {
            return Err(BlockError::UnalignedBuffer);
        }
        let req_512_secs = (buf.len() / SECTOR_SIZE) as u64;
        if start_sector.saturating_add(req_512_secs) > self.total_512_sectors {
            return Err(BlockError::OutOfBounds);
        }
        if req_512_secs == 0 {
            return Ok(());
        }

        if self.lba_size == 512 {
            // 最大 8 セクタ (4096B) ずつ単一 PRP1 DMA で高速一括読み出し
            let mut done = 0u64;
            while done < req_512_secs {
                let chunk_secs = ((req_512_secs - done) as usize).min(8);
                let chunk_bytes = chunk_secs * SECTOR_SIZE;
                self.io_rw_lbas(IO_OPC_READ, start_sector + done, chunk_secs as u16)?;
                let dst_off = (done as usize) * SECTOR_SIZE;
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        self.bounce_ptr,
                        buf[dst_off..dst_off + chunk_bytes].as_mut_ptr(),
                        chunk_bytes,
                    );
                }
                done += chunk_secs as u64;
            }
        } else {
            // 4096B (4Kn) LBA フォーマット時の透過 512B セクタ読み出し
            let mut done = 0u64;
            while done < req_512_secs {
                let cur_512 = start_sector + done;
                let lba_4k = cur_512 / 8;
                let sub_idx = (cur_512 % 8) as usize;
                let take_secs = ((req_512_secs - done) as usize).min(8 - sub_idx);
                let take_bytes = take_secs * SECTOR_SIZE;

                self.io_rw_lbas(IO_OPC_READ, lba_4k, 1)?;
                let dst_off = (done as usize) * SECTOR_SIZE;
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        self.bounce_ptr.add(sub_idx * SECTOR_SIZE),
                        buf[dst_off..dst_off + take_bytes].as_mut_ptr(),
                        take_bytes,
                    );
                }
                done += take_secs as u64;
            }
        }
        Ok(())
    }

    fn write_sectors(&mut self, start_sector: u64, buf: &[u8]) -> Result<(), BlockError> {
        if !buf.len().is_multiple_of(SECTOR_SIZE) {
            return Err(BlockError::UnalignedBuffer);
        }
        let req_512_secs = (buf.len() / SECTOR_SIZE) as u64;
        if start_sector.saturating_add(req_512_secs) > self.total_512_sectors {
            return Err(BlockError::OutOfBounds);
        }
        if req_512_secs == 0 {
            return Ok(());
        }

        if self.lba_size == 512 {
            // 最大 8 セクタ (4096B) ずつ単一 PRP1 DMA で高速一括書き込み
            let mut done = 0u64;
            while done < req_512_secs {
                let chunk_secs = ((req_512_secs - done) as usize).min(8);
                let chunk_bytes = chunk_secs * SECTOR_SIZE;
                let src_off = (done as usize) * SECTOR_SIZE;
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        buf[src_off..src_off + chunk_bytes].as_ptr(),
                        self.bounce_ptr,
                        chunk_bytes,
                    );
                }
                self.io_rw_lbas(IO_OPC_WRITE, start_sector + done, chunk_secs as u16)?;
                done += chunk_secs as u64;
            }
        } else {
            // 4096B (4Kn) LBA フォーマット対応 (8セクタアライン時は直接書き込み、端数時はRead-Modify-Write)
            let mut done = 0u64;
            while done < req_512_secs {
                let cur_512 = start_sector + done;
                let lba_4k = cur_512 / 8;
                let sub_idx = (cur_512 % 8) as usize;
                let take_secs = ((req_512_secs - done) as usize).min(8 - sub_idx);
                let take_bytes = take_secs * SECTOR_SIZE;

                if sub_idx != 0 || take_secs < 8 {
                    self.io_rw_lbas(IO_OPC_READ, lba_4k, 1)?;
                }
                let src_off = (done as usize) * SECTOR_SIZE;
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        buf[src_off..src_off + take_bytes].as_ptr(),
                        self.bounce_ptr.add(sub_idx * SECTOR_SIZE),
                        take_bytes,
                    );
                }
                self.io_rw_lbas(IO_OPC_WRITE, lba_4k, 1)?;
                done += take_secs as u64;
            }
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), BlockError> {
        let mut cmd = NvmeSqEntry::zeroed();
        cmd.opc = IO_OPC_FLUSH;
        cmd.nsid = self.nsid;
        self.submit_and_poll_io(cmd)
    }
}

fn wait_csts_ready<C: Clock>(
    bar0_base: usize,
    want_ready: bool,
    timeout_ms: u64,
    clock: &C,
) -> Result<(), &'static str> {
    let start = clock.monotonic_ms();
    loop {
        let csts = mmio_read32(bar0_base, REG_CSTS);
        if (csts & CSTS_CFS) != 0 {
            return Err("NVMe Controller Fatal Status (CSTS.CFS = 1)");
        }
        let is_ready = (csts & CSTS_RDY) != 0;
        if is_ready == want_ready {
            return Ok(());
        }
        if clock.monotonic_ms().saturating_sub(start) > timeout_ms {
            return Err("NVMe CSTS.RDY transition timeout");
        }
        core::hint::spin_loop();
    }
}

#[inline]
fn mmio_read32(base: usize, off: usize) -> u32 {
    unsafe { read_volatile((base + off) as *const u32) }
}

#[inline]
fn mmio_write32(base: usize, off: usize, val: u32) {
    unsafe { write_volatile((base + off) as *mut u32, val) }
}

#[inline]
fn dma_barrier() {
    fence(Ordering::SeqCst);
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("dsb sy", options(nostack, preserves_flags));
    }
}
