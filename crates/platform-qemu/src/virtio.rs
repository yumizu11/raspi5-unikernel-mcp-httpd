//! QEMU `virt` マシン向け VirtIO 1.0 (Modern MMIO v2) 自前ドライバ群
//! - `VirtioRng` (Device ID 4): ハードウェア真性乱数取得
//! - `VirtioBlk` (Device ID 2): 512Bセクタ永続ブロックストレージ
//! - `VirtioNet` (Device ID 1): `smoltcp::phy::Device` 準拠イーサネットドライバ
//!
//! すべての Virtqueue と DMA バッファは MMU で `NormalNonCacheable` (`RW + XN`) にマップされた
//! `.dma_uncached` セクションから切り出すため、DMA キャッシュコヒーレンシ問題が発生しない。

use alloc::vec;
use alloc::vec::Vec;
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{Ordering, fence};
use kernel_os::sync::SpinMutex;
use server_core::hal::{BlockDevice, BlockError, EntropySource, SECTOR_SIZE};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::time::Instant;

const VIRTIO_MMIO_BASE: usize = 0x0a00_0000;
const VIRTIO_MMIO_STRIDE: usize = 0x200;
const VIRTIO_MMIO_COUNT: usize = 32;

const VIRTIO_MAGIC: u32 = 0x7472_6976;
const VIRTIO_VERSION_MODERN: u32 = 2;

const DEV_ID_NET: u32 = 1;
const DEV_ID_BLK: u32 = 2;
const DEV_ID_RNG: u32 = 4;

// MMIO レジスタオフセット
const REG_MAGIC: usize = 0x000;
const REG_VERSION: usize = 0x004;
const REG_DEVICE_ID: usize = 0x008;
const REG_DEVICE_FEATURES: usize = 0x010;
const REG_DEVICE_FEATURES_SEL: usize = 0x014;
const REG_DRIVER_FEATURES: usize = 0x020;
const REG_DRIVER_FEATURES_SEL: usize = 0x024;
const REG_QUEUE_SEL: usize = 0x030;
const REG_QUEUE_NUM_MAX: usize = 0x034;
const REG_QUEUE_NUM: usize = 0x038;
const REG_QUEUE_READY: usize = 0x044;
const REG_QUEUE_NOTIFY: usize = 0x050;
const REG_INTERRUPT_STATUS: usize = 0x060;
const REG_INTERRUPT_ACK: usize = 0x064;
const REG_STATUS: usize = 0x070;
const REG_QUEUE_DESC_LOW: usize = 0x080;
const REG_QUEUE_DESC_HIGH: usize = 0x084;
const REG_QUEUE_DRIVER_LOW: usize = 0x090;
const REG_QUEUE_DRIVER_HIGH: usize = 0x094;
const REG_QUEUE_DEVICE_LOW: usize = 0x0a0;
const REG_QUEUE_DEVICE_HIGH: usize = 0x0a4;
const REG_CONFIG_BASE: usize = 0x100;

const STATUS_ACKNOWLEDGE: u32 = 1;
const STATUS_DRIVER: u32 = 2;
const STATUS_DRIVER_OK: u32 = 4;
const STATUS_FEATURES_OK: u32 = 8;

const VIRTIO_F_VERSION_1_HI: u32 = 1 << 0; // bit 32
const VIRTIO_NET_F_MAC_LO: u32 = 1 << 5;

const DESC_F_NEXT: u16 = 1;
const DESC_F_WRITE: u16 = 2;

pub const MAX_QUEUE_SIZE: usize = 16;

/// `.dma_uncached` 領域（1 MiB）からページ/キャッシュライン境界で切り出すバンプアロケータ
#[repr(C, align(4096))]
struct DmaArena([u8; 1024 * 1024]);

#[unsafe(link_section = ".dma_uncached")]
static mut DMA_ARENA: DmaArena = DmaArena([0; 1024 * 1024]);

static DMA_OFFSET: SpinMutex<usize> = SpinMutex::new(0);

fn alloc_dma_zeroed(size: usize, align: usize) -> *mut u8 {
    let mut off = DMA_OFFSET.lock();
    let base = unsafe { &raw mut DMA_ARENA.0 } as *mut u8 as usize;
    let total = 1024 * 1024;
    let aligned_off = (*off + align - 1) & !(align - 1);
    let end_off = aligned_off.checked_add(size).expect("DMA alloc overflow");
    assert!(end_off <= total, "QEMU DMA uncached arena exhausted");
    *off = end_off;
    let ptr = (base + aligned_off) as *mut u8;
    unsafe {
        core::ptr::write_bytes(ptr, 0, size);
    }
    ptr
}

#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct VirtqDesc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

#[repr(C, align(2))]
struct VirtqAvail {
    flags: u16,
    idx: u16,
    ring: [u16; MAX_QUEUE_SIZE],
    used_event: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VirtqUsedElem {
    id: u32,
    len: u32,
}

#[repr(C, align(4))]
struct VirtqUsed {
    flags: u16,
    idx: u16,
    ring: [VirtqUsedElem; MAX_QUEUE_SIZE],
    avail_event: u16,
}

struct Virtqueue {
    desc: *mut VirtqDesc,
    avail: *mut VirtqAvail,
    used: *mut VirtqUsed,
    size: usize,
    last_used_idx: u16,
}

impl Virtqueue {
    // 単一バッファの TX と RNG 専用。完了通知を確認するまで DMA 領域を再利用しない。
    fn buffer_available(&mut self, base: usize) -> bool {
        let submitted = unsafe { read_volatile(&(*self.avail).idx) };
        if submitted == self.last_used_idx {
            return true;
        }
        if unsafe { read_volatile(&(*self.used).idx) } != submitted {
            return false;
        }
        dma_barrier();
        self.last_used_idx = submitted;
        ack_interrupts(base);
        true
    }

    fn allocate_and_bind(mmio_base: usize, queue_idx: u32) -> Result<Self, &'static str> {
        mmio_write32(mmio_base, REG_QUEUE_SEL, queue_idx);
        let max_num = mmio_read32(mmio_base, REG_QUEUE_NUM_MAX) as usize;
        if max_num == 0 {
            return Err("VirtIO queue not available (max_num == 0)");
        }
        let size = max_num.min(MAX_QUEUE_SIZE);

        let desc = alloc_dma_zeroed(core::mem::size_of::<VirtqDesc>() * MAX_QUEUE_SIZE, 16)
            as *mut VirtqDesc;
        let avail = alloc_dma_zeroed(core::mem::size_of::<VirtqAvail>(), 2) as *mut VirtqAvail;
        // VirtIO 1.0 仕様: Used ring の used_event は ring[size] の直後に置かれるが、
        // EVENT_IDX 未ネゴシエート時は flags/idx/ring[0..size] のみ参照されるため MAX_QUEUE_SIZE 分確保で安全
        let used = alloc_dma_zeroed(core::mem::size_of::<VirtqUsed>(), 4) as *mut VirtqUsed;

        let desc_pa = desc as usize as u64;
        let avail_pa = avail as usize as u64;
        let used_pa = used as usize as u64;

        mmio_write32(mmio_base, REG_QUEUE_NUM, size as u32);
        mmio_write32(mmio_base, REG_QUEUE_DESC_LOW, desc_pa as u32);
        mmio_write32(mmio_base, REG_QUEUE_DESC_HIGH, (desc_pa >> 32) as u32);
        mmio_write32(mmio_base, REG_QUEUE_DRIVER_LOW, avail_pa as u32);
        mmio_write32(mmio_base, REG_QUEUE_DRIVER_HIGH, (avail_pa >> 32) as u32);
        mmio_write32(mmio_base, REG_QUEUE_DEVICE_LOW, used_pa as u32);
        mmio_write32(mmio_base, REG_QUEUE_DEVICE_HIGH, (used_pa >> 32) as u32);
        mmio_write32(mmio_base, REG_QUEUE_READY, 1);

        Ok(Self {
            desc,
            avail,
            used,
            size,
            last_used_idx: 0,
        })
    }
}

#[inline]
fn mmio_read32(base: usize, offset: usize) -> u32 {
    unsafe { read_volatile((base + offset) as *const u32) }
}

#[inline]
fn mmio_write32(base: usize, offset: usize, val: u32) {
    unsafe { write_volatile((base + offset) as *mut u32, val) }
}

#[inline]
fn mmio_read8(base: usize, offset: usize) -> u8 {
    unsafe { read_volatile((base + offset) as *const u8) }
}

#[inline]
fn dma_barrier() {
    fence(Ordering::SeqCst);
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("dsb sy", options(nostack, preserves_flags));
    }
}

fn find_virtio_mmio_slot(target_device_id: u32) -> Result<usize, &'static str> {
    for i in 0..VIRTIO_MMIO_COUNT {
        let base = VIRTIO_MMIO_BASE + i * VIRTIO_MMIO_STRIDE;
        if mmio_read32(base, REG_MAGIC) != VIRTIO_MAGIC {
            continue;
        }
        let dev_id = mmio_read32(base, REG_DEVICE_ID);
        if dev_id != target_device_id {
            continue;
        }
        let ver = mmio_read32(base, REG_VERSION);
        if ver != VIRTIO_VERSION_MODERN {
            return Err("VirtIO legacy v1 detected; pass -global virtio-mmio.force-legacy=false");
        }
        return Ok(base);
    }
    Err("Requested VirtIO MMIO device not found")
}

fn negotiate_modern_features(base: usize, req_lo: u32) -> Result<u32, &'static str> {
    mmio_write32(base, REG_STATUS, 0);
    let mut status = STATUS_ACKNOWLEDGE;
    mmio_write32(base, REG_STATUS, status);
    status |= STATUS_DRIVER;
    mmio_write32(base, REG_STATUS, status);

    mmio_write32(base, REG_DEVICE_FEATURES_SEL, 0);
    let dev_lo = mmio_read32(base, REG_DEVICE_FEATURES);
    mmio_write32(base, REG_DEVICE_FEATURES_SEL, 1);
    let dev_hi = mmio_read32(base, REG_DEVICE_FEATURES);

    if (dev_hi & VIRTIO_F_VERSION_1_HI) == 0 {
        return Err("VirtIO device does not offer VIRTIO_F_VERSION_1");
    }

    let negotiated_lo = dev_lo & req_lo;
    mmio_write32(base, REG_DRIVER_FEATURES_SEL, 0);
    mmio_write32(base, REG_DRIVER_FEATURES, negotiated_lo);
    mmio_write32(base, REG_DRIVER_FEATURES_SEL, 1);
    mmio_write32(base, REG_DRIVER_FEATURES, VIRTIO_F_VERSION_1_HI);

    status |= STATUS_FEATURES_OK;
    mmio_write32(base, REG_STATUS, status);
    if (mmio_read32(base, REG_STATUS) & STATUS_FEATURES_OK) == 0 {
        return Err("VirtIO device rejected FEATURES_OK");
    }
    Ok(negotiated_lo)
}

fn finish_driver_ok(base: usize) {
    let cur = mmio_read32(base, REG_STATUS);
    mmio_write32(base, REG_STATUS, cur | STATUS_DRIVER_OK);
}

fn ack_interrupts(base: usize) {
    let isr = mmio_read32(base, REG_INTERRUPT_STATUS);
    if isr != 0 {
        mmio_write32(base, REG_INTERRUPT_ACK, isr);
    }
}

// ============================================================================
// 1. VirtioRng (Device ID 4)
// ============================================================================

pub struct VirtioRng {
    base: usize,
    vq: Virtqueue,
    dma_buf: *mut u8,
}

impl VirtioRng {
    pub fn init() -> Result<Self, &'static str> {
        let base = find_virtio_mmio_slot(DEV_ID_RNG)?;
        negotiate_modern_features(base, 0)?;
        let vq = Virtqueue::allocate_and_bind(base, 0)?;
        finish_driver_ok(base);
        let dma_buf = alloc_dma_zeroed(64, 16);
        Ok(Self { base, vq, dma_buf })
    }
}

impl EntropySource for VirtioRng {
    fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), ()> {
        if !self.vq.buffer_available(self.base) {
            return Err(());
        }
        let mut offset = 0;
        while offset < dest.len() {
            let chunk = (dest.len() - offset).min(64);
            unsafe {
                (*self.vq.desc.add(0)) = VirtqDesc {
                    addr: self.dma_buf as usize as u64,
                    len: chunk as u32,
                    flags: DESC_F_WRITE,
                    next: 0,
                };
                let avail_idx = read_volatile(&(*self.vq.avail).idx);
                (*self.vq.avail).ring[(avail_idx as usize) % self.vq.size] = 0;
                dma_barrier();
                write_volatile(&mut (*self.vq.avail).idx, avail_idx.wrapping_add(1));
                dma_barrier();
            }
            mmio_write32(self.base, REG_QUEUE_NOTIFY, 0);

            let mut spins = 0u64;
            let elem = loop {
                dma_barrier();
                let used_idx = unsafe { read_volatile(&(*self.vq.used).idx) };
                if used_idx != self.vq.last_used_idx {
                    let e = unsafe {
                        read_volatile(
                            &(*self.vq.used).ring[(self.vq.last_used_idx as usize) % self.vq.size],
                        )
                    };
                    self.vq.last_used_idx = self.vq.last_used_idx.wrapping_add(1);
                    ack_interrupts(self.base);
                    break e;
                }
                spins += 1;
                if spins > 10_000_000 {
                    return Err(());
                }
                core::hint::spin_loop();
            };

            let got = (elem.len as usize).min(chunk);
            if got == 0 {
                return Err(());
            }
            unsafe {
                core::ptr::copy_nonoverlapping(
                    self.dma_buf,
                    dest[offset..offset + got].as_mut_ptr(),
                    got,
                );
            }
            offset += got;
        }
        Ok(())
    }
}

// ============================================================================
// 2. VirtioBlk (Device ID 2)
// ============================================================================

const VIRTIO_BLK_T_IN: u32 = 0;
const VIRTIO_BLK_T_OUT: u32 = 1;
const VIRTIO_BLK_T_FLUSH: u32 = 4;

const VIRTIO_BLK_F_FLUSH: u32 = 1 << 9;
const VIRTIO_BLK_S_OK: u8 = 0;
const VIRTIO_BLK_S_UNSUPP: u8 = 2;

#[repr(C)]
struct VirtioBlkReqHdr {
    req_type: u32,
    reserved: u32,
    sector: u64,
}

pub struct VirtioBlk {
    base: usize,
    vq: Virtqueue,
    capacity_sectors: u64,
    supports_flush: bool,
    req_hdr: *mut VirtioBlkReqHdr,
    data_bounce: *mut u8,
    status_byte: *mut u8,
}

const BLK_BOUNCE_SECTORS: usize = 32; // 1回あたり最大16KiBずつ転送

impl VirtioBlk {
    pub fn init() -> Result<Self, &'static str> {
        let base = find_virtio_mmio_slot(DEV_ID_BLK)?;
        // VIRTIO_BLK_F_FLUSH (bit 9) をネゴシエートし、サポート有無を記録する (M4対策)
        let negotiated = negotiate_modern_features(base, VIRTIO_BLK_F_FLUSH)?;
        let supports_flush = (negotiated & VIRTIO_BLK_F_FLUSH) != 0;
        let vq = Virtqueue::allocate_and_bind(base, 0)?;
        finish_driver_ok(base);

        let cap_lo = mmio_read32(base, REG_CONFIG_BASE) as u64;
        let cap_hi = mmio_read32(base, REG_CONFIG_BASE + 4) as u64;
        let capacity_sectors = (cap_hi << 32) | cap_lo;

        let req_hdr = alloc_dma_zeroed(core::mem::size_of::<VirtioBlkReqHdr>(), 16)
            as *mut VirtioBlkReqHdr;
        let data_bounce = alloc_dma_zeroed(BLK_BOUNCE_SECTORS * SECTOR_SIZE, 512);
        let status_byte = alloc_dma_zeroed(16, 16);

        Ok(Self {
            base,
            vq,
            capacity_sectors,
            supports_flush,
            req_hdr,
            data_bounce,
            status_byte,
        })
    }

    fn exec_cmd(&mut self, req_type: u32, sector: u64, byte_len: usize) -> Result<(), BlockError> {
        let st = self.exec_cmd_raw(req_type, sector, byte_len)?;
        if st == VIRTIO_BLK_S_OK {
            Ok(())
        } else {
            Err(BlockError::IoError)
        }
    }

    fn exec_cmd_raw(
        &mut self,
        req_type: u32,
        sector: u64,
        byte_len: usize,
    ) -> Result<u8, BlockError> {
        unsafe {
            write_volatile(
                self.req_hdr,
                VirtioBlkReqHdr {
                    req_type,
                    reserved: 0,
                    sector,
                },
            );
            write_volatile(self.status_byte, 0xFF);

            if byte_len > 0 {
                let data_flags = if req_type == VIRTIO_BLK_T_IN {
                    DESC_F_WRITE | DESC_F_NEXT
                } else {
                    DESC_F_NEXT
                };
                (*self.vq.desc.add(0)) = VirtqDesc {
                    addr: self.req_hdr as usize as u64,
                    len: core::mem::size_of::<VirtioBlkReqHdr>() as u32,
                    flags: DESC_F_NEXT,
                    next: 1,
                };
                (*self.vq.desc.add(1)) = VirtqDesc {
                    addr: self.data_bounce as usize as u64,
                    len: byte_len as u32,
                    flags: data_flags,
                    next: 2,
                };
                (*self.vq.desc.add(2)) = VirtqDesc {
                    addr: self.status_byte as usize as u64,
                    len: 1,
                    flags: DESC_F_WRITE,
                    next: 0,
                };
            } else {
                // FLUSH コマンド（データディスクリプタなし）
                (*self.vq.desc.add(0)) = VirtqDesc {
                    addr: self.req_hdr as usize as u64,
                    len: core::mem::size_of::<VirtioBlkReqHdr>() as u32,
                    flags: DESC_F_NEXT,
                    next: 1,
                };
                (*self.vq.desc.add(1)) = VirtqDesc {
                    addr: self.status_byte as usize as u64,
                    len: 1,
                    flags: DESC_F_WRITE,
                    next: 0,
                };
            }

            let avail_idx = read_volatile(&(*self.vq.avail).idx);
            (*self.vq.avail).ring[(avail_idx as usize) % self.vq.size] = 0;
            dma_barrier();
            write_volatile(&mut (*self.vq.avail).idx, avail_idx.wrapping_add(1));
            dma_barrier();
        }

        mmio_write32(self.base, REG_QUEUE_NOTIFY, 0);

        let mut spins = 0u64;
        loop {
            dma_barrier();
            let used_idx = unsafe { read_volatile(&(*self.vq.used).idx) };
            if used_idx != self.vq.last_used_idx {
                self.vq.last_used_idx = self.vq.last_used_idx.wrapping_add(1);
                ack_interrupts(self.base);
                break;
            }
            spins += 1;
            if spins > 50_000_000 {
                return Err(BlockError::DeviceNotReady);
            }
            core::hint::spin_loop();
        }

        let st = unsafe { read_volatile(self.status_byte) };
        Ok(st)
    }
}

impl BlockDevice for VirtioBlk {
    fn sector_count(&self) -> u64 {
        self.capacity_sectors
    }

    fn read_sectors(&mut self, start_sector: u64, buf: &mut [u8]) -> Result<(), BlockError> {
        if !buf.len().is_multiple_of(SECTOR_SIZE) {
            return Err(BlockError::UnalignedBuffer);
        }
        let total_secs = (buf.len() / SECTOR_SIZE) as u64;
        if start_sector.saturating_add(total_secs) > self.capacity_sectors {
            return Err(BlockError::OutOfBounds);
        }

        let mut done_secs = 0u64;
        while done_secs < total_secs {
            let chunk_secs = ((total_secs - done_secs) as usize).min(BLK_BOUNCE_SECTORS);
            let chunk_bytes = chunk_secs * SECTOR_SIZE;
            self.exec_cmd(VIRTIO_BLK_T_IN, start_sector + done_secs, chunk_bytes)?;
            let dst_off = (done_secs as usize) * SECTOR_SIZE;
            unsafe {
                core::ptr::copy_nonoverlapping(
                    self.data_bounce,
                    buf[dst_off..dst_off + chunk_bytes].as_mut_ptr(),
                    chunk_bytes,
                );
            }
            done_secs += chunk_secs as u64;
        }
        Ok(())
    }

    fn write_sectors(&mut self, start_sector: u64, buf: &[u8]) -> Result<(), BlockError> {
        if !buf.len().is_multiple_of(SECTOR_SIZE) {
            return Err(BlockError::UnalignedBuffer);
        }
        let total_secs = (buf.len() / SECTOR_SIZE) as u64;
        if start_sector.saturating_add(total_secs) > self.capacity_sectors {
            return Err(BlockError::OutOfBounds);
        }

        let mut done_secs = 0u64;
        while done_secs < total_secs {
            let chunk_secs = ((total_secs - done_secs) as usize).min(BLK_BOUNCE_SECTORS);
            let chunk_bytes = chunk_secs * SECTOR_SIZE;
            let src_off = (done_secs as usize) * SECTOR_SIZE;
            unsafe {
                core::ptr::copy_nonoverlapping(
                    buf[src_off..src_off + chunk_bytes].as_ptr(),
                    self.data_bounce,
                    chunk_bytes,
                );
            }
            self.exec_cmd(VIRTIO_BLK_T_OUT, start_sector + done_secs, chunk_bytes)?;
            done_secs += chunk_secs as u64;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), BlockError> {
        // M4対策: VIRTIO_BLK_F_FLUSH ネゴシエート済みの場合は FLUSH を実行し、UNSUPP 以外の I/O エラーやタイムアウトは厳格に伝播する
        if !self.supports_flush {
            return Ok(());
        }
        match self.exec_cmd_raw(VIRTIO_BLK_T_FLUSH, 0, 0)? {
            VIRTIO_BLK_S_OK | VIRTIO_BLK_S_UNSUPP => Ok(()),
            _ => Err(BlockError::IoError),
        }
    }
}

// ============================================================================
// 3. VirtioNet (Device ID 1, VirtIO 1.0 Modern 12-byte net header)
// ============================================================================

const NET_HDR_LEN: usize = 12;
const MAX_ETH_FRAME_LEN: usize = 1536;
const NET_BUF_SIZE: usize = NET_HDR_LEN + MAX_ETH_FRAME_LEN;

pub struct VirtioNet {
    base: usize,
    rx_vq: Virtqueue,
    tx_vq: Virtqueue,
    rx_bufs: [*mut u8; MAX_QUEUE_SIZE],
    tx_buf: *mut u8,
    mac: [u8; 6],
}

impl VirtioNet {
    pub fn init() -> Result<Self, &'static str> {
        let base = find_virtio_mmio_slot(DEV_ID_NET)?;
        let negotiated = negotiate_modern_features(base, VIRTIO_NET_F_MAC_LO)?;

        let rx_vq = Virtqueue::allocate_and_bind(base, 0)?;
        let tx_vq = Virtqueue::allocate_and_bind(base, 1)?;

        let mut mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
        if (negotiated & VIRTIO_NET_F_MAC_LO) != 0 {
            for (i, b) in mac.iter_mut().enumerate() {
                *b = mmio_read8(base, REG_CONFIG_BASE + i);
            }
        }

        let mut rx_bufs = [core::ptr::null_mut(); MAX_QUEUE_SIZE];
        for (i, slot) in rx_bufs.iter_mut().take(rx_vq.size).enumerate() {
            let buf = alloc_dma_zeroed(NET_BUF_SIZE, 16);
            *slot = buf;
            unsafe {
                (*rx_vq.desc.add(i)) = VirtqDesc {
                    addr: buf as usize as u64,
                    len: NET_BUF_SIZE as u32,
                    flags: DESC_F_WRITE,
                    next: 0,
                };
                (*rx_vq.avail).ring[i] = i as u16;
            }
        }
        unsafe {
            dma_barrier();
            write_volatile(&mut (*rx_vq.avail).idx, rx_vq.size as u16);
            dma_barrier();
        }

        let tx_buf = alloc_dma_zeroed(NET_BUF_SIZE, 16);
        finish_driver_ok(base);
        // RX バッファが投入済みであることをデバイスへ通知
        mmio_write32(base, REG_QUEUE_NOTIFY, 0);

        Ok(Self {
            base,
            rx_vq,
            tx_vq,
            rx_bufs,
            tx_buf,
            mac,
        })
    }

    pub fn mac_address(&self) -> [u8; 6] {
        self.mac
    }
}

pub struct VirtioRxToken {
    frame: Vec<u8>,
}

impl RxToken for VirtioRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.frame)
    }
}

pub struct VirtioTxToken<'a> {
    dev: &'a mut VirtioNet,
}

impl TxToken for VirtioTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let capped = len.min(MAX_ETH_FRAME_LEN);
        let mut temp = vec![0u8; capped];
        let result = f(&mut temp);

        unsafe {
            // 12-byte virtio_net_hdr_v1 をゼロ初期化
            core::ptr::write_bytes(self.dev.tx_buf, 0, NET_HDR_LEN);
            core::ptr::copy_nonoverlapping(
                temp.as_ptr(),
                self.dev.tx_buf.add(NET_HDR_LEN),
                capped,
            );

            (*self.dev.tx_vq.desc.add(0)) = VirtqDesc {
                addr: self.dev.tx_buf as usize as u64,
                len: (NET_HDR_LEN + capped) as u32,
                flags: 0,
                next: 0,
            };
            let avail_idx = read_volatile(&(*self.dev.tx_vq.avail).idx);
            (*self.dev.tx_vq.avail).ring[(avail_idx as usize) % self.dev.tx_vq.size] = 0;
            dma_barrier();
            write_volatile(&mut (*self.dev.tx_vq.avail).idx, avail_idx.wrapping_add(1));
            dma_barrier();
        }
        mmio_write32(self.dev.base, REG_QUEUE_NOTIFY, 1);

        // 完了は次の TxToken 発行前に確認する。
        result
    }
}

impl Device for VirtioNet {
    type RxToken<'a> = VirtioRxToken;
    type TxToken<'a> = VirtioTxToken<'a>;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        if !self.tx_vq.buffer_available(self.base) {
            return None;
        }
        dma_barrier();
        let used_idx = unsafe { read_volatile(&(*self.rx_vq.used).idx) };
        if used_idx == self.rx_vq.last_used_idx {
            return None;
        }

        let elem = unsafe {
            read_volatile(
                &(*self.rx_vq.used).ring[(self.rx_vq.last_used_idx as usize) % self.rx_vq.size],
            )
        };
        self.rx_vq.last_used_idx = self.rx_vq.last_used_idx.wrapping_add(1);
        ack_interrupts(self.base);

        let desc_idx = (elem.id as usize) % self.rx_vq.size;
        let total_len = elem.len as usize;

        let frame = if total_len > NET_HDR_LEN {
            let payload_len = (total_len - NET_HDR_LEN).min(MAX_ETH_FRAME_LEN);
            let mut v = vec![0u8; payload_len];
            unsafe {
                core::ptr::copy_nonoverlapping(
                    self.rx_bufs[desc_idx].add(NET_HDR_LEN),
                    v.as_mut_ptr(),
                    payload_len,
                );
            }
            Some(v)
        } else {
            None
        };

        // 使用済みRXディスクリプタを再び Avail リングへ返却する
        unsafe {
            let avail_idx = read_volatile(&(*self.rx_vq.avail).idx);
            (*self.rx_vq.avail).ring[(avail_idx as usize) % self.rx_vq.size] = desc_idx as u16;
            dma_barrier();
            write_volatile(&mut (*self.rx_vq.avail).idx, avail_idx.wrapping_add(1));
            dma_barrier();
        }
        mmio_write32(self.base, REG_QUEUE_NOTIFY, 0);

        frame.map(|f| (VirtioRxToken { frame: f }, VirtioTxToken { dev: self }))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        if !self.tx_vq.buffer_available(self.base) {
            return None;
        }
        Some(VirtioTxToken { dev: self })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.max_transmission_unit = 1500;
        caps.max_burst_size = Some(self.rx_vq.size);
        caps.medium = Medium::Ethernet;
        caps
    }
}
