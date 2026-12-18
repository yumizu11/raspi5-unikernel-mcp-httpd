//! QEMU AArch64 (`-M virt`) Generic PCIe ECAM (`0x40_1000_0000`) NVMe 検出・BAR0 マッピング
//!
//! `-device nvme,...` が接続されている場合は PCI Bus 0 を走査して BAR0 を `0x1000_0000` に割り当て、
//! 未接続の場合は `None` を返して VirtIO-Blk (microSD 相当) 単独モードへフォールバックさせる。

use core::ptr::{read_volatile, write_volatile};
use server_core::kinfo;

/// QEMU `virt` High PCIe ECAM ベースアドレス (`/pcie@10000000`: `0x40_1000_0000`)
pub const QEMU_PCIE_ECAM_BASE: usize = 0x40_1000_0000;
/// QEMU `virt` 32-bit PCIe MMIO ウィンドウ先頭 (`0x1000_0000 .. 0x3eff_ffff`)
pub const QEMU_PCIE_MMIO32_BASE: usize = 0x1000_0000;

const PCI_CLASS_STORAGE_NVME: u32 = 0x010802;

/// PCI Bus 0 (Slot 0..31, Func 0) を走査し、NVMe コントローラがあれば BAR0 を有効化して CPU アドレスを返す
pub fn probe_qemu_pcie_nvme_bar0() -> Option<usize> {
    for slot in 0..32usize {
        let cfg_base = QEMU_PCIE_ECAM_BASE + (slot << 15);
        let vendor_dev = unsafe { read_volatile(cfg_base as *const u32) };
        if vendor_dev == 0xFFFF_FFFF || vendor_dev == 0 {
            continue;
        }

        let class_rev = unsafe { read_volatile((cfg_base + 0x08) as *const u32) };
        if (class_rev >> 8) != PCI_CLASS_STORAGE_NVME {
            continue;
        }

        let vendor_id = (vendor_dev & 0xFFFF) as u16;
        let device_id = ((vendor_dev >> 16) & 0xFFFF) as u16;

        unsafe {
            // BAR 設定中は一旦 Memory / Bus Master を無効化
            write_volatile((cfg_base + 0x04) as *mut u32, 0);

            let orig_bar0 = read_volatile((cfg_base + 0x10) as *const u32);
            let is_64bit = ((orig_bar0 >> 1) & 0x3) == 0x2;
            write_volatile(
                (cfg_base + 0x10) as *mut u32,
                (QEMU_PCIE_MMIO32_BASE as u32) | (orig_bar0 & 0xF),
            );
            if is_64bit {
                write_volatile((cfg_base + 0x14) as *mut u32, 0);
            }

            // Memory Space (bit 1) + Bus Master (bit 2) 有効化
            write_volatile((cfg_base + 0x04) as *mut u32, 0x0006);
            let _ = read_volatile((cfg_base + 0x04) as *const u32);
        }

        kinfo!(
            "PCIe ECAM Bus 0 Slot {}: NVMe controller {:04x}:{:04x} mapped at BAR0=0x{:x}",
            slot,
            vendor_id,
            device_id,
            QEMU_PCIE_MMIO32_BASE
        );
        return Some(QEMU_PCIE_MMIO32_BASE);
    }

    None
}
