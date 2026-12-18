#![cfg_attr(target_arch = "aarch64", no_std)]
#![cfg_attr(target_arch = "aarch64", no_main)]

#[cfg(target_arch = "aarch64")]
extern crate alloc;

#[cfg(target_arch = "aarch64")]
mod boot;
#[cfg(target_arch = "aarch64")]
mod pcie_nvme;
#[cfg(target_arch = "aarch64")]
mod timer;
#[cfg(target_arch = "aarch64")]
mod uart;
#[cfg(target_arch = "aarch64")]
mod virtio;

#[cfg(target_arch = "aarch64")]
mod aarch64_app {
    use crate::pcie_nvme::{
        QEMU_PCIE_ECAM_BASE, QEMU_PCIE_MMIO32_BASE, probe_qemu_pcie_nvme_bar0,
    };
    use crate::timer::GenericTimerClock;
    use crate::virtio::{VirtioBlk, VirtioNet, VirtioRng};
    use crate::{boot, uart};
    use alloc::format;
    use core::future::Future;
    use core::pin::Pin;
    use core::task::{Context, Poll};
    use kernel_os::allocator::FreeListAllocator;
    use kernel_os::executor::CooperativeExecutor;
    use kernel_os::mmu::{
        BLOCK_SIZE_2M, MemoryAttr, MemoryRegion, PagePerm, PageTable, StaticPageTableBuilder,
        enable_mmu_el1,
    };
    use server_core::entropy::HardwareReseeder;
    use server_core::hal::{BlockDevice, Clock, EntropySource};
    use server_core::nvme::{NvmeBlockDevice, NvmeDmaRegion};
    use server_core::server::UnikernelServer;
    use server_core::storage::mount_or_bootstrap_tiered_store;
    use server_core::{kerror, kinfo, kwarn};

    #[unsafe(link_section = ".dma_uncached")]
    static mut NVME_DMA: NvmeDmaRegion = NvmeDmaRegion::zeroed();

    #[global_allocator]
    pub static KERNEL_HEAP: FreeListAllocator = FreeListAllocator::new();

    struct PageTableArena {
        root: PageTable,
        pool: [PageTable; 64],
    }

    static mut PAGE_TABLES: PageTableArena = PageTableArena {
        root: PageTable::zeroed(),
        pool: [const { PageTable::zeroed() }; 64],
    };

    unsafe extern "C" {
        static __text_start: u8;
        static __text_end: u8;
        static __rodata_start: u8;
        static __rodata_end: u8;
        static __data_start: u8;
        static __bss_end: u8;
        static __dma_start: u8;
        static __dma_end: u8;
        static __stack_bottom: u8;
        static __exception_stack_top: u8;
        static __heap_start: u8;
        static __heap_end: u8;
    }

    #[inline]
    fn sym_addr(sym: &u8) -> usize {
        sym as *const u8 as usize
    }

    unsafe fn init_mmu_with_wx() {
        let text_start = sym_addr(unsafe { &__text_start });
        let text_end = sym_addr(unsafe { &__text_end });
        let rodata_start = sym_addr(unsafe { &__rodata_start });
        let rodata_end = sym_addr(unsafe { &__rodata_end });
        let data_start = sym_addr(unsafe { &__data_start });
        let bss_end = sym_addr(unsafe { &__bss_end });
        let dma_start = sym_addr(unsafe { &__dma_start });
        let dma_end = sym_addr(unsafe { &__dma_end });
        let stack_bottom = sym_addr(unsafe { &__stack_bottom });
        let exception_stack_top = sym_addr(unsafe { &__exception_stack_top });
        let heap_start = sym_addr(unsafe { &__heap_start });
        let heap_end = sym_addr(unsafe { &__heap_end });

        let arena_ptr = &raw mut PAGE_TABLES;
        let mut builder =
            unsafe { StaticPageTableBuilder::new(&mut (*arena_ptr).root, &mut (*arena_ptr).pool) };

        // 1. QEMU MMIO ペリフェラル領域 (UART 0x0900_0000 .. VirtIO 0x0a01_0000): Device-nGnRnE + XN
        builder.map_identity_region(MemoryRegion {
            phys_start: 0x0900_0000,
            size: 0x0101_0000,
            attr: MemoryAttr::DeviceNGnRnE,
            perm: PagePerm::ReadWriteNoExec,
        });

        // 1b. QEMU Generic PCIe 32-bit MMIO BAR 領域 (`0x1000_0000`, 2MB) & ECAM 領域 (`0x40_1000_0000`, 2MB)
        builder.map_identity_region(MemoryRegion {
            phys_start: QEMU_PCIE_MMIO32_BASE,
            size: BLOCK_SIZE_2M,
            attr: MemoryAttr::DeviceNGnRnE,
            perm: PagePerm::ReadWriteNoExec,
        });
        builder.map_identity_region(MemoryRegion {
            phys_start: QEMU_PCIE_ECAM_BASE,
            size: BLOCK_SIZE_2M,
            attr: MemoryAttr::DeviceNGnRnE,
            perm: PagePerm::ReadWriteNoExec,
        });

        // 2. カーネル実行コード (.text): 読み取り専用・実行許可 (RX)
        builder.map_identity_region(MemoryRegion {
            phys_start: text_start,
            size: text_end - text_start,
            attr: MemoryAttr::NormalCacheable,
            perm: PagePerm::KernelExecOnly,
        });

        // 3. 定数領域 (.rodata): 読み取り専用・実行禁止 (RO + XN)
        builder.map_identity_region(MemoryRegion {
            phys_start: rodata_start,
            size: rodata_end - rodata_start,
            attr: MemoryAttr::NormalCacheable,
            perm: PagePerm::ReadOnlyNoExec,
        });

        // 4. データ・BSS領域 (.data + .bss): 読み書き可・実行禁止 (RW + XN)
        builder.map_identity_region(MemoryRegion {
            phys_start: data_start,
            size: bss_end - data_start,
            attr: MemoryAttr::NormalCacheable,
            perm: PagePerm::ReadWriteNoExec,
        });

        // 5. DMA用非キャッシュ領域 (.dma_uncached): Non-Cacheable + RW + XN
        builder.map_identity_region(MemoryRegion {
            phys_start: dma_start,
            size: dma_end - dma_start,
            attr: MemoryAttr::NormalNonCacheable,
            perm: PagePerm::ReadWriteNoExec,
        });

        // スタック下の 64 KiB は未マッピング。通常・例外用スタックを連続してマップする。

        // 6. カーネルスタック: RW + XN
        builder.map_identity_region(MemoryRegion {
            phys_start: stack_bottom,
            size: exception_stack_top - stack_bottom,
            attr: MemoryAttr::NormalCacheable,
            perm: PagePerm::ReadWriteNoExec,
        });

        // 7. ヒープ領域 (128MB): RW + XN
        builder.map_identity_region(MemoryRegion {
            phys_start: heap_start,
            size: heap_end - heap_start,
            attr: MemoryAttr::NormalCacheable,
            perm: PagePerm::ReadWriteNoExec,
        });

        unsafe {
            enable_mmu_el1(&(*arena_ptr).root);
        }
    }

    struct YieldNow(bool);
    impl Future for YieldNow {
        type Output = ();
        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
            if !self.0 {
                self.0 = true;
                cx.waker().wake_by_ref();
                Poll::Pending
            } else {
                Poll::Ready(())
            }
        }
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn rust_boot_entry() -> ! {
        uart::puts("[BOOT] Unikernel Bare-Metal HTTPS/MCP Server starting on QEMU AArch64...\n");

        unsafe {
            init_mmu_with_wx();
        }
        uart::puts("[BOOT] AArch64 MMU enabled with strict W^X + SCTLR_EL1.WXN protection.\n");

        let heap_start = sym_addr(unsafe { &__heap_start });
        let heap_end = sym_addr(unsafe { &__heap_end });
        unsafe {
            KERNEL_HEAP.init(heap_start, heap_end - heap_start);
        }

        server_core::log::set_console_sink(uart::puts);
        let stats = KERNEL_HEAP.stats();
        kinfo!(
            "Custom FreeListAllocator initialized: {} MiB usable",
            stats.total_bytes / (1024 * 1024)
        );

        #[cfg(feature = "boot-selftest")]
        {
            let clock = GenericTimerClock::new();
            kinfo!(
                "Boot self-test passed (uptime={} ms)! Powering off via PSCI.",
                clock.monotonic_ms()
            );
            boot::psci_system_off();
        }

        #[cfg(not(feature = "boot-selftest"))]
        run_production_loop()
    }

    #[cfg(not(feature = "boot-selftest"))]
    fn run_production_loop() -> ! {
        // 1. VirtIO-RNG からハードウェア真性乱数シードを注入
        let mut rng_dev = match VirtioRng::init() {
            Ok(d) => d,
            Err(e) => {
                kerror!("Failed to initialize VirtioRng: {}", e);
                boot::psci_system_off();
            }
        };
        let mut hw_seed = [0u8; 32];
        if rng_dev.fill_entropy(&mut hw_seed).is_err() {
            kerror!("Failed to read 256-bit entropy from VirtioRng");
            boot::psci_system_off();
        }
        let mut clock = GenericTimerClock::new();
        let mut reseeder = HardwareReseeder::initialize(hw_seed, clock.monotonic_ms());
        kinfo!("CSPRNG seeded with 256-bit hardware entropy from VirtIO-RNG");

        // 2. VirtIO-Blk (microSD ブート設定相当) と任意接続の PCIe NVMe SSD を検出し自動切替マウント
        let blk_dev = match VirtioBlk::init() {
            Ok(d) => d,
            Err(e) => {
                kerror!("Failed to initialize VirtioBlk: {}", e);
                boot::psci_system_off();
            }
        };
        kinfo!("VirtIO-Blk (boot/SD) online: {} sectors", blk_dev.sector_count());

        let nvme_opt = if let Some(bar0) = probe_qemu_pcie_nvme_bar0() {
            match unsafe { NvmeBlockDevice::init(bar0, &raw mut NVME_DMA, 0, &clock) } {
                Ok(nvme) => {
                    let (maj, min) = nvme.nvme_version();
                    let label = format!(
                        "nvme ({}, {} MiB, {}B LBA)",
                        nvme.model_name(),
                        nvme.capacity_mib(),
                        nvme.lba_size()
                    );
                    kinfo!("NVMe v{}.{} SSD initialized: {}", maj, min, label);
                    Some((nvme, label))
                }
                Err(e) => {
                    kwarn!("NVMe init failed ({}); falling back to VirtIO-Blk", e);
                    None
                }
            }
        } else {
            None
        };

        let store = match mount_or_bootstrap_tiered_store(blk_dev, "virtio-blk (sd)", nvme_opt) {
            Ok(s) => s,
            Err(e) => {
                kerror!("Failed to mount A/B AtomicStore: {:?}", e);
                boot::psci_system_off();
            }
        };
        kinfo!(
            "Active AtomicStore ready on [{}]: slot={:?}, generation={}, files={}",
            store.backend_name(),
            store.active_slot(),
            store.generation(),
            store.file_count()
        );

        // 3. VirtIO-Net と統合サーバーエンジンを初期化
        let mut net_dev = match VirtioNet::init() {
            Ok(d) => d,
            Err(e) => {
                kerror!("Failed to initialize VirtioNet: {}", e);
                boot::psci_system_off();
            }
        };
        let mac = net_dev.mac_address();
        kinfo!(
            "VirtIO-Net online: MAC={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
        );

        let mut server = match UnikernelServer::init(&mut net_dev, mac, store, clock.monotonic_ms())
        {
            Ok(s) => s,
            Err(e) => {
                kerror!("Failed to initialize TLS ServerConfig: {:?}", e);
                boot::psci_system_off();
            }
        };

        if let Some(port) = option_env!("QEMU_HTTPS_PORT").and_then(|s| s.parse().ok()) {
            server.set_redirect_endpoint(core::net::SocketAddrV4::new(
                core::net::Ipv4Addr::LOCALHOST,
                port,
            ));
        }

        // 4. 自前協調的タスクスケジューラ上でサーバーメインタスクを駆動
        let mut executor = CooperativeExecutor::new();
        executor.spawn(async move {
            loop {
                reseeder.poll(clock.monotonic_ms(), &mut rng_dev);
                server.poll_once(&mut net_dev, &mut clock, KERNEL_HEAP.stats());
                YieldNow(false).await;
            }
        });

        loop {
            executor.poll_once();
        }
    }

    struct UartPanicWriter;
    impl core::fmt::Write for UartPanicWriter {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            uart::puts(s);
            Ok(())
        }
    }

    #[panic_handler]
    fn panic(info: &core::panic::PanicInfo) -> ! {
        use core::fmt::Write;
        let mut w = UartPanicWriter;
        let _ = w.write_str("\n[KERNEL PANIC] ");
        if let Some(loc) = info.location() {
            let _ = write!(w, "{}:{}: ", loc.file(), loc.line());
        }
        let _ = writeln!(w, "{} -> rebooting via PSCI SYSTEM_RESET", info.message());
        boot::psci_system_reset()
    }
}

#[cfg(not(target_arch = "aarch64"))]
fn main() {}
