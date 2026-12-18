#![cfg_attr(target_arch = "aarch64", no_std)]
#![cfg_attr(target_arch = "aarch64", no_main)]

#[cfg(target_arch = "aarch64")]
extern crate alloc;

#[cfg(target_arch = "aarch64")]
mod boot;
#[cfg(any(target_arch = "aarch64", test))]
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
mod fb_console;
#[cfg(target_arch = "aarch64")]
mod pcie_ext;
#[cfg(target_arch = "aarch64")]
mod rng200;
#[cfg(target_arch = "aarch64")]
mod rp1_gem;
#[cfg(target_arch = "aarch64")]
mod sdhci;
#[cfg(target_arch = "aarch64")]
mod timer;
#[cfg(target_arch = "aarch64")]
mod watchdog;

#[cfg(target_arch = "aarch64")]
mod rpi5_app {
    use crate::boot::{blink_status_code, delay_cycles, set_act_led};
    use crate::fb_console::{console_puts, console_try_puts, init_hdmi_console};
    use crate::pcie_ext::{PCIE_EXT_CPU_MEM_BASE, probe_external_nvme_bar0};
    use crate::rng200::Bcm2712Rng200;
    use crate::rp1_gem::Rp1CadenceGem;
    use crate::sdhci::{Bcm2712Sdhci, MbrPartitionSlice};
    use crate::timer::Rpi5TimerClock;
    use crate::watchdog;
    use alloc::format;
    use core::fmt::Write as FmtWrite;
    use core::future::Future;
    use core::pin::Pin;
    use core::task::{Context, Poll};
    use kernel_os::allocator::FreeListAllocator;
    use kernel_os::executor::CooperativeExecutor;
    use kernel_os::mmu::{
        BLOCK_SIZE_1G, MemoryAttr, MemoryRegion, PAGE_SIZE_4K, PagePerm, PageTable,
        StaticPageTableBuilder, enable_mmu_el1,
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

    struct Rpi5PageTableArena {
        root: PageTable,
        pool: [PageTable; 96],
    }

    static mut PAGE_TABLES: Rpi5PageTableArena = Rpi5PageTableArena {
        root: PageTable::zeroed(),
        pool: [const { PageTable::zeroed() }; 96],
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

    unsafe fn init_rpi5_mmu_with_wx() {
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

        // 0. ブートローダ予約/DTB低位領域 (0x0000_1000 .. text_start) を RO + XN でマップ (NULLページ 0x0 は未マップ維持!)
        if text_start > PAGE_SIZE_4K {
            builder.map_identity_region(MemoryRegion {
                phys_start: PAGE_SIZE_4K,
                size: text_start - PAGE_SIZE_4K,
                attr: MemoryAttr::NormalCacheable,
                perm: PagePerm::ReadOnlyNoExec,
            });
        }

        // 1. カーネル実行コード (.text): 厳格な RX
        builder.map_identity_region(MemoryRegion {
            phys_start: text_start,
            size: text_end - text_start,
            attr: MemoryAttr::NormalCacheable,
            perm: PagePerm::KernelExecOnly,
        });

        // 2. 定数 (.rodata): RO + XN
        builder.map_identity_region(MemoryRegion {
            phys_start: rodata_start,
            size: rodata_end - rodata_start,
            attr: MemoryAttr::NormalCacheable,
            perm: PagePerm::ReadOnlyNoExec,
        });

        // 3. データ & BSS: RW + XN
        builder.map_identity_region(MemoryRegion {
            phys_start: data_start,
            size: bss_end - data_start,
            attr: MemoryAttr::NormalCacheable,
            perm: PagePerm::ReadWriteNoExec,
        });

        // 4. RP1 / Mailbox DMA 非キャッシュ領域: NormalNonCacheable + RW + XN
        builder.map_identity_region(MemoryRegion {
            phys_start: dma_start,
            size: dma_end - dma_start,
            attr: MemoryAttr::NormalNonCacheable,
            perm: PagePerm::ReadWriteNoExec,
        });

        // スタック下の 64 KiB は未マッピング。通常・例外用スタックを連続してマップする。

        // 5. カーネルスタック & ヒープ (256MB): RW + XN
        builder.map_identity_region(MemoryRegion {
            phys_start: stack_bottom,
            size: exception_stack_top - stack_bottom,
            attr: MemoryAttr::NormalCacheable,
            perm: PagePerm::ReadWriteNoExec,
        });
        builder.map_identity_region(MemoryRegion {
            phys_start: heap_start,
            size: heap_end - heap_start,
            attr: MemoryAttr::NormalCacheable,
            perm: PagePerm::ReadWriteNoExec,
        });

        // 6. VideoCore が低位 1GB の上方に割り当てる HDMI フレームバッファ領域 (heap_end .. 1GB) を
        //    Non-Cacheable + RW + XN でマップ（実行不可を維持したまま任意の解像度FBに安全描画）
        let fb_region_start = (heap_end + PAGE_SIZE_4K - 1) & !(PAGE_SIZE_4K - 1);
        if fb_region_start < BLOCK_SIZE_1G {
            builder.map_identity_region(MemoryRegion {
                phys_start: fb_region_start,
                size: BLOCK_SIZE_1G - fb_region_start,
                attr: MemoryAttr::NormalNonCacheable,
                perm: PagePerm::ReadWriteNoExec,
            });
        }

        // 7. BCM2712 SoC 内部ペリフェラル空間 (SDHCI 0x10_00ff_f000, PCIe RC, Mailbox, RNG200, GPIO):
        //    0x10_0000_0000 .. 0x10_8000_0000 (2GB) -> Device-nGnRnE + XN
        builder.map_identity_region(MemoryRegion {
            phys_start: 0x10_0000_0000,
            size: 2 * BLOCK_SIZE_1G,
            attr: MemoryAttr::DeviceNGnRnE,
            perm: PagePerm::ReadWriteNoExec,
        });

        // 8. 外部 PCIe x1 Outbound BAR 空間 (M.2 NVMe SSD `0x1B_8000_0000`, 2GB) -> Device-nGnRnE + XN
        builder.map_identity_region(MemoryRegion {
            phys_start: PCIE_EXT_CPU_MEM_BASE,
            size: 2 * BLOCK_SIZE_1G,
            attr: MemoryAttr::DeviceNGnRnE,
            perm: PagePerm::ReadWriteNoExec,
        });

        // 9. RP1 Southbridge PCIe BAR 空間 (Cadence GEM Ethernet 0x1f_0010_0000):
        //    0x1f_0000_0000 .. 0x1f_4000_0000 (1GB) -> Device-nGnRnE + XN
        builder.map_identity_region(MemoryRegion {
            phys_start: 0x1f_0000_0000,
            size: BLOCK_SIZE_1G,
            attr: MemoryAttr::DeviceNGnRnE,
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
    pub extern "C" fn rpi5_rust_entry(dtb_phys_addr: usize) -> ! {
        // MMU と W^X 保護を有効化
        unsafe {
            init_rpi5_mmu_with_wx();
        }
        // 画面初期化前の初期生存確認として ACT LED を2回パルス
        blink_status_code(2);

        // HDMI コンソール初期化（DTB simple-framebuffer -> Mailbox -> ヘッドレス自動切替）
        // ※ DTB がヒープ領域内に配置されていた場合にも破壊前に読めるよう KERNEL_HEAP.init より前に解析する
        let heap_end = sym_addr(unsafe { &__heap_end });
        let hdmi_ok = init_hdmi_console(dtb_phys_addr, heap_end);

        let heap_start = sym_addr(unsafe { &__heap_start });
        unsafe {
            KERNEL_HEAP.init(heap_start, heap_end - heap_start);
        }

        if hdmi_ok {
            server_core::log::set_console_sink(console_puts);
        }

        kinfo!(
            "Raspberry Pi 5 Bare-Metal HTTPS/MCP Server booted (DTB=0x{:x}, HDMI={})",
            dtb_phys_addr,
            hdmi_ok
        );
        kinfo!(
            "MMU W^X active; Custom Heap={} MiB",
            KERNEL_HEAP.stats().total_bytes / (1024 * 1024)
        );

        let mut clock = Rpi5TimerClock::new();

        // 1. BCM2712 RNG200 真性乱数生成器で CSPRNG シード
        let mut rng = match Bcm2712Rng200::init() {
            Ok(r) => r,
            Err(e) => halt_with_error(e, 4),
        };
        let mut seed = [0u8; 32];
        if rng.fill_entropy(&mut seed).is_err() {
            halt_with_error("RNG200 entropy read failed", 4);
        }
        let mut reseeder = HardwareReseeder::initialize(seed, clock.monotonic_ms());
        kinfo!("BCM2712 RNG200 hardware entropy seeded (256-bit)");

        // 2. microSD SDHCI (ブート設定パーティション) と任意接続の外部 PCIe NVMe SSD の検出・自動選択マウント
        let sdhci = match Bcm2712Sdhci::init(&clock) {
            Ok(s) => s,
            Err(e) => halt_with_error(e, 5),
        };
        let kvs_part = match MbrPartitionSlice::open_ab_kvs_partition(sdhci) {
            Ok(p) => p,
            Err(e) => halt_with_error(e, 6),
        };
        kinfo!(
            "microSD A/B KVS partition detected: {} sectors",
            kvs_part.sector_count()
        );

        let nvme_opt = if let Some((bar0_cpu, dma_offset)) = probe_external_nvme_bar0(&clock) {
            match unsafe { NvmeBlockDevice::init(bar0_cpu, &raw mut NVME_DMA, dma_offset, &clock) }
            {
                Ok(nvme) => {
                    let (maj, min) = nvme.nvme_version();
                    let label = format!(
                        "nvme ({}, {} MiB, {}B LBA)",
                        nvme.model_name(),
                        nvme.capacity_mib(),
                        nvme.lba_size()
                    );
                    kinfo!(
                        "NVMe v{}.{} SSD initialized: {}",
                        maj,
                        min,
                        label
                    );
                    Some((nvme, label))
                }
                Err(e) => {
                    kwarn!(
                        "NVMe controller init failed ({}); falling back to microSD",
                        e
                    );
                    None
                }
            }
        } else {
            None
        };

        let store = match mount_or_bootstrap_tiered_store(kvs_part, "microsd", nvme_opt) {
            Ok(st) => st,
            Err(_) => halt_with_error("Failed to mount A/B AtomicStore (NVMe/microSD)", 6),
        };
        kinfo!(
            "Active AtomicStore ready on [{}]: slot={:?}, generation={}, files={}",
            store.backend_name(),
            store.active_slot(),
            store.generation(),
            store.file_count()
        );

        // 3. RP1 Cadence GEM 有線LAN初期化
        let mut net_dev = match Rp1CadenceGem::init(&clock, dtb_phys_addr) {
            Ok(n) => n,
            Err(e) => halt_with_error(e, 7),
        };
        let mac = net_dev.mac_address();
        kinfo!(
            "RP1 Cadence GEM Ethernet ready: MAC={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
        );

        let mut server = match UnikernelServer::init(&mut net_dev, mac, store, clock.monotonic_ms())
        {
            Ok(s) => s,
            Err(_) => halt_with_error("TLS ServerConfig initialization failed", 8),
        };

        // 正常稼働状態として ACT LED を点灯し、BCM2712 ハードウェアウォッチドッグ (15秒) を有効化
        set_act_led(true);
        watchdog::start_or_feed(watchdog::WATCHDOG_DEFAULT_SECS);
        kinfo!(
            "=== Server ONLINE: Listening on TCP 80 & TCP 443 (BCM2712 Hardware Watchdog={}s armed) ===",
            watchdog::WATCHDOG_DEFAULT_SECS
        );
        server_core::log::clear_console_sink();

        let mut executor = CooperativeExecutor::new();
        executor.spawn(async move {
            let mut last_wdog_feed_ms = 0u64;
            loop {
                let now_ms = clock.monotonic_ms();
                if now_ms.saturating_sub(last_wdog_feed_ms) >= 1_000 {
                    watchdog::start_or_feed(watchdog::WATCHDOG_DEFAULT_SECS);
                    last_wdog_feed_ms = now_ms;
                }
                reseeder.poll(now_ms, &mut rng);
                server.poll_once(&mut net_dev, &mut clock, KERNEL_HEAP.stats());
                YieldNow(false).await;
            }
        });

        loop {
            executor.poll_once();
        }
    }

    fn halt_with_error(msg: &str, blink_count: usize) -> ! {
        kerror!("BOOT HALT (auto-rebooting after diagnostic pulses): {}", msg);
        for _ in 0..5 {
            blink_status_code(blink_count);
            delay_cycles(25_000_000);
        }
        watchdog::reboot_now();
    }

    struct TryConsoleWriter;
    impl FmtWrite for TryConsoleWriter {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            console_try_puts(s);
            Ok(())
        }
    }

    #[panic_handler]
    fn panic(info: &core::panic::PanicInfo) -> ! {
        let mut w = TryConsoleWriter;
        let _ = w.write_str("\n[RPI5 KERNEL PANIC] ");
        if let Some(loc) = info.location() {
            let _ = write!(w, "{}:{}: ", loc.file(), loc.line());
        }
        let _ = writeln!(w, "{}", info.message());
        let _ = w.write_str("[RPI5 KERNEL PANIC] Triggering BCM2712 watchdog reboot...\n");

        for _ in 0..3 {
            blink_status_code(10);
            delay_cycles(15_000_000);
        }
        watchdog::reboot_now();
    }
}

#[cfg(not(target_arch = "aarch64"))]
fn main() {}
