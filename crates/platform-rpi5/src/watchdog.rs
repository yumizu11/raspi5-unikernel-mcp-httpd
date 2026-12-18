//! BCM2712 ハードウェアウォッチドッグ (`brcm,bcm2712-pm` / `brcm,bcm2835-pm-wdt`, `0x10_7d20_0000`)
//!
//! H3対策:
//! - 稼働中は 15 秒タイムアウトでハードウェアウォッチドッグを有効化し、メインループおよび大規模ストレージ転送中に定期フィードする。
//! - `panic`（OOM 含む）や致命的 CPU 例外発生時は、診断ログ出力後にウォッチドッグ即時リセットを発火させてヘッドレス環境でも自動再起動・自律復旧させる。

use core::ptr::{read_volatile, write_volatile};

const ARM_PM_BASE: usize = 0x10_7d20_0000;
const PM_RSTC: usize = ARM_PM_BASE + 0x1C;
const PM_RSTS: usize = ARM_PM_BASE + 0x20;
const PM_WDOG: usize = ARM_PM_BASE + 0x24;

const PM_PASSWORD: u32 = 0x5A00_0000;
const PM_WDOG_TIME_MASK: u32 = 0x000F_FFFF;
const PM_RSTC_WRCFG_CLEAR: u32 = !0x0000_0030;
const PM_RSTC_WRCFG_FULL_RESET: u32 = 0x0000_0020;
const PM_RSTS_PART_CLEAR: u32 = !0x0000_0AAA;

/// ウォッチドッグ最大設定秒数 (`0x000f_ffff / 65536` ≒ 15秒)
pub const WATCHDOG_DEFAULT_SECS: u32 = 15;

/// ハードウェアウォッチドッグを指定秒数（最大15秒）で開始または延長（kick/feed）する
#[inline]
pub fn start_or_feed(timeout_secs: u32) {
    let clamped = timeout_secs.clamp(1, 15);
    let ticks = (clamped << 16) & PM_WDOG_TIME_MASK;
    unsafe {
        write_volatile(PM_WDOG as *mut u32, PM_PASSWORD | ticks);
        let cur_rstc = read_volatile(PM_RSTC as *const u32);
        write_volatile(
            PM_RSTC as *mut u32,
            PM_PASSWORD | (cur_rstc & PM_RSTC_WRCFG_CLEAR) | PM_RSTC_WRCFG_FULL_RESET,
        );
    }
}

/// パーティション 0（通常ブート）を指定してハードウェアウォッチドッグによる即時フルリセットを実行する
pub fn reboot_now() -> ! {
    unsafe {
        let cur_rsts = read_volatile(PM_RSTS as *const u32);
        write_volatile(
            PM_RSTS as *mut u32,
            PM_PASSWORD | (cur_rsts & PM_RSTS_PART_CLEAR),
        );
        // 約 150us (10 ticks @ 65.536kHz) でフルリセット発火
        write_volatile(PM_WDOG as *mut u32, PM_PASSWORD | 10);
        let cur_rstc = read_volatile(PM_RSTC as *const u32);
        write_volatile(
            PM_RSTC as *mut u32,
            PM_PASSWORD | (cur_rstc & PM_RSTC_WRCFG_CLEAR) | PM_RSTC_WRCFG_FULL_RESET,
        );
    }
    loop {
        core::hint::spin_loop();
    }
}
