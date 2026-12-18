//! Raspberry Pi 5 (Cortex-A76 54MHz Generic Timer) システムクロック

use core::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use server_core::hal::Clock;

pub struct Rpi5TimerClock {
    boot_counter: u64,
    freq_hz: u64,
    synced: AtomicBool,
    unix_offset_secs: AtomicI64,
}

impl Rpi5TimerClock {
    pub fn new() -> Self {
        let freq_hz = read_cntfrq_el0().max(1);
        let boot_counter = read_cntpct_el0();
        Self {
            boot_counter,
            freq_hz,
            synced: AtomicBool::new(false),
            unix_offset_secs: AtomicI64::new(0),
        }
    }

    pub fn delay_us(&self, us: u64) {
        let start = read_cntpct_el0();
        let wait_ticks = ((us as u128 * self.freq_hz as u128) / 1_000_000u128).max(1) as u64;
        while read_cntpct_el0().wrapping_sub(start) < wait_ticks {
            core::hint::spin_loop();
        }
    }
}

impl Clock for Rpi5TimerClock {
    fn monotonic_ms(&self) -> u64 {
        let elapsed_ticks = read_cntpct_el0().wrapping_sub(self.boot_counter);
        ((elapsed_ticks as u128 * 1_000u128) / (self.freq_hz as u128)) as u64
    }

    fn wall_clock_unix_secs(&self) -> Option<u64> {
        if !self.synced.load(Ordering::Acquire) {
            return None;
        }
        let mono_secs = (self.monotonic_ms() / 1_000) as i64;
        let offset = self.unix_offset_secs.load(Ordering::Acquire);
        let unix = mono_secs.saturating_add(offset);
        if unix >= 0 { Some(unix as u64) } else { None }
    }

    fn set_wall_clock_unix_secs(&mut self, unix_secs: u64) {
        let mono_secs = (self.monotonic_ms() / 1_000) as i64;
        let offset = (unix_secs as i64).saturating_sub(mono_secs);
        self.unix_offset_secs.store(offset, Ordering::Release);
        self.synced.store(true, Ordering::Release);
    }
}

#[inline]
fn read_cntfrq_el0() -> u64 {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let v: u64;
        core::arch::asm!("mrs {}, cntfrq_el0", out(reg) v, options(nomem, nostack));
        v
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        54_000_000
    }
}

#[inline]
fn read_cntpct_el0() -> u64 {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let v: u64;
        core::arch::asm!("isb", "mrs {}, cntpct_el0", out(reg) v, options(nomem, nostack));
        v
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        0
    }
}
