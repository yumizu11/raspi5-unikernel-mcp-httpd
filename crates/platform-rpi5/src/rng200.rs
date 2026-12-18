//! BCM2712 ハードウェア真性乱数生成器 (`RNG200`, `0x10_7d20_8000`) ドライバ

use core::ptr::{read_volatile, write_volatile};
use server_core::hal::EntropySource;

const RNG200_BASE: usize = 0x10_7d20_8000;
const RNG_CTRL: usize = RNG200_BASE + 0x00;
const RNG_TOTAL_BIT_COUNT: usize = RNG200_BASE + 0x0C;
const RNG_TOTAL_BIT_COUNT_THRESHOLD: usize = RNG200_BASE + 0x10;
const RNG_FIFO_DATA: usize = RNG200_BASE + 0x20;
const RNG_FIFO_COUNT: usize = RNG200_BASE + 0x24;

const RNG_RBGEN_MASK: u32 = 0x0000_1FFF;
const RNG_RBGEN_ENABLE: u32 = 0x0000_0001;
const RNG_WARMUP_BITS: u32 = 0x0004_0000;

pub struct Bcm2712Rng200;

impl Bcm2712Rng200 {
    pub fn init() -> Result<Self, &'static str> {
        unsafe {
            // ウォームアップ期間（初期エントロピー安定待ち）を設定して RBGEN を有効化
            write_volatile(RNG_TOTAL_BIT_COUNT_THRESHOLD as *mut u32, RNG_WARMUP_BITS);
            let ctrl = read_volatile(RNG_CTRL as *const u32);
            write_volatile(
                RNG_CTRL as *mut u32,
                (ctrl & !RNG_RBGEN_MASK) | RNG_RBGEN_ENABLE,
            );

            let mut spins = 0u32;
            while read_volatile(RNG_TOTAL_BIT_COUNT as *const u32) <= 16 {
                spins += 1;
                if spins > 20_000_000 {
                    return Err("BCM2712 RNG200 warmup timeout");
                }
                core::hint::spin_loop();
            }
        }
        Ok(Self)
    }

    fn read_u32(&mut self) -> Result<u32, ()> {
        unsafe {
            let mut spins = 0u32;
            while (read_volatile(RNG_FIFO_COUNT as *const u32) & 0xFF) == 0 {
                spins += 1;
                if spins > 20_000_000 {
                    return Err(());
                }
                core::hint::spin_loop();
            }
            Ok(read_volatile(RNG_FIFO_DATA as *const u32))
        }
    }
}

impl EntropySource for Bcm2712Rng200 {
    fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), ()> {
        for chunk in dest.chunks_mut(4) {
            let word = self.read_u32()?;
            let bytes = word.to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        Ok(())
    }
}
