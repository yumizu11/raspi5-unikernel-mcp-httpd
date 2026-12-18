//! ハードウェア真性乱数生成器（HW TRNG）でシードされる暗号論的擬似乱数生成器（CSPRNG）管理
//!
//! ベアメタル環境（`target_os = "none"`）では `getrandom` のカスタムバックエンドとして機能し、
//! ハードウェア乱数で初期化される前に乱数が要求された場合はフェイルセーフとしてエラーを返す（脆弱な鍵生成を防止）。

use kernel_os::sync::SpinMutex;
use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng};
use sha2::{Digest, Sha256};

use crate::hal::EntropySource;

static GLOBAL_CSPRNG: SpinMutex<Option<ChaCha20Rng>> = SpinMutex::new(None);

/// ハードウェア乱数源（`virtio-rng` や `BCM2712 RNG200`）から取得した256-bitエントロピーで初期化する
pub fn seed_global_csprng(hw_seed: [u8; 32]) {
    assert!(
        healthy_sample(&hw_seed),
        "Hardware RNG health check failed: degenerate seed"
    );

    let rng = ChaCha20Rng::from_seed(hw_seed);
    *GLOBAL_CSPRNG.lock() = Some(rng);
}

// 同じ 64 ビット値の連続や、前半と後半が同じ出力を検出する簡易検査。
fn healthy_sample(seed: &[u8; 32]) -> bool {
    seed[..16] != seed[16..]
        && seed
            .as_chunks::<8>()
            .0
            .windows(2)
            .all(|pair| pair[0] != pair[1])
}

const RESEED_INTERVAL_MS: u64 = 60 * 60 * 1000;

pub struct HardwareReseeder {
    last_attempt_ms: u64,
    last_digest: [u8; 32],
}

impl HardwareReseeder {
    pub fn initialize(seed: [u8; 32], now_ms: u64) -> Self {
        seed_global_csprng(seed);
        Self {
            last_attempt_ms: now_ms,
            last_digest: Sha256::digest(seed).into(),
        }
    }

    /// 読み取り失敗や異常値の場合は既存の状態を保持し、次の周期まで待つ。
    pub fn poll(&mut self, now_ms: u64, source: &mut impl EntropySource) {
        if now_ms.saturating_sub(self.last_attempt_ms) < RESEED_INTERVAL_MS {
            return;
        }
        self.last_attempt_ms = now_ms;
        let mut sample = [0u8; 32];
        if source.fill_entropy(&mut sample).is_err() {
            crate::kwarn!("Hardware RNG reseed skipped: read failed");
            return;
        }
        let digest: [u8; 32] = Sha256::digest(sample).into();
        if self.last_digest == digest {
            crate::kwarn!("Hardware RNG reseed skipped: repeated sample");
            return;
        }
        if !healthy_sample(&sample) {
            crate::kwarn!("Hardware RNG reseed skipped: degenerate sample");
            return;
        }
        self.last_digest = digest;
        mix_checked_entropy(&sample);
    }
}

/// ハードウェア乱数を既存の状態に混ぜ込む。縮退した入力は無視する。
pub fn mix_entropy(extra: &[u8; 32]) {
    if healthy_sample(extra) {
        mix_checked_entropy(extra);
    }
}

fn mix_checked_entropy(extra: &[u8; 32]) {
    let mut guard = GLOBAL_CSPRNG.lock();
    if let Some(rng) = guard.as_mut() {
        let mut combined = [0u8; 32];
        rng.fill_bytes(&mut combined);
        for (c, e) in combined.iter_mut().zip(extra.iter()) {
            *c ^= *e;
        }
        *guard = Some(ChaCha20Rng::from_seed(combined));
    } else {
        *guard = Some(ChaCha20Rng::from_seed(*extra));
    }
}

/// グローバルCSPRNGから暗号論的乱数を取得する（未シード時は `Err`）
pub fn fill_random_bytes(dest: &mut [u8]) -> Result<(), ()> {
    let mut guard = GLOBAL_CSPRNG.lock();
    match guard.as_mut() {
        Some(rng) => {
            rng.fill_bytes(dest);
            Ok(())
        }
        None => Err(()),
    }
}

#[cfg(target_os = "none")]
fn custom_getrandom(dest: &mut [u8]) -> Result<(), getrandom::Error> {
    use core::num::NonZeroU32;
    fill_random_bytes(dest)
        .map_err(|()| getrandom::Error::from(NonZeroU32::new(getrandom::Error::CUSTOM_START + 1).unwrap()))
}

#[cfg(target_os = "none")]
getrandom::register_custom_getrandom!(custom_getrandom);

#[cfg(test)]
mod tests {
    use super::*;

    struct Source([u8; 32], usize);
    impl EntropySource for Source {
        fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), ()> {
            self.1 += 1;
            dest.copy_from_slice(&self.0);
            Ok(())
        }
    }

    #[test]
    fn periodic_reseed_skips_repeated_and_degenerate_samples() {
        let seed = core::array::from_fn(|i| i as u8);
        let mut source = Source(seed, 0);
        let mut state = HardwareReseeder::initialize(seed, 0);
        let original = state.last_digest;
        state.poll(RESEED_INTERVAL_MS - 1, &mut source);
        assert_eq!(source.1, 0);
        state.poll(RESEED_INTERVAL_MS, &mut source);
        assert_eq!(state.last_digest, original);
        source.0.copy_within(0..8, 8);
        state.poll(2 * RESEED_INTERVAL_MS, &mut source);
        assert_eq!(state.last_digest, original);
        source.0 = seed.map(|b| b + 1);
        state.poll(3 * RESEED_INTERVAL_MS, &mut source);
        assert_ne!(state.last_digest, original);
        assert_eq!(source.1, 3);
        assert!(!healthy_sample(&[0; 32]));
    }
}
