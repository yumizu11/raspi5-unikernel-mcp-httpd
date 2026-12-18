//! ブートストレージ（microSD）とデータ専用高速ストレージ（NVMe SSD）の自動選択・初回ブートストラップ機構
//!
//! ポリシー:
//! 1. NVMe SSD が接続されていなければ、microSD 上の A/B ストレージをそのままマウントして使用する。
//! 2. NVMe SSD が接続されており、すでに A/B ストレージとして初期化済みであれば、NVMe SSD をマウントする（microSD への書き込みゼロ）。
//! 3. NVMe SSD が接続されており未フォーマット（初回起動時）であれば、microSD 上の初期設定
//!    （固定IP・MCPトークンハッシュ・初期TLS証明書・初期ファイル群）を読み出して NVMe SSD を自動フォーマットし、
//!    以降は NVMe SSD 上で全 Web コンテンツと TLS 証明書を保管・運用する。

use crate::fs::{AtomicStore, FsError};
use crate::hal::{BlockDevice, BlockError};
use crate::kinfo;
use alloc::string::String;
use alloc::vec::Vec;

pub enum TieredBlockDevice<S: BlockDevice, N: BlockDevice> {
    MicroSd(S),
    Nvme(N),
}

impl<S: BlockDevice, N: BlockDevice> BlockDevice for TieredBlockDevice<S, N> {
    fn sector_count(&self) -> u64 {
        match self {
            Self::MicroSd(s) => s.sector_count(),
            Self::Nvme(n) => n.sector_count(),
        }
    }

    fn read_sectors(&mut self, start_sector: u64, buf: &mut [u8]) -> Result<(), BlockError> {
        match self {
            Self::MicroSd(s) => s.read_sectors(start_sector, buf),
            Self::Nvme(n) => n.read_sectors(start_sector, buf),
        }
    }

    fn write_sectors(&mut self, start_sector: u64, buf: &[u8]) -> Result<(), BlockError> {
        match self {
            Self::MicroSd(s) => s.write_sectors(start_sector, buf),
            Self::Nvme(n) => n.write_sectors(start_sector, buf),
        }
    }

    fn flush(&mut self) -> Result<(), BlockError> {
        match self {
            Self::MicroSd(s) => s.flush(),
            Self::Nvme(n) => n.flush(),
        }
    }
}

/// microSD ブートパーティションと任意接続の NVMe SSD からアクティブな `AtomicStore` を決定してマウントする
/// （NVMe 未初期化時は microSD から初期ネットワーク設定・TLS証明書・初期ファイル群を読み出して自動ブートストラップする）
pub fn mount_or_bootstrap_tiered_store<S: BlockDevice, N: BlockDevice>(
    sd_dev: S,
    sd_label: &str,
    nvme_opt: Option<(N, String)>,
) -> Result<AtomicStore<TieredBlockDevice<S, N>>, FsError> {
    let Some((mut nvme_dev, nvme_label)) = nvme_opt else {
        kinfo!(
            "No NVMe SSD attached; mounting A/B AtomicStore on {}",
            sd_label
        );
        let mut store = AtomicStore::mount(TieredBlockDevice::MicroSd(sd_dev))?;
        store.set_backend_name(sd_label);
        return Ok(store);
    };

    if AtomicStore::has_valid_super_header(&mut nvme_dev) {
        let mut store = AtomicStore::mount(TieredBlockDevice::Nvme(nvme_dev))?;
        store.set_backend_name(&nvme_label);
        kinfo!(
            "Mounted existing A/B AtomicStore on {}: slot={:?}, generation={}, files={} (microSD untouched)",
            nvme_label,
            store.active_slot(),
            store.generation(),
            store.file_count()
        );
        return Ok(store);
    }

    kinfo!(
        "Unformatted NVMe SSD detected ({}); bootstrapping initial config & web files from {}...",
        nvme_label,
        sd_label
    );
    let sd_store = AtomicStore::mount(sd_dev)?;
    let net_cfg = sd_store.network_config().clone();
    let tls_mat = sd_store.tls_material().clone();
    let initial_files: Vec<(String, Option<String>, Vec<u8>)> = sd_store
        .list_files()
        .map(|f| (f.path.clone(), Some(f.content_type.clone()), f.data.to_vec()))
        .collect();

    let mut formatted = AtomicStore::format(
        TieredBlockDevice::Nvme(nvme_dev),
        net_cfg,
        tls_mat,
        initial_files,
    )?;
    formatted.set_backend_name(&nvme_label);
    kinfo!(
        "NVMe SSD formatted and online ({}): {} initial file(s) provisioned",
        nvme_label,
        formatted.file_count()
    );
    Ok(formatted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::{MemBlockDevice, NetworkBootConfig, TlsMaterial};

    fn sample_sd_device() -> MemBlockDevice {
        let dev = MemBlockDevice::new_zeroed(256);
        let cfg = NetworkBootConfig {
            ipv4_addr: [192, 168, 0, 6],
            prefix_len: 24,
            gateway_ipv4: [192, 168, 0, 1],
            ntp_server_ipv4: [162, 159, 200, 1],
            mcp_token_sha256: [0x5A; 32],
        };
        let tls = TlsMaterial {
            cert_pem: b"SD_CERT_PEM".to_vec(),
            key_pem: b"SD_KEY_PEM".to_vec(),
        };
        let store = AtomicStore::format(
            dev,
            cfg,
            tls,
            vec![(
                "/index.html".into(),
                Some("text/html; charset=utf-8".into()),
                b"<h1>Boot from SD</h1>".to_vec(),
            )],
        )
        .unwrap();
        store.into_inner_device()
    }

    #[test]
    fn test_fallback_to_microsd_when_no_nvme() {
        let sd = sample_sd_device();
        let mut store =
            mount_or_bootstrap_tiered_store::<MemBlockDevice, MemBlockDevice>(sd, "microsd", None)
                .unwrap();

        assert_eq!(store.backend_name(), "microsd");
        assert_eq!(store.generation(), 1);
        assert_eq!(
            store.get_file("/").unwrap().data.as_ref(),
            b"<h1>Boot from SD</h1>"
        );

        store
            .put_file("/sd_only.txt", None, b"stored on sd".to_vec())
            .unwrap();
        assert_eq!(store.generation(), 2);

        let TieredBlockDevice::MicroSd(sd_after) = store.into_inner_device() else {
            panic!("expected MicroSd variant");
        };
        let remounted_sd = AtomicStore::mount(sd_after).unwrap();
        assert_eq!(remounted_sd.generation(), 2);
        assert!(remounted_sd.get_file("/sd_only.txt").is_ok());
    }

    #[test]
    fn test_bootstrap_unformatted_nvme_and_persist_across_reboot() {
        let sd_raw = sample_sd_device().into_bytes();
        let sd_first_boot = MemBlockDevice::from_bytes(sd_raw.clone());
        let blank_nvme = MemBlockDevice::new_zeroed(512);

        // 1. 初回起動: 未フォーマット NVMe が SD の初期設定を引き継いでフォーマットされる
        let mut store = mount_or_bootstrap_tiered_store(
            sd_first_boot,
            "microsd",
            Some((blank_nvme, "nvme (Samsung 980)".into())),
        )
        .unwrap();

        assert_eq!(store.backend_name(), "nvme (Samsung 980)");
        assert_eq!(store.network_config().ipv4_addr, [192, 168, 0, 6]);
        assert_eq!(store.tls_material().cert_pem, b"SD_CERT_PEM");
        assert_eq!(
            store.get_file("/").unwrap().data.as_ref(),
            b"<h1>Boot from SD</h1>"
        );

        // NVMe 上へ Web コンテンツを追加コミット (generation 1 -> 2)
        store
            .put_file("/app/main.js", None, b"console.log('nvme');".to_vec())
            .unwrap();
        assert_eq!(store.generation(), 2);

        let TieredBlockDevice::Nvme(nvme_after_first_boot) = store.into_inner_device() else {
            panic!("expected Nvme variant");
        };

        // 2. 2回目以降の再起動: 既存の初期状態のままの SD と、書き込み済み NVMe で起動 -> NVMe がそのままマウントされる
        let sd_second_boot = MemBlockDevice::from_bytes(sd_raw);
        let store2 = mount_or_bootstrap_tiered_store(
            sd_second_boot,
            "microsd",
            Some((nvme_after_first_boot, "nvme (Samsung 980)".into())),
        )
        .unwrap();

        assert_eq!(store2.backend_name(), "nvme (Samsung 980)");
        assert_eq!(store2.generation(), 2);
        assert_eq!(
            store2.get_file("/app/main.js").unwrap().data.as_ref(),
            b"console.log('nvme');"
        );
    }
}
