//! A/Bスロット切り替え型・SHA-256検証付きクラッシュセーフKVS & オンメモリ静的ファイルストア
//!
//! - Sector 0: `SuperHeader`（固定ネットワーク設定 + MCPトークンのSHA-256ハッシュ）
//! - Slot A / Slot B: 世代番号（`generation`）と全体SHA-256付きの不変スナップショット領域
//! - 更新時は非アクティブ側スロットのデータ領域を先に書き込んでフラッシュし、
//!   最後に1セクタの `SlotHeader` を書き込んでコミットするため、電源断でも破損しない。

use crate::hal::{BlockDevice, BlockError, SECTOR_SIZE};
use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use sha2::{Digest, Sha256};

const SUPER_MAGIC: &[u8; 8] = b"UMCPFS01";
const SUPER_VERSION: u32 = 1;
const SLOT_MAGIC: &[u8; 8] = b"UMCPSLOT";

/// 単一ファイルの最大サイズ上限 (4 MiB)
pub const MAX_SINGLE_FILE_BYTES: usize = 4 * 1024 * 1024;
/// 大容量 NVMe SSD 接続時における1スロットあたりの最大割り当てセクタ数 (512 MiB = 1,048,576 セクタ)
pub const MAX_SLOT_SECTORS: u64 = (512 * 1024 * 1024) / (SECTOR_SIZE as u64);
/// 格納可能な最大ファイル数
pub const MAX_FILE_COUNT: usize = 512;
/// パス文字列の最大バイト長
pub const MAX_PATH_LEN: usize = 256;
/// `Content-Type` メディアタイプ文字列の最大バイト長 (M1対策)
pub const MAX_CONTENT_TYPE_LEN: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkBootConfig {
    pub ipv4_addr: [u8; 4],
    pub prefix_len: u8,
    pub gateway_ipv4: [u8; 4],
    pub ntp_server_ipv4: [u8; 4],
    pub mcp_token_sha256: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredFile {
    pub path: String,
    pub content_type: String,
    pub sha256: [u8; 32],
    /// 複数接続への同時配信時に4MiBコピーを発生させないゼロコピー共有バッファ (M2対策)
    pub data: Arc<[u8]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsMaterial {
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveSlot {
    SlotA,
    SlotB,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsError {
    Block(BlockError),
    CorruptedSuperHeader,
    NoValidSlotFound,
    InvalidPath,
    InvalidContentType,
    FileTooLarge,
    TooManyFiles,
    StorageFull,
    NotFound,
    CorruptedPayload,
}

impl From<BlockError> for FsError {
    fn from(e: BlockError) -> Self {
        Self::Block(e)
    }
}

#[derive(Debug, Clone)]
struct SuperLayout {
    slot_a_start: u64,
    slot_b_start: u64,
    slot_sectors: u64,
    net_cfg: NetworkBootConfig,
}

/// HTTP のパスだけを一度デコードする。MCP と永続ストレージのパスは UTF-8 のファイル名。
fn decode_url_path(raw: &str) -> Result<String, FsError> {
    if raw.len() > MAX_PATH_LEN * 3 {
        return Err(FsError::InvalidPath);
    }
    let mut decoded = Vec::with_capacity(raw.len());
    let mut bytes = raw.bytes();
    while let Some(b) = bytes.next() {
        if b != b'%' {
            decoded.push(b);
            continue;
        }
        let mut hex = || {
            bytes
                .next()
                .and_then(|c| (c as char).to_digit(16))
                .ok_or(FsError::InvalidPath)
        };
        let value = (hex()? * 16 + hex()?) as u8;
        if value == b'/' {
            return Err(FsError::InvalidPath);
        }
        decoded.push(value);
    }
    String::from_utf8(decoded).map_err(|_| FsError::InvalidPath)
}

/// 配置・復元・配信で共通のパス検証と正規化。
pub fn normalize_and_validate_web_path(raw: &str) -> Result<String, FsError> {
    if raw.is_empty() || raw.len() > MAX_PATH_LEN {
        return Err(FsError::InvalidPath);
    }
    if !raw.starts_with('/') {
        return Err(FsError::InvalidPath);
    }
    if raw
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || b == b'\\' || b == b'?' || b == b'#')
    {
        return Err(FsError::InvalidPath);
    }

    // URLエンコードされた `..` (%2e / %2E) やスラッシュ (%2f) も拒否
    let lower = raw.to_ascii_lowercase();
    if lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%00")
    {
        return Err(FsError::InvalidPath);
    }

    let mut normalized = raw.to_string();
    if raw.ends_with('/') {
        normalized.push_str("index.html");
    }
    if normalized.len() > MAX_PATH_LEN {
        return Err(FsError::InvalidPath);
    }

    for (i, seg) in normalized[1..].split('/').enumerate() {
        if matches!(seg, "" | "." | "..")
            || (i == 0 && (seg.eq_ignore_ascii_case("_mcp") || seg.eq_ignore_ascii_case("mcp")))
        {
            return Err(FsError::InvalidPath);
        }
    }
    Ok(normalized)
}

/// RFC 9110 Section 8.3 `media-type` (`type "/" subtype *( OWS ";" OWS parameter )`) に従い
/// `Content-Type` を厳格検証する（HTTPレスポンス分割・制御文字・長さ溢れを完全拒否: M1対策）
pub fn validate_and_normalize_content_type(raw: &str) -> Result<String, FsError> {
    let trimmed = raw.trim_matches([' ', '\t']);
    if trimmed.is_empty() || trimmed.len() > MAX_CONTENT_TYPE_LEN {
        return Err(FsError::InvalidContentType);
    }
    if trimmed.bytes().any(|b| !(0x20..=0x7E).contains(&b)) {
        return Err(FsError::InvalidContentType);
    }

    let mut segments = trimmed.split(';');
    let main_type = segments
        .next()
        .map(|s| s.trim_matches(' '))
        .ok_or(FsError::InvalidContentType)?;
    let (type_tok, sub_tok) = main_type
        .split_once('/')
        .ok_or(FsError::InvalidContentType)?;
    if !is_mime_token(type_tok) || !is_mime_token(sub_tok) {
        return Err(FsError::InvalidContentType);
    }

    for param in segments {
        let p = param.trim_matches(' ');
        if p.is_empty() {
            return Err(FsError::InvalidContentType);
        }
        let (pname, pval) = p.split_once('=').ok_or(FsError::InvalidContentType)?;
        let pname = pname.trim_matches(' ');
        let pval = pval.trim_matches(' ');
        if !is_mime_token(pname) || pval.is_empty() {
            return Err(FsError::InvalidContentType);
        }
        if pval.starts_with('"') {
            if pval.len() < 2 || !pval.ends_with('"') {
                return Err(FsError::InvalidContentType);
            }
            let inner = &pval[1..pval.len() - 1];
            if inner.contains('"') || inner.contains('\\') {
                return Err(FsError::InvalidContentType);
            }
        } else if !is_mime_token(pval) {
            return Err(FsError::InvalidContentType);
        }
    }

    Ok(trimmed.to_string())
}

fn is_mime_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^'
                        | b'_' | b'`' | b'|' | b'~'
                )
        })
}

/// 拡張子からデフォルトの `Content-Type` を推定する
pub fn guess_content_type(path: &str) -> &'static str {
    let ext = path.rsplit('.').next().unwrap_or("");
    if ext.eq_ignore_ascii_case("html") || ext.eq_ignore_ascii_case("htm") {
        "text/html; charset=utf-8"
    } else if ext.eq_ignore_ascii_case("css") {
        "text/css; charset=utf-8"
    } else if ext.eq_ignore_ascii_case("js") || ext.eq_ignore_ascii_case("mjs") {
        "application/javascript; charset=utf-8"
    } else if ext.eq_ignore_ascii_case("json") {
        "application/json; charset=utf-8"
    } else if ext.eq_ignore_ascii_case("svg") {
        "image/svg+xml"
    } else if ext.eq_ignore_ascii_case("png") {
        "image/png"
    } else if ext.eq_ignore_ascii_case("jpg") || ext.eq_ignore_ascii_case("jpeg") {
        "image/jpeg"
    } else if ext.eq_ignore_ascii_case("webp") {
        "image/webp"
    } else if ext.eq_ignore_ascii_case("ico") {
        "image/x-icon"
    } else if ext.eq_ignore_ascii_case("wasm") {
        "application/wasm"
    } else if ext.eq_ignore_ascii_case("txt") {
        "text/plain; charset=utf-8"
    } else {
        "application/octet-stream"
    }
}

pub struct AtomicStore<B: BlockDevice> {
    block_dev: B,
    layout: SuperLayout,
    active_slot: ActiveSlot,
    generation: u64,
    tls: TlsMaterial,
    files: BTreeMap<String, StoredFile>,
    backend_name: String,
}

impl<B: BlockDevice> AtomicStore<B> {
    /// 新しいブロックデバイスを A/B KVS としてフォーマットし、初期状態（Slot A, generation=1）を作成する
    pub fn format(
        mut block_dev: B,
        net_cfg: NetworkBootConfig,
        initial_tls: TlsMaterial,
        initial_files: Vec<(String, Option<String>, Vec<u8>)>,
    ) -> Result<Self, FsError> {
        let total_sectors = block_dev.sector_count();
        // Sector 0..16: 予約/SuperHeader, 残りを2等分して Slot A と Slot B に割り当て
        if total_sectors < 64 {
            return Err(FsError::StorageFull);
        }
        let usable = total_sectors - 16;
        let slot_sectors = (usable / 2).min(MAX_SLOT_SECTORS);
        let slot_a_start = 16;
        let slot_b_start = slot_a_start + slot_sectors;

        let layout = SuperLayout {
            slot_a_start,
            slot_b_start,
            slot_sectors,
            net_cfg,
        };

        // SuperHeader を Sector 0 に書き込み
        let super_sec = encode_super_header(&layout);
        block_dev.write_sectors(0, &super_sec)?;

        // Slot B のヘッダをゼロクリアして無効化
        let zero_sec = [0u8; SECTOR_SIZE];
        block_dev.write_sectors(slot_b_start, &zero_sec)?;

        let mut files_map = BTreeMap::new();
        for (raw_path, mime_opt, data) in initial_files {
            let path = normalize_and_validate_web_path(&raw_path)?;
            if data.len() > MAX_SINGLE_FILE_BYTES {
                return Err(FsError::FileTooLarge);
            }
            let content_type = match mime_opt {
                Some(ct) => validate_and_normalize_content_type(&ct)?,
                None => guess_content_type(&path).to_string(),
            };
            let sha256: [u8; 32] = Sha256::digest(&data).into();
            files_map.insert(
                path.clone(),
                StoredFile {
                    path,
                    content_type,
                    sha256,
                    data: Arc::from(data),
                },
            );
        }

        let mut store = Self {
            block_dev,
            layout,
            active_slot: ActiveSlot::SlotB, // 初回 commit_snapshot が Slot A に書くように設定
            generation: 0,
            tls: initial_tls,
            files: files_map,
            backend_name: "default".to_string(),
        };
        store.commit_snapshot()?;
        Ok(store)
    }

    /// フォーマット済みのブロックデバイスをマウントし、Slot A / Slot B のうち最新かつ正常な方をロードする
    pub fn mount(mut block_dev: B) -> Result<Self, FsError> {
        let mut super_sec = [0u8; SECTOR_SIZE];
        block_dev.read_sectors(0, &mut super_sec)?;
        let layout = decode_super_header(&super_sec)?;

        let slot_a = try_load_slot(&mut block_dev, layout.slot_a_start, layout.slot_sectors);
        let slot_b = try_load_slot(&mut block_dev, layout.slot_b_start, layout.slot_sectors);

        let (active_slot, generation, tls, files) = match (slot_a, slot_b) {
            (Ok((gen_a, tls_a, files_a)), Ok((gen_b, tls_b, files_b))) => {
                if gen_a >= gen_b {
                    (ActiveSlot::SlotA, gen_a, tls_a, files_a)
                } else {
                    (ActiveSlot::SlotB, gen_b, tls_b, files_b)
                }
            }
            (Ok((gen_a, tls_a, files_a)), Err(_)) => (ActiveSlot::SlotA, gen_a, tls_a, files_a),
            (Err(_), Ok((gen_b, tls_b, files_b))) => (ActiveSlot::SlotB, gen_b, tls_b, files_b),
            (Err(_), Err(_)) => return Err(FsError::NoValidSlotFound),
        };

        Ok(Self {
            block_dev,
            layout,
            active_slot,
            generation,
            tls,
            files,
            backend_name: "default".to_string(),
        })
    }

    /// デバイス先頭セクタに有効な `UMCPFS01` スーパヘッダが存在するか非破壊検査する
    pub fn has_valid_super_header(dev: &mut B) -> bool {
        let mut super_sec = [0u8; SECTOR_SIZE];
        if dev.read_sectors(0, &mut super_sec).is_err() {
            return false;
        }
        decode_super_header(&super_sec).is_ok()
    }

    pub fn set_backend_name(&mut self, name: &str) {
        self.backend_name = name.to_string();
    }

    pub fn backend_name(&self) -> &str {
        &self.backend_name
    }

    pub fn network_config(&self) -> &NetworkBootConfig {
        &self.layout.net_cfg
    }

    pub fn active_slot(&self) -> ActiveSlot {
        self.active_slot
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn tls_material(&self) -> &TlsMaterial {
        &self.tls
    }

    pub fn get_file_by_url_path(&self, path: &str) -> Result<&StoredFile, FsError> {
        if path.contains('%') {
            self.get_file(&decode_url_path(path)?)
        } else {
            self.get_file(path)
        }
    }

    pub fn get_file(&self, raw_path: &str) -> Result<&StoredFile, FsError> {
        let path = normalize_and_validate_web_path(raw_path)?;
        self.files.get(&path).ok_or(FsError::NotFound)
    }

    pub fn list_files(&self) -> impl Iterator<Item = &StoredFile> {
        self.files.values()
    }

    pub fn file_count(&self) -> usize {
        self.files.len()
    }

    pub fn total_content_bytes(&self) -> usize {
        self.files.values().map(|f| f.data.len()).sum()
    }

    /// ファイルを新規作成または上書きし、反対側スロットへアトミックに永続化する
    pub fn put_file(
        &mut self,
        raw_path: &str,
        content_type: Option<&str>,
        data: Vec<u8>,
    ) -> Result<StoredFile, FsError> {
        let path = normalize_and_validate_web_path(raw_path)?;
        if data.len() > MAX_SINGLE_FILE_BYTES {
            return Err(FsError::FileTooLarge);
        }
        if !self.files.contains_key(&path) && self.files.len() >= MAX_FILE_COUNT {
            return Err(FsError::TooManyFiles);
        }

        let mime = match content_type {
            Some(ct) => validate_and_normalize_content_type(ct)?,
            None => guess_content_type(&path).to_string(),
        };
        let sha256: [u8; 32] = Sha256::digest(&data).into();
        let entry = StoredFile {
            path: path.clone(),
            content_type: mime,
            sha256,
            data: Arc::from(data),
        };

        let previous = self.files.insert(path.clone(), entry.clone());
        if let Err(e) = self.commit_snapshot() {
            // 永続化に失敗した場合はRAM上の状態も元に戻す
            match previous {
                Some(old) => {
                    self.files.insert(path, old);
                }
                None => {
                    self.files.remove(&path);
                }
            }
            return Err(e);
        }
        Ok(entry)
    }

    /// 指定ファイルを削除し、反対側スロットへアトミックに永続化する
    pub fn delete_file(&mut self, raw_path: &str) -> Result<(), FsError> {
        let path = normalize_and_validate_web_path(raw_path)?;
        let removed = self.files.remove(&path).ok_or(FsError::NotFound)?;
        if let Err(e) = self.commit_snapshot() {
            self.files.insert(path, removed);
            return Err(e);
        }
        Ok(())
    }

    /// TLS証明書チェーンと秘密鍵を更新し、反対側スロットへアトミックに永続化する
    pub fn update_tls_material(&mut self, new_tls: TlsMaterial) -> Result<(), FsError> {
        let old_tls = core::mem::replace(&mut self.tls, new_tls);
        if let Err(e) = self.commit_snapshot() {
            self.tls = old_tls;
            return Err(e);
        }
        Ok(())
    }

    pub fn into_inner_device(self) -> B {
        self.block_dev
    }

    fn commit_snapshot(&mut self) -> Result<(), FsError> {
        let payload = serialize_payload(&self.tls, &self.files)?;
        let payload_len_u32 = u32::try_from(payload.len()).map_err(|_| FsError::StorageFull)?;
        let payload_sectors = payload.len().div_ceil(SECTOR_SIZE) as u64;
        if payload_sectors + 1 > self.layout.slot_sectors {
            return Err(FsError::StorageFull);
        }

        let (target_slot, target_start) = match self.active_slot {
            ActiveSlot::SlotA => (ActiveSlot::SlotB, self.layout.slot_b_start),
            ActiveSlot::SlotB => (ActiveSlot::SlotA, self.layout.slot_a_start),
        };
        let next_gen = self.generation.checked_add(1).unwrap_or(1);

        // 1. ペイロード本体を倍量コピーせずに直接 target_start + 1 へ一括書き込みし、端数のみ1セクタパディングする (H4対策)
        if !payload.is_empty() {
            let full_sectors = payload.len() / SECTOR_SIZE;
            let rem_bytes = payload.len() % SECTOR_SIZE;
            if full_sectors > 0 {
                let aligned_len = full_sectors * SECTOR_SIZE;
                self.block_dev
                    .write_sectors(target_start + 1, &payload[..aligned_len])?;
            }
            if rem_bytes > 0 {
                let aligned_len = full_sectors * SECTOR_SIZE;
                let mut tail_sector = [0u8; SECTOR_SIZE];
                tail_sector[..rem_bytes].copy_from_slice(&payload[aligned_len..]);
                self.block_dev
                    .write_sectors(target_start + 1 + (full_sectors as u64), &tail_sector)?;
            }
            self.block_dev.flush()?;
        }

        // 2. ペイロード全体のSHA-256を含む SlotHeader を最後に1セクタアトミック書き込みしてコミット
        let payload_sha256: [u8; 32] = Sha256::digest(&payload).into();
        let slot_hdr = encode_slot_header(next_gen, payload_len_u32, &payload_sha256);
        self.block_dev.write_sectors(target_start, &slot_hdr)?;
        self.block_dev.flush()?;

        self.active_slot = target_slot;
        self.generation = next_gen;
        Ok(())
    }
}

fn encode_super_header(layout: &SuperLayout) -> [u8; SECTOR_SIZE] {
    let mut buf = [0u8; SECTOR_SIZE];
    buf[0..8].copy_from_slice(SUPER_MAGIC);
    buf[8..12].copy_from_slice(&SUPER_VERSION.to_le_bytes());
    buf[12..20].copy_from_slice(&layout.slot_a_start.to_le_bytes());
    buf[20..28].copy_from_slice(&layout.slot_b_start.to_le_bytes());
    buf[28..36].copy_from_slice(&layout.slot_sectors.to_le_bytes());
    buf[36..40].copy_from_slice(&layout.net_cfg.ipv4_addr);
    buf[40] = layout.net_cfg.prefix_len;
    buf[41..45].copy_from_slice(&layout.net_cfg.gateway_ipv4);
    buf[45..49].copy_from_slice(&layout.net_cfg.ntp_server_ipv4);
    buf[49..81].copy_from_slice(&layout.net_cfg.mcp_token_sha256);

    let digest: [u8; 32] = Sha256::digest(&buf[0..81]).into();
    buf[81..113].copy_from_slice(&digest);
    buf
}

fn decode_super_header(buf: &[u8; SECTOR_SIZE]) -> Result<SuperLayout, FsError> {
    if &buf[0..8] != SUPER_MAGIC {
        return Err(FsError::CorruptedSuperHeader);
    }
    let ver = u32::from_le_bytes(buf[8..12].try_into().unwrap());
    if ver != SUPER_VERSION {
        return Err(FsError::CorruptedSuperHeader);
    }
    let expected_digest: [u8; 32] = Sha256::digest(&buf[0..81]).into();
    if expected_digest != buf[81..113] {
        return Err(FsError::CorruptedSuperHeader);
    }

    let slot_a_start = u64::from_le_bytes(buf[12..20].try_into().unwrap());
    let slot_b_start = u64::from_le_bytes(buf[20..28].try_into().unwrap());
    let slot_sectors = u64::from_le_bytes(buf[28..36].try_into().unwrap());
    let mut ipv4_addr = [0u8; 4];
    ipv4_addr.copy_from_slice(&buf[36..40]);
    let prefix_len = buf[40];
    let mut gateway_ipv4 = [0u8; 4];
    gateway_ipv4.copy_from_slice(&buf[41..45]);
    let mut ntp_server_ipv4 = [0u8; 4];
    ntp_server_ipv4.copy_from_slice(&buf[45..49]);
    let mut mcp_token_sha256 = [0u8; 32];
    mcp_token_sha256.copy_from_slice(&buf[49..81]);

    Ok(SuperLayout {
        slot_a_start,
        slot_b_start,
        slot_sectors,
        net_cfg: NetworkBootConfig {
            ipv4_addr,
            prefix_len,
            gateway_ipv4,
            ntp_server_ipv4,
            mcp_token_sha256,
        },
    })
}

fn encode_slot_header(generation: u64, payload_len: u32, payload_sha256: &[u8; 32]) -> [u8; SECTOR_SIZE] {
    let mut buf = [0u8; SECTOR_SIZE];
    buf[0..8].copy_from_slice(SLOT_MAGIC);
    buf[8..16].copy_from_slice(&generation.to_le_bytes());
    buf[16..20].copy_from_slice(&payload_len.to_le_bytes());
    buf[20..52].copy_from_slice(payload_sha256);
    let hdr_digest: [u8; 32] = Sha256::digest(&buf[0..52]).into();
    buf[52..84].copy_from_slice(&hdr_digest);
    buf
}

fn try_load_slot<B: BlockDevice>(
    block_dev: &mut B,
    slot_start: u64,
    slot_sectors: u64,
) -> Result<(u64, TlsMaterial, BTreeMap<String, StoredFile>), FsError> {
    let mut hdr = [0u8; SECTOR_SIZE];
    block_dev.read_sectors(slot_start, &mut hdr)?;
    if &hdr[0..8] != SLOT_MAGIC {
        return Err(FsError::CorruptedPayload);
    }
    let expected_hdr_hash: [u8; 32] = Sha256::digest(&hdr[0..52]).into();
    if expected_hdr_hash != hdr[52..84] {
        return Err(FsError::CorruptedPayload);
    }

    let generation = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
    let payload_len = u32::from_le_bytes(hdr[16..20].try_into().unwrap()) as usize;
    let mut expected_payload_hash = [0u8; 32];
    expected_payload_hash.copy_from_slice(&hdr[20..52]);

    let payload_sectors = payload_len.div_ceil(SECTOR_SIZE) as u64;
    if payload_sectors + 1 > slot_sectors {
        return Err(FsError::CorruptedPayload);
    }

    let mut raw_buf = vec![0u8; (payload_sectors as usize) * SECTOR_SIZE];
    if payload_sectors > 0 {
        block_dev.read_sectors(slot_start + 1, &mut raw_buf)?;
    }
    let payload = &raw_buf[..payload_len];
    let actual_hash: [u8; 32] = Sha256::digest(payload).into();
    if actual_hash != expected_payload_hash {
        return Err(FsError::CorruptedPayload);
    }

    let (tls, files) = deserialize_payload(payload)?;
    Ok((generation, tls, files))
}

fn serialize_payload(
    tls: &TlsMaterial,
    files: &BTreeMap<String, StoredFile>,
) -> Result<Vec<u8>, FsError> {
    let cert_len = u32::try_from(tls.cert_pem.len()).map_err(|_| FsError::FileTooLarge)?;
    let key_len = u32::try_from(tls.key_pem.len()).map_err(|_| FsError::FileTooLarge)?;
    let file_count = u32::try_from(files.len()).map_err(|_| FsError::TooManyFiles)?;

    let mut out = Vec::new();
    out.extend_from_slice(&cert_len.to_le_bytes());
    out.extend_from_slice(&tls.cert_pem);
    out.extend_from_slice(&key_len.to_le_bytes());
    out.extend_from_slice(&tls.key_pem);
    out.extend_from_slice(&file_count.to_le_bytes());

    for f in files.values() {
        let path_bytes = f.path.as_bytes();
        let mime_bytes = f.content_type.as_bytes();
        let path_len = u16::try_from(path_bytes.len()).map_err(|_| FsError::InvalidPath)?;
        let mime_len = u16::try_from(mime_bytes.len()).map_err(|_| FsError::InvalidContentType)?;
        let data_len = u32::try_from(f.data.len()).map_err(|_| FsError::FileTooLarge)?;

        out.extend_from_slice(&path_len.to_le_bytes());
        out.extend_from_slice(path_bytes);
        out.extend_from_slice(&mime_len.to_le_bytes());
        out.extend_from_slice(mime_bytes);
        out.extend_from_slice(&f.sha256);
        out.extend_from_slice(&data_len.to_le_bytes());
        out.extend_from_slice(&f.data);
    }
    Ok(out)
}

fn deserialize_payload(
    buf: &[u8],
) -> Result<(TlsMaterial, BTreeMap<String, StoredFile>), FsError> {
    let mut pos = 0usize;
    let read_slice = |pos: &mut usize, n: usize| -> Result<&[u8], FsError> {
        let end = pos.checked_add(n).ok_or(FsError::CorruptedPayload)?;
        if end > buf.len() {
            return Err(FsError::CorruptedPayload);
        }
        let s = &buf[*pos..end];
        *pos = end;
        Ok(s)
    };

    let cert_len = u32::from_le_bytes(read_slice(&mut pos, 4)?.try_into().unwrap()) as usize;
    let cert_pem = read_slice(&mut pos, cert_len)?.to_vec();
    let key_len = u32::from_le_bytes(read_slice(&mut pos, 4)?.try_into().unwrap()) as usize;
    let key_pem = read_slice(&mut pos, key_len)?.to_vec();
    let count = u32::from_le_bytes(read_slice(&mut pos, 4)?.try_into().unwrap()) as usize;
    if count > MAX_FILE_COUNT {
        return Err(FsError::CorruptedPayload);
    }

    let mut files = BTreeMap::new();
    for _ in 0..count {
        let path_len = u16::from_le_bytes(read_slice(&mut pos, 2)?.try_into().unwrap()) as usize;
        let path_str = core::str::from_utf8(read_slice(&mut pos, path_len)?)
            .map_err(|_| FsError::CorruptedPayload)?;
        let path = normalize_and_validate_web_path(path_str)?;

        let mime_len = u16::from_le_bytes(read_slice(&mut pos, 2)?.try_into().unwrap()) as usize;
        let raw_mime = core::str::from_utf8(read_slice(&mut pos, mime_len)?)
            .map_err(|_| FsError::CorruptedPayload)?;
        let content_type =
            validate_and_normalize_content_type(raw_mime).map_err(|_| FsError::CorruptedPayload)?;

        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(read_slice(&mut pos, 32)?);
        let data_len = u32::from_le_bytes(read_slice(&mut pos, 4)?.try_into().unwrap()) as usize;
        if data_len > MAX_SINGLE_FILE_BYTES {
            return Err(FsError::CorruptedPayload);
        }
        let data: Arc<[u8]> = Arc::from(read_slice(&mut pos, data_len)?);

        files.insert(
            path.clone(),
            StoredFile {
                path,
                content_type,
                sha256,
                data,
            },
        );
    }

    if pos != buf.len() {
        return Err(FsError::CorruptedPayload);
    }

    Ok((TlsMaterial { cert_pem, key_pem }, files))
}

/// ホスト上でのイメージ構築および単体テスト用のインメモリ `BlockDevice`
pub struct MemBlockDevice {
    data: Vec<u8>,
}

impl MemBlockDevice {
    pub fn new_zeroed(sectors: u64) -> Self {
        Self {
            data: vec![0u8; (sectors as usize) * SECTOR_SIZE],
        }
    }

    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        assert_eq!(bytes.len() % SECTOR_SIZE, 0);
        Self { data: bytes }
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.data
    }

    pub fn as_mut_bytes(&mut self) -> &mut [u8] {
        &mut self.data
    }
}

impl BlockDevice for MemBlockDevice {
    fn sector_count(&self) -> u64 {
        (self.data.len() / SECTOR_SIZE) as u64
    }

    fn read_sectors(&mut self, start_sector: u64, buf: &mut [u8]) -> Result<(), BlockError> {
        if !buf.len().is_multiple_of(SECTOR_SIZE) {
            return Err(BlockError::UnalignedBuffer);
        }
        let byte_off = (start_sector as usize)
            .checked_mul(SECTOR_SIZE)
            .ok_or(BlockError::OutOfBounds)?;
        let end = byte_off
            .checked_add(buf.len())
            .ok_or(BlockError::OutOfBounds)?;
        if end > self.data.len() {
            return Err(BlockError::OutOfBounds);
        }
        buf.copy_from_slice(&self.data[byte_off..end]);
        Ok(())
    }

    fn write_sectors(&mut self, start_sector: u64, buf: &[u8]) -> Result<(), BlockError> {
        if !buf.len().is_multiple_of(SECTOR_SIZE) {
            return Err(BlockError::UnalignedBuffer);
        }
        let byte_off = (start_sector as usize)
            .checked_mul(SECTOR_SIZE)
            .ok_or(BlockError::OutOfBounds)?;
        let end = byte_off
            .checked_add(buf.len())
            .ok_or(BlockError::OutOfBounds)?;
        if end > self.data.len() {
            return Err(BlockError::OutOfBounds);
        }
        self.data[byte_off..end].copy_from_slice(buf);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), BlockError> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_cfg() -> NetworkBootConfig {
        NetworkBootConfig {
            ipv4_addr: [10, 0, 2, 15],
            prefix_len: 24,
            gateway_ipv4: [10, 0, 2, 2],
            ntp_server_ipv4: [162, 159, 200, 1],
            mcp_token_sha256: [0xAB; 32],
        }
    }

    #[test]
    fn test_ab_commit_and_power_loss_recovery() {
        let dev = MemBlockDevice::new_zeroed(256);
        let tls = TlsMaterial {
            cert_pem: b"CERT1".to_vec(),
            key_pem: b"KEY1".to_vec(),
        };
        let mut store = AtomicStore::format(
            dev,
            dummy_cfg(),
            tls,
            vec![("/index.html".to_string(), None, b"<h1>v1</h1>".to_vec())],
        )
        .unwrap();

        assert_eq!(store.active_slot(), ActiveSlot::SlotA);
        assert_eq!(store.generation(), 1);

        // v2 更新 -> Slot B (gen=2) に切り替わる
        store
            .put_file("/index.html", None, b"<h1>v2</h1>".to_vec())
            .unwrap();
        assert_eq!(store.active_slot(), ActiveSlot::SlotB);
        assert_eq!(store.generation(), 2);

        // 電源断による Slot B ペイロード破損をシミュレート -> 再マウントで Slot A (v1, gen=1) に自動復旧!
        let mut raw_dev = store.into_inner_device();
        let slot_b_payload_offset = (16 + ((256 - 16) / 2) + 1) * SECTOR_SIZE;
        raw_dev.as_mut_bytes()[slot_b_payload_offset] ^= 0xFF;

        let recovered = AtomicStore::mount(raw_dev).unwrap();
        assert_eq!(recovered.active_slot(), ActiveSlot::SlotA);
        assert_eq!(recovered.generation(), 1);
        assert_eq!(recovered.get_file("/").unwrap().data.as_ref(), b"<h1>v1</h1>");
    }

    #[test]
    fn test_content_type_validation_blocks_injection_and_overflow() {
        assert_eq!(
            validate_and_normalize_content_type("text/html; charset=utf-8").unwrap(),
            "text/html; charset=utf-8"
        );
        assert_eq!(
            validate_and_normalize_content_type("image/svg+xml").unwrap(),
            "image/svg+xml"
        );
        // CRLF レスポンスヘッダインジェクション拒否
        assert_eq!(
            validate_and_normalize_content_type("text/html\r\nSet-Cookie: pwn=1"),
            Err(FsError::InvalidContentType)
        );
        // 不正構文および128バイト超の長大Content-Type拒否
        assert_eq!(
            validate_and_normalize_content_type("not-a-mime-type"),
            Err(FsError::InvalidContentType)
        );
        let long_ct = alloc::format!("text/{}", "a".repeat(200));
        assert_eq!(
            validate_and_normalize_content_type(&long_ct),
            Err(FsError::InvalidContentType)
        );
    }

    #[test]
    fn url_decoding_preserves_stored_names_and_rejects_invalid_paths() {
        let tls = TlsMaterial {
            cert_pem: vec![1],
            key_pem: vec![2],
        };
        let mut store =
            AtomicStore::format(MemBlockDevice::new_zeroed(256), dummy_cfg(), tls, vec![]).unwrap();
        store.put_file("/あ b+/", None, vec![1]).unwrap();
        store.put_file("/%20", None, vec![2]).unwrap();
        let store = AtomicStore::mount(store.into_inner_device()).unwrap();
        assert_eq!(
            store.get_file_by_url_path("/%E3%81%82%20b+/").unwrap().path,
            "/あ b+/index.html"
        );
        assert_eq!(store.get_file_by_url_path("/%2520").unwrap().path, "/%20");
        for bad in [
            "/%",
            "/%2",
            "/%xx",
            "/%ff",
            "/a%2Fb",
            "/a%5cb",
            "/%00",
            "/%2e./x",
            "/%252e%252e/x",
            "/%5Fmcp",
            "/%6dcp/x",
            "//",
            "/a//",
        ] {
            assert!(
                matches!(store.get_file_by_url_path(bad), Err(FsError::InvalidPath)),
                "{bad}"
            );
        }
        assert!(normalize_and_validate_web_path(&alloc::format!("/{}/", "x".repeat(250))).is_err());
    }

    #[test]
    fn test_path_traversal_prevention() {
        assert_eq!(normalize_and_validate_web_path("/").unwrap(), "/index.html");
        assert!(normalize_and_validate_web_path("/../etc/passwd").is_err());
        assert!(normalize_and_validate_web_path("/%2e%2e/secret").is_err());
        assert!(normalize_and_validate_web_path("/_mcp").is_err());
        assert!(normalize_and_validate_web_path("/_mcp/config").is_err());
        assert!(normalize_and_validate_web_path("relative.html").is_err());
    }
}
