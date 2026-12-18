//! `rustls` (`no_std` Unbuffered API) + `rustls-rustcrypto` ベースの TLS 1.3/1.2 終端 & 無停止ホットリロード

use crate::entropy::fill_random_bytes;
use crate::http::hex_encode_32;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use core::time::Duration;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ClientConfig, UnbufferedClientConnection};
use rustls::crypto::{
    CryptoProvider, GetRandomFailed, SecureRandom, verify_tls12_signature, verify_tls13_signature,
};
use rustls::server::{ServerConfig, UnbufferedServerConnection};
use rustls::time_provider::TimeProvider;
use rustls::unbuffered::{
    ConnectionState, EncodeError, EncryptError, InsufficientSizeError, UnbufferedStatus,
};
use rustls::{DigitallySignedStruct, SignatureScheme};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use sha2::{Digest, Sha256};

/// 暗号化前チャンク上限 (RFC 8446 TLS レコード平文上限 16 KiB)
const TLS_MAX_PLAINTEXT_CHUNK: usize = 16 * 1024;
/// 単一接続あたりの未送信TLS暗号文キュー上限（約 33 KiB = 2レコード分でバックプレッシャーをかける: M2対策）
const MAX_OUTGOING_TLS_QUEUE: usize = 2 * (TLS_MAX_PLAINTEXT_CHUNK + 256);
/// 単一接続あたりの未処理TLS暗号文バッファ上限 (DoS防止: 64 KiB)
const MAX_INCOMING_TLS_BUF: usize = 64 * 1024;
/// 未認証接続（および静的GET/HEAD）の復号済みHTTP受信バッファ上限 (48 KiB: TCP受信窓32KiBの初回バーストを許容しつつ大容量メモリ確保を完全遮断)
pub const DEFAULT_PREAUTH_DECRYPTED_RX_LIMIT: usize = 48 * 1024;
/// Bearer トークン先行認証を通過した MCP `POST` のみに許可される最大復号済みバッファ上限 (6.5 MiB)
const MAX_AUTH_DECRYPTED_RX_BUF: usize = 6 * 1024 * 1024 + 512 * 1024;

#[derive(Debug)]
struct HwCsprngSecureRandom;

impl SecureRandom for HwCsprngSecureRandom {
    fn fill(&self, bytes: &mut [u8]) -> Result<(), GetRandomFailed> {
        fill_random_bytes(bytes).map_err(|()| GetRandomFailed)
    }
}

static HW_SECURE_RANDOM: HwCsprngSecureRandom = HwCsprngSecureRandom;

static LAST_KNOWN_UNIX_SECS: AtomicU64 = AtomicU64::new(0);

/// NTP等で同期された最新のUTC Unix秒をTLSサブシステムへ反映する
pub fn set_tls_unix_time(unix_secs: u64) {
    LAST_KNOWN_UNIX_SECS.store(unix_secs, Ordering::Release);
}

#[derive(Debug)]
struct BareMetalTimeProvider;

impl TimeProvider for BareMetalTimeProvider {
    fn current_time(&self) -> Option<UnixTime> {
        let secs = LAST_KNOWN_UNIX_SECS.load(Ordering::Acquire);
        if secs == 0 {
            // 初回NTP完了前でもTLS 1.3セッション処理が失敗しない安全な初期基準時刻 (2026-01-01T00:00:00Z)
            Some(UnixTime::since_unix_epoch(Duration::from_secs(1_767_225_600)))
        } else {
            Some(UnixTime::since_unix_epoch(Duration::from_secs(secs)))
        }
    }
}

pub fn build_crypto_provider() -> CryptoProvider {
    let mut provider = rustls_rustcrypto::provider();
    provider.secure_random = &HW_SECURE_RANDOM;
    provider
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsConfigError {
    InvalidCertPem,
    EmptyCertChain,
    InvalidPrivateKeyPem,
    KeyMismatchOrUnsupported,
}

/// PEM形式の証明書チェーンと秘密鍵を検証し、`ServerConfig` とリーフ証明書のSHA-256フィンガープリントを生成する
pub fn build_validated_server_config(
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<(Arc<ServerConfig>, String), TlsConfigError> {
    let mut certs: Vec<CertificateDer<'static>> = Vec::new();
    for item in CertificateDer::pem_slice_iter(cert_pem) {
        let cert = item.map_err(|_| TlsConfigError::InvalidCertPem)?;
        certs.push(cert);
    }
    if certs.is_empty() {
        return Err(TlsConfigError::EmptyCertChain);
    }

    let leaf_fp_bytes: [u8; 32] = Sha256::digest(certs[0].as_ref()).into();
    let leaf_fp_hex = hex_encode_32(&leaf_fp_bytes);

    let key = PrivateKeyDer::from_pem_slice(key_pem)
        .map_err(|_| TlsConfigError::InvalidPrivateKeyPem)?;

    let provider = Arc::new(build_crypto_provider());
    let time_provider: Arc<dyn TimeProvider> = Arc::new(BareMetalTimeProvider);
    let mut config = ServerConfig::builder_with_details(provider, time_provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|_| TlsConfigError::KeyMismatchOrUnsupported)?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|_| TlsConfigError::KeyMismatchOrUnsupported)?;

    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let server_cfg = Arc::new(config);

    // プリフライト検証: 実際にインメモリで TLS 1.3 ハンドシェイクを実行し、
    // 証明書の公開鍵と秘密鍵のペアが暗号学的に完全一致しハンドシェイク可能であることを保証する
    preflight_verify_tls_handshake(Arc::clone(&server_cfg))?;

    Ok((server_cfg, leaf_fp_hex))
}

#[derive(Debug)]
struct LeafSignatureCheckingVerifier {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for LeafSignatureCheckingVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn preflight_verify_tls_handshake(server_cfg: Arc<ServerConfig>) -> Result<(), TlsConfigError> {
    let provider = Arc::new(build_crypto_provider());
    let time_provider: Arc<dyn TimeProvider> = Arc::new(BareMetalTimeProvider);
    let verifier = Arc::new(LeafSignatureCheckingVerifier {
        provider: Arc::clone(&provider),
    });

    let client_cfg = ClientConfig::builder_with_details(provider, time_provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| TlsConfigError::KeyMismatchOrUnsupported)?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();

    let server_name = ServerName::try_from("localhost")
        .map_err(|_| TlsConfigError::KeyMismatchOrUnsupported)?;
    let mut client = UnbufferedClientConnection::new(Arc::new(client_cfg), server_name)
        .map_err(|_| TlsConfigError::KeyMismatchOrUnsupported)?;
    let mut server = UnbufferedServerConnection::new(server_cfg)
        .map_err(|_| TlsConfigError::KeyMismatchOrUnsupported)?;

    let mut c2s = Vec::new();
    let mut s2c = Vec::new();
    let mut scratch = vec![0u8; 18 * 1024];

    for _ in 0..32 {
        let mut client_ready = false;
        loop {
            let UnbufferedStatus { discard, state } = client.process_tls_records(&mut s2c);
            let st = state.map_err(|_| TlsConfigError::KeyMismatchOrUnsupported)?;
            match st {
                ConnectionState::EncodeTlsData(mut enc) => {
                    let n = enc
                        .encode(&mut scratch)
                        .map_err(|_| TlsConfigError::KeyMismatchOrUnsupported)?;
                    c2s.extend_from_slice(&scratch[..n]);
                    s2c.drain(..discard);
                }
                ConnectionState::TransmitTlsData(tx) => {
                    tx.done();
                    s2c.drain(..discard);
                }
                ConnectionState::WriteTraffic(_) => {
                    s2c.drain(..discard);
                    client_ready = true;
                    break;
                }
                ConnectionState::BlockedHandshake => {
                    s2c.drain(..discard);
                    break;
                }
                _ => {
                    s2c.drain(..discard);
                    break;
                }
            }
        }

        let mut server_ready = false;
        loop {
            let UnbufferedStatus { discard, state } = server.process_tls_records(&mut c2s);
            let st = state.map_err(|_| TlsConfigError::KeyMismatchOrUnsupported)?;
            match st {
                ConnectionState::EncodeTlsData(mut enc) => {
                    let n = enc
                        .encode(&mut scratch)
                        .map_err(|_| TlsConfigError::KeyMismatchOrUnsupported)?;
                    s2c.extend_from_slice(&scratch[..n]);
                    c2s.drain(..discard);
                }
                ConnectionState::TransmitTlsData(tx) => {
                    tx.done();
                    c2s.drain(..discard);
                }
                ConnectionState::WriteTraffic(_) => {
                    c2s.drain(..discard);
                    server_ready = true;
                    break;
                }
                ConnectionState::BlockedHandshake => {
                    c2s.drain(..discard);
                    break;
                }
                _ => {
                    c2s.drain(..discard);
                    break;
                }
            }
        }

        if client_ready && server_ready {
            return Ok(());
        }
    }

    Err(TlsConfigError::KeyMismatchOrUnsupported)
}

/// 稼働中のTLSサーバー設定を保持し、MCP経由での無停止ホットリロードを提供するマネージャ
pub struct TlsManager {
    current_config: Arc<ServerConfig>,
    leaf_sha256_fingerprint: String,
    reload_count: u64,
}

impl TlsManager {
    pub fn new(cert_pem: &[u8], key_pem: &[u8]) -> Result<Self, TlsConfigError> {
        let (cfg, fp) = build_validated_server_config(cert_pem, key_pem)?;
        Ok(Self {
            current_config: cfg,
            leaf_sha256_fingerprint: fp,
            reload_count: 0,
        })
    }

    /// 事前検証済みの `ServerConfig` をアトミック（失敗なし）に稼働設定へ反映する (M3対策)
    pub fn apply_validated_config(&mut self, new_cfg: Arc<ServerConfig>, new_fp: String) {
        self.current_config = new_cfg;
        self.leaf_sha256_fingerprint = new_fp;
        self.reload_count += 1;
    }

    /// 新しい証明書・秘密鍵を検証し、正当な場合のみアトミックに切り替える
    pub fn hot_reload(&mut self, cert_pem: &[u8], key_pem: &[u8]) -> Result<String, TlsConfigError> {
        let (new_cfg, new_fp) = build_validated_server_config(cert_pem, key_pem)?;
        self.apply_validated_config(new_cfg, new_fp.clone());
        Ok(new_fp)
    }

    pub fn new_session(&self) -> Result<TlsSession, rustls::Error> {
        TlsSession::new(Arc::clone(&self.current_config))
    }

    pub fn fingerprint(&self) -> &str {
        &self.leaf_sha256_fingerprint
    }

    pub fn reload_count(&self) -> u64 {
        self.reload_count
    }
}

/// HTTPレスポンスヘッダと共有静的ファイル (`Arc<[u8]>`) をコピーせず、`O(1)` のオフセット進行だけで送出する平文送信キュー (M2対策)
#[derive(Default)]
pub struct OutboundPlaintext {
    header: Vec<u8>,
    shared_body: Option<Arc<[u8]>>,
    offset: usize,
}

impl OutboundPlaintext {
    pub const fn new() -> Self {
        Self {
            header: Vec::new(),
            shared_body: None,
            offset: 0,
        }
    }

    #[inline]
    pub fn total_len(&self) -> usize {
        self.header.len() + self.shared_body.as_ref().map_or(0, |b| b.len())
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.offset >= self.total_len()
    }

    pub fn clear(&mut self) {
        self.header.clear();
        self.shared_body = None;
        self.offset = 0;
    }

    pub fn set_owned(&mut self, bytes: Vec<u8>) {
        self.header = bytes;
        self.shared_body = None;
        self.offset = 0;
    }

    pub fn set_header_and_shared_body(&mut self, header: Vec<u8>, body: Arc<[u8]>) {
        self.header = header;
        self.shared_body = if body.is_empty() { None } else { Some(body) };
        self.offset = 0;
    }

    pub fn peek_chunk(&self, max_bytes: usize) -> &[u8] {
        if self.offset < self.header.len() {
            let rem = &self.header[self.offset..];
            return &rem[..rem.len().min(max_bytes)];
        }
        if let Some(body) = &self.shared_body {
            let body_off = self.offset - self.header.len();
            if body_off < body.len() {
                let rem = &body[body_off..];
                return &rem[..rem.len().min(max_bytes)];
            }
        }
        &[]
    }

    pub fn advance(&mut self, n: usize) {
        self.offset = self.offset.saturating_add(n);
        if self.is_empty() {
            self.clear();
        }
    }
}

/// 1本のTCP 443コネクションに対応するバッファ管理付き `UnbufferedServerConnection` ラッパー
pub struct TlsSession {
    conn: UnbufferedServerConnection,
    incoming_tls: Vec<u8>,
    pub decrypted_rx: Vec<u8>,
    max_decrypted_rx: usize,
    outgoing_tls: VecDeque<u8>,
    scratch: Vec<u8>,
    handshake_complete: bool,
    peer_closed: bool,
    local_closed: bool,
}

impl TlsSession {
    pub fn new(config: Arc<ServerConfig>) -> Result<Self, rustls::Error> {
        let conn = UnbufferedServerConnection::new(config)?;
        Ok(Self {
            conn,
            incoming_tls: Vec::with_capacity(4096),
            decrypted_rx: Vec::with_capacity(2048),
            max_decrypted_rx: DEFAULT_PREAUTH_DECRYPTED_RX_LIMIT,
            outgoing_tls: VecDeque::with_capacity(4096),
            scratch: vec![0u8; TLS_MAX_PLAINTEXT_CHUNK + 1024],
            handshake_complete: false,
            peer_closed: false,
            local_closed: false,
        })
    }

    /// 先行ヘッダ認証を通過した MCP アップロードに対してのみ、必要なサイズちょうどを `reserve_exact` で確保し受信上限を引き上げる (H5対策)
    pub fn authorize_body_capacity(&mut self, exact_total_bytes: usize) -> Result<(), &'static str> {
        let target = exact_total_bytes.max(DEFAULT_PREAUTH_DECRYPTED_RX_LIMIT);
        if target > MAX_AUTH_DECRYPTED_RX_BUF {
            return Err("Authorized body exceeds maximum limit");
        }
        self.max_decrypted_rx = target;
        if exact_total_bytes > self.decrypted_rx.len() {
            let additional = exact_total_bytes - self.decrypted_rx.len();
            self.decrypted_rx.reserve_exact(additional);
        }
        Ok(())
    }

    /// リクエスト完了後に受信上限を未認証デフォルト (48 KiB) へ戻し、大容量バッファを即座にヒープへ返却する (H5対策)
    pub fn reset_body_capacity(&mut self) {
        self.max_decrypted_rx = DEFAULT_PREAUTH_DECRYPTED_RX_LIMIT;
        if self.decrypted_rx.capacity() > DEFAULT_PREAUTH_DECRYPTED_RX_LIMIT {
            self.decrypted_rx.shrink_to(DEFAULT_PREAUTH_DECRYPTED_RX_LIMIT);
        }
    }

    pub fn is_handshake_complete(&self) -> bool {
        self.handshake_complete
    }

    pub fn is_closed_or_closing(&self) -> bool {
        self.peer_closed || self.local_closed
    }

    pub fn has_pending_outgoing_tls(&self) -> bool {
        !self.outgoing_tls.is_empty()
    }

    /// TCPソケットから受信した暗号文バイト列を投入する（バッファ上限超過時は `Err`）
    pub fn feed_incoming_tls(&mut self, bytes: &[u8]) -> Result<(), &'static str> {
        if self.incoming_tls.len().saturating_add(bytes.len()) > MAX_INCOMING_TLS_BUF {
            return Err("Incoming TLS record buffer overflow");
        }
        self.incoming_tls.extend_from_slice(bytes);
        Ok(())
    }

    /// TCPソケットへ送信すべき暗号文バイト列をリングバッファの連続スライスから一括コピーで取り出す (M2対策)
    pub fn drain_outgoing_tls(&mut self, dest: &mut [u8]) -> usize {
        let n = dest.len().min(self.outgoing_tls.len());
        if n == 0 {
            return 0;
        }
        let (front, back) = self.outgoing_tls.as_slices();
        let first = n.min(front.len());
        dest[..first].copy_from_slice(&front[..first]);
        if first < n {
            let second = n - first;
            dest[first..n].copy_from_slice(&back[..second]);
        }
        self.outgoing_tls.drain(..n);
        n
    }

    /// TLSレコード処理・ハンドシェイク進行・平文復号・バックプレッシャー付き応答暗号化を進める
    pub fn drive(
        &mut self,
        pending_plaintext_tx: &mut OutboundPlaintext,
        send_close_notify_when_tx_empty: bool,
    ) -> Result<(), &'static str> {
        loop {
            let UnbufferedStatus { mut discard, state } =
                self.conn.process_tls_records(&mut self.incoming_tls);

            match state {
                Ok(ConnectionState::ReadTraffic(mut rt)) => {
                    self.handshake_complete = true;
                    while let Some(rec_res) = rt.next_record() {
                        let rec = rec_res.map_err(|_| "TLS record decryption error")?;
                        discard += rec.discard;
                        if self.decrypted_rx.len().saturating_add(rec.payload.len())
                            > self.max_decrypted_rx
                        {
                            return Err("Decrypted RX buffer limit exceeded");
                        }
                        self.decrypted_rx.extend_from_slice(rec.payload);
                    }
                    if discard > 0 {
                        self.incoming_tls.drain(..discard);
                    }
                }
                Ok(ConnectionState::ReadEarlyData(mut early)) => {
                    while let Some(rec_res) = early.next_record() {
                        let rec = rec_res.map_err(|_| "TLS early data error")?;
                        discard += rec.discard;
                        if self.decrypted_rx.len().saturating_add(rec.payload.len())
                            > self.max_decrypted_rx
                        {
                            return Err("Decrypted RX buffer limit exceeded");
                        }
                        self.decrypted_rx.extend_from_slice(rec.payload);
                    }
                    if discard > 0 {
                        self.incoming_tls.drain(..discard);
                    }
                }
                Ok(ConnectionState::EncodeTlsData(mut enc)) => {
                    let written = match enc.encode(&mut self.scratch) {
                        Ok(n) => n,
                        Err(EncodeError::InsufficientSize(InsufficientSizeError {
                            required_size,
                        })) => {
                            self.scratch.resize(required_size, 0);
                            enc.encode(&mut self.scratch)
                                .map_err(|_| "TLS handshake encode failed")?
                        }
                        Err(_) => return Err("TLS handshake encode error"),
                    };
                    self.outgoing_tls.extend(&self.scratch[..written]);
                    if discard > 0 {
                        self.incoming_tls.drain(..discard);
                    }
                }
                Ok(ConnectionState::TransmitTlsData(tx)) => {
                    tx.done();
                    if discard > 0 {
                        self.incoming_tls.drain(..discard);
                    }
                }
                Ok(ConnectionState::WriteTraffic(mut wt)) => {
                    self.handshake_complete = true;
                    if discard > 0 {
                        self.incoming_tls.drain(..discard);
                    }

                    if !pending_plaintext_tx.is_empty() {
                        // M2対策: TCP送信バッファへ排出されるまで暗号化を最大2レコード分(~33KiB)で一旦止め、巨大ファイルの全量展開を防ぐ
                        if self.outgoing_tls.len() >= MAX_OUTGOING_TLS_QUEUE {
                            break;
                        }
                        let chunk = pending_plaintext_tx.peek_chunk(TLS_MAX_PLAINTEXT_CHUNK);
                        let chunk_len = chunk.len();
                        let written = match wt.encrypt(chunk, &mut self.scratch) {
                            Ok(n) => n,
                            Err(EncryptError::InsufficientSize(InsufficientSizeError {
                                required_size,
                            })) => {
                                self.scratch.resize(required_size, 0);
                                wt.encrypt(chunk, &mut self.scratch)
                                    .map_err(|_| "TLS app encrypt failed")?
                            }
                            Err(_) => return Err("TLS app encrypt error"),
                        };
                        self.outgoing_tls.extend(&self.scratch[..written]);
                        pending_plaintext_tx.advance(chunk_len);
                        continue;
                    }

                    if send_close_notify_when_tx_empty && !self.local_closed {
                        if let Ok(n) = wt.queue_close_notify(&mut self.scratch) {
                            self.outgoing_tls.extend(&self.scratch[..n]);
                        }
                        self.local_closed = true;
                    }
                    break;
                }
                Ok(ConnectionState::BlockedHandshake) => {
                    if discard > 0 {
                        self.incoming_tls.drain(..discard);
                    }
                    break;
                }
                Ok(ConnectionState::PeerClosed | ConnectionState::Closed) => {
                    if discard > 0 {
                        self.incoming_tls.drain(..discard);
                    }
                    self.peer_closed = true;
                    break;
                }
                Ok(_) => {
                    if discard > 0 {
                        self.incoming_tls.drain(..discard);
                    }
                    break;
                }
                Err(_tls_err) => {
                    if discard > 0 {
                        self.incoming_tls.drain(..discard);
                    }
                    // Alert レコードがキューされていれば1回だけ吸い出して送信可能にする
                    if let Ok(ConnectionState::EncodeTlsData(mut enc)) =
                        self.conn.process_tls_records(&mut []).state
                        && let Ok(n) = enc.encode(&mut self.scratch)
                    {
                        self.outgoing_tls.extend(&self.scratch[..n]);
                    }
                    return Err("TLS protocol error");
                }
            }
        }
        Ok(())
    }
}
