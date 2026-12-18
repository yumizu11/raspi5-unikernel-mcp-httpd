//! MCP (Model Context Protocol - Streamable HTTP / JSON-RPC 2.0) サーバー実装
//!
//! - HTTPS (ポート443) の `/_mcp` (または `/mcp`) POST エンドポイントのみで提供
//! - `subtle::ConstantTimeEq` による定数時間 Bearer トークン SHA-256 認証 + 失敗時クールダウン制限
//! - 提供ツール: `list_files`, `read_file`, `put_file`, `delete_file`, `update_tls_cert`, `get_server_status`

use crate::fs::{ActiveSlot, AtomicStore, FsError, TlsMaterial};
use crate::hal::{BlockDevice, Clock};
use crate::http::{HttpRequest, build_https_response, hex_encode_32};
use crate::log::recent_logs;
use crate::tls::{TlsManager, build_validated_server_config};
use crate::kinfo;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use kernel_os::allocator::HeapStats;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

const DEFAULT_MCP_PROTOCOL_VERSION: &str = "2025-03-26";
/// 同一送信元IPあたりの不正トークン試行クールダウン時間 (2,000 ms)
const AUTH_FAILURE_COOLDOWN_MS: u64 = 2_000;
/// 送信元IP別のレート制限テーブルスロット数
const PER_IP_LOCK_SLOTS: usize = 16;

pub struct McpAuthGuard {
    expected_token_sha256: [u8; 32],
    per_ip_locks: [([u8; 4], u64); PER_IP_LOCK_SLOTS],
    failed_attempts: u64,
    unauthorized_401: u64,
    rate_limited_429: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthOutcome {
    Authorized,
    RateLimited,
    Unauthorized,
}

impl McpAuthGuard {
    pub const fn new(expected_token_sha256: [u8; 32]) -> Self {
        Self {
            expected_token_sha256,
            per_ip_locks: [([0; 4], 0); PER_IP_LOCK_SLOTS],
            failed_attempts: 0,
            unauthorized_401: 0,
            rate_limited_429: 0,
        }
    }

    pub fn failed_attempts(&self) -> u64 {
        self.failed_attempts
    }

    /// `Authorization` ヘッダ値と送信元 IPv4 アドレスを用いて定数時間トークン検証を行う。
    ///
    /// セキュリティ設計 (H1対策):
    /// 1. `Authorization: Bearer <token>` が存在しないリクエスト（クローラー等）はロックアウト対象にせず即 `401` を返す。
    /// 2. 定数時間 SHA-256 照合を常に先に行い、正しい 256-bit トークンであれば他者の攻撃中であっても常に `Authorized` を返す（管理者締め出しDoSの完全防止）。
    /// 3. 誤ったトークンが提示された場合のみ、送信元 IP ごとにクールダウン（2秒以内の連続試行で `429 RateLimited`）を適用する。
    pub fn verify_auth_header(
        &mut self,
        auth_hdr_opt: Option<&str>,
        peer_ipv4: Option<[u8; 4]>,
        now_ms: u64,
    ) -> AuthOutcome {
        let outcome = self.check_bearer_token(auth_hdr_opt, peer_ipv4, now_ms);
        match outcome {
            AuthOutcome::Unauthorized => {
                self.unauthorized_401 = self.unauthorized_401.saturating_add(1);
            }
            AuthOutcome::RateLimited => {
                self.rate_limited_429 = self.rate_limited_429.saturating_add(1);
            }
            AuthOutcome::Authorized => {}
        }
        outcome
    }

    fn check_bearer_token(
        &mut self,
        auth_hdr_opt: Option<&str>,
        peer_ipv4: Option<[u8; 4]>,
        now_ms: u64,
    ) -> AuthOutcome {
        let Some(auth_hdr) = auth_hdr_opt else {
            return AuthOutcome::Unauthorized;
        };

        let token_opt = auth_hdr
            .strip_prefix("Bearer ")
            .or_else(|| auth_hdr.strip_prefix("bearer "))
            .map(str::trim);

        let Some(token) = token_opt.filter(|t| !t.is_empty()) else {
            return AuthOutcome::Unauthorized;
        };

        let candidate_hash: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        let is_eq: bool = candidate_hash
            .ct_eq(&self.expected_token_sha256)
            .into();

        if is_eq {
            return AuthOutcome::Authorized;
        }

        self.record_ip_failure(peer_ipv4.unwrap_or([0, 0, 0, 0]), now_ms)
    }

    pub fn verify_request(
        &mut self,
        req: &HttpRequest,
        peer_ipv4: Option<[u8; 4]>,
        now_ms: u64,
    ) -> AuthOutcome {
        self.verify_auth_header(req.header("authorization"), peer_ipv4, now_ms)
    }

    fn record_ip_failure(&mut self, ip: [u8; 4], now_ms: u64) -> AuthOutcome {
        self.failed_attempts = self.failed_attempts.saturating_add(1);
        let new_until = now_ms.saturating_add(AUTH_FAILURE_COOLDOWN_MS);

        // すでに同一IPのエントリがあるか探索
        for (slot_ip, until_ms) in &mut self.per_ip_locks {
            if *until_ms > 0 && *slot_ip == ip {
                let was_locked = now_ms < *until_ms;
                *until_ms = new_until;
                return if was_locked {
                    AuthOutcome::RateLimited
                } else {
                    AuthOutcome::Unauthorized
                };
            }
        }

        // 空きまたは期限切れスロット、なければ最も古い期限のスロットを再利用
        let mut target_idx = 0usize;
        let mut oldest_until = u64::MAX;
        for (idx, (_, until_ms)) in self.per_ip_locks.iter().enumerate() {
            if *until_ms <= now_ms {
                target_idx = idx;
                break;
            }
            if *until_ms < oldest_until {
                oldest_until = *until_ms;
                target_idx = idx;
            }
        }
        self.per_ip_locks[target_idx] = (ip, new_until);
        AuthOutcome::Unauthorized
    }
}

#[derive(Deserialize)]
struct JsonRpcRequest {
    jsonrpc: String,
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<JsonRpcErrorObj>,
}

#[derive(Serialize)]
struct JsonRpcErrorObj {
    code: i64,
    message: String,
}

#[derive(Clone, Copy, Default)]
pub struct TimeoutCounters {
    pub tls_handshake: u64,
    pub https_request: u64,
}

pub struct ServerRuntimeMetrics {
    pub heap: HeapStats,
    pub timeouts: TimeoutCounters,
}

/// `/_mcp` (または `/mcp`) への HTTPS リクエストを処理し、完全な HTTP レスポンスバイト列を返す
#[allow(clippy::too_many_arguments)]
pub fn handle_mcp_http_request<B: BlockDevice, C: Clock>(
    req: &HttpRequest,
    peer_ipv4: Option<[u8; 4]>,
    auth: &mut McpAuthGuard,
    store: &mut AtomicStore<B>,
    tls_mgr: &mut TlsManager,
    clock: &C,
    metrics: &ServerRuntimeMetrics,
    keep_alive: bool,
) -> Vec<u8> {
    let now_ms = clock.monotonic_ms();

    // 1. 認証と送信元IP別レートリミット検証
    match auth.verify_request(req, peer_ipv4, now_ms) {
        AuthOutcome::Authorized => {}
        AuthOutcome::RateLimited => {
            let body = br#"{"error":"Too Many Requests"}"#;
            return build_https_response(
                429,
                "Too Many Requests",
                "application/json; charset=utf-8",
                &[("Retry-After", "2")],
                body,
                false,
                false,
            );
        }
        AuthOutcome::Unauthorized => {
            let body = br#"{"error":"Unauthorized"}"#;
            return build_https_response(
                401,
                "Unauthorized",
                "application/json; charset=utf-8",
                &[("WWW-Authenticate", "Bearer realm=\"mcp\"")],
                body,
                false,
                false,
            );
        }
    }

    // Streamable HTTP: GET (SSEストリーム要求) には 405 Method Not Allowed を返却（単発JSON応答モード）
    if !req.method.eq_ignore_ascii_case("POST") {
        let body = br#"{"error":"Method Not Allowed; use POST for MCP Streamable HTTP"}"#;
        return build_https_response(
            405,
            "Method Not Allowed",
            "application/json; charset=utf-8",
            &[("Allow", "POST")],
            body,
            keep_alive,
            false,
        );
    }

    let parsed: Result<JsonRpcRequest, _> = serde_json::from_slice(&req.body);
    let rpc = match parsed {
        Ok(r) if r.jsonrpc == "2.0" => r,
        _ => {
            let err_resp = JsonRpcResponse {
                jsonrpc: "2.0",
                id: Value::Null,
                result: None,
                error: Some(JsonRpcErrorObj {
                    code: -32700,
                    message: "Parse error or invalid JSON-RPC 2.0 payload".to_string(),
                }),
            };
            let body = serde_json::to_vec(&err_resp).unwrap_or_default();
            return build_https_response(
                400,
                "Bad Request",
                "application/json; charset=utf-8",
                &[],
                &body,
                keep_alive,
                false,
            );
        }
    };

    // JSON-RPC Notification (`id` が無い `notifications/initialized` 等) には Streamable HTTP 仕様通り `202 Accepted` を返す
    let Some(req_id) = rpc.id else {
        return build_https_response(
            202,
            "Accepted",
            "application/json; charset=utf-8",
            &[],
            b"",
            keep_alive,
            false,
        );
    };

    let rpc_resp = dispatch_rpc_method(req_id, &rpc.method, &rpc.params, auth, store, tls_mgr, clock, metrics);
    let resp_bytes = serde_json::to_vec(&rpc_resp).unwrap_or_default();
    build_https_response(
        200,
        "OK",
        "application/json; charset=utf-8",
        &[("Cache-Control", "no-store")],
        &resp_bytes,
        keep_alive,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn dispatch_rpc_method<B: BlockDevice, C: Clock>(
    id: Value,
    method: &str,
    params: &Value,
    auth: &McpAuthGuard,
    store: &mut AtomicStore<B>,
    tls_mgr: &mut TlsManager,
    clock: &C,
    metrics: &ServerRuntimeMetrics,
) -> JsonRpcResponse {
    match method {
        "initialize" => {
            let requested_ver = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or(DEFAULT_MCP_PROTOCOL_VERSION);
            let negotiated_ver = match requested_ver {
                "2024-11-05" | "2025-03-26" | "2025-06-18" => requested_ver,
                _ => DEFAULT_MCP_PROTOCOL_VERSION,
            };
            JsonRpcResponse {
                jsonrpc: "2.0",
                id,
                result: Some(json!({
                    "protocolVersion": negotiated_ver,
                    "capabilities": {
                        "tools": {
                            "listChanged": false
                        }
                    },
                    "serverInfo": {
                        "name": "unikernel-mcp-httpd",
                        "version": "0.1.0"
                    }
                })),
                error: None,
            }
        }
        "ping" => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(json!({})),
            error: None,
        },
        "tools/list" => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(json!({
                "tools": mcp_tool_definitions()
            })),
            error: None,
        },
        "tools/call" => {
            let Some(tool_name) = params.get("name").and_then(Value::as_str) else {
                return rpc_error(id, -32602, "Missing tool `name` parameter");
            };
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            let tool_result = execute_tool(tool_name, &args, auth, store, tls_mgr, clock, metrics);
            match tool_result {
                Ok(text) => JsonRpcResponse {
                    jsonrpc: "2.0",
                    id,
                    result: Some(json!({
                        "content": [{ "type": "text", "text": text }],
                        "isError": false
                    })),
                    error: None,
                },
                Err(err_msg) => JsonRpcResponse {
                    jsonrpc: "2.0",
                    id,
                    result: Some(json!({
                        "content": [{ "type": "text", "text": err_msg }],
                        "isError": true
                    })),
                    error: None,
                },
            }
        }
        _ => rpc_error(id, -32601, &format!("Method not found: {}", method)),
    }
}

fn execute_tool<B: BlockDevice, C: Clock>(
    name: &str,
    args: &Value,
    auth: &McpAuthGuard,
    store: &mut AtomicStore<B>,
    tls_mgr: &mut TlsManager,
    clock: &C,
    metrics: &ServerRuntimeMetrics,
) -> Result<String, String> {
    match name {
        "list_files" => {
            let items: Vec<Value> = store
                .list_files()
                .map(|f| {
                    json!({
                        "path": f.path,
                        "size_bytes": f.data.len(),
                        "content_type": f.content_type,
                        "sha256": hex_encode_32(&f.sha256),
                    })
                })
                .collect();
            Ok(serde_json::to_string_pretty(&json!({
                "file_count": items.len(),
                "total_bytes": store.total_content_bytes(),
                "files": items
            }))
            .unwrap_or_default())
        }
        "read_file" => {
            let path = args
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing `path` argument".to_string())?;
            let entry = store
                .get_file(path)
                .map_err(|e| format!("Failed to read `{}`: {:?}", path, e))?;

            let (encoding, content) = match core::str::from_utf8(&entry.data) {
                Ok(text) => ("utf-8", text.to_string()),
                Err(_) => ("base64", BASE64_STD.encode(&entry.data)),
            };
            Ok(serde_json::to_string_pretty(&json!({
                "path": entry.path,
                "content_type": entry.content_type,
                "size_bytes": entry.data.len(),
                "sha256": hex_encode_32(&entry.sha256),
                "encoding": encoding,
                "content": content
            }))
            .unwrap_or_default())
        }
        "put_file" => {
            let path = args
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing `path` argument".to_string())?;
            let raw_content = args
                .get("content")
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing `content` argument".to_string())?;
            let encoding = args
                .get("encoding")
                .and_then(Value::as_str)
                .unwrap_or("utf-8");
            let content_type = args.get("content_type").and_then(Value::as_str);

            let bytes = if encoding.eq_ignore_ascii_case("utf-8") || encoding.eq_ignore_ascii_case("text") {
                raw_content.as_bytes().to_vec()
            } else if encoding.eq_ignore_ascii_case("base64") {
                BASE64_STD
                    .decode(raw_content.trim())
                    .map_err(|_| "Invalid base64 payload".to_string())?
            } else {
                return Err(format!("Unsupported encoding `{}` (use `utf-8` or `base64`)", encoding));
            };

            let saved = store
                .put_file(path, content_type, bytes)
                .map_err(|e| format_fs_error("put_file", path, e))?;
            kinfo!(
                "MCP put_file committed: path={} size={} gen={} slot={:?}",
                saved.path,
                saved.data.len(),
                store.generation(),
                store.active_slot()
            );

            Ok(serde_json::to_string_pretty(&json!({
                "status": "ok",
                "path": saved.path,
                "size_bytes": saved.data.len(),
                "content_type": saved.content_type,
                "sha256": hex_encode_32(&saved.sha256),
                "generation": store.generation()
            }))
            .unwrap_or_default())
        }
        "delete_file" => {
            let path = args
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing `path` argument".to_string())?;
            store
                .delete_file(path)
                .map_err(|e| format_fs_error("delete_file", path, e))?;
            kinfo!(
                "MCP delete_file committed: path={} gen={} slot={:?}",
                path,
                store.generation(),
                store.active_slot()
            );
            Ok(serde_json::to_string_pretty(&json!({
                "status": "deleted",
                "path": path,
                "generation": store.generation()
            }))
            .unwrap_or_default())
        }
        "update_tls_cert" => {
            let cert_pem = args
                .get("cert_pem")
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing `cert_pem` argument".to_string())?;
            let key_pem = args
                .get("key_pem")
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing `key_pem` argument".to_string())?;

            // M3対策 (2段階コミット):
            // 1. まずメモリ上で暗号学的鍵ペア整合性・TLS 1.3 ハンドシェイク検証のみを実行（稼働中設定もディスクもまだ変更しない）
            let (validated_cfg, new_fp) =
                build_validated_server_config(cert_pem.as_bytes(), key_pem.as_bytes())
                    .map_err(|e| format!("TLS certificate/key validation failed: {:?}", e))?;

            // 2. A/B ストレージへの永続化＋flush が成功したことを先に確定させる（失敗時は稼働中の証明書も旧状態のままで完全一致）
            store
                .update_tls_material(TlsMaterial {
                    cert_pem: cert_pem.as_bytes().to_vec(),
                    key_pem: key_pem.as_bytes().to_vec(),
                })
                .map_err(|e| format!("Failed to persist updated TLS cert: {:?}", e))?;

            // 3. 永続化確定後に、失敗しないポインタ差し替えで稼働中の ServerConfig をホットリロード
            tls_mgr.apply_validated_config(validated_cfg, new_fp.clone());

            kinfo!(
                "MCP update_tls_cert hot-reloaded & persisted: sha256={} gen={}",
                new_fp,
                store.generation()
            );
            Ok(serde_json::to_string_pretty(&json!({
                "status": "reloaded",
                "leaf_cert_sha256": new_fp,
                "reload_count": tls_mgr.reload_count(),
                "storage_generation": store.generation()
            }))
            .unwrap_or_default())
        }
        "get_server_status" => {
            let log_lines = args
                .get("log_lines")
                .and_then(Value::as_u64)
                .unwrap_or(25)
                .min(200) as usize;
            let slot_name = match store.active_slot() {
                ActiveSlot::SlotA => "A",
                ActiveSlot::SlotB => "B",
            };
            Ok(serde_json::to_string_pretty(&json!({
                "uptime_ms": clock.monotonic_ms(),
                "wall_clock_unix_secs": clock.wall_clock_unix_secs(),
                "ntp_synced": clock.wall_clock_unix_secs().is_some(),
                "memory_heap": {
                    "total_bytes": metrics.heap.total_bytes,
                    "used_bytes": metrics.heap.used_bytes,
                    "peak_used_bytes": metrics.heap.peak_used_bytes,
                    "active_allocations": metrics.heap.active_allocations
                },
                "storage": {
                    "backend": store.backend_name(),
                    "active_slot": slot_name,
                    "generation": store.generation(),
                    "file_count": store.file_count(),
                    "total_content_bytes": store.total_content_bytes()
                },
                "tls": {
                    "leaf_cert_sha256": tls_mgr.fingerprint(),
                    "reload_count": tls_mgr.reload_count()
                },
                "security": {
                    "failed_mcp_auth_attempts": auth.failed_attempts(),
                    "mcp_unauthorized_401": auth.unauthorized_401,
                    "mcp_rate_limited_429": auth.rate_limited_429,
                    "tls_handshake_timeouts": metrics.timeouts.tls_handshake,
                    "https_request_timeouts": metrics.timeouts.https_request
                },
                "recent_logs": recent_logs(log_lines)
            }))
            .unwrap_or_default())
        }
        _ => Err(format!("Unknown tool: {}", name)),
    }
}

fn format_fs_error(op: &str, path: &str, err: FsError) -> String {
    format!("{} failed for `{}`: {:?}", op, path, err)
}

fn rpc_error(id: Value, code: i64, msg: &str) -> JsonRpcResponse {
    JsonRpcResponse {
        jsonrpc: "2.0",
        id,
        result: None,
        error: Some(JsonRpcErrorObj {
            code,
            message: msg.to_string(),
        }),
    }
}

fn mcp_tool_definitions() -> Value {
    json!([
        {
            "name": "list_files",
            "description": "公開中のすべての静的Webファイルのパス・サイズ・Content-Type・SHA-256一覧を取得します。",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "read_file",
            "description": "指定パスの静的Webファイルの内容とメタデータを取得します。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "取得対象のUTF-8パス。URLエンコード不要（例: /資料 1/index.html）" }
                },
                "required": ["path"],
                "additionalProperties": false
            }
        },
        {
            "name": "put_file",
            "description": "静的Webファイルを作成または上書き配置し、A/Bストレージへアトミックに永続化します。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "配置先のUTF-8パス。URLエンコード不要。末尾の / は index.html を表す（例: /資料 1/）" },
                    "content": { "type": "string", "description": "ファイル本文（UTF-8テキストまたはBase64文字列）" },
                    "encoding": { "type": "string", "enum": ["utf-8", "base64"], "description": "contentのエンコーディング（省略時 utf-8）" },
                    "content_type": { "type": "string", "description": "明示的なContent-Type（省略時は拡張子から自動設定）" }
                },
                "required": ["path", "content"],
                "additionalProperties": false
            }
        },
        {
            "name": "delete_file",
            "description": "指定パスの静的Webファイルを削除し、A/Bストレージへアトミックに永続化します。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "削除対象のUTF-8パス。URLエンコード不要（例: /old.html）" }
                },
                "required": ["path"],
                "additionalProperties": false
            }
        },
        {
            "name": "update_tls_cert",
            "description": "PEM形式のTLSサーバー証明書チェーンと秘密鍵を検証・永続化し、無停止でホットリロードします。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cert_pem": { "type": "string", "description": "PEM形式のサーバー証明書（中間証明書を含むチェーン可）" },
                    "key_pem": { "type": "string", "description": "PEM形式の秘密鍵（PKCS#8 / SEC1 / PKCS#1）" }
                },
                "required": ["cert_pem", "key_pem"],
                "additionalProperties": false
            }
        },
        {
            "name": "get_server_status",
            "description": "サーバーの稼働時間、NTP時刻同期状態、自前ヒープメモリ統計、ストレージ世代、証明書フィンガープリント、直近ログを取得します。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "log_lines": { "type": "integer", "description": "取得する直近ログ行数（既定25、最大200）" }
                },
                "additionalProperties": false
            }
        }
    ])
}
