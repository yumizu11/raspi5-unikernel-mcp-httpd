use kernel_os::allocator::HeapStats;
use rcgen::{CertificateParams, KeyPair};
use serde_json::{Value, json};
use server_core::entropy::seed_global_csprng;
use server_core::fs::{AtomicStore, MemBlockDevice, NetworkBootConfig, TlsMaterial};
use server_core::hal::{BlockDevice, BlockError, Clock};
use server_core::http::{ParseState, try_parse_http_headers, try_parse_http_request};
use server_core::mcp::{
    McpAuthGuard, ServerRuntimeMetrics, TimeoutCounters, handle_mcp_http_request,
};
use server_core::tls::{DEFAULT_PREAUTH_DECRYPTED_RX_LIMIT, OutboundPlaintext, TlsManager};
use sha2::{Digest, Sha256};

struct MockClock {
    mono_ms: u64,
    unix_secs: Option<u64>,
}

impl Clock for MockClock {
    fn monotonic_ms(&self) -> u64 {
        self.mono_ms
    }
    fn wall_clock_unix_secs(&self) -> Option<u64> {
        self.unix_secs
    }
    fn set_wall_clock_unix_secs(&mut self, unix_secs: u64) {
        self.unix_secs = Some(unix_secs);
    }
}

fn gen_cert(cn: &str) -> (String, String) {
    let params = CertificateParams::new(vec![cn.to_string(), "localhost".to_string()]).unwrap();
    let kp = KeyPair::generate().unwrap();
    let cert = params.self_signed(&kp).unwrap();
    (cert.pem(), kp.serialize_pem())
}

fn parse_http_resp_body(resp: &[u8]) -> (u16, Value) {
    let s = std::str::from_utf8(resp).unwrap();
    let (hdr, body) = s.split_once("\r\n\r\n").unwrap();
    let status: u16 = hdr
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let json_val = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_str(body).unwrap_or(Value::Null)
    };
    (status, json_val)
}

#[test]
fn test_mcp_lifecycle_auth_ratelimit_and_tls_hot_reload() {
    // 非縮退シードで初期化
    let mut seed = [0u8; 32];
    for (i, b) in seed.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(17).wrapping_add(3);
    }
    seed_global_csprng(seed);

    let secret_token = "super-secret-mcp-token-0123456789abcdef";
    let token_hash: [u8; 32] = Sha256::digest(secret_token.as_bytes()).into();

    let (cert1, key1) = gen_cert("initial.local");
    let (cert2, key2) = gen_cert("rotated.local");
    let (_, mismatched_key) = gen_cert("mismatched.local");

    let dev = MemBlockDevice::new_zeroed(512);
    let store = AtomicStore::format(
        dev,
        NetworkBootConfig {
            ipv4_addr: [192, 168, 1, 50],
            prefix_len: 24,
            gateway_ipv4: [192, 168, 1, 1],
            ntp_server_ipv4: [162, 159, 200, 1],
            mcp_token_sha256: token_hash,
        },
        TlsMaterial {
            cert_pem: cert1.as_bytes().to_vec(),
            key_pem: key1.as_bytes().to_vec(),
        },
        vec![(
            "/index.html".to_string(),
            None,
            b"<h1>Initial</h1>".to_vec(),
        )],
    )
    .unwrap();

    let mut store = store;
    let mut tls_mgr = TlsManager::new(cert1.as_bytes(), key1.as_bytes()).unwrap();
    let orig_fp = tls_mgr.fingerprint().to_string();
    let mut auth = McpAuthGuard::new(token_hash);
    let mut clock = MockClock {
        mono_ms: 10_000,
        unix_secs: Some(1_796_600_000),
    };
    let metrics = ServerRuntimeMetrics {
        heap: HeapStats {
            total_bytes: 128 * 1024 * 1024,
            used_bytes: 65536,
            peak_used_bytes: 131072,
            active_allocations: 42,
        },
        timeouts: TimeoutCounters {
            tls_handshake: 3,
            https_request: 4,
        },
    };

    let attacker_ip = Some([203, 0, 113, 10]);
    let admin_ip = Some([192, 168, 1, 10]);

    // 1a. Authorization ヘッダ欠落（クローラー等）は 401 を返すがロックアウトを引き起こさない (H1対策)
    let no_auth_raw =
        b"POST /_mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}";
    let (no_auth_req, _) = try_parse_http_request(no_auth_raw).unwrap();
    let (st_no_auth, _) = parse_http_resp_body(&handle_mcp_http_request(
        &no_auth_req,
        attacker_ip,
        &mut auth,
        &mut store,
        &mut tls_mgr,
        &clock,
        &metrics,
        false,
    ));
    assert_eq!(st_no_auth, 401);
    assert_eq!(auth.failed_attempts(), 0);

    // 1b. 誤ったトークン1回目 -> 401 Unauthorized、同一IPからの2秒以内の連続試行 -> 429 Too Many Requests
    let bad_req_raw = b"POST /_mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer wrong\r\nContent-Length: 2\r\n\r\n{}";
    let (bad_req, _) = try_parse_http_request(bad_req_raw).unwrap();
    let (st1, _) = parse_http_resp_body(&handle_mcp_http_request(
        &bad_req,
        attacker_ip,
        &mut auth,
        &mut store,
        &mut tls_mgr,
        &clock,
        &metrics,
        false,
    ));
    assert_eq!(st1, 401);

    clock.mono_ms += 300;
    let (st1_repeat, _) = parse_http_resp_body(&handle_mcp_http_request(
        &bad_req,
        attacker_ip,
        &mut auth,
        &mut store,
        &mut tls_mgr,
        &clock,
        &metrics,
        false,
    ));
    assert_eq!(st1_repeat, 429);

    // 2. 攻撃者IPが 429 レート制限中であっても、正しい Bearer トークンを持つ管理者は締め出されず即座に 200 OK で通過する! (H1対策)
    clock.mono_ms += 200;
    let init_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "protocolVersion": "2025-03-26" }
    }))
    .unwrap();
    let make_authed_req = |body: &[u8]| {
        let mut raw = format!(
            "POST /_mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            secret_token,
            body.len()
        )
        .into_bytes();
        raw.extend_from_slice(body);
        try_parse_http_request(&raw).unwrap().0
    };

    // 同一 NAT 配下 (attacker_ip と同じ IP) からでも、別 IP (admin_ip) からでも正しいトークンは常に通る
    let (st2_same_ip, _) = parse_http_resp_body(&handle_mcp_http_request(
        &make_authed_req(&init_body),
        attacker_ip,
        &mut auth,
        &mut store,
        &mut tls_mgr,
        &clock,
        &metrics,
        true,
    ));
    assert_eq!(st2_same_ip, 200);

    let (st3, init_json) = parse_http_resp_body(&handle_mcp_http_request(
        &make_authed_req(&init_body),
        admin_ip,
        &mut auth,
        &mut store,
        &mut tls_mgr,
        &clock,
        &metrics,
        true,
    ));
    assert_eq!(st3, 200);
    assert_eq!(init_json["result"]["protocolVersion"], "2025-03-26");

    let status_body = br#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"get_server_status","arguments":{}}}"#;
    let (st, rpc) = parse_http_resp_body(&handle_mcp_http_request(
        &make_authed_req(status_body),
        admin_ip,
        &mut auth,
        &mut store,
        &mut tls_mgr,
        &clock,
        &metrics,
        true,
    ));
    assert_eq!(st, 200);
    let text = rpc["result"]["content"][0]["text"].as_str().unwrap();
    let status: Value = serde_json::from_str(text).unwrap();
    let security = &status["security"];
    assert_eq!(security["failed_mcp_auth_attempts"], 2);
    assert_eq!(security["mcp_unauthorized_401"], 2);
    assert_eq!(security["mcp_rate_limited_429"], 1);
    assert_eq!(security["tls_handshake_timeouts"], 3);
    assert_eq!(security["https_request_timeouts"], 4);

    // 4. `put_file` で新規ページ作成 & パストラバーサル拒否確認
    let put_ok = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "put_file",
            "arguments": {
                "path": "/docs/guide.html",
                "content": "<h2>Guide</h2>"
            }
        }
    }))
    .unwrap();
    let (st4, put_json) = parse_http_resp_body(&handle_mcp_http_request(
        &make_authed_req(&put_ok),
        admin_ip,
        &mut auth,
        &mut store,
        &mut tls_mgr,
        &clock,
        &metrics,
        true,
    ));
    assert_eq!(st4, 200);
    assert_eq!(put_json["result"]["isError"], false);
    assert_eq!(
        store.get_file("/docs/guide.html").unwrap().data.as_ref(),
        b"<h2>Guide</h2>"
    );

    // 4b. M1検証: CRLF インジェクションを含む `content_type` は MCP `put_file` で拒否されること
    let put_bad_ct = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 22,
        "method": "tools/call",
        "params": {
            "name": "put_file",
            "arguments": {
                "path": "/docs/injected.html",
                "content_type": "text/html\r\nSet-Cookie: evil=1",
                "content": "<p>bad</p>"
            }
        }
    }))
    .unwrap();
    let (_, bad_ct_json) = parse_http_resp_body(&handle_mcp_http_request(
        &make_authed_req(&put_bad_ct),
        admin_ip,
        &mut auth,
        &mut store,
        &mut tls_mgr,
        &clock,
        &metrics,
        true,
    ));
    assert_eq!(bad_ct_json["result"]["isError"], true);
    assert!(store.get_file("/docs/injected.html").is_err());

    let put_traversal = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "put_file",
            "arguments": {
                "path": "/../etc/shadow",
                "content": "evil"
            }
        }
    }))
    .unwrap();
    let (_, trav_json) = parse_http_resp_body(&handle_mcp_http_request(
        &make_authed_req(&put_traversal),
        admin_ip,
        &mut auth,
        &mut store,
        &mut tls_mgr,
        &clock,
        &metrics,
        true,
    ));
    assert_eq!(trav_json["result"]["isError"], true);

    // 5. 不一致な秘密鍵による `update_tls_cert` は拒否され、元の証明書が維持されること
    let bad_tls = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "update_tls_cert",
            "arguments": {
                "cert_pem": cert2,
                "key_pem": mismatched_key
            }
        }
    }))
    .unwrap();
    let (_, bad_tls_json) = parse_http_resp_body(&handle_mcp_http_request(
        &make_authed_req(&bad_tls),
        admin_ip,
        &mut auth,
        &mut store,
        &mut tls_mgr,
        &clock,
        &metrics,
        true,
    ));
    assert_eq!(bad_tls_json["result"]["isError"], true);
    assert_eq!(tls_mgr.fingerprint(), orig_fp);

    // 6. 正しいペアによる `update_tls_cert` はホットリロード成功し、再マウント後も保持されること
    let good_tls = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": {
            "name": "update_tls_cert",
            "arguments": {
                "cert_pem": cert2,
                "key_pem": key2
            }
        }
    }))
    .unwrap();
    let (_, good_tls_json) = parse_http_resp_body(&handle_mcp_http_request(
        &make_authed_req(&good_tls),
        admin_ip,
        &mut auth,
        &mut store,
        &mut tls_mgr,
        &clock,
        &metrics,
        true,
    ));
    assert_eq!(good_tls_json["result"]["isError"], false);
    assert_ne!(tls_mgr.fingerprint(), orig_fp);

    let remounted = AtomicStore::mount(store.into_inner_device()).unwrap();
    assert_eq!(remounted.tls_material().cert_pem, cert2.as_bytes());
    assert_eq!(
        remounted.get_file("/docs/guide.html").unwrap().data.as_ref(),
        b"<h2>Guide</h2>"
    );
}

struct FailingFlushBlockDevice {
    inner: MemBlockDevice,
    fail_flush: bool,
}

impl BlockDevice for FailingFlushBlockDevice {
    fn sector_count(&self) -> u64 {
        self.inner.sector_count()
    }
    fn read_sectors(&mut self, start_sector: u64, buf: &mut [u8]) -> Result<(), BlockError> {
        self.inner.read_sectors(start_sector, buf)
    }
    fn write_sectors(&mut self, start_sector: u64, buf: &[u8]) -> Result<(), BlockError> {
        self.inner.write_sectors(start_sector, buf)
    }
    fn flush(&mut self) -> Result<(), BlockError> {
        if self.fail_flush {
            Err(BlockError::IoError)
        } else {
            self.inner.flush()
        }
    }
}

#[test]
fn test_m2_outbound_cursor_and_m3_m4_tls_persist_before_swap() {
    let mut seed = [0u8; 32];
    for (i, b) in seed.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(31).wrapping_add(7);
    }
    seed_global_csprng(seed);

    // M2: OutboundPlaintext がヘッダ + Arc<[u8]> ボディをコピーせず連続チャンクとして切り出せることを検証
    let mut out_q = OutboundPlaintext::new();
    let shared: std::sync::Arc<[u8]> = std::sync::Arc::from(&b"0123456789ABCDEF"[..]);
    out_q.set_header_and_shared_body(b"HDR:".to_vec(), shared);
    assert_eq!(out_q.total_len(), 20);
    assert_eq!(out_q.peek_chunk(8), b"HDR:");
    out_q.advance(4);
    assert_eq!(out_q.peek_chunk(6), b"012345");
    out_q.advance(6);
    assert_eq!(out_q.peek_chunk(32), b"6789ABCDEF");
    out_q.advance(10);
    assert!(out_q.is_empty());

    // M3 + M4: ストレージ flush() 失敗時に update_tls_cert がエラーを返し、かつ稼働中の証明書が切り替わらないことを検証
    let secret_token = "m3-m4-secret-token-0123456789abcdef";
    let token_hash: [u8; 32] = Sha256::digest(secret_token.as_bytes()).into();
    let (cert1, key1) = gen_cert("c1.local");
    let (cert2, key2) = gen_cert("c2.local");

    let dev = FailingFlushBlockDevice {
        inner: MemBlockDevice::new_zeroed(512),
        fail_flush: false,
    };
    let mut store = AtomicStore::format(
        dev,
        NetworkBootConfig {
            ipv4_addr: [192, 168, 1, 50],
            prefix_len: 24,
            gateway_ipv4: [192, 168, 1, 1],
            ntp_server_ipv4: [162, 159, 200, 1],
            mcp_token_sha256: token_hash,
        },
        TlsMaterial {
            cert_pem: cert1.as_bytes().to_vec(),
            key_pem: key1.as_bytes().to_vec(),
        },
        vec![],
    )
    .unwrap();

    // 再マウント時に flush が失敗する状態にして M3/M4 をテスト
    let mut raw_dev = store.into_inner_device();
    raw_dev.fail_flush = true;
    store = AtomicStore::mount(raw_dev).unwrap();

    let mut tls_mgr = TlsManager::new(cert1.as_bytes(), key1.as_bytes()).unwrap();
    let orig_fp = tls_mgr.fingerprint().to_string();
    let mut auth = McpAuthGuard::new(token_hash);
    let clock = MockClock {
        mono_ms: 50_000,
        unix_secs: Some(1_796_600_000),
    };
    let metrics = ServerRuntimeMetrics {
        heap: HeapStats {
            total_bytes: 128 * 1024 * 1024,
            used_bytes: 4096,
            peak_used_bytes: 8192,
            active_allocations: 10,
        },
        timeouts: TimeoutCounters::default(),
    };

    let body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 99,
        "method": "tools/call",
        "params": {
            "name": "update_tls_cert",
            "arguments": {
                "cert_pem": cert2,
                "key_pem": key2
            }
        }
    }))
    .unwrap();
    let mut raw_req = format!(
        "POST /_mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        secret_token,
        body.len()
    )
    .into_bytes();
    raw_req.extend_from_slice(&body);
    let (req, _) = try_parse_http_request(&raw_req).unwrap();

    let (st, resp_json) = parse_http_resp_body(&handle_mcp_http_request(
        &req,
        Some([192, 168, 1, 10]),
        &mut auth,
        &mut store,
        &mut tls_mgr,
        &clock,
        &metrics,
        true,
    ));
    assert_eq!(st, 200);
    assert_eq!(resp_json["result"]["isError"], true);
    // 永続化(flush)が失敗したため、稼働中の TlsManager も旧証明書のまま食い違いが発生しないこと!
    assert_eq!(tls_mgr.fingerprint(), orig_fp);
    assert_eq!(tls_mgr.reload_count(), 0);
}

#[test]
fn test_oversized_payload_and_header_dos_protection() {
    let huge_cl = b"POST /_mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: 999999999\r\n\r\n";
    assert_eq!(
        try_parse_http_request(huge_cl),
        Err(ParseState::PayloadTooLarge)
    );

    let mut huge_hdr = b"GET / HTTP/1.1\r\nHost: localhost\r\nX-Pad: ".to_vec();
    huge_hdr.extend(vec![b'A'; 9000]);
    assert_eq!(
        try_parse_http_request(&huge_hdr),
        Err(ParseState::HeadersTooLarge)
    );

    // H5検証: ボディが1バイトも到着していない段階でもヘッダ先行検査が可能で、かつ未認証TLSバッファ上限が48KiBに抑えられていること
    let header_only_5mb =
        b"POST /_mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer wrong\r\nContent-Length: 5000000\r\n\r\n";
    assert_eq!(
        try_parse_http_request(header_only_5mb),
        Err(ParseState::Incomplete)
    );
    let preview = try_parse_http_headers(header_only_5mb).unwrap();
    assert_eq!(preview.method, "POST");
    assert_eq!(preview.target, "/_mcp");
    assert_eq!(preview.content_length, 5_000_000);
    assert_eq!(preview.header("authorization"), Some("Bearer wrong"));
    assert_eq!(DEFAULT_PREAUTH_DECRYPTED_RX_LIMIT, 48 * 1024);
}
