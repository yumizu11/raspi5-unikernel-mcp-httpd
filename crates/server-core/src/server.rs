//! TCP 80 (HTTPSリダイレクト) & TCP 443 (TLS 1.3 静的Web配信 + Streamable HTTP MCP) 統合サーバーエンジン

use crate::fs::{AtomicStore, FsError};
use crate::hal::{BlockDevice, Clock};
use crate::http::{
    ParseState, build_https_redirect_response, build_https_response, build_https_response_header,
    hex_encode_32, try_parse_http_headers, try_parse_http_request,
};
use crate::mcp::{
    AuthOutcome, McpAuthGuard, ServerRuntimeMetrics, TimeoutCounters, handle_mcp_http_request,
};
use crate::net_stack::{HTTP_PORT, HTTPS_PORT, MinimalNetStack};
use crate::tls::{
    DEFAULT_PREAUTH_DECRYPTED_RX_LIMIT, OutboundPlaintext, TlsConfigError, TlsManager, TlsSession,
};
use crate::kinfo;
use alloc::format;
use alloc::sync::Arc;
use alloc::vec::Vec;
use kernel_os::allocator::HeapStats;
use smoltcp::iface::SocketHandle;
use smoltcp::phy::Device;
use smoltcp::socket::tcp::{Socket as TcpSocket, State as TcpState};

const HTTP_SLOT_COUNT: usize = 6;
const HTTPS_SLOT_COUNT: usize = 16;
/// 単一送信元IPが同時に保持できる最大HTTPS接続数（超過時は同一IPの最も古い接続を強制回収し他IP用の最低8枠を常に確保）
const MAX_HTTPS_CONNS_PER_IP: usize = 8;

const HTTP_RX_SOCK_BUF: usize = 4096;
const HTTP_TX_SOCK_BUF: usize = 2048;
const HTTPS_RX_SOCK_BUF: usize = 32 * 1024;
const HTTPS_TX_SOCK_BUF: usize = 64 * 1024;

/// SYN flood / Slowloris 防御用タイムアウト定数 (H2対策: すべて延長不可の絶対期限を併用)
const SYN_RECV_TIMEOUT_MS: u64 = 5_000;
const HTTP80_DEADLINE_MS: u64 = 5_000;
const TLS_HANDSHAKE_TIMEOUT_MS: u64 = 8_000;
const HTTPS_HEADER_DEADLINE_MS: u64 = 10_000;
const HTTPS_AUTH_BODY_DEADLINE_MS: u64 = 30_000;
const HTTPS_IDLE_TIMEOUT_MS: u64 = 15_000;
const CLOSING_LINGER_TIMEOUT_MS: u64 = 2_000;

struct Http80Slot {
    handle: SocketHandle,
    rx_buf: Vec<u8>,
    tx_buf: Vec<u8>,
    tx_pos: usize,
    syn_since_ms: Option<u64>,
    active_since_ms: Option<u64>,
    closing_since_ms: Option<u64>,
}

struct Https443Slot {
    handle: SocketHandle,
    tls: Option<TlsSession>,
    peer_ipv4: Option<[u8; 4]>,
    accepted_at_ms: u64,
    syn_since_ms: Option<u64>,
    pending_plain_tx: OutboundPlaintext,
    close_after_tx: bool,
    handshake_deadline_ms: u64,
    request_deadline_ms: Option<u64>,
    body_authorized: bool,
    idle_deadline_ms: u64,
    closing_since_ms: Option<u64>,
}

pub struct UnikernelServer<'a, B: BlockDevice> {
    pub net: MinimalNetStack<'a>,
    pub store: AtomicStore<B>,
    pub tls_mgr: TlsManager,
    pub auth_guard: McpAuthGuard,
    timeouts: TimeoutCounters,
    redirect_host: alloc::string::String,
    http_slots: Vec<Http80Slot>,
    https_slots: Vec<Https443Slot>,
}

impl<'a, B: BlockDevice> UnikernelServer<'a, B> {
    pub fn init<D: Device>(
        net_dev: &mut D,
        mac: [u8; 6],
        store: AtomicStore<B>,
        now_ms: u64,
    ) -> Result<Self, TlsConfigError> {
        let tls_mat = store.tls_material();
        let tls_mgr = TlsManager::new(&tls_mat.cert_pem, &tls_mat.key_pem)?;
        let net_cfg = store.network_config().clone();
        let auth_guard = McpAuthGuard::new(net_cfg.mcp_token_sha256);

        let mut net = MinimalNetStack::new(net_dev, mac, &net_cfg, now_ms);

        let mut http_slots = Vec::with_capacity(HTTP_SLOT_COUNT);
        for _ in 0..HTTP_SLOT_COUNT {
            let handle = net.add_tcp_socket(HTTP_RX_SOCK_BUF, HTTP_TX_SOCK_BUF);
            http_slots.push(Http80Slot {
                handle,
                rx_buf: Vec::new(),
                tx_buf: Vec::new(),
                tx_pos: 0,
                syn_since_ms: None,
                active_since_ms: None,
                closing_since_ms: None,
            });
        }

        let mut https_slots = Vec::with_capacity(HTTPS_SLOT_COUNT);
        for _ in 0..HTTPS_SLOT_COUNT {
            let handle = net.add_tcp_socket(HTTPS_RX_SOCK_BUF, HTTPS_TX_SOCK_BUF);
            https_slots.push(Https443Slot {
                handle,
                tls: None,
                peer_ipv4: None,
                accepted_at_ms: 0,
                syn_since_ms: None,
                pending_plain_tx: OutboundPlaintext::new(),
                close_after_tx: false,
                handshake_deadline_ms: 0,
                request_deadline_ms: None,
                body_authorized: false,
                idle_deadline_ms: 0,
                closing_since_ms: None,
            });
        }

        kinfo!(
            "UnikernelServer ready: TCP/80 ({} slots), TCP/443 ({} slots), cert_sha256={}",
            HTTP_SLOT_COUNT,
            HTTPS_SLOT_COUNT,
            tls_mgr.fingerprint()
        );

        Ok(Self {
            redirect_host: net.ipv4_str.clone(),
            net,
            store,
            tls_mgr,
            auth_guard,
            timeouts: TimeoutCounters::default(),
            http_slots,
            https_slots,
        })
    }

    /// サーバーのネットワーク送受信・TLS・HTTP・MCP・NTPを1ティック駆動する
    pub fn poll_once<D: Device, C: Clock>(
        &mut self,
        net_dev: &mut D,
        clock: &mut C,
        heap_stats: HeapStats,
    ) {
        self.net.poll(net_dev, clock);
        let now_ms = clock.monotonic_ms();

        self.drive_http80_slots(now_ms);
        self.drive_https443_slots(now_ms, clock, heap_stats);

        // 生成された応答パケットを即座にワイヤへ送出するためもう1回 iface.poll を回す
        self.net.poll(net_dev, clock);
    }

    /// ポート転送がある場合に、外側の HTTPS アドレスを指定する。
    pub fn set_redirect_endpoint(&mut self, endpoint: core::net::SocketAddrV4) {
        self.redirect_host = format!("{endpoint}");
    }

    fn drive_http80_slots(&mut self, now_ms: u64) {
        for slot in &mut self.http_slots {
            let sock = self.net.sockets.get_mut::<TcpSocket>(slot.handle);

            match sock.state() {
                TcpState::Closed => {
                    slot.rx_buf.clear();
                    slot.tx_buf.clear();
                    slot.tx_pos = 0;
                    slot.syn_since_ms = None;
                    slot.active_since_ms = None;
                    slot.closing_since_ms = None;
                    let _ = sock.listen(HTTP_PORT);
                    continue;
                }
                TcpState::Listen => {
                    slot.syn_since_ms = None;
                    continue;
                }
                TcpState::SynReceived => {
                    let syn_t = *slot.syn_since_ms.get_or_insert(now_ms);
                    if now_ms.saturating_sub(syn_t) > SYN_RECV_TIMEOUT_MS {
                        sock.abort();
                        slot.syn_since_ms = None;
                    }
                    continue;
                }
                TcpState::TimeWait
                | TcpState::CloseWait
                | TcpState::FinWait1
                | TcpState::FinWait2
                | TcpState::Closing
                | TcpState::LastAck => {
                    if let Some(close_t) = slot.closing_since_ms {
                        if now_ms.saturating_sub(close_t) > CLOSING_LINGER_TIMEOUT_MS {
                            sock.abort();
                        }
                    } else {
                        slot.closing_since_ms = Some(now_ms);
                    }
                }
                _ => {}
            }

            if slot.active_since_ms.is_none() {
                slot.active_since_ms = Some(now_ms);
            }
            if let Some(start_ms) = slot.active_since_ms
                && now_ms.saturating_sub(start_ms) > HTTP80_DEADLINE_MS
            {
                sock.abort();
                continue;
            }

            // リクエスト受信（まだ応答生成前の場合のみ）
            if slot.tx_buf.is_empty() && sock.can_recv() {
                let mut overflow = false;
                let _ = sock.recv(|data| {
                    let avail = (crate::http::MAX_HEADER_BYTES + 64).saturating_sub(slot.rx_buf.len());
                    if data.len() > avail {
                        overflow = true;
                        (data.len(), ())
                    } else {
                        slot.rx_buf.extend_from_slice(data);
                        (data.len(), ())
                    }
                });

                if overflow {
                    slot.tx_buf = b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
                } else {
                    match try_parse_http_request(&slot.rx_buf) {
                        Ok((req, _)) => {
                            slot.tx_buf = build_https_redirect_response(&req, &self.redirect_host);
                        }
                        Err(ParseState::Incomplete) => {}
                        Err(_) => {
                            slot.tx_buf = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
                        }
                    }
                }
            }

            // リダイレクト応答の送信とクローズ
            if slot.tx_pos < slot.tx_buf.len() && sock.can_send() {
                if let Ok(sent) = sock.send_slice(&slot.tx_buf[slot.tx_pos..]) {
                    slot.tx_pos += sent;
                }
                if slot.tx_pos >= slot.tx_buf.len() {
                    sock.close();
                    slot.closing_since_ms = Some(now_ms);
                }
            } else if slot.tx_buf.is_empty() && !sock.may_recv() {
                sock.close();
                slot.closing_since_ms = Some(now_ms);
            }
        }
    }

    fn drive_https443_slots<C: Clock>(&mut self, now_ms: u64, clock: &C, heap_stats: HeapStats) {
        for idx in 0..self.https_slots.len() {
            let handle = self.https_slots[idx].handle;
            let other_large_upload_active = self
                .https_slots
                .iter()
                .enumerate()
                .any(|(i, s)| i != idx && s.tls.is_some() && s.body_authorized);
            let (sock_state, remote_ipv4) = {
                let sock = self.net.sockets.get_mut::<TcpSocket>(handle);
                let ip = sock.remote_endpoint().map(|ep| match ep.addr {
                    #[allow(unreachable_patterns)]
                    smoltcp::wire::IpAddress::Ipv4(v4) => v4.octets(),
                    #[allow(unreachable_patterns)]
                    _ => [0, 0, 0, 0],
                });
                (sock.state(), ip)
            };

            match sock_state {
                TcpState::Closed => {
                    let slot = &mut self.https_slots[idx];
                    slot.tls = None;
                    slot.peer_ipv4 = None;
                    slot.syn_since_ms = None;
                    slot.pending_plain_tx.clear();
                    slot.close_after_tx = false;
                    slot.request_deadline_ms = None;
                    slot.body_authorized = false;
                    slot.closing_since_ms = None;
                    let sock = self.net.sockets.get_mut::<TcpSocket>(handle);
                    let _ = sock.listen(HTTPS_PORT);
                    continue;
                }
                TcpState::Listen => {
                    self.https_slots[idx].syn_since_ms = None;
                    continue;
                }
                TcpState::SynReceived => {
                    let syn_t = *self.https_slots[idx].syn_since_ms.get_or_insert(now_ms);
                    if now_ms.saturating_sub(syn_t) > SYN_RECV_TIMEOUT_MS {
                        let sock = self.net.sockets.get_mut::<TcpSocket>(handle);
                        sock.abort();
                        self.https_slots[idx].syn_since_ms = None;
                    }
                    continue;
                }
                _ => {}
            }

            // 接続確立時に単一IPの同時接続上限 (MAX_HTTPS_CONNS_PER_IP) を超えていれば同一IPの最古スロットを回収
            if self.https_slots[idx].tls.is_none() && self.https_slots[idx].closing_since_ms.is_none()
            {
                if let Some(ip) = remote_ipv4 {
                    let mut same_ip_count = 0usize;
                    let mut oldest_slot_idx: Option<(usize, u64)> = None;
                    for (other_i, other) in self.https_slots.iter().enumerate() {
                        if other_i != idx && other.tls.is_some() && other.peer_ipv4 == Some(ip) {
                            same_ip_count += 1;
                            if oldest_slot_idx.is_none_or(|(_, t)| other.accepted_at_ms < t) {
                                oldest_slot_idx = Some((other_i, other.accepted_at_ms));
                            }
                        }
                    }
                    if same_ip_count >= MAX_HTTPS_CONNS_PER_IP
                        && let Some((evict_idx, _)) = oldest_slot_idx
                    {
                        let evict_handle = self.https_slots[evict_idx].handle;
                        self.net.sockets.get_mut::<TcpSocket>(evict_handle).abort();
                        let evicted = &mut self.https_slots[evict_idx];
                        evicted.tls = None;
                        evicted.peer_ipv4 = None;
                        evicted.pending_plain_tx.clear();
                        evicted.request_deadline_ms = None;
                        evicted.body_authorized = false;
                        evicted.closing_since_ms = None;
                    }
                }

                match self.tls_mgr.new_session() {
                    Ok(session) => {
                        let slot = &mut self.https_slots[idx];
                        slot.tls = Some(session);
                        slot.peer_ipv4 = remote_ipv4;
                        slot.accepted_at_ms = now_ms;
                        slot.syn_since_ms = None;
                        slot.pending_plain_tx.clear();
                        slot.close_after_tx = false;
                        slot.handshake_deadline_ms = now_ms + TLS_HANDSHAKE_TIMEOUT_MS;
                        // 初回リクエストヘッダ完了までの絶対期限を同時にセット (Slowloris 防止)
                        slot.request_deadline_ms =
                            Some(now_ms + TLS_HANDSHAKE_TIMEOUT_MS + HTTPS_HEADER_DEADLINE_MS);
                        slot.body_authorized = false;
                        slot.idle_deadline_ms = now_ms + HTTPS_IDLE_TIMEOUT_MS;
                    }
                    Err(_) => {
                        self.net.sockets.get_mut::<TcpSocket>(handle).abort();
                        continue;
                    }
                }
            }

            let slot = &mut self.https_slots[idx];
            let sock = self.net.sockets.get_mut::<TcpSocket>(handle);

            // クローズ待機中のタイムアウト回収
            if let Some(close_t) = slot.closing_since_ms {
                if now_ms.saturating_sub(close_t) > CLOSING_LINGER_TIMEOUT_MS
                    || sock.state() == TcpState::TimeWait
                {
                    sock.abort();
                }
                continue;
            }

            let Some(tls) = slot.tls.as_mut() else {
                continue;
            };

            // ハンドシェイクタイムアウト・リクエスト絶対タイムアウト・アイドルタイムアウト強制
            if !tls.is_handshake_complete() && now_ms > slot.handshake_deadline_ms {
                self.timeouts.tls_handshake = self.timeouts.tls_handshake.saturating_add(1);
                sock.abort();
                slot.tls = None;
                continue;
            }
            if let Some(req_dl) = slot.request_deadline_ms
                && now_ms > req_dl
            {
                self.timeouts.https_request = self.timeouts.https_request.saturating_add(1);
                sock.abort();
                slot.tls = None;
                continue;
            }
            if now_ms > slot.idle_deadline_ms {
                sock.abort();
                slot.tls = None;
                continue;
            }

            // 1. TCP -> TLS 暗号文フィード (※ 小分け送信では idle_deadline_ms や request_deadline_ms を延長しない!)
            let mut feed_err = false;
            while sock.can_recv() {
                let res = sock.recv(|data| {
                    if data.is_empty() {
                        return (0, Ok(()));
                    }
                    let r = tls.feed_incoming_tls(data);
                    (data.len(), r)
                });
                match res {
                    Ok(Ok(())) => {}
                    Ok(Err(_)) => {
                        feed_err = true;
                        break;
                    }
                    Err(_) => break,
                }
            }
            if feed_err {
                sock.abort();
                slot.tls = None;
                continue;
            }

            // 2. TLS ステートマシン駆動
            if tls
                .drive(&mut slot.pending_plain_tx, slot.close_after_tx)
                .is_err()
            {
                // TLS アラートがあれば1回だけ送出して切断
                if sock.can_send() && tls.has_pending_outgoing_tls() {
                    let _ = sock.send(|tx_buf| {
                        let n = tls.drain_outgoing_tls(tx_buf);
                        (n, ())
                    });
                }
                sock.close();
                slot.tls = None;
                slot.closing_since_ms = Some(now_ms);
                continue;
            }

            // 3. 復号済み HTTP/1.1 リクエストのディスパッチ
            if slot.pending_plain_tx.is_empty()
                && !slot.close_after_tx
                && !tls.decrypted_rx.is_empty()
            {
                // Keep-Alive 2発目以降のリクエスト先頭バイト到着時に絶対期限を開始
                if slot.request_deadline_ms.is_none() {
                    slot.request_deadline_ms = Some(now_ms + HTTPS_HEADER_DEADLINE_MS);
                }

                match try_parse_http_request(&tls.decrypted_rx) {
                    Ok((req, consumed)) => {
                        tls.decrypted_rx.drain(..consumed);
                        tls.reset_body_capacity();
                        slot.request_deadline_ms = None;
                        slot.body_authorized = false;
                        slot.idle_deadline_ms = now_ms + HTTPS_IDLE_TIMEOUT_MS;
                        let keep_alive = req.wants_keep_alive();
                        let peer_ip = slot.peer_ipv4;

                        dispatch_https_request(
                            &req,
                            peer_ip,
                            &mut self.auth_guard,
                            &mut self.store,
                            &mut self.tls_mgr,
                            clock,
                            &ServerRuntimeMetrics {
                                heap: heap_stats,
                                timeouts: self.timeouts,
                            },
                            keep_alive,
                            &mut slot.pending_plain_tx,
                        );
                        if !keep_alive {
                            slot.close_after_tx = true;
                        }
                        let _ = tls.drive(&mut slot.pending_plain_tx, slot.close_after_tx);
                    }
                    Err(ParseState::Incomplete) => {
                        // H5対策: ボディ全量到着前でもヘッダ (`\r\n\r\n`) が届いていれば即座にパス・メソッド・MCPトークンを先行検査する
                        if !slot.body_authorized
                            && let Ok(preview) = try_parse_http_headers(&tls.decrypted_rx)
                        {
                            let path_only = preview
                                .target
                                .split_once('?')
                                .map(|(p, _)| p)
                                .unwrap_or(preview.target.as_str());
                            let total_needed = preview.body_start_offset + preview.content_length;

                            if path_only == "/_mcp" || path_only == "/mcp" {
                                match self.auth_guard.verify_auth_header(
                                    preview.header("authorization"),
                                    slot.peer_ipv4,
                                    now_ms,
                                ) {
                                    AuthOutcome::Unauthorized => {
                                        tls.decrypted_rx.clear();
                                        slot.pending_plain_tx.set_owned(build_https_response(
                                            401,
                                            "Unauthorized",
                                            "application/json; charset=utf-8",
                                            &[("WWW-Authenticate", "Bearer realm=\"mcp\"")],
                                            br#"{"error":"Unauthorized"}"#,
                                            false,
                                            false,
                                        ));
                                        slot.close_after_tx = true;
                                        let _ = tls.drive(&mut slot.pending_plain_tx, true);
                                    }
                                    AuthOutcome::RateLimited => {
                                        tls.decrypted_rx.clear();
                                        slot.pending_plain_tx.set_owned(build_https_response(
                                            429,
                                            "Too Many Requests",
                                            "application/json; charset=utf-8",
                                            &[("Retry-After", "2")],
                                            br#"{"error":"Too Many Requests"}"#,
                                            false,
                                            false,
                                        ));
                                        slot.close_after_tx = true;
                                        let _ = tls.drive(&mut slot.pending_plain_tx, true);
                                    }
                                    AuthOutcome::Authorized => {
                                        if !preview.method.eq_ignore_ascii_case("POST") {
                                            tls.decrypted_rx.clear();
                                            slot.pending_plain_tx.set_owned(build_https_response(
                                                405,
                                                "Method Not Allowed",
                                                "application/json; charset=utf-8",
                                                &[("Allow", "POST")],
                                                br#"{"error":"Method Not Allowed; use POST for MCP Streamable HTTP"}"#,
                                                false,
                                                false,
                                            ));
                                            slot.close_after_tx = true;
                                            let _ = tls.drive(&mut slot.pending_plain_tx, true);
                                        } else if total_needed > DEFAULT_PREAUTH_DECRYPTED_RX_LIMIT
                                            && other_large_upload_active
                                        {
                                            // サーバー全体で同時に大容量MCPボディをバッファできるのは1接続のみに制限
                                            tls.decrypted_rx.clear();
                                            slot.pending_plain_tx.set_owned(build_https_response(
                                                503,
                                                "Service Unavailable",
                                                "application/json; charset=utf-8",
                                                &[("Retry-After", "1")],
                                                br#"{"error":"Another large MCP upload is in progress"}"#,
                                                false,
                                                false,
                                            ));
                                            slot.close_after_tx = true;
                                            let _ = tls.drive(&mut slot.pending_plain_tx, true);
                                        } else if tls.authorize_body_capacity(total_needed).is_err()
                                        {
                                            tls.decrypted_rx.clear();
                                            slot.pending_plain_tx.set_owned(build_https_response(
                                                413,
                                                "Content Too Large",
                                                "text/plain; charset=utf-8",
                                                &[],
                                                b"Content Too Large\n",
                                                false,
                                                false,
                                            ));
                                            slot.close_after_tx = true;
                                            let _ = tls.drive(&mut slot.pending_plain_tx, true);
                                        } else {
                                            slot.body_authorized = true;
                                            slot.request_deadline_ms =
                                                Some(now_ms + HTTPS_AUTH_BODY_DEADLINE_MS);
                                        }
                                    }
                                }
                            } else {
                                // 静的コンテンツ配信パス: GET/HEAD 以外またはボディ付きリクエストは本文を読まずに即時拒否
                                let is_get = preview.method.eq_ignore_ascii_case("GET");
                                let is_head = preview.method.eq_ignore_ascii_case("HEAD");
                                if !is_get && !is_head {
                                    tls.decrypted_rx.clear();
                                    slot.pending_plain_tx.set_owned(build_https_response(
                                        405,
                                        "Method Not Allowed",
                                        "text/plain; charset=utf-8",
                                        &[("Allow", "GET, HEAD")],
                                        b"Method Not Allowed\n",
                                        false,
                                        false,
                                    ));
                                    slot.close_after_tx = true;
                                    let _ = tls.drive(&mut slot.pending_plain_tx, true);
                                } else if preview.content_length > 0 {
                                    tls.decrypted_rx.clear();
                                    slot.pending_plain_tx.set_owned(build_https_response(
                                        413,
                                        "Content Too Large",
                                        "text/plain; charset=utf-8",
                                        &[],
                                        b"Static GET/HEAD does not accept a request body\n",
                                        false,
                                        is_head,
                                    ));
                                    slot.close_after_tx = true;
                                    let _ = tls.drive(&mut slot.pending_plain_tx, true);
                                }
                            }
                        }

                        if tls.is_closed_or_closing() || !sock.may_recv() {
                            slot.close_after_tx = true;
                        }
                    }
                    Err(ParseState::HeadersTooLarge) => {
                        slot.pending_plain_tx.set_owned(build_https_response(
                            431,
                            "Request Header Fields Too Large",
                            "text/plain; charset=utf-8",
                            &[],
                            b"Request Header Fields Too Large\n",
                            false,
                            false,
                        ));
                        slot.close_after_tx = true;
                        let _ = tls.drive(&mut slot.pending_plain_tx, true);
                    }
                    Err(ParseState::PayloadTooLarge) => {
                        slot.pending_plain_tx.set_owned(build_https_response(
                            413,
                            "Content Too Large",
                            "text/plain; charset=utf-8",
                            &[],
                            b"Content Too Large\n",
                            false,
                            false,
                        ));
                        slot.close_after_tx = true;
                        let _ = tls.drive(&mut slot.pending_plain_tx, true);
                    }
                    Err(ParseState::NotImplemented) => {
                        slot.pending_plain_tx.set_owned(build_https_response(
                            501,
                            "Not Implemented",
                            "text/plain; charset=utf-8",
                            &[],
                            b"Not Implemented\n",
                            false,
                            false,
                        ));
                        slot.close_after_tx = true;
                        let _ = tls.drive(&mut slot.pending_plain_tx, true);
                    }
                    Err(ParseState::BadRequest(msg)) => {
                        slot.pending_plain_tx.set_owned(build_https_response(
                            400,
                            "Bad Request",
                            "text/plain; charset=utf-8",
                            &[],
                            msg.as_bytes(),
                            false,
                            false,
                        ));
                        slot.close_after_tx = true;
                        let _ = tls.drive(&mut slot.pending_plain_tx, true);
                    }
                }
            }

            // 4. TLS 暗号文出力 -> TCP 送信バッファ（TCP送信窓に空きがある分だけストリーミング暗号化して送り出す: M2対策）
            loop {
                let mut progressed = false;
                while sock.can_send() && tls.has_pending_outgoing_tls() {
                    let sent = sock.send(|tx_buf| {
                        let n = tls.drain_outgoing_tls(tx_buf);
                        (n, n)
                    });
                    match sent {
                        Ok(n) if n > 0 => {
                            slot.idle_deadline_ms = now_ms + HTTPS_IDLE_TIMEOUT_MS;
                            progressed = true;
                        }
                        _ => break,
                    }
                }
                if sock.can_send() && !slot.pending_plain_tx.is_empty() {
                    if tls
                        .drive(&mut slot.pending_plain_tx, slot.close_after_tx)
                        .is_err()
                    {
                        break;
                    }
                    if tls.has_pending_outgoing_tls() {
                        continue;
                    }
                }
                if !progressed {
                    break;
                }
            }

            // 5. クローズ完了判定
            let remote_eof = !sock.may_recv();
            if (tls.is_closed_or_closing() || remote_eof)
                && slot.pending_plain_tx.is_empty()
                && !tls.has_pending_outgoing_tls()
            {
                sock.close();
                slot.tls = None;
                slot.closing_since_ms = Some(now_ms);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn dispatch_https_request<B: BlockDevice, C: Clock>(
    req: &crate::http::HttpRequest,
    peer_ipv4: Option<[u8; 4]>,
    auth: &mut McpAuthGuard,
    store: &mut AtomicStore<B>,
    tls_mgr: &mut TlsManager,
    clock: &C,
    metrics: &ServerRuntimeMetrics,
    keep_alive: bool,
    out_tx: &mut OutboundPlaintext,
) {
    // クエリ文字列 (`?v=1` 等) を分離してクリーンパスを取り出す
    let path_only = req
        .target
        .split_once('?')
        .map(|(p, _)| p)
        .unwrap_or(req.target.as_str());

    if path_only == "/_mcp" || path_only == "/mcp" {
        out_tx.set_owned(handle_mcp_http_request(
            req, peer_ipv4, auth, store, tls_mgr, clock, metrics, keep_alive,
        ));
        return;
    }

    let is_head = req.method.eq_ignore_ascii_case("HEAD");
    let is_get = req.method.eq_ignore_ascii_case("GET");
    if !is_get && !is_head {
        out_tx.set_owned(build_https_response(
            405,
            "Method Not Allowed",
            "text/plain; charset=utf-8",
            &[("Allow", "GET, HEAD")],
            b"Method Not Allowed\n",
            keep_alive,
            is_head,
        ));
        return;
    }

    match store.get_file_by_url_path(path_only) {
        Ok(file) => {
            let etag_val = format!("\"{}\"", hex_encode_32(&file.sha256));
            let unchanged = req.headers.iter().any(|(k, v)| {
                k.eq_ignore_ascii_case("if-none-match") && if_none_match(v, &etag_val)
            });
            let hdr_bytes = build_https_response_header(
                if unchanged { 304 } else { 200 },
                if unchanged { "Not Modified" } else { "OK" },
                &file.content_type,
                &[
                    ("ETag", &etag_val),
                    (
                        "Content-Security-Policy",
                        "default-src 'self' data:; script-src 'self'; style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'self'",
                    ),
                ],
                file.data.len(),
                keep_alive,
            );
            if is_head || unchanged {
                out_tx.set_owned(hdr_bytes);
            } else {
                // M2対策: 4 MiB の静的ファイルでも一切メモリ複製せず Arc 参照カウントのみ共有
                out_tx.set_header_and_shared_body(hdr_bytes, Arc::clone(&file.data));
            }
        }
        Err(FsError::NotFound) => out_tx.set_owned(build_https_response(
            404,
            "Not Found",
            "text/html; charset=utf-8",
            &[],
            b"<!doctype html><html><head><meta charset=\"utf-8\"><title>404 Not Found</title></head><body><h1>404 Not Found</h1></body></html>\n",
            keep_alive,
            is_head,
        )),
        Err(FsError::InvalidPath) => out_tx.set_owned(build_https_response(
            400,
            "Bad Request",
            "text/plain; charset=utf-8",
            &[],
            b"Invalid Path\n",
            false,
            is_head,
        )),
        Err(_) => out_tx.set_owned(build_https_response(
            500,
            "Internal Server Error",
            "text/plain; charset=utf-8",
            &[],
            b"Internal Server Error\n",
            false,
            is_head,
        )),
    }
}

// 弱い比較。引用符内のコンマは区切り文字ではない。
fn if_none_match(value: &str, etag: &str) -> bool {
    let mut rest = value.trim_ascii();
    if rest == "*" {
        return true;
    }
    let mut matched = false;
    while !rest.is_empty() {
        if let Some(tail) = rest.strip_prefix(',') {
            rest = tail.trim_ascii_start();
            continue;
        }
        let tag = rest.strip_prefix("W/").unwrap_or(rest);
        let Some((opaque, tail)) = tag.strip_prefix('"').and_then(|v| v.split_once('"')) else {
            return false;
        };
        matched |= &tag[..opaque.len() + 2] == etag;
        rest = tail.trim_ascii_start();
        if !rest.is_empty() && !rest.starts_with(',') {
            return false;
        }
    }
    matched
}

#[cfg(test)]
mod tests {
    use super::if_none_match;

    #[test]
    fn conditional_get_uses_weak_comparison() {
        for value in ["*", "\"a\"", "W/\"a\"", "\"x,y\", W/\"a\" , \"z\""] {
            assert!(if_none_match(value, "\"a\""));
        }
        for value in ["\"A\"", "a", "\"a\"oops", "\"x,a\"", "\"b\", *"] {
            assert!(!if_none_match(value, "\"a\""));
        }
    }
}
