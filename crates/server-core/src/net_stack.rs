//! `smoltcp` ベースの最小攻撃対象ネットワークスタック（固定IPv4・ARP・NTPクライアント・TCP 80/443専用）
//!
//! - インバウンド開放ポートは TCP 80 および TCP 443 のみ。
//! - NTP (UDP 123) ソケットは時刻同期中のみ一時的にバインドし、設定された NTP サーバーからの
//!   ノンス一致応答のみを受理した直後にクローズする（常時開放UDPポートゼロ）。

use crate::entropy::fill_random_bytes;
use crate::fs::NetworkBootConfig;
use crate::hal::Clock;
use crate::ntp::{NTP_PACKET_LEN, build_sntp_request, parse_sntp_response};
use crate::{kinfo, kwarn};
use alloc::vec;
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::Device;
use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer as TcpSocketBuffer};
use smoltcp::socket::udp::{
    PacketBuffer as UdpPacketBuffer, PacketMetadata as UdpPacketMetadata, Socket as UdpSocket,
};
use smoltcp::time::{Duration as SmolDuration, Instant};
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address};

pub const HTTP_PORT: u16 = 80;
pub const HTTPS_PORT: u16 = 443;
const NTP_PORT: u16 = 123;
const NTP_LOCAL_EPHEMERAL_PORT: u16 = 49152;

/// NTP再同期間隔 (6時間)
const NTP_RESYNC_INTERVAL_MS: u64 = 6 * 3600 * 1000;
/// NTPリトライ間隔 (10秒)
const NTP_RETRY_INTERVAL_MS: u64 = 10 * 1000;
/// NTP応答待ちタイムアウト (3秒)
const NTP_TIMEOUT_MS: u64 = 3 * 1000;

pub struct NtpSyncState {
    udp_handle: SocketHandle,
    ntp_server: Ipv4Address,
    inflight_nonce: Option<([u8; 8], u64)>,
    next_sync_ms: u64,
    ever_synced: bool,
}

pub struct MinimalNetStack<'a> {
    pub iface: Interface,
    pub sockets: SocketSet<'a>,
    pub ntp: NtpSyncState,
    pub ipv4_str: alloc::string::String,
}

impl<'a> MinimalNetStack<'a> {
    pub fn new<D: Device>(
        device: &mut D,
        mac: [u8; 6],
        cfg: &NetworkBootConfig,
        now_ms: u64,
    ) -> Self {
        let hw_addr = HardwareAddress::Ethernet(EthernetAddress(mac));
        let mut iface_cfg = IfaceConfig::new(hw_addr);
        iface_cfg.random_seed = {
            let mut seed_bytes = [0u8; 8];
            let _ = fill_random_bytes(&mut seed_bytes);
            u64::from_le_bytes(seed_bytes)
        };

        let mut iface = Interface::new(iface_cfg, device, Instant::from_millis(now_ms as i64));

        let ip = Ipv4Address::new(
            cfg.ipv4_addr[0],
            cfg.ipv4_addr[1],
            cfg.ipv4_addr[2],
            cfg.ipv4_addr[3],
        );
        let gw = Ipv4Address::new(
            cfg.gateway_ipv4[0],
            cfg.gateway_ipv4[1],
            cfg.gateway_ipv4[2],
            cfg.gateway_ipv4[3],
        );
        let ntp_ip = Ipv4Address::new(
            cfg.ntp_server_ipv4[0],
            cfg.ntp_server_ipv4[1],
            cfg.ntp_server_ipv4[2],
            cfg.ntp_server_ipv4[3],
        );

        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(ip), cfg.prefix_len));
        });
        if cfg.gateway_ipv4 != [0, 0, 0, 0] {
            let _ = iface.routes_mut().add_default_ipv4_route(gw);
        }

        let mut sockets = SocketSet::new(vec![]);

        // NTP専用UDPソケット（同期要求時のみ `bind()` し、普段は `close()` 状態で着信破棄）
        let udp_rx = UdpPacketBuffer::new(vec![UdpPacketMetadata::EMPTY; 2], vec![0u8; 256]);
        let udp_tx = UdpPacketBuffer::new(vec![UdpPacketMetadata::EMPTY; 2], vec![0u8; 256]);
        let udp_sock = UdpSocket::new(udp_rx, udp_tx);
        let udp_handle = sockets.add(udp_sock);

        let ipv4_str = alloc::format!(
            "{}.{}.{}.{}",
            cfg.ipv4_addr[0],
            cfg.ipv4_addr[1],
            cfg.ipv4_addr[2],
            cfg.ipv4_addr[3]
        );

        kinfo!(
            "Network configured: IP={}/{} GW={} NTP={}",
            ipv4_str,
            cfg.prefix_len,
            gw,
            ntp_ip
        );

        Self {
            iface,
            sockets,
            ntp: NtpSyncState {
                udp_handle,
                ntp_server: ntp_ip,
                inflight_nonce: None,
                next_sync_ms: now_ms, // 起動直後に初回NTP同期を実施
                ever_synced: false,
            },
            ipv4_str,
        }
    }

    /// 新しい TCP ソケットを指定バッファサイズで生成して登録する
    pub fn add_tcp_socket(&mut self, rx_bytes: usize, tx_bytes: usize) -> SocketHandle {
        let rx = TcpSocketBuffer::new(vec![0u8; rx_bytes]);
        let tx = TcpSocketBuffer::new(vec![0u8; tx_bytes]);
        let mut sock = TcpSocket::new(rx, tx);
        // Nagle遅延を抑えつつ、無応答ピアに対するTCP再送打ち切りタイムアウトとKeep-Aliveを設定 (H2対策)
        sock.set_nagle_enabled(false);
        sock.set_timeout(Some(SmolDuration::from_secs(15)));
        sock.set_keep_alive(Some(SmolDuration::from_secs(10)));
        self.sockets.add(sock)
    }

    /// ネットワークI/OのポーリングとNTP時刻同期ステートマシンを1ステップ進める
    pub fn poll<D: Device, C: Clock>(&mut self, device: &mut D, clock: &mut C) {
        let now_ms = clock.monotonic_ms();
        if let Some(unix) = clock.wall_clock_unix_secs() {
            crate::tls::set_tls_unix_time(unix);
        }
        let instant = Instant::from_millis(now_ms as i64);
        let _ = self.iface.poll(instant, device, &mut self.sockets);
        self.drive_ntp(now_ms, clock);
    }

    fn drive_ntp<C: Clock>(&mut self, now_ms: u64, clock: &mut C) {
        if self.ntp.ntp_server.is_unspecified() {
            return;
        }

        let sock = self.sockets.get_mut::<UdpSocket>(self.ntp.udp_handle);

        // 送信中リクエストの応答確認またはタイムアウト処理
        if let Some((expected_nonce, deadline_ms)) = self.ntp.inflight_nonce {
            if sock.can_recv()
                && let Ok((data, meta)) = sock.recv()
            {
                let expected_ep = IpEndpoint::new(IpAddress::Ipv4(self.ntp.ntp_server), NTP_PORT);
                if meta.endpoint == expected_ep && data.len() >= NTP_PACKET_LEN {
                    match parse_sntp_response(data, &expected_nonce) {
                        Ok(unix_secs) => {
                            clock.set_wall_clock_unix_secs(unix_secs);
                            self.ntp.ever_synced = true;
                            self.ntp.inflight_nonce = None;
                            self.ntp.next_sync_ms = now_ms + NTP_RESYNC_INTERVAL_MS;
                            sock.close(); // 同期完了後はUDPポートを閉鎖
                            kinfo!("NTP time synchronized: unix_secs={}", unix_secs);
                            return;
                        }
                        Err(e) => {
                            kwarn!("NTP response rejected: {:?}", e);
                        }
                    }
                }
            }

            if now_ms >= deadline_ms {
                self.ntp.inflight_nonce = None;
                self.ntp.next_sync_ms = now_ms + NTP_RETRY_INTERVAL_MS;
                sock.close();
            }
            return;
        }

        // 次回同期時刻に達していれば一時的にバインドして1パケット送信
        if now_ms >= self.ntp.next_sync_ms {
            if !sock.is_open() && sock.bind(NTP_LOCAL_EPHEMERAL_PORT).is_err() {
                self.ntp.next_sync_ms = now_ms + NTP_RETRY_INTERVAL_MS;
                return;
            }
            if sock.can_send() {
                let mut nonce = [0u8; 8];
                if fill_random_bytes(&mut nonce).is_ok() {
                    let pkt = build_sntp_request(nonce);
                    let remote = IpEndpoint::new(IpAddress::Ipv4(self.ntp.ntp_server), NTP_PORT);
                    if sock.send_slice(&pkt, remote).is_ok() {
                        self.ntp.inflight_nonce = Some((nonce, now_ms + NTP_TIMEOUT_MS));
                        return;
                    }
                }
            }
            sock.close();
            self.ntp.next_sync_ms = now_ms + NTP_RETRY_INTERVAL_MS;
        }
    }
}
