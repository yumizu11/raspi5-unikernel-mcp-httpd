//! RFC 4330 SNTPv4 クライアントパケットの生成と検証（スプーフィング防止 `Originate Timestamp` 照合付き）

/// NTPエポック(1900-01-01) と Unixエポック(1970-01-01) の秒数差
const NTP_TO_UNIX_EPOCH_DIFF: u64 = 2_208_988_800;

/// ビルド時点（2026年）より過去の異常な時刻応答を拒否する下限（2025-01-01T00:00:00Z）
const MIN_REASONABLE_UNIX_SECS: u64 = 1_735_689_600;

pub const NTP_PACKET_LEN: usize = 48;

/// 48バイトのSNTPv4クライアントリクエストを生成する。
/// `nonce_tx_ts` にはCSPRNG等で生成した64bit乱数を渡し、応答の `Originate Timestamp` 検証に使う。
pub fn build_sntp_request(nonce_tx_ts: [u8; 8]) -> [u8; NTP_PACKET_LEN] {
    let mut pkt = [0u8; NTP_PACKET_LEN];
    // LI = 0 (no warning), VN = 4 (IPv4/SNTPv4), Mode = 3 (Client) -> 0b00_100_011 = 0x23
    pkt[0] = 0x23;
    // Transmit Timestamp (bytes 40..48) にランダムノンスを設定
    pkt[40..48].copy_from_slice(&nonce_tx_ts);
    pkt
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NtpError {
    PacketTooShort,
    InvalidModeOrVersion,
    KissOfDeathOrUnsynced,
    OriginateTimestampMismatch,
    UnreasonableTimestamp,
}

/// SNTPv4サーバー応答を検証し、UTC Unix秒を抽出する
pub fn parse_sntp_response(pkt: &[u8], expected_nonce_tx_ts: &[u8; 8]) -> Result<u64, NtpError> {
    if pkt.len() < NTP_PACKET_LEN {
        return Err(NtpError::PacketTooShort);
    }

    let li = (pkt[0] >> 6) & 0x03;
    let version = (pkt[0] >> 3) & 0x07;
    let mode = pkt[0] & 0x07;
    let stratum = pkt[1];

    // Mode 4 (Server) かつ Version 3 or 4 のみ許可
    if mode != 4 || (version != 3 && version != 4) {
        return Err(NtpError::InvalidModeOrVersion);
    }
    // LI == 3 (未同期) または Stratum == 0 (Kiss-o'-Death) や >= 16 を拒否
    if li == 3 || stratum == 0 || stratum >= 16 {
        return Err(NtpError::KissOfDeathOrUnsynced);
    }

    // Originate Timestamp (bytes 24..32) が送信時のノンスと完全一致することを検証
    if &pkt[24..32] != expected_nonce_tx_ts {
        return Err(NtpError::OriginateTimestampMismatch);
    }

    // Transmit Timestamp Seconds (bytes 40..44, Big-Endian)
    let ntp_secs = u32::from_be_bytes(pkt[40..44].try_into().unwrap()) as u64;
    // NTP Era 0 / Era 1 対応（MSB=0の場合は2036年以降のEra 1として +2^32 秒補正）
    let full_ntp_secs = if (ntp_secs & 0x8000_0000) == 0 {
        ntp_secs + (1u64 << 32)
    } else {
        ntp_secs
    };

    let unix_secs = full_ntp_secs
        .checked_sub(NTP_TO_UNIX_EPOCH_DIFF)
        .ok_or(NtpError::UnreasonableTimestamp)?;

    if unix_secs < MIN_REASONABLE_UNIX_SECS {
        return Err(NtpError::UnreasonableTimestamp);
    }

    Ok(unix_secs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sntp_roundtrip_and_spoof_check() {
        let nonce = [1, 2, 3, 4, 5, 6, 7, 8];
        let req = build_sntp_request(nonce);
        assert_eq!(req[0], 0x23);

        let mut resp = [0u8; 48];
        resp[0] = (4 << 3) | 4; // VN=4, Mode=4 (Server)
        resp[1] = 2; // Stratum 2
        resp[24..32].copy_from_slice(&nonce);

        // 2026-12-07 相当の Unix 秒 = 1_796_600_000
        let target_unix: u64 = 1_796_600_000;
        let ntp_sec = (target_unix + NTP_TO_UNIX_EPOCH_DIFF) as u32;
        resp[40..44].copy_from_slice(&ntp_sec.to_be_bytes());

        assert_eq!(parse_sntp_response(&resp, &nonce).unwrap(), target_unix);

        // ノンス不一致（スプーフィング）は拒否されること
        let wrong_nonce = [9; 8];
        assert_eq!(
            parse_sntp_response(&resp, &wrong_nonce),
            Err(NtpError::OriginateTimestampMismatch)
        );
    }
}
