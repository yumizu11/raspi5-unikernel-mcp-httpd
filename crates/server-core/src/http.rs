//! セキュリティ強化型 HTTP/1.1 リクエストパーサ & レスポンスビルダ
//!
//! 対策済み脅威:
//! - HTTP Request Smuggling (RFC 9112: `Transfer-Encoding` と `Content-Length` の同時指定・重複CLを即時400拒否)
//! - CRLF Injection / Header Injection (制御文字・ヌルバイトの厳格拒否)
//! - Open Redirect (設定済み HTTPS 宛先への固定と `//` スキーム相対パス拒否)
//! - メモリ枯渇 DoS (ヘッダ最大8KiB・最大64個・ボディ最大6MiBをバッファ確保前に強制)

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

pub const MAX_HEADER_BYTES: usize = 8 * 1024;
pub const MAX_HEADER_COUNT: usize = 64;
/// 4 MiB バイナリの Base64 + JSON ラッパーを許容しつつ巨大アップロードを遮断する上限 (6 MiB)
pub const MAX_BODY_BYTES: usize = 6 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpHeaderPreview {
    pub method: String,
    pub target: String,
    pub version_minor: u8,
    pub headers: Vec<(String, String)>,
    pub content_length: usize,
    pub body_start_offset: usize,
}

impl HttpHeaderPreview {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: String,
    pub target: String,
    pub version_minor: u8,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn wants_keep_alive(&self) -> bool {
        match self.header("connection") {
            Some(v) if v.eq_ignore_ascii_case("close") => false,
            Some(v) if v.eq_ignore_ascii_case("keep-alive") => true,
            _ => self.version_minor >= 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseState {
    Incomplete,
    BadRequest(&'static str),
    HeadersTooLarge,
    PayloadTooLarge,
    NotImplemented,
}

/// ストリーム受信バッファから HTTP/1.1 リクエストヘッダ部のみを先行パース・検証する (H5対策)。
/// ボディ受信完了前であっても `\r\n\r\n` が到着していればメソッド・パス・`Authorization`・`Content-Length` を検査できる。
pub fn try_parse_http_headers(buf: &[u8]) -> Result<HttpHeaderPreview, ParseState> {
    let hdr_end_pos = find_double_crlf(buf);
    if hdr_end_pos.is_none() {
        if buf.len() > MAX_HEADER_BYTES {
            return Err(ParseState::HeadersTooLarge);
        }
        return Err(ParseState::Incomplete);
    }
    let hdr_end = hdr_end_pos.unwrap();
    if hdr_end > MAX_HEADER_BYTES {
        return Err(ParseState::HeadersTooLarge);
    }

    let hdr_slice = &buf[..hdr_end];
    // ヌルバイトを完全拒否
    if hdr_slice.contains(&0) {
        return Err(ParseState::BadRequest("Null byte in HTTP header"));
    }
    let hdr_str =
        core::str::from_utf8(hdr_slice).map_err(|_| ParseState::BadRequest("Invalid UTF-8"))?;

    let mut lines = hdr_str.split("\r\n");
    let req_line = lines
        .next()
        .ok_or(ParseState::BadRequest("Missing request line"))?;
    if has_forbidden_ctl(req_line) {
        return Err(ParseState::BadRequest("Control char in request line"));
    }

    let mut parts = req_line.split(' ');
    let method = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or(ParseState::BadRequest("Invalid method"))?;
    let target = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or(ParseState::BadRequest("Invalid target"))?;
    let version = parts
        .next()
        .ok_or(ParseState::BadRequest("Missing HTTP version"))?;
    if parts.next().is_some() {
        return Err(ParseState::BadRequest("Extra spaces in request line"));
    }

    let version_minor = match version {
        "HTTP/1.1" => 1,
        "HTTP/1.0" => 0,
        _ => return Err(ParseState::BadRequest("Unsupported HTTP version")),
    };

    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut has_transfer_encoding = false;
    let mut has_host = false;

    for line in lines {
        if line.is_empty() {
            break;
        }
        if headers.len() >= MAX_HEADER_COUNT {
            return Err(ParseState::HeadersTooLarge);
        }
        if has_forbidden_ctl(line) {
            return Err(ParseState::BadRequest("Control char in header"));
        }
        // Obs-fold (先頭空白行継続) は RFC 9112 に従い拒否 (Smuggling防止)
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(ParseState::BadRequest("Obs-fold rejected"));
        }

        let (raw_name, raw_val) = line
            .split_once(':')
            .ok_or(ParseState::BadRequest("Malformed header line"))?;
        if raw_name.is_empty() || !is_valid_tchar_token(raw_name) {
            return Err(ParseState::BadRequest("Invalid header name"));
        }
        let val = raw_val.trim_matches([' ', '\t']);

        if raw_name.eq_ignore_ascii_case("host") {
            if has_host {
                return Err(ParseState::BadRequest("Duplicate Host header"));
            }
            if !is_safe_host_value(val) {
                return Err(ParseState::BadRequest("Invalid Host header"));
            }
            has_host = true;
        } else if raw_name.eq_ignore_ascii_case("transfer-encoding") {
            has_transfer_encoding = true;
        } else if raw_name.eq_ignore_ascii_case("content-length") {
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ParseState::BadRequest("Invalid Content-Length"));
            }
            let parsed = val
                .parse::<usize>()
                .map_err(|_| ParseState::PayloadTooLarge)?;
            if parsed > MAX_BODY_BYTES {
                return Err(ParseState::PayloadTooLarge);
            }
            if let Some(prev) = content_length
                && prev != parsed
            {
                return Err(ParseState::BadRequest("Conflicting Content-Length"));
            }
            content_length = Some(parsed);
        }

        headers.push((raw_name.to_ascii_lowercase(), val.to_string()));
    }

    if version_minor == 1 && !has_host {
        return Err(ParseState::BadRequest("Missing Host header in HTTP/1.1"));
    }

    // RFC 9112: Transfer-Encoding と Content-Length の同時存在は Request Smuggling 防止のため即時拒否
    if has_transfer_encoding {
        if content_length.is_some() {
            return Err(ParseState::BadRequest(
                "Both Transfer-Encoding and Content-Length present",
            ));
        }
        return Err(ParseState::NotImplemented);
    }

    Ok(HttpHeaderPreview {
        method: method.to_string(),
        target: target.to_string(),
        version_minor,
        headers,
        content_length: content_length.unwrap_or(0),
        body_start_offset: hdr_end + 4, // "\r\n\r\n" の直後
    })
}

/// ストリーム受信バッファから1つのHTTP/1.1リクエストをパースする。
/// 成功時は `(HttpRequest, 消費バイト数)` を返す。
pub fn try_parse_http_request(buf: &[u8]) -> Result<(HttpRequest, usize), ParseState> {
    let preview = try_parse_http_headers(buf)?;
    let total_needed = preview.body_start_offset + preview.content_length;

    if buf.len() < total_needed {
        return Err(ParseState::Incomplete);
    }

    let body = buf[preview.body_start_offset..total_needed].to_vec();
    Ok((
        HttpRequest {
            method: preview.method,
            target: preview.target,
            version_minor: preview.version_minor,
            headers: preview.headers,
            body,
        },
        total_needed,
    ))
}

/// ポート80のリクエストに対して安全な `301 Moved Permanently` HTTPS リダイレクト応答を構築する
pub fn build_https_redirect_response(req: &HttpRequest, configured_host: &str) -> Vec<u8> {
    // Location の宛先は起動設定で固定し、クライアントの Host は反映しない。

    // Open Redirect 防止 (`//evil.com` 等を拒否し単一 `/` 始まりのパスのみ許可)
    let safe_path = if req.target.starts_with('/')
        && !req.target.starts_with("//")
        && !has_forbidden_ctl(&req.target)
        && !req.target.contains('\\')
    {
        req.target.as_str()
    } else {
        "/"
    };

    let location = format!("https://{}{}", configured_host, safe_path);
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(b"HTTP/1.1 301 Moved Permanently\r\n");
    out.extend_from_slice(format!("Location: {}\r\n", location).as_bytes());
    out.extend_from_slice(b"Content-Length: 0\r\n");
    out.extend_from_slice(b"Connection: close\r\n");
    out.extend_from_slice(b"Server: unikernel-httpd\r\n\r\n");
    out
}

/// 標準セキュリティヘッダ付きの HTTPS レスポンスヘッダ部のみを構築する（ゼロコピー静的ファイル配信 & M1多層防御用）
pub fn build_https_response_header(
    status_code: u16,
    reason: &str,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    body_len: usize,
    keep_alive: bool,
) -> Vec<u8> {
    let safe_reason = if has_header_break(reason) {
        "OK"
    } else {
        reason
    };
    let safe_ct = if content_type.is_empty() || has_header_break(content_type) {
        "application/octet-stream"
    } else {
        content_type
    };
    let conn_val = if keep_alive { "keep-alive" } else { "close" };
    let mut hdr = format!(
        "HTTP/1.1 {} {}\r\n\
         Server: unikernel-httpd\r\n\
         Strict-Transport-Security: max-age=63072000\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Referrer-Policy: no-referrer\r\n\
         Cross-Origin-Opener-Policy: same-origin\r\n\
         Content-Type: {}\r\n\
         Content-Length: {}\r\n\
         Connection: {}\r\n",
        status_code, safe_reason, safe_ct, body_len, conn_val
    );

    for &(k, v) in extra_headers {
        // M1多層防御: CR/LF/NUL や不正なヘッダ名を含む追加ヘッダは絶対に出力しない
        if is_valid_tchar_token(k) && !has_header_break(v) {
            hdr.push_str(k);
            hdr.push_str(": ");
            hdr.push_str(v);
            hdr.push_str("\r\n");
        }
    }
    hdr.push_str("\r\n");
    hdr.into_bytes()
}

/// 標準セキュリティヘッダ付きの HTTPS レスポンス（ヘッダ＋ボディ一体）を構築する
pub fn build_https_response(
    status_code: u16,
    reason: &str,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
    keep_alive: bool,
    head_only: bool,
) -> Vec<u8> {
    let mut out = build_https_response_header(
        status_code,
        reason,
        content_type,
        extra_headers,
        body.len(),
        keep_alive,
    );
    if !head_only && !body.is_empty() {
        out.extend_from_slice(body);
    }
    out
}

#[inline]
fn has_header_break(s: &str) -> bool {
    s.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0))
}

pub fn hex_encode_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(64);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0F) as usize] as char);
    }
    s
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn has_forbidden_ctl(s: &str) -> bool {
    s.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7F)
}

fn is_valid_tchar_token(s: &str) -> bool {
    s.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^'
                    | b'_' | b'`' | b'|' | b'~'
            )
    })
}

pub fn is_safe_host_value(host: &str) -> bool {
    if host.is_empty() || host.len() > 255 {
        return false;
    }
    host.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_smuggling_cl_and_te_rejected() {
        let raw = b"POST /_mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        assert!(matches!(
            try_parse_http_request(raw),
            Err(ParseState::BadRequest(_))
        ));
    }

    #[test]
    fn test_open_redirect_blocked() {
        let raw = b"GET //evil.example.com/phish HTTP/1.1\r\nHost: myserver.local:80\r\n\r\n";
        let (req, _) = try_parse_http_request(raw).unwrap();
        let resp = String::from_utf8(build_https_redirect_response(&req, "127.0.0.1")).unwrap();
        assert!(resp.contains("Location: https://127.0.0.1/\r\n"));

        let raw = b"GET /docs/?page=2 HTTP/1.1\r\nHost: evil.example:80\r\n\r\n";
        let (req, _) = try_parse_http_request(raw).unwrap();
        let resp = String::from_utf8(build_https_redirect_response(&req, "192.168.1.50")).unwrap();
        assert!(resp.contains("Location: https://192.168.1.50/docs/?page=2\r\n"));
    }
}
