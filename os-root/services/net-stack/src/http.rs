// services/net-stack/src/http.rs
// 階段 18C-2：純安全 no_std / 零堆分配 HTTP/1.1 GET Client（複用 TcpClient，支援 Content-Length / chunked / EOF）

use crate::{parse_ipv4, NetFrameIo, NetStack, TcpClient, TcpError};

pub const HTTP_DEFAULT_PORT: u16 = 80;
pub const HTTP_MAX_HEADER_BYTES: usize = 8192;
pub const HTTP_MAX_REQ_BYTES: usize = 2048;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HttpError {
    InvalidUrl,
    BadResponse,
    HeaderTooLarge,
    InvalidChunkedEncoding,
    Tcp(TcpError),
    Tls(crate::tls13::TlsError<TcpError>),
}

impl From<TcpError> for HttpError {
    fn from(e: TcpError) -> Self {
        Self::Tcp(e)
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ParsedHttpUrl<'a> {
    pub host: &'a str,
    pub port: u16,
    pub path: &'a str,
    pub literal_ipv4: Option<[u8; 4]>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct HttpResponseInfo {
    pub status_code: u16,
    pub content_length: Option<usize>,
    pub chunked: bool,
    pub body_len: usize,
    pub total_body_seen: usize,
    pub truncated: bool,
    pub header_bytes: usize,
}

fn has_bad_http_char(s: &str) -> bool {
    s.bytes().any(|b| b <= 0x20 || b == 0x7F)
}

/// 解析 `http://host[:port][/path]`（拒絕非 HTTP 協定、userinfo `@` 與 CR/LF 控制字元防注入）
pub fn parse_http_url(url: &str) -> Result<ParsedHttpUrl<'_>, HttpError> {
    let trimmed = url.trim();
    if trimmed.len() < 8 || !trimmed[..7].eq_ignore_ascii_case("http://") {
        return Err(HttpError::InvalidUrl);
    }
    let after_scheme = &trimmed[7..];
    // 剔除 #fragment
    let no_frag = match after_scheme.find('#') {
        Some(i) => &after_scheme[..i],
        None => after_scheme,
    };
    let (authority, path) = match no_frag.find('/') {
        Some(i) => (&no_frag[..i], &no_frag[i..]),
        None => {
            if no_frag.contains('?') {
                return Err(HttpError::InvalidUrl);
            }
            (no_frag, "/")
        }
    };
    if authority.is_empty()
        || has_bad_http_char(authority)
        || has_bad_http_char(path)
        || authority.contains('@')
        || authority.starts_with('[')
    {
        return Err(HttpError::InvalidUrl);
    }
    let (host, port) = match authority.rfind(':') {
        Some(colon) => {
            let h = &authority[..colon];
            let p_str = &authority[colon + 1..];
            if h.is_empty() || h.contains(':') || p_str.is_empty() {
                return Err(HttpError::InvalidUrl);
            }
            let p: u16 = p_str.parse().map_err(|_| HttpError::InvalidUrl)?;
            if p == 0 {
                return Err(HttpError::InvalidUrl);
            }
            (h, p)
        }
        None => (authority, HTTP_DEFAULT_PORT),
    };
    if host.is_empty() || host.len() > 253 {
        return Err(HttpError::InvalidUrl);
    }
    Ok(ParsedHttpUrl {
        host,
        port,
        path,
        literal_ipv4: parse_ipv4(host),
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    if buf.len() < 4 {
        return None;
    }
    let mut i = 0usize;
    while i + 3 < buf.len() {
        if buf[i] == b'\r' && buf[i + 1] == b'\n' && buf[i + 2] == b'\r' && buf[i + 3] == b'\n' {
            return Some(i + 4);
        }
        i += 1;
    }
    None
}

fn trim_ascii(bytes: &[u8]) -> &[u8] {
    let mut lo = 0usize;
    let mut hi = bytes.len();
    while lo < hi && (bytes[lo] == b' ' || bytes[lo] == b'\t' || bytes[lo] == b'\r') {
        lo += 1;
    }
    while hi > lo && (bytes[hi - 1] == b' ' || bytes[hi - 1] == b'\t' || bytes[hi - 1] == b'\r') {
        hi -= 1;
    }
    &bytes[lo..hi]
}

fn parse_ascii_usize(bytes: &[u8]) -> Option<usize> {
    let b = trim_ascii(bytes);
    if b.is_empty() {
        return None;
    }
    let mut val = 0usize;
    for &c in b {
        if !c.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add((c - b'0') as usize)?;
    }
    Some(val)
}

fn contains_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() || haystack.len() < needle_lower.len() {
        return false;
    }
    let mut i = 0usize;
    while i + needle_lower.len() <= haystack.len() {
        if haystack[i..i + needle_lower.len()].eq_ignore_ascii_case(needle_lower) {
            return true;
        }
        i += 1;
    }
    false
}

/// 解析 HTTP/1.x 回應標頭（`head` 須包含結尾 `\r\n\r\n`）
pub fn parse_http_response_head(head: &[u8]) -> Result<(u16, Option<usize>, bool), HttpError> {
    let mut line_start = 0usize;
    let mut first_line = true;
    let mut status_code = 0u16;
    let mut content_length: Option<usize> = None;
    let mut chunked = false;

    let mut i = 0usize;
    while i + 1 < head.len() {
        if head[i] == b'\r' && head[i + 1] == b'\n' {
            let line = &head[line_start..i];
            line_start = i + 2;
            i += 2;
            if line.is_empty() {
                break;
            }
            if first_line {
                first_line = false;
                if line.len() < 12 || !line[..5].eq_ignore_ascii_case(b"HTTP/") {
                    return Err(HttpError::BadResponse);
                }
                let sp = line.iter().position(|&c| c == b' ').ok_or(HttpError::BadResponse)?;
                if sp + 4 > line.len() {
                    return Err(HttpError::BadResponse);
                }
                let d0 = line[sp + 1];
                let d1 = line[sp + 2];
                let d2 = line[sp + 3];
                if !d0.is_ascii_digit() || !d1.is_ascii_digit() || !d2.is_ascii_digit() {
                    return Err(HttpError::BadResponse);
                }
                status_code = ((d0 - b'0') as u16) * 100
                    + ((d1 - b'0') as u16) * 10
                    + ((d2 - b'0') as u16);
            } else if let Some(colon) = line.iter().position(|&c| c == b':') {
                let name = trim_ascii(&line[..colon]);
                let val = trim_ascii(&line[colon + 1..]);
                if name.eq_ignore_ascii_case(b"Content-Length") {
                    content_length = Some(parse_ascii_usize(val).ok_or(HttpError::BadResponse)?);
                } else if name.eq_ignore_ascii_case(b"Transfer-Encoding")
                    && contains_ascii_ci(val, b"chunked")
                {
                    chunked = true;
                }
            }
        } else {
            i += 1;
        }
    }

    if first_line || status_code < 100 || status_code > 999 {
        return Err(HttpError::BadResponse);
    }
    Ok((status_code, content_length, chunked))
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum ChunkState {
    Size {
        value: usize,
        saw_digit: bool,
        in_ext: bool,
    },
    SizeLf {
        value: usize,
    },
    Data {
        remaining: usize,
    },
    DataCr,
    DataLf,
    TrailerLineStart,
    InTrailerLine,
    TrailerEndLf,
    Done,
}

/// 零堆分配串流 `Transfer-Encoding: chunked` 解碼器（支援 extension、trailer 與任意分段切點）
pub struct ChunkedDecoder {
    state: ChunkState,
    pub written: usize,
    pub total_seen: usize,
    pub truncated: bool,
}

impl Default for ChunkedDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl ChunkedDecoder {
    pub const fn new() -> Self {
        Self {
            state: ChunkState::Size {
                value: 0,
                saw_digit: false,
                in_ext: false,
            },
            written: 0,
            total_seen: 0,
            truncated: false,
        }
    }

    pub const fn is_done(&self) -> bool {
        matches!(self.state, ChunkState::Done)
    }

    pub fn feed(&mut self, input: &[u8], out: &mut [u8]) -> Result<(), HttpError> {
        let mut idx = 0usize;
        while idx < input.len() {
            match self.state {
                ChunkState::Done => return Ok(()),
                ChunkState::Data { remaining } => {
                    let avail = (input.len() - idx).min(remaining);
                    let room = out.len().saturating_sub(self.written);
                    let copy_n = avail.min(room);
                    if copy_n > 0 {
                        out[self.written..self.written + copy_n]
                            .copy_from_slice(&input[idx..idx + copy_n]);
                        self.written += copy_n;
                    }
                    if copy_n < avail {
                        self.truncated = true;
                    }
                    self.total_seen = self.total_seen.saturating_add(avail);
                    idx += avail;
                    let left = remaining - avail;
                    self.state = if left == 0 {
                        ChunkState::DataCr
                    } else {
                        ChunkState::Data { remaining: left }
                    };
                }
                ChunkState::Size {
                    value,
                    saw_digit,
                    in_ext,
                } => {
                    let b = input[idx];
                    idx += 1;
                    if b == b'\r' {
                        if !saw_digit {
                            return Err(HttpError::InvalidChunkedEncoding);
                        }
                        self.state = ChunkState::SizeLf { value };
                    } else if in_ext {
                        if b == b'\n' {
                            return Err(HttpError::InvalidChunkedEncoding);
                        }
                    } else if b == b';' {
                        if !saw_digit {
                            return Err(HttpError::InvalidChunkedEncoding);
                        }
                        self.state = ChunkState::Size {
                            value,
                            saw_digit,
                            in_ext: true,
                        };
                    } else if b == b' ' || b == b'\t' {
                        if saw_digit {
                            self.state = ChunkState::Size {
                                value,
                                saw_digit,
                                in_ext: true,
                            };
                        }
                    } else {
                        let digit = match b {
                            b'0'..=b'9' => (b - b'0') as usize,
                            b'a'..=b'f' => (b - b'a' + 10) as usize,
                            b'A'..=b'F' => (b - b'A' + 10) as usize,
                            _ => return Err(HttpError::InvalidChunkedEncoding),
                        };
                        let next = value
                            .checked_mul(16)
                            .and_then(|v| v.checked_add(digit))
                            .ok_or(HttpError::InvalidChunkedEncoding)?;
                        self.state = ChunkState::Size {
                            value: next,
                            saw_digit: true,
                            in_ext: false,
                        };
                    }
                }
                ChunkState::SizeLf { value } => {
                    let b = input[idx];
                    idx += 1;
                    if b != b'\n' {
                        return Err(HttpError::InvalidChunkedEncoding);
                    }
                    self.state = if value == 0 {
                        ChunkState::TrailerLineStart
                    } else {
                        ChunkState::Data { remaining: value }
                    };
                }
                ChunkState::DataCr => {
                    let b = input[idx];
                    idx += 1;
                    if b != b'\r' {
                        return Err(HttpError::InvalidChunkedEncoding);
                    }
                    self.state = ChunkState::DataLf;
                }
                ChunkState::DataLf => {
                    let b = input[idx];
                    idx += 1;
                    if b != b'\n' {
                        return Err(HttpError::InvalidChunkedEncoding);
                    }
                    self.state = ChunkState::Size {
                        value: 0,
                        saw_digit: false,
                        in_ext: false,
                    };
                }
                ChunkState::TrailerLineStart => {
                    let b = input[idx];
                    idx += 1;
                    if b == b'\r' {
                        self.state = ChunkState::TrailerEndLf;
                    } else if b == b'\n' {
                        return Err(HttpError::InvalidChunkedEncoding);
                    } else {
                        self.state = ChunkState::InTrailerLine;
                    }
                }
                ChunkState::InTrailerLine => {
                    let b = input[idx];
                    idx += 1;
                    if b == b'\n' {
                        self.state = ChunkState::TrailerLineStart;
                    }
                }
                ChunkState::TrailerEndLf => {
                    let b = input[idx];
                    idx += 1;
                    if b != b'\n' {
                        return Err(HttpError::InvalidChunkedEncoding);
                    }
                    self.state = ChunkState::Done;
                }
            }
        }
        Ok(())
    }
}

fn push_req_bytes(buf: &mut [u8; HTTP_MAX_REQ_BYTES], len: &mut usize, s: &[u8]) -> Result<(), HttpError> {
    if *len + s.len() > buf.len() {
        return Err(HttpError::InvalidUrl);
    }
    buf[*len..*len + s.len()].copy_from_slice(s);
    *len += s.len();
    Ok(())
}

fn push_u16_decimal(buf: &mut [u8; HTTP_MAX_REQ_BYTES], len: &mut usize, mut v: u16) -> Result<(), HttpError> {
    let mut tmp = [0u8; 5];
    let mut n = 0usize;
    if v == 0 {
        return push_req_bytes(buf, len, b"0");
    }
    while v > 0 {
        tmp[n] = b'0' + (v % 10) as u8;
        v /= 10;
        n += 1;
    }
    while n > 0 {
        n -= 1;
        push_req_bytes(buf, len, &tmp[n..n + 1])?;
    }
    Ok(())
}

/// 以已解析之目標 IP 發起 HTTP/1.1 GET（呼叫端傳入外部 `TcpClient`，避免佔用核心／服務堆疊空間）
pub fn http_get_ip<I: NetFrameIo>(
    stack: &mut NetStack,
    tcp: &mut TcpClient,
    io: &mut I,
    server_ip: [u8; 4],
    host_header: &str,
    port: u16,
    path: &str,
    out_body: &mut [u8],
    start_ms: u64,
    polls_per_try: usize,
    max_retries: usize,
) -> Result<HttpResponseInfo, HttpError> {
    if port == 0 || host_header.is_empty() || path.is_empty() || !path.starts_with('/') {
        return Err(HttpError::InvalidUrl);
    }
    if has_bad_http_char(host_header) || has_bad_http_char(path) {
        return Err(HttpError::InvalidUrl);
    }

    let mut req = [0u8; HTTP_MAX_REQ_BYTES];
    let mut req_len = 0usize;
    push_req_bytes(&mut req, &mut req_len, b"GET ")?;
    push_req_bytes(&mut req, &mut req_len, path.as_bytes())?;
    push_req_bytes(&mut req, &mut req_len, b" HTTP/1.1\r\nHost: ")?;
    push_req_bytes(&mut req, &mut req_len, host_header.as_bytes())?;
    if port != HTTP_DEFAULT_PORT {
        push_req_bytes(&mut req, &mut req_len, b":")?;
        push_u16_decimal(&mut req, &mut req_len, port)?;
    }
    push_req_bytes(
        &mut req,
        &mut req_len,
        b"\r\nUser-Agent: LiberateOS/0.1\r\nConnection: close\r\n\r\n",
    )?;

    tcp.connect(stack, io, server_ip, port, start_ms, polls_per_try, max_retries)?;
    if let Err(e) = tcp.send_all(stack, io, &req[..req_len], polls_per_try, max_retries) {
        tcp.abort(stack, io);
        return Err(HttpError::Tcp(e));
    }

    // 1) 讀取回應標頭直至 `\r\n\r\n`
    let mut hdr_buf = [0u8; HTTP_MAX_HEADER_BYTES];
    let mut hdr_len = 0usize;
    let mut recv_tmp = [0u8; 512];
    let recv_polls = polls_per_try.saturating_mul(max_retries.max(1) + 2);

    let head_end = loop {
        if let Some(end) = find_header_end(&hdr_buf[..hdr_len]) {
            break end;
        }
        if hdr_len >= hdr_buf.len() {
            tcp.abort(stack, io);
            return Err(HttpError::HeaderTooLarge);
        }
        let space = (hdr_buf.len() - hdr_len).min(recv_tmp.len());
        match tcp.recv(stack, io, &mut recv_tmp[..space], recv_polls) {
            Ok(0) => {
                tcp.abort(stack, io);
                return Err(HttpError::BadResponse);
            }
            Ok(n) => {
                hdr_buf[hdr_len..hdr_len + n].copy_from_slice(&recv_tmp[..n]);
                hdr_len += n;
            }
            Err(e) => {
                tcp.abort(stack, io);
                return Err(HttpError::Tcp(e));
            }
        }
    };

    let (status_code, content_length, chunked) = match parse_http_response_head(&hdr_buf[..head_end]) {
        Ok(v) => v,
        Err(e) => {
            tcp.abort(stack, io);
            return Err(e);
        }
    };

    let mut body_len = 0usize;
    let mut total_body_seen = 0usize;
    let mut truncated = false;
    let mut decoder = ChunkedDecoder::new();

    // 2) 處理與標頭同一封包送達的初始 body 位元組
    let leftover = &hdr_buf[head_end..hdr_len];
    if !leftover.is_empty() {
        if chunked {
            if let Err(e) = decoder.feed(leftover, out_body) {
                tcp.abort(stack, io);
                return Err(e);
            }
            body_len = decoder.written;
            total_body_seen = decoder.total_seen;
            truncated = decoder.truncated;
        } else {
            let take = match content_length {
                Some(cl) => leftover.len().min(cl),
                None => leftover.len(),
            };
            let copy_n = take.min(out_body.len());
            out_body[..copy_n].copy_from_slice(&leftover[..copy_n]);
            body_len = copy_n;
            total_body_seen = take;
            if copy_n < take {
                truncated = true;
            }
        }
    }

    // 3) 繼續接收剩餘 body（若已超出 out_body 上限則立即中止，避免無上限下載拖死系統）
    let mut need_more = if chunked {
        !decoder.is_done() && !truncated
    } else if let Some(cl) = content_length {
        total_body_seen < cl && !truncated
    } else {
        !truncated
    };

    while need_more {
        let n = match tcp.recv(stack, io, &mut recv_tmp, recv_polls) {
            Ok(n) => n,
            Err(e) => {
                tcp.abort(stack, io);
                return Err(HttpError::Tcp(e));
            }
        };
        if n == 0 {
            break;
        }
        let slice = &recv_tmp[..n];
        if chunked {
            if let Err(e) = decoder.feed(slice, out_body) {
                tcp.abort(stack, io);
                return Err(e);
            }
            body_len = decoder.written;
            total_body_seen = decoder.total_seen;
            truncated = decoder.truncated;
            need_more = !decoder.is_done() && !truncated;
        } else {
            let take = match content_length {
                Some(cl) => slice.len().min(cl.saturating_sub(total_body_seen)),
                None => slice.len(),
            };
            let room = out_body.len().saturating_sub(body_len);
            let copy_n = take.min(room);
            if copy_n > 0 {
                out_body[body_len..body_len + copy_n].copy_from_slice(&slice[..copy_n]);
                body_len += copy_n;
            }
            if copy_n < take {
                truncated = true;
            }
            total_body_seen = total_body_seen.saturating_add(take);
            need_more = match content_length {
                Some(cl) => total_body_seen < cl && !truncated,
                None => !truncated,
            };
        }
    }

    if truncated {
        tcp.abort(stack, io);
    } else {
        let _ = tcp.close(stack, io, polls_per_try, max_retries);
    }

    Ok(HttpResponseInfo {
        status_code,
        content_length,
        chunked,
        body_len,
        total_body_seen,
        truncated,
        header_bytes: head_end,
    })
}


#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ParsedWebUrl<'a> {
    pub tls: bool,
    pub host: &'a str,
    pub port: u16,
    pub path: &'a str,
    pub literal_ipv4: Option<[u8; 4]>,
}

/// 統一解析 `http://` (預設埠 80) 與 `https://` (預設埠 443) URL
pub fn parse_web_url(url: &str) -> Result<ParsedWebUrl<'_>, HttpError> {
    let trimmed = url.trim();
    let (tls, after_scheme, default_port) =
        if trimmed.len() >= 9 && trimmed[..8].eq_ignore_ascii_case("https://") {
            (true, &trimmed[8..], crate::tls13::HTTPS_DEFAULT_PORT)
        } else if trimmed.len() >= 8 && trimmed[..7].eq_ignore_ascii_case("http://") {
            (false, &trimmed[7..], HTTP_DEFAULT_PORT)
        } else {
            return Err(HttpError::InvalidUrl);
        };

    let no_frag = match after_scheme.find('#') {
        Some(i) => &after_scheme[..i],
        None => after_scheme,
    };
    let (authority, path) = match no_frag.find('/') {
        Some(i) => (&no_frag[..i], &no_frag[i..]),
        None => {
            if no_frag.contains('?') {
                return Err(HttpError::InvalidUrl);
            }
            (no_frag, "/")
        }
    };
    if authority.is_empty()
        || has_bad_http_char(authority)
        || has_bad_http_char(path)
        || authority.contains('@')
        || authority.starts_with('[')
    {
        return Err(HttpError::InvalidUrl);
    }
    let (host, port) = match authority.rfind(':') {
        Some(colon) => {
            let h = &authority[..colon];
            let p_str = &authority[colon + 1..];
            if h.is_empty() || h.contains(':') || p_str.is_empty() {
                return Err(HttpError::InvalidUrl);
            }
            let p: u16 = p_str.parse().map_err(|_| HttpError::InvalidUrl)?;
            if p == 0 {
                return Err(HttpError::InvalidUrl);
            }
            (h, p)
        }
        None => (authority, default_port),
    };
    if host.is_empty() || host.len() > 253 {
        return Err(HttpError::InvalidUrl);
    }
    Ok(ParsedWebUrl {
        tls,
        host,
        port,
        path,
        literal_ipv4: parse_ipv4(host),
    })
}

struct StackTcpTlsAdapter<'a, I: NetFrameIo> {
    stack: &'a mut NetStack,
    tcp: &'a mut TcpClient,
    io: &'a mut I,
    polls_per_try: usize,
    max_retries: usize,
}

impl<I: NetFrameIo> crate::tls13::TlsTransport for StackTcpTlsAdapter<'_, I> {
    type Error = TcpError;

    fn tls_send_all(&mut self, data: &[u8]) -> Result<(), Self::Error> {
        self.tcp
            .send_all(self.stack, self.io, data, self.polls_per_try, self.max_retries)
    }

    fn tls_recv(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        let recv_polls = self.polls_per_try.saturating_mul(self.max_retries.max(1) + 2);
        self.tcp.recv(self.stack, self.io, buf, recv_polls)
    }
}

/// 以已解析之目標 IP 發起 TLS 1.3 HTTPS/1.1 GET（外部傳入 `TcpClient` 與 `Tls13Scratch`，零堆疊溢位風險）
#[allow(clippy::too_many_arguments)]
pub fn https_get_ip<I: NetFrameIo>(
    stack: &mut NetStack,
    tcp: &mut TcpClient,
    tls_scratch: &mut crate::tls13::Tls13Scratch,
    tls_cfg: &crate::tls13::Tls13ClientConfig,
    io: &mut I,
    server_ip: [u8; 4],
    host_header: &str,
    port: u16,
    path: &str,
    out_body: &mut [u8],
    start_ms: u64,
    polls_per_try: usize,
    max_retries: usize,
) -> Result<HttpResponseInfo, HttpError> {
    if port == 0 || host_header.is_empty() || path.is_empty() || !path.starts_with('/') {
        return Err(HttpError::InvalidUrl);
    }
    if has_bad_http_char(host_header) || has_bad_http_char(path) {
        return Err(HttpError::InvalidUrl);
    }

    let mut req = [0u8; HTTP_MAX_REQ_BYTES];
    let mut req_len = 0usize;
    push_req_bytes(&mut req, &mut req_len, b"GET ")?;
    push_req_bytes(&mut req, &mut req_len, path.as_bytes())?;
    push_req_bytes(&mut req, &mut req_len, b" HTTP/1.1\r\nHost: ")?;
    push_req_bytes(&mut req, &mut req_len, host_header.as_bytes())?;
    if port != crate::tls13::HTTPS_DEFAULT_PORT {
        push_req_bytes(&mut req, &mut req_len, b":")?;
        push_u16_decimal(&mut req, &mut req_len, port)?;
    }
    push_req_bytes(
        &mut req,
        &mut req_len,
        b"\r\nUser-Agent: LiberateOS/0.1\r\nConnection: close\r\n\r\n",
    )?;

    tcp.connect(stack, io, server_ip, port, start_ms, polls_per_try, max_retries)?;

    let mut seed = [0u8; 32];
    seed[0..6].copy_from_slice(&stack.mac());
    seed[6..10].copy_from_slice(&server_ip);
    seed[10..12].copy_from_slice(&tcp.local_port().to_le_bytes());
    seed[12..20].copy_from_slice(&start_ms.to_le_bytes());
    let seed_digest = crate::tls13::Sha256::hash(&seed);

    let mut adapter = StackTcpTlsAdapter {
        stack,
        tcp,
        io,
        polls_per_try,
        max_retries,
    };

    let mut tls = match crate::tls13::Tls13Client::connect(
        &mut adapter,
        tls_scratch,
        host_header,
        tls_cfg,
        &seed_digest,
        start_ms,
    ) {
        Ok(c) => c,
        Err(e) => {
            adapter.tcp.abort(adapter.stack, adapter.io);
            return Err(HttpError::Tls(e));
        }
    };

    if let Err(e) = tls.send_all(&mut adapter, tls_scratch, &req[..req_len]) {
        adapter.tcp.abort(adapter.stack, adapter.io);
        return Err(HttpError::Tls(e));
    }

    let mut hdr_buf = [0u8; HTTP_MAX_HEADER_BYTES];
    let mut hdr_len = 0usize;
    let mut recv_tmp = [0u8; 512];

    let head_end = loop {
        if let Some(end) = find_header_end(&hdr_buf[..hdr_len]) {
            break end;
        }
        if hdr_len >= hdr_buf.len() {
            adapter.tcp.abort(adapter.stack, adapter.io);
            return Err(HttpError::HeaderTooLarge);
        }
        let space = (hdr_buf.len() - hdr_len).min(recv_tmp.len());
        match tls.recv(&mut adapter, tls_scratch, &mut recv_tmp[..space]) {
            Ok(0) => {
                adapter.tcp.abort(adapter.stack, adapter.io);
                return Err(HttpError::BadResponse);
            }
            Ok(n) => {
                hdr_buf[hdr_len..hdr_len + n].copy_from_slice(&recv_tmp[..n]);
                hdr_len += n;
            }
            Err(e) => {
                adapter.tcp.abort(adapter.stack, adapter.io);
                return Err(HttpError::Tls(e));
            }
        }
    };

    let (status_code, content_length, chunked) = match parse_http_response_head(&hdr_buf[..head_end]) {
        Ok(v) => v,
        Err(e) => {
            adapter.tcp.abort(adapter.stack, adapter.io);
            return Err(e);
        }
    };

    let mut body_len = 0usize;
    let mut total_body_seen = 0usize;
    let mut truncated = false;
    let mut decoder = ChunkedDecoder::new();

    let leftover = &hdr_buf[head_end..hdr_len];
    if !leftover.is_empty() {
        if chunked {
            if let Err(e) = decoder.feed(leftover, out_body) {
                adapter.tcp.abort(adapter.stack, adapter.io);
                return Err(e);
            }
            body_len = decoder.written;
            total_body_seen = decoder.total_seen;
            truncated = decoder.truncated;
        } else {
            let take = match content_length {
                Some(cl) => leftover.len().min(cl),
                None => leftover.len(),
            };
            let copy_n = take.min(out_body.len());
            out_body[..copy_n].copy_from_slice(&leftover[..copy_n]);
            body_len = copy_n;
            total_body_seen = take;
            if copy_n < take {
                truncated = true;
            }
        }
    }

    loop {
        if chunked && decoder.is_done() {
            break;
        }
        if let Some(cl) = content_length {
            if !chunked && total_body_seen >= cl {
                break;
            }
        }
        match tls.recv(&mut adapter, tls_scratch, &mut recv_tmp) {
            Ok(0) => {
                if chunked && !decoder.is_done() {
                    adapter.tcp.abort(adapter.stack, adapter.io);
                    return Err(HttpError::InvalidChunkedEncoding);
                }
                if let Some(cl) = content_length {
                    if !chunked && total_body_seen < cl {
                        adapter.tcp.abort(adapter.stack, adapter.io);
                        return Err(HttpError::BadResponse);
                    }
                }
                break;
            }
            Ok(n) => {
                if chunked {
                    if let Err(e) = decoder.feed(&recv_tmp[..n], out_body) {
                        adapter.tcp.abort(adapter.stack, adapter.io);
                        return Err(e);
                    }
                    body_len = decoder.written;
                    total_body_seen = decoder.total_seen;
                    truncated = decoder.truncated;
                } else {
                    let rem = match content_length {
                        Some(cl) => cl.saturating_sub(total_body_seen),
                        None => n,
                    };
                    let take = n.min(rem);
                    let space = out_body.len().saturating_sub(body_len);
                    let copy_n = take.min(space);
                    if copy_n > 0 {
                        out_body[body_len..body_len + copy_n].copy_from_slice(&recv_tmp[..copy_n]);
                        body_len += copy_n;
                    }
                    total_body_seen += take;
                    if copy_n < take {
                        truncated = true;
                    }
                }
            }
            Err(e) => {
                adapter.tcp.abort(adapter.stack, adapter.io);
                return Err(HttpError::Tls(e));
            }
        }
    }

    tls.send_close_notify(&mut adapter, tls_scratch);
    let _ = adapter.tcp.close(adapter.stack, adapter.io, adapter.polls_per_try, adapter.max_retries);

    Ok(HttpResponseInfo {
        status_code,
        content_length,
        chunked,
        body_len,
        total_body_seen,
        truncated,
        header_bytes: head_end,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tcp::{
        tcp_ipv4_checksum, TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_PSH, TCP_FLAG_SYN,
    };
    use crate::{
        internet_checksum, Ipv4Config, NetStackError, NicLinkInfo, ETHERTYPE_ARP, ETHERTYPE_IPV4,
        IP_PROTO_TCP,
    };
    use std::collections::VecDeque;

    const CLIENT_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x18, 0xC2, 0x01];
    const SERVER_MAC: [u8; 6] = [0x52, 0x55, 0x0A, 0x00, 0x02, 0x02];
    const CLIENT_IP: [u8; 4] = [10, 0, 2, 15];
    const SERVER_IP: [u8; 4] = [10, 0, 2, 2];

    struct MockHttpServer {
        now_ms: u64,
        tx_packets: u64,
        rx_packets: u64,
        port: u16,
        client_port: u16,
        srv_seq: u32,
        expected_cli_seq: u32,
        req_buf: std::vec::Vec<u8>,
        chunks_to_send: std::vec::Vec<std::vec::Vec<u8>>,
        sent_response: bool,
        rx_q: VecDeque<std::vec::Vec<u8>>,
        server_fin_sent: bool,
    }

    impl MockHttpServer {
        fn new(port: u16, chunks: std::vec::Vec<std::vec::Vec<u8>>) -> Self {
            Self {
                now_ms: 2_000,
                tx_packets: 0,
                rx_packets: 0,
                port,
                client_port: 0,
                srv_seq: 0x2000_0000,
                expected_cli_seq: 0,
                req_buf: std::vec::Vec::new(),
                chunks_to_send: chunks,
                sent_response: false,
                rx_q: VecDeque::new(),
                server_fin_sent: false,
            }
        }

        fn push_tcp(&mut self, seq: u32, ack: u32, flags: u8, payload: &[u8]) {
            let tcp_len = 20 + payload.len();
            let ip_len = 20 + tcp_len;
            let mut f = std::vec![0u8; 14 + ip_len];
            f[0..6].copy_from_slice(&CLIENT_MAC);
            f[6..12].copy_from_slice(&SERVER_MAC);
            f[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
            let ip = &mut f[14..34];
            ip[0] = 0x45;
            ip[2..4].copy_from_slice(&(ip_len as u16).to_be_bytes());
            ip[8] = 64;
            ip[9] = IP_PROTO_TCP;
            ip[12..16].copy_from_slice(&SERVER_IP);
            ip[16..20].copy_from_slice(&CLIENT_IP);
            let c = internet_checksum(ip);
            ip[10..12].copy_from_slice(&c.to_be_bytes());

            let tcp = &mut f[34..];
            tcp[0..2].copy_from_slice(&self.port.to_be_bytes());
            tcp[2..4].copy_from_slice(&self.client_port.to_be_bytes());
            tcp[4..8].copy_from_slice(&seq.to_be_bytes());
            tcp[8..12].copy_from_slice(&ack.to_be_bytes());
            tcp[12] = 0x50;
            tcp[13] = flags;
            tcp[14..16].copy_from_slice(&4096u16.to_be_bytes());
            tcp[20..].copy_from_slice(payload);
            let tc = tcp_ipv4_checksum(SERVER_IP, CLIENT_IP, tcp);
            tcp[16..18].copy_from_slice(&tc.to_be_bytes());
            self.rx_q.push_back(f);
        }
    }

    impl NetFrameIo for MockHttpServer {
        fn query_info(&mut self) -> Result<NicLinkInfo, NetStackError> {
            Ok(NicLinkInfo {
                mac: CLIENT_MAC,
                link_up: true,
                now_ms: self.now_ms,
                tx_packets: self.tx_packets,
                rx_packets: self.rx_packets,
            })
        }

        fn tx_frame(&mut self, frame: &[u8]) -> Result<(), NetStackError> {
            self.tx_packets += 1;
            self.now_ms += 1;
            let etype = u16::from_be_bytes([frame[12], frame[13]]);
            if etype == ETHERTYPE_ARP && frame.len() >= 42 {
                let mut rep = std::vec![0u8; 42];
                rep[0..6].copy_from_slice(&CLIENT_MAC);
                rep[6..12].copy_from_slice(&SERVER_MAC);
                rep[12..14].copy_from_slice(&ETHERTYPE_ARP.to_be_bytes());
                let r = &mut rep[14..42];
                r[0..2].copy_from_slice(&1u16.to_be_bytes());
                r[2..4].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
                r[4] = 6;
                r[5] = 4;
                r[6..8].copy_from_slice(&2u16.to_be_bytes());
                r[8..14].copy_from_slice(&SERVER_MAC);
                r[14..18].copy_from_slice(&SERVER_IP);
                r[18..24].copy_from_slice(&CLIENT_MAC);
                r[24..28].copy_from_slice(&CLIENT_IP);
                self.rx_q.push_back(rep);
                return Ok(());
            }
            if etype != ETHERTYPE_IPV4 || frame.len() < 54 {
                return Ok(());
            }
            let tcp = &frame[34..];
            self.client_port = u16::from_be_bytes([tcp[0], tcp[1]]);
            let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
            let hdr_len = ((tcp[12] >> 4) as usize) * 4;
            let flags = tcp[13];
            let payload = &tcp[hdr_len..];

            if (flags & TCP_FLAG_SYN) != 0 {
                self.expected_cli_seq = seq.wrapping_add(1);
                let s = self.srv_seq;
                self.srv_seq = s.wrapping_add(1);
                self.push_tcp(s, self.expected_cli_seq, TCP_FLAG_SYN | TCP_FLAG_ACK, &[]);
                return Ok(());
            }
            if !payload.is_empty() {
                if seq == self.expected_cli_seq {
                    self.req_buf.extend_from_slice(payload);
                    self.expected_cli_seq = self.expected_cli_seq.wrapping_add(payload.len() as u32);
                }
                self.push_tcp(self.srv_seq, self.expected_cli_seq, TCP_FLAG_ACK, &[]);
                if !self.sent_response && find_header_end(&self.req_buf).is_some() {
                    self.sent_response = true;
                    let chunks = core::mem::take(&mut self.chunks_to_send);
                    for c in chunks {
                        let s = self.srv_seq;
                        self.srv_seq = s.wrapping_add(c.len() as u32);
                        self.push_tcp(s, self.expected_cli_seq, TCP_FLAG_ACK | TCP_FLAG_PSH, &c);
                    }
                    let s = self.srv_seq;
                    self.srv_seq = s.wrapping_add(1);
                    self.server_fin_sent = true;
                    self.push_tcp(s, self.expected_cli_seq, TCP_FLAG_FIN | TCP_FLAG_ACK, &[]);
                }
                return Ok(());
            }
            if (flags & TCP_FLAG_FIN) != 0 {
                self.expected_cli_seq = self.expected_cli_seq.wrapping_add(1);
                if self.server_fin_sent {
                    self.push_tcp(self.srv_seq, self.expected_cli_seq, TCP_FLAG_ACK, &[]);
                } else {
                    self.push_tcp(self.srv_seq, self.expected_cli_seq, TCP_FLAG_FIN | TCP_FLAG_ACK, &[]);
                    self.srv_seq = self.srv_seq.wrapping_add(1);
                }
            }
            Ok(())
        }

        fn rx_poll_frame(&mut self, dst: &mut [u8]) -> Result<Option<usize>, NetStackError> {
            let Some(pkt) = self.rx_q.pop_front() else {
                self.now_ms += 1;
                return Ok(None);
            };
            dst[..pkt.len()].copy_from_slice(&pkt);
            self.rx_packets += 1;
            self.now_ms += 1;
            Ok(Some(pkt.len()))
        }
    }

    #[test]
    fn verify_step18c2_http_url_parser_and_injection_defense() {
        let u1 = parse_http_url("http://10.0.2.2:8000/hello.txt").unwrap();
        assert_eq!(u1.host, "10.0.2.2");
        assert_eq!(u1.port, 8000);
        assert_eq!(u1.path, "/hello.txt");
        assert_eq!(u1.literal_ipv4, Some([10, 0, 2, 2]));

        let u2 = parse_http_url("http://example.com").unwrap();
        assert_eq!(u2.host, "example.com");
        assert_eq!(u2.port, 80);
        assert_eq!(u2.path, "/");
        assert_eq!(u2.literal_ipv4, None);

        assert_eq!(parse_http_url("https://example.com/"), Err(HttpError::InvalidUrl));
        assert_eq!(parse_http_url("http://evil.com/a\r\nX-Inject: 1"), Err(HttpError::InvalidUrl));
        assert_eq!(parse_http_url("http://user@example.com/"), Err(HttpError::InvalidUrl));
        assert_eq!(parse_http_url("http://example.com:0/"), Err(HttpError::InvalidUrl));
    }

    #[test]
    fn verify_step18c2_chunked_decoder_byte_by_byte_with_extensions_and_trailers() {
        let stream = b"5;ext=1\r\nHello\r\n7\r\n World!\r\n0\r\nX-Checksum: ok\r\n\r\n";
        let mut dec = ChunkedDecoder::new();
        let mut out = [0u8; 32];
        for b in stream {
            dec.feed(core::slice::from_ref(b), &mut out).unwrap();
        }
        assert!(dec.is_done());
        assert!(!dec.truncated);
        assert_eq!(&out[..dec.written], b"Hello World!");
    }

    #[test]
    fn verify_step18c2_http_get_content_length_chunked_and_truncation() {
        // 1) Content-Length with header + body split across the same & second TCP segment
        let mut srv1 = MockHttpServer::new(
            8000,
            std::vec![
                b"HTTP/1.1 200 OK\r\nContent-Length: 17\r\n\r\nLiberate ".to_vec(),
                b"HTTP/1.1".to_vec(),
            ],
        );
        let mut stack = NetStack::new(Ipv4Config::qemu_slirp());
        let mut tcp = TcpClient::new();
        let mut body = [0u8; 64];
        let info1 = http_get_ip(
            &mut stack,
            &mut tcp,
            &mut srv1,
            SERVER_IP,
            "10.0.2.2",
            8000,
            "/greet.txt",
            &mut body,
            2_000,
            16,
            2,
        )
        .expect("http_get_ip content-length");
        assert_eq!(info1.status_code, 200);
        assert_eq!(info1.content_length, Some(17));
        assert!(!info1.chunked);
        assert!(!info1.truncated);
        assert_eq!(&body[..info1.body_len], b"Liberate HTTP/1.1");
        assert!(core::str::from_utf8(&srv1.req_buf)
            .unwrap()
            .starts_with("GET /greet.txt HTTP/1.1\r\nHost: 10.0.2.2:8000\r\n"));

        // 2) Transfer-Encoding: chunked split across segments
        let mut srv2 = MockHttpServer::new(
            80,
            std::vec![
                b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n4\r\nping".to_vec(),
                b"\r\n5\r\n-pong\r\n0\r\n\r\n".to_vec(),
            ],
        );
        let info2 = http_get_ip(
            &mut stack,
            &mut tcp,
            &mut srv2,
            SERVER_IP,
            "demo.local",
            80,
            "/chunked",
            &mut body,
            3_000,
            16,
            2,
        )
        .expect("http_get_ip chunked");
        assert_eq!(info2.status_code, 200);
        assert!(info2.chunked);
        assert!(!info2.truncated);
        assert_eq!(&body[..info2.body_len], b"ping-pong");

        // 3) Truncation defense when body exceeds caller buffer
        let mut srv3 = MockHttpServer::new(
            8080,
            std::vec![b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n0123456789abcdefghij".to_vec()],
        );
        let mut small = [0u8; 8];
        let info3 = http_get_ip(
            &mut stack,
            &mut tcp,
            &mut srv3,
            SERVER_IP,
            "10.0.2.2",
            8080,
            "/big",
            &mut small,
            4_000,
            16,
            2,
        )
        .expect("http_get_ip truncated");
        assert!(info3.truncated);
        assert_eq!(info3.body_len, 8);
        assert_eq!(&small, b"01234567");
    }
}
