//! Liberate User-Space 受控網路 Socket 與輕量 HTTP/1.1 客戶端 SDK（`#![no_std]`、100% 零 `unsafe`）
//!
//! 跨 6 大架構（`x86_64`、`aarch64`、`riscv64`、`riscv32`、`loongarch64`、`s390x`）統一封裝：
//! - 所有呼叫皆採用編號 `>= 17` 之標準架構 Socket 系統呼叫（含跨全架構統一 `close_range = 436`），與微核心 `0..=16` 原生呼叫零衝突；
//! - 嚴格受微核心 `CSpace` `CapObject::NetAccess` Default-Deny 權限閘門管控，未授權時回傳 `SdkNetError::PermissionDenied` (`-13`)。

#![forbid(unsafe_code)]

use core::hint::black_box;

use crate::syscall::raw_syscall;

pub const AF_INET: u16 = 2;
pub const SOCK_STREAM: u64 = 1;
pub const SOCK_DGRAM: u64 = 2;
pub const SOCK_NONBLOCK: u64 = 0x800;

const F_GETFL: u64 = 3;
const F_SETFL: u64 = 4;
const O_NONBLOCK: u64 = 0x800;

#[cfg(target_arch = "x86_64")]
mod arch_nr {
    pub const SYS_SOCKET: u64 = 41;
    pub const SYS_CONNECT: u64 = 42;
    pub const SYS_SENDTO: u64 = 44;
    pub const SYS_RECVFROM: u64 = 45;
    pub const SYS_SHUTDOWN: u64 = 48;
    pub const SYS_BIND: u64 = 49;
    pub const SYS_FCNTL: u64 = 72;
    pub const SYS_CLOSE_RANGE: u64 = 436;
}

#[cfg(target_arch = "s390x")]
mod arch_nr {
    pub const SYS_FCNTL: u64 = 55;
    pub const SYS_SOCKET: u64 = 359;
    pub const SYS_BIND: u64 = 361;
    pub const SYS_CONNECT: u64 = 362;
    pub const SYS_SENDTO: u64 = 369;
    pub const SYS_RECVFROM: u64 = 371;
    pub const SYS_SHUTDOWN: u64 = 373;
    pub const SYS_CLOSE_RANGE: u64 = 436;
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "s390x")))]
mod arch_nr {
    pub const SYS_FCNTL: u64 = 25;
    pub const SYS_SOCKET: u64 = 198;
    pub const SYS_BIND: u64 = 200;
    pub const SYS_CONNECT: u64 = 203;
    pub const SYS_SENDTO: u64 = 206;
    pub const SYS_RECVFROM: u64 = 207;
    pub const SYS_SHUTDOWN: u64 = 210;
    pub const SYS_CLOSE_RANGE: u64 = 436;
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SdkNetError {
    /// 微核心 `CSpace` 預設拒絕或權限已由 `net-revoke` 撤銷 (`-13 EACCES` / `-1 EPERM`)
    PermissionDenied,
    /// 非阻塞 Socket 尚無資料或連線進行中 (`-11 EAGAIN` / `-115 EINPROGRESS`)
    WouldBlock,
    /// 參數或位址格式錯誤 (`-22 EINVAL`)
    InvalidArg,
    /// 遠端拒絕連線 (`-111 ECONNREFUSED`)
    ConnectionRefused,
    /// 連線遭遠端或 `netd` 重啟重置 (`-104 ECONNRESET`)
    ConnectionReset,
    /// 網路逾時或 ARP/DNS 未解析 (`-110 ETIMEDOUT` / `-113 EHOSTUNREACH`)
    TimedOut,
    /// Socket 或 `netd` 8 槽位連線池已滿 (`-12 ENOMEM` / `-24 EMFILE` / `-23 ENFILE`)
    NoResources,
    /// HTTP 回應格式不合法或緩衝區不足
    BadHttp,
    /// 其他負數核心錯誤碼
    Sys(i64),
}

impl SdkNetError {
    pub const fn from_ret(ret: i64) -> Self {
        match ret {
            -13 | -1 => Self::PermissionDenied,
            -11 | -115 | -114 => Self::WouldBlock,
            -22 => Self::InvalidArg,
            -111 => Self::ConnectionRefused,
            -104 | -32 | -107 => Self::ConnectionReset,
            -110 | -113 | -101 => Self::TimedOut,
            -12 | -23 | -24 | -105 => Self::NoResources,
            other => Self::Sys(other),
        }
    }

    pub const fn short_label(self) -> &'static str {
        match self {
            Self::PermissionDenied => "CSPACE DEFAULT-DENY (-13 EACCES)",
            Self::WouldBlock => "WOULD BLOCK (-11 EAGAIN)",
            Self::InvalidArg => "INVALID ARG (-22 EINVAL)",
            Self::ConnectionRefused => "CONNECTION REFUSED (-111)",
            Self::ConnectionReset => "CONNECTION RESET (-104)",
            Self::TimedOut => "REQUEST TIMED OUT (-110)",
            Self::NoResources => "NO SOCKET SLOTS (-24)",
            Self::BadHttp => "MALFORMED HTTP RESPONSE",
            Self::Sys(_) => "NETWORK IO ERROR",
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SocketAddrV4 {
    pub ip: [u8; 4],
    pub port: u16,
}

impl SocketAddrV4 {
    pub const fn new(ip: [u8; 4], port: u16) -> Self {
        Self { ip, port }
    }

    /// 解析 `"a.b.c.d:port"` 格式之 IPv4 端點字串
    pub fn parse(text: &str) -> Option<Self> {
        let s = text.trim();
        let colon = s.rfind(':')?;
        let ip_part = &s[..colon];
        let port: u16 = s[colon + 1..].parse().ok()?;
        let mut ip = [0u8; 4];
        let mut count = 0usize;
        for seg in ip_part.split('.') {
            if count >= 4 || seg.is_empty() {
                return None;
            }
            ip[count] = seg.parse::<u8>().ok()?;
            count += 1;
        }
        if count == 4 {
            Some(Self { ip, port })
        } else {
            None
        }
    }

    /// 編碼為標準 16-byte `struct sockaddr_in`（`sin_family` 採目標架構原生端序以同時相容小端序與 Big-Endian `s390x`）
    pub const fn encode_sockaddr_in(&self) -> [u8; 16] {
        let fam = AF_INET.to_ne_bytes();
        let p = self.port.to_be_bytes();
        [
            fam[0], fam[1], p[0], p[1], self.ip[0], self.ip[1], self.ip[2], self.ip[3], 0, 0, 0, 0,
            0, 0, 0, 0,
        ]
    }

    pub const fn decode_sockaddr_in(raw: &[u8; 16]) -> Option<Self> {
        let fam = u16::from_ne_bytes([raw[0], raw[1]]);
        if fam != AF_INET {
            return None;
        }
        let port = u16::from_be_bytes([raw[2], raw[3]]);
        let ip = [raw[4], raw[5], raw[6], raw[7]];
        Some(Self { ip, port })
    }
}

#[inline]
pub fn sys_net_close(fd: i32) -> Result<(), SdkNetError> {
    if fd < 0 {
        return Err(SdkNetError::InvalidArg);
    }
    let u = fd as u64;
    let rc = raw_syscall(arch_nr::SYS_CLOSE_RANGE, [u, u, 0, 0, 0, 0]);
    if rc < 0 {
        Err(SdkNetError::from_ret(rc))
    } else {
        Ok(())
    }
}

/// RAII 受控 TCP 連線串流（離開作用域時自動透過 `close_range` 釋放沙盒 FD 與 `netd` TCP 槽位）
pub struct TcpStream {
    fd: i32,
}

impl TcpStream {
    pub fn connect(addr: SocketAddrV4) -> Result<Self, SdkNetError> {
        Self::connect_inner(addr, false)
    }

    pub fn connect_nonblocking(addr: SocketAddrV4) -> Result<Self, SdkNetError> {
        Self::connect_inner(addr, true)
    }

    fn connect_inner(addr: SocketAddrV4, nonblock: bool) -> Result<Self, SdkNetError> {
        let ty = if nonblock {
            SOCK_STREAM | SOCK_NONBLOCK
        } else {
            SOCK_STREAM
        };
        let fd_rc = raw_syscall(arch_nr::SYS_SOCKET, [AF_INET as u64, ty, 0, 0, 0, 0]);
        if fd_rc < 0 {
            return Err(SdkNetError::from_ret(fd_rc));
        }
        let stream = Self { fd: fd_rc as i32 };
        let sa = black_box(addr.encode_sockaddr_in());
        let sa_ptr = black_box(sa.as_ptr()) as usize as u64;
        let rc = raw_syscall(
            arch_nr::SYS_CONNECT,
            [stream.fd as u64, sa_ptr, 16, 0, 0, 0],
        );
        black_box(&sa);
        if rc < 0 && !(nonblock && rc == -115) {
            return Err(SdkNetError::from_ret(rc));
        }
        Ok(stream)
    }

    pub const fn as_raw_fd(&self) -> i32 {
        self.fd
    }

    pub fn set_nonblocking(&self, nonblock: bool) -> Result<(), SdkNetError> {
        let fl = raw_syscall(arch_nr::SYS_FCNTL, [self.fd as u64, F_GETFL, 0, 0, 0, 0]);
        if fl < 0 {
            return Err(SdkNetError::from_ret(fl));
        }
        let next = if nonblock {
            (fl as u64) | O_NONBLOCK
        } else {
            (fl as u64) & !O_NONBLOCK
        };
        let rc = raw_syscall(arch_nr::SYS_FCNTL, [self.fd as u64, F_SETFL, next, 0, 0, 0]);
        if rc < 0 {
            Err(SdkNetError::from_ret(rc))
        } else {
            Ok(())
        }
    }

    pub fn send(&self, data: &[u8]) -> Result<usize, SdkNetError> {
        if data.is_empty() {
            return Ok(0);
        }
        let ptr = black_box(data.as_ptr()) as usize as u64;
        let rc = raw_syscall(
            arch_nr::SYS_SENDTO,
            [self.fd as u64, ptr, data.len() as u64, 0, 0, 0],
        );
        black_box(data);
        if rc < 0 {
            Err(SdkNetError::from_ret(rc))
        } else {
            Ok(rc as usize)
        }
    }

    pub fn send_all(&self, mut data: &[u8]) -> Result<(), SdkNetError> {
        while !data.is_empty() {
            let n = self.send(data)?;
            if n == 0 {
                return Err(SdkNetError::ConnectionReset);
            }
            data = &data[n..];
        }
        Ok(())
    }

    pub fn recv(&self, dst: &mut [u8]) -> Result<usize, SdkNetError> {
        if dst.is_empty() {
            return Ok(0);
        }
        let ptr = black_box(dst.as_mut_ptr()) as usize as u64;
        let rc = raw_syscall(
            arch_nr::SYS_RECVFROM,
            [self.fd as u64, ptr, dst.len() as u64, 0, 0, 0],
        );
        black_box(&*dst);
        if rc < 0 {
            Err(SdkNetError::from_ret(rc))
        } else {
            Ok(rc as usize)
        }
    }

    pub fn shutdown_write(&self) -> Result<(), SdkNetError> {
        let rc = raw_syscall(arch_nr::SYS_SHUTDOWN, [self.fd as u64, 1, 0, 0, 0, 0]);
        if rc < 0 {
            Err(SdkNetError::from_ret(rc))
        } else {
            Ok(())
        }
    }

    pub fn close(mut self) -> Result<(), SdkNetError> {
        let fd = self.fd;
        self.fd = -1;
        sys_net_close(fd)
    }
}

impl Drop for TcpStream {
    fn drop(&mut self) {
        if self.fd >= 0 {
            let _ = sys_net_close(self.fd);
            self.fd = -1;
        }
    }
}

/// RAII 受控 UDP Socket（離開作用域時自動釋放 FD）
pub struct UdpSocket {
    fd: i32,
}

impl UdpSocket {
    pub fn bind_any() -> Result<Self, SdkNetError> {
        Self::bind(SocketAddrV4::new([0, 0, 0, 0], 0))
    }

    pub fn bind(local: SocketAddrV4) -> Result<Self, SdkNetError> {
        let fd_rc = raw_syscall(
            arch_nr::SYS_SOCKET,
            [AF_INET as u64, SOCK_DGRAM, 0, 0, 0, 0],
        );
        if fd_rc < 0 {
            return Err(SdkNetError::from_ret(fd_rc));
        }
        let sock = Self { fd: fd_rc as i32 };
        if local.port != 0 || local.ip != [0, 0, 0, 0] {
            let sa = black_box(local.encode_sockaddr_in());
            let sa_ptr = black_box(sa.as_ptr()) as usize as u64;
            let rc = raw_syscall(arch_nr::SYS_BIND, [sock.fd as u64, sa_ptr, 16, 0, 0, 0]);
            black_box(&sa);
            if rc < 0 {
                return Err(SdkNetError::from_ret(rc));
            }
        }
        Ok(sock)
    }

    pub fn send_to(&self, payload: &[u8], dst: SocketAddrV4) -> Result<usize, SdkNetError> {
        let sa = black_box(dst.encode_sockaddr_in());
        let ptr = black_box(payload.as_ptr()) as usize as u64;
        let sa_ptr = black_box(sa.as_ptr()) as usize as u64;
        let rc = raw_syscall(
            arch_nr::SYS_SENDTO,
            [
                self.fd as u64,
                ptr,
                payload.len() as u64,
                0,
                sa_ptr,
                16,
            ],
        );
        black_box(payload);
        black_box(&sa);
        if rc < 0 {
            Err(SdkNetError::from_ret(rc))
        } else {
            Ok(rc as usize)
        }
    }

    pub fn recv_from(&self, dst: &mut [u8]) -> Result<(usize, SocketAddrV4), SdkNetError> {
        let mut sa = [0u8; 16];
        let mut addrlen: u32 = 16;
        let dst_ptr = black_box(dst.as_mut_ptr()) as usize as u64;
        let sa_ptr = black_box(sa.as_mut_ptr()) as usize as u64;
        let len_ptr = black_box(&mut addrlen as *mut u32) as usize as u64;
        let rc = raw_syscall(
            arch_nr::SYS_RECVFROM,
            [
                self.fd as u64,
                dst_ptr,
                dst.len() as u64,
                0,
                sa_ptr,
                len_ptr,
            ],
        );
        black_box(&*dst);
        let sa_snap = black_box(sa);
        if rc < 0 {
            return Err(SdkNetError::from_ret(rc));
        }
        let peer = SocketAddrV4::decode_sockaddr_in(&sa_snap)
            .unwrap_or(SocketAddrV4::new([0, 0, 0, 0], 0));
        Ok((rc as usize, peer))
    }
}

impl Drop for UdpSocket {
    fn drop(&mut self) {
        if self.fd >= 0 {
            let _ = sys_net_close(self.fd);
            self.fd = -1;
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct HttpSimpleResponse {
    pub status_code: u16,
    pub body_len: usize,
    pub chunked: bool,
}

/// 解析完整或已收齊之 HTTP/1.x 回應位元組，提取狀態碼並解碼 `Content-Length` 或 `chunked` 主體至 `out_body`
pub fn parse_http_response_bytes(
    raw: &[u8],
    out_body: &mut [u8],
) -> Result<Option<HttpSimpleResponse>, SdkNetError> {
    let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Ok(None);
    };
    let hdr_str = core::str::from_utf8(&raw[..hdr_end]).map_err(|_| SdkNetError::BadHttp)?;
    let mut lines = hdr_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    if !status_line.starts_with("HTTP/1.") {
        return Err(SdkNetError::BadHttp);
    }
    let status_code = status_line
        .split_ascii_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or(SdkNetError::BadHttp)?;

    let mut content_len: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        if let Some(colon) = line.find(':') {
            let k = line[..colon].trim();
            let v = line[colon + 1..].trim();
            if k.eq_ignore_ascii_case("content-length") {
                content_len = Some(v.parse::<usize>().map_err(|_| SdkNetError::BadHttp)?);
            } else if k.eq_ignore_ascii_case("transfer-encoding")
                && v.as_bytes()
                    .windows(7)
                    .any(|w| w.eq_ignore_ascii_case(b"chunked"))
            {
                chunked = true;
            }
        }
    }

    let body_src = &raw[hdr_end + 4..];
    if chunked {
        let mut cursor = 0usize;
        let mut written = 0usize;
        loop {
            let rel_crlf = match body_src[cursor..].windows(2).position(|w| w == b"\r\n") {
                Some(p) => p,
                None => return Ok(None),
            };
            let size_line = core::str::from_utf8(&body_src[cursor..cursor + rel_crlf])
                .map_err(|_| SdkNetError::BadHttp)?;
            let hex_part = size_line.split(';').next().unwrap_or("").trim();
            let csize = usize::from_str_radix(hex_part, 16).map_err(|_| SdkNetError::BadHttp)?;
            cursor += rel_crlf + 2;
            if csize == 0 {
                if body_src[cursor..].len() < 2 {
                    return Ok(None);
                }
                return Ok(Some(HttpSimpleResponse {
                    status_code,
                    body_len: written,
                    chunked: true,
                }));
            }
            if body_src.len() < cursor + csize + 2 {
                return Ok(None);
            }
            let copy_n = csize.min(out_body.len().saturating_sub(written));
            if copy_n > 0 {
                out_body[written..written + copy_n]
                    .copy_from_slice(&body_src[cursor..cursor + copy_n]);
                written += copy_n;
            }
            cursor += csize;
            if &body_src[cursor..cursor + 2] != b"\r\n" {
                return Err(SdkNetError::BadHttp);
            }
            cursor += 2;
        }
    } else if let Some(cl) = content_len {
        if body_src.len() < cl {
            return Ok(None);
        }
        let copy_n = cl.min(out_body.len());
        out_body[..copy_n].copy_from_slice(&body_src[..copy_n]);
        Ok(Some(HttpSimpleResponse {
            status_code,
            body_len: copy_n,
            chunked: false,
        }))
    } else {
        let copy_n = body_src.len().min(out_body.len());
        out_body[..copy_n].copy_from_slice(&body_src[..copy_n]);
        Ok(Some(HttpSimpleResponse {
            status_code,
            body_len: copy_n,
            chunked: false,
        }))
    }
}

/// 透過受控 `TcpStream` 對指定 IPv4 端點發起單次 HTTP/1.1 `GET` 並自動關閉連線
pub fn http_get_ipv4(
    server: SocketAddrV4,
    host_header: &str,
    path: &str,
    out_body: &mut [u8],
) -> Result<HttpSimpleResponse, SdkNetError> {
    let eff_path = if path.is_empty() { "/" } else { path };
    let stream = TcpStream::connect(server)?;

    let mut req = [0u8; 384];
    let mut pos = 0usize;
    for part in [
        b"GET " as &[u8],
        eff_path.as_bytes(),
        b" HTTP/1.1\r\nHost: ",
        host_header.as_bytes(),
        b"\r\nUser-Agent: LiberateSDK/19B3\r\nConnection: close\r\n\r\n",
    ] {
        if pos + part.len() > req.len() {
            return Err(SdkNetError::InvalidArg);
        }
        req[pos..pos + part.len()].copy_from_slice(part);
        pos += part.len();
    }
    stream.send_all(&req[..pos])?;

    let mut wire = [0u8; 1536];
    let mut total = 0usize;
    for _ in 0..8 {
        if total >= wire.len() {
            break;
        }
        let n = stream.recv(&mut wire[total..])?;
        if n == 0 {
            break;
        }
        total += n;
        if let Some(done) = parse_http_response_bytes(&wire[..total], out_body)? {
            let _ = stream.close();
            return Ok(done);
        }
    }
    let _ = stream.close();
    match parse_http_response_bytes(&wire[..total], out_body)? {
        Some(done) => Ok(done),
        None => Err(SdkNetError::BadHttp),
    }
}
