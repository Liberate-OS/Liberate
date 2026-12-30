// services/net-stack/src/ppp.rs
//! 階段 X3-E 批 E1：原生撥號上網協定棧（Hayes AT 數據機 + RFC 1662 HDLC + LCP / PAP / CHAP-MD5 / IPCP）
//! 100% 零 `unsafe`、`no_std`、零堆配置，跨全架構通用。

pub const HDLC_FLAG: u8 = 0x7E;
pub const HDLC_ESCAPE: u8 = 0x7D;
pub const HDLC_XOR: u8 = 0x20;
pub const HDLC_ADDR_ALL: u8 = 0xFF;
pub const HDLC_CTRL_UI: u8 = 0x03;

pub const PPP_PROTO_IP: u16 = 0x0021;
pub const PPP_PROTO_LCP: u16 = 0xC021;
pub const PPP_PROTO_PAP: u16 = 0xC023;
pub const PPP_PROTO_CHAP: u16 = 0xC223;
pub const PPP_PROTO_IPCP: u16 = 0x8021;

pub const LCP_CONF_REQ: u8 = 1;
pub const LCP_CONF_ACK: u8 = 2;
pub const LCP_CONF_NAK: u8 = 3;
pub const LCP_CONF_REJ: u8 = 4;
pub const LCP_TERM_REQ: u8 = 5;
pub const LCP_TERM_ACK: u8 = 6;
pub const LCP_ECHO_REQ: u8 = 9;
pub const LCP_ECHO_REP: u8 = 10;

pub const PAP_AUTH_REQ: u8 = 1;
pub const PAP_AUTH_ACK: u8 = 2;
pub const PAP_AUTH_NAK: u8 = 3;

pub const CHAP_CHALLENGE: u8 = 1;
pub const CHAP_RESPONSE: u8 = 2;
pub const CHAP_SUCCESS: u8 = 3;
pub const CHAP_FAILURE: u8 = 4;

pub const PPP_MAX_FRAME: usize = 2048;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PppError {
    BufferTooSmall,
    InvalidFrame,
    BadFcs,
    NoCarrier,
    ModemBusy,
    NoDialtone,
    ModemError,
    AuthFailed,
    NegotiationTimeout,
    NotConnected,
    InvalidArg,
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PppAuthMethod {
    None = 0,
    Pap = 1,
    ChapMd5 = 2,
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ModemState {
    Idle = 0,
    CommandReady = 1,
    Dialing = 2,
    OnlineData = 3,
    Escaped = 4,
    Disconnected = 5,
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PppPhase {
    Dead = 0,
    Establish = 1,
    Authenticate = 2,
    Network = 3,
    Opened = 4,
    Terminate = 5,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PppIpv4Lease {
    pub local_ip: [u8; 4],
    pub peer_ip: [u8; 4],
    pub dns_primary: [u8; 4],
    pub dns_secondary: [u8; 4],
    pub mtu: u16,
    pub baud_rate: u32,
}

impl PppIpv4Lease {
    pub const fn empty() -> Self {
        Self {
            local_ip: [0; 4],
            peer_ip: [0; 4],
            dns_primary: [0; 4],
            dns_secondary: [0; 4],
            mtu: 1500,
            baud_rate: 0,
        }
    }
}

/// 跨架構串列埠／數據機傳輸抽象（100% 零 `unsafe`）
pub trait SerialByteIo {
    fn write_bytes(&mut self, data: &[u8]) -> usize;
    fn read_bytes(&mut self, dst: &mut [u8]) -> usize;
    fn set_baud_rate(&mut self, baud: u32);
    fn set_dtr(&mut self, high: bool);
    fn carrier_detect(&self) -> bool;
}

/// 固定容量環形位元組佇列（無堆配置）
#[derive(Clone)]
pub struct SerialRingBuf<const N: usize> {
    buf: [u8; N],
    head: usize,
    tail: usize,
    len: usize,
}

impl<const N: usize> SerialRingBuf<N> {
    pub const fn new() -> Self {
        Self {
            buf: [0u8; N],
            head: 0,
            tail: 0,
            len: 0,
        }
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn clear(&mut self) {
        self.head = 0;
        self.tail = 0;
        self.len = 0;
    }

    pub fn push_slice(&mut self, data: &[u8]) -> usize {
        let mut written = 0usize;
        for &b in data {
            if self.len >= N {
                break;
            }
            self.buf[self.tail] = b;
            self.tail = (self.tail + 1) % N;
            self.len += 1;
            written += 1;
        }
        written
    }

    pub fn pop_slice(&mut self, dst: &mut [u8]) -> usize {
        let mut read = 0usize;
        while read < dst.len() && self.len > 0 {
            dst[read] = self.buf[self.head];
            self.head = (self.head + 1) % N;
            self.len -= 1;
            read += 1;
        }
        read
    }
}

/// 雙端串列迴路（A 寫入即進 B 接收緩衝，B 寫入即進 A 接收緩衝）
pub struct LoopbackSerialPair<const N: usize = 4096> {
    pub a_to_b: SerialRingBuf<N>,
    pub b_to_a: SerialRingBuf<N>,
    pub baud_rate: u32,
    pub dtr_a: bool,
    pub dtr_b: bool,
    pub carrier: bool,
}

impl<const N: usize> LoopbackSerialPair<N> {
    pub const fn new() -> Self {
        Self {
            a_to_b: SerialRingBuf::new(),
            b_to_a: SerialRingBuf::new(),
            baud_rate: 115_200,
            dtr_a: true,
            dtr_b: true,
            carrier: false,
        }
    }

    pub fn end_a(&mut self) -> LoopbackEndA<'_, N> {
        LoopbackEndA(self)
    }

    pub fn end_b(&mut self) -> LoopbackEndB<'_, N> {
        LoopbackEndB(self)
    }
}

pub struct LoopbackEndA<'a, const N: usize>(&'a mut LoopbackSerialPair<N>);
pub struct LoopbackEndB<'a, const N: usize>(&'a mut LoopbackSerialPair<N>);

impl<const N: usize> SerialByteIo for LoopbackEndA<'_, N> {
    fn write_bytes(&mut self, data: &[u8]) -> usize {
        self.0.a_to_b.push_slice(data)
    }
    fn read_bytes(&mut self, dst: &mut [u8]) -> usize {
        self.0.b_to_a.pop_slice(dst)
    }
    fn set_baud_rate(&mut self, baud: u32) {
        self.0.baud_rate = baud;
    }
    fn set_dtr(&mut self, high: bool) {
        self.0.dtr_a = high;
        if !high {
            self.0.carrier = false;
        }
    }
    fn carrier_detect(&self) -> bool {
        self.0.carrier
    }
}

impl<const N: usize> SerialByteIo for LoopbackEndB<'_, N> {
    fn write_bytes(&mut self, data: &[u8]) -> usize {
        self.0.b_to_a.push_slice(data)
    }
    fn read_bytes(&mut self, dst: &mut [u8]) -> usize {
        self.0.a_to_b.pop_slice(dst)
    }
    fn set_baud_rate(&mut self, baud: u32) {
        self.0.baud_rate = baud;
    }
    fn set_dtr(&mut self, high: bool) {
        self.0.dtr_b = high;
    }
    fn carrier_detect(&self) -> bool {
        self.0.carrier
    }
}

// ============================================================================
// RFC 1662 CCITT CRC-16 FCS 與 Async HDLC 編解碼
// ============================================================================

pub fn ppp_fcs16_raw(data: &[u8]) -> u16 {
    let mut fcs: u16 = 0xFFFF;
    for &byte in data {
        fcs ^= byte as u16;
        for _ in 0..8 {
            if (fcs & 1) != 0 {
                fcs = (fcs >> 1) ^ 0x8408;
            } else {
                fcs >>= 1;
            }
        }
    }
    fcs
}

pub fn ppp_fcs16(data: &[u8]) -> u16 {
    ppp_fcs16_raw(data) ^ 0xFFFF
}

#[inline]
fn needs_escape(b: u8, accm: u32) -> bool {
    if b == HDLC_FLAG || b == HDLC_ESCAPE {
        return true;
    }
    if b < 0x20 {
        return (accm & (1u32 << b)) != 0;
    }
    false
}

/// 編碼標準 PPP Async HDLC 幀：`0x7E [FF 03 proto_hi proto_lo payload... fcs_lo fcs_hi] 0x7E`
pub fn encode_hdlc_frame(
    protocol: u16,
    payload: &[u8],
    accm: u32,
    out: &mut [u8],
) -> Result<usize, PppError> {
    let mut raw = [0u8; PPP_MAX_FRAME];
    let raw_len = 4 + payload.len();
    if raw_len + 2 > raw.len() {
        return Err(PppError::BufferTooSmall);
    }
    raw[0] = HDLC_ADDR_ALL;
    raw[1] = HDLC_CTRL_UI;
    raw[2] = (protocol >> 8) as u8;
    raw[3] = (protocol & 0xFF) as u8;
    raw[4..raw_len].copy_from_slice(payload);
    let fcs = ppp_fcs16(&raw[..raw_len]);
    raw[raw_len] = (fcs & 0xFF) as u8;
    raw[raw_len + 1] = (fcs >> 8) as u8;

    let mut pos = 0usize;
    if pos >= out.len() {
        return Err(PppError::BufferTooSmall);
    }
    out[pos] = HDLC_FLAG;
    pos += 1;

    for &b in &raw[..raw_len + 2] {
        if needs_escape(b, accm) {
            if pos + 2 > out.len() {
                return Err(PppError::BufferTooSmall);
            }
            out[pos] = HDLC_ESCAPE;
            out[pos + 1] = b ^ HDLC_XOR;
            pos += 2;
        } else {
            if pos + 1 > out.len() {
                return Err(PppError::BufferTooSmall);
            }
            out[pos] = b;
            pos += 1;
        }
    }

    if pos >= out.len() {
        return Err(PppError::BufferTooSmall);
    }
    out[pos] = HDLC_FLAG;
    pos += 1;
    Ok(pos)
}

/// 解碼單一 HDLC 幀（允許前後含 `0x7E`），驗證 CRC-16 FCS 並回傳 `(protocol, payload_len)`
pub fn decode_hdlc_frame(
    frame: &[u8],
    out_payload: &mut [u8],
) -> Result<(u16, usize), PppError> {
    let mut unescaped = [0u8; PPP_MAX_FRAME];
    let mut ulen = 0usize;
    let mut esc = false;
    let mut started = false;

    for &b in frame {
        if b == HDLC_FLAG {
            if started && ulen > 0 {
                break;
            }
            started = true;
            continue;
        }
        if !started {
            started = true;
        }
        if esc {
            if ulen >= unescaped.len() {
                return Err(PppError::BufferTooSmall);
            }
            unescaped[ulen] = b ^ HDLC_XOR;
            ulen += 1;
            esc = false;
        } else if b == HDLC_ESCAPE {
            esc = true;
        } else {
            if ulen >= unescaped.len() {
                return Err(PppError::BufferTooSmall);
            }
            unescaped[ulen] = b;
            ulen += 1;
        }
    }
    if esc || ulen < 6 {
        return Err(PppError::InvalidFrame);
    }
    if ppp_fcs16_raw(&unescaped[..ulen]) != 0xF0B8 {
        return Err(PppError::BadFcs);
    }

    let body = &unescaped[..ulen - 2];
    let offset = if body.len() >= 2 && body[0] == HDLC_ADDR_ALL && body[1] == HDLC_CTRL_UI {
        2usize
    } else {
        0usize
    };
    if body.len() < offset + 2 {
        return Err(PppError::InvalidFrame);
    }
    let proto = u16::from_be_bytes([body[offset], body[offset + 1]]);
    let payload = &body[offset + 2..];
    if payload.len() > out_payload.len() {
        return Err(PppError::BufferTooSmall);
    }
    out_payload[..payload.len()].copy_from_slice(payload);
    Ok((proto, payload.len()))
}

// ============================================================================
// RFC 1321 MD5（專供 RFC 1994 PPP CHAP-MD5 挑戰驗證，100% 零 unsafe）
// ============================================================================

pub fn md5_digest(parts: &[&[u8]]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee,
        0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be,
        0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa,
        0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c,
        0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05,
        0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039,
        0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1,
        0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
    ];

    let mut state = [0x67452301u32, 0xefcdab89, 0x98badcfe, 0x10325476];
    let mut block = [0u8; 64];
    let mut blen = 0usize;
    let mut total_bytes = 0u64;

    let compress = |st: &mut [u32; 4], blk: &[u8; 64]| {
        let mut m = [0u32; 16];
        for i in 0..16 {
            m[i] = u32::from_le_bytes([blk[i * 4], blk[i * 4 + 1], blk[i * 4 + 2], blk[i * 4 + 3]]);
        }
        let (mut a, mut b, mut c, mut d) = (st[0], st[1], st[2], st[3]);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let tmp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = tmp;
        }
        st[0] = st[0].wrapping_add(a);
        st[1] = st[1].wrapping_add(b);
        st[2] = st[2].wrapping_add(c);
        st[3] = st[3].wrapping_add(d);
    };

    for &part in parts {
        for &byte in part {
            block[blen] = byte;
            blen += 1;
            total_bytes += 1;
            if blen == 64 {
                compress(&mut state, &block);
                blen = 0;
            }
        }
    }

    let total_bits = total_bytes * 8;
    block[blen] = 0x80;
    blen += 1;
    if blen > 56 {
        block[blen..64].fill(0);
        compress(&mut state, &block);
        blen = 0;
    }
    block[blen..56].fill(0);
    block[56..64].copy_from_slice(&total_bits.to_le_bytes());
    compress(&mut state, &block);

    let mut out = [0u8; 16];
    for i in 0..4 {
        out[i * 4..i * 4 + 4].copy_from_slice(&state[i].to_le_bytes());
    }
    out
}

// ============================================================================
// Hayes AT 數據機命令引擎（ATZ / ATE0 / ATDT / CONNECT / +++ / ATH0）
// ============================================================================

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ModemReply {
    Ok,
    Connect(u32),
    NoCarrier,
    Busy,
    NoDialtone,
    Error,
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    let mut i = 0usize;
    while i + needle.len() <= haystack.len() {
        if &haystack[i..i + needle.len()] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

pub fn parse_modem_reply(buf: &[u8]) -> Option<ModemReply> {
    if let Some(pos) = find_subslice(buf, b"CONNECT") {
        let mut idx = pos + 7;
        while idx < buf.len() && buf[idx] == b' ' {
            idx += 1;
        }
        let mut baud = 0u32;
        while idx < buf.len() && buf[idx].is_ascii_digit() {
            baud = baud.saturating_mul(10).saturating_add((buf[idx] - b'0') as u32);
            idx += 1;
        }
        return Some(ModemReply::Connect(if baud == 0 { 56_000 } else { baud }));
    }
    if find_subslice(buf, b"NO CARRIER").is_some() {
        return Some(ModemReply::NoCarrier);
    }
    if find_subslice(buf, b"NO DIALTONE").is_some() {
        return Some(ModemReply::NoDialtone);
    }
    if find_subslice(buf, b"BUSY").is_some() {
        return Some(ModemReply::Busy);
    }
    if find_subslice(buf, b"ERROR").is_some() {
        return Some(ModemReply::Error);
    }
    if find_subslice(buf, b"OK").is_some() {
        return Some(ModemReply::Ok);
    }
    None
}

pub struct HayesModemClient {
    state: ModemState,
    baud_rate: u32,
    dial_number: [u8; 32],
    dial_number_len: usize,
}

impl HayesModemClient {
    pub const fn new() -> Self {
        Self {
            state: ModemState::Idle,
            baud_rate: 56_000,
            dial_number: [0u8; 32],
            dial_number_len: 0,
        }
    }

    pub const fn state(&self) -> ModemState {
        self.state
    }

    pub const fn baud_rate(&self) -> u32 {
        self.baud_rate
    }

    pub fn dial_number_str(&self) -> &str {
        core::str::from_utf8(&self.dial_number[..self.dial_number_len]).unwrap_or("")
    }

    pub fn send_command<S: SerialByteIo>(&mut self, io: &mut S, cmd: &[u8]) -> Result<(), PppError> {
        let mut line = [0u8; 64];
        if cmd.len() + 2 > line.len() {
            return Err(PppError::InvalidArg);
        }
        line[..cmd.len()].copy_from_slice(cmd);
        line[cmd.len()] = b'\r';
        line[cmd.len() + 1] = b'\n';
        let n = io.write_bytes(&line[..cmd.len() + 2]);
        if n < cmd.len() + 2 {
            return Err(PppError::BufferTooSmall);
        }
        Ok(())
    }

    pub fn send_dial<S: SerialByteIo>(&mut self, io: &mut S, number: &str) -> Result<(), PppError> {
        let nb = number.trim().as_bytes();
        if nb.is_empty() || nb.len() > 32 {
            return Err(PppError::InvalidArg);
        }
        self.dial_number[..nb.len()].copy_from_slice(nb);
        self.dial_number_len = nb.len();

        let mut cmd = [0u8; 40];
        cmd[..4].copy_from_slice(b"ATDT");
        cmd[4..4 + nb.len()].copy_from_slice(nb);
        self.state = ModemState::Dialing;
        self.send_command(io, &cmd[..4 + nb.len()])
    }

    pub fn poll_reply<S: SerialByteIo>(&mut self, io: &mut S) -> Option<ModemReply> {
        let mut rx = [0u8; 128];
        let n = io.read_bytes(&mut rx);
        if n == 0 {
            return None;
        }
        let rep = parse_modem_reply(&rx[..n])?;
        match rep {
            ModemReply::Ok => {
                if self.state == ModemState::Idle || self.state == ModemState::Disconnected {
                    self.state = ModemState::CommandReady;
                } else if self.state == ModemState::Escaped {
                    self.state = ModemState::Disconnected;
                }
            }
            ModemReply::Connect(b) => {
                self.baud_rate = b;
                io.set_baud_rate(b);
                self.state = ModemState::OnlineData;
            }
            ModemReply::NoCarrier | ModemReply::Busy | ModemReply::NoDialtone | ModemReply::Error => {
                self.state = ModemState::Disconnected;
            }
        }
        Some(rep)
    }

    pub fn send_escape_and_hangup<S: SerialByteIo>(&mut self, io: &mut S) -> Result<(), PppError> {
        let _ = io.write_bytes(b"+++");
        self.state = ModemState::Escaped;
        self.send_command(io, b"ATH0")?;
        io.set_dtr(false);
        self.state = ModemState::Disconnected;
        Ok(())
    }
}

/// 模擬遠端 ISP 數據機與 PPP 伺服器（供雙端全流程驗證與本機迴路撥號）
pub struct SimIspPppPeer {
    pub modem_online: bool,
    pub baud_rate: u32,
    pub force_busy: bool,
    pub auth_method: PppAuthMethod,
    pub expected_user: [u8; 32],
    pub expected_user_len: usize,
    pub expected_pass: [u8; 32],
    pub expected_pass_len: usize,
    pub offer_client_ip: [u8; 4],
    pub peer_ip: [u8; 4],
    pub dns_primary: [u8; 4],
    pub dns_secondary: [u8; 4],
    pub chap_challenge: [u8; 16],
    pub lcp_peer_acked: bool,
    pub lcp_sent_req: bool,
    pub auth_passed: bool,
    pub chap_sent: bool,
    pub ipcp_sent_req: bool,
    pub ipcp_peer_acked: bool,
    cmd_buf: [u8; 128],
    cmd_len: usize,
    frame_buf: [u8; PPP_MAX_FRAME],
    frame_len: usize,
    in_frame: bool,
    pub rx_ipv4_count: u32,
    pub last_rx_ipv4: [u8; 256],
    pub last_rx_ipv4_len: usize,
}

impl SimIspPppPeer {
    pub fn new(auth_method: PppAuthMethod, user: &str, pass: &str) -> Self {
        let mut s = Self {
            modem_online: false,
            baud_rate: 56_000,
            force_busy: false,
            auth_method,
            expected_user: [0; 32],
            expected_user_len: 0,
            expected_pass: [0; 32],
            expected_pass_len: 0,
            offer_client_ip: [10, 64, 0, 2],
            peer_ip: [10, 64, 0, 1],
            dns_primary: [1, 1, 1, 1],
            dns_secondary: [8, 8, 8, 8],
            chap_challenge: *b"LIBERATE-CHAP-16",
            lcp_peer_acked: false,
            lcp_sent_req: false,
            auth_passed: auth_method == PppAuthMethod::None,
            chap_sent: false,
            ipcp_sent_req: false,
            ipcp_peer_acked: false,
            cmd_buf: [0; 128],
            cmd_len: 0,
            frame_buf: [0; PPP_MAX_FRAME],
            frame_len: 0,
            in_frame: false,
            rx_ipv4_count: 0,
            last_rx_ipv4: [0; 256],
            last_rx_ipv4_len: 0,
        };
        let ub = user.as_bytes();
        let ul = ub.len().min(32);
        s.expected_user[..ul].copy_from_slice(&ub[..ul]);
        s.expected_user_len = ul;
        let pb = pass.as_bytes();
        let pl = pb.len().min(32);
        s.expected_pass[..pl].copy_from_slice(&pb[..pl]);
        s.expected_pass_len = pl;
        s
    }

    pub fn poll<S: SerialByteIo>(&mut self, io: &mut S) {
        let mut chunk = [0u8; 256];
        loop {
            let n = io.read_bytes(&mut chunk);
            if n == 0 {
                break;
            }
            for &b in &chunk[..n] {
                if !self.modem_online {
                    if b == b'\r' || b == b'\n' {
                        if self.cmd_len > 0 {
                            self.handle_at_line(io);
                            self.cmd_len = 0;
                        }
                    } else if self.cmd_len < self.cmd_buf.len() {
                        self.cmd_buf[self.cmd_len] = b;
                        self.cmd_len += 1;
                    }
                } else {
                    self.feed_ppp_byte(io, b);
                }
            }
        }
    }

    fn handle_at_line<S: SerialByteIo>(&mut self, io: &mut S) {
        let line = &self.cmd_buf[..self.cmd_len];
        if line.starts_with(b"ATDT") || line.starts_with(b"ATDP") {
            if self.force_busy {
                let _ = io.write_bytes(b"\r\nBUSY\r\n");
            } else {
                self.modem_online = true;
                self.lcp_peer_acked = false;
                self.lcp_sent_req = false;
                self.auth_passed = self.auth_method == PppAuthMethod::None;
                self.chap_sent = false;
                self.ipcp_sent_req = false;
                self.ipcp_peer_acked = false;
                let _ = io.write_bytes(b"\r\nCONNECT 56000\r\n");
            }
        } else if line.starts_with(b"ATH") {
            self.modem_online = false;
            let _ = io.write_bytes(b"\r\nOK\r\n");
        } else if line.starts_with(b"AT") {
            let _ = io.write_bytes(b"\r\nOK\r\n");
        } else {
            let _ = io.write_bytes(b"\r\nERROR\r\n");
        }
    }

    fn send_ppp<S: SerialByteIo>(&mut self, io: &mut S, proto: u16, payload: &[u8]) {
        let mut wire = [0u8; PPP_MAX_FRAME];
        if let Ok(n) = encode_hdlc_frame(proto, payload, 0, &mut wire) {
            let _ = io.write_bytes(&wire[..n]);
        }
    }

    fn feed_ppp_byte<S: SerialByteIo>(&mut self, io: &mut S, b: u8) {
        if b == HDLC_FLAG {
            if self.in_frame && self.frame_len > 0 {
                let mut payload = [0u8; 1600];
                let mut framed = [0u8; PPP_MAX_FRAME];
                if self.frame_len + 2 <= framed.len() {
                    framed[0] = HDLC_FLAG;
                    framed[1..1 + self.frame_len].copy_from_slice(&self.frame_buf[..self.frame_len]);
                    framed[1 + self.frame_len] = HDLC_FLAG;
                    if let Ok((proto, plen)) = decode_hdlc_frame(&framed[..self.frame_len + 2], &mut payload) {
                        self.handle_ppp_packet(io, proto, &payload[..plen]);
                    }
                }
                self.frame_len = 0;
            }
            self.in_frame = true;
            return;
        }
        if self.in_frame {
            if self.frame_len < self.frame_buf.len() {
                self.frame_buf[self.frame_len] = b;
                self.frame_len += 1;
            } else {
                self.frame_len = 0;
                self.in_frame = false;
            }
        }
    }

    fn handle_ppp_packet<S: SerialByteIo>(&mut self, io: &mut S, proto: u16, pkt: &[u8]) {
        match proto {
            PPP_PROTO_LCP if pkt.len() >= 4 => {
                let code = pkt[0];
                let id = pkt[1];
                match code {
                    LCP_CONF_REQ => {
                        let mut ack = [0u8; 256];
                        let len = pkt.len().min(ack.len());
                        ack[..len].copy_from_slice(&pkt[..len]);
                        ack[0] = LCP_CONF_ACK;
                        self.send_ppp(io, PPP_PROTO_LCP, &ack[..len]);

                        if !self.lcp_sent_req {
                            self.lcp_sent_req = true;
                            let mut req = [0u8; 32];
                            let mut rlen = 4usize;
                            // MRU 1500
                            req[rlen..rlen + 4].copy_from_slice(&[1, 4, 0x05, 0xDC]);
                            rlen += 4;
                            // Auth-Protocol option
                            match self.auth_method {
                                PppAuthMethod::Pap => {
                                    req[rlen..rlen + 4].copy_from_slice(&[3, 4, 0xC0, 0x23]);
                                    rlen += 4;
                                }
                                PppAuthMethod::ChapMd5 => {
                                    req[rlen..rlen + 5].copy_from_slice(&[3, 5, 0xC2, 0x23, 0x05]);
                                    rlen += 5;
                                }
                                PppAuthMethod::None => {}
                            }
                            req[0] = LCP_CONF_REQ;
                            req[1] = 1;
                            req[2..4].copy_from_slice(&(rlen as u16).to_be_bytes());
                            self.send_ppp(io, PPP_PROTO_LCP, &req[..rlen]);
                        }
                    }
                    LCP_CONF_ACK => {
                        self.lcp_peer_acked = true;
                        if self.auth_method == PppAuthMethod::ChapMd5 && !self.chap_sent {
                            self.chap_sent = true;
                            let mut ch = [0u8; 32];
                            let cname = b"isp-gw";
                            let total = 5 + self.chap_challenge.len() + cname.len();
                            ch[0] = CHAP_CHALLENGE;
                            ch[1] = 7;
                            ch[2..4].copy_from_slice(&(total as u16).to_be_bytes());
                            ch[4] = self.chap_challenge.len() as u8;
                            ch[5..5 + 16].copy_from_slice(&self.chap_challenge);
                            ch[21..21 + cname.len()].copy_from_slice(cname);
                            self.send_ppp(io, PPP_PROTO_CHAP, &ch[..total]);
                        }
                    }
                    LCP_ECHO_REQ if pkt.len() >= 8 => {
                        let mut rep = [0u8; 64];
                        let len = pkt.len().min(rep.len());
                        rep[..len].copy_from_slice(&pkt[..len]);
                        rep[0] = LCP_ECHO_REP;
                        rep[4..8].copy_from_slice(&0x5050_5053u32.to_be_bytes());
                        self.send_ppp(io, PPP_PROTO_LCP, &rep[..len]);
                    }
                    LCP_TERM_REQ => {
                        let rep = [LCP_TERM_ACK, id, 0, 4];
                        self.send_ppp(io, PPP_PROTO_LCP, &rep);
                        self.modem_online = false;
                    }
                    _ => {}
                }
            }
            PPP_PROTO_PAP if pkt.len() >= 6 && pkt[0] == PAP_AUTH_REQ => {
                let id = pkt[1];
                let ulen = pkt[4] as usize;
                let ok = if 5 + ulen < pkt.len() {
                    let user = &pkt[5..5 + ulen];
                    let plen = pkt[5 + ulen] as usize;
                    if 6 + ulen + plen <= pkt.len() {
                        let pass = &pkt[6 + ulen..6 + ulen + plen];
                        user == &self.expected_user[..self.expected_user_len]
                            && pass == &self.expected_pass[..self.expected_pass_len]
                    } else {
                        false
                    }
                } else {
                    false
                };
                self.auth_passed = ok;
                let msg = if ok { b"PAP OK" } else { b"DENIED" };
                let mut rep = [0u8; 20];
                let total = 5 + msg.len();
                rep[0] = if ok { PAP_AUTH_ACK } else { PAP_AUTH_NAK };
                rep[1] = id;
                rep[2..4].copy_from_slice(&(total as u16).to_be_bytes());
                rep[4] = msg.len() as u8;
                rep[5..total].copy_from_slice(msg);
                self.send_ppp(io, PPP_PROTO_PAP, &rep[..total]);
            }
            PPP_PROTO_CHAP if pkt.len() >= 5 + 16 && pkt[0] == CHAP_RESPONSE => {
                let id = pkt[1];
                let vlen = pkt[4] as usize;
                let expected = md5_digest(&[
                    &[id],
                    &self.expected_pass[..self.expected_pass_len],
                    &self.chap_challenge,
                ]);
                let ok = vlen == 16 && &pkt[5..21] == &expected;
                self.auth_passed = ok;
                let msg = if ok { b"CHAP OK" } else { b"BADHASH" };
                let mut rep = [0u8; 20];
                let total = 4 + msg.len();
                rep[0] = if ok { CHAP_SUCCESS } else { CHAP_FAILURE };
                rep[1] = id;
                rep[2..4].copy_from_slice(&(total as u16).to_be_bytes());
                rep[4..total].copy_from_slice(msg);
                self.send_ppp(io, PPP_PROTO_CHAP, &rep[..total]);
            }
            PPP_PROTO_IPCP if pkt.len() >= 4 && self.auth_passed => {
                let code = pkt[0];
                let id = pkt[1];
                match code {
                    LCP_CONF_REQ => {
                        let mut nak_opts = [0u8; 32];
                        let mut nak_len = 0usize;
                        let mut idx = 4usize;
                        while idx + 2 <= pkt.len() {
                            let opt_t = pkt[idx];
                            let opt_l = pkt[idx + 1] as usize;
                            if opt_l < 2 || idx + opt_l > pkt.len() {
                                break;
                            }
                            if opt_t == 3 && opt_l == 6 && &pkt[idx + 2..idx + 6] == &[0, 0, 0, 0] {
                                nak_opts[nak_len..nak_len + 2].copy_from_slice(&[3, 6]);
                                nak_opts[nak_len + 2..nak_len + 6].copy_from_slice(&self.offer_client_ip);
                                nak_len += 6;
                            } else if opt_t == 129 && opt_l == 6 && &pkt[idx + 2..idx + 6] == &[0, 0, 0, 0] {
                                nak_opts[nak_len..nak_len + 2].copy_from_slice(&[129, 6]);
                                nak_opts[nak_len + 2..nak_len + 6].copy_from_slice(&self.dns_primary);
                                nak_len += 6;
                            } else if opt_t == 131 && opt_l == 6 && &pkt[idx + 2..idx + 6] == &[0, 0, 0, 0] {
                                nak_opts[nak_len..nak_len + 2].copy_from_slice(&[131, 6]);
                                nak_opts[nak_len + 2..nak_len + 6].copy_from_slice(&self.dns_secondary);
                                nak_len += 6;
                            }
                            idx += opt_l;
                        }

                        if nak_len > 0 {
                            let mut nak = [0u8; 40];
                            let total = 4 + nak_len;
                            nak[0] = LCP_CONF_NAK;
                            nak[1] = id;
                            nak[2..4].copy_from_slice(&(total as u16).to_be_bytes());
                            nak[4..total].copy_from_slice(&nak_opts[..nak_len]);
                            self.send_ppp(io, PPP_PROTO_IPCP, &nak[..total]);
                        } else {
                            let mut ack = [0u8; 64];
                            let len = pkt.len().min(ack.len());
                            ack[..len].copy_from_slice(&pkt[..len]);
                            ack[0] = LCP_CONF_ACK;
                            self.send_ppp(io, PPP_PROTO_IPCP, &ack[..len]);
                        }

                        if !self.ipcp_sent_req {
                            self.ipcp_sent_req = true;
                            let mut req = [0u8; 10];
                            req[0] = LCP_CONF_REQ;
                            req[1] = 1;
                            req[2..4].copy_from_slice(&10u16.to_be_bytes());
                            req[4] = 3;
                            req[5] = 6;
                            req[6..10].copy_from_slice(&self.peer_ip);
                            self.send_ppp(io, PPP_PROTO_IPCP, &req);
                        }
                    }
                    LCP_CONF_ACK => {
                        self.ipcp_peer_acked = true;
                    }
                    _ => {}
                }
            }
            PPP_PROTO_IP if self.auth_passed => {
                self.rx_ipv4_count = self.rx_ipv4_count.wrapping_add(1);
                let n = pkt.len().min(self.last_rx_ipv4.len());
                self.last_rx_ipv4[..n].copy_from_slice(&pkt[..n]);
                self.last_rx_ipv4_len = n;
                // 若為標準 ICMP Echo Request (proto=1, type=8) 直接交換 src/dst 回覆 Echo Reply
                if pkt.len() >= 28 && (pkt[0] >> 4) == 4 && pkt[9] == 1 && pkt[20] == 8 {
                    let mut reply = [0u8; 256];
                    let rlen = pkt.len().min(reply.len());
                    reply[..rlen].copy_from_slice(&pkt[..rlen]);
                    reply[12..16].copy_from_slice(&pkt[16..20]);
                    reply[16..20].copy_from_slice(&pkt[12..16]);
                    reply[20] = 0; // Echo Reply
                    reply[22] = 0;
                    reply[23] = 0;
                    let csum = crate::internet_checksum(&reply[20..rlen]);
                    reply[22..24].copy_from_slice(&csum.to_be_bytes());
                    reply[10] = 0;
                    reply[11] = 0;
                    let ip_csum = crate::internet_checksum(&reply[..20]);
                    reply[10..12].copy_from_slice(&ip_csum.to_be_bytes());
                    self.send_ppp(io, PPP_PROTO_IP, &reply[..rlen]);
                }
            }
            _ => {}
        }
    }
}

// ============================================================================
// PPP 客戶端會話狀態機（整合 Hayes AT + LCP + PAP/CHAP + IPCP + IPv4 封包）
// ============================================================================

pub struct PppClient {
    pub modem: HayesModemClient,
    phase: PppPhase,
    auth_method: PppAuthMethod,
    local_accm: u32,
    magic_number: u32,
    next_id: u8,
    lcp_local_acked: bool,
    lcp_peer_acked: bool,
    ipcp_local_acked: bool,
    ipcp_peer_acked: bool,
    auth_sent: bool,
    auth_failed: bool,
    lease: PppIpv4Lease,
    username: [u8; 32],
    username_len: usize,
    password: [u8; 32],
    password_len: usize,
    rx_frame: [u8; PPP_MAX_FRAME],
    rx_len: usize,
    in_frame: bool,
    pub tx_packets: u32,
    pub rx_packets: u32,
    pub echo_replies: u32,
    last_ipv4_rx: [u8; 1500],
    last_ipv4_rx_len: usize,
}

impl PppClient {
    pub const fn new() -> Self {
        Self {
            modem: HayesModemClient::new(),
            phase: PppPhase::Dead,
            auth_method: PppAuthMethod::None,
            local_accm: 0,
            magic_number: 0x4C49_4245,
            next_id: 1,
            lcp_local_acked: false,
            lcp_peer_acked: false,
            ipcp_local_acked: false,
            ipcp_peer_acked: false,
            auth_sent: false,
            auth_failed: false,
            lease: PppIpv4Lease::empty(),
            username: [0; 32],
            username_len: 0,
            password: [0; 32],
            password_len: 0,
            rx_frame: [0; PPP_MAX_FRAME],
            rx_len: 0,
            in_frame: false,
            tx_packets: 0,
            rx_packets: 0,
            echo_replies: 0,
            last_ipv4_rx: [0; 1500],
            last_ipv4_rx_len: 0,
        }
    }

    pub const fn phase(&self) -> PppPhase {
        self.phase
    }

    pub const fn is_opened(&self) -> bool {
        matches!(self.phase, PppPhase::Opened)
    }

    pub const fn lease(&self) -> PppIpv4Lease {
        self.lease
    }

    pub const fn auth_method(&self) -> PppAuthMethod {
        self.auth_method
    }

    pub fn set_credentials(&mut self, user: &str, pass: &str) {
        let ub = user.as_bytes();
        let ul = ub.len().min(32);
        self.username[..ul].copy_from_slice(&ub[..ul]);
        self.username_len = ul;
        let pb = pass.as_bytes();
        let pl = pb.len().min(32);
        self.password[..pl].copy_from_slice(&pb[..pl]);
        self.password_len = pl;
    }

    fn alloc_id(&mut self) -> u8 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        id
    }

    fn send_ppp<S: SerialByteIo>(&mut self, io: &mut S, proto: u16, payload: &[u8]) -> Result<(), PppError> {
        let mut wire = [0u8; PPP_MAX_FRAME];
        let n = encode_hdlc_frame(proto, payload, self.local_accm, &mut wire)?;
        if io.write_bytes(&wire[..n]) < n {
            return Err(PppError::BufferTooSmall);
        }
        self.tx_packets = self.tx_packets.wrapping_add(1);
        Ok(())
    }

    pub fn start_lcp<S: SerialByteIo>(&mut self, io: &mut S) -> Result<(), PppError> {
        self.phase = PppPhase::Establish;
        self.auth_method = PppAuthMethod::None;
        self.lcp_local_acked = false;
        self.lcp_peer_acked = false;
        self.ipcp_local_acked = false;
        self.ipcp_peer_acked = false;
        self.auth_sent = false;
        self.auth_failed = false;
        self.lease = PppIpv4Lease::empty();
        self.lease.baud_rate = self.modem.baud_rate();

        let id = self.alloc_id();
        let mut req = [0u8; 20];
        req[0] = LCP_CONF_REQ;
        req[1] = id;
        req[2..4].copy_from_slice(&20u16.to_be_bytes());
        // Opt 1: MRU = 1500
        req[4..8].copy_from_slice(&[1, 4, 0x05, 0xDC]);
        // Opt 2: ACCM = 0
        req[8..14].copy_from_slice(&[2, 6, 0, 0, 0, 0]);
        // Opt 5: Magic Number
        req[14] = 5;
        req[15] = 6;
        req[16..20].copy_from_slice(&self.magic_number.to_be_bytes());
        self.send_ppp(io, PPP_PROTO_LCP, &req)
    }

    fn send_ipcp_request<S: SerialByteIo>(&mut self, io: &mut S) -> Result<(), PppError> {
        let id = self.alloc_id();
        let mut req = [0u8; 22];
        req[0] = LCP_CONF_REQ;
        req[1] = id;
        req[2..4].copy_from_slice(&22u16.to_be_bytes());
        req[4..6].copy_from_slice(&[3, 6]);
        req[6..10].copy_from_slice(&self.lease.local_ip);
        req[10..12].copy_from_slice(&[129, 6]);
        req[12..16].copy_from_slice(&self.lease.dns_primary);
        req[16..18].copy_from_slice(&[131, 6]);
        req[18..22].copy_from_slice(&self.lease.dns_secondary);
        self.send_ppp(io, PPP_PROTO_IPCP, &req)
    }

    fn send_pap_auth<S: SerialByteIo>(&mut self, io: &mut S) -> Result<(), PppError> {
        let id = self.alloc_id();
        let mut pkt = [0u8; 80];
        let total = 6 + self.username_len + self.password_len;
        pkt[0] = PAP_AUTH_REQ;
        pkt[1] = id;
        pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        pkt[4] = self.username_len as u8;
        pkt[5..5 + self.username_len].copy_from_slice(&self.username[..self.username_len]);
        pkt[5 + self.username_len] = self.password_len as u8;
        pkt[6 + self.username_len..total].copy_from_slice(&self.password[..self.password_len]);
        self.auth_sent = true;
        self.send_ppp(io, PPP_PROTO_PAP, &pkt[..total])
    }

    pub fn send_lcp_echo<S: SerialByteIo>(&mut self, io: &mut S) -> Result<(), PppError> {
        let id = self.alloc_id();
        let mut pkt = [0u8; 8];
        pkt[0] = LCP_ECHO_REQ;
        pkt[1] = id;
        pkt[2..4].copy_from_slice(&8u16.to_be_bytes());
        pkt[4..8].copy_from_slice(&self.magic_number.to_be_bytes());
        self.send_ppp(io, PPP_PROTO_LCP, &pkt)
    }

    pub fn send_ipv4_packet<S: SerialByteIo>(&mut self, io: &mut S, ipv4: &[u8]) -> Result<(), PppError> {
        if self.phase != PppPhase::Opened {
            return Err(PppError::NotConnected);
        }
        self.send_ppp(io, PPP_PROTO_IP, ipv4)
    }

    pub fn take_rx_ipv4(&mut self, dst: &mut [u8]) -> usize {
        if self.last_ipv4_rx_len == 0 {
            return 0;
        }
        let n = self.last_ipv4_rx_len.min(dst.len());
        dst[..n].copy_from_slice(&self.last_ipv4_rx[..n]);
        self.last_ipv4_rx_len = 0;
        n
    }

    pub fn terminate<S: SerialByteIo>(&mut self, io: &mut S) -> Result<(), PppError> {
        if self.phase != PppPhase::Dead {
            let id = self.alloc_id();
            let pkt = [LCP_TERM_REQ, id, 0, 4];
            let _ = self.send_ppp(io, PPP_PROTO_LCP, &pkt);
            self.phase = PppPhase::Terminate;
        }
        let _ = self.modem.send_escape_and_hangup(io);
        self.phase = PppPhase::Dead;
        Ok(())
    }

    pub fn poll<S: SerialByteIo>(&mut self, io: &mut S) -> Result<(), PppError> {
        let mut buf = [0u8; 256];
        loop {
            let n = io.read_bytes(&mut buf);
            if n == 0 {
                break;
            }
            for &b in &buf[..n] {
                if b == HDLC_FLAG {
                    if self.in_frame && self.rx_len > 0 {
                        let mut framed = [0u8; PPP_MAX_FRAME];
                        let mut payload = [0u8; 1600];
                        if self.rx_len + 2 <= framed.len() {
                            framed[0] = HDLC_FLAG;
                            framed[1..1 + self.rx_len].copy_from_slice(&self.rx_frame[..self.rx_len]);
                            framed[1 + self.rx_len] = HDLC_FLAG;
                            if let Ok((proto, plen)) = decode_hdlc_frame(&framed[..self.rx_len + 2], &mut payload) {
                                self.rx_packets = self.rx_packets.wrapping_add(1);
                                self.handle_packet(io, proto, &payload[..plen])?;
                            }
                        }
                        self.rx_len = 0;
                    }
                    self.in_frame = true;
                } else if self.in_frame {
                    if self.rx_len < self.rx_frame.len() {
                        self.rx_frame[self.rx_len] = b;
                        self.rx_len += 1;
                    } else {
                        self.rx_len = 0;
                        self.in_frame = false;
                    }
                }
            }
        }
        if self.auth_failed {
            return Err(PppError::AuthFailed);
        }
        Ok(())
    }

    fn handle_packet<S: SerialByteIo>(&mut self, io: &mut S, proto: u16, pkt: &[u8]) -> Result<(), PppError> {
        match proto {
            PPP_PROTO_LCP if pkt.len() >= 4 => match pkt[0] {
                LCP_CONF_ACK => {
                    self.lcp_local_acked = true;
                    self.maybe_advance_after_lcp(io)?;
                }
                LCP_CONF_REQ => {
                    let mut idx = 4usize;
                    while idx + 2 <= pkt.len() {
                        let ot = pkt[idx];
                        let ol = pkt[idx + 1] as usize;
                        if ol < 2 || idx + ol > pkt.len() {
                            break;
                        }
                        if ot == 3 && ol >= 4 {
                            let ap = u16::from_be_bytes([pkt[idx + 2], pkt[idx + 3]]);
                            if ap == PPP_PROTO_PAP {
                                self.auth_method = PppAuthMethod::Pap;
                            } else if ap == PPP_PROTO_CHAP && ol >= 5 && pkt[idx + 4] == 0x05 {
                                self.auth_method = PppAuthMethod::ChapMd5;
                            }
                        }
                        idx += ol;
                    }
                    let mut ack = [0u8; 256];
                    let len = pkt.len().min(ack.len());
                    ack[..len].copy_from_slice(&pkt[..len]);
                    ack[0] = LCP_CONF_ACK;
                    self.send_ppp(io, PPP_PROTO_LCP, &ack[..len])?;
                    self.lcp_peer_acked = true;
                    self.maybe_advance_after_lcp(io)?;
                }
                LCP_ECHO_REP => {
                    self.echo_replies = self.echo_replies.wrapping_add(1);
                }
                LCP_TERM_ACK => {
                    self.phase = PppPhase::Dead;
                }
                _ => {}
            },
            PPP_PROTO_PAP if pkt.len() >= 4 => match pkt[0] {
                PAP_AUTH_ACK => {
                    self.phase = PppPhase::Network;
                    self.send_ipcp_request(io)?;
                }
                PAP_AUTH_NAK => {
                    self.auth_failed = true;
                    self.phase = PppPhase::Dead;
                }
                _ => {}
            },
            PPP_PROTO_CHAP if pkt.len() >= 4 => match pkt[0] {
                CHAP_CHALLENGE if pkt.len() >= 5 => {
                    let id = pkt[1];
                    let clen = pkt[4] as usize;
                    if 5 + clen <= pkt.len() {
                        let challenge = &pkt[5..5 + clen];
                        let digest = md5_digest(&[
                            &[id],
                            &self.password[..self.password_len],
                            challenge,
                        ]);
                        let mut resp = [0u8; 64];
                        let total = 5 + 16 + self.username_len;
                        resp[0] = CHAP_RESPONSE;
                        resp[1] = id;
                        resp[2..4].copy_from_slice(&(total as u16).to_be_bytes());
                        resp[4] = 16;
                        resp[5..21].copy_from_slice(&digest);
                        resp[21..total].copy_from_slice(&self.username[..self.username_len]);
                        self.send_ppp(io, PPP_PROTO_CHAP, &resp[..total])?;
                    }
                }
                CHAP_SUCCESS => {
                    self.phase = PppPhase::Network;
                    self.send_ipcp_request(io)?;
                }
                CHAP_FAILURE => {
                    self.auth_failed = true;
                    self.phase = PppPhase::Dead;
                }
                _ => {}
            },
            PPP_PROTO_IPCP if pkt.len() >= 4 => match pkt[0] {
                LCP_CONF_NAK => {
                    let mut idx = 4usize;
                    while idx + 2 <= pkt.len() {
                        let ot = pkt[idx];
                        let ol = pkt[idx + 1] as usize;
                        if ol < 2 || idx + ol > pkt.len() {
                            break;
                        }
                        if ot == 3 && ol == 6 {
                            self.lease.local_ip.copy_from_slice(&pkt[idx + 2..idx + 6]);
                        } else if ot == 129 && ol == 6 {
                            self.lease.dns_primary.copy_from_slice(&pkt[idx + 2..idx + 6]);
                        } else if ot == 131 && ol == 6 {
                            self.lease.dns_secondary.copy_from_slice(&pkt[idx + 2..idx + 6]);
                        }
                        idx += ol;
                    }
                    self.send_ipcp_request(io)?;
                }
                LCP_CONF_ACK => {
                    self.ipcp_local_acked = true;
                    if self.ipcp_peer_acked {
                        self.phase = PppPhase::Opened;
                    }
                }
                LCP_CONF_REQ => {
                    let mut idx = 4usize;
                    while idx + 2 <= pkt.len() {
                        let ot = pkt[idx];
                        let ol = pkt[idx + 1] as usize;
                        if ol < 2 || idx + ol > pkt.len() {
                            break;
                        }
                        if ot == 3 && ol == 6 {
                            self.lease.peer_ip.copy_from_slice(&pkt[idx + 2..idx + 6]);
                        }
                        idx += ol;
                    }
                    let mut ack = [0u8; 64];
                    let len = pkt.len().min(ack.len());
                    ack[..len].copy_from_slice(&pkt[..len]);
                    ack[0] = LCP_CONF_ACK;
                    self.send_ppp(io, PPP_PROTO_IPCP, &ack[..len])?;
                    self.ipcp_peer_acked = true;
                    if self.ipcp_local_acked {
                        self.phase = PppPhase::Opened;
                    }
                }
                _ => {}
            },
            PPP_PROTO_IP if self.phase == PppPhase::Opened => {
                let n = pkt.len().min(self.last_ipv4_rx.len());
                self.last_ipv4_rx[..n].copy_from_slice(&pkt[..n]);
                self.last_ipv4_rx_len = n;
            }
            _ => {}
        }
        Ok(())
    }

    fn maybe_advance_after_lcp<S: SerialByteIo>(&mut self, io: &mut S) -> Result<(), PppError> {
        if !(self.lcp_local_acked && self.lcp_peer_acked) {
            return Ok(());
        }
        match self.auth_method {
            PppAuthMethod::None => {
                self.phase = PppPhase::Network;
                self.send_ipcp_request(io)?;
            }
            PppAuthMethod::Pap => {
                self.phase = PppPhase::Authenticate;
                if !self.auth_sent {
                    self.send_pap_auth(io)?;
                }
            }
            PppAuthMethod::ChapMd5 => {
                self.phase = PppPhase::Authenticate;
            }
        }
        Ok(())
    }

    /// 完整一鍵撥號並完成 LCP + Auth + IPCP 交握（可直連 `SimIspPppPeer` 或實體串列線）
    pub fn dial_and_connect_with_sim(
        &mut self,
        pair: &mut LoopbackSerialPair,
        peer: &mut SimIspPppPeer,
        phone_number: &str,
    ) -> Result<PppIpv4Lease, PppError> {
        self.modem.send_command(&mut pair.end_a(), b"ATZ")?;
        peer.poll(&mut pair.end_b());
        if self.modem.poll_reply(&mut pair.end_a()) != Some(ModemReply::Ok) {
            return Err(PppError::ModemError);
        }

        self.modem.send_command(&mut pair.end_a(), b"ATE0V1&C1&D2")?;
        peer.poll(&mut pair.end_b());
        if self.modem.poll_reply(&mut pair.end_a()) != Some(ModemReply::Ok) {
            return Err(PppError::ModemError);
        }

        self.modem.send_dial(&mut pair.end_a(), phone_number)?;
        peer.poll(&mut pair.end_b());
        match self.modem.poll_reply(&mut pair.end_a()) {
            Some(ModemReply::Connect(_)) => {
                pair.carrier = true;
            }
            Some(ModemReply::Busy) => return Err(PppError::ModemBusy),
            Some(ModemReply::NoDialtone) => return Err(PppError::NoDialtone),
            Some(ModemReply::NoCarrier) => return Err(PppError::NoCarrier),
            _ => return Err(PppError::ModemError),
        }

        self.start_lcp(&mut pair.end_a())?;
        for _ in 0..24 {
            peer.poll(&mut pair.end_b());
            self.poll(&mut pair.end_a())?;
            if self.is_opened() {
                return Ok(self.lease);
            }
        }
        Err(PppError::NegotiationTimeout)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_x3e1_md5_and_rfc1662_hdlc_fcs() {
        // RFC 1321 test vector: MD5("abc") = 900150983cd24fb0d6963f7d28e17f72
        let d = md5_digest(&[b"abc"]);
        assert_eq!(
            d,
            [
                0x90, 0x01, 0x50, 0x98, 0x3c, 0xd2, 0x4f, 0xb0,
                0xd6, 0x96, 0x3f, 0x7d, 0x28, 0xe1, 0x7f, 0x72,
            ]
        );

        let payload = [0x01, 0x7E, 0x7D, 0x00, 0x11, 0x13, 0xAB, 0xCD];
        let mut wire = [0u8; 64];
        let n = encode_hdlc_frame(PPP_PROTO_LCP, &payload, 0xFFFF_FFFF, &mut wire).unwrap();
        let mut decoded = [0u8; 64];
        let (proto, dlen) = decode_hdlc_frame(&wire[..n], &mut decoded).unwrap();
        assert_eq!(proto, PPP_PROTO_LCP);
        assert_eq!(&decoded[..dlen], &payload);

        // 位元翻轉必須觸發 BadFcs
        wire[n / 2] ^= 0x01;
        assert_eq!(decode_hdlc_frame(&wire[..n], &mut decoded), Err(PppError::BadFcs));
    }

    #[test]
    fn verify_x3e1_hayes_dialup_ppp_chap_ipcp_and_icmp_over_ppp() {
        let mut pair: LoopbackSerialPair = LoopbackSerialPair::new();
        let mut peer = SimIspPppPeer::new(PppAuthMethod::ChapMd5, "liberate", "hk-dial-2026");
        let mut client = PppClient::new();
        client.set_credentials("liberate", "hk-dial-2026");

        let lease = client
            .dial_and_connect_with_sim(&mut pair, &mut peer, "1726633")
            .expect("CHAP dialup should connect");
        assert_eq!(client.phase(), PppPhase::Opened);
        assert_eq!(client.auth_method(), PppAuthMethod::ChapMd5);
        assert_eq!(lease.local_ip, [10, 64, 0, 2]);
        assert_eq!(lease.peer_ip, [10, 64, 0, 1]);
        assert_eq!(lease.dns_primary, [1, 1, 1, 1]);
        assert_eq!(lease.baud_rate, 56_000);

        // LCP Echo 心跳
        client.send_lcp_echo(&mut pair.end_a()).unwrap();
        peer.poll(&mut pair.end_b());
        client.poll(&mut pair.end_a()).unwrap();
        assert_eq!(client.echo_replies, 1);

        // 經由 PPP 隧道送出 IPv4 ICMP Echo Request -> 收到對端 Echo Reply
        let mut icmp_pkt = [0u8; 28];
        icmp_pkt[0] = 0x45;
        icmp_pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
        icmp_pkt[8] = 64;
        icmp_pkt[9] = 1; // ICMP
        icmp_pkt[12..16].copy_from_slice(&lease.local_ip);
        icmp_pkt[16..20].copy_from_slice(&lease.peer_ip);
        icmp_pkt[20] = 8; // Echo Request
        let ic = crate::internet_checksum(&icmp_pkt[20..28]);
        icmp_pkt[22..24].copy_from_slice(&ic.to_be_bytes());
        let ipc = crate::internet_checksum(&icmp_pkt[..20]);
        icmp_pkt[10..12].copy_from_slice(&ipc.to_be_bytes());

        client.send_ipv4_packet(&mut pair.end_a(), &icmp_pkt).unwrap();
        peer.poll(&mut pair.end_b());
        client.poll(&mut pair.end_a()).unwrap();

        let mut rx_ip = [0u8; 64];
        let rx_n = client.take_rx_ipv4(&mut rx_ip);
        assert_eq!(rx_n, 28);
        assert_eq!(rx_ip[20], 0); // ICMP Echo Reply
        assert_eq!(&rx_ip[12..16], &lease.peer_ip);

        // 優雅斷線與掛斷
        client.terminate(&mut pair.end_a()).unwrap();
        peer.poll(&mut pair.end_b());
        assert_eq!(client.phase(), PppPhase::Dead);
        assert!(!peer.modem_online);
    }

    #[test]
    fn verify_x3e1_ppp_pap_auth_and_reject_wrong_password() {
        let mut pair: LoopbackSerialPair = LoopbackSerialPair::new();
        let mut peer = SimIspPppPeer::new(PppAuthMethod::Pap, "alice", "secret99");
        let mut client = PppClient::new();
        client.set_credentials("alice", "wrongpass");
        assert_eq!(
            client.dial_and_connect_with_sim(&mut pair, &mut peer, "9001"),
            Err(PppError::AuthFailed)
        );

        let mut pair2: LoopbackSerialPair = LoopbackSerialPair::new();
        let mut peer2 = SimIspPppPeer::new(PppAuthMethod::Pap, "alice", "secret99");
        let mut client2 = PppClient::new();
        client2.set_credentials("alice", "secret99");
        let lease = client2
            .dial_and_connect_with_sim(&mut pair2, &mut peer2, "9001")
            .expect("PAP auth should succeed");
        assert_eq!(lease.local_ip, [10, 64, 0, 2]);
    }
}
