// services/net-stack/src/tcp.rs
// 階段 18C-1 / 19A-2：精簡無堆分配 RFC 9293 TCP Client 與多槽位非阻塞分流器（Stop-and-Wait 重傳 + 8 KiB RX 環形緩衝）

use crate::{
    internet_checksum, NetFrameIo, NetStack, NetStackError, ARP_PACKET_LEN, ETHERTYPE_ARP,
    ETHERTYPE_IPV4, ETH_HEADER_LEN, IPV4_MIN_HEADER_LEN, IP_PROTO_ICMP, IP_PROTO_TCP,
};

pub const TCP_HEADER_LEN: usize = 20;
pub const TCP_MSS: usize = 1460;
pub const TCP_RX_BUF_BYTES: usize = 32_768;
pub const TCP_DEFAULT_RTO_MS: u64 = 40;
pub const TCP_MAX_RTO_MS: u64 = 4000;

pub const TCP_FLAG_FIN: u8 = 0x01;
pub const TCP_FLAG_SYN: u8 = 0x02;
pub const TCP_FLAG_RST: u8 = 0x04;
pub const TCP_FLAG_PSH: u8 = 0x08;
pub const TCP_FLAG_ACK: u8 = 0x10;

/// 標準 RFC 9293 32-bit 模數序號比較
#[inline]
pub const fn seq_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

#[inline]
pub const fn seq_le(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) <= 0
}

#[inline]
pub const fn seq_gt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

#[inline]
pub const fn seq_ge(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) >= 0
}

/// TCP/IPv4 偽標頭校驗和（與 UDP 不同：0x0000 不轉 0xFFFF）
pub fn tcp_ipv4_checksum(src_ip: [u8; 4], dst_ip: [u8; 4], tcp_segment: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    sum = sum.wrapping_add(u16::from_be_bytes([src_ip[0], src_ip[1]]) as u32);
    sum = sum.wrapping_add(u16::from_be_bytes([src_ip[2], src_ip[3]]) as u32);
    sum = sum.wrapping_add(u16::from_be_bytes([dst_ip[0], dst_ip[1]]) as u32);
    sum = sum.wrapping_add(u16::from_be_bytes([dst_ip[2], dst_ip[3]]) as u32);
    sum = sum.wrapping_add(IP_PROTO_TCP as u32);
    sum = sum.wrapping_add((tcp_segment.len() as u16) as u32);
    let mut i = 0usize;
    while i + 1 < tcp_segment.len() {
        sum = sum.wrapping_add(u16::from_be_bytes([tcp_segment[i], tcp_segment[i + 1]]) as u32);
        i += 2;
    }
    if i < tcp_segment.len() {
        sum = sum.wrapping_add((tcp_segment[i] as u32) << 8);
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TcpState {
    Closed,
    SynSent,
    Established,
    FinWait1,
    FinWait2,
    Closing,
    TimeWait,
    CloseWait,
    LastAck,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TcpError {
    Net(NetStackError),
    InvalidState,
    ConnectionRefused,
    ConnectionReset,
    Timeout,
    WouldBlock,
    InProgress,
}

impl From<NetStackError> for TcpError {
    fn from(e: NetStackError) -> Self {
        Self::Net(e)
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TcpPollEvent {
    Idle,
    Acked,
    Data(usize),
    PeerFin,
    StateChanged(TcpState),
}

#[derive(Copy, Clone)]
struct ParsedTcpSeg {
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    mss: Option<u16>,
    payload_off: usize,
    payload_len: usize,
}

enum PoolFrameAction {
    Ignore,
    ArpLearn { ip: [u8; 4], mac: [u8; 6] },
    ArpReplyTo { target_ip: [u8; 4], target_mac: [u8; 6] },
    IcmpEchoRequest,
    Tcp(ParsedTcpSeg),
}

fn parse_tcp_mss_option(opts: &[u8]) -> Option<u16> {
    let mut i = 0usize;
    while i < opts.len() {
        let kind = opts[i];
        if kind == 0 {
            break;
        }
        if kind == 1 {
            i += 1;
            continue;
        }
        if i + 1 >= opts.len() {
            break;
        }
        let olen = opts[i + 1] as usize;
        if olen < 2 || i + olen > opts.len() {
            break;
        }
        if kind == 2 && olen == 4 {
            return Some(u16::from_be_bytes([opts[i + 2], opts[i + 3]]));
        }
        i += olen;
    }
    None
}

fn inspect_pool_frame(frame: &[u8], local_ip: [u8; 4]) -> PoolFrameAction {
    if frame.len() < ETH_HEADER_LEN {
        return PoolFrameAction::Ignore;
    }
    let etype = u16::from_be_bytes([frame[12], frame[13]]);
    if etype == ETHERTYPE_ARP && frame.len() >= ETH_HEADER_LEN + ARP_PACKET_LEN {
        let a = &frame[ETH_HEADER_LEN..ETH_HEADER_LEN + ARP_PACKET_LEN];
        let oper = u16::from_be_bytes([a[6], a[7]]);
        let sha = [a[8], a[9], a[10], a[11], a[12], a[13]];
        let spa = [a[14], a[15], a[16], a[17]];
        let tpa = [a[24], a[25], a[26], a[27]];
        if oper == 1 && local_ip != [0; 4] && tpa == local_ip {
            return PoolFrameAction::ArpReplyTo {
                target_ip: spa,
                target_mac: sha,
            };
        }
        if oper == 2 {
            return PoolFrameAction::ArpLearn { ip: spa, mac: sha };
        }
        return PoolFrameAction::Ignore;
    }
    if etype != ETHERTYPE_IPV4 || frame.len() < ETH_HEADER_LEN + IPV4_MIN_HEADER_LEN {
        return PoolFrameAction::Ignore;
    }
    let ip = &frame[ETH_HEADER_LEN..];
    if (ip[0] >> 4) != 4 {
        return PoolFrameAction::Ignore;
    }
    let ihl = ((ip[0] & 0x0F) as usize) * 4;
    if ihl < IPV4_MIN_HEADER_LEN || ihl > ip.len() {
        return PoolFrameAction::Ignore;
    }
    let total_len = u16::from_be_bytes([ip[2], ip[3]]) as usize;
    if total_len < ihl || total_len > ip.len() {
        return PoolFrameAction::Ignore;
    }
    if internet_checksum(&ip[..ihl]) != 0 {
        return PoolFrameAction::Ignore;
    }
    let src_ip = [ip[12], ip[13], ip[14], ip[15]];
    let dst_ip = [ip[16], ip[17], ip[18], ip[19]];
    if local_ip != [0; 4] && dst_ip != local_ip {
        return PoolFrameAction::Ignore;
    }
    let proto = ip[9];
    if proto == IP_PROTO_ICMP {
        return PoolFrameAction::IcmpEchoRequest;
    }
    if proto != IP_PROTO_TCP || total_len < ihl + TCP_HEADER_LEN {
        return PoolFrameAction::Ignore;
    }
    let tcp = &ip[ihl..total_len];
    if tcp_ipv4_checksum(src_ip, dst_ip, tcp) != 0 {
        return PoolFrameAction::Ignore;
    }
    let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
    let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
    let data_off = ((tcp[12] >> 4) as usize) * 4;
    if data_off < TCP_HEADER_LEN || data_off > tcp.len() {
        return PoolFrameAction::Ignore;
    }
    let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
    let ack = u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]);
    let flags = tcp[13];
    let window = u16::from_be_bytes([tcp[14], tcp[15]]);
    let mss = if data_off > TCP_HEADER_LEN {
        parse_tcp_mss_option(&tcp[TCP_HEADER_LEN..data_off])
    } else {
        None
    };
    let payload_off = ETH_HEADER_LEN + ihl + data_off;
    let payload_len = tcp.len() - data_off;
    PoolFrameAction::Tcp(ParsedTcpSeg {
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        seq,
        ack,
        flags,
        window,
        mss,
        payload_off,
        payload_len,
    })
}

/// 單連線精簡 RFC 9293 TCP Client（約 9.8 KiB，可多槽位靜態置於 `sys-netd` `.bss`）
pub struct TcpClient {
    state: TcpState,
    local_ip: [u8; 4],
    local_port: u16,
    remote_ip: [u8; 4],
    remote_port: u16,
    remote_mac: [u8; 6],
    snd_una: u32,
    snd_nxt: u32,
    snd_wnd: usize,
    rcv_nxt: u32,
    peer_mss: u16,
    peer_fin_seen: bool,
    last_error: Option<TcpError>,
    base_rto_ms: u64,
    rto_ms: u64,
    last_tx_ms: u64,
    in_flight_active: bool,
    in_flight_seq: u32,
    in_flight_flags: u8,
    in_flight_len: usize,
    in_flight_retries: usize,
    in_flight_buf: [u8; TCP_MSS],
    rx_buf: [u8; TCP_RX_BUF_BYTES],
    rx_head: usize,
    rx_len: usize,
}

impl Default for TcpClient {
    fn default() -> Self {
        Self::new()
    }
}

impl TcpClient {
    pub const fn new() -> Self {
        Self {
            state: TcpState::Closed,
            local_ip: [0; 4],
            local_port: 0,
            remote_ip: [0; 4],
            remote_port: 0,
            remote_mac: [0; 6],
            snd_una: 0,
            snd_nxt: 0,
            snd_wnd: TCP_MSS,
            rcv_nxt: 0,
            peer_mss: 536,
            peer_fin_seen: false,
            last_error: None,
            base_rto_ms: TCP_DEFAULT_RTO_MS,
            rto_ms: TCP_DEFAULT_RTO_MS,
            last_tx_ms: 0,
            in_flight_active: false,
            in_flight_seq: 0,
            in_flight_flags: 0,
            in_flight_len: 0,
            in_flight_retries: 0,
            in_flight_buf: [0; TCP_MSS],
            rx_buf: [0; TCP_RX_BUF_BYTES],
            rx_head: 0,
            rx_len: 0,
        }
    }

    pub const fn state(&self) -> TcpState {
        self.state
    }

    pub const fn is_closed(&self) -> bool {
        matches!(self.state, TcpState::Closed | TcpState::TimeWait)
    }

    pub const fn is_active(&self) -> bool {
        !matches!(self.state, TcpState::Closed)
    }

    pub const fn is_connecting(&self) -> bool {
        matches!(self.state, TcpState::SynSent)
    }

    pub const fn is_established(&self) -> bool {
        matches!(self.state, TcpState::Established)
    }

    pub const fn has_in_flight(&self) -> bool {
        self.in_flight_active
    }

    pub const fn can_read_now(&self) -> bool {
        self.rx_len > 0 || self.peer_fin_seen || self.last_error.is_some()
    }

    pub const fn can_write_now(&self) -> bool {
        matches!(self.state, TcpState::Established | TcpState::CloseWait)
            && !self.in_flight_active
            && self.snd_wnd > 0
    }

    pub const fn local_port(&self) -> u16 {
        self.local_port
    }

    pub const fn remote_ip(&self) -> [u8; 4] {
        self.remote_ip
    }

    pub const fn remote_port(&self) -> u16 {
        self.remote_port
    }

    pub const fn peer_mss(&self) -> u16 {
        self.peer_mss
    }

    pub const fn buffered_len(&self) -> usize {
        self.rx_len
    }

    pub const fn peer_fin_seen(&self) -> bool {
        self.peer_fin_seen
    }

    pub const fn peek_last_error(&self) -> Option<TcpError> {
        self.last_error
    }

    pub fn take_last_error(&mut self) -> Option<TcpError> {
        self.last_error.take()
    }

    pub const fn matches_tuple(
        &self,
        local_ip: [u8; 4],
        local_port: u16,
        remote_ip: [u8; 4],
        remote_port: u16,
    ) -> bool {
        self.is_active()
            && self.local_port == local_port
            && self.remote_port == remote_port
            && self.local_ip[0] == local_ip[0]
            && self.local_ip[1] == local_ip[1]
            && self.local_ip[2] == local_ip[2]
            && self.local_ip[3] == local_ip[3]
            && self.remote_ip[0] == remote_ip[0]
            && self.remote_ip[1] == remote_ip[1]
            && self.remote_ip[2] == remote_ip[2]
            && self.remote_ip[3] == remote_ip[3]
    }

    pub fn set_base_rto_ms(&mut self, rto_ms: u64) {
        let v = rto_ms.clamp(5, TCP_MAX_RTO_MS);
        self.base_rto_ms = v;
        self.rto_ms = v;
    }

    pub fn reset(&mut self) {
        self.state = TcpState::Closed;
        self.peer_fin_seen = false;
        self.last_error = None;
        self.in_flight_active = false;
        self.in_flight_len = 0;
        self.in_flight_retries = 0;
        self.rx_head = 0;
        self.rx_len = 0;
        self.rto_ms = self.base_rto_ms;
    }

    fn reset_with_error(&mut self, err: TcpError) {
        self.reset();
        self.last_error = Some(err);
    }

    #[inline]
    fn rx_free(&self) -> usize {
        TCP_RX_BUF_BYTES - self.rx_len
    }

    #[inline]
    fn rcv_window_u16(&self) -> u16 {
        self.rx_free().min(u16::MAX as usize) as u16
    }

    fn rx_push(&mut self, data: &[u8]) -> usize {
        let take = data.len().min(self.rx_free());
        if take == 0 {
            return 0;
        }
        let tail = (self.rx_head + self.rx_len) % TCP_RX_BUF_BYTES;
        let first = take.min(TCP_RX_BUF_BYTES - tail);
        self.rx_buf[tail..tail + first].copy_from_slice(&data[..first]);
        let rem = take - first;
        if rem > 0 {
            self.rx_buf[..rem].copy_from_slice(&data[first..take]);
        }
        self.rx_len += take;
        take
    }

    /// 讀取已收妥置於 RX 環形緩衝內之資料（不觸發網路 I/O）
    pub fn read_buffered(&mut self, out: &mut [u8]) -> usize {
        let take = out.len().min(self.rx_len);
        if take == 0 {
            return 0;
        }
        let first = take.min(TCP_RX_BUF_BYTES - self.rx_head);
        out[..first].copy_from_slice(&self.rx_buf[self.rx_head..self.rx_head + first]);
        let rem = take - first;
        if rem > 0 {
            out[first..take].copy_from_slice(&self.rx_buf[..rem]);
        }
        self.rx_head = (self.rx_head + take) % TCP_RX_BUF_BYTES;
        self.rx_len -= take;
        take
    }

    fn send_segment<I: NetFrameIo>(
        &mut self,
        stack: &mut NetStack,
        io: &mut I,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Result<(), TcpError> {
        let include_mss = (flags & TCP_FLAG_SYN) != 0;
        let hdr_len = if include_mss { TCP_HEADER_LEN + 4 } else { TCP_HEADER_LEN };
        let tcp_len = hdr_len + payload.len();
        let tx_l4 = ETH_HEADER_LEN + IPV4_MIN_HEADER_LEN;
        if tx_l4 + tcp_len > stack.tx_buf.len() {
            return Err(TcpError::Net(NetStackError::BufferTooSmall));
        }
        let rcv_wnd = self.rcv_window_u16();
        let local_ip = self.local_ip;
        let remote_ip = self.remote_ip;
        let local_port = self.local_port;
        let remote_port = self.remote_port;
        let remote_mac = self.remote_mac;
        {
            let seg = &mut stack.tx_buf[tx_l4..tx_l4 + tcp_len];
            seg[0..2].copy_from_slice(&local_port.to_be_bytes());
            seg[2..4].copy_from_slice(&remote_port.to_be_bytes());
            seg[4..8].copy_from_slice(&seq.to_be_bytes());
            seg[8..12].copy_from_slice(&ack.to_be_bytes());
            seg[12] = ((hdr_len / 4) as u8) << 4;
            seg[13] = flags;
            seg[14..16].copy_from_slice(&rcv_wnd.to_be_bytes());
            seg[16..18].fill(0);
            seg[18..20].fill(0);
            if include_mss {
                seg[20] = 2; // MSS kind
                seg[21] = 4; // MSS len
                seg[22..24].copy_from_slice(&(TCP_MSS as u16).to_be_bytes());
            }
            if !payload.is_empty() {
                seg[hdr_len..tcp_len].copy_from_slice(payload);
            }
            let csum = tcp_ipv4_checksum(local_ip, remote_ip, seg);
            seg[16..18].copy_from_slice(&csum.to_be_bytes());
        }
        stack.send_ipv4_with_src(io, remote_mac, local_ip, remote_ip, IP_PROTO_TCP, tcp_len)?;
        Ok(())
    }

    fn arm_in_flight(&mut self, seq: u32, flags: u8, payload: &[u8], now_ms: u64) {
        self.in_flight_active = true;
        self.in_flight_seq = seq;
        self.in_flight_flags = flags;
        self.in_flight_len = payload.len();
        self.in_flight_retries = 0;
        self.rto_ms = self.base_rto_ms;
        self.last_tx_ms = now_ms;
        if !payload.is_empty() {
            self.in_flight_buf[..payload.len()].copy_from_slice(payload);
        }
    }

    fn maybe_retransmit<I: NetFrameIo>(
        &mut self,
        stack: &mut NetStack,
        io: &mut I,
        now_ms: u64,
        max_retries: usize,
    ) -> Result<bool, TcpError> {
        if !self.in_flight_active {
            return Ok(false);
        }
        if now_ms.saturating_sub(self.last_tx_ms) < self.rto_ms {
            return Ok(false);
        }
        if self.in_flight_retries >= max_retries {
            return Err(TcpError::Timeout);
        }
        let seq = self.in_flight_seq;
        let flags = self.in_flight_flags;
        let len = self.in_flight_len;
        let ack = self.rcv_nxt;
        let mut copy = [0u8; TCP_MSS];
        if len > 0 {
            copy[..len].copy_from_slice(&self.in_flight_buf[..len]);
        }
        self.send_segment(stack, io, seq, ack, flags, &copy[..len])?;
        self.in_flight_retries += 1;
        self.last_tx_ms = now_ms;
        self.rto_ms = (self.rto_ms.saturating_mul(2)).min(TCP_MAX_RTO_MS);
        Ok(true)
    }

    /// 供背景輪詢與多槽位池推進單一連線之 RTO 重傳（超時時自動關閉並記錄 `last_error`）
    pub fn tick_retransmit<I: NetFrameIo>(
        &mut self,
        stack: &mut NetStack,
        io: &mut I,
        now_ms: u64,
        max_retries: usize,
    ) -> Result<bool, TcpError> {
        match self.maybe_retransmit(stack, io, now_ms, max_retries) {
            Ok(v) => Ok(v),
            Err(TcpError::Timeout) => {
                self.reset_with_error(TcpError::Timeout);
                Err(TcpError::Timeout)
            }
            Err(e) => Err(e),
        }
    }

    fn handle_parsed_segment<I: NetFrameIo>(
        &mut self,
        stack: &mut NetStack,
        io: &mut I,
        seg: ParsedTcpSeg,
        now_ms: u64,
    ) -> Result<TcpPollEvent, TcpError> {
        let mut accepted = 0usize;
        let mut need_ack = false;
        let mut fin_consumed = false;
        let mut ack_progressed = false;
        let prev_state = self.state;
        let is_rst = (seg.flags & TCP_FLAG_RST) != 0;
        let is_syn = (seg.flags & TCP_FLAG_SYN) != 0;
        let is_ack = (seg.flags & TCP_FLAG_ACK) != 0;
        let is_fin = (seg.flags & TCP_FLAG_FIN) != 0;

        if self.state == TcpState::SynSent {
            if is_rst {
                if is_ack && seg.ack == self.snd_nxt {
                    self.reset_with_error(TcpError::ConnectionRefused);
                    return Err(TcpError::ConnectionRefused);
                }
                return Ok(TcpPollEvent::Idle);
            }
            if is_syn && is_ack && seg.ack == self.snd_nxt {
                self.rcv_nxt = seg.seq.wrapping_add(1);
                self.snd_una = seg.ack;
                self.snd_wnd = seg.window as usize;
                self.peer_mss = seg.mss.unwrap_or(536).clamp(256, TCP_MSS as u16);
                self.in_flight_active = false;
                self.in_flight_len = 0;
                self.state = TcpState::Established;
                let s = self.snd_nxt;
                let a = self.rcv_nxt;
                self.send_segment(stack, io, s, a, TCP_FLAG_ACK, &[])?;
                return Ok(TcpPollEvent::StateChanged(TcpState::Established));
            }
            return Ok(TcpPollEvent::Idle);
        }

        // Active / closing states
        let rcv_wnd = self.rcv_window_u16() as u32;
        let in_wnd = seg.seq == self.rcv_nxt
            || (rcv_wnd > 0
                && seq_ge(seg.seq, self.rcv_nxt)
                && seq_lt(seg.seq, self.rcv_nxt.wrapping_add(rcv_wnd)));
        if is_rst {
            if in_wnd {
                self.reset_with_error(TcpError::ConnectionReset);
                return Err(TcpError::ConnectionReset);
            }
            return Ok(TcpPollEvent::Idle);
        }

        if is_ack {
            if seq_ge(seg.ack, self.snd_una) && seq_le(seg.ack, self.snd_nxt) {
                self.snd_wnd = seg.window as usize;
                if seq_gt(seg.ack, self.snd_una) {
                    self.snd_una = seg.ack;
                    ack_progressed = true;
                    if self.in_flight_active {
                        let inflight_end =
                            if (self.in_flight_flags & (TCP_FLAG_SYN | TCP_FLAG_FIN)) != 0 {
                                self.in_flight_seq.wrapping_add(self.in_flight_len as u32 + 1)
                            } else {
                                self.in_flight_seq.wrapping_add(self.in_flight_len as u32)
                            };
                        if seq_ge(seg.ack, inflight_end) {
                            self.in_flight_active = false;
                            self.in_flight_len = 0;
                            self.in_flight_retries = 0;
                            self.rto_ms = self.base_rto_ms;
                        } else if self.in_flight_len > 0 && seq_gt(seg.ack, self.in_flight_seq) {
                            let delta = seg.ack.wrapping_sub(self.in_flight_seq) as usize;
                            if delta < self.in_flight_len {
                                let rem = self.in_flight_len - delta;
                                self.in_flight_buf
                                    .copy_within(delta..self.in_flight_len, 0);
                                self.in_flight_seq = seg.ack;
                                self.in_flight_len = rem;
                                self.in_flight_retries = 0;
                                self.rto_ms = self.base_rto_ms;
                                self.last_tx_ms = now_ms;
                            }
                        }
                    }
                    if self.state == TcpState::FinWait1 && !self.in_flight_active {
                        self.state = TcpState::FinWait2;
                    } else if self.state == TcpState::Closing && !self.in_flight_active {
                        self.state = TcpState::TimeWait;
                    } else if self.state == TcpState::LastAck && !self.in_flight_active {
                        self.state = TcpState::Closed;
                    }
                }
            } else if seq_gt(seg.ack, self.snd_nxt) {
                need_ack = true;
            }
        }

        // Data payload handling directly from stack.rx_buf
        if seg.payload_len > 0 {
            let payload = &stack.rx_buf[seg.payload_off..seg.payload_off + seg.payload_len];
            let seg_end = seg.seq.wrapping_add(seg.payload_len as u32);
            if seg.seq == self.rcv_nxt {
                accepted = self.rx_push(payload);
                self.rcv_nxt = self.rcv_nxt.wrapping_add(accepted as u32);
                need_ack = true;
            } else if seq_lt(seg.seq, self.rcv_nxt) && seq_gt(seg_end, self.rcv_nxt) {
                let skip = self.rcv_nxt.wrapping_sub(seg.seq) as usize;
                if skip < payload.len() {
                    accepted = self.rx_push(&payload[skip..]);
                    self.rcv_nxt = self.rcv_nxt.wrapping_add(accepted as u32);
                }
                need_ack = true;
            } else {
                // Pure duplicate or out-of-order future segment -> dup ACK
                need_ack = true;
            }
        }

        // FIN handling (only after entire preceding payload is buffered)
        let all_payload_buffered = if seg.payload_len == 0 {
            seg.seq == self.rcv_nxt
        } else {
            seg.seq.wrapping_add(seg.payload_len as u32) == self.rcv_nxt
        };
        if is_fin && !self.peer_fin_seen && all_payload_buffered {
            self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
            self.peer_fin_seen = true;
            fin_consumed = true;
            need_ack = true;
            self.state = match self.state {
                TcpState::Established => TcpState::CloseWait,
                TcpState::FinWait1 => TcpState::Closing,
                TcpState::FinWait2 => TcpState::TimeWait,
                other => other,
            };
        }

        if need_ack && self.state != TcpState::Closed {
            let s = self.snd_nxt;
            let a = self.rcv_nxt;
            self.send_segment(stack, io, s, a, TCP_FLAG_ACK, &[])?;
        }
        let _ = (seg.src_ip, seg.dst_ip, seg.src_port, seg.dst_port);

        if self.state != prev_state && accepted == 0 {
            Ok(TcpPollEvent::StateChanged(self.state))
        } else if accepted > 0 {
            Ok(TcpPollEvent::Data(accepted))
        } else if fin_consumed {
            Ok(TcpPollEvent::PeerFin)
        } else if ack_progressed {
            Ok(TcpPollEvent::Acked)
        } else {
            Ok(TcpPollEvent::Idle)
        }
    }

    /// 輪詢並處理單一底層訊框（單連線獨立使用；多連線請使用 `poll_tcp_pool_once`）
    pub fn poll_once<I: NetFrameIo>(
        &mut self,
        stack: &mut NetStack,
        io: &mut I,
        now_ms: u64,
    ) -> Result<TcpPollEvent, TcpError> {
        let n = match io.rx_poll_frame(&mut stack.rx_buf)? {
            Some(n) => n,
            None => return Ok(TcpPollEvent::Idle),
        };
        match inspect_pool_frame(&stack.rx_buf[..n], self.local_ip) {
            PoolFrameAction::Ignore => Ok(TcpPollEvent::Idle),
            PoolFrameAction::ArpLearn { ip, mac } => {
                stack.arp_insert(ip, mac, now_ms);
                Ok(TcpPollEvent::Idle)
            }
            PoolFrameAction::ArpReplyTo {
                target_ip,
                target_mac,
            } => {
                stack.arp_insert(target_ip, target_mac, now_ms);
                let _ = stack.send_raw_arp_reply(io, target_mac, target_ip);
                Ok(TcpPollEvent::Idle)
            }
            PoolFrameAction::IcmpEchoRequest => {
                let _ = stack.reply_icmp_echo_from_rx(io, n);
                Ok(TcpPollEvent::Idle)
            }
            PoolFrameAction::Tcp(seg) => {
                if self.matches_tuple(seg.dst_ip, seg.dst_port, seg.src_ip, seg.src_port) {
                    self.handle_parsed_segment(stack, io, seg, now_ms)
                } else {
                    Ok(TcpPollEvent::Idle)
                }
            }
        }
    }

    /// 非阻塞發起 TCP 三方交握：解析下一跳 MAC 並送出 `SYN` 後立即回傳 `Err(TcpError::InProgress)`
    pub fn connect_nonblock<I: NetFrameIo>(
        &mut self,
        stack: &mut NetStack,
        io: &mut I,
        remote_ip: [u8; 4],
        remote_port: u16,
        start_ms: u64,
        arp_polls: usize,
    ) -> Result<(), TcpError> {
        if !self.is_closed() {
            return Err(TcpError::InvalidState);
        }
        if remote_port == 0 {
            return Err(TcpError::Net(NetStackError::InvalidArg));
        }
        let info = stack.sync_nic(io)?;
        if !info.link_up {
            return Err(TcpError::Net(NetStackError::LinkDown));
        }
        let polls = arp_polls.max(1);
        let dst_mac = stack.resolve_next_hop_mac(io, remote_ip, start_ms, polls)?;

        self.reset();
        self.local_ip = stack.config().ipv4;
        self.local_port = stack.alloc_ephemeral_port();
        self.remote_ip = remote_ip;
        self.remote_port = remote_port;
        self.remote_mac = dst_mac;

        let mac = stack.mac();
        let iss = u32::from_be_bytes([mac[2], mac[3], mac[4], mac[5]])
            ^ (start_ms as u32).rotate_left(13)
            ^ ((self.local_port as u32) << 16)
            ^ (remote_port as u32).wrapping_mul(0x45D9_F3B);

        self.snd_una = iss;
        self.snd_nxt = iss.wrapping_add(1);
        self.rcv_nxt = 0;
        self.state = TcpState::SynSent;
        self.send_segment(stack, io, iss, 0, TCP_FLAG_SYN, &[])?;
        self.arm_in_flight(iss, TCP_FLAG_SYN, &[], start_ms);
        Err(TcpError::InProgress)
    }

    /// 非阻塞送出最多單一 MSS 片段（無可用視窗、仍在連線中或前一分段尚未 ACK 則立即回 `WouldBlock`）
    pub fn send_nonblock<I: NetFrameIo>(
        &mut self,
        stack: &mut NetStack,
        io: &mut I,
        data: &[u8],
        now_ms: u64,
    ) -> Result<usize, TcpError> {
        if let Some(err) = self.last_error.take() {
            return Err(err);
        }
        if self.state == TcpState::SynSent {
            return Err(TcpError::WouldBlock);
        }
        if self.state != TcpState::Established && self.state != TcpState::CloseWait {
            return Err(TcpError::InvalidState);
        }
        if data.is_empty() {
            return Ok(0);
        }
        if self.in_flight_active || self.snd_wnd == 0 {
            return Err(TcpError::WouldBlock);
        }
        let chunk_cap = (self.peer_mss as usize)
            .min(TCP_MSS)
            .min(self.snd_wnd)
            .max(1);
        let chunk_len = data.len().min(chunk_cap);
        let chunk = &data[..chunk_len];
        let seq = self.snd_nxt;
        let ack = self.rcv_nxt;
        let flags = TCP_FLAG_ACK | TCP_FLAG_PSH;
        self.send_segment(stack, io, seq, ack, flags, chunk)?;
        self.snd_nxt = self.snd_nxt.wrapping_add(chunk_len as u32);
        self.arm_in_flight(seq, flags, chunk, now_ms);
        Ok(chunk_len)
    }

    /// 非阻塞讀取已收妥之緩衝資料；`Ok(0)` 代表 EOF；尚無資料則回傳 `Err(TcpError::WouldBlock)`
    pub fn recv_nonblock(&mut self, out: &mut [u8]) -> Result<usize, TcpError> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.rx_len > 0 {
            return Ok(self.read_buffered(out));
        }
        if let Some(err) = self.last_error.take() {
            return Err(err);
        }
        if self.peer_fin_seen || self.is_closed() {
            return Ok(0);
        }
        Err(TcpError::WouldBlock)
    }

    /// 非阻塞啟動優雅關閉；回傳 `Ok(true)` 表示已進入 `Closed`/`TimeWait`，`Ok(false)` 表示揮手進行中
    pub fn close_nonblock<I: NetFrameIo>(
        &mut self,
        stack: &mut NetStack,
        io: &mut I,
        now_ms: u64,
    ) -> Result<bool, TcpError> {
        match self.state {
            TcpState::Closed | TcpState::TimeWait => Ok(true),
            TcpState::SynSent => {
                let s = self.snd_nxt;
                let a = self.rcv_nxt;
                let _ = self.send_segment(stack, io, s, a, TCP_FLAG_RST | TCP_FLAG_ACK, &[]);
                self.reset();
                Ok(true)
            }
            TcpState::Established | TcpState::CloseWait => {
                if self.in_flight_active {
                    return Err(TcpError::WouldBlock);
                }
                let fin_seq = self.snd_nxt;
                let ack = self.rcv_nxt;
                self.send_segment(stack, io, fin_seq, ack, TCP_FLAG_FIN | TCP_FLAG_ACK, &[])?;
                self.snd_nxt = self.snd_nxt.wrapping_add(1);
                self.arm_in_flight(fin_seq, TCP_FLAG_FIN | TCP_FLAG_ACK, &[], now_ms);
                self.state = if self.state == TcpState::CloseWait {
                    TcpState::LastAck
                } else {
                    TcpState::FinWait1
                };
                Ok(false)
            }
            TcpState::FinWait1 | TcpState::FinWait2 | TcpState::Closing | TcpState::LastAck => {
                Ok(false)
            }
        }
    }

    /// 發起 TCP 三方交握連線（阻塞版，供單連線與 `http_get_ip` 使用）
    pub fn connect<I: NetFrameIo>(
        &mut self,
        stack: &mut NetStack,
        io: &mut I,
        remote_ip: [u8; 4],
        remote_port: u16,
        start_ms: u64,
        polls_per_try: usize,
        max_retries: usize,
    ) -> Result<(), TcpError> {
        match self.connect_nonblock(stack, io, remote_ip, remote_port, start_ms, polls_per_try) {
            Ok(()) => return Ok(()),
            Err(TcpError::InProgress) => {}
            Err(e) => return Err(e),
        }

        let polls = polls_per_try.max(1);
        let budget = polls.saturating_mul(max_retries.max(1) + 2);
        for _ in 0..budget {
            let now_ms = io.query_info().map(|q| q.now_ms).unwrap_or(self.last_tx_ms);
            let _ = self.poll_once(stack, io, now_ms)?;
            if self.state == TcpState::Established {
                return Ok(());
            }
            let after_ms = io.query_info().map(|q| q.now_ms).unwrap_or(now_ms);
            let _ = self.maybe_retransmit(stack, io, after_ms, max_retries)?;
        }
        self.reset();
        Err(TcpError::Timeout)
    }

    /// 可靠送出完整資料（按 MSS 與對手視窗分段，內建部分 ACK 處理與 RTO 重傳）
    pub fn send_all<I: NetFrameIo>(
        &mut self,
        stack: &mut NetStack,
        io: &mut I,
        data: &[u8],
        polls_per_try: usize,
        max_retries: usize,
    ) -> Result<(), TcpError> {
        if self.state != TcpState::Established && self.state != TcpState::CloseWait {
            return Err(TcpError::InvalidState);
        }
        let polls = polls_per_try.max(1);
        let mut offset = 0usize;
        while offset < data.len() {
            if self.snd_wnd == 0 {
                let mut opened = false;
                for _ in 0..polls {
                    let now_ms = io.query_info().map(|q| q.now_ms).unwrap_or(self.last_tx_ms);
                    let _ = self.poll_once(stack, io, now_ms)?;
                    if self.snd_wnd > 0 {
                        opened = true;
                        break;
                    }
                }
                if !opened {
                    return Err(TcpError::Timeout);
                }
            }

            let now_ms = io.query_info().map(|q| q.now_ms).unwrap_or(self.last_tx_ms);
            let chunk_len = self.send_nonblock(stack, io, &data[offset..], now_ms)?;

            let budget = polls.saturating_mul(max_retries.max(1) + 2);
            let mut acked = false;
            for _ in 0..budget {
                let t_ms = io.query_info().map(|q| q.now_ms).unwrap_or(self.last_tx_ms);
                let _ = self.poll_once(stack, io, t_ms)?;
                if !self.in_flight_active {
                    acked = true;
                    break;
                }
                let after_ms = io.query_info().map(|q| q.now_ms).unwrap_or(t_ms);
                let _ = self.maybe_retransmit(stack, io, after_ms, max_retries)?;
            }
            if !acked {
                return Err(TcpError::Timeout);
            }
            offset += chunk_len;
        }
        Ok(())
    }

    /// 讀取資料；回傳 `Ok(0)` 代表對方已送出 `FIN` 且緩衝區已全部讀空（EOF）
    pub fn recv<I: NetFrameIo>(
        &mut self,
        stack: &mut NetStack,
        io: &mut I,
        out: &mut [u8],
        max_polls: usize,
    ) -> Result<usize, TcpError> {
        if out.is_empty() {
            return Ok(0);
        }
        match self.recv_nonblock(out) {
            Ok(n) => return Ok(n),
            Err(TcpError::WouldBlock) => {}
            Err(e) => return Err(e),
        }
        for _ in 0..max_polls.max(1) {
            let now_ms = io.query_info().map(|q| q.now_ms).unwrap_or(self.last_tx_ms);
            let _ = self.poll_once(stack, io, now_ms)?;
            match self.recv_nonblock(out) {
                Ok(n) => return Ok(n),
                Err(TcpError::WouldBlock) => {}
                Err(e) => return Err(e),
            }
        }
        Err(TcpError::Timeout)
    }

    /// 優雅四次揮手關閉連線（支援主動關閉與 `CloseWait` 被動關閉收尾）
    pub fn close<I: NetFrameIo>(
        &mut self,
        stack: &mut NetStack,
        io: &mut I,
        polls_per_try: usize,
        max_retries: usize,
    ) -> Result<(), TcpError> {
        let polls = polls_per_try.max(1);
        let now0 = io.query_info().map(|q| q.now_ms).unwrap_or(self.last_tx_ms);
        if let Ok(true) = self.close_nonblock(stack, io, now0) {
            return Ok(());
        }

        let budget = polls.saturating_mul(max_retries.max(1) + 2);
        for _ in 0..budget {
            let now_ms = io.query_info().map(|q| q.now_ms).unwrap_or(self.last_tx_ms);
            let _ = self.poll_once(stack, io, now_ms)?;
            if self.is_closed() {
                return Ok(());
            }
            let after_ms = io.query_info().map(|q| q.now_ms).unwrap_or(now_ms);
            let _ = self.maybe_retransmit(stack, io, after_ms, max_retries)?;
        }
        Err(TcpError::Timeout)
    }

    pub fn abort<I: NetFrameIo>(&mut self, stack: &mut NetStack, io: &mut I) {
        if !self.is_closed() {
            let s = self.snd_nxt;
            let a = self.rcv_nxt;
            let _ = self.send_segment(stack, io, s, a, TCP_FLAG_RST | TCP_FLAG_ACK, &[]);
        }
        self.reset();
    }
}

/// 統一多槽位輪詢單一訊框：自動回應 ARP 與 ICMP Echo、將 TCP 分段依 4-tuple 分流至對應槽位，並推進全部連線 RTO 重傳
pub fn poll_tcp_pool_once<I: NetFrameIo>(
    stack: &mut NetStack,
    sockets: &mut [TcpClient],
    io: &mut I,
    now_ms: u64,
    max_retries: usize,
) -> Result<bool, NetStackError> {
    let mut handled_frame = false;
    if let Some(n) = io.rx_poll_frame(&mut stack.rx_buf)? {
        handled_frame = true;
        let local_ip = stack.config().ipv4;
        match inspect_pool_frame(&stack.rx_buf[..n], local_ip) {
            PoolFrameAction::Ignore => {}
            PoolFrameAction::ArpLearn { ip, mac } => {
                stack.arp_insert(ip, mac, now_ms);
            }
            PoolFrameAction::ArpReplyTo {
                target_ip,
                target_mac,
            } => {
                stack.arp_insert(target_ip, target_mac, now_ms);
                let _ = stack.send_raw_arp_reply(io, target_mac, target_ip);
            }
            PoolFrameAction::IcmpEchoRequest => {
                let _ = stack.reply_icmp_echo_from_rx(io, n);
            }
            PoolFrameAction::Tcp(seg) => {
                for sock in sockets.iter_mut() {
                    if sock.matches_tuple(seg.dst_ip, seg.dst_port, seg.src_ip, seg.src_port) {
                        // RST / Refused 已記錄於該槽位 last_error，不中斷其他槽位輪詢
                        let _ = sock.handle_parsed_segment(stack, io, seg, now_ms);
                        break;
                    }
                }
            }
        }
    }

    for sock in sockets.iter_mut() {
        if sock.is_active() {
            let _ = sock.tick_retransmit(stack, io, now_ms, max_retries);
        }
    }
    Ok(handled_frame)
}

/// 依預算批次輪詢網卡訊框與推進所有 TCP 槽位（適合桌面背景 `PollNic` 與非阻塞步進）
pub fn poll_tcp_pool_budget<I: NetFrameIo>(
    stack: &mut NetStack,
    sockets: &mut [TcpClient],
    io: &mut I,
    start_ms: u64,
    budget: usize,
    max_retries: usize,
) -> Result<usize, NetStackError> {
    let mut processed = 0usize;
    let steps = budget.max(1);
    for _ in 0..steps {
        let now_ms = io.query_info().map(|q| q.now_ms).unwrap_or(start_ms);
        if poll_tcp_pool_once(stack, sockets, io, now_ms, max_retries)? {
            processed += 1;
        } else {
            break;
        }
    }
    Ok(processed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Ipv4Config, NicLinkInfo};
    use std::collections::VecDeque;

    const CLIENT_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x18, 0xC1, 0x02];
    const SERVER_MAC: [u8; 6] = [0x52, 0x55, 0x0A, 0x00, 0x02, 0x02];
    const CLIENT_IP: [u8; 4] = [10, 0, 2, 15];
    const SERVER_IP: [u8; 4] = [10, 0, 2, 2];
    const SERVER_PORT: u16 = 8080;

    struct MockTcpServer {
        now_ms: u64,
        tx_packets: u64,
        rx_packets: u64,
        srv_iss: u32,
        srv_seq: u32,
        expected_cli_seq: u32,
        client_port: u16,
        drop_first_syn: bool,
        drop_first_data: bool,
        syn_count: usize,
        data_pkt_count: usize,
        partial_ack_once: bool,
        refuse_syn: bool,
        send_data_and_fin_on_data: bool,
        send_rst_on_data: bool,
        server_initiated_close: bool,
        received: std::vec::Vec<u8>,
        rx_q: VecDeque<std::vec::Vec<u8>>,
        established: bool,
        server_fin_sent: bool,
        client_fin_acked: bool,
    }

    impl MockTcpServer {
        fn new() -> Self {
            Self {
                now_ms: 1_000,
                tx_packets: 0,
                rx_packets: 0,
                srv_iss: 0x1000_0000,
                srv_seq: 0x1000_0000,
                expected_cli_seq: 0,
                client_port: 0,
                drop_first_syn: false,
                drop_first_data: false,
                syn_count: 0,
                data_pkt_count: 0,
                partial_ack_once: false,
                refuse_syn: false,
                send_data_and_fin_on_data: false,
                send_rst_on_data: false,
                server_initiated_close: false,
                received: std::vec::Vec::new(),
                rx_q: VecDeque::new(),
                established: false,
                server_fin_sent: false,
                client_fin_acked: false,
            }
        }

        fn push_tcp(&mut self, seq: u32, ack: u32, flags: u8, wnd: u16, mss: Option<u16>, payload: &[u8]) {
            let hdr_len = if mss.is_some() { 24 } else { 20 };
            let tcp_len = hdr_len + payload.len();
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
            tcp[0..2].copy_from_slice(&SERVER_PORT.to_be_bytes());
            tcp[2..4].copy_from_slice(&self.client_port.to_be_bytes());
            tcp[4..8].copy_from_slice(&seq.to_be_bytes());
            tcp[8..12].copy_from_slice(&ack.to_be_bytes());
            tcp[12] = ((hdr_len / 4) as u8) << 4;
            tcp[13] = flags;
            tcp[14..16].copy_from_slice(&wnd.to_be_bytes());
            if let Some(m) = mss {
                tcp[20] = 2;
                tcp[21] = 4;
                tcp[22..24].copy_from_slice(&m.to_be_bytes());
            }
            tcp[hdr_len..].copy_from_slice(payload);
            let tc = tcp_ipv4_checksum(SERVER_IP, CLIENT_IP, tcp);
            tcp[16..18].copy_from_slice(&tc.to_be_bytes());
            self.rx_q.push_back(f);
        }
    }

    impl NetFrameIo for MockTcpServer {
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
            self.now_ms += 2;
            let etype = u16::from_be_bytes([frame[12], frame[13]]);
            if etype == ETHERTYPE_ARP && frame.len() >= 42 {
                let a = &frame[14..42];
                if u16::from_be_bytes([a[6], a[7]]) == 1 {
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
                }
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
                self.syn_count += 1;
                if self.drop_first_syn && self.syn_count == 1 {
                    return Ok(());
                }
                if self.refuse_syn {
                    self.push_tcp(0, seq.wrapping_add(1), TCP_FLAG_RST | TCP_FLAG_ACK, 0, None, &[]);
                    return Ok(());
                }
                self.expected_cli_seq = seq.wrapping_add(1);
                self.srv_seq = self.srv_iss.wrapping_add(1);
                self.push_tcp(self.srv_iss, self.expected_cli_seq, TCP_FLAG_SYN | TCP_FLAG_ACK, 4096, Some(1200), &[]);
                return Ok(());
            }
            if !self.established && (flags & TCP_FLAG_ACK) != 0 && payload.is_empty() && (flags & TCP_FLAG_FIN) == 0 {
                self.established = true;
                return Ok(());
            }
            if !payload.is_empty() {
                self.data_pkt_count += 1;
                if self.drop_first_data && self.data_pkt_count == 1 {
                    return Ok(());
                }
                if self.send_rst_on_data {
                    self.push_tcp(self.srv_seq, self.expected_cli_seq, TCP_FLAG_RST | TCP_FLAG_ACK, 0, None, &[]);
                    return Ok(());
                }
                if seq == self.expected_cli_seq {
                    if self.partial_ack_once && payload.len() > 400 {
                        self.partial_ack_once = false;
                        self.received.extend_from_slice(&payload[..400]);
                        self.expected_cli_seq = self.expected_cli_seq.wrapping_add(400);
                        self.push_tcp(self.srv_seq, self.expected_cli_seq, TCP_FLAG_ACK, 4096, None, &[]);
                        return Ok(());
                    }
                    self.received.extend_from_slice(payload);
                    self.expected_cli_seq = self.expected_cli_seq.wrapping_add(payload.len() as u32);
                }
                self.push_tcp(self.srv_seq, self.expected_cli_seq, TCP_FLAG_ACK, 4096, None, &[]);
                if self.send_data_and_fin_on_data && !self.server_fin_sent {
                    let s0 = self.srv_seq;
                    self.push_tcp(s0.wrapping_add(5), self.expected_cli_seq, TCP_FLAG_ACK, 4096, None, b"FUTURE");
                    self.push_tcp(s0, self.expected_cli_seq, TCP_FLAG_ACK | TCP_FLAG_PSH, 4096, None, b"HELLO ");
                    self.push_tcp(s0.wrapping_add(3), self.expected_cli_seq, TCP_FLAG_ACK | TCP_FLAG_PSH, 4096, None, b"LO WORLD!");
                    self.srv_seq = s0.wrapping_add(12);
                    if self.server_initiated_close {
                        self.push_tcp(self.srv_seq, self.expected_cli_seq, TCP_FLAG_FIN | TCP_FLAG_ACK, 4096, None, &[]);
                        self.srv_seq = self.srv_seq.wrapping_add(1);
                        self.server_fin_sent = true;
                    }
                }
                return Ok(());
            }
            if (flags & TCP_FLAG_FIN) != 0 {
                if seq == self.expected_cli_seq {
                    self.expected_cli_seq = self.expected_cli_seq.wrapping_add(1);
                }
                self.client_fin_acked = true;
                if self.server_fin_sent {
                    self.push_tcp(self.srv_seq, self.expected_cli_seq, TCP_FLAG_ACK, 4096, None, &[]);
                } else {
                    self.push_tcp(self.srv_seq, self.expected_cli_seq, TCP_FLAG_FIN | TCP_FLAG_ACK, 4096, None, &[]);
                    self.srv_seq = self.srv_seq.wrapping_add(1);
                    self.server_fin_sent = true;
                }
            }
            Ok(())
        }

        fn rx_poll_frame(&mut self, dst: &mut [u8]) -> Result<Option<usize>, NetStackError> {
            let Some(pkt) = self.rx_q.pop_front() else {
                self.now_ms += 10;
                return Ok(None);
            };
            dst[..pkt.len()].copy_from_slice(&pkt);
            self.rx_packets += 1;
            self.now_ms += 2;
            Ok(Some(pkt.len()))
        }
    }

    struct MultiConnPeer {
        now_ms: u64,
        tx_packets: u64,
        rx_packets: u64,
        rx_q: VecDeque<std::vec::Vec<u8>>,
        conns: std::collections::BTreeMap<u16, (u32, u32)>,
        rst_port: Option<u16>,
    }

    impl MultiConnPeer {
        fn new() -> Self {
            Self {
                now_ms: 5_000,
                tx_packets: 0,
                rx_packets: 0,
                rx_q: VecDeque::new(),
                conns: std::collections::BTreeMap::new(),
                rst_port: None,
            }
        }

        fn push_tcp(&mut self, dport: u16, seq: u32, ack: u32, flags: u8, payload: &[u8]) {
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
            tcp[0..2].copy_from_slice(&SERVER_PORT.to_be_bytes());
            tcp[2..4].copy_from_slice(&dport.to_be_bytes());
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

    impl NetFrameIo for MultiConnPeer {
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
            let cport = u16::from_be_bytes([tcp[0], tcp[1]]);
            let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
            let hlen = ((tcp[12] >> 4) as usize) * 4;
            let flags = tcp[13];
            let payload = &tcp[hlen..];

            if (flags & TCP_FLAG_SYN) != 0 {
                let srv_iss = 0x5000_0000u32 ^ ((cport as u32) << 12);
                let exp = seq.wrapping_add(1);
                self.conns.insert(cport, (srv_iss.wrapping_add(1), exp));
                self.push_tcp(cport, srv_iss, exp, TCP_FLAG_SYN | TCP_FLAG_ACK, &[]);
                return Ok(());
            }
            if let Some((s_seq, exp)) = self.conns.get_mut(&cport) {
                if !payload.is_empty() {
                    if self.rst_port == Some(cport) {
                        let s = *s_seq;
                        let e = *exp;
                        self.push_tcp(cport, s, e, TCP_FLAG_RST | TCP_FLAG_ACK, &[]);
                        return Ok(());
                    }
                    if seq == *exp {
                        *exp = exp.wrapping_add(payload.len() as u32);
                    }
                    let mut reply = std::vec::Vec::from(b"ECHO:".as_slice());
                    reply.extend_from_slice(payload);
                    let s = *s_seq;
                    *s_seq = s.wrapping_add(reply.len() as u32);
                    let e = *exp;
                    self.push_tcp(cport, s, e, TCP_FLAG_ACK | TCP_FLAG_PSH, &reply);
                } else if (flags & TCP_FLAG_FIN) != 0 {
                    *exp = exp.wrapping_add(1);
                    let s = *s_seq;
                    *s_seq = s.wrapping_add(1);
                    let e = *exp;
                    self.push_tcp(cport, s, e, TCP_FLAG_FIN | TCP_FLAG_ACK, &[]);
                }
            }
            Ok(())
        }

        fn rx_poll_frame(&mut self, dst: &mut [u8]) -> Result<Option<usize>, NetStackError> {
            let Some(pkt) = self.rx_q.pop_front() else {
                self.now_ms += 2;
                return Ok(None);
            };
            dst[..pkt.len()].copy_from_slice(&pkt);
            self.rx_packets += 1;
            self.now_ms += 1;
            Ok(Some(pkt.len()))
        }
    }

    #[test]
    fn verify_step18c1_tcp_seq_wrap_arithmetic() {
        let a = u32::MAX - 5;
        let b = 4u32;
        assert!(seq_lt(a, b));
        assert!(seq_le(a, b));
        assert!(seq_gt(b, a));
        assert!(seq_ge(b, a));
        assert!(seq_le(a, a) && seq_ge(a, a));
    }

    #[test]
    fn verify_step18c1_tcp_handshake_retransmit_partial_ack_ooo_and_close() {
        let mut srv = MockTcpServer::new();
        srv.drop_first_syn = true;
        srv.drop_first_data = true;
        srv.partial_ack_once = true;
        srv.send_data_and_fin_on_data = true;
        srv.server_initiated_close = true;

        let mut stack = NetStack::new(Ipv4Config::qemu_slirp());
        let mut cli = TcpClient::new();
        cli.set_base_rto_ms(25);

        cli.connect(&mut stack, &mut srv, SERVER_IP, SERVER_PORT, 1_000, 12, 4)
            .expect("connect with dropped SYN retransmit");
        assert_eq!(cli.state(), TcpState::Established);
        assert_eq!(srv.syn_count, 2);
        assert_eq!(cli.peer_mss(), 1200);

        let mut tx_data = std::vec![0u8; 3000];
        for (i, b) in tx_data.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        cli.send_all(&mut stack, &mut srv, &tx_data, 12, 4)
            .expect("send_all with drop + partial ACK");
        assert_eq!(srv.received, tx_data);

        let mut out = [0u8; 64];
        let mut got = std::vec::Vec::new();
        loop {
            let n = cli.recv(&mut stack, &mut srv, &mut out, 16).expect("recv");
            if n == 0 {
                break;
            }
            got.extend_from_slice(&out[..n]);
        }
        assert_eq!(got, b"HELLO WORLD!");
        assert_eq!(cli.state(), TcpState::CloseWait);

        cli.close(&mut stack, &mut srv, 12, 3).expect("passive close");
        assert_eq!(cli.state(), TcpState::Closed);
        assert!(cli.is_closed());
    }

    #[test]
    fn verify_step18c1_tcp_client_initiated_fin_refused_and_rst() {
        let mut srv = MockTcpServer::new();
        let mut stack = NetStack::new(Ipv4Config::qemu_slirp());
        let mut cli = TcpClient::new();
        cli.connect(&mut stack, &mut srv, SERVER_IP, SERVER_PORT, 1_000, 10, 2)
            .expect("connect");
        cli.close(&mut stack, &mut srv, 10, 2).expect("active close");
        assert_eq!(cli.state(), TcpState::TimeWait);
        assert!(cli.is_closed());

        let mut srv_refuse = MockTcpServer::new();
        srv_refuse.refuse_syn = true;
        assert_eq!(
            cli.connect(&mut stack, &mut srv_refuse, SERVER_IP, SERVER_PORT, 2_000, 10, 2),
            Err(TcpError::ConnectionRefused)
        );
        assert_eq!(cli.state(), TcpState::Closed);

        let mut srv_rst = MockTcpServer::new();
        srv_rst.send_rst_on_data = true;
        cli.connect(&mut stack, &mut srv_rst, SERVER_IP, SERVER_PORT, 3_000, 10, 2)
            .expect("connect for RST");
        srv_rst.push_tcp(cli.rcv_nxt.wrapping_add(0x4000_0000), cli.snd_nxt, TCP_FLAG_RST, 0, None, &[]);
        assert_eq!(cli.poll_once(&mut stack, &mut srv_rst, 3_010), Ok(TcpPollEvent::Idle));
        assert_eq!(cli.state(), TcpState::Established);

        assert_eq!(
            cli.send_all(&mut stack, &mut srv_rst, b"trigger-rst", 10, 2),
            Err(TcpError::ConnectionReset)
        );
        assert_eq!(cli.state(), TcpState::Closed);
    }

    #[test]
    fn verify_step19a2_nonblock_multi_socket_pool_demux_and_isolated_rst() {
        let mut peer = MultiConnPeer::new();
        let mut stack = NetStack::new(Ipv4Config::qemu_slirp());
        let mut pool = [TcpClient::new(), TcpClient::new()];

        // 1) 兩條非阻塞連線同時發起至同一遠端 SERVER_IP:SERVER_PORT
        assert_eq!(
            pool[0].connect_nonblock(&mut stack, &mut peer, SERVER_IP, SERVER_PORT, 5_000, 10),
            Err(TcpError::InProgress)
        );
        assert_eq!(
            pool[1].connect_nonblock(&mut stack, &mut peer, SERVER_IP, SERVER_PORT, 5_001, 10),
            Err(TcpError::InProgress)
        );
        assert_ne!(pool[0].local_port(), pool[1].local_port());

        // 尚未收到 SYN-ACK 前非阻塞 send / recv 回傳 WouldBlock
        let mut tmp = [0u8; 32];
        assert_eq!(pool[0].send_nonblock(&mut stack, &mut peer, b"early", 5_002), Err(TcpError::WouldBlock));
        assert_eq!(pool[0].recv_nonblock(&mut tmp), Err(TcpError::WouldBlock));

        // 2) 統一池輪詢推進兩條連線同時完成三方交握
        let n_conn = poll_tcp_pool_budget(&mut stack, &mut pool, &mut peer, 5_005, 16, 2).unwrap();
        assert!(n_conn >= 2);
        assert!(pool[0].is_established() && pool[1].is_established());

        // 3) 交錯非阻塞送出與批次收包：驗證零串流、零丟包
        assert_eq!(pool[0].send_nonblock(&mut stack, &mut peer, b"alpha", 5_020), Ok(5));
        assert_eq!(pool[1].send_nonblock(&mut stack, &mut peer, b"bravo", 5_021), Ok(5));
        // 上一筆尚未 ACK 前，連續非阻塞寫入回傳 WouldBlock（Stop-and-Wait 背壓）
        assert_eq!(pool[0].send_nonblock(&mut stack, &mut peer, b"dup", 5_022), Err(TcpError::WouldBlock));

        let _ = poll_tcp_pool_budget(&mut stack, &mut pool, &mut peer, 5_030, 16, 2).unwrap();
        let mut b0 = [0u8; 32];
        let mut b1 = [0u8; 32];
        let n0 = pool[0].recv_nonblock(&mut b0).expect("recv slot 0");
        let n1 = pool[1].recv_nonblock(&mut b1).expect("recv slot 1");
        assert_eq!(&b0[..n0], b"ECHO:alpha");
        assert_eq!(&b1[..n1], b"ECHO:bravo");
        assert_eq!(pool[0].recv_nonblock(&mut b0), Err(TcpError::WouldBlock));

        // 4) 僅對槽位 0 注入非同步 RST：槽位 0 記錄 ConnectionReset，槽位 1 毫髮無損並可正常收發與關閉
        peer.rst_port = Some(pool[0].local_port());
        assert_eq!(pool[0].send_nonblock(&mut stack, &mut peer, b"boom", 5_040), Ok(4));
        assert_eq!(pool[1].send_nonblock(&mut stack, &mut peer, b"still-ok", 5_041), Ok(8));
        let _ = poll_tcp_pool_budget(&mut stack, &mut pool, &mut peer, 5_050, 16, 2).unwrap();

        assert_eq!(pool[0].state(), TcpState::Closed);
        assert_eq!(pool[0].recv_nonblock(&mut b0), Err(TcpError::ConnectionReset));
        assert!(pool[1].is_established());
        let n1b = pool[1].recv_nonblock(&mut b1).expect("slot 1 unaffected");
        assert_eq!(&b1[..n1b], b"ECHO:still-ok");

        assert_eq!(pool[1].close_nonblock(&mut stack, &mut peer, 5_060), Ok(false));
        let _ = poll_tcp_pool_budget(&mut stack, &mut pool, &mut peer, 5_070, 16, 2).unwrap();
        assert!(pool[1].is_closed());
    }
}
