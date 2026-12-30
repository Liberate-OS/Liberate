// services/net-stack/src/lib.rs
// 階段 18B-2：純安全 no_std / 零堆分配網路協議棧（Ethernet II / ARP / IPv4 / ICMP / UDP / DNS）
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub const ETH_HEADER_LEN: usize = 14;
pub const ARP_PACKET_LEN: usize = 28;
pub const IPV4_MIN_HEADER_LEN: usize = 20;
pub const ICMP_HEADER_LEN: usize = 8;
pub const UDP_HEADER_LEN: usize = 8;
pub const MAX_ETH_FRAME: usize = 1518;

pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const ETHERTYPE_ARP: u16 = 0x0806;

pub const IP_PROTO_ICMP: u8 = 1;
pub const IP_PROTO_TCP: u8 = 6;
pub const IP_PROTO_UDP: u8 = 17;

pub mod dhcp;
pub mod tcp;
pub mod http;
pub mod tls13;
pub mod ppp;
pub mod irda;

pub use dhcp::{
    encode_dhcp_request, parse_dhcp_reply, DhcpError, DhcpLease, ParsedDhcpReply,
    DHCP_CLIENT_PORT, DHCP_SERVER_PORT,
};
pub use tcp::{
    poll_tcp_pool_budget, poll_tcp_pool_once, seq_ge, seq_gt, seq_le, seq_lt,
    tcp_ipv4_checksum, TcpClient, TcpError, TcpPollEvent,
    TcpState, TCP_HEADER_LEN, TCP_MSS, TCP_RX_BUF_BYTES,
};
pub use tls13::{
    Tls13Client, Tls13ClientConfig, Tls13Scratch, TlsError, TlsTransport,
    TlsVerifyPolicy, HTTPS_DEFAULT_PORT, TLS_SUITE_AES_128_GCM_SHA256,
    TLS_SUITE_CHACHA20_POLY1305_SHA256,
};
pub use http::{
    https_get_ip, parse_web_url, ParsedWebUrl,
    http_get_ip, parse_http_response_head, parse_http_url, ChunkedDecoder, HttpError,
    HttpResponseInfo, ParsedHttpUrl, HTTP_DEFAULT_PORT, HTTP_MAX_HEADER_BYTES,
    HTTP_MAX_REQ_BYTES,
};

pub const ICMP_TYPE_ECHO_REPLY: u8 = 0;
pub const ICMP_TYPE_ECHO_REQUEST: u8 = 8;

pub const BROADCAST_MAC: [u8; 6] = [0xFF; 6];
pub const ARP_CACHE_SLOTS: usize = 16;

/// QEMU SLIRP (`-netdev user`) 預設網路組態
pub const DEFAULT_SLIRP_IPV4: [u8; 4] = [10, 0, 2, 15];
pub const DEFAULT_SLIRP_NETMASK: [u8; 4] = [255, 255, 255, 0];
pub const DEFAULT_SLIRP_GATEWAY: [u8; 4] = [10, 0, 2, 2];
pub const DEFAULT_SLIRP_DNS: [u8; 4] = [10, 0, 2, 3];

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum NetStackError {
    NoNic,
    LinkDown,
    TxFailed,
    Timeout,
    InvalidArg,
    BufferTooSmall,
    ArpUnresolved,
    DnsFailed,
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct NicLinkInfo {
    pub mac: [u8; 6],
    pub link_up: bool,
    pub now_ms: u64,
    pub tx_packets: u64,
    pub rx_packets: u64,
}

/// 底層原始乙太網路訊框收發抽象（實機由 `netd` 透過 `USER_NET_NIC_SHM` IPC 實作）
pub trait NetFrameIo {
    fn query_info(&mut self) -> Result<NicLinkInfo, NetStackError>;
    fn tx_frame(&mut self, frame: &[u8]) -> Result<(), NetStackError>;
    fn rx_poll_frame(&mut self, dst: &mut [u8]) -> Result<Option<usize>, NetStackError>;
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Ipv4Config {
    pub ipv4: [u8; 4],
    pub netmask: [u8; 4],
    pub gateway: [u8; 4],
    pub dns_server: [u8; 4],
}

impl Default for Ipv4Config {
    fn default() -> Self {
        Self::qemu_slirp()
    }
}

impl Ipv4Config {
    pub const fn qemu_slirp() -> Self {
        Self {
            ipv4: DEFAULT_SLIRP_IPV4,
            netmask: DEFAULT_SLIRP_NETMASK,
            gateway: DEFAULT_SLIRP_GATEWAY,
            dns_server: DEFAULT_SLIRP_DNS,
        }
    }

    pub const fn is_same_subnet(&self, dst: [u8; 4]) -> bool {
        ((self.ipv4[0] & self.netmask[0]) == (dst[0] & self.netmask[0]))
            && ((self.ipv4[1] & self.netmask[1]) == (dst[1] & self.netmask[1]))
            && ((self.ipv4[2] & self.netmask[2]) == (dst[2] & self.netmask[2]))
            && ((self.ipv4[3] & self.netmask[3]) == (dst[3] & self.netmask[3]))
    }

    pub const fn next_hop(&self, dst: [u8; 4]) -> [u8; 4] {
        if self.is_same_subnet(dst) {
            dst
        } else {
            self.gateway
        }
    }
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
struct ArpEntry {
    valid: bool,
    ip: [u8; 4],
    mac: [u8; 6],
    updated_ms: u64,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PingReply {
    pub seq: u16,
    pub ttl: u8,
    pub rtt_ms: u32,
    pub payload_len: usize,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct UdpReply {
    pub src_ip: [u8; 4],
    pub src_port: u16,
    pub len: usize,
    pub rtt_ms: u32,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum RxWaitMatch {
    None,
    IcmpEcho {
        expected_src: [u8; 4],
        ident: u16,
        seq: u16,
    },
    UdpDatagram {
        expected_dst_port: u16,
        expected_src_port: Option<u16>,
    },
}

enum RxCaptured {
    None,
    Icmp { ttl: u8, payload_len: usize },
    Udp { src_ip: [u8; 4], src_port: u16, len: usize },
}

/// 標準 RFC 1071 16-bit 一補數校驗和
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0usize;
    while i + 1 < data.len() {
        let word = u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        sum = sum.wrapping_add(word);
        i += 2;
    }
    if i < data.len() {
        sum = sum.wrapping_add((data[i] as u32) << 8);
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// 計算含 IPv4 偽標頭之 UDP 校驗和（依 RFC 768，若結果為 0 則回傳 `0xFFFF`）
pub fn udp_ipv4_checksum(src_ip: [u8; 4], dst_ip: [u8; 4], udp_segment: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    sum = sum.wrapping_add(u16::from_be_bytes([src_ip[0], src_ip[1]]) as u32);
    sum = sum.wrapping_add(u16::from_be_bytes([src_ip[2], src_ip[3]]) as u32);
    sum = sum.wrapping_add(u16::from_be_bytes([dst_ip[0], dst_ip[1]]) as u32);
    sum = sum.wrapping_add(u16::from_be_bytes([dst_ip[2], dst_ip[3]]) as u32);
    sum = sum.wrapping_add(IP_PROTO_UDP as u32);
    sum = sum.wrapping_add((udp_segment.len() as u16) as u32);

    let mut i = 0usize;
    while i + 1 < udp_segment.len() {
        let word = u16::from_be_bytes([udp_segment[i], udp_segment[i + 1]]) as u32;
        sum = sum.wrapping_add(word);
        i += 2;
    }
    if i < udp_segment.len() {
        sum = sum.wrapping_add((udp_segment[i] as u32) << 8);
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    let res = !(sum as u16);
    if res == 0 { 0xFFFF } else { res }
}

/// 純 `no_std` 解析點分十進位 IPv4 字串（例如 `"10.0.2.2"`）
pub fn parse_ipv4(s: &str) -> Option<[u8; 4]> {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let mut out = [0u8; 4];
    let mut part = 0usize;
    let mut val: u16 = 0;
    let mut digits = 0usize;
    for &b in bytes {
        if b == b'.' {
            if digits == 0 || part >= 3 {
                return None;
            }
            out[part] = val as u8;
            part += 1;
            val = 0;
            digits = 0;
        } else if b.is_ascii_digit() {
            val = val * 10 + (b - b'0') as u16;
            if val > 255 {
                return None;
            }
            digits += 1;
        } else {
            return None;
        }
    }
    if digits == 0 || part != 3 {
        return None;
    }
    out[3] = val as u8;
    Some(out)
}

/// 編碼 RFC 1035 DNS A 記錄標準查詢封包
pub fn encode_dns_query_a(tx_id: u16, domain: &str, out: &mut [u8]) -> Result<usize, NetStackError> {
    let trimmed = domain.trim_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(NetStackError::InvalidArg);
    }
    if out.len() < 12 {
        return Err(NetStackError::BufferTooSmall);
    }
    out[0..12].fill(0);
    out[0..2].copy_from_slice(&tx_id.to_be_bytes());
    out[2..4].copy_from_slice(&0x0100u16.to_be_bytes()); // Standard query, RD=1
    out[4..6].copy_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1

    let mut pos = 12usize;
    for label in trimmed.split('.') {
        let lb = label.as_bytes();
        if lb.is_empty() || lb.len() > 63 {
            return Err(NetStackError::InvalidArg);
        }
        if pos + 1 + lb.len() + 5 > out.len() {
            return Err(NetStackError::BufferTooSmall);
        }
        out[pos] = lb.len() as u8;
        pos += 1;
        out[pos..pos + lb.len()].copy_from_slice(lb);
        pos += lb.len();
    }
    if pos + 5 > out.len() {
        return Err(NetStackError::BufferTooSmall);
    }
    out[pos] = 0;
    pos += 1;
    out[pos..pos + 2].copy_from_slice(&1u16.to_be_bytes()); // QTYPE = A
    out[pos + 2..pos + 4].copy_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    pos += 4;
    Ok(pos)
}

fn skip_dns_name(pkt: &[u8], mut off: usize) -> Option<usize> {
    for _ in 0..64 {
        if off >= pkt.len() {
            return None;
        }
        let b = pkt[off];
        if b == 0 {
            return Some(off + 1);
        }
        if (b & 0xC0) == 0xC0 {
            return if off + 1 < pkt.len() {
                Some(off + 2)
            } else {
                None
            };
        }
        if (b & 0xC0) != 0 {
            return None;
        }
        let next = off.checked_add(1 + (b as usize))?;
        if next > pkt.len() {
            return None;
        }
        off = next;
    }
    None
}

/// 解析 RFC 1035 DNS 回應並抽取首筆有效 IPv4 A 記錄（支援指標壓縮與跳過 CNAME）
pub fn parse_dns_response_a(pkt: &[u8], expected_tx_id: u16) -> Result<[u8; 4], NetStackError> {
    if pkt.len() < 12 {
        return Err(NetStackError::DnsFailed);
    }
    let tx_id = u16::from_be_bytes([pkt[0], pkt[1]]);
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    if tx_id != expected_tx_id || (flags & 0x8000) == 0 || (flags & 0x000F) != 0 {
        return Err(NetStackError::DnsFailed);
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);

    let mut off = 12usize;
    for _ in 0..qdcount {
        off = skip_dns_name(pkt, off).ok_or(NetStackError::DnsFailed)?;
        off = off.checked_add(4).ok_or(NetStackError::DnsFailed)?;
        if off > pkt.len() {
            return Err(NetStackError::DnsFailed);
        }
    }

    for _ in 0..ancount {
        off = skip_dns_name(pkt, off).ok_or(NetStackError::DnsFailed)?;
        if off + 10 > pkt.len() {
            return Err(NetStackError::DnsFailed);
        }
        let rtype = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
        let rclass = u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]);
        let rdlen = u16::from_be_bytes([pkt[off + 8], pkt[off + 9]]) as usize;
        off += 10;
        if off + rdlen > pkt.len() {
            return Err(NetStackError::DnsFailed);
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            return Ok([pkt[off], pkt[off + 1], pkt[off + 2], pkt[off + 3]]);
        }
        off += rdlen;
    }

    Err(NetStackError::DnsFailed)
}

/// 精簡無堆分配 User-Space 網路協議棧實例（約 3.4 KiB，可直接置於 `sys-netd` `.bss`）
pub struct NetStack {
    mac: [u8; 6],
    cfg: Ipv4Config,
    arp: [ArpEntry; ARP_CACHE_SLOTS],
    arp_evict_cursor: usize,
    next_ip_id: u16,
    next_icmp_seq: u16,
    next_dns_id: u16,
    next_ephemeral_port: u16,
    rx_buf: [u8; MAX_ETH_FRAME],
    tx_buf: [u8; MAX_ETH_FRAME],
}

impl Default for NetStack {
    fn default() -> Self {
        Self::new(Ipv4Config::qemu_slirp())
    }
}

impl NetStack {
    pub const fn new(cfg: Ipv4Config) -> Self {
        Self {
            mac: [0x52, 0x54, 0x00, 0x4C, 0x42, 0x01],
            cfg,
            arp: [ArpEntry {
                valid: false,
                ip: [0; 4],
                mac: [0; 6],
                updated_ms: 0,
            }; ARP_CACHE_SLOTS],
            arp_evict_cursor: 0,
            next_ip_id: 1,
            next_icmp_seq: 1,
            next_dns_id: 0x4C42,
            next_ephemeral_port: 49152,
            rx_buf: [0u8; MAX_ETH_FRAME],
            tx_buf: [0u8; MAX_ETH_FRAME],
        }
    }

    pub const fn config(&self) -> Ipv4Config {
        self.cfg
    }

    pub fn set_config(&mut self, cfg: Ipv4Config) {
        self.cfg = cfg;
    }

    pub const fn mac(&self) -> [u8; 6] {
        self.mac
    }

    pub(crate) fn alloc_ephemeral_port(&mut self) -> u16 {
        let p = self.next_ephemeral_port;
        self.next_ephemeral_port = if p >= 65000 { 49152 } else { p + 1 };
        p
    }

    pub(crate) fn send_ipv4_with_src<I: NetFrameIo>(
        &mut self,
        io: &mut I,
        dst_mac: [u8; 6],
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        proto: u8,
        l4_len: usize,
    ) -> Result<(), NetStackError> {
        let total_ip = IPV4_MIN_HEADER_LEN + l4_len;
        let frame_len = ETH_HEADER_LEN + total_ip;
        if frame_len > MAX_ETH_FRAME {
            return Err(NetStackError::BufferTooSmall);
        }
        let ip_id = self.next_ip_id;
        self.next_ip_id = self.next_ip_id.wrapping_add(1);

        self.tx_buf[0..6].copy_from_slice(&dst_mac);
        self.tx_buf[6..12].copy_from_slice(&self.mac);
        self.tx_buf[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());

        let ip = &mut self.tx_buf[ETH_HEADER_LEN..ETH_HEADER_LEN + IPV4_MIN_HEADER_LEN];
        ip[0] = 0x45;
        ip[1] = 0;
        ip[2..4].copy_from_slice(&(total_ip as u16).to_be_bytes());
        ip[4..6].copy_from_slice(&ip_id.to_be_bytes());
        ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        ip[8] = 64;
        ip[9] = proto;
        ip[10..12].fill(0);
        ip[12..16].copy_from_slice(&src_ip);
        ip[16..20].copy_from_slice(&dst_ip);
        let csum = internet_checksum(ip);
        ip[10..12].copy_from_slice(&csum.to_be_bytes());

        io.tx_frame(&self.tx_buf[..frame_len])
    }

    pub(crate) fn send_raw_arp_reply<I: NetFrameIo>(
        &mut self,
        io: &mut I,
        dst_mac: [u8; 6],
        dst_ip: [u8; 4],
    ) -> Result<(), NetStackError> {
        let mut frame = [0u8; ETH_HEADER_LEN + ARP_PACKET_LEN];
        frame[0..6].copy_from_slice(&dst_mac);
        frame[6..12].copy_from_slice(&self.mac);
        frame[12..14].copy_from_slice(&ETHERTYPE_ARP.to_be_bytes());
        let a = &mut frame[ETH_HEADER_LEN..];
        a[0..2].copy_from_slice(&1u16.to_be_bytes());
        a[2..4].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
        a[4] = 6;
        a[5] = 4;
        a[6..8].copy_from_slice(&2u16.to_be_bytes());
        a[8..14].copy_from_slice(&self.mac);
        a[14..18].copy_from_slice(&self.cfg.ipv4);
        a[18..24].copy_from_slice(&dst_mac);
        a[24..28].copy_from_slice(&dst_ip);
        io.tx_frame(&frame)
    }

    pub(crate) fn reply_icmp_echo_from_rx<I: NetFrameIo>(
        &mut self,
        io: &mut I,
        frame_len: usize,
    ) -> Result<bool, NetStackError> {
        if self.cfg.ipv4 == [0; 4]
            || frame_len < ETH_HEADER_LEN + IPV4_MIN_HEADER_LEN + ICMP_HEADER_LEN
            || frame_len > self.rx_buf.len()
        {
            return Ok(false);
        }
        let peer_mac: [u8; 6] = [
            self.rx_buf[6],
            self.rx_buf[7],
            self.rx_buf[8],
            self.rx_buf[9],
            self.rx_buf[10],
            self.rx_buf[11],
        ];
        let ip = &self.rx_buf[ETH_HEADER_LEN..frame_len];
        if (ip[0] >> 4) != 4 {
            return Ok(false);
        }
        let ihl = ((ip[0] & 0x0F) as usize) * 4;
        if ihl < IPV4_MIN_HEADER_LEN || ihl > ip.len() {
            return Ok(false);
        }
        let total_len = u16::from_be_bytes([ip[2], ip[3]]) as usize;
        if total_len < ihl + ICMP_HEADER_LEN || total_len > ip.len() {
            return Ok(false);
        }
        if ip[9] != IP_PROTO_ICMP || internet_checksum(&ip[..ihl]) != 0 {
            return Ok(false);
        }
        let peer_ip = [ip[12], ip[13], ip[14], ip[15]];
        let dst_ip = [ip[16], ip[17], ip[18], ip[19]];
        if dst_ip != self.cfg.ipv4 {
            return Ok(false);
        }
        let icmp_len = total_len - ihl;
        let icmp = &ip[ihl..total_len];
        if icmp[0] != ICMP_TYPE_ECHO_REQUEST || icmp[1] != 0 || internet_checksum(icmp) != 0 {
            return Ok(false);
        }
        let tx_l4 = ETH_HEADER_LEN + IPV4_MIN_HEADER_LEN;
        if tx_l4 + icmp_len > self.tx_buf.len() {
            return Ok(false);
        }
        self.tx_buf[tx_l4..tx_l4 + icmp_len].copy_from_slice(icmp);
        let tx_icmp = &mut self.tx_buf[tx_l4..tx_l4 + icmp_len];
        tx_icmp[0] = ICMP_TYPE_ECHO_REPLY;
        tx_icmp[2..4].fill(0);
        let csum = internet_checksum(tx_icmp);
        tx_icmp[2..4].copy_from_slice(&csum.to_be_bytes());
        let local_ip = self.cfg.ipv4;
        self.send_ipv4_with_src(io, peer_mac, local_ip, peer_ip, IP_PROTO_ICMP, icmp_len)?;
        Ok(true)
    }

    pub fn arp_count(&self) -> u16 {
        let mut n = 0u16;
        for e in &self.arp {
            if e.valid {
                n += 1;
            }
        }
        n
    }

    pub fn arp_lookup(&self, ip: [u8; 4]) -> Option<[u8; 6]> {
        for e in &self.arp {
            if e.valid && e.ip == ip {
                return Some(e.mac);
            }
        }
        None
    }

    pub fn arp_insert(&mut self, ip: [u8; 4], mac: [u8; 6], now_ms: u64) {
        if ip == [0, 0, 0, 0] || mac == [0; 6] || mac == BROADCAST_MAC {
            return;
        }
        for e in &mut self.arp {
            if e.valid && e.ip == ip {
                e.mac = mac;
                e.updated_ms = now_ms;
                return;
            }
        }
        for e in &mut self.arp {
            if !e.valid {
                *e = ArpEntry {
                    valid: true,
                    ip,
                    mac,
                    updated_ms: now_ms,
                };
                return;
            }
        }
        let idx = self.arp_evict_cursor % ARP_CACHE_SLOTS;
        self.arp_evict_cursor = self.arp_evict_cursor.wrapping_add(1);
        self.arp[idx] = ArpEntry {
            valid: true,
            ip,
            mac,
            updated_ms: now_ms,
        };
    }

    /// 與底層網卡同步 MAC 位址與連線狀態
    pub fn sync_nic<I: NetFrameIo>(&mut self, io: &mut I) -> Result<NicLinkInfo, NetStackError> {
        let info = io.query_info()?;
        if info.mac != [0; 6] {
            self.mac = info.mac;
        }
        Ok(info)
    }

    /// 輪詢並處理最多 `budget` 筆接收封包（自動回應 ARP Request 與 ICMP Echo Request）
    pub fn poll_background<I: NetFrameIo>(
        &mut self,
        io: &mut I,
        now_ms: u64,
        budget: usize,
    ) -> Result<usize, NetStackError> {
        let mut processed = 0usize;
        let mut dummy = [0u8; 1];
        for _ in 0..budget {
            let got = self.poll_and_dispatch_one(io, now_ms, RxWaitMatch::None, &mut dummy)?;
            if !got.0 {
                break;
            }
            processed += 1;
        }
        Ok(processed)
    }

    /// 構建並發送 ARP Request（廣播查詢目標 IPv4 之 MAC 位址）
    pub fn send_arp_request<I: NetFrameIo>(
        &mut self,
        io: &mut I,
        target_ip: [u8; 4],
    ) -> Result<(), NetStackError> {
        self.send_arp_packet(io, 1, BROADCAST_MAC, [0; 6], target_ip)
    }

    fn send_arp_packet<I: NetFrameIo>(
        &mut self,
        io: &mut I,
        oper: u16,
        eth_dst: [u8; 6],
        target_mac: [u8; 6],
        target_ip: [u8; 4],
    ) -> Result<(), NetStackError> {
        let total = ETH_HEADER_LEN + ARP_PACKET_LEN;
        let frame = &mut self.tx_buf[..total];
        frame.fill(0);
        frame[0..6].copy_from_slice(&eth_dst);
        frame[6..12].copy_from_slice(&self.mac);
        frame[12..14].copy_from_slice(&ETHERTYPE_ARP.to_be_bytes());

        let arp = &mut frame[ETH_HEADER_LEN..total];
        arp[0..2].copy_from_slice(&1u16.to_be_bytes()); // HTYPE = Ethernet
        arp[2..4].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes()); // PTYPE = IPv4
        arp[4] = 6; // HLEN
        arp[5] = 4; // PLEN
        arp[6..8].copy_from_slice(&oper.to_be_bytes());
        arp[8..14].copy_from_slice(&self.mac);
        arp[14..18].copy_from_slice(&self.cfg.ipv4);
        arp[18..24].copy_from_slice(&target_mac);
        arp[24..28].copy_from_slice(&target_ip);

        io.tx_frame(&self.tx_buf[..total])
    }

    fn send_ipv4_packet<I: NetFrameIo>(
        &mut self,
        io: &mut I,
        dst_mac: [u8; 6],
        dst_ip: [u8; 4],
        proto: u8,
        payload_len: usize,
    ) -> Result<(), NetStackError> {
        let ip_total_len = IPV4_MIN_HEADER_LEN + payload_len;
        let frame_len = ETH_HEADER_LEN + ip_total_len;
        if frame_len > MAX_ETH_FRAME {
            return Err(NetStackError::BufferTooSmall);
        }

        // Ethernet II Header
        self.tx_buf[0..6].copy_from_slice(&dst_mac);
        self.tx_buf[6..12].copy_from_slice(&self.mac);
        self.tx_buf[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());

        // IPv4 Header (IHL=5, 20B)
        let ip_id = self.next_ip_id;
        self.next_ip_id = self.next_ip_id.wrapping_add(1);
        let ip = &mut self.tx_buf[ETH_HEADER_LEN..ETH_HEADER_LEN + IPV4_MIN_HEADER_LEN];
        ip.fill(0);
        ip[0] = 0x45;
        ip[1] = 0x00;
        ip[2..4].copy_from_slice(&(ip_total_len as u16).to_be_bytes());
        ip[4..6].copy_from_slice(&ip_id.to_be_bytes());
        ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // Don't Fragment
        ip[8] = 64; // TTL
        ip[9] = proto;
        ip[12..16].copy_from_slice(&self.cfg.ipv4);
        ip[16..20].copy_from_slice(&dst_ip);
        let csum = internet_checksum(ip);
        ip[10..12].copy_from_slice(&csum.to_be_bytes());

        io.tx_frame(&self.tx_buf[..frame_len])
    }

    fn poll_and_dispatch_one<I: NetFrameIo>(
        &mut self,
        io: &mut I,
        now_ms: u64,
        wait_match: RxWaitMatch,
        udp_out: &mut [u8],
    ) -> Result<(bool, RxCaptured), NetStackError> {
        let Some(frame_len) = io.rx_poll_frame(&mut self.rx_buf)? else {
            return Ok((false, RxCaptured::None));
        };
        if frame_len < ETH_HEADER_LEN || frame_len > MAX_ETH_FRAME {
            return Ok((true, RxCaptured::None));
        }

        let ethertype = u16::from_be_bytes([self.rx_buf[12], self.rx_buf[13]]);
        match ethertype {
            ETHERTYPE_ARP => {
                if frame_len < ETH_HEADER_LEN + ARP_PACKET_LEN {
                    return Ok((true, RxCaptured::None));
                }
                let arp_off = ETH_HEADER_LEN;
                let htype = u16::from_be_bytes([self.rx_buf[arp_off], self.rx_buf[arp_off + 1]]);
                let ptype = u16::from_be_bytes([self.rx_buf[arp_off + 2], self.rx_buf[arp_off + 3]]);
                let hlen = self.rx_buf[arp_off + 4];
                let plen = self.rx_buf[arp_off + 5];
                let oper = u16::from_be_bytes([self.rx_buf[arp_off + 6], self.rx_buf[arp_off + 7]]);
                if htype != 1 || ptype != ETHERTYPE_IPV4 || hlen != 6 || plen != 4 {
                    return Ok((true, RxCaptured::None));
                }
                let mut sha = [0u8; 6];
                sha.copy_from_slice(&self.rx_buf[arp_off + 8..arp_off + 14]);
                let mut spa = [0u8; 4];
                spa.copy_from_slice(&self.rx_buf[arp_off + 14..arp_off + 18]);
                let mut tpa = [0u8; 4];
                tpa.copy_from_slice(&self.rx_buf[arp_off + 24..arp_off + 28]);

                self.arp_insert(spa, sha, now_ms);
                if oper == 1 && tpa == self.cfg.ipv4 {
                    let _ = self.send_arp_packet(io, 2, sha, sha, spa);
                }
                Ok((true, RxCaptured::None))
            }
            ETHERTYPE_IPV4 => {
                if frame_len < ETH_HEADER_LEN + IPV4_MIN_HEADER_LEN {
                    return Ok((true, RxCaptured::None));
                }
                let ip_off = ETH_HEADER_LEN;
                let ver_ihl = self.rx_buf[ip_off];
                let ver = ver_ihl >> 4;
                let ihl = ((ver_ihl & 0x0F) as usize) * 4;
                if ver != 4 || ihl < IPV4_MIN_HEADER_LEN || frame_len < ip_off + ihl {
                    return Ok((true, RxCaptured::None));
                }
                let total_len =
                    u16::from_be_bytes([self.rx_buf[ip_off + 2], self.rx_buf[ip_off + 3]]) as usize;
                if total_len < ihl || ip_off + total_len > frame_len {
                    return Ok((true, RxCaptured::None));
                }
                if internet_checksum(&self.rx_buf[ip_off..ip_off + ihl]) != 0 {
                    return Ok((true, RxCaptured::None));
                }

                let ttl = self.rx_buf[ip_off + 8];
                let proto = self.rx_buf[ip_off + 9];
                let mut src_ip = [0u8; 4];
                src_ip.copy_from_slice(&self.rx_buf[ip_off + 12..ip_off + 16]);
                let mut dst_ip = [0u8; 4];
                dst_ip.copy_from_slice(&self.rx_buf[ip_off + 16..ip_off + 20]);

                let mut src_mac = [0u8; 6];
                src_mac.copy_from_slice(&self.rx_buf[6..12]);
                if self.cfg.is_same_subnet(src_ip) {
                    self.arp_insert(src_ip, src_mac, now_ms);
                }

                if dst_ip != self.cfg.ipv4 && dst_ip != [255, 255, 255, 255] {
                    return Ok((true, RxCaptured::None));
                }

                let l4_off = ip_off + ihl;
                let l4_len = total_len - ihl;

                match proto {
                    IP_PROTO_ICMP => {
                        if l4_len < ICMP_HEADER_LEN {
                            return Ok((true, RxCaptured::None));
                        }
                        if internet_checksum(&self.rx_buf[l4_off..l4_off + l4_len]) != 0 {
                            return Ok((true, RxCaptured::None));
                        }
                        let icmp_type = self.rx_buf[l4_off];
                        let icmp_code = self.rx_buf[l4_off + 1];
                        let ident =
                            u16::from_be_bytes([self.rx_buf[l4_off + 4], self.rx_buf[l4_off + 5]]);
                        let seq =
                            u16::from_be_bytes([self.rx_buf[l4_off + 6], self.rx_buf[l4_off + 7]]);

                        if icmp_type == ICMP_TYPE_ECHO_REQUEST && icmp_code == 0 {
                            // 自動回覆外部 Ping
                            let tx_l4 = ETH_HEADER_LEN + IPV4_MIN_HEADER_LEN;
                            if tx_l4 + l4_len <= MAX_ETH_FRAME {
                                self.tx_buf[tx_l4..tx_l4 + l4_len]
                                    .copy_from_slice(&self.rx_buf[l4_off..l4_off + l4_len]);
                                self.tx_buf[tx_l4] = ICMP_TYPE_ECHO_REPLY;
                                self.tx_buf[tx_l4 + 2] = 0;
                                self.tx_buf[tx_l4 + 3] = 0;
                                let csum = internet_checksum(&self.tx_buf[tx_l4..tx_l4 + l4_len]);
                                self.tx_buf[tx_l4 + 2..tx_l4 + 4]
                                    .copy_from_slice(&csum.to_be_bytes());
                                let _ = self.send_ipv4_packet(
                                    io,
                                    src_mac,
                                    src_ip,
                                    IP_PROTO_ICMP,
                                    l4_len,
                                );
                            }
                            return Ok((true, RxCaptured::None));
                        }

                        if let RxWaitMatch::IcmpEcho {
                            expected_src,
                            ident: exp_id,
                            seq: exp_seq,
                        } = wait_match
                        {
                            if icmp_type == ICMP_TYPE_ECHO_REPLY
                                && icmp_code == 0
                                && src_ip == expected_src
                                && ident == exp_id
                                && seq == exp_seq
                            {
                                return Ok((
                                    true,
                                    RxCaptured::Icmp {
                                        ttl,
                                        payload_len: l4_len - ICMP_HEADER_LEN,
                                    },
                                ));
                            }
                        }
                        Ok((true, RxCaptured::None))
                    }
                    IP_PROTO_UDP => {
                        if l4_len < UDP_HEADER_LEN {
                            return Ok((true, RxCaptured::None));
                        }
                        let src_port =
                            u16::from_be_bytes([self.rx_buf[l4_off], self.rx_buf[l4_off + 1]]);
                        let dst_port =
                            u16::from_be_bytes([self.rx_buf[l4_off + 2], self.rx_buf[l4_off + 3]]);
                        let udp_len = u16::from_be_bytes([
                            self.rx_buf[l4_off + 4],
                            self.rx_buf[l4_off + 5],
                        ]) as usize;
                        if udp_len < UDP_HEADER_LEN || udp_len > l4_len {
                            return Ok((true, RxCaptured::None));
                        }
                        if let RxWaitMatch::UdpDatagram {
                            expected_dst_port,
                            expected_src_port,
                        } = wait_match
                        {
                            let src_ok = expected_src_port
                                .map(|p| p == src_port)
                                .unwrap_or(true);
                            if dst_port == expected_dst_port && src_ok {
                                let plen = udp_len - UDP_HEADER_LEN;
                                if plen > udp_out.len() {
                                    return Err(NetStackError::BufferTooSmall);
                                }
                                udp_out[..plen].copy_from_slice(
                                    &self.rx_buf[l4_off + UDP_HEADER_LEN..l4_off + udp_len],
                                );
                                return Ok((
                                    true,
                                    RxCaptured::Udp {
                                        src_ip,
                                        src_port,
                                        len: plen,
                                    },
                                ));
                            }
                        }
                        Ok((true, RxCaptured::None))
                    }
                    _ => Ok((true, RxCaptured::None)),
                }
            }
            _ => Ok((true, RxCaptured::None)),
        }
    }

    /// 解析下一跳 MAC 位址（優先查 ARP 快取，否則發送 ARP Request 並輪詢回覆）
    pub fn resolve_next_hop_mac<I: NetFrameIo>(
        &mut self,
        io: &mut I,
        dst_ip: [u8; 4],
        now_ms: u64,
        max_polls: usize,
    ) -> Result<[u8; 6], NetStackError> {
        if dst_ip == [255, 255, 255, 255] {
            return Ok(BROADCAST_MAC);
        }
        let hop = self.cfg.next_hop(dst_ip);
        if let Some(mac) = self.arp_lookup(hop) {
            return Ok(mac);
        }

        let mut dummy = [0u8; 1];
        let resend_interval = (max_polls / 3).max(1);
        for step in 0..max_polls {
            if step % resend_interval == 0 {
                self.send_arp_request(io, hop)?;
            }
            let _ = self.poll_and_dispatch_one(io, now_ms, RxWaitMatch::None, &mut dummy)?;
            if let Some(mac) = self.arp_lookup(hop) {
                return Ok(mac);
            }
        }
        Err(NetStackError::ArpUnresolved)
    }

    /// 執行單次 ICMP Echo Request / Reply 往返測試
    pub fn icmp_ping<I: NetFrameIo>(
        &mut self,
        io: &mut I,
        dst_ip: [u8; 4],
        payload: &[u8],
        start_ms: u64,
        max_polls: usize,
    ) -> Result<PingReply, NetStackError> {
        let info = self.sync_nic(io)?;
        if !info.link_up {
            return Err(NetStackError::LinkDown);
        }
        if payload.len() > 1400 {
            return Err(NetStackError::BufferTooSmall);
        }

        let seq = self.next_icmp_seq;
        self.next_icmp_seq = self.next_icmp_seq.wrapping_add(1);

        // 本機迴環與自身 IPv4 直接本地回應
        if dst_ip[0] == 127 || dst_ip == self.cfg.ipv4 {
            return Ok(PingReply {
                seq,
                ttl: 64,
                rtt_ms: 0,
                payload_len: payload.len(),
            });
        }

        let dst_mac = self.resolve_next_hop_mac(io, dst_ip, start_ms, max_polls)?;

        let ident: u16 = 0x4C42; // "LB"
        let icmp_len = ICMP_HEADER_LEN + payload.len();
        let tx_l4 = ETH_HEADER_LEN + IPV4_MIN_HEADER_LEN;
        let icmp = &mut self.tx_buf[tx_l4..tx_l4 + icmp_len];
        icmp[0] = ICMP_TYPE_ECHO_REQUEST;
        icmp[1] = 0;
        icmp[2] = 0;
        icmp[3] = 0;
        icmp[4..6].copy_from_slice(&ident.to_be_bytes());
        icmp[6..8].copy_from_slice(&seq.to_be_bytes());
        icmp[8..icmp_len].copy_from_slice(payload);
        let csum = internet_checksum(icmp);
        icmp[2..4].copy_from_slice(&csum.to_be_bytes());

        self.send_ipv4_packet(io, dst_mac, dst_ip, IP_PROTO_ICMP, icmp_len)?;

        let mut dummy = [0u8; 1];
        for _ in 0..max_polls {
            let (_, cap) = self.poll_and_dispatch_one(
                io,
                start_ms,
                RxWaitMatch::IcmpEcho {
                    expected_src: dst_ip,
                    ident,
                    seq,
                },
                &mut dummy,
            )?;
            if let RxCaptured::Icmp { ttl, payload_len } = cap {
                let end_ms = io.query_info().map(|q| q.now_ms).unwrap_or(start_ms);
                let rtt_ms = end_ms.saturating_sub(start_ms) as u32;
                return Ok(PingReply {
                    seq,
                    ttl,
                    rtt_ms,
                    payload_len,
                });
            }
        }
        Err(NetStackError::Timeout)
    }

    /// 發送單筆 UDP 資料報並等待同埠回應
    pub fn udp_send_recv<I: NetFrameIo>(
        &mut self,
        io: &mut I,
        src_port: u16,
        dst_ip: [u8; 4],
        dst_port: u16,
        payload: &[u8],
        out_buf: &mut [u8],
        start_ms: u64,
        max_polls: usize,
    ) -> Result<UdpReply, NetStackError> {
        let info = self.sync_nic(io)?;
        if !info.link_up {
            return Err(NetStackError::LinkDown);
        }
        if dst_port == 0 {
            return Err(NetStackError::InvalidArg);
        }
        let udp_len = UDP_HEADER_LEN + payload.len();
        if ETH_HEADER_LEN + IPV4_MIN_HEADER_LEN + udp_len > MAX_ETH_FRAME {
            return Err(NetStackError::BufferTooSmall);
        }

        let local_port = if src_port != 0 {
            src_port
        } else {
            let p = self.next_ephemeral_port;
            self.next_ephemeral_port = if p >= 65000 { 49152 } else { p + 1 };
            p
        };

        let dst_mac = self.resolve_next_hop_mac(io, dst_ip, start_ms, max_polls)?;

        let tx_l4 = ETH_HEADER_LEN + IPV4_MIN_HEADER_LEN;
        let udp = &mut self.tx_buf[tx_l4..tx_l4 + udp_len];
        udp[0..2].copy_from_slice(&local_port.to_be_bytes());
        udp[2..4].copy_from_slice(&dst_port.to_be_bytes());
        udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
        udp[6..8].fill(0);
        udp[8..udp_len].copy_from_slice(payload);
        let csum = udp_ipv4_checksum(self.cfg.ipv4, dst_ip, udp);
        udp[6..8].copy_from_slice(&csum.to_be_bytes());

        self.send_ipv4_packet(io, dst_mac, dst_ip, IP_PROTO_UDP, udp_len)?;

        for _ in 0..max_polls {
            let (_, cap) = self.poll_and_dispatch_one(
                io,
                start_ms,
                RxWaitMatch::UdpDatagram {
                    expected_dst_port: local_port,
                    expected_src_port: Some(dst_port),
                },
                out_buf,
            )?;
            if let RxCaptured::Udp {
                src_ip,
                src_port: rport,
                len,
            } = cap
            {
                let end_ms = io.query_info().map(|q| q.now_ms).unwrap_or(start_ms);
                let rtt_ms = end_ms.saturating_sub(start_ms) as u32;
                return Ok(UdpReply {
                    src_ip,
                    src_port: rport,
                    len,
                    rtt_ms,
                });
            }
        }
        Err(NetStackError::Timeout)
    }

    /// 向設定之 DNS 伺服器（UDP:53）發起 A 記錄查詢
    pub fn dns_query_a<I: NetFrameIo>(
        &mut self,
        io: &mut I,
        domain: &str,
        start_ms: u64,
        max_polls: usize,
    ) -> Result<([u8; 4], u32), NetStackError> {
        let tx_id = self.next_dns_id;
        self.next_dns_id = self.next_dns_id.wrapping_add(1);

        let mut query = [0u8; 300];
        let qlen = encode_dns_query_a(tx_id, domain, &mut query)?;
        let mut resp = [0u8; 512];
        let rep = self.udp_send_recv(
            io,
            0,
            self.cfg.dns_server,
            53,
            &query[..qlen],
            &mut resp,
            start_ms,
            max_polls,
        )?;
        let ip = parse_dns_response_a(&resp[..rep.len], tx_id)?;
        Ok((ip, rep.rtt_ms))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::vec::Vec;

    const GW_MAC: [u8; 6] = [0x52, 0x55, 0x0A, 0x00, 0x02, 0x02];
    const CLIENT_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x18, 0xB2, 0x01];

    /// 虛擬 QEMU SLIRP 網關：自動回應 10.0.2.2 / 10.0.2.3 的 ARP、ICMP Ping 與 UDP:53 DNS
    struct MockSlirpWire {
        now_ms: u64,
        tx_packets: u64,
        rx_packets: u64,
        rx_queue: VecDeque<Vec<u8>>,
        dns_answer_ip: [u8; 4],
    }

    impl MockSlirpWire {
        fn new() -> Self {
            Self {
                now_ms: 1000,
                tx_packets: 0,
                rx_packets: 0,
                rx_queue: VecDeque::new(),
                dns_answer_ip: [93, 184, 216, 34],
            }
        }

        fn push_arp_reply(&mut self, dst_mac: [u8; 6], dst_ip: [u8; 4], src_ip: [u8; 4]) {
            let mut f = vec![0u8; ETH_HEADER_LEN + ARP_PACKET_LEN];
            f[0..6].copy_from_slice(&dst_mac);
            f[6..12].copy_from_slice(&GW_MAC);
            f[12..14].copy_from_slice(&ETHERTYPE_ARP.to_be_bytes());
            let a = &mut f[ETH_HEADER_LEN..];
            a[0..2].copy_from_slice(&1u16.to_be_bytes());
            a[2..4].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
            a[4] = 6;
            a[5] = 4;
            a[6..8].copy_from_slice(&2u16.to_be_bytes()); // Reply
            a[8..14].copy_from_slice(&GW_MAC);
            a[14..18].copy_from_slice(&src_ip);
            a[18..24].copy_from_slice(&dst_mac);
            a[24..28].copy_from_slice(&dst_ip);
            self.rx_queue.push_back(f);
        }

        fn push_ipv4_reply(&mut self, dst_mac: [u8; 6], src_ip: [u8; 4], dst_ip: [u8; 4], proto: u8, l4: &[u8]) {
            let ip_total = IPV4_MIN_HEADER_LEN + l4.len();
            let mut f = vec![0u8; ETH_HEADER_LEN + ip_total];
            f[0..6].copy_from_slice(&dst_mac);
            f[6..12].copy_from_slice(&GW_MAC);
            f[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
            let ip = &mut f[ETH_HEADER_LEN..ETH_HEADER_LEN + IPV4_MIN_HEADER_LEN];
            ip[0] = 0x45;
            ip[2..4].copy_from_slice(&(ip_total as u16).to_be_bytes());
            ip[8] = 64;
            ip[9] = proto;
            ip[12..16].copy_from_slice(&src_ip);
            ip[16..20].copy_from_slice(&dst_ip);
            let csum = internet_checksum(ip);
            ip[10..12].copy_from_slice(&csum.to_be_bytes());
            f[ETH_HEADER_LEN + IPV4_MIN_HEADER_LEN..].copy_from_slice(l4);
            self.rx_queue.push_back(f);
        }
    }

    impl NetFrameIo for MockSlirpWire {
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
            if frame.len() < ETH_HEADER_LEN {
                return Err(NetStackError::TxFailed);
            }
            let mut src_mac = [0u8; 6];
            src_mac.copy_from_slice(&frame[6..12]);
            let etype = u16::from_be_bytes([frame[12], frame[13]]);

            if etype == ETHERTYPE_ARP && frame.len() >= ETH_HEADER_LEN + ARP_PACKET_LEN {
                let a = &frame[ETH_HEADER_LEN..];
                let oper = u16::from_be_bytes([a[6], a[7]]);
                let spa: [u8; 4] = a[14..18].try_into().unwrap();
                let tpa: [u8; 4] = a[24..28].try_into().unwrap();
                if oper == 1 && (tpa == DEFAULT_SLIRP_GATEWAY || tpa == DEFAULT_SLIRP_DNS) {
                    self.push_arp_reply(src_mac, spa, tpa);
                }
            } else if etype == ETHERTYPE_IPV4 && frame.len() >= ETH_HEADER_LEN + IPV4_MIN_HEADER_LEN {
                let ip = &frame[ETH_HEADER_LEN..];
                let proto = ip[9];
                let src_ip: [u8; 4] = ip[12..16].try_into().unwrap();
                let dst_ip: [u8; 4] = ip[16..20].try_into().unwrap();
                let l4 = &ip[IPV4_MIN_HEADER_LEN..];

                if proto == IP_PROTO_ICMP && l4.len() >= ICMP_HEADER_LEN && l4[0] == ICMP_TYPE_ECHO_REQUEST {
                    let mut rep = l4.to_vec();
                    rep[0] = ICMP_TYPE_ECHO_REPLY;
                    rep[2] = 0;
                    rep[3] = 0;
                    let c = internet_checksum(&rep);
                    rep[2..4].copy_from_slice(&c.to_be_bytes());
                    self.push_ipv4_reply(src_mac, dst_ip, src_ip, IP_PROTO_ICMP, &rep);
                } else if proto == IP_PROTO_UDP && l4.len() >= UDP_HEADER_LEN + 12 {
                    let cport = u16::from_be_bytes([l4[0], l4[1]]);
                    let dport = u16::from_be_bytes([l4[2], l4[3]]);
                    let payload = &l4[UDP_HEADER_LEN..];
                    if dport == 53 && dst_ip == DEFAULT_SLIRP_DNS {
                        // 回傳含 CNAME 壓縮指標 + A 記錄的 DNS 回應
                        let mut dns = payload.to_vec();
                        dns[2] = 0x81;
                        dns[3] = 0x80; // QR=1, RD=1, RA=1, NOERROR
                        dns[6..8].copy_from_slice(&2u16.to_be_bytes()); // ANCOUNT = 2
                        // Answer 1: CNAME (pointer 0xC00C -> "edge.net")
                        dns.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x05, 0x00, 0x01, 0, 0, 0, 60, 0, 10]);
                        dns.extend_from_slice(&[4, b'e', b'd', b'g', b'e', 3, b'n', b'e', b't', 0]);
                        // Answer 2: A record (pointer 0xC00C -> dns_answer_ip)
                        dns.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4]);
                        dns.extend_from_slice(&self.dns_answer_ip);

                        let ulen = (UDP_HEADER_LEN + dns.len()) as u16;
                        let mut udp = vec![0u8; ulen as usize];
                        udp[0..2].copy_from_slice(&53u16.to_be_bytes());
                        udp[2..4].copy_from_slice(&cport.to_be_bytes());
                        udp[4..6].copy_from_slice(&ulen.to_be_bytes());
                        udp[8..].copy_from_slice(&dns);
                        let ucsum = udp_ipv4_checksum(dst_ip, src_ip, &udp);
                        udp[6..8].copy_from_slice(&ucsum.to_be_bytes());
                        self.push_ipv4_reply(src_mac, dst_ip, src_ip, IP_PROTO_UDP, &udp);
                    }
                }
            }
            Ok(())
        }

        fn rx_poll_frame(&mut self, dst: &mut [u8]) -> Result<Option<usize>, NetStackError> {
            let Some(pkt) = self.rx_queue.pop_front() else {
                return Ok(None);
            };
            if pkt.len() > dst.len() {
                return Err(NetStackError::BufferTooSmall);
            }
            dst[..pkt.len()].copy_from_slice(&pkt);
            self.rx_packets += 1;
            self.now_ms += 1;
            Ok(Some(pkt.len()))
        }
    }

    #[test]
    fn verify_step18b2_rfc1071_checksum_and_ipv4_parser() {
        let vec_rfc1071 = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(internet_checksum(&vec_rfc1071), 0x220d);
        let vec_with_csum = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7, 0x22, 0x0d];
        assert_eq!(internet_checksum(&vec_with_csum), 0x0000);

        assert_eq!(parse_ipv4("10.0.2.2"), Some([10, 0, 2, 2]));
        assert_eq!(parse_ipv4("255.255.255.0"), Some([255, 255, 255, 0]));
        assert_eq!(parse_ipv4("10.0.2.256"), None);
        assert_eq!(parse_ipv4("10.0.2"), None);
        assert_eq!(parse_ipv4("abc.0.0.1"), None);
    }

    #[test]
    fn verify_step18b2_arp_resolution_and_icmp_ping_local_and_routed() {
        let mut stack = NetStack::default();
        let mut wire = MockSlirpWire::new();

        // 1) 同網段 Ping 10.0.2.2：自動 ARP Request/Reply + ICMP Echo
        let rep = stack
            .icmp_ping(&mut wire, [10, 0, 2, 2], b"liberate-ping", 1000, 16)
            .expect("ping gateway");
        assert_eq!(rep.seq, 1);
        assert_eq!(rep.ttl, 64);
        assert_eq!(rep.payload_len, b"liberate-ping".len());
        assert!(rep.rtt_ms >= 2);
        assert_eq!(stack.arp_lookup([10, 0, 2, 2]), Some(GW_MAC));

        // 2) 跨網段 Ping 8.8.8.8：複用 Gateway 10.0.2.2 MAC（無需再發 ARP）
        let tx_before = wire.tx_packets;
        let t_routed = wire.now_ms;
        let rep2 = stack
            .icmp_ping(&mut wire, [8, 8, 8, 8], b"wan", t_routed, 16)
            .expect("ping routed ip");
        assert_eq!(rep2.seq, 2);
        assert_eq!(wire.tx_packets, tx_before + 1, "reused cached gateway MAC");

        // 3) Loopback 127.0.0.1 本地回應（0ms RTT、零線纜傳輸）
        let tx_before_lo = wire.tx_packets;
        let t_lo = wire.now_ms;
        let rep_lo = stack
            .icmp_ping(&mut wire, [127, 0, 0, 1], b"lo", t_lo, 4)
            .expect("ping loopback");
        assert_eq!(rep_lo.rtt_ms, 0);
        assert_eq!(wire.tx_packets, tx_before_lo);
    }

    #[test]
    fn verify_step18b2_udp_and_dns_a_record_with_cname_compression() {
        let mut stack = NetStack::default();
        let mut wire = MockSlirpWire::new();

        let (resolved, rtt) = stack
            .dns_query_a(&mut wire, "liberate.os", 1000, 16)
            .expect("dns_query_a");
        assert_eq!(resolved, [93, 184, 216, 34]);
        assert!(rtt >= 2);
        assert_eq!(stack.arp_lookup(DEFAULT_SLIRP_DNS), Some(GW_MAC));
    }

    #[test]
    fn verify_step18b2_background_poll_auto_replies_arp_and_icmp_request() {
        let mut stack = NetStack::default();
        let mut wire = MockSlirpWire::new();
        let _ = stack.sync_nic(&mut wire).unwrap();

        // 外部主機發送 ARP Request 詢問本機 10.0.2.15
        let mut arp_req = vec![0u8; ETH_HEADER_LEN + ARP_PACKET_LEN];
        arp_req[0..6].copy_from_slice(&BROADCAST_MAC);
        arp_req[6..12].copy_from_slice(&GW_MAC);
        arp_req[12..14].copy_from_slice(&ETHERTYPE_ARP.to_be_bytes());
        let a = &mut arp_req[ETH_HEADER_LEN..];
        a[0..2].copy_from_slice(&1u16.to_be_bytes());
        a[2..4].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
        a[4] = 6;
        a[5] = 4;
        a[6..8].copy_from_slice(&1u16.to_be_bytes());
        a[8..14].copy_from_slice(&GW_MAC);
        a[14..18].copy_from_slice(&DEFAULT_SLIRP_GATEWAY);
        a[24..28].copy_from_slice(&DEFAULT_SLIRP_IPV4);
        wire.rx_queue.push_back(arp_req);

        let n = stack.poll_background(&mut wire, 2000, 4).expect("poll_background");
        assert_eq!(n, 1);
        assert_eq!(wire.tx_packets, 1, "sent automatic ARP Reply");
        assert_eq!(stack.arp_lookup(DEFAULT_SLIRP_GATEWAY), Some(GW_MAC));
    }
}
