// services/net-stack/src/dhcp.rs
// 階段 18C-1：純安全 no_std / 零堆分配 DHCP Client（RFC 2131 / RFC 2132, UDP 67/68）

use crate::{
    internet_checksum, udp_ipv4_checksum, Ipv4Config, NetFrameIo, NetStack, NetStackError,
    BROADCAST_MAC, ETHERTYPE_IPV4, ETH_HEADER_LEN, IPV4_MIN_HEADER_LEN, IP_PROTO_UDP,
    UDP_HEADER_LEN,
};

pub const DHCP_SERVER_PORT: u16 = 67;
pub const DHCP_CLIENT_PORT: u16 = 68;
pub const DHCP_FIXED_HEADER_LEN: usize = 236;
pub const DHCP_MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];
pub const DHCP_MIN_PACKET_LEN: usize = 300;

pub const DHCP_MSG_DISCOVER: u8 = 1;
pub const DHCP_MSG_OFFER: u8 = 2;
pub const DHCP_MSG_REQUEST: u8 = 3;
pub const DHCP_MSG_ACK: u8 = 5;
pub const DHCP_MSG_NAK: u8 = 6;

const DHCP_OPT_PAD: u8 = 0;
const DHCP_OPT_SUBNET_MASK: u8 = 1;
const DHCP_OPT_ROUTER: u8 = 3;
const DHCP_OPT_DNS_SERVER: u8 = 6;
const DHCP_OPT_HOST_NAME: u8 = 12;
const DHCP_OPT_REQUESTED_IP: u8 = 50;
const DHCP_OPT_LEASE_TIME: u8 = 51;
const DHCP_OPT_MSG_TYPE: u8 = 53;
const DHCP_OPT_SERVER_ID: u8 = 54;
const DHCP_OPT_PARAM_REQ_LIST: u8 = 55;
const DHCP_OPT_RENEWAL_T1: u8 = 58;
const DHCP_OPT_REBIND_T2: u8 = 59;
const DHCP_OPT_END: u8 = 255;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DhcpError {
    Net(NetStackError),
    Nak,
    InvalidPacket,
    Timeout,
}

impl From<NetStackError> for DhcpError {
    fn from(e: NetStackError) -> Self {
        Self::Net(e)
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DhcpLease {
    pub cfg: Ipv4Config,
    pub server_ip: [u8; 4],
    pub lease_secs: u32,
    pub t1_secs: u32,
    pub t2_secs: u32,
    pub acquired_ms: u64,
}

impl DhcpLease {
    pub const fn expires_at_ms(&self) -> u64 {
        self.acquired_ms
            .saturating_add((self.lease_secs as u64).saturating_mul(1000))
    }

    pub const fn needs_renew(&self, now_ms: u64) -> bool {
        if self.lease_secs == 0 || self.t1_secs == 0 {
            return false;
        }
        now_ms
            >= self
                .acquired_ms
                .saturating_add((self.t1_secs as u64).saturating_mul(1000))
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ParsedDhcpReply {
    pub msg_type: u8,
    pub xid: u32,
    pub yiaddr: [u8; 4],
    pub server_ip: [u8; 4],
    pub subnet_mask: Option<[u8; 4]>,
    pub router: Option<[u8; 4]>,
    pub dns_server: Option<[u8; 4]>,
    pub lease_secs: u32,
    pub t1_secs: Option<u32>,
    pub t2_secs: Option<u32>,
}

fn verify_udp_ipv4_checksum(src_ip: [u8; 4], dst_ip: [u8; 4], udp: &[u8]) -> bool {
    if udp.len() < UDP_HEADER_LEN {
        return false;
    }
    let rx_csum = u16::from_be_bytes([udp[6], udp[7]]);
    if rx_csum == 0 {
        return true; // RFC 768: 0x0000 表示未啟用校驗和
    }
    let mut sum: u32 = 0;
    sum = sum.wrapping_add(u16::from_be_bytes([src_ip[0], src_ip[1]]) as u32);
    sum = sum.wrapping_add(u16::from_be_bytes([src_ip[2], src_ip[3]]) as u32);
    sum = sum.wrapping_add(u16::from_be_bytes([dst_ip[0], dst_ip[1]]) as u32);
    sum = sum.wrapping_add(u16::from_be_bytes([dst_ip[2], dst_ip[3]]) as u32);
    sum = sum.wrapping_add(IP_PROTO_UDP as u32);
    sum = sum.wrapping_add((udp.len() as u16) as u32);
    let mut i = 0usize;
    while i + 1 < udp.len() {
        if i != 6 {
            sum = sum.wrapping_add(u16::from_be_bytes([udp[i], udp[i + 1]]) as u32);
        }
        i += 2;
    }
    if i < udp.len() {
        sum = sum.wrapping_add((udp[i] as u32) << 8);
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    let mut expected = !(sum as u16);
    if expected == 0 {
        expected = 0xFFFF;
    }
    expected == rx_csum
}

fn is_valid_unicast_ipv4(ip: [u8; 4]) -> bool {
    ip != [0, 0, 0, 0] && ip != [255, 255, 255, 255] && (ip[0] & 0xF0) != 0xE0
}

/// 編碼 RFC 2131 DHCPv4 請求封包（輸出長度至少補滿 300 位元組）
pub fn encode_dhcp_request(
    msg_type: u8,
    xid: u32,
    secs: u16,
    broadcast: bool,
    client_mac: [u8; 6],
    ciaddr: [u8; 4],
    requested_ip: Option<[u8; 4]>,
    server_id: Option<[u8; 4]>,
    out: &mut [u8],
) -> Result<usize, DhcpError> {
    if out.len() < DHCP_MIN_PACKET_LEN {
        return Err(DhcpError::Net(NetStackError::BufferTooSmall));
    }
    out[..DHCP_MIN_PACKET_LEN].fill(0);
    out[0] = 1; // BOOTREQUEST
    out[1] = 1; // Ethernet HTYPE
    out[2] = 6; // MAC HLEN
    out[3] = 0; // hops
    out[4..8].copy_from_slice(&xid.to_be_bytes());
    out[8..10].copy_from_slice(&secs.to_be_bytes());
    out[10..12].copy_from_slice(&(if broadcast { 0x8000u16 } else { 0u16 }).to_be_bytes());
    out[12..16].copy_from_slice(&ciaddr);
    out[28..34].copy_from_slice(&client_mac);
    out[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);

    let mut pos = 240usize;
    // Option 53: DHCP Message Type
    out[pos] = DHCP_OPT_MSG_TYPE;
    out[pos + 1] = 1;
    out[pos + 2] = msg_type;
    pos += 3;

    if msg_type == DHCP_MSG_REQUEST {
        if let Some(rip) = requested_ip {
            out[pos] = DHCP_OPT_REQUESTED_IP;
            out[pos + 1] = 4;
            out[pos + 2..pos + 6].copy_from_slice(&rip);
            pos += 6;
        }
        if let Some(sid) = server_id {
            out[pos] = DHCP_OPT_SERVER_ID;
            out[pos + 1] = 4;
            out[pos + 2..pos + 6].copy_from_slice(&sid);
            pos += 6;
        }
    }

    // Option 12: Host Name
    let host = b"liberate-os";
    if pos + 2 + host.len() + 10 > out.len() {
        return Err(DhcpError::Net(NetStackError::BufferTooSmall));
    }
    out[pos] = DHCP_OPT_HOST_NAME;
    out[pos + 1] = host.len() as u8;
    out[pos + 2..pos + 2 + host.len()].copy_from_slice(host);
    pos += 2 + host.len();

    // Option 55: Parameter Request List (Mask, Router, DNS, Lease, T1, T2)
    let params = [
        DHCP_OPT_SUBNET_MASK,
        DHCP_OPT_ROUTER,
        DHCP_OPT_DNS_SERVER,
        DHCP_OPT_LEASE_TIME,
        DHCP_OPT_RENEWAL_T1,
        DHCP_OPT_REBIND_T2,
    ];
    out[pos] = DHCP_OPT_PARAM_REQ_LIST;
    out[pos + 1] = params.len() as u8;
    out[pos + 2..pos + 2 + params.len()].copy_from_slice(&params);
    pos += 2 + params.len();

    // Option 255: End
    out[pos] = DHCP_OPT_END;
    pos += 1;

    let final_len = pos.max(DHCP_MIN_PACKET_LEN);
    if final_len > out.len() {
        return Err(DhcpError::Net(NetStackError::BufferTooSmall));
    }
    if final_len > pos {
        out[pos..final_len].fill(0);
    }
    Ok(final_len)
}

/// 解析並驗證 DHCPv4 回應（BOOTP/Cookie/Option 邊界防護）
pub fn parse_dhcp_reply(
    dhcp: &[u8],
    ip_src: [u8; 4],
    expected_xid: u32,
    expected_mac: [u8; 6],
) -> Option<ParsedDhcpReply> {
    if dhcp.len() < DHCP_FIXED_HEADER_LEN + 4 {
        return None;
    }
    if dhcp[0] != 2 || dhcp[1] != 1 || dhcp[2] != 6 {
        return None;
    }
    let xid = u32::from_be_bytes([dhcp[4], dhcp[5], dhcp[6], dhcp[7]]);
    if xid != expected_xid {
        return None;
    }
    if dhcp[28..34] != expected_mac {
        return None;
    }
    if dhcp[236..240] != DHCP_MAGIC_COOKIE {
        return None;
    }
    let yiaddr = [dhcp[16], dhcp[17], dhcp[18], dhcp[19]];
    let siaddr = [dhcp[20], dhcp[21], dhcp[22], dhcp[23]];

    let mut msg_type: Option<u8> = None;
    let mut opt_server_id: Option<[u8; 4]> = None;
    let mut subnet_mask: Option<[u8; 4]> = None;
    let mut router: Option<[u8; 4]> = None;
    let mut dns_server: Option<[u8; 4]> = None;
    let mut lease_secs: u32 = 0;
    let mut t1_secs: Option<u32> = None;
    let mut t2_secs: Option<u32> = None;

    let mut i = 240usize;
    while i < dhcp.len() {
        let code = dhcp[i];
        i += 1;
        if code == DHCP_OPT_PAD {
            continue;
        }
        if code == DHCP_OPT_END {
            break;
        }
        if i >= dhcp.len() {
            break;
        }
        let olen = dhcp[i] as usize;
        i += 1;
        if i + olen > dhcp.len() {
            break;
        }
        let val = &dhcp[i..i + olen];
        match code {
            DHCP_OPT_MSG_TYPE if olen == 1 => msg_type = Some(val[0]),
            DHCP_OPT_SERVER_ID if olen == 4 => {
                opt_server_id = Some([val[0], val[1], val[2], val[3]]);
            }
            DHCP_OPT_SUBNET_MASK if olen == 4 => {
                subnet_mask = Some([val[0], val[1], val[2], val[3]]);
            }
            DHCP_OPT_ROUTER if olen >= 4 => {
                router = Some([val[0], val[1], val[2], val[3]]);
            }
            DHCP_OPT_DNS_SERVER if olen >= 4 => {
                dns_server = Some([val[0], val[1], val[2], val[3]]);
            }
            DHCP_OPT_LEASE_TIME if olen == 4 => {
                lease_secs = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
            }
            DHCP_OPT_RENEWAL_T1 if olen == 4 => {
                t1_secs = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
            }
            DHCP_OPT_REBIND_T2 if olen == 4 => {
                t2_secs = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
            }
            _ => {}
        }
        i += olen;
    }

    let mt = msg_type?;
    let server_ip = opt_server_id
        .or_else(|| if siaddr != [0; 4] { Some(siaddr) } else { None })
        .unwrap_or(ip_src);

    if (mt == DHCP_MSG_OFFER || mt == DHCP_MSG_ACK) && !is_valid_unicast_ipv4(yiaddr) {
        return None;
    }

    Some(ParsedDhcpReply {
        msg_type: mt,
        xid,
        yiaddr,
        server_ip,
        subnet_mask,
        router,
        dns_server,
        lease_secs,
        t1_secs,
        t2_secs,
    })
}

fn reply_to_lease(rep: ParsedDhcpReply, now_ms: u64) -> DhcpLease {
    let lease_secs = rep.lease_secs;
    let t1_secs = rep.t1_secs.unwrap_or(lease_secs / 2);
    let t2_secs = rep
        .t2_secs
        .unwrap_or(((lease_secs as u64).saturating_mul(7) / 8) as u32);
    DhcpLease {
        cfg: Ipv4Config {
            ipv4: rep.yiaddr,
            netmask: rep.subnet_mask.unwrap_or([255, 255, 255, 0]),
            gateway: rep.router.unwrap_or([0, 0, 0, 0]),
            dns_server: rep.dns_server.unwrap_or([0, 0, 0, 0]),
        },
        server_ip: rep.server_ip,
        lease_secs,
        t1_secs,
        t2_secs,
        acquired_ms: now_ms,
    }
}

impl NetStack {
    fn next_dhcp_xid(&mut self, salt_ms: u64) -> u32 {
        let m = u32::from_be_bytes([self.mac[2], self.mac[3], self.mac[4], self.mac[5]]);
        let seq = self.next_ip_id as u32;
        self.next_ip_id = self.next_ip_id.wrapping_add(1);
        m ^ (salt_ms as u32).rotate_left(7) ^ seq.wrapping_mul(0x9E37_79B9)
    }

    fn send_dhcp_udp<I: NetFrameIo>(
        &mut self,
        io: &mut I,
        dst_mac: [u8; 6],
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        msg_type: u8,
        xid: u32,
        secs: u16,
        broadcast: bool,
        ciaddr: [u8; 4],
        requested_ip: Option<[u8; 4]>,
        server_id: Option<[u8; 4]>,
    ) -> Result<(), DhcpError> {
        let tx_l4 = ETH_HEADER_LEN + IPV4_MIN_HEADER_LEN;
        let dhcp_off = tx_l4 + UDP_HEADER_LEN;
        let mac = self.mac;
        let dhcp_len = encode_dhcp_request(
            msg_type,
            xid,
            secs,
            broadcast,
            mac,
            ciaddr,
            requested_ip,
            server_id,
            &mut self.tx_buf[dhcp_off..],
        )?;
        let udp_len = UDP_HEADER_LEN + dhcp_len;
        {
            let udp = &mut self.tx_buf[tx_l4..tx_l4 + udp_len];
            udp[0..2].copy_from_slice(&DHCP_CLIENT_PORT.to_be_bytes());
            udp[2..4].copy_from_slice(&DHCP_SERVER_PORT.to_be_bytes());
            udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
            udp[6..8].fill(0);
            let csum = udp_ipv4_checksum(src_ip, dst_ip, udp);
            udp[6..8].copy_from_slice(&csum.to_be_bytes());
        }
        self.send_ipv4_with_src(io, dst_mac, src_ip, dst_ip, IP_PROTO_UDP, udp_len)?;
        Ok(())
    }

    fn poll_dhcp_reply<I: NetFrameIo>(
        &mut self,
        io: &mut I,
        expected_xid: u32,
    ) -> Result<Option<ParsedDhcpReply>, DhcpError> {
        let n = match io.rx_poll_frame(&mut self.rx_buf)? {
            Some(n) => n,
            None => return Ok(None),
        };
        let frame = &self.rx_buf[..n];
        if frame.len() < ETH_HEADER_LEN + IPV4_MIN_HEADER_LEN + UDP_HEADER_LEN {
            return Ok(None);
        }
        let etype = u16::from_be_bytes([frame[12], frame[13]]);
        if etype != ETHERTYPE_IPV4 {
            return Ok(None);
        }
        let ip = &frame[ETH_HEADER_LEN..];
        if (ip[0] >> 4) != 4 {
            return Ok(None);
        }
        let ihl = ((ip[0] & 0x0F) as usize) * 4;
        if ihl < IPV4_MIN_HEADER_LEN || ihl > ip.len() {
            return Ok(None);
        }
        let total_len = u16::from_be_bytes([ip[2], ip[3]]) as usize;
        if total_len < ihl + UDP_HEADER_LEN || total_len > ip.len() {
            return Ok(None);
        }
        if internet_checksum(&ip[..ihl]) != 0 || ip[9] != IP_PROTO_UDP {
            return Ok(None);
        }
        let src_ip = [ip[12], ip[13], ip[14], ip[15]];
        let dst_ip = [ip[16], ip[17], ip[18], ip[19]];
        let udp = &ip[ihl..total_len];
        let sport = u16::from_be_bytes([udp[0], udp[1]]);
        let dport = u16::from_be_bytes([udp[2], udp[3]]);
        let ulen = u16::from_be_bytes([udp[4], udp[5]]) as usize;
        if sport != DHCP_SERVER_PORT || dport != DHCP_CLIENT_PORT {
            return Ok(None);
        }
        if ulen < UDP_HEADER_LEN + DHCP_FIXED_HEADER_LEN + 4 || ulen > udp.len() {
            return Ok(None);
        }
        if !verify_udp_ipv4_checksum(src_ip, dst_ip, &udp[..ulen]) {
            return Ok(None);
        }
        Ok(parse_dhcp_reply(
            &udp[UDP_HEADER_LEN..ulen],
            src_ip,
            expected_xid,
            self.mac,
        ))
    }

    /// 執行完整 DHCP 四步交握（Discover -> Offer -> Request -> Ack）。
    /// 成功時自動更新 `self.cfg`；失敗或逾時時保留原本 `self.cfg` 不變。
    pub fn acquire_dhcp_lease<I: NetFrameIo>(
        &mut self,
        io: &mut I,
        start_ms: u64,
        polls_per_try: usize,
        max_retries: usize,
    ) -> Result<DhcpLease, DhcpError> {
        let info = self.sync_nic(io)?;
        if !info.link_up {
            return Err(DhcpError::Net(NetStackError::LinkDown));
        }
        let retries = max_retries.max(1);
        let polls = polls_per_try.max(1);
        let xid = self.next_dhcp_xid(start_ms);

        // 1) DISCOVER -> OFFER
        let mut offer: Option<ParsedDhcpReply> = None;
        for attempt in 0..retries {
            let secs = (attempt as u16).saturating_mul(2);
            self.send_dhcp_udp(
                io,
                BROADCAST_MAC,
                [0, 0, 0, 0],
                [255, 255, 255, 255],
                DHCP_MSG_DISCOVER,
                xid,
                secs,
                true,
                [0, 0, 0, 0],
                None,
                None,
            )?;
            for _ in 0..polls {
                if let Some(rep) = self.poll_dhcp_reply(io, xid)? {
                    if rep.msg_type == DHCP_MSG_OFFER {
                        offer = Some(rep);
                        break;
                    }
                }
            }
            if offer.is_some() {
                break;
            }
        }
        let offer = offer.ok_or(DhcpError::Timeout)?;

        // 2) REQUEST -> ACK / NAK
        for attempt in 0..retries {
            let secs = (attempt as u16).saturating_mul(2);
            self.send_dhcp_udp(
                io,
                BROADCAST_MAC,
                [0, 0, 0, 0],
                [255, 255, 255, 255],
                DHCP_MSG_REQUEST,
                xid,
                secs,
                true,
                [0, 0, 0, 0],
                Some(offer.yiaddr),
                Some(offer.server_ip),
            )?;
            for _ in 0..polls {
                if let Some(rep) = self.poll_dhcp_reply(io, xid)? {
                    if rep.msg_type == DHCP_MSG_ACK {
                        let now_ms = io.query_info().map(|q| q.now_ms).unwrap_or(start_ms);
                        let lease = reply_to_lease(rep, now_ms);
                        self.set_config(lease.cfg);
                        return Ok(lease);
                    }
                    if rep.msg_type == DHCP_MSG_NAK {
                        return Err(DhcpError::Nak);
                    }
                }
            }
        }
        Err(DhcpError::Timeout)
    }

    /// 續租現有 DHCP 租約（RFC 2131 RENEWING：ciaddr 填現有 IP，優先直連 server_ip）
    pub fn renew_dhcp_lease<I: NetFrameIo>(
        &mut self,
        io: &mut I,
        current: DhcpLease,
        start_ms: u64,
        polls_per_try: usize,
        max_retries: usize,
    ) -> Result<DhcpLease, DhcpError> {
        let info = self.sync_nic(io)?;
        if !info.link_up {
            return Err(DhcpError::Net(NetStackError::LinkDown));
        }
        let retries = max_retries.max(1);
        let polls = polls_per_try.max(1);
        let xid = self.next_dhcp_xid(start_ms);
        let (dst_mac, dst_ip, broadcast) = if is_valid_unicast_ipv4(current.server_ip) {
            match self.resolve_next_hop_mac(io, current.server_ip, start_ms, polls) {
                Ok(mac) => (mac, current.server_ip, false),
                Err(_) => (BROADCAST_MAC, [255, 255, 255, 255], true),
            }
        } else {
            (BROADCAST_MAC, [255, 255, 255, 255], true)
        };

        for attempt in 0..retries {
            let secs = (attempt as u16).saturating_mul(2);
            self.send_dhcp_udp(
                io,
                dst_mac,
                current.cfg.ipv4,
                dst_ip,
                DHCP_MSG_REQUEST,
                xid,
                secs,
                broadcast,
                current.cfg.ipv4,
                None,
                None,
            )?;
            for _ in 0..polls {
                if let Some(rep) = self.poll_dhcp_reply(io, xid)? {
                    if rep.msg_type == DHCP_MSG_ACK {
                        let now_ms = io.query_info().map(|q| q.now_ms).unwrap_or(start_ms);
                        let lease = reply_to_lease(rep, now_ms);
                        self.set_config(lease.cfg);
                        return Ok(lease);
                    }
                    if rep.msg_type == DHCP_MSG_NAK {
                        return Err(DhcpError::Nak);
                    }
                }
            }
        }
        Err(DhcpError::Timeout)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::NicLinkInfo;
    use std::collections::VecDeque;

    const CLIENT_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x18, 0xC1, 0x01];
    const SERVER_MAC: [u8; 6] = [0x52, 0x55, 0xC0, 0xA8, 0x32, 0x01];

    struct MockDhcpNic {
        now_ms: u64,
        tx_packets: u64,
        rx_packets: u64,
        offered_ip: [u8; 4],
        server_ip: [u8; 4],
        reply_nak_on_request: bool,
        drop_first_discover: bool,
        discover_seen: usize,
        request_seen: usize,
        saw_ciaddr_on_renew: Option<[u8; 4]>,
        rx_q: VecDeque<std::vec::Vec<u8>>,
    }

    impl MockDhcpNic {
        fn new() -> Self {
            Self {
                now_ms: 5_000,
                tx_packets: 0,
                rx_packets: 0,
                offered_ip: [192, 168, 50, 42],
                server_ip: [192, 168, 50, 1],
                reply_nak_on_request: false,
                drop_first_discover: false,
                discover_seen: 0,
                request_seen: 0,
                saw_ciaddr_on_renew: None,
                rx_q: VecDeque::new(),
            }
        }

        fn push_reply(&mut self, dst_mac: [u8; 6], dst_ip: [u8; 4], xid: u32, msg_type: u8) {
            let mut dhcp = std::vec![0u8; 300];
            dhcp[0] = 2; // BOOTREPLY
            dhcp[1] = 1;
            dhcp[2] = 6;
            dhcp[4..8].copy_from_slice(&xid.to_be_bytes());
            if msg_type != DHCP_MSG_NAK {
                dhcp[16..20].copy_from_slice(&self.offered_ip);
            }
            dhcp[20..24].copy_from_slice(&self.server_ip);
            dhcp[28..34].copy_from_slice(&CLIENT_MAC);
            dhcp[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);
            let mut p = 240usize;
            dhcp[p..p + 3].copy_from_slice(&[DHCP_OPT_MSG_TYPE, 1, msg_type]);
            p += 3;
            dhcp[p..p + 6].copy_from_slice(&[
                DHCP_OPT_SERVER_ID,
                4,
                self.server_ip[0],
                self.server_ip[1],
                self.server_ip[2],
                self.server_ip[3],
            ]);
            p += 6;
            if msg_type != DHCP_MSG_NAK {
                dhcp[p..p + 6].copy_from_slice(&[DHCP_OPT_SUBNET_MASK, 4, 255, 255, 255, 0]);
                p += 6;
                dhcp[p..p + 6].copy_from_slice(&[DHCP_OPT_ROUTER, 4, 192, 168, 50, 1]);
                p += 6;
                dhcp[p..p + 6].copy_from_slice(&[DHCP_OPT_DNS_SERVER, 4, 1, 1, 1, 1]);
                p += 6;
                dhcp[p..p + 2].copy_from_slice(&[DHCP_OPT_LEASE_TIME, 4]);
                dhcp[p + 2..p + 6].copy_from_slice(&3600u32.to_be_bytes());
                p += 6;
            }
            dhcp[p] = DHCP_OPT_END;

            let udp_len = UDP_HEADER_LEN + dhcp.len();
            let ip_len = IPV4_MIN_HEADER_LEN + udp_len;
            let mut f = std::vec![0u8; ETH_HEADER_LEN + ip_len];
            f[0..6].copy_from_slice(&dst_mac);
            f[6..12].copy_from_slice(&SERVER_MAC);
            f[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
            let ip = &mut f[ETH_HEADER_LEN..ETH_HEADER_LEN + IPV4_MIN_HEADER_LEN];
            ip[0] = 0x45;
            ip[2..4].copy_from_slice(&(ip_len as u16).to_be_bytes());
            ip[8] = 64;
            ip[9] = IP_PROTO_UDP;
            ip[12..16].copy_from_slice(&self.server_ip);
            ip[16..20].copy_from_slice(&dst_ip);
            let c = internet_checksum(ip);
            ip[10..12].copy_from_slice(&c.to_be_bytes());

            let udp = &mut f[ETH_HEADER_LEN + IPV4_MIN_HEADER_LEN..];
            udp[0..2].copy_from_slice(&DHCP_SERVER_PORT.to_be_bytes());
            udp[2..4].copy_from_slice(&DHCP_CLIENT_PORT.to_be_bytes());
            udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
            udp[8..].copy_from_slice(&dhcp);
            let uc = udp_ipv4_checksum(self.server_ip, dst_ip, udp);
            udp[6..8].copy_from_slice(&uc.to_be_bytes());
            self.rx_q.push_back(f);
        }
    }

    impl NetFrameIo for MockDhcpNic {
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
            self.now_ms += 5;
            let etype = u16::from_be_bytes([frame[12], frame[13]]);
            if etype == crate::ETHERTYPE_ARP && frame.len() >= 42 {
                let a = &frame[14..42];
                let tpa = [a[24], a[25], a[26], a[27]];
                if u16::from_be_bytes([a[6], a[7]]) == 1 && tpa == self.server_ip {
                    let mut rep = std::vec![0u8; 42];
                    rep[0..6].copy_from_slice(&CLIENT_MAC);
                    rep[6..12].copy_from_slice(&SERVER_MAC);
                    rep[12..14].copy_from_slice(&crate::ETHERTYPE_ARP.to_be_bytes());
                    let r = &mut rep[14..42];
                    r[0..2].copy_from_slice(&1u16.to_be_bytes());
                    r[2..4].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
                    r[4] = 6;
                    r[5] = 4;
                    r[6..8].copy_from_slice(&2u16.to_be_bytes());
                    r[8..14].copy_from_slice(&SERVER_MAC);
                    r[14..18].copy_from_slice(&self.server_ip);
                    r[18..24].copy_from_slice(&CLIENT_MAC);
                    r[24..28].copy_from_slice(&a[14..18]);
                    self.rx_q.push_back(rep);
                }
                return Ok(());
            }
            if etype != ETHERTYPE_IPV4 || frame.len() < 42 + 240 {
                return Ok(());
            }
            let dhcp = &frame[42..];
            let xid = u32::from_be_bytes([dhcp[4], dhcp[5], dhcp[6], dhcp[7]]);
            let ciaddr = [dhcp[12], dhcp[13], dhcp[14], dhcp[15]];
            let mut mt = 0u8;
            let mut i = 240usize;
            while i < dhcp.len() {
                let c = dhcp[i];
                i += 1;
                if c == DHCP_OPT_PAD {
                    continue;
                }
                if c == DHCP_OPT_END || i >= dhcp.len() {
                    break;
                }
                let l = dhcp[i] as usize;
                i += 1;
                if i + l > dhcp.len() {
                    break;
                }
                if c == DHCP_OPT_MSG_TYPE && l == 1 {
                    mt = dhcp[i];
                }
                i += l;
            }
            if mt == DHCP_MSG_DISCOVER {
                self.discover_seen += 1;
                assert_eq!(u16::from_be_bytes([dhcp[10], dhcp[11]]), 0x8000);
                if self.drop_first_discover && self.discover_seen == 1 {
                    return Ok(());
                }
                self.push_reply(BROADCAST_MAC, [255, 255, 255, 255], xid, DHCP_MSG_OFFER);
            } else if mt == DHCP_MSG_REQUEST {
                self.request_seen += 1;
                if ciaddr != [0; 4] {
                    self.saw_ciaddr_on_renew = Some(ciaddr);
                    self.push_reply(CLIENT_MAC, ciaddr, xid, DHCP_MSG_ACK);
                } else if self.reply_nak_on_request {
                    self.push_reply(BROADCAST_MAC, [255, 255, 255, 255], xid, DHCP_MSG_NAK);
                } else {
                    self.push_reply(BROADCAST_MAC, [255, 255, 255, 255], xid, DHCP_MSG_ACK);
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
    fn verify_step18c1_dhcp_dora_retry_and_renew() {
        let mut nic = MockDhcpNic::new();
        nic.drop_first_discover = true;
        let mut stack = NetStack::new(Ipv4Config::qemu_slirp());

        let lease = stack
            .acquire_dhcp_lease(&mut nic, 5_000, 16, 3)
            .expect("DHCP DORA with retry");
        assert_eq!(nic.discover_seen, 2);
        assert_eq!(nic.request_seen, 1);
        assert_eq!(lease.cfg.ipv4, [192, 168, 50, 42]);
        assert_eq!(lease.cfg.netmask, [255, 255, 255, 0]);
        assert_eq!(lease.cfg.gateway, [192, 168, 50, 1]);
        assert_eq!(lease.cfg.dns_server, [1, 1, 1, 1]);
        assert_eq!(lease.lease_secs, 3600);
        assert_eq!(lease.t1_secs, 1800);
        assert_eq!(lease.t2_secs, 3150);
        assert_eq!(stack.config(), lease.cfg);
        assert!(!lease.needs_renew(lease.acquired_ms + 1_799_999));
        assert!(lease.needs_renew(lease.acquired_ms + 1_800_000));

        let renewed = stack
            .renew_dhcp_lease(&mut nic, lease, lease.acquired_ms + 1_800_000, 16, 2)
            .expect("DHCP renew");
        assert_eq!(nic.saw_ciaddr_on_renew, Some([192, 168, 50, 42]));
        assert_eq!(renewed.cfg.ipv4, [192, 168, 50, 42]);
    }

    #[test]
    fn verify_step18c1_dhcp_nak_preserves_existing_ipv4_config() {
        let mut nic = MockDhcpNic::new();
        nic.reply_nak_on_request = true;
        let orig = Ipv4Config::qemu_slirp();
        let mut stack = NetStack::new(orig);

        let err = stack
            .acquire_dhcp_lease(&mut nic, 5_000, 16, 2)
            .expect_err("DHCP NAK must fail cleanly");
        assert_eq!(err, DhcpError::Nak);
        assert_eq!(stack.config(), orig, "fallback config must remain untouched");
    }
}
