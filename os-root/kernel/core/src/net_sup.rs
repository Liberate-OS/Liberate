// kernel/core/src/net_sup.rs
// 階段 18B-3：User-Space `netd` 系統服務監督器、受控 NIC IPC 與零洩漏崩潰自癒引擎（100% 零 unsafe）

extern crate alloc;

use alloc::vec::Vec;
use core::marker::PhantomData;

use abi::ipc_proto::{
    NetNicOp, NetNicShmHeader, NetRpcHeader, NetRpcOp, TargetCpuArch, NET_RPC_ERR_ARP_UNRESOLVED,
    NET_RPC_ERR_ALREADY_CONN, NET_RPC_ERR_BAD_PROTOCOL, NET_RPC_ERR_BUF_TOO_SMALL,
    NET_RPC_ERR_CONN_REFUSED, NET_RPC_ERR_CONN_RESET, NET_RPC_ERR_DHCP_NAK,
    NET_RPC_ERR_DNS_FAILED, NET_RPC_ERR_HTTP_BAD_RESP, NET_RPC_ERR_IN_PROGRESS,
    NET_RPC_ERR_INVALID_ARG, NET_RPC_ERR_INVALID_STATE, NET_RPC_ERR_LINK_DOWN,
    NET_RPC_ERR_NO_FREE_SOCKET, NET_RPC_ERR_NO_NIC, NET_RPC_ERR_PERM_DENIED,
    NET_RPC_ERR_TIMEOUT, NET_RPC_ERR_TLS_CERT_VERIFY, NET_RPC_ERR_TLS_FAILED,
    NET_RPC_ERR_TX_FAILED, NET_RPC_ERR_WOULD_BLOCK, NET_RPC_FLAG_HTTP_TLS,
    NET_RPC_FLAG_NONBLOCK, NET_RPC_OK, NET_TCP_POLL_CLOSED, NET_TCP_POLL_CONNECTED,
    NET_TCP_POLL_CONNECTING, NET_TCP_POLL_EOF, NET_TCP_POLL_READABLE, NET_TCP_POLL_WRITABLE,
    USER_NET_MAX_TCP_SOCKETS, USER_NET_NIC_HEADER_BYTES, USER_NET_NIC_MAX_FRAME,
    USER_NET_NIC_SHM_PAGES, USER_NET_NIC_SHM_SIZE, USER_NET_NIC_SHM_VADDR,
    USER_NET_RPC_HEADER_BYTES, USER_NET_RPC_MAX_DATA, USER_NET_RPC_SHM_PAGES,
    USER_NET_RPC_SHM_SIZE, USER_NET_RPC_SHM_VADDR,
};
use abi::TrapReason;
use kernel_hal::{ArchHal, PhysAddr, UserRunOutcome};
use services_vfs_server::pkg::{parse_and_verify_lbp, LBP_ARCH_ANY};

use crate::service_sup::{
    alloc_zeroed_frame, read_shm_bytes, reclaim_headless_service_process,
    spawn_headless_service_and_drive_to_ready, step_headless_service_once, write_shm_bytes,
    HeadlessShmLayout, ServiceCrashRecoveryReport, ServiceFaultInfo, ServiceProcessInstance,
    ServiceTrapEvent,
};
use crate::cspace::{CSpace, CapHandle, CapRights, NetProtoMask};
use crate::linux_abi::SandboxNetBackend;
use crate::syscall::E_BADCAP;
use crate::virtio_bus::{live_net_info, live_net_poll_rx_frame, live_net_send_frame};
use crate::vmm::FrameAllocator;

const MAX_NIC_CALLS_PER_RPC: usize = 65_536;
const MAX_NET_PREEMPTS_WITHOUT_PROGRESS: u32 = 32;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum NetServiceError {
    NotRunning,
    BadProtocol,
    NoNic,
    LinkDown,
    Timeout,
    InvalidArg,
    TxFailed,
    BufferTooSmall,
    ArpUnresolved,
    DnsFailed,
    DhcpNak,
    ConnectionRefused,
    ConnectionReset,
    InvalidState,
    HttpBadResponse,
    WouldBlock,
    InProgress,
    NoFreeSocket,
    PermissionDenied,
    AlreadyConnected,
    TlsFailed,
    TlsCertVerifyFailed,
    ServiceFault(&'static str),
}

fn rpc_status_to_net_err(status: i32) -> NetServiceError {
    match status {
        NET_RPC_ERR_NO_NIC => NetServiceError::NoNic,
        NET_RPC_ERR_LINK_DOWN => NetServiceError::LinkDown,
        NET_RPC_ERR_TIMEOUT => NetServiceError::Timeout,
        NET_RPC_ERR_INVALID_ARG => NetServiceError::InvalidArg,
        NET_RPC_ERR_TX_FAILED => NetServiceError::TxFailed,
        NET_RPC_ERR_BUF_TOO_SMALL => NetServiceError::BufferTooSmall,
        NET_RPC_ERR_ARP_UNRESOLVED => NetServiceError::ArpUnresolved,
        NET_RPC_ERR_DNS_FAILED => NetServiceError::DnsFailed,
        NET_RPC_ERR_DHCP_NAK => NetServiceError::DhcpNak,
        NET_RPC_ERR_CONN_REFUSED => NetServiceError::ConnectionRefused,
        NET_RPC_ERR_CONN_RESET => NetServiceError::ConnectionReset,
        NET_RPC_ERR_INVALID_STATE => NetServiceError::InvalidState,
        NET_RPC_ERR_HTTP_BAD_RESP => NetServiceError::HttpBadResponse,
        NET_RPC_ERR_WOULD_BLOCK => NetServiceError::WouldBlock,
        NET_RPC_ERR_IN_PROGRESS => NetServiceError::InProgress,
        NET_RPC_ERR_NO_FREE_SOCKET => NetServiceError::NoFreeSocket,
        NET_RPC_ERR_PERM_DENIED => NetServiceError::PermissionDenied,
        NET_RPC_ERR_ALREADY_CONN => NetServiceError::AlreadyConnected,
        NET_RPC_ERR_TLS_FAILED => NetServiceError::TlsFailed,
        NET_RPC_ERR_TLS_CERT_VERIFY => NetServiceError::TlsCertVerifyFailed,
        _ => NetServiceError::BadProtocol,
    }
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct NicBackendInfo {
    pub mac: [u8; 6],
    pub link_up: bool,
    pub now_ms: u64,
    pub tx_packets: u64,
    pub rx_packets: u64,
}

/// 受控底層網卡訊框後端（實機接 `VirtIO-Net`，單元測試接虛擬 SLIRP 網關）
pub trait NetNicBackend {
    fn query_info(&mut self) -> Result<NicBackendInfo, i32>;
    fn tx_frame(&mut self, frame: &[u8]) -> Result<(), i32>;
    fn rx_poll_frame(&mut self, dst: &mut [u8]) -> Result<Option<usize>, i32>;
}

/// 實機 VirtIO-Net 後端橋接（直連 `crate::virtio_bus::live_net_*`）
pub struct LiveVirtioNetBackend<H: ArchHal> {
    now_ms: u64,
    _hal: PhantomData<H>,
}

impl<H: ArchHal> LiveVirtioNetBackend<H> {
    pub const fn new(now_ms: u64) -> Self {
        Self {
            now_ms,
            _hal: PhantomData,
        }
    }

    pub const fn now_ms(&self) -> u64 {
        self.now_ms
    }

    pub fn advance_ms(&mut self, delta_ms: u64) {
        self.now_ms = self.now_ms.saturating_add(delta_ms);
    }
}

impl<H: ArchHal> NetNicBackend for LiveVirtioNetBackend<H> {
    fn query_info(&mut self) -> Result<NicBackendInfo, i32> {
        let Some((mac, link_up, stats)) = live_net_info() else {
            return Err(NET_RPC_ERR_NO_NIC);
        };
        Ok(NicBackendInfo {
            mac,
            link_up,
            now_ms: self.now_ms,
            tx_packets: stats.tx_packets,
            rx_packets: stats.rx_packets,
        })
    }

    fn tx_frame(&mut self, frame: &[u8]) -> Result<(), i32> {
        live_net_send_frame::<H>(frame).map_err(|e| match e {
            services_drv_virtio_net::NetError::NotInitialized => NET_RPC_ERR_NO_NIC,
            services_drv_virtio_net::NetError::FrameTooShort
            | services_drv_virtio_net::NetError::FrameTooLarge => NET_RPC_ERR_INVALID_ARG,
            services_drv_virtio_net::NetError::Timeout => NET_RPC_ERR_TIMEOUT,
            _ => NET_RPC_ERR_TX_FAILED,
        })
    }

    fn rx_poll_frame(&mut self, dst: &mut [u8]) -> Result<Option<usize>, i32> {
        self.now_ms = self.now_ms.saturating_add(1);
        let res = live_net_poll_rx_frame::<H>(dst).map_err(|e| match e {
            services_drv_virtio_net::NetError::NotInitialized => NET_RPC_ERR_NO_NIC,
            services_drv_virtio_net::NetError::BufferTooSmall => NET_RPC_ERR_BUF_TOO_SMALL,
            _ => NET_RPC_ERR_TX_FAILED,
        })?;
        if res.is_none() {
            // 實機 QEMU TCG / SLIRP 轉送封包時給予短暫退避，避免緊湊輪詢過早逾時
            for _ in 0..2048 {
                core::hint::spin_loop();
            }
        }
        Ok(res)
    }
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct NetServiceStatus {
    pub nic_online: bool,
    pub link_up: bool,
    pub mac: [u8; 6],
    pub ipv4: [u8; 4],
    pub netmask: [u8; 4],
    pub gateway: [u8; 4],
    pub dns_server: [u8; 4],
    pub arp_entries: u16,
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub handled_requests: u32,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NetPingOutcome {
    pub dst_ipv4: [u8; 4],
    pub seq: u16,
    pub ttl: u8,
    pub rtt_ms: u32,
    pub payload_len: u32,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NetUdpOutcome {
    pub src_ipv4: [u8; 4],
    pub src_port: u16,
    pub rtt_ms: u32,
    pub data_len: usize,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NetDnsOutcome {
    pub resolved_ipv4: [u8; 4],
    pub rtt_ms: u32,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NetDhcpLease {
    pub ipv4: [u8; 4],
    pub netmask: [u8; 4],
    pub gateway: [u8; 4],
    pub dns_server: [u8; 4],
    pub server_ip: [u8; 4],
    pub lease_secs: u32,
    pub t1_secs: u32,
    pub t2_secs: u32,
    pub rtt_ms: u32,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NetTcpConn {
    pub handle: u32,
    pub local_port: u16,
    pub remote_ip: [u8; 4],
    pub remote_port: u16,
    pub daemon_pid: u32,
    pub owner_pid: u32,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NetTcpConnectOutcome {
    pub conn: NetTcpConn,
    pub connected: bool,
    pub poll_flags: u16,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum NetHttpMethod {
    Get,
    Put,
    Post,
    Options,
    Propfind,
}

impl NetHttpMethod {
    pub const fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::Get => b"GET",
            Self::Put => b"PUT",
            Self::Post => b"POST",
            Self::Options => b"OPTIONS",
            Self::Propfind => b"PROPFIND",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetHttpStreamOutcome {
    pub status_code: u16,
    pub server_ip: [u8; 4],
    pub port: u16,
    pub chunked: bool,
    pub tls: bool,
    pub peer_cert_sha256: Option<[u8; 32]>,
    pub body: alloc::vec::Vec<u8>,
    pub blake3_digest: [u8; 32],
    pub rtt_ms: u32,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NetTcpPollStatus {
    pub flags: u16,
    pub buffered_bytes: usize,
    pub connected: bool,
    pub connecting: bool,
    pub readable: bool,
    pub writable: bool,
    pub eof: bool,
    pub closed: bool,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NetTcpRecvOutcome {
    pub data_len: usize,
    pub eof: bool,
    pub rtt_ms: u32,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NetHttpOutcome {
    pub status_code: u16,
    pub server_ip: [u8; 4],
    pub port: u16,
    pub body_len: usize,
    pub total_body_seen: usize,
    pub truncated: bool,
    pub chunked: bool,
    pub tls: bool,
    pub rtt_ms: u32,
}

impl HeadlessShmLayout {
    pub const fn netd() -> Self {
        Self {
            rpc_vaddr: USER_NET_RPC_SHM_VADDR,
            rpc_size: USER_NET_RPC_SHM_SIZE,
            io_vaddr: USER_NET_NIC_SHM_VADDR,
            io_size: USER_NET_NIC_SHM_SIZE,
            rpc_ep_id: 3,
            io_ep_id: 4,
            vmo_id_base: 0x9000,
        }
    }
}


/// L3/L4 狀態防火牆入站預設策略
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FirewallInboundPolicy {
    /// 預設：允許已建立／關聯之回程流量及明確開放之入站埠規則，封鎖其餘陌生入站連線
    AllowEstablished = 0,
    /// 嚴格封鎖：封鎖一切外部主動發起之入站連線（忽略入站開放埠規則，僅放行本機發起之回程封包）
    StrictBlockAllInbound = 1,
    /// 寬鬆診斷：除明確封鎖外放行入站流量
    AllowAll = 2,
}

impl FirewallInboundPolicy {
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::StrictBlockAllInbound,
            2 => Self::AllowAll,
            _ => Self::AllowEstablished,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FirewallVerdict {
    Allow,
    Drop,
}

/// L4 入站埠號／系統服務規則項目
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FirewallPortRule {
    pub proto: u8, // 6 = TCP, 17 = UDP
    pub port: u16,
    pub allow_inbound: bool,
    pub label: &'static str,
}

#[derive(Copy, Clone, Debug)]
struct ConnTrackEntry {
    active: bool,
    proto: u8,
    local_port: u16,
    remote_ip: [u8; 4],
    remote_port: u16,
    last_seq: u64,
}

impl ConnTrackEntry {
    const EMPTY: Self = Self {
        active: false,
        proto: 0,
        local_port: 0,
        remote_ip: [0; 4],
        remote_port: 0,
        last_seq: 0,
    };
}

/// 供桌面設定「進階網絡」即時顯示之狀態防火牆遙測快照
#[allow(dead_code)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FirewallTelemetrySnapshot {
    pub enabled: bool,
    pub stealth_mode: bool,
    pub inbound_policy: u8,
    pub port_rule_mask: u8,
    pub active_flows: u16,
    pub rx_allowed_packets: u64,
    pub tx_allowed_packets: u64,
    pub rx_dropped_packets: u64,
    pub tx_dropped_packets: u64,
    pub stealth_probes_dropped: u64,
    pub stateful_hits: u64,
    pub rule_hits: u64,
}

pub const FIREWALL_CONNTRACK_CAPACITY: usize = 32;
pub const FIREWALL_PORT_RULE_COUNT: usize = 4;

/// 微核心網路監督器內建之 L3/L4 狀態封包檢測（SPI）防火牆
pub struct L3L4StatefulFirewall {
    pub enabled: bool,
    pub stealth_mode: bool,
    pub inbound_policy: FirewallInboundPolicy,
    pub port_rules: [FirewallPortRule; FIREWALL_PORT_RULE_COUNT],
    conntrack: [ConnTrackEntry; FIREWALL_CONNTRACK_CAPACITY],
    seq_clock: u64,
    pub rx_allowed_packets: u64,
    pub tx_allowed_packets: u64,
    pub rx_dropped_packets: u64,
    pub tx_dropped_packets: u64,
    pub stealth_probes_dropped: u64,
    pub stateful_hits: u64,
    pub rule_hits: u64,
}

#[allow(dead_code)]
impl L3L4StatefulFirewall {
    pub const fn new() -> Self {
        Self {
            enabled: true,
            stealth_mode: true,
            inbound_policy: FirewallInboundPolicy::AllowEstablished,
            port_rules: [
                FirewallPortRule {
                    proto: 6,
                    port: 22,
                    allow_inbound: false,
                    label: "SSH Remote Admin (TCP 22)",
                },
                FirewallPortRule {
                    proto: 17,
                    port: 5353,
                    allow_inbound: true,
                    label: "mDNS / Bonjour Discovery (UDP 5353)",
                },
                FirewallPortRule {
                    proto: 6,
                    port: 631,
                    allow_inbound: false,
                    label: "IPP Print Spooler (TCP 631)",
                },
                FirewallPortRule {
                    proto: 6,
                    port: 8443,
                    allow_inbound: false,
                    label: "Liberate Local Sync (TCP 8443)",
                },
            ],
            conntrack: [ConnTrackEntry::EMPTY; FIREWALL_CONNTRACK_CAPACITY],
            seq_clock: 1,
            rx_allowed_packets: 0,
            tx_allowed_packets: 0,
            rx_dropped_packets: 0,
            tx_dropped_packets: 0,
            stealth_probes_dropped: 0,
            stateful_hits: 0,
            rule_hits: 0,
        }
    }

    pub fn port_rule_mask(&self) -> u8 {
        let mut m = 0u8;
        for (i, r) in self.port_rules.iter().enumerate() {
            if r.allow_inbound {
                m |= 1u8 << i;
            }
        }
        m
    }

    pub fn toggle_port_rule(&mut self, idx: usize) {
        if idx < FIREWALL_PORT_RULE_COUNT {
            self.port_rules[idx].allow_inbound = !self.port_rules[idx].allow_inbound;
        }
    }

    pub fn set_port_rule(&mut self, idx: usize, allow: bool) {
        if idx < FIREWALL_PORT_RULE_COUNT {
            self.port_rules[idx].allow_inbound = allow;
        }
    }

    pub fn active_flow_count(&self) -> u16 {
        let mut n = 0u16;
        for e in &self.conntrack {
            if e.active {
                n += 1;
            }
        }
        n
    }

    pub fn reset_counters(&mut self) {
        self.rx_allowed_packets = 0;
        self.tx_allowed_packets = 0;
        self.rx_dropped_packets = 0;
        self.tx_dropped_packets = 0;
        self.stealth_probes_dropped = 0;
        self.stateful_hits = 0;
        self.rule_hits = 0;
    }

    pub fn clear_conntrack(&mut self) {
        self.conntrack = [ConnTrackEntry::EMPTY; FIREWALL_CONNTRACK_CAPACITY];
    }

    pub fn snapshot(&self) -> FirewallTelemetrySnapshot {
        FirewallTelemetrySnapshot {
            enabled: self.enabled,
            stealth_mode: self.stealth_mode,
            inbound_policy: self.inbound_policy as u8,
            port_rule_mask: self.port_rule_mask(),
            active_flows: self.active_flow_count(),
            rx_allowed_packets: self.rx_allowed_packets,
            tx_allowed_packets: self.tx_allowed_packets,
            rx_dropped_packets: self.rx_dropped_packets,
            tx_dropped_packets: self.tx_dropped_packets,
            stealth_probes_dropped: self.stealth_probes_dropped,
            stateful_hits: self.stateful_hits,
            rule_hits: self.rule_hits,
        }
    }

    fn record_outbound_flow(&mut self, proto: u8, local_port: u16, remote_ip: [u8; 4], remote_port: u16) {
        self.seq_clock = self.seq_clock.wrapping_add(1);
        let seq = self.seq_clock;

        for e in &mut self.conntrack {
            if e.active
                && e.proto == proto
                && e.local_port == local_port
                && e.remote_ip == remote_ip
                && e.remote_port == remote_port
            {
                e.last_seq = seq;
                return;
            }
        }

        let mut victim = 0usize;
        let mut oldest = u64::MAX;
        for (i, e) in self.conntrack.iter().enumerate() {
            if !e.active {
                victim = i;
                break;
            }
            if e.last_seq < oldest {
                oldest = e.last_seq;
                victim = i;
            }
        }
        self.conntrack[victim] = ConnTrackEntry {
            active: true,
            proto,
            local_port,
            remote_ip,
            remote_port,
            last_seq: seq,
        };
    }

    fn match_inbound_flow(&mut self, proto: u8, dst_port: u16, src_ip: [u8; 4], src_port: u16) -> bool {
        self.seq_clock = self.seq_clock.wrapping_add(1);
        let seq = self.seq_clock;
        for e in &mut self.conntrack {
            if !e.active || e.proto != proto {
                continue;
            }
            let ip_ok = e.remote_ip == src_ip
                || e.remote_ip == [255, 255, 255, 255]
                || (e.remote_ip[0] >= 224 && e.remote_ip[0] <= 239);
            if !ip_ok {
                continue;
            }
            if proto == 1 {
                if e.local_port == dst_port || dst_port == 0 || e.local_port == 0 {
                    e.last_seq = seq;
                    return true;
                }
            } else if e.local_port == dst_port && (e.remote_port == src_port || e.remote_port == 0) {
                e.last_seq = seq;
                return true;
            }
        }
        false
    }

    fn has_any_flow_with_peer(&self, peer_ip: [u8; 4]) -> bool {
        self.conntrack
            .iter()
            .any(|e| e.active && e.remote_ip == peer_ip)
    }

    /// 檢查並記錄出站 Ethernet 訊框（自動建立／續期狀態連線追蹤表項目）
    pub fn on_outbound_ethernet_frame(&mut self, frame: &[u8]) -> FirewallVerdict {
        if frame.len() < 14 {
            self.tx_dropped_packets = self.tx_dropped_packets.saturating_add(1);
            return FirewallVerdict::Drop;
        }
        if !self.enabled {
            self.tx_allowed_packets = self.tx_allowed_packets.saturating_add(1);
            return FirewallVerdict::Allow;
        }
        let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
        if ethertype == 0x0800 && frame.len() >= 34 {
            let ip = &frame[14..];
            let ver = ip[0] >> 4;
            let ihl = ((ip[0] & 0x0F) as usize) * 4;
            if ver == 4 && ihl >= 20 && ip.len() >= ihl {
                let proto = ip[9];
                let dst_ip = [ip[16], ip[17], ip[18], ip[19]];
                let l4 = &ip[ihl..];
                match proto {
                    1 if l4.len() >= 8 && l4[0] == 8 => {
                        let icmp_id = u16::from_be_bytes([l4[4], l4[5]]);
                        self.record_outbound_flow(1, icmp_id, dst_ip, 0);
                    }
                    6 | 17 if l4.len() >= 4 => {
                        let src_port = u16::from_be_bytes([l4[0], l4[1]]);
                        let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
                        self.record_outbound_flow(proto, src_port, dst_ip, dst_port);
                    }
                    _ => {}
                }
            }
        }
        self.tx_allowed_packets = self.tx_allowed_packets.saturating_add(1);
        FirewallVerdict::Allow
    }

    /// 檢查入站 Ethernet 訊框：執行 L3/L4 狀態檢測、Stealth 隱身丟棄與埠號規則過濾
    pub fn inspect_inbound_ethernet_frame(&mut self, frame: &[u8]) -> FirewallVerdict {
        if frame.len() < 14 {
            self.rx_dropped_packets = self.rx_dropped_packets.saturating_add(1);
            return FirewallVerdict::Drop;
        }
        if !self.enabled {
            self.rx_allowed_packets = self.rx_allowed_packets.saturating_add(1);
            return FirewallVerdict::Allow;
        }
        let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
        match ethertype {
            0x0806 => {
                self.rx_allowed_packets = self.rx_allowed_packets.saturating_add(1);
                FirewallVerdict::Allow
            }
            0x0800 => {
                let ip = &frame[14..];
                if ip.len() < 20 {
                    self.rx_dropped_packets = self.rx_dropped_packets.saturating_add(1);
                    return FirewallVerdict::Drop;
                }
                let ver = ip[0] >> 4;
                let ihl = ((ip[0] & 0x0F) as usize) * 4;
                if ver != 4 || ihl < 20 || ip.len() < ihl {
                    self.rx_dropped_packets = self.rx_dropped_packets.saturating_add(1);
                    return FirewallVerdict::Drop;
                }
                let proto = ip[9];
                let src_ip = [ip[12], ip[13], ip[14], ip[15]];
                let frag_off = u16::from_be_bytes([ip[6], ip[7]]) & 0x1FFF;
                if frag_off != 0 {
                    return if self.has_any_flow_with_peer(src_ip)
                        || self.inbound_policy == FirewallInboundPolicy::AllowAll
                    {
                        self.stateful_hits = self.stateful_hits.saturating_add(1);
                        self.rx_allowed_packets = self.rx_allowed_packets.saturating_add(1);
                        FirewallVerdict::Allow
                    } else {
                        self.rx_dropped_packets = self.rx_dropped_packets.saturating_add(1);
                        FirewallVerdict::Drop
                    };
                }

                let l4 = &ip[ihl..];
                match proto {
                    1 => {
                        if l4.len() < 4 {
                            self.rx_dropped_packets = self.rx_dropped_packets.saturating_add(1);
                            return FirewallVerdict::Drop;
                        }
                        let icmp_type = l4[0];
                        let icmp_id = if l4.len() >= 8 {
                            u16::from_be_bytes([l4[4], l4[5]])
                        } else {
                            0
                        };
                        match icmp_type {
                            0 => {
                                if self.match_inbound_flow(1, icmp_id, src_ip, 0)
                                    || self.inbound_policy == FirewallInboundPolicy::AllowAll
                                {
                                    self.stateful_hits = self.stateful_hits.saturating_add(1);
                                    self.rx_allowed_packets = self.rx_allowed_packets.saturating_add(1);
                                    FirewallVerdict::Allow
                                } else {
                                    self.rx_dropped_packets = self.rx_dropped_packets.saturating_add(1);
                                    FirewallVerdict::Drop
                                }
                            }
                            8 => {
                                if self.stealth_mode {
                                    self.stealth_probes_dropped =
                                        self.stealth_probes_dropped.saturating_add(1);
                                    self.rx_dropped_packets = self.rx_dropped_packets.saturating_add(1);
                                    FirewallVerdict::Drop
                                } else if self.inbound_policy
                                    == FirewallInboundPolicy::StrictBlockAllInbound
                                {
                                    self.rx_dropped_packets = self.rx_dropped_packets.saturating_add(1);
                                    FirewallVerdict::Drop
                                } else {
                                    self.rx_allowed_packets = self.rx_allowed_packets.saturating_add(1);
                                    FirewallVerdict::Allow
                                }
                            }
                            3 | 11 if self.has_any_flow_with_peer(src_ip) => {
                                self.stateful_hits = self.stateful_hits.saturating_add(1);
                                self.rx_allowed_packets = self.rx_allowed_packets.saturating_add(1);
                                FirewallVerdict::Allow
                            }
                            _ if self.inbound_policy == FirewallInboundPolicy::AllowAll => {
                                self.rx_allowed_packets = self.rx_allowed_packets.saturating_add(1);
                                FirewallVerdict::Allow
                            }
                            _ => {
                                self.rx_dropped_packets = self.rx_dropped_packets.saturating_add(1);
                                FirewallVerdict::Drop
                            }
                        }
                    }
                    6 | 17 => {
                        if l4.len() < 4 {
                            self.rx_dropped_packets = self.rx_dropped_packets.saturating_add(1);
                            return FirewallVerdict::Drop;
                        }
                        let src_port = u16::from_be_bytes([l4[0], l4[1]]);
                        let dst_port = u16::from_be_bytes([l4[2], l4[3]]);

                        if proto == 17 && src_port == 67 && dst_port == 68 {
                            self.rx_allowed_packets = self.rx_allowed_packets.saturating_add(1);
                            return FirewallVerdict::Allow;
                        }

                        let is_unsolicited_tcp_syn =
                            proto == 6 && l4.len() >= 14 && (l4[13] & 0x12) == 0x02;

                        if !is_unsolicited_tcp_syn
                            && self.match_inbound_flow(proto, dst_port, src_ip, src_port)
                        {
                            self.stateful_hits = self.stateful_hits.saturating_add(1);
                            self.rx_allowed_packets = self.rx_allowed_packets.saturating_add(1);
                            return FirewallVerdict::Allow;
                        }

                        if self.inbound_policy == FirewallInboundPolicy::StrictBlockAllInbound {
                            if self.stealth_mode {
                                self.stealth_probes_dropped =
                                    self.stealth_probes_dropped.saturating_add(1);
                            }
                            self.rx_dropped_packets = self.rx_dropped_packets.saturating_add(1);
                            return FirewallVerdict::Drop;
                        }

                        for r in &self.port_rules {
                            if r.proto == proto && r.port == dst_port {
                                self.rule_hits = self.rule_hits.saturating_add(1);
                                if r.allow_inbound {
                                    self.rx_allowed_packets =
                                        self.rx_allowed_packets.saturating_add(1);
                                    return FirewallVerdict::Allow;
                                } else {
                                    if self.stealth_mode {
                                        self.stealth_probes_dropped =
                                            self.stealth_probes_dropped.saturating_add(1);
                                    }
                                    self.rx_dropped_packets =
                                        self.rx_dropped_packets.saturating_add(1);
                                    return FirewallVerdict::Drop;
                                }
                            }
                        }

                        if self.inbound_policy == FirewallInboundPolicy::AllowAll {
                            self.rx_allowed_packets = self.rx_allowed_packets.saturating_add(1);
                            FirewallVerdict::Allow
                        } else {
                            if self.stealth_mode {
                                self.stealth_probes_dropped =
                                    self.stealth_probes_dropped.saturating_add(1);
                            }
                            self.rx_dropped_packets = self.rx_dropped_packets.saturating_add(1);
                            FirewallVerdict::Drop
                        }
                    }
                    _ => {
                        if self.inbound_policy == FirewallInboundPolicy::AllowAll {
                            self.rx_allowed_packets = self.rx_allowed_packets.saturating_add(1);
                            FirewallVerdict::Allow
                        } else {
                            self.rx_dropped_packets = self.rx_dropped_packets.saturating_add(1);
                            FirewallVerdict::Drop
                        }
                    }
                }
            }
            0x86DD => {
                let ip6 = &frame[14..];
                if ip6.len() < 40 || (ip6[0] >> 4) != 6 {
                    self.rx_dropped_packets = self.rx_dropped_packets.saturating_add(1);
                    return FirewallVerdict::Drop;
                }
                let next_hdr = ip6[6];
                let l4 = &ip6[40..];
                if next_hdr == 58 && !l4.is_empty() {
                    let icmp6_type = l4[0];
                    if (133..=136).contains(&icmp6_type) || icmp6_type == 129 {
                        self.rx_allowed_packets = self.rx_allowed_packets.saturating_add(1);
                        return FirewallVerdict::Allow;
                    }
                    if icmp6_type == 128 && self.stealth_mode {
                        self.stealth_probes_dropped =
                            self.stealth_probes_dropped.saturating_add(1);
                        self.rx_dropped_packets = self.rx_dropped_packets.saturating_add(1);
                        return FirewallVerdict::Drop;
                    }
                }
                if self.inbound_policy == FirewallInboundPolicy::AllowAll {
                    self.rx_allowed_packets = self.rx_allowed_packets.saturating_add(1);
                    FirewallVerdict::Allow
                } else {
                    if self.stealth_mode {
                        self.stealth_probes_dropped =
                            self.stealth_probes_dropped.saturating_add(1);
                    }
                    self.rx_dropped_packets = self.rx_dropped_packets.saturating_add(1);
                    FirewallVerdict::Drop
                }
            }
            _ => {
                self.rx_allowed_packets = self.rx_allowed_packets.saturating_add(1);
                FirewallVerdict::Allow
            }
        }
    }
}

/// User-Space `netd` 系統服務監督器與高階網路 RPC 代理
pub struct NetServiceSupervisor {
    proc: Option<ServiceProcessInstance>,
    elf_image: Vec<u8>,
    rpc_shm_frames: [PhysAddr; USER_NET_RPC_SHM_PAGES],
    nic_shm_frames: [PhysAddr; USER_NET_NIC_SHM_PAGES],
    shm_allocated: bool,
    next_pid: u32,
    next_req_seq: u32,
    crash_count: u32,
    restart_count: u32,
    total_reclaimed_frames: usize,
    last_crash: Option<ServiceCrashRecoveryReport>,
    cached_status: NetServiceStatus,
    cached_dhcp_lease: Option<NetDhcpLease>,
    active_tcp_conns: alloc::vec::Vec<Option<NetTcpConn>>,
    last_bg_poll_ms: u64,
    nic_admin_enabled: bool,
    ipv6_dual_stack: bool,
    http_proxy_enabled: bool,
    dns_override: Option<[u8; 4]>,
    live_initial_probed: bool,
    pub vpn_wg: crate::vpn_wg::VpnWgSubsystem,
    pub firewall: L3L4StatefulFirewall,
}

impl Default for NetServiceSupervisor {
    fn default() -> Self {
        Self::new()
    }
}

impl NetServiceSupervisor {
    pub const fn new() -> Self {
        Self {
            proc: None,
            elf_image: Vec::new(),
            rpc_shm_frames: [0; USER_NET_RPC_SHM_PAGES],
            nic_shm_frames: [0; USER_NET_NIC_SHM_PAGES],
            shm_allocated: false,
            next_pid: 1,
            next_req_seq: 1,
            crash_count: 0,
            restart_count: 0,
            total_reclaimed_frames: 0,
            last_crash: None,
            cached_status: NetServiceStatus {
                nic_online: false,
                link_up: false,
                mac: [0; 6],
                ipv4: Self::DEFAULT_FALLBACK_IPV4,
                netmask: Self::DEFAULT_FALLBACK_NETMASK,
                gateway: Self::DEFAULT_FALLBACK_GATEWAY,
                dns_server: Self::DEFAULT_FALLBACK_DNS,
                arp_entries: 0,
                tx_packets: 0,
                rx_packets: 0,
                handled_requests: 0,
            },
            cached_dhcp_lease: None,
            active_tcp_conns: alloc::vec::Vec::new(),
            last_bg_poll_ms: 0,
            nic_admin_enabled: true,
            ipv6_dual_stack: true,
            http_proxy_enabled: false,
            dns_override: None,
            live_initial_probed: false,
            vpn_wg: crate::vpn_wg::VpnWgSubsystem::new(),
            firewall: L3L4StatefulFirewall::new(),
        }
    }

    pub const DEFAULT_FALLBACK_IPV4: [u8; 4] = [10, 0, 2, 15];
    pub const DEFAULT_FALLBACK_NETMASK: [u8; 4] = [255, 255, 255, 0];
    pub const DEFAULT_FALLBACK_GATEWAY: [u8; 4] = [10, 0, 2, 2];
    pub const DEFAULT_FALLBACK_DNS: [u8; 4] = [10, 0, 2, 3];

    pub const fn is_online(&self) -> bool {
        self.proc.is_some()
    }

    pub fn active_pid(&self) -> Option<u32> {
        self.proc.as_ref().map(|p| p.pid)
    }

    pub fn active_guest_arch(&self) -> Option<TargetCpuArch> {
        self.proc.as_ref().map(|p| p.guest_arch)
    }

    pub const fn crash_count(&self) -> u32 {
        self.crash_count
    }

    pub const fn restart_count(&self) -> u32 {
        self.restart_count
    }

    pub const fn total_reclaimed_frames(&self) -> usize {
        self.total_reclaimed_frames
    }

    pub const fn last_crash_report(&self) -> Option<ServiceCrashRecoveryReport> {
        self.last_crash
    }

    pub const fn cached_status(&self) -> NetServiceStatus {
        self.cached_status
    }

    pub const fn cached_dhcp_lease(&self) -> Option<NetDhcpLease> {
        self.cached_dhcp_lease
    }

    pub const fn nic_admin_enabled(&self) -> bool {
        self.nic_admin_enabled
    }

    pub fn set_nic_admin_enabled(&mut self, enabled: bool) {
        self.nic_admin_enabled = enabled;
        if !enabled {
            self.cached_status.link_up = false;
        }
    }

    pub const fn ipv6_dual_stack(&self) -> bool {
        self.ipv6_dual_stack
    }

    pub fn set_ipv6_dual_stack(&mut self, enabled: bool) {
        self.ipv6_dual_stack = enabled;
    }

    pub const fn http_proxy_enabled(&self) -> bool {
        self.http_proxy_enabled
    }

    pub fn set_http_proxy_enabled(&mut self, enabled: bool) {
        self.http_proxy_enabled = enabled;
    }

    pub const fn dns_override(&self) -> Option<[u8; 4]> {
        self.dns_override
    }

    pub fn effective_dns_ipv4(&self) -> [u8; 4] {
        self.dns_override.unwrap_or(self.cached_status.dns_server)
    }

    pub const fn take_needs_live_initial_probe(&mut self) -> bool {
        if self.live_initial_probed {
            false
        } else {
            self.live_initial_probed = true;
            true
        }
    }

    /// 依真實網卡 MAC 位址推導 RFC 4291 Modified EUI-64 IPv6 Link-Local (`fe80::/64`)
    pub fn ipv6_link_local_eui64(&self, hw_mac_fallback: Option<[u8; 6]>) -> Option<[u8; 16]> {
        if !self.ipv6_dual_stack {
            return None;
        }
        let mac = if self.cached_status.mac != [0; 6] {
            self.cached_status.mac
        } else {
            hw_mac_fallback?
        };
        if mac == [0; 6] {
            return None;
        }
        Some([
            0xfe,
            0x80,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            mac[0] ^ 0x02,
            mac[1],
            mac[2],
            0xff,
            0xfe,
            mac[3],
            mac[4],
            mac[5],
        ])
    }

    pub const fn dns_ipv4_for_profile(profile_idx: usize) -> Option<[u8; 4]> {
        match profile_idx {
            0 => Some([1, 1, 1, 1]),
            1 => Some([8, 8, 8, 8]),
            2 => Some([9, 9, 9, 9]),
            _ => None, // DHCP Auto
        }
    }

    /// 套用系統設定「進階網絡」DNS 設定檔 (0=1.1.1.1, 1=8.8.8.8, 2=9.9.9.9, 3=DHCP Auto) 至 user-space `netd`
    pub fn apply_dns_profile<H: ArchHal, A: FrameAllocator, B: NetNicBackend>(
        &mut self,
        profile_idx: usize,
        backend: &mut B,
        alloc: &mut A,
    ) -> [u8; 4] {
        let ovr = Self::dns_ipv4_for_profile(profile_idx);
        self.dns_override = ovr;
        let eff_dns = ovr
            .or_else(|| self.cached_dhcp_lease.map(|l| l.dns_server))
            .unwrap_or(Self::DEFAULT_FALLBACK_DNS);
        self.cached_status.dns_server = eff_dns;

        if self.is_online() {
            let (ip, mask, gw) = if let Some(lease) = self.cached_dhcp_lease {
                (lease.ipv4, lease.netmask, lease.gateway)
            } else {
                (
                    self.cached_status.ipv4,
                    self.cached_status.netmask,
                    self.cached_status.gateway,
                )
            };
            let mut hdr = NetRpcHeader::new_request(NetRpcOp::ConfigureIpv4, 0, 0);
            hdr.ipv4 = ip;
            hdr.netmask = mask;
            hdr.gateway = gw;
            hdr.dns_server = eff_dns;
            let _ = self.call_rpc_with_auto_restart::<H, A, B>(hdr, &[], backend, alloc);
        }
        eff_dns
    }

    pub fn active_tcp_conn(&self) -> Option<NetTcpConn> {
        self.active_tcp_conns.iter().flatten().copied().next()
    }

    pub fn active_tcp_count(&self) -> usize {
        self.active_tcp_conns.iter().filter(|c| c.is_some()).count()
    }

    pub fn owner_tcp_count(&self, owner_pid: u32) -> usize {
        self.active_tcp_conns
            .iter()
            .flatten()
            .filter(|c| c.owner_pid == owner_pid)
            .count()
    }

    pub fn boot_from_lbp_bytes<H: ArchHal, A: FrameAllocator>(
        &mut self,
        lbp_bytes: &[u8],
        alloc: &mut A,
    ) -> Result<u32, &'static str> {
        let view = parse_and_verify_lbp(lbp_bytes, LBP_ARCH_ANY).map_err(|_| "invalid sys-netd.lbp")?;
        if view.header.arch_id != LBP_ARCH_ANY
            && view.header.arch_id != (H::user_code_arch_id() as u16)
            && view.header.arch_id != (TargetCpuArch::Riscv64 as u16)
        {
            return Err("sys-netd.lbp arch incompatible with host");
        }
        self.boot_from_elf_bytes::<H, A>(view.binary, alloc)
    }

    pub fn boot_from_staged_module<H: ArchHal, A: FrameAllocator>(
        &mut self,
        alloc: &mut A,
    ) -> Result<u32, &'static str> {
        let Some(bytes) = crate::shell_boot::find_boot_lbp_module("sys-netd.lbp") else {
            return Err("sys-netd.lbp not staged in boot modules");
        };
        self.boot_from_lbp_bytes::<H, A>(bytes, alloc)
    }

    pub fn boot_from_elf_bytes<H: ArchHal, A: FrameAllocator>(
        &mut self,
        elf_bytes: &[u8],
        alloc: &mut A,
    ) -> Result<u32, &'static str> {
        if elf_bytes.is_empty() {
            return Err("empty netd ELF image");
        }
        if self.proc.is_some() {
            let _ = self.reclaim_active_process::<H, A>(alloc);
        }
        self.elf_image.clear();
        self.elf_image.extend_from_slice(elf_bytes);
        self.ensure_shared_vmos_allocated::<H, A>(alloc)?;
        self.spawn_and_drive_to_ready::<H, A>(alloc)
    }

    /// 完整關閉服務並釋放全部行程私密頁框與持久共享 VMO（零洩漏驗證用）
    pub fn shutdown_and_free_all<H: ArchHal, A: FrameAllocator>(&mut self, alloc: &mut A) -> usize {
        let mut freed = self.reclaim_active_process::<H, A>(alloc);
        if self.shm_allocated {
            for slot in &mut self.rpc_shm_frames {
                if *slot != 0 {
                    alloc.free_frame_4k(*slot);
                    *slot = 0;
                    freed += 1;
                }
            }
            for slot in &mut self.nic_shm_frames {
                if *slot != 0 {
                    alloc.free_frame_4k(*slot);
                    *slot = 0;
                    freed += 1;
                }
            }
            self.shm_allocated = false;
        }
        self.active_tcp_conns.clear();
        self.cached_dhcp_lease = None;
        self.live_initial_probed = false;
        self.last_bg_poll_ms = 0;
        freed
    }

    fn ensure_shared_vmos_allocated<H: ArchHal, A: FrameAllocator>(
        &mut self,
        alloc: &mut A,
    ) -> Result<(), &'static str> {
        if self.shm_allocated {
            return Ok(());
        }
        let mut rpc_ok = 0usize;
        for slot in &mut self.rpc_shm_frames {
            match alloc_zeroed_frame::<H, A>(alloc) {
                Ok(pa) => {
                    *slot = pa;
                    rpc_ok += 1;
                }
                Err(e) => {
                    for i in 0..rpc_ok {
                        alloc.free_frame_4k(self.rpc_shm_frames[i]);
                        self.rpc_shm_frames[i] = 0;
                    }
                    return Err(e);
                }
            }
        }
        let mut nic_ok = 0usize;
        for slot in &mut self.nic_shm_frames {
            match alloc_zeroed_frame::<H, A>(alloc) {
                Ok(pa) => {
                    *slot = pa;
                    nic_ok += 1;
                }
                Err(e) => {
                    for pa in &mut self.rpc_shm_frames {
                        alloc.free_frame_4k(*pa);
                        *pa = 0;
                    }
                    for i in 0..nic_ok {
                        alloc.free_frame_4k(self.nic_shm_frames[i]);
                        self.nic_shm_frames[i] = 0;
                    }
                    return Err(e);
                }
            }
        }
        self.shm_allocated = true;
        Ok(())
    }

    /// 僅回收當前 `netd` 行程之私有資源與頁表，嚴格保留持久端點與 `rpc_shm` / `nic_shm`
    fn reclaim_active_process<H: ArchHal, A: FrameAllocator>(&mut self, alloc: &mut A) -> usize {
        let Some(p) = self.proc.take() else {
            return 0;
        };
        let total = reclaim_headless_service_process::<H, A>(p, alloc);
        self.total_reclaimed_frames = self.total_reclaimed_frames.saturating_add(total);
        total
    }

    fn spawn_and_drive_to_ready<H: ArchHal, A: FrameAllocator>(
        &mut self,
        alloc: &mut A,
    ) -> Result<u32, &'static str> {
        if self.elf_image.is_empty() || !self.shm_allocated {
            return Err("netd image or shared VMOs missing");
        }
        let pid = self.next_pid;
        self.next_pid = self.next_pid.wrapping_add(1).max(1);
        let proc_inst = spawn_headless_service_and_drive_to_ready::<H, A>(
            &self.elf_image,
            &self.rpc_shm_frames,
            &self.nic_shm_frames,
            HeadlessShmLayout::netd(),
            pid,
            alloc,
        )?;
        self.proc = Some(proc_inst);
        Ok(pid)
    }

    fn recover_from_crash<H: ArchHal, A: FrameAllocator>(
        &mut self,
        fault: ServiceFaultInfo,
        alloc: &mut A,
    ) -> Result<ServiceCrashRecoveryReport, &'static str> {
        let crashed_pid = self.active_pid().unwrap_or(0);
        // netd 崩潰後既有 TCP 連線狀態失效；必須清除句柄避免跨 PID 誤用
        self.active_tcp_conns.clear();
        let reclaimed = self.reclaim_active_process::<H, A>(alloc);
        self.crash_count = self.crash_count.saturating_add(1);
        let restarted_pid = self.spawn_and_drive_to_ready::<H, A>(alloc)?;
        self.restart_count = self.restart_count.saturating_add(1);
        let report = ServiceCrashRecoveryReport {
            crashed_pid,
            restarted_pid,
            reason: fault.reason,
            fault_vaddr: fault.fault_vaddr,
            fault_ip: fault.fault_ip,
            reclaimed_frames: reclaimed,
            total_restarts: self.restart_count,
        };
        self.last_crash = Some(report);
        Ok(report)
    }

    fn handle_controlled_nic_ipc<H: ArchHal, B: NetNicBackend>(
        &mut self,
        backend: &mut B,
        op_raw: u16,
        frame_len_arg: u32,
    ) -> i64 {
        let mut hdr_buf = [0u8; USER_NET_NIC_HEADER_BYTES];
        if read_shm_bytes::<H>(&self.nic_shm_frames, 0, &mut hdr_buf).is_err() {
            return NET_RPC_ERR_TX_FAILED as i64;
        }
        let Some(mut hdr) = NetNicShmHeader::read_from_shm(&hdr_buf) else {
            return NET_RPC_ERR_BAD_PROTOCOL as i64;
        };
        if hdr.op != op_raw {
            hdr.op = op_raw;
            hdr.frame_len = frame_len_arg;
        }
        let Some(op) = NetNicOp::from_u16(hdr.op) else {
            hdr.status = NET_RPC_ERR_BAD_PROTOCOL;
            let _ = hdr.write_to_shm(&mut hdr_buf);
            let _ = write_shm_bytes::<H>(&self.nic_shm_frames, 0, &hdr_buf);
            return NET_RPC_ERR_BAD_PROTOCOL as i64;
        };

        let mut frame_buf = [0u8; USER_NET_NIC_MAX_FRAME];
        let rc = match op {
            NetNicOp::QueryInfo => match backend.query_info() {
                Ok(info) => {
                    hdr.status = NET_RPC_OK;
                    hdr.mac = info.mac;
                    hdr.link_up = self.nic_admin_enabled && info.link_up;
                    hdr.now_ms = info.now_ms;
                    hdr.tx_packets = info.tx_packets;
                    hdr.rx_packets = info.rx_packets;
                    hdr.frame_len = 0;
                    hdr.has_more = false;
                    NET_RPC_OK
                }
                Err(code) => {
                    hdr.status = code;
                    code
                }
            },
            NetNicOp::TxFrame => {
                let flen = hdr.frame_len as usize;
                if !self.nic_admin_enabled {
                    hdr.link_up = false;
                    hdr.status = NET_RPC_ERR_LINK_DOWN;
                    NET_RPC_ERR_LINK_DOWN
                } else if flen == 0 || flen > USER_NET_NIC_MAX_FRAME {
                    hdr.status = NET_RPC_ERR_INVALID_ARG;
                    NET_RPC_ERR_INVALID_ARG
                } else if read_shm_bytes::<H>(
                    &self.nic_shm_frames,
                    USER_NET_NIC_HEADER_BYTES,
                    &mut frame_buf[..flen],
                )
                .is_err()
                {
                    hdr.status = NET_RPC_ERR_TX_FAILED;
                    NET_RPC_ERR_TX_FAILED
                } else if matches!(
                    self.vpn_wg.inspect_outbound_ethernet_frame(&frame_buf[..flen]),
                    crate::vpn_wg::VpnTxVerdict::BlockKillSwitch
                ) {
                    hdr.status = NET_RPC_ERR_PERM_DENIED;
                    NET_RPC_ERR_PERM_DENIED
                } else if matches!(
                    self.firewall.on_outbound_ethernet_frame(&frame_buf[..flen]),
                    FirewallVerdict::Drop
                ) {
                    hdr.status = NET_RPC_ERR_PERM_DENIED;
                    NET_RPC_ERR_PERM_DENIED
                } else {
                    match backend.tx_frame(&frame_buf[..flen]) {
                        Ok(()) => {
                            if let Ok(info) = backend.query_info() {
                                hdr.mac = info.mac;
                                hdr.link_up = info.link_up;
                                hdr.now_ms = info.now_ms;
                                hdr.tx_packets = info.tx_packets;
                                hdr.rx_packets = info.rx_packets;
                            }
                            hdr.status = NET_RPC_OK;
                            NET_RPC_OK
                        }
                        Err(code) => {
                            hdr.status = code;
                            code
                        }
                    }
                }
            }
            NetNicOp::RxPollFrame if !self.nic_admin_enabled => {
                if let Ok(info) = backend.query_info() {
                    hdr.mac = info.mac;
                    hdr.now_ms = info.now_ms;
                    hdr.tx_packets = info.tx_packets;
                    hdr.rx_packets = info.rx_packets;
                }
                hdr.link_up = false;
                hdr.status = NET_RPC_OK;
                hdr.frame_len = 0;
                hdr.has_more = false;
                NET_RPC_OK
            }
            NetNicOp::RxPollFrame => {
                let mut filtered_rx = Err(NET_RPC_ERR_TX_FAILED);
                for _ in 0..8 {
                    match backend.rx_poll_frame(&mut frame_buf) {
                        Ok(Some(n)) => {
                            if n <= USER_NET_NIC_MAX_FRAME
                                && matches!(
                                    self.firewall.inspect_inbound_ethernet_frame(&frame_buf[..n]),
                                    FirewallVerdict::Drop
                                )
                            {
                                continue;
                            }
                            filtered_rx = Ok(Some(n));
                            break;
                        }
                        other => {
                            filtered_rx = other;
                            break;
                        }
                    }
                }
                match filtered_rx {
                Ok(Some(n)) => {
                    let write_ok = n <= USER_NET_NIC_MAX_FRAME
                        && write_shm_bytes::<H>(
                            &self.nic_shm_frames,
                            USER_NET_NIC_HEADER_BYTES,
                            &frame_buf[..n],
                        )
                        .is_ok();
                    if !write_ok {
                        hdr.status = NET_RPC_ERR_BUF_TOO_SMALL;
                        hdr.frame_len = 0;
                        NET_RPC_ERR_BUF_TOO_SMALL
                    } else {
                        self.vpn_wg.account_inbound_ethernet_frame(&frame_buf[..n]);
                        if let Ok(info) = backend.query_info() {
                            hdr.mac = info.mac;
                            hdr.link_up = info.link_up;
                            hdr.now_ms = info.now_ms;
                            hdr.tx_packets = info.tx_packets;
                            hdr.rx_packets = info.rx_packets;
                        }
                        hdr.status = NET_RPC_OK;
                        hdr.frame_len = n as u32;
                        hdr.has_more = false;
                        NET_RPC_OK
                    }
                }
                Ok(None) => {
                    if let Ok(info) = backend.query_info() {
                        hdr.mac = info.mac;
                        hdr.link_up = info.link_up;
                        hdr.now_ms = info.now_ms;
                        hdr.tx_packets = info.tx_packets;
                        hdr.rx_packets = info.rx_packets;
                    }
                    hdr.status = NET_RPC_OK;
                    hdr.frame_len = 0;
                    hdr.has_more = false;
                    NET_RPC_OK
                }
                Err(code) => {
                    hdr.status = code;
                    hdr.frame_len = 0;
                    code
                }
                }
            }
        };

        let _ = hdr.write_to_shm(&mut hdr_buf);
        let _ = write_shm_bytes::<H>(&self.nic_shm_frames, 0, &hdr_buf);
        rc as i64
    }

    fn drive_single_rpc_attempt<H: ArchHal, B: NetNicBackend>(
        &mut self,
        hdr: &NetRpcHeader,
        in_data: &[u8],
        backend: &mut B,
    ) -> Result<(NetRpcHeader, i32), ServiceFaultInfo> {
        let mut hdr_bytes = [0u8; USER_NET_RPC_HEADER_BYTES];
        if !hdr.write_to_shm(&mut hdr_bytes)
            || write_shm_bytes::<H>(&self.rpc_shm_frames, 0, &hdr_bytes).is_err()
        {
            return Err(ServiceFaultInfo {
                reason: TrapReason::IllegalInstruction,
                fault_vaddr: USER_NET_RPC_SHM_VADDR,
                fault_ip: 0,
            });
        }
        if !in_data.is_empty()
            && (in_data.len() > USER_NET_RPC_MAX_DATA
                || write_shm_bytes::<H>(&self.rpc_shm_frames, USER_NET_RPC_HEADER_BYTES, in_data)
                    .is_err())
        {
            return Err(ServiceFaultInfo {
                reason: TrapReason::IllegalInstruction,
                fault_vaddr: USER_NET_RPC_SHM_VADDR,
                fault_ip: 0,
            });
        }

        let host_arch_id = H::user_code_arch_id();
        {
            let Some(ref mut p) = self.proc else {
                return Err(ServiceFaultInfo {
                    reason: TrapReason::IllegalInstruction,
                    fault_vaddr: 0,
                    fault_ip: 0,
                });
            };
            p.set_syscall_return(host_arch_id, 0);
        }

        let mut nic_calls = 0usize;
        let mut preempts_without_progress = 0u32;

        loop {
            let (outcome, ev) = {
                let Some(ref mut p) = self.proc else {
                    return Err(ServiceFaultInfo {
                        reason: TrapReason::IllegalInstruction,
                        fault_vaddr: 0,
                        fault_ip: 0,
                    });
                };
                match step_headless_service_once::<H>(p) {
                    Ok(v) => v,
                    Err(_) => {
                        return Err(ServiceFaultInfo {
                            reason: TrapReason::IllegalInstruction,
                            fault_vaddr: 0,
                            fault_ip: p.ctx.pc,
                        });
                    }
                }
            };

            match outcome {
                UserRunOutcome::Yielded => match ev {
                    ServiceTrapEvent::ReplyWait { status, req_seq } => {
                        let _ = req_seq;
                        let mut rep_bytes = [0u8; USER_NET_RPC_HEADER_BYTES];
                        if read_shm_bytes::<H>(&self.rpc_shm_frames, 0, &mut rep_bytes).is_err() {
                            return Err(ServiceFaultInfo {
                                reason: TrapReason::IllegalInstruction,
                                fault_vaddr: USER_NET_RPC_SHM_VADDR,
                                fault_ip: 0,
                            });
                        }
                        let Some(rep_hdr) = NetRpcHeader::read_from_shm(&rep_bytes) else {
                            return Err(ServiceFaultInfo {
                                reason: TrapReason::IllegalInstruction,
                                fault_vaddr: USER_NET_RPC_SHM_VADDR,
                                fault_ip: 0,
                            });
                        };
                        self.cached_status = NetServiceStatus {
                            nic_online: rep_hdr.nic_online,
                            link_up: rep_hdr.link_up,
                            mac: rep_hdr.mac,
                            ipv4: rep_hdr.ipv4,
                            netmask: rep_hdr.netmask,
                            gateway: rep_hdr.gateway,
                            dns_server: rep_hdr.dns_server,
                            arp_entries: rep_hdr.arp_entries,
                            tx_packets: rep_hdr.tx_packets,
                            rx_packets: rep_hdr.rx_packets,
                            handled_requests: if hdr.op == (NetRpcOp::GetStatus as u16) {
                                rep_hdr.result_u32
                            } else {
                                self.cached_status.handled_requests
                            },
                        };
                        return Ok((rep_hdr, status));
                    }
                    ServiceTrapEvent::NicIpcCall { op, frame_len } => {
                        nic_calls += 1;
                        if nic_calls > MAX_NIC_CALLS_PER_RPC {
                            let fault_ip = self.proc.as_ref().map(|p| p.ctx.pc).unwrap_or(0);
                            return Err(ServiceFaultInfo {
                                reason: TrapReason::GeneralProtection,
                                fault_vaddr: 0,
                                fault_ip,
                            });
                        }
                        preempts_without_progress = 0;
                        let rc = self.handle_controlled_nic_ipc::<H, B>(backend, op, frame_len);
                        if let Some(ref mut p) = self.proc {
                            p.set_syscall_return(host_arch_id, rc);
                        }
                    }
                    ServiceTrapEvent::BlockIpcCall { .. } | ServiceTrapEvent::GpuHwIpcCall { .. } | ServiceTrapEvent::KmsTeeIpcCall { .. } => {
                        // 跨服務端點越權呼叫立即拒絕
                        if let Some(ref mut p) = self.proc {
                            p.set_syscall_return(host_arch_id, E_BADCAP);
                        }
                    }
                    ServiceTrapEvent::ReadyWait | ServiceTrapEvent::None => {
                        let fault_ip = self.proc.as_ref().map(|p| p.ctx.pc).unwrap_or(0);
                        return Err(ServiceFaultInfo {
                            reason: TrapReason::IllegalInstruction,
                            fault_vaddr: 0,
                            fault_ip,
                        });
                    }
                },
                UserRunOutcome::Preempted => {
                    preempts_without_progress += 1;
                    if preempts_without_progress >= MAX_NET_PREEMPTS_WITHOUT_PROGRESS {
                        let fault_ip = self.proc.as_ref().map(|p| p.ctx.pc).unwrap_or(0);
                        return Err(ServiceFaultInfo {
                            reason: TrapReason::GeneralProtection,
                            fault_vaddr: 0,
                            fault_ip,
                        });
                    }
                }
                UserRunOutcome::Faulted {
                    reason,
                    fault_vaddr,
                    ip,
                    ..
                } => {
                    return Err(ServiceFaultInfo {
                        reason,
                        fault_vaddr,
                        fault_ip: ip,
                    });
                }
                UserRunOutcome::Exited(_code) => {
                    let fault_ip = self.proc.as_ref().map(|p| p.ctx.pc).unwrap_or(0);
                    return Err(ServiceFaultInfo {
                        reason: TrapReason::GeneralProtection,
                        fault_vaddr: 0,
                        fault_ip,
                    });
                }
            }
        }
    }

    fn call_rpc_with_auto_restart<H: ArchHal, A: FrameAllocator, B: NetNicBackend>(
        &mut self,
        hdr: NetRpcHeader,
        in_data: &[u8],
        backend: &mut B,
        alloc: &mut A,
    ) -> Result<NetRpcHeader, NetServiceError> {
        self.call_rpc_inner::<H, A, B>(hdr, in_data, backend, alloc, true)
    }

    fn call_rpc_no_replay<H: ArchHal, A: FrameAllocator, B: NetNicBackend>(
        &mut self,
        hdr: NetRpcHeader,
        in_data: &[u8],
        backend: &mut B,
        alloc: &mut A,
    ) -> Result<NetRpcHeader, NetServiceError> {
        self.call_rpc_inner::<H, A, B>(hdr, in_data, backend, alloc, false)
    }

    fn call_rpc_inner<H: ArchHal, A: FrameAllocator, B: NetNicBackend>(
        &mut self,
        mut hdr: NetRpcHeader,
        in_data: &[u8],
        backend: &mut B,
        alloc: &mut A,
        replay_on_fault: bool,
    ) -> Result<NetRpcHeader, NetServiceError> {
        if !self.is_online() {
            return Err(NetServiceError::NotRunning);
        }
        let seq = self.next_req_seq;
        self.next_req_seq = self.next_req_seq.wrapping_add(1).max(1);
        hdr.req_seq = seq;

        match self.drive_single_rpc_attempt::<H, B>(&hdr, in_data, backend) {
            Ok((rep, status)) => {
                if status == NET_RPC_OK && rep.status == NET_RPC_OK {
                    Ok(rep)
                } else {
                    let code = if rep.status != NET_RPC_OK {
                        rep.status
                    } else {
                        status
                    };
                    Err(rpc_status_to_net_err(code))
                }
            }
            Err(fault) => {
                // 無論是否重播，都先零洩漏回收舊 PID 並拉起全新 netd
                self.recover_from_crash::<H, A>(fault, alloc)
                    .map_err(NetServiceError::ServiceFault)?;
                if !replay_on_fault {
                    // 非冪等／具連線狀態之 TCP 操作絕不重播，立即回傳 ConnectionReset 供上層安全重連
                    return Err(NetServiceError::ConnectionReset);
                }
                match self.drive_single_rpc_attempt::<H, B>(&hdr, in_data, backend) {
                    Ok((rep, status)) => {
                        if status == NET_RPC_OK && rep.status == NET_RPC_OK {
                            Ok(rep)
                        } else {
                            let code = if rep.status != NET_RPC_OK {
                                rep.status
                            } else {
                                status
                            };
                            Err(rpc_status_to_net_err(code))
                        }
                    }
                    Err(_) => Err(NetServiceError::ServiceFault(
                        "netd faulted again during transparent RPC replay",
                    )),
                }
            }
        }
    }

    /// 注入 `DebugCrash` 觸發 `netd` 硬體 `#PF`（`0x00C0_0042`），驗證零洩漏回收與自動重啟
    pub fn inject_debug_crash<H: ArchHal, A: FrameAllocator, B: NetNicBackend>(
        &mut self,
        backend: &mut B,
        alloc: &mut A,
    ) -> Result<ServiceCrashRecoveryReport, &'static str> {
        if !self.is_online() {
            return Err("netd not running");
        }
        let seq = self.next_req_seq;
        self.next_req_seq = self.next_req_seq.wrapping_add(1).max(1);
        let hdr = NetRpcHeader::new_request(NetRpcOp::DebugCrash, seq, 0);
        match self.drive_single_rpc_attempt::<H, B>(&hdr, &[], backend) {
            Err(fault) => self.recover_from_crash::<H, A>(fault, alloc),
            Ok(_) => Err("netd DebugCrash unexpectedly succeeded without faulting"),
        }
    }

    pub fn ping_daemon<H: ArchHal, A: FrameAllocator, B: NetNicBackend>(
        &mut self,
        backend: &mut B,
        alloc: &mut A,
    ) -> Result<u32, NetServiceError> {
        let hdr = NetRpcHeader::new_request(NetRpcOp::Ping, 0, 0);
        let rep = self.call_rpc_with_auto_restart::<H, A, B>(hdr, &[], backend, alloc)?;
        Ok(rep.result_u32)
    }

    pub fn get_status<H: ArchHal, A: FrameAllocator, B: NetNicBackend>(
        &mut self,
        backend: &mut B,
        alloc: &mut A,
    ) -> Result<NetServiceStatus, NetServiceError> {
        let hdr = NetRpcHeader::new_request(NetRpcOp::GetStatus, 0, 0);
        let rep = self.call_rpc_with_auto_restart::<H, A, B>(hdr, &[], backend, alloc)?;
        Ok(NetServiceStatus {
            nic_online: rep.nic_online,
            link_up: rep.link_up,
            mac: rep.mac,
            ipv4: rep.ipv4,
            netmask: rep.netmask,
            gateway: rep.gateway,
            dns_server: rep.dns_server,
            arp_entries: rep.arp_entries,
            tx_packets: rep.tx_packets,
            rx_packets: rep.rx_packets,
            handled_requests: rep.result_u32,
        })
    }

    pub fn configure_ipv4<H: ArchHal, A: FrameAllocator, B: NetNicBackend>(
        &mut self,
        ipv4: [u8; 4],
        netmask: [u8; 4],
        gateway: [u8; 4],
        dns_server: [u8; 4],
        backend: &mut B,
        alloc: &mut A,
    ) -> Result<NetServiceStatus, NetServiceError> {
        let mut hdr = NetRpcHeader::new_request(NetRpcOp::ConfigureIpv4, 0, 0);
        hdr.ipv4 = ipv4;
        hdr.netmask = netmask;
        hdr.gateway = gateway;
        hdr.dns_server = dns_server;
        let _ = self.call_rpc_with_auto_restart::<H, A, B>(hdr, &[], backend, alloc)?;
        self.cached_dhcp_lease = None;
        Ok(self.cached_status)
    }

    pub fn poll_nic<H: ArchHal, A: FrameAllocator, B: NetNicBackend>(
        &mut self,
        now_ms: u64,
        budget: u32,
        backend: &mut B,
        alloc: &mut A,
    ) -> Result<u32, NetServiceError> {
        let mut hdr = NetRpcHeader::new_request(NetRpcOp::PollNic, 0, now_ms);
        hdr.max_out_len = budget;
        let rep = self.call_rpc_with_auto_restart::<H, A, B>(hdr, &[], backend, alloc)?;
        Ok(rep.result_u32)
    }

    pub fn poll_background_if_due<H: ArchHal, A: FrameAllocator, B: NetNicBackend>(
        &mut self,
        now_ms: u64,
        backend: &mut B,
        alloc: &mut A,
    ) {
        if !self.is_online() || !self.nic_admin_enabled {
            return;
        }
        let has_tcp = self.active_tcp_count() > 0;
        let interval_ms = if has_tcp { 4 } else { 64 };
        if self.last_bg_poll_ms != 0 && now_ms.saturating_sub(self.last_bg_poll_ms) < interval_ms {
            return;
        }
        if !backend.query_info().map(|i| i.link_up).unwrap_or(false) {
            return;
        }
        self.last_bg_poll_ms = now_ms.max(1);
        let budget = if has_tcp { 8 } else { 2 };
        let _ = self.poll_nic::<H, A, B>(now_ms, budget, backend, alloc);
    }

    pub fn icmp_ping<H: ArchHal, A: FrameAllocator, B: NetNicBackend>(
        &mut self,
        dst_ipv4: [u8; 4],
        payload: &[u8],
        now_ms: u64,
        max_polls: u32,
        backend: &mut B,
        alloc: &mut A,
    ) -> Result<NetPingOutcome, NetServiceError> {
        let mut hdr = NetRpcHeader::new_request(NetRpcOp::IcmpPing, 0, now_ms);
        hdr.dst_ipv4 = dst_ipv4;
        hdr.timeout_ms = max_polls;
        hdr.data_len = payload.len() as u32;
        let rep = self.call_rpc_with_auto_restart::<H, A, B>(hdr, payload, backend, alloc)?;
        Ok(NetPingOutcome {
            dst_ipv4,
            seq: (rep.result_u32 & 0xFFFF) as u16,
            ttl: ((rep.result_u32 >> 16) & 0xFF) as u8,
            rtt_ms: rep.rtt_ms,
            payload_len: rep.data_len,
        })
    }

    pub fn udp_send_recv<H: ArchHal, A: FrameAllocator, B: NetNicBackend>(
        &mut self,
        src_port: u16,
        dst_ipv4: [u8; 4],
        dst_port: u16,
        payload: &[u8],
        out_buf: &mut [u8],
        now_ms: u64,
        max_polls: u32,
        backend: &mut B,
        alloc: &mut A,
    ) -> Result<NetUdpOutcome, NetServiceError> {
        let mut hdr = NetRpcHeader::new_request(NetRpcOp::UdpSendRecv, 0, now_ms);
        hdr.src_port = src_port;
        hdr.dst_ipv4 = dst_ipv4;
        hdr.dst_port = dst_port;
        hdr.timeout_ms = max_polls;
        hdr.data_len = payload.len() as u32;
        hdr.max_out_len = out_buf.len() as u32;
        let rep = self.call_rpc_with_auto_restart::<H, A, B>(hdr, payload, backend, alloc)?;
        let n = (rep.data_len as usize).min(out_buf.len());
        if n > 0
            && read_shm_bytes::<H>(
                &self.rpc_shm_frames,
                USER_NET_RPC_HEADER_BYTES,
                &mut out_buf[..n],
            )
            .is_err()
        {
            return Err(NetServiceError::BufferTooSmall);
        }
        Ok(NetUdpOutcome {
            src_ipv4: rep.dst_ipv4,
            src_port: rep.src_port,
            rtt_ms: rep.rtt_ms,
            data_len: n,
        })
    }

    pub fn dns_query_a<H: ArchHal, A: FrameAllocator, B: NetNicBackend>(
        &mut self,
        domain: &str,
        now_ms: u64,
        max_polls: u32,
        backend: &mut B,
        alloc: &mut A,
    ) -> Result<NetDnsOutcome, NetServiceError> {
        let mut hdr = NetRpcHeader::new_request(NetRpcOp::DnsQueryA, 0, now_ms);
        hdr.timeout_ms = max_polls;
        if !hdr.set_name(domain) {
            return Err(NetServiceError::InvalidArg);
        }
        let rep = self.call_rpc_with_auto_restart::<H, A, B>(hdr, &[], backend, alloc)?;
        Ok(NetDnsOutcome {
            resolved_ipv4: rep.dst_ipv4,
            rtt_ms: rep.rtt_ms,
        })
    }

    pub fn dhcp_acquire<H: ArchHal, A: FrameAllocator, B: NetNicBackend>(
        &mut self,
        now_ms: u64,
        polls_per_try: u32,
        max_retries: u16,
        backend: &mut B,
        alloc: &mut A,
    ) -> Result<NetDhcpLease, NetServiceError> {
        let mut hdr = NetRpcHeader::new_request(NetRpcOp::DhcpAcquire, 0, now_ms);
        hdr.timeout_ms = polls_per_try;
        hdr.flags = max_retries;
        let rep = self.call_rpc_with_auto_restart::<H, A, B>(hdr, &[], backend, alloc)?;
        let lease = NetDhcpLease {
            ipv4: rep.ipv4,
            netmask: rep.netmask,
            gateway: rep.gateway,
            dns_server: rep.dns_server,
            server_ip: rep.dst_ipv4,
            lease_secs: rep.result_u32,
            t1_secs: rep.max_out_len,
            t2_secs: rep.timeout_ms,
            rtt_ms: rep.rtt_ms,
        };
        self.cached_dhcp_lease = Some(lease);
        if let Some(ovr) = self.dns_override {
            let mut chdr = NetRpcHeader::new_request(NetRpcOp::ConfigureIpv4, 0, now_ms);
            chdr.ipv4 = lease.ipv4;
            chdr.netmask = lease.netmask;
            chdr.gateway = lease.gateway;
            chdr.dns_server = ovr;
            let _ = self.call_rpc_with_auto_restart::<H, A, B>(chdr, &[], backend, alloc);
        }
        Ok(lease)
    }

    pub fn dhcp_renew<H: ArchHal, A: FrameAllocator, B: NetNicBackend>(
        &mut self,
        now_ms: u64,
        polls_per_try: u32,
        max_retries: u16,
        backend: &mut B,
        alloc: &mut A,
    ) -> Result<NetDhcpLease, NetServiceError> {
        let mut hdr = NetRpcHeader::new_request(NetRpcOp::DhcpRenew, 0, now_ms);
        hdr.timeout_ms = polls_per_try;
        hdr.flags = max_retries;
        let rep = self.call_rpc_with_auto_restart::<H, A, B>(hdr, &[], backend, alloc)?;
        let lease = NetDhcpLease {
            ipv4: rep.ipv4,
            netmask: rep.netmask,
            gateway: rep.gateway,
            dns_server: rep.dns_server,
            server_ip: rep.dst_ipv4,
            lease_secs: rep.result_u32,
            t1_secs: rep.max_out_len,
            t2_secs: rep.timeout_ms,
            rtt_ms: rep.rtt_ms,
        };
        self.cached_dhcp_lease = Some(lease);
        if let Some(ovr) = self.dns_override {
            let mut chdr = NetRpcHeader::new_request(NetRpcOp::ConfigureIpv4, 0, now_ms);
            chdr.ipv4 = lease.ipv4;
            chdr.netmask = lease.netmask;
            chdr.gateway = lease.gateway;
            chdr.dns_server = ovr;
            let _ = self.call_rpc_with_auto_restart::<H, A, B>(chdr, &[], backend, alloc);
        }
        Ok(lease)
    }

    fn pack_tcp_rpc_flags(nonblocking: bool, max_retries: u16) -> u16 {
        let r = (max_retries.min(15)) << 4;
        if nonblocking { r | NET_RPC_FLAG_NONBLOCK } else { r }
    }

    fn record_tracked_conn(&mut self, conn: NetTcpConn) -> Result<(), NetServiceError> {
        for slot in &mut self.active_tcp_conns {
            if slot.map(|c| c.handle) == Some(conn.handle) {
                *slot = Some(conn);
                return Ok(());
            }
        }
        for slot in &mut self.active_tcp_conns {
            if slot.is_none() {
                *slot = Some(conn);
                return Ok(());
            }
        }
        if self.active_tcp_conns.len() < USER_NET_MAX_TCP_SOCKETS {
            self.active_tcp_conns.push(Some(conn));
            return Ok(());
        }
        Err(NetServiceError::NoFreeSocket)
    }

    fn remove_tracked_conn(&mut self, handle: u32) {
        for slot in &mut self.active_tcp_conns {
            if slot.map(|c| c.handle) == Some(handle) {
                *slot = None;
            }
        }
    }

    fn verify_tcp_conn_for_owner(
        &self,
        owner_pid: u32,
        conn: NetTcpConn,
    ) -> Result<(), NetServiceError> {
        if !self.is_online() {
            return Err(NetServiceError::NotRunning);
        }
        if conn.owner_pid != owner_pid {
            return Err(NetServiceError::PermissionDenied);
        }
        let cur_pid = self.active_pid().unwrap_or(0);
        if conn.daemon_pid != cur_pid {
            return Err(NetServiceError::ConnectionReset);
        }
        if !self.active_tcp_conns.iter().any(|&s| s == Some(conn)) {
            return Err(NetServiceError::ConnectionReset);
        }
        Ok(())
    }

    pub fn tcp_connect_authorized<H: ArchHal, A: FrameAllocator, B: NetNicBackend>(
        &mut self,
        cspace: &CSpace,
        net_cap: CapHandle,
        owner_pid: u32,
        dst_ipv4: [u8; 4],
        dst_port: u16,
        nonblocking: bool,
        now_ms: u64,
        polls_per_try: u32,
        max_retries: u16,
        backend: &mut B,
        alloc: &mut A,
    ) -> Result<NetTcpConnectOutcome, NetServiceError> {
        cspace
            .check_net_endpoint(
                net_cap,
                CapRights::SEND.union(CapRights::RECV),
                NetProtoMask::TCP_CONNECT,
                dst_ipv4,
                dst_port,
            )
            .map_err(|_| NetServiceError::PermissionDenied)?;
        self.tcp_connect_for_owner::<H, A, B>(
            owner_pid, dst_ipv4, dst_port, nonblocking, now_ms, polls_per_try, max_retries, backend, alloc,
        )
    }

    pub fn tcp_connect_for_owner<H: ArchHal, A: FrameAllocator, B: NetNicBackend>(
        &mut self,
        owner_pid: u32,
        dst_ipv4: [u8; 4],
        dst_port: u16,
        nonblocking: bool,
        now_ms: u64,
        polls_per_try: u32,
        max_retries: u16,
        backend: &mut B,
        alloc: &mut A,
    ) -> Result<NetTcpConnectOutcome, NetServiceError> {
        if self.active_tcp_count() >= USER_NET_MAX_TCP_SOCKETS {
            return Err(NetServiceError::NoFreeSocket);
        }
        let mut hdr = NetRpcHeader::new_request(NetRpcOp::TcpConnect, 0, now_ms);
        hdr.owner_id = owner_pid;
        hdr.dst_ipv4 = dst_ipv4;
        hdr.dst_port = dst_port;
        hdr.timeout_ms = polls_per_try;
        hdr.flags = Self::pack_tcp_rpc_flags(nonblocking, max_retries);
        let rep = self.call_rpc_no_replay::<H, A, B>(hdr, &[], backend, alloc)?;
        let conn = NetTcpConn {
            handle: rep.result_u32,
            local_port: rep.src_port,
            remote_ip: dst_ipv4,
            remote_port: dst_port,
            daemon_pid: self.active_pid().unwrap_or(0),
            owner_pid,
        };
        self.record_tracked_conn(conn)?;
        Ok(NetTcpConnectOutcome {
            conn,
            connected: (rep.flags & NET_TCP_POLL_CONNECTED) != 0,
            poll_flags: rep.flags,
        })
    }

    pub fn tcp_connect<H: ArchHal, A: FrameAllocator, B: NetNicBackend>(
        &mut self,
        dst_ipv4: [u8; 4],
        dst_port: u16,
        now_ms: u64,
        polls_per_try: u32,
        max_retries: u16,
        backend: &mut B,
        alloc: &mut A,
    ) -> Result<NetTcpConn, NetServiceError> {
        self.tcp_connect_for_owner::<H, A, B>(
            0, dst_ipv4, dst_port, false, now_ms, polls_per_try, max_retries, backend, alloc,
        )
        .map(|o| o.conn)
    }

    pub fn tcp_send_for_owner<H: ArchHal, A: FrameAllocator, B: NetNicBackend>(
        &mut self,
        owner_pid: u32,
        conn: NetTcpConn,
        data: &[u8],
        nonblocking: bool,
        polls_per_try: u32,
        max_retries: u16,
        backend: &mut B,
        alloc: &mut A,
    ) -> Result<usize, NetServiceError> {
        self.verify_tcp_conn_for_owner(owner_pid, conn)?;
        if data.is_empty() {
            return Ok(0);
        }
        if nonblocking {
            let chunk_len = data.len().min(1460);
            let mut hdr = NetRpcHeader::new_request(NetRpcOp::TcpSend, 0, 0);
            hdr.owner_id = owner_pid;
            hdr.result_u32 = conn.handle;
            hdr.data_len = chunk_len as u32;
            hdr.timeout_ms = polls_per_try;
            hdr.flags = Self::pack_tcp_rpc_flags(true, max_retries);
            let rep = self.call_rpc_no_replay::<H, A, B>(hdr, &data[..chunk_len], backend, alloc)?;
            return Ok(rep.data_len as usize);
        }
        let mut sent = 0usize;
        while sent < data.len() {
            let chunk_end = (sent + 1536).min(data.len());
            let chunk = &data[sent..chunk_end];
            let mut hdr = NetRpcHeader::new_request(NetRpcOp::TcpSend, 0, 0);
            hdr.owner_id = owner_pid;
            hdr.result_u32 = conn.handle;
            hdr.data_len = chunk.len() as u32;
            hdr.timeout_ms = polls_per_try;
            hdr.flags = Self::pack_tcp_rpc_flags(false, max_retries);
            let rep = self.call_rpc_no_replay::<H, A, B>(hdr, chunk, backend, alloc)?;
            sent += rep.data_len as usize;
        }
        Ok(sent)
    }

    pub fn tcp_send<H: ArchHal, A: FrameAllocator, B: NetNicBackend>(
        &mut self,
        conn: NetTcpConn,
        data: &[u8],
        polls_per_try: u32,
        max_retries: u16,
        backend: &mut B,
        alloc: &mut A,
    ) -> Result<usize, NetServiceError> {
        self.tcp_send_for_owner::<H, A, B>(0, conn, data, false, polls_per_try, max_retries, backend, alloc)
    }

    pub fn tcp_recv_for_owner<H: ArchHal, A: FrameAllocator, B: NetNicBackend>(
        &mut self,
        owner_pid: u32,
        conn: NetTcpConn,
        out_buf: &mut [u8],
        nonblocking: bool,
        max_polls: u32,
        backend: &mut B,
        alloc: &mut A,
    ) -> Result<NetTcpRecvOutcome, NetServiceError> {
        self.verify_tcp_conn_for_owner(owner_pid, conn)?;
        let mut hdr = NetRpcHeader::new_request(NetRpcOp::TcpRecv, 0, 0);
        hdr.owner_id = owner_pid;
        hdr.result_u32 = conn.handle;
        hdr.max_out_len = out_buf.len().min(USER_NET_RPC_MAX_DATA) as u32;
        hdr.timeout_ms = max_polls;
        hdr.flags = Self::pack_tcp_rpc_flags(nonblocking, 3);
        let rep = self.call_rpc_no_replay::<H, A, B>(hdr, &[], backend, alloc)?;
        let n = (rep.data_len as usize).min(out_buf.len());
        if n > 0
            && read_shm_bytes::<H>(
                &self.rpc_shm_frames,
                USER_NET_RPC_HEADER_BYTES,
                &mut out_buf[..n],
            )
            .is_err()
        {
            return Err(NetServiceError::BufferTooSmall);
        }
        Ok(NetTcpRecvOutcome {
            data_len: n,
            eof: (rep.flags & 1) != 0,
            rtt_ms: rep.rtt_ms,
        })
    }

    pub fn tcp_recv<H: ArchHal, A: FrameAllocator, B: NetNicBackend>(
        &mut self,
        conn: NetTcpConn,
        out_buf: &mut [u8],
        max_polls: u32,
        backend: &mut B,
        alloc: &mut A,
    ) -> Result<NetTcpRecvOutcome, NetServiceError> {
        self.tcp_recv_for_owner::<H, A, B>(0, conn, out_buf, false, max_polls, backend, alloc)
    }

    pub fn tcp_poll_for_owner<H: ArchHal, A: FrameAllocator, B: NetNicBackend>(
        &mut self,
        owner_pid: u32,
        conn: NetTcpConn,
        poll_budget: u32,
        backend: &mut B,
        alloc: &mut A,
    ) -> Result<NetTcpPollStatus, NetServiceError> {
        self.verify_tcp_conn_for_owner(owner_pid, conn)?;
        let mut hdr = NetRpcHeader::new_request(NetRpcOp::TcpPoll, 0, 0);
        hdr.owner_id = owner_pid;
        hdr.result_u32 = conn.handle;
        hdr.max_out_len = poll_budget;
        let rep = self.call_rpc_no_replay::<H, A, B>(hdr, &[], backend, alloc)?;
        let f = rep.flags;
        Ok(NetTcpPollStatus {
            flags: f,
            buffered_bytes: rep.data_len as usize,
            connected: (f & NET_TCP_POLL_CONNECTED) != 0,
            connecting: (f & NET_TCP_POLL_CONNECTING) != 0,
            readable: (f & NET_TCP_POLL_READABLE) != 0,
            writable: (f & NET_TCP_POLL_WRITABLE) != 0,
            eof: (f & NET_TCP_POLL_EOF) != 0,
            closed: (f & NET_TCP_POLL_CLOSED) != 0,
        })
    }

    pub fn tcp_close_for_owner<H: ArchHal, A: FrameAllocator, B: NetNicBackend>(
        &mut self,
        owner_pid: u32,
        conn: NetTcpConn,
        nonblocking: bool,
        polls_per_try: u32,
        max_retries: u16,
        backend: &mut B,
        alloc: &mut A,
    ) -> Result<(), NetServiceError> {
        self.verify_tcp_conn_for_owner(owner_pid, conn)?;
        let mut hdr = NetRpcHeader::new_request(NetRpcOp::TcpClose, 0, 0);
        hdr.owner_id = owner_pid;
        hdr.result_u32 = conn.handle;
        hdr.timeout_ms = polls_per_try;
        hdr.flags = Self::pack_tcp_rpc_flags(nonblocking, max_retries);
        let res = self.call_rpc_no_replay::<H, A, B>(hdr, &[], backend, alloc);
        self.remove_tracked_conn(conn.handle);
        res.map(|_| ())
    }

    pub fn tcp_close<H: ArchHal, A: FrameAllocator, B: NetNicBackend>(
        &mut self,
        conn: NetTcpConn,
        polls_per_try: u32,
        max_retries: u16,
        backend: &mut B,
        alloc: &mut A,
    ) -> Result<(), NetServiceError> {
        self.tcp_close_for_owner::<H, A, B>(0, conn, false, polls_per_try, max_retries, backend, alloc)
    }

    pub fn udp_exchange_raw<H: ArchHal, A: FrameAllocator, B: NetNicBackend>(
        &mut self,
        src_port: u16,
        dst_ipv4: [u8; 4],
        dst_port: u16,
        payload: &[u8],
        out_buf: &mut [u8],
        now_ms: u64,
        max_polls: u32,
        backend: &mut B,
        alloc: &mut A,
    ) -> Result<([u8; 4], u16, usize), NetServiceError> {
        if payload.len() > 1472 {
            return Err(NetServiceError::InvalidArg);
        }
        let mut hdr = NetRpcHeader::new_request(NetRpcOp::UdpSendRecv, 0, now_ms);
        hdr.src_port = src_port;
        hdr.dst_ipv4 = dst_ipv4;
        hdr.dst_port = dst_port;
        hdr.data_len = payload.len() as u32;
        hdr.max_out_len = out_buf.len().min(1536) as u32;
        hdr.timeout_ms = max_polls;
        let rep = self.call_rpc_with_auto_restart::<H, A, B>(hdr, payload, backend, alloc)?;
        let n = (rep.data_len as usize).min(out_buf.len());
        if n > 0
            && read_shm_bytes::<H>(
                &self.rpc_shm_frames,
                USER_NET_RPC_HEADER_BYTES,
                &mut out_buf[..n],
            )
            .is_err()
        {
            return Err(NetServiceError::BufferTooSmall);
        }
        let peer_ip = if rep.dst_ipv4 == [0; 4] { dst_ipv4 } else { rep.dst_ipv4 };
        let peer_port = if rep.dst_port == 0 { dst_port } else { rep.dst_port };
        Ok((peer_ip, peer_port, n))
    }

    pub fn close_owner_sockets<H: ArchHal, A: FrameAllocator, B: NetNicBackend>(
        &mut self,
        owner_pid: u32,
        backend: &mut B,
        alloc: &mut A,
    ) -> Result<u32, NetServiceError> {
        for slot in &mut self.active_tcp_conns {
            if slot.map(|c| c.owner_pid) == Some(owner_pid) {
                *slot = None;
            }
        }
        if !self.is_online() {
            return Ok(0);
        }
        let mut hdr = NetRpcHeader::new_request(NetRpcOp::CloseOwnerSockets, 0, 0);
        hdr.owner_id = owner_pid;
        let rep = self.call_rpc_no_replay::<H, A, B>(hdr, &[], backend, alloc)?;
        Ok(rep.result_u32)
    }

    /// 階段 19B-1 / 26C-1：基於多槽位 TCP 池之分塊串流 HTTP/1.1 與 TLS 1.3 HTTPS 下載器
    /// （支援超過單次 SHM 上限之大型 `.lbp` 套件、`chunked` 編碼與增量 BLAKE3 雜湊）
    #[allow(clippy::too_many_arguments)]
    pub fn http_get_streaming<H: ArchHal, A: FrameAllocator, B: NetNicBackend>(
        &mut self,
        url: &str,
        max_body_bytes: usize,
        now_ms: u64,
        polls_per_try: u32,
        max_retries: u16,
        backend: &mut B,
        alloc: &mut A,
    ) -> Result<NetHttpStreamOutcome, NetServiceError> {
        let cfg = services_net_stack::Tls13ClientConfig::default_client();
        self.http_get_streaming_with_tls::<H, A, B>(
            url,
            max_body_bytes,
            &cfg,
            now_ms,
            polls_per_try,
            max_retries,
            backend,
            alloc,
        )
    }

    /// 階段 26C-1：支援指定 `Tls13ClientConfig`（含葉端憑證 SHA-256 釘選）之串流 HTTP/HTTPS 下載器
    #[allow(clippy::too_many_arguments)]
    pub fn http_get_streaming_with_tls<H: ArchHal, A: FrameAllocator, B: NetNicBackend>(
        &mut self,
        url: &str,
        max_body_bytes: usize,
        tls_cfg: &services_net_stack::Tls13ClientConfig,
        now_ms: u64,
        polls_per_try: u32,
        max_retries: u16,
        backend: &mut B,
        alloc: &mut A,
    ) -> Result<NetHttpStreamOutcome, NetServiceError> {
        self.http_request_streaming_with_tls::<H, A, B>(
            NetHttpMethod::Get,
            url,
            None,
            max_body_bytes,
            tls_cfg,
            now_ms,
            polls_per_try,
            max_retries,
            backend,
            alloc,
        )
    }

    /// 階段 26C-2B：支援 GET / PUT / POST 與二進位請求本文之 TLS 1.3 串流 HTTP/HTTPS 傳輸引擎
    #[allow(clippy::too_many_arguments)]
    pub fn http_request_streaming_with_tls<H: ArchHal, A: FrameAllocator, B: NetNicBackend>(
        &mut self,
        method: NetHttpMethod,
        url: &str,
        req_body: Option<&[u8]>,
        max_body_bytes: usize,
        tls_cfg: &services_net_stack::Tls13ClientConfig,
        now_ms: u64,
        polls_per_try: u32,
        max_retries: u16,
        backend: &mut B,
        alloc: &mut A,
    ) -> Result<NetHttpStreamOutcome, NetServiceError> {
        self.http_request_streaming_with_headers_and_tls::<H, A, B>(
            method,
            url,
            &[],
            None,
            req_body,
            max_body_bytes,
            tls_cfg,
            now_ms,
            polls_per_try,
            max_retries,
            backend,
            alloc,
        )
    }

    /// 階段 X8-B：支援 WebDAV / CalDAV / CardDAV (OPTIONS / PROPFIND) 與自訂標頭之 TLS 1.3 / HTTP/1.1 傳輸引擎
    #[allow(clippy::too_many_arguments)]
    pub fn http_request_streaming_with_headers_and_tls<H: ArchHal, A: FrameAllocator, B: NetNicBackend>(
        &mut self,
        method: NetHttpMethod,
        url: &str,
        extra_headers: &[(&str, &str)],
        content_type: Option<&str>,
        req_body: Option<&[u8]>,
        max_body_bytes: usize,
        tls_cfg: &services_net_stack::Tls13ClientConfig,
        now_ms: u64,
        polls_per_try: u32,
        max_retries: u16,
        backend: &mut B,
        alloc: &mut A,
    ) -> Result<NetHttpStreamOutcome, NetServiceError> {
        use alloc::boxed::Box;
        use alloc::vec::Vec;
        use services_net_stack::tls13::{
            Sha256, Tls13Client, Tls13Scratch, TlsError, TlsTransport, HTTPS_DEFAULT_PORT,
        };

        let trimmed = url.trim();
        let no_frag = match trimmed.find('#') {
            Some(idx) => &trimmed[..idx],
            None => trimmed,
        };
        let (is_tls, rest, default_port) =
            if no_frag.len() >= 9 && no_frag.as_bytes()[..8].eq_ignore_ascii_case(b"https://") {
                (true, &no_frag[8..], HTTPS_DEFAULT_PORT)
            } else if no_frag.len() >= 8 && no_frag.as_bytes()[..7].eq_ignore_ascii_case(b"http://")
            {
                (false, &no_frag[7..], 80u16)
            } else {
                return Err(NetServiceError::InvalidArg);
            };
        if rest.bytes().any(|b| b <= 0x20 || b >= 0x7F) {
            return Err(NetServiceError::InvalidArg);
        }
        let (authority, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        if authority.is_empty() {
            return Err(NetServiceError::InvalidArg);
        }
        let (host, port) = match authority.rfind(':') {
            Some(colon) => {
                let h = &authority[..colon];
                let p_str = &authority[colon + 1..];
                let p: u16 = p_str
                    .parse::<u16>()
                    .map_err(|_| NetServiceError::InvalidArg)?;
                if p == 0 {
                    return Err(NetServiceError::InvalidArg);
                }
                (h, p)
            }
            None => (authority, default_port),
        };
        if host.is_empty() || host.len() > 96 {
            return Err(NetServiceError::InvalidArg);
        }

        fn parse_ipv4_lit(s: &str) -> Option<[u8; 4]> {
            let mut out = [0u8; 4];
            let mut idx = 0usize;
            for part in s.split('.') {
                if idx >= 4 || part.is_empty() {
                    return None;
                }
                out[idx] = part.parse::<u8>().ok()?;
                idx += 1;
            }
            if idx == 4 { Some(out) } else { None }
        }

        struct SupTcpTlsTransport<'a, H: ArchHal, A: FrameAllocator, B: NetNicBackend> {
            sup: &'a mut NetServiceSupervisor,
            conn: NetTcpConn,
            polls_per_try: u32,
            max_retries: u16,
            backend: &'a mut B,
            alloc: &'a mut A,
            _hal: PhantomData<H>,
        }

        impl<H: ArchHal, A: FrameAllocator, B: NetNicBackend> TlsTransport
            for SupTcpTlsTransport<'_, H, A, B>
        {
            type Error = NetServiceError;

            fn tls_send_all(&mut self, data: &[u8]) -> Result<(), Self::Error> {
                let mut off = 0usize;
                while off < data.len() {
                    let take = (data.len() - off).min(4096);
                    self.sup.tcp_send_for_owner::<H, A, B>(
                        0,
                        self.conn,
                        &data[off..off + take],
                        false,
                        self.polls_per_try,
                        self.max_retries,
                        self.backend,
                        self.alloc,
                    )?;
                    off += take;
                }
                Ok(())
            }

            fn tls_recv(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
                let cap = buf.len().min(4096);
                self.sup
                    .tcp_recv_for_owner::<H, A, B>(
                        0,
                        self.conn,
                        &mut buf[..cap],
                        false,
                        self.polls_per_try,
                        self.backend,
                        self.alloc,
                    )
                    .map(|o| o.data_len)
            }
        }

        fn map_tls_stream_err(e: TlsError<NetServiceError>) -> NetServiceError {
            match e {
                TlsError::Transport(ne) => ne,
                TlsError::CertificateVerifyFailed => NetServiceError::TlsCertVerifyFailed,
                _ => NetServiceError::TlsFailed,
            }
        }

        let start_ms = backend.query_info().map(|i| i.now_ms).unwrap_or(now_ms);
        let server_ip = match parse_ipv4_lit(host) {
            Some(ip) => ip,
            None => {
                self.dns_query_a::<H, A, B>(host, start_ms, polls_per_try, backend, alloc)?
                    .resolved_ipv4
            }
        };

        let conn = self
            .tcp_connect_for_owner::<H, A, B>(
                0,
                server_ip,
                port,
                false,
                start_ms,
                polls_per_try,
                max_retries,
                backend,
                alloc,
            )?
            .conn;

        let mut tls_state: Option<(Tls13Client, Box<Tls13Scratch>)> = None;
        let mut peer_cert_sha256: Option<[u8; 32]> = None;

        if is_tls {
            let mut scratch = Box::new(Tls13Scratch::new());
            let mut seed_raw = [0u8; 32];
            seed_raw[0..6].copy_from_slice(&self.cached_status().mac);
            seed_raw[6..10].copy_from_slice(&server_ip);
            seed_raw[10..12].copy_from_slice(&conn.local_port.to_le_bytes());
            seed_raw[12..16].copy_from_slice(&conn.handle.to_le_bytes());
            seed_raw[16..24].copy_from_slice(&start_ms.to_le_bytes());
            let seed_digest = Sha256::hash(&seed_raw);

            let tls_res = {
                let mut tr = SupTcpTlsTransport::<H, A, B> {
                    sup: self,
                    conn,
                    polls_per_try,
                    max_retries,
                    backend,
                    alloc,
                    _hal: PhantomData,
                };
                Tls13Client::connect(&mut tr, &mut scratch, host, tls_cfg, &seed_digest, start_ms)
                    .map_err(map_tls_stream_err)
            };
            match tls_res {
                Ok(client) => {
                    peer_cert_sha256 = client.peer_leaf_cert_sha256();
                    tls_state = Some((client, scratch));
                }
                Err(e) => {
                    let _ =
                        self.tcp_close_for_owner::<H, A, B>(0, conn, true, 16, 1, backend, alloc);
                    return Err(e);
                }
            }
        }

        let body_slice = req_body.unwrap_or(&[]);
        let mut req_bytes = Vec::with_capacity(192 + path.len() + host.len() + body_slice.len());
        req_bytes.extend_from_slice(method.as_bytes());
        req_bytes.extend_from_slice(b" ");
        req_bytes.extend_from_slice(path.as_bytes());
        req_bytes.extend_from_slice(b" HTTP/1.1\r\nHost: ");
        req_bytes.extend_from_slice(host.as_bytes());
        if port != default_port {
            use core::fmt::Write;
            let mut pbuf = alloc::string::String::new();
            let _ = write!(pbuf, ":{}", port);
            req_bytes.extend_from_slice(pbuf.as_bytes());
        }
        req_bytes.extend_from_slice(b"\r\nUser-Agent: LiberateOS/0.1\r\n");
        for &(hk, hv) in extra_headers {
            req_bytes.extend_from_slice(hk.as_bytes());
            req_bytes.extend_from_slice(b": ");
            req_bytes.extend_from_slice(hv.as_bytes());
            req_bytes.extend_from_slice(b"\r\n");
        }
        if !body_slice.is_empty()
            || matches!(
                method,
                NetHttpMethod::Put | NetHttpMethod::Post | NetHttpMethod::Propfind
            )
        {
            use core::fmt::Write;
            let ct = content_type.unwrap_or("application/octet-stream");
            let mut cl_buf = alloc::string::String::new();
            let _ = write!(
                cl_buf,
                "Content-Type: {}\r\nContent-Length: {}\r\n",
                ct,
                body_slice.len()
            );
            req_bytes.extend_from_slice(cl_buf.as_bytes());
        }
        req_bytes.extend_from_slice(b"Connection: close\r\n\r\n");
        if !body_slice.is_empty() {
            req_bytes.extend_from_slice(body_slice);
        }

        let send_res = if let Some((ref mut client, ref mut scratch)) = tls_state {
            let mut tr = SupTcpTlsTransport::<H, A, B> {
                sup: self,
                conn,
                polls_per_try,
                max_retries,
                backend,
                alloc,
                _hal: PhantomData,
            };
            client
                .send_all(&mut tr, scratch, &req_bytes)
                .map_err(map_tls_stream_err)
        } else {
            self.tcp_send_for_owner::<H, A, B>(
                0,
                conn,
                &req_bytes,
                false,
                polls_per_try,
                max_retries,
                backend,
                alloc,
            )
            .map(|_| ())
        };
        if let Err(e) = send_res {
            let _ = self.tcp_close_for_owner::<H, A, B>(0, conn, true, 16, 1, backend, alloc);
            return Err(e);
        }

        let mut rx_chunk = alloc::vec![0u8; 4096];
        let mut hdr_buf: Vec<u8> = Vec::with_capacity(512);
        let hdr_end = loop {
            if let Some(pos) = hdr_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
            if hdr_buf.len() >= 8192 {
                let _ = self.tcp_close_for_owner::<H, A, B>(0, conn, true, 16, 1, backend, alloc);
                return Err(NetServiceError::HttpBadResponse);
            }
            let recv_n = if let Some((ref mut client, ref mut scratch)) = tls_state {
                let mut tr = SupTcpTlsTransport::<H, A, B> {
                    sup: self,
                    conn,
                    polls_per_try,
                    max_retries,
                    backend,
                    alloc,
                    _hal: PhantomData,
                };
                client
                    .recv(&mut tr, scratch, &mut rx_chunk)
                    .map_err(map_tls_stream_err)
            } else {
                self.tcp_recv_for_owner::<H, A, B>(
                    0,
                    conn,
                    &mut rx_chunk,
                    false,
                    polls_per_try,
                    backend,
                    alloc,
                )
                .map(|o| o.data_len)
            };
            match recv_n {
                Ok(0) => {
                    let _ =
                        self.tcp_close_for_owner::<H, A, B>(0, conn, true, 16, 1, backend, alloc);
                    return Err(NetServiceError::HttpBadResponse);
                }
                Ok(n) => {
                    hdr_buf.extend_from_slice(&rx_chunk[..n]);
                }
                Err(e) => {
                    let _ =
                        self.tcp_close_for_owner::<H, A, B>(0, conn, true, 16, 1, backend, alloc);
                    return Err(e);
                }
            }
        };

        let hdr_text = match core::str::from_utf8(&hdr_buf[..hdr_end]) {
            Ok(s) => s,
            Err(_) => {
                let _ = self.tcp_close_for_owner::<H, A, B>(0, conn, true, 16, 1, backend, alloc);
                return Err(NetServiceError::HttpBadResponse);
            }
        };
        let mut lines = hdr_text.split("\r\n");
        let status_line = lines.next().unwrap_or("");
        if !status_line.starts_with("HTTP/1.") {
            let _ = self.tcp_close_for_owner::<H, A, B>(0, conn, true, 16, 1, backend, alloc);
            return Err(NetServiceError::HttpBadResponse);
        }
        let status_code = match status_line
            .split_ascii_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
        {
            Some(code) => code,
            None => {
                let _ = self.tcp_close_for_owner::<H, A, B>(0, conn, true, 16, 1, backend, alloc);
                return Err(NetServiceError::HttpBadResponse);
            }
        };

        let mut content_length: Option<usize> = if status_code == 204 || status_code == 304 {
            Some(0)
        } else {
            None
        };
        let mut is_chunked = false;
        for line in lines {
            if let Some(colon) = line.find(':') {
                let k = line[..colon].trim();
                let v = line[colon + 1..].trim();
                if k.eq_ignore_ascii_case("content-length") {
                    let cl = match v.parse::<usize>() {
                        Ok(n) => n,
                        Err(_) => {
                            let _ = self.tcp_close_for_owner::<H, A, B>(
                                0, conn, true, 16, 1, backend, alloc,
                            );
                            return Err(NetServiceError::HttpBadResponse);
                        }
                    };
                    if cl > max_body_bytes {
                        let _ = self.tcp_close_for_owner::<H, A, B>(
                            0, conn, true, 16, 1, backend, alloc,
                        );
                        return Err(NetServiceError::BufferTooSmall);
                    }
                    content_length = Some(cl);
                } else if k.eq_ignore_ascii_case("transfer-encoding")
                    && v.as_bytes()
                        .windows(7)
                        .any(|w| w.eq_ignore_ascii_case(b"chunked"))
                {
                    is_chunked = true;
                }
            }
        }

        #[derive(Copy, Clone, PartialEq, Eq)]
        enum ChunkPhase {
            Size { acc: usize, digits: u8 },
            Ext { size: usize },
            SizeLf { size: usize },
            Data { rem: usize },
            DataCr,
            DataLf,
            TrailerLineStart,
            TrailerLine,
            TrailerEndLf,
            Done,
        }

        fn feed_chunked_bytes(
            phase: &mut ChunkPhase,
            mut src: &[u8],
            body: &mut Vec<u8>,
            hasher: &mut crate::crypto::Blake3Hasher,
            max_body_bytes: usize,
        ) -> Result<(), NetServiceError> {
            while !src.is_empty() && *phase != ChunkPhase::Done {
                match *phase {
                    ChunkPhase::Size { mut acc, mut digits } => {
                        let b = src[0];
                        src = &src[1..];
                        let nib = match b {
                            b'0'..=b'9' => Some((b - b'0') as usize),
                            b'a'..=b'f' => Some((b - b'a' + 10) as usize),
                            b'A'..=b'F' => Some((b - b'A' + 10) as usize),
                            _ => None,
                        };
                        if let Some(d) = nib {
                            if digits >= 12 {
                                return Err(NetServiceError::HttpBadResponse);
                            }
                            acc = acc
                                .checked_mul(16)
                                .and_then(|v| v.checked_add(d))
                                .ok_or(NetServiceError::HttpBadResponse)?;
                            digits += 1;
                            *phase = ChunkPhase::Size { acc, digits };
                        } else if b == b';' && digits > 0 {
                            *phase = ChunkPhase::Ext { size: acc };
                        } else if b == b'\r' && digits > 0 {
                            *phase = ChunkPhase::SizeLf { size: acc };
                        } else if b == b' ' || b == b'\t' {
                            *phase = ChunkPhase::Size { acc, digits };
                        } else {
                            return Err(NetServiceError::HttpBadResponse);
                        }
                    }
                    ChunkPhase::Ext { size } => {
                        let b = src[0];
                        src = &src[1..];
                        if b == b'\r' {
                            *phase = ChunkPhase::SizeLf { size };
                        }
                    }
                    ChunkPhase::SizeLf { size } => {
                        let b = src[0];
                        src = &src[1..];
                        if b != b'\n' {
                            return Err(NetServiceError::HttpBadResponse);
                        }
                        if size == 0 {
                            *phase = ChunkPhase::TrailerLineStart;
                        } else {
                            if body.len().saturating_add(size) > max_body_bytes {
                                return Err(NetServiceError::BufferTooSmall);
                            }
                            *phase = ChunkPhase::Data { rem: size };
                        }
                    }
                    ChunkPhase::Data { rem } => {
                        let take = rem.min(src.len());
                        let part = &src[..take];
                        hasher.update(part);
                        body.extend_from_slice(part);
                        src = &src[take..];
                        if rem == take {
                            *phase = ChunkPhase::DataCr;
                        } else {
                            *phase = ChunkPhase::Data { rem: rem - take };
                        }
                    }
                    ChunkPhase::DataCr => {
                        let b = src[0];
                        src = &src[1..];
                        if b != b'\r' {
                            return Err(NetServiceError::HttpBadResponse);
                        }
                        *phase = ChunkPhase::DataLf;
                    }
                    ChunkPhase::DataLf => {
                        let b = src[0];
                        src = &src[1..];
                        if b != b'\n' {
                            return Err(NetServiceError::HttpBadResponse);
                        }
                        *phase = ChunkPhase::Size { acc: 0, digits: 0 };
                    }
                    ChunkPhase::TrailerLineStart => {
                        let b = src[0];
                        src = &src[1..];
                        if b == b'\r' {
                            *phase = ChunkPhase::TrailerEndLf;
                        } else {
                            *phase = ChunkPhase::TrailerLine;
                        }
                    }
                    ChunkPhase::TrailerLine => {
                        let b = src[0];
                        src = &src[1..];
                        if b == b'\n' {
                            *phase = ChunkPhase::TrailerLineStart;
                        }
                    }
                    ChunkPhase::TrailerEndLf => {
                        let b = src[0];
                        src = &src[1..];
                        if b != b'\n' {
                            return Err(NetServiceError::HttpBadResponse);
                        }
                        *phase = ChunkPhase::Done;
                    }
                    ChunkPhase::Done => break,
                }
            }
            Ok(())
        }

        let mut body: Vec<u8> = Vec::with_capacity(content_length.unwrap_or(4096).min(65536));
        let mut hasher = crate::crypto::Blake3Hasher::new();
        let mut cphase = ChunkPhase::Size { acc: 0, digits: 0 };

        let initial_body = &hdr_buf[hdr_end + 4..];
        if !initial_body.is_empty() {
            if is_chunked {
                if let Err(e) = feed_chunked_bytes(
                    &mut cphase,
                    initial_body,
                    &mut body,
                    &mut hasher,
                    max_body_bytes,
                ) {
                    let _ =
                        self.tcp_close_for_owner::<H, A, B>(0, conn, true, 16, 1, backend, alloc);
                    return Err(e);
                }
            } else {
                let limit = content_length.unwrap_or(max_body_bytes);
                let take = initial_body.len().min(limit);
                if take > max_body_bytes {
                    let _ =
                        self.tcp_close_for_owner::<H, A, B>(0, conn, true, 16, 1, backend, alloc);
                    return Err(NetServiceError::BufferTooSmall);
                }
                hasher.update(&initial_body[..take]);
                body.extend_from_slice(&initial_body[..take]);
            }
        }

        loop {
            if is_chunked {
                if cphase == ChunkPhase::Done {
                    break;
                }
            } else if let Some(cl) = content_length {
                if body.len() >= cl {
                    break;
                }
            }

            let recv_n = if let Some((ref mut client, ref mut scratch)) = tls_state {
                let mut tr = SupTcpTlsTransport::<H, A, B> {
                    sup: self,
                    conn,
                    polls_per_try,
                    max_retries,
                    backend,
                    alloc,
                    _hal: PhantomData,
                };
                client
                    .recv(&mut tr, scratch, &mut rx_chunk)
                    .map_err(map_tls_stream_err)
            } else {
                self.tcp_recv_for_owner::<H, A, B>(
                    0,
                    conn,
                    &mut rx_chunk,
                    false,
                    polls_per_try,
                    backend,
                    alloc,
                )
                .map(|o| o.data_len)
            };

            match recv_n {
                Ok(0) => {
                    if is_chunked && cphase != ChunkPhase::Done {
                        let _ = self.tcp_close_for_owner::<H, A, B>(
                            0, conn, true, 16, 1, backend, alloc,
                        );
                        return Err(NetServiceError::HttpBadResponse);
                    }
                    if let Some(cl) = content_length {
                        if body.len() < cl {
                            let _ = self.tcp_close_for_owner::<H, A, B>(
                                0, conn, true, 16, 1, backend, alloc,
                            );
                            return Err(NetServiceError::HttpBadResponse);
                        }
                    }
                    break;
                }
                Ok(n) => {
                    let slice = &rx_chunk[..n];
                    if is_chunked {
                        if let Err(e) = feed_chunked_bytes(
                            &mut cphase,
                            slice,
                            &mut body,
                            &mut hasher,
                            max_body_bytes,
                        ) {
                            let _ = self.tcp_close_for_owner::<H, A, B>(
                                0, conn, true, 16, 1, backend, alloc,
                            );
                            return Err(e);
                        }
                    } else if let Some(cl) = content_length {
                        let take = slice.len().min(cl - body.len());
                        hasher.update(&slice[..take]);
                        body.extend_from_slice(&slice[..take]);
                    } else {
                        if body.len().saturating_add(slice.len()) > max_body_bytes {
                            let _ = self.tcp_close_for_owner::<H, A, B>(
                                0, conn, true, 16, 1, backend, alloc,
                            );
                            return Err(NetServiceError::BufferTooSmall);
                        }
                        hasher.update(slice);
                        body.extend_from_slice(slice);
                    }
                }
                Err(e) => {
                    let _ =
                        self.tcp_close_for_owner::<H, A, B>(0, conn, true, 16, 1, backend, alloc);
                    return Err(e);
                }
            }
        }

        if let Some((ref mut client, ref mut scratch)) = tls_state {
            let mut tr = SupTcpTlsTransport::<H, A, B> {
                sup: self,
                conn,
                polls_per_try,
                max_retries,
                backend,
                alloc,
                _hal: PhantomData,
            };
            client.send_close_notify(&mut tr, scratch);
        }

        let _ = self.tcp_close_for_owner::<H, A, B>(0, conn, false, 64, 2, backend, alloc);
        let end_ms = backend.query_info().map(|i| i.now_ms).unwrap_or(start_ms);
        let blake3_digest = hasher.finalize();

        Ok(NetHttpStreamOutcome {
            status_code,
            server_ip,
            port,
            chunked: is_chunked,
            tls: is_tls,
            peer_cert_sha256,
            body,
            blake3_digest,
            rtt_ms: end_ms.saturating_sub(start_ms) as u32,
        })
    }

    pub fn http_get<H: ArchHal, A: FrameAllocator, B: NetNicBackend>(
        &mut self,
        url: &str,
        out_buf: &mut [u8],
        now_ms: u64,
        polls_per_try: u32,
        max_retries: u16,
        backend: &mut B,
        alloc: &mut A,
    ) -> Result<NetHttpOutcome, NetServiceError> {
        let mut hdr = NetRpcHeader::new_request(NetRpcOp::HttpGet, 0, now_ms);
        hdr.timeout_ms = polls_per_try;
        hdr.flags = max_retries;
        hdr.max_out_len = out_buf.len().min(USER_NET_RPC_MAX_DATA) as u32;
        let url_bytes = url.as_bytes();
        let in_data: &[u8] = if hdr.set_name(url) {
            &[]
        } else if url_bytes.len() <= 512 {
            hdr.data_len = url_bytes.len() as u32;
            url_bytes
        } else {
            return Err(NetServiceError::InvalidArg);
        };
        let rep = self.call_rpc_with_auto_restart::<H, A, B>(hdr, in_data, backend, alloc)?;
        let n = (rep.data_len as usize).min(out_buf.len());
        if n > 0
            && read_shm_bytes::<H>(
                &self.rpc_shm_frames,
                USER_NET_RPC_HEADER_BYTES,
                &mut out_buf[..n],
            )
            .is_err()
        {
            return Err(NetServiceError::BufferTooSmall);
        }
        Ok(NetHttpOutcome {
            status_code: rep.result_u32 as u16,
            server_ip: rep.dst_ipv4,
            port: rep.dst_port,
            body_len: n,
            total_body_seen: rep.max_out_len as usize,
            truncated: (rep.flags & 1) != 0,
            chunked: (rep.flags & 2) != 0,
            tls: (rep.flags & NET_RPC_FLAG_HTTP_TLS) != 0,
            rtt_ms: rep.rtt_ms,
        })
    }
}

/// 將 `NetServiceSupervisor` 對接至 `linux_abi::SandboxNetBackend` 之零 unsafe 適配器
pub struct NetSupervisorSandboxAdapter<'a, H: ArchHal, A: FrameAllocator, B: NetNicBackend> {
    pub sup: &'a mut NetServiceSupervisor,
    pub backend: &'a mut B,
    pub alloc: &'a mut A,
    pub now_ms: u64,
    pub blocking_polls: u32,
    pub max_retries: u16,
    _hal: PhantomData<H>,
}

impl<'a, H: ArchHal, A: FrameAllocator, B: NetNicBackend> NetSupervisorSandboxAdapter<'a, H, A, B> {
    pub fn new(
        sup: &'a mut NetServiceSupervisor,
        backend: &'a mut B,
        alloc: &'a mut A,
        now_ms: u64,
    ) -> Self {
        Self {
            sup,
            backend,
            alloc,
            now_ms,
            blocking_polls: 256,
            max_retries: 3,
            _hal: PhantomData,
        }
    }
}

impl<'a, H: ArchHal, A: FrameAllocator, B: NetNicBackend> SandboxNetBackend
    for NetSupervisorSandboxAdapter<'a, H, A, B>
{
    fn net_tcp_connect(
        &mut self,
        owner_pid: u32,
        dst_ip: [u8; 4],
        dst_port: u16,
        nonblocking: bool,
    ) -> Result<NetTcpConnectOutcome, NetServiceError> {
        let polls = if nonblocking { 32 } else { self.blocking_polls };
        self.sup.tcp_connect_for_owner::<H, A, B>(
            owner_pid,
            dst_ip,
            dst_port,
            nonblocking,
            self.now_ms,
            polls,
            self.max_retries,
            self.backend,
            self.alloc,
        )
    }

    fn net_tcp_send(
        &mut self,
        owner_pid: u32,
        conn: NetTcpConn,
        data: &[u8],
        nonblocking: bool,
    ) -> Result<usize, NetServiceError> {
        let polls = if nonblocking { 16 } else { self.blocking_polls };
        self.sup.tcp_send_for_owner::<H, A, B>(
            owner_pid,
            conn,
            data,
            nonblocking,
            polls,
            self.max_retries,
            self.backend,
            self.alloc,
        )
    }

    fn net_tcp_recv(
        &mut self,
        owner_pid: u32,
        conn: NetTcpConn,
        out_buf: &mut [u8],
        nonblocking: bool,
    ) -> Result<NetTcpRecvOutcome, NetServiceError> {
        let polls = if nonblocking { 16 } else { self.blocking_polls };
        self.sup.tcp_recv_for_owner::<H, A, B>(
            owner_pid,
            conn,
            out_buf,
            nonblocking,
            polls,
            self.backend,
            self.alloc,
        )
    }

    fn net_tcp_poll(
        &mut self,
        owner_pid: u32,
        conn: NetTcpConn,
    ) -> Result<NetTcpPollStatus, NetServiceError> {
        self.sup
            .tcp_poll_for_owner::<H, A, B>(owner_pid, conn, 8, self.backend, self.alloc)
    }

    fn net_tcp_close(
        &mut self,
        owner_pid: u32,
        conn: NetTcpConn,
        nonblocking: bool,
    ) -> Result<(), NetServiceError> {
        let polls = if nonblocking { 16 } else { self.blocking_polls };
        self.sup.tcp_close_for_owner::<H, A, B>(
            owner_pid,
            conn,
            nonblocking,
            polls,
            self.max_retries,
            self.backend,
            self.alloc,
        )
    }

    fn net_udp_exchange(
        &mut self,
        _owner_pid: u32,
        src_port: u16,
        dst_ip: [u8; 4],
        dst_port: u16,
        payload: &[u8],
        out_buf: &mut [u8],
    ) -> Result<([u8; 4], u16, usize), NetServiceError> {
        self.sup.udp_exchange_raw::<H, A, B>(
            src_port,
            dst_ip,
            dst_port,
            payload,
            out_buf,
            self.now_ms,
            self.blocking_polls,
            self.backend,
            self.alloc,
        )
    }

    fn net_close_owner(&mut self, owner_pid: u32) {
        let _ = self
            .sup
            .close_owner_sockets::<H, A, B>(owner_pid, self.backend, self.alloc);
    }

    fn vm_map_zeroed_page(
        &mut self,
        pt_root: PhysAddr,
        vaddr: u64,
        perms: crate::vmm::MapPerms,
    ) -> Result<PhysAddr, i64> {
        crate::linux_abi::vm_helper_map_zeroed_page::<H, A>(self.alloc, pt_root, vaddr, perms)
    }

    fn vm_protect_page(
        &mut self,
        pt_root: PhysAddr,
        vaddr: u64,
        paddr: PhysAddr,
        perms: crate::vmm::MapPerms,
    ) -> Result<(), i64> {
        crate::linux_abi::vm_helper_protect_page::<H, A>(self.alloc, pt_root, vaddr, paddr, perms)
    }

    fn vm_unmap_and_free_page(
        &mut self,
        pt_root: PhysAddr,
        vaddr: u64,
        paddr: PhysAddr,
    ) -> Result<(), i64> {
        crate::linux_abi::vm_helper_unmap_and_free_page::<H, A>(self.alloc, pt_root, vaddr, paddr)
    }

    fn vm_arch_vmar_limit(&self) -> u64 {
        crate::usermode::user_space_limit_for_mode(H::mmu_mode())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::ipc_proto::USER_NET_FAULT_INJECT_VADDR;
    use crate::vmm::PAGE_4K;
    use kernel_hal::MockHal;
    use std::collections::VecDeque;

    struct NetRecyclingAlloc {
        next_pa: PhysAddr,
        free_list: Vec<PhysAddr>,
        allocated: usize,
        freed: usize,
    }

    impl NetRecyclingAlloc {
        fn new(base_pa: PhysAddr) -> Self {
            Self {
                next_pa: base_pa,
                free_list: Vec::new(),
                allocated: 0,
                freed: 0,
            }
        }

        fn live_frames(&self) -> usize {
            self.allocated - self.freed
        }
    }

    impl FrameAllocator for NetRecyclingAlloc {
        fn alloc_frame_4k(&mut self) -> Option<PhysAddr> {
            self.allocated += 1;
            if let Some(pa) = self.free_list.pop() {
                Some(pa)
            } else {
                let pa = self.next_pa;
                self.next_pa += PAGE_4K;
                Some(pa)
            }
        }

        fn free_frame_4k(&mut self, paddr: PhysAddr) {
            self.freed += 1;
            self.free_list.push(paddr);
        }
    }

    fn rfc1071_checksum(data: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        let mut i = 0usize;
        while i + 1 < data.len() {
            sum = sum.wrapping_add(u16::from_be_bytes([data[i], data[i + 1]]) as u32);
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

    fn udp_checksum(src: [u8; 4], dst: [u8; 4], seg: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        sum = sum.wrapping_add(u16::from_be_bytes([src[0], src[1]]) as u32);
        sum = sum.wrapping_add(u16::from_be_bytes([src[2], src[3]]) as u32);
        sum = sum.wrapping_add(u16::from_be_bytes([dst[0], dst[1]]) as u32);
        sum = sum.wrapping_add(u16::from_be_bytes([dst[2], dst[3]]) as u32);
        sum = sum.wrapping_add(17u32);
        sum = sum.wrapping_add((seg.len() as u16) as u32);
        let mut i = 0usize;
        while i + 1 < seg.len() {
            sum = sum.wrapping_add(u16::from_be_bytes([seg[i], seg[i + 1]]) as u32);
            i += 2;
        }
        if i < seg.len() {
            sum = sum.wrapping_add((seg[i] as u32) << 8);
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        let r = !(sum as u16);
        if r == 0 { 0xFFFF } else { r }
    }

    const TEST_NIC_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x18, 0xB3, 0x15];
    const TEST_GW_MAC: [u8; 6] = [0x52, 0x55, 0x0A, 0x00, 0x02, 0x02];

    struct VirtualSlirpNic {
        now_ms: u64,
        tx_packets: u64,
        rx_packets: u64,
        rx_q: VecDeque<Vec<u8>>,
        dns_answer: [u8; 4],
    }

    impl VirtualSlirpNic {
        fn new() -> Self {
            Self {
                now_ms: 10_000,
                tx_packets: 0,
                rx_packets: 0,
                rx_q: VecDeque::new(),
                dns_answer: [203, 0, 113, 42],
            }
        }

        fn push_ipv4(&mut self, dst_mac: [u8; 6], src: [u8; 4], dst: [u8; 4], proto: u8, l4: &[u8]) {
            let ip_total = 20 + l4.len();
            let mut f = alloc::vec![0u8; 14 + ip_total];
            f[0..6].copy_from_slice(&dst_mac);
            f[6..12].copy_from_slice(&TEST_GW_MAC);
            f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
            let ip = &mut f[14..34];
            ip[0] = 0x45;
            ip[2..4].copy_from_slice(&(ip_total as u16).to_be_bytes());
            ip[8] = 64;
            ip[9] = proto;
            ip[12..16].copy_from_slice(&src);
            ip[16..20].copy_from_slice(&dst);
            let c = rfc1071_checksum(ip);
            ip[10..12].copy_from_slice(&c.to_be_bytes());
            f[34..].copy_from_slice(l4);
            self.rx_q.push_back(f);
        }
    }

    impl NetNicBackend for VirtualSlirpNic {
        fn query_info(&mut self) -> Result<NicBackendInfo, i32> {
            Ok(NicBackendInfo {
                mac: TEST_NIC_MAC,
                link_up: true,
                now_ms: self.now_ms,
                tx_packets: self.tx_packets,
                rx_packets: self.rx_packets,
            })
        }

        fn tx_frame(&mut self, frame: &[u8]) -> Result<(), i32> {
            self.tx_packets += 1;
            self.now_ms += 4;
            if frame.len() < 14 {
                return Err(NET_RPC_ERR_INVALID_ARG);
            }
            let src_mac: [u8; 6] = frame[6..12].try_into().unwrap();
            let etype = u16::from_be_bytes([frame[12], frame[13]]);
            if etype == 0x0806 && frame.len() >= 42 {
                let a = &frame[14..42];
                if u16::from_be_bytes([a[6], a[7]]) == 1 {
                    let spa: [u8; 4] = a[14..18].try_into().unwrap();
                    let tpa: [u8; 4] = a[24..28].try_into().unwrap();
                    if tpa == [10, 0, 2, 2] || tpa == [10, 0, 2, 3] {
                        let mut f = alloc::vec![0u8; 42];
                        f[0..6].copy_from_slice(&src_mac);
                        f[6..12].copy_from_slice(&TEST_GW_MAC);
                        f[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
                        let r = &mut f[14..42];
                        r[0..2].copy_from_slice(&1u16.to_be_bytes());
                        r[2..4].copy_from_slice(&0x0800u16.to_be_bytes());
                        r[4] = 6;
                        r[5] = 4;
                        r[6..8].copy_from_slice(&2u16.to_be_bytes());
                        r[8..14].copy_from_slice(&TEST_GW_MAC);
                        r[14..18].copy_from_slice(&tpa);
                        r[18..24].copy_from_slice(&src_mac);
                        r[24..28].copy_from_slice(&spa);
                        self.rx_q.push_back(f);
                    }
                }
            } else if etype == 0x0800 && frame.len() >= 34 {
                let ip = &frame[14..];
                let proto = ip[9];
                let sip: [u8; 4] = ip[12..16].try_into().unwrap();
                let dip: [u8; 4] = ip[16..20].try_into().unwrap();
                let l4 = &ip[20..];
                if proto == 1 && l4.len() >= 8 && l4[0] == 8 {
                    let mut rep = l4.to_vec();
                    rep[0] = 0;
                    rep[2..4].fill(0);
                    let c = rfc1071_checksum(&rep);
                    rep[2..4].copy_from_slice(&c.to_be_bytes());
                    self.push_ipv4(src_mac, dip, sip, 1, &rep);
                } else if proto == 17 && l4.len() >= 20 {
                    let cport = u16::from_be_bytes([l4[0], l4[1]]);
                    let dport = u16::from_be_bytes([l4[2], l4[3]]);
                    if dport == 53 {
                        let mut dns = l4[8..].to_vec();
                        dns[2] = 0x81;
                        dns[3] = 0x80;
                        dns[6..8].copy_from_slice(&1u16.to_be_bytes());
                        dns.extend_from_slice(&[
                            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4,
                            self.dns_answer[0], self.dns_answer[1], self.dns_answer[2],
                            self.dns_answer[3],
                        ]);
                        let ulen = (8 + dns.len()) as u16;
                        let mut udp = alloc::vec![0u8; ulen as usize];
                        udp[0..2].copy_from_slice(&53u16.to_be_bytes());
                        udp[2..4].copy_from_slice(&cport.to_be_bytes());
                        udp[4..6].copy_from_slice(&ulen.to_be_bytes());
                        udp[8..].copy_from_slice(&dns);
                        let c = udp_checksum(dip, sip, &udp);
                        udp[6..8].copy_from_slice(&c.to_be_bytes());
                        self.push_ipv4(src_mac, dip, sip, 17, &udp);
                    }
                }
            }
            Ok(())
        }

        fn rx_poll_frame(&mut self, dst: &mut [u8]) -> Result<Option<usize>, i32> {
            let Some(pkt) = self.rx_q.pop_front() else {
                return Ok(None);
            };
            if pkt.len() > dst.len() {
                return Err(NET_RPC_ERR_BUF_TOO_SMALL);
            }
            dst[..pkt.len()].copy_from_slice(&pkt);
            self.rx_packets += 1;
            self.now_ms += 1;
            Ok(Some(pkt.len()))
        }
    }

    fn load_real_riscv64_netd_lbp() -> Vec<u8> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../build/pkgs/riscv64/sys-netd.lbp");
        std::fs::read(&path).unwrap_or_else(|e| {
            panic!("failed to read real riscv64 sys-netd.lbp at {:?}: {}", path, e)
        })
    }

    #[test]
    fn verify_step18b3_real_userspace_netd_elf_arp_icmp_dns_and_pf_crash_restart_zero_leak() {
        let lbp = load_real_riscv64_netd_lbp();
        let mut alloc = NetRecyclingAlloc::new(0x1800_0000);
        let mut nic = VirtualSlirpNic::new();
        let mut sup = NetServiceSupervisor::new();

        let pid1 = sup
            .boot_from_lbp_bytes::<MockHal, _>(&lbp, &mut alloc)
            .expect("boot real riscv64/sys-netd.lbp");
        assert_eq!(pid1, 1);
        assert!(sup.is_online());
        assert_eq!(sup.active_guest_arch(), Some(TargetCpuArch::Riscv64));
        let frames_before_crash = alloc.live_frames();
        assert!(frames_before_crash > USER_NET_RPC_SHM_PAGES + USER_NET_NIC_SHM_PAGES);

        // 1) Daemon Ping + GetStatus
        let cookie = sup.ping_daemon::<MockHal, _, _>(&mut nic, &mut alloc).expect("ping_daemon");
        assert_eq!(cookie, 0x4E45_5444); // "NETD"
        let st = sup.get_status::<MockHal, _, _>(&mut nic, &mut alloc).expect("get_status");
        assert!(st.nic_online && st.link_up);
        assert_eq!(st.mac, TEST_NIC_MAC);
        assert_eq!(st.ipv4, [10, 0, 2, 15]);
        assert_eq!(st.gateway, [10, 0, 2, 2]);

        // 2) 真實 riscv64 netd 執行 ARP + ICMP Ping 10.0.2.2
        let p1 = sup
            .icmp_ping::<MockHal, _, _>([10, 0, 2, 2], b"step18b3", 10_000, 64, &mut nic, &mut alloc)
            .expect("icmp_ping 10.0.2.2");
        assert_eq!(p1.seq, 1);
        assert_eq!(p1.ttl, 64);
        assert_eq!(p1.payload_len, 8);
        assert!(p1.rtt_ms >= 4);

        // 3) 真實 riscv64 netd 執行 UDP:53 DNS A 記錄查詢
        let dns = sup
            .dns_query_a::<MockHal, _, _>("liberate.os", nic.now_ms, 64, &mut nic, &mut alloc)
            .expect("dns_query_a");
        assert_eq!(dns.resolved_ipv4, [203, 0, 113, 42]);

        // 4) 注入 DebugCrash 觸發防護頁 0x00C0_0042 硬體 #PF，驗證零洩漏回收與自動重啟
        let crash_rep = sup
            .inject_debug_crash::<MockHal, _, _>(&mut nic, &mut alloc)
            .expect("inject_debug_crash auto restart");
        assert_eq!(crash_rep.crashed_pid, 1);
        assert_eq!(crash_rep.restarted_pid, 2);
        assert_eq!(crash_rep.reason, TrapReason::PageFault);
        assert_eq!(crash_rep.fault_vaddr, USER_NET_FAULT_INJECT_VADDR);
        assert!(crash_rep.reclaimed_frames > 0);
        assert_eq!(sup.active_pid(), Some(2));
        assert_eq!(sup.crash_count(), 1);
        assert_eq!(sup.restart_count(), 1);
        assert_eq!(
            alloc.live_frames(),
            frames_before_crash,
            "zero frame leak across netd crash + restart"
        );

        // 5) 重啟後新 PID 立即恢復 ICMP Ping 連網
        let p2 = sup
            .icmp_ping::<MockHal, _, _>([10, 0, 2, 2], b"healed", nic.now_ms, 64, &mut nic, &mut alloc)
            .expect("icmp_ping after self-heal");
        assert_eq!(p2.seq, 1, "fresh netd instance restarted seq");
        assert_eq!(p2.ttl, 64);

        // 6) 完整關閉與全頁框歸還
        let _ = sup.shutdown_and_free_all::<MockHal, _>(&mut alloc);
        assert!(!sup.is_online());
        assert_eq!(alloc.live_frames(), 0, "zero total frame leak after netd shutdown");
    }

    #[test]
    fn verify_step18b3_netd_mid_request_unexpected_fault_auto_replays_rpc_transparently() {
        let lbp = load_real_riscv64_netd_lbp();
        let mut alloc = NetRecyclingAlloc::new(0x1900_0000);
        let mut nic = VirtualSlirpNic::new();
        let mut sup = NetServiceSupervisor::new();

        let pid1 = sup
            .boot_from_lbp_bytes::<MockHal, _>(&lbp, &mut alloc)
            .expect("boot netd");
        assert_eq!(pid1, 1);
        let baseline_frames = alloc.live_frames();

        // 在發起真實 ICMP Ping 前故意將當前行程 PC 指向 Supervisor-only Guard Page 模擬請求途中突發 #PF
        if let Some(ref mut p) = sup.proc {
            if let Some(ref mut rv) = p.rv64_cpu {
                rv.pc = USER_NET_FAULT_INJECT_VADDR;
            }
            p.ctx.pc = USER_NET_FAULT_INJECT_VADDR;
        }

        // 呼叫端完全無感知：Supervisor 自動捕捉 #PF、回收 PID 1、重啟 PID 2 並透明重播 Ping 請求
        let ping_ok = sup
            .icmp_ping::<MockHal, _, _>([10, 0, 2, 2], b"replay", 10_000, 64, &mut nic, &mut alloc)
            .expect("transparent replay must succeed after unexpected mid-request fault");
        assert_eq!(ping_ok.ttl, 64);
        assert_eq!(ping_ok.payload_len, 6);
        assert_eq!(sup.active_pid(), Some(2));
        assert_eq!(sup.crash_count(), 1);
        assert_eq!(sup.restart_count(), 1);
        assert_eq!(alloc.live_frames(), baseline_frames);

        let _ = sup.shutdown_and_free_all::<MockHal, _>(&mut alloc);
        assert_eq!(alloc.live_frames(), 0);
    }

    struct VirtualTransportNic {
        now_ms: u64,
        tx_packets: u64,
        rx_packets: u64,
        rx_q: VecDeque<Vec<u8>>,
        gw_mac: [u8; 6],
        gw_ip: [u8; 4],
        offer_ip: [u8; 4],
        dns_answer: [u8; 4],
        cli_port: u16,
        srv_seq: u32,
        expected_cli_seq: u32,
        data_pkts_seen: usize,
        tcp_req_buf: Vec<u8>,
        http_replied: bool,
    }

    impl VirtualTransportNic {
        fn new() -> Self {
            Self {
                now_ms: 20_000,
                tx_packets: 0,
                rx_packets: 0,
                rx_q: VecDeque::new(),
                gw_mac: [0x52, 0x55, 0xC0, 0xA8, 0x32, 0x01],
                gw_ip: [192, 168, 50, 1],
                offer_ip: [192, 168, 50, 42],
                dns_answer: [192, 168, 50, 1],
                cli_port: 0,
                srv_seq: 0x3000_0000,
                expected_cli_seq: 0,
                data_pkts_seen: 0,
                tcp_req_buf: Vec::new(),
                http_replied: false,
            }
        }

        fn tcp_csum(src: [u8; 4], dst: [u8; 4], seg: &[u8]) -> u16 {
            let mut sum: u32 = 0;
            sum = sum.wrapping_add(u16::from_be_bytes([src[0], src[1]]) as u32);
            sum = sum.wrapping_add(u16::from_be_bytes([src[2], src[3]]) as u32);
            sum = sum.wrapping_add(u16::from_be_bytes([dst[0], dst[1]]) as u32);
            sum = sum.wrapping_add(u16::from_be_bytes([dst[2], dst[3]]) as u32);
            sum = sum.wrapping_add(6u32);
            sum = sum.wrapping_add((seg.len() as u16) as u32);
            let mut i = 0usize;
            while i + 1 < seg.len() {
                sum = sum.wrapping_add(u16::from_be_bytes([seg[i], seg[i + 1]]) as u32);
                i += 2;
            }
            if i < seg.len() {
                sum = sum.wrapping_add((seg[i] as u32) << 8);
            }
            while (sum >> 16) != 0 {
                sum = (sum & 0xFFFF) + (sum >> 16);
            }
            !(sum as u16)
        }

        fn push_ipv4(&mut self, dst_mac: [u8; 6], src: [u8; 4], dst: [u8; 4], proto: u8, l4: &[u8]) {
            let ip_total = 20 + l4.len();
            let mut f = alloc::vec![0u8; 14 + ip_total];
            f[0..6].copy_from_slice(&dst_mac);
            f[6..12].copy_from_slice(&self.gw_mac);
            f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
            let ip = &mut f[14..34];
            ip[0] = 0x45;
            ip[2..4].copy_from_slice(&(ip_total as u16).to_be_bytes());
            ip[8] = 64;
            ip[9] = proto;
            ip[12..16].copy_from_slice(&src);
            ip[16..20].copy_from_slice(&dst);
            let c = rfc1071_checksum(ip);
            ip[10..12].copy_from_slice(&c.to_be_bytes());
            f[34..].copy_from_slice(l4);
            self.rx_q.push_back(f);
        }

        fn push_tcp(&mut self, dst_mac: [u8; 6], sport: u16, dport: u16, seq: u32, ack: u32, flags: u8, payload: &[u8]) {
            let mut seg = alloc::vec![0u8; 20 + payload.len()];
            seg[0..2].copy_from_slice(&sport.to_be_bytes());
            seg[2..4].copy_from_slice(&dport.to_be_bytes());
            seg[4..8].copy_from_slice(&seq.to_be_bytes());
            seg[8..12].copy_from_slice(&ack.to_be_bytes());
            seg[12] = 0x50;
            seg[13] = flags;
            seg[14..16].copy_from_slice(&4096u16.to_be_bytes());
            seg[20..].copy_from_slice(payload);
            let tc = Self::tcp_csum(self.gw_ip, self.offer_ip, &seg);
            seg[16..18].copy_from_slice(&tc.to_be_bytes());
            self.push_ipv4(dst_mac, self.gw_ip, self.offer_ip, 6, &seg);
        }

        fn push_dhcp_reply(&mut self, xid: u32, msg_type: u8) {
            let mut d = alloc::vec![0u8; 300];
            d[0] = 2;
            d[1] = 1;
            d[2] = 6;
            d[4..8].copy_from_slice(&xid.to_be_bytes());
            d[16..20].copy_from_slice(&self.offer_ip);
            d[20..24].copy_from_slice(&self.gw_ip);
            d[28..34].copy_from_slice(&TEST_NIC_MAC);
            d[236..240].copy_from_slice(&[99, 130, 83, 99]);
            let mut p = 240usize;
            d[p..p + 3].copy_from_slice(&[53, 1, msg_type]);
            p += 3;
            d[p..p + 6].copy_from_slice(&[54, 4, self.gw_ip[0], self.gw_ip[1], self.gw_ip[2], self.gw_ip[3]]);
            p += 6;
            d[p..p + 6].copy_from_slice(&[1, 4, 255, 255, 255, 0]);
            p += 6;
            d[p..p + 6].copy_from_slice(&[3, 4, self.gw_ip[0], self.gw_ip[1], self.gw_ip[2], self.gw_ip[3]]);
            p += 6;
            d[p..p + 6].copy_from_slice(&[6, 4, self.gw_ip[0], self.gw_ip[1], self.gw_ip[2], self.gw_ip[3]]);
            p += 6;
            d[p..p + 2].copy_from_slice(&[51, 4]);
            d[p + 2..p + 6].copy_from_slice(&3600u32.to_be_bytes());
            p += 6;
            d[p] = 255;

            let ulen = (8 + d.len()) as u16;
            let mut udp = alloc::vec![0u8; ulen as usize];
            udp[0..2].copy_from_slice(&67u16.to_be_bytes());
            udp[2..4].copy_from_slice(&68u16.to_be_bytes());
            udp[4..6].copy_from_slice(&ulen.to_be_bytes());
            udp[8..].copy_from_slice(&d);
            let uc = udp_checksum(self.gw_ip, [255, 255, 255, 255], &udp);
            udp[6..8].copy_from_slice(&uc.to_be_bytes());
            self.push_ipv4([0xFF; 6], self.gw_ip, [255, 255, 255, 255], 17, &udp);
        }
    }

    impl NetNicBackend for VirtualTransportNic {
        fn query_info(&mut self) -> Result<NicBackendInfo, i32> {
            Ok(NicBackendInfo {
                mac: TEST_NIC_MAC,
                link_up: true,
                now_ms: self.now_ms,
                tx_packets: self.tx_packets,
                rx_packets: self.rx_packets,
            })
        }

        fn tx_frame(&mut self, frame: &[u8]) -> Result<(), i32> {
            self.tx_packets += 1;
            self.now_ms += 2;
            let src_mac: [u8; 6] = frame[6..12].try_into().unwrap();
            let etype = u16::from_be_bytes([frame[12], frame[13]]);
            if etype == 0x0806 && frame.len() >= 42 {
                let a = &frame[14..42];
                if u16::from_be_bytes([a[6], a[7]]) == 1 {
                    let spa: [u8; 4] = a[14..18].try_into().unwrap();
                    let tpa: [u8; 4] = a[24..28].try_into().unwrap();
                    if tpa == self.gw_ip {
                        let mut f = alloc::vec![0u8; 42];
                        f[0..6].copy_from_slice(&src_mac);
                        f[6..12].copy_from_slice(&self.gw_mac);
                        f[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
                        let r = &mut f[14..42];
                        r[0..2].copy_from_slice(&1u16.to_be_bytes());
                        r[2..4].copy_from_slice(&0x0800u16.to_be_bytes());
                        r[4] = 6;
                        r[5] = 4;
                        r[6..8].copy_from_slice(&2u16.to_be_bytes());
                        r[8..14].copy_from_slice(&self.gw_mac);
                        r[14..18].copy_from_slice(&tpa);
                        r[18..24].copy_from_slice(&src_mac);
                        r[24..28].copy_from_slice(&spa);
                        self.rx_q.push_back(f);
                    }
                }
            } else if etype == 0x0800 && frame.len() >= 34 {
                let ip = &frame[14..];
                let proto = ip[9];
                let sip: [u8; 4] = ip[12..16].try_into().unwrap();
                let dip: [u8; 4] = ip[16..20].try_into().unwrap();
                let l4 = &ip[20..];
                if proto == 17 && l4.len() >= 8 {
                    let sport = u16::from_be_bytes([l4[0], l4[1]]);
                    let dport = u16::from_be_bytes([l4[2], l4[3]]);
                    if dport == 67 && l4.len() >= 248 {
                        let d = &l4[8..];
                        let xid = u32::from_be_bytes([d[4], d[5], d[6], d[7]]);
                        let mut i = 240usize;
                        let mut mt = 0u8;
                        while i < d.len() {
                            let c = d[i];
                            i += 1;
                            if c == 0 {
                                continue;
                            }
                            if c == 255 || i >= d.len() {
                                break;
                            }
                            let l = d[i] as usize;
                            i += 1;
                            if c == 53 && l == 1 && i < d.len() {
                                mt = d[i];
                            }
                            i += l;
                        }
                        if mt == 1 {
                            self.push_dhcp_reply(xid, 2);
                        } else if mt == 3 {
                            self.push_dhcp_reply(xid, 5);
                        }
                    } else if dport == 53 {
                        let mut dns = l4[8..].to_vec();
                        dns[2] = 0x81;
                        dns[3] = 0x80;
                        dns[6..8].copy_from_slice(&1u16.to_be_bytes());
                        dns.extend_from_slice(&[
                            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4,
                            self.dns_answer[0], self.dns_answer[1], self.dns_answer[2],
                            self.dns_answer[3],
                        ]);
                        let ulen = (8 + dns.len()) as u16;
                        let mut udp = alloc::vec![0u8; ulen as usize];
                        udp[0..2].copy_from_slice(&53u16.to_be_bytes());
                        udp[2..4].copy_from_slice(&sport.to_be_bytes());
                        udp[4..6].copy_from_slice(&ulen.to_be_bytes());
                        udp[8..].copy_from_slice(&dns);
                        let uc = udp_checksum(dip, sip, &udp);
                        udp[6..8].copy_from_slice(&uc.to_be_bytes());
                        self.push_ipv4(src_mac, dip, sip, 17, &udp);
                    }
                } else if proto == 6 && l4.len() >= 20 {
                    let cport = u16::from_be_bytes([l4[0], l4[1]]);
                    let dport = u16::from_be_bytes([l4[2], l4[3]]);
                    let seq = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
                    let hlen = ((l4[12] >> 4) as usize) * 4;
                    let flags = l4[13];
                    let payload = &l4[hlen..];
                    self.cli_port = cport;
                    if (flags & 0x02) != 0 {
                        self.tcp_req_buf.clear();
                        self.http_replied = false;
                        self.expected_cli_seq = seq.wrapping_add(1);
                        let s = self.srv_seq;
                        self.srv_seq = s.wrapping_add(1);
                        self.push_tcp(src_mac, dport, cport, s, self.expected_cli_seq, 0x12, &[]);
                    } else if !payload.is_empty() {
                        self.data_pkts_seen += 1;
                        if seq == self.expected_cli_seq {
                            self.tcp_req_buf.extend_from_slice(payload);
                            self.expected_cli_seq = self.expected_cli_seq.wrapping_add(payload.len() as u32);
                        }
                        self.push_tcp(src_mac, dport, cport, self.srv_seq, self.expected_cli_seq, 0x10, &[]);
                        if dport == 9000 && payload == b"ping-tcp" {
                            let s = self.srv_seq;
                            self.srv_seq = s.wrapping_add(8);
                            self.push_tcp(src_mac, dport, cport, s, self.expected_cli_seq, 0x18, b"pong-tcp");
                            let sf = self.srv_seq;
                            self.srv_seq = sf.wrapping_add(1);
                            self.push_tcp(src_mac, dport, cport, sf, self.expected_cli_seq, 0x11, &[]);
                        } else if !self.http_replied && self.tcp_req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            self.http_replied = true;
                            let body: &[u8] = if dport == 8000 {
                                b"HTTP/1.1 200 OK\r\nContent-Length: 17\r\n\r\nLiberate NetD OK!"
                            } else {
                                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n-netd!\r\n0\r\n\r\n"
                            };
                            let s = self.srv_seq;
                            self.srv_seq = s.wrapping_add(body.len() as u32);
                            self.push_tcp(src_mac, dport, cport, s, self.expected_cli_seq, 0x18, body);
                            let sf = self.srv_seq;
                            self.srv_seq = sf.wrapping_add(1);
                            self.push_tcp(src_mac, dport, cport, sf, self.expected_cli_seq, 0x11, &[]);
                        }
                    } else if (flags & 0x01) != 0 {
                        self.expected_cli_seq = self.expected_cli_seq.wrapping_add(1);
                        self.push_tcp(src_mac, dport, cport, self.srv_seq, self.expected_cli_seq, 0x10, &[]);
                    }
                }
            }
            Ok(())
        }

        fn rx_poll_frame(&mut self, dst: &mut [u8]) -> Result<Option<usize>, i32> {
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
    fn verify_step18c2_real_netd_dhcp_tcp_http_get_end_to_end() {
        let lbp = load_real_riscv64_netd_lbp();
        let mut alloc = NetRecyclingAlloc::new(0x1A00_0000);
        let mut nic = VirtualTransportNic::new();
        let mut sup = NetServiceSupervisor::new();

        sup.boot_from_lbp_bytes::<MockHal, _>(&lbp, &mut alloc)
            .expect("boot real riscv64/sys-netd.lbp");

        // 1) DHCP DORA 取得 192.168.50.42/24 租約
        let lease = sup
            .dhcp_acquire::<MockHal, _, _>(nic.now_ms, 64, 2, &mut nic, &mut alloc)
            .expect("dhcp_acquire");
        assert_eq!(lease.ipv4, [192, 168, 50, 42]);
        assert_eq!(lease.gateway, [192, 168, 50, 1]);
        assert_eq!(lease.dns_server, [192, 168, 50, 1]);
        assert_eq!(lease.lease_secs, 3600);
        assert_eq!(sup.cached_dhcp_lease(), Some(lease));

        // 2) TCP Connect / Send / Recv (含 EOF) / Close
        let conn = sup
            .tcp_connect::<MockHal, _, _>([192, 168, 50, 1], 9000, nic.now_ms, 64, 2, &mut nic, &mut alloc)
            .expect("tcp_connect");
        assert_eq!(conn.daemon_pid, 1);
        let sent = sup
            .tcp_send::<MockHal, _, _>(conn, b"ping-tcp", 64, 2, &mut nic, &mut alloc)
            .expect("tcp_send");
        assert_eq!(sent, 8);
        let mut rbuf = [0u8; 64];
        let r1 = sup
            .tcp_recv::<MockHal, _, _>(conn, &mut rbuf, 64, &mut nic, &mut alloc)
            .expect("tcp_recv data");
        assert_eq!(&rbuf[..r1.data_len], b"pong-tcp");
        let r2 = sup
            .tcp_recv::<MockHal, _, _>(conn, &mut rbuf, 64, &mut nic, &mut alloc)
            .expect("tcp_recv eof");
        assert!(r2.eof && r2.data_len == 0);
        sup.tcp_close::<MockHal, _, _>(conn, 64, 2, &mut nic, &mut alloc)
            .expect("tcp_close");
        assert!(sup.active_tcp_conn().is_none());

        // 3) HTTP/1.1 GET (Content-Length + IP literal)
        let mut hbuf = [0u8; 128];
        let h1 = sup
            .http_get::<MockHal, _, _>("http://192.168.50.1:8000/hello.txt", &mut hbuf, nic.now_ms, 64, 2, &mut nic, &mut alloc)
            .expect("http_get content-length");
        assert_eq!(h1.status_code, 200);
        assert!(!h1.chunked && !h1.truncated);
        assert_eq!(&hbuf[..h1.body_len], b"Liberate NetD OK!");

        // 4) HTTP/1.1 GET (DNS + Transfer-Encoding: chunked)
        let h2 = sup
            .http_get::<MockHal, _, _>("http://demo.local/chunked", &mut hbuf, nic.now_ms, 64, 2, &mut nic, &mut alloc)
            .expect("http_get chunked");
        assert_eq!(h2.status_code, 200);
        assert!(h2.chunked && !h2.truncated);
        assert_eq!(&hbuf[..h2.body_len], b"hello-netd!");

        let _ = sup.shutdown_and_free_all::<MockHal, _>(&mut alloc);
        assert_eq!(alloc.live_frames(), 0);
    }

    #[test]
    fn verify_step18c2_real_netd_pf_during_tcp_send_never_replays_and_returns_conn_reset() {
        let lbp = load_real_riscv64_netd_lbp();
        let mut alloc = NetRecyclingAlloc::new(0x1B00_0000);
        let mut nic = VirtualTransportNic::new();
        let mut sup = NetServiceSupervisor::new();

        sup.boot_from_lbp_bytes::<MockHal, _>(&lbp, &mut alloc)
            .expect("boot netd");
        let steady_frames = alloc.live_frames();

        let _ = sup
            .dhcp_acquire::<MockHal, _, _>(nic.now_ms, 64, 2, &mut nic, &mut alloc)
            .expect("dhcp_acquire");
        let conn1 = sup
            .tcp_connect::<MockHal, _, _>([192, 168, 50, 1], 9000, nic.now_ms, 64, 2, &mut nic, &mut alloc)
            .expect("tcp_connect on pid 1");
        assert_eq!(conn1.daemon_pid, 1);
        assert_eq!(nic.data_pkts_seen, 0);

        // 在非冪等 TcpSend 途中注入硬體 #PF，驗證：1) 自動重啟 PID 2 零洩漏；2) 絕不重播封包；3) 回報 ConnectionReset
        if let Some(ref mut p) = sup.proc {
            if let Some(ref mut rv) = p.rv64_cpu {
                rv.pc = USER_NET_FAULT_INJECT_VADDR;
            }
            p.ctx.pc = USER_NET_FAULT_INJECT_VADDR;
        }
        let err = sup
            .tcp_send::<MockHal, _, _>(conn1, b"non-idempotent", 64, 2, &mut nic, &mut alloc)
            .expect_err("mid-TcpSend #PF must NOT replay");
        assert_eq!(err, NetServiceError::ConnectionReset);
        assert_eq!(nic.data_pkts_seen, 0, "TcpSend payload must never be replayed across crash");
        assert_eq!(sup.active_pid(), Some(2));
        assert_eq!(sup.crash_count(), 1);
        assert_eq!(sup.restart_count(), 1);
        assert!(sup.active_tcp_conn().is_none());
        assert_eq!(alloc.live_frames(), steady_frames);

        // 舊句柄後續操作立即回傳 ConnectionReset
        let mut rbuf = [0u8; 32];
        assert_eq!(
            sup.tcp_recv::<MockHal, _, _>(conn1, &mut rbuf, 32, &mut nic, &mut alloc),
            Err(NetServiceError::ConnectionReset)
        );

        // 重啟後新 PID 2 可立即重新取得租約並建立全新 TCP 連線
        let _ = sup
            .dhcp_acquire::<MockHal, _, _>(nic.now_ms, 64, 2, &mut nic, &mut alloc)
            .expect("dhcp_acquire after self-heal");
        let conn2 = sup
            .tcp_connect::<MockHal, _, _>([192, 168, 50, 1], 9000, nic.now_ms, 64, 2, &mut nic, &mut alloc)
            .expect("tcp_connect on pid 2");
        assert_eq!(conn2.daemon_pid, 2);
        let _ = sup.tcp_close::<MockHal, _, _>(conn2, 64, 2, &mut nic, &mut alloc);

        let _ = sup.shutdown_and_free_all::<MockHal, _>(&mut alloc);
        assert_eq!(alloc.live_frames(), 0);
    }

    #[test]
    fn verify_step19a2_real_netd_multi_owner_nonblock_pool_cspace_isolation_and_owner_cleanup() {
        use crate::cspace::NetCapPolicy;
        use alloc::collections::BTreeMap;

        struct MultiSandboxNic {
            now_ms: u64,
            tx_packets: u64,
            rx_packets: u64,
            rx_q: VecDeque<Vec<u8>>,
            gw_mac: [u8; 6],
            gw_ip: [u8; 4],
            guest_ip: [u8; 4],
            pending_syn_acks: Vec<(u16, u16, u32, u32, [u8; 6])>,
            conns: BTreeMap<u16, (u32, u32)>,
        }

        impl MultiSandboxNic {
            fn new() -> Self {
                Self {
                    now_ms: 30_000,
                    tx_packets: 0,
                    rx_packets: 0,
                    rx_q: VecDeque::new(),
                    gw_mac: [0x52, 0x55, 0x0A, 0x00, 0x02, 0x02],
                    gw_ip: [10, 0, 2, 2],
                    guest_ip: [10, 0, 2, 15],
                    pending_syn_acks: Vec::new(),
                    conns: BTreeMap::new(),
                }
            }

            fn flush_deferred_syn_acks(&mut self) {
                let items = core::mem::take(&mut self.pending_syn_acks);
                for (sport, cport, srv_iss, exp_cli, dmac) in items {
                    self.push_tcp(dmac, sport, cport, srv_iss, exp_cli, 0x12, &[]);
                }
            }

            fn push_tcp(&mut self, dst_mac: [u8; 6], sport: u16, dport: u16, seq: u32, ack: u32, flags: u8, payload: &[u8]) {
                let mut seg = alloc::vec![0u8; 20 + payload.len()];
                seg[0..2].copy_from_slice(&sport.to_be_bytes());
                seg[2..4].copy_from_slice(&dport.to_be_bytes());
                seg[4..8].copy_from_slice(&seq.to_be_bytes());
                seg[8..12].copy_from_slice(&ack.to_be_bytes());
                seg[12] = 0x50;
                seg[13] = flags;
                seg[14..16].copy_from_slice(&4096u16.to_be_bytes());
                seg[20..].copy_from_slice(payload);
                let tc = VirtualTransportNic::tcp_csum(self.gw_ip, self.guest_ip, &seg);
                seg[16..18].copy_from_slice(&tc.to_be_bytes());
                let ip_total = 20 + seg.len();
                let mut f = alloc::vec![0u8; 14 + ip_total];
                f[0..6].copy_from_slice(&dst_mac);
                f[6..12].copy_from_slice(&self.gw_mac);
                f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
                let ip = &mut f[14..34];
                ip[0] = 0x45;
                ip[2..4].copy_from_slice(&(ip_total as u16).to_be_bytes());
                ip[8] = 64;
                ip[9] = 6;
                ip[12..16].copy_from_slice(&self.gw_ip);
                ip[16..20].copy_from_slice(&self.guest_ip);
                let c = rfc1071_checksum(ip);
                ip[10..12].copy_from_slice(&c.to_be_bytes());
                f[34..].copy_from_slice(&seg);
                self.rx_q.push_back(f);
            }
        }

        impl NetNicBackend for MultiSandboxNic {
            fn query_info(&mut self) -> Result<NicBackendInfo, i32> {
                Ok(NicBackendInfo {
                    mac: TEST_NIC_MAC,
                    link_up: true,
                    now_ms: self.now_ms,
                    tx_packets: self.tx_packets,
                    rx_packets: self.rx_packets,
                })
            }

            fn tx_frame(&mut self, frame: &[u8]) -> Result<(), i32> {
                self.tx_packets += 1;
                self.now_ms += 1;
                let src_mac: [u8; 6] = frame[6..12].try_into().unwrap();
                let etype = u16::from_be_bytes([frame[12], frame[13]]);
                if etype == 0x0806 && frame.len() >= 42 {
                    let a = &frame[14..42];
                    if u16::from_be_bytes([a[6], a[7]]) == 1 {
                        let mut f = alloc::vec![0u8; 42];
                        f[0..6].copy_from_slice(&src_mac);
                        f[6..12].copy_from_slice(&self.gw_mac);
                        f[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
                        let r = &mut f[14..42];
                        r[0..2].copy_from_slice(&1u16.to_be_bytes());
                        r[2..4].copy_from_slice(&0x0800u16.to_be_bytes());
                        r[4] = 6; r[5] = 4;
                        r[6..8].copy_from_slice(&2u16.to_be_bytes());
                        r[8..14].copy_from_slice(&self.gw_mac);
                        r[14..18].copy_from_slice(&a[24..28]);
                        r[18..24].copy_from_slice(&src_mac);
                        r[24..28].copy_from_slice(&a[14..18]);
                        self.rx_q.push_back(f);
                    }
                } else if etype == 0x0800 && frame.len() >= 54 && frame[23] == 6 {
                    let l4 = &frame[34..];
                    let cport = u16::from_be_bytes([l4[0], l4[1]]);
                    let dport = u16::from_be_bytes([l4[2], l4[3]]);
                    let seq = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
                    let hlen = ((l4[12] >> 4) as usize) * 4;
                    let flags = l4[13];
                    let payload = &l4[hlen..];

                    if (flags & 0x02) != 0 {
                        let srv_iss = 0x6000_0000u32 ^ ((cport as u32) << 12);
                        let exp_cli = seq.wrapping_add(1);
                        self.conns.insert(cport, (srv_iss.wrapping_add(1), exp_cli));
                        self.pending_syn_acks.push((dport, cport, srv_iss, exp_cli, src_mac));
                    } else if let Some(&(mut s_seq, mut exp_cli)) = self.conns.get(&cport) {
                        if !payload.is_empty() {
                            if seq == exp_cli {
                                exp_cli = exp_cli.wrapping_add(payload.len() as u32);
                            }
                            let mut reply = alloc::vec::Vec::from(b"ACK:".as_slice());
                            reply.extend_from_slice(payload);
                            let old_s = s_seq;
                            s_seq = s_seq.wrapping_add(reply.len() as u32);
                            self.conns.insert(cport, (s_seq, exp_cli));
                            self.push_tcp(src_mac, dport, cport, old_s, exp_cli, 0x18, &reply);
                        } else if (flags & 0x01) != 0 {
                            exp_cli = exp_cli.wrapping_add(1);
                            let old_s = s_seq;
                            s_seq = s_seq.wrapping_add(1);
                            self.conns.insert(cport, (s_seq, exp_cli));
                            self.push_tcp(src_mac, dport, cport, old_s, exp_cli, 0x11, &[]);
                        }
                    }
                }
                Ok(())
            }

            fn rx_poll_frame(&mut self, dst: &mut [u8]) -> Result<Option<usize>, i32> {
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

        let lbp = load_real_riscv64_netd_lbp();
        let mut alloc = NetRecyclingAlloc::new(0x1C00_0000);
        let mut nic = MultiSandboxNic::new();
        let mut sup = NetServiceSupervisor::new();
        sup.boot_from_lbp_bytes::<MockHal, _>(&lbp, &mut alloc).expect("boot netd");

        let mut cs_101 = CSpace::new(101);
        let mut cs_202 = CSpace::new(202);
        let rw = CapRights::SEND.union(CapRights::RECV);
        let cap_101 = cs_101.mint_net_access(
            NetCapPolicy::new(NetProtoMask::TCP_CONNECT, [10, 0, 2, 2], 32, 9001, 9001).unwrap(),
            rw,
        ).unwrap();
        let cap_202 = cs_202.mint_net_access(
            NetCapPolicy::new(NetProtoMask::TCP_CONNECT, [10, 0, 2, 2], 32, 9002, 9002).unwrap(),
            rw,
        ).unwrap();

        assert_eq!(
            sup.tcp_connect_authorized::<MockHal, _, _>(
                &cs_101, cap_101, 101, [10, 0, 2, 2], 9002, true, nic.now_ms, 32, 2, &mut nic, &mut alloc
            ),
            Err(NetServiceError::PermissionDenied)
        );

        let out_101 = sup.tcp_connect_authorized::<MockHal, _, _>(
            &cs_101, cap_101, 101, [10, 0, 2, 2], 9001, true, nic.now_ms, 32, 2, &mut nic, &mut alloc
        ).expect("connect 101");
        let out_202 = sup.tcp_connect_authorized::<MockHal, _, _>(
            &cs_202, cap_202, 202, [10, 0, 2, 2], 9002, true, nic.now_ms, 32, 2, &mut nic, &mut alloc
        ).expect("connect 202");
        assert!(!out_101.connected && !out_202.connected);
        assert_eq!(sup.active_tcp_count(), 2);

        let mut rbuf = [0u8; 64];
        assert_eq!(
            sup.tcp_send_for_owner::<MockHal, _, _>(101, out_101.conn, b"early", true, 16, 2, &mut nic, &mut alloc),
            Err(NetServiceError::WouldBlock)
        );
        assert_eq!(
            sup.tcp_recv_for_owner::<MockHal, _, _>(101, out_101.conn, &mut rbuf, true, 16, &mut nic, &mut alloc),
            Err(NetServiceError::WouldBlock)
        );

        nic.flush_deferred_syn_acks();
        nic.now_ms += 10;
        sup.poll_background_if_due::<MockHal, _, _>(nic.now_ms, &mut nic, &mut alloc);

        assert!(sup.tcp_poll_for_owner::<MockHal, _, _>(101, out_101.conn, 4, &mut nic, &mut alloc).unwrap().connected);
        assert!(sup.tcp_poll_for_owner::<MockHal, _, _>(202, out_202.conn, 4, &mut nic, &mut alloc).unwrap().connected);

        assert_eq!(
            sup.tcp_send_for_owner::<MockHal, _, _>(202, out_101.conn, b"hijack", true, 16, 2, &mut nic, &mut alloc),
            Err(NetServiceError::PermissionDenied)
        );
        let mut raw_hijack = NetRpcHeader::new_request(NetRpcOp::TcpRecv, 0, nic.now_ms);
        raw_hijack.owner_id = 202;
        raw_hijack.result_u32 = out_101.conn.handle;
        raw_hijack.flags = NET_RPC_FLAG_NONBLOCK;
        assert_eq!(
            sup.call_rpc_no_replay::<MockHal, _, _>(raw_hijack, &[], &mut nic, &mut alloc),
            Err(NetServiceError::PermissionDenied)
        );

        assert_eq!(sup.tcp_send_for_owner::<MockHal, _, _>(101, out_101.conn, b"msg-101", true, 16, 2, &mut nic, &mut alloc), Ok(7));
        assert_eq!(sup.tcp_send_for_owner::<MockHal, _, _>(202, out_202.conn, b"msg-202", true, 16, 2, &mut nic, &mut alloc), Ok(7));

        let r1 = sup.tcp_recv_for_owner::<MockHal, _, _>(101, out_101.conn, &mut rbuf, true, 16, &mut nic, &mut alloc).unwrap();
        assert_eq!(&rbuf[..r1.data_len], b"ACK:msg-101");
        let r2 = sup.tcp_recv_for_owner::<MockHal, _, _>(202, out_202.conn, &mut rbuf, true, 16, &mut nic, &mut alloc).unwrap();
        assert_eq!(&rbuf[..r2.data_len], b"ACK:msg-202");

        assert_eq!(sup.close_owner_sockets::<MockHal, _, _>(101, &mut nic, &mut alloc), Ok(1));
        assert_eq!(sup.owner_tcp_count(101), 0);
        assert_eq!(sup.owner_tcp_count(202), 1);
        assert_eq!(sup.tcp_send_for_owner::<MockHal, _, _>(202, out_202.conn, b"ok", true, 16, 2, &mut nic, &mut alloc), Ok(2));
        let r2b = sup.tcp_recv_for_owner::<MockHal, _, _>(202, out_202.conn, &mut rbuf, true, 16, &mut nic, &mut alloc).unwrap();
        assert_eq!(&rbuf[..r2b.data_len], b"ACK:ok");

        sup.tcp_close_for_owner::<MockHal, _, _>(202, out_202.conn, true, 16, 2, &mut nic, &mut alloc).unwrap();
        assert_eq!(sup.active_tcp_count(), 0);
        let _ = sup.shutdown_and_free_all::<MockHal, _>(&mut alloc);
        assert_eq!(alloc.live_frames(), 0);
    }

    #[test]
    fn verify_step19a3_real_netd_linux_abi_sockets_x86_64_rv64_s390x_udp_and_pf_reset() {
        use abi::ipc_proto::LinuxDistroFlavor;
        use core::cell::RefCell;
        use crate::cspace::NetCapPolicy;
        use crate::linux_abi::{
            dispatch_linux_syscall_with_net, LinuxPersonalityState, LinuxSyscallOutcome,
            NoopVfsBackend, UserMemAccess, AF_INET, F_GETFL, F_SETFL, LINUX_EACCES,
            LINUX_ECONNRESET, LINUX_EINPROGRESS, LINUX_EFAULT, O_NONBLOCK, POLLIN, POLLOUT,
            SOCK_DGRAM, SOCK_NONBLOCK, SOCK_STREAM, SOL_SOCKET, SO_ERROR,
        };

        struct FlatSandboxMem {
            base: u64,
            buf: RefCell<Vec<u8>>,
        }
        impl FlatSandboxMem {
            fn new(base: u64, size: usize) -> Self {
                Self {
                    base,
                    buf: RefCell::new(alloc::vec![0u8; size]),
                }
            }
            fn put(&self, va: u64, src: &[u8]) {
                self.write_user_bytes(va, src).unwrap();
            }
            fn get(&self, va: u64, len: usize) -> Vec<u8> {
                let mut out = alloc::vec![0u8; len];
                self.read_user_bytes(va, &mut out).unwrap();
                out
            }
        }
        impl UserMemAccess for FlatSandboxMem {
            fn read_user_bytes(&self, vaddr: u64, dst: &mut [u8]) -> Result<(), i64> {
                let off = vaddr.checked_sub(self.base).ok_or(LINUX_EFAULT)? as usize;
                let b = self.buf.borrow();
                if off.saturating_add(dst.len()) > b.len() {
                    return Err(LINUX_EFAULT);
                }
                dst.copy_from_slice(&b[off..off + dst.len()]);
                Ok(())
            }
            fn write_user_bytes(&self, vaddr: u64, src: &[u8]) -> Result<(), i64> {
                let off = vaddr.checked_sub(self.base).ok_or(LINUX_EFAULT)? as usize;
                let mut b = self.buf.borrow_mut();
                if off.saturating_add(src.len()) > b.len() {
                    return Err(LINUX_EFAULT);
                }
                b[off..off + src.len()].copy_from_slice(src);
                Ok(())
            }
        }

        let lbp = load_real_riscv64_netd_lbp();
        let mut alloc = NetRecyclingAlloc::new(0x1D00_0000);
        let mut nic = VirtualTransportNic::new();
        let mut sup = NetServiceSupervisor::new();
        sup.boot_from_lbp_bytes::<MockHal, _>(&lbp, &mut alloc).expect("boot netd");
        let _ = sup
            .dhcp_acquire::<MockHal, _, _>(nic.now_ms, 64, 2, &mut nic, &mut alloc)
            .expect("dhcp_acquire 192.168.50.42");
        let steady_frames = alloc.live_frames();

        let mem = FlatSandboxMem::new(0x00D0_0000, 0x4000);
        let mut vfs = NoopVfsBackend;

        // 1) x86_64 (arch_id=1) 非阻塞 POSIX TCP + fcntl + poll + getsockopt(SO_ERROR) + read/write
        let mut st_x86 = LinuxPersonalityState::new(301, LinuxDistroFlavor::Ubuntu);
        let mut cs_x86 = CSpace::new(301);
        let root_rights = CapRights::SEND
            .union(CapRights::RECV)
            .union(CapRights::REVOKE);
        let cap_x86 = cs_x86
            .mint_net_access(
                NetCapPolicy::new(NetProtoMask::TCP_CONNECT, [192, 168, 50, 1], 32, 9000, 9000)
                    .unwrap(),
                root_rights,
            )
            .unwrap();

        {
            let mut ad = NetSupervisorSandboxAdapter::<MockHal, _, _>::new(
                &mut sup, &mut nic, &mut alloc, 25_000,
            );
            // socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0) -> fd 3
            let fd = match dispatch_linux_syscall_with_net(
                &mut st_x86,
                &cs_x86,
                1,
                41,
                [AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0, 0, 0, 0],
                1,
                &mem,
                &mut vfs,
                &mut ad,
            ) {
                LinuxSyscallOutcome::Continue(v) => v,
                other => panic!("unexpected socket outcome: {:?}", other),
            };
            assert_eq!(fd, 3);

            // fcntl(3, F_GETFL) 確認含 O_NONBLOCK
            let fl = match dispatch_linux_syscall_with_net(
                &mut st_x86, &cs_x86, 1, 72, [3, F_GETFL, 0, 0, 0, 0], 1, &mem, &mut vfs, &mut ad,
            ) {
                LinuxSyscallOutcome::Continue(v) => v as u64,
                _ => unreachable!(),
            };
            assert_ne!(fl & O_NONBLOCK, 0);

            // 嘗試連線未授權埠 8000 -> CSpace 攔截回傳 LINUX_EACCES
            let mut sa_bad = [0u8; 16];
            sa_bad[0..2].copy_from_slice(&(AF_INET as u16).to_le_bytes());
            sa_bad[2..4].copy_from_slice(&8000u16.to_be_bytes());
            sa_bad[4..8].copy_from_slice(&[192, 168, 50, 1]);
            mem.put(0x00D0_0100, &sa_bad);
            assert_eq!(
                dispatch_linux_syscall_with_net(
                    &mut st_x86, &cs_x86, 1, 42, [3, 0x00D0_0100, 16, 0, 0, 0], 1, &mem, &mut vfs, &mut ad
                ),
                LinuxSyscallOutcome::Continue(LINUX_EACCES)
            );

            // 連線授權埠 9000 -> 0 或 LINUX_EINPROGRESS
            let mut sa_ok = [0u8; 16];
            sa_ok[0..2].copy_from_slice(&(AF_INET as u16).to_le_bytes());
            sa_ok[2..4].copy_from_slice(&9000u16.to_be_bytes());
            sa_ok[4..8].copy_from_slice(&[192, 168, 50, 1]);
            mem.put(0x00D0_0120, &sa_ok);
            let rc_conn = match dispatch_linux_syscall_with_net(
                &mut st_x86, &cs_x86, 1, 42, [3, 0x00D0_0120, 16, 0, 0, 0], 1, &mem, &mut vfs, &mut ad,
            ) {
                LinuxSyscallOutcome::Continue(v) => v,
                _ => unreachable!(),
            };
            assert!(rc_conn == 0 || rc_conn == LINUX_EINPROGRESS);

            // poll({fd=3, events=POLLIN|POLLOUT}) -> 就緒可寫
            let mut pfd = [0u8; 8];
            pfd[0..4].copy_from_slice(&3i32.to_le_bytes());
            pfd[4..6].copy_from_slice(&(POLLIN | POLLOUT).to_le_bytes());
            mem.put(0x00D0_0140, &pfd);
            assert_eq!(
                dispatch_linux_syscall_with_net(
                    &mut st_x86, &cs_x86, 1, 7, [0x00D0_0140, 1, 0, 0, 0, 0], 1, &mem, &mut vfs, &mut ad
                ),
                LinuxSyscallOutcome::Continue(1)
            );
            let revents = u16::from_le_bytes(mem.get(0x00D0_0146, 2).try_into().unwrap());
            assert_ne!(revents & POLLOUT, 0);

            // getsockopt(3, SOL_SOCKET, SO_ERROR) -> 0
            mem.put(0x00D0_0150, &99u32.to_le_bytes());
            mem.put(0x00D0_0158, &4u32.to_le_bytes());
            assert_eq!(
                dispatch_linux_syscall_with_net(
                    &mut st_x86,
                    &cs_x86,
                    1,
                    55,
                    [3, SOL_SOCKET, SO_ERROR, 0x00D0_0150, 0x00D0_0158, 0],
                    1,
                    &mem,
                    &mut vfs,
                    &mut ad,
                ),
                LinuxSyscallOutcome::Continue(0)
            );
            assert_eq!(u32::from_le_bytes(mem.get(0x00D0_0150, 4).try_into().unwrap()), 0);

            // write(3, "ping-tcp", 8) & read(3) -> "pong-tcp"
            mem.put(0x00D0_0200, b"ping-tcp");
            assert_eq!(
                dispatch_linux_syscall_with_net(
                    &mut st_x86, &cs_x86, 1, 1, [3, 0x00D0_0200, 8, 0, 0, 0], 1, &mem, &mut vfs, &mut ad
                ),
                LinuxSyscallOutcome::Continue(8)
            );
            let n_rd = match dispatch_linux_syscall_with_net(
                &mut st_x86, &cs_x86, 1, 0, [3, 0x00D0_0240, 32, 0, 0, 0], 1, &mem, &mut vfs, &mut ad,
            ) {
                LinuxSyscallOutcome::Continue(v) => v as usize,
                _ => unreachable!(),
            };
            assert_eq!(&mem.get(0x00D0_0240, n_rd), b"pong-tcp");

            // fcntl(3, F_SETFL, 0) 切回阻塞並 close(3)
            let _ = dispatch_linux_syscall_with_net(
                &mut st_x86, &cs_x86, 1, 72, [3, F_SETFL, 0, 0, 0, 0], 1, &mem, &mut vfs, &mut ad,
            );
            assert_eq!(
                dispatch_linux_syscall_with_net(
                    &mut st_x86, &cs_x86, 1, 3, [3, 0, 0, 0, 0, 0], 1, &mem, &mut vfs, &mut ad
                ),
                LinuxSyscallOutcome::Continue(0)
            );
        }

        // 2) s390x (arch_id=10) Big-Endian socketcall(102) + Big-Endian sockaddr_in & Writev
        let mut st_s390 = LinuxPersonalityState::new(302, LinuxDistroFlavor::Debian);
        let mut cs_s390 = CSpace::new(302);
        let _ = cs_s390
            .mint_net_access(
                NetCapPolicy::new(NetProtoMask::TCP_CONNECT, [192, 168, 50, 1], 32, 8000, 8000)
                    .unwrap(),
                CapRights::SEND.union(CapRights::RECV),
            )
            .unwrap();
        {
            let mut ad = NetSupervisorSandboxAdapter::<MockHal, _, _>::new(
                &mut sup, &mut nic, &mut alloc, 26_000,
            );
            // SYS_SOCKET (call=1): [AF_INET, SOCK_STREAM, 0] Big-Endian u64
            let mut argv_sock = [0u8; 24];
            argv_sock[0..8].copy_from_slice(&AF_INET.to_be_bytes());
            argv_sock[8..16].copy_from_slice(&SOCK_STREAM.to_be_bytes());
            mem.put(0x00D0_0400, &argv_sock);
            assert_eq!(
                dispatch_linux_syscall_with_net(
                    &mut st_s390, &cs_s390, 10, 102, [1, 0x00D0_0400, 0, 0, 0, 0], 1, &mem, &mut vfs, &mut ad
                ),
                LinuxSyscallOutcome::Continue(3)
            );

            // SYS_CONNECT (call=3): Big-Endian sin_family=0x0002, port=8000, ip=192.168.50.1
            let mut sa_be = [0u8; 16];
            sa_be[0..2].copy_from_slice(&(AF_INET as u16).to_be_bytes());
            sa_be[2..4].copy_from_slice(&8000u16.to_be_bytes());
            sa_be[4..8].copy_from_slice(&[192, 168, 50, 1]);
            mem.put(0x00D0_0440, &sa_be);
            let mut argv_conn = [0u8; 24];
            argv_conn[0..8].copy_from_slice(&3u64.to_be_bytes());
            argv_conn[8..16].copy_from_slice(&0x00D0_0440u64.to_be_bytes());
            argv_conn[16..24].copy_from_slice(&16u64.to_be_bytes());
            mem.put(0x00D0_0420, &argv_conn);
            assert_eq!(
                dispatch_linux_syscall_with_net(
                    &mut st_s390, &cs_s390, 10, 102, [3, 0x00D0_0420, 0, 0, 0, 0], 1, &mem, &mut vfs, &mut ad
                ),
                LinuxSyscallOutcome::Continue(0)
            );

            // s390x Big-Endian Writev (nr=66) 送出 HTTP/1.1 GET
            let req_http = b"GET / HTTP/1.1\r\nHost: 192.168.50.1\r\n\r\n";
            mem.put(0x00D0_0500, req_http);
            let mut iov_be = [0u8; 16];
            iov_be[0..8].copy_from_slice(&0x00D0_0500u64.to_be_bytes());
            iov_be[8..16].copy_from_slice(&(req_http.len() as u64).to_be_bytes());
            mem.put(0x00D0_0480, &iov_be);
            assert_eq!(
                dispatch_linux_syscall_with_net(
                    &mut st_s390, &cs_s390, 10, 66, [3, 0x00D0_0480, 1, 0, 0, 0], 1, &mem, &mut vfs, &mut ad
                ),
                LinuxSyscallOutcome::Continue(req_http.len() as i64)
            );

            // SYS_RECV (call=10) 讀取 HTTP 回應
            let mut argv_recv = [0u8; 32];
            argv_recv[0..8].copy_from_slice(&3u64.to_be_bytes());
            argv_recv[8..16].copy_from_slice(&0x00D0_0600u64.to_be_bytes());
            argv_recv[16..24].copy_from_slice(&128u64.to_be_bytes());
            mem.put(0x00D0_0580, &argv_recv);
            let n_http = match dispatch_linux_syscall_with_net(
                &mut st_s390, &cs_s390, 10, 102, [10, 0x00D0_0580, 0, 0, 0, 0], 1, &mem, &mut vfs, &mut ad,
            ) {
                LinuxSyscallOutcome::Continue(v) => v as usize,
                _ => unreachable!(),
            };
            let http_resp = mem.get(0x00D0_0600, n_http);
            assert!(
                core::str::from_utf8(&http_resp).unwrap().contains("Liberate NetD OK!"),
                "s390x http resp: {:?}",
                core::str::from_utf8(&http_resp)
            );

            // ExitGroup 自動呼叫 close_all_sockets 清理 netd 槽位
            assert_eq!(
                dispatch_linux_syscall_with_net(
                    &mut st_s390, &cs_s390, 10, 94, [0, 0, 0, 0, 0, 0], 1, &mem, &mut vfs, &mut ad
                ),
                LinuxSyscallOutcome::Exited(0)
            );
        }
        assert_eq!(sup.active_tcp_count(), 0);

        // 3) riscv64 (arch_id=3) SOCK_DGRAM 僅授權 DNS (埠 53)：埠 9999 被拒、埠 53 DNS 查詢正常收發
        let mut st_rv = LinuxPersonalityState::new(303, LinuxDistroFlavor::Ubuntu);
        let mut cs_rv = CSpace::new(303);
        let _ = cs_rv
            .mint_net_access(
                NetCapPolicy::new(NetProtoMask::DNS, [192, 168, 50, 1], 32, 53, 53).unwrap(),
                CapRights::SEND.union(CapRights::RECV),
            )
            .unwrap();
        {
            let mut ad = NetSupervisorSandboxAdapter::<MockHal, _, _>::new(
                &mut sup, &mut nic, &mut alloc, 27_000,
            );
            assert_eq!(
                dispatch_linux_syscall_with_net(
                    &mut st_rv, &cs_rv, 3, 198, [AF_INET, SOCK_DGRAM, 0, 0, 0, 0], 1, &mem, &mut vfs, &mut ad
                ),
                LinuxSyscallOutcome::Continue(3)
            );
            let dns_pkt: [u8; 29] = [
                0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
                0x00, 0x01, 0x00, 0x01,
            ];
            mem.put(0x00D0_0700, &dns_pkt);

            let mut sa_9999 = [0u8; 16];
            sa_9999[0..2].copy_from_slice(&(AF_INET as u16).to_le_bytes());
            sa_9999[2..4].copy_from_slice(&9999u16.to_be_bytes());
            sa_9999[4..8].copy_from_slice(&[192, 168, 50, 1]);
            mem.put(0x00D0_0740, &sa_9999);
            assert_eq!(
                dispatch_linux_syscall_with_net(
                    &mut st_rv,
                    &cs_rv,
                    3,
                    206,
                    [3, 0x00D0_0700, dns_pkt.len() as u64, 0, 0x00D0_0740, 16],
                    1,
                    &mem,
                    &mut vfs,
                    &mut ad,
                ),
                LinuxSyscallOutcome::Continue(LINUX_EACCES)
            );

            let mut sa_53 = [0u8; 16];
            sa_53[0..2].copy_from_slice(&(AF_INET as u16).to_le_bytes());
            sa_53[2..4].copy_from_slice(&53u16.to_be_bytes());
            sa_53[4..8].copy_from_slice(&[192, 168, 50, 1]);
            mem.put(0x00D0_0760, &sa_53);
            assert_eq!(
                dispatch_linux_syscall_with_net(
                    &mut st_rv,
                    &cs_rv,
                    3,
                    206,
                    [3, 0x00D0_0700, dns_pkt.len() as u64, 0, 0x00D0_0760, 16],
                    1,
                    &mem,
                    &mut vfs,
                    &mut ad,
                ),
                LinuxSyscallOutcome::Continue(dns_pkt.len() as i64)
            );

            mem.put(0x00D0_0790, &16u32.to_le_bytes());
            let n_dns = match dispatch_linux_syscall_with_net(
                &mut st_rv,
                &cs_rv,
                3,
                207,
                [3, 0x00D0_0800, 128, 0, 0x00D0_0780, 0x00D0_0790],
                1,
                &mem,
                &mut vfs,
                &mut ad,
            ) {
                LinuxSyscallOutcome::Continue(v) => v as usize,
                _ => unreachable!(),
            };
            assert!(n_dns > dns_pkt.len());
            assert_eq!(&mem.get(0x00D0_0800u64 + (n_dns as u64) - 4, 4), &[192, 168, 50, 1]);
        }

        // 4) 動態撤銷 CSpace 權限 + netd #PF 崩潰自癒對 POSIX Socket 之 ECONNRESET 隔離
        {
            let mut ad = NetSupervisorSandboxAdapter::<MockHal, _, _>::new(
                &mut sup, &mut nic, &mut alloc, 28_000,
            );
            assert_eq!(
                dispatch_linux_syscall_with_net(
                    &mut st_x86, &cs_x86, 1, 41, [AF_INET, SOCK_STREAM, 0, 0, 0, 0], 1, &mem, &mut vfs, &mut ad
                ),
                LinuxSyscallOutcome::Continue(3)
            );
            assert_eq!(
                dispatch_linux_syscall_with_net(
                    &mut st_x86, &cs_x86, 1, 42, [3, 0x00D0_0120, 16, 0, 0, 0], 1, &mem, &mut vfs, &mut ad
                ),
                LinuxSyscallOutcome::Continue(0)
            );
        }

        // 注入 netd #PF：既有 POSIX socket write 絕不重播，立即回傳 LINUX_ECONNRESET (-104)，且零頁框洩漏
        let pkts_before = nic.data_pkts_seen;
        if let Some(ref mut p) = sup.proc {
            if let Some(ref mut rv) = p.rv64_cpu {
                rv.pc = USER_NET_FAULT_INJECT_VADDR;
            }
            p.ctx.pc = USER_NET_FAULT_INJECT_VADDR;
        }
        {
            let mut ad = NetSupervisorSandboxAdapter::<MockHal, _, _>::new(
                &mut sup, &mut nic, &mut alloc, 28_500,
            );
            mem.put(0x00D0_0200, b"never-replay");
            assert_eq!(
                dispatch_linux_syscall_with_net(
                    &mut st_x86, &cs_x86, 1, 1, [3, 0x00D0_0200, 12, 0, 0, 0], 1, &mem, &mut vfs, &mut ad
                ),
                LinuxSyscallOutcome::Continue(LINUX_ECONNRESET)
            );
            let _ = dispatch_linux_syscall_with_net(
                &mut st_x86, &cs_x86, 1, 3, [3, 0, 0, 0, 0, 0], 1, &mem, &mut vfs, &mut ad,
            );
        }
        assert_eq!(nic.data_pkts_seen, pkts_before);
        assert_eq!(sup.active_pid(), Some(2));
        assert_eq!(alloc.live_frames(), steady_frames);

        // 撤銷 cs_x86 根網路能力後，再次呼叫 socket() 立即回傳 LINUX_EACCES
        cs_x86.revoke(cap_x86).expect("revoke cap_x86");
        {
            let mut ad = NetSupervisorSandboxAdapter::<MockHal, _, _>::new(
                &mut sup, &mut nic, &mut alloc, 29_000,
            );
            assert_eq!(
                dispatch_linux_syscall_with_net(
                    &mut st_x86, &cs_x86, 1, 41, [AF_INET, SOCK_STREAM, 0, 0, 0, 0], 1, &mem, &mut vfs, &mut ad
                ),
                LinuxSyscallOutcome::Continue(LINUX_EACCES)
            );
        }

        let _ = sup.shutdown_and_free_all::<MockHal, _>(&mut alloc);
        assert_eq!(alloc.live_frames(), 0);
    }

    #[test]
    fn verify_x7a_nic_admin_gate_dns_profile_override_and_ipv6_eui64() {
        let _lock = crate::syscall::BOOT_TEST_MUTEX.lock();
        let mut alloc = NetRecyclingAlloc::new(0x2200_0000);
        let lbp = load_real_riscv64_netd_lbp();
        let mut sup = NetServiceSupervisor::new();
        sup.boot_from_lbp_bytes::<MockHal, _>(&lbp, &mut alloc)
            .expect("boot real riscv64 netd");

        let mut nic = VirtualTransportNic::new();
        let lease = sup
            .dhcp_acquire::<MockHal, _, _>(nic.now_ms, 64, 2, &mut nic, &mut alloc)
            .expect("dhcp_acquire");
        assert_eq!(lease.ipv4, [192, 168, 50, 42]);
        assert_eq!(sup.effective_dns_ipv4(), [192, 168, 50, 1]);

        // 1. IPv6 Dual-Stack 依真實 MAC 推導 RFC 4291 EUI-64，關閉後即時為 None
        let v6 = sup.ipv6_link_local_eui64(None).expect("ipv6 link-local");
        assert_eq!(&v6[0..2], &[0xfe, 0x80]);
        assert_eq!(&v6[11..13], &[0xff, 0xfe]);
        sup.set_ipv6_dual_stack(false);
        assert!(sup.ipv6_link_local_eui64(None).is_none());
        sup.set_ipv6_dual_stack(true);

        // 2. 切換 DNS 設定檔至 1.1.1.1 (idx=0) 並驗證保留 DHCP 租約且切回 DHCP Auto (idx=3) 恢復 192.168.50.1
        let d0 = sup.apply_dns_profile::<MockHal, _, _>(0, &mut nic, &mut alloc);
        assert_eq!(d0, [1, 1, 1, 1]);
        assert_eq!(sup.cached_status().dns_server, [1, 1, 1, 1]);
        assert_eq!(sup.cached_dhcp_lease().unwrap().ipv4, [192, 168, 50, 42]);

        let d_auto = sup.apply_dns_profile::<MockHal, _, _>(3, &mut nic, &mut alloc);
        assert_eq!(d_auto, [192, 168, 50, 1]);
        let dns_res = sup
            .dns_query_a::<MockHal, _, _>("liberate.os", nic.now_ms, 64, &mut nic, &mut alloc)
            .expect("dns_query_a after DHCP Auto restore");
        assert_eq!(dns_res.resolved_ipv4, [192, 168, 50, 1]);

        // 3. 關閉 NIC 管理開關後，底層受控 NIC IPC 閘門真實回報 LinkDown 並阻斷出站 DNS 查詢
        sup.set_nic_admin_enabled(false);
        let st_down = sup
            .get_status::<MockHal, _, _>(&mut nic, &mut alloc)
            .expect("get_status while disabled");
        assert!(!st_down.link_up);
        let err = sup
            .dns_query_a::<MockHal, _, _>("liberate.os", nic.now_ms, 16, &mut nic, &mut alloc)
            .expect_err("dns_query_a must fail when NIC admin disabled");
        assert_eq!(err, NetServiceError::LinkDown);

        sup.set_nic_admin_enabled(true);
        let st_up = sup
            .get_status::<MockHal, _, _>(&mut nic, &mut alloc)
            .expect("get_status while re-enabled");
        assert!(st_up.link_up);
        let ok = sup
            .dns_query_a::<MockHal, _, _>("liberate.os", nic.now_ms, 64, &mut nic, &mut alloc)
            .expect("dns_query_a recovers when NIC re-enabled");
        assert_eq!(ok.resolved_ipv4, [192, 168, 50, 1]);

        sup.shutdown_and_free_all::<MockHal, _>(&mut alloc);
        assert_eq!(alloc.live_frames(), 0);
    }

    #[test]
    fn verify_x7b_vpn_kill_switch_blocks_plaintext_and_wg0_recovers_on_real_netd() {
        let _lock = crate::syscall::BOOT_TEST_MUTEX.lock();
        let mut alloc = NetRecyclingAlloc::new(0x2400_0000);
        let lbp = load_real_riscv64_netd_lbp();
        let mut sup = NetServiceSupervisor::new();
        sup.boot_from_lbp_bytes::<MockHal, _>(&lbp, &mut alloc)
            .expect("boot real riscv64 netd");

        let mut nic = VirtualTransportNic::new();
        let lease = sup
            .dhcp_acquire::<MockHal, _, _>(nic.now_ms, 64, 2, &mut nic, &mut alloc)
            .expect("dhcp_acquire");
        assert_eq!(lease.ipv4, [192, 168, 50, 42]);

        // 先做一次正常 DNS 解析，同時把網關 ARP 寫入快取
        let d_ok = sup
            .dns_query_a::<MockHal, _, _>("liberate.os", nic.now_ms, 64, &mut nic, &mut alloc)
            .expect("baseline dns_query_a");
        assert_eq!(d_ok.resolved_ipv4, [192, 168, 50, 1]);

        // 1. 開啟 VPN Kill-Switch（但 VPN 未連線）：所有出站明文 DNS 查詢必被核心閘門攔截，底層 NIC TX 封包增量為 0
        sup.vpn_wg.kill_switch = true;
        let tx_before_ks = nic.query_info().unwrap().tx_packets;
        let blocked_before = sup.vpn_wg.kill_switch_blocked_packets;
        let ks_err = sup.dns_query_a::<MockHal, _, _>("liberate.os", nic.now_ms, 16, &mut nic, &mut alloc);
        assert!(ks_err.is_err(), "Kill-Switch must block outbound plaintext DNS");
        assert!(
            sup.vpn_wg.kill_switch_blocked_packets > blocked_before,
            "Kill-Switch blocked counter must increment"
        );
        assert_eq!(
            nic.query_info().unwrap().tx_packets,
            tx_before_ks,
            "Zero plaintext IPv4 packets may leak to NIC while Kill-Switch is engaged"
        );

        // 2. 建立 wg0 AEAD 隧道連線：DNS 流量經 wg0 加密計數並恢復成功
        let _ = sup.vpn_wg.connect_or_rekey();
        let enc_before = sup.vpn_wg.tx_encrypted_packets;
        let d_vpn = sup
            .dns_query_a::<MockHal, _, _>("liberate.os", nic.now_ms, 64, &mut nic, &mut alloc)
            .expect("dns_query_a must succeed once wg0 tunnel is connected");
        assert_eq!(d_vpn.resolved_ipv4, [192, 168, 50, 1]);
        assert!(sup.vpn_wg.tx_encrypted_packets > enc_before);

        // 3. 模擬 wg0 意外斷線（Kill-Switch 仍保持開啟）：下一次 DNS 立即再次被零洩漏攔截
        sup.vpn_wg.simulate_drop_or_reset();
        let tx_before_drop = nic.query_info().unwrap().tx_packets;
        let blocked_before_drop = sup.vpn_wg.kill_switch_blocked_packets;
        let drop_err = sup.dns_query_a::<MockHal, _, _>("liberate.os", nic.now_ms, 16, &mut nic, &mut alloc);
        assert!(drop_err.is_err(), "Post-drop Kill-Switch must block immediately");
        assert!(sup.vpn_wg.kill_switch_blocked_packets > blocked_before_drop);
        assert_eq!(nic.query_info().unwrap().tx_packets, tx_before_drop);
        sup.shutdown_and_free_all::<MockHal, _>(&mut alloc);
        assert_eq!(alloc.live_frames(), 0);
    }

    #[test]
    fn verify_x8a_real_netd_mdns_udp5353_ipp631_raw9100_and_escl_http_scan() {
        use alloc::collections::VecDeque;

        struct MockLanMfpNic {
            now_ms: u64,
            rx_q: VecDeque<Vec<u8>>,
            tx_packets: u64,
            rx_packets: u64,
            mdns_seen: bool,
            ipp_duplex_seen: bool,
            escl_300dpi_seen: bool,
            srv_seq: u32,
        }

        impl MockLanMfpNic {
            fn new() -> Self {
                Self {
                    now_ms: 5_000,
                    rx_q: VecDeque::new(),
                    tx_packets: 0,
                    rx_packets: 0,
                    mdns_seen: false,
                    ipp_duplex_seen: false,
                    escl_300dpi_seen: false,
                    srv_seq: 0x1000_0000,
                }
            }

            fn tcp_checksum(src: [u8; 4], dst: [u8; 4], seg: &[u8]) -> u16 {
                let mut pseudo = Vec::with_capacity(12 + seg.len());
                pseudo.extend_from_slice(&src);
                pseudo.extend_from_slice(&dst);
                pseudo.push(0);
                pseudo.push(6);
                pseudo.extend_from_slice(&(seg.len() as u16).to_be_bytes());
                pseudo.extend_from_slice(seg);
                rfc1071_checksum(&pseudo)
            }

            fn push_ip_frame(&mut self, dst_mac: [u8; 6], src_ip: [u8; 4], dst_ip: [u8; 4], proto: u8, l4: &[u8]) {
                let total_len = (20 + l4.len()) as u16;
                let mut ip = [0u8; 20];
                ip[0] = 0x45;
                ip[2..4].copy_from_slice(&total_len.to_be_bytes());
                ip[8] = 64;
                ip[9] = proto;
                ip[12..16].copy_from_slice(&src_ip);
                ip[16..20].copy_from_slice(&dst_ip);
                let csum = rfc1071_checksum(&ip);
                ip[10..12].copy_from_slice(&csum.to_be_bytes());

                let mut frame = Vec::with_capacity(14 + 20 + l4.len());
                frame.extend_from_slice(&dst_mac);
                frame.extend_from_slice(&[0x52, 0x54, 0x00, 0x88, 0x80, 0x01]);
                frame.extend_from_slice(&0x0800u16.to_be_bytes());
                frame.extend_from_slice(&ip);
                frame.extend_from_slice(l4);
                self.rx_q.push_back(frame);
            }

            fn push_tcp_seg(
                &mut self,
                dst_mac: [u8; 6],
                src_ip: [u8; 4],
                dst_ip: [u8; 4],
                sport: u16,
                dport: u16,
                seq: u32,
                ack: u32,
                flags: u8,
                payload: &[u8],
            ) {
                let mut seg = vec![0u8; 20 + payload.len()];
                seg[0..2].copy_from_slice(&sport.to_be_bytes());
                seg[2..4].copy_from_slice(&dport.to_be_bytes());
                seg[4..8].copy_from_slice(&seq.to_be_bytes());
                seg[8..12].copy_from_slice(&ack.to_be_bytes());
                seg[12] = 5 << 4;
                seg[13] = flags;
                seg[14..16].copy_from_slice(&16384u16.to_be_bytes());
                seg[20..].copy_from_slice(payload);
                let csum = Self::tcp_checksum(src_ip, dst_ip, &seg);
                seg[16..18].copy_from_slice(&csum.to_be_bytes());
                self.push_ip_frame(dst_mac, src_ip, dst_ip, 6, &seg);
            }
        }

        impl NetNicBackend for MockLanMfpNic {
            fn query_info(&mut self) -> Result<NicBackendInfo, i32> {
                Ok(NicBackendInfo {
                    mac: [0x52, 0x54, 0x00, 0x12, 0x34, 0x8A],
                    link_up: true,
                    now_ms: self.now_ms,
                    tx_packets: self.tx_packets,
                    rx_packets: self.rx_packets,
                })
            }

            fn tx_frame(&mut self, frame: &[u8]) -> Result<(), i32> {
                self.tx_packets += 1;
                if frame.len() < 14 {
                    return Ok(());
                }
                let cli_mac: [u8; 6] = frame[6..12].try_into().unwrap();
                let eth = u16::from_be_bytes([frame[12], frame[13]]);
                if eth == 0x0806 && frame.len() >= 42 && u16::from_be_bytes([frame[20], frame[21]]) == 1 {
                    let sender_ip: [u8; 4] = frame[28..32].try_into().unwrap();
                    let target_ip: [u8; 4] = frame[38..42].try_into().unwrap();
                    let mut arp = vec![0u8; 42];
                    arp[0..6].copy_from_slice(&cli_mac);
                    arp[6..12].copy_from_slice(&[0x52, 0x54, 0x00, 0x88, 0x80, 0x01]);
                    arp[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
                    arp[14..22].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, 2]);
                    arp[22..28].copy_from_slice(&[0x52, 0x54, 0x00, 0x88, 0x80, 0x01]);
                    arp[28..32].copy_from_slice(&target_ip);
                    arp[32..38].copy_from_slice(&cli_mac);
                    arp[38..42].copy_from_slice(&sender_ip);
                    self.rx_q.push_back(arp);
                    return Ok(());
                }
                if eth != 0x0800 || frame.len() < 34 {
                    return Ok(());
                }
                let ihl = ((frame[14] & 0x0F) as usize) * 4;
                let proto = frame[23];
                let src_ip: [u8; 4] = frame[26..30].try_into().unwrap();
                let dst_ip: [u8; 4] = frame[30..34].try_into().unwrap();
                let l4 = &frame[14 + ihl..];

                if proto == 17 && l4.len() >= 12 {
                    let sport = u16::from_be_bytes([l4[0], l4[1]]);
                    let dport = u16::from_be_bytes([l4[2], l4[3]]);
                    if dst_ip == [224, 0, 0, 251] && dport == 5353 {
                        self.mdns_seen = true;
                        let tx_id = u16::from_be_bytes([l4[8], l4[9]]);
                        let mdns_body = crate::print_scan::tests::build_sample_mdns_ipp_escl_response(tx_id);
                        let ulen = (8 + mdns_body.len()) as u16;
                        let mut udp = vec![0u8; 8 + mdns_body.len()];
                        udp[0..2].copy_from_slice(&5353u16.to_be_bytes());
                        udp[2..4].copy_from_slice(&sport.to_be_bytes());
                        udp[4..6].copy_from_slice(&ulen.to_be_bytes());
                        udp[8..].copy_from_slice(&mdns_body);
                        let csum = udp_checksum([224, 0, 0, 251], src_ip, &udp);
                        udp[6..8].copy_from_slice(&csum.to_be_bytes());
                        self.push_ip_frame(cli_mac, [224, 0, 0, 251], src_ip, 17, &udp);
                    }
                    return Ok(());
                }

                if proto == 6 && l4.len() >= 20 {
                    let sport = u16::from_be_bytes([l4[0], l4[1]]);
                    let dport = u16::from_be_bytes([l4[2], l4[3]]);
                    let seq = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
                    let doff = ((l4[12] >> 4) as usize) * 4;
                    let flags = l4[13];
                    let payload = if doff <= l4.len() { &l4[doff..] } else { &[] };

                    if (flags & 0x02) != 0 {
                        let s = self.srv_seq;
                        self.push_tcp_seg(cli_mac, dst_ip, src_ip, dport, sport, s, seq.wrapping_add(1), 0x12, &[]);
                        self.srv_seq = self.srv_seq.wrapping_add(1);
                    } else if !payload.is_empty() {
                        let ack_next = seq.wrapping_add(payload.len() as u32);
                        let http_reply: Vec<u8> = if dport == 631 {
                            if payload.windows(b"two-sided-long-edge".len()).any(|w| w == b"two-sided-long-edge")
                                && payload.windows(b"%PDF-1.4".len()).any(|w| w == b"%PDF-1.4")
                            {
                                self.ipp_duplex_seen = true;
                            }
                            let mut ipp = vec![0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x21];
                            ipp.extend_from_slice(&6u16.to_be_bytes());
                            ipp.extend_from_slice(b"job-id");
                            ipp.extend_from_slice(&4u16.to_be_bytes());
                            ipp.extend_from_slice(&88u32.to_be_bytes());
                            ipp.push(0x03);
                            let mut r = alloc::format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/ipp\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                ipp.len()
                            ).into_bytes();
                            r.extend_from_slice(&ipp);
                            r
                        } else {
                            let req_txt = core::str::from_utf8(payload).unwrap_or("");
                            if req_txt.starts_with("GET /eSCL/ScannerCapabilities") {
                                let xml = b"<scan:ScannerCapabilities><pwg:MakeAndModel>LAN AirScan MFP</pwg:MakeAndModel><scan:MinResolution>150</scan:MinResolution><scan:MaxResolution>600</scan:MaxResolution></scan:ScannerCapabilities>";
                                let mut r = alloc::format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    xml.len()
                                ).into_bytes();
                                r.extend_from_slice(xml);
                                r
                            } else if req_txt.starts_with("POST /eSCL/ScanJobs") {
                                if req_txt.contains("<scan:XResolution>300</scan:XResolution>") {
                                    self.escl_300dpi_seen = true;
                                }
                                Vec::from(&b"HTTP/1.1 201 Created\r\nLocation: http://192.168.50.80:8080/eSCL/ScanJobs/7/NextDocument\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"[..])
                            } else {
                                let doc = b"%PDF-1.4\n%Liberate-eSCL-300DPI-Scan\n%%EOF\n";
                                let mut r = alloc::format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/pdf\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    doc.len()
                                ).into_bytes();
                                r.extend_from_slice(doc);
                                r
                            }
                        };
                        let s = self.srv_seq;
                        self.push_tcp_seg(cli_mac, dst_ip, src_ip, dport, sport, s, ack_next, 0x10, &[]);
                        self.push_tcp_seg(cli_mac, dst_ip, src_ip, dport, sport, s, ack_next, 0x19, &http_reply);
                        self.srv_seq = self.srv_seq.wrapping_add((http_reply.len() as u32) + 1);
                    } else if (flags & 0x01) != 0 {
                        let s = self.srv_seq;
                        self.push_tcp_seg(cli_mac, dst_ip, src_ip, dport, sport, s, seq.wrapping_add(1), 0x10, &[]);
                    }
                }
                Ok(())
            }

            fn rx_poll_frame(&mut self, dst: &mut [u8]) -> Result<Option<usize>, i32> {
                self.now_ms += 1;
                let Some(f) = self.rx_q.pop_front() else {
                    return Ok(None);
                };
                self.rx_packets += 1;
                dst[..f.len()].copy_from_slice(&f);
                Ok(Some(f.len()))
            }
        }

        let _lock = crate::syscall::BOOT_TEST_MUTEX.lock();
        let mut alloc = NetRecyclingAlloc::new(0x2600_0000);
        let lbp = load_real_riscv64_netd_lbp();
        let mut sup = NetServiceSupervisor::new();
        sup.boot_from_lbp_bytes::<MockHal, _>(&lbp, &mut alloc)
            .expect("boot real riscv64 netd");

        let mut nic = MockLanMfpNic::new();
        sup.configure_ipv4::<MockHal, _, _>(
            [192, 168, 50, 42],
            [255, 255, 255, 0],
            [192, 168, 50, 1],
            [192, 168, 50, 1],
            &mut nic,
            &mut alloc,
        )
        .expect("configure_ipv4");

        let mut ps = crate::print_scan::PrintScanSubsystem::new();
        let t0 = nic.now_ms;
        let found = ps.discover_via_net::<MockHal, _, _>(&mut sup, &mut nic, &mut alloc, t0);
        assert!(nic.mdns_seen, "must transmit real mDNS query to 224.0.0.251:5353");
        assert_eq!(found, 2, "must discover both IPP printer and eSCL scanner via mDNS + HTTP caps");
        assert_eq!(ps.scanner().unwrap().name, "LAN AirScan MFP");

        let t1 = nic.now_ms;
        let job = ps
            .submit_test_page::<MockHal, _, _>(&mut sup, &mut nic, &mut alloc, t1)
            .expect("real IPP/1.1 Print-Job over TCP 631");
        assert!(nic.ipp_duplex_seen, "IPP Print-Job must transmit duplex keyword and %PDF-1.4 payload");
        assert_eq!(job.job_id, 88);

        let t2 = nic.now_ms;
        let scan = ps
            .trigger_escl_scan::<MockHal, _, _>(&mut sup, &mut nic, &mut alloc, t2)
            .expect("real eSCL ScanJobs -> 201 Location -> NextDocument over TCP 8080");
        assert!(nic.escl_300dpi_seen, "eSCL XML must request 300 DPI");
        assert_eq!(scan.dpi, 300);
        assert!(ps.last_pdf_spool.starts_with(b"%PDF-1.4"));
        assert_eq!(sup.active_tcp_count(), 0, "zero TCP socket leak after mDNS + IPP + eSCL");

        sup.shutdown_and_free_all::<MockHal, _>(&mut alloc);
        assert_eq!(alloc.live_frames(), 0);
    }

    #[test]
    fn verify_x8b_real_netd_webdav_caldav_propfind_kms_bearer_and_cow_vfs_sync() {
        use alloc::collections::VecDeque;
        use services_vfs_server::{LbfsBlockDevice, LbfsError, LbfsVolume};

        struct MockDavServerNic {
            now_ms: u64,
            rx_q: VecDeque<Vec<u8>>,
            tx_packets: u64,
            rx_packets: u64,
            options_seen: bool,
            propfind_auth_seen: bool,
            depth1_seen: bool,
            srv_seq: u32,
        }

        impl MockDavServerNic {
            fn new() -> Self {
                Self {
                    now_ms: 9_000,
                    rx_q: VecDeque::new(),
                    tx_packets: 0,
                    rx_packets: 0,
                    options_seen: false,
                    propfind_auth_seen: false,
                    depth1_seen: false,
                    srv_seq: 0x2000_0000,
                }
            }

            fn tcp_csum(src: [u8; 4], dst: [u8; 4], seg: &[u8]) -> u16 {
                let mut pseudo = Vec::with_capacity(12 + seg.len());
                pseudo.extend_from_slice(&src);
                pseudo.extend_from_slice(&dst);
                pseudo.push(0);
                pseudo.push(6);
                pseudo.extend_from_slice(&(seg.len() as u16).to_be_bytes());
                pseudo.extend_from_slice(seg);
                rfc1071_checksum(&pseudo)
            }

            fn push_tcp(
                &mut self,
                dst_mac: [u8; 6],
                src_ip: [u8; 4],
                dst_ip: [u8; 4],
                sport: u16,
                dport: u16,
                seq: u32,
                ack: u32,
                flags: u8,
                payload: &[u8],
            ) {
                let mut seg = vec![0u8; 20 + payload.len()];
                seg[0..2].copy_from_slice(&sport.to_be_bytes());
                seg[2..4].copy_from_slice(&dport.to_be_bytes());
                seg[4..8].copy_from_slice(&seq.to_be_bytes());
                seg[8..12].copy_from_slice(&ack.to_be_bytes());
                seg[12] = 5 << 4;
                seg[13] = flags;
                seg[14..16].copy_from_slice(&16384u16.to_be_bytes());
                seg[20..].copy_from_slice(payload);
                let csum = Self::tcp_csum(src_ip, dst_ip, &seg);
                seg[16..18].copy_from_slice(&csum.to_be_bytes());

                let total_len = (20 + seg.len()) as u16;
                let mut ip = [0u8; 20];
                ip[0] = 0x45;
                ip[2..4].copy_from_slice(&total_len.to_be_bytes());
                ip[8] = 64;
                ip[9] = 6;
                ip[12..16].copy_from_slice(&src_ip);
                ip[16..20].copy_from_slice(&dst_ip);
                let icsum = rfc1071_checksum(&ip);
                ip[10..12].copy_from_slice(&icsum.to_be_bytes());

                let mut frame = Vec::with_capacity(14 + 20 + seg.len());
                frame.extend_from_slice(&dst_mac);
                frame.extend_from_slice(&[0x52, 0x54, 0x00, 0x8B, 0x00, 0x01]);
                frame.extend_from_slice(&0x0800u16.to_be_bytes());
                frame.extend_from_slice(&ip);
                frame.extend_from_slice(&seg);
                self.rx_q.push_back(frame);
            }
        }

        impl NetNicBackend for MockDavServerNic {
            fn query_info(&mut self) -> Result<NicBackendInfo, i32> {
                Ok(NicBackendInfo {
                    mac: [0x52, 0x54, 0x00, 0x12, 0x34, 0x8B],
                    link_up: true,
                    now_ms: self.now_ms,
                    tx_packets: self.tx_packets,
                    rx_packets: self.rx_packets,
                })
            }

            fn tx_frame(&mut self, frame: &[u8]) -> Result<(), i32> {
                self.tx_packets += 1;
                if frame.len() < 14 {
                    return Ok(());
                }
                let cli_mac: [u8; 6] = frame[6..12].try_into().unwrap();
                let eth = u16::from_be_bytes([frame[12], frame[13]]);
                if eth == 0x0806 && frame.len() >= 42 && u16::from_be_bytes([frame[20], frame[21]]) == 1 {
                    let sender_ip: [u8; 4] = frame[28..32].try_into().unwrap();
                    let target_ip: [u8; 4] = frame[38..42].try_into().unwrap();
                    let mut arp = vec![0u8; 42];
                    arp[0..6].copy_from_slice(&cli_mac);
                    arp[6..12].copy_from_slice(&[0x52, 0x54, 0x00, 0x8B, 0x00, 0x01]);
                    arp[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
                    arp[14..22].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, 2]);
                    arp[22..28].copy_from_slice(&[0x52, 0x54, 0x00, 0x8B, 0x00, 0x01]);
                    arp[28..32].copy_from_slice(&target_ip);
                    arp[32..38].copy_from_slice(&cli_mac);
                    arp[38..42].copy_from_slice(&sender_ip);
                    self.rx_q.push_back(arp);
                    return Ok(());
                }
                if eth != 0x0800 || frame.len() < 34 {
                    return Ok(());
                }
                let ihl = ((frame[14] & 0x0F) as usize) * 4;
                let proto = frame[23];
                let src_ip: [u8; 4] = frame[26..30].try_into().unwrap();
                let dst_ip: [u8; 4] = frame[30..34].try_into().unwrap();
                let l4 = &frame[14 + ihl..];
                if proto != 6 || l4.len() < 20 {
                    return Ok(());
                }
                let sport = u16::from_be_bytes([l4[0], l4[1]]);
                let dport = u16::from_be_bytes([l4[2], l4[3]]);
                let seq = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
                let doff = ((l4[12] >> 4) as usize) * 4;
                let flags = l4[13];
                let payload = if doff <= l4.len() { &l4[doff..] } else { &[] };

                if (flags & 0x02) != 0 {
                    let s = self.srv_seq;
                    self.push_tcp(cli_mac, dst_ip, src_ip, dport, sport, s, seq.wrapping_add(1), 0x12, &[]);
                    self.srv_seq = self.srv_seq.wrapping_add(1);
                } else if !payload.is_empty() {
                    let ack_next = seq.wrapping_add(payload.len() as u32);
                    let req = core::str::from_utf8(payload).unwrap_or("");
                    let reply: Vec<u8> = if req.starts_with("OPTIONS ") {
                        self.options_seen = true;
                        Vec::from(&b"HTTP/1.1 200 OK\r\nDAV: 1, 2, calendar-access, addressbook\r\nAllow: OPTIONS, PROPFIND, GET, PUT\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"[..])
                    } else if req.starts_with("PROPFIND ") {
                        if req.contains("Authorization: Bearer liberate-x8b-kms-bearer-token-v1") {
                            self.propfind_auth_seen = true;
                        }
                        if req.contains("Depth: 1") {
                            self.depth1_seen = true;
                        }
                        let xml = b"<?xml version=\"1.0\"?><d:multistatus xmlns:d=\"DAV:\" xmlns:c=\"urn:ietf:params:xml:ns:caldav\"><d:response><d:href>/dav/calendars/x8b.ics</d:href><d:propstat><d:prop><d:displayname>X8-B Live Event</d:displayname><d:getetag>\"etag-live-8b\"</d:getetag><c:calendar-data>BEGIN:VCALENDAR\nSUMMARY:Live DAV Sync OK\nEND:VCALENDAR</c:calendar-data></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>";
                        let mut r = alloc::format!(
                            "HTTP/1.1 207 Multi-Status\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            xml.len()
                        ).into_bytes();
                        r.extend_from_slice(xml);
                        r
                    } else {
                        Vec::from(&b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"[..])
                    };
                    let s = self.srv_seq;
                    self.push_tcp(cli_mac, dst_ip, src_ip, dport, sport, s, ack_next, 0x10, &[]);
                    self.push_tcp(cli_mac, dst_ip, src_ip, dport, sport, s, ack_next, 0x19, &reply);
                    self.srv_seq = self.srv_seq.wrapping_add((reply.len() as u32) + 1);
                } else if (flags & 0x01) != 0 {
                    let s = self.srv_seq;
                    self.push_tcp(cli_mac, dst_ip, src_ip, dport, sport, s, seq.wrapping_add(1), 0x10, &[]);
                }
                Ok(())
            }

            fn rx_poll_frame(&mut self, dst: &mut [u8]) -> Result<Option<usize>, i32> {
                self.now_ms += 1;
                let Some(f) = self.rx_q.pop_front() else {
                    return Ok(None);
                };
                self.rx_packets += 1;
                dst[..f.len()].copy_from_slice(&f);
                Ok(Some(f.len()))
            }
        }

        struct TestVfsDisk(Vec<u8>);
        impl LbfsBlockDevice for TestVfsDisk {
            fn capacity_sectors(&self) -> u64 {
                (self.0.len() / 512) as u64
            }
            fn read_sectors(&mut self, start_lba: u64, dst: &mut [u8]) -> Result<(), LbfsError> {
                let off = (start_lba as usize) * 512;
                dst.copy_from_slice(&self.0[off..off + dst.len()]);
                Ok(())
            }
            fn write_sectors_and_flush(&mut self, start_lba: u64, src: &[u8]) -> Result<(), LbfsError> {
                let off = (start_lba as usize) * 512;
                self.0[off..off + src.len()].copy_from_slice(src);
                Ok(())
            }
        }

        let _lock = crate::syscall::BOOT_TEST_MUTEX.lock();
        let mut alloc = NetRecyclingAlloc::new(0x2800_0000);
        let lbp = load_real_riscv64_netd_lbp();
        let mut sup = NetServiceSupervisor::new();
        sup.boot_from_lbp_bytes::<MockHal, _>(&lbp, &mut alloc)
            .expect("boot real riscv64 netd");

        let mut nic = MockDavServerNic::new();
        sup.configure_ipv4::<MockHal, _, _>(
            [192, 168, 50, 42],
            [255, 255, 255, 0],
            [192, 168, 50, 1],
            [192, 168, 50, 1],
            &mut nic,
            &mut alloc,
        )
        .expect("configure_ipv4");

        let mut inet = crate::inet_accounts::InetAccountsSubsystem::new();
        // 僅開啟 slot 2 (CalDAV/CardDAV) 指向測試 DAV 端點
        inet.toggle_account(0); // disable slot 0
        inet.set_account_endpoint_for_test(2, "http://192.168.50.90:8080/dav/calendars/");

        let tls_cfg = services_net_stack::Tls13ClientConfig::default_client();
        let t0 = nic.now_ms;
        let rep = inet.sync_enabled_accounts_via_net::<MockHal, _, _>(
            &mut sup,
            &tls_cfg,
            &mut nic,
            &mut alloc,
            t0,
        );
        assert!(nic.options_seen, "must send DAV OPTIONS handshake");
        assert!(nic.propfind_auth_seen, "must send KMS-unsealed Bearer token in PROPFIND");
        assert!(nic.depth1_seen, "must send Depth: 1 header in PROPFIND");
        assert_eq!(rep.succeeded_accounts, 1);
        assert_eq!(rep.total_dav_items, 1);

        let mut disk = TestVfsDisk(vec![0u8; 2048 * 512]);
        let mut vol = LbfsVolume::new_unmounted();
        vol.mount_or_format(&mut disk, 1_797_200_100).expect("format LBFS");
        let written = inet
            .persist_report_to_lbfs(&mut vol, &mut disk, &rep, 1_797_200_101)
            .expect("persist live DAV result to CoW VFS");
        assert_eq!(written, 1);

        let mut ics_txt_buf = alloc::vec![0u8; 2048];
        let ics_txt_n = vol.read_file(&mut disk, "/home/user/sync/caldav_carddav.ics", &mut ics_txt_buf).expect("read synced .ics from CoW VFS");
        let ics_txt = core::str::from_utf8(&ics_txt_buf[..ics_txt_n]).unwrap();
        assert!(ics_txt.contains("Live DAV Sync OK"));
        assert_eq!(sup.active_tcp_count(), 0, "zero TCP socket leak after DAV sync");

        sup.shutdown_and_free_all::<MockHal, _>(&mut alloc);
        assert_eq!(alloc.live_frames(), 0);
    }

    #[test]
    fn verify_x11a_l3_l4_stateful_firewall_conntrack_stealth_and_port_rules() {
        fn build_ipv4_tcp_frame(
            src_ip: [u8; 4],
            dst_ip: [u8; 4],
            src_port: u16,
            dst_port: u16,
            tcp_flags: u8,
        ) -> [u8; 54] {
            let mut f = [0u8; 54];
            f[12] = 0x08;
            f[13] = 0x00;
            f[14] = 0x45;
            f[16..18].copy_from_slice(&40u16.to_be_bytes());
            f[22] = 64;
            f[23] = 6;
            f[26..30].copy_from_slice(&src_ip);
            f[30..34].copy_from_slice(&dst_ip);
            f[34..36].copy_from_slice(&src_port.to_be_bytes());
            f[36..38].copy_from_slice(&dst_port.to_be_bytes());
            f[46] = 0x50;
            f[47] = tcp_flags;
            f
        }

        fn build_ipv4_icmp_frame(
            src_ip: [u8; 4],
            dst_ip: [u8; 4],
            icmp_type: u8,
            icmp_id: u16,
        ) -> [u8; 42] {
            let mut f = [0u8; 42];
            f[12] = 0x08;
            f[13] = 0x00;
            f[14] = 0x45;
            f[16..18].copy_from_slice(&28u16.to_be_bytes());
            f[22] = 64;
            f[23] = 1;
            f[26..30].copy_from_slice(&src_ip);
            f[30..34].copy_from_slice(&dst_ip);
            f[34] = icmp_type;
            f[38..40].copy_from_slice(&icmp_id.to_be_bytes());
            f
        }

        let mut fw = L3L4StatefulFirewall::new();
        let local_ip = [10, 0, 2, 15];
        let peer_ip = [93, 184, 216, 34];

        let syn_22 = build_ipv4_tcp_frame(peer_ip, local_ip, 51234, 22, 0x02);
        assert_eq!(fw.inspect_inbound_ethernet_frame(&syn_22), FirewallVerdict::Drop);
        assert_eq!(fw.rx_dropped_packets, 1);
        assert_eq!(fw.stealth_probes_dropped, 1);

        fw.toggle_port_rule(0);
        assert_eq!(fw.inspect_inbound_ethernet_frame(&syn_22), FirewallVerdict::Allow);
        assert_eq!(fw.rule_hits, 2);

        fw.inbound_policy = FirewallInboundPolicy::StrictBlockAllInbound;
        assert_eq!(fw.inspect_inbound_ethernet_frame(&syn_22), FirewallVerdict::Drop);

        let out_syn = build_ipv4_tcp_frame(local_ip, peer_ip, 49152, 443, 0x02);
        assert_eq!(fw.on_outbound_ethernet_frame(&out_syn), FirewallVerdict::Allow);
        assert_eq!(fw.active_flow_count(), 1);
        let in_syn_ack = build_ipv4_tcp_frame(peer_ip, local_ip, 443, 49152, 0x12);
        assert_eq!(fw.inspect_inbound_ethernet_frame(&in_syn_ack), FirewallVerdict::Allow);
        assert_eq!(fw.stateful_hits, 1);

        fw.inbound_policy = FirewallInboundPolicy::AllowEstablished;
        let ext_ping = build_ipv4_icmp_frame(peer_ip, local_ip, 8, 0x1234);
        assert_eq!(fw.inspect_inbound_ethernet_frame(&ext_ping), FirewallVerdict::Drop);

        let out_ping = build_ipv4_icmp_frame(local_ip, peer_ip, 8, 0xBEEF);
        assert_eq!(fw.on_outbound_ethernet_frame(&out_ping), FirewallVerdict::Allow);
        let in_pong = build_ipv4_icmp_frame(peer_ip, local_ip, 0, 0xBEEF);
        assert_eq!(fw.inspect_inbound_ethernet_frame(&in_pong), FirewallVerdict::Allow);

        fw.stealth_mode = false;
        assert_eq!(fw.inspect_inbound_ethernet_frame(&ext_ping), FirewallVerdict::Allow);
    }
}
