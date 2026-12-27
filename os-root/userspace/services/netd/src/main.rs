#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]
#![cfg_attr(target_arch = "hexagon", feature(asm_experimental_arch))]
#![deny(unsafe_code)]

//! Liberate User-Space Network Daemon (`netd`)
//!
//! - 100% `#![deny(unsafe_code)]` 獨立無頭 User-Space 系統服務（支援 6 大 CPU 架構）。
//! - 透過 `USER_NET_NIC_SHM` 與受控端點 `NET_SVC_CAP_NIC_EP` 驅動底層 VirtIO-Net。
//! - 內建純 `no_std` Ethernet II / ARP / IPv4 / ICMP / UDP / DNS 協議棧。
//! - Crash-Only 自癒：行程崩潰重啟後自動與底層網卡同步 MAC／連線狀態並恢復服務。
//! - 內建 `NetRpcOp::DebugCrash` 故障注入（觸發 `0x00C0_0042` 硬體 MMU `#PF`）。

use core::sync::atomic::{AtomicU32, Ordering};

use liberate_sdk::{
    liberate_net_service_main, LiberateNetService, NetNicOp, NetNicShmHeader, NetRpcHeader,
    NetRpcOp, NetServiceShmContext, NET_RPC_ERR_ARP_UNRESOLVED, NET_RPC_ERR_BAD_PROTOCOL,
    NET_RPC_ERR_BUF_TOO_SMALL, NET_RPC_ERR_CONN_REFUSED, NET_RPC_ERR_CONN_RESET,
    NET_RPC_ERR_DHCP_NAK, NET_RPC_ERR_DNS_FAILED, NET_RPC_ERR_HTTP_BAD_RESP,
    NET_RPC_ERR_IN_PROGRESS, NET_RPC_ERR_INVALID_ARG, NET_RPC_ERR_INVALID_STATE,
    NET_RPC_ERR_LINK_DOWN, NET_RPC_ERR_NO_FREE_SOCKET, NET_RPC_ERR_NO_NIC,
    NET_RPC_ERR_PERM_DENIED, NET_RPC_ERR_TIMEOUT, NET_RPC_ERR_TLS_CERT_VERIFY,
    NET_RPC_ERR_TLS_FAILED, NET_RPC_ERR_TX_FAILED,
    NET_RPC_ERR_WOULD_BLOCK, NET_RPC_FLAG_NONBLOCK, NET_RPC_OK, NET_TCP_POLL_CLOSED,
    NET_TCP_POLL_CONNECTED, NET_TCP_POLL_CONNECTING, NET_TCP_POLL_EOF,
    NET_TCP_POLL_READABLE, NET_TCP_POLL_WRITABLE, USER_NET_MAX_TCP_SOCKETS,
    USER_NET_NIC_HEADER_BYTES, USER_NET_NIC_MAX_FRAME, USER_NET_RPC_HEADER_BYTES,
};
use services_net_stack::{
    http_get_ip, https_get_ip, parse_web_url, poll_tcp_pool_budget, poll_tcp_pool_once,
    DhcpError, DhcpLease, HttpError, Ipv4Config, NetFrameIo, NetStack, NetStackError,
    NicLinkInfo, TcpClient, TcpError, Tls13ClientConfig, Tls13Scratch, TlsError,
    HTTP_MAX_REQ_BYTES,
};

/// 非零 `.data` 區段標記（確保產生標準三段式 W^X PT_LOAD：RX .text / R .rodata / RW .data+.bss）
static NETD_PROTOCOL_COOKIE: AtomicU32 = AtomicU32::new(0x4E45_5444); // "NETD"

const DEFAULT_PING_PAYLOAD: &[u8] = b"liberate-netd-icmp";
const SCRATCH_BYTES: usize = 1536;
const REP_SCRATCH_BYTES: usize = 8192;

fn map_stack_err(e: NetStackError) -> i32 {
    match e {
        NetStackError::NoNic => NET_RPC_ERR_NO_NIC,
        NetStackError::LinkDown => NET_RPC_ERR_LINK_DOWN,
        NetStackError::TxFailed => NET_RPC_ERR_TX_FAILED,
        NetStackError::Timeout => NET_RPC_ERR_TIMEOUT,
        NetStackError::InvalidArg => NET_RPC_ERR_INVALID_ARG,
        NetStackError::BufferTooSmall => NET_RPC_ERR_BUF_TOO_SMALL,
        NetStackError::ArpUnresolved => NET_RPC_ERR_ARP_UNRESOLVED,
        NetStackError::DnsFailed => NET_RPC_ERR_DNS_FAILED,
    }
}

fn map_dhcp_err(e: DhcpError) -> i32 {
    match e {
        DhcpError::Net(n) => map_stack_err(n),
        DhcpError::Nak => NET_RPC_ERR_DHCP_NAK,
        DhcpError::InvalidPacket => NET_RPC_ERR_BAD_PROTOCOL,
        DhcpError::Timeout => NET_RPC_ERR_TIMEOUT,
    }
}

fn map_tcp_err(e: TcpError) -> i32 {
    match e {
        TcpError::Net(n) => map_stack_err(n),
        TcpError::InvalidState => NET_RPC_ERR_INVALID_STATE,
        TcpError::ConnectionRefused => NET_RPC_ERR_CONN_REFUSED,
        TcpError::ConnectionReset => NET_RPC_ERR_CONN_RESET,
        TcpError::Timeout => NET_RPC_ERR_TIMEOUT,
        TcpError::WouldBlock => NET_RPC_ERR_WOULD_BLOCK,
        TcpError::InProgress => NET_RPC_ERR_IN_PROGRESS,
    }
}

fn slot_poll_flags(cli: &TcpClient) -> u16 {
    let mut f = 0u16;
    if cli.is_connecting() { f |= NET_TCP_POLL_CONNECTING; }
    if cli.is_established() { f |= NET_TCP_POLL_CONNECTED; }
    if cli.can_read_now() { f |= NET_TCP_POLL_READABLE; }
    if cli.can_write_now() { f |= NET_TCP_POLL_WRITABLE; }
    if cli.peer_fin_seen() { f |= NET_TCP_POLL_EOF; }
    if cli.is_closed() { f |= NET_TCP_POLL_CLOSED; }
    f
}

fn map_http_err(e: HttpError) -> i32 {
    match e {
        HttpError::InvalidUrl => NET_RPC_ERR_INVALID_ARG,
        HttpError::BadResponse
        | HttpError::HeaderTooLarge
        | HttpError::InvalidChunkedEncoding => NET_RPC_ERR_HTTP_BAD_RESP,
        HttpError::Tcp(t) => map_tcp_err(t),
        HttpError::Tls(TlsError::Transport(t)) => map_tcp_err(t),
        HttpError::Tls(TlsError::CertificateVerifyFailed) => NET_RPC_ERR_TLS_CERT_VERIFY,
        HttpError::Tls(_) => NET_RPC_ERR_TLS_FAILED,
    }
}

fn map_nic_ipc_err(rc: i32) -> NetStackError {
    match rc {
        NET_RPC_ERR_NO_NIC => NetStackError::NoNic,
        NET_RPC_ERR_LINK_DOWN => NetStackError::LinkDown,
        NET_RPC_ERR_TIMEOUT => NetStackError::Timeout,
        NET_RPC_ERR_BUF_TOO_SMALL => NetStackError::BufferTooSmall,
        NET_RPC_ERR_INVALID_ARG => NetStackError::InvalidArg,
        _ => NetStackError::TxFailed,
    }
}

/// 透過 `USER_NET_NIC_SHM` 與 `NET_SVC_CAP_NIC_EP` 存取底層受控 VirtIO-Net
struct ShmNicIo<'a, 'b> {
    shm: &'a mut NetServiceShmContext<'b>,
}

impl NetFrameIo for ShmNicIo<'_, '_> {
    fn query_info(&mut self) -> Result<NicLinkInfo, NetStackError> {
        let req = NetNicShmHeader::new_request(NetNicOp::QueryInfo, 0);
        if !req.write_to_shm(self.shm.nic_bytes_mut()) {
            return Err(NetStackError::BufferTooSmall);
        }
        let rc = self.shm.invoke_nic_ipc();
        if rc != NET_RPC_OK {
            return Err(map_nic_ipc_err(rc));
        }
        let rep = NetNicShmHeader::read_from_shm(self.shm.nic_bytes())
            .ok_or(NetStackError::TxFailed)?;
        if rep.status != NET_RPC_OK {
            return Err(map_nic_ipc_err(rep.status));
        }
        Ok(NicLinkInfo {
            mac: rep.mac,
            link_up: rep.link_up,
            now_ms: rep.now_ms,
            tx_packets: rep.tx_packets,
            rx_packets: rep.rx_packets,
        })
    }

    fn tx_frame(&mut self, frame: &[u8]) -> Result<(), NetStackError> {
        if frame.len() > USER_NET_NIC_MAX_FRAME {
            return Err(NetStackError::BufferTooSmall);
        }
        let req = NetNicShmHeader::new_request(NetNicOp::TxFrame, frame.len() as u32);
        let buf = self.shm.nic_bytes_mut();
        if !req.write_to_shm(buf) {
            return Err(NetStackError::BufferTooSmall);
        }
        buf[USER_NET_NIC_HEADER_BYTES..USER_NET_NIC_HEADER_BYTES + frame.len()]
            .copy_from_slice(frame);
        let rc = self.shm.invoke_nic_ipc();
        if rc != NET_RPC_OK {
            return Err(map_nic_ipc_err(rc));
        }
        let rep = NetNicShmHeader::read_from_shm(self.shm.nic_bytes())
            .ok_or(NetStackError::TxFailed)?;
        if rep.status != NET_RPC_OK {
            return Err(map_nic_ipc_err(rep.status));
        }
        Ok(())
    }

    fn rx_poll_frame(&mut self, dst: &mut [u8]) -> Result<Option<usize>, NetStackError> {
        let req = NetNicShmHeader::new_request(NetNicOp::RxPollFrame, 0);
        if !req.write_to_shm(self.shm.nic_bytes_mut()) {
            return Err(NetStackError::BufferTooSmall);
        }
        let rc = self.shm.invoke_nic_ipc();
        if rc != NET_RPC_OK {
            return Err(map_nic_ipc_err(rc));
        }
        let nic = self.shm.nic_bytes();
        let rep = NetNicShmHeader::read_from_shm(nic).ok_or(NetStackError::TxFailed)?;
        if rep.status != NET_RPC_OK {
            return Err(map_nic_ipc_err(rep.status));
        }
        let flen = rep.frame_len as usize;
        if flen == 0 {
            return Ok(None);
        }
        if flen > dst.len() || USER_NET_NIC_HEADER_BYTES + flen > nic.len() {
            return Err(NetStackError::BufferTooSmall);
        }
        dst[..flen].copy_from_slice(&nic[USER_NET_NIC_HEADER_BYTES..USER_NET_NIC_HEADER_BYTES + flen]);
        Ok(Some(flen))
    }
}

#[derive(Copy, Clone)]
struct TcpSlotMeta {
    allocated: bool,
    owner_id: u32,
    generation: u32,
}

impl TcpSlotMeta {
    const fn new() -> Self {
        Self { allocated: false, owner_id: 0, generation: 1 }
    }

    const fn pack_handle(&self, slot_idx: usize) -> u32 {
        ((self.generation & 0x00FF_FFFF) << 8) | ((slot_idx as u32) + 1)
    }

    fn release(&mut self, cli: &mut TcpClient) {
        self.allocated = false;
        self.owner_id = 0;
        self.generation = (self.generation.wrapping_add(1) & 0x00FF_FFFF).max(1);
        cli.reset();
    }
}

const EMPTY_TCP_CLIENT: TcpClient = TcpClient::new();

fn find_free_slot_idx(meta: &[TcpSlotMeta; USER_NET_MAX_TCP_SOCKETS]) -> Option<usize> {
    meta.iter().position(|m| !m.allocated)
}

fn find_owned_slot_idx(
    meta: &[TcpSlotMeta; USER_NET_MAX_TCP_SOCKETS],
    handle: u32,
    owner_id: u32,
) -> Result<usize, i32> {
    let raw_slot = (handle & 0xFF) as usize;
    let slot_gen = (handle >> 8) & 0x00FF_FFFF;
    if raw_slot == 0 || raw_slot > USER_NET_MAX_TCP_SOCKETS || slot_gen == 0 {
        return Err(NET_RPC_ERR_CONN_RESET);
    }
    let idx = raw_slot - 1;
    let m = &meta[idx];
    if !m.allocated || m.generation != slot_gen {
        return Err(NET_RPC_ERR_CONN_RESET);
    }
    if m.owner_id != owner_id {
        return Err(NET_RPC_ERR_PERM_DENIED);
    }
    Ok(idx)
}

pub struct NetDaemon {
    stack: NetStack,
    tcp_meta: [TcpSlotMeta; USER_NET_MAX_TCP_SOCKETS],
    tcp_clients: [TcpClient; USER_NET_MAX_TCP_SOCKETS],
    dhcp_lease: Option<DhcpLease>,
    req_scratch: [u8; SCRATCH_BYTES],
    rep_scratch: [u8; REP_SCRATCH_BYTES],
    tls_scratch: Tls13Scratch,
    handled_requests: u64,
}

impl NetDaemon {
    pub const fn new() -> Self {
        Self {
            stack: NetStack::new(Ipv4Config::qemu_slirp()),
            tcp_meta: [TcpSlotMeta::new(); USER_NET_MAX_TCP_SOCKETS],
            tcp_clients: [EMPTY_TCP_CLIENT; USER_NET_MAX_TCP_SOCKETS],
            dhcp_lease: None,
            req_scratch: [0u8; SCRATCH_BYTES],
            rep_scratch: [0u8; REP_SCRATCH_BYTES],
            tls_scratch: Tls13Scratch::new(),
            handled_requests: 0,
        }
    }

    fn fill_common_fields(&self, resp: &mut NetRpcHeader, nic_info: Option<NicLinkInfo>) {
        let cfg = self.stack.config();
        resp.ipv4 = cfg.ipv4;
        resp.netmask = cfg.netmask;
        resp.gateway = cfg.gateway;
        resp.dns_server = cfg.dns_server;
        resp.arp_entries = self.stack.arp_count();
        match nic_info {
            Some(info) => {
                resp.nic_online = true;
                resp.link_up = info.link_up;
                resp.mac = info.mac;
                resp.tx_packets = info.tx_packets;
                resp.rx_packets = info.rx_packets;
                resp.now_ms = info.now_ms;
            }
            None => {
                resp.nic_online = false;
                resp.link_up = false;
                resp.mac = self.stack.mac();
            }
        }
    }
}

impl LiberateNetService for NetDaemon {
    fn handle_net_rpc_turn(&mut self, shm: &mut NetServiceShmContext<'_>) -> i32 {
        let Some(req) = NetRpcHeader::read_from_shm(shm.rpc_bytes()) else {
            return NET_RPC_ERR_BAD_PROTOCOL;
        };
        let Some(op) = NetRpcOp::from_u16(req.op) else {
            let mut bad = req;
            bad.status = NET_RPC_ERR_BAD_PROTOCOL;
            let _ = bad.write_to_shm(shm.rpc_bytes_mut());
            return NET_RPC_ERR_BAD_PROTOCOL;
        };

        self.handled_requests = self.handled_requests.saturating_add(1);

        if op == NetRpcOp::DebugCrash {
            return shm.trigger_fault_injection();
        }

        // 先將請求資料複製到 .bss scratch，避免後續 NIC IPC 期間出現多重借用
        let in_len = (req.data_len as usize).min(SCRATCH_BYTES);
        if in_len > 0 {
            let rpc = shm.rpc_bytes();
            if USER_NET_RPC_HEADER_BYTES + in_len <= rpc.len() {
                self.req_scratch[..in_len]
                    .copy_from_slice(&rpc[USER_NET_RPC_HEADER_BYTES..USER_NET_RPC_HEADER_BYTES + in_len]);
            }
        }

        let mut resp = req;
        resp.status = NET_RPC_OK;
        resp.data_len = 0;
        let mut out_copy_len = 0usize;

        let max_polls = if req.timeout_ms == 0 {
            64
        } else {
            (req.timeout_ms as usize).clamp(16, 4096)
        };

        {
            let mut nic_io = ShmNicIo { shm };
            match op {
                NetRpcOp::Ping => {
                    resp.result_u32 = NETD_PROTOCOL_COOKIE.load(Ordering::Relaxed);
                    let info = self.stack.sync_nic(&mut nic_io).ok();
                    self.fill_common_fields(&mut resp, info);
                }
                NetRpcOp::GetStatus => {
                    let info = self.stack.sync_nic(&mut nic_io).ok();
                    self.fill_common_fields(&mut resp, info);
                    resp.result_u32 = self.handled_requests as u32;
                    if let Some(lease) = self.dhcp_lease {
                        resp.flags |= 1;
                        resp.dst_ipv4 = lease.server_ip;
                        resp.max_out_len = lease.lease_secs;
                        resp.timeout_ms = lease.t1_secs;
                    }
                }
                NetRpcOp::ConfigureIpv4 => {
                    let mut cfg = self.stack.config();
                    if req.ipv4 != [0; 4] {
                        cfg.ipv4 = req.ipv4;
                    }
                    if req.netmask != [0; 4] {
                        cfg.netmask = req.netmask;
                    }
                    if req.gateway != [0; 4] {
                        cfg.gateway = req.gateway;
                    }
                    if req.dns_server != [0; 4] {
                        cfg.dns_server = req.dns_server;
                    }
                    self.stack.set_config(cfg);
                    self.dhcp_lease = None;
                    let info = self.stack.sync_nic(&mut nic_io).ok();
                    self.fill_common_fields(&mut resp, info);
                }
                NetRpcOp::PollNic => {
                    let budget = if req.max_out_len == 0 {
                        8
                    } else {
                        (req.max_out_len as usize).clamp(1, 64)
                    };
                    match self.stack.sync_nic(&mut nic_io) {
                        Ok(info) => {
                            let start_ms = if req.now_ms != 0 { req.now_ms } else { info.now_ms };
                            match poll_tcp_pool_budget(&mut self.stack, &mut self.tcp_clients, &mut nic_io, start_ms, budget, 3) {
                                Ok(n) => {
                                    resp.result_u32 = n as u32;
                                    let latest = self.stack.sync_nic(&mut nic_io).ok();
                                    self.fill_common_fields(&mut resp, latest);
                                }
                                Err(e) => {
                                    resp.status = map_stack_err(e);
                                    self.fill_common_fields(&mut resp, Some(info));
                                }
                            }
                        }
                        Err(e) => {
                            resp.status = map_stack_err(e);
                            self.fill_common_fields(&mut resp, None);
                        }
                    }
                }
                NetRpcOp::IcmpPing => {
                    let payload = if in_len > 0 {
                        &self.req_scratch[..in_len]
                    } else {
                        DEFAULT_PING_PAYLOAD
                    };
                    match self
                        .stack
                        .icmp_ping(&mut nic_io, req.dst_ipv4, payload, req.now_ms, max_polls)
                    {
                        Ok(rep) => {
                            resp.rtt_ms = rep.rtt_ms;
                            resp.data_len = rep.payload_len as u32;
                            resp.result_u32 = ((rep.ttl as u32) << 16) | (rep.seq as u32);
                            let latest = self.stack.sync_nic(&mut nic_io).ok();
                            self.fill_common_fields(&mut resp, latest);
                        }
                        Err(e) => {
                            resp.status = map_stack_err(e);
                            let latest = self.stack.sync_nic(&mut nic_io).ok();
                            self.fill_common_fields(&mut resp, latest);
                        }
                    }
                }
                NetRpcOp::UdpSendRecv => {
                    let max_out = if req.max_out_len == 0 {
                        SCRATCH_BYTES
                    } else {
                        (req.max_out_len as usize).min(SCRATCH_BYTES)
                    };
                    match self.stack.udp_send_recv(
                        &mut nic_io,
                        req.src_port,
                        req.dst_ipv4,
                        req.dst_port,
                        &self.req_scratch[..in_len],
                        &mut self.rep_scratch[..max_out],
                        req.now_ms,
                        max_polls,
                    ) {
                        Ok(rep) => {
                            resp.dst_ipv4 = rep.src_ip;
                            resp.src_port = rep.src_port;
                            resp.rtt_ms = rep.rtt_ms;
                            resp.data_len = rep.len as u32;
                            out_copy_len = rep.len;
                            let latest = self.stack.sync_nic(&mut nic_io).ok();
                            self.fill_common_fields(&mut resp, latest);
                        }
                        Err(e) => {
                            resp.status = map_stack_err(e);
                            let latest = self.stack.sync_nic(&mut nic_io).ok();
                            self.fill_common_fields(&mut resp, latest);
                        }
                    }
                }
                NetRpcOp::DnsQueryA => {
                    let domain = req.name_str();
                    match self
                        .stack
                        .dns_query_a(&mut nic_io, domain, req.now_ms, max_polls)
                    {
                        Ok((ip, rtt_ms)) => {
                            resp.dst_ipv4 = ip;
                            resp.rtt_ms = rtt_ms;
                            let latest = self.stack.sync_nic(&mut nic_io).ok();
                            self.fill_common_fields(&mut resp, latest);
                        }
                        Err(e) => {
                            resp.status = map_stack_err(e);
                            let latest = self.stack.sync_nic(&mut nic_io).ok();
                            self.fill_common_fields(&mut resp, latest);
                        }
                    }
                }
                NetRpcOp::DhcpAcquire => {
                    let retries = if req.flags == 0 {
                        3
                    } else {
                        (req.flags as usize).clamp(1, 6)
                    };
                    let start_ms = if req.now_ms != 0 {
                        req.now_ms
                    } else {
                        nic_io.query_info().map(|q| q.now_ms).unwrap_or(0)
                    };
                    match self
                        .stack
                        .acquire_dhcp_lease(&mut nic_io, start_ms, max_polls, retries)
                    {
                        Ok(lease) => {
                            self.dhcp_lease = Some(lease);
                            let latest = self.stack.sync_nic(&mut nic_io).ok();
                            let end_ms = latest.as_ref().map(|q| q.now_ms).unwrap_or(start_ms);
                            self.fill_common_fields(&mut resp, latest);
                            resp.dst_ipv4 = lease.server_ip;
                            resp.result_u32 = lease.lease_secs;
                            resp.max_out_len = lease.t1_secs;
                            resp.timeout_ms = lease.t2_secs;
                            resp.rtt_ms = end_ms.saturating_sub(start_ms) as u32;
                        }
                        Err(e) => {
                            resp.status = map_dhcp_err(e);
                            let latest = self.stack.sync_nic(&mut nic_io).ok();
                            self.fill_common_fields(&mut resp, latest);
                        }
                    }
                }
                NetRpcOp::DhcpRenew => {
                    let retries = if req.flags == 0 {
                        3
                    } else {
                        (req.flags as usize).clamp(1, 6)
                    };
                    let start_ms = if req.now_ms != 0 {
                        req.now_ms
                    } else {
                        nic_io.query_info().map(|q| q.now_ms).unwrap_or(0)
                    };
                    let res = match self.dhcp_lease {
                        Some(cur) => self
                            .stack
                            .renew_dhcp_lease(&mut nic_io, cur, start_ms, max_polls, retries),
                        None => self
                            .stack
                            .acquire_dhcp_lease(&mut nic_io, start_ms, max_polls, retries),
                    };
                    match res {
                        Ok(lease) => {
                            self.dhcp_lease = Some(lease);
                            let latest = self.stack.sync_nic(&mut nic_io).ok();
                            let end_ms = latest.as_ref().map(|q| q.now_ms).unwrap_or(start_ms);
                            self.fill_common_fields(&mut resp, latest);
                            resp.dst_ipv4 = lease.server_ip;
                            resp.result_u32 = lease.lease_secs;
                            resp.max_out_len = lease.t1_secs;
                            resp.timeout_ms = lease.t2_secs;
                            resp.rtt_ms = end_ms.saturating_sub(start_ms) as u32;
                        }
                        Err(e) => {
                            resp.status = map_dhcp_err(e);
                            let latest = self.stack.sync_nic(&mut nic_io).ok();
                            self.fill_common_fields(&mut resp, latest);
                        }
                    }
                }
                NetRpcOp::TcpConnect => {
                    let nonblock = (req.flags & NET_RPC_FLAG_NONBLOCK) != 0;
                    let raw_retries = (req.flags >> 4) as usize;
                    let retries = if raw_retries == 0 { 3 } else { raw_retries.clamp(1, 6) };
                    if let Some(idx) = find_free_slot_idx(&self.tcp_meta) {
                        let start_ms = if req.now_ms != 0 {
                            req.now_ms
                        } else {
                            nic_io.query_info().map(|q| q.now_ms).unwrap_or(0)
                        };
                        let arp_polls = if nonblock { max_polls.min(64) } else { max_polls };
                        match self.tcp_clients[idx].connect_nonblock(
                            &mut self.stack,
                            &mut nic_io,
                            req.dst_ipv4,
                            req.dst_port,
                            start_ms,
                            arp_polls,
                        ) {
                            Ok(()) | Err(TcpError::InProgress) => {
                                self.tcp_meta[idx].allocated = true;
                                self.tcp_meta[idx].owner_id = req.owner_id;
                                let handle = self.tcp_meta[idx].pack_handle(idx);
                                if nonblock {
                                    let _ = poll_tcp_pool_budget(
                                        &mut self.stack,
                                        &mut self.tcp_clients,
                                        &mut nic_io,
                                        start_ms,
                                        2,
                                        retries,
                                    );
                                    if let Some(err) = self.tcp_clients[idx].take_last_error() {
                                        self.tcp_meta[idx].release(&mut self.tcp_clients[idx]);
                                        resp.status = map_tcp_err(err);
                                    } else {
                                        resp.result_u32 = handle;
                                        resp.src_port = self.tcp_clients[idx].local_port();
                                        resp.dst_ipv4 = req.dst_ipv4;
                                        resp.dst_port = req.dst_port;
                                        resp.flags = slot_poll_flags(&self.tcp_clients[idx]);
                                    }
                                } else {
                                    let budget = max_polls.saturating_mul(retries + 2);
                                    let mut connected = self.tcp_clients[idx].is_established();
                                    let mut err_code: Option<i32> = None;
                                    for _ in 0..budget {
                                        if connected { break; }
                                        let now_ms = nic_io.query_info().map(|q| q.now_ms).unwrap_or(start_ms);
                                        if let Err(ne) = poll_tcp_pool_once(
                                            &mut self.stack,
                                            &mut self.tcp_clients,
                                            &mut nic_io,
                                            now_ms,
                                            retries,
                                        ) {
                                            err_code = Some(map_stack_err(ne));
                                            break;
                                        }
                                        if let Some(te) = self.tcp_clients[idx].take_last_error() {
                                            err_code = Some(map_tcp_err(te));
                                            break;
                                        }
                                        if self.tcp_clients[idx].is_established() {
                                            connected = true;
                                            break;
                                        }
                                    }
                                    if let Some(code) = err_code {
                                        self.tcp_meta[idx].release(&mut self.tcp_clients[idx]);
                                        resp.status = code;
                                    } else if !connected {
                                        self.tcp_clients[idx].abort(&mut self.stack, &mut nic_io);
                                        self.tcp_meta[idx].release(&mut self.tcp_clients[idx]);
                                        resp.status = NET_RPC_ERR_TIMEOUT;
                                    } else {
                                        resp.result_u32 = handle;
                                        resp.src_port = self.tcp_clients[idx].local_port();
                                        resp.dst_ipv4 = req.dst_ipv4;
                                        resp.dst_port = req.dst_port;
                                        resp.flags = slot_poll_flags(&self.tcp_clients[idx]);
                                    }
                                }
                                let latest = self.stack.sync_nic(&mut nic_io).ok();
                                let end_ms = latest.as_ref().map(|q| q.now_ms).unwrap_or(start_ms);
                                self.fill_common_fields(&mut resp, latest);
                                resp.rtt_ms = end_ms.saturating_sub(start_ms) as u32;
                            }
                            Err(e) => {
                                self.tcp_clients[idx].reset();
                                resp.status = map_tcp_err(e);
                                let latest = self.stack.sync_nic(&mut nic_io).ok();
                                self.fill_common_fields(&mut resp, latest);
                            }
                        }
                    } else {
                        resp.status = NET_RPC_ERR_NO_FREE_SOCKET;
                        let latest = self.stack.sync_nic(&mut nic_io).ok();
                        self.fill_common_fields(&mut resp, latest);
                    }
                }
                NetRpcOp::TcpSend => {
                    match find_owned_slot_idx(&self.tcp_meta, req.result_u32, req.owner_id) {
                        Err(code) => resp.status = code,
                        Ok(_) if (req.data_len as usize) > SCRATCH_BYTES => {
                            resp.status = NET_RPC_ERR_INVALID_ARG;
                        }
                        Ok(idx) => {
                            let nonblock = (req.flags & NET_RPC_FLAG_NONBLOCK) != 0;
                            let raw_retries = (req.flags >> 4) as usize;
                            let retries = if raw_retries == 0 { 3 } else { raw_retries.clamp(1, 6) };
                            let start_ms = nic_io.query_info().map(|q| q.now_ms).unwrap_or(0);
                            let _ = poll_tcp_pool_budget(
                                &mut self.stack,
                                &mut self.tcp_clients,
                                &mut nic_io,
                                start_ms,
                                4,
                                retries,
                            );
                            if nonblock {
                                let now_ms = nic_io.query_info().map(|q| q.now_ms).unwrap_or(start_ms);
                                match self.tcp_clients[idx].send_nonblock(
                                    &mut self.stack,
                                    &mut nic_io,
                                    &self.req_scratch[..in_len],
                                    now_ms,
                                ) {
                                    Ok(sent) => {
                                        let _ = poll_tcp_pool_budget(
                                            &mut self.stack,
                                            &mut self.tcp_clients,
                                            &mut nic_io,
                                            now_ms,
                                            2,
                                            retries,
                                        );
                                        resp.result_u32 = req.result_u32;
                                        resp.data_len = sent as u32;
                                        resp.flags = slot_poll_flags(&self.tcp_clients[idx]);
                                    }
                                    Err(e) => resp.status = map_tcp_err(e),
                                }
                            } else {
                                let mut offset = 0usize;
                                let budget = max_polls.saturating_mul(retries + 2);
                                while offset < in_len {
                                    if !self.tcp_clients[idx].can_write_now() {
                                        let mut ready = false;
                                        for _ in 0..budget {
                                            let t_ms = nic_io.query_info().map(|q| q.now_ms).unwrap_or(start_ms);
                                            if let Err(ne) = poll_tcp_pool_once(&mut self.stack, &mut self.tcp_clients, &mut nic_io, t_ms, retries) {
                                                resp.status = map_stack_err(ne);
                                                break;
                                            }
                                            if let Some(te) = self.tcp_clients[idx].take_last_error() {
                                                resp.status = map_tcp_err(te);
                                                break;
                                            }
                                            if self.tcp_clients[idx].can_write_now() {
                                                ready = true;
                                                break;
                                            }
                                        }
                                        if resp.status != NET_RPC_OK { break; }
                                        if !ready { resp.status = NET_RPC_ERR_TIMEOUT; break; }
                                    }
                                    let now_ms = nic_io.query_info().map(|q| q.now_ms).unwrap_or(start_ms);
                                    match self.tcp_clients[idx].send_nonblock(
                                        &mut self.stack,
                                        &mut nic_io,
                                        &self.req_scratch[offset..in_len],
                                        now_ms,
                                    ) {
                                        Ok(chunk_len) => {
                                            let mut acked = false;
                                            for _ in 0..budget {
                                                let t_ms = nic_io.query_info().map(|q| q.now_ms).unwrap_or(now_ms);
                                                if let Err(ne) = poll_tcp_pool_once(&mut self.stack, &mut self.tcp_clients, &mut nic_io, t_ms, retries) {
                                                    resp.status = map_stack_err(ne);
                                                    break;
                                                }
                                                if let Some(te) = self.tcp_clients[idx].take_last_error() {
                                                    resp.status = map_tcp_err(te);
                                                    break;
                                                }
                                                if !self.tcp_clients[idx].has_in_flight() {
                                                    acked = true;
                                                    break;
                                                }
                                            }
                                            if resp.status != NET_RPC_OK { break; }
                                            if !acked { resp.status = NET_RPC_ERR_TIMEOUT; break; }
                                            offset += chunk_len;
                                        }
                                        Err(e) => { resp.status = map_tcp_err(e); break; }
                                    }
                                }
                                if resp.status == NET_RPC_OK {
                                    resp.result_u32 = req.result_u32;
                                    resp.data_len = in_len as u32;
                                    resp.flags = slot_poll_flags(&self.tcp_clients[idx]);
                                }
                            }
                            let latest = self.stack.sync_nic(&mut nic_io).ok();
                            let end_ms = latest.as_ref().map(|q| q.now_ms).unwrap_or(start_ms);
                            self.fill_common_fields(&mut resp, latest);
                            resp.rtt_ms = end_ms.saturating_sub(start_ms) as u32;
                        }
                    }
                }
                NetRpcOp::TcpRecv => {
                    match find_owned_slot_idx(&self.tcp_meta, req.result_u32, req.owner_id) {
                        Err(code) => resp.status = code,
                        Ok(idx) => {
                            let nonblock = (req.flags & NET_RPC_FLAG_NONBLOCK) != 0;
                            let want = if req.max_out_len == 0 {
                                REP_SCRATCH_BYTES
                            } else {
                                (req.max_out_len as usize).min(REP_SCRATCH_BYTES)
                            };
                            let start_ms = nic_io.query_info().map(|q| q.now_ms).unwrap_or(0);
                            if nonblock {
                                let _ = poll_tcp_pool_budget(&mut self.stack, &mut self.tcp_clients, &mut nic_io, start_ms, 8, 3);
                                match self.tcp_clients[idx].recv_nonblock(&mut self.rep_scratch[..want]) {
                                    Ok(n) => {
                                        out_copy_len = n;
                                        resp.result_u32 = req.result_u32;
                                        resp.data_len = n as u32;
                                        resp.flags = if n == 0 { 1 } else { 0 };
                                    }
                                    Err(e) => resp.status = map_tcp_err(e),
                                }
                            } else {
                                let mut done = false;
                                match self.tcp_clients[idx].recv_nonblock(&mut self.rep_scratch[..want]) {
                                    Ok(n) => {
                                        out_copy_len = n;
                                        resp.result_u32 = req.result_u32;
                                        resp.data_len = n as u32;
                                        resp.flags = if n == 0 { 1 } else { 0 };
                                        done = true;
                                    }
                                    Err(TcpError::WouldBlock) => {}
                                    Err(e) => { resp.status = map_tcp_err(e); done = true; }
                                }
                                if !done {
                                    for _ in 0..max_polls.max(1) {
                                        let now_ms = nic_io.query_info().map(|q| q.now_ms).unwrap_or(start_ms);
                                        if let Err(ne) = poll_tcp_pool_once(&mut self.stack, &mut self.tcp_clients, &mut nic_io, now_ms, 3) {
                                            resp.status = map_stack_err(ne);
                                            done = true;
                                            break;
                                        }
                                        match self.tcp_clients[idx].recv_nonblock(&mut self.rep_scratch[..want]) {
                                            Ok(n) => {
                                                out_copy_len = n;
                                                resp.result_u32 = req.result_u32;
                                                resp.data_len = n as u32;
                                                resp.flags = if n == 0 { 1 } else { 0 };
                                                done = true;
                                                break;
                                            }
                                            Err(TcpError::WouldBlock) => {}
                                            Err(e) => { resp.status = map_tcp_err(e); done = true; break; }
                                        }
                                    }
                                    if !done { resp.status = NET_RPC_ERR_TIMEOUT; }
                                }
                            }
                            let latest = self.stack.sync_nic(&mut nic_io).ok();
                            let end_ms = latest.as_ref().map(|q| q.now_ms).unwrap_or(start_ms);
                            self.fill_common_fields(&mut resp, latest);
                            resp.rtt_ms = end_ms.saturating_sub(start_ms) as u32;
                        }
                    }
                }
                NetRpcOp::TcpClose => {
                    match find_owned_slot_idx(&self.tcp_meta, req.result_u32, req.owner_id) {
                        Err(code) => resp.status = code,
                        Ok(idx) => {
                            let nonblock = (req.flags & NET_RPC_FLAG_NONBLOCK) != 0;
                            let raw_retries = (req.flags >> 4) as usize;
                            let retries = if raw_retries == 0 { 2 } else { raw_retries.clamp(1, 6) };
                            let start_ms = nic_io.query_info().map(|q| q.now_ms).unwrap_or(0);
                            if nonblock {
                                if self.tcp_clients[idx].close_nonblock(&mut self.stack, &mut nic_io, start_ms).is_err() {
                                    self.tcp_clients[idx].abort(&mut self.stack, &mut nic_io);
                                } else {
                                    let _ = poll_tcp_pool_budget(&mut self.stack, &mut self.tcp_clients, &mut nic_io, start_ms, 4, retries);
                                }
                                self.tcp_meta[idx].release(&mut self.tcp_clients[idx]);
                            } else {
                                let init_closed = matches!(
                                    self.tcp_clients[idx].close_nonblock(&mut self.stack, &mut nic_io, start_ms),
                                    Ok(true)
                                );
                                if !init_closed {
                                    let budget = max_polls.saturating_mul(retries + 2);
                                    let mut closed = false;
                                    for _ in 0..budget {
                                        let now_ms = nic_io.query_info().map(|q| q.now_ms).unwrap_or(start_ms);
                                        if let Err(ne) = poll_tcp_pool_once(&mut self.stack, &mut self.tcp_clients, &mut nic_io, now_ms, retries) {
                                            resp.status = map_stack_err(ne);
                                            break;
                                        }
                                        if self.tcp_clients[idx].is_closed() {
                                            closed = true;
                                            break;
                                        }
                                    }
                                    if !closed && resp.status == NET_RPC_OK {
                                        self.tcp_clients[idx].abort(&mut self.stack, &mut nic_io);
                                        resp.status = NET_RPC_ERR_TIMEOUT;
                                    }
                                }
                                self.tcp_meta[idx].release(&mut self.tcp_clients[idx]);
                            }
                            let latest = self.stack.sync_nic(&mut nic_io).ok();
                            let end_ms = latest.as_ref().map(|q| q.now_ms).unwrap_or(start_ms);
                            self.fill_common_fields(&mut resp, latest);
                            resp.result_u32 = req.result_u32;
                            resp.rtt_ms = end_ms.saturating_sub(start_ms) as u32;
                        }
                    }
                }
                NetRpcOp::TcpPoll => {
                    match find_owned_slot_idx(&self.tcp_meta, req.result_u32, req.owner_id) {
                        Err(code) => resp.status = code,
                        Ok(idx) => {
                            let budget = if req.max_out_len == 0 { 8 } else { (req.max_out_len as usize).clamp(1, 32) };
                            let start_ms = nic_io.query_info().map(|q| q.now_ms).unwrap_or(0);
                            let _ = poll_tcp_pool_budget(&mut self.stack, &mut self.tcp_clients, &mut nic_io, start_ms, budget, 3);
                            if let Some(err) = self.tcp_clients[idx].take_last_error() {
                                resp.status = map_tcp_err(err);
                            } else {
                                resp.result_u32 = req.result_u32;
                                resp.flags = slot_poll_flags(&self.tcp_clients[idx]);
                                resp.data_len = self.tcp_clients[idx].buffered_len() as u32;
                                resp.src_port = self.tcp_clients[idx].local_port();
                                resp.dst_ipv4 = self.tcp_clients[idx].remote_ip();
                                resp.dst_port = self.tcp_clients[idx].remote_port();
                            }
                            let latest = self.stack.sync_nic(&mut nic_io).ok();
                            self.fill_common_fields(&mut resp, latest);
                        }
                    }
                }
                NetRpcOp::CloseOwnerSockets => {
                    let mut closed_cnt = 0u32;
                    for i in 0..USER_NET_MAX_TCP_SOCKETS {
                        if self.tcp_meta[i].allocated && self.tcp_meta[i].owner_id == req.owner_id {
                            self.tcp_clients[i].abort(&mut self.stack, &mut nic_io);
                            self.tcp_meta[i].release(&mut self.tcp_clients[i]);
                            closed_cnt += 1;
                        }
                    }
                    let latest = self.stack.sync_nic(&mut nic_io).ok();
                    self.fill_common_fields(&mut resp, latest);
                    resp.result_u32 = closed_cnt;
                }
                NetRpcOp::HttpGet => {
                    if let Some(free_idx) = find_free_slot_idx(&self.tcp_meta) {
                        let mut url_buf = [0u8; HTTP_MAX_REQ_BYTES];
                        let raw_url = if in_len > 0 {
                            &self.req_scratch[..in_len]
                        } else {
                            req.name_str().as_bytes()
                        };
                        if raw_url.is_empty() || raw_url.len() > url_buf.len() {
                            resp.status = NET_RPC_ERR_INVALID_ARG;
                        } else {
                            url_buf[..raw_url.len()].copy_from_slice(raw_url);
                            let url_str = core::str::from_utf8(&url_buf[..raw_url.len()]).unwrap_or("");
                            let retries = if req.flags == 0 { 2 } else { (req.flags as usize).clamp(1, 6) };
                            let start_ms = if req.now_ms != 0 {
                                req.now_ms
                            } else {
                                nic_io.query_info().map(|q| q.now_ms).unwrap_or(0)
                            };
                            let want = if req.max_out_len == 0 {
                                REP_SCRATCH_BYTES
                            } else {
                                (req.max_out_len as usize).min(REP_SCRATCH_BYTES)
                            };
                            match parse_web_url(url_str) {
                                Ok(parsed) => {
                                    let resolved = match parsed.literal_ipv4 {
                                        Some(ip) => Ok(ip),
                                        None => self.stack.dns_query_a(&mut nic_io, parsed.host, start_ms, max_polls).map(|(ip, _)| ip),
                                    };
                                    match resolved {
                                        Ok(server_ip) => {
                                            let r = if parsed.tls {
                                                let tls_cfg = Tls13ClientConfig::default_client();
                                                let res = https_get_ip(
                                                    &mut self.stack,
                                                    &mut self.tcp_clients[free_idx],
                                                    &mut self.tls_scratch,
                                                    &tls_cfg,
                                                    &mut nic_io,
                                                    server_ip,
                                                    parsed.host,
                                                    parsed.port,
                                                    parsed.path,
                                                    &mut self.rep_scratch[..want],
                                                    start_ms,
                                                    max_polls,
                                                    retries,
                                                );
                                                self.tls_scratch.reset();
                                                res
                                            } else {
                                                http_get_ip(
                                                    &mut self.stack,
                                                    &mut self.tcp_clients[free_idx],
                                                    &mut nic_io,
                                                    server_ip,
                                                    parsed.host,
                                                    parsed.port,
                                                    parsed.path,
                                                    &mut self.rep_scratch[..want],
                                                    start_ms,
                                                    max_polls,
                                                    retries,
                                                )
                                            };
                                            self.tcp_clients[free_idx].reset();
                                            match r {
                                                Ok(info) => {
                                                    out_copy_len = info.body_len;
                                                    let latest = self.stack.sync_nic(&mut nic_io).ok();
                                                    let end_ms = latest.as_ref().map(|q| q.now_ms).unwrap_or(start_ms);
                                                    self.fill_common_fields(&mut resp, latest);
                                                    resp.result_u32 = info.status_code as u32;
                                                    resp.dst_ipv4 = server_ip;
                                                    resp.dst_port = parsed.port;
                                                    resp.data_len = info.body_len as u32;
                                                    resp.max_out_len = info.total_body_seen as u32;
                                                    resp.flags = (if info.truncated { 1 } else { 0 })
                                                        | (if info.chunked { 2 } else { 0 })
                                                        | (if parsed.tls { 4 } else { 0 });
                                                    resp.rtt_ms = end_ms.saturating_sub(start_ms) as u32;
                                                }
                                                Err(e) => {
                                                    resp.status = map_http_err(e);
                                                    let latest = self.stack.sync_nic(&mut nic_io).ok();
                                                    self.fill_common_fields(&mut resp, latest);
                                                }
                                            }
                                        }
                                        Err(e) => {
                                            resp.status = map_stack_err(e);
                                            let latest = self.stack.sync_nic(&mut nic_io).ok();
                                            self.fill_common_fields(&mut resp, latest);
                                        }
                                    }
                                }
                                Err(e) => resp.status = map_http_err(e),
                            }
                        }
                    } else {
                        resp.status = NET_RPC_ERR_NO_FREE_SOCKET;
                        let latest = self.stack.sync_nic(&mut nic_io).ok();
                        self.fill_common_fields(&mut resp, latest);
                    }
                }
                NetRpcOp::DebugCrash => {}
            }
        }

        let rpc_mut = shm.rpc_bytes_mut();
        let _ = resp.write_to_shm(rpc_mut);
        if out_copy_len > 0 && USER_NET_RPC_HEADER_BYTES + out_copy_len <= rpc_mut.len() {
            rpc_mut[USER_NET_RPC_HEADER_BYTES..USER_NET_RPC_HEADER_BYTES + out_copy_len]
                .copy_from_slice(&self.rep_scratch[..out_copy_len]);
        }
        resp.status
    }
}

liberate_net_service_main!(NetDaemon, NetDaemon::new());

#[cfg(test)]
mod tests {
    use super::*;
    use services_net_stack::{
        internet_checksum, udp_ipv4_checksum, ARP_PACKET_LEN, DEFAULT_SLIRP_DNS,
        DEFAULT_SLIRP_GATEWAY, ETHERTYPE_ARP, ETHERTYPE_IPV4, ETH_HEADER_LEN, ICMP_HEADER_LEN,
        ICMP_TYPE_ECHO_REPLY, ICMP_TYPE_ECHO_REQUEST, IPV4_MIN_HEADER_LEN, IP_PROTO_ICMP,
        IP_PROTO_UDP, UDP_HEADER_LEN,
    };
    use std::collections::VecDeque;

    const GW_MAC: [u8; 6] = [0x52, 0x55, 0x0A, 0x00, 0x02, 0x02];
    const NIC_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x18, 0xB2, 0x99];

    struct MockNicBackend {
        now_ms: u64,
        tx_packets: u64,
        rx_packets: u64,
        rx_q: VecDeque<Vec<u8>>,
    }

    impl MockNicBackend {
        fn new() -> Self {
            Self {
                now_ms: 5000,
                tx_packets: 0,
                rx_packets: 0,
                rx_q: VecDeque::new(),
            }
        }

        fn handle_nic_ipc(&mut self, nic_shm: &mut [u8]) -> i32 {
            let Some(mut hdr) = NetNicShmHeader::read_from_shm(nic_shm) else {
                return NET_RPC_ERR_BAD_PROTOCOL;
            };
            let Some(op) = NetNicOp::from_u16(hdr.op) else {
                return NET_RPC_ERR_BAD_PROTOCOL;
            };
            match op {
                NetNicOp::QueryInfo => {
                    hdr.status = NET_RPC_OK;
                    hdr.mac = NIC_MAC;
                    hdr.link_up = true;
                    hdr.now_ms = self.now_ms;
                    hdr.tx_packets = self.tx_packets;
                    hdr.rx_packets = self.rx_packets;
                    hdr.write_to_shm(nic_shm);
                    NET_RPC_OK
                }
                NetNicOp::TxFrame => {
                    let flen = hdr.frame_len as usize;
                    let frame = nic_shm
                        [USER_NET_NIC_HEADER_BYTES..USER_NET_NIC_HEADER_BYTES + flen]
                        .to_vec();
                    self.tx_packets += 1;
                    self.now_ms += 3;
                    self.simulate_slirp_reply(&frame);
                    hdr.status = NET_RPC_OK;
                    hdr.mac = NIC_MAC;
                    hdr.link_up = true;
                    hdr.now_ms = self.now_ms;
                    hdr.tx_packets = self.tx_packets;
                    hdr.rx_packets = self.rx_packets;
                    hdr.write_to_shm(nic_shm);
                    NET_RPC_OK
                }
                NetNicOp::RxPollFrame => {
                    if let Some(pkt) = self.rx_q.pop_front() {
                        self.rx_packets += 1;
                        self.now_ms += 1;
                        hdr.status = NET_RPC_OK;
                        hdr.frame_len = pkt.len() as u32;
                        hdr.has_more = !self.rx_q.is_empty();
                        hdr.mac = NIC_MAC;
                        hdr.link_up = true;
                        hdr.now_ms = self.now_ms;
                        hdr.tx_packets = self.tx_packets;
                        hdr.rx_packets = self.rx_packets;
                        hdr.write_to_shm(nic_shm);
                        nic_shm[USER_NET_NIC_HEADER_BYTES..USER_NET_NIC_HEADER_BYTES + pkt.len()]
                            .copy_from_slice(&pkt);
                    } else {
                        hdr.status = NET_RPC_OK;
                        hdr.frame_len = 0;
                        hdr.has_more = false;
                        hdr.mac = NIC_MAC;
                        hdr.link_up = true;
                        hdr.now_ms = self.now_ms;
                        hdr.tx_packets = self.tx_packets;
                        hdr.rx_packets = self.rx_packets;
                        hdr.write_to_shm(nic_shm);
                    }
                    NET_RPC_OK
                }
            }
        }

        fn simulate_slirp_reply(&mut self, frame: &[u8]) {
            if frame.len() < ETH_HEADER_LEN {
                return;
            }
            let src_mac: [u8; 6] = frame[6..12].try_into().unwrap();
            let etype = u16::from_be_bytes([frame[12], frame[13]]);
            if etype == ETHERTYPE_ARP && frame.len() >= ETH_HEADER_LEN + ARP_PACKET_LEN {
                let a = &frame[ETH_HEADER_LEN..];
                if u16::from_be_bytes([a[6], a[7]]) == 1 {
                    let spa: [u8; 4] = a[14..18].try_into().unwrap();
                    let tpa: [u8; 4] = a[24..28].try_into().unwrap();
                    if tpa == DEFAULT_SLIRP_GATEWAY || tpa == DEFAULT_SLIRP_DNS {
                        let mut f = vec![0u8; ETH_HEADER_LEN + ARP_PACKET_LEN];
                        f[0..6].copy_from_slice(&src_mac);
                        f[6..12].copy_from_slice(&GW_MAC);
                        f[12..14].copy_from_slice(&ETHERTYPE_ARP.to_be_bytes());
                        let r = &mut f[ETH_HEADER_LEN..];
                        r[0..2].copy_from_slice(&1u16.to_be_bytes());
                        r[2..4].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
                        r[4] = 6;
                        r[5] = 4;
                        r[6..8].copy_from_slice(&2u16.to_be_bytes());
                        r[8..14].copy_from_slice(&GW_MAC);
                        r[14..18].copy_from_slice(&tpa);
                        r[18..24].copy_from_slice(&src_mac);
                        r[24..28].copy_from_slice(&spa);
                        self.rx_q.push_back(f);
                    }
                }
            } else if etype == ETHERTYPE_IPV4
                && frame.len() >= ETH_HEADER_LEN + IPV4_MIN_HEADER_LEN
            {
                let ip = &frame[ETH_HEADER_LEN..];
                let proto = ip[9];
                let sip: [u8; 4] = ip[12..16].try_into().unwrap();
                let dip: [u8; 4] = ip[16..20].try_into().unwrap();
                let l4 = &ip[IPV4_MIN_HEADER_LEN..];
                if proto == IP_PROTO_ICMP
                    && l4.len() >= ICMP_HEADER_LEN
                    && l4[0] == ICMP_TYPE_ECHO_REQUEST
                {
                    let mut rep = l4.to_vec();
                    rep[0] = ICMP_TYPE_ECHO_REPLY;
                    rep[2..4].fill(0);
                    let c = internet_checksum(&rep);
                    rep[2..4].copy_from_slice(&c.to_be_bytes());
                    self.push_ipv4(src_mac, dip, sip, IP_PROTO_ICMP, &rep);
                } else if proto == IP_PROTO_UDP && l4.len() >= UDP_HEADER_LEN + 12 {
                    let cport = u16::from_be_bytes([l4[0], l4[1]]);
                    let dport = u16::from_be_bytes([l4[2], l4[3]]);
                    if dport == 53 {
                        let mut dns = l4[UDP_HEADER_LEN..].to_vec();
                        dns[2] = 0x81;
                        dns[3] = 0x80;
                        dns[6..8].copy_from_slice(&1u16.to_be_bytes());
                        dns.extend_from_slice(&[
                            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 30, 0, 4, 1, 1, 1, 1,
                        ]);
                        let ulen = (UDP_HEADER_LEN + dns.len()) as u16;
                        let mut udp = vec![0u8; ulen as usize];
                        udp[0..2].copy_from_slice(&53u16.to_be_bytes());
                        udp[2..4].copy_from_slice(&cport.to_be_bytes());
                        udp[4..6].copy_from_slice(&ulen.to_be_bytes());
                        udp[8..].copy_from_slice(&dns);
                        let c = udp_ipv4_checksum(dip, sip, &udp);
                        udp[6..8].copy_from_slice(&c.to_be_bytes());
                        self.push_ipv4(src_mac, dip, sip, IP_PROTO_UDP, &udp);
                    }
                }
            }
        }

        fn push_ipv4(
            &mut self,
            dst_mac: [u8; 6],
            src_ip: [u8; 4],
            dst_ip: [u8; 4],
            proto: u8,
            l4: &[u8],
        ) {
            let total = IPV4_MIN_HEADER_LEN + l4.len();
            let mut f = vec![0u8; ETH_HEADER_LEN + total];
            f[0..6].copy_from_slice(&dst_mac);
            f[6..12].copy_from_slice(&GW_MAC);
            f[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
            let ip = &mut f[ETH_HEADER_LEN..ETH_HEADER_LEN + IPV4_MIN_HEADER_LEN];
            ip[0] = 0x45;
            ip[2..4].copy_from_slice(&(total as u16).to_be_bytes());
            ip[8] = 64;
            ip[9] = proto;
            ip[12..16].copy_from_slice(&src_ip);
            ip[16..20].copy_from_slice(&dst_ip);
            let c = internet_checksum(ip);
            ip[10..12].copy_from_slice(&c.to_be_bytes());
            f[ETH_HEADER_LEN + IPV4_MIN_HEADER_LEN..].copy_from_slice(l4);
            self.rx_q.push_back(f);
        }
    }

    #[test]
    fn verify_step18b2_netd_rpc_ping_dns_and_crash_restart_recovery() {
        let mut backend = MockNicBackend::new();
        let mut rpc_buf = Vec::new();
        let mut nic_buf = Vec::new();
        let mut daemon1 = NetDaemon::new();

        {
            let mut handler = |buf: &mut [u8]| backend.handle_nic_ipc(buf);
            NetServiceShmContext::with_test_buffers(
                &mut rpc_buf,
                &mut nic_buf,
                &mut handler,
                |shm| {
                    // 1) Ping daemon 探活 + GetStatus
                    let p = NetRpcHeader::new_request(NetRpcOp::Ping, 1, 5000);
                    assert!(p.write_to_shm(shm.rpc_bytes_mut()));
                    assert_eq!(daemon1.handle_net_rpc_turn(shm), NET_RPC_OK);
                    let rp = NetRpcHeader::read_from_shm(shm.rpc_bytes()).unwrap();
                    assert_eq!(rp.result_u32, 0x4E45_5444);
                    assert_eq!(rp.mac, NIC_MAC);
                    assert!(rp.nic_online && rp.link_up);

                    // 2) IcmpPing 10.0.2.2
                    let mut ping = NetRpcHeader::new_request(NetRpcOp::IcmpPing, 2, 5000);
                    ping.dst_ipv4 = DEFAULT_SLIRP_GATEWAY;
                    ping.timeout_ms = 64;
                    assert!(ping.write_to_shm(shm.rpc_bytes_mut()));
                    assert_eq!(daemon1.handle_net_rpc_turn(shm), NET_RPC_OK);
                    let rping = NetRpcHeader::read_from_shm(shm.rpc_bytes()).unwrap();
                    assert_eq!(rping.result_u32 >> 16, 64); // TTL=64
                    assert_eq!(rping.result_u32 & 0xFFFF, 1); // seq=1
                    assert!(rping.rtt_ms >= 3);
                    assert_eq!(rping.arp_entries, 1);

                    // 3) DnsQueryA "one.one.one.one"
                    let mut dns = NetRpcHeader::new_request(NetRpcOp::DnsQueryA, 3, 5010);
                    dns.timeout_ms = 64;
                    assert!(dns.set_name("one.one.one.one"));
                    assert!(dns.write_to_shm(shm.rpc_bytes_mut()));
                    assert_eq!(daemon1.handle_net_rpc_turn(shm), NET_RPC_OK);
                    let rdns = NetRpcHeader::read_from_shm(shm.rpc_bytes()).unwrap();
                    assert_eq!(rdns.dst_ipv4, [1, 1, 1, 1]);

                    // 4) DebugCrash 故障注入
                    let crash = NetRpcHeader::new_request(NetRpcOp::DebugCrash, 4, 5020);
                    assert!(crash.write_to_shm(shm.rpc_bytes_mut()));
                    assert_ne!(daemon1.handle_net_rpc_turn(shm), NET_RPC_OK);
                    assert!(shm.was_fault_injected());
                },
            );
        }

        // 5) 模擬 Crash-Only 重啟全新 NetDaemon 實例並立即恢復 Ping 服務
        let mut daemon2 = NetDaemon::new();
        {
            let mut handler = |buf: &mut [u8]| backend.handle_nic_ipc(buf);
            NetServiceShmContext::with_test_buffers(
                &mut rpc_buf,
                &mut nic_buf,
                &mut handler,
                |shm| {
                    let mut ping2 = NetRpcHeader::new_request(NetRpcOp::IcmpPing, 5, 5030);
                    ping2.dst_ipv4 = DEFAULT_SLIRP_GATEWAY;
                    ping2.timeout_ms = 64;
                    assert!(ping2.write_to_shm(shm.rpc_bytes_mut()));
                    assert_eq!(daemon2.handle_net_rpc_turn(shm), NET_RPC_OK);
                    let rp2 = NetRpcHeader::read_from_shm(shm.rpc_bytes()).unwrap();
                    assert_eq!(rp2.mac, NIC_MAC);
                    assert_eq!(rp2.result_u32 & 0xFFFF, 1);
                },
            );
        }
    }
}
