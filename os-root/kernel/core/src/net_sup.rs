// kernel/core/src/net_sup.rs
// 階段 18B-3：User-Space `netd` 系統服務監督器、受控 NIC IPC 與零洩漏崩潰自癒引擎（100% 零 unsafe）

extern crate alloc;

use alloc::vec::Vec;
use core::marker::PhantomData;

use abi::ipc_proto::{
    NetNicOp, NetNicShmHeader, NetRpcHeader, NetRpcOp, TargetCpuArch, NET_RPC_ERR_ARP_UNRESOLVED,
    NET_RPC_ERR_BAD_PROTOCOL, NET_RPC_ERR_BUF_TOO_SMALL, NET_RPC_ERR_DNS_FAILED,
    NET_RPC_ERR_INVALID_ARG, NET_RPC_ERR_LINK_DOWN, NET_RPC_ERR_NO_NIC, NET_RPC_ERR_TIMEOUT,
    NET_RPC_ERR_TX_FAILED, NET_RPC_OK, USER_NET_NIC_HEADER_BYTES, USER_NET_NIC_MAX_FRAME,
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
use crate::syscall::E_BADCAP;
use crate::virtio_bus::{live_net_info, live_net_poll_rx_frame, live_net_send_frame};
use crate::vmm::FrameAllocator;

const MAX_NIC_CALLS_PER_RPC: usize = 16_384;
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
                ipv4: [10, 0, 2, 15],
                netmask: [255, 255, 255, 0],
                gateway: [10, 0, 2, 2],
                dns_server: [10, 0, 2, 3],
                arp_entries: 0,
                tx_packets: 0,
                rx_packets: 0,
                handled_requests: 0,
            },
        }
    }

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
                    hdr.link_up = info.link_up;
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
                if flen == 0 || flen > USER_NET_NIC_MAX_FRAME {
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
            NetNicOp::RxPollFrame => match backend.rx_poll_frame(&mut frame_buf) {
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
            },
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
                    ServiceTrapEvent::BlockIpcCall { .. } => {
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
        mut hdr: NetRpcHeader,
        in_data: &[u8],
        backend: &mut B,
        alloc: &mut A,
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
                // 請求處理途中遇非預期崩潰：回收舊行程並重啟新 PID，透明重播原請求一次
                self.recover_from_crash::<H, A>(fault, alloc)
                    .map_err(NetServiceError::ServiceFault)?;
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
}
