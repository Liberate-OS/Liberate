// kernel/core/src/syscall.rs
// 100% 零 unsafe：繼承自 kernel/core 頂層 #![forbid(unsafe_code)]

use crate::cspace::{transfer_cap, CSpace, CapError, CapHandle, CapObject, CapRights};
use crate::sched::{
    IpcMessage, IpcRecvOutcome, IpcSendOutcome, PersonalityKind, SchedError, Scheduler,
    ThreadArchState,
};
use kernel_hal::ArchHal;

pub const MAX_CSPACES: usize = 4;
pub const SYSCALL_COUNT: usize = 17;

// 統一微核心系統呼叫錯誤碼
pub const E_OK: i64 = 0;
pub const E_NOSYS: i64 = -1;
pub const E_PERM: i64 = -2;
pub const E_INVAL: i64 = -3;
pub const E_NOMEM: i64 = -4;
pub const E_AGAIN: i64 = -5;
pub const E_BADCAP: i64 = -6;
pub const E_BLOCKED: i64 = 1;

/// 17 號精簡微核心系統呼叫編號表（跨 x86_64 / AArch64 / RISC-V 64 統一 ABI）
#[repr(u64)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SyscallId {
    Yield = 0,
    ThreadSpawn = 1,
    ThreadExit = 2,
    ThreadSetDualTls = 3,
    CapDerive = 4,
    CapRevoke = 5,
    CapInspect = 6,
    IpcSend = 7,
    IpcRecv = 8,
    IpcCall = 9,
    VmoCreate = 10,
    VmarMap = 11,
    VmarUnmap = 12,
    FaultHandlerBind = 13,
    IcacheSync = 14,
    CryptoScrub = 15,
    DebugPing = 16,
}

impl SyscallId {
    pub fn from_raw(nr: u64) -> Option<Self> {
        match nr {
            0 => Some(Self::Yield),
            1 => Some(Self::ThreadSpawn),
            2 => Some(Self::ThreadExit),
            3 => Some(Self::ThreadSetDualTls),
            4 => Some(Self::CapDerive),
            5 => Some(Self::CapRevoke),
            6 => Some(Self::CapInspect),
            7 => Some(Self::IpcSend),
            8 => Some(Self::IpcRecv),
            9 => Some(Self::IpcCall),
            10 => Some(Self::VmoCreate),
            11 => Some(Self::VmarMap),
            12 => Some(Self::VmarUnmap),
            13 => Some(Self::FaultHandlerBind),
            14 => Some(Self::IcacheSync),
            15 => Some(Self::CryptoScrub),
            16 => Some(Self::DebugPing),
            _ => None,
        }
    }
}

#[derive(Copy, Clone, Debug)]
pub struct SyscallFrame {
    pub nr: u64,
    pub args: [u64; 6],
}

impl SyscallFrame {
    pub const fn new(nr: SyscallId, args: [u64; 6]) -> Self {
        Self { nr: nr as u64, args }
    }
}

fn map_cap_err(e: CapError) -> i64 {
    match e {
        CapError::PermissionDenied | CapError::RightsEscalation => E_PERM,
        CapError::TableFull => E_NOMEM,
        CapError::InvalidHandle | CapError::StaleHandle | CapError::WrongCSpace => E_BADCAP,
    }
}

fn map_sched_err(e: SchedError) -> i64 {
    match e {
        SchedError::ThreadTableFull | SchedError::EndpointTableFull => E_NOMEM,
        SchedError::EndpointBusy => E_AGAIN,
        SchedError::InvalidThread | SchedError::InvalidEndpoint | SchedError::NoCurrentThread => {
            E_INVAL
        }
    }
}

/// 微核心執行期狀態：獨立 CSpace 池 + 多優先級排程器 + 同步 IPC
pub struct KernelRuntime {
    pub cspaces: [CSpace; MAX_CSPACES],
    pub sched: Scheduler,
}

impl KernelRuntime {
    pub const fn new() -> Self {
        Self {
            cspaces: [
                CSpace::new(0),
                CSpace::new(1),
                CSpace::new(2),
                CSpace::new(3),
            ],
            sched: Scheduler::new(),
        }
    }

    fn active_cspace_id(&self) -> Result<usize, i64> {
        let tid = self.sched.current_tid().ok_or(E_INVAL)?;
        let cs = self.sched.thread(tid).ok_or(E_INVAL)?.cspace_id as usize;
        if cs < MAX_CSPACES {
            Ok(cs)
        } else {
            Err(E_INVAL)
        }
    }

    fn transfer_between_cspaces(
        &mut self,
        src_cs_id: usize,
        dst_cs_id: usize,
        handle: CapHandle,
        mask: CapRights,
    ) -> Result<CapHandle, CapError> {
        if src_cs_id >= MAX_CSPACES || dst_cs_id >= MAX_CSPACES {
            return Err(CapError::WrongCSpace);
        }
        if src_cs_id == dst_cs_id {
            let entry = *self.cspaces[src_cs_id].lookup(handle, CapRights::GRANT)?;
            return self.cspaces[dst_cs_id].mint(entry.object, entry.rights.intersect(mask));
        }
        let (src_cs, dst_cs) = if src_cs_id < dst_cs_id {
            let (left, right) = self.cspaces.split_at_mut(dst_cs_id);
            (&left[src_cs_id], &mut right[0])
        } else {
            let (left, right) = self.cspaces.split_at_mut(src_cs_id);
            (&right[0], &mut left[dst_cs_id])
        };
        transfer_cap(src_cs, dst_cs, handle, mask)
    }

    /// 統一 17 號系統呼叫派發入口（全能力制權限驗證，零隱含特權）
    pub fn dispatch_syscall<H: ArchHal>(&mut self, frame: SyscallFrame) -> i64 {
        let Some(id) = SyscallId::from_raw(frame.nr) else {
            return E_NOSYS;
        };

        match id {
            SyscallId::Yield => {
                self.sched.yield_current();
                E_OK
            }
            SyscallId::ThreadSpawn => {
                let cs_id = match self.active_cspace_id() {
                    Ok(v) => v as u16,
                    Err(e) => return e,
                };
                let pc = frame.args[0];
                let sp = frame.args[1];
                let prio = (frame.args[2] & 0x7) as u8;
                let mut arch = ThreadArchState::empty();
                arch.pc = pc;
                arch.sp = sp;
                arch.pt_root = H::current_kernel_pt_root();
                match self
                    .sched
                    .spawn(cs_id, prio, PersonalityKind::MicrokernelNative, arch)
                {
                    Ok(tid) => tid as i64,
                    Err(e) => map_sched_err(e),
                }
            }
            SyscallId::ThreadExit => {
                self.sched.exit_current(frame.args[0] as i64);
                E_OK
            }
            SyscallId::ThreadSetDualTls => {
                let Some(tid) = self.sched.current_tid() else {
                    return E_INVAL;
                };
                let Some(tcb) = self.sched.thread_mut(tid) else {
                    return E_INVAL;
                };
                tcb.arch.host_tls = frame.args[0];
                tcb.arch.guest_tls = frame.args[1];
                E_OK
            }
            SyscallId::CapDerive => {
                let cs_id = match self.active_cspace_id() {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let src = CapHandle::from_raw(frame.args[0]);
                let new_rights = CapRights::from_bits(frame.args[1] as u32);
                match self.cspaces[cs_id].derive(src, new_rights) {
                    Ok(h) => h.raw() as i64,
                    Err(e) => map_cap_err(e),
                }
            }
            SyscallId::CapRevoke => {
                let cs_id = match self.active_cspace_id() {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let target = CapHandle::from_raw(frame.args[0]);
                match self.cspaces[cs_id].revoke(target) {
                    Ok(revoked_count) => revoked_count as i64,
                    Err(e) => map_cap_err(e),
                }
            }
            SyscallId::CapInspect => {
                let cs_id = match self.active_cspace_id() {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let handle = CapHandle::from_raw(frame.args[0]);
                match self.cspaces[cs_id].lookup(handle, CapRights::NONE) {
                    Ok(entry) => entry.rights.bits() as i64,
                    Err(e) => map_cap_err(e),
                }
            }
            SyscallId::IpcSend => {
                let sender_tid = match self.sched.current_tid() {
                    Some(t) => t,
                    None => return E_INVAL,
                };
                let sender_cs = match self.active_cspace_id() {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let ep_cap = CapHandle::from_raw(frame.args[0]);
                let ep_id = match self.cspaces[sender_cs].lookup(ep_cap, CapRights::SEND) {
                    Ok(e) => match e.object {
                        CapObject::Endpoint { ep_id } => ep_id,
                        _ => return E_BADCAP,
                    },
                    Err(e) => return map_cap_err(e),
                };

                let attached_cap = if frame.args[4] != 0 {
                    let c = CapHandle::from_raw(frame.args[4]);
                    if let Err(e) = self.cspaces[sender_cs].lookup(c, CapRights::GRANT) {
                        return map_cap_err(e);
                    }
                    Some(c)
                } else {
                    None
                };
                let cap_mask = CapRights::from_bits(frame.args[5] as u32);

                let msg = IpcMessage {
                    badge: sender_tid as u64,
                    regs: [frame.args[1], frame.args[2], frame.args[3], 0],
                    attached_cap,
                    cap_mask,
                };

                match self.sched.ipc_send(ep_id, msg) {
                    Ok(IpcSendOutcome::Delivered { receiver_tid }) => {
                        if let Some(cap_to_send) = attached_cap {
                            let recv_cs = match self.sched.thread(receiver_tid) {
                                Some(t) => t.cspace_id as usize,
                                None => return E_INVAL,
                            };
                            match self.transfer_between_cspaces(
                                sender_cs,
                                recv_cs,
                                cap_to_send,
                                cap_mask,
                            ) {
                                Ok(new_cap) => {
                                    if let Some(rt) = self.sched.thread_mut(receiver_tid) {
                                        rt.ipc_buf.attached_cap = Some(new_cap);
                                    }
                                }
                                Err(e) => return map_cap_err(e),
                            }
                        }
                        E_OK
                    }
                    Ok(IpcSendOutcome::Blocked) => E_BLOCKED,
                    Err(e) => map_sched_err(e),
                }
            }
            SyscallId::IpcRecv => {
                let recv_tid = match self.sched.current_tid() {
                    Some(t) => t,
                    None => return E_INVAL,
                };
                let recv_cs = match self.active_cspace_id() {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let ep_cap = CapHandle::from_raw(frame.args[0]);
                let ep_id = match self.cspaces[recv_cs].lookup(ep_cap, CapRights::RECV) {
                    Ok(e) => match e.object {
                        CapObject::Endpoint { ep_id } => ep_id,
                        _ => return E_BADCAP,
                    },
                    Err(e) => return map_cap_err(e),
                };

                match self.sched.ipc_recv(ep_id) {
                    Ok(IpcRecvOutcome::Received { sender_tid, msg }) => {
                        if let Some(cap_from_sender) = msg.attached_cap {
                            let sender_cs = match self.sched.thread(sender_tid) {
                                Some(t) => t.cspace_id as usize,
                                None => return E_INVAL,
                            };
                            match self.transfer_between_cspaces(
                                sender_cs,
                                recv_cs,
                                cap_from_sender,
                                msg.cap_mask,
                            ) {
                                Ok(new_cap) => {
                                    if let Some(rt) = self.sched.thread_mut(recv_tid) {
                                        rt.ipc_buf.attached_cap = Some(new_cap);
                                    }
                                }
                                Err(e) => return map_cap_err(e),
                            }
                        }
                        E_OK
                    }
                    Ok(IpcRecvOutcome::Blocked) => E_BLOCKED,
                    Err(e) => map_sched_err(e),
                }
            }
            SyscallId::IpcCall
            | SyscallId::VmoCreate
            | SyscallId::VmarMap
            | SyscallId::VmarUnmap
            | SyscallId::FaultHandlerBind => E_NOSYS,
            SyscallId::IcacheSync => {
                H::sync_icache_all();
                E_OK
            }
            SyscallId::CryptoScrub => {
                H::scrub_crypto_registers();
                E_OK
            }
            SyscallId::DebugPing => {
                let cs_id = match self.active_cspace_id() {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let console_cap = CapHandle::from_raw(frame.args[0]);
                if let Err(e) = self.cspaces[cs_id].lookup(console_cap, CapRights::DEBUG) {
                    return map_cap_err(e);
                }
                (frame.args[1] ^ 0x5A5A) as i64
            }
        }
    }
}

#[derive(Copy, Clone, Debug)]
pub struct Step4BootReport {
    pub escalation_blocked: bool,
    pub cascade_revoked_count: usize,
    pub dual_tls_verified: bool,
    pub ipc_cap_transfer_verified: bool,
    pub sched_switches: u64,
    pub runtime_bytes: usize,
}

/// 第 4 步整合自檢：驗證能力降權/級聯撤銷、雙 TLS、多優先級排程、同步 IPC 能力轉移與 17 號派發
pub fn run_step4_boot_self_test<H: ArchHal>() -> Result<Step4BootReport, &'static str> {
    let mut rt = KernelRuntime::new();
    let ep_id = rt.sched.create_endpoint().map_err(|_| "endpoint alloc")?;

    // CSpace 0 (Client: Retro6502) 與 CSpace 1 (Server: LinuxElf)
    let client_ep_cap = rt.cspaces[0]
        .mint(CapObject::Endpoint { ep_id }, CapRights::SEND)
        .map_err(|_| "mint client ep")?;
    let server_ep_cap = rt.cspaces[1]
        .mint(CapObject::Endpoint { ep_id }, CapRights::RECV)
        .map_err(|_| "mint server ep")?;
    let root_vmo_cap = rt.cspaces[0]
        .mint(
            CapObject::Vmo { vmo_id: 7, page_count: 4 },
            CapRights::READ
                .union(CapRights::WRITE)
                .union(CapRights::GRANT)
                .union(CapRights::DERIVE)
                .union(CapRights::REVOKE),
        )
        .map_err(|_| "mint vmo")?;

    // 建立 3 條執行緒：Client (prio 5)、Server (prio 5)、Idle (prio 1)
    let client_tid = rt
        .sched
        .spawn(0, 5, PersonalityKind::Retro6502, ThreadArchState::empty())
        .map_err(|_| "spawn client")?;
    let server_tid = rt
        .sched
        .spawn(1, 5, PersonalityKind::LinuxElf, ThreadArchState::empty())
        .map_err(|_| "spawn server")?;
    let _idle_tid = rt
        .sched
        .spawn(2, 1, PersonalityKind::MicrokernelNative, ThreadArchState::empty())
        .map_err(|_| "spawn idle")?;

    if rt.sched.schedule_next() != Some(client_tid) {
        return Err("initial schedule mismatch");
    }

    // 1. 驗證系統呼叫 4 (CapDerive)：禁止提權 (嘗試加 EXEC 必拒)，允許縮減為 READ|GRANT
    let escalate_rc = rt.dispatch_syscall::<H>(SyscallFrame::new(
        SyscallId::CapDerive,
        [
            root_vmo_cap.raw(),
            CapRights::READ.union(CapRights::EXEC).bits() as u64,
            0, 0, 0, 0,
        ],
    ));
    let escalation_blocked = escalate_rc == E_PERM;

    let derived_raw = rt.dispatch_syscall::<H>(SyscallFrame::new(
        SyscallId::CapDerive,
        [
            root_vmo_cap.raw(),
            CapRights::READ.union(CapRights::GRANT).bits() as u64,
            0, 0, 0, 0,
        ],
    ));
    if derived_raw <= 0 {
        return Err("cap derive failed");
    }
    let derived_vmo_cap = CapHandle::from_raw(derived_raw as u64);

    // 2. 驗證系統呼叫 3 (ThreadSetDualTls)：同時設定 Host Runtime TLS 與 Guest App TLS
    let tls_rc = rt.dispatch_syscall::<H>(SyscallFrame::new(
        SyscallId::ThreadSetDualTls,
        [0x0000_7000_0000_1000, 0x0000_0000_0000_0800, 0, 0, 0, 0],
    ));
    let dual_tls_verified = tls_rc == E_OK
        && rt
            .sched
            .thread(client_tid)
            .map(|t| t.arch.host_tls == 0x7000_0000_1000 && t.arch.guest_tls == 0x800)
            .unwrap_or(false);

    // 3. Client 呼叫 Syscall 7 (IpcSend) 傳送訊息並附帶縮減後之 VMO 能力 -> 阻塞並自動切換至同優先級 Server
    let send_rc = rt.dispatch_syscall::<H>(SyscallFrame::new(
        SyscallId::IpcSend,
        [
            client_ep_cap.raw(),
            0xDEAD_BEEF,
            0x1234_5678,
            0x6502,
            derived_vmo_cap.raw(),
            CapRights::READ.bits() as u64,
        ],
    ));
    if send_rc != E_BLOCKED || rt.sched.current_tid() != Some(server_tid) {
        return Err("ipc send did not hand off to server");
    }

    // 4. Server 呼叫 Syscall 8 (IpcRecv) 接收訊息與轉移到 CSpace 1 嘅唯讀 VMO 能力
    let recv_rc = rt.dispatch_syscall::<H>(SyscallFrame::new(
        SyscallId::IpcRecv,
        [server_ep_cap.raw(), 0, 0, 0, 0, 0],
    ));
    if recv_rc != E_OK {
        return Err("ipc recv failed");
    }
    let recv_msg = rt
        .sched
        .thread(server_tid)
        .ok_or("missing server tcb")?
        .ipc_buf;
    let xfer_cap = recv_msg.attached_cap.ok_or("missing transferred cap")?;
    let xfer_rights = rt.dispatch_syscall::<H>(SyscallFrame::new(
        SyscallId::CapInspect,
        [xfer_cap.raw(), 0, 0, 0, 0, 0],
    ));
    let ipc_cap_transfer_verified = recv_msg.regs[0] == 0xDEAD_BEEF
        && recv_msg.regs[2] == 0x6502
        && xfer_cap.cspace_id() == 1
        && xfer_rights == CapRights::READ.bits() as i64;

    // 5. Server 呼叫 Syscall 0 (Yield) 切回已喚醒之 Client，執行 Syscall 5 (CapRevoke) 級聯撤銷
    let _ = rt.dispatch_syscall::<H>(SyscallFrame::new(SyscallId::Yield, [0; 6]));
    if rt.sched.current_tid() != Some(client_tid) {
        return Err("yield did not return to client");
    }
    let revoked = rt.dispatch_syscall::<H>(SyscallFrame::new(
        SyscallId::CapRevoke,
        [root_vmo_cap.raw(), 0, 0, 0, 0, 0],
    ));
    if revoked != 2 {
        return Err("cascade revoke count mismatch");
    }
    // 驗證派生子能力已被級聯撤銷且舊世代 Handle 回傳 E_BADCAP
    let stale_check = rt.dispatch_syscall::<H>(SyscallFrame::new(
        SyscallId::CapInspect,
        [derived_vmo_cap.raw(), 0, 0, 0, 0, 0],
    ));
    if stale_check != E_BADCAP {
        return Err("stale cap was not rejected");
    }

    // 6. 驗證 Syscall 14 (IcacheSync) 與 Syscall 15 (CryptoScrub)
    if rt.dispatch_syscall::<H>(SyscallFrame::new(SyscallId::IcacheSync, [0; 6])) != E_OK
        || rt.dispatch_syscall::<H>(SyscallFrame::new(SyscallId::CryptoScrub, [0; 6])) != E_OK
    {
        return Err("hal syscall failed");
    }

    Ok(Step4BootReport {
        escalation_blocked,
        cascade_revoked_count: revoked as usize,
        dual_tls_verified,
        ipc_cap_transfer_verified,
        sched_switches: rt.sched.total_switches(),
        runtime_bytes: core::mem::size_of::<KernelRuntime>(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use kernel_hal::MockHal;

    #[test]
    fn verify_step4_cspace_scheduler_ipc_and_17_syscalls() {
        let rep = run_step4_boot_self_test::<MockHal>().expect("Step 4 self-test failed");
        assert!(rep.escalation_blocked);
        assert_eq!(rep.cascade_revoked_count, 2);
        assert!(rep.dual_tls_verified);
        assert!(rep.ipc_cap_transfer_verified);
        assert!(rep.sched_switches >= 3);
        assert!(rep.runtime_bytes < 16384, "KernelRuntime too large: {}", rep.runtime_bytes);
    }

    #[test]
    fn verify_preemptive_timer_tick_and_debug_capability_gate() {
        let mut rt = KernelRuntime::new();
        let t0 = rt
            .sched
            .spawn(0, 4, PersonalityKind::MicrokernelNative, ThreadArchState::empty())
            .unwrap();
        let t1 = rt
            .sched
            .spawn(1, 4, PersonalityKind::WindowsPe, ThreadArchState::empty())
            .unwrap();
        assert_eq!(rt.sched.schedule_next(), Some(t0));

        // 缺乏 DEBUG 權限呼叫 DebugPing 必拒
        let bad_cap = rt.cspaces[0]
            .mint(CapObject::Console, CapRights::READ)
            .unwrap();
        assert_eq!(
            rt.dispatch_syscall::<MockHal>(SyscallFrame::new(
                SyscallId::DebugPing,
                [bad_cap.raw(), 0x1234, 0, 0, 0, 0]
            )),
            E_PERM
        );

        // 持有 DEBUG 權限方可通過
        let good_cap = rt.cspaces[0]
            .mint(CapObject::Console, CapRights::DEBUG)
            .unwrap();
        assert_eq!(
            rt.dispatch_syscall::<MockHal>(SyscallFrame::new(
                SyscallId::DebugPing,
                [good_cap.raw(), 0x1234, 0, 0, 0, 0]
            )),
            (0x1234 ^ 0x5A5A) as i64
        );

        // 經過 DEFAULT_QUANTUM 次計時器滴答後強制搶佔切換至 t1
        let mut preempted = false;
        for _ in 0..8 {
            if rt.sched.on_timer_tick() {
                preempted = true;
                break;
            }
        }
        assert!(preempted);
        assert_eq!(rt.sched.current_tid(), Some(t1));
    }
}
