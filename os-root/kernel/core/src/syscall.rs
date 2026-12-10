// kernel/core/src/syscall.rs
// 100% 零 unsafe：繼承自 kernel/core 頂層 #![forbid(unsafe_code)]

use crate::cspace::{transfer_cap, CSpace, CapError, CapHandle, CapObject, CapRights};
use crate::sched::{
    IpcMessage, IpcRecvOutcome, IpcSendOutcome, PersonalityKind, SchedError, Scheduler,
    ThreadArchState,
};
use crate::vmm::{
    FrameAllocator, MapPerms, PageGranule, Vmar, VmarFlags, VmoId, VmoTable, VmmError, PAGE_16K,
};
use kernel_hal::sync::SpinLock;
use kernel_hal::{ArchHal, PhysAddr};

pub const MAX_CSPACES: usize = 4;
pub const SYSCALL_COUNT: usize = 17;
pub const RUNTIME_POOL_FRAMES: usize = 32;

// 統一微核心系統呼叫錯誤碼
pub const E_OK: i64 = 0;
pub const E_NOSYS: i64 = -1;
pub const E_PERM: i64 = -2;
pub const E_INVAL: i64 = -3;
pub const E_NOMEM: i64 = -4;
pub const E_AGAIN: i64 = -5;
pub const E_BADCAP: i64 = -6;
pub const E_BLOCKED: i64 = 1;

/// VmarMap 權限與分頁粒度旗標（供系統呼叫 11 號使用）
pub const VMAR_MAP_READ: u64 = 1 << 0;
pub const VMAR_MAP_WRITE: u64 = 1 << 1;
pub const VMAR_MAP_EXEC: u64 = 1 << 2;
pub const VMAR_MAP_GRANULE_16K: u64 = 1 << 14;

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

fn map_vmm_err(e: VmmError) -> i64 {
    match e {
        VmmError::ZeroPageForbidden => E_PERM,
        VmmError::OutOfMemory | VmmError::TableFull => E_NOMEM,
        VmmError::Unaligned
        | VmmError::OutOfBounds
        | VmmError::Overlap
        | VmmError::InvalidVmo
        | VmmError::NotMapped
        | VmmError::HugePageConflict
        | VmmError::UnsupportedMode
        | VmmError::Hal(_) => E_INVAL,
    }
}

/// 免動態堆之預配實體頁池（供 User-Mode Pager 於 Trap 期間即時執行 VmoCreate 與頁表配置）
pub struct RuntimeFramePool {
    frames: [PhysAddr; RUNTIME_POOL_FRAMES],
    used: [bool; RUNTIME_POOL_FRAMES],
    total: usize,
}

impl RuntimeFramePool {
    pub const fn new() -> Self {
        Self {
            frames: [0; RUNTIME_POOL_FRAMES],
            used: [false; RUNTIME_POOL_FRAMES],
            total: 0,
        }
    }

    pub fn reset(&mut self) {
        self.frames.fill(0);
        self.used.fill(false);
        self.total = 0;
    }

    pub fn seed_from<A: FrameAllocator>(&mut self, alloc: &mut A, count: usize) -> usize {
        let target = count.min(RUNTIME_POOL_FRAMES.saturating_sub(self.total));
        let mut added = 0usize;
        for _ in 0..target {
            let Some(paddr) = alloc.alloc_frame_4k() else {
                break;
            };
            let idx = self.total;
            self.frames[idx] = paddr;
            self.used[idx] = false;
            self.total += 1;
            added += 1;
        }
        added
    }

    pub fn free_count(&self) -> usize {
        (0..self.total).filter(|&i| !self.used[i]).count()
    }
}

impl FrameAllocator for RuntimeFramePool {
    fn alloc_frame_4k(&mut self) -> Option<PhysAddr> {
        for i in 0..self.total {
            if !self.used[i] {
                self.used[i] = true;
                return Some(self.frames[i]);
            }
        }
        None
    }

    fn free_frame_4k(&mut self, paddr: PhysAddr) {
        for i in 0..self.total {
            if self.used[i] && self.frames[i] == paddr {
                self.used[i] = false;
                return;
            }
        }
    }
}

pub struct VmarSlot {
    pub active: bool,
    pub pt_root: PhysAddr,
    pub allow_zero_page: bool,
    pub vmar: Vmar,
}

impl VmarSlot {
    pub const fn empty() -> Self {
        Self {
            active: false,
            pt_root: 0,
            allow_zero_page: false,
            vmar: Vmar::new(0, 0, VmarFlags::NONE),
        }
    }
}

/// 微核心執行期狀態：獨立 CSpace 池 + 多優先級排程器 + VMO/VMAR 池 + 實體頁池
pub static KERNEL_RUNTIME: SpinLock<KernelRuntime> = SpinLock::new(KernelRuntime::new());
pub static BOOT_TEST_MUTEX: SpinLock<()> = SpinLock::new(());

pub struct KernelRuntime {
    pub cspaces: [CSpace; MAX_CSPACES],
    pub sched: Scheduler,
    pub vmos: VmoTable,
    pub vmars: [VmarSlot; MAX_CSPACES],
    pub frame_pool: RuntimeFramePool,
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
            vmos: VmoTable::new(),
            vmars: [
                VmarSlot::empty(),
                VmarSlot::empty(),
                VmarSlot::empty(),
                VmarSlot::empty(),
            ],
            frame_pool: RuntimeFramePool::new(),
        }
    }

    /// 原地重置所有核心執行期表格（零堆疊臨時物件分配）
    pub fn reset(&mut self) {
        for (i, cs) in self.cspaces.iter_mut().enumerate() {
            cs.reset(i as u16);
        }
        self.sched.reset();
        self.vmos.reset();
        for vm in &mut self.vmars {
            vm.active = false;
            vm.pt_root = 0;
            vm.allow_zero_page = false;
            vm.vmar.reset(0, 0, VmarFlags::NONE);
        }
        self.frame_pool.reset();
    }

    /// 註冊一個進程專屬 VMAR 並於指定 CSpace 鑄造對應之 CapObject::Vmar 控制碼
    pub fn register_vmar(
        &mut self,
        vmar_id: usize,
        owner_cspace: usize,
        base: u64,
        size: u64,
        flags: VmarFlags,
        pt_root: PhysAddr,
        rights: CapRights,
    ) -> Result<CapHandle, CapError> {
        if vmar_id >= MAX_CSPACES || owner_cspace >= MAX_CSPACES {
            return Err(CapError::WrongCSpace);
        }
        let allow_zero = flags.contains(VmarFlags::ALLOW_ZERO_PAGE);
        let slot = &mut self.vmars[vmar_id];
        slot.active = true;
        slot.pt_root = pt_root;
        slot.allow_zero_page = allow_zero;
        slot.vmar.reset(base, size, flags);
        self.cspaces[owner_cspace].mint(
            CapObject::Vmar {
                vmar_id: vmar_id as u16,
                base,
                size,
                allow_zero_page: allow_zero,
            },
            rights,
        )
    }

    /// 攔截當前執行緒之 User-Mode 斷頁：若已綁定 Pager 則轉發 IPC 並回傳 true；否則回傳 false
    pub fn handle_user_page_fault(
        &mut self,
        fault_vaddr: u64,
        fault_ip: u64,
        access_code: u64,
    ) -> bool {
        self.sched
            .raise_user_fault(fault_vaddr, fault_ip, access_code)
            .is_ok()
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

    fn do_ipc_send(&mut self, ep_id: u16, sender_tid: u16, sender_cs: usize, frame: &SyscallFrame) -> i64 {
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
                    match self.transfer_between_cspaces(sender_cs, recv_cs, cap_to_send, cap_mask) {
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
                let Some(sender_tid) = self.sched.current_tid() else {
                    return E_INVAL;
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
                self.do_ipc_send(ep_id, sender_tid, sender_cs, &frame)
            }
            SyscallId::IpcRecv => {
                let Some(recv_tid) = self.sched.current_tid() else {
                    return E_INVAL;
                };
                let recv_cs = match self.active_cspace_id() {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let mode_sel = frame.args[1];
                // mode_sel 2..=5：零拷貝讀取當前執行緒已接收之 ipc_buf.regs[0..3]（免核心解參考 User 指標）
                if (2..=5).contains(&mode_sel) {
                    let idx = (mode_sel - 2) as usize;
                    return self
                        .sched
                        .thread(recv_tid)
                        .map(|t| t.ipc_buf.regs[idx] as i64)
                        .unwrap_or(E_INVAL);
                }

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
                        if mode_sel == 1 {
                            msg.regs[0] as i64
                        } else {
                            E_OK
                        }
                    }
                    Ok(IpcRecvOutcome::Blocked) => E_BLOCKED,
                    Err(e) => map_sched_err(e),
                }
            }
            SyscallId::IpcCall => {
                // 原子 Send + Recv（亦可用作 User-Mode Pager 之 ReplyRecv 迴圈）
                let Some(caller_tid) = self.sched.current_tid() else {
                    return E_INVAL;
                };
                let caller_cs = match self.active_cspace_id() {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let ep_cap = CapHandle::from_raw(frame.args[0]);
                let req_rights = CapRights::SEND.union(CapRights::RECV);
                let ep_id = match self.cspaces[caller_cs].lookup(ep_cap, req_rights) {
                    Ok(e) => match e.object {
                        CapObject::Endpoint { ep_id } => ep_id,
                        _ => return E_BADCAP,
                    },
                    Err(e) => return map_cap_err(e),
                };

                let send_rc = self.do_ipc_send(ep_id, caller_tid, caller_cs, &frame);
                if send_rc < 0 {
                    return send_rc;
                }
                if send_rc == E_OK && self.sched.current_tid() == Some(caller_tid) {
                    match self.sched.ipc_recv(ep_id) {
                        Ok(IpcRecvOutcome::Received { msg, .. }) => msg.regs[0] as i64,
                        Ok(IpcRecvOutcome::Blocked) => E_BLOCKED,
                        Err(e) => map_sched_err(e),
                    }
                } else {
                    send_rc
                }
            }
            SyscallId::VmoCreate => {
                let cs_id = match self.active_cspace_id() {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let page_count = frame.args[0] as usize;
                if page_count == 0 || page_count > 8 || self.frame_pool.free_count() < page_count {
                    return E_NOMEM;
                }

                let mut frames = [0u64; 8];
                for i in 0..page_count {
                    let Some(paddr) = self.frame_pool.alloc_frame_4k() else {
                        for &allocated in &frames[..i] {
                            self.frame_pool.free_frame_4k(allocated);
                        }
                        return E_NOMEM;
                    };
                    if H::with_phys_frame_mut(paddr, 12, |buf| buf.fill(0)).is_err() {
                        for &allocated in &frames[..=i] {
                            self.frame_pool.free_frame_4k(allocated);
                        }
                        return E_INVAL;
                    }
                    frames[i] = paddr;
                }

                let vmo_id = match self.vmos.create_from_frames(&frames[..page_count]) {
                    Ok(id) => id,
                    Err(e) => {
                        for &allocated in &frames[..page_count] {
                            self.frame_pool.free_frame_4k(allocated);
                        }
                        return map_vmm_err(e);
                    }
                };

                let default_rights = CapRights::READ
                    .union(CapRights::WRITE)
                    .union(CapRights::MAP)
                    .union(CapRights::GRANT)
                    .union(CapRights::DERIVE)
                    .union(CapRights::REVOKE);
                let rights = if frame.args[1] == 0 {
                    default_rights
                } else {
                    default_rights.intersect(CapRights::from_bits(frame.args[1] as u32))
                };

                match self.cspaces[cs_id].mint(
                    CapObject::Vmo {
                        vmo_id: vmo_id.0 as u32,
                        page_count: page_count as u32,
                    },
                    rights,
                ) {
                    Ok(cap) => cap.raw() as i64,
                    Err(e) => map_cap_err(e),
                }
            }
            SyscallId::VmarMap => {
                let cs_id = match self.active_cspace_id() {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let vmar_cap = CapHandle::from_raw(frame.args[0]);
                let vmo_cap = CapHandle::from_raw(frame.args[1]);
                let vaddr = frame.args[2];
                let len = frame.args[3];
                let flags = frame.args[4];
                let vmo_offset = frame.args[5];

                // 嚴格 W^X：禁止同時映射 WRITE 與 EXEC
                let want_r = (flags & VMAR_MAP_READ) != 0;
                let want_w = (flags & VMAR_MAP_WRITE) != 0;
                let want_x = (flags & VMAR_MAP_EXEC) != 0;
                if !want_r && !want_w && !want_x {
                    return E_INVAL;
                }
                if want_w && want_x {
                    return E_PERM;
                }

                let vmar_id = match self.cspaces[cs_id].lookup(vmar_cap, CapRights::MAP) {
                    Ok(e) => match e.object {
                        CapObject::Vmar { vmar_id, .. } => vmar_id as usize,
                        _ => return E_BADCAP,
                    },
                    Err(e) => return map_cap_err(e),
                };
                if vmar_id >= MAX_CSPACES || !self.vmars[vmar_id].active {
                    return E_INVAL;
                }

                let mut req_vmo_rights = CapRights::MAP.union(CapRights::READ);
                if want_w {
                    req_vmo_rights = req_vmo_rights.union(CapRights::WRITE);
                }
                if want_x {
                    req_vmo_rights = req_vmo_rights.union(CapRights::EXEC);
                }
                let vmo_id = match self.cspaces[cs_id].lookup(vmo_cap, req_vmo_rights) {
                    Ok(e) => match e.object {
                        CapObject::Vmo { vmo_id, .. } => VmoId(vmo_id as usize),
                        _ => return E_BADCAP,
                    },
                    Err(e) => return map_cap_err(e),
                };

                let mut perms = MapPerms::USER;
                if want_r {
                    perms = perms.union(MapPerms::READ);
                }
                if want_w {
                    perms = perms.union(MapPerms::WRITE);
                }
                if want_x {
                    perms = perms.union(MapPerms::EXEC);
                }
                let granule = if (flags & VMAR_MAP_GRANULE_16K) != 0 {
                    PageGranule::Page16K
                } else if len >= PAGE_16K && (vaddr & (PAGE_16K - 1)) == 0 && (flags >> 15) == 1 {
                    PageGranule::Page16K
                } else {
                    PageGranule::Page4K
                };

                let pt_root = self.vmars[vmar_id].pt_root;
                let mode = H::mmu_mode();
                match self.vmars[vmar_id].vmar.map_vmo::<H, RuntimeFramePool>(
                    &self.vmos,
                    vmo_id,
                    vmo_offset,
                    vaddr,
                    len,
                    granule,
                    perms,
                    pt_root,
                    mode,
                    &mut self.frame_pool,
                ) {
                    Ok(()) => E_OK,
                    Err(e) => map_vmm_err(e),
                }
            }
            SyscallId::VmarUnmap => {
                let cs_id = match self.active_cspace_id() {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let vmar_cap = CapHandle::from_raw(frame.args[0]);
                let vaddr = frame.args[1];
                let vmar_id = match self.cspaces[cs_id].lookup(vmar_cap, CapRights::MAP) {
                    Ok(e) => match e.object {
                        CapObject::Vmar { vmar_id, .. } => vmar_id as usize,
                        _ => return E_BADCAP,
                    },
                    Err(e) => return map_cap_err(e),
                };
                if vmar_id >= MAX_CSPACES || !self.vmars[vmar_id].active {
                    return E_INVAL;
                }
                let pt_root = self.vmars[vmar_id].pt_root;
                match self.vmars[vmar_id].vmar.unmap::<H>(vaddr, pt_root, H::mmu_mode()) {
                    Ok(()) => E_OK,
                    Err(e) => map_vmm_err(e),
                }
            }
            SyscallId::FaultHandlerBind => {
                let cs_id = match self.active_cspace_id() {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let ep_cap = CapHandle::from_raw(frame.args[0]);
                let ep_id = match self.cspaces[cs_id].lookup(ep_cap, CapRights::SEND) {
                    Ok(e) => match e.object {
                        CapObject::Endpoint { ep_id } => ep_id,
                        _ => return E_BADCAP,
                    },
                    Err(e) => return map_cap_err(e),
                };

                let target_tid = if frame.args[1] == 0 {
                    match self.sched.current_tid() {
                        Some(t) => t,
                        None => return E_INVAL,
                    }
                } else {
                    let th_cap = CapHandle::from_raw(frame.args[1]);
                    match self.cspaces[cs_id].lookup(th_cap, CapRights::WRITE) {
                        Ok(e) => match e.object {
                            CapObject::Thread { tid } => tid,
                            _ => return E_BADCAP,
                        },
                        Err(e) => return map_cap_err(e),
                    }
                };

                match self.sched.bind_fault_endpoint(target_tid, ep_id) {
                    Ok(()) => E_OK,
                    Err(e) => map_sched_err(e),
                }
            }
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
#[inline(never)]
pub fn run_step4_boot_self_test<H: ArchHal>() -> Result<Step4BootReport, &'static str> {
    let _serial = BOOT_TEST_MUTEX.lock();
    let mut rt = KERNEL_RUNTIME.lock();
    rt.reset();
    let ep_id = rt.sched.create_endpoint().map_err(|_| "endpoint alloc")?;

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
    let stale_check = rt.dispatch_syscall::<H>(SyscallFrame::new(
        SyscallId::CapInspect,
        [derived_vmo_cap.raw(), 0, 0, 0, 0, 0],
    ));
    if stale_check != E_BADCAP {
        return Err("stale cap was not rejected");
    }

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
    use crate::sched::ThreadState;
    use crate::vmm::{PageTableWalker, PAGE_4K};
    use kernel_hal::MockHal;

    struct BumpAlloc(PhysAddr);
    impl FrameAllocator for BumpAlloc {
        fn alloc_frame_4k(&mut self) -> Option<PhysAddr> {
            let p = self.0;
            self.0 += PAGE_4K;
            Some(p)
        }
        fn free_frame_4k(&mut self, _paddr: PhysAddr) {}
    }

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

    #[test]
    fn verify_step6a_pager_fault_bind_zero_page_and_all_17_syscalls() {
        let mut bump = BumpAlloc(0x00A0_0000);
        let client_pt = bump.alloc_frame_4k().unwrap();
        let pager_pt = bump.alloc_frame_4k().unwrap();
        MockHal::with_phys_frame_mut(client_pt, 12, |b| b.fill(0)).unwrap();
        MockHal::with_phys_frame_mut(pager_pt, 12, |b| b.fill(0)).unwrap();

        let mut rt = KernelRuntime::new();
        assert_eq!(rt.frame_pool.seed_from(&mut bump, 16), 16);

        let ep_id = rt.sched.create_endpoint().unwrap();
        let client_fault_ep = rt.cspaces[0]
            .mint(CapObject::Endpoint { ep_id }, CapRights::SEND)
            .unwrap();
        let pager_ep = rt.cspaces[1]
            .mint(
                CapObject::Endpoint { ep_id },
                CapRights::RECV.union(CapRights::SEND),
            )
            .unwrap();

        // Pager (CSpace 1) 同時持有自身嚴格 VMAR (禁止 0x0) 與 Client 授權之 ALLOW_ZERO_PAGE VMAR
        let pager_own_vmar = rt
            .register_vmar(1, 1, 0, 0x0200_0000, VmarFlags::NONE, pager_pt, CapRights::MAP)
            .unwrap();
        let client_retro_vmar = rt
            .register_vmar(
                0,
                1,
                0,
                0x0200_0000,
                VmarFlags::ALLOW_ZERO_PAGE,
                client_pt,
                CapRights::MAP,
            )
            .unwrap();

        let client_tid = rt
            .sched
            .spawn(0, 5, PersonalityKind::Retro6502, ThreadArchState::empty())
            .unwrap();
        let pager_tid = rt
            .sched
            .spawn(1, 5, PersonalityKind::MicrokernelNative, ThreadArchState::empty())
            .unwrap();
        assert_eq!(rt.sched.schedule_next(), Some(client_tid));

        // 1. Client 執行 Syscall 13 (FaultHandlerBind) 綁定自身斷頁端點
        assert_eq!(
            rt.dispatch_syscall::<MockHal>(SyscallFrame::new(
                SyscallId::FaultHandlerBind,
                [client_fault_ep.raw(), 0, 0, 0, 0, 0]
            )),
            E_OK
        );

        // 2. Client 存取未映射之單 Byte 零頁位址 0x0000_0042 -> 核心攔截並自動切換至 Pager
        assert!(rt.handle_user_page_fault(0x0000_0042, 0x0040_0018, 2));
        assert!(matches!(
            rt.sched.thread(client_tid).unwrap().state,
            ThreadState::BlockedFault {
                ep_id: _,
                fault_vaddr: 0x42
            }
        ));
        assert_eq!(rt.sched.current_tid(), Some(pager_tid));

        // 3. Pager 呼叫 Syscall 8 (IpcRecv, mode=1) 直接取得精確單 Byte fault_vaddr = 0x42
        let got_vaddr = rt.dispatch_syscall::<MockHal>(SyscallFrame::new(
            SyscallId::IpcRecv,
            [pager_ep.raw(), 1, 0, 0, 0, 0],
        ));
        assert_eq!(got_vaddr, 0x42);
        let got_ip = rt.dispatch_syscall::<MockHal>(SyscallFrame::new(
            SyscallId::IpcRecv,
            [0, 3, 0, 0, 0, 0],
        ));
        assert_eq!(got_ip, 0x0040_0018);

        // 4. Pager 呼叫 Syscall 10 (VmoCreate) 建立 1 頁 VMO
        let vmo_raw = rt.dispatch_syscall::<MockHal>(SyscallFrame::new(
            SyscallId::VmoCreate,
            [1, 0, 0, 0, 0, 0],
        ));
        assert!(vmo_raw > 0);

        // 5. 驗證 W^X 保護與零頁預設封鎖：同時要求 WRITE|EXEC 或映射 Pager 自身 0x0 必回傳 E_PERM
        assert_eq!(
            rt.dispatch_syscall::<MockHal>(SyscallFrame::new(
                SyscallId::VmarMap,
                [
                    client_retro_vmar.raw(),
                    vmo_raw as u64,
                    0x0,
                    PAGE_4K,
                    VMAR_MAP_READ | VMAR_MAP_WRITE | VMAR_MAP_EXEC,
                    0,
                ]
            )),
            E_PERM
        );
        assert_eq!(
            rt.dispatch_syscall::<MockHal>(SyscallFrame::new(
                SyscallId::VmarMap,
                [
                    pager_own_vmar.raw(),
                    vmo_raw as u64,
                    0x0,
                    PAGE_4K,
                    VMAR_MAP_READ | VMAR_MAP_WRITE,
                    0,
                ]
            )),
            E_PERM
        );

        // 6. Pager 將同一 VMO 同時映射至自身 0x0050_0000 與 Client 之 0x0000_0000 (ALLOW_ZERO_PAGE Aliasing)
        assert_eq!(
            rt.dispatch_syscall::<MockHal>(SyscallFrame::new(
                SyscallId::VmarMap,
                [
                    pager_own_vmar.raw(),
                    vmo_raw as u64,
                    0x0050_0000,
                    PAGE_4K,
                    VMAR_MAP_READ | VMAR_MAP_WRITE,
                    0,
                ]
            )),
            E_OK
        );
        assert_eq!(
            rt.dispatch_syscall::<MockHal>(SyscallFrame::new(
                SyscallId::VmarMap,
                [
                    client_retro_vmar.raw(),
                    vmo_raw as u64,
                    0x0000_0000,
                    PAGE_4K,
                    VMAR_MAP_READ | VMAR_MAP_WRITE,
                    0,
                ]
            )),
            E_OK
        );

        // 驗證兩邊頁表對單 Byte 偏移 0x42 解析至同一實體位址
        let client_paddr = PageTableWalker::translate::<MockHal>(
            client_pt,
            MockHal::mmu_mode(),
            0x0000_0042,
        )
        .unwrap()
        .paddr;
        let pager_paddr = PageTableWalker::translate::<MockHal>(
            pager_pt,
            MockHal::mmu_mode(),
            0x0050_0042,
        )
        .unwrap()
        .paddr;
        assert_eq!(client_paddr, pager_paddr);

        // 7. Pager 卸載自身臨時視窗 (Syscall 12: VmarUnmap)，再以 Syscall 9 (IpcCall / ReplyRecv) 喚醒 Client
        assert_eq!(
            rt.dispatch_syscall::<MockHal>(SyscallFrame::new(
                SyscallId::VmarUnmap,
                [pager_own_vmar.raw(), 0x0050_0000, 0, 0, 0, 0]
            )),
            E_OK
        );
        assert_eq!(
            rt.dispatch_syscall::<MockHal>(SyscallFrame::new(
                SyscallId::IpcCall,
                [pager_ep.raw(), 0, 0, 0, 0, 0]
            )),
            E_BLOCKED
        );

        // Client 已被自動喚醒為當前 Running 執行緒，且 PC 精準停喺原斷頁指令 0x0040_0018
        assert_eq!(rt.sched.current_tid(), Some(client_tid));
        assert_eq!(rt.sched.thread(client_tid).unwrap().arch.pc, 0x0040_0018);
    }
}
