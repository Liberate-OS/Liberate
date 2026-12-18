// kernel/core/src/sched.rs
// 100% 零 unsafe：繼承自 kernel/core 頂層 #![forbid(unsafe_code)]

use crate::cspace::{CapHandle, CapRights};

pub const MAX_THREADS: usize = 8;
pub const MAX_ENDPOINTS: usize = 4;
pub const DEFAULT_QUANTUM: u32 = 4;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SchedError {
    ThreadTableFull,
    EndpointTableFull,
    InvalidThread,
    InvalidEndpoint,
    EndpointBusy,
    NoCurrentThread,
}

/// 外掛式 OS 人格層標記（供排程器、雙 TLS 與斷頁路由辨識執行環境）
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub enum PersonalityKind {
    MicrokernelNative,
    LinuxElf,
    WindowsPe,
    DosReal16,
    Retro6502,
    ClassicMacM68k,
    RetroM68k,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ThreadState {
    Empty,
    Ready,
    Running,
    BlockedIpcSend(u16),
    BlockedIpcRecv(u16),
    BlockedFault {
        ep_id: u16,
        fault_vaddr: u64,
    },
    Exited(i64),
}

/// 與硬體解耦之執行緒上下文快照（供第 5 步切換至 Ring-3 / EL0 / U-Mode 使用）
#[derive(Copy, Clone, Debug)]
pub struct ThreadArchState {
    pub pc: u64,
    pub sp: u64,
    pub pt_root: u64,
    pub host_tls: u64,
    pub guest_tls: u64,
    pub regs: kernel_hal::UserContext,
}

impl ThreadArchState {
    pub const fn empty() -> Self {
        Self {
            pc: 0,
            sp: 0,
            pt_root: 0,
            host_tls: 0,
            guest_tls: 0,
            regs: kernel_hal::UserContext::empty(),
        }
    }

    pub const fn with_entry(pc: u64, sp: u64, pt_root: u64) -> Self {
        Self {
            pc,
            sp,
            pt_root,
            host_tls: 0,
            guest_tls: 0,
            regs: kernel_hal::UserContext::new_entry(pc, sp),
        }
    }
}

/// 零拷貝短訊息同步 IPC 載荷（4 個 64-bit 暫存器 + 可選附帶能力控制碼）
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct IpcMessage {
    pub badge: u64,
    pub regs: [u64; 4],
    pub attached_cap: Option<CapHandle>,
    pub cap_mask: CapRights,
}

impl IpcMessage {
    pub const fn empty() -> Self {
        Self {
            badge: 0,
            regs: [0; 4],
            attached_cap: None,
            cap_mask: CapRights::NONE,
        }
    }
}

#[derive(Copy, Clone, Debug)]
pub struct ThreadControlBlock {
    pub tid: u16,
    pub cspace_id: u16,
    pub priority: u8,
    pub quantum: u32,
    pub ticks_executed: u64,
    pub personality: PersonalityKind,
    pub fault_ep: Option<u16>,
    pub state: ThreadState,
    pub arch: ThreadArchState,
    pub ipc_buf: IpcMessage,
}

impl ThreadControlBlock {
    const fn empty(tid: u16) -> Self {
        Self {
            tid,
            cspace_id: 0,
            priority: 0,
            quantum: DEFAULT_QUANTUM,
            ticks_executed: 0,
            personality: PersonalityKind::MicrokernelNative,
            fault_ep: None,
            state: ThreadState::Empty,
            arch: ThreadArchState::empty(),
            ipc_buf: IpcMessage::empty(),
        }
    }
}

#[derive(Copy, Clone, Debug)]
struct Endpoint {
    active: bool,
    waiting_sender: Option<u16>,
    waiting_receiver: Option<u16>,
    faulted_waiter: Option<u16>,
}

impl Endpoint {
    const fn empty() -> Self {
        Self {
            active: false,
            waiting_sender: None,
            waiting_receiver: None,
            faulted_waiter: None,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IpcSendOutcome {
    Delivered { receiver_tid: u16 },
    Blocked,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IpcRecvOutcome {
    Received { sender_tid: u16, msg: IpcMessage },
    Blocked,
}

pub struct Scheduler {
    threads: [ThreadControlBlock; MAX_THREADS],
    endpoints: [Endpoint; MAX_ENDPOINTS],
    current: Option<u16>,
    total_switches: u64,
    total_ipc_ops: u64,
}

impl Scheduler {
    pub const fn new() -> Self {
        Self {
            threads: [
                ThreadControlBlock::empty(0),
                ThreadControlBlock::empty(1),
                ThreadControlBlock::empty(2),
                ThreadControlBlock::empty(3),
                ThreadControlBlock::empty(4),
                ThreadControlBlock::empty(5),
                ThreadControlBlock::empty(6),
                ThreadControlBlock::empty(7),
            ],
            endpoints: [Endpoint::empty(); MAX_ENDPOINTS],
            current: None,
            total_switches: 0,
            total_ipc_ops: 0,
        }
    }

    pub fn reset(&mut self) {
        for (i, t) in self.threads.iter_mut().enumerate() {
            t.tid = i as u16;
            t.cspace_id = 0;
            t.priority = 0;
            t.quantum = DEFAULT_QUANTUM;
            t.ticks_executed = 0;
            t.personality = PersonalityKind::MicrokernelNative;
            t.fault_ep = None;
            t.state = ThreadState::Empty;
            t.arch = ThreadArchState::empty();
            t.ipc_buf = IpcMessage::empty();
        }
        for ep in &mut self.endpoints {
            ep.active = false;
            ep.waiting_sender = None;
            ep.waiting_receiver = None;
            ep.faulted_waiter = None;
        }
        self.current = None;
        self.total_switches = 0;
        self.total_ipc_ops = 0;
    }

    pub fn spawn(
        &mut self,
        cspace_id: u16,
        priority: u8,
        personality: PersonalityKind,
        arch: ThreadArchState,
    ) -> Result<u16, SchedError> {
        let slot = self
            .threads
            .iter()
            .position(|t| t.state == ThreadState::Empty)
            .ok_or(SchedError::ThreadTableFull)?;
        let tid = slot as u16;
        self.threads[slot] = ThreadControlBlock {
            tid,
            cspace_id,
            priority: priority.min(7),
            quantum: DEFAULT_QUANTUM,
            ticks_executed: 0,
            personality,
            fault_ep: None,
            state: ThreadState::Ready,
            arch,
            ipc_buf: IpcMessage::empty(),
        };
        Ok(tid)
    }

    pub fn create_endpoint(&mut self) -> Result<u16, SchedError> {
        let idx = self
            .endpoints
            .iter()
            .position(|e| !e.active)
            .ok_or(SchedError::EndpointTableFull)?;
        self.endpoints[idx] = Endpoint {
            active: true,
            waiting_sender: None,
            waiting_receiver: None,
            faulted_waiter: None,
        };
        Ok(idx as u16)
    }

    pub fn current_tid(&self) -> Option<u16> {
        self.current
    }

    pub fn thread(&self, tid: u16) -> Option<&ThreadControlBlock> {
        self.threads.get(tid as usize).filter(|t| t.state != ThreadState::Empty)
    }

    pub fn thread_mut(&mut self, tid: u16) -> Option<&mut ThreadControlBlock> {
        self.threads
            .get_mut(tid as usize)
            .filter(|t| t.state != ThreadState::Empty)
    }

    pub fn total_switches(&self) -> u64 {
        self.total_switches
    }

    pub fn total_ipc_ops(&self) -> u64 {
        self.total_ipc_ops
    }

    /// 優先級 Round-Robin 排程：最高優先級優先；同優先級依循環順序輪替
    pub fn schedule_next(&mut self) -> Option<u16> {
        let prev = self.current;
        if let Some(cur) = prev {
            if self.threads[cur as usize].state == ThreadState::Running {
                self.threads[cur as usize].state = ThreadState::Ready;
            }
        }

        let start = prev.map(|c| (c as usize + 1) % MAX_THREADS).unwrap_or(0);
        let mut best: Option<(usize, u8)> = None;

        for offset in 0..MAX_THREADS {
            let idx = (start + offset) % MAX_THREADS;
            let t = &self.threads[idx];
            if t.state == ThreadState::Ready {
                match best {
                    None => best = Some((idx, t.priority)),
                    Some((_, best_prio)) if t.priority > best_prio => {
                        best = Some((idx, t.priority));
                    }
                    _ => {}
                }
            }
        }

        if let Some((next_idx, _)) = best {
            let next_tid = next_idx as u16;
            self.threads[next_idx].state = ThreadState::Running;
            self.threads[next_idx].quantum = DEFAULT_QUANTUM;
            if prev != Some(next_tid) {
                self.total_switches += 1;
            }
            self.current = Some(next_tid);
            Some(next_tid)
        } else {
            self.current = None;
            None
        }
    }

    /// 硬體計時器滴答回呼：耗盡時間片時回傳 true 觸發搶佔排程
    pub fn on_timer_tick(&mut self) -> bool {
        let Some(cur) = self.current else {
            return self.schedule_next().is_some();
        };
        let t = &mut self.threads[cur as usize];
        if t.state != ThreadState::Running {
            return self.schedule_next().is_some();
        }
        t.ticks_executed += 1;
        if t.quantum > 1 {
            t.quantum -= 1;
            false
        } else {
            self.schedule_next();
            true
        }
    }

    pub fn bind_fault_endpoint(&mut self, tid: u16, ep_id: u16) -> Result<(), SchedError> {
        let ep_valid = self
            .endpoints
            .get(ep_id as usize)
            .map(|e| e.active)
            .unwrap_or(false);
        if !ep_valid {
            return Err(SchedError::InvalidEndpoint);
        }
        let tcb = self.thread_mut(tid).ok_or(SchedError::InvalidThread)?;
        tcb.fault_ep = Some(ep_id);
        Ok(())
    }

    /// 將當前執行緒之硬體斷頁包裝為零拷貝 IPC 訊息轉發予 User-Mode Pager，並切換排程
    pub fn raise_user_fault(
        &mut self,
        fault_vaddr: u64,
        fault_ip: u64,
        access_code: u64,
    ) -> Result<u16, SchedError> {
        let fault_tid = self.current.ok_or(SchedError::NoCurrentThread)?;
        let ep_id = self.threads[fault_tid as usize]
            .fault_ep
            .ok_or(SchedError::InvalidEndpoint)?;

        let ep = self
            .endpoints
            .get_mut(ep_id as usize)
            .filter(|e| e.active)
            .ok_or(SchedError::InvalidEndpoint)?;
        if ep.faulted_waiter.is_some() {
            return Err(SchedError::EndpointBusy);
        }

        let msg = IpcMessage {
            badge: 0xFA00_0000u64 | (fault_tid as u64),
            regs: [fault_vaddr, fault_ip, access_code, fault_tid as u64],
            attached_cap: None,
            cap_mask: CapRights::NONE,
        };

        self.threads[fault_tid as usize].arch.pc = fault_ip;
        self.threads[fault_tid as usize].arch.regs.pc = fault_ip;
        self.threads[fault_tid as usize].state = ThreadState::BlockedFault {
            ep_id,
            fault_vaddr,
        };
        ep.faulted_waiter = Some(fault_tid);

        if let Some(pager_tid) = ep.waiting_receiver.take() {
            self.threads[pager_tid as usize].ipc_buf = msg;
            self.threads[pager_tid as usize].state = ThreadState::Ready;
            self.total_ipc_ops += 1;
        } else {
            if ep.waiting_sender.is_some() {
                ep.faulted_waiter = None;
                return Err(SchedError::EndpointBusy);
            }
            self.threads[fault_tid as usize].ipc_buf = msg;
            ep.waiting_sender = Some(fault_tid);
        }

        self.schedule_next();
        Ok(ep_id)
    }

    pub fn yield_current(&mut self) -> Option<u16> {
        self.schedule_next()
    }

    pub fn exit_current(&mut self, code: i64) -> Option<u16> {
        if let Some(cur) = self.current {
            self.threads[cur as usize].state = ThreadState::Exited(code);
        }
        self.schedule_next()
    }

    /// 同步會合傳送：接收方已在等候則即時零拷貝交接並喚醒；否則阻塞並讓出 CPU
    pub fn ipc_send(&mut self, ep_id: u16, msg: IpcMessage) -> Result<IpcSendOutcome, SchedError> {
        let sender_tid = self.current.ok_or(SchedError::NoCurrentThread)?;
        let ep = self
            .endpoints
            .get_mut(ep_id as usize)
            .filter(|e| e.active)
            .ok_or(SchedError::InvalidEndpoint)?;

        if let Some(fault_tid) = ep.faulted_waiter.take() {
            if ep.waiting_sender == Some(fault_tid) {
                ep.waiting_sender = None;
            }
            if msg.regs[0] == 0 {
                self.threads[fault_tid as usize].state = ThreadState::Ready;
            } else {
                self.threads[fault_tid as usize].state = ThreadState::Exited(msg.regs[0] as i64);
            }
            self.total_ipc_ops += 1;
            return Ok(IpcSendOutcome::Delivered {
                receiver_tid: fault_tid,
            });
        }

        if let Some(recv_tid) = ep.waiting_receiver.take() {
            self.threads[recv_tid as usize].ipc_buf = msg;
            self.threads[recv_tid as usize].state = ThreadState::Ready;
            self.total_ipc_ops += 1;
            Ok(IpcSendOutcome::Delivered {
                receiver_tid: recv_tid,
            })
        } else {
            if ep.waiting_sender.is_some() {
                return Err(SchedError::EndpointBusy);
            }
            self.threads[sender_tid as usize].ipc_buf = msg;
            self.threads[sender_tid as usize].state = ThreadState::BlockedIpcSend(ep_id);
            ep.waiting_sender = Some(sender_tid);
            self.schedule_next();
            Ok(IpcSendOutcome::Blocked)
        }
    }

    /// 同步會合接收：傳送方已在等候則即時取走訊息並喚醒對方；否則阻塞並讓出 CPU
    pub fn ipc_recv(&mut self, ep_id: u16) -> Result<IpcRecvOutcome, SchedError> {
        let recv_tid = self.current.ok_or(SchedError::NoCurrentThread)?;
        let ep = self
            .endpoints
            .get_mut(ep_id as usize)
            .filter(|e| e.active)
            .ok_or(SchedError::InvalidEndpoint)?;

        if let Some(sender_tid) = ep.waiting_sender.take() {
            let msg = self.threads[sender_tid as usize].ipc_buf;
            self.threads[recv_tid as usize].ipc_buf = msg;
            if matches!(
                self.threads[sender_tid as usize].state,
                ThreadState::BlockedIpcSend(_)
            ) {
                self.threads[sender_tid as usize].state = ThreadState::Ready;
            }
            self.total_ipc_ops += 1;
            Ok(IpcRecvOutcome::Received { sender_tid, msg })
        } else {
            if ep.waiting_receiver.is_some() {
                return Err(SchedError::EndpointBusy);
            }
            self.threads[recv_tid as usize].state = ThreadState::BlockedIpcRecv(ep_id);
            ep.waiting_receiver = Some(recv_tid);
            self.schedule_next();
            Ok(IpcRecvOutcome::Blocked)
        }
    }
}

// ============================================================================
// 真實硬體計時器中斷驅動搶佔排程（100% 零 unsafe，由 kernel_hal::sync::SpinLock 保護）
// ============================================================================
use crate::vmm::{FrameAllocator, MapPerms, PageTableWalker, PAGE_4K};
use core::sync::atomic::Ordering;
use kernel_hal::sync::PortableAtomicU64;
use kernel_hal::sync::SpinLock;
use kernel_hal::ArchHal;

#[inline]
const fn timer_mmio_vaddr_base(mode: kernel_hal::ArchMmuMode) -> u64 {
    kernel_hal::ArchVmarProfile::for_mmu_mode(mode).kernel_timer_mmio_base
}

static LIVE_USER_PREEMPT_ARMED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// 階段 15C-2：確保硬體計時器高半部 MMIO 已映射，並啟用 User-Mode 單次時間片硬體搶佔（Ring-0 維持屏蔽防重入）
pub fn ensure_live_user_preemption_armed<H: ArchHal, A: FrameAllocator>(
    alloc: &mut A,
    hz: u32,
) {
    if H::user_code_arch_id() == 0 {
        H::set_user_preempt_enabled(true);
        return;
    }
    if LIVE_USER_PREEMPT_ARMED.load(Ordering::Acquire) {
        H::set_user_preempt_enabled(true);
        return;
    }
    let spec = H::timer_mmio_spec();
    let kernel_root = H::current_kernel_pt_root();
    let mode = H::mmu_mode();
    let mut mapped_vaddrs = [0u64; 4];

    if spec.count > 0 && kernel_root != 0 {
        let mmio_perms = MapPerms::READ
            .union(MapPerms::WRITE)
            .union(MapPerms::DEVICE_MMIO);
        for i in 0..spec.count.min(4) {
            let va = timer_mmio_vaddr_base(mode) + (i as u64) * PAGE_4K;
            if PageTableWalker::translate::<H>(kernel_root, mode, va).is_err() {
                let _ = PageTableWalker::map_4k::<H, A>(
                    kernel_root,
                    mode,
                    va,
                    spec.phys_addrs[i],
                    mmio_perms,
                    alloc,
                );
            }
            mapped_vaddrs[i] = va;
        }
    }
    let _ = H::timer_init(&mapped_vaddrs[..spec.count.min(4)], hz);
    H::disable_irq();
    H::set_user_preempt_enabled(true);
    LIVE_USER_PREEMPT_ARMED.store(true, Ordering::Release);
}


static PREEMPT_SCHED: SpinLock<Scheduler> = SpinLock::new(Scheduler::new());
static HW_TIMER_TICKS: PortableAtomicU64 = PortableAtomicU64::new(0);
static HW_TIMER_PREEMPTS: PortableAtomicU64 = PortableAtomicU64::new(0);

/// 由三大架構硬體計時器中斷直接呼叫之核心排程滴答處理器
fn kernel_timer_irq_handler() {
    HW_TIMER_TICKS.fetch_add(1, Ordering::Relaxed);
    if let Some(mut sched) = PREEMPT_SCHED.try_lock() {
        if sched.on_timer_tick() {
            HW_TIMER_PREEMPTS.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[derive(Copy, Clone, Debug)]
pub struct TimerPreemptReport {
    pub passed: bool,
    pub backend: &'static str,
    pub ticks: u64,
    pub preempts: u64,
    pub switches: u64,
    pub t0_ticks: u64,
    pub t1_ticks: u64,
    pub t2_ticks: u64,
    pub final_tid: u16,
    pub wfi_loops: u64,
    pub elapsed_ms: u64,
    pub last_irq: u32,
    pub dbg: [u64; 6],
}

/// 映射硬體計時器 MMIO、啟動 100Hz 中斷並驗證真實跨執行緒搶佔輪替 (T0 -> T1 -> T2)
#[inline(never)]
pub fn run_timer_preempt_boot_test<H: ArchHal, A: FrameAllocator>(
    alloc: &mut A,
) -> Result<TimerPreemptReport, &'static str> {
    let spec = H::timer_mmio_spec();
    let kernel_root = H::current_kernel_pt_root();
    let mode = H::mmu_mode();
    let mut mapped_vaddrs = [0u64; 4];

    if spec.count > 0 && kernel_root != 0 {
        let mmio_perms = MapPerms::READ
            .union(MapPerms::WRITE)
            .union(MapPerms::DEVICE_MMIO);
        for i in 0..spec.count.min(4) {
            let va = timer_mmio_vaddr_base(mode) + (i as u64) * PAGE_4K;
            PageTableWalker::map_4k::<H, A>(
                kernel_root,
                mode,
                va,
                spec.phys_addrs[i],
                mmio_perms,
                alloc,
            )
            .map_err(|_| "map timer mmio failed")?;
            mapped_vaddrs[i] = va;
        }
    }

    HW_TIMER_TICKS.store(0, Ordering::Release);
    HW_TIMER_PREEMPTS.store(0, Ordering::Release);

    let (t0, t1, t2) = {
        let mut sched = PREEMPT_SCHED.lock();
        sched.reset();
        let a = sched
            .spawn(0, 5, PersonalityKind::LinuxElf, ThreadArchState::empty())
            .map_err(|_| "spawn t0")?;
        let b = sched
            .spawn(1, 5, PersonalityKind::WindowsPe, ThreadArchState::empty())
            .map_err(|_| "spawn t1")?;
        let c = sched
            .spawn(2, 5, PersonalityKind::Retro6502, ThreadArchState::empty())
            .map_err(|_| "spawn t2")?;
        if sched.schedule_next() != Some(a) {
            return Err("initial schedule failed");
        }
        (a, b, c)
    };

    H::register_timer_hook(kernel_timer_irq_handler);
    H::timer_init(&mapped_vaddrs[..spec.count.min(4)], 100)
        .map_err(|_| "hal timer_init failed")?;
    H::enable_irq();

    // 優先使用真實硬體單調時鐘作為 500 ms 超時上限，避免 Apple Silicon HVF 虛假 WFI 喚醒衝爆迴圈次數
    let freq = H::monotonic_freq_hz();
    let start_cnt = if freq > 0 { H::monotonic_ticks() } else { 0 };
    let deadline_ticks = freq / 2; // 500 ms
    let mut wfi_loops = 0u64;
    let max_loops = if freq > 0 { 5_000_000u64 } else { 500_000u64 };

    while HW_TIMER_PREEMPTS.load(Ordering::Acquire) < 2 && wfi_loops < max_loops {
        if freq > 0 && H::monotonic_ticks().wrapping_sub(start_cnt) >= deadline_ticks {
            break;
        }
        H::wait_for_interrupt();
        wfi_loops += 1;
    }

    let elapsed_ms = if freq > 0 {
        H::monotonic_ticks()
            .wrapping_sub(start_cnt)
            .saturating_mul(1000)
            / freq
    } else {
        0
    };

    let dbg = H::timer_debug_snapshot();
    H::timer_stop();
    H::disable_irq();

    let ticks = HW_TIMER_TICKS.load(Ordering::Acquire);
    let preempts = HW_TIMER_PREEMPTS.load(Ordering::Acquire);

    let sched = PREEMPT_SCHED.lock();
    let t0_ticks = sched.thread(t0).map(|t| t.ticks_executed).unwrap_or(0);
    let t1_ticks = sched.thread(t1).map(|t| t.ticks_executed).unwrap_or(0);
    let t2_ticks = sched.thread(t2).map(|t| t.ticks_executed).unwrap_or(0);
    let final_tid = sched.current_tid().unwrap_or(u16::MAX);
    let switches = sched.total_switches();

    let passed = preempts >= 2 && ticks >= 8 && t0_ticks >= 4 && t1_ticks >= 4 && final_tid == t2;

    Ok(TimerPreemptReport {
        passed,
        backend: H::timer_backend_name(),
        ticks,
        preempts,
        switches,
        t0_ticks,
        t1_ticks,
        t2_ticks,
        final_tid,
        wfi_loops,
        elapsed_ms,
        last_irq: H::last_timer_irq_id(),
        dbg,
    })
}

#[cfg(test)]
mod timer_tests {
    use super::*;
    use kernel_hal::{MockHal, PhysAddr};

    struct DummyAlloc(PhysAddr);
    impl FrameAllocator for DummyAlloc {
        fn alloc_frame_4k(&mut self) -> Option<PhysAddr> {
            let p = self.0;
            self.0 += PAGE_4K;
            Some(p)
        }
        fn free_frame_4k(&mut self, _paddr: PhysAddr) {}
    }

    #[test]
    fn verify_hardware_timer_irq_driven_preemption_rotation() {
        let mut alloc = DummyAlloc(0x0060_0000);
        let rep = run_timer_preempt_boot_test::<MockHal, _>(&mut alloc)
            .expect("Timer preemption test failed");
        assert!(rep.passed);
        assert_eq!(rep.backend, "MockTimer");
        assert!(rep.ticks >= 8);
        assert!(rep.preempts >= 2);
        assert!(rep.switches >= 3);
        assert_eq!(rep.t0_ticks, 4);
        assert_eq!(rep.t1_ticks, 4);
        assert_eq!(rep.final_tid, 2);
    }
}
