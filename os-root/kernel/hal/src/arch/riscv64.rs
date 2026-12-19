// kernel/hal/src/arch/riscv64.rs
// riscv64 硬體抽象層（自 kernel/hal/src/lib.rs 統一模組化整理）

#[allow(unused_imports)]
use abi::{
    CapPtr, PageGranularityMask, TeeInvocation, TeeProviderId, ThreadArchConfig, TrapEvent,
    TrapReason,
};
#[allow(unused_imports)]
use crate::traits::*;
#[allow(unused_imports)]
use crate::{fb_console, phys_window, sync, GLOBAL_SYSCALL_HOOK, register_global_syscall_hook, dispatch_user_syscall, USER_PREEMPT_ACTIVE, GLOBAL_TIMER_HOOK, register_global_timer_hook, dispatch_timer_irq, dispatch_core_trap};

// ============================================================================
// 3. RISC-V 64 架構實作（已通過驗證）
// ============================================================================
#[cfg(target_arch = "riscv64")]
static RISCV_TIMER_INTERVAL: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
#[cfg(target_arch = "riscv64")]
static RISCV_TIMER_ACTIVE: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

#[cfg(target_arch = "riscv64")]
pub struct Riscv64Hal;

#[cfg(all(target_arch = "riscv64", target_os = "none"))]
impl Riscv64Hal {
    #[inline]
    fn rdtime() -> u64 {
        let t: u64;
        unsafe {
            core::arch::asm!("csrr {}, time", out(reg) t, options(nomem, nostack));
        }
        t
    }

    #[inline]
    fn sbi_set_timer(stime: u64) {
        let err: isize;
        unsafe {
            core::arch::asm!(
                "ecall",
                inout("a0") stime as usize => err,
                in("a6") 0usize,
                in("a7") 0x54494D45usize, // SBI TIME extension
                options(nomem, nostack)
            );
            if err != 0 {
                core::arch::asm!(
                    "ecall",
                    inout("a0") stime as usize => _,
                    in("a7") 0x00usize, // Legacy SBI set_timer fallback
                    options(nomem, nostack)
                );
            }
        }
    }

    #[inline]
    #[allow(dead_code)]
    pub(crate) fn arm_user_quantum() {
        #[cfg(target_os = "none")]
        {
            let interval = RISCV_TIMER_INTERVAL
                .load(core::sync::atomic::Ordering::Acquire)
                .max(10_000);
            Self::sbi_set_timer(Self::rdtime().wrapping_add(interval));
            unsafe {
                core::arch::asm!("csrs sie, {}", in(reg) (1usize << 5), options(nomem, nostack));
            }
        }
    }

    #[inline]
    #[allow(dead_code)]
    pub(crate) fn disarm_user_quantum() {
        #[cfg(target_os = "none")]
        {
            Self::sbi_set_timer(u64::MAX);
        }
    }

    pub(crate) fn handle_timer_irq() {
        if RISCV_TIMER_ACTIVE.load(core::sync::atomic::Ordering::Acquire) {
            let interval = RISCV_TIMER_INTERVAL.load(core::sync::atomic::Ordering::Acquire);
            Self::sbi_set_timer(Self::rdtime().wrapping_add(interval));
        } else {
            Self::sbi_set_timer(u64::MAX);
        }
        dispatch_timer_irq();
    }
}

#[cfg(all(target_arch = "riscv64", target_os = "none"))]
mod riscv64_traps {
    use super::{dispatch_core_trap, ArchHal, TrapEvent};
    use abi::{FaultAccessKind, TrapReason};

    #[repr(C)]
    pub struct RiscvTrapFrame {
        pub x: [u64; 32],
        pub sepc: u64,
        pub sstatus: u64,
        pub scause: u64,
        pub stval: u64,
    }

    fn read_scause() -> u64 {
        let v: u64;
        unsafe { core::arch::asm!("csrr {}, scause", out(reg) v, options(nomem, nostack)); }
        v
    }

    fn read_stval() -> u64 {
        let v: u64;
        unsafe { core::arch::asm!("csrr {}, stval", out(reg) v, options(nomem, nostack)); }
        v
    }

    #[unsafe(no_mangle)]
    extern "C" fn rust_riscv64_trap_dispatch(frame: &mut RiscvTrapFrame) {
        let scause = read_scause();
        let stval = read_stval();
        frame.scause = scause;
        frame.stval = stval;

        let is_interrupt = (scause >> 63) != 0;
        let code = scause & !(1u64 << 63);

        let from_user_irq = (frame.sstatus & (1 << 8)) == 0;
        if is_interrupt {
            if code == 5 {
                super::Riscv64Hal::handle_timer_irq();
                if from_user_irq
                    && super::USER_PREEMPT_ACTIVE.load(core::sync::atomic::Ordering::Acquire)
                {
                    super::Riscv64Hal::disarm_user_quantum();
                    save_rv64_user_ctx(frame);
                    user_abort_or_exit(super::UserRunOutcome::Preempted);
                }
            }
            return;
        }

        let (reason, access, fault_vaddr) = match code {
            3 => (TrapReason::Breakpoint, FaultAccessKind::Execute, frame.sepc),
            2 => (TrapReason::IllegalInstruction, FaultAccessKind::Execute, frame.sepc),
            4 => (TrapReason::MisalignedAccess, FaultAccessKind::Read, stval),
            6 => (TrapReason::MisalignedAccess, FaultAccessKind::Write, stval),
            12 => (TrapReason::PageFault, FaultAccessKind::Execute, stval),
            13 => (TrapReason::PageFault, FaultAccessKind::Read, stval),
            15 => (TrapReason::PageFault, FaultAccessKind::Write, stval),
            8 | 9 => (TrapReason::GuestSyscall, FaultAccessKind::Unknown, 0),
            _ => (TrapReason::OtherFault, FaultAccessKind::Unknown, stval),
        };

        let from_user = (frame.sstatus & (1 << 8)) == 0;

        if from_user && matches!(reason, TrapReason::GuestSyscall) {
            let args = [
                frame.x[10], frame.x[11], frame.x[12],
                frame.x[13], frame.x[14], frame.x[15],
            ];
            match super::dispatch_user_syscall(frame.x[17], args) {
                super::UserSyscallAction::Resume(ret) => {
                    frame.x[10] = ret as u64;
                    frame.sepc = frame.sepc.wrapping_add(4);
                    return;
                }
                super::UserSyscallAction::Yielded(ret) => {
                    frame.x[10] = ret as u64;
                    frame.sepc = frame.sepc.wrapping_add(4);
                    save_rv64_user_ctx(frame);
                    user_abort_or_exit(super::UserRunOutcome::Yielded);
                }
                super::UserSyscallAction::Exit(code) => {
                    frame.x[10] = 0;
                    frame.sepc = frame.sepc.wrapping_add(4);
                    save_rv64_user_ctx(frame);
                    user_abort_or_exit(super::UserRunOutcome::Exited(code));
                }
            }
        }

        let insn_len: u8 = match reason {
            TrapReason::GuestSyscall => 4,
            TrapReason::Breakpoint if !from_user => unsafe {
                let first_half =
                    core::ptr::with_exposed_provenance::<u16>(frame.sepc as usize).read_volatile();
                if (first_half & 0b11) != 0b11 { 2 } else { 4 }
            },
            TrapReason::Breakpoint => 2,
            _ => 0,
        };

        let mut event = TrapEvent {
            reason,
            access,
            arch_code: scause,
            instruction_ptr: frame.sepc,
            fault_vaddr,
            instruction_len: insn_len,
        };

        if dispatch_core_trap(&mut event) {
            frame.sepc = event.instruction_ptr;
            return;
        }

        if from_user {
            save_rv64_user_ctx(frame);
            user_abort_or_exit(super::UserRunOutcome::Faulted {
                reason: event.reason,
                access: event.access,
                fault_vaddr: event.fault_vaddr,
                ip: frame.sepc,
            });
        }

        loop {
            super::Riscv64Hal::wait_for_interrupt();
        }
    }

    #[unsafe(no_mangle)]
    static mut RISCV_KERNEL_GP: u64 = 0;

    const USER_TRAP_STACK_SIZE: usize = 8192;
    #[repr(C, align(16))]
    struct AlignedTrapStack([u8; USER_TRAP_STACK_SIZE]);
    static mut RV64_USER_TRAP_STACK: AlignedTrapStack = AlignedTrapStack([0; USER_TRAP_STACK_SIZE]);
    static RV64_SAVED_KERNEL_SP: core::sync::atomic::AtomicU64 =
        core::sync::atomic::AtomicU64::new(0);
    static RV64_SAVED_KERNEL_SATP: core::sync::atomic::AtomicU64 =
        core::sync::atomic::AtomicU64::new(0);
    static RV64_USER_OUTCOME: super::sync::SpinLock<super::UserRunOutcome> =
        super::sync::SpinLock::new(super::UserRunOutcome::Exited(0));
    static RV64_ACTIVE_USER_CTX: super::sync::SpinLock<super::UserContext> =
        super::sync::SpinLock::new(super::UserContext::empty());

    fn save_rv64_user_ctx(frame: &RiscvTrapFrame) {
        let mut ctx = RV64_ACTIVE_USER_CTX.lock();
        ctx.pc = frame.sepc;
        ctx.sp = frame.x[2];
        ctx.flags = frame.sstatus;
        ctx.gpr = frame.x;
    }

    core::arch::global_asm!(
        ".section .text",
        ".balign 4",
        ".global riscv64_stvec_entry",
        "riscv64_stvec_entry:",
        "    csrrw sp, sscratch, sp",
        "    bnez sp, 1f",
        "    csrr sp, sscratch",
        "1:",
        "    addi sp, sp, -288",
        "    sd zero, 0(sp)",
        "    sd x1,  8(sp)",
        "    csrr x1, sscratch",
        "    sd x1,  16(sp)",
        "    csrw sscratch, zero",
        "    sd x3,  24(sp)",
        "    .option push",
        "    .option norelax",
        "    la x1, RISCV_KERNEL_GP",
        "    ld x3, 0(x1)",
        "    .option pop",
        "    sd x4,  32(sp)",
        "    sd x5,  40(sp)",
        "    sd x6,  48(sp)",
        "    sd x7,  56(sp)",
        "    sd x8,  64(sp)",
        "    sd x9,  72(sp)",
        "    sd x10, 80(sp)",
        "    sd x11, 88(sp)",
        "    sd x12, 96(sp)",
        "    sd x13, 104(sp)",
        "    sd x14, 112(sp)",
        "    sd x15, 120(sp)",
        "    sd x16, 128(sp)",
        "    sd x17, 136(sp)",
        "    sd x18, 144(sp)",
        "    sd x19, 152(sp)",
        "    sd x20, 160(sp)",
        "    sd x21, 168(sp)",
        "    sd x22, 176(sp)",
        "    sd x23, 184(sp)",
        "    sd x24, 192(sp)",
        "    sd x25, 200(sp)",
        "    sd x26, 208(sp)",
        "    sd x27, 216(sp)",
        "    sd x28, 224(sp)",
        "    sd x29, 232(sp)",
        "    sd x30, 240(sp)",
        "    sd x31, 248(sp)",
        "    csrr t0, sepc",
        "    csrr t1, sstatus",
        "    sd t0, 256(sp)",
        "    sd t1, 264(sp)",
        "    mv a0, sp",
        "    call rust_riscv64_trap_dispatch",
        "    ld t0, 256(sp)",
        "    ld t1, 264(sp)",
        "    csrw sepc, t0",
        "    csrw sstatus, t1",
        "    andi t0, t1, 0x100",
        "    bnez t0, 2f",
        "    addi t0, sp, 288",
        "    csrw sscratch, t0",
        "2:",
        "    ld x1,  8(sp)",
        "    ld x3,  24(sp)",
        "    ld x4,  32(sp)",
        "    ld x5,  40(sp)",
        "    ld x6,  48(sp)",
        "    ld x7,  56(sp)",
        "    ld x8,  64(sp)",
        "    ld x9,  72(sp)",
        "    ld x10, 80(sp)",
        "    ld x11, 88(sp)",
        "    ld x12, 96(sp)",
        "    ld x13, 104(sp)",
        "    ld x14, 112(sp)",
        "    ld x15, 120(sp)",
        "    ld x16, 128(sp)",
        "    ld x17, 136(sp)",
        "    ld x18, 144(sp)",
        "    ld x19, 152(sp)",
        "    ld x20, 160(sp)",
        "    ld x21, 168(sp)",
        "    ld x22, 176(sp)",
        "    ld x23, 184(sp)",
        "    ld x24, 192(sp)",
        "    ld x25, 200(sp)",
        "    ld x26, 208(sp)",
        "    ld x27, 216(sp)",
        "    ld x28, 224(sp)",
        "    ld x29, 232(sp)",
        "    ld x30, 240(sp)",
        "    ld x31, 248(sp)",
        "    ld x2,  16(sp)",
        "    sret",
        ".balign 4",
        ".global riscv64_enter_user_ctx",
        "riscv64_enter_user_ctx:",
        "    addi sp, sp, -128",
        "    sd ra,  0(sp)",
        "    sd s0,  8(sp)",
        "    sd s1,  16(sp)",
        "    sd s2,  24(sp)",
        "    sd s3,  32(sp)",
        "    sd s4,  40(sp)",
        "    sd s5,  48(sp)",
        "    sd s6,  56(sp)",
        "    sd s7,  64(sp)",
        "    sd s8,  72(sp)",
        "    sd s9,  80(sp)",
        "    sd s10, 88(sp)",
        "    sd s11, 96(sp)",
        "    sd gp,  104(sp)",
        "    sd tp,  112(sp)",
        "    sd sp,  0(a1)",
        "    csrw sscratch, a2",
        "    csrw satp, a3",
        "    sfence.vma zero, zero",
        "    ld t0, 0(a0)",
        "    csrw sepc, t0",
        "    li t0, 0x40122",
        "    csrc sstatus, t0",
        "    csrs sstatus, a4",
        "    ld x1,  32(a0)",
        "    ld x2,  8(a0)",
        "    ld x3,  48(a0)",
        "    ld x4,  56(a0)",
        "    ld x5,  64(a0)",
        "    ld x6,  72(a0)",
        "    ld x7,  80(a0)",
        "    ld x8,  88(a0)",
        "    ld x9,  96(a0)",
        "    ld x11, 112(a0)",
        "    ld x12, 120(a0)",
        "    ld x13, 128(a0)",
        "    ld x14, 136(a0)",
        "    ld x15, 144(a0)",
        "    ld x16, 152(a0)",
        "    ld x17, 160(a0)",
        "    ld x18, 168(a0)",
        "    ld x19, 176(a0)",
        "    ld x20, 184(a0)",
        "    ld x21, 192(a0)",
        "    ld x22, 200(a0)",
        "    ld x23, 208(a0)",
        "    ld x24, 216(a0)",
        "    ld x25, 224(a0)",
        "    ld x26, 232(a0)",
        "    ld x27, 240(a0)",
        "    ld x28, 248(a0)",
        "    ld x29, 256(a0)",
        "    ld x30, 264(a0)",
        "    ld x31, 272(a0)",
        "    ld x10, 104(a0)",
        "    sret",
        ".balign 4",
        ".global riscv64_exit_user",
        "riscv64_exit_user:",
        "    csrw sscratch, zero",
        "    csrw satp, a1",
        "    sfence.vma zero, zero",
        "    mv sp, a0",
        "    ld ra,  0(sp)",
        "    ld s0,  8(sp)",
        "    ld s1,  16(sp)",
        "    ld s2,  24(sp)",
        "    ld s3,  32(sp)",
        "    ld s4,  40(sp)",
        "    ld s5,  48(sp)",
        "    ld s6,  56(sp)",
        "    ld s7,  64(sp)",
        "    ld s8,  72(sp)",
        "    ld s9,  80(sp)",
        "    ld s10, 88(sp)",
        "    ld s11, 96(sp)",
        "    ld gp,  104(sp)",
        "    ld tp,  112(sp)",
        "    addi sp, sp, 128",
        "    ret"
    );

    unsafe extern "C" {
        static riscv64_stvec_entry: u8;
        fn riscv64_enter_user_ctx(
            ctx_ptr: *const super::UserContext,
            saved_sp_slot: *mut u64,
            trap_stack_top: u64,
            user_satp: u64,
            extra_sstatus: u64,
        );
        fn riscv64_exit_user(saved_sp: u64, kernel_satp: u64) -> !;
    }

    fn user_abort_or_exit(outcome: super::UserRunOutcome) -> ! {
        *RV64_USER_OUTCOME.lock() = outcome;
        let saved_sp = RV64_SAVED_KERNEL_SP.load(core::sync::atomic::Ordering::Acquire);
        let k_satp = RV64_SAVED_KERNEL_SATP.load(core::sync::atomic::Ordering::Acquire);
        unsafe { riscv64_exit_user(saved_sp, k_satp) }
    }

    pub fn run_user_ctx(
        ctx: &mut super::UserContext,
        user_pt_root: super::PhysAddr,
    ) -> super::UserRunOutcome {
        let mut entry_snapshot = *ctx;
        entry_snapshot.gpr[2] = entry_snapshot.sp;
        *RV64_ACTIVE_USER_CTX.lock() = entry_snapshot;
        unsafe {
            let k_satp: u64;
            core::arch::asm!("csrr {}, satp", out(reg) k_satp, options(nomem, nostack));
            RV64_SAVED_KERNEL_SATP.store(k_satp, core::sync::atomic::Ordering::Release);
            let mode_asid = k_satp & 0xFFFF_F000_0000_0000;
            let user_satp = mode_asid | ((user_pt_root >> 12) & 0x0000_0FFF_FFFF_FFFF);
            let trap_top =
                core::ptr::addr_of!(RV64_USER_TRAP_STACK.0) as u64 + USER_TRAP_STACK_SIZE as u64;
            let preempt_on =
                super::USER_PREEMPT_ACTIVE.load(core::sync::atomic::Ordering::Acquire);
            let extra_sstatus: u64 = if preempt_on { 0x20 } else { 0 };
            if preempt_on {
                super::Riscv64Hal::arm_user_quantum();
            }
            riscv64_enter_user_ctx(
                &raw const entry_snapshot,
                RV64_SAVED_KERNEL_SP.as_ptr(),
                trap_top,
                user_satp,
                extra_sstatus,
            );
            if preempt_on {
                super::Riscv64Hal::disarm_user_quantum();
            }
        }
        *ctx = *RV64_ACTIVE_USER_CTX.lock();
        let res = *RV64_USER_OUTCOME.lock();
        res
    }

    pub fn init_stvec() {
        let addr = core::ptr::addr_of!(riscv64_stvec_entry) as u64;
        unsafe {
            let cur_gp: u64;
            core::arch::asm!("mv {}, gp", out(reg) cur_gp, options(nomem, nostack));
            RISCV_KERNEL_GP = cur_gp;
            core::arch::asm!(
                "csrw sscratch, zero",
                "csrw stvec, {addr}",
                addr = in(reg) addr,
                options(nostack)
            );
        }
    }
}

#[cfg(target_arch = "riscv64")]
impl ArchHal for Riscv64Hal {
    fn arch_name() -> &'static str { "riscv64" }
    fn early_init() {}

    fn debug_write_str(s: &str) {
        #[cfg(target_os = "none")]
        for &b in s.as_bytes() {
            unsafe {
                core::arch::asm!(
                    "ecall",
                    inout("a0") b as usize => _,
                    in("a7") 0x01usize,
                    options(nomem, nostack)
                );
            }
        }
        fb_console::write_str(s);
    }

    fn init_fb_console(fb: Option<FramebufferInfo>, hhdm_offset: usize) {
        fb_console::init(fb, hhdm_offset);
    }

    fn init_trap_handling() {
        #[cfg(target_os = "none")]
        riscv64_traps::init_stvec();
    }

    fn trigger_test_breakpoint() {
        #[cfg(target_os = "none")]
        unsafe {
            core::arch::asm!("ebreak", options(nostack, preserves_flags));
        }
    }

    fn advance_ip_past_trap(event: &mut TrapEvent) {
        event.instruction_ptr = event
            .instruction_ptr
            .saturating_add(event.instruction_len.max(2) as u64);
    }

    fn init_phys_access(strategy: PhysAccessStrategy) -> Result<(), HalError> {
        phys_window::init(strategy)
    }

    fn with_phys_frame_mut<R, F>(paddr: PhysAddr, page_shift: u8, f: F) -> Result<R, HalError>
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        phys_window::with_frame_mut(paddr, page_shift, f)
    }

    fn iommu_lockdown_early(handoff: &BootHandOff<'_>) -> Result<IommuStatus, HalError> {
        let _ = handoff.dtb_phys;
        Ok(IommuStatus::DeferredToBusScan)
    }

    fn supported_page_granularities() -> PageGranularityMask {
        PageGranularityMask::PAGE_4K
    }

    fn map_secret_page(_vaddr: CapPtr, _paddr: PhysAddr, page_shift: u8) -> Result<(), HalError> {
        if page_shift < 12 { return Err(HalError::InvalidAlignment); }
        Ok(())
    }

    fn unmap_and_zeroize_secret(
        _vaddr: CapPtr,
        paddr: PhysAddr,
        page_shift: u8,
    ) -> Result<(), HalError> {
        phys_window::zeroize_frame_volatile::<Self>(paddr, page_shift)
    }

    fn sync_icache_range(_start: CapPtr, _len: usize) {
        Self::sync_icache_all();
    }

    fn sync_icache_all() {
        #[cfg(target_os = "none")]
        unsafe { core::arch::asm!("fence.i", options(nostack)); }
    }

    fn apply_thread_arch_config(cfg: &ThreadArchConfig) -> Result<bool, HalError> {
        let _ = cfg;
        Ok(false)
    }

    fn scrub_crypto_registers() {}

    fn tee_invoke(req: &TeeInvocation) -> Result<u64, HalError> {
        match req.provider {
            TeeProviderId::RiscvSbiTee | TeeProviderId::CustomCryptoChip0 => Ok(0),
            _ => Err(HalError::UnsupportedFeature),
        }
    }

    fn current_kernel_pt_root() -> PhysAddr {
        #[cfg(target_os = "none")]
        {
            let satp: u64;
            unsafe {
                core::arch::asm!("csrr {}, satp", out(reg) satp, options(nomem, nostack));
            }
            (satp & 0x0000_0FFF_FFFF_FFFF) << 12
        }
        #[cfg(not(target_os = "none"))]
        { 0 }
    }

    fn mmu_mode() -> ArchMmuMode {
        #[cfg(target_os = "none")]
        {
            let satp: u64;
            unsafe {
                core::arch::asm!("csrr {}, satp", out(reg) satp, options(nomem, nostack));
            }
            let levels = match satp >> 60 {
                8 => 3,  // Sv39
                9 => 4,  // Sv48
                10 => 5, // Sv57
                _ => 3,
            };
            ArchMmuMode::Riscv64 { levels }
        }
        #[cfg(not(target_os = "none"))]
        { ArchMmuMode::Riscv64 { levels: 3 } }
    }

    fn tlb_flush_page(vaddr: u64) {
        #[cfg(target_os = "none")]
        unsafe {
            core::arch::asm!("sfence.vma {}, zero", in(reg) vaddr, options(nostack));
        }
        let _ = vaddr;
    }

    fn probe_alias_u64(vaddr_write: u64, vaddr_read: u64, pattern: u64) -> u64 {
        #[cfg(target_os = "none")]
        unsafe {
            let w = core::ptr::with_exposed_provenance_mut::<u64>(vaddr_write as usize);
            let r = core::ptr::with_exposed_provenance::<u64>(vaddr_read as usize);
            w.write_volatile(pattern);
            core::arch::asm!("fence rw, rw", options(nostack, preserves_flags));
            r.read_volatile()
        }
        #[cfg(not(target_os = "none"))]
        {
            let _ = (vaddr_write, vaddr_read);
            pattern
        }
    }

    fn timer_backend_name() -> &'static str {
        "SBI-TIME"
    }

    fn register_timer_hook(hook: fn()) {
        register_global_timer_hook(hook);
    }

    fn timer_init(_mmio_vaddrs: &[u64], hz: u32) -> Result<(), HalError> {
        #[cfg(target_os = "none")]
        {
            // QEMU virt timebase = 10 MHz
            let interval = (10_000_000u64 / hz.max(1) as u64).max(10_000);
            RISCV_TIMER_INTERVAL.store(interval, core::sync::atomic::Ordering::Release);
            RISCV_TIMER_ACTIVE.store(true, core::sync::atomic::Ordering::Release);
            Self::sbi_set_timer(Self::rdtime().wrapping_add(interval));
            unsafe {
                core::arch::asm!("csrs sie, {}", in(reg) (1usize << 5), options(nomem, nostack));
            }
        }
        let _ = hz;
        Ok(())
    }

    fn set_user_preempt_enabled(enabled: bool) {
        RISCV_TIMER_ACTIVE.store(false, core::sync::atomic::Ordering::Release);
        USER_PREEMPT_ACTIVE.store(enabled, core::sync::atomic::Ordering::Release);
        #[cfg(target_os = "none")]
        Self::disarm_user_quantum();
    }

    fn timer_stop() {
        RISCV_TIMER_ACTIVE.store(false, core::sync::atomic::Ordering::Release);
        #[cfg(target_os = "none")]
        {
            Self::disable_irq();
            Self::sbi_set_timer(u64::MAX);
        }
    }

    fn enable_irq() {
        #[cfg(target_os = "none")]
        unsafe {
            core::arch::asm!("csrs sie, {}", in(reg) (1usize << 5), options(nomem, nostack));
            core::arch::asm!("csrs sstatus, {}", in(reg) (1usize << 1), options(nomem, nostack));
        }
    }

    fn disable_irq() {
        #[cfg(target_os = "none")]
        unsafe {
            core::arch::asm!("csrc sstatus, {}", in(reg) (1usize << 1), options(nomem, nostack));
            core::arch::asm!("csrc sie, {}", in(reg) (1usize << 5), options(nomem, nostack));
        }
    }

    fn monotonic_ticks() -> u64 {
        #[cfg(target_os = "none")]
        { Self::rdtime() }
        #[cfg(not(target_os = "none"))]
        { 0 }
    }

    fn monotonic_freq_hz() -> u64 {
        #[cfg(target_os = "none")]
        { 10_000_000 }
        #[cfg(not(target_os = "none"))]
        { 0 }
    }

    fn user_code_arch_id() -> u8 { 3 }
    fn clone_kernel_upper_half_needed() -> bool { true }
    fn sync_user_code_frame(_paddr: PhysAddr) {
        #[cfg(target_os = "none")]
        unsafe {
            core::arch::asm!("fence rw, rw", "fence.i", options(nostack));
        }
    }
    fn register_syscall_hook(hook: fn(u64, [u64; 6]) -> UserSyscallAction) {
        register_global_syscall_hook(hook);
    }
    fn run_user_context(
        ctx: &mut UserContext,
        user_pt_root: PhysAddr,
    ) -> Result<UserRunOutcome, HalError> {
        #[cfg(target_os = "none")]
        {
            Ok(riscv64_traps::run_user_ctx(ctx, user_pt_root))
        }
        #[cfg(not(target_os = "none"))]
        {
            let _ = (ctx, user_pt_root);
            Err(HalError::UnsupportedFeature)
        }
    }

    fn wait_for_interrupt() {
        #[cfg(target_os = "none")]
        unsafe { core::arch::asm!("wfi", options(nomem, nostack)); }
    }
}
