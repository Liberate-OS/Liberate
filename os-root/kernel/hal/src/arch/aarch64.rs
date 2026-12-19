// kernel/hal/src/arch/aarch64.rs
// aarch64 硬體抽象層（自 kernel/hal/src/lib.rs 統一模組化整理）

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
// 2. AArch64 架構實作（修正 TrapFrame 堆疊對齊 + AT S1E1W 無異常 PL011 探測）
// ============================================================================
#[cfg(target_arch = "aarch64")]
#[allow(dead_code)]
static AARCH64_PL011_VADDR: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
#[cfg(target_arch = "aarch64")]
#[allow(dead_code)]
static AARCH64_GICC_VADDR: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
#[cfg(target_arch = "aarch64")]
#[allow(dead_code)]
static AARCH64_GICD_VADDR: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
#[cfg(target_arch = "aarch64")]
#[allow(dead_code)]
static AARCH64_GICR_SGI_VADDR: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
#[cfg(target_arch = "aarch64")]
static AARCH64_GIC_VERSION: core::sync::atomic::AtomicU8 =
    core::sync::atomic::AtomicU8::new(0);
#[cfg(target_arch = "aarch64")]
#[allow(dead_code)]
static AARCH64_TIMER_INTERVAL: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
#[cfg(target_arch = "aarch64")]
static AARCH64_TIMER_ACTIVE: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
#[cfg(target_arch = "aarch64")]
static AARCH64_LAST_IRQ_ID: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(0xFFFF);

#[cfg(target_arch = "aarch64")]
pub struct Aarch64Hal;

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
impl Aarch64Hal {
    /// 利用 ARMv8 硬體位址轉譯指令無異常檢查 vaddr 係咪喺頁表入面可寫
    #[inline]
    fn is_mapped_el1_write(vaddr: usize) -> bool {
        let par: u64;
        // SAFETY: AT S1E1W 只查詢 MMU 並寫入 PAR_EL1，唔會觸發 Data Abort
        unsafe {
            core::arch::asm!(
                "at s1e1w, {va}",
                "isb",
                "mrs {par}, par_el1",
                va = in(reg) vaddr,
                par = out(reg) par,
                options(nomem, nostack)
            );
        }
        (par & 1) == 0
    }

    fn try_write_pl011(s: &str) {
        let uart_base = AARCH64_PL011_VADDR.load(core::sync::atomic::Ordering::Acquire);
        if uart_base == 0 {
            return;
        }
        let dr_ptr = core::ptr::with_exposed_provenance_mut::<u32>(uart_base);
        let fr_ptr = core::ptr::with_exposed_provenance::<u32>(uart_base + 0x18);
        const UART_FR_TXFF: u32 = 1 << 5;
        for &b in s.as_bytes() {
            // SAFETY: 該虛擬頁已由 VMM 映射為 Device-nGnRnE 並經 AT S1E1W 驗證可寫
            unsafe {
                let mut guard = 0usize;
                while (fr_ptr.read_volatile() & UART_FR_TXFF) != 0 && guard < 2_000 {
                    guard += 1;
                }
                dr_ptr.write_volatile(b as u32);
                core::arch::asm!("dsb sy", options(nostack, preserves_flags));
            }
        }
    }

    #[inline]
    #[allow(dead_code)]
    pub(crate) fn arm_user_quantum() {
        #[cfg(target_os = "none")]
        unsafe {
            let interval = AARCH64_TIMER_INTERVAL
                .load(core::sync::atomic::Ordering::Acquire)
                .max(50_000);
            let now: u64;
            core::arch::asm!("mrs {}, cntvct_el0", out(reg) now, options(nomem, nostack));
            let next = now.wrapping_add(interval);
            core::arch::asm!(
                "msr cntv_cval_el0, {next}",
                "msr cntv_ctl_el0, {ctl}",
                "isb",
                next = in(reg) next,
                ctl = in(reg) 1u64,
                options(nostack)
            );
        }
    }

    #[inline]
    #[allow(dead_code)]
    pub(crate) fn disarm_user_quantum() {
        #[cfg(target_os = "none")]
        unsafe {
            core::arch::asm!(
                "msr cntv_ctl_el0, {ctl}",
                "isb",
                ctl = in(reg) 2u64,
                options(nostack)
            );
        }
    }

    pub(crate) fn handle_gic_irq() -> u32 {
        let ver = AARCH64_GIC_VERSION.load(core::sync::atomic::Ordering::Acquire);
        if ver == 2 {
            let gicc = AARCH64_GICC_VADDR.load(core::sync::atomic::Ordering::Acquire);
            if gicc == 0 {
                return 0xFFFF;
            }
            let iar = unsafe {
                core::ptr::with_exposed_provenance::<u32>(gicc + 0x00C).read_volatile()
            };
            let intid = iar & 0x3FF;
            AARCH64_LAST_IRQ_ID.store(intid, core::sync::atomic::Ordering::Release);
            if intid == 27 {
                if AARCH64_TIMER_ACTIVE.load(core::sync::atomic::Ordering::Acquire) {
                    let interval = AARCH64_TIMER_INTERVAL.load(core::sync::atomic::Ordering::Acquire);
                    unsafe {
                        let now: u64;
                        core::arch::asm!("mrs {}, cntvct_el0", out(reg) now, options(nomem, nostack));
                        let next = now.wrapping_add(interval);
                        core::arch::asm!(
                            "msr cntv_cval_el0, {next}",
                            "isb",
                            next = in(reg) next,
                            options(nostack)
                        );
                    }
                } else {
                    unsafe {
                        core::arch::asm!(
                            "msr cntv_ctl_el0, {ctl}",
                            "isb",
                            ctl = in(reg) 2u64,
                            options(nostack)
                        );
                    }
                }
                dispatch_timer_irq();
            }
            if intid < 1020 {
                unsafe {
                    core::ptr::with_exposed_provenance_mut::<u32>(gicc + 0x010).write_volatile(iar);
                    core::arch::asm!("dsb sy", options(nostack));
                }
            }
            intid
        } else if ver == 3 {
            let iar: u64;
            unsafe {
                core::arch::asm!(
                    "mrs {iar}, S3_0_C12_C12_0",
                    "dsb sy",
                    iar = out(reg) iar,
                    options(nostack)
                );
            }
            let intid = (iar & 0x00FF_FFFF) as u32;
            AARCH64_LAST_IRQ_ID.store(intid, core::sync::atomic::Ordering::Release);
            if intid == 27 {
                if AARCH64_TIMER_ACTIVE.load(core::sync::atomic::Ordering::Acquire) {
                    let interval = AARCH64_TIMER_INTERVAL.load(core::sync::atomic::Ordering::Acquire);
                    unsafe {
                        let now: u64;
                        core::arch::asm!("mrs {}, cntvct_el0", out(reg) now, options(nomem, nostack));
                        let next = now.wrapping_add(interval);
                        core::arch::asm!(
                            "msr cntv_cval_el0, {next}",
                            "isb",
                            next = in(reg) next,
                            options(nostack)
                        );
                    }
                } else {
                    unsafe {
                        core::arch::asm!(
                            "msr cntv_ctl_el0, {ctl}",
                            "isb",
                            ctl = in(reg) 2u64,
                            options(nostack)
                        );
                    }
                }
                dispatch_timer_irq();
            }
            if intid < 1020 {
                unsafe {
                    core::arch::asm!(
                        "msr S3_0_C12_C12_1, {iar}",
                        "isb",
                        iar = in(reg) iar,
                        options(nostack)
                    );
                }
            }
            intid
        } else {
            0xFFFF
        }
    }
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
mod aarch64_traps {
    use super::{dispatch_core_trap, ArchHal, TrapEvent};
    use abi::{FaultAccessKind, TrapReason};

    // 精確對應 aarch64_trap_entry 由 sp+0 向上嘅壓棧版面
    #[repr(C)]
    pub struct Aarch64TrapFrame {
        pub esr_el1: u64,  // sp + 0
        pub far_el1: u64,  // sp + 8
        pub spsr_el1: u64, // sp + 16
        pub _pad: u64,     // sp + 24
        pub lr: u64,       // sp + 32
        pub elr_el1: u64,  // sp + 40
        pub x: [u64; 30],  // sp + 48 .. sp + 288
    }

    fn read_esr_el1() -> u64 {
        let v: u64;
        unsafe { core::arch::asm!("mrs {}, esr_el1", out(reg) v, options(nomem, nostack)); }
        v
    }

    fn read_far_el1() -> u64 {
        let v: u64;
        unsafe { core::arch::asm!("mrs {}, far_el1", out(reg) v, options(nomem, nostack)); }
        v
    }

    fn write_hex_u64(v: u64) {
        let hex = b"0123456789abcdef";
        super::Aarch64Hal::try_write_pl011("0x");
        for i in (0..16).rev() {
            let b = [hex[((v >> (i * 4)) & 0xF) as usize]];
            if let Ok(s) = core::str::from_utf8(&b) {
                super::Aarch64Hal::try_write_pl011(s);
            }
        }
    }

    #[unsafe(no_mangle)]
    extern "C" fn rust_aarch64_trap_dispatch(frame: &mut Aarch64TrapFrame) {
        let esr = read_esr_el1();
        let far = read_far_el1();
        frame.esr_el1 = esr;
        frame.far_el1 = far;

        let ec = (esr >> 26) & 0x3F;
        let (reason, access, fault_vaddr) = match ec {
            0x3C => (TrapReason::Breakpoint, FaultAccessKind::Execute, frame.elr_el1),
            0x20 | 0x21 => (TrapReason::PageFault, FaultAccessKind::Execute, far),
            0x24 | 0x25 => {
                let acc = if (esr & (1 << 6)) != 0 {
                    FaultAccessKind::Write
                } else {
                    FaultAccessKind::Read
                };
                (TrapReason::PageFault, acc, far)
            }
            0x26 => (TrapReason::MisalignedAccess, FaultAccessKind::Unknown, far),
            0x15 | 0x11 => (TrapReason::GuestSyscall, FaultAccessKind::Unknown, 0),
            _ => (TrapReason::OtherFault, FaultAccessKind::Unknown, far),
        };

        let insn_len = if matches!(reason, TrapReason::GuestSyscall) { 0 } else { 4 };
        let mut event = TrapEvent {
            reason,
            access,
            arch_code: esr,
            instruction_ptr: frame.elr_el1,
            fault_vaddr,
            instruction_len: insn_len,
        };

        let from_user = (frame.spsr_el1 & 0xF) == 0;
        if from_user && matches!(reason, TrapReason::GuestSyscall) {
            let args = [
                frame.x[0], frame.x[1], frame.x[2],
                frame.x[3], frame.x[4], frame.x[5],
            ];
            match super::dispatch_user_syscall(frame.x[8], args) {
                super::UserSyscallAction::Resume(ret) => {
                    frame.x[0] = ret as u64;
                    return;
                }
                super::UserSyscallAction::Yielded(ret) => {
                    frame.x[0] = ret as u64;
                    save_arm64_user_ctx(frame);
                    user_abort_or_exit(super::UserRunOutcome::Yielded);
                }
                super::UserSyscallAction::Exit(code) => {
                    frame.x[0] = 0;
                    save_arm64_user_ctx(frame);
                    user_abort_or_exit(super::UserRunOutcome::Exited(code));
                }
            }
        }

        if dispatch_core_trap(&mut event) {
            frame.elr_el1 = event.instruction_ptr;
            return;
        }

        if from_user {
            save_arm64_user_ctx(frame);
            user_abort_or_exit(super::UserRunOutcome::Faulted {
                reason: event.reason,
                access: event.access,
                fault_vaddr: event.fault_vaddr,
                ip: frame.elr_el1,
            });
        }

        super::Aarch64Hal::try_write_pl011("\n[TRAP/aarch64] esr=");
        write_hex_u64(esr);
        super::Aarch64Hal::try_write_pl011(" elr=");
        write_hex_u64(frame.elr_el1);
        super::Aarch64Hal::try_write_pl011(" far=");
        write_hex_u64(far);
        super::Aarch64Hal::try_write_pl011("\n");

        loop {
            super::Aarch64Hal::wait_for_interrupt();
        }
    }

    core::arch::global_asm!(
        ".section .text",
        ".balign 2048",
        ".global aarch64_vbar_el1",
        "aarch64_vbar_el1:",
        // 1. Current EL with SP0 (Sync / IRQ / FIQ / SError)
        ".balign 128", "b aarch64_trap_entry",
        ".balign 128", "b aarch64_irq_entry",
        ".balign 128", "b aarch64_irq_entry",
        ".balign 128", "b aarch64_trap_entry",
        // 2. Current EL with SPx (Sync / IRQ / FIQ / SError)
        ".balign 128", "b aarch64_trap_entry",
        ".balign 128", "b aarch64_irq_entry",
        ".balign 128", "b aarch64_irq_entry",
        ".balign 128", "b aarch64_trap_entry",
        // 3. Lower EL using AArch64 (Sync / IRQ / FIQ / SError)
        ".balign 128", "b aarch64_trap_entry",
        ".balign 128", "b aarch64_irq_entry",
        ".balign 128", "b aarch64_irq_entry",
        ".balign 128", "b aarch64_trap_entry",
        // 4. Lower EL using AArch32 (Sync / IRQ / FIQ / SError)
        ".balign 128", "b aarch64_trap_entry",
        ".balign 128", "b aarch64_irq_entry",
        ".balign 128", "b aarch64_irq_entry",
        ".balign 128", "b aarch64_trap_entry",
        "aarch64_trap_entry:",
        "    stp x28, x29, [sp, #-16]!",
        "    stp x26, x27, [sp, #-16]!",
        "    stp x24, x25, [sp, #-16]!",
        "    stp x22, x23, [sp, #-16]!",
        "    stp x20, x21, [sp, #-16]!",
        "    stp x18, x19, [sp, #-16]!",
        "    stp x16, x17, [sp, #-16]!",
        "    stp x14, x15, [sp, #-16]!",
        "    stp x12, x13, [sp, #-16]!",
        "    stp x10, x11, [sp, #-16]!",
        "    stp x8,  x9,  [sp, #-16]!",
        "    stp x6,  x7,  [sp, #-16]!",
        "    stp x4,  x5,  [sp, #-16]!",
        "    stp x2,  x3,  [sp, #-16]!",
        "    stp x0,  x1,  [sp, #-16]!",
        "    mrs x9, elr_el1",
        "    mrs x10, spsr_el1",
        "    stp x30, x9,  [sp, #-16]!",
        "    stp x10, xzr, [sp, #-16]!",
        "    sub sp, sp, #16",
        "    mov x0, sp",
        "    bl rust_aarch64_trap_dispatch",
        "    add sp, sp, #16",
        "    ldp x10, x11, [sp], #16",
        "    ldp x30, x9,  [sp], #16",
        "    msr elr_el1, x9",
        "    msr spsr_el1, x10",
        "    ldp x0,  x1,  [sp], #16",
        "    ldp x2,  x3,  [sp], #16",
        "    ldp x4,  x5,  [sp], #16",
        "    ldp x6,  x7,  [sp], #16",
        "    ldp x8,  x9,  [sp], #16",
        "    ldp x10, x11, [sp], #16",
        "    ldp x12, x13, [sp], #16",
        "    ldp x14, x15, [sp], #16",
        "    ldp x16, x17, [sp], #16",
        "    ldp x18, x19, [sp], #16",
        "    ldp x20, x21, [sp], #16",
        "    ldp x22, x23, [sp], #16",
        "    ldp x24, x25, [sp], #16",
        "    ldp x26, x27, [sp], #16",
        "    ldp x28, x29, [sp], #16",
        "    eret",
        "aarch64_irq_entry:",
        "    stp x28, x29, [sp, #-16]!",
        "    stp x26, x27, [sp, #-16]!",
        "    stp x24, x25, [sp, #-16]!",
        "    stp x22, x23, [sp, #-16]!",
        "    stp x20, x21, [sp, #-16]!",
        "    stp x18, x19, [sp, #-16]!",
        "    stp x16, x17, [sp, #-16]!",
        "    stp x14, x15, [sp, #-16]!",
        "    stp x12, x13, [sp, #-16]!",
        "    stp x10, x11, [sp, #-16]!",
        "    stp x8,  x9,  [sp, #-16]!",
        "    stp x6,  x7,  [sp, #-16]!",
        "    stp x4,  x5,  [sp, #-16]!",
        "    stp x2,  x3,  [sp, #-16]!",
        "    stp x0,  x1,  [sp, #-16]!",
        "    mrs x9, elr_el1",
        "    mrs x10, spsr_el1",
        "    stp x30, x9,  [sp, #-16]!",
        "    stp x10, xzr, [sp, #-16]!",
        "    sub sp, sp, #16",
        "    mov x0, sp",
        "    bl rust_aarch64_irq_dispatch",
        "    add sp, sp, #16",
        "    ldp x10, x11, [sp], #16",
        "    ldp x30, x9,  [sp], #16",
        "    msr elr_el1, x9",
        "    msr spsr_el1, x10",
        "    ldp x0,  x1,  [sp], #16",
        "    ldp x2,  x3,  [sp], #16",
        "    ldp x4,  x5,  [sp], #16",
        "    ldp x6,  x7,  [sp], #16",
        "    ldp x8,  x9,  [sp], #16",
        "    ldp x10, x11, [sp], #16",
        "    ldp x12, x13, [sp], #16",
        "    ldp x14, x15, [sp], #16",
        "    ldp x16, x17, [sp], #16",
        "    ldp x18, x19, [sp], #16",
        "    ldp x20, x21, [sp], #16",
        "    ldp x22, x23, [sp], #16",
        "    ldp x24, x25, [sp], #16",
        "    ldp x26, x27, [sp], #16",
        "    ldp x28, x29, [sp], #16",
        "    eret"
    );

    #[unsafe(no_mangle)]
    extern "C" fn rust_aarch64_irq_dispatch(frame: &mut Aarch64TrapFrame) {
        let intid = super::Aarch64Hal::handle_gic_irq();
        let from_user = (frame.spsr_el1 & 0xF) == 0;
        if from_user
            && intid == 27
            && super::USER_PREEMPT_ACTIVE.load(core::sync::atomic::Ordering::Acquire)
        {
            super::Aarch64Hal::disarm_user_quantum();
            save_arm64_user_ctx(frame);
            user_abort_or_exit(super::UserRunOutcome::Preempted);
        }
    }

    unsafe extern "C" {
        static aarch64_vbar_el1: u8;
    }

    pub fn init_vbar_el1() {
        let vbar = core::ptr::addr_of!(aarch64_vbar_el1) as u64;
        unsafe {
            core::arch::asm!(
                "msr daifset, #0x7",
                "mrs {tmp}, spsel",
                "cbnz {tmp}, 2f",
                "mov {tmp}, sp",
                "msr spsel, #1",
                "mov sp, {tmp}",
                "2:",
                "msr vbar_el1, {vbar}",
                "isb",
                vbar = in(reg) vbar,
                tmp = out(reg) _,
                options(nostack)
            );
        }
    }

    static ARM64_SAVED_KERNEL_SP: core::sync::atomic::AtomicU64 =
        core::sync::atomic::AtomicU64::new(0);
    static ARM64_SAVED_TTBR0: core::sync::atomic::AtomicU64 =
        core::sync::atomic::AtomicU64::new(0);
    static ARM64_SAVED_TCR: core::sync::atomic::AtomicU64 =
        core::sync::atomic::AtomicU64::new(0);
    static ARM64_SAVED_DAIF: core::sync::atomic::AtomicU64 =
        core::sync::atomic::AtomicU64::new(0);
    static ARM64_USER_OUTCOME: super::sync::SpinLock<super::UserRunOutcome> =
        super::sync::SpinLock::new(super::UserRunOutcome::Exited(0));
    static ARM64_ACTIVE_USER_CTX: super::sync::SpinLock<super::UserContext> =
        super::sync::SpinLock::new(super::UserContext::empty());

    fn save_arm64_user_ctx(frame: &Aarch64TrapFrame) {
        let user_sp: u64;
        unsafe {
            core::arch::asm!("mrs {}, sp_el0", out(reg) user_sp, options(nomem, nostack));
        }
        let mut ctx = ARM64_ACTIVE_USER_CTX.lock();
        ctx.pc = frame.elr_el1;
        ctx.sp = user_sp;
        ctx.flags = frame.spsr_el1;
        ctx.gpr[..30].copy_from_slice(&frame.x[..30]);
        ctx.gpr[30] = frame.lr;
    }

    core::arch::global_asm!(
        ".section .text",
        ".balign 16",
        ".global aarch64_enter_user_ctx",
        "aarch64_enter_user_ctx:",
        "    stp x29, x30, [sp, #-16]!",
        "    stp x27, x28, [sp, #-16]!",
        "    stp x25, x26, [sp, #-16]!",
        "    stp x23, x24, [sp, #-16]!",
        "    stp x21, x22, [sp, #-16]!",
        "    stp x19, x20, [sp, #-16]!",
        "    mov x9, sp",
        "    str x9, [x1]",
        "    ldr x9, [x0]",
        "    msr elr_el1, x9",
        "    ldr x9, [x0, #8]",
        "    msr sp_el0, x9",
        "    ldr x9, [x0, #16]",
        "    and x9, x9, #0xf0000000",
        "    orr x9, x9, x2",
        "    msr spsr_el1, x9",
        "    ldp x2,  x3,  [x0, #40]",
        "    ldp x4,  x5,  [x0, #56]",
        "    ldp x6,  x7,  [x0, #72]",
        "    ldp x8,  x9,  [x0, #88]",
        "    ldp x10, x11, [x0, #104]",
        "    ldp x12, x13, [x0, #120]",
        "    ldp x14, x15, [x0, #136]",
        "    ldp x16, x17, [x0, #152]",
        "    ldp x18, x19, [x0, #168]",
        "    ldp x20, x21, [x0, #184]",
        "    ldp x22, x23, [x0, #200]",
        "    ldp x24, x25, [x0, #216]",
        "    ldp x26, x27, [x0, #232]",
        "    ldp x28, x29, [x0, #248]",
        "    ldr x30,      [x0, #264]",
        "    ldr x1,       [x0, #32]",
        "    ldr x0,       [x0, #24]",
        "    isb",
        "    eret",
        ".balign 16",
        ".global aarch64_exit_user",
        "aarch64_exit_user:",
        "    mov sp, x0",
        "    ldp x19, x20, [sp], #16",
        "    ldp x21, x22, [sp], #16",
        "    ldp x23, x24, [sp], #16",
        "    ldp x25, x26, [sp], #16",
        "    ldp x27, x28, [sp], #16",
        "    ldp x29, x30, [sp], #16",
        "    ret"
    );

    unsafe extern "C" {
        fn aarch64_enter_user_ctx(ctx_ptr: *const super::UserContext, saved_sp_slot: *mut u64, spsr_daif_mask: u64);
        fn aarch64_exit_user(saved_sp: u64) -> !;
    }

    fn user_abort_or_exit(outcome: super::UserRunOutcome) -> ! {
        *ARM64_USER_OUTCOME.lock() = outcome;
        let saved_sp = ARM64_SAVED_KERNEL_SP.load(core::sync::atomic::Ordering::Acquire);
        let old_ttbr0 = ARM64_SAVED_TTBR0.load(core::sync::atomic::Ordering::Acquire);
        let old_tcr = ARM64_SAVED_TCR.load(core::sync::atomic::Ordering::Acquire);
        let old_daif = ARM64_SAVED_DAIF.load(core::sync::atomic::Ordering::Acquire);
        unsafe {
            core::arch::asm!(
                "msr ttbr0_el1, {ttbr0}",
                "msr tcr_el1, {tcr}",
                "dsb ish",
                "tlbi vmalle1is",
                "dsb ish",
                "isb",
                "msr daif, {daif}",
                ttbr0 = in(reg) old_ttbr0,
                tcr = in(reg) old_tcr,
                daif = in(reg) old_daif,
                options(nostack)
            );
            aarch64_exit_user(saved_sp)
        }
    }

    pub fn run_user_ctx(
        ctx: &mut super::UserContext,
        user_pt_root: super::PhysAddr,
    ) -> super::UserRunOutcome {
        let entry_snapshot = *ctx;
        *ARM64_ACTIVE_USER_CTX.lock() = entry_snapshot;
        unsafe {
            let old_ttbr0: u64;
            let old_tcr: u64;
            let old_daif: u64;
            core::arch::asm!("mrs {}, ttbr0_el1", out(reg) old_ttbr0, options(nomem, nostack));
            core::arch::asm!("mrs {}, tcr_el1", out(reg) old_tcr, options(nomem, nostack));
            core::arch::asm!("mrs {}, daif", out(reg) old_daif, options(nomem, nostack));

            ARM64_SAVED_TTBR0.store(old_ttbr0, core::sync::atomic::Ordering::Release);
            ARM64_SAVED_TCR.store(old_tcr, core::sync::atomic::Ordering::Release);
            ARM64_SAVED_DAIF.store(old_daif, core::sync::atomic::Ordering::Release);

            let t1sz = (old_tcr >> 16) & 0x3F;
            let new_tcr = (old_tcr & !0xFFFFu64) | t1sz | 0x3500;

            core::arch::asm!(
                "msr tcr_el1, {tcr}",
                "isb",
                "msr ttbr0_el1, {ttbr0}",
                "dsb ish",
                "tlbi vmalle1is",
                "ic ialluis",
                "dsb ish",
                "isb",
                tcr = in(reg) new_tcr,
                ttbr0 = in(reg) user_pt_root,
                options(nostack)
            );

            let preempt_on =
                super::USER_PREEMPT_ACTIVE.load(core::sync::atomic::Ordering::Acquire);
            let spsr_daif_mask: u64 = if preempt_on { 0x340 } else { 0x3c0 };
            if preempt_on {
                super::Aarch64Hal::arm_user_quantum();
            }
            aarch64_enter_user_ctx(
                &raw const entry_snapshot,
                ARM64_SAVED_KERNEL_SP.as_ptr(),
                spsr_daif_mask,
            );
            if preempt_on {
                super::Aarch64Hal::disarm_user_quantum();
            }
        }
        *ctx = *ARM64_ACTIVE_USER_CTX.lock();
        let res = *ARM64_USER_OUTCOME.lock();
        res
    }
}

#[cfg(target_arch = "aarch64")]
impl ArchHal for Aarch64Hal {
    fn arch_name() -> &'static str { "aarch64" }
    fn early_init() {}

    fn debug_write_str(s: &str) {
        fb_console::write_str(s);
        #[cfg(target_os = "none")]
        Self::try_write_pl011(s);
    }

    fn init_fb_console(fb: Option<FramebufferInfo>, hhdm_offset: usize) {
        fb_console::init(fb, hhdm_offset);
    }

    fn init_trap_handling() {
        #[cfg(target_os = "none")]
        aarch64_traps::init_vbar_el1();
    }

    fn trigger_test_breakpoint() {
        #[cfg(target_os = "none")]
        unsafe {
            core::arch::asm!("brk #0", options(nostack, preserves_flags));
        }
    }

    fn advance_ip_past_trap(event: &mut TrapEvent) {
        event.instruction_ptr = event
            .instruction_ptr
            .saturating_add(event.instruction_len as u64);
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
        let _ = (handoff.acpi_rsdp_phys, handoff.dtb_phys);
        Ok(IommuStatus::DeferredToBusScan)
    }

    fn supported_page_granularities() -> PageGranularityMask {
        PageGranularityMask::PAGE_4K | PageGranularityMask::PAGE_16K | PageGranularityMask::PAGE_64K
    }

    fn map_secret_page(_vaddr: CapPtr, _paddr: PhysAddr, page_shift: u8) -> Result<(), HalError> {
        if page_shift != 12 && page_shift != 14 && page_shift != 16 {
            return Err(HalError::InvalidAlignment);
        }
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
        unsafe {
            core::arch::asm!("dsb ish", "ic ialluis", "dsb ish", "isb", options(nostack));
        }
    }

    fn apply_thread_arch_config(cfg: &ThreadArchConfig) -> Result<bool, HalError> {
        #[cfg(target_os = "none")]
        unsafe {
            core::arch::asm!(
                "msr tpidr_el0, {guest}",
                guest = in(reg) cfg.guest_app_tls.addr(),
                options(nomem, nostack)
            );
        }
        let _ = cfg;
        Ok(false)
    }

    fn scrub_crypto_registers() {}

    fn tee_invoke(req: &TeeInvocation) -> Result<u64, HalError> {
        match req.provider {
            TeeProviderId::ArmTrustZoneSmc | TeeProviderId::CustomCryptoChip0 => Ok(0),
            _ => Err(HalError::UnsupportedFeature),
        }
    }

    fn current_kernel_pt_root() -> PhysAddr {
        #[cfg(target_os = "none")]
        {
            let ttbr1: u64;
            unsafe {
                core::arch::asm!("mrs {}, ttbr1_el1", out(reg) ttbr1, options(nomem, nostack));
            }
            ttbr1 & 0x0000_FFFF_FFFF_F000
        }
        #[cfg(not(target_os = "none"))]
        { 0 }
    }

    fn mmu_mode() -> ArchMmuMode {
        #[cfg(target_os = "none")]
        {
            let tcr: u64;
            let mut mair: u64;
            unsafe {
                core::arch::asm!("mrs {}, tcr_el1", out(reg) tcr, options(nomem, nostack));
                core::arch::asm!("mrs {}, mair_el1", out(reg) mair, options(nomem, nostack));
            }
            let t1sz = ((tcr >> 16) & 0x3F) as u8;
            let va_bits = 64u8.saturating_sub(t1sz);
            let levels = if va_bits > 39 { 4 } else { 3 };

            let mut normal_idx: Option<u8> = None;
            let mut device_idx: Option<u8> = None;
            for i in 0u8..8u8 {
                let attr = ((mair >> (i * 8)) & 0xFF) as u8;
                if normal_idx.is_none() && (attr == 0xFF || (attr & 0xF0) == 0xF0) {
                    normal_idx = Some(i);
                }
                if device_idx.is_none() && attr == 0x00 {
                    device_idx = Some(i);
                }
            }

            let normal_attr_idx = normal_idx.unwrap_or(0);
            let device_attr_idx = match device_idx {
                Some(idx) => idx,
                None => {
                    // 若 MAIR_EL1 未預載 0x00 (Device-nGnRnE)，於非 Normal 槽位寫入 0x00 並同步
                    let chosen = if normal_attr_idx == 7 { 6 } else { 7 };
                    let mask = !(0xFFu64 << (chosen * 8));
                    mair &= mask;
                    unsafe {
                        core::arch::asm!(
                            "msr mair_el1, {m}",
                            "isb",
                            m = in(reg) mair,
                            options(nostack)
                        );
                    }
                    chosen
                }
            };

            ArchMmuMode::Aarch64 {
                levels,
                normal_attr_idx,
                device_attr_idx,
            }
        }
        #[cfg(not(target_os = "none"))]
        {
            ArchMmuMode::Aarch64 {
                levels: 4,
                normal_attr_idx: 0,
                device_attr_idx: 1,
            }
        }
    }

    fn tlb_flush_page(vaddr: u64) {
        #[cfg(target_os = "none")]
        unsafe {
            let va_arg = (vaddr >> 12) & 0x0000_0FFF_FFFF_FFFF;
            core::arch::asm!(
                "dsb ishst",
                "tlbi vaae1is, {va}",
                "dsb ish",
                "isb",
                va = in(reg) va_arg,
                options(nostack)
            );
        }
        let _ = vaddr;
    }

    fn register_pl011_vaddr(vaddr: u64) {
        #[cfg(target_os = "none")]
        {
            if vaddr != 0 && Self::is_mapped_el1_write(vaddr as usize) {
                AARCH64_PL011_VADDR.store(vaddr as usize, core::sync::atomic::Ordering::Release);
            }
        }
        let _ = vaddr;
    }

    fn probe_alias_u64(vaddr_write: u64, vaddr_read: u64, pattern: u64) -> u64 {
        #[cfg(target_os = "none")]
        unsafe {
            let w = core::ptr::with_exposed_provenance_mut::<u64>(vaddr_write as usize);
            let r = core::ptr::with_exposed_provenance::<u64>(vaddr_read as usize);
            w.write_volatile(pattern);
            core::arch::asm!("dsb ish", options(nostack, preserves_flags));
            r.read_volatile()
        }
        #[cfg(not(target_os = "none"))]
        {
            let _ = (vaddr_write, vaddr_read);
            pattern
        }
    }

    fn timer_mmio_spec() -> TimerMmioSpec {
        // QEMU virt: GICD (0x0800_0000), GICC (0x0801_0000), GICR_RD (0x080A_0000), GICR_SGI (0x080B_0000)
        TimerMmioSpec {
            phys_addrs: [0x0800_0000, 0x0801_0000, 0x080A_0000, 0x080B_0000],
            count: 4,
        }
    }

    fn timer_backend_name() -> &'static str {
        match AARCH64_GIC_VERSION.load(core::sync::atomic::Ordering::Acquire) {
            2 => "GICv2+CNTV",
            3 => "GICv3+CNTV",
            _ => "ARM-CNTV",
        }
    }

    fn register_timer_hook(hook: fn()) {
        register_global_timer_hook(hook);
    }

    fn timer_init(mmio_vaddrs: &[u64], hz: u32) -> Result<(), HalError> {
        #[cfg(target_os = "none")]
        unsafe {
            if mmio_vaddrs.len() < 4 || mmio_vaddrs[0] == 0 || mmio_vaddrs[1] == 0 {
                return Err(HalError::InvalidAlignment);
            }
            let gicd = mmio_vaddrs[0] as usize;
            let gicc = mmio_vaddrs[1] as usize;
            let gicr_rd = mmio_vaddrs[2] as usize;
            let gicr_sgi = mmio_vaddrs[3] as usize;

            AARCH64_GICD_VADDR.store(gicd, core::sync::atomic::Ordering::Release);
            AARCH64_GICR_SGI_VADDR.store(gicr_sgi, core::sync::atomic::Ordering::Release);

            // 先屏蔽物理與虛擬計時器，避免初始化 GIC 期間搶先觸發
            core::arch::asm!(
                "msr cntp_ctl_el0, {ctl}",
                "msr cntv_ctl_el0, {ctl}",
                "isb",
                ctl = in(reg) 2u64,
                options(nostack)
            );
            AARCH64_LAST_IRQ_ID.store(0xFFFF, core::sync::atomic::Ordering::Release);

            // GICv2 (4KB GICD) 於 +0xFE8 必回報 ArchRev=1/2；GICv3 (64KB GICD，含 HVF hv_gic) 於 +0xFE8 為 0
            let pidr2_v2 = core::ptr::with_exposed_provenance::<u32>(gicd + 0xFE8).read_volatile();
            let gicv2_rev = (pidr2_v2 >> 4) & 0xF;

            if gicv2_rev == 1 || gicv2_rev == 2 {
                AARCH64_GICC_VADDR.store(gicc, core::sync::atomic::Ordering::Release);
                AARCH64_GIC_VERSION.store(2, core::sync::atomic::Ordering::Release);

                core::ptr::with_exposed_provenance_mut::<u32>(gicd + 0x000).write_volatile(0x0);
                core::ptr::with_exposed_provenance_mut::<u32>(gicd + 0x180).write_volatile(0xFFFF_FFFF);
                core::ptr::with_exposed_provenance_mut::<u32>(gicd + 0x280).write_volatile(0xFFFF_FFFF);
                core::ptr::with_exposed_provenance_mut::<u32>(gicd + 0x380).write_volatile(0xFFFF_FFFF);
                core::ptr::with_exposed_provenance_mut::<u32>(gicd + 0x080).write_volatile(0x0000_0000);
                core::ptr::with_exposed_provenance_mut::<u32>(gicd + 0x418).write_volatile(0x8080_8080);
                core::ptr::with_exposed_provenance_mut::<u32>(gicd + 0x100).write_volatile(1 << 27);
                core::ptr::with_exposed_provenance_mut::<u32>(gicd + 0x000).write_volatile(0x3);

                core::ptr::with_exposed_provenance_mut::<u32>(gicc + 0x004).write_volatile(0xFF);
                core::ptr::with_exposed_provenance_mut::<u32>(gicc + 0x008).write_volatile(0x0);
                core::ptr::with_exposed_provenance_mut::<u32>(gicc + 0x000).write_volatile(0x3);
                core::arch::asm!("dsb sy", "isb", options(nostack));

                for _ in 0..16 {
                    let stale = core::ptr::with_exposed_provenance::<u32>(gicc + 0x00C).read_volatile();
                    if (stale & 0x3FF) >= 1020 {
                        break;
                    }
                    core::ptr::with_exposed_provenance_mut::<u32>(gicc + 0x010).write_volatile(stale);
                }
            } else {
                AARCH64_GIC_VERSION.store(3, core::sync::atomic::Ordering::Release);

                // 1. 啟用 GICD Affinity Routing (ARE) 與 Group 0/1
                let gicd_ctlr = core::ptr::with_exposed_provenance_mut::<u32>(gicd + 0x000);
                gicd_ctlr.write_volatile(gicd_ctlr.read_volatile() | (1 << 4));
                for _ in 0..100_000 {
                    if (gicd_ctlr.read_volatile() & (1 << 31)) == 0 {
                        break;
                    }
                }
                gicd_ctlr.write_volatile(gicd_ctlr.read_volatile() | 0x13);
                for _ in 0..100_000 {
                    if (gicd_ctlr.read_volatile() & (1 << 31)) == 0 {
                        break;
                    }
                }

                // 2. 喚醒 CPU 0 Redistributor (GICR_WAKER)
                let waker_ptr = core::ptr::with_exposed_provenance_mut::<u32>(gicr_rd + 0x014);
                let waker = waker_ptr.read_volatile();
                if (waker & (1 << 1)) != 0 {
                    waker_ptr.write_volatile(waker & !(1 << 1));
                    for _ in 0..100_000 {
                        if (waker_ptr.read_volatile() & (1 << 2)) == 0 {
                            break;
                        }
                    }
                }

                // 3. 在 GICR_SGI 清理殘留 PPI (16..31)，將 PPI 27 設為 Group 1 並啟用
                core::ptr::with_exposed_provenance_mut::<u32>(gicr_sgi + 0x180).write_volatile(0xFFFF_0000);
                core::ptr::with_exposed_provenance_mut::<u32>(gicr_sgi + 0x280).write_volatile(0xFFFF_0000);
                core::ptr::with_exposed_provenance_mut::<u32>(gicr_sgi + 0x380).write_volatile(0xFFFF_0000);
                let igrp0 = core::ptr::with_exposed_provenance_mut::<u32>(gicr_sgi + 0x080);
                igrp0.write_volatile(igrp0.read_volatile() | (1 << 27));
                core::ptr::with_exposed_provenance_mut::<u32>(gicr_sgi + 0x418).write_volatile(0x8080_8080);
                core::ptr::with_exposed_provenance_mut::<u32>(gicr_sgi + 0x100).write_volatile(1 << 27);

                let gicr_ctlr = core::ptr::with_exposed_provenance::<u32>(gicr_rd + 0x000);
                for _ in 0..100_000 {
                    if (gicr_ctlr.read_volatile() & (1 << 3)) == 0 {
                        break;
                    }
                }
                core::arch::asm!("dsb sy", "isb", options(nostack));

                // 4. 配置 GICv3 ICC 系統暫存器：SRE=1、EOImode=0、清空殘留 Active 優先級、開啟 Group 1
                let sre: u64;
                core::arch::asm!("mrs {}, S3_0_C12_C12_5", out(reg) sre, options(nomem, nostack));
                if (sre & 1) == 0 {
                    core::arch::asm!(
                        "msr S3_0_C12_C12_5, {sre}",
                        "isb",
                        sre = in(reg) (sre | 1),
                        options(nostack)
                    );
                }

                let icc_ctlr: u64;
                core::arch::asm!("mrs {}, S3_0_C12_C12_4", out(reg) icc_ctlr, options(nomem, nostack));
                if (icc_ctlr & (1 << 1)) != 0 {
                    core::arch::asm!(
                        "msr S3_0_C12_C12_4, {ctlr}",
                        "isb",
                        ctlr = in(reg) (icc_ctlr & !(1u64 << 1)),
                        options(nostack)
                    );
                }

                let ap1r0: u64;
                core::arch::asm!("mrs {}, S3_0_C12_C9_0", out(reg) ap1r0, options(nomem, nostack));
                if ap1r0 != 0 {
                    core::arch::asm!("msr S3_0_C12_C9_0, xzr", options(nostack));
                }

                core::arch::asm!(
                    "msr S3_0_C4_C6_0, {pmr}",
                    "msr S3_0_C12_C12_3, xzr",
                    "msr S3_0_C12_C12_7, {en}",
                    "isb",
                    pmr = in(reg) 0xFFu64,
                    en = in(reg) 1u64,
                    options(nostack)
                );

                for _ in 0..16 {
                    let iar: u64;
                    core::arch::asm!("mrs {}, S3_0_C12_C12_0", out(reg) iar, options(nostack));
                    if (iar & 0x00FF_FFFF) >= 1020 {
                        break;
                    }
                    core::arch::asm!(
                        "msr S3_0_C12_C12_1, {iar}",
                        "isb",
                        iar = in(reg) iar,
                        options(nostack)
                    );
                }
            }

            let cntfrq: u64;
            let now: u64;
            core::arch::asm!("mrs {}, cntfrq_el0", out(reg) cntfrq, options(nomem, nostack));
            core::arch::asm!("mrs {}, cntvct_el0", out(reg) now, options(nomem, nostack));
            let freq = if cntfrq == 0 { 24_000_000 } else { cntfrq };
            let interval = (freq / hz.max(1) as u64).max(10_000);
            let next = now.wrapping_add(interval);

            AARCH64_TIMER_INTERVAL.store(interval, core::sync::atomic::Ordering::Release);
            AARCH64_TIMER_ACTIVE.store(true, core::sync::atomic::Ordering::Release);

            core::arch::asm!(
                "msr cntv_cval_el0, {next}",
                "msr cntv_ctl_el0, {ctl}",
                "isb",
                next = in(reg) next,
                ctl = in(reg) 1u64,
                options(nostack)
            );
            Ok(())
        }
        #[cfg(not(target_os = "none"))]
        {
            let _ = (mmio_vaddrs, hz);
            Ok(())
        }
    }

    fn timer_stop() {
        AARCH64_TIMER_ACTIVE.store(false, core::sync::atomic::Ordering::Release);
        #[cfg(target_os = "none")]
        unsafe {
            core::arch::asm!(
                "msr daifset, #0x3",
                "msr cntv_ctl_el0, {ctl}",
                "isb",
                ctl = in(reg) 2u64,
                options(nostack)
            );
        }
    }

    fn enable_irq() {
        #[cfg(target_os = "none")]
        unsafe {
            core::arch::asm!("msr daifclr, #0x3", "isb", options(nomem, nostack));
        }
    }

    fn disable_irq() {
        #[cfg(target_os = "none")]
        unsafe {
            core::arch::asm!("msr daifset, #0x3", "isb", options(nomem, nostack));
        }
    }

    fn set_user_preempt_enabled(enabled: bool) {
        AARCH64_TIMER_ACTIVE.store(false, core::sync::atomic::Ordering::Release);
        USER_PREEMPT_ACTIVE.store(enabled, core::sync::atomic::Ordering::Release);
        #[cfg(target_os = "none")]
        Self::disarm_user_quantum();
    }

    fn monotonic_ticks() -> u64 {
        #[cfg(target_os = "none")]
        {
            let v: u64;
            unsafe { core::arch::asm!("mrs {}, cntvct_el0", out(reg) v, options(nomem, nostack)); }
            v
        }
        #[cfg(not(target_os = "none"))]
        { 0 }
    }

    fn monotonic_freq_hz() -> u64 {
        #[cfg(target_os = "none")]
        {
            let f: u64;
            unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) f, options(nomem, nostack)); }
            f
        }
        #[cfg(not(target_os = "none"))]
        { 0 }
    }

    fn last_timer_irq_id() -> u32 {
        AARCH64_LAST_IRQ_ID.load(core::sync::atomic::Ordering::Acquire)
    }

    fn timer_debug_snapshot() -> [u64; 6] {
        #[cfg(target_os = "none")]
        unsafe {
            let cntv_ctl: u64;
            let daif: u64;
            let pfr0: u64;
            core::arch::asm!("mrs {}, cntv_ctl_el0", out(reg) cntv_ctl, options(nomem, nostack));
            core::arch::asm!("mrs {}, daif", out(reg) daif, options(nomem, nostack));
            core::arch::asm!("mrs {}, id_aa64pfr0_el1", out(reg) pfr0, options(nomem, nostack));

            let ver = AARCH64_GIC_VERSION.load(core::sync::atomic::Ordering::Acquire);
            let gicd = AARCH64_GICD_VADDR.load(core::sync::atomic::Ordering::Acquire);
            let pidr2 = if gicd != 0 {
                core::ptr::with_exposed_provenance::<u32>(gicd + 0xFE8).read_volatile() as u64
            } else { 0 };

            let (en0, pend0, hppir) = if ver == 3 {
                let sgi = AARCH64_GICR_SGI_VADDR.load(core::sync::atomic::Ordering::Acquire);
                let e = if sgi != 0 {
                    core::ptr::with_exposed_provenance::<u32>(sgi + 0x100).read_volatile() as u64
                } else { 0 };
                let p = if sgi != 0 {
                    core::ptr::with_exposed_provenance::<u32>(sgi + 0x200).read_volatile() as u64
                } else { 0 };
                let h: u64;
                core::arch::asm!("mrs {}, S3_0_C12_C12_2", out(reg) h, options(nomem, nostack));
                (e, p, h)
            } else {
                let gicc = AARCH64_GICC_VADDR.load(core::sync::atomic::Ordering::Acquire);
                let e = if gicd != 0 {
                    core::ptr::with_exposed_provenance::<u32>(gicd + 0x100).read_volatile() as u64
                } else { 0 };
                let p = if gicd != 0 {
                    core::ptr::with_exposed_provenance::<u32>(gicd + 0x200).read_volatile() as u64
                } else { 0 };
                let h = if gicc != 0 {
                    core::ptr::with_exposed_provenance::<u32>(gicc + 0x018).read_volatile() as u64
                } else { 0xFFFF };
                (e, p, h)
            };

            [
                cntv_ctl,
                daif,
                (((pfr0 >> 24) & 0xF) << 32) | pidr2,
                en0,
                pend0,
                hppir,
            ]
        }
        #[cfg(not(target_os = "none"))]
        { [0; 6] }
    }

    fn user_code_arch_id() -> u8 { 2 }
    fn clone_kernel_upper_half_needed() -> bool { false }
    fn sync_user_code_frame(paddr: PhysAddr) {
        #[cfg(target_os = "none")]
        {
            let hhdm = phys_window::hhdm_offset();
            if hhdm != 0 {
                if let Ok(p) = usize::try_from(paddr) {
                    let base = hhdm.wrapping_add(p);
                    for off in (0..4096usize).step_by(16) {
                        let line = base.wrapping_add(off);
                        unsafe {
                            core::arch::asm!(
                                "dc cvau, {}",
                                in(reg) line,
                                options(nostack, preserves_flags)
                            );
                        }
                    }
                }
            }
            unsafe {
                core::arch::asm!("dsb ish", "ic ialluis", "dsb ish", "isb", options(nostack));
            }
        }
        let _ = paddr;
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
            Ok(aarch64_traps::run_user_ctx(ctx, user_pt_root))
        }
        #[cfg(not(target_os = "none"))]
        {
            let _ = (ctx, user_pt_root);
            Err(HalError::UnsupportedFeature)
        }
    }

    fn wait_for_interrupt() {
        #[cfg(target_os = "none")]
        unsafe {
            core::arch::asm!("wfi", options(nomem, nostack));
        }
    }
}

