// kernel/hal/src/arch/x86_64.rs
// x86_64 硬體抽象層（自 kernel/hal/src/lib.rs 統一模組化整理）

#[allow(unused_imports)]
use abi::{
    CapPtr, PageGranularityMask, TeeInvocation, TeeProviderId, ThreadArchConfig, TrapEvent,
    TrapReason,
};
#[allow(unused_imports)]
use crate::traits::*;
#[allow(unused_imports)]
use crate::{fb_console, phys_window, sync, GLOBAL_SYSCALL_HOOK, register_global_syscall_hook, dispatch_user_syscall, USER_PREEMPT_ACTIVE, GLOBAL_TIMER_HOOK, register_global_timer_hook, dispatch_timer_irq, dispatch_core_trap, X86_TIMER_INIT_COUNT};

// ============================================================================
// 1. x86_64 架構實作（純 .text W^X 安全 IDT Stubs + GDT 32-bit/LDT 槽位 + TSS IST1）
// ============================================================================
#[cfg(target_arch = "x86_64")]
static X86_LAPIC_VADDR: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
#[cfg(target_arch = "x86_64")]
static X86_USE_X2APIC: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

#[cfg(target_arch = "x86_64")]
pub struct X86_64Hal;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
impl X86_64Hal {
    #[inline]
    unsafe fn outb(port: u16, val: u8) {
        unsafe {
            core::arch::asm!(
                "out dx, al",
                in("dx") port,
                in("al") val,
                options(nomem, nostack, preserves_flags)
            );
        }
    }

    #[inline]
    unsafe fn inb(port: u16) -> u8 {
        let ret: u8;
        unsafe {
            core::arch::asm!(
                "in al, dx",
                out("al") ret,
                in("dx") port,
                options(nomem, nostack, preserves_flags)
            );
        }
        ret
    }

    #[inline]
    unsafe fn rdmsr(msr: u32) -> u64 {
        let lo: u32;
        let hi: u32;
        unsafe {
            core::arch::asm!(
                "rdmsr",
                in("ecx") msr,
                out("eax") lo,
                out("edx") hi,
                options(nomem, nostack, preserves_flags)
            );
        }
        ((hi as u64) << 32) | (lo as u64)
    }

    #[inline]
    unsafe fn wrmsr(msr: u32, val: u64) {
        let lo = val as u32;
        let hi = (val >> 32) as u32;
        unsafe {
            core::arch::asm!(
                "wrmsr",
                in("ecx") msr,
                in("eax") lo,
                in("edx") hi,
                options(nomem, nostack, preserves_flags)
            );
        }
    }

    static_x86_timer_quantum_helpers!();

    #[inline]
    fn lapic_eoi() {
        if X86_USE_X2APIC.load(core::sync::atomic::Ordering::Acquire) {
            unsafe { Self::wrmsr(0x80B, 0); }
        } else {
            let base = X86_LAPIC_VADDR.load(core::sync::atomic::Ordering::Acquire);
            if base != 0 {
                unsafe {
                    core::ptr::with_exposed_provenance_mut::<u32>(base + 0x0B0).write_volatile(0);
                }
            }
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod x86_64_traps {
    use super::{dispatch_core_trap, ArchHal, TrapEvent};
    use abi::{FaultAccessKind, TrapReason};
    use core::cell::UnsafeCell;

    // 0:Null, 1:KCode64, 2:KData64, 3:UData32/64, 4:UCode32, 5:UCode64, 6..7:TSS(16B), 8..9:LDT(16B預留)
    const GDT_ENTRIES: usize = 10;
    #[cfg(not(target_os = "none"))]
    const IDT_ENTRIES: usize = 8192;
    #[cfg(target_os = "none")]
    const IDT_ENTRIES: usize = 256;
    const IST1_STACK_SIZE: usize = 16 * 1024;

    #[repr(C)]
    struct Tss64 {
        reserved0: u32,        // 0x00
        rsp: [[u32; 2]; 3],    // 0x04..0x1C (RSP0 @ 0x04, RSP1 @ 0x0C, RSP2 @ 0x14)
        reserved1: [u32; 2],   // 0x1C..0x24
        ist: [[u32; 2]; 7],    // 0x24..0x5C (IST1 @ 0x24 .. IST7 @ 0x54)
        reserved2: [u32; 2],   // 0x5C..0x64
        reserved3: u16,        // 0x64..0x66
        iopb_offset: u16,      // 0x66..0x68 (total = 104 bytes)
    }

    const _: () = assert!(core::mem::size_of::<Tss64>() == 104);

    impl Tss64 {
        const fn empty() -> Self {
            Self {
                reserved0: 0,
                rsp: [[0; 2]; 3],
                reserved1: [0; 2],
                ist: [[0; 2]; 7],
                reserved2: [0; 2],
                reserved3: 0,
                iopb_offset: core::mem::size_of::<Tss64>() as u16,
            }
        }

        #[inline]
        fn set_rsp0(&mut self, val: u64) {
            self.rsp[0] = [val as u32, (val >> 32) as u32];
        }

        #[inline]
        fn set_ist1(&mut self, val: u64) {
            self.ist[0] = [val as u32, (val >> 32) as u32];
        }
    }

    #[derive(Copy, Clone)]
    #[repr(C, align(16))]
    struct IdtEntry {
        offset_low: u16,
        selector: u16,
        ist: u8,
        type_attr: u8,
        offset_mid: u16,
        offset_high: u32,
        reserved: u32,
    }

    impl IdtEntry {
        const fn empty() -> Self {
            Self {
                offset_low: 0,
                selector: 0,
                ist: 0,
                type_attr: 0,
                offset_mid: 0,
                offset_high: 0,
                reserved: 0,
            }
        }

        fn set_handler(&mut self, handler_addr: u64, selector: u16, ist: u8) {
            self.offset_low = handler_addr as u16;
            self.selector = selector;
            self.ist = ist;
            self.type_attr = 0x8E; // Present, DPL=0, 64-bit Interrupt Gate
            self.offset_mid = (handler_addr >> 16) as u16;
            self.offset_high = (handler_addr >> 32) as u32;
            self.reserved = 0;
        }

        fn set_user_handler(&mut self, handler_addr: u64, selector: u16, ist: u8) {
            self.set_handler(handler_addr, selector, ist);
            self.type_attr = 0xEE; // Present, DPL=3, 64-bit Interrupt Gate (User Syscall)
        }
    }

    #[repr(C, packed)]
    struct DescriptorPtr {
        limit: u16,
        base: u64,
    }

    #[repr(C)]
    pub struct X86TrapFrame {
        pub r15: u64,
        pub r14: u64,
        pub r13: u64,
        pub r12: u64,
        pub r11: u64,
        pub r10: u64,
        pub r9: u64,
        pub r8: u64,
        pub rbp: u64,
        pub rdi: u64,
        pub rsi: u64,
        pub rdx: u64,
        pub rcx: u64,
        pub rbx: u64,
        pub rax: u64,
        pub vector: u64,
        pub error_code: u64,
        pub rip: u64,
        pub cs: u64,
        pub rflags: u64,
        pub rsp: u64,
        pub ss: u64,
    }

    struct TrapTables {
        gdt: [u64; GDT_ENTRIES],
        tss: Tss64,
        ist1_stack: [u8; IST1_STACK_SIZE],
        idt: [IdtEntry; IDT_ENTRIES],
    }

    struct SyncTables(UnsafeCell<TrapTables>);
    // SAFETY: 單核啟動初始化
    unsafe impl Sync for SyncTables {}

    static TABLES: SyncTables = SyncTables(UnsafeCell::new(TrapTables {
        gdt: [0; GDT_ENTRIES],
        tss: Tss64::empty(),
        ist1_stack: [0; IST1_STACK_SIZE],
        idt: [IdtEntry::empty(); IDT_ENTRIES],
    }));

    fn read_cr2() -> u64 {
        let val: u64;
        // SAFETY: 讀取精確未對齊 4KB 之單 Byte 斷頁位址
        unsafe {
            core::arch::asm!("mov {}, cr2", out(reg) val, options(nomem, nostack, preserves_flags));
        }
        val
    }

    fn write_hex_u64(v: u64) {
        let hex = b"0123456789abcdef";
        super::X86_64Hal::debug_write_str("0x");
        for i in (0..16).rev() {
            let b = [hex[((v >> (i * 4)) & 0xF) as usize]];
            if let Ok(s) = core::str::from_utf8(&b) {
                super::X86_64Hal::debug_write_str(s);
            }
        }
    }

    #[unsafe(no_mangle)]
    extern "C" fn rust_x86_trap_dispatch(frame: &mut X86TrapFrame) {
        let vec = frame.vector;
        let err = frame.error_code;

        let from_user_irq = (frame.cs & 3) == 3;
        if vec == 32 {
            super::dispatch_timer_irq();
            super::X86_64Hal::lapic_eoi();
            if from_user_irq
                && super::USER_PREEMPT_ACTIVE.load(core::sync::atomic::Ordering::Acquire)
            {
                super::X86_64Hal::disarm_user_quantum();
                save_x86_user_ctx(frame);
                user_abort_or_exit(super::UserRunOutcome::Preempted);
            }
            return;
        }
        if vec >= 33 && vec != 0x80 {
            // Spurious 或其他已屏蔽外部中斷直接安全返回
            return;
        }

        let from_user = (frame.cs & 3) == 3;
        if from_user && vec == 0x80 {
            let args = [
                frame.rdi, frame.rsi, frame.rdx,
                frame.r10, frame.r8,  frame.r9,
            ];
            match super::dispatch_user_syscall(frame.rax, args) {
                super::UserSyscallAction::Resume(ret) => {
                    frame.rax = ret as u64;
                    return;
                }
                super::UserSyscallAction::Yielded(ret) => {
                    frame.rax = ret as u64;
                    save_x86_user_ctx(frame);
                    user_abort_or_exit(super::UserRunOutcome::Yielded);
                }
                super::UserSyscallAction::Exit(code) => {
                    frame.rax = 0;
                    save_x86_user_ctx(frame);
                    user_abort_or_exit(super::UserRunOutcome::Exited(code));
                }
            }
        }

        let (reason, access, fault_vaddr, insn_len) = match vec {
            0 => (TrapReason::DivideByZero, FaultAccessKind::Unknown, 0, 0),
            // x86_64 int3 (#BP) 為硬體 Trap，CPU 壓棧嘅 RIP 已經指向 int3 之後嘅指令，故 insn_len = 0
            3 => (TrapReason::Breakpoint, FaultAccessKind::Execute, frame.rip, 0),
            6 => (TrapReason::IllegalInstruction, FaultAccessKind::Execute, frame.rip, 0),
            13 => (TrapReason::GeneralProtection, FaultAccessKind::Unknown, 0, 0),
            14 => {
                let acc = if (err & (1 << 4)) != 0 {
                    FaultAccessKind::Execute
                } else if (err & (1 << 1)) != 0 {
                    FaultAccessKind::Write
                } else {
                    FaultAccessKind::Read
                };
                (TrapReason::PageFault, acc, read_cr2(), 0)
            }
            17 => (TrapReason::MisalignedAccess, FaultAccessKind::Unknown, read_cr2(), 0),
            0x80 => (TrapReason::GuestSyscall, FaultAccessKind::Unknown, frame.rip, 0),
            _ => (TrapReason::OtherFault, FaultAccessKind::Unknown, 0, 0),
        };

        let mut event = TrapEvent {
            reason,
            access,
            arch_code: vec,
            instruction_ptr: frame.rip,
            fault_vaddr,
            instruction_len: insn_len,
        };

        if dispatch_core_trap(&mut event) {
            frame.rip = event.instruction_ptr;
            return;
        }

        if from_user {
            save_x86_user_ctx(frame);
            user_abort_or_exit(super::UserRunOutcome::Faulted {
                reason: event.reason,
                access: event.access,
                fault_vaddr: event.fault_vaddr,
                ip: frame.rip,
            });
        }

        super::X86_64Hal::debug_write_str("\n[TRAP/x86_64] Unhandled exception vec=");
        write_hex_u64(vec);
        super::X86_64Hal::debug_write_str(" err=");
        write_hex_u64(err);
        super::X86_64Hal::debug_write_str(" rip=");
        write_hex_u64(frame.rip);
        super::X86_64Hal::debug_write_str(" vaddr=");
        write_hex_u64(event.fault_vaddr);
        super::X86_64Hal::debug_write_str("\n");
        loop {
            super::X86_64Hal::wait_for_interrupt();
        }
    }

    // 全部放喺 .text（嚴格遵守 W^X，無任何執行期自修改代碼）
    core::arch::global_asm!(
        ".section .text",
        ".macro IDT_STUB_NOERR vec",
        ".balign 16",
        ".global x86_idt_stub_\\vec",
        "x86_idt_stub_\\vec:",
        "    push 0",
        "    push \\vec",
        "    jmp x86_common_trap_entry",
        ".endm",
        ".macro IDT_STUB_ERR vec",
        ".balign 16",
        ".global x86_idt_stub_\\vec",
        "x86_idt_stub_\\vec:",
        "    push \\vec",
        "    jmp x86_common_trap_entry",
        ".endm",
        "IDT_STUB_NOERR 0",  "IDT_STUB_NOERR 1",  "IDT_STUB_NOERR 2",  "IDT_STUB_NOERR 3",
        "IDT_STUB_NOERR 4",  "IDT_STUB_NOERR 5",  "IDT_STUB_NOERR 6",  "IDT_STUB_NOERR 7",
        "IDT_STUB_ERR   8",  "IDT_STUB_NOERR 9",  "IDT_STUB_ERR   10", "IDT_STUB_ERR   11",
        "IDT_STUB_ERR   12", "IDT_STUB_ERR   13", "IDT_STUB_ERR   14", "IDT_STUB_NOERR 15",
        "IDT_STUB_NOERR 16", "IDT_STUB_ERR   17", "IDT_STUB_NOERR 18", "IDT_STUB_NOERR 19",
        "IDT_STUB_NOERR 20", "IDT_STUB_ERR   21", "IDT_STUB_NOERR 22", "IDT_STUB_NOERR 23",
        "IDT_STUB_NOERR 24", "IDT_STUB_NOERR 25", "IDT_STUB_NOERR 26", "IDT_STUB_NOERR 27",
        "IDT_STUB_NOERR 28", "IDT_STUB_NOERR 29", "IDT_STUB_ERR   30", "IDT_STUB_NOERR 31",
        ".balign 16",
        ".global x86_idt_stub_irq",
        "x86_idt_stub_irq:",
        "    push 0",
        "    push 255",
        "    jmp x86_common_trap_entry",
        ".balign 16",
        ".global x86_idt_stub_syscall",
        "x86_idt_stub_syscall:",
        "    push 0",
        "    push 128",
        "    jmp x86_common_trap_entry",
        ".balign 16",
        ".global x86_idt_stub_timer",
        "x86_idt_stub_timer:",
        "    push 0",
        "    push 32",
        "    jmp x86_common_trap_entry",
        ".balign 16",
        "x86_common_trap_entry:",
        "    push rax",
        "    push rbx",
        "    push rcx",
        "    push rdx",
        "    push rsi",
        "    push rdi",
        "    push rbp",
        "    push r8",
        "    push r9",
        "    push r10",
        "    push r11",
        "    push r12",
        "    push r13",
        "    push r14",
        "    push r15",
        "    mov rdi, rsp",
        "    call rust_x86_trap_dispatch",
        "    pop r15",
        "    pop r14",
        "    pop r13",
        "    pop r12",
        "    pop r11",
        "    pop r10",
        "    pop r9",
        "    pop r8",
        "    pop rbp",
        "    pop rdi",
        "    pop rsi",
        "    pop rdx",
        "    pop rcx",
        "    pop rbx",
        "    pop rax",
        "    add rsp, 16",
        "    iretq"
    );

    unsafe extern "C" {
        fn x86_idt_stub_0();  fn x86_idt_stub_1();  fn x86_idt_stub_2();  fn x86_idt_stub_3();
        fn x86_idt_stub_4();  fn x86_idt_stub_5();  fn x86_idt_stub_6();  fn x86_idt_stub_7();
        fn x86_idt_stub_8();  fn x86_idt_stub_9();  fn x86_idt_stub_10(); fn x86_idt_stub_11();
        fn x86_idt_stub_12(); fn x86_idt_stub_13(); fn x86_idt_stub_14(); fn x86_idt_stub_15();
        fn x86_idt_stub_16(); fn x86_idt_stub_17(); fn x86_idt_stub_18(); fn x86_idt_stub_19();
        fn x86_idt_stub_20(); fn x86_idt_stub_21(); fn x86_idt_stub_22(); fn x86_idt_stub_23();
        fn x86_idt_stub_24(); fn x86_idt_stub_25(); fn x86_idt_stub_26(); fn x86_idt_stub_27();
        fn x86_idt_stub_28(); fn x86_idt_stub_29(); fn x86_idt_stub_30(); fn x86_idt_stub_31();
        fn x86_idt_stub_irq();
        fn x86_idt_stub_syscall();
        fn x86_idt_stub_timer();
    }

    pub fn init_gdt_tss_idt() {
        let exc_stubs: [unsafe extern "C" fn(); 32] = [
            x86_idt_stub_0,  x86_idt_stub_1,  x86_idt_stub_2,  x86_idt_stub_3,
            x86_idt_stub_4,  x86_idt_stub_5,  x86_idt_stub_6,  x86_idt_stub_7,
            x86_idt_stub_8,  x86_idt_stub_9,  x86_idt_stub_10, x86_idt_stub_11,
            x86_idt_stub_12, x86_idt_stub_13, x86_idt_stub_14, x86_idt_stub_15,
            x86_idt_stub_16, x86_idt_stub_17, x86_idt_stub_18, x86_idt_stub_19,
            x86_idt_stub_20, x86_idt_stub_21, x86_idt_stub_22, x86_idt_stub_23,
            x86_idt_stub_24, x86_idt_stub_25, x86_idt_stub_26, x86_idt_stub_27,
            x86_idt_stub_28, x86_idt_stub_29, x86_idt_stub_30, x86_idt_stub_31,
        ];

        // SAFETY: 單核早期初始化 GDT、TSS IST1 與 IDT
        unsafe {
            let t = &mut *TABLES.0.get();
            t.tss.set_ist1(t.ist1_stack.as_ptr() as u64 + IST1_STACK_SIZE as u64);

            t.gdt[1] = 0x00AF_9A00_0000_FFFF; // 0x08: Kernel Code 64-bit
            t.gdt[2] = 0x00CF_9200_0000_FFFF; // 0x10: Kernel Data 64-bit
            t.gdt[3] = 0x00CF_F200_0000_FFFF; // 0x18: User Data 32/64-bit
            t.gdt[4] = 0x00CF_FA00_0000_FFFF; // 0x20: User Code 32-bit Compat
            t.gdt[5] = 0x00AF_FA00_0000_FFFF; // 0x28: User Code 64-bit

            let tss_addr = core::ptr::addr_of!(t.tss) as u64;
            let tss_limit = (core::mem::size_of::<Tss64>() - 1) as u64;
            t.gdt[6] = (tss_limit & 0xFFFF)
                | ((tss_addr & 0xFF_FFFF) << 16)
                | (0x89u64 << 40)
                | (((tss_limit >> 16) & 0xF) << 48)
                | (((tss_addr >> 24) & 0xFF) << 56);
            t.gdt[7] = tss_addr >> 32;
            t.gdt[8] = 0; // 0x40: LDT 16-byte 預留槽位低 8 bytes
            t.gdt[9] = 0; // LDT 16-byte 預留槽位高 8 bytes

            let gdtr = DescriptorPtr {
                limit: (core::mem::size_of::<[u64; GDT_ENTRIES]>() - 1) as u16,
                base: t.gdt.as_ptr() as u64,
            };

            // 注意：push/retfq 會使用堆疊，不可標註 options(nostack)
            core::arch::asm!(
                "lgdt [{gdtr}]",
                "push 0x08",
                "lea rax, [rip + 2f]",
                "push rax",
                "retfq",
                "2:",
                "mov ax, 0x10",
                "mov ds, ax",
                "mov es, ax",
                "mov ss, ax",
                "mov ax, 0x30",
                "ltr ax",
                gdtr = in(reg) &gdtr,
                out("rax") _,
            );

            for i in 0..32 {
                let ist = if i == 8 || i == 2 { 1 } else { 0 };
                t.idt[i].set_handler(exc_stubs[i] as usize as u64, 0x08, ist);
            }
            let irq_addr = x86_idt_stub_irq as *const () as usize as u64;
            for i in 32..IDT_ENTRIES {
                t.idt[i].set_handler(irq_addr, 0x08, 0);
            }
            t.idt[32].set_handler(x86_idt_stub_timer as *const () as usize as u64, 0x08, 0);
            t.idt[0x80].set_user_handler(x86_idt_stub_syscall as *const () as usize as u64, 0x08, 0);

            let idtr = DescriptorPtr {
                limit: (core::mem::size_of::<[IdtEntry; IDT_ENTRIES]>() - 1) as u16,
                base: t.idt.as_ptr() as u64,
            };
            core::arch::asm!("lidt [{idtr}]", idtr = in(reg) &idtr, options(nostack));
        }
    }

    const USER_TRAP_STACK_SIZE: usize = 8192;
    #[repr(C, align(16))]
    struct AlignedTrapStack([u8; USER_TRAP_STACK_SIZE]);
    static mut X86_USER_TRAP_STACK: AlignedTrapStack = AlignedTrapStack([0; USER_TRAP_STACK_SIZE]);
    static X86_SAVED_KERNEL_RSP: core::sync::atomic::AtomicU64 =
        core::sync::atomic::AtomicU64::new(0);
    static X86_SAVED_KERNEL_CR3: core::sync::atomic::AtomicU64 =
        core::sync::atomic::AtomicU64::new(0);
    static X86_USER_OUTCOME: super::sync::SpinLock<super::UserRunOutcome> =
        super::sync::SpinLock::new(super::UserRunOutcome::Exited(0));
    static X86_ACTIVE_USER_CTX: super::sync::SpinLock<super::UserContext> =
        super::sync::SpinLock::new(super::UserContext::empty());

    fn save_x86_user_ctx(frame: &X86TrapFrame) {
        let mut ctx = X86_ACTIVE_USER_CTX.lock();
        ctx.pc = frame.rip;
        ctx.sp = frame.rsp;
        let compat_bit = if (frame.cs & 0xFFFC) == 0x20 {
            crate::traits::USER_CTX_FLAG_COMPAT32
        } else {
            0
        };
        ctx.flags = (frame.rflags & 0x003F_FFFF) | compat_bit;
        ctx.gpr[0] = frame.rax;
        ctx.gpr[1] = frame.rbx;
        ctx.gpr[2] = frame.rcx;
        ctx.gpr[3] = frame.rdx;
        ctx.gpr[4] = frame.rsi;
        ctx.gpr[5] = frame.rdi;
        ctx.gpr[6] = frame.rbp;
        ctx.gpr[7] = frame.r8;
        ctx.gpr[8] = frame.r9;
        ctx.gpr[9] = frame.r10;
        ctx.gpr[10] = frame.r11;
        ctx.gpr[11] = frame.r12;
        ctx.gpr[12] = frame.r13;
        ctx.gpr[13] = frame.r14;
        ctx.gpr[14] = frame.r15;
    }

    core::arch::global_asm!(
        ".section .text",
        ".balign 16",
        ".global x86_enter_user_ctx",
        "x86_enter_user_ctx:",
        "    push rbp",
        "    push rbx",
        "    push r12",
        "    push r13",
        "    push r14",
        "    push r15",
        "    mov qword ptr [rsi], rsp",
        "    mov rsp, rdx",
        "    mov cr3, rcx",
        "    push 0x1b",
        "    push qword ptr [rdi + 8]",
        "    mov rax, qword ptr [rdi + 16]",
        "    and rax, 0xcd5",
        "    or rax, 0x002",
        "    or rax, r8",
        "    push rax",
        "    push r9",
        "    push qword ptr [rdi]",
        "    mov ax, 0x1b",
        "    mov ds, ax",
        "    mov es, ax",
        "    mov rax, qword ptr [rdi + 24]",
        "    mov rbx, qword ptr [rdi + 32]",
        "    mov rcx, qword ptr [rdi + 40]",
        "    mov rdx, qword ptr [rdi + 48]",
        "    mov rsi, qword ptr [rdi + 56]",
        "    mov rbp, qword ptr [rdi + 72]",
        "    mov r8,  qword ptr [rdi + 80]",
        "    mov r9,  qword ptr [rdi + 88]",
        "    mov r10, qword ptr [rdi + 96]",
        "    mov r11, qword ptr [rdi + 104]",
        "    mov r12, qword ptr [rdi + 112]",
        "    mov r13, qword ptr [rdi + 120]",
        "    mov r14, qword ptr [rdi + 128]",
        "    mov r15, qword ptr [rdi + 136]",
        "    mov rdi, qword ptr [rdi + 64]",
        "    iretq",
        ".balign 16",
        ".global x86_exit_user",
        "x86_exit_user:",
        "    cli",
        "    mov cr3, rsi",
        "    mov ax, 0x10",
        "    mov ds, ax",
        "    mov es, ax",
        "    mov ss, ax",
        "    mov rsp, rdi",
        "    pop r15",
        "    pop r14",
        "    pop r13",
        "    pop r12",
        "    pop rbx",
        "    pop rbp",
        "    ret"
    );

    unsafe extern "C" {
        fn x86_enter_user_ctx(
            ctx_ptr: *const super::UserContext,
            saved_rsp_slot: *mut u64,
            trap_stack_top: u64,
            user_cr3: u64,
            extra_rflags: u64,
            user_cs: u64,
        );
        fn x86_exit_user(saved_rsp: u64, kernel_cr3: u64) -> !;
    }

    fn user_abort_or_exit(outcome: super::UserRunOutcome) -> ! {
        *X86_USER_OUTCOME.lock() = outcome;
        let saved_rsp = X86_SAVED_KERNEL_RSP.load(core::sync::atomic::Ordering::Acquire);
        let k_cr3 = X86_SAVED_KERNEL_CR3.load(core::sync::atomic::Ordering::Acquire);
        unsafe {
            (*TABLES.0.get()).tss.set_rsp0(0);
            x86_exit_user(saved_rsp, k_cr3)
        }
    }

    pub fn run_user_ctx(
        ctx: &mut super::UserContext,
        user_pt_root: super::PhysAddr,
    ) -> super::UserRunOutcome {
        let k_cr3 = super::X86_64Hal::current_kernel_pt_root();
        X86_SAVED_KERNEL_CR3.store(k_cr3, core::sync::atomic::Ordering::Release);
        let entry_snapshot = *ctx;
        *X86_ACTIVE_USER_CTX.lock() = entry_snapshot;
        let preempt_on =
            super::USER_PREEMPT_ACTIVE.load(core::sync::atomic::Ordering::Acquire);
        let extra_rflags: u64 = if preempt_on { 0x200 } else { 0 };
        unsafe {
            let trap_top =
                core::ptr::addr_of!(X86_USER_TRAP_STACK.0) as u64 + USER_TRAP_STACK_SIZE as u64;
            (*TABLES.0.get()).tss.set_rsp0(trap_top);
            if preempt_on {
                super::X86_64Hal::arm_user_quantum();
            }
            // 確保 IA32_EFER.SCE (bit 0) 關閉，使 Ring-3 `syscall (0F 05)` 穩定經 #UD 進入微核心 Linux 人格翻譯層
            {
                let efer_lo: u32;
                let efer_hi: u32;
                core::arch::asm!(
                    "rdmsr",
                    in("ecx") 0xC000_0080u32,
                    out("eax") efer_lo,
                    out("edx") efer_hi,
                    options(nomem, nostack, preserves_flags)
                );
                if (efer_lo & 1) != 0 {
                    let cleared = efer_lo & !1u32;
                    core::arch::asm!(
                        "wrmsr",
                        in("ecx") 0xC000_0080u32,
                        in("eax") cleared,
                        in("edx") efer_hi,
                        options(nomem, nostack, preserves_flags)
                    );
                }
            }
            let user_cs: u64 = if entry_snapshot.is_compat32() { 0x23 } else { 0x2b };
            x86_enter_user_ctx(
                &raw const entry_snapshot,
                X86_SAVED_KERNEL_RSP.as_ptr(),
                trap_top,
                user_pt_root,
                extra_rflags,
                user_cs,
            );
            if preempt_on {
                super::X86_64Hal::disarm_user_quantum();
            }
        }
        *ctx = *X86_ACTIVE_USER_CTX.lock();
        let res = *X86_USER_OUTCOME.lock();
        res
    }
}

#[cfg(target_arch = "x86_64")]
impl ArchHal for X86_64Hal {
    fn arch_name() -> &'static str { "x86_64" }

    fn early_init() {
        #[cfg(target_os = "none")]
        unsafe {
            Self::outb(0x3F8 + 1, 0x00);
            Self::outb(0x3F8 + 3, 0x80);
            Self::outb(0x3F8 + 0, 0x01);
            Self::outb(0x3F8 + 1, 0x00);
            Self::outb(0x3F8 + 3, 0x03);
            Self::outb(0x3F8 + 2, 0xC7);
        }
    }

    fn debug_write_str(s: &str) {
        #[cfg(target_os = "none")]
        for &b in s.as_bytes() {
            unsafe {
                while (Self::inb(0x3F8 + 5) & 0x20) == 0 {}
                Self::outb(0x3F8, b);
            }
        }
        fb_console::write_str(s);
    }

    fn init_fb_console(fb: Option<FramebufferInfo>, hhdm_offset: usize) {
        fb_console::init(fb, hhdm_offset);
    }

    fn init_trap_handling() {
        #[cfg(target_os = "none")]
        x86_64_traps::init_gdt_tss_idt();
    }

    fn trigger_test_breakpoint() {
        #[cfg(target_os = "none")]
        unsafe {
            core::arch::asm!("int3", options(nostack, preserves_flags));
        }
    }

    fn advance_ip_past_trap(event: &mut TrapEvent) {
        // x86_64 int3 (#BP) 硬體已推進 RIP，instruction_len 為 0 時不重複推進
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
        let _ = handoff.acpi_rsdp_phys;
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
        unsafe { core::arch::asm!("mfence", options(nostack, preserves_flags)); }
    }

    fn apply_thread_arch_config(cfg: &ThreadArchConfig) -> Result<bool, HalError> {
        let _ = (cfg.host_runtime_tls, cfg.guest_app_tls);
        Ok(true)
    }

    fn scrub_crypto_registers() {}

    fn tee_invoke(req: &TeeInvocation) -> Result<u64, HalError> {
        match req.provider {
            TeeProviderId::DiscreteTpm2 | TeeProviderId::CustomCryptoChip0 => Ok(0),
            _ => Err(HalError::UnsupportedFeature),
        }
    }

    fn current_kernel_pt_root() -> PhysAddr {
        #[cfg(target_os = "none")]
        {
            let cr3: u64;
            unsafe {
                core::arch::asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags));
            }
            cr3 & 0x000F_FFFF_FFFF_F000
        }
        #[cfg(not(target_os = "none"))]
        { 0 }
    }

    fn mmu_mode() -> ArchMmuMode {
        #[cfg(target_os = "none")]
        {
            let cr4: u64;
            let efer_lo: u32;
            unsafe {
                core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
                core::arch::asm!(
                    "rdmsr",
                    in("ecx") 0xC000_0080u32,
                    out("eax") efer_lo,
                    out("edx") _,
                    options(nomem, nostack, preserves_flags)
                );
            }
            let levels = if (cr4 & (1 << 12)) != 0 { 5 } else { 4 };
            let nx_enabled = (efer_lo & (1 << 11)) != 0;
            ArchMmuMode::X86_64 { levels, nx_enabled }
        }
        #[cfg(not(target_os = "none"))]
        { ArchMmuMode::X86_64 { levels: 4, nx_enabled: true } }
    }

    fn tlb_flush_page(vaddr: u64) {
        #[cfg(target_os = "none")]
        unsafe {
            core::arch::asm!("invlpg [{}]", in(reg) vaddr, options(nostack, preserves_flags));
        }
        let _ = vaddr;
    }

    fn probe_alias_u64(vaddr_write: u64, vaddr_read: u64, pattern: u64) -> u64 {
        #[cfg(target_os = "none")]
        unsafe {
            let w = core::ptr::with_exposed_provenance_mut::<u64>(vaddr_write as usize);
            let r = core::ptr::with_exposed_provenance::<u64>(vaddr_read as usize);
            w.write_volatile(pattern);
            core::arch::asm!("mfence", options(nostack, preserves_flags));
            r.read_volatile()
        }
        #[cfg(not(target_os = "none"))]
        {
            let _ = (vaddr_write, vaddr_read);
            pattern
        }
    }

    fn timer_mmio_spec() -> TimerMmioSpec {
        #[cfg(target_os = "none")]
        {
            let msr = unsafe { Self::rdmsr(0x1B) };
            if (msr & (1 << 10)) != 0 {
                TimerMmioSpec { phys_addrs: [0; 4], count: 0 }
            } else {
                let base = msr & 0x000F_FFFF_FFFF_F000;
                TimerMmioSpec {
                    phys_addrs: [base, 0, 0, 0],
                    count: 1,
                }
            }
        }
        #[cfg(not(target_os = "none"))]
        { TimerMmioSpec { phys_addrs: [0; 4], count: 0 } }
    }

    fn timer_backend_name() -> &'static str {
        if X86_USE_X2APIC.load(core::sync::atomic::Ordering::Acquire) {
            "x2APIC-Timer"
        } else {
            "xAPIC-Timer"
        }
    }

    fn register_timer_hook(hook: fn()) {
        register_global_timer_hook(hook);
    }

    fn timer_init(mmio_vaddrs: &[u64], hz: u32) -> Result<(), HalError> {
        #[cfg(target_os = "none")]
        unsafe {
            // 徹底屏蔽舊式 8259 PIC，由 Local APIC 獨立掌管計時器中斷
            Self::outb(0x21, 0xFF);
            Self::outb(0xA1, 0xFF);

            let mut msr = Self::rdmsr(0x1B);
            if (msr & (1 << 11)) == 0 {
                msr |= 1 << 11;
                Self::wrmsr(0x1B, msr);
            }

            // QEMU LAPIC 基準時脈約 1GHz，除頻 16 => 62.5MHz
            let initial_count = (62_500_000u32 / hz.max(1)).max(10_000);
            X86_TIMER_INIT_COUNT.store(initial_count, core::sync::atomic::Ordering::Release);
            let lvt_periodic: u32 = (1 << 17) | 32;

            if (msr & (1 << 10)) != 0 {
                X86_USE_X2APIC.store(true, core::sync::atomic::Ordering::Release);
                Self::wrmsr(0x80F, 0x1FF); // SVR: Enable + Spurious 0xFF
                Self::wrmsr(0x808, 0);     // TPR: Accept all
                Self::wrmsr(0x83E, 0x3);   // Divide by 16
                Self::wrmsr(0x832, lvt_periodic as u64);
                Self::wrmsr(0x838, initial_count as u64);
            } else {
                let vaddr = *mmio_vaddrs.first().ok_or(HalError::InvalidAlignment)? as usize;
                if vaddr == 0 {
                    return Err(HalError::InvalidAlignment);
                }
                X86_USE_X2APIC.store(false, core::sync::atomic::Ordering::Release);
                X86_LAPIC_VADDR.store(vaddr, core::sync::atomic::Ordering::Release);

                let wr = |off: usize, val: u32| {
                    core::ptr::with_exposed_provenance_mut::<u32>(vaddr + off).write_volatile(val);
                };
                wr(0x0F0, 0x1FF); // SVR
                wr(0x080, 0);     // TPR
                wr(0x3E0, 0x3);   // Divide by 16
                wr(0x320, lvt_periodic);
                wr(0x380, initial_count);
            }
            Ok(())
        }
        #[cfg(not(target_os = "none"))]
        {
            let _ = (mmio_vaddrs, hz);
            Ok(())
        }
    }

    fn timer_stop() {
        #[cfg(target_os = "none")]
        unsafe {
            core::arch::asm!("cli", options(nomem, nostack));
            let masked: u32 = (1 << 16) | 32;
            if X86_USE_X2APIC.load(core::sync::atomic::Ordering::Acquire) {
                Self::wrmsr(0x832, masked as u64);
                Self::wrmsr(0x838, 0);
            } else {
                let base = X86_LAPIC_VADDR.load(core::sync::atomic::Ordering::Acquire);
                if base != 0 {
                    core::ptr::with_exposed_provenance_mut::<u32>(base + 0x320).write_volatile(masked);
                    core::ptr::with_exposed_provenance_mut::<u32>(base + 0x380).write_volatile(0);
                }
            }
        }
    }

    fn enable_irq() {
        #[cfg(target_os = "none")]
        unsafe { core::arch::asm!("sti", options(nomem, nostack)); }
    }

    fn disable_irq() {
        #[cfg(target_os = "none")]
        unsafe { core::arch::asm!("cli", options(nomem, nostack)); }
    }

    fn set_user_preempt_enabled(enabled: bool) {
        USER_PREEMPT_ACTIVE.store(enabled, core::sync::atomic::Ordering::Release);
        #[cfg(target_os = "none")]
        Self::disarm_user_quantum();
    }

    fn user_code_arch_id() -> u8 { 1 }
    fn clone_kernel_upper_half_needed() -> bool { true }
    fn sync_user_code_frame(_paddr: PhysAddr) {
        Self::sync_icache_all();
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
            Ok(x86_64_traps::run_user_ctx(ctx, user_pt_root))
        }
        #[cfg(not(target_os = "none"))]
        {
            let _ = (ctx, user_pt_root);
            Err(HalError::UnsupportedFeature)
        }
    }

    fn wait_for_interrupt() {
        #[cfg(target_os = "none")]
        unsafe { core::arch::asm!("hlt", options(nomem, nostack, preserves_flags)); }
    }
}
