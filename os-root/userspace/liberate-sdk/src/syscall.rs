//! Liberate User-Space 系統呼叫與 8 大架構定義（`#![no_std]`）

pub use abi::ipc_proto::{
    TargetCpuArch, USER_ABI_CANVAS_VADDR, USER_ABI_DEFAULT_CODE_VADDR, USER_ABI_ELF_MAX_VADDR,
    USER_ABI_ELF_MIN_VADDR, USER_ABI_GUARD_VADDR, USER_ABI_HEAP_PAGES, USER_ABI_HEAP_SIZE,
    USER_ABI_HEAP_VADDR, USER_ABI_INSPECT_CANVAS_BASE, USER_ABI_INSPECT_HEAP_BASE,
    USER_ABI_INSPECT_HEAP_SIZE, USER_ABI_INSPECT_MAILBOX_BASE, USER_ABI_INSPECT_STACK_TOP,
    USER_ABI_MAILBOX_VADDR, USER_ABI_PAGE_SIZE, USER_ABI_STACK_PAGES, USER_ABI_STACK_SIZE,
    USER_ABI_STACK_VADDR,
};

pub const SYS_YIELD: u64 = 0;
pub const SYS_THREAD_SPAWN: u64 = 1;
pub const SYS_THREAD_EXIT: u64 = 2;
pub const SYS_THREAD_SET_DUAL_TLS: u64 = 3;
pub const SYS_CAP_DERIVE: u64 = 4;
pub const SYS_CAP_REVOKE: u64 = 5;
pub const SYS_CAP_INSPECT: u64 = 6;
pub const SYS_IPC_SEND: u64 = 7;
pub const SYS_IPC_RECV: u64 = 8;
pub const SYS_IPC_CALL: u64 = 9;
pub const SYS_VMO_CREATE: u64 = 10;
pub const SYS_VMAR_MAP: u64 = 11;
pub const SYS_VMAR_UNMAP: u64 = 12;
pub const SYS_FAULT_HANDLER_BIND: u64 = 13;
pub const SYS_ICACHE_SYNC: u64 = 14;
pub const SYS_CRYPTO_SCRUB: u64 = 15;
pub const SYS_DEBUG_PING: u64 = 16;

/// 執行原生系統呼叫（x86_64: `int 0x80` / AArch64: `svc #0` / RISC-V 64: `ecall`）
#[inline]
pub fn raw_syscall(nr: u64, args: [u64; 6]) -> i64 {
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    unsafe {
        let mut ret: i64;
        core::arch::asm!(
            "int 0x80",
            inlateout("rax") nr as i64 => ret,
            in("rdi") args[0],
            in("rsi") args[1],
            in("rdx") args[2],
            in("r10") args[3],
            in("r8") args[4],
            in("r9") args[5],
            options(nostack)
        );
        ret
    }

    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    unsafe {
        let mut x0: i64 = args[0] as i64;
        core::arch::asm!(
            "svc #0",
            inlateout("x0") x0,
            in("x1") args[1],
            in("x2") args[2],
            in("x3") args[3],
            in("x4") args[4],
            in("x5") args[5],
            in("x8") nr,
            options(nostack)
        );
        x0
    }

    #[cfg(all(target_os = "none", target_arch = "riscv64"))]
    unsafe {
        let mut a0: i64 = args[0] as i64;
        core::arch::asm!(
            "ecall",
            inlateout("a0") a0,
            in("a1") args[1],
            in("a2") args[2],
            in("a3") args[3],
            in("a4") args[4],
            in("a5") args[5],
            in("a7") nr,
            options(nostack)
        );
        a0
    }

    #[cfg(all(target_os = "none", target_arch = "riscv32"))]
    unsafe {
        let mut a0: i32 = args[0] as i32;
        core::arch::asm!(
            "ecall",
            inlateout("a0") a0,
            in("a1") args[1] as u32,
            in("a2") args[2] as u32,
            in("a3") args[3] as u32,
            in("a4") args[4] as u32,
            in("a5") args[5] as u32,
            in("a7") nr as u32,
            options(nostack)
        );
        a0 as i64
    }

    #[cfg(all(target_os = "none", target_arch = "loongarch64"))]
    unsafe {
        let mut a0: i64 = args[0] as i64;
        core::arch::asm!(
            "syscall 0",
            inlateout("$a0") a0,
            in("$a1") args[1],
            in("$a2") args[2],
            in("$a3") args[3],
            in("$a4") args[4],
            in("$a5") args[5],
            in("$a7") nr,
            options(nostack)
        );
        a0
    }

    #[cfg(all(target_os = "none", target_arch = "s390x"))]
    unsafe {
        let mut r2: i64 = args[0] as i64;
        core::arch::asm!(
            "svc 0",
            in("r1") nr,
            inlateout("r2") r2,
            in("r3") args[1],
            in("r4") args[2],
            in("r5") args[3],
            in("r6") args[4],
            in("r7") args[5],
            options(nostack)
        );
        r2
    }

    #[cfg(not(target_os = "none"))]
    {
        let _ = (nr, args);
        0
    }
}

#[inline]
pub fn sys_yield() -> i64 {
    raw_syscall(SYS_YIELD, [0; 6])
}

#[inline]
pub fn sys_exit(code: i64) -> ! {
    let _ = raw_syscall(SYS_THREAD_EXIT, [code as u64, 0, 0, 0, 0, 0]);
    loop {
        core::hint::spin_loop();
    }
}

#[inline]
pub fn sys_inspect_geometry(subcmd: u64) -> u64 {
    raw_syscall(SYS_CAP_INSPECT, [subcmd, 0, 0, 0, 0, 0]).max(0) as u64
}

#[inline]
pub fn sys_debug_ping(tag: u64, cookie: u64) -> i64 {
    raw_syscall(SYS_DEBUG_PING, [tag, cookie, 0, 0, 0, 0])
}
