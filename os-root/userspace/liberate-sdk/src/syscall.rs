//! Liberate User-Space 系統呼叫與 8 大架構定義（`#![no_std]`）

pub use abi::ipc_proto::{
    TargetCpuArch, USER_ABI_CANVAS_VADDR, USER_ABI_DEFAULT_CODE_VADDR, USER_ABI_ELF_MAX_VADDR,
    USER_ABI_ELF_MIN_VADDR, USER_ABI_GUARD_VADDR, USER_ABI_HEAP_PAGES, USER_ABI_HEAP_SIZE,
    USER_ABI_HEAP_VADDR, USER_ABI_INSPECT_CANVAS_BASE, USER_ABI_INSPECT_HEAP_BASE,
    USER_ABI_INSPECT_HEAP_SIZE, USER_ABI_INSPECT_CTRL_BASE, USER_ABI_INSPECT_MAILBOX_BASE, USER_ABI_INSPECT_STACK_TOP,
    AT_BASE, AT_CLKTCK, AT_EGID, AT_ENTRY, AT_EUID, AT_EXECFN, AT_FLAGS, AT_GID, AT_HWCAP,
    AT_NULL, AT_PAGESZ, AT_PHDR, AT_PHENT, AT_PHNUM, AT_PLATFORM, AT_RANDOM, AT_SECURE, AT_UID,
    USER_ABI_CTRL_VADDR, USER_ABI_MAILBOX_VADDR, USER_ABI_PAGE_SIZE, USER_ABI_STACK_PAGES,
    USER_ABI_STACK_SIZE, USER_ABI_STACK_VADDR,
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

    #[cfg(all(target_os = "none", target_arch = "hexagon"))]
    unsafe {
        let mut r0: i32 = args[0] as i32;
        core::arch::asm!(
            "trap0(#1)",
            inlateout("r0") r0,
            in("r1") args[1] as u32,
            in("r2") args[2] as u32,
            in("r3") args[3] as u32,
            in("r4") args[4] as u32,
            in("r5") args[5] as u32,
            in("r6") nr as u32,
            options(nostack)
        );
        r0 as i64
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

#[inline]
pub fn sys_ipc_call(endpoint: u64, arg1: u64, arg2: u64, arg3: u64) -> i64 {
    raw_syscall(SYS_IPC_CALL, [endpoint, arg1, arg2, arg3, 0, 0])
}

/// 共享信箱尾部受控 VFS IPC 區間（`0x700..0xFA0`，與 `SandboxWindow` `0x000..0x700` 完全分離）
pub const VFS_IPC_REGION_OFFSET: usize = abi::ipc_proto::MAILBOX_OFF_VFS_MAGIC;
pub const VFS_IPC_PATH_OFFSET: usize = abi::ipc_proto::MAILBOX_OFF_VFS_PATH;
pub const VFS_IPC_DATA_OFFSET: usize = abi::ipc_proto::MAILBOX_OFF_VFS_DATA;
pub const VFS_IPC_DATA_CAP: usize = abi::ipc_proto::MAILBOX_VFS_DATA_CAP;
pub const VFS_IPC_REGION_LEN: usize = (abi::ipc_proto::MAILBOX_OFF_VFS_DATA + abi::ipc_proto::MAILBOX_VFS_DATA_CAP) - VFS_IPC_REGION_OFFSET;

/// 安全封裝受控 VFS IPC 信箱區間交換，讓上層 `liberate_sdk::fs` 維持 `#![forbid(unsafe_code)]`
pub fn transact_vfs_mailbox_ipc(region: &mut [u8]) -> i64 {
    if region.len() != VFS_IPC_REGION_LEN {
        return abi::ipc_proto::VFS_IPC_ERR_EINVAL as i64;
    }
    #[cfg(target_os = "none")]
    {
        use core::sync::atomic::{compiler_fence, Ordering};
        let addr = (USER_ABI_MAILBOX_VADDR as usize) + VFS_IPC_REGION_OFFSET;
        unsafe {
            let dst: *mut u8 = core::ptr::without_provenance_mut(addr);
            core::ptr::copy_nonoverlapping(region.as_ptr(), dst, VFS_IPC_REGION_LEN);
        }
        compiler_fence(Ordering::Release);
        let ret = sys_ipc_call(abi::ipc_proto::USER_IPC_ENDPOINT_VFS, 0, 0, 0);
        compiler_fence(Ordering::Acquire);
        unsafe {
            let src: *const u8 = core::ptr::without_provenance(addr);
            core::ptr::copy_nonoverlapping(src, region.as_mut_ptr(), VFS_IPC_REGION_LEN);
        }
        ret
    }
    #[cfg(not(target_os = "none"))]
    {
        let _ = region;
        abi::ipc_proto::VFS_IPC_ERR_EIO as i64
    }
}

/// 系統字型引擎 IPC 標頭長度（`0x700..0x740`，共 64 位元組）
pub const FONT_IPC_HEADER_LEN: usize =
    abi::ipc_proto::MAILBOX_OFF_FONT_TEXT - abi::ipc_proto::MAILBOX_OFF_FONT_MAGIC;

/// 零堆積配置封裝系統字型 IPC（`"FNT1"`），直通核心唯一掛載的 JetBrains Mono / Inter / Noto CJK 引擎
pub fn transact_font_mailbox_ipc(header: &mut [u8; FONT_IPC_HEADER_LEN], text: &[u8]) -> i64 {
    let clamped_len = text.len().min(abi::ipc_proto::MAILBOX_FONT_TEXT_CAP);
    #[cfg(target_os = "none")]
    {
        use core::sync::atomic::{compiler_fence, Ordering};
        let hdr_addr = (USER_ABI_MAILBOX_VADDR as usize) + abi::ipc_proto::MAILBOX_OFF_FONT_MAGIC;
        let txt_addr = (USER_ABI_MAILBOX_VADDR as usize) + abi::ipc_proto::MAILBOX_OFF_FONT_TEXT;
        unsafe {
            let hdr_dst: *mut u8 = core::ptr::without_provenance_mut(hdr_addr);
            core::ptr::copy_nonoverlapping(header.as_ptr(), hdr_dst, FONT_IPC_HEADER_LEN);
            if clamped_len > 0 {
                let txt_dst: *mut u8 = core::ptr::without_provenance_mut(txt_addr);
                core::ptr::copy_nonoverlapping(text.as_ptr(), txt_dst, clamped_len);
            }
        }
        compiler_fence(Ordering::Release);
        let ret = sys_ipc_call(abi::ipc_proto::USER_IPC_ENDPOINT_FONT, 0, 0, 0);
        compiler_fence(Ordering::Acquire);
        unsafe {
            let hdr_src: *const u8 = core::ptr::without_provenance(hdr_addr);
            core::ptr::copy_nonoverlapping(hdr_src, header.as_mut_ptr(), FONT_IPC_HEADER_LEN);
        }
        ret
    }
    #[cfg(not(target_os = "none"))]
    {
        let _ = (header, clamped_len);
        0
    }
}

/// 從 4 KiB 擴展控制頁 (`USER_ABI_CTRL_VADDR`) 安全讀取啟動目標檔案路徑，回傳位元組長度
pub fn read_ctrl_open_path(out: &mut [u8; abi::ipc_proto::CTRL_OPEN_PATH_CAP]) -> usize {
    #[cfg(target_os = "none")]
    {
        use abi::ipc_proto::{
            CTRL_OFF_MAGIC, CTRL_OFF_OPEN_PATH, CTRL_OFF_OPEN_PATH_LEN, CTRL_OPEN_PATH_CAP,
            USER_CTRL_PAGE_MAGIC,
        };
        use core::sync::atomic::{compiler_fence, Ordering};

        compiler_fence(Ordering::Acquire);
        let base = USER_ABI_CTRL_VADDR as usize;
        let magic = unsafe {
            let p: *const [u8; 4] = core::ptr::without_provenance(base + CTRL_OFF_MAGIC);
            u32::from_le_bytes(core::ptr::read_volatile(p))
        };
        if magic != USER_CTRL_PAGE_MAGIC {
            return 0;
        }
        let raw_len = unsafe {
            let p: *const [u8; 4] = core::ptr::without_provenance(base + CTRL_OFF_OPEN_PATH_LEN);
            u32::from_le_bytes(core::ptr::read_volatile(p))
        } as usize;
        let n = raw_len.min(CTRL_OPEN_PATH_CAP);
        if n > 0 {
            unsafe {
                let src: *const u8 = core::ptr::without_provenance(base + CTRL_OFF_OPEN_PATH);
                core::ptr::copy_nonoverlapping(src, out.as_mut_ptr(), n);
            }
        }
        n
    }
    #[cfg(not(target_os = "none"))]
    {
        let _ = out;
        0
    }
}

/// 從 4 KiB 擴展控制頁免鎖消費待處理之 UTF-8 IME 提交字串並寫回 `ACK_SEQ`
pub fn poll_ctrl_ime_commit(out: &mut [u8; abi::ipc_proto::CTRL_IME_TEXT_CAP]) -> usize {
    #[cfg(target_os = "none")]
    {
        use abi::ipc_proto::{
            CTRL_IME_TEXT_CAP, CTRL_OFF_IME_ACK_SEQ, CTRL_OFF_IME_LEN, CTRL_OFF_IME_SEQ,
            CTRL_OFF_IME_TEXT, CTRL_OFF_MAGIC, USER_CTRL_PAGE_MAGIC,
        };
        use core::sync::atomic::{compiler_fence, Ordering};

        compiler_fence(Ordering::Acquire);
        let base = USER_ABI_CTRL_VADDR as usize;
        let magic = unsafe {
            let p: *const [u8; 4] = core::ptr::without_provenance(base + CTRL_OFF_MAGIC);
            u32::from_le_bytes(core::ptr::read_volatile(p))
        };
        if magic != USER_CTRL_PAGE_MAGIC {
            return 0;
        }
        let seq = unsafe {
            let p: *const [u8; 4] = core::ptr::without_provenance(base + CTRL_OFF_IME_SEQ);
            u32::from_le_bytes(core::ptr::read_volatile(p))
        };
        let ack = unsafe {
            let p: *const [u8; 4] = core::ptr::without_provenance(base + CTRL_OFF_IME_ACK_SEQ);
            u32::from_le_bytes(core::ptr::read_volatile(p))
        };
        if seq == ack {
            return 0;
        }
        let raw_len = unsafe {
            let p: *const [u8; 4] = core::ptr::without_provenance(base + CTRL_OFF_IME_LEN);
            u32::from_le_bytes(core::ptr::read_volatile(p))
        } as usize;
        let n = raw_len.min(CTRL_IME_TEXT_CAP);
        if n > 0 {
            unsafe {
                let src: *const u8 = core::ptr::without_provenance(base + CTRL_OFF_IME_TEXT);
                core::ptr::copy_nonoverlapping(src, out.as_mut_ptr(), n);
            }
        }
        compiler_fence(Ordering::Release);
        unsafe {
            let p: *mut [u8; 4] = core::ptr::without_provenance_mut(base + CTRL_OFF_IME_ACK_SEQ);
            core::ptr::write_volatile(p, seq.to_le_bytes());
        }
        n
    }
    #[cfg(not(target_os = "none"))]
    {
        let _ = out;
        0
    }
}

/// 從 4 KiB 擴展控制頁讀取組字中 UTF-8 預覽字串（無則回傳 0）
pub fn read_ctrl_ime_preedit(out: &mut [u8; abi::ipc_proto::CTRL_IME_PREEDIT_CAP]) -> usize {
    #[cfg(target_os = "none")]
    {
        use abi::ipc_proto::{
            CTRL_IME_PREEDIT_CAP, CTRL_OFF_IME_PREEDIT, CTRL_OFF_IME_PREEDIT_LEN, CTRL_OFF_MAGIC,
            USER_CTRL_PAGE_MAGIC,
        };
        use core::sync::atomic::{compiler_fence, Ordering};

        compiler_fence(Ordering::Acquire);
        let base = USER_ABI_CTRL_VADDR as usize;
        let magic = unsafe {
            let p: *const [u8; 4] = core::ptr::without_provenance(base + CTRL_OFF_MAGIC);
            u32::from_le_bytes(core::ptr::read_volatile(p))
        };
        if magic != USER_CTRL_PAGE_MAGIC {
            return 0;
        }
        let raw_len = unsafe {
            let p: *const [u8; 4] = core::ptr::without_provenance(base + CTRL_OFF_IME_PREEDIT_LEN);
            u32::from_le_bytes(core::ptr::read_volatile(p))
        } as usize;
        let n = raw_len.min(CTRL_IME_PREEDIT_CAP);
        if n > 0 {
            unsafe {
                let src: *const u8 = core::ptr::without_provenance(base + CTRL_OFF_IME_PREEDIT);
                core::ptr::copy_nonoverlapping(src, out.as_mut_ptr(), n);
            }
        }
        n
    }
    #[cfg(not(target_os = "none"))]
    {
        let _ = out;
        0
    }
}

/// 向 4 KiB 擴展控制頁回報沙盒游標於畫布內之相對座標（供桌面殼浮動候選窗貼齊游標）
pub fn write_ctrl_ime_spot(x: u32, y: u32) {
    #[cfg(target_os = "none")]
    {
        use abi::ipc_proto::{
            CTRL_OFF_IME_SPOT_X, CTRL_OFF_IME_SPOT_Y, CTRL_OFF_MAGIC, USER_CTRL_PAGE_MAGIC,
        };
        use core::sync::atomic::{compiler_fence, Ordering};

        let base = USER_ABI_CTRL_VADDR as usize;
        let magic = unsafe {
            let p: *const [u8; 4] = core::ptr::without_provenance(base + CTRL_OFF_MAGIC);
            u32::from_le_bytes(core::ptr::read_volatile(p))
        };
        if magic != USER_CTRL_PAGE_MAGIC {
            return;
        }
        unsafe {
            let px: *mut [u8; 4] = core::ptr::without_provenance_mut(base + CTRL_OFF_IME_SPOT_X);
            let py: *mut [u8; 4] = core::ptr::without_provenance_mut(base + CTRL_OFF_IME_SPOT_Y);
            core::ptr::write_volatile(px, x.to_le_bytes());
            core::ptr::write_volatile(py, y.to_le_bytes());
        }
        compiler_fence(Ordering::Release);
    }
    #[cfg(not(target_os = "none"))]
    {
        let _ = (x, y);
    }
}
