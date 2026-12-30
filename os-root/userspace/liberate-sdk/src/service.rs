//! Liberate User-Space 無頭系統服務執行期（`#![no_std]`，支援 6 大架構與故障注入）

#[cfg(not(target_os = "none"))]
use alloc::vec;
#[cfg(not(target_os = "none"))]
use alloc::vec::Vec;
use core::cell::UnsafeCell;

pub use abi::ipc_proto::{
    VfsBlkOp, VfsBlkShmHeader, VfsRpcHeader, VfsRpcOp, VfsWireDirEntry, VfsWireInstalledPkg,
    USER_VFS_BLK_HEADER_BYTES, USER_VFS_BLK_MAX_BYTES, USER_VFS_BLK_MAX_SECTORS,
    USER_VFS_BLK_SHM_PAGES, USER_VFS_BLK_SHM_SIZE, USER_VFS_BLK_SHM_VADDR,
    USER_VFS_FAULT_INJECT_VADDR, USER_VFS_RPC_HEADER_BYTES, USER_VFS_RPC_MAX_DATA,
    USER_VFS_RPC_MAX_PATH, USER_VFS_RPC_SHM_PAGES, USER_VFS_RPC_SHM_SIZE, USER_VFS_RPC_SHM_VADDR,
    VFS_BLK_SHM_MAGIC, VFS_BLK_SHM_VERSION, VFS_IPC_MODE_READY_WAIT, VFS_IPC_MODE_REPLY_WAIT,
    VFS_RPC_ERR_ALREADY_EXISTS, VFS_RPC_ERR_BAD_PROTOCOL, VFS_RPC_ERR_CANNOT_REMOVE_ROOT,
    VFS_RPC_ERR_CORRUPT_METADATA, VFS_RPC_ERR_DIR_NOT_EMPTY, VFS_RPC_ERR_DISK_TOO_SMALL,
    VFS_RPC_ERR_FILE_TOO_LARGE, VFS_RPC_ERR_INODE_TABLE_FULL, VFS_RPC_ERR_INVALID_PATH,
    VFS_RPC_ERR_IO, VFS_RPC_ERR_IS_A_DIR, VFS_RPC_ERR_LBP_BUF_TOO_SMALL,
    VFS_RPC_ERR_LBP_EXEC_VIOLATION, VFS_RPC_ERR_LBP_ID_MISMATCH, VFS_RPC_ERR_LBP_INTEGRITY,
    VFS_RPC_ERR_LBP_INVALID_BIN, VFS_RPC_ERR_LBP_INVALID_ID, VFS_RPC_ERR_LBP_INVALID_MAGIC,
    VFS_RPC_ERR_LBP_INVALID_MANIFEST, VFS_RPC_ERR_LBP_INVALID_VER, VFS_RPC_ERR_LBP_NOT_FOUND,
    VFS_RPC_ERR_LBP_PAYLOAD_TOO_LARGE, VFS_RPC_ERR_LBP_PROTECTED_SYS, VFS_RPC_ERR_LBP_TRUNCATED,
    VFS_RPC_ERR_LBP_UNSUPPORTED_VER, VFS_RPC_ERR_NAME_TOO_LONG, VFS_RPC_ERR_NOT_A_DIR,
    VFS_RPC_ERR_NOT_FOUND, VFS_RPC_ERR_NOT_MOUNTED, VFS_RPC_ERR_NO_SPACE,
    VFS_RPC_ERR_SERVICE_RESTARTED, VFS_RPC_OK, VFS_RPC_SHM_MAGIC, VFS_RPC_SHM_VERSION,
    VFS_RPC_WRITE_FLAG_TRUNCATE_AT_END, VFS_SVC_CAP_BLK_EP, VFS_SVC_CAP_RPC_EP,
    VFS_WIRE_DIR_ENTRY_BYTES, VFS_WIRE_INSTALLED_PKG_BYTES, VFS_WIRE_MAX_NAME_BYTES,
};

#[cfg(target_os = "none")]
use crate::syscall::SYS_IPC_CALL;
use crate::syscall::{raw_syscall, SYS_IPC_RECV};

/// 將大型服務狀態直接置於 ELF `.bss` 區段，避免佔用 16 KiB User Stack
pub struct ServiceStaticCell<T>(UnsafeCell<T>);

// SAFETY: 微核心單執行緒無頭服務由 `_start` 獨佔存取其自身 `.bss` 實例
unsafe impl<T> Sync for ServiceStaticCell<T> {}

impl<T> ServiceStaticCell<T> {
    pub const fn new(val: T) -> Self {
        Self(UnsafeCell::new(val))
    }

    #[inline]
    pub const fn get(&self) -> *mut T {
        self.0.get()
    }
}

/// 無頭系統服務之共享 VMO 視窗與受控底層 IPC 橋接上下文
pub struct ServiceShmContext<'a> {
    rpc_shm: &'a mut [u8],
    blk_shm: &'a mut [u8],
    blk_dispatch: &'a mut dyn FnMut(&mut [u8]) -> i32,
    fault_injected: bool,
}

impl<'a> ServiceShmContext<'a> {
    #[cfg(not(target_os = "none"))]
    pub fn with_test_buffers<F, R>(
        rpc_backing: &'a mut Vec<u8>,
        blk_backing: &'a mut Vec<u8>,
        blk_handler: &'a mut dyn FnMut(&mut [u8]) -> i32,
        f: F,
    ) -> R
    where
        F: FnOnce(&mut ServiceShmContext<'_>) -> R,
    {
        if rpc_backing.len() < USER_VFS_RPC_SHM_SIZE {
            *rpc_backing = vec![0u8; USER_VFS_RPC_SHM_SIZE];
        }
        if blk_backing.len() < USER_VFS_BLK_SHM_SIZE {
            *blk_backing = vec![0u8; USER_VFS_BLK_SHM_SIZE];
        }
        let mut ctx = ServiceShmContext {
            rpc_shm: &mut rpc_backing[..USER_VFS_RPC_SHM_SIZE],
            blk_shm: &mut blk_backing[..USER_VFS_BLK_SHM_SIZE],
            blk_dispatch: blk_handler,
            fault_injected: false,
        };
        f(&mut ctx)
    }

    #[inline]
    pub fn rpc_bytes(&self) -> &[u8] {
        self.rpc_shm
    }

    #[inline]
    pub fn rpc_bytes_mut(&mut self) -> &mut [u8] {
        self.rpc_shm
    }

    #[inline]
    pub fn rpc_header_and_data_mut(&mut self) -> (&mut [u8], &mut [u8]) {
        self.rpc_shm.split_at_mut(USER_VFS_RPC_HEADER_BYTES)
    }

    #[inline]
    pub fn blk_bytes(&self) -> &[u8] {
        self.blk_shm
    }

    #[inline]
    pub fn blk_bytes_mut(&mut self) -> &mut [u8] {
        self.blk_shm
    }

    /// 透過 `VFS_SVC_CAP_BLK_EP` 發送同步磁區 I/O IPC 呼叫
    #[inline]
    pub fn invoke_block_ipc(&mut self) -> i32 {
        (self.blk_dispatch)(self.blk_shm)
    }

    #[inline]
    pub const fn was_fault_injected(&self) -> bool {
        self.fault_injected
    }

    /// 故障注入：於裸機 User Space 故意讀取 Supervisor-only 防護頁 `0x00C0_0042`，觸發硬體 MMU `#PF`
    pub fn trigger_fault_injection(&mut self) -> i32 {
        self.fault_injected = true;
        #[cfg(target_os = "none")]
        unsafe {
            core::ptr::write_volatile((USER_VFS_FAULT_INJECT_VADDR as usize) as *mut u8, 0xFE);
            let _trap = core::ptr::read_volatile((USER_VFS_FAULT_INJECT_VADDR as usize) as *const u8);
        }
        VFS_RPC_ERR_SERVICE_RESTARTED
    }
}

pub trait LiberateHeadlessService {
    fn handle_rpc_turn(&mut self, shm: &mut ServiceShmContext<'_>) -> i32;
}

#[inline]
pub fn sys_service_ready_wait() -> i64 {
    raw_syscall(
        SYS_IPC_RECV,
        [VFS_SVC_CAP_RPC_EP, VFS_IPC_MODE_READY_WAIT, 0, 0, 0, 0],
    )
}

#[inline]
pub fn sys_service_reply_wait(status: i32, req_seq: u32) -> i64 {
    raw_syscall(
        SYS_IPC_RECV,
        [
            VFS_SVC_CAP_RPC_EP,
            VFS_IPC_MODE_REPLY_WAIT,
            (status as u32) as u64,
            req_seq as u64,
            0,
            0,
        ],
    )
}

#[cfg(target_os = "none")]
pub fn run_live_headless_service_loop<S: LiberateHeadlessService>(svc: &mut S) -> ! {
    // SAFETY: ServiceSupervisor 在啟動服務前已將獨立共享 VMO 映射於固定服務 VMAR 位址
    let rpc_shm: &mut [u8] = unsafe {
        core::slice::from_raw_parts_mut((USER_VFS_RPC_SHM_VADDR as usize) as *mut u8, USER_VFS_RPC_SHM_SIZE)
    };
    let blk_shm: &mut [u8] = unsafe {
        core::slice::from_raw_parts_mut((USER_VFS_BLK_SHM_VADDR as usize) as *mut u8, USER_VFS_BLK_SHM_SIZE)
    };
    let mut hw_blk = |buf: &mut [u8]| -> i32 {
        let Some(hdr) = VfsBlkShmHeader::read_from_shm(buf) else {
            return VFS_RPC_ERR_BAD_PROTOCOL;
        };
        let rc = raw_syscall(
            SYS_IPC_CALL,
            [
                VFS_SVC_CAP_BLK_EP,
                hdr.op as u64,
                (hdr.start_lba & 0xFFFF_FFFF) as u64,
                (hdr.start_lba >> 32) as u64,
                hdr.sector_count as u64,
                0,
            ],
        );
        rc as i32
    };
    let mut shm_ctx = ServiceShmContext {
        rpc_shm,
        blk_shm,
        blk_dispatch: &mut hw_blk,
        fault_injected: false,
    };

    let _ = sys_service_ready_wait();
    loop {
        let req_seq = VfsRpcHeader::read_from_shm(shm_ctx.rpc_bytes())
            .map(|h| h.req_seq)
            .unwrap_or(0);
        let status = svc.handle_rpc_turn(&mut shm_ctx);
        let _ = sys_service_reply_wait(status, req_seq);
    }
}

#[macro_export]
macro_rules! liberate_service_main {
    ($state_ty:ty, $init_expr:expr) => {
        const _: fn(&mut $state_ty, &mut $crate::service::ServiceShmContext<'_>) -> i32 =
            <$state_ty as $crate::service::LiberateHeadlessService>::handle_rpc_turn;

        #[cfg(not(target_os = "none"))]
        fn main() {
            static HOST_CHK: $crate::service::ServiceStaticCell<$state_ty> =
                $crate::service::ServiceStaticCell::new($init_expr);
            let _ = HOST_CHK.get();
        }

        #[cfg(target_os = "none")]
        #[doc(hidden)]
        #[allow(unsafe_code)]
        mod __liberate_service_boot_rt {
            use super::*;

            static SERVICE_INSTANCE: $crate::service::ServiceStaticCell<$state_ty> =
                $crate::service::ServiceStaticCell::new($init_expr);

            #[cfg(target_arch = "x86_64")]
            core::arch::global_asm!(
                ".section .text.boot, \"ax\"",
                ".global _start",
                "_start:",
                "and rsp, -16",
                "call __liberate_service_entry",
                "2: jmp 2b",
            );

            #[cfg(target_arch = "aarch64")]
            core::arch::global_asm!(
                ".section .text.boot, \"ax\"",
                ".global _start",
                "_start:",
                "mov x29, #0",
                "bl __liberate_service_entry",
                "2: b 2b",
            );

            #[cfg(target_arch = "riscv64")]
            core::arch::global_asm!(
                ".section .text.boot, \"ax\"",
                ".global _start",
                "_start:",
                "mv s0, zero",
                "call __liberate_service_entry",
                "2: j 2b",
            );

            #[cfg(target_arch = "riscv32")]
            core::arch::global_asm!(
                ".section .text.boot, \"ax\"",
                ".global _start",
                "_start:",
                "mv s0, zero",
                "call __liberate_service_entry",
                "2: j 2b",
            );

            #[cfg(target_arch = "loongarch64")]
            core::arch::global_asm!(
                ".section .text.boot, \"ax\"",
                ".global _start",
                "_start:",
                "move $fp, $zero",
                "bl __liberate_service_entry",
                "2: b 2b",
            );

            #[cfg(target_arch = "s390x")]
            core::arch::global_asm!(
                ".section .text.boot, \"ax\"",
                ".balign 8",
                ".global _start",
                "_start:",
                "nill %r15, 0xfff0",
                "aghi %r15, -160",
                "xgr  %r0, %r0",
                "stg  %r0, 0(%r15)",
                "brasl %r14, __liberate_service_entry",
                "2: j 2b",
            );

            #[cfg(target_arch = "hexagon")]
            core::arch::global_asm!(
                ".section .text.boot, \"ax\"",
                ".balign 4",
                ".global _start",
                "_start:",
                "r29 = and(r29, #-16)",
                "r30 = #0",
                "call __liberate_service_entry",
                "2: jump 2b",
            );

            #[unsafe(no_mangle)]
            pub extern "C" fn __liberate_service_entry() -> ! {
                // SAFETY: 單執行緒服務唯一入口，狀態位於 .bss 靜態區段，不消耗 16 KiB User Stack
                let svc: &mut $state_ty = unsafe { &mut *SERVICE_INSTANCE.get() };
                $crate::service::run_live_headless_service_loop(svc)
            }

            #[panic_handler]
            fn _panic(_info: &core::panic::PanicInfo) -> ! {
                $crate::syscall::sys_exit(-1)
            }
        }
    };
}
