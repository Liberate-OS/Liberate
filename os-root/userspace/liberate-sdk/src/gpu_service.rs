//! Liberate User-Space 顯示系統服務執行期（`#![no_std]`，支援 6 大架構、零拷貝 ctrlq 視窗與故障注入）

#[cfg(not(target_os = "none"))]
use alloc::vec;
#[cfg(not(target_os = "none"))]
use alloc::vec::Vec;

pub use abi::ipc_proto::{
    GpuHwOp, GpuHwShmHeader, GpuRpcHeader, GpuRpcOp, GPU_HW_SHM_MAGIC, GPU_IPC_MODE_READY_WAIT,
    GPU_IPC_MODE_REPLY_WAIT, GPU_IPC_VERSION, GPU_RPC_ERR_BAD_PROTOCOL, GPU_RPC_ERR_BAD_RESP,
    GPU_RPC_ERR_BUF_TOO_SMALL, GPU_RPC_ERR_BUSY, GPU_RPC_ERR_INVALID_ARG, GPU_RPC_ERR_NOT_INIT,
    GPU_RPC_ERR_NO_GPU, GPU_RPC_ERR_TIMEOUT, GPU_RPC_ERR_TRANSPORT, GPU_RPC_MAGIC, GPU_RPC_OK,
    GPU_SVC_CAP_HW_EP, GPU_SVC_CAP_RPC_EP, USER_GPU_FAULT_INJECT_VADDR,
    USER_GPU_HW_CTRL_PAGE_OFFSET, USER_GPU_HW_HEADER_BYTES, USER_GPU_HW_SHM_PAGES,
    USER_GPU_HW_SHM_SIZE, USER_GPU_HW_SHM_VADDR, USER_GPU_MAX_DIRTY_RECTS,
    USER_GPU_RPC_HEADER_BYTES, USER_GPU_RPC_MAX_DATA, USER_GPU_RPC_SHM_PAGES,
    USER_GPU_RPC_SHM_SIZE, USER_GPU_RPC_SHM_VADDR,
};

#[cfg(target_os = "none")]
use crate::syscall::SYS_IPC_CALL;
use crate::syscall::{raw_syscall, SYS_IPC_RECV};

/// 顯示系統服務之共享 VMO 視窗（RPC 16 KiB + 拆離之 HW IPC Header 頁與零拷貝 4 KiB ctrlq DMA 頁）
pub struct GpuServiceShmContext<'a> {
    rpc_shm: &'a mut [u8],
    hw_hdr_shm: &'a mut [u8],
    ctrl_page: &'a mut [u8; 4096],
    hw_dispatch: &'a mut dyn FnMut(&mut [u8]) -> i32,
    fault_injected: bool,
}

impl<'a> GpuServiceShmContext<'a> {
    #[cfg(not(target_os = "none"))]
    pub fn with_test_buffers<F, R>(
        rpc_backing: &'a mut Vec<u8>,
        hw_backing: &'a mut Vec<u8>,
        hw_handler: &'a mut dyn FnMut(&mut [u8]) -> i32,
        f: F,
    ) -> R
    where
        F: FnOnce(&mut GpuServiceShmContext<'_>) -> R,
    {
        if rpc_backing.len() < USER_GPU_RPC_SHM_SIZE {
            *rpc_backing = vec![0u8; USER_GPU_RPC_SHM_SIZE];
        }
        if hw_backing.len() < USER_GPU_HW_SHM_SIZE {
            *hw_backing = vec![0u8; USER_GPU_HW_SHM_SIZE];
        }
        let (hw_hdr_shm, ctrl_tail) =
            hw_backing[..USER_GPU_HW_SHM_SIZE].split_at_mut(USER_GPU_HW_CTRL_PAGE_OFFSET);
        let ctrl_page: &mut [u8; 4096] = ctrl_tail.try_into().unwrap();
        let mut ctx = GpuServiceShmContext {
            rpc_shm: &mut rpc_backing[..USER_GPU_RPC_SHM_SIZE],
            hw_hdr_shm,
            ctrl_page,
            hw_dispatch: hw_handler,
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

    /// 零拷貝同時取得 `(HW Header 頁, 4 KiB ctrlq DMA 頁, HW IPC 分派器)`，供 `VirtioGpuDriver` 直接原地組幀與敲門鈴
    #[inline]
    pub fn split_hw_mut(
        &mut self,
    ) -> (
        &mut [u8],
        &mut [u8; 4096],
        &mut (dyn FnMut(&mut [u8]) -> i32 + 'a),
    ) {
        (self.hw_hdr_shm, self.ctrl_page, self.hw_dispatch)
    }

    #[inline]
    pub const fn was_fault_injected(&self) -> bool {
        self.fault_injected
    }

    /// 故障注入：於裸機 User Space 故意讀寫 Supervisor-only 防護頁 `0x00C0_0084`，觸發硬體 MMU `#PF`
    pub fn trigger_fault_injection(&mut self) -> i32 {
        self.fault_injected = true;
        #[cfg(target_os = "none")]
        unsafe {
            core::ptr::write_volatile((USER_GPU_FAULT_INJECT_VADDR as usize) as *mut u8, 0xA5);
            let _trap =
                core::ptr::read_volatile((USER_GPU_FAULT_INJECT_VADDR as usize) as *const u8);
        }
        GPU_RPC_ERR_TRANSPORT
    }
}

pub trait LiberateGpuService {
    fn handle_gpu_rpc_turn(&mut self, shm: &mut GpuServiceShmContext<'_>) -> i32;
}

#[inline]
pub fn sys_gpu_service_ready_wait() -> i64 {
    raw_syscall(
        SYS_IPC_RECV,
        [GPU_SVC_CAP_RPC_EP, GPU_IPC_MODE_READY_WAIT, 0, 0, 0, 0],
    )
}

#[inline]
pub fn sys_gpu_service_reply_wait(status: i32, req_seq: u32) -> i64 {
    raw_syscall(
        SYS_IPC_RECV,
        [
            GPU_SVC_CAP_RPC_EP,
            GPU_IPC_MODE_REPLY_WAIT,
            (status as u32) as u64,
            req_seq as u64,
            0,
            0,
        ],
    )
}

#[cfg(target_os = "none")]
pub fn run_live_gpu_service_loop<S: LiberateGpuService>(svc: &mut S) -> ! {
    // SAFETY: GpuServiceSupervisor 在啟動服務前已將獨立共享 VMO 與 ctrlq 頁映射於固定服務 VMAR 位址
    let rpc_shm: &mut [u8] = unsafe {
        core::slice::from_raw_parts_mut(
            (USER_GPU_RPC_SHM_VADDR as usize) as *mut u8,
            USER_GPU_RPC_SHM_SIZE,
        )
    };
    let hw_all: &mut [u8] = unsafe {
        core::slice::from_raw_parts_mut(
            (USER_GPU_HW_SHM_VADDR as usize) as *mut u8,
            USER_GPU_HW_SHM_SIZE,
        )
    };
    let (hw_hdr_shm, ctrl_tail) = hw_all.split_at_mut(USER_GPU_HW_CTRL_PAGE_OFFSET);
    let ctrl_page: &mut [u8; 4096] = ctrl_tail.try_into().unwrap();
    let mut hw_gpu = |buf: &mut [u8]| -> i32 {
        let Some(hdr) = GpuHwShmHeader::read_from_shm(buf) else {
            return GPU_RPC_ERR_BAD_PROTOCOL;
        };
        let rc = raw_syscall(
            SYS_IPC_CALL,
            [
                GPU_SVC_CAP_HW_EP,
                hdr.op as u64,
                hdr.arg0,
                hdr.arg1,
                0,
                0,
            ],
        );
        rc as i32
    };
    let mut shm_ctx = GpuServiceShmContext {
        rpc_shm,
        hw_hdr_shm,
        ctrl_page,
        hw_dispatch: &mut hw_gpu,
        fault_injected: false,
    };

    let _ = sys_gpu_service_ready_wait();
    loop {
        let req_seq = GpuRpcHeader::read_from_shm(shm_ctx.rpc_bytes())
            .map(|h| h.req_seq)
            .unwrap_or(0);
        let status = svc.handle_gpu_rpc_turn(&mut shm_ctx);
        let _ = sys_gpu_service_reply_wait(status, req_seq);
    }
}

#[macro_export]
macro_rules! liberate_gpu_service_main {
    ($state_ty:ty, $init_expr:expr) => {
        const _: fn(&mut $state_ty, &mut $crate::gpu_service::GpuServiceShmContext<'_>) -> i32 =
            <$state_ty as $crate::gpu_service::LiberateGpuService>::handle_gpu_rpc_turn;

        #[cfg(not(target_os = "none"))]
        fn main() {
            static HOST_CHK: $crate::service::ServiceStaticCell<$state_ty> =
                $crate::service::ServiceStaticCell::new($init_expr);
            let _ = HOST_CHK.get();
        }

        #[cfg(target_os = "none")]
        #[doc(hidden)]
        #[allow(unsafe_code)]
        mod __liberate_gpu_service_boot_rt {
            use super::*;

            static SERVICE_INSTANCE: $crate::service::ServiceStaticCell<$state_ty> =
                $crate::service::ServiceStaticCell::new($init_expr);

            #[cfg(target_arch = "x86_64")]
            core::arch::global_asm!(
                ".section .text.boot, \"ax\"",
                ".global _start",
                "_start:",
                "and rsp, -16",
                "call __liberate_gpu_service_entry",
                "2: jmp 2b",
            );

            #[cfg(target_arch = "aarch64")]
            core::arch::global_asm!(
                ".section .text.boot, \"ax\"",
                ".global _start",
                "_start:",
                "mov x29, #0",
                "bl __liberate_gpu_service_entry",
                "2: b 2b",
            );

            #[cfg(target_arch = "riscv64")]
            core::arch::global_asm!(
                ".section .text.boot, \"ax\"",
                ".global _start",
                "_start:",
                "mv s0, zero",
                "call __liberate_gpu_service_entry",
                "2: j 2b",
            );

            #[cfg(target_arch = "riscv32")]
            core::arch::global_asm!(
                ".section .text.boot, \"ax\"",
                ".global _start",
                "_start:",
                "mv s0, zero",
                "call __liberate_gpu_service_entry",
                "2: j 2b",
            );

            #[cfg(target_arch = "loongarch64")]
            core::arch::global_asm!(
                ".section .text.boot, \"ax\"",
                ".global _start",
                "_start:",
                "move $fp, $zero",
                "bl __liberate_gpu_service_entry",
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
                "brasl %r14, __liberate_gpu_service_entry",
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
                "call __liberate_gpu_service_entry",
                "2: jump 2b",
            );

            #[unsafe(no_mangle)]
            pub extern "C" fn __liberate_gpu_service_entry() -> ! {
                // SAFETY: 單執行緒服務唯一入口，狀態位於 .bss 靜態區段
                let svc: &mut $state_ty = unsafe { &mut *SERVICE_INSTANCE.get() };
                $crate::gpu_service::run_live_gpu_service_loop(svc)
            }

            #[panic_handler]
            fn _panic(_info: &core::panic::PanicInfo) -> ! {
                $crate::syscall::sys_exit(-1)
            }
        }
    };
}
