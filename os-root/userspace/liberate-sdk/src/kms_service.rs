//! Liberate User-Space 金鑰管理系統服務執行期（`#![no_std]`，支援 6 大架構、VMO_SECRET_LOCKED 機密頁與故障注入）

#[cfg(not(target_os = "none"))]
use alloc::vec;
#[cfg(not(target_os = "none"))]
use alloc::vec::Vec;

pub use abi::ipc_proto::{
    tee_provider_from_u16, CipherSuiteId, KeyProtectionClass, KmsRpcHeader, KmsRpcOp, KmsTeeOp,
    KmsTeeShmHeader, KMS_IPC_MODE_READY_WAIT, KMS_IPC_MODE_REPLY_WAIT, KMS_IPC_VERSION,
    KMS_RPC_ERR_AUTH_FAILED, KMS_RPC_ERR_BAD_PROTOCOL, KMS_RPC_ERR_BUF_TOO_SMALL,
    KMS_RPC_ERR_INVALID_ARG, KMS_RPC_ERR_PERMISSION_DENIED, KMS_RPC_ERR_SEAL_CORRUPT,
    KMS_RPC_ERR_SLOT_FULL, KMS_RPC_ERR_UNSUPPORTED_CIPHER, KMS_RPC_ERR_UNSUPPORTED_TEE,
    KMS_RPC_ERR_VAULT_LOCKED, KMS_RPC_MAGIC, KMS_RPC_OK, KMS_SVC_CAP_RPC_EP, KMS_SVC_CAP_TEE_EP,
    KMS_TEE_SHM_MAGIC, USER_KMS_FAULT_INJECT_VADDR, USER_KMS_RPC_HEADER_BYTES,
    USER_KMS_RPC_MAX_DATA, USER_KMS_RPC_SHM_PAGES, USER_KMS_RPC_SHM_SIZE, USER_KMS_RPC_SHM_VADDR,
    USER_KMS_SECRET_HEADER_BYTES, USER_KMS_SECRET_PAGE_OFFSET, USER_KMS_SECRET_SHM_PAGES,
    USER_KMS_SECRET_SHM_SIZE, USER_KMS_SECRET_SHM_VADDR,
};

#[cfg(target_os = "none")]
use crate::syscall::SYS_IPC_CALL;
use crate::syscall::{raw_syscall, SYS_IPC_RECV};
use core::hint::black_box;
use core::sync::atomic::{compiler_fence, Ordering};

fn scrub_page(page: &mut [u8; 4096]) {
    for b in page.iter_mut() {
        *b = black_box(0u8);
    }
    compiler_fence(Ordering::SeqCst);
}

/// 金鑰管理服務之共享 VMO 視窗（RPC 16 KiB + TEE Header 頁 + 4 KiB VMO_SECRET_LOCKED 機密交換頁）
pub struct KmsServiceShmContext<'a> {
    rpc_shm: &'a mut [u8],
    tee_hdr_shm: &'a mut [u8],
    secret_page: &'a mut [u8; 4096],
    tee_dispatch: &'a mut dyn FnMut(&mut [u8], &mut [u8; 4096]) -> i32,
    fault_injected: bool,
}

impl<'a> KmsServiceShmContext<'a> {
    #[cfg(not(target_os = "none"))]
    pub fn with_test_buffers<F, R>(
        rpc_backing: &'a mut Vec<u8>,
        secret_backing: &'a mut Vec<u8>,
        tee_handler: &'a mut dyn FnMut(&mut [u8], &mut [u8; 4096]) -> i32,
        f: F,
    ) -> R
    where
        F: FnOnce(&mut KmsServiceShmContext<'_>) -> R,
    {
        if rpc_backing.len() < USER_KMS_RPC_SHM_SIZE {
            *rpc_backing = vec![0u8; USER_KMS_RPC_SHM_SIZE];
        }
        if secret_backing.len() < USER_KMS_SECRET_SHM_SIZE {
            *secret_backing = vec![0u8; USER_KMS_SECRET_SHM_SIZE];
        }
        let (tee_hdr_shm, secret_tail) =
            secret_backing[..USER_KMS_SECRET_SHM_SIZE].split_at_mut(USER_KMS_SECRET_PAGE_OFFSET);
        let secret_page: &mut [u8; 4096] = secret_tail.try_into().unwrap();
        let mut ctx = KmsServiceShmContext {
            rpc_shm: &mut rpc_backing[..USER_KMS_RPC_SHM_SIZE],
            tee_hdr_shm,
            secret_page,
            tee_dispatch: tee_handler,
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
    pub fn secret_page_bytes(&self) -> &[u8; 4096] {
        self.secret_page
    }

    /// 同時拆出 `(RPC 視窗, TEE Header 頁, 4 KiB 機密交換頁, TEE IPC 分派器)`，供 `KmsEngine` 與 `KeySealerBackend` 零衝突借用
    #[inline]
    pub fn split_all_mut(
        &mut self,
    ) -> (
        &mut [u8],
        &mut [u8],
        &mut [u8; 4096],
        &mut (dyn FnMut(&mut [u8], &mut [u8; 4096]) -> i32 + 'a),
    ) {
        (
            self.rpc_shm,
            self.tee_hdr_shm,
            self.secret_page,
            self.tee_dispatch,
        )
    }

    #[inline]
    pub const fn was_fault_injected(&self) -> bool {
        self.fault_injected
    }

    /// 故障注入：先強制清零 4 KiB 機密交換頁，再於裸機讀寫 Supervisor-only 防護頁 `0x00C0_00C6` 觸發硬體 `#PF`
    pub fn trigger_fault_injection(&mut self) -> i32 {
        scrub_page(self.secret_page);
        self.fault_injected = true;
        #[cfg(target_os = "none")]
        unsafe {
            core::ptr::write_volatile((USER_KMS_FAULT_INJECT_VADDR as usize) as *mut u8, 0xC6);
            let _trap =
                core::ptr::read_volatile((USER_KMS_FAULT_INJECT_VADDR as usize) as *const u8);
        }
        KMS_RPC_ERR_BAD_PROTOCOL
    }
}

pub trait LiberateKmsService {
    fn handle_kms_rpc_turn(&mut self, shm: &mut KmsServiceShmContext<'_>) -> i32;
}

#[inline]
pub fn sys_kms_service_ready_wait() -> i64 {
    raw_syscall(
        SYS_IPC_RECV,
        [KMS_SVC_CAP_RPC_EP, KMS_IPC_MODE_READY_WAIT, 0, 0, 0, 0],
    )
}

#[inline]
pub fn sys_kms_service_reply_wait(status: i32, req_seq: u32) -> i64 {
    raw_syscall(
        SYS_IPC_RECV,
        [
            KMS_SVC_CAP_RPC_EP,
            KMS_IPC_MODE_REPLY_WAIT,
            (status as u32) as u64,
            req_seq as u64,
            0,
            0,
        ],
    )
}

#[cfg(target_os = "none")]
pub fn run_live_kms_service_loop<S: LiberateKmsService>(svc: &mut S) -> ! {
    // SAFETY: KmsServiceSupervisor 在啟動服務前已將獨立共享 VMO 與機密交換頁映射於固定服務 VMAR 位址
    let rpc_shm: &mut [u8] = unsafe {
        core::slice::from_raw_parts_mut(
            (USER_KMS_RPC_SHM_VADDR as usize) as *mut u8,
            USER_KMS_RPC_SHM_SIZE,
        )
    };
    let secret_all: &mut [u8] = unsafe {
        core::slice::from_raw_parts_mut(
            (USER_KMS_SECRET_SHM_VADDR as usize) as *mut u8,
            USER_KMS_SECRET_SHM_SIZE,
        )
    };
    let (tee_hdr_shm, secret_tail) = secret_all.split_at_mut(USER_KMS_SECRET_PAGE_OFFSET);
    let secret_page: &mut [u8; 4096] = secret_tail.try_into().unwrap();
    let mut tee_ipc = |hdr_buf: &mut [u8], _sec_page: &mut [u8; 4096]| -> i32 {
        let Some(hdr) = KmsTeeShmHeader::read_from_shm(hdr_buf) else {
            return KMS_RPC_ERR_BAD_PROTOCOL;
        };
        let rc = raw_syscall(
            SYS_IPC_CALL,
            [
                KMS_SVC_CAP_TEE_EP,
                hdr.op as u64,
                hdr.provider_id as u64,
                hdr.payload_len as u64,
                0,
                0,
            ],
        );
        rc as i32
    };
    let mut shm_ctx = KmsServiceShmContext {
        rpc_shm,
        tee_hdr_shm,
        secret_page,
        tee_dispatch: &mut tee_ipc,
        fault_injected: false,
    };

    let _ = sys_kms_service_ready_wait();
    loop {
        let req_seq = KmsRpcHeader::read_from_shm(shm_ctx.rpc_bytes())
            .map(|h| h.req_seq)
            .unwrap_or(0);
        let status = svc.handle_kms_rpc_turn(&mut shm_ctx);
        let _ = sys_kms_service_reply_wait(status, req_seq);
    }
}

#[macro_export]
macro_rules! liberate_kms_service_main {
    ($state_ty:ty, $init_expr:expr) => {
        const _: fn(&mut $state_ty, &mut $crate::kms_service::KmsServiceShmContext<'_>) -> i32 =
            <$state_ty as $crate::kms_service::LiberateKmsService>::handle_kms_rpc_turn;

        #[cfg(not(target_os = "none"))]
        fn main() {
            static HOST_CHK: $crate::service::ServiceStaticCell<$state_ty> =
                $crate::service::ServiceStaticCell::new($init_expr);
            let _ = HOST_CHK.get();
        }

        #[cfg(target_os = "none")]
        #[doc(hidden)]
        #[allow(unsafe_code)]
        mod __liberate_kms_service_boot_rt {
            use super::*;

            static SERVICE_INSTANCE: $crate::service::ServiceStaticCell<$state_ty> =
                $crate::service::ServiceStaticCell::new($init_expr);

            #[cfg(target_arch = "x86_64")]
            core::arch::global_asm!(
                ".section .text.boot, \"ax\"",
                ".global _start",
                "_start:",
                "and rsp, -16",
                "call __liberate_kms_service_entry",
                "2: jmp 2b",
            );

            #[cfg(target_arch = "aarch64")]
            core::arch::global_asm!(
                ".section .text.boot, \"ax\"",
                ".global _start",
                "_start:",
                "mov x29, #0",
                "bl __liberate_kms_service_entry",
                "2: b 2b",
            );

            #[cfg(target_arch = "riscv64")]
            core::arch::global_asm!(
                ".section .text.boot, \"ax\"",
                ".global _start",
                "_start:",
                "mv s0, zero",
                "call __liberate_kms_service_entry",
                "2: j 2b",
            );

            #[cfg(target_arch = "riscv32")]
            core::arch::global_asm!(
                ".section .text.boot, \"ax\"",
                ".global _start",
                "_start:",
                "mv s0, zero",
                "call __liberate_kms_service_entry",
                "2: j 2b",
            );

            #[cfg(target_arch = "loongarch64")]
            core::arch::global_asm!(
                ".section .text.boot, \"ax\"",
                ".global _start",
                "_start:",
                "move $fp, $zero",
                "bl __liberate_kms_service_entry",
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
                "brasl %r14, __liberate_kms_service_entry",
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
                "call __liberate_kms_service_entry",
                "2: jump 2b",
            );

            #[unsafe(no_mangle)]
            pub extern "C" fn __liberate_kms_service_entry() -> ! {
                // SAFETY: 單執行緒服務唯一入口，狀態位於 .bss 靜態區段
                let svc: &mut $state_ty = unsafe { &mut *SERVICE_INSTANCE.get() };
                $crate::kms_service::run_live_kms_service_loop(svc)
            }

            #[panic_handler]
            fn _panic(_info: &core::panic::PanicInfo) -> ! {
                $crate::syscall::sys_exit(-1)
            }
        }
    };
}
