//! Liberate User-Space 無頭網路系統服務執行期（`#![no_std]`，支援 6 大架構與故障注入）

#[cfg(not(target_os = "none"))]
use alloc::vec;
#[cfg(not(target_os = "none"))]
use alloc::vec::Vec;

pub use abi::ipc_proto::{
    NetNicOp, NetNicShmHeader, NetRpcHeader, NetRpcOp, NET_IPC_MODE_READY_WAIT,
    NET_IPC_MODE_REPLY_WAIT, NET_IPC_VERSION, NET_NIC_SHM_MAGIC, NET_RPC_ERR_ARP_UNRESOLVED,
    NET_RPC_ERR_BAD_PROTOCOL, NET_RPC_ERR_BUF_TOO_SMALL, NET_RPC_ERR_CONN_REFUSED, NET_RPC_ERR_CONN_RESET, NET_RPC_ERR_DHCP_NAK,
    NET_RPC_ERR_ALREADY_CONN, NET_RPC_ERR_DNS_FAILED, NET_RPC_ERR_HTTP_BAD_RESP,
    NET_RPC_ERR_IN_PROGRESS, NET_RPC_ERR_INVALID_STATE, NET_RPC_ERR_NO_FREE_SOCKET,
    NET_RPC_ERR_PERM_DENIED, NET_RPC_ERR_TLS_CERT_VERIFY, NET_RPC_ERR_TLS_FAILED, NET_RPC_ERR_WOULD_BLOCK, NET_RPC_FLAG_NONBLOCK,
    NET_TCP_POLL_CLOSED, NET_TCP_POLL_CONNECTED, NET_TCP_POLL_CONNECTING,
    NET_TCP_POLL_EOF, NET_TCP_POLL_READABLE, NET_TCP_POLL_WRITABLE,
    USER_NET_MAX_TCP_SOCKETS,
    NET_RPC_ERR_INVALID_ARG, NET_RPC_ERR_LINK_DOWN, NET_RPC_ERR_NO_NIC, NET_RPC_ERR_TIMEOUT,
    NET_RPC_ERR_TX_FAILED, NET_RPC_MAGIC, NET_RPC_OK, NET_SVC_CAP_NIC_EP, NET_SVC_CAP_RPC_EP,
    USER_NET_FAULT_INJECT_VADDR, USER_NET_NIC_HEADER_BYTES, USER_NET_NIC_MAX_FRAME,
    USER_NET_NIC_SHM_PAGES, USER_NET_NIC_SHM_SIZE, USER_NET_NIC_SHM_VADDR,
    USER_NET_RPC_HEADER_BYTES, USER_NET_RPC_MAX_DATA, USER_NET_RPC_MAX_NAME,
    USER_NET_RPC_SHM_PAGES, USER_NET_RPC_SHM_SIZE, USER_NET_RPC_SHM_VADDR,
};

#[cfg(target_os = "none")]
use crate::syscall::SYS_IPC_CALL;
use crate::syscall::{raw_syscall, SYS_IPC_RECV};

/// 無頭網路系統服務之共享 VMO 視窗與受控 NIC IPC 橋接上下文
pub struct NetServiceShmContext<'a> {
    rpc_shm: &'a mut [u8],
    nic_shm: &'a mut [u8],
    nic_dispatch: &'a mut dyn FnMut(&mut [u8]) -> i32,
    fault_injected: bool,
}

impl<'a> NetServiceShmContext<'a> {
    #[cfg(not(target_os = "none"))]
    pub fn with_test_buffers<F, R>(
        rpc_backing: &'a mut Vec<u8>,
        nic_backing: &'a mut Vec<u8>,
        nic_handler: &'a mut dyn FnMut(&mut [u8]) -> i32,
        f: F,
    ) -> R
    where
        F: FnOnce(&mut NetServiceShmContext<'_>) -> R,
    {
        if rpc_backing.len() < USER_NET_RPC_SHM_SIZE {
            *rpc_backing = vec![0u8; USER_NET_RPC_SHM_SIZE];
        }
        if nic_backing.len() < USER_NET_NIC_SHM_SIZE {
            *nic_backing = vec![0u8; USER_NET_NIC_SHM_SIZE];
        }
        let mut ctx = NetServiceShmContext {
            rpc_shm: &mut rpc_backing[..USER_NET_RPC_SHM_SIZE],
            nic_shm: &mut nic_backing[..USER_NET_NIC_SHM_SIZE],
            nic_dispatch: nic_handler,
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
    pub fn nic_bytes(&self) -> &[u8] {
        self.nic_shm
    }

    #[inline]
    pub fn nic_bytes_mut(&mut self) -> &mut [u8] {
        self.nic_shm
    }

    /// 透過 `NET_SVC_CAP_NIC_EP` 發送同步底層網卡訊框收發 IPC 呼叫
    #[inline]
    pub fn invoke_nic_ipc(&mut self) -> i32 {
        (self.nic_dispatch)(self.nic_shm)
    }

    #[inline]
    pub const fn was_fault_injected(&self) -> bool {
        self.fault_injected
    }

    /// 故障注入：於裸機 User Space 故意讀寫 Supervisor-only 防護頁 `0x00C0_0042`，觸發硬體 MMU `#PF`
    pub fn trigger_fault_injection(&mut self) -> i32 {
        self.fault_injected = true;
        #[cfg(target_os = "none")]
        unsafe {
            core::ptr::write_volatile((USER_NET_FAULT_INJECT_VADDR as usize) as *mut u8, 0xFD);
            let _trap =
                core::ptr::read_volatile((USER_NET_FAULT_INJECT_VADDR as usize) as *const u8);
        }
        NET_RPC_ERR_TX_FAILED
    }
}

pub trait LiberateNetService {
    fn handle_net_rpc_turn(&mut self, shm: &mut NetServiceShmContext<'_>) -> i32;
}

#[inline]
pub fn sys_net_service_ready_wait() -> i64 {
    raw_syscall(
        SYS_IPC_RECV,
        [NET_SVC_CAP_RPC_EP, NET_IPC_MODE_READY_WAIT, 0, 0, 0, 0],
    )
}

#[inline]
pub fn sys_net_service_reply_wait(status: i32, req_seq: u32) -> i64 {
    raw_syscall(
        SYS_IPC_RECV,
        [
            NET_SVC_CAP_RPC_EP,
            NET_IPC_MODE_REPLY_WAIT,
            (status as u32) as u64,
            req_seq as u64,
            0,
            0,
        ],
    )
}

#[cfg(target_os = "none")]
pub fn run_live_net_service_loop<S: LiberateNetService>(svc: &mut S) -> ! {
    // SAFETY: NetServiceSupervisor 在啟動服務前已將獨立共享 VMO 映射於固定服務 VMAR 位址
    let rpc_shm: &mut [u8] = unsafe {
        core::slice::from_raw_parts_mut(
            (USER_NET_RPC_SHM_VADDR as usize) as *mut u8,
            USER_NET_RPC_SHM_SIZE,
        )
    };
    let nic_shm: &mut [u8] = unsafe {
        core::slice::from_raw_parts_mut(
            (USER_NET_NIC_SHM_VADDR as usize) as *mut u8,
            USER_NET_NIC_SHM_SIZE,
        )
    };
    let mut hw_nic = |buf: &mut [u8]| -> i32 {
        let Some(hdr) = NetNicShmHeader::read_from_shm(buf) else {
            return NET_RPC_ERR_BAD_PROTOCOL;
        };
        let rc = raw_syscall(
            SYS_IPC_CALL,
            [
                NET_SVC_CAP_NIC_EP,
                hdr.op as u64,
                hdr.frame_len as u64,
                0,
                0,
                0,
            ],
        );
        rc as i32
    };
    let mut shm_ctx = NetServiceShmContext {
        rpc_shm,
        nic_shm,
        nic_dispatch: &mut hw_nic,
        fault_injected: false,
    };

    let _ = sys_net_service_ready_wait();
    loop {
        let req_seq = NetRpcHeader::read_from_shm(shm_ctx.rpc_bytes())
            .map(|h| h.req_seq)
            .unwrap_or(0);
        let status = svc.handle_net_rpc_turn(&mut shm_ctx);
        let _ = sys_net_service_reply_wait(status, req_seq);
    }
}

#[macro_export]
macro_rules! liberate_net_service_main {
    ($state_ty:ty, $init_expr:expr) => {
        const _: fn(&mut $state_ty, &mut $crate::net_service::NetServiceShmContext<'_>) -> i32 =
            <$state_ty as $crate::net_service::LiberateNetService>::handle_net_rpc_turn;

        #[cfg(not(target_os = "none"))]
        fn main() {
            static HOST_CHK: $crate::service::ServiceStaticCell<$state_ty> =
                $crate::service::ServiceStaticCell::new($init_expr);
            let _ = HOST_CHK.get();
        }

        #[cfg(target_os = "none")]
        #[doc(hidden)]
        #[allow(unsafe_code)]
        mod __liberate_net_service_boot_rt {
            use super::*;

            static SERVICE_INSTANCE: $crate::service::ServiceStaticCell<$state_ty> =
                $crate::service::ServiceStaticCell::new($init_expr);

            #[cfg(target_arch = "x86_64")]
            core::arch::global_asm!(
                ".section .text.boot, \"ax\"",
                ".global _start",
                "_start:",
                "and rsp, -16",
                "call __liberate_net_service_entry",
                "2: jmp 2b",
            );

            #[cfg(target_arch = "aarch64")]
            core::arch::global_asm!(
                ".section .text.boot, \"ax\"",
                ".global _start",
                "_start:",
                "mov x29, #0",
                "bl __liberate_net_service_entry",
                "2: b 2b",
            );

            #[cfg(target_arch = "riscv64")]
            core::arch::global_asm!(
                ".section .text.boot, \"ax\"",
                ".global _start",
                "_start:",
                "mv s0, zero",
                "call __liberate_net_service_entry",
                "2: j 2b",
            );

            #[cfg(target_arch = "riscv32")]
            core::arch::global_asm!(
                ".section .text.boot, \"ax\"",
                ".global _start",
                "_start:",
                "mv s0, zero",
                "call __liberate_net_service_entry",
                "2: j 2b",
            );

            #[cfg(target_arch = "loongarch64")]
            core::arch::global_asm!(
                ".section .text.boot, \"ax\"",
                ".global _start",
                "_start:",
                "move $fp, $zero",
                "bl __liberate_net_service_entry",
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
                "brasl %r14, __liberate_net_service_entry",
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
                "call __liberate_net_service_entry",
                "2: jump 2b",
            );

            #[unsafe(no_mangle)]
            pub extern "C" fn __liberate_net_service_entry() -> ! {
                // SAFETY: 單執行緒服務唯一入口，狀態位於 .bss 靜態區段，不消耗 16 KiB User Stack
                let svc: &mut $state_ty = unsafe { &mut *SERVICE_INSTANCE.get() };
                $crate::net_service::run_live_net_service_loop(svc)
            }

            #[panic_handler]
            fn _panic(_info: &core::panic::PanicInfo) -> ! {
                $crate::syscall::sys_exit(-1)
            }
        }
    };
}
