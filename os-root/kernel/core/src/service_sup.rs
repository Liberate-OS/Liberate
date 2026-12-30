// kernel/core/src/service_sup.rs
// 階段 18A-3：無頭 User-Space 系統服務監督器、端點保留與崩潰自動重啟引擎（100% 零 unsafe）

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use abi::ipc_proto::{
    BinaryFormatKind, LinuxDistroFlavor, TargetCpuArch, VfsBlkOp, VfsBlkShmHeader, VfsRpcHeader,
    VfsRpcOp, VfsWireDirEntry, VfsWireInstalledPkg, USER_ABI_ELF_MAX_VADDR, USER_ABI_ELF_MIN_VADDR,
    USER_ABI_GUARD_VADDR, USER_ABI_HEAP_PAGES, USER_ABI_HEAP_SIZE, USER_ABI_HEAP_VADDR,
    USER_ABI_INSPECT_HEAP_BASE, USER_ABI_INSPECT_HEAP_SIZE, USER_ABI_INSPECT_STACK_TOP,
    USER_ABI_STACK_VADDR, USER_VFS_BLK_HEADER_BYTES,
    USER_VFS_BLK_MAX_SECTORS, USER_VFS_BLK_SHM_PAGES, USER_VFS_BLK_SHM_SIZE,
    USER_VFS_BLK_SHM_VADDR, USER_VFS_RPC_HEADER_BYTES, USER_VFS_RPC_MAX_DATA,
    USER_VFS_RPC_SHM_PAGES, USER_VFS_RPC_SHM_SIZE, USER_VFS_RPC_SHM_VADDR,
    VFS_IPC_MODE_READY_WAIT, VFS_IPC_MODE_REPLY_WAIT, VFS_RPC_ERR_ALREADY_EXISTS,
    VFS_RPC_ERR_BAD_PROTOCOL, VFS_RPC_ERR_CANNOT_REMOVE_ROOT, VFS_RPC_ERR_CORRUPT_METADATA,
    VFS_RPC_ERR_DIR_NOT_EMPTY, VFS_RPC_ERR_DISK_TOO_SMALL, VFS_RPC_ERR_FILE_TOO_LARGE,
    VFS_RPC_ERR_INODE_TABLE_FULL, VFS_RPC_ERR_INVALID_PATH, VFS_RPC_ERR_IO, VFS_RPC_ERR_IS_A_DIR,
    VFS_RPC_ERR_LBP_BUF_TOO_SMALL, VFS_RPC_ERR_LBP_EXEC_VIOLATION, VFS_RPC_ERR_LBP_ID_MISMATCH,
    VFS_RPC_ERR_LBP_INTEGRITY, VFS_RPC_ERR_LBP_INVALID_BIN, VFS_RPC_ERR_LBP_INVALID_ID,
    VFS_RPC_ERR_LBP_INVALID_MAGIC, VFS_RPC_ERR_LBP_INVALID_MANIFEST, VFS_RPC_ERR_LBP_INVALID_VER,
    VFS_RPC_ERR_LBP_NOT_FOUND, VFS_RPC_ERR_LBP_PAYLOAD_TOO_LARGE, VFS_RPC_ERR_LBP_PROTECTED_SYS,
    VFS_RPC_ERR_LBP_TRUNCATED, VFS_RPC_ERR_LBP_UNSUPPORTED_VER, VFS_RPC_ERR_NAME_TOO_LONG,
    VFS_RPC_ERR_NOT_A_DIR, VFS_RPC_ERR_NOT_FOUND, VFS_RPC_ERR_NOT_MOUNTED, VFS_RPC_ERR_NO_SPACE,
    GPU_IPC_MODE_READY_WAIT, GPU_IPC_MODE_REPLY_WAIT, GPU_SVC_CAP_HW_EP, GPU_SVC_CAP_RPC_EP,
    KMS_IPC_MODE_READY_WAIT, KMS_IPC_MODE_REPLY_WAIT, KMS_SVC_CAP_RPC_EP, KMS_SVC_CAP_TEE_EP,
    USER_KMS_RPC_SHM_SIZE, USER_KMS_RPC_SHM_VADDR, USER_KMS_SECRET_SHM_SIZE, USER_KMS_SECRET_SHM_VADDR,
    NET_IPC_MODE_READY_WAIT, NET_IPC_MODE_REPLY_WAIT, NET_SVC_CAP_NIC_EP,
    NET_SVC_CAP_RPC_EP, USER_GPU_HW_SHM_SIZE, USER_GPU_HW_SHM_VADDR, USER_GPU_RPC_SHM_SIZE,
    USER_GPU_RPC_SHM_VADDR, VFS_RPC_OK, VFS_SVC_CAP_BLK_EP, VFS_SVC_CAP_RPC_EP,
    VFS_RPC_WRITE_FLAG_TRUNCATE_AT_END, VFS_WIRE_DIR_ENTRY_BYTES,
    VFS_WIRE_INSTALLED_PKG_BYTES,
};
use abi::TrapReason;
use kernel_hal::sync::SpinLock;
use kernel_hal::{ArchHal, PhysAddr, UserContext, UserRunOutcome, UserSyscallAction};
use services_vfs_server::pkg::{parse_and_verify_lbp, LBP_ARCH_ANY};
use services_vfs_server::{
    DirEntry, InstalledPackageInfo, LbfsBlockDevice, LbfsError, LbpError, NodeKind, VolumeStats,
    MAX_FILE_BYTES, MAX_INODES, SECTOR_SIZE,
};

use crate::binfmt::BinaryFormatRegistry;
use crate::cspace::{CSpace, CapObject, CapRights};
use crate::rv64_exec::{step_rv64_service_slice, Rv64AddrSpace, Rv64CpuState, RV64_SLICE_INSN_BUDGET};
use crate::sandbox_win::{MAX_SANDBOX_IMAGE_PAGES, SandboxMappedRun};
use crate::syscall::{SyscallId, E_BADCAP, E_INVAL};
use crate::usermode::{create_isolated_user_pt, USER_SPACE_BASE};
use crate::vmm::{FrameAllocator, MapPerms, PageTableWalker, Vmar, VmarFlags, PAGE_4K};

pub const SERVICE_STACK_PAGES: usize = 16; // 64 KiB NX 服務堆疊（容納零 Heap LBFS 7KiB Inode Table 緩衝與 s390x 160B 頁框）
pub const SERVICE_STACK_SIZE: u64 = (SERVICE_STACK_PAGES as u64) * PAGE_4K;
pub const SERVICE_STACK_TOP: u64 = USER_ABI_STACK_VADDR + SERVICE_STACK_SIZE;
pub const SERVICE_STACK_INIT_SP: u64 = SERVICE_STACK_TOP - 16;

/// 單筆 VFS RPC 允許之最大底層磁區 IPC 往返次數與無進展搶佔上限（防死鎖）
const MAX_BLK_CALLS_PER_RPC: usize = 4096;
const MAX_PREEMPTS_WITHOUT_PROGRESS: u32 = 32;

/// 記錄無頭服務於單次 `run_user_context` / `step_rv64_native_slice` 期間觸發之同步 IPC 事件
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ServiceTrapEvent {
    None,
    /// `vfsd` 完成初始化並掛起等待首筆 RPC
    ReadyWait,
    /// `vfsd` 完成當前 RPC 並原子掛起等待下一筆請求
    ReplyWait { status: i32, req_seq: u32 },
    /// `vfsd` 透過 `VFS_SVC_CAP_BLK_EP` 請求受控底層磁區 I/O
    BlockIpcCall {
        op: u16,
        start_lba: u64,
        sector_count: u32,
    },
    /// `netd` 透過 `NET_SVC_CAP_NIC_EP` 請求受控底層網卡訊框收發
    NicIpcCall {
        op: u16,
        frame_len: u32,
    },
    /// `gpud` 透過 `GPU_SVC_CAP_HW_EP` 請求受控底層 VirtIO-GPU Transport 原語
    GpuHwIpcCall {
        op: u16,
        arg0: u64,
        arg1: u64,
    },
    /// `kmsd` 透過 `KMS_SVC_CAP_TEE_EP` 請求特權安全晶片 / `VMO_SECRET_LOCKED` 封裝通道
    KmsTeeIpcCall {
        op: u16,
        provider_id: u16,
        payload_len: u32,
    },
}

#[derive(Copy, Clone, Debug)]
struct ActiveServiceTrapState {
    active: bool,
    event: ServiceTrapEvent,
}

impl ActiveServiceTrapState {
    const fn idle() -> Self {
        Self {
            active: false,
            event: ServiceTrapEvent::None,
        }
    }
}

static SERVICE_HW_RUN_LOCK: SpinLock<()> = SpinLock::new(());
static ACTIVE_SERVICE_TRAP: SpinLock<ActiveServiceTrapState> =
    SpinLock::new(ActiveServiceTrapState::idle());

/// 進入裸機受管無頭服務時間片前開啟攔截域
pub fn begin_service_trap_scope() {
    let mut st = ACTIVE_SERVICE_TRAP.lock();
    st.active = true;
    st.event = ServiceTrapEvent::None;
}

/// 離開裸機受管無頭服務時間片後關閉攔截域並取回事件（確保沙盒 GUI 行程不受影響）
pub fn end_service_trap_scope() -> ServiceTrapEvent {
    let mut st = ACTIVE_SERVICE_TRAP.lock();
    let ev = st.event;
    *st = ActiveServiceTrapState::idle();
    ev
}

/// 無狀態純服務系統呼叫評估器（供 `rv64_exec` 區域變數與 6 大架構硬體 Trap Bridge 共用）
pub fn eval_service_syscall(
    nr: u64,
    args: [u64; 6],
    event_out: &mut ServiceTrapEvent,
) -> UserSyscallAction {
    match SyscallId::from_raw(nr) {
        Some(SyscallId::Yield) => UserSyscallAction::Yielded(0),
        Some(SyscallId::ThreadExit) => UserSyscallAction::Exit(args[0] as i64),
        Some(SyscallId::CapInspect) => {
            let val = match args[0] {
                USER_ABI_INSPECT_HEAP_BASE => USER_ABI_HEAP_VADDR,
                USER_ABI_INSPECT_HEAP_SIZE => USER_ABI_HEAP_SIZE,
                USER_ABI_INSPECT_STACK_TOP => SERVICE_STACK_INIT_SP,
                _ => 0,
            };
            UserSyscallAction::Resume(val as i64)
        }
        Some(SyscallId::IpcRecv) => {
            let is_vfs_ep = args[0] == VFS_SVC_CAP_RPC_EP;
            let is_net_ep = args[0] == NET_SVC_CAP_RPC_EP;
            let is_gpu_ep = args[0] == GPU_SVC_CAP_RPC_EP;
            let is_kms_ep = args[0] == KMS_SVC_CAP_RPC_EP;
            if !is_vfs_ep && !is_net_ep && !is_gpu_ep && !is_kms_ep {
                UserSyscallAction::Resume(E_BADCAP)
            } else if (is_vfs_ep && args[1] == VFS_IPC_MODE_READY_WAIT)
                || (is_net_ep && args[1] == NET_IPC_MODE_READY_WAIT)
                || (is_gpu_ep && args[1] == GPU_IPC_MODE_READY_WAIT)
                || (is_kms_ep && args[1] == KMS_IPC_MODE_READY_WAIT)
            {
                *event_out = ServiceTrapEvent::ReadyWait;
                UserSyscallAction::Yielded(0)
            } else if (is_vfs_ep && args[1] == VFS_IPC_MODE_REPLY_WAIT)
                || (is_net_ep && args[1] == NET_IPC_MODE_REPLY_WAIT)
                || (is_gpu_ep && args[1] == GPU_IPC_MODE_REPLY_WAIT)
                || (is_kms_ep && args[1] == KMS_IPC_MODE_REPLY_WAIT)
            {
                *event_out = ServiceTrapEvent::ReplyWait {
                    status: (args[2] as u32) as i32,
                    req_seq: args[3] as u32,
                };
                UserSyscallAction::Yielded(0)
            } else {
                UserSyscallAction::Resume(E_INVAL)
            }
        }
        Some(SyscallId::IpcCall) => {
            if args[0] == VFS_SVC_CAP_BLK_EP {
                let start_lba = (args[2] & 0xFFFF_FFFF) | (args[3] << 32);
                *event_out = ServiceTrapEvent::BlockIpcCall {
                    op: args[1] as u16,
                    start_lba,
                    sector_count: args[4] as u32,
                };
                UserSyscallAction::Yielded(0)
            } else if args[0] == NET_SVC_CAP_NIC_EP {
                *event_out = ServiceTrapEvent::NicIpcCall {
                    op: args[1] as u16,
                    frame_len: args[2] as u32,
                };
                UserSyscallAction::Yielded(0)
            } else if args[0] == GPU_SVC_CAP_HW_EP {
                *event_out = ServiceTrapEvent::GpuHwIpcCall {
                    op: args[1] as u16,
                    arg0: args[2],
                    arg1: args[3],
                };
                UserSyscallAction::Yielded(0)
            } else if args[0] == KMS_SVC_CAP_TEE_EP {
                *event_out = ServiceTrapEvent::KmsTeeIpcCall {
                    op: args[1] as u16,
                    provider_id: args[2] as u16,
                    payload_len: args[3] as u32,
                };
                UserSyscallAction::Yielded(0)
            } else {
                UserSyscallAction::Resume(E_BADCAP)
            }
        }
        Some(SyscallId::DebugPing) => {
            UserSyscallAction::Resume(args[1].wrapping_add(0x18A3) as i64)
        }
        _ => UserSyscallAction::Resume(E_INVAL),
    }
}

/// 供 6 大架構硬體 `sandbox_syscall_bridge` 呼叫之服務系統呼叫分流器
pub fn try_intercept_service_syscall(nr: u64, args: [u64; 6]) -> Option<UserSyscallAction> {
    let mut st = ACTIVE_SERVICE_TRAP.lock();
    if !st.active {
        return None;
    }
    Some(eval_service_syscall(nr, args, &mut st.event))
}

fn rpc_status_to_lbfs_err(status: i32) -> LbfsError {
    match status {
        VFS_RPC_ERR_DISK_TOO_SMALL => LbfsError::DiskTooSmall,
        VFS_RPC_ERR_NOT_MOUNTED => LbfsError::NotMounted,
        VFS_RPC_ERR_CORRUPT_METADATA => LbfsError::CorruptMetadata,
        VFS_RPC_ERR_INVALID_PATH => LbfsError::InvalidPath,
        VFS_RPC_ERR_NAME_TOO_LONG => LbfsError::NameTooLong,
        VFS_RPC_ERR_NOT_FOUND => LbfsError::NotFound,
        VFS_RPC_ERR_ALREADY_EXISTS => LbfsError::AlreadyExists,
        VFS_RPC_ERR_NOT_A_DIR => LbfsError::NotADirectory,
        VFS_RPC_ERR_IS_A_DIR => LbfsError::IsADirectory,
        VFS_RPC_ERR_DIR_NOT_EMPTY => LbfsError::DirectoryNotEmpty,
        VFS_RPC_ERR_INODE_TABLE_FULL => LbfsError::InodeTableFull,
        VFS_RPC_ERR_NO_SPACE => LbfsError::NoSpace,
        VFS_RPC_ERR_FILE_TOO_LARGE => LbfsError::FileTooLarge,
        VFS_RPC_ERR_CANNOT_REMOVE_ROOT => LbfsError::CannotRemoveRoot,
        _ => LbfsError::IoError,
    }
}

fn rpc_status_to_lbp_err(status: i32) -> LbpError {
    match status {
        VFS_RPC_ERR_LBP_TRUNCATED => LbpError::Truncated,
        VFS_RPC_ERR_LBP_INVALID_MAGIC => LbpError::InvalidMagic,
        VFS_RPC_ERR_LBP_UNSUPPORTED_VER => LbpError::UnsupportedVersion(0),
        VFS_RPC_ERR_LBP_INTEGRITY => LbpError::IntegrityMismatch,
        VFS_RPC_ERR_LBP_INVALID_ID => LbpError::InvalidPackageId,
        VFS_RPC_ERR_LBP_INVALID_VER => LbpError::InvalidVersionString,
        VFS_RPC_ERR_LBP_INVALID_BIN => LbpError::InvalidBinaryName,
        VFS_RPC_ERR_LBP_INVALID_MANIFEST => LbpError::InvalidManifest,
        VFS_RPC_ERR_LBP_ID_MISMATCH => LbpError::ManifestIdMismatch,
        VFS_RPC_ERR_LBP_EXEC_VIOLATION => LbpError::ManifestExecViolation,
        VFS_RPC_ERR_LBP_PROTECTED_SYS => LbpError::ProtectedSystemPackage,
        VFS_RPC_ERR_LBP_BUF_TOO_SMALL => LbpError::BufferTooSmall,
        VFS_RPC_ERR_LBP_PAYLOAD_TOO_LARGE => LbpError::PayloadTooLarge,
        VFS_RPC_ERR_LBP_NOT_FOUND => LbpError::PackageNotFound,
        other => LbpError::Vfs(rpc_status_to_lbfs_err(other)),
    }
}

fn wire_to_dir_entry(w: &VfsWireDirEntry) -> DirEntry {
    let kind = match w.kind {
        1 => NodeKind::Dir,
        2 => NodeKind::File,
        _ => NodeKind::Free,
    };
    let mut name = [0u8; services_vfs_server::MAX_NAME_BYTES];
    let n = (w.name_len as usize)
        .min(w.name.len())
        .min(services_vfs_server::MAX_NAME_BYTES);
    name[..n].copy_from_slice(&w.name[..n]);
    DirEntry {
        id: w.id,
        parent_id: w.parent_id,
        kind,
        flags: w.flags,
        size_bytes: w.size_bytes,
        mtime_secs: w.mtime_secs,
        name_len: n as u8,
        name,
    }
}

fn wire_to_installed_pkg(w: &VfsWireInstalledPkg) -> InstalledPackageInfo {
    InstalledPackageInfo {
        pkg_id_len: w.pkg_id_len,
        pkg_id: w.pkg_id,
        pkg_ver_len: w.pkg_ver_len,
        pkg_ver: w.pkg_ver,
        arch_id: w.arch_id,
        manifest_path_len: w.manifest_path_len,
        manifest_path: w.manifest_path,
        bin_path_len: w.bin_path_len,
        bin_path: w.bin_path,
        binary_size: w.binary_size,
        digest: w.digest,
        requires_emulation: w.requires_emulation,
    }
}

pub(crate) fn alloc_zeroed_frame<H: ArchHal, A: FrameAllocator>(
    alloc: &mut A,
) -> Result<PhysAddr, &'static str> {
    let pa = alloc
        .alloc_frame_4k()
        .ok_or("service_sup: out of 4K physical frames")?;
    if H::with_phys_frame_mut(pa, 12, |buf| buf.fill(0)).is_err() {
        alloc.free_frame_4k(pa);
        return Err("service_sup: failed to zero physical frame");
    }
    Ok(pa)
}

pub(crate) fn write_shm_bytes<H: ArchHal>(
    frames: &[PhysAddr],
    offset: usize,
    src: &[u8],
) -> Result<(), &'static str> {
    let end = offset.checked_add(src.len()).ok_or("shm write overflow")?;
    if end > frames.len() * 4096 {
        return Err("shm write exceeds VMO window");
    }
    let mut copied = 0usize;
    while copied < src.len() {
        let cur = offset + copied;
        let fi = cur / 4096;
        let poff = cur % 4096;
        let take = (src.len() - copied).min(4096 - poff);
        let chunk = &src[copied..copied + take];
        H::with_phys_frame_mut(frames[fi], 12, |dst| {
            dst[poff..poff + take].copy_from_slice(chunk);
        })
        .map_err(|_| "shm frame write error")?;
        copied += take;
    }
    Ok(())
}

pub(crate) fn read_shm_bytes<H: ArchHal>(
    frames: &[PhysAddr],
    offset: usize,
    dst: &mut [u8],
) -> Result<(), &'static str> {
    let end = offset.checked_add(dst.len()).ok_or("shm read overflow")?;
    if end > frames.len() * 4096 {
        return Err("shm read exceeds VMO window");
    }
    let mut copied = 0usize;
    while copied < dst.len() {
        let cur = offset + copied;
        let fi = cur / 4096;
        let poff = cur % 4096;
        let take = (dst.len() - copied).min(4096 - poff);
        let out = &mut dst[copied..copied + take];
        H::with_phys_frame_mut(frames[fi], 12, |src| {
            out.copy_from_slice(&src[poff..poff + take]);
        })
        .map_err(|_| "shm frame read error")?;
        copied += take;
    }
    Ok(())
}

/// 系統服務崩潰隔離與自動重啟診斷摘要
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ServiceCrashRecoveryReport {
    pub crashed_pid: u32,
    pub restarted_pid: u32,
    pub reason: TrapReason,
    pub fault_vaddr: u64,
    pub fault_ip: u64,
    pub reclaimed_frames: usize,
    pub total_restarts: u32,
}

#[derive(Copy, Clone, Debug)]
pub(crate) struct HeadlessShmLayout {
    pub rpc_vaddr: u64,
    pub rpc_size: usize,
    pub io_vaddr: u64,
    pub io_size: usize,
    pub rpc_ep_id: u16,
    pub io_ep_id: u16,
    pub vmo_id_base: u32,
}

impl HeadlessShmLayout {
    pub const fn vfsd() -> Self {
        Self {
            rpc_vaddr: USER_VFS_RPC_SHM_VADDR,
            rpc_size: USER_VFS_RPC_SHM_SIZE,
            io_vaddr: USER_VFS_BLK_SHM_VADDR,
            io_size: USER_VFS_BLK_SHM_SIZE,
            rpc_ep_id: 1,
            io_ep_id: 2,
            vmo_id_base: 0x8000,
        }
    }

    pub const fn gpud() -> Self {
        Self {
            rpc_vaddr: USER_GPU_RPC_SHM_VADDR,
            rpc_size: USER_GPU_RPC_SHM_SIZE,
            io_vaddr: USER_GPU_HW_SHM_VADDR,
            io_size: USER_GPU_HW_SHM_SIZE,
            rpc_ep_id: 5,
            io_ep_id: 6,
            vmo_id_base: 0xA000,
        }
    }

    pub const fn kmsd() -> Self {
        Self {
            rpc_vaddr: USER_KMS_RPC_SHM_VADDR,
            rpc_size: USER_KMS_RPC_SHM_SIZE,
            io_vaddr: USER_KMS_SECRET_SHM_VADDR,
            io_size: USER_KMS_SECRET_SHM_SIZE,
            rpc_ep_id: 7,
            io_ep_id: 8,
            vmo_id_base: 0xB000,
        }
    }
}

#[derive(Copy, Clone, Debug)]
pub(crate) struct ServiceFaultInfo {
    pub reason: TrapReason,
    pub fault_vaddr: u64,
    pub fault_ip: u64,
}

/// 單一無頭服務行程實例（僅持有行程私有資源；端點與共享 VMO 由 Supervisor 持有）
pub(crate) struct ServiceProcessInstance {
    pub pid: u32,
    pub guest_arch: TargetCpuArch,
    pub pt_root: PhysAddr,
    pub vmar: Vmar,
    pub cspace: CSpace,
    pub ctx: UserContext,
    pub rv64_cpu: Option<Rv64CpuState>,
    pub image_frames: Vec<PhysAddr>,
    pub mapped_runs: Vec<SandboxMappedRun>,
    pub mapped_run_count: usize,
    pub stack_frames: [PhysAddr; SERVICE_STACK_PAGES],
    pub heap_frames: [PhysAddr; USER_ABI_HEAP_PAGES],
    pub guard_frame: PhysAddr,
    pub shm_layout: HeadlessShmLayout,
}

impl ServiceProcessInstance {
    pub(crate) fn set_syscall_return(&mut self, host_arch_id: u8, ret: i64) {
        if let Some(ref mut rv) = self.rv64_cpu {
            rv.x[10] = ret as u64;
        } else {
            match host_arch_id {
                3 | 6 => self.ctx.gpr[10] = ret as u64,
                9 => self.ctx.gpr[4] = ret as u64,
                10 => self.ctx.gpr[2] = ret as u64,
                _ => self.ctx.gpr[0] = ret as u64,
            }
        }
    }
}

impl Rv64AddrSpace for ServiceProcessInstance {
    fn lookup_perms(&self, vaddr: u64) -> Option<MapPerms> {
        let user_rw = MapPerms::USER.union(MapPerms::READ).union(MapPerms::WRITE);
        for run in &self.mapped_runs[..self.mapped_run_count] {
            let end = run.base_vaddr + (run.page_count as u64) * PAGE_4K;
            if vaddr >= run.base_vaddr && vaddr < end {
                return Some(run.perms);
            }
        }
        if vaddr >= USER_ABI_STACK_VADDR && vaddr < USER_ABI_STACK_VADDR + SERVICE_STACK_SIZE {
            return Some(user_rw);
        }
        if vaddr >= USER_ABI_GUARD_VADDR && vaddr < USER_ABI_GUARD_VADDR + PAGE_4K {
            // Supervisor-only 防護頁（無 MapPerms::USER）：User-Space 讀取必觸發 PageFault
            return Some(MapPerms::READ);
        }
        if vaddr >= USER_ABI_HEAP_VADDR && vaddr < USER_ABI_HEAP_VADDR + USER_ABI_HEAP_SIZE {
            return Some(user_rw);
        }
        if vaddr >= self.shm_layout.rpc_vaddr
            && vaddr < self.shm_layout.rpc_vaddr + (self.shm_layout.rpc_size as u64)
        {
            return Some(user_rw);
        }
        if vaddr >= self.shm_layout.io_vaddr
            && vaddr < self.shm_layout.io_vaddr + (self.shm_layout.io_size as u64)
        {
            return Some(user_rw);
        }
        None
    }

    fn pt_root(&self) -> PhysAddr {
        self.pt_root
    }
}

pub(crate) fn reclaim_headless_service_process<H: ArchHal, A: FrameAllocator>(
    mut p: ServiceProcessInstance,
    alloc: &mut A,
) -> usize {
    let mode = H::mmu_mode();
    p.vmar.unmap_all::<H>(p.pt_root, mode);
    let pt_freed = PageTableWalker::free_user_page_tables::<H, A>(
        p.pt_root,
        mode,
        H::clone_kernel_upper_half_needed(),
        alloc,
    )
    .unwrap_or(0);

    let mut data_freed = 0usize;
    for pa in p.image_frames.drain(..) {
        if pa != 0 {
            alloc.free_frame_4k(pa);
            data_freed += 1;
        }
    }
    for pa in p.stack_frames {
        if pa != 0 {
            alloc.free_frame_4k(pa);
            data_freed += 1;
        }
    }
    for pa in p.heap_frames {
        if pa != 0 {
            alloc.free_frame_4k(pa);
            data_freed += 1;
        }
    }
    if p.guard_frame != 0 {
        alloc.free_frame_4k(p.guard_frame);
        data_freed += 1;
    }
    p.cspace.reset(0);
    pt_freed + data_freed
}

pub(crate) fn step_headless_service_once<H: ArchHal>(
    p: &mut ServiceProcessInstance,
) -> Result<(UserRunOutcome, ServiceTrapEvent), &'static str> {
    if let Some(mut rv_cpu) = p.rv64_cpu.take() {
        let mut ev = ServiceTrapEvent::None;
        let out = step_rv64_service_slice::<H, ServiceProcessInstance>(
            &mut rv_cpu,
            p,
            RV64_SLICE_INSN_BUDGET,
            &mut ev,
        );
        p.ctx.pc = rv_cpu.pc;
        p.ctx.sp = rv_cpu.x[2];
        p.rv64_cpu = Some(rv_cpu);
        Ok((out, ev))
    } else {
        let _hw_guard = SERVICE_HW_RUN_LOCK.lock();
        begin_service_trap_scope();
        H::register_syscall_hook(crate::sandbox_win::sandbox_syscall_bridge);
        let out_res = H::run_user_context(&mut p.ctx, p.pt_root)
            .map_err(|_| "HAL run_user_context failed for headless service");
        let ev = end_service_trap_scope();
        out_res.map(|o| (o, ev))
    }
}

pub(crate) fn spawn_headless_service_and_drive_to_ready<H: ArchHal, A: FrameAllocator>(
    elf_image: &[u8],
    rpc_shm_frames: &[PhysAddr],
    io_shm_frames: &[PhysAddr],
    shm_layout: HeadlessShmLayout,
    pid: u32,
    alloc: &mut A,
) -> Result<ServiceProcessInstance, &'static str> {
        if elf_image.is_empty() || rpc_shm_frames.is_empty() || io_shm_frames.is_empty() {
            return Err("service image or shared VMOs missing");
        }
        let host_arch_u8 = H::user_code_arch_id();
        let host_arch_u16 = host_arch_u8 as u16;
        let reg = BinaryFormatRegistry::with_defaults();
        let plan = reg
            .parse_auto(elf_image, host_arch_u8, LinuxDistroFlavor::Generic)
            .map_err(|_| "binfmt rejected vfsd ELF")?;
        plan.verify_entry_executable()
            .map_err(|_| "vfsd entry not in executable PT_LOAD")?;

        let guest_arch = plan.guest_arch.to_target_arch();
        let emulated = plan.requires_jit || guest_arch.requires_emulation_on(host_arch_u16);
        let allow_native_elf = !emulated
            && !plan.requires_jit
            && matches!(plan.format, BinaryFormatKind::Elf64 | BinaryFormatKind::Elf32);
        let allow_rv64_engine = !allow_native_elf
            && plan.format == BinaryFormatKind::Elf64
            && guest_arch == TargetCpuArch::Riscv64;
        if !allow_native_elf && !allow_rv64_engine {
            return Err("unsupported vfsd architecture for current host");
        }

        let mut seg_page_map: BTreeMap<u64, (PhysAddr, MapPerms)> = BTreeMap::new();
        let mut stack_frames = [0 as PhysAddr; SERVICE_STACK_PAGES];
        let mut heap_frames = [0 as PhysAddr; USER_ABI_HEAP_PAGES];
        let mut guard_frame: PhysAddr = 0;
        let mut pt_root: PhysAddr = 0;
        let mode = H::mmu_mode();

        let cleanup_partial = |seg_map: &BTreeMap<u64, (PhysAddr, MapPerms)>,
                               st_f: &[PhysAddr; SERVICE_STACK_PAGES],
                               hp_f: &[PhysAddr; USER_ABI_HEAP_PAGES],
                               gd_f: PhysAddr,
                               pt_r: PhysAddr,
                               vmar_opt: Option<&mut Vmar>,
                               al: &mut A| {
            if pt_r != 0 {
                if let Some(vm) = vmar_opt {
                    vm.unmap_all::<H>(pt_r, mode);
                }
                let _ = PageTableWalker::free_user_page_tables::<H, A>(
                    pt_r,
                    mode,
                    H::clone_kernel_upper_half_needed(),
                    al,
                );
            }
            for &(pa, _) in seg_map.values() {
                if pa != 0 {
                    al.free_frame_4k(pa);
                }
            }
            for &pa in st_f {
                if pa != 0 {
                    al.free_frame_4k(pa);
                }
            }
            for &pa in hp_f {
                if pa != 0 {
                    al.free_frame_4k(pa);
                }
            }
            if gd_f != 0 {
                al.free_frame_4k(gd_f);
            }
        };

        let vmar_ceiling = crate::usermode::user_space_limit_for_mode(mode);
        if USER_VFS_BLK_SHM_VADDR + (USER_VFS_BLK_SHM_SIZE as u64) > vmar_ceiling {
            return Err("service SHM exceeds architecture VMAR ceiling");
        }

        for seg in plan.active_segments() {
            if !seg.active || seg.mem_size == 0 {
                continue;
            }
            let file_end = seg
                .file_offset
                .checked_add(seg.file_size)
                .ok_or("vfsd segment file_offset overflow")?;
            if file_end > elf_image.len() {
                cleanup_partial(&seg_page_map, &stack_frames, &heap_frames, guard_frame, pt_root, None, alloc);
                return Err("vfsd segment file truncated");
            }
            let seg_end = seg
                .vaddr
                .checked_add(seg.mem_size)
                .ok_or("vfsd segment vaddr overflow")?;
            let page_base = seg.vaddr & !(PAGE_4K - 1);
            let page_end = seg_end
                .checked_add(PAGE_4K - 1)
                .ok_or("vfsd segment page_end overflow")?
                & !(PAGE_4K - 1);
            if page_base < USER_ABI_ELF_MIN_VADDR || page_end > USER_ABI_ELF_MAX_VADDR {
                cleanup_partial(&seg_page_map, &stack_frames, &heap_frames, guard_frame, pt_root, None, alloc);
                return Err("vfsd PT_LOAD outside service ELF VMAR zone");
            }
            let seg_pages = ((page_end - page_base) / PAGE_4K) as usize;
            if seg_pages == 0
                || seg_page_map.len().saturating_add(seg_pages) > MAX_SANDBOX_IMAGE_PAGES
            {
                cleanup_partial(&seg_page_map, &stack_frames, &heap_frames, guard_frame, pt_root, None, alloc);
                return Err("vfsd PT_LOAD exceeds page budget");
            }
            let user_perms = seg.perms.union(MapPerms::USER);
            if user_perms.contains(MapPerms::WRITE) && user_perms.contains(MapPerms::EXEC) {
                cleanup_partial(&seg_page_map, &stack_frames, &heap_frames, guard_frame, pt_root, None, alloc);
                return Err("vfsd PT_LOAD violates W^X");
            }

            for pi in 0..seg_pages {
                let page_va = page_base + (pi as u64) * PAGE_4K;
                if let Some((_, existing_perms)) = seg_page_map.get_mut(&page_va) {
                    let merged = existing_perms.union(user_perms);
                    if merged.contains(MapPerms::WRITE) && merged.contains(MapPerms::EXEC) {
                        cleanup_partial(&seg_page_map, &stack_frames, &heap_frames, guard_frame, pt_root, None, alloc);
                        return Err("vfsd shared boundary page violates W^X");
                    }
                    *existing_perms = merged;
                } else {
                    match alloc_zeroed_frame::<H, A>(alloc) {
                        Ok(pa) => {
                            seg_page_map.insert(page_va, (pa, user_perms));
                        }
                        Err(e) => {
                            cleanup_partial(&seg_page_map, &stack_frames, &heap_frames, guard_frame, pt_root, None, alloc);
                            return Err(e);
                        }
                    }
                }
            }

            let mut copied = 0usize;
            while copied < seg.file_size {
                let cur_va = seg.vaddr + (copied as u64);
                let page_va = cur_va & !(PAGE_4K - 1);
                let page_off = (cur_va - page_va) as usize;
                let take = (seg.file_size - copied).min((PAGE_4K as usize) - page_off);
                let &(pa, _) = seg_page_map
                    .get(&page_va)
                    .ok_or("internal: missing segment page")?;
                let src = &elf_image[seg.file_offset + copied..seg.file_offset + copied + take];
                if H::with_phys_frame_mut(pa, 12, |dst| {
                    dst[page_off..page_off + take].copy_from_slice(src);
                })
                .is_err()
                {
                    cleanup_partial(&seg_page_map, &stack_frames, &heap_frames, guard_frame, pt_root, None, alloc);
                    return Err("write vfsd segment frame failed");
                }
                copied += take;
            }
        }

        for slot in &mut stack_frames {
            match alloc_zeroed_frame::<H, A>(alloc) {
                Ok(pa) => *slot = pa,
                Err(e) => {
                    cleanup_partial(&seg_page_map, &stack_frames, &heap_frames, guard_frame, pt_root, None, alloc);
                    return Err(e);
                }
            }
        }
        for slot in &mut heap_frames {
            match alloc_zeroed_frame::<H, A>(alloc) {
                Ok(pa) => *slot = pa,
                Err(e) => {
                    cleanup_partial(&seg_page_map, &stack_frames, &heap_frames, guard_frame, pt_root, None, alloc);
                    return Err(e);
                }
            }
        }
        match alloc_zeroed_frame::<H, A>(alloc) {
            Ok(pa) => {
                let _ = H::with_phys_frame_mut(pa, 12, |b| b.fill(0x42));
                guard_frame = pa;
            }
            Err(e) => {
                cleanup_partial(&seg_page_map, &stack_frames, &heap_frames, guard_frame, pt_root, None, alloc);
                return Err(e);
            }
        }

        pt_root = match create_isolated_user_pt::<H, A>(alloc) {
            Ok(r) => r,
            Err(_) => {
                cleanup_partial(&seg_page_map, &stack_frames, &heap_frames, guard_frame, 0, None, alloc);
                return Err("create_isolated_user_pt for vfsd failed");
            }
        };

        let mut vmar = Vmar::new(USER_SPACE_BASE, vmar_ceiling, VmarFlags::NONE);
        let user_rw = MapPerms::USER.union(MapPerms::READ).union(MapPerms::WRITE);
        let sup_ro = MapPerms::READ; // Supervisor-only 防護哨兵頁

        let mut image_frames: Vec<PhysAddr> = Vec::with_capacity(seg_page_map.len());
        let mut mapped_runs: Vec<SandboxMappedRun> = Vec::new();
        let mut mapped_run_count = 0usize;
        let mut cur_run_base = 0u64;
        let mut cur_run_perms = MapPerms::READ;
        let mut cur_run_frames: Vec<PhysAddr> = Vec::new();

        for (&va, &(pa, perms)) in &seg_page_map {
            image_frames.push(pa);
            if !cur_run_frames.is_empty()
                && va == cur_run_base + (cur_run_frames.len() as u64) * PAGE_4K
                && perms == cur_run_perms
            {
                cur_run_frames.push(pa);
            } else {
                if !cur_run_frames.is_empty() {
                    if vmar
                        .map_frame_slice::<H, A>(
                            &cur_run_frames,
                            cur_run_base,
                            cur_run_perms,
                            pt_root,
                            mode,
                            alloc,
                        )
                        .is_err()
                    {
                        cleanup_partial(&seg_page_map, &stack_frames, &heap_frames, guard_frame, pt_root, Some(&mut vmar), alloc);
                        return Err("map vfsd PT_LOAD run failed");
                    }
                    mapped_runs.push(SandboxMappedRun {
                        base_vaddr: cur_run_base,
                        page_count: cur_run_frames.len(),
                        perms: cur_run_perms,
                    });
                    mapped_run_count = mapped_runs.len();
                    cur_run_frames.clear();
                }
                cur_run_base = va;
                cur_run_perms = perms;
                cur_run_frames.push(pa);
            }
        }
        if !cur_run_frames.is_empty() {
            if vmar
                .map_frame_slice::<H, A>(
                    &cur_run_frames,
                    cur_run_base,
                    cur_run_perms,
                    pt_root,
                    mode,
                    alloc,
                )
                .is_err()
            {
                cleanup_partial(&seg_page_map, &stack_frames, &heap_frames, guard_frame, pt_root, Some(&mut vmar), alloc);
                return Err("map vfsd final PT_LOAD run failed");
            }
            mapped_runs.push(SandboxMappedRun {
                base_vaddr: cur_run_base,
                page_count: cur_run_frames.len(),
                perms: cur_run_perms,
            });
            mapped_run_count = mapped_runs.len();
        }

        let map_ok = vmar
            .map_frame_slice::<H, A>(&stack_frames, USER_ABI_STACK_VADDR, user_rw, pt_root, mode, alloc)
            .is_ok()
            && vmar
                .map_frame_slice::<H, A>(&[guard_frame], USER_ABI_GUARD_VADDR, sup_ro, pt_root, mode, alloc)
                .is_ok()
            && vmar
                .map_frame_slice::<H, A>(&heap_frames, USER_ABI_HEAP_VADDR, user_rw, pt_root, mode, alloc)
                .is_ok()
            && vmar
                .map_frame_slice::<H, A>(rpc_shm_frames, shm_layout.rpc_vaddr, user_rw, pt_root, mode, alloc)
                .is_ok()
            && vmar
                .map_frame_slice::<H, A>(io_shm_frames, shm_layout.io_vaddr, user_rw, pt_root, mode, alloc)
                .is_ok();
        if !map_ok {
            cleanup_partial(&seg_page_map, &stack_frames, &heap_frames, guard_frame, pt_root, Some(&mut vmar), alloc);
            return Err("map vfsd service VMAR regions failed");
        }

        
        let mut cspace = CSpace::new((pid & 0xFFFF) as u16);
        let _ = cspace.mint(
            CapObject::Endpoint { ep_id: shm_layout.rpc_ep_id },
            CapRights::RECV.union(CapRights::SEND),
        );
        let _ = cspace.mint(
            CapObject::Endpoint { ep_id: shm_layout.io_ep_id },
            CapRights::SEND.union(CapRights::RECV),
        );
        let _ = cspace.mint(
            CapObject::Vmo {
                vmo_id: shm_layout.vmo_id_base | (pid * 2),
                page_count: rpc_shm_frames.len() as u32,
            },
            CapRights::READ.union(CapRights::WRITE),
        );
        let _ = cspace.mint(
            CapObject::Vmo {
                vmo_id: shm_layout.vmo_id_base | (pid * 2 + 1),
                page_count: io_shm_frames.len() as u32,
            },
            CapRights::READ.union(CapRights::WRITE),
        );

        let entry_pc = plan.entry_pc;
        let rv64_cpu = if allow_rv64_engine {
            Some(Rv64CpuState::new(
                entry_pc,
                SERVICE_STACK_INIT_SP,
                SERVICE_STACK_TOP,
            ))
        } else {
            None
        };

        let mut proc_inst = ServiceProcessInstance {
            pid,
            guest_arch,
            pt_root,
            vmar,
            cspace,
            ctx: UserContext::new_entry(entry_pc, SERVICE_STACK_INIT_SP),
            rv64_cpu,
            image_frames,
            mapped_runs,
            mapped_run_count,
            stack_frames,
            heap_frames,
            guard_frame,
            shm_layout,
        };

        // 推進新啟動之 `vfsd` 執行 `_start` 直至呼叫 `sys_service_ready_wait()` 掛起於 RPC 端點
        let mut init_preempts = 0u32;
        loop {
            let (outcome, ev) = step_headless_service_once::<H>(&mut proc_inst)?;
            match outcome {
                UserRunOutcome::Yielded => {
                    if ev == ServiceTrapEvent::ReadyWait {
                        return Ok(proc_inst);
                    }
                    let _ = reclaim_headless_service_process::<H, A>(proc_inst, alloc);
                    return Err("vfsd yielded without ReadyWait during startup");
                }
                UserRunOutcome::Preempted => {
                    init_preempts += 1;
                    if init_preempts >= MAX_PREEMPTS_WITHOUT_PROGRESS {
                        let _ = reclaim_headless_service_process::<H, A>(proc_inst, alloc);
                        return Err("vfsd hung before reaching ReadyWait");
                    }
                }
                UserRunOutcome::Exited(_) | UserRunOutcome::Faulted { .. } => {
                    let _ = reclaim_headless_service_process::<H, A>(proc_inst, alloc);
                    return Err("vfsd faulted or exited during startup");
                }
            }
        }
    }


pub use crate::net_sup::{
    LiveVirtioNetBackend, NetDnsOutcome, NetNicBackend, NetPingOutcome, NetServiceError,
    NetServiceStatus, NetServiceSupervisor, NetUdpOutcome,
};

/// User-Space `vfsd` 系統服務監督器與高階 RPC 代理
pub struct VfsServiceSupervisor {
    proc: Option<ServiceProcessInstance>,
    elf_image: Vec<u8>,
    rpc_shm_frames: [PhysAddr; USER_VFS_RPC_SHM_PAGES],
    blk_shm_frames: [PhysAddr; USER_VFS_BLK_SHM_PAGES],
    shm_allocated: bool,
    next_pid: u32,
    next_req_seq: u32,
    crash_count: u32,
    restart_count: u32,
    total_reclaimed_frames: usize,
    last_crash: Option<ServiceCrashRecoveryReport>,
    cached_stats: VolumeStats,
}

impl Default for VfsServiceSupervisor {
    fn default() -> Self {
        Self::new()
    }
}

impl VfsServiceSupervisor {
    pub const fn new() -> Self {
        Self {
            proc: None,
            elf_image: Vec::new(),
            rpc_shm_frames: [0; USER_VFS_RPC_SHM_PAGES],
            blk_shm_frames: [0; USER_VFS_BLK_SHM_PAGES],
            shm_allocated: false,
            next_pid: 1,
            next_req_seq: 1,
            crash_count: 0,
            restart_count: 0,
            total_reclaimed_frames: 0,
            last_crash: None,
            cached_stats: VolumeStats {
                mounted: false,
                generation: 0,
                active_slot: 0,
                total_blocks: 0,
                used_blocks: 0,
                used_inodes: 0,
                max_inodes: MAX_INODES as u16,
            },
        }
    }

    pub const fn is_online(&self) -> bool {
        self.proc.is_some()
    }

    pub fn active_pid(&self) -> Option<u32> {
        self.proc.as_ref().map(|p| p.pid)
    }

    pub fn active_guest_arch(&self) -> Option<TargetCpuArch> {
        self.proc.as_ref().map(|p| p.guest_arch)
    }

    pub const fn crash_count(&self) -> u32 {
        self.crash_count
    }

    pub const fn restart_count(&self) -> u32 {
        self.restart_count
    }

    pub const fn total_reclaimed_frames(&self) -> usize {
        self.total_reclaimed_frames
    }

    pub const fn last_crash_report(&self) -> Option<ServiceCrashRecoveryReport> {
        self.last_crash
    }

    pub const fn stats(&self) -> VolumeStats {
        self.cached_stats
    }

    /// 驗證 `sys-vfsd.lbp` BLAKE2s-256 完整性並啟動 User-Space `vfsd` 至 `ReadyWait`
    pub fn boot_from_lbp_bytes<H: ArchHal, A: FrameAllocator>(
        &mut self,
        raw_lbp: &[u8],
        alloc: &mut A,
    ) -> Result<u32, &'static str> {
        let view =
            parse_and_verify_lbp(raw_lbp, LBP_ARCH_ANY).map_err(|_| "sys-vfsd.lbp verify failed")?;
        if view.header.pkg_id_str() != "sys.vfsd" {
            return Err("unexpected service package id (expected sys.vfsd)");
        }
        let elf = view.binary.to_vec();
        self.boot_from_elf_bytes::<H, A>(&elf, alloc)
    }

    /// 直接自已載入之開機模組 `"sys-vfsd.lbp"` 啟動 `vfsd`
    pub fn boot_from_staged_module<H: ArchHal, A: FrameAllocator>(
        &mut self,
        alloc: &mut A,
    ) -> Result<u32, &'static str> {
        let raw_lbp = crate::shell_boot::find_boot_lbp_module("sys-vfsd.lbp")
            .ok_or("boot module sys-vfsd.lbp not staged")?;
        self.boot_from_lbp_bytes::<H, A>(raw_lbp, alloc)
    }

    pub fn boot_from_elf_bytes<H: ArchHal, A: FrameAllocator>(
        &mut self,
        elf_bytes: &[u8],
        alloc: &mut A,
    ) -> Result<u32, &'static str> {
        if elf_bytes.is_empty() {
            return Err("empty vfsd ELF image");
        }
        if self.proc.is_some() {
            let _ = self.reclaim_active_process::<H, A>(alloc);
        }
        self.ensure_shared_vmos_allocated::<H, A>(alloc)?;
        self.elf_image.clear();
        self.elf_image.extend_from_slice(elf_bytes);
        self.spawn_and_drive_to_ready::<H, A>(alloc)
    }

    /// 完整關閉服務並釋放私有頁框、頁表以及持久共享 VMO（供測試驗證零頁框洩漏）
    pub fn shutdown_and_free_all<H: ArchHal, A: FrameAllocator>(&mut self, alloc: &mut A) -> usize {
        let mut freed = self.reclaim_active_process::<H, A>(alloc);
        if self.shm_allocated {
            for pa in &mut self.rpc_shm_frames {
                if *pa != 0 {
                    alloc.free_frame_4k(*pa);
                    *pa = 0;
                    freed += 1;
                }
            }
            for pa in &mut self.blk_shm_frames {
                if *pa != 0 {
                    alloc.free_frame_4k(*pa);
                    *pa = 0;
                    freed += 1;
                }
            }
            self.shm_allocated = false;
        }
        freed
    }

    fn ensure_shared_vmos_allocated<H: ArchHal, A: FrameAllocator>(
        &mut self,
        alloc: &mut A,
    ) -> Result<(), &'static str> {
        if self.shm_allocated {
            return Ok(());
        }
        for i in 0..USER_VFS_RPC_SHM_PAGES {
            match alloc_zeroed_frame::<H, A>(alloc) {
                Ok(pa) => self.rpc_shm_frames[i] = pa,
                Err(e) => {
                    for j in 0..i {
                        alloc.free_frame_4k(self.rpc_shm_frames[j]);
                        self.rpc_shm_frames[j] = 0;
                    }
                    return Err(e);
                }
            }
        }
        for i in 0..USER_VFS_BLK_SHM_PAGES {
            match alloc_zeroed_frame::<H, A>(alloc) {
                Ok(pa) => self.blk_shm_frames[i] = pa,
                Err(e) => {
                    for j in 0..i {
                        alloc.free_frame_4k(self.blk_shm_frames[j]);
                        self.blk_shm_frames[j] = 0;
                    }
                    for j in 0..USER_VFS_RPC_SHM_PAGES {
                        alloc.free_frame_4k(self.rpc_shm_frames[j]);
                        self.rpc_shm_frames[j] = 0;
                    }
                    return Err(e);
                }
            }
        }
        self.shm_allocated = true;
        Ok(())
    }

    /// 僅回收當前 `vfsd` 行程之私有資源與頁表，嚴格保留持久端點與 `rpc_shm` / `blk_shm`
    fn reclaim_active_process<H: ArchHal, A: FrameAllocator>(&mut self, alloc: &mut A) -> usize {
        let Some(mut p) = self.proc.take() else {
            return 0;
        };
        let mode = H::mmu_mode();
        p.vmar.unmap_all::<H>(p.pt_root, mode);
        let pt_freed = PageTableWalker::free_user_page_tables::<H, A>(
            p.pt_root,
            mode,
            H::clone_kernel_upper_half_needed(),
            alloc,
        )
        .unwrap_or(0);

        let mut data_freed = 0usize;
        for pa in p.image_frames.drain(..) {
            if pa != 0 {
                alloc.free_frame_4k(pa);
                data_freed += 1;
            }
        }
        for pa in p.stack_frames {
            if pa != 0 {
                alloc.free_frame_4k(pa);
                data_freed += 1;
            }
        }
        for pa in p.heap_frames {
            if pa != 0 {
                alloc.free_frame_4k(pa);
                data_freed += 1;
            }
        }
        if p.guard_frame != 0 {
            alloc.free_frame_4k(p.guard_frame);
            data_freed += 1;
        }
        p.cspace.reset(0);

        let total = pt_freed + data_freed;
        self.total_reclaimed_frames = self.total_reclaimed_frames.saturating_add(total);
        total
    }

    fn spawn_and_drive_to_ready<H: ArchHal, A: FrameAllocator>(
        &mut self,
        alloc: &mut A,
    ) -> Result<u32, &'static str> {
        if self.elf_image.is_empty() || !self.shm_allocated {
            return Err("service image or shared VMOs missing");
        }
        let pid = self.next_pid;
        self.next_pid = self.next_pid.wrapping_add(1).max(1);
        let proc_inst = spawn_headless_service_and_drive_to_ready::<H, A>(
            &self.elf_image,
            &self.rpc_shm_frames,
            &self.blk_shm_frames,
            HeadlessShmLayout::vfsd(),
            pid,
            alloc,
        )?;
        self.proc = Some(proc_inst);
        Ok(pid)
    }

    fn step_process_once<H: ArchHal>(
        &mut self,
    ) -> Result<(UserRunOutcome, ServiceTrapEvent), &'static str> {
        let Some(ref mut p) = self.proc else {
            return Err("vfsd process not running");
        };
        step_headless_service_once::<H>(p)
    }

    fn handle_controlled_block_ipc<H: ArchHal, D: LbfsBlockDevice>(
        &mut self,
        dev: &mut D,
        op_raw: u16,
        start_lba: u64,
        sector_count: u32,
    ) -> i64 {
        let mut hdr_buf = [0u8; USER_VFS_BLK_HEADER_BYTES];
        if read_shm_bytes::<H>(&self.blk_shm_frames, 0, &mut hdr_buf).is_err() {
            return VFS_RPC_ERR_IO as i64;
        }
        let Some(mut hdr) = VfsBlkShmHeader::read_from_shm(&hdr_buf) else {
            return VFS_RPC_ERR_BAD_PROTOCOL as i64;
        };
        if hdr.op != op_raw {
            hdr.op = op_raw;
            hdr.start_lba = start_lba;
            hdr.sector_count = sector_count;
        }
        hdr.capacity_sectors = dev.capacity_sectors();

        match VfsBlkOp::from_u16(hdr.op) {
            Some(VfsBlkOp::QueryCapacity) => {
                hdr.status = VFS_RPC_OK;
            }
            Some(VfsBlkOp::ReadSectors) => {
                let sc = hdr.sector_count as usize;
                if sc > USER_VFS_BLK_MAX_SECTORS {
                    hdr.status = VFS_RPC_ERR_BAD_PROTOCOL;
                } else if sc == 0 {
                    hdr.status = VFS_RPC_OK;
                } else {
                    let mut sec_buf = [0u8; USER_VFS_BLK_MAX_SECTORS * SECTOR_SIZE];
                    let bytes = sc * SECTOR_SIZE;
                    match dev.read_sectors(hdr.start_lba, &mut sec_buf[..bytes]) {
                        Ok(()) => {
                            if write_shm_bytes::<H>(
                                &self.blk_shm_frames,
                                USER_VFS_BLK_HEADER_BYTES,
                                &sec_buf[..bytes],
                            )
                            .is_ok()
                            {
                                hdr.status = VFS_RPC_OK;
                            } else {
                                hdr.status = VFS_RPC_ERR_IO;
                            }
                        }
                        Err(e) => hdr.status = if e == LbfsError::DiskTooSmall {
                            VFS_RPC_ERR_DISK_TOO_SMALL
                        } else {
                            VFS_RPC_ERR_IO
                        },
                    }
                }
            }
            Some(VfsBlkOp::WriteSectorsFlush) => {
                let sc = hdr.sector_count as usize;
                if sc > USER_VFS_BLK_MAX_SECTORS {
                    hdr.status = VFS_RPC_ERR_BAD_PROTOCOL;
                } else if sc == 0 {
                    hdr.status = VFS_RPC_OK;
                } else {
                    let mut sec_buf = [0u8; USER_VFS_BLK_MAX_SECTORS * SECTOR_SIZE];
                    let bytes = sc * SECTOR_SIZE;
                    if read_shm_bytes::<H>(
                        &self.blk_shm_frames,
                        USER_VFS_BLK_HEADER_BYTES,
                        &mut sec_buf[..bytes],
                    )
                    .is_err()
                    {
                        hdr.status = VFS_RPC_ERR_IO;
                    } else {
                        match dev.write_sectors_and_flush(hdr.start_lba, &sec_buf[..bytes]) {
                            Ok(()) => hdr.status = VFS_RPC_OK,
                            Err(_) => hdr.status = VFS_RPC_ERR_IO,
                        }
                    }
                }
            }
            None => {
                hdr.status = VFS_RPC_ERR_BAD_PROTOCOL;
            }
        }

        hdr.write_to_shm(&mut hdr_buf);
        let _ = write_shm_bytes::<H>(&self.blk_shm_frames, 0, &hdr_buf);
        hdr.status as i64
    }

    fn recover_from_crash<H: ArchHal, A: FrameAllocator>(
        &mut self,
        fault: ServiceFaultInfo,
        alloc: &mut A,
    ) -> Result<ServiceCrashRecoveryReport, &'static str> {
        let crashed_pid = self.proc.as_ref().map(|p| p.pid).unwrap_or(0);
        self.crash_count = self.crash_count.saturating_add(1);
        let reclaimed_frames = self.reclaim_active_process::<H, A>(alloc);

        // 清空殘留共享緩衝區標頭，防止半途殘留欄位干擾新行程
        let zero_rpc = [0u8; USER_VFS_RPC_HEADER_BYTES];
        let zero_blk = [0u8; USER_VFS_BLK_HEADER_BYTES];
        let _ = write_shm_bytes::<H>(&self.rpc_shm_frames, 0, &zero_rpc);
        let _ = write_shm_bytes::<H>(&self.blk_shm_frames, 0, &zero_blk);

        let restarted_pid = self.spawn_and_drive_to_ready::<H, A>(alloc)?;
        self.restart_count = self.restart_count.saturating_add(1);
        let report = ServiceCrashRecoveryReport {
            crashed_pid,
            restarted_pid,
            reason: fault.reason,
            fault_vaddr: fault.fault_vaddr,
            fault_ip: fault.fault_ip,
            reclaimed_frames,
            total_restarts: self.restart_count,
        };
        self.last_crash = Some(report);
        Ok(report)
    }

    fn drive_single_rpc_attempt<H: ArchHal, D: LbfsBlockDevice>(
        &mut self,
        dev: &mut D,
        req: &VfsRpcHeader,
        payload_in: &[u8],
    ) -> Result<Result<VfsRpcHeader, ServiceFaultInfo>, &'static str> {
        if payload_in.len() > USER_VFS_RPC_MAX_DATA {
            return Err("RPC payload exceeds VFS_RPC_SHM data window");
        }
        let mut hdr_raw = [0u8; USER_VFS_RPC_HEADER_BYTES];
        req.write_to_shm(&mut hdr_raw);
        write_shm_bytes::<H>(&self.rpc_shm_frames, 0, &hdr_raw)?;
        if !payload_in.is_empty() {
            write_shm_bytes::<H>(&self.rpc_shm_frames, USER_VFS_RPC_HEADER_BYTES, payload_in)?;
        }

        let host_arch_id = H::user_code_arch_id();
        let mut blk_calls = 0usize;
        let mut preempt_streak = 0u32;

        loop {
            let (outcome, ev) = self.step_process_once::<H>()?;
            match outcome {
                UserRunOutcome::Yielded => match ev {
                    ServiceTrapEvent::BlockIpcCall {
                        op,
                        start_lba,
                        sector_count,
                    } => {
                        blk_calls += 1;
                        if blk_calls > MAX_BLK_CALLS_PER_RPC {
                            let ip = self.proc.as_ref().map(|p| p.ctx.pc).unwrap_or(0);
                            return Ok(Err(ServiceFaultInfo {
                                reason: TrapReason::GeneralProtection,
                                fault_vaddr: 0,
                                fault_ip: ip,
                            }));
                        }
                        preempt_streak = 0;
                        let rc = self.handle_controlled_block_ipc::<H, D>(
                            dev,
                            op,
                            start_lba,
                            sector_count,
                        );
                        if let Some(ref mut p) = self.proc {
                            p.set_syscall_return(host_arch_id, rc);
                        }
                    }
                    ServiceTrapEvent::NicIpcCall { .. } => {
                        if let Some(ref mut p) = self.proc {
                            p.set_syscall_return(H::user_code_arch_id(), E_BADCAP);
                        }
                    }
                    ServiceTrapEvent::ReplyWait { .. } => {
                        read_shm_bytes::<H>(&self.rpc_shm_frames, 0, &mut hdr_raw)?;
                        let resp = VfsRpcHeader::read_from_shm(&hdr_raw)
                            .ok_or("corrupted VfsRpcHeader in ReplyWait")?;
                        if resp.mounted {
                            self.cached_stats = VolumeStats {
                                mounted: resp.mounted,
                                generation: resp.generation,
                                active_slot: resp.active_slot,
                                total_blocks: resp.total_blocks,
                                used_blocks: resp.used_blocks,
                                used_inodes: resp.used_inodes,
                                max_inodes: resp.max_inodes,
                            };
                        }
                        return Ok(Ok(resp));
                    }
                    _ => {
                        let ip = self.proc.as_ref().map(|p| p.ctx.pc).unwrap_or(0);
                        return Ok(Err(ServiceFaultInfo {
                            reason: TrapReason::GeneralProtection,
                            fault_vaddr: 0,
                            fault_ip: ip,
                        }));
                    }
                },
                UserRunOutcome::Preempted => {
                    preempt_streak += 1;
                    if preempt_streak >= MAX_PREEMPTS_WITHOUT_PROGRESS {
                        let ip = self.proc.as_ref().map(|p| p.ctx.pc).unwrap_or(0);
                        return Ok(Err(ServiceFaultInfo {
                            reason: TrapReason::GeneralProtection,
                            fault_vaddr: 0,
                            fault_ip: ip,
                        }));
                    }
                }
                UserRunOutcome::Faulted {
                    reason,
                    fault_vaddr,
                    ip,
                    ..
                } => {
                    return Ok(Err(ServiceFaultInfo {
                        reason,
                        fault_vaddr,
                        fault_ip: ip,
                    }));
                }
                UserRunOutcome::Exited(_) => {
                    let ip = self.proc.as_ref().map(|p| p.ctx.pc).unwrap_or(0);
                    return Ok(Err(ServiceFaultInfo {
                        reason: TrapReason::GeneralProtection,
                        fault_vaddr: 0,
                        fault_ip: ip,
                    }));
                }
            }
        }
    }

    fn call_rpc_with_auto_restart<H: ArchHal, A: FrameAllocator, D: LbfsBlockDevice>(
        &mut self,
        alloc: &mut A,
        dev: &mut D,
        mut req: VfsRpcHeader,
        payload_in: &[u8],
    ) -> Result<VfsRpcHeader, &'static str> {
        if self.proc.is_none() {
            if self.elf_image.is_empty() {
                self.boot_from_staged_module::<H, A>(alloc)?;
            } else {
                self.spawn_and_drive_to_ready::<H, A>(alloc)?;
            }
        }

        let seq = self.next_req_seq;
        self.next_req_seq = self.next_req_seq.wrapping_add(1).max(1);
        req.req_seq = seq;

        match self.drive_single_rpc_attempt::<H, D>(dev, &req, payload_in)? {
            Ok(resp) => Ok(resp),
            Err(fault) => {
                // 行程崩潰：回收舊 PID 頁框與頁表、保留端點重啟新 PID，並透明重送一次請求
                let _ = self.recover_from_crash::<H, A>(fault, alloc)?;
                let retry_seq = self.next_req_seq;
                self.next_req_seq = self.next_req_seq.wrapping_add(1).max(1);
                req.req_seq = retry_seq;
                match self.drive_single_rpc_attempt::<H, D>(dev, &req, payload_in)? {
                    Ok(resp) => Ok(resp),
                    Err(fault2) => {
                        let _ = self.recover_from_crash::<H, A>(fault2, alloc);
                        Err("vfsd faulted twice consecutively on same RPC")
                    }
                }
            }
        }
    }

    /// 故障注入：向 User-Space `vfsd` 發送 `VfsRpcOp::DebugCrash`，實證硬體 `#PF` 隔離與自動重啟
    pub fn inject_debug_crash<H: ArchHal, A: FrameAllocator, D: LbfsBlockDevice>(
        &mut self,
        alloc: &mut A,
        dev: &mut D,
    ) -> Result<ServiceCrashRecoveryReport, &'static str> {
        if self.proc.is_none() {
            if self.elf_image.is_empty() {
                self.boot_from_staged_module::<H, A>(alloc)?;
            } else {
                self.spawn_and_drive_to_ready::<H, A>(alloc)?;
            }
        }
        let seq = self.next_req_seq;
        self.next_req_seq = self.next_req_seq.wrapping_add(1).max(1);
        let req = VfsRpcHeader::new_request(VfsRpcOp::DebugCrash, seq, 0);
        match self.drive_single_rpc_attempt::<H, D>(dev, &req, &[])? {
            Err(fault) => self.recover_from_crash::<H, A>(fault, alloc),
            Ok(_) => Err("vfsd did not trigger hardware fault on DebugCrash"),
        }
    }

    // =========================================================================
    // 與 `LbfsVolume` 對齊之高階 VFS Client Proxy API（供桌面殼與系統呼叫使用）
    // =========================================================================

    pub fn ping<H: ArchHal, A: FrameAllocator, D: LbfsBlockDevice>(
        &mut self,
        alloc: &mut A,
        dev: &mut D,
        now_secs: u64,
    ) -> Result<(u32, u16), LbfsError> {
        let req = VfsRpcHeader::new_request(VfsRpcOp::Ping, 0, now_secs);
        let resp = self
            .call_rpc_with_auto_restart::<H, A, D>(alloc, dev, req, &[])
            .map_err(|_| LbfsError::IoError)?;
        if resp.status != VFS_RPC_OK {
            return Err(rpc_status_to_lbfs_err(resp.status));
        }
        Ok((resp.result_u32, resp.flags))
    }

    pub fn mount_or_format<H: ArchHal, A: FrameAllocator, D: LbfsBlockDevice>(
        &mut self,
        alloc: &mut A,
        dev: &mut D,
        now_secs: u64,
    ) -> Result<VolumeStats, LbfsError> {
        let req = VfsRpcHeader::new_request(VfsRpcOp::MountOrFormat, 0, now_secs);
        let resp = self
            .call_rpc_with_auto_restart::<H, A, D>(alloc, dev, req, &[])
            .map_err(|_| LbfsError::IoError)?;
        if resp.status != VFS_RPC_OK {
            return Err(rpc_status_to_lbfs_err(resp.status));
        }
        Ok(self.cached_stats)
    }

    pub fn refresh_stats<H: ArchHal, A: FrameAllocator, D: LbfsBlockDevice>(
        &mut self,
        alloc: &mut A,
        dev: &mut D,
        now_secs: u64,
    ) -> Result<VolumeStats, LbfsError> {
        let req = VfsRpcHeader::new_request(VfsRpcOp::Stats, 0, now_secs);
        let resp = self
            .call_rpc_with_auto_restart::<H, A, D>(alloc, dev, req, &[])
            .map_err(|_| LbfsError::IoError)?;
        if resp.status != VFS_RPC_OK {
            return Err(rpc_status_to_lbfs_err(resp.status));
        }
        Ok(self.cached_stats)
    }

    pub fn stat<H: ArchHal, A: FrameAllocator, D: LbfsBlockDevice>(
        &mut self,
        alloc: &mut A,
        dev: &mut D,
        path: &str,
        now_secs: u64,
    ) -> Result<DirEntry, LbfsError> {
        let mut req = VfsRpcHeader::new_request(VfsRpcOp::Stat, 0, now_secs);
        if !req.set_path(path) {
            return Err(LbfsError::InvalidPath);
        }
        let resp = self
            .call_rpc_with_auto_restart::<H, A, D>(alloc, dev, req, &[])
            .map_err(|_| LbfsError::IoError)?;
        if resp.status != VFS_RPC_OK {
            return Err(rpc_status_to_lbfs_err(resp.status));
        }
        let mut raw = [0u8; VFS_WIRE_DIR_ENTRY_BYTES];
        read_shm_bytes::<H>(&self.rpc_shm_frames, USER_VFS_RPC_HEADER_BYTES, &mut raw)
            .map_err(|_| LbfsError::IoError)?;
        let wire = VfsWireDirEntry::decode(&raw).ok_or(LbfsError::IoError)?;
        Ok(wire_to_dir_entry(&wire))
    }

    pub fn list_dir<H: ArchHal, A: FrameAllocator, D: LbfsBlockDevice>(
        &mut self,
        alloc: &mut A,
        dev: &mut D,
        path: &str,
        out: &mut [DirEntry],
        now_secs: u64,
    ) -> Result<usize, LbfsError> {
        if out.is_empty() {
            let mut req = VfsRpcHeader::new_request(VfsRpcOp::ListDir, 0, now_secs);
            if !req.set_path(path) {
                return Err(LbfsError::InvalidPath);
            }
            req.offset = 0;
            req.max_out_len = 0;
            let resp = self
                .call_rpc_with_auto_restart::<H, A, D>(alloc, dev, req, &[])
                .map_err(|_| LbfsError::IoError)?;
            if resp.status != VFS_RPC_OK {
                return Err(rpc_status_to_lbfs_err(resp.status));
            }
            return Ok(0);
        }

        let mut filled = 0usize;
        let mut raw = [0u8; VFS_WIRE_DIR_ENTRY_BYTES];
        while filled < out.len() {
            let mut req = VfsRpcHeader::new_request(VfsRpcOp::ListDir, 0, now_secs);
            if !req.set_path(path) {
                return Err(LbfsError::InvalidPath);
            }
            req.offset = filled as u32;
            req.max_out_len = (out.len() - filled) as u32;
            let resp = self
                .call_rpc_with_auto_restart::<H, A, D>(alloc, dev, req, &[])
                .map_err(|_| LbfsError::IoError)?;
            if resp.status != VFS_RPC_OK {
                return Err(rpc_status_to_lbfs_err(resp.status));
            }
            let got = (resp.result_u32 as usize).min(out.len() - filled);
            for i in 0..got {
                let off = USER_VFS_RPC_HEADER_BYTES + i * VFS_WIRE_DIR_ENTRY_BYTES;
                read_shm_bytes::<H>(&self.rpc_shm_frames, off, &mut raw)
                    .map_err(|_| LbfsError::IoError)?;
                let wire = VfsWireDirEntry::decode(&raw).ok_or(LbfsError::IoError)?;
                out[filled + i] = wire_to_dir_entry(&wire);
            }
            filled += got;
            let total = resp.max_out_len as usize;
            if got == 0 || filled >= total {
                break;
            }
        }
        Ok(filled)
    }

    pub fn list_dir_vec<H: ArchHal, A: FrameAllocator, D: LbfsBlockDevice>(
        &mut self,
        alloc: &mut A,
        dev: &mut D,
        path: &str,
        now_secs: u64,
    ) -> Result<Vec<DirEntry>, LbfsError> {
        let mut items = Vec::new();
        let mut raw = [0u8; VFS_WIRE_DIR_ENTRY_BYTES];
        let mut cursor = 0usize;
        loop {
            let mut req = VfsRpcHeader::new_request(VfsRpcOp::ListDir, 0, now_secs);
            if !req.set_path(path) {
                return Err(LbfsError::InvalidPath);
            }
            req.offset = cursor as u32;
            req.max_out_len = 0;
            let resp = self
                .call_rpc_with_auto_restart::<H, A, D>(alloc, dev, req, &[])
                .map_err(|_| LbfsError::IoError)?;
            if resp.status != VFS_RPC_OK {
                return Err(rpc_status_to_lbfs_err(resp.status));
            }
            let got = resp.result_u32 as usize;
            let total = resp.max_out_len as usize;
            if items.is_empty() && total > 0 {
                items.reserve(total.min(MAX_INODES));
            }
            for i in 0..got {
                let off = USER_VFS_RPC_HEADER_BYTES + i * VFS_WIRE_DIR_ENTRY_BYTES;
                read_shm_bytes::<H>(&self.rpc_shm_frames, off, &mut raw)
                    .map_err(|_| LbfsError::IoError)?;
                let wire = VfsWireDirEntry::decode(&raw).ok_or(LbfsError::IoError)?;
                items.push(wire_to_dir_entry(&wire));
            }
            cursor += got;
            if got == 0 || cursor >= total {
                break;
            }
        }
        Ok(items)
    }

    pub fn read_file_range<H: ArchHal, A: FrameAllocator, D: LbfsBlockDevice>(
        &mut self,
        alloc: &mut A,
        dev: &mut D,
        path: &str,
        offset: usize,
        out: &mut [u8],
        now_secs: u64,
    ) -> Result<usize, LbfsError> {
        if out.is_empty() {
            let _ = self.stat::<H, A, D>(alloc, dev, path, now_secs)?;
            return Ok(0);
        }
        let mut total = 0usize;
        while total < out.len() {
            let chunk = (out.len() - total).min(USER_VFS_RPC_MAX_DATA);
            let cur_off = offset.checked_add(total).ok_or(LbfsError::InvalidPath)?;
            if cur_off > MAX_FILE_BYTES {
                break;
            }
            let mut req = VfsRpcHeader::new_request(VfsRpcOp::ReadFileRange, 0, now_secs);
            if !req.set_path(path) {
                return Err(LbfsError::InvalidPath);
            }
            req.offset = cur_off as u32;
            req.max_out_len = chunk as u32;
            let resp = self
                .call_rpc_with_auto_restart::<H, A, D>(alloc, dev, req, &[])
                .map_err(|_| LbfsError::IoError)?;
            if resp.status != VFS_RPC_OK {
                return Err(rpc_status_to_lbfs_err(resp.status));
            }
            let got = (resp.data_len as usize).min(chunk);
            if got == 0 {
                break;
            }
            read_shm_bytes::<H>(
                &self.rpc_shm_frames,
                USER_VFS_RPC_HEADER_BYTES,
                &mut out[total..total + got],
            )
            .map_err(|_| LbfsError::IoError)?;
            total += got;
            if got < chunk {
                break;
            }
        }
        Ok(total)
    }

    pub fn read_file<H: ArchHal, A: FrameAllocator, D: LbfsBlockDevice>(
        &mut self,
        alloc: &mut A,
        dev: &mut D,
        path: &str,
        out: &mut [u8],
        now_secs: u64,
    ) -> Result<usize, LbfsError> {
        self.read_file_range::<H, A, D>(alloc, dev, path, 0, out, now_secs)
    }

    pub fn write_file_range_with_flags<H: ArchHal, A: FrameAllocator, D: LbfsBlockDevice>(
        &mut self,
        alloc: &mut A,
        dev: &mut D,
        path: &str,
        offset: usize,
        data: &[u8],
        flags: u8,
        truncate_at_end: bool,
        now_secs: u64,
    ) -> Result<(u16, u32), LbfsError> {
        let end = offset.checked_add(data.len()).ok_or(LbfsError::FileTooLarge)?;
        if end > MAX_FILE_BYTES {
            return Err(LbfsError::FileTooLarge);
        }
        if data.is_empty() {
            let mut req = VfsRpcHeader::new_request(VfsRpcOp::WriteFileRange, 0, now_secs);
            if !req.set_path(path) {
                return Err(LbfsError::InvalidPath);
            }
            req.offset = offset as u32;
            req.data_len = 0;
            req.flags = (flags as u16)
                | if truncate_at_end {
                    VFS_RPC_WRITE_FLAG_TRUNCATE_AT_END
                } else {
                    0
                };
            let resp = self
                .call_rpc_with_auto_restart::<H, A, D>(alloc, dev, req, &[])
                .map_err(|_| LbfsError::IoError)?;
            if resp.status != VFS_RPC_OK {
                return Err(rpc_status_to_lbfs_err(resp.status));
            }
            return Ok((resp.result_u32 as u16, resp.max_out_len));
        }

        let mut sent = 0usize;
        let mut last_ino = 0u16;
        let mut last_sz = 0u32;
        while sent < data.len() {
            let chunk_len = (data.len() - sent).min(USER_VFS_RPC_MAX_DATA);
            let is_last = sent + chunk_len == data.len();
            let mut req = VfsRpcHeader::new_request(VfsRpcOp::WriteFileRange, 0, now_secs);
            if !req.set_path(path) {
                return Err(LbfsError::InvalidPath);
            }
            req.offset = (offset + sent) as u32;
            req.data_len = chunk_len as u32;
            req.flags = (flags as u16)
                | if is_last && truncate_at_end {
                    VFS_RPC_WRITE_FLAG_TRUNCATE_AT_END
                } else {
                    0
                };
            let resp = self
                .call_rpc_with_auto_restart::<H, A, D>(
                    alloc,
                    dev,
                    req,
                    &data[sent..sent + chunk_len],
                )
                .map_err(|_| LbfsError::IoError)?;
            if resp.status != VFS_RPC_OK {
                return Err(rpc_status_to_lbfs_err(resp.status));
            }
            last_ino = resp.result_u32 as u16;
            last_sz = resp.max_out_len;
            sent += chunk_len;
        }
        Ok((last_ino, last_sz))
    }

    pub fn write_file_with_flags<H: ArchHal, A: FrameAllocator, D: LbfsBlockDevice>(
        &mut self,
        alloc: &mut A,
        dev: &mut D,
        path: &str,
        data: &[u8],
        flags: u8,
        now_secs: u64,
    ) -> Result<u16, LbfsError> {
        if data.len() > USER_VFS_RPC_MAX_DATA {
            let (ino, _) = self.write_file_range_with_flags::<H, A, D>(
                alloc, dev, path, 0, data, flags, true, now_secs,
            )?;
            return Ok(ino);
        }
        let mut req = VfsRpcHeader::new_request(VfsRpcOp::WriteFile, 0, now_secs);
        if !req.set_path(path) {
            return Err(LbfsError::InvalidPath);
        }
        req.data_len = data.len() as u32;
        req.flags = flags as u16;
        let resp = self
            .call_rpc_with_auto_restart::<H, A, D>(alloc, dev, req, data)
            .map_err(|_| LbfsError::IoError)?;
        if resp.status != VFS_RPC_OK {
            return Err(rpc_status_to_lbfs_err(resp.status));
        }
        Ok(resp.result_u32 as u16)
    }

    pub fn write_file<H: ArchHal, A: FrameAllocator, D: LbfsBlockDevice>(
        &mut self,
        alloc: &mut A,
        dev: &mut D,
        path: &str,
        data: &[u8],
        now_secs: u64,
    ) -> Result<u16, LbfsError> {
        self.write_file_with_flags::<H, A, D>(alloc, dev, path, data, 0, now_secs)
    }

    pub fn mkdir<H: ArchHal, A: FrameAllocator, D: LbfsBlockDevice>(
        &mut self,
        alloc: &mut A,
        dev: &mut D,
        path: &str,
        now_secs: u64,
    ) -> Result<u16, LbfsError> {
        let mut req = VfsRpcHeader::new_request(VfsRpcOp::Mkdir, 0, now_secs);
        if !req.set_path(path) {
            return Err(LbfsError::InvalidPath);
        }
        let resp = self
            .call_rpc_with_auto_restart::<H, A, D>(alloc, dev, req, &[])
            .map_err(|_| LbfsError::IoError)?;
        if resp.status != VFS_RPC_OK {
            return Err(rpc_status_to_lbfs_err(resp.status));
        }
        Ok(resp.result_u32 as u16)
    }

    pub fn remove<H: ArchHal, A: FrameAllocator, D: LbfsBlockDevice>(
        &mut self,
        alloc: &mut A,
        dev: &mut D,
        path: &str,
        now_secs: u64,
    ) -> Result<(), LbfsError> {
        let mut req = VfsRpcHeader::new_request(VfsRpcOp::Remove, 0, now_secs);
        if !req.set_path(path) {
            return Err(LbfsError::InvalidPath);
        }
        let resp = self
            .call_rpc_with_auto_restart::<H, A, D>(alloc, dev, req, &[])
            .map_err(|_| LbfsError::IoError)?;
        if resp.status != VFS_RPC_OK {
            return Err(rpc_status_to_lbfs_err(resp.status));
        }
        Ok(())
    }

    pub fn ensure_default_app_manifests<H: ArchHal, A: FrameAllocator, D: LbfsBlockDevice>(
        &mut self,
        alloc: &mut A,
        dev: &mut D,
        now_secs: u64,
    ) -> Result<bool, LbfsError> {
        let req = VfsRpcHeader::new_request(VfsRpcOp::EnsureDefaultManifests, 0, now_secs);
        let resp = self
            .call_rpc_with_auto_restart::<H, A, D>(alloc, dev, req, &[])
            .map_err(|_| LbfsError::IoError)?;
        if resp.status != VFS_RPC_OK {
            return Err(rpc_status_to_lbfs_err(resp.status));
        }
        Ok(resp.result_u32 != 0)
    }

    pub fn list_installed_packages<H: ArchHal, A: FrameAllocator, D: LbfsBlockDevice>(
        &mut self,
        alloc: &mut A,
        dev: &mut D,
        out: &mut [InstalledPackageInfo],
        now_secs: u64,
    ) -> Result<usize, LbpError> {
        let req = VfsRpcHeader::new_request(VfsRpcOp::ListInstalledPackages, 0, now_secs);
        let resp = self
            .call_rpc_with_auto_restart::<H, A, D>(alloc, dev, req, &[])
            .map_err(|_| LbpError::Vfs(LbfsError::IoError))?;
        if resp.status != VFS_RPC_OK {
            return Err(rpc_status_to_lbp_err(resp.status));
        }
        let cnt = (resp.result_u32 as usize).min(out.len());
        let mut raw = [0u8; VFS_WIRE_INSTALLED_PKG_BYTES];
        for (i, slot) in out[..cnt].iter_mut().enumerate() {
            let off = USER_VFS_RPC_HEADER_BYTES + i * VFS_WIRE_INSTALLED_PKG_BYTES;
            read_shm_bytes::<H>(&self.rpc_shm_frames, off, &mut raw)
                .map_err(|_| LbpError::Vfs(LbfsError::IoError))?;
            let wire =
                VfsWireInstalledPkg::decode(&raw).ok_or(LbpError::Vfs(LbfsError::IoError))?;
            *slot = wire_to_installed_pkg(&wire);
        }
        Ok(cnt)
    }

    pub fn install_lbp_from_path<H: ArchHal, A: FrameAllocator, D: LbfsBlockDevice>(
        &mut self,
        alloc: &mut A,
        dev: &mut D,
        lbp_path: &str,
        host_arch_id: u16,
        now_secs: u64,
    ) -> Result<InstalledPackageInfo, LbpError> {
        let mut req = VfsRpcHeader::new_request(VfsRpcOp::InstallLbpFromPath, 0, now_secs);
        if !req.set_path(lbp_path) {
            return Err(LbpError::Vfs(LbfsError::InvalidPath));
        }
        req.host_arch_id = host_arch_id;
        let resp = self
            .call_rpc_with_auto_restart::<H, A, D>(alloc, dev, req, &[])
            .map_err(|_| LbpError::Vfs(LbfsError::IoError))?;
        if resp.status != VFS_RPC_OK {
            return Err(rpc_status_to_lbp_err(resp.status));
        }
        let mut raw = [0u8; VFS_WIRE_INSTALLED_PKG_BYTES];
        read_shm_bytes::<H>(&self.rpc_shm_frames, USER_VFS_RPC_HEADER_BYTES, &mut raw)
            .map_err(|_| LbpError::Vfs(LbfsError::IoError))?;
        let wire = VfsWireInstalledPkg::decode(&raw).ok_or(LbpError::Vfs(LbfsError::IoError))?;
        Ok(wire_to_installed_pkg(&wire))
    }

    pub fn install_lbp_bytes<H: ArchHal, A: FrameAllocator, D: LbfsBlockDevice>(
        &mut self,
        alloc: &mut A,
        dev: &mut D,
        raw_lbp: &[u8],
        host_arch_id: u16,
        now_secs: u64,
    ) -> Result<InstalledPackageInfo, LbpError> {
        if raw_lbp.len() > USER_VFS_RPC_MAX_DATA {
            return Err(LbpError::PayloadTooLarge);
        }
        let mut req = VfsRpcHeader::new_request(VfsRpcOp::InstallLbpBytes, 0, now_secs);
        req.host_arch_id = host_arch_id;
        req.data_len = raw_lbp.len() as u32;
        let resp = self
            .call_rpc_with_auto_restart::<H, A, D>(alloc, dev, req, raw_lbp)
            .map_err(|_| LbpError::Vfs(LbfsError::IoError))?;
        if resp.status != VFS_RPC_OK {
            return Err(rpc_status_to_lbp_err(resp.status));
        }
        let mut raw = [0u8; VFS_WIRE_INSTALLED_PKG_BYTES];
        read_shm_bytes::<H>(&self.rpc_shm_frames, USER_VFS_RPC_HEADER_BYTES, &mut raw)
            .map_err(|_| LbpError::Vfs(LbfsError::IoError))?;
        let wire = VfsWireInstalledPkg::decode(&raw).ok_or(LbpError::Vfs(LbfsError::IoError))?;
        Ok(wire_to_installed_pkg(&wire))
    }

    pub fn remove_lbp_package<H: ArchHal, A: FrameAllocator, D: LbfsBlockDevice>(
        &mut self,
        alloc: &mut A,
        dev: &mut D,
        pkg_id: &str,
        now_secs: u64,
    ) -> Result<(), LbpError> {
        let mut req = VfsRpcHeader::new_request(VfsRpcOp::RemoveLbpPackage, 0, now_secs);
        if !req.set_path(pkg_id) {
            return Err(LbpError::InvalidPackageId);
        }
        let resp = self
            .call_rpc_with_auto_restart::<H, A, D>(alloc, dev, req, &[])
            .map_err(|_| LbpError::Vfs(LbfsError::IoError))?;
        if resp.status != VFS_RPC_OK {
            return Err(rpc_status_to_lbp_err(resp.status));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::ipc_proto::USER_VFS_FAULT_INJECT_VADDR;
    use alloc::boxed::Box;
    use kernel_hal::MockHal;
    use services_vfs_server::pkg::encode_lbp_package;
    use services_vfs_server::{RamBlockDisk, LBP_ARCH_S390X};

    struct RecyclingTestAlloc {
        next_pa: PhysAddr,
        free_list: Vec<PhysAddr>,
        live_count: usize,
    }

    impl RecyclingTestAlloc {
        fn new(base_pa: PhysAddr) -> Self {
            Self {
                next_pa: base_pa,
                free_list: Vec::new(),
                live_count: 0,
            }
        }

        fn live_frames(&self) -> usize {
            self.live_count
        }
    }

    impl FrameAllocator for RecyclingTestAlloc {
        fn alloc_frame_4k(&mut self) -> Option<PhysAddr> {
            let pa = if let Some(recycled) = self.free_list.pop() {
                recycled
            } else {
                let fresh = self.next_pa;
                self.next_pa += 4096;
                fresh
            };
            self.live_count += 1;
            Some(pa)
        }

        fn free_frame_4k(&mut self, paddr: PhysAddr) {
            assert!(paddr != 0, "must not free zero phys addr");
            assert!(self.live_count > 0, "double free or underflow");
            self.live_count -= 1;
            self.free_list.push(paddr);
        }
    }

    fn load_real_riscv64_vfsd_lbp() -> Vec<u8> {
        let p = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../build/pkgs/riscv64/sys-vfsd.lbp"
        );
        std::fs::read(p).expect("build/pkgs/riscv64/sys-vfsd.lbp must exist from build-userspace.sh")
    }

    #[test]
    fn verify_step18a3_real_userspace_vfsd_elf_ipc_24k_rw_and_pf_crash_restart_zero_leak() {
        let raw_lbp = load_real_riscv64_vfsd_lbp();
        let mut alloc = RecyclingTestAlloc::new(0x6600_0000);
        let mut disk = Box::new(RamBlockDisk::<1024>::new());
        let mut sup = VfsServiceSupervisor::new();

        // 1. 驗證簽章並啟動真實 User-Space vfsd.elf (PID 1) 至 ReadyWait
        let pid1 = sup
            .boot_from_lbp_bytes::<MockHal, _>(&raw_lbp, &mut alloc)
            .expect("boot real vfsd.elf");
        assert_eq!(pid1, 1);
        assert!(sup.is_online());
        assert_eq!(sup.active_guest_arch(), Some(TargetCpuArch::Riscv64));
        let steady_frames = alloc.live_frames();
        assert!(steady_frames > USER_VFS_RPC_SHM_PAGES + USER_VFS_BLK_SHM_PAGES + 30);

        // 2. 透過共享 VMO RPC 掛載格式化、建立目錄並寫入 24 KiB 間接區塊檔案
        let st0 = sup
            .mount_or_format::<MockHal, _, _>(&mut alloc, &mut *disk, 1_797_800_000)
            .expect("mount_or_format via IPC");
        assert!(st0.mounted);
        assert!(st0.generation >= 1);

        let _ = sup
            .mkdir::<MockHal, _, _>(&mut alloc, &mut *disk, "/home/notes", 1_797_800_001)
            .expect("mkdir /home/notes");

        let mut payload_24k = alloc::vec![0u8; 24 * 1024];
        for (i, b) in payload_24k.iter_mut().enumerate() {
            *b = ((i * 29 + 0x71) & 0xFF) as u8;
        }
        let _ = sup
            .write_file::<MockHal, _, _>(
                &mut alloc,
                &mut *disk,
                "/home/notes/design24k.bin",
                &payload_24k,
                1_797_800_002,
            )
            .expect("write 24K file via vfsd");
        let gen_before_crash = sup.stats().generation;
        assert!(gen_before_crash > st0.generation);

        // 安裝一個跨架構 .lbp 封包，確認崩潰重啟後仍留存
        let man = b"id=ext.sup-demo\npersonality=lb-native\narch=s390x\nexec=/apps/bin/sup-demo.elf\nformat=elf64\nicon=sandbox\ngroup=standalone\ndesktop=false\npinned=false\nmulti_instance=true\nname.en-US=Sup Demo\nname.zh-HK=Sup \xE6\xB8\xAC\xE8\xA9\xA6\n";
        let fake_elf = [0x7F, b'E', b'L', b'F', 2, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut pkg_buf = alloc::vec![0u8; 1024];
        let plen = encode_lbp_package(
            "ext.sup-demo",
            "1.0.0",
            LBP_ARCH_S390X,
            0,
            "sup-demo.elf",
            man,
            &fake_elf,
            &mut pkg_buf,
        )
        .unwrap();
        let _ = sup
            .install_lbp_bytes::<MockHal, _, _>(
                &mut alloc,
                &mut *disk,
                &pkg_buf[..plen],
                LBP_ARCH_S390X,
                1_797_800_003,
            )
            .expect("install lbp via vfsd");
        let gen_after_pkg = sup.stats().generation;

        // 3. 故障注入：令 User-Space vfsd (PID 1) 讀取 0x00C0_0042 觸發真實 PageFault 並自動重啟為 PID 2
        let crash1 = sup
            .inject_debug_crash::<MockHal, _, _>(&mut alloc, &mut *disk)
            .expect("inject #PF crash & auto-restart");
        assert_eq!(crash1.crashed_pid, 1);
        assert_eq!(crash1.restarted_pid, 2);
        assert_eq!(crash1.reason, TrapReason::PageFault);
        assert_eq!(crash1.fault_vaddr, USER_VFS_FAULT_INJECT_VADDR);
        assert!(crash1.reclaimed_frames >= 35);
        assert_eq!(sup.active_pid(), Some(2));
        assert_eq!(sup.crash_count(), 1);
        assert_eq!(sup.restart_count(), 1);
        assert_eq!(
            alloc.live_frames(),
            steady_frames,
            "zero frame leak across PID 1 -> PID 2 crash recovery"
        );

        // 4. 不手動呼叫 mount_or_format，直接以新 PID 2 讀回 24 KiB 檔案與已安裝套件清單
        let mut read_back = alloc::vec![0u8; payload_24k.len() + 64];
        let n_read = sup
            .read_file::<MockHal, _, _>(
                &mut alloc,
                &mut *disk,
                "/home/notes/design24k.bin",
                &mut read_back,
                1_797_800_010,
            )
            .expect("read_file immediately after crash restart");
        assert_eq!(n_read, payload_24k.len());
        assert_eq!(&read_back[..n_read], &payload_24k[..]);
        assert_eq!(sup.stats().generation, gen_after_pkg);

        let (served_on_pid2, auto_remounts) = sup
            .ping::<MockHal, _, _>(&mut alloc, &mut *disk, 1_797_800_011)
            .expect("ping PID 2");
        assert_eq!(served_on_pid2, 2); // ReadFileRange + Ping
        assert_eq!(auto_remounts, 1);

        let mut pkgs = [InstalledPackageInfo::empty(); 8];
        let pkg_cnt = sup
            .list_installed_packages::<MockHal, _, _>(
                &mut alloc,
                &mut *disk,
                &mut pkgs,
                1_797_800_012,
            )
            .expect("list packages on PID 2");
        assert_eq!(pkg_cnt, 1);
        assert_eq!(pkgs[0].pkg_id_str(), "ext.sup-demo");

        // 5. 第二輪崩潰重啟 (PID 2 -> PID 3) 並再次核對零頁框洩漏
        let crash2 = sup
            .inject_debug_crash::<MockHal, _, _>(&mut alloc, &mut *disk)
            .expect("second #PF crash & auto-restart");
        assert_eq!(crash2.crashed_pid, 2);
        assert_eq!(crash2.restarted_pid, 3);
        assert_eq!(alloc.live_frames(), steady_frames);

        // 6. 徹底關閉監督器，確認包含持久共享 VMO 在內之所有實體頁框 100% 歸零
        let _ = sup.shutdown_and_free_all::<MockHal, _>(&mut alloc);
        assert_eq!(alloc.live_frames(), 0, "all physical frames must be freed");
    }

    #[test]
    fn verify_step18a3_mid_request_unexpected_fault_auto_replays_rpc_transparently() {
        let raw_lbp = load_real_riscv64_vfsd_lbp();
        let mut alloc = RecyclingTestAlloc::new(0x6800_0000);
        let mut disk = Box::new(RamBlockDisk::<1024>::new());
        let mut sup = VfsServiceSupervisor::new();

        let _ = sup
            .boot_from_lbp_bytes::<MockHal, _>(&raw_lbp, &mut alloc)
            .unwrap();
        let _ = sup
            .mount_or_format::<MockHal, _, _>(&mut alloc, &mut *disk, 1_797_810_000)
            .unwrap();
        let msg = b"Crash-Only Microkernel VFS Replay OK";
        let _ = sup
            .write_file::<MockHal, _, _>(
                &mut alloc,
                &mut *disk,
                "/home/replay.txt",
                msg,
                1_797_810_001,
            )
            .unwrap();

        // 模擬 PID 1 在收到下一筆讀檔請求時意外跳轉至防護哨兵頁觸發執行期 #PF
        if let Some(ref mut p) = sup.proc {
            if let Some(ref mut rv) = p.rv64_cpu {
                rv.pc = USER_VFS_FAULT_INJECT_VADDR;
            }
        }

        let mut out = [0u8; 64];
        let n = sup
            .read_file::<MockHal, _, _>(
                &mut alloc,
                &mut *disk,
                "/home/replay.txt",
                &mut out,
                1_797_810_005,
            )
            .expect("mid-request fault must auto-restart PID 2 and replay RPC transparently");
        assert_eq!(&out[..n], msg);
        assert_eq!(sup.active_pid(), Some(2));
        assert_eq!(sup.restart_count(), 1);

        let _ = sup.shutdown_and_free_all::<MockHal, _>(&mut alloc);
        assert_eq!(alloc.live_frames(), 0);
    }

    #[test]
    fn verify_step27a2b_real_vfsd_streaming_200k_long_path_255b_name_and_paginated_ls() {
        let raw_lbp = load_real_riscv64_vfsd_lbp();
        let mut alloc = RecyclingTestAlloc::new(0x6C00_0000);
        struct HeapBlockDisk(Vec<[u8; SECTOR_SIZE]>);
        impl LbfsBlockDevice for HeapBlockDisk {
            fn capacity_sectors(&self) -> u64 {
                self.0.len() as u64
            }
            fn read_sectors(&mut self, start_lba: u64, dst: &mut [u8]) -> Result<(), LbfsError> {
                if dst.len() % SECTOR_SIZE != 0 {
                    return Err(LbfsError::IoError);
                }
                let n = dst.len() / SECTOR_SIZE;
                let s = start_lba as usize;
                if s + n > self.0.len() {
                    return Err(LbfsError::IoError);
                }
                for i in 0..n {
                    dst[i * SECTOR_SIZE..(i + 1) * SECTOR_SIZE].copy_from_slice(&self.0[s + i]);
                }
                Ok(())
            }
            fn write_sectors_and_flush(&mut self, start_lba: u64, src: &[u8]) -> Result<(), LbfsError> {
                if src.len() % SECTOR_SIZE != 0 {
                    return Err(LbfsError::IoError);
                }
                let n = src.len() / SECTOR_SIZE;
                let s = start_lba as usize;
                if s + n > self.0.len() {
                    return Err(LbfsError::IoError);
                }
                for i in 0..n {
                    self.0[s + i].copy_from_slice(&src[i * SECTOR_SIZE..(i + 1) * SECTOR_SIZE]);
                }
                Ok(())
            }
        }
        let mut disk = Box::new(HeapBlockDisk(alloc::vec![[0u8; SECTOR_SIZE]; 4096])); // 2 MiB heap-backed disk
        let mut sup = VfsServiceSupervisor::new();

        sup.boot_from_lbp_bytes::<MockHal, _>(&raw_lbp, &mut alloc)
            .expect("boot real vfsd v2");
        sup.mount_or_format::<MockHal, _, _>(&mut alloc, &mut *disk, 1_798_100_000)
            .expect("mount_or_format v3 via IPC");

        sup.mkdir::<MockHal, _, _>(&mut alloc, &mut *disk, "/home/workspace", 1_798_100_001)
            .unwrap();
        sup.mkdir::<MockHal, _, _>(
            &mut alloc,
            &mut *disk,
            "/home/workspace/very-deep-project-directory-for-stage27a2b-verification",
            1_798_100_001,
        )
        .unwrap();
        let long_name = alloc::format!("{}-stage27a2b.bin", "f".repeat(180));
        let long_path = alloc::format!(
            "/home/workspace/very-deep-project-directory-for-stage27a2b-verification/{}",
            long_name
        );
        assert!(long_path.len() > 250);

        let mut big_200k = alloc::vec![0u8; 200 * 1024];
        for (i, b) in big_200k.iter_mut().enumerate() {
            *b = ((i * 37 + 11) & 0xFF) as u8;
        }
        sup.write_file::<MockHal, _, _>(&mut alloc, &mut *disk, &long_path, &big_200k, 1_798_100_002)
            .expect("stream-write 200 KiB over VFS RPC v2");

        let st = sup
            .stat::<MockHal, _, _>(&mut alloc, &mut *disk, &long_path, 1_798_100_003)
            .expect("stat long path");
        assert_eq!(st.name_str(), long_name.as_str());
        assert_eq!(st.size_bytes as usize, big_200k.len());

        let mut read_back = alloc::vec![0u8; big_200k.len()];
        let got = sup
            .read_file::<MockHal, _, _>(
                &mut alloc,
                &mut *disk,
                &long_path,
                &mut read_back,
                1_798_100_004,
            )
            .expect("read back 200 KiB");
        assert_eq!(got, big_200k.len());
        assert_eq!(read_back, big_200k);

        sup.mkdir::<MockHal, _, _>(&mut alloc, &mut *disk, "/tmp/paged", 1_798_100_005)
            .unwrap();
        for i in 0..150usize {
            let p = alloc::format!("/tmp/paged/item-{:03}.txt", i);
            sup.write_file::<MockHal, _, _>(&mut alloc, &mut *disk, &p, b"ok", 1_798_100_006)
                .unwrap();
        }
        let all = sup
            .list_dir_vec::<MockHal, _, _>(&mut alloc, &mut *disk, "/tmp/paged", 1_798_100_007)
            .expect("paginated list_dir_vec");
        assert_eq!(all.len(), 150);
        assert_eq!(all[0].name_str(), "item-000.txt");
        assert_eq!(all[149].name_str(), "item-149.txt");

        let _ = sup.shutdown_and_free_all::<MockHal, _>(&mut alloc);
        assert_eq!(alloc.live_frames(), 0);
    }
}
