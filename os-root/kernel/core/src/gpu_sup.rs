// kernel/core/src/gpu_sup.rs
// 階段 20B-2：User-Space `sys-gpud` 顯示驅動監督器、零拷貝 ctrlq VMO 映射與 #PF 無損自癒引擎（100% 零 unsafe）

extern crate alloc;

use alloc::vec::Vec;
use core::marker::PhantomData;

use abi::branding::RgbColor;
use abi::ipc_proto::{
    GpuHwOp, GpuHwShmHeader, GpuRpcHeader, GpuRpcOp, TargetCpuArch, GPU_RPC_ERR_BAD_PROTOCOL,
    GPU_RPC_ERR_BAD_RESP, GPU_RPC_ERR_BUF_TOO_SMALL, GPU_RPC_ERR_BUSY, GPU_RPC_ERR_INVALID_ARG,
    GPU_RPC_ERR_NOT_INIT, GPU_RPC_ERR_NO_GPU, GPU_RPC_ERR_TIMEOUT, GPU_RPC_ERR_TRANSPORT,
    GPU_RPC_OK, USER_GPU_HW_HEADER_BYTES, USER_GPU_HW_SHM_PAGES, USER_GPU_MAX_DIRTY_RECTS,
    USER_GPU_RPC_HEADER_BYTES, USER_GPU_RPC_MAX_DATA, USER_GPU_RPC_SHM_PAGES,
    USER_GPU_RPC_SHM_VADDR,
};
use abi::TrapReason;
use kernel_hal::{ArchHal, PhysAddr, UserRunOutcome};
use services_compositor::{DirtyRegionSet, ScanlineSink, SceneBuilder, WallpaperCache};
use services_drv_virtio_gpu::{GpuMemEntry, GpuRect, PRIMARY_RESOURCE_ID};
use services_vfs_server::pkg::{parse_and_verify_lbp, LBP_ARCH_ANY};
use services_virtio_core::VirtioTransport;

use crate::service_sup::{
    alloc_zeroed_frame, read_shm_bytes, reclaim_headless_service_process,
    spawn_headless_service_and_drive_to_ready, step_headless_service_once, write_shm_bytes,
    HeadlessShmLayout, ServiceCrashRecoveryReport, ServiceFaultInfo, ServiceProcessInstance,
    ServiceTrapEvent,
};
use crate::virtio_gpu::{GpuBackingStore, MAX_GPU_EXTENTS};
use crate::vmm::FrameAllocator;

const MAX_HW_CALLS_PER_RPC: usize = 8192;
const MAX_GPU_PREEMPTS_WITHOUT_PROGRESS: u32 = 32;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GpuServiceError {
    NotRunning,
    BadProtocol,
    NoGpu,
    NotInitialized,
    Busy,
    Timeout,
    InvalidArg,
    BufferTooSmall,
    BadResponse,
    Transport,
    ServiceFault(&'static str),
}

fn rpc_status_to_gpu_err(status: i32) -> GpuServiceError {
    match status {
        GPU_RPC_ERR_NO_GPU => GpuServiceError::NoGpu,
        GPU_RPC_ERR_NOT_INIT => GpuServiceError::NotInitialized,
        GPU_RPC_ERR_BUSY => GpuServiceError::Busy,
        GPU_RPC_ERR_TIMEOUT => GpuServiceError::Timeout,
        GPU_RPC_ERR_INVALID_ARG => GpuServiceError::InvalidArg,
        GPU_RPC_ERR_BUF_TOO_SMALL => GpuServiceError::BufferTooSmall,
        GPU_RPC_ERR_BAD_RESP => GpuServiceError::BadResponse,
        GPU_RPC_ERR_TRANSPORT => GpuServiceError::Transport,
        _ => GpuServiceError::BadProtocol,
    }
}

/// 受控底層 VirtIO-GPU Transport 後端（實機接 `KernelVirtioTransport`，測試接虛擬裝置）
pub trait GpuHwBackend {
    fn device_id(&self) -> u32;
    fn version(&self) -> u8;
    fn read_status(&self) -> u8;
    fn write_status(&mut self, status: u8);
    fn read_device_features(&mut self) -> u64;
    fn write_driver_features(&mut self, features: u64);
    fn queue_max_size(&mut self, queue: u16) -> u16;
    fn setup_queue(&mut self, queue: u16, size: u16, iova: u64) -> Result<(), i32>;
    fn notify_queue(&mut self, queue: u16);
    fn ack_interrupt(&mut self) -> u32;
    fn read_config_u8(&self, offset: usize) -> u8;
    fn write_config_u8(&mut self, offset: usize, val: u8);
}

/// 零開銷轉接任意 `VirtioTransport` 成為 `GpuHwBackend`
pub struct VirtioTransportGpuBackend<'a, T: VirtioTransport> {
    pub transport: &'a mut T,
}

impl<'a, T: VirtioTransport> VirtioTransportGpuBackend<'a, T> {
    pub fn new(transport: &'a mut T) -> Self {
        Self { transport }
    }
}

impl<T: VirtioTransport> GpuHwBackend for VirtioTransportGpuBackend<'_, T> {
    fn device_id(&self) -> u32 {
        self.transport.device_id()
    }
    fn version(&self) -> u8 {
        self.transport.version()
    }
    fn read_status(&self) -> u8 {
        self.transport.read_status()
    }
    fn write_status(&mut self, status: u8) {
        self.transport.write_status(status);
    }
    fn read_device_features(&mut self) -> u64 {
        self.transport.read_device_features()
    }
    fn write_driver_features(&mut self, features: u64) {
        self.transport.write_driver_features(features);
    }
    fn queue_max_size(&mut self, queue: u16) -> u16 {
        self.transport.queue_max_size(queue)
    }
    fn setup_queue(&mut self, queue: u16, size: u16, iova: u64) -> Result<(), i32> {
        self.transport
            .setup_queue(queue, size, iova)
            .map_err(|_| GPU_RPC_ERR_TRANSPORT)
    }
    fn notify_queue(&mut self, queue: u16) {
        self.transport.notify_queue(queue);
    }
    fn ack_interrupt(&mut self) -> u32 {
        self.transport.ack_interrupt()
    }
    fn read_config_u8(&self, offset: usize) -> u8 {
        self.transport.read_config_u8(offset)
    }
    fn write_config_u8(&mut self, offset: usize, val: u8) {
        self.transport.write_config_u8(offset, val);
    }
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct GpuServiceStatus {
    pub initialized: bool,
    pub scanout_ready: bool,
    pub width: u32,
    pub height: u32,
    pub pitch: u32,
    pub scanout_id: u32,
    pub resource_id: u32,
    pub backing_pages: u32,
    pub backing_extents: u32,
    pub flushed_rects: u64,
    pub ctrl_iova: u64,
}

/// 合成器掃描線直接寫入 `GpuBackingStore`（零額外幀緩衝拷貝），由監督器接續派發髒矩形給 `sys-gpud`
struct BackingDirectScanlineSink<'a, H: ArchHal> {
    backing: &'a GpuBackingStore,
    width: u32,
    height: u32,
    _hal: PhantomData<H>,
}

impl<'a, H: ArchHal> BackingDirectScanlineSink<'a, H> {
    const fn new(backing: &'a GpuBackingStore, width: u32, height: u32) -> Self {
        Self {
            backing,
            width,
            height,
            _hal: PhantomData,
        }
    }
}

impl<H: ArchHal> ScanlineSink for BackingDirectScanlineSink<'_, H> {
    fn write_rgb_strip(&mut self, x: u32, y: u32, pixels: &[RgbColor]) -> Result<(), &'static str> {
        self.backing
            .write_bgrx_scanline::<H>(self.width, self.height, x, y, pixels)
            .map(|_| ())
    }
    fn flush(&mut self) {}
}

/// 保存一份 Backing 綁定參數，供 `sys-gpud` 崩潰重啟後零遺失自動重掛 Scanout
#[derive(Copy, Clone)]
struct SavedScanoutBinding {
    active: bool,
    width: u32,
    height: u32,
    scanout_id: u32,
    resource_id: u32,
    backing_pages: u32,
    extent_count: usize,
    extents: [GpuMemEntry; MAX_GPU_EXTENTS],
}

impl SavedScanoutBinding {
    const fn empty() -> Self {
        Self {
            active: false,
            width: 0,
            height: 0,
            scanout_id: 0,
            resource_id: PRIMARY_RESOURCE_ID,
            backing_pages: 0,
            extent_count: 0,
            extents: [GpuMemEntry::new(0, 0); MAX_GPU_EXTENTS],
        }
    }
}

/// User-Space `sys-gpud` 顯示系統服務監督器、零拷貝 ctrlq 管理器與 Crash-Only 自癒引擎
pub struct GpuServiceSupervisor {
    proc: Option<ServiceProcessInstance>,
    elf_image: Vec<u8>,
    rpc_shm_frames: [PhysAddr; USER_GPU_RPC_SHM_PAGES],
    /// `hw_shm_frames[0]` = 64B `GpuHwShmHeader`；`hw_shm_frames[1]` = 4 KiB 零拷貝 `ctrlq` DMA 頁
    hw_shm_frames: [PhysAddr; USER_GPU_HW_SHM_PAGES],
    shm_allocated: bool,
    next_pid: u32,
    next_req_seq: u32,
    crash_count: u32,
    restart_count: u32,
    total_reclaimed_frames: usize,
    total_flushed_rects: u64,
    last_crash: Option<ServiceCrashRecoveryReport>,
    cached_status: GpuServiceStatus,
    saved_binding: SavedScanoutBinding,
}

impl Default for GpuServiceSupervisor {
    fn default() -> Self {
        Self::new()
    }
}

impl GpuServiceSupervisor {
    pub const fn new() -> Self {
        Self {
            proc: None,
            elf_image: Vec::new(),
            rpc_shm_frames: [0; USER_GPU_RPC_SHM_PAGES],
            hw_shm_frames: [0; USER_GPU_HW_SHM_PAGES],
            shm_allocated: false,
            next_pid: 1,
            next_req_seq: 1,
            crash_count: 0,
            restart_count: 0,
            total_reclaimed_frames: 0,
            total_flushed_rects: 0,
            last_crash: None,
            cached_status: GpuServiceStatus {
                initialized: false,
                scanout_ready: false,
                width: 0,
                height: 0,
                pitch: 0,
                scanout_id: 0,
                resource_id: PRIMARY_RESOURCE_ID,
                backing_pages: 0,
                backing_extents: 0,
                flushed_rects: 0,
                ctrl_iova: 0,
            },
            saved_binding: SavedScanoutBinding::empty(),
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

    /// 零拷貝 `ctrlq` DMA 實體頁位址（同時映射於 `sys-gpud` 的 `USER_GPU_HW_SHM_VADDR + 0x1000`）
    pub const fn ctrl_dma_phys(&self) -> PhysAddr {
        self.hw_shm_frames[1]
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

    pub const fn total_flushed_rects(&self) -> u64 {
        self.total_flushed_rects
    }

    pub const fn last_crash_report(&self) -> Option<ServiceCrashRecoveryReport> {
        self.last_crash
    }

    pub const fn cached_status(&self) -> GpuServiceStatus {
        self.cached_status
    }

    pub fn boot_from_lbp_bytes<H: ArchHal, A: FrameAllocator>(
        &mut self,
        lbp_bytes: &[u8],
        alloc: &mut A,
    ) -> Result<u32, &'static str> {
        let view =
            parse_and_verify_lbp(lbp_bytes, LBP_ARCH_ANY).map_err(|_| "invalid sys-gpud.lbp")?;
        if view.header.arch_id != LBP_ARCH_ANY
            && view.header.arch_id != (H::user_code_arch_id() as u16)
            && view.header.arch_id != (TargetCpuArch::Riscv64 as u16)
        {
            return Err("sys-gpud.lbp arch incompatible with host");
        }
        self.boot_from_elf_bytes::<H, A>(view.binary, alloc)
    }

    pub fn boot_from_staged_module<H: ArchHal, A: FrameAllocator>(
        &mut self,
        alloc: &mut A,
    ) -> Result<u32, &'static str> {
        let Some(bytes) = crate::shell_boot::find_boot_lbp_module("sys-gpud.lbp") else {
            return Err("sys-gpud.lbp not staged in boot modules");
        };
        self.boot_from_lbp_bytes::<H, A>(bytes, alloc)
    }

    pub fn boot_from_elf_bytes<H: ArchHal, A: FrameAllocator>(
        &mut self,
        elf_bytes: &[u8],
        alloc: &mut A,
    ) -> Result<u32, &'static str> {
        if elf_bytes.is_empty() {
            return Err("empty gpud ELF image");
        }
        if self.proc.is_some() {
            let _ = self.reclaim_active_process::<H, A>(alloc);
        }
        self.elf_image.clear();
        self.elf_image.extend_from_slice(elf_bytes);
        self.ensure_shared_vmos_allocated::<H, A>(alloc)?;
        self.spawn_and_drive_to_ready::<H, A>(alloc)
    }

    pub fn shutdown_and_free_all<H: ArchHal, A: FrameAllocator>(&mut self, alloc: &mut A) -> usize {
        let mut freed = self.reclaim_active_process::<H, A>(alloc);
        if self.shm_allocated {
            for slot in &mut self.rpc_shm_frames {
                if *slot != 0 {
                    alloc.free_frame_4k(*slot);
                    *slot = 0;
                    freed += 1;
                }
            }
            for slot in &mut self.hw_shm_frames {
                if *slot != 0 {
                    alloc.free_frame_4k(*slot);
                    *slot = 0;
                    freed += 1;
                }
            }
            self.shm_allocated = false;
        }
        self.saved_binding = SavedScanoutBinding::empty();
        self.cached_status = GpuServiceStatus::default();
        freed
    }

    fn ensure_shared_vmos_allocated<H: ArchHal, A: FrameAllocator>(
        &mut self,
        alloc: &mut A,
    ) -> Result<(), &'static str> {
        if self.shm_allocated {
            return Ok(());
        }
        let mut rpc_ok = 0usize;
        for slot in &mut self.rpc_shm_frames {
            match alloc_zeroed_frame::<H, A>(alloc) {
                Ok(pa) => {
                    *slot = pa;
                    rpc_ok += 1;
                }
                Err(e) => {
                    for i in 0..rpc_ok {
                        alloc.free_frame_4k(self.rpc_shm_frames[i]);
                        self.rpc_shm_frames[i] = 0;
                    }
                    return Err(e);
                }
            }
        }
        let mut hw_ok = 0usize;
        for slot in &mut self.hw_shm_frames {
            match alloc_zeroed_frame::<H, A>(alloc) {
                Ok(pa) => {
                    *slot = pa;
                    hw_ok += 1;
                }
                Err(e) => {
                    for pa in &mut self.rpc_shm_frames {
                        alloc.free_frame_4k(*pa);
                        *pa = 0;
                    }
                    for i in 0..hw_ok {
                        alloc.free_frame_4k(self.hw_shm_frames[i]);
                        self.hw_shm_frames[i] = 0;
                    }
                    return Err(e);
                }
            }
        }
        self.shm_allocated = true;
        Ok(())
    }

    fn reclaim_active_process<H: ArchHal, A: FrameAllocator>(&mut self, alloc: &mut A) -> usize {
        let Some(p) = self.proc.take() else {
            return 0;
        };
        let total = reclaim_headless_service_process::<H, A>(p, alloc);
        self.total_reclaimed_frames = self.total_reclaimed_frames.saturating_add(total);
        total
    }

    fn spawn_and_drive_to_ready<H: ArchHal, A: FrameAllocator>(
        &mut self,
        alloc: &mut A,
    ) -> Result<u32, &'static str> {
        if self.elf_image.is_empty() || !self.shm_allocated {
            return Err("gpud image or shared VMOs missing");
        }
        let pid = self.next_pid;
        self.next_pid = self.next_pid.wrapping_add(1).max(1);
        let proc_inst = spawn_headless_service_and_drive_to_ready::<H, A>(
            &self.elf_image,
            &self.rpc_shm_frames,
            &self.hw_shm_frames,
            HeadlessShmLayout::gpud(),
            pid,
            alloc,
        )?;
        self.proc = Some(proc_inst);
        Ok(pid)
    }

    fn next_seq(&mut self) -> u32 {
        let s = self.next_req_seq;
        self.next_req_seq = self.next_req_seq.wrapping_add(1).max(1);
        s
    }

    fn handle_controlled_hw_ipc<H: ArchHal, B: GpuHwBackend>(
        &mut self,
        backend: &mut B,
        op_raw: u16,
    ) -> i64 {
        let mut hdr_buf = [0u8; USER_GPU_HW_HEADER_BYTES];
        if read_shm_bytes::<H>(&self.hw_shm_frames, 0, &mut hdr_buf).is_err() {
            return GPU_RPC_ERR_TRANSPORT as i64;
        }
        let Some(mut hdr) = GpuHwShmHeader::read_from_shm(&hdr_buf) else {
            return GPU_RPC_ERR_BAD_PROTOCOL as i64;
        };
        if hdr.op != op_raw {
            hdr.op = op_raw;
        }
        let Some(op) = GpuHwOp::from_u16(hdr.op) else {
            hdr.status = GPU_RPC_ERR_BAD_PROTOCOL;
            let _ = hdr.write_to_shm(&mut hdr_buf);
            let _ = write_shm_bytes::<H>(&self.hw_shm_frames, 0, &hdr_buf);
            return GPU_RPC_ERR_BAD_PROTOCOL as i64;
        };

        let ctrl_pa = self.ctrl_dma_phys();
        hdr.ctrl_iova = ctrl_pa;
        hdr.device_id = backend.device_id();
        hdr.hw_version = backend.version();

        let rc = match op {
            GpuHwOp::QueryInfo => {
                let st = backend.read_status() as u64;
                let n_scan = u32::from_le_bytes([
                    backend.read_config_u8(8),
                    backend.read_config_u8(9),
                    backend.read_config_u8(10),
                    backend.read_config_u8(11),
                ])
                .max(1);
                hdr.ret_val = st | ((n_scan as u64) << 8);
                hdr.status = GPU_RPC_OK;
                GPU_RPC_OK
            }
            GpuHwOp::ReadStatus => {
                hdr.ret_val = backend.read_status() as u64;
                hdr.status = GPU_RPC_OK;
                GPU_RPC_OK
            }
            GpuHwOp::WriteStatus => {
                backend.write_status((hdr.arg0 & 0xFF) as u8);
                hdr.ret_val = backend.read_status() as u64;
                hdr.status = GPU_RPC_OK;
                GPU_RPC_OK
            }
            GpuHwOp::ReadFeatures => {
                hdr.ret_val = backend.read_device_features();
                hdr.status = GPU_RPC_OK;
                GPU_RPC_OK
            }
            GpuHwOp::WriteFeatures => {
                backend.write_driver_features(hdr.arg0);
                hdr.status = GPU_RPC_OK;
                GPU_RPC_OK
            }
            GpuHwOp::QueueMaxSize => {
                hdr.ret_val = backend.queue_max_size((hdr.arg0 & 0xFFFF) as u16) as u64;
                hdr.status = GPU_RPC_OK;
                GPU_RPC_OK
            }
            GpuHwOp::SetupQueue => {
                let q = (hdr.arg0 & 0xFFFF) as u16;
                let sz = ((hdr.arg0 >> 16) & 0xFFFF) as u16;
                // 安全不變式：嚴格強制綁定受控 `ctrl_dma_phys`，拒絕 User-Space 任意偽造 DMA 實體位址
                if hdr.arg1 != 0 && hdr.arg1 != ctrl_pa {
                    hdr.status = GPU_RPC_ERR_INVALID_ARG;
                    GPU_RPC_ERR_INVALID_ARG
                } else {
                    match backend.setup_queue(q, sz, ctrl_pa) {
                        Ok(()) => {
                            hdr.status = GPU_RPC_OK;
                            GPU_RPC_OK
                        }
                        Err(code) => {
                            hdr.status = code;
                            code
                        }
                    }
                }
            }
            GpuHwOp::NotifyQueue => {
                backend.notify_queue((hdr.arg0 & 0xFFFF) as u16);
                hdr.status = GPU_RPC_OK;
                GPU_RPC_OK
            }
            GpuHwOp::AckIrq => {
                hdr.ret_val = backend.ack_interrupt() as u64;
                hdr.status = GPU_RPC_OK;
                GPU_RPC_OK
            }
            GpuHwOp::ReadConfigU8 => {
                hdr.ret_val = backend.read_config_u8(hdr.arg0 as usize) as u64;
                hdr.status = GPU_RPC_OK;
                GPU_RPC_OK
            }
            GpuHwOp::WriteConfigU8 => {
                backend.write_config_u8(hdr.arg0 as usize, (hdr.arg1 & 0xFF) as u8);
                hdr.status = GPU_RPC_OK;
                GPU_RPC_OK
            }
        };

        let _ = hdr.write_to_shm(&mut hdr_buf);
        let _ = write_shm_bytes::<H>(&self.hw_shm_frames, 0, &hdr_buf);
        rc as i64
    }

    fn drive_single_rpc_attempt<H: ArchHal, B: GpuHwBackend>(
        &mut self,
        hdr: &GpuRpcHeader,
        in_data: &[u8],
        backend: &mut B,
    ) -> Result<(GpuRpcHeader, i32), ServiceFaultInfo> {
        let mut hdr_bytes = [0u8; USER_GPU_RPC_HEADER_BYTES];
        if !hdr.write_to_shm(&mut hdr_bytes)
            || write_shm_bytes::<H>(&self.rpc_shm_frames, 0, &hdr_bytes).is_err()
        {
            return Err(ServiceFaultInfo {
                reason: TrapReason::IllegalInstruction,
                fault_vaddr: USER_GPU_RPC_SHM_VADDR,
                fault_ip: 0,
            });
        }
        if !in_data.is_empty()
            && (in_data.len() > USER_GPU_RPC_MAX_DATA
                || write_shm_bytes::<H>(&self.rpc_shm_frames, USER_GPU_RPC_HEADER_BYTES, in_data)
                    .is_err())
        {
            return Err(ServiceFaultInfo {
                reason: TrapReason::IllegalInstruction,
                fault_vaddr: USER_GPU_RPC_SHM_VADDR,
                fault_ip: 0,
            });
        }

        let host_arch_id = H::user_code_arch_id();
        {
            let Some(ref mut p) = self.proc else {
                return Err(ServiceFaultInfo {
                    reason: TrapReason::IllegalInstruction,
                    fault_vaddr: 0,
                    fault_ip: 0,
                });
            };
            p.set_syscall_return(host_arch_id, 0);
        }

        let mut hw_calls = 0usize;
        let mut preempts_without_progress = 0u32;

        loop {
            let (outcome, ev) = {
                let Some(ref mut p) = self.proc else {
                    return Err(ServiceFaultInfo {
                        reason: TrapReason::IllegalInstruction,
                        fault_vaddr: 0,
                        fault_ip: 0,
                    });
                };
                match step_headless_service_once::<H>(p) {
                    Ok(v) => v,
                    Err(_) => {
                        return Err(ServiceFaultInfo {
                            reason: TrapReason::IllegalInstruction,
                            fault_vaddr: 0,
                            fault_ip: p.ctx.pc,
                        });
                    }
                }
            };

            match outcome {
                UserRunOutcome::Yielded => match ev {
                    ServiceTrapEvent::ReplyWait { status, req_seq: _ } => {
                        let mut rep_bytes = [0u8; USER_GPU_RPC_HEADER_BYTES];
                        if read_shm_bytes::<H>(&self.rpc_shm_frames, 0, &mut rep_bytes).is_err() {
                            return Err(ServiceFaultInfo {
                                reason: TrapReason::IllegalInstruction,
                                fault_vaddr: USER_GPU_RPC_SHM_VADDR,
                                fault_ip: 0,
                            });
                        }
                        let Some(rep_hdr) = GpuRpcHeader::read_from_shm(&rep_bytes) else {
                            return Err(ServiceFaultInfo {
                                reason: TrapReason::IllegalInstruction,
                                fault_vaddr: USER_GPU_RPC_SHM_VADDR,
                                fault_ip: 0,
                            });
                        };
                        self.total_flushed_rects = self
                            .total_flushed_rects
                            .saturating_add(rep_hdr.batch_flushed as u64);
                        self.cached_status = GpuServiceStatus {
                            initialized: rep_hdr.initialized,
                            scanout_ready: rep_hdr.scanout_ready,
                            width: rep_hdr.width,
                            height: rep_hdr.height,
                            pitch: rep_hdr.pitch,
                            scanout_id: rep_hdr.scanout_id,
                            resource_id: rep_hdr.resource_id,
                            backing_pages: rep_hdr.backing_pages,
                            backing_extents: rep_hdr.backing_extents,
                            flushed_rects: self.total_flushed_rects,
                            ctrl_iova: rep_hdr.ctrl_iova,
                        };
                        return Ok((rep_hdr, status));
                    }
                    ServiceTrapEvent::GpuHwIpcCall { op, .. } => {
                        hw_calls += 1;
                        if hw_calls > MAX_HW_CALLS_PER_RPC {
                            return Err(ServiceFaultInfo {
                                reason: TrapReason::IllegalInstruction,
                                fault_vaddr: 0,
                                fault_ip: self.proc.as_ref().map(|p| p.ctx.pc).unwrap_or(0),
                            });
                        }
                        preempts_without_progress = 0;
                        let ret = self.handle_controlled_hw_ipc::<H, B>(backend, op);
                        if let Some(ref mut p) = self.proc {
                            p.set_syscall_return(host_arch_id, ret);
                        }
                    }
                    _ => {
                        preempts_without_progress += 1;
                        if preempts_without_progress > MAX_GPU_PREEMPTS_WITHOUT_PROGRESS {
                            return Err(ServiceFaultInfo {
                                reason: TrapReason::IllegalInstruction,
                                fault_vaddr: 0,
                                fault_ip: self.proc.as_ref().map(|p| p.ctx.pc).unwrap_or(0),
                            });
                        }
                    }
                },
                UserRunOutcome::Preempted => {
                    preempts_without_progress += 1;
                    if preempts_without_progress > MAX_GPU_PREEMPTS_WITHOUT_PROGRESS {
                        return Err(ServiceFaultInfo {
                            reason: TrapReason::IllegalInstruction,
                            fault_vaddr: 0,
                            fault_ip: self.proc.as_ref().map(|p| p.ctx.pc).unwrap_or(0),
                        });
                    }
                }
                UserRunOutcome::Faulted {
                    reason,
                    fault_vaddr,
                    ip,
                    ..
                } => {
                    return Err(ServiceFaultInfo {
                        reason,
                        fault_vaddr,
                        fault_ip: ip,
                    });
                }
                UserRunOutcome::Exited(_) => {
                    return Err(ServiceFaultInfo {
                        reason: TrapReason::OtherFault,
                        fault_vaddr: 0,
                        fault_ip: self.proc.as_ref().map(|p| p.ctx.pc).unwrap_or(0),
                    });
                }
            }
        }
    }

    fn rebind_saved_scanout_after_restart<H: ArchHal, B: GpuHwBackend>(
        &mut self,
        backend: &mut B,
    ) -> Result<(), &'static str> {
        let saved = self.saved_binding;
        if !saved.active || saved.extent_count == 0 {
            return Ok(());
        }
        // 清空控制頁以便新實例重新初始化 Virtqueue 環
        let zeros = [0u8; 4096];
        let _ = write_shm_bytes::<H>(&self.hw_shm_frames, 4096, &zeros);

        let mut h_init = GpuRpcHeader::new_request(GpuRpcOp::InitDevice, self.next_seq());
        h_init.ctrl_iova = self.ctrl_dma_phys();
        let (_, st) = self
            .drive_single_rpc_attempt::<H, B>(&h_init, &[], backend)
            .map_err(|_| "gpud restart InitDevice faulted")?;
        if st != GPU_RPC_OK {
            return Err("gpud restart InitDevice failed");
        }

        let mut h_cr = GpuRpcHeader::new_request(GpuRpcOp::CreateResource2d, self.next_seq());
        h_cr.width = saved.width;
        h_cr.height = saved.height;
        h_cr.resource_id = saved.resource_id;
        let (_, st) = self
            .drive_single_rpc_attempt::<H, B>(&h_cr, &[], backend)
            .map_err(|_| "gpud restart CreateResource2d faulted")?;
        if st != GPU_RPC_OK {
            return Err("gpud restart CreateResource2d failed");
        }

        let mut ext_bytes = [0u8; MAX_GPU_EXTENTS * 16];
        for i in 0..saved.extent_count {
            let mut one = [0u8; 16];
            saved.extents[i].write_le_bytes(&mut one);
            ext_bytes[i * 16..(i + 1) * 16].copy_from_slice(&one);
        }
        let mut h_ab = GpuRpcHeader::new_request(GpuRpcOp::AttachBacking, self.next_seq());
        h_ab.resource_id = saved.resource_id;
        h_ab.backing_pages = saved.backing_pages;
        h_ab.data_len = (saved.extent_count * 16) as u32;
        let (_, st) = self
            .drive_single_rpc_attempt::<H, B>(
                &h_ab,
                &ext_bytes[..saved.extent_count * 16],
                backend,
            )
            .map_err(|_| "gpud restart AttachBacking faulted")?;
        if st != GPU_RPC_OK {
            return Err("gpud restart AttachBacking failed");
        }

        let mut h_sc = GpuRpcHeader::new_request(GpuRpcOp::SetScanout, self.next_seq());
        h_sc.width = saved.width;
        h_sc.height = saved.height;
        h_sc.scanout_id = saved.scanout_id;
        h_sc.resource_id = saved.resource_id;
        let (_, st) = self
            .drive_single_rpc_attempt::<H, B>(&h_sc, &[], backend)
            .map_err(|_| "gpud restart SetScanout faulted")?;
        if st != GPU_RPC_OK {
            return Err("gpud restart SetScanout failed");
        }

        // 重啟後自動提交一次全螢幕髒矩形重刷，確保既有的 Backing Framebuffer 畫面零閃爍無損恢復
        let mut h_fl = GpuRpcHeader::new_request(GpuRpcOp::FlushRects, self.next_seq());
        h_fl.resource_id = saved.resource_id;
        h_fl.rect_x = 0;
        h_fl.rect_y = 0;
        h_fl.rect_w = saved.width;
        h_fl.rect_h = saved.height;
        let (_, st) = self
            .drive_single_rpc_attempt::<H, B>(&h_fl, &[], backend)
            .map_err(|_| "gpud restart full-screen repaint faulted")?;
        if st != GPU_RPC_OK {
            return Err("gpud restart full-screen repaint failed");
        }
        Ok(())
    }

    fn recover_from_crash<H: ArchHal, A: FrameAllocator, B: GpuHwBackend>(
        &mut self,
        fault: ServiceFaultInfo,
        alloc: &mut A,
        backend: &mut B,
    ) -> Result<ServiceCrashRecoveryReport, &'static str> {
        let crashed_pid = self.active_pid().unwrap_or(0);
        let reclaimed = self.reclaim_active_process::<H, A>(alloc);
        self.crash_count = self.crash_count.saturating_add(1);
        let restarted_pid = self.spawn_and_drive_to_ready::<H, A>(alloc)?;
        self.restart_count = self.restart_count.saturating_add(1);
        self.rebind_saved_scanout_after_restart::<H, B>(backend)?;
        let report = ServiceCrashRecoveryReport {
            crashed_pid,
            restarted_pid,
            reason: fault.reason,
            fault_vaddr: fault.fault_vaddr,
            fault_ip: fault.fault_ip,
            reclaimed_frames: reclaimed,
            total_restarts: self.restart_count,
        };
        self.last_crash = Some(report);
        Ok(report)
    }

    fn call_rpc_with_recovery<H: ArchHal, A: FrameAllocator, B: GpuHwBackend>(
        &mut self,
        hdr: &GpuRpcHeader,
        in_data: &[u8],
        alloc: &mut A,
        backend: &mut B,
        replay_after_crash: bool,
    ) -> Result<GpuRpcHeader, GpuServiceError> {
        if !self.is_online() {
            return Err(GpuServiceError::NotRunning);
        }
        match self.drive_single_rpc_attempt::<H, B>(hdr, in_data, backend) {
            Ok((rep, st)) => {
                if st == GPU_RPC_OK {
                    Ok(rep)
                } else {
                    Err(rpc_status_to_gpu_err(st))
                }
            }
            Err(fault) => {
                self.recover_from_crash::<H, A, B>(fault, alloc, backend)
                    .map_err(GpuServiceError::ServiceFault)?;
                if !replay_after_crash {
                    return Err(GpuServiceError::ServiceFault("gpud crashed and recovered"));
                }
                let (rep, st) = self
                    .drive_single_rpc_attempt::<H, B>(hdr, in_data, backend)
                    .map_err(|_| GpuServiceError::ServiceFault("gpud double fault on replay"))?;
                if st == GPU_RPC_OK {
                    Ok(rep)
                } else {
                    Err(rpc_status_to_gpu_err(st))
                }
            }
        }
    }

    /// 完整執行 VirtIO-GPU 2D 啟動序列：`InitDevice` → `QueryDisplayInfo` → `CreateResource2d` → `AttachBacking` → `SetScanout`
    pub fn init_and_setup_scanout<H: ArchHal, A: FrameAllocator, B: GpuHwBackend>(
        &mut self,
        alloc: &mut A,
        backend: &mut B,
        backing: &GpuBackingStore,
        preferred_w: u32,
        preferred_h: u32,
    ) -> Result<GpuServiceStatus, GpuServiceError> {
        if backing.extent_count == 0 || backing.extent_count > MAX_GPU_EXTENTS {
            return Err(GpuServiceError::InvalidArg);
        }
        let zeros = [0u8; 4096];
        let _ = write_shm_bytes::<H>(&self.hw_shm_frames, 4096, &zeros);

        let mut h_init = GpuRpcHeader::new_request(GpuRpcOp::InitDevice, self.next_seq());
        h_init.ctrl_iova = self.ctrl_dma_phys();
        self.call_rpc_with_recovery::<H, A, B>(&h_init, &[], alloc, backend, true)?;

        let h_info = GpuRpcHeader::new_request(GpuRpcOp::QueryDisplayInfo, self.next_seq());
        let rep_info =
            self.call_rpc_with_recovery::<H, A, B>(&h_info, &[], alloc, backend, true)?;
        let eff_w = if preferred_w > 0 {
            preferred_w
        } else {
            rep_info.width.max(64)
        };
        let eff_h = if preferred_h > 0 {
            preferred_h
        } else {
            rep_info.height.max(64)
        };
        let scanout_id = rep_info.scanout_id;
        let res_id = PRIMARY_RESOURCE_ID;

        let mut h_cr = GpuRpcHeader::new_request(GpuRpcOp::CreateResource2d, self.next_seq());
        h_cr.width = eff_w;
        h_cr.height = eff_h;
        h_cr.resource_id = res_id;
        self.call_rpc_with_recovery::<H, A, B>(&h_cr, &[], alloc, backend, true)?;

        let mut ext_bytes = [0u8; MAX_GPU_EXTENTS * 16];
        for i in 0..backing.extent_count {
            let mut one = [0u8; 16];
            backing.extents[i].write_le_bytes(&mut one);
            ext_bytes[i * 16..(i + 1) * 16].copy_from_slice(&one);
        }
        let mut h_ab = GpuRpcHeader::new_request(GpuRpcOp::AttachBacking, self.next_seq());
        h_ab.resource_id = res_id;
        h_ab.backing_pages = backing.page_count as u32;
        h_ab.data_len = (backing.extent_count * 16) as u32;
        self.call_rpc_with_recovery::<H, A, B>(
            &h_ab,
            &ext_bytes[..backing.extent_count * 16],
            alloc,
            backend,
            true,
        )?;

        let mut h_sc = GpuRpcHeader::new_request(GpuRpcOp::SetScanout, self.next_seq());
        h_sc.width = eff_w;
        h_sc.height = eff_h;
        h_sc.scanout_id = scanout_id;
        h_sc.resource_id = res_id;
        self.call_rpc_with_recovery::<H, A, B>(&h_sc, &[], alloc, backend, true)?;

        self.saved_binding = SavedScanoutBinding {
            active: true,
            width: eff_w,
            height: eff_h,
            scanout_id,
            resource_id: res_id,
            backing_pages: backing.page_count as u32,
            extent_count: backing.extent_count,
            extents: backing.extents,
        };
        Ok(self.cached_status)
    }

    /// 批次透過 `sys-gpud` 刷新局部髒矩形（零額外幀緩衝拷貝）
    pub fn flush_dirty_rects<H: ArchHal, A: FrameAllocator, B: GpuHwBackend>(
        &mut self,
        alloc: &mut A,
        backend: &mut B,
        rects: &[GpuRect],
    ) -> Result<u32, GpuServiceError> {
        if rects.is_empty() {
            return Ok(0);
        }
        let mut total_flushed = 0u32;
        for chunk in rects.chunks(USER_GPU_MAX_DIRTY_RECTS) {
            let mut payload = [0u8; USER_GPU_MAX_DIRTY_RECTS * 16];
            let mut count = 0usize;
            for r in chunk {
                if r.is_empty() {
                    continue;
                }
                let o = count * 16;
                payload[o..o + 4].copy_from_slice(&r.x.to_le_bytes());
                payload[o + 4..o + 8].copy_from_slice(&r.y.to_le_bytes());
                payload[o + 8..o + 12].copy_from_slice(&r.width.to_le_bytes());
                payload[o + 12..o + 16].copy_from_slice(&r.height.to_le_bytes());
                count += 1;
            }
            if count == 0 {
                continue;
            }
            let mut h = GpuRpcHeader::new_request(GpuRpcOp::FlushRects, self.next_seq());
            h.resource_id = self.saved_binding.resource_id;
            h.data_len = (count * 16) as u32;
            let rep = self.call_rpc_with_recovery::<H, A, B>(
                &h,
                &payload[..count * 16],
                alloc,
                backend,
                true,
            )?;
            total_flushed = total_flushed.saturating_add(rep.batch_flushed);
        }
        Ok(total_flushed)
    }

    /// 零拷貝端對端合成器呈像：合成器直接寫入 `GpuBackingStore`，再由 User-Space `sys-gpud` 提交局部髒矩形
    pub fn present_scene_via_gpud<H: ArchHal, A: FrameAllocator, B: GpuHwBackend>(
        &mut self,
        alloc: &mut A,
        backend: &mut B,
        backing: &GpuBackingStore,
        scene: &SceneBuilder<'_>,
        dirty: &DirtyRegionSet,
        cache: &mut WallpaperCache,
    ) -> Result<u32, GpuServiceError> {
        let w = self.cached_status.width;
        let h = self.cached_status.height;
        if w == 0 || h == 0 || !self.cached_status.scanout_ready {
            return Err(GpuServiceError::NotInitialized);
        }
        let mut sink = BackingDirectScanlineSink::<H>::new(backing, w, h);
        scene
            .present_dirty_with_cache(dirty, &mut sink, cache)
            .map_err(|_| GpuServiceError::InvalidArg)?;

        let mut rects = [GpuRect::new(0, 0, 0, 0); USER_GPU_MAX_DIRTY_RECTS];
        let mut count = 0usize;
        for r in dirty.rects() {
            if r.w == 0 || r.h == 0 {
                continue;
            }
            let gr = GpuRect::new(r.x, r.y, r.w, r.h).clamp_to(w, h);
            if gr.is_empty() {
                continue;
            }
            if count < USER_GPU_MAX_DIRTY_RECTS {
                rects[count] = gr;
                count += 1;
            } else {
                let last = &mut rects[USER_GPU_MAX_DIRTY_RECTS - 1];
                let min_x = last.x.min(gr.x);
                let min_y = last.y.min(gr.y);
                let max_x = (last.x + last.width).max(gr.x + gr.width);
                let max_y = (last.y + last.height).max(gr.y + gr.height);
                *last = GpuRect::new(min_x, min_y, max_x - min_x, max_y - min_y);
            }
        }
        self.flush_dirty_rects::<H, A, B>(alloc, backend, &rects[..count])
    }

    pub fn query_status<H: ArchHal, A: FrameAllocator, B: GpuHwBackend>(
        &mut self,
        alloc: &mut A,
        backend: &mut B,
    ) -> Result<GpuServiceStatus, GpuServiceError> {
        let h = GpuRpcHeader::new_request(GpuRpcOp::GetStatus, self.next_seq());
        let _ = self.call_rpc_with_recovery::<H, A, B>(&h, &[], alloc, backend, true)?;
        Ok(self.cached_status)
    }

    /// 觸發 `GpuRpcOp::DebugCrash`（寫入 `0x00C0_0084` Guard Page 引發硬體 `#PF`）並驗證自動重啟與畫面無損自癒
    pub fn inject_debug_crash<H: ArchHal, A: FrameAllocator, B: GpuHwBackend>(
        &mut self,
        alloc: &mut A,
        backend: &mut B,
    ) -> Result<ServiceCrashRecoveryReport, GpuServiceError> {
        if !self.is_online() {
            return Err(GpuServiceError::NotRunning);
        }
        let h = GpuRpcHeader::new_request(GpuRpcOp::DebugCrash, self.next_seq());
        match self.drive_single_rpc_attempt::<H, B>(&h, &[], backend) {
            Ok(_) => Err(GpuServiceError::BadProtocol),
            Err(fault) => self
                .recover_from_crash::<H, A, B>(fault, alloc, backend)
                .map_err(GpuServiceError::ServiceFault),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::branding::LiberatePalette;
    use abi::ipc_proto::USER_GPU_FAULT_INJECT_VADDR;
    use kernel_hal::MockHal;
    use services_compositor::Rect;
    use services_drv_virtio_gpu::{
        coalesce_page_iovas_to_extents, pack_bgrx_pixel, VIRTIO_GPU_CMD_GET_DISPLAY_INFO,
        VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING, VIRTIO_GPU_CMD_RESOURCE_CREATE_2D,
        VIRTIO_GPU_CMD_RESOURCE_FLUSH, VIRTIO_GPU_CMD_SET_SCANOUT,
        VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D, VIRTIO_GPU_F_EDID, VIRTIO_GPU_RESP_OK_DISPLAY_INFO,
        VIRTIO_GPU_RESP_OK_NODATA,
    };
    use services_virtio_core::{
        AVAIL_OFFSET, DESC_OFFSET, QUEUE_SIZE_16, USED_OFFSET, VIRTIO_DEV_GPU, VIRTIO_F_VERSION_1,
    };

    struct TestGpuAlloc {
        next_pa: PhysAddr,
        free: Vec<PhysAddr>,
        live: usize,
    }
    impl TestGpuAlloc {
        fn new(base: PhysAddr) -> Self {
            Self {
                next_pa: base,
                free: Vec::new(),
                live: 0,
            }
        }
    }
    impl FrameAllocator for TestGpuAlloc {
        fn alloc_frame_4k(&mut self) -> Option<PhysAddr> {
            self.live += 1;
            if let Some(p) = self.free.pop() {
                Some(p)
            } else {
                let p = self.next_pa;
                self.next_pa += 4096;
                Some(p)
            }
        }
        fn free_frame_4k(&mut self, paddr: PhysAddr) {
            self.live -= 1;
            self.free.push(paddr);
        }
    }

    /// 完整模擬 VirtIO-GPU 1.2 controlq 裝置（直接讀寫 MockHal 實體 `ctrl_iova` 頁與 backing 頁）
    struct MockVirtioGpuHw {
        status: u8,
        ctrl_iova: PhysAddr,
        last_avail_idx: u16,
        mon_w: u32,
        mon_h: u32,
        res_id: u32,
        scanout_res: u32,
        extents: Vec<GpuMemEntry>,
        flushed_rects: Vec<GpuRect>,
        host_monitor: Vec<u8>,
        setup_count: u32,
    }

    impl MockVirtioGpuHw {
        fn new(w: u32, h: u32) -> Self {
            Self {
                status: 0,
                ctrl_iova: 0,
                last_avail_idx: 0,
                mon_w: w,
                mon_h: h,
                res_id: 0,
                scanout_res: 0,
                extents: Vec::new(),
                flushed_rects: Vec::new(),
                host_monitor: alloc::vec![0u8; (w as usize) * (h as usize) * 4],
                setup_count: 0,
            }
        }

        fn read_backing_bytes(&self, byte_off: usize, dst: &mut [u8]) {
            let mut rem = dst.len();
            let mut dst_off = 0usize;
            let mut cur = byte_off;
            let mut ext_start = 0usize;
            for ext in &self.extents {
                let ext_len = ext.length as usize;
                let ext_end = ext_start + ext_len;
                if cur < ext_end && rem > 0 {
                    let in_ext = cur - ext_start;
                    let take = rem.min(ext_len - in_ext);
                    let mut copied = 0usize;
                    while copied < take {
                        let abs_pa = ext.addr + (in_ext + copied) as u64;
                        let page_pa = abs_pa & !0xFFF;
                        let page_off = (abs_pa & 0xFFF) as usize;
                        let n = (take - copied).min(4096 - page_off);
                        MockHal::with_phys_frame_mut(page_pa, 12, |s| {
                            dst[dst_off + copied..dst_off + copied + n]
                                .copy_from_slice(&s[page_off..page_off + n]);
                        })
                        .unwrap();
                        copied += n;
                    }
                    dst_off += take;
                    cur += take;
                    rem -= take;
                }
                ext_start = ext_end;
            }
        }

        fn process_ctrlq(&mut self) {
            if self.ctrl_iova == 0 {
                return;
            }
            let mut page = [0u8; 4096];
            MockHal::with_phys_frame_mut(self.ctrl_iova, 12, |s| {
                page.copy_from_slice(s);
            })
            .unwrap();

            let avail_idx = u16::from_le_bytes([page[AVAIL_OFFSET + 2], page[AVAIL_OFFSET + 3]]);
            let mut used_idx = u16::from_le_bytes([page[USED_OFFSET + 2], page[USED_OFFSET + 3]]);

            while self.last_avail_idx != avail_idx {
                let ring_slot = (self.last_avail_idx % QUEUE_SIZE_16) as usize;
                let a_off = AVAIL_OFFSET + 4 + ring_slot * 2;
                let head = u16::from_le_bytes([page[a_off], page[a_off + 1]]);
                self.last_avail_idx = self.last_avail_idx.wrapping_add(1);

                let d0 = DESC_OFFSET + (head as usize) * 16;
                let req_addr = u64::from_le_bytes(page[d0..d0 + 8].try_into().unwrap());
                let req_off = (req_addr - self.ctrl_iova) as usize;
                let next_idx = u16::from_le_bytes([page[d0 + 14], page[d0 + 15]]);
                let d1 = DESC_OFFSET + (next_idx as usize) * 16;
                let resp_addr = u64::from_le_bytes(page[d1..d1 + 8].try_into().unwrap());
                let resp_off = (resp_addr - self.ctrl_iova) as usize;

                let cmd = u32::from_le_bytes(page[req_off..req_off + 4].try_into().unwrap());
                let flags = u32::from_le_bytes(page[req_off + 4..req_off + 8].try_into().unwrap());
                let fence =
                    u64::from_le_bytes(page[req_off + 8..req_off + 16].try_into().unwrap());
                let mut resp_code = VIRTIO_GPU_RESP_OK_NODATA;
                let mut written_len: u32 = 24;

                match cmd {
                    VIRTIO_GPU_CMD_GET_DISPLAY_INFO => {
                        resp_code = VIRTIO_GPU_RESP_OK_DISPLAY_INFO;
                        written_len = 24 + 16 * 24;
                        let p0 = resp_off + 24;
                        page[p0..p0 + 4].copy_from_slice(&0u32.to_le_bytes());
                        page[p0 + 4..p0 + 8].copy_from_slice(&0u32.to_le_bytes());
                        page[p0 + 8..p0 + 12].copy_from_slice(&self.mon_w.to_le_bytes());
                        page[p0 + 12..p0 + 16].copy_from_slice(&self.mon_h.to_le_bytes());
                        page[p0 + 16..p0 + 20].copy_from_slice(&1u32.to_le_bytes());
                        page[p0 + 20..p0 + 24].copy_from_slice(&0u32.to_le_bytes());
                    }
                    VIRTIO_GPU_CMD_RESOURCE_CREATE_2D => {
                        self.res_id =
                            u32::from_le_bytes(page[req_off + 24..req_off + 28].try_into().unwrap());
                    }
                    VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING => {
                        let nr = u32::from_le_bytes(
                            page[req_off + 28..req_off + 32].try_into().unwrap(),
                        ) as usize;
                        self.extents.clear();
                        for i in 0..nr {
                            let eo = req_off + 32 + i * 16;
                            let addr = u64::from_le_bytes(page[eo..eo + 8].try_into().unwrap());
                            let len = u32::from_le_bytes(page[eo + 8..eo + 12].try_into().unwrap());
                            self.extents.push(GpuMemEntry::new(addr, len));
                        }
                    }
                    VIRTIO_GPU_CMD_SET_SCANOUT => {
                        self.scanout_res = u32::from_le_bytes(
                            page[req_off + 44..req_off + 48].try_into().unwrap(),
                        );
                    }
                    VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D => {
                        let rx = u32::from_le_bytes(page[req_off + 24..req_off + 28].try_into().unwrap());
                        let ry = u32::from_le_bytes(page[req_off + 28..req_off + 32].try_into().unwrap());
                        let rw = u32::from_le_bytes(page[req_off + 32..req_off + 36].try_into().unwrap());
                        let rh = u32::from_le_bytes(page[req_off + 36..req_off + 40].try_into().unwrap());
                        let mut row_buf = alloc::vec![0u8; (rw as usize) * 4];
                        for dy in 0..rh {
                            let off = (((ry + dy) * self.mon_w + rx) * 4) as usize;
                            self.read_backing_bytes(off, &mut row_buf);
                            self.host_monitor[off..off + row_buf.len()].copy_from_slice(&row_buf);
                        }
                    }
                    VIRTIO_GPU_CMD_RESOURCE_FLUSH => {
                        let rx = u32::from_le_bytes(page[req_off + 24..req_off + 28].try_into().unwrap());
                        let ry = u32::from_le_bytes(page[req_off + 28..req_off + 32].try_into().unwrap());
                        let rw = u32::from_le_bytes(page[req_off + 32..req_off + 36].try_into().unwrap());
                        let rh = u32::from_le_bytes(page[req_off + 36..req_off + 40].try_into().unwrap());
                        self.flushed_rects.push(GpuRect::new(rx, ry, rw, rh));
                    }
                    _ => {}
                }

                page[resp_off..resp_off + 4].copy_from_slice(&resp_code.to_le_bytes());
                page[resp_off + 4..resp_off + 8].copy_from_slice(&flags.to_le_bytes());
                page[resp_off + 8..resp_off + 16].copy_from_slice(&fence.to_le_bytes());

                let uslot = (used_idx % QUEUE_SIZE_16) as usize;
                let u_off = USED_OFFSET + 4 + uslot * 8;
                page[u_off..u_off + 4].copy_from_slice(&(head as u32).to_le_bytes());
                page[u_off + 4..u_off + 8].copy_from_slice(&written_len.to_le_bytes());
                used_idx = used_idx.wrapping_add(1);
                page[USED_OFFSET + 2..USED_OFFSET + 4].copy_from_slice(&used_idx.to_le_bytes());
            }

            MockHal::with_phys_frame_mut(self.ctrl_iova, 12, |s| {
                s.copy_from_slice(&page);
            })
            .unwrap();
        }
    }

    impl GpuHwBackend for MockVirtioGpuHw {
        fn device_id(&self) -> u32 {
            VIRTIO_DEV_GPU
        }
        fn version(&self) -> u8 {
            2
        }
        fn read_status(&self) -> u8 {
            self.status
        }
        fn write_status(&mut self, status: u8) {
            self.status = status;
            if status == 0 {
                self.last_avail_idx = 0;
            }
        }
        fn read_device_features(&mut self) -> u64 {
            VIRTIO_F_VERSION_1 | VIRTIO_GPU_F_EDID
        }
        fn write_driver_features(&mut self, _features: u64) {}
        fn queue_max_size(&mut self, _queue: u16) -> u16 {
            32
        }
        fn setup_queue(&mut self, _queue: u16, _size: u16, iova: u64) -> Result<(), i32> {
            self.ctrl_iova = iova;
            self.last_avail_idx = 0;
            self.setup_count += 1;
            Ok(())
        }
        fn notify_queue(&mut self, queue: u16) {
            if queue == 0 {
                self.process_ctrlq();
            }
        }
        fn ack_interrupt(&mut self) -> u32 {
            1
        }
        fn read_config_u8(&self, offset: usize) -> u8 {
            if (8..12).contains(&offset) {
                1u32.to_le_bytes()[offset - 8]
            } else {
                0
            }
        }
        fn write_config_u8(&mut self, _offset: usize, _val: u8) {}
    }

    fn alloc_test_backing(w: u32, h: u32, alloc: &mut TestGpuAlloc) -> GpuBackingStore {
        let pages_needed = ((w as usize) * (h as usize) * 4 + 4095) / 4096;
        let mut backing = GpuBackingStore::new();
        for _ in 0..pages_needed {
            let pa = alloc.alloc_frame_4k().unwrap();
            MockHal::with_phys_frame_mut(pa, 12, |s| s.fill(0)).unwrap();
            backing.pages.push(pa);
        }
        backing.page_count = pages_needed;
        backing.sort_pages_ascending();
        backing.extent_count = coalesce_page_iovas_to_extents(
            &backing.pages[..backing.page_count],
            4096,
            &mut backing.extents,
        )
        .unwrap();
        backing
    }

    fn free_test_backing(backing: &mut GpuBackingStore, alloc: &mut TestGpuAlloc) {
        for i in 0..backing.page_count {
            alloc.free_frame_4k(backing.pages[i]);
        }
        backing.clear();
    }

    #[test]
    fn verify_step20b2_gpud_supervisor_zero_copy_ctrlq_scanout_and_dirty_flush() {
        // 0) 驗證全部 6 大架構打包出之 sys-gpud.lbp 皆通過 LBP1 完整性與架構校驗
        for (arch_dir, exp_arch_id) in [
            ("x86_64", services_vfs_server::LBP_ARCH_X86_64),
            ("aarch64", services_vfs_server::LBP_ARCH_AARCH64),
            ("riscv64", services_vfs_server::LBP_ARCH_RISCV64),
            ("riscv32", services_vfs_server::LBP_ARCH_RISCV32),
            ("loongarch64", services_vfs_server::LBP_ARCH_LOONGARCH64),
            ("s390x", services_vfs_server::LBP_ARCH_S390X),
        ] {
            let p = alloc::format!(
                "{}/../../build/pkgs/{}/sys-gpud.lbp",
                env!("CARGO_MANIFEST_DIR"),
                arch_dir
            );
            let raw = std::fs::read(&p).unwrap_or_else(|e| panic!("missing {}: {}", p, e));
            let view = parse_and_verify_lbp(&raw, exp_arch_id)
                .unwrap_or_else(|e| panic!("invalid sys-gpud.lbp {}: {:?}", p, e));
            assert_eq!(view.header.pkg_id_str(), "sys.gpud");
            assert_eq!(view.header.arch_id, exp_arch_id);
        }

        let gpud_lbp = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../build/pkgs/riscv64/sys-gpud.lbp"
        ))
        .expect("riscv64/sys-gpud.lbp");

        let mut alloc = TestGpuAlloc::new(0x4100_0000);
        let mut backing = alloc_test_backing(160, 120, &mut alloc);
        let mut hw = MockVirtioGpuHw::new(160, 120);
        let mut sup = GpuServiceSupervisor::new();

        let pid = sup
            .boot_from_lbp_bytes::<MockHal, _>(&gpud_lbp, &mut alloc)
            .expect("boot sys-gpud.lbp");
        assert_eq!(pid, 1);
        assert!(sup.is_online());
        assert_ne!(sup.ctrl_dma_phys(), 0);

        let st = sup
            .init_and_setup_scanout::<MockHal, _, _>(&mut alloc, &mut hw, &backing, 0, 0)
            .expect("init_and_setup_scanout via sys-gpud");
        assert!(st.initialized && st.scanout_ready);
        assert_eq!((st.width, st.height), (160, 120));
        assert_eq!(hw.ctrl_iova, sup.ctrl_dma_phys(), "zero-copy ctrlq DMA page");
        assert_eq!(hw.scanout_res, PRIMARY_RESOURCE_ID);
        assert_eq!(hw.extents.len(), backing.extent_count);

        // 透過合成器直寫 backing 後經 User-Space sys-gpud 刷新兩個分離局部髒矩形
        let mut scene = SceneBuilder::new(LiberatePalette::PRIMARY);
        let r1 = Rect::new(12, 16, 28, 20);
        let r2 = Rect::new(104, 72, 24, 18);
        scene.solid_rect(r1, LiberatePalette::SECONDARY);
        scene.solid_rect(r2, LiberatePalette::ALERT_CRIMSON);

        let mut dirty = DirtyRegionSet::new(160, 120);
        dirty.mark_dirty(r1);
        dirty.mark_dirty(r2);
        let mut cache = WallpaperCache::new();

        let flushed = sup
            .present_scene_via_gpud::<MockHal, _, _>(
                &mut alloc,
                &mut hw,
                &backing,
                &scene,
                &dirty,
                &mut cache,
            )
            .expect("present_scene_via_gpud");
        assert_eq!(flushed, 2);
        assert_eq!(sup.total_flushed_rects(), 2);
        assert_eq!(hw.flushed_rects.len(), 2);
        assert_eq!(hw.flushed_rects[0], GpuRect::new(12, 16, 28, 20));
        assert_eq!(hw.flushed_rects[1], GpuRect::new(104, 72, 24, 18));

        let px = |x: u32, y: u32| -> [u8; 4] {
            let o = ((y * 160 + x) * 4) as usize;
            hw.host_monitor[o..o + 4].try_into().unwrap()
        };
        assert_eq!(
            px(20, 24),
            pack_bgrx_pixel(
                LiberatePalette::SECONDARY.r,
                LiberatePalette::SECONDARY.g,
                LiberatePalette::SECONDARY.b,
            )
        );
        assert_eq!(
            px(112, 80),
            pack_bgrx_pixel(
                LiberatePalette::ALERT_CRIMSON.r,
                LiberatePalette::ALERT_CRIMSON.g,
                LiberatePalette::ALERT_CRIMSON.b,
            )
        );
        assert_eq!(px(2, 2), [0, 0, 0, 0]);

        sup.shutdown_and_free_all::<MockHal, _>(&mut alloc);
        free_test_backing(&mut backing, &mut alloc);
        assert_eq!(alloc.live, 0, "zero physical frame leak");
    }

    #[test]
    fn verify_step20b2_gpud_crash_pf_auto_recovery_and_zero_frame_leak() {
        let gpud_lbp = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../build/pkgs/riscv64/sys-gpud.lbp"
        ))
        .expect("riscv64/sys-gpud.lbp");

        let mut alloc = TestGpuAlloc::new(0x4200_0000);
        let mut backing = alloc_test_backing(160, 120, &mut alloc);
        let mut hw = MockVirtioGpuHw::new(160, 120);
        let mut sup = GpuServiceSupervisor::new();

        let pid1 = sup
            .boot_from_lbp_bytes::<MockHal, _>(&gpud_lbp, &mut alloc)
            .expect("boot sys-gpud");
        sup.init_and_setup_scanout::<MockHal, _, _>(&mut alloc, &mut hw, &backing, 160, 120)
            .expect("setup scanout");

        // 注入 #PF 故障：驗證攔截 0x00C0_0084、回收全部私有頁框、拉起新 PID 並自動全螢幕重刷自癒
        let rep = sup
            .inject_debug_crash::<MockHal, _, _>(&mut alloc, &mut hw)
            .expect("crash recovery must succeed");
        assert_eq!(rep.crashed_pid, pid1);
        assert!(rep.restarted_pid > pid1);
        assert_eq!(rep.reason, TrapReason::PageFault);
        assert_eq!(rep.fault_vaddr, USER_GPU_FAULT_INJECT_VADDR);
        assert!(rep.reclaimed_frames > 0);
        assert_eq!(sup.crash_count(), 1);
        assert_eq!(sup.restart_count(), 1);
        assert_eq!(hw.setup_count, 2, "restarted gpud must re-initialize VirtIO-GPU queue");
        assert_eq!(
            hw.flushed_rects.last().copied(),
            Some(GpuRect::new(0, 0, 160, 120)),
            "auto recovery must trigger full-screen repaint from preserved backing"
        );

        // 自癒後繼續繪製並局部提交新髒矩形
        let mut scene = SceneBuilder::new(LiberatePalette::PRIMARY);
        let r_after = Rect::new(40, 40, 32, 24);
        scene.solid_rect(r_after, LiberatePalette::SECONDARY);
        let mut dirty = DirtyRegionSet::new(160, 120);
        dirty.mark_dirty(r_after);
        let mut cache = WallpaperCache::new();

        let flushed = sup
            .present_scene_via_gpud::<MockHal, _, _>(
                &mut alloc,
                &mut hw,
                &backing,
                &scene,
                &dirty,
                &mut cache,
            )
            .expect("post-recovery flush");
        assert_eq!(flushed, 1);
        let off = ((48 * 160 + 48) * 4) as usize;
        assert_eq!(
            &hw.host_monitor[off..off + 4],
            &pack_bgrx_pixel(
                LiberatePalette::SECONDARY.r,
                LiberatePalette::SECONDARY.g,
                LiberatePalette::SECONDARY.b,
            )
        );

        let st = sup
            .query_status::<MockHal, _, _>(&mut alloc, &mut hw)
            .expect("query_status post recovery");
        assert!(st.initialized && st.scanout_ready);
        assert_eq!(st.width, 160);
        assert_eq!(st.height, 120);

        sup.shutdown_and_free_all::<MockHal, _>(&mut alloc);
        free_test_backing(&mut backing, &mut alloc);
        assert_eq!(alloc.live, 0, "zero physical frame leak after crash recovery");
    }
}
