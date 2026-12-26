#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]
#![cfg_attr(target_arch = "hexagon", feature(asm_experimental_arch))]
#![deny(unsafe_code)]

//! Liberate User-Space VirtIO-GPU Daemon (`sys-gpud`)
//!
//! - 100% `#![deny(unsafe_code)]` 獨立無頭 User-Space 顯示驅動服務（支援 6 大 CPU 架構）。
//! - 透過 `USER_GPU_HW_SHM` 頁 0（IPC 標頭）與頁 1（零拷貝 4 KiB `ctrlq` DMA 頁）完整驅動 `services-drv-virtio-gpu`。
//! - 內建 `GpuRpcOp::DebugCrash` 故障注入（觸發 `0x00C0_0084` Supervisor-only 防護頁硬體 `#PF`）。

use core::cell::Cell;
use core::sync::atomic::{AtomicU32, Ordering};

use liberate_sdk::{
    liberate_gpu_service_main, GpuHwOp, GpuHwShmHeader, GpuRpcHeader, GpuRpcOp,
    GpuServiceShmContext, LiberateGpuService, GPU_RPC_ERR_BAD_PROTOCOL, GPU_RPC_ERR_BAD_RESP,
    GPU_RPC_ERR_BUSY, GPU_RPC_ERR_INVALID_ARG, GPU_RPC_ERR_NOT_INIT, GPU_RPC_ERR_TIMEOUT,
    GPU_RPC_ERR_TRANSPORT, GPU_RPC_OK, USER_GPU_MAX_DIRTY_RECTS, USER_GPU_RPC_HEADER_BYTES,
};
use services_drv_virtio_gpu::{
    GpuError, GpuMemEntry, GpuRect, PollStatus, VirtioGpuDriver, PRIMARY_RESOURCE_ID,
    VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM, VIRTIO_GPU_RESP_OK_DISPLAY_INFO, VIRTIO_GPU_RESP_OK_NODATA,
};
use services_virtio_core::{VirtioError, VirtioTransport, VIRTIO_DEV_GPU};

/// 非零 `.data` 區段標記（確保產生標準三段式 W^X PT_LOAD：RX .text / R .rodata / RW .data+.bss）
static GPUD_PROTOCOL_COOKIE: AtomicU32 = AtomicU32::new(0x4750_5544); // "GPUD"

/// 將 `VirtioTransport` 12 個硬體原語透過 `GPU_SVC_CAP_HW_EP` 透傳至核心 IOMMU/MMIO 橋接層
struct ShmGpuTransport<'a, 'b> {
    hdr_shm: &'a mut [u8],
    dispatch: &'a mut (dyn FnMut(&mut [u8]) -> i32 + 'b),
    seq: u32,
    device_id: u32,
    hw_version: u8,
    ctrl_iova: u64,
    cached_status: Cell<u8>,
    cached_cfg_scanouts: [u8; 4],
}

impl<'a, 'b> ShmGpuTransport<'a, 'b> {
    fn new(
        hdr_shm: &'a mut [u8],
        dispatch: &'a mut (dyn FnMut(&mut [u8]) -> i32 + 'b),
    ) -> Self {
        let mut tr = Self {
            hdr_shm,
            dispatch,
            seq: 1,
            device_id: VIRTIO_DEV_GPU,
            hw_version: 2,
            ctrl_iova: 0,
            cached_status: Cell::new(0),
            cached_cfg_scanouts: 1u32.to_le_bytes(),
        };
        tr.refresh_info();
        tr
    }

    fn call_hw(&mut self, op: GpuHwOp, arg0: u64, arg1: u64) -> Option<GpuHwShmHeader> {
        self.seq = self.seq.wrapping_add(1);
        let req = GpuHwShmHeader::new_request(op, self.seq, arg0, arg1);
        if !req.write_to_shm(self.hdr_shm) {
            return None;
        }
        let rc = (self.dispatch)(self.hdr_shm);
        if rc < 0 {
            return None;
        }
        GpuHwShmHeader::read_from_shm(self.hdr_shm)
    }

    fn refresh_info(&mut self) {
        if let Some(rep) = self.call_hw(GpuHwOp::QueryInfo, 0, 0) {
            if rep.device_id != 0 {
                self.device_id = rep.device_id;
            }
            if rep.hw_version != 0 {
                self.hw_version = rep.hw_version;
            }
            self.ctrl_iova = rep.ctrl_iova;
            self.cached_status.set((rep.ret_val & 0xFF) as u8);
            let n_scan = ((rep.ret_val >> 8) as u32).max(1);
            self.cached_cfg_scanouts = n_scan.to_le_bytes();
        }
    }
}

impl VirtioTransport for ShmGpuTransport<'_, '_> {
    fn device_id(&self) -> u32 {
        self.device_id
    }

    fn version(&self) -> u8 {
        self.hw_version
    }

    fn read_status(&self) -> u8 {
        self.cached_status.get()
    }

    fn write_status(&mut self, s: u8) {
        if let Some(rep) = self.call_hw(GpuHwOp::WriteStatus, s as u64, 0) {
            self.cached_status.set((rep.ret_val & 0xFF) as u8);
        } else {
            self.cached_status.set(s);
        }
    }

    fn read_device_features(&mut self) -> u64 {
        self.call_hw(GpuHwOp::ReadFeatures, 0, 0)
            .map(|r| r.ret_val)
            .unwrap_or(0)
    }

    fn write_driver_features(&mut self, f: u64) {
        let _ = self.call_hw(GpuHwOp::WriteFeatures, f, 0);
    }

    fn queue_max_size(&mut self, q: u16) -> u16 {
        self.call_hw(GpuHwOp::QueueMaxSize, q as u64, 0)
            .map(|r| r.ret_val as u16)
            .unwrap_or(0)
    }

    fn setup_queue(&mut self, q: u16, sz: u16, iova: u64) -> Result<(), VirtioError> {
        let packed = (q as u64) | ((sz as u64) << 16);
        match self.call_hw(GpuHwOp::SetupQueue, packed, iova) {
            Some(r) if r.status == GPU_RPC_OK => Ok(()),
            _ => Err(VirtioError::QueueUnavailable),
        }
    }

    fn notify_queue(&mut self, q: u16) {
        let _ = self.call_hw(GpuHwOp::NotifyQueue, q as u64, 0);
    }

    fn ack_interrupt(&mut self) -> u32 {
        self.call_hw(GpuHwOp::AckIrq, 0, 0)
            .map(|r| r.ret_val as u32)
            .unwrap_or(1)
    }

    fn read_config_u8(&self, offset: usize) -> u8 {
        if (8..12).contains(&offset) {
            self.cached_cfg_scanouts[offset - 8]
        } else {
            0
        }
    }

    fn write_config_u8(&mut self, offset: usize, val: u8) {
        let _ = self.call_hw(GpuHwOp::WriteConfigU8, offset as u64, val as u64);
    }
}

fn map_gpu_err(e: GpuError) -> i32 {
    match e {
        GpuError::Transport(_) => GPU_RPC_ERR_TRANSPORT,
        GpuError::NotInitialized | GpuError::ScanoutNotConfigured => GPU_RPC_ERR_NOT_INIT,
        GpuError::Busy => GPU_RPC_ERR_BUSY,
        GpuError::InvalidDimensions | GpuError::EmptyBacking => GPU_RPC_ERR_INVALID_ARG,
        GpuError::Timeout => GPU_RPC_ERR_TIMEOUT,
        _ => GPU_RPC_ERR_BAD_RESP,
    }
}

struct GpudState {
    driver: VirtioGpuDriver,
    width: u32,
    height: u32,
    pitch: u32,
    scanout_id: u32,
    resource_id: u32,
    backing_pages: u32,
    backing_extents: u32,
    ctrl_iova: u64,
}

impl GpudState {
    const fn new() -> Self {
        Self {
            driver: VirtioGpuDriver::new(),
            width: 0,
            height: 0,
            pitch: 0,
            scanout_id: 0,
            resource_id: PRIMARY_RESOURCE_ID,
            backing_pages: 0,
            backing_extents: 0,
            ctrl_iova: 0,
        }
    }

    fn fill_header(&self, h: &mut GpuRpcHeader, status: i32, batch_flushed: u32) {
        h.status = status;
        h.width = self.width;
        h.height = self.height;
        h.pitch = self.pitch;
        h.scanout_id = self.scanout_id;
        h.resource_id = self.resource_id;
        h.batch_flushed = batch_flushed;
        h.flushed_rects = self.driver.flushed_rects();
        h.ctrl_iova = self.ctrl_iova;
        h.backing_pages = self.backing_pages;
        h.backing_extents = self.backing_extents;
        h.initialized = self.driver.is_initialized();
        h.scanout_ready = self.driver.is_scanout_ready();
    }

    fn wait_ctrl(
        driver: &mut VirtioGpuDriver,
        tr: &mut ShmGpuTransport<'_, '_>,
        ctrl_page: &[u8; 4096],
    ) -> Result<u32, GpuError> {
        const GPU_CTRLQ_SYNC_POLL_LIMIT: u32 = 2_000_000;
        for _ in 0..GPU_CTRLQ_SYNC_POLL_LIMIT {
            core::sync::atomic::compiler_fence(Ordering::Acquire);
            match driver.poll_ctrl_response(tr, ctrl_page)? {
                PollStatus::Ready(code) => return Ok(code),
                PollStatus::Pending => core::hint::spin_loop(),
            }
        }
        driver.cancel_pending();
        Err(GpuError::Timeout)
    }

    fn expect_nodata(code: u32) -> Result<(), GpuError> {
        if code == VIRTIO_GPU_RESP_OK_NODATA {
            Ok(())
        } else {
            Err(GpuError::UnexpectedResponse(code))
        }
    }
}

impl LiberateGpuService for GpudState {
    fn handle_gpu_rpc_turn(&mut self, shm: &mut GpuServiceShmContext<'_>) -> i32 {
        let Some(mut hdr) = GpuRpcHeader::read_from_shm(shm.rpc_bytes()) else {
            return GPU_RPC_ERR_BAD_PROTOCOL;
        };
        let Some(op) = GpuRpcOp::from_u16(hdr.op) else {
            hdr.status = GPU_RPC_ERR_INVALID_ARG;
            let _ = hdr.write_to_shm(shm.rpc_bytes_mut());
            return GPU_RPC_ERR_INVALID_ARG;
        };

        if GPUD_PROTOCOL_COOKIE.load(Ordering::Relaxed) == 0 {
            GPUD_PROTOCOL_COOKIE.store(0x4750_5544, Ordering::Relaxed);
        }

        if op == GpuRpcOp::DebugCrash {
            self.fill_header(&mut hdr, GPU_RPC_OK, 0);
            let _ = hdr.write_to_shm(shm.rpc_bytes_mut());
            return shm.trigger_fault_injection();
        }

        // 先將需要讀取的 RPC payload 拷貝至區域堆疊，再切分 HW SHM 以滿足 borrow checker
        let data_len = (hdr.data_len as usize).min(
            shm.rpc_bytes()
                .len()
                .saturating_sub(USER_GPU_RPC_HEADER_BYTES),
        );

        let mut mem_entries = [GpuMemEntry::new(0, 0); 64];
        let mut mem_entry_count = 0usize;
        if op == GpuRpcOp::AttachBacking && data_len >= 16 && (data_len % 16) == 0 {
            let take = (data_len / 16).min(mem_entries.len());
            let payload =
                &shm.rpc_bytes()[USER_GPU_RPC_HEADER_BYTES..USER_GPU_RPC_HEADER_BYTES + take * 16];
            for i in 0..take {
                let o = i * 16;
                let addr = u64::from_le_bytes(payload[o..o + 8].try_into().unwrap_or([0; 8]));
                let len = u32::from_le_bytes(payload[o + 8..o + 12].try_into().unwrap_or([0; 4]));
                mem_entries[i] = GpuMemEntry::new(addr, len);
            }
            mem_entry_count = take;
        }

        let mut dirty_rects = [GpuRect::new(0, 0, 0, 0); USER_GPU_MAX_DIRTY_RECTS];
        let mut dirty_count = 0usize;
        if op == GpuRpcOp::FlushRects {
            if data_len >= 16 {
                let take = (data_len / 16).min(USER_GPU_MAX_DIRTY_RECTS);
                let payload = &shm.rpc_bytes()
                    [USER_GPU_RPC_HEADER_BYTES..USER_GPU_RPC_HEADER_BYTES + take * 16];
                for i in 0..take {
                    let o = i * 16;
                    let r = GpuRect::new(
                        u32::from_le_bytes(payload[o..o + 4].try_into().unwrap_or([0; 4])),
                        u32::from_le_bytes(payload[o + 4..o + 8].try_into().unwrap_or([0; 4])),
                        u32::from_le_bytes(payload[o + 8..o + 12].try_into().unwrap_or([0; 4])),
                        u32::from_le_bytes(payload[o + 12..o + 16].try_into().unwrap_or([0; 4])),
                    );
                    if !r.is_empty() {
                        dirty_rects[dirty_count] = r;
                        dirty_count += 1;
                    }
                }
            } else {
                let r = GpuRect::new(hdr.rect_x, hdr.rect_y, hdr.rect_w, hdr.rect_h);
                if !r.is_empty() {
                    dirty_rects[0] = r;
                    dirty_count = 1;
                }
            }
        }

        let mut batch_flushed = 0u32;
        let status = match op {
            GpuRpcOp::Ping | GpuRpcOp::GetStatus => GPU_RPC_OK,
            GpuRpcOp::ResetDevice => {
                self.driver = VirtioGpuDriver::new();
                self.width = 0;
                self.height = 0;
                self.pitch = 0;
                self.backing_pages = 0;
                self.backing_extents = 0;
                GPU_RPC_OK
            }
            GpuRpcOp::InitDevice => {
                let (hdr_shm, ctrl_page, dispatch) = shm.split_hw_mut();
                let mut tr = ShmGpuTransport::new(hdr_shm, dispatch);
                let iova = if hdr.ctrl_iova != 0 {
                    hdr.ctrl_iova
                } else {
                    tr.ctrl_iova
                };
                self.ctrl_iova = iova;
                match self.driver.init_device(&mut tr, ctrl_page, iova) {
                    Ok(_) => GPU_RPC_OK,
                    Err(e) => map_gpu_err(e),
                }
            }
            GpuRpcOp::QueryDisplayInfo => {
                let (hdr_shm, ctrl_page, dispatch) = shm.split_hw_mut();
                let mut tr = ShmGpuTransport::new(hdr_shm, dispatch);
                let res = self
                    .driver
                    .submit_get_display_info(&mut tr, ctrl_page)
                    .and_then(|()| Self::wait_ctrl(&mut self.driver, &mut tr, ctrl_page))
                    .and_then(|code| {
                        if code == VIRTIO_GPU_RESP_OK_DISPLAY_INFO {
                            self.driver.parse_primary_display_info(ctrl_page)
                        } else {
                            Err(GpuError::UnexpectedResponse(code))
                        }
                    });
                match res {
                    Ok(info) => {
                        if !info.rect.is_empty() {
                            self.width = info.rect.width;
                            self.height = info.rect.height;
                            self.pitch = self.width * 4;
                        }
                        self.scanout_id = info.scanout_id;
                        GPU_RPC_OK
                    }
                    Err(e) => map_gpu_err(e),
                }
            }
            GpuRpcOp::CreateResource2d => {
                let w = if hdr.width > 0 { hdr.width } else { self.width.max(64) };
                let h = if hdr.height > 0 { hdr.height } else { self.height.max(64) };
                let res_id = if hdr.resource_id > 0 {
                    hdr.resource_id
                } else {
                    PRIMARY_RESOURCE_ID
                };
                let (hdr_shm, ctrl_page, dispatch) = shm.split_hw_mut();
                let mut tr = ShmGpuTransport::new(hdr_shm, dispatch);
                let res = self
                    .driver
                    .submit_resource_create_2d(
                        &mut tr,
                        ctrl_page,
                        res_id,
                        VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM,
                        w,
                        h,
                    )
                    .and_then(|()| Self::wait_ctrl(&mut self.driver, &mut tr, ctrl_page))
                    .and_then(Self::expect_nodata);
                match res {
                    Ok(()) => {
                        self.width = w;
                        self.height = h;
                        self.pitch = w * 4;
                        self.resource_id = res_id;
                        GPU_RPC_OK
                    }
                    Err(e) => map_gpu_err(e),
                }
            }
            GpuRpcOp::AttachBacking => {
                if mem_entry_count == 0 {
                    GPU_RPC_ERR_INVALID_ARG
                } else {
                    let res_id = if hdr.resource_id > 0 {
                        hdr.resource_id
                    } else {
                        self.resource_id
                    };
                    let (hdr_shm, ctrl_page, dispatch) = shm.split_hw_mut();
                    let mut tr = ShmGpuTransport::new(hdr_shm, dispatch);
                    let res = self
                        .driver
                        .submit_attach_backing_inline(
                            &mut tr,
                            ctrl_page,
                            res_id,
                            &mem_entries[..mem_entry_count],
                        )
                        .and_then(|()| Self::wait_ctrl(&mut self.driver, &mut tr, ctrl_page))
                        .and_then(Self::expect_nodata);
                    match res {
                        Ok(()) => {
                            self.backing_pages = hdr.backing_pages;
                            self.backing_extents = mem_entry_count as u32;
                            GPU_RPC_OK
                        }
                        Err(e) => map_gpu_err(e),
                    }
                }
            }
            GpuRpcOp::SetScanout => {
                let w = if hdr.width > 0 { hdr.width } else { self.width };
                let h = if hdr.height > 0 { hdr.height } else { self.height };
                let res_id = if hdr.resource_id > 0 {
                    hdr.resource_id
                } else {
                    self.resource_id
                };
                let scanout_id = hdr.scanout_id;
                let (hdr_shm, ctrl_page, dispatch) = shm.split_hw_mut();
                let mut tr = ShmGpuTransport::new(hdr_shm, dispatch);
                let res = self
                    .driver
                    .submit_set_scanout(
                        &mut tr,
                        ctrl_page,
                        scanout_id,
                        res_id,
                        GpuRect::new(0, 0, w, h),
                    )
                    .and_then(|()| Self::wait_ctrl(&mut self.driver, &mut tr, ctrl_page))
                    .and_then(Self::expect_nodata);
                match res {
                    Ok(()) => {
                        self.width = w;
                        self.height = h;
                        self.pitch = w * 4;
                        self.scanout_id = scanout_id;
                        self.resource_id = res_id;
                        GPU_RPC_OK
                    }
                    Err(e) => map_gpu_err(e),
                }
            }
            GpuRpcOp::Transfer2D => {
                let rect = GpuRect::new(hdr.rect_x, hdr.rect_y, hdr.rect_w, hdr.rect_h);
                if rect.is_empty() {
                    GPU_RPC_OK
                } else {
                    let res_id = if hdr.resource_id > 0 {
                        hdr.resource_id
                    } else {
                        self.resource_id
                    };
                    let full_w = self.width.max(rect.x + rect.width);
                    let (hdr_shm, ctrl_page, dispatch) = shm.split_hw_mut();
                    let mut tr = ShmGpuTransport::new(hdr_shm, dispatch);
                    let res = self
                        .driver
                        .submit_transfer_to_host_2d(&mut tr, ctrl_page, res_id, full_w, rect)
                        .and_then(|()| Self::wait_ctrl(&mut self.driver, &mut tr, ctrl_page))
                        .and_then(Self::expect_nodata);
                    match res {
                        Ok(()) => GPU_RPC_OK,
                        Err(e) => map_gpu_err(e),
                    }
                }
            }
            GpuRpcOp::FlushRects => {
                if dirty_count == 0 {
                    GPU_RPC_OK
                } else {
                    let res_id = if hdr.resource_id > 0 {
                        hdr.resource_id
                    } else {
                        self.resource_id
                    };
                    let max_w = self.width;
                    let max_h = self.height;
                    let (hdr_shm, ctrl_page, dispatch) = shm.split_hw_mut();
                    let mut tr = ShmGpuTransport::new(hdr_shm, dispatch);
                    let mut err_code = GPU_RPC_OK;
                    for &raw_r in &dirty_rects[..dirty_count] {
                        let r = if max_w > 0 && max_h > 0 {
                            raw_r.clamp_to(max_w, max_h)
                        } else {
                            raw_r
                        };
                        if r.is_empty() {
                            continue;
                        }
                        let full_w = max_w.max(r.x + r.width);
                        let step = self
                            .driver
                            .submit_transfer_to_host_2d(&mut tr, ctrl_page, res_id, full_w, r)
                            .and_then(|()| Self::wait_ctrl(&mut self.driver, &mut tr, ctrl_page))
                            .and_then(Self::expect_nodata)
                            .and_then(|()| {
                                self.driver
                                    .submit_resource_flush(&mut tr, ctrl_page, res_id, r)
                            })
                            .and_then(|()| Self::wait_ctrl(&mut self.driver, &mut tr, ctrl_page))
                            .and_then(Self::expect_nodata);
                        match step {
                            Ok(()) => batch_flushed += 1,
                            Err(e) => {
                                err_code = map_gpu_err(e);
                                break;
                            }
                        }
                    }
                    err_code
                }
            }
            GpuRpcOp::DebugCrash => unreachable!(),
        };

        self.fill_header(&mut hdr, status, batch_flushed);
        let _ = hdr.write_to_shm(shm.rpc_bytes_mut());
        status
    }
}

liberate_gpu_service_main!(GpudState, GpudState::new());
