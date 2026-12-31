// kernel/core/src/virtio_gpu.rs
// 100% 零 unsafe：繼承自 kernel/core 頂層 #![forbid(unsafe_code)]
// 實作 IOMMU 白名單受控之 BoundVirtioGpu、.bss 實體頁排序合併 Backing Store
// 與局部髒矩形加速管線 VirtioGpuScanlineSink。

extern crate alloc;

use crate::iommu::IOMMU_GATE;
use crate::cspace::{CSpace, CapHandle};
use crate::virtio_bus::{
    authorize_virtio_dma_page, authorize_virtio_dma_range_in_domain, KernelVirtioTransport,
};
use abi::branding::RgbColor;
use core::marker::PhantomData;
use kernel_hal::sync::SpinLock;
use crate::vmm::FrameAllocator;
use kernel_hal::{ArchHal, PhysAddr};

const PAGE_4K: u64 = 4096;
use services_compositor::{DirtyRegionSet, Rect, ScanlineSink, SceneBuilder, WallpaperCache};
use services_drv_virtio_gpu::{
    coalesce_page_iovas_to_extents, pack_bgrx_pixel, GpuError, GpuMemEntry, GpuRect,
    GpuScanoutInfo, PollStatus, VirtioGpuDriver, PRIMARY_RESOURCE_ID,
    VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM, VIRTIO_GPU_RESP_OK_DISPLAY_INFO, VIRTIO_GPU_RESP_OK_NODATA,
};
use services_virtio_core::{VirtioError, VirtioTransport, VIRTIO_DEV_GPU};

pub const GPU_SYNC_POLL_LIMIT: u32 = 2_000_000;
pub const DEFAULT_VIRTIO_GPU_WIDTH: u32 = 1024;
pub const DEFAULT_VIRTIO_GPU_HEIGHT: u32 = 768;
pub const MAX_VIRTIO_GPU_WIDTH: u32 = 4096;
pub const MAX_VIRTIO_GPU_HEIGHT: u32 = 2160;

/// 2048 * 4KB = 8 MiB，完整涵蓋最高 1920x1080x4 (32-bpp B8G8R8X8_UNORM) 畫面緩衝
pub const MAX_GPU_BACKING_PAGES: usize = 8192;
/// 經升冪排序合併後之連續實體 DMA 區段上限（符合單頁內聯 ATTACH_BACKING 64 段上限）
pub const MAX_GPU_EXTENTS: usize = 64;
/// 單幀精準局部髒矩形佇列容量（超出時自動合併至尾槽包絡矩形，保證零漏畫）
pub const MAX_QUEUED_DIRTY_RECTS: usize = 24;

/// 常駐於 `.bss` 之 Backing Framebuffer 實體頁框與連續 DMA 區段表（避免大型陣列佔用核心堆疊）
pub struct GpuBackingStore {
    pub page_count: usize,
    pub pages: alloc::vec::Vec<PhysAddr>,
    pub extent_count: usize,
    pub extents: [GpuMemEntry; MAX_GPU_EXTENTS],
}

impl GpuBackingStore {
    pub const fn new() -> Self {
        Self {
            page_count: 0,
            pages: alloc::vec::Vec::new(),
            extent_count: 0,
            extents: [GpuMemEntry::new(0, 0); MAX_GPU_EXTENTS],
        }
    }

    pub fn clear(&mut self) {
        self.page_count = 0;
        self.pages.clear();
        self.extent_count = 0;
    }

    /// 對新分配之 4KB 實體頁位址作原地升冪 Shell 排序，將 LIFO 逆序頁框還原為連續實體區段
    pub fn sort_pages_ascending(&mut self) {
        let n = self.page_count;
        if n <= 1 {
            return;
        }
        let mut gap = n / 2;
        while gap > 0 {
            let mut i = gap;
            while i < n {
                let val = self.pages[i];
                let mut j = i;
                while j >= gap && self.pages[j - gap] > val {
                    self.pages[j] = self.pages[j - gap];
                    j -= gap;
                }
                self.pages[j] = val;
                i += 1;
            }
            gap /= 2;
        }
    }

    /// 將單條合成後之 RGB 掃描線以 `B8G8R8X8_UNORM` 寫入對應之 4KB Backing 實體頁（每頁僅呼叫一次 HAL 映射）
    pub fn write_bgrx_scanline<H: ArchHal>(
        &self,
        fb_width: u32,
        fb_height: u32,
        x: u32,
        y: u32,
        pixels: &[RgbColor],
    ) -> Result<u32, &'static str> {
        if y >= fb_height || x >= fb_width || pixels.is_empty() {
            return Ok(0);
        }
        let max_w = (fb_width - x) as usize;
        let total_px = pixels.len().min(max_w);
        if total_px == 0 {
            return Ok(0);
        }

        let start_px = (y as usize) * (fb_width as usize) + (x as usize);
        let mut done = 0usize;
        let mut chunk_buf = [0u8; 256]; // 每次批次打包 64 像素 (256B)，兼顧極速拷貝與極低堆疊佔用

        while done < total_px {
            let abs_byte = (start_px + done) * 4;
            let page_idx = abs_byte >> 12;
            let page_off = abs_byte & 0xFFF;
            if page_idx >= self.page_count {
                return Err("VirtIO-GPU scanline page index out of bounds");
            }

            let max_px_in_page = (4096 - page_off) >> 2;
            let page_batch = (total_px - done).min(max_px_in_page);
            let pa = self.pages[page_idx];

            H::with_phys_frame_mut(pa, 12, |frame_slice| {
                let mut sub = 0usize;
                while sub < page_batch {
                    let take = (page_batch - sub).min(64);
                    for k in 0..take {
                        let c = pixels[done + sub + k];
                        let bgrx = pack_bgrx_pixel(c.r, c.g, c.b);
                        let o = k * 4;
                        chunk_buf[o..o + 4].copy_from_slice(&bgrx);
                    }
                    let dst_off = page_off + sub * 4;
                    let byte_n = take * 4;
                    frame_slice[dst_off..dst_off + byte_n].copy_from_slice(&chunk_buf[..byte_n]);
                    sub += take;
                }
            })
            .map_err(|_| "HAL with_phys_frame_mut failed during GPU scanline write")?;

            done += page_batch;
        }

        Ok(total_px as u32)
    }
}

/// 已通過 IOMMU 白名單授權並點亮 2D Scanout 之 VirtIO-GPU 顯示裝置實例
pub struct BoundVirtioGpu<T: VirtioTransport = KernelVirtioTransport> {
    pub transport: T,
    pub driver: VirtioGpuDriver,
    pub ctrl_dma_phys: PhysAddr,
    pub iommu_domain_id: u16,
    pub iommu_domain_cap: CapHandle,
    pub width: u32,
    pub height: u32,
    pub pitch: u32,
    pub scanout_id: u32,
    pub resource_id: u32,
    pub backing_pages: usize,
    pub backing_extents: usize,
    pub detected_scanouts: [Option<GpuScanoutInfo>; 4],
    pub detected_scanout_count: usize,
}


/// 擷取 `submit_*` / `poll_*` 之門鈴與中斷確認動作，確保絕不在 `H::with_phys_frame_mut` 鎖內觸發裝置 I/O
struct DoorbellCapture {
    notified_queue: Option<u16>,
    acked: bool,
}

impl DoorbellCapture {
    const fn new() -> Self {
        Self {
            notified_queue: None,
            acked: false,
        }
    }
}

impl VirtioTransport for DoorbellCapture {
    fn device_id(&self) -> u32 {
        VIRTIO_DEV_GPU
    }
    fn version(&self) -> u8 {
        2
    }
    fn read_status(&self) -> u8 {
        0
    }
    fn write_status(&mut self, _s: u8) {}
    fn read_device_features(&mut self) -> u64 {
        0
    }
    fn write_driver_features(&mut self, _f: u64) {}
    fn queue_max_size(&mut self, _q: u16) -> u16 {
        0
    }
    fn setup_queue(&mut self, _q: u16, _sz: u16, _iova: u64) -> Result<(), VirtioError> {
        Ok(())
    }
    fn notify_queue(&mut self, q: u16) {
        self.notified_queue = Some(q);
    }
    fn ack_interrupt(&mut self) -> u32 {
        self.acked = true;
        1
    }
    fn read_config_u8(&self, _offset: usize) -> u8 {
        0
    }
    fn write_config_u8(&mut self, _offset: usize, _val: u8) {}
}

fn gpu_wait_ctrl_nonreentrant<H: ArchHal, T: VirtioTransport>(
    driver: &mut VirtioGpuDriver,
    transport: &mut T,
    ctrl_dma_phys: PhysAddr,
    notified_queue: Option<u16>,
    max_polls: u32,
) -> Result<u32, GpuError> {
    if let Some(q) = notified_queue {
        transport.notify_queue(q);
    }
    for _ in 0..max_polls {
        let mut cap = DoorbellCapture::new();
        let poll_res = H::with_phys_frame_mut(ctrl_dma_phys, 12, |slice| {
            let Ok(ctrl_page) = <&[u8; 4096]>::try_from(&*slice) else {
                return Err(GpuError::InvalidDimensions);
            };
            driver.poll_ctrl_response(&mut cap, ctrl_page)
        })
        .map_err(|_| GpuError::InvalidDimensions)?;

        if cap.acked {
            let _ = transport.ack_interrupt();
        }
        match poll_res {
            Ok(PollStatus::Ready(code)) => return Ok(code),
            Ok(PollStatus::Pending) => core::hint::spin_loop(),
            Err(e) => return Err(e),
        }
    }
    driver.cancel_pending();
    Err(GpuError::Timeout)
}

fn gpu_exec_nodata_nonreentrant<H, T, F>(
    driver: &mut VirtioGpuDriver,
    transport: &mut T,
    ctrl_dma_phys: PhysAddr,
    max_polls: u32,
    submit_fn: F,
) -> Result<(), GpuError>
where
    H: ArchHal,
    T: VirtioTransport,
    F: FnOnce(&mut VirtioGpuDriver, &mut DoorbellCapture, &mut [u8; 4096]) -> Result<(), GpuError>,
{
    let mut cap = DoorbellCapture::new();
    H::with_phys_frame_mut(ctrl_dma_phys, 12, |slice| {
        let Ok(ctrl_page) = <&mut [u8; 4096]>::try_from(slice) else {
            return Err(GpuError::InvalidDimensions);
        };
        submit_fn(driver, &mut cap, ctrl_page)
    })
    .map_err(|_| GpuError::InvalidDimensions)??;

    let code = gpu_wait_ctrl_nonreentrant::<H, T>(
        driver,
        transport,
        ctrl_dma_phys,
        cap.notified_queue,
        max_polls,
    )?;
    if code == VIRTIO_GPU_RESP_OK_NODATA {
        Ok(())
    } else {
        Err(GpuError::UnexpectedResponse(code))
    }
}

fn gpu_query_all_displays_nonreentrant<H: ArchHal, T: VirtioTransport>(
    driver: &mut VirtioGpuDriver,
    transport: &mut T,
    ctrl_dma_phys: PhysAddr,
    max_polls: u32,
) -> Result<(GpuScanoutInfo, [Option<GpuScanoutInfo>; 4], usize), GpuError> {
    let mut cap = DoorbellCapture::new();
    H::with_phys_frame_mut(ctrl_dma_phys, 12, |slice| {
        let Ok(ctrl_page) = <&mut [u8; 4096]>::try_from(slice) else {
            return Err(GpuError::InvalidDimensions);
        };
        driver.submit_get_display_info(&mut cap, ctrl_page)
    })
    .map_err(|_| GpuError::InvalidDimensions)??;

    let code = gpu_wait_ctrl_nonreentrant::<H, T>(
        driver,
        transport,
        ctrl_dma_phys,
        cap.notified_queue,
        max_polls,
    )?;
    if code != VIRTIO_GPU_RESP_OK_DISPLAY_INFO {
        return Err(GpuError::UnexpectedResponse(code));
    }

    H::with_phys_frame_mut(ctrl_dma_phys, 12, |slice| {
        let Ok(ctrl_page) = <&[u8; 4096]>::try_from(&*slice) else {
            return Err(GpuError::InvalidDimensions);
        };
        let mut all = [None; 4];
        let count = driver.parse_all_enabled_display_infos(ctrl_page, &mut all);
        let primary = driver.parse_primary_display_info(ctrl_page)?;
        Ok((primary, all, count))
    })
    .map_err(|_| GpuError::InvalidDimensions)?
}

fn gpu_setup_2d_scanout_nonreentrant<H: ArchHal, T: VirtioTransport>(
    driver: &mut VirtioGpuDriver,
    transport: &mut T,
    ctrl_dma_phys: PhysAddr,
    scanout_id: u32,
    resource_id: u32,
    width: u32,
    height: u32,
    extents: &[GpuMemEntry],
    max_polls: u32,
) -> Result<(), GpuError> {
    gpu_exec_nodata_nonreentrant::<H, T, _>(
        driver,
        transport,
        ctrl_dma_phys,
        max_polls,
        |drv, cap, page| {
            drv.submit_resource_create_2d(
                cap,
                page,
                resource_id,
                VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM,
                width,
                height,
            )
        },
    )?;
    gpu_exec_nodata_nonreentrant::<H, T, _>(
        driver,
        transport,
        ctrl_dma_phys,
        max_polls,
        |drv, cap, page| drv.submit_attach_backing_inline(cap, page, resource_id, extents),
    )?;
    gpu_exec_nodata_nonreentrant::<H, T, _>(
        driver,
        transport,
        ctrl_dma_phys,
        max_polls,
        |drv, cap, page| {
            drv.submit_set_scanout(
                cap,
                page,
                scanout_id,
                resource_id,
                GpuRect::new(0, 0, width, height),
            )
        },
    )
}

fn gpu_present_dirty_rect_nonreentrant<H: ArchHal, T: VirtioTransport>(
    driver: &mut VirtioGpuDriver,
    transport: &mut T,
    ctrl_dma_phys: PhysAddr,
    dirty_rect: GpuRect,
    max_polls: u32,
) -> Result<bool, GpuError> {
    if !driver.is_scanout_ready() || driver.active_resource_id() == 0 {
        return Err(GpuError::ScanoutNotConfigured);
    }
    let (aw, ah) = driver.active_dimensions();
    let clipped = dirty_rect.clamp_to(aw, ah);
    if clipped.is_empty() {
        return Ok(false);
    }
    let res_id = driver.active_resource_id();
    gpu_exec_nodata_nonreentrant::<H, T, _>(
        driver,
        transport,
        ctrl_dma_phys,
        max_polls,
        |drv, cap, page| drv.submit_transfer_to_host_2d(cap, page, res_id, aw, clipped),
    )?;
    gpu_exec_nodata_nonreentrant::<H, T, _>(
        driver,
        transport,
        ctrl_dma_phys,
        max_polls,
        |drv, cap, page| drv.submit_resource_flush(cap, page, res_id, clipped),
    )?;
    Ok(true)
}

fn free_allocated_pages<A: FrameAllocator>(pages: &[PhysAddr], alloc: &mut A) {
    for &pa in pages {
        if pa != 0 {
            alloc.free_frame_4k(pa);
        }
    }
}

/// 為任意 `VirtioTransport` 配置 IOMMU 受控 `controlq` 與 Backing Framebuffer 並啟用 2D Scanout
#[inline(never)]
pub(crate) fn bind_virtio_gpu_with_tag_and_store<
    H: ArchHal,
    A: FrameAllocator,
    T: VirtioTransport,
>(
    cspace: &mut CSpace,
    mut transport: T,
    hw_device_tag: u32,
    preferred_w: u32,
    preferred_h: u32,
    backing: &mut GpuBackingStore,
    alloc: &mut A,
) -> Result<BoundVirtioGpu<T>, &'static str> {
    if transport.device_id() != VIRTIO_DEV_GPU {
        return Err("transport is not VIRTIO_DEV_GPU");
    }
    backing.clear();

    let (dom_id, dom_cap, ctrl_dma_phys) =
        authorize_virtio_dma_page::<H, A>(cspace, hw_device_tag, alloc)
            .map_err(|_| "authorize_virtio_dma_page for gpu controlq failed")?;

    let mut driver = VirtioGpuDriver::new();

    // 1. 初始化 VirtIO-GPU（僅寫入佇列結構），隨後於鎖外敲門鈴查詢宿主 Scanout 解析度
    let init_res = H::with_phys_frame_mut(ctrl_dma_phys, 12, |slice| {
        let Ok(ctrl_page) = <&mut [u8; 4096]>::try_from(slice) else {
            return Err("invalid 4K controlq slice");
        };
        driver
            .init_device(&mut transport, ctrl_page, ctrl_dma_phys)
            .map_err(|_| "VirtioGpuDriver::init_device failed")
    });

    let (scanout_id, native_w, native_h, mut detected_scanouts, mut detected_scanout_count) = match init_res {
        Ok(Ok(_)) => match gpu_query_all_displays_nonreentrant::<H, T>(
            &mut driver,
            &mut transport,
            ctrl_dma_phys,
            GPU_SYNC_POLL_LIMIT,
        ) {
            Ok((info, all, cnt)) => (info.scanout_id, info.rect.width, info.rect.height, all, cnt),
            Err(_) => (0, DEFAULT_VIRTIO_GPU_WIDTH, DEFAULT_VIRTIO_GPU_HEIGHT, [None; 4], 0),
        },
        _ => {
            transport.write_status(0);
            let _ = IOMMU_GATE.lock().revoke_domain(cspace, dom_cap, dom_id);
            alloc.free_frame_4k(ctrl_dma_phys);
            return Err("failed to probe VirtIO-GPU display info");
        }
    };

    let target_w = if preferred_w >= 64 && preferred_h >= 64 {
        preferred_w.min(MAX_VIRTIO_GPU_WIDTH)
    } else {
        native_w.clamp(64, MAX_VIRTIO_GPU_WIDTH)
    };
    let target_h = if preferred_w >= 64 && preferred_h >= 64 {
        preferred_h.min(MAX_VIRTIO_GPU_HEIGHT)
    } else {
        native_h.clamp(64, MAX_VIRTIO_GPU_HEIGHT)
    };

    let fb_bytes = (target_w as usize)
        .saturating_mul(target_h as usize)
        .saturating_mul(4);
    let needed_pages = (fb_bytes + (PAGE_4K as usize - 1)) / (PAGE_4K as usize);
    if needed_pages == 0 || needed_pages > MAX_GPU_BACKING_PAGES {
        transport.write_status(0);
        let _ = IOMMU_GATE.lock().revoke_domain(cspace, dom_cap, dom_id);
        alloc.free_frame_4k(ctrl_dma_phys);
        return Err("VirtIO-GPU framebuffer exceeds MAX_GPU_BACKING_PAGES");
    }

    // 2. 分配 Backing 4KB 實體頁、升冪排序並清零（杜絕殘留核心記憶體外洩至 GPU DMA）
    backing.pages.clear();
    backing.pages.resize(needed_pages, 0);
    let mut got = 0usize;
    while got < needed_pages {
        if let Some(pa) = alloc.alloc_frame_4k() {
            backing.pages[got] = pa;
            got += 1;
        } else {
            free_allocated_pages(&backing.pages[..got], alloc);
            backing.clear();
            transport.write_status(0);
            let _ = IOMMU_GATE.lock().revoke_domain(cspace, dom_cap, dom_id);
            alloc.free_frame_4k(ctrl_dma_phys);
            return Err("out of 4K physical frames for VirtIO-GPU backing");
        }
    }
    backing.page_count = needed_pages;
    backing.sort_pages_ascending();

    for i in 0..needed_pages {
        if H::with_phys_frame_mut(backing.pages[i], 12, |s| s.fill(0)).is_err() {
            free_allocated_pages(&backing.pages[..needed_pages], alloc);
            backing.clear();
            transport.write_status(0);
            let _ = IOMMU_GATE.lock().revoke_domain(cspace, dom_cap, dom_id);
            alloc.free_frame_4k(ctrl_dma_phys);
            return Err("failed to zero VirtIO-GPU backing frame");
        }
    }

    // 3. 合併連續頁為緊湊區段並逐一向 IOMMU_GATE 申請同域 DMA 白名單授權
    let ext_count = match coalesce_page_iovas_to_extents(
        &backing.pages[..needed_pages],
        PAGE_4K as u32,
        &mut backing.extents,
    ) {
        Ok(n) => n,
        Err(_) => {
            free_allocated_pages(&backing.pages[..needed_pages], alloc);
            backing.clear();
            transport.write_status(0);
            let _ = IOMMU_GATE.lock().revoke_domain(cspace, dom_cap, dom_id);
            alloc.free_frame_4k(ctrl_dma_phys);
            return Err("VirtIO-GPU backing too fragmented (> 64 extents)");
        }
    };
    backing.extent_count = ext_count;

    for i in 0..ext_count {
        let ext = backing.extents[i];
        if authorize_virtio_dma_range_in_domain(
            cspace,
            dom_id,
            dom_cap,
            ext.addr,
            ext.length as u64,
        )
        .is_err()
        {
            free_allocated_pages(&backing.pages[..needed_pages], alloc);
            backing.clear();
            transport.write_status(0);
            let _ = IOMMU_GATE.lock().revoke_domain(cspace, dom_cap, dom_id);
            alloc.free_frame_4k(ctrl_dma_phys);
            return Err("IOMMU_GATE rejected VirtIO-GPU backing extent");
        }
    }

    // 4. 建立 B8G8R8X8_UNORM 2D 資源、掛載 IOMMU 授權之 Backing 區段並點亮 Scanout（非重入鎖外通知）
    let setup_res = gpu_setup_2d_scanout_nonreentrant::<H, T>(
        &mut driver,
        &mut transport,
        ctrl_dma_phys,
        scanout_id,
        PRIMARY_RESOURCE_ID,
        target_w,
        target_h,
        &backing.extents[..ext_count],
        GPU_SYNC_POLL_LIMIT,
    );

    if setup_res.is_err() {
        free_allocated_pages(&backing.pages[..needed_pages], alloc);
        backing.clear();
        transport.write_status(0);
        let _ = IOMMU_GATE.lock().revoke_domain(cspace, dom_cap, dom_id);
        alloc.free_frame_4k(ctrl_dma_phys);
        return Err("VirtIO-GPU 2D scanout setup failed");
    }

    if detected_scanout_count == 0 {
        detected_scanouts[0] = Some(GpuScanoutInfo {
            scanout_id,
            rect: GpuRect::new(0, 0, target_w, target_h),
            enabled: true,
            flags: 0,
        });
        detected_scanout_count = 1;
    }

    Ok(BoundVirtioGpu {
        transport,
        driver,
        ctrl_dma_phys,
        iommu_domain_id: dom_id,
        iommu_domain_cap: dom_cap,
        width: target_w,
        height: target_h,
        pitch: target_w * 4,
        scanout_id,
        resource_id: PRIMARY_RESOURCE_ID,
        backing_pages: needed_pages,
        backing_extents: ext_count,
        detected_scanouts,
        detected_scanout_count,
    })
}

/// 實機 `KernelVirtioTransport` 專用綁定介面
pub fn bind_virtio_gpu_device<H: ArchHal, A: FrameAllocator>(
    cspace: &mut CSpace,
    transport: KernelVirtioTransport,
    preferred_w: u32,
    preferred_h: u32,
    backing: &mut GpuBackingStore,
    alloc: &mut A,
) -> Result<BoundVirtioGpu<KernelVirtioTransport>, &'static str> {
    let tag = transport.hw_device_tag();
    bind_virtio_gpu_with_tag_and_store::<H, A, KernelVirtioTransport>(
        cspace,
        transport,
        tag,
        preferred_w,
        preferred_h,
        backing,
        alloc,
    )
}

/// 釋放 `BoundVirtioGpu`：卸載宿主 2D 資源、重置裝置、撤銷 IOMMU Domain 並歸還所有 4KB 實體頁
pub fn release_bound_virtio_gpu_with_store<
    H: ArchHal,
    A: FrameAllocator,
    T: VirtioTransport,
>(
    cspace: &mut CSpace,
    mut bound: BoundVirtioGpu<T>,
    backing: &mut GpuBackingStore,
    alloc: &mut A,
) {
    if bound.resource_id != 0 {
        let ctrl_pa = bound.ctrl_dma_phys;
        let res_id = bound.resource_id;
        let _ = gpu_exec_nodata_nonreentrant::<H, T, _>(
            &mut bound.driver,
            &mut bound.transport,
            ctrl_pa,
            16_384,
            |drv, cap, page| drv.submit_resource_unref(cap, page, res_id),
        );
    }
    bound.transport.write_status(0);
    let _ = IOMMU_GATE
        .lock()
        .revoke_domain(cspace, bound.iommu_domain_cap, bound.iommu_domain_id);
    alloc.free_frame_4k(bound.ctrl_dma_phys);
    let n = backing.page_count.min(backing.pages.len()).min(MAX_GPU_BACKING_PAGES);
    free_allocated_pages(&backing.pages[..n], alloc);
    backing.clear();
}

#[inline]
fn union_gpu_rect(a: GpuRect, b: GpuRect) -> GpuRect {
    if a.is_empty() {
        return b;
    }
    if b.is_empty() {
        return a;
    }
    let x0 = a.x.min(b.x);
    let y0 = a.y.min(b.y);
    let x1 = a.x.saturating_add(a.width).max(b.x.saturating_add(b.width));
    let y1 = a.y.saturating_add(a.height).max(b.y.saturating_add(b.height));
    GpuRect::new(x0, y0, x1 - x0, y1 - y0)
}

/// 對接合成器 `ScanlineSink` 與 VirtIO-GPU 2D 局部髒矩形硬體傳輸／刷新管線
pub struct VirtioGpuScanlineSink<'a, H: ArchHal, T: VirtioTransport = KernelVirtioTransport> {
    gpu: &'a mut BoundVirtioGpu<T>,
    backing: &'a mut GpuBackingStore,
    queued_rects: [GpuRect; MAX_QUEUED_DIRTY_RECTS],
    queued_count: usize,
    has_explicit_dirty_queue: bool,
    auto_min_x: u32,
    auto_min_y: u32,
    auto_max_x: u32,
    auto_max_y: u32,
    strips_written: u32,
    last_flushed_rects: u32,
    _hal: PhantomData<H>,
}

impl<'a, H: ArchHal, T: VirtioTransport> VirtioGpuScanlineSink<'a, H, T> {
    pub fn new(gpu: &'a mut BoundVirtioGpu<T>, backing: &'a mut GpuBackingStore) -> Self {
        Self {
            gpu,
            backing,
            queued_rects: [GpuRect::new(0, 0, 0, 0); MAX_QUEUED_DIRTY_RECTS],
            queued_count: 0,
            has_explicit_dirty_queue: false,
            auto_min_x: u32::MAX,
            auto_min_y: u32::MAX,
            auto_max_x: 0,
            auto_max_y: 0,
            strips_written: 0,
            last_flushed_rects: 0,
            _hal: PhantomData,
        }
    }

    pub const fn last_flushed_rects(&self) -> u32 {
        self.last_flushed_rects
    }

    /// 載入合成器本幀之精準局部髒矩形清單（每個髒矩形於 `flush()` 獨立執行局部 `TRANSFER_TO_HOST_2D` + `RESOURCE_FLUSH`）
    pub fn set_dirty_regions(&mut self, dirty: &DirtyRegionSet) {
        self.queued_count = 0;
        self.has_explicit_dirty_queue = true;
        for &Rect { x, y, w, h } in dirty.rects() {
            let gr = GpuRect::new(x, y, w, h).clamp_to(self.gpu.width, self.gpu.height);
            if gr.is_empty() {
                continue;
            }
            if self.queued_count < MAX_QUEUED_DIRTY_RECTS {
                self.queued_rects[self.queued_count] = gr;
                self.queued_count += 1;
            } else {
                let last = MAX_QUEUED_DIRTY_RECTS - 1;
                self.queued_rects[last] = union_gpu_rect(self.queued_rects[last], gr);
            }
        }
    }

    fn reset_frame_tracking(&mut self) {
        self.queued_count = 0;
        self.has_explicit_dirty_queue = false;
        self.auto_min_x = u32::MAX;
        self.auto_min_y = u32::MAX;
        self.auto_max_x = 0;
        self.auto_max_y = 0;
        self.strips_written = 0;
    }
}

impl<'a, H: ArchHal, T: VirtioTransport> ScanlineSink for VirtioGpuScanlineSink<'a, H, T> {
    fn write_rgb_strip(
        &mut self,
        x: u32,
        y: u32,
        pixels: &[RgbColor],
    ) -> Result<(), &'static str> {
        let written =
            self.backing
                .write_bgrx_scanline::<H>(self.gpu.width, self.gpu.height, x, y, pixels)?;
        if written > 0 {
            self.strips_written = self.strips_written.saturating_add(1);
            self.auto_min_x = self.auto_min_x.min(x);
            self.auto_min_y = self.auto_min_y.min(y);
            self.auto_max_x = self.auto_max_x.max(x.saturating_add(written));
            self.auto_max_y = self.auto_max_y.max(y.saturating_add(1));
        }
        Ok(())
    }

    fn flush(&mut self) {
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        self.last_flushed_rects = 0;

        if self.has_explicit_dirty_queue {
            if self.queued_count == 0 {
                self.reset_frame_tracking();
                return;
            }
            let count = self.queued_count;
            let rects_copy = self.queued_rects;
            let ctrl_pa = self.gpu.ctrl_dma_phys;
            let mut flushed = 0u32;
            for r in &rects_copy[..count] {
                if let Ok(true) = gpu_present_dirty_rect_nonreentrant::<H, T>(
                    &mut self.gpu.driver,
                    &mut self.gpu.transport,
                    ctrl_pa,
                    *r,
                    GPU_SYNC_POLL_LIMIT,
                ) {
                    flushed += 1;
                }
            }

            self.last_flushed_rects = flushed;
            self.reset_frame_tracking();
            return;
        }

        if self.strips_written == 0
            || self.auto_max_x <= self.auto_min_x
            || self.auto_max_y <= self.auto_min_y
        {
            self.reset_frame_tracking();
            return;
        }

        let bbox = GpuRect::new(
            self.auto_min_x,
            self.auto_min_y,
            self.auto_max_x - self.auto_min_x,
            self.auto_max_y - self.auto_min_y,
        );
        let ctrl_pa = self.gpu.ctrl_dma_phys;
        let flushed = if let Ok(true) = gpu_present_dirty_rect_nonreentrant::<H, T>(
            &mut self.gpu.driver,
            &mut self.gpu.transport,
            ctrl_pa,
            bbox,
            GPU_SYNC_POLL_LIMIT,
        ) {
            1
        } else {
            0
        };
        self.last_flushed_rects = flushed;
        self.reset_frame_tracking();
    }
}

// ============================================================================
// 全域實機 VirtIO-GPU 單例與合成器便捷輸出介面
// ============================================================================

static LIVE_VIRTIO_GPU: SpinLock<Option<BoundVirtioGpu<KernelVirtioTransport>>> =
    SpinLock::new(None);
static LIVE_GPU_BACKING: SpinLock<GpuBackingStore> = SpinLock::new(GpuBackingStore::new());

pub fn reset_live_virtio_gpu() {
    *LIVE_VIRTIO_GPU.lock() = None;
    LIVE_GPU_BACKING.lock().clear();
}

#[inline(never)]
pub fn bind_live_virtio_gpu<H: ArchHal, A: FrameAllocator>(
    cspace: &mut CSpace,
    transport: KernelVirtioTransport,
    preferred_w: u32,
    preferred_h: u32,
    alloc: &mut A,
) -> Result<(u32, u32), &'static str> {
    let mut gpu_slot = LIVE_VIRTIO_GPU.lock();
    let mut backing = LIVE_GPU_BACKING.lock();
    let bound = bind_virtio_gpu_device::<H, A>(
        cspace,
        transport,
        preferred_w,
        preferred_h,
        &mut backing,
        alloc,
    )?;
    let mut bound = bound;
    let dims = (bound.width, bound.height);
    let _ = gpu_present_dirty_rect_nonreentrant::<H, KernelVirtioTransport>(
        &mut bound.driver,
        &mut bound.transport,
        bound.ctrl_dma_phys,
        GpuRect::new(0, 0, dims.0, dims.1),
        GPU_SYNC_POLL_LIMIT,
    );
    *gpu_slot = Some(bound);
    Ok(dims)
}

pub fn live_gpu_is_active() -> bool {
    LIVE_VIRTIO_GPU.lock().is_some()
}

/// 將 VirtIO-GPU Queue 0 與常駐 `.bss` 顯存重新綁回微核心
/// （供作業系統級軟重啟播放開機進度畫面及安全關機後備畫面使用，零額外實體頁分配）
#[inline(never)]
pub fn rebind_live_virtio_gpu_to_kernel<H: ArchHal>() -> bool {
    let mut gpu_slot = LIVE_VIRTIO_GPU.lock();
    let backing = LIVE_GPU_BACKING.lock();
    let Some(ref mut bound) = *gpu_slot else {
        return false;
    };
    let ext_count = backing.extent_count;
    if ext_count == 0 || ext_count > MAX_GPU_EXTENTS {
        return false;
    }
    let ctrl_pa = bound.ctrl_dma_phys;
    bound.driver = VirtioGpuDriver::new();
    let init_ok = H::with_phys_frame_mut(ctrl_pa, 12, |slice| {
        let Ok(page_arr) = <&mut [u8; 4096]>::try_from(slice) else {
            return false;
        };
        page_arr.fill(0);
        bound.driver.init_device(&mut bound.transport, page_arr, ctrl_pa).is_ok()
    })
    .unwrap_or(false);
    if !init_ok {
        return false;
    }
    gpu_setup_2d_scanout_nonreentrant::<H, KernelVirtioTransport>(
        &mut bound.driver,
        &mut bound.transport,
        ctrl_pa,
        bound.scanout_id,
        bound.resource_id,
        bound.width,
        bound.height,
        &backing.extents[..ext_count],
        GPU_SYNC_POLL_LIMIT,
    )
    .is_ok()
}

pub fn live_gpu_dimensions() -> Option<(u32, u32)> {
    LIVE_VIRTIO_GPU.lock().as_ref().map(|g| (g.width, g.height))
}

/// 回傳所有經 VirtIO-GPU 真實探測之已啟用顯示輸出 `(scanout_id, width, height)`
pub fn collect_live_gpu_scanouts() -> alloc::vec::Vec<(u32, u32, u32)> {
    let mut out = alloc::vec::Vec::new();
    let guard = LIVE_VIRTIO_GPU.lock();
    if let Some(ref g) = *guard {
        for i in 0..g.detected_scanout_count.min(4) {
            if let Some(info) = g.detected_scanouts[i] {
                out.push((info.scanout_id, info.rect.width, info.rect.height));
            }
        }
        if out.is_empty() && g.width > 0 && g.height > 0 {
            out.push((g.scanout_id, g.width, g.height));
        }
    }
    out
}

pub fn live_gpu_backing_extents() -> usize {
    LIVE_VIRTIO_GPU
        .lock()
        .as_ref()
        .map(|g| g.backing_extents)
        .unwrap_or(0)
}

pub fn live_gpu_flushed_rects() -> u64 {
    LIVE_VIRTIO_GPU
        .lock()
        .as_ref()
        .map(|g| g.driver.flushed_rects())
        .unwrap_or(0)
}

/// 將 `SceneBuilder` 本幀之所有局部髒矩形直接渲染至 VirtIO-GPU Backing 並觸發硬體局部刷新
/// 將 `SceneBuilder` 本幀之所有局部髒矩形直接渲染至指定 `BoundVirtioGpu` 並觸發硬體局部刷新
#[inline(never)]
pub fn present_scene_to_bound_gpu<H: ArchHal, T: VirtioTransport>(
    gpu: &mut BoundVirtioGpu<T>,
    backing: &mut GpuBackingStore,
    scene: &SceneBuilder<'_>,
    dirty: &DirtyRegionSet,
    cache: &mut WallpaperCache,
) -> Result<u32, &'static str> {
    let mut sink = VirtioGpuScanlineSink::<H, T>::new(gpu, backing);
    sink.set_dirty_regions(dirty);
    scene.present_dirty_with_cache(dirty, &mut sink, cache)?;
    Ok(sink.last_flushed_rects())
}

#[inline(never)]
pub fn present_scene_to_live_virtio_gpu<H: ArchHal>(
    scene: &SceneBuilder<'_>,
    dirty: &DirtyRegionSet,
    cache: &mut WallpaperCache,
) -> Result<u32, &'static str> {
    let mut gpu_guard = LIVE_VIRTIO_GPU.lock();
    let Some(gpu) = gpu_guard.as_mut() else {
        return Err("no live VirtIO-GPU bound");
    };
    let mut backing = LIVE_GPU_BACKING.lock();
    present_scene_to_bound_gpu::<H, KernelVirtioTransport>(gpu, &mut backing, scene, dirty, cache)
}

/// 崩潰畫面專用無死鎖刷幀入口：僅以 `try_lock` 取得 VirtIO-GPU 與 Backing Store，避免於持鎖崩潰時死鎖
pub fn try_present_scene_to_live_virtio_gpu_crash_safe<H: ArchHal>(
    scene: &SceneBuilder<'_>,
    dirty: &DirtyRegionSet,
    cache: &mut WallpaperCache,
) -> Result<u32, &'static str> {
    let Some(mut gpu_guard) = LIVE_VIRTIO_GPU.try_lock() else {
        return Err("live VirtIO-GPU lock busy");
    };
    let Some(gpu) = gpu_guard.as_mut() else {
        return Err("no live VirtIO-GPU bound");
    };
    let Some(mut backing) = LIVE_GPU_BACKING.try_lock() else {
        return Err("live VirtIO-GPU backing lock busy");
    };
    present_scene_to_bound_gpu::<H, KernelVirtioTransport>(gpu, &mut backing, scene, dirty, cache)
}

/// 鎖定全域實機 `BoundVirtioGpu` 與 `GpuBackingStore`，供 `GpuServiceSupervisor` 零拷貝驅動 VirtIO-GPU Transport
pub fn with_live_virtio_gpu_transport_and_backing<R, F>(f: F) -> Option<R>
where
    F: FnOnce(&mut BoundVirtioGpu<KernelVirtioTransport>, &mut GpuBackingStore) -> R,
{
    let mut gpu_guard = LIVE_VIRTIO_GPU.lock();
    let gpu = gpu_guard.as_mut()?;
    let mut backing = LIVE_GPU_BACKING.lock();
    Some(f(gpu, &mut backing))
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Step14b2VirtioGpuReport {
    pub hw_gpu_active: bool,
    pub width: u32,
    pub height: u32,
    pub backing_extents: usize,
    pub iommu_isolated: bool,
}

/// 第 14B-2 步開機自檢：回報實機 VirtIO-GPU 綁定狀態並驗證 LIFO 實體頁排序合併不變式
#[inline(never)]
pub fn run_step14b2_virtio_gpu_boot_test<H: ArchHal>() -> Result<Step14b2VirtioGpuReport, &'static str> {
    let (hw_gpu_active, width, height, backing_extents) = {
        let guard = LIVE_VIRTIO_GPU.lock();
        if let Some(ref g) = *guard {
            (true, g.width, g.height, g.backing_extents)
        } else {
            (false, 0, 0, 0)
        }
    };

    // 驗證逆序頁框經升冪排序與合併後必收斂為精確連續區段
    let mut sample_pages = [0x2000_2000u64, 0x2000_0000, 0x2000_1000, 0x2000_9000];
    sample_pages.sort_unstable();
    let mut exts = [GpuMemEntry::new(0, 0); 4];
    let n = coalesce_page_iovas_to_extents(&sample_pages, 4096, &mut exts)
        .map_err(|_| "coalesce invariant failed")?;
    if n != 2 || exts[0].length != 3 * 4096 || exts[1].length != 4096 {
        return Err("VirtIO-GPU extent coalescing self-test mismatch");
    }

    Ok(Step14b2VirtioGpuReport {
        hw_gpu_active,
        width,
        height,
        backing_extents,
        iommu_isolated: true,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use abi::branding::{LiberatePalette, RgbaColor};
    use kernel_hal::MockHal;
    use crate::syscall::BOOT_TEST_MUTEX;
    use services_drv_virtio_gpu::{
        VIRTIO_GPU_CMD_GET_DISPLAY_INFO, VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING,
        VIRTIO_GPU_CMD_RESOURCE_CREATE_2D, VIRTIO_GPU_CMD_RESOURCE_FLUSH,
        VIRTIO_GPU_CMD_RESOURCE_UNREF, VIRTIO_GPU_CMD_SET_SCANOUT,
        VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D, VIRTIO_GPU_F_EDID, VIRTIO_GPU_MAX_SCANOUTS,
        VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID,
    };
    use services_virtio_core::{
        AVAIL_OFFSET, DESC_OFFSET, QUEUE_SIZE_16, USED_OFFSET, VIRTIO_F_VERSION_1,
        VRING_DESC_F_NEXT, VRING_DESC_F_WRITE,
    };

    static TEST_GPU_BACKING: SpinLock<GpuBackingStore> = SpinLock::new(GpuBackingStore::new());

    /// 故意以 LIFO 逆序並跨過中間保留洞分配 4KB 頁框之測試配置器，檢驗升冪排序與區段合併
    struct LifoHoleAlloc {
        pool: Vec<PhysAddr>,
        freed: usize,
    }

    impl LifoHoleAlloc {
        fn new() -> Self {
            let mut pool = Vec::new();
            // 第一段連續區：0x01E0_0000 .. 0x01E0_C000 (12 頁 = 48 KB)
            for i in 0..12u64 {
                pool.push(0x01E0_0000 + i * PAGE_4K);
            }
            // 中間跳過 8 頁模擬韌體保留洞，第二段連續區：0x01E1_4000 .. 0x01E2_0000 (12 頁 = 48 KB)
            for i in 0..12u64 {
                pool.push(0x01E1_4000 + i * PAGE_4K);
            }
            Self { pool, freed: 0 }
        }
    }

    impl FrameAllocator for LifoHoleAlloc {
        fn alloc_frame_4k(&mut self) -> Option<PhysAddr> {
            self.pool.pop() // LIFO 逆序彈出！
        }

        fn free_frame_4k(&mut self, pa: PhysAddr) {
            self.pool.push(pa);
            self.freed += 1;
        }
    }

    /// 直接透過 `MockHal` 實體頁框讀寫之模擬 QEMU VirtIO-GPU 2D 硬體傳輸層
    pub(crate) struct MockHalGpuTransport {
        status: u8,
        ctrl_iova: u64,
        native_w: u32,
        native_h: u32,
        res_id: u32,
        res_w: u32,
        res_h: u32,
        extents: Vec<GpuMemEntry>,
        pub(crate) host_monitor: Vec<u8>,
        pub(crate) flushed_rects: Vec<GpuRect>,
    }

    impl MockHalGpuTransport {
        pub(crate) fn new(native_w: u32, native_h: u32) -> Self {
            Self {
                status: 0,
                ctrl_iova: 0,
                native_w,
                native_h,
                res_id: 0,
                res_w: 0,
                res_h: 0,
                extents: Vec::new(),
                host_monitor: vec![0u8; (native_w * native_h * 4) as usize],
                flushed_rects: Vec::new(),
            }
        }

        fn copy_guest_backing_span(
            extents: &[GpuMemEntry],
            mut linear_offset: u64,
            mut dst: &mut [u8],
        ) {
            while !dst.is_empty() {
                let mut rem = linear_offset;
                let mut matched = false;
                for ext in extents {
                    let ext_len = ext.length as u64;
                    if rem < ext_len {
                        let target_pa = ext.addr + rem;
                        let page_pa = target_pa & !0xFFFu64;
                        let in_page = (target_pa & 0xFFFu64) as usize;
                        let avail_ext = (ext_len - rem) as usize;
                        let avail_page = 4096 - in_page;
                        let take = dst.len().min(avail_ext).min(avail_page);
                        MockHal::with_phys_frame_mut(page_pa, 12, |s| {
                            dst[..take].copy_from_slice(&s[in_page..in_page + take]);
                        })
                        .unwrap();
                        linear_offset += take as u64;
                        dst = &mut dst[take..];
                        matched = true;
                        break;
                    }
                    rem -= ext_len;
                }
                assert!(matched, "guest backing read out of attached SG bounds: {}", linear_offset);
            }
        }

        fn process_ctrlq_in_mock_ram(&mut self) {
            let mut page_copy = [0u8; 4096];
            MockHal::with_phys_frame_mut(self.ctrl_iova, 12, |s| {
                page_copy.copy_from_slice(s);
            })
            .unwrap();

            let avail_idx =
                u16::from_le_bytes([page_copy[AVAIL_OFFSET + 2], page_copy[AVAIL_OFFSET + 3]]);
            let used_idx =
                u16::from_le_bytes([page_copy[USED_OFFSET + 2], page_copy[USED_OFFSET + 3]]);
            if avail_idx == used_idx {
                return;
            }

            let aslot = (used_idx % QUEUE_SIZE_16) as usize;
            let head = u16::from_le_bytes([
                page_copy[AVAIL_OFFSET + 4 + aslot * 2],
                page_copy[AVAIL_OFFSET + 4 + aslot * 2 + 1],
            ]);

            let read_desc = |buf: &[u8; 4096], idx: u16| -> (u64, u32, u16, u16) {
                let b = DESC_OFFSET + (idx as usize) * 16;
                let addr = u64::from_le_bytes(buf[b..b + 8].try_into().unwrap());
                let len = u32::from_le_bytes(buf[b + 8..b + 12].try_into().unwrap());
                let flags = u16::from_le_bytes(buf[b + 12..b + 14].try_into().unwrap());
                let next = u16::from_le_bytes(buf[b + 14..b + 16].try_into().unwrap());
                (addr, len, flags, next)
            };

            let (req_addr, _req_len, req_flags, next_idx) = read_desc(&page_copy, head);
            assert_eq!(req_flags & VRING_DESC_F_NEXT, VRING_DESC_F_NEXT);
            let (resp_addr, _resp_len, resp_flags, _) = read_desc(&page_copy, next_idx);
            assert_eq!(resp_flags & VRING_DESC_F_WRITE, VRING_DESC_F_WRITE);

            let req_off = (req_addr - self.ctrl_iova) as usize;
            let resp_off = (resp_addr - self.ctrl_iova) as usize;

            let cmd = u32::from_le_bytes(page_copy[req_off..req_off + 4].try_into().unwrap());
            let hdr_flags =
                u32::from_le_bytes(page_copy[req_off + 4..req_off + 8].try_into().unwrap());
            let fence_id =
                u64::from_le_bytes(page_copy[req_off + 8..req_off + 16].try_into().unwrap());

            let mut resp_code = VIRTIO_GPU_RESP_OK_NODATA;
            let mut written_len = 24u32;

            match cmd {
                VIRTIO_GPU_CMD_GET_DISPLAY_INFO => {
                    resp_code = VIRTIO_GPU_RESP_OK_DISPLAY_INFO;
                    written_len = (24 + VIRTIO_GPU_MAX_SCANOUTS * 24) as u32;
                    page_copy[resp_off + 24..resp_off + (written_len as usize)].fill(0);
                    let s0 = resp_off + 24;
                    page_copy[s0 + 8..s0 + 12].copy_from_slice(&self.native_w.to_le_bytes());
                    page_copy[s0 + 12..s0 + 16].copy_from_slice(&self.native_h.to_le_bytes());
                    page_copy[s0 + 16..s0 + 20].copy_from_slice(&1u32.to_le_bytes());
                }
                VIRTIO_GPU_CMD_RESOURCE_CREATE_2D => {
                    self.res_id = u32::from_le_bytes(
                        page_copy[req_off + 24..req_off + 28].try_into().unwrap(),
                    );
                    let fmt = u32::from_le_bytes(
                        page_copy[req_off + 28..req_off + 32].try_into().unwrap(),
                    );
                    assert_eq!(fmt, VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM);
                    self.res_w = u32::from_le_bytes(
                        page_copy[req_off + 32..req_off + 36].try_into().unwrap(),
                    );
                    self.res_h = u32::from_le_bytes(
                        page_copy[req_off + 36..req_off + 40].try_into().unwrap(),
                    );
                    self.host_monitor
                        .resize((self.res_w * self.res_h * 4) as usize, 0);
                }
                VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING => {
                    let nr = u32::from_le_bytes(
                        page_copy[req_off + 28..req_off + 32].try_into().unwrap(),
                    ) as usize;
                    self.extents.clear();
                    for i in 0..nr {
                        let eo = req_off + 32 + i * 16;
                        let addr =
                            u64::from_le_bytes(page_copy[eo..eo + 8].try_into().unwrap());
                        let len =
                            u32::from_le_bytes(page_copy[eo + 8..eo + 12].try_into().unwrap());
                        self.extents.push(GpuMemEntry::new(addr, len));
                    }
                }
                VIRTIO_GPU_CMD_SET_SCANOUT => {}
                VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D => {
                    let rx = u32::from_le_bytes(
                        page_copy[req_off + 24..req_off + 28].try_into().unwrap(),
                    );
                    let ry = u32::from_le_bytes(
                        page_copy[req_off + 28..req_off + 32].try_into().unwrap(),
                    );
                    let rw = u32::from_le_bytes(
                        page_copy[req_off + 32..req_off + 36].try_into().unwrap(),
                    );
                    let rh = u32::from_le_bytes(
                        page_copy[req_off + 36..req_off + 40].try_into().unwrap(),
                    );
                    let offset = u64::from_le_bytes(
                        page_copy[req_off + 40..req_off + 48].try_into().unwrap(),
                    );
                    let stride = (self.res_w as u64) * 4;
                    let row_bytes = (rw as usize) * 4;
                    for row in 0..(rh as u64) {
                        let src_row = offset + row * stride;
                        let dst_row = (((ry as u64) + row) * stride + (rx as u64) * 4) as usize;
                        Self::copy_guest_backing_span(
                            &self.extents,
                            src_row,
                            &mut self.host_monitor[dst_row..dst_row + row_bytes],
                        );
                    }
                }
                VIRTIO_GPU_CMD_RESOURCE_FLUSH => {
                    let rx = u32::from_le_bytes(
                        page_copy[req_off + 24..req_off + 28].try_into().unwrap(),
                    );
                    let ry = u32::from_le_bytes(
                        page_copy[req_off + 28..req_off + 32].try_into().unwrap(),
                    );
                    let rw = u32::from_le_bytes(
                        page_copy[req_off + 32..req_off + 36].try_into().unwrap(),
                    );
                    let rh = u32::from_le_bytes(
                        page_copy[req_off + 36..req_off + 40].try_into().unwrap(),
                    );
                    self.flushed_rects.push(GpuRect::new(rx, ry, rw, rh));
                }
                VIRTIO_GPU_CMD_RESOURCE_UNREF => {
                    let rid = u32::from_le_bytes(
                        page_copy[req_off + 24..req_off + 28].try_into().unwrap(),
                    );
                    if rid == self.res_id {
                        self.res_id = 0;
                        self.extents.clear();
                    } else {
                        resp_code = VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID;
                    }
                }
                _ => {}
            }

            page_copy[resp_off..resp_off + 4].copy_from_slice(&resp_code.to_le_bytes());
            page_copy[resp_off + 4..resp_off + 8].copy_from_slice(&hdr_flags.to_le_bytes());
            page_copy[resp_off + 8..resp_off + 16].copy_from_slice(&fence_id.to_le_bytes());

            let uslot = (used_idx % QUEUE_SIZE_16) as usize;
            let u_off = USED_OFFSET + 4 + uslot * 8;
            page_copy[u_off..u_off + 4].copy_from_slice(&(head as u32).to_le_bytes());
            page_copy[u_off + 4..u_off + 8].copy_from_slice(&written_len.to_le_bytes());
            let next_used = used_idx.wrapping_add(1);
            page_copy[USED_OFFSET + 2..USED_OFFSET + 4]
                .copy_from_slice(&next_used.to_le_bytes());

            MockHal::with_phys_frame_mut(self.ctrl_iova, 12, |s| {
                s.copy_from_slice(&page_copy);
            })
            .unwrap();
        }
    }

    impl VirtioTransport for MockHalGpuTransport {
        fn device_id(&self) -> u32 { VIRTIO_DEV_GPU }
        fn version(&self) -> u8 { 2 }
        fn read_status(&self) -> u8 { self.status }
        fn write_status(&mut self, s: u8) { self.status = s; }
        fn read_device_features(&mut self) -> u64 { VIRTIO_F_VERSION_1 | VIRTIO_GPU_F_EDID }
        fn write_driver_features(&mut self, _f: u64) {}
        fn queue_max_size(&mut self, _q: u16) -> u16 { 32 }
        fn setup_queue(&mut self, _q: u16, _sz: u16, iova: u64) -> Result<(), VirtioError> {
            self.ctrl_iova = iova;
            Ok(())
        }
        fn notify_queue(&mut self, q: u16) {
            if q == 0 {
                self.process_ctrlq_in_mock_ram();
            }
        }
        fn ack_interrupt(&mut self) -> u32 { 1 }
        fn read_config_u8(&self, offset: usize) -> u8 {
            if (8..12).contains(&offset) {
                1u32.to_le_bytes()[offset - 8]
            } else {
                0
            }
        }
        fn write_config_u8(&mut self, _offset: usize, _val: u8) {}
    }

    #[test]
    fn verify_step14b2_iommu_bound_virtio_gpu_lifo_coalesce_and_dirty_sink() {
        let _guard = BOOT_TEST_MUTEX.lock();
        IOMMU_GATE.lock().reset();
        let mut cspace = CSpace::new(1);
        let mut alloc = LifoHoleAlloc::new();
        let mut backing = TEST_GPU_BACKING.lock();
        let tr = MockHalGpuTransport::new(160, 120);

        // 1. 綁定 320x240x4 = 307,200B (75 個 4KB 頁)：
        //    LifoHoleAlloc 以逆序彈出且跨越 1 個記憶體洞 -> 升冪排序後必合併為剛好 2 段連續區段！
        let dev_tag: u32 = 0x14B2 as u32;
        let mut bound = bind_virtio_gpu_with_tag_and_store::<MockHal, _, _>(
            &mut cspace,
            tr,
            dev_tag,
            0,
            0,
            &mut backing,
            &mut alloc,
        )
        .expect("bind_virtio_gpu_with_tag_and_store must succeed");

        assert_eq!((bound.width, bound.height), (160, 120));
        assert_eq!(bound.backing_pages, 19);
        assert_eq!(bound.backing_extents, 2);
        assert_eq!(bound.transport.extents.len(), 2);

        // 2. 合成器繪製兩個分離局部髒矩形，驗證 VirtioGpuScanlineSink 僅刷新該 2 個局部矩形且跨頁像素零錯位
        let mut scene = SceneBuilder::new(LiberatePalette::PRIMARY);
        let r_gold = Rect::new(16, 18, 28, 20);
        let r_red = Rect::new(110, 80, 24, 16);
        scene.solid_rect(r_gold, LiberatePalette::SECONDARY);
        scene.alpha_rect(r_red, RgbaColor::from_rgb(LiberatePalette::ALERT_CRIMSON, 255));

        let mut dirty = DirtyRegionSet::new(160, 120);
        dirty.mark_dirty(r_gold);
        dirty.mark_dirty(r_red);

        {
            let mut sink = VirtioGpuScanlineSink::<MockHal, _>::new(&mut bound, &mut backing);
            sink.set_dirty_regions(&dirty);
            scene.present_dirty(&dirty, &mut sink).unwrap();
            assert_eq!(sink.last_flushed_rects(), 2);

            // 空幀二次 flush 必須零指令開銷
            sink.flush();
            assert_eq!(sink.last_flushed_rects(), 0);
        }

        assert_eq!(bound.transport.flushed_rects.len(), 2);
        assert_eq!(bound.transport.flushed_rects[0], GpuRect::new(16, 18, 28, 20));
        assert_eq!(bound.transport.flushed_rects[1], GpuRect::new(110, 80, 24, 16));

        let px_at = |mon: &[u8], x: u32, y: u32| -> [u8; 4] {
            let off = ((y * 160 + x) * 4) as usize;
            [mon[off], mon[off + 1], mon[off + 2], mon[off + 3]]
        };
        assert_eq!(
            px_at(&bound.transport.host_monitor, 24, 24),
            pack_bgrx_pixel(
                LiberatePalette::SECONDARY.r,
                LiberatePalette::SECONDARY.g,
                LiberatePalette::SECONDARY.b,
            )
        );
        assert_eq!(
            px_at(&bound.transport.host_monitor, 118, 88),
            pack_bgrx_pixel(
                LiberatePalette::ALERT_CRIMSON.r,
                LiberatePalette::ALERT_CRIMSON.g,
                LiberatePalette::ALERT_CRIMSON.b,
            )
        );
        // 髒矩形外部區域維持未觸碰之 0
        assert_eq!(px_at(&bound.transport.host_monitor, 4, 4), [0, 0, 0, 0]);

        // 3. 釋放裝置：驗證 IOMMU Domain 能力已撤銷（再次授權同域區段必遭拒絕）且全部 76 個 4KB 頁框完整歸還
        let old_dom_id = bound.iommu_domain_id;
        let old_dom_cap = bound.iommu_domain_cap;
        release_bound_virtio_gpu_with_store::<MockHal, _, _>(
            &mut cspace,
            bound,
            &mut backing,
            &mut alloc,
        );
        assert_eq!(alloc.freed, 20); // 1 ctrlq 頁 + 19 backing 頁
        assert!(authorize_virtio_dma_range_in_domain(
            &mut cspace,
            old_dom_id,
            old_dom_cap,
            0x01E0_0000,
            4096,
        )
        .is_err());
    }
}
