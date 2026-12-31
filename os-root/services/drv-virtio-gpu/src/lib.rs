// services/drv-virtio-gpu/src/lib.rs
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::hint::black_box;
use services_virtio_core::{
    finish_driver_ok, negotiate_device, SplitVirtqueue16, VirtioError, VirtioTransport,
    PAYLOAD_OFFSET, QUEUE_SIZE_16, VIRTIO_DEV_GPU, VRING_DESC_F_NEXT, VRING_DESC_F_WRITE,
};

/// VirtIO-GPU 裝置選用 Feature 位元
pub const VIRTIO_GPU_F_EDID: u64 = 1 << 1;

/// VirtIO-GPU 支援最大 Scanout 數量
pub const VIRTIO_GPU_MAX_SCANOUTS: usize = 16;

/// 單一 4KB controlq DMA 頁內支援之最大內聯 Backing 實體連續區段數 (64 * 16B = 1024B)
pub const MAX_INLINE_MEM_ENTRIES: usize = 64;

/// 外部 4KB DMA 頁每頁可容納之 `virtio_gpu_mem_entry` 數量 (4096 / 16 = 256)
pub const MEM_ENTRIES_PER_4K_PAGE: usize = 256;

/// 單一 4KB controlq DMA 頁內之請求與回應緩衝區偏移
pub const GPU_REQ_OFFSET: usize = PAYLOAD_OFFSET; // 0x900..0xD20 (1056B)
pub const GPU_RESP_OFFSET: usize = 0xD40; // 0xD40..0x1000 (704B, 容納 408B DISPLAY_INFO)

const _: () = assert!(GPU_REQ_OFFSET + 32 + MAX_INLINE_MEM_ENTRIES * 16 <= GPU_RESP_OFFSET);
const _: () = assert!(GPU_RESP_OFFSET + 24 + VIRTIO_GPU_MAX_SCANOUTS * 24 <= 4096);

/// VirtIO-GPU 2D 控制指令碼 (VirtIO 1.2 §5.7.6)
pub const VIRTIO_GPU_CMD_GET_DISPLAY_INFO: u32 = 0x0100;
pub const VIRTIO_GPU_CMD_RESOURCE_CREATE_2D: u32 = 0x0101;
pub const VIRTIO_GPU_CMD_RESOURCE_UNREF: u32 = 0x0102;
pub const VIRTIO_GPU_CMD_SET_SCANOUT: u32 = 0x0103;
pub const VIRTIO_GPU_CMD_RESOURCE_FLUSH: u32 = 0x0104;
pub const VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D: u32 = 0x0105;
pub const VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING: u32 = 0x0106;

/// VirtIO-GPU 控制回應碼
pub const VIRTIO_GPU_RESP_OK_NODATA: u32 = 0x1100;
pub const VIRTIO_GPU_RESP_OK_DISPLAY_INFO: u32 = 0x1101;
pub const VIRTIO_GPU_RESP_ERR_UNSPEC: u32 = 0x1200;
pub const VIRTIO_GPU_RESP_ERR_OUT_OF_MEMORY: u32 = 0x1201;
pub const VIRTIO_GPU_RESP_ERR_INVALID_SCANOUT_ID: u32 = 0x1202;
pub const VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID: u32 = 0x1203;
pub const VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER: u32 = 0x1205;

/// VirtIO-GPU Header Flags
pub const VIRTIO_GPU_FLAG_FENCE: u32 = 1 << 0;

/// VirtIO-GPU 2D 像素格式（小端記憶體 `[B, G, R, X]`，與 UEFI GOP 32-bpp BGRX 完全一致）
pub const VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM: u32 = 1;
pub const VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM: u32 = 2;

/// 預設主桌面 2D 資源編號
pub const PRIMARY_RESOURCE_ID: u32 = 1;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PollStatus<V> {
    Pending,
    Ready(V),
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct GpuRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

impl GpuRect {
    pub const fn new(x: u32, y: u32, width: u32, height: u32) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    pub const fn is_empty(&self) -> bool {
        self.width == 0 || self.height == 0
    }

    /// 將髒矩形裁切至目前活動顯示器邊界內
    pub fn clamp_to(&self, max_w: u32, max_h: u32) -> Self {
        if self.x >= max_w || self.y >= max_h || self.width == 0 || self.height == 0 {
            return Self::new(0, 0, 0, 0);
        }
        let w = self.width.min(max_w - self.x);
        let h = self.height.min(max_h - self.y);
        Self::new(self.x, self.y, w, h)
    }
}

/// 單一顯示輸出通道（Scanout）之探測資訊
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct GpuScanoutInfo {
    pub scanout_id: u32,
    pub rect: GpuRect,
    pub enabled: bool,
    pub flags: u32,
}

/// Backing Framebuffer 實體／IOVA 連續區段描述項 (`struct virtio_gpu_mem_entry`)
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct GpuMemEntry {
    pub addr: u64,
    pub length: u32,
}

impl GpuMemEntry {
    pub const fn new(addr: u64, length: u32) -> Self {
        Self { addr, length }
    }

    pub fn write_le_bytes(&self, dst: &mut [u8; 16]) {
        dst[0..8].copy_from_slice(&self.addr.to_le_bytes());
        dst[8..12].copy_from_slice(&self.length.to_le_bytes());
        dst[12..16].fill(0);
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GpuError {
    Transport(VirtioError),
    NotInitialized,
    Busy,
    ScanoutNotConfigured,
    InvalidDimensions,
    EmptyBacking,
    TooManyMemEntries { count: usize, max_supported: usize },
    NoEnabledScanout,
    DeviceError(u32),
    UnexpectedResponse(u32),
    Timeout,
}

impl From<VirtioError> for GpuError {
    fn from(e: VirtioError) -> Self {
        Self::Transport(e)
    }
}

/// 將一組固定大小實體頁 IOVA 合併為緊湊之連續區段 (`GpuMemEntry`)，大幅縮減 Scatter-Gather 項數
pub fn coalesce_page_iovas_to_extents(
    page_iovas: &[u64],
    page_size: u32,
    out_extents: &mut [GpuMemEntry],
) -> Result<usize, GpuError> {
    if page_iovas.is_empty() || page_size == 0 {
        return Err(GpuError::EmptyBacking);
    }
    let mut count = 0usize;
    let mut cur_addr = page_iovas[0];
    let mut cur_len = page_size;

    for &next_iova in &page_iovas[1..] {
        let expected_next = cur_addr.saturating_add(cur_len as u64);
        let can_merge = next_iova == expected_next && cur_len.checked_add(page_size).is_some();
        if can_merge {
            cur_len += page_size;
        } else {
            if count >= out_extents.len() {
                return Err(GpuError::TooManyMemEntries {
                    count: count + 1,
                    max_supported: out_extents.len(),
                });
            }
            out_extents[count] = GpuMemEntry::new(cur_addr, cur_len);
            count += 1;
            cur_addr = next_iova;
            cur_len = page_size;
        }
    }

    if count >= out_extents.len() {
        return Err(GpuError::TooManyMemEntries {
            count: count + 1,
            max_supported: out_extents.len(),
        });
    }
    out_extents[count] = GpuMemEntry::new(cur_addr, cur_len);
    Ok(count + 1)
}

/// 將一組 `GpuMemEntry` 編碼寫入外部 4KB DMA 表頁（每頁最多 256 項）
pub fn encode_mem_entries_page(entries: &[GpuMemEntry], page: &mut [u8; 4096]) -> usize {
    page.fill(0);
    let take = entries.len().min(MEM_ENTRIES_PER_4K_PAGE);
    for (i, entry) in entries[..take].iter().enumerate() {
        let off = i * 16;
        let mut buf = [0u8; 16];
        entry.write_le_bytes(&mut buf);
        page[off..off + 16].copy_from_slice(&buf);
    }
    take * 16
}

/// 將 RGB 三色打包為 `B8G8R8X8_UNORM` 4-byte 像素
#[inline]
pub const fn pack_bgrx_pixel(r: u8, g: u8, b: u8) -> [u8; 4] {
    [b, g, r, 0xFF]
}

/// 跨架構純安全 VirtIO-GPU 2D 硬體顯示加速驅動狀態機（同時支援非阻塞 submit/poll 與同步 *_sync 介面）
pub struct VirtioGpuDriver {
    ctrlq: SplitVirtqueue16,
    page_iova: u64,
    num_scanouts: u32,
    edid_supported: bool,
    initialized: bool,
    pending_ctrl: bool,
    scanout_ready: bool,
    active_scanout_id: u32,
    active_resource_id: u32,
    active_width: u32,
    active_height: u32,
    next_fence_id: u64,
    flushed_rects: u64,
}

impl Default for VirtioGpuDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl VirtioGpuDriver {
    pub const fn new() -> Self {
        Self {
            ctrlq: SplitVirtqueue16::new(),
            page_iova: 0,
            num_scanouts: 0,
            edid_supported: false,
            initialized: false,
            pending_ctrl: false,
            scanout_ready: false,
            active_scanout_id: 0,
            active_resource_id: 0,
            active_width: 0,
            active_height: 0,
            next_fence_id: 1,
            flushed_rects: 0,
        }
    }

    pub const fn is_initialized(&self) -> bool {
        self.initialized
    }

    pub const fn is_busy(&self) -> bool {
        self.pending_ctrl
    }

    pub fn cancel_pending(&mut self) {
        self.pending_ctrl = false;
    }

    pub const fn is_scanout_ready(&self) -> bool {
        self.scanout_ready
    }

    pub const fn num_scanouts(&self) -> u32 {
        self.num_scanouts
    }

    pub const fn edid_supported(&self) -> bool {
        self.edid_supported
    }

    pub const fn active_dimensions(&self) -> (u32, u32) {
        (self.active_width, self.active_height)
    }

    pub const fn active_scanout_id(&self) -> u32 {
        self.active_scanout_id
    }

    pub const fn active_resource_id(&self) -> u32 {
        self.active_resource_id
    }

    pub const fn flushed_rects(&self) -> u64 {
        self.flushed_rects
    }

    /// 協商 VirtIO-GPU 裝置、讀取 `num_scanouts` 並初始化 `controlq` (Queue 0)
    pub fn init_device<T: VirtioTransport>(
        &mut self,
        transport: &mut T,
        dma_page: &mut [u8; 4096],
        page_iova: u64,
    ) -> Result<u32, GpuError> {
        if (page_iova & 0xFFF) != 0 {
            return Err(GpuError::Transport(VirtioError::UnalignedDmaPage));
        }

        let accepted = negotiate_device(transport, VIRTIO_DEV_GPU, VIRTIO_GPU_F_EDID)?;
        self.edid_supported = (accepted & VIRTIO_GPU_F_EDID) != 0;

        let max_q = transport.queue_max_size(0);
        if max_q == 0 {
            return Err(GpuError::Transport(VirtioError::QueueUnavailable));
        }
        if max_q < QUEUE_SIZE_16 {
            return Err(GpuError::Transport(VirtioError::QueueTooSmall {
                max: max_q,
                requested: QUEUE_SIZE_16,
            }));
        }

        // `struct virtio_gpu_config` offset 8..12 = `num_scanouts: le32`
        let mut raw_scanouts = [0u8; 4];
        for (i, b) in raw_scanouts.iter_mut().enumerate() {
            *b = transport.read_config_u8(8 + i);
        }
        let reported = u32::from_le_bytes(raw_scanouts);
        self.num_scanouts = if reported == 0 {
            1
        } else {
            reported.min(VIRTIO_GPU_MAX_SCANOUTS as u32)
        };

        self.page_iova = page_iova;
        self.ctrlq.init_in_page(dma_page);
        transport.setup_queue(0, QUEUE_SIZE_16, page_iova)?;
        finish_driver_ok(transport);

        self.initialized = true;
        self.pending_ctrl = false;
        self.scanout_ready = false;
        self.next_fence_id = 1;
        Ok(self.num_scanouts)
    }

    fn ensure_ready(&self) -> Result<(), GpuError> {
        if !self.initialized {
            return Err(GpuError::NotInitialized);
        }
        if self.pending_ctrl {
            return Err(GpuError::Busy);
        }
        Ok(())
    }

    fn write_ctrl_hdr(&mut self, dst: &mut [u8], cmd_type: u32, fenced: bool) {
        let (flags, fence_id) = if fenced {
            let fid = self.next_fence_id;
            self.next_fence_id = self.next_fence_id.wrapping_add(1).max(1);
            (VIRTIO_GPU_FLAG_FENCE, fid)
        } else {
            (0, 0)
        };
        dst[0..4].copy_from_slice(&cmd_type.to_le_bytes());
        dst[4..8].copy_from_slice(&flags.to_le_bytes());
        dst[8..16].copy_from_slice(&fence_id.to_le_bytes());
        dst[16..24].fill(0);
    }

    fn write_rect(dst: &mut [u8], r: GpuRect) {
        dst[0..4].copy_from_slice(&r.x.to_le_bytes());
        dst[4..8].copy_from_slice(&r.y.to_le_bytes());
        dst[8..12].copy_from_slice(&r.width.to_le_bytes());
        dst[12..16].copy_from_slice(&r.height.to_le_bytes());
    }

    /// 投遞非阻塞內聯 `controlq` 指令（Desc 0 請求 -> Desc 1 回應）
    pub fn submit_ctrl_inline<T: VirtioTransport>(
        &mut self,
        transport: &mut T,
        dma_page: &mut [u8; 4096],
        req_len: u32,
        resp_len: u32,
    ) -> Result<(), GpuError> {
        self.ensure_ready()?;
        dma_page[GPU_RESP_OFFSET..GPU_RESP_OFFSET + (resp_len as usize)].fill(0);

        let req_iova = self.page_iova + (GPU_REQ_OFFSET as u64);
        let resp_iova = self.page_iova + (GPU_RESP_OFFSET as u64);

        SplitVirtqueue16::write_desc(dma_page, 0, req_iova, req_len, VRING_DESC_F_NEXT, 1)?;
        SplitVirtqueue16::write_desc(dma_page, 1, resp_iova, resp_len, VRING_DESC_F_WRITE, 0)?;

        self.ctrlq.push_avail(dma_page, 0)?;
        self.pending_ctrl = true;
        transport.notify_queue(0);
        Ok(())
    }

    /// 輪詢非阻塞 `controlq` 指令完成狀態並驗證回應碼
    pub fn poll_ctrl_response<T: VirtioTransport>(
        &mut self,
        transport: &mut T,
        dma_page: &[u8; 4096],
    ) -> Result<PollStatus<u32>, GpuError> {
        if !self.pending_ctrl {
            return Ok(PollStatus::Ready(VIRTIO_GPU_RESP_OK_NODATA));
        }
        if self.ctrlq.pop_used(dma_page).is_none() {
            return Ok(PollStatus::Pending);
        }
        let _ = transport.ack_interrupt();
        self.pending_ctrl = false;

        let page = black_box(dma_page);
        let resp_type = u32::from_le_bytes([
            page[GPU_RESP_OFFSET],
            page[GPU_RESP_OFFSET + 1],
            page[GPU_RESP_OFFSET + 2],
            page[GPU_RESP_OFFSET + 3],
        ]);
        if (0x1100..0x1200).contains(&resp_type) {
            Ok(PollStatus::Ready(resp_type))
        } else if resp_type >= 0x1200 {
            Err(GpuError::DeviceError(resp_type))
        } else {
            Err(GpuError::UnexpectedResponse(resp_type))
        }
    }

    fn wait_ctrl_sync<T: VirtioTransport>(
        &mut self,
        transport: &mut T,
        dma_page: &[u8; 4096],
        max_polls: u32,
    ) -> Result<u32, GpuError> {
        for _ in 0..max_polls {
            if let PollStatus::Ready(code) = self.poll_ctrl_response(transport, dma_page)? {
                return Ok(code);
            }
            core::hint::spin_loop();
        }
        self.pending_ctrl = false;
        Err(GpuError::Timeout)
    }

    fn expect_ok_nodata(resp_type: u32) -> Result<(), GpuError> {
        if resp_type == VIRTIO_GPU_RESP_OK_NODATA {
            Ok(())
        } else {
            Err(GpuError::UnexpectedResponse(resp_type))
        }
    }

    /// 非阻塞提交 `GET_DISPLAY_INFO`
    pub fn submit_get_display_info<T: VirtioTransport>(
        &mut self,
        transport: &mut T,
        dma_page: &mut [u8; 4096],
    ) -> Result<(), GpuError> {
        self.ensure_ready()?;
        let resp_bytes = (24 + VIRTIO_GPU_MAX_SCANOUTS * 24) as u32;
        self.write_ctrl_hdr(
            &mut dma_page[GPU_REQ_OFFSET..GPU_REQ_OFFSET + 24],
            VIRTIO_GPU_CMD_GET_DISPLAY_INFO,
            false,
        );
        self.submit_ctrl_inline(transport, dma_page, 24, resp_bytes)
    }

    /// 自已完成之 `GPU_RESP_OFFSET` 解析所有已啟用之多螢幕 Scanout 清單（最多 4 輸出）
    pub fn parse_all_enabled_display_infos(
        &self,
        dma_page: &[u8; 4096],
        out: &mut [Option<GpuScanoutInfo>; 4],
    ) -> usize {
        let page = black_box(dma_page);
        *out = [None; 4];
        let mut count = 0usize;
        let limit = (self.num_scanouts as usize).min(VIRTIO_GPU_MAX_SCANOUTS);
        for idx in 0..limit {
            let base = GPU_RESP_OFFSET + 24 + idx * 24;
            let x = u32::from_le_bytes([page[base], page[base + 1], page[base + 2], page[base + 3]]);
            let y = u32::from_le_bytes([page[base + 4], page[base + 5], page[base + 6], page[base + 7]]);
            let w = u32::from_le_bytes([page[base + 8], page[base + 9], page[base + 10], page[base + 11]]);
            let h = u32::from_le_bytes([page[base + 12], page[base + 13], page[base + 14], page[base + 15]]);
            let enabled =
                u32::from_le_bytes([page[base + 16], page[base + 17], page[base + 18], page[base + 19]]) != 0;
            let flags =
                u32::from_le_bytes([page[base + 20], page[base + 21], page[base + 22], page[base + 23]]);

            if enabled && w > 0 && h > 0 && count < out.len() {
                out[count] = Some(GpuScanoutInfo {
                    scanout_id: idx as u32,
                    rect: GpuRect::new(x, y, w, h),
                    enabled: true,
                    flags,
                });
                count += 1;
            }
        }
        count
    }

    /// 自已完成之 `GPU_RESP_OFFSET` 解析第一個已啟用之 Scanout 資訊
    pub fn parse_primary_display_info(&self, dma_page: &[u8; 4096]) -> Result<GpuScanoutInfo, GpuError> {
        let page = black_box(dma_page);
        let limit = (self.num_scanouts as usize).min(VIRTIO_GPU_MAX_SCANOUTS);
        for idx in 0..limit {
            let base = GPU_RESP_OFFSET + 24 + idx * 24;
            let x = u32::from_le_bytes([page[base], page[base + 1], page[base + 2], page[base + 3]]);
            let y = u32::from_le_bytes([page[base + 4], page[base + 5], page[base + 6], page[base + 7]]);
            let w = u32::from_le_bytes([page[base + 8], page[base + 9], page[base + 10], page[base + 11]]);
            let h = u32::from_le_bytes([page[base + 12], page[base + 13], page[base + 14], page[base + 15]]);
            let enabled =
                u32::from_le_bytes([page[base + 16], page[base + 17], page[base + 18], page[base + 19]]) != 0;
            let flags =
                u32::from_le_bytes([page[base + 20], page[base + 21], page[base + 22], page[base + 23]]);

            if enabled && w > 0 && h > 0 {
                return Ok(GpuScanoutInfo {
                    scanout_id: idx as u32,
                    rect: GpuRect::new(x, y, w, h),
                    enabled: true,
                    flags,
                });
            }
        }
        Err(GpuError::NoEnabledScanout)
    }

    /// 同步查詢宿主第一個已啟用之顯示輸出通道 (`VIRTIO_GPU_CMD_GET_DISPLAY_INFO`)
    pub fn query_primary_display_info<T: VirtioTransport>(
        &mut self,
        transport: &mut T,
        dma_page: &mut [u8; 4096],
        max_polls: u32,
    ) -> Result<GpuScanoutInfo, GpuError> {
        self.submit_get_display_info(transport, dma_page)?;
        let code = self.wait_ctrl_sync(transport, dma_page, max_polls)?;
        if code != VIRTIO_GPU_RESP_OK_DISPLAY_INFO {
            return Err(GpuError::UnexpectedResponse(code));
        }
        self.parse_primary_display_info(dma_page)
    }

    /// 非阻塞提交 `VIRTIO_GPU_CMD_RESOURCE_CREATE_2D`
    pub fn submit_resource_create_2d<T: VirtioTransport>(
        &mut self,
        transport: &mut T,
        dma_page: &mut [u8; 4096],
        resource_id: u32,
        format: u32,
        width: u32,
        height: u32,
    ) -> Result<(), GpuError> {
        self.ensure_ready()?;
        if resource_id == 0 || width == 0 || height == 0 {
            return Err(GpuError::InvalidDimensions);
        }
        self.write_ctrl_hdr(
            &mut dma_page[GPU_REQ_OFFSET..GPU_REQ_OFFSET + 24],
            VIRTIO_GPU_CMD_RESOURCE_CREATE_2D,
            true,
        );
        dma_page[GPU_REQ_OFFSET + 24..GPU_REQ_OFFSET + 28]
            .copy_from_slice(&resource_id.to_le_bytes());
        dma_page[GPU_REQ_OFFSET + 28..GPU_REQ_OFFSET + 32].copy_from_slice(&format.to_le_bytes());
        dma_page[GPU_REQ_OFFSET + 32..GPU_REQ_OFFSET + 36].copy_from_slice(&width.to_le_bytes());
        dma_page[GPU_REQ_OFFSET + 36..GPU_REQ_OFFSET + 40].copy_from_slice(&height.to_le_bytes());
        self.submit_ctrl_inline(transport, dma_page, 40, 24)
    }

    pub fn resource_create_2d_sync<T: VirtioTransport>(
        &mut self,
        transport: &mut T,
        dma_page: &mut [u8; 4096],
        resource_id: u32,
        format: u32,
        width: u32,
        height: u32,
        max_polls: u32,
    ) -> Result<(), GpuError> {
        self.submit_resource_create_2d(transport, dma_page, resource_id, format, width, height)?;
        let code = self.wait_ctrl_sync(transport, dma_page, max_polls)?;
        Self::expect_ok_nodata(code)
    }

    /// 非阻塞提交 `VIRTIO_GPU_CMD_RESOURCE_UNREF`
    pub fn submit_resource_unref<T: VirtioTransport>(
        &mut self,
        transport: &mut T,
        dma_page: &mut [u8; 4096],
        resource_id: u32,
    ) -> Result<(), GpuError> {
        self.ensure_ready()?;
        self.write_ctrl_hdr(
            &mut dma_page[GPU_REQ_OFFSET..GPU_REQ_OFFSET + 24],
            VIRTIO_GPU_CMD_RESOURCE_UNREF,
            true,
        );
        dma_page[GPU_REQ_OFFSET + 24..GPU_REQ_OFFSET + 28]
            .copy_from_slice(&resource_id.to_le_bytes());
        dma_page[GPU_REQ_OFFSET + 28..GPU_REQ_OFFSET + 32].fill(0);
        if self.active_resource_id == resource_id {
            self.scanout_ready = false;
            self.active_resource_id = 0;
        }
        self.submit_ctrl_inline(transport, dma_page, 32, 24)
    }

    pub fn resource_unref_sync<T: VirtioTransport>(
        &mut self,
        transport: &mut T,
        dma_page: &mut [u8; 4096],
        resource_id: u32,
        max_polls: u32,
    ) -> Result<(), GpuError> {
        self.submit_resource_unref(transport, dma_page, resource_id)?;
        let code = self.wait_ctrl_sync(transport, dma_page, max_polls)?;
        Self::expect_ok_nodata(code)
    }

    /// 非阻塞提交內聯 Backing Scatter-Gather 區段表（最多 64 段連續 IOVA）
    pub fn submit_attach_backing_inline<T: VirtioTransport>(
        &mut self,
        transport: &mut T,
        dma_page: &mut [u8; 4096],
        resource_id: u32,
        entries: &[GpuMemEntry],
    ) -> Result<(), GpuError> {
        self.ensure_ready()?;
        if entries.is_empty() {
            return Err(GpuError::EmptyBacking);
        }
        if entries.len() > MAX_INLINE_MEM_ENTRIES {
            return Err(GpuError::TooManyMemEntries {
                count: entries.len(),
                max_supported: MAX_INLINE_MEM_ENTRIES,
            });
        }
        self.write_ctrl_hdr(
            &mut dma_page[GPU_REQ_OFFSET..GPU_REQ_OFFSET + 24],
            VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING,
            true,
        );
        dma_page[GPU_REQ_OFFSET + 24..GPU_REQ_OFFSET + 28]
            .copy_from_slice(&resource_id.to_le_bytes());
        dma_page[GPU_REQ_OFFSET + 28..GPU_REQ_OFFSET + 32]
            .copy_from_slice(&(entries.len() as u32).to_le_bytes());

        for (i, entry) in entries.iter().enumerate() {
            let off = GPU_REQ_OFFSET + 32 + i * 16;
            let mut raw = [0u8; 16];
            entry.write_le_bytes(&mut raw);
            dma_page[off..off + 16].copy_from_slice(&raw);
        }

        let req_bytes = (32 + entries.len() * 16) as u32;
        self.submit_ctrl_inline(transport, dma_page, req_bytes, 24)
    }

    pub fn resource_attach_backing_inline_sync<T: VirtioTransport>(
        &mut self,
        transport: &mut T,
        dma_page: &mut [u8; 4096],
        resource_id: u32,
        entries: &[GpuMemEntry],
        max_polls: u32,
    ) -> Result<(), GpuError> {
        self.submit_attach_backing_inline(transport, dma_page, resource_id, entries)?;
        let code = self.wait_ctrl_sync(transport, dma_page, max_polls)?;
        Self::expect_ok_nodata(code)
    }

    /// 非阻塞提交外部多頁 Scatter-Gather 表（最多串接 12 個外部表頁 = 3072 個獨立 4KB 頁）
    pub fn submit_attach_backing_external_tables<T: VirtioTransport>(
        &mut self,
        transport: &mut T,
        dma_page: &mut [u8; 4096],
        resource_id: u32,
        total_entries: u32,
        table_segments: &[(u64, u32)],
    ) -> Result<(), GpuError> {
        self.ensure_ready()?;
        if total_entries == 0 || table_segments.is_empty() {
            return Err(GpuError::EmptyBacking);
        }
        if table_segments.len() > 12 {
            return Err(GpuError::TooManyMemEntries {
                count: table_segments.len(),
                max_supported: 12,
            });
        }

        dma_page[GPU_RESP_OFFSET..GPU_RESP_OFFSET + 24].fill(0);
        self.write_ctrl_hdr(
            &mut dma_page[GPU_REQ_OFFSET..GPU_REQ_OFFSET + 24],
            VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING,
            true,
        );
        dma_page[GPU_REQ_OFFSET + 24..GPU_REQ_OFFSET + 28]
            .copy_from_slice(&resource_id.to_le_bytes());
        dma_page[GPU_REQ_OFFSET + 28..GPU_REQ_OFFSET + 32]
            .copy_from_slice(&total_entries.to_le_bytes());

        let req_iova = self.page_iova + (GPU_REQ_OFFSET as u64);
        let resp_iova = self.page_iova + (GPU_RESP_OFFSET as u64);

        SplitVirtqueue16::write_desc(dma_page, 0, req_iova, 32, VRING_DESC_F_NEXT, 1)?;
        for (i, &(seg_iova, seg_bytes)) in table_segments.iter().enumerate() {
            let desc_idx = (i + 1) as u16;
            SplitVirtqueue16::write_desc(
                dma_page,
                desc_idx,
                seg_iova,
                seg_bytes,
                VRING_DESC_F_NEXT,
                desc_idx + 1,
            )?;
        }
        let resp_desc = (table_segments.len() + 1) as u16;
        SplitVirtqueue16::write_desc(dma_page, resp_desc, resp_iova, 24, VRING_DESC_F_WRITE, 0)?;

        self.ctrlq.push_avail(dma_page, 0)?;
        self.pending_ctrl = true;
        transport.notify_queue(0);
        Ok(())
    }

    pub fn resource_attach_backing_external_tables_sync<T: VirtioTransport>(
        &mut self,
        transport: &mut T,
        dma_page: &mut [u8; 4096],
        resource_id: u32,
        total_entries: u32,
        table_segments: &[(u64, u32)],
        max_polls: u32,
    ) -> Result<(), GpuError> {
        self.submit_attach_backing_external_tables(
            transport,
            dma_page,
            resource_id,
            total_entries,
            table_segments,
        )?;
        let code = self.wait_ctrl_sync(transport, dma_page, max_polls)?;
        Self::expect_ok_nodata(code)
    }

    /// 非阻塞提交 `VIRTIO_GPU_CMD_SET_SCANOUT`
    pub fn submit_set_scanout<T: VirtioTransport>(
        &mut self,
        transport: &mut T,
        dma_page: &mut [u8; 4096],
        scanout_id: u32,
        resource_id: u32,
        rect: GpuRect,
    ) -> Result<(), GpuError> {
        self.ensure_ready()?;
        if resource_id != 0 && rect.is_empty() {
            return Err(GpuError::InvalidDimensions);
        }
        self.write_ctrl_hdr(
            &mut dma_page[GPU_REQ_OFFSET..GPU_REQ_OFFSET + 24],
            VIRTIO_GPU_CMD_SET_SCANOUT,
            true,
        );
        Self::write_rect(&mut dma_page[GPU_REQ_OFFSET + 24..GPU_REQ_OFFSET + 40], rect);
        dma_page[GPU_REQ_OFFSET + 40..GPU_REQ_OFFSET + 44]
            .copy_from_slice(&scanout_id.to_le_bytes());
        dma_page[GPU_REQ_OFFSET + 44..GPU_REQ_OFFSET + 48]
            .copy_from_slice(&resource_id.to_le_bytes());

        self.submit_ctrl_inline(transport, dma_page, 48, 24)?;
        if resource_id == 0 {
            self.scanout_ready = false;
            self.active_resource_id = 0;
        } else {
            self.active_scanout_id = scanout_id;
            self.active_resource_id = resource_id;
            self.active_width = rect.width;
            self.active_height = rect.height;
            self.scanout_ready = true;
        }
        Ok(())
    }

    pub fn set_scanout_sync<T: VirtioTransport>(
        &mut self,
        transport: &mut T,
        dma_page: &mut [u8; 4096],
        scanout_id: u32,
        resource_id: u32,
        rect: GpuRect,
        max_polls: u32,
    ) -> Result<(), GpuError> {
        self.submit_set_scanout(transport, dma_page, scanout_id, resource_id, rect)?;
        match self.wait_ctrl_sync(transport, dma_page, max_polls) {
            Ok(code) => Self::expect_ok_nodata(code),
            Err(e) => {
                self.scanout_ready = false;
                Err(e)
            }
        }
    }

    /// 一站式建立 `B8G8R8X8_UNORM` 2D 主畫面資源、掛載內聯 Backing 區段並點亮 Scanout
    pub fn setup_2d_scanout_inline<T: VirtioTransport>(
        &mut self,
        transport: &mut T,
        dma_page: &mut [u8; 4096],
        scanout_id: u32,
        resource_id: u32,
        width: u32,
        height: u32,
        backing_entries: &[GpuMemEntry],
        max_polls: u32,
    ) -> Result<(), GpuError> {
        self.resource_create_2d_sync(
            transport,
            dma_page,
            resource_id,
            VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM,
            width,
            height,
            max_polls,
        )?;
        self.resource_attach_backing_inline_sync(
            transport,
            dma_page,
            resource_id,
            backing_entries,
            max_polls,
        )?;
        self.set_scanout_sync(
            transport,
            dma_page,
            scanout_id,
            resource_id,
            GpuRect::new(0, 0, width, height),
            max_polls,
        )
    }

    /// 非阻塞提交 `VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D`（自動換算精準線性位元組偏移 `offset`）
    pub fn submit_transfer_to_host_2d<T: VirtioTransport>(
        &mut self,
        transport: &mut T,
        dma_page: &mut [u8; 4096],
        resource_id: u32,
        full_resource_width: u32,
        rect: GpuRect,
    ) -> Result<(), GpuError> {
        self.ensure_ready()?;
        if rect.is_empty() || full_resource_width == 0 {
            return Err(GpuError::InvalidDimensions);
        }
        // VirtIO 1.2 §5.7.6.8：offset 為矩形左上角 (rect.x, rect.y) 於線性 Backing Buffer 內之位元組偏移
        let byte_offset =
            (((rect.y as u64) * (full_resource_width as u64)) + (rect.x as u64)) * 4;

        self.write_ctrl_hdr(
            &mut dma_page[GPU_REQ_OFFSET..GPU_REQ_OFFSET + 24],
            VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D,
            true,
        );
        Self::write_rect(&mut dma_page[GPU_REQ_OFFSET + 24..GPU_REQ_OFFSET + 40], rect);
        dma_page[GPU_REQ_OFFSET + 40..GPU_REQ_OFFSET + 48]
            .copy_from_slice(&byte_offset.to_le_bytes());
        dma_page[GPU_REQ_OFFSET + 48..GPU_REQ_OFFSET + 52]
            .copy_from_slice(&resource_id.to_le_bytes());
        dma_page[GPU_REQ_OFFSET + 52..GPU_REQ_OFFSET + 56].fill(0);

        self.submit_ctrl_inline(transport, dma_page, 56, 24)
    }

    pub fn transfer_to_host_2d_sync<T: VirtioTransport>(
        &mut self,
        transport: &mut T,
        dma_page: &mut [u8; 4096],
        resource_id: u32,
        full_resource_width: u32,
        rect: GpuRect,
        max_polls: u32,
    ) -> Result<(), GpuError> {
        if rect.is_empty() || full_resource_width == 0 {
            return Ok(());
        }
        self.submit_transfer_to_host_2d(transport, dma_page, resource_id, full_resource_width, rect)?;
        let code = self.wait_ctrl_sync(transport, dma_page, max_polls)?;
        Self::expect_ok_nodata(code)
    }

    /// 非阻塞提交 `VIRTIO_GPU_CMD_RESOURCE_FLUSH`
    pub fn submit_resource_flush<T: VirtioTransport>(
        &mut self,
        transport: &mut T,
        dma_page: &mut [u8; 4096],
        resource_id: u32,
        rect: GpuRect,
    ) -> Result<(), GpuError> {
        self.ensure_ready()?;
        if rect.is_empty() {
            return Err(GpuError::InvalidDimensions);
        }
        self.write_ctrl_hdr(
            &mut dma_page[GPU_REQ_OFFSET..GPU_REQ_OFFSET + 24],
            VIRTIO_GPU_CMD_RESOURCE_FLUSH,
            true,
        );
        Self::write_rect(&mut dma_page[GPU_REQ_OFFSET + 24..GPU_REQ_OFFSET + 40], rect);
        dma_page[GPU_REQ_OFFSET + 40..GPU_REQ_OFFSET + 44]
            .copy_from_slice(&resource_id.to_le_bytes());
        dma_page[GPU_REQ_OFFSET + 44..GPU_REQ_OFFSET + 48].fill(0);

        self.submit_ctrl_inline(transport, dma_page, 48, 24)?;
        self.flushed_rects = self.flushed_rects.saturating_add(1);
        Ok(())
    }

    pub fn resource_flush_sync<T: VirtioTransport>(
        &mut self,
        transport: &mut T,
        dma_page: &mut [u8; 4096],
        resource_id: u32,
        rect: GpuRect,
        max_polls: u32,
    ) -> Result<(), GpuError> {
        if rect.is_empty() {
            return Ok(());
        }
        self.submit_resource_flush(transport, dma_page, resource_id, rect)?;
        let code = self.wait_ctrl_sync(transport, dma_page, max_polls)?;
        Self::expect_ok_nodata(code)
    }

    /// 針對當前活動 Scanout 同步執行裁切後之局部髒矩形上傳與硬體刷新（空區域自動略過零開銷）
    pub fn present_dirty_rect_sync<T: VirtioTransport>(
        &mut self,
        transport: &mut T,
        dma_page: &mut [u8; 4096],
        dirty_rect: GpuRect,
        max_polls: u32,
    ) -> Result<bool, GpuError> {
        if !self.scanout_ready || self.active_resource_id == 0 {
            return Err(GpuError::ScanoutNotConfigured);
        }
        let clipped = dirty_rect.clamp_to(self.active_width, self.active_height);
        if clipped.is_empty() {
            return Ok(false);
        }
        let res_id = self.active_resource_id;
        let full_w = self.active_width;
        self.transfer_to_host_2d_sync(transport, dma_page, res_id, full_w, clipped, max_polls)?;
        self.resource_flush_sync(transport, dma_page, res_id, clipped, max_polls)?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use services_virtio_core::{
        AVAIL_OFFSET, DESC_OFFSET, STATUS_DRIVER_OK, USED_OFFSET, VIRTIO_F_VERSION_1,
    };

    struct FakeGpuTransport {
        status: u8,
        num_scanouts: u32,
        notifies: usize,
    }

    impl FakeGpuTransport {
        fn new(num_scanouts: u32) -> Self {
            Self {
                status: 0,
                num_scanouts,
                notifies: 0,
            }
        }
    }

    impl VirtioTransport for FakeGpuTransport {
        fn device_id(&self) -> u32 { VIRTIO_DEV_GPU }
        fn version(&self) -> u8 { 2 }
        fn read_status(&self) -> u8 { self.status }
        fn write_status(&mut self, s: u8) { self.status = s; }
        fn read_device_features(&mut self) -> u64 { VIRTIO_F_VERSION_1 | VIRTIO_GPU_F_EDID }
        fn write_driver_features(&mut self, _f: u64) {}
        fn queue_max_size(&mut self, _q: u16) -> u16 { 32 }
        fn setup_queue(&mut self, _q: u16, _sz: u16, _iova: u64) -> Result<(), VirtioError> { Ok(()) }
        fn notify_queue(&mut self, _q: u16) { self.notifies += 1; }
        fn ack_interrupt(&mut self) -> u32 { 1 }
        fn read_config_u8(&self, offset: usize) -> u8 {
            if (8..12).contains(&offset) {
                self.num_scanouts.to_le_bytes()[offset - 8]
            } else {
                0
            }
        }
        fn write_config_u8(&mut self, _offset: usize, _val: u8) {}
    }

    /// 完整模擬 QEMU `virtio-gpu-2d` 宿主顯示裝置（逐描述符解析並執行真實 2D 宿主表面拷貝）
    struct EmulatedHostGpu2d {
        native_w: u32,
        native_h: u32,
        res_id: u32,
        res_w: u32,
        res_h: u32,
        backing_entries: Vec<GpuMemEntry>,
        bound_scanout_res: u32,
        host_vram: Vec<u8>,
        flushed_log: Vec<GpuRect>,
    }

    impl EmulatedHostGpu2d {
        fn new(native_w: u32, native_h: u32) -> Self {
            Self {
                native_w,
                native_h,
                res_id: 0,
                res_w: 0,
                res_h: 0,
                backing_entries: Vec::new(),
                bound_scanout_res: 0,
                host_vram: vec![0u8; (native_w * native_h * 4) as usize],
                flushed_log: Vec::new(),
            }
        }

        fn emulate_step(
            &mut self,
            dma: &mut [u8; 4096],
            ctrl_iova: u64,
            guest_fb_base_iova: u64,
            guest_fb: &[u8],
            ext_table_page: Option<(u64, &[u8; 4096])>,
        ) {
            let avail_idx = u16::from_le_bytes([dma[AVAIL_OFFSET + 2], dma[AVAIL_OFFSET + 3]]);
            let used_idx = u16::from_le_bytes([dma[USED_OFFSET + 2], dma[USED_OFFSET + 3]]);
            assert_ne!(avail_idx, used_idx, "expected a pending controlq request");

            let aslot = (used_idx % QUEUE_SIZE_16) as usize;
            let head = u16::from_le_bytes([
                dma[AVAIL_OFFSET + 4 + aslot * 2],
                dma[AVAIL_OFFSET + 4 + aslot * 2 + 1],
            ]);

            let read_desc = |buf: &[u8; 4096], idx: u16| -> (u64, u32, u16, u16) {
                let b = DESC_OFFSET + (idx as usize) * 16;
                let addr = u64::from_le_bytes(buf[b..b + 8].try_into().unwrap());
                let len = u32::from_le_bytes(buf[b + 8..b + 12].try_into().unwrap());
                let flags = u16::from_le_bytes(buf[b + 12..b + 14].try_into().unwrap());
                let next = u16::from_le_bytes(buf[b + 14..b + 16].try_into().unwrap());
                (addr, len, flags, next)
            };

            let (req_addr, req_len, req_flags, mut cur_next) = read_desc(dma, head);
            assert_eq!(req_flags & VRING_DESC_F_NEXT, VRING_DESC_F_NEXT);
            let req_off = (req_addr - ctrl_iova) as usize;

            // 收集可能存在之中間外部表頁描述符，直到最後一個 WRITE 回應描述符
            let mut extra_descs: Vec<(u64, u32)> = Vec::new();
            let resp_addr = loop {
                let (addr, len, flags, nxt) = read_desc(dma, cur_next);
                if (flags & VRING_DESC_F_WRITE) != 0 {
                    break addr;
                }
                assert_ne!(flags & VRING_DESC_F_NEXT, 0);
                extra_descs.push((addr, len));
                cur_next = nxt;
            };
            let resp_off = (resp_addr - ctrl_iova) as usize;

            let cmd_type = u32::from_le_bytes(dma[req_off..req_off + 4].try_into().unwrap());
            let hdr_flags = u32::from_le_bytes(dma[req_off + 4..req_off + 8].try_into().unwrap());
            let fence_id = u64::from_le_bytes(dma[req_off + 8..req_off + 16].try_into().unwrap());

            let mut resp_code = VIRTIO_GPU_RESP_OK_NODATA;
            let mut written_bytes = 24u32;

            match cmd_type {
                VIRTIO_GPU_CMD_GET_DISPLAY_INFO => {
                    resp_code = VIRTIO_GPU_RESP_OK_DISPLAY_INFO;
                    written_bytes = (24 + VIRTIO_GPU_MAX_SCANOUTS * 24) as u32;
                    dma[resp_off + 24..resp_off + (written_bytes as usize)].fill(0);
                    let s0 = resp_off + 24;
                    dma[s0 + 8..s0 + 12].copy_from_slice(&self.native_w.to_le_bytes());
                    dma[s0 + 12..s0 + 16].copy_from_slice(&self.native_h.to_le_bytes());
                    dma[s0 + 16..s0 + 20].copy_from_slice(&1u32.to_le_bytes());
                }
                VIRTIO_GPU_CMD_RESOURCE_CREATE_2D => {
                    assert_ne!(hdr_flags & VIRTIO_GPU_FLAG_FENCE, 0);
                    assert!(fence_id >= 1);
                    self.res_id =
                        u32::from_le_bytes(dma[req_off + 24..req_off + 28].try_into().unwrap());
                    let fmt =
                        u32::from_le_bytes(dma[req_off + 28..req_off + 32].try_into().unwrap());
                    assert_eq!(fmt, VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM);
                    self.res_w =
                        u32::from_le_bytes(dma[req_off + 32..req_off + 36].try_into().unwrap());
                    self.res_h =
                        u32::from_le_bytes(dma[req_off + 36..req_off + 40].try_into().unwrap());
                }
                VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING => {
                    let rid =
                        u32::from_le_bytes(dma[req_off + 24..req_off + 28].try_into().unwrap());
                    let nr =
                        u32::from_le_bytes(dma[req_off + 28..req_off + 32].try_into().unwrap())
                            as usize;
                    if rid != self.res_id {
                        resp_code = VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID;
                    } else {
                        self.backing_entries.clear();
                        if extra_descs.is_empty() {
                            assert_eq!(req_len as usize, 32 + nr * 16);
                            for i in 0..nr {
                                let eo = req_off + 32 + i * 16;
                                let addr =
                                    u64::from_le_bytes(dma[eo..eo + 8].try_into().unwrap());
                                let len =
                                    u32::from_le_bytes(dma[eo + 8..eo + 12].try_into().unwrap());
                                self.backing_entries.push(GpuMemEntry::new(addr, len));
                            }
                        } else {
                            let (tbl_iova, tbl_buf) = ext_table_page.unwrap();
                            assert_eq!(extra_descs[0].0, tbl_iova);
                            for i in 0..nr {
                                let eo = i * 16;
                                let addr =
                                    u64::from_le_bytes(tbl_buf[eo..eo + 8].try_into().unwrap());
                                let len = u32::from_le_bytes(
                                    tbl_buf[eo + 8..eo + 12].try_into().unwrap(),
                                );
                                self.backing_entries.push(GpuMemEntry::new(addr, len));
                            }
                        }
                    }
                }
                VIRTIO_GPU_CMD_SET_SCANOUT => {
                    let rid =
                        u32::from_le_bytes(dma[req_off + 44..req_off + 48].try_into().unwrap());
                    self.bound_scanout_res = rid;
                }
                VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D => {
                    let rx =
                        u32::from_le_bytes(dma[req_off + 24..req_off + 28].try_into().unwrap());
                    let ry =
                        u32::from_le_bytes(dma[req_off + 28..req_off + 32].try_into().unwrap());
                    let rw =
                        u32::from_le_bytes(dma[req_off + 32..req_off + 36].try_into().unwrap());
                    let rh =
                        u32::from_le_bytes(dma[req_off + 36..req_off + 40].try_into().unwrap());
                    let offset =
                        u64::from_le_bytes(dma[req_off + 40..req_off + 48].try_into().unwrap());
                    let rid =
                        u32::from_le_bytes(dma[req_off + 48..req_off + 52].try_into().unwrap());

                    if rid != self.res_id || self.backing_entries.is_empty() {
                        resp_code = VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID;
                    } else {
                        let stride = (self.res_w * 4) as usize;
                        let row_bytes = (rw * 4) as usize;
                        let total_len: usize =
                            self.backing_entries.iter().map(|e| e.length as usize).sum();
                        assert_eq!(self.backing_entries[0].addr, guest_fb_base_iova);
                        assert_eq!(total_len, guest_fb.len());

                        for row in 0..(rh as usize) {
                            let src_off = (offset as usize) + row * stride;
                            let dst_off = ((ry as usize) + row) * stride + ((rx as usize) * 4);
                            self.host_vram[dst_off..dst_off + row_bytes]
                                .copy_from_slice(&guest_fb[src_off..src_off + row_bytes]);
                        }
                    }
                }
                VIRTIO_GPU_CMD_RESOURCE_FLUSH => {
                    let rx =
                        u32::from_le_bytes(dma[req_off + 24..req_off + 28].try_into().unwrap());
                    let ry =
                        u32::from_le_bytes(dma[req_off + 28..req_off + 32].try_into().unwrap());
                    let rw =
                        u32::from_le_bytes(dma[req_off + 32..req_off + 36].try_into().unwrap());
                    let rh =
                        u32::from_le_bytes(dma[req_off + 36..req_off + 40].try_into().unwrap());
                    self.flushed_log.push(GpuRect::new(rx, ry, rw, rh));
                }
                VIRTIO_GPU_CMD_RESOURCE_UNREF => {
                    let rid =
                        u32::from_le_bytes(dma[req_off + 24..req_off + 28].try_into().unwrap());
                    if rid == self.res_id {
                        self.res_id = 0;
                        self.backing_entries.clear();
                    } else {
                        resp_code = VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID;
                    }
                }
                _ => {
                    resp_code = VIRTIO_GPU_RESP_ERR_UNSPEC;
                }
            }

            dma[resp_off..resp_off + 4].copy_from_slice(&resp_code.to_le_bytes());
            dma[resp_off + 4..resp_off + 8].copy_from_slice(&hdr_flags.to_le_bytes());
            dma[resp_off + 8..resp_off + 16].copy_from_slice(&fence_id.to_le_bytes());

            let uslot = (used_idx % QUEUE_SIZE_16) as usize;
            let u_off = USED_OFFSET + 4 + uslot * 8;
            dma[u_off..u_off + 4].copy_from_slice(&(head as u32).to_le_bytes());
            dma[u_off + 4..u_off + 8].copy_from_slice(&written_bytes.to_le_bytes());
            let next_used = used_idx.wrapping_add(1);
            dma[USED_OFFSET + 2..USED_OFFSET + 4].copy_from_slice(&next_used.to_le_bytes());
        }
    }

    #[test]
    fn verify_step14b1_virtio_gpu_2d_controlq_dirty_rect_offset_and_external_sg() {
        // 1. 驗證 4KB 實體頁自動合併：連續頁合併為單段，跳頁自動切段
        let pages = [0x1000_0000u64, 0x1000_1000, 0x1000_2000, 0x1000_8000, 0x1000_9000];
        let mut extents = [GpuMemEntry::new(0, 0); 8];
        let ext_n = coalesce_page_iovas_to_extents(&pages, 4096, &mut extents).unwrap();
        assert_eq!(ext_n, 2);
        assert_eq!(extents[0], GpuMemEntry::new(0x1000_0000, 3 * 4096));
        assert_eq!(extents[1], GpuMemEntry::new(0x1000_8000, 2 * 4096));

        // 2. 初始化驅動與 160x120 模擬 QEMU VirtIO-GPU 2D 宿主裝置
        const W: u32 = 160;
        const H: u32 = 120;
        const CTRL_IOVA: u64 = 0x0400_0000;
        const FB_IOVA: u64 = 0x0800_0000;
        const EXT_TBL_IOVA: u64 = 0x0400_1000;

        let mut tr = FakeGpuTransport::new(1);
        let mut dma = [0u8; 4096];
        let mut guest_fb = vec![0u8; (W * H * 4) as usize];
        let mut hw = EmulatedHostGpu2d::new(W, H);
        let mut drv = VirtioGpuDriver::new();

        assert_eq!(drv.init_device(&mut tr, &mut dma, CTRL_IOVA).unwrap(), 1);
        assert!(drv.edid_supported());
        assert_ne!(tr.read_status() & STATUS_DRIVER_OK, 0);

        // 3. GET_DISPLAY_INFO 探測原生解析度
        drv.submit_get_display_info(&mut tr, &mut dma).unwrap();
        assert!(drv.is_busy());
        assert_eq!(
            drv.poll_ctrl_response(&mut tr, &dma).unwrap(),
            PollStatus::Pending
        );
        hw.emulate_step(&mut dma, CTRL_IOVA, FB_IOVA, &guest_fb, None);
        assert_eq!(
            drv.poll_ctrl_response(&mut tr, &dma).unwrap(),
            PollStatus::Ready(VIRTIO_GPU_RESP_OK_DISPLAY_INFO)
        );
        let info = drv.parse_primary_display_info(&dma).unwrap();
        assert_eq!(info.scanout_id, 0);
        assert_eq!(info.rect, GpuRect::new(0, 0, W, H));

        // 4. 建立 2D 資源 -> 掛載多頁外部 Scatter-Gather 表 -> SET_SCANOUT
        drv.submit_resource_create_2d(
            &mut tr,
            &mut dma,
            PRIMARY_RESOURCE_ID,
            VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM,
            W,
            H,
        )
        .unwrap();
        hw.emulate_step(&mut dma, CTRL_IOVA, FB_IOVA, &guest_fb, None);
        assert_eq!(
            drv.poll_ctrl_response(&mut tr, &dma).unwrap(),
            PollStatus::Ready(VIRTIO_GPU_RESP_OK_NODATA)
        );

        let sg_entries = [
            GpuMemEntry::new(FB_IOVA, 32 * 1024),
            GpuMemEntry::new(FB_IOVA + 32 * 1024, (W * H * 4) - 32 * 1024),
        ];
        let mut tbl_page = [0u8; 4096];
        let tbl_bytes = encode_mem_entries_page(&sg_entries, &mut tbl_page) as u32;
        drv.submit_attach_backing_external_tables(
            &mut tr,
            &mut dma,
            PRIMARY_RESOURCE_ID,
            sg_entries.len() as u32,
            &[(EXT_TBL_IOVA, tbl_bytes)],
        )
        .unwrap();
        hw.emulate_step(
            &mut dma,
            CTRL_IOVA,
            FB_IOVA,
            &guest_fb,
            Some((EXT_TBL_IOVA, &tbl_page)),
        );
        assert_eq!(
            drv.poll_ctrl_response(&mut tr, &dma).unwrap(),
            PollStatus::Ready(VIRTIO_GPU_RESP_OK_NODATA)
        );

        drv.submit_set_scanout(
            &mut tr,
            &mut dma,
            0,
            PRIMARY_RESOURCE_ID,
            GpuRect::new(0, 0, W, H),
        )
        .unwrap();
        hw.emulate_step(&mut dma, CTRL_IOVA, FB_IOVA, &guest_fb, None);
        assert_eq!(
            drv.poll_ctrl_response(&mut tr, &dma).unwrap(),
            PollStatus::Ready(VIRTIO_GPU_RESP_OK_NODATA)
        );
        assert!(drv.is_scanout_ready());
        assert_eq!(drv.active_dimensions(), (W, H));

        // 5. 於 Guest Backing Buffer 局部區域 (x=42..58, y=28..40) 繪製 Liberate 金黃色 (#FFDE59)
        let gold_bgrx = pack_bgrx_pixel(0xFF, 0xDE, 0x59);
        for y in 28..40u32 {
            for x in 42..58u32 {
                let off = ((y * W + x) * 4) as usize;
                guest_fb[off..off + 4].copy_from_slice(&gold_bgrx);
            }
        }

        // 提交局部髒矩形 TRANSFER_TO_HOST_2D + RESOURCE_FLUSH，驗證宿主顯存像素座標 100% 對齊無錯位
        let dirty = GpuRect::new(42, 28, 16, 12);
        drv.submit_transfer_to_host_2d(&mut tr, &mut dma, PRIMARY_RESOURCE_ID, W, dirty)
            .unwrap();
        hw.emulate_step(&mut dma, CTRL_IOVA, FB_IOVA, &guest_fb, None);
        assert_eq!(
            drv.poll_ctrl_response(&mut tr, &dma).unwrap(),
            PollStatus::Ready(VIRTIO_GPU_RESP_OK_NODATA)
        );

        drv.submit_resource_flush(&mut tr, &mut dma, PRIMARY_RESOURCE_ID, dirty)
            .unwrap();
        hw.emulate_step(&mut dma, CTRL_IOVA, FB_IOVA, &guest_fb, None);
        assert_eq!(
            drv.poll_ctrl_response(&mut tr, &dma).unwrap(),
            PollStatus::Ready(VIRTIO_GPU_RESP_OK_NODATA)
        );

        assert_eq!(drv.flushed_rects(), 1);
        assert_eq!(hw.flushed_log.as_slice(), &[dirty]);

        let inside_off = ((30 * W + 45) * 4) as usize;
        let outside_off = ((27 * W + 45) * 4) as usize;
        assert_eq!(&hw.host_vram[inside_off..inside_off + 4], &gold_bgrx);
        assert_eq!(&hw.host_vram[outside_off..outside_off + 4], &[0, 0, 0, 0]);

        // 6. 驗證錯誤資源 ID 自動攔截及同步超時保護
        drv.submit_resource_unref(&mut tr, &mut dma, 999).unwrap();
        hw.emulate_step(&mut dma, CTRL_IOVA, FB_IOVA, &guest_fb, None);
        assert_eq!(
            drv.poll_ctrl_response(&mut tr, &dma),
            Err(GpuError::DeviceError(VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID))
        );

        assert_eq!(
            drv.query_primary_display_info(&mut tr, &mut dma, 3),
            Err(GpuError::Timeout)
        );
    }
}
