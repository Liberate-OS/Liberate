// kernel/core/src/fb.rs
// 100% 零 unsafe：繼承自 kernel/core 頂層 #![forbid(unsafe_code)]

use crate::crypto::{blake3_hash, zeroize_bytes};
use crate::cspace::{CSpace, CapError, CapHandle, CapObject, CapRights};
use crate::vmm::{
    install_kernel_wc_aperture_cow, map_contiguous_wc_pages, translate_kernel_high_4k,
    unmap_contiguous_wc_pages, FrameAllocator, MapPerms,
    PageTableWalker, Vmar, VmmError, AARCH64_MAIR_WC_ATTR_IDX, PAGE_4K,
};
use kernel_hal::sync::SpinLock;
use kernel_hal::{ArchHal, HalError, PhysAddr};

/// 微核心高半核專用 Write-Combining 顯存虛擬視窗（相容 Sv39 / Sv48 / x86_64 / AArch64 TTBR1，上限 16 MiB）
#[cfg(target_pointer_width = "64")]
pub const KERNEL_FB_WC_VADDR: u64 = 0xFFFF_FFFF_4000_0000;
/// 32-bit 核心高 1GiB 空間專用 16MiB Write-Combining 顯存視窗（`0xFE00_0000..0xFF00_0000`）
#[cfg(target_pointer_width = "32")]
pub const KERNEL_FB_WC_VADDR: u64 = 0x0000_0000_FE00_0000;
pub const MAX_FB_MAPPED_PAGES: usize = 16_384; // 16 MiB (足以覆蓋 1920x1200x32bpp / 2560x1440x32bpp)
pub const USER_DEFAULT_FB_WC_VADDR: u64 = 0x0000_0000_0100_0000;

pub static FRAMEBUFFER_MGR: SpinLock<FramebufferManager> =
    SpinLock::new(FramebufferManager::new());

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FramebufferFirmwareSource {
    None = 0,
    UefiGop = 1,
    BiosVbe = 2,
    Ramfb = 3,
}

impl FramebufferFirmwareSource {
    pub const fn label(self) -> &'static str {
        match self {
            Self::None => "NONE",
            Self::UefiGop => "UEFI-GOP",
            Self::BiosVbe => "BIOS-VBE",
            Self::Ramfb => "RAMFB",
        }
    }
}

/// 由 Bootloader (Limine GOP / BIOS VBE / ramfb) 移交之線性顯存描述結構
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FramebufferBootInfo {
    pub phys_base: PhysAddr,
    pub width: u32,
    pub height: u32,
    pub pitch: u32,
    pub bpp: u16,
    pub red_mask_size: u8,
    pub red_mask_shift: u8,
    pub green_mask_size: u8,
    pub green_mask_shift: u8,
    pub blue_mask_size: u8,
    pub blue_mask_shift: u8,
    pub source: FramebufferFirmwareSource,
}

#[inline]
const fn scale_color_channel(c: u8, mask_bits: u8) -> u32 {
    if mask_bits == 0 {
        0
    } else if mask_bits >= 8 {
        (c as u32) << (mask_bits - 8)
    } else {
        (c as u32) >> (8 - mask_bits)
    }
}

impl FramebufferBootInfo {
    pub const fn empty() -> Self {
        Self {
            phys_base: 0,
            width: 0,
            height: 0,
            pitch: 0,
            bpp: 0,
            red_mask_size: 0,
            red_mask_shift: 0,
            green_mask_size: 0,
            green_mask_shift: 0,
            blue_mask_size: 0,
            blue_mask_shift: 0,
            source: FramebufferFirmwareSource::None,
        }
    }

    pub const fn is_present(&self) -> bool {
        self.phys_base != 0 && self.width > 0 && self.height > 0 && self.pitch > 0 && self.bpp >= 16
    }

    pub const fn bytes_per_pixel(&self) -> usize {
        ((self.bpp as usize) + 7) / 8
    }

    pub const fn total_byte_len(&self) -> usize {
        (self.pitch as usize).saturating_mul(self.height as usize)
    }

    /// 將 8-bit 標準 RGB (0..=255) 依韌體回報之任意通道遮罩與位移打包為原生像素值
    #[inline]
    pub const fn pack_rgb(&self, r: u8, g: u8, b: u8) -> u32 {
        let rv = scale_color_channel(r, self.red_mask_size) << (self.red_mask_shift & 31);
        let gv = scale_color_channel(g, self.green_mask_size) << (self.green_mask_shift & 31);
        let bv = scale_color_channel(b, self.blue_mask_size) << (self.blue_mask_shift & 31);
        rv | gv | bv
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FbError {
    NotPresent,
    NotMapped,
    InvalidGeometry,
    ApertureTooLarge,
    WxOrWcPteMismatch,
    Vmm(VmmError),
    Cap(CapError),
    Hal(HalError),
}

impl From<VmmError> for FbError {
    fn from(e: VmmError) -> Self {
        Self::Vmm(e)
    }
}

impl From<CapError> for FbError {
    fn from(e: CapError) -> Self {
        Self::Cap(e)
    }
}

impl From<HalError> for FbError {
    fn from(e: HalError) -> Self {
        Self::Hal(e)
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FramebufferRenderReport {
    pub width: u32,
    pub height: u32,
    pub bpp: u16,
    pub mapped_wc_pages: usize,
    pub source: FramebufferFirmwareSource,
    pub wc_pte_verified: bool,
    pub sample_digest_b3: [u8; 8],
}

pub struct FramebufferManager {
    mapped: bool,
    fb_id: u16,
    info: FramebufferBootInfo,
    aligned_phys_base: PhysAddr,
    lead_byte_offset: usize,
    mapped_pages: usize,
    wc_virt_base: u64,
    active_pt_root: PhysAddr,
}

impl Default for FramebufferManager {
    fn default() -> Self {
        Self::new()
    }
}

impl FramebufferManager {
    pub const fn new() -> Self {
        Self {
            mapped: false,
            fb_id: 1,
            info: FramebufferBootInfo::empty(),
            aligned_phys_base: 0,
            lead_byte_offset: 0,
            mapped_pages: 0,
            wc_virt_base: KERNEL_FB_WC_VADDR,
            active_pt_root: 0,
        }
    }

    pub fn reset(&mut self) {
        self.mapped = false;
        self.info = FramebufferBootInfo::empty();
        self.aligned_phys_base = 0;
        self.lead_byte_offset = 0;
        self.mapped_pages = 0;
        self.wc_virt_base = KERNEL_FB_WC_VADDR;
        self.active_pt_root = 0;
    }

    pub const fn is_mapped(&self) -> bool {
        self.mapped
    }

    pub const fn info(&self) -> FramebufferBootInfo {
        self.info
    }

    pub const fn mapped_pages(&self) -> usize {
        self.mapped_pages
    }

    /// 啟用硬體 PAT / MAIR Write-Combining 並將線性顯存映射至高半核專用 WC 視窗 `wc_virt_base`
    pub fn init_and_map_wc<H: ArchHal, A: FrameAllocator>(
        &mut self,
        info: FramebufferBootInfo,
        pt_root_override: Option<PhysAddr>,
        wc_virt_base: u64,
        alloc: &mut A,
    ) -> Result<usize, FbError> {
        self.reset();
        if !info.is_present() {
            return Err(FbError::NotPresent);
        }
        let bpp_bytes = info.bytes_per_pixel();
        if !(2..=4).contains(&bpp_bytes)
            || (info.pitch as usize) < (info.width as usize).saturating_mul(bpp_bytes)
            || (wc_virt_base & (PAGE_4K - 1)) != 0
        {
            return Err(FbError::InvalidGeometry);
        }

        let aligned_phys = info.phys_base & !(PAGE_4K - 1);
        let lead_off = (info.phys_base - aligned_phys) as usize;
        let total_bytes = lead_off
            .checked_add(info.total_byte_len())
            .ok_or(FbError::InvalidGeometry)?;
        let pages = (total_bytes + (PAGE_4K as usize) - 1) / (PAGE_4K as usize);
        if pages == 0 || pages > MAX_FB_MAPPED_PAGES {
            return Err(FbError::ApertureTooLarge);
        }

        // 1. 啟用 CPU 硬體 Write-Combining 支援（x86_64 IA32_PAT PA1=0x01；AArch64 MAIR_EL1 Attr2=0x44）
        H::enable_write_combining_support();

        // 2. 實機開機採用 CoW 頁表脊柱複製並切換活動頁表根（不動 Limine 唯讀啟動頁表）；單元測試則直接寫入測試 pt_root
        let last_va = wc_virt_base + (((pages - 1) as u64) * PAGE_4K);
        let pt_root = if let Some(test_root) = pt_root_override {
            let mode = H::mmu_mode();
            map_contiguous_wc_pages::<H, A>(
                test_root,
                mode,
                wc_virt_base,
                aligned_phys,
                pages,
                false,
                alloc,
            )?;
            let first_tr = PageTableWalker::translate::<H>(test_root, mode, wc_virt_base)?;
            let last_tr = PageTableWalker::translate::<H>(test_root, mode, last_va)?;
            if (first_tr.paddr & !(PAGE_4K - 1)) != aligned_phys
                || (last_tr.paddr & !(PAGE_4K - 1)) != aligned_phys + (((pages - 1) as u64) * PAGE_4K)
                || !verify_hw_wc_pte_bits::<H>(first_tr.raw_pte)
                || !verify_hw_wc_pte_bits::<H>(last_tr.raw_pte)
            {
                let _ = unmap_contiguous_wc_pages::<H>(test_root, mode, wc_virt_base, pages);
                return Err(FbError::WxOrWcPteMismatch);
            }
            test_root
        } else {
            let old_root = H::kernel_high_pt_root().ok_or(FbError::NotMapped)?;
            let levels = H::active_kernel_paging_levels();
            let new_root = install_kernel_wc_aperture_cow::<H, A>(
                old_root,
                levels,
                wc_virt_base,
                aligned_phys,
                pages,
                alloc,
            )?;
            let (first_pa, first_pte) = translate_kernel_high_4k::<H>(new_root, levels, wc_virt_base)?;
            let (last_pa, last_pte) = translate_kernel_high_4k::<H>(new_root, levels, last_va)?;
            if first_pa != aligned_phys
                || last_pa != aligned_phys + (((pages - 1) as u64) * PAGE_4K)
                || !verify_hw_wc_pte_bits::<H>(first_pte)
                || !verify_hw_wc_pte_bits::<H>(last_pte)
            {
                return Err(FbError::WxOrWcPteMismatch);
            }
            H::activate_kernel_high_pt_root(new_root);
            new_root
        };

        self.mapped = true;
        self.fb_id = self.fb_id.wrapping_add(1).max(1);
        self.info = info;
        self.aligned_phys_base = aligned_phys;
        self.lead_byte_offset = lead_off;
        self.mapped_pages = pages;
        self.wc_virt_base = wc_virt_base;
        self.active_pt_root = pt_root;
        Ok(pages)
    }

    pub fn unmap_kernel_wc<H: ArchHal>(&mut self) -> Result<(), FbError> {
        if !self.mapped {
            return Ok(());
        }
        unmap_contiguous_wc_pages::<H>(
            self.active_pt_root,
            H::mmu_mode(),
            self.wc_virt_base,
            self.mapped_pages,
        )?;
        self.reset();
        Ok(())
    }

    /// 於擁有者 CSpace 鑄造顯存控制碼（供 User-Mode Display Server 掛載，亦可於 MDM 鎖屏時撤銷）
    pub fn mint_display_cap(
        &self,
        owner_cspace: &mut CSpace,
        rights: CapRights,
    ) -> Result<CapHandle, FbError> {
        if !self.mapped {
            return Err(FbError::NotMapped);
        }
        let cap = owner_cspace.mint(
            CapObject::Framebuffer {
                fb_id: self.fb_id,
                width: (self.info.width.min(u16::MAX as u32)) as u16,
                height: (self.info.height.min(u16::MAX as u32)) as u16,
            },
            rights,
        )?;
        Ok(cap)
    }

    /// 驗證 `CapObject::Framebuffer` 能力並將顯存以 `USER | READ | WRITE | WRITE_COMBINE` 映射進 User-Mode VMAR
    pub fn map_into_user_vmar<H: ArchHal, A: FrameAllocator>(
        &self,
        cspace: &CSpace,
        fb_cap: CapHandle,
        vmar: &mut Vmar,
        user_vaddr: u64,
        user_pt_root: PhysAddr,
        alloc: &mut A,
    ) -> Result<u64, FbError> {
        if !self.mapped {
            return Err(FbError::NotMapped);
        }
        let entry = cspace.lookup(fb_cap, CapRights::READ.union(CapRights::WRITE))?;
        match entry.object {
            CapObject::Framebuffer { fb_id, .. } if fb_id == self.fb_id => {}
            _ => return Err(FbError::Cap(CapError::InvalidHandle)),
        }

        let len = (self.mapped_pages as u64) * PAGE_4K;
        let perms = MapPerms::USER
            .union(MapPerms::READ)
            .union(MapPerms::WRITE)
            .union(MapPerms::WRITE_COMBINE);
        let mode = H::mmu_mode();
        vmar.map_phys_wc_aperture::<H, A>(
            self.aligned_phys_base,
            user_vaddr,
            len,
            perms,
            user_pt_root,
            mode,
            alloc,
        )?;

        let tr = PageTableWalker::translate::<H>(user_pt_root, mode, user_vaddr)?;
        if !verify_hw_wc_pte_bits::<H>(tr.raw_pte) {
            let _ = vmar.unmap::<H>(user_vaddr, user_pt_root, mode);
            return Err(FbError::WxOrWcPteMismatch);
        }
        Ok(user_vaddr + (self.lead_byte_offset as u64))
    }

    /// MDM / Find-My 遙距鎖屏顯存接管原語：輪換顯存世代 ID 全域作廢跨 CSpace 舊控制碼、級聯撤銷衍生槽位並拔除 User-Mode 頁表映射
    pub fn revoke_user_display_for_lockscreen<H: ArchHal>(
        &mut self,
        owner_cspace: &mut CSpace,
        fb_cap: CapHandle,
        vmar: &mut Vmar,
        user_vaddr: u64,
        user_pt_root: PhysAddr,
    ) -> Result<usize, FbError> {
        if !self.mapped {
            return Err(FbError::NotMapped);
        }
        // 遞增 fb_id 顯示世代：即使顯存控制碼已跨進程 transfer_cap 至其他 CSpace，亦同步 O(1) 失效
        self.fb_id = self.fb_id.wrapping_add(1).max(1);
        let revoked = owner_cspace.revoke(fb_cap)?;
        vmar.unmap::<H>(user_vaddr, user_pt_root, H::mmu_mode())?;
        Ok(revoked)
    }

    fn write_fb_bytes<H: ArchHal>(&self, byte_offset: usize, mut data: &[u8]) -> Result<(), FbError> {
        if !self.mapped {
            return Err(FbError::NotMapped);
        }
        let mut abs_off = self
            .lead_byte_offset
            .checked_add(byte_offset)
            .ok_or(FbError::InvalidGeometry)?;
        let limit = self.lead_byte_offset + self.info.total_byte_len();
        if abs_off.saturating_add(data.len()) > limit {
            return Err(FbError::InvalidGeometry);
        }

        while !data.is_empty() {
            let page_idx = abs_off / (PAGE_4K as usize);
            let in_page = abs_off % (PAGE_4K as usize);
            let take = ((PAGE_4K as usize) - in_page).min(data.len());
            let wc_va = self.wc_virt_base + ((page_idx as u64) * PAGE_4K);
            let mock_pa = self.aligned_phys_base + ((page_idx as u64) * PAGE_4K);
            H::write_wc_aperture_bytes(wc_va, mock_pa, in_page, &data[..take])?;
            abs_off += take;
            data = &data[take..];
        }
        Ok(())
    }

    pub fn read_fb_bytes<H: ArchHal>(
        &self,
        byte_offset: usize,
        mut dst: &mut [u8],
    ) -> Result<(), FbError> {
        if !self.mapped {
            return Err(FbError::NotMapped);
        }
        let mut abs_off = self
            .lead_byte_offset
            .checked_add(byte_offset)
            .ok_or(FbError::InvalidGeometry)?;
        let limit = self.lead_byte_offset + self.info.total_byte_len();
        if abs_off.saturating_add(dst.len()) > limit {
            return Err(FbError::InvalidGeometry);
        }

        while !dst.is_empty() {
            let page_idx = abs_off / (PAGE_4K as usize);
            let in_page = abs_off % (PAGE_4K as usize);
            let take = ((PAGE_4K as usize) - in_page).min(dst.len());
            let wc_va = self.wc_virt_base + ((page_idx as u64) * PAGE_4K);
            let mock_pa = self.aligned_phys_base + ((page_idx as u64) * PAGE_4K);
            H::read_wc_aperture_bytes(wc_va, mock_pa, in_page, &mut dst[..take])?;
            abs_off += take;
            dst = &mut dst[take..];
        }
        Ok(())
    }

    /// 以 256-Byte 掃描線區段透過 Write-Combining 視窗填充實心矩形（零大堆疊陣列）
    /// 將 L1 快取合成完畢之單列 RGB 掃描線區段打包為韌體原生像素格式，單向寫入 Write-Combining 顯存
    pub fn present_rgb_span<H: ArchHal>(
        &self,
        x: u32,
        y: u32,
        pixels: &[abi::branding::RgbColor],
    ) -> Result<(), FbError> {
        if !self.mapped || pixels.is_empty() || x >= self.info.width || y >= self.info.height {
            return Ok(());
        }
        let max_px = ((self.info.width - x) as usize).min(pixels.len());
        let bpp_bytes = self.info.bytes_per_pixel();
        let row_base = (y as usize) * (self.info.pitch as usize) + (x as usize) * bpp_bytes;

        let is_bgrx32 = bpp_bytes == 4
            && self.info.red_mask_size == 8
            && self.info.green_mask_size == 8
            && self.info.blue_mask_size == 8
            && self.info.red_mask_shift == 16
            && self.info.green_mask_shift == 8
            && self.info.blue_mask_shift == 0;
        let is_rgbx32 = bpp_bytes == 4
            && self.info.red_mask_size == 8
            && self.info.green_mask_size == 8
            && self.info.blue_mask_size == 8
            && self.info.red_mask_shift == 0
            && self.info.green_mask_shift == 8
            && self.info.blue_mask_shift == 16;

        let mut packed_buf = [0u8; 2048]; // 每次批次推送 512 像素 (512 * 4 = 2048B)，減少 8 倍顯存寫入呼叫
        let mut cur = 0usize;
        while cur < max_px {
            let batch = 512.min(max_px - cur);
            let bpos = batch * bpp_bytes;
            if is_bgrx32 {
                for (dst, p) in packed_buf[..bpos]
                    .chunks_exact_mut(4)
                    .zip(&pixels[cur..cur + batch])
                {
                    dst[0] = p.b;
                    dst[1] = p.g;
                    dst[2] = p.r;
                    dst[3] = 0;
                }
            } else if is_rgbx32 {
                for (dst, p) in packed_buf[..bpos]
                    .chunks_exact_mut(4)
                    .zip(&pixels[cur..cur + batch])
                {
                    dst[0] = p.r;
                    dst[1] = p.g;
                    dst[2] = p.b;
                    dst[3] = 0;
                }
            } else {
                let mut off = 0usize;
                for p in &pixels[cur..cur + batch] {
                    let raw = self.info.pack_rgb(p.r, p.g, p.b).to_le_bytes();
                    packed_buf[off..off + bpp_bytes].copy_from_slice(&raw[..bpp_bytes]);
                    off += bpp_bytes;
                }
            }
            self.write_fb_bytes::<H>(row_base + cur * bpp_bytes, &packed_buf[..bpos])?;
            cur += batch;
        }
        Ok(())
    }

    pub fn fill_rect_rgb<H: ArchHal>(
        &self,
        x: u32,
        y: u32,
        w: u32,
        h: u32,
        rgb: (u8, u8, u8),
    ) -> Result<(), FbError> {
        if !self.mapped || w == 0 || h == 0 || x >= self.info.width || y >= self.info.height {
            return Ok(());
        }
        let x_end = x.saturating_add(w).min(self.info.width);
        let y_end = y.saturating_add(h).min(self.info.height);
        let bpp_bytes = self.info.bytes_per_pixel();
        let packed = self.info.pack_rgb(rgb.0, rgb.1, rgb.2).to_le_bytes();

        let mut chunk = [0u8; 252]; // 252 為 2、3、4 之公倍數，完美對齊 16/24/32-bpp 像素邊界！
        let pixels_per_chunk = chunk.len() / bpp_bytes;
        for p in 0..pixels_per_chunk {
            let off = p * bpp_bytes;
            chunk[off..off + bpp_bytes].copy_from_slice(&packed[..bpp_bytes]);
        }

        let total_px = (x_end - x) as usize;
        for row in y..y_end {
            let mut cur_px = 0usize;
            let row_base = (row as usize) * (self.info.pitch as usize) + (x as usize) * bpp_bytes;
            while cur_px < total_px {
                let batch_px = pixels_per_chunk.min(total_px - cur_px);
                let byte_len = batch_px * bpp_bytes;
                self.write_fb_bytes::<H>(
                    row_base + cur_px * bpp_bytes,
                    &chunk[..byte_len],
                )?;
                cur_px += batch_px;
            }
        }
        zeroize_bytes(&mut chunk);
        Ok(())
    }

    /// 使用內建 8x8 點陣字型渲染清晰狀態橫幅（支援 1x / 2x 整數倍縮放）
    pub fn draw_text_rgb<H: ArchHal>(
        &self,
        mut x: u32,
        y: u32,
        scale: u32,
        text: &str,
        fg: (u8, u8, u8),
        bg: (u8, u8, u8),
    ) -> Result<(), FbError> {
        let sc = scale.max(1).min(3);
        let bpp_bytes = self.info.bytes_per_pixel();
        let fg_le = self.info.pack_rgb(fg.0, fg.1, fg.2).to_le_bytes();
        let bg_le = self.info.pack_rgb(bg.0, bg.1, bg.2).to_le_bytes();
        let glyph_w = 8 * sc;

        let mut line_buf = [0u8; 96]; // 最多 8 * 3 * 4 = 96 Bytes 單字元列緩衝
        for ch in text.bytes() {
            if x.saturating_add(glyph_w) > self.info.width {
                break;
            }
            let glyph = glyph_8x8(ch);
            for (gy, &bits) in glyph.iter().enumerate() {
                let mut pos = 0usize;
                for gx in 0..8 {
                    let on = ((bits >> (7 - gx)) & 1) != 0;
                    let src_px = if on { &fg_le } else { &bg_le };
                    for _ in 0..sc {
                        line_buf[pos..pos + bpp_bytes].copy_from_slice(&src_px[..bpp_bytes]);
                        pos += bpp_bytes;
                    }
                }
                for sy in 0..sc {
                    let py = y + (gy as u32) * sc + sy;
                    if py < self.info.height {
                        let off =
                            (py as usize) * (self.info.pitch as usize) + (x as usize) * bpp_bytes;
                        self.write_fb_bytes::<H>(off, &line_buf[..pos])?;
                    }
                }
            }
            x += glyph_w + sc;
        }
        Ok(())
    }

    /// 繪製完整開機自檢畫面（標題橫幅 + 7 色 SMPTE 標準彩條 + 256 階 RGB 線性漸層 + 對齊格線 + 像素回讀 BLAKE3 簽章）
    #[inline(never)]
    pub fn render_boot_test_pattern<H: ArchHal>(
        &self,
        arch_label: &str,
    ) -> Result<FramebufferRenderReport, FbError> {
        if !self.mapped {
            return Err(FbError::NotMapped);
        }
        let w = self.info.width;
        let h = self.info.height;

        // 1. 深海藍底色與青色 2px 像素對齊外框
        self.fill_rect_rgb::<H>(0, 0, w, h, (0x1E, 0x1D, 0x34))?;
        let border = if w >= 64 && h >= 32 { 2 } else { 1 };
        self.fill_rect_rgb::<H>(0, 0, w, border, (0xFF, 0xDE, 0x59))?;
        self.fill_rect_rgb::<H>(0, h - border, w, border, (0xFF, 0xDE, 0x59))?;
        self.fill_rect_rgb::<H>(0, 0, border, h, (0xFF, 0xDE, 0x59))?;
        self.fill_rect_rgb::<H>(w - border, 0, border, h, (0xFF, 0xDE, 0x59))?;

        // 2. 頂部標題列與字型橫幅
        let hdr_h = (h / 6).max(12).min(88);
        if hdr_h > border * 2 {
            self.fill_rect_rgb::<H>(
                border,
                border,
                w - border * 2,
                hdr_h - border,
                (0x36, 0x35, 0x59),
            )?;
            self.fill_rect_rgb::<H>(border, hdr_h, w - border * 2, 2.min(h - hdr_h), (0xFF, 0xDE, 0x59))?;
        }

        let scale = if w >= 640 && h >= 400 { 2 } else { 1 };
        if w >= 64 && h >= 24 {
            self.draw_text_rgb::<H>(
                border + 8,
                border + 4,
                scale,
                abi::branding::BOOT_BANNER_ASCII,
                (0xFF, 0xDE, 0x59),
                (0x36, 0x35, 0x59),
            )?;
            if hdr_h >= 36 * scale / 2 + 12 {
                let mut sub_line = [b' '; 48];
                let prefix = b"ARCH:";
                sub_line[..5].copy_from_slice(prefix);
                let ab = arch_label.as_bytes();
                let alen = ab.len().min(10);
                for i in 0..alen {
                    sub_line[5 + i] = ab[i].to_ascii_uppercase();
                }
                let mid = b" | FW:";
                let m_pos = 5 + alen;
                sub_line[m_pos..m_pos + 6].copy_from_slice(mid);
                let fb_lbl = self.info.source.label().as_bytes();
                let flen = fb_lbl.len().min(10);
                let f_pos = m_pos + 6;
                sub_line[f_pos..f_pos + flen].copy_from_slice(&fb_lbl[..flen]);
                let tail = b" | W^X+WC OK";
                let t_pos = f_pos + flen;
                let t_take = tail.len().min(sub_line.len() - t_pos);
                sub_line[t_pos..t_pos + t_take].copy_from_slice(&tail[..t_take]);
                if let Ok(s) = core::str::from_utf8(&sub_line[..t_pos + t_take]) {
                    self.draw_text_rgb::<H>(
                        border + 8,
                        border + 4 + 11 * scale,
                        scale,
                        s,
                        (0xD9, 0xD2, 0xE9),
                        (0x36, 0x35, 0x59),
                    )?;
                }
            }
        }

        // 3. 中段 7 色高對比 SMPTE 標準測試彩條（即時檢驗 RGB/BGR 位移與 Pitch 對齊）
        const SMPTE_BARS: [(u8, u8, u8); 7] = [
            (0xEB, 0xEB, 0xEB), // White
            (0xEB, 0xEB, 0x10), // Yellow
            (0x10, 0xEB, 0xEB), // Cyan
            (0x10, 0xEB, 0x10), // Green
            (0xEB, 0x10, 0xEB), // Magenta
            (0xEB, 0x10, 0x10), // Red
            (0x10, 0x10, 0xEB), // Blue
        ];
        let bars_y = (hdr_h + 6).min(h.saturating_sub(border));
        let bars_h = (h / 2).max(4).min(h.saturating_sub(bars_y + border));
        let inner_w = w.saturating_sub(border * 2);
        if bars_h > 0 && inner_w >= 7 {
            for (idx, &rgb) in SMPTE_BARS.iter().enumerate() {
                let x0 = border + ((idx as u32) * inner_w) / 7;
                let x1 = border + (((idx as u32) + 1) * inner_w) / 7;
                self.fill_rect_rgb::<H>(x0, bars_y, x1.saturating_sub(x0), bars_h, rgb)?;
            }
        }

        // 4. 下段 R / G / B 三原色連續漸層條與底部狀態徽章
        let grad_y = bars_y.saturating_add(bars_h).saturating_add(6);
        let rem_h = h.saturating_sub(grad_y + border);
        if rem_h >= 12 && inner_w >= 16 {
            let band_h = (rem_h / 4).max(2);
            let steps = inner_w.min(64);
            for s in 0..steps {
                let gx0 = border + (s * inner_w) / steps;
                let gx1 = border + ((s + 1) * inner_w) / steps;
                let gw = gx1.saturating_sub(gx0).max(1);
                let intensity = ((s * 255) / steps.saturating_sub(1).max(1)) as u8;
                self.fill_rect_rgb::<H>(gx0, grad_y, gw, band_h, (intensity, 0x18, 0x24))?;
                self.fill_rect_rgb::<H>(
                    gx0,
                    grad_y + band_h + 2,
                    gw,
                    band_h,
                    (0x18, intensity, 0x24),
                )?;
                self.fill_rect_rgb::<H>(
                    gx0,
                    grad_y + (band_h + 2) * 2,
                    gw,
                    band_h,
                    (0x18, 0x24, intensity),
                )?;
            }
            let badge_y = grad_y + (band_h + 2) * 3 + 2;
            if badge_y + 10 * scale < h - border {
                self.draw_text_rgb::<H>(
                    border + 8,
                    badge_y,
                    scale,
                    "[PMM] [VMM-WC] [CSPACE] [COW-VFS] [JIT-SMC] [LOADER] READY",
                    (0x06, 0xD6, 0xA0),
                    (0x1E, 0x1D, 0x34),
                )?;
            }
        }

        // 5. 排空硬體 Write-Combining 緩衝區並抽樣回讀計算 BLAKE3 簽章
        H::flush_write_combining_buffer();

        let sample_row = bars_y.min(h - 1) as usize;
        let sample_off = sample_row * (self.info.pitch as usize);
        let mut sample = [0u8; 64];
        let take = sample
            .len()
            .min(self.info.total_byte_len().saturating_sub(sample_off));
        self.read_fb_bytes::<H>(sample_off, &mut sample[..take])?;
        let full_b3 = blake3_hash(&sample[..take]);
        let mut digest8 = [0u8; 8];
        digest8.copy_from_slice(&full_b3[..8]);

        Ok(FramebufferRenderReport {
            width: w,
            height: h,
            bpp: self.info.bpp,
            mapped_wc_pages: self.mapped_pages,
            source: self.info.source,
            wc_pte_verified: true,
            sample_digest_b3: digest8,
        })
    }
}

/// 驗證各架構硬體 PTE 葉節點確實具備 Write-Combining 屬性且嚴格遵守 W^X (不可執行)
pub fn verify_hw_wc_pte_bits<H: ArchHal>(raw_pte: u64) -> bool {
    match H::user_code_arch_id() {
        1 => {
            // x86_64: Present(0)=1, RW(1)=1, PWT(3)=1, PCD(4)=0, PAT(7)=0, NX(63)=1
            (raw_pte & 1) != 0
                && (raw_pte & (1u64 << 1)) != 0
                && (raw_pte & (1u64 << 3)) != 0
                && (raw_pte & (1u64 << 4)) == 0
                && (raw_pte & (1u64 << 7)) == 0
                && (raw_pte & (1u64 << 63)) != 0
        }
        2 => {
            // AArch64: Valid(1:0)=0b11, AttrIndx(4:2)==2, UXN(54)=1, PXN(53)=1
            (raw_pte & 0b11) == 0b11
                && ((raw_pte >> 2) & 0b111) == AARCH64_MAIR_WC_ATTR_IDX
                && (raw_pte & (1u64 << 54)) != 0
                && (raw_pte & (1u64 << 53)) != 0
        }
        3 => {
            // RISC-V Sv39/Sv48: V(0)=1, R(1)=1, W(2)=1, X(3)=0, PBMT(62:61)=0
            (raw_pte & 0b111) == 0b111
                && (raw_pte & (1u64 << 3)) == 0
                && (raw_pte & (0b11u64 << 61)) == 0
        }
        9 => {
            // LoongArch64: V(0)=1, D(1)=1, MAT[5:4]==2 (_CACHE_WUC), NX(62)=1
            (raw_pte & 0b11) == 0b11
                && ((raw_pte >> 4) & 0b11) == 2
                && (raw_pte & (1u64 << 62)) != 0
        }
        _ => raw_pte != 0,
    }
}

/// 精簡 8x8 點陣字型（覆蓋大寫英數與常用標點，僅佔 < 350 Bytes .rodata）
const fn glyph_8x8(ch: u8) -> [u8; 8] {
    let c = if ch >= b'a' && ch <= b'z' { ch - 32 } else { ch };
    match c {
        b'A' => [0x3C, 0x66, 0x66, 0x7E, 0x66, 0x66, 0x66, 0x00],
        b'B' => [0x7C, 0x66, 0x66, 0x7C, 0x66, 0x66, 0x7C, 0x00],
        b'C' => [0x3C, 0x66, 0x60, 0x60, 0x60, 0x66, 0x3C, 0x00],
        b'D' => [0x78, 0x6C, 0x66, 0x66, 0x66, 0x6C, 0x78, 0x00],
        b'E' => [0x7E, 0x60, 0x60, 0x7C, 0x60, 0x60, 0x7E, 0x00],
        b'F' => [0x7E, 0x60, 0x60, 0x7C, 0x60, 0x60, 0x60, 0x00],
        b'G' => [0x3C, 0x66, 0x60, 0x6E, 0x66, 0x66, 0x3E, 0x00],
        b'H' => [0x66, 0x66, 0x66, 0x7E, 0x66, 0x66, 0x66, 0x00],
        b'I' => [0x3C, 0x18, 0x18, 0x18, 0x18, 0x18, 0x3C, 0x00],
        b'J' => [0x1E, 0x0C, 0x0C, 0x0C, 0x6C, 0x6C, 0x38, 0x00],
        b'K' => [0x66, 0x6C, 0x78, 0x70, 0x78, 0x6C, 0x66, 0x00],
        b'L' => [0x60, 0x60, 0x60, 0x60, 0x60, 0x60, 0x7E, 0x00],
        b'M' => [0x63, 0x77, 0x7F, 0x6B, 0x63, 0x63, 0x63, 0x00],
        b'N' => [0x66, 0x76, 0x7E, 0x7E, 0x6E, 0x66, 0x66, 0x00],
        b'O' => [0x3C, 0x66, 0x66, 0x66, 0x66, 0x66, 0x3C, 0x00],
        b'P' => [0x7C, 0x66, 0x66, 0x7C, 0x60, 0x60, 0x60, 0x00],
        b'Q' => [0x3C, 0x66, 0x66, 0x66, 0x6E, 0x3C, 0x0E, 0x00],
        b'R' => [0x7C, 0x66, 0x66, 0x7C, 0x78, 0x6C, 0x66, 0x00],
        b'S' => [0x3C, 0x66, 0x60, 0x3C, 0x06, 0x66, 0x3C, 0x00],
        b'T' => [0x7E, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x00],
        b'U' => [0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x3C, 0x00],
        b'V' => [0x66, 0x66, 0x66, 0x66, 0x66, 0x3C, 0x18, 0x00],
        b'W' => [0x63, 0x63, 0x63, 0x6B, 0x7F, 0x77, 0x63, 0x00],
        b'X' => [0x66, 0x66, 0x3C, 0x18, 0x3C, 0x66, 0x66, 0x00],
        b'Y' => [0x66, 0x66, 0x66, 0x3C, 0x18, 0x18, 0x18, 0x00],
        b'Z' => [0x7E, 0x06, 0x0C, 0x18, 0x30, 0x60, 0x7E, 0x00],
        b'0' => [0x3C, 0x66, 0x6E, 0x76, 0x66, 0x66, 0x3C, 0x00],
        b'1' => [0x18, 0x38, 0x18, 0x18, 0x18, 0x18, 0x7E, 0x00],
        b'2' => [0x3C, 0x66, 0x06, 0x1C, 0x30, 0x60, 0x7E, 0x00],
        b'3' => [0x3C, 0x66, 0x06, 0x1C, 0x06, 0x66, 0x3C, 0x00],
        b'4' => [0x0C, 0x1C, 0x3C, 0x6C, 0x7E, 0x0C, 0x0C, 0x00],
        b'5' => [0x7E, 0x60, 0x7C, 0x06, 0x06, 0x66, 0x3C, 0x00],
        b'6' => [0x3C, 0x60, 0x7C, 0x66, 0x66, 0x66, 0x3C, 0x00],
        b'7' => [0x7E, 0x66, 0x0C, 0x18, 0x18, 0x18, 0x18, 0x00],
        b'8' => [0x3C, 0x66, 0x66, 0x3C, 0x66, 0x66, 0x3C, 0x00],
        b'9' => [0x3C, 0x66, 0x66, 0x3E, 0x06, 0x0C, 0x38, 0x00],
        b'-' => [0x00, 0x00, 0x00, 0x7E, 0x00, 0x00, 0x00, 0x00],
        b'+' => [0x00, 0x18, 0x18, 0x7E, 0x18, 0x18, 0x00, 0x00],
        b':' => [0x00, 0x18, 0x18, 0x00, 0x18, 0x18, 0x00, 0x00],
        b'.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x18, 0x00],
        b'/' => [0x02, 0x06, 0x0C, 0x18, 0x30, 0x60, 0x40, 0x00],
        b'|' => [0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18],
        b'(' => [0x18, 0x30, 0x60, 0x60, 0x60, 0x30, 0x18, 0x00],
        b')' => [0x60, 0x30, 0x18, 0x18, 0x18, 0x30, 0x60, 0x00],
        b'[' => [0x3C, 0x30, 0x30, 0x30, 0x30, 0x30, 0x3C, 0x00],
        b']' => [0x3C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x3C, 0x00],
        b'^' => [0x18, 0x3C, 0x66, 0x00, 0x00, 0x00, 0x00, 0x00],
        b'_' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x7E, 0x00],
        b' ' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        _ => [0x7E, 0x42, 0x42, 0x42, 0x42, 0x42, 0x7E, 0x00],
    }
}


/// 微核心開機顯存接管入口：轉換韌體顯存描述 -> 建立高半核 WC 視窗 -> 鑄造 CSpace Framebuffer 控制碼 -> 繪製測試畫面
#[inline(never)]
pub fn run_boot_framebuffer_bringup<H: ArchHal, A: FrameAllocator>(
    raw: &kernel_hal::FramebufferInfo,
    alloc: &mut A,
) -> Result<(FramebufferRenderReport, bool), &'static str> {
    let source = match raw.firmware {
        abi::BootFirmwareKind::X86LegacyBios => FramebufferFirmwareSource::BiosVbe,
        abi::BootFirmwareKind::Uefi32 | abi::BootFirmwareKind::Uefi64 => {
            if H::user_code_arch_id() == 1 {
                FramebufferFirmwareSource::UefiGop
            } else {
                FramebufferFirmwareSource::Ramfb
            }
        }
        abi::BootFirmwareKind::Sbi => FramebufferFirmwareSource::Ramfb,
        abi::BootFirmwareKind::Unknown => {
            if H::user_code_arch_id() == 1 {
                FramebufferFirmwareSource::UefiGop
            } else {
                FramebufferFirmwareSource::Ramfb
            }
        }
    };

    let arch_label = match H::user_code_arch_id() {
        1 => "x86_64",
        2 => "aarch64",
        3 => "riscv64",
        9 => "loongarch64",
            6 => "riscv32",
        15 => "hexagon",
        _ => "mock",
    };

    let info = FramebufferBootInfo {
        phys_base: raw.phys_addr,
        width: raw.width,
        height: raw.height,
        pitch: raw.pitch,
        bpp: raw.bpp,
        red_mask_size: raw.red_mask_size,
        red_mask_shift: raw.red_mask_shift,
        green_mask_size: raw.green_mask_size,
        green_mask_shift: raw.green_mask_shift,
        blue_mask_size: raw.blue_mask_size,
        blue_mask_shift: raw.blue_mask_shift,
        source,
    };

    let mut fbm = FRAMEBUFFER_MGR.lock();
    fbm.init_and_map_wc::<H, A>(info, None, KERNEL_FB_WC_VADDR, alloc)
        .map_err(|_| "init_and_map_wc failed on hardware framebuffer")?;

    let cap_minted = {
        let mut rt = crate::syscall::KERNEL_RUNTIME.lock();
        fbm.mint_display_cap(
            &mut rt.cspaces[0],
            CapRights::READ
                .union(CapRights::WRITE)
                .union(CapRights::DERIVE)
                .union(CapRights::GRANT)
                .union(CapRights::REVOKE),
        )
        .is_ok()
    };

    let rep = fbm
        .render_boot_test_pattern::<H>(arch_label)
        .map_err(|_| "render_boot_test_pattern failed")?;
    Ok((rep, cap_minted))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cspace::transfer_cap;
    use crate::syscall::{BOOT_TEST_MUTEX, KERNEL_RUNTIME};
    use crate::usermode::{create_isolated_user_pt, USER_SPACE_BASE, USER_SPACE_SIZE};
    use crate::vmm::{VmarFlags, VmmMmuMode};
    use kernel_hal::MockHal;

    struct TrackingAlloc {
        next: PhysAddr,
        freed_addrs: [PhysAddr; 16],
        freed_count: usize,
    }

    impl TrackingAlloc {
        fn new(base: PhysAddr) -> Self {
            Self {
                next: base,
                freed_addrs: [0; 16],
                freed_count: 0,
            }
        }
    }

    impl FrameAllocator for TrackingAlloc {
        fn alloc_frame_4k(&mut self) -> Option<PhysAddr> {
            let p = self.next;
            self.next += PAGE_4K;
            let _ = MockHal::with_phys_frame_mut(p, 12, |b| b.fill(0));
            Some(p)
        }

        fn free_frame_4k(&mut self, paddr: PhysAddr) {
            if self.freed_count < self.freed_addrs.len() {
                self.freed_addrs[self.freed_count] = paddr;
            }
            self.freed_count += 1;
        }
    }

    #[test]
    fn verify_step10a_wc_pte_encoding_across_x86_aarch64_and_riscv64() {
        let mut alloc = TrackingAlloc::new(0x0180_0000);
        let vram_phys: PhysAddr = 0xFD00_0000; // 模擬 > 1GiB HHDM 上限之 PCI BAR0 顯存位址
        MockHal::with_phys_frame_mut(vram_phys, 12, |b| b.fill(0)).unwrap();

        // 1. x86_64 4-level: 驗證 PWT=1 (bit 3), PCD=0 (bit 4), PAT=0 (bit 7), NX=1 (bit 63)
        let pt_x64 = alloc.alloc_frame_4k().unwrap();
        map_contiguous_wc_pages::<MockHal, _>(
            pt_x64,
            VmmMmuMode::X86_64 { levels: 4, nx_enabled: true },
            KERNEL_FB_WC_VADDR,
            vram_phys,
            1,
            false,
            &mut alloc,
        )
        .unwrap();
        let tr_x64 =
            PageTableWalker::translate::<MockHal>(pt_x64, VmmMmuMode::X86_64 { levels: 4, nx_enabled: true }, KERNEL_FB_WC_VADDR)
                .unwrap();
        assert_eq!(tr_x64.paddr, vram_phys);
        assert_ne!(tr_x64.raw_pte & (1u64 << 3), 0, "x86_64 WC must set PWT=1 (PA1)");
        assert_eq!(tr_x64.raw_pte & (1u64 << 4), 0, "x86_64 WC must keep PCD=0");
        assert_ne!(tr_x64.raw_pte & (1u64 << 63), 0, "x86_64 WC must enforce NX=1 (W^X)");

        // 2. AArch64 4K: 驗證 AttrIndx == 2 (MAIR_EL1 0x44 Normal-NC), SH == 0b10, UXN=1, PXN=1
        let pt_arm = alloc.alloc_frame_4k().unwrap();
        map_contiguous_wc_pages::<MockHal, _>(
            pt_arm,
            VmmMmuMode::Aarch64 { levels: 4, normal_attr_idx: 0, device_attr_idx: 0 },
            KERNEL_FB_WC_VADDR,
            vram_phys,
            1,
            false,
            &mut alloc,
        )
        .unwrap();
        let tr_arm = PageTableWalker::translate::<MockHal>(
            pt_arm,
            VmmMmuMode::Aarch64 { levels: 4, normal_attr_idx: 0, device_attr_idx: 0 },
            KERNEL_FB_WC_VADDR,
        )
        .unwrap();
        assert_eq!(tr_arm.paddr, vram_phys);
        assert_eq!((tr_arm.raw_pte >> 2) & 0b111, AARCH64_MAIR_WC_ATTR_IDX);
        assert_eq!((tr_arm.raw_pte >> 8) & 0b11, 0b10);
        assert_ne!(tr_arm.raw_pte & (1u64 << 54), 0, "AArch64 WC must set UXN=1");
        assert_ne!(tr_arm.raw_pte & (1u64 << 53), 0, "AArch64 WC must set PXN=1");

        // 3. RISC-V Sv39: 驗證 PBMT[62:61] == 0 且 X(bit 3) == 0
        let pt_rv = alloc.alloc_frame_4k().unwrap();
        map_contiguous_wc_pages::<MockHal, _>(
            pt_rv,
            VmmMmuMode::Riscv64 { levels: 3 },
            KERNEL_FB_WC_VADDR,
            vram_phys,
            1,
            false,
            &mut alloc,
        )
        .unwrap();
        let tr_rv =
            PageTableWalker::translate::<MockHal>(pt_rv, VmmMmuMode::Riscv64 { levels: 3 }, KERNEL_FB_WC_VADDR)
                .unwrap();
        assert_eq!(tr_rv.paddr, vram_phys);
        assert_eq!(tr_rv.raw_pte & (0b11u64 << 61), 0);
        assert_eq!(tr_rv.raw_pte & (1u64 << 3), 0, "RISC-V WC must clear X bit (W^X)");
    }

    #[test]
    fn verify_step10a_wc_framebuffer_render_pixel_formats_and_cspace_lock_revoke() {
        let _b = BOOT_TEST_MUTEX.lock();
        let mut alloc = TrackingAlloc::new(0x0184_0000);
        let mut rt = KERNEL_RUNTIME.lock();
        rt.reset();

        // 模擬 64x32x32bpp VBE / GOP 顯存 (跨 2 個 4KB 頁，位於 0xFD01_0000)
        let vram_base: PhysAddr = 0xFD01_0000;
        for p in 0..2 {
            MockHal::with_phys_frame_mut(vram_base + p * PAGE_4K, 12, |b| b.fill(0)).unwrap();
        }

        let fb_info = FramebufferBootInfo {
            phys_base: vram_base,
            width: 64,
            height: 32,
            pitch: 256,
            bpp: 32,
            red_mask_size: 8,
            red_mask_shift: 16,
            green_mask_size: 8,
            green_mask_shift: 8,
            blue_mask_size: 8,
            blue_mask_shift: 0,
            source: FramebufferFirmwareSource::BiosVbe,
        };

        // 驗證 BGRX 與 RGB565 像素打包準確無誤
        assert_eq!(fb_info.pack_rgb(0x36, 0x35, 0x59), 0x0036_3559);
        assert_eq!(fb_info.pack_rgb(0xFF, 0xDE, 0x59), 0x00FF_DE59);
        let rgb565_info = FramebufferBootInfo {
            bpp: 16,
            red_mask_size: 5,
            red_mask_shift: 11,
            green_mask_size: 6,
            green_mask_shift: 5,
            blue_mask_size: 5,
            blue_mask_shift: 0,
            ..fb_info
        };
        assert_eq!(rgb565_info.pack_rgb(0xFF, 0x00, 0x00), 0xF800);

        let pt_root = create_isolated_user_pt::<MockHal, _>(&mut alloc).unwrap();
        let mut fbm = FRAMEBUFFER_MGR.lock();
        let pages = fbm
            .init_and_map_wc::<MockHal, _>(fb_info, Some(pt_root), KERNEL_FB_WC_VADDR, &mut alloc)
            .expect("init_and_map_wc failed");
        assert_eq!(pages, 2);

        // 1. 透過 Write-Combining 視窗渲染開機自檢畫面並驗證頂部青色外框像素 (0x0000E5FF)
        let rep = fbm
            .render_boot_test_pattern::<MockHal>("x86_64")
            .expect("render_boot_test_pattern failed");
        assert_eq!(rep.mapped_wc_pages, 2);
        assert!(rep.wc_pte_verified);

        let top_left_px = MockHal::with_phys_frame_mut(vram_base, 12, |vram| {
            u32::from_le_bytes([vram[0], vram[1], vram[2], vram[3]])
        })
        .unwrap();
        assert_eq!(top_left_px, 0x00FF_DE59);

        // 2. 鑄造 CSpace Framebuffer 能力並降權授權予桌面進程 CSpace 1 映射進 User-Mode VMAR
        let root_fb_cap = fbm
            .mint_display_cap(
                &mut rt.cspaces[0],
                CapRights::READ
                    .union(CapRights::WRITE)
                    .union(CapRights::DERIVE)
                    .union(CapRights::GRANT)
                    .union(CapRights::REVOKE),
            )
            .unwrap();
        // 同進程內衍生一個唯讀子控制碼（驗證同 CSpace 級聯撤銷 2 個槽位）+ 跨進程授予 CSpace 1（驗證跨 CSpace 世代作廢）
        let _local_observer_cap = rt.cspaces[0].derive(root_fb_cap, CapRights::READ).unwrap();
        let desktop_fb_cap = {
            let (left, right) = rt.cspaces.split_at_mut(1);
            transfer_cap(
                &left[0],
                &mut right[0],
                root_fb_cap,
                CapRights::READ.union(CapRights::WRITE),
            )
            .unwrap()
        };

        let mut user_vmar = Vmar::new(USER_SPACE_BASE, USER_SPACE_SIZE, VmarFlags::NONE);
        let mapped_va = fbm
            .map_into_user_vmar::<MockHal, _>(
                &rt.cspaces[1],
                desktop_fb_cap,
                &mut user_vmar,
                USER_DEFAULT_FB_WC_VADDR,
                pt_root,
                &mut alloc,
            )
            .expect("map_into_user_vmar failed");
        assert_eq!(mapped_va, USER_DEFAULT_FB_WC_VADDR);
        assert!(
            user_vmar
                .query_perms(USER_DEFAULT_FB_WC_VADDR)
                .unwrap()
                .contains(MapPerms::WRITE_COMBINE)
        );

        // 驗證 W^X：任何嘗試在顯存開 EXEC 之請求必被 VMAR 攔截
        assert!(
            user_vmar
                .map_phys_wc_aperture::<MockHal, _>(
                    vram_base,
                    USER_DEFAULT_FB_WC_VADDR + 0x10000,
                    PAGE_4K,
                    MapPerms::USER.union(MapPerms::READ).union(MapPerms::EXEC),
                    pt_root,
                    MockHal::mmu_mode(),
                    &mut alloc,
                )
                .is_err()
        );

        // 3. 觸發 MDM 鎖屏顯存撤銷：桌面進程之衍生控制碼與 User-Mode MMU 映射即刻失效，且 0 個顯存頁被誤釋放至 PMM！
        let revoked = fbm
            .revoke_user_display_for_lockscreen::<MockHal>(
                &mut rt.cspaces[0],
                root_fb_cap,
                &mut user_vmar,
                USER_DEFAULT_FB_WC_VADDR,
                pt_root,
            )
            .unwrap();
        assert_eq!(revoked, 2);
        assert!(
            PageTableWalker::translate::<MockHal>(
                pt_root,
                MockHal::mmu_mode(),
                USER_DEFAULT_FB_WC_VADDR
            )
            .is_err()
        );
        assert!(
            fbm.map_into_user_vmar::<MockHal, _>(
                &rt.cspaces[1],
                desktop_fb_cap,
                &mut user_vmar,
                USER_DEFAULT_FB_WC_VADDR,
                pt_root,
                &mut alloc,
            )
            .is_err()
        );
        assert_eq!(alloc.freed_count, 0, "VRAM device frames must NEVER be freed into PMM!");

        fbm.unmap_kernel_wc::<MockHal>().unwrap();
        rt.reset();
    }
}
