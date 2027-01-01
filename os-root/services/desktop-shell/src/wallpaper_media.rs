// services/desktop-shell/src/wallpaper_media.rs
// 桌面與鎖定畫面獨立 VFS 圖片及動態影片幀背景管理與合成器整合

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use abi::branding::{RgbColor, RgbaColor};
use services_compositor::{Rect, SceneBuilder};

use crate::image_codec::{
    decode_media_auto, encode_lbv_rgb565_video, encode_png_rgba, pack_argb, DecodedMediaFrame,
    ImageDecodeError, MediaStreamKind,
};
use crate::theme::WallpaperFit;

pub const MAX_WALLPAPER_SRC_DIM: u16 = 2048;
pub const MAX_WALLPAPER_TEX_W: u16 = 480;
pub const MAX_WALLPAPER_TEX_H: u16 = 300;
pub const MAX_WALLPAPER_VIDEO_FRAMES: usize = 32;
pub const MAX_VFS_MEDIA_CATALOG: usize = 6;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WallpaperTarget {
    Desktop,
    LockScreen,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VfsMediaCatalogEntry {
    pub name: String,
    pub path: String,
    pub kind: MediaStreamKind,
}

impl VfsMediaCatalogEntry {
    pub fn classify_filename(name: &str) -> Option<MediaStreamKind> {
        let b = name.as_bytes();
        if ends_ci(b, b".png") {
            Some(MediaStreamKind::StaticPng)
        } else if ends_ci(b, b".apng") {
            Some(MediaStreamKind::AnimatedPng)
        } else if ends_ci(b, b".jpg") || ends_ci(b, b".jpeg") {
            Some(MediaStreamKind::StaticJpeg)
        } else if ends_ci(b, b".bmp") {
            Some(MediaStreamKind::StaticBmp)
        } else if ends_ci(b, b".ppm") {
            Some(MediaStreamKind::StaticPpm)
        } else if ends_ci(b, b".gif") {
            Some(MediaStreamKind::AnimatedGif)
        } else if ends_ci(b, b".avi") {
            Some(MediaStreamKind::VideoMjpegAvi)
        } else if ends_ci(b, b".lbv") || ends_ci(b, b".lvid") {
            Some(MediaStreamKind::VideoLbv)
        } else {
            None
        }
    }
}

fn ends_ci(hay: &[u8], suffix: &[u8]) -> bool {
    if hay.len() < suffix.len() {
        return false;
    }
    hay[hay.len() - suffix.len()..]
        .iter()
        .zip(suffix.iter())
        .all(|(&a, &b)| a.to_ascii_lowercase() == b.to_ascii_lowercase())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadedWallpaperMedia {
    pub name: String,
    pub path: String,
    pub kind: MediaStreamKind,
    pub frames: Vec<DecodedMediaFrame>,
    pub active_frame_idx: usize,
    pub frame_elapsed_ms: u32,
}

impl LoadedWallpaperMedia {
    pub fn from_bytes(path: &str, data: &[u8]) -> Result<Self, ImageDecodeError> {
        let stream = decode_media_auto(
            data,
            MAX_WALLPAPER_SRC_DIM,
            MAX_WALLPAPER_TEX_W,
            MAX_WALLPAPER_TEX_H,
            MAX_WALLPAPER_VIDEO_FRAMES,
        )?;
        let name = path.rsplit('/').next().unwrap_or(path);
        Ok(Self {
            name: String::from(name),
            path: String::from(path),
            kind: stream.kind,
            frames: stream.frames,
            active_frame_idx: 0,
            frame_elapsed_ms: 0,
        })
    }

    pub fn is_animated(&self) -> bool {
        self.frames.len() > 1
    }

    pub fn current_frame(&self) -> Option<&DecodedMediaFrame> {
        if self.frames.is_empty() {
            return None;
        }
        self.frames
            .get(self.active_frame_idx % self.frames.len())
            .or_else(|| self.frames.first())
    }

    pub fn step_ms(&mut self, dt_ms: u32) -> bool {
        if self.frames.len() <= 1 || dt_ms == 0 {
            return false;
        }
        self.frame_elapsed_ms = self.frame_elapsed_ms.saturating_add(dt_ms);
        let mut changed = false;
        let mut guard = 0u8;
        while guard < 8 {
            let dur = self.frames[self.active_frame_idx % self.frames.len()]
                .duration_ms
                .max(16);
            if self.frame_elapsed_ms < dur {
                break;
            }
            self.frame_elapsed_ms -= dur;
            self.active_frame_idx = (self.active_frame_idx + 1) % self.frames.len();
            changed = true;
            guard += 1;
        }
        changed
    }

    /// 根據 `WallpaperFit`（填滿裁切／等比適應／延展／置中）精算目標矩形
    pub fn compute_fit_rect(
        viewport: Rect,
        src_w: u16,
        src_h: u16,
        fit: WallpaperFit,
    ) -> Rect {
        if viewport.is_empty() || src_w == 0 || src_h == 0 {
            return viewport;
        }
        let vw = viewport.w as u64;
        let vh = viewport.h as u64;
        let sw = src_w as u64;
        let sh = src_h as u64;
        match fit {
            WallpaperFit::Stretch => viewport,
            WallpaperFit::Fit => {
                let (rw, rh) = if sw * vh >= sh * vw {
                    (vw, ((sh * vw + sw / 2) / sw).max(1))
                } else {
                    (((sw * vh + sh / 2) / sh).max(1), vh)
                };
                let rw_u = (rw as u32).min(viewport.w);
                let rh_u = (rh as u32).min(viewport.h);
                Rect::new(
                    viewport.x + (viewport.w - rw_u) / 2,
                    viewport.y + (viewport.h - rh_u) / 2,
                    rw_u,
                    rh_u,
                )
            }
            WallpaperFit::Fill => {
                // 等比填滿整個視窗（保持比例、超出部分由外層 clip 裁切）
                let (rw, rh) = if sw * vh >= sh * vw {
                    (((sw * vh + sh / 2) / sh).max(vw), vh)
                } else {
                    (vw, ((sh * vw + sw / 2) / sw).max(vh))
                };
                let rw_u = rw.min(8192) as u32;
                let rh_u = rh.min(8192) as u32;
                let x = if rw_u > viewport.w {
                    viewport.x.saturating_sub((rw_u - viewport.w) / 2)
                } else {
                    viewport.x
                };
                let y = if rh_u > viewport.h {
                    viewport.y.saturating_sub((rh_u - viewport.h) / 2)
                } else {
                    viewport.y
                };
                Rect::new(x, y, rw_u, rh_u)
            }
            WallpaperFit::Center => {
                let cw = (viewport.w * 78 / 100).max(120).min(viewport.w);
                let ch = (viewport.h * 76 / 100).max(90).min(viewport.h);
                let inner = Rect::new(
                    viewport.x + (viewport.w - cw) / 2,
                    viewport.y + (viewport.h - ch) / 2,
                    cw,
                    ch,
                );
                Self::compute_fit_rect(inner, src_w, src_h, WallpaperFit::Fit)
            }
        }
    }

    /// 將當前圖片或動態影片幀合成至 `SceneBuilder`，並自動裁切與疊加護眼暗化層
    pub fn render_to_scene<'a>(
        &'a self,
        scene: &mut SceneBuilder<'a>,
        viewport: Rect,
        fit: WallpaperFit,
        matte: RgbColor,
        dim_alpha: u8,
    ) -> bool {
        let Some(frame) = self.current_frame() else {
            return false;
        };
        if viewport.is_empty() {
            return false;
        }
        let saved = scene.intersect_clip_rect(viewport);
        if matches!(fit, WallpaperFit::Fit | WallpaperFit::Center) {
            scene.solid_rect(viewport, matte);
        }
        let target = Self::compute_fit_rect(viewport, frame.width, frame.height, fit);
        scene.rgba_surface(target, frame.width, frame.height, &frame.pixels, 0, 255);
        if dim_alpha > 0 {
            scene.alpha_rect(viewport, RgbaColor::rgba(0x07, 0x06, 0x14, dim_alpha));
        }
        scene.restore_clip(saved);
        true
    }
}

// =========================================================================
// 內建真實編碼之示範圖片 (.png) 與動態影片 (.lbv) 背景資產
// =========================================================================

pub fn build_reference_cyber_horizon_png() -> Vec<u8> {
    let w = 160u16;
    let h = 96u16;
    let mut px = vec![0u32; (w as usize) * (h as usize)];
    for y in 0..(h as usize) {
        for x in 0..(w as usize) {
            let t = (y * 255) / (h as usize - 1);
            let wave = (((x * 3 + y * 2) % 64) as i32 - 32).abs() as u32;
            let r = (14 + (t as u32 * 54) / 255 + (wave / 6)).min(255) as u8;
            let g = (20 + (t as u32 * 110) / 255 + (wave / 4)).min(255) as u8;
            let b = (48 + (t as u32 * 168) / 255).min(255) as u8;
            // 地平線光環
            let dx = x as i32 - 80;
            let dy = y as i32 - 48;
            let d2 = dx * dx + dy * dy;
            let col = if d2 < 260 {
                let glow = ((260 - d2) * 140 / 260) as u8;
                pack_argb(
                    255,
                    r.saturating_add(glow),
                    g.saturating_add(glow / 2),
                    b.saturating_add(glow / 3),
                )
            } else {
                pack_argb(255, r, g, b)
            };
            px[y * (w as usize) + x] = col;
        }
    }
    encode_png_rgba(w, h, &px)
}

pub fn build_reference_aurora_flow_lbv() -> Vec<u8> {
    let w = 128u16;
    let h = 72u16;
    let nframes = 6usize;
    let mut frames = Vec::with_capacity(nframes);
    for f in 0..nframes {
        let mut px = vec![0u32; (w as usize) * (h as usize)];
        let phase = (f as i32) * 20;
        for y in 0..(h as usize) {
            for x in 0..(w as usize) {
                let band_center = 24 + (((x as i32 + phase) % 64) - 32).abs() / 3;
                let dist = (y as i32 - band_center).abs();
                let aurora = (22 - dist).max(0) as u32;
                let base_r = 10 + (y as u32 * 18) / (h as u32);
                let base_g = 12 + (y as u32 * 26) / (h as u32);
                let base_b = 34 + (y as u32 * 48) / (h as u32);
                let r = (base_r + aurora * 5).min(255) as u8;
                let g = (base_g + aurora * 9).min(255) as u8;
                let b = (base_b + aurora * 7).min(255) as u8;
                px[y * (w as usize) + x] = pack_argb(255, r, g, b);
            }
        }
        frames.push(px);
    }
    encode_lbv_rgb565_video(w, h, 80, &frames)
}

#[derive(Clone, Debug)]
pub struct WallpaperMediaManager {
    pub desktop_media: Option<LoadedWallpaperMedia>,
    pub lock_media: Option<LoadedWallpaperMedia>,
    pub vfs_catalog: Vec<VfsMediaCatalogEntry>,
    pub pending_desktop_load_path: Option<String>,
    pub pending_lock_load_path: Option<String>,
    pub pending_vfs_rescan: bool,
    pub status_line1: String,
    pub status_line2: String,
}

impl Default for WallpaperMediaManager {
    fn default() -> Self {
        let mut m = Self {
            desktop_media: None,
            lock_media: None,
            vfs_catalog: Vec::new(),
            pending_desktop_load_path: None,
            pending_lock_load_path: None,
            pending_vfs_rescan: false,
            status_line1: String::new(),
            status_line2: String::new(),
        };
        m.reset_default_catalog();
        m.rebuild_status_lines();
        m
    }
}

impl WallpaperMediaManager {
    pub fn reset_default_catalog(&mut self) {
        self.vfs_catalog.clear();
        self.vfs_catalog.push(VfsMediaCatalogEntry {
            name: String::from("Aurora Flow Dynamic Video (.lbv)"),
            path: String::from("/sys/wallpapers/aurora_flow.lbv"),
            kind: MediaStreamKind::VideoLbv,
        });
        self.vfs_catalog.push(VfsMediaCatalogEntry {
            name: String::from("Cyber Horizon HD (.png)"),
            path: String::from("/sys/wallpapers/cyber_horizon.png"),
            kind: MediaStreamKind::StaticPng,
        });
    }

    pub fn on_preset_selected(&mut self, target: WallpaperTarget, preset_path: &str) {
        match target {
            WallpaperTarget::Desktop => {
                if self
                    .desktop_media
                    .as_ref()
                    .map(|m| m.path.as_str())
                    != Some(preset_path)
                {
                    self.desktop_media = None;
                }
                self.pending_desktop_load_path = None;
            }
            WallpaperTarget::LockScreen => {
                if self.lock_media.as_ref().map(|m| m.path.as_str()) != Some(preset_path) {
                    self.lock_media = None;
                }
                self.pending_lock_load_path = None;
            }
        }
        self.rebuild_status_lines();
    }

    pub fn select_catalog_entry(&mut self, target: WallpaperTarget, idx: usize) -> Option<String> {
        let entry = self.vfs_catalog.get(idx)?.clone();
        let builtin = match entry.path.as_str() {
            "/sys/wallpapers/aurora_flow.lbv" => {
                LoadedWallpaperMedia::from_bytes(entry.path.as_str(), &build_reference_aurora_flow_lbv())
                    .ok()
            }
            "/sys/wallpapers/cyber_horizon.png" => {
                LoadedWallpaperMedia::from_bytes(entry.path.as_str(), &build_reference_cyber_horizon_png())
                    .ok()
            }
            _ => None,
        };
        if let Some(media) = builtin {
            self.install_media(target, media);
        }
        match target {
            WallpaperTarget::Desktop => self.pending_desktop_load_path = Some(entry.path.clone()),
            WallpaperTarget::LockScreen => self.pending_lock_load_path = Some(entry.path.clone()),
        }
        Some(entry.path)
    }

    pub fn install_media(&mut self, target: WallpaperTarget, media: LoadedWallpaperMedia) {
        match target {
            WallpaperTarget::Desktop => self.desktop_media = Some(media),
            WallpaperTarget::LockScreen => self.lock_media = Some(media),
        }
        self.rebuild_status_lines();
    }

    pub fn install_bytes(
        &mut self,
        target: WallpaperTarget,
        path: &str,
        data: &[u8],
    ) -> Result<(), ImageDecodeError> {
        let media = LoadedWallpaperMedia::from_bytes(path, data)?;
        self.install_media(target, media);
        Ok(())
    }

    pub fn sync_discovered_vfs_media(&mut self, discovered: &[VfsMediaCatalogEntry]) {
        self.reset_default_catalog();
        for item in discovered {
            if self.vfs_catalog.len() >= MAX_VFS_MEDIA_CATALOG {
                break;
            }
            if !self.vfs_catalog.iter().any(|e| e.path == item.path) {
                self.vfs_catalog.push(item.clone());
            }
        }
        self.rebuild_status_lines();
    }

    pub fn is_desktop_animated(&self) -> bool {
        self.desktop_media
            .as_ref()
            .map(|m| m.is_animated())
            .unwrap_or(false)
    }

    pub fn is_lock_animated(&self) -> bool {
        self.lock_media
            .as_ref()
            .map(|m| m.is_animated())
            .unwrap_or(false)
    }

    pub fn step_desktop_ms(&mut self, dt_ms: u32) -> bool {
        self.desktop_media
            .as_mut()
            .map(|m| m.step_ms(dt_ms))
            .unwrap_or(false)
    }

    pub fn step_lock_ms(&mut self, dt_ms: u32) -> bool {
        self.lock_media
            .as_mut()
            .map(|m| m.step_ms(dt_ms))
            .unwrap_or(false)
    }

    pub fn rebuild_status_lines(&mut self) {
        self.status_line1 = if let Some(ref dm) = self.desktop_media {
            let (w, h) = dm
                .current_frame()
                .map(|f| (f.width, f.height))
                .unwrap_or((0, 0));
            format!(
                "桌面媒體：{} [{}] {}x{} · {} 幀",
                dm.name,
                dm.kind.badge(),
                w,
                h,
                dm.frames.len()
            )
        } else {
            String::from("桌面背景：使用內建極光漸層預設（可於下方套用 VFS 圖片或影片）")
        };

        self.status_line2 = if let Some(ref lm) = self.lock_media {
            let (w, h) = lm
                .current_frame()
                .map(|f| (f.width, f.height))
                .unwrap_or((0, 0));
            format!(
                "鎖屏媒體：{} [{}] {}x{} · {} 幀",
                lm.name,
                lm.kind.badge(),
                w,
                h,
                lm.frames.len()
            )
        } else {
            String::from("鎖屏背景：獨立使用預設極光幕簾（支援獨立套用 VFS 圖片或動態影片）")
        };
    }
}
