// services/compositor/src/lib.rs
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;
use alloc::vec::Vec;

use abi::branding::{LiberatePalette, RgbColor, RgbaColor};

pub use services_font::{
    global_registered_face_count, register_global_font_bytes, register_global_noto_cjk_ttc,
    set_global_cjk_region, CjkRegion, FontFamily, FontWeight, RasterizedGlyph, TextStyle,
};

pub const BODY_LINE_HEIGHT: u32 = 18;
pub const HEADING_LINE_HEIGHT: u32 = 28;

/// 分層圖形合成後端等級：向下相容 Pentium III VBE / GOP 線性顯存，向上原生對接 VirtIO-GPU 與現代 3D GPU
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RenderBackendTier {
    SoftwareVbeGop = 0, // Pentium III VBE 2.0/3.0, UEFI GOP, ramfb 通用掃描線後端
    VirtioGpu2d = 1,    // VirtIO-GPU 2D Resource / DMA Transfer 硬體加速
    HardwareGpu3d = 2,  // Virgl / PCIe 原生 GPU 命令佇列與零拷貝表面合成
}

impl RenderBackendTier {
    #[inline]
    pub const fn virtio_gpu_2d() -> Self {
        Self::VirtioGpu2d
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::SoftwareVbeGop => "VBE/GOP Software",
            Self::VirtioGpu2d => "VirtIO-GPU 2D DMA",
            Self::HardwareGpu3d => "Hardware GPU 3D",
        }
    }
}

#[inline]
pub const fn style_for_scale(scale: u8) -> TextStyle {
    match scale {
        0 | 1 => TextStyle::UI_BODY,
        2 => TextStyle::UI_HEADING,
        3 => TextStyle::UI_TITLE,
        4 => TextStyle::UI_DISPLAY_LG,
        _ => TextStyle::UI_CLOCK_HERO,
    }
}

#[inline]
pub const fn mono_style_for_scale(scale: u8) -> TextStyle {
    if scale <= 1 {
        TextStyle::MONO_BODY
    } else {
        TextStyle {
            family: FontFamily::Mono,
            weight: FontWeight::Bold,
            size_px: 19,
            line_height: 28,
        }
    }
}


pub const Q16_ONE: i32 = 65_536;
pub const MAX_DIRTY_RECTS: usize = 8;
pub const MAX_SCENE_CMDS: usize = usize::MAX;
const L1_STRIP_WIDTH: usize = 1024;

// ============================================================================
// 1. 非線性動畫引擎（Windows 8 Quartic Ease-Out + Cubic-Bezier + 可中斷阻尼彈簧）
// ============================================================================

#[inline]
pub const fn ease_out_quart_q16(t_q16: i32) -> i32 {
    if t_q16 <= 0 {
        return 0;
    }
    if t_q16 >= Q16_ONE {
        return Q16_ONE;
    }
    let inv = (Q16_ONE - t_q16) as i64;
    let inv2 = (inv * inv) >> 16;
    let inv4 = ((inv2 * inv2) >> 16) as i32;
    Q16_ONE - inv4
}

#[inline]
pub const fn cubic_bezier_1d_q16(t_q16: i32, p1_q16: i32, p2_q16: i32) -> i32 {
    if t_q16 <= 0 {
        return 0;
    }
    if t_q16 >= Q16_ONE {
        return Q16_ONE;
    }
    let t = t_q16 as i64;
    let u = (Q16_ONE - t_q16) as i64;
    let u2 = (u * u) >> 16;
    let t2 = (t * t) >> 16;
    let t3 = (t2 * t) >> 16;

    let term1 = (((3 * u2 * t) >> 16) * (p1_q16 as i64)) >> 16;
    let term2 = (((3 * u * t2) >> 16) * (p2_q16 as i64)) >> 16;
    (term1 + term2 + t3) as i32
}

#[inline]
pub const fn lerp_i32_q16(from: i32, to: i32, progress_q16: i32) -> i32 {
    let p = if progress_q16 < 0 {
        0
    } else if progress_q16 > Q16_ONE {
        Q16_ONE
    } else {
        progress_q16
    } as i64;
    from + ((((to - from) as i64) * p) >> 16) as i32
}

#[inline]
pub const fn lerp_unclamped_i32_q16(from: i32, to: i32, progress_q16: i32) -> i32 {
    from + ((((to - from) as i64) * (progress_q16 as i64)) >> 16) as i32
}

/// 視窗開啟微回彈曲線：模擬 macOS / iOS 視窗彈出之 ~2.7% 輕盈彈性過衝並柔和收斂至 1.0
#[inline]
pub const fn ease_out_back_subtle_q16(t_q16: i32) -> i32 {
    if t_q16 <= 0 {
        return 0;
    }
    if t_q16 >= Q16_ONE {
        return Q16_ONE;
    }
    cubic_bezier_1d_q16(t_q16, 29_491, 77_332)
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Spring1D {
    pos_q16: i64,
    vel_q16: i64,
    target_q16: i64,
    stiffness_k: i64,
    damping_c: i64,
}

impl Spring1D {
    pub const fn new_snappy_ui(initial_px: i32) -> Self {
        let init_q = (initial_px as i64) * (Q16_ONE as i64);
        Self {
            pos_q16: init_q,
            vel_q16: 0,
            target_q16: init_q,
            stiffness_k: 280,
            damping_c: 34,
        }
    }

    pub const fn new_custom(initial_px: i32, stiffness_k: i64, damping_c: i64) -> Self {
        let init_q = (initial_px as i64) * (Q16_ONE as i64);
        Self {
            pos_q16: init_q,
            vel_q16: 0,
            target_q16: init_q,
            stiffness_k,
            damping_c,
        }
    }

    #[inline]
    pub fn snap_to(&mut self, px: i32) {
        let q = (px as i64) * (Q16_ONE as i64);
        self.pos_q16 = q;
        self.target_q16 = q;
        self.vel_q16 = 0;
    }

    #[inline]
    pub fn set_target(&mut self, target_px: i32) {
        self.target_q16 = (target_px as i64) * (Q16_ONE as i64);
    }

    /// 注入瞬間速度脈衝（px/s），供滑鼠離開按鈕時觸發一次果凍回彈拉伸
    #[inline]
    pub fn add_impulse_px(&mut self, vel_px_per_sec: i32) {
        let delta_q = (vel_px_per_sec as i64) * (Q16_ONE as i64);
        self.vel_q16 = self.vel_q16.saturating_add(delta_q);
    }

    #[inline]
    pub const fn position_px(&self) -> i32 {
        ((self.pos_q16 + 32_768) >> 16) as i32
    }

    #[inline]
    pub const fn target_px(&self) -> i32 {
        (self.target_q16 >> 16) as i32
    }

    #[inline]
    pub const fn velocity_q16(&self) -> i64 {
        self.vel_q16
    }

    #[inline]
    pub const fn is_settled(&self) -> bool {
        let diff = (self.pos_q16 - self.target_q16).abs();
        diff < 32_768 && self.vel_q16.abs() < (Q16_ONE as i64) * 4
    }

    pub fn step_ms(&mut self, dt_ms: u32) -> i32 {
        let mut rem = dt_ms.min(250);
        while rem > 0 {
            let step = rem.min(4) as i64;
            rem -= step as u32;
            let disp = self.pos_q16 - self.target_q16;
            let accel = -self.stiffness_k * disp - self.damping_c * self.vel_q16;
            self.vel_q16 += (accel * step) / 1000;
            self.pos_q16 += (self.vel_q16 * step) / 1000;
        }
        if self.is_settled() {
            self.pos_q16 = self.target_q16;
            self.vel_q16 = 0;
        }
        self.position_px()
    }
}


/// 按鈕懸浮放大與接近邊緣時之非對稱果凍拉扯幾何參數（純整數定點運算）
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct JellyParams {
    /// 懸浮等比放大千分比 (1000 = 1.00x, 1080 = 1.08x)
    pub scale_permille: u16,
    /// 整體磁吸微位移 (像素)
    pub shift_x: i16,
    pub shift_y: i16,
    /// 朝向滑鼠邊緣之非對稱果凍弧形拉扯量 (像素，正值向右/下凸出，負值向左/上凸出)
    pub pull_x: i16,
    pub pull_y: i16,
    /// 滑鼠焦點座標（決定果凍弧形凸起之波峰位置）
    pub focus_x: i16,
    pub focus_y: i16,
}

impl JellyParams {
    pub const IDENTITY: Self = Self {
        scale_permille: 1000,
        shift_x: 0,
        shift_y: 0,
        pull_x: 0,
        pull_y: 0,
        focus_x: 0,
        focus_y: 0,
    };

    #[inline]
    pub const fn is_identity(&self) -> bool {
        self.scale_permille == 1000
            && self.shift_x == 0
            && self.shift_y == 0
            && self.pull_x == 0
            && self.pull_y == 0
    }

    /// 按鈕內部文字與圖示跟隨磁吸果凍之微偏移量
    #[inline]
    pub const fn content_offset(&self) -> (i32, i32) {
        (
            (self.shift_x as i32) + ((self.pull_x as i32) / 3),
            (self.shift_y as i32) + ((self.pull_y as i32) / 3),
        )
    }

    /// 計算按鈕套用當前果凍縮放與微偏移後之實際命中矩形（對齊繪製與熱區）
    #[inline]
    pub const fn transform_rect(&self, rect: Rect) -> Rect {
        if rect.w == 0 || rect.h == 0 || self.is_identity() {
            return rect;
        }
        let nw_raw = (((rect.w as u32) * (self.scale_permille as u32) + 500) / 1000) as i32;
        let nh_raw = (((rect.h as u32) * (self.scale_permille as u32) + 500) / 1000) as i32;
        let nw = if nw_raw < 4 { 4 } else { nw_raw };
        let nh = if nh_raw < 4 { 4 } else { nh_raw };
        let dw = nw - (rect.w as i32);
        let dh = nh - (rect.h as i32);
        let mut x0 = (rect.x as i32) - dw / 2 + (self.shift_x as i32);
        let mut y0 = (rect.y as i32) - dh / 2 + (self.shift_y as i32);
        let mut w_out = nw;
        let mut h_out = nh;
        let px = self.pull_x as i32;
        let py = self.pull_y as i32;
        if px > 0 {
            w_out += px / 2;
        } else if px < 0 {
            let ext = (-px) / 2;
            x0 -= ext;
            w_out += ext;
        }
        if py > 0 {
            h_out += py / 2;
        } else if py < 0 {
            let ext = (-py) / 2;
            y0 -= ext;
            h_out += ext;
        }
        if x0 < 0 {
            w_out = if w_out + x0 > 1 { w_out + x0 } else { 1 };
            x0 = 0;
        }
        if y0 < 0 {
            h_out = if h_out + y0 > 1 { h_out + y0 } else { 1 };
            y0 = 0;
        }
        Rect::new(x0 as u32, y0 as u32, w_out as u32, h_out as u32)
    }

    /// 同步縮放並偏移按鈕內部向量圖示，令圖示與果凍底框渾然一體
    #[inline]
    pub const fn transform_icon(&self, x: u32, y: u32, size: u16) -> (u32, u32, u16) {
        let raw_sz = (((size as u32) * (self.scale_permille as u32) + 500) / 1000) as u16;
        let new_sz = if raw_sz < 8 { 8 } else { raw_sz };
        let diff = (new_sz as i32) - (size as i32);
        let (ox, oy) = self.content_offset();
        let nx = (x as i32) - (diff / 2) + ox;
        let ny = (y as i32) - (diff / 2) + oy;
        (
            if nx < 0 { 0 } else { nx as u32 },
            if ny < 0 { 0 } else { ny as u32 },
            new_sz,
        )
    }
}

/// 計算包含懸浮放大與果凍拉扯最大外擴邊界之安全髒矩形（供局部重繪零殘影更新）
#[inline]
pub fn jelly_outer_bounds(rect: Rect, jp: JellyParams) -> Rect {
    if rect.is_empty() {
        return Rect::EMPTY;
    }
    let scale_pad_x = ((rect.w * 14) / 100).max(6);
    let scale_pad_y = ((rect.h * 14) / 100).max(6);
    let pad_x = scale_pad_x + (jp.shift_x.unsigned_abs() as u32) + (jp.pull_x.unsigned_abs() as u32) + 3;
    let pad_y = scale_pad_y + (jp.shift_y.unsigned_abs() as u32) + (jp.pull_y.unsigned_abs() as u32) + 3;
    Rect::new(
        rect.x.saturating_sub(pad_x),
        rect.y.saturating_sub(pad_y),
        rect.w.saturating_add(pad_x * 2),
        rect.h.saturating_add(pad_y * 2),
    )
}

/// 單一互動按鈕之欠阻尼果凍彈簧追蹤器（k=420, c=22，滑鼠離開邊緣時具真實果凍回彈感）
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct JellySlot {
    scale_spring: Spring1D,
    shift_x_spring: Spring1D,
    shift_y_spring: Spring1D,
    pull_x_spring: Spring1D,
    pull_y_spring: Spring1D,
    focus_x: i16,
    focus_y: i16,
    engaged: bool,
}

impl Default for JellySlot {
    fn default() -> Self {
        Self::new()
    }
}

impl JellySlot {
    pub const PROXIMITY_PX: i32 = 14;

    pub const fn new() -> Self {
        Self {
            scale_spring: Spring1D::new_custom(1000, 420, 24),
            shift_x_spring: Spring1D::new_custom(0, 420, 22),
            shift_y_spring: Spring1D::new_custom(0, 420, 22),
            pull_x_spring: Spring1D::new_custom(0, 440, 20),
            pull_y_spring: Spring1D::new_custom(0, 440, 20),
            focus_x: 0,
            focus_y: 0,
            engaged: false,
        }
    }

    pub fn reset(&mut self) {
        *self = Self::new();
    }

    #[inline]
    const fn clamp_i32(v: i32, lo: i32, hi: i32) -> i32 {
        if v < lo {
            lo
        } else if v > hi {
            hi
        } else {
            v
        }
    }

    #[inline]
    pub const fn params(&self) -> JellyParams {
        JellyParams {
            scale_permille: Self::clamp_i32(self.scale_spring.position_px(), 850, 1250) as u16,
            shift_x: Self::clamp_i32(self.shift_x_spring.position_px(), -12, 12) as i16,
            shift_y: Self::clamp_i32(self.shift_y_spring.position_px(), -12, 12) as i16,
            pull_x: Self::clamp_i32(self.pull_x_spring.position_px(), -14, 14) as i16,
            pull_y: Self::clamp_i32(self.pull_y_spring.position_px(), -12, 12) as i16,
            focus_x: self.focus_x,
            focus_y: self.focus_y,
        }
    }

    #[inline]
    pub const fn is_active_or_settling(&self) -> bool {
        self.engaged
            || !self.scale_spring.is_settled()
            || !self.shift_x_spring.is_settled()
            || !self.shift_y_spring.is_settled()
            || !self.pull_x_spring.is_settled()
            || !self.pull_y_spring.is_settled()
    }

    /// 根據滑鼠座標 `(mx, my)` 與按鈕原始 `rect` 更新懸浮放大與邊緣果凍拉扯目標（回傳是否需要追蹤重繪）
    pub fn update_pointer(&mut self, rect: Rect, mx: i32, my: i32, enabled: bool) -> bool {
        if !enabled || rect.is_empty() {
            let was_active = !self.params().is_identity();
            if was_active {
                self.reset();
            }
            return was_active;
        }

        let rx0 = rect.x as i32;
        let ry0 = rect.y as i32;
        let rx1 = rect.right() as i32;
        let ry1 = rect.bottom() as i32;

        let dx_out = if mx < rx0 {
            rx0 - mx
        } else if mx >= rx1 {
            mx - rx1 + 1
        } else {
            0
        };
        let dy_out = if my < ry0 {
            ry0 - my
        } else if my >= ry1 {
            my - ry1 + 1
        } else {
            0
        };
        let out_dist = dx_out.max(dy_out);

        let cx = rx0 + (rect.w as i32) / 2;
        let cy = ry0 + (rect.h as i32) / 2;
        let hw = ((rect.w as i32) / 2).max(1);
        let hh = ((rect.h as i32) / 2).max(1);

        // 僅在滑鼠位於按鈕內部時維持克制微放大（無靠近磁吸拉長，防止鄰近按鈕重疊）
        if out_dist > 0 {
            let was_engaged = self.engaged;
            self.engaged = false;
            self.scale_spring.set_target(1000);
            self.shift_x_spring.set_target(0);
            self.shift_y_spring.set_target(0);
            self.pull_x_spring.set_target(0);
            self.pull_y_spring.set_target(0);
            if was_engaged {
                // 由按鈕移出一刻觸發朝移出方向之彈性果凍拉伸回彈
                let fx = mx.clamp(rx0, rx1.saturating_sub(1));
                let fy = my.clamp(ry0, ry1.saturating_sub(1));
                self.focus_x = fx.clamp(-16_000, 16_000) as i16;
                self.focus_y = fy.clamp(-16_000, 16_000) as i16;
                let nx_q8 = (((mx - cx) * 256) / hw).clamp(-256, 256);
                let ny_q8 = (((my - cy) * 256) / hh).clamp(-256, 256);
                self.pull_x_spring.snap_to(0);
                self.pull_y_spring.snap_to(0);
                self.pull_x_spring.add_impulse_px((nx_q8 * 175) / 256);
                self.pull_y_spring.add_impulse_px((ny_q8 * 145) / 256);
                self.shift_x_spring.add_impulse_px((nx_q8 * 32) / 256);
                self.shift_y_spring.add_impulse_px((ny_q8 * 28) / 256);
                return true;
            }
            return self.is_active_or_settling();
        }

        self.engaged = true;
        self.focus_x = mx.clamp(-16_000, 16_000) as i16;
        self.focus_y = my.clamp(-16_000, 16_000) as i16;

        let max_dim = rect.w.max(rect.h);
        let max_scale_boost: i32 = if max_dim <= 64 {
            48 // 小圖示／圓鈕放大 ~4.8%，保留安全間距避免重疊
        } else if max_dim <= 190 {
            34 // 中型膠囊按鈕放大 ~3.4%
        } else {
            16 // 寬幅設定列放大 ~1.6%
        };
        self.scale_spring.set_target(1000 + max_scale_boost);
        self.shift_x_spring.set_target(0);
        self.shift_y_spring.set_target(0);
        self.pull_x_spring.set_target(0);
        self.pull_y_spring.set_target(0);
        true
    }

    pub fn step_ms(&mut self, dt_ms: u32) -> bool {
        let mut moving = false;
        if !self.scale_spring.is_settled() {
            self.scale_spring.step_ms(dt_ms);
            moving = true;
        }
        if !self.shift_x_spring.is_settled() {
            self.shift_x_spring.step_ms(dt_ms);
            moving = true;
        }
        if !self.shift_y_spring.is_settled() {
            self.shift_y_spring.step_ms(dt_ms);
            moving = true;
        }
        if !self.pull_x_spring.is_settled() {
            self.pull_x_spring.step_ms(dt_ms);
            moving = true;
        }
        if !self.pull_y_spring.is_settled() {
            self.pull_y_spring.step_ms(dt_ms);
            moving = true;
        }
        moving
    }
}

// ============================================================================
// 2. 幾何矩形與髒矩形追蹤器（DirtyRegionSet）
// ============================================================================

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Rect {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}

impl Rect {
    pub const EMPTY: Self = Self {
        x: 0,
        y: 0,
        w: 0,
        h: 0,
    };

    #[inline]
    pub const fn new(x: u32, y: u32, w: u32, h: u32) -> Self {
        Self { x, y, w, h }
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.w == 0 || self.h == 0
    }

    #[inline]
    pub const fn right(&self) -> u32 {
        self.x.saturating_add(self.w)
    }

    #[inline]
    pub const fn bottom(&self) -> u32 {
        self.y.saturating_add(self.h)
    }

    #[inline]
    pub const fn contains_point(&self, px: i32, py: i32) -> bool {
        if px < 0 || py < 0 || self.w == 0 || self.h == 0 {
            return false;
        }
        let ux = px as u32;
        let uy = py as u32;
        ux >= self.x && ux < self.right() && uy >= self.y && uy < self.bottom()
    }

    #[inline]
    pub const fn inset(&self, pad: u32) -> Self {
        if self.w <= pad * 2 || self.h <= pad * 2 {
            return Self::EMPTY;
        }
        Self::new(self.x + pad, self.y + pad, self.w - pad * 2, self.h - pad * 2)
    }

    pub fn intersect(self, other: Self) -> Self {
        if self.is_empty() || other.is_empty() {
            return Self::EMPTY;
        }
        let x0 = self.x.max(other.x);
        let y0 = self.y.max(other.y);
        let x1 = self.right().min(other.right());
        let y1 = self.bottom().min(other.bottom());
        if x1 <= x0 || y1 <= y0 {
            Self::EMPTY
        } else {
            Self::new(x0, y0, x1 - x0, y1 - y0)
        }
    }

    pub fn union(self, other: Self) -> Self {
        if self.is_empty() {
            return other;
        }
        if other.is_empty() {
            return self;
        }
        let x0 = self.x.min(other.x);
        let y0 = self.y.min(other.y);
        let x1 = self.right().max(other.right());
        let y1 = self.bottom().max(other.bottom());
        Self::new(x0, y0, x1 - x0, y1 - y0)
    }
}

pub struct DirtyRegionSet {
    bounds: Rect,
    count: usize,
    rects: [Rect; MAX_DIRTY_RECTS],
}

impl DirtyRegionSet {
    pub const fn new(width: u32, height: u32) -> Self {
        Self {
            bounds: Rect::new(0, 0, width, height),
            count: 0,
            rects: [Rect::EMPTY; MAX_DIRTY_RECTS],
        }
    }

    pub fn clear(&mut self) {
        self.count = 0;
    }

    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn rects(&self) -> &[Rect] {
        &self.rects[..self.count]
    }

    /// 取得當前幀所有髒矩形之總包圍盒，供視錐剔除（Dirty-Frustum Culling）快速跳過無交集視窗
    pub fn bounding_box(&self) -> Rect {
        let mut acc = Rect::EMPTY;
        for r in &self.rects[..self.count] {
            acc = acc.union(*r);
        }
        acc
    }

    pub fn mark_full(&mut self) {
        if !self.bounds.is_empty() {
            self.rects[0] = self.bounds;
            self.count = 1;
        }
    }

    pub fn mark_dirty(&mut self, r: Rect) {
        let clipped = r.intersect(self.bounds);
        if clipped.is_empty() {
            return;
        }
        for existing in &mut self.rects[..self.count] {
            if !existing.intersect(clipped).is_empty() {
                *existing = existing.union(clipped);
                return;
            }
        }
        if self.count < MAX_DIRTY_RECTS {
            self.rects[self.count] = clipped;
            self.count += 1;
        } else {
            self.rects[MAX_DIRTY_RECTS - 1] = self.rects[MAX_DIRTY_RECTS - 1].union(clipped);
        }
    }
}

/// 視窗遮擋剔除（Occlusion Culling）幾何分割器：
/// 以無重疊子矩形集合精確追蹤視窗扣除所有上層不透明遮擋面後剩餘之可見範圍
#[derive(Clone, Debug)]
pub struct VisibleRegion {
    rects: Vec<Rect>,
}

impl VisibleRegion {
    pub fn from_rect(initial: Rect) -> Self {
        let mut rects = Vec::new();
        if !initial.is_empty() {
            rects.push(initial);
        }
        Self { rects }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.rects.is_empty()
    }

    #[inline]
    pub fn rects(&self) -> &[Rect] {
        &self.rects
    }

    pub fn bounding_box(&self) -> Rect {
        let mut acc = Rect::EMPTY;
        for r in &self.rects {
            acc = acc.union(*r);
        }
        acc
    }

    /// 從可見區域中精確扣除上層不透明遮擋矩形 `occluder`（保持子矩形互不重疊）
    pub fn subtract(&mut self, occluder: Rect) {
        if occluder.is_empty() || self.rects.is_empty() {
            return;
        }
        let mut next = Vec::with_capacity(self.rects.len() + 3);
        for &r in &self.rects {
            let inter = r.intersect(occluder);
            if inter.is_empty() {
                next.push(r);
                continue;
            }
            if inter.y > r.y {
                next.push(Rect::new(r.x, r.y, r.w, inter.y - r.y));
            }
            if inter.bottom() < r.bottom() {
                next.push(Rect::new(
                    r.x,
                    inter.bottom(),
                    r.w,
                    r.bottom() - inter.bottom(),
                ));
            }
            if inter.x > r.x {
                next.push(Rect::new(r.x, inter.y, inter.x - r.x, inter.h));
            }
            if inter.right() < r.right() {
                next.push(Rect::new(
                    inter.right(),
                    inter.y,
                    r.right() - inter.right(),
                    inter.h,
                ));
            }
        }
        self.rects = next;
    }
}

// ============================================================================
// 3. 現代幾何圖示、SDF 抗鋸齒圓角、環境陰影與 2D 極光網格合成引擎
// ============================================================================

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum UiIconKind {
    LiberateTiles = 0, // 左下角 Taskbar Start / Launchpad 標誌與頂部品牌徽章
    SearchGlass = 1,   // 抗鋸齒搜尋放大鏡
    WifiSignal = 2,    // 現代扇形 Wi-Fi 指示
    VolumeWave = 3,    // 喇叭與聲波
    ControlSliders = 4,// macOS 風格控制中心雙撥桿
    FolderGlyph = 5,   // 檔案管理員圖示
    TerminalGlyph = 6, // 終端機 `>_` 圖示
    CodeGlyph = 7,     // 開發工具雙尖括號圖示
    StoreBag = 8,      // 應用程式商店圖示
    ShieldLock = 9,    // LB Guard / MDM 安全盾牌
    GlobeBrowser = 10, // 瀏覽器圓球圖示
    HomeGlyph = 11,    // 回到桌面圖示
    BackChevron = 12,  // 返回箭咀
    PaletteSpark = 13, // 個人化主題圖示
    PointerCursor = 14,// 現代抗鋸齒深色白邊游標
    WinMinimize = 15,  // 視窗縮小橫線圖示
    WinMaximize = 16,  // 視窗放大方框圖示
    WinRestore = 17,   // 視窗還原雙疊框圖示
    WinClose = 18,     // 視窗關閉叉號圖示
    DocumentText = 19, // 文件／筆記頁面圖示
    AppPackage = 20,   // .lba 原生應用封裝圖示
    NewFolderPlus = 21,// 新增資料夾圖示
    NewDocPlus = 22,   // 新增文件圖示
    TrashBin = 23,     // 移至垃圾桶／刪除圖示
    GridView = 24,     // 2x2 網格檢視切換圖示
    ListView = 25,     // 清單檢視切換圖示
    ChevronRight = 26, // 麵包屑導覽分隔箭咀
    UpLevelArrow = 27, // 返回上一層目錄箭咀
    HardDrive = 28,    // 本機磁碟圖示
}

pub const AURORA_LUT_SIZE: usize = 256;

/// 預烘焙 256x256 極光桌布 RAM 快取（存放於 .bss，開機首次渲染初始化一次後每幀零數學開銷）
pub struct WallpaperCache {
    ready: bool,
    cached_dim_alpha: u8,
    normal: [[RgbColor; AURORA_LUT_SIZE]; AURORA_LUT_SIZE],
    dimmed: [[RgbColor; AURORA_LUT_SIZE]; AURORA_LUT_SIZE],
}

impl Default for WallpaperCache {
    fn default() -> Self {
        Self::new()
    }
}

impl WallpaperCache {
    pub const fn new() -> Self {
        Self {
            ready: false,
            cached_dim_alpha: 112,
            normal: [[RgbColor::rgb(0, 0, 0); AURORA_LUT_SIZE]; AURORA_LUT_SIZE],
            dimmed: [[RgbColor::rgb(0, 0, 0); AURORA_LUT_SIZE]; AURORA_LUT_SIZE],
        }
    }

    pub fn ensure_baked(&mut self, dim_alpha: u8) {
        let target_dim = if dim_alpha == 0 { self.cached_dim_alpha } else { dim_alpha };
        if self.ready && (dim_alpha == 0 || self.cached_dim_alpha == target_dim) {
            return;
        }
        let rect = Rect::new(0, 0, AURORA_LUT_SIZE as u32, AURORA_LUT_SIZE as u32);
        if !self.ready {
            for y in 0..AURORA_LUT_SIZE {
                rasterize_aurora_strip(
                    rect,
                    0,
                    0,
                    AURORA_LUT_SIZE as u32,
                    y as u32,
                    &mut self.normal[y],
                );
            }
        }
        let overlay = RgbaColor::rgba(0x12, 0x11, 0x22, target_dim);
        for y in 0..AURORA_LUT_SIZE {
            for x in 0..AURORA_LUT_SIZE {
                self.dimmed[y][x] = overlay.blend_over(self.normal[y][x]);
            }
        }
        self.cached_dim_alpha = target_dim;
        self.ready = true;
    }

    #[inline]
    fn sample_row(&self, ny: usize, dim_alpha: u8) -> &[RgbColor; AURORA_LUT_SIZE] {
        let clamped_y = ny.min(AURORA_LUT_SIZE - 1);
        if dim_alpha > 0 {
            &self.dimmed[clamped_y]
        } else {
            &self.normal[clamped_y]
        }
    }
}

pub trait ScanlineSink {
    fn write_rgb_strip(&mut self, x: u32, y: u32, pixels: &[RgbColor]) -> Result<(), &'static str>;
    fn flush(&mut self);
}

/// 純整數定點判定像素 `(px, py)` 是否位於 `rect` 內之 Liberate 雙向左鏢形（<<）幾何範圍
#[inline]
pub fn liberate_logo_contains(rect: Rect, px: u32, py: u32) -> bool {
    if rect.w < 4 || rect.h < 4 || px < rect.x || py < rect.y {
        return false;
    }
    let lx = (px - rect.x) as i64;
    let ly = (py - rect.y) as i64;
    let w = rect.w as i64;
    let h = rect.h as i64;
    if lx >= w || ly >= h {
        return false;
    }
    let dy2 = ((2 * ly + 1) - h).abs();
    let t = (dy2 * 1000) / h;
    let u = ((2 * lx + 1) * 1000) / (2 * w);

    // 左鏢形：左尖 0 -> 右尖 570，中線內凹點 270
    let l1 = (t * 570) / 1000;
    let r1 = 285 + (t * 285) / 1000;
    if u >= l1 && u <= r1 {
        return true;
    }
    // 右鏢形：左尖 430 -> 右尖 1000，中線內凹點 700
    let l2 = 430 + (t * 570) / 1000;
    let r2 = 715 + (t * 285) / 1000;
    u >= l2 && u <= r2
}

/// 純整數定點判定像素 `(px, py)` 是否落於 `rect` 內之完整 `<< Liberate` 橫排幾何標誌（建議寬高比 3.65 : 1）
#[inline]
pub fn liberate_lockup_contains(rect: Rect, px: u32, py: u32) -> bool {
    if rect.w < 36 || rect.h < 12 || px < rect.x || py < rect.y {
        return false;
    }
    let lx = (px - rect.x) as i64;
    let ly = (py - rect.y) as i64;
    let w = rect.w as i64;
    let h = rect.h as i64;
    if lx >= w || ly >= h {
        return false;
    }
    // 歸一化至 3650 x 1000 設計畫布（中心取樣減少鋸齒偏移）
    let gx = ((2 * lx + 1) * 3650) / (2 * w);
    let gy = ((2 * ly + 1) * 1000) / (2 * h);

    // 1) 左側雙鏢形 `<<`：X ∈ [0, 880], Y ∈ [0, 1000]
    if gx < 880 {
        let t = (gy - 500).abs() * 2; // 0..1000
        let u = (gx * 1000) / 880;
        let l1 = (t * 570) / 1000;
        let r1 = 285 + (t * 285) / 1000;
        if u >= l1 && u <= r1 {
            return true;
        }
        let l2 = 430 + (t * 570) / 1000;
        let r2 = 715 + (t * 285) / 1000;
        return u >= l2 && u <= r2;
    }

    // 2) 右側現代幾何無襯線字標 `Liberate`：X ∈ [1040, 3650], Y ∈ [235, 765]
    if gx < 1040 || gy < 235 || gy > 765 {
        return false;
    }
    let wx = gx - 1040;
    const R_OUT2: i64 = 180 * 180; // 外徑 360 (Y = 400..760, cy = 580)
    const R_IN2: i64 = 130 * 130;  // 統一筆劃寬度 50

    // 'L' : wx ∈ [0, 270]
    if wx <= 270 {
        return (wx <= 50 && gy >= 265 && gy <= 760) || (gy >= 710 && gy <= 760);
    }
    // 'i' : wx ∈ [330, 380]
    if (330..=380).contains(&wx) {
        return (240..=295).contains(&gy) || (385..=760).contains(&gy);
    }
    // 'b' : wx ∈ [460, 820]
    if (460..=820).contains(&wx) {
        if wx <= 510 && (240..=760).contains(&gy) {
            return true;
        }
        let dx = wx - 640;
        let dy = gy - 580;
        let d2 = dx * dx + dy * dy;
        return (R_IN2..=R_OUT2).contains(&d2);
    }
    // 'e' #1 : wx ∈ [890, 1250]
    if (890..=1250).contains(&wx) {
        let dx = wx - 1070;
        let dy = gy - 580;
        let d2 = dx * dx + dy * dy;
        if d2 > R_OUT2 {
            return false;
        }
        if (555..=605).contains(&gy) {
            return true;
        }
        if d2 >= R_IN2 {
            let in_cut = dx > 0 && dy > 25 && (dy * 100) < (dx * 95);
            return !in_cut;
        }
        return false;
    }
    // 'r' : wx ∈ [1320, 1510]
    if (1320..=1510).contains(&wx) {
        if wx <= 1370 && (400..=760).contains(&gy) {
            return true;
        }
        let dx = wx - 1500;
        let dy = gy - 580;
        let d2 = dx * dx + dy * dy;
        return dx <= 10 && dy <= 0 && (R_IN2..=R_OUT2).contains(&d2);
    }
    // 'a' : wx ∈ [1560, 1920]
    if (1560..=1920).contains(&wx) {
        if wx >= 1870 && (400..=760).contains(&gy) {
            return true;
        }
        let dx = wx - 1740;
        let dy = gy - 580;
        let d2 = dx * dx + dy * dy;
        return (R_IN2..=R_OUT2).contains(&d2);
    }
    // 't' : wx ∈ [1980, 2200]
    if (1980..=2200).contains(&wx) {
        return ((2065..=2115).contains(&wx) && (255..=760).contains(&gy))
            || (400..=450).contains(&gy);
    }
    // 'e' #2 : wx ∈ [2250, 2610]
    if (2250..=2610).contains(&wx) {
        let dx = wx - 2430;
        let dy = gy - 580;
        let d2 = dx * dx + dy * dy;
        if d2 > R_OUT2 {
            return false;
        }
        if (555..=605).contains(&gy) {
            return true;
        }
        if d2 >= R_IN2 {
            let in_cut = dx > 0 && dy > 25 && (dy * 100) < (dx * 95);
            return !in_cut;
        }
        return false;
    }
    false
}


#[derive(Copy, Clone, Debug)]
pub enum DrawCmd<'a> {
    AuroraBackdrop {
        rect: Rect,
        dim_alpha: u8,
    },
    SolidRect {
        rect: Rect,
        color: RgbColor,
    },
    AlphaRect {
        rect: Rect,
        color: RgbaColor,
    },
    VerticalGradient {
        rect: Rect,
        top: RgbColor,
        bottom: RgbColor,
    },
    BorderRect {
        rect: Rect,
        thickness: u16,
        color: RgbColor,
    },
    DropShadow {
        caster: Rect,
        radius: u16,
        blur: u16,
        offset_y: i16,
        color: RgbaColor,
    },
    RoundedRect {
        rect: Rect,
        radius: u16,
        color: RgbaColor,
    },
    RoundedGradient {
        rect: Rect,
        radius: u16,
        top: RgbColor,
        bottom: RgbColor,
        alpha: u8,
    },
    RoundedBorder {
        rect: Rect,
        radius: u16,
        thickness: u16,
        color: RgbaColor,
    },
    JellyRoundedRect {
        rect: Rect,
        radius: u16,
        color: RgbaColor,
        jelly: JellyParams,
    },
    JellyRoundedBorder {
        rect: Rect,
        radius: u16,
        thickness: u16,
        color: RgbaColor,
        jelly: JellyParams,
    },
    JellyRoundedGradient {
        rect: Rect,
        radius: u16,
        top: RgbColor,
        bottom: RgbColor,
        alpha: u8,
        jelly: JellyParams,
    },
    Icon {
        x: u32,
        y: u32,
        size: u16,
        kind: UiIconKind,
        color: RgbaColor,
    },
    Text {
        x: u32,
        y: u32,
        style: TextStyle,
        text: &'a str,
        fg: RgbaColor,
    },

    LiberateLogo {
        rect: Rect,
        color: RgbaColor,
    },
    LiberateLockup {
        rect: Rect,
        color: RgbaColor,
    },
    RgbaSurface {
        rect: Rect,
        src_w: u16,
        src_h: u16,
        pixels: &'a [u32],
        radius: u16,
        opacity: u8,
    },
}

impl<'a> DrawCmd<'a> {
    #[inline]
    fn y_span(&self) -> (u32, u32) {
        match *self {
            Self::AuroraBackdrop { rect, .. }
            | Self::SolidRect { rect, .. }
            | Self::AlphaRect { rect, .. }
            | Self::LiberateLogo { rect, .. }
            | Self::LiberateLockup { rect, .. }
            | Self::VerticalGradient { rect, .. }
            | Self::BorderRect { rect, .. }
            | Self::RoundedRect { rect, .. }
            | Self::RoundedGradient { rect, .. }
            | Self::RoundedBorder { rect, .. }
            | Self::RgbaSurface { rect, .. } => (rect.y, rect.bottom()),
            Self::JellyRoundedRect { rect, jelly, .. }
            | Self::JellyRoundedBorder { rect, jelly, .. }
            | Self::JellyRoundedGradient { rect, jelly, .. } => {
                let b = jelly_outer_bounds(rect, jelly);
                (b.y, b.bottom())
            }
            Self::DropShadow {
                caster,
                blur,
                offset_y,
                ..
            } => {
                let b = blur as i32;
                let y0 = (caster.y as i32 + offset_y as i32 - b).max(0) as u32;
                let y1 = (caster.bottom() as i32 + offset_y as i32 + b).max(0) as u32;
                (y0, y1)
            }
            Self::Icon { y, size, .. } => (y, y.saturating_add(size as u32)),
            Self::Text { y, style, .. } => (y, y.saturating_add(style.line_height as u32)),
        }
    }

    #[inline]
    pub fn bounds(&self) -> Rect {
        match *self {
            Self::AuroraBackdrop { rect, .. }
            | Self::SolidRect { rect, .. }
            | Self::AlphaRect { rect, .. }
            | Self::LiberateLogo { rect, .. }
            | Self::LiberateLockup { rect, .. }
            | Self::VerticalGradient { rect, .. }
            | Self::BorderRect { rect, .. }
            | Self::RoundedRect { rect, .. }
            | Self::RoundedGradient { rect, .. }
            | Self::RoundedBorder { rect, .. }
            | Self::RgbaSurface { rect, .. } => rect,
            Self::JellyRoundedRect { rect, jelly, .. }
            | Self::JellyRoundedBorder { rect, jelly, .. }
            | Self::JellyRoundedGradient { rect, jelly, .. } => jelly_outer_bounds(rect, jelly),
            Self::DropShadow {
                caster,
                blur,
                offset_y,
                ..
            } => {
                let b = blur as i32;
                let x0 = (caster.x as i32 - b).max(0) as u32;
                let y0 = (caster.y as i32 + offset_y as i32 - b).max(0) as u32;
                let x1 = (caster.right() as i32 + b).max(0) as u32;
                let y1 = (caster.bottom() as i32 + offset_y as i32 + b).max(0) as u32;
                Rect::new(x0, y0, x1.saturating_sub(x0), y1.saturating_sub(y0))
            }
            Self::Icon { x, y, size, .. } => Rect::new(x, y, size as u32, size as u32),
            Self::Text {
                x,
                y,
                style,
                text,
                ..
            } => {
                let lh = style.line_height as u32;
                let est_w = (text.len() as u32).saturating_mul(lh).saturating_add(16);
                Rect::new(x.saturating_sub(4), y, est_w, lh)
            }
        }
    }
}

#[derive(Copy, Clone, Debug)]
struct ClipSpan {
    start: u32,
    len: u16,
    bounds: Rect,
}

impl ClipSpan {
    const UNCLIPPED: Self = Self {
        start: 0,
        len: 0,
        bounds: Rect::EMPTY,
    };

    const CULLED_ALL: Self = Self {
        start: 0,
        len: u16::MAX,
        bounds: Rect::EMPTY,
    };
}

/// 供局部捲動視口（如系統設定內頁）暫存並還原外層視窗遮擋裁剪狀態之句柄
#[derive(Copy, Clone, Debug)]
pub struct SavedClip(ClipSpan);

#[derive(Copy, Clone, Debug)]
struct SceneCmdEntry<'a> {
    cmd: DrawCmd<'a>,
    cmd_bounds: Rect,
    clip: ClipSpan,
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DisplayColorFilter {
    None = 0,
    Grayscale = 1,
    Protanopia = 2,
    Deuteranopia = 3,
    Tritanopia = 4,
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DisplayColorProfile {
    SRgb = 0,
    DisplayP3 = 1,
    Rec709 = 2,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DisplayPostFx {
    pub color_filter: DisplayColorFilter,
    pub color_profile: DisplayColorProfile,
    pub brightness_pct: u8,
    pub invert_colors: bool,
    pub high_contrast: bool,
    pub zoom_permille: u16,
    pub zoom_focus_x: u32,
    pub zoom_focus_y: u32,
    pub viewport_w: u32,
    pub viewport_h: u32,
}

impl DisplayPostFx {
    pub const IDENTITY: Self = Self {
        color_filter: DisplayColorFilter::None,
        color_profile: DisplayColorProfile::SRgb,
        brightness_pct: 100,
        invert_colors: false,
        high_contrast: false,
        zoom_permille: 1000,
        zoom_focus_x: 0,
        zoom_focus_y: 0,
        viewport_w: 0,
        viewport_h: 0,
    };

    #[inline]
    pub const fn is_color_identity(&self) -> bool {
        matches!(self.color_filter, DisplayColorFilter::None)
            && matches!(self.color_profile, DisplayColorProfile::SRgb)
            && self.brightness_pct >= 100
            && !self.invert_colors
            && !self.high_contrast
    }

    #[inline]
    pub const fn is_zoom_active(&self) -> bool {
        self.zoom_permille > 1000 && self.viewport_w >= 16 && self.viewport_h >= 16
    }

    #[inline]
    pub const fn is_identity(&self) -> bool {
        self.is_color_identity() && !self.is_zoom_active()
    }
}

#[inline]
pub fn apply_display_color_fx(px: RgbColor, fx: &DisplayPostFx) -> RgbColor {
    let mut r = px.r as i32;
    let mut g = px.g as i32;
    let mut b = px.b as i32;

    match fx.color_filter {
        DisplayColorFilter::None => {}
        DisplayColorFilter::Grayscale => {
            let lum = (r * 2126 + g * 7152 + b * 722) / 10000;
            r = lum;
            g = lum;
            b = lum;
        }
        DisplayColorFilter::Protanopia => {
            let nr = (567 * r + 433 * g) / 1000;
            let ng = (558 * r + 442 * g) / 1000;
            let nb = (242 * g + 758 * b) / 1000;
            r = nr;
            g = ng;
            b = nb;
        }
        DisplayColorFilter::Deuteranopia => {
            let nr = (625 * r + 375 * g) / 1000;
            let ng = (700 * r + 300 * g) / 1000;
            let nb = (300 * g + 700 * b) / 1000;
            r = nr;
            g = ng;
            b = nb;
        }
        DisplayColorFilter::Tritanopia => {
            let nr = (950 * r + 50 * g) / 1000;
            let ng = (433 * g + 567 * b) / 1000;
            let nb = (475 * g + 525 * b) / 1000;
            r = nr;
            g = ng;
            b = nb;
        }
    }

    if fx.high_contrast {
        r = (128 + ((r - 128) * 3) / 2).clamp(0, 255);
        g = (128 + ((g - 128) * 3) / 2).clamp(0, 255);
        b = (128 + ((b - 128) * 3) / 2).clamp(0, 255);
    }

    match fx.color_profile {
        DisplayColorProfile::SRgb => {}
        DisplayColorProfile::DisplayP3 => {
            let nr = (1080 * r - 45 * g - 35 * b) / 1000;
            let ng = (-35 * r + 1070 * g - 35 * b) / 1000;
            let nb = (-25 * r - 40 * g + 1065 * b) / 1000;
            r = nr;
            g = ng;
            b = nb;
        }
        DisplayColorProfile::Rec709 => {
            let nr = (985 * r + 15 * g) / 1000;
            let ng = (990 * g + 5 * r + 5 * b) / 1000;
            let nb = (960 * b + 15 * g) / 1000;
            r = nr;
            g = ng;
            b = nb;
        }
    }

    if fx.invert_colors {
        r = 255 - r;
        g = 255 - g;
        b = 255 - b;
    }

    if fx.brightness_pct < 100 {
        let br = fx.brightness_pct.clamp(20, 100) as i32;
        r = (r * br) / 100;
        g = (g * br) / 100;
        b = (b * br) / 100;
    }

    RgbColor::rgb(r.clamp(0, 255) as u8, g.clamp(0, 255) as u8, b.clamp(0, 255) as u8)
}

pub struct SceneBuilder<'a> {
    bg_color: RgbColor,
    viewport_cull: Option<Rect>,
    active_clip: ClipSpan,
    post_fx: DisplayPostFx,
    ui_scale_permille: u16,
    text_scale_permille: u16,
    cmds: Vec<SceneCmdEntry<'a>>,
    clip_pool: Vec<Rect>,
}

impl<'a> SceneBuilder<'a> {
    pub const fn new(bg_color: RgbColor) -> Self {
        Self {
            bg_color,
            viewport_cull: None,
            active_clip: ClipSpan::UNCLIPPED,
            post_fx: DisplayPostFx::IDENTITY,
            ui_scale_permille: 1000,
            text_scale_permille: 1000,
            cmds: Vec::new(),
            clip_pool: Vec::new(),
        }
    }

    pub fn with_capacity(bg_color: RgbColor, cmd_capacity: usize) -> Self {
        Self {
            bg_color,
            viewport_cull: None,
            active_clip: ClipSpan::UNCLIPPED,
            post_fx: DisplayPostFx::IDENTITY,
            ui_scale_permille: 1000,
            text_scale_permille: 1000,
            cmds: Vec::with_capacity(cmd_capacity),
            clip_pool: Vec::new(),
        }
    }

    pub fn clear(&mut self, bg_color: RgbColor) {
        self.bg_color = bg_color;
        self.active_clip = ClipSpan::UNCLIPPED;
        self.ui_scale_permille = 1000;
        self.text_scale_permille = 1000;
        self.cmds.clear();
        self.clip_pool.clear();
    }

    /// 設定 GUI 邏輯 DPI 向量縮放千分比 (1000 = 100%, 1250 = 125%, 1500 = 150%, 1750 = 175%, 2000 = 200%)
    /// 與輔助使用放大鏡完全獨立：所有幾何圖元與 OpenType 字型均以目標解析度原生銳利光柵化
    #[inline]
    pub fn set_ui_scale_permille(&mut self, permille: u16) {
        self.ui_scale_permille = permille.clamp(1000, 2000);
    }

    #[inline]
    pub const fn ui_scale_permille(&self) -> u16 {
        self.ui_scale_permille
    }

    /// 設定輔助使用「動態文字比例」千分比 (1000 = 100%, 1150 = 115%, 1300 = 130%, 1500 = 150%)
    /// 僅原生放大 OpenType 文字字級而不壓縮桌面視窗幾何排版空間
    #[inline]
    pub fn set_text_scale_permille(&mut self, permille: u16) {
        self.text_scale_permille = permille.clamp(900, 1600);
    }

    #[inline]
    pub const fn text_scale_permille(&self) -> u16 {
        self.text_scale_permille
    }

    #[inline]
    fn scale_u32(v: u32, s: u16) -> u32 {
        (((v as u64) * (s as u64) + 500) / 1000) as u32
    }

    #[inline]
    fn scale_u16(v: u16, s: u16) -> u16 {
        ((((v as u32) * (s as u32) + 500) / 1000).min(u16::MAX as u32)) as u16
    }

    #[inline]
    fn scale_i16(v: i16, s: u16) -> i16 {
        let scaled = ((v as i32) * (s as i32)) / 1000;
        scaled.clamp(i16::MIN as i32, i16::MAX as i32) as i16
    }

    #[inline]
    fn scale_rect(r: Rect, s: u16) -> Rect {
        if r.is_empty() || s == 1000 {
            return r;
        }
        let x0 = Self::scale_u32(r.x, s);
        let y0 = Self::scale_u32(r.y, s);
        let x1 = Self::scale_u32(r.right(), s);
        let y1 = Self::scale_u32(r.bottom(), s);
        Rect::new(x0, y0, x1.saturating_sub(x0).max(1), y1.saturating_sub(y0).max(1))
    }

    #[inline]
    fn scale_jelly(j: JellyParams, s: u16) -> JellyParams {
        if s == 1000 {
            return j;
        }
        JellyParams {
            scale_permille: j.scale_permille,
            shift_x: Self::scale_i16(j.shift_x, s),
            shift_y: Self::scale_i16(j.shift_y, s),
            pull_x: Self::scale_i16(j.pull_x, s),
            pull_y: Self::scale_i16(j.pull_y, s),
            focus_x: Self::scale_i16(j.focus_x, s),
            focus_y: Self::scale_i16(j.focus_y, s),
        }
    }

    #[inline]
    fn scale_text_style(st: TextStyle, s: u16) -> TextStyle {
        if s == 1000 {
            return st;
        }
        let sz = (((st.size_px as u32) * (s as u32) + 500) / 1000).clamp(8, 96) as u8;
        let lh = (((st.line_height as u32) * (s as u32) + 500) / 1000).clamp(10, 112) as u8;
        TextStyle {
            family: st.family,
            weight: st.weight,
            size_px: sz,
            line_height: lh,
        }
    }

    fn scale_cmd(&self, cmd: DrawCmd<'a>) -> DrawCmd<'a> {
        let s = self.ui_scale_permille;
        let ts = self.text_scale_permille;
        if s == 1000 && ts == 1000 {
            return cmd;
        }
        let eff_ts = (((s as u32) * (ts as u32) + 500) / 1000).clamp(900, 3200) as u16;
        if s == 1000 {
            return match cmd {
                DrawCmd::Text { x, y, style, text, fg } => DrawCmd::Text {
                    x,
                    y,
                    style: Self::scale_text_style(style, eff_ts),
                    text,
                    fg,
                },
                other => other,
            };
        }
        match cmd {
            DrawCmd::AuroraBackdrop { rect, dim_alpha } => DrawCmd::AuroraBackdrop {
                rect: Self::scale_rect(rect, s),
                dim_alpha,
            },
            DrawCmd::SolidRect { rect, color } => DrawCmd::SolidRect {
                rect: Self::scale_rect(rect, s),
                color,
            },
            DrawCmd::AlphaRect { rect, color } => DrawCmd::AlphaRect {
                rect: Self::scale_rect(rect, s),
                color,
            },
            DrawCmd::VerticalGradient { rect, top, bottom } => DrawCmd::VerticalGradient {
                rect: Self::scale_rect(rect, s),
                top,
                bottom,
            },
            DrawCmd::BorderRect { rect, thickness, color } => DrawCmd::BorderRect {
                rect: Self::scale_rect(rect, s),
                thickness: Self::scale_u16(thickness, s).max(1),
                color,
            },
            DrawCmd::DropShadow { caster, radius, blur, offset_y, color } => DrawCmd::DropShadow {
                caster: Self::scale_rect(caster, s),
                radius: Self::scale_u16(radius, s),
                blur: Self::scale_u16(blur, s).max(1),
                offset_y: Self::scale_i16(offset_y, s),
                color,
            },
            DrawCmd::RoundedRect { rect, radius, color } => DrawCmd::RoundedRect {
                rect: Self::scale_rect(rect, s),
                radius: Self::scale_u16(radius, s),
                color,
            },
            DrawCmd::RoundedGradient { rect, radius, top, bottom, alpha } => DrawCmd::RoundedGradient {
                rect: Self::scale_rect(rect, s),
                radius: Self::scale_u16(radius, s),
                top,
                bottom,
                alpha,
            },
            DrawCmd::RoundedBorder { rect, radius, thickness, color } => DrawCmd::RoundedBorder {
                rect: Self::scale_rect(rect, s),
                radius: Self::scale_u16(radius, s),
                thickness: Self::scale_u16(thickness, s).max(1),
                color,
            },
            DrawCmd::JellyRoundedRect { rect, radius, color, jelly } => DrawCmd::JellyRoundedRect {
                rect: Self::scale_rect(rect, s),
                radius: Self::scale_u16(radius, s),
                color,
                jelly: Self::scale_jelly(jelly, s),
            },
            DrawCmd::JellyRoundedBorder { rect, radius, thickness, color, jelly } => DrawCmd::JellyRoundedBorder {
                rect: Self::scale_rect(rect, s),
                radius: Self::scale_u16(radius, s),
                thickness: Self::scale_u16(thickness, s).max(1),
                color,
                jelly: Self::scale_jelly(jelly, s),
            },
            DrawCmd::JellyRoundedGradient { rect, radius, top, bottom, alpha, jelly } => DrawCmd::JellyRoundedGradient {
                rect: Self::scale_rect(rect, s),
                radius: Self::scale_u16(radius, s),
                top,
                bottom,
                alpha,
                jelly: Self::scale_jelly(jelly, s),
            },
            DrawCmd::Icon { x, y, size, kind, color } => DrawCmd::Icon {
                x: Self::scale_u32(x, s),
                y: Self::scale_u32(y, s),
                size: Self::scale_u16(size, s).max(1),
                kind,
                color,
            },
            DrawCmd::Text { x, y, style, text, fg } => DrawCmd::Text {
                x: Self::scale_u32(x, s),
                y: Self::scale_u32(y, s),
                style: Self::scale_text_style(style, eff_ts),
                text,
                fg,
            },
            DrawCmd::LiberateLogo { rect, color } => DrawCmd::LiberateLogo {
                rect: Self::scale_rect(rect, s),
                color,
            },
            DrawCmd::LiberateLockup { rect, color } => DrawCmd::LiberateLockup {
                rect: Self::scale_rect(rect, s),
                color,
            },
            DrawCmd::RgbaSurface { rect, src_w, src_h, pixels, radius, opacity } => DrawCmd::RgbaSurface {
                rect: Self::scale_rect(rect, s),
                src_w,
                src_h,
                pixels,
                radius: Self::scale_u16(radius, s),
                opacity,
            },
        }
    }

    /// 設定當前幀髒矩形視錐包圍盒：所有與該視錐無交集之繪圖指令將於提交階段直接 O(1) 剔除
    pub fn set_viewport_cull(&mut self, viewport: Option<Rect>) {
        self.viewport_cull = viewport;
    }

    #[inline]
    pub fn set_display_post_fx(&mut self, fx: DisplayPostFx) {
        self.post_fx = fx;
    }

    #[inline]
    pub const fn display_post_fx(&self) -> DisplayPostFx {
        self.post_fx
    }

    pub const fn viewport_cull(&self) -> Option<Rect> {
        self.viewport_cull
    }

    /// 設定後續繪圖指令之可見子矩形裁剪集合（由 `VisibleRegion` 計算得出，自動跳過被遮掩區域）
    pub fn set_clip_rects(&mut self, rects: &[Rect]) {
        if rects.is_empty() {
            self.active_clip = ClipSpan::CULLED_ALL;
            return;
        }
        let start = self.clip_pool.len() as u32;
        let mut union_b = Rect::EMPTY;
        let mut added = 0u16;
        let sc = self.ui_scale_permille;
        for &raw_r in rects {
            let r = Self::scale_rect(raw_r, sc);
            let clipped = if let Some(vp) = self.viewport_cull {
                r.intersect(vp)
            } else {
                r
            };
            if !clipped.is_empty() && added < u16::MAX - 1 {
                self.clip_pool.push(clipped);
                union_b = union_b.union(clipped);
                added += 1;
            }
        }
        if added == 0 {
            self.active_clip = ClipSpan::CULLED_ALL;
        } else {
            self.active_clip = ClipSpan {
                start,
                len: added,
                bounds: union_b,
            };
        }
    }

    #[inline]
    pub fn clear_clip(&mut self) {
        self.active_clip = ClipSpan::UNCLIPPED;
    }

    /// 將當前裁剪區域與指定子視口 `rect` 取交集（保留上層視窗遮擋剔除，不覆蓋前景視窗）
    pub fn intersect_clip_rect(&mut self, raw_rect: Rect) -> SavedClip {
        let rect = Self::scale_rect(raw_rect, self.ui_scale_permille);
        let prev = self.active_clip;
        if prev.len == ClipSpan::CULLED_ALL.len {
            return SavedClip(prev);
        }
        if rect.is_empty() {
            self.active_clip = ClipSpan::CULLED_ALL;
            return SavedClip(prev);
        }
        if prev.len == 0 {
            self.set_clip_rects(&[rect]);
            return SavedClip(prev);
        }
        let p_start = prev.start as usize;
        let p_end = p_start.saturating_add(prev.len as usize).min(self.clip_pool.len());
        let new_start = self.clip_pool.len() as u32;
        let mut union_b = Rect::EMPTY;
        let mut added = 0u16;
        for i in p_start..p_end {
            let mut clipped = self.clip_pool[i].intersect(rect);
            if let Some(vp) = self.viewport_cull {
                clipped = clipped.intersect(vp);
            }
            if !clipped.is_empty() && added < u16::MAX - 1 {
                self.clip_pool.push(clipped);
                union_b = union_b.union(clipped);
                added += 1;
            }
        }
        if added == 0 {
            self.active_clip = ClipSpan::CULLED_ALL;
        } else {
            self.active_clip = ClipSpan {
                start: new_start,
                len: added,
                bounds: union_b,
            };
        }
        SavedClip(prev)
    }

    #[inline]
    pub fn restore_clip(&mut self, saved: SavedClip) {
        self.active_clip = saved.0;
    }

    #[inline]
    pub fn command_count(&self) -> usize {
        self.cmds.len()
    }

    #[inline]
    pub fn push(&mut self, cmd: DrawCmd<'a>) {
        if self.active_clip.len == ClipSpan::CULLED_ALL.len {
            return;
        }
        let cmd = self.scale_cmd(cmd);
        let cb = cmd.bounds();
        if cb.is_empty() {
            return;
        }
        if let Some(vp) = self.viewport_cull {
            if cb.intersect(vp).is_empty() {
                return;
            }
        }
        if self.active_clip.len > 0 {
            if cb.intersect(self.active_clip.bounds).is_empty() {
                return;
            }
            let s = self.active_clip.start as usize;
            let e = s + (self.active_clip.len as usize);
            let mut hits_any = false;
            for cr in &self.clip_pool[s..e] {
                if !cb.intersect(*cr).is_empty() {
                    hits_any = true;
                    break;
                }
            }
            if !hits_any {
                return;
            }
        }
        self.cmds.push(SceneCmdEntry {
            cmd,
            cmd_bounds: cb,
            clip: self.active_clip,
        });
    }

    pub fn aurora_backdrop(&mut self, rect: Rect, dim_alpha: u8) {
        if !rect.is_empty() {
            self.push(DrawCmd::AuroraBackdrop { rect, dim_alpha });
        }
    }

    pub fn solid_rect(&mut self, rect: Rect, color: RgbColor) {
        if !rect.is_empty() {
            self.push(DrawCmd::SolidRect { rect, color });
        }
    }

    pub fn alpha_rect(&mut self, rect: Rect, color: RgbaColor) {
        if !rect.is_empty() && color.a > 0 {
            self.push(DrawCmd::AlphaRect { rect, color });
        }
    }

    pub fn vertical_gradient(&mut self, rect: Rect, top: RgbColor, bottom: RgbColor) {
        if !rect.is_empty() {
            self.push(DrawCmd::VerticalGradient { rect, top, bottom });
        }
    }

    pub fn border_rect(&mut self, rect: Rect, thickness: u16, color: RgbColor) {
        if !rect.is_empty() && thickness > 0 {
            self.push(DrawCmd::BorderRect {
                rect,
                thickness,
                color,
            });
        }
    }

    pub fn drop_shadow(
        &mut self,
        caster: Rect,
        radius: u16,
        blur: u16,
        offset_y: i16,
        color: RgbaColor,
    ) {
        if !caster.is_empty() && blur > 0 && color.a > 0 {
            self.push(DrawCmd::DropShadow {
                caster,
                radius,
                blur,
                offset_y,
                color,
            });
        }
    }

    pub fn rounded_rect(&mut self, rect: Rect, radius: u16, color: RgbaColor) {
        if !rect.is_empty() && color.a > 0 {
            self.push(DrawCmd::RoundedRect {
                rect,
                radius,
                color,
            });
        }
    }

    pub fn rounded_gradient(
        &mut self,
        rect: Rect,
        radius: u16,
        top: RgbColor,
        bottom: RgbColor,
        alpha: u8,
    ) {
        if !rect.is_empty() && alpha > 0 {
            self.push(DrawCmd::RoundedGradient {
                rect,
                radius,
                top,
                bottom,
                alpha,
            });
        }
    }

    pub fn rounded_border(&mut self, rect: Rect, radius: u16, thickness: u16, color: RgbaColor) {
        if !rect.is_empty() && thickness > 0 && color.a > 0 {
            self.push(DrawCmd::RoundedBorder {
                rect,
                radius,
                thickness,
                color,
            });
        }
    }

    pub fn jelly_rounded_rect(
        &mut self,
        rect: Rect,
        radius: u16,
        color: RgbaColor,
        jelly: JellyParams,
    ) {
        if rect.is_empty() || color.a == 0 {
            return;
        }
        if jelly.is_identity() {
            self.rounded_rect(rect, radius, color);
        } else {
            self.push(DrawCmd::JellyRoundedRect {
                rect,
                radius,
                color,
                jelly,
            });
        }
    }

    pub fn jelly_rounded_gradient(
        &mut self,
        rect: Rect,
        radius: u16,
        top: RgbColor,
        bottom: RgbColor,
        alpha: u8,
        jelly: JellyParams,
    ) {
        if rect.is_empty() || alpha == 0 {
            return;
        }
        if jelly.is_identity() {
            self.rounded_gradient(rect, radius, top, bottom, alpha);
        } else {
            self.push(DrawCmd::JellyRoundedGradient {
                rect,
                radius,
                top,
                bottom,
                alpha,
                jelly,
            });
        }
    }

    pub fn jelly_rounded_border(
        &mut self,
        rect: Rect,
        radius: u16,
        thickness: u16,
        color: RgbaColor,
        jelly: JellyParams,
    ) {
        if rect.is_empty() || thickness == 0 || color.a == 0 {
            return;
        }
        if jelly.is_identity() {
            self.rounded_border(rect, radius, thickness, color);
        } else {
            self.push(DrawCmd::JellyRoundedBorder {
                rect,
                radius,
                thickness,
                color,
                jelly,
            });
        }
    }

    pub fn icon(&mut self, x: u32, y: u32, size: u16, kind: UiIconKind, color: RgbaColor) {
        if size > 0 && color.a > 0 {
            self.push(DrawCmd::Icon {
                x,
                y,
                size,
                kind,
                color,
            });
        }
    }

    pub fn text(&mut self, x: u32, y: u32, scale: u8, text: &'a str, fg: RgbColor) {
        self.text_rgba(x, y, scale, text, RgbaColor::from_rgb(fg, 255));
    }

    pub fn text_rgba(&mut self, x: u32, y: u32, scale: u8, text: &'a str, fg: RgbaColor) {
        self.text_styled(x, y, style_for_scale(scale.clamp(1, 5)), text, fg);
    }

    pub fn text_mono_rgba(&mut self, x: u32, y: u32, scale: u8, text: &'a str, fg: RgbaColor) {
        self.text_styled(x, y, mono_style_for_scale(scale.clamp(1, 3)), text, fg);
    }

    pub fn text_styled(&mut self, x: u32, y: u32, style: TextStyle, text: &'a str, fg: RgbaColor) {
        if !text.is_empty() && fg.a > 0 {
            self.push(DrawCmd::Text {
                x,
                y,
                style,
                text,
                fg,
            });
        }
    }

    pub fn present_dirty<S: ScanlineSink>(
        &self,
        dirty: &DirtyRegionSet,
        sink: &mut S,
    ) -> Result<usize, &'static str> {
        self.present_dirty_internal(dirty, sink, None)
    }

    pub fn present_dirty_with_cache<S: ScanlineSink>(
        &self,
        dirty: &DirtyRegionSet,
        sink: &mut S,
        cache: &mut WallpaperCache,
    ) -> Result<usize, &'static str> {
        for entry in &self.cmds {
            if let DrawCmd::AuroraBackdrop { dim_alpha, .. } = entry.cmd {
                cache.ensure_baked(dim_alpha);
                break;
            }
        }
        self.present_dirty_internal(dirty, sink, Some(cache))
    }

    fn present_dirty_internal<S: ScanlineSink>(
        &self,
        dirty: &DirtyRegionSet,
        sink: &mut S,
        cache: Option<&WallpaperCache>,
    ) -> Result<usize, &'static str> {
        let mut strips_written = 0usize;
        let mut strip = [self.bg_color; L1_STRIP_WIDTH];
        let mut src_strip = [self.bg_color; L1_STRIP_WIDTH];
        let mut drect_candidates: Vec<u32> = Vec::with_capacity(self.cmds.len().min(256));
        let mut active_indices: Vec<u32> = Vec::with_capacity(self.cmds.len().min(256));

        let color_fx = !self.post_fx.is_color_identity();
        let zoom_active = self.post_fx.is_zoom_active();
        let (origin_x, origin_y, src_w, src_h, vp_w, vp_h) = if zoom_active {
            let z = self.post_fx.zoom_permille.clamp(1000, 3000) as u64;
            let vw = self.post_fx.viewport_w as u64;
            let vh = self.post_fx.viewport_h as u64;
            let sw = ((vw * 1000) / z).max(16).min(vw);
            let sh = ((vh * 1000) / z).max(16).min(vh);
            let fx = (self.post_fx.zoom_focus_x as u64).min(vw);
            let fy = (self.post_fx.zoom_focus_y as u64).min(vh);
            let ox = fx.saturating_sub(sw / 2).min(vw.saturating_sub(sw));
            let oy = fy.saturating_sub(sh / 2).min(vh.saturating_sub(sh));
            (ox as u32, oy as u32, sw as u32, sh as u32, vw as u32, vh as u32)
        } else {
            (0, 0, 0, 0, 0, 0)
        };

        for drect in dirty.rects() {
            if drect.is_empty() {
                continue;
            }
            let (dest_x0, dest_y0, dest_x1, dest_y1, query_rect) = if zoom_active {
                if drect.x >= vp_w || drect.y >= vp_h {
                    continue;
                }
                let dx1 = drect.right().min(vp_w);
                let dy1 = drect.bottom().min(vp_h);
                let qx0 = origin_x + ((drect.x as u64 * src_w as u64) / vp_w as u64) as u32;
                let qx1 = (origin_x + (((dx1 as u64 * src_w as u64) + vp_w as u64 - 1) / vp_w as u64) as u32)
                    .max(qx0 + 1);
                let qy0 = origin_y + ((drect.y as u64 * src_h as u64) / vp_h as u64) as u32;
                let qy1 = (origin_y + (((dy1 as u64 * src_h as u64) + vp_h as u64 - 1) / vp_h as u64) as u32)
                    .max(qy0 + 1);
                (drect.x, drect.y, dx1, dy1, Rect::new(qx0, qy0, qx1 - qx0, qy1 - qy0))
            } else {
                (drect.x, drect.y, drect.right(), drect.bottom(), *drect)
            };

            drect_candidates.clear();
            for (idx, entry) in self.cmds.iter().enumerate() {
                if entry.cmd_bounds.intersect(query_rect).is_empty() {
                    continue;
                }
                if entry.clip.len > 0 && entry.clip.bounds.intersect(query_rect).is_empty() {
                    continue;
                }
                drect_candidates.push(idx as u32);
            }

            for y in dest_y0..dest_y1 {
                let sample_y = if zoom_active {
                    (origin_y + ((y as u64 * src_h as u64) / vp_h as u64) as u32)
                        .min(vp_h.saturating_sub(1))
                } else {
                    y
                };

                active_indices.clear();
                for &cidx in &drect_candidates {
                    let entry = &self.cmds[cidx as usize];
                    let (y0, y1) = entry.cmd.y_span();
                    if sample_y >= y0 && sample_y < y1 {
                        if entry.clip.len == 0
                            || (sample_y >= entry.clip.bounds.y
                                && sample_y < entry.clip.bounds.bottom())
                        {
                            active_indices.push(cidx);
                        }
                    }
                }

                let mut sx = dest_x0;
                while sx < dest_x1 {
                    let sw = ((dest_x1 - sx) as usize).min(L1_STRIP_WIDTH);
                    let sx_end = sx + (sw as u32);

                    if !zoom_active {
                        strip[..sw].fill(self.bg_color);
                        for &cidx in &active_indices {
                            let entry = &self.cmds[cidx as usize];
                            if entry.cmd_bounds.right() <= sx || entry.cmd_bounds.x >= sx_end {
                                continue;
                            }
                            if entry.clip.len == 0 {
                                rasterize_cmd_on_strip(
                                    &entry.cmd,
                                    sx,
                                    sx_end,
                                    y,
                                    &mut strip[..sw],
                                    cache,
                                );
                            } else {
                                let cs = entry.clip.start as usize;
                                let ce = cs + (entry.clip.len as usize);
                                for crect in &self.clip_pool[cs..ce] {
                                    if y < crect.y || y >= crect.bottom() {
                                        continue;
                                    }
                                    let cx0 = sx.max(crect.x);
                                    let cx1 = sx_end.min(crect.right());
                                    if cx0 < cx1 {
                                        let off0 = (cx0 - sx) as usize;
                                        let off1 = (cx1 - sx) as usize;
                                        rasterize_cmd_on_strip(
                                            &entry.cmd,
                                            cx0,
                                            cx1,
                                            y,
                                            &mut strip[off0..off1],
                                            cache,
                                        );
                                    }
                                }
                            }
                        }
                    } else {
                        let src_x0 = origin_x + ((sx as u64 * src_w as u64) / vp_w as u64) as u32;
                        let src_x1_raw = origin_x
                            + (((sx_end.saturating_sub(1) as u64 * src_w as u64) / vp_w as u64) as u32)
                            + 1;
                        let src_x1 = src_x1_raw
                            .max(src_x0 + 1)
                            .min(src_x0 + L1_STRIP_WIDTH as u32);
                        let src_sw = (src_x1 - src_x0) as usize;

                        src_strip[..src_sw].fill(self.bg_color);
                        for &cidx in &active_indices {
                            let entry = &self.cmds[cidx as usize];
                            if entry.cmd_bounds.right() <= src_x0 || entry.cmd_bounds.x >= src_x1 {
                                continue;
                            }
                            if entry.clip.len == 0 {
                                rasterize_cmd_on_strip(
                                    &entry.cmd,
                                    src_x0,
                                    src_x1,
                                    sample_y,
                                    &mut src_strip[..src_sw],
                                    cache,
                                );
                            } else {
                                let cs = entry.clip.start as usize;
                                let ce = cs + (entry.clip.len as usize);
                                for crect in &self.clip_pool[cs..ce] {
                                    if sample_y < crect.y || sample_y >= crect.bottom() {
                                        continue;
                                    }
                                    let cx0 = src_x0.max(crect.x);
                                    let cx1 = src_x1.min(crect.right());
                                    if cx0 < cx1 {
                                        let off0 = (cx0 - src_x0) as usize;
                                        let off1 = (cx1 - src_x0) as usize;
                                        rasterize_cmd_on_strip(
                                            &entry.cmd,
                                            cx0,
                                            cx1,
                                            sample_y,
                                            &mut src_strip[off0..off1],
                                            cache,
                                        );
                                    }
                                }
                            }
                        }

                        for i in 0..sw {
                            let dest_x = sx + (i as u32);
                            let sample_x = origin_x + ((dest_x as u64 * src_w as u64) / vp_w as u64) as u32;
                            let idx = sample_x.saturating_sub(src_x0).min((src_sw - 1) as u32) as usize;
                            strip[i] = src_strip[idx];
                        }
                    }

                    if color_fx {
                        for px in &mut strip[..sw] {
                            *px = apply_display_color_fx(*px, &self.post_fx);
                        }
                    }

                    sink.write_rgb_strip(sx, y, &strip[..sw])?;
                    strips_written += 1;
                    sx = sx_end;
                }
            }
        }
        if strips_written > 0 {
            sink.flush();
        }
        Ok(strips_written)
    }

    /// 繪製 Liberate 雙向左鏢形（<<）向量標誌
    pub fn liberate_logo(&mut self, rect: Rect, color: RgbaColor) {
        if rect.w < 4 || rect.h < 4 {
            return;
        }
        let _ = self.push(DrawCmd::LiberateLogo { rect, color });
    }

    /// 繪製完整 `<< Liberate` 橫排幾何向量標誌
    pub fn liberate_lockup(&mut self, rect: Rect, color: RgbaColor) {
        if rect.w < 4 || rect.h < 4 {
            return;
        }
        let _ = self.push(DrawCmd::LiberateLockup { rect, color });
    }

    /// 貼上外部 User-Space 視窗共享 VMO ARGB8888 (`0xAARRGGBB`) 畫布（支援視窗動畫縮放、圓角裁切與透明度）
    pub fn rgba_surface(
        &mut self,
        rect: Rect,
        src_w: u16,
        src_h: u16,
        pixels: &'a [u32],
        radius: u16,
        opacity: u8,
    ) {
        let needed = (src_w as usize).saturating_mul(src_h as usize);
        if rect.is_empty() || src_w == 0 || src_h == 0 || opacity == 0 || pixels.len() < needed {
            return;
        }
        let _ = self.push(DrawCmd::RgbaSurface {
            rect,
            src_w,
            src_h,
            pixels,
            radius,
            opacity,
        });
    }
}

#[inline]
const fn scale_rgba(c: RgbaColor, cov: u8) -> RgbaColor {
    if cov == 255 {
        return c;
    }
    if cov == 0 || c.a == 0 {
        return RgbaColor::rgba(c.r, c.g, c.b, 0);
    }
    let c256 = (cov as u32) + ((cov as u32) >> 7);
    let a = ((c.a as u32 * c256 + 128) >> 8) as u8;
    RgbaColor::rgba(c.r, c.g, c.b, a)
}

#[inline]
const fn isqrt_u32(n: u32) -> u32 {
    if n < 2 {
        return n;
    }
    let mut x = n;
    let mut y = (x + 1) >> 1;
    while y < x {
        x = y;
        y = (x + n / x) >> 1;
    }
    x
}

/// 2x 次像素座標圓角矩形 SDF 覆蓋率 (0..=255)，無浮點、無三角函數
#[inline]
fn rounded_rect_coverage_2x(px: i32, py: i32, rect: Rect, radius: u16) -> u8 {
    let rx0 = rect.x as i32;
    let ry0 = rect.y as i32;
    let rx1 = rect.right() as i32;
    let ry1 = rect.bottom() as i32;
    if px < rx0 || px >= rx1 || py < ry0 || py >= ry1 {
        return 0;
    }
    let r = (radius as i32)
        .min((rect.w as i32) / 2)
        .min((rect.h as i32) / 2);
    if r <= 0 {
        return 255;
    }
    let px2 = 2 * px + 1;
    let py2 = 2 * py + 1;
    let r2 = 2 * r;
    let cx_min = 2 * rx0 + r2;
    let cx_max = 2 * rx1 - r2;
    let cy_min = 2 * ry0 + r2;
    let cy_max = 2 * ry1 - r2;

    let qx = if px2 < cx_min {
        cx_min - px2
    } else if px2 > cx_max {
        px2 - cx_max
    } else {
        0
    };
    let qy = if py2 < cy_min {
        cy_min - py2
    } else if py2 > cy_max {
        py2 - cy_max
    } else {
        0
    };
    if qx == 0 || qy == 0 {
        return 255;
    }
    let d2 = qx * qx + qy * qy;
    let outer2 = (r2 + 1) * (r2 + 1);
    if d2 >= outer2 {
        return 0;
    }
    let inner_r = (r2 - 1).max(0);
    let inner2 = inner_r * inner_r;
    if d2 <= inner2 {
        return 255;
    }
    (((outer2 - d2) * 255) / (outer2 - inner2).max(1)) as u8
}

fn rasterize_aurora_strip(
    rect: Rect,
    dim_alpha: u8,
    sx: u32,
    sx_end: u32,
    y: u32,
    strip: &mut [RgbColor],
) {
    let ox0 = rect.x.max(sx);
    let ox1 = rect.right().min(sx_end);
    if ox1 <= ox0 {
        return;
    }
    let w = rect.w.max(1);
    let h = rect.h.max(1);
    let ny = (((y - rect.y) * 256) / h) as i32; // 0..256

    // 垂直深空暮色基底 (#141326 -> #29274C -> #35294F)
    let base_row = if ny < 140 {
        let t = ((ny * 255) / 140) as u8;
        RgbColor::rgb(0x14, 0x13, 0x26).lerp(LiberatePalette::PRIMARY, t)
    } else {
        let t = (((ny - 140) * 255) / 116).min(255) as u8;
        LiberatePalette::PRIMARY.lerp(RgbColor::rgb(0x3D, 0x2D, 0x52), t)
    };

    // 預先計算 3 個極光能量場之 Y 分量，內迴圈僅做加減乘與位移（零除法）
    let dy1 = ny - 82;
    let dy1_sq = dy1 * dy1;
    const R1_SQ: i32 = 172 * 172;

    let dy2 = ((ny - 196) * 3) / 2;
    let dy2_sq = dy2 * dy2;
    const R2_SQ: i32 = 176 * 176;

    let x_step_q8 = ((256u64 << 8) / (w as u64)) as i32;
    let mut nx_q8 = (((ox0 - rect.x) as i32) * x_step_q8) + 128;
    let bayer_y = (y & 1) as i32;

    for (idx, px_out) in strip[(ox0 - sx) as usize..(ox1 - sx) as usize]
        .iter_mut()
        .enumerate()
    {
        let nx = nx_q8 >> 8;
        nx_q8 += x_step_q8;

        let mut r = base_row.r as i32;
        let mut g = base_row.g as i32;
        let mut b = base_row.b as i32;

        // 極光星雲 1：左上偏中 #634FA2 輔助紫柔和光暈
        let dx1 = nx - 74;
        let d1 = dx1 * dx1 + dy1_sq;
        if d1 < R1_SQ {
            let w1 = ((R1_SQ - d1) * 210) / R1_SQ;
            let g1 = (w1 * w1) >> 8;
            r += ((0x6E - r) * g1) >> 8;
            g += ((0x56 - g) * g1) >> 8;
            b += ((0xB8 - b) * g1) >> 8;
        }

        // 極光星雲 2：右下地平線 #B18672 暖陶土 + #FFE599 柔金暮光
        let dx2 = nx - 196;
        let d2 = dx2 * dx2 + dy2_sq;
        if d2 < R2_SQ {
            let w2 = ((R2_SQ - d2) * 205) / R2_SQ;
            let g2 = (w2 * w2) >> 8;
            r += ((0xC4 - r) * g2) >> 8;
            g += ((0x8F - g) * g2) >> 8;
            b += ((0x76 - b) * g2) >> 8;
        }

        // 極光絲帶 3：橫跨中段之流線極光弧帶 (#D9D2E9 / #FFDE59 微光)
        let arc_x = nx - 118;
        let wave_y = 114 + ((arc_x * arc_x) >> 8) - (nx >> 3);
        let band_dist = (ny - wave_y).abs();
        if band_dist < 44 {
            let wb = ((44 - band_dist) * 96) / 44;
            let gb = (wb * wb) >> 8;
            r += ((0xE8 - r) * gb) >> 9;
            g += ((0xDC - g) * gb) >> 9;
            b += ((0xF6 - b) * gb) >> 9;
        }

        // 2x2 Bayer 有序微抖動消除 8-bit 漸層色帶
        let bx = ((ox0 as usize + idx) & 1) as i32;
        let dither = ((bx ^ (bayer_y << 1)) - 1).clamp(-1, 1);
        let mut c = RgbColor::rgb(
            (r + dither).clamp(0, 255) as u8,
            (g + dither).clamp(0, 255) as u8,
            (b + dither).clamp(0, 255) as u8,
        );
        if dim_alpha > 0 {
            c = RgbaColor::rgba(0x12, 0x11, 0x22, dim_alpha).blend_over(c);
        }
        *px_out = c;
    }
}

fn rasterize_rounded_fill_strip(
    rect: Rect,
    radius: u16,
    color: RgbaColor,
    sx: u32,
    sx_end: u32,
    y: u32,
    strip: &mut [RgbColor],
) {
    let ox0 = rect.x.max(sx);
    let ox1 = rect.right().min(sx_end);
    if ox1 <= ox0 {
        return;
    }
    let r = (radius as u32).min(rect.w / 2).min(rect.h / 2);
    let in_middle_rows = y >= rect.y + r && y < rect.bottom().saturating_sub(r);

    if r == 0 || in_middle_rows {
        let s = &mut strip[(ox0 - sx) as usize..(ox1 - sx) as usize];
        if color.a == 255 {
            s.fill(RgbColor::rgb(color.r, color.g, color.b));
        } else {
            for px in s {
                *px = color.blend_over(*px);
            }
        }
        return;
    }

    // 頂底圓角列：中間直線段直接批次填色，僅左右 r 像素執行 2x SDF 抗鋸齒
    let mid_x0 = (rect.x + r).max(ox0).min(ox1);
    let mid_x1 = rect.right().saturating_sub(r).max(mid_x0).min(ox1);

    for px in ox0..mid_x0 {
        let cov = rounded_rect_coverage_2x(px as i32, y as i32, rect, radius);
        if cov > 0 {
            let i = (px - sx) as usize;
            strip[i] = scale_rgba(color, cov).blend_over(strip[i]);
        }
    }
    if mid_x1 > mid_x0 {
        let s = &mut strip[(mid_x0 - sx) as usize..(mid_x1 - sx) as usize];
        if color.a == 255 {
            s.fill(RgbColor::rgb(color.r, color.g, color.b));
        } else {
            for p in s {
                *p = color.blend_over(*p);
            }
        }
    }
    for px in mid_x1..ox1 {
        let cov = rounded_rect_coverage_2x(px as i32, y as i32, rect, radius);
        if cov > 0 {
            let i = (px - sx) as usize;
            strip[i] = scale_rgba(color, cov).blend_over(strip[i]);
        }
    }
}

fn rasterize_drop_shadow_strip(
    caster: Rect,
    radius: u16,
    blur: u16,
    offset_y: i16,
    color: RgbaColor,
    sx: u32,
    sx_end: u32,
    y: u32,
    strip: &mut [RgbColor],
) {
    let b = blur as i32;
    let cx0 = caster.x as i32;
    let cy0 = caster.y as i32 + offset_y as i32;
    let cx1 = caster.right() as i32;
    let cy1 = caster.bottom() as i32 + offset_y as i32;

    let ox0 = (cx0 - b).max(sx as i32);
    let ox1 = (cx1 + b).min(sx_end as i32);
    if ox1 <= ox0 {
        return;
    }

    let r = (radius as i32)
        .min((caster.w as i32) / 2)
        .min((caster.h as i32) / 2);
    let r2 = 2 * r;
    let blur2 = (2 * b).max(1) as u32;
    let blur2_sq = blur2 * blur2;

    let core_x0 = 2 * cx0 + r2;
    let core_x1 = 2 * cx1 - r2;
    let core_y0 = 2 * cy0 + r2;
    let core_y1 = 2 * cy1 - r2;

    let py2 = 2 * (y as i32) + 1;
    let qy = if py2 < core_y0 {
        (core_y0 - py2) as u32
    } else if py2 > core_y1 {
        (py2 - core_y1) as u32
    } else {
        0
    };

    let max_dist2 = (r2 as u32) + blur2;
    let max_dist2_sq = max_dist2 * max_dist2;

    // 拆分為左圓角段、中間直線常數段（qx == 0）與右圓角段，省去 90% 逐像素開方與除法
    let mid_px0 = ((core_x0 + 1) >> 1).clamp(ox0, ox1);
    let mid_px1 = (core_x1 >> 1).clamp(mid_px0, ox1);

    for range in [ox0..mid_px0, mid_px1..ox1] {
        for px in range {
            let px2 = 2 * px + 1;
            let qx = if px2 < core_x0 {
                (core_x0 - px2) as u32
            } else if px2 > core_x1 {
                (px2 - core_x1) as u32
            } else {
                0
            };
            let dist2 = if qy == 0 {
                qx
            } else if qx == 0 {
                qy
            } else {
                let d_sq = qx * qx + qy * qy;
                if d_sq >= max_dist2_sq {
                    continue;
                }
                isqrt_u32(d_sq)
            };
            let over2 = dist2.saturating_sub(r2 as u32);
            if over2 >= blur2 {
                continue;
            }
            let t = blur2 - over2;
            let alpha = ((color.a as u32 * t * t) / blur2_sq) as u8;
            if alpha > 0 {
                let idx = (px as u32 - sx) as usize;
                strip[idx] = RgbaColor::rgba(color.r, color.g, color.b, alpha).blend_over(strip[idx]);
            }
        }
    }

    if mid_px1 > mid_px0 {
        let over2 = qy.saturating_sub(r2 as u32);
        if over2 < blur2 {
            let t = blur2 - over2;
            let alpha = ((color.a as u32 * t * t) / blur2_sq) as u8;
            if alpha > 0 {
                let span_c = RgbaColor::rgba(color.r, color.g, color.b, alpha);
                let i0 = (mid_px0 as u32 - sx) as usize;
                let i1 = (mid_px1 as u32 - sx) as usize;
                for dst in &mut strip[i0..i1] {
                    *dst = span_c.blend_over(*dst);
                }
            }
        }
    }
}

/// 1024x1024 規範空間下 7 頂點現代斜箭嘴游標之 4x 有向距離場 (Signed Distance * 4)
/// 負值代表位於箭身內部，0 代表精確多邊形邊界，正值代表外部距離（整數歐幾里得 SDF，零浮點）
#[inline]
fn pointer_cursor_sdf_4x(ux: i32, uy: i32) -> i32 {
    const VERTS: [(i32, i32); 7] = [
        (24, 24),   // V0: 箭尖熱點
        (24, 784),  // V1: 左翼底端（垂直左緣）
        (216, 608), // V2: 左翼內摺角
        (356, 908), // V3: 箭柄左下尾端
        (468, 854), // V4: 箭柄右下尾端（垂直封口）
        (328, 558), // V5: 右翼內凹角
        (576, 564), // V6: 右翼外端
    ];

    let mut inside = false;
    let mut min_d2: i64 = i64::MAX;
    let mut j = VERTS.len() - 1;
    let px = ux as i64;
    let py = uy as i64;

    for i in 0..VERTS.len() {
        let (x0, y0) = (VERTS[j].0 as i64, VERTS[j].1 as i64);
        let (x1, y1) = (VERTS[i].0 as i64, VERTS[i].1 as i64);
        let ex = x1 - x0;
        let ey = y1 - y0;
        let wx = px - x0;
        let wy = py - y0;

        let elen2 = ex * ex + ey * ey;
        let proj = (wx * ex + wy * ey).clamp(0, elen2);
        let cx = x0 + (ex * proj) / elen2.max(1);
        let cy = y0 + (ey * proj) / elen2.max(1);
        let dx = px - cx;
        let dy = py - cy;
        let d2 = dx * dx + dy * dy;
        if d2 < min_d2 {
            min_d2 = d2;
        }

        if (y0 > py) != (y1 > py) {
            let x_cross = x0 + ((x1 - x0) * (py - y0)) / (y1 - y0);
            if px < x_cross {
                inside = !inside;
            }
        }
        j = i;
    }

    let clamped_d2 = (min_d2.min((u32::MAX as i64) / 16) as u32) * 16;
    let dist_4x = isqrt_u32(clamped_d2) as i32;
    if inside { -dist_4x } else { dist_4x }
}

#[allow(clippy::too_many_arguments)]
fn rasterize_icon_on_strip(
    ix: u32,
    iy: u32,
    size: u16,
    kind: UiIconKind,
    color: RgbaColor,
    sx: u32,
    sx_end: u32,
    y: u32,
    strip: &mut [RgbColor],
) {
    let sz = size as u32;
    let ox0 = ix.max(sx);
    let ox1 = (ix + sz).min(sx_end);
    if ox1 <= ox0 || sz < 8 {
        return;
    }

    if kind == UiIconKind::PointerCursor {
        // 高精度 1024-unit 多邊形 SDF 抗鋸齒向量游標（隨邏輯 DPI 與輔助指標倍率無損平滑縮放）
        // 配色編碼：
        // - PURE_WHITE (0xFF,0xFF,0xFF) -> 預設深藍黑內核 + 純白抗鋸齒外框
        // - (0xFE,0xFE,0xFE)            -> 純白高對比內核 + 深曜石外框
        // - 其他自訂 RGB                -> 主題色內核 + 高對比白邊外框
        let (core_rgb, outline_rgb) = if color.r == 0xFF && color.g == 0xFF && color.b == 0xFF {
            (RgbColor::rgb(0x0D, 0x0B, 0x1A), LiberatePalette::PURE_WHITE)
        } else if color.r == 0xFE && color.g == 0xFE && color.b == 0xFE {
            (LiberatePalette::PURE_WHITE, RgbColor::rgb(0x0E, 0x0C, 0x1C))
        } else {
            (RgbColor::rgb(color.r, color.g, color.b), LiberatePalette::PURE_WHITE)
        };

        let uy = ((((y - iy) * 2 + 1) * 512) / sz) as i32;
        if uy <= 1016 {
            let aa_4x = ((4096 / sz).max(4)) as i32;
            let border_4x = (46 * 4).max((aa_4x * 23) / 20);
            let outer_edge_4x = border_4x + aa_4x / 2;
            let shadow_outer_4x = border_4x + aa_4x * 2;
            let base_a = color.a as u32;

            for px in ox0..ox1 {
                let ux = ((((px - ix) * 2 + 1) * 512) / sz) as i32;
                if ux > 696 {
                    continue;
                }
                let idx = (px - sx) as usize;
                let sd_4x = pointer_cursor_sdf_4x(ux, uy);

                // 1) 柔和偏移投影（讓白色外框於淺色視窗背景上依然清晰立體）
                if sd_4x >= border_4x - aa_4x {
                    let sh_sd = pointer_cursor_sdf_4x(ux - 26, uy - 34);
                    if sh_sd < shadow_outer_4x {
                        let sh_cov = (((shadow_outer_4x - sh_sd) * 72) / (aa_4x * 3).max(1))
                            .clamp(0, 72) as u32;
                        let sh_a = ((sh_cov * base_a + 127) / 255) as u8;
                        if sh_a > 0 {
                            strip[idx] = RgbaColor::rgba(0x05, 0x04, 0x0E, sh_a).blend_over(strip[idx]);
                        }
                    }
                }

                // 2) 外框與箭身內核之次像素 SDF 抗鋸齒合成
                if sd_4x < outer_edge_4x {
                    let shape_cov = (((outer_edge_4x - sd_4x) * 255) / aa_4x).clamp(0, 255) as u32;
                    let core_t = (((aa_4x / 2 - sd_4x) * 255) / aa_4x).clamp(0, 255) as u8;
                    let rgb = outline_rgb.lerp(core_rgb, core_t);
                    let eff_a = ((shape_cov * base_a + 127) / 255) as u8;
                    if eff_a == 255 {
                        strip[idx] = rgb;
                    } else if eff_a > 0 {
                        strip[idx] = RgbaColor::from_rgb(rgb, eff_a).blend_over(strip[idx]);
                    }
                }
            }
        }
        return;
    }

    // 正規化至 16x16 虛擬向量網格，支援任意圖示尺寸縮放
    let ny = (((y - iy) * 16) / sz) as i32;
    for px in ox0..ox1 {
        let nx = (((px - ix) * 16) / sz) as i32;
        let idx = (px - sx) as usize;

        let cov: u8 = match kind {
            UiIconKind::LiberateTiles => {
                // Liberate 四格圓角星徽（左上、右上、左下主格 + 右下旋轉亮點）
                let in_tl = (2..=6).contains(&nx) && (2..=6).contains(&ny);
                let in_tr = (9..=13).contains(&nx) && (2..=6).contains(&ny);
                let in_bl = (2..=6).contains(&nx) && (9..=13).contains(&ny);
                let in_br = (nx - 11).abs() + (ny - 11).abs() <= 3;
                if in_tl || in_tr || in_bl || in_br {
                    let corner_cut = ((nx == 2 || nx == 6) && (ny == 2 || ny == 6))
                        || ((nx == 9 || nx == 13) && (ny == 2 || ny == 6))
                        || ((nx == 2 || nx == 6) && (ny == 9 || ny == 13));
                    if corner_cut { 110 } else { 255 }
                } else {
                    0
                }
            }
            UiIconKind::SearchGlass => {
                let dx = nx - 6;
                let dy = ny - 6;
                let d2 = dx * dx + dy * dy;
                let ring = (12..=24).contains(&d2);
                let handle = nx >= 10 && ny >= 10 && (nx - ny).abs() <= 1 && nx <= 14;
                if ring || handle { 240 } else { 0 }
            }
            UiIconKind::WifiSignal => {
                let dx = nx - 8;
                let dy = ny - 12;
                let d2 = dx * dx + dy * dy;
                let in_cone = dy <= 0 && dx.abs() <= (-dy) + 1;
                let dot = d2 <= 2;
                let arc1 = in_cone && (18..=30).contains(&d2);
                let arc2 = in_cone && (56..=78).contains(&d2);
                if dot || arc1 || arc2 { 245 } else { 0 }
            }
            UiIconKind::VolumeWave => {
                let cone = ((2..=4).contains(&nx) && (6..=9).contains(&ny))
                    || ((5..=7).contains(&nx) && (8 - ny).abs() <= (nx - 2));
                let dx = nx - 7;
                let dy = ny - 8;
                let d2 = dx * dx + dy * dy;
                let wave = nx >= 9 && ((12..=20).contains(&d2) || (32..=46).contains(&d2));
                if cone || wave { 240 } else { 0 }
            }
            UiIconKind::ControlSliders => {
                let top_track = (2..=13).contains(&nx) && (4..=6).contains(&ny);
                let bot_track = (2..=13).contains(&nx) && (10..=12).contains(&ny);
                let knob1 = (nx - 10).abs() <= 2 && (ny - 5).abs() <= 2;
                let knob2 = (nx - 5).abs() <= 2 && (ny - 11).abs() <= 2;
                if knob1 || knob2 {
                    255
                } else if top_track || bot_track {
                    135
                } else {
                    0
                }
            }
            UiIconKind::FolderGlyph => {
                let tab = (2..=6).contains(&nx) && (3..=4).contains(&ny);
                let body = (2..=13).contains(&nx) && (5..=12).contains(&ny);
                if tab || body { 245 } else { 0 }
            }
            UiIconKind::TerminalGlyph => {
                let arrow = (3..=7).contains(&nx)
                    && ((ny >= 4 && ny <= 8 && (nx - 3) == (ny - 4))
                        || (ny > 8 && ny <= 12 && (nx - 3) == (12 - ny)));
                let bar = (8..=13).contains(&nx) && ny == 12;
                if arrow || bar { 255 } else { 0 }
            }
            UiIconKind::CodeGlyph => {
                let left_br = nx <= 6 && (ny - 8).abs() <= 4 && (6 - nx) == (ny - 8).abs();
                let right_br = nx >= 9 && (ny - 8).abs() <= 4 && (nx - 9) == (ny - 8).abs();
                if left_br || right_br { 255 } else { 0 }
            }
            UiIconKind::StoreBag => {
                let bag = (3..=12).contains(&nx) && (6..=13).contains(&ny);
                let handle = (6..=9).contains(&nx) && (3..=5).contains(&ny) && (nx == 6 || nx == 9 || ny == 3);
                if bag || handle { 245 } else { 0 }
            }
            UiIconKind::ShieldLock => {
                let half_w = if ny < 3 || ny > 13 {
                    -1
                } else if ny <= 8 {
                    5
                } else {
                    13 - ny
                };
                if (nx - 8).abs() <= half_w { 245 } else { 0 }
            }
            UiIconKind::GlobeBrowser => {
                let dx = nx - 8;
                let dy = ny - 8;
                let d2 = dx * dx + dy * dy;
                let outer = (22..=36).contains(&d2);
                let cross = d2 <= 36 && (dx.abs() <= 1 || dy.abs() <= 1);
                if outer || cross { 245 } else { 0 }
            }
            UiIconKind::HomeGlyph => {
                let roof = (3..=7).contains(&ny) && (nx - 8).abs() <= (ny - 2);
                let wall = (8..=13).contains(&ny) && (4..=12).contains(&nx) && !((7..=9).contains(&nx) && ny >= 10);
                if roof || wall { 245 } else { 0 }
            }
            UiIconKind::BackChevron => {
                let hit = (4..=12).contains(&ny) && ((nx - 5) - (ny - 8).abs()).abs() <= 1;
                if hit { 255 } else { 0 }
            }
            UiIconKind::PaletteSpark => {
                let d = (nx - 8).abs() + (ny - 8).abs();
                if d <= 5 && !(nx == 8 && ny == 8) { 245 } else { 0 }
            }
            UiIconKind::PointerCursor => 0,
            UiIconKind::WinMinimize => {
                if (4..=11).contains(&nx) && (7..=8).contains(&ny) { 245 } else { 0 }
            }
            UiIconKind::WinMaximize => {
                let on_box = (4..=11).contains(&nx)
                    && (4..=11).contains(&ny)
                    && (nx == 4 || nx == 11 || ny == 4 || ny == 11 || ny == 5);
                if on_box { 245 } else { 0 }
            }
            UiIconKind::WinRestore => {
                let front = (4..=9).contains(&nx)
                    && (6..=11).contains(&ny)
                    && (nx == 4 || nx == 9 || ny == 6 || ny == 11);
                let back = ((6..=11).contains(&nx) && ny == 4)
                    || (nx == 11 && (4..=9).contains(&ny));
                if front || back { 245 } else { 0 }
            }
            UiIconKind::WinClose => {
                let in_box = (4..=11).contains(&nx) && (4..=11).contains(&ny);
                let d1 = (nx - ny).abs();
                let d2 = ((nx + ny) - 15).abs();
                if in_box && (d1 == 0 || d2 == 0) {
                    245
                } else if in_box && (d1 == 1 || d2 == 1) {
                    85
                } else {
                    0
                }
            }
            UiIconKind::DocumentText => {
                let page = (3..=12).contains(&nx)
                    && (2..=13).contains(&ny)
                    && !(nx >= 10 && ny <= 4 && (nx - 9) > (ny - 1));
                let lines_cut = (5..=10).contains(&nx)
                    && (ny == 7 || ny == 9 || (ny == 11 && nx <= 8));
                if page && !lines_cut { 240 } else { 0 }
            }
            UiIconKind::AppPackage => {
                let box_hit = (3..=12).contains(&nx)
                    && (3..=12).contains(&ny)
                    && !((nx == 3 || nx == 12) && (ny == 3 || ny == 12));
                let core_cut = (nx - 7).abs() + (ny - 7).abs() <= 2;
                if box_hit && !core_cut { 245 } else { 0 }
            }
            UiIconKind::NewFolderPlus => {
                let plus = ((11..=12).contains(&nx) && (8..=13).contains(&ny))
                    || ((9..=14).contains(&nx) && (10..=11).contains(&ny));
                let guard = (8..=14).contains(&nx) && (7..=13).contains(&ny);
                let tab = (2..=6).contains(&nx) && (3..=4).contains(&ny);
                let body = (2..=12).contains(&nx) && (5..=11).contains(&ny);
                if plus {
                    255
                } else if guard {
                    0
                } else if tab || body {
                    235
                } else {
                    0
                }
            }
            UiIconKind::NewDocPlus => {
                let plus = ((11..=12).contains(&nx) && (8..=13).contains(&ny))
                    || ((9..=14).contains(&nx) && (10..=11).contains(&ny));
                let guard = (8..=14).contains(&nx) && (7..=13).contains(&ny);
                let page = (3..=11).contains(&nx)
                    && (2..=12).contains(&ny)
                    && !(nx >= 9 && ny <= 4);
                if plus {
                    255
                } else if guard {
                    0
                } else if page {
                    235
                } else {
                    0
                }
            }
            UiIconKind::TrashBin => {
                let lid = (3..=12).contains(&nx) && ny == 4;
                let handle = (6..=9).contains(&nx) && ny == 3;
                let can = (4..=11).contains(&nx)
                    && (6..=13).contains(&ny)
                    && !((nx == 4 || nx == 11) && ny == 13);
                let slits = (8..=11).contains(&ny) && (nx == 6 || nx == 9);
                if lid || handle || (can && !slits) { 245 } else { 0 }
            }
            UiIconKind::GridView => {
                let in_x = (3..=6).contains(&nx) || (9..=12).contains(&nx);
                let in_y = (3..=6).contains(&ny) || (9..=12).contains(&ny);
                if in_x && in_y { 245 } else { 0 }
            }
            UiIconKind::ListView => {
                let row_y = (4..=5).contains(&ny)
                    || (7..=8).contains(&ny)
                    || (10..=11).contains(&ny);
                let bar_x = (3..=4).contains(&nx) || (6..=13).contains(&nx);
                if row_y && bar_x { 245 } else { 0 }
            }
            UiIconKind::ChevronRight => {
                let hit = (4..=12).contains(&ny) && ((11 - nx) - (ny - 8).abs()).abs() <= 1;
                if hit { 255 } else { 0 }
            }
            UiIconKind::UpLevelArrow => {
                let stem = (7..=8).contains(&nx) && (5..=13).contains(&ny);
                let dx = if nx <= 7 { 7 - nx } else { nx - 8 };
                let head = (3..=7).contains(&ny) && (dx - (ny - 3)).abs() <= 1;
                if stem || head { 255 } else { 0 }
            }
            UiIconKind::HardDrive => {
                let hull = (2..=13).contains(&nx)
                    && (4..=12).contains(&ny)
                    && !((nx == 2 || nx == 13) && (ny == 4 || ny == 12));
                let slot_cut = (4..=9).contains(&nx) && ny == 10;
                let led_cut = nx == 11 && ny == 10;
                if hull && !slot_cut && !led_cut { 245 } else { 0 }
            }
        };

        if cov > 0 {
            strip[idx] = scale_rgba(color, cov).blend_over(strip[idx]);
        }
    }
}

fn rasterize_aurora_cached_strip(
    rect: Rect,
    dim_alpha: u8,
    sx: u32,
    sx_end: u32,
    y: u32,
    strip: &mut [RgbColor],
    cache: &WallpaperCache,
) {
    let ox0 = rect.x.max(sx);
    let ox1 = rect.right().min(sx_end);
    if ox1 <= ox0 {
        return;
    }
    let w = rect.w.max(1);
    let h = rect.h.max(1);
    let ny = (((y - rect.y) * (AURORA_LUT_SIZE as u32)) / h) as usize;
    let lut_row = cache.sample_row(ny, dim_alpha);

    let x_step_q8 = (((AURORA_LUT_SIZE as u64) << 8) / (w as u64)) as u32;
    let mut nx_q8 = ((ox0 - rect.x) * x_step_q8) + 128;
    for dst in &mut strip[(ox0 - sx) as usize..(ox1 - sx) as usize] {
        *dst = lut_row[((nx_q8 >> 8) as usize) & (AURORA_LUT_SIZE - 1)];
        nx_q8 = nx_q8.wrapping_add(x_step_q8);
    }
}


/// 計算單一掃描線 `y` 上經懸浮放大與邊緣果凍拉扯後之等效水平區間與圓角半徑（每列僅幾次整數乘法，零浮點）
#[inline]
fn compute_jelly_row_rect(base: Rect, radius: u16, jp: JellyParams, y: u32) -> Option<(Rect, u16)> {
    let sc = (jp.scale_permille as i32).clamp(750, 1350);
    let new_w = (((base.w as i32) * sc + 500) / 1000).max(4);
    let new_h = (((base.h as i32) * sc + 500) / 1000).max(4);

    let cx2 = (base.x as i32) * 2 + (base.w as i32) + (jp.shift_x as i32) * 2;
    let cy2 = (base.y as i32) * 2 + (base.h as i32) + (jp.shift_y as i32) * 2;
    let mut x0 = (cx2 - new_w) / 2;
    let mut x1 = x0 + new_w;
    let mut y0 = (cy2 - new_h) / 2;
    let mut y1 = y0 + new_h;

    let py = (jp.pull_y as i32).clamp(-12, 12);
    if py < 0 {
        y0 += py;
        y1 += py / 4;
    } else if py > 0 {
        y1 += py;
        y0 += py / 4;
    }

    let yi = y as i32;
    if yi < y0 || yi >= y1 {
        return None;
    }

    let px = (jp.pull_x as i32).clamp(-14, 14);
    if px != 0 {
        let ry = new_h.max(24);
        let dy = (yi - (jp.focus_y as i32)).abs();
        if dy < ry {
            let t = ((ry - dy) * 256) / ry;
            let wy = (t * t) >> 8; // 0..=256 平滑鐘形包絡
            if px > 0 {
                x1 += (px * wy + 128) >> 8;
                x0 += (px * wy) >> 10;
            } else {
                let apx = -px;
                x0 -= (apx * wy + 128) >> 8;
                x1 -= (apx * wy) >> 10;
            }
        }
    }

    let rx0 = x0.max(0) as u32;
    let rx1 = x1.max((rx0 as i32) + 2) as u32;
    let ry0 = y0.max(0) as u32;
    let ry1 = y1.max((ry0 as i32) + 2) as u32;
    let eff_r = (((radius as u32) * (sc as u32) + 500) / 1000).min(64) as u16;
    Some((Rect::new(rx0, ry0, rx1 - rx0, ry1 - ry0), eff_r))
}

fn rasterize_rounded_border_strip(
    rect: Rect,
    radius: u16,
    thickness: u16,
    color: RgbaColor,
    sx: u32,
    sx_end: u32,
    y: u32,
    strip: &mut [RgbColor],
) {
    let ox0 = rect.x.max(sx);
    let ox1 = rect.right().min(sx_end);
    if ox1 <= ox0 {
        return;
    }
    let t = thickness as u32;
    let inner = rect.inset(t);
    let inner_r = radius.saturating_sub(thickness);
    let r = (radius as u32).min(rect.w / 2).min(rect.h / 2);

    if y >= rect.y + r && y < rect.bottom().saturating_sub(r) && !inner.is_empty() {
        let lx1 = inner.x.min(ox1);
        if lx1 > ox0 {
            for px in &mut strip[(ox0 - sx) as usize..(lx1 - sx) as usize] {
                *px = color.blend_over(*px);
            }
        }
        let rx0 = inner.right().max(ox0);
        if ox1 > rx0 {
            for px in &mut strip[(rx0 - sx) as usize..(ox1 - sx) as usize] {
                *px = color.blend_over(*px);
            }
        }
        return;
    }

    for px in ox0..ox1 {
        let cov_out = rounded_rect_coverage_2x(px as i32, y as i32, rect, radius);
        if cov_out == 0 {
            continue;
        }
        let cov_in = if inner.is_empty() {
            0
        } else {
            rounded_rect_coverage_2x(px as i32, y as i32, inner, inner_r)
        };
        let cov = cov_out.saturating_sub(cov_in);
        if cov > 0 {
            let i = (px - sx) as usize;
            strip[i] = scale_rgba(color, cov).blend_over(strip[i]);
        }
    }
}

fn rasterize_cmd_on_strip(
    cmd: &DrawCmd<'_>,
    sx: u32,
    sx_end: u32,
    y: u32,
    strip: &mut [RgbColor],
    cache: Option<&WallpaperCache>,
) {
    match *cmd {
        DrawCmd::AuroraBackdrop { rect, dim_alpha } => {
            if let Some(c) = cache {
                if c.ready {
                    rasterize_aurora_cached_strip(rect, dim_alpha, sx, sx_end, y, strip, c);
                    return;
                }
            }
            rasterize_aurora_strip(rect, dim_alpha, sx, sx_end, y, strip);
        }
        DrawCmd::SolidRect { rect, color } => {
            let ox0 = rect.x.max(sx);
            let ox1 = rect.right().min(sx_end);
            if ox1 > ox0 {
                strip[(ox0 - sx) as usize..(ox1 - sx) as usize].fill(color);
            }
        }
        DrawCmd::AlphaRect { rect, color } => {
            let ox0 = rect.x.max(sx);
            let ox1 = rect.right().min(sx_end);
            if ox1 > ox0 {
                for px in &mut strip[(ox0 - sx) as usize..(ox1 - sx) as usize] {
                    *px = color.blend_over(*px);
                }
            }
        }
        DrawCmd::RgbaSurface {
            rect,
            src_w,
            src_h,
            pixels,
            radius,
            opacity,
        } => {
            let ox0 = rect.x.max(sx);
            let ox1 = rect.right().min(sx_end);
            let needed = (src_w as usize).saturating_mul(src_h as usize);
            if ox1 <= ox0 || rect.w == 0 || rect.h == 0 || needed == 0 || pixels.len() < needed {
                return;
            }
            let dy = y.saturating_sub(rect.y);
            let sy = (((dy as u64) * (src_h as u64)) / (rect.h as u64))
                .min((src_h as u64).saturating_sub(1)) as usize;
            let row_base = sy * (src_w as usize);
            let rad = (radius as u32).min(rect.w / 2).min(rect.h / 2);

            // 1:1 無縮放無圓角快速掃描線路徑（常態桌面外部視窗渲染零除法）
            if rad == 0 && rect.w == (src_w as u32) && rect.h == (src_h as u32) && opacity == 255 {
                let start_dx = (ox0 - rect.x) as usize;
                let count = (ox1 - ox0) as usize;
                let src_slice = &pixels[row_base + start_dx..row_base + start_dx + count];
                let dst_slice = &mut strip[(ox0 - sx) as usize..(ox1 - sx) as usize];
                for (dst_px, &argb) in dst_slice.iter_mut().zip(src_slice.iter()) {
                    let a = ((argb >> 24) & 0xFF) as u8;
                    let r = ((argb >> 16) & 0xFF) as u8;
                    let g = ((argb >> 8) & 0xFF) as u8;
                    let b = (argb & 0xFF) as u8;
                    if a == 255 {
                        *dst_px = RgbColor::rgb(r, g, b);
                    } else if a > 0 {
                        *dst_px = RgbaColor::rgba(r, g, b, a).blend_over(*dst_px);
                    }
                }
                return;
            }

            let corner_dy = if rad > 0 && dy < rad {
                Some(rad - 1 - dy)
            } else if rad > 0 && dy >= rect.h - rad {
                Some(dy - (rect.h - rad))
            } else {
                None
            };
            let r_sq = rad * rad;

            let use_bilinear = (rect.w != (src_w as u32) || rect.h != (src_h as u32))
                && src_w >= 2
                && src_h >= 2;
            let max_sy_q8 = ((src_h as i64) - 1) << 8;
            let gy_q8 = ((((dy as i64) * 2 + 1) * (src_h as i64) * 128) / (rect.h as i64))
                .saturating_sub(128)
                .clamp(0, max_sy_q8);
            let by0 = (gy_q8 >> 8) as usize;
            let by1 = (by0 + 1).min((src_h as usize) - 1);
            let wy = (gy_q8 & 0xFF) as u32;
            let row0_base = by0 * (src_w as usize);
            let row1_base = by1 * (src_w as usize);
            let max_sx_q8 = ((src_w as i64) - 1) << 8;

            for x in ox0..ox1 {
                let dx = x - rect.x;
                if let Some(cdy) = corner_dy {
                    let cdx = if dx < rad {
                        Some(rad - 1 - dx)
                    } else if dx >= rect.w - rad {
                        Some(dx - (rect.w - rad))
                    } else {
                        None
                    };
                    if let Some(cx_dist) = cdx {
                        if cx_dist * cx_dist + cdy * cdy > r_sq {
                            continue;
                        }
                    }
                }

                let (a, r, g, b) = if use_bilinear {
                    let gx_q8 = ((((dx as i64) * 2 + 1) * (src_w as i64) * 128) / (rect.w as i64))
                        .saturating_sub(128)
                        .clamp(0, max_sx_q8);
                    let bx0 = (gx_q8 >> 8) as usize;
                    let bx1 = (bx0 + 1).min((src_w as usize) - 1);
                    let wx = (gx_q8 & 0xFF) as u32;

                    let p00 = pixels[row0_base + bx0];
                    let p10 = pixels[row0_base + bx1];
                    let p01 = pixels[row1_base + bx0];
                    let p11 = pixels[row1_base + bx1];

                    let a00 = (p00 >> 24) & 0xFF;
                    let a10 = (p10 >> 24) & 0xFF;
                    let a01 = (p01 >> 24) & 0xFF;
                    let a11 = (p11 >> 24) & 0xFF;
                    if (a00 | a10 | a01 | a11) == 0 {
                        continue;
                    }

                    let ixw = 256 - wx;
                    let iyw = 256 - wy;
                    let w00 = ixw * iyw;
                    let w10 = wx * iyw;
                    let w01 = ixw * wy;
                    let w11 = wx * wy;

                    if (a00 & a10 & a01 & a11) == 0xFF {
                        let rr = (((p00 >> 16) & 0xFF) * w00
                            + ((p10 >> 16) & 0xFF) * w10
                            + ((p01 >> 16) & 0xFF) * w01
                            + ((p11 >> 16) & 0xFF) * w11
                            + 32768)
                            >> 16;
                        let gg = (((p00 >> 8) & 0xFF) * w00
                            + ((p10 >> 8) & 0xFF) * w10
                            + ((p01 >> 8) & 0xFF) * w01
                            + ((p11 >> 8) & 0xFF) * w11
                            + 32768)
                            >> 16;
                        let bb = ((p00 & 0xFF) * w00
                            + (p10 & 0xFF) * w10
                            + (p01 & 0xFF) * w01
                            + (p11 & 0xFF) * w11
                            + 32768)
                            >> 16;
                        (255u32, rr as u8, gg as u8, bb as u8)
                    } else {
                        // 預乘 Alpha 雙線性插值，杜絕游標透明邊緣黑邊
                        let aa_q16 = a00 * w00 + a10 * w10 + a01 * w01 + a11 * w11;
                        let out_a = (aa_q16 + 32768) >> 16;
                        if out_a == 0 {
                            continue;
                        }
                        let pr = ((p00 >> 16) & 0xFF) * a00 * (w00 >> 4)
                            + ((p10 >> 16) & 0xFF) * a10 * (w10 >> 4)
                            + ((p01 >> 16) & 0xFF) * a01 * (w01 >> 4)
                            + ((p11 >> 16) & 0xFF) * a11 * (w11 >> 4);
                        let pg = ((p00 >> 8) & 0xFF) * a00 * (w00 >> 4)
                            + ((p10 >> 8) & 0xFF) * a10 * (w10 >> 4)
                            + ((p01 >> 8) & 0xFF) * a01 * (w01 >> 4)
                            + ((p11 >> 8) & 0xFF) * a11 * (w11 >> 4);
                        let pb = (p00 & 0xFF) * a00 * (w00 >> 4)
                            + (p10 & 0xFF) * a10 * (w10 >> 4)
                            + (p01 & 0xFF) * a01 * (w01 >> 4)
                            + (p11 & 0xFF) * a11 * (w11 >> 4);
                        let denom = (aa_q16 >> 4).max(1);
                        let rr = ((pr + denom / 2) / denom).min(255) as u8;
                        let gg = ((pg + denom / 2) / denom).min(255) as u8;
                        let bb = ((pb + denom / 2) / denom).min(255) as u8;
                        (out_a, rr, gg, bb)
                    }
                } else {
                    let src_x = (((dx as u64) * (src_w as u64)) / (rect.w as u64))
                        .min((src_w as u64).saturating_sub(1)) as usize;
                    let argb = pixels[row_base + src_x];
                    (
                        (argb >> 24) & 0xFF,
                        ((argb >> 16) & 0xFF) as u8,
                        ((argb >> 8) & 0xFF) as u8,
                        (argb & 0xFF) as u8,
                    )
                };

                let eff_a = ((a * (opacity as u32) + 127) / 255) as u8;
                if eff_a == 0 {
                    continue;
                }
                let slot = &mut strip[(x - sx) as usize];
                if eff_a == 255 {
                    *slot = RgbColor::rgb(r, g, b);
                } else {
                    *slot = RgbaColor::rgba(r, g, b, eff_a).blend_over(*slot);
                }
            }
        }
            DrawCmd::LiberateLogo { rect, color } => {
            let ox0 = rect.x.max(sx);
            let ox1 = rect.right().min(sx_end);
            if ox1 > ox0 {
                for (_logo_dx, px) in strip[(ox0 - sx) as usize..(ox1 - sx) as usize].iter_mut().enumerate() {
                    if liberate_logo_contains(Rect::new(rect.x, rect.y, rect.w, rect.h), ox0 as u32 + _logo_dx as u32, y as u32) {
                        *px = color.blend_over(*px);
                    }
                }
            }
        }
            DrawCmd::LiberateLockup { rect, color } => {
            let ox0 = rect.x.max(sx);
            let ox1 = rect.right().min(sx_end);
            if ox1 > ox0 {
                for (_logo_dx, px) in strip[(ox0 - sx) as usize..(ox1 - sx) as usize].iter_mut().enumerate() {
                    if liberate_lockup_contains(Rect::new(rect.x, rect.y, rect.w, rect.h), ox0 as u32 + _logo_dx as u32, y as u32) {
                        *px = color.blend_over(*px);
                    }
                }
            }
        }
        DrawCmd::VerticalGradient { rect, top, bottom } => {
            let ox0 = rect.x.max(sx);
            let ox1 = rect.right().min(sx_end);
            if ox1 > ox0 {
                let denom = rect.h.saturating_sub(1).max(1);
                let t = (((y - rect.y) * 255) / denom).min(255) as u8;
                strip[(ox0 - sx) as usize..(ox1 - sx) as usize].fill(top.lerp(bottom, t));
            }
        }
        DrawCmd::BorderRect {
            rect,
            thickness,
            color,
        } => {
            let t = thickness as u32;
            let ox0 = rect.x.max(sx);
            let ox1 = rect.right().min(sx_end);
            if ox1 <= ox0 {
                return;
            }
            if y < rect.y.saturating_add(t) || y >= rect.bottom().saturating_sub(t) {
                strip[(ox0 - sx) as usize..(ox1 - sx) as usize].fill(color);
            } else {
                let lx0 = rect.x.max(sx);
                let lx1 = rect.x.saturating_add(t).min(sx_end);
                if lx1 > lx0 {
                    strip[(lx0 - sx) as usize..(lx1 - sx) as usize].fill(color);
                }
                let rx0 = rect.right().saturating_sub(t).max(sx);
                let rx1 = rect.right().min(sx_end);
                if rx1 > rx0 {
                    strip[(rx0 - sx) as usize..(rx1 - sx) as usize].fill(color);
                }
            }
        }
        DrawCmd::DropShadow {
            caster,
            radius,
            blur,
            offset_y,
            color,
        } => {
            rasterize_drop_shadow_strip(caster, radius, blur, offset_y, color, sx, sx_end, y, strip);
        }
        DrawCmd::RoundedRect {
            rect,
            radius,
            color,
        } => {
            rasterize_rounded_fill_strip(rect, radius, color, sx, sx_end, y, strip);
        }
        DrawCmd::RoundedGradient {
            rect,
            radius,
            top,
            bottom,
            alpha,
        } => {
            let denom = rect.h.saturating_sub(1).max(1);
            let t = (((y - rect.y) * 255) / denom).min(255) as u8;
            let row_c = RgbaColor::from_rgb(top.lerp(bottom, t), alpha);
            rasterize_rounded_fill_strip(rect, radius, row_c, sx, sx_end, y, strip);
        }
        DrawCmd::RoundedBorder {
            rect,
            radius,
            thickness,
            color,
        } => {
            rasterize_rounded_border_strip(rect, radius, thickness, color, sx, sx_end, y, strip);
        }
        DrawCmd::JellyRoundedRect {
            rect,
            radius,
            color,
            jelly,
        } => {
            if let Some((row_r, eff_rad)) = compute_jelly_row_rect(rect, radius, jelly, y) {
                rasterize_rounded_fill_strip(row_r, eff_rad, color, sx, sx_end, y, strip);
            }
        }
        DrawCmd::JellyRoundedBorder {
            rect,
            radius,
            thickness,
            color,
            jelly,
        } => {
            if let Some((row_r, eff_rad)) = compute_jelly_row_rect(rect, radius, jelly, y) {
                rasterize_rounded_border_strip(row_r, eff_rad, thickness, color, sx, sx_end, y, strip);
            }
        }
        DrawCmd::JellyRoundedGradient {
            rect,
            radius,
            top,
            bottom,
            alpha,
            jelly,
        } => {
            if let Some((row_r, eff_rad)) = compute_jelly_row_rect(rect, radius, jelly, y) {
                let denom = row_r.h.saturating_sub(1).max(1);
                let t = (((y.saturating_sub(row_r.y)) * 255) / denom).min(255) as u8;
                let row_c = RgbaColor::from_rgb(top.lerp(bottom, t), alpha);
                rasterize_rounded_fill_strip(row_r, eff_rad, row_c, sx, sx_end, y, strip);
            }
        }
        DrawCmd::Icon {
            x,
            y: iy,
            size,
            kind,
            color,
        } => {
            rasterize_icon_on_strip(x, iy, size, kind, color, sx, sx_end, y, strip);
        }
        DrawCmd::Text {
            x,
            y: ty,
            style,
            text,
            fg,
        } => {
            rasterize_smooth_text_on_strip(x, ty, style, text, fg, sx, sx_end, y, strip);
        }
    }
}

// ============================================================================
// 4. UTF-8 OpenType/TrueType (Inter + JetBrains Mono + Noto Sans CJK) 256 階抗鋸齒管線
// ============================================================================

#[inline]
pub const fn line_height_for_scale(scale: u8) -> u32 {
    style_for_scale(scale).line_height as u32
}

/// 以當前系統 UI 字族（Inter + 思源黑體）逐字量度真實像素寬度
pub fn measure_text_width(text: &str, scale: u8) -> u32 {
    services_font::measure_global_text(style_for_scale(scale), text)
}

/// 以當前系統等寬字族（JetBrains Mono + 等寬思源黑體）量度終端機與程式碼寬度
pub fn measure_mono_text_width(text: &str, scale: u8) -> u32 {
    services_font::measure_global_text(mono_style_for_scale(scale), text)
}

pub fn measure_styled_text_width(text: &str, style: TextStyle) -> u32 {
    services_font::measure_global_text(style, text)
}

#[allow(clippy::too_many_arguments)]
fn rasterize_smooth_text_on_strip(
    tx: u32,
    ty: u32,
    style: TextStyle,
    text: &str,
    fg: RgbaColor,
    sx: u32,
    sx_end: u32,
    y: u32,
    strip: &mut [RgbColor],
) {
    if tx >= sx_end || y < ty {
        return;
    }
    let rel_y = y - ty;
    if rel_y >= (style.line_height as u32) {
        return;
    }
    services_font::rasterize_global_text_scanline(style, text, tx, rel_y, sx, sx_end, |px, cov| {
        let idx = (px - sx) as usize;
        strip[idx] = scale_rgba(fg, cov).blend_over(strip[idx]);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ensure_open_source_fonts_loaded_for_test() {
        static INIT: std::sync::Once = std::sync::Once::new();
        INIT.call_once(|| {
            let inter_r: &'static [u8] =
                Box::leak(std::fs::read("../../build/fonts/Inter-Regular.ttf").unwrap().into_boxed_slice());
            let inter_b: &'static [u8] =
                Box::leak(std::fs::read("../../build/fonts/Inter-Bold.ttf").unwrap().into_boxed_slice());
            let jb_m: &'static [u8] =
                Box::leak(std::fs::read("../../build/fonts/JetBrainsMono-Regular.ttf").unwrap().into_boxed_slice());
            let noto: &'static [u8] =
                Box::leak(std::fs::read("../../build/fonts/NotoSansCJK-Regular.ttc").unwrap().into_boxed_slice());
            register_global_font_bytes(inter_r, 0, FontFamily::UiSans, FontWeight::Regular, false);
            register_global_font_bytes(inter_b, 0, FontFamily::UiSans, FontWeight::Bold, false);
            register_global_font_bytes(jb_m, 0, FontFamily::Mono, FontWeight::Regular, false);
            register_global_noto_cjk_ttc(noto);
        });
    }

    struct MemorySurfaceSink {
        width: u32,
        pixels: [RgbColor; 64 * 32],
        flushes: usize,
    }

    impl MemorySurfaceSink {
        fn new() -> Self {
            Self {
                width: 64,
                pixels: [RgbColor::rgb(0, 0, 0); 64 * 32],
                flushes: 0,
            }
        }
    }

    impl ScanlineSink for MemorySurfaceSink {
        fn write_rgb_strip(
            &mut self,
            x: u32,
            y: u32,
            pixels: &[RgbColor],
        ) -> Result<(), &'static str> {
            let start = (y * self.width + x) as usize;
            self.pixels[start..start + pixels.len()].copy_from_slice(pixels);
            Ok(())
        }

        fn flush(&mut self) {
            self.flushes += 1;
        }
    }

    #[test]
    fn verify_step13a_win8_quartic_ease_out_and_cubic_bezier_non_linearity() {
        assert_eq!(ease_out_quart_q16(0), 0);
        assert_eq!(ease_out_quart_q16(Q16_ONE), Q16_ONE);
        assert_eq!(ease_out_quart_q16(Q16_ONE / 2), 61_440);

        let mut prev = 0;
        for step in 1..=16 {
            let cur = ease_out_quart_q16((Q16_ONE * step) / 16);
            assert!(cur > prev);
            prev = cur;
        }
        assert_eq!(cubic_bezier_1d_q16(0, 16_384, 65_536), 0);
        assert_eq!(cubic_bezier_1d_q16(Q16_ONE, 16_384, 65_536), Q16_ONE);
    }

    #[test]
    fn verify_step13a_ios_damped_spring_convergence_and_midflight_interrupt_velocity() {
        let mut spring = Spring1D::new_snappy_ui(0);
        spring.set_target(400);
        let mid_px = spring.step_ms(64);
        assert!(mid_px > 40 && mid_px < 360);
        let vel_before_interrupt = spring.velocity_q16();
        assert!(vel_before_interrupt > 0);

        spring.set_target(100);
        assert_eq!(spring.velocity_q16(), vel_before_interrupt);

        for _ in 0..15 {
            spring.step_ms(40);
        }
        assert!(spring.is_settled());
        assert_eq!(spring.position_px(), 100);
    }

    #[test]
    fn verify_step13a_l1_scanline_alpha_blending_and_dirty_rect_clipping() {
        let mut sink = MemorySurfaceSink::new();
        let mut scene = SceneBuilder::new(LiberatePalette::PRIMARY);
        scene.alpha_rect(
            Rect::new(4, 4, 16, 16),
            RgbaColor::from_rgb(LiberatePalette::SECONDARY, 128),
        );

        let mut dirty = DirtyRegionSet::new(64, 32);
        dirty.mark_dirty(Rect::new(0, 0, 10, 10));
        let strips = scene.present_dirty(&dirty, &mut sink).unwrap();
        assert_eq!(strips, 10);
        assert_eq!(sink.flushes, 1);

        assert_eq!(sink.pixels[2 * 64 + 2], LiberatePalette::PRIMARY);
        let expected_blend =
            RgbaColor::from_rgb(LiberatePalette::SECONDARY, 128).blend_over(LiberatePalette::PRIMARY);
        assert_eq!(sink.pixels[6 * 64 + 6], expected_blend);
        assert_eq!(sink.pixels[12 * 64 + 12], RgbColor::rgb(0, 0, 0));
    }

    #[test]
    fn verify_step13a_sdf_rounded_rect_antialiasing_and_proportional_font() {
        // 1. 驗證比例字距：窄字元 "iii" 明顯窄於寬字元 "MMM"
        ensure_open_source_fonts_loaded_for_test();
        assert!(measure_text_width("iii", 1) < measure_text_width("MMM", 1));

        // 2. 驗證 SDF 圓角矩形：最外頂角像素完全透明、圓弧過渡像素具抗鋸齒半透明混色、中心完全覆蓋
        let mut sink = MemorySurfaceSink::new();
        let mut scene = SceneBuilder::new(LiberatePalette::PRIMARY);
        scene.rounded_rect(
            Rect::new(4, 4, 24, 20),
            6,
            RgbaColor::from_rgb(LiberatePalette::SECONDARY, 255),
        );
        let mut dirty = DirtyRegionSet::new(64, 32);
        dirty.mark_full();
        scene.present_dirty(&dirty, &mut sink).unwrap();

        // (4, 4) 與 (6, 4) 位於 r=6 圓弧外 (d > 6.5)，保持底色 #363559；(7, 4) 位於圓弧邊緣 (d ≈ 6.04)，呈平滑過渡色
        assert_eq!(sink.pixels[4 * 64 + 4], LiberatePalette::PRIMARY);
        assert_eq!(sink.pixels[4 * 64 + 6], LiberatePalette::PRIMARY);
        let edge_px = sink.pixels[4 * 64 + 7];
        assert!(edge_px != LiberatePalette::PRIMARY && edge_px != LiberatePalette::SECONDARY);
        assert_eq!(sink.pixels[12 * 64 + 12], LiberatePalette::SECONDARY);
    }

    #[test]
    fn verify_utf8_cjk_antialiasing_and_tiered_gpu_backend_contract() {
        assert_eq!(RenderBackendTier::SoftwareVbeGop.label(), "VBE/GOP Software");
        assert_eq!(RenderBackendTier::VirtioGpu2d.label(), "VirtIO-GPU 2D DMA");

        // 驗證 UTF-8 繁體中文字串真實寬度量度與 256 階抗鋸齒渲染（絕不退化成亂碼或全空）
        ensure_open_source_fonts_loaded_for_test();
        let w_zh = measure_text_width("所有應用程式", 1);
        let w_ko = measure_text_width("제주어", 1);
        let w_ja = measure_text_width("関西弁", 1);
        assert!(w_zh >= 60 && w_ko >= 28 && w_ja >= 30, "CJK, Hangul, and Japanese glyphs must all measure non-empty");

        let mut sink = MemorySurfaceSink::new();
        let mut scene = SceneBuilder::new(LiberatePalette::PRIMARY);
        scene.text(2, 4, 1, "繁粵한제日関", LiberatePalette::PURE_WHITE);
        let mut dirty = DirtyRegionSet::new(64, 32);
        dirty.mark_full();
        scene.present_dirty(&dirty, &mut sink).unwrap();

        let changed_px = sink
            .pixels
            .iter()
            .filter(|&&c| c != LiberatePalette::PRIMARY)
            .count();
        assert!(changed_px > 40, "CJK glyphs must rasterize visible anti-aliased strokes");
    }


    #[test]
    fn verify_step13b5a_hw_perf_tiers_pentium3_coresolo_and_jelly_edge_pull() {
        use abi::ipc_proto::{assess_hardware_visual_tier, HardwarePerfTier};

        // 1. 硬件性能自動評估：Pentium III (128MB, 48us/scanline) 與 Core Solo+ (512MB, 8us/scanline)
        let (p3_tier, p3_vfx) = assess_hardware_visual_tier(128, 48, false);
        assert_eq!(p3_tier, HardwarePerfTier::Pentium3Class);
        assert!(p3_vfx.animations && p3_vfx.translucency && p3_vfx.hover_jelly);
        assert!(!p3_vfx.ambient_shadows);

        let (cs_tier, cs_vfx) = assess_hardware_visual_tier(512, 8, false);
        assert_eq!(cs_tier, HardwarePerfTier::CoreSoloOrAbove);
        assert!(cs_vfx.animations && cs_vfx.translucency && cs_vfx.hover_jelly && cs_vfx.ambient_shadows);

        let (emb_tier, emb_vfx) = assess_hardware_visual_tier(32, 180, false);
        assert_eq!(emb_tier, HardwarePerfTier::EmbeddedMinimal);
        assert!(!emb_vfx.animations && !emb_vfx.translucency);

        // 2. 離場果凍拉扯與懸浮放大測試：
        //    (a) 滑鼠僅靠近按鈕外側 (x=43, y=16) 時不提前拉長或放大
        let btn = Rect::new(16, 8, 24, 16); // x: 16..40, y: 8..24
        let mut slot = JellySlot::new();
        assert!(!slot.update_pointer(btn, 43, 16, true));
        assert!(slot.params().is_identity());

        //    (b) 進入按鈕內部 (x=28, y=16) 僅微幅放大，無邊緣拉長位移
        assert!(slot.update_pointer(btn, 28, 16, true));
        for _ in 0..10 {
            slot.step_ms(16);
        }
        let jp_in = slot.params();
        assert!(jp_in.scale_permille > 1000);
        assert_eq!(jp_in.pull_x, 0);
        assert_eq!(jp_in.pull_y, 0);

        //    (c) 由右邊緣移出至 (x=43, y=16) 才觸發向右果凍彈性拉扯
        assert!(slot.update_pointer(btn, 43, 16, true));
        for _ in 0..3 {
            slot.step_ms(16);
        }
        let jp = slot.params();
        assert!(jp.scale_permille > 1000);
        assert!(jp.pull_x > 0, "leaving through right edge must pull right edge outward");

        let mut sink = MemorySurfaceSink::new();
        let mut scene = SceneBuilder::new(LiberatePalette::PRIMARY);
        scene.jelly_rounded_rect(
            btn,
            5,
            RgbaColor::from_rgb(LiberatePalette::SECONDARY, 255),
            jp,
        );
        let mut dirty = DirtyRegionSet::new(64, 32);
        dirty.mark_dirty(jelly_outer_bounds(btn, jp));
        scene.present_dirty(&dirty, &mut sink).unwrap();

        // 原始右邊界為 x=39；經懸浮放大與右邊緣果凍拉扯後，中線 y=16 於 x=42 處必須已被果凍弧面覆蓋
        assert_eq!(sink.pixels[16 * 64 + 42], LiberatePalette::SECONDARY);
    }


    #[test]
    fn verify_liberate_dual_chevron_logo_geometry() {
        let r = Rect::new(100, 50, 70, 70);
        assert!(liberate_logo_contains(r, 108, 85));
        assert!(!liberate_logo_contains(r, 124, 85));
        assert!(liberate_logo_contains(r, 138, 85));
        assert!(!liberate_logo_contains(r, 162, 85));
    }


    #[test]
    fn verify_liberate_full_lockup_geometry_and_centering() {
        let r = Rect::new(330, 240, 365, 100);
        // 左側 << 雙鏢形命中、與字標間隙透明
        assert!(liberate_lockup_contains(r, 340, 290));
        assert!(!liberate_lockup_contains(r, 425, 290));
        // 'L' 垂直幹、'i' 頂點、't' 橫槓命中
        assert!(liberate_lockup_contains(r, 436, 290));
        assert!(liberate_lockup_contains(r, 469, 266));
        assert!(liberate_lockup_contains(r, 642, 282));
    }


    #[test]
    fn verify_unbounded_scene_builder_and_occlusion_clip_culling() {
        let mut scene = SceneBuilder::new(RgbColor::rgb(0x10, 0x10, 0x20));
        // 1. 驗證動態無上限指令緩衝區（連續推入 4000 條指令不截斷）
        for i in 0..4000u32 {
            scene.solid_rect(Rect::new(i % 400, (i / 400) * 4, 3, 3), RgbColor::rgb(0xAA, 0xBB, 0xCC));
        }
        assert_eq!(scene.command_count(), 4000);

        // 2. 驗證 VisibleRegion L 形層疊遮擋與多視窗聯合完全遮擋
        let mut vis = VisibleRegion::from_rect(Rect::new(100, 100, 500, 400));
        vis.subtract(Rect::new(126, 113, 500, 400));
        assert!(!vis.is_empty());
        let exposed_area: u64 = vis.rects().iter().map(|r| (r.w as u64) * (r.h as u64)).sum();
        let expected_area: u64 = (500 * 400) - (474 * 387);
        assert_eq!(exposed_area, expected_area);

        // 兩個並排視窗共同完全覆蓋底層視窗 -> 剩餘可見區域應為空
        let mut full_cov = VisibleRegion::from_rect(Rect::new(100, 100, 400, 300));
        full_cov.subtract(Rect::new(80, 80, 230, 340));
        full_cov.subtract(Rect::new(310, 80, 230, 340));
        assert!(full_cov.is_empty());

        // 3. 驗證 ClipSpan 提交期剔除：落於被遮掩腹地內之元件在 push() 時直接被丟棄
        scene.clear(RgbColor::rgb(0x10, 0x10, 0x20));
        scene.set_clip_rects(vis.rects());
        // 完全位於 (126..600, 113..500) 被遮擋區內的圖元與文字 -> 應被直接剔除
        scene.solid_rect(Rect::new(200, 200, 120, 80), RgbColor::rgb(0xFF, 0x00, 0x00));
        assert_eq!(scene.command_count(), 0);
        // 位於左上角露出邊緣 (104, 102) 的標題元素 -> 應被保留
        scene.solid_rect(Rect::new(104, 102, 40, 10), RgbColor::rgb(0x00, 0xFF, 0x00));
        assert_eq!(scene.command_count(), 1);
    }


    #[test]
    fn verify_x2c2_intersect_clip_rect_preserves_outer_occlusion() {
        let mut scene = SceneBuilder::new(RgbColor::rgb(0x10, 0x10, 0x20));
        // 外層可見區域限定於 x=0..30, y=0..32
        scene.set_clip_rects(&[Rect::new(0, 0, 30, 32)]);
        // 內層捲動視口為 x=10..50, y=8..24 -> 交集必為 x=10..30, y=8..24
        let saved = scene.intersect_clip_rect(Rect::new(10, 8, 40, 16));
        scene.solid_rect(Rect::new(0, 0, 64, 32), LiberatePalette::SECONDARY);
        scene.restore_clip(saved);
        // 還原外層裁剪後，於 x=2..6, y=2..6 繪製應恢復可見
        scene.solid_rect(Rect::new(2, 2, 4, 4), LiberatePalette::ACCENT_VIOLET);

        let mut sink = MemorySurfaceSink::new();
        let mut dirty = DirtyRegionSet::new(64, 32);
        dirty.mark_full();
        scene.present_dirty(&dirty, &mut sink).unwrap();

        assert_eq!(sink.pixels[16 * 64 + 20], LiberatePalette::SECONDARY);
        assert_ne!(sink.pixels[16 * 64 + 5], LiberatePalette::SECONDARY);
        assert_ne!(sink.pixels[16 * 64 + 40], LiberatePalette::SECONDARY);
        assert_ne!(sink.pixels[4 * 64 + 20], LiberatePalette::SECONDARY);
        assert_eq!(sink.pixels[4 * 64 + 4], LiberatePalette::ACCENT_VIOLET);
    }

    #[test]
    fn verify_x3b2_post_fx_color_filters_and_zoom() {
        // 1. 色彩濾鏡：黑白錨點不變、灰階等值、反轉精確、高對比拉伸
        let red = RgbColor::rgb(220, 40, 20);
        let white = RgbColor::rgb(255, 255, 255);
        let black = RgbColor::rgb(0, 0, 0);

        let gray_fx = DisplayPostFx {
            color_filter: DisplayColorFilter::Grayscale,
            ..DisplayPostFx::IDENTITY
        };
        let gp = apply_display_color_fx(red, &gray_fx);
        assert_eq!(gp.r, gp.g);
        assert_eq!(gp.g, gp.b);
        assert_eq!(apply_display_color_fx(white, &gray_fx), white);
        assert_eq!(apply_display_color_fx(black, &gray_fx), black);

        for mode in [
            DisplayColorFilter::Protanopia,
            DisplayColorFilter::Deuteranopia,
            DisplayColorFilter::Tritanopia,
        ] {
            let fx = DisplayPostFx { color_filter: mode, ..DisplayPostFx::IDENTITY };
            assert_eq!(apply_display_color_fx(white, &fx), white);
            assert_eq!(apply_display_color_fx(black, &fx), black);
            assert_ne!(apply_display_color_fx(red, &fx), red);
        }

        let inv_fx = DisplayPostFx { invert_colors: true, ..DisplayPostFx::IDENTITY };
        assert_eq!(apply_display_color_fx(RgbColor::rgb(20, 40, 200), &inv_fx), RgbColor::rgb(235, 215, 55));

        let hc_fx = DisplayPostFx { high_contrast: true, ..DisplayPostFx::IDENTITY };
        assert_eq!(apply_display_color_fx(white, &hc_fx), white);
        assert_eq!(apply_display_color_fx(black, &hc_fx), black);
        assert!(apply_display_color_fx(RgbColor::rgb(200, 60, 128), &hc_fx).r > 200);
        assert!(apply_display_color_fx(RgbColor::rgb(200, 60, 128), &hc_fx).g < 60);

        // 2. 真實視窗縮放（200%）：10x10 紅方塊放大後像素面積接近 4 倍（約 20x20）
        struct MemSink { w: usize, buf: Vec<RgbColor> }
        impl ScanlineSink for MemSink {
            fn write_rgb_strip(&mut self, x: u32, y: u32, pixels: &[RgbColor]) -> Result<(), &'static str> {
                let start = (y as usize) * self.w + (x as usize);
                self.buf[start..start + pixels.len()].copy_from_slice(pixels);
                Ok(())
            }
            fn flush(&mut self) {}
        }

        let (vw, vh) = (80u32, 80u32);
        let mut scene = SceneBuilder::new(black);
        scene.solid_rect(Rect::new(35, 35, 10, 10), red);
        let mut dirty = DirtyRegionSet::new(vw, vh);
        dirty.mark_full();

        let mut sink_1x = MemSink { w: vw as usize, buf: vec![black; (vw * vh) as usize] };
        scene.present_dirty(&dirty, &mut sink_1x).unwrap();
        let cnt_1x = sink_1x.buf.iter().filter(|&&p| p == red).count();
        assert_eq!(cnt_1x, 100);

        scene.set_display_post_fx(DisplayPostFx {
            color_profile: DisplayColorProfile::SRgb,
            brightness_pct: 100,
            color_filter: DisplayColorFilter::None,
            invert_colors: false,
            high_contrast: false,
            zoom_permille: 2000,
            zoom_focus_x: 40,
            zoom_focus_y: 40,
            viewport_w: vw,
            viewport_h: vh,
        });
        let mut sink_2x = MemSink { w: vw as usize, buf: vec![black; (vw * vh) as usize] };
        scene.present_dirty(&dirty, &mut sink_2x).unwrap();
        let cnt_2x = sink_2x.buf.iter().filter(|&&p| p == red).count();
        assert_eq!(cnt_2x, 400);

        // 3. 縮放 + 反轉色彩同時運作
        scene.set_display_post_fx(DisplayPostFx {
            invert_colors: true,
            zoom_permille: 2000,
            zoom_focus_x: 40,
            zoom_focus_y: 40,
            viewport_w: vw,
            viewport_h: vh,
            ..DisplayPostFx::IDENTITY
        });
        let mut sink_inv = MemSink { w: vw as usize, buf: vec![black; (vw * vh) as usize] };
        scene.present_dirty(&dirty, &mut sink_inv).unwrap();
        let inv_red = RgbColor::rgb(35, 215, 235);
        assert_eq!(sink_inv.buf.iter().filter(|&&p| p == inv_red).count(), 400);
    }

    #[test]
    fn verify_x10a_vector_dpi_scaling_and_brightness_profile_postfx() {
        let mut scene = SceneBuilder::new(RgbColor::rgb(0, 0, 0));
        scene.set_ui_scale_permille(1500);
        scene.rounded_rect(Rect::new(10, 20, 100, 40), 8, RgbaColor::rgba(200, 100, 50, 255));
        scene.text_rgba(12, 24, 1, "Hi", RgbaColor::rgba(255, 255, 255, 255));
        assert_eq!(scene.command_count(), 2);
        match scene.cmds[0].cmd {
            DrawCmd::RoundedRect { rect, radius, .. } => {
                assert_eq!(rect, Rect::new(15, 30, 150, 60));
                assert_eq!(radius, 12);
            }
            _ => panic!("expected RoundedRect"),
        }
        match scene.cmds[1].cmd {
            DrawCmd::Text { x, y, style, .. } => {
                assert_eq!((x, y), (18, 36));
                assert_eq!(style.size_px, 21);
                assert_eq!(style.line_height, 27);
            }
            _ => panic!("expected Text"),
        }

        let dim_fx = DisplayPostFx {
            brightness_pct: 50,
            ..DisplayPostFx::IDENTITY
        };
        assert!(!dim_fx.is_color_identity());
        let out = apply_display_color_fx(RgbColor::rgb(200, 100, 50), &dim_fx);
        assert_eq!(out, RgbColor::rgb(100, 50, 25));
    }

    #[test]
    fn verify_x12a_high_precision_sdf_vector_cursor_and_bilinear_rgba_surface() {
        struct MemSink { w: usize, buf: Vec<RgbColor> }
        impl ScanlineSink for MemSink {
            fn write_rgb_strip(&mut self, x: u32, y: u32, pixels: &[RgbColor]) -> Result<(), &'static str> {
                let start = (y as usize) * self.w + (x as usize);
                self.buf[start..start + pixels.len()].copy_from_slice(pixels);
                Ok(())
            }
            fn flush(&mut self) {}
        }

        // 1. 驗證 7 頂點多邊形 SDF：箭身中心點為負值（內部），遠離點為正值（外部）
        assert!(pointer_cursor_sdf_4x(120, 260) < -120);
        assert!(pointer_cursor_sdf_4x(820, 200) > 400);

        // 2. 在 64x64 畫布上以 48px 大倍率繪製 SDF 向量游標，確認存在平滑中間色階抗鋸齒過渡像素
        let bg = RgbColor::rgb(0x40, 0x58, 0x78);
        let mut scene = SceneBuilder::new(bg);
        scene.icon(
            4,
            4,
            48,
            UiIconKind::PointerCursor,
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 255),
        );
        let mut dirty = DirtyRegionSet::new(64, 64);
        dirty.mark_full();
        let mut sink = MemSink { w: 64, buf: vec![bg; 64 * 64] };
        scene.present_dirty(&dirty, &mut sink).unwrap();

        let mut core_hits = 0usize;
        let mut border_hits = 0usize;
        let mut aa_smooth_hits = 0usize;
        for &c in &sink.buf {
            if c == bg {
                continue;
            }
            if c.r < 24 && c.g < 20 && c.b < 36 {
                core_hits += 1;
            } else if c.r > 245 && c.g > 245 && c.b > 245 {
                border_hits += 1;
            } else {
                aa_smooth_hits += 1;
            }
        }
        assert!(core_hits > 80, "expected solid dark arrow core, got {core_hits}");
        assert!(border_hits > 40, "expected crisp white border, got {border_hits}");
        assert!(
            aa_smooth_hits > 30,
            "expected smooth sub-pixel anti-aliased edge & shadow transitions, got {aa_smooth_hits}"
        );

        // 3. 驗證 RgbaSurface 放大時啟用預乘雙線性插值（2x2 紅藍漸變放大至 8x8 產生中間紫紅過渡色）
        let tex = [0xFFFF_0000u32, 0xFF00_00FF, 0xFFFF_0000, 0xFF00_00FF];
        let black = RgbColor::rgb(0, 0, 0);
        let mut s2 = SceneBuilder::new(black);
        s2.rgba_surface(Rect::new(0, 0, 8, 8), 2, 2, &tex, 0, 255);
        let mut d2 = DirtyRegionSet::new(8, 8);
        d2.mark_full();
        let mut sink2 = MemSink { w: 8, buf: vec![black; 8 * 8] };
        s2.present_dirty(&d2, &mut sink2).unwrap();
        let mid_px = sink2.buf[3 * 8 + 3];
        assert!(mid_px.r > 40 && mid_px.r < 215 && mid_px.b > 40 && mid_px.b < 215);
    }
}
