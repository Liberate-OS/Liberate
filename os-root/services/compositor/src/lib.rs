// services/compositor/src/lib.rs
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use abi::branding::{LiberatePalette, RgbColor, RgbaColor};

/// Q16.16 定點數單位 1.0 (65536)，相容無 FPU 之 riscv64imac / softfloat 目標
pub const Q16_ONE: i32 = 65_536;
pub const MAX_DIRTY_RECTS: usize = 8;
pub const MAX_SCENE_CMDS: usize = 224;
const L1_STRIP_WIDTH: usize = 128;

// ============================================================================
// 1. 非線性物理動畫引擎（Quartic Ease-Out + Cubic-Bezier + 可中斷阻尼彈簧）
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
    pub fn set_target(&mut self, target_px: i32) {
        self.target_q16 = (target_px as i64) * (Q16_ONE as i64);
    }

    #[inline]
    pub fn snap_to(&mut self, px: i32) {
        let q = (px as i64) * (Q16_ONE as i64);
        self.pos_q16 = q;
        self.target_q16 = q;
        self.vel_q16 = 0;
    }

    #[inline]
    pub const fn position_px(&self) -> i32 {
        if self.pos_q16 >= 0 {
            ((self.pos_q16 + 32_768) >> 16) as i32
        } else {
            ((self.pos_q16 - 32_768) >> 16) as i32
        }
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

// ============================================================================
// 2. 幾何矩形與髒矩形追蹤器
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
        if px < 0 || py < 0 || self.is_empty() {
            return false;
        }
        let ux = px as u32;
        let uy = py as u32;
        ux >= self.x && ux < self.right() && uy >= self.y && uy < self.bottom()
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

// ============================================================================
// 3. SDF 反鋸齒幾何、2D 極光網格背景、毛玻璃與比例字型合成器
// ============================================================================

pub trait ScanlineSink {
    fn write_rgb_strip(&mut self, x: u32, y: u32, pixels: &[RgbColor]) -> Result<(), &'static str>;
    fn flush(&mut self);
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BackdropStyle {
    Solid(RgbColor),
    /// 2D 多光源極光網格桌布（含 2x2 Bayer 抖動消除色階斷層；darkened 用於 Launchpad 全螢幕背景壓暗）
    LiberateAurora {
        width: u32,
        height: u32,
        darkened: bool,
    },
}

#[derive(Copy, Clone, Debug)]
pub enum DrawCmd<'a> {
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
    /// 8x 次像素 SDF 反鋸齒圓角矩形
    RoundedRect {
        rect: Rect,
        radius: u16,
        color: RgbaColor,
    },
    /// 4x SDF 二次衰減柔和環境投影
    ShadowRect {
        rect: Rect,
        radius: u16,
        blur: u16,
        max_alpha: u8,
    },
    /// 現代毛玻璃面板（背景散射提亮 + 垂直微光澤 + 雙邊反鋸齒圓角 + 頂部受光 1px 鏡面高光框）
    GlassPanel {
        rect: Rect,
        radius: u16,
        tint: RgbaColor,
        border_alpha: u8,
    },
    /// 8x SDF 反鋸齒圓形
    Circle {
        cx: u32,
        cy: u32,
        radius: u16,
        color: RgbaColor,
    },
    /// 現代反鋸齒箭咀游標（12x18）
    Cursor {
        x: u32,
        y: u32,
    },
    /// 8x16 現代比例字距無襯線字型（自動墨水邊界緊排 + 曲線灰階反鋸齒）
    Text {
        x: u32,
        y: u32,
        scale: u8,
        text: &'a str,
        fg: RgbColor,
    },
}

impl<'a> DrawCmd<'a> {
    #[inline]
    fn y_span(&self) -> (u32, u32) {
        match *self {
            Self::SolidRect { rect, .. }
            | Self::AlphaRect { rect, .. }
            | Self::VerticalGradient { rect, .. }
            | Self::BorderRect { rect, .. }
            | Self::RoundedRect { rect, .. }
            | Self::GlassPanel { rect, .. } => (rect.y, rect.bottom()),
            Self::ShadowRect { rect, blur, .. } => {
                let b = blur as u32;
                (rect.y.saturating_sub(b), rect.bottom().saturating_add(b))
            }
            Self::Circle { cy, radius, .. } => {
                let r = (radius as u32).saturating_add(1);
                (cy.saturating_sub(r), cy.saturating_add(r + 1))
            }
            Self::Cursor { y, .. } => (y, y.saturating_add(18)),
            Self::Text { y, scale, .. } => {
                let sc = (scale.clamp(1, 3)) as u32;
                (y, y.saturating_add(16 * sc))
            }
        }
    }
}

pub struct SceneBuilder<'a> {
    backdrop: BackdropStyle,
    count: usize,
    cmds: [DrawCmd<'a>; MAX_SCENE_CMDS],
}

impl<'a> SceneBuilder<'a> {
    pub const fn new(bg_color: RgbColor) -> Self {
        Self {
            backdrop: BackdropStyle::Solid(bg_color),
            count: 0,
            cmds: [DrawCmd::SolidRect {
                rect: Rect::EMPTY,
                color: bg_color,
            }; MAX_SCENE_CMDS],
        }
    }

    pub fn clear(&mut self, bg_color: RgbColor) {
        self.backdrop = BackdropStyle::Solid(bg_color);
        self.count = 0;
    }

    pub fn set_aurora_backdrop(&mut self, width: u32, height: u32, darkened: bool) {
        self.backdrop = BackdropStyle::LiberateAurora {
            width,
            height,
            darkened,
        };
    }

    pub const fn command_count(&self) -> usize {
        self.count
    }

    #[inline]
    pub fn push(&mut self, cmd: DrawCmd<'a>) {
        if self.count < MAX_SCENE_CMDS {
            self.cmds[self.count] = cmd;
            self.count += 1;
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

    pub fn rounded_rect(&mut self, rect: Rect, radius: u16, color: RgbaColor) {
        if !rect.is_empty() && color.a > 0 {
            self.push(DrawCmd::RoundedRect {
                rect,
                radius,
                color,
            });
        }
    }

    pub fn shadow_rect(&mut self, rect: Rect, radius: u16, blur: u16, max_alpha: u8) {
        if !rect.is_empty() && blur > 0 && max_alpha > 0 {
            self.push(DrawCmd::ShadowRect {
                rect,
                radius,
                blur,
                max_alpha,
            });
        }
    }

    pub fn glass_panel(&mut self, rect: Rect, radius: u16, tint: RgbaColor, border_alpha: u8) {
        if !rect.is_empty() {
            self.push(DrawCmd::GlassPanel {
                rect,
                radius,
                tint,
                border_alpha,
            });
        }
    }

    pub fn circle(&mut self, cx: u32, cy: u32, radius: u16, color: RgbaColor) {
        if radius > 0 && color.a > 0 {
            self.push(DrawCmd::Circle {
                cx,
                cy,
                radius,
                color,
            });
        }
    }

    pub fn cursor(&mut self, x: u32, y: u32) {
        self.push(DrawCmd::Cursor { x, y });
    }

    pub fn text(&mut self, x: u32, y: u32, scale: u8, text: &'a str, fg: RgbColor) {
        if !text.is_empty() {
            self.push(DrawCmd::Text {
                x,
                y,
                scale: scale.clamp(1, 3),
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
        let mut strips_written = 0usize;
        let mut strip = [RgbColor::rgb(0, 0, 0); L1_STRIP_WIDTH];
        let mut active_indices = [0u16; MAX_SCENE_CMDS];

        for drect in dirty.rects() {
            if drect.is_empty() {
                continue;
            }
            for y in drect.y..drect.bottom() {
                let mut act_len = 0usize;
                for (idx, cmd) in self.cmds[..self.count].iter().enumerate() {
                    let (y0, y1) = cmd.y_span();
                    if y >= y0 && y < y1 {
                        active_indices[act_len] = idx as u16;
                        act_len += 1;
                    }
                }

                let mut sx = drect.x;
                let x_end = drect.right();
                while sx < x_end {
                    let sw = ((x_end - sx) as usize).min(L1_STRIP_WIDTH);
                    let sx_end = sx + (sw as u32);

                    fill_backdrop_strip(self.backdrop, sx, y, &mut strip[..sw]);

                    for &cidx in &active_indices[..act_len] {
                        rasterize_cmd_on_strip(
                            &self.cmds[cidx as usize],
                            sx,
                            sx_end,
                            y,
                            &mut strip[..sw],
                        );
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
}

/// 精確無溢位整數平方根（零 unsafe）
#[inline]
pub const fn isqrt_u32(n: u32) -> u32 {
    if n < 2 {
        return n;
    }
    let mut x = n;
    let mut res = 0u32;
    let mut bit = 1u32 << 30;
    while bit > x {
        bit >>= 2;
    }
    while bit != 0 {
        if x >= res + bit {
            x -= res + bit;
            res = (res >> 1) + bit;
        } else {
            res >>= 1;
        }
        bit >>= 2;
    }
    res
}

/// 2D 多光源極光網格渲染 + 2x2 Bayer 抖動（徹底消除 8-bit 漸層色帶）
#[inline]
fn fill_backdrop_strip(backdrop: BackdropStyle, sx: u32, y: u32, strip: &mut [RgbColor]) {
    match backdrop {
        BackdropStyle::Solid(c) => strip.fill(c),
        BackdropStyle::LiberateAurora {
            width,
            height,
            darkened,
        } => {
            let w = width.max(1);
            let h = height.max(1);
            let ny = ((y * 256) / h) as i32; // 0..=256
            let inv_w_q16 = ((256u64 << 16) / (w as u64)) as u32;

            // 垂直暮光底調：頂部深靛藍 (#17162E) -> 中段主色 (#363559) -> 底部深藍紫 (#1D1C35)
            let base_row = if ny < 150 {
                RgbColor::rgb(23, 22, 46).lerp(LiberatePalette::PRIMARY, ((ny * 255) / 150) as u8)
            } else {
                LiberatePalette::PRIMARY
                    .lerp(RgbColor::rgb(29, 28, 53), (((ny - 150) * 255) / 106).min(255) as u8)
            };

            // 三顆柔和極光光球之 Y 軸距離平方（每列僅算一次）
            let dy1 = ny - 68;  // 左上 #634FA2 輔助紫星雲
            let dy1_sq = dy1 * dy1;
            let dy2 = ny - 198; // 右下 #B18672 暖陶土暮光
            let dy2_sq = dy2 * dy2;
            let dy3 = ny - 52;  // 右上 #FFE599 / #D9D2E9 柔金薄霧
            let dy3_sq = dy3 * dy3;

            let bayer_row = if (y & 1) == 0 { [0i32, 2] } else { [3i32, 1] };

            for (i, px_out) in strip.iter_mut().enumerate() {
                let px = sx + (i as u32);
                let nx = (((px * inv_w_q16) >> 16) as i32).min(256);

                let mut r = (base_row.r as i32) << 2;
                let mut g = (base_row.g as i32) << 2;
                let mut b = (base_row.b as i32) << 2;

                // Orb 1: Accent Violet (#634FA2) @ (64, 68), R^2 = 34000
                let dx1 = nx - 64;
                let d1 = dx1 * dx1 + dy1_sq;
                if d1 < 34_000 {
                    let t = ((34_000 - d1) * 256) / 34_000;
                    let w1 = (t * t) >> 9; // 0..=128
                    r += ((99 - base_row.r as i32) * w1) >> 5;
                    g += ((79 - base_row.g as i32) * w1) >> 5;
                    b += ((162 - base_row.b as i32) * w1) >> 5;
                }

                // Orb 2: Warm Earth (#B18672) @ (204, 198), R^2 = 32000
                let dx2 = nx - 204;
                let d2 = dx2 * dx2 + dy2_sq;
                if d2 < 32_000 {
                    let t = ((32_000 - d2) * 256) / 32_000;
                    let w2 = (t * t) >> 9; // 0..=128
                    r += ((177 - base_row.r as i32) * w2 * 3) >> 7;
                    g += ((134 - base_row.g as i32) * w2 * 3) >> 7;
                    b += ((114 - base_row.b as i32) * w2 * 3) >> 7;
                }

                // Orb 3: Soft Cream / Lavender Crown (#FFE599) @ (176, 52), R^2 = 18000
                let dx3 = nx - 176;
                let d3 = dx3 * dx3 + dy3_sq;
                if d3 < 18_000 {
                    let t = ((18_000 - d3) * 256) / 18_000;
                    let w3 = (t * t) >> 10; // 0..=64
                    r += ((235 - base_row.r as i32) * w3) >> 6;
                    g += ((215 - base_row.g as i32) * w3) >> 6;
                    b += ((195 - base_row.b as i32) * w3) >> 6;
                }

                let dither = bayer_row[(px & 1) as usize];
                let mut rf = ((r + dither) >> 2).clamp(0, 255) as u8;
                let mut gf = ((g + dither) >> 2).clamp(0, 255) as u8;
                let mut bf = ((b + dither) >> 2).clamp(0, 255) as u8;

                if darkened {
                    // Launchpad 全螢幕模式壓暗背景並保留柔和色彩透出
                    rf = ((rf as u16 * 135) >> 8) as u8;
                    gf = ((gf as u16 * 135) >> 8) as u8;
                    bf = ((bf as u16 * 148) >> 8) as u8;
                }

                *px_out = RgbColor::rgb(rf, gf, bf);
            }
        }
    }
}

/// 回傳圓角矩形於像素 `(px, py)` 之 `(8x 反鋸齒內部覆蓋率 0..=255, 1px 雙邊反鋸齒邊框覆蓋率 0..=255)`
#[inline]
fn rounded_box_cov_and_rim_8x(px: u32, py: u32, rect: Rect, radius: u16) -> (u8, u8) {
    let r = (radius as u32).min(rect.w / 2).min(rect.h / 2);
    let in_x_mid = px >= rect.x + r && px + r < rect.right();
    let in_y_mid = py >= rect.y + r && py + r < rect.bottom();

    if r == 0 || in_x_mid || in_y_mid {
        let edge_d = (px - rect.x)
            .min(rect.right() - 1 - px)
            .min(py - rect.y)
            .min(rect.bottom() - 1 - py);
        let rim = if edge_d == 0 { 255 } else { 0 };
        return (255, rim);
    }

    let cx8 = if px < rect.x + r {
        (rect.x + r) * 8
    } else {
        (rect.right() - r) * 8
    };
    let cy8 = if py < rect.y + r {
        (rect.y + r) * 8
    } else {
        (rect.bottom() - r) * 8
    };

    let px8 = px * 8 + 4;
    let py8 = py * 8 + 4;
    let dx8 = px8.abs_diff(cx8);
    let dy8 = py8.abs_diff(cy8);
    let dist8 = isqrt_u32(dx8 * dx8 + dy8 * dy8);
    let r8 = r * 8;

    if dist8 >= r8 + 4 {
        return (0, 0);
    }
    let cov = if dist8 <= r8 - 4 {
        255
    } else {
        (((r8 + 4 - dist8) * 255) / 8) as u8
    };

    let rim = if dist8 <= r8 - 14 {
        0
    } else if dist8 >= r8 - 4 {
        cov
    } else {
        (((dist8 - (r8 - 14)) * 255) / 10) as u8
    };

    (cov, rim)
}

#[inline]
fn rasterize_cmd_on_strip(
    cmd: &DrawCmd<'_>,
    sx: u32,
    sx_end: u32,
    y: u32,
    strip: &mut [RgbColor],
) {
    match *cmd {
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
        DrawCmd::VerticalGradient { rect, top, bottom } => {
            let ox0 = rect.x.max(sx);
            let ox1 = rect.right().min(sx_end);
            if ox1 > ox0 {
                let denom = rect.h.saturating_sub(1).max(1);
                let t = (((y - rect.y) * 255) / denom).min(255) as u8;
                let row_c = top.lerp(bottom, t);
                strip[(ox0 - sx) as usize..(ox1 - sx) as usize].fill(row_c);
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
        DrawCmd::RoundedRect {
            rect,
            radius,
            color,
        } => {
            let ox0 = rect.x.max(sx);
            let ox1 = rect.right().min(sx_end);
            if ox1 <= ox0 {
                return;
            }
            let r = (radius as u32).min(rect.w / 2).min(rect.h / 2);
            let in_y_mid = y >= rect.y + r && y + r < rect.bottom();
            if r == 0 || in_y_mid {
                for dst in &mut strip[(ox0 - sx) as usize..(ox1 - sx) as usize] {
                    *dst = color.blend_over(*dst);
                }
            } else {
                for px in ox0..ox1 {
                    let (cov, _) = rounded_box_cov_and_rim_8x(px, y, rect, radius);
                    if cov > 0 {
                        let eff_a = ((color.a as u16 * cov as u16 + 127) / 255) as u8;
                        let c = RgbaColor::rgba(color.r, color.g, color.b, eff_a);
                        let slot = (px - sx) as usize;
                        strip[slot] = c.blend_over(strip[slot]);
                    }
                }
            }
        }
        DrawCmd::ShadowRect {
            rect,
            radius,
            blur,
            max_alpha,
        } => {
            let b = blur as u32;
            let bx0 = rect.x.saturating_sub(b).max(sx);
            let bx1 = rect.right().saturating_add(b).min(sx_end);
            if bx1 <= bx0 {
                return;
            }
            let r = (radius as u32).min(rect.w / 2).min(rect.h / 2);
            let ix0 = rect.x + r;
            let ix1 = rect.right() - r;
            let iy0 = rect.y + r;
            let iy1 = rect.bottom() - r;
            let qy = if y < iy0 {
                iy0 - y
            } else if y >= iy1 {
                y + 1 - iy1
            } else {
                0
            };
            let b4 = b * 4;
            let r4 = r * 4;
            let denom = (b4 * b4).max(1);

            for px in bx0..bx1 {
                let qx = if px < ix0 {
                    ix0 - px
                } else if px >= ix1 {
                    px + 1 - ix1
                } else {
                    0
                };
                let dist4 = if qx == 0 {
                    qy * 4
                } else if qy == 0 {
                    qx * 4
                } else {
                    isqrt_u32((qx * 4) * (qx * 4) + (qy * 4) * (qy * 4))
                };
                let out4 = dist4.saturating_sub(r4);
                if out4 < b4 {
                    let rem = b4 - out4;
                    let a = (((max_alpha as u32) * rem * rem) / denom) as u8;
                    if a > 0 {
                        let slot = (px - sx) as usize;
                        strip[slot] = RgbaColor::rgba(8, 7, 18, a).blend_over(strip[slot]);
                    }
                }
            }
        }
        DrawCmd::GlassPanel {
            rect,
            radius,
            tint,
            border_alpha,
        } => {
            let ox0 = rect.x.max(sx);
            let ox1 = rect.right().min(sx_end);
            if ox1 <= ox0 {
                return;
            }
            let sheen = (10u32.saturating_sub(((y - rect.y) * 10) / rect.h.max(1))) as u8;
            let glass_tint = RgbaColor::rgba(
                tint.r.saturating_add(sheen),
                tint.g.saturating_add(sheen),
                tint.b.saturating_add(sheen + 2),
                tint.a,
            );
            let is_top_light = y <= rect.y + (radius as u32).max(2);
            let rim_base_a = if is_top_light {
                (border_alpha as u16 + 44).min(230) as u8
            } else {
                border_alpha
            };

            for px in ox0..ox1 {
                let (cov, rim) = rounded_box_cov_and_rim_8x(px, y, rect, radius);
                if cov == 0 {
                    continue;
                }
                let slot = (px - sx) as usize;
                let dst = strip[slot];

                // 模擬毛玻璃散射：輕微向平均亮度收斂並微提亮背景
                let luma = ((dst.r as u32 * 77 + dst.g as u32 * 150 + dst.b as u32 * 29) >> 8) as u8;
                let frosted_bg = dst.lerp(RgbColor::rgb(luma.saturating_add(14), luma.saturating_add(14), luma.saturating_add(20)), 44);
                let panel_c = glass_tint.blend_over(frosted_bg);

                let mut out_c = if cov == 255 {
                    panel_c
                } else {
                    dst.lerp(panel_c, cov)
                };

                if rim > 0 && rim_base_a > 0 {
                    let ra = ((rim_base_a as u16 * rim as u16 + 127) / 255) as u8;
                    out_c = RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, ra).blend_over(out_c);
                }
                strip[slot] = out_c;
            }
        }
        DrawCmd::Circle {
            cx,
            cy,
            radius,
            color,
        } => {
            let r = radius as u32;
            let x0 = cx.saturating_sub(r + 1).max(sx);
            let x1 = cx.saturating_add(r + 2).min(sx_end);
            if x1 <= x0 {
                return;
            }
            let r8 = r * 8;
            let cy8 = cy * 8 + 4;
            let py8 = y * 8 + 4;
            let dy8 = py8.abs_diff(cy8);
            for px in x0..x1 {
                let px8 = px * 8 + 4;
                let dx8 = px8.abs_diff(cx * 8 + 4);
                let dist8 = isqrt_u32(dx8 * dx8 + dy8 * dy8);
                if dist8 < r8 + 4 {
                    let cov = if dist8 <= r8.saturating_sub(4) {
                        255
                    } else {
                        (((r8 + 4 - dist8) * 255) / 8) as u8
                    };
                    let eff_a = ((color.a as u16 * cov as u16 + 127) / 255) as u8;
                    let slot = (px - sx) as usize;
                    strip[slot] =
                        RgbaColor::rgba(color.r, color.g, color.b, eff_a).blend_over(strip[slot]);
                }
            }
        }
        DrawCmd::Cursor { x, y: cy } => {
            let row = (y - cy) as usize;
            if row >= 18 || x >= sx_end || x + 12 <= sx {
                return;
            }
            let (outline_bits, fill_bits) = CURSOR_ARROW_12X18[row];
            for bit in 0..12u32 {
                let px = x + bit;
                if px < sx || px >= sx_end {
                    continue;
                }
                let mask = 1u16 << (11 - bit);
                let slot = (px - sx) as usize;
                if (fill_bits & mask) != 0 {
                    strip[slot] = LiberatePalette::PURE_WHITE;
                } else if (outline_bits & mask) != 0 {
                    strip[slot] = RgbColor::rgb(18, 17, 34);
                }
            }
        }
        DrawCmd::Text {
            x,
            y: ty,
            scale,
            text,
            fg,
        } => {
            let sc = (scale.clamp(1, 3)) as u32;
            let total_w = measure_text_px(text, scale);
            if x >= sx_end || x.saturating_add(total_w) <= sx {
                return;
            }
            let rel_y = y - ty;
            let glyph_row = (rel_y / sc) as usize;
            if glyph_row >= 16 {
                return;
            }
            let sub_y = (rel_y % sc) as usize;

            let mut pen_x = x;
            for &ch in text.as_bytes() {
                let (glyph, min_col, adv) = glyph_metrics_8x16(ch);
                let gw = adv * sc;
                if pen_x >= sx_end {
                    break;
                }
                if pen_x + gw <= sx || ch == b' ' {
                    pen_x += gw;
                    continue;
                }

                let ink_cols = adv.saturating_sub(1);
                for c in 0..ink_cols {
                    let src_col = min_col + c;
                    if src_col >= 8 {
                        break;
                    }
                    let bit_on = ((glyph[glyph_row] >> (7 - src_col)) & 1) != 0;
                    for sx_sub in 0..sc {
                        let px = pen_x + c * sc + sx_sub;
                        if px < sx || px >= sx_end {
                            continue;
                        }
                        let alpha = sample_smoothed_glyph_alpha(
                            &glyph,
                            src_col as usize,
                            glyph_row,
                            bit_on,
                            sc as usize,
                            sx_sub as usize,
                            sub_y,
                        );
                        if alpha > 0 {
                            let slot = (px - sx) as usize;
                            strip[slot] =
                                RgbaColor::from_rgb(fg, alpha).blend_over(strip[slot]);
                        }
                    }
                }
                pen_x += gw;
            }
        }
    }
}

#[inline]
fn glyph_bit(glyph: &[u8; 16], col: isize, row: isize) -> bool {
    if col < 0 || col >= 8 || row < 0 || row >= 16 {
        return false;
    }
    ((glyph[row as usize] >> (7 - col as usize)) & 1) != 0
}

/// 曲線轉角灰階反鋸齒（保留 L/T/E 直角銳利度，僅對斜線與圓弧階梯補上平滑過渡像素）
#[inline]
fn sample_smoothed_glyph_alpha(
    glyph: &[u8; 16],
    col: usize,
    row: usize,
    bit_on: bool,
    scale: usize,
    sub_x: usize,
    sub_y: usize,
) -> u8 {
    let c = col as isize;
    let r = row as isize;
    if scale == 1 {
        if bit_on {
            return 255;
        }
        let n = glyph_bit(glyph, c, r - 1);
        let s = glyph_bit(glyph, c, r + 1);
        let w = glyph_bit(glyph, c - 1, r);
        let e = glyph_bit(glyph, c + 1, r);
        let smooth_corner = (n && w && !glyph_bit(glyph, c - 1, r - 1))
            || (n && e && !glyph_bit(glyph, c + 1, r - 1))
            || (s && w && !glyph_bit(glyph, c - 1, r + 1))
            || (s && e && !glyph_bit(glyph, c + 1, r + 1));
        return if smooth_corner { 76 } else { 0 };
    }

    // Scale >= 2：Scale2x 斜角曲線插值 + 邊緣半透明柔化
    let dir_y = if sub_y * 2 < scale { -1 } else { 1 };
    let dir_x = if sub_x * 2 < scale { -1 } else { 1 };
    let v_adj = glyph_bit(glyph, c, r + dir_y);
    let h_adj = glyph_bit(glyph, c + dir_x, r);
    let diag = glyph_bit(glyph, c + dir_x, r + dir_y);

    if bit_on {
        if !v_adj && !h_adj && !diag {
            210
        } else {
            255
        }
    } else if v_adj && h_adj && !diag {
        172
    } else {
        0
    }
}

const CURSOR_ARROW_12X18: [(u16, u16); 18] = [
    (0b1000_0000_0000, 0b0000_0000_0000),
    (0b1100_0000_0000, 0b0000_0000_0000),
    (0b1110_0000_0000, 0b0100_0000_0000),
    (0b1111_0000_0000, 0b0110_0000_0000),
    (0b1111_1000_0000, 0b0111_0000_0000),
    (0b1111_1100_0000, 0b0111_1000_0000),
    (0b1111_1110_0000, 0b0111_1100_0000),
    (0b1111_1111_0000, 0b0111_1110_0000),
    (0b1111_1111_1000, 0b0111_1111_0000),
    (0b1111_1111_1100, 0b0111_1111_1000),
    (0b1111_1111_1110, 0b0111_1111_1100),
    (0b1111_1110_0000, 0b0111_1100_0000),
    (0b1110_1111_0000, 0b0100_0110_0000),
    (0b1100_1111_0000, 0b0000_0110_0000),
    (0b1000_0111_1000, 0b0000_0011_0000),
    (0b0000_0111_1000, 0b0000_0011_0000),
    (0b0000_0011_0000, 0b0000_0000_0000),
    (0b0000_0000_0000, 0b0000_0000_0000),
];

/// 量度比例字型字串像素寬度（供選單列、膠囊標籤與置中標題精確排版）
pub const fn measure_text_px(text: &str, scale: u8) -> u32 {
    let sc = (if scale < 1 {
        1
    } else if scale > 3 {
        3
    } else {
        scale
    }) as u32;
    let bytes = text.as_bytes();
    let mut i = 0usize;
    let mut w = 0u32;
    while i < bytes.len() {
        let (_, _, adv) = glyph_metrics_8x16(bytes[i]);
        w += adv * sc;
        i += 1;
    }
    w
}

#[inline]
const fn glyph_metrics_8x16(ch: u8) -> ([u8; 16], u32, u32) {
    let g = ui_glyph_8x16(ch);
    if ch == b' ' {
        return (g, 0, 4);
    }
    let mut or_bits = 0u8;
    let mut i = 0usize;
    while i < 16 {
        or_bits |= g[i];
        i += 1;
    }
    if or_bits == 0 {
        return (g, 0, 4);
    }
    let min_col = or_bits.leading_zeros();
    let max_col = 7 - or_bits.trailing_zeros();
    let ink_w = (max_col - min_col) + 1;
    (g, min_col, ink_w + 2)
}

/// 現代無襯線 8x16 UI 點陣字型（大寫高 10px、小寫 x-height 7px、基準線 row 11、下延線 row 12..14）
const fn ui_glyph_8x16(ch: u8) -> [u8; 16] {
    match ch {
        b'A' => [0x00,0x00,0x18,0x24,0x24,0x42,0x42,0x7E,0x42,0x42,0x42,0x42,0x00,0x00,0x00,0x00],
        b'B' => [0x00,0x00,0x7C,0x42,0x42,0x42,0x7C,0x42,0x42,0x42,0x42,0x7C,0x00,0x00,0x00,0x00],
        b'C' => [0x00,0x00,0x3C,0x42,0x40,0x40,0x40,0x40,0x40,0x40,0x42,0x3C,0x00,0x00,0x00,0x00],
        b'D' => [0x00,0x00,0x78,0x44,0x42,0x42,0x42,0x42,0x42,0x42,0x44,0x78,0x00,0x00,0x00,0x00],
        b'E' => [0x00,0x00,0x7E,0x40,0x40,0x40,0x7C,0x40,0x40,0x40,0x40,0x7E,0x00,0x00,0x00,0x00],
        b'F' => [0x00,0x00,0x7E,0x40,0x40,0x40,0x7C,0x40,0x40,0x40,0x40,0x40,0x00,0x00,0x00,0x00],
        b'G' => [0x00,0x00,0x3C,0x42,0x40,0x40,0x40,0x4E,0x42,0x42,0x46,0x3A,0x00,0x00,0x00,0x00],
        b'H' => [0x00,0x00,0x42,0x42,0x42,0x42,0x7E,0x42,0x42,0x42,0x42,0x42,0x00,0x00,0x00,0x00],
        b'I' => [0x00,0x00,0x38,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x38,0x00,0x00,0x00,0x00],
        b'J' => [0x00,0x00,0x1E,0x04,0x04,0x04,0x04,0x04,0x04,0x44,0x44,0x38,0x00,0x00,0x00,0x00],
        b'K' => [0x00,0x00,0x42,0x44,0x48,0x50,0x60,0x50,0x48,0x44,0x42,0x42,0x00,0x00,0x00,0x00],
        b'L' => [0x00,0x00,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x40,0x7E,0x00,0x00,0x00,0x00],
        b'M' => [0x00,0x00,0x82,0xC6,0xAA,0x92,0x82,0x82,0x82,0x82,0x82,0x82,0x00,0x00,0x00,0x00],
        b'N' => [0x00,0x00,0x42,0x62,0x52,0x52,0x4A,0x4A,0x46,0x46,0x42,0x42,0x00,0x00,0x00,0x00],
        b'O' => [0x00,0x00,0x3C,0x42,0x42,0x42,0x42,0x42,0x42,0x42,0x42,0x3C,0x00,0x00,0x00,0x00],
        b'P' => [0x00,0x00,0x7C,0x42,0x42,0x42,0x7C,0x40,0x40,0x40,0x40,0x40,0x00,0x00,0x00,0x00],
        b'Q' => [0x00,0x00,0x3C,0x42,0x42,0x42,0x42,0x42,0x42,0x4A,0x44,0x3A,0x00,0x00,0x00,0x00],
        b'R' => [0x00,0x00,0x7C,0x42,0x42,0x42,0x7C,0x48,0x44,0x42,0x42,0x42,0x00,0x00,0x00,0x00],
        b'S' => [0x00,0x00,0x3C,0x42,0x40,0x30,0x0C,0x02,0x02,0x02,0x42,0x3C,0x00,0x00,0x00,0x00],
        b'T' => [0x00,0x00,0x7E,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x00,0x00,0x00,0x00],
        b'U' => [0x00,0x00,0x42,0x42,0x42,0x42,0x42,0x42,0x42,0x42,0x42,0x3C,0x00,0x00,0x00,0x00],
        b'V' => [0x00,0x00,0x42,0x42,0x42,0x42,0x24,0x24,0x24,0x18,0x18,0x18,0x00,0x00,0x00,0x00],
        b'W' => [0x00,0x00,0x82,0x82,0x82,0x82,0x92,0x92,0x92,0xAA,0xC6,0x82,0x00,0x00,0x00,0x00],
        b'X' => [0x00,0x00,0x42,0x42,0x24,0x18,0x18,0x18,0x24,0x42,0x42,0x42,0x00,0x00,0x00,0x00],
        b'Y' => [0x00,0x00,0x44,0x44,0x28,0x28,0x10,0x10,0x10,0x10,0x10,0x10,0x00,0x00,0x00,0x00],
        b'Z' => [0x00,0x00,0x7E,0x02,0x04,0x08,0x10,0x10,0x20,0x40,0x40,0x7E,0x00,0x00,0x00,0x00],

        b'a' => [0x00,0x00,0x00,0x00,0x00,0x3C,0x02,0x3E,0x42,0x42,0x46,0x3A,0x00,0x00,0x00,0x00],
        b'b' => [0x00,0x00,0x40,0x40,0x40,0x5C,0x62,0x42,0x42,0x42,0x62,0x5C,0x00,0x00,0x00,0x00],
        b'c' => [0x00,0x00,0x00,0x00,0x00,0x3C,0x42,0x40,0x40,0x40,0x42,0x3C,0x00,0x00,0x00,0x00],
        b'd' => [0x00,0x00,0x02,0x02,0x02,0x3A,0x46,0x42,0x42,0x42,0x46,0x3A,0x00,0x00,0x00,0x00],
        b'e' => [0x00,0x00,0x00,0x00,0x00,0x3C,0x42,0x42,0x7E,0x40,0x42,0x3C,0x00,0x00,0x00,0x00],
        b'f' => [0x00,0x00,0x1C,0x20,0x20,0x78,0x20,0x20,0x20,0x20,0x20,0x20,0x00,0x00,0x00,0x00],
        b'g' => [0x00,0x00,0x00,0x00,0x00,0x3A,0x46,0x42,0x42,0x46,0x3A,0x02,0x02,0x42,0x3C,0x00],
        b'h' => [0x00,0x00,0x40,0x40,0x40,0x5C,0x62,0x42,0x42,0x42,0x42,0x42,0x00,0x00,0x00,0x00],
        b'i' => [0x00,0x00,0x00,0x10,0x00,0x30,0x10,0x10,0x10,0x10,0x10,0x38,0x00,0x00,0x00,0x00],
        b'j' => [0x00,0x00,0x00,0x08,0x00,0x18,0x08,0x08,0x08,0x08,0x08,0x08,0x08,0x48,0x30,0x00],
        b'k' => [0x00,0x00,0x40,0x40,0x40,0x44,0x48,0x50,0x60,0x50,0x48,0x44,0x00,0x00,0x00,0x00],
        b'l' => [0x00,0x00,0x30,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x38,0x00,0x00,0x00,0x00],
        b'm' => [0x00,0x00,0x00,0x00,0x00,0xEC,0x92,0x92,0x92,0x92,0x92,0x92,0x00,0x00,0x00,0x00],
        b'n' => [0x00,0x00,0x00,0x00,0x00,0x5C,0x62,0x42,0x42,0x42,0x42,0x42,0x00,0x00,0x00,0x00],
        b'o' => [0x00,0x00,0x00,0x00,0x00,0x3C,0x42,0x42,0x42,0x42,0x42,0x3C,0x00,0x00,0x00,0x00],
        b'p' => [0x00,0x00,0x00,0x00,0x00,0x5C,0x62,0x42,0x42,0x62,0x5C,0x40,0x40,0x40,0x40,0x00],
        b'q' => [0x00,0x00,0x00,0x00,0x00,0x3A,0x46,0x42,0x42,0x46,0x3A,0x02,0x02,0x02,0x02,0x00],
        b'r' => [0x00,0x00,0x00,0x00,0x00,0x5C,0x62,0x40,0x40,0x40,0x40,0x40,0x00,0x00,0x00,0x00],
        b's' => [0x00,0x00,0x00,0x00,0x00,0x3C,0x42,0x30,0x0C,0x02,0x42,0x3C,0x00,0x00,0x00,0x00],
        b't' => [0x00,0x00,0x00,0x20,0x20,0x78,0x20,0x20,0x20,0x20,0x24,0x18,0x00,0x00,0x00,0x00],
        b'u' => [0x00,0x00,0x00,0x00,0x00,0x42,0x42,0x42,0x42,0x42,0x46,0x3A,0x00,0x00,0x00,0x00],
        b'v' => [0x00,0x00,0x00,0x00,0x00,0x42,0x42,0x42,0x24,0x24,0x18,0x18,0x00,0x00,0x00,0x00],
        b'w' => [0x00,0x00,0x00,0x00,0x00,0x82,0x82,0x92,0x92,0xAA,0xC6,0x82,0x00,0x00,0x00,0x00],
        b'x' => [0x00,0x00,0x00,0x00,0x00,0x42,0x24,0x18,0x18,0x24,0x42,0x42,0x00,0x00,0x00,0x00],
        b'y' => [0x00,0x00,0x00,0x00,0x00,0x42,0x42,0x42,0x46,0x3A,0x02,0x02,0x04,0x48,0x30,0x00],
        b'z' => [0x00,0x00,0x00,0x00,0x00,0x7E,0x04,0x08,0x10,0x20,0x40,0x7E,0x00,0x00,0x00,0x00],

        b'0' => [0x00,0x00,0x3C,0x42,0x46,0x4A,0x52,0x52,0x62,0x42,0x42,0x3C,0x00,0x00,0x00,0x00],
        b'1' => [0x00,0x00,0x10,0x30,0x50,0x10,0x10,0x10,0x10,0x10,0x10,0x7C,0x00,0x00,0x00,0x00],
        b'2' => [0x00,0x00,0x3C,0x42,0x02,0x02,0x0C,0x10,0x20,0x40,0x40,0x7E,0x00,0x00,0x00,0x00],
        b'3' => [0x00,0x00,0x3C,0x42,0x02,0x02,0x1C,0x02,0x02,0x02,0x42,0x3C,0x00,0x00,0x00,0x00],
        b'4' => [0x00,0x00,0x04,0x0C,0x14,0x24,0x44,0x44,0x7E,0x04,0x04,0x04,0x00,0x00,0x00,0x00],
        b'5' => [0x00,0x00,0x7E,0x40,0x40,0x40,0x7C,0x02,0x02,0x02,0x42,0x3C,0x00,0x00,0x00,0x00],
        b'6' => [0x00,0x00,0x1C,0x20,0x40,0x40,0x7C,0x42,0x42,0x42,0x42,0x3C,0x00,0x00,0x00,0x00],
        b'7' => [0x00,0x00,0x7E,0x02,0x04,0x08,0x08,0x10,0x10,0x20,0x20,0x20,0x00,0x00,0x00,0x00],
        b'8' => [0x00,0x00,0x3C,0x42,0x42,0x42,0x3C,0x42,0x42,0x42,0x42,0x3C,0x00,0x00,0x00,0x00],
        b'9' => [0x00,0x00,0x3C,0x42,0x42,0x42,0x42,0x3E,0x02,0x02,0x04,0x38,0x00,0x00,0x00,0x00],

        b'(' => [0x00,0x08,0x10,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x10,0x08,0x00,0x00,0x00],
        b')' => [0x00,0x20,0x10,0x08,0x08,0x08,0x08,0x08,0x08,0x08,0x08,0x10,0x20,0x00,0x00,0x00],
        b'[' => [0x00,0x38,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x38,0x00,0x00,0x00],
        b']' => [0x00,0x38,0x08,0x08,0x08,0x08,0x08,0x08,0x08,0x08,0x08,0x08,0x38,0x00,0x00,0x00],
        b'{' => [0x00,0x0C,0x10,0x10,0x10,0x10,0x20,0x10,0x10,0x10,0x10,0x10,0x0C,0x00,0x00,0x00],
        b'}' => [0x00,0x30,0x08,0x08,0x08,0x08,0x04,0x08,0x08,0x08,0x08,0x08,0x30,0x00,0x00,0x00],
        b'<' => [0x00,0x00,0x00,0x04,0x08,0x10,0x20,0x10,0x08,0x04,0x00,0x00,0x00,0x00,0x00,0x00],
        b'>' => [0x00,0x00,0x00,0x20,0x10,0x08,0x04,0x08,0x10,0x20,0x00,0x00,0x00,0x00,0x00,0x00],
        b'-' => [0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x3E,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00],
        b'+' => [0x00,0x00,0x00,0x00,0x10,0x10,0x10,0x7C,0x10,0x10,0x10,0x00,0x00,0x00,0x00,0x00],
        b'=' => [0x00,0x00,0x00,0x00,0x00,0x7C,0x00,0x00,0x7C,0x00,0x00,0x00,0x00,0x00,0x00,0x00],
        b':' => [0x00,0x00,0x00,0x00,0x00,0x18,0x18,0x00,0x00,0x18,0x18,0x00,0x00,0x00,0x00,0x00],
        b';' => [0x00,0x00,0x00,0x00,0x00,0x18,0x18,0x00,0x00,0x18,0x18,0x08,0x10,0x00,0x00,0x00],
        b'.' => [0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x18,0x18,0x00,0x00,0x00,0x00],
        b',' => [0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x18,0x18,0x08,0x10,0x00,0x00],
        b'/' => [0x00,0x00,0x02,0x04,0x04,0x08,0x08,0x10,0x10,0x20,0x20,0x40,0x00,0x00,0x00,0x00],
        b'|' => [0x00,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x00,0x00,0x00],
        b'^' => [0x00,0x00,0x10,0x28,0x44,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00],
        b'_' => [0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x7E,0x00,0x00,0x00],
        b'*' => [0x00,0x00,0x00,0x10,0x54,0x38,0x7C,0x38,0x54,0x10,0x00,0x00,0x00,0x00,0x00,0x00],
        b'!' => [0x00,0x00,0x10,0x10,0x10,0x10,0x10,0x10,0x10,0x00,0x10,0x10,0x00,0x00,0x00,0x00],
        b'?' => [0x00,0x00,0x3C,0x42,0x02,0x04,0x08,0x10,0x10,0x00,0x10,0x10,0x00,0x00,0x00,0x00],
        b'@' => [0x00,0x00,0x3C,0x42,0x42,0x4E,0x52,0x52,0x4E,0x40,0x42,0x3C,0x00,0x00,0x00,0x00],
        b'#' => [0x00,0x00,0x00,0x24,0x24,0x7E,0x24,0x24,0x7E,0x24,0x24,0x00,0x00,0x00,0x00,0x00],
        b'%' => [0x00,0x00,0x62,0x64,0x08,0x08,0x10,0x10,0x20,0x26,0x46,0x00,0x00,0x00,0x00,0x00],
        b'&' => [0x00,0x00,0x30,0x48,0x48,0x30,0x50,0x4A,0x44,0x44,0x4A,0x34,0x00,0x00,0x00,0x00],
        b'~' => [0x00,0x00,0x00,0x00,0x00,0x00,0x32,0x4C,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00],
        b'"' => [0x00,0x00,0x28,0x28,0x28,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00],
        b'\''=> [0x00,0x00,0x10,0x10,0x10,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00],
        b' ' => [0u8; 16],
        _ => [0x00,0x00,0x3C,0x42,0x42,0x42,0x42,0x42,0x42,0x42,0x42,0x3C,0x00,0x00,0x00,0x00],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let mid = ease_out_quart_q16(Q16_ONE / 2);
        assert_eq!(mid, 61_440);

        let mut prev = 0;
        for step in 1..=16 {
            let cur = ease_out_quart_q16((Q16_ONE * step) / 16);
            assert!(cur > prev, "ease_out_quart must be strictly monotonic");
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
    fn verify_step13a_v2_sdf_antialiased_rounded_rect_drop_shadow_and_proportional_font() {
        // 1. 比例字型寬度：窄字 "iii" 明顯窄於寬字 "MMM"
        assert!(measure_text_px("iii", 1) < measure_text_px("MMM", 1));

        // 2. 圓角毛玻璃與投影 SDF 幾何：圓角外頂點保留背景色，中心點完成上色
        let mut sink = MemorySurfaceSink::new();
        let mut scene = SceneBuilder::new(LiberatePalette::PRIMARY);
        scene.shadow_rect(Rect::new(10, 8, 24, 16), 6, 4, 120);
        scene.rounded_rect(
            Rect::new(10, 6, 24, 16),
            6,
            RgbaColor::from_rgb(LiberatePalette::SECONDARY, 255),
        );
        let mut dirty = DirtyRegionSet::new(64, 32);
        dirty.mark_full();
        scene.present_dirty(&dirty, &mut sink).unwrap();

        // (10, 6) 為 radius=6 之左上角圓弧外頂點，不得被硬邊填成純黃色；(22, 14) 中心則為純副色 #FFDE59
        assert_ne!(sink.pixels[6 * 64 + 10], LiberatePalette::SECONDARY);
        assert_eq!(sink.pixels[14 * 64 + 22], LiberatePalette::SECONDARY);
    }
}
