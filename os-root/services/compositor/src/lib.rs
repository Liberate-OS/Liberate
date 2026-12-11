// services/compositor/src/lib.rs
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use abi::branding::{RgbColor, RgbaColor};

/// Q16.16 定點數單位 1.0 (65536)，確保在無 FPU 之 riscv64imac / softfloat 核心與服務中 100% 確定性運算
pub const Q16_ONE: i32 = 65_536;
pub const MAX_DIRTY_RECTS: usize = 8;
pub const MAX_SCENE_CMDS: usize = 96;
const L1_STRIP_WIDTH: usize = 128;

// ============================================================================
// 1. 非線性動畫引擎（Windows 8 Quartic Ease-Out + Cubic-Bezier + iOS/macOS 可中斷阻尼彈簧）
// ============================================================================

/// Windows 8 標誌性四次方流暢減速曲線：`f(t) = 1 - (1 - t)^4` (輸入輸出皆為 `0..=65536`)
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

/// 通用一維三次貝茲非線性曲線 `B(t; 0, P1, P2, 1)`，支援自訂 Ease-In-Out / Apple 標準過渡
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

/// macOS / iOS 風格可中斷一維阻尼彈簧物理器（`F = -k * x - c * v`）
/// 中途更改目標位置時完整保留當前速度動量，絕不生硬跳格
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
            stiffness_k: 280, // 臨界阻尼附近 (2 * sqrt(280) ≈ 33.5)，敏捷且不暈眩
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

    /// 設定新目標位置（保留當前 `vel_q16` 動量以支援手勢／焦點中途打斷）
    #[inline]
    pub fn set_target(&mut self, target_px: i32) {
        self.target_q16 = (target_px as i64) * (Q16_ONE as i64);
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
        diff < 16_384 && self.vel_q16.abs() < 32_768
    }

    /// 以 4ms 固定微步進積分，確保低幀率下依然數值穩定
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
// 3. L1 掃描線區段雙緩衝合成器（零 .bss 靜態記憶體、零 WC 顯存回讀、無閃爍單次寫出）
// ============================================================================

pub trait ScanlineSink {
    fn write_rgb_strip(&mut self, x: u32, y: u32, pixels: &[RgbColor]) -> Result<(), &'static str>;
    fn flush(&mut self);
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
            | Self::BorderRect { rect, .. } => (rect.y, rect.bottom()),
            Self::Text { y, scale, .. } => {
                let sc = (scale.max(1).min(3)) as u32;
                (y, y.saturating_add(8 * sc))
            }
        }
    }
}

pub struct SceneBuilder<'a> {
    bg_color: RgbColor,
    count: usize,
    cmds: [DrawCmd<'a>; MAX_SCENE_CMDS],
}

impl<'a> SceneBuilder<'a> {
    pub const fn new(bg_color: RgbColor) -> Self {
        Self {
            bg_color,
            count: 0,
            cmds: [DrawCmd::SolidRect {
                rect: Rect::EMPTY,
                color: bg_color,
            }; MAX_SCENE_CMDS],
        }
    }

    pub fn clear(&mut self, bg_color: RgbColor) {
        self.bg_color = bg_color;
        self.count = 0;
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

    pub fn text(&mut self, x: u32, y: u32, scale: u8, text: &'a str, fg: RgbColor) {
        if !text.is_empty() {
            self.push(DrawCmd::Text {
                x,
                y,
                scale: scale.max(1).min(3),
                text,
                fg,
            });
        }
    }

    /// 僅針對 `DirtyRegionSet` 標記之髒矩形，於 384-Byte L1 快取掃描線緩衝完成多圖層混色後單向刷入顯存
    pub fn present_dirty<S: ScanlineSink>(
        &self,
        dirty: &DirtyRegionSet,
        sink: &mut S,
    ) -> Result<usize, &'static str> {
        let mut strips_written = 0usize;
        let mut strip = [self.bg_color; L1_STRIP_WIDTH];
        let mut active_indices = [0u8; MAX_SCENE_CMDS];

        for drect in dirty.rects() {
            if drect.is_empty() {
                continue;
            }
            for y in drect.y..drect.bottom() {
                let mut act_len = 0usize;
                for (idx, cmd) in self.cmds[..self.count].iter().enumerate() {
                    let (y0, y1) = cmd.y_span();
                    if y >= y0 && y < y1 {
                        active_indices[act_len] = idx as u8;
                        act_len += 1;
                    }
                }

                let mut sx = drect.x;
                let x_end = drect.right();
                while sx < x_end {
                    let sw = ((x_end - sx) as usize).min(L1_STRIP_WIDTH);
                    let sx_end = sx + (sw as u32);
                    strip[..sw].fill(self.bg_color);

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
                let i0 = (ox0 - sx) as usize;
                let i1 = (ox1 - sx) as usize;
                strip[i0..i1].fill(color);
            }
        }
        DrawCmd::AlphaRect { rect, color } => {
            let ox0 = rect.x.max(sx);
            let ox1 = rect.right().min(sx_end);
            if ox1 > ox0 {
                let i0 = (ox0 - sx) as usize;
                let i1 = (ox1 - sx) as usize;
                for px in &mut strip[i0..i1] {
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
                let i0 = (ox0 - sx) as usize;
                let i1 = (ox1 - sx) as usize;
                strip[i0..i1].fill(row_c);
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
                let i0 = (ox0 - sx) as usize;
                let i1 = (ox1 - sx) as usize;
                strip[i0..i1].fill(color);
            } else {
                // 左邊框與右邊框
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
        DrawCmd::Text {
            x,
            y: ty,
            scale,
            text,
            fg,
        } => {
            let sc = (scale.max(1).min(3)) as u32;
            let advance = 9 * sc;
            let bytes = text.as_bytes();
            let total_w = (bytes.len() as u32).saturating_mul(advance);
            if x >= sx_end || x.saturating_add(total_w) <= sx {
                return;
            }
            let glyph_row = ((y - ty) / sc) as usize;
            if glyph_row >= 8 {
                return;
            }
            for (ci, &ch) in bytes.iter().enumerate() {
                let gx0 = x + (ci as u32) * advance;
                let gx1 = gx0 + 8 * sc;
                if gx1 <= sx || gx0 >= sx_end {
                    continue;
                }
                let row_bits = ui_glyph_8x8(ch)[glyph_row];
                if row_bits == 0 {
                    continue;
                }
                for bit in 0..8u32 {
                    if ((row_bits >> (7 - bit)) & 1) != 0 {
                        let px0 = (gx0 + bit * sc).max(sx);
                        let px1 = (gx0 + (bit + 1) * sc).min(sx_end);
                        if px1 > px0 {
                            strip[(px0 - sx) as usize..(px1 - sx) as usize].fill(fg);
                        }
                    }
                }
            }
        }
    }
}

/// 支援大小寫英數與 UI 符號之精簡 8x8 點陣字型
const fn ui_glyph_8x8(ch: u8) -> [u8; 8] {
    match ch {
        b'a' => [0x00, 0x00, 0x3C, 0x06, 0x3E, 0x66, 0x3E, 0x00],
        b'b' => [0x60, 0x60, 0x7C, 0x66, 0x66, 0x66, 0x7C, 0x00],
        b'c' => [0x00, 0x00, 0x3C, 0x66, 0x60, 0x66, 0x3C, 0x00],
        b'd' => [0x06, 0x06, 0x3E, 0x66, 0x66, 0x66, 0x3E, 0x00],
        b'e' => [0x00, 0x00, 0x3C, 0x66, 0x7E, 0x60, 0x3C, 0x00],
        b'f' => [0x1C, 0x30, 0x7C, 0x30, 0x30, 0x30, 0x30, 0x00],
        b'g' => [0x00, 0x00, 0x3E, 0x66, 0x66, 0x3E, 0x06, 0x3C],
        b'h' => [0x60, 0x60, 0x7C, 0x66, 0x66, 0x66, 0x66, 0x00],
        b'i' => [0x18, 0x00, 0x38, 0x18, 0x18, 0x18, 0x3C, 0x00],
        b'j' => [0x0C, 0x00, 0x1C, 0x0C, 0x0C, 0x0C, 0x6C, 0x38],
        b'k' => [0x60, 0x60, 0x66, 0x6C, 0x78, 0x6C, 0x66, 0x00],
        b'l' => [0x38, 0x18, 0x18, 0x18, 0x18, 0x18, 0x3C, 0x00],
        b'm' => [0x00, 0x00, 0x76, 0x7F, 0x6B, 0x6B, 0x63, 0x00],
        b'n' => [0x00, 0x00, 0x7C, 0x66, 0x66, 0x66, 0x66, 0x00],
        b'o' => [0x00, 0x00, 0x3C, 0x66, 0x66, 0x66, 0x3C, 0x00],
        b'p' => [0x00, 0x00, 0x7C, 0x66, 0x66, 0x7C, 0x60, 0x60],
        b'q' => [0x00, 0x00, 0x3E, 0x66, 0x66, 0x3E, 0x06, 0x06],
        b'r' => [0x00, 0x00, 0x7C, 0x66, 0x60, 0x60, 0x60, 0x00],
        b's' => [0x00, 0x00, 0x3E, 0x60, 0x3C, 0x06, 0x7C, 0x00],
        b't' => [0x30, 0x30, 0x7C, 0x30, 0x30, 0x36, 0x1C, 0x00],
        b'u' => [0x00, 0x00, 0x66, 0x66, 0x66, 0x66, 0x3E, 0x00],
        b'v' => [0x00, 0x00, 0x66, 0x66, 0x66, 0x3C, 0x18, 0x00],
        b'w' => [0x00, 0x00, 0x63, 0x6B, 0x6B, 0x7F, 0x36, 0x00],
        b'x' => [0x00, 0x00, 0x66, 0x3C, 0x18, 0x3C, 0x66, 0x00],
        b'y' => [0x00, 0x00, 0x66, 0x66, 0x66, 0x3E, 0x06, 0x3C],
        b'z' => [0x00, 0x00, 0x7E, 0x0C, 0x18, 0x30, 0x7E, 0x00],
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
        b'(' => [0x18, 0x30, 0x60, 0x60, 0x60, 0x30, 0x18, 0x00],
        b')' => [0x60, 0x30, 0x18, 0x18, 0x18, 0x30, 0x60, 0x00],
        b'[' => [0x3C, 0x30, 0x30, 0x30, 0x30, 0x30, 0x3C, 0x00],
        b']' => [0x3C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x3C, 0x00],
        b'<' => [0x0C, 0x18, 0x30, 0x60, 0x30, 0x18, 0x0C, 0x00],
        b'>' => [0x60, 0x30, 0x18, 0x0C, 0x18, 0x30, 0x60, 0x00],
        b'-' => [0x00, 0x00, 0x00, 0x7E, 0x00, 0x00, 0x00, 0x00],
        b'+' => [0x00, 0x18, 0x18, 0x7E, 0x18, 0x18, 0x00, 0x00],
        b':' => [0x00, 0x18, 0x18, 0x00, 0x18, 0x18, 0x00, 0x00],
        b'.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x18, 0x00],
        b',' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x18, 0x30],
        b'/' => [0x02, 0x06, 0x0C, 0x18, 0x30, 0x60, 0x40, 0x00],
        b'|' => [0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18],
        b'^' => [0x18, 0x3C, 0x66, 0x00, 0x00, 0x00, 0x00, 0x00],
        b'_' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x7E, 0x00],
        b'*' => [0x00, 0x66, 0x3C, 0xFF, 0x3C, 0x66, 0x00, 0x00],
        b'!' => [0x18, 0x18, 0x18, 0x18, 0x18, 0x00, 0x18, 0x00],
        b'@' => [0x3C, 0x66, 0x6E, 0x6E, 0x60, 0x62, 0x3C, 0x00],
        b'#' => [0x24, 0x7E, 0x24, 0x24, 0x7E, 0x24, 0x00, 0x00],
        b' ' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        _ => [0x7E, 0x42, 0x42, 0x42, 0x42, 0x42, 0x7E, 0x00],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::branding::LiberatePalette;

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
        // t = 0.5 時四次方減速必須已推進達 93.75% (61440 / 65536)，展現鮮明非線性爆發與柔和收尾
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
        // 推進 64ms 後處於高速運動中
        let mid_px = spring.step_ms(64);
        assert!(mid_px > 40 && mid_px < 360);
        let vel_before_interrupt = spring.velocity_q16();
        assert!(vel_before_interrupt > 0);

        // 中途打斷並反向改設目標至 100px：必須完整保留當前慣性速度，不發生速度歸零跳格
        spring.set_target(100);
        assert_eq!(spring.velocity_q16(), vel_before_interrupt);

        // 繼續推進 600ms 後精準收斂至新目標 100px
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

        // 僅標記局部髒矩形 (0..10, 0..10)，範圍外像素不得被重繪覆蓋
        let mut dirty = DirtyRegionSet::new(64, 32);
        dirty.mark_dirty(Rect::new(0, 0, 10, 10));
        let strips = scene.present_dirty(&dirty, &mut sink).unwrap();
        assert_eq!(strips, 10);
        assert_eq!(sink.flushes, 1);

        // (2, 2) 為純 #363559 主色；(6, 6) 為 #FFDE59 以 alpha=128 疊於 #363559 上；(12, 12) 未重繪保持黑 (0,0,0)
        assert_eq!(sink.pixels[2 * 64 + 2], LiberatePalette::PRIMARY);
        let expected_blend =
            RgbaColor::from_rgb(LiberatePalette::SECONDARY, 128).blend_over(LiberatePalette::PRIMARY);
        assert_eq!(sink.pixels[6 * 64 + 6], expected_blend);
        assert_eq!(sink.pixels[12 * 64 + 12], RgbColor::rgb(0, 0, 0));
    }
}
