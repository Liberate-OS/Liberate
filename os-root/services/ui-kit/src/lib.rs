// services/ui-kit/src/lib.rs
//! Liberate Amethyst Glass UI Kit (`services-ui-kit`)
//! 系統級流光玻璃材質、60 FPS 非線性物理動畫與繪製／命中同源元件框架。
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;
use alloc::vec::Vec;

use abi::branding::{LiberatePalette, RgbColor, RgbaColor};
use abi::ipc_proto::VisualEffectsConfig;
use services_compositor::{
    ease_out_quart_q16, lerp_i32_q16, measure_text_width, JellyParams, Rect, SceneBuilder,
    Spring1D, UiIconKind, Q16_ONE,
};
use services_i18n::LocaleId;

pub const MAX_UI_SLOTS: usize = 40;
pub const MAX_DYNAMIC_UI_SLOTS: usize = 256;
pub const MAX_EXPLORER_ITEMS: usize = 240;

/// 元件互動槽位識別碼（同一視窗內最多 40 個具獨立懸停果凍與按壓回彈物理之互動元件）
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct WidgetSlotId(pub u8);

impl WidgetSlotId {
    #[inline]
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

/// 繪製與點擊命中同源註冊表：佈局階段同時寫入座標與動作，確保畫面上見得到就必定撳得到
#[derive(Copy, Clone)]
pub struct UiHitEntry<A: Copy> {
    pub slot: WidgetSlotId,
    pub rect: Rect,
    pub action: A,
    pub enabled: bool,
}

pub struct UiHitMap<A: Copy> {
    entries: Vec<UiHitEntry<A>>,
}

impl<A: Copy> UiHitMap<A> {
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    pub fn push(&mut self, slot: WidgetSlotId, rect: Rect, action: A, enabled: bool) {
        if !rect.is_empty() && self.entries.len() < 4096 {
            self.entries.push(UiHitEntry {
                slot,
                rect,
                action,
                enabled,
            });
        }
    }

    /// 由後往前（上層覆蓋下層）進行精準座標命中測試
    pub fn hit_test(&self, x: i32, y: i32) -> Option<UiHitEntry<A>> {
        for ent in self.entries.iter().rev() {
            if ent.enabled && ent.rect.contains_point(x, y) {
                return Some(*ent);
            }
        }
        None
    }

    pub fn entry_for_slot(&self, slot: WidgetSlotId) -> Option<UiHitEntry<A>> {
        for ent in &self.entries {
            if ent.slot == slot {
                return Some(*ent);
            }
        }
        None
    }
}

/// 流光玻璃材質表面層級
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GlassSurfaceKind {
    FloatingSidebar,
    HeaderPill,
    SegmentedTrack,
    Card,
    CardSelected,
    AccentPill,
    DangerPill,
    InspectorDrawer,
}

/// 系統統一流光玻璃主題換算器（自動適應視窗淡入淡出透明度與硬體半透明設定）
#[derive(Copy, Clone, Debug)]
pub struct GlassTheme {
    pub vfx: VisualEffectsConfig,
    pub body_alpha: u8,
}

impl GlassTheme {
    pub const fn new(vfx: VisualEffectsConfig, body_alpha: u8) -> Self {
        Self { vfx, body_alpha }
    }

    #[inline]
    pub fn alpha(&self, base_a: u8) -> u8 {
        let effective = if self.vfx.translucency {
            base_a as u32
        } else {
            (base_a as u32).max(245)
        };
        ((effective * (self.body_alpha as u32)) / 255).min(255) as u8
    }

    #[inline]
    pub fn raw_alpha(&self, a: u8) -> u8 {
        (((a as u32) * (self.body_alpha as u32)) / 255).min(255) as u8
    }
}

/// 單一元件槽位之即時動態物理狀態（懸停熱度 0..1000、按壓深度 0..1000）
#[derive(Copy, Clone, Debug)]
struct SlotMotion {
    hover_permille: u16,
    press_permille: u16,
}

impl SlotMotion {
    const IDLE: Self = Self {
        hover_permille: 0,
        press_permille: 0,
    };
}

/// 每個應用程式視窗可內嵌一組 `UiMotionBank`，自動獲得 60 FPS 阻尼彈簧、果凍懸停、按壓回彈與轉場動畫
pub struct UiMotionBank {
    nav_pill_spring: Spring1D,
    nav_pill_ready: bool,
    seg_pill_spring: Spring1D,
    seg_pill_ready: bool,
    drawer_spring: Spring1D,
    pane_elapsed_ms: u32,
    pane_duration_ms: u32,
    pane_dir_y: i8,
    hovered_slot: Option<WidgetSlotId>,
    pressed_slot: Option<WidgetSlotId>,
    pointer_x: i32,
    pointer_y: i32,
    leave_slot: Option<WidgetSlotId>,
    leave_pull_x: Spring1D,
    leave_pull_y: Spring1D,
    leave_focus_x: i16,
    leave_focus_y: i16,
    slots: Vec<SlotMotion>,
}

impl Default for UiMotionBank {
    fn default() -> Self {
        Self::new()
    }
}

impl UiMotionBank {
    pub const fn new() -> Self {
        Self {
            nav_pill_spring: Spring1D::new_custom(0, 620, 48),
            nav_pill_ready: false,
            seg_pill_spring: Spring1D::new_custom(0, 680, 50),
            seg_pill_ready: false,
            drawer_spring: Spring1D::new_custom(30, 540, 46),
            pane_elapsed_ms: 190,
            pane_duration_ms: 190,
            pane_dir_y: 1,
            hovered_slot: None,
            pressed_slot: None,
            pointer_x: 0,
            pointer_y: 0,
            leave_slot: None,
            leave_pull_x: Spring1D::new_custom(0, 440, 20),
            leave_pull_y: Spring1D::new_custom(0, 440, 20),
            leave_focus_x: 0,
            leave_focus_y: 0,
            slots: Vec::new(),
        }
    }

    fn ensure_slot(&mut self, idx: usize) {
        if idx < MAX_DYNAMIC_UI_SLOTS && idx >= self.slots.len() {
            self.slots.resize(idx + 1, SlotMotion::IDLE);
        }
    }

    pub const fn hovered_slot(&self) -> Option<WidgetSlotId> {
        self.hovered_slot
    }

    /// 設定左側導覽膠囊相對於側邊欄頂部之目標 Y 偏移（像素）
    pub fn set_nav_pill_target(&mut self, rel_y: i32, animate: bool) {
        if !self.nav_pill_ready || !animate {
            self.nav_pill_spring.snap_to(rel_y);
            self.nav_pill_ready = true;
        } else {
            self.nav_pill_spring.set_target(rel_y);
        }
    }

    pub const fn nav_pill_rel_y(&self) -> i32 {
        self.nav_pill_spring.position_px()
    }

    /// 設定分段切換膠囊（例如網格／清單檢視）相對於軌道左側之目標 X 偏移（像素）
    pub fn set_seg_pill_target(&mut self, rel_x: i32, animate: bool) {
        if !self.seg_pill_ready || !animate {
            self.seg_pill_spring.snap_to(rel_x);
            self.seg_pill_ready = true;
        } else {
            self.seg_pill_spring.set_target(rel_x);
        }
    }

    pub const fn seg_pill_rel_x(&self) -> i32 {
        self.seg_pill_spring.position_px()
    }

    /// 設定底部預覽抽屜目標高度（像素）
    pub fn set_drawer_target_h(&mut self, target_h: i32, animate: bool) {
        if animate {
            self.drawer_spring.set_target(target_h);
        } else {
            self.drawer_spring.snap_to(target_h);
        }
    }

    pub const fn drawer_height_px(&self) -> u32 {
        let v = self.drawer_spring.position_px();
        if v < 0 { 0 } else { v as u32 }
    }

    /// 觸發內容區目錄切換／分頁切換之非線性滑入淡入動畫（`dir_y`: `1` 進入子層、`-1` 返回上層）
    pub fn trigger_pane_transition(&mut self, dir_y: i8, vfx: VisualEffectsConfig) {
        self.pane_dir_y = if dir_y == 0 { 1 } else { dir_y };
        if vfx.animations {
            self.pane_elapsed_ms = 0;
        } else {
            self.pane_elapsed_ms = self.pane_duration_ms;
        }
    }

    /// 取得當前幀內容區之非線性位移與不透明度乘數 `(dy_px, alpha_u8)`
    pub fn pane_transition_sample(&self, base_alpha: u8) -> (i32, u8) {
        let dur = self.pane_duration_ms.max(1);
        if self.pane_elapsed_ms >= dur {
            return (0, base_alpha);
        }
        let raw_q16 =
            (((self.pane_elapsed_ms.min(dur) as u64) * (Q16_ONE as u64)) / (dur as u64)) as i32;
        let eased = ease_out_quart_q16(raw_q16);
        let dy = lerp_i32_q16(12 * (self.pane_dir_y as i32), 0, eased);
        let min_a = ((base_alpha as i32) * 96) / 255;
        let cur_a = lerp_i32_q16(min_a, base_alpha as i32, eased).clamp(0, 255) as u8;
        (dy, cur_a)
    }

    /// 同步游標移動與按壓目標，返回是否有狀態改變需要重繪
    pub fn sync_pointer<A: Copy>(
        &mut self,
        x: i32,
        y: i32,
        pressed: bool,
        hits: &UiHitMap<A>,
    ) -> bool {
        let prev_hover = self.hovered_slot;
        let prev_press = self.pressed_slot;
        self.pointer_x = x;
        self.pointer_y = y;
        self.hovered_slot = hits.hit_test(x, y).map(|h| h.slot);
        if let Some(ps) = prev_hover {
            if self.hovered_slot != Some(ps) {
                if let Some(entry) = hits.entry_for_slot(ps) {
                    let r = entry.rect;
                    if !r.is_empty() {
                        let cx = (r.x as i32) + (r.w as i32) / 2;
                        let cy = (r.y as i32) + (r.h as i32) / 2;
                        let hw = ((r.w as i32) / 2).max(1);
                        let hh = ((r.h as i32) / 2).max(1);
                        let nx_q8 = (((x - cx) * 256) / hw).clamp(-256, 256);
                        let ny_q8 = (((y - cy) * 256) / hh).clamp(-256, 256);
                        let fx = x.clamp(r.x as i32, r.right().saturating_sub(1) as i32);
                        let fy = y.clamp(r.y as i32, r.bottom().saturating_sub(1) as i32);
                        self.leave_slot = Some(ps);
                        self.leave_focus_x = fx.clamp(-16_000, 16_000) as i16;
                        self.leave_focus_y = fy.clamp(-16_000, 16_000) as i16;
                        self.leave_pull_x.snap_to(0);
                        self.leave_pull_y.snap_to(0);
                        self.leave_pull_x.add_impulse_px((nx_q8 * 165) / 256);
                        self.leave_pull_y.add_impulse_px((ny_q8 * 135) / 256);
                    }
                }
            }
        }
        if let Some(hs) = self.hovered_slot {
            self.ensure_slot(hs.index());
        }
        if pressed {
            if self.pressed_slot.is_none() {
                self.pressed_slot = self.hovered_slot;
            }
            if let Some(ps) = self.pressed_slot {
                self.ensure_slot(ps.index());
                if let Some(sm) = self.slots.get_mut(ps.index()) {
                    sm.press_permille = 1000;
                }
            }
        } else {
            self.pressed_slot = None;
        }
        prev_hover != self.hovered_slot || prev_press != self.pressed_slot || self.hovered_slot.is_some()
    }

    pub fn clear_pointer(&mut self) {
        self.hovered_slot = None;
        self.pressed_slot = None;
    }

    /// 推進 60 FPS 阻尼彈簧與懸停／按壓曲線，返回 `true` 代表仍有進行中動畫
    pub fn step_ms(&mut self, dt_ms: u32, vfx: VisualEffectsConfig) -> bool {
        let dt = dt_ms.clamp(1, 64);
        if !vfx.animations {
            self.nav_pill_spring.snap_to(self.nav_pill_spring.target_px());
            self.seg_pill_spring.snap_to(self.seg_pill_spring.target_px());
            self.drawer_spring.snap_to(self.drawer_spring.target_px());
            self.leave_pull_x.snap_to(0);
            self.leave_pull_y.snap_to(0);
            self.leave_slot = None;
            self.pane_elapsed_ms = self.pane_duration_ms;
            if let Some(hs) = self.hovered_slot {
                self.ensure_slot(hs.index());
            }
            for (i, sm) in self.slots.iter_mut().enumerate() {
                let target_h = if self.hovered_slot == Some(WidgetSlotId(i as u8)) {
                    1000
                } else {
                    0
                };
                sm.hover_permille = target_h;
                sm.press_permille = 0;
            }
            return false;
        }

        let mut active = false;
        if !self.nav_pill_spring.is_settled() {
            self.nav_pill_spring.step_ms(dt);
            active = true;
        }
        if !self.seg_pill_spring.is_settled() {
            self.seg_pill_spring.step_ms(dt);
            active = true;
        }
        if !self.drawer_spring.is_settled() {
            self.drawer_spring.step_ms(dt);
            active = true;
        }
        if !self.leave_pull_x.is_settled() || !self.leave_pull_y.is_settled() {
            self.leave_pull_x.step_ms(dt);
            self.leave_pull_y.step_ms(dt);
            if self.leave_pull_x.is_settled() && self.leave_pull_y.is_settled() {
                self.leave_slot = None;
            } else {
                active = true;
            }
        }
        if self.pane_elapsed_ms < self.pane_duration_ms {
            self.pane_elapsed_ms = self
                .pane_elapsed_ms
                .saturating_add(dt)
                .min(self.pane_duration_ms);
            active = true;
        }

        let hover_rise = (dt * 9).min(1000) as u16;
        let hover_fall = (dt * 7).min(1000) as u16;
        let press_decay = (dt * 11).min(1000) as u16;

        if let Some(hs) = self.hovered_slot {
            self.ensure_slot(hs.index());
        }
        if let Some(ps) = self.pressed_slot {
            self.ensure_slot(ps.index());
        }
        let mut idx = 0;
        while idx < self.slots.len() {
            let is_hov = self.hovered_slot == Some(WidgetSlotId(idx as u8));
            let is_prs = self.pressed_slot == Some(WidgetSlotId(idx as u8));
            let sm = &mut self.slots[idx];

            if is_hov {
                if sm.hover_permille < 1000 {
                    sm.hover_permille = sm.hover_permille.saturating_add(hover_rise).min(1000);
                    active = true;
                }
            } else if sm.hover_permille > 0 {
                sm.hover_permille = sm.hover_permille.saturating_sub(hover_fall);
                active = true;
            }

            if is_prs {
                if sm.press_permille < 1000 {
                    sm.press_permille = 1000;
                    active = true;
                }
            } else if sm.press_permille > 0 {
                sm.press_permille = sm.press_permille.saturating_sub(press_decay);
                active = true;
            }
            idx += 1;
        }
        active
    }

    pub fn has_active_animations(&self) -> bool {
        if !self.nav_pill_spring.is_settled()
            || !self.seg_pill_spring.is_settled()
            || !self.drawer_spring.is_settled()
            || !self.leave_pull_x.is_settled()
            || !self.leave_pull_y.is_settled()
            || self.pane_elapsed_ms < self.pane_duration_ms
        {
            return true;
        }
        if let Some(hs) = self.hovered_slot {
            if hs.index() >= self.slots.len() {
                return true;
            }
        }
        for (i, sm) in self.slots.iter().enumerate() {
            let is_hov = self.hovered_slot == Some(WidgetSlotId(i as u8));
            let target_h = if is_hov { 1000 } else { 0 };
            if sm.hover_permille != target_h
                || (self.pressed_slot.is_none() && sm.press_permille > 0)
            {
                return true;
            }
        }
        false
    }

    pub fn hover_permille(&self, slot: WidgetSlotId) -> u16 {
        self.slots
            .get(slot.index())
            .map(|s| s.hover_permille)
            .unwrap_or(0)
    }

    /// 計算指定元件之 Liquid Glass 懸停磁吸與按壓回彈形變參數
    pub fn jelly_for(&self, slot: WidgetSlotId, rect: Rect, vfx: VisualEffectsConfig) -> JellyParams {
        if rect.is_empty() {
            return JellyParams::IDENTITY;
        }
        let Some(&sm) = self.slots.get(slot.index()) else {
            return JellyParams::IDENTITY;
        };
        let leaving_this = vfx.hover_jelly
            && self.leave_slot == Some(slot)
            && (!self.leave_pull_x.is_settled() || !self.leave_pull_y.is_settled());
        if sm.hover_permille == 0 && sm.press_permille == 0 && !leaving_this {
            return JellyParams::IDENTITY;
        }
        if !vfx.hover_jelly && sm.press_permille == 0 {
            return JellyParams::IDENTITY;
        }

        let hover_lift = if vfx.hover_jelly {
            ((22u32 * (sm.hover_permille as u32)) / 1000) as i32
        } else {
            0
        };
        let press_dip = ((44u32 * (sm.press_permille as u32)) / 1000) as i32;
        let scale = (1000 + hover_lift - press_dip).clamp(940, 1030) as u16;

        if !leaving_this {
            return JellyParams {
                scale_permille: scale,
                ..JellyParams::IDENTITY
            };
        }

        JellyParams {
            scale_permille: scale,
            shift_x: 0,
            shift_y: 0,
            pull_x: self.leave_pull_x.position_px().clamp(-6, 6) as i16,
            pull_y: self.leave_pull_y.position_px().clamp(-5, 5) as i16,
            focus_x: self.leave_focus_x,
            focus_y: self.leave_focus_y,
        }
    }
}

/// UTF-8 安全字元寬度截斷輔助：保留原始 `'a` 生命週期切片供 `SceneBuilder<'a>` 零拷貝繪製
pub fn truncate_str_to_px<'a>(s: &'a str, max_px: u32, scale: u8) -> &'a str {
    if s.is_empty() || max_px < 6 {
        return "";
    }
    if measure_text_width(s, scale) <= max_px {
        return s;
    }
    let mut best_end = 0usize;
    for (idx, ch) in s.char_indices() {
        let next_end = idx + ch.len_utf8();
        if measure_text_width(&s[..next_end], scale) <= max_px {
            best_end = next_end;
        } else {
            break;
        }
    }
    &s[..best_end]
}

/// 繪製統一流光玻璃面板／卡片（含半透明漸層底、懸停亮度提升與高光同心內邊框）
pub fn draw_glass_surface(
    scene: &mut SceneBuilder<'_>,
    rect: Rect,
    radius: u16,
    kind: GlassSurfaceKind,
    hover_permille: u16,
    jelly: JellyParams,
    theme: GlassTheme,
) {
    if rect.is_empty() || theme.body_alpha == 0 {
        return;
    }
    let boost = ((hover_permille as u32) * 18 / 1000) as u8;
    let add_c = |base: u8, b: u8| -> u8 { base.saturating_add(b) };

    let (fill, border) = match kind {
        GlassSurfaceKind::FloatingSidebar => (
            RgbaColor::rgba(0x18, 0x14, 0x2F, theme.alpha(212)),
            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, theme.raw_alpha(48)),
        ),
        GlassSurfaceKind::HeaderPill => (
            RgbaColor::rgba(
                add_c(0x23, boost),
                add_c(0x1D, boost),
                add_c(0x42, boost),
                theme.alpha(210),
            ),
            RgbaColor::from_rgb(
                LiberatePalette::SURFACE_MIST,
                theme.raw_alpha(64u8.saturating_add(boost * 2)),
            ),
        ),
        GlassSurfaceKind::SegmentedTrack => (
            RgbaColor::rgba(0x16, 0x12, 0x2B, theme.alpha(220)),
            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, theme.raw_alpha(52)),
        ),
        GlassSurfaceKind::Card => (
            RgbaColor::rgba(
                add_c(0x22, boost),
                add_c(0x1D, boost),
                add_c(0x3F, boost),
                theme.alpha(188u8.saturating_add(boost)),
            ),
            RgbaColor::from_rgb(
                LiberatePalette::SURFACE_MIST,
                theme.raw_alpha(46u8.saturating_add(boost * 3)),
            ),
        ),
        GlassSurfaceKind::CardSelected => (
            RgbaColor::rgba(
                add_c(0x3E, boost / 2),
                add_c(0x2D, boost / 2),
                add_c(0x70, boost / 2),
                theme.alpha(234),
            ),
            RgbaColor::from_rgb(LiberatePalette::SECONDARY, theme.raw_alpha(175)),
        ),
        GlassSurfaceKind::AccentPill => (
            RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, theme.alpha(226)),
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, theme.raw_alpha(115)),
        ),
        GlassSurfaceKind::DangerPill => (
            RgbaColor::rgba(
                add_c(0x5A, boost),
                0x1F,
                0x36,
                theme.alpha(222),
            ),
            RgbaColor::from_rgb(LiberatePalette::ALERT_CRIMSON, theme.raw_alpha(145)),
        ),
        GlassSurfaceKind::InspectorDrawer => (
            RgbaColor::rgba(0x14, 0x11, 0x28, theme.alpha(236)),
            RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, theme.raw_alpha(110)),
        ),
    };

    if theme.vfx.ambient_shadows
        && matches!(
            kind,
            GlassSurfaceKind::CardSelected | GlassSurfaceKind::InspectorDrawer
        )
    {
        scene.drop_shadow(
            rect,
            radius,
            8,
            2,
            RgbaColor::rgba(0x06, 0x04, 0x10, theme.raw_alpha(84)),
        );
    }

    scene.jelly_rounded_rect(rect, radius, fill, jelly);
    scene.jelly_rounded_border(rect, radius, 1, border, jelly);
}

// ============================================================================
// Zorin OS 風格「檔案管理」標準元件套件（建構於 services-ui-kit 之上）
// ============================================================================

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ExplorerViewMode {
    Grid,
    List,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ExplorerItemKind {
    Directory,
    LbaApp,
    SystemFile,
    Document,
}

#[derive(Copy, Clone, Debug)]
pub struct ExplorerEntryView<'a> {
    pub name: &'a str,
    pub kind: ExplorerItemKind,
    pub size_bytes: u32,
}

/// 檔案瀏覽器高階語意互動事件（完全無需手寫座標判斷）
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ExplorerAction {
    NavigatePlace(u8),
    NavigateBreadcrumb(u16),
    NavigateUp,
    ClickEntry(usize),
    ClearSelection,
    SetViewMode(ExplorerViewMode),
    CreateFolder,
    CreateDocument,
    DeleteSelected,
    EjectCurrentVolume,
}

pub struct ExplorerModel<'a, 'm> {
    pub locale: LocaleId,
    pub cwd: &'a str,
    pub entries: &'m [ExplorerEntryView<'a>],
    pub selected_idx: Option<usize>,
    pub preview_text: &'a str,
    pub view_mode: ExplorerViewMode,
    pub scroll_offset: usize,
}

#[derive(Copy, Clone)]
struct PlaceSpec {
    path: &'static str,
    icon: UiIconKind,
}

const PLACES: [PlaceSpec; 6] = [
    PlaceSpec {
        path: "/home",
        icon: UiIconKind::HomeGlyph,
    },
    PlaceSpec {
        path: "/apps",
        icon: UiIconKind::AppPackage,
    },
    PlaceSpec {
        path: "/sys",
        icon: UiIconKind::ShieldLock,
    },
    PlaceSpec {
        path: "/tmp",
        icon: UiIconKind::DocumentText,
    },
    PlaceSpec {
        path: "/",
        icon: UiIconKind::HardDrive,
    },
    PlaceSpec {
        path: "/Volumes",
        icon: UiIconKind::HardDrive,
    },
];

#[inline]
const fn place_widget_slot(pi: usize) -> WidgetSlotId {
    if pi < 5 {
        WidgetSlotId(pi as u8)
    } else {
        WidgetSlotId(250)
    }
}

const EJECT_WIDGET_SLOT: WidgetSlotId = WidgetSlotId(251);

fn localized_eject_label(locale: LocaleId) -> &'static str {
    match locale {
        LocaleId::ZhHk => "安全退出",
        LocaleId::ZhCn => "安全弹出",
        LocaleId::JaJp => "取り出す",
        LocaleId::KoKr => "안전 제거",
        LocaleId::EnUs => "Eject Media",
    }
}

pub fn localized_place_name(locale: LocaleId, place_idx: usize) -> &'static str {
    match (place_idx, locale) {
        (0, LocaleId::ZhHk) => "主目錄",
        (0, LocaleId::ZhCn) => "主目录",
        (0, LocaleId::EnUs) => "Home",
        (0, LocaleId::JaJp) => "ホーム",
        (0, LocaleId::KoKr) => "홈",

        (1, LocaleId::ZhHk) => "應用程式",
        (1, LocaleId::ZhCn) => "应用程序",
        (1, LocaleId::EnUs) => "Applications",
        (1, LocaleId::JaJp) => "アプリ",
        (1, LocaleId::KoKr) => "애플리케이션",

        (2, LocaleId::ZhHk) => "系統檔案",
        (2, LocaleId::ZhCn) => "系统文件",
        (2, LocaleId::EnUs) => "System",
        (2, LocaleId::JaJp) => "システム",
        (2, LocaleId::KoKr) => "시스템",

        (3, LocaleId::ZhHk) => "暫存空間",
        (3, LocaleId::ZhCn) => "暂存空间",
        (3, LocaleId::EnUs) => "Workspace",
        (3, LocaleId::JaJp) => "ワークスペース",
        (3, LocaleId::KoKr) => "작업 공간",

        (5, LocaleId::ZhHk) => "可移除媒體",
        (5, LocaleId::ZhCn) => "可移动媒体",
        (5, LocaleId::EnUs) => "Removable",
        (5, LocaleId::JaJp) => "リムーバブル",
        (5, LocaleId::KoKr) => "이동식 미디어",

        (_, LocaleId::ZhHk) => "本機磁碟",
        (_, LocaleId::ZhCn) => "本机磁盘",
        (_, LocaleId::EnUs) => "This Disk",
        (_, LocaleId::JaJp) => "ローカルディスク",
        (_, LocaleId::KoKr) => "로컬 디스크",
    }
}

fn localized_kind_label(locale: LocaleId, kind: ExplorerItemKind) -> &'static str {
    match (kind, locale) {
        (ExplorerItemKind::Directory, LocaleId::ZhHk) => "資料夾 · 再點一下開啟",
        (ExplorerItemKind::Directory, LocaleId::ZhCn) => "文件夹 · 再点一下打开",
        (ExplorerItemKind::Directory, LocaleId::EnUs) => "Folder · Click again to open",
        (ExplorerItemKind::Directory, LocaleId::JaJp) => "フォルダ · もう一度クリックで開く",
        (ExplorerItemKind::Directory, LocaleId::KoKr) => "폴더 · 한 번 더 클릭하여 열기",

        (ExplorerItemKind::LbaApp, LocaleId::ZhHk) => "Liberate 原生應用程式",
        (ExplorerItemKind::LbaApp, LocaleId::ZhCn) => "Liberate 原生应用程序",
        (ExplorerItemKind::LbaApp, LocaleId::EnUs) => "Liberate Native Application",
        (ExplorerItemKind::LbaApp, LocaleId::JaJp) => "Liberate ネイティブアプリ",
        (ExplorerItemKind::LbaApp, LocaleId::KoKr) => "Liberate 네이티브 앱",

        (ExplorerItemKind::SystemFile, LocaleId::ZhHk) => "系統設定與狀態檔",
        (ExplorerItemKind::SystemFile, LocaleId::ZhCn) => "系统配置与状态文件",
        (ExplorerItemKind::SystemFile, LocaleId::EnUs) => "System Configuration File",
        (ExplorerItemKind::SystemFile, LocaleId::JaJp) => "システム設定ファイル",
        (ExplorerItemKind::SystemFile, LocaleId::KoKr) => "시스템 구성 파일",

        (ExplorerItemKind::Document, LocaleId::ZhHk) => "文字文件",
        (ExplorerItemKind::Document, LocaleId::ZhCn) => "文本文档",
        (ExplorerItemKind::Document, LocaleId::EnUs) => "Text Document",
        (ExplorerItemKind::Document, LocaleId::JaJp) => "テキスト書類",
        (ExplorerItemKind::Document, LocaleId::KoKr) => "텍스트 문서",
    }
}

fn localized_empty_folder(locale: LocaleId) -> &'static str {
    match locale {
        LocaleId::ZhHk => "此資料夾目前為空",
        LocaleId::ZhCn => "此文件夹当前为空",
        LocaleId::EnUs => "This folder is empty",
        LocaleId::JaJp => "このフォルダは空です",
        LocaleId::KoKr => "이 폴더는 비어 있습니다",
    }
}

fn localized_slot_hint(locale: LocaleId, slot: WidgetSlotId) -> Option<&'static str> {
    match (slot.0, locale) {
        (5, LocaleId::ZhHk) => Some("返回上一層資料夾"),
        (5, LocaleId::ZhCn) => Some("返回上一层文件夹"),
        (5, LocaleId::EnUs) => Some("Go to parent folder"),
        (5, LocaleId::JaJp) => Some("上のフォルダへ移動"),
        (5, LocaleId::KoKr) => Some("상위 폴더로 이동"),

        (10, LocaleId::ZhHk) => Some("切換為圖示網格檢視"),
        (10, LocaleId::ZhCn) => Some("切换为图标网格视图"),
        (10, LocaleId::EnUs) => Some("Switch to icon grid view"),
        (10, LocaleId::JaJp) => Some("グリッド表示に切り替え"),
        (10, LocaleId::KoKr) => Some("아이콘 격자 보기"),

        (11, LocaleId::ZhHk) => Some("切換為詳細清單檢視"),
        (11, LocaleId::ZhCn) => Some("切换为详细列表视图"),
        (11, LocaleId::EnUs) => Some("Switch to detailed list view"),
        (11, LocaleId::JaJp) => Some("リスト表示に切り替え"),
        (11, LocaleId::KoKr) => Some("목록 보기"),

        (12, LocaleId::ZhHk) => Some("在此處新增資料夾"),
        (12, LocaleId::ZhCn) => Some("在此处新建文件夹"),
        (12, LocaleId::EnUs) => Some("Create a new folder here"),
        (12, LocaleId::JaJp) => Some("新しいフォルダを作成"),
        (12, LocaleId::KoKr) => Some("새 폴더 만들기"),

        (13, LocaleId::ZhHk) => Some("在此處新增文字文件"),
        (13, LocaleId::ZhCn) => Some("在此处新建文本文档"),
        (13, LocaleId::EnUs) => Some("Create a new document here"),
        (13, LocaleId::JaJp) => Some("新しい書類を作成"),
        (13, LocaleId::KoKr) => Some("새 문서 만들기"),

        (14, LocaleId::ZhHk) => Some("移除所選項目"),
        (14, LocaleId::ZhCn) => Some("移除所选项目"),
        (14, LocaleId::EnUs) => Some("Move selected item to Trash"),
        (14, LocaleId::JaJp) => Some("選択項目を削除"),
        (14, LocaleId::KoKr) => Some("선택한 항목 삭제"),

        _ => None,
    }
}

#[derive(Copy, Clone)]
struct BreadcrumbSegment<'a> {
    slot: WidgetSlotId,
    rect: Rect,
    icon: Option<UiIconKind>,
    label: &'a str,
    target_end_byte: u16,
    is_current: bool,
}

#[allow(dead_code)]
const EMPTY_CRUMB: BreadcrumbSegment<'static> = BreadcrumbSegment {
    slot: WidgetSlotId(6),
    rect: Rect::EMPTY,
    icon: None,
    label: "",
    target_end_byte: 0,
    is_current: false,
};

pub struct ExplorerLayout<'a> {
    pub sidebar_rect: Rect,
    place_rects: [Rect; 6],
    pub eject_btn_rect: Rect,
    pub active_place_idx: usize,
    pub up_btn_rect: Rect,
    pub can_go_up: bool,
    crumbs: Vec<BreadcrumbSegment<'a>>,
    crumb_count: usize,
    pub seg_track_rect: Rect,
    pub grid_btn_rect: Rect,
    pub list_btn_rect: Rect,
    pub new_folder_btn_rect: Rect,
    pub new_doc_btn_rect: Rect,
    pub trash_btn_rect: Rect,
    pub can_delete: bool,
    pub canvas_rect: Rect,
    pub item_rects: Vec<Rect>,
    pub visible_items: usize,
    pub first_visible_idx: usize,
    pub max_scroll_rows: usize,
    pub drawer_rect: Rect,
    pub hits: UiHitMap<ExplorerAction>,
}

fn match_active_place(cwd: &str) -> usize {
    if cwd == "/Volumes" || (cwd.starts_with("/Volumes/") && cwd.as_bytes().get(8) == Some(&b'/')) {
        return 5;
    }
    let mut idx = 0usize;
    while idx < 4 {
        let p = PLACES[idx].path;
        if cwd == p || (cwd.starts_with(p) && cwd.as_bytes().get(p.len()) == Some(&b'/')) {
            return idx;
        }
        idx += 1;
    }
    4
}

fn parse_breadcrumbs<'a>(
    locale: LocaleId,
    cwd: &'a str,
    start_x: u32,
    max_right: u32,
    y: u32,
) -> (Vec<BreadcrumbSegment<'a>>, usize) {
    let mut raw: Vec<(Option<UiIconKind>, &'a str, u16)> = Vec::new();

    let place_idx = match_active_place(cwd);
    if place_idx != 4 {
        let base_p = PLACES[place_idx].path;
        raw.push((
            Some(PLACES[place_idx].icon),
            localized_place_name(locale, place_idx),
            base_p.len().min(u16::MAX as usize) as u16,
        ));
        if cwd.len() > base_p.len() {
            let mut pos = base_p.len() + 1;
            let bytes = cwd.as_bytes();
            while pos < bytes.len() && raw.len() < 128 {
                let seg_start = pos;
                while pos < bytes.len() && bytes[pos] != b'/' {
                    pos += 1;
                }
                if pos > seg_start {
                    raw.push((None, &cwd[seg_start..pos], pos.min(u16::MAX as usize) as u16));
                }
                pos += 1;
            }
        }
    } else {
        raw.push((
            Some(UiIconKind::HardDrive),
            localized_place_name(locale, 4),
            0,
        ));
        let bytes = cwd.as_bytes();
        let mut pos = 1usize;
        while pos < bytes.len() && raw.len() < 128 {
            let seg_start = pos;
            while pos < bytes.len() && bytes[pos] != b'/' {
                pos += 1;
            }
            if pos > seg_start {
                raw.push((None, &cwd[seg_start..pos], pos.min(u16::MAX as usize) as u16));
            }
            pos += 1;
        }
    }

    // 保留任意深度路徑最末 4 層顯示（槽位 6..=9 與右側按鈕 10..=14 嚴格解耦）
    let first = raw.len().saturating_sub(4);
    let visible = &raw[first..];
    let mut out: Vec<BreadcrumbSegment<'a>> = Vec::with_capacity(visible.len());
    let mut cur_x = start_x;

    for (i, &(icon, lbl, end_b)) in visible.iter().enumerate() {
        if cur_x + 44 > max_right {
            break;
        }
        let icon_extra = if icon.is_some() { 18u32 } else { 0u32 };
        let avail_txt = max_right.saturating_sub(cur_x + 18 + icon_extra).min(118);
        let clipped = truncate_str_to_px(lbl, avail_txt, 1);
        if clipped.is_empty() {
            break;
        }
        let tw = measure_text_width(clipped, 1);
        let pill_w = (16 + icon_extra + tw).clamp(40, max_right.saturating_sub(cur_x));
        let slot = WidgetSlotId((6 + i) as u8);
        out.push(BreadcrumbSegment {
            slot,
            rect: Rect::new(cur_x, y, pill_w, 26),
            icon,
            label: clipped,
            target_end_byte: end_b,
            is_current: i + 1 == visible.len(),
        });
        cur_x = cur_x.saturating_add(pill_w + 14);
    }

    let count = out.len();
    (out, count)
}

/// 單一真相佈局計算器：同時供 `render_explorer`、`hit_test_explorer` 與 `sync_explorer_pointer` 呼叫
pub fn build_explorer_layout<'a>(
    win_rect: Rect,
    model: &ExplorerModel<'a, '_>,
    drawer_h: u32,
) -> ExplorerLayout<'a> {
    let mut hits = UiHitMap::new();
    let pad = 10u32;
    let body_y = win_rect.y + 42;
    let body_h = win_rect.h.saturating_sub(52);

    let side_w = if win_rect.w >= 520 {
        134u32
    } else {
        (win_rect.w / 4).clamp(96, 122)
    };
    let sidebar_rect = Rect::new(win_rect.x + pad, body_y, side_w, body_h);
    let active_place_idx = match_active_place(model.cwd);

    let mut place_rects = [Rect::EMPTY; 6];
    let mut pi = 0usize;
    while pi < PLACES.len() {
        let pr = Rect::new(
            sidebar_rect.x + 6,
            sidebar_rect.y + 8 + (pi as u32) * 32,
            sidebar_rect.w.saturating_sub(12),
            28,
        );
        if pr.bottom() <= sidebar_rect.bottom().saturating_sub(6) {
            place_rects[pi] = pr;
            hits.push(
                place_widget_slot(pi),
                pr,
                ExplorerAction::NavigatePlace(pi as u8),
                true,
            );
        }
        pi += 1;
    }

    let in_mounted_sub = model.cwd.starts_with("/Volumes/") && model.cwd.len() > 9;
    let sel_in_volumes_root = model.cwd == "/Volumes"
        && model.selected_idx.map(|i| i < model.entries.len()).unwrap_or(false);
    let eject_btn_rect = if (in_mounted_sub || sel_in_volumes_root) && sidebar_rect.h >= 242 {
        let eb = Rect::new(
            sidebar_rect.x + 6,
            sidebar_rect.bottom().saturating_sub(34),
            sidebar_rect.w.saturating_sub(12),
            26,
        );
        hits.push(EJECT_WIDGET_SLOT, eb, ExplorerAction::EjectCurrentVolume, true);
        eb
    } else {
        Rect::EMPTY
    };

    // 頂部 Zorin Headerbar：左返回／上一層圖示、中麵包屑、右檢視切換與動作圖示
    let main_x = sidebar_rect.right() + 10;
    let main_right = win_rect.right().saturating_sub(pad);
    let main_w = main_right.saturating_sub(main_x);
    let hdr_y = body_y;

    let up_btn_rect = Rect::new(main_x, hdr_y, 28, 26);
    let can_go_up = model.cwd != "/" && !model.cwd.is_empty();
    hits.push(
        WidgetSlotId(5),
        up_btn_rect,
        ExplorerAction::NavigateUp,
        can_go_up,
    );

    // 右側動作區：Grid/List 分段切換 (56px) + 新增資料夾 (28px) + 新增文件 (28px) + 垃圾桶 (28px)
    let trash_btn_rect = Rect::new(main_right.saturating_sub(28), hdr_y, 28, 26);
    let new_doc_btn_rect = Rect::new(trash_btn_rect.x.saturating_sub(33), hdr_y, 28, 26);
    let new_folder_btn_rect = Rect::new(new_doc_btn_rect.x.saturating_sub(33), hdr_y, 28, 26);
    let seg_track_rect = Rect::new(new_folder_btn_rect.x.saturating_sub(62), hdr_y, 56, 26);
    let grid_btn_rect = Rect::new(seg_track_rect.x + 2, hdr_y + 2, 25, 22);
    let list_btn_rect = Rect::new(seg_track_rect.x + 29, hdr_y + 2, 25, 22);

    let can_delete = model
        .selected_idx
        .map(|s| s < model.entries.len())
        .unwrap_or(false);

    hits.push(
        WidgetSlotId(10),
        grid_btn_rect,
        ExplorerAction::SetViewMode(ExplorerViewMode::Grid),
        true,
    );
    hits.push(
        WidgetSlotId(11),
        list_btn_rect,
        ExplorerAction::SetViewMode(ExplorerViewMode::List),
        true,
    );
    hits.push(
        WidgetSlotId(12),
        new_folder_btn_rect,
        ExplorerAction::CreateFolder,
        true,
    );
    hits.push(
        WidgetSlotId(13),
        new_doc_btn_rect,
        ExplorerAction::CreateDocument,
        true,
    );
    hits.push(
        WidgetSlotId(14),
        trash_btn_rect,
        ExplorerAction::DeleteSelected,
        can_delete,
    );

    let crumb_start_x = up_btn_rect.right() + 8;
    let crumb_max_right = seg_track_rect.x.saturating_sub(8);
    let (crumbs, crumb_count) =
        parse_breadcrumbs(model.locale, model.cwd, crumb_start_x, crumb_max_right, hdr_y);
    let mut ci = 0usize;
    while ci < crumb_count {
        hits.push(
            crumbs[ci].slot,
            crumbs[ci].rect,
            ExplorerAction::NavigateBreadcrumb(crumbs[ci].target_end_byte),
            true,
        );
        ci += 1;
    }

    // 底部流光狀態／預覽抽屜
    let eff_drawer_h = drawer_h.clamp(28, 76);
    let drawer_y = (body_y + body_h).saturating_sub(eff_drawer_h);
    let drawer_rect = Rect::new(main_x, drawer_y, main_w, eff_drawer_h);

    // 主內容畫布（支援點擊空白處取消選取，再將檔案卡片疊於上層）
    let canvas_y = hdr_y + 34;
    let canvas_h = drawer_y.saturating_sub(canvas_y + 8);
    let canvas_rect = Rect::new(main_x, canvas_y, main_w, canvas_h);
    hits.push(
        WidgetSlotId(15),
        canvas_rect,
        ExplorerAction::ClearSelection,
        true,
    );

    let mut item_rects: Vec<Rect> = Vec::new();
    let max_entries = model.entries.len();

    let first_visible_idx: usize;
    let max_scroll_rows: usize;

    match model.view_mode {
        ExplorerViewMode::Grid => {
            let gap = 8u32;
            let cols = ((canvas_rect.w + gap) / 98).clamp(2, 16);
            let card_w = (canvas_rect.w.saturating_sub((cols - 1) * gap) / cols).max(74);
            let card_h = 74u32;
            let cols_u = cols as usize;
            let total_rows = if max_entries == 0 {
                0
            } else {
                (max_entries + cols_u - 1) / cols_u
            };
            let vis_rows = ((canvas_rect.h + gap) / (card_h + gap)).max(1) as usize;
            max_scroll_rows = total_rows.saturating_sub(vis_rows);
            let eff_row = model.scroll_offset.min(max_scroll_rows);
            first_visible_idx = eff_row.saturating_mul(cols_u).min(max_entries);

            let mut idx = first_visible_idx;
            while idx < max_entries {
                let rel = idx - first_visible_idx;
                let col = (rel as u32) % cols;
                let row = (rel as u32) / cols;
                let cx = canvas_rect.x + col * (card_w + gap);
                let cy = canvas_rect.y + row * (card_h + gap);
                let cr = Rect::new(cx, cy, card_w, card_h);
                if cr.bottom() > canvas_rect.bottom() {
                    break;
                }
                item_rects.push(cr);
                hits.push(
                    WidgetSlotId((16 + rel).min(255) as u8),
                    cr,
                    ExplorerAction::ClickEntry(idx),
                    true,
                );
                idx += 1;
            }
        }
        ExplorerViewMode::List => {
            let row_h = 28u32;
            let gap = 5u32;
            let row_step = row_h + gap;
            let vis_rows = ((canvas_rect.h + gap) / row_step).max(1) as usize;
            max_scroll_rows = max_entries.saturating_sub(vis_rows);
            first_visible_idx = model.scroll_offset.min(max_scroll_rows);

            let mut idx = first_visible_idx;
            while idx < max_entries {
                let rel = idx - first_visible_idx;
                let ry = canvas_rect.y + (rel as u32) * row_step;
                let rr = Rect::new(canvas_rect.x, ry, canvas_rect.w, row_h);
                if rr.bottom() > canvas_rect.bottom() {
                    break;
                }
                item_rects.push(rr);
                hits.push(
                    WidgetSlotId((16 + rel).min(255) as u8),
                    rr,
                    ExplorerAction::ClickEntry(idx),
                    true,
                );
                idx += 1;
            }
        }
    }
    let visible_items = item_rects.len();

    ExplorerLayout {
        sidebar_rect,
        place_rects,
        eject_btn_rect,
        active_place_idx,
        up_btn_rect,
        can_go_up,
        crumbs,
        crumb_count,
        seg_track_rect,
        grid_btn_rect,
        list_btn_rect,
        new_folder_btn_rect,
        new_doc_btn_rect,
        trash_btn_rect,
        can_delete,
        canvas_rect,
        item_rects,
        visible_items,
        first_visible_idx,
        max_scroll_rows,
        drawer_rect,
        hits,
    }
}

pub fn target_drawer_height_for(model: &ExplorerModel<'_, '_>) -> i32 {
    match model.selected_idx {
        Some(idx) if idx < model.entries.len() => {
            if model.entries[idx].kind == ExplorerItemKind::Directory {
                32
            } else {
                68
            }
        }
        _ => 30,
    }
}

/// 同步 Zorin 檔案瀏覽器之彈簧目標與游標懸停／按壓狀態
pub fn sync_explorer_motion(
    win_rect: Rect,
    model: &ExplorerModel<'_, '_>,
    motion: &mut UiMotionBank,
    cursor_x: i32,
    cursor_y: i32,
    pressed: bool,
    vfx: VisualEffectsConfig,
) -> bool {
    motion.set_drawer_target_h(target_drawer_height_for(model), vfx.animations);
    let layout = build_explorer_layout(win_rect, model, motion.drawer_height_px());
    let target_nav_rel = 8 + (layout.active_place_idx as i32) * 32;
    motion.set_nav_pill_target(target_nav_rel, vfx.animations);
    let target_seg_rel = match model.view_mode {
        ExplorerViewMode::Grid => 2,
        ExplorerViewMode::List => 29,
    };
    motion.set_seg_pill_target(target_seg_rel, vfx.animations);
    motion.sync_pointer(cursor_x, cursor_y, pressed, &layout.hits)
}

/// 單一呼叫完成 Zorin 檔案瀏覽器精準點擊命中測試
pub fn hit_test_explorer(
    win_rect: Rect,
    model: &ExplorerModel<'_, '_>,
    motion: &UiMotionBank,
    x: i32,
    y: i32,
) -> Option<ExplorerAction> {
    let layout = build_explorer_layout(win_rect, model, motion.drawer_height_px());
    layout.hits.hit_test(x, y).map(|e| e.action)
}

/// 將麵包屑目標 byte 長度解碼為 `cwd` 切片
pub fn resolve_breadcrumb_slice<'a>(cwd: &'a str, target_end_byte: u16) -> &'a str {
    let end = (target_end_byte as usize).min(cwd.len());
    if end == 0 {
        "/"
    } else {
        &cwd[..end]
    }
}

pub fn place_path_for(place_idx: u8) -> &'static str {
    let idx = (place_idx as usize).min(PLACES.len() - 1);
    PLACES[idx].path
}

fn item_icon_and_tint(kind: ExplorerItemKind) -> (UiIconKind, RgbColor) {
    match kind {
        ExplorerItemKind::Directory => (UiIconKind::FolderGlyph, LiberatePalette::SECONDARY),
        ExplorerItemKind::LbaApp => (UiIconKind::AppPackage, LiberatePalette::ACCENT_VIOLET),
        ExplorerItemKind::SystemFile => (UiIconKind::ShieldLock, LiberatePalette::PRIMARY),
        ExplorerItemKind::Document => (UiIconKind::DocumentText, LiberatePalette::SOFT_CREAM),
    }
}

/// 繪製完整 Zorin OS 風格流光玻璃檔案瀏覽器（含彈簧滑動選取膠囊、果凍卡片與轉場動畫）
pub fn render_explorer<'a>(
    scene: &mut SceneBuilder<'a>,
    win_rect: Rect,
    model: &ExplorerModel<'a, '_>,
    motion: &UiMotionBank,
    theme: GlassTheme,
) {
    if win_rect.w < 240 || win_rect.h < 160 || theme.body_alpha == 0 {
        return;
    }
    let layout = build_explorer_layout(win_rect, model, motion.drawer_height_px());

    // 1. 左側懸浮位置欄（Places）＋阻尼彈簧滑動選取膠囊
    draw_glass_surface(
        scene,
        layout.sidebar_rect,
        10,
        GlassSurfaceKind::FloatingSidebar,
        0,
        JellyParams::IDENTITY,
        theme,
    );

    let pill_y = (layout.sidebar_rect.y as i32 + motion.nav_pill_rel_y())
        .clamp(
            (layout.sidebar_rect.y + 6) as i32,
            layout.sidebar_rect.bottom().saturating_sub(34) as i32,
        ) as u32;
    let nav_pill_rect = Rect::new(
        layout.sidebar_rect.x + 6,
        pill_y,
        layout.sidebar_rect.w.saturating_sub(12),
        28,
    );
    draw_glass_surface(
        scene,
        nav_pill_rect,
        8,
        GlassSurfaceKind::AccentPill,
        0,
        JellyParams::IDENTITY,
        theme,
    );

    let mut pi = 0usize;
    while pi < PLACES.len() {
        let pr = layout.place_rects[pi];
        if !pr.is_empty() {
            let slot = place_widget_slot(pi);
            let hov = motion.hover_permille(slot);
            if pi != layout.active_place_idx && hov > 0 {
                let jelly = motion.jelly_for(slot, pr, theme.vfx);
                scene.jelly_rounded_rect(
                    pr,
                    8,
                    RgbaColor::rgba(0x34, 0x2B, 0x5C, theme.raw_alpha(((hov as u32 * 95) / 1000) as u8)),
                    jelly,
                );
            }
            let active = pi == layout.active_place_idx;
            let fg = if active {
                LiberatePalette::PURE_WHITE
            } else {
                LiberatePalette::SURFACE_MIST
            };
            scene.icon(
                pr.x + 8,
                pr.y + 6,
                16,
                PLACES[pi].icon,
                RgbaColor::from_rgb(
                    if active { LiberatePalette::PURE_WHITE } else { LiberatePalette::SECONDARY },
                    theme.raw_alpha(245),
                ),
            );
            let max_lbl_w = pr.w.saturating_sub(32);
            let lbl = truncate_str_to_px(localized_place_name(model.locale, pi), max_lbl_w, 1);
            scene.text_rgba(
                pr.x + 28,
                pr.y + 6,
                1,
                lbl,
                RgbaColor::from_rgb(fg, theme.body_alpha),
            );
        }
        pi += 1;
    }

    if !layout.eject_btn_rect.is_empty() {
        let er = layout.eject_btn_rect;
        let hov = motion.hover_permille(EJECT_WIDGET_SLOT);
        let jelly = motion.jelly_for(EJECT_WIDGET_SLOT, er, theme.vfx);
        draw_glass_surface(
            scene,
            er,
            8,
            GlassSurfaceKind::DangerPill,
            hov,
            jelly,
            theme,
        );
        let elbl = truncate_str_to_px(localized_eject_label(model.locale), er.w.saturating_sub(14), 1);
        let tw = measure_text_width(elbl, 1);
        scene.text_rgba(
            er.x + er.w.saturating_sub(tw) / 2,
            er.y + 5,
            1,
            elbl,
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, theme.body_alpha),
        );
    }

    // 2. 頂部 Zorin 導覽列（上一層向量箭咀 ＋ 可點擊麵包屑 ＋ 檢視切換與動作圖示）
    let draw_icon_btn = |scene: &mut SceneBuilder<'a>,
                         slot_idx: u8,
                         rect: Rect,
                         icon: UiIconKind,
                         enabled: bool,
                         danger: bool| {
        if rect.is_empty() {
            return;
        }
        let slot = WidgetSlotId(slot_idx);
        let hov = if enabled { motion.hover_permille(slot) } else { 0 };
        let jelly = if enabled {
            motion.jelly_for(slot, rect, theme.vfx)
        } else {
            JellyParams::IDENTITY
        };
        let surf = if danger && enabled {
            GlassSurfaceKind::DangerPill
        } else {
            GlassSurfaceKind::HeaderPill
        };
        draw_glass_surface(scene, rect, 8, surf, hov, jelly, theme);
        let ic_alpha = if enabled { 245 } else { 85 };
        let ic_rgb = if danger && enabled {
            LiberatePalette::SOFT_CREAM
        } else {
            LiberatePalette::PURE_WHITE
        };
        scene.icon(
            rect.x + (rect.w.saturating_sub(16)) / 2,
            rect.y + (rect.h.saturating_sub(16)) / 2,
            16,
            icon,
            RgbaColor::from_rgb(ic_rgb, theme.raw_alpha(ic_alpha)),
        );
    };

    draw_icon_btn(
        scene,
        5,
        layout.up_btn_rect,
        UiIconKind::UpLevelArrow,
        layout.can_go_up,
        false,
    );

    // 麵包屑膠囊列
    let mut ci = 0usize;
    while ci < layout.crumb_count {
        let c = layout.crumbs[ci];
        let hov = motion.hover_permille(c.slot);
        let jelly = motion.jelly_for(c.slot, c.rect, theme.vfx);
        let kind = if c.is_current {
            GlassSurfaceKind::CardSelected
        } else {
            GlassSurfaceKind::HeaderPill
        };
        draw_glass_surface(scene, c.rect, 8, kind, hov, jelly, theme);

        let mut tx = c.rect.x + 8;
        if let Some(ic) = c.icon {
            scene.icon(
                tx,
                c.rect.y + 5,
                15,
                ic,
                RgbaColor::from_rgb(LiberatePalette::SECONDARY, theme.raw_alpha(240)),
            );
            tx += 18;
        }
        scene.text_rgba(
            tx,
            c.rect.y + 5,
            1,
            c.label,
            RgbaColor::from_rgb(
                if c.is_current {
                    LiberatePalette::PURE_WHITE
                } else {
                    LiberatePalette::SURFACE_MIST
                },
                theme.body_alpha,
            ),
        );

        if ci + 1 < layout.crumb_count {
            scene.icon(
                c.rect.right() + 1,
                c.rect.y + 7,
                12,
                UiIconKind::ChevronRight,
                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, theme.raw_alpha(150)),
            );
        }
        ci += 1;
    }

    // 網格／清單分段切換軌道與阻尼彈簧滑塊
    draw_glass_surface(
        scene,
        layout.seg_track_rect,
        8,
        GlassSurfaceKind::SegmentedTrack,
        0,
        JellyParams::IDENTITY,
        theme,
    );
    let seg_x = (layout.seg_track_rect.x as i32 + motion.seg_pill_rel_x()).clamp(
        (layout.seg_track_rect.x + 2) as i32,
        (layout.seg_track_rect.x + 29) as i32,
    ) as u32;
    draw_glass_surface(
        scene,
        Rect::new(seg_x, layout.seg_track_rect.y + 2, 25, 22),
        6,
        GlassSurfaceKind::AccentPill,
        0,
        JellyParams::IDENTITY,
        theme,
    );
    scene.icon(
        layout.grid_btn_rect.x + 5,
        layout.grid_btn_rect.y + 3,
        15,
        UiIconKind::GridView,
        RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, theme.raw_alpha(240)),
    );
    scene.icon(
        layout.list_btn_rect.x + 5,
        layout.list_btn_rect.y + 3,
        15,
        UiIconKind::ListView,
        RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, theme.raw_alpha(240)),
    );

    // 新增資料夾、新增文件、垃圾桶純向量圖示按鈕（零指令字眼）
    draw_icon_btn(
        scene,
        12,
        layout.new_folder_btn_rect,
        UiIconKind::NewFolderPlus,
        true,
        false,
    );
    draw_icon_btn(
        scene,
        13,
        layout.new_doc_btn_rect,
        UiIconKind::NewDocPlus,
        true,
        false,
    );
    draw_icon_btn(
        scene,
        14,
        layout.trash_btn_rect,
        UiIconKind::TrashBin,
        layout.can_delete,
        true,
    );

    // 3. 主視圖（支援 Zorin 圓角大圖示網格與詳細清單，帶方向性非線性滑入淡入）
    let (pane_dy, pane_alpha) = motion.pane_transition_sample(theme.body_alpha);
    let pane_theme = GlassTheme::new(theme.vfx, pane_alpha);

    if layout.visible_items == 0 {
        let empty_msg = localized_empty_folder(model.locale);
        let ew = measure_text_width(empty_msg, 1);
        let ex = layout.canvas_rect.x + layout.canvas_rect.w.saturating_sub(ew) / 2;
        let ey = (layout.canvas_rect.y + layout.canvas_rect.h / 2).saturating_sub(8);
        scene.text_rgba(
            ex,
            (ey as i32 + pane_dy).max(0) as u32,
            1,
            empty_msg,
            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, pane_theme.raw_alpha(185)),
        );
    } else {
        let mut idx = 0usize;
        while idx < layout.visible_items {
            let entry_idx = layout.first_visible_idx + idx;
            if entry_idx >= model.entries.len() {
                break;
            }
            let base_r = layout.item_rects[idx];
            let r = Rect::new(
                base_r.x,
                (base_r.y as i32 + pane_dy).max(0) as u32,
                base_r.w,
                base_r.h,
            );
            let ent = model.entries[entry_idx];
            let slot = WidgetSlotId((16 + idx).min(255) as u8);
            let is_sel = model.selected_idx == Some(entry_idx);
            let hov = motion.hover_permille(slot);
            let jelly = motion.jelly_for(slot, base_r, pane_theme.vfx);
            let surf = if is_sel {
                GlassSurfaceKind::CardSelected
            } else {
                GlassSurfaceKind::Card
            };
            let (icon_kind, tint) = item_icon_and_tint(ent.kind);

            match model.view_mode {
                ExplorerViewMode::Grid => {
                    draw_glass_surface(scene, r, 11, surf, hov, jelly, pane_theme);
                    let badge_r = Rect::new(r.x + (r.w.saturating_sub(34)) / 2, r.y + 8, 34, 32);
                    scene.rounded_rect(
                        badge_r,
                        9,
                        RgbaColor::from_rgb(tint, pane_theme.alpha(if is_sel { 72 } else { 44 })),
                    );
                    scene.icon(
                        badge_r.x + 6,
                        badge_r.y + 5,
                        22,
                        icon_kind,
                        RgbaColor::from_rgb(tint, pane_theme.raw_alpha(248)),
                    );

                    let clipped = truncate_str_to_px(ent.name, r.w.saturating_sub(12), 1);
                    let tw = measure_text_width(clipped, 1);
                    let tx = r.x + r.w.saturating_sub(tw) / 2;
                    scene.text_rgba(
                        tx,
                        r.y + 47,
                        1,
                        clipped,
                        RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, pane_alpha),
                    );
                }
                ExplorerViewMode::List => {
                    draw_glass_surface(scene, r, 8, surf, hov, jelly, pane_theme);
                    scene.icon(
                        r.x + 10,
                        r.y + 5,
                        18,
                        icon_kind,
                        RgbaColor::from_rgb(tint, pane_theme.raw_alpha(245)),
                    );
                    let name_max = (r.w / 2).max(80);
                    let clipped = truncate_str_to_px(ent.name, name_max, 1);
                    scene.text_rgba(
                        r.x + 34,
                        r.y + 6,
                        1,
                        clipped,
                        RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, pane_alpha),
                    );
                    if r.w >= 240 {
                        let kind_lbl = truncate_str_to_px(
                            localized_kind_label(model.locale, ent.kind),
                            r.w.saturating_sub(name_max + 48),
                            1,
                        );
                        let kw = measure_text_width(kind_lbl, 1);
                        scene.text_rgba(
                            r.right().saturating_sub(kw + 12),
                            r.y + 6,
                            1,
                            kind_lbl,
                            RgbaColor::from_rgb(
                                LiberatePalette::SURFACE_MIST,
                                pane_theme.raw_alpha(190),
                            ),
                        );
                    }
                }
            }
            idx += 1;
        }
    }

    // 4. 底部流光狀態與即時檔案預覽抽屜（由 drawer_spring 阻尼彈簧平滑驅動升降）
    if layout.drawer_rect.w >= 80 && layout.drawer_rect.h >= 24 {
        draw_glass_surface(
            scene,
            layout.drawer_rect,
            9,
            GlassSurfaceKind::InspectorDrawer,
            0,
            JellyParams::IDENTITY,
            theme,
        );

        let hover_hint = motion
            .hovered_slot()
            .and_then(|s| localized_slot_hint(model.locale, s));

        if let Some(hint) = hover_hint {
            let clipped = truncate_str_to_px(hint, layout.drawer_rect.w.saturating_sub(20), 1);
            scene.text_rgba(
                layout.drawer_rect.x + 12,
                layout.drawer_rect.y + 6,
                1,
                clipped,
                RgbaColor::from_rgb(LiberatePalette::SECONDARY, theme.body_alpha),
            );
        } else if let Some(sel) = model.selected_idx.filter(|&s| s < model.entries.len()) {
            let ent = model.entries[sel];
            let (ic, tint) = item_icon_and_tint(ent.kind);
            scene.icon(
                layout.drawer_rect.x + 10,
                layout.drawer_rect.y + 6,
                16,
                ic,
                RgbaColor::from_rgb(tint, theme.raw_alpha(245)),
            );
            let title_clip =
                truncate_str_to_px(ent.name, (layout.drawer_rect.w / 2).saturating_sub(24), 1);
            scene.text_rgba(
                layout.drawer_rect.x + 32,
                layout.drawer_rect.y + 6,
                1,
                title_clip,
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, theme.body_alpha),
            );
            let kind_txt = truncate_str_to_px(
                localized_kind_label(model.locale, ent.kind),
                (layout.drawer_rect.w / 2).saturating_sub(16),
                1,
            );
            let kw = measure_text_width(kind_txt, 1);
            if layout.drawer_rect.w > kw + 140 {
                scene.text_rgba(
                    layout.drawer_rect.right().saturating_sub(kw + 12),
                    layout.drawer_rect.y + 6,
                    1,
                    kind_txt,
                    RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, theme.raw_alpha(190)),
                );
            }

            if ent.kind != ExplorerItemKind::Directory && layout.drawer_rect.h >= 48 {
                for (li, line) in model.preview_text.lines().take(2).enumerate() {
                    let py = layout.drawer_rect.y + 26 + (li as u32) * 17;
                    if py + 14 <= layout.drawer_rect.bottom() {
                        let pclip =
                            truncate_str_to_px(line, layout.drawer_rect.w.saturating_sub(24), 1);
                        scene.text_rgba(
                            layout.drawer_rect.x + 12,
                            py,
                            1,
                            pclip,
                            RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, theme.body_alpha),
                        );
                    }
                }
            }
        } else {
            let place_lbl = localized_place_name(model.locale, layout.active_place_idx);
            let clipped = truncate_str_to_px(place_lbl, layout.drawer_rect.w.saturating_sub(24), 1);
            scene.text_rgba(
                layout.drawer_rect.x + 12,
                layout.drawer_rect.y + 6,
                1,
                clipped,
                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, theme.raw_alpha(200)),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_entries<'a>() -> [ExplorerEntryView<'a>; 3] {
        [
            ExplorerEntryView {
                name: "projects",
                kind: ExplorerItemKind::Directory,
                size_bytes: 0,
            },
            ExplorerEntryView {
                name: "files.lba",
                kind: ExplorerItemKind::LbaApp,
                size_bytes: 128,
            },
            ExplorerEntryView {
                name: "README.txt",
                kind: ExplorerItemKind::Document,
                size_bytes: 64,
            },
        ]
    }

    #[test]
    fn verify_ui_kit_morphing_pill_spring_and_pane_transition() {
        let vfx = VisualEffectsConfig::core_solo_full();
        let mut motion = UiMotionBank::new();
        motion.set_nav_pill_target(8, true);
        assert_eq!(motion.nav_pill_rel_y(), 8);

        // 切換至第 4 個側邊欄項目：阻尼彈簧必須呈現平滑非線性推進而非瞬間跳躍
        motion.set_nav_pill_target(8 + 3 * 32, true);
        motion.trigger_pane_transition(1, vfx);
        let (dy0, a0) = motion.pane_transition_sample(255);
        assert!(dy0 > 0 && a0 < 255);

        motion.step_ms(16, vfx);
        let mid_y = motion.nav_pill_rel_y();
        assert!(mid_y > 8 && mid_y < 104);

        for _ in 0..40 {
            motion.step_ms(16, vfx);
        }
        assert_eq!(motion.nav_pill_rel_y(), 104);
        assert_eq!(motion.pane_transition_sample(255), (0, 255));
    }

    #[test]
    fn verify_ui_kit_single_source_hit_testing_all_zorin_controls() {
        let entries = sample_entries();
        let win = Rect::new(80, 60, 580, 420);
        let model = ExplorerModel {
            locale: LocaleId::ZhHk,
            cwd: "/home/work",
            entries: &entries,
            selected_idx: Some(2),
            preview_text: "Liberate LBFSv1 content",
            view_mode: ExplorerViewMode::Grid,
            scroll_offset: 0,
        };
        let mut motion = UiMotionBank::new();
        let vfx = VisualEffectsConfig::core_solo_full();
        sync_explorer_motion(win, &model, &mut motion, 0, 0, false, vfx);
        let layout = build_explorer_layout(win, &model, motion.drawer_height_px());

        // 1. 側邊欄位置按鈕命中
        let p1 = layout.place_rects[1];
        assert_eq!(
            hit_test_explorer(win, &model, &motion, p1.x as i32 + 10, p1.y as i32 + 10),
            Some(ExplorerAction::NavigatePlace(1))
        );

        // 2. 上一層圖示按鈕與麵包屑膠囊命中
        assert_eq!(
            hit_test_explorer(
                win,
                &model,
                &motion,
                layout.up_btn_rect.x as i32 + 10,
                layout.up_btn_rect.y as i32 + 10
            ),
            Some(ExplorerAction::NavigateUp)
        );
        assert!(layout.crumb_count >= 2);
        let c0 = layout.crumbs[0];
        assert_eq!(
            hit_test_explorer(win, &model, &motion, c0.rect.x as i32 + 10, c0.rect.y as i32 + 10),
            Some(ExplorerAction::NavigateBreadcrumb(c0.target_end_byte))
        );
        assert_eq!(resolve_breadcrumb_slice(model.cwd, c0.target_end_byte), "/home");

        // 3. 網格／清單切換、新增資料夾、新增文件、刪除命中
        assert_eq!(
            hit_test_explorer(
                win,
                &model,
                &motion,
                layout.list_btn_rect.x as i32 + 6,
                layout.list_btn_rect.y as i32 + 6
            ),
            Some(ExplorerAction::SetViewMode(ExplorerViewMode::List))
        );
        assert_eq!(
            hit_test_explorer(
                win,
                &model,
                &motion,
                layout.new_folder_btn_rect.x as i32 + 8,
                layout.new_folder_btn_rect.y as i32 + 8
            ),
            Some(ExplorerAction::CreateFolder)
        );
        assert_eq!(
            hit_test_explorer(
                win,
                &model,
                &motion,
                layout.new_doc_btn_rect.x as i32 + 8,
                layout.new_doc_btn_rect.y as i32 + 8
            ),
            Some(ExplorerAction::CreateDocument)
        );
        assert_eq!(
            hit_test_explorer(
                win,
                &model,
                &motion,
                layout.trash_btn_rect.x as i32 + 8,
                layout.trash_btn_rect.y as i32 + 8
            ),
            Some(ExplorerAction::DeleteSelected)
        );

        // 4. 網格卡片命中與渲染完整性
        let card0 = layout.item_rects[0];
        assert_eq!(
            hit_test_explorer(win, &model, &motion, card0.x as i32 + 20, card0.y as i32 + 20),
            Some(ExplorerAction::ClickEntry(0))
        );

        let mut scene = SceneBuilder::new(LiberatePalette::DEEP_CANVAS);
        render_explorer(&mut scene, win, &model, &motion, GlassTheme::new(vfx, 255));
        assert!(scene.command_count() > 25);
    }

    #[test]
    fn verify_ui_kit_hover_jelly_press_squash_and_drawer_spring() {
        let entries = sample_entries();
        let win = Rect::new(50, 50, 560, 400);
        let vfx = VisualEffectsConfig::core_solo_full();
        let model = ExplorerModel {
            locale: LocaleId::EnUs,
            cwd: "/home",
            entries: &entries,
            selected_idx: Some(2),
            preview_text: "Hello Liquid Glass",
            view_mode: ExplorerViewMode::List,
            scroll_offset: 0,
        };
        let mut motion = UiMotionBank::new();
        let layout = build_explorer_layout(win, &model, 30);
        let row0 = layout.item_rects[0];
        let cx = row0.x as i32 + 30;
        let cy = row0.y as i32 + 12;

        // 懸停放大 + 磁吸果凍
        sync_explorer_motion(win, &model, &mut motion, cx, cy, false, vfx);
        for _ in 0..8 {
            motion.step_ms(16, vfx);
        }
        let hover_j = motion.jelly_for(WidgetSlotId(16), row0, vfx);
        assert!(hover_j.scale_permille > 1000);

        // 按下微縮觸感回彈
        sync_explorer_motion(win, &model, &mut motion, cx, cy, true, vfx);
        let press_j = motion.jelly_for(WidgetSlotId(16), row0, vfx);
        assert!(press_j.scale_permille < 1000);

        // 選取文件時抽屜彈簧平滑升至 68px
        for _ in 0..30 {
            motion.step_ms(16, vfx);
        }
        assert_eq!(motion.drawer_height_px(), 68);
    }

    #[test]
    fn verify_step27a1_ui_kit_dynamic_explorer_and_deep_breadcrumbs() {
        let deep_cwd = "/Users/kenny/Documents/p1/p2/p3/p4/p5/p6/p7/deep-leaf";
        let entries: Vec<ExplorerEntryView<'_>> = (0..64)
            .map(|_| ExplorerEntryView {
                name: "item.txt",
                kind: ExplorerItemKind::Document,
                size_bytes: 128,
            })
            .collect();
        let model = ExplorerModel {
            locale: LocaleId::EnUs,
            cwd: deep_cwd,
            entries: &entries,
            selected_idx: None,
            preview_text: "",
            view_mode: ExplorerViewMode::Grid,
            scroll_offset: 0,
        };
        let big_win = Rect::new(0, 0, 1280, 960);
        let layout = build_explorer_layout(big_win, &model, 30);
        assert!(layout.visible_items >= 50, "must render >24 items dynamically");
        assert!(layout.crumb_count >= 2);
        assert_eq!(layout.crumbs[layout.crumb_count - 1].label, "deep-leaf");
        let last_r = layout.item_rects[layout.visible_items - 1];
        let hit = layout.hits.hit_test((last_r.x + 8) as i32, (last_r.y + 8) as i32);
        assert_eq!(
            hit.map(|h| h.action),
            Some(ExplorerAction::ClickEntry(layout.visible_items - 1))
        );
    }

    #[test]
    fn verify_explorer_scroll_offset_grid_and_list() {
        let entries: Vec<ExplorerEntryView<'_>> = (0..30)
            .map(|i| ExplorerEntryView {
                name: if i < 10 { "item_a.txt" } else { "item_b.txt" },
                kind: ExplorerItemKind::Document,
                size_bytes: i as u32,
            })
            .collect();
        let win = Rect::new(20, 20, 420, 240);

        let grid_model = ExplorerModel {
            locale: LocaleId::EnUs,
            cwd: "/home",
            entries: &entries,
            selected_idx: None,
            preview_text: "",
            view_mode: ExplorerViewMode::Grid,
            scroll_offset: 2,
        };
        let gl = build_explorer_layout(win, &grid_model, 30);
        assert!(gl.max_scroll_rows > 0);
        assert!(gl.first_visible_idx > 0);
        let first_r = gl.item_rects[0];
        let hit = gl
            .hits
            .hit_test((first_r.x + 8) as i32, (first_r.y + 8) as i32)
            .expect("hit offset grid item");
        assert_eq!(hit.action, ExplorerAction::ClickEntry(gl.first_visible_idx));

        let list_model = ExplorerModel {
            scroll_offset: 999,
            view_mode: ExplorerViewMode::List,
            ..grid_model
        };
        let ll = build_explorer_layout(win, &list_model, 30);
        assert_eq!(ll.first_visible_idx, ll.max_scroll_rows);
        assert!(ll.visible_items > 0);
    }

    #[test]
    fn verify_x3d2_explorer_volumes_place_and_eject_hit() {
        let entries = [ExplorerEntryView {
            name: "AUTOEXEC.BAT",
            kind: ExplorerItemKind::Document,
            size_bytes: 64,
        }];
        let model = ExplorerModel {
            locale: LocaleId::ZhHk,
            cwd: "/Volumes/FloppyA",
            entries: &entries,
            selected_idx: None,
            preview_text: "",
            view_mode: ExplorerViewMode::Grid,
            scroll_offset: 0,
        };
        let win = Rect::new(40, 40, 620, 420);
        let motion = UiMotionBank::new();
        assert_eq!(place_path_for(5), "/Volumes");
        let layout = build_explorer_layout(win, &model, 30);
        assert_eq!(layout.active_place_idx, 5);
        assert!(!layout.eject_btn_rect.is_empty());
        let hit = hit_test_explorer(
            win,
            &model,
            &motion,
            (layout.eject_btn_rect.x + 12) as i32,
            (layout.eject_btn_rect.y + 10) as i32,
        );
        assert_eq!(hit, Some(ExplorerAction::EjectCurrentVolume));
    }
}
