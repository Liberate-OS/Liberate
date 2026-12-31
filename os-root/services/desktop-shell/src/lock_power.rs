// services/desktop-shell/src/lock_power.rs
// 階段 X4-A：Windows 8 風格鎖定畫面（左下特大時鐘日期 + Liberate 即時小工具列 + 上滑幕簾）
use abi::branding::{LiberatePalette, RgbColor, RgbaColor};
use abi::ipc_proto::{ShellLayoutPolicy, TouchPhase};
use services_compositor::{
    line_height_for_scale, measure_text_width, Rect, SceneBuilder, UiIconKind,
};
use services_i18n::LocaleId;

use crate::theme::{PersonalizationTheme, ThemeMode};

pub const KEY_POWER_EVDEV: u16 = 116;
pub const KEY_SPACE_EVDEV: u16 = 57;
pub const KEY_ENTER_EVDEV: u16 = 28;
pub const KEY_UP_EVDEV: u16 = 103;
pub const KEY_ESC_EVDEV: u16 = 1;
pub const POWER_LONG_PRESS_MS: u32 = 900;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LockCurtainStage {
    Unlocked = 0,
    SlideCurtain = 1,
    Credentials = 2,
}

/// 供鎖定畫面渲染使用的唯讀即時小工具快照（零每幀堆配置、全部借用自 Shell 狀態）
pub struct LockScreenRenderCtx<'a> {
    pub loc: LocaleId,
    pub theme: &'a PersonalizationTheme,
    pub clock_str: &'a str,
    pub has_touch: bool,
    pub show_clock: bool,
    pub show_widgets: bool,
    pub arch_name: &'a str,
    pub firmware_name: &'a str,
    pub backend_label: &'a str,
    pub iommu_mode: &'a str,
    pub ime_name: &'a str,
    pub wifi_enabled: bool,
    pub ppp_connected: bool,
    pub ppp_line: &'a str,
    pub irda_peer_found: bool,
    pub irda_line: &'a str,
    pub removable_mounted_count: u8,
    pub removable_primary_title: &'a str,
    pub sound_muted: bool,
    pub dnd_enabled: bool,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LockPowerState {
    pub slide_curtain_enabled: bool,
    pub stage: LockCurtainStage,
    pub drag_active: bool,
    pub drag_start_y: i32,
    pub drag_offset_px: i32,
    pub power_key_held: bool,
    pub power_hold_ms: u32,
    pub power_curtain_open: bool,
    pub power_drag_active: bool,
    pub power_drag_start_y: i32,
    pub power_drag_offset_px: i32,
    pub shutdown_triggered: bool,
}

impl Default for LockPowerState {
    fn default() -> Self {
        Self {
            slide_curtain_enabled: true,
            stage: LockCurtainStage::Unlocked,
            drag_active: false,
            drag_start_y: 0,
            drag_offset_px: 0,
            power_key_held: false,
            power_hold_ms: 0,
            power_curtain_open: false,
            power_drag_active: false,
            power_drag_start_y: 0,
            power_drag_offset_px: 0,
            shutdown_triggered: false,
        }
    }
}

/// 將完整時鐘字串（例如 `"12月30日 週三 下午 11:21"`）切分為 `(時間, 日期與時段)`
pub fn split_lock_clock_parts(clock_str: &str) -> (&str, &str) {
    let bytes = clock_str.as_bytes();
    let mut i = bytes.len();
    while i > 0 {
        while i > 0 && bytes[i - 1] == b' ' {
            i -= 1;
        }
        let end = i;
        while i > 0 && bytes[i - 1] != b' ' {
            i -= 1;
        }
        let start = i;
        if end > start && bytes[start..end].contains(&b':') {
            let time_part = &clock_str[start..end];
            let date_part = clock_str[..start].trim();
            return (time_part, date_part);
        }
    }
    (clock_str, "")
}

fn clip_to_px(s: &str, max_w: u32, scale: u8) -> &str {
    if measure_text_width(s, scale) <= max_w {
        return s;
    }
    let mut end = s.len();
    while end > 0 {
        end -= 1;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        if measure_text_width(&s[..end], scale) <= max_w {
            return &s[..end];
        }
    }
    ""
}

fn lock_widget_titles(loc: LocaleId) -> [&'static str; 4] {
    match loc {
        LocaleId::ZhHk => ["系統核心", "安全與輸入", "網絡與連線", "可移除媒體"],
        LocaleId::ZhCn => ["系统核心", "安全与输入", "网络与连接", "可移动媒体"],
        LocaleId::JaJp => ["システム", "セキュリティ", "ネットワーク", "メディア"],
        LocaleId::KoKr => ["시스템", "보안 및 입력", "네트워크", "이동식 미디어"],
        LocaleId::EnUs => ["System Core", "Security & IME", "Network & Links", "Removable Media"],
    }
}

fn lock_removable_empty_str(loc: LocaleId) -> &'static str {
    match loc {
        LocaleId::ZhHk => "未插入可移除媒體",
        LocaleId::ZhCn => "未插入可移动媒体",
        LocaleId::JaJp => "メディア未挿入",
        LocaleId::KoKr => "연결된 미디어 없음",
        LocaleId::EnUs => "No removable media",
    }
}

fn lock_net_fallback_str(loc: LocaleId, wifi_on: bool) -> &'static str {
    match (loc, wifi_on) {
        (LocaleId::ZhHk, true) => "Wi-Fi 就緒 · 紅外線待命",
        (LocaleId::ZhHk, false) => "離線模式 · 撥號待命",
        (LocaleId::ZhCn, true) => "Wi-Fi 就绪 · 红外待命",
        (LocaleId::ZhCn, false) => "离线模式 · 拨号待命",
        (LocaleId::JaJp, true) => "Wi-Fi 準備完了 · IrDA 待機",
        (LocaleId::JaJp, false) => "オフライン · ダイヤル待機",
        (LocaleId::KoKr, true) => "Wi-Fi 준비됨 · IrDA 대기",
        (LocaleId::KoKr, false) => "오프라인 · 전화접속 대기",
        (LocaleId::EnUs, true) => "Wi-Fi Ready · IrDA Listening",
        (LocaleId::EnUs, false) => "Offline · Dial-up Standby",
    }
}

fn lock_dnd_label(loc: LocaleId) -> &'static str {
    match loc {
        LocaleId::ZhHk => "勿擾",
        LocaleId::ZhCn => "勿扰",
        LocaleId::JaJp => "集中",
        LocaleId::KoKr => "방해금지",
        LocaleId::EnUs => "Focus",
    }
}

impl LockPowerState {
    #[inline]
    pub const fn is_tablet_policy(policy: ShellLayoutPolicy) -> bool {
        matches!(
            policy,
            ShellLayoutPolicy::TiledSplit | ShellLayoutPolicy::FullscreenStack
        )
    }

    #[inline]
    pub fn slide_unlock_threshold(screen_h: u32) -> i32 {
        ((screen_h as i32) / 4).max(80)
    }

    #[inline]
    pub fn power_shutdown_threshold(screen_h: u32) -> i32 {
        ((screen_h as i32) / 4).max(90)
    }

    pub fn on_lock_activated(&mut self) {
        self.drag_active = false;
        self.drag_offset_px = 0;
        self.stage = if self.slide_curtain_enabled {
            LockCurtainStage::SlideCurtain
        } else {
            LockCurtainStage::Credentials
        };
    }

    pub fn on_login_completed(&mut self) {
        self.stage = LockCurtainStage::Unlocked;
        self.drag_active = false;
        self.drag_offset_px = 0;
    }

    #[inline]
    pub const fn is_slide_curtain_active(&self) -> bool {
        matches!(self.stage, LockCurtainStage::SlideCurtain)
    }

    pub fn dismiss_slide_curtain(&mut self) {
        self.stage = LockCurtainStage::Credentials;
        self.drag_active = false;
        self.drag_offset_px = 0;
    }

    pub fn advance_power_hold(&mut self, dt_ms: u32, policy: ShellLayoutPolicy) -> bool {
        if !Self::is_tablet_policy(policy) || !self.power_key_held || self.power_curtain_open {
            return false;
        }
        self.power_hold_ms = self.power_hold_ms.saturating_add(dt_ms);
        if self.power_hold_ms >= POWER_LONG_PRESS_MS {
            self.power_curtain_open = true;
            self.power_drag_active = false;
            self.power_drag_offset_px = 0;
            self.shutdown_triggered = false;
            return true;
        }
        false
    }

    pub fn handle_power_key(&mut self, keycode: u16, pressed: bool, policy: ShellLayoutPolicy) -> bool {
        if keycode != KEY_POWER_EVDEV {
            return false;
        }
        if pressed {
            self.power_key_held = true;
            self.power_hold_ms = 0;
            if !Self::is_tablet_policy(policy) {
                self.power_curtain_open = true;
                self.power_drag_active = false;
                self.power_drag_offset_px = 0;
                self.shutdown_triggered = false;
            }
        } else {
            self.power_key_held = false;
            self.power_hold_ms = 0;
        }
        true
    }

    pub fn handle_slide_pointer_down(&mut self, _x: i32, y: i32) {
        if !self.is_slide_curtain_active() {
            return;
        }
        self.drag_active = true;
        self.drag_start_y = y;
        self.drag_offset_px = 0;
    }

    pub fn handle_slide_pointer_move(&mut self, y: i32, screen_h: u32) {
        if !self.is_slide_curtain_active() || !self.drag_active {
            return;
        }
        let delta = self.drag_start_y - y;
        let max_up = (screen_h as i32).max(160);
        self.drag_offset_px = delta.clamp(0, max_up);
    }

    pub fn handle_slide_pointer_up(&mut self, screen_h: u32) -> bool {
        if !self.is_slide_curtain_active() || !self.drag_active {
            return false;
        }
        self.drag_active = false;
        if self.drag_offset_px >= Self::slide_unlock_threshold(screen_h) {
            self.dismiss_slide_curtain();
            return true;
        }
        self.drag_offset_px = 0;
        false
    }

    pub fn handle_slide_touch(&mut self, phase: TouchPhase, y: i32, screen_h: u32) -> bool {
        match phase {
            TouchPhase::Began => {
                self.handle_slide_pointer_down(0, y);
                false
            }
            TouchPhase::Moved => {
                self.handle_slide_pointer_move(y, screen_h);
                false
            }
            TouchPhase::Ended => {
                self.handle_slide_pointer_move(y, screen_h);
                self.handle_slide_pointer_up(screen_h)
            }
            TouchPhase::Cancelled => {
                self.drag_active = false;
                self.drag_offset_px = 0;
                false
            }
        }
    }

    pub fn handle_slide_key(&mut self, keycode: u16, pressed: bool) -> bool {
        if !self.is_slide_curtain_active() || !pressed {
            return false;
        }
        if keycode == KEY_SPACE_EVDEV || keycode == KEY_ENTER_EVDEV || keycode == KEY_UP_EVDEV {
            self.dismiss_slide_curtain();
            return true;
        }
        false
    }

    pub fn power_curtain_rect(&self, bounds: Rect) -> Rect {
        if !self.power_curtain_open || bounds.is_empty() {
            return Rect::EMPTY;
        }
        let base_h = (bounds.h / 2).max(160).min(bounds.h);
        let cur_h = (base_h as i32 + self.power_drag_offset_px)
            .clamp(120.min(bounds.h as i32), bounds.h as i32) as u32;
        Rect::new(bounds.x, bounds.y, bounds.w, cur_h)
    }

    pub fn handle_power_curtain_pointer_down(&mut self, y: i32, bounds: Rect) -> bool {
        if !self.power_curtain_open {
            return false;
        }
        let shade = self.power_curtain_rect(bounds);
        if !shade.is_empty() && y > shade.bottom() as i32 {
            self.dismiss_power_curtain();
            return true;
        }
        self.power_drag_active = true;
        self.power_drag_start_y = y;
        self.power_drag_offset_px = 0;
        false
    }

    pub fn handle_power_curtain_pointer_move(&mut self, y: i32, screen_h: u32) {
        if !self.power_curtain_open || !self.power_drag_active {
            return;
        }
        let delta = y - self.power_drag_start_y;
        let max_down = ((screen_h as i32) * 3 / 4).max(160);
        self.power_drag_offset_px = delta.clamp(0, max_down);
    }

    pub fn handle_power_curtain_pointer_up(&mut self, screen_h: u32) -> bool {
        if !self.power_curtain_open || !self.power_drag_active {
            return false;
        }
        self.power_drag_active = false;
        if self.power_drag_offset_px >= Self::power_shutdown_threshold(screen_h) {
            self.power_curtain_open = false;
            self.power_drag_offset_px = 0;
            self.shutdown_triggered = true;
            return true;
        }
        self.power_drag_offset_px = 0;
        false
    }

    pub fn handle_power_curtain_touch(&mut self, phase: TouchPhase, y: i32, bounds: Rect) -> bool {
        match phase {
            TouchPhase::Began => {
                self.handle_power_curtain_pointer_down(y, bounds);
                false
            }
            TouchPhase::Moved => {
                self.handle_power_curtain_pointer_move(y, bounds.h);
                false
            }
            TouchPhase::Ended => {
                self.handle_power_curtain_pointer_move(y, bounds.h);
                self.handle_power_curtain_pointer_up(bounds.h)
            }
            TouchPhase::Cancelled => {
                self.power_drag_active = false;
                self.power_drag_offset_px = 0;
                false
            }
        }
    }

    pub fn dismiss_power_curtain(&mut self) {
        self.power_curtain_open = false;
        self.power_drag_active = false;
        self.power_drag_offset_px = 0;
    }

    fn draw_lock_wallpaper<'a>(
        scene: &mut SceneBuilder<'a>,
        theme: &PersonalizationTheme,
        curtain: Rect,
    ) {
        let accent = theme.accent.primary_color();
        let secondary = theme.accent.secondary_color();
        let wp = theme.lock_wallpaper_path.as_str();

        if wp.contains("aurora") || wp.contains("horizon") {
            scene.aurora_backdrop(curtain, if theme.mode == ThemeMode::Light { 12 } else { 42 });
            // 疊加微妙的強調色天際光帶，拉開 Windows 8 景深層次
            let band_h = (curtain.h / 3).max(48);
            scene.alpha_rect(
                Rect::new(curtain.x, curtain.y, curtain.w, band_h),
                RgbaColor::from_rgb(
                    if theme.mode == ThemeMode::Light { secondary } else { accent },
                    if theme.mode == ThemeMode::Light { 38 } else { 44 },
                ),
            );
        } else {
            let (top_col, bot_col) = if wp.contains("alpine") || theme.mode == ThemeMode::Light {
                (
                    RgbColor::rgb(0x2B, 0x45, 0x70).lerp(accent, 42),
                    RgbColor::rgb(0x0E, 0x17, 0x2A).lerp(secondary, 22),
                )
            } else if wp.contains("slate") {
                (
                    RgbColor::rgb(0x1E, 0x29, 0x3B).lerp(accent, 28),
                    RgbColor::rgb(0x09, 0x0E, 0x1A),
                )
            } else {
                (
                    LiberatePalette::PRIMARY.lerp(accent, 76),
                    LiberatePalette::DEEP_CANVAS.lerp(secondary, 16),
                )
            };
            scene.vertical_gradient(curtain, top_col, bot_col);
        }

        // Windows 8 風格斜向幾何光影切面 + 底部深色漸變護眼層（確保純白特大時鐘與小工具高對比）
        if curtain.h >= 240 {
            let deco_w = (curtain.w * 2 / 5).max(160);
            scene.rounded_rect(
                Rect::new(
                    curtain.right().saturating_sub(deco_w),
                    curtain.y + 28,
                    deco_w.saturating_sub(24),
                    (curtain.h / 3).max(60),
                ),
                28,
                RgbaColor::from_rgb(secondary, 18),
            );
            let scrim_h = (curtain.h * 56 / 100).min(curtain.h);
            let scrim_y = curtain.bottom().saturating_sub(scrim_h);
            scene.alpha_rect(
                Rect::new(curtain.x, scrim_y, curtain.w, scrim_h),
                RgbaColor::rgba(0x08, 0x07, 0x16, 92),
            );
            let lower_h = (curtain.h * 34 / 100).min(curtain.h);
            scene.alpha_rect(
                Rect::new(curtain.x, curtain.bottom().saturating_sub(lower_h), curtain.w, lower_h),
                RgbaColor::rgba(0x07, 0x06, 0x14, 118),
            );
        }
    }

    pub fn render_slide_curtain<'a>(
        &'a self,
        scene: &mut SceneBuilder<'a>,
        ctx: &LockScreenRenderCtx<'a>,
        rect: Rect,
    ) {
        if !self.is_slide_curtain_active() || rect.is_empty() {
            return;
        }
        let visible_h = (rect.h as i32 - self.drag_offset_px).max(0) as u32;
        if visible_h == 0 {
            return;
        }
        let curtain = Rect::new(rect.x, rect.y, rect.w, visible_h);
        let accent = ctx.theme.accent.primary_color();
        let secondary = ctx.theme.accent.secondary_color();
        let saved_clip = scene.intersect_clip_rect(curtain);

        Self::draw_lock_wallpaper(scene, ctx.theme, curtain);

        // 幕簾底緣發光線
        scene.alpha_rect(
            Rect::new(curtain.x, curtain.bottom().saturating_sub(2), curtain.w, 2),
            RgbaColor::from_rgb(secondary, 220),
        );

        let shift_y = |unshifted_y: u32| -> Option<u32> {
            let sy = (unshifted_y as i32) - self.drag_offset_px;
            if sy + 120 < rect.y as i32 || sy >= curtain.bottom() as i32 {
                None
            } else {
                Some(sy.max(rect.y as i32) as u32)
            }
        };

        let margin_x = if rect.w >= 900 { 56u32 } else { 28u32 };

        // 1) 右上角極簡狀態膠囊（Wi-Fi / 聲音 / 專注模式）
        if let Some(top_y) = shift_y(rect.y + 22) {
            if top_y + 30 < curtain.bottom() {
                let dnd_w = if ctx.dnd_enabled {
                    measure_text_width(lock_dnd_label(ctx.loc), 1) + 14
                } else {
                    0
                };
                let pill_w = 88u32.saturating_add(dnd_w);
                let pill = Rect::new(
                    rect.right().saturating_sub(margin_x + pill_w),
                    top_y,
                    pill_w,
                    30,
                );
                scene.rounded_rect(pill, 15, RgbaColor::rgba(0x10, 0x0E, 0x24, 150));
                scene.rounded_border(pill, 15, 1, RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 64));
                let mut ix = pill.x + 12;
                scene.icon(
                    ix,
                    pill.y + 7,
                    16,
                    UiIconKind::WifiSignal,
                    RgbaColor::from_rgb(
                        if ctx.wifi_enabled || ctx.ppp_connected {
                            LiberatePalette::PURE_WHITE
                        } else {
                            LiberatePalette::SURFACE_MIST
                        },
                        if ctx.wifi_enabled || ctx.ppp_connected { 240 } else { 120 },
                    ),
                );
                ix += 24;
                scene.icon(
                    ix,
                    pill.y + 7,
                    16,
                    UiIconKind::VolumeWave,
                    RgbaColor::from_rgb(
                        if ctx.sound_muted {
                            LiberatePalette::SURFACE_MIST
                        } else {
                            LiberatePalette::PURE_WHITE
                        },
                        if ctx.sound_muted { 110 } else { 235 },
                    ),
                );
                ix += 24;
                scene.icon(
                    ix,
                    pill.y + 7,
                    16,
                    UiIconKind::ShieldLock,
                    RgbaColor::from_rgb(secondary, 235),
                );
                if ctx.dnd_enabled {
                    let lbl = lock_dnd_label(ctx.loc);
                    scene.text_rgba(
                        ix + 22,
                        pill.y + 7,
                        1,
                        lbl,
                        RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, 230),
                    );
                }
            }
        }

        // 2) Windows 8 經典左下角特大時鐘與日期（字級分層 + 柔和文字陰影）
        let (time_str, date_str) = split_lock_clock_parts(ctx.clock_str);
        let time_scale: u8 = if rect.w >= 860 && rect.h >= 540 { 5 } else { 4 };
        let date_scale: u8 = if rect.w >= 720 { 3 } else { 2 };
        let time_h = line_height_for_scale(time_scale);
        let date_h = line_height_for_scale(date_scale);

        let show_widget_bar = ctx.show_widgets && rect.h >= 420 && rect.w >= 540;
        let widget_block_h: u32 = if show_widget_bar { 102 } else { 0 };
        let bottom_pad: u32 = 46;

        let widgets_top_unshifted = rect.bottom().saturating_sub(bottom_pad + widget_block_h);
        let date_y_unshifted = widgets_top_unshifted.saturating_sub(date_h + if show_widget_bar { 22 } else { 16 });
        let time_y_unshifted = date_y_unshifted.saturating_sub(time_h + 6);

        if ctx.show_clock {
            if let Some(ty) = shift_y(time_y_unshifted) {
                if ty + time_h <= curtain.bottom().saturating_add(16) {
                    scene.text_rgba(
                        margin_x + 2,
                        ty + 3,
                        time_scale,
                        time_str,
                        RgbaColor::rgba(0x04, 0x03, 0x0C, 150),
                    );
                    scene.text_rgba(
                        margin_x,
                        ty,
                        time_scale,
                        time_str,
                        RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 252),
                    );
                }
            }

            if !date_str.is_empty() {
                if let Some(dy) = shift_y(date_y_unshifted) {
                    if dy + date_h <= curtain.bottom().saturating_add(8) {
                        scene.text_rgba(
                            margin_x + 2,
                            dy + 2,
                            date_scale,
                            date_str,
                            RgbaColor::rgba(0x04, 0x03, 0x0C, 140),
                        );
                        scene.text_rgba(
                            margin_x + 2,
                            dy,
                            date_scale,
                            date_str,
                            RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, 240),
                        );
                    }
                }
            }
        }

        // 3) 以 Liberate 即時小工具列取代 Windows 8 原有 App 狀態圖示列
        if show_widget_bar {
            if let Some(wy) = shift_y(widgets_top_unshifted) {
                if wy + 52 < curtain.bottom() {
                    let titles = lock_widget_titles(ctx.loc);
                    let avail_w = rect.w.saturating_sub(margin_x * 2);
                    let cols: usize = if avail_w >= 820 { 4 } else if avail_w >= 580 { 3 } else { 2 };
                    let gap: u32 = 12;
                    let card_w = (avail_w.saturating_sub(gap * ((cols as u32).saturating_sub(1)))) / (cols as u32);
                    let card_h: u32 = 86;

                    let net_sub = if ctx.ppp_connected {
                        ctx.ppp_line
                    } else if ctx.irda_peer_found {
                        ctx.irda_line
                    } else {
                        lock_net_fallback_str(ctx.loc, ctx.wifi_enabled)
                    };
                    let rem_sub = if ctx.removable_mounted_count > 0 && !ctx.removable_primary_title.is_empty() {
                        ctx.removable_primary_title
                    } else {
                        lock_removable_empty_str(ctx.loc)
                    };

                    let specs: [(UiIconKind, RgbColor, &str, &str, &str); 4] = [
                        (UiIconKind::HardDrive, accent, titles[0], ctx.arch_name, ctx.firmware_name),
                        (UiIconKind::ShieldLock, LiberatePalette::STATUS_FOREST, titles[1], ctx.iommu_mode, ctx.ime_name),
                        (UiIconKind::WifiSignal, secondary, titles[2], net_sub, ctx.backend_label),
                        (UiIconKind::FolderGlyph, LiberatePalette::ACCENT_VIOLET, titles[3], rem_sub, "/Volumes"),
                    ];

                    for i in 0..cols {
                        let (icon, stripe, title, line1, line2) = specs[i];
                        let card = Rect::new(
                            margin_x + (i as u32) * (card_w + gap),
                            wy,
                            card_w,
                            card_h,
                        );
                        // 輕薄毛玻璃磁貼（Windows 8 Metro 靈感 × Amethyst Glass）
                        scene.rounded_rect(card, 10, RgbaColor::rgba(0x16, 0x13, 0x30, 178));
                        scene.rounded_border(
                            card,
                            10,
                            1,
                            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 82),
                        );
                        // 左側強調色細條
                        scene.rounded_rect(
                            Rect::new(card.x + 2, card.y + 10, 3, card.h.saturating_sub(20)),
                            2,
                            RgbaColor::from_rgb(stripe, 230),
                        );
                        scene.icon(
                            card.x + 12,
                            card.y + 11,
                            16,
                            icon,
                            RgbaColor::from_rgb(secondary, 240),
                        );
                        let max_title_w = card.w.saturating_sub(42);
                        scene.text_rgba(
                            card.x + 34,
                            card.y + 11,
                            1,
                            clip_to_px(title, max_title_w, 1),
                            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 248),
                        );
                        let max_line_w = card.w.saturating_sub(24);
                        scene.text_rgba(
                            card.x + 14,
                            card.y + 38,
                            1,
                            clip_to_px(line1, max_line_w, 1),
                            RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, 230),
                        );
                        scene.text_rgba(
                            card.x + 14,
                            card.y + 60,
                            1,
                            clip_to_px(line2, max_line_w, 1),
                            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 185),
                        );
                    }
                }
            }
        }

        // 4) 底部精簡上滑提示與觸控把手（不佔據畫面正中央）
        if visible_h >= 64 {
            let threshold = Self::slide_unlock_threshold(rect.h);
            let past = self.drag_offset_px >= threshold;
            let prompt = if past {
                match ctx.loc {
                    LocaleId::ZhHk => "放開以進入登入畫面",
                    LocaleId::ZhCn => "松开以进入登录画面",
                    LocaleId::JaJp => "離してログイン画面へ進む",
                    LocaleId::KoKr => "손을 떼어 로그인 화면으로 이동",
                    LocaleId::EnUs => "Release to sign in",
                }
            } else if ctx.has_touch {
                match ctx.loc {
                    LocaleId::ZhHk => "向上滑動以解鎖",
                    LocaleId::ZhCn => "向上滑动以解锁",
                    LocaleId::JaJp => "上にスワイプしてロック解除",
                    LocaleId::KoKr => "위로 스와이프하여 잠금 해제",
                    LocaleId::EnUs => "Slide up to unlock",
                }
            } else {
                match ctx.loc {
                    LocaleId::ZhHk => "向上拖曳或按空白鍵／Enter 解鎖",
                    LocaleId::ZhCn => "向上拖动或按空格键／Enter 解锁",
                    LocaleId::JaJp => "上へドラッグまたは Space / Enter で解除",
                    LocaleId::KoKr => "위로 드래그하거나 Space / Enter로 잠금 해제",
                    LocaleId::EnUs => "Drag up or press Space / Enter to unlock",
                }
            };
            let pw = measure_text_width(prompt, 1);
            let px = if rect.w >= 720 {
                curtain.right().saturating_sub(margin_x + pw)
            } else {
                curtain.x + curtain.w.saturating_sub(pw) / 2
            };
            let py = curtain.bottom().saturating_sub(30);
            scene.text_rgba(
                px,
                py,
                1,
                prompt,
                RgbaColor::from_rgb(
                    if past { secondary } else { LiberatePalette::SOFT_CREAM },
                    if past { 250 } else { 195 },
                ),
            );

            let handle_w = 56u32.min(curtain.w.saturating_sub(24));
            scene.rounded_rect(
                Rect::new(
                    curtain.x + curtain.w.saturating_sub(handle_w) / 2,
                    curtain.bottom().saturating_sub(11),
                    handle_w,
                    4,
                ),
                2,
                RgbaColor::from_rgb(if past { secondary } else { LiberatePalette::PURE_WHITE }, 185),
            );
        }

        scene.restore_clip(saved_clip);
    }

    pub fn render_power_curtain<'a>(
        &'a self,
        scene: &mut SceneBuilder<'a>,
        loc: LocaleId,
        rect: Rect,
    ) {
        if !self.power_curtain_open || rect.is_empty() {
            return;
        }
        let shade = self.power_curtain_rect(rect);
        if shade.is_empty() {
            return;
        }
        let past = self.power_drag_offset_px >= Self::power_shutdown_threshold(rect.h);
        if shade.bottom() < rect.bottom() {
            scene.alpha_rect(
                Rect::new(rect.x, shade.bottom(), rect.w, rect.bottom().saturating_sub(shade.bottom())),
                RgbaColor::rgba(0x06, 0x05, 0x10, 152),
            );
        }
        let top_col = if past {
            LiberatePalette::ALERT_CRIMSON
        } else {
            LiberatePalette::ALERT_CRIMSON.lerp(LiberatePalette::PRIMARY, 64)
        };
        scene.vertical_gradient(shade, top_col, LiberatePalette::DEEP_CANVAS);
        scene.alpha_rect(
            Rect::new(shade.x, shade.bottom().saturating_sub(3), shade.w, 3),
            RgbaColor::from_rgb(
                if past { LiberatePalette::SECONDARY } else { LiberatePalette::ALERT_CRIMSON },
                235,
            ),
        );

        let title = if past {
            match loc {
                LocaleId::ZhHk => "放開以關機",
                LocaleId::ZhCn => "松开以关机",
                LocaleId::JaJp => "離してシャットダウン",
                LocaleId::KoKr => "손을 떼어 시스템 종료",
                LocaleId::EnUs => "Release to shut down",
            }
        } else {
            match loc {
                LocaleId::ZhHk => "向下滑動以關機",
                LocaleId::ZhCn => "向下滑动以关机",
                LocaleId::JaJp => "下にスワイプしてシャットダウン",
                LocaleId::KoKr => "아래로 스와이프하여 시스템 종료",
                LocaleId::EnUs => "Slide down to shut down",
            }
        };
        let sub = match loc {
            LocaleId::ZhHk => "點擊下方區域或按 Esc 取消",
            LocaleId::ZhCn => "点击下方区域或按 Esc 取消",
            LocaleId::JaJp => "下の領域をタップまたは Esc でキャンセル",
            LocaleId::KoKr => "아래 영역을 탭하거나 Esc를 눌러 취소",
            LocaleId::EnUs => "Tap below or press Esc to cancel",
        };
        let tw = measure_text_width(title, 2);
        let title_y = shade.bottom().saturating_sub(112).max(shade.y + 24);
        scene.text(
            shade.x + shade.w.saturating_sub(tw) / 2,
            title_y,
            2,
            title,
            LiberatePalette::PURE_WHITE,
        );
        let sw = measure_text_width(sub, 1);
        scene.text_rgba(
            shade.x + shade.w.saturating_sub(sw) / 2,
            shade.bottom().saturating_sub(56).max(title_y + 34),
            1,
            sub,
            RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, 215),
        );

        let handle_w = 64u32.min(shade.w.saturating_sub(24));
        scene.rounded_rect(
            Rect::new(
                shade.x + shade.w.saturating_sub(handle_w) / 2,
                shade.bottom().saturating_sub(18),
                handle_w,
                5,
            ),
            3,
            RgbaColor::from_rgb(
                if past { LiberatePalette::SECONDARY } else { LiberatePalette::PURE_WHITE },
                220,
            ),
        );
    }
}
