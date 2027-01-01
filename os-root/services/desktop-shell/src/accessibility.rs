// services/desktop-shell/src/accessibility.rs
use alloc::string::String;
use abi::branding::{LiberatePalette, RgbColor, RgbaColor};
use abi::ipc_proto::{InputEventMsg, TouchPhase, VisualEffectsConfig};
use services_compositor::{line_height_for_scale, measure_text_width, Rect, SceneBuilder};
use services_i18n::LocaleId;

pub const KEY_LSHIFT: u16 = 42;
pub const KEY_RSHIFT: u16 = 54;
pub const KEY_LCTRL: u16 = 29;
pub const KEY_RCTRL: u16 = 97;
pub const KEY_LALT: u16 = 56;
pub const KEY_RALT: u16 = 100;

pub const KEY_KP7: u16 = 71;
pub const KEY_KP8: u16 = 72;
pub const KEY_KP9: u16 = 73;
pub const KEY_KP4: u16 = 75;
pub const KEY_KP5: u16 = 76;
pub const KEY_KP6: u16 = 77;
pub const KEY_KP1: u16 = 79;
pub const KEY_KP2: u16 = 80;
pub const KEY_KP3: u16 = 81;

pub const SCREEN_FLASH_MS: u32 = 260;

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ColorFilterMode {
    None = 0,
    Grayscale = 1,
    Protanopia = 2,
    Deuteranopia = 3,
    Tritanopia = 4,
}

impl ColorFilterMode {
    pub const ALL: [Self; 5] = [
        Self::None,
        Self::Grayscale,
        Self::Protanopia,
        Self::Deuteranopia,
        Self::Tritanopia,
    ];
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum StickyModState {
    Off = 0,
    Latched = 1,
    Locked = 2,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AssistiveAction {
    ToggleStartMenu,
    ToggleControlCenter,
    LockScreen,
    ToggleZoom,
    ToggleVoiceOver,
    TriggerFlash,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum A11yKeyDisposition {
    Forward(InputEventMsg),
    Swallow,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessibilityState {
    // 視覺輔助
    pub color_filter: ColorFilterMode,
    pub invert_colors: bool,
    pub high_contrast: bool,
    pub reduce_motion: bool,
    pub reduce_transparency: bool,
    pub screen_flash_on_alert: bool,
    pub flash_remaining_ms: u32,
    pub zoom_permille: u16,         // 1000 = 100%, 最高 3000 = 300%
    pub text_scale_permille: u16,   // 1000 = 100%, 最高 1500 = 150% (動態 OpenType 字級)
    pub cursor_scale_permille: u16, // 1000 = 1.0x, 最高 2500 = 2.5x

    // VoiceOver 焦點框與語音字幕列
    pub voiceover_enabled: bool,
    pub voiceover_caption: String,

    // 鍵盤輔助（Sticky Keys / Slow Keys / Mouse Keys）
    pub sticky_keys_enabled: bool,
    pub sticky_mods: [StickyModState; 3], // [Shift, Ctrl, Alt]
    pub slow_keys_enabled: bool,
    pub slow_keys_delay_ms: u32,
    pub slow_key_pending: Option<(u16, u8, u32)>,
    pub slow_key_approved_key: Option<u16>,
    pub slow_key_approved_release: Option<u16>,
    pub mouse_keys_enabled: bool,
    pub mouse_keys_step_px: i32,

    // AssistiveTouch 浮動輔助球
    pub assistive_touch_enabled: bool,
    pub assistive_panel_open: bool,
    pub assistive_orb_x: i32,
    pub assistive_orb_y: i32,
    pub assistive_orb_initialized: bool,
    assistive_drag_active: bool,
    assistive_drag_moved: bool,
    assistive_press_x: i32,
    assistive_press_y: i32,
    assistive_grab_dx: i32,
    assistive_grab_dy: i32,
}

impl Default for AccessibilityState {
    fn default() -> Self {
        Self {
            color_filter: ColorFilterMode::None,
            invert_colors: false,
            high_contrast: false,
            reduce_motion: false,
            reduce_transparency: false,
            screen_flash_on_alert: false,
            flash_remaining_ms: 0,
            zoom_permille: 1000,
            text_scale_permille: 1000,
            cursor_scale_permille: 1000,
            voiceover_enabled: false,
            voiceover_caption: String::new(),
            sticky_keys_enabled: false,
            sticky_mods: [StickyModState::Off; 3],
            slow_keys_enabled: false,
            slow_keys_delay_ms: 300,
            slow_key_pending: None,
            slow_key_approved_key: None,
            slow_key_approved_release: None,
            mouse_keys_enabled: false,
            mouse_keys_step_px: 16,
            assistive_touch_enabled: false,
            assistive_panel_open: false,
            assistive_orb_x: 0,
            assistive_orb_y: 0,
            assistive_orb_initialized: false,
            assistive_drag_active: false,
            assistive_drag_moved: false,
            assistive_press_x: 0,
            assistive_press_y: 0,
            assistive_grab_dx: 0,
            assistive_grab_dy: 0,
        }
    }
}

impl AccessibilityState {
    #[inline]
    pub const fn orb_size() -> u32 {
        48
    }

    #[inline]
    pub const fn has_active_flash(&self) -> bool {
        self.flash_remaining_ms > 0
    }

    pub fn sync_vfx_flags(&self, vfx: &mut VisualEffectsConfig) {
        if self.reduce_motion {
            vfx.animations = false;
            vfx.hover_jelly = false;
        }
        if self.reduce_transparency {
            vfx.translucency = false;
        }
    }

    pub fn trigger_screen_flash(&mut self) {
        self.flash_remaining_ms = SCREEN_FLASH_MS;
    }

    pub fn set_voiceover_caption(&mut self, text: &str) {
        self.voiceover_caption.clear();
        self.voiceover_caption.push_str(text);
    }

    pub fn set_zoom_permille(&mut self, z: u16) {
        self.zoom_permille = z.clamp(1000, 3000);
    }

    pub fn cycle_zoom(&mut self) {
        self.zoom_permille = match self.zoom_permille {
            0..=1124 => 1500,
            1125..=1749 => 2000,
            1750..=2499 => 3000,
            _ => 1000,
        };
    }

    pub fn set_text_scale_permille(&mut self, s: u16) {
        self.text_scale_permille = s.clamp(900, 1500);
    }

    pub fn set_cursor_scale_permille(&mut self, s: u16) {
        self.cursor_scale_permille = s.clamp(1000, 2500);
    }

    pub fn set_color_filter(&mut self, mode: ColorFilterMode) {
        self.color_filter = mode;
    }

    pub fn set_slow_keys_delay_ms(&mut self, delay_ms: u32) {
        self.slow_keys_delay_ms = delay_ms.clamp(100, 1500);
    }

    pub fn reset_sticky_mods(&mut self) {
        self.sticky_mods = [StickyModState::Off; 3];
    }

    pub const fn sticky_modifiers_mask(&self) -> u8 {
        let mut mask = 0u8;
        if !matches!(self.sticky_mods[0], StickyModState::Off) {
            mask |= 0x01;
        }
        if !matches!(self.sticky_mods[1], StickyModState::Off) {
            mask |= 0x02;
        }
        if !matches!(self.sticky_mods[2], StickyModState::Off) {
            mask |= 0x04;
        }
        mask
    }

    fn modifier_slot(keycode: u16) -> Option<usize> {
        match keycode {
            KEY_LSHIFT | KEY_RSHIFT => Some(0),
            KEY_LCTRL | KEY_RCTRL => Some(1),
            KEY_LALT | KEY_RALT => Some(2),
            _ => None,
        }
    }

    pub fn step_timers_ms(&mut self, dt_ms: u32) -> (bool, Option<(u16, u8)>) {
        let mut dirty = false;
        if self.flash_remaining_ms > 0 {
            self.flash_remaining_ms = self.flash_remaining_ms.saturating_sub(dt_ms);
            dirty = true;
        }
        let mut ready_key = None;
        if let Some((kc, mods, elapsed)) = self.slow_key_pending {
            let next_elapsed = elapsed.saturating_add(dt_ms);
            if next_elapsed >= self.slow_keys_delay_ms {
                self.slow_key_pending = None;
                self.slow_key_approved_key = Some(kc);
                ready_key = Some((kc, mods));
                dirty = true;
            } else {
                self.slow_key_pending = Some((kc, mods, next_elapsed));
            }
        }
        (dirty, ready_key)
    }

    pub fn process_key_event(
        &mut self,
        keycode: u16,
        modifiers: u8,
        pressed: bool,
        cursor_x: i32,
        cursor_y: i32,
        bounds: Rect,
    ) -> A11yKeyDisposition {
        // 1. Mouse Keys：使用數字鍵盤方向移動游標與模擬點擊
        if self.mouse_keys_enabled {
            let step = self.mouse_keys_step_px.max(1);
            let max_x = bounds.right().saturating_sub(1) as i32;
            let max_y = bounds.bottom().saturating_sub(1) as i32;
            let (dx, dy) = match keycode {
                KEY_KP7 => (-step, -step),
                KEY_KP8 => (0, -step),
                KEY_KP9 => (step, -step),
                KEY_KP4 => (-step, 0),
                KEY_KP6 => (step, 0),
                KEY_KP1 => (-step, step),
                KEY_KP2 => (0, step),
                KEY_KP3 => (step, step),
                KEY_KP5 => {
                    return A11yKeyDisposition::Forward(InputEventMsg::PointerButton {
                        button: 0,
                        pressed,
                        x: cursor_x.clamp(bounds.x as i32, max_x),
                        y: cursor_y.clamp(bounds.y as i32, max_y),
                    });
                }
                _ => (0, 0),
            };
            if dx != 0 || dy != 0 {
                if !pressed {
                    return A11yKeyDisposition::Swallow;
                }
                return A11yKeyDisposition::Forward(InputEventMsg::PointerMove {
                    x: (cursor_x + dx).clamp(bounds.x as i32, max_x),
                    y: (cursor_y + dy).clamp(bounds.y as i32, max_y),
                });
            }
        }

        // 2. Slow Keys：非修飾鍵需持續按住達設定延遲後才放行
        let is_mod = Self::modifier_slot(keycode).is_some();
        if self.slow_keys_enabled && !is_mod {
            if pressed {
                if self.slow_key_approved_key == Some(keycode) {
                    self.slow_key_approved_key = None;
                    self.slow_key_approved_release = Some(keycode);
                } else {
                    self.slow_key_pending = Some((keycode, modifiers, 0));
                    return A11yKeyDisposition::Swallow;
                }
            } else if self.slow_key_pending.map(|(k, _, _)| k) == Some(keycode) {
                self.slow_key_pending = None;
                return A11yKeyDisposition::Swallow;
            } else if self.slow_key_approved_release == Some(keycode) {
                self.slow_key_approved_release = None;
            }
        }

        // 3. Sticky Keys：單按鎖存一次、雙按鎖定、三按解除
        let mut out_mods = modifiers;
        if self.sticky_keys_enabled {
            if let Some(slot) = Self::modifier_slot(keycode) {
                if pressed {
                    self.sticky_mods[slot] = match self.sticky_mods[slot] {
                        StickyModState::Off => StickyModState::Latched,
                        StickyModState::Latched => StickyModState::Locked,
                        StickyModState::Locked => StickyModState::Off,
                    };
                }
                out_mods |= self.sticky_modifiers_mask();
            } else {
                out_mods |= self.sticky_modifiers_mask();
                if pressed {
                    for s in &mut self.sticky_mods {
                        if *s == StickyModState::Latched {
                            *s = StickyModState::Off;
                        }
                    }
                }
            }
        }

        A11yKeyDisposition::Forward(InputEventMsg::KeyInput {
            keycode,
            modifiers: out_mods,
            pressed,
        })
    }

    pub fn ensure_orb_pos(&mut self, usable: Rect, taskbar_y: u32) {
        let sz = Self::orb_size();
        if !self.assistive_orb_initialized {
            self.assistive_orb_x = usable.right().saturating_sub(sz + 20) as i32;
            self.assistive_orb_y = taskbar_y.saturating_sub(sz + 24) as i32;
            self.assistive_orb_initialized = true;
        }
        let min_x = (usable.x + 8) as i32;
        let max_x = usable.right().saturating_sub(sz + 8).max(usable.x + 8) as i32;
        let min_y = (usable.y + 34) as i32;
        let max_y = taskbar_y.saturating_sub(sz + 8).max(usable.y + 34) as i32;
        self.assistive_orb_x = self.assistive_orb_x.clamp(min_x, max_x);
        self.assistive_orb_y = self.assistive_orb_y.clamp(min_y, max_y);
    }

    pub fn orb_rect(&self, usable: Rect, taskbar_y: u32) -> Rect {
        if !self.assistive_touch_enabled || usable.is_empty() {
            return Rect::EMPTY;
        }
        let sz = Self::orb_size();
        let (raw_x, raw_y) = if self.assistive_orb_initialized {
            (self.assistive_orb_x, self.assistive_orb_y)
        } else {
            (
                usable.right().saturating_sub(sz + 20) as i32,
                taskbar_y.saturating_sub(sz + 24) as i32,
            )
        };
        let min_x = (usable.x + 8) as i32;
        let max_x = usable.right().saturating_sub(sz + 8).max(usable.x + 8) as i32;
        let min_y = (usable.y + 34) as i32;
        let max_y = taskbar_y.saturating_sub(sz + 8).max(usable.y + 34) as i32;
        Rect::new(raw_x.clamp(min_x, max_x) as u32, raw_y.clamp(min_y, max_y) as u32, sz, sz)
    }

    pub fn assistive_panel_rect(&self, usable: Rect, taskbar_y: u32) -> Rect {
        if !self.assistive_touch_enabled || !self.assistive_panel_open || usable.is_empty() {
            return Rect::EMPTY;
        }
        let orb = self.orb_rect(usable, taskbar_y);
        let pw = 236u32.min(usable.w.saturating_sub(16)).max(180);
        let ph = 186u32.min(taskbar_y.saturating_sub(usable.y + 42)).max(120);
        let px = if orb.x >= pw + 18 {
            orb.x.saturating_sub(pw + 10)
        } else {
            (orb.right() + 10).min(usable.right().saturating_sub(pw + 8))
        };
        let py = orb
            .y
            .saturating_sub(ph / 2)
            .max(usable.y + 34)
            .min(taskbar_y.saturating_sub(ph + 8));
        Rect::new(px, py, pw, ph)
    }

    pub fn assistive_panel_btn_rect(&self, idx: usize, usable: Rect, taskbar_y: u32) -> Rect {
        if idx >= 6 {
            return Rect::EMPTY;
        }
        let p = self.assistive_panel_rect(usable, taskbar_y);
        if p.is_empty() {
            return Rect::EMPTY;
        }
        let gap = 8u32;
        let cols = 2u32;
        let bw = p.w.saturating_sub(24 + gap) / cols;
        let bh = p.h.saturating_sub(48 + gap * 2) / 3;
        let col = (idx as u32) % cols;
        let row = (idx as u32) / cols;
        Rect::new(
            p.x + 12 + col * (bw + gap),
            p.y + 36 + row * (bh + gap),
            bw,
            bh,
        )
    }

    pub fn handle_assistive_pointer(
        &mut self,
        ev: InputEventMsg,
        usable: Rect,
        taskbar_y: u32,
    ) -> (bool, Option<AssistiveAction>) {
        if !self.assistive_touch_enabled {
            return (false, None);
        }
        self.ensure_orb_pos(usable, taskbar_y);
        let orb = self.orb_rect(usable, taskbar_y);

        let (phase_opt, px, py) = match ev {
            InputEventMsg::PointerButton { button: 0, pressed: true, x, y } => (Some(TouchPhase::Began), x, y),
            InputEventMsg::PointerMove { x, y } => (Some(TouchPhase::Moved), x, y),
            InputEventMsg::PointerButton { button: 0, pressed: false, x, y } => (Some(TouchPhase::Ended), x, y),
            InputEventMsg::TouchContact { phase, x, y, .. } => (Some(phase), x, y),
            _ => (None, 0, 0),
        };
        let Some(phase) = phase_opt else {
            return (false, None);
        };

        match phase {
            TouchPhase::Began => {
                if orb.contains_point(px, py) {
                    self.assistive_drag_active = true;
                    self.assistive_drag_moved = false;
                    self.assistive_press_x = px;
                    self.assistive_press_y = py;
                    self.assistive_grab_dx = px - orb.x as i32;
                    self.assistive_grab_dy = py - orb.y as i32;
                    return (true, None);
                }
                if self.assistive_panel_open {
                    let panel = self.assistive_panel_rect(usable, taskbar_y);
                    if panel.contains_point(px, py) {
                        for idx in 0..6usize {
                            if self.assistive_panel_btn_rect(idx, usable, taskbar_y).contains_point(px, py) {
                                self.assistive_panel_open = false;
                                let act = match idx {
                                    0 => AssistiveAction::ToggleStartMenu,
                                    1 => AssistiveAction::ToggleControlCenter,
                                    2 => AssistiveAction::LockScreen,
                                    3 => AssistiveAction::ToggleZoom,
                                    4 => AssistiveAction::ToggleVoiceOver,
                                    _ => AssistiveAction::TriggerFlash,
                                };
                                return (true, Some(act));
                            }
                        }
                        return (true, None);
                    }
                    self.assistive_panel_open = false;
                    return (false, None);
                }
                (false, None)
            }
            TouchPhase::Moved => {
                if !self.assistive_drag_active {
                    return (false, None);
                }
                let dist = (px - self.assistive_press_x).abs().max((py - self.assistive_press_y).abs());
                if self.assistive_drag_moved || dist >= 6 {
                    self.assistive_drag_moved = true;
                    self.assistive_panel_open = false;
                    self.assistive_orb_x = px - self.assistive_grab_dx;
                    self.assistive_orb_y = py - self.assistive_grab_dy;
                    self.ensure_orb_pos(usable, taskbar_y);
                }
                (true, None)
            }
            TouchPhase::Ended | TouchPhase::Cancelled => {
                if !self.assistive_drag_active {
                    return (false, None);
                }
                let was_tap = !self.assistive_drag_moved && phase == TouchPhase::Ended;
                self.assistive_drag_active = false;
                self.assistive_drag_moved = false;
                if was_tap {
                    self.assistive_panel_open = !self.assistive_panel_open;
                }
                (true, None)
            }
        }
    }

    fn zoom_badge_label(zoom_permille: u16) -> &'static str {
        match zoom_permille {
            0..=1124 => "100%",
            1125..=1374 => "125%",
            1375..=1749 => "150%",
            1750..=2249 => "200%",
            2250..=2749 => "250%",
            _ => "300%",
        }
    }

    fn assistive_labels(loc: LocaleId) -> (&'static str, [&'static str; 6]) {
        match loc {
            LocaleId::ZhHk => ("輔助觸控", ["主畫面", "控制中心", "鎖定螢幕", "縮放", "旁白", "閃爍警示"]),
            LocaleId::ZhCn => ("辅助触控", ["主屏幕", "控制中心", "锁定屏幕", "缩放", "旁白", "闪烁提示"]),
            LocaleId::JaJp => ("AssistiveTouch", ["ホーム", "コントロール", "ロック", "ズーム", "VoiceOver", "フラッシュ"]),
            LocaleId::KoKr => ("AssistiveTouch", ["홈", "제어 센터", "잠금", "확대/축소", "VoiceOver", "깜빡임"]),
            LocaleId::EnUs => ("AssistiveTouch", ["Home", "Control", "Lock", "Zoom", "VoiceOver", "Flash"]),
        }
    }

    pub fn render_overlays<'a>(
        &'a self,
        scene: &mut SceneBuilder<'a>,
        loc: LocaleId,
        accent: RgbColor,
        usable: Rect,
        taskbar: Rect,
        focused_win_rect: Option<Rect>,
    ) {
        if usable.is_empty() {
            return;
        }
        let lh = line_height_for_scale(1);

        // 1. 高對比度邊框增強
        if self.high_contrast {
            if let Some(wr) = focused_win_rect {
                if !wr.is_empty() {
                    scene.rounded_border(wr, 10, 3, RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 255));
                }
            }
        }

        // 2. VoiceOver 焦點框與底部字幕列
        if self.voiceover_enabled {
            if let Some(wr) = focused_win_rect {
                if !wr.is_empty() {
                    let ring = Rect::new(
                        wr.x.saturating_sub(3),
                        wr.y.saturating_sub(3),
                        wr.w + 6,
                        wr.h + 6,
                    );
                    scene.rounded_border(ring, 12, 3, RgbaColor::from_rgb(LiberatePalette::SECONDARY, 245));
                }
            }
            if !self.voiceover_caption.is_empty() {
                let cap_w = (measure_text_width(&self.voiceover_caption, 1) + 40)
                    .clamp(220, usable.w.saturating_sub(32).max(220));
                let cap_h = 34u32;
                let cap_r = Rect::new(
                    usable.x + usable.w.saturating_sub(cap_w) / 2,
                    taskbar.y.saturating_sub(cap_h + 12),
                    cap_w,
                    cap_h,
                );
                scene.rounded_rect(cap_r, 10, RgbaColor::rgba(0x05, 0x05, 0x0B, 232));
                scene.rounded_border(cap_r, 10, 2, RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 220));
                let tw = measure_text_width(&self.voiceover_caption, 1);
                scene.text_rgba(
                    cap_r.x + cap_r.w.saturating_sub(tw) / 2,
                    cap_r.y + cap_r.h.saturating_sub(lh) / 2,
                    1,
                    &self.voiceover_caption,
                    RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 255),
                );
            }
        }

        // 3. 縮放狀態角標（Batch B2 會連動 compositor 真實畫面縮放）
        if self.zoom_permille > 1000 {
            let zlbl = Self::zoom_badge_label(self.zoom_permille);
            let zw = measure_text_width(zlbl, 1) + 18;
            let zr = Rect::new(usable.x + 12, usable.y + 34, zw, 24);
            scene.rounded_rect(zr, 8, RgbaColor::rgba(0x14, 0x13, 0x26, 225));
            scene.rounded_border(zr, 8, 1, RgbaColor::from_rgb(accent, 235));
            scene.text(
                zr.x + 9,
                zr.y + zr.h.saturating_sub(lh) / 2,
                1,
                zlbl,
                LiberatePalette::PURE_WHITE,
            );
        }

        // 4. AssistiveTouch 浮動輔助球與快捷面板
        if self.assistive_touch_enabled {
            let orb = self.orb_rect(usable, taskbar.y);
            if !orb.is_empty() {
                if !self.reduce_transparency {
                    scene.drop_shadow(orb, 24, 12, 4, RgbaColor::rgba(0x05, 0x05, 0x10, 145));
                }
                scene.rounded_rect(
                    orb,
                    24,
                    RgbaColor::rgba(0x1E, 0x1C, 0x36, if self.reduce_transparency { 255 } else { 215 }),
                );
                scene.rounded_border(
                    orb,
                    24,
                    2,
                    RgbaColor::from_rgb(
                        if self.assistive_panel_open { accent } else { LiberatePalette::SURFACE_MIST },
                        230,
                    ),
                );
                scene.rounded_rect(
                    Rect::new(orb.x + 14, orb.y + 14, 20, 20),
                    10,
                    RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 235),
                );
                scene.rounded_rect(
                    Rect::new(orb.x + 19, orb.y + 19, 10, 10),
                    5,
                    RgbaColor::from_rgb(accent, 245),
                );
            }
            if self.assistive_panel_open {
                let panel = self.assistive_panel_rect(usable, taskbar.y);
                if !panel.is_empty() {
                    scene.rounded_rect(
                        panel,
                        16,
                        RgbaColor::rgba(0x19, 0x18, 0x30, if self.reduce_transparency { 255 } else { 236 }),
                    );
                    scene.rounded_border(panel, 16, 1, RgbaColor::from_rgb(accent, 210));
                    let (title, btn_labels) = Self::assistive_labels(loc);
                    scene.text_rgba(
                        panel.x + 14,
                        panel.y + 10,
                        1,
                        title,
                        RgbaColor::from_rgb(accent, 250),
                    );
                    for (idx, &lbl) in btn_labels.iter().enumerate() {
                        let br = self.assistive_panel_btn_rect(idx, usable, taskbar.y);
                        if br.is_empty() {
                            continue;
                        }
                        let active = (idx == 3 && self.zoom_permille > 1000)
                            || (idx == 4 && self.voiceover_enabled);
                        scene.rounded_rect(
                            br,
                            10,
                            RgbaColor::from_rgb(
                                if active { LiberatePalette::ACCENT_VIOLET } else { LiberatePalette::PRIMARY },
                                215,
                            ),
                        );
                        scene.rounded_border(
                            br,
                            10,
                            1,
                            RgbaColor::from_rgb(
                                if active { accent } else { LiberatePalette::SURFACE_MIST },
                                if active { 235 } else { 95 },
                            ),
                        );
                        let lw = measure_text_width(lbl, 1);
                        scene.text_rgba(
                            br.x + br.w.saturating_sub(lw) / 2,
                            br.y + br.h.saturating_sub(lh) / 2,
                            1,
                            lbl,
                            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 250),
                        );
                    }
                }
            }
        }

        // 5. 螢幕閃爍警示（替代純提示音）
        if self.flash_remaining_ms > 0 {
            let alpha = ((self.flash_remaining_ms.min(SCREEN_FLASH_MS) * 165) / SCREEN_FLASH_MS) as u8;
            scene.alpha_rect(usable, RgbaColor::rgba(0xFF, 0xFF, 0xFF, alpha));
        }
    }

    /// 繪製可縮放之高對比度白邊黑芯箭嘴游標（`cursor_scale_permille` > 1000 時啟用）
    pub fn render_scaled_cursor<'a>(
        &'a self,
        scene: &mut SceneBuilder<'a>,
        cursor_x: i32,
        cursor_y: i32,
        bounds: Rect,
    ) {
        if self.cursor_scale_permille <= 1000 || bounds.is_empty() {
            return;
        }
        let scale = (self.cursor_scale_permille.clamp(1000, 2500)) as u32;
        let cx = cursor_x.clamp(bounds.x as i32, bounds.right().saturating_sub(1) as i32) as u32;
        let cy = cursor_y.clamp(bounds.y as i32, bounds.bottom().saturating_sub(1) as i32) as u32;
        let border = (scale / 1000).max(1);

        const CURSOR_SPANS: [(u32, u32); 15] = [
            (0, 1), (0, 2), (0, 3), (0, 4), (0, 5),
            (0, 6), (0, 7), (0, 8), (0, 9), (0, 10),
            (0, 6), (0, 3), (3, 3), (4, 3), (5, 2),
        ];

        let white = RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 255);
        let black = RgbaColor::rgba(0x0A, 0x09, 0x12, 255);

        // 先畫白色外輪廓
        for (row_i, &(ox, ow)) in CURSOR_SPANS.iter().enumerate() {
            let y0 = cy + ((row_i as u32) * scale) / 1000;
            let y1 = cy + (((row_i as u32) + 1) * scale) / 1000;
            let h = y1.saturating_sub(y0).max(1);
            let x0 = cx + (ox * scale) / 1000;
            let w = ((ow * scale + 999) / 1000).max(1);
            let rx = x0.saturating_sub(border);
            let ry = y0.saturating_sub(border);
            scene.alpha_rect(Rect::new(rx, ry, w + border * 2, h + border * 2), white);
        }
        // 再畫深色實心箭身，確保外框連續乾淨
        for (row_i, &(ox, ow)) in CURSOR_SPANS.iter().enumerate() {
            let y0 = cy + ((row_i as u32) * scale) / 1000;
            let y1 = cy + (((row_i as u32) + 1) * scale) / 1000;
            let h = y1.saturating_sub(y0).max(1);
            let x0 = cx + (ox * scale) / 1000;
            let w = ((ow * scale + 999) / 1000).max(1);
            scene.alpha_rect(Rect::new(x0, y0, w, h), black);
        }
    }
}
