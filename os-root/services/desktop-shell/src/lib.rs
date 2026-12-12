// services/desktop-shell/src/lib.rs
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use abi::branding::{LiberatePalette, RgbColor, RgbaColor};
use abi::ipc_proto::{
    derive_shell_layout_policy, AppPersonalityOrigin, DisplaySurfaceInfo, GlobalMenuBarExport,
    InputEventMsg, InputModalityMask, LanguageProfilePayload, NavAction, ShellLayoutPolicy,
    TrustedOverlayKind, TrustedOverlayMsg,
};
use services_compositor::{
    ease_out_quart_q16, lerp_i32_q16, line_height_for_scale, measure_text_width, DirtyRegionSet,
    Rect, RenderBackendTier, SceneBuilder, Spring1D, UiIconKind, Q16_ONE,
};
use services_i18n::{tr, DialectId, InputMethodId, LanguageProfile, LocaleId, TextKey};

pub const MAX_EXTERNAL_APPS: usize = 12;
pub const MAX_OPEN_WINDOWS: usize = 6;

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SystemAppId {
    Files = 0,
    Terminal = 1,
    Settings = 2,
    Security = 3,
}

pub const BUILTIN_APPS: [SystemAppId; 4] = [
    SystemAppId::Files,
    SystemAppId::Terminal,
    SystemAppId::Settings,
    SystemAppId::Security,
];

impl SystemAppId {
    pub const fn title_key(self) -> TextKey {
        match self {
            Self::Files => TextKey::AppFiles,
            Self::Terminal => TextKey::AppTerminal,
            Self::Settings => TextKey::AppSettings,
            Self::Security => TextKey::AppSecurity,
        }
    }

    pub const fn icon_kind(self) -> UiIconKind {
        match self {
            Self::Files => UiIconKind::FolderGlyph,
            Self::Terminal => UiIconKind::TerminalGlyph,
            Self::Settings => UiIconKind::ControlSliders,
            Self::Security => UiIconKind::ShieldLock,
        }
    }

    pub const fn accent_tint(self) -> RgbColor {
        match self {
            Self::Files => LiberatePalette::ACCENT_VIOLET,
            Self::Terminal => RgbColor::rgb(0x20, 0x1F, 0x36),
            Self::Settings => LiberatePalette::PRIMARY,
            Self::Security => LiberatePalette::STATUS_FOREST,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct InstalledExternalApp {
    pub active: bool,
    pub app_id: u16,
    pub origin: AppPersonalityOrigin,
    pub name_len: u8,
    pub name: [u8; 24],
}

impl InstalledExternalApp {
    pub const fn empty() -> Self {
        Self {
            active: false,
            app_id: 0,
            origin: AppPersonalityOrigin::NativeLiberate,
            name_len: 0,
            name: [0u8; 24],
        }
    }

    pub fn name_str(&self) -> &str {
        core::str::from_utf8(&self.name[..self.name_len as usize]).unwrap_or("")
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ShellSystemTelemetry {
    pub arch_name: &'static str,
    pub firmware_name: &'static str,
    pub usable_ram_mib: u32,
    pub iommu_mode_name: &'static str,
    pub iommu_units: u8,
    pub protected_dma_regions: u8,
    pub backend_tier: RenderBackendTier,
}

impl Default for ShellSystemTelemetry {
    fn default() -> Self {
        Self {
            arch_name: "x86_64",
            firmware_name: "UEFI64-GOP",
            usable_ram_mib: 512,
            iommu_mode_name: "DENY-NOHW",
            iommu_units: 0,
            protected_dma_regions: 3,
            backend_tier: RenderBackendTier::SoftwareVbeGop,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ManagedWindow {
    pub open: bool,
    pub minimized: bool,
    pub window_id: u32,
    pub app: SystemAppId,
    pub rect: Rect,
}

impl ManagedWindow {
    pub const fn empty() -> Self {
        Self {
            open: false,
            minimized: false,
            window_id: 0,
            app: SystemAppId::Files,
            rect: Rect::EMPTY,
        }
    }
}

pub struct LiberateDesktopShell {
    surface: DisplaySurfaceInfo,
    modalities: InputModalityMask,
    policy: ShellLayoutPolicy,
    lang_profile: LanguageProfile,
    input_method: InputMethodId,
    telemetry: ShellSystemTelemetry,
    all_apps_open: bool,
    widgets_tab_active: bool,
    focused_group: u8,
    cursor_x: i32,
    cursor_y: i32,
    dragging_win: Option<(u32, i32, i32)>,
    windows: [ManagedWindow; MAX_OPEN_WINDOWS],
    z_order: [u8; MAX_OPEN_WINDOWS],
    z_len: usize,
    next_window_id: u32,
    external_apps: [InstalledExternalApp; MAX_EXTERNAL_APPS],
    external_app_count: usize,
    terminal_last_cmd: &'static str,
    custom_hoisted_menu: Option<GlobalMenuBarExport>,
    trusted_overlay: TrustedOverlayMsg,
    enter_progress_q16: i32,
    menubar_offset_spring: Spring1D,
    scroll_x_spring: Spring1D,
    card_gap_spring: Spring1D,
}

impl LiberateDesktopShell {
    pub fn new(surface: DisplaySurfaceInfo, modalities: InputModalityMask) -> Self {
        Self::new_with_profile(
            surface,
            modalities,
            LanguageProfile::new(LocaleId::ZhHk, DialectId::YueHk),
            ShellSystemTelemetry::default(),
        )
    }

    pub fn new_with_locale(
        surface: DisplaySurfaceInfo,
        modalities: InputModalityMask,
        locale: LocaleId,
        telemetry: ShellSystemTelemetry,
    ) -> Self {
        Self::new_with_profile(
            surface,
            modalities,
            LanguageProfile::new(locale, locale.default_dialect()),
            telemetry,
        )
    }

    pub fn new_with_profile(
        surface: DisplaySurfaceInfo,
        modalities: InputModalityMask,
        lang_profile: LanguageProfile,
        telemetry: ShellSystemTelemetry,
    ) -> Self {
        let policy = derive_shell_layout_policy(&surface, modalities);
        let init_gap = if policy == ShellLayoutPolicy::FreeformDesktop {
            14
        } else {
            20
        };
        let input_method = InputMethodId::default_for_locale(lang_profile.written);

        Self {
            surface,
            modalities,
            policy,
            lang_profile,
            input_method,
            telemetry,
            all_apps_open: false,
            widgets_tab_active: false,
            focused_group: 0,
            cursor_x: (surface.width as i32) / 2,
            cursor_y: (surface.height as i32) / 2,
            dragging_win: None,
            windows: [ManagedWindow::empty(); MAX_OPEN_WINDOWS],
            z_order: [0; MAX_OPEN_WINDOWS],
            z_len: 0,
            next_window_id: 1,
            external_apps: [InstalledExternalApp::empty(); MAX_EXTERNAL_APPS],
            external_app_count: 0,
            terminal_last_cmd: "uname -a",
            custom_hoisted_menu: None,
            trusted_overlay: TrustedOverlayMsg::none(),
            enter_progress_q16: Q16_ONE,
            // 高剛度臨界阻尼彈簧 (k=520, c=46)，~120ms 清脆完成選單列收合
            menubar_offset_spring: Spring1D::new_custom(0, 520, 46),
            scroll_x_spring: Spring1D::new_custom(0, 460, 43),
            card_gap_spring: Spring1D::new_custom(init_gap, 460, 43),
        }
    }

    pub const fn locale(&self) -> LocaleId {
        self.lang_profile.written
    }

    pub const fn dialect(&self) -> DialectId {
        self.lang_profile.dialect
    }

    pub const fn input_method(&self) -> InputMethodId {
        self.input_method
    }

    pub const fn language_profile(&self) -> LanguageProfile {
        self.lang_profile
    }

    pub const fn export_voice_ai_locale_payload(&self) -> LanguageProfilePayload {
        self.lang_profile.to_ipc_payload()
    }

    pub fn set_locale(&mut self, locale: LocaleId, dirty: &mut DirtyRegionSet) {
        if self.lang_profile.written != locale {
            self.lang_profile.set_written_locale(locale);
            dirty.mark_full();
        }
    }

    pub fn set_dialect(&mut self, dialect: DialectId, dirty: &mut DirtyRegionSet) -> bool {
        let ok = self.lang_profile.set_dialect(dialect);
        if ok {
            dirty.mark_full();
        }
        ok
    }

    pub fn cycle_dialect(&mut self, dirty: &mut DirtyRegionSet) -> DialectId {
        let next = self.lang_profile.cycle_dialect_in_current_locale();
        dirty.mark_full();
        next
    }

    /// 切換當前鍵盤輸入法（仿效 macOS 頂部選單列輸入法選單，絕不改動系統顯示語言）
    pub fn cycle_input_method(&mut self, dirty: &mut DirtyRegionSet) -> InputMethodId {
        self.input_method = self.input_method.cycle_next();
        if self.is_top_menubar_visible() {
            dirty.mark_dirty(self.top_menubar_rect());
        }
        for w in &self.windows {
            if w.open && !w.minimized && w.app == SystemAppId::Settings {
                dirty.mark_dirty(w.rect);
            }
        }
        self.input_method
    }

    pub const fn layout_policy(&self) -> ShellLayoutPolicy {
        self.policy
    }

    pub const fn modalities(&self) -> InputModalityMask {
        self.modalities
    }

    pub const fn is_all_apps_open(&self) -> bool {
        self.all_apps_open
    }

    pub const fn is_widgets_tab_active(&self) -> bool {
        self.widgets_tab_active
    }

    pub fn is_top_menubar_visible(&self) -> bool {
        let bar_h = self.menubar_height() as i32;
        if self.all_apps_open && self.menubar_offset_spring.is_settled() {
            return false;
        }
        self.menubar_offset_spring.position_px() > -bar_h
    }

    pub const fn card_gap_px(&self) -> i32 {
        self.card_gap_spring.position_px()
    }

    pub const fn cursor_pos(&self) -> (i32, i32) {
        (self.cursor_x, self.cursor_y)
    }

    pub const fn installed_external_app_count(&self) -> usize {
        self.external_app_count
    }

    pub fn open_window_count(&self) -> usize {
        self.windows.iter().filter(|w| w.open).count()
    }

    pub fn visible_window_count(&self) -> usize {
        self.windows.iter().filter(|w| w.open && !w.minimized).count()
    }

    pub fn focused_window(&self) -> Option<&ManagedWindow> {
        let mut i = self.z_len;
        while i > 0 {
            i -= 1;
            let w = &self.windows[self.z_order[i] as usize];
            if w.open && !w.minimized {
                return Some(w);
            }
        }
        None
    }

    pub fn register_installed_app(
        &mut self,
        app_id: u16,
        origin: AppPersonalityOrigin,
        name: &str,
        dirty: &mut DirtyRegionSet,
    ) -> bool {
        if self.external_app_count >= MAX_EXTERNAL_APPS {
            return false;
        }
        let b = name.as_bytes();
        let take = b.len().min(24);
        let mut nbuf = [0u8; 24];
        nbuf[..take].copy_from_slice(&b[..take]);
        self.external_apps[self.external_app_count] = InstalledExternalApp {
            active: true,
            app_id,
            origin,
            name_len: take as u8,
            name: nbuf,
        };
        self.external_app_count += 1;
        dirty.mark_full();
        true
    }

    pub fn launch_or_focus_app(&mut self, app: SystemAppId, dirty: &mut DirtyRegionSet) -> u32 {
        self.custom_hoisted_menu = None;
        if self.all_apps_open {
            self.set_all_apps_open(false, dirty);
        }

        if let Some(slot) = self.windows.iter().position(|w| w.open && w.app == app) {
            self.windows[slot].minimized = false;
            self.promote_slot_to_top(slot as u8);
            dirty.mark_full();
            return self.windows[slot].window_id;
        }

        let Some(slot) = self.windows.iter().position(|w| !w.open) else {
            return 0;
        };

        let (_, uy, uw, _) = self.surface.usable_rect();
        let work_top = uy + self.menubar_height();
        let work_h = self.bottom_taskbar_rect().y.saturating_sub(work_top);
        let win_w = ((uw * 60) / 100).clamp(400, 620).min(uw.saturating_sub(24));
        let win_h = ((work_h * 76) / 100).clamp(290, 440).min(work_h.saturating_sub(16));
        let cascade = ((self.open_window_count() as u32) % 4) * 24;
        let wx = ((uw.saturating_sub(win_w)) / 2)
            .max(88)
            .saturating_add(cascade)
            .min(uw.saturating_sub(win_w));
        let wy = work_top + ((work_h.saturating_sub(win_h)) / 2).saturating_add(cascade / 2);

        let wid = self.next_window_id;
        self.next_window_id = self.next_window_id.wrapping_add(1).max(1);
        self.windows[slot] = ManagedWindow {
            open: true,
            minimized: false,
            window_id: wid,
            app,
            rect: Rect::new(wx, wy, win_w, win_h),
        };
        self.z_order[self.z_len] = slot as u8;
        self.z_len += 1;
        dirty.mark_full();
        wid
    }

    pub fn close_window(&mut self, window_id: u32, dirty: &mut DirtyRegionSet) -> bool {
        let Some(slot) = self
            .windows
            .iter()
            .position(|w| w.open && w.window_id == window_id)
        else {
            return false;
        };
        self.windows[slot] = ManagedWindow::empty();
        if let Some(zpos) = self.z_order[..self.z_len]
            .iter()
            .position(|&s| s == slot as u8)
        {
            let mut i = zpos;
            while i + 1 < self.z_len {
                self.z_order[i] = self.z_order[i + 1];
                i += 1;
            }
            self.z_len -= 1;
        }
        dirty.mark_full();
        true
    }

    pub fn minimize_window(&mut self, window_id: u32, dirty: &mut DirtyRegionSet) -> bool {
        let Some(slot) = self
            .windows
            .iter()
            .position(|w| w.open && w.window_id == window_id)
        else {
            return false;
        };
        self.windows[slot].minimized = true;
        dirty.mark_full();
        true
    }

    fn promote_slot_to_top(&mut self, slot: u8) {
        if let Some(pos) = self.z_order[..self.z_len].iter().position(|&s| s == slot) {
            let mut i = pos;
            while i + 1 < self.z_len {
                self.z_order[i] = self.z_order[i + 1];
                i += 1;
            }
            self.z_order[self.z_len - 1] = slot;
        }
    }

    fn menubar_height(&self) -> u32 {
        if self.surface.height >= 400 { 30 } else { 16 }
    }

    pub fn top_menubar_rect(&self) -> Rect {
        let (ux, uy, uw, _) = self.surface.usable_rect();
        let h = self.menubar_height().min(self.surface.height);
        let off = self.menubar_offset_spring.position_px();
        if off <= -(h as i32) {
            return Rect::EMPTY;
        }
        let vis_h = ((h as i32) + off).max(0) as u32;
        Rect::new(ux, uy, uw, vis_h)
    }

    pub fn bottom_taskbar_rect(&self) -> Rect {
        let (ux, uy, uw, uh) = self.surface.usable_rect();
        let h = if self.surface.height >= 400 { 44 } else { 18 };
        let th = h.min(uh);
        Rect::new(ux, uy + uh - th, uw, th)
    }

    pub fn start_button_rect(&self) -> Rect {
        let bar = self.bottom_taskbar_rect();
        if bar.h < 22 {
            return Rect::new(bar.x + 2, bar.y + 2, 16, bar.h.saturating_sub(4));
        }
        Rect::new(bar.x + 8, bar.y + 5, 36, bar.h - 10)
    }

    pub fn desktop_icon_rect(&self, idx: usize) -> Rect {
        let (ux, uy, _, _) = self.surface.usable_rect();
        let wy = uy + self.menubar_height();
        Rect::new(ux + 24, wy + 22 + (idx as u32) * 84, 48, 48)
    }

    /// 頂部選單列右側輸入法切換膠囊座標（例如 `[速]` / `[倉]` / `[ABC]`）
    pub fn menubar_input_method_pill_rect(&self) -> Rect {
        let bar = self.top_menubar_rect();
        if bar.is_empty() {
            return Rect::EMPTY;
        }
        let clock_w = measure_text_width(tr(self.locale(), TextKey::ClockSample), 1);
        let clock_x = bar.right().saturating_sub(clock_w + 16);
        let badge_w = (measure_text_width(self.input_method.menubar_badge(), 1) + 16).max(32);
        Rect::new(
            clock_x.saturating_sub(badge_w + 10),
            bar.y + 5,
            badge_w,
            bar.h.saturating_sub(10),
        )
    }

    pub fn window_close_rect(win: &ManagedWindow) -> Rect {
        Rect::new(win.rect.right().saturating_sub(28), win.rect.y + 12, 12, 12)
    }

    pub fn window_minimize_rect(win: &ManagedWindow) -> Rect {
        Rect::new(win.rect.right().saturating_sub(48), win.rect.y + 12, 12, 12)
    }

    pub fn settings_language_button_rect(win: &ManagedWindow) -> Rect {
        Rect::new(win.rect.x + 22, win.rect.y + 68, win.rect.w.saturating_sub(44), 32)
    }

    pub fn settings_dialect_button_rect(win: &ManagedWindow) -> Rect {
        Rect::new(win.rect.x + 22, win.rect.y + 132, win.rect.w.saturating_sub(44), 32)
    }

    pub fn settings_ime_button_rect(win: &ManagedWindow) -> Rect {
        Rect::new(win.rect.x + 22, win.rect.y + 218, win.rect.w.saturating_sub(44), 32)
    }

    pub fn taskbar_app_pill_rect(&self, target_idx: usize) -> Rect {
        if target_idx >= BUILTIN_APPS.len() {
            return Rect::EMPTY;
        }
        let bot_bar = self.bottom_taskbar_rect();
        if bot_bar.h < 26 || bot_bar.w < 480 {
            return Rect::EMPTY;
        }
        let start_r = self.start_button_rect();
        let search_r = Rect::new(start_r.right() + 10, bot_bar.y + 6, 132, bot_bar.h - 12);
        let mut tx = search_r.right() + 14;
        let loc = self.locale();

        for (idx, &app) in BUILTIN_APPS.iter().enumerate() {
            let title = tr(loc, app.title_key());
            let pill_w = measure_text_width(title, 1) + 44;
            if tx + pill_w + 16 >= bot_bar.right() {
                return Rect::EMPTY;
            }
            let pr = Rect::new(tx, bot_bar.y + 5, pill_w, bot_bar.h - 10);
            if idx == target_idx {
                return pr;
            }
            tx += pill_w + 8;
        }
        Rect::EMPTY
    }

    pub fn all_apps_builtin_item_rect(&self, app: SystemAppId) -> Rect {
        let (x0, y0, w, _) = self.surface.usable_rect();
        let bot = self.bottom_taskbar_rect();
        let h = bot.y.saturating_sub(y0);
        let pad_x = (w / 24).max(24);
        let hdr_y = y0 + (h / 20).max(22);
        let h_lh = line_height_for_scale(2);
        let gap = (self.card_gap_spring.position_px().clamp(10, 28)) as u32;
        let grid_top = hdr_y + h_lh + 26;
        let bottom_nav_h = 26u32;
        let grid_h = h.saturating_sub((grid_top - y0) + bottom_nav_h + 10);
        if grid_h < 140 {
            return Rect::EMPTY;
        }
        let col_w = ((w.saturating_sub(pad_x * 2 + gap * 2)) / 3).clamp(220, 320);
        let slide_offset = lerp_i32_q16(40, 0, self.enter_progress_q16).max(0) as u32;

        let (cidx, ridx): (u32, u32) = match app {
            SystemAppId::Files => (0, 0),
            SystemAppId::Terminal => (0, 1),
            SystemAppId::Settings => (0, 2),
            SystemAppId::Security => (1, 0),
        };
        let stagger = cidx * (slide_offset / 3);
        let cx = x0 + pad_x + cidx * (col_w + gap) + slide_offset + stagger;
        let iy = grid_top + 48 + ridx * 38;
        Rect::new(cx + 12, iy.saturating_sub(4), col_w.saturating_sub(24), 34)
    }

    #[inline]
    fn window_visual_bounds(r: Rect) -> Rect {
        Rect::new(
            r.x.saturating_sub(18),
            r.y.saturating_sub(14),
            r.w.saturating_add(36),
            r.h.saturating_add(38),
        )
    }

    fn all_apps_tab_rects(&self) -> (Rect, Rect) {
        let (x0, y0, w, _) = self.surface.usable_rect();
        let bot = self.bottom_taskbar_rect();
        let h = bot.y.saturating_sub(y0);
        let pad_x = (w / 24).max(24);
        let hdr_y = y0 + (h / 20).max(22);
        let h_lh = line_height_for_scale(2);
        let loc = self.locale();
        let t1_w = measure_text_width(tr(loc, TextKey::AllAppsTab), 2);
        let t2_w = measure_text_width(tr(loc, TextKey::WidgetsTab), 2);
        (
            Rect::new(x0 + pad_x, hdr_y, t1_w, h_lh + 8),
            Rect::new(x0 + pad_x + t1_w + 32, hdr_y, t2_w, h_lh + 8),
        )
    }

    pub fn set_all_apps_open(&mut self, open: bool, dirty: &mut DirtyRegionSet) {
        if self.all_apps_open == open {
            return;
        }
        self.all_apps_open = open;
        let bar_h = self.menubar_height() as i32;
        if open {
            self.enter_progress_q16 = 0;
            self.menubar_offset_spring.set_target(-(bar_h + 4));
        } else {
            self.menubar_offset_spring.set_target(0);
        }
        dirty.mark_full();
    }

    pub fn hoist_window_menu(
        &mut self,
        menu: GlobalMenuBarExport,
        dirty: &mut DirtyRegionSet,
    ) {
        self.custom_hoisted_menu = Some(menu);
        if self.is_top_menubar_visible() {
            dirty.mark_dirty(self.top_menubar_rect());
        }
    }

    pub fn active_menubar_title(&self) -> &str {
        if let Some(ref ext) = self.custom_hoisted_menu {
            return ext.app_title_str();
        }
        let loc = self.locale();
        if let Some(win) = self.focused_window() {
            tr(loc, win.app.title_key())
        } else {
            tr(loc, TextKey::DesktopContext)
        }
    }

    pub fn set_trusted_overlay(
        &mut self,
        overlay: TrustedOverlayMsg,
        dirty: &mut DirtyRegionSet,
    ) {
        self.trusted_overlay = overlay;
        dirty.mark_full();
    }

    pub fn handle_input(&mut self, ev: InputEventMsg, dirty: &mut DirtyRegionSet) -> bool {
        if let InputEventMsg::ModalityChanged { active_mask } = ev {
            self.modalities = active_mask;
            self.policy = derive_shell_layout_policy(&self.surface, active_mask);
            let target_gap = match self.policy {
                ShellLayoutPolicy::FreeformDesktop => 14,
                ShellLayoutPolicy::TiledSplit | ShellLayoutPolicy::FullscreenStack => 20,
                ShellLayoutPolicy::KioskAutomotiveHmi => 24,
                ShellLayoutPolicy::Headless => 0,
            };
            self.card_gap_spring.set_target(target_gap);
            dirty.mark_full();
            return true;
        }

        if self.trusted_overlay.kind != TrustedOverlayKind::None
            && self.trusted_overlay.block_normal_input
        {
            return false;
        }

        match ev {
            InputEventMsg::PointerMove { x, y } => {
                let old_r = Rect::new(self.cursor_x.max(0) as u32, self.cursor_y.max(0) as u32, 22, 22);
                self.cursor_x = x.clamp(0, self.surface.width.saturating_sub(1) as i32);
                self.cursor_y = y.clamp(0, self.surface.height.saturating_sub(1) as i32);
                let new_r = Rect::new(self.cursor_x as u32, self.cursor_y as u32, 22, 22);
                dirty.mark_dirty(old_r);
                dirty.mark_dirty(new_r);

                if let Some((wid, grab_dx, grab_dy)) = self.dragging_win {
                    if let Some(slot) = self.windows.iter().position(|w| w.open && w.window_id == wid) {
                        let old_rect = self.windows[slot].rect;
                        let (ux, uy, uw, _) = self.surface.usable_rect();
                        let min_y = (uy + self.menubar_height()) as i32;
                        let max_y = (self.bottom_taskbar_rect().y.saturating_sub(38)) as i32;
                        let max_x = (ux + uw).saturating_sub(old_rect.w) as i32;
                        let nx = (self.cursor_x - grab_dx).clamp(ux as i32, max_x.max(ux as i32)) as u32;
                        let ny = (self.cursor_y - grab_dy).clamp(min_y, max_y.max(min_y)) as u32;
                        if nx != old_rect.x || ny != old_rect.y {
                            let new_rect = Rect::new(nx, ny, old_rect.w, old_rect.h);
                            self.windows[slot].rect = new_rect;
                            dirty.mark_dirty(Self::window_visual_bounds(old_rect));
                            dirty.mark_dirty(Self::window_visual_bounds(new_rect));
                        }
                    }
                }
                true
            }
            InputEventMsg::PointerButton {
                pressed: false,
                x,
                y,
                ..
            } => {
                let old_r = Rect::new(self.cursor_x.max(0) as u32, self.cursor_y.max(0) as u32, 22, 22);
                self.cursor_x = x.clamp(0, self.surface.width.saturating_sub(1) as i32);
                self.cursor_y = y.clamp(0, self.surface.height.saturating_sub(1) as i32);
                self.dragging_win = None;
                dirty.mark_dirty(old_r);
                dirty.mark_dirty(Rect::new(self.cursor_x as u32, self.cursor_y as u32, 22, 22));
                true
            }
            InputEventMsg::PointerButton {
                button: 1,
                pressed: true,
                x,
                y,
            } => {
                self.cursor_x = x.clamp(0, self.surface.width.saturating_sub(1) as i32);
                self.cursor_y = y.clamp(0, self.surface.height.saturating_sub(1) as i32);
                if self.is_top_menubar_visible()
                    && self.menubar_input_method_pill_rect().contains_point(x, y)
                {
                    self.cycle_input_method(dirty);
                }
                true
            }
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x,
                y,
            } => {
                let old_cur = Rect::new(self.cursor_x.max(0) as u32, self.cursor_y.max(0) as u32, 22, 22);
                self.cursor_x = x.clamp(0, self.surface.width.saturating_sub(1) as i32);
                self.cursor_y = y.clamp(0, self.surface.height.saturating_sub(1) as i32);
                dirty.mark_dirty(old_cur);
                self.dragging_win = None;

                // 1. 左下角 Taskbar 啟動按鈕 -> 切換 All Apps 並自動收起／滑出頂部選單列
                if self.start_button_rect().contains_point(x, y) {
                    self.set_all_apps_open(!self.all_apps_open, dirty);
                    return true;
                }

                // 2. 底部 Taskbar 應用程式膠囊按鈕 -> 啟動、聚焦或最小化切換
                for (idx, &app) in BUILTIN_APPS.iter().enumerate() {
                    if self.taskbar_app_pill_rect(idx).contains_point(x, y) {
                        if !self.all_apps_open {
                            if let Some(fw) = self.focused_window().copied() {
                                if fw.app == app {
                                    self.minimize_window(fw.window_id, dirty);
                                    return true;
                                }
                            }
                        }
                        self.launch_or_focus_app(app, dirty);
                        return true;
                    }
                }

                // 3. 頂部選單列右側輸入法膠囊（如 [速] / [倉] / [ABC]）-> 僅切換鍵盤輸入法，不改變顯示語言
                if self.is_top_menubar_visible()
                    && self.menubar_input_method_pill_rect().contains_point(x, y)
                {
                    self.cycle_input_method(dirty);
                    return true;
                }

                // 4. All Apps 總覽頁面互動（分頁切換、點擊卡片內應用程式啟動）
                if self.all_apps_open {
                    let (t1_r, t2_r) = self.all_apps_tab_rects();
                    if t1_r.contains_point(x, y) && self.widgets_tab_active {
                        self.widgets_tab_active = false;
                        dirty.mark_full();
                        return true;
                    }
                    if t2_r.contains_point(x, y) && !self.widgets_tab_active {
                        self.widgets_tab_active = true;
                        dirty.mark_full();
                        return true;
                    }
                    if !self.widgets_tab_active {
                        for &app in &BUILTIN_APPS {
                            if self.all_apps_builtin_item_rect(app).contains_point(x, y) {
                                self.launch_or_focus_app(app, dirty);
                                return true;
                            }
                        }
                    }
                    return true;
                }

                // 5. 已開啟視窗互動（關閉、最小化、標題列拖曳、系統設定語言／方言／輸入法按鈕）
                let mut zi = self.z_len;
                while zi > 0 {
                    zi -= 1;
                    let slot = self.z_order[zi] as usize;
                    let wcopy = self.windows[slot];
                    if !wcopy.open || wcopy.minimized || !wcopy.rect.contains_point(x, y) {
                        continue;
                    }
                    if Self::window_close_rect(&wcopy).contains_point(x, y) {
                        self.close_window(wcopy.window_id, dirty);
                        return true;
                    }
                    if Self::window_minimize_rect(&wcopy).contains_point(x, y) {
                        self.minimize_window(wcopy.window_id, dirty);
                        return true;
                    }
                    self.promote_slot_to_top(slot as u8);
                    if y < (wcopy.rect.y + 38) as i32 {
                        self.dragging_win = Some((
                            wcopy.window_id,
                            x - wcopy.rect.x as i32,
                            y - wcopy.rect.y as i32,
                        ));
                    } else if wcopy.app == SystemAppId::Settings {
                        if Self::settings_language_button_rect(&wcopy).contains_point(x, y) {
                            let next_loc = self.locale().toggle_next();
                            self.lang_profile.set_written_locale(next_loc);
                        } else if Self::settings_dialect_button_rect(&wcopy).contains_point(x, y) {
                            self.lang_profile.cycle_dialect_in_current_locale();
                        } else if Self::settings_ime_button_rect(&wcopy).contains_point(x, y) {
                            self.input_method = self.input_method.cycle_next();
                        }
                    }
                    dirty.mark_full();
                    return true;
                }

                // 6. 桌面左側系統圖示點擊 -> 開啟視窗
                for (idx, &app) in BUILTIN_APPS.iter().enumerate() {
                    if self.desktop_icon_rect(idx).contains_point(x, y) {
                        self.launch_or_focus_app(app, dirty);
                        return true;
                    }
                }

                dirty.mark_dirty(Rect::new(self.cursor_x as u32, self.cursor_y as u32, 22, 22));
                true
            }
            InputEventMsg::SemanticNav { action } => {
                match action {
                    NavAction::ToggleAllApps => {
                        self.set_all_apps_open(!self.all_apps_open, dirty);
                    }
                    NavAction::Home | NavAction::Back => {
                        self.set_all_apps_open(false, dirty);
                    }
                    NavAction::Right | NavAction::Left if self.all_apps_open => {
                        self.focused_group ^= 1;
                        dirty.mark_full();
                    }
                    NavAction::Confirm if self.all_apps_open && !self.widgets_tab_active => {
                        let app = if self.focused_group == 0 {
                            SystemAppId::Settings
                        } else {
                            SystemAppId::Security
                        };
                        self.launch_or_focus_app(app, dirty);
                    }
                    _ => {}
                }
                true
            }
            _ => true,
        }
    }

    /// 推進非線性動畫並僅標記實際變動之局部髒矩形（返回桌面時僅重繪頂部 32px 選單列滑入區，減少 95% 像素重繪）
    pub fn step_animations(
        &mut self,
        dt_ms: u32,
        enter_duration_ms: u32,
        elapsed_ms: u32,
        dirty: &mut DirtyRegionSet,
    ) -> bool {
        let mut cards_moving = false;
        let mut menubar_moving = false;

        if self.all_apps_open && self.enter_progress_q16 < Q16_ONE {
            let dur = enter_duration_ms.max(1);
            let raw_t = (((elapsed_ms.min(dur) as u64) * (Q16_ONE as u64)) / (dur as u64)) as i32;
            self.enter_progress_q16 = ease_out_quart_q16(raw_t);
            cards_moving = true;
        }
        if !self.menubar_offset_spring.is_settled() {
            self.menubar_offset_spring.step_ms(dt_ms);
            menubar_moving = true;
        }
        if !self.scroll_x_spring.is_settled() {
            self.scroll_x_spring.step_ms(dt_ms);
            cards_moving = true;
        }
        if !self.card_gap_spring.is_settled() {
            self.card_gap_spring.step_ms(dt_ms);
            cards_moving = true;
        }

        let (ux, uy, uw, _) = self.surface.usable_rect();
        if cards_moving && self.all_apps_open {
            // 僅重繪底部 Taskbar 以上之內容區，跳過靜止之底部 Taskbar
            let bot_y = self.bottom_taskbar_rect().y;
            dirty.mark_dirty(Rect::new(ux, uy, uw, bot_y.saturating_sub(uy)));
        } else if menubar_moving {
            // 僅重繪頂部 32px 選單列滑出／收合區域
            dirty.mark_dirty(Rect::new(ux, uy, uw, self.menubar_height() + 4));
        } else if cards_moving {
            dirty.mark_full();
        }

        (self.all_apps_open && self.enter_progress_q16 < Q16_ONE)
            || !self.menubar_offset_spring.is_settled()
            || !self.scroll_x_spring.is_settled()
            || !self.card_gap_spring.is_settled()
    }

    pub fn build_scene<'a>(&'a self, scene: &mut SceneBuilder<'a>) {
        scene.clear(LiberatePalette::DEEP_CANVAS);
        if self.policy == ShellLayoutPolicy::Headless {
            return;
        }

        let (ux, uy, uw, uh) = self.surface.usable_rect();
        if uw < 48 || uh < 32 {
            scene.solid_rect(Rect::new(ux, uy, uw, uh), LiberatePalette::PRIMARY);
            return;
        }

        if self.trusted_overlay.kind != TrustedOverlayKind::None {
            self.build_trusted_overlay_scene(scene, ux, uy, uw, uh);
            return;
        }

        let dim = if self.all_apps_open { 112 } else { 0 };
        scene.aurora_backdrop(Rect::new(ux, uy, uw, uh), dim);

        let bot_bar = self.bottom_taskbar_rect();

        if self.all_apps_open {
            if uw >= 480 && uh >= 320 {
                self.build_all_apps_overview(scene, ux, uy, uw, bot_bar.y.saturating_sub(uy));
            }
        } else if uw >= 480 && uh >= 320 {
            let work_top = uy + self.menubar_height();
            let work_h = bot_bar.y.saturating_sub(work_top);
            self.build_desktop_workspace(scene, ux, work_top, uw, work_h);
        }

        if self.is_top_menubar_visible() {
            self.build_top_menubar(scene);
        }

        self.build_bottom_taskbar(scene, bot_bar);

        if self.modalities.contains(InputModalityMask::POINTER) && uw >= 240 && uh >= 160 {
            scene.icon(
                self.cursor_x.max(0) as u32,
                self.cursor_y.max(0) as u32,
                18,
                UiIconKind::PointerCursor,
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 255),
            );
        }
    }

    fn build_top_menubar<'a>(&'a self, scene: &mut SceneBuilder<'a>) {
        let bar = self.top_menubar_rect();
        if bar.is_empty() {
            return;
        }
        scene.alpha_rect(bar, RgbaColor::rgba(0x21, 0x20, 0x3A, 192));
        scene.alpha_rect(
            Rect::new(bar.x, bar.bottom().saturating_sub(1), bar.w, 1),
            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 54),
        );

        if bar.h < 22 || bar.w < 480 {
            return;
        }
        let loc = self.locale();
        let lh = line_height_for_scale(1);
        let ty = bar.y + (bar.h.saturating_sub(lh)) / 2;

        let clock_str = tr(loc, TextKey::ClockSample);
        let clock_w = measure_text_width(clock_str, 1);
        let clock_x = bar.right().saturating_sub(clock_w + 16);
        let ime_r = self.menubar_input_method_pill_rect();
        let right_tray_left = ime_r.x.saturating_sub(106);

        scene.icon(
            bar.x + 12,
            bar.y + (bar.h - 16) / 2,
            16,
            UiIconKind::LiberateTiles,
            RgbaColor::from_rgb(LiberatePalette::SECONDARY, 255),
        );

        let mut mx = bar.x + 38;
        let ctx_title = self.active_menubar_title();
        scene.text(mx, ty, 1, ctx_title, LiberatePalette::PURE_WHITE);
        mx += measure_text_width(ctx_title, 1) + 12;

        if let Some(ref ext) = self.custom_hoisted_menu {
            let b_key = match ext.origin {
                AppPersonalityOrigin::NativeLiberate => TextKey::BadgeNative,
                AppPersonalityOrigin::WindowsPe32Plus => TextKey::BadgeWin32,
                AppPersonalityOrigin::LinuxElf64 => TextKey::BadgeLinux,
                AppPersonalityOrigin::ClassicMac68k => TextKey::BadgeMac68k,
            };
            let btxt = tr(loc, b_key);
            let bw = measure_text_width(btxt, 1) + 12;
            scene.rounded_rect(
                Rect::new(mx, bar.y + 5, bw, bar.h - 10),
                6,
                RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, 168),
            );
            scene.text(mx + 6, ty, 1, btxt, LiberatePalette::SOFT_CREAM);
            mx += bw + 16;

            for i in 0..(ext.item_count as usize) {
                let lbl = ext.items[i].label_str();
                let lw = measure_text_width(lbl, 1);
                if mx + lw >= right_tray_left {
                    break;
                }
                scene.text(mx, ty, 1, lbl, LiberatePalette::SURFACE_MIST);
                mx += lw + 16;
            }
        } else {
            if self.focused_window().is_some() {
                let btxt = tr(loc, TextKey::BadgeNative);
                let bw = measure_text_width(btxt, 1) + 12;
                scene.rounded_rect(
                    Rect::new(mx, bar.y + 5, bw, bar.h - 10),
                    6,
                    RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, 155),
                );
                scene.text(mx + 6, ty, 1, btxt, LiberatePalette::SOFT_CREAM);
                mx += bw + 16;
            } else {
                mx += 6;
            }

            for mkey in [
                TextKey::MenuFile,
                TextKey::MenuEdit,
                TextKey::MenuView,
                TextKey::MenuWindow,
                TextKey::MenuHelp,
            ] {
                let lbl = tr(loc, mkey);
                let lw = measure_text_width(lbl, 1);
                if mx + lw >= right_tray_left {
                    break;
                }
                scene.text(mx, ty, 1, lbl, LiberatePalette::SURFACE_MIST);
                mx += lw + 16;
            }
        }

        // 右側：時鐘、macOS 風格鍵盤輸入法鍵帽圖示（如 [速] / [倉] / [ABC]）及快速控制圖示
        scene.text(clock_x, ty, 1, clock_str, LiberatePalette::PURE_WHITE);

        scene.rounded_rect(ime_r, 6, RgbaColor::rgba(0x32, 0x30, 0x54, 210));
        scene.rounded_border(
            ime_r,
            6,
            1,
            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 115),
        );
        let ibadge = self.input_method.menubar_badge();
        let ib_w = measure_text_width(ibadge, 1);
        scene.text(
            ime_r.x + (ime_r.w.saturating_sub(ib_w)) / 2,
            ty,
            1,
            ibadge,
            LiberatePalette::PURE_WHITE,
        );

        let icon_y = bar.y + (bar.h - 15) / 2;
        let ic_color = RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 235);
        scene.icon(ime_r.x.saturating_sub(24), icon_y, 15, UiIconKind::ControlSliders, ic_color);
        scene.icon(ime_r.x.saturating_sub(46), icon_y, 15, UiIconKind::VolumeWave, ic_color);
        scene.icon(ime_r.x.saturating_sub(68), icon_y, 15, UiIconKind::WifiSignal, ic_color);
        scene.icon(ime_r.x.saturating_sub(90), icon_y, 15, UiIconKind::SearchGlass, ic_color);
    }

    fn build_desktop_workspace<'a>(
        &'a self,
        scene: &mut SceneBuilder<'a>,
        wx: u32,
        wy: u32,
        _ww: u32,
        wh: u32,
    ) {
        let loc = self.locale();
        for (idx, &app) in BUILTIN_APPS.iter().enumerate() {
            let sq = self.desktop_icon_rect(idx);
            if sq.bottom() + 26 >= wy + wh {
                break;
            }
            let tint = app.accent_tint();
            scene.drop_shadow(sq, 12, 8, 3, RgbaColor::rgba(0x09, 0x08, 0x14, 96));
            scene.rounded_gradient(
                sq,
                12,
                tint.lerp(LiberatePalette::PURE_WHITE, 36),
                tint,
                236,
            );
            scene.rounded_border(
                sq,
                12,
                1,
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 76),
            );
            let glyph_c = if app == SystemAppId::Terminal {
                LiberatePalette::SECONDARY
            } else {
                LiberatePalette::PURE_WHITE
            };
            scene.icon(
                sq.x + 13,
                sq.y + 13,
                22,
                app.icon_kind(),
                RgbaColor::from_rgb(glyph_c, 250),
            );

            let label = tr(loc, app.title_key());
            let lw = measure_text_width(label, 1);
            let lx = (sq.x + sq.w / 2).saturating_sub(lw / 2).max(wx + 6);
            scene.text(lx, sq.bottom() + 4, 1, label, LiberatePalette::PURE_WHITE);
        }

        let top_wid = self.focused_window().map(|w| w.window_id).unwrap_or(0);
        for zi in 0..self.z_len {
            let win = &self.windows[self.z_order[zi] as usize];
            if !win.open || win.minimized {
                continue;
            }
            self.build_real_app_window(scene, win, win.window_id == top_wid);
        }
    }

    fn build_real_app_window<'a>(
        &'a self,
        scene: &mut SceneBuilder<'a>,
        win: &ManagedWindow,
        is_focused: bool,
    ) {
        let loc = self.locale();
        let r = win.rect;
        scene.drop_shadow(
            r,
            12,
            if is_focused { 16 } else { 10 },
            5,
            RgbaColor::rgba(0x07, 0x06, 0x12, if is_focused { 138 } else { 96 }),
        );
        scene.rounded_rect(
            r,
            12,
            RgbaColor::rgba(0x1D, 0x1C, 0x32, if is_focused { 242 } else { 216 }),
        );

        let title = tr(loc, win.app.title_key());
        scene.icon(
            r.x + 16,
            r.y + 11,
            16,
            win.app.icon_kind(),
            RgbaColor::from_rgb(LiberatePalette::SECONDARY, 245),
        );
        scene.text(r.x + 40, r.y + 10, 1, title, LiberatePalette::PURE_WHITE);

        let min_r = Self::window_minimize_rect(win);
        let cls_r = Self::window_close_rect(win);
        scene.rounded_rect(
            min_r,
            6,
            RgbaColor::from_rgb(LiberatePalette::SECONDARY, 225),
        );
        scene.rounded_rect(
            cls_r,
            6,
            RgbaColor::from_rgb(LiberatePalette::ALERT_CRIMSON, 230),
        );

        scene.alpha_rect(
            Rect::new(r.x + 1, r.y + 38, r.w - 2, 1),
            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 46),
        );

        let bx = r.x + 22;
        let by = r.y + 46;
        match win.app {
            SystemAppId::Settings => {
                // 1. 系統顯示語言（書面介面）
                scene.text(
                    bx,
                    by,
                    1,
                    tr(loc, TextKey::SettingsLangLabel),
                    LiberatePalette::SURFACE_MIST,
                );
                let lbtn = Self::settings_language_button_rect(win);
                scene.rounded_rect(
                    lbtn,
                    9,
                    RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, 185),
                );
                scene.rounded_border(
                    lbtn,
                    9,
                    1,
                    RgbaColor::from_rgb(LiberatePalette::SECONDARY, 190),
                );
                scene.text(
                    lbtn.x + 14,
                    lbtn.y + 7,
                    1,
                    tr(loc, TextKey::SettingsLangCurrentName),
                    LiberatePalette::PURE_WHITE,
                );
                let lact = tr(loc, TextKey::SettingsSwitchAction);
                let law = measure_text_width(lact, 1);
                scene.text(
                    lbtn.right().saturating_sub(law + 14),
                    lbtn.y + 7,
                    1,
                    lact,
                    LiberatePalette::SECONDARY,
                );

                // 2. 語音助理及 AI 方言
                scene.text(
                    bx,
                    r.y + 110,
                    1,
                    tr(loc, TextKey::SettingsDialectLabel),
                    LiberatePalette::SURFACE_MIST,
                );
                let dbtn = Self::settings_dialect_button_rect(win);
                scene.rounded_rect(
                    dbtn,
                    9,
                    RgbaColor::from_rgb(LiberatePalette::PRIMARY, 225),
                );
                scene.rounded_border(
                    dbtn,
                    9,
                    1,
                    RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 115),
                );
                scene.text(
                    dbtn.x + 14,
                    dbtn.y + 7,
                    1,
                    self.dialect().display_name(),
                    LiberatePalette::SOFT_CREAM,
                );
                let dact = tr(loc, TextKey::SettingsDialectSwitchAction);
                let daw = measure_text_width(dact, 1);
                scene.text(
                    dbtn.right().saturating_sub(daw + 14),
                    dbtn.y + 7,
                    1,
                    dact,
                    LiberatePalette::SECONDARY,
                );
                scene.text(
                    bx,
                    dbtn.bottom() + 4,
                    1,
                    tr(loc, TextKey::SettingsDialectNote),
                    LiberatePalette::SURFACE_MIST,
                );

                // 3. 鍵盤輸入法（與頂部選單列同步）
                scene.text(
                    bx,
                    r.y + 196,
                    1,
                    tr(loc, TextKey::SettingsImeLabel),
                    LiberatePalette::SURFACE_MIST,
                );
                let ibtn = Self::settings_ime_button_rect(win);
                scene.rounded_rect(ibtn, 9, RgbaColor::rgba(0x2A, 0x28, 0x48, 220));
                scene.rounded_border(
                    ibtn,
                    9,
                    1,
                    RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 105),
                );
                scene.text(
                    ibtn.x + 14,
                    ibtn.y + 7,
                    1,
                    self.input_method.display_name(),
                    LiberatePalette::PURE_WHITE,
                );
                let iact = tr(loc, TextKey::SettingsImeSwitchAction);
                let iaw = measure_text_width(iact, 1);
                scene.text(
                    ibtn.right().saturating_sub(iaw + 14),
                    ibtn.y + 7,
                    1,
                    iact,
                    LiberatePalette::SECONDARY,
                );

                if ibtn.bottom() + 56 < r.bottom() {
                    scene.text(
                        bx,
                        ibtn.bottom() + 14,
                        1,
                        tr(loc, TextKey::SettingsBackendLabel),
                        LiberatePalette::SURFACE_MIST,
                    );
                    scene.text(
                        bx,
                        ibtn.bottom() + 34,
                        1,
                        self.telemetry.backend_tier.label(),
                        LiberatePalette::PURE_WHITE,
                    );
                }
            }
            SystemAppId::Files => {
                scene.text(
                    bx,
                    by,
                    1,
                    tr(loc, TextKey::FilesVfsHeader),
                    LiberatePalette::SECONDARY,
                );
                for (i, stream_path) in [
                    "/sys/mdm.state  (:lockmsg)",
                    "/sys/cloud.bak  (:wallpaper, :digest)",
                ]
                .iter()
                .enumerate()
                {
                    let row = Rect::new(bx, by + 30 + (i as u32) * 36, r.w.saturating_sub(44), 30);
                    scene.rounded_rect(row, 8, RgbaColor::rgba(0x28, 0x27, 0x44, 175));
                    scene.icon(
                        row.x + 10,
                        row.y + 7,
                        16,
                        UiIconKind::FolderGlyph,
                        RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, 240),
                    );
                    scene.text(row.x + 34, row.y + 6, 1, stream_path, LiberatePalette::PURE_WHITE);
                }
                scene.text(
                    bx,
                    by + 112,
                    1,
                    tr(loc, TextKey::FilesStreamEncrypted),
                    LiberatePalette::SURFACE_MIST,
                );
            }
            SystemAppId::Security => {
                scene.text(
                    bx,
                    by,
                    1,
                    tr(loc, TextKey::SecurityIommuHeader),
                    LiberatePalette::SECONDARY,
                );
                scene.text(
                    bx,
                    by + 24,
                    1,
                    self.telemetry.iommu_mode_name,
                    LiberatePalette::PURE_WHITE,
                );
                scene.text(
                    bx,
                    by + 58,
                    1,
                    tr(loc, TextKey::SecurityMdmHeader),
                    LiberatePalette::SECONDARY,
                );
                scene.text(
                    bx,
                    by + 82,
                    1,
                    tr(loc, TextKey::SecurityActiveEnforced),
                    LiberatePalette::SOFT_CREAM,
                );
            }
            SystemAppId::Terminal => {
                scene.text(
                    bx,
                    by,
                    1,
                    tr(loc, TextKey::TerminalWelcome),
                    LiberatePalette::SECONDARY,
                );
                scene.text(
                    bx,
                    by + 26,
                    1,
                    self.telemetry.arch_name,
                    LiberatePalette::PURE_WHITE,
                );
                scene.text(
                    bx + 90,
                    by + 26,
                    1,
                    self.telemetry.firmware_name,
                    LiberatePalette::SOFT_CREAM,
                );
                scene.text(
                    bx,
                    by + 56,
                    1,
                    self.terminal_last_cmd,
                    LiberatePalette::SECONDARY,
                );
                scene.text(
                    bx,
                    by + 82,
                    1,
                    tr(loc, TextKey::TerminalPromptHint),
                    LiberatePalette::SURFACE_MIST,
                );
            }
        }

        scene.rounded_border(
            r,
            12,
            1,
            RgbaColor::from_rgb(
                if is_focused {
                    LiberatePalette::SURFACE_MIST
                } else {
                    LiberatePalette::PRIMARY
                },
                if is_focused { 88 } else { 54 },
            ),
        );
    }

    fn build_bottom_taskbar<'a>(&'a self, scene: &mut SceneBuilder<'a>, bot_bar: Rect) {
        scene.alpha_rect(bot_bar, RgbaColor::rgba(0x1C, 0x1B, 0x32, 218));
        scene.alpha_rect(
            Rect::new(bot_bar.x, bot_bar.y, bot_bar.w, 1),
            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 64),
        );

        if bot_bar.h < 26 || bot_bar.w < 480 {
            return;
        }

        let loc = self.locale();
        let lh = line_height_for_scale(1);

        let start_r = self.start_button_rect();
        let (start_bg, start_ic) = if self.all_apps_open {
            (
                RgbaColor::from_rgb(LiberatePalette::SECONDARY, 242),
                RgbaColor::from_rgb(LiberatePalette::DEEP_CANVAS, 255),
            )
        } else {
            (
                RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, 178),
                RgbaColor::from_rgb(LiberatePalette::SECONDARY, 255),
            )
        };
        scene.rounded_rect(start_r, 9, start_bg);
        scene.rounded_border(
            start_r,
            9,
            1,
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 72),
        );
        scene.icon(
            start_r.x + (start_r.w - 18) / 2,
            start_r.y + (start_r.h - 18) / 2,
            18,
            UiIconKind::LiberateTiles,
            start_ic,
        );

        let search_txt = tr(loc, TextKey::SearchPlaceholder);
        let search_r = Rect::new(start_r.right() + 10, bot_bar.y + 6, 132, bot_bar.h - 12);
        scene.rounded_rect(search_r, 14, RgbaColor::rgba(0x12, 0x11, 0x22, 160));
        scene.rounded_border(
            search_r,
            14,
            1,
            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 44),
        );
        scene.icon(
            search_r.x + 12,
            search_r.y + (search_r.h - 14) / 2,
            14,
            UiIconKind::SearchGlass,
            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 215),
        );
        scene.text(
            search_r.x + 32,
            search_r.y + (search_r.h.saturating_sub(lh)) / 2,
            1,
            search_txt,
            LiberatePalette::SURFACE_MIST,
        );

        let mut tx = search_r.right() + 14;
        let focused_app = self.focused_window().map(|w| w.app);

        for &app in &BUILTIN_APPS {
            let title = tr(loc, app.title_key());
            let pill_w = measure_text_width(title, 1) + 44;
            if tx + pill_w + 16 >= bot_bar.right() {
                break;
            }
            let pr = Rect::new(tx, bot_bar.y + 5, pill_w, bot_bar.h - 10);
            let is_open = self.windows.iter().any(|w| w.open && w.app == app);
            let is_focused = !self.all_apps_open && focused_app == Some(app);

            if is_focused {
                scene.rounded_rect(pr, 9, RgbaColor::rgba(0x63, 0x4F, 0xA2, 148));
                scene.rounded_border(
                    pr,
                    9,
                    1,
                    RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 68),
                );
            } else if is_open {
                scene.rounded_rect(pr, 9, RgbaColor::rgba(0x2C, 0x2B, 0x4B, 118));
            }

            scene.icon(
                pr.x + 11,
                pr.y + (pr.h - 16) / 2,
                16,
                app.icon_kind(),
                RgbaColor::from_rgb(
                    if is_focused {
                        LiberatePalette::SECONDARY
                    } else {
                        LiberatePalette::SURFACE_MIST
                    },
                    245,
                ),
            );
            scene.text(
                pr.x + 33,
                pr.y + (pr.h.saturating_sub(lh)) / 2,
                1,
                title,
                LiberatePalette::PURE_WHITE,
            );

            if is_focused {
                scene.rounded_rect(
                    Rect::new(pr.x + pill_w / 2 - 9, bot_bar.bottom() - 4, 18, 3),
                    1,
                    RgbaColor::from_rgb(LiberatePalette::SECONDARY, 255),
                );
            } else if is_open {
                scene.rounded_rect(
                    Rect::new(pr.x + pill_w / 2 - 3, bot_bar.bottom() - 4, 6, 3),
                    1,
                    RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 185),
                );
            }
            tx += pill_w + 8;
        }
        // 右端保持簡潔乾淨，不再繪製對使用者無意義之「桌面模式」標籤
    }

    fn build_all_apps_overview<'a>(
        &'a self,
        scene: &mut SceneBuilder<'a>,
        x0: u32,
        y0: u32,
        w: u32,
        h: u32,
    ) {
        let loc = self.locale();
        let pad_x = (w / 24).max(24);
        let hdr_y = y0 + (h / 20).max(22);

        let all_apps_str = tr(loc, TextKey::AllAppsTab);
        let widgets_str = tr(loc, TextKey::WidgetsTab);
        let h_lh = line_height_for_scale(2);

        let tab1_w = measure_text_width(all_apps_str, 2);
        let tab2_w = measure_text_width(widgets_str, 2);
        let (t1_fg, t2_fg, ul_x, ul_w) = if self.widgets_tab_active {
            (
                LiberatePalette::SURFACE_MIST,
                LiberatePalette::PURE_WHITE,
                x0 + pad_x + tab1_w + 32,
                tab2_w,
            )
        } else {
            (
                LiberatePalette::PURE_WHITE,
                LiberatePalette::SURFACE_MIST,
                x0 + pad_x,
                tab1_w,
            )
        };
        scene.text(x0 + pad_x, hdr_y, 2, all_apps_str, t1_fg);
        scene.text(x0 + pad_x + tab1_w + 32, hdr_y, 2, widgets_str, t2_fg);
        scene.rounded_rect(
            Rect::new(ul_x, hdr_y + h_lh + 4, ul_w, 4),
            2,
            RgbaColor::from_rgb(LiberatePalette::SECONDARY, 250),
        );

        if w >= 700 {
            let hint = tr(loc, TextKey::FindSystemAppsHint);
            let sr_w = (measure_text_width(hint, 1) + 48).max(220);
            let sr = Rect::new(x0 + w - pad_x - sr_w, hdr_y + 2, sr_w, 32);
            scene.rounded_rect(sr, 16, RgbaColor::rgba(0x16, 0x15, 0x2A, 180));
            scene.rounded_border(
                sr,
                16,
                1,
                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 65),
            );
            scene.icon(
                sr.x + 12,
                sr.y + 9,
                14,
                UiIconKind::SearchGlass,
                RgbaColor::from_rgb(LiberatePalette::SECONDARY, 240),
            );
            scene.text(sr.x + 34, sr.y + 7, 1, hint, LiberatePalette::SURFACE_MIST);
        }

        let gap = (self.card_gap_spring.position_px().clamp(10, 28)) as u32;
        let grid_top = hdr_y + h_lh + 26;
        let bottom_nav_h = 26u32;
        let grid_h = h.saturating_sub((grid_top - y0) + bottom_nav_h + 10);
        if grid_h < 140 {
            return;
        }
        if self.widgets_tab_active {
            let wcard = Rect::new(x0 + pad_x, grid_top, (w - pad_x * 2).min(460), 150);
            scene.drop_shadow(wcard, 12, 12, 4, RgbaColor::rgba(0x08, 0x07, 0x13, 100));
            scene.rounded_rect(wcard, 12, RgbaColor::from_rgb(LiberatePalette::PRIMARY, 188));
            scene.rounded_border(
                wcard,
                12,
                1,
                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 72),
            );
            scene.text(
                wcard.x + 18,
                wcard.y + 16,
                1,
                tr(loc, TextKey::WidgetsEmptyHint),
                LiberatePalette::PURE_WHITE,
            );
            scene.text(
                wcard.x + 18,
                wcard.y + 48,
                1,
                self.telemetry.arch_name,
                LiberatePalette::SECONDARY,
            );
            scene.text(
                wcard.x + 104,
                wcard.y + 48,
                1,
                self.telemetry.firmware_name,
                LiberatePalette::SOFT_CREAM,
            );
            scene.text(
                wcard.x + 18,
                wcard.y + 78,
                1,
                self.telemetry.backend_tier.label(),
                LiberatePalette::SURFACE_MIST,
            );
            return;
        }

        let card_cols: u32 = if self.external_app_count > 0 { 3 } else { 2 };
        let col_w = ((w.saturating_sub(pad_x * 2 + gap * 2)) / 3).clamp(220, 320);
        let card_h = (grid_h * 3 / 4).clamp(160, 250);
        let slide_offset = lerp_i32_q16(40, 0, self.enter_progress_q16).max(0) as u32;

        for cidx in 0..card_cols {
            let stagger = cidx * (slide_offset / 3);
            let cx = x0 + pad_x + cidx * (col_w + gap) + slide_offset + stagger;
            let card_rect = Rect::new(cx, grid_top, col_w, card_h);
            let tint = match cidx {
                0 => LiberatePalette::PRIMARY,
                1 => LiberatePalette::STATUS_FOREST,
                _ => LiberatePalette::ACCENT_VIOLET,
            };

            scene.drop_shadow(card_rect, 12, 12, 4, RgbaColor::rgba(0x08, 0x07, 0x13, 100));
            scene.rounded_rect(card_rect, 12, RgbaColor::from_rgb(tint, 178));

            let is_focused = (cidx as u8) == self.focused_group;
            scene.rounded_border(
                card_rect,
                12,
                if is_focused { 2 } else { 1 },
                RgbaColor::from_rgb(
                    if is_focused {
                        LiberatePalette::SECONDARY
                    } else {
                        LiberatePalette::SURFACE_MIST
                    },
                    if is_focused { 245 } else { 64 },
                ),
            );

            let cat_key = match cidx {
                0 => TextKey::CatSystemTools,
                1 => TextKey::CatSecurityAdmin,
                _ => TextKey::CatInstalledApps,
            };
            scene.text(
                cx + 16,
                grid_top + 12,
                1,
                tr(loc, cat_key),
                if is_focused {
                    LiberatePalette::SECONDARY
                } else {
                    LiberatePalette::PURE_WHITE
                },
            );
            scene.alpha_rect(
                Rect::new(cx + 14, grid_top + 36, col_w.saturating_sub(28), 1),
                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 52),
            );

            if cidx == 0 {
                for (ri, app) in [
                    SystemAppId::Files,
                    SystemAppId::Terminal,
                    SystemAppId::Settings,
                ]
                .iter()
                .enumerate()
                {
                    let iy = grid_top + 48 + (ri as u32) * 38;
                    let ibox = Rect::new(cx + 16, iy, 26, 26);
                    scene.rounded_rect(ibox, 7, RgbaColor::from_rgb(app.accent_tint(), 235));
                    scene.icon(
                        ibox.x + 5,
                        ibox.y + 5,
                        16,
                        app.icon_kind(),
                        RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 250),
                    );
                    scene.text(
                        cx + 52,
                        iy + 4,
                        1,
                        tr(loc, app.title_key()),
                        LiberatePalette::PURE_WHITE,
                    );
                }
            } else if cidx == 1 {
                let app = SystemAppId::Security;
                let iy = grid_top + 48;
                let ibox = Rect::new(cx + 16, iy, 26, 26);
                scene.rounded_rect(ibox, 7, RgbaColor::from_rgb(app.accent_tint(), 235));
                scene.icon(
                    ibox.x + 5,
                    ibox.y + 5,
                    16,
                    app.icon_kind(),
                    RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 250),
                );
                scene.text(
                    cx + 52,
                    iy + 4,
                    1,
                    tr(loc, app.title_key()),
                    LiberatePalette::PURE_WHITE,
                );
            } else {
                for ei in 0..self.external_app_count.min(3) {
                    let ext = &self.external_apps[ei];
                    let iy = grid_top + 48 + (ei as u32) * 38;
                    let ibox = Rect::new(cx + 16, iy, 26, 26);
                    scene.rounded_rect(ibox, 7, RgbaColor::from_rgb(LiberatePalette::WARM_EARTH, 235));
                    scene.text(cx + 52, iy + 4, 1, ext.name_str(), LiberatePalette::PURE_WHITE);
                }
            }
        }

        // 僅保留纖細水平捲動膠囊軸，移除底下三個參考圖圓形按鈕
        let nav_y = y0 + h - 18;
        let track_rect = Rect::new(x0 + pad_x, nav_y, w - pad_x * 2, 6);
        scene.rounded_rect(track_rect, 3, RgbaColor::rgba(0x14, 0x13, 0x24, 165));
        let thumb_w = (track_rect.w / 2).max(60);
        scene.rounded_rect(
            Rect::new(track_rect.x, track_rect.y + 1, thumb_w, 4),
            2,
            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 195),
        );
    }

    fn build_trusted_overlay_scene<'a>(
        &'a self,
        scene: &mut SceneBuilder<'a>,
        ux: u32,
        uy: u32,
        uw: u32,
        uh: u32,
    ) {
        scene.solid_rect(Rect::new(ux, uy, uw, uh), LiberatePalette::PRIMARY);
        let banner_h = (uh / 5).clamp(18, 72);
        scene.solid_rect(
            Rect::new(ux, uy, uw, banner_h),
            LiberatePalette::ALERT_CRIMSON,
        );
        if uw >= 240 && uh >= 80 {
            let hdr_key = match self.trusted_overlay.kind {
                TrustedOverlayKind::MdmRemoteLock => TextKey::OverlayMdmLockTitle,
                TrustedOverlayKind::SafetyCriticalAlert => TextKey::OverlaySafetyTitle,
                _ => TextKey::OverlaySystemTitle,
            };
            let lh = line_height_for_scale(1);
            scene.text(
                ux + 20,
                uy + (banner_h.saturating_sub(lh)) / 2,
                1,
                tr(self.locale(), hdr_key),
                LiberatePalette::PURE_WHITE,
            );
            scene.text(
                ux + 20,
                uy + banner_h + 24,
                1,
                self.trusted_overlay.text_str(),
                LiberatePalette::SECONDARY,
            );
            scene.text(
                ux + 20,
                uy + uh.saturating_sub(30),
                1,
                "LB Kernel Hardware VRAM Epoch Isolated  |  © HKERX",
                LiberatePalette::SURFACE_MIST,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::ipc_proto::{SafeAreaInsets, ViewingDistanceClass};
    use services_compositor::ScanlineSink;

    struct TestFrameSink {
        w: u32,
        buf: [RgbColor; 160 * 120],
    }

    impl TestFrameSink {
        fn new() -> Self {
            Self {
                w: 160,
                buf: [RgbColor::rgb(0, 0, 0); 160 * 120],
            }
        }
    }

    impl ScanlineSink for TestFrameSink {
        fn write_rgb_strip(
            &mut self,
            x: u32,
            y: u32,
            pixels: &[RgbColor],
        ) -> Result<(), &'static str> {
            let idx = (y * self.w + x) as usize;
            self.buf[idx..idx + pixels.len()].copy_from_slice(pixels);
            Ok(())
        }

        fn flush(&mut self) {}
    }

    #[test]
    fn verify_clean_desktop_zero_fake_apps_and_start_button_launchpad_menubar() {
        let surf = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut shell = LiberateDesktopShell::new(
            surf,
            InputModalityMask::POINTER.union(InputModalityMask::HW_KEYBOARD),
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);

        assert_eq!(shell.installed_external_app_count(), 0);
        assert_eq!(shell.open_window_count(), 0);
        assert_eq!(shell.locale(), LocaleId::ZhHk);
        assert_eq!(shell.dialect(), DialectId::YueHk);
        assert_eq!(shell.input_method(), InputMethodId::Quick);
        assert_eq!(shell.active_menubar_title(), "桌面");
        assert!(!shell.is_all_apps_open());
        assert!(shell.is_top_menubar_visible());

        let start_btn = shell.start_button_rect();
        shell.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (start_btn.x + start_btn.w / 2) as i32,
                y: (start_btn.y + start_btn.h / 2) as i32,
            },
            &mut dirty,
        );
        assert!(shell.is_all_apps_open());
        for _ in 0..16 {
            shell.step_animations(40, 150, 150, &mut dirty);
        }
        assert!(!shell.is_top_menubar_visible());
    }

    #[test]
    fn verify_menubar_switches_input_method_only_not_display_language() {
        let surf = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut shell = LiberateDesktopShell::new(
            surf,
            InputModalityMask::POINTER.union(InputModalityMask::HW_KEYBOARD),
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);

        assert_eq!(shell.locale(), LocaleId::ZhHk);
        assert_eq!(shell.input_method(), InputMethodId::Quick);

        // 點擊頂部選單列右側輸入法膠囊：速成 -> 倉頡 -> 粵拼 -> ABC，驗證系統顯示語言始終維持繁體中文
        let ime_pill = shell.menubar_input_method_pill_rect();
        let px = (ime_pill.x + ime_pill.w / 2) as i32;
        let py = (ime_pill.y + ime_pill.h / 2) as i32;

        shell.handle_input(
            InputEventMsg::PointerButton { button: 0, pressed: true, x: px, y: py },
            &mut dirty,
        );
        assert_eq!(shell.input_method(), InputMethodId::Cangjie);
        assert_eq!(shell.locale(), LocaleId::ZhHk);
        assert_eq!(shell.active_menubar_title(), "桌面");

        shell.handle_input(
            InputEventMsg::PointerButton { button: 0, pressed: true, x: px, y: py },
            &mut dirty,
        );
        assert_eq!(shell.input_method(), InputMethodId::Jyutping);
        assert_eq!(shell.locale(), LocaleId::ZhHk);
    }

    #[test]
    fn verify_settings_language_and_dialect_selectors_cantonese_jeju_kansai() {
        let surf = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut shell = LiberateDesktopShell::new(
            surf,
            InputModalityMask::POINTER.union(InputModalityMask::HW_KEYBOARD),
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);

        let set_icon = shell.desktop_icon_rect(2);
        shell.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (set_icon.x + 20) as i32,
                y: (set_icon.y + 20) as i32,
            },
            &mut dirty,
        );
        assert_eq!(shell.open_window_count(), 1);
        assert_eq!(shell.active_menubar_title(), "系統設定");

        let win = *shell.focused_window().unwrap();
        let lang_btn = LiberateDesktopShell::settings_language_button_rect(&win);
        let dial_btn = LiberateDesktopShell::settings_dialect_button_rect(&win);
        let ime_btn = LiberateDesktopShell::settings_ime_button_rect(&win);

        // 點擊「系統設定」內之輸入法按鈕 -> 速成切換至倉頡，顯示語言維持不變
        shell.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (ime_btn.x + 24) as i32,
                y: (ime_btn.y + 12) as i32,
            },
            &mut dirty,
        );
        assert_eq!(shell.input_method(), InputMethodId::Cangjie);
        assert_eq!(shell.locale(), LocaleId::ZhHk);

        // 切換語言兩次至韓文 (ko-KR) 並選取濟州語 (jje-KR)
        for _ in 0..2 {
            shell.handle_input(
                InputEventMsg::PointerButton {
                    button: 0,
                    pressed: true,
                    x: (lang_btn.x + 24) as i32,
                    y: (lang_btn.y + 12) as i32,
                },
                &mut dirty,
            );
        }
        assert_eq!(shell.locale(), LocaleId::KoKr);
        shell.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (dial_btn.x + 24) as i32,
                y: (dial_btn.y + 12) as i32,
            },
            &mut dirty,
        );
        assert_eq!(shell.dialect(), DialectId::JjeKr);
        assert_eq!(shell.active_menubar_title(), "시스템 설정");

        // 再切換至日文 (ja-JP) 並選取關西腔 (ja-kansai)
        shell.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (lang_btn.x + 24) as i32,
                y: (lang_btn.y + 12) as i32,
            },
            &mut dirty,
        );
        shell.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (dial_btn.x + 24) as i32,
                y: (dial_btn.y + 12) as i32,
            },
            &mut dirty,
        );
        assert_eq!(shell.dialect(), DialectId::JaKansai);
        assert_eq!(shell.active_menubar_title(), "システム設定");
    }

    #[test]
    fn verify_multi_form_factor_modality_hot_switch_and_headless() {
        let headless_shell =
            LiberateDesktopShell::new(DisplaySurfaceInfo::headless(), InputModalityMask::empty());
        assert_eq!(headless_shell.layout_policy(), ShellLayoutPolicy::Headless);
        let mut hscene = SceneBuilder::new(LiberatePalette::DEEP_CANVAS);
        headless_shell.build_scene(&mut hscene);
        assert_eq!(hscene.command_count(), 0);

        let surf = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut shell = LiberateDesktopShell::new(
            surf,
            InputModalityMask::POINTER
                .union(InputModalityMask::HW_KEYBOARD)
                .union(InputModalityMask::TOUCH),
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);
        shell.handle_input(
            InputEventMsg::ModalityChanged {
                active_mask: InputModalityMask::TOUCH,
            },
            &mut dirty,
        );
        assert_eq!(shell.layout_policy(), ShellLayoutPolicy::TiledSplit);
        for _ in 0..15 {
            shell.step_animations(40, 150, 150, &mut dirty);
        }
        assert_eq!(shell.card_gap_px(), 20);

        let mut car_surf = DisplaySurfaceInfo::desktop_default(1280, 480, 32);
        car_surf.distance_class = ViewingDistanceClass::AutomotiveDash;
        car_surf.safe_insets = SafeAreaInsets::uniform(8);
        let car_shell = LiberateDesktopShell::new(
            car_surf,
            InputModalityMask::TOUCH.union(InputModalityMask::ROTARY_DIAL),
        );
        assert_eq!(car_shell.layout_policy(), ShellLayoutPolicy::KioskAutomotiveHmi);
    }

    #[test]
    fn verify_mdm_trusted_overlay_blocks_input_and_renders_alert_banner() {
        let surf = DisplaySurfaceInfo::desktop_default(160, 120, 32);
        let mut shell = LiberateDesktopShell::new(surf, InputModalityMask::NAV_FOCUS);
        let mut dirty = DirtyRegionSet::new(160, 120);
        let mut sink = TestFrameSink::new();

        shell.set_trusted_overlay(
            TrustedOverlayMsg::new(
                TrustedOverlayKind::MdmRemoteLock,
                true,
                2,
                "LOCKED BY HKERX MDM",
            ),
            &mut dirty,
        );
        assert!(!shell.handle_input(
            InputEventMsg::SemanticNav {
                action: NavAction::Right
            },
            &mut dirty
        ));

        let mut scene = SceneBuilder::new(LiberatePalette::DEEP_CANVAS);
        shell.build_scene(&mut scene);
        scene.present_dirty(&dirty, &mut sink).unwrap();
        assert_eq!(sink.buf[0], LiberatePalette::ALERT_CRIMSON);
    }

    #[test]
    fn verify_step13b3_all_apps_card_launch_taskbar_toggle_and_window_drag() {
        let surf = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut shell = LiberateDesktopShell::new(
            surf,
            InputModalityMask::POINTER.union(InputModalityMask::HW_KEYBOARD),
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);

        shell.set_all_apps_open(true, &mut dirty);
        for _ in 0..16 {
            shell.step_animations(40, 150, 150, &mut dirty);
        }
        let item_r = shell.all_apps_builtin_item_rect(SystemAppId::Settings);
        shell.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (item_r.x + 24) as i32,
                y: (item_r.y + 12) as i32,
            },
            &mut dirty,
        );
        assert!(!shell.is_all_apps_open());
        assert_eq!(shell.visible_window_count(), 1);

        let win0 = *shell.focused_window().unwrap();
        let grab_x = (win0.rect.x + 80) as i32;
        let grab_y = (win0.rect.y + 14) as i32;
        shell.handle_input(
            InputEventMsg::PointerButton { button: 0, pressed: true, x: grab_x, y: grab_y },
            &mut dirty,
        );
        shell.handle_input(
            InputEventMsg::PointerMove { x: grab_x + 60, y: grab_y + 40 },
            &mut dirty,
        );
        shell.handle_input(
            InputEventMsg::PointerButton { button: 0, pressed: false, x: grab_x + 60, y: grab_y + 40 },
            &mut dirty,
        );
        let win1 = *shell.focused_window().unwrap();
        assert_eq!(win1.rect.x, win0.rect.x + 60);
        assert_eq!(win1.rect.y, win0.rect.y + 40);

        let tb_pill = shell.taskbar_app_pill_rect(2);
        let px = (tb_pill.x + 20) as i32;
        let py = (tb_pill.y + 12) as i32;
        shell.handle_input(
            InputEventMsg::PointerButton { button: 0, pressed: true, x: px, y: py },
            &mut dirty,
        );
        assert_eq!(shell.visible_window_count(), 0);
        shell.handle_input(
            InputEventMsg::PointerButton { button: 0, pressed: true, x: px, y: py },
            &mut dirty,
        );
        assert_eq!(shell.visible_window_count(), 1);
    }
}
