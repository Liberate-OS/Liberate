// services/desktop-shell/src/lib.rs
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod jelly_bank;
pub mod terminal;

use jelly_bank::{JellyBank, JellyBtnId, JellyTargetSet};
use terminal::{
    TermLine, TermLineTone, TerminalKeyOutcome, unix_secs_to_local_parts, TerminalRuntimeView, TerminalState,
    KEY_DOWN, KEY_ESC, KEY_UP,
};

use abi::branding::{LiberatePalette, RgbColor, RgbaColor};
use abi::ipc_proto::{
    derive_shell_layout_policy, AppPersonalityOrigin, DisplaySurfaceInfo, GlobalMenuBarExport,
    InputEventMsg, InputModalityMask, LanguageProfilePayload, NavAction, ShellLayoutPolicy,
    HardwarePerfTier, TrustedOverlayKind, TrustedOverlayMsg, VisualEffectsConfig,
};
use services_compositor::{
    ease_out_back_subtle_q16, ease_out_quart_q16, lerp_i32_q16, lerp_unclamped_i32_q16,
    line_height_for_scale, measure_text_width, DirtyRegionSet, JellyParams, Rect,
    RenderBackendTier,
    SceneBuilder, Spring1D, UiIconKind, Q16_ONE,
};
use services_i18n::{
    perf_tier_key, tr, DialectId, InputMethodId, LanguageProfile, LocaleId, TextKey,
};

pub const MAX_EXTERNAL_APPS: usize = 12;
pub const MAX_OPEN_WINDOWS: usize = 6;
pub const MAX_WINDOW_GHOSTS: usize = 4;

/// 系統選單或終端機請求之電源動作（由核心主迴圈先安全落盤後執行）
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ShellPowerAction {
    None = 0,
    Reboot = 1,
    Shutdown = 2,
}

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
    pub const fn index(self) -> usize {
        self as usize
    }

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

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WinAnimKind {
    None = 0,
    OpeningPop = 1,
    UnminimizeFromTaskbar = 2,
    MaximizeOrRestore = 3,
}

#[inline]
fn interpolate_rect_q16(from: Rect, to: Rect, progress_q16: i32, allow_overshoot: bool) -> Rect {
    let f = if allow_overshoot {
        lerp_unclamped_i32_q16
    } else {
        lerp_i32_q16
    };
    let cx_from = (from.x as i32) * 2 + (from.w as i32);
    let cy_from = (from.y as i32) * 2 + (from.h as i32);
    let cx_to = (to.x as i32) * 2 + (to.w as i32);
    let cy_to = (to.y as i32) * 2 + (to.h as i32);

    let w = f(from.w as i32, to.w as i32, progress_q16).max(16);
    let h = f(from.h as i32, to.h as i32, progress_q16).max(14);
    let cx2 = f(cx_from, cx_to, progress_q16);
    let cy2 = f(cy_from, cy_to, progress_q16);

    let x = ((cx2 - w) / 2).max(0) as u32;
    let y = ((cy2 - h) / 2).max(0) as u32;
    Rect::new(x, y, w as u32, h as u32)
}

#[inline]
fn centered_scaled_rect(r: Rect, permille: u32, offset_y: i32) -> Rect {
    let nw = ((r.w * permille + 500) / 1000).max(24);
    let nh = ((r.h * permille + 500) / 1000).max(20);
    let nx = (r.x + r.w / 2).saturating_sub(nw / 2);
    let ny = ((r.y + r.h / 2) as i32 - (nh as i32) / 2 + offset_y).max(0) as u32;
    Rect::new(nx, ny, nw, nh)
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ManagedWindow {
    pub open: bool,
    pub minimized: bool,
    pub maximized: bool,
    pub window_id: u32,
    pub app: SystemAppId,
    pub rect: Rect,
    pub restore_rect: Rect,
    anim_kind: WinAnimKind,
    anim_from: Rect,
    anim_elapsed_ms: u16,
    anim_duration_ms: u16,
}

impl ManagedWindow {
    pub const fn empty() -> Self {
        Self {
            open: false,
            minimized: false,
            maximized: false,
            window_id: 0,
            app: SystemAppId::Files,
            rect: Rect::EMPTY,
            restore_rect: Rect::EMPTY,
            anim_kind: WinAnimKind::None,
            anim_from: Rect::EMPTY,
            anim_elapsed_ms: 0,
            anim_duration_ms: 0,
        }
    }

    #[inline]
    pub const fn is_animating(&self) -> bool {
        !matches!(self.anim_kind, WinAnimKind::None)
    }

    fn start_anim(&mut self, kind: WinAnimKind, from: Rect, duration_ms: u16, enabled: bool) {
        if !enabled || duration_ms == 0 || from.is_empty() {
            self.anim_kind = WinAnimKind::None;
            self.anim_elapsed_ms = 0;
            self.anim_duration_ms = 0;
            return;
        }
        self.anim_kind = kind;
        self.anim_from = from;
        self.anim_elapsed_ms = 0;
        self.anim_duration_ms = duration_ms;
    }

    fn cancel_anim(&mut self) {
        self.anim_kind = WinAnimKind::None;
        self.anim_elapsed_ms = 0;
        self.anim_duration_ms = 0;
    }

    fn step_anim(&mut self, dt_ms: u32) -> bool {
        if matches!(self.anim_kind, WinAnimKind::None) {
            return false;
        }
        let next = (self.anim_elapsed_ms as u32).saturating_add(dt_ms);
        if next >= self.anim_duration_ms as u32 {
            self.anim_elapsed_ms = self.anim_duration_ms;
            self.anim_kind = WinAnimKind::None;
            false
        } else {
            self.anim_elapsed_ms = next as u16;
            true
        }
    }

    pub fn current_display_rect(&self) -> Rect {
        if matches!(self.anim_kind, WinAnimKind::None) || self.anim_duration_ms == 0 {
            return self.rect;
        }
        let raw_t = (((self.anim_elapsed_ms as u64) * (Q16_ONE as u64))
            / (self.anim_duration_ms as u64)) as i32;
        match self.anim_kind {
            WinAnimKind::OpeningPop => {
                let eased = ease_out_back_subtle_q16(raw_t);
                interpolate_rect_q16(self.anim_from, self.rect, eased, true)
            }
            WinAnimKind::UnminimizeFromTaskbar | WinAnimKind::MaximizeOrRestore => {
                let eased = ease_out_quart_q16(raw_t);
                interpolate_rect_q16(self.anim_from, self.rect, eased, false)
            }
            WinAnimKind::None => self.rect,
        }
    }

    pub fn current_opacity_scale(&self) -> u8 {
        if matches!(self.anim_kind, WinAnimKind::None) || self.anim_duration_ms == 0 {
            return 255;
        }
        let raw_t = (((self.anim_elapsed_ms as u64) * (Q16_ONE as u64))
            / (self.anim_duration_ms as u64)) as i32;
        match self.anim_kind {
            WinAnimKind::OpeningPop | WinAnimKind::UnminimizeFromTaskbar => {
                let eased = ease_out_quart_q16(raw_t);
                lerp_i32_q16(88, 255, eased).clamp(0, 255) as u8
            }
            WinAnimKind::MaximizeOrRestore | WinAnimKind::None => 255,
        }
    }
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum GhostKind {
    CloseShrinkFade = 0,
    MinimizeToTaskbar = 1,
}

/// 負責呈現視窗關閉收縮淡出與縮小飛入 Taskbar 過渡動畫之輕量殘影槽位
#[derive(Copy, Clone, Debug)]
struct WindowTransitionGhost {
    active: bool,
    kind: GhostKind,
    app: SystemAppId,
    maximized: bool,
    from_rect: Rect,
    to_rect: Rect,
    elapsed_ms: u16,
    duration_ms: u16,
}

impl WindowTransitionGhost {
    const fn empty() -> Self {
        Self {
            active: false,
            kind: GhostKind::CloseShrinkFade,
            app: SystemAppId::Files,
            maximized: false,
            from_rect: Rect::EMPTY,
            to_rect: Rect::EMPTY,
            elapsed_ms: 0,
            duration_ms: 150,
        }
    }

    fn current_rect(&self) -> Rect {
        if !self.active || self.duration_ms == 0 {
            return self.to_rect;
        }
        let raw_t =
            (((self.elapsed_ms as u64) * (Q16_ONE as u64)) / (self.duration_ms as u64)) as i32;
        let eased = ease_out_quart_q16(raw_t);
        interpolate_rect_q16(self.from_rect, self.to_rect, eased, false)
    }

    fn current_opacity_scale(&self) -> u8 {
        if !self.active || self.duration_ms == 0 {
            return 0;
        }
        let raw_t =
            (((self.elapsed_ms as u64) * (Q16_ONE as u64)) / (self.duration_ms as u64)) as i32;
        let inv = (Q16_ONE - raw_t).clamp(0, Q16_ONE);
        match self.kind {
            GhostKind::CloseShrinkFade => ((inv * 245) >> 16).clamp(0, 255) as u8,
            GhostKind::MinimizeToTaskbar => (48 + ((inv * 207) >> 16)).clamp(0, 255) as u8,
        }
    }

    fn step_anim(&mut self, dt_ms: u32) -> bool {
        if !self.active {
            return false;
        }
        let next = (self.elapsed_ms as u32).saturating_add(dt_ms);
        if next >= self.duration_ms as u32 {
            self.active = false;
            false
        } else {
            self.elapsed_ms = next as u16;
            true
        }
    }
}

#[derive(Copy, Clone, Debug)]
struct DragState {
    window_id: u32,
    grab_dx: i32,
    grab_dy: i32,
    press_x: i32,
    press_y: i32,
}

pub struct LiberateDesktopShell {
    surface: DisplaySurfaceInfo,
    modalities: InputModalityMask,
    policy: ShellLayoutPolicy,
    lang_profile: LanguageProfile,
    input_method: InputMethodId,
    perf_tier: HardwarePerfTier,
    vfx: VisualEffectsConfig,
    telemetry: ShellSystemTelemetry,
    all_apps_open: bool,
    widgets_tab_active: bool,
    focused_group: u8,
    cursor_x: i32,
    cursor_y: i32,
    dragging_win: Option<DragState>,
    windows: [ManagedWindow; MAX_OPEN_WINDOWS],
    ghosts: [WindowTransitionGhost; MAX_WINDOW_GHOSTS],
    z_order: [u8; MAX_OPEN_WINDOWS],
    z_len: usize,
    next_window_id: u32,
    external_apps: [InstalledExternalApp; MAX_EXTERNAL_APPS],
    external_app_count: usize,
    terminal: TerminalState,
    disk_sectors: u64,
    disk_generation: u64,
    disk_sync_count: u32,
    cow_vfs_epoch: u64,
    mdm_locked_view: bool,
    mdm_policy_seq_view: u64,
    terminal_sync_requested: bool,
    system_menu_open: bool,
    about_dialog_open: bool,
    lock_screen_requested: bool,
    pending_power_action: ShellPowerAction,
    wall_clock_unix_secs: u64,
    tz_offset_min: i16,
    clock_use_24h: bool,
    clock_show_seconds: bool,
    clock_buf: [u8; 48],
    clock_len: u8,
    gpu_active: bool,
    gpu_width: u32,
    gpu_height: u32,
    gpu_extents: u16,
    gpu_flushed_rects: u64,
    custom_hoisted_menu: Option<GlobalMenuBarExport>,
    trusted_overlay: TrustedOverlayMsg,
    start_screen_elapsed_ms: u32,
    enter_progress_q16: i32,
    tab_slide_spring: Spring1D,
    menubar_offset_spring: Spring1D,
    scroll_x_spring: Spring1D,
    card_gap_spring: Spring1D,
    jelly: JellyBank,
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
            perf_tier: HardwarePerfTier::CoreSoloOrAbove,
            vfx: VisualEffectsConfig::core_solo_full(),
            telemetry,
            all_apps_open: false,
            widgets_tab_active: false,
            focused_group: 0,
            cursor_x: (surface.width as i32) / 2,
            cursor_y: (surface.height as i32) / 2,
            dragging_win: None,
            windows: [ManagedWindow::empty(); MAX_OPEN_WINDOWS],
            ghosts: [WindowTransitionGhost::empty(); MAX_WINDOW_GHOSTS],
            z_order: [0; MAX_OPEN_WINDOWS],
            z_len: 0,
            next_window_id: 1,
            external_apps: [InstalledExternalApp::empty(); MAX_EXTERNAL_APPS],
            external_app_count: 0,
            terminal: TerminalState::new(),
            disk_sectors: 0,
            disk_generation: 0,
            disk_sync_count: 0,
            cow_vfs_epoch: 1,
            mdm_locked_view: false,
            mdm_policy_seq_view: 0,
            terminal_sync_requested: false,
            system_menu_open: false,
            about_dialog_open: false,
            lock_screen_requested: false,
            pending_power_action: ShellPowerAction::None,
            wall_clock_unix_secs: 0,
            tz_offset_min: 480,
            clock_use_24h: false,
            clock_show_seconds: false,
            clock_buf: [0u8; 48],
            clock_len: 0,
            gpu_active: false,
            gpu_width: 0,
            gpu_height: 0,
            gpu_extents: 0,
            gpu_flushed_rects: 0,
            custom_hoisted_menu: None,
            trusted_overlay: TrustedOverlayMsg::none(),
            start_screen_elapsed_ms: 0,
            enter_progress_q16: Q16_ONE,
            tab_slide_spring: Spring1D::new_custom(0, 800, 53),
            menubar_offset_spring: Spring1D::new_custom(0, 520, 46),
            scroll_x_spring: Spring1D::new_custom(0, 460, 43),
            card_gap_spring: Spring1D::new_custom(init_gap, 460, 43),
            jelly: JellyBank::new(),
        }
    }

    pub fn set_gpu_telemetry(
        &mut self,
        active: bool,
        width: u32,
        height: u32,
        extents: u16,
        flushed_rects: u64,
    ) {
        self.gpu_active = active;
        self.gpu_width = width;
        self.gpu_height = height;
        self.gpu_extents = extents;
        self.gpu_flushed_rects = flushed_rects;
    }

    pub fn set_storage_telemetry(
        &mut self,
        disk_sectors: u64,
        disk_generation: u64,
        disk_sync_count: u32,
        cow_vfs_epoch: u64,
        mdm_locked: bool,
        mdm_policy_seq: u64,
    ) {
        self.disk_sectors = disk_sectors;
        self.disk_generation = disk_generation;
        self.disk_sync_count = disk_sync_count;
        self.cow_vfs_epoch = cow_vfs_epoch;
        self.mdm_locked_view = mdm_locked;
        self.mdm_policy_seq_view = mdm_policy_seq;
    }

    pub fn take_terminal_sync_request(&mut self) -> bool {
        let req = self.terminal_sync_requested;
        self.terminal_sync_requested = false;
        req
    }

    pub const fn terminal(&self) -> &TerminalState {
        &self.terminal
    }

    pub fn notify_terminal_sync_done(&mut self, new_gen: u64, dirty: &mut DirtyRegionSet) {
        let mut line = TermLine::with_tone(TermLineTone::Accent);
        let _ = core::fmt::Write::write_fmt(
            &mut line,
            format_args!("sync: OK -> VirtIO-Blk A/B gen={} flushed", new_gen),
        );
        self.terminal.push_line(line);
        for w in &self.windows {
            if w.open && !w.minimized && w.app == SystemAppId::Terminal {
                dirty.mark_dirty(w.current_display_rect());
            }
        }
    }

    fn terminal_runtime_view(&self) -> TerminalRuntimeView {
        TerminalRuntimeView {
            telemetry: self.telemetry,
            lang_profile: self.lang_profile,
            input_method: self.input_method,
            perf_tier: self.perf_tier,
            vfx: self.vfx,
            disk_sectors: self.disk_sectors,
            disk_generation: self.disk_generation,
            disk_sync_count: self.disk_sync_count,
            cow_vfs_epoch: self.cow_vfs_epoch,
            mdm_locked: self.mdm_locked_view,
            mdm_policy_seq: self.mdm_policy_seq_view,
            gpu_active: self.gpu_active,
            gpu_width: self.gpu_width,
            gpu_height: self.gpu_height,
            gpu_extents: self.gpu_extents,
            gpu_flushed_rects: self.gpu_flushed_rects,
            wall_clock_unix_secs: self.wall_clock_unix_secs,
            tz_offset_min: self.tz_offset_min,
        }
    }

    fn apply_terminal_outcome(
        &mut self,
        win_rect: Rect,
        outcome: TerminalKeyOutcome,
        dirty: &mut DirtyRegionSet,
    ) {
        match outcome {
            TerminalKeyOutcome::Ignored => {}
            TerminalKeyOutcome::Redraw => {
                dirty.mark_dirty(win_rect);
            }
            TerminalKeyOutcome::RedrawAndReboot => {

                self.terminal_sync_requested = true;
                dirty.mark_dirty(win_rect);
                            self.pending_power_action = ShellPowerAction::Reboot;
            }
            TerminalKeyOutcome::RedrawAndShutdown => {

                self.terminal_sync_requested = true;
                dirty.mark_dirty(win_rect);
                            self.pending_power_action = ShellPowerAction::Shutdown;
            }
            TerminalKeyOutcome::RedrawAndSyncDisk => {
                self.terminal_sync_requested = true;
                dirty.mark_dirty(win_rect);
            }
        }
    }

    pub const fn hardware_perf_tier(&self) -> HardwarePerfTier {
        self.perf_tier
    }

    pub fn apply_hardware_assessment(
        &mut self,
        tier: HardwarePerfTier,
        recommended_vfx: VisualEffectsConfig,
        dirty: &mut DirtyRegionSet,
    ) {
        self.perf_tier = tier;
        self.set_visual_effects(recommended_vfx, dirty);
        dirty.mark_full();
    }

    pub const fn visual_effects(&self) -> VisualEffectsConfig {
        self.vfx
    }

    pub fn set_visual_effects(
        &mut self,
        vfx: VisualEffectsConfig,
        dirty: &mut DirtyRegionSet,
    ) {
        if self.vfx == vfx {
            return;
        }
        self.vfx = vfx;
        if !vfx.hover_jelly {
            self.jelly.reset_all(dirty);
        }
        if !vfx.animations {
            self.enter_progress_q16 = Q16_ONE;
            let bar_h = self.menubar_height() as i32;
            self.menubar_offset_spring
                .snap_to(if self.all_apps_open { -(bar_h + 4) } else { 0 });
            self.tab_slide_spring
                .snap_to(if self.widgets_tab_active { 1000 } else { 0 });
            for w in &mut self.windows {
                w.cancel_anim();
            }
            for g in &mut self.ghosts {
                g.active = false;
            }
        }
        dirty.mark_full();
    }

    pub fn has_active_animations(&self) -> bool {
        (self.all_apps_open && self.enter_progress_q16 < Q16_ONE)
            || !self.menubar_offset_spring.is_settled()
            || !self.scroll_x_spring.is_settled()
            || !self.card_gap_spring.is_settled()
            || !self.tab_slide_spring.is_settled()
            || self
                .windows
                .iter()
                .any(|w| w.open && !w.minimized && w.is_animating())
            || self.ghosts.iter().any(|g| g.active)
            || (self.vfx.hover_jelly && self.jelly.has_active())
    }

    #[inline]
    pub fn jelly_params(&self, id: JellyBtnId) -> JellyParams {
        if self.vfx.hover_jelly {
            self.jelly.params(id)
        } else {
            JellyParams::IDENTITY
        }
    }

    fn collect_jelly_targets(&self) -> JellyTargetSet {
        let mut t = JellyTargetSet::empty();
        if self.policy == ShellLayoutPolicy::Headless
            || self.trusted_overlay.kind != TrustedOverlayKind::None
            || self.dragging_win.is_some()
        {
            return t;
        }
        let (_, _, uw, uh) = self.surface.usable_rect();
        if uw < 480 || uh < 320 {
            return t;
        }
        t.set(JellyBtnId::StartButton, self.start_button_rect());
        for idx in 0..BUILTIN_APPS.len() {
            if let Some(id) = JellyBtnId::taskbar_pill(idx) {
                t.set(id, self.taskbar_app_pill_rect(idx));
            }
        }
        if self.is_top_menubar_visible() {
            t.set(JellyBtnId::MenuBarIme, self.menubar_input_method_pill_rect());
        }
        if self.all_apps_open {
            let (t1_r, t2_r) = self.all_apps_tab_rects();
            t.set(JellyBtnId::StartTabApps, t1_r);
            t.set(JellyBtnId::StartTabWidgets, t2_r);
            if !self.widgets_tab_active {
                for (idx, &app) in BUILTIN_APPS.iter().enumerate() {
                    if let Some(id) = JellyBtnId::start_app_item(idx) {
                        t.set(id, self.all_apps_builtin_item_rect(app));
                    }
                }
            }
        } else {
            if let Some(fw) = self.focused_window() {
                if !fw.is_animating() {
                    let vr = fw.current_display_rect();
                    if vr.w >= 170 && vr.h >= 34 {
                        t.set(JellyBtnId::WinMinimize, Self::minimize_rect_for(vr));
                        t.set(JellyBtnId::WinMaximize, Self::maximize_rect_for(vr));
                        t.set(JellyBtnId::WinClose, Self::close_rect_for(vr));
                    }
                    if fw.app == SystemAppId::Settings && vr.w >= 340 && vr.h >= 260 {
                        let lbtn = Self::settings_language_button_rect_for(vr);
                        if lbtn.bottom() + 8 < vr.bottom() {
                            t.set(JellyBtnId::SettingsLang, lbtn);
                        }
                        let dbtn = Self::settings_dialect_button_rect_for(vr);
                        if dbtn.bottom() + 16 < vr.bottom() {
                            t.set(JellyBtnId::SettingsDialect, dbtn);
                        }
                        let ibtn = Self::settings_ime_button_rect_for(vr);
                        if ibtn.bottom() + 8 < vr.bottom() {
                            t.set(JellyBtnId::SettingsIme, ibtn);
                        }
                        for i in 0..4 {
                            if let Some(vid) = JellyBtnId::settings_vfx_toggle(i) {
                                let tr_btn = Self::settings_vfx_toggle_rect_for(vr, i);
                                if tr_btn.bottom() + 6 < vr.bottom() {
                                    t.set(vid, tr_btn);
                                }
                            }
                        }
                    }
                }
            }

            let cursor_in_win = self.windows.iter().any(|w| {
                w.open
                    && !w.minimized
                    && (w.maximized
                        || w.current_display_rect()
                            .contains_point(self.cursor_x, self.cursor_y))
            });
            if !cursor_in_win {
                for idx in 0..BUILTIN_APPS.len() {
                    if let Some(id) = JellyBtnId::desktop_icon(idx) {
                        t.set(id, self.desktop_icon_rect(idx));
                    }
                }
            }
        }
        t
    }

    #[inline]
    fn sync_jelly_hover(&mut self, dirty: &mut DirtyRegionSet) {
        let targets = self.collect_jelly_targets();
        self.jelly.sync_pointer(
            &targets,
            self.cursor_x,
            self.cursor_y,
            self.vfx.hover_jelly,
            dirty,
        );
    }

    pub fn active_ghost_count(&self) -> usize {
        self.ghosts.iter().filter(|g| g.active).count()
    }

    pub const fn start_screen_tab_blend_permille(&self) -> i32 {
        self.tab_slide_spring.position_px()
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

    pub fn set_language_profile(
        &mut self,
        profile: LanguageProfile,
        dirty: &mut DirtyRegionSet,
    ) {
        if self.lang_profile != profile {
            self.lang_profile = profile;
            dirty.mark_full();
        }
    
        let (clk_chg, _) = self.format_wall_clock_into_buf();
        if clk_chg && self.is_top_menubar_visible() {
            dirty.mark_dirty(self.menubar_right_tray_dirty_rect());
        }
    }

    pub fn set_input_method(&mut self, ime: InputMethodId, dirty: &mut DirtyRegionSet) {
        if self.input_method != ime {
            self.input_method = ime;
            if self.is_top_menubar_visible() {
                dirty.mark_dirty(self.top_menubar_rect());
            }
            for w in &self.windows {
                if w.open && !w.minimized && w.app == SystemAppId::Settings {
                    dirty.mark_dirty(w.current_display_rect());
                }
            }
        }
    }

    pub fn set_locale(&mut self, locale: LocaleId, dirty: &mut DirtyRegionSet) {
        if self.lang_profile.written != locale {
            self.lang_profile.set_written_locale(locale);
            dirty.mark_full();
        }
    
        let (clk_chg, _) = self.format_wall_clock_into_buf();
        if clk_chg && self.is_top_menubar_visible() {
            dirty.mark_dirty(self.menubar_right_tray_dirty_rect());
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

    pub fn cycle_input_method(&mut self, dirty: &mut DirtyRegionSet) -> InputMethodId {
        self.input_method = self.input_method.cycle_next();
        if self.is_top_menubar_visible() {
            dirty.mark_dirty(self.top_menubar_rect());
        }
        for w in &self.windows {
            if w.open && !w.minimized && w.app == SystemAppId::Settings {
                dirty.mark_dirty(w.current_display_rect());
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

    fn take_in_flight_ghost_rect(&mut self, app: SystemAppId) -> Option<Rect> {
        for g in &mut self.ghosts {
            if g.active && g.app == app {
                let cur = g.current_rect();
                g.active = false;
                return Some(cur);
            }
        }
        None
    }

    fn spawn_ghost(
        &mut self,
        kind: GhostKind,
        app: SystemAppId,
        maximized: bool,
        from_rect: Rect,
        to_rect: Rect,
        duration_ms: u16,
    ) {
        if !self.vfx.animations || from_rect.is_empty() || to_rect.is_empty() {
            return;
        }
        // 若同一 App 已有舊殘影則直接覆寫槽位，否則挑選空閒槽位或最早槽位
        let slot = self
            .ghosts
            .iter()
            .position(|g| g.active && g.app == app)
            .or_else(|| self.ghosts.iter().position(|g| !g.active))
            .unwrap_or(0);
        self.ghosts[slot] = WindowTransitionGhost {
            active: true,
            kind,
            app,
            maximized,
            from_rect,
            to_rect,
            elapsed_ms: 0,
            duration_ms,
        };
    }

    pub fn workspace_usable_rect(&self) -> Rect {
        let (ux, uy, uw, _) = self.surface.usable_rect();
        let work_top = uy + self.menubar_height();
        let work_h = self.bottom_taskbar_rect().y.saturating_sub(work_top);
        Rect::new(ux, work_top, uw, work_h)
    }

    pub fn launch_or_focus_app(&mut self, app: SystemAppId, dirty: &mut DirtyRegionSet) -> u32 {
        self.custom_hoisted_menu = None;
        if self.all_apps_open {
            self.set_all_apps_open(false, dirty);
        }

        let in_flight_rect = self.take_in_flight_ghost_rect(app);

        if let Some(slot) = self.windows.iter().position(|w| w.open && w.app == app) {
            let was_minimized = self.windows[slot].minimized;
            self.windows[slot].minimized = false;
            self.promote_slot_to_top(slot as u8);
            if was_minimized {
                let pill_r = self.taskbar_app_pill_rect(app.index());
                let from_r = in_flight_rect.unwrap_or_else(|| {
                    if !pill_r.is_empty() {
                        pill_r
                    } else {
                        centered_scaled_rect(self.windows[slot].rect, 400, 120)
                    }
                });
                self.windows[slot].start_anim(
                    WinAnimKind::UnminimizeFromTaskbar,
                    from_r,
                    175,
                    self.vfx.animations,
                );
            }
            dirty.mark_full();
            return self.windows[slot].window_id;
        }

        let Some(slot) = self.windows.iter().position(|w| !w.open) else {
            return 0;
        };

        let ws = self.workspace_usable_rect();
        let min_h = if app == SystemAppId::Settings { 380 } else { 290 };
        let win_w = ((ws.w * 60) / 100).clamp(420, 620).min(ws.w.saturating_sub(24));
        let win_h = ((ws.h * 78) / 100).clamp(min_h, 448).min(ws.h.saturating_sub(12));
        let cascade = ((self.open_window_count() as u32) % 4) * 24;
        let wx = (ws.x + (ws.w.saturating_sub(win_w)) / 2)
            .max(ws.x + 88)
            .saturating_add(cascade)
            .min(ws.right().saturating_sub(win_w));
        let wy = ws.y + ((ws.h.saturating_sub(win_h)) / 2).saturating_add(cascade / 2);

        let target_rect = Rect::new(wx, wy, win_w, win_h);
        let open_from = in_flight_rect.unwrap_or_else(|| centered_scaled_rect(target_rect, 840, 12));

        let wid = self.next_window_id;
        self.next_window_id = self.next_window_id.wrapping_add(1).max(1);
        let mut w = ManagedWindow {
            open: true,
            minimized: false,
            maximized: false,
            window_id: wid,
            app,
            rect: target_rect,
            restore_rect: target_rect,
            anim_kind: WinAnimKind::None,
            anim_from: Rect::EMPTY,
            anim_elapsed_ms: 0,
            anim_duration_ms: 0,
        };
        w.start_anim(WinAnimKind::OpeningPop, open_from, 160, self.vfx.animations);
        self.windows[slot] = w;
        self.z_order[self.z_len] = slot as u8;
        self.z_len += 1;
        dirty.mark_full();
        wid
    }

    /// 切換視窗「放大（填滿桌面工作區）」與「還原（恢復原先浮動位置與尺寸）」並驅動平滑過渡動畫
    pub fn toggle_maximize_window(&mut self, window_id: u32, dirty: &mut DirtyRegionSet) -> bool {
        let Some(slot) = self
            .windows
            .iter()
            .position(|w| w.open && !w.minimized && w.window_id == window_id)
        else {
            return false;
        };

        self.promote_slot_to_top(slot as u8);
        let cur_vis = self.windows[slot].current_display_rect();
        let ws = self.workspace_usable_rect();

        if self.windows[slot].maximized {
            self.windows[slot].maximized = false;
            let restore = if self.windows[slot].restore_rect.is_empty() {
                centered_scaled_rect(ws, 650, 0)
            } else {
                self.windows[slot].restore_rect
            };
            self.windows[slot].rect = restore;
        } else {
            self.windows[slot].restore_rect = self.windows[slot].rect;
            self.windows[slot].maximized = true;
            self.windows[slot].rect = ws;
        }

        let new_target = self.windows[slot].rect;
        self.windows[slot].start_anim(
            WinAnimKind::MaximizeOrRestore,
            cur_vis,
            165,
            self.vfx.animations,
        );
        dirty.mark_dirty(
            Self::window_visual_bounds(cur_vis).union(Self::window_visual_bounds(new_target)),
        );
        dirty.mark_dirty(self.top_menubar_rect());
        dirty.mark_dirty(self.bottom_taskbar_rect());
        true
    }

    pub fn close_window(&mut self, window_id: u32, dirty: &mut DirtyRegionSet) -> bool {
        let Some(slot) = self
            .windows
            .iter()
            .position(|w| w.open && w.window_id == window_id)
        else {
            return false;
        };
        let wcopy = self.windows[slot];
        let from_vis = wcopy.current_display_rect();
        let shrink_to = centered_scaled_rect(from_vis, 820, 10);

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

        if !wcopy.minimized {
            self.spawn_ghost(
                GhostKind::CloseShrinkFade,
                wcopy.app,
                wcopy.maximized,
                from_vis,
                shrink_to,
                140,
            );
        }
        dirty.mark_dirty(Self::window_visual_bounds(from_vis));
        dirty.mark_dirty(self.top_menubar_rect());
        dirty.mark_dirty(self.bottom_taskbar_rect());
        true
    }

    pub fn minimize_window(&mut self, window_id: u32, dirty: &mut DirtyRegionSet) -> bool {
        let Some(slot) = self
            .windows
            .iter()
            .position(|w| w.open && !w.minimized && w.window_id == window_id)
        else {
            return false;
        };
        let from_vis = self.windows[slot].current_display_rect();
        let app = self.windows[slot].app;
        let was_max = self.windows[slot].maximized;
        self.windows[slot].minimized = true;
        self.windows[slot].cancel_anim();

        let pill_r = self.taskbar_app_pill_rect(app.index());
        let target_r = if !pill_r.is_empty() {
            pill_r
        } else {
            let bot = self.bottom_taskbar_rect();
            Rect::new(bot.x + bot.w / 2 - 48, bot.y + 6, 96, bot.h.saturating_sub(12))
        };

        self.spawn_ghost(
            GhostKind::MinimizeToTaskbar,
            app,
            was_max,
            from_vis,
            target_r,
            170,
        );
        dirty.mark_dirty(Self::window_visual_bounds(from_vis));
        dirty.mark_dirty(self.top_menubar_rect());
        dirty.mark_dirty(self.bottom_taskbar_rect());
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

    pub fn menubar_input_method_pill_rect(&self) -> Rect {
        let bar = self.top_menubar_rect();
        if bar.is_empty() {
            return Rect::EMPTY;
        }
        let clock_w = measure_text_width(self.clock_display_str(), 1);
        let clock_x = bar.right().saturating_sub(clock_w + 16);
        let badge_w = (measure_text_width(self.input_method.menubar_badge(), 1) + 16).max(32);
        Rect::new(
            clock_x.saturating_sub(badge_w + 10),
            bar.y + 5,
            badge_w,
            bar.h.saturating_sub(10),
        )
    }

    #[inline]
    fn close_rect_for(r: Rect) -> Rect {
        Rect::new(r.right().saturating_sub(30), r.y + 11, 16, 16)
    }

    #[inline]
    fn maximize_rect_for(r: Rect) -> Rect {
        Rect::new(r.right().saturating_sub(54), r.y + 11, 16, 16)
    }

    #[inline]
    fn minimize_rect_for(r: Rect) -> Rect {
        Rect::new(r.right().saturating_sub(78), r.y + 11, 16, 16)
    }

    pub fn window_close_rect(win: &ManagedWindow) -> Rect {
        Self::close_rect_for(win.rect)
    }

    pub fn window_maximize_rect(win: &ManagedWindow) -> Rect {
        Self::maximize_rect_for(win.rect)
    }

    pub fn window_minimize_rect(win: &ManagedWindow) -> Rect {
        Self::minimize_rect_for(win.rect)
    }

    #[inline]
    fn settings_language_button_rect_for(r: Rect) -> Rect {
        Rect::new(r.x + 22, r.y + 64, r.w.saturating_sub(44), 30)
    }

    #[inline]
    fn settings_dialect_button_rect_for(r: Rect) -> Rect {
        Rect::new(r.x + 22, r.y + 120, r.w.saturating_sub(44), 30)
    }

    #[inline]
    fn settings_ime_button_rect_for(r: Rect) -> Rect {
        Rect::new(r.x + 22, r.y + 198, r.w.saturating_sub(44), 30)
    }

    #[inline]
    fn settings_vfx_toggle_rect_for(r: Rect, idx: usize) -> Rect {
        if idx >= 4 {
            return Rect::EMPTY;
        }
        let full_w = r.w.saturating_sub(44);
        let cell_w = full_w.saturating_sub(12) / 2;
        let col = (idx % 2) as u32;
        let row = (idx / 2) as u32;
        let x = r.x + 22 + col * (cell_w + 12);
        let y = r.y + 264 + row * 36;
        Rect::new(x, y, cell_w, 30)
    }

    pub fn settings_language_button_rect(win: &ManagedWindow) -> Rect {
        Self::settings_language_button_rect_for(win.rect)
    }

    pub fn settings_dialect_button_rect(win: &ManagedWindow) -> Rect {
        Self::settings_dialect_button_rect_for(win.rect)
    }

    pub fn settings_ime_button_rect(win: &ManagedWindow) -> Rect {
        Self::settings_ime_button_rect_for(win.rect)
    }

    pub fn settings_vfx_toggle_rect(win: &ManagedWindow, idx: usize) -> Rect {
        Self::settings_vfx_toggle_rect_for(win.rect, idx)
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
        let tab_dx = -((self.tab_slide_spring.position_px().clamp(0, 1000) * 88) / 1000);

        let (cidx, ridx): (u32, u32) = match app {
            SystemAppId::Files => (0, 0),
            SystemAppId::Terminal => (0, 1),
            SystemAppId::Settings => (0, 2),
            SystemAppId::Security => (1, 0),
        };
        let stagger = cidx * (slide_offset / 3);
        let base_cx = (x0 + pad_x + cidx * (col_w + gap) + slide_offset + stagger) as i32 + tab_dx;
        let cx = base_cx.max(0) as u32;
        let iy = grid_top + 48 + ridx * 38;
        Rect::new(cx + 12, iy.saturating_sub(4), col_w.saturating_sub(24), 34)
    }

    #[inline]
    fn window_visual_bounds(r: Rect) -> Rect {
        Rect::new(
            r.x.saturating_sub(20),
            r.y.saturating_sub(16),
            r.w.saturating_add(40),
            r.h.saturating_add(42),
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

    pub fn set_widgets_tab_active(&mut self, widgets_active: bool, dirty: &mut DirtyRegionSet) {
        if self.widgets_tab_active == widgets_active {
            return;
        }
        self.widgets_tab_active = widgets_active;
        let target = if widgets_active { 1000 } else { 0 };
        if self.vfx.animations {
            self.tab_slide_spring.set_target(target);
        } else {
            self.tab_slide_spring.snap_to(target);
        }
        dirty.mark_full();
    }

    pub fn set_all_apps_open(&mut self, open: bool, dirty: &mut DirtyRegionSet) {
        if open { self.system_menu_open = false; }
        if self.all_apps_open == open {
            return;
        }
        self.all_apps_open = open;
        self.jelly.reset_all(dirty);
        let bar_h = self.menubar_height() as i32;
        if open {
            self.start_screen_elapsed_ms = 0;
            if self.vfx.animations {
                self.enter_progress_q16 = 0;
                self.menubar_offset_spring.set_target(-(bar_h + 4));
            } else {
                self.enter_progress_q16 = Q16_ONE;
                self.menubar_offset_spring.snap_to(-(bar_h + 4));
            }
        } else if self.vfx.animations {
            self.menubar_offset_spring.set_target(0);
        } else {
            self.menubar_offset_spring.snap_to(0);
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

    #[inline]
    fn surface_alpha(&self, glass_alpha: u8, anim_opacity: u8) -> u8 {
        let base = if self.vfx.translucency { glass_alpha } else { 255 };
        (((base as u32) * (anim_opacity as u32) + 127) / 255) as u8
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
            if self.vfx.animations {
                self.card_gap_spring.set_target(target_gap);
            } else {
                self.card_gap_spring.snap_to(target_gap);
            }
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

                if let Some(mut drag) = self.dragging_win {
                    if let Some(slot) = self
                        .windows
                        .iter()
                        .position(|w| w.open && w.window_id == drag.window_id)
                    {
                        // 若視窗處於最大化且用戶按住標題列拖離超過 8px，自動還原為浮動視窗並跟隨游標
                        if self.windows[slot].maximized {
                            let moved = (self.cursor_x - drag.press_x)
                                .abs()
                                .max((self.cursor_y - drag.press_y).abs());
                            if moved < 8 {
                                return true;
                            }
                            let old_vis = self.windows[slot].current_display_rect();
                            self.windows[slot].maximized = false;
                            self.windows[slot].cancel_anim();
                            let rest = self.windows[slot].restore_rect;
                            let rw = if rest.w >= 200 { rest.w } else { 520 };
                            let rh = if rest.h >= 160 { rest.h } else { 340 };
                            drag.grab_dx = (rw / 2) as i32;
                            drag.grab_dy = 18;
                            self.dragging_win = Some(drag);
                            self.windows[slot].rect = Rect::new(
                                (self.cursor_x - drag.grab_dx).max(0) as u32,
                                (self.cursor_y - drag.grab_dy).max(self.menubar_height() as i32) as u32,
                                rw,
                                rh,
                            );
                            dirty.mark_dirty(Self::window_visual_bounds(old_vis));
                        }

                        let old_rect = self.windows[slot].current_display_rect();
                        self.windows[slot].cancel_anim();
                        let (ux, uy, uw, _) = self.surface.usable_rect();
                        let min_y = (uy + self.menubar_height()) as i32;
                        let max_y = (self.bottom_taskbar_rect().y.saturating_sub(38)) as i32;
                        let max_x = (ux + uw).saturating_sub(old_rect.w) as i32;
                        let nx = (self.cursor_x - drag.grab_dx)
                            .clamp(ux as i32, max_x.max(ux as i32)) as u32;
                        let ny = (self.cursor_y - drag.grab_dy)
                            .clamp(min_y, max_y.max(min_y)) as u32;
                        let new_rect = Rect::new(nx, ny, self.windows[slot].rect.w, self.windows[slot].rect.h);
                        if new_rect != self.windows[slot].rect {
                            self.windows[slot].rect = new_rect;
                            self.windows[slot].restore_rect = new_rect;
                            dirty.mark_dirty(Self::window_visual_bounds(old_rect));
                            dirty.mark_dirty(Self::window_visual_bounds(new_rect));
                        }
                    }
                } else {
                    self.sync_jelly_hover(dirty);
                }
                if self.system_menu_open {
                    dirty.mark_dirty(self.system_menu_dropdown_rect());
                }
                if self.about_dialog_open {
                    dirty.mark_dirty(self.about_dialog_close_rect());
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
                self.sync_jelly_hover(dirty);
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

                // 0. 關於 Liberate 視窗與左上角 Liberate 系統選單
                if self.handle_system_menu_click(x, y, dirty) {
                    return true;
                }

                // 1. 左下角 Taskbar 啟動按鈕 -> 切換 Start Screen 並自動隱藏／恢復頂部選單列
                if self.start_button_rect().contains_point(x, y) {
                    self.set_all_apps_open(!self.all_apps_open, dirty);
                    return true;
                }

                // 2. 底部 Taskbar 應用程式膠囊按鈕 -> 啟動、聚焦或縮小飛入 Taskbar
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

                // 3. 頂部選單列右側輸入法膠囊
                if self.is_top_menubar_visible()
                    && self.menubar_input_method_pill_rect().contains_point(x, y)
                {
                    self.cycle_input_method(dirty);
                    return true;
                }

                // 4. Start Screen 互動（切換「所有應用程式／小工具」分頁滑動動畫、點擊應用程式啟動）
                if self.all_apps_open {
                    let (t1_r, t2_r) = self.all_apps_tab_rects();
                    if t1_r.contains_point(x, y) {
                        self.set_widgets_tab_active(false, dirty);
                        return true;
                    }
                    if t2_r.contains_point(x, y) {
                        self.set_widgets_tab_active(true, dirty);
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

                // 5. 已開啟視窗互動（關閉、放大／還原、縮小、標題列拖曳、系統設定按鈕）
                let mut zi = self.z_len;
                while zi > 0 {
                    zi -= 1;
                    let slot = self.z_order[zi] as usize;
                    let wcopy = self.windows[slot];
                    let vis_r = wcopy.current_display_rect();
                    if !wcopy.open
                        || wcopy.minimized
                        || (!wcopy.rect.contains_point(x, y) && !vis_r.contains_point(x, y))
                    {
                        continue;
                    }
                    if Self::window_close_rect(&wcopy).contains_point(x, y)
                        || Self::close_rect_for(vis_r).contains_point(x, y)
                    {
                        self.close_window(wcopy.window_id, dirty);
                        return true;
                    }
                    if Self::window_maximize_rect(&wcopy).contains_point(x, y)
                        || Self::maximize_rect_for(vis_r).contains_point(x, y)
                    {
                        self.toggle_maximize_window(wcopy.window_id, dirty);
                        return true;
                    }
                    if Self::window_minimize_rect(&wcopy).contains_point(x, y)
                        || Self::minimize_rect_for(vis_r).contains_point(x, y)
                    {
                        self.minimize_window(wcopy.window_id, dirty);
                        return true;
                    }

                    self.promote_slot_to_top(slot as u8);
                    if y < (wcopy.rect.y + 38) as i32 {
                        self.dragging_win = Some(DragState {
                            window_id: wcopy.window_id,
                            grab_dx: x - wcopy.rect.x as i32,
                            grab_dy: y - wcopy.rect.y as i32,
                            press_x: x,
                            press_y: y,
                        });
                    } else if wcopy.app == SystemAppId::Settings {
                        if Self::settings_language_button_rect(&wcopy).contains_point(x, y) {
                            let next_loc = self.locale().toggle_next();
                            self.lang_profile.set_written_locale(next_loc);
                        } else if Self::settings_dialect_button_rect(&wcopy).contains_point(x, y) {
                            self.lang_profile.cycle_dialect_in_current_locale();
                        } else if Self::settings_ime_button_rect(&wcopy).contains_point(x, y) {
                            self.input_method = self.input_method.cycle_next();
                        } else {
                            for vfx_idx in 0..4 {
                                if Self::settings_vfx_toggle_rect(&wcopy, vfx_idx)
                                    .contains_point(x, y)
                                {
                                    let mut next_vfx = self.vfx;
                                    match vfx_idx {
                                        0 => next_vfx.animations = !next_vfx.animations,
                                        1 => next_vfx.translucency = !next_vfx.translucency,
                                        2 => next_vfx.hover_jelly = !next_vfx.hover_jelly,
                                        _ => next_vfx.ambient_shadows = !next_vfx.ambient_shadows,
                                    }
                                    self.set_visual_effects(next_vfx, dirty);
                                    self.sync_jelly_hover(dirty);
                                    return true;
                                }
                            }
                        }
                    }
                    self.sync_jelly_hover(dirty);
                    dirty.mark_full();
                    return true;
                }

                // 6. 桌面左側系統圖示點擊 -> 帶開啟彈出動畫啟動視窗
                for (idx, &app) in BUILTIN_APPS.iter().enumerate() {
                    if self.desktop_icon_rect(idx).contains_point(x, y) {
                        self.launch_or_focus_app(app, dirty);
                        return true;
                    }
                }

                dirty.mark_dirty(Rect::new(self.cursor_x as u32, self.cursor_y as u32, 22, 22));
                true
            }
            InputEventMsg::KeyInput {
                keycode,
                modifiers,
                pressed,
            } => {
                if pressed && keycode == terminal::KEY_ESC {
                    if self.about_dialog_open {
                        self.close_about_dialog(dirty);
                        return true;
                    }
                    if self.system_menu_open {
                        self.close_system_menu(dirty);
                        return true;
                    }
                }

                if !self.all_apps_open {
                    if let Some(fw) = self.focused_window().copied() {
                        if fw.app == SystemAppId::Terminal {
                            let ctx = self.terminal_runtime_view();
                            let out = self
                                .terminal
                                .handle_key_input(keycode, modifiers, pressed, &ctx);
                            self.apply_terminal_outcome(fw.current_display_rect(), out, dirty);
                        }
                    }
                }
                true
            }
            InputEventMsg::SemanticNav { action } => {
                if !self.all_apps_open {
                    if let Some(fw) = self.focused_window().copied() {
                        if fw.app == SystemAppId::Terminal {
                            let ctx = self.terminal_runtime_view();
                            let vr = fw.current_display_rect();
                            match action {
                                NavAction::Confirm => {
                                    let out = self.terminal.execute_current_input(&ctx);
                                    self.apply_terminal_outcome(vr, out, dirty);
                                    return true;
                                }
                                NavAction::Back => {
                                    let out =
                                        self.terminal.handle_key_input(KEY_ESC, 0, true, &ctx);
                                    self.apply_terminal_outcome(vr, out, dirty);
                                    return true;
                                }
                        NavAction::Up => {
                            let out = self.terminal.handle_key_input(KEY_UP, 0, true, &ctx);
                            self.apply_terminal_outcome(vr, out, dirty);
                            return true;
                        }
                        NavAction::Down => {
                            let out = self.terminal.handle_key_input(KEY_DOWN, 0, true, &ctx);
                            self.apply_terminal_outcome(vr, out, dirty);
                            return true;
                        }
                                _ => {}
                            }
                        }
                    }
                }
                match action {
                    NavAction::ToggleAllApps => {
                        self.set_all_apps_open(!self.all_apps_open, dirty);
                    }
                    NavAction::Home | NavAction::Back => {
                        self.set_all_apps_open(false, dirty);
                    }
                    NavAction::Right | NavAction::Left if self.all_apps_open => {
                        if self.widgets_tab_active {
                            self.set_widgets_tab_active(false, dirty);
                        } else {
                            self.focused_group ^= 1;
                            dirty.mark_full();
                        }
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

    /// 推進全系統非線性動畫並僅將變動之局部區域標記為髒矩形
    pub fn step_animations(
        &mut self,
        dt_ms: u32,
        enter_duration_ms: u32,
        _legacy_elapsed_ms: u32,
        dirty: &mut DirtyRegionSet,
    ) -> bool {
        let mut start_screen_moving = false;
        let mut menubar_moving = false;

        if self.all_apps_open && self.enter_progress_q16 < Q16_ONE {
            self.start_screen_elapsed_ms = self.start_screen_elapsed_ms.saturating_add(dt_ms);
            let dur = enter_duration_ms.max(1);
            let raw_t = (((self.start_screen_elapsed_ms.min(dur) as u64) * (Q16_ONE as u64))
                / (dur as u64)) as i32;
            self.enter_progress_q16 = ease_out_quart_q16(raw_t);
            start_screen_moving = true;
        }
        if !self.tab_slide_spring.is_settled() {
            self.tab_slide_spring.step_ms(dt_ms);
            start_screen_moving = true;
        }
        if !self.menubar_offset_spring.is_settled() {
            self.menubar_offset_spring.step_ms(dt_ms);
            menubar_moving = true;
        }
        if !self.scroll_x_spring.is_settled() {
            self.scroll_x_spring.step_ms(dt_ms);
            start_screen_moving = true;
        }
        if !self.card_gap_spring.is_settled() {
            self.card_gap_spring.step_ms(dt_ms);
            start_screen_moving = true;
        }
        if self.vfx.hover_jelly && self.jelly.has_active() {
            let targets = self.collect_jelly_targets();
            self.jelly.step_ms(&targets, dt_ms, dirty);
        }

        // 推進所有開啟中／放大還原中之視窗幾何動畫（僅重繪該視窗前後邊界聯集）
        for w in &mut self.windows {
            if w.open && !w.minimized && w.is_animating() {
                let prev_b = Self::window_visual_bounds(w.current_display_rect());
                w.step_anim(dt_ms);
                let next_b = Self::window_visual_bounds(w.current_display_rect());
                dirty.mark_dirty(prev_b.union(next_b));
            }
        }

        // 推進所有關閉淡出／縮小飛入 Taskbar 之殘影動畫
        let bot_bar = self.bottom_taskbar_rect();
        for g in &mut self.ghosts {
            if g.active {
                let prev_b = Self::window_visual_bounds(g.current_rect());
                let still_running = g.step_anim(dt_ms);
                let next_b = Self::window_visual_bounds(g.current_rect());
                dirty.mark_dirty(prev_b.union(next_b));
                if !still_running && matches!(g.kind, GhostKind::MinimizeToTaskbar) {
                    dirty.mark_dirty(bot_bar);
                }
            }
        }

        let (ux, uy, uw, _) = self.surface.usable_rect();
        if start_screen_moving && self.all_apps_open {
            dirty.mark_dirty(Rect::new(ux, uy, uw, bot_bar.y.saturating_sub(uy)));
        } else if menubar_moving {
            dirty.mark_dirty(Rect::new(ux, uy, uw, self.menubar_height() + 4));
        } else if start_screen_moving {
            dirty.mark_full();
        }

        self.has_active_animations()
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
                self.build_start_screen_overview(scene, ux, uy, uw, bot_bar.y.saturating_sub(uy));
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
        self.build_system_menu_dropdown(scene);
        self.build_about_dialog(scene);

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


    // =========================================================================
    // 階段 15A-2：跨架構即時 RTC 時鐘（UTC+8）、左上角 Liberate 系統選單與關於視窗
    // =========================================================================

    #[inline]
    pub fn wall_clock_unix_secs(&self) -> u64 {
        self.wall_clock_unix_secs
    }

    #[inline]
    pub fn tz_offset_minutes(&self) -> i16 {
        self.tz_offset_min
    }

    #[inline]
    pub fn set_tz_offset_minutes(&mut self, tz_offset_min: i16, dirty: &mut DirtyRegionSet) {
        self.tz_offset_min = tz_offset_min.clamp(-720, 840);
        if self.wall_clock_unix_secs > 0 {
            let secs = self.wall_clock_unix_secs;
            let _ = self.update_wall_clock(secs, dirty);
        }
    }

    #[inline]
    pub fn clock_display_str(&self) -> &str {
        if self.clock_len > 0 {
            core::str::from_utf8(&self.clock_buf[..self.clock_len as usize])
                .unwrap_or(tr(self.locale(), TextKey::ClockSample))
        } else {
            tr(self.locale(), TextKey::ClockSample)
        }
    }

    #[inline]
    pub fn clock_use_24h(&self) -> bool {
        self.clock_use_24h
    }

    #[inline]
    pub fn clock_show_seconds(&self) -> bool {
        self.clock_show_seconds
    }

    pub fn set_clock_use_24h(&mut self, use_24h: bool, dirty: &mut DirtyRegionSet) {
        if self.clock_use_24h != use_24h {
            self.clock_use_24h = use_24h;
            let secs = self.wall_clock_unix_secs;
            if secs > 0 {
                let _ = self.update_wall_clock(secs, dirty);
            } else if self.is_top_menubar_visible() {
                dirty.mark_dirty(self.menubar_right_tray_dirty_rect());
            }
        }
    }

    pub fn set_clock_show_seconds(&mut self, show_seconds: bool, dirty: &mut DirtyRegionSet) {
        if self.clock_show_seconds != show_seconds {
            self.clock_show_seconds = show_seconds;
            let secs = self.wall_clock_unix_secs;
            if secs > 0 {
                let _ = self.update_wall_clock(secs, dirty);
            } else if self.is_top_menubar_visible() {
                dirty.mark_dirty(self.menubar_right_tray_dirty_rect());
            }
        }
    }

    #[inline]
    pub fn menubar_clock_dirty_rect(&self) -> Rect {
        let bar = self.top_menubar_rect();
        if bar.is_empty() {
            return Rect::EMPTY;
        }
        let w = 248u32.min(bar.w);
        Rect::new(bar.right().saturating_sub(w), bar.y, w, bar.h)
    }

    #[inline]
    fn menubar_right_tray_dirty_rect(&self) -> Rect {
        let bar = self.top_menubar_rect();
        if bar.is_empty() {
            return Rect::EMPTY;
        }
        let w = 440u32.min(bar.w);
        Rect::new(bar.right().saturating_sub(w), bar.y, w, bar.h)
    }

    /// 依目前顯示語言、12/24 小時制與秒數開關，按 macOS 選單列格式重新編排時鐘字串
    /// 回傳 `(文字有變, 寬度或長度有變)`
    fn format_wall_clock_into_buf(&mut self) -> (bool, bool) {
        if self.wall_clock_unix_secs == 0 {
            return (false, false);
        }
        let (_yr, mo, dy, hr24, mn, sc, wd) =
            unix_secs_to_local_parts(self.wall_clock_unix_secs, self.tz_offset_min);

        #[inline]
        fn push_s(buf: &mut [u8; 48], idx: &mut usize, s: &str) {
            let b = s.as_bytes();
            let n = b.len().min(buf.len().saturating_sub(*idx));
            buf[*idx..*idx + n].copy_from_slice(&b[..n]);
            *idx += n;
        }
        #[inline]
        fn push_num(buf: &mut [u8; 48], idx: &mut usize, val: u8, pad2: bool) {
            if val >= 10 || pad2 {
                let d = [b'0' + (val / 10), b'0' + (val % 10)];
                let n = d.len().min(buf.len().saturating_sub(*idx));
                buf[*idx..*idx + n].copy_from_slice(&d[..n]);
                *idx += n;
            } else if *idx < buf.len() {
                buf[*idx] = b'0' + val;
                *idx += 1;
            }
        }
        #[inline]
        fn push_time_hms(
            buf: &mut [u8; 48],
            idx: &mut usize,
            hr24: u8,
            mn: u8,
            sc: u8,
            use_24h: bool,
            show_sec: bool,
        ) {
            if use_24h {
                push_num(buf, idx, hr24, true);
            } else {
                let hr12 = match hr24 % 12 {
                    0 => 12u8,
                    v => v,
                };
                push_num(buf, idx, hr12, false);
            }
            push_s(buf, idx, ":");
            push_num(buf, idx, mn, true);
            if show_sec {
                push_s(buf, idx, ":");
                push_num(buf, idx, sc, true);
            }
        }

        let mut buf = [0u8; 48];
        let mut idx = 0usize;
        let is_pm = hr24 >= 12;
        let wd_i = (wd % 7) as usize;

        match self.locale() {
            LocaleId::ZhHk => {
                // macOS 繁體中文：12月13日 週日 下午 3:42
                const WDAYS: [&str; 7] = ["週日", "週一", "週二", "週三", "週四", "週五", "週六"];
                push_num(&mut buf, &mut idx, mo, false);
                push_s(&mut buf, &mut idx, "月");
                push_num(&mut buf, &mut idx, dy, false);
                push_s(&mut buf, &mut idx, "日 ");
                push_s(&mut buf, &mut idx, WDAYS[wd_i]);
                push_s(&mut buf, &mut idx, " ");
                if !self.clock_use_24h {
                    push_s(&mut buf, &mut idx, if is_pm { "下午 " } else { "上午 " });
                }
                push_time_hms(&mut buf, &mut idx, hr24, mn, sc, self.clock_use_24h, self.clock_show_seconds);
            }
            LocaleId::ZhCn => {
                // macOS 简体中文：12月13日 周日 下午 3:42
                const WDAYS: [&str; 7] = ["周日", "周一", "周二", "周三", "周四", "周五", "周六"];
                push_num(&mut buf, &mut idx, mo, false);
                push_s(&mut buf, &mut idx, "月");
                push_num(&mut buf, &mut idx, dy, false);
                push_s(&mut buf, &mut idx, "日 ");
                push_s(&mut buf, &mut idx, WDAYS[wd_i]);
                push_s(&mut buf, &mut idx, " ");
                if !self.clock_use_24h {
                    push_s(&mut buf, &mut idx, if is_pm { "下午 " } else { "上午 " });
                }
                push_time_hms(&mut buf, &mut idx, hr24, mn, sc, self.clock_use_24h, self.clock_show_seconds);
            }
            LocaleId::JaJp => {
                // macOS 日本語：12月13日(日) 午後3:42
                const WDAYS: [&str; 7] = ["日", "月", "火", "水", "木", "金", "土"];
                push_num(&mut buf, &mut idx, mo, false);
                push_s(&mut buf, &mut idx, "月");
                push_num(&mut buf, &mut idx, dy, false);
                push_s(&mut buf, &mut idx, "日(");
                push_s(&mut buf, &mut idx, WDAYS[wd_i]);
                push_s(&mut buf, &mut idx, ") ");
                if !self.clock_use_24h {
                    push_s(&mut buf, &mut idx, if is_pm { "午後" } else { "午前" });
                }
                push_time_hms(&mut buf, &mut idx, hr24, mn, sc, self.clock_use_24h, self.clock_show_seconds);
            }
            LocaleId::KoKr => {
                // macOS 한국어：12월 13일 (일) 오후 3:42
                const WDAYS: [&str; 7] = ["일", "월", "화", "수", "목", "금", "토"];
                push_num(&mut buf, &mut idx, mo, false);
                push_s(&mut buf, &mut idx, "월 ");
                push_num(&mut buf, &mut idx, dy, false);
                push_s(&mut buf, &mut idx, "일 (");
                push_s(&mut buf, &mut idx, WDAYS[wd_i]);
                push_s(&mut buf, &mut idx, ") ");
                if !self.clock_use_24h {
                    push_s(&mut buf, &mut idx, if is_pm { "오후 " } else { "오전 " });
                }
                push_time_hms(&mut buf, &mut idx, hr24, mn, sc, self.clock_use_24h, self.clock_show_seconds);
            }
            LocaleId::EnUs => {
                // macOS English：Sun Dec 13 3:42 PM
                const WDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
                const MONTHS: [&str; 12] = [
                    "Jan", "Feb", "Mar", "Apr", "May", "Jun",
                    "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
                ];
                let mo_i = (mo.saturating_sub(1) as usize).min(11);
                push_s(&mut buf, &mut idx, WDAYS[wd_i]);
                push_s(&mut buf, &mut idx, " ");
                push_s(&mut buf, &mut idx, MONTHS[mo_i]);
                push_s(&mut buf, &mut idx, " ");
                push_num(&mut buf, &mut idx, dy, false);
                push_s(&mut buf, &mut idx, " ");
                push_time_hms(&mut buf, &mut idx, hr24, mn, sc, self.clock_use_24h, self.clock_show_seconds);
                if !self.clock_use_24h {
                    push_s(&mut buf, &mut idx, if is_pm { " PM" } else { " AM" });
                }
            }
        }

        let old_w = if self.clock_len > 0 {
            measure_text_width(
                core::str::from_utf8(&self.clock_buf[..self.clock_len as usize]).unwrap_or(""),
                1,
            )
        } else {
            0
        };
        let new_w = measure_text_width(
            core::str::from_utf8(&buf[..idx]).unwrap_or(""),
            1,
        );
        let new_len = idx as u8;
        let len_or_w_changed = self.clock_len != new_len || old_w != new_w;
        let changed = len_or_w_changed || self.clock_buf[..idx] != buf[..idx];
        self.clock_buf = buf;
        self.clock_len = new_len;
        (changed, len_or_w_changed)
    }

    /// 由核心主迴圈每秒同步真實硬體時間；支援五語 macOS 顯示格式、12/24 小時制與可選秒數
    pub fn update_wall_clock(&mut self, unix_secs: u64, dirty: &mut DirtyRegionSet) -> bool {
        self.wall_clock_unix_secs = unix_secs;
        let (changed, width_changed) = self.format_wall_clock_into_buf();
        if changed && self.is_top_menubar_visible() {
            if width_changed {
                dirty.mark_dirty(self.menubar_right_tray_dirty_rect());
            } else {
                dirty.mark_dirty(self.menubar_clock_dirty_rect());
            }
        }
        changed
    }

    #[inline]
    pub fn is_system_menu_open(&self) -> bool {
        self.system_menu_open
    }

    #[inline]
    pub fn is_about_dialog_open(&self) -> bool {
        self.about_dialog_open
    }

    #[inline]
    pub fn take_power_action(&mut self) -> ShellPowerAction {
        let act = self.pending_power_action;
        self.pending_power_action = ShellPowerAction::None;
        act
    }

    #[inline]
    pub fn take_lock_screen_request(&mut self) -> bool {
        let req = self.lock_screen_requested;
        self.lock_screen_requested = false;
        req
    }

    #[inline]
    pub fn menubar_liberate_logo_rect(&self) -> Rect {
        let bar = self.top_menubar_rect();
        if bar.is_empty() {
            return Rect::EMPTY;
        }
        Rect::new(bar.x + 6, bar.y + 3, 30, bar.h.saturating_sub(6))
    }

    #[inline]
    pub fn system_menu_dropdown_rect(&self) -> Rect {
        let bar = self.top_menubar_rect();
        if bar.is_empty() {
            return Rect::EMPTY;
        }
        Rect::new(bar.x + 6, bar.bottom() + 4, 214, 206)
    }

    #[inline]
    fn system_menu_item_rect(&self, idx: usize) -> Rect {
        let m = self.system_menu_dropdown_rect();
        // 6 個 macOS 風格系統選單項（含 3 條分隔線間距，不含磁碟同步）
        let y_off: u32 = match idx {
            0 => 8,   // 關於 Liberate
            1 => 44,  // 系統設定...
            2 => 72,  // 安全與認證中心...
            3 => 108, // 鎖定畫面
            4 => 144, // 重新啟動
            _ => 172, // 關機
        };
        Rect::new(m.x + 6, m.y + y_off, m.w.saturating_sub(12), 26)
    }

    #[inline]
    pub fn about_dialog_rect(&self) -> Rect {
        let uw = self.surface.width;
        let uh = self.surface.height;
        let dw = 376u32.min(uw.saturating_sub(24));
        let dh = 248u32.min(uh.saturating_sub(48));
        Rect::new(
            uw.saturating_sub(dw) / 2,
            uh.saturating_sub(dh) / 2,
            dw,
            dh,
        )
    }

    #[inline]
    fn about_dialog_close_rect(&self) -> Rect {
        let d = self.about_dialog_rect();
        Rect::new(d.x + d.w.saturating_sub(96) / 2, d.bottom().saturating_sub(42), 96, 28)
    }

    #[inline]
    fn system_menu_labels(&self) -> (&'static str, &'static str, &'static str, &'static str, &'static str, &'static str, &'static str) {
        match self.locale() {
            LocaleId::ZhHk => (
                "關於 Liberate",
                "系統設定...",
                "安全與認證中心...",
                "鎖定畫面",
                "重新啟動",
                "關機",
                "關閉",
            ),
            LocaleId::ZhCn => (
                "关于 Liberate",
                "系统设置...",
                "安全与认证中心...",
                "锁定屏幕",
                "重新启动",
                "关机",
                "关闭",
            ),
            LocaleId::JaJp => (
                "Liberate について",
                "システム設定...",
                "セキュリティセンター...",
                "画面をロック",
                "再起動",
                "システム終了",
                "閉じる",
            ),
            LocaleId::KoKr => (
                "Liberate에 관하여",
                "시스템 설정...",
                "보안 센터...",
                "화면 잠금",
                "재시동",
                "시스템 종료",
                "닫기",
            ),
            _ => (
                "About Liberate",
                "System Settings...",
                "Security Center...",
                "Lock Screen",
                "Restart",
                "Shut Down",
                "Close",
            ),
        }
    }

    fn close_system_menu(&mut self, dirty: &mut DirtyRegionSet) {
        if self.system_menu_open {
            let r = self.system_menu_dropdown_rect();
            self.system_menu_open = false;
            dirty.mark_dirty(self.menubar_liberate_logo_rect());
            dirty.mark_dirty(Rect::new(r.x.saturating_sub(4), r.y.saturating_sub(4), r.w + 8, r.h + 8));
        }
    }

    fn close_about_dialog(&mut self, dirty: &mut DirtyRegionSet) {
        if self.about_dialog_open {
            let r = self.about_dialog_rect();
            self.about_dialog_open = false;
            dirty.mark_dirty(Rect::new(r.x.saturating_sub(6), r.y.saturating_sub(6), r.w + 12, r.h + 12));
        }
    }

    fn handle_system_menu_click(&mut self, x: i32, y: i32, dirty: &mut DirtyRegionSet) -> bool {
        if self.about_dialog_open {
            let dlg = self.about_dialog_rect();
            if self.about_dialog_close_rect().contains_point(x, y) || !dlg.contains_point(x, y) {
                self.close_about_dialog(dirty);
            }
            return true;
        }

        if self.is_top_menubar_visible() && self.menubar_liberate_logo_rect().contains_point(x, y) {
            if self.system_menu_open {
                self.close_system_menu(dirty);
            } else {
                self.system_menu_open = true;
                dirty.mark_dirty(self.menubar_liberate_logo_rect());
                let r = self.system_menu_dropdown_rect();
                dirty.mark_dirty(Rect::new(r.x.saturating_sub(4), r.y.saturating_sub(4), r.w + 8, r.h + 8));
            }
            return true;
        }

        if !self.system_menu_open {
            return false;
        }

        let m = self.system_menu_dropdown_rect();
        if m.contains_point(x, y) {
            for idx in 0..6usize {
                if self.system_menu_item_rect(idx).contains_point(x, y) {
                    self.close_system_menu(dirty);
                    match idx {
                        0 => {
                            self.about_dialog_open = true;
                            let d = self.about_dialog_rect();
                            dirty.mark_dirty(Rect::new(d.x.saturating_sub(6), d.y.saturating_sub(6), d.w + 12, d.h + 12));
                        }
                        1 => {
                            let _ = self.launch_or_focus_app(SystemAppId::Settings, dirty);
                        }
                        2 => {
                            let _ = self.launch_or_focus_app(SystemAppId::Security, dirty);
                        }
                        3 => {
                            self.lock_screen_requested = true;
                        }
                        4 => {
                            self.terminal_sync_requested = true;
                            self.pending_power_action = ShellPowerAction::Reboot;
                        }
                        _ => {
                            self.terminal_sync_requested = true;
                            self.pending_power_action = ShellPowerAction::Shutdown;
                        }
                    }
                    return true;
                }
            }
            return true;
        }

        self.close_system_menu(dirty);
        true
    }

    fn build_system_menu_dropdown<'a>(&'a self, scene: &mut SceneBuilder<'a>) {
        if !self.system_menu_open || !self.is_top_menubar_visible() {
            return;
        }
        let m = self.system_menu_dropdown_rect();
        if m.is_empty() {
            return;
        }
        let (l0, l1, l2, l3, l4, l5, _) = self.system_menu_labels();
        let items = [l0, l1, l2, l3, l4, l5];

        scene.rounded_rect(
            m,
            10,
            RgbaColor::rgba(0x1C, 0x1B, 0x33, self.surface_alpha(236, 255)),
        );
        scene.rounded_border(
            m,
            10,
            1,
            RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, 165),
        );

        for sep_y in [38u32, 102u32, 138u32] {
            scene.alpha_rect(
                Rect::new(m.x + 12, m.y + sep_y, m.w.saturating_sub(24), 1),
                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 42),
            );
        }

        let lh = line_height_for_scale(1);
        for (idx, &label) in items.iter().enumerate() {
            let ir = self.system_menu_item_rect(idx);
            let hovered = ir.contains_point(self.cursor_x, self.cursor_y);
            if hovered {
                scene.rounded_rect(
                    ir,
                    6,
                    RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, 215),
                );
            }
            let fg = if idx == 5 && !hovered {
                LiberatePalette::SOFT_CREAM
            } else {
                LiberatePalette::PURE_WHITE
            };
            let ty = ir.y + ir.h.saturating_sub(lh) / 2;
            scene.text_rgba(ir.x + 12, ty, 1, label, RgbaColor::from_rgb(fg, 255));
        }
    }

    fn build_about_dialog<'a>(&'a self, scene: &mut SceneBuilder<'a>) {
        if !self.about_dialog_open {
            return;
        }
        let d = self.about_dialog_rect();
        if d.w < 200 || d.h < 140 {
            return;
        }
        let (title, _, _, _, _, _, close_lbl) = self.system_menu_labels();

        scene.rounded_rect(
            d,
            14,
            RgbaColor::rgba(0x18, 0x17, 0x2D, self.surface_alpha(244, 255)),
        );
        scene.rounded_border(
            d,
            14,
            1,
            RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, 195),
        );

        let lh = line_height_for_scale(1);
        let tw = measure_text_width(title, 1);
        scene.text_rgba(
            d.x + d.w.saturating_sub(tw) / 2,
            d.y + 14,
            1,
            title,
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 255),
        );
        scene.alpha_rect(
            Rect::new(d.x + 16, d.y + 38, d.w.saturating_sub(32), 1),
            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 40),
        );

        let lock_h = 46u32;
        let lock_w = (lock_h * 365) / 100;
        scene.liberate_lockup(
            Rect::new(d.x + d.w.saturating_sub(lock_w) / 2, d.y + 54, lock_w, lock_h),
            RgbaColor::rgba(0xFF, 0xFF, 0xFF, 255),
        );

        let sub1 = "LB Kernel  |  Hybrid Microkernel";
        let sub1_w = measure_text_width(sub1, 1);
        scene.text_rgba(
            d.x + d.w.saturating_sub(sub1_w) / 2,
            d.y + 116,
            1,
            sub1,
            RgbaColor::from_rgb(LiberatePalette::SECONDARY, 255),
        );

        let gpu_line = if self.gpu_active {
            "Graphics: VirtIO-GPU 2D Accelerated"
        } else {
            "Graphics: Linear Framebuffer (WC)"
        };
        let gw = measure_text_width(gpu_line, 1);
        scene.text_rgba(
            d.x + d.w.saturating_sub(gw) / 2,
            d.y + 140,
            1,
            gpu_line,
            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 235),
        );

        let copy = "Copyright (C) HKERX";
        let cw = measure_text_width(copy, 1);
        scene.text_rgba(
            d.x + d.w.saturating_sub(cw) / 2,
            d.y + 166,
            1,
            copy,
            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 175),
        );

        let cr = self.about_dialog_close_rect();
        let chov = cr.contains_point(self.cursor_x, self.cursor_y);
        scene.rounded_rect(
            cr,
            7,
            RgbaColor::from_rgb(
                if chov { LiberatePalette::SECONDARY } else { LiberatePalette::ACCENT_VIOLET },
                235,
            ),
        );
        let clw = measure_text_width(close_lbl, 1);
        scene.text_rgba(
            cr.x + cr.w.saturating_sub(clw) / 2,
            cr.y + cr.h.saturating_sub(lh) / 2,
            1,
            close_lbl,
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 255),
        );
    }

    fn build_top_menubar<'a>(&'a self, scene: &mut SceneBuilder<'a>) {
        let bar = self.top_menubar_rect();
        if bar.is_empty() {
            return;
        }
        scene.alpha_rect(
            bar,
            RgbaColor::rgba(0x21, 0x20, 0x3A, self.surface_alpha(192, 255)),
        );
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

        let clock_str = self.clock_display_str();
        let clock_w = measure_text_width(clock_str, 1);
        let clock_x = bar.right().saturating_sub(clock_w + 16);
        let ime_r = self.menubar_input_method_pill_rect();
        let right_tray_left = ime_r.x.saturating_sub(106);

        let logo_btn = self.menubar_liberate_logo_rect();
        if self.system_menu_open || logo_btn.contains_point(self.cursor_x, self.cursor_y) {
            scene.rounded_rect(
                logo_btn,
                6,
                RgbaColor::from_rgb(
                    LiberatePalette::ACCENT_VIOLET,
                    if self.system_menu_open { 210 } else { 115 },
                ),
            );
        }
        scene.liberate_logo(
            Rect::new(bar.x + 12, bar.y + bar.h.saturating_sub(15) / 2, 17, 15),
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 255),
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
                RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, self.surface_alpha(168, 255)),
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
                    RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, self.surface_alpha(155, 255)),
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

        scene.text(clock_x, ty, 1, clock_str, LiberatePalette::PURE_WHITE);

        let ime_jp = self.jelly_params(JellyBtnId::MenuBarIme);
        let ime_hov = ime_jp.scale_permille > 1005;
        scene.jelly_rounded_rect(
            ime_r,
            6,
            RgbaColor::rgba(
                if ime_hov { 0x48 } else { 0x32 },
                if ime_hov { 0x41 } else { 0x30 },
                if ime_hov { 0x78 } else { 0x54 },
                self.surface_alpha(if ime_hov { 236 } else { 210 }, 255),
            ),
            ime_jp,
        );
        scene.jelly_rounded_border(
            ime_r,
            6,
            1,
            RgbaColor::from_rgb(
                if ime_hov {
                    LiberatePalette::SECONDARY
                } else {
                    LiberatePalette::SURFACE_MIST
                },
                if ime_hov { 210 } else { 115 },
            ),
            ime_jp,
        );
        let ibadge = self.input_method.menubar_badge();
        let ib_w = measure_text_width(ibadge, 1);
        let (iox, ioy) = ime_jp.content_offset();
        scene.text(
            ((ime_r.x + (ime_r.w.saturating_sub(ib_w)) / 2) as i32 + iox).max(0) as u32,
            (ty as i32 + ioy).max(0) as u32,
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
            if self.vfx.ambient_shadows {
                scene.drop_shadow(sq, 12, 8, 3, RgbaColor::rgba(0x09, 0x08, 0x14, 96));
            }
            let d_jp = JellyBtnId::desktop_icon(idx)
                .map(|id| self.jelly_params(id))
                .unwrap_or(JellyParams::IDENTITY);
            let d_hov = d_jp.scale_permille > 1008;
            scene.jelly_rounded_gradient(
                sq,
                12,
                tint.lerp(LiberatePalette::PURE_WHITE, if d_hov { 64 } else { 36 }),
                tint,
                self.surface_alpha(if d_hov { 248 } else { 236 }, 255),
                d_jp,
            );
            scene.jelly_rounded_border(
                sq,
                12,
                1,
                RgbaColor::from_rgb(
                    if d_hov {
                        LiberatePalette::SECONDARY
                    } else {
                        LiberatePalette::PURE_WHITE
                    },
                    if d_hov { 180 } else { 76 },
                ),
                d_jp,
            );
            let glyph_c = if app == SystemAppId::Terminal {
                LiberatePalette::SECONDARY
            } else {
                LiberatePalette::PURE_WHITE
            };
            let (gix, giy, gisz) = d_jp.transform_icon(sq.x + 13, sq.y + 13, 22);
            scene.icon(
                gix,
                giy,
                gisz,
                app.icon_kind(),
                RgbaColor::from_rgb(glyph_c, 250),
            );

            let label = tr(loc, app.title_key());
            let lw = measure_text_width(label, 1);
            let lx = (sq.x + sq.w / 2).saturating_sub(lw / 2).max(wx + 6);
            scene.text(lx, sq.bottom() + 4, 1, label, LiberatePalette::PURE_WHITE);
        }

        // 先繪製所有開啟中之真實視窗（按 Z-Order）
        let top_wid = self.focused_window().map(|w| w.window_id).unwrap_or(0);
        for zi in 0..self.z_len {
            let win = &self.windows[self.z_order[zi] as usize];
            if !win.open || win.minimized {
                continue;
            }
            let r = win.current_display_rect();
            let op = win.current_opacity_scale();
            self.render_window_visual(
                scene,
                r,
                win.app,
                win.maximized,
                win.window_id == top_wid,
                op,
            );
        }

        // 再繪製正在關閉淡出或縮小飛入 Taskbar 之過渡視窗殘影
        for g in &self.ghosts {
            if !g.active {
                continue;
            }
            let r = g.current_rect();
            let op = g.current_opacity_scale();
            if op > 4 {
                self.render_window_visual(scene, r, g.app, g.maximized, false, op);
            }
        }
    }

    fn render_window_visual<'a>(
        &'a self,
        scene: &mut SceneBuilder<'a>,
        r: Rect,
        app: SystemAppId,
        is_maximized: bool,
        is_focused: bool,
        opacity_scale: u8,
    ) {
        if r.w < 14 || r.h < 12 || opacity_scale == 0 {
            return;
        }
        let loc = self.locale();
        let rad: u16 = if is_maximized && r.w >= self.surface.width.saturating_sub(8) {
            0
        } else {
            (r.h / 2).min(12) as u16
        };

        if self.vfx.ambient_shadows && rad > 0 && opacity_scale >= 64 && r.w >= 88 && r.h >= 48 {
            let sh_base = if is_focused { 138u32 } else { 96u32 };
            let sh_a = ((sh_base * (opacity_scale as u32)) / 255) as u8;
            scene.drop_shadow(
                r,
                rad,
                if is_focused { 16 } else { 10 },
                5,
                RgbaColor::rgba(0x07, 0x06, 0x12, sh_a),
            );
        }

        let glass_a = self.surface_alpha(if is_focused { 242 } else { 218 }, opacity_scale);
        scene.rounded_rect(r, rad, RgbaColor::rgba(0x1D, 0x1C, 0x32, glass_a));

        let scale_a = |a: u8| -> u8 { (((a as u32) * (opacity_scale as u32) + 127) / 255) as u8 };

        // 標題列（圖示 + 視窗標題 + 縮小／放大還原／關閉 三鍵）
        if r.h >= 34 && r.w >= 130 {
            scene.icon(
                r.x + 16,
                r.y + 11,
                16,
                app.icon_kind(),
                RgbaColor::from_rgb(LiberatePalette::SECONDARY, scale_a(245)),
            );

            let title = tr(loc, app.title_key());
            let tw = measure_text_width(title, 1);
            if r.x + 40 + tw + 92 <= r.right() {
                scene.text_rgba(
                    r.x + 40,
                    r.y + 10,
                    1,
                    title,
                    RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, opacity_scale),
                );
            }

            if r.w >= 170 {
                let min_r = Self::minimize_rect_for(r);
                let max_r = Self::maximize_rect_for(r);
                let cls_r = Self::close_rect_for(r);

                let win_jp = |id: JellyBtnId| -> JellyParams {
                    if is_focused {
                        self.jelly_params(id)
                    } else {
                        JellyParams::IDENTITY
                    }
                };
                let min_jp = win_jp(JellyBtnId::WinMinimize);
                let max_jp = win_jp(JellyBtnId::WinMaximize);
                let cls_jp = win_jp(JellyBtnId::WinClose);

                // 1. 縮小圓鈕 (#FFDE59 + 果凍懸浮放大)
                scene.jelly_rounded_rect(
                    min_r,
                    8,
                    RgbaColor::from_rgb(
                        LiberatePalette::SECONDARY,
                        scale_a(if min_jp.scale_permille > 1008 { 255 } else { 232 }),
                    ),
                    min_jp,
                );
                let (mn_x, mn_y, mn_sz) = min_jp.transform_icon(min_r.x, min_r.y, 16);
                scene.icon(
                    mn_x,
                    mn_y,
                    mn_sz,
                    UiIconKind::WinMinimize,
                    RgbaColor::from_rgb(LiberatePalette::DEEP_CANVAS, scale_a(250)),
                );

                // 2. 放大／還原圓鈕 (#634FA2 + 果凍懸浮放大)
                let max_c = if max_jp.scale_permille > 1008 {
                    LiberatePalette::ACCENT_VIOLET.lerp(LiberatePalette::PURE_WHITE, 42)
                } else {
                    LiberatePalette::ACCENT_VIOLET
                };
                scene.jelly_rounded_rect(max_r, 8, RgbaColor::from_rgb(max_c, scale_a(236)), max_jp);
                let (mx_x, mx_y, mx_sz) = max_jp.transform_icon(max_r.x, max_r.y, 16);
                scene.icon(
                    mx_x,
                    mx_y,
                    mx_sz,
                    if is_maximized {
                        UiIconKind::WinRestore
                    } else {
                        UiIconKind::WinMaximize
                    },
                    RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, scale_a(250)),
                );

                // 3. 關閉圓鈕 (#EF1C22 + 果凍懸浮放大)
                let cls_c = if cls_jp.scale_permille > 1008 {
                    LiberatePalette::ALERT_CRIMSON.lerp(LiberatePalette::PURE_WHITE, 36)
                } else {
                    LiberatePalette::ALERT_CRIMSON
                };
                scene.jelly_rounded_rect(cls_r, 8, RgbaColor::from_rgb(cls_c, scale_a(240)), cls_jp);
                let (cl_x, cl_y, cl_sz) = cls_jp.transform_icon(cls_r.x, cls_r.y, 16);
                scene.icon(
                    cl_x,
                    cl_y,
                    cl_sz,
                    UiIconKind::WinClose,
                    RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, scale_a(250)),
                );
            }
        }

        // 當視窗縮細飛向 Taskbar 時，內文於高度 260->196px 間先行平滑淡出，徹底杜絕文字溢位
        if r.w >= 340 && r.h >= 196 {
            let size_fade: u32 = if r.h >= 260 {
                255
            } else {
                ((r.h - 196) * 255) / 64
            };
            let body_a = (((opacity_scale as u32) * size_fade) / 255) as u8;

            if body_a > 8 {
                let ba = |a: u8| -> u8 { (((a as u32) * (body_a as u32) + 127) / 255) as u8 };
                scene.alpha_rect(
                    Rect::new(r.x + 1, r.y + 38, r.w - 2, 1),
                    RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, ba(46)),
                );

                let bx = r.x + 22;
                let by = r.y + 46;
                let btn_w = r.w.saturating_sub(44);

                match app {
                    SystemAppId::Settings => {
                        let s_jp = |id: JellyBtnId| -> JellyParams {
                            if is_focused {
                                self.jelly_params(id)
                            } else {
                                JellyParams::IDENTITY
                            }
                        };

                        // 1. 系統顯示語言（果凍按鈕）
                        scene.text_rgba(
                            bx,
                            r.y + 44,
                            1,
                            tr(loc, TextKey::SettingsLangLabel),
                            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, body_a),
                        );
                        let lbtn = Self::settings_language_button_rect_for(r);
                        if lbtn.bottom() + 8 < r.bottom() {
                            let ljp = s_jp(JellyBtnId::SettingsLang);
                            let lhov = ljp.scale_permille > 1004;
                            scene.jelly_rounded_rect(
                                lbtn,
                                9,
                                RgbaColor::from_rgb(
                                    LiberatePalette::ACCENT_VIOLET,
                                    self.surface_alpha(if lhov { 215 } else { 185 }, body_a),
                                ),
                                ljp,
                            );
                            scene.jelly_rounded_border(
                                lbtn,
                                9,
                                1,
                                RgbaColor::from_rgb(
                                    LiberatePalette::SECONDARY,
                                    ba(if lhov { 240 } else { 190 }),
                                ),
                                ljp,
                            );
                            let (lox, loy) = ljp.content_offset();
                            scene.text_rgba(
                                ((lbtn.x + 14) as i32 + lox).max(0) as u32,
                                ((lbtn.y + 6) as i32 + loy).max(0) as u32,
                                1,
                                tr(loc, TextKey::SettingsLangCurrentName),
                                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, body_a),
                            );
                            let lact = tr(loc, TextKey::SettingsSwitchAction);
                            let law = measure_text_width(lact, 1);
                            scene.text_rgba(
                                (lbtn.right().saturating_sub(law + 14) as i32 + lox).max(0) as u32,
                                ((lbtn.y + 6) as i32 + loy).max(0) as u32,
                                1,
                                lact,
                                RgbaColor::from_rgb(LiberatePalette::SECONDARY, body_a),
                            );
                        }

                        // 2. 語音助理及 AI 方言（果凍按鈕）
                        let dbtn = Self::settings_dialect_button_rect_for(r);
                        if dbtn.bottom() + 22 < r.bottom() {
                            let djp = s_jp(JellyBtnId::SettingsDialect);
                            let dhov = djp.scale_permille > 1004;
                            scene.text_rgba(
                                bx,
                                r.y + 100,
                                1,
                                tr(loc, TextKey::SettingsDialectLabel),
                                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, body_a),
                            );
                            scene.jelly_rounded_rect(
                                dbtn,
                                9,
                                RgbaColor::from_rgb(
                                    if dhov {
                                        LiberatePalette::PRIMARY.lerp(LiberatePalette::ACCENT_VIOLET, 80)
                                    } else {
                                        LiberatePalette::PRIMARY
                                    },
                                    self.surface_alpha(228, body_a),
                                ),
                                djp,
                            );
                            scene.jelly_rounded_border(
                                dbtn,
                                9,
                                1,
                                RgbaColor::from_rgb(
                                    if dhov {
                                        LiberatePalette::SECONDARY
                                    } else {
                                        LiberatePalette::SURFACE_MIST
                                    },
                                    ba(if dhov { 210 } else { 115 }),
                                ),
                                djp,
                            );
                            let (dox, doy) = djp.content_offset();
                            scene.text_rgba(
                                ((dbtn.x + 14) as i32 + dox).max(0) as u32,
                                ((dbtn.y + 6) as i32 + doy).max(0) as u32,
                                1,
                                self.dialect().display_name(),
                                RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, body_a),
                            );
                            let dact = tr(loc, TextKey::SettingsDialectSwitchAction);
                            let daw = measure_text_width(dact, 1);
                            scene.text_rgba(
                                (dbtn.right().saturating_sub(daw + 14) as i32 + dox).max(0) as u32,
                                ((dbtn.y + 6) as i32 + doy).max(0) as u32,
                                1,
                                dact,
                                RgbaColor::from_rgb(LiberatePalette::SECONDARY, body_a),
                            );
                            scene.text_rgba(
                                bx,
                                dbtn.bottom() + 3,
                                1,
                                tr(loc, TextKey::SettingsDialectNote),
                                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, body_a),
                            );
                        }

                        // 3. 鍵盤輸入法（果凍按鈕）
                        let ibtn = Self::settings_ime_button_rect_for(r);
                        if ibtn.bottom() + 8 < r.bottom() {
                            let ijp = s_jp(JellyBtnId::SettingsIme);
                            let ihov = ijp.scale_permille > 1004;
                            scene.text_rgba(
                                bx,
                                r.y + 178,
                                1,
                                tr(loc, TextKey::SettingsImeLabel),
                                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, body_a),
                            );
                            scene.jelly_rounded_rect(
                                ibtn,
                                9,
                                RgbaColor::rgba(
                                    if ihov { 0x38 } else { 0x2A },
                                    if ihov { 0x34 } else { 0x28 },
                                    if ihov { 0x62 } else { 0x48 },
                                    self.surface_alpha(225, body_a),
                                ),
                                ijp,
                            );
                            scene.jelly_rounded_border(
                                ibtn,
                                9,
                                1,
                                RgbaColor::from_rgb(
                                    if ihov {
                                        LiberatePalette::SECONDARY
                                    } else {
                                        LiberatePalette::SURFACE_MIST
                                    },
                                    ba(if ihov { 205 } else { 105 }),
                                ),
                                ijp,
                            );
                            let (iox, ioy) = ijp.content_offset();
                            scene.text_rgba(
                                ((ibtn.x + 14) as i32 + iox).max(0) as u32,
                                ((ibtn.y + 6) as i32 + ioy).max(0) as u32,
                                1,
                                self.input_method.display_name(),
                                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, body_a),
                            );
                            let iact = tr(loc, TextKey::SettingsImeSwitchAction);
                            let iaw = measure_text_width(iact, 1);
                            scene.text_rgba(
                                (ibtn.right().saturating_sub(iaw + 14) as i32 + iox).max(0) as u32,
                                ((ibtn.y + 6) as i32 + ioy).max(0) as u32,
                                1,
                                iact,
                                RgbaColor::from_rgb(LiberatePalette::SECONDARY, body_a),
                            );
                        }

                        // 4. 視覺效果與硬件性能評級徽章 + 2x2 視覺特效獨立果凍開關
                        if r.y + 298 < r.bottom() {
                            scene.text_rgba(
                                bx,
                                r.y + 238,
                                1,
                                tr(loc, TextKey::SettingsVisualSection),
                                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, body_a),
                            );

                            let tier_txt = tr(loc, perf_tier_key(self.perf_tier));
                            let tier_w = measure_text_width(tier_txt, 1) + 20;
                            let tier_r = Rect::new(
                                (bx + btn_w).saturating_sub(tier_w),
                                r.y + 235,
                                tier_w,
                                22,
                            );
                            let (tier_bg, tier_fg) = match self.perf_tier {
                                HardwarePerfTier::CoreSoloOrAbove => (
                                    LiberatePalette::STATUS_FOREST,
                                    LiberatePalette::SECONDARY,
                                ),
                                HardwarePerfTier::Pentium3Class => (
                                    LiberatePalette::ACCENT_VIOLET,
                                    LiberatePalette::SOFT_CREAM,
                                ),
                                HardwarePerfTier::EmbeddedMinimal => (
                                    LiberatePalette::WARM_EARTH,
                                    LiberatePalette::PURE_WHITE,
                                ),
                            };
                            scene.rounded_rect(
                                tier_r,
                                11,
                                RgbaColor::from_rgb(tier_bg, self.surface_alpha(210, body_a)),
                            );
                            scene.rounded_border(
                                tier_r,
                                11,
                                1,
                                RgbaColor::from_rgb(tier_fg, ba(165)),
                            );
                            scene.text_rgba(
                                tier_r.x + 10,
                                tier_r.y + 2,
                                1,
                                tier_txt,
                                RgbaColor::from_rgb(tier_fg, body_a),
                            );

                            let vfx_specs = [
                                (TextKey::VfxAnimations, self.vfx.animations),
                                (TextKey::VfxTranslucency, self.vfx.translucency),
                                (TextKey::VfxHoverJelly, self.vfx.hover_jelly),
                                (TextKey::VfxAmbientShadows, self.vfx.ambient_shadows),
                            ];
                            for (vi, (vkey, is_on)) in vfx_specs.iter().enumerate() {
                                let tr_btn = Self::settings_vfx_toggle_rect_for(r, vi);
                                if tr_btn.bottom() + 6 >= r.bottom() {
                                    continue;
                                }
                                let vjp = JellyBtnId::settings_vfx_toggle(vi)
                                    .map(&s_jp)
                                    .unwrap_or(JellyParams::IDENTITY);
                                let vhov = vjp.scale_permille > 1004;
                                let fill_c = if *is_on {
                                    RgbaColor::from_rgb(
                                        LiberatePalette::ACCENT_VIOLET,
                                        self.surface_alpha(if vhov { 222 } else { 186 }, body_a),
                                    )
                                } else {
                                    RgbaColor::rgba(
                                        if vhov { 0x30 } else { 0x22 },
                                        if vhov { 0x2E } else { 0x21 },
                                        if vhov { 0x52 } else { 0x3B },
                                        self.surface_alpha(195, body_a),
                                    )
                                };
                                let border_c = if *is_on {
                                    RgbaColor::from_rgb(
                                        LiberatePalette::SECONDARY,
                                        ba(if vhov { 235 } else { 170 }),
                                    )
                                } else {
                                    RgbaColor::from_rgb(
                                        LiberatePalette::SURFACE_MIST,
                                        ba(if vhov { 155 } else { 72 }),
                                    )
                                };
                                scene.jelly_rounded_rect(tr_btn, 9, fill_c, vjp);
                                scene.jelly_rounded_border(tr_btn, 9, 1, border_c, vjp);

                                let (vox, voy) = vjp.content_offset();
                                scene.text_rgba(
                                    ((tr_btn.x + 12) as i32 + vox).max(0) as u32,
                                    ((tr_btn.y + 6) as i32 + voy).max(0) as u32,
                                    1,
                                    tr(loc, *vkey),
                                    RgbaColor::from_rgb(
                                        if *is_on {
                                            LiberatePalette::PURE_WHITE
                                        } else {
                                            LiberatePalette::SURFACE_MIST
                                        },
                                        body_a,
                                    ),
                                );

                                let st_txt = tr(
                                    loc,
                                    if *is_on {
                                        TextKey::ToggleOn
                                    } else {
                                        TextKey::ToggleOff
                                    },
                                );
                                let st_w = (measure_text_width(st_txt, 1) + 14).max(30);
                                let pill_x =
                                    (tr_btn.right().saturating_sub(st_w + 8) as i32 + vox).max(0)
                                        as u32;
                                let pill_y = ((tr_btn.y + 5) as i32 + voy).max(0) as u32;
                                let st_pill = Rect::new(pill_x, pill_y, st_w, 20);
                                scene.rounded_rect(
                                    st_pill,
                                    10,
                                    if *is_on {
                                        RgbaColor::from_rgb(LiberatePalette::SECONDARY, ba(238))
                                    } else {
                                        RgbaColor::rgba(0x15, 0x14, 0x26, ba(200))
                                    },
                                );
                                let st_tw = measure_text_width(st_txt, 1);
                                scene.text_rgba(
                                    st_pill.x + (st_pill.w.saturating_sub(st_tw)) / 2,
                                    st_pill.y + 1,
                                    1,
                                    st_txt,
                                    RgbaColor::from_rgb(
                                        if *is_on {
                                            LiberatePalette::DEEP_CANVAS
                                        } else {
                                            LiberatePalette::SURFACE_MIST
                                        },
                                        body_a,
                                    ),
                                );
                            }
                        }

                        // 5. 底部圖形合成後端資訊列
                        if r.y + 364 < r.bottom() {
                            let blbl = tr(loc, TextKey::SettingsBackendLabel);
                            let blw = measure_text_width(blbl, 1);
                            scene.text_rgba(
                                bx,
                                r.y + 342,
                                1,
                                blbl,
                                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, body_a),
                            );
                            scene.text_rgba(
                                bx + blw + 14,
                                r.y + 342,
                                1,
                                self.telemetry.backend_tier.label(),
                                RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, body_a),
                            );
                        }
                    }
                    SystemAppId::Files => {
                        scene.text_rgba(
                            bx,
                            by,
                            1,
                            tr(loc, TextKey::FilesVfsHeader),
                            RgbaColor::from_rgb(LiberatePalette::SECONDARY, body_a),
                        );
                        for (i, stream_path) in [
                            "/sys/mdm.state  (:lockmsg)",
                            "/sys/cloud.bak  (:wallpaper, :digest)",
                        ]
                        .iter()
                        .enumerate()
                        {
                            let row = Rect::new(bx, by + 30 + (i as u32) * 36, btn_w, 30);
                            if row.bottom() + 8 >= r.bottom() {
                                break;
                            }
                            scene.rounded_rect(
                                row,
                                8,
                                RgbaColor::rgba(0x28, 0x27, 0x44, self.surface_alpha(175, body_a)),
                            );
                            scene.icon(
                                row.x + 10,
                                row.y + 7,
                                16,
                                UiIconKind::FolderGlyph,
                                RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, ba(240)),
                            );
                            scene.text_rgba(
                                row.x + 34,
                                row.y + 6,
                                1,
                                stream_path,
                                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, body_a),
                            );
                        }
                        if by + 132 < r.bottom() {
                            scene.text_rgba(
                                bx,
                                by + 112,
                                1,
                                tr(loc, TextKey::FilesStreamEncrypted),
                                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, body_a),
                            );
                        }
                    }
                    SystemAppId::Security => {
                        scene.text_rgba(
                            bx,
                            by,
                            1,
                            tr(loc, TextKey::SecurityIommuHeader),
                            RgbaColor::from_rgb(LiberatePalette::SECONDARY, body_a),
                        );
                        scene.text_rgba(
                            bx,
                            by + 24,
                            1,
                            self.telemetry.iommu_mode_name,
                            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, body_a),
                        );
                        if by + 106 < r.bottom() {
                            scene.text_rgba(
                                bx,
                                by + 58,
                                1,
                                tr(loc, TextKey::SecurityMdmHeader),
                                RgbaColor::from_rgb(LiberatePalette::SECONDARY, body_a),
                            );
                            scene.text_rgba(
                                bx,
                                by + 82,
                                1,
                                tr(loc, TextKey::SecurityActiveEnforced),
                                RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, body_a),
                            );
                        }
                    }
                    SystemAppId::Terminal => {
                        let term_box = Rect::new(
                            r.x + 12,
                            r.y + 44,
                            r.w.saturating_sub(24),
                            r.h.saturating_sub(56),
                        );
                        if term_box.w >= 120 && term_box.h >= 64 {
                            scene.rounded_rect(
                                term_box,
                                8,
                                RgbaColor::rgba(
                                    0x10,
                                    0x0F,
                                    0x1D,
                                    self.surface_alpha(232, body_a),
                                ),
                            );
                            scene.rounded_border(
                                term_box,
                                8,
                                1,
                                RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, ba(115)),
                            );

                            let lh = line_height_for_scale(1);
                            let row_step = (lh + 3).max(17);
                            let inner_h = term_box.h.saturating_sub(14);
                            let max_total_rows = (inner_h / row_step).max(1) as usize;
                            // 主流無框流式終端機：保留最末 1 行作即時輸入提示，緊貼歷史輸出正下方
                            let max_hist_rows = max_total_rows.saturating_sub(1);
                            let total = self.terminal.line_count();
                            let start_idx = total.saturating_sub(max_hist_rows);
                            let vis_hist = total.saturating_sub(start_idx);
                            for (row_i, line_idx) in (start_idx..total).enumerate() {
                                if let Some(line) = self.terminal.line(line_idx) {
                                    let fg = match line.tone {
                                        TermLineTone::Normal => LiberatePalette::PURE_WHITE,
                                        TermLineTone::Prompt => LiberatePalette::SECONDARY,
                                        TermLineTone::Accent => LiberatePalette::SOFT_CREAM,
                                        TermLineTone::Muted => LiberatePalette::SURFACE_MIST,
                                        TermLineTone::Error => LiberatePalette::ALERT_CRIMSON,
                                    };
                                    let ly = term_box.y + 8 + (row_i as u32) * row_step;
                                    scene.text_rgba(
                                        term_box.x + 10,
                                        ly,
                                        1,
                                        line.as_str(),
                                        RgbaColor::from_rgb(fg, body_a),
                                    );
                                }
                            }

                            let prompt_prefix = "lb@liberate:~$ ";
                            let prefix_w = measure_text_width(prompt_prefix, 1);
                            let px = term_box.x + 10;
                            let py = term_box.y + 8 + (vis_hist as u32) * row_step;
                            scene.text_rgba(
                                px,
                                py,
                                1,
                                prompt_prefix,
                                RgbaColor::from_rgb(LiberatePalette::SECONDARY, body_a),
                            );
                            let input_s = self.terminal.input_str();
                            let input_x = px + prefix_w;
                            if !input_s.is_empty() {
                                scene.text_rgba(
                                    input_x,
                                    py,
                                    1,
                                    input_s,
                                    RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, body_a),
                                );
                            }
                            let cur_x = (input_x + measure_text_width(input_s, 1) + 2)
                                .min(term_box.right().saturating_sub(14));
                            let cur_r = Rect::new(cur_x, py + 1, 8, lh.saturating_sub(2).max(12));
                            if is_focused {
                                scene.rounded_rect(
                                    cur_r,
                                    2,
                                    RgbaColor::from_rgb(LiberatePalette::SECONDARY, ba(235)),
                                );
                            } else {
                                scene.rounded_border(
                                    cur_r,
                                    2,
                                    1,
                                    RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, ba(130)),
                                );
                            }
                        }
                    }
                }
            }
        }

        if rad > 0 {
            scene.rounded_border(
                r,
                rad,
                1,
                RgbaColor::from_rgb(
                    if is_focused {
                        LiberatePalette::SURFACE_MIST
                    } else {
                        LiberatePalette::PRIMARY
                    },
                    scale_a(if is_focused { 88 } else { 54 }),
                ),
            );
        }
    }

    fn build_bottom_taskbar<'a>(&'a self, scene: &mut SceneBuilder<'a>, bot_bar: Rect) {
        scene.alpha_rect(
            bot_bar,
            RgbaColor::rgba(0x1C, 0x1B, 0x32, self.surface_alpha(218, 255)),
        );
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
                RgbaColor::from_rgb(LiberatePalette::SECONDARY, self.surface_alpha(242, 255)),
                RgbaColor::from_rgb(LiberatePalette::DEEP_CANVAS, 255),
            )
        } else {
            (
                RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, self.surface_alpha(178, 255)),
                RgbaColor::from_rgb(LiberatePalette::SECONDARY, 255),
            )
        };
        let start_jp = self.jelly_params(JellyBtnId::StartButton);
        let start_hov = start_jp.scale_permille > 1008;
        scene.jelly_rounded_rect(start_r, 9, start_bg, start_jp);
        scene.jelly_rounded_border(
            start_r,
            9,
            1,
            RgbaColor::from_rgb(
                if start_hov {
                    LiberatePalette::SECONDARY
                } else {
                    LiberatePalette::PURE_WHITE
                },
                if start_hov { 195 } else { 72 },
            ),
            start_jp,
        );
        let (six, siy, sisz) = start_jp.transform_icon(
            start_r.x + (start_r.w - 18) / 2,
            start_r.y + (start_r.h - 18) / 2,
            18,
        );
        scene.icon(six, siy, sisz, UiIconKind::LiberateTiles, start_ic);

        let search_txt = tr(loc, TextKey::SearchPlaceholder);
        let search_r = Rect::new(start_r.right() + 10, bot_bar.y + 6, 132, bot_bar.h - 12);
        scene.rounded_rect(
            search_r,
            14,
            RgbaColor::rgba(0x12, 0x11, 0x22, self.surface_alpha(160, 255)),
        );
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

        for (idx, &app) in BUILTIN_APPS.iter().enumerate() {
            let title = tr(loc, app.title_key());
            let pill_w = measure_text_width(title, 1) + 44;
            if tx + pill_w + 16 >= bot_bar.right() {
                break;
            }
            let pr = Rect::new(tx, bot_bar.y + 5, pill_w, bot_bar.h - 10);
            let is_open = self.windows.iter().any(|w| w.open && w.app == app);
            let is_focused = !self.all_apps_open && focused_app == Some(app);
            let p_jp = JellyBtnId::taskbar_pill(idx)
                .map(|id| self.jelly_params(id))
                .unwrap_or(JellyParams::IDENTITY);
            let p_hov = p_jp.scale_permille > 1005;

            if is_focused {
                scene.jelly_rounded_rect(
                    pr,
                    9,
                    RgbaColor::rgba(0x63, 0x4F, 0xA2, self.surface_alpha(if p_hov { 190 } else { 148 }, 255)),
                    p_jp,
                );
                scene.jelly_rounded_border(
                    pr,
                    9,
                    1,
                    RgbaColor::from_rgb(
                        if p_hov { LiberatePalette::SECONDARY } else { LiberatePalette::SURFACE_MIST },
                        if p_hov { 150 } else { 68 },
                    ),
                    p_jp,
                );
            } else if is_open || p_hov {
                scene.jelly_rounded_rect(
                    pr,
                    9,
                    RgbaColor::rgba(
                        if p_hov { 0x3D } else { 0x2C },
                        if p_hov { 0x3A } else { 0x2B },
                        if p_hov { 0x66 } else { 0x4B },
                        self.surface_alpha(if p_hov { 156 } else { 118 }, 255),
                    ),
                    p_jp,
                );
                if p_hov {
                    scene.jelly_rounded_border(
                        pr,
                        9,
                        1,
                        RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 110),
                        p_jp,
                    );
                }
            }

            let (pix, piy, pisz) = p_jp.transform_icon(pr.x + 11, pr.y + (pr.h - 16) / 2, 16);
            scene.icon(
                pix,
                piy,
                pisz,
                app.icon_kind(),
                RgbaColor::from_rgb(
                    if is_focused || p_hov {
                        LiberatePalette::SECONDARY
                    } else {
                        LiberatePalette::SURFACE_MIST
                    },
                    245,
                ),
            );
            let (pox, poy) = p_jp.content_offset();
            scene.text(
                (pr.x as i32 + 33 + pox).max(0) as u32,
                ((pr.y + (pr.h.saturating_sub(lh)) / 2) as i32 + poy).max(0) as u32,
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
    }

    fn build_start_screen_overview<'a>(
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

        let tab1_x = x0 + pad_x;
        let tab1_w = measure_text_width(all_apps_str, 2);
        let tab2_x = tab1_x + tab1_w + 32;
        let tab2_w = measure_text_width(widgets_str, 2);

        // Start Screen 分頁切換彈簧插值 (0 = 所有應用程式, 1000 = 小工具)
        let blend = self.tab_slide_spring.position_px();
        let blend_clamped = blend.clamp(0, 1000);
        let t_color = ((blend_clamped * 255) / 1000) as u8;
        let t1_fg = LiberatePalette::PURE_WHITE.lerp(LiberatePalette::SURFACE_MIST, t_color);
        let t2_fg = LiberatePalette::SURFACE_MIST.lerp(LiberatePalette::PURE_WHITE, t_color);

        // 底線滑動 + 中途彈性微拉伸效果
        let ul_base_x = (tab1_x as i32)
            + ((((tab2_x as i32) - (tab1_x as i32)) * blend) / 1000);
        let ul_base_w = (tab1_w as i32)
            + ((((tab2_w as i32) - (tab1_w as i32)) * blend_clamped) / 1000);
        let stretch = (blend_clamped * (1000 - blend_clamped)) / 14_000; // 中點約 +18px 彈性延展
        let ul_x = (ul_base_x - stretch / 2).max(x0 as i32) as u32;
        let ul_w = (ul_base_w + stretch).max(16) as u32;

        let t1_jp = self.jelly_params(JellyBtnId::StartTabApps);
        let t2_jp = self.jelly_params(JellyBtnId::StartTabWidgets);
        if t1_jp.scale_permille > 1004 {
            let bg1 = Rect::new(tab1_x.saturating_sub(10), hdr_y.saturating_sub(4), tab1_w + 20, h_lh + 8);
            scene.jelly_rounded_rect(
                bg1,
                10,
                RgbaColor::rgba(0x46, 0x3D, 0x74, self.surface_alpha(96, 255)),
                t1_jp,
            );
        }
        if t2_jp.scale_permille > 1004 {
            let bg2 = Rect::new(tab2_x.saturating_sub(10), hdr_y.saturating_sub(4), tab2_w + 20, h_lh + 8);
            scene.jelly_rounded_rect(
                bg2,
                10,
                RgbaColor::rgba(0x46, 0x3D, 0x74, self.surface_alpha(96, 255)),
                t2_jp,
            );
        }
        let (t1_ox, t1_oy) = t1_jp.content_offset();
        let (t2_ox, t2_oy) = t2_jp.content_offset();
        scene.text((tab1_x as i32 + t1_ox).max(0) as u32, (hdr_y as i32 + t1_oy).max(0) as u32, 2, all_apps_str, t1_fg);
        scene.text((tab2_x as i32 + t2_ox).max(0) as u32, (hdr_y as i32 + t2_oy).max(0) as u32, 2, widgets_str, t2_fg);
        scene.rounded_rect(
            Rect::new(ul_x, hdr_y + h_lh + 4, ul_w, 4),
            2,
            RgbaColor::from_rgb(LiberatePalette::SECONDARY, 250),
        );

        if w >= 700 {
            let hint = tr(loc, TextKey::FindSystemAppsHint);
            let sr_w = (measure_text_width(hint, 1) + 48).max(220);
            let sr = Rect::new(x0 + w - pad_x - sr_w, hdr_y + 2, sr_w, 32);
            scene.rounded_rect(
                sr,
                16,
                RgbaColor::rgba(0x16, 0x15, 0x2A, self.surface_alpha(180, 255)),
            );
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

        // 1. 「所有應用程式」卡片頁（切往小工具時向左平滑滑移並淡出）
        let apps_alpha = (((1000 - blend_clamped) * 255) / 1000) as u8;
        if apps_alpha > 6 {
            let apps_dx = -((blend_clamped * 88) / 1000);
            self.build_all_apps_cards_layer(
                scene, x0, w, pad_x, grid_top, grid_h, gap, apps_dx, apps_alpha,
            );
        }

        // 2. 「小工具」卡片頁（切往小工具時自右側平滑滑入並淡入）
        let widgets_alpha = ((blend_clamped * 255) / 1000) as u8;
        if widgets_alpha > 6 {
            let widgets_dx = ((1000 - blend_clamped) * 88) / 1000;
            self.build_widgets_cards_layer(
                scene,
                x0,
                w,
                pad_x,
                grid_top,
                gap,
                widgets_dx,
                widgets_alpha,
            );
        }

        // 底部捲動膠囊軸（滑塊同步跟隨分頁彈簧位置）
        let nav_y = y0 + h - 18;
        let track_rect = Rect::new(x0 + pad_x, nav_y, w - pad_x * 2, 6);
        scene.rounded_rect(
            track_rect,
            3,
            RgbaColor::rgba(0x14, 0x13, 0x24, self.surface_alpha(165, 255)),
        );
        let thumb_w = (track_rect.w / 2).max(60);
        let thumb_travel = track_rect.w.saturating_sub(thumb_w) as i32;
        let thumb_x = track_rect.x + (((thumb_travel * blend_clamped) / 1000).max(0) as u32);
        scene.rounded_rect(
            Rect::new(thumb_x, track_rect.y + 1, thumb_w, 4),
            2,
            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 195),
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn build_all_apps_cards_layer<'a>(
        &'a self,
        scene: &mut SceneBuilder<'a>,
        x0: u32,
        w: u32,
        pad_x: u32,
        grid_top: u32,
        grid_h: u32,
        gap: u32,
        dx: i32,
        layer_alpha: u8,
    ) {
        let loc = self.locale();
        let scale_a = |a: u8| -> u8 { (((a as u32) * (layer_alpha as u32) + 127) / 255) as u8 };
        let card_cols: u32 = if self.external_app_count > 0 { 3 } else { 2 };
        let col_w = ((w.saturating_sub(pad_x * 2 + gap * 2)) / 3).clamp(220, 320);
        let card_h = (grid_h * 3 / 4).clamp(160, 250);
        let slide_offset = lerp_i32_q16(40, 0, self.enter_progress_q16).max(0) as u32;

        for cidx in 0..card_cols {
            let stagger = cidx * (slide_offset / 3);
            let raw_cx =
                (x0 + pad_x + cidx * (col_w + gap) + slide_offset + stagger) as i32 + dx;
            if raw_cx + (col_w as i32) <= (x0 as i32) + 8 {
                continue;
            }
            let cx = raw_cx.max(x0 as i32) as u32;
            if cx + col_w > x0 + w {
                continue;
            }
            let card_rect = Rect::new(cx, grid_top, col_w, card_h);
            let tint = match cidx {
                0 => LiberatePalette::PRIMARY,
                1 => LiberatePalette::STATUS_FOREST,
                _ => LiberatePalette::ACCENT_VIOLET,
            };

            if self.vfx.ambient_shadows && layer_alpha >= 96 {
                scene.drop_shadow(
                    card_rect,
                    12,
                    12,
                    4,
                    RgbaColor::rgba(0x08, 0x07, 0x13, scale_a(100)),
                );
            }
            scene.rounded_rect(
                card_rect,
                12,
                RgbaColor::from_rgb(tint, self.surface_alpha(178, layer_alpha)),
            );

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
                    scale_a(if is_focused { 245 } else { 64 }),
                ),
            );

            let cat_key = match cidx {
                0 => TextKey::CatSystemTools,
                1 => TextKey::CatSecurityAdmin,
                _ => TextKey::CatInstalledApps,
            };
            scene.text_rgba(
                cx + 16,
                grid_top + 12,
                1,
                tr(loc, cat_key),
                RgbaColor::from_rgb(
                    if is_focused {
                        LiberatePalette::SECONDARY
                    } else {
                        LiberatePalette::PURE_WHITE
                    },
                    layer_alpha,
                ),
            );
            scene.alpha_rect(
                Rect::new(cx + 14, grid_top + 36, col_w.saturating_sub(28), 1),
                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, scale_a(52)),
            );

            if cidx == 0 || cidx == 1 {
                let slice: &[SystemAppId] = if cidx == 0 {
                    &[SystemAppId::Files, SystemAppId::Terminal, SystemAppId::Settings]
                } else {
                    &[SystemAppId::Security]
                };
                for (ri, &app) in slice.iter().enumerate() {
                    let iy = grid_top + 48 + (ri as u32) * 38;
                    let row_r = Rect::new(cx + 10, iy.saturating_sub(4), col_w.saturating_sub(20), 34);
                    let i_jp = JellyBtnId::start_app_item(app.index())
                        .map(|id| self.jelly_params(id))
                        .unwrap_or(JellyParams::IDENTITY);
                    let i_hov = i_jp.scale_permille > 1004;
                    if i_hov {
                        scene.jelly_rounded_rect(
                            row_r,
                            8,
                            RgbaColor::rgba(0xFF, 0xFF, 0xFF, scale_a(34)),
                            i_jp,
                        );
                        scene.jelly_rounded_border(
                            row_r,
                            8,
                            1,
                            RgbaColor::from_rgb(LiberatePalette::SECONDARY, scale_a(155)),
                            i_jp,
                        );
                    }
                    let ibox = Rect::new(cx + 16, iy, 26, 26);
                    scene.jelly_rounded_rect(
                        ibox,
                        7,
                        RgbaColor::from_rgb(app.accent_tint(), scale_a(235)),
                        i_jp,
                    );
                    let (aix, aiy, aisz) = i_jp.transform_icon(ibox.x + 5, ibox.y + 5, 16);
                    scene.icon(
                        aix,
                        aiy,
                        aisz,
                        app.icon_kind(),
                        RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, scale_a(250)),
                    );
                    let (rox, roy) = i_jp.content_offset();
                    scene.text_rgba(
                        ((cx + 52) as i32 + rox).max(0) as u32,
                        ((iy + 4) as i32 + roy).max(0) as u32,
                        1,
                        tr(loc, app.title_key()),
                        RgbaColor::from_rgb(
                            if i_hov { LiberatePalette::SECONDARY } else { LiberatePalette::PURE_WHITE },
                            layer_alpha,
                        ),
                    );
                }
            } else {
                for ei in 0..self.external_app_count.min(3) {
                    let ext = &self.external_apps[ei];
                    let iy = grid_top + 48 + (ei as u32) * 38;
                    let ibox = Rect::new(cx + 16, iy, 26, 26);
                    scene.rounded_rect(
                        ibox,
                        7,
                        RgbaColor::from_rgb(LiberatePalette::WARM_EARTH, scale_a(235)),
                    );
                    scene.text_rgba(
                        cx + 52,
                        iy + 4,
                        1,
                        ext.name_str(),
                        RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, layer_alpha),
                    );
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_widgets_cards_layer<'a>(
        &'a self,
        scene: &mut SceneBuilder<'a>,
        x0: u32,
        w: u32,
        pad_x: u32,
        grid_top: u32,
        gap: u32,
        dx: i32,
        layer_alpha: u8,
    ) {
        let loc = self.locale();
        let scale_a = |a: u8| -> u8 { (((a as u32) * (layer_alpha as u32) + 127) / 255) as u8 };
        let card1_w = ((w.saturating_sub(pad_x * 2 + gap)) / 2).clamp(240, 440);
        let c1_x = ((x0 + pad_x) as i32 + dx).max(x0 as i32) as u32;
        if c1_x + card1_w <= x0 + w {
            let wcard = Rect::new(c1_x, grid_top, card1_w, 162);
            if self.vfx.ambient_shadows && layer_alpha >= 96 {
                scene.drop_shadow(
                    wcard,
                    12,
                    12,
                    4,
                    RgbaColor::rgba(0x08, 0x07, 0x13, scale_a(100)),
                );
            }
            scene.rounded_rect(
                wcard,
                12,
                RgbaColor::from_rgb(
                    LiberatePalette::PRIMARY,
                    self.surface_alpha(188, layer_alpha),
                ),
            );
            scene.rounded_border(
                wcard,
                12,
                1,
                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, scale_a(72)),
            );
            scene.text_rgba(
                wcard.x + 18,
                wcard.y + 16,
                1,
                tr(loc, TextKey::WidgetsEmptyHint),
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, layer_alpha),
            );
            scene.text_rgba(
                wcard.x + 18,
                wcard.y + 50,
                1,
                self.telemetry.arch_name,
                RgbaColor::from_rgb(LiberatePalette::SECONDARY, layer_alpha),
            );
            scene.text_rgba(
                wcard.x + 104,
                wcard.y + 50,
                1,
                self.telemetry.firmware_name,
                RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, layer_alpha),
            );
            scene.text_rgba(
                wcard.x + 18,
                wcard.y + 82,
                1,
                self.telemetry.backend_tier.label(),
                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, layer_alpha),
            );
            scene.text_rgba(
                wcard.x + 18,
                wcard.y + 114,
                1,
                self.dialect().display_name(),
                RgbaColor::from_rgb(LiberatePalette::SECONDARY, layer_alpha),
            );
        }

        // 第二張即時安全與輸入法狀態小工具卡（具微交錯視差 dx * 5 / 4）
        let c2_x = ((c1_x + card1_w + gap) as i32 + (dx / 4)).max(x0 as i32) as u32;
        let card2_w = card1_w.min(340);
        if c2_x + card2_w <= x0 + w {
            let scard = Rect::new(c2_x, grid_top, card2_w, 162);
            if self.vfx.ambient_shadows && layer_alpha >= 96 {
                scene.drop_shadow(
                    scard,
                    12,
                    12,
                    4,
                    RgbaColor::rgba(0x08, 0x07, 0x13, scale_a(100)),
                );
            }
            scene.rounded_rect(
                scard,
                12,
                RgbaColor::from_rgb(
                    LiberatePalette::STATUS_FOREST,
                    self.surface_alpha(178, layer_alpha),
                ),
            );
            scene.rounded_border(
                scard,
                12,
                1,
                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, scale_a(72)),
            );
            scene.text_rgba(
                scard.x + 18,
                scard.y + 16,
                1,
                tr(loc, TextKey::SecurityIommuHeader),
                RgbaColor::from_rgb(LiberatePalette::SECONDARY, layer_alpha),
            );
            scene.text_rgba(
                scard.x + 18,
                scard.y + 50,
                1,
                self.telemetry.iommu_mode_name,
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, layer_alpha),
            );
            scene.text_rgba(
                scard.x + 18,
                scard.y + 84,
                1,
                tr(loc, TextKey::SettingsImeLabel),
                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, layer_alpha),
            );
            scene.text_rgba(
                scard.x + 18,
                scard.y + 114,
                1,
                self.input_method.display_name(),
                RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, layer_alpha),
            );
        }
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
        for _ in 0..12 {
            shell.step_animations(20, 150, 150, &mut dirty);
        }
        let win = *shell.focused_window().unwrap();
        let lang_btn = LiberateDesktopShell::settings_language_button_rect(&win);
        let dial_btn = LiberateDesktopShell::settings_dialect_button_rect(&win);
        let ime_btn = LiberateDesktopShell::settings_ime_button_rect(&win);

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
        for _ in 0..12 {
            shell.step_animations(20, 150, 150, &mut dirty);
        }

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

    #[test]
    fn verify_step13b5b_window_open_max_restore_min_close_and_start_screen_tab_animations() {
        let surf = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut shell = LiberateDesktopShell::new(
            surf,
            InputModalityMask::POINTER.union(InputModalityMask::HW_KEYBOARD),
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);

        // 1. 開啟視窗動畫：初始渲染尺寸小於目標尺寸，並以微回彈收斂至精準目標
        shell.launch_or_focus_app(SystemAppId::Files, &mut dirty);
        assert!(shell.has_active_animations());
        let w_init = *shell.focused_window().unwrap();
        assert!(w_init.current_display_rect().w < w_init.rect.w);
        for _ in 0..12 {
            shell.step_animations(20, 150, 150, &mut dirty);
        }
        let w_settled = *shell.focused_window().unwrap();
        let floating_rect = w_settled.rect;
        assert_eq!(w_settled.current_display_rect(), floating_rect);

        // 2. 點擊視窗右上角「放大」圓鈕 -> 幾何平滑過渡至全工作區；再點一次「還原」回到原浮動位置
        let max_btn = LiberateDesktopShell::window_maximize_rect(&w_settled);
        shell.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (max_btn.x + 8) as i32,
                y: (max_btn.y + 8) as i32,
            },
            &mut dirty,
        );
        let w_max = *shell.focused_window().unwrap();
        assert!(w_max.maximized);
        assert_eq!(w_max.rect, shell.workspace_usable_rect());
        assert!(w_max.current_display_rect().w < w_max.rect.w);
        for _ in 0..12 {
            shell.step_animations(20, 150, 150, &mut dirty);
        }
        let w_max_settled = *shell.focused_window().unwrap();
        assert_eq!(w_max_settled.current_display_rect(), shell.workspace_usable_rect());

        let restore_btn = LiberateDesktopShell::window_maximize_rect(&w_max_settled);
        shell.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (restore_btn.x + 8) as i32,
                y: (restore_btn.y + 8) as i32,
            },
            &mut dirty,
        );
        for _ in 0..12 {
            shell.step_animations(20, 150, 150, &mut dirty);
        }
        let w_restored = *shell.focused_window().unwrap();
        assert!(!w_restored.maximized);
        assert_eq!(w_restored.current_display_rect(), floating_rect);

        // 3. 點擊「縮小」圓鈕 -> 產生飛往 Taskbar 膠囊之過渡殘影，完成後殘影清零
        let min_btn = LiberateDesktopShell::window_minimize_rect(&w_restored);
        shell.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (min_btn.x + 8) as i32,
                y: (min_btn.y + 8) as i32,
            },
            &mut dirty,
        );
        assert_eq!(shell.visible_window_count(), 0);
        assert_eq!(shell.active_ghost_count(), 1);
        for _ in 0..12 {
            shell.step_animations(20, 150, 150, &mut dirty);
        }
        assert_eq!(shell.active_ghost_count(), 0);

        // 點擊 Taskbar 彈回視窗，再點擊「關閉」產生收縮淡出殘影
        let pill = shell.taskbar_app_pill_rect(0);
        shell.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (pill.x + 16) as i32,
                y: (pill.y + 10) as i32,
            },
            &mut dirty,
        );
        for _ in 0..12 {
            shell.step_animations(20, 150, 150, &mut dirty);
        }
        let w_reopen = *shell.focused_window().unwrap();
        let cls_btn = LiberateDesktopShell::window_close_rect(&w_reopen);
        shell.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (cls_btn.x + 8) as i32,
                y: (cls_btn.y + 8) as i32,
            },
            &mut dirty,
        );
        assert_eq!(shell.open_window_count(), 0);
        assert_eq!(shell.active_ghost_count(), 1);
        for _ in 0..10 {
            shell.step_animations(20, 150, 150, &mut dirty);
        }
        assert_eq!(shell.active_ghost_count(), 0);

        // 4. Start Screen 切換「所有應用程式」->「小工具」分頁滑動彈簧動畫
        shell.set_all_apps_open(true, &mut dirty);
        for _ in 0..10 {
            shell.step_animations(20, 150, 150, &mut dirty);
        }
        let (_, t2_r) = shell.all_apps_tab_rects();
        shell.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (t2_r.x + 16) as i32,
                y: (t2_r.y + 10) as i32,
            },
            &mut dirty,
        );
        shell.step_animations(24, 150, 150, &mut dirty);
        let mid_blend = shell.start_screen_tab_blend_permille();
        assert!(mid_blend > 50 && mid_blend < 980, "Tab switch must animate smoothly through intermediate frames");
        for _ in 0..15 {
            shell.step_animations(24, 150, 150, &mut dirty);
        }
        assert_eq!(shell.start_screen_tab_blend_permille(), 1000);

        // 5. 關閉動畫開關時所有視窗與分頁切換必須 0 幀瞬時完成
        shell.set_visual_effects(VisualEffectsConfig::minimal_fast(), &mut dirty);
        shell.set_widgets_tab_active(false, &mut dirty);
        assert_eq!(shell.start_screen_tab_blend_permille(), 0);
        assert!(!shell.has_active_animations());
    }

    #[test]
    fn verify_step13b5c2a_shell_buttons_hover_magnify_and_edge_jelly_pull() {
        let surf = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut shell = LiberateDesktopShell::new(
            surf,
            InputModalityMask::POINTER.union(InputModalityMask::HW_KEYBOARD),
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);

        // 1. 滑鼠移近左下角 Start 鍵右邊緣外側 3px：觸發懸浮放大與向右果凍拉扯
        let sb = shell.start_button_rect();
        shell.handle_input(
            InputEventMsg::PointerMove {
                x: (sb.right() + 3) as i32,
                y: (sb.y + sb.h / 2) as i32,
            },
            &mut dirty,
        );
        assert!(shell.has_active_animations());
        for _ in 0..8 {
            shell.step_animations(16, 150, 150, &mut dirty);
        }
        let jp_start = shell.jelly_params(JellyBtnId::StartButton);
        assert!(jp_start.scale_permille > 1020);
        assert!(jp_start.pull_x > 0);

        // 2. 滑鼠移近桌面第 0 個圖示下邊緣：Start 鍵自動回彈，桌面圖示觸發向下果凍拉扯
        let ic0 = shell.desktop_icon_rect(0);
        shell.handle_input(
            InputEventMsg::PointerMove {
                x: (ic0.x + ic0.w / 2) as i32,
                y: (ic0.bottom() + 2) as i32,
            },
            &mut dirty,
        );
        for _ in 0..8 {
            shell.step_animations(16, 150, 150, &mut dirty);
        }
        let jp_ic0 = shell.jelly_params(JellyBtnId::DesktopIcon0);
        assert!(jp_ic0.scale_permille > 1020);
        assert!(jp_ic0.pull_y > 0);

        // 3. 關閉 hover_jelly 特效開關後，所有按鈕果凍參數立即歸零
        let mut vfx = shell.visual_effects();
        vfx.hover_jelly = false;
        shell.set_visual_effects(vfx, &mut dirty);
        assert!(shell.jelly_params(JellyBtnId::DesktopIcon0).is_identity());
    }


    #[test]
    fn verify_step13b5c2b_window_controls_jelly_and_settings_vfx_toggles() {
        let surf = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut shell = LiberateDesktopShell::new(
            surf,
            InputModalityMask::POINTER.union(InputModalityMask::HW_KEYBOARD),
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);

        // 1. 套用 Pentium III 硬件評估預設：預設開啟動畫、半透明與果凍，並精簡環境陰影
        shell.apply_hardware_assessment(
            HardwarePerfTier::Pentium3Class,
            VisualEffectsConfig::pentium3_smooth(),
            &mut dirty,
        );
        assert_eq!(shell.hardware_perf_tier(), HardwarePerfTier::Pentium3Class);
        assert!(shell.visual_effects().animations);
        assert!(shell.visual_effects().hover_jelly);
        assert!(!shell.visual_effects().ambient_shadows);

        // 2. 開啟「系統設定」視窗並等待彈出動畫收斂
        shell.launch_or_focus_app(SystemAppId::Settings, &mut dirty);
        for _ in 0..12 {
            shell.step_animations(20, 150, 150, &mut dirty);
        }
        let win = *shell.focused_window().unwrap();

        // 3. 滑鼠移近視窗右上角「放大」圓鈕右邊緣：驗證標題列控制鈕觸發果凍放大與邊緣拉扯
        let max_r = LiberateDesktopShell::window_maximize_rect(&win);
        shell.handle_input(
            InputEventMsg::PointerMove {
                x: (max_r.right() + 2) as i32,
                y: (max_r.y + max_r.h / 2) as i32,
            },
            &mut dirty,
        );
        for _ in 0..8 {
            shell.step_animations(16, 150, 150, &mut dirty);
        }
        let jp_max = shell.jelly_params(JellyBtnId::WinMaximize);
        assert!(jp_max.scale_permille > 1020);
        assert!(jp_max.pull_x > 0);

        // 4. 滑鼠移至「柔和環境陰影」(idx=3) 開關並點擊 -> 手動開啟環境陰影
        let sh_toggle = LiberateDesktopShell::settings_vfx_toggle_rect(&win, 3);
        let tx3 = (sh_toggle.x + sh_toggle.w / 2) as i32;
        let ty3 = (sh_toggle.y + sh_toggle.h / 2) as i32;
        shell.handle_input(InputEventMsg::PointerMove { x: tx3, y: ty3 }, &mut dirty);
        for _ in 0..6 {
            shell.step_animations(16, 150, 150, &mut dirty);
        }
        assert!(shell.jelly_params(JellyBtnId::SettingsVfxShadow).scale_permille > 1005);

        shell.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: tx3,
                y: ty3,
            },
            &mut dirty,
        );
        assert!(shell.visual_effects().ambient_shadows);

        // 5. 點擊「視窗與分頁動畫」(idx=0) 與「毛玻璃半透明」(idx=1) 開關驗證即時切換
        let anim_toggle = LiberateDesktopShell::settings_vfx_toggle_rect(&win, 0);
        shell.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (anim_toggle.x + 20) as i32,
                y: (anim_toggle.y + 12) as i32,
            },
            &mut dirty,
        );
        assert!(!shell.visual_effects().animations);

        let glass_toggle = LiberateDesktopShell::settings_vfx_toggle_rect(&win, 1);
        shell.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (glass_toggle.x + 20) as i32,
                y: (glass_toggle.y + 12) as i32,
            },
            &mut dirty,
        );
        assert!(!shell.visual_effects().translucency);
    }


    #[test]
    fn verify_step14a2_shell_terminal_keyboard_routing_vfs_and_scene_build() {
        use terminal::{evdev_to_ascii, KEY_ENTER, KEY_LEFTSHIFT};

        let surf = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut shell = LiberateDesktopShell::new(
            surf,
            InputModalityMask::POINTER.union(InputModalityMask::HW_KEYBOARD),
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);
        shell.set_storage_telemetry(8192, 4, 3, 9, false, 1);

        shell.launch_or_focus_app(SystemAppId::Terminal, &mut dirty);
        for _ in 0..12 {
            shell.step_animations(20, 150, 150, &mut dirty);
        }

        let send_str = |sh: &mut LiberateDesktopShell, d: &mut DirtyRegionSet, s: &str| {
            for b in s.bytes() {
                let mut found = None;
                for kc in 2u16..=57 {
                    if evdev_to_ascii(kc, false) == Some(b) {
                        found = Some((kc, false));
                        break;
                    }
                    if evdev_to_ascii(kc, true) == Some(b) {
                        found = Some((kc, true));
                        break;
                    }
                }
                let (kc, shift) = found.unwrap();
                if shift {
                    sh.handle_input(
                        InputEventMsg::KeyInput { keycode: KEY_LEFTSHIFT, modifiers: 0, pressed: true },
                        d,
                    );
                }
                sh.handle_input(
                    InputEventMsg::KeyInput { keycode: kc, modifiers: 0, pressed: true },
                    d,
                );
                if shift {
                    sh.handle_input(
                        InputEventMsg::KeyInput { keycode: KEY_LEFTSHIFT, modifiers: 0, pressed: false },
                        d,
                    );
                }
            }
            sh.handle_input(
                InputEventMsg::KeyInput { keycode: KEY_ENTER, modifiers: 0, pressed: true },
                d,
            );
        };

        send_str(&mut shell, &mut dirty, "write demo.txt Hello_QEMU");
        send_str(&mut shell, &mut dirty, "cat /tmp/demo.txt");
        let last = shell.terminal().line(shell.terminal().line_count() - 1).unwrap();
        assert_eq!(last.as_str(), "Hello_QEMU");

        send_str(&mut shell, &mut dirty, "sync");
        assert!(shell.take_terminal_sync_request());
        shell.notify_terminal_sync_done(5, &mut dirty);
        let done = shell.terminal().line(shell.terminal().line_count() - 1).unwrap();
        assert!(done.as_str().contains("gen=5"));

        let mut scene = SceneBuilder::new(LiberatePalette::DEEP_CANVAS);
        shell.build_scene(&mut scene);
        assert!(scene.command_count() > 10);
    }


    #[test]
    fn verify_step15a2_system_menu_live_rtc_clock_and_streaming_terminal() {
        let surf = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut sh = LiberateDesktopShell::new(
            surf,
            InputModalityMask::POINTER | InputModalityMask::HW_KEYBOARD,
        );
        let mut dirty = DirtyRegionSet::new(surf.width, surf.height);

        // 1. 驗證五語 macOS 風格日期時間（預設 12 小時制且不顯示秒數）及 4 種組合切換
        let ts = 1_797_145_985u64; // 2026-12-13 (週日) 07:13:05 UTC = 15:13:05 UTC+8
        assert!(!sh.clock_use_24h());
        assert!(!sh.clock_show_seconds());
        assert!(sh.update_wall_clock(ts, &mut dirty));
        assert_eq!(sh.clock_display_str(), "12月13日 週日 下午 3:13");
        assert!(!dirty.is_empty());
        dirty.clear();
        // 隱藏秒數時，同分鐘內換秒不應觸發重繪
        assert!(!sh.update_wall_clock(ts + 12, &mut dirty));
        assert!(dirty.is_empty());
        // 開啟顯示秒數 -> 12月13日 週日 下午 3:13:17
        sh.set_clock_show_seconds(true, &mut dirty);
        assert_eq!(sh.clock_display_str(), "12月13日 週日 下午 3:13:17");
        // 切換 24 小時制 -> 12月13日 週日 15:13:17，再關秒數 -> 12月13日 週日 15:13
        sh.set_clock_use_24h(true, &mut dirty);
        assert_eq!(sh.clock_display_str(), "12月13日 週日 15:13:17");
        sh.set_clock_show_seconds(false, &mut dirty);
        assert_eq!(sh.clock_display_str(), "12月13日 週日 15:13");
        // 切回預設 12 小時制，驗證五種語言即時跟隨 macOS 格式切換
        sh.set_clock_use_24h(false, &mut dirty);
        sh.set_locale(LocaleId::ZhCn, &mut dirty);
        assert_eq!(sh.clock_display_str(), "12月13日 周日 下午 3:13");
        sh.set_locale(LocaleId::EnUs, &mut dirty);
        assert_eq!(sh.clock_display_str(), "Sun Dec 13 3:13 PM");
        sh.set_locale(LocaleId::JaJp, &mut dirty);
        assert_eq!(sh.clock_display_str(), "12月13日(日) 午後3:13");
        sh.set_locale(LocaleId::KoKr, &mut dirty);
        assert_eq!(sh.clock_display_str(), "12월 13일 (일) 오후 3:13");
        sh.set_locale(LocaleId::ZhHk, &mut dirty);
        assert_eq!(sh.clock_display_str(), "12月13日 週日 下午 3:13");

        // 2. 點擊左上角 Liberate 標誌開啟系統選單 -> 打開並關閉「關於 Liberate」
        let logo = sh.menubar_liberate_logo_rect();
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (logo.x + 10) as i32,
                y: (logo.y + 8) as i32,
            },
            &mut dirty,
        );
        assert!(sh.is_system_menu_open());

        let item0 = sh.system_menu_item_rect(0);
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (item0.x + 12) as i32,
                y: (item0.y + 10) as i32,
            },
            &mut dirty,
        );
        assert!(!sh.is_system_menu_open());
        assert!(sh.is_about_dialog_open());

        let close_r = sh.about_dialog_close_rect();
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (close_r.x + 10) as i32,
                y: (close_r.y + 10) as i32,
            },
            &mut dirty,
        );
        assert!(!sh.is_about_dialog_open());

        // 3. 系統選單觸發「鎖定畫面」與「關機」
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (logo.x + 10) as i32,
                y: (logo.y + 8) as i32,
            },
            &mut dirty,
        );
        let lock_item = sh.system_menu_item_rect(3);
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (lock_item.x + 12) as i32,
                y: (lock_item.y + 10) as i32,
            },
            &mut dirty,
        );
        assert!(sh.take_lock_screen_request());

        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (logo.x + 10) as i32,
                y: (logo.y + 8) as i32,
            },
            &mut dirty,
        );
        let shut_item = sh.system_menu_item_rect(5);
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (shut_item.x + 12) as i32,
                y: (shut_item.y + 10) as i32,
            },
            &mut dirty,
        );
        assert_eq!(sh.take_power_action(), ShellPowerAction::Shutdown);
    }

}
