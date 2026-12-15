// services/desktop-shell/src/lib.rs
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod jelly_bank;
pub mod terminal;

use jelly_bank::{JellyBank, JellyBtnId, JellyTargetSet};
use terminal::{
    unix_secs_to_local_parts, KEY_DOWN, KEY_ESC, KEY_UP, TermLine, TermLineTone,
    TerminalKeyOutcome, TerminalRuntimeView, TerminalState, VfsEntryKind,
    VfsEntrySnapshot, VfsShellOp, VfsShellRequest, MAX_TERM_PREVIEW_BYTES,
    MAX_TERM_VFS_ENTRIES, MAX_TERM_VFS_PATH,
};

use services_ui_kit::{
    build_explorer_layout, hit_test_explorer, place_path_for, render_explorer,
    resolve_breadcrumb_slice, sync_explorer_motion, ExplorerAction, ExplorerEntryView,
    ExplorerItemKind, ExplorerModel, ExplorerViewMode, GlassTheme, UiMotionBank,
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

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SettingsCategory {
    LanguageRegion = 0,
    DateTime = 1,
    AppearanceVfx = 2,
    SystemStorage = 3,
}

impl SettingsCategory {
    pub const ALL: [Self; 4] = [
        Self::LanguageRegion,
        Self::DateTime,
        Self::AppearanceVfx,
        Self::SystemStorage,
    ];

    #[inline]
    pub const fn index(self) -> usize {
        self as usize
    }

    #[inline]
    pub const fn from_index(idx: usize) -> Option<Self> {
        match idx {
            0 => Some(Self::LanguageRegion),
            1 => Some(Self::DateTime),
            2 => Some(Self::AppearanceVfx),
            3 => Some(Self::SystemStorage),
            _ => None,
        }
    }
}

pub const SETTINGS_TZ_OFFSETS: [i16; 5] = [480, 540, 0, -300, -480];

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SettingsDropdown {
    None,
    Language,
    Dialect,
    InputMethods,
}


#[derive(Copy, Clone, Debug)]
struct IconDragState {
    app_idx: usize,
    grab_dx: i32,
    grab_dy: i32,
    press_x: i32,
    press_y: i32,
    cur_x: i32,
    cur_y: i32,
    moved: bool,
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
    icon_grid_pos: [(u16, u16); 4],
    selected_desktop_icon: Option<usize>,
    dragging_icon: Option<IconDragState>,
    ui_clock_ms: u64,
    last_icon_click_idx: Option<usize>,
    last_icon_click_ms: u64,
    settings_category: SettingsCategory,
    settings_dropdown: SettingsDropdown,
    settings_nav_spring: Spring1D,
    settings_pane_elapsed_ms: u32,
    settings_pane_dir: i8,
    settings_dropdown_spring: Spring1D,
    enabled_ime_mask: u16,
    ime_menu_open: bool,
    ime_menu_spring: Spring1D,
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
    live_vfs_active: bool,
    fs_generation: u64,
    vfs_cwd: [u8; MAX_TERM_VFS_PATH],
    vfs_cwd_len: usize,
    vfs_entries: [VfsEntrySnapshot; MAX_TERM_VFS_ENTRIES],
    vfs_entry_count: usize,
    vfs_selected_idx: Option<usize>,
    vfs_preview: [u8; MAX_TERM_PREVIEW_BYTES],
    vfs_preview_len: usize,
    vfs_status_buf: [u8; 64],
    vfs_status_len: usize,
    pending_vfs_req: Option<VfsShellRequest>,
    vfs_disk_dirty: bool,
    files_view_mode: ExplorerViewMode,
    files_motion: UiMotionBank,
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

        let mut sh = Self {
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
            icon_grid_pos: [(0, 0), (0, 1), (0, 2), (0, 3)],
            selected_desktop_icon: None,
            dragging_icon: None,
            ui_clock_ms: 1_000,
            last_icon_click_idx: None,
            last_icon_click_ms: 0,
            settings_category: SettingsCategory::LanguageRegion,
            settings_dropdown: SettingsDropdown::None,
            settings_nav_spring: Spring1D::new_custom(0, 800, 53),
            settings_pane_elapsed_ms: 180,
            settings_pane_dir: 1,
            settings_dropdown_spring: Spring1D::new_custom(0, 800, 53),
            enabled_ime_mask: InputMethodId::default_enabled_mask_for_locale(lang_profile.written),
            ime_menu_open: false,
            ime_menu_spring: Spring1D::new_custom(0, 800, 53),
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
            live_vfs_active: false,
            fs_generation: 0,
            vfs_cwd: { let mut b = [0u8; MAX_TERM_VFS_PATH]; b[0] = b'/'; b },
            vfs_cwd_len: 1,
            vfs_entries: [VfsEntrySnapshot::empty(); MAX_TERM_VFS_ENTRIES],
            vfs_entry_count: 0,
            vfs_selected_idx: None,
            vfs_preview: [0u8; MAX_TERM_PREVIEW_BYTES],
            vfs_preview_len: 0,
            vfs_status_buf: [0u8; 64],
            vfs_status_len: 0,
            pending_vfs_req: None,
            vfs_disk_dirty: false,
            files_view_mode: ExplorerViewMode::Grid,
            files_motion: UiMotionBank::new(),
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
        };
        sh.seed_default_vfs_snapshot();
        sh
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

    pub fn terminal_mut_push_line(&mut self, line: crate::terminal::TermLine) {
        self.terminal.push_line(line);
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
            live_vfs_active: self.live_vfs_active,
            fs_generation: self.fs_generation,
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
        if let Some(req) = self.terminal.take_pending_vfs_request() {
            self.submit_vfs_request(req, dirty);
        }
    }


    pub fn vfs_cwd_str(&self) -> &str {
        core::str::from_utf8(&self.vfs_cwd[..self.vfs_cwd_len.min(MAX_TERM_VFS_PATH)]).unwrap_or("/")
    }

    pub fn vfs_status_str(&self) -> &str {
        core::str::from_utf8(&self.vfs_status_buf[..self.vfs_status_len.min(64)]).unwrap_or("")
    }

    pub fn vfs_preview_str(&self) -> &str {
        core::str::from_utf8(&self.vfs_preview[..self.vfs_preview_len.min(MAX_TERM_PREVIEW_BYTES)]).unwrap_or("")
    }

    pub fn vfs_entries_slice(&self) -> &[VfsEntrySnapshot] {
        &self.vfs_entries[..self.vfs_entry_count.min(MAX_TERM_VFS_ENTRIES)]
    }

    pub fn vfs_selected_index(&self) -> Option<usize> {
        self.vfs_selected_idx
    }

    pub const fn take_vfs_disk_dirty(&mut self) -> bool {
        let d = self.vfs_disk_dirty;
        self.vfs_disk_dirty = false;
        d
    }

    pub fn take_pending_vfs_request(&mut self) -> Option<VfsShellRequest> {
        self.pending_vfs_req.take()
    }

    pub fn set_live_vfs_state(&mut self, active: bool, fs_gen: u64, dirty: &mut DirtyRegionSet) {
        self.live_vfs_active = active;
        self.fs_generation = fs_gen;
        if active && self.vfs_entry_count == 0 {
            self.pending_vfs_req = Some(VfsShellRequest::new(VfsShellOp::ListDir, self.vfs_cwd_str(), &[]));
        }
        dirty.mark_full();
    }

    fn set_vfs_cwd_internal(&mut self, p: &str) {
        let mut norm = [0u8; MAX_TERM_VFS_PATH];
        let n = services_vfs_server::normalize_path("/", p, &mut norm).unwrap_or(1);
        let take = n.min(MAX_TERM_VFS_PATH);
        self.vfs_cwd.fill(0);
        self.vfs_cwd[..take].copy_from_slice(&norm[..take]);
        self.vfs_cwd_len = take;
        let cwd_copy = core::str::from_utf8(&self.vfs_cwd[..take]).unwrap_or("/");
        self.terminal.set_cwd(cwd_copy);
    }

    fn set_vfs_status(&mut self, s: &str) {
        let b = s.as_bytes();
        let n = b.len().min(64);
        self.vfs_status_buf[..n].copy_from_slice(&b[..n]);
        self.vfs_status_len = n;
    }

    pub fn apply_vfs_dir_result(
        &mut self,
        dir_path: &str,
        entries: &[VfsEntrySnapshot],
        fs_gen: u64,
        dirty: &mut DirtyRegionSet,
    ) {
        self.set_vfs_cwd_internal(dir_path);
        let n = entries.len().min(MAX_TERM_VFS_ENTRIES);
        self.vfs_entries = [VfsEntrySnapshot::empty(); MAX_TERM_VFS_ENTRIES];
        self.vfs_entries[..n].copy_from_slice(&entries[..n]);
        self.vfs_entry_count = n;
        self.vfs_selected_idx = None;
        self.fs_generation = fs_gen;
        self.refresh_files_motion_targets(self.vfx.animations);
        dirty.mark_full();
    }

    pub fn apply_vfs_file_result(
        &mut self,
        file_path: &str,
        content: &[u8],
        fs_gen: u64,
        dirty: &mut DirtyRegionSet,
    ) {
        let n = content.len().min(MAX_TERM_PREVIEW_BYTES);
        self.vfs_preview.fill(0);
        self.vfs_preview[..n].copy_from_slice(&content[..n]);
        self.vfs_preview_len = n;
        self.fs_generation = fs_gen;
        self.set_vfs_status(file_path);
        self.refresh_files_motion_targets(self.vfx.animations);
        dirty.mark_full();
    }

    pub fn apply_vfs_op_feedback(
        &mut self,
        msg: &str,
        fs_gen: u64,
        committed_to_disk: bool,
        dirty: &mut DirtyRegionSet,
    ) {
        self.fs_generation = fs_gen;
        if committed_to_disk {
            self.vfs_disk_dirty = true;
        }
        self.set_vfs_status(msg);
        let mut line = TermLine::with_tone(TermLineTone::Accent);
        let _ = core::fmt::Write::write_fmt(&mut line, format_args!("lbfs: {}", msg));
        self.terminal.push_line(line);
        dirty.mark_full();
    }

    fn seed_default_vfs_snapshot(&mut self) {
        let defaults = [
            VfsEntrySnapshot::from_name(VfsEntryKind::Dir, 1, 0, "apps"),
            VfsEntrySnapshot::from_name(VfsEntryKind::Dir, 1, 0, "home"),
            VfsEntrySnapshot::from_name(VfsEntryKind::Dir, 1, 0, "sys"),
            VfsEntrySnapshot::from_name(VfsEntryKind::Dir, 1, 0, "tmp"),
        ];
        self.vfs_entries[..4].copy_from_slice(&defaults);
        self.vfs_entry_count = 4;
        self.vfs_selected_idx = None;
        self.refresh_files_motion_targets(false);
        let p = b"Liberate 0.1 (LB Kernel) - LBFSv1";
        self.vfs_preview[..p.len()].copy_from_slice(p);
        self.vfs_preview_len = p.len();
    }

    fn submit_vfs_request(&mut self, req: VfsShellRequest, dirty: &mut DirtyRegionSet) {
        if self.live_vfs_active {
            self.pending_vfs_req = Some(req);
            dirty.mark_full();
            return;
        }
        match req.op {
            VfsShellOp::ListDir | VfsShellOp::ListDirTerm | VfsShellOp::ChangeDirTerm => {
                let p = req.path_str();
                self.set_vfs_cwd_internal(p);
                let mut list = [VfsEntrySnapshot::empty(); MAX_TERM_VFS_ENTRIES];
                let mut cnt = 0usize;
                match p {
                    "/" => {
                        for name in ["apps", "home", "sys", "tmp"] {
                            list[cnt] = VfsEntrySnapshot::from_name(VfsEntryKind::Dir, 1, 0, name);
                            cnt += 1;
                        }
                    }
                    "/apps" => {
                        for name in ["files.lba", "security.lba", "settings.lba", "terminal.lba"] {
                            list[cnt] = VfsEntrySnapshot::from_name(VfsEntryKind::File, 2, 128, name);
                            cnt += 1;
                        }
                    }
                    "/home" => {
                        for name in ["README.txt", "notes.txt"] {
                            list[cnt] = VfsEntrySnapshot::from_name(VfsEntryKind::File, 0, 64, name);
                            cnt += 1;
                        }
                    }
                    "/sys" => {
                        list[cnt] = VfsEntrySnapshot::from_name(VfsEntryKind::File, 1, 56, "os-release");
                        cnt += 1;
                    }
                    _ => {}
                }
                self.vfs_entries = list;
                self.vfs_entry_count = cnt;
                self.vfs_selected_idx = None;
                self.refresh_files_motion_targets(self.vfx.animations);
            }
            VfsShellOp::ReadFile => {
                let p = req.path_str();
                let sample = if p.ends_with(".lba") {
                    "type=lba-native-app\npersonality=lb-kernel"
                } else if p.ends_with("os-release") {
                    "NAME=Liberate\nVERSION=0.1\nKERNEL=LB Kernel\nFS=LBFSv1"
                } else {
                    "Liberate LBFSv1 file preview."
                };
                let b = sample.as_bytes();
                let n = b.len().min(MAX_TERM_PREVIEW_BYTES);
                self.vfs_preview.fill(0);
                self.vfs_preview[..n].copy_from_slice(&b[..n]);
                self.vfs_preview_len = n;
                let mut line = TermLine::with_tone(TermLineTone::Normal);
                let _ = core::fmt::Write::write_fmt(&mut line, format_args!("{}", sample));
                self.terminal.push_line(line);
            }
            VfsShellOp::MakeDir => {
                let p = req.path_str();
                let leaf = p.rsplit('/').next().unwrap_or("dir");
                if !leaf.is_empty() && self.vfs_entry_count < MAX_TERM_VFS_ENTRIES {
                    self.vfs_entries[self.vfs_entry_count] =
                        VfsEntrySnapshot::from_name(VfsEntryKind::Dir, 0, 0, leaf);
                    self.vfs_entry_count += 1;
                }
            }
            VfsShellOp::WriteFile => {
                let p = req.path_str();
                let leaf = p.rsplit('/').next().unwrap_or("note.txt");
                let data = req.data_bytes();
                if !leaf.is_empty() && self.vfs_entry_count < MAX_TERM_VFS_ENTRIES {
                    self.vfs_entries[self.vfs_entry_count] =
                        VfsEntrySnapshot::from_name(VfsEntryKind::File, 0, data.len() as u32, leaf);
                    self.vfs_entry_count += 1;
                }
                let n = data.len().min(MAX_TERM_PREVIEW_BYTES);
                self.vfs_preview.fill(0);
                self.vfs_preview[..n].copy_from_slice(&data[..n]);
                self.vfs_preview_len = n;
            }
            VfsShellOp::Remove => {
                if let Some(sel) = self.vfs_selected_idx {
                    if sel < self.vfs_entry_count {
                        for i in sel..self.vfs_entry_count - 1 {
                            self.vfs_entries[i] = self.vfs_entries[i + 1];
                        }
                        self.vfs_entry_count -= 1;
                        self.vfs_selected_idx = if self.vfs_entry_count > 0 { Some(0) } else { None };
                    }
                }
            }
            VfsShellOp::None => {}
        }
        dirty.mark_full();
    }

    fn classify_vfs_entry(cwd: &str, ent: &VfsEntrySnapshot) -> ExplorerItemKind {
        if ent.kind == VfsEntryKind::Dir {
            return ExplorerItemKind::Directory;
        }
        let name = ent.name_str();
        if name.ends_with(".lba") {
            ExplorerItemKind::LbaApp
        } else if cwd.starts_with("/sys")
            || name == "os-release"
            || name.ends_with(".conf")
            || name.ends_with(".state")
        {
            ExplorerItemKind::SystemFile
        } else {
            ExplorerItemKind::Document
        }
    }

    fn build_files_entry_views<'a>(
        &'a self,
        out: &mut [ExplorerEntryView<'a>; MAX_TERM_VFS_ENTRIES],
    ) -> usize {
        let cwd = self.vfs_cwd_str();
        let cnt = self.vfs_entry_count.min(MAX_TERM_VFS_ENTRIES);
        let mut i = 0usize;
        while i < cnt {
            let e = &self.vfs_entries[i];
            out[i] = ExplorerEntryView {
                name: e.name_str(),
                kind: Self::classify_vfs_entry(cwd, e),
                size_bytes: e.size_bytes,
            };
            i += 1;
        }
        cnt
    }

    fn open_files_window_rect(&self) -> Option<Rect> {
        self.windows
            .iter()
            .find(|w| w.open && !w.minimized && w.app == SystemAppId::Files)
            .map(|w| w.current_display_rect())
    }

    fn refresh_files_motion_targets(&mut self, animate: bool) {
        let win_r = self
            .open_files_window_rect()
            .unwrap_or_else(|| Rect::new(80, 60, 560, 400));
        let mut vfx = self.vfx;
        if !animate {
            vfx.animations = false;
        }
        let cx = self.cursor_x;
        let cy = self.cursor_y;
        let locale = self.lang_profile.written;
        let selected_idx = self.vfs_selected_idx;
        let view_mode = self.files_view_mode;

        let mut cwd_buf = [0u8; MAX_TERM_VFS_PATH];
        let cwd_len = self.vfs_cwd_len.min(MAX_TERM_VFS_PATH);
        cwd_buf[..cwd_len].copy_from_slice(&self.vfs_cwd[..cwd_len]);
        let cwd_s = core::str::from_utf8(&cwd_buf[..cwd_len]).unwrap_or("/");

        let entries_copy = self.vfs_entries;
        let cnt = self.vfs_entry_count.min(MAX_TERM_VFS_ENTRIES);
        let mut views = [ExplorerEntryView {
            name: "",
            kind: ExplorerItemKind::Document,
            size_bytes: 0,
        }; MAX_TERM_VFS_ENTRIES];
        let mut i = 0usize;
        while i < cnt {
            views[i] = ExplorerEntryView {
                name: entries_copy[i].name_str(),
                kind: Self::classify_vfs_entry(cwd_s, &entries_copy[i]),
                size_bytes: entries_copy[i].size_bytes,
            };
            i += 1;
        }
        let model = ExplorerModel {
            locale,
            cwd: cwd_s,
            entries: &views[..cnt],
            selected_idx,
            preview_text: "",
            view_mode,
        };
        let _ = sync_explorer_motion(win_r, &model, &mut self.files_motion, cx, cy, false, vfx);
    }

    fn sync_files_pointer_hover(&mut self, pressed: bool, dirty: &mut DirtyRegionSet) {
        let Some(win_r) = self.open_files_window_rect() else {
            self.files_motion.clear_pointer();
            return;
        };
        let is_top_files = self
            .focused_window()
            .map(|w| w.app == SystemAppId::Files)
            .unwrap_or(false);
        if !is_top_files || self.all_apps_open || self.dragging_win.is_some() {
            self.files_motion.clear_pointer();
            return;
        }

        let cx = self.cursor_x;
        let cy = self.cursor_y;
        let vfx = self.vfx;
        let locale = self.lang_profile.written;
        let selected_idx = self.vfs_selected_idx;
        let view_mode = self.files_view_mode;

        let mut cwd_buf = [0u8; MAX_TERM_VFS_PATH];
        let cwd_len = self.vfs_cwd_len.min(MAX_TERM_VFS_PATH);
        cwd_buf[..cwd_len].copy_from_slice(&self.vfs_cwd[..cwd_len]);
        let cwd_s = core::str::from_utf8(&cwd_buf[..cwd_len]).unwrap_or("/");

        let entries_copy = self.vfs_entries;
        let cnt = self.vfs_entry_count.min(MAX_TERM_VFS_ENTRIES);
        let mut views = [ExplorerEntryView {
            name: "",
            kind: ExplorerItemKind::Document,
            size_bytes: 0,
        }; MAX_TERM_VFS_ENTRIES];
        let mut i = 0usize;
        while i < cnt {
            views[i] = ExplorerEntryView {
                name: entries_copy[i].name_str(),
                kind: Self::classify_vfs_entry(cwd_s, &entries_copy[i]),
                size_bytes: entries_copy[i].size_bytes,
            };
            i += 1;
        }
        let model = ExplorerModel {
            locale,
            cwd: cwd_s,
            entries: &views[..cnt],
            selected_idx,
            preview_text: "",
            view_mode,
        };
        if sync_explorer_motion(win_r, &model, &mut self.files_motion, cx, cy, pressed, vfx) {
            dirty.mark_dirty(Self::window_visual_bounds(win_r));
        }
    }

    pub fn handle_files_explorer_click(
        &mut self,
        win_rect: Rect,
        x: i32,
        y: i32,
        dirty: &mut DirtyRegionSet,
    ) -> bool {
        self.cursor_x = x;
        self.cursor_y = y;
        self.sync_files_pointer_hover(true, dirty);
        self.sync_files_pointer_hover(false, dirty);

        let action = {
            let mut views = [ExplorerEntryView {
                name: "",
                kind: ExplorerItemKind::Document,
                size_bytes: 0,
            }; MAX_TERM_VFS_ENTRIES];
            let cnt = self.build_files_entry_views(&mut views);
            let model = ExplorerModel {
                locale: self.lang_profile.written,
                cwd: self.vfs_cwd_str(),
                entries: &views[..cnt],
                selected_idx: self.vfs_selected_idx,
                preview_text: self.vfs_preview_str(),
                view_mode: self.files_view_mode,
            };
            hit_test_explorer(win_rect, &model, &self.files_motion, x, y)
        };

        let Some(act) = action else {
            return false;
        };

        match act {
            ExplorerAction::NavigatePlace(pidx) => {
                let target = place_path_for(pidx);
                if target != self.vfs_cwd_str() {
                    let old_idx = {
                        let mut views = [ExplorerEntryView {
                            name: "",
                            kind: ExplorerItemKind::Document,
                            size_bytes: 0,
                        }; MAX_TERM_VFS_ENTRIES];
                        let cnt = self.build_files_entry_views(&mut views);
                        let m = ExplorerModel {
                            locale: self.lang_profile.written,
                            cwd: self.vfs_cwd_str(),
                            entries: &views[..cnt],
                            selected_idx: self.vfs_selected_idx,
                            preview_text: "",
                            view_mode: self.files_view_mode,
                        };
                        build_explorer_layout(win_rect, &m, self.files_motion.drawer_height_px())
                            .active_place_idx
                    };
                    let dir_y = if (pidx as usize) >= old_idx { 1 } else { -1 };
                    self.files_motion.trigger_pane_transition(dir_y, self.vfx);
                    self.submit_vfs_request(
                        VfsShellRequest::new(VfsShellOp::ListDir, target, &[]),
                        dirty,
                    );
                }
            }
            ExplorerAction::NavigateBreadcrumb(end_b) => {
                let mut target_buf = [0u8; MAX_TERM_VFS_PATH];
                let tlen = {
                    let slice = resolve_breadcrumb_slice(self.vfs_cwd_str(), end_b);
                    let b = slice.as_bytes();
                    let n = b.len().min(MAX_TERM_VFS_PATH);
                    target_buf[..n].copy_from_slice(&b[..n]);
                    n
                };
                let target_s = core::str::from_utf8(&target_buf[..tlen]).unwrap_or("/");
                if target_s != self.vfs_cwd_str() {
                    self.files_motion.trigger_pane_transition(-1, self.vfx);
                    self.submit_vfs_request(
                        VfsShellRequest::new(VfsShellOp::ListDir, target_s, &[]),
                        dirty,
                    );
                }
            }
            ExplorerAction::NavigateUp => {
                if self.vfs_cwd_str() != "/" {
                    let mut up = [0u8; MAX_TERM_VFS_PATH];
                    let n = services_vfs_server::normalize_path(self.vfs_cwd_str(), "..", &mut up)
                        .unwrap_or(1);
                    let pstr = core::str::from_utf8(&up[..n]).unwrap_or("/");
                    self.files_motion.trigger_pane_transition(-1, self.vfx);
                    self.submit_vfs_request(
                        VfsShellRequest::new(VfsShellOp::ListDir, pstr, &[]),
                        dirty,
                    );
                }
            }
            ExplorerAction::SetViewMode(mode) => {
                if self.files_view_mode != mode {
                    self.files_view_mode = mode;
                    self.files_motion.trigger_pane_transition(1, self.vfx);
                    self.refresh_files_motion_targets(self.vfx.animations);
                    dirty.mark_dirty(Self::window_visual_bounds(win_rect));
                }
            }
            ExplorerAction::ClearSelection => {
                if self.vfs_selected_idx.is_some() {
                    self.vfs_selected_idx = None;
                    self.refresh_files_motion_targets(self.vfx.animations);
                    dirty.mark_dirty(Self::window_visual_bounds(win_rect));
                }
            }
            ExplorerAction::CreateFolder => {
                let mut dpath = [0u8; MAX_TERM_VFS_PATH];
                let dn_len = self.next_unique_vfs_child("NewFolder", "", &mut dpath);
                let pstr = core::str::from_utf8(&dpath[..dn_len]).unwrap_or("/home/NewFolder");
                self.submit_vfs_request(
                    VfsShellRequest::new(VfsShellOp::MakeDir, pstr, &[]),
                    dirty,
                );
                self.refresh_files_motion_targets(self.vfx.animations);
            }
            ExplorerAction::CreateDocument => {
                let mut fpath = [0u8; MAX_TERM_VFS_PATH];
                let fn_len = self.next_unique_vfs_child("Document", ".txt", &mut fpath);
                let pstr = core::str::from_utf8(&fpath[..fn_len]).unwrap_or("/home/Document.txt");
                self.submit_vfs_request(
                    VfsShellRequest::new(
                        VfsShellOp::WriteFile,
                        pstr,
                        b"Liberate Document\nCreated in Amethyst Glass Files.",
                    ),
                    dirty,
                );
                self.refresh_files_motion_targets(self.vfx.animations);
            }
            ExplorerAction::DeleteSelected => {
                if let Some(sel) = self.vfs_selected_idx {
                    if sel < self.vfs_entry_count {
                        let mut target = [0u8; MAX_TERM_VFS_PATH];
                        let tlen = {
                            let name = self.vfs_entries[sel].name_str();
                            Self::join_vfs_path(self.vfs_cwd_str(), name, &mut target)
                        };
                        let pstr = core::str::from_utf8(&target[..tlen]).unwrap_or("/");
                        self.vfs_selected_idx = None;
                        self.submit_vfs_request(
                            VfsShellRequest::new(VfsShellOp::Remove, pstr, &[]),
                            dirty,
                        );
                        self.refresh_files_motion_targets(self.vfx.animations);
                    }
                }
            }
            ExplorerAction::ClickEntry(idx_u8) => {
                let idx = idx_u8 as usize;
                if idx < self.vfs_entry_count {
                    let entry = self.vfs_entries[idx];
                    let already_sel = self.vfs_selected_idx == Some(idx);
                    self.vfs_selected_idx = Some(idx);
                    let mut full = [0u8; MAX_TERM_VFS_PATH];
                    let flen = Self::join_vfs_path(self.vfs_cwd_str(), entry.name_str(), &mut full);
                    let pstr = core::str::from_utf8(&full[..flen]).unwrap_or("/");
                    if entry.kind == VfsEntryKind::Dir {
                        if already_sel {
                            self.files_motion.trigger_pane_transition(1, self.vfx);
                            self.submit_vfs_request(
                                VfsShellRequest::new(VfsShellOp::ListDir, pstr, &[]),
                                dirty,
                            );
                        } else {
                            self.refresh_files_motion_targets(self.vfx.animations);
                        }
                    } else {
                        self.submit_vfs_request(
                            VfsShellRequest::new(VfsShellOp::ReadFile, pstr, &[]),
                            dirty,
                        );
                        self.refresh_files_motion_targets(self.vfx.animations);
                    }
                    dirty.mark_dirty(Self::window_visual_bounds(win_rect));
                }
            }
        }
        true
    }

    fn next_unique_vfs_child(&self, stem: &str, ext: &str, out: &mut [u8; MAX_TERM_VFS_PATH]) -> usize {
        for idx in 0..32usize {
            let mut cand = [0u8; 40];
            let mut pos = 0usize;
            for &b in stem.as_bytes() {
                if pos < 36 { cand[pos] = b; pos += 1; }
            }
            if idx > 0 {
                if idx >= 10 && pos < 38 {
                    cand[pos] = b'0' + ((idx / 10) as u8);
                    pos += 1;
                }
                if pos < 39 {
                    cand[pos] = b'0' + ((idx % 10) as u8);
                    pos += 1;
                }
            }
            for &b in ext.as_bytes() {
                if pos < 40 { cand[pos] = b; pos += 1; }
            }
            let cname = core::str::from_utf8(&cand[..pos]).unwrap_or("item");
            let exists = self.vfs_entries[..self.vfs_entry_count]
                .iter()
                .any(|e| e.name_str() == cname);
            if !exists {
                return Self::join_vfs_path(self.vfs_cwd_str(), cname, out);
            }
        }
        Self::join_vfs_path(self.vfs_cwd_str(), "item", out)
    }

    fn join_vfs_path(cwd: &str, name: &str, out: &mut [u8; MAX_TERM_VFS_PATH]) -> usize {
        let mut raw = [0u8; MAX_TERM_VFS_PATH];
        let mut pos = 0usize;
        for b in cwd.as_bytes() {
            if pos < MAX_TERM_VFS_PATH {
                raw[pos] = *b;
                pos += 1;
            }
        }
        if pos == 0 || raw[pos - 1] != b'/' {
            if pos < MAX_TERM_VFS_PATH {
                raw[pos] = b'/';
                pos += 1;
            }
        }
        for b in name.as_bytes() {
            if pos < MAX_TERM_VFS_PATH {
                raw[pos] = *b;
                pos += 1;
            }
        }
        let rstr = core::str::from_utf8(&raw[..pos]).unwrap_or("/");
        services_vfs_server::normalize_path("/", rstr, out).unwrap_or(1)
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
            || !self.settings_nav_spring.is_settled()
            || !self.settings_dropdown_spring.is_settled()
            || !self.ime_menu_spring.is_settled()
            || self.settings_pane_elapsed_ms < 180
            || self
                .windows
                .iter()
                .any(|w| w.open && !w.minimized && w.is_animating())
            || self.ghosts.iter().any(|g| g.active)
            || self.files_motion.has_active_animations()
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
        self.sync_files_pointer_hover(false, dirty);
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
        self.enabled_ime_mask |= ime.bit_mask();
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

    #[inline]
    pub const fn enabled_ime_mask(&self) -> u16 {
        self.enabled_ime_mask
    }

    #[inline]
    pub const fn is_ime_enabled(&self, ime: InputMethodId) -> bool {
        (self.enabled_ime_mask & ime.bit_mask()) != 0
    }

    pub fn enabled_input_methods(&self) -> ([InputMethodId; 6], usize) {
        let mut out = [InputMethodId::Quick; 6];
        let mut n = 0usize;
        for &ime in &services_i18n::ALL_INPUT_METHODS {
            if self.is_ime_enabled(ime) {
                out[n] = ime;
                n += 1;
            }
        }
        if n == 0 {
            out[0] = self.input_method;
            n = 1;
        }
        (out, n)
    }

    pub fn set_enabled_ime_mask(&mut self, mask: u16, dirty: &mut DirtyRegionSet) {
        let mut clean = mask & InputMethodId::all_valid_mask();
        if clean == 0 {
            clean = self.input_method.bit_mask();
        }
        self.enabled_ime_mask = clean;
        if (clean & self.input_method.bit_mask()) == 0 {
            for &ime in &services_i18n::ALL_INPUT_METHODS {
                if (clean & ime.bit_mask()) != 0 {
                    self.input_method = ime;
                    break;
                }
            }
        }
        if self.is_top_menubar_visible() {
            dirty.mark_dirty(self.top_menubar_rect());
        }
        dirty.mark_full();
    }

    /// 切換某項輸入法啟用狀態（至少保留 1 項防呆；若取消當前使用中項目，自動切到第一個仍啟用項目）
    pub fn toggle_enabled_ime(&mut self, ime: InputMethodId, dirty: &mut DirtyRegionSet) -> bool {
        let bit = ime.bit_mask();
        if (self.enabled_ime_mask & bit) != 0 {
            // 至少保留一個輸入法
            if self.enabled_ime_mask.count_ones() <= 1 {
                return false;
            }
            let next_mask = self.enabled_ime_mask & !bit;
            self.set_enabled_ime_mask(next_mask, dirty);
            true
        } else {
            let next_mask = self.enabled_ime_mask | bit;
            self.set_enabled_ime_mask(next_mask, dirty);
            true
        }
    }

    /// 僅在「已啟用輸入法清單」內循環切換（避免未來支援多語時陷入無止境切換）
    pub fn cycle_input_method(&mut self, dirty: &mut DirtyRegionSet) -> InputMethodId {
        let (list, n) = self.enabled_input_methods();
        let cur_pos = list[..n]
            .iter()
            .position(|&m| m == self.input_method)
            .unwrap_or(0);
        let next = list[(cur_pos + 1) % n];
        self.input_method = next;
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

    pub fn set_settings_category(&mut self, cat: SettingsCategory, dirty: &mut DirtyRegionSet) {
        if self.settings_category != cat {
            let old_idx = self.settings_category.index() as i32;
            let new_idx = cat.index() as i32;
            self.settings_pane_dir = if new_idx >= old_idx { 1 } else { -1 };
            self.settings_category = cat;
            let nav_target = new_idx * 38;
            if self.vfx.animations {
                self.settings_nav_spring.set_target(nav_target);
                self.settings_pane_elapsed_ms = 0;
            } else {
                self.settings_nav_spring.snap_to(nav_target);
                self.settings_pane_elapsed_ms = 180;
            }
        }
        self.set_settings_dropdown(SettingsDropdown::None, dirty);
        dirty.mark_full();
    }

    pub fn set_settings_dropdown(&mut self, dd: SettingsDropdown, dirty: &mut DirtyRegionSet) {
        if self.settings_dropdown == dd {
            return;
        }
        self.settings_dropdown = dd;
        if dd == SettingsDropdown::None {
            self.settings_dropdown_spring.snap_to(0);
        } else if self.vfx.animations {
            self.settings_dropdown_spring.snap_to(0);
            self.settings_dropdown_spring.set_target(1000);
        } else {
            self.settings_dropdown_spring.snap_to(1000);
        }
        dirty.mark_full();
    }

    #[inline]
    pub const fn settings_dropdown(&self) -> SettingsDropdown {
        self.settings_dropdown
    }

    #[inline]
    pub const fn is_ime_menu_open(&self) -> bool {
        self.ime_menu_open
    }

    pub fn close_ime_menu(&mut self, dirty: &mut DirtyRegionSet) {
        if self.ime_menu_open {
            let prev = self.ime_menu_dropdown_rect();
            self.ime_menu_open = false;
            self.ime_menu_spring.snap_to(0);
            if !prev.is_empty() {
                dirty.mark_dirty(Rect::new(prev.x.saturating_sub(14), prev.y.saturating_sub(6), prev.w + 28, prev.h + 24));
            }
            if self.is_top_menubar_visible() {
                dirty.mark_dirty(self.menubar_input_method_pill_rect());
            }
        }
    }

    pub fn set_ime_menu_open(&mut self, open: bool, dirty: &mut DirtyRegionSet) {
        if open {
            self.close_system_menu(dirty);
            self.ime_menu_open = true;
            if self.vfx.animations {
                self.ime_menu_spring.snap_to(0);
                self.ime_menu_spring.set_target(1000);
            } else {
                self.ime_menu_spring.snap_to(1000);
            }
            let r = self.ime_menu_dropdown_rect();
            if !r.is_empty() {
                dirty.mark_dirty(Rect::new(r.x.saturating_sub(14), r.y.saturating_sub(6), r.w + 28, r.h + 24));
            }
            if self.is_top_menubar_visible() {
                dirty.mark_dirty(self.menubar_input_method_pill_rect());
            }
        } else {
            self.close_ime_menu(dirty);
        }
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
        let min_h = if matches!(app, SystemAppId::Settings | SystemAppId::Files) { 380 } else { 290 };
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
        if app == SystemAppId::Files {
            self.refresh_files_motion_targets(false);
        }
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

    pub const DESKTOP_ICON_CELL_W: u32 = 92;
    pub const DESKTOP_ICON_CELL_H: u32 = 86;

    #[inline]
    pub fn desktop_icon_grid_pos(&self, idx: usize) -> (u16, u16) {
        if idx < BUILTIN_APPS.len() {
            self.icon_grid_pos[idx]
        } else {
            (0, idx as u16)
        }
    }

    #[inline]
    pub const fn desktop_icon_grid_layout(&self) -> [(u16, u16); 4] {
        self.icon_grid_pos
    }

    /// 套用持久化載入之桌面圖示格網座標（自動依當前解析度夾緊並消除衝突重疊）
    pub fn set_desktop_icon_grid_layout(
        &mut self,
        layout: [(u16, u16); 4],
        dirty: &mut DirtyRegionSet,
    ) {
        let (_, _, max_cols, max_rows) = self.desktop_grid_bounds();
        let col_lim = max_cols.saturating_sub(1);
        let row_lim = max_rows.saturating_sub(1);

        let mut normalized = [(0u16, 0u16); 4];
        for i in 0..4 {
            let mut pos = (layout[i].0.min(col_lim), layout[i].1.min(row_lim));
            // 若夾緊後與前項圖示衝突，按欄優先尋找第一個空槽
            let mut conflict = normalized[..i].contains(&pos);
            if conflict {
                'find_free: for c in 0..max_cols {
                    for r in 0..max_rows {
                        let cand = (c, r);
                        if !normalized[..i].contains(&cand) {
                            pos = cand;
                            conflict = false;
                            break 'find_free;
                        }
                    }
                }
                let _ = conflict;
            }
            normalized[i] = pos;
        }

        if self.icon_grid_pos != normalized {
            for idx in 0..4 {
                dirty.mark_dirty(self.desktop_icon_hit_rect(idx));
            }
            self.icon_grid_pos = normalized;
            for idx in 0..4 {
                dirty.mark_dirty(self.desktop_icon_hit_rect(idx));
            }
        }
    }

    #[inline]
    pub fn selected_desktop_icon(&self) -> Option<SystemAppId> {
        self.selected_desktop_icon
            .and_then(|i| BUILTIN_APPS.get(i).copied())
    }

    #[inline]
    pub fn desktop_grid_bounds(&self) -> (u32, u32, u16, u16) {
        let (ux, uy, uw, _) = self.surface.usable_rect();
        let wy = uy + self.menubar_height();
        let bot_y = self.bottom_taskbar_rect().y;
        let work_h = bot_y.saturating_sub(wy);
        let origin_x = ux + 24;
        let origin_y = wy + 22;
        let max_cols = ((uw.saturating_sub(32)) / Self::DESKTOP_ICON_CELL_W).max(1) as u16;
        let max_rows = ((work_h.saturating_sub(28)) / Self::DESKTOP_ICON_CELL_H).max(1) as u16;
        (origin_x, origin_y, max_cols, max_rows)
    }

    #[inline]
    pub fn desktop_slot_rect(&self, col: u16, row: u16) -> Rect {
        let (ox, oy, _, _) = self.desktop_grid_bounds();
        Rect::new(
            ox + (col as u32) * Self::DESKTOP_ICON_CELL_W,
            oy + (row as u32) * Self::DESKTOP_ICON_CELL_H,
            48,
            48,
        )
    }

    pub fn desktop_icon_rect(&self, idx: usize) -> Rect {
        if let Some(drag) = self.dragging_icon {
            if drag.moved && drag.app_idx == idx {
                return Rect::new(drag.cur_x.max(0) as u32, drag.cur_y.max(0) as u32, 48, 48);
            }
        }
        let (col, row) = self.desktop_icon_grid_pos(idx);
        self.desktop_slot_rect(col, row)
    }

    /// 包含圖示與下方文字標籤之完整點擊與髒矩形範圍
    #[inline]
    pub fn desktop_icon_hit_rect(&self, idx: usize) -> Rect {
        let sq = self.desktop_icon_rect(idx);
        Rect::new(sq.x.saturating_sub(18), sq.y.saturating_sub(4), sq.w + 36, sq.h + 30)
    }

    #[inline]
    fn snap_point_to_desktop_grid(&self, center_x: i32, center_y: i32) -> (u16, u16) {
        let (ox, oy, max_cols, max_rows) = self.desktop_grid_bounds();
        let rel_x = (center_x - ox as i32).max(0) as u32;
        let rel_y = (center_y - oy as i32).max(0) as u32;
        let col = ((rel_x + Self::DESKTOP_ICON_CELL_W / 4) / Self::DESKTOP_ICON_CELL_W)
            .min(max_cols.saturating_sub(1) as u32) as u16;
        let row = ((rel_y + Self::DESKTOP_ICON_CELL_H / 4) / Self::DESKTOP_ICON_CELL_H)
            .min(max_rows.saturating_sub(1) as u32) as u16;
        (col, row)
    }

    // =========================================================================
    // Windows 8.1 Start Menu 分組與筆劃／字母排序引擎：
    // 1. 獨立頂層應用程式排最前（中文按首字筆劃數升冪，英／日／韓按字母／假名／諺文升冪）
    // 2. 純資料夾名組別排在獨立程式之後（各資料夾內程式同樣按筆劃／字母升冪排序）
    // =========================================================================

    #[inline]
    fn cjk_char_stroke_weight(ch: char) -> u32 {
        match ch {
            '一' => 1,
            '二' | '十' | '人' | '入' => 2,
            '三' | '小' | '大' | '工' | '口' => 3,
            '文' | '方' | '心' | '日' | '月' | '中' | '內' | '内' => 4,
            '用' | '白' | '目' | '石' | '主' | '半' => 5,
            '安' | '系' | '自' | '行' | '色' | '合' | '同' => 6,
            '完' | '快' | '更' | '助' => 7,
            '定' | '明' | '服' | '果' | '法' | '物' => 8,
            '音' | '頁' | '風' | '飛' | '保' | '信' => 9,
            '時' | '桌' | '核' | '個' | '書' | '記' => 10,
            '終' | '設' | '軟' | '連' | '控' | '視' => 11,
            '程' | '畫' | '媒' | '雲' | '開' | '間' => 12,
            '資' | '電' | '新' | '試' | '話' | '載' => 13,
            '網' | '語' | '管' | '圖' | '認' => 14,
            '影' | '數' | '編' | '調' => 15,
            '機' | '輸' | '選' | '錄' => 16,
            '檔' | '應' | '儲' | '環' | '總' => 17,
            '瀏' | '鎖' | '雙' => 18,
            '關' => 19,
            '護' => 20,
            '顯' => 23,
            // 簡體首字精準筆劃
            '书' | '云' | '开' | '专' => 4,
            '电' | '设' | '记' | '发' => 5,
            '机' | '网' | '关' | '动' => 6,
            '时' | '应' | '体' => 7,
            '终' | '软' | '画' | '视' | '录' => 8,
            '语' | '显' | '选' | '浏' => 9,
            '资' | '载' => 10,
            '锁' => 12,
            '输' => 13,
            _ => 64 + (ch as u32),
        }
    }

    #[inline]
    fn win81_label_cmp(loc: LocaleId, a: &str, b: &str) -> core::cmp::Ordering {
        let mut ca = a.chars();
        let mut cb = b.chars();
        loop {
            match (ca.next(), cb.next()) {
                (Some(xa), Some(xb)) => {
                    let ka = match loc {
                        LocaleId::ZhHk | LocaleId::ZhCn => {
                            if (xa as u32) >= 0x4E00 {
                                (1u32, Self::cjk_char_stroke_weight(xa), xa as u32)
                            } else {
                                (0u32, xa.to_ascii_lowercase() as u32, xa as u32)
                            }
                        }
                        _ => (0u32, xa.to_ascii_lowercase() as u32, xa as u32),
                    };
                    let kb = match loc {
                        LocaleId::ZhHk | LocaleId::ZhCn => {
                            if (xb as u32) >= 0x4E00 {
                                (1u32, Self::cjk_char_stroke_weight(xb), xb as u32)
                            } else {
                                (0u32, xb.to_ascii_lowercase() as u32, xb as u32)
                            }
                        }
                        _ => (0u32, xb.to_ascii_lowercase() as u32, xb as u32),
                    };
                    let ord = ka.cmp(&kb);
                    if ord != core::cmp::Ordering::Equal {
                        return ord;
                    }
                }
                (None, Some(_)) => return core::cmp::Ordering::Less,
                (Some(_), None) => return core::cmp::Ordering::Greater,
                (None, None) => return core::cmp::Ordering::Equal,
            }
        }
    }

    /// 回傳按當前語系筆劃／字母排序之「獨立頂層應用程式」索引清單
    pub fn start_sorted_standalone_ext_indices(&self) -> ([usize; MAX_EXTERNAL_APPS], usize) {
        let loc = self.locale();
        let mut out = [0usize; MAX_EXTERNAL_APPS];
        let mut n = 0usize;
        let limit = self.external_app_count.min(MAX_EXTERNAL_APPS);
        for i in 0..limit {
            if self.external_apps[i].active {
                out[n] = i;
                n += 1;
            }
        }
        let mut i = 1usize;
        while i < n {
            let cur = out[i];
            let mut j = i;
            while j > 0
                && Self::win81_label_cmp(
                    loc,
                    self.external_apps[cur].name_str(),
                    self.external_apps[out[j - 1]].name_str(),
                ) == core::cmp::Ordering::Less
            {
                out[j] = out[j - 1];
                j -= 1;
            }
            out[j] = cur;
            i += 1;
        }
        (out, n)
    }

    /// 回傳指定資料夾組別（0 = 系統工具資料夾, 1 = 安全與防護資料夾）內按當前語系筆劃／字母排好序之應用程式
    pub fn start_sorted_folder_apps(&self, folder_idx: usize) -> ([SystemAppId; 4], usize) {
        let loc = self.locale();
        let mut arr = [SystemAppId::Files; 4];
        let n = if folder_idx == 0 {
            arr[0] = SystemAppId::Files;
            arr[1] = SystemAppId::Terminal;
            arr[2] = SystemAppId::Settings;
            3usize
        } else {
            arr[0] = SystemAppId::Security;
            1usize
        };
        let mut i = 1usize;
        while i < n {
            let cur = arr[i];
            let mut j = i;
            while j > 0
                && Self::win81_label_cmp(
                    loc,
                    tr(loc, cur.title_key()),
                    tr(loc, arr[j - 1].title_key()),
                ) == core::cmp::Ordering::Less
            {
                arr[j] = arr[j - 1];
                j -= 1;
            }
            arr[j] = cur;
            i += 1;
        }
        (arr, n)
    }

    /// 純淨資料夾組名與獨立程式組頭（嚴格遵守 Windows 8.1：獨立程式在前、純資料夾組在後）
    #[inline]
    fn start_win81_group_header(&self, is_standalone: bool, folder_idx: usize) -> &'static str {
        let loc = self.locale();
        if is_standalone {
            match loc {
                LocaleId::ZhHk => "應用程式（按筆劃）",
                LocaleId::ZhCn => "应用程序（按笔画）",
                LocaleId::JaJp => "アプリ（五十音・A-Z）",
                LocaleId::KoKr => "앱 (가나다 · A-Z)",
                LocaleId::EnUs => "Apps (A - Z)",
            }
        } else if folder_idx == 0 {
            match loc {
                LocaleId::ZhHk => "系統工具",
                LocaleId::ZhCn => "系统工具",
                LocaleId::JaJp => "システムツール",
                LocaleId::KoKr => "시스템 도구",
                LocaleId::EnUs => "System Tools",
            }
        } else {
            match loc {
                LocaleId::ZhHk => "安全與防護",
                LocaleId::ZhCn => "安全与防护",
                LocaleId::JaJp => "セキュリティと管理",
                LocaleId::KoKr => "보안 및 관리",
                LocaleId::EnUs => "Security & Admin",
            }
        }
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
    pub const fn settings_category(&self) -> SettingsCategory {
        self.settings_category
    }

    #[inline]
    pub const fn is_settings_lang_dropdown_open(&self) -> bool {
        matches!(self.settings_dropdown, SettingsDropdown::Language)
    }

    #[inline]
    pub const fn is_settings_dialect_dropdown_open(&self) -> bool {
        matches!(self.settings_dropdown, SettingsDropdown::Dialect)
    }

    #[inline]
    pub const fn is_settings_ime_dropdown_open(&self) -> bool {
        matches!(self.settings_dropdown, SettingsDropdown::InputMethods)
    }

    #[inline]
    fn settings_sidebar_width_for(r: Rect) -> u32 {
        (r.w / 4).clamp(124, 158)
    }

    #[inline]
    fn settings_content_bounds_for(r: Rect) -> (u32, u32) {
        let side_w = Self::settings_sidebar_width_for(r);
        let cx = r.x + side_w + 18;
        let cw = r.w.saturating_sub(side_w + 36);
        (cx, cw)
    }

    #[inline]
    fn settings_nav_item_rect_for(r: Rect, idx: usize) -> Rect {
        if idx >= 4 {
            return Rect::EMPTY;
        }
        let side_w = Self::settings_sidebar_width_for(r);
        Rect::new(
            r.x + 10,
            r.y + 52 + (idx as u32) * 38,
            side_w.saturating_sub(20),
            32,
        )
    }

    #[inline]
    fn settings_language_button_rect_for(r: Rect) -> Rect {
        let (cx, cw) = Self::settings_content_bounds_for(r);
        Rect::new(cx, r.y + 102, cw, 32)
    }

    #[inline]
    fn settings_language_dropdown_rect_for(r: Rect) -> Rect {
        let lbtn = Self::settings_language_button_rect_for(r);
        Rect::new(lbtn.x, lbtn.bottom() + 4, lbtn.w, 5 * 28 + 8)
    }

    #[inline]
    fn settings_language_dropdown_item_rect_for(r: Rect, idx: usize) -> Rect {
        if idx >= 5 {
            return Rect::EMPTY;
        }
        let dd = Self::settings_language_dropdown_rect_for(r);
        Rect::new(dd.x + 4, dd.y + 4 + (idx as u32) * 28, dd.w.saturating_sub(8), 26)
    }

    #[inline]
    fn settings_dialect_button_rect_for(r: Rect) -> Rect {
        let (cx, cw) = Self::settings_content_bounds_for(r);
        Rect::new(cx, r.y + 168, cw, 32)
    }

    #[inline]
    fn settings_ime_button_rect_for(r: Rect) -> Rect {
        let (cx, cw) = Self::settings_content_bounds_for(r);
        Rect::new(cx, r.y + 248, cw, 32)
    }

    #[inline]
    fn settings_clock_24h_toggle_rect_for(r: Rect) -> Rect {
        let (cx, cw) = Self::settings_content_bounds_for(r);
        let cell_w = cw.saturating_sub(12) / 2;
        Rect::new(cx, r.y + 132, cell_w, 34)
    }

    #[inline]
    fn settings_clock_sec_toggle_rect_for(r: Rect) -> Rect {
        let (cx, cw) = Self::settings_content_bounds_for(r);
        let cell_w = cw.saturating_sub(12) / 2;
        Rect::new(cx + cell_w + 12, r.y + 132, cell_w, 34)
    }

    #[inline]
    fn settings_tz_item_rect_for(r: Rect, idx: usize) -> Rect {
        if idx >= SETTINGS_TZ_OFFSETS.len() {
            return Rect::EMPTY;
        }
        let (cx, cw) = Self::settings_content_bounds_for(r);
        Rect::new(cx, r.y + 196 + (idx as u32) * 32, cw, 28)
    }

    #[inline]
    fn settings_vfx_toggle_rect_for(r: Rect, idx: usize) -> Rect {
        if idx >= 4 {
            return Rect::EMPTY;
        }
        let (cx, cw) = Self::settings_content_bounds_for(r);
        let cell_w = cw.saturating_sub(12) / 2;
        let col = (idx % 2) as u32;
        let row = (idx / 2) as u32;
        let x = cx + col * (cell_w + 12);
        let y = r.y + 114 + row * 44;
        Rect::new(x, y, cell_w, 34)
    }

    pub fn settings_nav_item_rect(win: &ManagedWindow, idx: usize) -> Rect {
        Self::settings_nav_item_rect_for(win.rect, idx)
    }

    pub fn settings_language_button_rect(win: &ManagedWindow) -> Rect {
        Self::settings_language_button_rect_for(win.rect)
    }

    pub fn settings_language_dropdown_item_rect(win: &ManagedWindow, idx: usize) -> Rect {
        Self::settings_language_dropdown_item_rect_for(win.rect, idx)
    }

    pub fn settings_dialect_button_rect(win: &ManagedWindow) -> Rect {
        Self::settings_dialect_button_rect_for(win.rect)
    }

    #[inline]
    fn settings_dialect_dropdown_rect_for(r: Rect, count: usize) -> Rect {
        let dbtn = Self::settings_dialect_button_rect_for(r);
        let h = (count as u32) * 26 + 8;
        let max_bottom = r.bottom().saturating_sub(8);
        let y = if dbtn.bottom() + 4 + h <= max_bottom {
            dbtn.bottom() + 4
        } else {
            dbtn.y.saturating_sub(h + 4).max(r.y + 44)
        };
        Rect::new(dbtn.x, y, dbtn.w, h)
    }

    #[inline]
    fn settings_dialect_dropdown_item_rect_for(r: Rect, count: usize, idx: usize) -> Rect {
        if idx >= count {
            return Rect::EMPTY;
        }
        let dd = Self::settings_dialect_dropdown_rect_for(r, count);
        Rect::new(dd.x + 4, dd.y + 4 + (idx as u32) * 26, dd.w.saturating_sub(8), 24)
    }

    #[inline]
    fn settings_ime_dropdown_rect_for(r: Rect) -> Rect {
        let ibtn = Self::settings_ime_button_rect_for(r);
        let h = (services_i18n::ALL_INPUT_METHODS.len() as u32) * 26 + 8;
        // 向上彈出（若下方空間不足）確保 6 項完整顯示於視窗內不裁切
        let max_bottom = r.bottom().saturating_sub(8);
        let y = if ibtn.bottom() + 4 + h <= max_bottom {
            ibtn.bottom() + 4
        } else {
            ibtn.y.saturating_sub(h + 4).max(r.y + 44)
        };
        Rect::new(ibtn.x, y, ibtn.w, h)
    }

    #[inline]
    fn settings_ime_dropdown_item_rect_for(r: Rect, idx: usize) -> Rect {
        if idx >= services_i18n::ALL_INPUT_METHODS.len() {
            return Rect::EMPTY;
        }
        let dd = Self::settings_ime_dropdown_rect_for(r);
        Rect::new(dd.x + 4, dd.y + 4 + (idx as u32) * 26, dd.w.saturating_sub(8), 24)
    }

    pub fn settings_dialect_dropdown_item_rect(&self, win: &ManagedWindow, idx: usize) -> Rect {
        let count = DialectId::for_locale(self.locale()).len();
        Self::settings_dialect_dropdown_item_rect_for(win.rect, count, idx)
    }

    pub fn settings_ime_dropdown_item_rect(win: &ManagedWindow, idx: usize) -> Rect {
        Self::settings_ime_dropdown_item_rect_for(win.rect, idx)
    }

    pub fn settings_ime_button_rect(win: &ManagedWindow) -> Rect {
        Self::settings_ime_button_rect_for(win.rect)
    }

    /// 頂部選單列右側 macOS 風格輸入法下拉選單位置（靠右對齊輸入法膠囊）
    pub fn ime_menu_dropdown_rect(&self) -> Rect {
        if !self.is_top_menubar_visible() {
            return Rect::EMPTY;
        }
        let pill = self.menubar_input_method_pill_rect();
        if pill.is_empty() {
            return Rect::EMPTY;
        }
        let (_, n) = self.enabled_input_methods();
        let w: u32 = 232;
        let h: u32 = 8 + (n as u32) * 28 + 11 + 28 + 6;
        let (ux, _, uw, _) = self.surface.usable_rect();
        let right_lim = ux + uw.saturating_sub(8);
        let x = pill.right().saturating_sub(w).max(ux + 8).min(right_lim.saturating_sub(w));
        Rect::new(x, pill.bottom() + 6, w, h)
    }

    pub fn ime_menu_item_rect(&self, idx: usize) -> Rect {
        let m = self.ime_menu_dropdown_rect();
        let (_, n) = self.enabled_input_methods();
        if m.is_empty() || idx >= n {
            return Rect::EMPTY;
        }
        Rect::new(m.x + 6, m.y + 6 + (idx as u32) * 28, m.w.saturating_sub(12), 26)
    }

    pub fn ime_menu_settings_item_rect(&self) -> Rect {
        let m = self.ime_menu_dropdown_rect();
        let (_, n) = self.enabled_input_methods();
        if m.is_empty() {
            return Rect::EMPTY;
        }
        let y = m.y + 6 + (n as u32) * 28 + 11;
        Rect::new(m.x + 6, y, m.w.saturating_sub(12), 26)
    }

    #[inline]
    fn ime_menu_settings_label(&self) -> &'static str {
        match self.locale() {
            LocaleId::ZhHk => "輸入法設定…",
            LocaleId::ZhCn => "输入法设置…",
            LocaleId::JaJp => "入力ソース設定…",
            LocaleId::KoKr => "입력 소스 설정…",
            LocaleId::EnUs => "Input Source Settings…",
        }
    }

    #[inline]
    fn settings_ime_enabled_note(&self) -> &'static str {
        match self.locale() {
            LocaleId::ZhHk => "點擊勾選要啟用之輸入法（頂部選單列只顯示已啟用項目）",
            LocaleId::ZhCn => "点击勾选要启用的输入法（顶部菜单栏只显示已启用项目）",
            LocaleId::JaJp => "使用する入力ソースを選択（メニューバーに有効項目のみ表示）",
            LocaleId::KoKr => "사용할 입력 소스를 선택하세요 (메뉴 막대에 선택 항목만 표시)",
            LocaleId::EnUs => "Check input sources to enable (menu bar lists enabled only)",
        }
    }

    pub fn settings_clock_24h_toggle_rect(win: &ManagedWindow) -> Rect {
        Self::settings_clock_24h_toggle_rect_for(win.rect)
    }

    pub fn settings_clock_sec_toggle_rect(win: &ManagedWindow) -> Rect {
        Self::settings_clock_sec_toggle_rect_for(win.rect)
    }

    pub fn settings_tz_item_rect(win: &ManagedWindow, idx: usize) -> Rect {
        Self::settings_tz_item_rect_for(win.rect, idx)
    }

    pub fn settings_vfx_toggle_rect(win: &ManagedWindow, idx: usize) -> Rect {
        Self::settings_vfx_toggle_rect_for(win.rect, idx)
    }

    #[inline]
    fn settings_nav_label(loc: LocaleId, cat: SettingsCategory) -> &'static str {
        match (loc, cat) {
            (LocaleId::ZhHk, SettingsCategory::LanguageRegion) => "語言與地區",
            (LocaleId::ZhHk, SettingsCategory::DateTime) => "日期與時間",
            (LocaleId::ZhHk, SettingsCategory::AppearanceVfx) => "外觀與特效",
            (LocaleId::ZhHk, SettingsCategory::SystemStorage) => "系統與儲存",
            (LocaleId::ZhCn, SettingsCategory::LanguageRegion) => "语言与地区",
            (LocaleId::ZhCn, SettingsCategory::DateTime) => "日期与时间",
            (LocaleId::ZhCn, SettingsCategory::AppearanceVfx) => "外观与特效",
            (LocaleId::ZhCn, SettingsCategory::SystemStorage) => "系统与存储",
            (LocaleId::JaJp, SettingsCategory::LanguageRegion) => "言語と地域",
            (LocaleId::JaJp, SettingsCategory::DateTime) => "日付と時刻",
            (LocaleId::JaJp, SettingsCategory::AppearanceVfx) => "外観と効果",
            (LocaleId::JaJp, SettingsCategory::SystemStorage) => "システム情報",
            (LocaleId::KoKr, SettingsCategory::LanguageRegion) => "언어 및 지역",
            (LocaleId::KoKr, SettingsCategory::DateTime) => "날짜 및 시간",
            (LocaleId::KoKr, SettingsCategory::AppearanceVfx) => "화면 및 효과",
            (LocaleId::KoKr, SettingsCategory::SystemStorage) => "시스템 및 저장",
            (LocaleId::EnUs, SettingsCategory::LanguageRegion) => "Language",
            (LocaleId::EnUs, SettingsCategory::DateTime) => "Date & Time",
            (LocaleId::EnUs, SettingsCategory::AppearanceVfx) => "Appearance",
            (LocaleId::EnUs, SettingsCategory::SystemStorage) => "System",
        }
    }

    #[inline]
    fn locale_native_menu_label(loc: LocaleId) -> &'static str {
        match loc {
            LocaleId::ZhHk => "繁體中文",
            LocaleId::ZhCn => "简体中文",
            LocaleId::EnUs => "English",
            LocaleId::KoKr => "한국어",
            LocaleId::JaJp => "日本語",
        }
    }

    #[inline]
    fn settings_clock_labels(loc: LocaleId) -> (&'static str, &'static str, &'static str, &'static str, &'static str, &'static str) {
        // (title, 24h_label, 12h_label, sec_label, tz_section, on_off_hint)
        match loc {
            LocaleId::ZhHk => ("時間格式與時區", "24 小時制", "12 小時制", "顯示秒數", "系統時區（即時生效）", "目前時鐘"),
            LocaleId::ZhCn => ("时间格式与时区", "24 小时制", "12 小时制", "显示秒数", "系统时区（即时生效）", "当前时钟"),
            LocaleId::JaJp => ("時刻形式とタイムゾーン", "24時間表示", "12時間表示", "秒を表示", "タイムゾーン", "現在の時計"),
            LocaleId::KoKr => ("시간 형식 및 시간대", "24시간제", "12시간제", "초 표시", "시스템 시간대", "현재 시계"),
            LocaleId::EnUs => ("Clock & Time Zone", "24-Hour Clock", "12-Hour Clock", "Show Seconds", "Time Zone", "Live Preview"),
        }
    }

    #[inline]
    fn settings_sysinfo_labels(loc: LocaleId) -> (&'static str, &'static str, &'static str, &'static str) {
        // (OS, Arch, Firmware, IOMMU)
        match loc {
            LocaleId::ZhHk => ("作業系統", "系統架構", "韌體與顯示", "IOMMU 防護"),
            LocaleId::ZhCn => ("操作系统", "系统架构", "固件与显示", "IOMMU 防护"),
            LocaleId::JaJp => ("OS", "システムアーキテクチャ", "ファームウェア", "IOMMU 保護"),
            LocaleId::KoKr => ("운영체제", "시스템 아키텍처", "펌웨어 및 디스플레이", "IOMMU 보호"),
            LocaleId::EnUs => ("Operating System", "Architecture", "Firmware & Display", "IOMMU Protection"),
        }
    }

    #[inline]
    fn settings_arch_description(loc: LocaleId, arch: &'static str) -> &'static str {
        match (loc, arch) {
            (LocaleId::ZhHk, "x86_64") => "x86_64 架構，64 位元處理器，64 位元作業系統",
            (LocaleId::ZhHk, "aarch64") => "aarch64 架構，64 位元處理器，64 位元作業系統",
            (LocaleId::ZhHk, "riscv64") => "riscv64 架構，64 位元處理器，64 位元作業系統",
            (LocaleId::ZhCn, "x86_64") => "x86_64 架构，64 位处理器，64 位操作系统",
            (LocaleId::ZhCn, "aarch64") => "aarch64 架构，64 位处理器，64 位操作系统",
            (LocaleId::ZhCn, "riscv64") => "riscv64 架构，64 位处理器，64 位操作系统",
            (LocaleId::JaJp, "x86_64") => "x86_64 アーキテクチャ、64ビットプロセッサ、64ビットOS",
            (LocaleId::JaJp, "aarch64") => "aarch64 アーキテクチャ、64ビットプロセッサ、64ビットOS",
            (LocaleId::JaJp, "riscv64") => "riscv64 アーキテクチャ、64ビットプロセッサ、64ビットOS",
            (LocaleId::KoKr, "x86_64") => "x86_64 아키텍처, 64비트 프로세서, 64비트 운영체제",
            (LocaleId::KoKr, "aarch64") => "aarch64 아키텍처, 64비트 프로세서, 64비트 운영체제",
            (LocaleId::KoKr, "riscv64") => "riscv64 아키텍처, 64비트 프로세서, 64비트 운영체제",
            (LocaleId::EnUs, "x86_64") => "x86_64 architecture, 64-bit processor, 64-bit OS",
            (LocaleId::EnUs, "aarch64") => "aarch64 architecture, 64-bit processor, 64-bit OS",
            (LocaleId::EnUs, "riscv64") => "riscv64 architecture, 64-bit processor, 64-bit OS",
            _ => arch,
        }
    }

    #[inline]
    fn settings_tz_label(loc: LocaleId, idx: usize) -> &'static str {
        match (loc, idx) {
            (LocaleId::ZhHk, 0) => "UTC+8  香港 / 台北",
            (LocaleId::ZhHk, 1) => "UTC+9  東京 / 首爾",
            (LocaleId::ZhHk, 2) => "UTC+0  倫敦 (GMT)",
            (LocaleId::ZhHk, 3) => "UTC-5  紐約 (EST)",
            (LocaleId::ZhHk, _) => "UTC-8  洛杉磯 (PST)",
            (LocaleId::ZhCn, 0) => "UTC+8  香港 / 北京",
            (LocaleId::ZhCn, 1) => "UTC+9  东京 / 首尔",
            (LocaleId::ZhCn, 2) => "UTC+0  伦敦 (GMT)",
            (LocaleId::ZhCn, 3) => "UTC-5  纽约 (EST)",
            (LocaleId::ZhCn, _) => "UTC-8  洛杉矶 (PST)",
            (LocaleId::JaJp, 0) => "UTC+8  香港 / 台北",
            (LocaleId::JaJp, 1) => "UTC+9  東京 / ソウル",
            (LocaleId::JaJp, 2) => "UTC+0  ロンドン (GMT)",
            (LocaleId::JaJp, 3) => "UTC-5  ニューヨーク",
            (LocaleId::JaJp, _) => "UTC-8  ロサンゼルス",
            (LocaleId::KoKr, 0) => "UTC+8  홍콩 / 타이베이",
            (LocaleId::KoKr, 1) => "UTC+9  서울 / 도쿄",
            (LocaleId::KoKr, 2) => "UTC+0  런던 (GMT)",
            (LocaleId::KoKr, 3) => "UTC-5  뉴욕 (EST)",
            (LocaleId::KoKr, _) => "UTC-8  로스앤젤레스",
            (LocaleId::EnUs, 0) => "UTC+8  Hong Kong / Taipei",
            (LocaleId::EnUs, 1) => "UTC+9  Tokyo / Seoul",
            (LocaleId::EnUs, 2) => "UTC+0  London (GMT)",
            (LocaleId::EnUs, 3) => "UTC-5  New York (EST)",
            (LocaleId::EnUs, _) => "UTC-8  Los Angeles (PST)",
        }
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

        let (_, ext_n) = self.start_sorted_standalone_ext_indices();
        let col_shift: u32 = if ext_n > 0 { 1 } else { 0 };
        let folder_idx: usize = if app == SystemAppId::Security { 1 } else { 0 };
        let (sorted_apps, count) = self.start_sorted_folder_apps(folder_idx);
        let mut ridx: u32 = 0;
        let mut k = 0usize;
        while k < count {
            if sorted_apps[k] == app {
                ridx = k as u32;
                break;
            }
            k += 1;
        }
        let cidx: u32 = col_shift + (folder_idx as u32);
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
        if open { self.system_menu_open = false; self.ime_menu_open = false; }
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
                } else if let Some(mut idrag) = self.dragging_icon {
                    let delta = (self.cursor_x - idrag.press_x)
                        .abs()
                        .max((self.cursor_y - idrag.press_y).abs());
                    if idrag.moved || delta >= 6 {
                        let prev_hit = self.desktop_icon_hit_rect(idrag.app_idx);
                        let (prev_sc, prev_sr) =
                            self.snap_point_to_desktop_grid(idrag.cur_x + 24, idrag.cur_y + 24);
                        let prev_snap = self.desktop_slot_rect(prev_sc, prev_sr);

                        let (ux, uy, uw, _) = self.surface.usable_rect();
                        let min_y = (uy + self.menubar_height() + 6) as i32;
                        let max_y = (self.bottom_taskbar_rect().y.saturating_sub(68)) as i32;
                        let max_x = (ux + uw).saturating_sub(56) as i32;

                        idrag.moved = true;
                        idrag.cur_x = (self.cursor_x - idrag.grab_dx).clamp(ux as i32 + 6, max_x.max(ux as i32 + 6));
                        idrag.cur_y = (self.cursor_y - idrag.grab_dy).clamp(min_y, max_y.max(min_y));
                        self.dragging_icon = Some(idrag);
                        self.last_icon_click_idx = None;

                        let new_hit = self.desktop_icon_hit_rect(idrag.app_idx);
                        let (new_sc, new_sr) =
                            self.snap_point_to_desktop_grid(idrag.cur_x + 24, idrag.cur_y + 24);
                        let new_snap = self.desktop_slot_rect(new_sc, new_sr);

                        dirty.mark_dirty(prev_hit);
                        dirty.mark_dirty(new_hit);
                        dirty.mark_dirty(Rect::new(prev_snap.x.saturating_sub(14), prev_snap.y.saturating_sub(10), prev_snap.w + 28, prev_snap.h + 36));
                        dirty.mark_dirty(Rect::new(new_snap.x.saturating_sub(14), new_snap.y.saturating_sub(10), new_snap.w + 28, new_snap.h + 36));
                    }
                } else {
                    self.sync_jelly_hover(dirty);
                }
                if self.system_menu_open {
                    dirty.mark_dirty(self.system_menu_dropdown_rect());
                }
                if self.ime_menu_open {
                    dirty.mark_dirty(self.ime_menu_dropdown_rect());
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
                if let Some(idrag) = self.dragging_icon.take() {
                    if idrag.moved {
                        let float_rect = Rect::new(
                            (idrag.cur_x.max(0) as u32).saturating_sub(18),
                            (idrag.cur_y.max(0) as u32).saturating_sub(8),
                            84,
                            84,
                        );
                        dirty.mark_dirty(float_rect);
                        let old_slot = self.icon_grid_pos[idrag.app_idx];
                        let target_slot =
                            self.snap_point_to_desktop_grid(idrag.cur_x + 24, idrag.cur_y + 24);
                        if target_slot != old_slot {
                            for other in 0..BUILTIN_APPS.len() {
                                if other != idrag.app_idx && self.icon_grid_pos[other] == target_slot {
                                    let other_old_r = self.desktop_icon_hit_rect(other);
                                    self.icon_grid_pos[other] = old_slot;
                                    dirty.mark_dirty(other_old_r);
                                    dirty.mark_dirty(self.desktop_icon_hit_rect(other));
                                    break;
                                }
                            }
                            self.icon_grid_pos[idrag.app_idx] = target_slot;
                        }
                        dirty.mark_dirty(self.desktop_icon_hit_rect(idrag.app_idx));
                    }
                }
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

                // 0. 關於 Liberate 視窗、左上角 Liberate 系統選單與右上角 macOS 輸入法選單
                if self.handle_system_menu_click(x, y, dirty) {
                    return true;
                }
                if self.handle_ime_menu_click(x, y, dirty) {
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

                // 3. 頂部選單列右側輸入法膠囊 -> macOS 風格下拉選單
                if self.is_top_menubar_visible()
                    && self.menubar_input_method_pill_rect().contains_point(x, y)
                {
                    self.set_ime_menu_open(!self.ime_menu_open, dirty);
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
                        // A. 左側分類導覽列點擊切換（觸發阻尼彈簧＋右側分頁非線性滑入動畫）
                        let mut handled_nav = false;
                        for cat_idx in 0..SettingsCategory::ALL.len() {
                            if Self::settings_nav_item_rect(&wcopy, cat_idx).contains_point(x, y) {
                                if let Some(cat) = SettingsCategory::from_index(cat_idx) {
                                    self.set_settings_category(cat, dirty);
                                }
                                handled_nav = true;
                                break;
                            }
                        }

                        if !handled_nav {
                            match self.settings_category {
                                SettingsCategory::LanguageRegion => {
                                    match self.settings_dropdown {
                                        SettingsDropdown::Language => {
                                            let mut picked = false;
                                            for (li, &cand_loc) in services_i18n::ALL_LOCALES.iter().enumerate() {
                                                if Self::settings_language_dropdown_item_rect(&wcopy, li)
                                                    .contains_point(x, y)
                                                {
                                                    self.set_locale(cand_loc, dirty);
                                                    let secs = self.wall_clock_unix_secs;
                                                    if secs > 0 {
                                                        let _ = self.update_wall_clock(secs, dirty);
                                                    }
                                                    self.set_settings_dropdown(SettingsDropdown::None, dirty);
                                                    picked = true;
                                                    break;
                                                }
                                            }
                                            if !picked {
                                                self.set_settings_dropdown(SettingsDropdown::None, dirty);
                                            }
                                        }
                                        SettingsDropdown::Dialect => {
                                            let dialects = DialectId::for_locale(self.locale());
                                            let mut picked = false;
                                            for (di, &cand_d) in dialects.iter().enumerate() {
                                                if self.settings_dialect_dropdown_item_rect(&wcopy, di)
                                                    .contains_point(x, y)
                                                {
                                                    self.lang_profile.dialect = cand_d;
                                                    self.set_settings_dropdown(SettingsDropdown::None, dirty);
                                                    picked = true;
                                                    break;
                                                }
                                            }
                                            if !picked {
                                                self.set_settings_dropdown(SettingsDropdown::None, dirty);
                                            }
                                        }
                                        SettingsDropdown::InputMethods => {
                                            let mut toggled = false;
                                            for (mi, &cand_ime) in services_i18n::ALL_INPUT_METHODS.iter().enumerate() {
                                                if Self::settings_ime_dropdown_item_rect(&wcopy, mi)
                                                    .contains_point(x, y)
                                                {
                                                    let _ = self.toggle_enabled_ime(cand_ime, dirty);
                                                    toggled = true;
                                                    break;
                                                }
                                            }
                                            if !toggled {
                                                self.set_settings_dropdown(SettingsDropdown::None, dirty);
                                            }
                                        }
                                        SettingsDropdown::None => {
                                            if Self::settings_language_button_rect(&wcopy).contains_point(x, y) {
                                                self.set_settings_dropdown(SettingsDropdown::Language, dirty);
                                            } else if Self::settings_dialect_button_rect(&wcopy).contains_point(x, y) {
                                                self.set_settings_dropdown(SettingsDropdown::Dialect, dirty);
                                            } else if Self::settings_ime_button_rect(&wcopy).contains_point(x, y) {
                                                self.set_settings_dropdown(SettingsDropdown::InputMethods, dirty);
                                            }
                                        }
                                    }
                                }
                                SettingsCategory::DateTime => {
                                    if Self::settings_clock_24h_toggle_rect(&wcopy).contains_point(x, y) {
                                        self.set_clock_use_24h(!self.clock_use_24h(), dirty);
                                    } else if Self::settings_clock_sec_toggle_rect(&wcopy).contains_point(x, y) {
                                        self.set_clock_show_seconds(!self.clock_show_seconds(), dirty);
                                    } else {
                                        for (ti, &tz_min) in SETTINGS_TZ_OFFSETS.iter().enumerate() {
                                            if Self::settings_tz_item_rect(&wcopy, ti).contains_point(x, y) {
                                                self.set_tz_offset_minutes(tz_min, dirty);
                                                break;
                                            }
                                        }
                                    }
                                }
                                SettingsCategory::AppearanceVfx => {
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
                                SettingsCategory::SystemStorage => {}
                            }
                        }
                    } else if wcopy.app == SystemAppId::Files {
                        self.handle_files_explorer_click(vis_r, x, y, dirty);
                    }
                    self.sync_jelly_hover(dirty);
                    dirty.mark_full();
                    return true;
                }

                                // 6. 桌面圖示互動：單擊選取並進入可拖曳狀態；500ms 內雙擊同一圖示才啟動應用程式
                for (idx, &app) in BUILTIN_APPS.iter().enumerate() {
                    let sq = self.desktop_icon_rect(idx);
                    let hit = self.desktop_icon_hit_rect(idx);
                    if hit.contains_point(x, y) {
                        if let Some(prev_sel) = self.selected_desktop_icon {
                            if prev_sel != idx {
                                dirty.mark_dirty(self.desktop_icon_hit_rect(prev_sel));
                            }
                        }
                        self.selected_desktop_icon = Some(idx);
                        dirty.mark_dirty(hit);

                        let is_double_click = self.last_icon_click_idx == Some(idx)
                            && self.ui_clock_ms.saturating_sub(self.last_icon_click_ms) <= 500;
                        if is_double_click {
                            self.last_icon_click_idx = None;
                            self.dragging_icon = None;
                            self.launch_or_focus_app(app, dirty);
                        } else {
                            self.last_icon_click_idx = Some(idx);
                            self.last_icon_click_ms = self.ui_clock_ms;
                            self.dragging_icon = Some(IconDragState {
                                app_idx: idx,
                                grab_dx: x - sq.x as i32,
                                grab_dy: y - sq.y as i32,
                                press_x: x,
                                press_y: y,
                                cur_x: sq.x as i32,
                                cur_y: sq.y as i32,
                                moved: false,
                            });
                        }
                        return true;
                    }
                }

                // 點擊桌面空白區域：取消桌面圖示選取並重置雙擊計時
                if let Some(prev_sel) = self.selected_desktop_icon.take() {
                    dirty.mark_dirty(self.desktop_icon_hit_rect(prev_sel));
                }
                self.last_icon_click_idx = None;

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
        self.ui_clock_ms = self.ui_clock_ms.saturating_add(dt_ms as u64);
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
        let mut settings_moving = false;
        if !self.settings_nav_spring.is_settled() {
            self.settings_nav_spring.step_ms(dt_ms);
            settings_moving = true;
        }
        if !self.settings_dropdown_spring.is_settled() {
            self.settings_dropdown_spring.step_ms(dt_ms);
            settings_moving = true;
        }
        if self.settings_pane_elapsed_ms < 180 {
            self.settings_pane_elapsed_ms = self.settings_pane_elapsed_ms.saturating_add(dt_ms).min(180);
            settings_moving = true;
        }
        if settings_moving {
            for w in &self.windows {
                if w.open && !w.minimized && w.app == SystemAppId::Settings {
                    dirty.mark_dirty(Self::window_visual_bounds(w.current_display_rect()));
                }
            }
        }
        let files_was_active = self.files_motion.has_active_animations();
        let files_still_active = self.files_motion.step_ms(dt_ms, self.vfx);
        if files_was_active || files_still_active {
            for w in &self.windows {
                if w.open && !w.minimized && w.app == SystemAppId::Files {
                    dirty.mark_dirty(Self::window_visual_bounds(w.current_display_rect()));
                }
            }
        }
        if !self.ime_menu_spring.is_settled() {
            self.ime_menu_spring.step_ms(dt_ms);
            let ir = self.ime_menu_dropdown_rect();
            if !ir.is_empty() {
                dirty.mark_dirty(Rect::new(ir.x.saturating_sub(14), ir.y.saturating_sub(6), ir.w + 28, ir.h + 24));
            }
            menubar_moving = true;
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
        self.build_ime_menu_dropdown(scene);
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
                self.close_ime_menu(dirty);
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

    fn handle_ime_menu_click(&mut self, x: i32, y: i32, dirty: &mut DirtyRegionSet) -> bool {
        if self.is_top_menubar_visible() && self.menubar_input_method_pill_rect().contains_point(x, y) {
            self.set_ime_menu_open(!self.ime_menu_open, dirty);
            return true;
        }
        if !self.ime_menu_open {
            return false;
        }
        let m = self.ime_menu_dropdown_rect();
        if m.contains_point(x, y) {
            let (list, n) = self.enabled_input_methods();
            for idx in 0..n {
                if self.ime_menu_item_rect(idx).contains_point(x, y) {
                    self.input_method = list[idx];
                    self.close_ime_menu(dirty);
                    if self.is_top_menubar_visible() {
                        dirty.mark_dirty(self.top_menubar_rect());
                    }
                    dirty.mark_full();
                    return true;
                }
            }
            if self.ime_menu_settings_item_rect().contains_point(x, y) {
                self.close_ime_menu(dirty);
                let _ = self.launch_or_focus_app(SystemAppId::Settings, dirty);
                self.set_settings_category(SettingsCategory::LanguageRegion, dirty);
                self.set_settings_dropdown(SettingsDropdown::InputMethods, dirty);
                return true;
            }
            return true;
        }
        // 點擊選單外部：關閉輸入法選單並允許底層繼續互動
        self.close_ime_menu(dirty);
        false
    }

    fn build_ime_menu_dropdown<'a>(&'a self, scene: &mut SceneBuilder<'a>) {
        if !self.ime_menu_open || !self.is_top_menubar_visible() {
            return;
        }
        let full_m = self.ime_menu_dropdown_rect();
        if full_m.is_empty() {
            return;
        }
        let p = self.ime_menu_spring.position_px().clamp(0, 1000);
        let alpha_scale = ((p * 255) / 1000).clamp(40, 255) as u8;
        let sa = |a: u8| -> u8 { (((a as u32) * (alpha_scale as u32) + 127) / 255) as u8 };
        let anim_h = (((full_m.h as i32) * p.clamp(220, 1000)) / 1000).max(28) as u32;
        let anim_y = full_m.y.saturating_sub((((1000 - p).max(0) * 6) / 1000) as u32);
        let m = Rect::new(full_m.x, anim_y, full_m.w, anim_h);

        if self.vfx.ambient_shadows {
            scene.drop_shadow(m, 10, 14, 6, RgbaColor::rgba(0x06, 0x05, 0x10, sa(165)));
        }
        scene.rounded_rect(
            m,
            10,
            RgbaColor::rgba(0x1C, 0x1B, 0x33, self.surface_alpha(sa(242), 255)),
        );
        scene.rounded_border(
            m,
            10,
            1,
            RgbaColor::from_rgb(LiberatePalette::SECONDARY, sa(195)),
        );

        let (list, n) = self.enabled_input_methods();
        let lh = line_height_for_scale(1);
        for idx in 0..n {
            let ime = list[idx];
            let base_ir = self.ime_menu_item_rect(idx);
            let ir = Rect::new(base_ir.x, base_ir.y.saturating_sub(full_m.y - anim_y), base_ir.w, base_ir.h);
            if ir.bottom() > m.bottom().saturating_sub(2) {
                continue;
            }
            let active = ime == self.input_method;
            let hovered = base_ir.contains_point(self.cursor_x, self.cursor_y);
            if hovered || active {
                scene.rounded_rect(
                    ir,
                    6,
                    RgbaColor::from_rgb(
                        if hovered {
                            LiberatePalette::ACCENT_VIOLET
                        } else {
                            LiberatePalette::PRIMARY
                        },
                        sa(if hovered { 220 } else { 150 }),
                    ),
                );
            }
            if active {
                scene.rounded_rect(
                    Rect::new(ir.x + 8, ir.y + 9, 8, 8),
                    4,
                    RgbaColor::from_rgb(LiberatePalette::SECONDARY, alpha_scale),
                );
            }
            // 右側小徽章
            let badge = ime.menubar_badge();
            let bw = measure_text_width(badge, 1);
            let ty = ir.y + ir.h.saturating_sub(lh) / 2;
            scene.text_rgba(
                ir.x + 24,
                ty,
                1,
                ime.display_name(),
                RgbaColor::from_rgb(
                    if active { LiberatePalette::SECONDARY } else { LiberatePalette::PURE_WHITE },
                    alpha_scale,
                ),
            );
            scene.text_rgba(
                ir.right().saturating_sub(bw + 10),
                ty,
                1,
                badge,
                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, sa(210)),
            );
        }

        // 分隔線 + 「輸入法設定…」捷徑（參考 macOS 輸入法選單）
        let base_set = self.ime_menu_settings_item_rect();
        let set_r = Rect::new(base_set.x, base_set.y.saturating_sub(full_m.y - anim_y), base_set.w, base_set.h);
        if set_r.bottom() <= m.bottom().saturating_sub(2) {
            scene.alpha_rect(
                Rect::new(m.x + 12, set_r.y.saturating_sub(6), m.w.saturating_sub(24), 1),
                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, sa(52)),
            );
            let hovered = base_set.contains_point(self.cursor_x, self.cursor_y);
            if hovered {
                scene.rounded_rect(
                    set_r,
                    6,
                    RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, sa(215)),
                );
            }
            let ty = set_r.y + set_r.h.saturating_sub(lh) / 2;
            scene.text_rgba(
                set_r.x + 12,
                ty,
                1,
                self.ime_menu_settings_label(),
                RgbaColor::from_rgb(
                    if hovered { LiberatePalette::PURE_WHITE } else { LiberatePalette::SOFT_CREAM },
                    alpha_scale,
                ),
            );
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

        let sub1 = "Liberate 0.1  |  LB Kernel";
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

    fn draw_single_desktop_icon<'a>(
        &'a self,
        scene: &mut SceneBuilder<'a>,
        wx: u32,
        wy: u32,
        wh: u32,
        idx: usize,
        is_dragging_ghost: bool,
    ) {
        let loc = self.locale();
        let app = BUILTIN_APPS[idx];
        let sq = self.desktop_icon_rect(idx);
        if !is_dragging_ghost && sq.bottom() + 22 >= wy + wh {
            return;
        }
        let is_selected = self.selected_desktop_icon == Some(idx);
        if is_selected && !is_dragging_ghost {
            let sel_box = Rect::new(sq.x.saturating_sub(14), sq.y.saturating_sub(6), sq.w + 28, sq.h + 32);
            scene.rounded_rect(
                sel_box,
                10,
                RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, self.surface_alpha(96, 255)),
            );
            scene.rounded_border(
                sel_box,
                10,
                1,
                RgbaColor::from_rgb(LiberatePalette::SECONDARY, 175),
            );
        }

        let tint = app.accent_tint();
        if self.vfx.ambient_shadows {
            scene.drop_shadow(
                sq,
                12,
                if is_dragging_ghost { 14 } else { 8 },
                if is_dragging_ghost { 5 } else { 3 },
                RgbaColor::rgba(0x09, 0x08, 0x14, if is_dragging_ghost { 145 } else { 96 }),
            );
        }
        let d_jp = if is_dragging_ghost {
            JellyParams::IDENTITY
        } else {
            JellyBtnId::desktop_icon(idx)
                .map(|id| self.jelly_params(id))
                .unwrap_or(JellyParams::IDENTITY)
        };
        let d_hov = is_dragging_ghost || is_selected || d_jp.scale_permille > 1008;
        let alpha_mul = if is_dragging_ghost { 210 } else { 255 };
        scene.jelly_rounded_gradient(
            sq,
            12,
            tint.lerp(LiberatePalette::PURE_WHITE, if d_hov { 64 } else { 36 }),
            tint,
            self.surface_alpha(if d_hov { 248 } else { 236 }, alpha_mul),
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
                if d_hov { 195 } else { 76 },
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
            RgbaColor::from_rgb(glyph_c, if is_dragging_ghost { 225 } else { 250 }),
        );

        let label = tr(loc, app.title_key());
        let lw = measure_text_width(label, 1);
        let lx = (sq.x + sq.w / 2).saturating_sub(lw / 2).max(wx + 6);
        scene.text_rgba(
            lx,
            sq.bottom() + 4,
            1,
            label,
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, alpha_mul),
        );
    }

    fn build_desktop_workspace<'a>(
        &'a self,
        scene: &mut SceneBuilder<'a>,
        wx: u32,
        wy: u32,
        _ww: u32,
        wh: u32,
    ) {
        let dragging_idx = self.dragging_icon.and_then(|d| if d.moved { Some(d.app_idx) } else { None });

        if let Some(drag) = self.dragging_icon {
            if drag.moved {
                let (tc, tr_row) = self.snap_point_to_desktop_grid(drag.cur_x + 24, drag.cur_y + 24);
                let snap_sq = self.desktop_slot_rect(tc, tr_row);
                let preview = Rect::new(
                    snap_sq.x.saturating_sub(10),
                    snap_sq.y.saturating_sub(6),
                    snap_sq.w + 20,
                    snap_sq.h + 28,
                );
                scene.rounded_rect(
                    preview,
                    10,
                    RgbaColor::from_rgb(LiberatePalette::SECONDARY, 36),
                );
                scene.rounded_border(
                    preview,
                    10,
                    1,
                    RgbaColor::from_rgb(LiberatePalette::SECONDARY, 165),
                );
            }
        }

        for idx in 0..BUILTIN_APPS.len() {
            if dragging_idx == Some(idx) {
                continue;
            }
            self.draw_single_desktop_icon(scene, wx, wy, wh, idx, false);
        }
        if let Some(d_idx) = dragging_idx {
            self.draw_single_desktop_icon(scene, wx, wy, wh, d_idx, true);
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

                        let side_w = Self::settings_sidebar_width_for(r);
                        let (cx, cw) = Self::settings_content_bounds_for(r);
                        let body_top = r.y + 38;
                        let body_h = r.h.saturating_sub(38);

                        // 右側分頁切換非線性進場參數（ease_out_quart 滑動 + 淡入）
                        let raw_pt = (((self.settings_pane_elapsed_ms.min(180) as u64) * (Q16_ONE as u64)) / 180) as i32;
                        let ease_pt = ease_out_quart_q16(raw_pt);
                        let pane_dy: i32 = lerp_i32_q16(14 * (self.settings_pane_dir as i32), 0, ease_pt);
                        let pane_a: u8 = (((body_a as u32) * (lerp_i32_q16(155, 255, ease_pt).clamp(120, 255) as u32) + 127) / 255) as u8;
                        let pa = |a: u8| -> u8 { (((a as u32) * (pane_a as u32) + 127) / 255) as u8 };
                        let shift_y = |y: u32| -> u32 { ((y as i32) + pane_dy).max((r.y + 42) as i32) as u32 };
                        let shift_rect = |rc: Rect| -> Rect { Rect::new(rc.x, shift_y(rc.y), rc.w, rc.h) };

                        // 左側深紫毛玻璃分類導覽欄底板與細分隔線
                        scene.alpha_rect(
                            Rect::new(r.x + 1, body_top, side_w.saturating_sub(1), body_h.saturating_sub(1)),
                            RgbaColor::rgba(0x19, 0x15, 0x2F, self.surface_alpha(188, body_a)),
                        );
                        scene.alpha_rect(
                            Rect::new(r.x + side_w, body_top, 1, body_h.saturating_sub(1)),
                            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, ba(54)),
                        );

                        // 左側阻尼彈簧滑動高亮膠囊與指示條（非線性滑動）
                        let nav_pill_y = ((r.y + 52) as i32 + self.settings_nav_spring.position_px())
                            .clamp((r.y + 44) as i32, r.bottom().saturating_sub(36) as i32) as u32;
                        let nav_pill = Rect::new(r.x + 10, nav_pill_y, side_w.saturating_sub(20), 32);
                        if nav_pill.bottom() + 4 < r.bottom() {
                            scene.rounded_rect(
                                nav_pill,
                                8,
                                RgbaColor::from_rgb(
                                    LiberatePalette::ACCENT_VIOLET,
                                    self.surface_alpha(212, body_a),
                                ),
                            );
                            scene.rounded_border(
                                nav_pill,
                                8,
                                1,
                                RgbaColor::from_rgb(LiberatePalette::SECONDARY, ba(215)),
                            );
                            scene.rounded_rect(
                                Rect::new(nav_pill.x + 3, nav_pill.y + 7, 3, nav_pill.h.saturating_sub(14)),
                                2,
                                RgbaColor::from_rgb(LiberatePalette::SECONDARY, body_a),
                            );
                        }

                        for (ci, &cat) in SettingsCategory::ALL.iter().enumerate() {
                            let nr = Self::settings_nav_item_rect_for(r, ci);
                            if nr.bottom() + 6 >= r.bottom() {
                                break;
                            }
                            let active = self.settings_category == cat;
                            let hov = is_focused && nr.contains_point(self.cursor_x, self.cursor_y);
                            if hov && !active {
                                scene.rounded_rect(
                                    nr,
                                    8,
                                    RgbaColor::from_rgb(
                                        LiberatePalette::PRIMARY,
                                        self.surface_alpha(115, body_a),
                                    ),
                                );
                            }
                            scene.text_rgba(
                                nr.x + 14,
                                nr.y + 7,
                                1,
                                Self::settings_nav_label(loc, cat),
                                RgbaColor::from_rgb(
                                    if active {
                                        LiberatePalette::PURE_WHITE
                                    } else {
                                        LiberatePalette::SURFACE_MIST
                                    },
                                    body_a,
                                ),
                            );
                        }

                        // 右側面板標題列（帶非線性進場位移與淡入）
                        scene.text_rgba(
                            cx,
                            shift_y(r.y + 50),
                            1,
                            Self::settings_nav_label(loc, self.settings_category),
                            RgbaColor::from_rgb(LiberatePalette::SECONDARY, pane_a),
                        );
                        scene.alpha_rect(
                            Rect::new(cx, shift_y(r.y + 72), cw, 1),
                            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, pa(48)),
                        );

                        match self.settings_category {
                            SettingsCategory::LanguageRegion => {
                                let dd_none = self.settings_dropdown == SettingsDropdown::None;

                                // 1. 系統顯示語言（選單式下拉選單）
                                scene.text_rgba(
                                    cx,
                                    shift_y(r.y + 82),
                                    1,
                                    tr(loc, TextKey::SettingsLangLabel),
                                    RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, pane_a),
                                );
                                let lbtn = shift_rect(Self::settings_language_button_rect_for(r));
                                if lbtn.bottom() + 8 < r.bottom() {
                                    let ljp = s_jp(JellyBtnId::SettingsLang);
                                    let l_open = self.settings_dropdown == SettingsDropdown::Language;
                                    let lhov = ljp.scale_permille > 1004 || l_open;
                                    scene.jelly_rounded_rect(
                                        lbtn,
                                        9,
                                        RgbaColor::from_rgb(
                                            LiberatePalette::ACCENT_VIOLET,
                                            self.surface_alpha(if lhov { 215 } else { 185 }, pane_a),
                                        ),
                                        ljp,
                                    );
                                    scene.jelly_rounded_border(
                                        lbtn,
                                        9,
                                        1,
                                        RgbaColor::from_rgb(
                                            LiberatePalette::SECONDARY,
                                            pa(if lhov { 245 } else { 190 }),
                                        ),
                                        ljp,
                                    );
                                    let (lox, loy) = ljp.content_offset();
                                    scene.text_rgba(
                                        ((lbtn.x + 14) as i32 + lox).max(0) as u32,
                                        ((lbtn.y + 7) as i32 + loy).max(0) as u32,
                                        1,
                                        Self::locale_native_menu_label(loc),
                                        RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, pane_a),
                                    );
                                    let arrow = if l_open { "▲" } else { "▼" };
                                    let aw = measure_text_width(arrow, 1);
                                    scene.text_rgba(
                                        (lbtn.right().saturating_sub(aw + 14) as i32 + lox).max(0) as u32,
                                        ((lbtn.y + 7) as i32 + loy).max(0) as u32,
                                        1,
                                        arrow,
                                        RgbaColor::from_rgb(LiberatePalette::SECONDARY, pane_a),
                                    );
                                }

                                // 2. 語音助理及 AI 方言（選單式下拉選單）
                                let dbtn = shift_rect(Self::settings_dialect_button_rect_for(r));
                                if dbtn.bottom() + 20 < r.bottom() {
                                    let djp = s_jp(JellyBtnId::SettingsDialect);
                                    let d_open = self.settings_dropdown == SettingsDropdown::Dialect;
                                    let dhov = (djp.scale_permille > 1004 && dd_none) || d_open;
                                    scene.text_rgba(
                                        cx,
                                        shift_y(r.y + 148),
                                        1,
                                        tr(loc, TextKey::SettingsDialectLabel),
                                        RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, pane_a),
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
                                            self.surface_alpha(228, pane_a),
                                        ),
                                        djp,
                                    );
                                    scene.jelly_rounded_border(
                                        dbtn,
                                        9,
                                        1,
                                        RgbaColor::from_rgb(
                                            if dhov { LiberatePalette::SECONDARY } else { LiberatePalette::SURFACE_MIST },
                                            pa(if dhov { 225 } else { 115 }),
                                        ),
                                        djp,
                                    );
                                    let (dox, doy) = djp.content_offset();
                                    scene.text_rgba(
                                        ((dbtn.x + 14) as i32 + dox).max(0) as u32,
                                        ((dbtn.y + 7) as i32 + doy).max(0) as u32,
                                        1,
                                        self.dialect().display_name(),
                                        RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, pane_a),
                                    );
                                    let d_arrow = if d_open { "▲" } else { "▼" };
                                    let daw = measure_text_width(d_arrow, 1);
                                    scene.text_rgba(
                                        (dbtn.right().saturating_sub(daw + 14) as i32 + dox).max(0) as u32,
                                        ((dbtn.y + 7) as i32 + doy).max(0) as u32,
                                        1,
                                        d_arrow,
                                        RgbaColor::from_rgb(LiberatePalette::SECONDARY, pane_a),
                                    );
                                    scene.text_rgba(
                                        cx,
                                        dbtn.bottom() + 4,
                                        1,
                                        tr(loc, TextKey::SettingsDialectNote),
                                        RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, pa(195)),
                                    );
                                }

                                // 3. 已啟用輸入法清單（多選勾選式下拉選單）
                                let ibtn = shift_rect(Self::settings_ime_button_rect_for(r));
                                if ibtn.bottom() + 18 < r.bottom() {
                                    let ijp = s_jp(JellyBtnId::SettingsIme);
                                    let i_open = self.settings_dropdown == SettingsDropdown::InputMethods;
                                    let ihov = (ijp.scale_permille > 1004 && dd_none) || i_open;
                                    scene.text_rgba(
                                        cx,
                                        shift_y(r.y + 228),
                                        1,
                                        tr(loc, TextKey::SettingsImeLabel),
                                        RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, pane_a),
                                    );
                                    scene.jelly_rounded_rect(
                                        ibtn,
                                        9,
                                        RgbaColor::from_rgb(
                                            if i_open {
                                                LiberatePalette::ACCENT_VIOLET
                                            } else {
                                                LiberatePalette::PRIMARY
                                            },
                                            self.surface_alpha(228, pane_a),
                                        ),
                                        ijp,
                                    );
                                    scene.jelly_rounded_border(
                                        ibtn,
                                        9,
                                        1,
                                        RgbaColor::from_rgb(
                                            if ihov { LiberatePalette::SECONDARY } else { LiberatePalette::SURFACE_MIST },
                                            pa(if ihov { 230 } else { 115 }),
                                        ),
                                        ijp,
                                    );
                                    let (iox, ioy) = ijp.content_offset();
                                    scene.text_rgba(
                                        ((ibtn.x + 14) as i32 + iox).max(0) as u32,
                                        ((ibtn.y + 7) as i32 + ioy).max(0) as u32,
                                        1,
                                        self.input_method.display_name(),
                                        RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, pane_a),
                                    );
                                    let i_arrow = if i_open { "▲" } else { "▼" };
                                    let iaw = measure_text_width(i_arrow, 1);
                                    scene.text_rgba(
                                        (ibtn.right().saturating_sub(iaw + 14) as i32 + iox).max(0) as u32,
                                        ((ibtn.y + 7) as i32 + ioy).max(0) as u32,
                                        1,
                                        i_arrow,
                                        RgbaColor::from_rgb(LiberatePalette::SECONDARY, pane_a),
                                    );
                                    scene.text_rgba(
                                        cx,
                                        ibtn.bottom() + 4,
                                        1,
                                        self.settings_ime_enabled_note(),
                                        RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, pa(195)),
                                    );
                                }

                                // 浮動展開之非線性彈簧下拉選單（語言 / 方言 / 多選輸入法）
                                if self.settings_dropdown != SettingsDropdown::None {
                                    let dp = self.settings_dropdown_spring.position_px().clamp(0, 1000);
                                    let dd_a = (((body_a as u32) * (dp.clamp(220, 1000) as u32)) / 1000) as u8;
                                    let da = |a: u8| -> u8 { (((a as u32) * (dd_a as u32) + 127) / 255) as u8 };

                                    match self.settings_dropdown {
                                        SettingsDropdown::Language => {
                                            let full_dd = Self::settings_language_dropdown_rect_for(r);
                                            let anim_h = (((full_dd.h as i32) * dp.clamp(220, 1000)) / 1000).max(28) as u32;
                                            let dd = Rect::new(full_dd.x, full_dd.y, full_dd.w, anim_h);
                                            if self.vfx.ambient_shadows {
                                                scene.drop_shadow(dd, 10, 14, 6, RgbaColor::rgba(0x06, 0x05, 0x10, da(170)));
                                            }
                                            scene.rounded_rect(dd, 10, RgbaColor::rgba(0x21, 0x1B, 0x3D, self.surface_alpha(246, dd_a)));
                                            scene.rounded_border(dd, 10, 1, RgbaColor::from_rgb(LiberatePalette::SECONDARY, da(225)));
                                            for (li, &cand_loc) in services_i18n::ALL_LOCALES.iter().enumerate() {
                                                let ir = Self::settings_language_dropdown_item_rect_for(r, li);
                                                if ir.bottom() > dd.bottom().saturating_sub(2) { continue; }
                                                let is_cur = cand_loc == loc;
                                                let is_hov = is_focused && ir.contains_point(self.cursor_x, self.cursor_y);
                                                if is_cur || is_hov {
                                                    scene.rounded_rect(
                                                        ir,
                                                        7,
                                                        RgbaColor::from_rgb(
                                                            if is_hov { LiberatePalette::ACCENT_VIOLET } else { LiberatePalette::PRIMARY },
                                                            self.surface_alpha(220, dd_a),
                                                        ),
                                                    );
                                                }
                                                if is_cur {
                                                    scene.rounded_rect(Rect::new(ir.x + 8, ir.y + 9, 8, 8), 4, RgbaColor::from_rgb(LiberatePalette::SECONDARY, dd_a));
                                                }
                                                scene.text_rgba(
                                                    ir.x + 24,
                                                    ir.y + 4,
                                                    1,
                                                    Self::locale_native_menu_label(cand_loc),
                                                    RgbaColor::from_rgb(if is_cur { LiberatePalette::SECONDARY } else { LiberatePalette::PURE_WHITE }, dd_a),
                                                );
                                            }
                                        }
                                        SettingsDropdown::Dialect => {
                                            let dialects = DialectId::for_locale(loc);
                                            let full_dd = Self::settings_dialect_dropdown_rect_for(r, dialects.len());
                                            let anim_h = (((full_dd.h as i32) * dp.clamp(220, 1000)) / 1000).max(28) as u32;
                                            let dd = Rect::new(full_dd.x, full_dd.y, full_dd.w, anim_h);
                                            if self.vfx.ambient_shadows {
                                                scene.drop_shadow(dd, 10, 14, 6, RgbaColor::rgba(0x06, 0x05, 0x10, da(170)));
                                            }
                                            scene.rounded_rect(dd, 10, RgbaColor::rgba(0x21, 0x1B, 0x3D, self.surface_alpha(246, dd_a)));
                                            scene.rounded_border(dd, 10, 1, RgbaColor::from_rgb(LiberatePalette::SECONDARY, da(225)));
                                            for (di, &cand_d) in dialects.iter().enumerate() {
                                                let ir = Self::settings_dialect_dropdown_item_rect_for(r, dialects.len(), di);
                                                if ir.bottom() > dd.bottom().saturating_sub(2) { continue; }
                                                let is_cur = cand_d == self.dialect();
                                                let is_hov = is_focused && ir.contains_point(self.cursor_x, self.cursor_y);
                                                if is_cur || is_hov {
                                                    scene.rounded_rect(
                                                        ir,
                                                        7,
                                                        RgbaColor::from_rgb(
                                                            if is_hov { LiberatePalette::ACCENT_VIOLET } else { LiberatePalette::PRIMARY },
                                                            self.surface_alpha(220, dd_a),
                                                        ),
                                                    );
                                                }
                                                if is_cur {
                                                    scene.rounded_rect(Rect::new(ir.x + 8, ir.y + 8, 8, 8), 4, RgbaColor::from_rgb(LiberatePalette::SECONDARY, dd_a));
                                                }
                                                scene.text_rgba(
                                                    ir.x + 24,
                                                    ir.y + 3,
                                                    1,
                                                    cand_d.display_name(),
                                                    RgbaColor::from_rgb(if is_cur { LiberatePalette::SECONDARY } else { LiberatePalette::PURE_WHITE }, dd_a),
                                                );
                                            }
                                        }
                                        SettingsDropdown::InputMethods => {
                                            let full_dd = Self::settings_ime_dropdown_rect_for(r);
                                            let anim_h = (((full_dd.h as i32) * dp.clamp(220, 1000)) / 1000).max(28) as u32;
                                            let anim_y = full_dd.bottom().saturating_sub(anim_h);
                                            let dd = Rect::new(full_dd.x, anim_y, full_dd.w, anim_h);
                                            if self.vfx.ambient_shadows {
                                                scene.drop_shadow(dd, 10, 14, 6, RgbaColor::rgba(0x06, 0x05, 0x10, da(175)));
                                            }
                                            scene.rounded_rect(dd, 10, RgbaColor::rgba(0x21, 0x1B, 0x3D, self.surface_alpha(248, dd_a)));
                                            scene.rounded_border(dd, 10, 1, RgbaColor::from_rgb(LiberatePalette::SECONDARY, da(230)));
                                            for (mi, &cand_ime) in services_i18n::ALL_INPUT_METHODS.iter().enumerate() {
                                                let ir = Self::settings_ime_dropdown_item_rect_for(r, mi);
                                                if ir.y < dd.y + 2 || ir.bottom() > dd.bottom().saturating_sub(2) { continue; }
                                                let enabled = self.is_ime_enabled(cand_ime);
                                                let is_hov = is_focused && ir.contains_point(self.cursor_x, self.cursor_y);
                                                if is_hov || enabled {
                                                    scene.rounded_rect(
                                                        ir,
                                                        7,
                                                        RgbaColor::from_rgb(
                                                            if is_hov { LiberatePalette::ACCENT_VIOLET } else { LiberatePalette::PRIMARY },
                                                            self.surface_alpha(if is_hov { 215 } else { 130 }, dd_a),
                                                        ),
                                                    );
                                                }
                                                // 多選核取方塊 [✓] / [ ]
                                                let cbox = Rect::new(ir.x + 8, ir.y + 5, 14, 14);
                                                scene.rounded_rect(
                                                    cbox,
                                                    4,
                                                    RgbaColor::from_rgb(
                                                        if enabled { LiberatePalette::SECONDARY } else { LiberatePalette::PRIMARY },
                                                        dd_a,
                                                    ),
                                                );
                                                scene.rounded_border(
                                                    cbox,
                                                    4,
                                                    1,
                                                    RgbaColor::from_rgb(
                                                        if enabled { LiberatePalette::SECONDARY } else { LiberatePalette::SURFACE_MIST },
                                                        da(210),
                                                    ),
                                                );
                                                if enabled {
                                                    scene.rounded_rect(
                                                        Rect::new(cbox.x + 4, cbox.y + 4, 6, 6),
                                                        2,
                                                        RgbaColor::rgba(0x14, 0x10, 0x26, dd_a),
                                                    );
                                                }
                                                scene.text_rgba(
                                                    ir.x + 28,
                                                    ir.y + 3,
                                                    1,
                                                    cand_ime.display_name(),
                                                    RgbaColor::from_rgb(if enabled { LiberatePalette::PURE_WHITE } else { LiberatePalette::SURFACE_MIST }, dd_a),
                                                );
                                                let badge = cand_ime.menubar_badge();
                                                let bw = measure_text_width(badge, 1);
                                                scene.text_rgba(
                                                    ir.right().saturating_sub(bw + 10),
                                                    ir.y + 3,
                                                    1,
                                                    badge,
                                                    RgbaColor::from_rgb(
                                                        if enabled { LiberatePalette::SECONDARY } else { LiberatePalette::SURFACE_MIST },
                                                        da(210),
                                                    ),
                                                );
                                            }
                                        }
                                        SettingsDropdown::None => {}
                                    }
                                }
                            }
                            SettingsCategory::DateTime => {
                                let (_hdr, lbl_24h, lbl_12h, lbl_sec, lbl_tz, lbl_prev) =
                                    Self::settings_clock_labels(loc);

                                let prev_card = shift_rect(Rect::new(cx, r.y + 82, cw, 38));
                                scene.rounded_rect(
                                    prev_card,
                                    9,
                                    RgbaColor::rgba(0x28, 0x20, 0x4C, self.surface_alpha(200, pane_a)),
                                );
                                scene.rounded_border(
                                    prev_card,
                                    9,
                                    1,
                                    RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, pa(78)),
                                );
                                scene.text_rgba(
                                    prev_card.x + 12,
                                    prev_card.y + 10,
                                    1,
                                    lbl_prev,
                                    RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, pane_a),
                                );
                                let clk_s = self.clock_display_str();
                                let clk_w = measure_text_width(clk_s, 1);
                                scene.text_rgba(
                                    prev_card.right().saturating_sub(clk_w + 14),
                                    prev_card.y + 10,
                                    1,
                                    clk_s,
                                    RgbaColor::from_rgb(LiberatePalette::SECONDARY, pane_a),
                                );

                                let b24 = shift_rect(Self::settings_clock_24h_toggle_rect_for(r));
                                let bsec = shift_rect(Self::settings_clock_sec_toggle_rect_for(r));
                                for &(br, active, title) in &[
                                    (b24, self.clock_use_24h(), if self.clock_use_24h() { lbl_24h } else { lbl_12h }),
                                    (bsec, self.clock_show_seconds(), lbl_sec),
                                ] {
                                    if br.bottom() + 6 < r.bottom() {
                                        let hov = is_focused && br.contains_point(self.cursor_x, self.cursor_y);
                                        scene.rounded_rect(
                                            br,
                                            9,
                                            RgbaColor::from_rgb(
                                                if active { LiberatePalette::ACCENT_VIOLET } else { LiberatePalette::PRIMARY },
                                                self.surface_alpha(if hov { 225 } else { 195 }, pane_a),
                                            ),
                                        );
                                        scene.rounded_border(
                                            br,
                                            9,
                                            1,
                                            RgbaColor::from_rgb(
                                                if active || hov { LiberatePalette::SECONDARY } else { LiberatePalette::SURFACE_MIST },
                                                pa(if active { 230 } else { 105 }),
                                            ),
                                        );
                                        scene.text_rgba(br.x + 12, br.y + 8, 1, title, RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, pane_a));
                                        let badge = if active { "ON" } else { "OFF" };
                                        let bw = measure_text_width(badge, 1);
                                        scene.text_rgba(
                                            br.right().saturating_sub(bw + 12),
                                            br.y + 8,
                                            1,
                                            badge,
                                            RgbaColor::from_rgb(if active { LiberatePalette::SECONDARY } else { LiberatePalette::SURFACE_MIST }, pane_a),
                                        );
                                    }
                                }

                                scene.text_rgba(cx, shift_y(r.y + 176), 1, lbl_tz, RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, pane_a));
                                for (ti, &tz_min) in SETTINGS_TZ_OFFSETS.iter().enumerate() {
                                    let tr_r = shift_rect(Self::settings_tz_item_rect_for(r, ti));
                                    if tr_r.bottom() + 6 >= r.bottom() {
                                        break;
                                    }
                                    let is_cur = self.tz_offset_minutes() == tz_min;
                                    let hov = is_focused && tr_r.contains_point(self.cursor_x, self.cursor_y);
                                    scene.rounded_rect(
                                        tr_r,
                                        7,
                                        RgbaColor::from_rgb(
                                            if is_cur { LiberatePalette::ACCENT_VIOLET } else { LiberatePalette::PRIMARY },
                                            self.surface_alpha(if is_cur || hov { 205 } else { 135 }, pane_a),
                                        ),
                                    );
                                    if is_cur || hov {
                                        scene.rounded_border(
                                            tr_r,
                                            7,
                                            1,
                                            RgbaColor::from_rgb(LiberatePalette::SECONDARY, pa(if is_cur { 235 } else { 140 })),
                                        );
                                    }
                                    if is_cur {
                                        scene.rounded_rect(Rect::new(tr_r.x + 10, tr_r.y + 10, 8, 8), 4, RgbaColor::from_rgb(LiberatePalette::SECONDARY, pane_a));
                                    }
                                    scene.text_rgba(
                                        tr_r.x + 26,
                                        tr_r.y + 5,
                                        1,
                                        Self::settings_tz_label(loc, ti),
                                        RgbaColor::from_rgb(if is_cur { LiberatePalette::SECONDARY } else { LiberatePalette::PURE_WHITE }, pane_a),
                                    );
                                }
                            }
                            SettingsCategory::AppearanceVfx => {
                                let tier_key = perf_tier_key(self.perf_tier);
                                scene.text_rgba(
                                    cx,
                                    shift_y(r.y + 84),
                                    1,
                                    tr(loc, tier_key),
                                    RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, pane_a),
                                );
                                let vfx_items: [(TextKey, bool); 4] = [
                                    (TextKey::VfxAnimations, self.vfx.animations),
                                    (TextKey::VfxTranslucency, self.vfx.translucency),
                                    (TextKey::VfxHoverJelly, self.vfx.hover_jelly),
                                    (TextKey::VfxAmbientShadows, self.vfx.ambient_shadows),
                                ];
                                for (vi, &(vk, enabled)) in vfx_items.iter().enumerate() {
                                    let tr_btn = shift_rect(Self::settings_vfx_toggle_rect_for(r, vi));
                                    if tr_btn.bottom() + 6 >= r.bottom() {
                                        continue;
                                    }
                                    let vjp = JellyBtnId::settings_vfx_toggle(vi)
                                        .map(|id| s_jp(id))
                                        .unwrap_or(JellyParams::IDENTITY);
                                    let vhov = vjp.scale_permille > 1004;
                                    scene.jelly_rounded_rect(
                                        tr_btn,
                                        9,
                                        RgbaColor::from_rgb(
                                            if enabled { LiberatePalette::ACCENT_VIOLET } else { LiberatePalette::PRIMARY },
                                            self.surface_alpha(if vhov { 228 } else { 196 }, pane_a),
                                        ),
                                        vjp,
                                    );
                                    scene.jelly_rounded_border(
                                        tr_btn,
                                        9,
                                        1,
                                        RgbaColor::from_rgb(
                                            if enabled || vhov { LiberatePalette::SECONDARY } else { LiberatePalette::SURFACE_MIST },
                                            pa(if enabled { 225 } else { 105 }),
                                        ),
                                        vjp,
                                    );
                                    let (vox, voy) = vjp.content_offset();
                                    scene.text_rgba(
                                        ((tr_btn.x + 12) as i32 + vox).max(0) as u32,
                                        ((tr_btn.y + 8) as i32 + voy).max(0) as u32,
                                        1,
                                        tr(loc, vk),
                                        RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, pane_a),
                                    );
                                    let st_lbl = if enabled { "ON" } else { "OFF" };
                                    let sw = measure_text_width(st_lbl, 1);
                                    scene.text_rgba(
                                        (tr_btn.right().saturating_sub(sw + 12) as i32 + vox).max(0) as u32,
                                        ((tr_btn.y + 8) as i32 + voy).max(0) as u32,
                                        1,
                                        st_lbl,
                                        RgbaColor::from_rgb(if enabled { LiberatePalette::SECONDARY } else { LiberatePalette::SURFACE_MIST }, pane_a),
                                    );
                                }
                            }
                            SettingsCategory::SystemStorage => {
                                let (lbl_os, lbl_arch, lbl_fw, lbl_iommu) = Self::settings_sysinfo_labels(loc);
                                let arch_desc = Self::settings_arch_description(loc, self.telemetry.arch_name);
                                let info_rows: [(&str, &str); 4] = [
                                    (lbl_os, "Liberate 0.1 (LB Kernel)"),
                                    (lbl_arch, arch_desc),
                                    (lbl_fw, self.telemetry.firmware_name),
                                    (lbl_iommu, self.telemetry.iommu_mode_name),
                                ];
                                let mut cur_y = r.y + 88;
                                for &(k, v) in &info_rows {
                                    let kw = measure_text_width(k, 1);
                                    let vw = measure_text_width(v, 1);
                                    let two_line = kw + vw + 40 > cw;
                                    let card_h: u32 = if two_line { 48 } else { 30 };
                                    let ry = shift_y(cur_y);
                                    if ry + card_h >= r.bottom().saturating_sub(4) {
                                        break;
                                    }
                                    let card = Rect::new(cx, ry, cw, card_h);
                                    scene.rounded_rect(
                                        card,
                                        8,
                                        RgbaColor::rgba(0x26, 0x1F, 0x47, self.surface_alpha(186, pane_a)),
                                    );
                                    scene.rounded_border(
                                        card,
                                        8,
                                        1,
                                        RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, pa(38)),
                                    );
                                    if two_line {
                                        scene.text_rgba(
                                            card.x + 12,
                                            card.y + 5,
                                            1,
                                            k,
                                            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, pane_a),
                                        );
                                        scene.text_rgba(
                                            card.x + 12,
                                            card.y + 24,
                                            1,
                                            v,
                                            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, pane_a),
                                        );
                                    } else {
                                        scene.text_rgba(
                                            card.x + 12,
                                            card.y + 6,
                                            1,
                                            k,
                                            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, pane_a),
                                        );
                                        scene.text_rgba(
                                            card.right().saturating_sub(vw + 12),
                                            card.y + 6,
                                            1,
                                            v,
                                            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, pane_a),
                                        );
                                    }
                                    cur_y = cur_y.saturating_add(card_h + 8);
                                }
                            }
                        }
                    }
                    SystemAppId::Files => {
                        let _ = (bx, by, btn_w);
                        let mut views = [ExplorerEntryView {
                            name: "",
                            kind: ExplorerItemKind::Document,
                            size_bytes: 0,
                        }; MAX_TERM_VFS_ENTRIES];
                        let cnt = self.build_files_entry_views(&mut views);
                        let model = ExplorerModel {
                            locale: loc,
                            cwd: self.vfs_cwd_str(),
                            entries: &views[..cnt],
                            selected_idx: self.vfs_selected_idx,
                            preview_text: self.vfs_preview_str(),
                            view_mode: self.files_view_mode,
                        };
                        render_explorer(
                            scene,
                            r,
                            &model,
                            &self.files_motion,
                            GlassTheme::new(self.vfx, body_a),
                        );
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
        let (sorted_ext, ext_n) = self.start_sorted_standalone_ext_indices();
        let has_standalone = ext_n > 0;
        let card_cols: u32 = if has_standalone { 3 } else { 2 };
        let col_w = ((w.saturating_sub(pad_x * 2 + gap * 2)) / 3).clamp(220, 320);
        let card_h = (grid_h * 3 / 4).clamp(160, 250);
        let slide_offset = lerp_i32_q16(40, 0, self.enter_progress_q16).max(0) as u32;

        for cidx in 0..card_cols {
            let is_standalone_col = has_standalone && cidx == 0;
            let folder_idx: usize = if has_standalone {
                (cidx.saturating_sub(1)) as usize
            } else {
                cidx as usize
            };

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
            let tint = if is_standalone_col {
                LiberatePalette::ACCENT_VIOLET
            } else if folder_idx == 0 {
                LiberatePalette::PRIMARY
            } else {
                LiberatePalette::STATUS_FOREST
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

            let hdr_label = self.start_win81_group_header(is_standalone_col, folder_idx);
            let hdr_tx = if is_standalone_col {
                cx + 16
            } else {
                scene.icon(
                    cx + 15,
                    grid_top + 13,
                    14,
                    UiIconKind::FolderGlyph,
                    RgbaColor::from_rgb(LiberatePalette::SECONDARY, scale_a(235)),
                );
                cx + 35
            };
            scene.text_rgba(
                hdr_tx,
                grid_top + 12,
                1,
                hdr_label,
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

            if is_standalone_col {
                for (ri, &ext_slot) in sorted_ext[..ext_n.min(4)].iter().enumerate() {
                    let ext = &self.external_apps[ext_slot];
                    let iy = grid_top + 48 + (ri as u32) * 38;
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
            } else {
                let (sorted_apps, app_n) = self.start_sorted_folder_apps(folder_idx);
                for (ri, &app) in sorted_apps[..app_n].iter().enumerate() {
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

        // 左鍵點擊頂部輸入法膠囊 -> 展開 macOS 風格輸入法下拉選單（只顯示已啟用項目）
        shell.handle_input(
            InputEventMsg::PointerButton { button: 0, pressed: true, x: px, y: py },
            &mut dirty,
        );
        assert!(shell.is_ime_menu_open());
        // 點選下拉選單第 2 項（倉頡）-> 僅切換輸入法，絕不更改系統介面語言
        let item1 = shell.ime_menu_item_rect(1);
        shell.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (item1.x + 20) as i32,
                y: (item1.y + 10) as i32,
            },
            &mut dirty,
        );
        assert!(!shell.is_ime_menu_open());
        assert_eq!(shell.input_method(), InputMethodId::Cangjie);
        assert_eq!(shell.locale(), LocaleId::ZhHk);
        assert_eq!(shell.active_menubar_title(), "桌面");
    }

    #[test]
    fn verify_settings_language_and_dialect_selectors_cantonese_jeju_kansai() {
        let surf = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut sh = LiberateDesktopShell::new(
            surf,
            InputModalityMask::POINTER | InputModalityMask::HW_KEYBOARD,
        );
        let mut dirty = DirtyRegionSet::new(surf.width, surf.height);

        // 雙擊桌面「系統設定」圖示開啟設定視窗
        let ic2 = sh.desktop_icon_rect(2);
        for pressed in [true, false, true, false] {
            sh.handle_input(
                InputEventMsg::PointerButton {
                    button: 0,
                    pressed,
                    x: (ic2.x + 20) as i32,
                    y: (ic2.y + 20) as i32,
                },
                &mut dirty,
            );
        }
        let win = *sh.focused_window().unwrap();
        assert_eq!(win.app, SystemAppId::Settings);

        let lang_btn = LiberateDesktopShell::settings_language_button_rect(&win);
        let dial_btn = LiberateDesktopShell::settings_dialect_button_rect(&win);
        let ime_btn = LiberateDesktopShell::settings_ime_button_rect(&win);

        // 預設繁體中文 + 廣東話 (香港)
        assert_eq!(sh.locale(), LocaleId::ZhHk);
        assert_eq!(sh.dialect(), DialectId::YueHk);

        // 點擊語言下拉按鈕 -> 展開 5 語選單 -> 直接點選韓文 (ALL_LOCALES index = 3: KoKr)
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (lang_btn.x + 20) as i32,
                y: (lang_btn.y + 12) as i32,
            },
            &mut dirty,
        );
        assert!(sh.is_settings_lang_dropdown_open());
        let ko_item = LiberateDesktopShell::settings_language_dropdown_item_rect(&win, 3);
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (ko_item.x + 20) as i32,
                y: (ko_item.y + 10) as i32,
            },
            &mut dirty,
        );
        assert!(!sh.is_settings_lang_dropdown_open());
        assert_eq!(sh.locale(), LocaleId::KoKr);

        // 展開方言選單 -> 直接點選濟州語 (KO_DIALECTS index = 1)
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (dial_btn.x + 20) as i32,
                y: (dial_btn.y + 12) as i32,
            },
            &mut dirty,
        );
        assert!(sh.is_settings_dialect_dropdown_open());
        let jje_item = sh.settings_dialect_dropdown_item_rect(&win, 1);
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (jje_item.x + 20) as i32,
                y: (jje_item.y + 10) as i32,
            },
            &mut dirty,
        );
        assert_eq!(sh.dialect(), DialectId::JjeKr);

        // 再展開語言下拉選單直接選日本語 (index = 4)，並從方言選單直接點選關西腔 (JA_DIALECTS index = 1)
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (lang_btn.x + 20) as i32,
                y: (lang_btn.y + 12) as i32,
            },
            &mut dirty,
        );
        let ja_item = LiberateDesktopShell::settings_language_dropdown_item_rect(&win, 4);
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (ja_item.x + 20) as i32,
                y: (ja_item.y + 10) as i32,
            },
            &mut dirty,
        );
        assert_eq!(sh.locale(), LocaleId::JaJp);
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (dial_btn.x + 20) as i32,
                y: (dial_btn.y + 12) as i32,
            },
            &mut dirty,
        );
        let kansai_item = sh.settings_dialect_dropdown_item_rect(&win, 1);
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (kansai_item.x + 20) as i32,
                y: (kansai_item.y + 10) as i32,
            },
            &mut dirty,
        );
        assert_eq!(sh.dialect(), DialectId::JaKansai);

        // 展開多選輸入法清單 -> 勾選啟用日文羅馬字輸入法 (index = 5)
        assert!(!sh.is_ime_enabled(InputMethodId::JapaneseKana));
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (ime_btn.x + 20) as i32,
                y: (ime_btn.y + 12) as i32,
            },
            &mut dirty,
        );
        assert!(sh.is_settings_ime_dropdown_open());
        let jp_ime_item = LiberateDesktopShell::settings_ime_dropdown_item_rect(&win, 5);
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (jp_ime_item.x + 20) as i32,
                y: (jp_ime_item.y + 10) as i32,
            },
            &mut dirty,
        );
        assert!(sh.is_ime_enabled(InputMethodId::JapaneseKana));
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
        let vfx_nav = LiberateDesktopShell::settings_nav_item_rect(&win, 2);
        shell.handle_input(
            InputEventMsg::PointerButton { button: 0, pressed: true, x: (vfx_nav.x + 20) as i32, y: (vfx_nav.y + 12) as i32 },
            &mut dirty,
        );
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


    #[test]
    fn verify_step15a3_desktop_icon_free_drag_double_click_and_win81_start_groups() {
        let surf = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut sh = LiberateDesktopShell::new(
            surf,
            InputModalityMask::POINTER | InputModalityMask::HW_KEYBOARD,
        );
        let mut dirty = DirtyRegionSet::new(surf.width, surf.height);

        // 1. 單擊桌面圖示 0（檔案管理）：僅選取高亮，絕不誤開視窗
        let ic0 = sh.desktop_icon_rect(0);
        let cx0 = (ic0.x + 20) as i32;
        let cy0 = (ic0.y + 20) as i32;
        sh.handle_input(
            InputEventMsg::PointerButton { button: 0, pressed: true, x: cx0, y: cy0 },
            &mut dirty,
        );
        sh.handle_input(
            InputEventMsg::PointerButton { button: 0, pressed: false, x: cx0, y: cy0 },
            &mut dirty,
        );
        assert_eq!(sh.selected_desktop_icon(), Some(SystemAppId::Files));
        assert_eq!(sh.visible_window_count(), 0);

        // 超過 500ms 後再單擊一次：視為新單擊而非雙擊，仍不開啟視窗
        sh.step_animations(650, 150, 150, &mut dirty);
        sh.handle_input(
            InputEventMsg::PointerButton { button: 0, pressed: true, x: cx0, y: cy0 },
            &mut dirty,
        );
        sh.handle_input(
            InputEventMsg::PointerButton { button: 0, pressed: false, x: cx0, y: cy0 },
            &mut dirty,
        );
        assert_eq!(sh.visible_window_count(), 0);

        // 推進時間超過雙擊視窗，確保接下來按下圖示 0 進入拖曳而非觸發前次點擊之雙擊
        sh.step_animations(650, 150, 150, &mut dirty);

        // 2. 自由拖曳圖示 0 至第 2 欄第 1 列 (col=2, row=1)，驗證格網吸附；再將圖示 1 拖到同格驗證自動互換
        let target_slot_r = sh.desktop_slot_rect(2, 1);
        let tx = (target_slot_r.x + 20) as i32;
        let ty = (target_slot_r.y + 20) as i32;
        sh.handle_input(
            InputEventMsg::PointerButton { button: 0, pressed: true, x: cx0, y: cy0 },
            &mut dirty,
        );
        sh.handle_input(
            InputEventMsg::PointerMove { x: tx, y: ty },
            &mut dirty,
        );
        sh.handle_input(
            InputEventMsg::PointerButton { button: 0, pressed: false, x: tx, y: ty },
            &mut dirty,
        );
        assert_eq!(sh.desktop_icon_grid_pos(0), (2, 1));
        assert_eq!(sh.visible_window_count(), 0);

        // 將圖示 1 原位 (0, 1) 拖到 (2, 1) -> 圖示 1 佔據 (2, 1)，圖示 0 自動互換回 (0, 1) 零重疊
        let ic1 = sh.desktop_icon_rect(1);
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (ic1.x + 20) as i32,
                y: (ic1.y + 20) as i32,
            },
            &mut dirty,
        );
        sh.handle_input(
            InputEventMsg::PointerMove { x: tx, y: ty },
            &mut dirty,
        );
        sh.handle_input(
            InputEventMsg::PointerButton { button: 0, pressed: false, x: tx, y: ty },
            &mut dirty,
        );
        assert_eq!(sh.desktop_icon_grid_pos(1), (2, 1));
        assert_eq!(sh.desktop_icon_grid_pos(0), (0, 1));

        // 3. 在 500ms 內雙擊新位置上之圖示 1（終端機）-> 立即啟動視窗
        let ic1_new = sh.desktop_icon_rect(1);
        let dcx = (ic1_new.x + 20) as i32;
        let dcy = (ic1_new.y + 20) as i32;
        sh.handle_input(
            InputEventMsg::PointerButton { button: 0, pressed: true, x: dcx, y: dcy },
            &mut dirty,
        );
        sh.handle_input(
            InputEventMsg::PointerButton { button: 0, pressed: false, x: dcx, y: dcy },
            &mut dirty,
        );
        sh.step_animations(120, 150, 150, &mut dirty);
        sh.handle_input(
            InputEventMsg::PointerButton { button: 0, pressed: true, x: dcx, y: dcy },
            &mut dirty,
        );
        sh.handle_input(
            InputEventMsg::PointerButton { button: 0, pressed: false, x: dcx, y: dcy },
            &mut dirty,
        );
        assert_eq!(sh.visible_window_count(), 1);
        assert_eq!(sh.focused_window().unwrap().app, SystemAppId::Terminal);

        // 4. 驗證 Windows 8.1 Start Menu 筆劃與字母排序：
        // 繁中：「系統設定」(系=6劃) -> 「終端機」(終=11劃) -> 「檔案管理」(檔=17劃)
        sh.set_locale(LocaleId::ZhHk, &mut dirty);
        let (zh_folder0, zh_n) = sh.start_sorted_folder_apps(0);
        assert_eq!(zh_n, 3);
        assert_eq!(
            &zh_folder0[..3],
            &[SystemAppId::Settings, SystemAppId::Terminal, SystemAppId::Files]
        );

        // 英文："Files" -> "Settings" -> "Terminal" (A-Z 字母序)
        sh.set_locale(LocaleId::EnUs, &mut dirty);
        let (en_folder0, _) = sh.start_sorted_folder_apps(0);
        assert_eq!(
            &en_folder0[..3],
            &[SystemAppId::Files, SystemAppId::Settings, SystemAppId::Terminal]
        );
    }


    #[test]
    fn verify_step15a4_dual_pane_settings_lang_dropdown_clock_tz_and_vfx() {
        let surf = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut sh = LiberateDesktopShell::new(
            surf,
            InputModalityMask::POINTER | InputModalityMask::HW_KEYBOARD,
        );
        let mut dirty = DirtyRegionSet::new(surf.width, surf.height);

        // 設定 UTC 參考時間：2026-12-14 06:05:09 UTC -> UTC+8 為 14:05:09 (下午2:05)
        let utc_ref: u64 = 1_797_228_309;
        let _ = sh.update_wall_clock(utc_ref, &mut dirty);
        assert!(!sh.clock_use_24h());
        assert!(!sh.clock_show_seconds());
        assert_eq!(sh.tz_offset_minutes(), 480);

        sh.launch_or_focus_app(SystemAppId::Settings, &mut dirty);
        let win = *sh.focused_window().unwrap();
        assert_eq!(sh.settings_category(), SettingsCategory::LanguageRegion);

        // 1. 下拉選單直接切換至 English (ALL_LOCALES[2])
        let lbtn = LiberateDesktopShell::settings_language_button_rect(&win);
        sh.handle_input(
            InputEventMsg::PointerButton { button: 0, pressed: true, x: (lbtn.x + 20) as i32, y: (lbtn.y + 12) as i32 },
            &mut dirty,
        );
        assert!(sh.is_settings_lang_dropdown_open());
        let en_item = LiberateDesktopShell::settings_language_dropdown_item_rect(&win, 2);
        sh.handle_input(
            InputEventMsg::PointerButton { button: 0, pressed: true, x: (en_item.x + 20) as i32, y: (en_item.y + 10) as i32 },
            &mut dirty,
        );
        assert_eq!(sh.locale(), LocaleId::EnUs);
        assert!(!sh.is_settings_lang_dropdown_open());

        // 2. 點擊左側「日期與時間」(idx = 1)
        let dt_nav = LiberateDesktopShell::settings_nav_item_rect(&win, 1);
        sh.handle_input(
            InputEventMsg::PointerButton { button: 0, pressed: true, x: (dt_nav.x + 20) as i32, y: (dt_nav.y + 12) as i32 },
            &mut dirty,
        );
        assert_eq!(sh.settings_category(), SettingsCategory::DateTime);

        // 切換 24 小時制 + 顯示秒數
        let b24 = LiberateDesktopShell::settings_clock_24h_toggle_rect(&win);
        let bsec = LiberateDesktopShell::settings_clock_sec_toggle_rect(&win);
        sh.handle_input(
            InputEventMsg::PointerButton { button: 0, pressed: true, x: (b24.x + 16) as i32, y: (b24.y + 14) as i32 },
            &mut dirty,
        );
        sh.handle_input(
            InputEventMsg::PointerButton { button: 0, pressed: true, x: (bsec.x + 16) as i32, y: (bsec.y + 14) as i32 },
            &mut dirty,
        );
        assert!(sh.clock_use_24h());
        assert!(sh.clock_show_seconds());
        assert!(sh.clock_display_str().contains("14:05:09"));

        // 切換時區至 UTC+9 東京/首爾 (idx = 1) -> 15:05:09
        let tz_jp = LiberateDesktopShell::settings_tz_item_rect(&win, 1);
        sh.handle_input(
            InputEventMsg::PointerButton { button: 0, pressed: true, x: (tz_jp.x + 20) as i32, y: (tz_jp.y + 10) as i32 },
            &mut dirty,
        );
        assert_eq!(sh.tz_offset_minutes(), 540);
        assert!(sh.clock_display_str().contains("15:05:09"));

        // 3. 驗證 4 個分頁完整場景構建零崩潰
        for ci in 0..4 {
            let nr = LiberateDesktopShell::settings_nav_item_rect(&win, ci);
            sh.handle_input(
                InputEventMsg::PointerButton { button: 0, pressed: true, x: (nr.x + 20) as i32, y: (nr.y + 12) as i32 },
                &mut dirty,
            );
            let mut scene = SceneBuilder::new(LiberatePalette::PRIMARY);
            sh.build_scene(&mut scene);
            assert!(scene.command_count() > 20);
        }
    }


    #[test]
    fn verify_step15a4b_settings_nonlinear_anim_enabled_ime_and_macos_menubar_menu() {
        let surf = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut sh = LiberateDesktopShell::new(
            surf,
            InputModalityMask::POINTER | InputModalityMask::HW_KEYBOARD,
        );
        let mut dirty = DirtyRegionSet::new(surf.width, surf.height);

        // 預設只啟用 3 項清爽輸入法（速成 / 倉頡 / ABC）
        let (init_list, init_n) = sh.enabled_input_methods();
        assert_eq!(init_n, 3);
        assert_eq!(&init_list[..3], &[InputMethodId::Quick, InputMethodId::Cangjie, InputMethodId::Abc]);

        // 1. 頂部 macOS 風格輸入法選單：點開 -> 觸發非線性展開動畫 -> 點「輸入法設定…」直達設定頁並自動展開多選清單
        let pill = sh.menubar_input_method_pill_rect();
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (pill.x + pill.w / 2) as i32,
                y: (pill.y + pill.h / 2) as i32,
            },
            &mut dirty,
        );
        assert!(sh.is_ime_menu_open());
        assert!(sh.has_active_animations());
        for _ in 0..30 {
            sh.step_animations(16, 150, 150, &mut dirty);
        }
        let set_shortcut = sh.ime_menu_settings_item_rect();
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (set_shortcut.x + 20) as i32,
                y: (set_shortcut.y + 10) as i32,
            },
            &mut dirty,
        );
        assert!(!sh.is_ime_menu_open());
        assert_eq!(sh.focused_window().unwrap().app, SystemAppId::Settings);
        assert_eq!(sh.settings_category(), SettingsCategory::LanguageRegion);
        assert!(sh.is_settings_ime_dropdown_open());

        // 2. 在多選清單內啟用粵拼 (idx=2)，再取消倉頡 (idx=1) 與速成 (idx=0) -> 當前輸入法自動切換至剩餘已啟用項目，且最後一項受防呆保護不可取消
        let win = *sh.focused_window().unwrap();
        let click_ime = |sh: &mut LiberateDesktopShell, dirty: &mut DirtyRegionSet, idx: usize| {
            let ir = LiberateDesktopShell::settings_ime_dropdown_item_rect(&win, idx);
            sh.handle_input(
                InputEventMsg::PointerButton {
                    button: 0,
                    pressed: true,
                    x: (ir.x + 20) as i32,
                    y: (ir.y + 10) as i32,
                },
                dirty,
            );
        };
        click_ime(&mut sh, &mut dirty, 2); // 啟用粵拼
        assert!(sh.is_ime_enabled(InputMethodId::Jyutping));
        click_ime(&mut sh, &mut dirty, 0); // 取消當前使用中之速成 -> 自動改用倉頡
        assert!(!sh.is_ime_enabled(InputMethodId::Quick));
        assert_eq!(sh.input_method(), InputMethodId::Cangjie);
        click_ime(&mut sh, &mut dirty, 1); // 取消倉頡 -> 自動改用粵拼
        click_ime(&mut sh, &mut dirty, 3); // 取消 ABC -> 只剩粵拼
        assert_eq!(sh.enabled_input_methods().1, 1);
        click_ime(&mut sh, &mut dirty, 2); // 嘗試取消最後一項 -> 防呆攔截，仍保留粵拼
        assert_eq!(sh.enabled_input_methods().1, 1);
        assert!(sh.is_ime_enabled(InputMethodId::Jyutping));

        // 3. 驗證「系統設定」左側分類切換觸發非線性阻尼彈簧與右側進場過渡動畫並順利收斂
        for _ in 0..40 {
            sh.step_animations(16, 150, 150, &mut dirty);
        }
        let nav2 = LiberateDesktopShell::settings_nav_item_rect(&win, 2);
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (nav2.x + 20) as i32,
                y: (nav2.y + 12) as i32,
            },
            &mut dirty,
        );
        assert_eq!(sh.settings_category(), SettingsCategory::AppearanceVfx);
        assert!(sh.has_active_animations());
        // 中途渲染零崩潰
        sh.step_animations(32, 150, 150, &mut dirty);
        let mut scene = SceneBuilder::new(LiberatePalette::PRIMARY);
        sh.build_scene(&mut scene);
        assert!(scene.command_count() > 25);
        for _ in 0..60 {
            sh.step_animations(16, 150, 150, &mut dirty);
        }
        assert!(!sh.has_active_animations());
    }


    #[test]
    fn verify_zorin_files_window_top_level_click_routing_and_motion() {
        let surface = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let modalities = InputModalityMask::POINTER.union(InputModalityMask::HW_KEYBOARD);
        let mut shell = LiberateDesktopShell::new(surface, modalities);
        let mut dirty = DirtyRegionSet::new(1024, 768);

        let wid = shell.launch_or_focus_app(SystemAppId::Files, &mut dirty);
        assert!(wid > 0);
        let win_r = shell.open_files_window_rect().expect("Files window open");

        let (sidebar_rect, list_btn_rect, new_doc_btn_rect) = {
            let mut views = [ExplorerEntryView {
                name: "",
                kind: ExplorerItemKind::Document,
                size_bytes: 0,
            }; MAX_TERM_VFS_ENTRIES];
            let cnt = shell.build_files_entry_views(&mut views);
            let layout = build_explorer_layout(
                win_r,
                &ExplorerModel {
                    locale: shell.language_profile().written,
                    cwd: shell.vfs_cwd_str(),
                    entries: &views[..cnt],
                    selected_idx: shell.vfs_selected_index(),
                    preview_text: shell.vfs_preview_str(),
                    view_mode: shell.files_view_mode,
                },
                shell.files_motion.drawer_height_px(),
            );
            (
                layout.sidebar_rect,
                layout.list_btn_rect,
                layout.new_doc_btn_rect,
            )
        };

        // 1. 點擊左側「應用程式」(/apps) 位置：立即切換目錄並啟動彈簧選取膠囊與滑入動畫
        let apps_y = (sidebar_rect.y + 8 + 32 + 10) as i32;
        let apps_x = (sidebar_rect.x + 24) as i32;
        assert!(shell.handle_files_explorer_click(win_r, apps_x, apps_y, &mut dirty));
        assert_eq!(shell.vfs_cwd_str(), "/apps");
        assert!(shell.has_active_animations());

        // 2. 點擊頂部清單檢視圖示按鈕：切換為 List 模式並觸發分段滑塊彈簧
        let list_x = (list_btn_rect.x + 8) as i32;
        let list_y = (list_btn_rect.y + 8) as i32;
        assert!(shell.handle_files_explorer_click(win_r, list_x, list_y, &mut dirty));
        assert_eq!(shell.files_view_mode, ExplorerViewMode::List);

        // 3. 點擊新增文件圖示按鈕並驗證場景零指令字眼渲染
        let doc_x = (new_doc_btn_rect.x + 10) as i32;
        let doc_y = (new_doc_btn_rect.y + 10) as i32;
        let before_n = shell.vfs_entries_slice().len();
        assert!(shell.handle_files_explorer_click(win_r, doc_x, doc_y, &mut dirty));
        assert_eq!(shell.vfs_entries_slice().len(), before_n + 1);

        let mut scene = SceneBuilder::new(LiberatePalette::DEEP_CANVAS);
        shell.build_scene(&mut scene);
        assert!(scene.command_count() > 40);
    }

}
