// services/desktop-shell/src/lib.rs
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use abi::branding::{LiberatePalette, RgbColor, RgbaColor};
use abi::ipc_proto::{
    derive_shell_layout_policy, AppPersonalityOrigin, DisplaySurfaceInfo, GlobalMenuBarExport,
    InputEventMsg, InputModalityMask, NavAction, ShellLayoutPolicy, TrustedOverlayKind,
    TrustedOverlayMsg,
};
use services_compositor::{
    ease_out_quart_q16, lerp_i32_q16, measure_text_width, DirtyRegionSet, Rect, SceneBuilder,
    Spring1D, UiIconKind, Q16_ONE,
};

#[derive(Copy, Clone)]
struct AppEntrySpec {
    name: &'static str,
    badge_bg: RgbColor,
    icon: UiIconKind,
}

#[derive(Copy, Clone)]
struct AppGroupCardSpec {
    col: u8,
    slot_in_col: u8,
    title: &'static str,
    tint: RgbColor,
    alpha: u8,
    items: [AppEntrySpec; 3],
    item_count: u8,
}

const DUMMY_APP: AppEntrySpec = AppEntrySpec {
    name: "",
    badge_bg: LiberatePalette::PRIMARY,
    icon: UiIconKind::LiberateTiles,
};

const ALL_APPS_GROUPS: [AppGroupCardSpec; 8] = [
    AppGroupCardSpec {
        col: 0,
        slot_in_col: 0,
        title: "Discover & Stores",
        tint: LiberatePalette::PRIMARY,
        alpha: 172,
        items: [
            AppEntrySpec { name: "Liberate Store", badge_bg: LiberatePalette::ACCENT_VIOLET, icon: UiIconKind::StoreBag },
            AppEntrySpec { name: "Microsoft Store", badge_bg: LiberatePalette::STATUS_FOREST, icon: UiIconKind::StoreBag },
            AppEntrySpec { name: "Linux & Mac Repo", badge_bg: LiberatePalette::WARM_EARTH, icon: UiIconKind::GlobeBrowser },
        ],
        item_count: 3,
    },
    AppGroupCardSpec {
        col: 0,
        slot_in_col: 1,
        title: "A",
        tint: RgbColor::rgb(0x7C, 0x2D, 0x3E),
        alpha: 168,
        items: [
            AppEntrySpec { name: "App Sandbox", badge_bg: LiberatePalette::ALERT_CRIMSON, icon: UiIconKind::ShieldLock },
            AppEntrySpec { name: "Archive CoW VFS", badge_bg: LiberatePalette::WARM_EARTH, icon: UiIconKind::FolderGlyph },
            DUMMY_APP,
        ],
        item_count: 2,
    },
    AppGroupCardSpec {
        col: 1,
        slot_in_col: 0,
        title: "B - E",
        tint: LiberatePalette::WARM_EARTH,
        alpha: 164,
        items: [
            AppEntrySpec { name: "Bandicam Studio", badge_bg: LiberatePalette::ALERT_CRIMSON, icon: UiIconKind::CodeGlyph },
            AppEntrySpec { name: "Excel 2016 (Win32)", badge_bg: LiberatePalette::STATUS_FOREST, icon: UiIconKind::FolderGlyph },
            DUMMY_APP,
        ],
        item_count: 2,
    },
    AppGroupCardSpec {
        col: 1,
        slot_in_col: 1,
        title: "F - I",
        tint: LiberatePalette::STATUS_FOREST,
        alpha: 166,
        items: [
            AppEntrySpec { name: "Firefox (ELF64)", badge_bg: LiberatePalette::WARM_EARTH, icon: UiIconKind::GlobeBrowser },
            AppEntrySpec { name: "Files (Multi-Fork)", badge_bg: LiberatePalette::ACCENT_VIOLET, icon: UiIconKind::FolderGlyph },
            AppEntrySpec { name: "iTunes Media", badge_bg: LiberatePalette::ALERT_CRIMSON, icon: UiIconKind::VolumeWave },
        ],
        item_count: 3,
    },
    AppGroupCardSpec {
        col: 2,
        slot_in_col: 0,
        title: "M - P",
        tint: LiberatePalette::ACCENT_VIOLET,
        alpha: 168,
        items: [
            AppEntrySpec { name: "Minecraft", badge_bg: LiberatePalette::STATUS_FOREST, icon: UiIconKind::LiberateTiles },
            AppEntrySpec { name: "PowerPoint 2016", badge_bg: LiberatePalette::ALERT_CRIMSON, icon: UiIconKind::FolderGlyph },
            DUMMY_APP,
        ],
        item_count: 2,
    },
    AppGroupCardSpec {
        col: 2,
        slot_in_col: 1,
        title: "S - V",
        tint: RgbColor::rgb(0x52, 0x3D, 0x73),
        alpha: 176,
        items: [
            AppEntrySpec { name: "Synthesia Audio", badge_bg: LiberatePalette::WARM_EARTH, icon: UiIconKind::VolumeWave },
            AppEntrySpec { name: "Visual Studio", badge_bg: LiberatePalette::ACCENT_VIOLET, icon: UiIconKind::CodeGlyph },
            AppEntrySpec { name: "VM Hypervisor", badge_bg: LiberatePalette::PRIMARY, icon: UiIconKind::TerminalGlyph },
        ],
        item_count: 3,
    },
    AppGroupCardSpec {
        col: 3,
        slot_in_col: 0,
        title: "7-Stroke / System",
        tint: RgbColor::rgb(0x2E, 0x4A, 0x3E),
        alpha: 170,
        items: [
            AppEntrySpec { name: "System Settings", badge_bg: LiberatePalette::PRIMARY, icon: UiIconKind::ControlSliders },
            AppEntrySpec { name: "LB Terminal", badge_bg: LiberatePalette::DEEP_CANVAS, icon: UiIconKind::TerminalGlyph },
            AppEntrySpec { name: "Accessories", badge_bg: LiberatePalette::WARM_EARTH, icon: UiIconKind::PaletteSpark },
        ],
        item_count: 3,
    },
    AppGroupCardSpec {
        col: 3,
        slot_in_col: 1,
        title: "LB Security",
        tint: LiberatePalette::PRIMARY,
        alpha: 182,
        items: [
            AppEntrySpec { name: "MDM Guard", badge_bg: LiberatePalette::STATUS_FOREST, icon: UiIconKind::ShieldLock },
            AppEntrySpec { name: "IOMMU Gate", badge_bg: LiberatePalette::ACCENT_VIOLET, icon: UiIconKind::ShieldLock },
            DUMMY_APP,
        ],
        item_count: 2,
    },
];

pub struct LiberateDesktopShell {
    surface: DisplaySurfaceInfo,
    modalities: InputModalityMask,
    policy: ShellLayoutPolicy,
    all_apps_open: bool,
    widgets_tab_active: bool,
    focused_group: u8,
    cursor_x: i32,
    cursor_y: i32,
    hoisted_menu: GlobalMenuBarExport,
    trusted_overlay: TrustedOverlayMsg,
    enter_progress_q16: i32,
    menubar_offset_spring: Spring1D,
    scroll_x_spring: Spring1D,
    card_gap_spring: Spring1D,
}

impl LiberateDesktopShell {
    pub fn new(surface: DisplaySurfaceInfo, modalities: InputModalityMask) -> Self {
        let policy = derive_shell_layout_policy(&surface, modalities);
        let init_gap = if policy == ShellLayoutPolicy::FreeformDesktop {
            12
        } else {
            18
        };
        let default_hoisted = GlobalMenuBarExport::new(
            101,
            AppPersonalityOrigin::WindowsPe32Plus,
            "Visual Studio",
            &[
                ("File", 1),
                ("Edit", 2),
                ("View", 3),
                ("Build", 4),
                ("Debug", 5),
                ("Help", 6),
            ],
        );

        Self {
            surface,
            modalities,
            policy,
            // 預設開機進入正常桌面模式（All Apps 關閉，頂部 macOS 風格選單列顯示）
            all_apps_open: false,
            widgets_tab_active: false,
            focused_group: 5,
            cursor_x: (surface.width as i32 * 58) / 100,
            cursor_y: (surface.height as i32 * 56) / 100,
            hoisted_menu: default_hoisted,
            trusted_overlay: TrustedOverlayMsg::none(),
            enter_progress_q16: Q16_ONE,
            menubar_offset_spring: Spring1D::new_snappy_ui(0),
            scroll_x_spring: Spring1D::new_snappy_ui(0),
            card_gap_spring: Spring1D::new_snappy_ui(init_gap),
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

    /// 猶如 macOS Launchpad：打開 All Apps 應用程式頁並收起選單列後回傳 false；返回桌面時回傳 true
    pub fn is_top_menubar_visible(&self) -> bool {
        let bar_h = self.menubar_height() as i32;
        if self.all_apps_open && self.menubar_offset_spring.is_settled() {
            return false;
        }
        self.menubar_offset_spring.position_px() > -bar_h
    }

    pub const fn focused_group(&self) -> u8 {
        self.focused_group
    }

    pub const fn card_gap_px(&self) -> i32 {
        self.card_gap_spring.position_px()
    }

    pub const fn cursor_pos(&self) -> (i32, i32) {
        (self.cursor_x, self.cursor_y)
    }

    pub const fn hoisted_menu(&self) -> &GlobalMenuBarExport {
        &self.hoisted_menu
    }

    pub const fn trusted_overlay(&self) -> &TrustedOverlayMsg {
        &self.trusted_overlay
    }

    fn menubar_height(&self) -> u32 {
        if self.surface.height >= 400 { 28 } else { 14 }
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
        let h = if self.surface.height >= 400 { 42 } else { 16 };
        let th = h.min(uh);
        Rect::new(ux, uy + uh - th, uw, th)
    }

    /// 畫面左下角 Taskbar 啟動按鈕（對應 Windows Start 鍵位置，點擊切換全螢幕 All Apps 總覽）
    pub fn start_button_rect(&self) -> Rect {
        let bar = self.bottom_taskbar_rect();
        if bar.h < 20 {
            return Rect::new(bar.x + 2, bar.y + 2, 16, bar.h.saturating_sub(4));
        }
        Rect::new(bar.x + 8, bar.y + 5, 36, bar.h - 10)
    }

    fn all_apps_back_home_rects(&self) -> (Rect, Rect) {
        let (ux, _, uw, _) = self.surface.usable_rect();
        let bot = self.bottom_taskbar_rect();
        let pad_x = (uw / 26).max(20);
        let btn_y = bot.y.saturating_sub(36);
        let back_r = Rect::new(ux + pad_x + 38, btn_y, 30, 24);
        let home_r = Rect::new(ux + pad_x + 76, btn_y, 30, 24);
        (back_r, home_r)
    }

    /// 切換「正常桌面」與「All Apps 應用程式總覽」，並同步驅動頂部選單列隱藏／滑出彈簧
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

    pub fn trigger_overview_entrance(&mut self, dirty: &mut DirtyRegionSet) {
        self.all_apps_open = false;
        self.set_all_apps_open(true, dirty);
    }

    pub fn hoist_window_menu(
        &mut self,
        menu: GlobalMenuBarExport,
        dirty: &mut DirtyRegionSet,
    ) {
        self.hoisted_menu = menu;
        if self.is_top_menubar_visible() {
            dirty.mark_dirty(self.top_menubar_rect());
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
                ShellLayoutPolicy::FreeformDesktop => 12,
                ShellLayoutPolicy::TiledSplit | ShellLayoutPolicy::FullscreenStack => 18,
                ShellLayoutPolicy::KioskAutomotiveHmi => 22,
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
                let old_rect = Rect::new(
                    self.cursor_x.max(0) as u32,
                    self.cursor_y.max(0) as u32,
                    20,
                    20,
                );
                self.cursor_x = x.clamp(0, self.surface.width.saturating_sub(1) as i32);
                self.cursor_y = y.clamp(0, self.surface.height.saturating_sub(1) as i32);
                let new_rect = Rect::new(self.cursor_x as u32, self.cursor_y as u32, 20, 20);
                dirty.mark_dirty(old_rect);
                dirty.mark_dirty(new_rect);
                true
            }
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x,
                y,
            } => {
                self.cursor_x = x.clamp(0, self.surface.width.saturating_sub(1) as i32);
                self.cursor_y = y.clamp(0, self.surface.height.saturating_sub(1) as i32);

                // 點擊畫面左下角 Taskbar 啟動按鈕 -> 打開或關閉全螢幕應用程式頁（並自動隱藏／恢復頂部選單列）
                if self.start_button_rect().contains_point(x, y) {
                    self.set_all_apps_open(!self.all_apps_open, dirty);
                    return true;
                }

                if self.all_apps_open {
                    let (back_r, home_r) = self.all_apps_back_home_rects();
                    if back_r.contains_point(x, y) || home_r.contains_point(x, y) {
                        self.set_all_apps_open(false, dirty);
                        return true;
                    }
                }
                dirty.mark_dirty(Rect::new(self.cursor_x as u32, self.cursor_y as u32, 20, 20));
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
                    NavAction::Right if self.all_apps_open => {
                        self.focused_group = (self.focused_group + 2) % 8;
                        let col = (self.focused_group / 2) as i32;
                        self.scroll_x_spring.set_target(col * 12);
                        dirty.mark_full();
                    }
                    NavAction::Left if self.all_apps_open => {
                        self.focused_group = (self.focused_group + 6) % 8;
                        let col = (self.focused_group / 2) as i32;
                        self.scroll_x_spring.set_target(col * 12);
                        dirty.mark_full();
                    }
                    NavAction::Down | NavAction::Up if self.all_apps_open => {
                        self.focused_group ^= 1;
                        dirty.mark_full();
                    }
                    _ => {}
                }
                true
            }
            _ => true,
        }
    }

    pub fn step_animations(
        &mut self,
        dt_ms: u32,
        enter_duration_ms: u32,
        elapsed_ms: u32,
        dirty: &mut DirtyRegionSet,
    ) -> bool {
        let mut animating = false;
        if self.all_apps_open && self.enter_progress_q16 < Q16_ONE {
            let dur = enter_duration_ms.max(1);
            let raw_t = (((elapsed_ms.min(dur) as u64) * (Q16_ONE as u64)) / (dur as u64)) as i32;
            self.enter_progress_q16 = ease_out_quart_q16(raw_t);
            animating = self.enter_progress_q16 < Q16_ONE;
        }
        if !self.menubar_offset_spring.is_settled() {
            self.menubar_offset_spring.step_ms(dt_ms);
            animating = true;
        }
        if !self.scroll_x_spring.is_settled() {
            self.scroll_x_spring.step_ms(dt_ms);
            animating = true;
        }
        if !self.card_gap_spring.is_settled() {
            self.card_gap_spring.step_ms(dt_ms);
            animating = true;
        }
        if animating {
            dirty.mark_full();
        }
        animating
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

        // 1. 2D 極光暮色網格桌布（打開 All Apps 時套用柔和暗角玻璃遮罩，突出前景圓角卡片）
        let dim = if self.all_apps_open { 108 } else { 0 };
        scene.aurora_backdrop(Rect::new(ux, uy, uw, uh), dim);

        let bot_bar = self.bottom_taskbar_rect();

        // 2. 主畫面內容：正常桌面（圓角圖示 + 浮動現代視窗）vs All Apps 全螢幕啟動頁
        if self.all_apps_open {
            if uw >= 480 && uh >= 320 {
                self.build_all_apps_overview(scene, ux, uy, uw, bot_bar.y.saturating_sub(uy));
            }
        } else if uw >= 560 && uh >= 360 {
            let work_top = uy + self.menubar_height();
            let work_h = bot_bar.y.saturating_sub(work_top);
            self.build_desktop_workspace(scene, ux, work_top, uw, work_h);
        }

        // 3. 頂部 macOS 風格毛玻璃選單列（進入 All Apps 頁面時自動向上收起隱藏）
        if self.is_top_menubar_visible() {
            self.build_top_menubar(scene);
        }

        // 4. 底部 Windows 風格毛玻璃 Taskbar（左下角設有 Liberate 啟動按鈕，無彈出式舊 Start Menu）
        self.build_bottom_taskbar(scene, bot_bar);

        // 5. 頂層抗鋸齒滑鼠游標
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
        // 半透明深藍紫毛玻璃 + 柔和底陰影 + 1px 微光底線
        scene.alpha_rect(bar, RgbaColor::rgba(0x22, 0x21, 0x3C, 188));
        scene.alpha_rect(
            Rect::new(bar.x, bar.bottom().saturating_sub(1), bar.w, 1),
            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 52),
        );

        if bar.h < 22 || bar.w < 560 {
            return;
        }
        let ty = bar.y + (bar.h - 16) / 2;

        // 左側：Liberate 品牌幾何徽章 + 作用中視窗標題 + 上移之跨平台選單項目
        scene.icon(
            bar.x + 12,
            bar.y + (bar.h - 16) / 2,
            16,
            UiIconKind::LiberateTiles,
            RgbaColor::from_rgb(LiberatePalette::SECONDARY, 255),
        );

        let mut mx = bar.x + 38;
        let app_title = self.hoisted_menu.app_title_str();
        scene.text(mx, ty, 1, app_title, LiberatePalette::PURE_WHITE);
        mx += measure_text_width(app_title, 1) + 10;

        // 精緻圓角人格來源膠囊標籤 (例如 Win32 / Linux)
        let origin_txt = match self.hoisted_menu.origin {
            AppPersonalityOrigin::NativeLiberate => "Native",
            AppPersonalityOrigin::WindowsPe32Plus => "Win32",
            AppPersonalityOrigin::LinuxElf64 => "Linux",
            AppPersonalityOrigin::ClassicMac68k => "Mac68k",
        };
        let badge_w = measure_text_width(origin_txt, 1) + 12;
        let badge_rect = Rect::new(mx, bar.y + 5, badge_w, bar.h - 10);
        scene.rounded_rect(
            badge_rect,
            6,
            RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, 165),
        );
        scene.text(mx + 6, ty, 1, origin_txt, LiberatePalette::SOFT_CREAM);
        mx += badge_w + 16;

        let count = self.hoisted_menu.item_count as usize;
        for i in 0..count {
            let lbl = self.hoisted_menu.items[i].label_str();
            let lw = measure_text_width(lbl, 1);
            if mx + lw + 250 >= bar.right() {
                break;
            }
            scene.text(mx, ty, 1, lbl, LiberatePalette::SURFACE_MIST);
            mx += lw + 16;
        }

        // 右側：搜尋圖示、Wi-Fi、音量、控制中心雙撥桿、通知圓角紅膠囊與比例字距日期時間
        let clock_str = "Fri 11 Dec  15:21";
        let clock_w = measure_text_width(clock_str, 1);
        let clock_x = bar.right().saturating_sub(clock_w + 14);
        scene.text(clock_x, ty, 1, clock_str, LiberatePalette::PURE_WHITE);

        // 圓角通知徽章
        let notif_rect = Rect::new(clock_x.saturating_sub(32), bar.y + 5, 22, bar.h - 10);
        scene.rounded_rect(
            notif_rect,
            8,
            RgbaColor::from_rgb(LiberatePalette::ALERT_CRIMSON, 225),
        );
        scene.text(notif_rect.x + 8, ty, 1, "2", LiberatePalette::PURE_WHITE);

        let icon_y = bar.y + (bar.h - 15) / 2;
        let ic_color = RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 235);
        scene.icon(notif_rect.x.saturating_sub(26), icon_y, 15, UiIconKind::ControlSliders, ic_color);
        scene.icon(notif_rect.x.saturating_sub(48), icon_y, 15, UiIconKind::VolumeWave, ic_color);
        scene.icon(notif_rect.x.saturating_sub(70), icon_y, 15, UiIconKind::WifiSignal, ic_color);
        scene.icon(notif_rect.x.saturating_sub(92), icon_y, 15, UiIconKind::SearchGlass, ic_color);
    }

    fn build_desktop_workspace<'a>(
        &'a self,
        scene: &mut SceneBuilder<'a>,
        wx: u32,
        wy: u32,
        ww: u32,
        wh: u32,
    ) {
        // 1. 左側現代 Squircle 圓角桌面圖示列（附柔和陰影與 1px 玻璃高光邊）
        let desktop_icons = [
            ("Files", LiberatePalette::ACCENT_VIOLET, UiIconKind::FolderGlyph),
            ("Terminal", RgbColor::rgb(0x20, 0x1F, 0x36), UiIconKind::TerminalGlyph),
            ("Store", LiberatePalette::WARM_EARTH, UiIconKind::StoreBag),
            ("LB Guard", LiberatePalette::STATUS_FOREST, UiIconKind::ShieldLock),
        ];

        for (idx, (label, tint, ic)) in desktop_icons.iter().enumerate() {
            let iy = wy + 22 + (idx as u32) * 78;
            if iy + 68 >= wy + wh {
                break;
            }
            let sq = Rect::new(wx + 24, iy, 44, 44);
            scene.drop_shadow(sq, 11, 8, 3, RgbaColor::rgba(0x09, 0x08, 0x14, 96));
            scene.rounded_gradient(
                sq,
                11,
                tint.lerp(LiberatePalette::PURE_WHITE, 36),
                *tint,
                235,
            );
            scene.rounded_border(
                sq,
                11,
                1,
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 72),
            );
            let glyph_c = if idx == 1 {
                LiberatePalette::SECONDARY
            } else {
                LiberatePalette::PURE_WHITE
            };
            scene.icon(sq.x + 11, sq.y + 11, 22, *ic, RgbaColor::from_rgb(glyph_c, 250));

            let lw = measure_text_width(label, 1);
            let lx = (sq.x + 22).saturating_sub(lw / 2).max(wx + 6);
            scene.text(lx, sq.bottom() + 5, 1, label, LiberatePalette::PURE_WHITE);
        }

        // 2. 後景浮動視窗（Firefox — Liberate Architecture Docs，營造現代多層視窗景深）
        if ww >= 760 && wh >= 440 {
            let bg_win = Rect::new(wx + ww - 430, wy + 26, 390, 250);
            scene.drop_shadow(bg_win, 12, 14, 5, RgbaColor::rgba(0x08, 0x07, 0x12, 105));
            scene.rounded_rect(bg_win, 12, RgbaColor::rgba(0x23, 0x22, 0x3B, 216));
            scene.rounded_border(
                bg_win,
                12,
                1,
                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 48),
            );
            scene.text(
                bg_win.x + 18,
                bg_win.y + 11,
                1,
                "Firefox  -  Liberate Capability Docs",
                LiberatePalette::SURFACE_MIST,
            );
            scene.alpha_rect(
                Rect::new(bg_win.x + 1, bg_win.y + 34, bg_win.w - 2, 1),
                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 32),
            );
            let url_pill = Rect::new(bg_win.x + 16, bg_win.y + 46, bg_win.w - 32, 24);
            scene.rounded_rect(url_pill, 8, RgbaColor::rgba(0x16, 0x15, 0x28, 190));
            scene.text(
                url_pill.x + 12,
                url_pill.y + 4,
                1,
                "https://hkerx.org/liberate/lb-kernel",
                LiberatePalette::SOFT_CREAM,
            );
            scene.text(
                bg_win.x + 20,
                bg_win.y + 84,
                1,
                "100% Safe Rust Microkernel + Pluggable Shells",
                LiberatePalette::PURE_WHITE,
            );
        }

        // 3. 前景作用中現代圓角視窗（Visual Studio — 選單已上移至頂部選單列，視窗內乾淨無重複選單列）
        let win_w = ((ww * 58) / 100).clamp(420, 640);
        let win_h = ((wh * 72) / 100).clamp(260, 440);
        let win_x = wx + ((ww - win_w) / 2).max(96) - 24;
        let win_y = wy + ((wh - win_h) / 2).max(18) + 8;
        let win = Rect::new(win_x, win_y, win_w, win_h);

        scene.drop_shadow(win, 12, 16, 6, RgbaColor::rgba(0x07, 0x06, 0x12, 138));
        scene.rounded_rect(win, 12, RgbaColor::rgba(0x1B, 0x1A, 0x2F, 240));

        // 視窗標題列（右側平滑圓角控制圓點 + 置中檔案標題）
        let title_h = 36u32;
        scene.text(
            win.x + 18,
            win.y + 10,
            1,
            "Visual Studio  -  lb-kernel / main.rs",
            LiberatePalette::PURE_WHITE,
        );

        for (di, dc) in [
            LiberatePalette::SURFACE_MIST,
            LiberatePalette::SECONDARY,
            LiberatePalette::ALERT_CRIMSON,
        ]
        .iter()
        .enumerate()
        {
            let dx = win.right() - 68 + (di as u32) * 18;
            scene.rounded_rect(
                Rect::new(dx, win.y + 13, 10, 10),
                5,
                RgbaColor::from_rgb(*dc, 220),
            );
        }

        scene.alpha_rect(
            Rect::new(win.x + 1, win.y + title_h, win.w - 2, 1),
            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 42),
        );

        // 左側檔案樹側邊欄 + 右側現代語法高亮編輯區
        let side_w = 136u32;
        let body_h = win.h.saturating_sub(title_h + 26);
        scene.alpha_rect(
            Rect::new(win.x + 1, win.y + title_h + 1, side_w, body_h),
            RgbaColor::rgba(0x25, 0x24, 0x40, 145),
        );
        scene.text(
            win.x + 14,
            win.y + title_h + 12,
            1,
            "EXPLORER",
            LiberatePalette::SURFACE_MIST,
        );
        let sel_file = Rect::new(win.x + 8, win.y + title_h + 34, side_w - 16, 22);
        scene.rounded_rect(
            sel_file,
            6,
            RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, 160),
        );
        scene.text(sel_file.x + 10, sel_file.y + 3, 1, "main.rs", LiberatePalette::SECONDARY);
        scene.text(win.x + 18, win.y + title_h + 62, 1, "iommu.rs", LiberatePalette::SURFACE_MIST);
        scene.text(win.x + 18, win.y + title_h + 84, 1, "mdm_backup.rs", LiberatePalette::SURFACE_MIST);
        scene.text(win.x + 18, win.y + title_h + 106, 1, "compositor.rs", LiberatePalette::SURFACE_MIST);

        let code_x = win.x + side_w + 18;
        let mut cy = win.y + title_h + 14;
        let code_lines: [(&str, RgbColor); 7] = [
            ("#![forbid(unsafe_code)]", LiberatePalette::SECONDARY),
            ("// Liberate | LB Kernel (C) HKERX", LiberatePalette::SURFACE_MIST),
            ("pub fn kernel_main(boot: &BootHandOff) {", LiberatePalette::SOFT_CREAM),
            ("    iommu::enforce_default_deny(boot);", LiberatePalette::PURE_WHITE),
            ("    mdm::verify_anti_replay_state();", LiberatePalette::PURE_WHITE),
            ("    shell::present_modern_desktop();", LiberatePalette::SECONDARY),
            ("}", LiberatePalette::SOFT_CREAM),
        ];
        for (idx, (line, col)) in code_lines.iter().enumerate() {
            if cy + 20 >= win.bottom() - 26 {
                break;
            }
            if idx == 5 {
                scene.rounded_rect(
                    Rect::new(code_x - 8, cy - 2, win.w - side_w - 24, 20),
                    5,
                    RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, 64),
                );
            }
            scene.text(code_x, cy, 1, line, *col);
            cy += 22;
        }

        // 視窗底部狀態列與 1px 外層毛玻璃高光框
        let status_r = Rect::new(win.x + 6, win.bottom() - 24, win.w - 12, 18);
        scene.rounded_rect(
            status_r,
            6,
            RgbaColor::from_rgb(LiberatePalette::PRIMARY, 210),
        );
        scene.text(
            status_r.x + 10,
            status_r.y + 1,
            1,
            "Ready  |  Hoisted Win32 Menu  |  W^X + IOMMU Enforced",
            LiberatePalette::SOFT_CREAM,
        );
        scene.rounded_border(
            win,
            12,
            1,
            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 82),
        );
    }

    fn build_bottom_taskbar<'a>(&'a self, scene: &mut SceneBuilder<'a>, bot_bar: Rect) {
        // 半透明深藍紫毛玻璃 Taskbar + 頂部 1px 玻璃反光邊
        scene.alpha_rect(bot_bar, RgbaColor::rgba(0x1E, 0x1D, 0x35, 212));
        scene.alpha_rect(
            Rect::new(bot_bar.x, bot_bar.y, bot_bar.w, 1),
            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 64),
        );

        if bot_bar.h < 26 || bot_bar.w < 560 {
            return;
        }

        // 1. 左下角啟動鍵（對應 Windows Start 鍵位置；點擊打開／關閉 All Apps 並自動隱藏頂部選單列）
        let start_r = self.start_button_rect();
        let (start_bg, start_ic) = if self.all_apps_open {
            (
                RgbaColor::from_rgb(LiberatePalette::SECONDARY, 240),
                RgbaColor::from_rgb(LiberatePalette::DEEP_CANVAS, 255),
            )
        } else {
            (
                RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, 175),
                RgbaColor::from_rgb(LiberatePalette::SECONDARY, 255),
            )
        };
        scene.rounded_rect(start_r, 9, start_bg);
        scene.rounded_border(
            start_r,
            9,
            1,
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 70),
        );
        scene.icon(
            start_r.x + (start_r.w - 18) / 2,
            start_r.y + (start_r.h - 18) / 2,
            18,
            UiIconKind::LiberateTiles,
            start_ic,
        );

        // 2. 現代圓角搜尋膠囊
        let search_r = Rect::new(start_r.right() + 10, bot_bar.y + 6, 138, bot_bar.h - 12);
        scene.rounded_rect(search_r, 14, RgbaColor::rgba(0x13, 0x12, 0x23, 155));
        scene.rounded_border(
            search_r,
            14,
            1,
            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 42),
        );
        scene.icon(
            search_r.x + 10,
            search_r.y + (search_r.h - 14) / 2,
            14,
            UiIconKind::SearchGlass,
            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 210),
        );
        scene.text(
            search_r.x + 30,
            search_r.y + (search_r.h - 16) / 2,
            1,
            "Search...",
            LiberatePalette::SURFACE_MIST,
        );

        // 3. 釘選與執行中應用程式圓角毛玻璃按鈕 + #FFDE59 底部圓角指示燈
        let mut tx = search_r.right() + 12;
        let task_apps = [
            ("Visual Studio", UiIconKind::CodeGlyph, true, true),
            ("Firefox", UiIconKind::GlobeBrowser, false, true),
            ("Files", UiIconKind::FolderGlyph, false, false),
            ("Terminal", UiIconKind::TerminalGlyph, false, false),
        ];

        for (title, ic, focused, running) in task_apps {
            let pill_w = measure_text_width(title, 1) + 40;
            if tx + pill_w + 150 >= bot_bar.right() {
                break;
            }
            let pr = Rect::new(tx, bot_bar.y + 5, pill_w, bot_bar.h - 10);
            if focused && !self.all_apps_open {
                scene.rounded_rect(pr, 8, RgbaColor::rgba(0x63, 0x4F, 0xA2, 138));
                scene.rounded_border(
                    pr,
                    8,
                    1,
                    RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 65),
                );
            } else if running {
                scene.rounded_rect(pr, 8, RgbaColor::rgba(0x2C, 0x2B, 0x4B, 110));
            }

            scene.icon(
                pr.x + 10,
                pr.y + (pr.h - 15) / 2,
                15,
                ic,
                RgbaColor::from_rgb(
                    if focused {
                        LiberatePalette::SECONDARY
                    } else {
                        LiberatePalette::SURFACE_MIST
                    },
                    245,
                ),
            );
            scene.text(
                pr.x + 30,
                pr.y + (pr.h - 16) / 2,
                1,
                title,
                LiberatePalette::PURE_WHITE,
            );

            if focused && !self.all_apps_open {
                scene.rounded_rect(
                    Rect::new(pr.x + pill_w / 2 - 9, bot_bar.bottom() - 4, 18, 3),
                    1,
                    RgbaColor::from_rgb(LiberatePalette::SECONDARY, 255),
                );
            } else if running {
                scene.rounded_rect(
                    Rect::new(pr.x + pill_w / 2 - 3, bot_bar.bottom() - 4, 6, 3),
                    1,
                    RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 180),
                );
            }
            tx += pill_w + 8;
        }

        // 4. 右下角系統組態與安全狀態膠囊
        let mode_lbl = match self.policy {
            ShellLayoutPolicy::FreeformDesktop => "Desktop",
            ShellLayoutPolicy::TiledSplit => "2-in-1 Touch",
            ShellLayoutPolicy::FullscreenStack => "Fullscreen",
            ShellLayoutPolicy::KioskAutomotiveHmi => "Auto HMI",
            ShellLayoutPolicy::Headless => "Headless",
        };
        let tray_w = measure_text_width(mode_lbl, 1) + 34;
        let tray_r = Rect::new(
            bot_bar.right().saturating_sub(tray_w + 10),
            bot_bar.y + 7,
            tray_w,
            bot_bar.h - 14,
        );
        scene.rounded_rect(tray_r, 9, RgbaColor::rgba(0x16, 0x15, 0x28, 165));
        scene.rounded_border(
            tray_r,
            9,
            1,
            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 45),
        );
        scene.rounded_rect(
            Rect::new(tray_r.x + 10, tray_r.y + (tray_r.h - 8) / 2, 8, 8),
            4,
            RgbaColor::from_rgb(LiberatePalette::SECONDARY, 245),
        );
        scene.text(
            tray_r.x + 24,
            tray_r.y + (tray_r.h - 16) / 2,
            1,
            mode_lbl,
            LiberatePalette::SURFACE_MIST,
        );
    }

    fn build_all_apps_overview<'a>(
        &'a self,
        scene: &mut SceneBuilder<'a>,
        x0: u32,
        y0: u32,
        w: u32,
        h: u32,
    ) {
        // 頂部選單列已收起隱藏，全螢幕上方直接留出寬敞現代呼吸空間
        let pad_x = (w / 26).max(20);
        let hdr_y = y0 + (h / 22).max(18);
        let title_scale: u8 = if w >= 720 && h >= 460 { 2 } else { 1 };

        let tab1_c = if !self.widgets_tab_active {
            LiberatePalette::PURE_WHITE
        } else {
            LiberatePalette::SURFACE_MIST
        };
        let tab2_c = if self.widgets_tab_active {
            LiberatePalette::PURE_WHITE
        } else {
            LiberatePalette::SURFACE_MIST
        };

        scene.text(x0 + pad_x, hdr_y, title_scale, "All Apps", tab1_c);
        let tab1_w = measure_text_width("All Apps", title_scale);
        scene.rounded_rect(
            Rect::new(x0 + pad_x, hdr_y + 16 * (title_scale as u32) + 4, tab1_w, 4),
            2,
            RgbaColor::from_rgb(LiberatePalette::SECONDARY, 250),
        );
        scene.text(
            x0 + pad_x + tab1_w + 32,
            hdr_y,
            title_scale,
            "Widgets",
            tab2_c,
        );

        // 右上角浮動圓角搜尋框
        if w >= 720 {
            let sr = Rect::new(x0 + w - pad_x - 210, hdr_y + 2, 210, 30);
            scene.rounded_rect(sr, 15, RgbaColor::rgba(0x18, 0x17, 0x2C, 175));
            scene.rounded_border(
                sr,
                15,
                1,
                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 65),
            );
            scene.icon(
                sr.x + 12,
                sr.y + 8,
                14,
                UiIconKind::SearchGlass,
                RgbaColor::from_rgb(LiberatePalette::SECONDARY, 240),
            );
            scene.text(
                sr.x + 34,
                sr.y + 7,
                1,
                "Find apps & tools...",
                LiberatePalette::SURFACE_MIST,
            );
        }

        let gap = (self.card_gap_spring.position_px().clamp(8, 28)) as u32;
        let grid_top = hdr_y + 16 * (title_scale as u32) + 22;
        let bottom_nav_h = 54u32;
        let grid_h = h.saturating_sub((grid_top - y0) + bottom_nav_h + 8);
        if grid_h < 140 {
            return;
        }

        let usable_grid_w = w.saturating_sub(pad_x * 2 + gap * 3);
        let col_w = (usable_grid_w / 4).max(90);
        let card_h = (grid_h.saturating_sub(gap)) / 2;
        let slide_offset = lerp_i32_q16(44, 0, self.enter_progress_q16).max(0) as u32;
        let scroll_shift = (self.scroll_x_spring.position_px().max(0)) as u32;

        for (gidx, grp) in ALL_APPS_GROUPS.iter().enumerate() {
            let stagger = (grp.col as u32) * (slide_offset / 3);
            let cx = (x0 + pad_x + (grp.col as u32) * (col_w + gap) + slide_offset + stagger)
                .saturating_sub(scroll_shift / 4);
            let cy = grid_top + (grp.slot_in_col as u32) * (card_h + gap);
            if cx + col_w > x0 + w - 4 {
                continue;
            }
            let card_rect = Rect::new(cx, cy, col_w, card_h);

            // 圓角柔和陰影 + 半透明彩色毛玻璃分組卡片
            scene.drop_shadow(
                card_rect,
                12,
                10,
                4,
                RgbaColor::rgba(0x08, 0x07, 0x13, 95),
            );
            scene.rounded_rect(card_rect, 12, RgbaColor::from_rgb(grp.tint, grp.alpha));

            let is_focused = (gidx as u8) == self.focused_group;
            if is_focused {
                scene.rounded_border(
                    card_rect,
                    12,
                    2,
                    RgbaColor::from_rgb(LiberatePalette::SECONDARY, 245),
                );
            } else {
                scene.rounded_border(
                    card_rect,
                    12,
                    1,
                    RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 62),
                );
            }

            let hdr_fg = if is_focused {
                LiberatePalette::SECONDARY
            } else {
                LiberatePalette::PURE_WHITE
            };
            scene.text(cx + 14, cy + 10, 1, grp.title, hdr_fg);
            scene.alpha_rect(
                Rect::new(cx + 12, cy + 30, col_w.saturating_sub(24), 1),
                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 48),
            );

            let row_step = ((card_h.saturating_sub(38)) / 3).clamp(22, 36);
            for i in 0..(grp.item_count as usize) {
                let iy = cy + 38 + (i as u32) * row_step;
                if iy + 20 >= card_rect.bottom() {
                    break;
                }
                let entry = &grp.items[i];
                let icon_box = Rect::new(cx + 14, iy, 22, 22);
                scene.rounded_rect(
                    icon_box,
                    6,
                    RgbaColor::from_rgb(entry.badge_bg, 235),
                );
                scene.icon(
                    icon_box.x + 4,
                    icon_box.y + 4,
                    14,
                    entry.icon,
                    RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 250),
                );
                scene.text(
                    cx + 44,
                    iy + 3,
                    1,
                    entry.name,
                    LiberatePalette::PURE_WHITE,
                );
            }
        }

        // 底部現代纖細圓角捲動膠囊軸與左下角圓角功能按鈕
        let nav_y = y0 + h - bottom_nav_h + 6;
        let track_rect = Rect::new(x0 + pad_x, nav_y, w - pad_x * 2, 8);
        scene.rounded_rect(track_rect, 4, RgbaColor::rgba(0x14, 0x13, 0x24, 175));
        let thumb_w = (track_rect.w / 3).max(48);
        let thumb_x = track_rect.x + ((self.focused_group as u32) * (track_rect.w - thumb_w)) / 7;
        scene.rounded_rect(
            Rect::new(thumb_x, track_rect.y + 1, thumb_w, 6),
            3,
            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 210),
        );

        let btn_y = nav_y + 16;
        for (bi, (ic, bg, fg)) in [
            (
                UiIconKind::PaletteSpark,
                LiberatePalette::ACCENT_VIOLET,
                LiberatePalette::PURE_WHITE,
            ),
            (
                UiIconKind::BackChevron,
                LiberatePalette::SECONDARY,
                LiberatePalette::DEEP_CANVAS,
            ),
            (
                UiIconKind::HomeGlyph,
                LiberatePalette::SURFACE_MIST,
                LiberatePalette::DEEP_CANVAS,
            ),
        ]
        .iter()
        .enumerate()
        {
            let bx = x0 + pad_x + (bi as u32) * 38;
            let br = Rect::new(bx, btn_y, 30, 24);
            scene.rounded_rect(br, 12, RgbaColor::from_rgb(*bg, 225));
            scene.icon(br.x + 8, br.y + 5, 14, *ic, RgbaColor::from_rgb(*fg, 250));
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
            let hdr = match self.trusted_overlay.kind {
                TrustedOverlayKind::MdmRemoteLock => "Liberate Trusted Lock  |  MDM Enforced",
                TrustedOverlayKind::SafetyCriticalAlert => "Liberate Safety-Critical HMI Overlay",
                _ => "Liberate System Overlay",
            };
            scene.text(ux + 20, uy + (banner_h.saturating_sub(16)) / 2, 1, hdr, LiberatePalette::PURE_WHITE);
            scene.text(
                ux + 20,
                uy + banner_h + 24,
                1,
                self.trusted_overlay.text_str(),
                LiberatePalette::SECONDARY,
            );
            scene.text(
                ux + 20,
                uy + uh.saturating_sub(28),
                1,
                "LB Kernel Hardware VRAM Epoch Isolated  |  (C) HKERX",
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
    fn verify_step13a_default_desktop_start_button_toggles_all_apps_and_hides_menubar() {
        let surf = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut shell = LiberateDesktopShell::new(
            surf,
            InputModalityMask::POINTER.union(InputModalityMask::HW_KEYBOARD),
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);

        // 1. 預設開機為正常桌面：All Apps 關閉，且頂部 macOS 風格選單列可見
        assert!(!shell.is_all_apps_open());
        assert!(shell.is_top_menubar_visible());

        // 2. 點擊畫面左下角 Taskbar 啟動按鈕 -> 打開 All Apps，且動畫收斂後頂部選單列完全隱藏（同 macOS Launchpad）
        let start_btn = shell.start_button_rect();
        let click_x = (start_btn.x + start_btn.w / 2) as i32;
        let click_y = (start_btn.y + start_btn.h / 2) as i32;
        shell.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: click_x,
                y: click_y,
            },
            &mut dirty,
        );
        assert!(shell.is_all_apps_open());
        for _ in 0..16 {
            shell.step_animations(40, 240, 240, &mut dirty);
        }
        assert!(!shell.is_top_menubar_visible());
        assert!(shell.top_menubar_rect().is_empty());

        // 3. 再次點擊左下角啟動按鈕 -> 關閉 All Apps 回到正常桌面，頂部選單列滑出恢復顯示
        shell.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: click_x,
                y: click_y,
            },
            &mut dirty,
        );
        assert!(!shell.is_all_apps_open());
        for _ in 0..16 {
            shell.step_animations(40, 240, 240, &mut dirty);
        }
        assert!(shell.is_top_menubar_visible());
        assert_eq!(shell.top_menubar_rect(), Rect::new(0, 0, 1024, 28));
    }

    #[test]
    fn verify_step13a_multi_form_factor_modality_hot_switch_and_headless() {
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
        assert_eq!(shell.layout_policy(), ShellLayoutPolicy::FreeformDesktop);
        assert_eq!(shell.card_gap_px(), 12);

        let mut dirty = DirtyRegionSet::new(1024, 768);
        shell.handle_input(
            InputEventMsg::ModalityChanged {
                active_mask: InputModalityMask::TOUCH,
            },
            &mut dirty,
        );
        assert_eq!(shell.layout_policy(), ShellLayoutPolicy::TiledSplit);
        for _ in 0..15 {
            shell.step_animations(40, 240, 240, &mut dirty);
        }
        assert_eq!(shell.card_gap_px(), 18);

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
    fn verify_step13a_cross_personality_win32_elf_global_menu_hoisting_and_dirty_bar() {
        let surf = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut shell = LiberateDesktopShell::new(
            surf,
            InputModalityMask::POINTER.union(InputModalityMask::HW_KEYBOARD),
        );
        assert_eq!(shell.hoisted_menu().origin, AppPersonalityOrigin::WindowsPe32Plus);
        assert_eq!(shell.hoisted_menu().app_title_str(), "Visual Studio");

        let mut dirty = DirtyRegionSet::new(1024, 768);
        let linux_menu = GlobalMenuBarExport::new(
            202,
            AppPersonalityOrigin::LinuxElf64,
            "Firefox",
            &[("File", 10), ("Edit", 11), ("History", 12), ("Bookmarks", 13)],
        );
        shell.hoist_window_menu(linux_menu, &mut dirty);
        assert_eq!(shell.hoisted_menu().origin, AppPersonalityOrigin::LinuxElf64);
        assert_eq!(shell.hoisted_menu().app_title_str(), "Firefox");
        assert_eq!(dirty.rects().len(), 1);
        assert_eq!(dirty.rects()[0], Rect::new(0, 0, 1024, 28));
    }

    #[test]
    fn verify_step13a_all_apps_translucent_groups_and_mdm_trusted_overlay_lock() {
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
        assert_eq!(sink.buf[6 * 160 + 6], LiberatePalette::ALERT_CRIMSON);
    }
}
