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
    ease_out_quart_q16, lerp_i32_q16, DirtyRegionSet, Rect, SceneBuilder, Spring1D, Q16_ONE,
};

#[derive(Copy, Clone)]
struct AppGroupCardSpec {
    col: u8,
    slot_in_col: u8,
    title: &'static str,
    tint: RgbColor,
    alpha: u8,
    items: [(&'static str, RgbColor); 3],
    item_count: u8,
}

const ALL_APPS_GROUPS: [AppGroupCardSpec; 8] = [
    AppGroupCardSpec {
        col: 0,
        slot_in_col: 0,
        title: "FIND APPS",
        tint: LiberatePalette::PRIMARY,
        alpha: 204,
        items: [
            ("Liberate Store", LiberatePalette::SECONDARY),
            ("MS Store (PE32+)", LiberatePalette::ACCENT_VIOLET),
            ("Ubuntu / Mac Repo", LiberatePalette::SOFT_CREAM),
        ],
        item_count: 3,
    },
    AppGroupCardSpec {
        col: 0,
        slot_in_col: 1,
        title: "A",
        tint: LiberatePalette::ALERT_CRIMSON,
        alpha: 186,
        items: [
            ("App Sandbox", LiberatePalette::PURE_WHITE),
            ("Archive CoW VFS", LiberatePalette::SOFT_CREAM),
            ("", LiberatePalette::PRIMARY),
        ],
        item_count: 2,
    },
    AppGroupCardSpec {
        col: 1,
        slot_in_col: 0,
        title: "B - E",
        tint: LiberatePalette::WARM_EARTH,
        alpha: 196,
        items: [
            ("Bandicam (Win32)", LiberatePalette::ALERT_CRIMSON),
            ("Excel 2016 (PE)", LiberatePalette::STATUS_FOREST),
            ("", LiberatePalette::PRIMARY),
        ],
        item_count: 2,
    },
    AppGroupCardSpec {
        col: 1,
        slot_in_col: 1,
        title: "F - I",
        tint: LiberatePalette::STATUS_FOREST,
        alpha: 196,
        items: [
            ("Firefox (ELF64)", LiberatePalette::SECONDARY),
            ("Files (Multi-Fork)", LiberatePalette::SURFACE_MIST),
            ("iTunes / Media", LiberatePalette::ACCENT_VIOLET),
        ],
        item_count: 3,
    },
    AppGroupCardSpec {
        col: 2,
        slot_in_col: 0,
        title: "M - P",
        tint: LiberatePalette::ACCENT_VIOLET,
        alpha: 196,
        items: [
            ("Minecraft", LiberatePalette::STATUS_FOREST),
            ("PowerPoint (PE)", LiberatePalette::ALERT_CRIMSON),
            ("", LiberatePalette::PRIMARY),
        ],
        item_count: 2,
    },
    AppGroupCardSpec {
        col: 2,
        slot_in_col: 1,
        title: "S - V",
        tint: LiberatePalette::WARM_EARTH,
        alpha: 204,
        items: [
            ("Synthesia", LiberatePalette::SECONDARY),
            ("Visual Studio", LiberatePalette::ACCENT_VIOLET),
            ("VM Manager", LiberatePalette::SOFT_CREAM),
        ],
        item_count: 3,
    },
    AppGroupCardSpec {
        col: 3,
        slot_in_col: 0,
        title: "7-STROKE / SYS",
        tint: LiberatePalette::STATUS_FOREST,
        alpha: 198,
        items: [
            ("System Tools", LiberatePalette::SECONDARY),
            ("CLI Terminal", LiberatePalette::PURE_WHITE),
            ("Accessories", LiberatePalette::SOFT_CREAM),
        ],
        item_count: 3,
    },
    AppGroupCardSpec {
        col: 3,
        slot_in_col: 1,
        title: "LB SECURITY",
        tint: LiberatePalette::PRIMARY,
        alpha: 212,
        items: [
            ("MDM Guard: READY", LiberatePalette::SECONDARY),
            ("IOMMU Deny: ON", LiberatePalette::STATUS_FOREST),
            ("", LiberatePalette::PRIMARY),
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
    hoisted_menu: GlobalMenuBarExport,
    trusted_overlay: TrustedOverlayMsg,
    enter_progress_q16: i32,
    scroll_x_spring: Spring1D,
    card_gap_spring: Spring1D,
}

impl LiberateDesktopShell {
    pub fn new(surface: DisplaySurfaceInfo, modalities: InputModalityMask) -> Self {
        let policy = derive_shell_layout_policy(&surface, modalities);
        let init_gap = if policy == ShellLayoutPolicy::FreeformDesktop {
            10
        } else {
            16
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
            all_apps_open: true,
            widgets_tab_active: false,
            focused_group: 5, // 預設聚焦於 "S - V" (Visual Studio) 展示 #FFDE59 焦點外框
            hoisted_menu: default_hoisted,
            trusted_overlay: TrustedOverlayMsg::none(),
            enter_progress_q16: Q16_ONE,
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

    pub const fn focused_group(&self) -> u8 {
        self.focused_group
    }

    pub const fn card_gap_px(&self) -> i32 {
        self.card_gap_spring.position_px()
    }

    pub const fn hoisted_menu(&self) -> &GlobalMenuBarExport {
        &self.hoisted_menu
    }

    pub const fn trusted_overlay(&self) -> &TrustedOverlayMsg {
        &self.trusted_overlay
    }

    pub fn top_menubar_rect(&self) -> Rect {
        let (ux, uy, uw, _) = self.surface.usable_rect();
        let h = if self.surface.height >= 400 { 26 } else { 12 };
        Rect::new(ux, uy, uw, h.min(self.surface.height))
    }

    pub fn bottom_taskbar_rect(&self) -> Rect {
        let (ux, uy, uw, uh) = self.surface.usable_rect();
        let h = if self.surface.height >= 400 { 32 } else { 12 };
        let th = h.min(uh);
        Rect::new(ux, uy + uh - th, uw, th)
    }

    /// 啟動 Windows 8 風格非線性入場過渡
    pub fn trigger_overview_entrance(&mut self, dirty: &mut DirtyRegionSet) {
        self.all_apps_open = true;
        self.enter_progress_q16 = 0;
        dirty.mark_full();
    }

    /// 接收來自 Win32 / Linux ELF64 / Classic Mac 視窗上移之全域選單（僅重繪頂部選單列髒矩形）
    pub fn hoist_window_menu(
        &mut self,
        menu: GlobalMenuBarExport,
        dirty: &mut DirtyRegionSet,
    ) {
        self.hoisted_menu = menu;
        dirty.mark_dirty(self.top_menubar_rect());
    }

    /// 切換受信任覆蓋層（MDM 遙距鎖屏或車載／工業緊急警示畫面）
    pub fn set_trusted_overlay(
        &mut self,
        overlay: TrustedOverlayMsg,
        dirty: &mut DirtyRegionSet,
    ) {
        self.trusted_overlay = overlay;
        dirty.mark_full();
    }

    /// 處理跨形態輸入與模態熱插拔事件（受信任鎖屏啟用時嚴格阻斷一般桌面輸入）
    pub fn handle_input(&mut self, ev: InputEventMsg, dirty: &mut DirtyRegionSet) -> bool {
        if let InputEventMsg::ModalityChanged { active_mask } = ev {
            self.modalities = active_mask;
            self.policy = derive_shell_layout_policy(&self.surface, active_mask);
            let target_gap = match self.policy {
                ShellLayoutPolicy::FreeformDesktop => 10,
                ShellLayoutPolicy::TiledSplit | ShellLayoutPolicy::FullscreenStack => 18,
                ShellLayoutPolicy::KioskAutomotiveHmi => 22,
                ShellLayoutPolicy::Headless => 0,
            };
            self.card_gap_spring.set_target(target_gap);
            dirty.mark_full();
            return true;
        }

        // 受信任覆蓋層（例如 MDM 鎖屏）啟用 input 封鎖時，攔截所有一般 Shell 操作
        if self.trusted_overlay.kind != TrustedOverlayKind::None
            && self.trusted_overlay.block_normal_input
        {
            return false;
        }

        match ev {
            InputEventMsg::SemanticNav { action } => {
                match action {
                    NavAction::ToggleAllApps | NavAction::Home => {
                        self.all_apps_open = !self.all_apps_open;
                        if self.all_apps_open {
                            self.enter_progress_q16 = Q16_ONE / 4;
                        }
                    }
                    NavAction::Right => {
                        self.focused_group = (self.focused_group + 2) % 8;
                        let col = (self.focused_group / 2) as i32;
                        self.scroll_x_spring.set_target(col * 12);
                    }
                    NavAction::Left => {
                        self.focused_group = (self.focused_group + 6) % 8;
                        let col = (self.focused_group / 2) as i32;
                        self.scroll_x_spring.set_target(col * 12);
                    }
                    NavAction::Down | NavAction::Up => {
                        self.focused_group ^= 1;
                    }
                    NavAction::Back => {
                        self.all_apps_open = false;
                    }
                    NavAction::Confirm => {
                        self.widgets_tab_active = false;
                    }
                }
                dirty.mark_full();
                true
            }
            _ => true,
        }
    }

    /// 推進非線性 Quartic Ease-Out 與可中斷彈簧物理幀
    pub fn step_animations(
        &mut self,
        dt_ms: u32,
        enter_duration_ms: u32,
        elapsed_ms: u32,
        dirty: &mut DirtyRegionSet,
    ) -> bool {
        let mut animating = false;
        if self.enter_progress_q16 < Q16_ONE {
            let dur = enter_duration_ms.max(1);
            let raw_t = (((elapsed_ms.min(dur) as u64) * (Q16_ONE as u64)) / (dur as u64)) as i32;
            self.enter_progress_q16 = ease_out_quart_q16(raw_t);
            animating = self.enter_progress_q16 < Q16_ONE;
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

    /// 建立完整 Liberate 場景圖（Headless 零輸出 / 受信任鎖屏覆蓋層 / 頂部選單列 + 半透明分組總覽 + 底部工作列）
    pub fn build_scene<'a>(&'a self, scene: &mut SceneBuilder<'a>) {
        scene.clear(LiberatePalette::DEEP_CANVAS);
        if self.policy == ShellLayoutPolicy::Headless {
            return;
        }

        let (ux, uy, uw, uh) = self.surface.usable_rect();
        if uw < 32 || uh < 24 {
            scene.solid_rect(Rect::new(ux, uy, uw, uh), LiberatePalette::PRIMARY);
            return;
        }

        // 若受信任覆蓋層（如 MDM 遙距鎖屏或車機安全警報）處於作用中，獨佔繪製高對比安全畫面
        if self.trusted_overlay.kind != TrustedOverlayKind::None {
            self.build_trusted_overlay_scene(scene, ux, uy, uw, uh);
            return;
        }

        // 1. 暮光桌布背景層（#363559 -> #634FA2 -> 暖陶土暮色漸層，突顯上層色塊之半透明玻璃質感）
        let sky_h = (uh * 3) / 5;
        scene.vertical_gradient(
            Rect::new(ux, uy, uw, sky_h),
            LiberatePalette::PRIMARY,
            LiberatePalette::ACCENT_VIOLET,
        );
        scene.vertical_gradient(
            Rect::new(ux, uy + sky_h, uw, uh - sky_h),
            LiberatePalette::ACCENT_VIOLET,
            LiberatePalette::WARM_EARTH.lerp(LiberatePalette::DEEP_CANVAS, 120),
        );
        // 桌布光暈裝飾帶（使半透明色塊底下可見背景細節透出）
        if uw >= 320 && uh >= 200 {
            scene.alpha_rect(
                Rect::new(ux + uw / 8, uy + uh / 3, (uw * 3) / 4, uh / 5),
                RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, 28),
            );
        }

        // 2. 頂部 macOS 風格全域選單列（左：Liberate 徽章 + Win32/Linux 上移選單；右：通知、快速控制、日期時間）
        let top_bar = self.top_menubar_rect();
        scene.solid_rect(top_bar, LiberatePalette::PRIMARY);
        scene.solid_rect(
            Rect::new(top_bar.x, top_bar.bottom().saturating_sub(1), top_bar.w, 1),
            LiberatePalette::ACCENT_VIOLET,
        );

        if top_bar.h >= 20 && uw >= 560 {
            let pill_w = 82;
            scene.solid_rect(
                Rect::new(top_bar.x + 6, top_bar.y + 3, pill_w, top_bar.h - 6),
                LiberatePalette::SECONDARY,
            );
            scene.text(
                top_bar.x + 12,
                top_bar.y + 9,
                1,
                "Liberate",
                LiberatePalette::DEEP_CANVAS,
            );

            let mut mx = top_bar.x + pill_w + 16;
            let app_title = self.hoisted_menu.app_title_str();
            scene.text(mx, top_bar.y + 9, 1, app_title, LiberatePalette::SECONDARY);
            mx += (app_title.len() as u32) * 9 + 8;

            let badge = self.hoisted_menu.origin.badge();
            let bw = (badge.len() as u32) * 9 + 8;
            scene.alpha_rect(
                Rect::new(mx, top_bar.y + 5, bw, top_bar.h - 10),
                RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, 210),
            );
            scene.text(mx + 4, top_bar.y + 9, 1, badge, LiberatePalette::SOFT_CREAM);
            mx += bw + 14;

            let count = self.hoisted_menu.item_count as usize;
            for i in 0..count {
                let lbl = self.hoisted_menu.items[i].label_str();
                let w_need = (lbl.len() as u32) * 9 + 14;
                if mx + w_need + 240 >= top_bar.right() {
                    break;
                }
                scene.text(mx, top_bar.y + 9, 1, lbl, LiberatePalette::PURE_WHITE);
                mx += w_need;
            }

            // 右側：通知紅點 + 快速控制 + 控制中心 + 日期時間
            let right_x = top_bar.right().saturating_sub(228);
            scene.solid_rect(
                Rect::new(right_x, top_bar.y + 6, 18, top_bar.h - 12),
                LiberatePalette::ALERT_CRIMSON,
            );
            scene.text(right_x + 5, top_bar.y + 9, 1, "2", LiberatePalette::PURE_WHITE);
            scene.text(
                right_x + 26,
                top_bar.y + 9,
                1,
                "WiFi Vol CC | Fri 14:26",
                LiberatePalette::SURFACE_MIST,
            );
        }

        // 3. 底部 Windows 風格 Taskbar（無傳統 Start Menu，改以 [:: ALL APPS] 切換全螢幕分組色塊總覽）
        let bot_bar = self.bottom_taskbar_rect();
        scene.solid_rect(bot_bar, LiberatePalette::PRIMARY);
        scene.solid_rect(
            Rect::new(bot_bar.x, bot_bar.y, bot_bar.w, 1),
            LiberatePalette::ACCENT_VIOLET,
        );

        if bot_bar.h >= 22 && uw >= 560 {
            let apps_btn_bg = if self.all_apps_open {
                LiberatePalette::SECONDARY
            } else {
                LiberatePalette::ACCENT_VIOLET
            };
            let apps_btn_fg = if self.all_apps_open {
                LiberatePalette::DEEP_CANVAS
            } else {
                LiberatePalette::PURE_WHITE
            };
            scene.solid_rect(
                Rect::new(bot_bar.x + 6, bot_bar.y + 4, 114, bot_bar.h - 8),
                apps_btn_bg,
            );
            scene.text(bot_bar.x + 13, bot_bar.y + 12, 1, ":: ALL APPS", apps_btn_fg);

            // 執行中之跨系統應用程式視窗標籤
            let mut tx = bot_bar.x + 128;
            for (wtitle, active) in [
                ("Visual Studio", true),
                ("Firefox (ELF)", false),
                ("LB Terminal", false),
            ] {
                let tw = (wtitle.len() as u32) * 9 + 16;
                if tx + tw + 150 >= bot_bar.right() {
                    break;
                }
                let pill_c = if active {
                    RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, 220)
                } else {
                    RgbaColor::from_rgb(LiberatePalette::DEEP_CANVAS, 150)
                };
                scene.alpha_rect(Rect::new(tx, bot_bar.y + 5, tw, bot_bar.h - 10), pill_c);
                if active {
                    scene.solid_rect(
                        Rect::new(tx, bot_bar.bottom() - 4, tw, 2),
                        LiberatePalette::SECONDARY,
                    );
                }
                scene.text(tx + 8, bot_bar.y + 12, 1, wtitle, LiberatePalette::PURE_WHITE);
                tx += tw + 8;
            }

            // 右下組態模式與版權狀態徽章
            let mode_lbl = match self.policy {
                ShellLayoutPolicy::FreeformDesktop => "PC-HYBRID",
                ShellLayoutPolicy::TiledSplit => "2IN1-TOUCH",
                ShellLayoutPolicy::FullscreenStack => "FULL-STACK",
                ShellLayoutPolicy::KioskAutomotiveHmi => "AUTO-HMI",
                ShellLayoutPolicy::Headless => "HEADLESS",
            };
            let badge_w = 110;
            let bx = bot_bar.right().saturating_sub(badge_w + 8);
            scene.solid_rect(
                Rect::new(bx, bot_bar.y + 5, badge_w, bot_bar.h - 10),
                LiberatePalette::STATUS_FOREST,
            );
            scene.text(bx + 10, bot_bar.y + 12, 1, mode_lbl, LiberatePalette::SOFT_CREAM);
        }

        // 4. 中央全螢幕「ALL APPS | WIDGETS」半透明分組色塊總覽（Win 8.1 風格 + 非線性交錯滑入動畫）
        if self.all_apps_open && uw >= 480 && uh >= 320 {
            self.build_all_apps_overview(scene, ux, top_bar.bottom(), uw, bot_bar.y - top_bar.bottom());
        }
    }

    fn build_all_apps_overview<'a>(
        &'a self,
        scene: &mut SceneBuilder<'a>,
        x0: u32,
        y0: u32,
        w: u32,
        h: u32,
    ) {
        let pad_x = (w / 28).max(16);
        let hdr_y = y0 + (h / 26).max(10);
        let title_scale: u8 = if w >= 720 && h >= 460 { 2 } else { 1 };

        // 頂部雙分頁標題：ALL APPS (高亮 + #FFDE59 底線) | WIDGETS (半透明淺薰衣草)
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
        scene.text(x0 + pad_x, hdr_y, title_scale, "ALL APPS", tab1_c);
        let tab1_w = 8 * 9 * (title_scale as u32);
        scene.solid_rect(
            Rect::new(x0 + pad_x, hdr_y + 8 * (title_scale as u32) + 3, tab1_w - 8, 3),
            LiberatePalette::SECONDARY,
        );
        scene.text(
            x0 + pad_x + tab1_w + 24,
            hdr_y,
            title_scale,
            "WIDGETS",
            tab2_c,
        );

        if w >= 720 {
            let wm = "LB Kernel | (C) HKERX";
            let wmw = (wm.len() as u32) * 9;
            scene.text(
                x0 + w - pad_x - wmw,
                hdr_y + 4,
                1,
                wm,
                LiberatePalette::SOFT_CREAM,
            );
        }

        // 計算 4 欄 x 2 列半透明分組色塊網格（間距受 card_gap_spring 動態控制，入場受 ease_out_quart_q16 驅動）
        let gap = (self.card_gap_spring.position_px().max(6).min(28)) as u32;
        let grid_top = hdr_y + 8 * (title_scale as u32) + 16;
        let bottom_nav_h = 44u32;
        let grid_h = h.saturating_sub((grid_top - y0) + bottom_nav_h + 8);
        if grid_h < 120 {
            return;
        }

        let usable_grid_w = w.saturating_sub(pad_x * 2 + gap * 3);
        let col_w = (usable_grid_w / 4).max(80);
        let card_h = (grid_h.saturating_sub(gap)) / 2;
        let slide_offset = lerp_i32_q16(48, 0, self.enter_progress_q16).max(0) as u32;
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

            // 半透明彩色群組底塊（直接透出底下暮光桌布）
            scene.alpha_rect(card_rect, RgbaColor::from_rgb(grp.tint, grp.alpha));

            let is_focused = (gidx as u8) == self.focused_group;
            if is_focused {
                scene.border_rect(card_rect, 2, LiberatePalette::SECONDARY);
            } else {
                scene.border_rect(card_rect, 1, LiberatePalette::SURFACE_MIST);
            }

            // 群組大標題（如 FIND APPS / A / B-E / 7-STROKE）
            let hdr_fg = if is_focused {
                LiberatePalette::SECONDARY
            } else {
                LiberatePalette::PURE_WHITE
            };
            scene.text(cx + 10, cy + 8, 1, grp.title, hdr_fg);
            scene.alpha_rect(
                Rect::new(cx + 8, cy + 20, col_w.saturating_sub(16), 1),
                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 120),
            );

            // 群組內應用程式圖示色塊與名稱
            let row_step = ((card_h.saturating_sub(28)) / 3).max(16).min(30);
            for i in 0..(grp.item_count as usize) {
                let iy = cy + 26 + (i as u32) * row_step;
                if iy + 12 >= card_rect.bottom() {
                    break;
                }
                let (iname, icon_c) = grp.items[i];
                scene.solid_rect(Rect::new(cx + 10, iy, 12, 12), icon_c);
                let max_chars = ((col_w.saturating_sub(32)) / 9) as usize;
                let clipped_len = iname.len().min(max_chars);
                scene.text(
                    cx + 28,
                    iy + 2,
                    1,
                    &iname[..clipped_len],
                    LiberatePalette::PURE_WHITE,
                );
            }
        }

        // 底部橫向捲動軸與左下角 3 顆圓角快捷鍵（主題切換 @ / 返回 < / 桌面主頁 ^）
        let nav_y = y0 + h - bottom_nav_h + 6;
        let track_rect = Rect::new(x0 + pad_x, nav_y, w - pad_x * 2, 10);
        scene.alpha_rect(
            track_rect,
            RgbaColor::from_rgb(LiberatePalette::DEEP_CANVAS, 190),
        );
        scene.border_rect(track_rect, 1, LiberatePalette::SURFACE_MIST);
        let thumb_w = (track_rect.w / 3).max(40);
        let thumb_x = track_rect.x + ((self.focused_group as u32) * (track_rect.w - thumb_w)) / 7;
        scene.solid_rect(
            Rect::new(thumb_x, track_rect.y + 2, thumb_w, 6),
            LiberatePalette::SURFACE_MIST,
        );

        let btn_y = nav_y + 16;
        for (bi, (sym, bg, fg)) in [
            ("@", LiberatePalette::ACCENT_VIOLET, LiberatePalette::PURE_WHITE),
            ("<", LiberatePalette::SECONDARY, LiberatePalette::DEEP_CANVAS),
            ("^", LiberatePalette::SURFACE_MIST, LiberatePalette::DEEP_CANVAS),
        ]
        .iter()
        .enumerate()
        {
            let bx = x0 + pad_x + (bi as u32) * 34;
            scene.solid_rect(Rect::new(bx, btn_y, 26, 18), *bg);
            scene.text(bx + 9, btn_y + 5, 1, sym, *fg);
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
        scene.border_rect(Rect::new(ux, uy, uw, uh), 3, LiberatePalette::ALERT_CRIMSON);

        let banner_h = (uh / 5).max(16).min(72);
        scene.solid_rect(
            Rect::new(ux + 3, uy + 3, uw.saturating_sub(6), banner_h),
            LiberatePalette::ALERT_CRIMSON,
        );
        if uw >= 240 && uh >= 80 {
            let hdr = match self.trusted_overlay.kind {
                TrustedOverlayKind::MdmRemoteLock => "LIBERATE TRUSTED LOCK | MDM ENFORCED",
                TrustedOverlayKind::SafetyCriticalAlert => "LIBERATE SAFETY-CRITICAL HMI OVERLAY",
                _ => "LIBERATE SYSTEM OVERLAY",
            };
            scene.text(ux + 16, uy + 14, 1, hdr, LiberatePalette::PURE_WHITE);
            scene.text(
                ux + 16,
                uy + banner_h + 24,
                1,
                self.trusted_overlay.text_str(),
                LiberatePalette::SECONDARY,
            );
            scene.text(
                ux + 16,
                uy + uh.saturating_sub(24),
                1,
                "LB Kernel Hardware VRAM Epoch Isolated | (C) HKERX",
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
    fn verify_step13a_multi_form_factor_modality_hot_switch_and_headless() {
        // 1. 無螢幕嵌入式組態自動進入 Headless 零繪製模式
        let headless_shell =
            LiberateDesktopShell::new(DisplaySurfaceInfo::headless(), InputModalityMask::empty());
        assert_eq!(headless_shell.layout_policy(), ShellLayoutPolicy::Headless);
        let mut hscene = SceneBuilder::new(LiberatePalette::DEEP_CANVAS);
        headless_shell.build_scene(&mut hscene);
        assert_eq!(hscene.command_count(), 0);

        // 2. 二合一電腦拔除實體鍵盤與滑鼠、僅留觸控時，自動切換 TiledSplit 並以彈簧拉開觸控色塊間距
        let surf = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut shell = LiberateDesktopShell::new(
            surf,
            InputModalityMask::POINTER
                .union(InputModalityMask::HW_KEYBOARD)
                .union(InputModalityMask::TOUCH),
        );
        assert_eq!(shell.layout_policy(), ShellLayoutPolicy::FreeformDesktop);
        assert_eq!(shell.card_gap_px(), 10);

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

        // 3. 車載螢幕距離分級自動鎖定 KioskAutomotiveHmi
        let mut car_surf = DisplaySurfaceInfo::desktop_default(1280, 480, 32);
        car_surf.distance_class = ViewingDistanceClass::AutomotiveDash;
        car_surf.safe_insets = SafeAreaInsets::uniform(8);
        let car_shell =
            LiberateDesktopShell::new(car_surf, InputModalityMask::TOUCH.union(InputModalityMask::ROTARY_DIAL));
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
        // 確認僅頂部 26px 全域選單列被標記為髒矩形，無須全屏重繪
        assert_eq!(dirty.rects().len(), 1);
        assert_eq!(dirty.rects()[0], Rect::new(0, 0, 1024, 26));
    }

    #[test]
    fn verify_step13a_all_apps_translucent_groups_and_mdm_trusted_overlay_lock() {
        let surf = DisplaySurfaceInfo::desktop_default(160, 120, 32);
        let mut shell = LiberateDesktopShell::new(surf, InputModalityMask::NAV_FOCUS);
        let mut dirty = DirtyRegionSet::new(160, 120);
        let mut sink = TestFrameSink::new();

        // 啟動 MDM 遙距鎖屏受信任覆蓋層 -> 頂部橫幅轉為 #EF1C22 警示紅，且一般焦點導航輸入即刻被攔截
        shell.set_trusted_overlay(
            TrustedOverlayMsg::new(
                TrustedOverlayKind::MdmRemoteLock,
                true,
                2,
                "LOCKED BY HKERX MDM",
            ),
            &mut dirty,
        );
        assert!(
            !shell.handle_input(
                InputEventMsg::SemanticNav {
                    action: NavAction::Right
                },
                &mut dirty
            ),
            "MDM Trusted Overlay must block normal shell navigation"
        );

        let mut scene = SceneBuilder::new(LiberatePalette::DEEP_CANVAS);
        shell.build_scene(&mut scene);
        scene.present_dirty(&dirty, &mut sink).unwrap();
        assert_eq!(sink.buf[0], LiberatePalette::ALERT_CRIMSON);
        assert_eq!(sink.buf[6 * 160 + 6], LiberatePalette::ALERT_CRIMSON);
    }
}
