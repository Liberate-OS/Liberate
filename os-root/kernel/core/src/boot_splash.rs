// kernel/core/src/boot_splash.rs
// 100% 零 unsafe：繼承自 kernel/core 頂層 #![forbid(unsafe_code)]
// Windows XP 風格純黑開機畫面：
// - 中央精準置中反白 `<< Liberate` 幾何向量鎖定標誌（3.65 : 1）
// - 經典逐格跳動 3 格進度條（Liberate 品牌紫漸層：高光 #634FA2 → 暗部 #363559）

use crate::fb::FRAMEBUFFER_MGR;
#[cfg(not(test))]
use kernel_hal::virtio_mmio_pio::monotonic_micros;
use crate::shell_boot::{KernelWcFramebufferSink, WALLPAPER_CACHE};
use crate::virtio_gpu::{
    live_gpu_dimensions, live_gpu_is_active, present_scene_to_live_virtio_gpu,
};
use abi::branding::{RgbColor, RgbaColor};
use abi::ipc_proto::InputEventMsg;
use core::sync::atomic::{AtomicBool, Ordering};
use kernel_hal::ArchHal;
use services_compositor::{measure_text_width, DirtyRegionSet, Rect, SceneBuilder};
use services_i18n::LocaleId;

const XP_BLACK: RgbColor = RgbColor::rgb(0x00, 0x00, 0x00);

static BOOT_F8_RECOVERY_REQUESTED: AtomicBool = AtomicBool::new(false);

/// 讀取並清除開機期間是否曾按下 F8 進入安裝及修復工具
#[inline]
pub fn take_boot_f8_recovery_requested() -> bool {
    BOOT_F8_RECOVERY_REQUESTED.swap(false, Ordering::AcqRel)
}

/// 供單元測試模擬開機期間按下 F8
#[inline]
pub fn request_boot_f8_recovery() {
    BOOT_F8_RECOVERY_REQUESTED.store(true, Ordering::Release);
}

fn poll_f8_during_boot_splash<H: ArchHal>() -> bool {
    let mut msgs = [InputEventMsg::PointerMove { x: 0, y: 0 }; 16];
    let n = crate::virtio_bus::poll_all_live_virtio_inputs::<H>((0, 0), &mut msgs);
    for msg in &msgs[..n] {
        if let InputEventMsg::KeyInput {
            keycode,
            pressed: true,
            ..
        } = *msg
        {
            if keycode == recovery_repair_wizard::KEY_F8 {
                BOOT_F8_RECOVERY_REQUESTED.store(true, Ordering::Release);
                H::debug_write_str(
                    "[RECOVERY] F8 detected during startup; opening Liberate Setup & Repair.\n",
                );
                return true;
            }
        }
    }
    false
}

// Windows XP 經典膠囊槽與固定離散格網（15 個獨立槽位，每次跳動精準前進 1 格）
const TRACK_W: u32 = 220;
const TRACK_H: u32 = 20;
const SLOT_COUNT: i32 = 15;
const BLOCK_W: u32 = 11;
const BLOCK_H: u32 = 12;
const SLOT_PITCH: u32 = 14; // 11px 方塊 + 3px 間距
const CYCLE_STEPS: i32 = SLOT_COUNT + 4; // 19 拍完整循環（左入 1→2→3，逐格橫移，右出 3→2→1，留空 1 拍）

#[inline]
fn estimate_text_px(s: &str, scale: u8) -> u32 {
    (s.chars().count() as u32) * 8 * (scale.max(1) as u32)
}

#[inline]
pub fn xp_progress_track_rect(w: u32, h: u32) -> Rect {
    let x = w.saturating_sub(TRACK_W) / 2;
    let y = (h * 2 / 3).saturating_sub(TRACK_H / 2).min(h.saturating_sub(68));
    Rect::new(x, y, TRACK_W, TRACK_H)
}

#[inline]
pub fn xp_brand_lockup_rect(w: u32, h: u32) -> Rect {
    let lockup_h = if w >= 900 {
        92u32
    } else if w >= 640 {
        72u32
    } else {
        52u32
    };
    let lockup_w = (lockup_h * 365) / 100;
    let x = w.saturating_sub(lockup_w) / 2;
    let y = (h * 32 / 100).max(28);
    Rect::new(x, y, lockup_w, lockup_h)
}

/// 繪製單格 Liberate 品牌紫立體漸層進度方塊（高光 #634FA2 → 暗部 #363559）
#[inline]
fn draw_xp_purple_block(scene: &mut SceneBuilder<'_>, x: u32, y: u32, idx_in_train: i32) {
    // 依 Windows XP 原作 3 格明暗層次微調尾→中→首之光澤強度，均鎖定於 #363559..#634FA2 品牌紫區間
    let (top_edge, hi_peak, mid_tone, bot_shadow) = match idx_in_train {
        0 => (
            RgbaColor::rgba(0x41, 0x3B, 0x6B, 0xFF),
            RgbaColor::rgba(0x52, 0x45, 0x87, 0xFF),
            RgbaColor::rgba(0x42, 0x3C, 0x6C, 0xFF),
            RgbaColor::rgba(0x36, 0x35, 0x59, 0xFF),
        ),
        1 => (
            RgbaColor::rgba(0x49, 0x40, 0x79, 0xFF),
            RgbaColor::rgba(0x5B, 0x4A, 0x95, 0xFF),
            RgbaColor::rgba(0x49, 0x40, 0x78, 0xFF),
            RgbaColor::rgba(0x36, 0x35, 0x59, 0xFF),
        ),
        _ => (
            RgbaColor::rgba(0x50, 0x44, 0x85, 0xFF),
            RgbaColor::rgba(0x63, 0x4F, 0xA2, 0xFF), // 品牌主高光 #634FA2
            RgbaColor::rgba(0x4D, 0x42, 0x7E, 0xFF),
            RgbaColor::rgba(0x36, 0x35, 0x59, 0xFF), // 品牌深暗部 #363559
        ),
    };

    // 圓角底塊（#363559）搭配由上至下立體高光層帶
    scene.rounded_rect(Rect::new(x, y, BLOCK_W, BLOCK_H), 2, bot_shadow);
    scene.alpha_rect(Rect::new(x + 1, y, BLOCK_W - 2, 2), top_edge);
    scene.alpha_rect(Rect::new(x, y + 2, BLOCK_W, 4), hi_peak);
    scene.alpha_rect(Rect::new(x, y + 6, BLOCK_W, 3), mid_tone);
    scene.alpha_rect(Rect::new(x + 1, y + 9, BLOCK_W - 2, 2), bot_shadow);
}

/// 建構單幀 Windows XP 風格 Liberate 開機畫面（`step` 為離散逐格拍點）
pub fn build_xp_boot_splash_scene(scene: &mut SceneBuilder<'_>, w: u32, h: u32, step: u32) {
    // 1. 中央精準置中純白 `<< Liberate` 幾何向量標誌（與下方進度槽嚴格同軸）
    let lockup = xp_brand_lockup_rect(w, h);
    scene.liberate_lockup(lockup, RgbaColor::rgba(0xFF, 0xFF, 0xFF, 0xFF));

    // 2. Windows XP 膠囊進度槽（2px 圓角銀灰邊框 + 純黑內槽）
    let track = xp_progress_track_rect(w, h);
    scene.rounded_rect(track, 5, RgbaColor::rgba(0x88, 0x8C, 0x98, 0xFF));
    scene.rounded_rect(
        Rect::new(
            track.x + 2,
            track.y + 2,
            track.w.saturating_sub(4),
            track.h.saturating_sub(4),
        ),
        3,
        RgbaColor::rgba(0x00, 0x00, 0x00, 0xFF),
    );

    // 3. 逐格離散跳動之 3 格品牌紫方塊（15 槽位精準對齊，絕無生硬像素微滑）
    let slots_span = ((SLOT_COUNT as u32) * SLOT_PITCH).saturating_sub(SLOT_PITCH - BLOCK_W);
    let inner_x0 = track.x + (TRACK_W.saturating_sub(slots_span)) / 2;
    let by = track.y + (TRACK_H.saturating_sub(BLOCK_H)) / 2;

    let head_slot = (step as i32) % CYCLE_STEPS;
    for idx in 0..3i32 {
        let slot = head_slot - (2 - idx);
        if (0..SLOT_COUNT).contains(&slot) {
            let bx = inner_x0 + (slot as u32) * SLOT_PITCH;
            draw_xp_purple_block(scene, bx, by, idx);
        }
    }

    // 4. 左右底角極簡標示（比照 Windows XP 開機畫面版面）
    if h >= 200 {
        let foot_y = h.saturating_sub(34);
        scene.text_rgba(
            28,
            foot_y,
            1,
            "Copyright (C) HKERX",
            RgbaColor::rgba(0x74, 0x78, 0x8A, 0xFF),
        );
        let kernel_lbl = "LB Kernel v0.1.27";
        let kw = estimate_text_px(kernel_lbl, 1);
        scene.text_rgba(
            w.saturating_sub(kw + 28),
            foot_y,
            1,
            kernel_lbl,
            RgbaColor::rgba(0x94, 0x99, 0xAD, 0xFF),
        );
    }
}

/// 繪製單幀開機畫面（首幀全畫面，後續每格僅局部刷新進度槽髒矩形）
#[inline(never)]
pub fn render_xp_boot_splash_frame<H: ArchHal>(step: u32, full_screen: bool) -> bool {
    let use_gpu = live_gpu_is_active();
    let (w, h) = if use_gpu {
        let Some(dims) = live_gpu_dimensions() else {
            return false;
        };
        dims
    } else {
        let fbm = FRAMEBUFFER_MGR.lock();
        if !fbm.is_mapped() {
            return false;
        }
        let info = fbm.info();
        (info.width, info.height)
    };
    if w < 160 || h < 120 {
        return false;
    }

    let mut scene = SceneBuilder::new(XP_BLACK);
    build_xp_boot_splash_scene(&mut scene, w, h, step);

    let mut dirty = DirtyRegionSet::new(w, h);
    if full_screen {
        dirty.mark_full();
    } else {
        dirty.mark_dirty(xp_progress_track_rect(w, h));
    }

    if use_gpu {
        let mut cache = WALLPAPER_CACHE.lock();
        return present_scene_to_live_virtio_gpu::<H>(&scene, &dirty, &mut cache).is_ok();
    }

    let fbm = FRAMEBUFFER_MGR.lock();
    if !fbm.is_mapped() {
        return false;
    }
    let mut sink = KernelWcFramebufferSink::<H>::new(&fbm);
    let mut cache = WALLPAPER_CACHE.lock();
    scene
        .present_dirty_with_cache(&dirty, &mut sink, &mut cache)
        .is_ok()
}

/// 載入期間即時推進開機畫面（依真實初始化階段映射至進度槽拍點，不阻塞空等）
#[inline(never)]
pub fn advance_xp_boot_splash_stage<H: ArchHal>(stage_step: u32, full_screen: bool) {
    if BOOT_F8_RECOVERY_REQUESTED.load(Ordering::Acquire) {
        return;
    }
    let _ = poll_f8_during_boot_splash::<H>();
    let _ = render_xp_boot_splash_frame::<H>(stage_step, full_screen);
}

/// 進入桌面主迴圈前播放經典逐格跳動進度動畫（95ms／格，完整走過一輪 19 拍約 1.8 秒）
#[inline(never)]
pub fn play_xp_boot_splash_transition<H: ArchHal>() {
    let _ = poll_f8_during_boot_splash::<H>();
    if !render_xp_boot_splash_frame::<H>(0, true) {
        return;
    }
    if BOOT_F8_RECOVERY_REQUESTED.load(Ordering::Acquire) {
        return;
    }

    #[cfg(not(test))]
    {
        for step in 1..=(CYCLE_STEPS as u32) {
            let t0 = monotonic_micros();
            let mut spins = 0u32;
            while monotonic_micros().saturating_sub(t0) < 95_000 && spins < 6_000_000 {
                if (spins & 0x0FFF) == 0 && poll_f8_during_boot_splash::<H>() {
                    return;
                }
                core::hint::spin_loop();
                spins += 1;
            }
            if poll_f8_during_boot_splash::<H>() {
                return;
            }
            let _ = render_xp_boot_splash_frame::<H>(step, false);
        }
    }

    #[cfg(test)]
    {
        let _ = render_xp_boot_splash_frame::<H>(5, false);
    }
}


/// 依目前系統語系取得安全關機提示字串（繁體中文預設為「你現在可以放心關機」）
#[inline]
pub const fn safe_power_off_message(locale: LocaleId) -> &'static str {
    match locale {
        LocaleId::ZhHk => "你現在可以放心關機",
        LocaleId::ZhCn => "你现在可以放心关机",
        LocaleId::EnUs => "It is now safe to turn off your computer.",
        LocaleId::JaJp => "コンピューターの電源を切る準備ができました",
        LocaleId::KoKr => "이제 컴퓨터의 전원을 끄셔도 안전합니다",
    }
}

/// 計算安全關機提示文字於畫面下方三分一處之置中起點與縮放倍率
#[inline]
pub fn safe_power_off_text_layout(w: u32, h: u32, msg: &str) -> (u32, u32, u8) {
    let scale: u8 = if w >= 640 { 2 } else { 1 };
    let measured_w = measure_text_width(msg, scale);
    let text_w = if measured_w > 0 {
        measured_w
    } else {
        estimate_text_px(msg, scale)
    };
    let est_line_h = 16u32 * (scale as u32);
    let tx = w.saturating_sub(text_w) / 2;
    let ty = (h * 2 / 3)
        .saturating_sub(est_line_h / 2)
        .min(h.saturating_sub(est_line_h + 24));
    (tx, ty, scale)
}

/// 建構「你現在可以放心關機」純黑安全畫面：
/// - 畫面上方三分一：與開機畫面完全同大小同位置之純白 `<< Liberate` 向量標誌
/// - 畫面下方三分一：水平與垂直置中之安全關機提示文字
pub fn build_safe_power_off_scene(scene: &mut SceneBuilder<'_>, w: u32, h: u32, locale: LocaleId) {
    let lockup = xp_brand_lockup_rect(w, h);
    scene.liberate_lockup(lockup, RgbaColor::rgba(0xFF, 0xFF, 0xFF, 0xFF));

    let msg = safe_power_off_message(locale);
    let (tx, ty, scale) = safe_power_off_text_layout(w, h, msg);
    scene.text_rgba(tx, ty, scale, msg, RgbaColor::rgba(0xEC, 0xEE, 0xF5, 0xFF));
}

/// 直接向 VirtIO-GPU 或線性幀緩衝渲染「你現在可以放心關機」全畫面（供無 `sys-gpud` 時後備使用）
#[inline(never)]
pub fn render_safe_power_off_frame<H: ArchHal>(locale: LocaleId) -> bool {
    let use_gpu = live_gpu_is_active();
    let (w, h) = if use_gpu {
        let Some(dims) = live_gpu_dimensions() else {
            return false;
        };
        dims
    } else {
        let fbm = FRAMEBUFFER_MGR.lock();
        if !fbm.is_mapped() {
            return false;
        }
        let info = fbm.info();
        (info.width, info.height)
    };
    if w < 160 || h < 120 {
        return false;
    }

    let mut scene = SceneBuilder::new(XP_BLACK);
    build_safe_power_off_scene(&mut scene, w, h, locale);

    let mut dirty = DirtyRegionSet::new(w, h);
    dirty.mark_full();

    if use_gpu {
        let mut cache = WALLPAPER_CACHE.lock();
        return present_scene_to_live_virtio_gpu::<H>(&scene, &dirty, &mut cache).is_ok();
    }

    let fbm = FRAMEBUFFER_MGR.lock();
    if !fbm.is_mapped() {
        return false;
    }
    let mut sink = KernelWcFramebufferSink::<H>::new(&fbm);
    let mut cache = WALLPAPER_CACHE.lock();
    scene
        .present_dirty_with_cache(&dirty, &mut sink, &mut cache)
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_xp_boot_splash_centered_lockup_and_discrete_purple_steps() {
        let lockup = xp_brand_lockup_rect(1024, 768);
        let track = xp_progress_track_rect(1024, 768);
        // 驗證標誌鎖定框與進度條均精準置中於 x = 512px（誤差 <= 1px）
        let lockup_cx = lockup.x + lockup.w / 2;
        let track_cx = track.x + track.w / 2;
        assert!((lockup_cx as i32 - 512).abs() <= 1);
        assert!((track_cx as i32 - 512).abs() <= 1);
        // 驗證進度條中心位於畫面下方三分一分界線 (768 * 2 / 3 = 512)，且與標誌留有充裕間距
        let track_cy = track.y + track.h / 2;
        assert!((track_cy as i32 - 512).abs() <= 1);
        assert!(track.y >= lockup.y + lockup.h + 150);

        let mut s_empty = SceneBuilder::new(XP_BLACK);
        build_xp_boot_splash_scene(&mut s_empty, 1024, 768, 18); // 循環末拍留空
        let mut s_mid = SceneBuilder::new(XP_BLACK);
        build_xp_boot_splash_scene(&mut s_mid, 1024, 768, 7); // 中段完整 3 格
        assert!(s_mid.command_count() > s_empty.command_count());
    }

    #[test]
    fn verify_safe_power_off_screen_upper_third_logo_and_lower_third_message() {
        let msg = safe_power_off_message(LocaleId::ZhHk);
        assert_eq!(msg, "你現在可以放心關機");

        let lockup = xp_brand_lockup_rect(1024, 768);
        assert_eq!(lockup.h, 92);
        assert_eq!(lockup.y, 768 * 32 / 100);
        assert_eq!(lockup.x, (1024 - lockup.w) / 2);

        let (tx, ty, scale) = safe_power_off_text_layout(1024, 768, msg);
        assert_eq!(scale, 2);
        assert!(ty > lockup.y + lockup.h);
        assert!((ty as i32 - (768 * 2 / 3) as i32).abs() <= 24);
        assert!(tx < 1024);

        let mut scene = SceneBuilder::new(XP_BLACK);
        build_safe_power_off_scene(&mut scene, 1024, 768, LocaleId::ZhHk);
        let _ = scene;
    }
}
