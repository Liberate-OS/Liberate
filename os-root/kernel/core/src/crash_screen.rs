// kernel/core/src/crash_screen.rs
// 階段 26A：Liberate 系統錯誤畫面（軟件故障 / 未知與硬體故障雙模式、核心日誌快照、倒數自動重啟與手動關機回退、連續 3 次啟動失敗進入 Recovery 預留契約）
// 100% 零 unsafe（繼承自 kernel/core 頂層 #![forbid(unsafe_code)]）

use core::fmt::Write;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use kernel_hal::kernel_log;
#[cfg(target_os = "none")]
use kernel_hal::rtc_power::{system_power_action, SystemPowerAction};
use kernel_hal::sync::SpinLock;
#[cfg(target_os = "none")]
use kernel_hal::virtio_mmio_pio::monotonic_micros;
use kernel_hal::{ArchHal, FatalTrapInfo, FatalTrapKind};
#[allow(unused_imports)]
use services_compositor::{measure_styled_text_width, DirtyRegionSet, Rect, SceneBuilder};
use abi::branding::{RgbColor, RgbaColor};
use services_font::{FontFamily, FontWeight, TextStyle};
use services_i18n::LocaleId;

use crate::fb::FRAMEBUFFER_MGR;
use crate::shell_boot::{KernelWcFramebufferSink, WALLPAPER_CACHE};
use crate::virtio_gpu::{
    live_gpu_dimensions, live_gpu_is_active, try_present_scene_to_live_virtio_gpu_crash_safe,
};

/// 軟件故障底色（深藍灰，對應設計草案 #1）
pub const CRASH_BG_SOFTWARE: RgbColor = RgbColor::rgb(0x20, 0x26, 0x2E);
/// 未知或硬體故障底色（中性深灰，對應設計草案 #2）
pub const CRASH_BG_HARDWARE: RgbColor = RgbColor::rgb(0x4D, 0x4D, 0x4D);

/// 連續開機期進入錯誤畫面達此次數後，下一次啟動自動進入 Recovery 模式（階段 26C 實作入口）
pub const RECOVERY_AUTO_BOOT_THRESHOLD: u8 = 3;
/// 自動重新啟動預設倒數秒數
pub const DEFAULT_REBOOT_COUNTDOWN_SECS: u8 = 5;

const MAX_LOG_SNAPSHOT_BYTES: usize = 1536;
const MAX_DISPLAY_LOG_LINES: usize = 7;

static CRASH_SCREEN_IN_PROGRESS: AtomicBool = AtomicBool::new(false);
static ACTIVE_CRASH_LOCALE: AtomicU8 = AtomicU8::new(LocaleId::ZhHk as u8);
static BOOT_STAGE_ACTIVE: AtomicBool = AtomicBool::new(true);
static BOOT_FAIL_STREAK_CACHE: AtomicU8 = AtomicU8::new(0);
static RECOVERY_BOOT_ARMED: AtomicBool = AtomicBool::new(false);

/// 置於 `.bss` 之日誌快照區，避免於 Trap/Panic 有限堆疊上配置大型陣列
static CRASH_LOG_SNAPSHOT_BUF: SpinLock<[u8; MAX_LOG_SNAPSHOT_BYTES]> =
    SpinLock::new([0u8; MAX_LOG_SNAPSHOT_BYTES]);

/// 固定容量堆疊文字緩衝（零動態配置）
struct FixedText<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> FixedText<N> {
    const fn new() -> Self {
        Self {
            buf: [0u8; N],
            len: 0,
        }
    }

    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

impl<const N: usize> Write for FixedText<N> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let bytes = s.as_bytes();
        let avail = N.saturating_sub(self.len);
        let mut take = bytes.len().min(avail);
        while take > 0 && !s.is_char_boundary(take) {
            take -= 1;
        }
        self.buf[self.len..self.len + take].copy_from_slice(&bytes[..take]);
        self.len += take;
        Ok(())
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RebootPhase {
    Countdown(u8),
    RebootingNow,
    ManualPowerCycle,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FatalCrashReport {
    pub kind: FatalTrapKind,
    pub code_name: &'static str,
    pub error_code: u64,
    pub show_log: bool,
}

impl FatalCrashReport {
    pub const fn software(code_name: &'static str, error_code: u64) -> Self {
        Self {
            kind: FatalTrapKind::SoftwareFault,
            code_name,
            error_code,
            show_log: true,
        }
    }

    pub const fn hardware_or_unknown(
        code_name: &'static str,
        error_code: u64,
        show_log: bool,
    ) -> Self {
        Self {
            kind: FatalTrapKind::HardwareOrUnknown,
            code_name,
            error_code,
            show_log,
        }
    }
}

#[inline]
pub fn set_crash_screen_locale(locale: LocaleId) {
    ACTIVE_CRASH_LOCALE.store(locale as u8, Ordering::Release);
}

#[inline]
pub fn crash_screen_locale() -> LocaleId {
    match ACTIVE_CRASH_LOCALE.load(Ordering::Acquire) {
        1 => LocaleId::EnUs,
        2 => LocaleId::KoKr,
        3 => LocaleId::JaJp,
        4 => LocaleId::ZhCn,
        _ => LocaleId::ZhHk,
    }
}

#[inline]
pub fn sync_boot_recovery_state(streak: u8, armed: bool) {
    BOOT_FAIL_STREAK_CACHE.store(streak, Ordering::Release);
    RECOVERY_BOOT_ARMED.store(armed, Ordering::Release);
}

#[inline]
pub fn mark_boot_stage_completed() {
    BOOT_STAGE_ACTIVE.store(false, Ordering::Release);
    BOOT_FAIL_STREAK_CACHE.store(0, Ordering::Release);
    RECOVERY_BOOT_ARMED.store(false, Ordering::Release);
}

/// 作業系統級軟重啟時重置啟動階段標記
#[inline]
pub fn reset_boot_stage_for_warm_restart() {
    BOOT_STAGE_ACTIVE.store(true, Ordering::Release);
}

#[inline]
pub fn is_boot_stage_active() -> bool {
    BOOT_STAGE_ACTIVE.load(Ordering::Acquire)
}

#[inline]
pub fn boot_recovery_status() -> (u8, bool) {
    (
        BOOT_FAIL_STREAK_CACHE.load(Ordering::Acquire),
        RECOVERY_BOOT_ARMED.load(Ordering::Acquire),
    )
}

pub fn record_fatal_boot_failure() -> (u8, bool) {
    if !BOOT_STAGE_ACTIVE.load(Ordering::Acquire) {
        return boot_recovery_status();
    }
    let prev = BOOT_FAIL_STREAK_CACHE.load(Ordering::Acquire);
    let next = prev.saturating_add(1);
    BOOT_FAIL_STREAK_CACHE.store(next, Ordering::Release);
    let armed = next >= RECOVERY_AUTO_BOOT_THRESHOLD;
    if armed {
        RECOVERY_BOOT_ARMED.store(true, Ordering::Release);
    }
    (next, armed)
}

struct CrashStrings {
    left_title: &'static str,
    right_title_sw: &'static str,
    right_title_hw: &'static str,
    log_heading: &'static str,
    log_unavailable: &'static str,
    err_code_prefix: &'static str,
    please_wait: &'static str,
    rebooting_soon: &'static str,
    rebooting_now: &'static str,
    countdown_prefix: &'static str,
    countdown_suffix: &'static str,
    auto_reboot_failed: &'static str,
    manual_power_cycle: &'static str,
    advice_heading: &'static str,
    sw_advice_1: &'static str,
    sw_advice_2: &'static str,
    sw_advice_3: &'static str,
    hw_advice_1: &'static str,
    hw_advice_2: &'static str,
    hw_advice_3: &'static str,
}

const fn strings_for_locale(locale: LocaleId) -> CrashStrings {
    match locale {
        LocaleId::ZhHk => CrashStrings {
            left_title: "抱歉，發生嚴重問題",
            right_title_sw: "系統軟件故障",
            right_title_hw: "故障",
            log_heading: "發生錯誤前的系統紀錄",
            log_unavailable: "無法顯示",
            err_code_prefix: "錯誤代碼: ",
            please_wait: "請稍候",
            rebooting_soon: "我們即將為您重新啟動電腦",
            rebooting_now: "正在為您重新啟動電腦...",
            countdown_prefix: "將於 ",
            countdown_suffix: " 秒後自動重新啟動",
            auto_reboot_failed: "系統無法自動完成重新啟動",
            manual_power_cycle: "請您手動關閉電源並重新啟動電腦",
            advice_heading: "若問題持續，請採取下列措施:",
            sw_advice_1: "把軟件更新或升級至最新版本",
            sw_advice_2: "嘗試使用 Recovery 模式修復系統（連續 3 次啟動失敗將自動進入）",
            sw_advice_3: "瀏覽 https://liberate-os.com/help/ 以獲得支援",
            hw_advice_1: "檢查電腦外觀有否異常，例如漏液、零件鬆脫（尤其 CPU、RAM 和顯示卡）或者有過量塵埃",
            hw_advice_2: "用乾毛巾擦拭電腦的散熱口或散熱風扇",
            hw_advice_3: "瀏覽 https://liberate-os.com/help/ 以獲得支援",
        },
        LocaleId::ZhCn => CrashStrings {
            left_title: "抱歉，发生严重问题",
            right_title_sw: "系统软件故障",
            right_title_hw: "故障",
            log_heading: "发生错误前的系统记录",
            log_unavailable: "无法显示",
            err_code_prefix: "错误代码: ",
            please_wait: "请稍候",
            rebooting_soon: "我们即将为您重新启动电脑",
            rebooting_now: "正在为您重新启动电脑...",
            countdown_prefix: "将在 ",
            countdown_suffix: " 秒后自动重新启动",
            auto_reboot_failed: "系统无法自动完成重新启动",
            manual_power_cycle: "请您手动关闭电源并重新启动电脑",
            advice_heading: "若问题持续，请采取下列措施:",
            sw_advice_1: "将软件更新或升级至最新版本",
            sw_advice_2: "尝试使用 Recovery 模式修复系统（连续 3 次启动失败将自动进入）",
            sw_advice_3: "访问 https://liberate-os.com/help/ 获取支持",
            hw_advice_1: "检查电脑外观是否有异常，例如漏液、部件松动（尤其 CPU、RAM 和显卡）或灰尘过多",
            hw_advice_2: "用干毛巾擦拭电脑的散热口或散热风扇",
            hw_advice_3: "访问 https://liberate-os.com/help/ 获取支持",
        },
        LocaleId::EnUs => CrashStrings {
            left_title: "Sorry, an error occurred",
            right_title_sw: "System Software Fault",
            right_title_hw: "Fault",
            log_heading: "System log prior to the error",
            log_unavailable: "Unavailable",
            err_code_prefix: "Error Code: ",
            please_wait: "Please wait",
            rebooting_soon: "We will restart your computer shortly",
            rebooting_now: "Restarting your computer...",
            countdown_prefix: "Restarting automatically in ",
            countdown_suffix: "s",
            auto_reboot_failed: "Unable to restart automatically",
            manual_power_cycle: "Please power off and restart your computer manually",
            advice_heading: "If the problem persists, please take the following steps:",
            sw_advice_1: "Update or upgrade your software to the latest version",
            sw_advice_2: "Try repairing with Recovery Mode (auto-enters after 3 failed boots)",
            sw_advice_3: "Visit https://liberate-os.com/help/ for support",
            hw_advice_1: "Inspect hardware for leaks, loose components (CPU, RAM, GPU), or excessive dust",
            hw_advice_2: "Wipe vents and cooling fans gently with a dry cloth",
            hw_advice_3: "Visit https://liberate-os.com/help/ for support",
        },
        LocaleId::JaJp => CrashStrings {
            left_title: "申し訳ありません。",
            right_title_sw: "システムソフトウェア障害",
            right_title_hw: "障害",
            log_heading: "エラー発生前のシステム記録",
            log_unavailable: "表示できません",
            err_code_prefix: "エラーコード: ",
            please_wait: "しばらくお待ちください",
            rebooting_soon: "まもなくコンピューターを再起動します",
            rebooting_now: "コンピューターを再起動しています...",
            countdown_prefix: "あと ",
            countdown_suffix: " 秒で自動的に再起動します",
            auto_reboot_failed: "自動的に再起動できませんでした",
            manual_power_cycle: "手動で電源を切り、コンピューターを再起動してください",
            advice_heading: "問題が解決しない場合は、次の対処をお試しください:",
            sw_advice_1: "ソフトウェアを最新バージョンに更新してください",
            sw_advice_2: "Recovery モードで修復をお試しください（3 回連続の起動失敗で自動起動）",
            sw_advice_3: "サポートについては https://liberate-os.com/help/ をご覧ください",
            hw_advice_1: "液漏れ、部品（CPU・RAM・GPU）の緩み、ほこりの蓄積がないか確認してください",
            hw_advice_2: "乾いた布で通気口や冷却ファンを拭いてください",
            hw_advice_3: "サポートについては https://liberate-os.com/help/ をご覧ください",
        },
        LocaleId::KoKr => CrashStrings {
            left_title: "죄송합니다.",
            right_title_sw: "시스템 소프트웨어 오류",
            right_title_hw: "오류",
            log_heading: "오류 발생 전 시스템 기록",
            log_unavailable: "표시할 수 없음",
            err_code_prefix: "오류 코드: ",
            please_wait: "잠시만 기다려 주십시오",
            rebooting_soon: "곧 컴퓨터를 다시 시작합니다",
            rebooting_now: "컴퓨터를 다시 시작하는 중...",
            countdown_prefix: "",
            countdown_suffix: "초 후 자동으로 다시 시작합니다",
            auto_reboot_failed: "자동으로 다시 시작할 수 없습니다",
            manual_power_cycle: "전원을 수동으로 끈 다음 컴퓨터를 다시 시작해 주십시오",
            advice_heading: "문제가 지속되면 다음 조치를 취하십시오:",
            sw_advice_1: "소프트웨어를 최신 버전으로 업데이트하십시오",
            sw_advice_2: "Recovery 모드로 복구를 시도하십시오 (3회 연속 부팅 실패 시 자동 진입)",
            sw_advice_3: "지원을 받으려면 https://liberate-os.com/help/ 를 방문하십시오",
            hw_advice_1: "누수, 부품(CPU, RAM, GPU) 헐거움 또는 과도한 먼지 등 외관 이상을 확인하십시오",
            hw_advice_2: "마른 천으로 통풍구와 냉각 팬을 닦아 주십시오",
            hw_advice_3: "지원을 받으려면 https://liberate-os.com/help/ 를 방문하십시오",
        },
    }
}

fn measure_text_safe(text: &str, style: TextStyle) -> u32 {
    let measured = measure_styled_text_width(text, style);
    if measured > 0 {
        measured
    } else {
        let mut est = 0u32;
        for ch in text.chars() {
            est += if ch.is_ascii() {
                ((style.size_px as u32) * 6 + 9) / 10
            } else {
                style.size_px as u32
            };
        }
        est
    }
}

/// 若左右標題總寬超出可用寬度，自動逐步縮小字號避免重疊
fn fit_style_for_pair(
    base: TextStyle,
    left: &str,
    right: &str,
    max_total_w: u32,
    min_size_px: u8,
) -> TextStyle {
    let mut style = base;
    while style.size_px > min_size_px {
        let total = measure_text_safe(left, style)
            .saturating_add(measure_text_safe(right, style));
        if total <= max_total_w {
            break;
        }
        style.size_px = style.size_px.saturating_sub(2).max(min_size_px);
        style.line_height = style.size_px.saturating_add(4).min(36);
    }
    style
}

/// 若單行主標語超出可用寬度，自動逐步縮小字號避免左右裁切
fn fit_style_for_single(
    base: TextStyle,
    text: &str,
    max_w: u32,
    min_size_px: u8,
) -> TextStyle {
    let mut style = base;
    while style.size_px > min_size_px {
        if measure_text_safe(text, style) <= max_w {
            break;
        }
        style.size_px = style.size_px.saturating_sub(2).max(min_size_px);
        style.line_height = style.size_px.saturating_add(4).min(36);
    }
    style
}

fn truncate_line_to_width(line: &str, style: TextStyle, max_w: u32) -> &str {
    if measure_styled_text_width(line, style) <= max_w {
        return line;
    }
    let mut end = line.len();
    while end > 0 {
        end -= 1;
        while end > 0 && !line.is_char_boundary(end) {
            end -= 1;
        }
        if measure_styled_text_width(&line[..end], style) <= max_w {
            return &line[..end];
        }
    }
    ""
}

/// 建構完整系統錯誤畫面場景（支援軟件故障／未知與硬體故障雙模式、倒數重啟及手動重啟回退）
#[inline(never)]
pub fn build_crash_screen_scene<'a>(
    scene: &mut SceneBuilder<'a>,
    w: u32,
    h: u32,
    report: &FatalCrashReport,
    locale: LocaleId,
    phase: RebootPhase,
    log_snapshot: Option<&'a str>,
    err_code_line: &'a str,
    countdown_line: &'a str,
) {
    let st = strings_for_locale(locale);
    let compact = w < 800 || h < 540;

    let margin_x = (w / 28).clamp(16, 40);
    let top_y = (h / 26).clamp(14, 30);

    // 嚴格遵守 services_font MAX_GLYPH_W/H = 36 上限，避免字形裁切
    let title_style = TextStyle {
        family: FontFamily::UiSans,
        weight: FontWeight::Bold,
        size_px: if compact { 22 } else { 32 },
        line_height: if compact { 28 } else { 36 },
    };
    let brand_style = TextStyle {
        family: FontFamily::UiSans,
        weight: FontWeight::Bold,
        size_px: if compact { 18 } else { 24 },
        line_height: if compact { 22 } else { 28 },
    };
    let sub_style = TextStyle {
        family: FontFamily::UiSans,
        weight: FontWeight::Regular,
        size_px: if compact { 14 } else { 17 },
        line_height: if compact { 18 } else { 22 },
    };
    let code_style = TextStyle {
        family: FontFamily::UiSans,
        weight: FontWeight::Regular,
        size_px: if compact { 13 } else { 17 },
        line_height: if compact { 18 } else { 22 },
    };
    let log_style = TextStyle {
        family: FontFamily::Mono,
        weight: FontWeight::Regular,
        size_px: if compact { 11 } else { 13 },
        line_height: if compact { 15 } else { 18 },
    };
    let center_style = TextStyle {
        family: FontFamily::UiSans,
        weight: FontWeight::Bold,
        size_px: if compact { 21 } else { 30 },
        line_height: if compact { 26 } else { 36 },
    };
    let center_sub_style = TextStyle {
        family: FontFamily::UiSans,
        weight: FontWeight::Regular,
        size_px: if compact { 14 } else { 18 },
        line_height: if compact { 20 } else { 24 },
    };
    let advice_style = TextStyle {
        family: FontFamily::UiSans,
        weight: FontWeight::Regular,
        size_px: if compact { 12 } else { 15 },
        line_height: if compact { 18 } else { 22 },
    };

    let white = RgbaColor::rgba(0xFF, 0xFF, 0xFF, 0xFF);
    let soft_white = RgbaColor::rgba(0xE8, 0xEC, 0xF2, 0xFF);
    let log_fg = RgbaColor::rgba(0xDC, 0xE2, 0xEC, 0xFF);
    let muted_white = RgbaColor::rgba(0xD5, 0xDC, 0xE6, 0xFF);

    // 1. 頂部左右標題（自動確保左右保留最小呼吸間距，杜絕跨語系重疊）
    let right_title = match report.kind {
        FatalTrapKind::SoftwareFault => st.right_title_sw,
        FatalTrapKind::HardwareOrUnknown => st.right_title_hw,
    };
    let usable_w = w.saturating_sub(margin_x * 2);
    let header_gap: u32 = if compact { 18 } else { 32 };
    let title_style = fit_style_for_pair(
        title_style,
        st.left_title,
        right_title,
        usable_w.saturating_sub(header_gap),
        16,
    );
    scene.text_styled(margin_x, top_y, title_style, st.left_title, white);
    let rt_w = measure_text_safe(right_title, title_style);
    let rt_x = w.saturating_sub(margin_x + rt_w);
    scene.text_styled(rt_x, top_y, title_style, right_title, white);

    // 2. 右欄系統版本與錯誤代碼（右對齊）
    let right_block_y = top_y + (title_style.line_height as u32) + if compact { 14 } else { 22 };
    let ver_top = "Liberate v0.1.27";
    let ver_top_w = measure_styled_text_width(ver_top, brand_style);
    scene.text_styled(
        w.saturating_sub(margin_x + ver_top_w),
        right_block_y,
        brand_style,
        ver_top,
        white,
    );

    let ver_sub = "LB Kernel v0.1.27";
    let ver_sub_y = right_block_y + (brand_style.line_height as u32) + 4;
    let ver_sub_w = measure_styled_text_width(ver_sub, sub_style);
    scene.text_styled(
        w.saturating_sub(margin_x + ver_sub_w),
        ver_sub_y,
        sub_style,
        ver_sub,
        soft_white,
    );

    let err_y = ver_sub_y + (sub_style.line_height as u32) + if compact { 22 } else { 42 };
    let err_w = measure_styled_text_width(err_code_line, code_style);
    scene.text_styled(
        w.saturating_sub(margin_x + err_w),
        err_y,
        code_style,
        err_code_line,
        white,
    );

    // 3. 左欄：發生錯誤前的系統紀錄
    let log_heading_y = right_block_y;
    scene.text_styled(margin_x, log_heading_y, sub_style, st.log_heading, white);
    let mut cur_log_y = log_heading_y + (sub_style.line_height as u32) + 10;
    let max_log_w = (w * 56 / 100).saturating_sub(margin_x);
    let mut drew_any_log = false;

    if report.show_log {
        if let Some(snap) = log_snapshot {
            for line in snap.lines().take(MAX_DISPLAY_LOG_LINES) {
                let t = line.trim_end();
                if t.is_empty() {
                    continue;
                }
                let fit = truncate_line_to_width(t, log_style, max_log_w);
                if !fit.is_empty() {
                    scene.text_styled(margin_x, cur_log_y, log_style, fit, log_fg);
                    cur_log_y += log_style.line_height as u32;
                    drew_any_log = true;
                }
            }
        }
    }
    if !drew_any_log {
        scene.text_styled(margin_x, cur_log_y, advice_style, st.log_unavailable, soft_white);
    }

    // 4. 畫面正中：自動重啟倒數 或 手動關閉電源提示
    let center_y = (h * 47 / 100).max(cur_log_y + 24);
    match phase {
        RebootPhase::Countdown(_) => {
            let c_style = fit_style_for_single(center_style, st.rebooting_soon, usable_w, 18);
            let w1 = measure_text_safe(st.please_wait, c_style);
            scene.text_styled(
                w.saturating_sub(w1) / 2,
                center_y,
                c_style,
                st.please_wait,
                white,
            );
            let y2 = center_y + (c_style.line_height as u32) + 10;
            let w2 = measure_text_safe(st.rebooting_soon, c_style);
            scene.text_styled(
                w.saturating_sub(w2) / 2,
                y2,
                c_style,
                st.rebooting_soon,
                white,
            );
            if !countdown_line.is_empty() {
                let y3 = y2 + (c_style.line_height as u32) + 14;
                let w3 = measure_text_safe(countdown_line, center_sub_style);
                scene.text_styled(
                    w.saturating_sub(w3) / 2,
                    y3,
                    center_sub_style,
                    countdown_line,
                    muted_white,
                );
            }
        }
        RebootPhase::RebootingNow => {
            let c_style = fit_style_for_single(center_style, st.rebooting_now, usable_w, 18);
            let w1 = measure_text_safe(st.please_wait, c_style);
            scene.text_styled(
                w.saturating_sub(w1) / 2,
                center_y,
                c_style,
                st.please_wait,
                white,
            );
            let y2 = center_y + (c_style.line_height as u32) + 10;
            let w2 = measure_text_safe(st.rebooting_now, c_style);
            scene.text_styled(
                w.saturating_sub(w2) / 2,
                y2,
                c_style,
                st.rebooting_now,
                white,
            );
        }
        RebootPhase::ManualPowerCycle => {
            let c_style = fit_style_for_single(center_style, st.manual_power_cycle, usable_w, 18);
            let w1 = measure_text_safe(st.auto_reboot_failed, center_sub_style);
            scene.text_styled(
                w.saturating_sub(w1) / 2,
                center_y,
                center_sub_style,
                st.auto_reboot_failed,
                muted_white,
            );
            let y2 = center_y + (center_sub_style.line_height as u32) + 12;
            let w2 = measure_text_safe(st.manual_power_cycle, c_style);
            scene.text_styled(
                w.saturating_sub(w2) / 2,
                y2,
                c_style,
                st.manual_power_cycle,
                white,
            );
        }
    }

    // 5. 左下：排錯措施清單
    let advice_base_y = (h * 73 / 100).min(h.saturating_sub(if compact { 106 } else { 138 }));
    scene.text_styled(margin_x, advice_base_y, advice_style, st.advice_heading, white);

    let items: [&str; 3] = match report.kind {
        FatalTrapKind::SoftwareFault => [st.sw_advice_1, st.sw_advice_2, st.sw_advice_3],
        FatalTrapKind::HardwareOrUnknown => [st.hw_advice_1, st.hw_advice_2, st.hw_advice_3],
    };
    let mut item_y = advice_base_y + (advice_style.line_height as u32) + 8;
    let bullet_indent = if compact { 16 } else { 20 };
    let dot_size = if compact { 4 } else { 5 };
    let max_adv_w = w.saturating_sub(margin_x * 2 + bullet_indent);

    for item in items {
        let dot_y = item_y + ((advice_style.line_height as u32).saturating_sub(dot_size)) / 2;
        let _ = (dot_y, dot_size);
        scene.rounded_rect(
            Rect::new(margin_x + 4, dot_y, dot_size, dot_size),
            (dot_size / 2) as u16,
            soft_white,
        );
        let fit = truncate_line_to_width(item, advice_style, max_adv_w);
        scene.text_styled(
            margin_x + bullet_indent,
            item_y,
            advice_style,
            fit,
            soft_white,
        );
        item_y += (advice_style.line_height as u32) + 4;
    }
}

fn format_error_code_line(report: &FatalCrashReport, locale: LocaleId) -> FixedText<96> {
    let st = strings_for_locale(locale);
    let mut out = FixedText::<96>::new();
    let _ = write!(out, "{}", st.err_code_prefix);
    match report.kind {
        FatalTrapKind::SoftwareFault => {
            if !report.code_name.is_empty() {
                let _ = write!(out, "{}", report.code_name);
            } else {
                let _ = write!(out, "0x{:08X}", report.error_code as u32);
            }
        }
        FatalTrapKind::HardwareOrUnknown => {
            let _ = write!(
                out,
                "0x{:08X} ({})",
                report.error_code as u32,
                if report.code_name.is_empty() {
                    "Unknown Error"
                } else {
                    report.code_name
                }
            );
        }
    }
    out
}

fn format_countdown_line(secs: u8, locale: LocaleId) -> FixedText<64> {
    let st = strings_for_locale(locale);
    let mut out = FixedText::<64>::new();
    let _ = write!(out, "{}{}{}", st.countdown_prefix, secs, st.countdown_suffix);
    out
}

/// 透過崩潰安全直刷路徑向線性幀緩衝或 VirtIO-GPU 輸出單幀（僅使用 `try_lock`，永不死鎖）
#[inline(never)]
pub fn present_crash_scene_direct<H: ArchHal>(scene: &SceneBuilder<'_>, w: u32, h: u32) -> bool {
    let mut dirty = DirtyRegionSet::new(w, h);
    dirty.mark_full();

    if live_gpu_is_active() {
        if let Some(mut cache) = WALLPAPER_CACHE.try_lock() {
            if try_present_scene_to_live_virtio_gpu_crash_safe::<H>(scene, &dirty, &mut cache)
                .is_ok()
            {
                return true;
            }
        }
    }

    if let Some(fbm) = FRAMEBUFFER_MGR.try_lock() {
        if fbm.is_mapped() {
            let mut sink = KernelWcFramebufferSink::<H>::new(&fbm);
            return scene.present_dirty(&dirty, &mut sink).is_ok();
        }
    }

    false
}

/// 取得當前可用顯示裝置解析度（無死鎖）
pub fn probe_crash_display_dims() -> Option<(u32, u32)> {
    if live_gpu_is_active() {
        if let Some(dims) = live_gpu_dimensions() {
            if dims.0 >= 160 && dims.1 >= 120 {
                return Some(dims);
            }
        }
    }
    if let Some(fbm) = FRAMEBUFFER_MGR.try_lock() {
        if fbm.is_mapped() {
            let info = fbm.info();
            if info.width >= 160 && info.height >= 120 {
                return Some((info.width, info.height));
            }
        }
    }
    None
}

#[cfg(target_os = "none")]
fn wait_one_second_bounded() {
    let t0 = monotonic_micros();
    let mut spins = 0u32;
    while monotonic_micros().saturating_sub(t0) < 1_000_000 && spins < 24_000_000 {
        core::hint::spin_loop();
        spins += 1;
    }
}

/// 執行完整系統錯誤畫面流程（由呼叫端提供刷幀閉包，方便桌面受控測試優先走 `sys-gpud`，真實 Panic 走崩潰安全直刷）
#[inline(never)]
pub fn run_fatal_screen_with_presenter<H: ArchHal, F>(
    report: &FatalCrashReport,
    mut present_fn: F,
) where
    F: FnMut(&SceneBuilder<'_>, u32, u32) -> bool,
{
    if CRASH_SCREEN_IN_PROGRESS.swap(true, Ordering::AcqRel) {
        H::debug_write_str("[FATAL] Re-entrant fatal error detected; halting immediately.\n");
        #[cfg(target_os = "none")]
        {
            H::timer_stop();
            loop {
                H::wait_for_interrupt();
            }
        }
        #[cfg(not(target_os = "none"))]
        return;
    }

    let (streak, armed) = record_fatal_boot_failure();
    if armed {
        H::debug_write_str(
            "[RECOVERY-HOOK] Consecutive boot failures reached 3/3; Recovery auto-boot armed (Stage 26C reserved).\n",
        );
    } else if streak > 0 {
        H::debug_write_str("[RECOVERY-HOOK] Recorded boot-stage fatal error streak.\n");
    }

    let locale = crash_screen_locale();
    let err_line = format_error_code_line(report, locale);
    let bg = match report.kind {
        FatalTrapKind::SoftwareFault => CRASH_BG_SOFTWARE,
        FatalTrapKind::HardwareOrUnknown => CRASH_BG_HARDWARE,
    };

    let snap_len = if report.show_log {
        if let Some(mut snap_guard) = CRASH_LOG_SNAPSHOT_BUF.try_lock() {
            kernel_log::snapshot_tail_lines(&mut *snap_guard, MAX_DISPLAY_LOG_LINES).unwrap_or(0)
        } else {
            0
        }
    } else {
        0
    };

    let dims = probe_crash_display_dims();

    let render_phase = |phase: RebootPhase, present: &mut F| {
        let Some((w, h)) = dims else {
            return;
        };
        let cd_line = match phase {
            RebootPhase::Countdown(s) => format_countdown_line(s, locale),
            _ => FixedText::<64>::new(),
        };
        let snap_guard = CRASH_LOG_SNAPSHOT_BUF.try_lock();
        let snap_str = snap_guard.as_ref().and_then(|g| {
            if snap_len > 0 {
                core::str::from_utf8(&g[..snap_len]).ok()
            } else {
                None
            }
        });
        let mut scene = SceneBuilder::with_capacity(bg, 40);
        build_crash_screen_scene(
            &mut scene,
            w,
            h,
            report,
            locale,
            phase,
            snap_str,
            err_line.as_str(),
            cd_line.as_str(),
        );
        let _ = present(&scene, w, h);
    };

    #[cfg(target_os = "none")]
    {
        for sec in (1..=DEFAULT_REBOOT_COUNTDOWN_SECS).rev() {
            render_phase(RebootPhase::Countdown(sec), &mut present_fn);
            wait_one_second_bounded();
        }
        render_phase(RebootPhase::RebootingNow, &mut present_fn);
        system_power_action(SystemPowerAction::Reboot);

        H::debug_write_str(
            "[FATAL] Automatic reboot unavailable or failed; instructing manual power cycle.\n",
        );
        render_phase(RebootPhase::ManualPowerCycle, &mut present_fn);
        H::timer_stop();
        loop {
            H::wait_for_interrupt();
        }
    }

    #[cfg(not(target_os = "none"))]
    {
        render_phase(RebootPhase::Countdown(DEFAULT_REBOOT_COUNTDOWN_SECS), &mut present_fn);
        render_phase(RebootPhase::ManualPowerCycle, &mut present_fn);
        CRASH_SCREEN_IN_PROGRESS.store(false, Ordering::Release);
    }
}

/// 供 `#[panic_handler]` 直接呼叫之核心軟體故障畫面入口（永不返回）
#[inline(never)]
pub fn trigger_kernel_panic_screen<H: ArchHal>() -> ! {
    let report = FatalCrashReport::software("KERNEL_PANIC", 0xDEAD_0001);
    run_fatal_screen_with_presenter::<H, _>(&report, |scene, w, h| {
        present_crash_scene_direct::<H>(scene, w, h)
    });
    loop {
        H::wait_for_interrupt();
    }
}

fn hal_fatal_trap_entry<H: ArchHal>(info: &FatalTrapInfo) -> ! {
    let report = FatalCrashReport {
        kind: info.kind,
        code_name: info.code_name,
        error_code: info.error_code,
        show_log: true,
    };
    run_fatal_screen_with_presenter::<H, _>(&report, |scene, w, h| {
        present_crash_scene_direct::<H>(scene, w, h)
    });
    loop {
        H::wait_for_interrupt();
    }
}

/// 註冊跨架構 HAL 未處理致命異常回呼至系統錯誤畫面
pub fn install_fatal_trap_hook<H: ArchHal>() {
    kernel_hal::register_fatal_trap_hook(hal_fatal_trap_entry::<H>);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_step26a_crash_screen_dual_modes_and_manual_reboot_fallback() {
        kernel_log::clear();
        kernel_log::record_str("[READY] Trap vectors, 17 syscalls & PMM initialized.\n");
        kernel_log::record_str("[DBG] TLB-SPIN va=0x00408ff8 exec=true wr=false cnt=5000\n");

        let mut snap = [0u8; 512];
        let n = kernel_log::snapshot_tail_lines(&mut snap, 5).expect("should capture log tail");
        let log_txt = core::str::from_utf8(&snap[..n]).unwrap();
        assert!(log_txt.contains("[READY]"));
        assert!(log_txt.contains("TLB-SPIN"));

        let sw = FatalCrashReport::software("FETCH_ACROSS_BOUNDARY", 0x0004_0062);
        let sw_err = format_error_code_line(&sw, LocaleId::ZhHk);
        assert_eq!(sw_err.as_str(), "錯誤代碼: FETCH_ACROSS_BOUNDARY");
        let cd = format_countdown_line(5, LocaleId::ZhHk);
        assert_eq!(cd.as_str(), "將於 5 秒後自動重新啟動");

        let mut sw_scene = SceneBuilder::with_capacity(CRASH_BG_SOFTWARE, 40);
        build_crash_screen_scene(
            &mut sw_scene,
            1024,
            768,
            &sw,
            LocaleId::ZhHk,
            RebootPhase::Countdown(5),
            Some(log_txt),
            sw_err.as_str(),
            cd.as_str(),
        );

        let hw = FatalCrashReport::hardware_or_unknown("Unknown Error", 0x0000_0000, false);
        let hw_err = format_error_code_line(&hw, LocaleId::ZhHk);
        assert_eq!(hw_err.as_str(), "錯誤代碼: 0x00000000 (Unknown Error)");

        let mut hw_scene = SceneBuilder::with_capacity(CRASH_BG_HARDWARE, 40);
        build_crash_screen_scene(
            &mut hw_scene,
            1024,
            768,
            &hw,
            LocaleId::ZhHk,
            RebootPhase::ManualPowerCycle,
            None,
            hw_err.as_str(),
            "",
        );

        let st = strings_for_locale(LocaleId::ZhHk);
        assert_eq!(st.manual_power_cycle, "請您手動關閉電源並重新啟動電腦");
        assert!(st.sw_advice_2.contains("Recovery"));
        assert!(st.hw_advice_1.contains("漏液"));
    }

    #[test]
    fn verify_step26a_three_boot_failures_arm_recovery_contract() {
        BOOT_STAGE_ACTIVE.store(true, Ordering::Release);
        sync_boot_recovery_state(0, false);

        assert_eq!(record_fatal_boot_failure(), (1, false));
        assert_eq!(record_fatal_boot_failure(), (2, false));
        assert_eq!(record_fatal_boot_failure(), (3, true));
        assert_eq!(boot_recovery_status(), (3, true));

        mark_boot_stage_completed();
        assert!(!is_boot_stage_active());
        assert_eq!(boot_recovery_status(), (0, false));
        assert_eq!(record_fatal_boot_failure(), (0, false));
    }

    #[test]
    fn verify_step26a_all_locales_header_no_overlap() {
        for &locale in &services_i18n::ALL_LOCALES {
            let st = strings_for_locale(locale);
            for (w, h) in [(1024u32, 768u32), (800u32, 600u32)] {
                let compact = w < 800 || h < 540;
                let margin_x = (w / 28).clamp(16, 40);
                let usable_w = w.saturating_sub(margin_x * 2);
                let gap = if compact { 18 } else { 32 };
                let base = TextStyle {
                    family: FontFamily::UiSans,
                    weight: FontWeight::Bold,
                    size_px: if compact { 22 } else { 32 },
                    line_height: if compact { 28 } else { 36 },
                };
                for right in [st.right_title_sw, st.right_title_hw] {
                    let fitted = fit_style_for_pair(base, st.left_title, right, usable_w - gap, 16);
                    let total = measure_text_safe(st.left_title, fitted)
                        + measure_text_safe(right, fitted);
                    assert!(
                        total + gap <= usable_w,
                        "Header overlap for {:?} at {}x{}: total={} gap={} usable={}",
                        locale, w, h, total, gap, usable_w
                    );
                }
            }
        }
        assert_eq!(strings_for_locale(LocaleId::JaJp).left_title, "申し訳ありません。");
    }
}
