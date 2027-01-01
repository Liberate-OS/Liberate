// services/desktop-shell/src/security_ui.rs
// 階段 25C（Windows Security / Defender 極簡直覺版）：
// 1. 毛玻璃置中頭像登入畫面 + 底部帳戶切換列
// 2. 「系統設定 -> 帳戶與 Liberate ID」置頂分頁 + 彈出式瀏覽器登入視窗 (id.liberate-os.com)
// 3. 「系統設定 -> 隱私與權限」分頁：個別應用程式網絡連線與個人資料夾權限開關
// 4. 「安全中心 (security.lba)」：防毒快速掃描 + 4 項保護狀態 Checklist（未開啟顯示「!」，點擊直達對應設定頁）

extern crate alloc;

use alloc::vec::Vec;
use core::fmt::{self, Write};
use core::hint::black_box;
use core::sync::atomic::{compiler_fence, Ordering};

use abi::branding::{LiberatePalette, RgbaColor};
use abi::ipc_proto::CipherSuiteId;
use services_compositor::{Rect, SceneBuilder};
use services_i18n::LocaleId;

use super::{line_height_for_scale, measure_text_width};
use crate::terminal::evdev_to_ascii;

const EVDEV_ESC: u16 = 1;
const EVDEV_BACKSPACE: u16 = 14;
const EVDEV_TAB: u16 = 15;
const EVDEV_ENTER: u16 = 28;

pub const LOGIN_CARDS_PER_PAGE: usize = 4;
pub const SETTINGS_ACCOUNTS_PER_PAGE: usize = 3;
pub const PRIVACY_APPS_PER_PAGE: usize = 3;
const MAX_PENDING_ACTIONS: usize = 8;

pub const LIBERATE_ID_OAUTH_URL: &str = "https://id.liberate-os.com/oauth2/signin";
pub const LIBERATE_ID_DOMAIN_SUFFIX: &str = "@liberate-os.com";

fn scrub_secret(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        *b = black_box(0u8);
    }
    compiler_fence(Ordering::SeqCst);
}

fn fit_str_to_width<'a>(s: &'a str, max_px: u32) -> &'a str {
    if max_px == 0 || s.is_empty() {
        return "";
    }
    if measure_text_width(s, 1) <= max_px {
        return s;
    }
    let mut end = s.len();
    while end > 0 {
        end -= 1;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        if measure_text_width(&s[..end], 1) <= max_px {
            return &s[..end];
        }
    }
    ""
}

fn draw_centered_text<'a>(
    scene: &mut SceneBuilder<'a>,
    box_rect: Rect,
    scale: u8,
    text: &'a str,
    color: RgbaColor,
) {
    let fitted = if scale == 1 {
        fit_str_to_width(text, box_rect.w.saturating_sub(8))
    } else {
        text
    };
    let tw = measure_text_width(fitted, scale);
    let lh = line_height_for_scale(scale);
    let tx = box_rect.x + box_rect.w.saturating_sub(tw) / 2;
    let ty = box_rect.y + box_rect.h.saturating_sub(lh) / 2;
    scene.text_rgba(tx, ty, scale, fitted, color);
}

/// 繪製像素級向量「綠勾 ✓」或「黃色感歎號 !」圓形狀態徽章（不依賴特殊 Unicode 字型，保證全架構清晰）
fn draw_protection_badge<'a>(
    scene: &mut SceneBuilder<'a>,
    rect: Rect,
    healthy: bool,
    severe: bool,
    alpha: u8,
) {
    let radius = (rect.h / 2) as u16;
    if healthy {
        scene.rounded_rect(rect, radius, RgbaColor::rgba(0x10, 0xB9, 0x81, alpha));
        let cx = rect.x as i32 + (rect.w as i32) / 2;
        let cy = rect.y as i32 + (rect.h as i32) / 2;
        let unit = if rect.w >= 32 { 3u32 } else { 2u32 };
        let fg = RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, alpha);
        let pts: [(i32, i32); 6] = if rect.w >= 32 {
            [(-6, 0), (-4, 2), (-2, 4), (1, 1), (4, -2), (6, -4)]
        } else {
            [(-4, 0), (-2, 2), (-1, 3), (1, 1), (3, -1), (5, -3)]
        };
        for (dx, dy) in pts {
            let px = (cx + dx).max(0) as u32;
            let py = (cy + dy).max(0) as u32;
            scene.alpha_rect(Rect::new(px, py, unit, unit), fg);
        }
    } else {
        let bg = if severe {
            RgbaColor::from_rgb(LiberatePalette::ALERT_CRIMSON, alpha)
        } else {
            RgbaColor::rgba(0xF5, 0x9E, 0x0B, alpha)
        };
        let fg = if severe {
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, alpha)
        } else {
            RgbaColor::from_rgb(LiberatePalette::DEEP_CANVAS, alpha)
        };
        scene.rounded_rect(rect, radius, bg);
        let bw = if rect.w >= 32 { 4u32 } else { 3u32 };
        let stem_h = if rect.h >= 32 { 11u32 } else { 8u32 };
        let gap_h = if rect.h >= 32 { 3u32 } else { 2u32 };
        let total_h = stem_h + gap_h + bw;
        let sx = rect.x + rect.w.saturating_sub(bw) / 2;
        let sy = rect.y + rect.h.saturating_sub(total_h) / 2;
        scene.alpha_rect(Rect::new(sx, sy, bw, stem_h), fg);
        scene.alpha_rect(Rect::new(sx, sy + stem_h + gap_h, bw, bw), fg);
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct UiLabel<const N: usize> {
    buf: [u8; N],
    len: u8,
}

impl<const N: usize> Default for UiLabel<N> {
    fn default() -> Self {
        Self::empty()
    }
}

impl<const N: usize> UiLabel<N> {
    pub const fn empty() -> Self {
        Self {
            buf: [0u8; N],
            len: 0,
        }
    }

    pub fn clear(&mut self) {
        self.len = 0;
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn set_str(&mut self, s: &str) {
        self.buf.fill(0);
        let b = s.as_bytes();
        let mut take = b.len().min(N).min(u8::MAX as usize);
        while take > 0 && core::str::from_utf8(&b[..take]).is_err() {
            take -= 1;
        }
        self.buf[..take].copy_from_slice(&b[..take]);
        self.len = take as u8;
    }

    pub fn as_str(&self) -> &str {
        let n = (self.len as usize).min(N);
        core::str::from_utf8(&self.buf[..n]).unwrap_or("")
    }
}

impl<const N: usize> Write for UiLabel<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let cur = (self.len as usize).min(N);
        let rem = N.saturating_sub(cur);
        if rem == 0 {
            return Ok(());
        }
        let b = s.as_bytes();
        let mut take = b.len().min(rem);
        while take > 0 && core::str::from_utf8(&b[..take]).is_err() {
            take -= 1;
        }
        if take > 0 {
            self.buf[cur..cur + take].copy_from_slice(&b[..take]);
            self.len = (cur + take).min(u8::MAX as usize) as u8;
        }
        Ok(())
    }
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum UiAccountAuthority {
    Local = 1,
    DirectoryAdLdap = 2,
    FederatedSso = 3,
    Guest = 4,
}

impl UiAccountAuthority {
    pub const fn badge_str(self) -> &'static str {
        match self {
            Self::Local => "Local",
            Self::DirectoryAdLdap => "AD/LDAP",
            Self::FederatedSso => "SSO",
            Self::Guest => "Guest",
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ShellAccountEntry {
    pub principal_id: [u8; 16],
    pub posix_uid: u32,
    pub authority: UiAccountAuthority,
    pub is_admin: bool,
    pub password_required: bool,
    pub auto_login: bool,
    pub developer_mode: bool,
    pub preferred_cipher: CipherSuiteId,
    pub avatar_color_idx: u8,
    pub liberate_id_linked: bool,
    pub username: UiLabel<32>,
    pub display_name: UiLabel<48>,
    pub password_hint: UiLabel<40>,
    pub home_dir: UiLabel<48>,
    pub liberate_id_handle: UiLabel<48>,
    pub domain_realm: UiLabel<48>,
    pub initial_label: UiLabel<4>,
    pub summary_line: UiLabel<96>,
    pub summary_line_zh: UiLabel<96>,
    pub login_sub_zh: UiLabel<72>,
    pub login_sub_en: UiLabel<72>,
}

impl ShellAccountEntry {
    pub fn default_admin_placeholder() -> Self {
        let mut e = Self {
            principal_id: *b"LB-LOCAL-ADMIN01",
            posix_uid: 1000,
            authority: UiAccountAuthority::Local,
            is_admin: true,
            password_required: false,
            auto_login: true,
            developer_mode: false,
            preferred_cipher: CipherSuiteId::AES_256_XTS,
            avatar_color_idx: 0,
            liberate_id_linked: false,
            username: UiLabel::empty(),
            display_name: UiLabel::empty(),
            password_hint: UiLabel::empty(),
            home_dir: UiLabel::empty(),
            liberate_id_handle: UiLabel::empty(),
            domain_realm: UiLabel::empty(),
            initial_label: UiLabel::empty(),
            summary_line: UiLabel::empty(),
            summary_line_zh: UiLabel::empty(),
            login_sub_zh: UiLabel::empty(),
            login_sub_en: UiLabel::empty(),
        };
        e.username.set_str("admin");
        e.display_name.set_str("Administrator");
        e.home_dir.set_str("/Users/admin");
        e.refresh_derived_labels();
        e
    }

    pub fn guest_entry() -> Self {
        let mut e = Self {
            principal_id: *b"LB-LOCAL-GUEST00",
            posix_uid: 65534,
            authority: UiAccountAuthority::Guest,
            is_admin: false,
            password_required: false,
            auto_login: false,
            developer_mode: false,
            preferred_cipher: CipherSuiteId::AES_256_XTS,
            avatar_color_idx: 7,
            liberate_id_linked: false,
            username: UiLabel::empty(),
            display_name: UiLabel::empty(),
            password_hint: UiLabel::empty(),
            home_dir: UiLabel::empty(),
            liberate_id_handle: UiLabel::empty(),
            domain_realm: UiLabel::empty(),
            initial_label: UiLabel::empty(),
            summary_line: UiLabel::empty(),
            summary_line_zh: UiLabel::empty(),
            login_sub_zh: UiLabel::empty(),
            login_sub_en: UiLabel::empty(),
        };
        e.username.set_str("guest");
        e.display_name.set_str("Guest");
        e.home_dir.set_str("/tmp");
        e.refresh_derived_labels();
        e
    }

    pub fn refresh_derived_labels(&mut self) {
        self.initial_label.clear();
        let src = if !self.display_name.as_str().is_empty() {
            self.display_name.as_str()
        } else {
            self.username.as_str()
        };
        if let Some(ch) = src.chars().next() {
            let _ = write!(self.initial_label, "{}", ch.to_ascii_uppercase());
        } else {
            self.initial_label.set_str("U");
        }

        self.login_sub_zh.clear();
        self.login_sub_en.clear();
        if self.authority == UiAccountAuthority::Guest {
            self.login_sub_zh.set_str("臨時訪客工作階段 · 登出即自動清除");
            self.login_sub_en.set_str("Temporary Guest Session");
        } else if self.liberate_id_linked {
            self.login_sub_zh.set_str(self.liberate_id_handle.as_str());
            self.login_sub_en.set_str(self.liberate_id_handle.as_str());
        } else if self.authority == UiAccountAuthority::DirectoryAdLdap {
            let _ = write!(
                self.login_sub_zh,
                "@{} · AD 網域 ({})",
                self.username.as_str(),
                self.domain_realm.as_str()
            );
            let _ = write!(
                self.login_sub_en,
                "@{} · AD ({})",
                self.username.as_str(),
                self.domain_realm.as_str()
            );
        } else {
            let role_zh = if self.is_admin { "本機管理員" } else { "標準帳戶" };
            let role_en = if self.is_admin { "Local Admin" } else { "Standard User" };
            let _ = write!(self.login_sub_zh, "@{} · {}", self.username.as_str(), role_zh);
            let _ = write!(self.login_sub_en, "@{} · {}", self.username.as_str(), role_en);
        }

        self.summary_line.clear();
        self.summary_line_zh.clear();
        let role_zh = match (self.authority, self.is_admin) {
            (UiAccountAuthority::Guest, _) => "訪客",
            (UiAccountAuthority::DirectoryAdLdap, _) => "AD 網域",
            (_, true) => "管理員",
            (_, false) => "標準用戶",
        };
        let role_en = match (self.authority, self.is_admin) {
            (UiAccountAuthority::Guest, _) => "Guest",
            (UiAccountAuthority::DirectoryAdLdap, _) => "AD/LDAP",
            (_, true) => "Admin",
            (_, false) => "Standard",
        };
        let auth_zh = if self.liberate_id_linked {
            self.liberate_id_handle.as_str()
        } else if self.password_required {
            "已設密碼"
        } else {
            "未設密碼"
        };
        let auth_en = if self.liberate_id_linked {
            self.liberate_id_handle.as_str()
        } else if self.password_required {
            "Password"
        } else {
            "No-PW"
        };
        let disp_zh = if self.display_name.is_empty() {
            self.username.as_str()
        } else {
            self.display_name.as_str()
        };
        let _ = write!(
            self.summary_line_zh,
            "{} (@{}) · {} · {}",
            disp_zh,
            self.username.as_str(),
            role_zh,
            auth_zh
        );
        let disp = if self.display_name.is_empty() {
            self.username.as_str()
        } else {
            self.display_name.as_str()
        };
        let _ = write!(
            self.summary_line,
            "{} (@{}) · {} · {}",
            disp,
            self.username.as_str(),
            role_en,
            auth_en
        );
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DaemonCardTelemetry {
    pub online: bool,
    pub pid: u32,
    pub restarts: u32,
    pub line1: UiLabel<48>,
    pub line2: UiLabel<48>,
}

impl DaemonCardTelemetry {
    pub fn new(name: &str, online: bool, fallback_label: &str, pid: u32, restarts: u32, extra: &str) -> Self {
        let mut l1 = UiLabel::empty();
        let mut l2 = UiLabel::empty();
        if online {
            let _ = write!(l1, "{} [ONLINE #{}]", name, pid);
        } else {
            let _ = write!(l1, "{} [{}]", name, fallback_label);
        }
        let _ = write!(l2, "heals={} · {}", restarts, extra);
        Self {
            online,
            pid,
            restarts,
            line1: l1,
            line2: l2,
        }
    }
}

/// 與 `kernel/core/src/cspace.rs::PrivacyPermMask` 對齊之 8 項系統私隱服務位元常數
pub const PRIV_PERM_LOCATION: u16 = 1 << 0;
pub const PRIV_PERM_CAMERA: u16 = 1 << 1;
pub const PRIV_PERM_MICROPHONE: u16 = 1 << 2;
pub const PRIV_PERM_SCREEN_CAPTURE: u16 = 1 << 3;
pub const PRIV_PERM_BLUETOOTH: u16 = 1 << 4;
pub const PRIV_PERM_ACCESSIBILITY: u16 = 1 << 5;
pub const PRIV_PERM_LOCAL_NETWORK: u16 = 1 << 6;
pub const PRIV_PERM_FILES_FOLDERS: u16 = 1 << 7;
pub const PRIV_PERM_DEFAULT_MASK: u16 =
    PRIV_PERM_BLUETOOTH | PRIV_PERM_LOCAL_NETWORK | PRIV_PERM_FILES_FOLDERS;

pub const PRIVACY_MATRIX_BITS: [u16; 8] = [
    PRIV_PERM_LOCATION,
    PRIV_PERM_CAMERA,
    PRIV_PERM_MICROPHONE,
    PRIV_PERM_FILES_FOLDERS,
    PRIV_PERM_SCREEN_CAPTURE,
    PRIV_PERM_BLUETOOTH,
    PRIV_PERM_ACCESSIBILITY,
    PRIV_PERM_LOCAL_NETWORK,
];

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SandboxAppPermEntry {
    pub window_id: u32,
    pub pid: u32,
    pub has_net_cap: bool,
    pub has_home_vfs_cap: bool,
    pub privacy_mask: u16,
    pub label: UiLabel<56>,
}

impl SandboxAppPermEntry {
    pub fn new(window_id: u32, pid: u32, app_name: &str, has_net_cap: bool, has_home_vfs_cap: bool) -> Self {
        let mut label = UiLabel::empty();
        let _ = write!(label, "視窗 #{} · {}", window_id, app_name);
        Self {
            window_id,
            pid,
            has_net_cap,
            has_home_vfs_cap,
            privacy_mask: 0,
            label,
        }
    }

    pub const fn with_privacy_mask(mut self, mask: u16) -> Self {
        self.privacy_mask = mask;
        self
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ShellSecurityAction {
    LockSessionToLogin,
    SignOutToLogin,
    AttemptSessionLogin {
        username: UiLabel<32>,
        use_liberate_id_factor: bool,
        credential: [u8; 48],
        credential_len: u8,
    },
    ChangeAccountPassword {
        username: UiLabel<32>,
        old_password: [u8; 32],
        old_len: u8,
        new_password: [u8; 32],
        new_len: u8,
        password_hint: UiLabel<36>,
    },
    CreateLocalAccount {
        username: UiLabel<32>,
        display_name: UiLabel<48>,
        is_admin: bool,
        password: [u8; 32],
        password_len: u8,
    },
    UpdateAccountSettings {
        target_username: UiLabel<32>,
        display_name: UiLabel<48>,
        is_admin: bool,
        password_hint: UiLabel<36>,
    },
    DeleteLocalAccount {
        target_username: UiLabel<32>,
    },
    StageDemoAdDomainAccount,
    LinkLiberateId {
        username: UiLabel<32>,
        handle: UiLabel<48>,
        current_password: [u8; 32],
        password_len: u8,
    },
    UnlinkLiberateId {
        username: UiLabel<32>,
    },
    RunDefenderQuickScan,
    SetCipherSuite(CipherSuiteId),
    RotateKek,
    LockVaultNow,
    TriggerKmsCrashDrill,
    ToggleSandboxNetCap {
        window_id: u32,
        grant: bool,
    },
    ToggleSandboxHomeCap {
        window_id: u32,
        grant: bool,
    },
    SetGlobalPrivacyPerm {
        perm_bit: u16,
        grant: bool,
    },
    ToggleSandboxPrivacyCap {
        window_id: u32,
        perm_bits: u16,
        grant: bool,
    },
    SetInstallGatekeeperMode(u8),
    SetUsbLockdownOnSleep(bool),
    SetDiagnosticTelemetry(bool),
    QuickLaunchSandboxDemo {
        net_pulse: bool,
    },
    ToggleMdmDemoLock,
    DisableDeveloperMode,
}

impl ShellSecurityAction {
    pub fn scrub_sensitive(&mut self) {
        match self {
            Self::AttemptSessionLogin {
                credential,
                credential_len,
                ..
            } => {
                scrub_secret(credential);
                *credential_len = 0;
            }
            Self::ChangeAccountPassword {
                old_password,
                old_len,
                new_password,
                new_len,
                ..
            } => {
                scrub_secret(old_password);
                scrub_secret(new_password);
                *old_len = 0;
                *new_len = 0;
            }
            Self::CreateLocalAccount {
                password,
                password_len,
                ..
            } => {
                scrub_secret(password);
                *password_len = 0;
            }
            Self::LinkLiberateId {
                current_password,
                password_len,
                ..
            } => {
                scrub_secret(current_password);
                *password_len = 0;
            }
            _ => {}
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AccountModalKind {
    BrowserLiberateId,
    ChangePassword,
    AddAccount,
    EditAccount,
}

/// 點擊「安全中心」Checklist 後回傳予桌面 Shell 之導覽動作（自動開啟對應「系統設定」分頁）
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SecurityClickOutcome {
    None,
    Redraw,
    OpenSettingsAccounts,
    OpenSettingsPrivacy,
    OpenSettingsSystem,
}

pub struct SecurityAndIdentityUi {
    pub login_overlay_active: bool,
    accounts: Vec<ShellAccountEntry>,
    guest_account: ShellAccountEntry,
    active_principal_id: [u8; 16],

    // 全螢幕登入畫面狀態
    login_selected_idx: usize,
    login_page: usize,
    login_use_liberate_id: bool,
    login_input_buf: [u8; 48],
    login_input_len: usize,
    login_masked_display: UiLabel<64>,
    login_error_banner: UiLabel<72>,
    login_kms_badge: UiLabel<96>,

    // 「系統設定 -> 帳戶與 Liberate ID」狀態
    settings_list_page: usize,
    settings_page_badge: UiLabel<24>,
    settings_feedback: UiLabel<80>,
    active_hero_title: UiLabel<64>,
    active_hero_line2_zh: UiLabel<64>,
    active_hero_line2_en: UiLabel<64>,
    active_hero_line3_zh: UiLabel<72>,
    active_hero_line3_en: UiLabel<72>,

    // 彈出式「瀏覽器登入 / 密碼設定 / 新增帳戶」模態視窗狀態
    account_modal: Option<AccountModalKind>,
    modal_active_field: u8,
    modal_field1_buf: [u8; 48],
    modal_field1_len: usize,
    modal_field1_display: UiLabel<56>,
    modal_field2_buf: [u8; 48],
    modal_field2_len: usize,
    modal_field2_display: UiLabel<56>,
    modal_field3_buf: [u8; 48],
    modal_field3_len: usize,
    modal_field3_display: UiLabel<56>,
    modal_target_username: UiLabel<32>,
    modal_role_is_admin: bool,
    modal_delete_confirm: bool,
    modal_sub_zh: UiLabel<80>,
    modal_sub_en: UiLabel<80>,
    modal_error: UiLabel<80>,

    // 「安全中心 (Liberate Defender + 4 項保護 Checklist)」與「系統設定 -> 隱私與權限」狀態
    defender_scan_count: u32,
    defender_scanned_items: u32,
    defender_threats_found: u32,
    defender_hero_title_zh: UiLabel<72>,
    defender_hero_title_en: UiLabel<72>,
    defender_hero_sub_zh: UiLabel<80>,
    defender_hero_sub_en: UiLabel<80>,
    firewall_sub_zh: UiLabel<80>,
    firewall_sub_en: UiLabel<80>,

    vfsd_card: DaemonCardTelemetry,
    netd_card: DaemonCardTelemetry,
    gpud_card: DaemonCardTelemetry,
    kmsd_card: DaemonCardTelemetry,
    kms_status_line: UiLabel<96>,
    dev_account_cipher_line: UiLabel<96>,
    active_cipher: CipherSuiteId,
    vol_key_kms: bool,
    personal_vault_unlocked: bool,
    sandbox_perms: Vec<SandboxAppPermEntry>,
    privacy_perm_page: usize,
    global_privacy_mask: u16,
    cspace_privacy_slots: u16,
    install_gatekeeper_mode: u8,
    usb_lockdown_when_locked: bool,
    share_crash_diagnostics: bool,
    privacy_cspace_sub_zh: UiLabel<96>,
    privacy_cspace_sub_en: UiLabel<96>,
    privacy_feedback: UiLabel<80>,
    dev_feedback: UiLabel<80>,

    pending_actions: [Option<ShellSecurityAction>; MAX_PENDING_ACTIONS],
    pending_count: usize,
}

impl Default for SecurityAndIdentityUi {
    fn default() -> Self {
        Self::new()
    }
}

impl SecurityAndIdentityUi {
    pub fn new() -> Self {
        let admin = ShellAccountEntry::default_admin_placeholder();
        let guest = ShellAccountEntry::guest_entry();
        let mut accounts = Vec::with_capacity(2);
        accounts.push(admin);
        let mut s = Self {
            login_overlay_active: false,
            accounts,
            guest_account: guest,
            active_principal_id: admin.principal_id,
            login_selected_idx: 0,
            login_page: 0,
            login_use_liberate_id: false,
            login_input_buf: [0u8; 48],
            login_input_len: 0,
            login_masked_display: UiLabel::empty(),
            login_error_banner: UiLabel::empty(),
            login_kms_badge: UiLabel::empty(),
            settings_list_page: 0,
            settings_page_badge: UiLabel::empty(),
            settings_feedback: UiLabel::empty(),
            active_hero_title: UiLabel::empty(),
            active_hero_line2_zh: UiLabel::empty(),
            active_hero_line2_en: UiLabel::empty(),
            active_hero_line3_zh: UiLabel::empty(),
            active_hero_line3_en: UiLabel::empty(),
            account_modal: None,
            modal_active_field: 0,
            modal_field1_buf: [0u8; 48],
            modal_field1_len: 0,
            modal_field1_display: UiLabel::empty(),
            modal_field2_buf: [0u8; 48],
            modal_field2_len: 0,
            modal_field2_display: UiLabel::empty(),
            modal_field3_buf: [0u8; 48],
            modal_field3_len: 0,
            modal_field3_display: UiLabel::empty(),
            modal_target_username: UiLabel::empty(),
            modal_role_is_admin: false,
            modal_delete_confirm: false,
            modal_sub_zh: UiLabel::empty(),
            modal_sub_en: UiLabel::empty(),
            modal_error: UiLabel::empty(),
            defender_scan_count: 0,
            defender_scanned_items: 0,
            defender_threats_found: 0,
            defender_hero_title_zh: UiLabel::empty(),
            defender_hero_title_en: UiLabel::empty(),
            defender_hero_sub_zh: UiLabel::empty(),
            defender_hero_sub_en: UiLabel::empty(),
            firewall_sub_zh: UiLabel::empty(),
            firewall_sub_en: UiLabel::empty(),
            vfsd_card: DaemonCardTelemetry::new("sys-vfsd", false, "KERNEL", 0, 0, "VFS"),
            netd_card: DaemonCardTelemetry::new("sys-netd", false, "OFFLINE", 0, 0, "TCP/IP"),
            gpud_card: DaemonCardTelemetry::new("sys-gpud", false, "FB", 0, 0, "2D"),
            kmsd_card: DaemonCardTelemetry::new("sys-kmsd", false, "SEED", 0, 0, "Vault"),
            kms_status_line: UiLabel::empty(),
            dev_account_cipher_line: UiLabel::empty(),
            active_cipher: CipherSuiteId::AES_256_XTS,
            vol_key_kms: true,
            personal_vault_unlocked: true,
            sandbox_perms: Vec::new(),
            privacy_perm_page: 0,
            global_privacy_mask: PRIV_PERM_DEFAULT_MASK,
            cspace_privacy_slots: 1,
            install_gatekeeper_mode: 0,
            usb_lockdown_when_locked: true,
            share_crash_diagnostics: false,
            privacy_cspace_sub_zh: {
                let mut l = UiLabel::empty();
                l.set_str("已授權 3/8 項系統私隱服務 · 核心 CSpace 控制碼硬體級強制隔離中");
                l
            },
            privacy_cspace_sub_en: {
                let mut l = UiLabel::empty();
                l.set_str("3/8 system privacy services enabled · Kernel CSpace gate active");
                l
            },
            privacy_feedback: UiLabel::empty(),
            dev_feedback: UiLabel::empty(),
            pending_actions: [None; MAX_PENDING_ACTIONS],
            pending_count: 0,
        };
        s.login_kms_badge
            .set_str("個人資料加密保護中  ·  AES-256-XTS  ·  按 Tab 切換帳戶");
        s.rebuild_account_labels();
        s.rebuild_security_checklist_labels();
        s.rebuild_login_masked_label();
        s
    }

    fn push_action(&mut self, act: ShellSecurityAction) {
        if self.pending_count < MAX_PENDING_ACTIONS {
            self.pending_actions[self.pending_count] = Some(act);
            self.pending_count += 1;
        }
    }

    pub fn pop_pending_action(&mut self) -> Option<ShellSecurityAction> {
        if self.pending_count == 0 {
            return None;
        }
        let first = self.pending_actions[0].take();
        for i in 1..self.pending_count {
            self.pending_actions[i - 1] = self.pending_actions[i].take();
        }
        self.pending_count -= 1;
        first
    }

    pub const fn is_login_overlay_active(&self) -> bool {
        self.login_overlay_active
    }

    pub const fn is_account_modal_open(&self) -> bool {
        self.account_modal.is_some()
    }

    pub const fn account_modal_kind(&self) -> Option<AccountModalKind> {
        self.account_modal
    }

    pub const fn defender_scan_count(&self) -> u32 {
        self.defender_scan_count
    }

    pub const fn defender_threats_found(&self) -> u32 {
        self.defender_threats_found
    }

    #[cfg(test)]
    pub(crate) fn enable_dev_mode_for_test(&mut self) {
        for acc in &mut self.accounts {
            if acc.authority != UiAccountAuthority::Guest {
                acc.developer_mode = true;
            }
        }
    }

    pub fn active_user_developer_mode(&self) -> bool {
        let cur = self.active_account_ref();
        cur.authority != UiAccountAuthority::Guest && cur.developer_mode
    }

    pub fn clear_settings_focus(&mut self) {
        self.close_account_modal();
    }

    pub fn close_account_modal(&mut self) {
        scrub_secret(&mut self.modal_field1_buf);
        scrub_secret(&mut self.modal_field2_buf);
        scrub_secret(&mut self.modal_field3_buf);
        self.modal_field1_len = 0;
        self.modal_field2_len = 0;
        self.modal_field3_len = 0;
        self.modal_target_username.clear();
        self.modal_role_is_admin = false;
        self.modal_delete_confirm = false;
        self.modal_error.clear();
        self.account_modal = None;
    }

    pub fn open_edit_account_modal(&mut self, target_idx: usize) {
        let cur = self.active_account_entry();
        if cur.authority == UiAccountAuthority::Guest {
            self.settings_feedback
                .set_str("訪客模式無法編輯帳戶設定，請先登入正式帳戶");
            return;
        }
        let Some(&target) = self.accounts.get(target_idx) else {
            return;
        };
        if !cur.is_admin && target.principal_id != cur.principal_id {
            self.settings_feedback
                .set_str("權限不足：僅系統管理員可編輯其他使用者設定");
            return;
        }
        scrub_secret(&mut self.modal_field1_buf);
        scrub_secret(&mut self.modal_field2_buf);
        scrub_secret(&mut self.modal_field3_buf);
        self.modal_field1_len = 0;
        self.modal_field2_len = 0;
        self.modal_field3_len = 0;
        self.modal_active_field = 0;
        self.modal_error.clear();
        self.modal_delete_confirm = false;
        self.modal_target_username = target.username;
        self.modal_role_is_admin = target.is_admin;
        self.account_modal = Some(AccountModalKind::EditAccount);

        let dn = target.display_name.as_str().as_bytes();
        let dn_len = dn.len().min(self.modal_field1_buf.len());
        self.modal_field1_buf[..dn_len].copy_from_slice(&dn[..dn_len]);
        self.modal_field1_len = dn_len;

        let ph = target.password_hint.as_str().as_bytes();
        let ph_len = ph.len().min(self.modal_field2_buf.len());
        self.modal_field2_buf[..ph_len].copy_from_slice(&ph[..ph_len]);
        self.modal_field2_len = ph_len;

        self.modal_sub_zh.clear();
        self.modal_sub_en.clear();
        let _ = write!(
            self.modal_sub_zh,
            "登入用戶名稱：@{}（家目錄 {}）",
            target.username.as_str(),
            target.home_dir.as_str()
        );
        let _ = write!(
            self.modal_sub_en,
            "Login Username: @{} ({})",
            target.username.as_str(),
            target.home_dir.as_str()
        );
        self.rebuild_modal_field_labels();
    }

    pub fn open_account_modal(&mut self, kind: AccountModalKind) {
        let cur = self.active_account_entry();
        if cur.authority == UiAccountAuthority::Guest && kind != AccountModalKind::AddAccount {
            self.settings_feedback
                .set_str("訪客模式無法修改密碼或連結 Liberate ID，請先切換正式帳戶");
            return;
        }
        if kind == AccountModalKind::AddAccount && !cur.is_admin {
            self.settings_feedback
                .set_str("權限不足：僅系統管理員可建立新使用者帳戶");
            return;
        }
        scrub_secret(&mut self.modal_field1_buf);
        scrub_secret(&mut self.modal_field2_buf);
        scrub_secret(&mut self.modal_field3_buf);
        self.modal_field1_len = 0;
        self.modal_field2_len = 0;
        self.modal_field3_len = 0;
        self.modal_target_username = cur.username;
        self.modal_role_is_admin = false;
        self.modal_delete_confirm = false;
        self.modal_active_field = 0;
        self.modal_error.clear();
        self.account_modal = Some(kind);

        self.modal_sub_zh.clear();
        self.modal_sub_en.clear();
        match kind {
            AccountModalKind::BrowserLiberateId => {
                let _ = write!(
                    self.modal_sub_zh,
                    "將連結至本機帳戶 @{}（保留現有家目錄與個人檔案）",
                    cur.username.as_str()
                );
                let _ = write!(
                    self.modal_sub_en,
                    "Linking to local account @{} (preserves home & files)",
                    cur.username.as_str()
                );
            }
            AccountModalKind::ChangePassword => {
                let _ = write!(
                    self.modal_sub_zh,
                    "為 @{} 設定登入密碼，保護個人加密資料夾",
                    cur.username.as_str()
                );
                let _ = write!(
                    self.modal_sub_en,
                    "Set login password for @{} to protect personal files",
                    cur.username.as_str()
                );
                let ph = cur.password_hint.as_str().as_bytes();
                let ph_len = ph.len().min(self.modal_field3_buf.len());
                self.modal_field3_buf[..ph_len].copy_from_slice(&ph[..ph_len]);
                self.modal_field3_len = ph_len;
                if !cur.password_required {
                    self.modal_active_field = 1;
                }
            }
            AccountModalKind::AddAccount => {
                self.modal_sub_zh
                    .set_str("區分「登入用戶名稱」與「顯示名稱」，並建立獨立 /Users 資料夾");
                self.modal_sub_en
                    .set_str("Separate login username & display name with isolated /Users folder");
            }
            AccountModalKind::EditAccount => {}
        }
        self.rebuild_modal_field_labels();
    }

    pub fn notify_account_action_succeeded(&mut self, msg: &str) {
        self.close_account_modal();
        self.settings_feedback.set_str(msg);
    }

    pub fn notify_account_action_failed(&mut self, msg: &str) {
        if self.account_modal.is_some() {
            self.modal_error.set_str(msg);
        } else {
            self.settings_feedback.set_str(msg);
        }
    }

    pub fn notify_defender_scan_completed(&mut self, scanned_items: u32, threats_found: u32) {
        self.defender_scan_count = self.defender_scan_count.saturating_add(1);
        self.defender_scanned_items = scanned_items;
        self.defender_threats_found = threats_found;
        self.rebuild_security_checklist_labels();
    }

    pub fn queue_sign_out_action(&mut self) {
        self.activate_login_overlay(None);
        self.push_action(ShellSecurityAction::SignOutToLogin);
    }

    pub fn activate_login_overlay(&mut self, preselect_username: Option<&str>) {
        self.close_account_modal();
        self.login_overlay_active = true;
        scrub_secret(&mut self.login_input_buf);
        self.login_input_len = 0;
        self.login_error_banner.clear();
        self.login_use_liberate_id = false;

        if let Some(target) = preselect_username {
            if let Some(pos) = self
                .accounts
                .iter()
                .position(|a| a.username.as_str().eq_ignore_ascii_case(target))
            {
                self.login_selected_idx = pos;
            }
        } else if let Some(pos) = self
            .accounts
            .iter()
            .position(|a| a.principal_id == self.active_principal_id)
        {
            self.login_selected_idx = pos;
        } else {
            self.login_selected_idx = 0;
        }
        self.login_page = self.login_selected_idx / LOGIN_CARDS_PER_PAGE;
        self.rebuild_login_masked_label();
    }

    pub fn notify_login_succeeded(&mut self, active_principal_id: [u8; 16]) {
        scrub_secret(&mut self.login_input_buf);
        self.login_input_len = 0;
        self.login_error_banner.clear();
        self.login_overlay_active = false;
        self.active_principal_id = active_principal_id;
        self.rebuild_account_labels();
        self.rebuild_security_checklist_labels();
        self.rebuild_login_masked_label();
    }

    pub fn notify_login_failed(&mut self, msg: &str) {
        scrub_secret(&mut self.login_input_buf);
        self.login_input_len = 0;
        self.login_error_banner.set_str(msg);
        self.rebuild_login_masked_label();
    }

    pub fn set_settings_feedback(&mut self, msg: &str) {
        self.settings_feedback.set_str(msg);
    }

    pub fn set_security_feedback(&mut self, msg: &str) {
        self.privacy_feedback.set_str(msg);
        self.dev_feedback.set_str(msg);
    }

    pub const fn global_privacy_mask(&self) -> u16 {
        self.global_privacy_mask
    }

    pub const fn install_gatekeeper_mode(&self) -> u8 {
        self.install_gatekeeper_mode
    }

    pub const fn usb_lockdown_when_locked(&self) -> bool {
        self.usb_lockdown_when_locked
    }

    pub const fn share_crash_diagnostics(&self) -> bool {
        self.share_crash_diagnostics
    }

    pub fn sync_privacy_cspace_state(&mut self, mask: u16, active_cspace_slots: u16) {
        self.global_privacy_mask = mask & 0x00FF;
        self.cspace_privacy_slots = active_cspace_slots;
        self.rebuild_privacy_cspace_banner();
    }

    fn rebuild_privacy_cspace_banner(&mut self) {
        let granted = (self.global_privacy_mask & 0x00FF).count_ones();
        self.privacy_cspace_sub_zh.clear();
        self.privacy_cspace_sub_en.clear();
        let _ = write!(
            self.privacy_cspace_sub_zh,
            "已授權 {}/8 項系統私隱能力 · CSpace 槽位 #{} · 預設拒絕越權呼叫",
            granted,
            self.cspace_privacy_slots.max(1)
        );
        let _ = write!(
            self.privacy_cspace_sub_en,
            "{}/8 privacy gates open · CSpace slots={} · Default-Deny TCC active",
            granted,
            self.cspace_privacy_slots.max(1)
        );
    }

    pub fn sync_accounts_snapshot(
        &mut self,
        entries: &[ShellAccountEntry],
        active_principal_id: [u8; 16],
    ) {
        self.accounts.clear();
        for mut e in entries.iter().copied() {
            e.refresh_derived_labels();
            self.accounts.push(e);
        }
        if self.accounts.is_empty() {
            self.accounts.push(ShellAccountEntry::default_admin_placeholder());
        }
        self.active_principal_id = active_principal_id;
        let total_login_items = self.login_total_entries();
        if self.login_selected_idx >= total_login_items {
            self.login_selected_idx = 0;
        }
        let pages =
            (self.accounts.len() + SETTINGS_ACCOUNTS_PER_PAGE - 1) / SETTINGS_ACCOUNTS_PER_PAGE;
        if self.settings_list_page >= pages.max(1) {
            self.settings_list_page = 0;
        }
        self.rebuild_account_labels();
        self.rebuild_security_checklist_labels();
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sync_security_telemetry(
        &mut self,
        vfsd: DaemonCardTelemetry,
        netd: DaemonCardTelemetry,
        gpud: DaemonCardTelemetry,
        kmsd: DaemonCardTelemetry,
        active_cipher: CipherSuiteId,
        tee_name: &str,
        key_epoch: u32,
        vol_key_kms: bool,
        personal_unlocked: bool,
        zeroize_count: u32,
        sandbox_apps: &[SandboxAppPermEntry],
    ) {
        self.vfsd_card = vfsd;
        self.netd_card = netd;
        self.gpud_card = gpud;
        self.kmsd_card = kmsd;
        self.active_cipher = active_cipher;
        self.vol_key_kms = vol_key_kms;
        self.personal_vault_unlocked = personal_unlocked;

        let cur_user = self.active_account_ref().username;
        let cipher_name = match active_cipher {
            CipherSuiteId::AES_256_XTS => "AES-256-XTS (0x0001)",
            CipherSuiteId::CHACHA20_LIGHT => "ChaCha20-Light (0x0002)",
            CipherSuiteId::CUSTOM_SLOT_0 => "Custom Slot-0 (0x8000)",
            _ => "AES-256-XTS",
        };
        self.dev_account_cipher_line.clear();
        let _ = write!(
            self.dev_account_cipher_line,
            "帳戶 ({}) 加密方式：{}",
            cur_user.as_str(),
            cipher_name
        );

        self.kms_status_line.clear();
        let _ = write!(
            self.kms_status_line,
            "TEE: {} · Epoch #{} · VolKey: {} · Vault: {} (zero={})",
            tee_name,
            key_epoch,
            if vol_key_kms { "KMS" } else { "Seed" },
            if personal_unlocked { "OPEN" } else { "LOCKED" },
            zeroize_count
        );

        self.login_kms_badge.clear();
        let _ = write!(
            self.login_kms_badge,
            "個人資料加密保護中  ·  {}  ·  按 Tab 切換帳戶",
            active_cipher.name(),
        );

        self.sandbox_perms.clear();
        self.sandbox_perms.extend_from_slice(sandbox_apps);
        let max_p = self.sandbox_perms.len().saturating_sub(1) / PRIVACY_APPS_PER_PAGE;
        if self.privacy_perm_page > max_p {
            self.privacy_perm_page = max_p;
        }
        self.rebuild_security_checklist_labels();
    }

    /// 計算 4 項安全 Checklist 各自是否正常（`true` = 綠勾，`false` = 感歎號 `!`）
    pub fn checklist_item_healthy(&self) -> [bool; 4] {
        let cur = self.active_account_ref();
        let virus_ok = self.defender_threats_found == 0;
        let account_ok = cur.authority != UiAccountAuthority::Guest && cur.password_required;
        let open_apps = self
            .sandbox_perms
            .iter()
            .filter(|p| p.has_net_cap || p.has_home_vfs_cap)
            .count();
        let firewall_ok = open_apps == 0;
        let encryption_ok = self.personal_vault_unlocked;
        [virus_ok, account_ok, firewall_ok, encryption_ok]
    }

    pub fn checklist_warning_count(&self) -> usize {
        self.checklist_item_healthy()
            .into_iter()
            .filter(|&ok| !ok)
            .count()
    }

    fn rebuild_security_checklist_labels(&mut self) {
        let warns = self.checklist_warning_count();
        self.defender_hero_title_zh.clear();
        self.defender_hero_title_en.clear();
        if self.defender_threats_found > 0 {
            let _ = write!(
                self.defender_hero_title_zh,
                "偵測到 {} 個安全威脅，請立即處理",
                self.defender_threats_found
            );
            let _ = write!(
                self.defender_hero_title_en,
                "{} Threat(s) Detected — Action Needed",
                self.defender_threats_found
            );
        } else if warns > 0 {
            let _ = write!(
                self.defender_hero_title_zh,
                "有 {} 項安全防護建議需要你的注意",
                warns
            );
            let _ = write!(
                self.defender_hero_title_en,
                "{} Security Recommendation(s) Need Attention",
                warns
            );
        } else {
            self.defender_hero_title_zh
                .set_str("安全狀態良好 — 所有防護均已開啟");
            self.defender_hero_title_en
                .set_str("You're Protected — All Safeguards Active");
        }

        self.defender_hero_sub_zh.clear();
        self.defender_hero_sub_en.clear();
        if self.defender_scan_count == 0 {
            self.defender_hero_sub_zh
                .set_str("Liberate Defender 即時防護中 · 點擊右側可執行快速掃描");
            self.defender_hero_sub_en
                .set_str("Liberate Defender real-time protection on · Tap Quick Scan");
        } else {
            let _ = write!(
                self.defender_hero_sub_zh,
                "上次快速掃描：已檢查 {} 個系統與應用項目 · {} 個威脅",
                self.defender_scanned_items, self.defender_threats_found
            );
            let _ = write!(
                self.defender_hero_sub_en,
                "Last Quick Scan: {} items verified · {} threats",
                self.defender_scanned_items, self.defender_threats_found
            );
        }

        let open_apps = self
            .sandbox_perms
            .iter()
            .filter(|p| p.has_net_cap || p.has_home_vfs_cap)
            .count();
        self.firewall_sub_zh.clear();
        self.firewall_sub_en.clear();
        if open_apps == 0 {
            self.firewall_sub_zh
                .set_str("已開啟 · 預設封鎖未經授權的應用程式連線");
            self.firewall_sub_en
                .set_str("On · Unauthorized app network connections blocked");
        } else {
            let _ = write!(
                self.firewall_sub_zh,
                "注意：目前開放了 {} 個程式存取網絡或個人資料夾",
                open_apps
            );
            let _ = write!(
                self.firewall_sub_en,
                "Note: {} app(s) granted network or folder access",
                open_apps
            );
        }
    }

    fn login_total_entries(&self) -> usize {
        self.accounts.len() + 1
    }

    fn login_entry_ref(&self, idx: usize) -> &ShellAccountEntry {
        if idx < self.accounts.len() {
            &self.accounts[idx]
        } else {
            &self.guest_account
        }
    }

    fn active_account_entry(&self) -> ShellAccountEntry {
        if self.active_principal_id == *b"LB-LOCAL-GUEST00" {
            return self.guest_account;
        }
        self.accounts
            .iter()
            .copied()
            .find(|a| a.principal_id == self.active_principal_id)
            .unwrap_or_else(|| self.accounts[0])
    }

    fn active_account_ref(&self) -> &ShellAccountEntry {
        if self.active_principal_id == *b"LB-LOCAL-GUEST00" {
            return &self.guest_account;
        }
        self.accounts
            .iter()
            .find(|a| a.principal_id == self.active_principal_id)
            .unwrap_or(&self.accounts[0])
    }

    fn rebuild_account_labels(&mut self) {
        let cur = self.active_account_entry();
        self.active_hero_title.clear();
        self.active_hero_title.set_str(cur.display_name.as_str());

        self.active_hero_line2_zh.clear();
        self.active_hero_line2_en.clear();
        self.active_hero_line3_zh.clear();
        self.active_hero_line3_en.clear();

        if cur.liberate_id_linked {
            self.active_hero_line2_zh
                .set_str(cur.liberate_id_handle.as_str());
            self.active_hero_line2_en
                .set_str(cur.liberate_id_handle.as_str());
            self.active_hero_line3_zh.set_str("Liberate ID 雲端同步中");
            self.active_hero_line3_en.set_str("Cloud sync & key backup");
        } else if cur.authority == UiAccountAuthority::DirectoryAdLdap {
            self.active_hero_line2_zh.set_str(cur.domain_realm.as_str());
            self.active_hero_line2_en.set_str(cur.domain_realm.as_str());
            self.active_hero_line3_zh.set_str("AD 離線快取已啟用");
            self.active_hero_line3_en.set_str("AD offline cache ready");
        } else {
            let _ = write!(
                self.active_hero_line2_zh,
                "@{} · {}",
                cur.username.as_str(),
                if cur.is_admin { "本機管理員" } else { "本機帳戶" }
            );
            let _ = write!(
                self.active_hero_line2_en,
                "@{} · {}",
                cur.username.as_str(),
                if cur.is_admin { "Local Admin" } else { "Local User" }
            );
            self.active_hero_line3_zh
                .set_str("登入 Liberate ID 同步設定");
            self.active_hero_line3_en
                .set_str("Sign in to Liberate ID");
        }

        let pages = ((self.accounts.len() + SETTINGS_ACCOUNTS_PER_PAGE - 1)
            / SETTINGS_ACCOUNTS_PER_PAGE)
            .max(1);
        self.settings_page_badge.clear();
        let _ = write!(
            self.settings_page_badge,
            "{}/{} >",
            self.settings_list_page + 1,
            pages
        );
    }

    fn rebuild_login_masked_label(&mut self) {
        self.login_masked_display.clear();
        if self.login_input_len == 0 {
            if self.login_use_liberate_id {
                self.login_masked_display.set_str("Liberate ID 通行權杖");
            } else {
                self.login_masked_display.set_str("輸入密碼");
            }
            return;
        }
        let show = self.login_input_len.min(18);
        for i in 0..show {
            if i > 0 {
                let _ = self.login_masked_display.write_str(" ");
            }
            let _ = self.login_masked_display.write_str("*");
        }
    }

    fn modal_field_count(kind: AccountModalKind) -> u8 {
        match kind {
            AccountModalKind::BrowserLiberateId | AccountModalKind::EditAccount => 2,
            AccountModalKind::ChangePassword | AccountModalKind::AddAccount => 3,
        }
    }

    fn rebuild_modal_field_labels(&mut self) {
        self.modal_field1_display.clear();
        self.modal_field2_display.clear();
        self.modal_field3_display.clear();
        let Some(kind) = self.account_modal else {
            return;
        };

        if self.modal_field1_len == 0 {
            match kind {
                AccountModalKind::BrowserLiberateId => {
                    self.modal_field1_display.set_str("name@liberate-os.com");
                }
                AccountModalKind::ChangePassword => {
                    self.modal_field1_display.set_str("若目前未設密碼請留空");
                }
                AccountModalKind::AddAccount => {
                    self.modal_field1_display.set_str("登入帳號名（如 kenny）");
                }
                AccountModalKind::EditAccount => {
                    self.modal_field1_display.set_str("輸入顯示名稱（如 Kenny Wong）");
                }
            }
        } else if kind == AccountModalKind::ChangePassword {
            for _ in 0..self.modal_field1_len.min(32) {
                let _ = self.modal_field1_display.write_str("*");
            }
            if self.modal_active_field == 0 {
                let _ = self.modal_field1_display.write_str("|");
            }
        } else if let Ok(s) = core::str::from_utf8(&self.modal_field1_buf[..self.modal_field1_len])
        {
            let _ = self.modal_field1_display.write_str(s);
            if self.modal_active_field == 0 {
                let _ = self.modal_field1_display.write_str("|");
            }
        }

        if self.modal_field2_len == 0 {
            match kind {
                AccountModalKind::BrowserLiberateId => {
                    self.modal_field2_display
                        .set_str("本機密碼（未設密碼可留空）");
                }
                AccountModalKind::ChangePassword => {
                    self.modal_field2_display
                        .set_str("輸入新密碼（留空即取消密碼）");
                }
                AccountModalKind::AddAccount => {
                    self.modal_field2_display
                        .set_str("顯示名稱（可選，如 Kenny Wong）");
                }
                AccountModalKind::EditAccount => {
                    self.modal_field2_display
                        .set_str("密碼提示（選填，登入時顯示）");
                }
            }
        } else if matches!(kind, AccountModalKind::AddAccount | AccountModalKind::EditAccount) {
            if let Ok(s) = core::str::from_utf8(&self.modal_field2_buf[..self.modal_field2_len]) {
                let _ = self.modal_field2_display.write_str(s);
                if self.modal_active_field == 1 {
                    let _ = self.modal_field2_display.write_str("|");
                }
            }
        } else {
            for _ in 0..self.modal_field2_len.min(32) {
                let _ = self.modal_field2_display.write_str("*");
            }
            if self.modal_active_field == 1 {
                let _ = self.modal_field2_display.write_str("|");
            }
        }

        if self.modal_field3_len == 0 {
            match kind {
                AccountModalKind::ChangePassword => {
                    self.modal_field3_display
                        .set_str("密碼提示（選填，登入畫面顯示）");
                }
                AccountModalKind::AddAccount => {
                    self.modal_field3_display
                        .set_str("設定初始登入密碼（建議填寫）");
                }
                _ => {}
            }
        } else if kind == AccountModalKind::ChangePassword {
            if let Ok(s) = core::str::from_utf8(&self.modal_field3_buf[..self.modal_field3_len]) {
                let _ = self.modal_field3_display.write_str(s);
                if self.modal_active_field == 2 {
                    let _ = self.modal_field3_display.write_str("|");
                }
            }
        } else {
            for _ in 0..self.modal_field3_len.min(32) {
                let _ = self.modal_field3_display.write_str("*");
            }
            if self.modal_active_field == 2 {
                let _ = self.modal_field3_display.write_str("|");
            }
        }
    }

    fn avatar_palette(idx: u8, alpha: u8) -> RgbaColor {
        match idx % 8 {
            0 => RgbaColor::rgba(0x7C, 0x3A, 0xED, alpha),
            1 => RgbaColor::rgba(0x0E, 0xA5, 0xE9, alpha),
            2 => RgbaColor::rgba(0x10, 0xB9, 0x81, alpha),
            3 => RgbaColor::rgba(0xF5, 0x9E, 0x0B, alpha),
            4 => RgbaColor::rgba(0xEC, 0x48, 0x99, alpha),
            5 => RgbaColor::rgba(0x63, 0x66, 0xF1, alpha),
            6 => RgbaColor::rgba(0x14, 0xB8, 0xA6, alpha),
            _ => RgbaColor::rgba(0x64, 0x74, 0x8B, alpha),
        }
    }

    // =========================================================================
    // 1. 全螢幕毛玻璃使用者登入畫面
    // =========================================================================

    pub fn login_panel_rect(ux: u32, uy: u32, uw: u32, uh: u32) -> Rect {
        let pw = 384u32.min(uw.saturating_sub(32));
        let ph = 296u32.min(uh.saturating_sub(116));
        let top_space = uy + 30;
        let avail_h = uh.saturating_sub(110);
        Rect::new(
            ux + uw.saturating_sub(pw) / 2,
            top_space + avail_h.saturating_sub(ph) / 2,
            pw,
            ph,
        )
    }

    pub fn login_switcher_pill_rect(
        ux: u32,
        uy: u32,
        uw: u32,
        uh: u32,
        slot_in_page: usize,
        visible_count: usize,
    ) -> Rect {
        if slot_in_page >= visible_count || visible_count == 0 {
            return Rect::EMPTY;
        }
        let pill_w = 132u32;
        let gap = 10u32;
        let total_w =
            (visible_count as u32) * pill_w + (visible_count.saturating_sub(1) as u32) * gap;
        let sx = ux + uw.saturating_sub(total_w) / 2;
        let sy = uy + uh.saturating_sub(78);
        Rect::new(sx + (slot_in_page as u32) * (pill_w + gap), sy, pill_w, 42)
    }

    pub fn login_page_prev_rect(ux: u32, uy: u32, uw: u32, uh: u32, visible_count: usize) -> Rect {
        let first = Self::login_switcher_pill_rect(ux, uy, uw, uh, 0, visible_count.max(1));
        Rect::new(first.x.saturating_sub(36), first.y + 6, 28, 30)
    }

    pub fn login_page_next_rect(ux: u32, uy: u32, uw: u32, uh: u32, visible_count: usize) -> Rect {
        let last_idx = visible_count.saturating_sub(1);
        let last = Self::login_switcher_pill_rect(ux, uy, uw, uh, last_idx, visible_count.max(1));
        Rect::new(last.right() + 8, last.y + 6, 28, 30)
    }

    pub fn login_factor_pill_rect(panel: Rect, idx: usize) -> Rect {
        let w = 108u32;
        let gap = 8u32;
        let sx = panel.x + panel.w.saturating_sub(w * 2 + gap) / 2;
        Rect::new(sx + (idx as u32) * (w + gap), panel.y + 150, w, 24)
    }

    pub fn login_input_box_rect(panel: Rect) -> Rect {
        let w = 216u32.min(panel.w.saturating_sub(124));
        let sx = panel.x + panel.w.saturating_sub(w + 82) / 2;
        Rect::new(sx, panel.y + 186, w, 36)
    }

    pub fn login_submit_button_rect(panel: Rect, needs_secret: bool) -> Rect {
        if needs_secret {
            let ib = Self::login_input_box_rect(panel);
            Rect::new(ib.x + ib.w + 8, ib.y, 74, 36)
        } else {
            let w = 180u32;
            Rect::new(panel.x + panel.w.saturating_sub(w) / 2, panel.y + 186, w, 38)
        }
    }

    fn submit_login_attempt(&mut self) {
        let sel = *self.login_entry_ref(self.login_selected_idx);
        let mut cred = [0u8; 48];
        let clen = self.login_input_len.min(48);
        cred[..clen].copy_from_slice(&self.login_input_buf[..clen]);
        scrub_secret(&mut self.login_input_buf);
        self.login_input_len = 0;
        self.rebuild_login_masked_label();

        self.push_action(ShellSecurityAction::AttemptSessionLogin {
            username: sel.username,
            use_liberate_id_factor: self.login_use_liberate_id && sel.liberate_id_linked,
            credential: cred,
            credential_len: clen as u8,
        });
        scrub_secret(&mut cred);
    }

    pub fn handle_login_overlay_pointer(
        &mut self,
        ux: u32,
        uy: u32,
        uw: u32,
        uh: u32,
        x: i32,
        y: i32,
    ) -> bool {
        if !self.login_overlay_active {
            return false;
        }
        let panel = Self::login_panel_rect(ux, uy, uw, uh);
        let total = self.login_total_entries();
        let page_start = self.login_page * LOGIN_CARDS_PER_PAGE;
        let visible = total.saturating_sub(page_start).min(LOGIN_CARDS_PER_PAGE);

        if total > LOGIN_CARDS_PER_PAGE {
            if Self::login_page_prev_rect(ux, uy, uw, uh, visible).contains_point(x, y)
                && self.login_page > 0
            {
                self.login_page -= 1;
                return true;
            }
            if Self::login_page_next_rect(ux, uy, uw, uh, visible).contains_point(x, y)
                && (self.login_page + 1) * LOGIN_CARDS_PER_PAGE < total
            {
                self.login_page += 1;
                return true;
            }
        }

        for slot in 0..visible {
            if Self::login_switcher_pill_rect(ux, uy, uw, uh, slot, visible).contains_point(x, y) {
                let new_idx = page_start + slot;
                if new_idx != self.login_selected_idx {
                    self.login_selected_idx = new_idx;
                    self.login_use_liberate_id = false;
                    scrub_secret(&mut self.login_input_buf);
                    self.login_input_len = 0;
                    self.login_error_banner.clear();
                    self.rebuild_login_masked_label();
                }
                return true;
            }
        }

        let sel = *self.login_entry_ref(self.login_selected_idx);
        if sel.liberate_id_linked {
            for fi in 0..2 {
                if Self::login_factor_pill_rect(panel, fi).contains_point(x, y) {
                    self.login_use_liberate_id = fi == 1;
                    scrub_secret(&mut self.login_input_buf);
                    self.login_input_len = 0;
                    self.login_error_banner.clear();
                    self.rebuild_login_masked_label();
                    return true;
                }
            }
        }

        let needs_secret =
            sel.password_required || (self.login_use_liberate_id && sel.liberate_id_linked);
        if Self::login_submit_button_rect(panel, needs_secret).contains_point(x, y) {
            self.submit_login_attempt();
            return true;
        }
        true
    }

    pub fn handle_login_overlay_key(&mut self, keycode: u16, shift: bool) -> bool {
        if !self.login_overlay_active {
            return false;
        }
        match keycode {
            EVDEV_ENTER => {
                self.submit_login_attempt();
                return true;
            }
            EVDEV_BACKSPACE => {
                if self.login_input_len > 0 {
                    self.login_input_len -= 1;
                    self.login_input_buf[self.login_input_len] = black_box(0);
                    self.rebuild_login_masked_label();
                }
                return true;
            }
            EVDEV_ESC => {
                scrub_secret(&mut self.login_input_buf);
                self.login_input_len = 0;
                self.login_error_banner.clear();
                self.rebuild_login_masked_label();
                return true;
            }
            EVDEV_TAB => {
                let total = self.login_total_entries().max(1);
                self.login_selected_idx = (self.login_selected_idx + 1) % total;
                self.login_page = self.login_selected_idx / LOGIN_CARDS_PER_PAGE;
                self.login_use_liberate_id = false;
                scrub_secret(&mut self.login_input_buf);
                self.login_input_len = 0;
                self.login_error_banner.clear();
                self.rebuild_login_masked_label();
                return true;
            }
            _ => {}
        }

        let sel = *self.login_entry_ref(self.login_selected_idx);
        let needs_secret =
            sel.password_required || (self.login_use_liberate_id && sel.liberate_id_linked);
        if needs_secret {
            if let Some(ch) = evdev_to_ascii(keycode, shift) {
                if (0x21..=0x7E).contains(&ch) && self.login_input_len < self.login_input_buf.len()
                {
                    self.login_input_buf[self.login_input_len] = ch;
                    self.login_input_len += 1;
                    self.login_error_banner.clear();
                    self.rebuild_login_masked_label();
                }
            }
        }
        true
    }

    pub fn render_login_overlay<'a>(
        &'a self,
        scene: &mut SceneBuilder<'a>,
        loc: LocaleId,
        clock_text: &'a str,
        ux: u32,
        uy: u32,
        uw: u32,
        uh: u32,
    ) {
        self.render_login_overlay_ex(scene, loc, clock_text, ux, uy, uw, uh, false);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn render_login_overlay_ex<'a>(
        &'a self,
        scene: &mut SceneBuilder<'a>,
        loc: LocaleId,
        clock_text: &'a str,
        ux: u32,
        uy: u32,
        uw: u32,
        uh: u32,
        skip_backdrop: bool,
    ) {
        let is_zh = matches!(loc, LocaleId::ZhHk | LocaleId::ZhCn);
        let full = Rect::new(ux, uy, uw, uh);
        if !skip_backdrop {
            scene.aurora_backdrop(full, 132);
        }

        let bar_h = 28u32;
        let top_bar = Rect::new(ux, uy, uw, bar_h);
        scene.alpha_rect(top_bar, RgbaColor::rgba(0x16, 0x14, 0x2A, 178));
        scene.alpha_rect(
            Rect::new(ux, uy + bar_h - 1, uw, 1),
            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 42),
        );
        let lh = line_height_for_scale(1);
        let ty = uy + bar_h.saturating_sub(lh) / 2;
        scene.liberate_logo(
            Rect::new(ux + 12, uy + bar_h.saturating_sub(15) / 2, 17, 15),
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 250),
        );
        scene.text_rgba(
            ux + 38,
            ty,
            1,
            "Liberate",
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 245),
        );

        if !clock_text.is_empty() && uw > 240 {
            let fitted_clock = fit_str_to_width(clock_text, uw.saturating_sub(160));
            let clock_w = measure_text_width(fitted_clock, 1);
            let clock_x = ux + uw.saturating_sub(clock_w + 16);
            scene.text_rgba(
                clock_x,
                ty,
                1,
                fitted_clock,
                RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, 238),
            );
        }

        let panel = Self::login_panel_rect(ux, uy, uw, uh);
        scene.rounded_rect(panel, 18, RgbaColor::rgba(0x18, 0x14, 0x2F, 218));
        scene.rounded_border(
            panel,
            18,
            1,
            RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, 165),
        );

        let sel = self.login_entry_ref(self.login_selected_idx);
        let av = Rect::new(panel.x + panel.w.saturating_sub(68) / 2, panel.y + 22, 68, 68);
        scene.rounded_rect(av, 34, Self::avatar_palette(sel.avatar_color_idx, 248));
        scene.rounded_border(
            av,
            34,
            2,
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 95),
        );
        draw_centered_text(
            scene,
            av,
            2,
            sel.initial_label.as_str(),
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 255),
        );

        let disp_name = if sel.authority == UiAccountAuthority::Guest && is_zh {
            "訪客 Guest"
        } else {
            sel.display_name.as_str()
        };
        draw_centered_text(
            scene,
            Rect::new(panel.x + 20, panel.y + 100, panel.w.saturating_sub(40), 22),
            1,
            disp_name,
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 250),
        );

        let sub_str = if is_zh {
            sel.login_sub_zh.as_str()
        } else {
            sel.login_sub_en.as_str()
        };
        draw_centered_text(
            scene,
            Rect::new(panel.x + 20, panel.y + 123, panel.w.saturating_sub(40), 20),
            1,
            sub_str,
            if sel.liberate_id_linked {
                RgbaColor::from_rgb(LiberatePalette::SECONDARY, 235)
            } else {
                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 205)
            },
        );

        let needs_secret =
            sel.password_required || (self.login_use_liberate_id && sel.liberate_id_linked);

        if sel.liberate_id_linked {
            let p0 = Self::login_factor_pill_rect(panel, 0);
            let p1 = Self::login_factor_pill_rect(panel, 1);
            scene.rounded_rect(
                p0,
                8,
                if !self.login_use_liberate_id {
                    RgbaColor::from_rgb(LiberatePalette::SECONDARY, 230)
                } else {
                    RgbaColor::rgba(0x26, 0x20, 0x42, 195)
                },
            );
            draw_centered_text(
                scene,
                p0,
                1,
                if is_zh { "密碼 / PIN" } else { "Password" },
                if !self.login_use_liberate_id {
                    RgbaColor::from_rgb(LiberatePalette::DEEP_CANVAS, 255)
                } else {
                    RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 235)
                },
            );

            scene.rounded_rect(
                p1,
                8,
                if self.login_use_liberate_id {
                    RgbaColor::from_rgb(LiberatePalette::SECONDARY, 230)
                } else {
                    RgbaColor::rgba(0x26, 0x20, 0x42, 195)
                },
            );
            draw_centered_text(
                scene,
                p1,
                1,
                "Liberate ID",
                if self.login_use_liberate_id {
                    RgbaColor::from_rgb(LiberatePalette::DEEP_CANVAS, 255)
                } else {
                    RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 235)
                },
            );
        }

        if needs_secret {
            let ib = Self::login_input_box_rect(panel);
            scene.rounded_rect(ib, 9, RgbaColor::rgba(0x0D, 0x0A, 0x1B, 238));
            scene.rounded_border(
                ib,
                9,
                1,
                RgbaColor::from_rgb(LiberatePalette::SECONDARY, 210),
            );
            let txt_col = if self.login_input_len == 0 {
                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 155)
            } else {
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 250)
            };
            let fitted_mask =
                fit_str_to_width(self.login_masked_display.as_str(), ib.w.saturating_sub(24));
            scene.text_rgba(
                ib.x + 12,
                ib.y + ib.h.saturating_sub(lh) / 2,
                1,
                fitted_mask,
                txt_col,
            );
        }

        let sb = Self::login_submit_button_rect(panel, needs_secret);
        scene.rounded_rect(sb, 9, RgbaColor::from_rgb(LiberatePalette::SECONDARY, 242));
        let btn_lbl = if is_zh { "登入" } else { "Sign In" };
        draw_centered_text(
            scene,
            sb,
            1,
            btn_lbl,
            RgbaColor::from_rgb(LiberatePalette::DEEP_CANVAS, 255),
        );

        if needs_secret && !sel.password_hint.is_empty() {
            let prefix = if is_zh { "密碼提示：" } else { "Hint: " };
            let max_w = panel.w.saturating_sub(44);
            let pw = measure_text_width(prefix, 1);
            let fitted_hint = fit_str_to_width(sel.password_hint.as_str(), max_w.saturating_sub(pw));
            let hw = measure_text_width(fitted_hint, 1);
            let total_w = pw.saturating_add(hw);
            let hx = panel.x + panel.w.saturating_sub(total_w) / 2;
            let hy = panel.y + 228 + 18u32.saturating_sub(lh) / 2;
            let col = RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, 215);
            scene.text_rgba(hx, hy, 1, prefix, col);
            scene.text_rgba(hx + pw, hy, 1, fitted_hint, col);
        }

        if !self.login_error_banner.is_empty() {
            let eb_y = if needs_secret && !sel.password_hint.is_empty() {
                panel.y + 252
            } else {
                panel.y + 236
            };
            let eb = Rect::new(panel.x + 24, eb_y, panel.w.saturating_sub(48), 26);
            scene.rounded_rect(
                eb,
                7,
                RgbaColor::from_rgb(LiberatePalette::ALERT_CRIMSON, 220),
            );
            draw_centered_text(
                scene,
                eb,
                1,
                if is_zh {
                    "密碼或驗證權杖不正確，請重試"
                } else {
                    self.login_error_banner.as_str()
                },
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 255),
            );
        }

        let total = self.login_total_entries();
        let page_start = self.login_page * LOGIN_CARDS_PER_PAGE;
        let visible = total.saturating_sub(page_start).min(LOGIN_CARDS_PER_PAGE);

        if total > LOGIN_CARDS_PER_PAGE {
            let pr = Self::login_page_prev_rect(ux, uy, uw, uh, visible);
            let nr = Self::login_page_next_rect(ux, uy, uw, uh, visible);
            scene.rounded_rect(pr, 8, RgbaColor::rgba(0x24, 0x1E, 0x42, 210));
            draw_centered_text(
                scene,
                pr,
                1,
                "<",
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 230),
            );
            scene.rounded_rect(nr, 8, RgbaColor::rgba(0x24, 0x1E, 0x42, 210));
            draw_centered_text(
                scene,
                nr,
                1,
                ">",
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 230),
            );
        }

        for slot in 0..visible {
            let idx = page_start + slot;
            let pill = Self::login_switcher_pill_rect(ux, uy, uw, uh, slot, visible);
            let selected = idx == self.login_selected_idx;
            scene.rounded_rect(
                pill,
                21,
                if selected {
                    RgbaColor::rgba(0x38, 0x28, 0x6A, 236)
                } else {
                    RgbaColor::rgba(0x18, 0x14, 0x2E, 195)
                },
            );
            if selected {
                scene.rounded_border(
                    pill,
                    21,
                    1,
                    RgbaColor::from_rgb(LiberatePalette::SECONDARY, 235),
                );
            }
            let entry = self.login_entry_ref(idx);
            let mini_av = Rect::new(pill.x + 7, pill.y + 7, 28, 28);
            scene.rounded_rect(mini_av, 14, Self::avatar_palette(entry.avatar_color_idx, 245));
            draw_centered_text(
                scene,
                mini_av,
                1,
                entry.initial_label.as_str(),
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 255),
            );

            let u_lbl = if entry.authority == UiAccountAuthority::Guest && is_zh {
                "訪客"
            } else if !entry.display_name.is_empty() {
                entry.display_name.as_str()
            } else {
                entry.username.as_str()
            };
            let fitted_u = fit_str_to_width(u_lbl, pill.w.saturating_sub(48));
            scene.text_rgba(
                pill.x + 41,
                pill.y + pill.h.saturating_sub(lh) / 2,
                1,
                fitted_u,
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 242),
            );
        }

    }

    // =========================================================================
    // 2. 「系統設定 -> 帳戶與 Liberate ID」置頂分頁
    // =========================================================================

    pub fn settings_hero_cta_btn_rect(cx: u32, cw: u32, win_y: u32) -> Rect {
        let bw = 78u32.min(cw / 3);
        Rect::new(cx + cw.saturating_sub(bw + 12), win_y + 108, bw, 30)
    }

    pub fn settings_action_btn_rect(cx: u32, cw: u32, win_y: u32, idx: usize) -> Rect {
        let gap = 6u32;
        let bw = cw.saturating_sub(gap * 3) / 4;
        Rect::new(cx + (idx as u32) * (bw + gap), win_y + 174, bw, 30)
    }

    pub fn settings_page_next_btn_rect(cx: u32, cw: u32, win_y: u32) -> Rect {
        Rect::new(cx + cw.saturating_sub(64), win_y + 212, 64, 22)
    }

    pub fn settings_account_row_edit_rect(cx: u32, cw: u32, win_y: u32, row: usize) -> Rect {
        Rect::new(
            cx + cw.saturating_sub(118),
            win_y + 242 + (row as u32) * 32,
            46,
            20,
        )
    }

    pub fn settings_account_row_switch_rect(cx: u32, cw: u32, win_y: u32, row: usize) -> Rect {
        Rect::new(
            cx + cw.saturating_sub(66),
            win_y + 242 + (row as u32) * 32,
            58,
            20,
        )
    }

    pub fn handle_settings_accounts_click(
        &mut self,
        cx: u32,
        cw: u32,
        win_y: u32,
        x: i32,
        y: i32,
    ) -> bool {
        if Self::settings_hero_cta_btn_rect(cx, cw, win_y).contains_point(x, y) {
            let cur = self.active_account_entry();
            if cur.liberate_id_linked {
                self.push_action(ShellSecurityAction::UnlinkLiberateId {
                    username: cur.username,
                });
            } else {
                self.open_account_modal(AccountModalKind::BrowserLiberateId);
            }
            return true;
        }

        if Self::settings_action_btn_rect(cx, cw, win_y, 0).contains_point(x, y) {
            self.open_account_modal(AccountModalKind::ChangePassword);
            return true;
        }
        if Self::settings_action_btn_rect(cx, cw, win_y, 1).contains_point(x, y) {
            self.open_account_modal(AccountModalKind::AddAccount);
            return true;
        }
        if Self::settings_action_btn_rect(cx, cw, win_y, 2).contains_point(x, y) {
            self.activate_login_overlay(None);
            self.push_action(ShellSecurityAction::LockSessionToLogin);
            return true;
        }
        if Self::settings_action_btn_rect(cx, cw, win_y, 3).contains_point(x, y) {
            self.activate_login_overlay(None);
            self.push_action(ShellSecurityAction::SignOutToLogin);
            return true;
        }

        if self.accounts.len() > SETTINGS_ACCOUNTS_PER_PAGE
            && Self::settings_page_next_btn_rect(cx, cw, win_y).contains_point(x, y)
        {
            let pages =
                (self.accounts.len() + SETTINGS_ACCOUNTS_PER_PAGE - 1) / SETTINGS_ACCOUNTS_PER_PAGE;
            self.settings_list_page = (self.settings_list_page + 1) % pages;
            self.rebuild_account_labels();
            return true;
        }

        let start = self.settings_list_page * SETTINGS_ACCOUNTS_PER_PAGE;
        let vis = self
            .accounts
            .len()
            .saturating_sub(start)
            .min(SETTINGS_ACCOUNTS_PER_PAGE);
        for row in 0..vis {
            if Self::settings_account_row_edit_rect(cx, cw, win_y, row).contains_point(x, y) {
                self.open_edit_account_modal(start + row);
                return true;
            }
            if Self::settings_account_row_switch_rect(cx, cw, win_y, row).contains_point(x, y) {
                let target = self.accounts[start + row];
                if target.principal_id != self.active_principal_id {
                    self.activate_login_overlay(Some(target.username.as_str()));
                    self.push_action(ShellSecurityAction::LockSessionToLogin);
                }
                return true;
            }
        }
        false
    }

    pub fn render_settings_accounts_pane<'a>(
        &'a self,
        scene: &mut SceneBuilder<'a>,
        loc: LocaleId,
        win_rect: Rect,
        cx: u32,
        cw: u32,
        body_a: u8,
    ) {
        let is_zh = matches!(loc, LocaleId::ZhHk | LocaleId::ZhCn);
        let lh = line_height_for_scale(1);

        let hero = Rect::new(cx, win_rect.y + 82, cw, 82);
        scene.rounded_rect(
            hero,
            12,
            RgbaColor::rgba(0x1E, 0x18, 0x3A, body_a.min(228)),
        );
        scene.rounded_border(
            hero,
            12,
            1,
            RgbaColor::from_rgb(LiberatePalette::SECONDARY, body_a.min(140)),
        );

        let cur = self.active_account_ref();
        let av = Rect::new(hero.x + 12, hero.y + 19, 44, 44);
        scene.rounded_rect(av, 22, Self::avatar_palette(cur.avatar_color_idx, body_a));
        draw_centered_text(
            scene,
            av,
            1,
            cur.initial_label.as_str(),
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, body_a),
        );

        let cta = Self::settings_hero_cta_btn_rect(cx, cw, win_rect.y);
        if cur.liberate_id_linked {
            scene.rounded_rect(cta, 8, RgbaColor::rgba(0x32, 0x28, 0x58, body_a));
            draw_centered_text(
                scene,
                cta,
                1,
                if is_zh { "登出 ID" } else { "Sign Out" },
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, body_a),
            );
        } else {
            scene.rounded_rect(cta, 8, RgbaColor::from_rgb(LiberatePalette::SECONDARY, body_a));
            draw_centered_text(
                scene,
                cta,
                1,
                if is_zh { "登入" } else { "Sign In" },
                RgbaColor::from_rgb(LiberatePalette::DEEP_CANVAS, body_a),
            );
        }

        let text_x = hero.x + 66;
        let max_tw = cta.x.saturating_sub(text_x + 10);
        scene.text_rgba(
            text_x,
            hero.y + 12,
            1,
            fit_str_to_width(self.active_hero_title.as_str(), max_tw),
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, body_a),
        );
        let line2 = if is_zh {
            self.active_hero_line2_zh.as_str()
        } else {
            self.active_hero_line2_en.as_str()
        };
        scene.text_rgba(
            text_x,
            hero.y + 33,
            1,
            fit_str_to_width(line2, max_tw),
            if cur.liberate_id_linked {
                RgbaColor::rgba(0x34, 0xD3, 0x99, body_a)
            } else {
                RgbaColor::from_rgb(LiberatePalette::SECONDARY, body_a)
            },
        );
        let line3 = if is_zh {
            self.active_hero_line3_zh.as_str()
        } else {
            self.active_hero_line3_en.as_str()
        };
        scene.text_rgba(
            text_x,
            hero.y + 53,
            1,
            fit_str_to_width(line3, max_tw),
            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, body_a.min(210)),
        );

        let action_labels = if is_zh {
            ["密碼設定", "+ 新增帳戶", "切換用戶", "登出"]
        } else {
            ["Password", "+ Add User", "Switch User", "Sign Out"]
        };
        for (ai, &albl) in action_labels.iter().enumerate() {
            let br = Self::settings_action_btn_rect(cx, cw, win_rect.y, ai);
            let highlight_pw = ai == 0 && !cur.password_required;
            let is_signout = ai == 3;
            scene.rounded_rect(
                br,
                8,
                if highlight_pw {
                    RgbaColor::rgba(0x42, 0x30, 0x1E, body_a.min(225))
                } else if is_signout {
                    RgbaColor::rgba(0x3A, 0x1C, 0x28, body_a.min(220))
                } else {
                    RgbaColor::rgba(0x27, 0x20, 0x48, body_a.min(215))
                },
            );
            scene.rounded_border(
                br,
                8,
                1,
                if highlight_pw {
                    RgbaColor::rgba(0xF5, 0x9E, 0x0B, body_a.min(200))
                } else if is_signout {
                    RgbaColor::from_rgb(LiberatePalette::ALERT_CRIMSON, body_a.min(165))
                } else {
                    RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, body_a.min(120))
                },
            );
            draw_centered_text(
                scene,
                br,
                1,
                albl,
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, body_a),
            );
        }

        let sec_hdr = if is_zh {
            "此裝置上的帳戶"
        } else {
            "Accounts on this device"
        };
        scene.text_rgba(
            cx,
            win_rect.y + 215,
            1,
            fit_str_to_width(sec_hdr, cw.saturating_sub(72)),
            RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, body_a.min(220)),
        );
        if self.accounts.len() > SETTINGS_ACCOUNTS_PER_PAGE {
            let pb = Self::settings_page_next_btn_rect(cx, cw, win_rect.y);
            scene.rounded_rect(pb, 6, RgbaColor::rgba(0x26, 0x1F, 0x46, body_a.min(200)));
            draw_centered_text(
                scene,
                pb,
                1,
                self.settings_page_badge.as_str(),
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, body_a),
            );
        }

        let start = self.settings_list_page * SETTINGS_ACCOUNTS_PER_PAGE;
        let vis = self
            .accounts
            .len()
            .saturating_sub(start)
            .min(SETTINGS_ACCOUNTS_PER_PAGE);
        for row in 0..vis {
            let ry = win_rect.y + 238 + (row as u32) * 32;
            if ry + 28 > win_rect.bottom().saturating_sub(8) {
                break;
            }
            let acc = &self.accounts[start + row];
            let is_cur = acc.principal_id == self.active_principal_id;
            let rr = Rect::new(cx, ry, cw, 28);
            scene.rounded_rect(rr, 7, RgbaColor::rgba(0x17, 0x13, 0x2D, body_a.min(195)));

            let dot = Rect::new(cx + 8, ry + 5, 18, 18);
            scene.rounded_rect(dot, 9, Self::avatar_palette(acc.avatar_color_idx, body_a));

            let eb = Self::settings_account_row_edit_rect(cx, cw, win_rect.y, row);
            let can_edit_row = cur.authority != UiAccountAuthority::Guest && (cur.is_admin || is_cur);
            if can_edit_row {
                scene.rounded_rect(eb, 5, RgbaColor::rgba(0x28, 0x22, 0x4A, body_a.min(220)));
                draw_centered_text(
                    scene,
                    eb,
                    1,
                    if is_zh { "編輯" } else { "Edit" },
                    RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, body_a),
                );
            }
            let sb = Self::settings_account_row_switch_rect(cx, cw, win_rect.y, row);
            if is_cur {
                scene.rounded_rect(sb, 5, RgbaColor::rgba(0x22, 0x38, 0x3A, body_a.min(200)));
                draw_centered_text(
                    scene,
                    sb,
                    1,
                    if is_zh { "使用中" } else { "Active" },
                    RgbaColor::rgba(0x34, 0xD3, 0x99, body_a),
                );
            } else {
                scene.rounded_rect(sb, 5, RgbaColor::rgba(0x32, 0x26, 0x5C, body_a));
                draw_centered_text(
                    scene,
                    sb,
                    1,
                    if is_zh { "切換" } else { "Switch" },
                    RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, body_a),
                );
            }

            let row_txt = if is_zh {
                acc.summary_line_zh.as_str()
            } else {
                acc.summary_line.as_str()
            };
            let row_right_edge = if can_edit_row { eb.x } else { sb.x };
            let row_max = row_right_edge.saturating_sub(cx + 34 + 8);
            scene.text_rgba(
                cx + 34,
                ry + 28u32.saturating_sub(lh) / 2,
                1,
                fit_str_to_width(row_txt, row_max),
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, body_a),
            );
        }

        if !self.settings_feedback.is_empty() {
            let fy = win_rect.bottom().saturating_sub(24);
            if fy > win_rect.y + 240 + (vis as u32) * 32 {
                scene.text_rgba(
                    cx,
                    fy,
                    1,
                    fit_str_to_width(self.settings_feedback.as_str(), cw),
                    RgbaColor::from_rgb(LiberatePalette::SECONDARY, body_a),
                );
            }
        }
    }

    // =========================================================================
    // 3. 「系統設定 -> 私隱與保安」分頁（macOS TCC 分項授權矩陣 + CSpace 沙盒控制碼 + Gatekeeper）
    // =========================================================================

    pub fn settings_privacy_matrix_cell_rect(cx: u32, cw: u32, win_y: u32, idx: usize) -> Rect {
        if idx >= 8 {
            return Rect::EMPTY;
        }
        let gap_x = 8u32;
        let col_w = cw.saturating_sub(gap_x) / 2;
        let col = (idx % 2) as u32;
        let row = (idx / 2) as u32;
        Rect::new(
            cx + col * (col_w + gap_x),
            win_y + 160 + row * 40,
            col_w,
            34,
        )
    }

    pub fn settings_privacy_app_cap_rect(
        cx: u32,
        cw: u32,
        win_y: u32,
        row: usize,
        cap_col: usize,
    ) -> Rect {
        if cap_col >= 4 {
            return Rect::EMPTY;
        }
        let right = cx + cw;
        let btn_w = 52u32;
        let gap = 4u32;
        let total_right = 4 * btn_w + 3 * gap + 6;
        let bx = right
            .saturating_sub(total_right)
            .saturating_add((cap_col as u32) * (btn_w + gap));
        Rect::new(bx, win_y + 349 + (row as u32) * 38, btn_w, 24)
    }

    pub fn settings_privacy_app_net_rect(cx: u32, cw: u32, win_y: u32, row: usize) -> Rect {
        Self::settings_privacy_app_cap_rect(cx, cw, win_y, row, 0)
    }

    pub fn settings_privacy_app_vfs_rect(cx: u32, cw: u32, win_y: u32, row: usize) -> Rect {
        Self::settings_privacy_app_cap_rect(cx, cw, win_y, row, 1)
    }

    pub fn settings_privacy_page_btn_rect(cx: u32, cw: u32, win_y: u32) -> Rect {
        Rect::new(cx + cw.saturating_sub(68), win_y + 322, 68, 20)
    }

    pub fn settings_privacy_gatekeeper_rect(cx: u32, cw: u32, win_y: u32, idx: usize) -> Rect {
        let gap = 8u32;
        let bw = cw.saturating_sub(gap) / 2;
        Rect::new(cx + (idx as u32) * (bw + gap), win_y + 448, bw, 30)
    }

    pub fn settings_privacy_sec_toggle_rect(cx: u32, cw: u32, win_y: u32, idx: usize) -> Rect {
        let gap = 8u32;
        let bw = cw.saturating_sub(gap) / 2;
        Rect::new(cx + (idx as u32) * (bw + gap), win_y + 486, bw, 32)
    }

    pub fn handle_settings_privacy_click(
        &mut self,
        cx: u32,
        cw: u32,
        win_y: u32,
        x: i32,
        y: i32,
    ) -> bool {
        self.handle_settings_privacy_click_scrolled(cx, cw, win_y, 0, x, y)
    }

    pub fn handle_settings_privacy_click_scrolled(
        &mut self,
        cx: u32,
        cw: u32,
        win_y: u32,
        scroll_y: u32,
        x: i32,
        y_screen: i32,
    ) -> bool {
        let y = y_screen + (scroll_y as i32);

        for (idx, &bit) in PRIVACY_MATRIX_BITS.iter().enumerate() {
            if Self::settings_privacy_matrix_cell_rect(cx, cw, win_y, idx).contains_point(x, y) {
                let next_grant = (self.global_privacy_mask & bit) == 0;
                if next_grant {
                    self.global_privacy_mask |= bit;
                } else {
                    self.global_privacy_mask &= !bit;
                }
                self.rebuild_privacy_cspace_banner();
                self.push_action(ShellSecurityAction::SetGlobalPrivacyPerm {
                    perm_bit: bit,
                    grant: next_grant,
                });
                return true;
            }
        }

        let per_page = 2usize;
        if self.sandbox_perms.len() > per_page
            && Self::settings_privacy_page_btn_rect(cx, cw, win_y).contains_point(x, y)
        {
            let pages = (self.sandbox_perms.len() + per_page - 1) / per_page;
            self.privacy_perm_page = (self.privacy_perm_page + 1) % pages.max(1);
            return true;
        }
        let start = (self.privacy_perm_page * per_page).min(self.sandbox_perms.len());
        let vis = self.sandbox_perms.len().saturating_sub(start).min(per_page);
        for row in 0..vis {
            let entry = self.sandbox_perms[start + row];
            if Self::settings_privacy_app_cap_rect(cx, cw, win_y, row, 0).contains_point(x, y) {
                self.push_action(ShellSecurityAction::ToggleSandboxNetCap {
                    window_id: entry.window_id,
                    grant: !entry.has_net_cap,
                });
                return true;
            }
            if Self::settings_privacy_app_cap_rect(cx, cw, win_y, row, 1).contains_point(x, y) {
                self.push_action(ShellSecurityAction::ToggleSandboxHomeCap {
                    window_id: entry.window_id,
                    grant: !entry.has_home_vfs_cap,
                });
                return true;
            }
            if Self::settings_privacy_app_cap_rect(cx, cw, win_y, row, 2).contains_point(x, y) {
                let av_bits = PRIV_PERM_CAMERA | PRIV_PERM_MICROPHONE;
                let has_av = (entry.privacy_mask & av_bits) != 0;
                self.push_action(ShellSecurityAction::ToggleSandboxPrivacyCap {
                    window_id: entry.window_id,
                    perm_bits: av_bits,
                    grant: !has_av,
                });
                return true;
            }
            if Self::settings_privacy_app_cap_rect(cx, cw, win_y, row, 3).contains_point(x, y) {
                let has_scr = (entry.privacy_mask & PRIV_PERM_SCREEN_CAPTURE) != 0;
                self.push_action(ShellSecurityAction::ToggleSandboxPrivacyCap {
                    window_id: entry.window_id,
                    perm_bits: PRIV_PERM_SCREEN_CAPTURE,
                    grant: !has_scr,
                });
                return true;
            }
        }

        for gi in 0..2usize {
            if Self::settings_privacy_gatekeeper_rect(cx, cw, win_y, gi).contains_point(x, y) {
                self.install_gatekeeper_mode = gi as u8;
                self.push_action(ShellSecurityAction::SetInstallGatekeeperMode(gi as u8));
                return true;
            }
        }
        if Self::settings_privacy_sec_toggle_rect(cx, cw, win_y, 0).contains_point(x, y) {
            self.usb_lockdown_when_locked = !self.usb_lockdown_when_locked;
            self.push_action(ShellSecurityAction::SetUsbLockdownOnSleep(
                self.usb_lockdown_when_locked,
            ));
            return true;
        }
        if Self::settings_privacy_sec_toggle_rect(cx, cw, win_y, 1).contains_point(x, y) {
            self.share_crash_diagnostics = !self.share_crash_diagnostics;
            self.push_action(ShellSecurityAction::SetDiagnosticTelemetry(
                self.share_crash_diagnostics,
            ));
            return true;
        }

        false
    }

    pub fn render_settings_privacy_pane<'a>(
        &'a self,
        scene: &mut SceneBuilder<'a>,
        loc: LocaleId,
        win_rect: Rect,
        cx: u32,
        cw: u32,
        body_a: u8,
    ) {
        self.render_settings_privacy_pane_scrolled(scene, loc, win_rect, 0, cx, cw, body_a);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn render_settings_privacy_pane_scrolled<'a>(
        &'a self,
        scene: &mut SceneBuilder<'a>,
        loc: LocaleId,
        win_rect: Rect,
        scroll_y: u32,
        cx: u32,
        cw: u32,
        body_a: u8,
    ) {
        let is_zh = matches!(loc, LocaleId::ZhHk | LocaleId::ZhCn);
        let is_hk = matches!(loc, LocaleId::ZhHk);
        let lh = line_height_for_scale(1);
        let pane_top = win_rect.y + 76;
        let pane_bot = win_rect.bottom().saturating_sub(6);

        let shift_rect = |rc: Rect| -> Rect {
            if rc.is_empty() {
                return Rect::EMPTY;
            }
            let ny = (rc.y as i32) - (scroll_y as i32);
            let nb = ny + (rc.h as i32);
            if nb <= (pane_top as i32) || ny >= (pane_bot as i32) || ny < 0 {
                return Rect::EMPTY;
            }
            Rect::new(rc.x, ny as u32, rc.w, rc.h)
        };

        let info_card = shift_rect(Rect::new(cx, win_rect.y + 82, cw, 50));
        if !info_card.is_empty() {
            scene.rounded_rect(
                info_card,
                10,
                RgbaColor::rgba(0x1B, 0x16, 0x34, body_a.min(220)),
            );
            scene.rounded_border(
                info_card,
                10,
                1,
                RgbaColor::from_rgb(LiberatePalette::SECONDARY, body_a.min(155)),
            );
            draw_protection_badge(
                scene,
                Rect::new(info_card.x + 12, info_card.y + 12, 26, 26),
                true,
                false,
                body_a,
            );
            let tx = info_card.x + 48;
            let tw = info_card.w.saturating_sub(58);
            scene.text_rgba(
                tx,
                info_card.y + 7,
                1,
                fit_str_to_width(
                    if is_hk {
                        "微核心 CSpace 私隱與保安閘門（預設拒絕未授權存取）"
                    } else if is_zh {
                        "微内核 CSpace 隐私与安全闸门（默认拒绝未授权访问）"
                    } else {
                        "Microkernel CSpace Privacy & Security Gate (Default-Deny)"
                    },
                    tw,
                ),
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, body_a),
            );
            scene.text_rgba(
                tx,
                info_card.y + 27,
                1,
                fit_str_to_width(
                    if is_zh {
                        self.privacy_cspace_sub_zh.as_str()
                    } else {
                        self.privacy_cspace_sub_en.as_str()
                    },
                    tw,
                ),
                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, body_a),
            );
        }

        let m_hdr = shift_rect(Rect::new(cx, win_rect.y + 138, cw, 18));
        if !m_hdr.is_empty() {
            scene.text_rgba(
                m_hdr.x,
                m_hdr.y,
                1,
                fit_str_to_width(
                    if is_hk {
                        "私隱權限矩陣（點擊切換核心 CSpace 全域能力上限）："
                    } else if is_zh {
                        "隐私权限矩阵（点击切换内核 CSpace 全局能力上限）："
                    } else {
                        "Privacy Permissions Matrix (Kernel CSpace Capability Ceiling):"
                    },
                    cw,
                ),
                RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, body_a),
            );
        }

        let matrix_labels: [&str; 8] = match loc {
            LocaleId::ZhHk => [
                "定位服務",
                "相機",
                "咪高風",
                "檔案與資料夾",
                "螢幕錄影",
                "藍牙周邊",
                "輔助使用控制",
                "本機區域網絡",
            ],
            LocaleId::ZhCn => [
                "定位服务",
                "相机",
                "麦克风",
                "文件与文件夹",
                "屏幕录制",
                "蓝牙外设",
                "辅助功能控制",
                "本地局域网络",
            ],
            LocaleId::JaJp => [
                "位置情報サービス",
                "カメラ",
                "マイク",
                "ファイルとフォルダ",
                "画面収録",
                "Bluetooth",
                "アクセシビリティ",
                "ローカルネットワーク",
            ],
            LocaleId::KoKr => [
                "위치 서비스",
                "카메라",
                "마이크",
                "파일 및 폴더",
                "화면 기록",
                "Bluetooth",
                "손쉬운 사용 제어",
                "로컬 네트워크",
            ],
            LocaleId::EnUs => [
                "Location Services",
                "Camera",
                "Microphone",
                "Files & Folders",
                "Screen Recording",
                "Bluetooth",
                "Accessibility",
                "Local Network",
            ],
        };

        let badge_on = match loc {
            LocaleId::ZhHk | LocaleId::ZhCn => "允許",
            LocaleId::JaJp => "許可",
            LocaleId::KoKr => "허용",
            LocaleId::EnUs => "Allow",
        };
        let badge_off = match loc {
            LocaleId::ZhHk => "封鎖",
            LocaleId::ZhCn => "禁止",
            LocaleId::JaJp => "拒否",
            LocaleId::KoKr => "차단",
            LocaleId::EnUs => "Deny",
        };

        for (idx, &bit) in PRIVACY_MATRIX_BITS.iter().enumerate() {
            let cr = shift_rect(Self::settings_privacy_matrix_cell_rect(
                cx, cw, win_rect.y, idx,
            ));
            if cr.is_empty() {
                continue;
            }
            let granted = (self.global_privacy_mask & bit) != 0;
            scene.rounded_rect(
                cr,
                8,
                if granted {
                    RgbaColor::rgba(0x1D, 0x28, 0x3A, body_a.min(220))
                } else {
                    RgbaColor::rgba(0x17, 0x13, 0x2C, body_a.min(205))
                },
            );
            scene.rounded_border(
                cr,
                8,
                1,
                if granted {
                    RgbaColor::rgba(0x10, 0xB9, 0x81, body_a.min(185))
                } else {
                    RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, body_a.min(72))
                },
            );

            let pill = Rect::new(cr.right().saturating_sub(54), cr.y + 5, 46, 24);
            scene.rounded_rect(
                pill,
                6,
                if granted {
                    RgbaColor::rgba(0x10, 0xB9, 0x81, body_a.min(230))
                } else {
                    RgbaColor::rgba(0x36, 0x2A, 0x4C, body_a.min(210))
                },
            );
            draw_centered_text(
                scene,
                pill,
                1,
                if granted { badge_on } else { badge_off },
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, body_a),
            );

            let max_lw = pill.x.saturating_sub(cr.x + 14);
            scene.text_rgba(
                cr.x + 10,
                cr.y + cr.h.saturating_sub(lh) / 2,
                1,
                fit_str_to_width(matrix_labels[idx], max_lw),
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, body_a),
            );
        }

        let app_hdr = shift_rect(Rect::new(cx, win_rect.y + 324, cw, 18));
        if !app_hdr.is_empty() {
            scene.text_rgba(
                app_hdr.x,
                app_hdr.y,
                1,
                fit_str_to_width(
                    if is_hk {
                        "執行中應用程式個別授權（網絡 / 檔案 / 影音 / 螢幕）："
                    } else if is_zh {
                        "运行中应用程序个别授权（网络 / 文件 / 影音 / 屏幕）："
                    } else {
                        "Per-App CSpace Capabilities (Net / Files / Cam-Mic / Screen):"
                    },
                    cw.saturating_sub(74),
                ),
                RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, body_a),
            );
        }

        let per_page = 2usize;
        if self.sandbox_perms.len() > per_page {
            let pb = shift_rect(Self::settings_privacy_page_btn_rect(cx, cw, win_rect.y));
            if !pb.is_empty() {
                scene.rounded_rect(pb, 6, RgbaColor::rgba(0x26, 0x1F, 0x46, body_a.min(205)));
                draw_centered_text(
                    scene,
                    pb,
                    1,
                    if is_zh { "下一頁 >" } else { "Next >" },
                    RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, body_a),
                );
            }
        }

        let start = (self.privacy_perm_page * per_page).min(self.sandbox_perms.len());
        let vis = self.sandbox_perms.len().saturating_sub(start).min(per_page);
        if vis == 0 {
            let empty_box = shift_rect(Rect::new(cx, win_rect.y + 346, cw, 72));
            if !empty_box.is_empty() {
                scene.rounded_rect(
                    empty_box,
                    10,
                    RgbaColor::rgba(0x16, 0x12, 0x2A, body_a.min(195)),
                );
                draw_centered_text(
                    scene,
                    Rect::new(
                        empty_box.x + 12,
                        empty_box.y + 14,
                        empty_box.w.saturating_sub(24),
                        20,
                    ),
                    1,
                    if is_zh {
                        "目前沒有執行中的外部沙盒應用程式"
                    } else {
                        "No external sandboxed apps currently running"
                    },
                    RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, body_a),
                );
                draw_centered_text(
                    scene,
                    Rect::new(
                        empty_box.x + 12,
                        empty_box.y + 39,
                        empty_box.w.saturating_sub(24),
                        18,
                    ),
                    1,
                    if is_hk {
                        "啟動外部 .lba / Linux 沙盒應用後，可在此即時授予或撤銷其 CSpace 控制碼"
                    } else if is_zh {
                        "启动外部 .lba / Linux 沙盒应用后，可在此即时授予或撤销其 CSpace 句柄"
                    } else {
                        "Launch an external sandbox app to grant or revoke per-process CSpace caps"
                    },
                    RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, body_a),
                );
            }
        } else {
            let cap_short: [[&str; 2]; 4] = if is_zh {
                [
                    ["網絡:關", "網絡:開"],
                    ["檔案:關", "檔案:開"],
                    ["影音:關", "影音:開"],
                    ["螢幕:關", "螢幕:開"],
                ]
            } else {
                [
                    ["Net:OFF", "Net:ON"],
                    ["File:OFF", "File:ON"],
                    ["A/V:OFF", "A/V:ON"],
                    ["Scr:OFF", "Scr:ON"],
                ]
            };
            for row in 0..vis {
                let entry = &self.sandbox_perms[start + row];
                let rr = shift_rect(Rect::new(
                    cx,
                    win_rect.y + 344 + (row as u32) * 38,
                    cw,
                    34,
                ));
                if rr.is_empty() {
                    continue;
                }
                scene.rounded_rect(rr, 8, RgbaColor::rgba(0x18, 0x14, 0x2E, body_a.min(205)));
                let first_btn = shift_rect(Self::settings_privacy_app_cap_rect(
                    cx, cw, win_rect.y, row, 0,
                ));
                let name_max = first_btn.x.saturating_sub(rr.x + 14);
                scene.text_rgba(
                    rr.x + 10,
                    rr.y + 34u32.saturating_sub(lh) / 2,
                    1,
                    fit_str_to_width(entry.label.as_str(), name_max),
                    RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, body_a),
                );

                let states = [
                    entry.has_net_cap,
                    entry.has_home_vfs_cap,
                    (entry.privacy_mask & (PRIV_PERM_CAMERA | PRIV_PERM_MICROPHONE)) != 0,
                    (entry.privacy_mask & PRIV_PERM_SCREEN_CAPTURE) != 0,
                ];
                for col in 0..4usize {
                    let br = shift_rect(Self::settings_privacy_app_cap_rect(
                        cx, cw, win_rect.y, row, col,
                    ));
                    if br.is_empty() {
                        continue;
                    }
                    let on = states[col];
                    scene.rounded_rect(
                        br,
                        6,
                        if on {
                            RgbaColor::rgba(0x10, 0xB9, 0x81, body_a.min(225))
                        } else {
                            RgbaColor::rgba(0x36, 0x2A, 0x4C, body_a.min(210))
                        },
                    );
                    draw_centered_text(
                        scene,
                        br,
                        1,
                        cap_short[col][on as usize],
                        RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, body_a),
                    );
                }
            }
        }

        let sec_hdr = shift_rect(Rect::new(cx, win_rect.y + 426, cw, 18));
        if !sec_hdr.is_empty() {
            scene.text_rgba(
                sec_hdr.x,
                sec_hdr.y,
                1,
                fit_str_to_width(
                    if is_hk {
                        "保安政策：允許執行之應用程式來源與硬件防護"
                    } else if is_zh {
                        "安全策略：允许运行的应用程序来源与硬件防护"
                    } else {
                        "Security Policy: Allowed App Sources & Hardware Lockdown"
                    },
                    cw,
                ),
                RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, body_a),
            );
        }

        let gk_labels = if is_hk {
            ["僅限官方簽章套件 (.lbp)", "已簽章及已驗證開發者"]
        } else if is_zh {
            ["仅限官方签名套件 (.lbp)", "已签名及已验证开发者"]
        } else {
            ["Signed LBP Packages Only", "Signed & Verified Developers"]
        };
        for (gi, &glbl) in gk_labels.iter().enumerate() {
            let gr = shift_rect(Self::settings_privacy_gatekeeper_rect(
                cx, cw, win_rect.y, gi,
            ));
            if gr.is_empty() {
                continue;
            }
            let sel = self.install_gatekeeper_mode == (gi as u8);
            scene.rounded_rect(
                gr,
                7,
                if sel {
                    RgbaColor::from_rgb(LiberatePalette::SECONDARY, body_a.min(235))
                } else {
                    RgbaColor::rgba(0x22, 0x1C, 0x3F, body_a.min(205))
                },
            );
            draw_centered_text(
                scene,
                gr,
                1,
                fit_str_to_width(glbl, gr.w.saturating_sub(12)),
                if sel {
                    RgbaColor::from_rgb(LiberatePalette::DEEP_CANVAS, body_a)
                } else {
                    RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, body_a)
                },
            );
        }

        let sec_toggles = if is_hk {
            [
                ("鎖機時封鎖新外接配件", self.usb_lockdown_when_locked),
                ("分享崩潰診斷分析記錄", self.share_crash_diagnostics),
            ]
        } else if is_zh {
            [
                ("锁屏时封锁新外接配件", self.usb_lockdown_when_locked),
                ("分享崩溃诊断分析记录", self.share_crash_diagnostics),
            ]
        } else {
            [
                ("Block New Accessories When Locked", self.usb_lockdown_when_locked),
                ("Share Crash Diagnostics", self.share_crash_diagnostics),
            ]
        };
        for (ti, &(tlbl, ton)) in sec_toggles.iter().enumerate() {
            let tr = shift_rect(Self::settings_privacy_sec_toggle_rect(
                cx, cw, win_rect.y, ti,
            ));
            if tr.is_empty() {
                continue;
            }
            scene.rounded_rect(
                tr,
                8,
                if ton {
                    RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, body_a.min(225))
                } else {
                    RgbaColor::rgba(0x1B, 0x16, 0x34, body_a.min(205))
                },
            );
            scene.rounded_border(
                tr,
                8,
                1,
                if ton {
                    RgbaColor::from_rgb(LiberatePalette::SECONDARY, body_a.min(200))
                } else {
                    RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, body_a.min(72))
                },
            );
            draw_centered_text(
                scene,
                tr,
                1,
                fit_str_to_width(tlbl, tr.w.saturating_sub(14)),
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, body_a),
            );
        }

        if !self.privacy_feedback.is_empty() {
            let fr = shift_rect(Rect::new(cx, win_rect.y + 524, cw, 20));
            if !fr.is_empty() {
                scene.text_rgba(
                    fr.x,
                    fr.y,
                    1,
                    fit_str_to_width(self.privacy_feedback.as_str(), cw),
                    RgbaColor::from_rgb(LiberatePalette::SECONDARY, body_a),
                );
            }
        }
    }

    // =========================================================================
    // 4. 彈出式「瀏覽器風格 Liberate ID 登入 / 密碼設定 / 新增帳戶」模態視窗
    // =========================================================================

    pub fn account_modal_rect(ux: u32, uy: u32, uw: u32, uh: u32) -> Rect {
        let mw = 460u32.min(uw.saturating_sub(32));
        let mh = 384u32.min(uh.saturating_sub(28));
        Rect::new(
            ux + uw.saturating_sub(mw) / 2,
            uy + uh.saturating_sub(mh) / 2,
            mw,
            mh,
        )
    }

    pub fn account_modal_close_rect(modal: Rect) -> Rect {
        Rect::new(modal.right().saturating_sub(34), modal.y + 6, 24, 20)
    }

    pub fn account_modal_quick_domain_rect(modal: Rect) -> Rect {
        Rect::new(modal.right().saturating_sub(154), modal.y + 124, 134, 20)
    }

    pub fn account_modal_field1_rect(modal: Rect) -> Rect {
        Rect::new(modal.x + 20, modal.y + 146, modal.w.saturating_sub(40), 32)
    }

    pub fn account_modal_field2_rect(modal: Rect) -> Rect {
        Rect::new(modal.x + 20, modal.y + 202, modal.w.saturating_sub(40), 30)
    }

    pub fn account_modal_field3_rect(modal: Rect) -> Rect {
        Rect::new(modal.x + 20, modal.y + 256, modal.w.saturating_sub(40), 30)
    }

    pub fn account_modal_role_pill_rect(modal: Rect, idx: usize) -> Rect {
        let y = modal.y + 294;
        let w = 104u32;
        let gap = 8u32;
        Rect::new(modal.x + 112 + (idx as u32) * (w + gap), y, w, 24)
    }

    pub fn account_modal_delete_btn_rect(modal: Rect) -> Rect {
        Rect::new(modal.x + 20, modal.bottom().saturating_sub(44), 116, 32)
    }

    pub fn account_modal_cancel_btn_rect(modal: Rect) -> Rect {
        Rect::new(
            modal.right().saturating_sub(218),
            modal.bottom().saturating_sub(44),
            84,
            32,
        )
    }

    pub fn account_modal_submit_btn_rect(modal: Rect) -> Rect {
        Rect::new(
            modal.right().saturating_sub(126),
            modal.bottom().saturating_sub(44),
            106,
            32,
        )
    }

    pub fn account_modal_aux_ad_btn_rect(modal: Rect) -> Rect {
        Rect::new(modal.x + 20, modal.bottom().saturating_sub(44), 166, 32)
    }

    fn fill_default_liberate_os_email(&mut self) {
        let cur = self.active_account_entry();
        let mut tmp = UiLabel::<48>::empty();
        let _ = write!(tmp, "{}{}", cur.username.as_str(), LIBERATE_ID_DOMAIN_SUFFIX);
        let b = tmp.as_str().as_bytes();
        let take = b.len().min(self.modal_field1_buf.len());
        self.modal_field1_buf.fill(0);
        self.modal_field1_buf[..take].copy_from_slice(&b[..take]);
        self.modal_field1_len = take;
        self.modal_error.clear();
        self.rebuild_modal_field_labels();
    }

    fn submit_account_modal(&mut self) {
        let Some(kind) = self.account_modal else {
            return;
        };
        let cur = self.active_account_entry();
        let f1_str = core::str::from_utf8(&self.modal_field1_buf[..self.modal_field1_len])
            .unwrap_or("")
            .trim();

        match kind {
            AccountModalKind::BrowserLiberateId => {
                if f1_str.is_empty() {
                    self.modal_error
                        .set_str("請輸入 liberate-os.com 電郵，或點擊右上角快速填入");
                    return;
                }
                let mut handle = UiLabel::<48>::empty();
                if f1_str.contains('@') {
                    handle.set_str(f1_str);
                } else {
                    let _ = write!(handle, "{}{}", f1_str, LIBERATE_ID_DOMAIN_SUFFIX);
                }
                let mut pw = [0u8; 32];
                let plen = self.modal_field2_len.min(32);
                pw[..plen].copy_from_slice(&self.modal_field2_buf[..plen]);
                self.push_action(ShellSecurityAction::LinkLiberateId {
                    username: cur.username,
                    handle,
                    current_password: pw,
                    password_len: plen as u8,
                });
                scrub_secret(&mut pw);
            }
            AccountModalKind::ChangePassword => {
                let mut old_pw = [0u8; 32];
                let mut new_pw = [0u8; 32];
                let olen = self.modal_field1_len.min(32);
                let nlen = self.modal_field2_len.min(32);
                old_pw[..olen].copy_from_slice(&self.modal_field1_buf[..olen]);
                new_pw[..nlen].copy_from_slice(&self.modal_field2_buf[..nlen]);
                let mut hint = UiLabel::<36>::empty();
                let hstr = core::str::from_utf8(&self.modal_field3_buf[..self.modal_field3_len])
                    .unwrap_or("")
                    .trim();
                hint.set_str(hstr);
                self.push_action(ShellSecurityAction::ChangeAccountPassword {
                    username: cur.username,
                    old_password: old_pw,
                    old_len: olen as u8,
                    new_password: new_pw,
                    new_len: nlen as u8,
                    password_hint: hint,
                });
                scrub_secret(&mut old_pw);
                scrub_secret(&mut new_pw);
            }
            AccountModalKind::AddAccount => {
                if f1_str.is_empty() {
                    self.modal_error.set_str("請輸入新帳戶的登入用戶名稱");
                    return;
                }
                let mut uname = UiLabel::<32>::empty();
                uname.set_str(f1_str);
                let f2_str = core::str::from_utf8(&self.modal_field2_buf[..self.modal_field2_len])
                    .unwrap_or("")
                    .trim();
                let mut dname = UiLabel::<48>::empty();
                dname.set_str(if f2_str.is_empty() { f1_str } else { f2_str });
                let mut pw = [0u8; 32];
                let plen = self.modal_field3_len.min(32);
                pw[..plen].copy_from_slice(&self.modal_field3_buf[..plen]);
                self.push_action(ShellSecurityAction::CreateLocalAccount {
                    username: uname,
                    display_name: dname,
                    is_admin: cur.is_admin && self.modal_role_is_admin,
                    password: pw,
                    password_len: plen as u8,
                });
                scrub_secret(&mut pw);
            }
            AccountModalKind::EditAccount => {
                if f1_str.is_empty() {
                    self.modal_error.set_str("顯示名稱不能為空");
                    return;
                }
                let mut dname = UiLabel::<48>::empty();
                dname.set_str(f1_str);
                let f2_str = core::str::from_utf8(&self.modal_field2_buf[..self.modal_field2_len])
                    .unwrap_or("")
                    .trim();
                let mut hint = UiLabel::<36>::empty();
                hint.set_str(f2_str);
                self.push_action(ShellSecurityAction::UpdateAccountSettings {
                    target_username: self.modal_target_username,
                    display_name: dname,
                    is_admin: self.modal_role_is_admin,
                    password_hint: hint,
                });
            }
        }
    }

    pub fn handle_account_modal_pointer(
        &mut self,
        ux: u32,
        uy: u32,
        uw: u32,
        uh: u32,
        x: i32,
        y: i32,
    ) -> bool {
        let Some(kind) = self.account_modal else {
            return false;
        };
        let modal = Self::account_modal_rect(ux, uy, uw, uh);
        if !modal.contains_point(x, y)
            || Self::account_modal_close_rect(modal).contains_point(x, y)
            || Self::account_modal_cancel_btn_rect(modal).contains_point(x, y)
        {
            self.close_account_modal();
            return true;
        }

        if kind == AccountModalKind::BrowserLiberateId
            && Self::account_modal_quick_domain_rect(modal).contains_point(x, y)
        {
            self.fill_default_liberate_os_email();
            return true;
        }

        if Self::account_modal_field1_rect(modal).contains_point(x, y) {
            self.modal_active_field = 0;
            self.rebuild_modal_field_labels();
            return true;
        }
        if Self::account_modal_field2_rect(modal).contains_point(x, y) {
            self.modal_active_field = 1;
            self.rebuild_modal_field_labels();
            return true;
        }
        if Self::modal_field_count(kind) >= 3
            && Self::account_modal_field3_rect(modal).contains_point(x, y)
        {
            self.modal_active_field = 2;
            self.rebuild_modal_field_labels();
            return true;
        }
        let cur = self.active_account_entry();
        if matches!(kind, AccountModalKind::AddAccount | AccountModalKind::EditAccount) && cur.is_admin {
            if Self::account_modal_role_pill_rect(modal, 0).contains_point(x, y) {
                self.modal_role_is_admin = false;
                self.modal_delete_confirm = false;
                return true;
            }
            if Self::account_modal_role_pill_rect(modal, 1).contains_point(x, y) {
                self.modal_role_is_admin = true;
                self.modal_delete_confirm = false;
                return true;
            }
        }
        if kind == AccountModalKind::EditAccount
            && cur.is_admin
            && !self
                .modal_target_username
                .as_str()
                .eq_ignore_ascii_case(cur.username.as_str())
            && Self::account_modal_delete_btn_rect(modal).contains_point(x, y)
        {
            if !self.modal_delete_confirm {
                self.modal_delete_confirm = true;
                self.modal_error
                    .set_str("再次點擊左下角「確認刪除?」即永久移除此帳戶");
            } else {
                let target_u = self.modal_target_username;
                self.push_action(ShellSecurityAction::DeleteLocalAccount {
                    target_username: target_u,
                });
            }
            return true;
        }
        if Self::account_modal_submit_btn_rect(modal).contains_point(x, y) {
            self.submit_account_modal();
            return true;
        }
        true
    }

    pub fn handle_account_modal_key(&mut self, keycode: u16, shift: bool) -> bool {
        let Some(kind) = self.account_modal else {
            return false;
        };
        let fcount = Self::modal_field_count(kind);
        match keycode {
            EVDEV_ESC => {
                self.close_account_modal();
                return true;
            }
            EVDEV_TAB => {
                self.modal_active_field = (self.modal_active_field + 1) % fcount;
                self.rebuild_modal_field_labels();
                return true;
            }
            EVDEV_ENTER => {
                self.submit_account_modal();
                return true;
            }
            EVDEV_BACKSPACE => {
                if self.modal_active_field == 0 && self.modal_field1_len > 0 {
                    self.modal_field1_len -= 1;
                    self.modal_field1_buf[self.modal_field1_len] = black_box(0);
                } else if self.modal_active_field == 1 && self.modal_field2_len > 0 {
                    self.modal_field2_len -= 1;
                    self.modal_field2_buf[self.modal_field2_len] = black_box(0);
                } else if self.modal_active_field == 2 && self.modal_field3_len > 0 {
                    self.modal_field3_len -= 1;
                    self.modal_field3_buf[self.modal_field3_len] = black_box(0);
                }
                self.modal_delete_confirm = false;
                self.modal_error.clear();
                self.rebuild_modal_field_labels();
                return true;
            }
            _ => {}
        }

        if let Some(ch) = evdev_to_ascii(keycode, shift) {
            let allow_space = matches!(
                (kind, self.modal_active_field),
                (AccountModalKind::AddAccount, 1)
                    | (AccountModalKind::EditAccount, 0)
                    | (AccountModalKind::EditAccount, 1)
                    | (AccountModalKind::ChangePassword, 2)
            );
            let valid = (0x21..=0x7E).contains(&ch) || (allow_space && ch == b' ');
            if valid {
                if self.modal_active_field == 0 && self.modal_field1_len < self.modal_field1_buf.len()
                {
                    self.modal_field1_buf[self.modal_field1_len] = ch;
                    self.modal_field1_len += 1;
                } else if self.modal_active_field == 1
                    && self.modal_field2_len < self.modal_field2_buf.len()
                {
                    self.modal_field2_buf[self.modal_field2_len] = ch;
                    self.modal_field2_len += 1;
                } else if self.modal_active_field == 2
                    && self.modal_field3_len < self.modal_field3_buf.len()
                {
                    self.modal_field3_buf[self.modal_field3_len] = ch;
                    self.modal_field3_len += 1;
                }
                self.modal_delete_confirm = false;
                self.modal_error.clear();
                self.rebuild_modal_field_labels();
                return true;
            }
        }
        true
    }

    pub fn render_account_modal<'a>(
        &'a self,
        scene: &mut SceneBuilder<'a>,
        loc: LocaleId,
        ux: u32,
        uy: u32,
        uw: u32,
        uh: u32,
    ) {
        let Some(kind) = self.account_modal else {
            return;
        };
        let is_zh = matches!(loc, LocaleId::ZhHk | LocaleId::ZhCn);
        let lh = line_height_for_scale(1);

        scene.alpha_rect(
            Rect::new(ux, uy, uw, uh),
            RgbaColor::rgba(0x07, 0x05, 0x11, 152),
        );

        let modal = Self::account_modal_rect(ux, uy, uw, uh);
        scene.rounded_rect(modal, 14, RgbaColor::rgba(0x16, 0x13, 0x2B, 248));
        scene.rounded_border(
            modal,
            14,
            1,
            RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, 215),
        );

        scene.liberate_logo(
            Rect::new(modal.x + 14, modal.y + 9, 17, 15),
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 245),
        );
        let win_title = match (kind, is_zh) {
            (AccountModalKind::BrowserLiberateId, true) => "Liberate Auth — 瀏覽器安全登入",
            (AccountModalKind::BrowserLiberateId, false) => "Liberate Auth — Browser Sign In",
            (AccountModalKind::ChangePassword, true) => "帳戶安全 — 設定密碼與提示",
            (AccountModalKind::ChangePassword, false) => "Account Security — Password & Hint",
            (AccountModalKind::AddAccount, true) => "帳戶管理 — 新增使用者帳戶",
            (AccountModalKind::AddAccount, false) => "Accounts — Add User Account",
            (AccountModalKind::EditAccount, true) => "帳戶管理 — 編輯使用者設定",
            (AccountModalKind::EditAccount, false) => "Accounts — Edit User Settings",
        };
        scene.text_rgba(
            modal.x + 38,
            modal.y + 9,
            1,
            fit_str_to_width(win_title, modal.w.saturating_sub(82)),
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 245),
        );
        let close_r = Self::account_modal_close_rect(modal);
        scene.rounded_rect(
            close_r,
            6,
            RgbaColor::from_rgb(LiberatePalette::ALERT_CRIMSON, 195),
        );
        draw_centered_text(
            scene,
            close_r,
            1,
            "x",
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 255),
        );

        if kind == AccountModalKind::BrowserLiberateId {
            let url_bar = Rect::new(modal.x + 14, modal.y + 34, modal.w.saturating_sub(28), 26);
            scene.rounded_rect(url_bar, 7, RgbaColor::rgba(0x0B, 0x09, 0x16, 245));
            scene.rounded_border(url_bar, 7, 1, RgbaColor::rgba(0x10, 0xB9, 0x81, 140));
            let ssl_badge = Rect::new(url_bar.x + 5, url_bar.y + 4, 52, 18);
            scene.rounded_rect(ssl_badge, 4, RgbaColor::rgba(0x06, 0x5F, 0x46, 235));
            draw_centered_text(
                scene,
                ssl_badge,
                1,
                "HTTPS",
                RgbaColor::rgba(0x6E, 0xE7, 0xB7, 255),
            );
            scene.text_rgba(
                url_bar.x + 64,
                url_bar.y + 26u32.saturating_sub(lh) / 2,
                1,
                fit_str_to_width(LIBERATE_ID_OAUTH_URL, url_bar.w.saturating_sub(72)),
                RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, 235),
            );
        } else {
            scene.alpha_rect(
                Rect::new(modal.x + 14, modal.y + 34, modal.w.saturating_sub(28), 1),
                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 48),
            );
        }

        let heading = match (kind, is_zh) {
            (AccountModalKind::BrowserLiberateId, true) => "使用 Liberate ID 登入",
            (AccountModalKind::BrowserLiberateId, false) => "Sign in with your Liberate ID",
            (AccountModalKind::ChangePassword, true) => "設定帳戶登入密碼與提示",
            (AccountModalKind::ChangePassword, false) => "Set Password & Hint",
            (AccountModalKind::AddAccount, true) => "建立新的使用者帳戶",
            (AccountModalKind::AddAccount, false) => "Create a New User Account",
            (AccountModalKind::EditAccount, true) => "編輯使用者名稱、權限與密碼提示",
            (AccountModalKind::EditAccount, false) => "Edit Display Name, Role & Hint",
        };
        let hy = if kind == AccountModalKind::BrowserLiberateId {
            modal.y + 68
        } else {
            modal.y + 50
        };
        draw_centered_text(
            scene,
            Rect::new(modal.x + 20, hy, modal.w.saturating_sub(40), 22),
            1,
            heading,
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 250),
        );
        let sub_s = if is_zh {
            self.modal_sub_zh.as_str()
        } else {
            self.modal_sub_en.as_str()
        };
        draw_centered_text(
            scene,
            Rect::new(modal.x + 20, hy + 22, modal.w.saturating_sub(40), 20),
            1,
            sub_s,
            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 200),
        );

        let f1_lbl = match (kind, is_zh) {
            (AccountModalKind::BrowserLiberateId, true) => "Liberate ID 電郵 (liberate-os.com)",
            (AccountModalKind::BrowserLiberateId, false) => "Liberate ID Email",
            (AccountModalKind::ChangePassword, true) => "目前密碼",
            (AccountModalKind::ChangePassword, false) => "Current Password",
            (AccountModalKind::AddAccount, true) => "登入用戶名稱（Username，不可含空格）",
            (AccountModalKind::AddAccount, false) => "Login Username (no spaces)",
            (AccountModalKind::EditAccount, true) => "顯示名稱（Display Name）",
            (AccountModalKind::EditAccount, false) => "Display Name",
        };
        scene.text_rgba(
            modal.x + 20,
            modal.y + 125,
            1,
            fit_str_to_width(f1_lbl, modal.w.saturating_sub(180)),
            RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, 230),
        );

        if kind == AccountModalKind::BrowserLiberateId {
            let qd = Self::account_modal_quick_domain_rect(modal);
            scene.rounded_rect(qd, 5, RgbaColor::rgba(0x2E, 0x24, 0x56, 225));
            draw_centered_text(
                scene,
                qd,
                1,
                if is_zh { "填入預設網域電郵" } else { "Fill Default ID" },
                RgbaColor::from_rgb(LiberatePalette::SECONDARY, 240),
            );
        }

        let f1_rect = Self::account_modal_field1_rect(modal);
        scene.rounded_rect(f1_rect, 8, RgbaColor::rgba(0x0C, 0x0A, 0x17, 242));
        scene.rounded_border(
            f1_rect,
            8,
            1,
            if self.modal_active_field == 0 {
                RgbaColor::from_rgb(LiberatePalette::SECONDARY, 235)
            } else {
                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 95)
            },
        );
        scene.text_rgba(
            f1_rect.x + 12,
            f1_rect.y + f1_rect.h.saturating_sub(lh) / 2,
            1,
            fit_str_to_width(
                self.modal_field1_display.as_str(),
                f1_rect.w.saturating_sub(24),
            ),
            if self.modal_field1_len == 0 {
                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 150)
            } else {
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 250)
            },
        );

        let f2_lbl = match (kind, is_zh) {
            (AccountModalKind::BrowserLiberateId, true) => "確認本機密碼",
            (AccountModalKind::BrowserLiberateId, false) => "Confirm Local Password",
            (AccountModalKind::ChangePassword, true) => "新密碼",
            (AccountModalKind::ChangePassword, false) => "New Password",
            (AccountModalKind::AddAccount, true) => "顯示名稱（Display Name）",
            (AccountModalKind::AddAccount, false) => "Display Name",
            (AccountModalKind::EditAccount, true) => "密碼提示（Password Hint，選填）",
            (AccountModalKind::EditAccount, false) => "Password Hint (optional)",
        };
        scene.text_rgba(
            modal.x + 20,
            modal.y + 183,
            1,
            fit_str_to_width(f2_lbl, modal.w.saturating_sub(40)),
            RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, 230),
        );

        let f2_rect = Self::account_modal_field2_rect(modal);
        scene.rounded_rect(f2_rect, 8, RgbaColor::rgba(0x0C, 0x0A, 0x17, 242));
        scene.rounded_border(
            f2_rect,
            8,
            1,
            if self.modal_active_field == 1 {
                RgbaColor::from_rgb(LiberatePalette::SECONDARY, 235)
            } else {
                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 95)
            },
        );
        scene.text_rgba(
            f2_rect.x + 12,
            f2_rect.y + f2_rect.h.saturating_sub(lh) / 2,
            1,
            fit_str_to_width(
                self.modal_field2_display.as_str(),
                f2_rect.w.saturating_sub(24),
            ),
            if self.modal_field2_len == 0 {
                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 150)
            } else {
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 250)
            },
        );

        if Self::modal_field_count(kind) >= 3 {
            let f3_lbl = match (kind, is_zh) {
                (AccountModalKind::ChangePassword, true) => "密碼提示（選填，登入畫面顯示）",
                (AccountModalKind::ChangePassword, false) => "Password Hint (optional)",
                (AccountModalKind::AddAccount, true) => "初始登入密碼",
                _ => "Initial Password",
            };
            scene.text_rgba(
                modal.x + 20,
                modal.y + 237,
                1,
                fit_str_to_width(f3_lbl, modal.w.saturating_sub(40)),
                RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, 230),
            );
            let f3_rect = Self::account_modal_field3_rect(modal);
            scene.rounded_rect(f3_rect, 8, RgbaColor::rgba(0x0C, 0x0A, 0x17, 242));
            scene.rounded_border(
                f3_rect,
                8,
                1,
                if self.modal_active_field == 2 {
                    RgbaColor::from_rgb(LiberatePalette::SECONDARY, 235)
                } else {
                    RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 95)
                },
            );
            scene.text_rgba(
                f3_rect.x + 12,
                f3_rect.y + f3_rect.h.saturating_sub(lh) / 2,
                1,
                fit_str_to_width(
                    self.modal_field3_display.as_str(),
                    f3_rect.w.saturating_sub(24),
                ),
                if self.modal_field3_len == 0 {
                    RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 150)
                } else {
                    RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 250)
                },
            );
        }

        let cur = self.active_account_ref();
        if matches!(kind, AccountModalKind::AddAccount | AccountModalKind::EditAccount) {
            scene.text_rgba(
                modal.x + 20,
                modal.y + 298,
                1,
                if is_zh { "帳戶權限：" } else { "Account Role:" },
                RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, 230),
            );
            let role_opts = if is_zh {
                [(false, "標準用戶"), (true, "系統管理員")]
            } else {
                [(false, "Standard"), (true, "Admin")]
            };
            for (ri, &(is_adm, rlbl)) in role_opts.iter().enumerate() {
                let pr = Self::account_modal_role_pill_rect(modal, ri);
                let active = self.modal_role_is_admin == is_adm;
                scene.rounded_rect(
                    pr,
                    6,
                    if active {
                        RgbaColor::from_rgb(LiberatePalette::SECONDARY, 235)
                    } else {
                        RgbaColor::rgba(0x23, 0x1C, 0x42, 200)
                    },
                );
                draw_centered_text(
                    scene,
                    pr,
                    1,
                    rlbl,
                    if active {
                        RgbaColor::from_rgb(LiberatePalette::DEEP_CANVAS, 255)
                    } else {
                        RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, if cur.is_admin { 235 } else { 130 })
                    },
                );
            }
        }

        if !self.modal_error.is_empty() {
            let er = Rect::new(modal.x + 20, modal.y + 320, modal.w.saturating_sub(40), 22);
            scene.rounded_rect(
                er,
                6,
                RgbaColor::from_rgb(LiberatePalette::ALERT_CRIMSON, 215),
            );
            draw_centered_text(
                scene,
                er,
                1,
                fit_str_to_width(self.modal_error.as_str(), er.w.saturating_sub(12)),
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 255),
            );
        }

        let show_delete_btn = kind == AccountModalKind::EditAccount
            && cur.is_admin
            && !self
                .modal_target_username
                .as_str()
                .eq_ignore_ascii_case(cur.username.as_str());
        if show_delete_btn {
            let dr = Self::account_modal_delete_btn_rect(modal);
            scene.rounded_rect(
                dr,
                8,
                if self.modal_delete_confirm {
                    RgbaColor::from_rgb(LiberatePalette::ALERT_CRIMSON, 240)
                } else {
                    RgbaColor::rgba(0x45, 0x1B, 0x26, 235)
                },
            );
            scene.rounded_border(
                dr,
                8,
                1,
                RgbaColor::from_rgb(LiberatePalette::ALERT_CRIMSON, 210),
            );
            draw_centered_text(
                scene,
                dr,
                1,
                match (self.modal_delete_confirm, is_zh) {
                    (true, true) => "確認刪除?",
                    (true, false) => "Confirm Del?",
                    (false, true) => "刪除帳戶",
                    (false, false) => "Delete User",
                },
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 255),
            );
        } else {
            scene.text_rgba(
                modal.x + 20,
                modal.bottom().saturating_sub(35),
                1,
                if is_zh { "Tab 切換欄位" } else { "Tab: Next field" },
                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 175),
            );
        }

        let cancel_r = Self::account_modal_cancel_btn_rect(modal);
        scene.rounded_rect(cancel_r, 8, RgbaColor::rgba(0x2A, 0x24, 0x44, 225));
        draw_centered_text(
            scene,
            cancel_r,
            1,
            if is_zh { "取消" } else { "Cancel" },
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 240),
        );

        let submit_r = Self::account_modal_submit_btn_rect(modal);
        scene.rounded_rect(
            submit_r,
            8,
            RgbaColor::from_rgb(LiberatePalette::SECONDARY, 245),
        );
        let submit_lbl = match (kind, is_zh) {
            (AccountModalKind::BrowserLiberateId, true) => "授權並登入",
            (AccountModalKind::BrowserLiberateId, false) => "Sign In",
            (AccountModalKind::ChangePassword, true) => "儲存密碼",
            (AccountModalKind::ChangePassword, false) => "Save",
            (AccountModalKind::AddAccount, true) => "建立帳戶",
            (AccountModalKind::AddAccount, false) => "Create",
            (AccountModalKind::EditAccount, true) => "儲存設定",
            (AccountModalKind::EditAccount, false) => "Save Changes",
        };
        draw_centered_text(
            scene,
            submit_r,
            1,
            submit_lbl,
            RgbaColor::from_rgb(LiberatePalette::DEEP_CANVAS, 255),
        );
    }

    // =========================================================================
    // 5. 「安全中心 (security.lba)」：Windows Defender 防毒掃描 + 4 項簡單 Checklist
    // =========================================================================

    pub fn security_hero_card_rect(win_rect: Rect) -> Rect {
        Rect::new(
            win_rect.x + 16,
            win_rect.y + 44,
            win_rect.w.saturating_sub(32),
            62,
        )
    }

    pub fn security_quick_scan_btn_rect(win_rect: Rect) -> Rect {
        let hero = Self::security_hero_card_rect(win_rect);
        let bw = 88u32.min(hero.w / 3);
        Rect::new(hero.right().saturating_sub(bw + 12), hero.y + 16, bw, 30)
    }

    pub fn security_checklist_row_rect(win_rect: Rect, idx: usize) -> Rect {
        if idx >= 4 {
            return Rect::EMPTY;
        }
        let bx = win_rect.x + 16;
        let bw = win_rect.w.saturating_sub(32);
        let list_top = win_rect.y + 114;
        let avail_h = win_rect.bottom().saturating_sub(list_top + 10);
        let gap = 6u32;
        let row_h = (avail_h.saturating_sub(gap * 3) / 4).clamp(36, 48);
        Rect::new(bx, list_top + (idx as u32) * (row_h + gap), bw, row_h)
    }

    pub fn handle_security_window_click(
        &mut self,
        win_rect: Rect,
        x: i32,
        y: i32,
    ) -> SecurityClickOutcome {
        // 頂部「快速掃描」按鈕或第 0 列「病毒與威脅防護」-> 觸發真實套件簽章與記憶體防毒掃描
        if Self::security_quick_scan_btn_rect(win_rect).contains_point(x, y)
            || Self::security_checklist_row_rect(win_rect, 0).contains_point(x, y)
        {
            self.push_action(ShellSecurityAction::RunDefenderQuickScan);
            return SecurityClickOutcome::Redraw;
        }
        // 第 1 列「帳戶與登入保護」-> 開啟「系統設定 -> 帳戶與 Liberate ID」
        if Self::security_checklist_row_rect(win_rect, 1).contains_point(x, y) {
            return SecurityClickOutcome::OpenSettingsAccounts;
        }
        // 第 2 列「防火牆與網絡保護」-> 開啟「系統設定 -> 隱私與權限」
        if Self::security_checklist_row_rect(win_rect, 2).contains_point(x, y) {
            return SecurityClickOutcome::OpenSettingsPrivacy;
        }
        // 第 3 列「裝置加密與硬體安全」-> 開啟「系統設定 -> 系統與儲存」
        if Self::security_checklist_row_rect(win_rect, 3).contains_point(x, y) {
            return SecurityClickOutcome::OpenSettingsSystem;
        }
        SecurityClickOutcome::None
    }

    pub fn render_security_window<'a>(
        &'a self,
        scene: &mut SceneBuilder<'a>,
        loc: LocaleId,
        win_rect: Rect,
        _iommu_mode: &'a str,
        body_a: u8,
    ) {
        let is_zh = matches!(loc, LocaleId::ZhHk | LocaleId::ZhCn);
        let checks = self.checklist_item_healthy();
        let all_healthy = checks.iter().all(|&ok| ok);
        let has_threat = self.defender_threats_found > 0;

        // 1) 頂部防毒與整體安全狀態橫幅
        let hero = Self::security_hero_card_rect(win_rect);
        let (hero_bg, hero_border) = if has_threat {
            (
                RgbaColor::rgba(0x36, 0x16, 0x20, body_a.min(228)),
                RgbaColor::from_rgb(LiberatePalette::ALERT_CRIMSON, body_a.min(210)),
            )
        } else if !all_healthy {
            (
                RgbaColor::rgba(0x2C, 0x21, 0x18, body_a.min(228)),
                RgbaColor::rgba(0xF5, 0x9E, 0x0B, body_a.min(205)),
            )
        } else {
            (
                RgbaColor::rgba(0x14, 0x27, 0x29, body_a.min(228)),
                RgbaColor::rgba(0x10, 0xB9, 0x81, body_a.min(195)),
            )
        };
        scene.rounded_rect(hero, 12, hero_bg);
        scene.rounded_border(hero, 12, 1, hero_border);

        draw_protection_badge(
            scene,
            Rect::new(hero.x + 12, hero.y + 13, 36, 36),
            all_healthy,
            has_threat,
            body_a,
        );

        let scan_btn = Self::security_quick_scan_btn_rect(win_rect);
        scene.rounded_rect(
            scan_btn,
            8,
            RgbaColor::from_rgb(LiberatePalette::SECONDARY, body_a.min(242)),
        );
        draw_centered_text(
            scene,
            scan_btn,
            1,
            if is_zh { "快速掃描" } else { "Quick Scan" },
            RgbaColor::from_rgb(LiberatePalette::DEEP_CANVAS, body_a),
        );

        let htx = hero.x + 58;
        let htw = scan_btn.x.saturating_sub(htx + 10);
        scene.text_rgba(
            htx,
            hero.y + 11,
            1,
            fit_str_to_width(
                if is_zh {
                    self.defender_hero_title_zh.as_str()
                } else {
                    self.defender_hero_title_en.as_str()
                },
                htw,
            ),
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, body_a),
        );
        scene.text_rgba(
            htx,
            hero.y + 34,
            1,
            fit_str_to_width(
                if is_zh {
                    self.defender_hero_sub_zh.as_str()
                } else {
                    self.defender_hero_sub_en.as_str()
                },
                htw,
            ),
            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, body_a),
        );

        // 2) 4 項一目了然之保護狀態 Checklist
        let cur = self.active_account_ref();
        let virus_sub = if is_zh {
            if has_threat {
                "發現套件簽章或記憶體異常，點擊立即重新掃描"
            } else {
                "已開啟 · 即時套件防篡改與惡意程式攔截運作中"
            }
        } else if has_threat {
            "Integrity issue found — tap to rescan now"
        } else {
            "On · Real-time package signature & memory guard active"
        };

        let account_sub = if is_zh {
            if cur.authority == UiAccountAuthority::Guest {
                "目前為訪客模式 · 點擊前往設定切換正式帳戶"
            } else if !cur.password_required {
                "尚未設定登入密碼 · 點擊前往「設定」建立密碼"
            } else if cur.liberate_id_linked {
                "已受登入密碼與 Liberate ID 保護"
            } else {
                "已開啟 · 帳戶已設定登入密碼保護"
            }
        } else if !cur.password_required {
            "No password set · Tap to open Account Settings"
        } else {
            "On · Account login password protection active"
        };

        let fw_sub = if is_zh {
            self.firewall_sub_zh.as_str()
        } else {
            self.firewall_sub_en.as_str()
        };

        let enc_sub = if is_zh {
            if self.personal_vault_unlocked {
                "已開啟 · 個人檔案自動加密與硬體隔離保護中"
            } else {
                "個人加密儲存庫目前已鎖定 · 點擊檢視系統狀態"
            }
        } else if self.personal_vault_unlocked {
            "On · Personal data encryption & hardware isolation active"
        } else {
            "Personal encrypted vault is currently locked"
        };

        let rows: [(&str, &str, bool, bool, &str); 4] = if is_zh {
            [
                (
                    "病毒與威脅防護",
                    virus_sub,
                    checks[0],
                    has_threat,
                    "掃描",
                ),
                (
                    "帳戶與登入保護",
                    account_sub,
                    checks[1],
                    false,
                    if checks[1] { "設定 >" } else { "前往設定 >" },
                ),
                (
                    "防火牆與網絡保護",
                    fw_sub,
                    checks[2],
                    false,
                    if checks[2] { "管理 >" } else { "檢視權限 >" },
                ),
                (
                    "裝置加密與硬體安全",
                    enc_sub,
                    checks[3],
                    false,
                    if checks[3] { "正常 >" } else { "檢視 >" },
                ),
            ]
        } else {
            [
                (
                    "Virus & Threat Protection",
                    virus_sub,
                    checks[0],
                    has_threat,
                    "Scan",
                ),
                (
                    "Account Protection",
                    account_sub,
                    checks[1],
                    false,
                    if checks[1] { "Settings >" } else { "Set Up >" },
                ),
                (
                    "Firewall & Network Protection",
                    fw_sub,
                    checks[2],
                    false,
                    if checks[2] { "Manage >" } else { "Review >" },
                ),
                (
                    "Device Security & Encryption",
                    enc_sub,
                    checks[3],
                    false,
                    "Details >",
                ),
            ]
        };

        for (idx, &(title, sub, ok, severe, btn_txt)) in rows.iter().enumerate() {
            let rr = Self::security_checklist_row_rect(win_rect, idx);
            if rr.bottom() > win_rect.bottom() {
                break;
            }
            scene.rounded_rect(
                rr,
                10,
                if ok {
                    RgbaColor::rgba(0x18, 0x14, 0x2F, body_a.min(205))
                } else {
                    RgbaColor::rgba(0x27, 0x1E, 0x1D, body_a.min(218))
                },
            );
            scene.rounded_border(
                rr,
                10,
                1,
                if ok {
                    RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, body_a / 4)
                } else {
                    RgbaColor::rgba(0xF5, 0x9E, 0x0B, body_a.min(180))
                },
            );

            let badge = Rect::new(rr.x + 12, rr.y + rr.h.saturating_sub(24) / 2, 24, 24);
            draw_protection_badge(scene, badge, ok, severe, body_a);

            let pill_w = 82u32;
            let pill_h = 24u32;
            let pill = Rect::new(
                rr.right().saturating_sub(pill_w + 10),
                rr.y + rr.h.saturating_sub(pill_h) / 2,
                pill_w,
                pill_h,
            );
            if !ok {
                scene.rounded_rect(pill, 6, RgbaColor::rgba(0xF5, 0x9E, 0x0B, body_a.min(235)));
                draw_centered_text(
                    scene,
                    pill,
                    1,
                    btn_txt,
                    RgbaColor::from_rgb(LiberatePalette::DEEP_CANVAS, body_a),
                );
            } else {
                scene.rounded_rect(pill, 6, RgbaColor::rgba(0x28, 0x21, 0x48, body_a.min(200)));
                draw_centered_text(
                    scene,
                    pill,
                    1,
                    btn_txt,
                    RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, body_a),
                );
            }

            let tx = rr.x + 46;
            let max_w = pill.x.saturating_sub(tx + 10);
            let title_y = if rr.h >= 42 { rr.y + 5 } else { rr.y + 2 };
            let sub_y = rr.bottom().saturating_sub(if rr.h >= 42 { 19 } else { 17 });
            scene.text_rgba(
                tx,
                title_y,
                1,
                fit_str_to_width(title, max_w),
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, body_a),
            );
            scene.text_rgba(
                tx,
                sub_y,
                1,
                fit_str_to_width(sub, max_w),
                if ok {
                    RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, body_a)
                } else {
                    RgbaColor::rgba(0xFC, 0xD3, 0x4D, body_a)
                },
            );
        }
    }
}


#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct DevSimStatus {
    pub bt_vhci_attached: bool,
    pub wifi_sim_attached: bool,
    pub print_sim_attached: bool,
    pub inet_dav_sim_attached: bool,
    pub vpn_connected: bool,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DevSimToggle {
    BluetoothVhci,
    Wifi80211Sim,
    PrintEsclSim,
    InetDavSim,
    VpnDropDrill,
}

impl SecurityAndIdentityUi {
    // =========================================================================
    // 6. 「系統設定 -> 開發人員模式」（預設隱藏，經終端機 dev-mode 密碼解鎖後顯示）
    //    統一收納：守護行程診斷、可插拔加密槽、KEK/DEK/#PF 演練、臨時示範工具與 MDM 測試
    // =========================================================================

    pub fn dev_cipher_pill_rect(cx: u32, cw: u32, win_y: u32, idx: usize) -> Rect {
        let gap = 6u32;
        let pw = cw.saturating_sub(gap * 2) / 3;
        Rect::new(cx + (idx as u32) * (pw + gap), win_y + 178, pw, 24)
    }

    pub fn dev_kms_btn_rect(cx: u32, cw: u32, win_y: u32, idx: usize) -> Rect {
        let gap = 6u32;
        let pw = cw.saturating_sub(gap * 2) / 3;
        Rect::new(cx + (idx as u32) * (pw + gap), win_y + 228, pw, 26)
    }

    pub fn dev_demo_btn_rect(cx: u32, cw: u32, win_y: u32, idx: usize) -> Rect {
        let gap = 6u32;
        let pw = cw.saturating_sub(gap * 2) / 3;
        Rect::new(cx + (idx as u32) * (pw + gap), win_y + 260, pw, 26)
    }

    pub fn dev_bottom_btn_rect(cx: u32, cw: u32, win_y: u32, idx: usize) -> Rect {
        let gap = 8u32;
        let pw = cw.saturating_sub(gap) / 2;
        Rect::new(cx + (idx as u32) * (pw + gap), win_y + 292, pw, 28)
    }

    pub fn dev_sim_btn_rect(cx: u32, cw: u32, win_y: u32, idx: usize) -> Rect {
        if idx < 3 {
            let gap = 6u32;
            let pw = cw.saturating_sub(gap * 2) / 3;
            Rect::new(cx + (idx as u32) * (pw + gap), win_y + 346, pw, 26)
        } else if idx < 5 {
            let gap = 8u32;
            let pw = cw.saturating_sub(gap) / 2;
            let col = (idx - 3) as u32;
            Rect::new(cx + col * (pw + gap), win_y + 378, pw, 26)
        } else {
            Rect::EMPTY
        }
    }

    pub fn check_dev_sim_click(cx: u32, cw: u32, win_y: u32, x: i32, y: i32) -> Option<DevSimToggle> {
        let items = [
            DevSimToggle::BluetoothVhci,
            DevSimToggle::Wifi80211Sim,
            DevSimToggle::PrintEsclSim,
            DevSimToggle::InetDavSim,
            DevSimToggle::VpnDropDrill,
        ];
        for (i, &t) in items.iter().enumerate() {
            if Self::dev_sim_btn_rect(cx, cw, win_y, i).contains_point(x, y) {
                return Some(t);
            }
        }
        None
    }

    pub fn render_settings_developer_simulators<'a>(
        &'a self,
        scene: &mut SceneBuilder<'a>,
        loc: LocaleId,
        win_rect: Rect,
        cx: u32,
        cw: u32,
        body_a: u8,
        sim: DevSimStatus,
    ) {
        let is_zh = matches!(loc, LocaleId::ZhHk | LocaleId::ZhCn);
        let hdr = if is_zh {
            "虛擬硬件與協定迴路模擬器（僅開發人員模式可見）："
        } else {
            "Virtual Hardware & Protocol Loopback Simulators (Dev Only):"
        };
        scene.text_rgba(
            cx,
            win_rect.y + 327,
            1,
            fit_str_to_width(hdr, cw),
            RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, body_a),
        );

        let specs: [(&str, bool); 5] = if is_zh {
            [
                (if sim.bt_vhci_attached { "卸載 vhci0 藍牙" } else { "掛載 vhci0 藍牙" }, sim.bt_vhci_attached),
                (if sim.wifi_sim_attached { "卸載 wlan0-sim" } else { "掛載 wlan0-sim" }, sim.wifi_sim_attached),
                (if sim.print_sim_attached { "卸載 ipp-sim0" } else { "掛載 ipp-sim0" }, sim.print_sim_attached),
                (if sim.inet_dav_sim_attached { "卸載 dav-sim0 雲端" } else { "掛載 dav-sim0 雲端" }, sim.inet_dav_sim_attached),
                ("模擬 wg0 隧道意外斷線", sim.vpn_connected),
            ]
        } else {
            [
                (if sim.bt_vhci_attached { "Detach vhci0 BT" } else { "Attach vhci0 BT" }, sim.bt_vhci_attached),
                (if sim.wifi_sim_attached { "Detach wlan0-sim" } else { "Attach wlan0-sim" }, sim.wifi_sim_attached),
                (if sim.print_sim_attached { "Detach ipp-sim0" } else { "Attach ipp-sim0" }, sim.print_sim_attached),
                (if sim.inet_dav_sim_attached { "Detach dav-sim0" } else { "Attach dav-sim0" }, sim.inet_dav_sim_attached),
                ("Simulate wg0 Drop", sim.vpn_connected),
            ]
        };

        for (i, &(lbl, active)) in specs.iter().enumerate() {
            let br = Self::dev_sim_btn_rect(cx, cw, win_rect.y, i);
            scene.rounded_rect(
                br,
                7,
                if active {
                    RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, body_a.min(225))
                } else {
                    RgbaColor::rgba(0x21, 0x1B, 0x3F, body_a.min(210))
                },
            );
            scene.rounded_border(
                br,
                7,
                1,
                if active {
                    RgbaColor::from_rgb(LiberatePalette::SECONDARY, body_a.min(215))
                } else {
                    RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, body_a.min(95))
                },
            );
            draw_centered_text(
                scene,
                br,
                1,
                lbl,
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, body_a),
            );
        }
    }

    pub fn handle_settings_developer_click(
        &mut self,
        cx: u32,
        cw: u32,
        win_y: u32,
        x: i32,
        y: i32,
    ) -> bool {
        let suites = [
            CipherSuiteId::AES_256_XTS,
            CipherSuiteId::CHACHA20_LIGHT,
            CipherSuiteId::CUSTOM_SLOT_0,
        ];
        for (ci, suite) in suites.into_iter().enumerate() {
            if Self::dev_cipher_pill_rect(cx, cw, win_y, ci).contains_point(x, y) {
                self.push_action(ShellSecurityAction::SetCipherSuite(suite));
                return true;
            }
        }
        if Self::dev_kms_btn_rect(cx, cw, win_y, 0).contains_point(x, y) {
            self.push_action(ShellSecurityAction::RotateKek);
            return true;
        }
        if Self::dev_kms_btn_rect(cx, cw, win_y, 1).contains_point(x, y) {
            self.push_action(ShellSecurityAction::LockVaultNow);
            return true;
        }
        if Self::dev_kms_btn_rect(cx, cw, win_y, 2).contains_point(x, y) {
            self.push_action(ShellSecurityAction::TriggerKmsCrashDrill);
            return true;
        }
        if Self::dev_demo_btn_rect(cx, cw, win_y, 0).contains_point(x, y) {
            self.push_action(ShellSecurityAction::StageDemoAdDomainAccount);
            return true;
        }
        if Self::dev_demo_btn_rect(cx, cw, win_y, 1).contains_point(x, y) {
            self.push_action(ShellSecurityAction::QuickLaunchSandboxDemo { net_pulse: true });
            return true;
        }
        if Self::dev_demo_btn_rect(cx, cw, win_y, 2).contains_point(x, y) {
            self.push_action(ShellSecurityAction::QuickLaunchSandboxDemo { net_pulse: false });
            return true;
        }
        if Self::dev_bottom_btn_rect(cx, cw, win_y, 0).contains_point(x, y) {
            self.push_action(ShellSecurityAction::ToggleMdmDemoLock);
            return true;
        }
        if Self::dev_bottom_btn_rect(cx, cw, win_y, 1).contains_point(x, y) {
            self.push_action(ShellSecurityAction::DisableDeveloperMode);
            return true;
        }
        false
    }

    pub fn render_settings_developer_pane<'a>(
        &'a self,
        scene: &mut SceneBuilder<'a>,
        loc: LocaleId,
        win_rect: Rect,
        cx: u32,
        cw: u32,
        body_a: u8,
    ) {
        let is_zh = matches!(loc, LocaleId::ZhHk | LocaleId::ZhCn);

        let half_w = cw.saturating_sub(6) / 2;
        let cards = [
            (&self.vfsd_card, cx, win_rect.y + 78),
            (&self.netd_card, cx + half_w + 6, win_rect.y + 78),
            (&self.gpud_card, cx, win_rect.y + 118),
            (&self.kmsd_card, cx + half_w + 6, win_rect.y + 118),
        ];
        for (card, x0, y0) in cards {
            let cr = Rect::new(x0, y0, half_w, 34);
            scene.rounded_rect(cr, 7, RgbaColor::rgba(0x18, 0x13, 0x2E, body_a.min(215)));
            scene.rounded_border(
                cr,
                7,
                1,
                if card.online {
                    RgbaColor::rgba(0x10, 0xB9, 0x81, body_a.min(185))
                } else {
                    RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, body_a / 3)
                },
            );
            let max_w = cr.w.saturating_sub(14);
            scene.text_rgba(
                cr.x + 7,
                cr.y + 2,
                1,
                fit_str_to_width(card.line1.as_str(), max_w),
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, body_a),
            );
            scene.text_rgba(
                cr.x + 7,
                cr.y + 17,
                1,
                fit_str_to_width(card.line2.as_str(), max_w),
                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, body_a),
            );
        }

        let cipher_hdr = if !self.dev_account_cipher_line.is_empty() {
            self.dev_account_cipher_line.as_str()
        } else if is_zh {
            "當前帳戶加密方式："
        } else {
            "Active Account Cipher Suite:"
        };
        scene.text_rgba(
            cx,
            win_rect.y + 158,
            1,
            fit_str_to_width(cipher_hdr, cw),
            RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, body_a),
        );
        let cipher_opts = [
            (CipherSuiteId::AES_256_XTS, "0x0001 AES"),
            (CipherSuiteId::CHACHA20_LIGHT, "0x0002 ChaCha"),
            (CipherSuiteId::CUSTOM_SLOT_0, "0x8000 Custom"),
        ];
        for (ci, &(suite, lbl)) in cipher_opts.iter().enumerate() {
            let pr = Self::dev_cipher_pill_rect(cx, cw, win_rect.y, ci);
            let active = self.active_cipher == suite;
            scene.rounded_rect(
                pr,
                6,
                if active {
                    RgbaColor::from_rgb(LiberatePalette::SECONDARY, body_a.min(235))
                } else {
                    RgbaColor::rgba(0x23, 0x1C, 0x42, body_a.min(200))
                },
            );
            draw_centered_text(
                scene,
                pr,
                1,
                lbl,
                if active {
                    RgbaColor::from_rgb(LiberatePalette::DEEP_CANVAS, body_a)
                } else {
                    RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, body_a)
                },
            );
        }

        scene.text_rgba(
            cx,
            win_rect.y + 206,
            1,
            fit_str_to_width(self.kms_status_line.as_str(), cw),
            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, body_a),
        );

        let kms_btns = if is_zh {
            ["輪換 KEK", "抹除 DEK", "kmsd #PF 自癒"]
        } else {
            ["Rotate KEK", "Zeroize DEK", "kmsd #PF Drill"]
        };
        for (bi, &lbl) in kms_btns.iter().enumerate() {
            let br = Self::dev_kms_btn_rect(cx, cw, win_rect.y, bi);
            scene.rounded_rect(
                br,
                7,
                if bi == 2 {
                    RgbaColor::from_rgb(LiberatePalette::ALERT_CRIMSON, body_a.min(210))
                } else {
                    RgbaColor::rgba(0x2D, 0x22, 0x56, body_a.min(220))
                },
            );
            draw_centered_text(
                scene,
                br,
                1,
                lbl,
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, body_a),
            );
        }

        let demo_btns = if is_zh {
            ["+ 預載 AD 帳戶", "+ 開啟 NetPulse", "+ 開啟記事本"]
        } else {
            ["+ Stage AD", "+ NetPulse", "+ NotePad"]
        };
        for (di, &lbl) in demo_btns.iter().enumerate() {
            let br = Self::dev_demo_btn_rect(cx, cw, win_rect.y, di);
            scene.rounded_rect(br, 7, RgbaColor::rgba(0x24, 0x1D, 0x45, body_a.min(215)));
            scene.rounded_border(
                br,
                7,
                1,
                RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, body_a.min(125)),
            );
            draw_centered_text(
                scene,
                br,
                1,
                lbl,
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, body_a),
            );
        }

        let mdm_r = Self::dev_bottom_btn_rect(cx, cw, win_rect.y, 0);
        let off_r = Self::dev_bottom_btn_rect(cx, cw, win_rect.y, 1);
        scene.rounded_rect(mdm_r, 7, RgbaColor::rgba(0x3B, 0x23, 0x44, body_a.min(220)));
        draw_centered_text(
            scene,
            mdm_r,
            1,
            if is_zh { "模擬 MDM 鎖機 (F12)" } else { "MDM Lock Demo" },
            RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, body_a),
        );
        scene.rounded_rect(
            off_r,
            7,
            RgbaColor::rgba(0x3A, 0x1C, 0x28, body_a.min(225)),
        );
        scene.rounded_border(
            off_r,
            7,
            1,
            RgbaColor::from_rgb(LiberatePalette::ALERT_CRIMSON, body_a.min(165)),
        );
        draw_centered_text(
            scene,
            off_r,
            1,
            if is_zh { "關閉開發人員模式" } else { "Hide Dev Mode" },
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, body_a),
        );

        if !self.dev_feedback.is_empty() && win_rect.y + 428 < win_rect.bottom() {
            scene.text_rgba(
                cx,
                win_rect.y + 412,
                1,
                fit_str_to_width(self.dev_feedback.as_str(), cw),
                RgbaColor::from_rgb(LiberatePalette::SECONDARY, body_a),
            );
        }
    }

}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_step25c_defender_checklist_warnings_and_settings_deeplinks() {
        let mut ui = SecurityAndIdentityUi::new();

        // 1) 出廠預設 admin 未設密碼：Checklist 第 1 項應亮起感歎號 (!)，warning_count == 1
        assert_eq!(ui.checklist_item_healthy(), [true, false, true, true]);
        assert_eq!(ui.checklist_warning_count(), 1);

        let win = Rect::new(100, 80, 540, 350);
        // 點擊「快速掃描」觸發 RunDefenderQuickScan
        let scan_btn = SecurityAndIdentityUi::security_quick_scan_btn_rect(win);
        assert_eq!(
            ui.handle_security_window_click(win, (scan_btn.x + 8) as i32, (scan_btn.y + 8) as i32),
            SecurityClickOutcome::Redraw
        );
        assert_eq!(
            ui.pop_pending_action(),
            Some(ShellSecurityAction::RunDefenderQuickScan)
        );
        ui.notify_defender_scan_completed(10, 0);
        assert_eq!(ui.defender_scan_count(), 1);

        // 點擊感歎號項目「帳戶與登入保護」應跳轉至「系統設定 -> 帳戶與 Liberate ID」
        let row1 = SecurityAndIdentityUi::security_checklist_row_rect(win, 1);
        assert_eq!(
            ui.handle_security_window_click(win, (row1.x + 20) as i32, (row1.y + 12) as i32),
            SecurityClickOutcome::OpenSettingsAccounts
        );

        // 點擊「防火牆與網絡保護」應跳轉至「系統設定 -> 隱私與權限」
        let row2 = SecurityAndIdentityUi::security_checklist_row_rect(win, 2);
        assert_eq!(
            ui.handle_security_window_click(win, (row2.x + 20) as i32, (row2.y + 12) as i32),
            SecurityClickOutcome::OpenSettingsPrivacy
        );

        // 當用戶設定好密碼後，感歎號自動消失，全部 4 項變為綠勾
        let mut admin = ShellAccountEntry::default_admin_placeholder();
        admin.password_required = true;
        ui.sync_accounts_snapshot(&[admin], admin.principal_id);
        assert_eq!(ui.checklist_warning_count(), 0);
    }
}
