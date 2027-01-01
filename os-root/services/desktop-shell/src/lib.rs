// services/desktop-shell/src/lib.rs
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;
use alloc::vec;
use alloc::vec::Vec;

pub mod jelly_bank;
pub mod terminal;
pub mod security_ui;
pub mod theme;
pub mod lock_power;
pub mod accessibility;
pub mod settings_hub;
pub use settings_hub::{SettingsGroup, SettingsHubState, SettingsTab};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ShellNetworkAction {
    SetEnabled(bool),
    SetAutoJoin(bool),
    DhcpRenew,
    AttachVirtual80211,
    DetachVirtual80211,
    Scan80211,
    SelectBss(u8),
    SetIpv6(bool),
    SetHttpProxy(bool),
    SetDnsProfile(u8),
    FirewallSetEnabled(bool),
    FirewallSetStealth(bool),
    FirewallSetInboundPolicy(u8),
    FirewallTogglePortRule(u8),
    FirewallResetStats,
    VpnSetConnected(bool),
    VpnSetKillSwitch(bool),
    VpnSetSplitTunnel(bool),
    VpnSelectProfile(u8),
    VpnRekeyOrProbe,
    VpnDropOrReset,
    VpnResetCounters,
    PrintSetDuplex(bool),
    PrintSetGrayscale(bool),
    PrintSetMdns(bool),
    PrintSelectQueue(u8),
    PrintDiscoverNow,
    PrintTestPage,
    PrintAttachSim,
    PrintDetachSim,
    ScannerSetDpi(u8),
    ScannerTriggerEsclScan,
    InetSetPushSync(bool),
    InetSetSyncMail(bool),
    InetSetSyncCalendar(bool),
    InetSetSyncContacts(bool),
    InetToggleAccount(u8),
    InetSyncNow,
    InetRotateKmsTokens,
    InetAttachDavSim,
    InetDetachDavSim,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ShellBluetoothAction {
    SetPower(bool),
    SetDiscoverable(bool),
    StartInquiry,
    ToggleDevice(u8),
    AttachVirtualHci,
    DetachVirtualHci,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ShellLegacyLinkAction {
    DialPpp,
    HangupPpp,
    ScanIrda,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellRemovableSlotView {
    pub slot: services_vfs_server::removable::RemovableSlot,
    pub mounted: bool,
    pub read_only: bool,
    pub tray_locked: bool,
    pub fs_label: &'static str,
    pub volume_label: alloc::string::String,
    pub display_title: alloc::string::String,
    pub total_bytes: u64,
    pub free_bytes: u64,
}

impl ShellRemovableSlotView {
    pub const fn empty(slot: services_vfs_server::removable::RemovableSlot) -> Self {
        Self {
            slot,
            mounted: false,
            read_only: false,
            tray_locked: false,
            fs_label: "",
            volume_label: alloc::string::String::new(),
            display_title: alloc::string::String::new(),
            total_bytes: 0,
            free_bytes: 0,
        }
    }

    pub fn from_mounted(info: &services_vfs_server::removable::MountedVolumeInfo) -> Self {
        let display_title = alloc::format!(
            "{}: {}  [{} · {}{}]",
            info.slot.win32_drive_letter(),
            info.slot.mount_path(),
            info.fs_kind.label(),
            info.label,
            if info.read_only { " · RO" } else { "" }
        );
        Self {
            slot: info.slot,
            mounted: true,
            read_only: info.read_only,
            tray_locked: info.tray_locked,
            fs_label: info.fs_kind.label(),
            volume_label: info.label.clone(),
            display_title,
            total_bytes: info.total_bytes,
            free_bytes: info.free_bytes,
        }
    }

    pub fn display_title_str(&self) -> &str {
        if !self.display_title.is_empty() {
            self.display_title.as_str()
        } else {
            match self.slot {
                services_vfs_server::removable::RemovableSlot::FloppyA => "A: /Volumes/FloppyA  [Empty]",
                services_vfs_server::removable::RemovableSlot::FloppyB => "B: /Volumes/FloppyB  [Empty]",
                services_vfs_server::removable::RemovableSlot::SdCard0 => "E: /Volumes/SD0  [Empty]",
                services_vfs_server::removable::RemovableSlot::Optical0 => "D: /Volumes/Optical0  [Empty]",
            }
        }
    }
}

use jelly_bank::{DynJellyKey, JellyBank, JellyBtnId, JellyTargetSet};
use terminal::{
    unix_secs_to_local_parts, KEY_DOWN, KEY_ESC, KEY_UP, TermLine, TermLineTone,
    TerminalKeyOutcome, TerminalRuntimeView, TerminalState, VfsEntryKind,
    VfsEntrySnapshot, VfsShellOp, VfsShellRequest, MAX_TERM_VFS_PATH,
};

use services_ui_kit::{
    build_explorer_layout, hit_test_explorer, place_path_for, render_explorer,
    resolve_breadcrumb_slice, sync_explorer_motion, ExplorerAction, ExplorerEntryView,
    ExplorerItemKind, ExplorerModel, ExplorerViewMode, GlassTheme, UiMotionBank,
};
use abi::branding::{LiberatePalette, RgbColor, RgbaColor};
use abi::ipc_proto::{
    derive_shell_layout_policy, AppPersonalityOrigin, DisplaySurfaceInfo, GlobalMenuBarExport,
    GlobalMenuCommandInvoke, HardwarePerfTier, InputEventMsg, InputModalityMask,
    LanguageProfilePayload, MenuSubItem, NavAction, ShellLayoutPolicy, TrustedOverlayKind,
    TrustedOverlayMsg, VisualEffectsConfig, SANDBOX_CMD_CLEAR_CANVAS, SANDBOX_CMD_THEME_AMBER,
    SANDBOX_CMD_THEME_EMERALD, SANDBOX_CMD_THEME_VIOLET, SANDBOX_CMD_TRIGGER_FAULT,
    USER_WIN_CANVAS_HEIGHT, USER_WIN_CANVAS_WIDTH,
};
use services_compositor::{
    ease_out_back_subtle_q16, ease_out_quart_q16, lerp_i32_q16, lerp_unclamped_i32_q16,
    line_height_for_scale, measure_mono_text_width, measure_text_width, set_global_cjk_region, CjkRegion, DirtyRegionSet, JellyParams, Rect,
    RenderBackendTier,
    DisplayColorFilter, DisplayPostFx, SceneBuilder, Spring1D, UiIconKind, VisibleRegion, Q16_ONE,
};
use services_i18n::{
    perf_tier_key, tr, DialectId, InputMethodId, LanguageProfile, LocaleId, TextKey,
};

pub const MAX_EXTERNAL_APPS: usize = usize::MAX;
pub const MAX_OPEN_WINDOWS: usize = usize::MAX;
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
    TextViewer = 4,
    Sandbox = 5,
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AppGroupKind {
    Standalone = 0,
    SystemTools = 1,
    Security = 2,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AppRegistryEntry {
    pub id: [u8; 32],
    pub id_len: u8,
    pub system_app: Option<SystemAppId>,
    pub origin: AppPersonalityOrigin,
    pub icon: UiIconKind,
    pub group: AppGroupKind,
    pub show_on_desktop: bool,
    pub default_pinned: bool,
    pub multi_instance: bool,
    pub name_en: [u8; 32],
    pub name_en_len: u8,
    pub name_zh_hk: [u8; 32],
    pub name_zh_hk_len: u8,
    pub exec_path: [u8; 64],
    pub exec_path_len: u8,
    pub format_hint: Option<abi::ipc_proto::BinaryFormatKind>,
    pub distro: abi::ipc_proto::LinuxDistroFlavor,
    pub target_arch: abi::ipc_proto::TargetCpuArch,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SandboxSpawnRequest {
    pub window_id: u32,
    pub origin: AppPersonalityOrigin,
    pub exec_path: [u8; 64],
    pub exec_path_len: u8,
    pub format_hint: Option<abi::ipc_proto::BinaryFormatKind>,
    pub distro: abi::ipc_proto::LinuxDistroFlavor,
    pub target_arch: abi::ipc_proto::TargetCpuArch,
    pub launch_arg: [u8; 128],
    pub launch_arg_len: u8,
}

impl SandboxSpawnRequest {
    pub fn new(
        window_id: u32,
        origin: AppPersonalityOrigin,
        exec_path: &str,
        format_hint: Option<abi::ipc_proto::BinaryFormatKind>,
        distro: abi::ipc_proto::LinuxDistroFlavor,
    ) -> Self {
        let (buf, len) = AppRegistryEntry::copy_str_buf::<64>(exec_path);
        Self {
            window_id,
            origin,
            exec_path: buf,
            exec_path_len: len,
            format_hint,
            distro,
            target_arch: abi::ipc_proto::TargetCpuArch::Any,
            launch_arg: [0u8; 128],
            launch_arg_len: 0,
        }
    }

    pub fn with_launch_arg(mut self, arg: &str) -> Self {
        let bytes = arg.as_bytes();
        let n = bytes.len().min(128);
        self.launch_arg[..n].copy_from_slice(&bytes[..n]);
        self.launch_arg_len = n as u8;
        self
    }

    pub fn launch_arg_str(&self) -> &str {
        let n = (self.launch_arg_len as usize).min(128);
        core::str::from_utf8(&self.launch_arg[..n]).unwrap_or("")
    }

    pub const fn with_target_arch(mut self, target_arch: abi::ipc_proto::TargetCpuArch) -> Self {
        self.target_arch = target_arch;
        self
    }

    pub fn exec_path_str(&self) -> &str {
        let n = (self.exec_path_len as usize).min(self.exec_path.len());
        core::str::from_utf8(&self.exec_path[..n]).unwrap_or("")
    }
}

impl AppRegistryEntry {
    pub fn id_str(&self) -> &str {
        let n = (self.id_len as usize).min(self.id.len());
        core::str::from_utf8(&self.id[..n]).unwrap_or("")
    }

    pub fn exec_path_str(&self) -> &str {
        let n = (self.exec_path_len as usize).min(self.exec_path.len());
        core::str::from_utf8(&self.exec_path[..n]).unwrap_or("")
    }

    pub fn display_name(&self, loc: LocaleId) -> &str {
        if let Some(app) = self.system_app {
            return tr(loc, app.title_key());
        }
        let zh_n = (self.name_zh_hk_len as usize).min(self.name_zh_hk.len());
        let en_n = (self.name_en_len as usize).min(self.name_en.len());
        match loc {
            LocaleId::ZhHk | LocaleId::ZhCn if zh_n > 0 => {
                core::str::from_utf8(&self.name_zh_hk[..zh_n]).unwrap_or(self.id_str())
            }
            _ if en_n > 0 => core::str::from_utf8(&self.name_en[..en_n]).unwrap_or(self.id_str()),
            _ if zh_n > 0 => core::str::from_utf8(&self.name_zh_hk[..zh_n]).unwrap_or(self.id_str()),
            _ => self.id_str(),
        }
    }

    fn copy_str_buf<const N: usize>(s: &str) -> ([u8; N], u8) {
        let mut buf = [0u8; N];
        let b = s.as_bytes();
        let mut len = b.len().min(N);
        while len > 0 && !s.is_char_boundary(len) {
            len -= 1;
        }
        buf[..len].copy_from_slice(&b[..len]);
        (buf, len as u8)
    }

    /// 解析 `/apps/*.lba` 統一應用程式描述檔（向下相容舊版僅含 id/personality/icon/name 的描述檔）
    pub fn parse_lba_manifest(raw: &str) -> Option<Self> {
        let mut id_val: Option<&str> = None;
        let mut personality_val: Option<&str> = None;
        let mut icon_val: Option<&str> = None;
        let mut group_val: Option<&str> = None;
        let mut desktop_val: Option<bool> = None;
        let mut pinned_val: Option<bool> = None;
        let mut multi_val: Option<bool> = None;
        let mut name_en_val: Option<&str> = None;
        let mut name_zh_val: Option<&str> = None;
        let mut exec_val: Option<&str> = None;
        let mut format_val: Option<&str> = None;
        let mut distro_val: Option<&str> = None;
        let mut arch_val: Option<&str> = None;

        for raw_line in raw.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k_raw, v_raw)) = line.split_once('=') else {
                continue;
            };
            let k = k_raw.trim();
            let v = v_raw.trim();
            match k {
                "id" => id_val = Some(v),
                "personality" => personality_val = Some(v),
                "icon" => icon_val = Some(v),
                "group" => group_val = Some(v),
                "desktop" => desktop_val = Some(v.eq_ignore_ascii_case("true") || v == "1"),
                "pinned" => pinned_val = Some(v.eq_ignore_ascii_case("true") || v == "1"),
                "multi_instance" => multi_val = Some(v.eq_ignore_ascii_case("true") || v == "1"),
                "name.en-US" | "name" => name_en_val = Some(v),
                "name.zh-HK" | "name.zh-CN" => name_zh_val = Some(v),
                "exec" | "binary" => exec_val = Some(v),
                "format" | "binfmt" => format_val = Some(v),
                "distro" | "linux_distro" => distro_val = Some(v),
                "arch" | "cpu" | "target_arch" => arch_val = Some(v),
                _ => {}
            }
        }

        let id_s = id_val?.trim();
        if id_s.is_empty() {
            return None;
        }
        let system_app = match id_s {
            "liberate.files" => Some(SystemAppId::Files),
            "liberate.terminal" => Some(SystemAppId::Terminal),
            "liberate.settings" => Some(SystemAppId::Settings),
            "liberate.security" => Some(SystemAppId::Security),
            "liberate.text-viewer" => Some(SystemAppId::TextViewer),
            "liberate.sandbox" => Some(SystemAppId::Sandbox),
            _ => None,
        };

        let origin = match personality_val.unwrap_or("lb-native") {
            "win32" | "pe32" | "pe32plus" | "windows" => AppPersonalityOrigin::WindowsPe32Plus,
            "linux" | "elf64" | "posix" => AppPersonalityOrigin::LinuxElf64,
            "mac68k" | "classic-mac" => AppPersonalityOrigin::ClassicMac68k,
            _ => AppPersonalityOrigin::NativeLiberate,
        };

        let icon = match icon_val {
            Some("folder") => UiIconKind::FolderGlyph,
            Some("terminal") => UiIconKind::TerminalGlyph,
            Some("settings") => UiIconKind::ControlSliders,
            Some("shield") => UiIconKind::ShieldLock,
            Some("document") => UiIconKind::DocumentText,
            Some("sandbox") => UiIconKind::ShieldLock,
            _ => system_app
                .map(|a| a.icon_kind())
                .unwrap_or(UiIconKind::DocumentText),
        };

        let group = match group_val {
            Some("system-tools") | Some("system") => AppGroupKind::SystemTools,
            Some("security") => AppGroupKind::Security,
            Some("standalone") | Some("apps") => AppGroupKind::Standalone,
            _ => match system_app {
                Some(SystemAppId::Security) => AppGroupKind::Security,
                Some(SystemAppId::Files | SystemAppId::Terminal | SystemAppId::Settings) => {
                    AppGroupKind::SystemTools
                }
                _ => AppGroupKind::Standalone,
            },
        };

        let default_desktop = matches!(
            system_app,
            Some(
                SystemAppId::Files
                    | SystemAppId::Terminal
                    | SystemAppId::Settings
                    | SystemAppId::Security
            )
        );
        let default_pinned = default_desktop;
        let default_multi = !matches!(
            system_app,
            Some(SystemAppId::Settings | SystemAppId::Security)
        );

        let (id, id_len) = Self::copy_str_buf::<32>(id_s);
        let (name_en, name_en_len) = Self::copy_str_buf::<32>(name_en_val.unwrap_or(id_s));
        let (name_zh_hk, name_zh_hk_len) = Self::copy_str_buf::<32>(name_zh_val.unwrap_or(""));
        let default_exec = if system_app == Some(SystemAppId::Sandbox) {
            "/apps/bin/sandbox-canvas.elf"
        } else {
            ""
        };
        let (exec_path, exec_path_len) = Self::copy_str_buf::<64>(exec_val.unwrap_or(default_exec));
        let format_hint = format_val.and_then(abi::ipc_proto::BinaryFormatKind::from_manifest_tag);
        let distro = distro_val
            .map(abi::ipc_proto::LinuxDistroFlavor::from_manifest_tag)
            .unwrap_or(abi::ipc_proto::LinuxDistroFlavor::Generic);
        let target_arch = arch_val
            .map(abi::ipc_proto::TargetCpuArch::from_manifest_tag)
            .unwrap_or(abi::ipc_proto::TargetCpuArch::Any);

        Some(Self {
            id,
            id_len,
            system_app,
            origin,
            icon,
            group,
            show_on_desktop: desktop_val.unwrap_or(default_desktop),
            default_pinned: pinned_val.unwrap_or(default_pinned),
            multi_instance: multi_val.unwrap_or(default_multi),
            name_en,
            name_en_len,
            name_zh_hk,
            name_zh_hk_len,
            exec_path,
            exec_path_len,
            format_hint,
            distro,
            target_arch,
        })
    }
}

const BOOTSTRAP_MANIFEST_TEXTS: [&str; 5] = [
    "id=liberate.files
personality=lb-native
icon=folder
group=system-tools
desktop=true
pinned=true
multi_instance=true
name.en-US=Files
",
    "id=liberate.terminal
personality=lb-native
icon=terminal
group=system-tools
desktop=true
pinned=true
multi_instance=true
name.en-US=Terminal
",
    "id=liberate.settings
personality=lb-native
icon=settings
group=system-tools
desktop=true
pinned=true
multi_instance=false
name.en-US=Settings
",
    "id=liberate.security
personality=lb-native
icon=shield
group=security
desktop=true
pinned=true
multi_instance=false
name.en-US=Security
",
    "id=liberate.sandbox
personality=lb-native
icon=sandbox
group=standalone
desktop=true
pinned=true
multi_instance=true
name.en-US=Sandbox
",
];

#[derive(Clone, Debug)]
pub struct AppRegistry {
    entries: Vec<AppRegistryEntry>,
}

impl AppRegistry {
    pub fn with_bootstrap_defaults() -> Self {
        let mut entries = Vec::with_capacity(BOOTSTRAP_MANIFEST_TEXTS.len());
        for txt in BOOTSTRAP_MANIFEST_TEXTS {
            if let Some(e) = AppRegistryEntry::parse_lba_manifest(txt) {
                entries.push(e);
            }
        }
        Self { entries }
    }

    pub fn from_entries(mut entries: Vec<AppRegistryEntry>) -> Self {
        // 維持系統核心程式穩定順序（相容既有 desktop_icon_grid 槽位），外部程式按 id 字典序排列
        entries.sort_by(|a, b| match (a.system_app, b.system_app) {
            (Some(sa), Some(sb)) => sa.index().cmp(&sb.index()),
            (Some(_), None) => core::cmp::Ordering::Less,
            (None, Some(_)) => core::cmp::Ordering::Greater,
            (None, None) => a.id_str().cmp(b.id_str()),
        });
        Self { entries }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[inline]
    pub fn entries(&self) -> &[AppRegistryEntry] {
        &self.entries
    }

    pub fn desktop_system_apps(&self) -> Vec<SystemAppId> {
        let mut out = Vec::new();
        for e in &self.entries {
            if e.show_on_desktop {
                if let Some(app) = e.system_app {
                    if !out.contains(&app) {
                        out.push(app);
                    }
                }
            }
        }
        out
    }

    pub fn group_for_system_app(&self, app: SystemAppId) -> Option<AppGroupKind> {
        self.entries
            .iter()
            .find(|e| e.system_app == Some(app))
            .map(|e| e.group)
    }

    pub fn is_multi_instance(&self, app: SystemAppId) -> bool {
        if let Some(entry) = self.entries.iter().find(|e| e.system_app == Some(app)) {
            entry.multi_instance
        } else {
            matches!(
                app,
                SystemAppId::Terminal | SystemAppId::Files | SystemAppId::TextViewer | SystemAppId::Sandbox
            )
        }
    }
}

pub const MAX_TASKBAR_ITEMS: usize = 8;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum StartBucketKey {
    Symbol,
    AsciiLetter(u8),
    JaKana(u8),
    KoJamo(u8),
    CjkStrokes(u8),
    CjkOther,
    Folder(u8),
}

impl StartBucketKey {
    #[inline]
    pub const fn sort_tuple(self) -> (u8, u8) {
        match self {
            Self::Symbol => (0, 0),
            Self::AsciiLetter(b) => (1, b),
            Self::JaKana(k) => (2, k),
            Self::KoJamo(j) => (3, j),
            Self::CjkStrokes(s) => (4, s),
            Self::CjkOther => (5, 0),
            Self::Folder(f) => (10, f),
        }
    }

    #[inline]
    pub const fn is_folder(self) -> bool {
        matches!(self, Self::Folder(_))
    }

    pub fn header_label(self, loc: LocaleId) -> &'static str {
        const ASCII_HDR: [&str; 26] = [
            "A", "B", "C", "D", "E", "F", "G", "H", "I", "J", "K", "L", "M",
            "N", "O", "P", "Q", "R", "S", "T", "U", "V", "W", "X", "Y", "Z",
        ];
        const ZH_HK_STROKES: [&str; 30] = [
            "1 畫", "2 畫", "3 畫", "4 畫", "5 畫", "6 畫", "7 畫", "8 畫", "9 畫", "10 畫",
            "11 畫", "12 畫", "13 畫", "14 畫", "15 畫", "16 畫", "17 畫", "18 畫", "19 畫", "20 畫",
            "21 畫", "22 畫", "23 畫", "24 畫", "25 畫", "26 畫", "27 畫", "28 畫", "29 畫", "30 畫",
        ];
        const ZH_CN_STROKES: [&str; 30] = [
            "1 画", "2 画", "3 画", "4 画", "5 画", "6 画", "7 画", "8 画", "9 画", "10 画",
            "11 画", "12 画", "13 画", "14 画", "15 画", "16 画", "17 画", "18 画", "19 画", "20 画",
            "21 画", "22 画", "23 画", "24 画", "25 画", "26 画", "27 画", "28 画", "29 画", "30 画",
        ];
        const JA_KANA_HDR: [&str; 10] = ["あ", "か", "さ", "た", "な", "は", "ま", "や", "ら", "わ"];
        const KO_JAMO_HDR: [&str; 14] = ["ㄱ", "ㄴ", "ㄷ", "ㄹ", "ㅁ", "ㅂ", "ㅅ", "ㅇ", "ㅈ", "ㅊ", "ㅋ", "ㅌ", "ㅍ", "ㅎ"];

        match self {
            Self::Symbol => "#",
            Self::AsciiLetter(b) => {
                let idx = b.saturating_sub(b'A') as usize;
                if idx < ASCII_HDR.len() { ASCII_HDR[idx] } else { "#" }
            }
            Self::JaKana(k) => JA_KANA_HDR.get(k as usize).copied().unwrap_or("#"),
            Self::KoJamo(j) => KO_JAMO_HDR.get(j as usize).copied().unwrap_or("#"),
            Self::CjkStrokes(s) => {
                let idx = s.saturating_sub(1) as usize;
                if loc == LocaleId::ZhCn {
                    ZH_CN_STROKES.get(idx).copied().unwrap_or("其他笔画")
                } else {
                    ZH_HK_STROKES.get(idx).copied().unwrap_or("其他筆劃")
                }
            }
            Self::CjkOther => match loc {
                LocaleId::ZhHk => "其他筆劃",
                LocaleId::ZhCn => "其他笔画",
                LocaleId::JaJp => "漢字",
                LocaleId::KoKr => "한자",
                LocaleId::EnUs => "Other",
            },
            Self::Folder(0) => match loc {
                LocaleId::ZhHk => "系統工具",
                LocaleId::ZhCn => "系统工具",
                LocaleId::JaJp => "システムツール",
                LocaleId::KoKr => "시스템 도구",
                LocaleId::EnUs => "System Tools",
            },
            Self::Folder(_) => match loc {
                LocaleId::ZhHk => "安全與防護",
                LocaleId::ZhCn => "安全与防护",
                LocaleId::JaJp => "セキュリティと管理",
                LocaleId::KoKr => "보안 및 관리",
                LocaleId::EnUs => "Security & Admin",
            },
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum StartMenuItemKind {
    System(SystemAppId),
    RegistryExternal(usize),
    ManualExternal(usize),
}

#[derive(Clone, Debug)]
struct StartMenuCardLayout {
    bucket: StartBucketKey,
    #[allow(dead_code)]
    col_idx: u32,
    card_rect: Rect,
    items: Vec<(StartMenuItemKind, Rect)>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct TaskbarDragState {
    app: SystemAppId,
    press_x: i32,
    press_y: i32,
    cur_x: i32,
    grab_dx: i32,
    moved: bool,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct TaskbarContextMenu {
    app: SystemAppId,
    anchor_x: i32,
    anchor_y: i32,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum GlobalCtxTarget {
    DesktopBlank,
    DesktopIcon(usize, SystemAppId),
    DesktopVfsItem(usize),
    DesktopWidget(u32),
    TaskbarBlank,
    TerminalWindow(u32, usize),
    FilesWindow(u32, usize),
    AppWindow(u32),
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct GlobalContextMenu {
    target: GlobalCtxTarget,
    anchor_x: i32,
    anchor_y: i32,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum NotificationLevel {
    Info,
    Warning,
    Alert,
}

#[derive(Clone, Debug)]
pub struct SystemNotification {
    pub id: u32,
    pub level: NotificationLevel,
    pub time_label: alloc::string::String,
    pub message: alloc::string::String,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SearchFocus {
    None,
    Taskbar,
    MenuBar,
    StartMenu,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SearchResultKind {
    SystemApp(SystemAppId),
    RegistryExternalApp(usize),
    ManualExternalApp(usize),
    SettingsPage(SettingsCategory),
    SettingsHubTab(settings_hub::SettingsTab),
    DesktopVfsEntry(usize),
    FilesVfsEntry(alloc::string::String, bool),
}

#[derive(Clone, Debug)]
pub struct SearchResultItem {
    pub kind: SearchResultKind,
    pub title: alloc::string::String,
    pub subtitle: &'static str,
    pub icon: UiIconKind,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DesktopWidgetKind {
    SystemTelemetry,
    SecurityIme,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PinnedDesktopWidget {
    pub id: u32,
    pub kind: DesktopWidgetKind,
    pub rect: Rect,
}

#[derive(Copy, Clone, Debug)]
struct WidgetDragState {
    from_start_menu: bool,
    kind: DesktopWidgetKind,
    widget_id: Option<u32>,
    grab_dx: i32,
    grab_dy: i32,
    press_x: i32,
    press_y: i32,
    cur_x: i32,
    cur_y: i32,
    w: u32,
    h: u32,
    moved: bool,
}

#[derive(Clone, Debug)]
struct FilesInstance {
    cwd: alloc::string::String,
    entries: Vec<VfsEntrySnapshot>,
    selected_idx: Option<usize>,
    preview: Vec<u8>,
    view_mode: ExplorerViewMode,
    scroll_row: usize,
}

impl FilesInstance {
    fn new() -> Self {
        Self {
            cwd: alloc::string::String::from("/"),
            entries: Vec::new(),
            selected_idx: None,
            preview: Vec::new(),
            view_mode: ExplorerViewMode::Grid,
            scroll_row: 0,
        }
    }

    fn reset_to_root(&mut self) {
        self.cwd.clear();
        self.cwd.push('/');
        self.entries.clear();
        self.selected_idx = None;
        self.preview.clear();
        self.view_mode = ExplorerViewMode::Grid;
        self.scroll_row = 0;
    }

    fn cwd_str(&self) -> &str {
        if self.cwd.is_empty() {
            "/"
        } else {
            &self.cwd
        }
    }

    fn set_cwd(&mut self, path: &str) {
        self.cwd.clear();
        if path.is_empty() {
            self.cwd.push('/');
        } else {
            let mut take = path.len().min(MAX_TERM_VFS_PATH);
            while take > 0 && !path.is_char_boundary(take) {
                take -= 1;
            }
            self.cwd.push_str(&path[..take]);
        }
        self.selected_idx = None;
        self.preview.clear();
    }

    fn preview_str(&self) -> &str {
        core::str::from_utf8(&self.preview).unwrap_or("")
    }
}

#[derive(Clone, Debug)]
struct TextViewerInstance {
    path: alloc::string::String,
    content: Vec<u8>,
    scroll_row: usize,
}

impl TextViewerInstance {
    const fn empty() -> Self {
        Self {
            path: alloc::string::String::new(),
            content: Vec::new(),
            scroll_row: 0,
        }
    }

    fn clear(&mut self) {
        self.path.clear();
        self.content.clear();
        self.scroll_row = 0;
    }

    fn count_wrapped_rows(content: &str, max_text_w: u32) -> usize {
        let mut total = 0usize;
        for raw_line in content.lines() {
            if raw_line.is_empty() {
                total += 1;
                continue;
            }
            let mut rem = raw_line;
            loop {
                let mut split_at = rem.len();
                let mut acc_w = 0u32;
                for (byte_i, ch) in rem.char_indices() {
                    let ch_w = if ch as u32 > 0x02FF { 14 } else { 8 };
                    if acc_w + ch_w > max_text_w && byte_i > 0 {
                        split_at = byte_i;
                        break;
                    }
                    acc_w += ch_w;
                }
                total += 1;
                if split_at >= rem.len() {
                    break;
                }
                rem = &rem[split_at..];
            }
        }
        total
    }

    fn path_str(&self) -> &str {
        &self.path
    }

    fn content_str(&self) -> &str {
        core::str::from_utf8(&self.content).unwrap_or("<binary>")
    }
}


pub const SANDBOX_CANVAS_PIXELS: usize =
    (USER_WIN_CANVAS_WIDTH as usize) * (USER_WIN_CANVAS_HEIGHT as usize);

#[derive(Clone)]
struct SandboxSurfaceSlot {
    active: bool,
    window_id: u32,
    pid: u32,
    frame_seq: u32,
    theme_cycle: u8,
    origin: AppPersonalityOrigin,
    exec_format: abi::ipc_proto::BinaryFormatKind,
    distro: abi::ipc_proto::LinuxDistroFlavor,
    loaded_from_disk: bool,
    guest_arch: abi::ipc_proto::TargetCpuArch,
    emulated: bool,
    preempt_streak: u32,
    unresponsive: bool,
    pixels: alloc::boxed::Box<[u32; SANDBOX_CANVAS_PIXELS]>,
    hoisted_menu: Option<GlobalMenuBarExport>,
    status_buf: [u8; 64],
    status_len: usize,
}

impl SandboxSurfaceSlot {
    fn new(window_id: u32, origin: AppPersonalityOrigin) -> Self {
        let pixels: alloc::boxed::Box<[u32; SANDBOX_CANVAS_PIXELS]> =
            alloc::vec![0xFF1A_1432u32; SANDBOX_CANVAS_PIXELS]
                .into_boxed_slice()
                .try_into()
                .unwrap();
        let mut s = Self {
            active: true,
            window_id,
            pid: 0,
            frame_seq: 0,
            theme_cycle: 0,
            origin,
            exec_format: abi::ipc_proto::BinaryFormatKind::Elf64,
            distro: abi::ipc_proto::LinuxDistroFlavor::Generic,
            loaded_from_disk: false,
            guest_arch: abi::ipc_proto::TargetCpuArch::Any,
            emulated: false,
            preempt_streak: 0,
            unresponsive: false,
            pixels,
            hoisted_menu: None,
            status_buf: [0u8; 64],
            status_len: 0,
        };
        s.refresh_status_label();
        s
    }

    fn refresh_status_label(&mut self) {
        let mut s = alloc::string::String::new();
        if self.pid == 0 {
            let _ = core::fmt::Write::write_str(&mut s, "Starting User-Space...");
        } else if self.unresponsive {
            let _ = core::fmt::Write::write_fmt(
                &mut s,
                format_args!("PID #{} · 無回應 (Preempt x{})", self.pid, self.preempt_streak),
            );
        } else {
            let fmt_badge = self.exec_format.badge_str();
            let src_tag = if self.loaded_from_disk { "Disk" } else { "Mem" };
            if (self.exec_format == abi::ipc_proto::BinaryFormatKind::Elf64
                || self.exec_format == abi::ipc_proto::BinaryFormatKind::Elf32)
                && self.distro != abi::ipc_proto::LinuxDistroFlavor::Generic
            {
                if self.emulated {
                    let _ = core::fmt::Write::write_fmt(
                        &mut s,
                        format_args!(
                            "PID #{} · {}·{} · EMU({}) · F{}",
                            self.pid,
                            fmt_badge,
                            self.distro.label(),
                            self.guest_arch.short_badge(),
                            self.frame_seq
                        ),
                    );
                } else {
                    let _ = core::fmt::Write::write_fmt(
                        &mut s,
                        format_args!(
                            "PID #{} · {}·{} · {} · F{}",
                            self.pid,
                            fmt_badge,
                            self.distro.label(),
                            src_tag,
                            self.frame_seq
                        ),
                    );
                }
            } else if self.emulated {
                let _ = core::fmt::Write::write_fmt(
                    &mut s,
                    format_args!(
                        "PID #{} · {} · {} · EMU({}) · F{}",
                        self.pid,
                        fmt_badge,
                        src_tag,
                        self.guest_arch.short_badge(),
                        self.frame_seq
                    ),
                );
            } else {
                let _ = core::fmt::Write::write_fmt(
                    &mut s,
                    format_args!("PID #{} · {} · {} · F{}", self.pid, fmt_badge, src_tag, self.frame_seq),
                );
            }
        }
        let b = s.as_bytes();
        let n = b.len().min(self.status_buf.len());
        self.status_buf[..n].copy_from_slice(&b[..n]);
        self.status_len = n;
    }

    fn status_str(&self) -> &str {
        core::str::from_utf8(&self.status_buf[..self.status_len.min(self.status_buf.len())])
            .unwrap_or("")
    }
}

impl SystemAppId {
    pub const fn index(self) -> usize {
        self as usize
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Files),
            1 => Some(Self::Terminal),
            2 => Some(Self::Settings),
            3 => Some(Self::Security),
            4 => Some(Self::TextViewer),
            5 => Some(Self::Sandbox),
            _ => None,
        }
    }

    pub const fn title_key(self) -> TextKey {
        match self {
            Self::Files => TextKey::AppFiles,
            Self::Terminal => TextKey::AppTerminal,
            Self::Settings => TextKey::AppSettings,
            Self::Security => TextKey::AppSecurity,
            Self::TextViewer => TextKey::AppTextViewer,
            Self::Sandbox => TextKey::AppSandbox,
        }
    }

    pub const fn icon_kind(self) -> UiIconKind {
        match self {
            Self::Files => UiIconKind::FolderGlyph,
            Self::Terminal => UiIconKind::TerminalGlyph,
            Self::Settings => UiIconKind::ControlSliders,
            Self::Security => UiIconKind::ShieldLock,
            Self::TextViewer => UiIconKind::DocumentText,
            Self::Sandbox => UiIconKind::ShieldLock,
        }
    }

    pub const fn accent_tint(self) -> RgbColor {
        match self {
            Self::Files => LiberatePalette::ACCENT_VIOLET,
            Self::Terminal => RgbColor::rgb(0x20, 0x1F, 0x36),
            Self::Settings => LiberatePalette::PRIMARY,
            Self::Security => LiberatePalette::STATUS_FOREST,
            Self::TextViewer => LiberatePalette::ACCENT_VIOLET,
            Self::Sandbox => RgbColor::rgb(0x18, 0x4E, 0x46),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstalledExternalApp {
    pub active: bool,
    pub app_id: u16,
    pub origin: AppPersonalityOrigin,
    pub name: alloc::string::String,
}

impl InstalledExternalApp {
    pub const fn empty() -> Self {
        Self {
            active: false,
            app_id: 0,
            origin: AppPersonalityOrigin::NativeLiberate,
            name: alloc::string::String::new(),
        }
    }

    pub fn name_str(&self) -> &str {
        &self.name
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

/// 桌面快速切換（Fast User Switching）背景封存之個人工作現場（含視窗佈局、終端機歷史、檔案管理員分頁與獨立剪貼簿；Drop 時自動清零剪貼簿）
#[derive(Clone)]
pub struct ParkedDesktopWorkspace {
    windows: Vec<ManagedWindow>,
    z_order: Vec<usize>,
    next_window_id: u32,
    terminals: Vec<TerminalState>,
    active_term_slot: usize,
    files_slots: Vec<FilesInstance>,
    active_files_slot: usize,
    viewers: Vec<TextViewerInstance>,
    active_viewer_slot: usize,
    workspace_count: u8,
    active_workspace_idx: u8,
    clipboard_data: Vec<u8>,
}

impl ParkedDesktopWorkspace {
    pub fn scrub(&mut self) {
        for b in self.clipboard_data.iter_mut() {
            *b = core::hint::black_box(0u8);
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        self.clipboard_data.clear();
    }
}

impl Drop for ParkedDesktopWorkspace {
    fn drop(&mut self) {
        self.scrub();
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ManagedWindow {
    pub workspace_idx: u8,
    pub open: bool,
    pub minimized: bool,
    pub maximized: bool,
    pub window_id: u32,
    pub app: SystemAppId,
    pub instance_slot: usize,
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
            workspace_idx: 0,
            open: false,
            minimized: false,
            maximized: false,
            window_id: 0,
            app: SystemAppId::Files,
            instance_slot: 0,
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
    AccountsIdentity = 0,
    LanguageRegion = 1,
    DateTime = 2,
    AppearanceVfx = 3,
    SystemStorage = 4,
    PrivacyPermissions = 5,
    DeveloperMode = 6,
}

impl SettingsCategory {
    pub const ALL: [Self; 7] = [
        Self::AccountsIdentity,
        Self::LanguageRegion,
        Self::DateTime,
        Self::AppearanceVfx,
        Self::SystemStorage,
        Self::PrivacyPermissions,
        Self::DeveloperMode,
    ];

    #[inline]
    pub const fn index(self) -> usize {
        self as usize
    }

    #[inline]
    pub const fn from_index(idx: usize) -> Option<Self> {
        match idx {
            0 => Some(Self::AccountsIdentity),
            1 => Some(Self::LanguageRegion),
            2 => Some(Self::DateTime),
            3 => Some(Self::AppearanceVfx),
            4 => Some(Self::SystemStorage),
            5 => Some(Self::PrivacyPermissions),
            6 => Some(Self::DeveloperMode),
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

const RESIZE_EDGE_LEFT: u8 = 1 << 0;
const RESIZE_EDGE_RIGHT: u8 = 1 << 1;
const RESIZE_EDGE_TOP: u8 = 1 << 2;
const RESIZE_EDGE_BOTTOM: u8 = 1 << 3;

#[derive(Copy, Clone, Debug)]
struct ResizeState {
    window_id: u32,
    edges: u8,
    press_x: i32,
    press_y: i32,
    orig_rect: Rect,
}

fn wrap_mono_text_ranges_vec(
    s: &str,
    first_max_w: u32,
    cont_max_w: u32,
) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    if s.is_empty() {
        out.push((0, 0));
        return out;
    }
    let mut start = 0usize;
    let total_len = s.len();
    while start < total_len {
        let max_w = if out.is_empty() { first_max_w } else { cont_max_w }.max(8);
        let mut end = start;
        for (rel_idx, ch) in s[start..].char_indices() {
            let cand_end = start + rel_idx + ch.len_utf8();
            let w = measure_mono_text_width(&s[start..cand_end], 1);
            if w > max_w {
                if end == start {
                    end = cand_end;
                }
                break;
            }
            end = cand_end;
        }
        out.push((start, end));
        start = end;
    }
    out
}

#[allow(dead_code)]
fn wrap_mono_text_ranges(
    s: &str,
    first_max_w: u32,
    cont_max_w: u32,
    out: &mut [(u16, u16)],
) -> usize {
    if out.is_empty() {
        return 0;
    }
    if s.is_empty() {
        out[0] = (0, 0);
        return 1;
    }
    let mut count = 0usize;
    let mut start = 0usize;
    let total_len = s.len();
    while start < total_len && count < out.len() {
        let max_w = if count == 0 { first_max_w } else { cont_max_w }.max(8);
        let mut end = start;
        for (rel_idx, ch) in s[start..].char_indices() {
            let cand_end = start + rel_idx + ch.len_utf8();
            let w = measure_mono_text_width(&s[start..cand_end], 1);
            if w > max_w {
                if end == start {
                    end = cand_end;
                }
                break;
            }
            end = cand_end;
        }
        out[count] = (start as u16, end as u16);
        count += 1;
        start = end;
    }
    count
}

pub struct LiberateDesktopShell {
    physical_surface: DisplaySurfaceInfo,
    surface: DisplaySurfaceInfo,
    ui_scale_permille: u16,
    phys_cursor_x: i32,
    phys_cursor_y: i32,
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
    resizing_win: Option<ResizeState>,
    hover_resize_win: Option<(u32, u8)>,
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
    system_menu_spring: Spring1D,
    global_ctx_menu: Option<GlobalContextMenu>,
    app_title_menu_open: bool,
    app_title_menu_spring: Spring1D,
    control_center_open: bool,
    control_center_spring: Spring1D,
    notif_center_open: bool,
    notif_center_spring: Spring1D,
    notifications: Vec<SystemNotification>,
    next_notif_id: u32,
    unread_notifications: u16,
    notif_scroll_idx: usize,
    dnd_enabled: bool,
    taskbar_search_visible: bool,
    search_focus: SearchFocus,
    search_query: alloc::string::String,
    search_selected_idx: usize,
    search_popup_spring: Spring1D,
    search_results_cache: Vec<SearchResultItem>,
    search_display_cache: alloc::string::String,
    pinned_widgets: Vec<PinnedDesktopWidget>,
    next_widget_id: u32,
    dragging_widget: Option<WidgetDragState>,
    selected_widget_id: Option<u32>,
    workspace_count: u8,
    active_workspace_idx: u8,
    workspace_switcher_open: bool,
    workspace_switcher_spring: Spring1D,
    settings_scroll_y: u32,
    personalization_theme: theme::PersonalizationTheme,
    lock_power: lock_power::LockPowerState,
    a11y: accessibility::AccessibilityState,
    settings_hub: settings_hub::SettingsHubState,
    removable_views: [ShellRemovableSlotView; 4],
    pending_removable_eject: Option<services_vfs_server::removable::RemovableSlot>,
    pending_legacy_link_action: Option<ShellLegacyLinkAction>,
    idle_lock_ms: u32,
    dragging_volume_slider: bool,
    dragging_brightness_slider: bool,
    pending_audio_test_tone: bool,
    gamepad_prev_logical_btns: u16,
    gamepad_prev_dpad: (i8, i8),
    gamepad_subpx_x: i32,
    gamepad_subpx_y: i32,
    gamepad_wheel_accum_ms: u32,
    pending_gamepad_rumble_ms: u16,
    pending_bt_actions: Vec<ShellBluetoothAction>,
    pending_net_ui_actions: Vec<ShellNetworkAction>,
    desktop_dir_path: alloc::string::String,
    desktop_vfs_entries: Vec<VfsEntrySnapshot>,
    selected_desktop_vfs_idx: Option<usize>,
    last_vfs_icon_click_idx: Option<usize>,
    last_vfs_icon_click_ms: u64,
    global_ctx_menu_spring: Spring1D,
    ime_menu_open: bool,
    ime_menu_spring: Spring1D,
    active_top_menu_idx: Option<usize>,
    active_top_menu_items: Vec<MenuSubItem>,
    top_menu_spring: Spring1D,
    clipboard: Vec<u8>,
    clipboard_seq: u32,
    pending_menu_commands: Vec<GlobalMenuCommandInvoke>,
    sandbox_slots: Vec<SandboxSurfaceSlot>,
    pending_sandbox_spawns: Vec<SandboxSpawnRequest>,
    pending_sandbox_kills: Vec<u32>,
    pending_sandbox_pointers: Vec<(u32, i32, i32, u32)>,
    pending_sandbox_keys: Vec<(u32, u16, u8, bool)>,
    ime_engine: services_i18n::ImeEngine,
    pending_sandbox_ime: Vec<(u32, alloc::string::String)>,
    pending_sandbox_preedit: Vec<(u32, alloc::string::String)>,
    sandbox_ime_spots: Vec<(u32, u32, u32)>,
    kbd_mod_bits: u8,
    sandbox_painting_wid: Option<u32>,
    sandbox_toast_buf: [u8; 192],
    sandbox_toast_len: usize,
    sandbox_toast_ms: u32,
    windows: Vec<ManagedWindow>,
    ghosts: [WindowTransitionGhost; MAX_WINDOW_GHOSTS],
    z_order: Vec<usize>,
    next_window_id: u32,
    external_apps: Vec<InstalledExternalApp>,
    external_from_manifest: Vec<bool>,
    app_registry: AppRegistry,
    pending_registry: Vec<AppRegistryEntry>,
    desktop_apps: Vec<SystemAppId>,
    terminals: Vec<TerminalState>,
    active_term_slot: usize,
    disk_sectors: u64,
    disk_generation: u64,
    disk_sync_count: u32,
    cow_vfs_epoch: u64,
    mdm_locked_view: bool,
    mdm_policy_seq_view: u64,
    terminal_sync_requested: bool,
    live_vfs_active: bool,
    fs_generation: u64,
    files_slots: Vec<FilesInstance>,
    active_files_slot: usize,
    viewers: Vec<TextViewerInstance>,
    active_viewer_slot: usize,
    vfs_status_buf: [u8; 64],
    vfs_status_len: usize,
    pending_vfs_req: Option<VfsShellRequest>,
    vfs_disk_dirty: bool,
    files_motions: Vec<UiMotionBank>,
    system_menu_open: bool,
    about_dialog_open: bool,
    lock_screen_requested: bool,
    security_ui: security_ui::SecurityAndIdentityUi,
    pending_power_action: ShellPowerAction,
    pending_crash_test: Option<u8>,
    pending_recovery_reboot: bool,
    pending_hard_reboot: bool,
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
    taskbar_pinned_mask: u8,
    taskbar_order: [SystemAppId; MAX_TASKBAR_ITEMS],
    taskbar_order_len: usize,
    dragging_taskbar: Option<TaskbarDragState>,
    taskbar_ctx_menu: Option<TaskbarContextMenu>,
    taskbar_preview_app: Option<SystemAppId>,
    taskbar_preview_hover_wid: Option<u32>,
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

        let mut init_hub = settings_hub::SettingsHubState::default();
        if surface.width >= 64 && surface.height >= 64 {
            init_hub.set_display_outputs(&[
                settings_hub::DisplayOutputInfo::default_primary(surface.width, surface.height, false),
            ]);
        }
        let mut sh = Self {
            physical_surface: surface,
            surface,
            ui_scale_permille: 1000,
            phys_cursor_x: (surface.width / 2) as i32,
            phys_cursor_y: (surface.height / 2) as i32,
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
            resizing_win: None,
            hover_resize_win: None,
            icon_grid_pos: [(0, 0), (0, 1), (0, 2), (0, 3)],
            selected_desktop_icon: None,
            dragging_icon: None,
            ui_clock_ms: 1_000,
            last_icon_click_idx: None,
            last_icon_click_ms: 0,
            settings_category: SettingsCategory::AccountsIdentity,
            settings_dropdown: SettingsDropdown::None,
            settings_nav_spring: Spring1D::new_custom(0, 800, 53),
            settings_pane_elapsed_ms: 180,
            settings_pane_dir: 1,
            settings_dropdown_spring: Spring1D::new_custom(0, 800, 53),
            enabled_ime_mask: InputMethodId::default_enabled_mask_for_locale(lang_profile.written),
            system_menu_spring: Spring1D::new_custom(0, 800, 53),
            global_ctx_menu: None,
            app_title_menu_open: false,
            app_title_menu_spring: Spring1D::new_custom(0, 800, 53),
            control_center_open: false,
            control_center_spring: Spring1D::new_custom(0, 800, 53),
            notif_center_open: false,
            notif_center_spring: Spring1D::new_custom(0, 800, 53),
            notifications: Vec::new(),
            next_notif_id: 1,
            unread_notifications: 0,
            notif_scroll_idx: 0,
            dnd_enabled: false,
            taskbar_search_visible: true,
            search_focus: SearchFocus::None,
            search_query: alloc::string::String::new(),
            search_selected_idx: 0,
            search_popup_spring: Spring1D::new_custom(0, 820, 54),
            search_results_cache: Vec::new(),
            search_display_cache: alloc::string::String::new(),
            pinned_widgets: Vec::new(),
            next_widget_id: 1,
            dragging_widget: None,
            selected_widget_id: None,
            workspace_count: 1,
            active_workspace_idx: 0,
            workspace_switcher_open: false,
            workspace_switcher_spring: Spring1D::new_custom(0, 820, 54),
            settings_scroll_y: 0,
            personalization_theme: theme::PersonalizationTheme::default(),
            lock_power: lock_power::LockPowerState::default(),
            a11y: accessibility::AccessibilityState::default(),
            settings_hub: init_hub,
            removable_views: [
                ShellRemovableSlotView::empty(services_vfs_server::removable::RemovableSlot::FloppyA),
                ShellRemovableSlotView::empty(services_vfs_server::removable::RemovableSlot::FloppyB),
                ShellRemovableSlotView::empty(services_vfs_server::removable::RemovableSlot::SdCard0),
                ShellRemovableSlotView::empty(services_vfs_server::removable::RemovableSlot::Optical0),
            ],
            pending_removable_eject: None,
            pending_legacy_link_action: None,
            idle_lock_ms: 0,
            dragging_volume_slider: false,
            dragging_brightness_slider: false,
            pending_audio_test_tone: false,
            gamepad_prev_logical_btns: 0,
            gamepad_prev_dpad: (0, 0),
            gamepad_subpx_x: 0,
            gamepad_subpx_y: 0,
            gamepad_wheel_accum_ms: 0,
            pending_gamepad_rumble_ms: 0,
            pending_bt_actions: Vec::new(),
            pending_net_ui_actions: Vec::new(),
            desktop_dir_path: alloc::string::String::new(),
            desktop_vfs_entries: Vec::new(),
            selected_desktop_vfs_idx: None,
            last_vfs_icon_click_idx: None,
            last_vfs_icon_click_ms: 0,
            global_ctx_menu_spring: Spring1D::new_custom(0, 800, 53),
            ime_menu_open: false,
            ime_menu_spring: Spring1D::new_custom(0, 800, 53),
            active_top_menu_idx: None,
            active_top_menu_items: Vec::new(),
            top_menu_spring: Spring1D::new_custom(0, 800, 53),
            clipboard: Vec::new(),
            clipboard_seq: 0,
            pending_menu_commands: Vec::new(),
            sandbox_slots: Vec::new(),
            pending_sandbox_spawns: Vec::new(),
            pending_sandbox_kills: Vec::new(),
            pending_sandbox_pointers: Vec::new(),
            pending_sandbox_keys: Vec::new(),
            ime_engine: {
                let mut eng = services_i18n::ImeEngine::new(input_method);
                if lang_profile.written == LocaleId::ZhCn {
                    eng.set_zh_script(services_i18n::ZhScript::Simp);
                }
                eng
            },
            pending_sandbox_ime: Vec::new(),
            pending_sandbox_preedit: Vec::new(),
            sandbox_ime_spots: Vec::new(),
            kbd_mod_bits: 0,
            sandbox_painting_wid: None,
            sandbox_toast_buf: [0u8; 192],
            sandbox_toast_len: 0,
            sandbox_toast_ms: 0,
            windows: Vec::new(),
            ghosts: [WindowTransitionGhost::empty(); MAX_WINDOW_GHOSTS],
            z_order: Vec::new(),
            next_window_id: 1,
            external_apps: Vec::new(),
            external_from_manifest: Vec::new(),
            app_registry: AppRegistry::with_bootstrap_defaults(),
            pending_registry: Vec::new(),
            desktop_apps: AppRegistry::with_bootstrap_defaults().desktop_system_apps(),
            terminals: vec![TerminalState::new()],
            active_term_slot: 0,
            disk_sectors: 0,
            disk_generation: 0,
            disk_sync_count: 0,
            cow_vfs_epoch: 1,
            mdm_locked_view: false,
            mdm_policy_seq_view: 0,
            terminal_sync_requested: false,
            live_vfs_active: false,
            fs_generation: 0,
            files_slots: vec![FilesInstance::new()],
            active_files_slot: 0,
            viewers: vec![TextViewerInstance::empty()],
            active_viewer_slot: 0,
            vfs_status_buf: [0u8; 64],
            vfs_status_len: 0,
            pending_vfs_req: None,
            vfs_disk_dirty: false,
            files_motions: vec![UiMotionBank::new()],
            system_menu_open: false,
            about_dialog_open: false,
            lock_screen_requested: false,
            security_ui: security_ui::SecurityAndIdentityUi::new(),
            pending_power_action: ShellPowerAction::None,
            pending_crash_test: None,
            pending_recovery_reboot: false,
            pending_hard_reboot: false,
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
            taskbar_pinned_mask: (1u8 << SystemAppId::Files.index())
                | (1u8 << SystemAppId::Terminal.index())
                | (1u8 << SystemAppId::Settings.index())
                | (1u8 << SystemAppId::Security.index())
                | (1u8 << SystemAppId::Sandbox.index()),
            taskbar_order: [
                SystemAppId::Files,
                SystemAppId::Terminal,
                SystemAppId::Settings,
                SystemAppId::Security,
                SystemAppId::Sandbox,
                SystemAppId::TextViewer,
                SystemAppId::TextViewer,
                SystemAppId::TextViewer,
            ],
            taskbar_order_len: 5,
            dragging_taskbar: None,
            taskbar_ctx_menu: None,
            taskbar_preview_app: None,
            taskbar_preview_hover_wid: None,
            jelly: JellyBank::new(),
        };
        let q_budget = sh.quota_budget();
        for t in &mut sh.terminals {
            t.apply_quota_budget(q_budget);
        }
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
        let idx = self.active_term_idx();
        self.terminals[idx].push_line(line);
    }

    #[inline]
    fn active_term_idx(&self) -> usize {
        self.active_term_slot.min(self.terminals.len().saturating_sub(1))
    }

    #[inline]
    fn active_files_idx(&self) -> usize {
        self.active_files_slot.min(self.files_slots.len().saturating_sub(1))
    }

    #[inline]
    fn active_viewer_idx(&self) -> usize {
        self.active_viewer_slot.min(self.viewers.len().saturating_sub(1))
    }

    #[inline]
    fn active_files(&self) -> &FilesInstance {
        &self.files_slots[self.active_files_idx()]
    }

    #[inline]
    fn active_files_mut(&mut self) -> &mut FilesInstance {
        let i = self.active_files_idx();
        &mut self.files_slots[i]
    }

    #[inline]
    fn active_viewer(&self) -> &TextViewerInstance {
        &self.viewers[self.active_viewer_idx()]
    }

    pub fn terminal(&self) -> &TerminalState {
        &self.terminals[self.active_term_idx()]
    }

    pub fn terminal_for_window(&self, window_id: u32) -> Option<&TerminalState> {
        self.windows
            .iter()
            .find(|w| w.open && w.app == SystemAppId::Terminal && w.window_id == window_id)
            .map(|w| &self.terminals[w.instance_slot.min(self.terminals.len() - 1)])
    }

    pub fn files_cwd_for_window(&self, window_id: u32) -> Option<&str> {
        self.windows
            .iter()
            .find(|w| w.open && w.app == SystemAppId::Files && w.window_id == window_id)
            .map(|w| self.files_slots[w.instance_slot.min(self.files_slots.len() - 1)].cwd_str())
    }

    pub fn viewer_path_for_window(&self, window_id: u32) -> Option<&str> {
        self.windows
            .iter()
            .find(|w| w.open && w.app == SystemAppId::TextViewer && w.window_id == window_id)
            .map(|w| self.viewers[w.instance_slot.min(self.viewers.len() - 1)].path_str())
    }

    pub fn viewer_content_for_window(&self, window_id: u32) -> Option<&str> {
        self.windows
            .iter()
            .find(|w| w.open && w.app == SystemAppId::TextViewer && w.window_id == window_id)
            .map(|w| self.viewers[w.instance_slot.min(self.viewers.len() - 1)].content_str())
    }

    fn default_instance_slot_for(&self, app: SystemAppId) -> usize {
        match app {
            SystemAppId::Terminal => self.active_term_idx(),
            SystemAppId::Files => self.active_files_idx(),
            SystemAppId::TextViewer => self.active_viewer_idx(),
            _ => 0,
        }
    }

    fn allocate_instance_slot(&mut self, app: SystemAppId) -> usize {
        match app {
            SystemAppId::Terminal => {
                for cand in 0..self.terminals.len() {
                    if !self
                        .windows
                        .iter()
                        .any(|w| w.open && w.app == app && w.instance_slot == cand)
                    {
                        return cand;
                    }
                }
                self.terminals.push(TerminalState::new());
                self.terminals.len() - 1
            }
            SystemAppId::Files => {
                for cand in 0..self.files_slots.len() {
                    if !self
                        .windows
                        .iter()
                        .any(|w| w.open && w.app == app && w.instance_slot == cand)
                    {
                        return cand;
                    }
                }
                self.files_slots.push(FilesInstance::new());
                self.files_motions.push(UiMotionBank::new());
                self.files_slots.len() - 1
            }
            SystemAppId::TextViewer => {
                for cand in 0..self.viewers.len() {
                    if !self
                        .windows
                        .iter()
                        .any(|w| w.open && w.app == app && w.instance_slot == cand)
                    {
                        return cand;
                    }
                }
                self.viewers.push(TextViewerInstance::empty());
                self.viewers.len() - 1
            }
            SystemAppId::Sandbox => {
                for cand in 0..self.sandbox_slots.len() {
                    if !self.sandbox_slots[cand].active
                        && !self
                            .windows
                            .iter()
                            .any(|w| w.open && w.app == app && w.instance_slot == cand)
                    {
                        return cand;
                    }
                }
                self.sandbox_slots
                    .push(SandboxSurfaceSlot::new(0, AppPersonalityOrigin::NativeLiberate));
                self.sandbox_slots.len() - 1
            }
            _ => 0,
        }
    }

    fn sync_active_instance_for_window(&mut self, w: ManagedWindow) {
        match w.app {
            SystemAppId::Terminal => {
                self.active_term_slot = w.instance_slot.min(self.terminals.len() - 1);
                self.custom_hoisted_menu = None;
            }
            SystemAppId::Files => {
                self.active_files_slot = w.instance_slot.min(self.files_slots.len() - 1);
                self.custom_hoisted_menu = None;
            }
            SystemAppId::TextViewer => {
                self.active_viewer_slot = w.instance_slot.min(self.viewers.len() - 1);
                self.custom_hoisted_menu = None;
            }
            SystemAppId::Sandbox => {
                if let Some(s) = self.sandbox_slots.get(w.instance_slot) {
                    if s.active {
                        self.custom_hoisted_menu = s.hoisted_menu;
                    } else {
                        self.custom_hoisted_menu = None;
                    }
                } else {
                    self.custom_hoisted_menu = None;
                }
            }
            _ => {
                self.custom_hoisted_menu = None;
            }
        }
    }

    pub fn notify_terminal_sync_done(&mut self, new_gen: u64, dirty: &mut DirtyRegionSet) {
        let mut line = TermLine::with_tone(TermLineTone::Accent);
        let _ = core::fmt::Write::write_fmt(
            &mut line,
            format_args!("sync: OK -> VirtIO-Blk A/B gen={} flushed", new_gen),
        );
        self.terminals[self.active_term_slot].push_line(line);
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
        if let Some(req) = self.terminals[self.active_term_slot].take_pending_vfs_request() {
            self.submit_vfs_request(req, dirty);
        }
        if let Some(mode) = self.terminals[self.active_term_slot].take_pending_crash_test() {
            self.pending_crash_test = Some(mode);
        }
        if self.terminals[self.active_term_slot].take_pending_recovery_reboot() {
            self.pending_recovery_reboot = true;
        }
        if self.terminals[self.active_term_slot].take_pending_hard_reboot() {
            self.pending_hard_reboot = true;
        }
    }


    pub fn vfs_cwd_str(&self) -> &str {
        self.active_files().cwd_str()
    }

    pub fn vfs_status_str(&self) -> &str {
        core::str::from_utf8(&self.vfs_status_buf[..self.vfs_status_len.min(64)]).unwrap_or("")
    }

    pub fn vfs_preview_str(&self) -> &str {
        self.active_files().preview_str()
    }

    pub fn vfs_entries_slice(&self) -> &[VfsEntrySnapshot] {
        &self.active_files().entries
    }

    pub fn files_view_mode(&self) -> ExplorerViewMode {
        self.active_files().view_mode
    }

    pub fn vfs_selected_index(&self) -> Option<usize> {
        self.active_files().selected_idx
    }

    pub const fn take_vfs_disk_dirty(&mut self) -> bool {
        let d = self.vfs_disk_dirty;
        self.vfs_disk_dirty = false;
        d
    }

    pub fn take_pending_vfs_request(&mut self) -> Option<VfsShellRequest> {
        self.pending_vfs_req.take()
    }

    /// 僅取出排隊中的網路診斷／連線指令（供核心在 LBFS 掛載前與無磁碟環境下即時派發）
    pub fn take_pending_net_request(&mut self) -> Option<VfsShellRequest> {
        let is_net = matches!(
            self.pending_vfs_req.as_ref().map(|r| r.op),
            Some(
                VfsShellOp::NetStatTerm
                    | VfsShellOp::NetPingTerm
                    | VfsShellOp::NetDnsTerm
                    | VfsShellOp::NetCrashTerm
                    | VfsShellOp::NetDhcpTerm
                    | VfsShellOp::NetHttpGetTerm
                    | VfsShellOp::NetCapsTerm
                    | VfsShellOp::NetGrantTerm
                    | VfsShellOp::NetRevokeTerm
            )
        );
        if is_net {
            self.pending_vfs_req.take()
        } else {
            None
        }
    }

    pub fn set_live_vfs_state(&mut self, active: bool, fs_gen: u64, dirty: &mut DirtyRegionSet) {
        self.live_vfs_active = active;
        self.fs_generation = fs_gen;
        if active && self.active_files().entries.is_empty() {
            let cwd_s = alloc::string::String::from(self.active_files().cwd_str());
            self.pending_vfs_req = Some(VfsShellRequest::new(VfsShellOp::ListDir, &cwd_s, &[]));
        }
        dirty.mark_full();
    }

    fn set_vfs_cwd_internal(&mut self, p: &str) {
        let mut norm = alloc::vec![0u8; MAX_TERM_VFS_PATH];
        let n = services_vfs_server::normalize_path("/", p, &mut norm).unwrap_or(1);
        let s = core::str::from_utf8(&norm[..n]).unwrap_or("/");
        let f = self.active_files_mut();
        f.cwd.clear();
        f.cwd.push_str(s);
    }

    pub fn set_terminal_cwd(&mut self, p: &str) {
        self.terminals[self.active_term_slot].set_cwd(p);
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
        {
            let f = self.active_files_mut();
            f.entries.clear();
            f.entries.extend_from_slice(entries);
            f.selected_idx = None;
        }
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
        let cap = self.quota_budget().file_preview_max_bytes;
        let n = content.len().min(cap);
        {
            let f = self.active_files_mut();
            f.preview.clear();
            f.preview.extend_from_slice(&content[..n]);
        }
        self.fs_generation = fs_gen;
        self.set_vfs_status(file_path);
        self.refresh_files_motion_targets(self.vfx.animations);
        dirty.mark_full();
    }

    pub fn viewer_path_str(&self) -> &str {
        self.active_viewer().path_str()
    }

    pub fn viewer_content_str(&self) -> &str {
        self.active_viewer().content_str()
    }

    pub fn open_text_viewer_with_content(
        &mut self,
        file_path: &str,
        content: &[u8],
        fs_gen: u64,
        dirty: &mut DirtyRegionSet,
    ) {
        let mut pend = file_path.len().min(MAX_TERM_VFS_PATH);
        while pend > 0 && !file_path.is_char_boundary(pend) {
            pend -= 1;
        }
        let clen = content.len().min(self.quota_budget().file_preview_max_bytes);

        let existing_win = self.windows.iter().find(|w| {
            w.open
                && w.app == SystemAppId::TextViewer
                && self.viewers[w.instance_slot.min(self.viewers.len() - 1)].path_str()
                    == file_path
        }).copied();

        let v_slot = if let Some(ew) = existing_win {
            let s = ew.instance_slot.min(self.viewers.len() - 1);
            self.active_viewer_slot = s;
            self.focus_window_by_id(ew.window_id, dirty);
            s
        } else {
            let wid = self.launch_new_window(SystemAppId::TextViewer, dirty);
            self.windows
                .iter()
                .find(|w| w.open && w.window_id == wid)
                .map(|w| w.instance_slot.min(self.viewers.len() - 1))
                .unwrap_or(0)
        };

        self.active_viewer_slot = v_slot;
        {
            let v = &mut self.viewers[v_slot];
            v.path.clear();
            v.path.push_str(&file_path[..pend]);
            v.content.clear();
            v.content.extend_from_slice(&content[..clen]);
        }
        {
            let f = self.active_files_mut();
            f.preview.clear();
            f.preview.extend_from_slice(&content[..clen]);
        }
        self.fs_generation = fs_gen;
        self.set_vfs_status(file_path);
        dirty.mark_full();
    }

    pub fn apply_vfs_op_feedback(
        &mut self,
        msg: &str,
        fs_gen: u64,
        committed_to_disk: bool,
        dirty: &mut DirtyRegionSet,
    ) {
        self.apply_vfs_op_feedback_scoped(msg, fs_gen, committed_to_disk, true, dirty);
    }

    pub fn apply_vfs_op_feedback_scoped(
        &mut self,
        msg: &str,
        fs_gen: u64,
        committed_to_disk: bool,
        log_to_terminal: bool,
        dirty: &mut DirtyRegionSet,
    ) {
        self.fs_generation = fs_gen;
        if committed_to_disk {
            self.vfs_disk_dirty = true;
        }
        self.set_vfs_status(msg);
        if log_to_terminal {
            let mut line = TermLine::with_tone(TermLineTone::Accent);
            let _ = core::fmt::Write::write_fmt(&mut line, format_args!("lbfs: {}", msg));
            self.terminals[self.active_term_slot].push_line(line);
        }
        dirty.mark_full();
    }

    fn seed_default_vfs_snapshot(&mut self) {
        let f = &mut self.files_slots[self.active_files_slot];
        f.entries.clear();
        f.entries.push(VfsEntrySnapshot::from_name(VfsEntryKind::Dir, 1, 0, "apps"));
        f.entries.push(VfsEntrySnapshot::from_name(VfsEntryKind::Dir, 1, 0, "home"));
        f.entries.push(VfsEntrySnapshot::from_name(VfsEntryKind::Dir, 1, 0, "sys"));
        f.entries.push(VfsEntrySnapshot::from_name(VfsEntryKind::Dir, 1, 0, "tmp"));
        f.selected_idx = None;
        f.preview.clear();
        f.preview.extend_from_slice(b"Liberate v0.1.27 (LB Kernel v0.1.27) - LBFSv3");
        self.refresh_files_motion_targets(false);
    }

    pub fn submit_vfs_request(&mut self, req: VfsShellRequest, dirty: &mut DirtyRegionSet) {
        let is_net = matches!(
            req.op,
            VfsShellOp::NetStatTerm
                | VfsShellOp::NetPingTerm
                | VfsShellOp::NetDnsTerm
                | VfsShellOp::NetCrashTerm
                | VfsShellOp::NetDhcpTerm
                | VfsShellOp::NetHttpGetTerm
                | VfsShellOp::NetCapsTerm
                | VfsShellOp::NetGrantTerm
                | VfsShellOp::NetRevokeTerm
                | VfsShellOp::GpuStatTerm
                | VfsShellOp::GpuCrashTerm
                | VfsShellOp::KmsStatTerm
                | VfsShellOp::KmsCrashTerm
                | VfsShellOp::KmsCmdTerm
                | VfsShellOp::IdentityCmdTerm
                | VfsShellOp::CloudSyncCmdTerm
        );
        if self.live_vfs_active || is_net {
            self.pending_vfs_req = Some(req);
            dirty.mark_full();
            return;
        }
        if !self.desktop_dir_path.is_empty() {
            let dp = self.desktop_dir_path.as_str();
            let rp = req.path_str();
            if let Some(rest) = rp.strip_prefix(dp).and_then(|s| s.strip_prefix('/')) {
                if !rest.is_empty() && !rest.contains('/') {
                    match req.op {
                        VfsShellOp::MakeDir => {
                            if !self.desktop_vfs_entries.iter().any(|e| e.name_str() == rest) {
                                self.desktop_vfs_entries.push(VfsEntrySnapshot::from_name(
                                    VfsEntryKind::Dir,
                                    0,
                                    0,
                                    rest,
                                ));
                                Self::sort_vfs_snapshots(&mut self.desktop_vfs_entries);
                            }
                            dirty.mark_full();
                            return;
                        }
                        VfsShellOp::WriteFile => {
                            if let Some(e) = self.desktop_vfs_entries.iter_mut().find(|e| e.name_str() == rest) {
                                e.size_bytes = req.data_bytes().len() as u32;
                            } else {
                                self.desktop_vfs_entries.push(VfsEntrySnapshot::from_name(
                                    VfsEntryKind::File,
                                    0,
                                    req.data_bytes().len() as u32,
                                    rest,
                                ));
                                Self::sort_vfs_snapshots(&mut self.desktop_vfs_entries);
                            }
                            dirty.mark_full();
                            return;
                        }
                        VfsShellOp::Remove => {
                            self.desktop_vfs_entries.retain(|e| e.name_str() != rest);
                            if let Some(sel) = self.selected_desktop_vfs_idx {
                                if sel >= self.desktop_vfs_entries.len() {
                                    self.selected_desktop_vfs_idx = None;
                                }
                            }
                            dirty.mark_full();
                            return;
                        }
                        _ => {}
                    }
                }
            }
        }
        match req.op {
            VfsShellOp::ChangeDirTerm => {
                self.terminals[self.active_term_slot].set_cwd(req.path_str());
            }
            VfsShellOp::ListDirTerm | VfsShellOp::ListDesktopDir => {}
            VfsShellOp::ListDir => {
                let p = req.path_str();
                self.set_vfs_cwd_internal(p);
                let mut list: Vec<VfsEntrySnapshot> = Vec::new();
                match p {
                    "/" => {
                        for name in ["apps", "home", "sys", "tmp"] {
                            list.push(VfsEntrySnapshot::from_name(VfsEntryKind::Dir, 1, 0, name));
                        }
                    }
                    "/apps" => {
                        for name in ["files.lba", "security.lba", "settings.lba", "terminal.lba"] {
                            list.push(VfsEntrySnapshot::from_name(VfsEntryKind::File, 2, 128, name));
                        }
                    }
                    "/home" => {
                        for name in ["README.txt", "notes.txt"] {
                            list.push(VfsEntrySnapshot::from_name(VfsEntryKind::File, 0, 64, name));
                        }
                    }
                    "/sys" => {
                        list.push(VfsEntrySnapshot::from_name(VfsEntryKind::File, 1, 56, "os-release"));
                    }
                    _ => {}
                }
                self.files_slots[self.active_files_slot].entries = list;
                self.files_slots[self.active_files_slot].selected_idx = None;
                self.refresh_files_motion_targets(self.vfx.animations);
            }
            VfsShellOp::ReadFile | VfsShellOp::ReadFileTerm | VfsShellOp::OpenFileViewer => {
                let p = req.path_str();
                let sample = if p.ends_with(".lba") {
                    "type=lba-native-app\npersonality=lb-kernel"
                } else if p.ends_with("os-release") {
                    "NAME=Liberate\nVERSION=v0.1.27\nKERNEL=LB Kernel\nKERNEL_VERSION=v0.1.27\nFS=LBFSv3"
                } else {
                    "Liberate LBFSv1 file preview."
                };
                let b = sample.as_bytes();
                if req.op == VfsShellOp::ReadFileTerm {
                    for tline in sample.lines() {
                        let mut line = TermLine::with_tone(TermLineTone::Normal);
                        let _ = core::fmt::Write::write_str(&mut line, tline);
                        self.terminals[self.active_term_slot].push_line(line);
                    }
                } else if req.op == VfsShellOp::OpenFileViewer {
                    let mut tmp_dirty = DirtyRegionSet::new(self.surface.width, self.surface.height);
                    self.open_text_viewer_with_content(p, b, self.fs_generation, &mut tmp_dirty);
                } else {
                    let f = &mut self.files_slots[self.active_files_slot];
                    f.preview.clear();
                    f.preview.extend_from_slice(b);
                }
            }
            VfsShellOp::MakeDir => {
                let p = req.path_str();
                let leaf = p.rsplit('/').next().unwrap_or("dir");
                if !leaf.is_empty() {
                    self.files_slots[self.active_files_slot]
                        .entries
                        .push(VfsEntrySnapshot::from_name(VfsEntryKind::Dir, 0, 0, leaf));
                }
            }
            VfsShellOp::WriteFile => {
                let p = req.path_str();
                let leaf = p.rsplit('/').next().unwrap_or("note.txt");
                let data = req.data_bytes();
                if !leaf.is_empty() {
                    self.files_slots[self.active_files_slot]
                        .entries
                        .push(VfsEntrySnapshot::from_name(VfsEntryKind::File, 0, data.len() as u32, leaf));
                }
                let cap = self.quota_budget().file_preview_max_bytes;
                let n = data.len().min(cap);
                let f = &mut self.files_slots[self.active_files_slot];
                f.preview.clear();
                f.preview.extend_from_slice(&data[..n]);
            }
            VfsShellOp::Remove => {
                let f = &mut self.files_slots[self.active_files_slot];
                if let Some(sel) = f.selected_idx {
                    if sel < f.entries.len() {
                        f.entries.remove(sel);
                        f.selected_idx = if !f.entries.is_empty() { Some(0) } else { None };
                    }
                }
            }
            VfsShellOp::PkgListTerm | VfsShellOp::PkgAvailTerm | VfsShellOp::PkgInstallTerm | VfsShellOp::PkgFetchTerm | VfsShellOp::PkgRemoveTerm | VfsShellOp::VfsStatTerm | VfsShellOp::VfsCrashTerm | VfsShellOp::NetStatTerm | VfsShellOp::NetPingTerm | VfsShellOp::NetDnsTerm | VfsShellOp::NetCrashTerm | VfsShellOp::NetDhcpTerm | VfsShellOp::NetHttpGetTerm | VfsShellOp::NetCapsTerm | VfsShellOp::NetGrantTerm | VfsShellOp::NetRevokeTerm | VfsShellOp::GpuStatTerm | VfsShellOp::GpuCrashTerm | VfsShellOp::VfsCapsTerm | VfsShellOp::VfsGrantTerm | VfsShellOp::VfsRevokeTerm | VfsShellOp::OpenAppTerm | VfsShellOp::ImeTerm | VfsShellOp::KmsStatTerm | VfsShellOp::KmsCrashTerm | VfsShellOp::KmsCmdTerm | VfsShellOp::IdentityCmdTerm | VfsShellOp::CloudSyncCmdTerm | VfsShellOp::RemovableCmdTerm | VfsShellOp::LegacyLinkCmdTerm | VfsShellOp::None => {}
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

    fn build_files_entry_views_for(&self, f_slot: usize) -> Vec<ExplorerEntryView<'_>> {
        let f = &self.files_slots[f_slot.min(self.files_slots.len() - 1)];
        let cwd = f.cwd_str();
        let mut out = Vec::with_capacity(f.entries.len());
        for e in &f.entries {
            out.push(ExplorerEntryView {
                name: e.name_str(),
                kind: Self::classify_vfs_entry(cwd, e),
                size_bytes: e.size_bytes,
            });
        }
        out
    }

    fn build_files_entry_views(&self) -> Vec<ExplorerEntryView<'_>> {
        self.build_files_entry_views_for(self.active_files_idx())
    }

    fn open_files_window_rect(&self) -> Option<Rect> {
        let active_s = self.active_files_idx();
        self.windows
            .iter()
            .find(|w| w.open && !w.minimized && w.app == SystemAppId::Files && w.instance_slot == active_s)
            .or_else(|| self.windows.iter().find(|w| w.open && !w.minimized && w.app == SystemAppId::Files))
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
        let f_idx = self.active_files_idx();
        let finst = &self.files_slots[f_idx];
        let cwd_s = finst.cwd_str();
        let views: Vec<ExplorerEntryView<'_>> = finst
            .entries
            .iter()
            .map(|e| ExplorerEntryView {
                name: e.name_str(),
                kind: Self::classify_vfs_entry(cwd_s, e),
                size_bytes: e.size_bytes,
            })
            .collect();
        let model = ExplorerModel {
            locale,
            cwd: cwd_s,
            entries: &views,
            selected_idx: finst.selected_idx,
            preview_text: "",
            view_mode: finst.view_mode,
            scroll_offset: finst.scroll_row,
        };
        let _ = sync_explorer_motion(win_r, &model, &mut self.files_motions[f_idx], cx, cy, false, vfx);
    }

    fn sync_files_pointer_hover(&mut self, pressed: bool, dirty: &mut DirtyRegionSet) {
        let Some(win_r) = self.open_files_window_rect() else {
            for m in &mut self.files_motions {
                m.clear_pointer();
            }
            return;
        };
        let is_top_files = self
            .focused_window()
            .map(|w| w.app == SystemAppId::Files)
            .unwrap_or(false);
        if !is_top_files || self.all_apps_open || (self.dragging_win.is_some() || self.resizing_win.is_some()) {
            for m in &mut self.files_motions {
                m.clear_pointer();
            }
            return;
        }

        let cx = self.cursor_x;
        let cy = self.cursor_y;
        let vfx = self.vfx;
        let locale = self.lang_profile.written;
        let f_idx = self.active_files_idx();
        let finst = &self.files_slots[f_idx];
        let cwd_s = finst.cwd_str();
        let views: Vec<ExplorerEntryView<'_>> = finst
            .entries
            .iter()
            .map(|e| ExplorerEntryView {
                name: e.name_str(),
                kind: Self::classify_vfs_entry(cwd_s, e),
                size_bytes: e.size_bytes,
            })
            .collect();
        let model = ExplorerModel {
            locale,
            cwd: cwd_s,
            entries: &views,
            selected_idx: finst.selected_idx,
            preview_text: "",
            view_mode: finst.view_mode,
            scroll_offset: finst.scroll_row,
        };
        for (mi, m) in self.files_motions.iter_mut().enumerate() {
            if mi != f_idx {
                m.clear_pointer();
            }
        }
        if sync_explorer_motion(win_r, &model, &mut self.files_motions[f_idx], cx, cy, pressed, vfx) {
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
            let views = self.build_files_entry_views();
            let finst = &self.files_slots[self.active_files_slot];
            let model = ExplorerModel {
                locale: self.lang_profile.written,
                cwd: finst.cwd_str(),
                entries: &views,
                selected_idx: finst.selected_idx,
                preview_text: finst.preview_str(),
                view_mode: finst.view_mode,
                scroll_offset: finst.scroll_row,
            };
            hit_test_explorer(win_rect, &model, &self.files_motions[self.active_files_idx()], x, y)
        };

        let Some(act) = action else {
            return false;
        };

        match act {
            ExplorerAction::NavigatePlace(pidx) => {
                let target = place_path_for(pidx);
                if target != self.files_slots[self.active_files_slot].cwd_str() {
                    let old_idx = {
                        let views = self.build_files_entry_views();
                        let finst = &self.files_slots[self.active_files_slot];
                        let m = ExplorerModel {
                            locale: self.lang_profile.written,
                            cwd: finst.cwd_str(),
                            entries: &views,
                            selected_idx: finst.selected_idx,
                            preview_text: "",
                            view_mode: finst.view_mode,
                            scroll_offset: finst.scroll_row,
                        };
                        build_explorer_layout(win_rect, &m, self.files_motions[self.active_files_idx()].drawer_height_px())
                            .active_place_idx
                    };
                    let dir_y = if (pidx as usize) >= old_idx { 1 } else { -1 };
                    self.files_motions[self.active_files_slot].trigger_pane_transition(dir_y, self.vfx);
                    self.submit_vfs_request(
                        VfsShellRequest::new(VfsShellOp::ListDir, target, &[]),
                        dirty,
                    );
                }
            }
            ExplorerAction::NavigateBreadcrumb(end_b) => {
                let target_s = alloc::string::String::from(resolve_breadcrumb_slice(
                    self.files_slots[self.active_files_slot].cwd_str(),
                    end_b,
                ));
                if target_s.as_str() != self.files_slots[self.active_files_slot].cwd_str() {
                    self.files_motions[self.active_files_slot].trigger_pane_transition(-1, self.vfx);
                    self.submit_vfs_request(
                        VfsShellRequest::new(VfsShellOp::ListDir, &target_s, &[]),
                        dirty,
                    );
                }
            }
            ExplorerAction::NavigateUp => {
                if self.files_slots[self.active_files_slot].cwd_str() != "/" {
                    let mut up = alloc::vec![0u8; MAX_TERM_VFS_PATH];
                    let n = services_vfs_server::normalize_path(self.files_slots[self.active_files_slot].cwd_str(), "..", &mut up)
                        .unwrap_or(1);
                    let pstr = core::str::from_utf8(&up[..n]).unwrap_or("/");
                    self.files_motions[self.active_files_slot].trigger_pane_transition(-1, self.vfx);
                    self.submit_vfs_request(
                        VfsShellRequest::new(VfsShellOp::ListDir, pstr, &[]),
                        dirty,
                    );
                }
            }
            ExplorerAction::SetViewMode(mode) => {
                if self.files_slots[self.active_files_slot].view_mode != mode {
                    self.files_slots[self.active_files_slot].view_mode = mode;
                    self.files_motions[self.active_files_slot].trigger_pane_transition(1, self.vfx);
                    self.refresh_files_motion_targets(self.vfx.animations);
                    dirty.mark_dirty(Self::window_visual_bounds(win_rect));
                }
            }
            ExplorerAction::ClearSelection => {
                if self.files_slots[self.active_files_slot].selected_idx.is_some() {
                    self.files_slots[self.active_files_slot].selected_idx = None;
                    self.refresh_files_motion_targets(self.vfx.animations);
                    dirty.mark_dirty(Self::window_visual_bounds(win_rect));
                }
            }
            ExplorerAction::CreateFolder => {
                let pstr = self.next_unique_vfs_child("NewFolder", "");
                self.submit_vfs_request(
                    VfsShellRequest::new(VfsShellOp::MakeDir, &pstr, &[]),
                    dirty,
                );
                self.refresh_files_motion_targets(self.vfx.animations);
            }
            ExplorerAction::CreateDocument => {
                let pstr = self.next_unique_vfs_child("Document", ".txt");
                self.submit_vfs_request(
                    VfsShellRequest::new(
                        VfsShellOp::WriteFile,
                        &pstr,
                        b"Liberate Document\nCreated in Amethyst Glass Files.",
                    ),
                    dirty,
                );
                self.refresh_files_motion_targets(self.vfx.animations);
            }
            ExplorerAction::EjectCurrentVolume => {
                use services_vfs_server::removable::{RemovableSlot, RemovableVolumeManager};
                let finst = &self.files_slots[self.active_files_slot];
                let cwd_s = finst.cwd_str();
                let target_slot = if let Some((Some(sl), _)) = RemovableVolumeManager::split_volumes_path(cwd_s) {
                    Some(sl)
                } else if cwd_s == "/Volumes" {
                    finst
                        .selected_idx
                        .and_then(|i| finst.entries.get(i))
                        .and_then(|e| RemovableSlot::from_mount_name(e.name_str()))
                } else {
                    None
                };
                if let Some(sl) = target_slot {
                    self.request_removable_eject(sl, dirty);
                }
            }
            ExplorerAction::DeleteSelected => {
                if let Some(sel) = self.files_slots[self.active_files_slot].selected_idx {
                    if sel < self.files_slots[self.active_files_slot].entries.len() {
                        let pstr = {
                            let finst = &self.files_slots[self.active_files_slot];
                            Self::join_vfs_path(finst.cwd_str(), finst.entries[sel].name_str())
                        };
                        self.files_slots[self.active_files_slot].selected_idx = None;
                        self.submit_vfs_request(
                            VfsShellRequest::new(VfsShellOp::Remove, &pstr, &[]),
                            dirty,
                        );
                        self.refresh_files_motion_targets(self.vfx.animations);
                    }
                }
            }
            ExplorerAction::ClickEntry(idx) => {
                if idx < self.files_slots[self.active_files_slot].entries.len() {
                    let entry = self.files_slots[self.active_files_slot].entries[idx].clone();
                    let already_sel = self.files_slots[self.active_files_slot].selected_idx == Some(idx);
                    self.files_slots[self.active_files_slot].selected_idx = Some(idx);
                    let pstr = Self::join_vfs_path(self.files_slots[self.active_files_slot].cwd_str(), entry.name_str());
                    if entry.kind == VfsEntryKind::Dir {
                        if already_sel {
                            self.files_motions[self.active_files_slot].trigger_pane_transition(1, self.vfx);
                            self.submit_vfs_request(
                                VfsShellRequest::new(VfsShellOp::ListDir, &pstr, &[]),
                                dirty,
                            );
                        } else {
                            self.refresh_files_motion_targets(self.vfx.animations);
                        }
                    } else {
                        let op = if already_sel {
                            VfsShellOp::OpenFileViewer
                        } else {
                            VfsShellOp::ReadFile
                        };
                        self.submit_vfs_request(VfsShellRequest::new(op, &pstr, &[]), dirty);
                        self.refresh_files_motion_targets(self.vfx.animations);
                    }
                    dirty.mark_dirty(Self::window_visual_bounds(win_rect));
                }
            }
        }
        true
    }

    fn next_unique_vfs_child(&self, stem: &str, ext: &str) -> alloc::string::String {
        let finst = &self.files_slots[self.active_files_slot];
        for idx in 0..1000usize {
            let cname = if idx == 0 {
                alloc::format!("{}{}", stem, ext)
            } else {
                alloc::format!("{}{}{}", stem, idx, ext)
            };
            let exists = finst.entries.iter().any(|e| e.name_str() == cname.as_str());
            if !exists {
                return Self::join_vfs_path(finst.cwd_str(), &cname);
            }
        }
        Self::join_vfs_path(finst.cwd_str(), "item")
    }

    fn join_vfs_path(cwd: &str, name: &str) -> alloc::string::String {
        let mut raw = alloc::string::String::with_capacity(cwd.len() + name.len() + 2);
        raw.push_str(cwd);
        if !raw.ends_with('/') {
            raw.push('/');
        }
        raw.push_str(name);
        let mut out = alloc::vec![0u8; MAX_TERM_VFS_PATH];
        let n = services_vfs_server::normalize_path("/", &raw, &mut out).unwrap_or(1);
        alloc::string::String::from(core::str::from_utf8(&out[..n]).unwrap_or("/"))
    }

    pub const fn hardware_perf_tier(&self) -> HardwarePerfTier {
        self.perf_tier
    }

    #[inline]
    pub const fn usable_ram_mib(&self) -> u32 {
        self.telemetry.usable_ram_mib
    }

    #[inline]
    pub const fn quota_budget(&self) -> abi::DynamicQuotaBudget {
        abi::DynamicQuotaBudget::for_ram_mib(self.telemetry.usable_ram_mib)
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
            || !self.system_menu_spring.is_settled()
            || !self.global_ctx_menu_spring.is_settled()
            || !self.app_title_menu_spring.is_settled()
            || !self.control_center_spring.is_settled()
            || !self.notif_center_spring.is_settled()
            || !self.search_popup_spring.is_settled()
            || !self.workspace_switcher_spring.is_settled()
            || self.a11y.has_active_flash()
            || !self.ime_menu_spring.is_settled()
            || !self.top_menu_spring.is_settled()
            || self.sandbox_toast_ms > 0
            || self.settings_pane_elapsed_ms < 180
            || self
                .windows
                .iter()
                .any(|w| w.open && !w.minimized && w.is_animating())
            || self.ghosts.iter().any(|g| g.active)
            || self.files_motions.iter().any(|m| m.has_active_animations())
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
            || (self.dragging_win.is_some() || self.resizing_win.is_some())
        {
            return t;
        }
        let (_, _, uw, uh) = self.surface.usable_rect();
        if uw < 480 || uh < 320 {
            return t;
        }
        t.set(JellyBtnId::StartButton, self.start_button_rect());
        let (_, tb_len) = self.taskbar_items();
        for idx in 0..tb_len {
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
                for entry in self.app_registry.entries() {
                    if let Some(app) = entry.system_app {
                        if let Some(id) = JellyBtnId::start_app_item(app.index()) {
                            let r = self.all_apps_builtin_item_rect(app);
                            if !r.is_empty() {
                                t.set(id, r);
                            }
                        }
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
                        let sc = self.settings_scroll_y.min(self.settings_max_scroll_for(vr));
                        let pane_clip = Self::settings_pane_clip_rect_for(vr);
                        let map_btn = |rc: Rect| -> Option<Rect> {
                            let sy = (rc.y as i32) - (sc as i32);
                            if sy < 0 {
                                return None;
                            }
                            let shifted = Rect::new(rc.x, sy as u32, rc.w, rc.h);
                            let vis = shifted.intersect(pane_clip);
                            if vis.h >= 12 { Some(shifted) } else { None }
                        };
                        if let Some(r_btn) = map_btn(Self::settings_language_button_rect_for(vr)) {
                            t.set(JellyBtnId::SettingsLang, r_btn);
                        }
                        if let Some(r_btn) = map_btn(Self::settings_dialect_button_rect_for(vr)) {
                            t.set(JellyBtnId::SettingsDialect, r_btn);
                        }
                        if let Some(r_btn) = map_btn(Self::settings_ime_button_rect_for(vr)) {
                            t.set(JellyBtnId::SettingsIme, r_btn);
                        }
                        for i in 0..4 {
                            if let Some(vid) = JellyBtnId::settings_vfx_toggle(i) {
                                if let Some(r_btn) = map_btn(Self::settings_vfx_toggle_rect_for(vr, i)) {
                                    t.set(vid, r_btn);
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
                for idx in 0..self.desktop_apps.len() {
                    if let Some(id) = JellyBtnId::desktop_icon(idx) {
                        t.set(id, self.desktop_icon_rect(idx));
                    }
                }
            }
        }
        t
    }

    #[inline]
    fn desktop_icon_jelly_params(&self, idx: usize) -> JellyParams {
        if !self.vfx.hover_jelly {
            return JellyParams::IDENTITY;
        }
        if let Some(id) = JellyBtnId::desktop_icon(idx) {
            self.jelly.params(id)
        } else {
            self.jelly.dyn_params(DynJellyKey::DesktopIcon(idx))
        }
    }

    fn collect_dyn_jelly_targets(&self) -> Vec<(DynJellyKey, Rect)> {
        let mut items = Vec::new();
        if self.policy == ShellLayoutPolicy::Headless
            || self.trusted_overlay.kind != TrustedOverlayKind::None
            || (self.dragging_win.is_some() || self.resizing_win.is_some())
        {
            return items;
        }
        let (_, _, uw, uh) = self.surface.usable_rect();
        if uw < 480 || uh < 320 {
            return items;
        }
        if self.is_top_menubar_visible() {
            items.push((DynJellyKey::MenuBarLogo, self.menubar_liberate_logo_rect()));
        }
        if self.all_apps_open && !self.widgets_tab_active {
            for card in self.compute_start_menu_cards_default() {
                for (kind, r) in card.items {
                    if r.is_empty() {
                        continue;
                    }
                    match kind {
                        StartMenuItemKind::RegistryExternal(ridx) => {
                            items.push((DynJellyKey::StartRegistryApp(ridx), r));
                        }
                        StartMenuItemKind::ManualExternal(eslot) => {
                            items.push((DynJellyKey::StartManualApp(eslot), r));
                        }
                        StartMenuItemKind::System(_) => {}
                    }
                }
            }
        } else if !self.all_apps_open {
            let cursor_in_win = self.windows.iter().any(|w| {
                w.open
                    && !w.minimized
                    && (w.maximized
                        || w.current_display_rect()
                            .contains_point(self.cursor_x, self.cursor_y))
            });
            if !cursor_in_win {
                for idx in 4..self.desktop_apps.len() {
                    items.push((DynJellyKey::DesktopIcon(idx), self.desktop_icon_rect(idx)));
                }
                for vidx in 0..self.desktop_vfs_entries.len() {
                    let vr = self.desktop_vfs_icon_rect(vidx);
                    if !vr.is_empty() {
                        items.push((DynJellyKey::DesktopVfsEntry(vidx), vr));
                    }
                }
            }
        }
        items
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
        let dyn_targets = self.collect_dyn_jelly_targets();
        self.jelly.sync_dyn_pointer(
            &dyn_targets,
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
            self.clear_focused_sandbox_preedit(dirty);
            self.ime_engine.set_mode(ime);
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
            if locale == LocaleId::ZhCn {
                self.ime_engine.set_zh_script(services_i18n::ZhScript::Simp);
            } else if locale == LocaleId::ZhHk {
                self.ime_engine.set_zh_script(services_i18n::ZhScript::Trad);
            }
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

    pub fn enabled_input_methods(&self) -> ([InputMethodId; 11], usize) {
        let mut out = [InputMethodId::Quick; 11];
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
        self.clear_focused_sandbox_preedit(dirty);
        self.ime_engine.set_mode(next);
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
        let target_tab = settings_hub::SettingsTab::from_legacy(cat);
        if self.settings_category != cat || self.settings_hub.active_tab != target_tab {
            let old_idx = self.settings_category.index() as i32;
            let new_idx = cat.index() as i32;
            self.settings_pane_dir = if new_idx >= old_idx { 1 } else { -1 };
            self.settings_category = cat;
            self.settings_hub.active_tab = target_tab;
            self.settings_hub.search_focused = false;
            self.settings_scroll_y = 0;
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

    #[inline]
    pub fn removable_volumes(&self) -> &[ShellRemovableSlotView; 4] {
        &self.removable_views
    }

    pub fn set_removable_volumes_snapshot(
        &mut self,
        views: [ShellRemovableSlotView; 4],
        dirty: &mut DirtyRegionSet,
    ) {
        if self.removable_views != views {
            self.removable_views = views;
            dirty.mark_full();
        }
    }

    pub fn sync_removable_from_manager(
        &mut self,
        mgr: &services_vfs_server::removable::RemovableVolumeManager,
        dirty: &mut DirtyRegionSet,
    ) {
        use services_vfs_server::removable::RemovableSlot;
        let next = [
            mgr.volume_info(RemovableSlot::FloppyA)
                .as_ref()
                .map(ShellRemovableSlotView::from_mounted)
                .unwrap_or_else(|| ShellRemovableSlotView::empty(RemovableSlot::FloppyA)),
            mgr.volume_info(RemovableSlot::FloppyB)
                .as_ref()
                .map(ShellRemovableSlotView::from_mounted)
                .unwrap_or_else(|| ShellRemovableSlotView::empty(RemovableSlot::FloppyB)),
            mgr.volume_info(RemovableSlot::SdCard0)
                .as_ref()
                .map(ShellRemovableSlotView::from_mounted)
                .unwrap_or_else(|| ShellRemovableSlotView::empty(RemovableSlot::SdCard0)),
            mgr.volume_info(RemovableSlot::Optical0)
                .as_ref()
                .map(ShellRemovableSlotView::from_mounted)
                .unwrap_or_else(|| ShellRemovableSlotView::empty(RemovableSlot::Optical0)),
        ];
        self.set_removable_volumes_snapshot(next, dirty);
    }

    pub fn request_removable_eject(
        &mut self,
        slot: services_vfs_server::removable::RemovableSlot,
        dirty: &mut DirtyRegionSet,
    ) {
        self.pending_removable_eject = Some(slot);
        dirty.mark_full();
    }

    pub fn take_pending_removable_eject(
        &mut self,
    ) -> Option<services_vfs_server::removable::RemovableSlot> {
        self.pending_removable_eject.take()
    }

    pub fn take_pending_legacy_link_action(&mut self) -> Option<ShellLegacyLinkAction> {
        self.pending_legacy_link_action.take()
    }

    pub fn sync_ppp_status(
        &mut self,
        ready: bool,
        connected: bool,
        line1: alloc::string::String,
        line2: alloc::string::String,
        dirty: &mut DirtyRegionSet,
    ) {
        self.settings_hub
            .set_ppp_telemetry(ready, connected, line1, line2);
        dirty.mark_full();
    }

    pub fn sync_irda_status(
        &mut self,
        enabled: bool,
        peer_found: bool,
        line1: alloc::string::String,
        line2: alloc::string::String,
        dirty: &mut DirtyRegionSet,
    ) {
        self.settings_hub
            .set_irda_telemetry(enabled, peer_found, line1, line2);
        dirty.mark_full();
    }

    fn settings_storage_removable_base_y(&self, r: Rect) -> u32 {
        let loc = self.locale();
        let (_, cw) = Self::settings_content_bounds_for(r);
        let (lbl_os, lbl_arch, lbl_fw, lbl_iommu) = Self::settings_sysinfo_labels(loc);
        let arch_desc = Self::settings_arch_description(loc, self.telemetry.arch_name);
        let info_rows: [(&str, &str); 5] = [
            (lbl_os, "Liberate v0.1.27"),
            ("Kernel", "LB Kernel v0.1.27"),
            (lbl_arch, arch_desc),
            (lbl_fw, self.telemetry.firmware_name),
            (lbl_iommu, self.telemetry.iommu_mode_name),
        ];
        let mut cur_y = r.y + 88;
        for &(k, v) in &info_rows {
            let two_line = measure_text_width(k, 1) + measure_text_width(v, 1) + 40 > cw;
            let card_h: u32 = if two_line { 48 } else { 30 };
            cur_y = cur_y.saturating_add(card_h + 8);
        }
        cur_y + 24
    }

    pub fn settings_storage_eject_rect_for(&self, r: Rect, slot_idx: usize) -> Rect {
        if slot_idx >= 4 {
            return Rect::EMPTY;
        }
        let (cx, cw) = Self::settings_content_bounds_for(r);
        let base_y = self.settings_storage_removable_base_y(r);
        let card_y = base_y + (slot_idx as u32) * 38;
        Rect::new(cx + cw.saturating_sub(68), card_y + 5, 58, 24)
    }

    #[inline]
    pub const fn settings_tab(&self) -> settings_hub::SettingsTab {
        self.settings_hub.active_tab
    }

    #[inline]
    pub fn settings_hub(&self) -> &settings_hub::SettingsHubState {
        &self.settings_hub
    }

    #[inline]
    pub fn settings_hub_mut(&mut self) -> &mut settings_hub::SettingsHubState {
        &mut self.settings_hub
    }

    pub fn set_settings_tab(&mut self, tab: settings_hub::SettingsTab, dirty: &mut DirtyRegionSet) {
        if tab == settings_hub::SettingsTab::DeveloperMode && !self.is_developer_mode_enabled() {
            return;
        }
        if tab != settings_hub::SettingsTab::AccountsIdentity {
            self.security_ui.clear_settings_focus();
        }
        if let Some(legacy_cat) = tab.to_legacy() {
            self.set_settings_category(legacy_cat, dirty);
            return;
        }
        if self.settings_hub.active_tab != tab {
            let old_idx = self.settings_hub.active_tab as u8 as i32;
            let new_idx = tab as u8 as i32;
            self.settings_pane_dir = if new_idx >= old_idx { 1 } else { -1 };
            self.settings_hub.active_tab = tab;
            self.settings_hub.search_focused = false;
            self.settings_scroll_y = 0;
            self.settings_pane_elapsed_ms = if self.vfx.animations { 0 } else { 180 };
        }
        self.set_settings_dropdown(SettingsDropdown::None, dirty);
        dirty.mark_full();
    }

    fn apply_settings_mutation(
        &mut self,
        mutation: settings_hub::SettingsMutation,
        dirty: &mut DirtyRegionSet,
    ) {
        use settings_hub::SettingsMutation;
        match mutation {
            SettingsMutation::None => {
                self.sync_menubar_autohide(dirty);
                dirty.mark_full();
            }
            SettingsMutation::SelectTab(tab) => {
                self.set_settings_tab(tab, dirty);
            }
            SettingsMutation::SetThemeMode(mode) => {
                self.personalization_theme.mode = mode;
                dirty.mark_full();
            }
            SettingsMutation::SetAccent(accent) => {
                self.personalization_theme.accent = accent;
                dirty.mark_full();
            }
            SettingsMutation::SetDesktopWallpaper(path) => {
                self.personalization_theme.set_desktop_wallpaper(path);
                dirty.mark_full();
            }
            SettingsMutation::SetLockWallpaper(path) => {
                self.personalization_theme.set_lock_wallpaper(path);
                dirty.mark_full();
            }
            SettingsMutation::SetWallpaperFit(fit) => {
                self.personalization_theme.wallpaper_fit = fit;
                dirty.mark_full();
            }
            SettingsMutation::ToggleVfx(vfx_idx) => {
                let mut next_vfx = self.vfx;
                match vfx_idx {
                    0 => next_vfx.animations = !next_vfx.animations,
                    1 => next_vfx.translucency = !next_vfx.translucency,
                    2 => next_vfx.hover_jelly = !next_vfx.hover_jelly,
                    _ => next_vfx.ambient_shadows = !next_vfx.ambient_shadows,
                }
                self.set_visual_effects(next_vfx, dirty);
                self.sync_jelly_hover(dirty);
            }
            SettingsMutation::SetTaskbarSearchVisible(vis) => {
                self.set_taskbar_search_visible(vis, dirty);
            }
            SettingsMutation::ToggleClock24h => {
                self.set_clock_use_24h(!self.clock_use_24h(), dirty);
            }
            SettingsMutation::ToggleClockSeconds => {
                self.set_clock_show_seconds(!self.clock_show_seconds(), dirty);
            }
            SettingsMutation::PatchA11y(patch) => {
                let mut next_a11y = self.a11y.clone();
                settings_hub::SettingsHubState::apply_a11y_patch(&mut next_a11y, patch);
                if next_a11y.voiceover_enabled && next_a11y.voiceover_caption.is_empty() {
                    next_a11y.set_voiceover_caption("VoiceOver ON");
                }
                self.set_accessibility(next_a11y, dirty);
            }
            SettingsMutation::SetZoomPermille(zp) => {
                let mut next_a11y = self.a11y.clone();
                next_a11y.set_zoom_permille(zp);
                self.set_accessibility(next_a11y, dirty);
            }
            SettingsMutation::SetUiScalePermille(sp) => {
                self.set_ui_scale_permille(sp, dirty);
            }
            SettingsMutation::SetDisplayBrightnessPercent(pct) => {
                self.settings_hub.set_display_brightness_pct(pct);
                self.dragging_brightness_slider = true;
                dirty.mark_full();
            }
            SettingsMutation::SetDisplayColorProfile(_) => {
                dirty.mark_full();
            }
            SettingsMutation::SetDndEnabled(on) => {
                self.dnd_enabled = on;
                dirty.mark_full();
            }
            SettingsMutation::SetSlideCurtainEnabled(on) => {
                self.lock_power.slide_curtain_enabled = on;
                dirty.mark_full();
            }
            SettingsMutation::TriggerLockScreen => {
                self.lock_screen_requested = true;
                self.activate_session_login_overlay(None, dirty);
            }
            SettingsMutation::TogglePppModemReady => {
                if !self.settings_hub.ppp_dialup_ready && self.settings_hub.ppp_connected {
                    self.pending_legacy_link_action = Some(ShellLegacyLinkAction::HangupPpp);
                }
                dirty.mark_full();
            }
            SettingsMutation::TriggerPppDialOrHangup => {
                if self.settings_hub.ppp_connected {
                    self.pending_legacy_link_action = Some(ShellLegacyLinkAction::HangupPpp);
                } else {
                    self.settings_hub.ppp_dialup_ready = true;
                    self.pending_legacy_link_action = Some(ShellLegacyLinkAction::DialPpp);
                }
                dirty.mark_full();
            }
            SettingsMutation::TriggerIrdaScan => {
                self.settings_hub.irda_obex_enabled = true;
                self.pending_legacy_link_action = Some(ShellLegacyLinkAction::ScanIrda);
                dirty.mark_full();
            }
            SettingsMutation::SetAudioVolumePercent(pct) => {
                self.settings_hub.set_sound_volume_pct(pct);
                self.dragging_volume_slider = true;
                dirty.mark_full();
            }
            SettingsMutation::PlayAudioTestTone => {
                if !self.settings_hub.sound_muted && self.settings_hub.audio_output_count > 0 {
                    self.pending_audio_test_tone = true;
                }
                dirty.mark_full();
            }
            SettingsMutation::TriggerGamepadRumble => {
                if self.settings_hub.gamepad_rumble && self.settings_hub.gamepad_count > 0 {
                    self.pending_gamepad_rumble_ms = 160;
                }
                dirty.mark_full();
            }
            SettingsMutation::BluetoothSetPower(on) => {
                self.pending_bt_actions.push(ShellBluetoothAction::SetPower(on));
                dirty.mark_full();
            }
            SettingsMutation::BluetoothSetDiscoverable(disc) => {
                self.pending_bt_actions.push(ShellBluetoothAction::SetDiscoverable(disc));
                dirty.mark_full();
            }
            SettingsMutation::BluetoothStartInquiry => {
                self.pending_bt_actions.push(ShellBluetoothAction::StartInquiry);
                dirty.mark_full();
            }
            SettingsMutation::BluetoothToggleDevice(slot) => {
                self.pending_bt_actions.push(ShellBluetoothAction::ToggleDevice(slot));
                dirty.mark_full();
            }
            SettingsMutation::BluetoothAttachVirtualHci => {
                self.pending_bt_actions.push(ShellBluetoothAction::AttachVirtualHci);
                dirty.mark_full();
            }
            SettingsMutation::BluetoothDetachVirtualHci => {
                self.pending_bt_actions.push(ShellBluetoothAction::DetachVirtualHci);
                dirty.mark_full();
            }
            SettingsMutation::NetworkSetEnabled(on) => {
                self.pending_net_ui_actions.push(ShellNetworkAction::SetEnabled(on));
                dirty.mark_full();
            }
            SettingsMutation::NetworkSetAutoJoin(on) => {
                self.pending_net_ui_actions.push(ShellNetworkAction::SetAutoJoin(on));
                dirty.mark_full();
            }
            SettingsMutation::NetworkDhcpRenew => {
                self.pending_net_ui_actions.push(ShellNetworkAction::DhcpRenew);
                dirty.mark_full();
            }
            SettingsMutation::WifiAttachVirtual80211 => {
                self.pending_net_ui_actions.push(ShellNetworkAction::AttachVirtual80211);
                dirty.mark_full();
            }
            SettingsMutation::WifiDetachVirtual80211 => {
                self.pending_net_ui_actions.push(ShellNetworkAction::DetachVirtual80211);
                dirty.mark_full();
            }
            SettingsMutation::WifiScan80211 => {
                self.pending_net_ui_actions.push(ShellNetworkAction::Scan80211);
                dirty.mark_full();
            }
            SettingsMutation::WifiSelectBss(idx) => {
                self.pending_net_ui_actions.push(ShellNetworkAction::SelectBss(idx));
                dirty.mark_full();
            }
            SettingsMutation::NetworkSetIpv6(on) => {
                self.pending_net_ui_actions.push(ShellNetworkAction::SetIpv6(on));
                dirty.mark_full();
            }
            SettingsMutation::NetworkSetHttpProxy(on) => {
                self.pending_net_ui_actions.push(ShellNetworkAction::SetHttpProxy(on));
                dirty.mark_full();
            }
            SettingsMutation::NetworkSetDnsProfile(idx) => {
                self.pending_net_ui_actions.push(ShellNetworkAction::SetDnsProfile(idx));
                dirty.mark_full();
            }
            SettingsMutation::FirewallSetEnabled(on) => {
                self.pending_net_ui_actions.push(ShellNetworkAction::FirewallSetEnabled(on));
                dirty.mark_full();
            }
            SettingsMutation::FirewallSetStealth(on) => {
                self.pending_net_ui_actions.push(ShellNetworkAction::FirewallSetStealth(on));
                dirty.mark_full();
            }
            SettingsMutation::FirewallSetInboundPolicy(pol) => {
                self.pending_net_ui_actions.push(ShellNetworkAction::FirewallSetInboundPolicy(pol));
                dirty.mark_full();
            }
            SettingsMutation::FirewallTogglePortRule(idx) => {
                self.pending_net_ui_actions.push(ShellNetworkAction::FirewallTogglePortRule(idx));
                dirty.mark_full();
            }
            SettingsMutation::FirewallResetStats => {
                self.pending_net_ui_actions.push(ShellNetworkAction::FirewallResetStats);
                dirty.mark_full();
            }
            SettingsMutation::VpnSetConnected(on) => {
                self.pending_net_ui_actions.push(ShellNetworkAction::VpnSetConnected(on));
                dirty.mark_full();
            }
            SettingsMutation::VpnSetKillSwitch(on) => {
                self.pending_net_ui_actions.push(ShellNetworkAction::VpnSetKillSwitch(on));
                dirty.mark_full();
            }
            SettingsMutation::VpnSetSplitTunnel(on) => {
                self.pending_net_ui_actions.push(ShellNetworkAction::VpnSetSplitTunnel(on));
                dirty.mark_full();
            }
            SettingsMutation::VpnSelectProfile(idx) => {
                self.pending_net_ui_actions.push(ShellNetworkAction::VpnSelectProfile(idx));
                dirty.mark_full();
            }
            SettingsMutation::VpnRekeyOrProbe => {
                self.pending_net_ui_actions.push(ShellNetworkAction::VpnRekeyOrProbe);
                dirty.mark_full();
            }
            SettingsMutation::VpnDropOrReset => {
                self.pending_net_ui_actions.push(ShellNetworkAction::VpnDropOrReset);
                dirty.mark_full();
            }
            SettingsMutation::VpnResetCounters => {
                self.pending_net_ui_actions.push(ShellNetworkAction::VpnResetCounters);
                dirty.mark_full();
            }
            SettingsMutation::PrintSetDuplex(on) => {
                self.pending_net_ui_actions.push(ShellNetworkAction::PrintSetDuplex(on));
                dirty.mark_full();
            }
            SettingsMutation::PrintSetGrayscale(on) => {
                self.pending_net_ui_actions.push(ShellNetworkAction::PrintSetGrayscale(on));
                dirty.mark_full();
            }
            SettingsMutation::PrintSetMdns(on) => {
                self.pending_net_ui_actions.push(ShellNetworkAction::PrintSetMdns(on));
                dirty.mark_full();
            }
            SettingsMutation::PrintSelectQueue(idx) => {
                self.pending_net_ui_actions.push(ShellNetworkAction::PrintSelectQueue(idx));
                dirty.mark_full();
            }
            SettingsMutation::PrintDiscoverNow => {
                self.pending_net_ui_actions.push(ShellNetworkAction::PrintDiscoverNow);
                dirty.mark_full();
            }
            SettingsMutation::PrintTestPage => {
                self.pending_net_ui_actions.push(ShellNetworkAction::PrintTestPage);
                dirty.mark_full();
            }
            SettingsMutation::PrintAttachSim => {
                self.pending_net_ui_actions.push(ShellNetworkAction::PrintAttachSim);
                dirty.mark_full();
            }
            SettingsMutation::PrintDetachSim => {
                self.pending_net_ui_actions.push(ShellNetworkAction::PrintDetachSim);
                dirty.mark_full();
            }
            SettingsMutation::ScannerSetDpi(idx) => {
                self.pending_net_ui_actions.push(ShellNetworkAction::ScannerSetDpi(idx));
                dirty.mark_full();
            }
            SettingsMutation::ScannerTriggerEsclScan => {
                self.pending_net_ui_actions.push(ShellNetworkAction::ScannerTriggerEsclScan);
                dirty.mark_full();
            }
            SettingsMutation::InetSetPushSync(on) => {
                self.pending_net_ui_actions.push(ShellNetworkAction::InetSetPushSync(on));
                dirty.mark_full();
            }
            SettingsMutation::InetSetSyncMail(on) => {
                self.pending_net_ui_actions.push(ShellNetworkAction::InetSetSyncMail(on));
                dirty.mark_full();
            }
            SettingsMutation::InetSetSyncCalendar(on) => {
                self.pending_net_ui_actions.push(ShellNetworkAction::InetSetSyncCalendar(on));
                dirty.mark_full();
            }
            SettingsMutation::InetSetSyncContacts(on) => {
                self.pending_net_ui_actions.push(ShellNetworkAction::InetSetSyncContacts(on));
                dirty.mark_full();
            }
            SettingsMutation::InetToggleAccount(idx) => {
                self.pending_net_ui_actions.push(ShellNetworkAction::InetToggleAccount(idx));
                dirty.mark_full();
            }
            SettingsMutation::InetSyncNow => {
                self.pending_net_ui_actions.push(ShellNetworkAction::InetSyncNow);
                dirty.mark_full();
            }
            SettingsMutation::InetRotateKmsTokens => {
                self.pending_net_ui_actions.push(ShellNetworkAction::InetRotateKmsTokens);
                dirty.mark_full();
            }
            SettingsMutation::InetAttachDavSim => {
                self.pending_net_ui_actions.push(ShellNetworkAction::InetAttachDavSim);
                dirty.mark_full();
            }
            SettingsMutation::InetDetachDavSim => {
                self.pending_net_ui_actions.push(ShellNetworkAction::InetDetachDavSim);
                dirty.mark_full();
            }
        }
    }

    pub fn take_pending_network_ui_action(&mut self) -> Option<ShellNetworkAction> {
        if self.pending_net_ui_actions.is_empty() {
            None
        } else {
            Some(self.pending_net_ui_actions.remove(0))
        }
    }

    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::too_many_arguments)]
    pub fn sync_firewall_state(
        &mut self,
        enabled: bool,
        stealth_mode: bool,
        inbound_policy: u8,
        port_rule_mask: u8,
        active_flows: u16,
        allowed_pkts: u64,
        blocked_pkts: u64,
        stealth_drops: u64,
    ) {
        self.settings_hub.set_firewall_snapshot(
            enabled,
            stealth_mode,
            inbound_policy,
            port_rule_mask,
            active_flows,
            allowed_pkts,
            blocked_pkts,
            stealth_drops,
        );
    }

    pub fn sync_network_interface_state(
        &mut self,
        nic_present: bool,
        link_up: bool,
        wifi_enabled: bool,
        auto_join: bool,
        radio_80211_present: bool,
        is_virtual_80211: bool,
        banner_title: &str,
        banner_sub: &str,
        dhcp_badge: &str,
        active_dns_badge: &str,
        bss_items: &[settings_hub::WifiBssSnapshot],
        dirty: &mut DirtyRegionSet,
    ) {
        self.settings_hub.set_network_interface_snapshot(
            nic_present,
            link_up,
            wifi_enabled,
            auto_join,
            radio_80211_present,
            is_virtual_80211,
            banner_title,
            banner_sub,
            dhcp_badge,
            active_dns_badge,
            bss_items,
        );
        dirty.mark_dirty(self.top_menubar_rect());
        for w in &self.windows {
            if w.open && !w.minimized && w.app == SystemAppId::Settings {
                dirty.mark_dirty(Self::window_visual_bounds(w.current_display_rect()));
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sync_inet_accounts_state(
        &mut self,
        push_sync: bool,
        sync_mail: bool,
        sync_calendar: bool,
        sync_contacts: bool,
        account_mask: u8,
        dav_sim_attached: bool,
        kms_vault_locked: bool,
        kms_key_epoch: u32,
        vfs_files_written: u32,
        banner_title: &str,
        banner_sub: &str,
        sync_badge: &str,
        kms_badge: &str,
        accounts: &[settings_hub::InetAccountSnapshot],
        dirty: &mut DirtyRegionSet,
    ) {
        self.settings_hub.set_inet_accounts_snapshot(
            push_sync,
            sync_mail,
            sync_calendar,
            sync_contacts,
            account_mask,
            dav_sim_attached,
            kms_vault_locked,
            kms_key_epoch,
            vfs_files_written,
            banner_title,
            banner_sub,
            sync_badge,
            kms_badge,
            accounts,
        );
        for w in &self.windows {
            if w.open && !w.minimized && w.app == SystemAppId::Settings {
                dirty.mark_dirty(Self::window_visual_bounds(w.current_display_rect()));
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sync_print_scan_state(
        &mut self,
        has_network_device: bool,
        sim_attached: bool,
        scanner_available: bool,
        default_idx: usize,
        duplex: bool,
        grayscale: bool,
        mdns_discovery: bool,
        scanner_dpi_idx: usize,
        banner_title: &str,
        banner_sub: &str,
        discover_badge: &str,
        job_badge: &str,
        scanner_badge: &str,
        queues: &[settings_hub::PrintQueueSnapshot],
        dirty: &mut DirtyRegionSet,
    ) {
        self.settings_hub.set_print_scan_snapshot(
            has_network_device,
            sim_attached,
            scanner_available,
            default_idx,
            duplex,
            grayscale,
            mdns_discovery,
            scanner_dpi_idx,
            banner_title,
            banner_sub,
            discover_badge,
            job_badge,
            scanner_badge,
            queues,
        );
        for w in &self.windows {
            if w.open && !w.minimized && w.app == SystemAppId::Settings {
                dirty.mark_dirty(Self::window_visual_bounds(w.current_display_rect()));
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sync_vpn_state(
        &mut self,
        connected: bool,
        kill_switch: bool,
        split_tunnel: bool,
        profile_idx: usize,
        banner_title: &str,
        banner_sub: &str,
        action0_badge: &str,
        action1_badge: &str,
        kill_switch_blocked: u64,
        dirty: &mut DirtyRegionSet,
    ) {
        self.settings_hub.set_vpn_snapshot(
            connected,
            kill_switch,
            split_tunnel,
            profile_idx,
            banner_title,
            banner_sub,
            action0_badge,
            action1_badge,
            kill_switch_blocked,
        );
        dirty.mark_dirty(self.top_menubar_rect());
        for w in &self.windows {
            if w.open && !w.minimized && w.app == SystemAppId::Settings {
                dirty.mark_dirty(Self::window_visual_bounds(w.current_display_rect()));
            }
        }
    }

    pub fn take_pending_bluetooth_action(&mut self) -> Option<ShellBluetoothAction> {
        if self.pending_bt_actions.is_empty() {
            None
        } else {
            Some(self.pending_bt_actions.remove(0))
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sync_bluetooth_state(
        &mut self,
        adapter_present: bool,
        is_virtual_hci: bool,
        bt_enabled: bool,
        discoverable: bool,
        scanning: bool,
        adapter_title: &str,
        adapter_sub: &str,
        devices: &[settings_hub::BtPeripheralSnapshot],
        dirty: &mut DirtyRegionSet,
    ) {
        self.settings_hub.set_bluetooth_snapshot(
            adapter_present,
            is_virtual_hci,
            bt_enabled,
            discoverable,
            scanning,
            adapter_title,
            adapter_sub,
            devices,
        );
        dirty.mark_dirty(self.top_menubar_rect());
        for w in &self.windows {
            if w.open && !w.minimized && w.app == SystemAppId::Settings {
                dirty.mark_dirty(Self::window_visual_bounds(w.current_display_rect()));
            }
        }
    }

    pub fn take_gamepad_rumble_request(&mut self) -> Option<u16> {
        if self.pending_gamepad_rumble_ms == 0 {
            return None;
        }
        let ms = self.pending_gamepad_rumble_ms;
        self.pending_gamepad_rumble_ms = 0;
        Some(ms)
    }

    /// 同步核心探測到之真實手把狀態，並依目前佈局映射按鍵與觸發導航／桌面點擊
    pub fn sync_gamepads(
        &mut self,
        pads: &[settings_hub::GamepadDeviceSnapshot],
        dirty: &mut DirtyRegionSet,
    ) {
        let changed = self.settings_hub.set_gamepads(pads);
        if changed && self.settings_hub.active_tab == settings_hub::SettingsTab::GameControllers {
            for w in &self.windows {
                if w.open && !w.minimized && w.app == SystemAppId::Settings {
                    dirty.mark_dirty(Self::window_visual_bounds(w.current_display_rect()));
                }
            }
        }

        let Some(gp) = self.settings_hub.active_gamepad().cloned() else {
            self.gamepad_prev_logical_btns = 0;
            self.gamepad_prev_dpad = (0, 0);
            self.gamepad_subpx_x = 0;
            self.gamepad_subpx_y = 0;
            return;
        };

        let cur_btns = self.settings_hub.map_logical_gamepad_buttons(gp.raw_buttons);
        let prev_btns = self.gamepad_prev_logical_btns;
        self.gamepad_prev_logical_btns = cur_btns;
        let just_pressed = cur_btns & !prev_btns;
        let just_released = prev_btns & !cur_btns;

        let prev_dpad = self.gamepad_prev_dpad;
        self.gamepad_prev_dpad = (gp.hat_x, gp.hat_y);

        if (just_pressed & settings_hub::LOG_GP_GUIDE) != 0 {
            let _ = self.handle_input(
                InputEventMsg::SemanticNav { action: abi::ipc_proto::NavAction::ToggleAllApps },
                dirty,
            );
        }

        if gp.hat_y < 0 && prev_dpad.1 >= 0 {
            let _ = self.handle_input(InputEventMsg::SemanticNav { action: abi::ipc_proto::NavAction::Up }, dirty);
        } else if gp.hat_y > 0 && prev_dpad.1 <= 0 {
            let _ = self.handle_input(InputEventMsg::SemanticNav { action: abi::ipc_proto::NavAction::Down }, dirty);
        }
        if gp.hat_x < 0 && prev_dpad.0 >= 0 {
            let _ = self.handle_input(InputEventMsg::SemanticNav { action: abi::ipc_proto::NavAction::Left }, dirty);
        } else if gp.hat_x > 0 && prev_dpad.0 <= 0 {
            let _ = self.handle_input(InputEventMsg::SemanticNav { action: abi::ipc_proto::NavAction::Right }, dirty);
        }

        if self.settings_hub.gamepad_desktop_navigation {
            let cx = self.cursor_x;
            let cy = self.cursor_y;
            if (just_pressed & settings_hub::LOG_GP_CONFIRM) != 0 {
                if self.settings_hub.gamepad_rumble {
                    self.pending_gamepad_rumble_ms = 35;
                }
                let _ = self.handle_input(
                    InputEventMsg::PointerButton { button: 0, pressed: true, x: cx, y: cy },
                    dirty,
                );
            }
            if (just_released & settings_hub::LOG_GP_CONFIRM) != 0 {
                let _ = self.handle_input(
                    InputEventMsg::PointerButton { button: 0, pressed: false, x: cx, y: cy },
                    dirty,
                );
            }
            if (just_pressed & settings_hub::LOG_GP_BACK) != 0 {
                let _ = self.handle_input(
                    InputEventMsg::PointerButton { button: 1, pressed: true, x: cx, y: cy },
                    dirty,
                );
            }
            if (just_released & settings_hub::LOG_GP_BACK) != 0 {
                let _ = self.handle_input(
                    InputEventMsg::PointerButton { button: 1, pressed: false, x: cx, y: cy },
                    dirty,
                );
            }
        } else {
            if (just_pressed & settings_hub::LOG_GP_CONFIRM) != 0 {
                let _ = self.handle_input(
                    InputEventMsg::SemanticNav { action: abi::ipc_proto::NavAction::Confirm },
                    dirty,
                );
            }
            if (just_pressed & settings_hub::LOG_GP_BACK) != 0 {
                let _ = self.handle_input(
                    InputEventMsg::SemanticNav { action: abi::ipc_proto::NavAction::Back },
                    dirty,
                );
            }
        }
    }

    fn step_gamepad_desktop_navigation(&mut self, dt_ms: u32, dirty: &mut DirtyRegionSet) -> bool {
        if !self.settings_hub.gamepad_desktop_navigation || dt_ms == 0 {
            return false;
        }
        let Some((lx, ly, rx, ry)) = self.settings_hub.filtered_active_gamepad_axes() else {
            return false;
        };
        let mut moved = false;
        if lx != 0 || ly != 0 {
            // 滿偏轉約 520 px/s，次像素累加確保小角度微推依然平滑
            self.gamepad_subpx_x += ((lx as i32) * (dt_ms as i32) * 520) / 1000;
            self.gamepad_subpx_y += ((ly as i32) * (dt_ms as i32) * 520) / 1000;
            let dx = self.gamepad_subpx_x / 1000;
            let dy = self.gamepad_subpx_y / 1000;
            self.gamepad_subpx_x -= dx * 1000;
            self.gamepad_subpx_y -= dy * 1000;
            if dx != 0 || dy != 0 {
                let nx = (self.cursor_x + dx).clamp(0, self.surface.width.saturating_sub(1) as i32);
                let ny = (self.cursor_y + dy).clamp(0, self.surface.height.saturating_sub(1) as i32);
                let _ = self.handle_input(InputEventMsg::PointerMove { x: nx, y: ny }, dirty);
                moved = true;
            }
        }
        if rx != 0 || ry != 0 {
            self.gamepad_wheel_accum_ms = self.gamepad_wheel_accum_ms.saturating_add(dt_ms);
            if self.gamepad_wheel_accum_ms >= 90 {
                self.gamepad_wheel_accum_ms %= 90;
                let wx = if rx.abs() >= 200 { -(rx.signum() as i16) } else { 0 };
                let wy = if ry.abs() >= 200 { -(ry.signum() as i16) } else { 0 };
                if wx != 0 || wy != 0 {
                    let cx = self.cursor_x;
                    let cy = self.cursor_y;
                    let _ = self.handle_input(
                        InputEventMsg::PointerWheel { delta_x: wx, delta_y: wy, x: cx, y: cy },
                        dirty,
                    );
                    moved = true;
                }
            }
        } else {
            self.gamepad_wheel_accum_ms = 0;
        }
        moved
    }

    pub fn set_audio_output_devices(&mut self, devices: &[settings_hub::AudioOutputDeviceInfo]) {
        self.settings_hub.set_audio_output_devices(devices);
    }

    pub fn take_audio_test_tone_request(&mut self) -> Option<(u8, u8)> {
        if !self.pending_audio_test_tone {
            return None;
        }
        self.pending_audio_test_tone = false;
        let vol = if self.settings_hub.sound_muted {
            0
        } else {
            self.settings_hub.sound_volume_pct.min(100)
        };
        let kind_code = self
            .settings_hub
            .active_audio_output_device()
            .map(|d| d.kind as u8)
            .unwrap_or(0);
        Some((vol, kind_code))
    }

    #[inline]
    pub fn control_center_volume_slider_rect(&self) -> Rect {
        let m = self.control_center_rect();
        if m.is_empty() || m.h < 220 {
            return Rect::EMPTY;
        }
        Rect::new(m.x + 12, m.bottom().saturating_sub(76), m.w.saturating_sub(24), 28)
    }

    pub fn export_persisted_settings_blob(&self) -> [u8; 16] {
        self.settings_hub.pack_persisted_blob(
            &self.personalization_theme,
            &self.a11y,
            self.taskbar_search_visible,
            self.dnd_enabled,
            self.lock_power.slide_curtain_enabled,
        )
    }

    pub fn import_persisted_settings_blob(
        &mut self,
        blob: &[u8; 16],
        dirty: &mut DirtyRegionSet,
    ) {
        let mut next_theme = self.personalization_theme.clone();
        let mut next_a11y = self.a11y.clone();
        let mut next_tb_search = self.taskbar_search_visible;
        let mut next_dnd = self.dnd_enabled;
        let mut next_curtain = self.lock_power.slide_curtain_enabled;
        if self.settings_hub.unpack_persisted_blob(
            blob,
            &mut next_theme,
            &mut next_a11y,
            &mut next_tb_search,
            &mut next_dnd,
            &mut next_curtain,
        ) {
            self.personalization_theme = next_theme;
            if next_a11y != self.a11y {
                self.set_accessibility(next_a11y, dirty);
            }
            if next_tb_search != self.taskbar_search_visible {
                self.set_taskbar_search_visible(next_tb_search, dirty);
            }
            self.dnd_enabled = next_dnd;
            self.lock_power.slide_curtain_enabled = next_curtain;
            self.sync_menubar_autohide(dirty);
            dirty.mark_full();
        }
    }

    fn sync_menubar_autohide(&mut self, dirty: &mut DirtyRegionSet) {
        if !self.settings_hub.menubar_show_ime && self.ime_menu_open {
            self.ime_menu_open = false;
            dirty.mark_full();
        }
        if !self.settings_hub.menubar_show_control_center && self.control_center_open {
            self.control_center_open = false;
            dirty.mark_full();
        }
        if self.all_apps_open {
            return;
        }
        let bar_h = self.menubar_height() as i32;
        let has_max_win = self.windows.iter().any(|w| {
            w.open && !w.minimized && w.workspace_idx == self.active_workspace_idx && w.maximized
        });
        let keep_open = self.system_menu_open
            || self.active_top_menu_idx.is_some()
            || self.ime_menu_open
            || self.app_title_menu_open
            || self.control_center_open
            || self.notif_center_open
            || self.search_focus == SearchFocus::MenuBar
            || self.cursor_y <= bar_h + 4;
        let target = if self.settings_hub.menubar_autohide_fullscreen && has_max_win && !keep_open {
            -(bar_h + 4)
        } else {
            0
        };
        if self.menubar_offset_spring.target_px() != target {
            if self.vfx.animations {
                self.menubar_offset_spring.set_target(target);
            } else {
                self.menubar_offset_spring.snap_to(target);
            }
            dirty.mark_full();
        }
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
            self.close_top_menu(dirty);
            self.close_d1_menubar_panels(dirty);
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
        (self.phys_cursor_x, self.phys_cursor_y)
    }

    pub const fn ui_scale_permille(&self) -> u16 {
        self.ui_scale_permille
    }

    pub const fn physical_surface(&self) -> DisplaySurfaceInfo {
        self.physical_surface
    }

    /// 切換真正之 GUI 邏輯 DPI 縮放比例（1000..=2000），自動重排邏輯桌面尺寸與開啟中視窗，絕不觸發輔助放大鏡
    pub fn set_ui_scale_permille(&mut self, permille: u16, dirty: &mut DirtyRegionSet) {
        let clamped = permille.clamp(1000, 2000);
        self.ui_scale_permille = clamped;
        self.settings_hub.set_display_ui_scale_permille(clamped);

        if self.physical_surface.width >= 64 && self.physical_surface.height >= 64 {
            let s = clamped as u32;
            let lw = if clamped == 1000 {
                self.physical_surface.width
            } else {
                ((self.physical_surface.width.saturating_mul(1000) + s - 1) / s).max(320)
            };
            let lh = if clamped == 1000 {
                self.physical_surface.height
            } else {
                ((self.physical_surface.height.saturating_mul(1000) + s - 1) / s).max(240)
            };
            let mut logical = self.physical_surface;
            logical.width = lw;
            logical.height = lh;
            logical.dpi = ((96u32 * s) / 1000).clamp(96, 384) as u16;
            self.surface = logical;

            self.cursor_x = ((self.phys_cursor_x.max(0) as u32 * 1000) / s)
                .min(lw.saturating_sub(1)) as i32;
            self.cursor_y = ((self.phys_cursor_y.max(0) as u32 * 1000) / s)
                .min(lh.saturating_sub(1)) as i32;

            let (ux, uy, uw, uh) = self.surface.usable_rect();
            let top_h = self.menubar_height();
            let bot_h = self.bottom_taskbar_rect().h;
            let work_y = uy + top_h + 4;
            let work_h = uh.saturating_sub(top_h + bot_h + 8).max(160);
            for w in &mut self.windows {
                if !w.open {
                    continue;
                }
                let nw = w.rect.w.min(uw.saturating_sub(12)).max(240.min(uw));
                let nh = w.rect.h.min(work_h).max(160.min(work_h));
                let max_x = ux + uw.saturating_sub(nw + 4);
                let max_y = work_y + work_h.saturating_sub(nh);
                let nx = w.rect.x.clamp(ux + 4, max_x.max(ux + 4));
                let ny = w.rect.y.clamp(work_y, max_y.max(work_y));
                w.rect = Rect::new(nx, ny, nw, nh);
            }
        }
        dirty.mark_full();
    }

    /// 同步底層 VirtIO-GPU / GOP 真實探測之顯示輸出清單（單螢幕或多螢幕）
    pub fn set_display_outputs(&mut self, outputs: &[settings_hub::DisplayOutputInfo]) {
        self.settings_hub.set_display_outputs(outputs);
    }

    #[inline]
    fn phys_to_logical_coord(&self, v: i32, max_logical: u32) -> i32 {
        if self.ui_scale_permille <= 1000 {
            v.clamp(0, max_logical.saturating_sub(1) as i32)
        } else {
            let lv = ((v.max(0) as u64 * 1000) / (self.ui_scale_permille as u64)) as i32;
            lv.clamp(0, max_logical.saturating_sub(1) as i32)
        }
    }

    pub fn installed_external_app_count(&self) -> usize {
        self.external_apps.len()
    }

    pub fn open_window_count(&self) -> usize {
        self.windows.iter().filter(|w| w.open).count()
    }

    pub fn visible_window_count(&self) -> usize {
        self.windows.iter().filter(|w| w.open && !w.minimized).count()
    }

    pub fn focused_window(&self) -> Option<&ManagedWindow> {
        for &slot in self.z_order.iter().rev() {
            if let Some(w) = self.windows.get(slot) {
                if w.open && !w.minimized && w.workspace_idx == self.active_workspace_idx {
                    return Some(w);
                }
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
        let mut take = name.len().min(128);
        while take > 0 && !name.is_char_boundary(take) {
            take -= 1;
        }
        self.external_apps.push(InstalledExternalApp {
            active: true,
            app_id,
            origin,
            name: alloc::string::String::from(&name[..take]),
        });
        self.external_from_manifest.push(false);
        dirty.mark_full();
        true
    }

    #[inline]
    pub fn registered_app_count(&self) -> usize {
        self.app_registry.len()
    }

    #[inline]
    pub fn external_app_count(&self) -> usize {
        self.external_apps.len()
    }

    #[inline]
    pub fn app_registry_entries(&self) -> &[AppRegistryEntry] {
        self.app_registry.entries()
    }

    #[inline]
    pub fn desktop_app_count(&self) -> usize {
        self.desktop_apps.len()
    }

    #[inline]
    pub fn desktop_app_at(&self, idx: usize) -> Option<SystemAppId> {
        self.desktop_apps.get(idx).copied()
    }

    /// 開始從 `/apps/*.lba` 重新載入統一應用程式註冊表
    pub fn begin_app_registry_reload(&mut self) {
        self.pending_registry.clear();
    }

    /// 解析並登錄單一 `.lba` Manifest 文本（去重相同 `id`）
    pub fn ingest_app_manifest_text(&mut self, manifest_text: &str) -> bool {
        let Some(entry) = AppRegistryEntry::parse_lba_manifest(manifest_text) else {
            return false;
        };
        if self
            .pending_registry
            .iter()
            .any(|e| e.id_str() == entry.id_str())
        {
            return false;
        }
        self.pending_registry.push(entry);
        true
    }

    /// 提交本輪 `/apps/*.lba` 掃描結果並同步更新桌面捷徑、Start Menu 分組與外部程式清單
    pub fn finish_app_registry_reload(&mut self, dirty: &mut DirtyRegionSet) {
        if self.pending_registry.is_empty() {
            return;
        }
        let mut entries = core::mem::take(&mut self.pending_registry);
        let has_any_system = entries.iter().any(|e| e.system_app.is_some());
        if !has_any_system && !self.desktop_apps.is_empty() {
            for existing in self.app_registry.entries() {
                if existing.system_app.is_some()
                    && !entries.iter().any(|e| e.id_str() == existing.id_str())
                {
                    entries.push(existing.clone());
                }
            }
        }
        self.app_registry = AppRegistry::from_entries(entries);
        self.desktop_apps = self.app_registry.desktop_system_apps();
        if let Some(sel) = self.selected_desktop_icon {
            if sel >= self.desktop_apps.len() {
                self.selected_desktop_icon = None;
            }
        }

        // 保留以程式 API 手動註冊之外部 App，僅重新同步來自 `/apps/*.lba` 之外部項目
        let mut kept: Vec<InstalledExternalApp> = Vec::new();
        let mut kept_flags: Vec<bool> = Vec::new();
        for (i, ext) in self.external_apps.iter().enumerate() {
            let from_m = self.external_from_manifest.get(i).copied().unwrap_or(false);
            if !from_m && ext.active {
                kept.push(ext.clone());
                kept_flags.push(false);
            }
        }

        let loc = self.locale();
        let mut next_ext_id: u16 = 0x8000;
        for entry in self.app_registry.entries() {
            if entry.system_app.is_some() {
                continue;
            }
            let disp = entry.display_name(loc);
            let mut take = disp.len().min(128);
            while take > 0 && !disp.is_char_boundary(take) {
                take -= 1;
            }
            kept.push(InstalledExternalApp {
                active: true,
                app_id: next_ext_id,
                origin: entry.origin,
                name: alloc::string::String::from(&disp[..take]),
            });
            kept_flags.push(true);
            next_ext_id = next_ext_id.wrapping_add(1);
        }
        self.external_apps = kept;
        self.external_from_manifest = kept_flags;
        dirty.mark_full();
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

    #[inline]
    pub fn window_count_for_app(&self, app: SystemAppId) -> usize {
        self.windows.iter().filter(|w| w.open && w.app == app).count()
    }

    pub fn open_windows_for_app(&self, app: SystemAppId) -> Vec<ManagedWindow> {
        let mut out: Vec<ManagedWindow> = self
            .windows
            .iter()
            .copied()
            .filter(|w| w.open && w.app == app)
            .collect();
        out.sort_by_key(|w| w.window_id);
        out
    }

    pub fn focus_window_by_id(&mut self, window_id: u32, dirty: &mut DirtyRegionSet) -> bool {
        let Some(slot) = self
            .windows
            .iter()
            .position(|w| w.open && w.window_id == window_id)
        else {
            return false;
        };
        self.custom_hoisted_menu = None;
        if self.all_apps_open {
            self.set_all_apps_open(false, dirty);
        }
        let app = self.windows[slot].app;
        let target_ws = self.windows[slot].workspace_idx;
        if target_ws < self.workspace_count && target_ws != self.active_workspace_idx {
            self.active_workspace_idx = target_ws;
            self.dragging_win = None;
            self.resizing_win = None;
            self.hover_resize_win = None;
            dirty.mark_full();
        }
        let was_minimized = self.windows[slot].minimized;
        self.windows[slot].minimized = false;
        self.promote_slot_to_top(slot);
        if was_minimized {
            let in_flight_rect = self.take_in_flight_ghost_rect(app);
            let pill_r = self.taskbar_pill_rect_for_app(app);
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
        true
    }

    /// 建立全新獨立視窗實例（多實例程式如終端機、檔案管理與文字檢視器無硬性上限，隨系統資源按需擴展）
    pub fn launch_new_window(&mut self, app: SystemAppId, dirty: &mut DirtyRegionSet) -> u32 {
        self.custom_hoisted_menu = None;
        self.taskbar_preview_app = None;
        self.taskbar_preview_hover_wid = None;
        if self.all_apps_open {
            self.set_all_apps_open(false, dirty);
        }

        let is_multi_instance = self.app_registry.is_multi_instance(app);
        if !is_multi_instance && self.window_count_for_app(app) >= 1 {
            return self.launch_or_focus_app(app, dirty);
        }

        let inst_slot = self.allocate_instance_slot(app);
        match app {
            SystemAppId::Terminal => {
                let q = self.quota_budget();
                self.terminals[inst_slot].reset_session();
                self.terminals[inst_slot].apply_quota_budget(q);
                self.active_term_slot = inst_slot;
            }
            SystemAppId::Files => {
                self.files_slots[inst_slot].reset_to_root();
                self.files_motions[inst_slot] = UiMotionBank::new();
                self.active_files_slot = inst_slot;
                if self.live_vfs_active {
                    self.pending_vfs_req = Some(VfsShellRequest::new(VfsShellOp::ListDir, "/", &[]));
                } else {
                    let f = &mut self.files_slots[inst_slot];
                    f.reset_to_root();
                    f.entries.push(VfsEntrySnapshot::from_name(VfsEntryKind::Dir, 0, 0, "home"));
                    f.entries.push(VfsEntrySnapshot::from_name(VfsEntryKind::Dir, 0, 0, "sys"));
                    f.entries.push(VfsEntrySnapshot::from_name(VfsEntryKind::Dir, 0, 0, "apps"));
                    f.entries.push(VfsEntrySnapshot::from_name(VfsEntryKind::File, 0, 28, "README.txt"));
                }
            }
            SystemAppId::TextViewer => {
                self.viewers[inst_slot].clear();
                self.active_viewer_slot = inst_slot;
            }
            _ => {}
        }

        let in_flight_rect = self.take_in_flight_ghost_rect(app);
        let ws = self.workspace_usable_rect();
        let min_h = if matches!(app, SystemAppId::Settings | SystemAppId::Files) { 380 } else { 290 };
        let (win_w, win_h) = if app == SystemAppId::Sandbox {
            (
                344u32.min(ws.w.saturating_sub(24)),
                288u32.min(ws.h.saturating_sub(12)),
            )
        } else {
            (
                ((ws.w * 60) / 100).clamp(420, 620).min(ws.w.saturating_sub(24)),
                ((ws.h * 78) / 100).clamp(min_h, 448).min(ws.h.saturating_sub(12)),
            )
        };

        let open_n = self.open_window_count() as u32;
        let col_group = (open_n / 6) % 4;
        let step_in_col = open_n % 6;
        let base_x = (ws.x + (ws.w.saturating_sub(win_w)) / 2)
            .max(ws.x + 76)
            .saturating_sub(col_group * 42)
            .max(ws.x + 28);
        let wx = base_x
            .saturating_add(step_in_col * 24 + col_group * 36)
            .min(ws.right().saturating_sub(win_w).max(ws.x));
        let wy = (ws.y + 18 + step_in_col * 18 + col_group * 14)
            .min(ws.bottom().saturating_sub(win_h).max(ws.y));

        let target_rect = Rect::new(wx, wy, win_w, win_h);
        let open_from = in_flight_rect.unwrap_or_else(|| centered_scaled_rect(target_rect, 840, 12));

        self.ensure_taskbar_order_contains(app);
        let wid = self.next_window_id;
        self.next_window_id = self.next_window_id.wrapping_add(1).max(1);
        let mut w = ManagedWindow {
            workspace_idx: self.active_workspace_idx,
            open: true,
            minimized: false,
            maximized: false,
            window_id: wid,
            app,
            instance_slot: inst_slot,
            rect: target_rect,
            restore_rect: target_rect,
            anim_kind: WinAnimKind::None,
            anim_from: Rect::EMPTY,
            anim_elapsed_ms: 0,
            anim_duration_ms: 0,
        };
        w.start_anim(WinAnimKind::OpeningPop, open_from, 160, self.vfx.animations);

        let slot = if let Some(s) = self.windows.iter().position(|win| !win.open) {
            self.windows[s] = w;
            s
        } else {
            let s = self.windows.len();
            self.windows.push(w);
            s
        };
        self.z_order.push(slot);

        if app == SystemAppId::Files {
            self.refresh_files_motion_targets(false);
        } else if app == SystemAppId::Sandbox {
            self.sandbox_slots[inst_slot] =
                SandboxSurfaceSlot::new(wid, AppPersonalityOrigin::NativeLiberate);
            self.pending_sandbox_spawns.push(SandboxSpawnRequest::new(
                wid,
                AppPersonalityOrigin::NativeLiberate,
                "/apps/bin/sandbox-canvas.elf",
                Some(abi::ipc_proto::BinaryFormatKind::Elf64),
                abi::ipc_proto::LinuxDistroFlavor::Debian,
            ));
        }
        dirty.mark_full();
        wid
    }

    pub fn launch_or_focus_app(&mut self, app: SystemAppId, dirty: &mut DirtyRegionSet) -> u32 {
        self.custom_hoisted_menu = None;
        if self.all_apps_open {
            self.set_all_apps_open(false, dirty);
        }

        let existing_slot = self
            .z_order
            .iter()
            .rev()
            .copied()
            .find(|&s| {
                self.windows
                    .get(s)
                    .map(|w| w.open && w.app == app && w.workspace_idx == self.active_workspace_idx)
                    .unwrap_or(false)
            })
            .or_else(|| {
                self.z_order
                    .iter()
                    .rev()
                    .copied()
                    .find(|&s| self.windows.get(s).map(|w| w.open && w.app == app).unwrap_or(false))
            })
            .or_else(|| self.windows.iter().position(|w| w.open && w.app == app));

        if let Some(slot) = existing_slot {
            let wid = self.windows[slot].window_id;
            let _ = self.focus_window_by_id(wid, dirty);
            return wid;
        }

        self.launch_new_window(app, dirty)
    }

    #[inline]
    pub fn min_window_size_for(app: SystemAppId) -> (u32, u32) {
        match app {
            SystemAppId::Settings | SystemAppId::Security => (420, 300),
            SystemAppId::Files => (380, 260),
            SystemAppId::Sandbox => (320, 240),
            SystemAppId::Terminal | SystemAppId::TextViewer => (300, 200),
        }
    }

    #[inline]
    fn window_resize_edges_for(r: Rect, x: i32, y: i32) -> u8 {
        if r.w < 120 || r.h < 90 {
            return 0;
        }
        if Self::close_rect_for(r).contains_point(x, y)
            || Self::maximize_rect_for(r).contains_point(x, y)
            || Self::minimize_rect_for(r).contains_point(x, y)
        {
            return 0;
        }
        const OUTER: i32 = 4;
        const INNER_SIDE: i32 = 6;
        const INNER_TOP: i32 = 4;
        let rx0 = r.x as i32;
        let ry0 = r.y as i32;
        let rx1 = r.right() as i32;
        let ry1 = r.bottom() as i32;
        if x < rx0 - OUTER || x >= rx1 + OUTER || y < ry0 - OUTER || y >= ry1 + OUTER {
            return 0;
        }
        let mut edges = 0u8;
        if x < rx0 + INNER_SIDE {
            edges |= RESIZE_EDGE_LEFT;
        } else if x >= rx1 - INNER_SIDE {
            edges |= RESIZE_EDGE_RIGHT;
        }
        if y < ry0 + INNER_TOP {
            edges |= RESIZE_EDGE_TOP;
        } else if y >= ry1 - INNER_SIDE {
            edges |= RESIZE_EDGE_BOTTOM;
        }
        edges
    }

    fn detect_hover_resize_window(&self, x: i32, y: i32) -> Option<(u32, u8)> {
        if self.all_apps_open
            || self.about_dialog_open
            || self.system_menu_open
            || self.ime_menu_open
            || self.active_top_menu_idx.is_some()
            || self.global_ctx_menu.is_some()
            || self.taskbar_ctx_menu.is_some()
            || self.trusted_overlay.kind != TrustedOverlayKind::None
            || self.security_ui.is_account_modal_open()
        {
            return None;
        }
        if (self.is_top_menubar_visible() && self.top_menubar_rect().contains_point(x, y))
            || self.bottom_taskbar_rect().contains_point(x, y)
        {
            return None;
        }
        for &slot in self.z_order.iter().rev() {
            let Some(w) = self.windows.get(slot) else {
                continue;
            };
            if !w.open || w.minimized || w.workspace_idx != self.active_workspace_idx {
                continue;
            }
            let vr = w.current_display_rect();
            if !w.maximized {
                let edges = Self::window_resize_edges_for(vr, x, y);
                if edges != 0 {
                    return Some((w.window_id, edges));
                }
            }
            if vr.contains_point(x, y) || w.rect.contains_point(x, y) {
                return None;
            }
        }
        None
    }

    #[inline]
    fn active_resize_edges(&self) -> u8 {
        if let Some(rz) = self.resizing_win {
            rz.edges
        } else if let Some((_, edges)) = self.hover_resize_win {
            edges
        } else {
            0
        }
    }

    pub fn is_resizing_window(&self) -> bool {
        self.resizing_win.is_some()
    }

    pub fn toggle_maximize_window(&mut self, window_id: u32, dirty: &mut DirtyRegionSet) -> bool {
        let Some(slot) = self
            .windows
            .iter()
            .position(|w| w.open && !w.minimized && w.window_id == window_id)
        else {
            return false;
        };

        self.promote_slot_to_top(slot);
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

    fn reclaim_trailing_unused_pools(&mut self) {
        while self.windows.last().map(|w| !w.open).unwrap_or(false) {
            self.windows.pop();
        }
        while self.terminals.len() > 1 {
            let last = self.terminals.len() - 1;
            if !self
                .windows
                .iter()
                .any(|w| w.open && w.app == SystemAppId::Terminal && w.instance_slot == last)
            {
                self.terminals.pop();
            } else {
                break;
            }
        }
        while self.files_slots.len() > 1 {
            let last = self.files_slots.len() - 1;
            if !self
                .windows
                .iter()
                .any(|w| w.open && w.app == SystemAppId::Files && w.instance_slot == last)
            {
                self.files_slots.pop();
                self.files_motions.pop();
            } else {
                break;
            }
        }
        while self.viewers.len() > 1 {
            let last = self.viewers.len() - 1;
            if !self
                .windows
                .iter()
                .any(|w| w.open && w.app == SystemAppId::TextViewer && w.instance_slot == last)
            {
                self.viewers.pop();
            } else {
                break;
            }
        }
        self.active_term_slot = self.active_term_slot.min(self.terminals.len() - 1);
        self.active_files_slot = self.active_files_slot.min(self.files_slots.len() - 1);
        self.active_viewer_slot = self.active_viewer_slot.min(self.viewers.len() - 1);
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
        let closed_inst = wcopy.instance_slot;
        if wcopy.app == SystemAppId::Terminal {
            let ti = closed_inst.min(self.terminals.len() - 1);
            self.terminals[ti].reset_session();
        } else if wcopy.app == SystemAppId::TextViewer {
            let vi = closed_inst.min(self.viewers.len() - 1);
            self.viewers[vi].clear();
        } else if wcopy.app == SystemAppId::Sandbox {
            if let Some(s) = self.sandbox_slots.get_mut(closed_inst) {
                s.active = false;
                s.window_id = 0;
                s.pid = 0;
                s.hoisted_menu = None;
            }
            if self.sandbox_painting_wid == Some(window_id) {
                self.sandbox_painting_wid = None;
            }
            self.pending_sandbox_kills.push(window_id);
        } else if wcopy.app == SystemAppId::Files {
            let fi = closed_inst.min(self.files_slots.len() - 1);
            self.files_slots[fi].reset_to_root();
            self.files_motions[fi] = UiMotionBank::new();
        }
        if let Some(zpos) = self.z_order.iter().position(|&s| s == slot) {
            self.z_order.remove(zpos);
        }
        self.reclaim_trailing_unused_pools();
        if let Some(fw) = self.focused_window().copied() {
            self.sync_active_instance_for_window(fw);
        } else {
            self.custom_hoisted_menu = None;
        }

        self.prune_inactive_unpinned_taskbar_app(wcopy.app);
        if self.taskbar_preview_app == Some(wcopy.app) && self.window_count_for_app(wcopy.app) == 0 {
            self.taskbar_preview_app = None;
            self.taskbar_preview_hover_wid = None;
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

        let pill_r = self.taskbar_pill_rect_for_app(app);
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

    fn promote_slot_to_top(&mut self, slot: usize) {
        if let Some(pos) = self.z_order.iter().position(|&s| s == slot) {
            self.z_order.remove(pos);
            self.z_order.push(slot);
        }
        if let Some(&w) = self.windows.get(slot) {
            if w.open {
                self.sync_active_instance_for_window(w);
            }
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
        if idx < self.icon_grid_pos.len() {
            self.icon_grid_pos[idx]
        } else {
            (1, idx.saturating_sub(self.icon_grid_pos.len()) as u16)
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
            .and_then(|i| self.desktop_apps.get(i).copied())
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
        let sq = self.desktop_icon_jelly_params(idx).transform_rect(self.desktop_icon_rect(idx));
        Rect::new(sq.x.saturating_sub(18), sq.y.saturating_sub(4), sq.w + 36, sq.h + 30)
    }

    fn sort_vfs_snapshots(entries: &mut Vec<VfsEntrySnapshot>) {
        entries.sort_by(|a, b| {
            let ka = if a.kind == VfsEntryKind::Dir { 0u8 } else { 1u8 };
            let kb = if b.kind == VfsEntryKind::Dir { 0u8 } else { 1u8 };
            ka.cmp(&kb).then_with(|| a.name_str().cmp(b.name_str()))
        });
    }

    pub fn desktop_path_for_home(home_dir: &str) -> alloc::string::String {
        let trimmed = home_dir.trim_end_matches('/');
        if trimmed.is_empty() {
            return alloc::string::String::new();
        }
        if trimmed == "/tmp" {
            return alloc::string::String::from("/tmp");
        }
        alloc::format!("{}/Desktop", trimmed)
    }

    pub fn set_desktop_dir_for_home(&mut self, home_dir: &str) {
        let next = Self::desktop_path_for_home(home_dir);
        if self.desktop_dir_path != next {
            self.desktop_dir_path = next;
            self.desktop_vfs_entries.clear();
            self.selected_desktop_vfs_idx = None;
            self.last_vfs_icon_click_idx = None;
        }
    }

    #[inline]
    pub fn desktop_dir_path_str(&self) -> &str {
        &self.desktop_dir_path
    }

    #[inline]
    pub fn desktop_vfs_entries(&self) -> &[VfsEntrySnapshot] {
        &self.desktop_vfs_entries
    }

    pub fn apply_desktop_vfs_dir_result(
        &mut self,
        dir_path: &str,
        entries: &[VfsEntrySnapshot],
        fs_gen: u64,
        dirty: &mut DirtyRegionSet,
    ) {
        self.desktop_dir_path.clear();
        self.desktop_dir_path.push_str(dir_path);
        self.desktop_vfs_entries.clear();
        for e in entries {
            let nm = e.name_str();
            if !nm.is_empty() && !nm.starts_with('.') {
                self.desktop_vfs_entries.push(e.clone());
            }
        }
        Self::sort_vfs_snapshots(&mut self.desktop_vfs_entries);
        if let Some(sel) = self.selected_desktop_vfs_idx {
            if sel >= self.desktop_vfs_entries.len() {
                self.selected_desktop_vfs_idx = None;
            }
        }
        self.fs_generation = fs_gen;
        if self.search_focus != SearchFocus::None {
            self.refresh_search_results_cache();
        }
        dirty.mark_full();
    }

    pub fn desktop_vfs_slot_pos(&self, vfs_idx: usize) -> Option<(u16, u16)> {
        if vfs_idx >= self.desktop_vfs_entries.len() {
            return None;
        }
        let (_, _, max_cols, max_rows) = self.desktop_grid_bounds();
        let mut occupied: Vec<(u16, u16)> = Vec::with_capacity(self.desktop_apps.len());
        for i in 0..self.desktop_apps.len() {
            occupied.push(self.desktop_icon_grid_pos(i));
        }
        let mut free_seen = 0usize;
        for col in 0..max_cols {
            for row in 0..max_rows {
                if !occupied.contains(&(col, row)) {
                    if free_seen == vfs_idx {
                        return Some((col, row));
                    }
                    free_seen += 1;
                }
            }
        }
        None
    }

    pub fn desktop_vfs_icon_rect(&self, vfs_idx: usize) -> Rect {
        let Some((col, row)) = self.desktop_vfs_slot_pos(vfs_idx) else {
            return Rect::EMPTY;
        };
        self.desktop_slot_rect(col, row)
    }

    #[inline]
    fn desktop_vfs_jelly_params(&self, vfs_idx: usize) -> JellyParams {
        if !self.vfx.hover_jelly {
            return JellyParams::IDENTITY;
        }
        self.jelly.dyn_params(DynJellyKey::DesktopVfsEntry(vfs_idx))
    }

    #[inline]
    pub fn desktop_vfs_icon_hit_rect(&self, vfs_idx: usize) -> Rect {
        let base = self.desktop_vfs_icon_rect(vfs_idx);
        if base.is_empty() {
            return Rect::EMPTY;
        }
        let sq = self.desktop_vfs_jelly_params(vfs_idx).transform_rect(base);
        Rect::new(sq.x.saturating_sub(18), sq.y.saturating_sub(4), sq.w + 36, sq.h + 30)
    }

    fn next_unique_desktop_vfs_child(&self, stem: &str, ext: &str) -> Option<alloc::string::String> {
        if self.desktop_dir_path.is_empty() {
            return None;
        }
        for idx in 0..1000usize {
            let cname = if idx == 0 {
                alloc::format!("{}{}", stem, ext)
            } else {
                alloc::format!("{}{}{}", stem, idx, ext)
            };
            let exists = self
                .desktop_vfs_entries
                .iter()
                .any(|e| e.name_str() == cname.as_str());
            if !exists {
                return Some(Self::join_vfs_path(&self.desktop_dir_path, &cname));
            }
        }
        Some(Self::join_vfs_path(&self.desktop_dir_path, "item"))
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
            '文' | '方' | '心' | '日' | '月' | '中' | '內' | '内' | '天' | '片' | '手' => 4,
            '用' | '白' | '目' | '石' | '主' | '半' | '示' | '本' | '打' | '卡' => 5,
            '安' | '系' | '自' | '行' | '色' | '合' | '同' | '字' | '地' | '件' | '光' => 6,
            '完' | '快' | '更' | '助' | '忘' | '作' | '技' | '改' | '身' => 7,
            '定' | '明' | '服' | '果' | '法' | '物' | '放' | '表' | '板' | '直' | '空' => 8,
            '音' | '頁' | '風' | '飛' | '保' | '信' | '計' | '相' | '便' | '建' | '星' | '美' => 9,
            '時' | '桌' | '核' | '個' | '書' | '記' | '氣' | '家' | '校' | '消' | '特' | '高' => 10,
            '終' | '設' | '軟' | '連' | '控' | '視' | '條' | '郵' | '商' | '通' | '教' | '動' => 11,
            '程' | '畫' | '媒' | '雲' | '開' | '間' | '測' | '備' | '筆' | '發' | '集' | '智' => 12,
            '資' | '電' | '新' | '試' | '話' | '載' | '遊' | '微' | '感' | '會' | '群' => 13,
            '網' | '語' | '管' | '圖' | '認' | '算' | '歌' | '實' | '遠' | '說' | '像' => 14,
            '影' | '數' | '編' | '調' | '範' | '樂' | '播' | '寫' | '熱' | '模' | '線' => 15,
            '機' | '輸' | '選' | '錄' | '曆' | '器' | '學' | '導' | '戰' | '整' | '頻' => 16,
            '檔' | '應' | '儲' | '環' | '總' | '戲' | '點' | '檢' | '鍵' | '聯' => 17,
            '瀏' | '鎖' | '雙' | '轉' | '簡' | '雜' | '題' => 18,
            '關' | '繪' | '鏡' | '藝' | '識' => 19,
            '護' | '譯' | '鐘' | '警' | '寶' => 20,
            '鐵' | '續' | '讀' => 21,
            '權' | '聽' | '覽' => 22,
            '顯' | '體' => 23,
            // 簡體首字精準筆劃
            '书' | '云' | '开' | '专' | '计' | '气' | '历' => 4,
            '电' | '设' | '记' | '发' | '乐' | '写' => 5,
            '机' | '网' | '关' | '动' | '戏' => 6,
            '时' | '应' | '体' | '邮' | '条' => 7,
            '终' | '软' | '画' | '视' | '录' | '备' | '范' | '图' | '学' => 8,
            '语' | '显' | '选' | '浏' | '测' | '绘' | '统' | '点' => 9,
            '资' | '载' | '笔' | '档' | '热' | '检' => 10,
            '游' | '联' => 12,
            '锁' => 12,
            '输' | '键' => 13,
            _ => 64 + (ch as u32),
        }
    }

    fn start_bucket_for_label(loc: LocaleId, label: &str) -> StartBucketKey {
        let Some(ch) = label.trim_start().chars().next() else {
            return StartBucketKey::Symbol;
        };
        if ch.is_ascii_alphabetic() {
            return StartBucketKey::AsciiLetter(ch.to_ascii_uppercase() as u8);
        }
        let cp = ch as u32;
        if loc == LocaleId::JaJp {
            let hira = if (0x30A1..=0x30F6).contains(&cp) {
                cp - 0x60
            } else {
                cp
            };
            if (0x3041..=0x3096).contains(&hira) {
                let row = match hira {
                    0x3041..=0x304A => 0,
                    0x304B..=0x3054 => 1,
                    0x3055..=0x305E => 2,
                    0x305F..=0x3069 => 3,
                    0x306A..=0x306E => 4,
                    0x306F..=0x307D => 5,
                    0x307E..=0x3082 => 6,
                    0x3083..=0x3088 => 7,
                    0x3089..=0x308D => 8,
                    _ => 9,
                };
                return StartBucketKey::JaKana(row);
            }
        }
        if loc == LocaleId::KoKr && (0xAC00..=0xD7A3).contains(&cp) {
            let lead = (cp - 0xAC00) / 588;
            let jamo = match lead {
                0 | 1 => 0,
                2 => 1,
                3 | 4 => 2,
                5 => 3,
                6 => 4,
                7 | 8 => 5,
                9 | 10 => 6,
                11 => 7,
                12 | 13 => 8,
                14 => 9,
                15 => 10,
                16 => 11,
                17 => 12,
                _ => 13,
            };
            return StartBucketKey::KoJamo(jamo);
        }
        if cp >= 0x4E00 {
            if matches!(loc, LocaleId::ZhHk | LocaleId::ZhCn) {
                let w = Self::cjk_char_stroke_weight(ch);
                if (1..=30).contains(&w) {
                    return StartBucketKey::CjkStrokes(w as u8);
                }
            }
            return StartBucketKey::CjkOther;
        }
        StartBucketKey::Symbol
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
    pub fn start_sorted_standalone_ext_indices(&self) -> Vec<usize> {
        let loc = self.locale();
        let mut out: Vec<usize> = self
            .external_apps
            .iter()
            .enumerate()
            .filter_map(|(i, a)| if a.active { Some(i) } else { None })
            .collect();
        out.sort_by(|&a, &b| {
            Self::win81_label_cmp(loc, self.external_apps[a].name_str(), self.external_apps[b].name_str())
        });
        out
    }

    /// 回傳指定資料夾組別（0 = 系統工具資料夾, 1 = 安全與防護資料夾）內按當前語系筆劃／字母排好序之應用程式
    pub fn start_sorted_folder_apps(&self, folder_idx: usize) -> ([SystemAppId; 4], usize) {
        let loc = self.locale();
        let target_group = if folder_idx == 0 {
            AppGroupKind::SystemTools
        } else {
            AppGroupKind::Security
        };
        let mut arr = [SystemAppId::Files; 4];
        let mut n = 0usize;
        for entry in self.app_registry.entries() {
            if entry.group == target_group {
                if let Some(app) = entry.system_app {
                    if n < arr.len() && !arr[..n].contains(&app) {
                        arr[n] = app;
                        n += 1;
                    }
                }
            }
        }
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


    #[inline]
    pub fn menubar_right_tray_anchor_x(&self) -> u32 {
        let bar = self.top_menubar_rect();
        if bar.is_empty() {
            return 0;
        }
        let clock_w = measure_text_width(self.clock_display_str(), 1);
        let clock_x = bar.right().saturating_sub(clock_w + 16);
        if self.settings_hub.menubar_show_ime {
            let badge_w = (measure_text_width(self.input_method.menubar_badge(), 1) + 16).max(32);
            clock_x.saturating_sub(badge_w + 10)
        } else {
            clock_x.saturating_sub(6)
        }
    }

    pub fn menubar_input_method_pill_rect(&self) -> Rect {
        if !self.settings_hub.menubar_show_ime {
            return Rect::EMPTY;
        }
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
        (r.w * 31 / 100).clamp(166, 192)
    }

    #[inline]
    pub fn settings_content_bounds_for(r: Rect) -> (u32, u32) {
        let side_w = Self::settings_sidebar_width_for(r);
        let cx = r.x + side_w + 18;
        let cw = r.w.saturating_sub(side_w + 36);
        (cx, cw)
    }

    #[inline]
    fn settings_pane_clip_rect_for(r: Rect) -> Rect {
        let (cx, cw) = Self::settings_content_bounds_for(r);
        let top = r.y.saturating_add(76);
        let bot = r.bottom().saturating_sub(6);
        if bot <= top || cw == 0 {
            Rect::EMPTY
        } else {
            Rect::new(cx.saturating_sub(6), top, cw.saturating_add(12), bot - top)
        }
    }

    #[inline]
    #[allow(dead_code)]
    fn settings_content_height_for(cat: SettingsCategory) -> u32 {
        match cat {
            SettingsCategory::LanguageRegion => 320,
            SettingsCategory::DateTime => 390,
            SettingsCategory::AppearanceVfx => 260,
            SettingsCategory::SystemStorage => 260,
            SettingsCategory::AccountsIdentity => 400,
            SettingsCategory::PrivacyPermissions => 550,
            SettingsCategory::DeveloperMode => 460,
        }
    }

    #[inline]
    fn active_settings_content_height(&self) -> u32 {
        settings_hub::SettingsHubState::content_height_for(self.settings_hub.active_tab)
    }

    #[inline]
    fn settings_max_scroll_for(&self, r: Rect) -> u32 {
        let clip = Self::settings_pane_clip_rect_for(r);
        if clip.h == 0 {
            return 0;
        }
        self.active_settings_content_height().saturating_sub(clip.h)
    }

    #[inline]
    pub fn settings_scroll_y(&self) -> u32 {
        self.settings_scroll_y
    }

    #[inline]
    fn settings_nav_item_rect_for(r: Rect, idx: usize) -> Rect {
        if idx >= SettingsCategory::ALL.len() {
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
    fn settings_ime_row_stride() -> u32 {
        if services_i18n::ALL_INPUT_METHODS.len() > 8 { 22 } else { 26 }
    }

    fn settings_ime_dropdown_rect_for(r: Rect) -> Rect {
        let ibtn = Self::settings_ime_button_rect_for(r);
        let stride = Self::settings_ime_row_stride();
        let h = (services_i18n::ALL_INPUT_METHODS.len() as u32) * stride + 8;
        // 向上彈出（若下方空間不足）並緊湊排版確保 11 項完整顯示於視窗內不裁切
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
        let stride = Self::settings_ime_row_stride();
        let dd = Self::settings_ime_dropdown_rect_for(r);
        Rect::new(dd.x + 4, dd.y + 4 + (idx as u32) * stride, dd.w.saturating_sub(8), stride.saturating_sub(2))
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
        let stride: u32 = if n > 6 { 24 } else { 28 };
        let w: u32 = 248;
        let h: u32 = 8 + (n as u32) * stride + 11 + 26 + 6;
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
        let stride: u32 = if n > 6 { 24 } else { 28 };
        Rect::new(m.x + 6, m.y + 6 + (idx as u32) * stride, m.w.saturating_sub(12), stride.saturating_sub(2))
    }

    pub fn ime_menu_settings_item_rect(&self) -> Rect {
        let m = self.ime_menu_dropdown_rect();
        let (_, n) = self.enabled_input_methods();
        if m.is_empty() {
            return Rect::EMPTY;
        }
        let stride: u32 = if n > 6 { 24 } else { 28 };
        let y = m.y + 6 + (n as u32) * stride + 11;
        Rect::new(m.x + 6, y, m.w.saturating_sub(12), 24)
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
            (LocaleId::ZhHk, SettingsCategory::AccountsIdentity) => "帳戶與 Liberate ID",
            (LocaleId::ZhCn, SettingsCategory::AccountsIdentity) => "帐户与 Liberate ID",
            (LocaleId::JaJp, SettingsCategory::AccountsIdentity) => "アカウント",
            (LocaleId::KoKr, SettingsCategory::AccountsIdentity) => "계정 및 ID",
            (LocaleId::EnUs, SettingsCategory::AccountsIdentity) => "Accounts & ID",
            (LocaleId::ZhHk, SettingsCategory::PrivacyPermissions) => "私隱與保安",
            (LocaleId::ZhCn, SettingsCategory::PrivacyPermissions) => "隐私与安全性",
            (LocaleId::JaJp, SettingsCategory::PrivacyPermissions) => "プライバシーとセキュリティ",
            (LocaleId::KoKr, SettingsCategory::PrivacyPermissions) => "개인정보 보호 및 보안",
            (LocaleId::EnUs, SettingsCategory::PrivacyPermissions) => "Privacy & Security",
            (LocaleId::ZhHk, SettingsCategory::DeveloperMode) => "開發人員模式",
            (LocaleId::ZhCn, SettingsCategory::DeveloperMode) => "开发人员模式",
            (LocaleId::JaJp, SettingsCategory::DeveloperMode) => "開発者モード",
            (LocaleId::KoKr, SettingsCategory::DeveloperMode) => "개발자 모드",
            (LocaleId::EnUs, SettingsCategory::DeveloperMode) => "Developer Mode",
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

    #[inline]
    pub const fn is_app_pinned(&self, app: SystemAppId) -> bool {
        (self.taskbar_pinned_mask & (1u8 << (app as u8))) != 0
    }

    #[inline]
    pub fn is_app_running(&self, app: SystemAppId) -> bool {
        self.windows.iter().any(|w| w.open && w.app == app)
    }

    #[inline]
    pub const fn taskbar_pinned_mask(&self) -> u8 {
        self.taskbar_pinned_mask
    }

    /// 匯出所有已釘選程式之用戶自訂排序（忽略僅暫時開啟中之未釘選視窗，避免不必要的磁碟寫入）
    pub fn taskbar_pinned_order_wire(&self) -> ([u8; MAX_TASKBAR_ITEMS], u8) {
        let mut out = [0xFFu8; MAX_TASKBAR_ITEMS];
        let mut len = 0usize;
        for &app in &self.taskbar_order[..self.taskbar_order_len] {
            if self.is_app_pinned(app) && len < MAX_TASKBAR_ITEMS {
                let code = app as u8;
                if !out[..len].contains(&code) {
                    out[len] = code;
                    len += 1;
                }
            }
        }
        (out, len as u8)
    }

    /// 從硬碟持久化記錄還原工作列釘選遮罩與自訂排序
    pub fn apply_taskbar_persistence_state(
        &mut self,
        pinned_mask: u8,
        order: [u8; MAX_TASKBAR_ITEMS],
        order_len: u8,
        dirty: &mut DirtyRegionSet,
    ) {
        let valid_mask = pinned_mask & 0x3F;
        self.taskbar_pinned_mask = valid_mask;
        let mut next = [SystemAppId::Files; MAX_TASKBAR_ITEMS];
        let mut len = 0usize;
        let lim = (order_len as usize).min(MAX_TASKBAR_ITEMS);
        for &code in &order[..lim] {
            if let Some(app) = SystemAppId::from_u8(code) {
                if (self.is_app_pinned(app) || self.is_app_running(app))
                    && len < MAX_TASKBAR_ITEMS
                    && !next[..len].contains(&app)
                {
                    next[len] = app;
                    len += 1;
                }
            }
        }
        // 補回任何已釘選但未出現在 order 內的程式，確保釘選項目永不遺失
        for code in 0..6u8 {
            if let Some(app) = SystemAppId::from_u8(code) {
                if self.is_app_pinned(app) && len < MAX_TASKBAR_ITEMS && !next[..len].contains(&app)
                {
                    next[len] = app;
                    len += 1;
                }
            }
        }
        // 保留當前執行中的未釘選視窗
        for w in &self.windows {
            if w.open && len < MAX_TASKBAR_ITEMS && !next[..len].contains(&w.app) {
                next[len] = w.app;
                len += 1;
            }
        }
        self.taskbar_order = next;
        self.taskbar_order_len = len;
        dirty.mark_dirty(self.bottom_taskbar_rect());
        dirty.mark_full();
    }

    fn ensure_taskbar_order_contains(&mut self, app: SystemAppId) {
        if self.taskbar_order[..self.taskbar_order_len].contains(&app) {
            return;
        }
        if self.taskbar_order_len < MAX_TASKBAR_ITEMS {
            self.taskbar_order[self.taskbar_order_len] = app;
            self.taskbar_order_len += 1;
        }
    }

    fn prune_inactive_unpinned_taskbar_app(&mut self, app: SystemAppId) {
        if self.is_app_pinned(app) || self.is_app_running(app) {
            return;
        }
        if let Some(pos) = self.taskbar_order[..self.taskbar_order_len]
            .iter()
            .position(|&a| a == app)
        {
            let mut i = pos;
            while i + 1 < self.taskbar_order_len {
                self.taskbar_order[i] = self.taskbar_order[i + 1];
                i += 1;
            }
            self.taskbar_order_len -= 1;
        }
        if self.taskbar_ctx_menu.map(|m| m.app) == Some(app) {
            self.taskbar_ctx_menu = None;
        }
    }

    pub fn set_app_pinned(&mut self, app: SystemAppId, pinned: bool, dirty: &mut DirtyRegionSet) {
        let bit = 1u8 << (app as u8);
        if pinned {
            self.taskbar_pinned_mask |= bit;
            self.ensure_taskbar_order_contains(app);
        } else {
            self.taskbar_pinned_mask &= !bit;
            self.prune_inactive_unpinned_taskbar_app(app);
        }
        dirty.mark_dirty(self.bottom_taskbar_rect());
        dirty.mark_full();
    }

    pub fn toggle_app_pinned(&mut self, app: SystemAppId, dirty: &mut DirtyRegionSet) {
        self.set_app_pinned(app, !self.is_app_pinned(app), dirty);
    }

    pub fn close_all_windows_for_app(&mut self, app: SystemAppId, dirty: &mut DirtyRegionSet) {
        let ids: Vec<u32> = self
            .windows
            .iter()
            .filter(|w| w.open && w.app == app)
            .map(|w| w.window_id)
            .collect();
        for wid in ids {
            let _ = self.close_window(wid, dirty);
        }
    }

    /// 取得目前動態工作列應顯示之程式清單（保留用戶拖曳順序，即時包含所有已釘選與執行中程式）
    pub fn taskbar_items(&self) -> ([SystemAppId; MAX_TASKBAR_ITEMS], usize) {
        let mut out = [SystemAppId::Files; MAX_TASKBAR_ITEMS];
        let mut len = 0usize;
        let show_recents = self.settings_hub.taskbar_show_recents;
        for &app in &self.taskbar_order[..self.taskbar_order_len] {
            if (self.is_app_pinned(app) || (show_recents && self.is_app_running(app)))
                && len < MAX_TASKBAR_ITEMS
            {
                if !out[..len].contains(&app) {
                    out[len] = app;
                    len += 1;
                }
            }
        }
        if show_recents {
            for w in &self.windows {
                if w.open && len < MAX_TASKBAR_ITEMS && !out[..len].contains(&w.app) {
                    out[len] = w.app;
                    len += 1;
                }
            }
        }
        (out, len)
    }

    /// 將動態工作列中第 `from_vis_idx` 項移至 `to_vis_idx`（支援拖曳即時重排）
    pub fn reorder_taskbar_item(
        &mut self,
        from_vis_idx: usize,
        to_vis_idx: usize,
        dirty: &mut DirtyRegionSet,
    ) -> bool {
        let (items, len) = self.taskbar_items();
        if from_vis_idx >= len || to_vis_idx >= len || from_vis_idx == to_vis_idx {
            return false;
        }
        let mut next = items;
        let moved_app = next[from_vis_idx];
        if from_vis_idx < to_vis_idx {
            let mut i = from_vis_idx;
            while i < to_vis_idx {
                next[i] = next[i + 1];
                i += 1;
            }
        } else {
            let mut i = from_vis_idx;
            while i > to_vis_idx {
                next[i] = next[i - 1];
                i -= 1;
            }
        }
        next[to_vis_idx] = moved_app;
        self.taskbar_order = next;
        self.taskbar_order_len = len;
        dirty.mark_dirty(self.bottom_taskbar_rect());
        true
    }

    pub fn taskbar_app_pill_rect(&self, target_idx: usize) -> Rect {
        let (items, len) = self.taskbar_items();
        if target_idx >= len {
            return Rect::EMPTY;
        }
        let bot_bar = self.bottom_taskbar_rect();
        if bot_bar.h < 26 || bot_bar.w < 480 {
            return Rect::EMPTY;
        }
        let start_r = self.start_button_rect();
        let search_r = self.taskbar_search_rect();
        let mut tx = if search_r.is_empty() {
            start_r.right() + 14
        } else {
            search_r.right() + 14
        };
        let loc = self.locale();

        let ws_r = self.taskbar_workspace_pill_rect();
        let right_lim = if ws_r.is_empty() {
            bot_bar.right()
        } else {
            ws_r.x.saturating_sub(8)
        };
        for (idx, &app) in items[..len].iter().enumerate() {
            let title = tr(loc, app.title_key());
            let pill_w = measure_text_width(title, 1) + 44;
            if tx + pill_w + 12 >= right_lim {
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

    pub fn taskbar_pill_rect_for_app(&self, target_app: SystemAppId) -> Rect {
        let (items, len) = self.taskbar_items();
        if let Some(idx) = items[..len].iter().position(|&a| a == target_app) {
            self.taskbar_app_pill_rect(idx)
        } else {
            Rect::EMPTY
        }
    }

    fn taskbar_ctx_menu_labels(
        loc: LocaleId,
        pinned: bool,
        win_count: usize,
    ) -> (&'static str, &'static str, &'static str) {
        let multi = win_count >= 2;
        match loc {
            LocaleId::ZhHk => (
                if pinned { "從工作列取消釘選" } else { "釘選至工作列" },
                if win_count > 0 { "開啟新視窗" } else { "開啟應用程式" },
                if multi { "關閉全部視窗" } else { "關閉視窗" },
            ),
            LocaleId::ZhCn => (
                if pinned { "从任务栏取消固定" } else { "固定到任务栏" },
                if win_count > 0 { "打开新窗口" } else { "打开应用" },
                if multi { "关闭全部窗口" } else { "关闭窗口" },
            ),
            LocaleId::KoKr => (
                if pinned { "작업 표시줄에서 제거" } else { "작업 표시줄에 고정" },
                if win_count > 0 { "새 창 열기" } else { "앱 열기" },
                if multi { "모든 창 닫기" } else { "창 닫기" },
            ),
            LocaleId::JaJp => (
                if pinned { "タスクバーからピン留め解除" } else { "タスクバーにピン留め" },
                if win_count > 0 { "新しいウィンドウを開く" } else { "アプリを開く" },
                if multi { "すべてのウィンドウを閉じる" } else { "ウィンドウを閉じる" },
            ),
            LocaleId::EnUs => (
                if pinned { "Unpin from taskbar" } else { "Pin to taskbar" },
                if win_count > 0 { "Open new window" } else { "Open app" },
                if multi { "Close all windows" } else { "Close window" },
            ),
        }
    }

    fn taskbar_ctx_menu_item_count(&self, app: SystemAppId) -> usize {
        if self.window_count_for_app(app) > 0 { 3 } else { 2 }
    }

    fn taskbar_ctx_menu_rect(&self) -> Rect {
        let Some(menu) = self.taskbar_ctx_menu else {
            return Rect::EMPTY;
        };
        let bot_bar = self.bottom_taskbar_rect();
        let wcnt = self.window_count_for_app(menu.app);
        let (l0, l1, l2) = Self::taskbar_ctx_menu_labels(
            self.locale(),
            self.is_app_pinned(menu.app),
            wcnt,
        );
        let mut max_tw = measure_text_width(l0, 1).max(measure_text_width(l1, 1));
        if wcnt > 0 {
            max_tw = max_tw.max(measure_text_width(l2, 1));
        }
        let w = (max_tw + 34).max(172);
        let cnt = self.taskbar_ctx_menu_item_count(menu.app) as u32;
        let h = 10 + cnt * 29;
        let max_x = self.surface.width.saturating_sub(w + 8);
        let x = (menu.anchor_x.max(8) as u32).min(max_x);
        let y = bot_bar.y.saturating_sub(h + 8);
        Rect::new(x, y, w, h)
    }

    pub fn taskbar_ctx_menu_item_rect(&self, idx: usize) -> Rect {
        let Some(menu) = self.taskbar_ctx_menu else {
            return Rect::EMPTY;
        };
        let mr = self.taskbar_ctx_menu_rect();
        if mr.is_empty() || idx >= self.taskbar_ctx_menu_item_count(menu.app) {
            return Rect::EMPTY;
        }
        Rect::new(mr.x + 5, mr.y + 6 + (idx as u32) * 29, mr.w.saturating_sub(10), 27)
    }

    fn handle_taskbar_ctx_menu_click(&mut self, x: i32, y: i32, dirty: &mut DirtyRegionSet) -> bool {
        let Some(menu) = self.taskbar_ctx_menu else {
            return false;
        };
        let mr = self.taskbar_ctx_menu_rect();
        if !mr.contains_point(x, y) {
            self.taskbar_ctx_menu = None;
            dirty.mark_dirty(mr);
            dirty.mark_full();
            return false;
        }
        if self.taskbar_ctx_menu_item_rect(0).contains_point(x, y) {
            self.taskbar_ctx_menu = None;
            self.toggle_app_pinned(menu.app, dirty);
            return true;
        }
        if self.taskbar_ctx_menu_item_rect(1).contains_point(x, y) {
            self.taskbar_ctx_menu = None;
            let _ = self.launch_new_window(menu.app, dirty);
            dirty.mark_full();
            return true;
        }
        if self.taskbar_ctx_menu_item_rect(2).contains_point(x, y) {
            self.taskbar_ctx_menu = None;
            self.close_all_windows_for_app(menu.app, dirty);
            dirty.mark_full();
            return true;
        }
        self.taskbar_ctx_menu = None;
        dirty.mark_dirty(mr);
        true
    }

    #[inline]
    pub fn taskbar_preview_app(&self) -> Option<SystemAppId> {
        self.taskbar_preview_app
    }

    fn taskbar_preview_visible_limit(&self, cnt: usize) -> usize {
        if cnt <= 4 {
            cnt
        } else {
            let bot_y = self.bottom_taskbar_rect().y;
            let max_rows = (bot_y.saturating_sub(48) / 28).max(5) as usize;
            cnt.min(max_rows)
        }
    }

    pub fn taskbar_preview_panel_rect(&self) -> Rect {
        let Some(app) = self.taskbar_preview_app else {
            return Rect::EMPTY;
        };
        let cnt = self.window_count_for_app(app);
        if cnt == 0 || self.all_apps_open || self.taskbar_ctx_menu.is_some() {
            return Rect::EMPTY;
        }
        let bot_bar = self.bottom_taskbar_rect();
        let shown = self.taskbar_preview_visible_limit(cnt) as u32;
        let (panel_w, panel_h) = if cnt <= 4 {
            let card_w = 188u32;
            let card_h = 130u32;
            let gap = 10u32;
            let pad = 10u32;
            let w = (pad * 2 + shown * card_w + shown.saturating_sub(1) * gap)
                .min(self.surface.width.saturating_sub(16));
            (w, pad * 2 + card_h)
        } else {
            let pad = 8u32;
            let row_h = 26u32;
            let row_gap = 2u32;
            let w = 236u32.min(self.surface.width.saturating_sub(16));
            let h = pad * 2 + shown * row_h + shown.saturating_sub(1) * row_gap;
            (w, h)
        };
        let pill = self.taskbar_pill_rect_for_app(app);
        let center_x = if !pill.is_empty() {
            pill.x + pill.w / 2
        } else {
            self.surface.width / 2
        };
        let ideal_x = center_x.saturating_sub(panel_w / 2);
        let max_x = self.surface.width.saturating_sub(panel_w + 8);
        let x = ideal_x.max(8).min(max_x.max(8));
        let y = bot_bar.y.saturating_sub(panel_h + 10);
        Rect::new(x, y, panel_w, panel_h)
    }

    pub fn taskbar_preview_card_rect(&self, card_idx: usize) -> Rect {
        let panel = self.taskbar_preview_panel_rect();
        let Some(app) = self.taskbar_preview_app else {
            return Rect::EMPTY;
        };
        let cnt = self.window_count_for_app(app);
        let shown = self.taskbar_preview_visible_limit(cnt);
        if panel.is_empty() || card_idx >= shown {
            return Rect::EMPTY;
        }
        if cnt <= 4 {
            let pad = 10u32;
            let gap = 10u32;
            let card_h = panel.h.saturating_sub(pad * 2);
            let avail_w = panel.w.saturating_sub(pad * 2 + (shown.saturating_sub(1) as u32) * gap);
            let card_w = (avail_w / (shown as u32)).min(188);
            let cx = panel.x + pad + (card_idx as u32) * (card_w + gap);
            Rect::new(cx, panel.y + pad, card_w, card_h)
        } else {
            let pad = 8u32;
            let row_h = 26u32;
            let row_gap = 2u32;
            let ry = panel.y + pad + (card_idx as u32) * (row_h + row_gap);
            Rect::new(panel.x + pad, ry, panel.w.saturating_sub(pad * 2), row_h)
        }
    }

    pub fn taskbar_preview_card_close_rect(&self, card_idx: usize) -> Rect {
        let cr = self.taskbar_preview_card_rect(card_idx);
        if cr.is_empty() {
            return Rect::EMPTY;
        }
        Rect::new(cr.right().saturating_sub(24), cr.y + 4, 18, 18)
    }

    fn mark_preview_area_dirty(&self, dirty: &mut DirtyRegionSet) {
        let bot = self.bottom_taskbar_rect();
        dirty.mark_dirty(bot);
        let cur_panel = self.taskbar_preview_panel_rect();
        if !cur_panel.is_empty() {
            dirty.mark_dirty(Rect::new(
                cur_panel.x.saturating_sub(8),
                cur_panel.y.saturating_sub(8),
                cur_panel.w + 16,
                bot.y.saturating_sub(cur_panel.y.saturating_sub(8)),
            ));
        } else {
            dirty.mark_dirty(Rect::new(
                8,
                bot.y.saturating_sub(180),
                self.surface.width.saturating_sub(16),
                180,
            ));
        }
    }

    fn update_taskbar_preview_hover(&mut self, dirty: &mut DirtyRegionSet) {
        if self.all_apps_open
            || (self.dragging_win.is_some() || self.resizing_win.is_some())
            || self.dragging_icon.is_some()
            || self.dragging_taskbar.is_some()
            || self.taskbar_ctx_menu.is_some()
        {
            if self.taskbar_preview_app.is_some() {
                self.mark_preview_area_dirty(dirty);
                self.taskbar_preview_app = None;
                self.taskbar_preview_hover_wid = None;
            }
            return;
        }

        let x = self.cursor_x;
        let y = self.cursor_y;
        let prev_app = self.taskbar_preview_app;
        let prev_hov = self.taskbar_preview_hover_wid;

        let (items, len) = self.taskbar_items();
        for (idx, &app) in items[..len].iter().enumerate() {
            let pr = self.taskbar_app_pill_rect(idx);
            if pr.contains_point(x, y) {
                let next_app = if self.window_count_for_app(app) > 0 { Some(app) } else { None };
                if prev_app != next_app || prev_hov.is_some() {
                    self.mark_preview_area_dirty(dirty);
                    self.taskbar_preview_app = next_app;
                    self.taskbar_preview_hover_wid = None;
                    self.mark_preview_area_dirty(dirty);
                }
                return;
            }
        }

        if let Some(app) = self.taskbar_preview_app {
            let panel = self.taskbar_preview_panel_rect();
            let pill = self.taskbar_pill_rect_for_app(app);
            let bot_bar = self.bottom_taskbar_rect();
            let bridge_x = panel.x.min(pill.x);
            let bridge_right = panel.right().max(pill.right());
            let bridge = Rect::new(
                bridge_x,
                panel.y,
                bridge_right.saturating_sub(bridge_x),
                bot_bar.bottom().saturating_sub(panel.y),
            );
            if !panel.is_empty() && (panel.contains_point(x, y) || bridge.contains_point(x, y)) {
                let wins = self.open_windows_for_app(app);
                let shown = self.taskbar_preview_visible_limit(wins.len());
                let mut new_hov = None;
                for i in 0..shown {
                    if self.taskbar_preview_card_rect(i).contains_point(x, y) {
                        new_hov = Some(wins[i].window_id);
                        break;
                    }
                }
                if prev_hov != new_hov {
                    self.taskbar_preview_hover_wid = new_hov;
                    dirty.mark_dirty(Rect::new(
                        panel.x.saturating_sub(4),
                        panel.y.saturating_sub(4),
                        panel.w + 8,
                        panel.h + 8,
                    ));
                }
                return;
            }
            self.mark_preview_area_dirty(dirty);
            self.taskbar_preview_app = None;
            self.taskbar_preview_hover_wid = None;
        }
    }

    fn handle_taskbar_preview_click(&mut self, x: i32, y: i32, dirty: &mut DirtyRegionSet) -> bool {
        let Some(app) = self.taskbar_preview_app else {
            return false;
        };
        let panel = self.taskbar_preview_panel_rect();
        if panel.is_empty() || !panel.contains_point(x, y) {
            let pill = self.taskbar_pill_rect_for_app(app);
            if !pill.contains_point(x, y) {
                self.mark_preview_area_dirty(dirty);
                self.taskbar_preview_app = None;
                self.taskbar_preview_hover_wid = None;
            }
            return false;
        }
        let wins = self.open_windows_for_app(app);
        let shown = self.taskbar_preview_visible_limit(wins.len());
        for i in 0..shown {
            if self.taskbar_preview_card_close_rect(i).contains_point(x, y) {
                let wid = wins[i].window_id;
                self.mark_preview_area_dirty(dirty);
                let _ = self.close_window(wid, dirty);
                if self.window_count_for_app(app) == 0 {
                    self.taskbar_preview_app = None;
                    self.taskbar_preview_hover_wid = None;
                }
                dirty.mark_full();
                return true;
            }
            if self.taskbar_preview_card_rect(i).contains_point(x, y) {
                let wid = wins[i].window_id;
                self.mark_preview_area_dirty(dirty);
                self.taskbar_preview_app = None;
                self.taskbar_preview_hover_wid = None;
                let _ = self.focus_window_by_id(wid, dirty);
                return true;
            }
        }
        true
    }

    fn start_item_label(&self, kind: StartMenuItemKind, loc: LocaleId) -> &str {
        match kind {
            StartMenuItemKind::System(app) => tr(loc, app.title_key()),
            StartMenuItemKind::RegistryExternal(ridx) => self.app_registry.entries()[ridx].display_name(loc),
            StartMenuItemKind::ManualExternal(eslot) => self.external_apps[eslot].name_str(),
        }
    }

    fn compute_start_menu_cards(
        &self,
        x0: u32,
        w: u32,
        pad_x: u32,
        grid_top: u32,
        grid_h: u32,
        gap: u32,
        dx: i32,
    ) -> Vec<StartMenuCardLayout> {
        if grid_h < 120 {
            return Vec::new();
        }
        let loc = self.locale();

        // 1. 收集所有獨立程式（手動註冊外部 App + `/apps/*.lba` 中非資料夾程式），依當前語系拆成獨立字母／筆劃／五十音／初聲分組
        let mut standalone_entries: Vec<(StartBucketKey, StartMenuItemKind)> = Vec::new();
        for eslot in 0..self.external_apps.len() {
            let from_m = self.external_from_manifest.get(eslot).copied().unwrap_or(false);
            if self.external_apps[eslot].active && !from_m {
                let kind = StartMenuItemKind::ManualExternal(eslot);
                let bkt = Self::start_bucket_for_label(loc, self.start_item_label(kind, loc));
                standalone_entries.push((bkt, kind));
            }
        }
        for (ridx, entry) in self.app_registry.entries().iter().enumerate() {
            if entry.group == AppGroupKind::Standalone {
                let kind = match entry.system_app {
                    Some(app) => StartMenuItemKind::System(app),
                    None => StartMenuItemKind::RegistryExternal(ridx),
                };
                let bkt = Self::start_bucket_for_label(loc, self.start_item_label(kind, loc));
                standalone_entries.push((bkt, kind));
            }
        }
        standalone_entries.sort_by(|a, b| {
            let ord = a.0.sort_tuple().cmp(&b.0.sort_tuple());
            if ord != core::cmp::Ordering::Equal {
                return ord;
            }
            Self::win81_label_cmp(
                loc,
                self.start_item_label(a.1, loc),
                self.start_item_label(b.1, loc),
            )
        });

        let mut groups: Vec<(StartBucketKey, Vec<StartMenuItemKind>)> = Vec::new();
        for (bkt, item) in standalone_entries {
            if let Some(last) = groups.last_mut() {
                if last.0 == bkt {
                    last.1.push(item);
                    continue;
                }
            }
            groups.push((bkt, vec![item]));
        }

        // 2. 資料夾分組卡片排在所有獨立分組卡片之後（0 = 系統工具, 1 = 安全與防護），同樣支援外部 Manifest 歸入資料夾
        for (folder_idx, target_group) in [
            (0usize, AppGroupKind::SystemTools),
            (1usize, AppGroupKind::Security),
        ] {
            let mut fitems: Vec<StartMenuItemKind> = Vec::new();
            let (sorted_apps, app_n) = self.start_sorted_folder_apps(folder_idx);
            for &app in &sorted_apps[..app_n] {
                fitems.push(StartMenuItemKind::System(app));
            }
            for (ridx, entry) in self.app_registry.entries().iter().enumerate() {
                if entry.system_app.is_none() && entry.group == target_group {
                    fitems.push(StartMenuItemKind::RegistryExternal(ridx));
                }
            }
            fitems.sort_by(|&a, &b| {
                Self::win81_label_cmp(
                    loc,
                    self.start_item_label(a, loc),
                    self.start_item_label(b, loc),
                )
            });
            if !fitems.is_empty() {
                groups.push((StartBucketKey::Folder(folder_idx as u8), fitems));
            }
        }

        // 3. 多欄垂直流式排列：自上而下按實際內容高度堆疊玻璃卡片，到底部自動換至右方下一欄
        let col_w = ((w.saturating_sub(pad_x * 2 + gap * 3)) / 4).clamp(210, 268);
        let v_gap: u32 = 12;
        let hdr_h: u32 = 42;
        let row_step: u32 = 36;
        let pad_bottom: u32 = 10;
        let max_rows_per_col = ((grid_h.saturating_sub(hdr_h + pad_bottom)) / row_step).max(1) as usize;
        let slide_offset = lerp_i32_q16(40, 0, self.enter_progress_q16).max(0) as u32;

        let mut cards = Vec::with_capacity(groups.len());
        let mut col_idx: u32 = 0;
        let mut cur_y: u32 = grid_top;

        for (bucket, all_items) in groups {
            let mut offset = 0usize;
            while offset < all_items.len() {
                let take = (all_items.len() - offset).min(max_rows_per_col);
                let chunk = &all_items[offset..offset + take];
                let card_h = hdr_h + (chunk.len() as u32) * row_step + pad_bottom;

                if cur_y > grid_top && cur_y.saturating_add(card_h) > grid_top.saturating_add(grid_h) {
                    col_idx += 1;
                    cur_y = grid_top;
                }

                let stagger = col_idx * (slide_offset / 3);
                let raw_cx = (x0 + pad_x + col_idx * (col_w + gap) + slide_offset + stagger) as i32 + dx;
                if raw_cx + (col_w as i32) > (x0 as i32) + 8 && raw_cx < (x0 + w) as i32 {
                    let cx = raw_cx.max(x0 as i32) as u32;
                    let clipped_w = (x0 + w).saturating_sub(cx).min(col_w);
                    if clipped_w >= 80 {
                        let card_rect = Rect::new(cx, cur_y, clipped_w, card_h);
                        let mut placed_items = Vec::with_capacity(chunk.len());
                        for (ri, &item) in chunk.iter().enumerate() {
                            let iy = cur_y + hdr_h + (ri as u32) * row_step;
                            let row_r = Rect::new(
                                cx + 10,
                                iy.saturating_sub(2),
                                clipped_w.saturating_sub(20),
                                32,
                            );
                            placed_items.push((item, row_r));
                        }
                        cards.push(StartMenuCardLayout {
                            bucket,
                            col_idx,
                            card_rect,
                            items: placed_items,
                        });
                    }
                }

                cur_y = cur_y.saturating_add(card_h + v_gap);
                offset += take;
            }
        }
        cards
    }

    fn compute_start_menu_cards_default(&self) -> Vec<StartMenuCardLayout> {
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
        let tab_dx = -((self.tab_slide_spring.position_px().clamp(0, 1000) * 88) / 1000)
            - self.scroll_x_spring.position_px();
        self.compute_start_menu_cards(x0, w, pad_x, grid_top, grid_h, gap, tab_dx)
    }

    /// 取得當前 Start Menu 所有卡片之分組標題順序（供驗證獨立字母／筆劃分組與資料夾分組排序）
    pub fn start_menu_group_headers(&self) -> Vec<&'static str> {
        let loc = self.locale();
        self.compute_start_menu_cards_default()
            .into_iter()
            .map(|c| c.bucket.header_label(loc))
            .collect()
    }

    pub fn all_apps_builtin_item_rect(&self, app: SystemAppId) -> Rect {
        for card in self.compute_start_menu_cards_default() {
            for (kind, r) in card.items {
                if kind == StartMenuItemKind::System(app) {
                    return r;
                }
            }
        }
        Rect::EMPTY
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
        if open {
            self.close_top_menu(dirty);
            self.close_system_menu(dirty);
            self.close_ime_menu(dirty);
        }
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

    // =========================================================================
    // 切片 3：App ↔ Shell 全域選單列協議、頂欄真實下拉選單與系統剪貼簿基礎
    // =========================================================================

    const CMD_FILE_NEW_WINDOW: u16 = 0x1001;
    const CMD_FILE_NEW_FOLDER: u16 = 0x1002;
    const CMD_FILE_NEW_DOC: u16 = 0x1003;
    const CMD_FILE_CLOSE_WINDOW: u16 = 0x1004;
    const CMD_FILE_CLOSE_ALL: u16 = 0x1005;

    const CMD_EDIT_COPY: u16 = 0x2001;
    const CMD_EDIT_PASTE: u16 = 0x2002;
    const CMD_EDIT_CLEAR_TERM: u16 = 0x2003;
    const CMD_EDIT_CLIP_INFO: u16 = 0x2004;

    const CMD_VIEW_GRID: u16 = 0x3001;
    const CMD_VIEW_LIST: u16 = 0x3002;
    const CMD_VIEW_REFRESH: u16 = 0x3003;
    const CMD_VIEW_START_MENU: u16 = 0x3004;

    const CMD_WIN_MINIMIZE: u16 = 0x4001;
    const CMD_WIN_MAXIMIZE: u16 = 0x4002;
    const CMD_WIN_FOCUS_BASE: u16 = 0x4100; // + slot index

    const CMD_HELP_TERMINAL: u16 = 0x5001;
    const CMD_HELP_ABOUT: u16 = 0x5002;

    #[inline]
    pub fn clipboard_str(&self) -> &str {
        core::str::from_utf8(&self.clipboard).unwrap_or("")
    }

    pub fn set_clipboard(&mut self, text: &str) {
        let cap = self.quota_budget().clipboard_max_bytes;
        let mut take = text.len().min(cap);
        while take > 0 && !text.is_char_boundary(take) {
            take -= 1;
        }
        for b in self.clipboard.iter_mut() {
            *b = core::hint::black_box(0u8);
        }
        self.clipboard.clear();
        self.clipboard.extend_from_slice(&text.as_bytes()[..take]);
        self.clipboard_seq = self.clipboard_seq.wrapping_add(1).max(1);
    }

    pub const fn clipboard_seq(&self) -> u32 {
        self.clipboard_seq
    }

    #[inline]
    pub fn active_top_menu_index(&self) -> Option<usize> {
        self.active_top_menu_idx
    }

    pub fn take_pending_menu_command(&mut self) -> Option<GlobalMenuCommandInvoke> {
        if self.pending_menu_commands.is_empty() {
            None
        } else {
            Some(self.pending_menu_commands.remove(0))
        }
    }

    pub fn top_menubar_item_count(&self) -> usize {
        if let Some(ref ext) = self.custom_hoisted_menu {
            (ext.item_count as usize).min(abi::ipc_proto::MAX_HOISTED_MENU_ITEMS)
        } else {
            5
        }
    }

    pub fn top_menubar_item_label(&self, idx: usize) -> &str {
        if let Some(ref ext) = self.custom_hoisted_menu {
            return ext
                .items
                .get(idx)
                .map(|it| it.label_str())
                .unwrap_or("");
        }
        let loc = self.locale();
        match idx {
            0 => tr(loc, TextKey::MenuFile),
            1 => tr(loc, TextKey::MenuEdit),
            2 => tr(loc, TextKey::MenuView),
            3 => tr(loc, TextKey::MenuWindow),
            4 => tr(loc, TextKey::MenuHelp),
            _ => "",
        }
    }

    pub fn top_menubar_item_rect(&self, target_idx: usize) -> Rect {
        let bar = self.top_menubar_rect();
        if bar.is_empty() || bar.h < 22 || bar.w < 480 {
            return Rect::EMPTY;
        }
        let cnt = self.top_menubar_item_count();
        if target_idx >= cnt {
            return Rect::EMPTY;
        }
        let loc = self.locale();
        let anchor_x = self.menubar_right_tray_anchor_x();
        let tray_span = if self.settings_hub.menubar_show_control_center { 106 } else { 40 };
        let right_tray_left = anchor_x.saturating_sub(tray_span);

        let mut mx = bar.x + 38;
        let ctx_title = self.active_menubar_title();
        mx += measure_text_width(ctx_title, 1) + 12;

        if let Some(ref ext) = self.custom_hoisted_menu {
            let b_key = match ext.origin {
                AppPersonalityOrigin::NativeLiberate => TextKey::BadgeNative,
                AppPersonalityOrigin::WindowsPe32Plus => TextKey::BadgeWin32,
                AppPersonalityOrigin::LinuxElf64 => TextKey::BadgeLinux,
                AppPersonalityOrigin::ClassicMac68k => TextKey::BadgeMac68k,
            };
            let bw = measure_text_width(tr(loc, b_key), 1) + 12;
            mx += bw + 12;
        } else if self.focused_window().is_some() {
            let bw = measure_text_width(tr(loc, TextKey::BadgeNative), 1) + 12;
            mx += bw + 12;
        } else {
            mx += 4;
        }

        for i in 0..cnt {
            let lbl = self.top_menubar_item_label(i);
            let lw = measure_text_width(lbl, 1);
            let pill_w = lw + 16;
            if mx + pill_w >= right_tray_left {
                return Rect::EMPTY;
            }
            let r = Rect::new(mx, bar.y + 3, pill_w, bar.h.saturating_sub(6));
            if i == target_idx {
                return r;
            }
            mx += pill_w + 4;
        }
        Rect::EMPTY
    }

    fn resolve_top_menu_subitems(&self, top_idx: usize) -> Vec<MenuSubItem> {
        if let Some(ref ext) = self.custom_hoisted_menu {
            let cnt = (ext.item_count as usize).min(abi::ipc_proto::MAX_HOISTED_MENU_ITEMS);
            if top_idx >= cnt {
                return Vec::new();
            }
            let top = &ext.items[top_idx];
            let subs = top.subitems_slice();
            if !subs.is_empty() {
                return subs.to_vec();
            }
            return vec![MenuSubItem::new(top.command_id, top.label_str(), "")];
        }

        let loc = self.locale();
        let focused = self.focused_window().copied();
        let focused_app = focused.map(|w| w.app);
        let any_open = self.windows.iter().any(|w| w.open);
        let t = |hk: &'static str,
                 cn: &'static str,
                 ja: &'static str,
                 ko: &'static str,
                 en: &'static str|
         -> &'static str {
            match loc {
                LocaleId::ZhHk => hk,
                LocaleId::ZhCn => cn,
                LocaleId::JaJp => ja,
                LocaleId::KoKr => ko,
                LocaleId::EnUs => en,
            }
        };

        let mut out = Vec::with_capacity(6);
        match top_idx {
            // 0: 檔案 (File)
            0 => {
                out.push(MenuSubItem::new(
                    Self::CMD_FILE_NEW_WINDOW,
                    t("新增視窗", "新建窗口", "新規ウィンドウ", "새 창", "New Window"),
                    "Ctrl+N",
                ));
                if focused_app == Some(SystemAppId::Files) {
                    out.push(MenuSubItem::new(
                        Self::CMD_FILE_NEW_FOLDER,
                        t("新增資料夾", "新建文件夹", "新規フォルダ", "새 폴더", "New Folder"),
                        "",
                    ));
                    out.push(MenuSubItem::new(
                        Self::CMD_FILE_NEW_DOC,
                        t("新增文字檔", "新建文本文档", "新規テキスト", "새 문서", "New Note"),
                        "",
                    ));
                }
                out.push(MenuSubItem::separator());
                out.push(MenuSubItem::with_state(
                    Self::CMD_FILE_CLOSE_WINDOW,
                    t("關閉目前視窗", "关闭当前窗口", "ウィンドウを閉じる", "현재 창 닫기", "Close Window"),
                    "Ctrl+W",
                    focused.is_some(),
                    false,
                ));
                out.push(MenuSubItem::with_state(
                    Self::CMD_FILE_CLOSE_ALL,
                    t("關閉所有視窗", "关闭所有窗口", "すべて閉じる", "모든 창 닫기", "Close All"),
                    "",
                    any_open,
                    false,
                ));
            }
            // 1: 編輯 (Edit)
            1 => {
                let can_copy = matches!(
                    focused_app,
                    Some(SystemAppId::TextViewer | SystemAppId::Files | SystemAppId::Terminal)
                );
                let can_paste = focused_app == Some(SystemAppId::Terminal) && !self.clipboard.is_empty();
                let can_clear = focused_app == Some(SystemAppId::Terminal);
                out.push(MenuSubItem::with_state(
                    Self::CMD_EDIT_COPY,
                    t("複製", "复制", "コピー", "복사", "Copy"),
                    "Ctrl+C",
                    can_copy,
                    false,
                ));
                out.push(MenuSubItem::with_state(
                    Self::CMD_EDIT_PASTE,
                    t("貼上至終端機", "粘贴到终端", "端末へ貼付", "터미널에 붙여넣기", "Paste to Term"),
                    "Ctrl+V",
                    can_paste,
                    false,
                ));
                out.push(MenuSubItem::separator());
                out.push(MenuSubItem::with_state(
                    Self::CMD_EDIT_CLEAR_TERM,
                    t("清除終端機", "清空终端", "端末をクリア", "터미널 지우기", "Clear Terminal"),
                    "",
                    can_clear,
                    false,
                ));
                let clip_lbl = if self.clipboard.is_empty() {
                    t("剪貼簿：空白", "剪贴板：空", "クリップボード：空", "클립보드: 비어 있음", "Clipboard: Empty")
                } else {
                    t("剪貼簿：已就緒", "剪贴板：已就绪", "クリップボード：保存済", "클립보드: 준비됨", "Clipboard: Ready")
                };
                out.push(MenuSubItem::with_state(
                    Self::CMD_EDIT_CLIP_INFO,
                    clip_lbl,
                    "",
                    false,
                    !self.clipboard.is_empty(),
                ));
            }
            // 2: 檢視 (View)
            2 => {
                let in_files = focused_app == Some(SystemAppId::Files);
                let vm = self.files_slots[self.active_files_slot].view_mode;
                out.push(MenuSubItem::with_state(
                    Self::CMD_VIEW_GRID,
                    t("格網圖示檢視", "网格图标视图", "アイコン表示", "아이콘 보기", "Icon Grid View"),
                    "",
                    in_files,
                    in_files && vm == ExplorerViewMode::Grid,
                ));
                out.push(MenuSubItem::with_state(
                    Self::CMD_VIEW_LIST,
                    t("詳細清單檢視", "详细列表视图", "リスト表示", "목록 보기", "List View"),
                    "",
                    in_files,
                    in_files && vm == ExplorerViewMode::List,
                ));
                out.push(MenuSubItem::with_state(
                    Self::CMD_VIEW_REFRESH,
                    t("重新整理目錄", "刷新目录", "再読み込み", "새로 고침", "Refresh Folder"),
                    "F5",
                    in_files,
                    false,
                ));
                out.push(MenuSubItem::separator());
                out.push(MenuSubItem::with_state(
                    Self::CMD_VIEW_START_MENU,
                    t("所有應用程式", "所有应用程序", "すべてのアプリ", "모든 앱 보기", "All Apps Screen"),
                    "",
                    true,
                    self.all_apps_open,
                ));
            }
            // 3: 視窗 (Window)
            3 => {
                let has_focus = focused.is_some();
                let is_max = focused.map(|w| w.maximized).unwrap_or(false);
                out.push(MenuSubItem::with_state(
                    Self::CMD_WIN_MINIMIZE,
                    t("縮小視窗", "最小化窗口", "最小化", "최소화", "Minimize"),
                    "",
                    has_focus,
                    false,
                ));
                out.push(MenuSubItem::with_state(
                    Self::CMD_WIN_MAXIMIZE,
                    if is_max {
                        t("還原視窗大小", "还原窗口大小", "元のサイズ", "이전 크기로", "Restore Size")
                    } else {
                        t("放大至滿版", "最大化窗口", "最大化", "최대화", "Zoom Window")
                    },
                    "",
                    has_focus,
                    is_max,
                ));
                let mut listed = 0usize;
                for (slot, w) in self.windows.iter().enumerate() {
                    if !w.open || listed >= 3 {
                        continue;
                    }
                    if listed == 0 {
                        out.push(MenuSubItem::separator());
                    }
                    let is_cur = focused.map(|fw| fw.window_id == w.window_id).unwrap_or(false);
                    out.push(MenuSubItem::with_state(
                        Self::CMD_WIN_FOCUS_BASE.saturating_add(slot as u16),
                        tr(loc, w.app.title_key()),
                        "",
                        true,
                        is_cur,
                    ));
                    listed += 1;
                }
            }
            // 4: 說明 (Help)
            _ => {
                out.push(MenuSubItem::new(
                    Self::CMD_HELP_TERMINAL,
                    t("終端機指令說明", "终端命令帮助", "端末コマンドヘルプ", "터미널 명령 도움말", "Terminal Help"),
                    "",
                ));
                out.push(MenuSubItem::separator());
                out.push(MenuSubItem::new(
                    Self::CMD_HELP_ABOUT,
                    t("關於 Liberate", "关于 Liberate", "Liberate について", "Liberate 정보", "About Liberate"),
                    "",
                ));
            }
        }
        out
    }

    pub fn top_menu_dropdown_rect(&self) -> Rect {
        let Some(top_idx) = self.active_top_menu_idx else {
            return Rect::EMPTY;
        };
        if !self.is_top_menubar_visible() {
            return Rect::EMPTY;
        }
        let anchor = self.top_menubar_item_rect(top_idx);
        if anchor.is_empty() {
            return Rect::EMPTY;
        }
        let items = &self.active_top_menu_items;
        if items.is_empty() {
            return Rect::EMPTY;
        }
        let mut h = 12u32;
        let mut max_w = 196u32;
        for it in items {
            if it.is_separator() {
                h += 9;
            } else {
                h += 28;
                let lw = measure_text_width(it.label_str(), 1);
                let sw = if it.shortcut_str().is_empty() {
                    0
                } else {
                    measure_text_width(it.shortcut_str(), 1) + 18
                };
                max_w = max_w.max(lw + sw + 44);
            }
        }
        let w = max_w.min(276);
        let max_x = self.surface.width.saturating_sub(w + 8);
        let x = anchor.x.min(max_x);
        let y = self.top_menubar_rect().bottom() + 4;
        Rect::new(x, y, w, h)
    }

    pub fn top_menu_subitem_rect(&self, sub_idx: usize) -> Rect {
        if self.active_top_menu_idx.is_none() {
            return Rect::EMPTY;
        }
        let m = self.top_menu_dropdown_rect();
        if m.is_empty() {
            return Rect::EMPTY;
        }
        let items = &self.active_top_menu_items;
        if sub_idx >= items.len() || items[sub_idx].is_separator() {
            return Rect::EMPTY;
        }
        let mut y = m.y + 6;
        for (i, it) in items.iter().enumerate() {
            if it.is_separator() {
                y += 9;
            } else {
                if i == sub_idx {
                    return Rect::new(m.x + 6, y, m.w.saturating_sub(12), 26);
                }
                y += 28;
            }
        }
        Rect::EMPTY
    }

    pub fn close_top_menu(&mut self, dirty: &mut DirtyRegionSet) {
        if self.active_top_menu_idx.is_some() {
            let prev = self.top_menu_dropdown_rect();
            self.active_top_menu_idx = None;
            self.active_top_menu_items.clear();
            self.top_menu_spring.snap_to(0);
            if !prev.is_empty() {
                dirty.mark_dirty(Rect::new(
                    prev.x.saturating_sub(14),
                    prev.y.saturating_sub(6),
                    prev.w + 28,
                    prev.h + 24,
                ));
            }
            if self.is_top_menubar_visible() {
                dirty.mark_dirty(self.top_menubar_rect());
            }
        }
    }

    pub fn open_top_menu(&mut self, idx: usize, animate: bool, dirty: &mut DirtyRegionSet) {
        if idx >= self.top_menubar_item_count() || !self.is_top_menubar_visible() {
            return;
        }
        let prev = self.top_menu_dropdown_rect();
        self.close_system_menu(dirty);
        self.close_ime_menu(dirty);
        self.close_d1_menubar_panels(dirty);
        self.active_top_menu_idx = Some(idx);
        self.active_top_menu_items = self.resolve_top_menu_subitems(idx);
        if animate && self.vfx.animations {
            self.top_menu_spring.snap_to(0);
            self.top_menu_spring.set_target(1000);
        } else {
            self.top_menu_spring.snap_to(1000);
        }
        if !prev.is_empty() {
            dirty.mark_dirty(Rect::new(
                prev.x.saturating_sub(14),
                prev.y.saturating_sub(6),
                prev.w + 28,
                prev.h + 24,
            ));
        }
        let next = self.top_menu_dropdown_rect();
        if !next.is_empty() {
            dirty.mark_dirty(Rect::new(
                next.x.saturating_sub(14),
                next.y.saturating_sub(6),
                next.w + 28,
                next.h + 24,
            ));
        }
        dirty.mark_dirty(self.top_menubar_rect());
    }

    /// 任一頂欄選單展開時，滑鼠橫掃經過其他頂欄選單會無縫自動切換（macOS 行為）
    fn handle_menubar_pointer_sweep(&mut self, dirty: &mut DirtyRegionSet) {
        if !self.is_top_menubar_visible() {
            return;
        }
        if !self.system_menu_open
            && !self.ime_menu_open
            && self.active_top_menu_idx.is_none()
            && !self.app_title_menu_open
            && !self.control_center_open
            && !self.notif_center_open
        {
            return;
        }
        let bar = self.top_menubar_rect();
        if !bar.contains_point(self.cursor_x, self.cursor_y) {
            return;
        }
        if self.menubar_liberate_logo_rect().contains_point(self.cursor_x, self.cursor_y) {
            if !self.system_menu_open {
                self.close_top_menu(dirty);
                self.close_ime_menu(dirty);
                self.close_d1_menubar_panels(dirty);
                self.system_menu_open = true;
                if self.vfx.animations {
                    self.system_menu_spring.snap_to(0);
                    self.system_menu_spring.set_target(1000);
                } else {
                    self.system_menu_spring.snap_to(1000);
                }
                dirty.mark_dirty(bar);
                let r = self.system_menu_dropdown_rect();
                dirty.mark_dirty(Rect::new(r.x.saturating_sub(14), r.y.saturating_sub(6), r.w + 28, r.h + 24));
            }
            return;
        }
        if self.menubar_app_title_rect().contains_point(self.cursor_x, self.cursor_y) {
            if !self.app_title_menu_open {
                self.set_app_title_menu_open(true, false, dirty);
            }
            return;
        }
        if self.menubar_control_center_rect().contains_point(self.cursor_x, self.cursor_y) {
            if !self.control_center_open {
                self.set_control_center_open(true, false, dirty);
            }
            return;
        }
        if self.menubar_clock_rect().contains_point(self.cursor_x, self.cursor_y) {
            if !self.notif_center_open {
                self.set_notif_center_open(true, false, dirty);
            }
            return;
        }
        if self.menubar_input_method_pill_rect().contains_point(self.cursor_x, self.cursor_y) {
            if !self.ime_menu_open {
                self.set_ime_menu_open(true, dirty);
            }
            return;
        }
        let cnt = self.top_menubar_item_count();
        for idx in 0..cnt {
            if self.top_menubar_item_rect(idx).contains_point(self.cursor_x, self.cursor_y) {
                if self.active_top_menu_idx != Some(idx) {
                    self.open_top_menu(idx, false, dirty);
                }
                return;
            }
        }
    }

    fn execute_top_menu_command(&mut self, cmd_id: u16, dirty: &mut DirtyRegionSet) {
        if let Some(ext) = self.custom_hoisted_menu {
            self.pending_menu_commands.push(GlobalMenuCommandInvoke {
                window_id: ext.window_id,
                command_id: cmd_id,
            });
            dirty.mark_full();
            return;
        }

        let focused = self.focused_window().copied();
        match cmd_id {
            Self::CMD_FILE_NEW_WINDOW => {
                let target_app = match focused.map(|w| w.app) {
                    Some(SystemAppId::Terminal) => SystemAppId::Terminal,
                    Some(SystemAppId::Files) => SystemAppId::Files,
                    _ => SystemAppId::Files,
                };
                let _ = self.launch_new_window(target_app, dirty);
            }
            Self::CMD_FILE_NEW_FOLDER => {
                if focused.map(|w| w.app) == Some(SystemAppId::Files) {
                    let cwd = self.files_slots[self.active_files_slot].cwd_str();
                    let next_num = self.files_slots[self.active_files_slot].entries.len() + 1;
                    let mut path = alloc::string::String::from(cwd);
                    if !path.ends_with('/') {
                        path.push('/');
                    }
                    let _ = core::fmt::Write::write_fmt(&mut path, format_args!("folder_{}", next_num));
                    self.submit_vfs_request(
                        VfsShellRequest::new(VfsShellOp::MakeDir, &path, &[]),
                        dirty,
                    );
                }
            }
            Self::CMD_FILE_NEW_DOC => {
                if focused.map(|w| w.app) == Some(SystemAppId::Files) {
                    let cwd = self.files_slots[self.active_files_slot].cwd_str();
                    let next_num = self.files_slots[self.active_files_slot].entries.len() + 1;
                    let mut path = alloc::string::String::from(cwd);
                    if !path.ends_with('/') {
                        path.push('/');
                    }
                    let _ = core::fmt::Write::write_fmt(&mut path, format_args!("note_{}.txt", next_num));
                    self.submit_vfs_request(
                        VfsShellRequest::new(
                            VfsShellOp::WriteFile,
                            &path,
                            b"Created from Liberate Global Menu Bar\n",
                        ),
                        dirty,
                    );
                }
            }
            Self::CMD_FILE_CLOSE_WINDOW => {
                if let Some(fw) = focused {
                    let _ = self.close_window(fw.window_id, dirty);
                }
            }
            Self::CMD_FILE_CLOSE_ALL => {
                let ids: Vec<u32> = self
                    .windows
                    .iter()
                    .filter(|w| w.open)
                    .map(|w| w.window_id)
                    .collect();
                for wid in ids {
                    let _ = self.close_window(wid, dirty);
                }
            }
            Self::CMD_EDIT_COPY => {
                match focused.map(|w| w.app) {
                    Some(SystemAppId::TextViewer) => {
                        let txt = alloc::string::String::from(
                            self.viewers[self.active_viewer_slot].content_str(),
                        );
                        self.set_clipboard(&txt);
                    }
                    Some(SystemAppId::Files) => {
                        let fi = self.active_files_slot;
                        let copied = if let Some(sel) = self.files_slots[fi].selected_idx {
                            if sel < self.files_slots[fi].entries.len() {
                                let cwd = self.files_slots[fi].cwd_str();
                                let name = self.files_slots[fi].entries[sel].name_str();
                                let mut s = alloc::string::String::from(cwd);
                                if !s.ends_with('/') {
                                    s.push('/');
                                }
                                s.push_str(name);
                                s
                            } else {
                                alloc::string::String::from(self.files_slots[fi].cwd_str())
                            }
                        } else {
                            alloc::string::String::from(self.files_slots[fi].cwd_str())
                        };
                        self.set_clipboard(&copied);
                    }
                    Some(SystemAppId::Terminal) => {
                        let ti = self.active_term_slot;
                        let s = if !self.terminals[ti].input_str().is_empty() {
                            alloc::string::String::from(self.terminals[ti].input_str())
                        } else {
                            alloc::string::String::from(self.terminals[ti].last_line_str())
                        };
                        self.set_clipboard(&s);
                    }
                    _ => {}
                }
                dirty.mark_full();
            }
            Self::CMD_EDIT_PASTE => {
                if focused.map(|w| w.app) == Some(SystemAppId::Terminal) && !self.clipboard.is_empty() {
                    let clip = alloc::string::String::from(self.clipboard_str());
                    let ti = self.active_term_slot;
                    let _ = self.terminals[ti].paste_str(&clip);
                    dirty.mark_full();
                }
            }
            Self::CMD_EDIT_CLEAR_TERM => {
                if focused.map(|w| w.app) == Some(SystemAppId::Terminal) {
                    let ti = self.active_term_slot;
                    let _ = self.terminals[ti].clear_input();
                    self.terminals[ti].clear_output();
                    dirty.mark_full();
                }
            }
            Self::CMD_VIEW_GRID => {
                if focused.map(|w| w.app) == Some(SystemAppId::Files) {
                    let fi = self.active_files_slot;
                    self.files_slots[fi].view_mode = ExplorerViewMode::Grid;
                    self.refresh_files_motion_targets(true);
                    dirty.mark_full();
                }
            }
            Self::CMD_VIEW_LIST => {
                if focused.map(|w| w.app) == Some(SystemAppId::Files) {
                    let fi = self.active_files_slot;
                    self.files_slots[fi].view_mode = ExplorerViewMode::List;
                    self.refresh_files_motion_targets(true);
                    dirty.mark_full();
                }
            }
            Self::CMD_VIEW_REFRESH => {
                if focused.map(|w| w.app) == Some(SystemAppId::Files) {
                    let cwd = alloc::string::String::from(
                        self.files_slots[self.active_files_slot].cwd_str(),
                    );
                    self.submit_vfs_request(
                        VfsShellRequest::new(VfsShellOp::ListDir, &cwd, &[]),
                        dirty,
                    );
                }
            }
            Self::CMD_VIEW_START_MENU => {
                self.set_all_apps_open(!self.all_apps_open, dirty);
            }
            Self::CMD_WIN_MINIMIZE => {
                if let Some(fw) = focused {
                    let _ = self.minimize_window(fw.window_id, dirty);
                }
            }
            Self::CMD_WIN_MAXIMIZE => {
                if let Some(fw) = focused {
                    let _ = self.toggle_maximize_window(fw.window_id, dirty);
                }
            }
            Self::CMD_HELP_TERMINAL => {
                let _ = self.launch_or_focus_app(SystemAppId::Terminal, dirty);
                let ti = self.active_term_slot;
                self.terminals[ti].push_text(
                    terminal::TermLineTone::Accent,
                    "Commands: help, ls, cd, cat, write, mkdir, rm, df, sysinfo, gpu, sync, clear",
                );
                dirty.mark_full();
            }
            Self::CMD_HELP_ABOUT => {
                self.about_dialog_open = true;
                let d = self.about_dialog_rect();
                dirty.mark_dirty(Rect::new(
                    d.x.saturating_sub(6),
                    d.y.saturating_sub(6),
                    d.w + 12,
                    d.h + 12,
                ));
            }
            c if c >= Self::CMD_WIN_FOCUS_BASE => {
                let slot = (c - Self::CMD_WIN_FOCUS_BASE) as usize;
                if let Some(w) = self.windows.get(slot).copied() {
                    if w.open {
                        let _ = self.focus_window_by_id(w.window_id, dirty);
                    }
                }
            }
            _ => {}
        }
    }

    fn handle_top_menu_click(&mut self, x: i32, y: i32, dirty: &mut DirtyRegionSet) -> bool {
        if self.is_top_menubar_visible() {
            let cnt = self.top_menubar_item_count();
            for idx in 0..cnt {
                if self.top_menubar_item_rect(idx).contains_point(x, y) {
                    if self.active_top_menu_idx == Some(idx) {
                        self.close_top_menu(dirty);
                    } else {
                        self.open_top_menu(idx, true, dirty);
                    }
                    return true;
                }
            }
        }

        if self.active_top_menu_idx.is_none() {
            return false;
        }

        let m = self.top_menu_dropdown_rect();
        if m.contains_point(x, y) {
            let mut matched_cmd: Option<u16> = None;
            for sub_idx in 0..self.active_top_menu_items.len() {
                let it = self.active_top_menu_items[sub_idx];
                if !it.is_enabled() {
                    continue;
                }
                if self.top_menu_subitem_rect(sub_idx).contains_point(x, y) {
                    matched_cmd = Some(it.command_id);
                    break;
                }
            }
            if let Some(cmd) = matched_cmd {
                self.close_top_menu(dirty);
                self.execute_top_menu_command(cmd, dirty);
            }
            return true;
        }

        // 點擊外部：關閉頂部下拉選單並放行底層操作
        self.close_top_menu(dirty);
        false
    }

    #[inline]
    pub fn is_effective_dnd_active(&self) -> bool {
        if self.dnd_enabled {
            return true;
        }
        if self.settings_hub.focus_auto_fullscreen {
            return self.windows.iter().any(|w| {
                w.open && !w.minimized && w.workspace_idx == self.active_workspace_idx && w.maximized
            });
        }
        false
    }

    fn render_night_shift_filter<'a>(&self, scene: &mut SceneBuilder<'a>, bounds: Rect) {
        if !self.settings_hub.display_night_shift || bounds.is_empty() {
            return;
        }
        let tint = match self.settings_hub.display_warmth_idx {
            0 => RgbaColor::rgba(0xFF, 0xB6, 0x5C, 22),
            1 => RgbaColor::rgba(0xFF, 0x9E, 0x3D, 36),
            _ => RgbaColor::rgba(0xFF, 0x82, 0x24, 52),
        };
        scene.alpha_rect(bounds, tint);
    }

    fn build_sandbox_toast<'a>(&'a self, scene: &mut SceneBuilder<'a>) {
        if !self.settings_hub.notif_banners_enabled {
            return;
        }
        if self.is_effective_dnd_active() && !self.settings_hub.focus_allow_critical {
            return;
        }
        let r = self.sandbox_toast_rect();
        if r.is_empty() {
            return;
        }
        if self.vfx.ambient_shadows {
            scene.drop_shadow(r, 10, 12, 4, RgbaColor::rgba(0x06, 0x05, 0x10, 165));
        }
        scene.rounded_rect(
            r,
            10,
            RgbaColor::rgba(0x2A, 0x13, 0x28, self.surface_alpha(238, 255)),
        );
        scene.rounded_border(
            r,
            10,
            1,
            RgbaColor::from_rgb(LiberatePalette::ALERT_CRIMSON, 230),
        );
        scene.icon(
            r.x + 10,
            r.y + 10,
            16,
            UiIconKind::ShieldLock,
            RgbaColor::from_rgb(LiberatePalette::SECONDARY, 255),
        );
        scene.text_rgba(
            r.x + 30,
            r.y + 9,
            1,
            self.sandbox_toast_str(),
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 255),
        );
    }

    fn build_top_menu_dropdown<'a>(&'a self, scene: &mut SceneBuilder<'a>) {
        if self.active_top_menu_idx.is_none() || !self.is_top_menubar_visible() {
            return;
        }
        let full_m = self.top_menu_dropdown_rect();
        if full_m.is_empty() || self.active_top_menu_items.is_empty() {
            return;
        }

        let p = self.top_menu_spring.position_px().clamp(0, 1000);
        let alpha_scale = ((p * 255) / 1000).clamp(40, 255) as u8;
        let sa = |a: u8| -> u8 { (((a as u32) * (alpha_scale as u32) + 127) / 255) as u8 };
        let anim_h = (((full_m.h as i32) * p.clamp(220, 1000)) / 1000).max(28) as u32;
        let anim_y = full_m
            .y
            .saturating_sub((((1000 - p).max(0) * 6) / 1000) as u32);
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
            RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, sa(195)),
        );

        let lh = line_height_for_scale(1);
        let mut cur_y = m.y + 6;
        for (idx, it) in self.active_top_menu_items.iter().enumerate() {
            if it.is_separator() {
                let sy = cur_y + 4;
                if sy + 2 < m.bottom() {
                    scene.alpha_rect(
                        Rect::new(m.x + 12, sy, m.w.saturating_sub(24), 1),
                        RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, sa(52)),
                    );
                }
                cur_y += 9;
                continue;
            }
            let base_ir = self.top_menu_subitem_rect(idx);
            let ir = Rect::new(m.x + 6, cur_y, m.w.saturating_sub(12), 26);
            cur_y += 28;
            if ir.bottom() > m.bottom().saturating_sub(2) {
                continue;
            }

            let enabled = it.is_enabled();
            let hovered = enabled && base_ir.contains_point(self.cursor_x, self.cursor_y);
            if hovered {
                scene.rounded_rect(
                    ir,
                    6,
                    RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, sa(220)),
                );
            }
            if it.is_checked() {
                scene.rounded_rect(
                    Rect::new(ir.x + 8, ir.y + 9, 8, 8),
                    4,
                    RgbaColor::from_rgb(LiberatePalette::SECONDARY, alpha_scale),
                );
            }

            let ty = ir.y + ir.h.saturating_sub(lh) / 2;
            let fg = if !enabled {
                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, sa(110))
            } else if hovered {
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, alpha_scale)
            } else if it.is_checked() {
                RgbaColor::from_rgb(LiberatePalette::SECONDARY, alpha_scale)
            } else {
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, sa(242))
            };
            scene.text_rgba(ir.x + 22, ty, 1, it.label_str(), fg);

            let sc = it.shortcut_str();
            if !sc.is_empty() {
                let sw = measure_text_width(sc, 1);
                scene.text_rgba(
                    ir.right().saturating_sub(sw + 10),
                    ty,
                    1,
                    sc,
                    RgbaColor::from_rgb(
                        LiberatePalette::SURFACE_MIST,
                        if enabled { sa(190) } else { sa(90) },
                    ),
                );
            }
        }
    }

    // =========================================================================
    // 階段 15B：User-Space 視窗沙盒橋接 API（Shell ↔ Kernel UserWindowProcessManager）
    // =========================================================================

    pub fn launch_external_sandbox_window(
        &mut self,
        origin: AppPersonalityOrigin,
        dirty: &mut DirtyRegionSet,
    ) -> u32 {
        self.launch_external_sandbox_with_manifest(
            origin,
            "/apps/bin/sandbox-canvas.elf",
            None,
            abi::ipc_proto::LinuxDistroFlavor::Generic,
            dirty,
        )
    }

    pub fn launch_external_sandbox_with_manifest(
        &mut self,
        origin: AppPersonalityOrigin,
        exec_path: &str,
        format_hint: Option<abi::ipc_proto::BinaryFormatKind>,
        distro: abi::ipc_proto::LinuxDistroFlavor,
        dirty: &mut DirtyRegionSet,
    ) -> u32 {
        self.launch_external_sandbox_full(
            origin,
            exec_path,
            format_hint,
            distro,
            abi::ipc_proto::TargetCpuArch::Any,
            dirty,
        )
    }

    pub fn launch_external_sandbox_full(
        &mut self,
        origin: AppPersonalityOrigin,
        exec_path: &str,
        format_hint: Option<abi::ipc_proto::BinaryFormatKind>,
        distro: abi::ipc_proto::LinuxDistroFlavor,
        target_arch: abi::ipc_proto::TargetCpuArch,
        dirty: &mut DirtyRegionSet,
    ) -> u32 {
        let wid = self.launch_new_window(SystemAppId::Sandbox, dirty);
        if let Some(w) = self.windows.iter().find(|w| w.open && w.window_id == wid) {
            if let Some(s) = self.sandbox_slots.get_mut(w.instance_slot) {
                s.origin = origin;
                if let Some(fmt) = format_hint {
                    s.exec_format = fmt;
                }
                s.distro = distro;
                s.guest_arch = target_arch;
                s.refresh_status_label();
            }
        }
        if let Some(last) = self.pending_sandbox_spawns.last_mut() {
            if last.window_id == wid {
                *last = SandboxSpawnRequest::new(wid, origin, exec_path, format_hint, distro)
                    .with_target_arch(target_arch);
            }
        }
        wid
    }

    pub fn launch_external_sandbox_with_arg(
        &mut self,
        _title: &str,
        origin: AppPersonalityOrigin,
        exec_path: &str,
        format_hint: Option<abi::ipc_proto::BinaryFormatKind>,
        distro: abi::ipc_proto::LinuxDistroFlavor,
        target_arch: abi::ipc_proto::TargetCpuArch,
        launch_arg: &str,
        dirty: &mut DirtyRegionSet,
    ) -> u32 {
        let wid = self.launch_external_sandbox_full(
            origin,
            exec_path,
            format_hint,
            distro,
            target_arch,
            dirty,
        );
        if !launch_arg.is_empty() {
            if let Some(last) = self.pending_sandbox_spawns.last_mut() {
                if last.window_id == wid {
                    *last = (*last).with_launch_arg(launch_arg);
                }
            }
        }
        wid
    }

    pub fn take_pending_sandbox_spawns(&mut self) -> Vec<SandboxSpawnRequest> {
        core::mem::take(&mut self.pending_sandbox_spawns)
    }

    pub fn take_pending_sandbox_kills(&mut self) -> Vec<u32> {
        core::mem::take(&mut self.pending_sandbox_kills)
    }

    pub fn take_pending_sandbox_pointers(&mut self) -> Vec<(u32, i32, i32, u32)> {
        core::mem::take(&mut self.pending_sandbox_pointers)
    }

    pub fn take_pending_sandbox_keys(&mut self) -> Vec<(u32, u16, u8, bool)> {
        core::mem::take(&mut self.pending_sandbox_keys)
    }

    pub fn take_pending_sandbox_ime(&mut self) -> Vec<(u32, alloc::string::String)> {
        core::mem::take(&mut self.pending_sandbox_ime)
    }

    pub fn take_pending_sandbox_preedit(&mut self) -> Vec<(u32, alloc::string::String)> {
        core::mem::take(&mut self.pending_sandbox_preedit)
    }

    pub fn set_sandbox_ime_spot(&mut self, window_id: u32, x: u32, y: u32) {
        if let Some(slot) = self.sandbox_ime_spots.iter_mut().find(|e| e.0 == window_id) {
            slot.1 = x;
            slot.2 = y;
        } else {
            if self.sandbox_ime_spots.len() >= 16 {
                self.sandbox_ime_spots.remove(0);
            }
            self.sandbox_ime_spots.push((window_id, x, y));
        }
    }

    pub fn set_zh_script(&mut self, script: services_i18n::ZhScript, dirty: &mut DirtyRegionSet) {
        self.ime_engine.set_zh_script(script);
        dirty.mark_full();
    }

    pub fn zh_script(&self) -> services_i18n::ZhScript {
        self.ime_engine.zh_script()
    }

    pub fn set_ja_script(&mut self, script: services_i18n::JaScript, dirty: &mut DirtyRegionSet) {
        self.ime_engine.set_ja_script(script);
        dirty.mark_full();
    }

    pub fn ja_script(&self) -> services_i18n::JaScript {
        self.ime_engine.ja_script()
    }

    pub fn ime_engine(&self) -> &services_i18n::ImeEngine {
        &self.ime_engine
    }

    fn clear_focused_sandbox_preedit(&mut self, dirty: &mut DirtyRegionSet) {
        self.ime_engine.clear();
        if let Some(fw) = self.focused_window().copied() {
            if fw.app == SystemAppId::Sandbox {
                self.pending_sandbox_preedit
                    .push((fw.window_id, alloc::string::String::new()));
                dirty.mark_dirty(fw.current_display_rect());
                dirty.mark_full();
            }
        }
    }

    pub fn ime_candidate_popup_rect(&self) -> Rect {
        if self.all_apps_open || !self.ime_engine.is_composing() {
            return Rect::EMPTY;
        }
        let Some(fw) = self.focused_window() else {
            return Rect::EMPTY;
        };
        if fw.app != SystemAppId::Sandbox || fw.minimized {
            return Rect::EMPTY;
        }
        let wr = fw.current_display_rect();
        let (sx, sy) = self
            .sandbox_ime_spots
            .iter()
            .find(|e| e.0 == fw.window_id)
            .map(|e| (e.1, e.2))
            .unwrap_or((12, 24));
        let est_w = |s: &str| -> u32 {
            s.chars().map(|c| if c.is_ascii() { 7u32 } else { 14u32 }).sum()
        };
        let pre_w = 42u32.saturating_add(est_w(self.ime_engine.preedit_str()));
        let mut row_w = 16u32;
        let cc = self.ime_engine.candidate_count();
        for i in 0..cc {
            if let Some(c) = self.ime_engine.candidate_at(i) {
                row_w = row_w.saturating_add(26 + est_w(c) + 4);
            }
        }
        let pw = pre_w.max(row_w).clamp(120, 480);
        let ph = if cc > 0 { 52u32 } else { 26u32 };
        let px = wr.x.saturating_add(8 + sx.min(wr.w.saturating_sub(24)));
        let py = wr.y.saturating_add(30 + sy.min(wr.h.saturating_sub(24)).saturating_add(14));
        Rect::new(px, py, pw, ph)
    }

    pub fn drain_pending_menu_commands(&mut self) -> Vec<GlobalMenuCommandInvoke> {
        core::mem::take(&mut self.pending_menu_commands)
    }

    pub fn enqueue_menu_command(&mut self, window_id: u32, command_id: u16) {
        self.pending_menu_commands.push(GlobalMenuCommandInvoke {
            window_id,
            command_id,
        });
    }

    pub fn sandbox_toast_str(&self) -> &str {
        if self.sandbox_toast_ms == 0 || self.sandbox_toast_len == 0 {
            ""
        } else {
            core::str::from_utf8(
                &self.sandbox_toast_buf[..self.sandbox_toast_len.min(self.sandbox_toast_buf.len())],
            )
            .unwrap_or("")
        }
    }

    /// 權限遭拒（EACCES）即時彈出醒目紅色警示橫幅通知（附盾牌圖示，4.2 秒後自動收起）
    pub fn show_permission_denied_alert(&mut self, path: &str, dirty: &mut DirtyRegionSet) {
        let prefix = match self.locale() {
            LocaleId::ZhHk => "權限不足：無法存取 ",
            LocaleId::ZhCn => "权限不足：无法访问 ",
            LocaleId::JaJp => "アクセス拒否：",
            LocaleId::KoKr => "권한 거부: ",
            _ => "Access Denied: ",
        };
        let mut buf = [0u8; 96];
        let pb = prefix.as_bytes();
        let n1 = pb.len().min(buf.len());
        buf[..n1].copy_from_slice(&pb[..n1]);
        let rem = buf.len().saturating_sub(n1);
        let target = if path.is_empty() { "/" } else { path };
        let tb = target.as_bytes();
        let mut n2 = tb.len().min(rem);
        while n2 > 0 && !target.is_char_boundary(n2) {
            n2 -= 1;
        }
        buf[n1..n1 + n2].copy_from_slice(&tb[..n2]);
        let msg = core::str::from_utf8(&buf[..n1 + n2]).unwrap_or(prefix);
        self.show_sandbox_toast(msg, 4200, dirty);
    }

    fn show_sandbox_toast(&mut self, msg: &str, duration_ms: u32, dirty: &mut DirtyRegionSet) {
        let lvl = if msg.contains("權限")
            || msg.contains("权限")
            || msg.contains("Access Denied")
            || msg.contains("拒否")
            || msg.contains("거부")
            || msg.contains("Fault")
            || msg.contains("異常")
        {
            NotificationLevel::Alert
        } else {
            NotificationLevel::Info
        };
        self.record_system_notification(msg, lvl);
        if self.a11y.screen_flash_on_alert && matches!(lvl, NotificationLevel::Alert | NotificationLevel::Warning) {
            self.a11y.trigger_screen_flash();
            dirty.mark_full();
        }
        if self.dnd_enabled {
            if self.is_top_menubar_visible() {
                dirty.mark_dirty(self.menubar_clock_rect());
            }
            return;
        }
        let b = msg.as_bytes();
        let mut n = b.len().min(self.sandbox_toast_buf.len());
        while n > 0 && !msg.is_char_boundary(n) {
            n -= 1;
        }
        self.sandbox_toast_buf[..n].copy_from_slice(&b[..n]);
        self.sandbox_toast_len = n;
        self.sandbox_toast_ms = duration_ms;
        let r = self.sandbox_toast_rect();
        if !r.is_empty() {
            dirty.mark_dirty(Rect::new(
                r.x.saturating_sub(12),
                r.y.saturating_sub(8),
                r.w + 24,
                r.h + 20,
            ));
        }
    }

    fn sandbox_toast_rect(&self) -> Rect {
        if self.sandbox_toast_ms == 0 || self.sandbox_toast_len == 0 {
            return Rect::EMPTY;
        }
        let msg = self.sandbox_toast_str();
        let tw = measure_text_width(msg, 1);
        let w = (tw + 36).clamp(220, self.surface.width.saturating_sub(32));
        let h = 36u32;
        let x = self.surface.width.saturating_sub(w + 16);
        let y = self.top_menubar_rect().bottom().saturating_add(12);
        Rect::new(x, y, w, h)
    }

    pub fn sandbox_canvas_rect_for(win_rect: Rect) -> Rect {
        let pad_x = win_rect.w.saturating_sub(USER_WIN_CANVAS_WIDTH) / 2;
        let cw = USER_WIN_CANVAS_WIDTH.min(win_rect.w.saturating_sub(16));
        let ch = USER_WIN_CANVAS_HEIGHT.min(win_rect.h.saturating_sub(82));
        Rect::new(win_rect.x + pad_x.max(8), win_rect.y + 42, cw, ch)
    }

    pub fn sandbox_toolbar_btn_rects(win_rect: Rect) -> (Rect, Rect, Rect, Rect) {
        let y = win_rect.bottom().saturating_sub(32);
        let h = 24u32;
        let fault_w = 66u32;
        let hang_w = 64u32;
        let clear_w = 44u32;
        let theme_w = 44u32;
        let fault_x = win_rect.right().saturating_sub(fault_w + 10);
        let hang_x = fault_x.saturating_sub(hang_w + 5);
        let clear_x = hang_x.saturating_sub(clear_w + 5);
        let theme_x = clear_x.saturating_sub(theme_w + 5);
        (
            Rect::new(theme_x, y, theme_w, h),
            Rect::new(clear_x, y, clear_w, h),
            Rect::new(hang_x, y, hang_w, h),
            Rect::new(fault_x, y, fault_w, h),
        )
    }

    pub fn is_sandbox_window_unresponsive(&self, window_id: u32) -> bool {
        self.windows
            .iter()
            .find(|w| w.open && w.app == SystemAppId::Sandbox && w.window_id == window_id)
            .and_then(|w| self.sandbox_slots.get(w.instance_slot))
            .map(|s| s.unresponsive)
            .unwrap_or(false)
    }

    pub fn attach_sandbox_pid(
        &mut self,
        window_id: u32,
        pid: u32,
        menu: GlobalMenuBarExport,
        dirty: &mut DirtyRegionSet,
    ) {
        let Some(w) = self
            .windows
            .iter()
            .find(|w| w.open && w.app == SystemAppId::Sandbox && w.window_id == window_id)
            .copied()
        else {
            return;
        };
        if let Some(s) = self.sandbox_slots.get_mut(w.instance_slot) {
            s.pid = pid;
            s.hoisted_menu = Some(menu);
            s.refresh_status_label();
        }
        if self.focused_window().map(|fw| fw.window_id) == Some(window_id) {
            self.hoist_window_menu(menu, dirty);
        }
        dirty.mark_dirty(w.current_display_rect());
    }

    pub fn attach_sandbox_exec_meta(
        &mut self,
        window_id: u32,
        exec_format: abi::ipc_proto::BinaryFormatKind,
        distro: abi::ipc_proto::LinuxDistroFlavor,
        loaded_from_disk: bool,
        dirty: &mut DirtyRegionSet,
    ) {
        self.attach_sandbox_exec_meta_ext(
            window_id,
            exec_format,
            distro,
            loaded_from_disk,
            abi::ipc_proto::TargetCpuArch::Any,
            false,
            dirty,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn attach_sandbox_exec_meta_ext(
        &mut self,
        window_id: u32,
        exec_format: abi::ipc_proto::BinaryFormatKind,
        distro: abi::ipc_proto::LinuxDistroFlavor,
        loaded_from_disk: bool,
        guest_arch: abi::ipc_proto::TargetCpuArch,
        emulated: bool,
        dirty: &mut DirtyRegionSet,
    ) {
        let Some(w) = self
            .windows
            .iter()
            .find(|w| w.open && w.app == SystemAppId::Sandbox && w.window_id == window_id)
            .copied()
        else {
            return;
        };
        if let Some(s) = self.sandbox_slots.get_mut(w.instance_slot) {
            s.exec_format = exec_format;
            s.distro = distro;
            s.loaded_from_disk = loaded_from_disk;
            s.guest_arch = guest_arch;
            s.emulated = emulated;
            s.refresh_status_label();
        }
        dirty.mark_dirty(w.current_display_rect());
    }

    pub fn sandbox_window_status_text(&self, window_id: u32) -> Option<&str> {
        let w = self
            .windows
            .iter()
            .find(|w| w.open && w.app == SystemAppId::Sandbox && w.window_id == window_id)?;
        self.sandbox_slots.get(w.instance_slot).map(|s| s.status_str())
    }

    pub fn update_sandbox_surface(
        &mut self,
        window_id: u32,
        frame_seq: u32,
        pixels: &[u32; SANDBOX_CANVAS_PIXELS],
        updated_menu: Option<GlobalMenuBarExport>,
        dirty: &mut DirtyRegionSet,
    ) {
        let Some(w) = self
            .windows
            .iter()
            .find(|w| w.open && w.app == SystemAppId::Sandbox && w.window_id == window_id)
            .copied()
        else {
            return;
        };
        if let Some(s) = self.sandbox_slots.get_mut(w.instance_slot) {
            s.frame_seq = frame_seq;
            s.preempt_streak = 0;
            s.unresponsive = false;
            s.pixels.copy_from_slice(pixels);
            if let Some(m) = updated_menu {
                s.hoisted_menu = Some(m);
            }
            s.refresh_status_label();
        }
        if let Some(m) = updated_menu {
            if self.focused_window().map(|fw| fw.window_id) == Some(window_id) {
                self.hoist_window_menu(m, dirty);
            }
        }
        if !w.minimized && !self.all_apps_open {
            dirty.mark_dirty(w.current_display_rect());
        }
    }

    pub fn mark_sandbox_preempted(
        &mut self,
        window_id: u32,
        preempt_streak: u32,
        unresponsive: bool,
        dirty: &mut DirtyRegionSet,
    ) {
        let Some(w) = self
            .windows
            .iter()
            .find(|w| w.open && w.app == SystemAppId::Sandbox && w.window_id == window_id)
            .copied()
        else {
            return;
        };
        if let Some(s) = self.sandbox_slots.get_mut(w.instance_slot) {
            s.preempt_streak = preempt_streak;
            s.unresponsive = unresponsive;
            s.refresh_status_label();
        }
        if !w.minimized && !self.all_apps_open {
            dirty.mark_dirty(w.current_display_rect());
        }
    }

    pub fn notify_sandbox_toast(&mut self, msg: &str, dirty: &mut DirtyRegionSet) {
        self.show_sandbox_toast(msg, 4200, dirty);
    }

    /// 核心攔截外部行程正常結束或硬體異常並完成頁表／VMO 回收後回呼關閉視窗
    pub fn handle_sandbox_terminated(
        &mut self,
        window_id: u32,
        fault_notice: Option<&str>,
        dirty: &mut DirtyRegionSet,
    ) {
        let _ = self.close_window(window_id, dirty);
        self.pending_sandbox_kills.retain(|&id| id != window_id);
        if let Some(msg) = fault_notice {
            self.show_sandbox_toast(msg, 4200, dirty);
        }
    }

    pub fn open_sandbox_window_count(&self) -> usize {
        self.windows
            .iter()
            .filter(|w| w.open && w.app == SystemAppId::Sandbox)
            .count()
    }

    pub fn hoist_window_menu(
        &mut self,
        menu: GlobalMenuBarExport,
        dirty: &mut DirtyRegionSet,
    ) {
        self.close_top_menu(dirty);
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

    pub fn handle_input(&mut self, raw_ev: InputEventMsg, dirty: &mut DirtyRegionSet) -> bool {
        let ev = match raw_ev {
            InputEventMsg::PointerMove { x, y } => {
                self.phys_cursor_x = x.clamp(0, self.physical_surface.width.saturating_sub(1) as i32);
                self.phys_cursor_y = y.clamp(0, self.physical_surface.height.saturating_sub(1) as i32);
                InputEventMsg::PointerMove {
                    x: self.phys_to_logical_coord(x, self.surface.width),
                    y: self.phys_to_logical_coord(y, self.surface.height),
                }
            }
            InputEventMsg::PointerButton { button, pressed, x, y } => {
                self.phys_cursor_x = x.clamp(0, self.physical_surface.width.saturating_sub(1) as i32);
                self.phys_cursor_y = y.clamp(0, self.physical_surface.height.saturating_sub(1) as i32);
                InputEventMsg::PointerButton {
                    button,
                    pressed,
                    x: self.phys_to_logical_coord(x, self.surface.width),
                    y: self.phys_to_logical_coord(y, self.surface.height),
                }
            }
            other => other,
        };
        let res = self.handle_input_logical(ev, dirty);
        if self.ui_scale_permille > 1000 && !dirty.is_empty() {
            dirty.mark_full();
        }
        res
    }

    fn handle_input_logical(&mut self, ev: InputEventMsg, dirty: &mut DirtyRegionSet) -> bool {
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

        if let InputEventMsg::KeyInput {
            keycode: lock_power::KEY_POWER_EVDEV,
            pressed,
            ..
        } = ev
        {
            if self
                .lock_power
                .handle_power_key(lock_power::KEY_POWER_EVDEV, pressed, self.policy)
            {
                dirty.mark_full();
                return true;
            }
        }

        self.idle_lock_ms = 0;
        let mut ev = ev;
        if self.settings_hub.mouse_primary_right {
            if let InputEventMsg::PointerButton { ref mut button, .. } = ev {
                *button = match *button {
                    0 => 1,
                    1 => 0,
                    other => other,
                };
            }
        }
        if let InputEventMsg::PointerWheel {
            ref mut delta_x,
            ref mut delta_y,
            ..
        } = ev
        {
            if !self.settings_hub.mouse_natural_scroll {
                *delta_x = delta_x.saturating_neg();
                *delta_y = delta_y.saturating_neg();
            }
            let scale_wheel = |d: i16, speed_idx: usize| -> i16 {
                if d == 0 {
                    return 0;
                }
                let v = d as i32;
                let scaled = match speed_idx {
                    0 => {
                        let s = (v * 3) / 4;
                        if s == 0 { v.signum() } else { s }
                    }
                    1 => v,
                    2 => {
                        if v >= 0 {
                            (v * 3 + 1) / 2
                        } else {
                            -(((-v) * 3 + 1) / 2)
                        }
                    }
                    _ => v * 2,
                };
                scaled.clamp(i16::MIN as i32, i16::MAX as i32) as i16
            };
            *delta_x = scale_wheel(*delta_x, self.settings_hub.mouse_speed_idx);
            *delta_y = scale_wheel(*delta_y, self.settings_hub.mouse_speed_idx);
        }
        if self.lock_power.power_curtain_open {
            let (ux, uy, uw, uh) = self.surface.usable_rect();
            let bounds = Rect::new(ux, uy, uw, uh);
            match ev {
                InputEventMsg::PointerButton {
                    button: 0,
                    pressed: true,
                    x,
                    y,
                } => {
                    self.cursor_x = x.clamp(0, self.surface.width.saturating_sub(1) as i32);
                    self.cursor_y = y.clamp(0, self.surface.height.saturating_sub(1) as i32);
                    let _ = self.lock_power.handle_power_curtain_pointer_down(self.cursor_y, bounds);
                    dirty.mark_full();
                }
                InputEventMsg::PointerMove { x, y } => {
                    self.cursor_x = x.clamp(0, self.surface.width.saturating_sub(1) as i32);
                    self.cursor_y = y.clamp(0, self.surface.height.saturating_sub(1) as i32);
                    self.lock_power.handle_power_curtain_pointer_move(self.cursor_y, uh);
                    dirty.mark_full();
                }
                InputEventMsg::PointerButton {
                    button: 0,
                    pressed: false,
                    x,
                    y,
                } => {
                    self.cursor_x = x.clamp(0, self.surface.width.saturating_sub(1) as i32);
                    self.cursor_y = y.clamp(0, self.surface.height.saturating_sub(1) as i32);
                    self.lock_power.handle_power_curtain_pointer_move(self.cursor_y, uh);
                    if self.lock_power.handle_power_curtain_pointer_up(uh) {
                        self.pending_power_action = ShellPowerAction::Shutdown;
                    }
                    dirty.mark_full();
                }
                InputEventMsg::TouchContact { phase, x, y, .. } => {
                    self.cursor_x = x.clamp(0, self.surface.width.saturating_sub(1) as i32);
                    self.cursor_y = y.clamp(0, self.surface.height.saturating_sub(1) as i32);
                    if self.lock_power.handle_power_curtain_touch(phase, self.cursor_y, bounds) {
                        self.pending_power_action = ShellPowerAction::Shutdown;
                    }
                    dirty.mark_full();
                }
                InputEventMsg::KeyInput {
                    keycode: lock_power::KEY_ESC_EVDEV,
                    pressed: true,
                    ..
                } => {
                    self.lock_power.dismiss_power_curtain();
                    dirty.mark_full();
                }
                _ => {}
            }
            return true;
        }

        if self.security_ui.is_login_overlay_active() {
            if self.lock_power.is_slide_curtain_active() {
                let (_, _, _, uh) = self.surface.usable_rect();
                match ev {
                    InputEventMsg::PointerButton {
                        button: 0,
                        pressed: true,
                        x,
                        y,
                    } => {
                        self.cursor_x = x.clamp(0, self.surface.width.saturating_sub(1) as i32);
                        self.cursor_y = y.clamp(0, self.surface.height.saturating_sub(1) as i32);
                        self.lock_power.handle_slide_pointer_down(self.cursor_x, self.cursor_y);
                        dirty.mark_full();
                    }
                    InputEventMsg::PointerMove { x, y } => {
                        self.cursor_x = x.clamp(0, self.surface.width.saturating_sub(1) as i32);
                        self.cursor_y = y.clamp(0, self.surface.height.saturating_sub(1) as i32);
                        self.lock_power.handle_slide_pointer_move(self.cursor_y, uh);
                        dirty.mark_full();
                    }
                    InputEventMsg::PointerButton {
                        button: 0,
                        pressed: false,
                        x,
                        y,
                    } => {
                        self.cursor_x = x.clamp(0, self.surface.width.saturating_sub(1) as i32);
                        self.cursor_y = y.clamp(0, self.surface.height.saturating_sub(1) as i32);
                        self.lock_power.handle_slide_pointer_move(self.cursor_y, uh);
                        let _ = self.lock_power.handle_slide_pointer_up(uh);
                        dirty.mark_full();
                    }
                    InputEventMsg::TouchContact { phase, x, y, .. } => {
                        self.cursor_x = x.clamp(0, self.surface.width.saturating_sub(1) as i32);
                        self.cursor_y = y.clamp(0, self.surface.height.saturating_sub(1) as i32);
                        let _ = self.lock_power.handle_slide_touch(phase, self.cursor_y, uh);
                        dirty.mark_full();
                    }
                    InputEventMsg::KeyInput {
                        keycode,
                        pressed,
                        ..
                    } => {
                        let mb: u8 = match keycode {
                            42 => 1 << 0,
                            54 => 1 << 1,
                            29 => 1 << 2,
                            97 => 1 << 3,
                            56 => 1 << 4,
                            100 => 1 << 5,
                            _ => 0,
                        };
                        if mb != 0 {
                            if pressed {
                                self.kbd_mod_bits |= mb;
                            } else {
                                self.kbd_mod_bits &= !mb;
                            }
                        }
                        if self.lock_power.handle_slide_key(keycode, pressed) {
                            dirty.mark_full();
                        }
                    }
                    _ => {}
                }
                return true;
            }
            match ev {
                InputEventMsg::PointerMove { x, y } => {
                    let old_r = Rect::new(
                        self.cursor_x.max(0) as u32,
                        self.cursor_y.max(0) as u32,
                        22,
                        22,
                    );
                    self.cursor_x = x.clamp(0, self.surface.width.saturating_sub(1) as i32);
                    self.cursor_y = y.clamp(0, self.surface.height.saturating_sub(1) as i32);
                    let new_r = Rect::new(self.cursor_x as u32, self.cursor_y as u32, 22, 22);
                    dirty.mark_dirty(old_r);
                    dirty.mark_dirty(new_r);
                }
                InputEventMsg::PointerButton {
                    button: 0,
                    pressed: true,
                    x,
                    y,
                } => {
                    self.cursor_x = x.clamp(0, self.surface.width.saturating_sub(1) as i32);
                    self.cursor_y = y.clamp(0, self.surface.height.saturating_sub(1) as i32);
                    let (ux, uy, uw, uh) = self.surface.usable_rect();
                    self.security_ui.handle_login_overlay_pointer(
                        ux,
                        uy,
                        uw,
                        uh,
                        self.cursor_x,
                        self.cursor_y,
                    );
                    if !self.security_ui.is_login_overlay_active() {
                        self.lock_power.on_login_completed();
                    }
                    dirty.mark_full();
                }
                InputEventMsg::KeyInput {
                    keycode,
                    modifiers,
                    pressed,
                } => {
                    let mb: u8 = match keycode {
                        42 => 1 << 0,
                        54 => 1 << 1,
                        29 => 1 << 2,
                        97 => 1 << 3,
                        56 => 1 << 4,
                        100 => 1 << 5,
                        _ => 0,
                    };
                    if mb != 0 {
                        if pressed {
                            self.kbd_mod_bits |= mb;
                        } else {
                            self.kbd_mod_bits &= !mb;
                        }
                    }
                    if pressed {
                        let shift = (modifiers & 0x01) != 0 || (self.kbd_mod_bits & 0x03) != 0;
                        self.security_ui.handle_login_overlay_key(keycode, shift);
                        if !self.security_ui.is_login_overlay_active() {
                            self.lock_power.on_login_completed();
                        }
                        dirty.mark_full();
                    }
                }
                _ => {}
            }
            return true;
        }

        if self.a11y.assistive_touch_enabled {
            let (ux, uy, uw, uh) = self.surface.usable_rect();
            let usable = Rect::new(ux, uy, uw, uh);
            let tb_y = self.bottom_taskbar_rect().y;
            let (consumed, act_opt) = self.a11y.handle_assistive_pointer(ev, usable, tb_y);
            if let Some(act) = act_opt {
                match act {
                    accessibility::AssistiveAction::ToggleStartMenu => {
                        self.set_all_apps_open(!self.all_apps_open, dirty);
                    }
                    accessibility::AssistiveAction::ToggleControlCenter => {
                        self.set_control_center_open(!self.control_center_open, true, dirty);
                    }
                    accessibility::AssistiveAction::LockScreen => {
                        self.lock_screen_requested = true;
                        self.activate_session_login_overlay(None, dirty);
                    }
                    accessibility::AssistiveAction::ToggleZoom => {
                        self.a11y.cycle_zoom();
                        dirty.mark_full();
                    }
                    accessibility::AssistiveAction::ToggleVoiceOver => {
                        self.a11y.voiceover_enabled = !self.a11y.voiceover_enabled;
                        if self.a11y.voiceover_enabled && self.a11y.voiceover_caption.is_empty() {
                            self.a11y.set_voiceover_caption("VoiceOver ON");
                        }
                        dirty.mark_full();
                    }
                    accessibility::AssistiveAction::TriggerFlash => {
                        self.a11y.trigger_screen_flash();
                        dirty.mark_full();
                    }
                }
                return true;
            }
            if consumed {
                dirty.mark_full();
                return true;
            }
        }

        let ev = if let InputEventMsg::KeyInput {
            keycode,
            modifiers,
            pressed,
        } = ev
        {
            let bounds = Rect::new(0, 0, self.surface.width, self.surface.height);
            match self.a11y.process_key_event(
                keycode,
                modifiers,
                pressed,
                self.cursor_x,
                self.cursor_y,
                bounds,
            ) {
                accessibility::A11yKeyDisposition::Forward(next_ev) => next_ev,
                accessibility::A11yKeyDisposition::Swallow => {
                    return true;
                }
            }
        } else {
            ev
        };

        match ev {
            InputEventMsg::PointerMove { x, y } => {
                let old_r = Rect::new(self.cursor_x.max(0) as u32, self.cursor_y.max(0) as u32, 22, 22);
                self.cursor_x = x.clamp(0, self.surface.width.saturating_sub(1) as i32);
                self.cursor_y = y.clamp(0, self.surface.height.saturating_sub(1) as i32);
                let new_r = Rect::new(self.cursor_x as u32, self.cursor_y as u32, 22, 22);
                dirty.mark_dirty(old_r);
                dirty.mark_dirty(new_r);
                if self.a11y.zoom_permille > 1000 {
                    dirty.mark_full();
                } else if self.a11y.cursor_scale_permille > 1000 {
                    let csz = ((18u32 * (self.a11y.cursor_scale_permille as u32)) / 1000) + 10;
                    dirty.mark_dirty(Rect::new(old_r.x.saturating_sub(4), old_r.y.saturating_sub(4), csz, csz));
                    dirty.mark_dirty(Rect::new(new_r.x.saturating_sub(4), new_r.y.saturating_sub(4), csz, csz));
                }

                if self.dragging_brightness_slider {
                    if let Some(swin_r) = self
                        .windows
                        .iter()
                        .find(|w| w.open && !w.minimized && w.app == SystemAppId::Settings)
                        .map(|w| w.rect)
                    {
                        let (cx_s, cw_s) = Self::settings_content_bounds_for(swin_r);
                        let br_s = settings_hub::SettingsHubState::display_brightness_slider_rect(
                            cx_s,
                            cw_s,
                            swin_r.y,
                        );
                        let pct = settings_hub::SettingsHubState::brightness_pct_from_slider_x(
                            br_s,
                            self.cursor_x,
                        );
                        self.settings_hub.set_display_brightness_pct(pct);
                        dirty.mark_full();
                        return true;
                    }
                }
                if self.dragging_volume_slider {
                    if self.control_center_open {
                        let cc_s = self.control_center_volume_slider_rect();
                        if !cc_s.is_empty() {
                            let pct = settings_hub::SettingsHubState::volume_pct_from_slider_x(cc_s, self.cursor_x);
                            self.settings_hub.set_sound_volume_pct(pct);
                            dirty.mark_dirty(self.control_center_rect());
                            dirty.mark_dirty(self.top_menubar_rect());
                            return true;
                        }
                    }
                    if let Some(swin_r) = self
                        .windows
                        .iter()
                        .find(|w| w.open && !w.minimized && w.app == SystemAppId::Settings)
                        .map(|w| w.rect)
                    {
                        let (cx_s, cw_s) = Self::settings_content_bounds_for(swin_r);
                        let s_rect = settings_hub::SettingsHubState::sound_volume_slider_rect(cx_s, cw_s, swin_r.y);
                        let pct = settings_hub::SettingsHubState::volume_pct_from_slider_x(s_rect, self.cursor_x);
                        self.settings_hub.set_sound_volume_pct(pct);
                        dirty.mark_dirty(swin_r);
                        dirty.mark_dirty(self.top_menubar_rect());
                    }
                    return true;
                }
                if let Some(rz) = self.resizing_win {
                    if let Some(slot) = self
                        .windows
                        .iter()
                        .position(|w| w.open && !w.minimized && w.window_id == rz.window_id)
                    {
                        let old_rect = self.windows[slot].current_display_rect();
                        self.windows[slot].cancel_anim();
                        let app = self.windows[slot].app;
                        let (min_w_u, min_h_u) = Self::min_window_size_for(app);
                        let (ux, uy, uw, _) = self.surface.usable_rect();
                        let ws_left = ux as i32;
                        let ws_right = (ux + uw) as i32;
                        let ws_top = (uy + self.menubar_height()) as i32;
                        let ws_bottom = self.bottom_taskbar_rect().y as i32;
                        let max_w = (ws_right - ws_left).max(160);
                        let max_h = (ws_bottom - ws_top).max(120);
                        let min_w = (min_w_u as i32).min(max_w);
                        let min_h = (min_h_u as i32).min(max_h);

                        let dx = self.cursor_x - rz.press_x;
                        let dy = self.cursor_y - rz.press_y;
                        let orig = rz.orig_rect;
                        let mut x0 = orig.x as i32;
                        let mut x1 = orig.right() as i32;
                        let mut y0 = orig.y as i32;
                        let mut y1 = orig.bottom() as i32;

                        if (rz.edges & RESIZE_EDGE_LEFT) != 0 {
                            x0 = (x0 + dx).clamp(ws_left, x1 - min_w);
                        } else if (rz.edges & RESIZE_EDGE_RIGHT) != 0 {
                            x1 = (x1 + dx).clamp(x0 + min_w, ws_right);
                        }
                        if (rz.edges & RESIZE_EDGE_TOP) != 0 {
                            y0 = (y0 + dy).clamp(ws_top, y1 - min_h);
                        } else if (rz.edges & RESIZE_EDGE_BOTTOM) != 0 {
                            y1 = (y1 + dy).clamp(y0 + min_h, ws_bottom);
                        }

                        let new_rect = Rect::new(
                            x0.max(0) as u32,
                            y0.max(0) as u32,
                            (x1 - x0).max(min_w) as u32,
                            (y1 - y0).max(min_h) as u32,
                        );
                        if new_rect != self.windows[slot].rect {
                            self.windows[slot].rect = new_rect;
                            self.windows[slot].restore_rect = new_rect;
                            if app == SystemAppId::Settings {
                                let max_s = self.settings_max_scroll_for(new_rect);
                                if self.settings_scroll_y > max_s {
                                    self.settings_scroll_y = max_s;
                                }
                            }
                            dirty.mark_dirty(Self::window_visual_bounds(old_rect));
                            dirty.mark_dirty(Self::window_visual_bounds(new_rect));
                        }
                    }
                    return true;
                } else if let Some(mut drag) = self.dragging_win {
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
                } else if let Some(mut tdrag) = self.dragging_taskbar {
                    let delta = (self.cursor_x - tdrag.press_x).abs();
                    if tdrag.moved || delta >= 6 {
                        tdrag.moved = true;
                        tdrag.cur_x = self.cursor_x;
                        let (items, len) = self.taskbar_items();
                        if let Some(cur_idx) = items[..len].iter().position(|&a| a == tdrag.app) {
                            for target_idx in 0..len {
                                if target_idx == cur_idx {
                                    continue;
                                }
                                let pr = self.taskbar_app_pill_rect(target_idx);
                                if !pr.is_empty() {
                                    let mid_x = (pr.x + pr.w / 2) as i32;
                                    let should_swap = (target_idx < cur_idx && self.cursor_x < mid_x)
                                        || (target_idx > cur_idx && self.cursor_x > mid_x);
                                    if should_swap {
                                        let _ = self.reorder_taskbar_item(cur_idx, target_idx, dirty);
                                        break;
                                    }
                                }
                            }
                        }
                        self.dragging_taskbar = Some(tdrag);
                        dirty.mark_dirty(self.bottom_taskbar_rect());
                    }
                } else if let Some(mut wdrag) = self.dragging_widget {
                    let delta = (self.cursor_x - wdrag.press_x)
                        .abs()
                        .max((self.cursor_y - wdrag.press_y).abs());
                    if wdrag.moved || delta >= 10 {
                        let prev_r = Rect::new(
                            wdrag.cur_x.max(0) as u32,
                            wdrag.cur_y.max(0) as u32,
                            wdrag.w,
                            wdrag.h,
                        );
                        wdrag.moved = true;
                        if wdrag.from_start_menu && self.all_apps_open {
                            self.set_all_apps_open(false, dirty);
                        }
                        let (ux, uy, uw, _) = self.surface.usable_rect();
                        let min_x = (ux + 8) as i32;
                        let max_x = (ux + uw).saturating_sub(wdrag.w + 8) as i32;
                        let min_y = (uy + self.menubar_height() + 8) as i32;
                        let max_y = self.bottom_taskbar_rect().y.saturating_sub(wdrag.h + 8) as i32;
                        wdrag.cur_x = (self.cursor_x - wdrag.grab_dx).clamp(min_x, max_x.max(min_x));
                        wdrag.cur_y = (self.cursor_y - wdrag.grab_dy).clamp(min_y, max_y.max(min_y));
                        self.dragging_widget = Some(wdrag);
                        let next_r = Rect::new(
                            wdrag.cur_x.max(0) as u32,
                            wdrag.cur_y.max(0) as u32,
                            wdrag.w,
                            wdrag.h,
                        );
                        if !wdrag.from_start_menu {
                            if let Some(wid) = wdrag.widget_id {
                                if let Some(pw) = self.pinned_widgets.iter_mut().find(|p| p.id == wid) {
                                    pw.rect = next_r;
                                }
                            }
                        }
                        dirty.mark_dirty(Rect::new(
                            prev_r.x.saturating_sub(14),
                            prev_r.y.saturating_sub(10),
                            prev_r.w + 28,
                            prev_r.h + 24,
                        ));
                        dirty.mark_dirty(Rect::new(
                            next_r.x.saturating_sub(14),
                            next_r.y.saturating_sub(10),
                            next_r.w + 28,
                            next_r.h + 24,
                        ));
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
                    self.update_taskbar_preview_hover(dirty);
                }
                self.handle_menubar_pointer_sweep(dirty);
                if self.system_menu_open {
                    dirty.mark_dirty(self.system_menu_dropdown_rect());
                }
                if self.global_ctx_menu.is_some() {
                    dirty.mark_dirty(self.global_ctx_menu_rect());
                }
                if self.app_title_menu_open {
                    dirty.mark_dirty(self.app_title_menu_dropdown_rect());
                }
                if self.control_center_open {
                    dirty.mark_dirty(self.control_center_rect());
                }
                if self.notif_center_open {
                    dirty.mark_dirty(self.notif_center_rect());
                }
                if self.search_focus != SearchFocus::None {
                    dirty.mark_dirty(self.search_popup_rect());
                }
                if self.workspace_switcher_open {
                    dirty.mark_dirty(self.workspace_switcher_popup_rect());
                }
                let next_hr = self.detect_hover_resize_window(self.cursor_x, self.cursor_y);
                if next_hr != self.hover_resize_win {
                    if let Some((prev_wid, _)) = self.hover_resize_win {
                        if let Some(pw) = self.windows.iter().find(|w| w.open && w.window_id == prev_wid) {
                            dirty.mark_dirty(Self::window_visual_bounds(pw.current_display_rect()));
                        }
                    }
                    self.hover_resize_win = next_hr;
                    if let Some((new_wid, _)) = next_hr {
                        if let Some(nw) = self.windows.iter().find(|w| w.open && w.window_id == new_wid) {
                            dirty.mark_dirty(Self::window_visual_bounds(nw.current_display_rect()));
                        }
                    }
                }
                if self.ime_menu_open {
                    dirty.mark_dirty(self.ime_menu_dropdown_rect());
                }
                if self.active_top_menu_idx.is_some() {
                    dirty.mark_dirty(self.top_menu_dropdown_rect());
                }
                if self.is_top_menubar_visible() && self.top_menubar_rect().contains_point(self.cursor_x, self.cursor_y) {
                    dirty.mark_dirty(self.top_menubar_rect());
                }
                if self.about_dialog_open {
                    dirty.mark_dirty(self.about_dialog_close_rect());
                }
                if let Some(pwid) = self.sandbox_painting_wid {
                    if let Some(w) = self
                        .windows
                        .iter()
                        .find(|w| w.open && !w.minimized && w.window_id == pwid)
                        .copied()
                    {
                        let cr = Self::sandbox_canvas_rect_for(w.current_display_rect());
                        if cr.w > 0 && cr.h > 0 && cr.contains_point(self.cursor_x, self.cursor_y) {
                            let rx = (((self.cursor_x - cr.x as i32) as i64) * (USER_WIN_CANVAS_WIDTH as i64)
                                / (cr.w as i64)) as i32;
                            let ry = (((self.cursor_y - cr.y as i32) as i64) * (USER_WIN_CANVAS_HEIGHT as i64)
                                / (cr.h as i64)) as i32;
                            self.pending_sandbox_pointers.push((pwid, rx, ry, 1));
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
                if self.dragging_brightness_slider {
                    self.dragging_brightness_slider = false;
                    dirty.mark_full();
                    return true;
                }
                if self.dragging_volume_slider {
                    self.dragging_volume_slider = false;
                    if !self.settings_hub.sound_muted && self.settings_hub.audio_output_count > 0 {
                        self.pending_audio_test_tone = true;
                    }
                    dirty.mark_dirty(self.top_menubar_rect());
                }
                self.dragging_win = None;
                self.resizing_win = None;
                if let Some(pwid) = self.sandbox_painting_wid.take() {
                    self.pending_sandbox_pointers.push((pwid, -1, -1, 0));
                }
                if let Some(tdrag) = self.dragging_taskbar.take() {
                    if tdrag.moved {
                        dirty.mark_dirty(self.bottom_taskbar_rect());
                    } else {
                        let app = tdrag.app;
                        let wcnt = self.window_count_for_app(app);
                        if !self.all_apps_open && wcnt >= 2 {
                            if self.taskbar_preview_app == Some(app) {
                                self.taskbar_preview_app = None;
                                self.taskbar_preview_hover_wid = None;
                            } else {
                                self.taskbar_preview_app = Some(app);
                                self.taskbar_preview_hover_wid = None;
                            }
                            dirty.mark_full();
                        } else if !self.all_apps_open {
                            if let Some(fw) = self.focused_window().copied() {
                                if fw.app == app {
                                    self.taskbar_preview_app = None;
                                    self.minimize_window(fw.window_id, dirty);
                                    self.sync_jelly_hover(dirty);
                                    dirty.mark_dirty(old_r);
                                    dirty.mark_dirty(Rect::new(self.cursor_x as u32, self.cursor_y as u32, 22, 22));
                                    return true;
                                }
                            }
                            self.taskbar_preview_app = None;
                            self.launch_or_focus_app(app, dirty);
                        } else {
                            self.taskbar_preview_app = None;
                            self.launch_or_focus_app(app, dirty);
                        }
                    }
                }
                if let Some(wdrag) = self.dragging_widget.take() {
                    if wdrag.moved {
                        let drop_r = Rect::new(
                            wdrag.cur_x.max(0) as u32,
                            wdrag.cur_y.max(0) as u32,
                            wdrag.w,
                            wdrag.h,
                        );
                        if wdrag.from_start_menu {
                            let _ = self.pin_desktop_widget_at(wdrag.kind, drop_r, dirty);
                        } else if let Some(wid) = wdrag.widget_id {
                            if let Some(pw) = self.pinned_widgets.iter_mut().find(|p| p.id == wid) {
                                pw.rect = drop_r;
                            }
                            dirty.mark_full();
                        }
                    }
                }
                if let Some(idrag) = self.dragging_icon.take() {
                    if idrag.moved {
                        let float_rect = Rect::new(
                            (idrag.cur_x.max(0) as u32).saturating_sub(18),
                            (idrag.cur_y.max(0) as u32).saturating_sub(8),
                            84,
                            84,
                        );
                        dirty.mark_dirty(float_rect);
                        if idrag.app_idx < self.icon_grid_pos.len() {
                            let old_slot = self.icon_grid_pos[idrag.app_idx];
                            let target_slot =
                                self.snap_point_to_desktop_grid(idrag.cur_x + 24, idrag.cur_y + 24);
                            if target_slot != old_slot {
                                let lim = self.desktop_apps.len().min(self.icon_grid_pos.len());
                                for other in 0..lim {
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
                if self.about_dialog_open || self.security_ui.is_account_modal_open() {
                    return true;
                }
                let prev_ctx = self.taskbar_ctx_menu_rect();
                if !prev_ctx.is_empty() {
                    self.taskbar_ctx_menu = None;
                    dirty.mark_dirty(prev_ctx);
                }
                self.close_global_ctx_menu(dirty);
                let (items, len) = self.taskbar_items();
                for (idx, &app) in items[..len].iter().enumerate() {
                    let pr = self.taskbar_app_pill_rect(idx);
                    if pr.contains_point(x, y) {
                        self.taskbar_preview_app = None;
                        self.taskbar_preview_hover_wid = None;
                        self.taskbar_ctx_menu = Some(TaskbarContextMenu {
                            app,
                            anchor_x: pr.x as i32,
                            anchor_y: pr.y as i32,
                        });
                        dirty.mark_full();
                        return true;
                    }
                }
                if self.is_top_menubar_visible()
                    && self.menubar_input_method_pill_rect().contains_point(x, y)
                {
                    self.cycle_input_method(dirty);
                    return true;
                }
                if self.bottom_taskbar_rect().contains_point(x, y) {
                    self.open_global_ctx_menu(GlobalCtxTarget::TaskbarBlank, x, y, dirty);
                    return true;
                }
                if self.all_apps_open {
                    return true;
                }
                if self.is_top_menubar_visible() && self.top_menubar_rect().contains_point(x, y) {
                    return true;
                }
                let hit_win = self
                    .focused_window()
                    .copied()
                    .filter(|w| {
                        w.open
                            && !w.minimized
                            && w.workspace_idx == self.active_workspace_idx
                            && w.current_display_rect().contains_point(x, y)
                    })
                    .or_else(|| {
                        self.windows.iter().copied().find(|w| {
                            w.open
                                && !w.minimized
                                && w.workspace_idx == self.active_workspace_idx
                                && w.current_display_rect().contains_point(x, y)
                        })
                    });
                if let Some(w) = hit_win {
                    let target = if w.app == SystemAppId::Terminal {
                        GlobalCtxTarget::TerminalWindow(w.window_id, w.instance_slot)
                    } else if w.app == SystemAppId::Files {
                        GlobalCtxTarget::FilesWindow(w.window_id, w.instance_slot)
                    } else {
                        GlobalCtxTarget::AppWindow(w.window_id)
                    };
                    self.open_global_ctx_menu(target, x, y, dirty);
                    return true;
                }
                for pw in self.pinned_widgets.iter().rev() {
                    if pw.rect.contains_point(x, y) {
                        self.selected_widget_id = Some(pw.id);
                        self.selected_desktop_icon = None;
                        self.selected_desktop_vfs_idx = None;
                        self.open_global_ctx_menu(GlobalCtxTarget::DesktopWidget(pw.id), x, y, dirty);
                        return true;
                    }
                }
                for idx in 0..self.desktop_apps.len() {
                    if self.desktop_icon_hit_rect(idx).contains_point(x, y) {
                        self.selected_desktop_icon = Some(idx);
                        self.selected_desktop_vfs_idx = None;
                        let app = self.desktop_apps[idx];
                        self.open_global_ctx_menu(GlobalCtxTarget::DesktopIcon(idx, app), x, y, dirty);
                        return true;
                    }
                }
                for vidx in 0..self.desktop_vfs_entries.len() {
                    if self.desktop_vfs_icon_hit_rect(vidx).contains_point(x, y) {
                        self.selected_desktop_icon = None;
                        self.selected_desktop_vfs_idx = Some(vidx);
                        self.open_global_ctx_menu(GlobalCtxTarget::DesktopVfsItem(vidx), x, y, dirty);
                        return true;
                    }
                }
                self.open_global_ctx_menu(GlobalCtxTarget::DesktopBlank, x, y, dirty);
                true
            }
            InputEventMsg::PointerButton {
                button: 2,
                pressed: true,
                x,
                y,
            } => {
                self.cursor_x = x.clamp(0, self.surface.width.saturating_sub(1) as i32);
                self.cursor_y = y.clamp(0, self.surface.height.saturating_sub(1) as i32);
                let (items, len) = self.taskbar_items();
                for (idx, &app) in items[..len].iter().enumerate() {
                    if self.taskbar_app_pill_rect(idx).contains_point(x, y) {
                        let _ = self.launch_new_window(app, dirty);
                        return true;
                    }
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
                self.resizing_win = None;

                if self.security_ui.is_account_modal_open() {
                    let (ux, uy, uw, uh) = self.surface.usable_rect();
                    self.security_ui.handle_account_modal_pointer(
                        ux,
                        uy,
                        uw,
                        uh,
                        self.cursor_x,
                        self.cursor_y,
                    );
                    dirty.mark_full();
                    return true;
                }

                // 0. 工作列右鍵選單、Windows 7 懸浮預覽列、關於視窗、系統選單與輸入法選單
                if self.handle_taskbar_ctx_menu_click(x, y, dirty) {
                    return true;
                }
                if self.handle_global_ctx_menu_click(x, y, dirty) {
                    return true;
                }
                if self.handle_taskbar_preview_click(x, y, dirty) {
                    return true;
                }
                if self.handle_system_menu_click(x, y, dirty) {
                    return true;
                }
                if self.handle_top_menu_click(x, y, dirty) {
                    return true;
                }
                if self.handle_ime_menu_click(x, y, dirty) {
                    return true;
                }
                if self.handle_d1_menubar_panels_click(x, y, dirty) {
                    return true;
                }
                if self.handle_search_click(x, y, dirty) {
                    return true;
                }
                if self.handle_workspace_switcher_click(x, y, dirty) {
                    return true;
                }

                // 1. 左下角 Taskbar 啟動按鈕 -> 依動畫熱區命中切換 Start Screen
                let start_hit = self
                    .jelly_params(JellyBtnId::StartButton)
                    .transform_rect(self.start_button_rect());
                if start_hit.contains_point(x, y) {
                    self.set_all_apps_open(!self.all_apps_open, dirty);
                    return true;
                }

                // 2. 底部動態 Taskbar 膠囊按鈕 -> 依動畫熱區命中支援拖曳排序與啟動聚焦
                let (tb_items, tb_len) = self.taskbar_items();
                for (idx, &app) in tb_items[..tb_len].iter().enumerate() {
                    let pr = self.taskbar_app_pill_rect(idx);
                    let hit_pr = JellyBtnId::taskbar_pill(idx)
                        .map(|id| self.jelly_params(id).transform_rect(pr))
                        .unwrap_or(pr);
                    if hit_pr.contains_point(x, y) {
                        self.dragging_taskbar = Some(TaskbarDragState {
                            app,
                            press_x: x,
                            press_y: y,
                            cur_x: x,
                            grab_dx: x - pr.x as i32,
                            moved: false,
                        });
                        dirty.mark_dirty(self.bottom_taskbar_rect());
                        return true;
                    }
                }

                // 3. 頂部選單列右側輸入法膠囊 -> 依動畫熱區命中展開下拉選單
                if self.is_top_menubar_visible()
                    && self
                        .jelly_params(JellyBtnId::MenuBarIme)
                        .transform_rect(self.menubar_input_method_pill_rect())
                        .contains_point(x, y)
                {
                    self.set_ime_menu_open(!self.ime_menu_open, dirty);
                    return true;
                }

                // 4. Start Screen 互動（分頁滑動與應用程式熱區均跟隨果凍動畫同步）
                if self.all_apps_open {
                    let (t1_r, t2_r) = self.all_apps_tab_rects();
                    if self.jelly_params(JellyBtnId::StartTabApps).transform_rect(t1_r).contains_point(x, y) {
                        self.set_widgets_tab_active(false, dirty);
                        return true;
                    }
                    if self.jelly_params(JellyBtnId::StartTabWidgets).transform_rect(t2_r).contains_point(x, y) {
                        self.set_widgets_tab_active(true, dirty);
                        return true;
                    }
                    if !self.widgets_tab_active {
                        let reg_apps: Vec<SystemAppId> = self
                            .app_registry
                            .entries()
                            .iter()
                            .filter_map(|e| e.system_app)
                            .collect();
                        for app in reg_apps {
                            let ir = self.all_apps_builtin_item_rect(app);
                            let hit_ir = JellyBtnId::start_app_item(app.index())
                                .map(|id| self.jelly_params(id).transform_rect(ir))
                                .unwrap_or(ir);
                            if hit_ir.contains_point(x, y) {
                                if app == SystemAppId::Sandbox {
                                    let _ = self.launch_new_window(app, dirty);
                                } else {
                                    self.launch_or_focus_app(app, dirty);
                                }
                                return true;
                            }
                        }
                        let mut hit_ext_req: Option<(
                            AppPersonalityOrigin,
                            [u8; 64],
                            u8,
                            Option<abi::ipc_proto::BinaryFormatKind>,
                            abi::ipc_proto::LinuxDistroFlavor,
                            abi::ipc_proto::TargetCpuArch,
                        )> = None;
                        for card in self.compute_start_menu_cards_default() {
                            for (kind, r) in card.items {
                                let hit_r = if self.vfx.hover_jelly {
                                    match kind {
                                        StartMenuItemKind::RegistryExternal(ridx) => self
                                            .jelly
                                            .dyn_params(DynJellyKey::StartRegistryApp(ridx))
                                            .transform_rect(r),
                                        StartMenuItemKind::ManualExternal(eslot) => self
                                            .jelly
                                            .dyn_params(DynJellyKey::StartManualApp(eslot))
                                            .transform_rect(r),
                                        StartMenuItemKind::System(_) => r,
                                    }
                                } else {
                                    r
                                };
                                if hit_r.contains_point(x, y) {
                                    match kind {
                                        StartMenuItemKind::RegistryExternal(ridx) => {
                                            if let Some(ent) = self.app_registry.entries().get(ridx) {
                                                hit_ext_req = Some((
                                                    ent.origin,
                                                    ent.exec_path,
                                                    ent.exec_path_len,
                                                    ent.format_hint,
                                                    ent.distro,
                                                    ent.target_arch,
                                                ));
                                            }
                                        }
                                        StartMenuItemKind::ManualExternal(eslot) => {
                                            if eslot < self.external_apps.len() && self.external_apps[eslot].active {
                                                let (eb, el) = AppRegistryEntry::copy_str_buf::<64>(
                                                    "/apps/bin/sandbox-canvas.elf",
                                                );
                                                hit_ext_req = Some((
                                                    self.external_apps[eslot].origin,
                                                    eb,
                                                    el,
                                                    None,
                                                    abi::ipc_proto::LinuxDistroFlavor::Generic,
                                                    abi::ipc_proto::TargetCpuArch::Any,
                                                ));
                                            }
                                        }
                                        StartMenuItemKind::System(_) => {}
                                    }
                                }
                            }
                        }
                        if let Some((orig, eb, el, fmt, distro, t_arch)) = hit_ext_req {
                            let path_s = core::str::from_utf8(&eb[..(el as usize).min(eb.len())])
                                .unwrap_or("");
                            let _ = self.launch_external_sandbox_full(
                                orig, path_s, fmt, distro, t_arch, dirty,
                            );
                            return true;
                        }
                    } else {
                        for kind in [DesktopWidgetKind::SystemTelemetry, DesktopWidgetKind::SecurityIme] {
                            let cr = self.start_menu_widget_card_rect(kind);
                            if !cr.is_empty() && cr.contains_point(x, y) {
                                let w_w = cr.w.clamp(220, 290);
                                let w_h = 148u32;
                                let gdx = (x - cr.x as i32).clamp(16, (w_w.saturating_sub(16)) as i32);
                                let gdy = (y - cr.y as i32).clamp(14, (w_h.saturating_sub(14)) as i32);
                                self.dragging_widget = Some(WidgetDragState {
                                    from_start_menu: true,
                                    kind,
                                    widget_id: None,
                                    grab_dx: gdx,
                                    grab_dy: gdy,
                                    press_x: x,
                                    press_y: y,
                                    cur_x: x - gdx,
                                    cur_y: y - gdy,
                                    w: w_w,
                                    h: w_h,
                                    moved: false,
                                });
                                return true;
                            }
                        }
                    }
                    return true;
                }

                // 5. 已開啟視窗互動（關閉、放大／還原、縮小、標題列拖曳、系統設定按鈕）
                let mut zi = self.z_order.len();
                while zi > 0 {
                    zi -= 1;
                    let slot = self.z_order[zi];
                    let wcopy = self.windows[slot];
                    let vis_r = wcopy.current_display_rect();
                    if !wcopy.open || wcopy.minimized || wcopy.workspace_idx != self.active_workspace_idx {
                        continue;
                    }
                    let resize_edges = if !wcopy.maximized
                        && !(self.is_top_menubar_visible() && self.top_menubar_rect().contains_point(x, y))
                        && !self.bottom_taskbar_rect().contains_point(x, y)
                    {
                        Self::window_resize_edges_for(vis_r, x, y)
                    } else {
                        0
                    };
                    let inside_win = wcopy.rect.contains_point(x, y) || vis_r.contains_point(x, y);
                    if !inside_win && resize_edges == 0 {
                        continue;
                    }
                    let is_top_focus = self
                        .focused_window()
                        .map(|fw| fw.window_id == wcopy.window_id)
                        .unwrap_or(false);
                    let w_hit = |id: JellyBtnId, rc: Rect| -> Rect {
                        if is_top_focus {
                            self.jelly_params(id).transform_rect(rc)
                        } else {
                            rc
                        }
                    };
                    if Self::window_close_rect(&wcopy).contains_point(x, y)
                        || w_hit(JellyBtnId::WinClose, Self::close_rect_for(vis_r)).contains_point(x, y)
                    {
                        self.close_window(wcopy.window_id, dirty);
                        return true;
                    }
                    if Self::window_maximize_rect(&wcopy).contains_point(x, y)
                        || w_hit(JellyBtnId::WinMaximize, Self::maximize_rect_for(vis_r)).contains_point(x, y)
                    {
                        self.toggle_maximize_window(wcopy.window_id, dirty);
                        return true;
                    }
                    if Self::window_minimize_rect(&wcopy).contains_point(x, y)
                        || w_hit(JellyBtnId::WinMinimize, Self::minimize_rect_for(vis_r)).contains_point(x, y)
                    {
                        self.minimize_window(wcopy.window_id, dirty);
                        return true;
                    }

                    self.promote_slot_to_top(slot);
                    if resize_edges != 0 {
                        let base_rect = self.windows[slot].current_display_rect();
                        self.windows[slot].cancel_anim();
                        self.windows[slot].rect = base_rect;
                        self.resizing_win = Some(ResizeState {
                            window_id: wcopy.window_id,
                            edges: resize_edges,
                            press_x: x,
                            press_y: y,
                            orig_rect: base_rect,
                        });
                        self.hover_resize_win = Some((wcopy.window_id, resize_edges));
                        dirty.mark_dirty(Self::window_visual_bounds(base_rect));
                        return true;
                    }
                    if y < (wcopy.rect.y + 38) as i32 {
                        self.dragging_win = Some(DragState {
                            window_id: wcopy.window_id,
                            grab_dx: x - wcopy.rect.x as i32,
                            grab_dy: y - wcopy.rect.y as i32,
                            press_x: x,
                            press_y: y,
                        });
                    } else if wcopy.app == SystemAppId::Sandbox {
                        let vr = wcopy.current_display_rect();
                        let cr = Self::sandbox_canvas_rect_for(vr);
                        let (theme_r, clear_r, hang_r, fault_r) = Self::sandbox_toolbar_btn_rects(vr);
                        let is_unresp = self
                            .sandbox_slots
                            .get(wcopy.instance_slot)
                            .map(|s| s.unresponsive)
                            .unwrap_or(false);
                        if fault_r.contains_point(x, y) {
                            if is_unresp {
                                let _ = self.close_window(wcopy.window_id, dirty);
                            } else {
                                self.enqueue_menu_command(wcopy.window_id, SANDBOX_CMD_TRIGGER_FAULT);
                            }
                        } else if hang_r.contains_point(x, y) {
                            if is_unresp {
                                let _ = self.close_window(wcopy.window_id, dirty);
                            } else {
                                self.enqueue_menu_command(
                                    wcopy.window_id,
                                    abi::ipc_proto::SANDBOX_CMD_TRIGGER_HANG,
                                );
                            }
                        } else if clear_r.contains_point(x, y) {
                            self.enqueue_menu_command(wcopy.window_id, SANDBOX_CMD_CLEAR_CANVAS);
                        } else if theme_r.contains_point(x, y) {
                            let next_cmd = if let Some(s) = self.sandbox_slots.get_mut(wcopy.instance_slot) {
                                s.theme_cycle = (s.theme_cycle + 1) % 3;
                                match s.theme_cycle {
                                    1 => SANDBOX_CMD_THEME_EMERALD,
                                    2 => SANDBOX_CMD_THEME_AMBER,
                                    _ => SANDBOX_CMD_THEME_VIOLET,
                                }
                            } else {
                                SANDBOX_CMD_THEME_EMERALD
                            };
                            self.enqueue_menu_command(wcopy.window_id, next_cmd);
                        } else if cr.w > 0 && cr.h > 0 && cr.contains_point(x, y) {
                            let rx = (((x - cr.x as i32) as i64) * (USER_WIN_CANVAS_WIDTH as i64)
                                / (cr.w as i64)) as i32;
                            let ry = (((y - cr.y as i32) as i64) * (USER_WIN_CANVAS_HEIGHT as i64)
                                / (cr.h as i64)) as i32;
                            self.sandbox_painting_wid = Some(wcopy.window_id);
                            self.pending_sandbox_pointers
                                .push((wcopy.window_id, rx, ry, 1));
                        }
                        dirty.mark_dirty(vr);
                    } else if wcopy.app == SystemAppId::Settings {
                        let side_w = Self::settings_sidebar_width_for(wcopy.rect);
                        let (cx_nav, cw_nav) = Self::settings_content_bounds_for(wcopy.rect);
                        let nav_hit = self.settings_hub.handle_header_or_sidebar_click(
                            wcopy.rect,
                            side_w,
                            cx_nav,
                            cw_nav,
                            x,
                            y,
                            self.locale(),
                            self.is_developer_mode_enabled(),
                        );
                        let handled_nav = if let Some(mut_act) = nav_hit {
                            self.apply_settings_mutation(mut_act, dirty);
                            true
                        } else {
                            false
                        };

                        if !handled_nav {
                            self.settings_hub.search_focused = false;
                            let eff_scroll = self.settings_scroll_y.min(self.settings_max_scroll_for(wcopy.rect));
                            let in_pane_y = eff_scroll == 0
                                || self.settings_dropdown != SettingsDropdown::None
                                || (y >= (wcopy.rect.y + 76) as i32 && y < wcopy.rect.bottom() as i32);
                            if in_pane_y {
                            let orig_y = y;
                            let y = y + eff_scroll as i32;
                            let mut handled_hub_pane = false;
                            if self.settings_hub.active_tab == settings_hub::SettingsTab::UiAppearance {
                                for vfx_idx in 0..4 {
                                    let v_rc = Self::settings_vfx_toggle_rect(&wcopy, vfx_idx);
                                    let v_hit = JellyBtnId::settings_vfx_toggle(vfx_idx)
                                        .map(|id| self.jelly_params(id).transform_rect(v_rc))
                                        .unwrap_or(v_rc);
                                    if v_hit.contains_point(x, y) {
                                        self.apply_settings_mutation(
                                            settings_hub::SettingsMutation::ToggleVfx(vfx_idx),
                                            dirty,
                                        );
                                        return true;
                                    }
                                }
                            }
                            if let Some(pane_mut) = self.settings_hub.handle_pane_click(
                                wcopy.rect,
                                cx_nav,
                                cw_nav,
                                x,
                                y,
                                self.taskbar_search_visible,
                                self.dnd_enabled,
                                self.lock_power.slide_curtain_enabled,
                            ) {
                                self.apply_settings_mutation(pane_mut, dirty);
                                handled_hub_pane = true;
                            }
                            if !handled_hub_pane {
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
                                            if self
                                                .jelly_params(JellyBtnId::SettingsLang)
                                                .transform_rect(Self::settings_language_button_rect(&wcopy))
                                                .contains_point(x, y)
                                            {
                                                self.set_settings_dropdown(SettingsDropdown::Language, dirty);
                                            } else if self
                                                .jelly_params(JellyBtnId::SettingsDialect)
                                                .transform_rect(Self::settings_dialect_button_rect(&wcopy))
                                                .contains_point(x, y)
                                            {
                                                self.set_settings_dropdown(SettingsDropdown::Dialect, dirty);
                                            } else if self
                                                .jelly_params(JellyBtnId::SettingsIme)
                                                .transform_rect(Self::settings_ime_button_rect(&wcopy))
                                                .contains_point(x, y)
                                            {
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
                                        let v_rc = Self::settings_vfx_toggle_rect(&wcopy, vfx_idx);
                                        let v_hit = JellyBtnId::settings_vfx_toggle(vfx_idx)
                                            .map(|id| self.jelly_params(id).transform_rect(v_rc))
                                            .unwrap_or(v_rc);
                                        if v_hit.contains_point(x, y) {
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
                                SettingsCategory::SystemStorage => {
                                    for si in 0..4usize {
                                        if self.removable_views[si].mounted
                                            && self.settings_storage_eject_rect_for(wcopy.rect, si).contains_point(x, y)
                                        {
                                            let sl = self.removable_views[si].slot;
                                            self.request_removable_eject(sl, dirty);
                                            break;
                                        }
                                    }
                                }
                                SettingsCategory::AccountsIdentity => {
                                    let (cx, cw) = Self::settings_content_bounds_for(vis_r);
                                    let sec_sc = eff_scroll.min(vis_r.y);
                                    let _ = self.security_ui.handle_settings_accounts_click(
                                        cx, cw, vis_r.y - sec_sc, x, orig_y,
                                    );
                                }
                                SettingsCategory::PrivacyPermissions => {
                                    let (cx, cw) = Self::settings_content_bounds_for(vis_r);
                                    let _ = self.security_ui.handle_settings_privacy_click_scrolled(
                                        cx, cw, vis_r.y, eff_scroll, x, orig_y,
                                    );
                                }
                                SettingsCategory::DeveloperMode => {
                                    if self.security_ui.active_user_developer_mode() {
                                        let (cx, cw) = Self::settings_content_bounds_for(vis_r);
                                        let sec_sc = eff_scroll.min(vis_r.y);
                                        let wy = vis_r.y - sec_sc;
                                        if let Some(sim_t) = security_ui::SecurityAndIdentityUi::check_dev_sim_click(
                                            cx, cw, wy, x, orig_y,
                                        ) {
                                            match sim_t {
                                                security_ui::DevSimToggle::BluetoothVhci => {
                                                    if self.settings_hub.bt_is_virtual_hci {
                                                        self.pending_bt_actions.push(ShellBluetoothAction::DetachVirtualHci);
                                                    } else {
                                                        self.pending_bt_actions.push(ShellBluetoothAction::AttachVirtualHci);
                                                    }
                                                }
                                                security_ui::DevSimToggle::Wifi80211Sim => {
                                                    if self.settings_hub.wifi_is_virtual_80211 {
                                                        self.pending_net_ui_actions.push(ShellNetworkAction::DetachVirtual80211);
                                                    } else {
                                                        self.pending_net_ui_actions.push(ShellNetworkAction::AttachVirtual80211);
                                                    }
                                                }
                                                security_ui::DevSimToggle::PrintEsclSim => {
                                                    if self.settings_hub.print_sim_attached {
                                                        self.pending_net_ui_actions.push(ShellNetworkAction::PrintDetachSim);
                                                    } else {
                                                        self.pending_net_ui_actions.push(ShellNetworkAction::PrintAttachSim);
                                                    }
                                                }
                                                security_ui::DevSimToggle::InetDavSim => {
                                                    if self.settings_hub.inet_dav_sim_attached {
                                                        self.pending_net_ui_actions.push(ShellNetworkAction::InetDetachDavSim);
                                                    } else {
                                                        self.pending_net_ui_actions.push(ShellNetworkAction::InetAttachDavSim);
                                                    }
                                                }
                                                security_ui::DevSimToggle::VpnDropDrill => {
                                                    self.pending_net_ui_actions.push(ShellNetworkAction::VpnDropOrReset);
                                                }
                                            }
                                            dirty.mark_full();
                                        } else {
                                            let _ = self.security_ui.handle_settings_developer_click(
                                                cx, cw, wy, x, orig_y,
                                            );
                                        }
                                    }
                                }
                            }
                            }
                            }
                        }
                    } else if wcopy.app == SystemAppId::Files {
                        self.handle_files_explorer_click(vis_r, x, y, dirty);
                    } else if wcopy.app == SystemAppId::Security {
                        match self.security_ui.handle_security_window_click(vis_r, x, y) {
                            security_ui::SecurityClickOutcome::OpenSettingsAccounts => {
                                self.launch_or_focus_app(SystemAppId::Settings, dirty);
                                self.set_settings_category(SettingsCategory::AccountsIdentity, dirty);
                            }
                            security_ui::SecurityClickOutcome::OpenSettingsPrivacy => {
                                self.launch_or_focus_app(SystemAppId::Settings, dirty);
                                self.set_settings_category(SettingsCategory::PrivacyPermissions, dirty);
                            }
                            security_ui::SecurityClickOutcome::OpenSettingsSystem => {
                                self.launch_or_focus_app(SystemAppId::Settings, dirty);
                                self.set_settings_category(SettingsCategory::SystemStorage, dirty);
                            }
                            security_ui::SecurityClickOutcome::None
                            | security_ui::SecurityClickOutcome::Redraw => {}
                        }
                    }
                    self.sync_jelly_hover(dirty);
                    dirty.mark_full();
                    return true;
                }

                                // 5b. 桌面常駐小工具互動（點擊右上角刪除鈕移除，其餘區域按住自由拖曳重排）
                for idx in (0..self.pinned_widgets.len()).rev() {
                    let pw = self.pinned_widgets[idx];
                    if pw.rect.contains_point(x, y) {
                        if Self::desktop_widget_close_rect(pw.rect).contains_point(x, y) {
                            let _ = self.remove_pinned_desktop_widget(pw.id, dirty);
                            return true;
                        }
                        if idx + 1 < self.pinned_widgets.len() {
                            let item = self.pinned_widgets.remove(idx);
                            self.pinned_widgets.push(item);
                        }
                        self.selected_widget_id = Some(pw.id);
                        self.selected_desktop_icon = None;
                        self.selected_desktop_vfs_idx = None;
                        self.dragging_widget = Some(WidgetDragState {
                            from_start_menu: false,
                            kind: pw.kind,
                            widget_id: Some(pw.id),
                            grab_dx: x - pw.rect.x as i32,
                            grab_dy: y - pw.rect.y as i32,
                            press_x: x,
                            press_y: y,
                            cur_x: pw.rect.x as i32,
                            cur_y: pw.rect.y as i32,
                            w: pw.rect.w,
                            h: pw.rect.h,
                            moved: false,
                        });
                        dirty.mark_dirty(pw.rect);
                        return true;
                    }
                }
                if self.selected_widget_id.take().is_some() {
                    dirty.mark_full();
                }

                // 6. 桌面圖示互動：單擊選取並進入可拖曳狀態；500ms 內雙擊同一圖示才啟動應用程式
                if self.settings_hub.desktop_show_system_icons {
                for idx in 0..self.desktop_apps.len() {
                    let app = self.desktop_apps[idx];
                    let sq = self.desktop_icon_rect(idx);
                    let hit = self.desktop_icon_hit_rect(idx);
                    if hit.contains_point(x, y) {
                        if let Some(prev_sel) = self.selected_desktop_icon {
                            if prev_sel != idx {
                                dirty.mark_dirty(self.desktop_icon_hit_rect(prev_sel));
                            }
                        }
                        if let Some(prev_v) = self.selected_desktop_vfs_idx.take() {
                            dirty.mark_dirty(self.desktop_vfs_icon_hit_rect(prev_v));
                        }
                        self.selected_desktop_icon = Some(idx);
                        dirty.mark_dirty(hit);

                        let is_double_click = self.last_icon_click_idx == Some(idx)
                            && self.ui_clock_ms.saturating_sub(self.last_icon_click_ms) <= 500;
                        if is_double_click {
                            self.last_icon_click_idx = None;
                            self.dragging_icon = None;
                            if self.app_registry.is_multi_instance(app) {
                                let _ = self.launch_new_window(app, dirty);
                            } else {
                                let _ = self.launch_or_focus_app(app, dirty);
                            }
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

                // 6b. 桌面真實目錄（/Users/{user}/Desktop）檔案與資料夾互動：單擊選取、雙擊開啟
                for vidx in 0..self.desktop_vfs_entries.len() {
                    let hit = self.desktop_vfs_icon_hit_rect(vidx);
                    if !hit.is_empty() && hit.contains_point(x, y) {
                        if let Some(prev_sel) = self.selected_desktop_icon.take() {
                            dirty.mark_dirty(self.desktop_icon_hit_rect(prev_sel));
                        }
                        if let Some(prev_v) = self.selected_desktop_vfs_idx {
                            if prev_v != vidx {
                                dirty.mark_dirty(self.desktop_vfs_icon_hit_rect(prev_v));
                            }
                        }
                        self.selected_desktop_vfs_idx = Some(vidx);
                        dirty.mark_dirty(hit);

                        let is_double_click = self.last_vfs_icon_click_idx == Some(vidx)
                            && self.ui_clock_ms.saturating_sub(self.last_vfs_icon_click_ms) <= 500;
                        if is_double_click {
                            self.last_vfs_icon_click_idx = None;
                            self.open_desktop_vfs_entry(vidx, dirty);
                        } else {
                            self.last_vfs_icon_click_idx = Some(vidx);
                            self.last_vfs_icon_click_ms = self.ui_clock_ms;
                        }
                        return true;
                    }
                }
                }

                // 點擊桌面空白區域：取消桌面圖示選取並重置雙擊計時
                if let Some(prev_sel) = self.selected_desktop_icon.take() {
                    dirty.mark_dirty(self.desktop_icon_hit_rect(prev_sel));
                }
                if let Some(prev_v) = self.selected_desktop_vfs_idx.take() {
                    dirty.mark_dirty(self.desktop_vfs_icon_hit_rect(prev_v));
                }
                self.last_icon_click_idx = None;
                self.last_vfs_icon_click_idx = None;

                dirty.mark_dirty(Rect::new(self.cursor_x as u32, self.cursor_y as u32, 22, 22));
                true
            }
            InputEventMsg::KeyInput {
                keycode,
                modifiers,
                pressed,
            } => {
                let mb: u8 = match keycode {
                    42 => 1 << 0,  // KEY_LEFTSHIFT
                    54 => 1 << 1,  // KEY_RIGHTSHIFT
                    29 => 1 << 2,  // KEY_LEFTCTRL
                    97 => 1 << 3,  // KEY_RIGHTCTRL
                    56 => 1 << 4,  // KEY_LEFTALT
                    100 => 1 << 5, // KEY_RIGHTALT
                    _ => 0,
                };
                if mb != 0 {
                    if pressed {
                        self.kbd_mod_bits |= mb;
                    } else {
                        self.kbd_mod_bits &= !mb;
                    }
                }
                let modifiers = modifiers
                    | (if (self.kbd_mod_bits & 0x03) != 0 { 0x01 } else { 0 })
                    | (if (self.kbd_mod_bits & 0x0C) != 0 { 0x02 } else { 0 })
                    | (if (self.kbd_mod_bits & 0x30) != 0 { 0x04 } else { 0 });
                if self.security_ui.is_account_modal_open() {
                    if pressed {
                        let shift = (modifiers & 0x01) != 0;
                        self.security_ui.handle_account_modal_key(keycode, shift);
                        dirty.mark_full();
                    }
                    return true;
                }
                if pressed && keycode == 57 && (modifiers & 0x02) != 0 && (modifiers & 0x04) == 0 {
                    self.cycle_input_method(dirty);
                    return true;
                }
                if pressed && (modifiers & 0x06) == 0x06 {
                    if keycode == 105 {
                        // Ctrl + Alt + Left: 切換至上一個虛擬桌面
                        let _ = self.step_workspace(-1, dirty);
                        return true;
                    }
                    if keycode == 106 {
                        // Ctrl + Alt + Right: 切換至下一個虛擬桌面
                        let _ = self.step_workspace(1, dirty);
                        return true;
                    }
                }
                if self.settings_hub.search_focused
                    && self.focused_window().map(|w| w.app) == Some(SystemAppId::Settings)
                {
                    if pressed {
                        match keycode {
                            1 => {
                                if !self.settings_hub.search_query.is_empty() {
                                    self.settings_hub.search_query.clear();
                                    self.settings_hub.sidebar_scroll_y = 0;
                                } else {
                                    self.settings_hub.search_focused = false;
                                }
                                dirty.mark_full();
                            }
                            14 => {
                                self.settings_hub.backspace_search();
                                dirty.mark_full();
                            }
                            28 => {
                                let matches = self
                                    .settings_hub
                                    .matching_tabs(self.locale(), self.is_developer_mode_enabled());
                                if let Some(&first_tab) = matches.first() {
                                    self.set_settings_tab(first_tab, dirty);
                                }
                            }
                            _ => {
                                if (modifiers & 0x06) == 0 {
                                    if let Some(ch) = Self::search_evdev_to_ascii(keycode, (modifiers & 0x01) != 0) {
                                        let mut buf = [0u8; 4];
                                        let s = ch.encode_utf8(&mut buf);
                                        self.settings_hub.push_search_str(s);
                                        dirty.mark_full();
                                    }
                                }
                            }
                        }
                    }
                    return true;
                }
                if pressed && keycode == terminal::KEY_ESC {
                    if self.about_dialog_open {
                        self.close_about_dialog(dirty);
                        return true;
                    }
                    if self.global_ctx_menu.is_some() {
                        self.close_global_ctx_menu(dirty);
                        return true;
                    }
                    if self.dragging_widget.take().is_some() {
                        dirty.mark_full();
                        return true;
                    }
                    if self.workspace_switcher_open {
                        self.set_workspace_switcher_open(false, dirty);
                        return true;
                    }
                    if self.search_focus != SearchFocus::None {
                        self.close_search(dirty);
                        return true;
                    }
                    if self.app_title_menu_open || self.control_center_open || self.notif_center_open {
                        self.close_d1_menubar_panels(dirty);
                        return true;
                    }
                    if self.taskbar_ctx_menu.is_some() {
                        let mr = self.taskbar_ctx_menu_rect();
                        self.taskbar_ctx_menu = None;
                        dirty.mark_dirty(mr);
                        return true;
                    }
                    if self.taskbar_preview_app.is_some() {
                        self.taskbar_preview_app = None;
                        self.taskbar_preview_hover_wid = None;
                        dirty.mark_full();
                        return true;
                    }
                    if self.system_menu_open {
                        self.close_system_menu(dirty);
                        return true;
                    }
                }

                if self.search_focus != SearchFocus::None {
                    self.handle_search_key_input(keycode, modifiers, pressed, dirty);
                    return true;
                }
                if self.all_apps_open && !self.widgets_tab_active && pressed {
                    let shift = (modifiers & 0x01) != 0;
                    if (modifiers & 0x06) == 0 && Self::search_evdev_to_ascii(keycode, shift).is_some() {
                        self.open_search(SearchFocus::StartMenu, dirty);
                        self.handle_search_key_input(keycode, modifiers, pressed, dirty);
                        return true;
                    }
                }
                if !self.all_apps_open {
                    if let Some(fw) = self.focused_window().copied() {
                        if fw.app == SystemAppId::Terminal {
                            self.active_term_slot = fw.instance_slot.min(self.terminals.len() - 1);
                            let ctx = self.terminal_runtime_view();
                            let out = self
                                .terminals[self.active_term_slot]
                                .handle_key_input(keycode, modifiers, pressed, &ctx);
                            self.apply_terminal_outcome(fw.current_display_rect(), out, dirty);
                        } else if fw.app == SystemAppId::Sandbox {
                            if self.ime_engine.mode() != self.input_method {
                                self.ime_engine.set_mode(self.input_method);
                            }
                            let ime_res = self.ime_engine.process_key(keycode, modifiers, pressed);
                            if ime_res.consumed {
                                let committed = ime_res.commit_str();
                                if !committed.is_empty() {
                                    self.pending_sandbox_ime.push((
                                        fw.window_id,
                                        alloc::string::String::from(committed),
                                    ));
                                }
                                self.pending_sandbox_preedit.push((
                                    fw.window_id,
                                    alloc::string::String::from(self.ime_engine.preedit_str()),
                                ));
                                dirty.mark_dirty(fw.current_display_rect());
                                dirty.mark_full();
                            } else {
                                self.pending_sandbox_keys
                                    .push((fw.window_id, keycode, modifiers, pressed));
                                if pressed && (modifiers & 0x02) == 0 {
                                    match keycode {
                                        2 => self.enqueue_menu_command(
                                            fw.window_id,
                                            SANDBOX_CMD_THEME_VIOLET,
                                        ),
                                        3 => self.enqueue_menu_command(
                                            fw.window_id,
                                            SANDBOX_CMD_THEME_EMERALD,
                                        ),
                                        4 => self.enqueue_menu_command(
                                            fw.window_id,
                                            SANDBOX_CMD_THEME_AMBER,
                                        ),
                                        46 => self.enqueue_menu_command(
                                            fw.window_id,
                                            SANDBOX_CMD_CLEAR_CANVAS,
                                        ),
                                        _ => {}
                                    }
                                }
                                dirty.mark_dirty(fw.current_display_rect());
                            }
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
                                    // KEY_ENTER 同一幀已由 KeyInput 觸發 execute_current_input，避免重複推入空白提示行
                                    return true;
                                }
                                NavAction::Back => {
                                    let out =
                                        self.terminals[self.active_term_slot].handle_key_input(KEY_ESC, 0, true, &ctx);
                                    self.apply_terminal_outcome(vr, out, dirty);
                                    return true;
                                }
                        NavAction::Up => {
                            let out = self.terminals[self.active_term_slot].handle_key_input(KEY_UP, 0, true, &ctx);
                            self.apply_terminal_outcome(vr, out, dirty);
                            return true;
                        }
                        NavAction::Down => {
                            let out = self.terminals[self.active_term_slot].handle_key_input(KEY_DOWN, 0, true, &ctx);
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
            InputEventMsg::PointerWheel {
                delta_x,
                delta_y,
                x,
                y,
            } => {
                self.cursor_x = x.clamp(0, self.surface.width.saturating_sub(1) as i32);
                self.cursor_y = y.clamp(0, self.surface.height.saturating_sub(1) as i32);
                if self.notif_center_open && delta_y != 0 && self.notif_center_rect().contains_point(self.cursor_x, self.cursor_y) {
                    let vis_cap = self.notif_center_visible_slots().max(1);
                    let max_scroll = self.notifications.len().saturating_sub(vis_cap);
                    let step = delta_y.unsigned_abs() as usize;
                    let next = if delta_y < 0 {
                        self.notif_scroll_idx.saturating_add(step).min(max_scroll)
                    } else {
                        self.notif_scroll_idx.saturating_sub(step)
                    };
                    if next != self.notif_scroll_idx {
                        self.notif_scroll_idx = next;
                        dirty.mark_dirty(self.notif_center_rect());
                    }
                    return true;
                }
                if self.all_apps_open && !self.widgets_tab_active && (delta_x != 0 || delta_y != 0) {
                    let pan_delta: i32 = if delta_x != 0 {
                        (delta_x as i32) * 120
                    } else {
                        -(delta_y as i32) * 120
                    };
                    let total_apps = self.app_registry.entries().len()
                        + self.external_apps.iter().filter(|e| e.active).count();
                    let max_scroll_x = if total_apps <= 8 {
                        0
                    } else {
                        (((total_apps - 8) as i32) * 90).min(1600)
                    };
                    let next = (self.scroll_x_spring.target_px() + pan_delta).clamp(0, max_scroll_x);
                    if next != self.scroll_x_spring.target_px() {
                        if self.vfx.animations {
                            self.scroll_x_spring.set_target(next);
                        } else {
                            self.scroll_x_spring.snap_to(next);
                        }
                        let (ux, uy, uw, _) = self.surface.usable_rect();
                        let bot = self.bottom_taskbar_rect();
                        dirty.mark_dirty(Rect::new(ux, uy, uw, bot.y.saturating_sub(uy)));
                    }
                    return true;
                }
                if !self.all_apps_open && delta_y != 0 {
                    if let Some(fw) = self.focused_window().copied() {
                        let vr = fw.current_display_rect();
                        if vr.contains_point(self.cursor_x, self.cursor_y) {
                            match fw.app {
                                SystemAppId::Terminal => {
                                    let ti = fw.instance_slot.min(self.terminals.len().saturating_sub(1));
                                    let term = &mut self.terminals[ti];
                                    let cur = term.scroll_back_rows();
                                    let cap = term.line_count().saturating_mul(8).max(64);
                                    let step = (delta_y.unsigned_abs() as usize).saturating_mul(3).max(3);
                                    let next = if delta_y > 0 {
                                        cur.saturating_add(step).min(cap)
                                    } else {
                                        cur.saturating_sub(step)
                                    };
                                    if next != cur {
                                        term.set_scroll_back_rows(next);
                                        dirty.mark_dirty(vr);
                                    }
                                    return true;
                                }
                                SystemAppId::Files => {
                                    let fi = fw.instance_slot.min(self.files_slots.len().saturating_sub(1));
                                    let next = {
                                        let finst = &self.files_slots[fi];
                                        let views = self.build_files_entry_views_for(fi);
                                        let model = ExplorerModel {
                                            locale: self.lang_profile.written,
                                            cwd: finst.cwd_str(),
                                            entries: &views,
                                            selected_idx: finst.selected_idx,
                                            preview_text: "",
                                            view_mode: finst.view_mode,
                                            scroll_offset: finst.scroll_row,
                                        };
                                        let drawer_h = self
                                            .files_motions
                                            .get(fi)
                                            .map(|m| m.drawer_height_px())
                                            .unwrap_or(30);
                                        let layout = build_explorer_layout(vr, &model, drawer_h);
                                        let step = delta_y.unsigned_abs() as usize;
                                        if delta_y < 0 {
                                            finst.scroll_row.saturating_add(step).min(layout.max_scroll_rows)
                                        } else {
                                            finst.scroll_row.saturating_sub(step)
                                        }
                                    };
                                    if next != self.files_slots[fi].scroll_row {
                                        self.files_slots[fi].scroll_row = next;
                                        self.sync_files_pointer_hover(false, dirty);
                                        dirty.mark_dirty(Self::window_visual_bounds(vr));
                                    }
                                    return true;
                                }
                                SystemAppId::TextViewer => {
                                    let vi = fw.instance_slot.min(self.viewers.len().saturating_sub(1));
                                    let vinst = &mut self.viewers[vi];
                                    let lh = line_height_for_scale(1);
                                    let row_step = (lh + 4).max(20);
                                    let max_rows = (vr.h.saturating_sub(76) / row_step).max(1) as usize;
                                    let max_text_w = vr.w.saturating_sub(76).max(80);
                                    let total_rows = TextViewerInstance::count_wrapped_rows(
                                        vinst.content_str(),
                                        max_text_w,
                                    );
                                    let max_scroll = total_rows.saturating_sub(max_rows);
                                    let step = (delta_y.unsigned_abs() as usize).saturating_mul(2).max(2);
                                    let next = if delta_y < 0 {
                                        vinst.scroll_row.saturating_add(step).min(max_scroll)
                                    } else {
                                        vinst.scroll_row.saturating_sub(step)
                                    };
                                    if next != vinst.scroll_row {
                                        vinst.scroll_row = next;
                                        dirty.mark_dirty(Self::window_visual_bounds(vr));
                                    }
                                    return true;
                                }
                                SystemAppId::Settings => {
                                    let side_w = Self::settings_sidebar_width_for(vr);
                                    if self.cursor_x < (vr.x + side_w) as i32 {
                                        if self.settings_hub.scroll_sidebar(
                                            delta_y,
                                            vr,
                                            side_w,
                                            self.locale(),
                                            self.is_developer_mode_enabled(),
                                        ) {
                                            dirty.mark_dirty(Self::window_visual_bounds(vr));
                                        }
                                        return true;
                                    }
                                    let max_s = self.settings_max_scroll_for(vr);
                                    let step = (delta_y.unsigned_abs() as u32).saturating_mul(28).max(28);
                                    let next = if delta_y < 0 {
                                        self.settings_scroll_y.saturating_add(step).min(max_s)
                                    } else {
                                        self.settings_scroll_y.saturating_sub(step).min(max_s)
                                    };
                                    if next != self.settings_scroll_y {
                                        self.settings_scroll_y = next;
                                        if self.settings_dropdown != SettingsDropdown::None {
                                            self.settings_dropdown = SettingsDropdown::None;
                                        }
                                        self.sync_jelly_hover(dirty);
                                        dirty.mark_dirty(Self::window_visual_bounds(vr));
                                    }
                                    return true;
                                }
                                _ => {}
                            }
                        }
                    }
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
        let gamepad_moving = self.step_gamepad_desktop_navigation(dt_ms, dirty);
        let mut start_screen_moving = gamepad_moving;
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
        let files_was_active = self.files_motions.iter().any(|m| m.has_active_animations());
        let mut files_still_active = false;
        for fi in 0..self.files_motions.len() {
            if self.files_motions[fi].has_active_animations() {
                let still = self.files_motions[fi].step_ms(dt_ms, self.vfx);
                files_still_active |= still;
                for w in &self.windows {
                    if w.open
                        && !w.minimized
                        && w.app == SystemAppId::Files
                        && w.instance_slot == fi
                    {
                        dirty.mark_dirty(Self::window_visual_bounds(w.current_display_rect()));
                    }
                }
            }
        }
        if files_was_active || files_still_active {
            for w in &self.windows {
                if w.open && !w.minimized && w.app == SystemAppId::Files {
                    dirty.mark_dirty(Self::window_visual_bounds(w.current_display_rect()));
                }
            }
        }
        if !self.system_menu_spring.is_settled() {
            self.system_menu_spring.step_ms(dt_ms);
            let sr = self.system_menu_dropdown_rect();
            if !sr.is_empty() {
                dirty.mark_dirty(Rect::new(sr.x.saturating_sub(14), sr.y.saturating_sub(6), sr.w + 28, sr.h + 24));
            }
            menubar_moving = true;
        }
        if !self.global_ctx_menu_spring.is_settled() {
            self.global_ctx_menu_spring.step_ms(dt_ms);
            let gr = self.global_ctx_menu_rect();
            if !gr.is_empty() {
                dirty.mark_dirty(Rect::new(gr.x.saturating_sub(14), gr.y.saturating_sub(6), gr.w + 28, gr.h + 24));
            }
        }
        if !self.app_title_menu_spring.is_settled() {
            self.app_title_menu_spring.step_ms(dt_ms);
            let ar = self.app_title_menu_dropdown_rect();
            if !ar.is_empty() {
                dirty.mark_dirty(Rect::new(ar.x.saturating_sub(14), ar.y.saturating_sub(6), ar.w + 28, ar.h + 24));
            }
            menubar_moving = true;
        }
        if !self.control_center_spring.is_settled() {
            self.control_center_spring.step_ms(dt_ms);
            let cr = self.control_center_rect();
            if !cr.is_empty() {
                dirty.mark_dirty(Rect::new(cr.x.saturating_sub(16), cr.y.saturating_sub(8), cr.w + 32, cr.h + 28));
            }
            menubar_moving = true;
        }
        if !self.notif_center_spring.is_settled() {
            self.notif_center_spring.step_ms(dt_ms);
            let nr = self.notif_center_rect();
            if !nr.is_empty() {
                dirty.mark_dirty(Rect::new(nr.x.saturating_sub(16), nr.y.saturating_sub(8), nr.w + 32, nr.h + 28));
            }
            menubar_moving = true;
        }
        if !self.search_popup_spring.is_settled() {
            self.search_popup_spring.step_ms(dt_ms);
            let sr = self.search_popup_rect();
            if !sr.is_empty() {
                dirty.mark_dirty(Rect::new(sr.x.saturating_sub(16), sr.y.saturating_sub(8), sr.w + 32, sr.h + 28));
            }
        }
        if !self.workspace_switcher_spring.is_settled() {
            self.workspace_switcher_spring.step_ms(dt_ms);
            let wr = self.workspace_switcher_popup_rect();
            if !wr.is_empty() {
                dirty.mark_dirty(Rect::new(wr.x.saturating_sub(16), wr.y.saturating_sub(8), wr.w + 32, wr.h + 28));
            }
        }
        let (a11y_dirty, _) = self.a11y.step_timers_ms(dt_ms);
        if a11y_dirty {
            dirty.mark_full();
        }
        if !self.security_ui.is_login_overlay_active() {
            if self.settings_hub.screen_time_enabled {
                if let Some(fg_app) = self.focused_window().map(|w| w.app) {
                    self.settings_hub.record_screen_time_ms(fg_app, dt_ms);
                }
            }
            let lock_limit_ms: u32 = match self.settings_hub.lock_timeout_idx {
                0 => 60_000,
                1 => 300_000,
                2 => 900_000,
                _ => 0,
            };
            if lock_limit_ms > 0 {
                self.idle_lock_ms = self.idle_lock_ms.saturating_add(dt_ms);
                if self.idle_lock_ms >= lock_limit_ms {
                    self.idle_lock_ms = 0;
                    self.lock_screen_requested = true;
                    self.activate_session_login_overlay(None, dirty);
                }
            } else {
                self.idle_lock_ms = 0;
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
        if self.sandbox_toast_ms > 0 {
            let prev_r = self.sandbox_toast_rect();
            self.sandbox_toast_ms = self.sandbox_toast_ms.saturating_sub(dt_ms);
            if self.sandbox_toast_ms == 0 {
                self.sandbox_toast_len = 0;
                if !prev_r.is_empty() {
                    dirty.mark_dirty(Rect::new(
                        prev_r.x.saturating_sub(12),
                        prev_r.y.saturating_sub(8),
                        prev_r.w + 24,
                        prev_r.h + 20,
                    ));
                }
            }
        }
        if !self.top_menu_spring.is_settled() {
            self.top_menu_spring.step_ms(dt_ms);
            let tr_r = self.top_menu_dropdown_rect();
            if !tr_r.is_empty() {
                dirty.mark_dirty(Rect::new(
                    tr_r.x.saturating_sub(14),
                    tr_r.y.saturating_sub(6),
                    tr_r.w + 28,
                    tr_r.h + 24,
                ));
            }
            menubar_moving = true;
        }
        self.sync_menubar_autohide(dirty);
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
            let dyn_targets = self.collect_dyn_jelly_targets();
            self.jelly.step_dyn_ms(&dyn_targets, dt_ms, dirty);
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

        if self.ui_scale_permille > 1000 && !dirty.is_empty() {
            dirty.mark_full();
        }
        self.has_active_animations()
    }

    pub fn build_scene<'a>(&'a self, scene: &mut SceneBuilder<'a>) {
        self.build_scene_internal(scene, None);
    }

    /// 結合當前幀髒矩形視錐與 Front-to-Back 視窗遮擋剔除建構場景指令
    pub fn build_scene_dirty<'a>(
        &'a self,
        scene: &mut SceneBuilder<'a>,
        dirty: &DirtyRegionSet,
    ) {
        if dirty.is_empty() {
            scene.clear(LiberatePalette::DEEP_CANVAS);
            return;
        }
        self.build_scene_internal(scene, Some(dirty.bounding_box()));
    }

    fn build_scene_internal<'a>(
        &'a self,
        scene: &mut SceneBuilder<'a>,
        dirty_viewport: Option<Rect>,
    ) {
        let cjk_reg = match self.lang_profile.written {
            LocaleId::ZhHk | LocaleId::EnUs => CjkRegion::Hk,
            LocaleId::ZhCn => CjkRegion::Sc,
            LocaleId::JaJp => CjkRegion::Jp,
            LocaleId::KoKr => CjkRegion::Kr,
        };
        set_global_cjk_region(cjk_reg);
        scene.clear(LiberatePalette::DEEP_CANVAS);
        scene.set_ui_scale_permille(self.ui_scale_permille);
        scene.set_text_scale_permille(self.a11y.text_scale_permille);
        let z_active = self.a11y.zoom_permille > 1000;
        let scaled_active = self.ui_scale_permille > 1000 || self.a11y.text_scale_permille != 1000;
        let post_fx = DisplayPostFx {
            color_filter: match self.a11y.color_filter {
                accessibility::ColorFilterMode::None => DisplayColorFilter::None,
                accessibility::ColorFilterMode::Grayscale => DisplayColorFilter::Grayscale,
                accessibility::ColorFilterMode::Protanopia => DisplayColorFilter::Protanopia,
                accessibility::ColorFilterMode::Deuteranopia => DisplayColorFilter::Deuteranopia,
                accessibility::ColorFilterMode::Tritanopia => DisplayColorFilter::Tritanopia,
            },
            color_profile: self.settings_hub.active_display_color_profile(),
            brightness_pct: self.settings_hub.display_brightness_pct,
            invert_colors: self.a11y.invert_colors,
            high_contrast: self.a11y.high_contrast,
            zoom_permille: self.a11y.zoom_permille,
            zoom_focus_x: self.phys_cursor_x.max(0) as u32,
            zoom_focus_y: self.phys_cursor_y.max(0) as u32,
            viewport_w: self.physical_surface.width,
            viewport_h: self.physical_surface.height,
        };
        scene.set_display_post_fx(post_fx);
        scene.set_viewport_cull(if z_active || scaled_active { None } else { dirty_viewport });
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

        if self.security_ui.is_login_overlay_active() {
            self.security_ui.render_login_overlay(
                scene,
                self.locale(),
                self.clock_display_str(),
                ux,
                uy,
                uw,
                uh,
            );
            let has_touch = self.modalities.contains(InputModalityMask::TOUCH);
            let mut rem_count = 0u8;
            let mut rem_title: &str = "";
            for rv in &self.removable_views {
                if rv.mounted {
                    if rem_count == 0 {
                        rem_title = rv.display_title_str();
                    }
                    rem_count = rem_count.saturating_add(1);
                }
            }
            let lock_ctx = lock_power::LockScreenRenderCtx {
                loc: self.locale(),
                theme: &self.personalization_theme,
                clock_str: self.clock_display_str(),
                has_touch,
                show_clock: self.settings_hub.lock_show_clock,
                show_widgets: self.settings_hub.desktop_show_widgets
                    && self.settings_hub.lock_show_media,
                arch_name: self.telemetry.arch_name,
                firmware_name: self.telemetry.firmware_name,
                backend_label: self.telemetry.backend_tier.label(),
                iommu_mode: self.telemetry.iommu_mode_name,
                ime_name: self.input_method.display_name(),
                wifi_enabled: self.settings_hub.wifi_enabled,
                ppp_connected: self.settings_hub.ppp_connected,
                ppp_line: self.settings_hub.ppp_status_line1.as_str(),
                irda_peer_found: self.settings_hub.irda_peer_found,
                irda_line: self.settings_hub.irda_status_line1.as_str(),
                removable_mounted_count: rem_count,
                removable_primary_title: rem_title,
                sound_muted: self.settings_hub.sound_muted || self.settings_hub.sound_volume_pct == 0,
                dnd_enabled: self.is_effective_dnd_active(),
            };
            self.lock_power.render_slide_curtain(
                scene,
                &lock_ctx,
                Rect::new(ux, uy, uw, uh),
            );
            if self.lock_power.power_curtain_open {
                self.lock_power.render_power_curtain(
                    scene,
                    self.locale(),
                    Rect::new(ux, uy, uw, uh),
                );
            }
        } else {
            let dim = if self.all_apps_open { 112 } else { 0 };
            self.render_themed_backdrop(scene, Rect::new(ux, uy, uw, uh), dim);

            let bot_bar = self.bottom_taskbar_rect();

            if self.all_apps_open {
                if uw >= 480 && uh >= 320 {
                    self.build_start_screen_overview(scene, ux, uy, uw, bot_bar.y.saturating_sub(uy));
                }
            } else if uw >= 480 && uh >= 320 {
                let menubar_res_h = if self.settings_hub.menubar_autohide_fullscreen {
                    self.top_menubar_rect().h
                } else {
                    self.menubar_height()
                };
                let work_top = uy + menubar_res_h;
                let work_h = bot_bar.y.saturating_sub(work_top);
                self.build_desktop_workspace(scene, ux, work_top, uw, work_h);
            }

            if self.is_top_menubar_visible() {
                self.build_top_menubar(scene);
            }

            self.build_bottom_taskbar(scene, bot_bar);
            self.build_taskbar_preview_strip(scene);
            self.build_sandbox_toast(scene);
            self.build_system_menu_dropdown(scene);
            self.build_global_ctx_menu(scene);
            self.build_top_menu_dropdown(scene);
            self.build_ime_menu_dropdown(scene);
        self.build_app_title_menu_dropdown(scene);
        self.build_control_center_panel(scene);
        self.build_notif_center_panel(scene);
            self.build_about_dialog(scene);
            self.build_search_results_popup(scene);
            self.build_workspace_switcher_popup(scene);
            self.build_dragging_widget_ghost(scene);
            self.security_ui
                .render_account_modal(scene, self.locale(), ux, uy, uw, uh);
            let vo_target = self.focused_window().map(|w| w.current_display_rect());
            let a11y_accent = self.personalization_theme.accent.secondary_color();
            self.a11y.render_overlays(
                scene,
                self.locale(),
                a11y_accent,
                Rect::new(ux, uy, uw, uh),
                self.bottom_taskbar_rect(),
                vo_target,
            );
            if self.a11y.cursor_scale_permille > 1000 {
                self.a11y.render_scaled_cursor(
                    scene,
                    self.cursor_x,
                    self.cursor_y,
                    Rect::new(0, 0, self.surface.width, self.surface.height),
                );
            }
            if self.lock_power.power_curtain_open {
                self.lock_power.render_power_curtain(
                    scene,
                    self.locale(),
                    Rect::new(ux, uy, uw, uh),
                );
            }
            self.build_ime_candidate_popup(scene, ux, uy + self.menubar_height(), uw, bot_bar.y);
        }

        self.render_night_shift_filter(scene, Rect::new(ux, uy, uw, uh));

        if self.modalities.contains(InputModalityMask::POINTER) && uw >= 240 && uh >= 160 {
            let cx = self.cursor_x.max(0) as u32;
            let cy = self.cursor_y.max(0) as u32;
            let rz_e = self.active_resize_edges();
            if rz_e != 0 {
                let h_dir = (rz_e & (RESIZE_EDGE_LEFT | RESIZE_EDGE_RIGHT)) != 0;
                let v_dir = (rz_e & (RESIZE_EDGE_TOP | RESIZE_EDGE_BOTTOM)) != 0;
                let badge = Rect::new(cx.saturating_add(14), cy.saturating_add(12), 14, 14);
                scene.rounded_rect(badge, 4, RgbaColor::rgba(0x18, 0x16, 0x30, 225));
                scene.rounded_border(badge, 4, 1, RgbaColor::from_rgb(LiberatePalette::SECONDARY, 230));
                if h_dir && !v_dir {
                    scene.alpha_rect(
                        Rect::new(badge.x + 3, badge.y + 6, 8, 2),
                        RgbaColor::from_rgb(LiberatePalette::SECONDARY, 255),
                    );
                } else if v_dir && !h_dir {
                    scene.alpha_rect(
                        Rect::new(badge.x + 6, badge.y + 3, 2, 8),
                        RgbaColor::from_rgb(LiberatePalette::SECONDARY, 255),
                    );
                } else {
                    scene.alpha_rect(
                        Rect::new(badge.x + 3, badge.y + 6, 8, 2),
                        RgbaColor::from_rgb(LiberatePalette::SECONDARY, 255),
                    );
                    scene.alpha_rect(
                        Rect::new(badge.x + 6, badge.y + 3, 2, 8),
                        RgbaColor::from_rgb(LiberatePalette::SECONDARY, 255),
                    );
                }
            }
            scene.icon(
                cx,
                cy,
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
    pub fn take_crash_test_request(&mut self) -> Option<u8> {
        self.pending_crash_test.take()
    }

    #[inline]
    pub fn take_recovery_reboot_request(&mut self) -> bool {
        let v = self.pending_recovery_reboot;
        self.pending_recovery_reboot = false;
        v
    }

    #[inline]
    pub fn take_hard_reboot_request(&mut self) -> bool {
        let v = self.pending_hard_reboot;
        self.pending_hard_reboot = false;
        v
    }

    #[inline]
    pub fn take_lock_screen_request(&mut self) -> bool {
        let req = self.lock_screen_requested;
        self.lock_screen_requested = false;
        req
    }

    pub fn security_ui(&self) -> &security_ui::SecurityAndIdentityUi {
        &self.security_ui
    }

    pub fn security_ui_mut(&mut self) -> &mut security_ui::SecurityAndIdentityUi {
        &mut self.security_ui
    }

    /// 登出或切換至另一位使用者時執行完整工作階段清場隔離：
    /// 關閉所有開啟視窗、抹除剪貼簿機密、重設終端機／檔案管理員／檢視器與輸入法組字緩衝，
    /// 並回傳需要由內核安全終止與零洩漏回收之沙盒視窗 ID 清單。
    /// 快速切換用戶（非登出）：將當前用戶開啟之桌面視窗、終端機、檔案管理員與剪貼簿封存，並清空前景桌面交予下一位用戶
    pub fn park_session_for_fast_user_switch(
        &mut self,
        next_home_dir: &str,
        dirty: &mut DirtyRegionSet,
    ) -> (ParkedDesktopWorkspace, Vec<u32>) {
        let mut index_map: Vec<Option<usize>> = Vec::with_capacity(self.windows.len());
        let mut saved_windows: Vec<ManagedWindow> = Vec::new();
        for w in &self.windows {
            if w.open && w.app != SystemAppId::Sandbox {
                let mut wc = *w;
                wc.anim_elapsed_ms = wc.anim_duration_ms;
                index_map.push(Some(saved_windows.len()));
                saved_windows.push(wc);
            } else {
                index_map.push(None);
            }
        }
        let mut saved_z: Vec<usize> = Vec::new();
        for &old_idx in &self.z_order {
            if let Some(Some(new_idx)) = index_map.get(old_idx) {
                if !saved_z.contains(new_idx) {
                    saved_z.push(*new_idx);
                }
            }
        }
        let snap = ParkedDesktopWorkspace {
            windows: saved_windows,
            z_order: saved_z,
            next_window_id: self.next_window_id,
            terminals: self.terminals.clone(),
            active_term_slot: self.active_term_slot,
            files_slots: self.files_slots.clone(),
            active_files_slot: self.active_files_slot,
            viewers: self.viewers.clone(),
            active_viewer_slot: self.active_viewer_slot,
            workspace_count: self.workspace_count,
            active_workspace_idx: self.active_workspace_idx,
            clipboard_data: self.clipboard.clone(),
        };
        let saved_next_wid = self.next_window_id;
        let kill_wids = self.reset_session_for_user_switch(next_home_dir, dirty);
        self.next_window_id = self.next_window_id.max(saved_next_wid);
        (snap, kill_wids)
    }

    /// 恢復先前因「切換用戶」而背景封存之個人桌面工作現場
    pub fn restore_parked_session(
        &mut self,
        mut snap: ParkedDesktopWorkspace,
        dirty: &mut DirtyRegionSet,
    ) {
        self.windows = core::mem::take(&mut snap.windows);
        self.z_order = core::mem::take(&mut snap.z_order);
        self.next_window_id = self.next_window_id.max(snap.next_window_id);

        if !snap.terminals.is_empty() {
            self.terminals = core::mem::take(&mut snap.terminals);
            self.active_term_slot = snap.active_term_slot.min(self.terminals.len() - 1);
        }
        if !snap.files_slots.is_empty() {
            self.files_slots = core::mem::take(&mut snap.files_slots);
            self.active_files_slot = snap.active_files_slot.min(self.files_slots.len() - 1);
            self.files_motions.clear();
            for _ in 0..self.files_slots.len() {
                self.files_motions.push(UiMotionBank::new());
            }
        }
        if !snap.viewers.is_empty() {
            self.viewers = core::mem::take(&mut snap.viewers);
            self.active_viewer_slot = snap.active_viewer_slot.min(self.viewers.len() - 1);
        }

        for b in self.clipboard.iter_mut() {
            *b = core::hint::black_box(0u8);
        }
        self.clipboard.clear();
        let cap = self.quota_budget().clipboard_max_bytes;
        let clen = snap.clipboard_data.len().min(cap);
        self.clipboard.extend_from_slice(&snap.clipboard_data[..clen]);
        self.workspace_count = snap.workspace_count.clamp(1, Self::MAX_WORKSPACES);
        self.active_workspace_idx = snap.active_workspace_idx.min(self.workspace_count - 1);
        self.workspace_switcher_open = false;
        self.workspace_switcher_spring.snap_to(0);
        self.clipboard_seq = self.clipboard_seq.wrapping_add(1);
        snap.scrub();
        dirty.mark_full();
    }

    pub fn reset_session_for_user_switch(
        &mut self,
        home_dir: &str,
        dirty: &mut DirtyRegionSet,
    ) -> Vec<u32> {
        let mut kill_wids: Vec<u32> = Vec::new();
        self.desktop_vfs_entries.clear();
        self.selected_desktop_vfs_idx = None;
        self.last_vfs_icon_click_idx = None;
        self.notifications.clear();
        self.unread_notifications = 0;
        self.notif_scroll_idx = 0;
        self.dnd_enabled = false;
        self.pinned_widgets.clear();
        self.dragging_widget = None;
        self.selected_widget_id = None;
        self.workspace_count = 1;
        self.active_workspace_idx = 0;
        self.workspace_switcher_open = false;
        self.workspace_switcher_spring.snap_to(0);
        self.close_search(dirty);
        self.close_d1_menubar_panels(dirty);
        self.set_desktop_dir_for_home(home_dir);
        for w in &self.windows {
            if w.open && w.app == SystemAppId::Sandbox && !kill_wids.contains(&w.window_id) {
                kill_wids.push(w.window_id);
            }
        }
        for wid in self.pending_sandbox_kills.drain(..) {
            if !kill_wids.contains(&wid) {
                kill_wids.push(wid);
            }
        }
        for slot in &self.sandbox_slots {
            if slot.active && slot.window_id > 0 && !kill_wids.contains(&slot.window_id) {
                kill_wids.push(slot.window_id);
            }
        }

        // 1) 關閉全部視窗、轉場殘影與拖曳/懸浮/選單狀態
        self.windows.clear();
        self.z_order.clear();
        self.ghosts = [WindowTransitionGhost::empty(); MAX_WINDOW_GHOSTS];
        self.all_apps_open = false;
        self.widgets_tab_active = false;
        self.dragging_win = None;
        self.resizing_win = None;
        self.selected_desktop_icon = None;
        self.dragging_icon = None;
        self.settings_category = SettingsCategory::AccountsIdentity;
        self.settings_hub = settings_hub::SettingsHubState::default();
        self.settings_dropdown = SettingsDropdown::None;
        self.settings_nav_spring.snap_to(0);
        self.ime_menu_open = false;
        self.active_top_menu_idx = None;
        self.active_top_menu_items.clear();
        self.custom_hoisted_menu = None;
        self.system_menu_open = false;
        self.about_dialog_open = false;
        self.dragging_taskbar = None;
        self.taskbar_ctx_menu = None;
        self.taskbar_preview_app = None;
        self.taskbar_preview_hover_wid = None;
        self.security_ui.close_account_modal();

        // 2) 安全清零剪貼簿，嚴防跨帳戶資訊洩漏
        for b in self.clipboard.iter_mut() {
            *b = core::hint::black_box(0u8);
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        self.clipboard.clear();
        self.clipboard_seq = self.clipboard_seq.wrapping_add(1);

        // 3) 清除沙盒 IPC 佇列與畫布槽
        self.sandbox_slots.clear();
        self.pending_sandbox_spawns.clear();
        self.pending_sandbox_pointers.clear();
        self.pending_sandbox_keys.clear();
        self.pending_sandbox_ime.clear();
        self.pending_sandbox_preedit.clear();
        self.sandbox_ime_spots.clear();
        self.sandbox_painting_wid = None;
        self.sandbox_toast_len = 0;
        self.sandbox_toast_ms = 0;
        self.pending_menu_commands.clear();

        // 4) 重設終端機、檔案管理員與文字檢視器至新用戶獨立家目錄
        let target_home = if home_dir.is_empty() { "/" } else { home_dir };
        self.terminals.truncate(1);
        if self.terminals.is_empty() {
            self.terminals.push(TerminalState::new());
        } else {
            self.terminals[0].reset_session();
        }
        self.terminals[0].set_cwd(target_home);
        self.active_term_slot = 0;

        self.files_slots.truncate(1);
        if self.files_slots.is_empty() {
            self.files_slots.push(FilesInstance::new());
        } else {
            self.files_slots[0].reset_to_root();
        }
        self.files_slots[0].set_cwd(target_home);
        self.active_files_slot = 0;

        self.viewers.truncate(1);
        if self.viewers.is_empty() {
            self.viewers.push(TextViewerInstance::empty());
        } else {
            self.viewers[0].clear();
        }
        self.active_viewer_slot = 0;
        self.pending_vfs_req = None;

        // 5) 清空輸入法未提交組字緩衝
        self.ime_engine =
            services_i18n::ImeEngine::new(self.input_method);

        dirty.mark_full();
        kill_wids
    }

    pub fn set_user_home_cwd(&mut self, home_dir: &str) {
        let target_home = if home_dir.is_empty() { "/" } else { home_dir };
        if let Some(t) = self.terminals.get_mut(self.active_term_slot) {
            t.set_cwd(target_home);
        }
        if let Some(f) = self.files_slots.get_mut(self.active_files_slot) {
            f.set_cwd(target_home);
        }
        self.set_desktop_dir_for_home(target_home);
    }

    pub fn queue_vfs_request_for_test(&mut self, req: terminal::VfsShellRequest) {
        self.pending_vfs_req = Some(req);
    }

    pub fn is_session_login_active(&self) -> bool {
        self.security_ui.is_login_overlay_active()
    }

    pub fn is_developer_mode_enabled(&self) -> bool {
        self.security_ui.active_user_developer_mode()
    }

    fn visible_settings_category_count(&self) -> usize {
        if self.is_developer_mode_enabled() {
            SettingsCategory::ALL.len()
        } else {
            SettingsCategory::ALL.len() - 1
        }
    }

    pub fn pop_security_action(&mut self) -> Option<security_ui::ShellSecurityAction> {
        self.security_ui.pop_pending_action()
    }

    #[inline]
    pub fn accessibility(&self) -> &accessibility::AccessibilityState {
        &self.a11y
    }

    pub fn set_accessibility(
        &mut self,
        next: accessibility::AccessibilityState,
        dirty: &mut DirtyRegionSet,
    ) {
        self.a11y = next;
        let mut next_vfx = self.vfx;
        self.a11y.sync_vfx_flags(&mut next_vfx);
        if next_vfx != self.vfx {
            self.set_visual_effects(next_vfx, dirty);
        }
        dirty.mark_full();
    }

    pub fn announce_voiceover(&mut self, text: &str, dirty: &mut DirtyRegionSet) {
        self.a11y.set_voiceover_caption(text);
        if self.a11y.voiceover_enabled {
            dirty.mark_full();
        }
    }

    pub fn advance_a11y_ms(&mut self, dt_ms: u32, dirty: &mut DirtyRegionSet) {
        let (changed, ready_key) = self.a11y.step_timers_ms(dt_ms);
        if changed {
            dirty.mark_full();
        }
        if let Some((keycode, modifiers)) = ready_key {
            let _ = self.handle_input(
                InputEventMsg::KeyInput {
                    keycode,
                    modifiers,
                    pressed: true,
                },
                dirty,
            );
        }
    }

    #[inline]
    pub fn personalization_theme(&self) -> &theme::PersonalizationTheme {
        &self.personalization_theme
    }

    pub fn set_personalization_theme(
        &mut self,
        next: theme::PersonalizationTheme,
        dirty: &mut DirtyRegionSet,
    ) {
        self.personalization_theme = next;
        dirty.mark_full();
    }

    #[inline]
    pub const fn lock_power_state(&self) -> &lock_power::LockPowerState {
        &self.lock_power
    }

    pub fn advance_power_hold_ms(&mut self, dt_ms: u32, dirty: &mut DirtyRegionSet) -> bool {
        if lock_power::LockPowerState::is_tablet_policy(self.policy)
            && !self.settings_hub.lock_tablet_power_curtain
        {
            return false;
        }
        let opened = self.lock_power.advance_power_hold(dt_ms, self.policy);
        if opened {
            dirty.mark_full();
        }
        opened
    }

    fn render_themed_backdrop<'a>(
        &'a self,
        scene: &mut SceneBuilder<'a>,
        rect: Rect,
        dim: u8,
    ) {
        use abi::branding::RgbColor;
        if rect.is_empty() {
            return;
        }
        let accent = self.personalization_theme.accent.primary_color();
        let secondary = self.personalization_theme.accent.secondary_color();
        let matte = self.personalization_theme.canvas_backdrop_color();
        let fit = self.personalization_theme.wallpaper_fit;

        let canvas = match fit {
            theme::WallpaperFit::Fill | theme::WallpaperFit::Stretch => rect,
            theme::WallpaperFit::Fit => {
                scene.solid_rect(rect, matte);
                let pad_y = (rect.h / 14).max(16);
                Rect::new(rect.x, rect.y + pad_y, rect.w, rect.h.saturating_sub(pad_y * 2).max(32))
            }
            theme::WallpaperFit::Center => {
                scene.solid_rect(rect, matte);
                let cw = (rect.w * 78 / 100).max(120).min(rect.w);
                let ch = (rect.h * 76 / 100).max(90).min(rect.h);
                Rect::new(
                    rect.x + (rect.w - cw) / 2,
                    rect.y + (rect.h - ch) / 2,
                    cw,
                    ch,
                )
            }
        };

        let wp = self.personalization_theme.desktop_wallpaper_path.as_str();
        if wp.contains("harbour") {
            let top = RgbColor::rgb(0x09, 0x13, 0x26).lerp(accent, 34);
            let bot = RgbColor::rgb(0x16, 0x2E, 0x4F).lerp(secondary, 28);
            scene.vertical_gradient(canvas, top, bot);
            let glow_h = (canvas.h / 3).max(24);
            scene.alpha_rect(
                Rect::new(canvas.x, canvas.bottom().saturating_sub(glow_h), canvas.w, glow_h),
                RgbaColor::from_rgb(secondary, 24),
            );
            if dim > 0 {
                scene.alpha_rect(canvas, RgbaColor::rgba(0x07, 0x08, 0x14, dim));
            }
        } else if wp.contains("mist") || wp.contains("peaks") {
            let top = RgbColor::rgb(0x24, 0x32, 0x47).lerp(accent, 26);
            let bot = RgbColor::rgb(0x0F, 0x17, 0x2A).lerp(secondary, 18);
            scene.vertical_gradient(canvas, top, bot);
            scene.alpha_rect(
                Rect::new(canvas.x, canvas.y, canvas.w, (canvas.h * 2 / 5).max(24)),
                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 20),
            );
            if dim > 0 {
                scene.alpha_rect(canvas, RgbaColor::rgba(0x08, 0x0A, 0x14, dim));
            }
        } else if wp.contains("solar") || self.personalization_theme.mode == theme::ThemeMode::Light {
            let top = RgbColor::rgb(0xF6, 0xF8, 0xFC).lerp(secondary, 22);
            let bot = RgbColor::rgb(0xDF, 0xE7, 0xF5).lerp(accent, 34);
            scene.vertical_gradient(canvas, top, bot);
            if dim > 0 {
                scene.alpha_rect(canvas, RgbaColor::rgba(0x0D, 0x0C, 0x1A, dim));
            }
        } else {
            scene.aurora_backdrop(canvas, dim);
            if self.personalization_theme.accent != theme::AccentPreset::Violet {
                scene.alpha_rect(canvas, RgbaColor::from_rgb(accent, 24));
            }
        }

        if fit == theme::WallpaperFit::Stretch && canvas.h >= 48 {
            scene.alpha_rect(
                Rect::new(canvas.x, canvas.y + canvas.h / 3, canvas.w, canvas.h / 3),
                RgbaColor::from_rgb(secondary, 16),
            );
        } else if fit == theme::WallpaperFit::Center {
            scene.border_rect(canvas, 1, secondary);
        }
    }

    pub fn activate_session_login_overlay(
        &mut self,
        preselect_username: Option<&str>,
        dirty: &mut DirtyRegionSet,
    ) {
        self.system_menu_open = false;
        self.active_top_menu_idx = None;
        self.ime_menu_open = false;
        self.about_dialog_open = false;
        self.taskbar_ctx_menu = None;
        self.taskbar_preview_app = None;
        self.dragging_win = None;
        self.resizing_win = None;
        self.security_ui.close_account_modal();
        self.security_ui.activate_login_overlay(preselect_username);
        self.lock_power.on_lock_activated();
        dirty.mark_full();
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
        Rect::new(bar.x + 6, bar.bottom() + 4, 214, 234)
    }

    #[inline]
    fn system_menu_item_rect(&self, idx: usize) -> Rect {
        let m = self.system_menu_dropdown_rect();
        // 7 個系統選單項（明確區分「切換用戶」與「登出」）
        let y_off: u32 = match idx {
            0 => 8,   // 關於 Liberate
            1 => 44,  // 系統設定...
            2 => 72,  // 安全與認證中心...
            3 => 108, // 切換用戶
            4 => 136, // 登出
            5 => 172, // 重新啟動
            _ => 200, // 關機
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
    fn system_menu_labels(&self) -> (&'static str, &'static str, &'static str, &'static str, &'static str, &'static str, &'static str, &'static str) {
        match self.locale() {
            LocaleId::ZhHk => (
                "關於 Liberate",
                "系統設定...",
                "安全與認證中心...",
                "切換用戶",
                "登出",
                "重新啟動",
                "關機",
                "關閉",
            ),
            LocaleId::ZhCn => (
                "关于 Liberate",
                "系统设置...",
                "安全与认证中心...",
                "切换用户",
                "注销",
                "重新启动",
                "关机",
                "关闭",
            ),
            LocaleId::JaJp => (
                "Liberate について",
                "システム設定...",
                "セキュリティセンター...",
                "ユーザを切り替え",
                "ログアウト",
                "再起動",
                "システム終了",
                "閉じる",
            ),
            LocaleId::KoKr => (
                "Liberate에 관하여",
                "시스템 설정...",
                "보안 센터...",
                "사용자 전환",
                "로그아웃",
                "재시동",
                "시스템 종료",
                "닫기",
            ),
            _ => (
                "About Liberate",
                "System Settings...",
                "Security Center...",
                "Switch User",
                "Sign Out",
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
            self.system_menu_spring.snap_to(0);
            dirty.mark_dirty(self.menubar_liberate_logo_rect());
            dirty.mark_dirty(Rect::new(r.x.saturating_sub(14), r.y.saturating_sub(6), r.w + 28, r.h + 24));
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
                self.close_top_menu(dirty);
                self.close_global_ctx_menu(dirty);
                self.close_d1_menubar_panels(dirty);
                self.system_menu_open = true;
                if self.vfx.animations {
                    self.system_menu_spring.snap_to(0);
                    self.system_menu_spring.set_target(1000);
                } else {
                    self.system_menu_spring.snap_to(1000);
                }
                dirty.mark_dirty(self.menubar_liberate_logo_rect());
                let r = self.system_menu_dropdown_rect();
                dirty.mark_dirty(Rect::new(r.x.saturating_sub(14), r.y.saturating_sub(6), r.w + 28, r.h + 24));
            }
            return true;
        }

        if !self.system_menu_open {
            return false;
        }

        let m = self.system_menu_dropdown_rect();
        if m.contains_point(x, y) {
            for idx in 0..7usize {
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
                            // 切換用戶（保留原工作階段，喚出登入畫面）
                            self.lock_screen_requested = true;
                        }
                        4 => {
                            // 登出（儲存 Profile 並清場關閉全部視窗與剪貼簿）
                            self.security_ui.queue_sign_out_action();
                        }
                        5 => {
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

    fn open_desktop_vfs_entry(&mut self, vidx: usize, dirty: &mut DirtyRegionSet) {
        let Some(ent) = self.desktop_vfs_entries.get(vidx).cloned() else {
            return;
        };
        if self.desktop_dir_path.is_empty() {
            return;
        }
        let full_path = Self::join_vfs_path(&self.desktop_dir_path, ent.name_str());
        if ent.kind == VfsEntryKind::Dir {
            let _ = self.launch_or_focus_app(SystemAppId::Files, dirty);
            self.submit_vfs_request(
                VfsShellRequest::new(VfsShellOp::ListDir, &full_path, &[]),
                dirty,
            );
        } else {
            self.submit_vfs_request(
                VfsShellRequest::new(VfsShellOp::OpenFileViewer, &full_path, &[]),
                dirty,
            );
        }
    }

    fn global_ctx_menu_items(&self, target: GlobalCtxTarget) -> ([&'static str; 6], usize) {
        let loc = self.locale();
        match target {
            GlobalCtxTarget::DesktopBlank => match loc {
                LocaleId::ZhHk => (["重新整理", "新增資料夾", "新增文件", "開啟終端機", "開啟檔案管理", "系統設定..."], 6),
                LocaleId::ZhCn => (["刷新", "新建文件夹", "新建文档", "打开终端", "打开文件管理", "系统设置..."], 6),
                LocaleId::JaJp => (["更新", "新規フォルダー", "新規ドキュメント", "ターミナルを開く", "ファイルを開く", "システム設定..."], 6),
                LocaleId::KoKr => (["새로 고침", "새 폴더", "새 문서", "터미널 열기", "파일 열기", "시스템 설정..."], 6),
                LocaleId::EnUs => (["Refresh", "New Folder", "New Document", "Open Terminal", "Open Files", "System Settings..."], 6),
            },
            GlobalCtxTarget::DesktopIcon(_, app) => {
                let pinned = self.is_app_pinned(app);
                match loc {
                    LocaleId::ZhHk => (
                        ["開啟", "開啟新視窗", if pinned { "從工作列取消釘選" } else { "釘選至工作列" }, "", "", ""],
                        3,
                    ),
                    LocaleId::ZhCn => (
                        ["打开", "打开新窗口", if pinned { "从任务栏取消固定" } else { "固定到任务栏" }, "", "", ""],
                        3,
                    ),
                    LocaleId::JaJp => (
                        ["開く", "新しいウィンドウで開く", if pinned { "タスクバーからピン留め解除" } else { "タスクバーにピン留め" }, "", "", ""],
                        3,
                    ),
                    LocaleId::KoKr => (
                        ["열기", "새 창에서 열기", if pinned { "작업 표시줄에서 고정 해제" } else { "작업 표시줄에 고정" }, "", "", ""],
                        3,
                    ),
                    LocaleId::EnUs => (
                        ["Open", "Open New Window", if pinned { "Unpin from Taskbar" } else { "Pin to Taskbar" }, "", "", ""],
                        3,
                    ),
                }
            }
            GlobalCtxTarget::DesktopVfsItem(_) => match loc {
                LocaleId::ZhHk => (["開啟", "在檔案管理中顯示", "刪除", "", "", ""], 3),
                LocaleId::ZhCn => (["打开", "在文件管理中显示", "删除", "", "", ""], 3),
                LocaleId::JaJp => (["開く", "ファイルで表示", "削除", "", "", ""], 3),
                LocaleId::KoKr => (["열기", "파일에서 보기", "삭제", "", "", ""], 3),
                LocaleId::EnUs => (["Open", "Show in Files", "Delete", "", "", ""], 3),
            },
            GlobalCtxTarget::FilesWindow(_, _) => match loc {
                LocaleId::ZhHk => (["新增資料夾", "新增文件", "刪除已選項目", "關閉視窗", "移至下一個桌面", ""], 5),
                LocaleId::ZhCn => (["新建文件夹", "新建文档", "删除已选项目", "关闭窗口", "移至下一个桌面", ""], 5),
                LocaleId::JaJp => (["新規フォルダー", "新規ドキュメント", "選択項目を削除", "ウィンドウを閉じる", "次のデスクトップへ移動", ""], 5),
                LocaleId::KoKr => (["새 폴더", "새 문서", "선택 항목 삭제", "창 닫기", "다음 데스크톱으로 이동", ""], 5),
                LocaleId::EnUs => (["New Folder", "New Document", "Delete Selected", "Close Window", "Move to Next Workspace", ""], 5),
            },
            GlobalCtxTarget::TaskbarBlank => {
                let s_vis = self.taskbar_search_visible;
                match loc {
                    LocaleId::ZhHk => (
                        ["開啟終端機", "顯示桌面", "系統設定...", if s_vis { "隱藏搜尋列" } else { "顯示搜尋列" }, "", ""],
                        4,
                    ),
                    LocaleId::ZhCn => (
                        ["打开终端", "显示桌面", "系统设置...", if s_vis { "隐藏搜索栏" } else { "显示搜索栏" }, "", ""],
                        4,
                    ),
                    LocaleId::JaJp => (
                        ["ターミナルを開く", "デスクトップを表示", "システム設定...", if s_vis { "検索バーを隠す" } else { "検索バーを表示" }, "", ""],
                        4,
                    ),
                    LocaleId::KoKr => (
                        ["터미널 열기", "바탕 화면 보기", "시스템 설정...", if s_vis { "검색창 숨기기" } else { "검색창 표시" }, "", ""],
                        4,
                    ),
                    LocaleId::EnUs => (
                        ["Open Terminal", "Show Desktop", "System Settings...", if s_vis { "Hide Search Bar" } else { "Show Search Bar" }, "", ""],
                        4,
                    ),
                }
            }
            GlobalCtxTarget::TerminalWindow(_, _) => match loc {
                LocaleId::ZhHk => (["貼上", "清空輸出", "開啟新終端機", "關閉視窗", "移至下一個桌面", ""], 5),
                LocaleId::ZhCn => (["粘贴", "清空输出", "打开新终端", "关闭窗口", "移至下一个桌面", ""], 5),
                LocaleId::JaJp => (["ペースト", "出力をクリア", "新しいターミナル", "ウィンドウを閉じる", "次のデスクトップへ移動", ""], 5),
                LocaleId::KoKr => (["붙여넣기", "출력 지우기", "새 터미널 열기", "창 닫기", "다음 데스크톱으로 이동", ""], 5),
                LocaleId::EnUs => (["Paste", "Clear Output", "New Terminal", "Close Window", "Move to Next Workspace", ""], 5),
            },
            GlobalCtxTarget::DesktopWidget(_) => match loc {
                LocaleId::ZhHk => (["移至最前", "系統設定...", "從桌面移除", "", "", ""], 3),
                LocaleId::ZhCn => (["移至最前", "系统设置...", "从桌面移除", "", "", ""], 3),
                LocaleId::JaJp => (["最前面へ移動", "システム設定...", "デスクトップから削除", "", "", ""], 3),
                LocaleId::KoKr => (["맨 앞으로 가져오기", "시스템 설정...", "바탕 화면에서 제거", "", "", ""], 3),
                LocaleId::EnUs => (["Bring to Front", "Settings...", "Remove Widget", "", "", ""], 3),
            },
            GlobalCtxTarget::AppWindow(_) => match loc {
                LocaleId::ZhHk => (["放大／還原", "最小化", "關閉視窗", "移至下一個桌面", "", ""], 4),
                LocaleId::ZhCn => (["最大化／还原", "最小化", "关闭窗口", "移至下一个桌面", "", ""], 4),
                LocaleId::JaJp => (["最大化／復元", "最小化", "ウィンドウを閉じる", "次のデスクトップへ移動", "", ""], 4),
                LocaleId::KoKr => (["최대화／복원", "최소화", "창 닫기", "다음 데스크톱으로 이동", "", ""], 4),
                LocaleId::EnUs => (["Maximize / Restore", "Minimize", "Close Window", "Move to Next Workspace", "", ""], 4),
            },
        }
    }

    pub fn is_global_ctx_menu_open(&self) -> bool {
        self.global_ctx_menu.is_some()
    }

    pub fn global_ctx_menu_rect(&self) -> Rect {
        let Some(menu) = self.global_ctx_menu else {
            return Rect::EMPTY;
        };
        let (items, count) = self.global_ctx_menu_items(menu.target);
        let mut max_w = 136u32;
        for lbl in &items[..count] {
            max_w = max_w.max(measure_text_width(lbl, 1) + 32);
        }
        let w = max_w.min(self.surface.width.saturating_sub(16)).max(120);
        let h = 12 + (count as u32) * 26;
        let max_y = self.bottom_taskbar_rect().y.saturating_sub(h + 4);
        let mut x = menu.anchor_x.max(4) as u32;
        if x.saturating_add(w + 4) > self.surface.width {
            x = self.surface.width.saturating_sub(w + 6).max(4);
        }
        let min_y = if self.is_top_menubar_visible() {
            self.menubar_height() + 4
        } else {
            4
        };
        let mut y = menu.anchor_y.max(min_y as i32) as u32;
        if y > max_y {
            y = (menu.anchor_y as u32).saturating_sub(h).max(min_y).min(max_y.max(min_y));
        }
        Rect::new(x, y, w, h)
    }

    pub fn global_ctx_menu_item_rect(&self, idx: usize) -> Rect {
        let Some(menu) = self.global_ctx_menu else {
            return Rect::EMPTY;
        };
        let (_, count) = self.global_ctx_menu_items(menu.target);
        if idx >= count {
            return Rect::EMPTY;
        }
        let m = self.global_ctx_menu_rect();
        if m.is_empty() {
            return Rect::EMPTY;
        }
        Rect::new(m.x + 6, m.y + 6 + (idx as u32) * 26, m.w.saturating_sub(12), 24)
    }

    fn open_global_ctx_menu(&mut self, target: GlobalCtxTarget, x: i32, y: i32, dirty: &mut DirtyRegionSet) {
        self.close_system_menu(dirty);
        self.close_ime_menu(dirty);
        self.close_top_menu(dirty);
        self.close_d1_menubar_panels(dirty);
        self.global_ctx_menu = Some(GlobalContextMenu {
            target,
            anchor_x: x,
            anchor_y: y,
        });
        if self.vfx.animations {
            self.global_ctx_menu_spring.snap_to(0);
            self.global_ctx_menu_spring.set_target(1000);
        } else {
            self.global_ctx_menu_spring.snap_to(1000);
        }
        dirty.mark_full();
    }

    fn close_global_ctx_menu(&mut self, dirty: &mut DirtyRegionSet) {
        if self.global_ctx_menu.is_some() {
            let r = self.global_ctx_menu_rect();
            self.global_ctx_menu = None;
            self.global_ctx_menu_spring.snap_to(0);
            if !r.is_empty() {
                dirty.mark_dirty(Rect::new(r.x.saturating_sub(14), r.y.saturating_sub(6), r.w + 28, r.h + 24));
            }
            dirty.mark_full();
        }
    }

    fn handle_global_ctx_menu_click(&mut self, x: i32, y: i32, dirty: &mut DirtyRegionSet) -> bool {
        let Some(menu) = self.global_ctx_menu else {
            return false;
        };
        let m = self.global_ctx_menu_rect();
        if !m.contains_point(x, y) {
            self.close_global_ctx_menu(dirty);
            return false;
        }
        let (_, count) = self.global_ctx_menu_items(menu.target);
        for idx in 0..count {
            if self.global_ctx_menu_item_rect(idx).contains_point(x, y) {
                self.close_global_ctx_menu(dirty);
                match (menu.target, idx) {
                    (GlobalCtxTarget::DesktopBlank, 0) => {
                        if !self.desktop_dir_path.is_empty() {
                            let dp = self.desktop_dir_path.clone();
                            self.submit_vfs_request(
                                VfsShellRequest::new(VfsShellOp::ListDesktopDir, &dp, &[]),
                                dirty,
                            );
                        }
                        dirty.mark_full();
                    }
                    (GlobalCtxTarget::DesktopBlank, 1) => {
                        if let Some(pstr) = self.next_unique_desktop_vfs_child("NewFolder", "") {
                            self.submit_vfs_request(
                                VfsShellRequest::new(VfsShellOp::MakeDir, &pstr, &[]),
                                dirty,
                            );
                        }
                    }
                    (GlobalCtxTarget::DesktopBlank, 2) => {
                        if let Some(pstr) = self.next_unique_desktop_vfs_child("Note", ".txt") {
                            self.submit_vfs_request(
                                VfsShellRequest::new(
                                    VfsShellOp::WriteFile,
                                    &pstr,
                                    b"Liberate Desktop Note\n",
                                ),
                                dirty,
                            );
                        }
                    }
                    (GlobalCtxTarget::DesktopBlank, 3) => {
                        let _ = self.launch_new_window(SystemAppId::Terminal, dirty);
                    }
                    (GlobalCtxTarget::DesktopBlank, 4) => {
                        let _ = self.launch_new_window(SystemAppId::Files, dirty);
                    }
                    (GlobalCtxTarget::DesktopBlank, 5) => {
                        let _ = self.launch_or_focus_app(SystemAppId::Settings, dirty);
                    }
                    (GlobalCtxTarget::DesktopVfsItem(vidx), 0) => {
                        self.open_desktop_vfs_entry(vidx, dirty);
                    }
                    (GlobalCtxTarget::DesktopVfsItem(_), 1) => {
                        if !self.desktop_dir_path.is_empty() {
                            let dp = self.desktop_dir_path.clone();
                            let _ = self.launch_or_focus_app(SystemAppId::Files, dirty);
                            self.submit_vfs_request(
                                VfsShellRequest::new(VfsShellOp::ListDir, &dp, &[]),
                                dirty,
                            );
                        }
                    }
                    (GlobalCtxTarget::DesktopVfsItem(vidx), 2) => {
                        if let Some(ent) = self.desktop_vfs_entries.get(vidx).cloned() {
                            if !self.desktop_dir_path.is_empty() {
                                let pstr = Self::join_vfs_path(&self.desktop_dir_path, ent.name_str());
                                self.selected_desktop_vfs_idx = None;
                                self.submit_vfs_request(
                                    VfsShellRequest::new(VfsShellOp::Remove, &pstr, &[]),
                                    dirty,
                                );
                            }
                        }
                    }
                    (GlobalCtxTarget::DesktopWidget(wid), 0) => {
                        if let Some(pos) = self.pinned_widgets.iter().position(|w| w.id == wid) {
                            let item = self.pinned_widgets.remove(pos);
                            self.pinned_widgets.push(item);
                            dirty.mark_dirty(item.rect);
                        }
                    }
                    (GlobalCtxTarget::DesktopWidget(_), 1) => {
                        let _ = self.launch_or_focus_app(SystemAppId::Settings, dirty);
                    }
                    (GlobalCtxTarget::DesktopWidget(wid), 2) => {
                        let _ = self.remove_pinned_desktop_widget(wid, dirty);
                    }
                    (GlobalCtxTarget::DesktopIcon(_, app), 0) => {
                        let _ = self.launch_or_focus_app(app, dirty);
                    }
                    (GlobalCtxTarget::DesktopIcon(_, app), 1) => {
                        let _ = self.launch_new_window(app, dirty);
                    }
                    (GlobalCtxTarget::DesktopIcon(_, app), 2) => {
                        let pinned = self.is_app_pinned(app);
                        self.set_app_pinned(app, !pinned, dirty);
                    }
                    (GlobalCtxTarget::FilesWindow(_, slot), 0) => {
                        if !self.files_slots.is_empty() {
                            self.active_files_slot = slot.min(self.files_slots.len() - 1);
                            let pstr = self.next_unique_vfs_child("NewFolder", "");
                            self.submit_vfs_request(
                                VfsShellRequest::new(VfsShellOp::MakeDir, &pstr, &[]),
                                dirty,
                            );
                            self.refresh_files_motion_targets(self.vfx.animations);
                        }
                    }
                    (GlobalCtxTarget::FilesWindow(_, slot), 1) => {
                        if !self.files_slots.is_empty() {
                            self.active_files_slot = slot.min(self.files_slots.len() - 1);
                            let pstr = self.next_unique_vfs_child("Document", ".txt");
                            self.submit_vfs_request(
                                VfsShellRequest::new(
                                    VfsShellOp::WriteFile,
                                    &pstr,
                                    b"Liberate Document\nCreated in Amethyst Glass Files.",
                                ),
                                dirty,
                            );
                            self.refresh_files_motion_targets(self.vfx.animations);
                        }
                    }
                    (GlobalCtxTarget::FilesWindow(_, slot), 2) => {
                        if !self.files_slots.is_empty() {
                            self.active_files_slot = slot.min(self.files_slots.len() - 1);
                            if let Some(sel) = self.files_slots[self.active_files_slot].selected_idx {
                                if sel < self.files_slots[self.active_files_slot].entries.len() {
                                    let pstr = {
                                        let finst = &self.files_slots[self.active_files_slot];
                                        Self::join_vfs_path(finst.cwd_str(), finst.entries[sel].name_str())
                                    };
                                    self.files_slots[self.active_files_slot].selected_idx = None;
                                    self.submit_vfs_request(
                                        VfsShellRequest::new(VfsShellOp::Remove, &pstr, &[]),
                                        dirty,
                                    );
                                    self.refresh_files_motion_targets(self.vfx.animations);
                                }
                            }
                        }
                    }
                    (GlobalCtxTarget::FilesWindow(wid, _), 3) => {
                        let _ = self.close_window(wid, dirty);
                    }
                    (GlobalCtxTarget::FilesWindow(wid, _), 4) => {
                        let _ = self.move_window_to_next_workspace(wid, dirty);
                    }
                    (GlobalCtxTarget::TaskbarBlank, 0) => {
                        let _ = self.launch_new_window(SystemAppId::Terminal, dirty);
                    }
                    (GlobalCtxTarget::TaskbarBlank, 1) => {
                        let wids: Vec<u32> = self
                            .windows
                            .iter()
                            .filter(|w| w.open && !w.minimized)
                            .map(|w| w.window_id)
                            .collect();
                        for wid in wids {
                            let _ = self.minimize_window(wid, dirty);
                        }
                    }
                    (GlobalCtxTarget::TaskbarBlank, 2) => {
                        let _ = self.launch_or_focus_app(SystemAppId::Settings, dirty);
                    }
                    (GlobalCtxTarget::TaskbarBlank, 3) => {
                        self.set_taskbar_search_visible(!self.taskbar_search_visible, dirty);
                    }
                    (GlobalCtxTarget::TerminalWindow(_, slot), 0) => {
                        if !self.terminals.is_empty() && !self.clipboard.is_empty() {
                            if let Ok(s) = core::str::from_utf8(&self.clipboard) {
                                let owned = alloc::string::String::from(s);
                                let ti = slot.min(self.terminals.len() - 1);
                                let _ = self.terminals[ti].paste_str(&owned);
                                dirty.mark_full();
                            }
                        }
                    }
                    (GlobalCtxTarget::TerminalWindow(_, slot), 1) => {
                        if !self.terminals.is_empty() {
                            let ti = slot.min(self.terminals.len() - 1);
                            self.terminals[ti].clear_output();
                            dirty.mark_full();
                        }
                    }
                    (GlobalCtxTarget::TerminalWindow(_, _), 2) => {
                        let _ = self.launch_new_window(SystemAppId::Terminal, dirty);
                    }
                    (GlobalCtxTarget::TerminalWindow(wid, _), 3) => {
                        let _ = self.close_window(wid, dirty);
                    }
                    (GlobalCtxTarget::TerminalWindow(wid, _), 4) => {
                        let _ = self.move_window_to_next_workspace(wid, dirty);
                    }
                    (GlobalCtxTarget::AppWindow(wid), 0) => {
                        let _ = self.toggle_maximize_window(wid, dirty);
                    }
                    (GlobalCtxTarget::AppWindow(wid), 1) => {
                        let _ = self.minimize_window(wid, dirty);
                    }
                    (GlobalCtxTarget::AppWindow(wid), 2) => {
                        let _ = self.close_window(wid, dirty);
                    }
                    (GlobalCtxTarget::AppWindow(wid), 3) => {
                        let _ = self.move_window_to_next_workspace(wid, dirty);
                    }
                    _ => {}
                }
                return true;
            }
        }
        true
    }

    fn build_global_ctx_menu<'a>(&'a self, scene: &mut SceneBuilder<'a>) {
        let Some(menu) = self.global_ctx_menu else {
            return;
        };
        let full_m = self.global_ctx_menu_rect();
        if full_m.is_empty() {
            return;
        }
        let p = self.global_ctx_menu_spring.position_px().clamp(0, 1000);
        let alpha_scale = ((p * 255) / 1000).clamp(40, 255) as u8;
        let sa = |a: u8| -> u8 { (((a as u32) * (alpha_scale as u32) + 127) / 255) as u8 };
        let anim_h = (((full_m.h as i32) * p.clamp(240, 1000)) / 1000).max(28) as u32;
        let anim_y = full_m.y.saturating_sub((((1000 - p).max(0) * 5) / 1000) as u32);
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
            RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, sa(175)),
        );

        let (items, count) = self.global_ctx_menu_items(menu.target);
        let lh = line_height_for_scale(1);
        for (idx, &lbl) in items[..count].iter().enumerate() {
            let base_ir = self.global_ctx_menu_item_rect(idx);
            let ir = Rect::new(base_ir.x, base_ir.y.saturating_sub(full_m.y.saturating_sub(anim_y)), base_ir.w, base_ir.h);
            if ir.bottom() > m.bottom().saturating_sub(2) {
                continue;
            }
            let hovered = ir.contains_point(self.cursor_x, self.cursor_y);
            if hovered {
                scene.rounded_rect(
                    ir,
                    6,
                    RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, sa(215)),
                );
            }
            let ty = ir.y + ir.h.saturating_sub(lh) / 2;
            scene.text_rgba(
                ir.x + 12,
                ty,
                1,
                lbl,
                RgbaColor::from_rgb(
                    if hovered { LiberatePalette::SECONDARY } else { LiberatePalette::PURE_WHITE },
                    alpha_scale,
                ),
            );
        }
    }

    // =========================================================================
    // 階段 X2-D 批 D4 (#18)：多虛擬桌面（Workspaces）狀態管理與切換面板
    // =========================================================================

    pub const MAX_WORKSPACES: u8 = 6;

    #[inline]
    pub const fn workspace_count(&self) -> u8 {
        self.workspace_count
    }

    #[inline]
    pub const fn active_workspace_idx(&self) -> u8 {
        self.active_workspace_idx
    }

    #[inline]
    pub const fn is_workspace_switcher_open(&self) -> bool {
        self.workspace_switcher_open
    }

    pub fn window_count_in_workspace(&self, ws_idx: u8) -> usize {
        self.windows
            .iter()
            .filter(|w| w.open && w.workspace_idx == ws_idx)
            .count()
    }

    pub fn add_workspace(&mut self, dirty: &mut DirtyRegionSet) -> Option<u8> {
        if self.workspace_count >= Self::MAX_WORKSPACES {
            return None;
        }
        let new_idx = self.workspace_count;
        self.workspace_count += 1;
        dirty.mark_dirty(self.bottom_taskbar_rect());
        if self.workspace_switcher_open {
            dirty.mark_full();
        }
        Some(new_idx)
    }

    pub fn switch_workspace(&mut self, idx: u8, dirty: &mut DirtyRegionSet) -> bool {
        if idx >= self.workspace_count {
            return false;
        }
        if self.active_workspace_idx == idx {
            return true;
        }
        self.active_workspace_idx = idx;
        self.dragging_win = None;
        self.resizing_win = None;
        self.hover_resize_win = None;
        self.custom_hoisted_menu = None;
        self.taskbar_preview_app = None;
        self.taskbar_preview_hover_wid = None;
        self.close_d1_menubar_panels(dirty);
        self.close_global_ctx_menu(dirty);
        self.sync_jelly_hover(dirty);
        dirty.mark_full();
        true
    }

    pub fn step_workspace(&mut self, delta: i8, dirty: &mut DirtyRegionSet) -> bool {
        if self.workspace_count <= 1 {
            return false;
        }
        let cur = self.active_workspace_idx as i16;
        let cnt = self.workspace_count as i16;
        let next = (cur + delta as i16).rem_euclid(cnt) as u8;
        self.switch_workspace(next, dirty)
    }

    pub fn delete_workspace(&mut self, idx: u8, dirty: &mut DirtyRegionSet) -> bool {
        if self.workspace_count <= 1 || idx >= self.workspace_count {
            return false;
        }
        let fallback = idx.saturating_sub(1);
        for w in &mut self.windows {
            if w.open {
                if w.workspace_idx == idx {
                    w.workspace_idx = fallback;
                } else if w.workspace_idx > idx {
                    w.workspace_idx -= 1;
                }
            }
        }
        self.workspace_count -= 1;
        if self.active_workspace_idx == idx {
            self.active_workspace_idx = fallback;
        } else if self.active_workspace_idx > idx {
            self.active_workspace_idx -= 1;
        }
        self.active_workspace_idx = self.active_workspace_idx.min(self.workspace_count - 1);
        self.dragging_win = None;
        self.resizing_win = None;
        self.hover_resize_win = None;
        dirty.mark_full();
        true
    }

    pub fn move_window_to_workspace(
        &mut self,
        window_id: u32,
        target_ws: u8,
        dirty: &mut DirtyRegionSet,
    ) -> bool {
        if target_ws >= self.workspace_count {
            return false;
        }
        let Some(slot) = self
            .windows
            .iter()
            .position(|w| w.open && w.window_id == window_id)
        else {
            return false;
        };
        if self.windows[slot].workspace_idx == target_ws {
            return true;
        }
        self.windows[slot].workspace_idx = target_ws;
        self.dragging_win = None;
        self.resizing_win = None;
        self.hover_resize_win = None;
        dirty.mark_full();
        true
    }

    pub fn move_window_to_next_workspace(
        &mut self,
        window_id: u32,
        dirty: &mut DirtyRegionSet,
    ) -> bool {
        let Some(slot) = self
            .windows
            .iter()
            .position(|w| w.open && w.window_id == window_id)
        else {
            return false;
        };
        if self.workspace_count < 2 {
            let _ = self.add_workspace(dirty);
        }
        let next_ws = (self.windows[slot].workspace_idx + 1) % self.workspace_count;
        self.move_window_to_workspace(window_id, next_ws, dirty)
    }

    pub fn set_workspace_switcher_open(&mut self, open: bool, dirty: &mut DirtyRegionSet) {
        if open {
            self.close_system_menu(dirty);
            self.close_top_menu(dirty);
            self.close_ime_menu(dirty);
            self.close_global_ctx_menu(dirty);
            self.close_d1_menubar_panels(dirty);
            self.close_search(dirty);
            if !self.workspace_switcher_open {
                self.workspace_switcher_open = true;
                if self.vfx.animations {
                    self.workspace_switcher_spring.snap_to(0);
                    self.workspace_switcher_spring.set_target(1000);
                } else {
                    self.workspace_switcher_spring.snap_to(1000);
                }
            }
            dirty.mark_full();
        } else if self.workspace_switcher_open {
            let prev = self.workspace_switcher_popup_rect();
            self.workspace_switcher_open = false;
            self.workspace_switcher_spring.snap_to(0);
            if !prev.is_empty() {
                dirty.mark_dirty(Rect::new(
                    prev.x.saturating_sub(16),
                    prev.y.saturating_sub(8),
                    prev.w + 32,
                    prev.h + 28,
                ));
            }
            dirty.mark_dirty(self.bottom_taskbar_rect());
        }
    }

    pub fn workspace_pill_label(loc: LocaleId, active: u8, count: u8) -> &'static str {
        if count <= 1 {
            return match loc {
                LocaleId::ZhHk | LocaleId::ZhCn => "桌面",
                LocaleId::JaJp => "デスクトップ",
                LocaleId::KoKr => "데스크톱",
                LocaleId::EnUs => "Desktop",
            };
        }
        const ZH: [[&str; 6]; 6] = [
            ["桌面", "桌面 1/2", "桌面 1/3", "桌面 1/4", "桌面 1/5", "桌面 1/6"],
            ["桌面 2/1", "桌面 2/2", "桌面 2/3", "桌面 2/4", "桌面 2/5", "桌面 2/6"],
            ["桌面 3/1", "桌面 3/2", "桌面 3/3", "桌面 3/4", "桌面 3/5", "桌面 3/6"],
            ["桌面 4/1", "桌面 4/2", "桌面 4/3", "桌面 4/4", "桌面 4/5", "桌面 4/6"],
            ["桌面 5/1", "桌面 5/2", "桌面 5/3", "桌面 5/4", "桌面 5/5", "桌面 5/6"],
            ["桌面 6/1", "桌面 6/2", "桌面 6/3", "桌面 6/4", "桌面 6/5", "桌面 6/6"],
        ];
        const JA: [[&str; 6]; 6] = [
            ["デスクトップ", "デスクトップ 1/2", "デスクトップ 1/3", "デスクトップ 1/4", "デスクトップ 1/5", "デスクトップ 1/6"],
            ["デスクトップ 2/1", "デスクトップ 2/2", "デスクトップ 2/3", "デスクトップ 2/4", "デスクトップ 2/5", "デスクトップ 2/6"],
            ["デスクトップ 3/1", "デスクトップ 3/2", "デスクトップ 3/3", "デスクトップ 3/4", "デスクトップ 3/5", "デスクトップ 3/6"],
            ["デスクトップ 4/1", "デスクトップ 4/2", "デスクトップ 4/3", "デスクトップ 4/4", "デスクトップ 4/5", "デスクトップ 4/6"],
            ["デスクトップ 5/1", "デスクトップ 5/2", "デスクトップ 5/3", "デスクトップ 5/4", "デスクトップ 5/5", "デスクトップ 5/6"],
            ["デスクトップ 6/1", "デスクトップ 6/2", "デスクトップ 6/3", "デスクトップ 6/4", "デスクトップ 6/5", "デスクトップ 6/6"],
        ];
        const KO: [[&str; 6]; 6] = [
            ["데스크톱", "데스크톱 1/2", "데스크톱 1/3", "데스크톱 1/4", "데스크톱 1/5", "데스크톱 1/6"],
            ["데스크톱 2/1", "데스크톱 2/2", "데스크톱 2/3", "데스크톱 2/4", "데스크톱 2/5", "데스크톱 2/6"],
            ["데스크톱 3/1", "데스크톱 3/2", "데스크톱 3/3", "데스크톱 3/4", "데스크톱 3/5", "데스크톱 3/6"],
            ["데스크톱 4/1", "데스크톱 4/2", "데스크톱 4/3", "데스크톱 4/4", "데스크톱 4/5", "데스크톱 4/6"],
            ["데스크톱 5/1", "데스크톱 5/2", "데스크톱 5/3", "데스크톱 5/4", "데스크톱 5/5", "데스크톱 5/6"],
            ["데스크톱 6/1", "데스크톱 6/2", "데스크톱 6/3", "데스크톱 6/4", "데스크톱 6/5", "데스크톱 6/6"],
        ];
        const EN: [[&str; 6]; 6] = [
            ["Desktop", "Desktop 1/2", "Desktop 1/3", "Desktop 1/4", "Desktop 1/5", "Desktop 1/6"],
            ["Desktop 2/1", "Desktop 2/2", "Desktop 2/3", "Desktop 2/4", "Desktop 2/5", "Desktop 2/6"],
            ["Desktop 3/1", "Desktop 3/2", "Desktop 3/3", "Desktop 3/4", "Desktop 3/5", "Desktop 3/6"],
            ["Desktop 4/1", "Desktop 4/2", "Desktop 4/3", "Desktop 4/4", "Desktop 4/5", "Desktop 4/6"],
            ["Desktop 5/1", "Desktop 5/2", "Desktop 5/3", "Desktop 5/4", "Desktop 5/5", "Desktop 5/6"],
            ["Desktop 6/1", "Desktop 6/2", "Desktop 6/3", "Desktop 6/4", "Desktop 6/5", "Desktop 6/6"],
        ];
        let a = (active as usize).min(5);
        let c = (count.saturating_sub(1) as usize).min(5);
        match loc {
            LocaleId::ZhHk | LocaleId::ZhCn => ZH[a][c],
            LocaleId::JaJp => JA[a][c],
            LocaleId::KoKr => KO[a][c],
            LocaleId::EnUs => EN[a][c],
        }
    }

    fn workspace_card_title(loc: LocaleId, idx: u8) -> &'static str {
        let i = (idx as usize).min(5);
        match loc {
            LocaleId::ZhHk | LocaleId::ZhCn => ["桌面 1", "桌面 2", "桌面 3", "桌面 4", "桌面 5", "桌面 6"][i],
            LocaleId::JaJp => ["デスクトップ 1", "デスクトップ 2", "デスクトップ 3", "デスクトップ 4", "デスクトップ 5", "デスクトップ 6"][i],
            LocaleId::KoKr => ["데스크톱 1", "데스크톱 2", "데스크톱 3", "데스크톱 4", "데스크톱 5", "데스크톱 6"][i],
            LocaleId::EnUs => ["Desktop 1", "Desktop 2", "Desktop 3", "Desktop 4", "Desktop 5", "Desktop 6"][i],
        }
    }

    fn workspace_win_count_badge(loc: LocaleId, cnt: usize) -> &'static str {
        let i = cnt.min(7);
        match loc {
            LocaleId::ZhHk => ["0 個視窗", "1 個視窗", "2 個視窗", "3 個視窗", "4 個視窗", "5 個視窗", "6 個視窗", "7+ 個視窗"][i],
            LocaleId::ZhCn => ["0 个窗口", "1 个窗口", "2 个窗口", "3 个窗口", "4 个窗口", "5 个窗口", "6 个窗口", "7+ 个窗口"][i],
            LocaleId::JaJp => ["0 ウィンドウ", "1 ウィンドウ", "2 ウィンドウ", "3 ウィンドウ", "4 ウィンドウ", "5 ウィンドウ", "6 ウィンドウ", "7+ ウィンドウ"][i],
            LocaleId::KoKr => ["창 0개", "창 1개", "창 2개", "창 3개", "창 4개", "창 5개", "창 6개", "창 7+개"][i],
            LocaleId::EnUs => ["0 windows", "1 window", "2 windows", "3 windows", "4 windows", "5 windows", "6 windows", "7+ windows"][i],
        }
    }

    #[inline]
    pub fn taskbar_workspace_pill_rect(&self) -> Rect {
        let bot_bar = self.bottom_taskbar_rect();
        if bot_bar.h < 26 || bot_bar.w < 480 {
            return Rect::EMPTY;
        }
        let lbl = Self::workspace_pill_label(self.locale(), self.active_workspace_idx, self.workspace_count);
        let w = (measure_text_width(lbl, 1) + 22).max(64);
        // 預留右側 42px 空白區供工作列右鍵選單快速點擊，不阻擋右鍵空白區
        let x = bot_bar.right().saturating_sub(w + 42);
        Rect::new(x, bot_bar.y + 6, w, bot_bar.h - 12)
    }

    pub fn workspace_switcher_popup_rect(&self) -> Rect {
        if !self.workspace_switcher_open {
            return Rect::EMPTY;
        }
        let cnt = self.workspace_count as u32;
        let card_w = 104u32;
        let gap = 8u32;
        let add_w = if self.workspace_count < Self::MAX_WORKSPACES { 38u32 } else { 0u32 };
        let inner_w = cnt * card_w + cnt.saturating_sub(1) * gap + if add_w > 0 { gap + add_w } else { 0 };
        let w = (inner_w + 24).min(self.surface.width.saturating_sub(20)).max(164);
        let h = 114u32;
        let bot_y = self.bottom_taskbar_rect().y;
        let pill = self.taskbar_workspace_pill_rect();
        let x = if pill.is_empty() {
            self.surface.width.saturating_sub(w + 12)
        } else {
            pill.right().saturating_sub(w).max(10).min(self.surface.width.saturating_sub(w + 10))
        };
        let min_y = if self.is_top_menubar_visible() {
            self.menubar_height() + 6
        } else {
            6
        };
        let y = bot_y.saturating_sub(h + 8).max(min_y);
        Rect::new(x, y, w, h)
    }

    pub fn workspace_switcher_card_rect(&self, idx: u8) -> Rect {
        if !self.workspace_switcher_open || idx >= self.workspace_count {
            return Rect::EMPTY;
        }
        let m = self.workspace_switcher_popup_rect();
        if m.is_empty() {
            return Rect::EMPTY;
        }
        let cnt = self.workspace_count as u32;
        let add_w = if self.workspace_count < Self::MAX_WORKSPACES { 46u32 } else { 0u32 };
        let avail = m.w.saturating_sub(24 + add_w);
        let gap = 8u32;
        let card_w = (avail.saturating_sub(cnt.saturating_sub(1) * gap) / cnt.max(1)).clamp(64, 104);
        let x = m.x + 12 + (idx as u32) * (card_w + gap);
        Rect::new(x, m.y + 38, card_w, 64)
    }

    pub fn workspace_switcher_card_delete_rect(&self, idx: u8) -> Rect {
        if self.workspace_count <= 1 || idx >= self.workspace_count {
            return Rect::EMPTY;
        }
        let cr = self.workspace_switcher_card_rect(idx);
        if cr.is_empty() {
            return Rect::EMPTY;
        }
        Rect::new(cr.right().saturating_sub(18), cr.y + 4, 14, 14)
    }

    pub fn workspace_switcher_add_btn_rect(&self) -> Rect {
        if !self.workspace_switcher_open || self.workspace_count >= Self::MAX_WORKSPACES {
            return Rect::EMPTY;
        }
        let last_cr = self.workspace_switcher_card_rect(self.workspace_count - 1);
        if last_cr.is_empty() {
            return Rect::EMPTY;
        }
        Rect::new(last_cr.right() + 8, last_cr.y, 38, last_cr.h)
    }

    fn handle_workspace_switcher_click(&mut self, x: i32, y: i32, dirty: &mut DirtyRegionSet) -> bool {
        let pill = self.taskbar_workspace_pill_rect();
        if !pill.is_empty() && pill.contains_point(x, y) {
            self.set_workspace_switcher_open(!self.workspace_switcher_open, dirty);
            return true;
        }
        if !self.workspace_switcher_open {
            return false;
        }
        let m = self.workspace_switcher_popup_rect();
        if !m.is_empty() && m.contains_point(x, y) {
            let add_r = self.workspace_switcher_add_btn_rect();
            if !add_r.is_empty() && add_r.contains_point(x, y) {
                if let Some(new_idx) = self.add_workspace(dirty) {
                    let _ = self.switch_workspace(new_idx, dirty);
                }
                return true;
            }
            for idx in 0..self.workspace_count {
                let del_r = self.workspace_switcher_card_delete_rect(idx);
                if !del_r.is_empty() && del_r.contains_point(x, y) {
                    let _ = self.delete_workspace(idx, dirty);
                    return true;
                }
                let cr = self.workspace_switcher_card_rect(idx);
                if !cr.is_empty() && cr.contains_point(x, y) {
                    let _ = self.switch_workspace(idx, dirty);
                    self.set_workspace_switcher_open(false, dirty);
                    return true;
                }
            }
            return true;
        }
        self.set_workspace_switcher_open(false, dirty);
        false
    }

    fn draw_taskbar_workspace_pill<'a>(&'a self, scene: &mut SceneBuilder<'a>, _bot_bar: Rect) {
        let pr = self.taskbar_workspace_pill_rect();
        if pr.is_empty() {
            return;
        }
        let active = self.workspace_switcher_open;
        let hov = pr.contains_point(self.cursor_x, self.cursor_y);
        scene.rounded_rect(
            pr,
            10,
            RgbaColor::from_rgb(
                if active { LiberatePalette::ACCENT_VIOLET } else { LiberatePalette::PRIMARY },
                self.surface_alpha(if active { 225 } else if hov { 205 } else { 165 }, 255),
            ),
        );
        scene.rounded_border(
            pr,
            10,
            1,
            RgbaColor::from_rgb(
                if active || hov || self.workspace_count > 1 {
                    LiberatePalette::SECONDARY
                } else {
                    LiberatePalette::SURFACE_MIST
                },
                if active { 235 } else if hov { 180 } else { 90 },
            ),
        );
        let lbl = Self::workspace_pill_label(self.locale(), self.active_workspace_idx, self.workspace_count);
        let lw = measure_text_width(lbl, 1);
        let lh = line_height_for_scale(1);
        scene.text_rgba(
            pr.x + pr.w.saturating_sub(lw) / 2,
            pr.y + pr.h.saturating_sub(lh) / 2,
            1,
            lbl,
            RgbaColor::from_rgb(
                if active { LiberatePalette::SECONDARY } else { LiberatePalette::PURE_WHITE },
                250,
            ),
        );
    }

    fn build_workspace_switcher_popup<'a>(&'a self, scene: &mut SceneBuilder<'a>) {
        if !self.workspace_switcher_open {
            return;
        }
        let full_m = self.workspace_switcher_popup_rect();
        if full_m.is_empty() {
            return;
        }
        let p = self.workspace_switcher_spring.position_px().clamp(0, 1000);
        let alpha_scale = ((p * 255) / 1000).clamp(40, 255) as u8;
        let sa = |a: u8| -> u8 { (((a as u32) * (alpha_scale as u32) + 127) / 255) as u8 };
        let anim_h = (((full_m.h as i32) * p.clamp(280, 1000)) / 1000).max(48) as u32;
        let anim_y = full_m.bottom().saturating_sub(anim_h);
        let m = Rect::new(full_m.x, anim_y, full_m.w, anim_h);

        if self.vfx.ambient_shadows {
            scene.drop_shadow(m, 14, 16, 7, RgbaColor::rgba(0x06, 0x05, 0x10, sa(180)));
        }
        scene.rounded_rect(
            m,
            14,
            RgbaColor::rgba(0x1B, 0x19, 0x32, self.surface_alpha(sa(244), 255)),
        );
        scene.rounded_border(
            m,
            14,
            1,
            RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, sa(198)),
        );

        let loc = self.locale();
        let hdr = match loc {
            LocaleId::ZhHk => "虛擬桌面 (Ctrl+Alt+←/→)",
            LocaleId::ZhCn => "虚拟桌面 (Ctrl+Alt+←/→)",
            LocaleId::JaJp => "仮想デスクトップ (Ctrl+Alt+←/→)",
            LocaleId::KoKr => "가상 데스크톱 (Ctrl+Alt+←/→)",
            LocaleId::EnUs => "Workspaces (Ctrl+Alt+←/→)",
        };
        scene.text_rgba(
            m.x + 14,
            m.y + 11,
            1,
            Self::truncate_desktop_label(hdr, m.w.saturating_sub(24)),
            RgbaColor::from_rgb(LiberatePalette::SECONDARY, alpha_scale),
        );

        let y_off = anim_y.saturating_sub(full_m.y);
        for idx in 0..self.workspace_count {
            let base_cr = self.workspace_switcher_card_rect(idx);
            if base_cr.is_empty() {
                continue;
            }
            let cr = Rect::new(base_cr.x, base_cr.y.saturating_add(y_off), base_cr.w, base_cr.h);
            if cr.bottom() > m.bottom().saturating_sub(4) {
                continue;
            }
            let is_cur = idx == self.active_workspace_idx;
            let hov = cr.contains_point(self.cursor_x, self.cursor_y);
            scene.rounded_rect(
                cr,
                10,
                RgbaColor::from_rgb(
                    if is_cur { LiberatePalette::ACCENT_VIOLET } else { LiberatePalette::PRIMARY },
                    self.surface_alpha(sa(if is_cur { 222 } else if hov { 195 } else { 155 }), 255),
                ),
            );
            scene.rounded_border(
                cr,
                10,
                if is_cur { 2 } else { 1 },
                RgbaColor::from_rgb(
                    if is_cur || hov { LiberatePalette::SECONDARY } else { LiberatePalette::SURFACE_MIST },
                    sa(if is_cur { 240 } else if hov { 150 } else { 80 }),
                ),
            );
            scene.text_rgba(
                cr.x + 8,
                cr.y + 10,
                1,
                Self::truncate_desktop_label(Self::workspace_card_title(loc, idx), cr.w.saturating_sub(28)),
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, alpha_scale),
            );
            let wcnt = self.window_count_in_workspace(idx);
            scene.text_rgba(
                cr.x + 8,
                cr.y + 36,
                1,
                Self::truncate_desktop_label(Self::workspace_win_count_badge(loc, wcnt), cr.w.saturating_sub(14)),
                RgbaColor::from_rgb(
                    if is_cur { LiberatePalette::SECONDARY } else { LiberatePalette::SURFACE_MIST },
                    sa(220),
                ),
            );
            if self.workspace_count > 1 {
                let base_dr = self.workspace_switcher_card_delete_rect(idx);
                let dr = Rect::new(base_dr.x, base_dr.y.saturating_add(y_off), base_dr.w, base_dr.h);
                let dhov = dr.contains_point(self.cursor_x, self.cursor_y);
                if dhov {
                    scene.rounded_rect(dr, 4, RgbaColor::from_rgb(LiberatePalette::ALERT_CRIMSON, sa(225)));
                }
                scene.text_rgba(
                    dr.x + 3,
                    dr.y.saturating_sub(1),
                    1,
                    "x",
                    RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, sa(230)),
                );
            }
        }

        let base_add = self.workspace_switcher_add_btn_rect();
        if !base_add.is_empty() {
            let ar = Rect::new(base_add.x, base_add.y.saturating_add(y_off), base_add.w, base_add.h);
            if ar.bottom() <= m.bottom().saturating_sub(4) {
                let ahov = ar.contains_point(self.cursor_x, self.cursor_y);
                scene.rounded_rect(
                    ar,
                    10,
                    RgbaColor::from_rgb(
                        if ahov { LiberatePalette::ACCENT_VIOLET } else { LiberatePalette::PRIMARY },
                        self.surface_alpha(sa(if ahov { 220 } else { 155 }), 255),
                    ),
                );
                scene.rounded_border(
                    ar,
                    10,
                    1,
                    RgbaColor::from_rgb(LiberatePalette::SECONDARY, sa(if ahov { 230 } else { 125 })),
                );
                let lh = line_height_for_scale(1);
                let pw = measure_text_width("+", 1);
                scene.text_rgba(
                    ar.x + ar.w.saturating_sub(pw) / 2,
                    ar.y + ar.h.saturating_sub(lh) / 2,
                    1,
                    "+",
                    RgbaColor::from_rgb(LiberatePalette::SECONDARY, alpha_scale),
                );
            }
        }
    }

    // =========================================================================
    // 階段 X2-D 批 D3 (#14)：Start Menu 小工具拖曳釘選至桌面與獨立管理
    // =========================================================================

    #[inline]
    pub fn pinned_desktop_widgets(&self) -> &[PinnedDesktopWidget] {
        &self.pinned_widgets
    }

    #[inline]
    pub fn is_dragging_widget(&self) -> bool {
        self.dragging_widget.map(|d| d.moved).unwrap_or(false)
    }

    #[inline]
    pub fn desktop_widget_close_rect(r: Rect) -> Rect {
        Rect::new(r.right().saturating_sub(24), r.y + 8, 16, 16)
    }

    pub fn start_menu_widget_card_rect(&self, kind: DesktopWidgetKind) -> Rect {
        if !self.all_apps_open || !self.widgets_tab_active {
            return Rect::EMPTY;
        }
        let (x0, y0, w, _) = self.surface.usable_rect();
        let bot = self.bottom_taskbar_rect();
        let h = bot.y.saturating_sub(y0);
        let pad_x = (w / 24).max(24);
        let hdr_y = y0 + (h / 20).max(22);
        let h_lh = line_height_for_scale(2);
        let gap = (self.card_gap_spring.position_px().clamp(10, 28)) as u32;
        let grid_top = hdr_y + h_lh + 26;
        let card1_w = ((w.saturating_sub(pad_x * 2 + gap)) / 2).clamp(240, 440);
        let c1_x = x0 + pad_x;
        match kind {
            DesktopWidgetKind::SystemTelemetry => {
                if c1_x + card1_w <= x0 + w {
                    Rect::new(c1_x, grid_top, card1_w, 162)
                } else {
                    Rect::EMPTY
                }
            }
            DesktopWidgetKind::SecurityIme => {
                let c2_x = c1_x + card1_w + gap;
                let card2_w = card1_w.min(340);
                if c2_x + card2_w <= x0 + w {
                    Rect::new(c2_x, grid_top, card2_w, 162)
                } else {
                    Rect::EMPTY
                }
            }
        }
    }

    pub fn pin_desktop_widget_at(
        &mut self,
        kind: DesktopWidgetKind,
        raw_rect: Rect,
        dirty: &mut DirtyRegionSet,
    ) -> u32 {
        if self.pinned_widgets.len() >= 8 {
            self.pinned_widgets.remove(0);
        }
        let (ux, uy, uw, _) = self.surface.usable_rect();
        let w = raw_rect.w.clamp(220, uw.saturating_sub(16).max(220));
        let h = raw_rect.h.clamp(128, 180);
        let min_x = ux + 8;
        let max_x = (ux + uw).saturating_sub(w + 8).max(min_x);
        let min_y = uy + self.menubar_height() + 8;
        let max_y = self.bottom_taskbar_rect().y.saturating_sub(h + 8).max(min_y);
        let rect = Rect::new(raw_rect.x.clamp(min_x, max_x), raw_rect.y.clamp(min_y, max_y), w, h);

        let id = self.next_widget_id;
        self.next_widget_id = self.next_widget_id.wrapping_add(1).max(1);
        self.pinned_widgets.push(PinnedDesktopWidget { id, kind, rect });
        self.selected_widget_id = Some(id);
        dirty.mark_full();
        id
    }

    pub fn remove_pinned_desktop_widget(&mut self, id: u32, dirty: &mut DirtyRegionSet) -> bool {
        if let Some(pos) = self.pinned_widgets.iter().position(|w| w.id == id) {
            let removed = self.pinned_widgets.remove(pos);
            if self.selected_widget_id == Some(id) {
                self.selected_widget_id = None;
            }
            dirty.mark_dirty(Rect::new(
                removed.rect.x.saturating_sub(14),
                removed.rect.y.saturating_sub(10),
                removed.rect.w + 28,
                removed.rect.h + 24,
            ));
            dirty.mark_full();
            true
        } else {
            false
        }
    }

    fn draw_desktop_widget_card<'a>(
        &'a self,
        scene: &mut SceneBuilder<'a>,
        kind: DesktopWidgetKind,
        r: Rect,
        layer_alpha: u8,
        selected: bool,
        show_close: bool,
    ) {
        let loc = self.locale();
        let sa = |a: u8| -> u8 { (((a as u32) * (layer_alpha as u32) + 127) / 255) as u8 };
        if self.vfx.ambient_shadows && layer_alpha >= 96 {
            scene.drop_shadow(
                r,
                14,
                14,
                5,
                RgbaColor::rgba(0x07, 0x06, 0x13, sa(125)),
            );
        }
        let base_col = match kind {
            DesktopWidgetKind::SystemTelemetry => LiberatePalette::PRIMARY,
            DesktopWidgetKind::SecurityIme => LiberatePalette::STATUS_FOREST,
        };
        scene.rounded_rect(
            r,
            14,
            RgbaColor::from_rgb(base_col, self.surface_alpha(sa(198), 255)),
        );
        let hov = r.contains_point(self.cursor_x, self.cursor_y);
        scene.rounded_border(
            r,
            14,
            if selected { 2 } else { 1 },
            RgbaColor::from_rgb(
                if selected || hov {
                    LiberatePalette::SECONDARY
                } else {
                    LiberatePalette::SURFACE_MIST
                },
                sa(if selected { 225 } else if hov { 155 } else { 78 }),
            ),
        );

        let max_tw = r.w.saturating_sub(36);
        match kind {
            DesktopWidgetKind::SystemTelemetry => {
                scene.text_rgba(
                    r.x + 14,
                    r.y + 14,
                    1,
                    Self::truncate_desktop_label(tr(loc, TextKey::WidgetsEmptyHint), max_tw.saturating_sub(18)),
                    RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, layer_alpha),
                );
                scene.text_rgba(
                    r.x + 14,
                    r.y + 44,
                    1,
                    self.telemetry.arch_name,
                    RgbaColor::from_rgb(LiberatePalette::SECONDARY, layer_alpha),
                );
                scene.text_rgba(
                    r.x + 92,
                    r.y + 44,
                    1,
                    Self::truncate_desktop_label(self.telemetry.firmware_name, r.w.saturating_sub(106)),
                    RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, layer_alpha),
                );
                scene.text_rgba(
                    r.x + 14,
                    r.y + 74,
                    1,
                    Self::truncate_desktop_label(self.telemetry.backend_tier.label(), max_tw),
                    RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, layer_alpha),
                );
                scene.text_rgba(
                    r.x + 14,
                    r.y + 104,
                    1,
                    Self::truncate_desktop_label(self.dialect().display_name(), max_tw),
                    RgbaColor::from_rgb(LiberatePalette::SECONDARY, layer_alpha),
                );
            }
            DesktopWidgetKind::SecurityIme => {
                scene.text_rgba(
                    r.x + 14,
                    r.y + 14,
                    1,
                    Self::truncate_desktop_label(tr(loc, TextKey::SecurityIommuHeader), max_tw.saturating_sub(18)),
                    RgbaColor::from_rgb(LiberatePalette::SECONDARY, layer_alpha),
                );
                scene.text_rgba(
                    r.x + 14,
                    r.y + 44,
                    1,
                    Self::truncate_desktop_label(self.telemetry.iommu_mode_name, max_tw),
                    RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, layer_alpha),
                );
                scene.text_rgba(
                    r.x + 14,
                    r.y + 74,
                    1,
                    Self::truncate_desktop_label(tr(loc, TextKey::SettingsImeLabel), max_tw),
                    RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, layer_alpha),
                );
                scene.text_rgba(
                    r.x + 14,
                    r.y + 104,
                    1,
                    Self::truncate_desktop_label(self.input_method.display_name(), max_tw),
                    RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, layer_alpha),
                );
            }
        }

        if show_close {
            let xr = Self::desktop_widget_close_rect(r);
            let xhov = xr.contains_point(self.cursor_x, self.cursor_y);
            if xhov || selected {
                scene.rounded_rect(
                    xr,
                    4,
                    RgbaColor::from_rgb(
                        if xhov { LiberatePalette::ALERT_CRIMSON } else { LiberatePalette::ACCENT_VIOLET },
                        sa(if xhov { 220 } else { 135 }),
                    ),
                );
                scene.text_rgba(
                    xr.x + 4,
                    xr.y,
                    1,
                    "x",
                    RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, layer_alpha),
                );
            }
        }
    }

    fn build_pinned_desktop_widgets<'a>(
        &'a self,
        scene: &mut SceneBuilder<'a>,
        vp_cull: Option<Rect>,
        occluders: &[Rect],
    ) {
        if !self.settings_hub.desktop_show_widgets {
            return;
        }
        let dragging_existing_id = self
            .dragging_widget
            .filter(|d| d.moved && !d.from_start_menu)
            .and_then(|d| d.widget_id);
        for pw in &self.pinned_widgets {
            if dragging_existing_id == Some(pw.id) {
                continue;
            }
            let bounds = Rect::new(
                pw.rect.x.saturating_sub(12),
                pw.rect.y.saturating_sub(8),
                pw.rect.w + 24,
                pw.rect.h + 20,
            );
            if let Some(vp) = vp_cull {
                if bounds.intersect(vp).is_empty() {
                    continue;
                }
            }
            let mut vis = VisibleRegion::from_rect(bounds);
            for &occ in occluders {
                let bb = vis.bounding_box();
                if bb.intersect(occ) == bb || vis.rects().len() <= 16 {
                    vis.subtract(occ);
                }
                if vis.is_empty() {
                    break;
                }
            }
            if !vis.is_empty() {
                self.draw_desktop_widget_card(
                    scene,
                    pw.kind,
                    pw.rect,
                    255,
                    self.selected_widget_id == Some(pw.id),
                    true,
                );
            }
        }
    }

    fn build_dragging_widget_ghost<'a>(&'a self, scene: &mut SceneBuilder<'a>) {
        let Some(wdrag) = self.dragging_widget.filter(|d| d.moved) else {
            return;
        };
        let gr = Rect::new(
            wdrag.cur_x.max(0) as u32,
            wdrag.cur_y.max(0) as u32,
            wdrag.w,
            wdrag.h,
        );
        self.draw_desktop_widget_card(scene, wdrag.kind, gr, 215, true, false);
    }

    // =========================================================================
    // 階段 X2-D 批 D2 (#12, #13)：共用即時搜尋引擎、Taskbar / 頂欄 / Start Menu 搜尋列
    // =========================================================================

    #[inline]
    pub const fn is_taskbar_search_visible(&self) -> bool {
        self.taskbar_search_visible
    }

    pub fn set_taskbar_search_visible(&mut self, visible: bool, dirty: &mut DirtyRegionSet) {
        if self.taskbar_search_visible == visible {
            return;
        }
        self.taskbar_search_visible = visible;
        if !visible && self.search_focus == SearchFocus::Taskbar {
            self.close_search(dirty);
        }
        dirty.mark_dirty(self.bottom_taskbar_rect());
        dirty.mark_full();
    }

    #[inline]
    pub const fn search_focus(&self) -> SearchFocus {
        self.search_focus
    }

    #[inline]
    pub fn search_query_str(&self) -> &str {
        &self.search_display_cache
    }

    fn effective_search_query(&self) -> alloc::string::String {
        let pre = self.ime_engine.preedit_str();
        if pre.is_empty() {
            self.search_query.clone()
        } else {
            let mut s = alloc::string::String::with_capacity(self.search_query.len() + pre.len());
            s.push_str(&self.search_query);
            s.push_str(pre);
            s
        }
    }

    #[inline]
    pub fn taskbar_search_rect(&self) -> Rect {
        if !self.taskbar_search_visible {
            return Rect::EMPTY;
        }
        let bot_bar = self.bottom_taskbar_rect();
        if bot_bar.h < 26 || bot_bar.w < 480 {
            return Rect::EMPTY;
        }
        let start_r = self.start_button_rect();
        Rect::new(start_r.right() + 10, bot_bar.y + 6, 132, bot_bar.h - 12)
    }

    #[inline]
    pub fn menubar_search_rect(&self) -> Rect {
        let bar = self.top_menubar_rect();
        let anchor_x = self.menubar_right_tray_anchor_x();
        let offset = if self.settings_hub.menubar_show_control_center { 95 } else { 29 };
        if bar.is_empty() || anchor_x < offset + 3 {
            return Rect::EMPTY;
        }
        Rect::new(anchor_x.saturating_sub(offset), bar.y + 3, 24, bar.h.saturating_sub(6))
    }

    #[inline]
    pub fn start_menu_search_rect(&self) -> Rect {
        if !self.all_apps_open {
            return Rect::EMPTY;
        }
        let (x0, y0, w, _) = self.surface.usable_rect();
        if w < 700 {
            return Rect::EMPTY;
        }
        let bot = self.bottom_taskbar_rect();
        let h = bot.y.saturating_sub(y0);
        let pad_x = (w / 24).max(24);
        let hdr_y = y0 + (h / 20).max(22);
        let hint = tr(self.locale(), TextKey::FindSystemAppsHint);
        let sr_w = (measure_text_width(hint, 1) + 48).max(220);
        Rect::new(x0 + w - pad_x - sr_w, hdr_y + 2, sr_w, 32)
    }

    fn str_contains_ci(haystack: &str, needle: &str) -> bool {
        if needle.is_empty() {
            return true;
        }
        let hb = haystack.as_bytes();
        let nb = needle.as_bytes();
        if nb.len() > hb.len() {
            return false;
        }
        for i in 0..=(hb.len() - nb.len()) {
            let mut ok = true;
            for j in 0..nb.len() {
                let a = hb[i + j].to_ascii_lowercase();
                let b = nb[j].to_ascii_lowercase();
                if a != b {
                    ok = false;
                    break;
                }
            }
            if ok {
                return true;
            }
        }
        false
    }

    fn app_search_aliases(app: SystemAppId) -> &'static str {
        match app {
            SystemAppId::Files => "files explorer folder 檔案 文件 フォルダ 파일",
            SystemAppId::Settings => "settings preferences system 設定 设置 システム設定 설정",
            SystemAppId::Terminal => "terminal shell console cli 終端機 终端 ターミナル 터미널",
            SystemAppId::Security => "security auth account identity 安全 認證 认证 セキュリティ 보안",
            SystemAppId::Sandbox => "sandbox notepad app 沙盒 記事本 记事本 サンドボックス",
            SystemAppId::TextViewer => "text viewer document 文字 檢視器 查看器 テキスト",
        }
    }

    fn settings_search_aliases(cat: SettingsCategory) -> &'static str {
        match cat {
            SettingsCategory::LanguageRegion => "language region locale ime dialect 語言 地區 粵拼 语言 言語 언어",
            SettingsCategory::DateTime => "date time clock timezone 24h 日期 時間 時區 时间 日付 날짜",
            SettingsCategory::AppearanceVfx => "appearance vfx theme glass jelly shadow animation 外觀 特效 動畫 毛玻璃 外観 화면",
            SettingsCategory::SystemStorage => "system storage disk ram cpu about 系統 儲存 磁碟 存储 システム 저장",
            SettingsCategory::AccountsIdentity => "account user login password liberate id 帳戶 帳號 登入 密码 アカウント 계정",
            SettingsCategory::PrivacyPermissions => "privacy permission capability app 隱私 權限 隐私 プライバシー 개인정보",
            SettingsCategory::DeveloperMode => "developer debug vfsd netd gpud kmsd 開發人員 开发者 開発者 개발자",
        }
    }

    pub fn compute_search_results(&self) -> Vec<SearchResultItem> {
        let loc = self.locale();
        let q_owned = self.effective_search_query();
        let q = q_owned.trim();
        let mut out: Vec<SearchResultItem> = Vec::with_capacity(8);

        let (sub_app, sub_set, sub_desk, sub_file) = match loc {
            LocaleId::ZhHk => ("應用程式", "系統設定", "桌面項目", "檔案"),
            LocaleId::ZhCn => ("应用程序", "系统设置", "桌面项目", "文件"),
            LocaleId::JaJp => ("アプリ", "システム設定", "デスクトップ", "ファイル"),
            LocaleId::KoKr => ("앱", "시스템 설정", "바탕 화면", "파일"),
            LocaleId::EnUs => ("App", "Settings", "Desktop", "File"),
        };

        // 1. 內建系統應用程式
        let mut seen_sys = [false; 6];
        for (ridx, ent) in self.app_registry.entries().iter().enumerate() {
            if out.len() >= 8 {
                break;
            }
            if let Some(app) = ent.system_app {
                let ai = app.index();
                if ai < seen_sys.len() && !seen_sys[ai] {
                    seen_sys[ai] = true;
                    let title = tr(loc, app.title_key());
                    if q.is_empty()
                        || Self::str_contains_ci(title, q)
                        || Self::str_contains_ci(Self::app_search_aliases(app), q)
                    {
                        out.push(SearchResultItem {
                            kind: SearchResultKind::SystemApp(app),
                            title: alloc::string::String::from(title),
                            subtitle: sub_app,
                            icon: app.icon_kind(),
                        });
                    }
                }
            } else {
                let title = ent.display_name(loc);
                if q.is_empty() || Self::str_contains_ci(title, q) {
                    out.push(SearchResultItem {
                        kind: SearchResultKind::RegistryExternalApp(ridx),
                        title: alloc::string::String::from(title),
                        subtitle: sub_app,
                        icon: ent.icon,
                    });
                }
            }
        }

        // 2. 手動外部應用程式
        for (eslot, ext) in self.external_apps.iter().enumerate() {
            if out.len() >= 8 {
                break;
            }
            let from_m = self.external_from_manifest.get(eslot).copied().unwrap_or(false);
            if ext.active && !from_m {
                let nm = ext.name_str();
                if q.is_empty() || Self::str_contains_ci(nm, q) {
                    out.push(SearchResultItem {
                        kind: SearchResultKind::ManualExternalApp(eslot),
                        title: alloc::string::String::from(nm),
                        subtitle: sub_app,
                        icon: UiIconKind::DocumentText,
                    });
                }
            }
        }

        // 3. 系統設定分頁（涵蓋核心分頁與全部 26 個新設定分頁）
        if self.settings_hub.search_include_settings {
            for &cat in &SettingsCategory::ALL[..self.visible_settings_category_count()] {
                if out.len() >= 8 {
                    break;
                }
                let lbl = Self::settings_nav_label(loc, cat);
                if (!q.is_empty() && (Self::str_contains_ci(lbl, q) || Self::str_contains_ci(Self::settings_search_aliases(cat), q)))
                    || (q.is_empty() && out.len() < 6)
                {
                    out.push(SearchResultItem {
                        kind: SearchResultKind::SettingsPage(cat),
                        title: alloc::string::String::from(lbl),
                        subtitle: sub_set,
                        icon: SystemAppId::Settings.icon_kind(),
                    });
                }
            }
            if !q.is_empty() {
                for &tab in &settings_hub::SettingsTab::REQUESTED_26 {
                    if out.len() >= 8 {
                        break;
                    }
                    if tab.to_legacy().is_some() {
                        continue;
                    }
                    let tlbl = tab.label(loc);
                    if Self::str_contains_ci(tlbl, q) || Self::str_contains_ci(tab.search_aliases(), q) {
                        out.push(SearchResultItem {
                            kind: SearchResultKind::SettingsHubTab(tab),
                            title: alloc::string::String::from(tlbl),
                            subtitle: sub_set,
                            icon: SystemAppId::Settings.icon_kind(),
                        });
                    }
                }
            }
        }

        // 4. 當前用戶桌面（/Users/{user}/Desktop）真實項目
        if !q.is_empty() || out.len() < 8 {
            for (vidx, ent) in self.desktop_vfs_entries.iter().enumerate() {
                if out.len() >= 8 {
                    break;
                }
                let nm = ent.name_str();
                if q.is_empty() || Self::str_contains_ci(nm, q) {
                    out.push(SearchResultItem {
                        kind: SearchResultKind::DesktopVfsEntry(vidx),
                        title: alloc::string::String::from(nm),
                        subtitle: sub_desk,
                        icon: if ent.kind == VfsEntryKind::Dir {
                            SystemAppId::Files.icon_kind()
                        } else {
                            UiIconKind::DocumentText
                        },
                    });
                }
            }
        }

        // 5. 檔案總管目前目錄項目（僅在輸入關鍵字時納入）
        if !q.is_empty() && out.len() < 8 {
            if let Some(finst) = self.files_slots.get(self.active_files_slot) {
                let cwd = finst.cwd_str();
                for ent in &finst.entries {
                    if out.len() >= 8 {
                        break;
                    }
                    let nm = ent.name_str();
                    if Self::str_contains_ci(nm, q) {
                        let full = Self::join_vfs_path(cwd, nm);
                        let dup = out.iter().any(|it| match &it.kind {
                            SearchResultKind::DesktopVfsEntry(vi) => {
                                self.desktop_vfs_entries
                                    .get(*vi)
                                    .map(|de| Self::join_vfs_path(&self.desktop_dir_path, de.name_str()) == full)
                                    .unwrap_or(false)
                            }
                            SearchResultKind::FilesVfsEntry(p, _) => p == &full,
                            _ => false,
                        });
                        if !dup {
                            out.push(SearchResultItem {
                                kind: SearchResultKind::FilesVfsEntry(full, ent.kind == VfsEntryKind::Dir),
                                title: alloc::string::String::from(nm),
                                subtitle: sub_file,
                                icon: if ent.kind == VfsEntryKind::Dir {
                                    SystemAppId::Files.icon_kind()
                                } else {
                                    UiIconKind::DocumentText
                                },
                            });
                        }
                    }
                }
            }
        }

        if !self.settings_hub.search_include_apps {
            out.retain(|it| !matches!(
                it.kind,
                SearchResultKind::SystemApp(_)
                    | SearchResultKind::RegistryExternalApp(_)
                    | SearchResultKind::ManualExternalApp(_)
            ));
        }
        if !self.settings_hub.search_include_desktop {
            out.retain(|it| !matches!(it.kind, SearchResultKind::DesktopVfsEntry(_)));
        }
        if !self.settings_hub.search_include_files {
            out.retain(|it| !matches!(it.kind, SearchResultKind::FilesVfsEntry(..)));
        }
        out
    }

    #[inline]
    fn refresh_search_results_cache(&mut self) {
        self.search_display_cache = self.effective_search_query();
        self.search_results_cache = self.compute_search_results();
    }

    pub fn open_search(&mut self, focus: SearchFocus, dirty: &mut DirtyRegionSet) {
        if focus == SearchFocus::None {
            self.close_search(dirty);
            return;
        }
        self.close_system_menu(dirty);
        self.close_top_menu(dirty);
        self.close_ime_menu(dirty);
        self.close_global_ctx_menu(dirty);
        self.close_d1_menubar_panels(dirty);
        self.set_workspace_switcher_open(false, dirty);
        if self.search_focus != focus {
            self.search_focus = focus;
            self.search_selected_idx = 0;
            if self.vfx.animations {
                self.search_popup_spring.snap_to(0);
                self.search_popup_spring.set_target(1000);
            } else {
                self.search_popup_spring.snap_to(1000);
            }
        }
        self.refresh_search_results_cache();
        dirty.mark_full();
    }

    pub fn close_search(&mut self, dirty: &mut DirtyRegionSet) {
        if self.search_focus != SearchFocus::None || !self.search_query.is_empty() {
            let prev = self.search_popup_rect();
            self.search_focus = SearchFocus::None;
            self.search_query.clear();
            self.search_display_cache.clear();
            self.search_results_cache.clear();
            self.search_selected_idx = 0;
            self.search_popup_spring.snap_to(0);
            self.ime_engine.clear();
            if !prev.is_empty() {
                dirty.mark_dirty(Rect::new(prev.x.saturating_sub(16), prev.y.saturating_sub(8), prev.w + 32, prev.h + 28));
            }
            dirty.mark_full();
        }
    }

    pub fn search_popup_rect(&self) -> Rect {
        if self.search_focus == SearchFocus::None {
            return Rect::EMPTY;
        }
        let rows = self.search_results_cache.len().max(1) as u32;
        let show_inline_input = self.search_focus == SearchFocus::MenuBar;
        let header_h: u32 = if show_inline_input { 44 } else { 14 };
        let h = header_h + rows * 32 + 10;
        let w = 312u32.min(self.surface.width.saturating_sub(20)).max(220);

        match self.search_focus {
            SearchFocus::Taskbar => {
                let anchor = self.taskbar_search_rect();
                let bot_y = self.bottom_taskbar_rect().y;
                let x = if anchor.is_empty() {
                    12
                } else {
                    anchor.x.min(self.surface.width.saturating_sub(w + 8))
                };
                let min_y = if self.is_top_menubar_visible() {
                    self.menubar_height() + 6
                } else {
                    6
                };
                let y = bot_y.saturating_sub(h + 8).max(min_y);
                Rect::new(x, y, w, h.min(bot_y.saturating_sub(y + 4)))
            }
            SearchFocus::MenuBar => {
                let anchor = self.menubar_search_rect();
                let x = if anchor.is_empty() {
                    self.surface.width.saturating_sub(w + 12)
                } else {
                    anchor.right().saturating_sub(w).max(8).min(self.surface.width.saturating_sub(w + 8))
                };
                let y = self.menubar_height() + 6;
                let max_h = self.bottom_taskbar_rect().y.saturating_sub(y + 8);
                Rect::new(x, y, w, h.min(max_h))
            }
            SearchFocus::StartMenu => {
                let sr = self.start_menu_search_rect();
                if sr.is_empty() {
                    return Rect::EMPTY;
                }
                let pw = w.max(sr.w).min(self.surface.width.saturating_sub(20));
                let x = sr.right().saturating_sub(pw).max(8);
                let y = sr.bottom() + 6;
                let max_h = self.bottom_taskbar_rect().y.saturating_sub(y + 8);
                Rect::new(x, y, pw, h.min(max_h))
            }
            SearchFocus::None => Rect::EMPTY,
        }
    }

    pub fn search_popup_item_rect(&self, idx: usize) -> Rect {
        let m = self.search_popup_rect();
        if m.is_empty() {
            return Rect::EMPTY;
        }
        let y0 = m.y + if self.search_focus == SearchFocus::MenuBar { 44 } else { 10 };
        let ry = y0 + (idx as u32) * 32;
        if ry + 28 > m.bottom().saturating_sub(4) {
            return Rect::EMPTY;
        }
        Rect::new(m.x + 8, ry, m.w.saturating_sub(16), 28)
    }

    fn execute_search_result(&mut self, item: SearchResultItem, dirty: &mut DirtyRegionSet) {
        self.close_search(dirty);
        if self.all_apps_open {
            self.set_all_apps_open(false, dirty);
        }
        match item.kind {
            SearchResultKind::SystemApp(app) => {
                if app == SystemAppId::Sandbox {
                    let _ = self.launch_new_window(app, dirty);
                } else {
                    let _ = self.launch_or_focus_app(app, dirty);
                }
            }
            SearchResultKind::RegistryExternalApp(ridx) => {
                if let Some(ent) = self.app_registry.entries().get(ridx).cloned() {
                    let title = alloc::string::String::from(ent.display_name(self.locale()));
                    let _ = self.launch_external_sandbox_with_arg(
                        &title,
                        ent.origin,
                        ent.exec_path_str(),
                        ent.format_hint,
                        ent.distro,
                        ent.target_arch,
                        "",
                        dirty,
                    );
                }
            }
            SearchResultKind::ManualExternalApp(eslot) => {
                if let Some(ext) = self.external_apps.get(eslot).cloned() {
                    if ext.active {
                        let _ = self.launch_external_sandbox_with_arg(
                            ext.name_str(),
                            ext.origin,
                            "/apps/bin/sandbox-canvas.elf",
                            Some(abi::ipc_proto::BinaryFormatKind::Elf64),
                            abi::ipc_proto::LinuxDistroFlavor::Ubuntu,
                            abi::ipc_proto::TargetCpuArch::X86_64,
                            "",
                            dirty,
                        );
                    }
                }
            }
            SearchResultKind::SettingsPage(cat) => {
                let _ = self.launch_or_focus_app(SystemAppId::Settings, dirty);
                self.set_settings_category(cat, dirty);
            }
            SearchResultKind::SettingsHubTab(tab) => {
                let _ = self.launch_or_focus_app(SystemAppId::Settings, dirty);
                self.set_settings_tab(tab, dirty);
            }
            SearchResultKind::DesktopVfsEntry(vidx) => {
                self.open_desktop_vfs_entry(vidx, dirty);
            }
            SearchResultKind::FilesVfsEntry(full_path, is_dir) => {
                if is_dir {
                    let _ = self.launch_or_focus_app(SystemAppId::Files, dirty);
                    self.submit_vfs_request(
                        VfsShellRequest::new(VfsShellOp::ListDir, &full_path, &[]),
                        dirty,
                    );
                } else {
                    self.submit_vfs_request(
                        VfsShellRequest::new(VfsShellOp::OpenFileViewer, &full_path, &[]),
                        dirty,
                    );
                }
            }
        }
    }

    fn search_evdev_to_ascii(keycode: u16, shift: bool) -> Option<char> {
        let ch = match keycode {
            2 => if shift { '!' } else { '1' },
            3 => if shift { '@' } else { '2' },
            4 => if shift { '#' } else { '3' },
            5 => if shift { '$' } else { '4' },
            6 => if shift { '%' } else { '5' },
            7 => if shift { '^' } else { '6' },
            8 => if shift { '&' } else { '7' },
            9 => if shift { '*' } else { '8' },
            10 => if shift { '(' } else { '9' },
            11 => if shift { ')' } else { '0' },
            12 => if shift { '_' } else { '-' },
            13 => if shift { '+' } else { '=' },
            16 => if shift { 'Q' } else { 'q' },
            17 => if shift { 'W' } else { 'w' },
            18 => if shift { 'E' } else { 'e' },
            19 => if shift { 'R' } else { 'r' },
            20 => if shift { 'T' } else { 't' },
            21 => if shift { 'Y' } else { 'y' },
            22 => if shift { 'U' } else { 'u' },
            23 => if shift { 'I' } else { 'i' },
            24 => if shift { 'O' } else { 'o' },
            25 => if shift { 'P' } else { 'p' },
            30 => if shift { 'A' } else { 'a' },
            31 => if shift { 'S' } else { 's' },
            32 => if shift { 'D' } else { 'd' },
            33 => if shift { 'F' } else { 'f' },
            34 => if shift { 'G' } else { 'g' },
            35 => if shift { 'H' } else { 'h' },
            36 => if shift { 'J' } else { 'j' },
            37 => if shift { 'K' } else { 'k' },
            38 => if shift { 'L' } else { 'l' },
            44 => if shift { 'Z' } else { 'z' },
            45 => if shift { 'X' } else { 'x' },
            46 => if shift { 'C' } else { 'c' },
            47 => if shift { 'V' } else { 'v' },
            48 => if shift { 'B' } else { 'b' },
            49 => if shift { 'N' } else { 'n' },
            50 => if shift { 'M' } else { 'm' },
            51 => if shift { '<' } else { ',' },
            52 => if shift { '>' } else { '.' },
            53 => if shift { '?' } else { '/' },
            57 => ' ',
            _ => return None,
        };
        Some(ch)
    }

    fn handle_search_key_input(
        &mut self,
        keycode: u16,
        modifiers: u8,
        pressed: bool,
        dirty: &mut DirtyRegionSet,
    ) {
        if pressed {
            match keycode {
                103 => {
                    self.search_selected_idx = self.search_selected_idx.saturating_sub(1);
                    dirty.mark_dirty(self.search_popup_rect());
                    return;
                }
                108 => {
                    let cnt = self.search_results_cache.len();
                    if cnt > 0 {
                        self.search_selected_idx = (self.search_selected_idx + 1).min(cnt - 1);
                        dirty.mark_dirty(self.search_popup_rect());
                    }
                    return;
                }
                28 => {
                    if !self.search_results_cache.is_empty() {
                        let pick = self.search_selected_idx.min(self.search_results_cache.len() - 1);
                        let chosen = self.search_results_cache[pick].clone();
                        self.execute_search_result(chosen, dirty);
                    }
                    return;
                }
                _ => {}
            }
        }
        if self.ime_engine.mode() != self.input_method {
            self.ime_engine.set_mode(self.input_method);
        }
        let ime_res = self.ime_engine.process_key(keycode, modifiers, pressed);
        if ime_res.consumed {
            let committed = ime_res.commit_str();
            if !committed.is_empty() && self.search_query.len() + committed.len() <= 64 {
                self.search_query.push_str(committed);
            }
            self.search_selected_idx = 0;
            self.refresh_search_results_cache();
            dirty.mark_full();
            return;
        }
        if !pressed {
            return;
        }
        match keycode {
            14 => {
                self.search_query.pop();
                self.search_selected_idx = 0;
                self.refresh_search_results_cache();
                dirty.mark_full();
            }
            _ => {
                let shift = (modifiers & 0x01) != 0;
                if (modifiers & 0x06) == 0 {
                    if let Some(ch) = Self::search_evdev_to_ascii(keycode, shift) {
                        if self.search_query.len() < 64 {
                            self.search_query.push(ch);
                            self.search_selected_idx = 0;
                            self.refresh_search_results_cache();
                            dirty.mark_full();
                        }
                    }
                }
            }
        }
    }

    fn handle_search_click(&mut self, x: i32, y: i32, dirty: &mut DirtyRegionSet) -> bool {
        let tb_sr = self.taskbar_search_rect();
        if !tb_sr.is_empty() && tb_sr.contains_point(x, y) {
            if self.search_focus == SearchFocus::Taskbar {
                self.close_search(dirty);
            } else {
                if self.all_apps_open {
                    self.set_all_apps_open(false, dirty);
                }
                self.open_search(SearchFocus::Taskbar, dirty);
            }
            return true;
        }
        if self.is_top_menubar_visible() {
            let mb_sr = self.menubar_search_rect();
            if !mb_sr.is_empty() && mb_sr.contains_point(x, y) {
                if self.search_focus == SearchFocus::MenuBar {
                    self.close_search(dirty);
                } else {
                    self.open_search(SearchFocus::MenuBar, dirty);
                }
                return true;
            }
        }
        if self.all_apps_open {
            let sm_sr = self.start_menu_search_rect();
            if !sm_sr.is_empty() && sm_sr.contains_point(x, y) {
                self.open_search(SearchFocus::StartMenu, dirty);
                return true;
            }
        }

        if self.search_focus != SearchFocus::None {
            let pop = self.search_popup_rect();
            if !pop.is_empty() && pop.contains_point(x, y) {
                let results = self.search_results_cache.clone();
                for (idx, item) in results.into_iter().enumerate() {
                    let ir = self.search_popup_item_rect(idx);
                    if !ir.is_empty() && ir.contains_point(x, y) {
                        self.execute_search_result(item, dirty);
                        return true;
                    }
                }
                return true;
            }
            self.close_search(dirty);
        }
        false
    }

    fn build_search_results_popup<'a>(&'a self, scene: &mut SceneBuilder<'a>) {
        if self.search_focus == SearchFocus::None {
            return;
        }
        let full_m = self.search_popup_rect();
        if full_m.is_empty() {
            return;
        }
        let p = self.search_popup_spring.position_px().clamp(0, 1000);
        let alpha_scale = ((p * 255) / 1000).clamp(40, 255) as u8;
        let sa = |a: u8| -> u8 { (((a as u32) * (alpha_scale as u32) + 127) / 255) as u8 };
        let anim_h = (((full_m.h as i32) * p.clamp(240, 1000)) / 1000).max(40) as u32;
        let anim_y = if self.search_focus == SearchFocus::Taskbar {
            full_m.bottom().saturating_sub(anim_h)
        } else {
            full_m.y.saturating_sub((((1000 - p).max(0) * 6) / 1000) as u32)
        };
        let m = Rect::new(full_m.x, anim_y, full_m.w, anim_h);

        if self.vfx.ambient_shadows {
            scene.drop_shadow(m, 14, 16, 7, RgbaColor::rgba(0x06, 0x05, 0x10, sa(178)));
        }
        scene.rounded_rect(
            m,
            14,
            RgbaColor::rgba(0x1B, 0x19, 0x32, self.surface_alpha(sa(244), 255)),
        );
        scene.rounded_border(
            m,
            14,
            1,
            RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, sa(198)),
        );

        let loc = self.locale();
        let lh = line_height_for_scale(1);
        let y_shift = full_m.y.saturating_sub(anim_y);

        if self.search_focus == SearchFocus::MenuBar && m.h >= 40 {
            let ibox = Rect::new(m.x + 10, m.y + 8, m.w.saturating_sub(20), 28);
            scene.rounded_rect(
                ibox,
                9,
                RgbaColor::rgba(0x13, 0x11, 0x26, self.surface_alpha(sa(225), 255)),
            );
            scene.rounded_border(
                ibox,
                9,
                1,
                RgbaColor::from_rgb(LiberatePalette::SECONDARY, sa(195)),
            );
            scene.icon(
                ibox.x + 8,
                ibox.y + 7,
                14,
                UiIconKind::SearchGlass,
                RgbaColor::from_rgb(LiberatePalette::SECONDARY, alpha_scale),
            );
            let show_q = !self.search_display_cache.is_empty();
            let lbl = if show_q {
                Self::truncate_desktop_label(&self.search_display_cache, ibox.w.saturating_sub(36))
            } else {
                tr(loc, TextKey::SearchPlaceholder)
            };
            scene.text_rgba(
                ibox.x + 28,
                ibox.y + ibox.h.saturating_sub(lh) / 2,
                1,
                lbl,
                RgbaColor::from_rgb(
                    if show_q { LiberatePalette::PURE_WHITE } else { LiberatePalette::SURFACE_MIST },
                    alpha_scale,
                ),
            );
        }

        let results = &self.search_results_cache;
        if results.is_empty() {
            let empty_lbl = match loc {
                LocaleId::ZhHk => "找不到符合項目",
                LocaleId::ZhCn => "找不到匹配项目",
                LocaleId::JaJp => "一致する項目がありません",
                LocaleId::KoKr => "일치하는 항목이 없습니다",
                LocaleId::EnUs => "No matching results",
            };
            let ew = measure_text_width(empty_lbl, 1);
            let ey = m.y + if self.search_focus == SearchFocus::MenuBar { 48 } else { 14 };
            if ey + lh <= m.bottom() {
                scene.text_rgba(
                    m.x + m.w.saturating_sub(ew) / 2,
                    ey,
                    1,
                    empty_lbl,
                    RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, sa(185)),
                );
            }
            return;
        }

        let sel = self.search_selected_idx.min(results.len() - 1);
        for (idx, item) in results.iter().enumerate() {
            let base_ir = self.search_popup_item_rect(idx);
            if base_ir.is_empty() {
                break;
            }
            let ir = Rect::new(base_ir.x, base_ir.y.saturating_sub(y_shift), base_ir.w, base_ir.h);
            if ir.y < m.y + 4 || ir.bottom() > m.bottom().saturating_sub(4) {
                continue;
            }
            let hov = ir.contains_point(self.cursor_x, self.cursor_y);
            let active = idx == sel || hov;
            if active {
                scene.rounded_rect(
                    ir,
                    8,
                    RgbaColor::from_rgb(
                        LiberatePalette::ACCENT_VIOLET,
                        self.surface_alpha(sa(if hov { 225 } else { 185 }), 255),
                    ),
                );
            }
            scene.icon(
                ir.x + 8,
                ir.y + 6,
                16,
                item.icon,
                RgbaColor::from_rgb(
                    if active { LiberatePalette::SECONDARY } else { LiberatePalette::PURE_WHITE },
                    alpha_scale,
                ),
            );
            let sub_w = measure_text_width(item.subtitle, 1);
            let title_max = ir.w.saturating_sub(sub_w + 46).max(60);
            let t_lbl = Self::truncate_desktop_label(&item.title, title_max);
            let ty = ir.y + ir.h.saturating_sub(lh) / 2;
            scene.text_rgba(
                ir.x + 30,
                ty,
                1,
                t_lbl,
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, alpha_scale),
            );
            scene.text_rgba(
                ir.right().saturating_sub(sub_w + 8),
                ty,
                1,
                item.subtitle,
                RgbaColor::from_rgb(
                    if active { LiberatePalette::SOFT_CREAM } else { LiberatePalette::SURFACE_MIST },
                    sa(195),
                ),
            );
        }
    }

    // =========================================================================
    // 階段 X2-D 批 D1 (#10)：應用程式名稱選單、右上角控制中心與通知中心
    // =========================================================================

    #[inline]
    pub fn menubar_app_title_rect(&self) -> Rect {
        let bar = self.top_menubar_rect();
        if bar.is_empty() || bar.h < 22 || bar.w < 320 {
            return Rect::EMPTY;
        }
        let tw = measure_text_width(self.active_menubar_title(), 1);
        Rect::new(bar.x + 32, bar.y + 3, tw + 12, bar.h.saturating_sub(6))
    }

    #[inline]
    pub fn menubar_control_center_rect(&self) -> Rect {
        if !self.settings_hub.menubar_show_control_center {
            return Rect::EMPTY;
        }
        let bar = self.top_menubar_rect();
        let anchor_x = self.menubar_right_tray_anchor_x();
        if bar.is_empty() || anchor_x < 78 {
            return Rect::EMPTY;
        }
        Rect::new(anchor_x.saturating_sub(72), bar.y + 3, 66, bar.h.saturating_sub(6))
    }

    #[inline]
    pub fn menubar_clock_rect(&self) -> Rect {
        let bar = self.top_menubar_rect();
        if bar.is_empty() || bar.h < 22 {
            return Rect::EMPTY;
        }
        let clock_w = measure_text_width(self.clock_display_str(), 1);
        let clock_x = bar.right().saturating_sub(clock_w + 16);
        Rect::new(clock_x.saturating_sub(8), bar.y + 3, clock_w + 16, bar.h.saturating_sub(6))
    }

    #[inline]
    pub fn is_app_title_menu_open(&self) -> bool {
        self.app_title_menu_open
    }

    #[inline]
    pub fn is_control_center_open(&self) -> bool {
        self.control_center_open
    }

    #[inline]
    pub fn is_notif_center_open(&self) -> bool {
        self.notif_center_open
    }

    #[inline]
    pub fn is_dnd_enabled(&self) -> bool {
        self.dnd_enabled
    }

    #[inline]
    pub fn notification_count(&self) -> usize {
        self.notifications.len()
    }

    #[inline]
    pub fn unread_notification_count(&self) -> u16 {
        self.unread_notifications
    }

    fn record_system_notification(&mut self, msg: &str, level: NotificationLevel) {
        if msg.is_empty() {
            return;
        }
        let time_s = if self.clock_display_str().is_empty() {
            alloc::string::String::from("Now")
        } else {
            alloc::string::String::from(self.clock_display_str())
        };
        let item = SystemNotification {
            id: self.next_notif_id,
            level,
            time_label: time_s,
            message: alloc::string::String::from(msg),
        };
        self.next_notif_id = self.next_notif_id.wrapping_add(1).max(1);
        self.notifications.insert(0, item);
        if self.notifications.len() > 24 {
            self.notifications.truncate(24);
        }
        if !self.notif_center_open {
            self.unread_notifications = self.unread_notifications.saturating_add(1);
        }
    }

    pub fn push_system_notification(
        &mut self,
        msg: &str,
        level: NotificationLevel,
        dirty: &mut DirtyRegionSet,
    ) {
        self.record_system_notification(msg, level);
        if self.is_top_menubar_visible() {
            dirty.mark_dirty(self.menubar_clock_rect());
        }
        if self.notif_center_open {
            dirty.mark_dirty(self.notif_center_rect());
        }
    }

    pub fn close_d1_menubar_panels(&mut self, dirty: &mut DirtyRegionSet) {
        let mut any = false;
        if self.app_title_menu_open {
            let r = self.app_title_menu_dropdown_rect();
            self.app_title_menu_open = false;
            self.app_title_menu_spring.snap_to(0);
            if !r.is_empty() {
                dirty.mark_dirty(Rect::new(r.x.saturating_sub(14), r.y.saturating_sub(6), r.w + 28, r.h + 24));
            }
            any = true;
        }
        if self.control_center_open {
            let r = self.control_center_rect();
            self.control_center_open = false;
            self.control_center_spring.snap_to(0);
            if !r.is_empty() {
                dirty.mark_dirty(Rect::new(r.x.saturating_sub(16), r.y.saturating_sub(8), r.w + 32, r.h + 28));
            }
            any = true;
        }
        if self.notif_center_open {
            let r = self.notif_center_rect();
            self.notif_center_open = false;
            self.notif_center_spring.snap_to(0);
            if !r.is_empty() {
                dirty.mark_dirty(Rect::new(r.x.saturating_sub(16), r.y.saturating_sub(8), r.w + 32, r.h + 28));
            }
            any = true;
        }
        if any && self.is_top_menubar_visible() {
            dirty.mark_dirty(self.top_menubar_rect());
        }
    }

    pub fn set_app_title_menu_open(&mut self, open: bool, animate: bool, dirty: &mut DirtyRegionSet) {
        if open {
            self.close_search(dirty);
            self.close_system_menu(dirty);
            self.close_top_menu(dirty);
            self.close_ime_menu(dirty);
            self.close_global_ctx_menu(dirty);
            self.close_d1_menubar_panels(dirty);
            self.app_title_menu_open = true;
            if animate && self.vfx.animations {
                self.app_title_menu_spring.snap_to(0);
                self.app_title_menu_spring.set_target(1000);
            } else {
                self.app_title_menu_spring.snap_to(1000);
            }
            let r = self.app_title_menu_dropdown_rect();
            if !r.is_empty() {
                dirty.mark_dirty(Rect::new(r.x.saturating_sub(14), r.y.saturating_sub(6), r.w + 28, r.h + 24));
            }
            dirty.mark_dirty(self.top_menubar_rect());
        } else if self.app_title_menu_open {
            self.close_d1_menubar_panels(dirty);
        }
    }

    pub fn set_control_center_open(&mut self, open: bool, animate: bool, dirty: &mut DirtyRegionSet) {
        if open {
            self.close_search(dirty);
            self.close_system_menu(dirty);
            self.close_top_menu(dirty);
            self.close_ime_menu(dirty);
            self.close_global_ctx_menu(dirty);
            self.close_d1_menubar_panels(dirty);
            self.control_center_open = true;
            if animate && self.vfx.animations {
                self.control_center_spring.snap_to(0);
                self.control_center_spring.set_target(1000);
            } else {
                self.control_center_spring.snap_to(1000);
            }
            let r = self.control_center_rect();
            if !r.is_empty() {
                dirty.mark_dirty(Rect::new(r.x.saturating_sub(16), r.y.saturating_sub(8), r.w + 32, r.h + 28));
            }
            dirty.mark_dirty(self.top_menubar_rect());
        } else if self.control_center_open {
            self.close_d1_menubar_panels(dirty);
        }
    }

    pub fn set_notif_center_open(&mut self, open: bool, animate: bool, dirty: &mut DirtyRegionSet) {
        if open {
            self.close_search(dirty);
            self.close_system_menu(dirty);
            self.close_top_menu(dirty);
            self.close_ime_menu(dirty);
            self.close_global_ctx_menu(dirty);
            self.close_d1_menubar_panels(dirty);
            self.notif_center_open = true;
            self.unread_notifications = 0;
            self.notif_scroll_idx = 0;
            if animate && self.vfx.animations {
                self.notif_center_spring.snap_to(0);
                self.notif_center_spring.set_target(1000);
            } else {
                self.notif_center_spring.snap_to(1000);
            }
            let r = self.notif_center_rect();
            if !r.is_empty() {
                dirty.mark_dirty(Rect::new(r.x.saturating_sub(16), r.y.saturating_sub(8), r.w + 32, r.h + 28));
            }
            dirty.mark_dirty(self.top_menubar_rect());
        } else if self.notif_center_open {
            self.close_d1_menubar_panels(dirty);
        }
    }

    fn app_title_menu_labels(&self) -> ([&'static str; 4], usize) {
        let loc = self.locale();
        let has_focus = self.focused_window().is_some();
        if has_focus {
            match loc {
                LocaleId::ZhHk => (["關於目前程式", "系統設定...", "隱藏其他視窗", "結束目前程式"], 4),
                LocaleId::ZhCn => (["关于当前应用", "系统设置...", "隐藏其他窗口", "退出当前应用"], 4),
                LocaleId::JaJp => (["このアプリについて", "システム設定...", "他を隠す", "アプリを終了"], 4),
                LocaleId::KoKr => (["현재 앱 정보", "시스템 설정...", "기타 창 가리기", "현재 앱 종료"], 4),
                LocaleId::EnUs => (["About Current App", "Settings...", "Hide Others", "Quit App"], 4),
            }
        } else {
            match loc {
                LocaleId::ZhHk => (["關於 Liberate", "系統設定...", "隱藏全部視窗", ""], 3),
                LocaleId::ZhCn => (["关于 Liberate", "系统设置...", "隐藏全部窗口", ""], 3),
                LocaleId::JaJp => (["Liberate について", "システム設定...", "すべて隠す", ""], 3),
                LocaleId::KoKr => (["Liberate 정보", "시스템 설정...", "모든 창 가리기", ""], 3),
                LocaleId::EnUs => (["About Liberate", "Settings...", "Hide All Windows", ""], 3),
            }
        }
    }

    pub fn app_title_menu_dropdown_rect(&self) -> Rect {
        if !self.is_top_menubar_visible() {
            return Rect::EMPTY;
        }
        let anchor = self.menubar_app_title_rect();
        if anchor.is_empty() {
            return Rect::EMPTY;
        }
        let (items, count) = self.app_title_menu_labels();
        let mut max_w = 162u32;
        for lbl in &items[..count] {
            max_w = max_w.max(measure_text_width(lbl, 1) + 36);
        }
        let w = max_w.min(self.surface.width.saturating_sub(16));
        let h = 14 + (count as u32) * 28;
        Rect::new(anchor.x, self.menubar_height() + 4, w, h)
    }

    pub fn app_title_menu_item_rect(&self, idx: usize) -> Rect {
        let (_, count) = self.app_title_menu_labels();
        if idx >= count {
            return Rect::EMPTY;
        }
        let m = self.app_title_menu_dropdown_rect();
        if m.is_empty() {
            return Rect::EMPTY;
        }
        Rect::new(m.x + 6, m.y + 7 + (idx as u32) * 28, m.w.saturating_sub(12), 26)
    }

    pub fn control_center_rect(&self) -> Rect {
        if !self.is_top_menubar_visible() {
            return Rect::EMPTY;
        }
        let w = 276u32.min(self.surface.width.saturating_sub(16)).max(220);
        let max_h = self.bottom_taskbar_rect().y.saturating_sub(self.menubar_height() + 14);
        let h = 252u32.min(max_h);
        if h < 180 {
            return Rect::EMPTY;
        }
        let x = self.surface.width.saturating_sub(w + 10).max(8);
        Rect::new(x, self.menubar_height() + 6, w, h)
    }

    pub fn control_center_quick_tile_rect(&self, idx: usize) -> Rect {
        if idx >= 4 {
            return Rect::EMPTY;
        }
        let m = self.control_center_rect();
        if m.is_empty() {
            return Rect::EMPTY;
        }
        let tile_w = m.w.saturating_sub(30) / 2;
        let col = (idx % 2) as u32;
        let row = (idx / 2) as u32;
        Rect::new(m.x + 12 + col * (tile_w + 6), m.y + 38 + row * 48, tile_w, 42)
    }

    pub fn control_center_dnd_rect(&self) -> Rect {
        let m = self.control_center_rect();
        if m.is_empty() {
            return Rect::EMPTY;
        }
        Rect::new(m.x + 12, m.y + 138, m.w.saturating_sub(24), 32)
    }

    pub fn control_center_footer_btn_rect(&self, idx: usize) -> Rect {
        if idx >= 2 {
            return Rect::EMPTY;
        }
        let m = self.control_center_rect();
        if m.is_empty() || m.h < 220 {
            return Rect::EMPTY;
        }
        let bw = m.w.saturating_sub(30) / 2;
        Rect::new(m.x + 12 + (idx as u32) * (bw + 6), m.bottom().saturating_sub(42), bw, 30)
    }

    pub fn notif_center_rect(&self) -> Rect {
        if !self.is_top_menubar_visible() {
            return Rect::EMPTY;
        }
        let w = 304u32.min(self.surface.width.saturating_sub(16)).max(230);
        let max_h = self.bottom_taskbar_rect().y.saturating_sub(self.menubar_height() + 14).min(380);
        if max_h < 140 {
            return Rect::EMPTY;
        }
        let x = self.surface.width.saturating_sub(w + 10).max(8);
        Rect::new(x, self.menubar_height() + 6, w, max_h)
    }

    pub fn notif_center_clear_all_rect(&self) -> Rect {
        let m = self.notif_center_rect();
        if m.is_empty() {
            return Rect::EMPTY;
        }
        Rect::new(m.right().saturating_sub(86), m.y + 10, 74, 24)
    }

    #[inline]
    fn notif_center_visible_slots(&self) -> usize {
        let m = self.notif_center_rect();
        if m.is_empty() {
            return 0;
        }
        (m.h.saturating_sub(56) / 62) as usize
    }

    pub fn notif_center_card_rect(&self, vis_row: usize) -> Rect {
        let m = self.notif_center_rect();
        if m.is_empty() {
            return Rect::EMPTY;
        }
        let y = m.y + 46 + (vis_row as u32) * 62;
        if y + 54 > m.bottom().saturating_sub(8) {
            return Rect::EMPTY;
        }
        Rect::new(m.x + 12, y, m.w.saturating_sub(24), 54)
    }

    pub fn notif_center_card_close_rect(&self, vis_row: usize) -> Rect {
        let cr = self.notif_center_card_rect(vis_row);
        if cr.is_empty() {
            return Rect::EMPTY;
        }
        Rect::new(cr.right().saturating_sub(22), cr.y + 6, 16, 16)
    }

    fn handle_d1_menubar_panels_click(&mut self, x: i32, y: i32, dirty: &mut DirtyRegionSet) -> bool {
        if self.is_top_menubar_visible() {
            if self.menubar_app_title_rect().contains_point(x, y) {
                self.set_app_title_menu_open(!self.app_title_menu_open, true, dirty);
                return true;
            }
            if self.menubar_control_center_rect().contains_point(x, y) {
                self.set_control_center_open(!self.control_center_open, true, dirty);
                return true;
            }
            if self.menubar_clock_rect().contains_point(x, y) {
                self.set_notif_center_open(!self.notif_center_open, true, dirty);
                return true;
            }
        }

        if self.app_title_menu_open {
            let m = self.app_title_menu_dropdown_rect();
            if m.contains_point(x, y) {
                let (_, count) = self.app_title_menu_labels();
                for idx in 0..count {
                    if self.app_title_menu_item_rect(idx).contains_point(x, y) {
                        self.close_d1_menubar_panels(dirty);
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
                                let keep_wid = self.focused_window().map(|w| w.window_id);
                                let wids: Vec<u32> = self
                                    .windows
                                    .iter()
                                    .filter(|w| w.open && !w.minimized && Some(w.window_id) != keep_wid)
                                    .map(|w| w.window_id)
                                    .collect();
                                for wid in wids {
                                    let _ = self.minimize_window(wid, dirty);
                                }
                            }
                            3 => {
                                if let Some(fw) = self.focused_window().copied() {
                                    let wids: Vec<u32> = self
                                        .windows
                                        .iter()
                                        .filter(|w| w.open && w.app == fw.app)
                                        .map(|w| w.window_id)
                                        .collect();
                                    for wid in wids {
                                        let _ = self.close_window(wid, dirty);
                                    }
                                }
                            }
                            _ => {}
                        }
                        return true;
                    }
                }
                return true;
            }
            self.close_d1_menubar_panels(dirty);
            return false;
        }

        if self.control_center_open {
            let m = self.control_center_rect();
            if m.contains_point(x, y) {
                for idx in 0..4usize {
                    if self.control_center_quick_tile_rect(idx).contains_point(x, y) {
                        match idx {
                            0 => {
                                self.settings_hub.wifi_enabled = !self.settings_hub.wifi_enabled;
                                self.pending_net_ui_actions
                                    .push(ShellNetworkAction::SetEnabled(self.settings_hub.wifi_enabled));
                            }
                            1 => {
                                if self.settings_hub.bt_adapter_present {
                                    self.settings_hub.bt_enabled = !self.settings_hub.bt_enabled;
                                    if !self.settings_hub.bt_enabled {
                                        self.settings_hub.bt_discoverable = false;
                                    }
                                    self.pending_bt_actions
                                        .push(ShellBluetoothAction::SetPower(self.settings_hub.bt_enabled));
                                }
                            }
                            2 => {
                                self.settings_hub.vpn_connected = !self.settings_hub.vpn_connected;
                                self.pending_net_ui_actions
                                    .push(ShellNetworkAction::VpnSetConnected(self.settings_hub.vpn_connected));
                            }
                            _ => {
                                if self.settings_hub.audio_output_count > 0 {
                                    self.settings_hub.sound_muted = !self.settings_hub.sound_muted;
                                }
                            }
                        }
                        dirty.mark_dirty(m);
                        dirty.mark_dirty(self.top_menubar_rect());
                        return true;
                    }
                }
                let cc_s = self.control_center_volume_slider_rect();
                if !cc_s.is_empty() && cc_s.contains_point(x, y) {
                    let pct = settings_hub::SettingsHubState::volume_pct_from_slider_x(cc_s, x);
                    self.settings_hub.set_sound_volume_pct(pct);
                    self.dragging_volume_slider = true;
                    dirty.mark_dirty(m);
                    dirty.mark_dirty(self.top_menubar_rect());
                    return true;
                }
                if self.control_center_dnd_rect().contains_point(x, y) {
                    self.dnd_enabled = !self.dnd_enabled;
                    dirty.mark_dirty(m);
                    dirty.mark_dirty(self.top_menubar_rect());
                    return true;
                }
                if self.control_center_footer_btn_rect(0).contains_point(x, y) {
                    self.close_d1_menubar_panels(dirty);
                    let _ = self.launch_or_focus_app(SystemAppId::Settings, dirty);
                    return true;
                }
                if self.control_center_footer_btn_rect(1).contains_point(x, y) {
                    self.close_d1_menubar_panels(dirty);
                    self.lock_screen_requested = true;
                    return true;
                }
                return true;
            }
            self.close_d1_menubar_panels(dirty);
            return false;
        }

        if self.notif_center_open {
            let m = self.notif_center_rect();
            if m.contains_point(x, y) {
                if !self.notifications.is_empty()
                    && self.notif_center_clear_all_rect().contains_point(x, y)
                {
                    self.notifications.clear();
                    self.unread_notifications = 0;
                    self.notif_scroll_idx = 0;
                    dirty.mark_dirty(m);
                    dirty.mark_dirty(self.top_menubar_rect());
                    return true;
                }
                let vis_cap = self.notif_center_visible_slots();
                for row in 0..vis_cap {
                    let abs_idx = self.notif_scroll_idx + row;
                    if abs_idx >= self.notifications.len() {
                        break;
                    }
                    if self.notif_center_card_close_rect(row).contains_point(x, y) {
                        self.notifications.remove(abs_idx);
                        let max_s = self.notifications.len().saturating_sub(vis_cap.max(1));
                        if self.notif_scroll_idx > max_s {
                            self.notif_scroll_idx = max_s;
                        }
                        dirty.mark_dirty(m);
                        return true;
                    }
                }
                return true;
            }
            self.close_d1_menubar_panels(dirty);
            return false;
        }

        false
    }

    fn build_app_title_menu_dropdown<'a>(&'a self, scene: &mut SceneBuilder<'a>) {
        if !self.app_title_menu_open || !self.is_top_menubar_visible() {
            return;
        }
        let full_m = self.app_title_menu_dropdown_rect();
        if full_m.is_empty() {
            return;
        }
        let p = self.app_title_menu_spring.position_px().clamp(0, 1000);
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
            RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, sa(185)),
        );

        let (items, count) = self.app_title_menu_labels();
        let lh = line_height_for_scale(1);
        for (idx, &lbl) in items[..count].iter().enumerate() {
            let base_ir = self.app_title_menu_item_rect(idx);
            let ir = Rect::new(
                base_ir.x,
                base_ir.y.saturating_sub(full_m.y.saturating_sub(anim_y)),
                base_ir.w,
                base_ir.h,
            );
            if ir.bottom() > m.bottom().saturating_sub(2) {
                continue;
            }
            let hov = ir.contains_point(self.cursor_x, self.cursor_y);
            if hov {
                scene.rounded_rect(ir, 6, RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, sa(215)));
            }
            let fg = if idx == 3 && !hov {
                LiberatePalette::SOFT_CREAM
            } else if hov {
                LiberatePalette::SECONDARY
            } else {
                LiberatePalette::PURE_WHITE
            };
            scene.text_rgba(
                ir.x + 12,
                ir.y + ir.h.saturating_sub(lh) / 2,
                1,
                lbl,
                RgbaColor::from_rgb(fg, alpha_scale),
            );
        }
    }

    fn build_control_center_panel<'a>(&'a self, scene: &mut SceneBuilder<'a>) {
        if !self.control_center_open || !self.is_top_menubar_visible() {
            return;
        }
        let full_m = self.control_center_rect();
        if full_m.is_empty() {
            return;
        }
        let p = self.control_center_spring.position_px().clamp(0, 1000);
        let alpha_scale = ((p * 255) / 1000).clamp(40, 255) as u8;
        let sa = |a: u8| -> u8 { (((a as u32) * (alpha_scale as u32) + 127) / 255) as u8 };
        let anim_h = (((full_m.h as i32) * p.clamp(240, 1000)) / 1000).max(40) as u32;
        let anim_y = full_m.y.saturating_sub((((1000 - p).max(0) * 6) / 1000) as u32);
        let m = Rect::new(full_m.x, anim_y, full_m.w, anim_h);

        if self.vfx.ambient_shadows {
            scene.drop_shadow(m, 14, 16, 7, RgbaColor::rgba(0x06, 0x05, 0x10, sa(175)));
        }
        scene.rounded_rect(
            m,
            14,
            RgbaColor::rgba(0x1B, 0x19, 0x32, self.surface_alpha(sa(242), 255)),
        );
        scene.rounded_border(
            m,
            14,
            1,
            RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, sa(195)),
        );

        let loc = self.locale();
        let (hdr, t_wifi, t_bt, t_vpn, t_mute, t_dnd, b_set, b_lock) = match loc {
            LocaleId::ZhHk => ("控制中心", "Wi-Fi", "藍牙", "VPN 隧道", "靜音", "專注勿擾模式", "系統設定...", "鎖定畫面"),
            LocaleId::ZhCn => ("控制中心", "Wi-Fi", "蓝牙", "VPN 隧道", "静音", "专注勿扰模式", "系统设置...", "锁定画面"),
            LocaleId::JaJp => ("コントロールセンター", "Wi-Fi", "Bluetooth", "VPN", "消音", "集中モード", "システム設定...", "画面をロック"),
            LocaleId::KoKr => ("제어 센터", "Wi-Fi", "블루투스", "VPN", "음소거", "방해 금지 모드", "시스템 설정...", "화면 잠금"),
            LocaleId::EnUs => ("Control Center", "Wi-Fi", "Bluetooth", "VPN Tunnel", "Mute Audio", "Focus / Do Not Disturb", "Settings...", "Lock Screen"),
        };

        let y_shift = full_m.y.saturating_sub(anim_y);
        let cc_s = self.control_center_volume_slider_rect();
        if !cc_s.is_empty() && cc_s.bottom() <= m.bottom().saturating_sub(6) {
            let sr = Rect::new(cc_s.x, cc_s.y.saturating_sub(y_shift), cc_s.w, cc_s.h);
            scene.rounded_rect(sr, 8, RgbaColor::from_rgb(LiberatePalette::PRIMARY, self.surface_alpha(sa(195), 255)));
            let track_x = sr.x + 10;
            let track_w = sr.w.saturating_sub(20).max(16);
            let track_y = sr.y + sr.h - 10;
            scene.rounded_rect(Rect::new(track_x, track_y, track_w, 5), 2, RgbaColor::rgba(0x10, 0x0E, 0x24, 220));
            let eff_pct = if self.settings_hub.sound_muted { 0u32 } else { self.settings_hub.sound_volume_pct.min(100) as u32 };
            let fill_w = (track_w * eff_pct) / 100;
            if fill_w > 0 {
                scene.rounded_rect(Rect::new(track_x, track_y, fill_w, 5), 2, RgbaColor::from_rgb(LiberatePalette::SECONDARY, alpha_scale));
            }
            let knob_x = track_x + fill_w.saturating_sub(6).min(track_w.saturating_sub(12));
            scene.rounded_rect(Rect::new(knob_x, track_y.saturating_sub(3), 12, 12), 6, RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, alpha_scale));
            let vol_lbl = match loc {
                LocaleId::ZhHk | LocaleId::ZhCn => "音量",
                LocaleId::JaJp => "音量",
                LocaleId::KoKr => "볼륨",
                LocaleId::EnUs => "VOL",
            };
            scene.text_rgba(track_x, sr.y + 3, 1, vol_lbl, RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, alpha_scale));
        }
        scene.text_rgba(
            m.x + 14,
            m.y + 12,
            1,
            hdr,
            RgbaColor::from_rgb(LiberatePalette::SECONDARY, alpha_scale),
        );

        let tiles: [(&str, bool, bool); 4] = [
            (t_wifi, self.settings_hub.wifi_enabled, true),
            (
                t_bt,
                self.settings_hub.bt_adapter_present && self.settings_hub.bt_enabled,
                self.settings_hub.bt_adapter_present,
            ),
            (t_vpn, self.settings_hub.vpn_connected, true),
            (t_mute, self.settings_hub.audio_output_count > 0 && self.settings_hub.sound_muted, self.settings_hub.audio_output_count > 0),
        ];
        for (idx, &(lbl, on, avail)) in tiles.iter().enumerate() {
            let br = self.control_center_quick_tile_rect(idx);
            let tr = Rect::new(br.x, br.y.saturating_sub(y_shift), br.w, br.h);
            if tr.bottom() > m.bottom().saturating_sub(6) {
                continue;
            }
            if !avail {
                scene.rounded_rect(tr, 10, RgbaColor::rgba(0x1A, 0x18, 0x26, sa(125)));
                scene.rounded_border(tr, 10, 1, RgbaColor::rgba(0x78, 0x76, 0x8C, sa(58)));
                scene.text_rgba(
                    tr.x + 10,
                    tr.y + 6,
                    1,
                    Self::truncate_desktop_label(lbl, tr.w.saturating_sub(18)),
                    RgbaColor::rgba(0x8E, 0x8C, 0xA2, sa(150)),
                );
                let no_hw_lbl = match loc {
                    LocaleId::ZhHk => "無硬件",
                    LocaleId::ZhCn => "无硬件",
                    LocaleId::JaJp => "未搭載",
                    LocaleId::KoKr => "장비 없음",
                    LocaleId::EnUs => "No HW",
                };
                scene.text_rgba(
                    tr.x + 10,
                    tr.y + 22,
                    1,
                    no_hw_lbl,
                    RgbaColor::rgba(0x7A, 0x78, 0x8E, sa(140)),
                );
                continue;
            }
            let hov = tr.contains_point(self.cursor_x, self.cursor_y);
            scene.rounded_rect(
                tr,
                10,
                RgbaColor::from_rgb(
                    if on { LiberatePalette::ACCENT_VIOLET } else { LiberatePalette::PRIMARY },
                    self.surface_alpha(sa(if hov { 228 } else if on { 205 } else { 155 }), 255),
                ),
            );
            scene.rounded_border(
                tr,
                10,
                1,
                RgbaColor::from_rgb(
                    if on || hov { LiberatePalette::SECONDARY } else { LiberatePalette::SURFACE_MIST },
                    sa(if on { 215 } else { 90 }),
                ),
            );
            scene.text_rgba(
                tr.x + 10,
                tr.y + 6,
                1,
                Self::truncate_desktop_label(lbl, tr.w.saturating_sub(18)),
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, alpha_scale),
            );
            let state_lbl = match (loc, on) {
                (LocaleId::ZhHk, true) => "開啟",
                (LocaleId::ZhHk, false) => "關閉",
                (LocaleId::ZhCn, true) => "开启",
                (LocaleId::ZhCn, false) => "关闭",
                (LocaleId::JaJp, true) => "オン",
                (LocaleId::JaJp, false) => "オフ",
                (LocaleId::KoKr, true) => "켜짐",
                (LocaleId::KoKr, false) => "꺼짐",
                (LocaleId::EnUs, true) => "ON",
                (LocaleId::EnUs, false) => "OFF",
            };
            scene.text_rgba(
                tr.x + 10,
                tr.y + 22,
                1,
                state_lbl,
                RgbaColor::from_rgb(
                    if on { LiberatePalette::SECONDARY } else { LiberatePalette::SURFACE_MIST },
                    sa(220),
                ),
            );
        }

        let dnd_base = self.control_center_dnd_rect();
        let dnd_r = Rect::new(dnd_base.x, dnd_base.y.saturating_sub(y_shift), dnd_base.w, dnd_base.h);
        if dnd_r.bottom() <= m.bottom().saturating_sub(6) {
            let dhov = dnd_r.contains_point(self.cursor_x, self.cursor_y);
            scene.rounded_rect(
                dnd_r,
                9,
                RgbaColor::from_rgb(
                    if self.dnd_enabled { LiberatePalette::ACCENT_VIOLET } else { LiberatePalette::PRIMARY },
                    self.surface_alpha(sa(if dhov { 220 } else { 180 }), 255),
                ),
            );
            scene.rounded_border(
                dnd_r,
                9,
                1,
                RgbaColor::from_rgb(
                    if self.dnd_enabled || dhov { LiberatePalette::SECONDARY } else { LiberatePalette::SURFACE_MIST },
                    sa(if self.dnd_enabled { 220 } else { 85 }),
                ),
            );
            scene.text_rgba(
                dnd_r.x + 12,
                dnd_r.y + 8,
                1,
                t_dnd,
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, alpha_scale),
            );
            let st = if self.dnd_enabled { "ON" } else { "OFF" };
            let sw = measure_text_width(st, 1);
            scene.text_rgba(
                dnd_r.right().saturating_sub(sw + 12),
                dnd_r.y + 8,
                1,
                st,
                RgbaColor::from_rgb(
                    if self.dnd_enabled { LiberatePalette::SECONDARY } else { LiberatePalette::SURFACE_MIST },
                    alpha_scale,
                ),
            );
        }

        if m.y + 186 + 16 <= m.bottom() {
            scene.text_rgba(
                m.x + 14,
                m.y + 186,
                1,
                self.telemetry.arch_name,
                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, sa(185)),
            );
            let tier_lbl = tr(loc, perf_tier_key(self.perf_tier));
            let tw = measure_text_width(tier_lbl, 1);
            let tx = m.right().saturating_sub(tw + 14).max(m.x + 88);
            scene.text_rgba(
                tx,
                m.y + 186,
                1,
                Self::truncate_desktop_label(tier_lbl, m.right().saturating_sub(tx + 12)),
                RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, sa(210)),
            );
        }

        for (bi, &blbl) in [b_set, b_lock].iter().enumerate() {
            let fb = self.control_center_footer_btn_rect(bi);
            if fb.is_empty() {
                continue;
            }
            let fr = Rect::new(fb.x, fb.y.saturating_sub(y_shift), fb.w, fb.h);
            if fr.bottom() > m.bottom().saturating_sub(4) {
                continue;
            }
            let fhov = fr.contains_point(self.cursor_x, self.cursor_y);
            scene.rounded_rect(
                fr,
                8,
                RgbaColor::from_rgb(
                    if fhov { LiberatePalette::ACCENT_VIOLET } else { LiberatePalette::PRIMARY },
                    self.surface_alpha(sa(if fhov { 225 } else { 175 }), 255),
                ),
            );
            scene.rounded_border(
                fr,
                8,
                1,
                RgbaColor::from_rgb(
                    if fhov { LiberatePalette::SECONDARY } else { LiberatePalette::SURFACE_MIST },
                    sa(if fhov { 215 } else { 95 }),
                ),
            );
            let lw = measure_text_width(blbl, 1);
            scene.text_rgba(
                fr.x + fr.w.saturating_sub(lw) / 2,
                fr.y + 6,
                1,
                blbl,
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, alpha_scale),
            );
        }
    }

    fn build_notif_center_panel<'a>(&'a self, scene: &mut SceneBuilder<'a>) {
        if !self.notif_center_open || !self.is_top_menubar_visible() {
            return;
        }
        let full_m = self.notif_center_rect();
        if full_m.is_empty() {
            return;
        }
        let p = self.notif_center_spring.position_px().clamp(0, 1000);
        let alpha_scale = ((p * 255) / 1000).clamp(40, 255) as u8;
        let sa = |a: u8| -> u8 { (((a as u32) * (alpha_scale as u32) + 127) / 255) as u8 };
        let anim_h = (((full_m.h as i32) * p.clamp(240, 1000)) / 1000).max(48) as u32;
        let anim_y = full_m.y.saturating_sub((((1000 - p).max(0) * 6) / 1000) as u32);
        let m = Rect::new(full_m.x, anim_y, full_m.w, anim_h);

        if self.vfx.ambient_shadows {
            scene.drop_shadow(m, 14, 16, 7, RgbaColor::rgba(0x06, 0x05, 0x10, sa(175)));
        }
        scene.rounded_rect(
            m,
            14,
            RgbaColor::rgba(0x1B, 0x19, 0x32, self.surface_alpha(sa(242), 255)),
        );
        scene.rounded_border(
            m,
            14,
            1,
            RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, sa(195)),
        );

        let loc = self.locale();
        let (hdr, clear_lbl, empty_lbl) = match loc {
            LocaleId::ZhHk => ("通知中心", "全部清除", "目前沒有新通知"),
            LocaleId::ZhCn => ("通知中心", "全部清除", "当前没有新通知"),
            LocaleId::JaJp => ("通知センター", "すべて消去", "新しい通知はありません"),
            LocaleId::KoKr => ("알림 센터", "모두 지우기", "새 알림이 없습니다"),
            LocaleId::EnUs => ("Notifications", "Clear All", "No new notifications"),
        };

        let y_shift = full_m.y.saturating_sub(anim_y);
        scene.text_rgba(
            m.x + 14,
            m.y + 12,
            1,
            hdr,
            RgbaColor::from_rgb(LiberatePalette::SECONDARY, alpha_scale),
        );

        if !self.notifications.is_empty() {
            let cb = self.notif_center_clear_all_rect();
            let cr = Rect::new(cb.x, cb.y.saturating_sub(y_shift), cb.w, cb.h);
            let chov = cr.contains_point(self.cursor_x, self.cursor_y);
            scene.rounded_rect(
                cr,
                7,
                RgbaColor::from_rgb(
                    if chov { LiberatePalette::ACCENT_VIOLET } else { LiberatePalette::PRIMARY },
                    self.surface_alpha(sa(if chov { 220 } else { 170 }), 255),
                ),
            );
            let cw = measure_text_width(clear_lbl, 1);
            scene.text_rgba(
                cr.x + cr.w.saturating_sub(cw) / 2,
                cr.y + 4,
                1,
                clear_lbl,
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, alpha_scale),
            );
        }

        if self.notifications.is_empty() {
            if m.h >= 96 {
                let ew = measure_text_width(empty_lbl, 1);
                scene.text_rgba(
                    m.x + m.w.saturating_sub(ew) / 2,
                    m.y + m.h / 2,
                    1,
                    empty_lbl,
                    RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, sa(180)),
                );
            }
            return;
        }

        let vis_cap = self.notif_center_visible_slots();
        for row in 0..vis_cap {
            let abs_idx = self.notif_scroll_idx + row;
            let Some(item) = self.notifications.get(abs_idx) else {
                break;
            };
            let cb = self.notif_center_card_rect(row);
            if cb.is_empty() {
                break;
            }
            let cr = Rect::new(cb.x, cb.y.saturating_sub(y_shift), cb.w, cb.h);
            if cr.bottom() > m.bottom().saturating_sub(6) {
                continue;
            }
            scene.rounded_rect(
                cr,
                10,
                RgbaColor::rgba(0x27, 0x22, 0x48, self.surface_alpha(sa(215), 255)),
            );
            let accent = match item.level {
                NotificationLevel::Alert => LiberatePalette::ALERT_CRIMSON,
                NotificationLevel::Warning => LiberatePalette::SECONDARY,
                NotificationLevel::Info => LiberatePalette::ACCENT_VIOLET,
            };
            scene.rounded_border(cr, 10, 1, RgbaColor::from_rgb(accent, sa(165)));
            scene.rounded_rect(
                Rect::new(cr.x + 8, cr.y + 10, 6, 6),
                3,
                RgbaColor::from_rgb(accent, alpha_scale),
            );
            scene.text_rgba(
                cr.x + 20,
                cr.y + 6,
                1,
                Self::truncate_desktop_label(&item.time_label, cr.w.saturating_sub(54)),
                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, sa(185)),
            );
            scene.text_rgba(
                cr.x + 10,
                cr.y + 27,
                1,
                Self::truncate_desktop_label(&item.message, cr.w.saturating_sub(20)),
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, alpha_scale),
            );
            let xb = self.notif_center_card_close_rect(row);
            let xr = Rect::new(xb.x, xb.y.saturating_sub(y_shift), xb.w, xb.h);
            let xhov = xr.contains_point(self.cursor_x, self.cursor_y);
            if xhov {
                scene.rounded_rect(xr, 4, RgbaColor::from_rgb(LiberatePalette::ALERT_CRIMSON, sa(205)));
            }
            scene.text_rgba(
                xr.x + 4,
                xr.y,
                1,
                "x",
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, alpha_scale),
            );
        }
    }

    fn build_system_menu_dropdown<'a>(&'a self, scene: &mut SceneBuilder<'a>) {
        if !self.system_menu_open || !self.is_top_menubar_visible() {
            return;
        }
        let full_m = self.system_menu_dropdown_rect();
        if full_m.is_empty() {
            return;
        }
        let p = self.system_menu_spring.position_px().clamp(0, 1000);
        let alpha_scale = ((p * 255) / 1000).clamp(40, 255) as u8;
        let sa = |a: u8| -> u8 { (((a as u32) * (alpha_scale as u32) + 127) / 255) as u8 };
        let anim_h = (((full_m.h as i32) * p.clamp(220, 1000)) / 1000).max(28) as u32;
        let anim_y = full_m.y.saturating_sub((((1000 - p).max(0) * 6) / 1000) as u32);
        let m = Rect::new(full_m.x, anim_y, full_m.w, anim_h);

        let (l0, l1, l2, l3, l4, l5, l6, _) = self.system_menu_labels();
        let items = [l0, l1, l2, l3, l4, l5, l6];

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
            RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, sa(175)),
        );

        for sep_y in [38u32, 102u32, 166u32] {
            if m.y + sep_y < m.bottom().saturating_sub(2) {
                scene.alpha_rect(
                    Rect::new(m.x + 12, m.y + sep_y, m.w.saturating_sub(24), 1),
                    RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, sa(42)),
                );
            }
        }

        let lh = line_height_for_scale(1);
        for (idx, &label) in items.iter().enumerate() {
            let base_ir = self.system_menu_item_rect(idx);
            let ir = Rect::new(base_ir.x, base_ir.y.saturating_sub(full_m.y.saturating_sub(anim_y)), base_ir.w, base_ir.h);
            if ir.bottom() > m.bottom().saturating_sub(2) {
                continue;
            }
            let hovered = ir.contains_point(self.cursor_x, self.cursor_y);
            if hovered {
                scene.rounded_rect(
                    ir,
                    6,
                    RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, sa(215)),
                );
            }
            let fg = if (idx == 4 || idx == 6) && !hovered {
                LiberatePalette::SOFT_CREAM
            } else {
                LiberatePalette::PURE_WHITE
            };
            let ty = ir.y + ir.h.saturating_sub(lh) / 2;
            scene.text_rgba(ir.x + 12, ty, 1, label, RgbaColor::from_rgb(fg, 255));
        }
    }


    fn build_ime_candidate_popup<'a>(
        &'a self,
        scene: &mut SceneBuilder<'a>,
        min_x: u32,
        min_y: u32,
        max_w: u32,
        max_y: u32,
    ) {
        const NUM_PREFIXES: [&str; 9] = ["1.", "2.", "3.", "4.", "5.", "6.", "7.", "8.", "9."];
        let mut r = self.ime_candidate_popup_rect();
        if r.is_empty() {
            return;
        }
        let max_x = min_x.saturating_add(max_w);
        if r.x.saturating_add(r.w) > max_x {
            r.x = max_x.saturating_sub(r.w + 4).max(min_x);
        }
        if r.y.saturating_add(r.h) > max_y {
            r.y = r.y.saturating_sub(r.h + 24).max(min_y);
        }
        scene.rounded_rect(
            r,
            8,
            RgbaColor::rgba(0x18, 0x16, 0x2E, self.surface_alpha(244, 255)),
        );
        scene.rounded_border(
            r,
            8,
            1,
            RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, 205),
        );
        let lh = line_height_for_scale(1);
        let badge = if self.input_method.is_chinese() && self.ime_engine.zh_script() == services_i18n::ZhScript::Simp {
            "简"
        } else if self.input_method.is_japanese() {
            self.ime_engine.ja_script().badge()
        } else {
            self.input_method.menubar_badge()
        };
        let badge_r = Rect::new(r.x + 6, r.y + 4, 24, 18);
        scene.rounded_rect(
            badge_r,
            4,
            RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, 220),
        );
        scene.text_rgba(
            badge_r.x + 5,
            badge_r.y + badge_r.h.saturating_sub(lh) / 2,
            1,
            badge,
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 255),
        );
        scene.text_rgba(
            r.x + 36,
            r.y + 4 + 18u32.saturating_sub(lh) / 2,
            1,
            self.ime_engine.preedit_str(),
            RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, 255),
        );
        let cc = self.ime_engine.candidate_count();
        if cc > 0 {
            let mut cx = r.x + 6;
            let cy = r.y + 26;
            let sel = self.ime_engine.selected_index();
            for i in 0..cc.min(NUM_PREFIXES.len()) {
                let Some(cand) = self.ime_engine.candidate_at(i) else {
                    break;
                };
                let cand_w: u32 = cand
                    .chars()
                    .map(|c| if c.is_ascii() { 7u32 } else { 14u32 })
                    .sum();
                let pw = 14u32.saturating_add(cand_w).saturating_add(12);
                if cx.saturating_add(pw) > r.x.saturating_add(r.w).saturating_sub(4) {
                    break;
                }
                let pr = Rect::new(cx, cy, pw, 20);
                if i == sel {
                    scene.rounded_rect(
                        pr,
                        5,
                        RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, 225),
                    );
                }
                let fg = if i == sel {
                    LiberatePalette::PURE_WHITE
                } else {
                    LiberatePalette::SOFT_CREAM
                };
                let ty = pr.y + pr.h.saturating_sub(lh) / 2;
                scene.text_rgba(pr.x + 6, ty, 1, NUM_PREFIXES[i], RgbaColor::from_rgb(fg, 255));
                scene.text_rgba(pr.x + 20, ty, 1, cand, RgbaColor::from_rgb(fg, 255));
                cx = cx.saturating_add(pw + 4);
            }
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
                    self.clear_focused_sandbox_preedit(dirty);
                    self.ime_engine.set_mode(list[idx]);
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
            let hovered = ir.contains_point(self.cursor_x, self.cursor_y);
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
        let (title, _, _, _, _, _, _, close_lbl) = self.system_menu_labels();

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

        let sub1 = "Liberate v0.1.27";
        let sub_kern = "Kernel: LB Kernel v0.1.27";
        let sub1_w = measure_text_width(sub1, 1);
        scene.text_rgba(
            d.x + d.w.saturating_sub(sub1_w) / 2,
            d.y + 112,
            1,
            sub1,
            RgbaColor::from_rgb(LiberatePalette::SECONDARY, 255),
        );
        let sub_kern_w = measure_text_width(sub_kern, 1);
        scene.text_rgba(
            d.x + d.w.saturating_sub(sub_kern_w) / 2,
            d.y + 130,
            1,
            sub_kern,
            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 235),
        );

        let gpu_line = if self.gpu_active {
            "Graphics: VirtIO-GPU 2D Accelerated"
        } else {
            "Graphics: Linear Framebuffer (WC)"
        };
        let gw = measure_text_width(gpu_line, 1);
        scene.text_rgba(
            d.x + d.w.saturating_sub(gw) / 2,
            d.y + 150,
            1,
            gpu_line,
            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 235),
        );

        let copy = "Copyright (C) HKERX";
        let cw = measure_text_width(copy, 1);
        scene.text_rgba(
            d.x + d.w.saturating_sub(cw) / 2,
            d.y + 172,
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
        let logo_jp = if self.vfx.hover_jelly {
            self.jelly.dyn_params(DynJellyKey::MenuBarLogo)
        } else {
            JellyParams::IDENTITY
        };
        if self.system_menu_open
            || logo_jp.scale_permille > 1004
            || logo_btn.contains_point(self.cursor_x, self.cursor_y)
        {
            scene.jelly_rounded_rect(
                logo_btn,
                6,
                RgbaColor::from_rgb(
                    LiberatePalette::ACCENT_VIOLET,
                    if self.system_menu_open { 210 } else { 115 },
                ),
                logo_jp,
            );
        }
        let (lox, loy) = logo_jp.content_offset();
        scene.liberate_logo(
            Rect::new(
                ((bar.x + 12) as i32 + lox).max(0) as u32,
                ((bar.y + bar.h.saturating_sub(15) / 2) as i32 + loy).max(0) as u32,
                17,
                15,
            ),
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 255),
        );

        let mut mx = bar.x + 38;
        let ctx_title = self.active_menubar_title();
        let title_r = self.menubar_app_title_rect();
        let title_hov = !title_r.is_empty() && title_r.contains_point(self.cursor_x, self.cursor_y);
        if self.app_title_menu_open || title_hov {
            scene.rounded_rect(
                title_r,
                6,
                RgbaColor::from_rgb(
                    LiberatePalette::ACCENT_VIOLET,
                    if self.app_title_menu_open { 215 } else { 115 },
                ),
            );
        }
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
        } else if self.focused_window().is_some() {
            let btxt = tr(loc, TextKey::BadgeNative);
            let bw = measure_text_width(btxt, 1) + 12;
            scene.rounded_rect(
                Rect::new(mx, bar.y + 5, bw, bar.h - 10),
                6,
                RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, self.surface_alpha(155, 255)),
            );
            scene.text(mx + 6, ty, 1, btxt, LiberatePalette::SOFT_CREAM);
        }

        let _ = right_tray_left;
        let menu_cnt = self.top_menubar_item_count();
        for idx in 0..menu_cnt {
            let item_r = self.top_menubar_item_rect(idx);
            if item_r.is_empty() {
                break;
            }
            let active = self.active_top_menu_idx == Some(idx);
            let hovered = item_r.contains_point(self.cursor_x, self.cursor_y);
            if active || hovered {
                scene.rounded_rect(
                    item_r,
                    6,
                    RgbaColor::from_rgb(
                        LiberatePalette::ACCENT_VIOLET,
                        if active { 210 } else { 110 },
                    ),
                );
            }
            let lbl = self.top_menubar_item_label(idx);
            scene.text(
                item_r.x + 8,
                ty,
                1,
                lbl,
                if active || hovered {
                    LiberatePalette::PURE_WHITE
                } else {
                    LiberatePalette::SURFACE_MIST
                },
            );
        }

        let clk_r = self.menubar_clock_rect();
        let clk_hov = !clk_r.is_empty() && clk_r.contains_point(self.cursor_x, self.cursor_y);
        if self.notif_center_open || clk_hov {
            scene.rounded_rect(
                clk_r,
                6,
                RgbaColor::from_rgb(
                    LiberatePalette::ACCENT_VIOLET,
                    if self.notif_center_open { 210 } else { 110 },
                ),
            );
        }
        scene.text(clock_x, ty, 1, clock_str, LiberatePalette::PURE_WHITE);
        if self.unread_notifications > 0 && self.settings_hub.notif_app_badges {
            let dot_col = if self.is_effective_dnd_active() {
                LiberatePalette::SURFACE_MIST
            } else {
                LiberatePalette::SECONDARY
            };
            scene.rounded_rect(
                Rect::new(clk_r.right().saturating_sub(7), clk_r.y + 3, 5, 5),
                3,
                RgbaColor::from_rgb(dot_col, 245),
            );
        }

        if !ime_r.is_empty() {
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
        }

        let icon_y = bar.y + (bar.h - 15) / 2;
        let cc_r = self.menubar_control_center_rect();
        if !cc_r.is_empty() {
            let cc_hov = cc_r.contains_point(self.cursor_x, self.cursor_y);
            if self.control_center_open || cc_hov {
                scene.rounded_rect(
                    cc_r,
                    6,
                    RgbaColor::from_rgb(
                        LiberatePalette::ACCENT_VIOLET,
                        if self.control_center_open { 215 } else { 110 },
                    ),
                );
            }
            let cc_ic_col = RgbaColor::from_rgb(
                if self.control_center_open || cc_hov {
                    LiberatePalette::SECONDARY
                } else {
                    LiberatePalette::SURFACE_MIST
                },
                240,
            );
            let vol_on = !self.settings_hub.sound_muted && self.settings_hub.sound_volume_pct > 0;
            let net_on = self.settings_hub.wifi_enabled || self.settings_hub.ppp_connected;
            let vol_col = if vol_on {
                cc_ic_col
            } else {
                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 95)
            };
            let wifi_col = if net_on {
                cc_ic_col
            } else {
                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 95)
            };
            scene.icon(cc_r.right().saturating_sub(18), icon_y, 15, UiIconKind::ControlSliders, cc_ic_col);
            scene.icon(cc_r.right().saturating_sub(40), icon_y, 15, UiIconKind::VolumeWave, vol_col);
            scene.icon(cc_r.right().saturating_sub(62), icon_y, 15, UiIconKind::WifiSignal, wifi_col);
        }
        let ic_color = RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 235);
        let ms_r = self.menubar_search_rect();
        let ms_active = self.search_focus == SearchFocus::MenuBar;
        let ms_hov = !ms_r.is_empty() && ms_r.contains_point(self.cursor_x, self.cursor_y);
        if ms_active || ms_hov {
            scene.rounded_rect(
                ms_r,
                6,
                RgbaColor::from_rgb(
                    LiberatePalette::ACCENT_VIOLET,
                    if ms_active { 215 } else { 110 },
                ),
            );
        }
        scene.icon(
            ms_r.x.saturating_add(5),
            icon_y,
            15,
            UiIconKind::SearchGlass,
            if ms_active || ms_hov {
                RgbaColor::from_rgb(LiberatePalette::SECONDARY, 245)
            } else {
                ic_color
            },
        );
    }

    fn truncate_desktop_label(text: &str, max_px: u32) -> &str {
        if measure_text_width(text, 1) <= max_px {
            return text;
        }
        let mut best = 0usize;
        for (byte_i, ch) in text.char_indices() {
            let end = byte_i + ch.len_utf8();
            if measure_text_width(&text[..end], 1) > max_px {
                break;
            }
            best = end;
        }
        if best == 0 { text } else { &text[..best] }
    }

    fn draw_single_desktop_vfs_icon<'a>(
        &'a self,
        scene: &mut SceneBuilder<'a>,
        wx: u32,
        wy: u32,
        wh: u32,
        vidx: usize,
    ) {
        let Some(ent) = self.desktop_vfs_entries.get(vidx) else {
            return;
        };
        let sq = self.desktop_vfs_icon_rect(vidx);
        if sq.is_empty() || sq.bottom() + 22 >= wy + wh {
            return;
        }
        let is_selected = self.selected_desktop_vfs_idx == Some(vidx);
        if is_selected {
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

        let is_dir = ent.kind == VfsEntryKind::Dir;
        let tint = if is_dir {
            LiberatePalette::ACCENT_VIOLET
        } else {
            LiberatePalette::WARM_EARTH
        };
        if self.vfx.ambient_shadows {
            scene.drop_shadow(sq, 12, 8, 3, RgbaColor::rgba(0x09, 0x08, 0x14, 96));
        }
        let d_jp = self.desktop_vfs_jelly_params(vidx);
        let d_hov = is_selected || d_jp.scale_permille > 1008;
        scene.jelly_rounded_gradient(
            sq,
            12,
            tint.lerp(LiberatePalette::PURE_WHITE, if d_hov { 64 } else { 36 }),
            tint,
            self.surface_alpha(if d_hov { 248 } else { 232 }, 255),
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
        let icon_kind = if is_dir {
            SystemAppId::Files.icon_kind()
        } else {
            UiIconKind::DocumentText
        };
        let (gix, giy, gisz) = d_jp.transform_icon(sq.x + 13, sq.y + 13, 22);
        scene.icon(
            gix,
            giy,
            gisz,
            icon_kind,
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 250),
        );

        let label = Self::truncate_desktop_label(ent.name_str(), Self::DESKTOP_ICON_CELL_W.saturating_sub(8));
        let lw = measure_text_width(label, 1);
        let lx = (sq.x + sq.w / 2).saturating_sub(lw / 2).max(wx + 6);
        scene.text_rgba(
            lx,
            sq.bottom() + 4,
            1,
            label,
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 255),
        );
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
        let Some(&app) = self.desktop_apps.get(idx) else {
            return;
        };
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
            self.desktop_icon_jelly_params(idx)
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
            if drag.moved && self.settings_hub.desktop_show_system_icons {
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

        // =====================================================================
        // Front-to-Back 視窗遮擋剔除（Occlusion Culling）＋ 髒矩形視錐剔除
        // =====================================================================
        let vp_cull = scene.viewport_cull();
        let top_wid = self.focused_window().map(|w| w.window_id).unwrap_or(0);
        let mut occluders: Vec<Rect> = Vec::with_capacity(self.z_order.len());
        let mut visible_plan: Vec<(usize, Option<VisibleRegion>)> =
            Vec::with_capacity(self.z_order.len());

        for &slot in self.z_order.iter().rev() {
            let Some(win) = self.windows.get(slot) else {
                continue;
            };
            if !win.open || win.minimized || win.workspace_idx != self.active_workspace_idx {
                continue;
            }
            let r = win.current_display_rect();
            let op = win.current_opacity_scale();
            if r.w < 14 || r.h < 12 || op == 0 {
                continue;
            }
            let full_bounds = Self::window_visual_bounds(r);
            let initial_bounds = if let Some(vp) = vp_cull {
                full_bounds.intersect(vp)
            } else {
                full_bounds
            };

            if !initial_bounds.is_empty() {
                let mut vis = VisibleRegion::from_rect(initial_bounds);
                for &occ in &occluders {
                    let bb = vis.bounding_box();
                    if bb.intersect(occ) == bb || vis.rects().len() <= 32 {
                        vis.subtract(occ);
                    }
                    if vis.is_empty() {
                        break;
                    }
                }
                if !vis.is_empty() {
                    let unoccluded =
                        vis.rects().len() == 1 && vis.rects()[0] == initial_bounds;
                    visible_plan.push((slot, if unoccluded { None } else { Some(vis) }));
                }
            }

            // 已穩定視窗之平坦內部核心區（12px 圓角內縮 9px、最大化則全幅）作為下層視窗與桌面圖示之遮擋面
            if op == 255 {
                let inset: u32 = if win.maximized && r.w >= self.surface.width.saturating_sub(8) {
                    0
                } else {
                    9
                };
                if r.w > inset * 2 && r.h > inset * 2 {
                    occluders.push(Rect::new(
                        r.x + inset,
                        r.y + inset,
                        r.w - inset * 2,
                        r.h - inset * 2,
                    ));
                }
            }
        }

        // 桌面圖示遮擋剔除：被上層視窗完全遮蓋之桌面圖示直接跳過繪製
        for idx in 0..self.desktop_apps.len() {
            if dragging_idx == Some(idx) {
                continue;
            }
            let slot_sq = self.desktop_icon_rect(idx);
            let icon_bounds = Rect::new(
                slot_sq.x.saturating_sub(14),
                slot_sq.y.saturating_sub(6),
                slot_sq.w + 28,
                slot_sq.h + 36,
            );
            if let Some(vp) = vp_cull {
                if icon_bounds.intersect(vp).is_empty() {
                    continue;
                }
            }
            let mut icon_vis = VisibleRegion::from_rect(icon_bounds);
            for &occ in &occluders {
                let bb = icon_vis.bounding_box();
                if bb.intersect(occ) == bb || icon_vis.rects().len() <= 16 {
                    icon_vis.subtract(occ);
                }
                if icon_vis.is_empty() {
                    break;
                }
            }
            if self.settings_hub.desktop_show_system_icons && !icon_vis.is_empty() {
                self.draw_single_desktop_icon(scene, wx, wy, wh, idx, false);
            }
        }
        for vidx in 0..self.desktop_vfs_entries.len() {
            let slot_sq = self.desktop_vfs_icon_rect(vidx);
            if slot_sq.is_empty() {
                continue;
            }
            let icon_bounds = Rect::new(
                slot_sq.x.saturating_sub(14),
                slot_sq.y.saturating_sub(6),
                slot_sq.w + 28,
                slot_sq.h + 36,
            );
            if let Some(vp) = vp_cull {
                if icon_bounds.intersect(vp).is_empty() {
                    continue;
                }
            }
            let mut icon_vis = VisibleRegion::from_rect(icon_bounds);
            for &occ in &occluders {
                let bb = icon_vis.bounding_box();
                if bb.intersect(occ) == bb || icon_vis.rects().len() <= 16 {
                    icon_vis.subtract(occ);
                }
                if icon_vis.is_empty() {
                    break;
                }
            }
            if self.settings_hub.desktop_show_system_icons && !icon_vis.is_empty() {
                self.draw_single_desktop_vfs_icon(scene, wx, wy, wh, vidx);
            }
        }
        if self.settings_hub.desktop_show_system_icons {
            if let Some(d_idx) = dragging_idx {
                self.draw_single_desktop_icon(scene, wx, wy, wh, d_idx, true);
            }
        }
        self.build_pinned_desktop_widgets(scene, vp_cull, &occluders);

        // 按由底至頂（Back-to-Front）順序僅渲染未被完全遮掩之視窗及其可見裁剪區
        let many_visible_qos = visible_plan.len() > 8 || !self.vfx.translucency;
        for (slot, clip_opt) in visible_plan.iter().rev() {
            let win = &self.windows[*slot];
            let r = win.current_display_rect();
            let op = win.current_opacity_scale();
            if let Some(vis) = clip_opt {
                scene.set_clip_rects(vis.rects());
            } else {
                scene.clear_clip();
            }
            self.render_window_visual(
                scene,
                r,
                win.app,
                win.maximized,
                win.window_id == top_wid,
                op,
                win.instance_slot,
                many_visible_qos,
            );
            let active_rz_edges = self
                .resizing_win
                .filter(|rz| rz.window_id == win.window_id)
                .map(|rz| rz.edges)
                .or_else(|| {
                    self.hover_resize_win
                        .filter(|&(wid, _)| wid == win.window_id)
                        .map(|(_, e)| e)
                })
                .unwrap_or(0);
            if active_rz_edges != 0 && !win.maximized && r.w >= 40 && r.h >= 40 {
                let rz_alpha: u8 = if self.resizing_win.is_some() { 230 } else { 155 };
                let rz_col = RgbaColor::from_rgb(LiberatePalette::SECONDARY, rz_alpha);
                if (active_rz_edges & RESIZE_EDGE_LEFT) != 0 {
                    scene.rounded_rect(Rect::new(r.x, r.y + 8, 2, r.h.saturating_sub(16)), 1, rz_col);
                }
                if (active_rz_edges & RESIZE_EDGE_RIGHT) != 0 {
                    scene.rounded_rect(
                        Rect::new(r.right().saturating_sub(2), r.y + 8, 2, r.h.saturating_sub(16)),
                        1,
                        rz_col,
                    );
                }
                if (active_rz_edges & RESIZE_EDGE_TOP) != 0 {
                    scene.rounded_rect(Rect::new(r.x + 8, r.y, r.w.saturating_sub(16), 2), 1, rz_col);
                }
                if (active_rz_edges & RESIZE_EDGE_BOTTOM) != 0 {
                    scene.rounded_rect(
                        Rect::new(r.x + 8, r.bottom().saturating_sub(2), r.w.saturating_sub(16), 2),
                        1,
                        rz_col,
                    );
                }
            }
        }
        scene.clear_clip();

        // 再繪製正在關閉淡出或縮小飛入 Taskbar 之過渡視窗殘影
        for g in &self.ghosts {
            if !g.active {
                continue;
            }
            let r = g.current_rect();
            let op = g.current_opacity_scale();
            if op > 4 {
                self.render_window_visual(scene, r, g.app, g.maximized, false, op, self.default_instance_slot_for(g.app), true);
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
        instance_slot: usize,
        skip_unfocused_shadow: bool,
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

        if self.vfx.ambient_shadows && (is_focused || !skip_unfocused_shadow) && rad > 0 && opacity_scale >= 64 && r.w >= 88 && r.h >= 48 {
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
                let subtitle: Option<&str> = match app {
                    SystemAppId::Terminal => Some(
                        self.terminals[instance_slot.min(self.terminals.len() - 1)].cwd_str(),
                    ),
                    SystemAppId::Files => Some(
                        self.files_slots[instance_slot.min(self.files_slots.len() - 1)].cwd_str(),
                    ),
                    SystemAppId::Sandbox => self
                        .sandbox_slots
                        .get(instance_slot)
                        .filter(|s| s.active && s.pid > 0)
                        .map(|s| s.status_str()),
                    SystemAppId::TextViewer => {
                        let vp = self.viewers[instance_slot.min(self.viewers.len() - 1)].path_str();
                        if vp.is_empty() {
                            None
                        } else {
                            Some(vp.rsplit('/').next().unwrap_or(vp))
                        }
                    }
                    _ => None,
                };
                if let Some(sub) = subtitle {
                    let sw = measure_text_width(sub, 1);
                    let sx = r.x + 40 + tw + 10;
                    if sx + sw + 102 <= r.right() {
                        scene.rounded_rect(
                            Rect::new(sx.saturating_sub(5), r.y + 8, sw + 10, 20),
                            6,
                            RgbaColor::rgba(0x36, 0x2F, 0x62, self.surface_alpha(155, opacity_scale)),
                        );
                        scene.text_rgba(
                            sx,
                            r.y + 10,
                            1,
                            sub,
                            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, scale_a(225)),
                        );
                    }
                }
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
                        let max_scroll = self.settings_max_scroll_for(r);
                        let eff_scroll = self.settings_scroll_y.min(max_scroll);
                        let scroll_i = eff_scroll as i32;
                        let header_y = |y: u32| -> u32 { ((y as i32) + pane_dy).max((r.y + 42) as i32) as u32 };
                        let shift_y = |y: u32| -> u32 { ((y as i32) + pane_dy - scroll_i).max(0) as u32 };
                        let shift_rect = |rc: Rect| -> Rect {
                            let sy = (rc.y as i32) + pane_dy - scroll_i;
                            if sy >= 0 {
                                Rect::new(rc.x, sy as u32, rc.w, rc.h)
                            } else {
                                let cut = (-sy) as u32;
                                if cut >= rc.h {
                                    Rect::EMPTY
                                } else {
                                    Rect::new(rc.x, 0, rc.w, rc.h - cut)
                                }
                            }
                        };

                        // 左側深紫毛玻璃分類導覽欄底板與細分隔線
                        scene.alpha_rect(
                            Rect::new(r.x + 1, body_top, side_w.saturating_sub(1), body_h.saturating_sub(1)),
                            RgbaColor::rgba(0x19, 0x15, 0x2F, self.surface_alpha(188, body_a)),
                        );
                        scene.alpha_rect(
                            Rect::new(r.x + side_w, body_top, 1, body_h.saturating_sub(1)),
                            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, ba(54)),
                        );

                        let hub_ctx = settings_hub::SettingsRenderCtx {
                            loc,
                            dev_mode: self.is_developer_mode_enabled(),
                            theme: &self.personalization_theme,
                            vfx: self.vfx,
                            a11y: &self.a11y,
                            taskbar_search_visible: self.taskbar_search_visible,
                            clock_24h: self.clock_use_24h(),
                            clock_show_seconds: self.clock_show_seconds(),
                            dnd_enabled: self.dnd_enabled,
                            slide_curtain_enabled: self.lock_power.slide_curtain_enabled,
                            current_ime_name: self.input_method.display_name(),
                            surface_w: self.surface.width,
                            surface_h: self.surface.height,
                            cursor_x: if is_focused { self.cursor_x } else { -1 },
                            cursor_y: if is_focused { self.cursor_y } else { -1 },
                        };
                        self.settings_hub.render_header_search_and_sidebar(
                            scene, r, side_w, cx, cw, &hub_ctx,
                        );

                        // 右側面板固定標題列（預留右上角設定搜尋框寬度，不重疊）
                        let sr_hdr = settings_hub::SettingsHubState::header_search_rect(cx, cw, r.y);
                        let title_max_w = if sr_hdr.is_empty() {
                            cw
                        } else {
                            sr_hdr.x.saturating_sub(cx + 10).max(48)
                        };
                        scene.text_rgba(
                            cx,
                            header_y(r.y + 50),
                            1,
                            settings_hub::clip_str_to_px(self.settings_hub.active_tab.label(loc), title_max_w),
                            RgbaColor::from_rgb(LiberatePalette::SECONDARY, pane_a),
                        );
                        scene.alpha_rect(
                            Rect::new(cx, header_y(r.y + 72), cw, 1),
                            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, pa(48)),
                        );

                        let pane_clip = Self::settings_pane_clip_rect_for(r);
                        let saved_settings_clip = scene.intersect_clip_rect(pane_clip);

                        if !self.settings_hub.render_pane(scene, r, cx, cw, eff_scroll, &hub_ctx) {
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
                                                let cbox = Rect::new(ir.x + 8, ir.y + ir.h.saturating_sub(14) / 2, 14, 14);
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
                                    if tr_r.is_empty() || tr_r.y >= r.bottom().saturating_sub(4) {
                                        continue;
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
                                    if tr_btn.is_empty() || tr_btn.y >= r.bottom().saturating_sub(4) {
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
                                let info_rows: [(&str, &str); 5] = [
                                    (lbl_os, "Liberate v0.1.27"),
                                    ("Kernel", "LB Kernel v0.1.27"),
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
                                let sec_hdr = match loc {
                                    LocaleId::ZhHk => "可移除儲存裝置 (/Volumes · Win32 A:/B:/D:/E:)",
                                    LocaleId::ZhCn => "可移动存储设备 (/Volumes · Win32 A:/B:/D:/E:)",
                                    LocaleId::JaJp => "リムーバブルメディア (/Volumes · A:/B:/D:/E:)",
                                    LocaleId::KoKr => "이동식 저장장치 (/Volumes · A:/B:/D:/E:)",
                                    LocaleId::EnUs => "Removable Storage (/Volumes · Win32 A:/B:/D:/E:)",
                                };
                                let hdr_ry = shift_y(cur_y + 4);
                                if hdr_ry + 18 < r.bottom() {
                                    scene.text_rgba(
                                        cx,
                                        hdr_ry,
                                        1,
                                        settings_hub::clip_str_to_px(sec_hdr, cw),
                                        RgbaColor::from_rgb(LiberatePalette::SECONDARY, pane_a),
                                    );
                                }
                                let ej_lbl = match loc {
                                    LocaleId::ZhHk => "退出",
                                    LocaleId::ZhCn => "弹出",
                                    LocaleId::JaJp => "取出",
                                    LocaleId::KoKr => "제거",
                                    LocaleId::EnUs => "Eject",
                                };
                                let base_rem_y = cur_y + 24;
                                for (si, rv) in self.removable_views.iter().enumerate() {
                                    let unscrolled_card = Rect::new(cx, base_rem_y + (si as u32) * 38, cw, 34);
                                    let card = shift_rect(unscrolled_card);
                                    if card.h < 20 || card.y >= r.bottom().saturating_sub(4) {
                                        continue;
                                    }
                                    scene.rounded_rect(
                                        card,
                                        8,
                                        RgbaColor::rgba(0x22, 0x1D, 0x42, self.surface_alpha(196, pane_a)),
                                    );
                                    scene.rounded_border(
                                        card,
                                        8,
                                        1,
                                        RgbaColor::from_rgb(
                                            if rv.mounted { LiberatePalette::SECONDARY } else { LiberatePalette::SURFACE_MIST },
                                            pa(if rv.mounted { 140 } else { 40 }),
                                        ),
                                    );
                                    let max_tw = if rv.mounted { cw.saturating_sub(86) } else { cw.saturating_sub(24) };
                                    scene.text_rgba(
                                        card.x + 12,
                                        card.y + 9,
                                        1,
                                        settings_hub::clip_str_to_px(rv.display_title_str(), max_tw),
                                        RgbaColor::from_rgb(
                                            if rv.mounted { LiberatePalette::PURE_WHITE } else { LiberatePalette::SURFACE_MIST },
                                            pane_a,
                                        ),
                                    );
                                    if rv.mounted {
                                        let eb = shift_rect(self.settings_storage_eject_rect_for(r, si));
                                        if eb.h >= 16 {
                                            scene.rounded_rect(
                                                eb,
                                                7,
                                                RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, self.surface_alpha(225, pane_a)),
                                            );
                                            scene.rounded_border(
                                                eb,
                                                7,
                                                1,
                                                RgbaColor::from_rgb(LiberatePalette::SECONDARY, pa(220)),
                                            );
                                            let ew = measure_text_width(ej_lbl, 1);
                                            scene.text_rgba(
                                                eb.x + eb.w.saturating_sub(ew) / 2,
                                                eb.y + 4,
                                                1,
                                                ej_lbl,
                                                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, pane_a),
                                            );
                                        }
                                    }
                                }
                            }
                            SettingsCategory::AccountsIdentity => {
                                let (cx, cw) = Self::settings_content_bounds_for(r);
                                let sec_sc = eff_scroll.min(r.y);
                                let sr = Rect::new(r.x, r.y - sec_sc, r.w, r.h.saturating_add(sec_sc));
                                self.security_ui.render_settings_accounts_pane(
                                    scene, loc, sr, cx, cw, pane_a,
                                );
                            }
                            SettingsCategory::PrivacyPermissions => {
                                let (cx, cw) = Self::settings_content_bounds_for(r);
                                let saved_clip = scene.intersect_clip_rect(Self::settings_pane_clip_rect_for(r));
                                self.security_ui.render_settings_privacy_pane_scrolled(
                                    scene, loc, r, eff_scroll, cx, cw, pane_a,
                                );
                                scene.restore_clip(saved_clip);
                            }
                            SettingsCategory::DeveloperMode => {
                                let (cx, cw) = Self::settings_content_bounds_for(r);
                                let sec_sc = eff_scroll.min(r.y);
                                let sr = Rect::new(r.x, r.y - sec_sc, r.w, r.h.saturating_add(sec_sc));
                                self.security_ui.render_settings_developer_pane(
                                    scene, loc, sr, cx, cw, pane_a,
                                );
                                let sim_st = security_ui::DevSimStatus {
                                    bt_vhci_attached: self.settings_hub.bt_is_virtual_hci,
                                    wifi_sim_attached: self.settings_hub.wifi_is_virtual_80211,
                                    print_sim_attached: self.settings_hub.print_sim_attached,
                                    inet_dav_sim_attached: self.settings_hub.inet_dav_sim_attached,
                                    vpn_connected: self.settings_hub.vpn_connected,
                                };
                                self.security_ui.render_settings_developer_simulators(
                                    scene, loc, sr, cx, cw, pane_a, sim_st,
                                );
                            }
                        }
                        }

                        scene.restore_clip(saved_settings_clip);
                        if max_scroll > 0 && pane_clip.h >= 32 {
                            let track_x = r.right().saturating_sub(8);
                            let track_r = Rect::new(track_x, pane_clip.y + 4, 4, pane_clip.h.saturating_sub(8));
                            scene.rounded_rect(
                                track_r,
                                2,
                                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, ba(36)),
                            );
                            let total_h = self.active_settings_content_height().max(1);
                            let thumb_h = ((track_r.h * pane_clip.h) / total_h).clamp(24, track_r.h);
                            let travel = track_r.h.saturating_sub(thumb_h);
                            let thumb_y = track_r.y + (travel * eff_scroll) / max_scroll.max(1);
                            scene.rounded_rect(
                                Rect::new(track_x, thumb_y, 4, thumb_h),
                                2,
                                RgbaColor::from_rgb(LiberatePalette::SECONDARY, ba(175)),
                            );
                        }
                    }
                    SystemAppId::Files => {
                        let _ = (bx, by, btn_w);
                        let f_idx = instance_slot.min(self.files_slots.len() - 1);
                        let finst = &self.files_slots[f_idx];
                        let views = self.build_files_entry_views_for(f_idx);
                        let model = ExplorerModel {
                            locale: loc,
                            cwd: finst.cwd_str(),
                            entries: &views,
                            selected_idx: finst.selected_idx,
                            preview_text: finst.preview_str(),
                            view_mode: finst.view_mode,
                            scroll_offset: finst.scroll_row,
                        };
                        render_explorer(
                            scene,
                            r,
                            &model,
                            &self.files_motions[f_idx],
                            GlassTheme::new(self.vfx, body_a),
                        );
                    }
                    SystemAppId::Security => {
                        let _ = (bx, by);
                        self.security_ui.render_security_window(
                            scene,
                            loc,
                            r,
                            self.telemetry.iommu_mode_name,
                            body_a,
                        );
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
                            let px = term_box.x + 10;
                            let inner_w = term_box.w.saturating_sub(20).max(32);
                            let inner_h = term_box.h.saturating_sub(14);
                            let max_total_rows = (inner_h / row_step).max(1) as usize;
                            let term_inst = &self.terminals[instance_slot.min(self.terminals.len() - 1)];

                            // 1) 先將當前提示符與輸入列動態折行（確保任意長度指令與游標永遠可見）
                            let prompt_prefix = term_inst.prompt_prefix();
                            let prefix_w = measure_mono_text_width(prompt_prefix, 1);
                            let input_s = term_inst.display_input_str();
                            let first_in_w = inner_w.saturating_sub(prefix_w).max(16);
                            let mut in_ranges =
                                wrap_mono_text_ranges_vec(input_s, first_in_w, inner_w);
                            if let Some(&(ls, le)) = in_ranges.last() {
                                let last_seg = &input_s[ls..le];
                                let last_x = if in_ranges.len() == 1 { px + prefix_w } else { px };
                                if last_x + measure_mono_text_width(last_seg, 1) + 12 > px + inner_w {
                                    in_ranges.push((input_s.len(), input_s.len()));
                                }
                            }
                            let in_count = in_ranges.len();
                            let scroll_back = term_inst.scroll_back_rows();
                            let (vis_in_start, vis_in_rows) = if scroll_back > 0 {
                                (in_count, 0usize)
                            } else {
                                let s = in_count.saturating_sub(max_total_rows);
                                (s, in_count.saturating_sub(s))
                            };
                            let max_hist_rows = max_total_rows.saturating_sub(vis_in_rows);

                            // 2) 由尾向頭反向折行，僅需處理 (max_hist_rows + scroll_back) 列，支援 8192+ 行零卡頓
                            let need_rows = max_hist_rows.saturating_add(scroll_back);
                            let mut rev_rows: Vec<(usize, usize, usize)> =
                                Vec::with_capacity(need_rows.min(512));
                            let total = term_inst.line_count();
                            let mut line_idx = total;
                            while line_idx > 0 && rev_rows.len() < need_rows {
                                line_idx -= 1;
                                if let Some(line) = term_inst.line(line_idx) {
                                    let segs = wrap_mono_text_ranges_vec(
                                        line.as_str(),
                                        inner_w,
                                        inner_w,
                                    );
                                    for &(s, e) in segs.iter().rev() {
                                        rev_rows.push((line_idx, s, e));
                                        if rev_rows.len() >= need_rows {
                                            break;
                                        }
                                    }
                                }
                            }
                            rev_rows.reverse();

                            let max_sb = rev_rows.len().saturating_sub(max_hist_rows);
                            let eff_sb = scroll_back.min(max_sb);
                            let hist_end = rev_rows.len().saturating_sub(eff_sb);
                            let hist_start = hist_end.saturating_sub(max_hist_rows);
                            let vis_hist = hist_end.saturating_sub(hist_start);
                            for (row_i, &(lidx, s, e)) in rev_rows[hist_start..hist_end].iter().enumerate() {
                                if let Some(line) = term_inst.line(lidx) {
                                    let fg = match line.tone {
                                        TermLineTone::Normal => LiberatePalette::PURE_WHITE,
                                        TermLineTone::Prompt => LiberatePalette::SECONDARY,
                                        TermLineTone::Accent => LiberatePalette::SOFT_CREAM,
                                        TermLineTone::Muted => LiberatePalette::SURFACE_MIST,
                                        TermLineTone::Error => LiberatePalette::ALERT_CRIMSON,
                                    };
                                    let seg = &line.as_str()[s..e];
                                    let ly = term_box.y + 8 + (row_i as u32) * row_step;
                                    if !seg.is_empty() {
                                        scene.text_mono_rgba(
                                            px,
                                            ly,
                                            1,
                                            seg,
                                            RgbaColor::from_rgb(fg, body_a),
                                        );
                                    }
                                }
                            }
                            if eff_sb > 0 {
                                let badge_w = 52u32;
                                let bx_sb = term_box.right().saturating_sub(badge_w + 8);
                                let by_sb = term_box.y + 6;
                                scene.rounded_rect(
                                    Rect::new(bx_sb, by_sb, badge_w, 16),
                                    4,
                                    RgbaColor::rgba(0x3B, 0x33, 0x6A, ba(215)),
                                );
                                scene.text_mono_rgba(
                                    bx_sb + 6,
                                    by_sb + 1,
                                    1,
                                    "SCROLL",
                                    RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, body_a),
                                );
                            }

                            // 3) 繪製自動折行後的輸入列與即時游標（回看歷史時隱藏輸入列）
                            for (offset_i, in_row_idx) in (vis_in_start..in_count).enumerate() {
                                let ry = term_box.y + 8 + ((vis_hist + offset_i) as u32) * row_step;
                                let (s, e) = in_ranges[in_row_idx];
                                let seg = &input_s[s..e];
                                let text_x = if in_row_idx == 0 {
                                    scene.text_mono_rgba(
                                        px,
                                        ry,
                                        1,
                                        prompt_prefix,
                                        RgbaColor::from_rgb(LiberatePalette::SECONDARY, body_a),
                                    );
                                    px + prefix_w
                                } else {
                                    px
                                };
                                if !seg.is_empty() {
                                    scene.text_mono_rgba(
                                        text_x,
                                        ry,
                                        1,
                                        seg,
                                        RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, body_a),
                                    );
                                }
                                if in_row_idx + 1 == in_count {
                                    let cur_x = (text_x + measure_mono_text_width(seg, 1) + 2)
                                        .min(term_box.right().saturating_sub(12));
                                    let cur_r =
                                        Rect::new(cur_x, ry + 1, 8, lh.saturating_sub(2).max(12));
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
                                            RgbaColor::from_rgb(
                                                LiberatePalette::SURFACE_MIST,
                                                ba(130),
                                            ),
                                        );
                                    }
                                }
                            }
                        }
                    }
                    SystemAppId::Sandbox => {
                        let _ = (bx, by, btn_w);
                        let cr = Self::sandbox_canvas_rect_for(r);
                        if !cr.is_empty() {
                            if let Some(sinst) = self.sandbox_slots.get(instance_slot) {
                                scene.rgba_surface(
                                    cr,
                                    USER_WIN_CANVAS_WIDTH as u16,
                                    USER_WIN_CANVAS_HEIGHT as u16,
                                    &sinst.pixels[..],
                                    6,
                                    body_a,
                                );
                            }
                            scene.rounded_border(
                                cr,
                                6,
                                1,
                                RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, ba(150)),
                            );
                        }
                        let (theme_r, clear_r, hang_r, fault_r) = Self::sandbox_toolbar_btn_rects(r);
                        if theme_r.y >= cr.bottom() + 2 && fault_r.bottom() <= r.bottom() {
                            let is_unresp = self
                                .sandbox_slots
                                .get(instance_slot)
                                .map(|s| s.unresponsive)
                                .unwrap_or(false);
                            if let Some(sinst) = self.sandbox_slots.get(instance_slot) {
                                let st_col = if sinst.unresponsive {
                                    RgbColor::rgb(0xF5, 0x9E, 0x0B)
                                } else {
                                    LiberatePalette::SURFACE_MIST
                                };
                                scene.text_rgba(
                                    r.x + 10,
                                    theme_r.y + 4,
                                    1,
                                    sinst.status_str(),
                                    RgbaColor::from_rgb(st_col, body_a),
                                );
                            }
                            let (lbl_t, lbl_c, lbl_h, lbl_f) = match (loc, is_unresp) {
                                (LocaleId::ZhHk, false) => ("主題", "清空", "#HANG", "#PF 測試"),
                                (LocaleId::ZhHk, true) => ("主題", "清空", "強制結束", "#PF 測試"),
                                (LocaleId::ZhCn, false) => ("主题", "清空", "#HANG", "#PF 测试"),
                                (LocaleId::ZhCn, true) => ("主题", "清空", "强制结束", "#PF 测试"),
                                (LocaleId::JaJp, false) => ("色", "消去", "#HANG", "#PF検証"),
                                (LocaleId::JaJp, true) => ("色", "消去", "強制終了", "#PF検証"),
                                (LocaleId::KoKr, false) => ("테마", "지움", "#HANG", "#PF테스트"),
                                (LocaleId::KoKr, true) => ("테마", "지움", "강제종료", "#PF테스트"),
                                (LocaleId::EnUs, false) => ("Tint", "Clear", "#HANG", "#PF Test"),
                                (LocaleId::EnUs, true) => ("Tint", "Clear", "Kill App", "#PF Test"),
                            };
                            let hang_col = if is_unresp { RgbColor::rgb(0xD9, 0x77, 0x06) } else { RgbColor::rgb(0x47, 0x55, 0x69) };
                            for &(br, lbl, bg_rgb) in &[
                                (theme_r, lbl_t, LiberatePalette::ACCENT_VIOLET),
                                (clear_r, lbl_c, LiberatePalette::PRIMARY),
                                (hang_r, lbl_h, hang_col),
                                (fault_r, lbl_f, LiberatePalette::ALERT_CRIMSON),
                            ] {
                                let hov = is_focused && br.contains_point(self.cursor_x, self.cursor_y);
                                scene.rounded_rect(
                                    br,
                                    6,
                                    RgbaColor::from_rgb(
                                        bg_rgb,
                                        self.surface_alpha(if hov { 240 } else { 195 }, body_a),
                                    ),
                                );
                                let lw = measure_text_width(lbl, 1);
                                scene.text_rgba(
                                    br.x + br.w.saturating_sub(lw) / 2,
                                    br.y + 4,
                                    1,
                                    lbl,
                                    RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, body_a),
                                );
                            }
                        }
                    }
                    SystemAppId::TextViewer => {
                        let header_r = Rect::new(r.x + 12, r.y + 42, r.w.saturating_sub(24), 28);
                        if header_r.w >= 140 {
                            scene.rounded_rect(
                                header_r,
                                8,
                                RgbaColor::rgba(0x2B, 0x29, 0x4A, self.surface_alpha(205, body_a)),
                            );
                            scene.rounded_border(
                                header_r,
                                8,
                                1,
                                RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, ba(100)),
                            );
                            scene.icon(
                                header_r.x + 10,
                                header_r.y + 7,
                                14,
                                UiIconKind::DocumentText,
                                RgbaColor::from_rgb(LiberatePalette::SECONDARY, body_a),
                            );
                            let vinst = &self.viewers[instance_slot.min(self.viewers.len() - 1)];
                            let vpath = if !vinst.path.is_empty() {
                                vinst.path_str()
                            } else {
                                "(untitled)"
                            };
                            scene.text_rgba(
                                header_r.x + 30,
                                header_r.y + 5,
                                1,
                                vpath,
                                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, body_a),
                            );
                        }

                        let body_box = Rect::new(
                            r.x + 12,
                            r.y + 78,
                            r.w.saturating_sub(24),
                            r.h.saturating_sub(90),
                        );
                        if body_box.w >= 140 && body_box.h >= 60 {
                            scene.rounded_rect(
                                body_box,
                                8,
                                RgbaColor::rgba(0x13, 0x12, 0x24, self.surface_alpha(232, body_a)),
                            );
                            scene.rounded_border(
                                body_box,
                                8,
                                1,
                                RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, ba(95)),
                            );
                            // 左側行號槽位
                            let gutter_w = 34u32;
                            scene.alpha_rect(
                                Rect::new(
                                    body_box.x + gutter_w,
                                    body_box.y + 8,
                                    1,
                                    body_box.h.saturating_sub(16),
                                ),
                                RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, ba(70)),
                            );

                            let lh = line_height_for_scale(1);
                            let row_step = (lh + 4).max(20);
                            let max_rows = (body_box.h.saturating_sub(16) / row_step).max(1) as usize;
                            let text_x = body_box.x + gutter_w + 10;
                            let max_text_w = body_box.w.saturating_sub(gutter_w + 20);
                            let vinst = &self.viewers[instance_slot.min(self.viewers.len() - 1)];
                            let content = vinst.content_str();
                            let scroll_row = vinst.scroll_row;

                            const LINE_NUMS: [&str; 24] = [
                                " 1", " 2", " 3", " 4", " 5", " 6", " 7", " 8", " 9", "10", "11", "12",
                                "13", "14", "15", "16", "17", "18", "19", "20", "21", "22", "23", "24",
                            ];

                            let mut row_i = 0usize;
                            let mut virt_row = 0usize;
                            for (line_idx, raw_line) in content.lines().enumerate() {
                                if row_i >= max_rows {
                                    break;
                                }
                                let mut rem = raw_line;
                                let mut first_seg = true;
                                loop {
                                    if row_i >= max_rows {
                                        break;
                                    }
                                    if rem.is_empty() {
                                        if virt_row >= scroll_row {
                                            let ly = body_box.y + 10 + (row_i as u32) * row_step;
                                            if first_seg && line_idx < LINE_NUMS.len() {
                                                scene.text_mono_rgba(
                                                    body_box.x + 8,
                                                    ly,
                                                    1,
                                                    LINE_NUMS[line_idx],
                                                    RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, ba(130)),
                                                );
                                            }
                                            row_i += 1;
                                        }
                                        virt_row += 1;
                                        break;
                                    }
                                    // 依等寬字元寬度自動折行，避免長文字溢出視窗右邊界
                                    let mut split_at = rem.len();
                                    let mut acc_w = 0u32;
                                    for (byte_i, ch) in rem.char_indices() {
                                        let ch_w = if ch as u32 > 0x02FF { 14 } else { 8 };
                                        if acc_w + ch_w > max_text_w && byte_i > 0 {
                                            split_at = byte_i;
                                            break;
                                        }
                                        acc_w += ch_w;
                                    }
                                    let seg = &rem[..split_at];
                                    if virt_row >= scroll_row {
                                        let ly = body_box.y + 10 + (row_i as u32) * row_step;
                                        if first_seg && line_idx < LINE_NUMS.len() {
                                            scene.text_mono_rgba(
                                                body_box.x + 8,
                                                ly,
                                                1,
                                                LINE_NUMS[line_idx],
                                                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, ba(130)),
                                            );
                                        }
                                        scene.text_mono_rgba(
                                            text_x,
                                            ly,
                                            1,
                                            seg,
                                            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, body_a),
                                        );
                                        row_i += 1;
                                    }
                                    virt_row += 1;
                                    first_seg = false;
                                    if split_at >= rem.len() {
                                        break;
                                    }
                                    rem = &rem[split_at..];
                                }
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
        self.draw_taskbar_workspace_pill(scene, bot_bar);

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

        let search_r = self.taskbar_search_rect();
        if !search_r.is_empty() {
            let s_active = self.search_focus == SearchFocus::Taskbar;
            let s_hov = search_r.contains_point(self.cursor_x, self.cursor_y);
            scene.rounded_rect(
                search_r,
                14,
                RgbaColor::rgba(
                    if s_active { 0x1D } else { 0x12 },
                    if s_active { 0x19 } else { 0x11 },
                    if s_active { 0x38 } else { 0x22 },
                    self.surface_alpha(if s_active { 220 } else { 160 }, 255),
                ),
            );
            scene.rounded_border(
                search_r,
                14,
                1,
                RgbaColor::from_rgb(
                    if s_active || s_hov { LiberatePalette::SECONDARY } else { LiberatePalette::SURFACE_MIST },
                    if s_active { 220 } else if s_hov { 130 } else { 44 },
                ),
            );
            scene.icon(
                search_r.x + 12,
                search_r.y + (search_r.h - 14) / 2,
                14,
                UiIconKind::SearchGlass,
                RgbaColor::from_rgb(
                    if s_active { LiberatePalette::SECONDARY } else { LiberatePalette::SURFACE_MIST },
                    225,
                ),
            );
            let show_query = s_active && !self.search_display_cache.is_empty();
            let raw_lbl = if show_query {
                self.search_display_cache.as_str()
            } else {
                tr(loc, TextKey::SearchPlaceholder)
            };
            let max_tw = search_r.w.saturating_sub(42);
            let clipped = Self::truncate_desktop_label(raw_lbl, max_tw);
            let text_x = search_r.x + 32;
            let text_y = search_r.y + (search_r.h.saturating_sub(lh)) / 2;
            scene.text(
                text_x,
                text_y,
                1,
                clipped,
                if show_query { LiberatePalette::PURE_WHITE } else { LiberatePalette::SURFACE_MIST },
            );
            if s_active {
                let caret_x = text_x + if show_query { measure_text_width(clipped, 1) + 2 } else { 0 };
                if caret_x + 2 < search_r.right().saturating_sub(6) {
                    scene.alpha_rect(
                        Rect::new(caret_x, text_y + 1, 2, lh.saturating_sub(2).max(10)),
                        RgbaColor::from_rgb(LiberatePalette::SECONDARY, 235),
                    );
                }
            }
        }

        let mut tx = if search_r.is_empty() {
            start_r.right() + 14
        } else {
            search_r.right() + 14
        };
        let focused_app = self.focused_window().map(|w| w.app);
        let (tb_items, tb_len) = self.taskbar_items();
        let active_drag = self.dragging_taskbar.filter(|d| d.moved);
        let mut dragged_overlay: Option<(SystemAppId, Rect)> = None;

        let ws_r = self.taskbar_workspace_pill_rect();
        let right_lim = if ws_r.is_empty() {
            bot_bar.right()
        } else {
            ws_r.x.saturating_sub(8)
        };
        for (idx, &app) in tb_items[..tb_len].iter().enumerate() {
            let title = tr(loc, app.title_key());
            let pill_w = measure_text_width(title, 1) + 44;
            if tx + pill_w + 12 >= right_lim {
                break;
            }
            let pr = Rect::new(tx, bot_bar.y + 5, pill_w, bot_bar.h - 10);
            if let Some(d) = active_drag {
                if d.app == app {
                    // 原位顯示淡紫插槽提示，拖曳中膠囊於最後浮層跟隨游標
                    scene.rounded_rect(
                        pr,
                        9,
                        RgbaColor::rgba(0x4A, 0x3E, 0x7A, self.surface_alpha(72, 255)),
                    );
                    let min_dx = search_r.right() + 10;
                    let max_dx = bot_bar.right().saturating_sub(pill_w + 10);
                    let float_x = (d.cur_x - d.grab_dx).clamp(min_dx as i32, max_dx.max(min_dx) as i32) as u32;
                    dragged_overlay = Some((app, Rect::new(float_x, pr.y.saturating_sub(2), pill_w, pr.h)));
                    tx += pill_w + 8;
                    continue;
                }
            }

            let win_count = self.window_count_for_app(app);
            let is_open = win_count > 0;
            let is_focused = !self.all_apps_open && focused_app == Some(app);
            let is_pinned = self.is_app_pinned(app);
            let p_jp = JellyBtnId::taskbar_pill(idx)
                .map(|id| self.jelly_params(id))
                .unwrap_or(JellyParams::IDENTITY);
            let p_hov = p_jp.scale_permille > 1005 || self.taskbar_preview_app == Some(app);

            if win_count >= 2 {
                let stack_r = Rect::new(pr.x + 4, pr.y.saturating_sub(1), pr.w, pr.h);
                scene.rounded_rect(
                    stack_r,
                    9,
                    RgbaColor::rgba(0x46, 0x3A, 0x7D, self.surface_alpha(132, 255)),
                );
                scene.rounded_border(
                    stack_r,
                    9,
                    1,
                    RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 105),
                );
            }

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
                        if p_hov { 0x3D } else if !is_pinned { 0x34 } else { 0x2C },
                        if p_hov { 0x3A } else if !is_pinned { 0x2E } else { 0x2B },
                        if p_hov { 0x66 } else if !is_pinned { 0x5C } else { 0x4B },
                        self.surface_alpha(if p_hov { 156 } else { 126 }, 255),
                    ),
                    p_jp,
                );
                if p_hov || !is_pinned {
                    scene.jelly_rounded_border(
                        pr,
                        9,
                        1,
                        RgbaColor::from_rgb(
                            if !is_pinned { LiberatePalette::ACCENT_VIOLET } else { LiberatePalette::SURFACE_MIST },
                            if p_hov { 118 } else { 78 },
                        ),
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

            if win_count >= 2 {
                let seg_c = if is_focused {
                    LiberatePalette::SECONDARY
                } else {
                    LiberatePalette::SURFACE_MIST
                };
                scene.rounded_rect(
                    Rect::new(pr.x + pill_w / 2 - 12, bot_bar.bottom() - 4, 10, 3),
                    1,
                    RgbaColor::from_rgb(seg_c, 255),
                );
                scene.rounded_rect(
                    Rect::new(pr.x + pill_w / 2 + 2, bot_bar.bottom() - 4, 10, 3),
                    1,
                    RgbaColor::from_rgb(seg_c, 215),
                );
                const WIN_CNT_LABELS: [&str; 18] = [
                    "2", "3", "4", "5", "6", "7", "8", "9", "10",
                    "11", "12", "13", "14", "15", "16", "17", "18", "19",
                ];
                let cnt_lbl = if win_count <= 19 {
                    WIN_CNT_LABELS[win_count - 2]
                } else {
                    "20+"
                };
                let cnt_tw = measure_text_width(cnt_lbl, 1);
                let bw = (cnt_tw + 8).max(14);
                let badge_r = Rect::new(pr.right().saturating_sub(bw), pr.y.saturating_sub(2), bw, 14);
                scene.rounded_rect(
                    badge_r,
                    7,
                    RgbaColor::from_rgb(LiberatePalette::SECONDARY, 245),
                );
                let badge_tx = badge_r.x + (bw.saturating_sub(cnt_tw)) / 2;
                scene.text(
                    badge_tx,
                    badge_r.y.saturating_sub(1),
                    1,
                    cnt_lbl,
                    LiberatePalette::DEEP_CANVAS,
                );
            } else if is_focused {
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

        // 浮層繪製拖曳中之工作列膠囊
        if let Some((drag_app, dr)) = dragged_overlay {
            let title = tr(loc, drag_app.title_key());
            scene.rounded_rect(
                dr,
                9,
                RgbaColor::rgba(0x52, 0x42, 0x8F, self.surface_alpha(228, 255)),
            );
            scene.rounded_border(
                dr,
                9,
                1,
                RgbaColor::from_rgb(LiberatePalette::SECONDARY, 220),
            );
            scene.icon(
                dr.x + 11,
                dr.y + (dr.h - 16) / 2,
                16,
                drag_app.icon_kind(),
                RgbaColor::from_rgb(LiberatePalette::SECONDARY, 255),
            );
            scene.text(
                dr.x + 33,
                dr.y + (dr.h.saturating_sub(lh)) / 2,
                1,
                title,
                LiberatePalette::PURE_WHITE,
            );
        }

        // 繪製工作列右鍵選單（釘選／取消釘選／開啟或關閉視窗）
        if let Some(menu) = self.taskbar_ctx_menu {
            let mr = self.taskbar_ctx_menu_rect();
            if !mr.is_empty() {
                if self.vfx.ambient_shadows {
                    scene.rounded_rect(
                        Rect::new(mr.x + 2, mr.y + 4, mr.w, mr.h),
                        10,
                        RgbaColor::rgba(0x06, 0x05, 0x10, 128),
                    );
                }
                scene.rounded_rect(
                    mr,
                    10,
                    RgbaColor::rgba(0x21, 0x1E, 0x3D, self.surface_alpha(236, 255)),
                );
                scene.rounded_border(
                    mr,
                    10,
                    1,
                    RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, 165),
                );
                let wcnt = self.window_count_for_app(menu.app);
                let (l0, l1, l2) = Self::taskbar_ctx_menu_labels(
                    loc,
                    self.is_app_pinned(menu.app),
                    wcnt,
                );
                let item_cnt = self.taskbar_ctx_menu_item_count(menu.app);
                let labels = [l0, l1, l2];
                for (i, lbl) in labels[..item_cnt].iter().enumerate() {
                    let ir = self.taskbar_ctx_menu_item_rect(i);
                    let hov = ir.contains_point(self.cursor_x, self.cursor_y);
                    if hov {
                        scene.rounded_rect(
                            ir,
                            7,
                            RgbaColor::rgba(0x63, 0x4F, 0xA2, self.surface_alpha(195, 255)),
                        );
                    }
                    scene.text_rgba(
                        ir.x + 11,
                        ir.y + (ir.h.saturating_sub(lh)) / 2,
                        1,
                        lbl,
                        RgbaColor::from_rgb(
                            if hov { LiberatePalette::SECONDARY } else { LiberatePalette::PURE_WHITE },
                            255,
                        ),
                    );
                }
            }
        }
    }

    fn build_taskbar_preview_strip<'a>(&'a self, scene: &mut SceneBuilder<'a>) {
        let Some(app) = self.taskbar_preview_app else {
            return;
        };
        let panel = self.taskbar_preview_panel_rect();
        if panel.is_empty() {
            return;
        }
        let wins = self.open_windows_for_app(app);
        let cnt = wins.len();
        let shown = self.taskbar_preview_visible_limit(cnt);
        if shown == 0 {
            return;
        }
        let loc = self.locale();
        let top_wid = self.focused_window().map(|w| w.window_id).unwrap_or(0);
        let compact_list = cnt > 4;

        scene.rounded_rect(panel, 10, RgbaColor::rgba(0x1B, 0x19, 0x35, 240));
        scene.rounded_border(
            panel,
            10,
            1,
            RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, 175),
        );

        for i in 0..shown {
            let w = wins[i];
            let cr = self.taskbar_preview_card_rect(i);
            let cls_r = self.taskbar_preview_card_close_rect(i);
            let is_hov = cr.contains_point(self.cursor_x, self.cursor_y)
                || self.taskbar_preview_hover_wid == Some(w.window_id);
            let cls_hov = cls_r.contains_point(self.cursor_x, self.cursor_y);
            let is_active = w.window_id == top_wid && !w.minimized;

            scene.rounded_rect(
                cr,
                if compact_list { 6 } else { 8 },
                RgbaColor::rgba(
                    if is_hov { 0x33 } else { 0x24 },
                    if is_hov { 0x2F } else { 0x22 },
                    if is_hov { 0x5E } else { 0x45 },
                    if is_hov { 236 } else { 206 },
                ),
            );
            scene.rounded_border(
                cr,
                if compact_list { 6 } else { 8 },
                1,
                RgbaColor::from_rgb(
                    if is_hov {
                        LiberatePalette::SECONDARY
                    } else if is_active {
                        LiberatePalette::ACCENT_VIOLET
                    } else {
                        LiberatePalette::SURFACE_MIST
                    },
                    if is_hov { 220 } else if is_active { 165 } else { 70 },
                ),
            );

            let inst_idx = w.instance_slot;
            let card_label: &str = match app {
                SystemAppId::Terminal => {
                    self.terminals[inst_idx.min(self.terminals.len() - 1)].cwd_str()
                }
                SystemAppId::Files => {
                    self.files_slots[inst_idx.min(self.files_slots.len() - 1)].cwd_str()
                }
                SystemAppId::TextViewer => {
                    let vp = self.viewers[inst_idx.min(self.viewers.len() - 1)].path_str();
                    if vp.is_empty() {
                        tr(loc, app.title_key())
                    } else {
                        vp.rsplit('/').next().unwrap_or(vp)
                    }
                }
                _ => tr(loc, app.title_key()),
            };

            let max_chars = if compact_list { 22 } else { 16 };
            let mut lbl_end = card_label.len().min(max_chars);
            while lbl_end > 0 && !card_label.is_char_boundary(lbl_end) {
                lbl_end -= 1;
            }

            if compact_list {
                scene.icon(
                    cr.x + 6,
                    cr.y + 6,
                    14,
                    app.icon_kind(),
                    RgbaColor::from_rgb(
                        if is_active { LiberatePalette::SECONDARY } else { LiberatePalette::SURFACE_MIST },
                        245,
                    ),
                );
                scene.text_rgba(
                    cr.x + 25,
                    cr.y + 4,
                    1,
                    &card_label[..lbl_end],
                    RgbaColor::from_rgb(
                        if is_hov { LiberatePalette::SECONDARY } else { LiberatePalette::PURE_WHITE },
                        255,
                    ),
                );
            } else {
                scene.text_rgba(
                    cr.x + 8,
                    cr.y + 5,
                    1,
                    &card_label[..lbl_end],
                    RgbaColor::from_rgb(
                        if is_hov { LiberatePalette::SECONDARY } else { LiberatePalette::PURE_WHITE },
                        255,
                    ),
                );
            }

            scene.rounded_rect(
                cls_r,
                4,
                RgbaColor::from_rgb(
                    if cls_hov { LiberatePalette::ALERT_CRIMSON } else { LiberatePalette::PRIMARY },
                    if cls_hov { 245 } else { 150 },
                ),
            );
            scene.icon(
                cls_r.x + 2,
                cls_r.y + 2,
                14,
                UiIconKind::WinClose,
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 250),
            );

            if !compact_list {
                let thumb = Rect::new(cr.x + 7, cr.y + 27, cr.w.saturating_sub(14), cr.h.saturating_sub(35));
                if thumb.w >= 40 && thumb.h >= 32 {
                    scene.rounded_rect(thumb, 6, RgbaColor::rgba(0x13, 0x12, 0x24, 242));
                    match app {
                        SystemAppId::Sandbox => {
                            if let Some(sinst) = self.sandbox_slots.get(inst_idx) {
                                scene.rgba_surface(
                                    thumb,
                                    USER_WIN_CANVAS_WIDTH as u16,
                                    USER_WIN_CANVAS_HEIGHT as u16,
                                    &sinst.pixels[..],
                                    5,
                                    245,
                                );
                            }
                        }
                        SystemAppId::TextViewer => {
                            let vinst = &self.viewers[inst_idx.min(self.viewers.len() - 1)];
                            let mut ry = thumb.y + 6;
                            for line in vinst.content_str().lines().take(2) {
                                if ry + 14 > thumb.bottom() {
                                    break;
                                }
                                let mut end = line.len().min(18);
                                while end > 0 && !line.is_char_boundary(end) {
                                    end -= 1;
                                }
                                scene.text_rgba(
                                    thumb.x + 8,
                                    ry,
                                    1,
                                    &line[..end],
                                    RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 220),
                                );
                                ry += 16;
                            }
                        }
                        SystemAppId::Terminal => {
                            let tinst = &self.terminals[inst_idx.min(self.terminals.len() - 1)];
                            let total = tinst.line_count();
                            let mut ry = thumb.y + 6;
                            for li in total.saturating_sub(2)..total {
                                if ry + 14 > thumb.bottom() {
                                    break;
                                }
                                if let Some(line) = tinst.line(li) {
                                    let s = line.as_str();
                                    let mut end = s.len().min(18);
                                    while end > 0 && !s.is_char_boundary(end) {
                                        end -= 1;
                                    }
                                    scene.text_mono_rgba(
                                        thumb.x + 8,
                                        ry,
                                        1,
                                        &s[..end],
                                        RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 215),
                                    );
                                }
                                ry += 16;
                            }
                        }
                        _ => {
                            scene.rounded_rect(
                                Rect::new(thumb.x + 8, thumb.y + 8, 28, thumb.h.saturating_sub(16)),
                                4,
                                RgbaColor::rgba(0x2A, 0x24, 0x52, 215),
                            );
                            scene.rounded_rect(
                                Rect::new(thumb.x + 42, thumb.y + 10, thumb.w.saturating_sub(52), 12),
                                3,
                                RgbaColor::rgba(0x46, 0x3A, 0x7D, 210),
                            );
                        }
                    }
                }
                if is_active {
                    scene.rounded_rect(
                        Rect::new(cr.x + cr.w / 2 - 14, cr.bottom().saturating_sub(4), 28, 3),
                        1,
                        RgbaColor::from_rgb(LiberatePalette::SECONDARY, 255),
                    );
                }
            }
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

        let sr = self.start_menu_search_rect();
        if !sr.is_empty() {
            let hint = tr(loc, TextKey::FindSystemAppsHint);
            let sm_active = self.search_focus == SearchFocus::StartMenu;
            let sm_hov = sr.contains_point(self.cursor_x, self.cursor_y);
            scene.rounded_rect(
                sr,
                16,
                RgbaColor::rgba(
                    if sm_active { 0x22 } else { 0x16 },
                    if sm_active { 0x1E } else { 0x15 },
                    if sm_active { 0x42 } else { 0x2A },
                    self.surface_alpha(if sm_active { 232 } else { 180 }, 255),
                ),
            );
            scene.rounded_border(
                sr,
                16,
                1,
                RgbaColor::from_rgb(
                    if sm_active || sm_hov { LiberatePalette::SECONDARY } else { LiberatePalette::SURFACE_MIST },
                    if sm_active { 230 } else if sm_hov { 140 } else { 65 },
                ),
            );
            scene.icon(
                sr.x + 12,
                sr.y + 9,
                14,
                UiIconKind::SearchGlass,
                RgbaColor::from_rgb(LiberatePalette::SECONDARY, 245),
            );
            let show_q = sm_active && !self.search_display_cache.is_empty();
            let lbl = if show_q {
                Self::truncate_desktop_label(&self.search_display_cache, sr.w.saturating_sub(48))
            } else {
                hint
            };
            scene.text(
                sr.x + 34,
                sr.y + 7,
                1,
                lbl,
                if show_q { LiberatePalette::PURE_WHITE } else { LiberatePalette::SURFACE_MIST },
            );
            if sm_active {
                let cx_pos = sr.x + 34 + if show_q { measure_text_width(lbl, 1) + 2 } else { 0 };
                if cx_pos + 2 < sr.right().saturating_sub(8) {
                    scene.alpha_rect(
                        Rect::new(cx_pos, sr.y + 8, 2, 16),
                        RgbaColor::from_rgb(LiberatePalette::SECONDARY, 235),
                    );
                }
            }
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
        let cards = self.compute_start_menu_cards(x0, w, pad_x, grid_top, grid_h, gap, dx);

        for (card_idx, card) in cards.iter().enumerate() {
            let card_rect = card.card_rect;
            let tint = match card.bucket {
                StartBucketKey::Folder(0) => LiberatePalette::PRIMARY,
                StartBucketKey::Folder(_) => LiberatePalette::STATUS_FOREST,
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

            let is_focused = (card_idx as u8) == self.focused_group;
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

            let hdr_label = card.bucket.header_label(loc);
            let hdr_tx = if card.bucket.is_folder() {
                scene.icon(
                    card_rect.x + 15,
                    card_rect.y + 11,
                    14,
                    UiIconKind::FolderGlyph,
                    RgbaColor::from_rgb(LiberatePalette::SECONDARY, scale_a(235)),
                );
                card_rect.x + 35
            } else {
                card_rect.x + 16
            };
            scene.text_rgba(
                hdr_tx,
                card_rect.y + 10,
                1,
                hdr_label,
                RgbaColor::from_rgb(
                    if is_focused || !card.bucket.is_folder() {
                        LiberatePalette::SECONDARY
                    } else {
                        LiberatePalette::PURE_WHITE
                    },
                    layer_alpha,
                ),
            );
            scene.alpha_rect(
                Rect::new(
                    card_rect.x + 14,
                    card_rect.y + 33,
                    card_rect.w.saturating_sub(28),
                    1,
                ),
                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, scale_a(52)),
            );

            for &(item_kind, row_r) in &card.items {
                let iy = row_r.y + 3;
                match item_kind {
                    StartMenuItemKind::RegistryExternal(ridx) => {
                        let entry = &self.app_registry.entries()[ridx];
                        let r_jp = if self.vfx.hover_jelly {
                            self.jelly.dyn_params(DynJellyKey::StartRegistryApp(ridx))
                        } else {
                            JellyParams::IDENTITY
                        };
                        let hovered = r_jp.scale_permille > 1004 || row_r.contains_point(self.cursor_x, self.cursor_y);
                        if hovered {
                            scene.jelly_rounded_rect(
                                row_r,
                                8,
                                RgbaColor::rgba(0xFF, 0xFF, 0xFF, scale_a(32)),
                                r_jp,
                            );
                            scene.jelly_rounded_border(
                                row_r,
                                8,
                                1,
                                RgbaColor::from_rgb(LiberatePalette::SECONDARY, scale_a(145)),
                                r_jp,
                            );
                        }
                        let ibox = Rect::new(card_rect.x + 16, iy, 26, 26);
                        scene.jelly_rounded_rect(
                            ibox,
                            7,
                            RgbaColor::from_rgb(LiberatePalette::WARM_EARTH, scale_a(235)),
                            r_jp,
                        );
                        let (aix, aiy, aisz) = r_jp.transform_icon(ibox.x + 5, ibox.y + 5, 16);
                        scene.icon(
                            aix,
                            aiy,
                            aisz,
                            entry.icon,
                            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, scale_a(245)),
                        );
                        let (rox, roy) = r_jp.content_offset();
                        scene.text_rgba(
                            ((card_rect.x + 50) as i32 + rox).max(0) as u32,
                            ((iy + 4) as i32 + roy).max(0) as u32,
                            1,
                            entry.display_name(loc),
                            RgbaColor::from_rgb(
                                if hovered {
                                    LiberatePalette::SECONDARY
                                } else {
                                    LiberatePalette::PURE_WHITE
                                },
                                layer_alpha,
                            ),
                        );
                    }
                    StartMenuItemKind::ManualExternal(ext_slot) => {
                        let ext = &self.external_apps[ext_slot];
                        let m_jp = if self.vfx.hover_jelly {
                            self.jelly.dyn_params(DynJellyKey::StartManualApp(ext_slot))
                        } else {
                            JellyParams::IDENTITY
                        };
                        let hovered = m_jp.scale_permille > 1004 || row_r.contains_point(self.cursor_x, self.cursor_y);
                        if hovered {
                            scene.jelly_rounded_rect(
                                row_r,
                                8,
                                RgbaColor::rgba(0xFF, 0xFF, 0xFF, scale_a(32)),
                                m_jp,
                            );
                            scene.jelly_rounded_border(
                                row_r,
                                8,
                                1,
                                RgbaColor::from_rgb(LiberatePalette::SECONDARY, scale_a(145)),
                                m_jp,
                            );
                        }
                        let ibox = Rect::new(card_rect.x + 16, iy, 26, 26);
                        scene.jelly_rounded_rect(
                            ibox,
                            7,
                            RgbaColor::from_rgb(LiberatePalette::WARM_EARTH, scale_a(235)),
                            m_jp,
                        );
                        let (aix, aiy, aisz) = m_jp.transform_icon(ibox.x + 5, ibox.y + 5, 16);
                        scene.icon(
                            aix,
                            aiy,
                            aisz,
                            UiIconKind::DocumentText,
                            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, scale_a(245)),
                        );
                        let (rox, roy) = m_jp.content_offset();
                        scene.text_rgba(
                            ((card_rect.x + 50) as i32 + rox).max(0) as u32,
                            ((iy + 4) as i32 + roy).max(0) as u32,
                            1,
                            ext.name_str(),
                            RgbaColor::from_rgb(
                                if hovered {
                                    LiberatePalette::SECONDARY
                                } else {
                                    LiberatePalette::PURE_WHITE
                                },
                                layer_alpha,
                            ),
                        );
                    }
                    StartMenuItemKind::System(app) => {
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
                        let ibox = Rect::new(card_rect.x + 16, iy, 26, 26);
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
                            ((card_rect.x + 50) as i32 + rox).max(0) as u32,
                            ((iy + 4) as i32 + roy).max(0) as u32,
                            1,
                            tr(loc, app.title_key()),
                            RgbaColor::from_rgb(
                                if i_hov {
                                    LiberatePalette::SECONDARY
                                } else {
                                    LiberatePalette::PURE_WHITE
                                },
                                layer_alpha,
                            ),
                        );
                    }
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

        sh.set_settings_category(SettingsCategory::LanguageRegion, &mut dirty);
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
    fn verify_ci_rule3_touch_pointer_layout_tree_hash_invariant() {
        fn mix_u64(h: &mut u64, v: u64) {
            *h ^= v;
            *h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        fn mix_rect(h: &mut u64, r: Rect) {
            mix_u64(h, r.x as u64);
            mix_u64(h, r.y as u64);
            mix_u64(h, r.w as u64);
            mix_u64(h, r.h as u64);
        }
        fn layout_tree_hash(sh: &LiberateDesktopShell) -> u64 {
            let mut h: u64 = 0xcbf2_9ce4_8422_2325;
            mix_u64(&mut h, sh.layout_policy() as u64);
            mix_u64(&mut h, sh.card_gap_px() as u64);
            mix_rect(&mut h, sh.workspace_usable_rect());
            mix_rect(&mut h, sh.top_menubar_rect());
            mix_rect(&mut h, sh.bottom_taskbar_rect());
            mix_rect(&mut h, sh.start_button_rect());
            mix_rect(&mut h, sh.menubar_liberate_logo_rect());
            mix_rect(&mut h, sh.menubar_input_method_pill_rect());
            mix_rect(&mut h, sh.menubar_clock_dirty_rect());
            for col in 0u16..3 {
                for row in 0u16..3 {
                    mix_rect(&mut h, sh.desktop_slot_rect(col, row));
                }
            }
            for w in &sh.windows {
                mix_rect(&mut h, w.current_display_rect());
                mix_rect(&mut h, LiberateDesktopShell::window_close_rect(w));
                mix_rect(&mut h, LiberateDesktopShell::window_maximize_rect(w));
                mix_rect(&mut h, LiberateDesktopShell::window_minimize_rect(w));
            }
            h
        }

        let surf = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut sh = LiberateDesktopShell::new(
            surf,
            InputModalityMask::POINTER
                .union(InputModalityMask::HW_KEYBOARD)
                .union(InputModalityMask::TOUCH),
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);
        let baseline = layout_tree_hash(&sh);

        for round in 0..12i32 {
            let tx = 860 + (round % 4) * 3;
            let ty = 360 + (round % 3) * 4;
            sh.handle_input(
                InputEventMsg::TouchContact {
                    contact_id: 1,
                    phase: abi::ipc_proto::TouchPhase::Began,
                    x: tx,
                    y: ty,
                },
                &mut dirty,
            );
            assert_eq!(layout_tree_hash(&sh), baseline);
            sh.handle_input(
                InputEventMsg::TouchContact {
                    contact_id: 1,
                    phase: abi::ipc_proto::TouchPhase::Moved,
                    x: tx + 2,
                    y: ty + 2,
                },
                &mut dirty,
            );
            sh.handle_input(
                InputEventMsg::TouchContact {
                    contact_id: 1,
                    phase: abi::ipc_proto::TouchPhase::Ended,
                    x: tx + 2,
                    y: ty + 2,
                },
                &mut dirty,
            );
            assert_eq!(layout_tree_hash(&sh), baseline);

            sh.handle_input(InputEventMsg::PointerMove { x: tx - 20, y: ty - 10 }, &mut dirty);
            sh.handle_input(
                InputEventMsg::PointerButton {
                    button: 0,
                    pressed: true,
                    x: tx - 20,
                    y: ty - 10,
                },
                &mut dirty,
            );
            sh.handle_input(
                InputEventMsg::PointerButton {
                    button: 0,
                    pressed: false,
                    x: tx - 20,
                    y: ty - 10,
                },
                &mut dirty,
            );
            sh.step_animations(16, 150, 150, &mut dirty);
            assert_eq!(layout_tree_hash(&sh), baseline);
        }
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
        shell.handle_input(
            InputEventMsg::PointerButton { button: 0, pressed: false, x: px, y: py },
            &mut dirty,
        );
        assert_eq!(shell.visible_window_count(), 0);
        shell.handle_input(
            InputEventMsg::PointerButton { button: 0, pressed: true, x: px, y: py },
            &mut dirty,
        );
        shell.handle_input(
            InputEventMsg::PointerButton { button: 0, pressed: false, x: px, y: py },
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
        shell.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: false,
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

        // 1. 滑鼠靠近 Start 鍵外側 3px：不應提前拉長或放大；進入內部僅微幅放大無拉扯；向右移出才觸發果凍拉伸
        let sb = shell.start_button_rect();
        shell.handle_input(
            InputEventMsg::PointerMove {
                x: (sb.right() + 3) as i32,
                y: (sb.y + sb.h / 2) as i32,
            },
            &mut dirty,
        );
        assert!(shell.jelly_params(JellyBtnId::StartButton).is_identity());
        shell.handle_input(
            InputEventMsg::PointerMove {
                x: (sb.x + sb.w / 2) as i32,
                y: (sb.y + sb.h / 2) as i32,
            },
            &mut dirty,
        );
        for _ in 0..8 {
            shell.step_animations(16, 150, 150, &mut dirty);
        }
        let jp_start_in = shell.jelly_params(JellyBtnId::StartButton);
        assert!(jp_start_in.scale_permille > 1015);
        assert_eq!(jp_start_in.pull_x, 0);
        shell.handle_input(
            InputEventMsg::PointerMove {
                x: (sb.right() + 3) as i32,
                y: (sb.y + sb.h / 2) as i32,
            },
            &mut dirty,
        );
        for _ in 0..3 {
            shell.step_animations(16, 150, 150, &mut dirty);
        }
        assert!(shell.jelly_params(JellyBtnId::StartButton).pull_x > 0);

        // 2. 桌面第 0 個圖示：進入內部微放大，由下邊緣移出才觸發向下果凍拉扯
        let ic0 = shell.desktop_icon_rect(0);
        shell.handle_input(
            InputEventMsg::PointerMove {
                x: (ic0.x + ic0.w / 2) as i32,
                y: (ic0.bottom() + 2) as i32,
            },
            &mut dirty,
        );
        assert!(shell.jelly_params(JellyBtnId::DesktopIcon0).is_identity());
        shell.handle_input(
            InputEventMsg::PointerMove {
                x: (ic0.x + ic0.w / 2) as i32,
                y: (ic0.y + ic0.h / 2) as i32,
            },
            &mut dirty,
        );
        for _ in 0..8 {
            shell.step_animations(16, 150, 150, &mut dirty);
        }
        assert!(shell.jelly_params(JellyBtnId::DesktopIcon0).scale_permille > 1015);
        assert_eq!(shell.jelly_params(JellyBtnId::DesktopIcon0).pull_y, 0);
        shell.handle_input(
            InputEventMsg::PointerMove {
                x: (ic0.x + ic0.w / 2) as i32,
                y: (ic0.bottom() + 2) as i32,
            },
            &mut dirty,
        );
        for _ in 0..3 {
            shell.step_animations(16, 150, 150, &mut dirty);
        }
        assert!(shell.jelly_params(JellyBtnId::DesktopIcon0).pull_y > 0);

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

        // 3. 視窗右上角「放大」圓鈕：進入微放大、移出右邊緣觸發向右果凍回彈
        let max_r = LiberateDesktopShell::window_maximize_rect(&win);
        shell.handle_input(
            InputEventMsg::PointerMove {
                x: (max_r.x + max_r.w / 2) as i32,
                y: (max_r.y + max_r.h / 2) as i32,
            },
            &mut dirty,
        );
        for _ in 0..8 {
            shell.step_animations(16, 150, 150, &mut dirty);
        }
        assert!(shell.jelly_params(JellyBtnId::WinMaximize).scale_permille > 1015);
        assert_eq!(shell.jelly_params(JellyBtnId::WinMaximize).pull_x, 0);
        shell.handle_input(
            InputEventMsg::PointerMove {
                x: (max_r.right() + 2) as i32,
                y: (max_r.y + max_r.h / 2) as i32,
            },
            &mut dirty,
        );
        for _ in 0..3 {
            shell.step_animations(16, 150, 150, &mut dirty);
        }
        assert!(shell.jelly_params(JellyBtnId::WinMaximize).pull_x > 0);

        // 4. 滑鼠移至「柔和環境陰影」(idx=3) 開關並點擊 -> 手動開啟環境陰影
        let vfx_nav = LiberateDesktopShell::settings_nav_item_rect(&win, SettingsCategory::AppearanceVfx.index());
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
        let shut_item = sh.system_menu_item_rect(6);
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

        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (logo.x + 10) as i32,
                y: (logo.y + 8) as i32,
            },
            &mut dirty,
        );
        let signout_item = sh.system_menu_item_rect(4);
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (signout_item.x + 12) as i32,
                y: (signout_item.y + 10) as i32,
            },
            &mut dirty,
        );
        assert!(sh.is_session_login_active());
        assert_eq!(
            sh.pop_security_action(),
            Some(security_ui::ShellSecurityAction::SignOutToLogin)
        );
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
        assert_eq!(sh.settings_category(), SettingsCategory::AccountsIdentity);

        // 1. 下拉選單直接切換至 English (ALL_LOCALES[2])
        let lang_nav = LiberateDesktopShell::settings_nav_item_rect(&win, SettingsCategory::LanguageRegion.index());
        sh.handle_input(
            InputEventMsg::PointerButton { button: 0, pressed: true, x: (lang_nav.x + 20) as i32, y: (lang_nav.y + 12) as i32 },
            &mut dirty,
        );
        assert_eq!(sh.settings_category(), SettingsCategory::LanguageRegion);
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
        let dt_nav = LiberateDesktopShell::settings_nav_item_rect(&win, SettingsCategory::DateTime.index());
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
        for ci in 0..SettingsCategory::ALL.len() {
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
        let nav2 = LiberateDesktopShell::settings_nav_item_rect(&win, SettingsCategory::AppearanceVfx.index());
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
            let views = shell.build_files_entry_views();
            let layout = build_explorer_layout(
                win_r,
                &ExplorerModel {
                    locale: shell.language_profile().written,
                    cwd: shell.vfs_cwd_str(),
                    entries: &views,
                    selected_idx: shell.vfs_selected_index(),
                    preview_text: shell.vfs_preview_str(),
                    view_mode: shell.files_view_mode(),
                    scroll_offset: 0,
                },
                shell.files_motions[shell.active_files_idx()].drawer_height_px(),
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
        assert_eq!(shell.files_view_mode(), ExplorerViewMode::List);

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


    #[test]
    fn verify_terminal_close_resets_session_and_files_open_uses_text_viewer_without_polluting_terminal() {
                let surf = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut shell = LiberateDesktopShell::new(
            surf,
            InputModalityMask::POINTER.union(InputModalityMask::HW_KEYBOARD),
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);

        // 1. 開啟終端機並輸入一筆指令，確認歷史行數增加
        let term_wid = shell.launch_or_focus_app(SystemAppId::Terminal, &mut dirty);
        assert!(term_wid > 0);
        let base_lines = shell.terminal().line_count();
        let mut custom_line = TermLine::with_tone(TermLineTone::Prompt);
        let _ = core::fmt::Write::write_str(&mut custom_line, "lb@liberate:~$ echo hello");
        shell.terminal_mut_push_line(custom_line);
        assert_eq!(shell.terminal().line_count(), base_lines + 1);

        // 關閉終端機後，應立即重置為乾淨新 Session（舊指令紀錄不復存在）
        assert!(shell.close_window(term_wid, &mut dirty));
        assert_eq!(shell.terminal().line_count(), base_lines);
        for i in 0..shell.terminal().line_count() {
            assert!(!shell.terminal().line(i).unwrap().as_str().contains("echo hello"));
        }

        // 2. 檔案管理雙擊開啟文件 -> 應彈出獨立 TextViewer 視窗，且終端機行數完全不變
        let term_before = shell.terminal().line_count();
        shell.open_text_viewer_with_content(
            "/home/README.txt",
            b"Liberate OS\nSecond line in Text Viewer",
            7,
            &mut dirty,
        );
        assert_eq!(shell.focused_window().unwrap().app, SystemAppId::TextViewer);
        assert_eq!(shell.viewer_path_str(), "/home/README.txt");
        assert!(shell.viewer_content_str().contains("Second line in Text Viewer"));
        assert_eq!(shell.terminal().line_count(), term_before);

        // 驗證 TextViewer 畫面可零崩潰渲染
        let mut scene = SceneBuilder::new(LiberatePalette::DEEP_CANVAS);
        shell.build_scene(&mut scene);
        let _ = &scene;
    }


    #[test]
    fn verify_files_and_terminal_cwd_are_strictly_isolated() {
        let surf = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut shell = LiberateDesktopShell::new(
            surf,
            InputModalityMask::POINTER.union(InputModalityMask::HW_KEYBOARD),
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);

        // 檔案管理切換至 /home，終端機工作目錄必須維持在 "/"
        let entries = [VfsEntrySnapshot::from_name(VfsEntryKind::File, 1, 12, "README.txt")];
        shell.apply_vfs_dir_result("/home", &entries, 3, &mut dirty);
        assert_eq!(shell.vfs_cwd_str(), "/home");
        assert_eq!(shell.terminal().cwd_str(), "/");

        // 終端機切換至 /sys，檔案管理目錄必須維持在 "/home"
        shell.set_terminal_cwd("/sys");
        assert_eq!(shell.terminal().cwd_str(), "/sys");
        assert_eq!(shell.vfs_cwd_str(), "/home");
    }

    #[test]
    fn verify_dynamic_taskbar_tracks_running_apps_pin_unpin_and_drag_reorder() {
        let surf = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut shell = LiberateDesktopShell::new(
            surf,
            InputModalityMask::POINTER.union(InputModalityMask::HW_KEYBOARD),
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);

        // 1. 初始顯示 5 個預設釘選項目（含 Sandbox），不含未開啟的 TextViewer
        let (items0, len0) = shell.taskbar_items();
        assert_eq!(len0, 5);
        assert!(!items0[..len0].contains(&SystemAppId::TextViewer));

        // 2. 打開文字檢視器 -> 動態即時出現於工作列尾端
        shell.open_text_viewer_with_content("/home/README.txt", b"hello", 1, &mut dirty);
        let (items1, len1) = shell.taskbar_items();
        assert_eq!(len1, 6);
        assert_eq!(items1[5], SystemAppId::TextViewer);
        assert!(!shell.taskbar_pill_rect_for_app(SystemAppId::TextViewer).is_empty());

        // 3. 右鍵點擊 TextViewer 膠囊並選擇「釘選至工作列」-> 關閉視窗後依然保留於工作列
        let tv_r = shell.taskbar_pill_rect_for_app(SystemAppId::TextViewer);
        shell.handle_input(
            InputEventMsg::PointerButton {
                button: 1,
                pressed: true,
                x: (tv_r.x + 12) as i32,
                y: (tv_r.y + 10) as i32,
            },
            &mut dirty,
        );
        let pin_item = shell.taskbar_ctx_menu_item_rect(0);
        assert!(!pin_item.is_empty());
        shell.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (pin_item.x + 10) as i32,
                y: (pin_item.y + 10) as i32,
            },
            &mut dirty,
        );
        assert!(shell.is_app_pinned(SystemAppId::TextViewer));

        let tv_wid = shell.focused_window().unwrap().window_id;
        assert!(shell.close_window(tv_wid, &mut dirty));
        let (items2, len2) = shell.taskbar_items();
        assert_eq!(len2, 6);
        assert!(items2[..len2].contains(&SystemAppId::TextViewer));

        // 4. 取消釘選已關閉的 TextViewer -> 即時從工作列消失
        shell.set_app_pinned(SystemAppId::TextViewer, false, &mut dirty);
        let (items3, len3) = shell.taskbar_items();
        assert_eq!(len3, 5);
        assert!(!items3[..len3].contains(&SystemAppId::TextViewer));

        // 5. 滑鼠按住第 0 項 (Files) 拖曳至第 2 項右側 -> 即時重排順序
        let p0 = shell.taskbar_app_pill_rect(0);
        let p2 = shell.taskbar_app_pill_rect(2);
        shell.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (p0.x + 16) as i32,
                y: (p0.y + 10) as i32,
            },
            &mut dirty,
        );
        shell.handle_input(
            InputEventMsg::PointerMove {
                x: (p2.x + p2.w - 4) as i32,
                y: (p2.y + 10) as i32,
            },
            &mut dirty,
        );
        shell.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: false,
                x: (p2.x + p2.w - 4) as i32,
                y: (p2.y + 10) as i32,
            },
            &mut dirty,
        );
        let (items4, _) = shell.taskbar_items();
        assert_eq!(items4[0], SystemAppId::Terminal);
        assert_ne!(items4[0], SystemAppId::Files);
    }


    #[test]
    fn verify_multi_instance_terminal_files_and_text_viewer_isolation() {
        let surf = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut shell = LiberateDesktopShell::new(
            surf,
            InputModalityMask::POINTER.union(InputModalityMask::HW_KEYBOARD),
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);

        let t1 = shell.launch_new_window(SystemAppId::Terminal, &mut dirty);
        let t2 = shell.launch_new_window(SystemAppId::Terminal, &mut dirty);
        assert_ne!(t1, t2);
        assert_eq!(shell.window_count_for_app(SystemAppId::Terminal), 2);

        assert!(shell.focus_window_by_id(t1, &mut dirty));
        shell.set_terminal_cwd("/home");
        assert!(shell.focus_window_by_id(t2, &mut dirty));
        shell.set_terminal_cwd("/sys");

        assert_eq!(shell.terminal_for_window(t1).unwrap().cwd_str(), "/home");
        assert_eq!(shell.terminal_for_window(t2).unwrap().cwd_str(), "/sys");

        let f1 = shell.launch_new_window(SystemAppId::Files, &mut dirty);
        let entries_home = [VfsEntrySnapshot::from_name(VfsEntryKind::File, 1, 16, "README.txt")];
        shell.apply_vfs_dir_result("/home", &entries_home, 2, &mut dirty);

        let f2 = shell.launch_new_window(SystemAppId::Files, &mut dirty);
        let entries_sys = [VfsEntrySnapshot::from_name(VfsEntryKind::File, 1, 32, "os-release")];
        shell.apply_vfs_dir_result("/sys", &entries_sys, 3, &mut dirty);

        assert_ne!(f1, f2);
        assert_eq!(shell.window_count_for_app(SystemAppId::Files), 2);
        assert_eq!(shell.files_cwd_for_window(f1), Some("/home"));
        assert_eq!(shell.files_cwd_for_window(f2), Some("/sys"));

        shell.open_text_viewer_with_content("/home/README.txt", b"Hello README", 4, &mut dirty);
        shell.open_text_viewer_with_content("/sys/os-release", b"NAME=Liberate", 5, &mut dirty);
        assert_eq!(shell.window_count_for_app(SystemAppId::TextViewer), 2);
        let tv_wins = shell.open_windows_for_app(SystemAppId::TextViewer);
        let tv_cnt = tv_wins.len();
        assert_eq!(tv_cnt, 2);
        assert_eq!(shell.viewer_path_for_window(tv_wins[0].window_id), Some("/home/README.txt"));
        assert_eq!(shell.viewer_content_for_window(tv_wins[0].window_id), Some("Hello README"));
        assert_eq!(shell.viewer_path_for_window(tv_wins[1].window_id), Some("/sys/os-release"));
        assert_eq!(shell.viewer_content_for_window(tv_wins[1].window_id), Some("NAME=Liberate"));
    }

    #[test]
    fn verify_win7_aero_peek_taskbar_preview_hover_switch_and_close() {
        let surf = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut shell = LiberateDesktopShell::new(
            surf,
            InputModalityMask::POINTER.union(InputModalityMask::HW_KEYBOARD),
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);

        let t1 = shell.launch_new_window(SystemAppId::Terminal, &mut dirty);
        shell.set_terminal_cwd("/home");
        let t2 = shell.launch_new_window(SystemAppId::Terminal, &mut dirty);
        shell.set_terminal_cwd("/sys");
        assert_eq!(shell.focused_window().unwrap().window_id, t2);

        let pill = shell.taskbar_pill_rect_for_app(SystemAppId::Terminal);
        assert!(!pill.is_empty());
        shell.handle_input(
            InputEventMsg::PointerMove {
                x: (pill.x + 18) as i32,
                y: (pill.y + 10) as i32,
            },
            &mut dirty,
        );
        assert_eq!(shell.taskbar_preview_app(), Some(SystemAppId::Terminal));
        let card0 = shell.taskbar_preview_card_rect(0);
        let card1 = shell.taskbar_preview_card_rect(1);
        assert!(!card0.is_empty() && !card1.is_empty());

        let mut scene = SceneBuilder::new(LiberatePalette::DEEP_CANVAS);
        shell.build_scene(&mut scene);
        assert!(scene.command_count() > 25);

        shell.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (card0.x + 24) as i32,
                y: (card0.y + 40) as i32,
            },
            &mut dirty,
        );
        assert_eq!(shell.focused_window().unwrap().window_id, t1);
        assert_eq!(shell.taskbar_preview_app(), None);
        assert_eq!(shell.terminal().cwd_str(), "/home");

        shell.handle_input(
            InputEventMsg::PointerMove {
                x: (pill.x + 18) as i32,
                y: (pill.y + 10) as i32,
            },
            &mut dirty,
        );
        let cls1 = shell.taskbar_preview_card_close_rect(1);
        assert!(!cls1.is_empty());
        shell.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (cls1.x + 6) as i32,
                y: (cls1.y + 6) as i32,
            },
            &mut dirty,
        );
        assert_eq!(shell.window_count_for_app(SystemAppId::Terminal), 1);
        assert_eq!(shell.focused_window().unwrap().window_id, t1);
    }


    #[test]
    fn verify_many_windows_keep_cursor_and_files_nav_bars_stay_independent() {
        let surf = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut shell = LiberateDesktopShell::new(
            surf,
            InputModalityMask::POINTER.union(InputModalityMask::HW_KEYBOARD),
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);

        // 1. 開啟兩個檔案管理視窗並分別切換至 /home (主目錄) 與 / (本機磁碟)
        let f1 = shell.launch_new_window(SystemAppId::Files, &mut dirty);
        let entries_home = [VfsEntrySnapshot::from_name(VfsEntryKind::File, 1, 16, "README.txt")];
        shell.apply_vfs_dir_result("/home", &entries_home, 2, &mut dirty);
        for _ in 0..15 {
            shell.step_animations(16, 200, 200, &mut dirty);
        }

        let f2 = shell.launch_new_window(SystemAppId::Files, &mut dirty);
        let entries_root = [VfsEntrySnapshot::from_name(VfsEntryKind::Dir, 0, 0, "home")];
        shell.apply_vfs_dir_result("/", &entries_root, 3, &mut dirty);
        for _ in 0..15 {
            shell.step_animations(16, 200, 200, &mut dirty);
        }

        // 切換焦點至 f1 後再渲染，確認兩個視窗各自保留獨立目錄，不互相覆寫導覽列狀態
        assert!(shell.focus_window_by_id(f1, &mut dirty));
        assert_eq!(shell.files_cwd_for_window(f1), Some("/home"));
        assert_eq!(shell.files_cwd_for_window(f2), Some("/"));

        // 2. 繼續開滿 8 個視窗（含未開啟的釘選程式如系統設定／安全中心留在工作列），確認指令數不溢位且釘選項目與游標完整保留
        let _ = shell.launch_new_window(SystemAppId::Files, &mut dirty);
        let _ = shell.launch_new_window(SystemAppId::Files, &mut dirty);
        let _ = shell.launch_new_window(SystemAppId::Terminal, &mut dirty);
        let _ = shell.launch_new_window(SystemAppId::Terminal, &mut dirty);
        shell.open_text_viewer_with_content("/home/README.txt", b"Hello 1", 4, &mut dirty);
        shell.open_text_viewer_with_content("/home/notes.txt", b"Hello 2", 5, &mut dirty);
        assert_eq!(shell.open_window_count(), 8);

        let (tb_items, tb_len) = shell.taskbar_items();
        assert!(tb_items[..tb_len].contains(&SystemAppId::Settings));
        assert!(tb_items[..tb_len].contains(&SystemAppId::Security));

        let mut scene = SceneBuilder::new(LiberatePalette::DEEP_CANVAS);
        shell.build_scene(&mut scene);
        assert!(
            scene.command_count() < services_compositor::MAX_SCENE_CMDS,
            "Scene command buffer overflowed ({} >= {})",
            scene.command_count(),
            services_compositor::MAX_SCENE_CMDS
        );
    }


    #[test]
    fn verify_unbounded_25_windows_compact_preview_and_occlusion_culling() {
        let surf = DisplaySurfaceInfo::desktop_default(1280, 800, 32);
        let mut shell = LiberateDesktopShell::new(
            surf,
            InputModalityMask::POINTER.union(InputModalityMask::HW_KEYBOARD),
        );
        let mut dirty = DirtyRegionSet::new(1280, 800);

        let mut term_ids = Vec::new();
        for i in 0..10 {
            let wid = shell.launch_new_window(SystemAppId::Terminal, &mut dirty);
            assert!(wid > 0);
            if i % 2 == 0 {
                shell.set_terminal_cwd("/home");
            } else {
                shell.set_terminal_cwd("/sys");
            }
            term_ids.push(wid);
        }
        for _ in 0..8 {
            let wid = shell.launch_new_window(SystemAppId::Files, &mut dirty);
            assert!(wid > 0);
        }
        const DOC_PATHS: [&str; 7] = [
            "/home/a.txt", "/home/b.txt", "/home/c.txt", "/home/d.txt",
            "/home/e.txt", "/home/f.txt", "/home/g.txt",
        ];
        for p in DOC_PATHS {
            shell.open_text_viewer_with_content(p, b"Liberate unbounded window content", 10, &mut dirty);
        }
        for _ in 0..20 {
            shell.step_animations(16, 150, 320, &mut dirty);
        }

        assert_eq!(shell.open_window_count(), 25);
        assert_eq!(shell.window_count_for_app(SystemAppId::Terminal), 10);
        assert_eq!(shell.window_count_for_app(SystemAppId::Files), 8);
        assert_eq!(shell.window_count_for_app(SystemAppId::TextViewer), 7);
        assert_eq!(shell.terminal_for_window(term_ids[0]).unwrap().cwd_str(), "/home");
        assert_eq!(shell.terminal_for_window(term_ids[9]).unwrap().cwd_str(), "/sys");

        let pill = shell.taskbar_pill_rect_for_app(SystemAppId::Terminal);
        shell.handle_input(
            InputEventMsg::PointerMove {
                x: (pill.x + 16) as i32,
                y: (pill.y + 10) as i32,
            },
            &mut dirty,
        );
        assert_eq!(shell.taskbar_preview_app(), Some(SystemAppId::Terminal));
        let row8 = shell.taskbar_preview_card_rect(8);
        assert!(!row8.is_empty());
        shell.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (row8.x + 30) as i32,
                y: (row8.y + 10) as i32,
            },
            &mut dirty,
        );
        assert_eq!(shell.focused_window().unwrap().window_id, term_ids[8]);

        let mut floating_scene = SceneBuilder::new(LiberatePalette::DEEP_CANVAS);
        shell.build_scene(&mut floating_scene);
        let floating_cmds = floating_scene.command_count();

        let top_id = shell.focused_window().unwrap().window_id;
        assert!(shell.toggle_maximize_window(top_id, &mut dirty));
        for _ in 0..20 {
            shell.step_animations(16, 150, 320, &mut dirty);
        }

        let mut maximized_scene = SceneBuilder::new(LiberatePalette::DEEP_CANVAS);
        shell.build_scene(&mut maximized_scene);
        let maximized_cmds = maximized_scene.command_count();
        assert!(
            maximized_cmds * 2 < floating_cmds,
            "Occlusion culling must cull all 24 covered windows behind maximized window (max_cmds={}, float_cmds={})",
            maximized_cmds,
            floating_cmds
        );

        let mut cursor_dirty = DirtyRegionSet::new(1280, 800);
        cursor_dirty.mark_dirty(Rect::new(600, 400, 24, 24));
        let mut cursor_scene = SceneBuilder::new(LiberatePalette::DEEP_CANVAS);
        shell.build_scene_dirty(&mut cursor_scene, &cursor_dirty);
        assert!(
            cursor_scene.command_count() <= 16,
            "Dirty-frustum culling should keep cursor-only scene tiny (got {})",
            cursor_scene.command_count()
        );
    }


    #[test]
    fn verify_slice2_dynamic_app_registry_lba_parsing_and_taskbar_persistence_roundtrip() {
        let surf = DisplaySurfaceInfo::desktop_default(1280, 800, 32);
        let mut sh = LiberateDesktopShell::new(
            surf,
            InputModalityMask::POINTER.union(InputModalityMask::HW_KEYBOARD),
        );
        let mut dirty = DirtyRegionSet::new(1280, 800);

        assert_eq!(sh.registered_app_count(), 5);
        assert_eq!(sh.desktop_app_count(), 5);
        assert_eq!(sh.external_app_count(), 0);

        // 1. 模擬從磁碟 /apps/*.lba 動態重載：省略 security.lba、將 terminal 改入 security 分組、並新增 Linux 外部程式
        sh.begin_app_registry_reload();
        assert!(sh.ingest_app_manifest_text(
            "id=liberate.files\npersonality=lb-native\nicon=folder\ngroup=system-tools\ndesktop=true\npinned=true\nmulti_instance=true\n"
        ));
        assert!(sh.ingest_app_manifest_text(
            "id=liberate.terminal\npersonality=lb-native\nicon=terminal\ngroup=security\ndesktop=true\npinned=true\nmulti_instance=true\n"
        ));
        assert!(sh.ingest_app_manifest_text(
            "id=liberate.settings\npersonality=lb-native\nicon=settings\ngroup=system-tools\ndesktop=true\npinned=true\nmulti_instance=false\n"
        ));
        assert!(sh.ingest_app_manifest_text(
            "id=ext.calculator\npersonality=linux\nicon=document\ngroup=standalone\ndesktop=false\npinned=false\nmulti_instance=true\nname.zh-HK=計算機\nname.en-US=Calculator\n"
        ));
        sh.finish_app_registry_reload(&mut dirty);

        assert_eq!(sh.registered_app_count(), 4);
        assert_eq!(sh.desktop_app_count(), 3);
        assert_eq!(sh.external_app_count(), 1);
        let (sec_apps, sec_n) = sh.start_sorted_folder_apps(1);
        assert_eq!(sec_n, 1);
        assert_eq!(sec_apps[0], SystemAppId::Terminal);

        // 2. 驗證 Taskbar 釘選遮罩與自訂拖曳順序匯出與跨實例還原
        sh.set_app_pinned(SystemAppId::Security, false, &mut dirty);
        assert!(sh.reorder_taskbar_item(2, 0, &mut dirty));
        let mask = sh.taskbar_pinned_mask();
        let (ord, ord_len) = sh.taskbar_pinned_order_wire();
        assert_eq!(ord_len, 4);
        assert_eq!(ord[0], SystemAppId::Settings as u8);

        let mut sh2 = LiberateDesktopShell::new(
            surf,
            InputModalityMask::POINTER.union(InputModalityMask::HW_KEYBOARD),
        );
        sh2.apply_taskbar_persistence_state(mask, ord, ord_len, &mut dirty);
        assert!(!sh2.is_app_pinned(SystemAppId::Security));
        let (items2, len2) = sh2.taskbar_items();
        assert_eq!(len2, 4);
        assert_eq!(items2[0], SystemAppId::Settings);
        assert_eq!(items2[1], SystemAppId::Files);
        assert_eq!(items2[2], SystemAppId::Terminal);
    }


    #[test]
    fn verify_win81_per_letter_and_stroke_group_cards_with_vertical_column_flow() {
        let surf = DisplaySurfaceInfo::desktop_default(1280, 800, 32);
        let mut sh = LiberateDesktopShell::new(
            surf,
            InputModalityMask::POINTER.union(InputModalityMask::HW_KEYBOARD),
        );
        let mut dirty = DirtyRegionSet::new(1280, 800);

        sh.begin_app_registry_reload();
        assert!(sh.ingest_app_manifest_text(
            "id=liberate.files\npersonality=lb-native\nicon=folder\ngroup=system-tools\ndesktop=true\npinned=true\nmulti_instance=true\n"
        ));
        assert!(sh.ingest_app_manifest_text(
            "id=liberate.terminal\npersonality=lb-native\nicon=terminal\ngroup=system-tools\ndesktop=true\npinned=true\nmulti_instance=true\n"
        ));
        assert!(sh.ingest_app_manifest_text(
            "id=liberate.settings\npersonality=lb-native\nicon=settings\ngroup=system-tools\ndesktop=true\npinned=true\nmulti_instance=false\n"
        ));
        assert!(sh.ingest_app_manifest_text(
            "id=liberate.security\npersonality=lb-native\nicon=shield\ngroup=security\ndesktop=true\npinned=true\nmulti_instance=false\n"
        ));
        assert!(sh.ingest_app_manifest_text(
            "id=ext.weather\npersonality=linux\ngroup=standalone\ndesktop=false\npinned=false\nname.zh-HK=天氣\nname.en-US=Weather\n"
        ));
        assert!(sh.ingest_app_manifest_text(
            "id=ext.calc\npersonality=linux\ngroup=standalone\ndesktop=false\npinned=false\nname.zh-HK=計算機\nname.en-US=Calculator\n"
        ));
        assert!(sh.ingest_app_manifest_text(
            "id=ext.music\npersonality=linux\ngroup=standalone\ndesktop=false\npinned=false\nname.zh-HK=音樂\nname.en-US=Music\n"
        ));
        assert!(sh.ingest_app_manifest_text(
            "id=ext.alpha\npersonality=linux\ngroup=standalone\ndesktop=false\npinned=false\nname.zh-HK=Alpha\nname.en-US=Alpha\n"
        ));
        assert!(sh.ingest_app_manifest_text(
            "id=ext.camera\npersonality=linux\ngroup=standalone\ndesktop=false\npinned=false\nname.zh-HK=相機\nname.en-US=Camera\n"
        ));
        sh.finish_app_registry_reload(&mut dirty);
        sh.set_all_apps_open(true, &mut dirty);

        // 繁中模式：A -> 4 畫 (天氣) -> 9 畫 (相/計/音) -> 系統工具 -> 安全與防護
        let zh_hdrs = sh.start_menu_group_headers();
        assert_eq!(
            zh_hdrs,
            vec!["A", "4 畫", "9 畫", "系統工具", "安全與防護"]
        );

        // 切換至英文模式：即時改按英文名稱分組，每個首字母獨立成卡，資料夾排在最後
        sh.set_locale(LocaleId::EnUs, &mut dirty);
        let en_hdrs = sh.start_menu_group_headers();
        assert_eq!(
            en_hdrs,
            vec!["A", "C", "M", "W", "System Tools", "Security & Admin"]
        );

        // 驗證多欄垂直流式換欄：6 張卡片於 800px 高度下自動流向第 2 欄
        let cards = sh.compute_start_menu_cards_default();
        assert!(cards.iter().any(|c| c.col_idx == 0));
        assert!(cards.iter().any(|c| c.col_idx >= 1));
    }


    #[test]
    fn verify_slice3_global_menubar_dropdown_scrub_clipboard_and_ipc_hoist() {
        let surf = DisplaySurfaceInfo::desktop_default(1280, 800, 32);
        let mut sh = LiberateDesktopShell::new(
            surf,
            InputModalityMask::POINTER.union(InputModalityMask::HW_KEYBOARD),
        );
        let mut dirty = DirtyRegionSet::new(1280, 800);

        // 1. 開啟文字檢視器 -> 點擊「編輯」(idx 1) 並驗證滑鼠橫掃無縫切換
        sh.open_text_viewer_with_content("/home/README.txt", b"echo hello_liberate", 1, &mut dirty);
        let edit_r = sh.top_menubar_item_rect(1);
        assert!(!edit_r.is_empty());
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (edit_r.x + 10) as i32,
                y: (edit_r.y + 8) as i32,
            },
            &mut dirty,
        );
        assert_eq!(sh.active_top_menu_index(), Some(1));

        let view_r = sh.top_menubar_item_rect(2);
        sh.handle_input(
            InputEventMsg::PointerMove {
                x: (view_r.x + 10) as i32,
                y: (view_r.y + 8) as i32,
            },
            &mut dirty,
        );
        assert_eq!(sh.active_top_menu_index(), Some(2));
        sh.handle_input(
            InputEventMsg::PointerMove {
                x: (edit_r.x + 10) as i32,
                y: (edit_r.y + 8) as i32,
            },
            &mut dirty,
        );
        assert_eq!(sh.active_top_menu_index(), Some(1));

        let copy_r = sh.top_menu_subitem_rect(0);
        assert!(!copy_r.is_empty());
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (copy_r.x + 16) as i32,
                y: (copy_r.y + 10) as i32,
            },
            &mut dirty,
        );
        assert_eq!(sh.active_top_menu_index(), None);
        assert_eq!(sh.clipboard_str(), "echo hello_liberate");

        // 2. 啟動終端機 -> 透過「編輯 → 貼上」將剪貼簿文字貼入終端機輸入列
        let _ = sh.launch_or_focus_app(SystemAppId::Terminal, &mut dirty);
        let edit_r2 = sh.top_menubar_item_rect(1);
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (edit_r2.x + 10) as i32,
                y: (edit_r2.y + 8) as i32,
            },
            &mut dirty,
        );
        let paste_r = sh.top_menu_subitem_rect(1);
        assert!(!paste_r.is_empty());
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (paste_r.x + 16) as i32,
                y: (paste_r.y + 10) as i32,
            },
            &mut dirty,
        );
        assert_eq!(sh.terminal().input_str(), "echo hello_liberate");

        // 3. 驗證外部 App 透過 GlobalMenuBarExport 匯出帶子項目的選單，點擊後產生 IPC GlobalMenuCommandInvoke
        let mut ext_menu = GlobalMenuBarExport::new(
            77,
            AppPersonalityOrigin::LinuxElf64,
            "CodeEdit",
            &[("File", 10), ("Run", 20)],
        );
        assert!(ext_menu.add_subitem(0, MenuSubItem::new(101, "Open...", "Ctrl+O")));
        assert!(ext_menu.add_subitem(0, MenuSubItem::new(102, "Save", "Ctrl+S")));
        assert!(ext_menu.add_subitem(1, MenuSubItem::new(201, "Build", "F7")));
        sh.hoist_window_menu(ext_menu, &mut dirty);

        let ext_run_r = sh.top_menubar_item_rect(1);
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (ext_run_r.x + 10) as i32,
                y: (ext_run_r.y + 8) as i32,
            },
            &mut dirty,
        );
        let build_r = sh.top_menu_subitem_rect(0);
        assert!(!build_r.is_empty());
        let mut scene = SceneBuilder::new(LiberatePalette::DEEP_CANVAS);
        sh.build_scene(&mut scene);
        assert!(scene.command_count() > 20);

        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (build_r.x + 12) as i32,
                y: (build_r.y + 10) as i32,
            },
            &mut dirty,
        );
        assert_eq!(
            sh.take_pending_menu_command(),
            Some(GlobalMenuCommandInvoke {
                window_id: 77,
                command_id: 201,
            })
        );
    }


    #[test]
    fn verify_step15c2_four_button_sandbox_toolbar_layout() {
        let win = Rect::new(80, 60, 420, 310);
        let (t, c, h, f) = LiberateDesktopShell::sandbox_toolbar_btn_rects(win);
        assert!(t.x > win.x && t.right() < c.x);
        assert!(c.right() < h.x);
        assert!(h.right() < f.x);
        assert!(f.right() <= win.right());
    }

    #[test]
    fn verify_step15c3_lba_exec_format_distro_and_sandbox_key_routing() {
        let raw = "id=ext.arch-paint
personality=linux
exec=/apps/bin/sandbox-canvas.elf
format=elf64
distro=arch
icon=sandbox
group=standalone
desktop=false
pinned=false
multi_instance=true
name.en-US=Arch Paint
";
        let ent = AppRegistryEntry::parse_lba_manifest(raw).expect("parse extended .lba");
        assert_eq!(ent.exec_path_str(), "/apps/bin/sandbox-canvas.elf");
        assert_eq!(ent.format_hint, Some(abi::ipc_proto::BinaryFormatKind::Elf64));
        assert_eq!(ent.distro, abi::ipc_proto::LinuxDistroFlavor::Arch);

        let surf = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut shell = LiberateDesktopShell::new(
            surf,
            InputModalityMask::POINTER.union(InputModalityMask::HW_KEYBOARD),
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);
        let wid = shell.launch_external_sandbox_with_manifest(
            ent.origin,
            ent.exec_path_str(),
            ent.format_hint,
            ent.distro,
            &mut dirty,
        );
        let spawns = shell.take_pending_sandbox_spawns();
        assert_eq!(spawns.len(), 1);
        assert_eq!(spawns[0].window_id, wid);
        assert_eq!(spawns[0].exec_path_str(), "/apps/bin/sandbox-canvas.elf");
        assert_eq!(spawns[0].distro, abi::ipc_proto::LinuxDistroFlavor::Arch);

        shell.handle_input(
            InputEventMsg::KeyInput {
                keycode: 46,
                modifiers: 0x02,
                pressed: true,
            },
            &mut dirty,
        );
        let keys = shell.take_pending_sandbox_keys();
        assert_eq!(keys, alloc::vec![(wid, 46, 0x02, true)]);
        let seq_before = shell.clipboard_seq();
        shell.set_clipboard("Hello Sandbox");
        assert!(shell.clipboard_seq() > seq_before);
    }

    #[test]
    fn verify_step23a_desktop_ime_compose_ctrl_space_and_popup() {
        let surf = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut shell = LiberateDesktopShell::new(
            surf,
            InputModalityMask::POINTER.union(InputModalityMask::HW_KEYBOARD),
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);
        let wid = shell.launch_external_sandbox_with_manifest(
            abi::ipc_proto::AppPersonalityOrigin::NativeLiberate,
            "/apps/bin/note-pad.elf",
            Some(abi::ipc_proto::BinaryFormatKind::Elf64),
            abi::ipc_proto::LinuxDistroFlavor::Ubuntu,
            &mut dirty,
        );
        let _ = shell.take_pending_sandbox_spawns();

        shell.set_input_method(InputMethodId::Quick, &mut dirty);
        shell.set_sandbox_ime_spot(wid, 48, 36);
        for kc in [35u16, 23u16] {
            shell.handle_input(InputEventMsg::KeyInput { keycode: kc, modifiers: 0, pressed: true }, &mut dirty);
        }
        assert_eq!(shell.ime_engine().preedit_str(), "竹戈");
        assert_eq!(shell.ime_engine().candidate_at(0), Some("我"));
        assert!(!shell.ime_candidate_popup_rect().is_empty());
        assert!(shell.take_pending_sandbox_keys().is_empty());
        let pre_msgs = shell.take_pending_sandbox_preedit();
        assert_eq!(pre_msgs.last().map(|p| p.1.as_str()), Some("竹戈"));

        shell.handle_input(InputEventMsg::KeyInput { keycode: 2, modifiers: 0, pressed: true }, &mut dirty);
        let ime_commits = shell.take_pending_sandbox_ime();
        assert_eq!(ime_commits, alloc::vec![(wid, alloc::string::String::from("我"))]);
        assert!(!shell.ime_engine().is_composing());
        assert!(shell.ime_candidate_popup_rect().is_empty());
        assert!(shell.drain_pending_menu_commands().is_empty());

        shell.handle_input(InputEventMsg::KeyInput { keycode: 57, modifiers: 0x02, pressed: true }, &mut dirty);
        assert_eq!(shell.input_method(), InputMethodId::Cangjie);

        shell.set_input_method(InputMethodId::Korean2Set, &mut dirty);
        for kc in [34u16, 37, 31, 19, 50, 33, 57] {
            shell.handle_input(InputEventMsg::KeyInput { keycode: kc, modifiers: 0, pressed: true }, &mut dirty);
        }
        let ko_joined: alloc::string::String = shell
            .take_pending_sandbox_ime()
            .into_iter()
            .map(|(_, s)| s)
            .collect();
        assert_eq!(ko_joined, "한글");

        shell.set_input_method(InputMethodId::Abc, &mut dirty);
        shell.handle_input(InputEventMsg::KeyInput { keycode: 30, modifiers: 0, pressed: true }, &mut dirty);
        assert_eq!(shell.take_pending_sandbox_keys(), alloc::vec![(wid, 30, 0, true)]);
    }


    #[test]
    fn verify_step24_desktop_11_ime_modes_and_script_switches() {
        let surf = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut shell = LiberateDesktopShell::new(
            surf,
            InputModalityMask::POINTER.union(InputModalityMask::HW_KEYBOARD),
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);
        let wid = shell.launch_external_sandbox_with_manifest(
            abi::ipc_proto::AppPersonalityOrigin::NativeLiberate,
            "/apps/bin/note-pad.elf",
            Some(abi::ipc_proto::BinaryFormatKind::Elf64),
            abi::ipc_proto::LinuxDistroFlavor::Ubuntu,
            &mut dirty,
        );
        let _ = shell.take_pending_sandbox_spawns();

        // 全部 11 套輸入法均可同時啟用且下拉選單唔會溢出 1024x768 畫面
        shell.set_enabled_ime_mask(InputMethodId::all_valid_mask(), &mut dirty);
        assert_eq!(shell.enabled_input_methods().1, 11);
        let dd = shell.ime_menu_dropdown_rect();
        assert!(dd.bottom() < 768, "11-item IME dropdown must fit vertically");

        // 切簡體語系自動切 ZhScript::Simp，漢語拼音輸入 zhongguo -> 中国
        shell.set_locale(LocaleId::ZhCn, &mut dirty);
        assert_eq!(shell.zh_script(), services_i18n::ZhScript::Simp);
        shell.set_input_method(InputMethodId::Pinyin, &mut dirty);
        for kc in [44u16, 35, 24, 49, 34, 34, 22, 24, 57] {
            shell.handle_input(InputEventMsg::KeyInput { keycode: kc, modifiers: 0, pressed: true }, &mut dirty);
        }
        assert_eq!(shell.take_pending_sandbox_ime(), alloc::vec![(wid, alloc::string::String::from("中国"))]);

        // 大千注音 su3 + Space -> 你
        shell.set_input_method(InputMethodId::Zhuyin, &mut dirty);
        for kc in [31u16, 22, 4, 57] {
            shell.handle_input(InputEventMsg::KeyInput { keycode: kc, modifiers: 0, pressed: true }, &mut dirty);
        }
        assert_eq!(shell.take_pending_sandbox_ime(), alloc::vec![(wid, alloc::string::String::from("你"))]);
    }


    #[test]
    fn verify_step25c_login_overlay_vs_mdm_settings_accounts_and_security_center_scene() {
        use crate::security_ui::{ShellAccountEntry, ShellSecurityAction};
        use abi::ipc_proto::CipherSuiteId;

        let surf = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut sh = LiberateDesktopShell::new(
            surf,
            InputModalityMask::POINTER.union(InputModalityMask::HW_KEYBOARD),
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);

        let mut admin = ShellAccountEntry::default_admin_placeholder();
        admin.password_required = true;
        sh.security_ui_mut()
            .sync_accounts_snapshot(&[admin], admin.principal_id);

        // 1) 開啟使用者登入遮罩：驗證背景 Start 按鈕點擊被攔截，且密碼輸入送出 AttemptSessionLogin
        sh.activate_session_login_overlay(Some("admin"), &mut dirty);
        sh.lock_power.dismiss_slide_curtain();
        assert!(sh.is_session_login_active());
        let sb_rect = sh.start_button_rect();
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (sb_rect.x + 8) as i32,
                y: (sb_rect.y + 8) as i32,
            },
            &mut dirty,
        );
        assert!(!sh.is_all_apps_open(), "login overlay must block desktop taskbar clicks");

        let mut login_scene = SceneBuilder::new(LiberatePalette::PRIMARY);
        sh.build_scene(&mut login_scene);
        assert!(login_scene.command_count() > 12);

        // MdmRemoteLock 優先級高於一般帳戶登入畫面
        sh.set_trusted_overlay(
            TrustedOverlayMsg::new(TrustedOverlayKind::MdmRemoteLock, true, 5, "MDM LOCK"),
            &mut dirty,
        );
        assert!(!sh.handle_input(
            InputEventMsg::KeyInput { keycode: 2, modifiers: 0, pressed: true },
            &mut dirty,
        ));
        sh.set_trusted_overlay(TrustedOverlayMsg::none(), &mut dirty);

        // 輸入密碼 "1" 並按 Enter 送出解封請求
        sh.handle_input(
            InputEventMsg::KeyInput { keycode: 2, modifiers: 0, pressed: true },
            &mut dirty,
        );
        sh.handle_input(
            InputEventMsg::KeyInput { keycode: 28, modifiers: 0, pressed: true },
            &mut dirty,
        );
        assert!(matches!(
            sh.pop_security_action(),
            Some(ShellSecurityAction::AttemptSessionLogin { .. })
        ));
        sh.security_ui_mut().notify_login_succeeded(admin.principal_id);
        assert!(!sh.is_session_login_active());

        // 2) 開啟「系統設定」：驗證預設直接落在最頂部第 1 分頁（索引 0：帳戶與 Liberate ID）並點擊「登入」彈出瀏覽器視窗
        sh.launch_or_focus_app(SystemAppId::Settings, &mut dirty);
        sh.step_animations(500, 260, 500, &mut dirty);
        assert_eq!(SettingsCategory::AccountsIdentity.index(), 0);
        assert_eq!(sh.settings_category(), SettingsCategory::AccountsIdentity);
        let set_win = sh
            .windows
            .iter()
            .find(|w| w.open && w.app == SystemAppId::Settings)
            .copied()
            .expect("settings window");
        let (cx, cw) = LiberateDesktopShell::settings_content_bounds_for(set_win.current_display_rect());
        let cta = crate::security_ui::SecurityAndIdentityUi::settings_hero_cta_btn_rect(
            cx,
            cw,
            set_win.current_display_rect().y,
        );
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (cta.x + 12) as i32,
                y: (cta.y + 10) as i32,
            },
            &mut dirty,
        );
        assert!(sh.security_ui().is_account_modal_open());
        let mut modal_scene = SceneBuilder::new(LiberatePalette::PRIMARY);
        sh.build_scene(&mut modal_scene);
        assert!(modal_scene.command_count() > 35);
        sh.handle_input(
            InputEventMsg::KeyInput { keycode: 1, modifiers: 0, pressed: true },
            &mut dirty,
        );
        assert!(!sh.security_ui().is_account_modal_open());

        // 3) 開啟「安全中心 (security.lba)」：驗證快速防毒掃描，以及點擊 Checklist 自動跳轉至「系統設定」對應分頁
        let _ = CipherSuiteId::CUSTOM_SLOT_0;
        sh.launch_or_focus_app(SystemAppId::Security, &mut dirty);
        sh.step_animations(500, 260, 500, &mut dirty);
        let sec_win = sh
            .windows
            .iter()
            .find(|w| w.open && w.app == SystemAppId::Security)
            .copied()
            .expect("security window");
        let scan_btn = crate::security_ui::SecurityAndIdentityUi::security_quick_scan_btn_rect(
            sec_win.current_display_rect(),
        );
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (scan_btn.x + 12) as i32,
                y: (scan_btn.y + 10) as i32,
            },
            &mut dirty,
        );
        assert_eq!(
            sh.pop_security_action(),
            Some(ShellSecurityAction::RunDefenderQuickScan)
        );
        let mut sec_scene = SceneBuilder::new(LiberatePalette::PRIMARY);
        sh.build_scene(&mut sec_scene);
        assert!(sec_scene.command_count() > 30);

        // 點擊 Checklist 第 2 列「防火牆與網絡保護」-> 自動開啟並跳轉至「系統設定 -> 隱私與權限」
        let fw_row = crate::security_ui::SecurityAndIdentityUi::security_checklist_row_rect(
            sec_win.current_display_rect(),
            2,
        );
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (fw_row.x + 24) as i32,
                y: (fw_row.y + 12) as i32,
            },
            &mut dirty,
        );
        assert_eq!(
            sh.focused_window().map(|w| w.app),
            Some(SystemAppId::Settings)
        );
        assert_eq!(sh.settings_category(), SettingsCategory::PrivacyPermissions);
    }


    #[test]
    fn verify_step25d_developer_mode_hidden_by_default_terminal_masked_auth_and_panel() {
        use crate::security_ui::{SecurityAndIdentityUi, ShellAccountEntry, ShellSecurityAction};
        use crate::terminal::VfsShellOp;

        let surf = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut sh = LiberateDesktopShell::new(
            surf,
            InputModalityMask::POINTER.union(InputModalityMask::HW_KEYBOARD),
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);

        assert!(!sh.is_developer_mode_enabled());
        sh.launch_or_focus_app(SystemAppId::Settings, &mut dirty);
        sh.step_animations(500, 260, 500, &mut dirty);
        let sw = sh.focused_window().copied().expect("settings");
        let nav6 = LiberateDesktopShell::settings_nav_item_rect(&sw, SettingsCategory::DeveloperMode.index());
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (nav6.x + 16) as i32,
                y: (nav6.y + 10) as i32,
            },
            &mut dirty,
        );
        assert_ne!(sh.settings_category(), SettingsCategory::DeveloperMode);

        // 經由真實鍵盤 scancode 輸入 "dev-mode" 並按 Enter
        sh.launch_or_focus_app(SystemAppId::Terminal, &mut dirty);
        sh.step_animations(500, 260, 500, &mut dirty);
        for kc in [32u16, 18, 47, 12, 50, 24, 32, 18, 28] {
            sh.handle_input(
                InputEventMsg::KeyInput { keycode: kc, modifiers: 0, pressed: true },
                &mut dirty,
            );
        }
        assert!(sh.terminal().is_secret_prompt_active());
        assert_eq!(sh.terminal().prompt_prefix(), "Password: ");

        // 輸入密碼 "2525"：畫面僅顯示 "****"，input_str() 維持空字串防止明文外洩
        for kc in [3u16, 6, 3, 6] {
            sh.handle_input(
                InputEventMsg::KeyInput { keycode: kc, modifiers: 0, pressed: true },
                &mut dirty,
            );
        }
        assert_eq!(sh.terminal().display_input_str(), "****");
        assert_eq!(sh.terminal().input_str(), "");
        sh.handle_input(
            InputEventMsg::KeyInput { keycode: 28, modifiers: 0, pressed: true },
            &mut dirty,
        );
        assert!(!sh.terminal().is_secret_prompt_active());
        let req = sh.take_pending_vfs_request().expect("dev-mode-enable req");
        assert_eq!(req.op, VfsShellOp::IdentityCmdTerm);
        assert_eq!(req.path_str(), "dev-mode-enable");
        assert_eq!(req.data_bytes(), b"2525");

        let mut admin = ShellAccountEntry::default_admin_placeholder();
        admin.developer_mode = true;
        sh.security_ui_mut().sync_accounts_snapshot(&[admin], admin.principal_id);
        assert!(sh.is_developer_mode_enabled());
        sh.launch_or_focus_app(SystemAppId::Settings, &mut dirty);
        sh.step_animations(500, 260, 500, &mut dirty);
        let sw2 = sh.focused_window().copied().expect("settings");
        let nav6_on = LiberateDesktopShell::settings_nav_item_rect(&sw2, SettingsCategory::DeveloperMode.index());
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (nav6_on.x + 16) as i32,
                y: (nav6_on.y + 10) as i32,
            },
            &mut dirty,
        );
        assert_eq!(sh.settings_category(), SettingsCategory::DeveloperMode);
        let mut sc = SceneBuilder::new(LiberatePalette::PRIMARY);
        sh.build_scene(&mut sc);
        assert!(sc.command_count() > 35);

        let (cx, cw) = LiberateDesktopShell::settings_content_bounds_for(sw2.current_display_rect());
        let off_btn = SecurityAndIdentityUi::dev_bottom_btn_rect(cx, cw, sw2.current_display_rect().y, 1);
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (off_btn.x + 12) as i32,
                y: (off_btn.y + 10) as i32,
            },
            &mut dirty,
        );
        assert_eq!(sh.pop_security_action(), Some(ShellSecurityAction::DisableDeveloperMode));
    }


    #[test]
    fn verify_step26c3_terminal_soft_wrap_ranges_long_input_and_output() {
        let sample = "cloud-backup https://10.0.2.2:8443/backup/profile.bin 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let mut ranges = [(0u16, 0u16); 16];
        let n = wrap_mono_text_ranges(sample, 160, 240, &mut ranges);
        assert!(n >= 3, "long command must soft-wrap into multiple visual rows");
        let mut reconstructed = [0u8; 256];
        let mut pos = 0usize;
        for &(s, e) in &ranges[..n] {
            let seg = &sample[s as usize..e as usize];
            reconstructed[pos..pos + seg.len()].copy_from_slice(seg.as_bytes());
            pos += seg.len();
        }
        assert_eq!(&reconstructed[..pos], sample.as_bytes());
    }

    #[test]
    fn verify_step27a1_shell_dynamic_files_clipboard_ext_apps_and_terminal_scrollback() {
        let surface = DisplaySurfaceInfo::desktop_default(1280, 800, 32);
        let modalities = InputModalityMask::POINTER.union(InputModalityMask::HW_KEYBOARD);
        let mut shell = LiberateDesktopShell::new(surface, modalities);
        let mut dirty = DirtyRegionSet::new(1280, 800);

        let many: Vec<VfsEntrySnapshot> = (0..80usize)
            .map(|i| {
                let nm = alloc::format!("file-{:03}-with-a-fairly-long-name.txt", i);
                VfsEntrySnapshot::from_name(VfsEntryKind::File, 0, (i * 100) as u32, &nm)
            })
            .collect();
        shell.apply_vfs_dir_result("/Users/kenny/Documents", &many, 1, &mut dirty);
        assert_eq!(shell.vfs_entries_slice().len(), 80);
        assert_eq!(shell.vfs_entries_slice()[79].name_str(), "file-079-with-a-fairly-long-name.txt");

        let big_preview = "P".repeat(32 * 1024);
        shell.apply_vfs_file_result("/Users/kenny/big.txt", big_preview.as_bytes(), 2, &mut dirty);
        assert_eq!(shell.vfs_preview_str().len(), 32 * 1024);

        for i in 0..30u16 {
            let nm = alloc::format!("ExternalApp-{:02}-CrossPlatform", i);
            assert!(shell.register_installed_app(
                1000 + i,
                AppPersonalityOrigin::NativeLiberate,
                &nm,
                &mut dirty,
            ));
        }
        assert_eq!(shell.installed_external_app_count(), 30);
        assert_eq!(shell.start_sorted_standalone_ext_indices().len(), 30);

        let big_clip = "CLIP-".repeat(12_000);
        shell.set_clipboard(&big_clip);
        assert_eq!(shell.clipboard_str().len(), big_clip.len());

        let _ = shell.launch_or_focus_app(SystemAppId::Terminal, &mut dirty);
        for i in 0..320usize {
            let mut l = TermLine::with_tone(TermLineTone::Normal);
            let _ = core::fmt::Write::write_fmt(&mut l, format_args!("row-{:03}-{}", i, "Z".repeat(90)));
            shell.terminal_mut_push_line(l);
        }
        let mut scene = SceneBuilder::new(LiberatePalette::DEEP_CANVAS);
        shell.build_scene(&mut scene);
        assert!(shell.terminal().line_count() >= 320);
    }

    #[test]
    fn verify_x2b_wheel_scroll_and_global_context_menu() {
        let surface = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut sh = LiberateDesktopShell::new(
            surface,
            InputModalityMask::POINTER | InputModalityMask::HW_KEYBOARD,
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);

        // 1. 桌面空白處右鍵開啟全局選單 -> ESC 關閉
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 1,
                pressed: true,
                x: 640,
                y: 420,
            },
            &mut dirty,
        );
        assert!(sh.is_global_ctx_menu_open());
        sh.handle_input(
            InputEventMsg::KeyInput {
                keycode: terminal::KEY_ESC,
                modifiers: 0,
                pressed: true,
            },
            &mut dirty,
        );
        assert!(!sh.is_global_ctx_menu_open());

        // 2. 桌面圖示右鍵選單 -> 點擊第 2 項切換工作列釘選狀態
        let app0 = sh.desktop_apps[0];
        let was_pinned = sh.is_app_pinned(app0);
        let ic0 = sh.desktop_icon_rect(0);
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 1,
                pressed: true,
                x: (ic0.x + 12) as i32,
                y: (ic0.y + 12) as i32,
            },
            &mut dirty,
        );
        assert!(sh.is_global_ctx_menu_open());
        let pin_item = sh.global_ctx_menu_item_rect(2);
        assert!(!pin_item.is_empty());
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (pin_item.x + 10) as i32,
                y: (pin_item.y + 8) as i32,
            },
            &mut dirty,
        );
        assert!(!sh.is_global_ctx_menu_open());
        assert_eq!(sh.is_app_pinned(app0), !was_pinned);

        // 3. 工作列空白處右鍵選單
        let tb = sh.bottom_taskbar_rect();
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 1,
                pressed: true,
                x: (tb.right() - 24) as i32,
                y: (tb.y + tb.h / 2) as i32,
            },
            &mut dirty,
        );
        assert!(sh.is_global_ctx_menu_open());
        sh.close_global_ctx_menu(&mut dirty);

        // 4. Files 檔案總管滾輪向下／向上 + 右鍵選單
        sh.launch_or_focus_app(SystemAppId::Files, &mut dirty);
        for _ in 0..10 {
            sh.step_animations(20, 150, 150, &mut dirty);
        }
        let f_idx = sh.active_files_idx();
        sh.files_slots[f_idx].entries.clear();
        for i in 0..40 {
            let name = if i % 2 == 0 { "doc_even.txt" } else { "doc_odd.txt" };
            sh.files_slots[f_idx]
                .entries
                .push(VfsEntrySnapshot::from_name(VfsEntryKind::File, 0, 128, name));
        }
        let fvr = sh.focused_window().unwrap().current_display_rect();
        sh.handle_input(
            InputEventMsg::PointerWheel {
                delta_x: 0,
                delta_y: -2,
                x: (fvr.x + fvr.w / 2) as i32,
                y: (fvr.y + fvr.h / 2) as i32,
            },
            &mut dirty,
        );
        assert!(sh.files_slots[f_idx].scroll_row > 0);
        sh.handle_input(
            InputEventMsg::PointerWheel {
                delta_x: 0,
                delta_y: 5,
                x: (fvr.x + fvr.w / 2) as i32,
                y: (fvr.y + fvr.h / 2) as i32,
            },
            &mut dirty,
        );
        assert_eq!(sh.files_slots[f_idx].scroll_row, 0);
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 1,
                pressed: true,
                x: (fvr.x + fvr.w / 2) as i32,
                y: (fvr.y + fvr.h / 2) as i32,
            },
            &mut dirty,
        );
        assert!(sh.is_global_ctx_menu_open());
        sh.close_global_ctx_menu(&mut dirty);

        // 5. TextViewer 文字檢視器滾輪向下／向上
        sh.launch_or_focus_app(SystemAppId::TextViewer, &mut dirty);
        for _ in 0..10 {
            sh.step_animations(20, 150, 150, &mut dirty);
        }
        let vi = sh.active_viewer_idx();
        let mut big = alloc::string::String::new();
        for _ in 0..50 {
            big.push_str("Liberate OS line content for scroll verification\n");
        }
        sh.viewers[vi].content = big.into_bytes();
        let tvr = sh.focused_window().unwrap().current_display_rect();
        sh.handle_input(
            InputEventMsg::PointerWheel {
                delta_x: 0,
                delta_y: -2,
                x: (tvr.x + tvr.w / 2) as i32,
                y: (tvr.y + tvr.h / 2) as i32,
            },
            &mut dirty,
        );
        assert!(sh.viewers[vi].scroll_row > 0);
        sh.handle_input(
            InputEventMsg::PointerWheel {
                delta_x: 0,
                delta_y: 10,
                x: (tvr.x + tvr.w / 2) as i32,
                y: (tvr.y + tvr.h / 2) as i32,
            },
            &mut dirty,
        );
        assert_eq!(sh.viewers[vi].scroll_row, 0);

        // 6. Start Menu 滾輪處理安全執行（不 panic）
        sh.set_all_apps_open(true, &mut dirty);
        sh.handle_input(
            InputEventMsg::PointerWheel {
                delta_x: 0,
                delta_y: -1,
                x: 400,
                y: 300,
            },
            &mut dirty,
        );
    }

    #[test]
    fn verify_x2c1_window_four_edge_and_corner_dynamic_resize() {
        let surface = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut sh = LiberateDesktopShell::new(
            surface,
            InputModalityMask::POINTER | InputModalityMask::HW_KEYBOARD,
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);

        let wid = sh.launch_or_focus_app(SystemAppId::Terminal, &mut dirty);
        for _ in 0..12 {
            sh.step_animations(20, 150, 150, &mut dirty);
        }
        let r0 = sh.focused_window().unwrap().rect;
        assert_eq!(sh.focused_window().unwrap().window_id, wid);

        // 1. 拖拉右邊緣往右拉闊 80px
        let rx = (r0.right() - 2) as i32;
        let ry = (r0.y + r0.h / 2) as i32;
        sh.handle_input(InputEventMsg::PointerButton { button: 0, pressed: true, x: rx, y: ry }, &mut dirty);
        assert!(sh.is_resizing_window());
        sh.handle_input(InputEventMsg::PointerMove { x: rx + 80, y: ry }, &mut dirty);
        sh.handle_input(InputEventMsg::PointerButton { button: 0, pressed: false, x: rx + 80, y: ry }, &mut dirty);
        assert!(!sh.is_resizing_window());
        let r1 = sh.focused_window().unwrap().rect;
        assert_eq!(r1.x, r0.x);
        assert_eq!(r1.w, r0.w + 80);
        assert_eq!(r1.h, r0.h);

        // 2. 拖拉左邊緣往左拉闊 40px（右邊界維持固定）
        let lx = (r1.x + 2) as i32;
        let ly = (r1.y + r1.h / 2) as i32;
        sh.handle_input(InputEventMsg::PointerButton { button: 0, pressed: true, x: lx, y: ly }, &mut dirty);
        sh.handle_input(InputEventMsg::PointerMove { x: lx - 40, y: ly }, &mut dirty);
        sh.handle_input(InputEventMsg::PointerButton { button: 0, pressed: false, x: lx - 40, y: ly }, &mut dirty);
        let r2 = sh.focused_window().unwrap().rect;
        assert_eq!(r2.right(), r1.right());
        assert_eq!(r2.w, r1.w + 40);

        // 3. 拖拉右下角同時拉大寬高 (+30, +45)
        let bx = (r2.right() - 1) as i32;
        let by = (r2.bottom() - 1) as i32;
        sh.handle_input(InputEventMsg::PointerButton { button: 0, pressed: true, x: bx, y: by }, &mut dirty);
        sh.handle_input(InputEventMsg::PointerMove { x: bx + 30, y: by + 45 }, &mut dirty);
        sh.handle_input(InputEventMsg::PointerButton { button: 0, pressed: false, x: bx + 30, y: by + 45 }, &mut dirty);
        let r3 = sh.focused_window().unwrap().rect;
        assert_eq!(r3.w, r2.w + 30);
        assert_eq!(r3.h, r2.h + 45);

        // 4. 過度向內縮小時自動夾緊於 Terminal 最小尺寸 (300x200)
        let sx = (r3.right() - 1) as i32;
        let sy = (r3.bottom() - 1) as i32;
        sh.handle_input(InputEventMsg::PointerButton { button: 0, pressed: true, x: sx, y: sy }, &mut dirty);
        sh.handle_input(InputEventMsg::PointerMove { x: r3.x as i32 + 20, y: r3.y as i32 + 20 }, &mut dirty);
        sh.handle_input(InputEventMsg::PointerButton { button: 0, pressed: false, x: r3.x as i32 + 20, y: r3.y as i32 + 20 }, &mut dirty);
        let r4 = sh.focused_window().unwrap().rect;
        assert_eq!((r4.w, r4.h), LiberateDesktopShell::min_window_size_for(SystemAppId::Terminal));

        // 5. 最大化狀態下不可由邊緣觸發 resize
        sh.toggle_maximize_window(wid, &mut dirty);
        for _ in 0..12 {
            sh.step_animations(20, 150, 150, &mut dirty);
        }
        let rm = sh.focused_window().unwrap().rect;
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (rm.right() - 1) as i32,
                y: (rm.y + rm.h / 2) as i32,
            },
            &mut dirty,
        );
        assert!(!sh.is_resizing_window());
    }

    #[test]
    fn verify_x2c2_settings_pane_wheel_scroll_and_resize_clamp() {
        let surface = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut sh = LiberateDesktopShell::new(
            surface,
            InputModalityMask::POINTER | InputModalityMask::HW_KEYBOARD,
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);

        sh.launch_or_focus_app(SystemAppId::Settings, &mut dirty);
        sh.set_settings_category(SettingsCategory::DateTime, &mut dirty);
        for _ in 0..12 {
            sh.step_animations(20, 150, 150, &mut dirty);
        }
        let r0 = sh.focused_window().unwrap().rect;
        let bx = (r0.right() - 1) as i32;
        let by = (r0.bottom() - 1) as i32;
        sh.handle_input(InputEventMsg::PointerButton { button: 0, pressed: true, x: bx, y: by }, &mut dirty);
        sh.handle_input(InputEventMsg::PointerMove { x: r0.x as i32 + 420, y: r0.y as i32 + 300 }, &mut dirty);
        sh.handle_input(InputEventMsg::PointerButton { button: 0, pressed: false, x: r0.x as i32 + 420, y: r0.y as i32 + 300 }, &mut dirty);

        let vr = sh.focused_window().unwrap().current_display_rect();
        assert_eq!(sh.settings_scroll_y(), 0);
        sh.handle_input(
            InputEventMsg::PointerWheel {
                delta_x: 0,
                delta_y: -3,
                x: (vr.x + vr.w / 2) as i32,
                y: (vr.y + vr.h / 2) as i32,
            },
            &mut dirty,
        );
        assert!(sh.settings_scroll_y() > 0);

        let mut scene = SceneBuilder::new(LiberatePalette::DEEP_CANVAS);
        sh.build_scene(&mut scene);
        assert!(scene.command_count() > 0);

        sh.set_settings_category(SettingsCategory::AppearanceVfx, &mut dirty);
        assert_eq!(sh.settings_scroll_y(), 0);
    }

    #[test]
    fn verify_x2c3_desktop_vfs_real_path_bidirectional_sync() {
        let surface = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut sh = LiberateDesktopShell::new(
            surface,
            InputModalityMask::POINTER | InputModalityMask::HW_KEYBOARD,
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);

        // 1. 登入用戶 /Users/kenny -> 自動對應 /Users/kenny/Desktop
        sh.set_user_home_cwd("/Users/kenny");
        assert_eq!(sh.desktop_dir_path_str(), "/Users/kenny/Desktop");

        // 2. 載入真實桌面目錄（含資料夾、檔案與隱藏檔）-> 隱藏檔自動濾除、不與系統圖示重疊
        let snaps = [
            VfsEntrySnapshot::from_name(VfsEntryKind::File, 0, 42, "todo.txt"),
            VfsEntrySnapshot::from_name(VfsEntryKind::Dir, 0, 0, "Projects"),
            VfsEntrySnapshot::from_name(VfsEntryKind::File, 0, 8, ".hidden"),
        ];
        sh.apply_desktop_vfs_dir_result("/Users/kenny/Desktop", &snaps, 7, &mut dirty);
        assert_eq!(sh.desktop_vfs_entries().len(), 2);
        assert_eq!(sh.desktop_vfs_entries()[0].name_str(), "Projects");
        assert_eq!(sh.desktop_vfs_entries()[1].name_str(), "todo.txt");

        let p0 = sh.desktop_vfs_slot_pos(0).unwrap();
        let p1 = sh.desktop_vfs_slot_pos(1).unwrap();
        assert_ne!(p0, p1);
        for i in 0..sh.desktop_apps.len() {
            assert_ne!(p0, sh.desktop_icon_grid_pos(i));
            assert_ne!(p1, sh.desktop_icon_grid_pos(i));
        }

        // 3. 桌面空白右鍵 -> 新增資料夾 (index 1) 同步建立 NewFolder
        sh.handle_input(
            InputEventMsg::PointerButton { button: 1, pressed: true, x: 700, y: 400 },
            &mut dirty,
        );
        assert!(sh.is_global_ctx_menu_open());
        let mk_item = sh.global_ctx_menu_item_rect(1);
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (mk_item.x + 8) as i32,
                y: (mk_item.y + 8) as i32,
            },
            &mut dirty,
        );
        assert!(sh.desktop_vfs_entries().iter().any(|e| e.name_str() == "NewFolder"));

        // 4. 切至 live VFS 模式，雙擊桌面資料夾應開啟 Files 並發出 ListDir("/Users/kenny/Desktop/NewFolder")
        sh.set_live_vfs_state(true, 8, &mut dirty);
        let dir_idx = sh
            .desktop_vfs_entries()
            .iter()
            .position(|e| e.name_str() == "NewFolder")
            .unwrap();
        let dir_r = sh.desktop_vfs_icon_rect(dir_idx);
        let dx = (dir_r.x + 12) as i32;
        let dy = (dir_r.y + 12) as i32;
        sh.handle_input(InputEventMsg::PointerButton { button: 0, pressed: true, x: dx, y: dy }, &mut dirty);
        sh.handle_input(InputEventMsg::PointerButton { button: 0, pressed: true, x: dx, y: dy }, &mut dirty);
        let req = sh.take_pending_vfs_request().expect("expected ListDir for desktop folder");
        assert_eq!(req.op, VfsShellOp::ListDir);
        assert_eq!(req.path_str(), "/Users/kenny/Desktop/NewFolder");

        // 5. 渲染無 panic
        let mut scene = SceneBuilder::new(LiberatePalette::DEEP_CANVAS);
        sh.build_scene(&mut scene);
        assert!(scene.command_count() > 0);

        // 6. 切換用戶 /Users/alice -> 原用戶桌面圖示立即清場不殘留
        let _ = sh.reset_session_for_user_switch("/Users/alice", &mut dirty);
        assert_eq!(sh.desktop_dir_path_str(), "/Users/alice/Desktop");
        assert!(sh.desktop_vfs_entries().is_empty());
    }

    #[test]
    fn verify_x2d1_app_title_menu_control_center_and_notifications() {
        let surface = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut sh = LiberateDesktopShell::new(
            surface,
            InputModalityMask::POINTER | InputModalityMask::HW_KEYBOARD,
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);

        // 1. 開啟終端機後，點擊頂部選單列「應用程式名稱」展開選單 -> 結束目前程式
        sh.launch_or_focus_app(SystemAppId::Terminal, &mut dirty);
        assert_eq!(sh.window_count_for_app(SystemAppId::Terminal), 1);
        let title_r = sh.menubar_app_title_rect();
        assert!(!title_r.is_empty());
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (title_r.x + 10) as i32,
                y: (title_r.y + 6) as i32,
            },
            &mut dirty,
        );
        assert!(sh.is_app_title_menu_open());
        let quit_r = sh.app_title_menu_item_rect(3);
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (quit_r.x + 10) as i32,
                y: (quit_r.y + 8) as i32,
            },
            &mut dirty,
        );
        assert!(!sh.is_app_title_menu_open());
        assert_eq!(sh.window_count_for_app(SystemAppId::Terminal), 0);

        // 2. 點擊右上角控制中心 -> 切換「毛玻璃透明」(idx=1) 與「勿擾模式」
        let cc_btn = sh.menubar_control_center_rect();
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (cc_btn.x + 10) as i32,
                y: (cc_btn.y + 6) as i32,
            },
            &mut dirty,
        );
        assert!(sh.is_control_center_open());
        let was_glass = sh.visual_effects().translucency;
        let t0 = sh.control_center_quick_tile_rect(0);
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (t0.x + 8) as i32,
                y: (t0.y + 8) as i32,
            },
            &mut dirty,
        );
        assert_eq!(sh.visual_effects().translucency, was_glass);
        assert_eq!(sh.take_pending_network_ui_action(), Some(ShellNetworkAction::SetEnabled(false)));

        let dnd_r = sh.control_center_dnd_rect();
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (dnd_r.x + 8) as i32,
                y: (dnd_r.y + 8) as i32,
            },
            &mut dirty,
        );
        assert!(sh.is_dnd_enabled());

        // 3. 權限遭拒通知自動寫入通知中心（勿擾模式下仍累積未讀計數）；點擊時鐘開啟通知中心即清零未讀，再按全部清除
        sh.show_permission_denied_alert("/sys/secret", &mut dirty);
        sh.push_system_notification("vfsd restarted", NotificationLevel::Warning, &mut dirty);
        assert_eq!(sh.notification_count(), 2);
        assert_eq!(sh.unread_notification_count(), 2);

        let clk_r = sh.menubar_clock_rect();
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (clk_r.x + 10) as i32,
                y: (clk_r.y + 6) as i32,
            },
            &mut dirty,
        );
        assert!(!sh.is_control_center_open());
        assert!(sh.is_notif_center_open());
        assert_eq!(sh.unread_notification_count(), 0);

        let mut scene = SceneBuilder::new(LiberatePalette::DEEP_CANVAS);
        sh.build_scene(&mut scene);
        assert!(scene.command_count() > 0);

        let clear_r = sh.notif_center_clear_all_rect();
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (clear_r.x + 8) as i32,
                y: (clear_r.y + 8) as i32,
            },
            &mut dirty,
        );
        assert_eq!(sh.notification_count(), 0);
    }

    #[test]
    fn verify_x2d2_unified_search_bar_taskbar_toggle_and_start_menu() {
        let surface = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut sh = LiberateDesktopShell::new(
            surface,
            InputModalityMask::POINTER | InputModalityMask::HW_KEYBOARD,
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);

        // 1. 準備桌面真實檔案，點擊工作列搜尋列並鍵入 "term" -> 應命中終端機並按 Enter 啟動
        sh.set_user_home_cwd("/Users/kenny");
        sh.apply_desktop_vfs_dir_result(
            "/Users/kenny/Desktop",
            &[VfsEntrySnapshot::from_name(VfsEntryKind::File, 0, 16, "roadmap.txt")],
            3,
            &mut dirty,
        );
        assert!(sh.is_taskbar_search_visible());
        let sr = sh.taskbar_search_rect();
        assert!(!sr.is_empty());
        let pill_x_with_search = sh.taskbar_app_pill_rect(0).x;

        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (sr.x + 12) as i32,
                y: (sr.y + 8) as i32,
            },
            &mut dirty,
        );
        assert_eq!(sh.search_focus(), SearchFocus::Taskbar);

        // 預設香港繁體（倉頡）鍵入 't' (20) 應即時顯示字根預編輯「廿」
        sh.handle_input(
            InputEventMsg::KeyInput { keycode: 20, modifiers: 0, pressed: true },
            &mut dirty,
        );
        assert_eq!(sh.search_query_str(), "廿");
        // 退格清除並切至 DirectLatin，鍵入 "term" (evdev: T=20, E=18, R=19, M=50)
        sh.handle_input(
            InputEventMsg::KeyInput { keycode: 14, modifiers: 0, pressed: true },
            &mut dirty,
        );
        sh.set_input_method(InputMethodId::Abc, &mut dirty);
        for kc in [20u16, 18, 19, 50] {
            sh.handle_input(
                InputEventMsg::KeyInput { keycode: kc, modifiers: 0, pressed: true },
                &mut dirty,
            );
        }
        assert_eq!(sh.search_query_str(), "term");
        let hits = sh.compute_search_results();
        assert!(!hits.is_empty());
        assert_eq!(hits[0].kind, SearchResultKind::SystemApp(SystemAppId::Terminal));

        let mut scene = SceneBuilder::new(LiberatePalette::DEEP_CANVAS);
        sh.build_scene(&mut scene);
        assert!(scene.command_count() > 0);

        // 按 Enter 直接啟動終端機並自動關閉搜尋
        sh.handle_input(
            InputEventMsg::KeyInput { keycode: 28, modifiers: 0, pressed: true },
            &mut dirty,
        );
        assert_eq!(sh.search_focus(), SearchFocus::None);
        assert_eq!(sh.window_count_for_app(SystemAppId::Terminal), 1);

        // 2. 工作列空白處右鍵 -> 切換隱藏搜尋列，工作列程式膠囊自動向左補位
        let tb = sh.bottom_taskbar_rect();
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 1,
                pressed: true,
                x: (tb.right() - 24) as i32,
                y: (tb.y + tb.h / 2) as i32,
            },
            &mut dirty,
        );
        assert!(sh.is_global_ctx_menu_open());
        let toggle_item = sh.global_ctx_menu_item_rect(3);
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (toggle_item.x + 8) as i32,
                y: (toggle_item.y + 8) as i32,
            },
            &mut dirty,
        );
        assert!(!sh.is_taskbar_search_visible());
        assert!(sh.taskbar_search_rect().is_empty());
        assert!(sh.taskbar_app_pill_rect(0).x < pill_x_with_search);

        // 3. Start Menu 直接打字即時搜尋桌面檔案 "road"
        sh.set_all_apps_open(true, &mut dirty);
        for kc in [19u16, 24, 30, 32] {
            sh.handle_input(
                InputEventMsg::KeyInput { keycode: kc, modifiers: 0, pressed: true },
                &mut dirty,
            );
        }
        assert_eq!(sh.search_focus(), SearchFocus::StartMenu);
        let sm_hits = sh.compute_search_results();
        assert!(sm_hits.iter().any(|h| matches!(h.kind, SearchResultKind::DesktopVfsEntry(0))));
    }

    #[test]
    fn verify_x2d3_start_menu_widget_drag_pin_move_and_remove() {
        let surface = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut sh = LiberateDesktopShell::new(
            surface,
            InputModalityMask::POINTER | InputModalityMask::HW_KEYBOARD,
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);

        // 1. 開啟 Start Menu 切往「小工具」分頁，拖曳 SystemTelemetry 卡片至桌面 -> 自動收起 Start Menu 並釘選獨立實例
        sh.set_all_apps_open(true, &mut dirty);
        sh.set_widgets_tab_active(true, &mut dirty);
        for _ in 0..12 {
            sh.step_animations(20, 150, 150, &mut dirty);
        }
        let card0 = sh.start_menu_widget_card_rect(DesktopWidgetKind::SystemTelemetry);
        assert!(!card0.is_empty());

        let px = (card0.x + 40) as i32;
        let py = (card0.y + 30) as i32;
        sh.handle_input(
            InputEventMsg::PointerButton { button: 0, pressed: true, x: px, y: py },
            &mut dirty,
        );
        sh.handle_input(
            InputEventMsg::PointerMove { x: 640, y: 320 },
            &mut dirty,
        );
        assert!(!sh.is_all_apps_open());
        assert!(sh.is_dragging_widget());

        sh.handle_input(
            InputEventMsg::PointerButton { button: 0, pressed: false, x: 640, y: 320 },
            &mut dirty,
        );
        assert!(!sh.is_dragging_widget());
        assert_eq!(sh.pinned_desktop_widgets().len(), 1);
        let w1 = sh.pinned_desktop_widgets()[0];
        assert_eq!(w1.kind, DesktopWidgetKind::SystemTelemetry);

        // 2. Start Menu 模板保持完整，可再拖出第二個 SecurityIme 小工具
        sh.set_all_apps_open(true, &mut dirty);
        sh.set_widgets_tab_active(true, &mut dirty);
        let card1 = sh.start_menu_widget_card_rect(DesktopWidgetKind::SecurityIme);
        assert!(!card1.is_empty());
        sh.handle_input(
            InputEventMsg::PointerButton { button: 0, pressed: true, x: (card1.x + 30) as i32, y: (card1.y + 30) as i32 },
            &mut dirty,
        );
        sh.handle_input(InputEventMsg::PointerMove { x: 300, y: 420 }, &mut dirty);
        sh.handle_input(InputEventMsg::PointerButton { button: 0, pressed: false, x: 300, y: 420 }, &mut dirty);
        assert_eq!(sh.pinned_desktop_widgets().len(), 2);

        // 3. 於桌面拖曳移動第一個小工具
        let old_pos = sh.pinned_desktop_widgets()[0].rect;
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (old_pos.x + 24) as i32,
                y: (old_pos.y + 24) as i32,
            },
            &mut dirty,
        );
        sh.handle_input(
            InputEventMsg::PointerMove {
                x: (old_pos.x + 110) as i32,
                y: (old_pos.y + 60) as i32,
            },
            &mut dirty,
        );
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: false,
                x: (old_pos.x + 110) as i32,
                y: (old_pos.y + 60) as i32,
            },
            &mut dirty,
        );
        let moved_w = sh.pinned_desktop_widgets().iter().find(|w| w.id == w1.id).unwrap();
        assert_ne!((moved_w.rect.x, moved_w.rect.y), (old_pos.x, old_pos.y));

        // 4. 渲染完整桌面（含小工具）無 panic
        let mut scene = SceneBuilder::new(LiberatePalette::DEEP_CANVAS);
        sh.build_scene(&mut scene);
        assert!(scene.command_count() > 0);

        // 5. 右鍵小工具 -> 選擇「從桌面移除」(idx=2)
        let r_now = sh.pinned_desktop_widgets().iter().find(|w| w.id == w1.id).unwrap().rect;
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 1,
                pressed: true,
                x: (r_now.x + 30) as i32,
                y: (r_now.y + 30) as i32,
            },
            &mut dirty,
        );
        assert!(sh.is_global_ctx_menu_open());
        let rm_item = sh.global_ctx_menu_item_rect(2);
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (rm_item.x + 8) as i32,
                y: (rm_item.y + 8) as i32,
            },
            &mut dirty,
        );
        assert_eq!(sh.pinned_desktop_widgets().len(), 1);
    }

    #[test]
    fn verify_x2d4_virtual_workspaces_create_switch_move_and_delete() {
        let surface = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut sh = LiberateDesktopShell::new(
            surface,
            InputModalityMask::POINTER | InputModalityMask::HW_KEYBOARD,
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);

        // 1. 預設單一桌面，開啟終端機於桌面 0
        assert_eq!(sh.workspace_count(), 1);
        assert_eq!(sh.active_workspace_idx(), 0);
        let term_wid = sh.launch_or_focus_app(SystemAppId::Terminal, &mut dirty);
        assert_eq!(sh.window_count_in_workspace(0), 1);
        assert_eq!(sh.focused_window().unwrap().window_id, term_wid);

        // 2. 點擊工作列右側 WS 膠囊展開浮層 -> 按 '+' 新增桌面 1 並自動切換過去
        let ws_pill = sh.taskbar_workspace_pill_rect();
        assert!(!ws_pill.is_empty());
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (ws_pill.x + 8) as i32,
                y: (ws_pill.y + 8) as i32,
            },
            &mut dirty,
        );
        assert!(sh.is_workspace_switcher_open());
        let add_r = sh.workspace_switcher_add_btn_rect();
        assert!(!add_r.is_empty());
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (add_r.x + 8) as i32,
                y: (add_r.y + 8) as i32,
            },
            &mut dirty,
        );
        assert_eq!(sh.workspace_count(), 2);
        assert_eq!(sh.active_workspace_idx(), 1);
        // 桌面 1 上尚無視窗 -> 焦點應為空（完全隔離桌面 0 的終端機）
        assert!(sh.focused_window().is_none());

        // 3. 於桌面 1 開啟設定視窗 -> 兩桌面各 1 個視窗
        let set_wid = sh.launch_or_focus_app(SystemAppId::Settings, &mut dirty);
        assert_eq!(sh.window_count_in_workspace(0), 1);
        assert_eq!(sh.window_count_in_workspace(1), 1);
        assert_eq!(sh.focused_window().unwrap().window_id, set_wid);

        // 4. Ctrl+Alt+Left 切回桌面 0 -> 焦點自動回復終端機
        sh.handle_input(
            InputEventMsg::KeyInput { keycode: 105, modifiers: 0x06, pressed: true },
            &mut dirty,
        );
        assert_eq!(sh.active_workspace_idx(), 0);
        assert_eq!(sh.focused_window().unwrap().window_id, term_wid);

        // 5. 將終端機移至下一個桌面 (桌面 1) -> 桌面 0 清空、桌面 1 變成 2 個視窗
        assert!(sh.move_window_to_next_workspace(term_wid, &mut dirty));
        assert_eq!(sh.window_count_in_workspace(0), 0);
        assert_eq!(sh.window_count_in_workspace(1), 2);
        assert!(sh.focused_window().is_none());

        // 6. 聚焦終端機 -> 自動跳轉至桌面 1 並取得焦點
        assert!(sh.focus_window_by_id(term_wid, &mut dirty));
        assert_eq!(sh.active_workspace_idx(), 1);
        assert_eq!(sh.focused_window().unwrap().window_id, term_wid);

        // 7. 渲染展開中的 Workspaces 浮層無 panic
        sh.set_workspace_switcher_open(true, &mut dirty);
        let mut scene = SceneBuilder::new(LiberatePalette::DEEP_CANVAS);
        sh.build_scene(&mut scene);
        assert!(scene.command_count() > 0);

        // 8. 刪除桌面 1 -> 2 個視窗安全遷回桌面 0、不遺失
        let del_r = sh.workspace_switcher_card_delete_rect(1);
        assert!(!del_r.is_empty());
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (del_r.x + 4) as i32,
                y: (del_r.y + 4) as i32,
            },
            &mut dirty,
        );
        assert_eq!(sh.workspace_count(), 1);
        assert_eq!(sh.active_workspace_idx(), 0);
        assert_eq!(sh.window_count_in_workspace(0), 2);
    }

    #[test]
    fn verify_x3a_slide_lock_curtain_tablet_power_curtain_and_theme() {
        use abi::ipc_proto::TouchPhase;
        let surface = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut sh = LiberateDesktopShell::new(
            surface,
            InputModalityMask::POINTER | InputModalityMask::HW_KEYBOARD,
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);

        // 1. 個人化外觀主題與獨立桌面／鎖屏桌布路徑
        let mut th = sh.personalization_theme().clone();
        th.mode = theme::ThemeMode::Light;
        th.accent = theme::AccentPreset::Ocean;
        th.set_desktop_wallpaper("/Users/kenny/Pictures/desk.png");
        th.set_lock_wallpaper("/Users/kenny/Pictures/lock.png");
        sh.set_personalization_theme(th, &mut dirty);
        assert_eq!(sh.personalization_theme().mode, theme::ThemeMode::Light);
        assert_eq!(sh.personalization_theme().accent, theme::AccentPreset::Ocean);
        assert_eq!(sh.personalization_theme().desktop_wallpaper_path, "/Users/kenny/Pictures/desk.png");
        assert_eq!(sh.personalization_theme().lock_wallpaper_path, "/Users/kenny/Pictures/lock.png");

        let mut scene_light = SceneBuilder::new(LiberatePalette::DEEP_CANVAS);
        sh.build_scene(&mut scene_light);
        assert!(scene_light.command_count() > 0);

        // 2. 兩段式鎖屏：輕微觸控唔解鎖（防誤觸）；向上滑過閾值成功進入登入頁
        sh.activate_session_login_overlay(Some("kenny"), &mut dirty);
        assert!(sh.lock_power_state().is_slide_curtain_active());
        let mut scene_lock = SceneBuilder::new(LiberatePalette::DEEP_CANVAS);
        sh.build_scene(&mut scene_lock);
        assert!(scene_lock.command_count() > 0);

        sh.handle_input(
            InputEventMsg::TouchContact { contact_id: 0, phase: TouchPhase::Began, x: 512, y: 620 },
            &mut dirty,
        );
        sh.handle_input(
            InputEventMsg::TouchContact { contact_id: 0, phase: TouchPhase::Ended, x: 512, y: 580 },
            &mut dirty,
        );
        assert!(sh.lock_power_state().is_slide_curtain_active());

        sh.handle_input(
            InputEventMsg::TouchContact { contact_id: 0, phase: TouchPhase::Began, x: 512, y: 640 },
            &mut dirty,
        );
        sh.handle_input(
            InputEventMsg::TouchContact { contact_id: 0, phase: TouchPhase::Moved, x: 512, y: 360 },
            &mut dirty,
        );
        sh.handle_input(
            InputEventMsg::TouchContact { contact_id: 0, phase: TouchPhase::Ended, x: 512, y: 360 },
            &mut dirty,
        );
        assert!(!sh.lock_power_state().is_slide_curtain_active());
        assert!(sh.security_ui.is_login_overlay_active());

        // 3. 再次鎖屏，冇觸控裝置直接按空白鍵亦可解開滑動幕簾
        sh.activate_session_login_overlay(Some("kenny"), &mut dirty);
        assert!(sh.lock_power_state().is_slide_curtain_active());
        sh.handle_input(
            InputEventMsg::KeyInput { keycode: lock_power::KEY_SPACE_EVDEV, modifiers: 0, pressed: true },
            &mut dirty,
        );
        assert!(!sh.lock_power_state().is_slide_curtain_active());

        // 4. 切換至平板純觸控模式 -> 長按實體電源鍵觸發 Win8/WP 風格下拉關機幕簾
        sh.handle_input(
            InputEventMsg::ModalityChanged { active_mask: InputModalityMask::TOUCH },
            &mut dirty,
        );
        assert_eq!(sh.layout_policy(), ShellLayoutPolicy::TiledSplit);
        sh.handle_input(
            InputEventMsg::KeyInput { keycode: lock_power::KEY_POWER_EVDEV, modifiers: 0, pressed: true },
            &mut dirty,
        );
        assert!(!sh.lock_power_state().power_curtain_open);
        assert!(sh.advance_power_hold_ms(lock_power::POWER_LONG_PRESS_MS, &mut dirty));
        assert!(sh.lock_power_state().power_curtain_open);

        let mut scene_pwr = SceneBuilder::new(LiberatePalette::DEEP_CANVAS);
        sh.build_scene(&mut scene_pwr);
        assert!(scene_pwr.command_count() > 0);

        // 下拉距離不足閾值 -> 取消關機、幕簾保持開啟
        sh.handle_input(
            InputEventMsg::PointerButton { button: 0, pressed: true, x: 512, y: 120 },
            &mut dirty,
        );
        sh.handle_input(InputEventMsg::PointerMove { x: 512, y: 200 }, &mut dirty);
        sh.handle_input(
            InputEventMsg::PointerButton { button: 0, pressed: false, x: 512, y: 200 },
            &mut dirty,
        );
        assert!(sh.lock_power_state().power_curtain_open);
        assert!(!sh.lock_power_state().shutdown_triggered);

        // 下拉超過閾值 -> 觸發關機
        sh.handle_input(
            InputEventMsg::PointerButton { button: 0, pressed: true, x: 512, y: 120 },
            &mut dirty,
        );
        sh.handle_input(InputEventMsg::PointerMove { x: 512, y: 440 }, &mut dirty);
        sh.handle_input(
            InputEventMsg::PointerButton { button: 0, pressed: false, x: 512, y: 440 },
            &mut dirty,
        );
        assert!(sh.lock_power_state().shutdown_triggered);
        assert_eq!(sh.take_power_action(), ShellPowerAction::Shutdown);
    }

    #[test]
    fn verify_x3b1_macos_accessibility_core() {
        let surface = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut sh = LiberateDesktopShell::new(
            surface,
            InputModalityMask::POINTER | InputModalityMask::HW_KEYBOARD,
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);

        // 1. Reduce Motion & Reduce Transparency 即時連動 vfx；設定色盲濾鏡、高對比度、縮放、游標比例
        let mut cfg = sh.accessibility().clone();
        cfg.reduce_motion = true;
        cfg.reduce_transparency = true;
        cfg.color_filter = accessibility::ColorFilterMode::Deuteranopia;
        cfg.invert_colors = true;
        cfg.high_contrast = true;
        cfg.screen_flash_on_alert = true;
        cfg.set_zoom_permille(2000);
        cfg.set_cursor_scale_permille(1750);
        cfg.voiceover_enabled = true;
        sh.set_accessibility(cfg, &mut dirty);
        assert!(!sh.visual_effects().animations);
        assert!(!sh.visual_effects().hover_jelly);
        assert!(!sh.visual_effects().translucency);
        assert_eq!(sh.accessibility().color_filter, accessibility::ColorFilterMode::Deuteranopia);
        assert_eq!(sh.accessibility().zoom_permille, 2000);
        assert_eq!(sh.accessibility().cursor_scale_permille, 1750);

        // 2. VoiceOver 焦點框與字幕列 + 權限拒絕自動觸發螢幕閃爍
        let _ = sh.launch_or_focus_app(SystemAppId::Terminal, &mut dirty);
        sh.announce_voiceover("Terminal Window", &mut dirty);
        sh.show_permission_denied_alert("/sys/secret", &mut dirty);
        assert!(sh.accessibility().has_active_flash());
        let mut scene = SceneBuilder::new(LiberatePalette::DEEP_CANVAS);
        sh.build_scene(&mut scene);
        assert!(scene.command_count() > 0);
        sh.step_animations(accessibility::SCREEN_FLASH_MS + 20, 100, 100, &mut dirty);
        assert!(!sh.accessibility().has_active_flash());

        // 3. Sticky Keys：單按鎖存 Shift、雙按鎖定、三按解除
        let mut sk_cfg = sh.accessibility().clone();
        sk_cfg.sticky_keys_enabled = true;
        sh.set_accessibility(sk_cfg, &mut dirty);
        sh.handle_input(
            InputEventMsg::KeyInput { keycode: accessibility::KEY_LSHIFT, modifiers: 0, pressed: true },
            &mut dirty,
        );
        assert_eq!(sh.accessibility().sticky_modifiers_mask(), 0x01);
        sh.handle_input(
            InputEventMsg::KeyInput { keycode: 30, modifiers: 0, pressed: true },
            &mut dirty,
        );
        assert_eq!(sh.accessibility().sticky_modifiers_mask(), 0x00);

        // 4. Slow Keys：提前釋放/按下會攔截，達延遲門檻後自動放行
        let mut sl_cfg = sh.accessibility().clone();
        sl_cfg.slow_keys_enabled = true;
        sl_cfg.slow_keys_delay_ms = 250;
        sh.set_accessibility(sl_cfg, &mut dirty);
        sh.handle_input(
            InputEventMsg::KeyInput { keycode: 31, modifiers: 0, pressed: true },
            &mut dirty,
        );
        assert!(sh.accessibility().slow_key_pending.is_some());
        sh.advance_a11y_ms(260, &mut dirty);
        assert!(sh.accessibility().slow_key_pending.is_none());

        // 5. Mouse Keys：KP6 向右移動游標
        let mut mk_cfg = sh.accessibility().clone();
        mk_cfg.slow_keys_enabled = false;
        mk_cfg.mouse_keys_enabled = true;
        mk_cfg.mouse_keys_step_px = 20;
        sh.set_accessibility(mk_cfg, &mut dirty);
        let old_x = sh.cursor_x;
        sh.handle_input(
            InputEventMsg::KeyInput { keycode: accessibility::KEY_KP6, modifiers: 0, pressed: true },
            &mut dirty,
        );
        assert_eq!(sh.cursor_x, old_x + 20);

        // 6. AssistiveTouch：點輔助球開關面板、拖曳改位、點 Zoom 切換縮放
        let mut at_cfg = sh.accessibility().clone();
        at_cfg.assistive_touch_enabled = true;
        at_cfg.set_zoom_permille(1000);
        sh.set_accessibility(at_cfg, &mut dirty);
        let (ux, uy, uw, uh) = surface.usable_rect();
        let usable = Rect::new(ux, uy, uw, uh);
        let tb_y = sh.bottom_taskbar_rect().y;
        let orb = sh.accessibility().orb_rect(usable, tb_y);
        sh.handle_input(
            InputEventMsg::PointerButton { button: 0, pressed: true, x: (orb.x + 16) as i32, y: (orb.y + 16) as i32 },
            &mut dirty,
        );
        sh.handle_input(
            InputEventMsg::PointerButton { button: 0, pressed: false, x: (orb.x + 16) as i32, y: (orb.y + 16) as i32 },
            &mut dirty,
        );
        assert!(sh.accessibility().assistive_panel_open);
        let zbtn = sh.accessibility().assistive_panel_btn_rect(3, usable, tb_y);
        sh.handle_input(
            InputEventMsg::PointerButton { button: 0, pressed: true, x: (zbtn.x + 10) as i32, y: (zbtn.y + 10) as i32 },
            &mut dirty,
        );
        assert_eq!(sh.accessibility().zoom_permille, 1500);
    }

    #[test]
    fn verify_x3b2_post_fx_pipeline_wired() {
        let surface = DisplaySurfaceInfo::desktop_default(640, 480, 32);
        let mut sh = LiberateDesktopShell::new(
            surface,
            InputModalityMask::POINTER | InputModalityMask::HW_KEYBOARD,
        );
        let mut dirty = DirtyRegionSet::new(640, 480);

        // 預設無輔助使用濾鏡時，SceneBuilder 應保持 identity
        let mut scene_base = SceneBuilder::new(LiberatePalette::DEEP_CANVAS);
        sh.build_scene(&mut scene_base);
        assert!(scene_base.display_post_fx().is_identity());
        let base_cmds = scene_base.command_count();

        // 啟用色盲濾鏡、反轉、高對比度、200% 縮放與 2.0x 放大游標
        let mut cfg = sh.accessibility().clone();
        cfg.color_filter = accessibility::ColorFilterMode::Protanopia;
        cfg.invert_colors = true;
        cfg.high_contrast = true;
        cfg.set_zoom_permille(2000);
        cfg.set_cursor_scale_permille(2000);
        sh.set_accessibility(cfg, &mut dirty);

        sh.handle_input(InputEventMsg::PointerMove { x: 240, y: 180 }, &mut dirty);
        assert_eq!(dirty.bounding_box(), Rect::new(0, 0, 640, 480));

        let mut scene_fx = SceneBuilder::new(LiberatePalette::DEEP_CANVAS);
        sh.build_scene(&mut scene_fx);
        let fx = scene_fx.display_post_fx();
        assert_eq!(fx.color_filter, DisplayColorFilter::Protanopia);
        assert!(fx.invert_colors);
        assert!(fx.high_contrast);
        assert_eq!(fx.zoom_permille, 2000);
        assert_eq!((fx.zoom_focus_x, fx.zoom_focus_y), (240, 180));
        assert_eq!((fx.viewport_w, fx.viewport_h), (640, 480));
        assert!(scene_fx.command_count() > base_cmds);
    }

    #[test]
    fn verify_x3c2_settings_window_26_tabs_live_sync_and_search() {
        let surface = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut sh = LiberateDesktopShell::new(
            surface,
            InputModalityMask::POINTER | InputModalityMask::HW_KEYBOARD,
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);

        // 1. 開啟系統設定視窗，點擊右上角「搜尋設定...」，鍵入 "focus" 並按 Enter 跳至「專注模式」
        let _ = sh.launch_or_focus_app(SystemAppId::Settings, &mut dirty);
        for _ in 0..16 {
            sh.step_animations(20, 300, 300, &mut dirty);
        }
        let win = *sh.focused_window().unwrap();
        let (cx, cw) = LiberateDesktopShell::settings_content_bounds_for(win.rect);
        let sr = settings_hub::SettingsHubState::header_search_rect(cx, cw, win.rect.y);
        assert!(!sr.is_empty());

        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (sr.x + 12) as i32,
                y: (sr.y + 10) as i32,
            },
            &mut dirty,
        );
        assert!(sh.settings_hub().search_focused);
        // evdev: F=33, O=24, C=46, U=22, S=31, Enter=28
        for kc in [33u16, 24, 46, 22, 31, 28] {
            sh.handle_input(
                InputEventMsg::KeyInput { keycode: kc, modifiers: 0, pressed: true },
                &mut dirty,
            );
        }
        assert_eq!(sh.settings_tab(), settings_hub::SettingsTab::FocusMode);

        // 2. 點擊「專注模式」第一個開關（Do Not Disturb）-> 即時同步控制中心 DND
        assert!(!sh.is_dnd_enabled());
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (cx + 16) as i32,
                y: (win.rect.y + 96) as i32,
            },
            &mut dirty,
        );
        assert!(sh.is_dnd_enabled());

        // 3. 清除設定搜尋並在左側欄用滾輪向下捲動
        let cr = settings_hub::SettingsHubState::header_search_clear_rect(cx, cw, win.rect.y);
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (cr.x + 4) as i32,
                y: (cr.y + 4) as i32,
            },
            &mut dirty,
        );
        assert!(sh.settings_hub().search_query.is_empty());
        sh.handle_input(
            InputEventMsg::PointerWheel {
                delta_x: 0,
                delta_y: -3,
                x: (win.rect.x + 30) as i32,
                y: (win.rect.y + 120) as i32,
            },
            &mut dirty,
        );
        assert!(sh.settings_hub().sidebar_scroll_y > 0);

        // 4. 切換至「鎖定畫面」分頁，關閉「滑動解鎖幕簾」-> 即時同步 X3-A LockPowerState
        sh.set_settings_tab(settings_hub::SettingsTab::LockScreen, &mut dirty);
        assert!(sh.lock_power_state().slide_curtain_enabled);
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (cx + 16) as i32,
                y: (win.rect.y + 96) as i32,
            },
            &mut dirty,
        );
        assert!(!sh.lock_power_state().slide_curtain_enabled);

        // 5. 切換至「UI 外觀」分頁，點擊淺色主題 -> 即時同步 X3-A PersonalizationTheme
        sh.set_settings_tab(settings_hub::SettingsTab::UiAppearance, &mut dirty);
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (cx + cw - 20) as i32,
                y: (win.rect.y + 220) as i32,
            },
            &mut dirty,
        );
        assert_eq!(sh.personalization_theme().mode, theme::ThemeMode::Light);

        // 6. 切換至「輔助使用」分頁，點擊「視覺輔助」組首列 VoiceOver 卡片 -> 即時同步 AccessibilityState
        sh.set_settings_tab(settings_hub::SettingsTab::Accessibility, &mut dirty);
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (cx + 16) as i32,
                y: (win.rect.y + 124) as i32,
            },
            &mut dirty,
        );
        assert!(sh.accessibility().voiceover_enabled);

        // 7. 推進前景計時 -> 螢幕使用時間自動累計
        let prev_st = sh.settings_hub().total_screen_time_ms();
        sh.step_animations(65_000, 300, 300, &mut dirty);
        assert!(sh.settings_hub().total_screen_time_ms() >= prev_st + 65_000);

        // 8. 全域搜尋列直接搜尋新設定分頁 "irda" -> 命中 AdvancedNetwork 並一鍵開啟
        let tb_sr = sh.taskbar_search_rect();
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (tb_sr.x + 20) as i32,
                y: (tb_sr.y + 10) as i32,
            },
            &mut dirty,
        );
        sh.set_input_method(InputMethodId::Abc, &mut dirty);
        // evdev: I=23, R=19, D=32, A=30, Enter=28
        for kc in [23u16, 19, 32, 30, 28] {
            sh.handle_input(
                InputEventMsg::KeyInput { keycode: kc, modifiers: 0, pressed: true },
                &mut dirty,
            );
        }
        assert_eq!(sh.settings_tab(), settings_hub::SettingsTab::AdvancedNetwork);

        // 9. 巡迴渲染全部 26 個新設定分頁之完整桌面場景，確認零崩潰
        for &tab in &settings_hub::SettingsTab::REQUESTED_26 {
            sh.set_settings_tab(tab, &mut dirty);
            let mut scene = SceneBuilder::new(LiberatePalette::DEEP_CANVAS);
            sh.build_scene(&mut scene);
            assert!(scene.command_count() > 30);
        }
    }

    #[test]
    fn verify_x3d2_desktop_shell_removable_storage_cards_and_files_eject() {
        use services_vfs_server::removable::{
            Fat12Volume, Iso9660Volume, RemovableSlot, RemovableVolumeManager, FLOPPY_144MB_SECTORS,
        };
        let surface = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut sh = LiberateDesktopShell::new(
            surface,
            InputModalityMask::POINTER | InputModalityMask::HW_KEYBOARD,
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);

        // 1. 掛載軟碟 A: 與光碟 D: 並同步至桌面 Shell 快照
        let mut mgr = RemovableVolumeManager::new();
        let img_a = Fat12Volume::format_image(FLOPPY_144MB_SECTORS, "BOOT_A");
        let img_d = Iso9660Volume::build_joliet_disc_image("LIB_DISC", &[("README.TXT", b"HI")]);
        mgr.insert_and_mount(RemovableSlot::FloppyA, img_a, false).unwrap();
        mgr.insert_and_mount(RemovableSlot::Optical0, img_d, true).unwrap();
        sh.sync_removable_from_manager(&mgr, &mut dirty);
        assert!(sh.removable_volumes()[0].mounted);
        assert_eq!(sh.removable_volumes()[0].volume_label, "BOOT_A");
        assert!(sh.removable_volumes()[3].mounted);
        assert!(sh.removable_volumes()[3].read_only);

        // 2. 開啟「系統與儲存」分頁，捲動至可移除裝置區並點擊軟碟 A:「退出」按鈕
        let _ = sh.launch_or_focus_app(SystemAppId::Settings, &mut dirty);
        sh.set_settings_category(SettingsCategory::SystemStorage, &mut dirty);
        for _ in 0..12 {
            sh.step_animations(20, 300, 300, &mut dirty);
        }
        let win = *sh.focused_window().unwrap();
        sh.handle_input(
            InputEventMsg::PointerWheel {
                delta_x: 0,
                delta_y: -6,
                x: (win.rect.x + 280) as i32,
                y: (win.rect.y + 200) as i32,
            },
            &mut dirty,
        );
        let mut scene = SceneBuilder::new(LiberatePalette::DEEP_CANVAS);
        sh.build_scene(&mut scene);
        assert!(scene.command_count() > 30);

        let sc = sh.settings_scroll_y();
        let ej_a = sh.settings_storage_eject_rect_for(win.rect, 0);
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (ej_a.x + 12) as i32,
                y: (ej_a.y + 8 - sc) as i32,
            },
            &mut dirty,
        );
        assert_eq!(sh.take_pending_removable_eject(), Some(RemovableSlot::FloppyA));
    }

    #[test]
    fn verify_x3e2_settings_advanced_network_ppp_and_irda_actions() {
        let surface = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut sh = LiberateDesktopShell::new(
            surface,
            InputModalityMask::POINTER | InputModalityMask::HW_KEYBOARD,
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);
        let _ = sh.launch_or_focus_app(SystemAppId::Settings, &mut dirty);
        sh.set_settings_tab(SettingsTab::AdvancedNetwork, &mut dirty);
        for _ in 0..12 {
            sh.step_animations(20, 300, 300, &mut dirty);
        }
        let win = *sh.focused_window().unwrap();
        let (cx, cw) = LiberateDesktopShell::settings_content_bounds_for(win.rect);
        // 捲動至底部（越過新增之 L3/L4 狀態防火牆區塊）以點擊 Dial ISP 與 IrDA Scan 按鈕
        sh.handle_input(
            InputEventMsg::PointerWheel {
                delta_x: 0,
                delta_y: -28,
                x: (win.rect.x + 280) as i32,
                y: (win.rect.y + 200) as i32,
            },
            &mut dirty,
        );
        let sc = sh.settings_scroll_y();
        let ppp_btn = SettingsHubState::adv_net_ppp_btn_rect(cx, cw, win.rect.y);
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (ppp_btn.x + 12) as i32,
                y: (ppp_btn.y + 10 - sc) as i32,
            },
            &mut dirty,
        );
        assert_eq!(sh.take_pending_legacy_link_action(), Some(ShellLegacyLinkAction::DialPpp));

        let irda_btn = SettingsHubState::adv_net_irda_btn_rect(cx, cw, win.rect.y);
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (irda_btn.x + 12) as i32,
                y: (irda_btn.y + 10 - sc) as i32,
            },
            &mut dirty,
        );
        assert_eq!(sh.take_pending_legacy_link_action(), Some(ShellLegacyLinkAction::ScanIrda));
    }

    #[test]
    fn verify_x4a_win8_lock_screen_clock_split_and_widgets() {
        assert_eq!(
            lock_power::split_lock_clock_parts("12月30日 週三 下午 11:21"),
            ("11:21", "12月30日 週三 下午")
        );
        assert_eq!(
            lock_power::split_lock_clock_parts("Dec 30 Wed 23:21"),
            ("23:21", "Dec 30 Wed")
        );
        let surface = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut sh = LiberateDesktopShell::new(
            surface,
            InputModalityMask::POINTER | InputModalityMask::HW_KEYBOARD,
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);
        sh.activate_session_login_overlay(Some("kenny"), &mut dirty);
        assert!(sh.lock_power_state().is_slide_curtain_active());

        // 有小工具時繪製命令應顯著多於關閉小工具時
        let mut s_with = SceneBuilder::new(LiberatePalette::DEEP_CANVAS);
        sh.build_scene(&mut s_with);
        let cmds_with = s_with.command_count();

        sh.settings_hub.desktop_show_widgets = false;
        let mut s_without = SceneBuilder::new(LiberatePalette::DEEP_CANVAS);
        sh.build_scene(&mut s_without);
        let cmds_without = s_without.command_count();
        assert!(cmds_with > cmds_without + 12);

        // Enter 鍵亦可像 Windows 8 一樣解開鎖定幕簾
        sh.handle_input(
            InputEventMsg::KeyInput { keycode: lock_power::KEY_ENTER_EVDEV, modifiers: 0, pressed: true },
            &mut dirty,
        );
        assert!(!sh.lock_power_state().is_slide_curtain_active());
    }

    #[test]
    fn verify_x4c1_live_wallpaper_night_shift_icons_lock_and_notifs() {
        let surface = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut sh = LiberateDesktopShell::new(
            surface,
            InputModalityMask::POINTER | InputModalityMask::HW_KEYBOARD,
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);

        let mut s_base = SceneBuilder::new(LiberatePalette::DEEP_CANVAS);
        sh.build_scene(&mut s_base);
        let base_cmds = s_base.command_count();

        sh.settings_hub.display_night_shift = true;
        sh.settings_hub.display_warmth_idx = 2;
        let warm_cmds = {
            let mut s_warm = SceneBuilder::new(LiberatePalette::DEEP_CANVAS);
            sh.build_scene(&mut s_warm);
            s_warm.command_count()
        };
        assert_eq!(warm_cmds, base_cmds + 1);

        sh.settings_hub.desktop_show_system_icons = false;
        let no_icons_cmds = {
            let mut s_no_icons = SceneBuilder::new(LiberatePalette::DEEP_CANVAS);
            sh.build_scene(&mut s_no_icons);
            s_no_icons.command_count()
        };
        assert!(no_icons_cmds < warm_cmds);

        let hit0 = sh.desktop_icon_hit_rect(0);
        let open_before = sh.open_window_count();
        for _ in 0..2 {
            sh.handle_input(
                InputEventMsg::PointerButton {
                    button: 0,
                    pressed: true,
                    x: (hit0.x + 12) as i32,
                    y: (hit0.y + 12) as i32,
                },
                &mut dirty,
            );
            sh.handle_input(
                InputEventMsg::PointerButton {
                    button: 0,
                    pressed: false,
                    x: (hit0.x + 12) as i32,
                    y: (hit0.y + 12) as i32,
                },
                &mut dirty,
            );
        }
        assert_eq!(sh.open_window_count(), open_before);
        sh.settings_hub.desktop_show_system_icons = true;

        let mut th = sh.personalization_theme().clone();
        th.set_desktop_wallpaper("/sys/wallpapers/harbour_night.png");
        th.wallpaper_fit = theme::WallpaperFit::Center;
        sh.set_personalization_theme(th, &mut dirty);
        let mut s_wp = SceneBuilder::new(LiberatePalette::DEEP_CANVAS);
        sh.build_scene(&mut s_wp);
        assert!(s_wp.command_count() > 0);

        assert!(!sh.security_ui.is_login_overlay_active());
        sh.settings_hub.lock_timeout_idx = 0;
        sh.step_animations(61_000, 220, 0, &mut dirty);
        assert!(sh.security_ui.is_login_overlay_active());
        assert!(sh.lock_power_state().is_slide_curtain_active());

        let lock_clk_cmds = {
            let mut s_lock_clk = SceneBuilder::new(LiberatePalette::DEEP_CANVAS);
            sh.build_scene(&mut s_lock_clk);
            s_lock_clk.command_count()
        };
        sh.settings_hub.lock_show_clock = false;
        let lock_noclk_cmds = {
            let mut s_lock_noclk = SceneBuilder::new(LiberatePalette::DEEP_CANVAS);
            sh.build_scene(&mut s_lock_noclk);
            s_lock_noclk.command_count()
        };
        assert!(lock_noclk_cmds < lock_clk_cmds);
    }

    #[test]
    fn verify_x4c2_menubar_autohide_mouse_prefs_recents_and_blob_roundtrip() {
        let surface = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut sh = LiberateDesktopShell::new(
            surface,
            InputModalityMask::POINTER | InputModalityMask::HW_KEYBOARD,
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);

        assert_eq!(
            sh.export_persisted_settings_blob(),
            settings_hub::DEFAULT_PERSISTED_SETTINGS_BLOB
        );

        let search_x_full = sh.menubar_search_rect().x;
        sh.settings_hub.menubar_show_ime = false;
        assert!(sh.menubar_input_method_pill_rect().is_empty());
        assert!(!sh.menubar_control_center_rect().is_empty());
        let search_x_no_ime = sh.menubar_search_rect().x;
        assert!(search_x_no_ime > search_x_full);

        sh.settings_hub.menubar_show_control_center = false;
        assert!(sh.menubar_control_center_rect().is_empty());
        assert!(sh.menubar_search_rect().x > search_x_no_ime);

        sh.settings_hub.menubar_autohide_fullscreen = true;
        let wid = sh.launch_or_focus_app(SystemAppId::Terminal, &mut dirty);
        if let Some(w) = sh.windows.iter_mut().find(|w| w.window_id == wid) {
            w.maximized = true;
        }
        sh.handle_input(InputEventMsg::PointerMove { x: 512, y: 420 }, &mut dirty);
        for _ in 0..24 {
            sh.step_animations(16, 220, 0, &mut dirty);
        }
        assert!(!sh.is_top_menubar_visible());

        sh.handle_input(InputEventMsg::PointerMove { x: 512, y: 2 }, &mut dirty);
        for _ in 0..24 {
            sh.step_animations(16, 220, 0, &mut dirty);
        }
        assert!(sh.is_top_menubar_visible());

        let _ = sh.launch_or_focus_app(SystemAppId::TextViewer, &mut dirty);
        let (items_with, len_with) = sh.taskbar_items();
        assert!(items_with[..len_with].contains(&SystemAppId::TextViewer));
        sh.settings_hub.taskbar_show_recents = false;
        let (items_no_rec, len_no_rec) = sh.taskbar_items();
        assert!(!items_no_rec[..len_no_rec].contains(&SystemAppId::TextViewer));

        sh.settings_hub.mouse_primary_right = true;
        let start_btn = sh.start_button_rect();
        assert!(!sh.is_all_apps_open());
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 1,
                pressed: true,
                x: (start_btn.x + 8) as i32,
                y: (start_btn.y + 8) as i32,
            },
            &mut dirty,
        );
        assert!(sh.is_all_apps_open());
        sh.set_all_apps_open(false, &mut dirty);

        let _ = sh.launch_or_focus_app(SystemAppId::Settings, &mut dirty);
        for _ in 0..20 {
            sh.step_animations(16, 220, 0, &mut dirty);
        }
        sh.settings_hub.mouse_natural_scroll = false;
        sh.settings_hub.mouse_speed_idx = 3;
        let swin = sh.windows.iter().find(|w| w.open && w.app == SystemAppId::Settings).unwrap().rect;
        sh.handle_input(
            InputEventMsg::PointerWheel {
                delta_x: 0,
                delta_y: 2,
                x: (swin.x + 48) as i32,
                y: (swin.y + 200) as i32,
            },
            &mut dirty,
        );
        assert!(sh.settings_hub().sidebar_scroll_y > 0);

        let mut th = sh.personalization_theme().clone();
        th.mode = theme::ThemeMode::Light;
        th.accent = theme::AccentPreset::Emerald;
        th.set_desktop_wallpaper("/sys/wallpapers/mist_peaks.png");
        th.set_lock_wallpaper("/sys/wallpapers/lock_minimal.png");
        th.wallpaper_fit = theme::WallpaperFit::Fit;
        sh.set_personalization_theme(th, &mut dirty);
        sh.settings_hub.display_night_shift = true;
        sh.settings_hub.display_warmth_idx = 2;
        sh.settings_hub.sound_volume_idx = 4;
        sh.settings_hub.lock_timeout_idx = 2;
        let blob = sh.export_persisted_settings_blob();

        let mut sh2 = LiberateDesktopShell::new(
            surface,
            InputModalityMask::POINTER | InputModalityMask::HW_KEYBOARD,
        );
        sh2.import_persisted_settings_blob(&blob, &mut dirty);
        assert_eq!(sh2.personalization_theme().mode, theme::ThemeMode::Light);
        assert_eq!(sh2.personalization_theme().accent, theme::AccentPreset::Emerald);
        assert_eq!(sh2.personalization_theme().desktop_wallpaper_path, "/sys/wallpapers/mist_peaks.png");
        assert_eq!(sh2.personalization_theme().lock_wallpaper_path, "/sys/wallpapers/lock_minimal.png");
        assert_eq!(sh2.personalization_theme().wallpaper_fit, theme::WallpaperFit::Fit);
        assert!(sh2.settings_hub().display_night_shift);
        assert_eq!(sh2.settings_hub().display_warmth_idx, 2);
        assert!(!sh2.settings_hub().menubar_show_ime);
        assert!(!sh2.settings_hub().menubar_show_control_center);
        assert!(sh2.settings_hub().menubar_autohide_fullscreen);
        assert!(!sh2.settings_hub().taskbar_show_recents);
        assert!(sh2.settings_hub().mouse_primary_right);
        assert!(!sh2.settings_hub().mouse_natural_scroll);
        assert_eq!(sh2.settings_hub().mouse_speed_idx, 3);
        assert_eq!(sh2.settings_hub().lock_timeout_idx, 2);
    }

    #[test]
    fn verify_x5a_volume_slider_and_dynamic_audio_devices() {
        let surface = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut sh = LiberateDesktopShell::new(
            surface,
            InputModalityMask::POINTER | InputModalityMask::HW_KEYBOARD,
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);

        assert_eq!(sh.settings_hub().audio_output_count, 0);
        assert!(sh.take_audio_test_tone_request().is_none());

        let devs = [
            settings_hub::AudioOutputDeviceInfo {
                name: alloc::string::String::from("VirtIO Sound PCM0"),
                kind: settings_hub::AudioDeviceKind::VirtioSoundPci,
                connected: true,
            },
            settings_hub::AudioOutputDeviceInfo {
                name: alloc::string::String::from("ICH9 HDA Line-Out"),
                kind: settings_hub::AudioDeviceKind::IntelHda,
                connected: true,
            },
        ];
        sh.set_audio_output_devices(&devs);
        assert_eq!(sh.settings_hub().audio_output_count, 2);

        let _ = sh.launch_or_focus_app(SystemAppId::Settings, &mut dirty);
        for _ in 0..20 {
            sh.step_animations(16, 220, 0, &mut dirty);
        }
        sh.set_settings_tab(settings_hub::SettingsTab::Sound, &mut dirty);
        let swin = sh.windows.iter().find(|w| w.open && w.app == SystemAppId::Settings).unwrap().rect;
        let (cx, cw) = LiberateDesktopShell::settings_content_bounds_for(swin);
        let sr = settings_hub::SettingsHubState::sound_volume_slider_rect(cx, cw, swin.y);
        let tx = (sr.x + 12 + ((sr.w - 24) * 60) / 100) as i32;
        let ty = (sr.y + sr.h / 2) as i32;
        sh.handle_input(InputEventMsg::PointerButton { button: 0, pressed: true, x: tx, y: ty }, &mut dirty);
        sh.handle_input(InputEventMsg::PointerMove { x: tx + 30, y: ty }, &mut dirty);
        sh.handle_input(InputEventMsg::PointerButton { button: 0, pressed: false, x: tx + 30, y: ty }, &mut dirty);

        assert!(sh.settings_hub().sound_volume_pct >= 60);
        let tone = sh.take_audio_test_tone_request().expect("release must queue test tone");
        assert!(tone.0 >= 60);
        assert_eq!(tone.1, settings_hub::AudioDeviceKind::VirtioSoundPci as u8);
    }

    #[test]
    fn verify_x6a_gamepad_deadzone_bayx_layout_and_desktop_stick_nav() {
        let surface = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut sh = LiberateDesktopShell::new(
            surface,
            InputModalityMask::POINTER | InputModalityMask::HW_KEYBOARD,
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);

        assert_eq!(sh.settings_hub().gamepad_count, 0);
        assert!(sh.settings_hub().filtered_active_gamepad_axes().is_none());

        let mut pad = settings_hub::GamepadDeviceSnapshot {
            name: alloc::string::String::from("VirtIO HID Gamepad"),
            transport: settings_hub::GamepadTransportKind::VirtioHid,
            vendor_id: 0x1AF4,
            product_id: 0x1052,
            lx_permille: 120,
            ly_permille: -80,
            ..Default::default()
        };
        sh.settings_hub.gamepad_deadzone_idx = 1; // 10%
        sh.sync_gamepads(core::slice::from_ref(&pad), &mut dirty);
        let (lx10, ly10, _, _) = sh.settings_hub().filtered_active_gamepad_axes().unwrap();
        assert!(lx10 > 0);
        assert_eq!(ly10, 0);

        sh.settings_hub.gamepad_deadzone_idx = 2; // 18%
        let (lx18, _, _, _) = sh.settings_hub().filtered_active_gamepad_axes().unwrap();
        assert_eq!(lx18, 0);

        sh.settings_hub.gamepad_layout_idx = 0;
        assert_eq!(
            sh.settings_hub().map_logical_gamepad_buttons(settings_hub::RAW_GP_BTN_SOUTH),
            settings_hub::LOG_GP_CONFIRM
        );
        sh.settings_hub.gamepad_layout_idx = 2; // Nintendo BAYX
        assert_eq!(
            sh.settings_hub().map_logical_gamepad_buttons(settings_hub::RAW_GP_BTN_SOUTH),
            settings_hub::LOG_GP_BACK
        );
        assert_eq!(
            sh.settings_hub().map_logical_gamepad_buttons(settings_hub::RAW_GP_BTN_EAST),
            settings_hub::LOG_GP_CONFIRM
        );

        sh.settings_hub.gamepad_desktop_navigation = true;
        sh.settings_hub.gamepad_deadzone_idx = 0; // 5%
        let start_btn = sh.start_button_rect();
        sh.handle_input(
            InputEventMsg::PointerMove {
                x: (start_btn.x + 10) as i32 + 40,
                y: (start_btn.y + 10) as i32,
            },
            &mut dirty,
        );
        let before_x = sh.cursor_pos().0;
        pad.lx_permille = -1000;
        sh.sync_gamepads(core::slice::from_ref(&pad), &mut dirty);
        sh.step_animations(80, 220, 0, &mut dirty);
        assert!(sh.cursor_pos().0 < before_x);

        sh.handle_input(
            InputEventMsg::PointerMove {
                x: (start_btn.x + 10) as i32,
                y: (start_btn.y + 10) as i32,
            },
            &mut dirty,
        );
        pad.lx_permille = 0;
        pad.raw_buttons = settings_hub::RAW_GP_BTN_EAST;
        assert!(!sh.is_all_apps_open());
        sh.sync_gamepads(core::slice::from_ref(&pad), &mut dirty);
        assert!(sh.is_all_apps_open());
        assert!(sh.take_gamepad_rumble_request().is_some());
    }

    #[test]
    fn verify_x6b_bluetooth_ui_honest_empty_vhci_attach_and_device_toggle_actions() {
        let surface = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut sh = LiberateDesktopShell::new(
            surface,
            InputModalityMask::POINTER | InputModalityMask::HW_KEYBOARD,
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);

        // 1. 開機無藍牙硬體時誠實顯示未偵測，無假連線
        assert!(!sh.settings_hub().bt_adapter_present);
        assert_eq!(sh.settings_hub().bt_device_count, 0);
        assert_eq!(sh.settings_hub().bt_connected_mask, 0);

        let _ = sh.launch_or_focus_app(SystemAppId::Settings, &mut dirty);
        for _ in 0..20 {
            sh.step_animations(16, 220, 0, &mut dirty);
        }
        sh.set_settings_tab(settings_hub::SettingsTab::Bluetooth, &mut dirty);
        let swin = sh
            .windows
            .iter()
            .find(|w| w.open && w.app == SystemAppId::Settings)
            .unwrap()
            .rect;
        let (cx, cw) = LiberateDesktopShell::settings_content_bounds_for(swin);
        let y0 = swin.y + 84;

        // 一般藍牙分頁在無控制器硬件時灰階停用，不再暴露 vhci0 測試按鈕
        let bx = (cx + cw / 2) as i32;
        let by = (y0 + 116) as i32;
        sh.handle_input(
            InputEventMsg::PointerButton { button: 0, pressed: true, x: bx, y: by },
            &mut dirty,
        );
        sh.handle_input(
            InputEventMsg::PointerButton { button: 0, pressed: false, x: bx, y: by },
            &mut dirty,
        );
        assert_eq!(sh.take_pending_bluetooth_action(), None);

        // 2. 注入已探測到之 HCI 控制器與 2 台掃描裝置，點擊第一列觸發配對連線
        let devs = [
            settings_hub::BtPeripheralSnapshot {
                name: alloc::string::String::from("Liberate Buds Pro"),
                bd_addr_str: alloc::string::String::from("A4:C1:38:20:11:01"),
                profile: settings_hub::BtProfileKind::AudioSinkA2dp,
                rssi_dbm: -46,
                paired: false,
                connected: false,
            },
            settings_hub::BtPeripheralSnapshot {
                name: alloc::string::String::from("DualSense Wireless Controller"),
                bd_addr_str: alloc::string::String::from("E8:48:B8:64:22:09"),
                profile: settings_hub::BtProfileKind::HidGamepad,
                rssi_dbm: -52,
                paired: false,
                connected: false,
            },
        ];
        sh.sync_bluetooth_state(
            true,
            true,
            true,
            false,
            false,
            "Virtual HCI 5.3 (vhci0)  |  52:54:00:B7:00:01",
            "HCI CMD:5 EVT:9 ACL:0",
            &devs,
            &mut dirty,
        );
        assert!(sh.settings_hub().bt_adapter_present);
        assert_eq!(sh.settings_hub().bt_device_count, 2);

        let r0 = settings_hub::SettingsHubState::list_row_rect(cx, cw, y0 + 134, 0, 32, 6);
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (r0.x + 24) as i32,
                y: (r0.y + 12) as i32,
            },
            &mut dirty,
        );
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: false,
                x: (r0.x + 24) as i32,
                y: (r0.y + 12) as i32,
            },
            &mut dirty,
        );
        assert_eq!(
            sh.take_pending_bluetooth_action(),
            Some(ShellBluetoothAction::ToggleDevice(0))
        );
    }

    #[test]
    fn verify_x7a_wifi_honest_no_nic_dhcp_sim80211_and_dns_ipv6_actions() {
        let surface = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut sh = LiberateDesktopShell::new(
            surface,
            InputModalityMask::POINTER | InputModalityMask::HW_KEYBOARD,
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);

        assert!(!sh.settings_hub().net_nic_present);
        assert!(!sh.settings_hub().wifi_80211_present);
        assert!(!sh.settings_hub().wifi_banner_sub.contains("10.0.2.15"));

        let _ = sh.launch_or_focus_app(SystemAppId::Settings, &mut dirty);
        for _ in 0..20 {
            sh.step_animations(16, 220, 0, &mut dirty);
        }
        sh.set_settings_tab(settings_hub::SettingsTab::Wifi, &mut dirty);
        let swin = sh
            .windows
            .iter()
            .find(|w| w.open && w.app == SystemAppId::Settings)
            .unwrap()
            .rect;
        let (cx, cw) = LiberateDesktopShell::settings_content_bounds_for(swin);
        let y0 = swin.y + 84;

        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (cx + 24) as i32,
                y: (y0 + 116) as i32,
            },
            &mut dirty,
        );
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: false,
                x: (cx + 24) as i32,
                y: (y0 + 116) as i32,
            },
            &mut dirty,
        );
        assert_eq!(sh.take_pending_network_ui_action(), None);

        sh.sync_network_interface_state(
            true,
            true,
            true,
            true,
            false,
            false,
            "eth0 (VirtIO-Net)  |  52:54:00:12:34:56",
            "IPv4 192.168.50.42",
            "DHCP · 3600s",
            "192.168.50.1",
            &[],
            &mut dirty,
        );
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (cx + 24) as i32,
                y: (y0 + 116) as i32,
            },
            &mut dirty,
        );
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: false,
                x: (cx + 24) as i32,
                y: (y0 + 116) as i32,
            },
            &mut dirty,
        );
        assert_eq!(
            sh.take_pending_network_ui_action(),
            Some(ShellNetworkAction::DhcpRenew)
        );

        sh.set_settings_tab(settings_hub::SettingsTab::AdvancedNetwork, &mut dirty);
        // 向下捲動越過頂部 L3/L4 狀態防火牆區塊，確保 IPv6 與 DNS 列表落入設定視窗可視區
        for _ in 0..16 {
            if sh.settings_scroll_y() >= 200 {
                break;
            }
            let prev_sc = sh.settings_scroll_y();
            sh.handle_input(
                InputEventMsg::PointerWheel {
                    delta_x: 0,
                    delta_y: -2,
                    x: (cx + 40) as i32,
                    y: (y0 + 60) as i32,
                },
                &mut dirty,
            );
            if sh.settings_scroll_y() == prev_sc {
                break;
            }
        }
        let sc_adv = sh.settings_scroll_y();
        let ipv6_r = settings_hub::SettingsHubState::grid_cell_rect(cx, cw, y0 + 268, 2, 0, 34, 8);
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (ipv6_r.x + 24) as i32,
                y: (ipv6_r.y + 14 - sc_adv) as i32,
            },
            &mut dirty,
        );
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: false,
                x: (ipv6_r.x + 24) as i32,
                y: (ipv6_r.y + 14 - sc_adv) as i32,
            },
            &mut dirty,
        );
        assert_eq!(
            sh.take_pending_network_ui_action(),
            Some(ShellNetworkAction::SetIpv6(false))
        );

        let dns1_r = settings_hub::SettingsHubState::list_row_rect(cx, cw, y0 + 360, 1, 28, 5);
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (dns1_r.x + 24) as i32,
                y: (dns1_r.y + 12 - sc_adv) as i32,
            },
            &mut dirty,
        );
        sh.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: false,
                x: (dns1_r.x + 24) as i32,
                y: (dns1_r.y + 12 - sc_adv) as i32,
            },
            &mut dirty,
        );
        assert_eq!(
            sh.take_pending_network_ui_action(),
            Some(ShellNetworkAction::SetDnsProfile(1))
        );
    }

    #[test]
    fn verify_x7b_vpn_toggle_kill_switch_split_tunnel_rekey_and_drop_actions() {
        let surface = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut sh = LiberateDesktopShell::new(
            surface,
            InputModalityMask::POINTER | InputModalityMask::HW_KEYBOARD,
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);

        assert!(!sh.settings_hub().vpn_connected);
        assert!(!sh.settings_hub().vpn_kill_switch);
        assert_eq!(
            sh.export_persisted_settings_blob(),
            settings_hub::DEFAULT_PERSISTED_SETTINGS_BLOB
        );

        let _ = sh.launch_or_focus_app(SystemAppId::Settings, &mut dirty);
        for _ in 0..20 {
            sh.step_animations(16, 220, 0, &mut dirty);
        }
        sh.set_settings_tab(settings_hub::SettingsTab::Vpn, &mut dirty);
        let swin = sh
            .windows
            .iter()
            .find(|w| w.open && w.app == SystemAppId::Settings)
            .unwrap()
            .rect;
        let (cx, cw) = LiberateDesktopShell::settings_content_bounds_for(swin);
        let y0 = swin.y + 84;

        let click = |shell: &mut LiberateDesktopShell, d: &mut DirtyRegionSet, x: i32, y: i32| {
            shell.handle_input(InputEventMsg::PointerButton { button: 0, pressed: true, x, y }, d);
            shell.handle_input(InputEventMsg::PointerButton { button: 0, pressed: false, x, y }, d);
        };

        // 1. 點擊 VPN Tunnel (col 0), Kill-Switch (col 1), Split Tunnel (col 2)
        click(&mut sh, &mut dirty, (cx + cw / 6) as i32, (y0 + 16) as i32);
        assert_eq!(sh.take_pending_network_ui_action(), Some(ShellNetworkAction::VpnSetConnected(true)));

        click(&mut sh, &mut dirty, (cx + cw / 2) as i32, (y0 + 16) as i32);
        assert_eq!(sh.take_pending_network_ui_action(), Some(ShellNetworkAction::VpnSetKillSwitch(true)));

        click(&mut sh, &mut dirty, (cx + (cw * 5) / 6) as i32, (y0 + 16) as i32);
        assert_eq!(sh.take_pending_network_ui_action(), Some(ShellNetworkAction::VpnSetSplitTunnel(true)));

        // 2. 點擊 Rekey / Probe (col 0 @ y0+104) 與 Drop Test (col 1 @ y0+104)
        click(&mut sh, &mut dirty, (cx + 24) as i32, (y0 + 116) as i32);
        assert_eq!(sh.take_pending_network_ui_action(), Some(ShellNetworkAction::VpnRekeyOrProbe));

        click(&mut sh, &mut dirty, (cx + cw - 24) as i32, (y0 + 116) as i32);
        assert_eq!(sh.take_pending_network_ui_action(), Some(ShellNetworkAction::VpnResetCounters));

        // 3. 選擇節點 2 (OpenVPN - DevLab)
        let r2 = settings_hub::SettingsHubState::list_row_rect(cx, cw, y0 + 142, 2, 32, 6);
        click(&mut sh, &mut dirty, (r2.x + 24) as i32, (r2.y + 12) as i32);
        assert_eq!(sh.take_pending_network_ui_action(), Some(ShellNetworkAction::VpnSelectProfile(2)));
    }

    #[test]
    fn verify_x8a_printers_scanners_honest_pdf_default_mdns_ipp_and_escl_actions() {
        let surface = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut sh = LiberateDesktopShell::new(
            surface,
            InputModalityMask::POINTER | InputModalityMask::HW_KEYBOARD,
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);

        assert!(!sh.settings_hub().print_has_network_device);
        assert_eq!(sh.settings_hub().print_queue_count, 1);
        assert_eq!(
            sh.settings_hub().print_queues[0].proto,
            settings_hub::PrintQueueProtoKind::BuiltInPdf
        );

        let _ = sh.launch_or_focus_app(SystemAppId::Settings, &mut dirty);
        for _ in 0..20 {
            sh.step_animations(16, 220, 0, &mut dirty);
        }
        sh.set_settings_tab(settings_hub::SettingsTab::PrintersScanners, &mut dirty);
        let swin = sh
            .windows
            .iter()
            .find(|w| w.open && w.app == SystemAppId::Settings)
            .unwrap()
            .rect;
        let (cx, cw) = LiberateDesktopShell::settings_content_bounds_for(swin);
        let y0 = swin.y + 84;

        let click = |shell: &mut LiberateDesktopShell, d: &mut DirtyRegionSet, x: i32, y: i32| {
            shell.handle_input(InputEventMsg::PointerButton { button: 0, pressed: true, x, y }, d);
            shell.handle_input(InputEventMsg::PointerButton { button: 0, pressed: false, x, y }, d);
        };

        // 1. 點擊 mDNS / IPP 探索與列印測試頁 (y0 + 96, 2 cols；ipp-sim0 已移入開發人員模式)
        click(&mut sh, &mut dirty, (cx + cw / 4) as i32, (y0 + 110) as i32);
        assert_eq!(sh.take_pending_network_ui_action(), Some(ShellNetworkAction::PrintDiscoverNow));

        click(&mut sh, &mut dirty, (cx + (cw * 3) / 4) as i32, (y0 + 110) as i32);
        assert_eq!(sh.take_pending_network_ui_action(), Some(ShellNetworkAction::PrintTestPage));

        // 2. 點擊 600 DPI (col 2 @ y0+278) 與 eSCL 立即掃描 (col 3 @ y0+278)
        click(&mut sh, &mut dirty, (cx + (cw * 5) / 8) as i32, (y0 + 292) as i32);
        assert_eq!(sh.take_pending_network_ui_action(), Some(ShellNetworkAction::ScannerSetDpi(2)));

        click(&mut sh, &mut dirty, (cx + (cw * 7) / 8) as i32, (y0 + 292) as i32);
        assert_eq!(sh.take_pending_network_ui_action(), Some(ShellNetworkAction::ScannerTriggerEsclScan));
    }

    #[test]
    fn verify_x8b_internet_accounts_kms_dav_sync_and_vfs_ui_actions() {
        let surface = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut sh = LiberateDesktopShell::new(
            surface,
            InputModalityMask::POINTER | InputModalityMask::HW_KEYBOARD,
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);

        assert!(!sh.settings_hub().inet_dav_sim_attached);
        assert_eq!(sh.settings_hub().inet_vfs_files_written, 0);

        let _ = sh.launch_or_focus_app(SystemAppId::Settings, &mut dirty);
        for _ in 0..20 {
            sh.step_animations(16, 220, 0, &mut dirty);
        }
        sh.set_settings_tab(settings_hub::SettingsTab::InternetAccounts, &mut dirty);
        let swin = sh
            .windows
            .iter()
            .find(|w| w.open && w.app == SystemAppId::Settings)
            .unwrap()
            .rect;
        let (cx, cw) = LiberateDesktopShell::settings_content_bounds_for(swin);
        let y0 = swin.y + 84;

        let click = |shell: &mut LiberateDesktopShell, d: &mut DirtyRegionSet, x: i32, y: i32| {
            shell.handle_input(InputEventMsg::PointerButton { button: 0, pressed: true, x, y }, d);
            shell.handle_input(InputEventMsg::PointerButton { button: 0, pressed: false, x, y }, d);
        };

        // 1. 點擊「立即同步」與「輪換 KMS 憑證」(y0 + 140, 2 cols；dav-sim0 已移入開發人員模式)
        click(&mut sh, &mut dirty, (cx + cw / 4) as i32, (y0 + 154) as i32);
        assert_eq!(sh.take_pending_network_ui_action(), Some(ShellNetworkAction::InetSyncNow));

        click(&mut sh, &mut dirty, (cx + (cw * 3) / 4) as i32, (y0 + 154) as i32);
        assert_eq!(sh.take_pending_network_ui_action(), Some(ShellNetworkAction::InetRotateKmsTokens));

        // 2. 切換帳戶列 #1 (Enterprise IMAP / SMTP)
        let row1 = settings_hub::SettingsHubState::list_row_rect(cx, cw, y0 + 178, 1, 30, 5);
        click(&mut sh, &mut dirty, (row1.x + 24) as i32, (row1.y + 12) as i32);
        assert_eq!(sh.take_pending_network_ui_action(), Some(ShellNetworkAction::InetToggleAccount(1)));
    }

    #[test]
    fn verify_x9_giant_clock_desktop_pill_macos_cc_and_dev_sim_isolation() {
        // 1. 巨型鎖屏時鐘字級真正解鎖至 88px (line_height = 100px) 與 30px 日期
        assert_eq!(services_compositor::style_for_scale(5).size_px, 88);
        assert_eq!(services_compositor::line_height_for_scale(5), 100);
        assert_eq!(services_compositor::style_for_scale(4).size_px, 64);
        assert_eq!(services_compositor::style_for_scale(3).size_px, 30);

        // 2. Taskbar 右下角虛擬桌面顯示「桌面」/「桌面 1/2」
        assert_eq!(
            LiberateDesktopShell::workspace_pill_label(LocaleId::ZhHk, 0, 1),
            "桌面"
        );
        assert_eq!(
            LiberateDesktopShell::workspace_pill_label(LocaleId::ZhHk, 0, 2),
            "桌面 1/2"
        );
        assert_eq!(
            LiberateDesktopShell::workspace_pill_label(LocaleId::EnUs, 0, 1),
            "Desktop"
        );

        // 3. 虛擬模擬器只限開發人員模式啟用後於 DeveloperMode 分頁操作
        let surface = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut sh = LiberateDesktopShell::new(
            surface,
            InputModalityMask::POINTER | InputModalityMask::HW_KEYBOARD,
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);
        assert!(!sh.security_ui.active_user_developer_mode());
        assert!(!settings_hub::SettingsTab::DeveloperMode.is_visible(false));

        sh.security_ui.enable_dev_mode_for_test();
        assert!(sh.security_ui.active_user_developer_mode());

        let _ = sh.launch_or_focus_app(SystemAppId::Settings, &mut dirty);
        for _ in 0..20 {
            sh.step_animations(16, 220, 0, &mut dirty);
        }
        sh.set_settings_category(SettingsCategory::DeveloperMode, &mut dirty);
        let swin = sh
            .windows
            .iter()
            .find(|w| w.open && w.app == SystemAppId::Settings)
            .unwrap()
            .rect;
        let (cx, cw) = LiberateDesktopShell::settings_content_bounds_for(swin);

        let click = |shell: &mut LiberateDesktopShell, d: &mut DirtyRegionSet, r: Rect| {
            let x = (r.x + r.w / 2) as i32;
            let y = (r.y + r.h / 2) as i32;
            shell.handle_input(InputEventMsg::PointerButton { button: 0, pressed: true, x, y }, d);
            shell.handle_input(InputEventMsg::PointerButton { button: 0, pressed: false, x, y }, d);
        };

        click(&mut sh, &mut dirty, security_ui::SecurityAndIdentityUi::dev_sim_btn_rect(cx, cw, swin.y, 0));
        assert_eq!(sh.take_pending_bluetooth_action(), Some(ShellBluetoothAction::AttachVirtualHci));

        click(&mut sh, &mut dirty, security_ui::SecurityAndIdentityUi::dev_sim_btn_rect(cx, cw, swin.y, 1));
        assert_eq!(sh.take_pending_network_ui_action(), Some(ShellNetworkAction::AttachVirtual80211));

        click(&mut sh, &mut dirty, security_ui::SecurityAndIdentityUi::dev_sim_btn_rect(cx, cw, swin.y, 2));
        assert_eq!(sh.take_pending_network_ui_action(), Some(ShellNetworkAction::PrintAttachSim));

        click(&mut sh, &mut dirty, security_ui::SecurityAndIdentityUi::dev_sim_btn_rect(cx, cw, swin.y, 3));
        assert_eq!(sh.take_pending_network_ui_action(), Some(ShellNetworkAction::InetAttachDavSim));

        click(&mut sh, &mut dirty, security_ui::SecurityAndIdentityUi::dev_sim_btn_rect(cx, cw, swin.y, 4));
        assert_eq!(sh.take_pending_network_ui_action(), Some(ShellNetworkAction::VpnDropOrReset));
    }

    #[test]
    fn verify_x10b_sound_greyed_disabled_when_no_audio_hardware() {
        let surface = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut sh = LiberateDesktopShell::new(
            surface,
            InputModalityMask::POINTER | InputModalityMask::HW_KEYBOARD,
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);
        assert_eq!(sh.settings_hub().audio_output_count, 0);

        let _ = sh.launch_or_focus_app(SystemAppId::Settings, &mut dirty);
        for _ in 0..20 {
            sh.step_animations(16, 220, 0, &mut dirty);
        }
        sh.set_settings_tab(settings_hub::SettingsTab::Sound, &mut dirty);
        let swin = sh.windows.iter().find(|w| w.open && w.app == SystemAppId::Settings).unwrap().rect;
        let (cx, cw) = LiberateDesktopShell::settings_content_bounds_for(swin);

        let init_vol = sh.settings_hub().sound_volume_pct;
        let sr = settings_hub::SettingsHubState::sound_volume_slider_rect(cx, cw, swin.y);
        let tr = settings_hub::SettingsHubState::sound_test_tone_rect(cx, cw, swin.y);

        // 無音效輸出裝置時點擊音量滑桿與測試音效按鈕皆應停用無效
        sh.handle_input(
            InputEventMsg::PointerButton { button: 0, pressed: true, x: (sr.x + 20) as i32, y: (sr.y + 10) as i32 },
            &mut dirty,
        );
        sh.handle_input(
            InputEventMsg::PointerButton { button: 0, pressed: false, x: (sr.x + 20) as i32, y: (sr.y + 10) as i32 },
            &mut dirty,
        );
        assert_eq!(sh.settings_hub().sound_volume_pct, init_vol);

        sh.handle_input(
            InputEventMsg::PointerButton { button: 0, pressed: true, x: (tr.x + 12) as i32, y: (tr.y + 10) as i32 },
            &mut dirty,
        );
        sh.handle_input(
            InputEventMsg::PointerButton { button: 0, pressed: false, x: (tr.x + 12) as i32, y: (tr.y + 10) as i32 },
            &mut dirty,
        );
        assert!(sh.take_audio_test_tone_request().is_none());
    }

    #[test]
    fn verify_x10a_logical_dpi_scaling_not_magnifier_and_multi_display_caps() {
        let surface = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut sh = LiberateDesktopShell::new(
            surface,
            InputModalityMask::POINTER | InputModalityMask::HW_KEYBOARD,
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);

        assert_eq!(sh.settings_hub().display_output_count, 1);
        assert_eq!(sh.ui_scale_permille(), 1000);
        assert_eq!(sh.accessibility().zoom_permille, 1000);

        let _ = sh.launch_or_focus_app(SystemAppId::Settings, &mut dirty);
        for _ in 0..20 {
            sh.step_animations(16, 220, 0, &mut dirty);
        }
        sh.set_settings_tab(settings_hub::SettingsTab::Displays, &mut dirty);
        let swin = sh.windows.iter().find(|w| w.open && w.app == SystemAppId::Settings).unwrap().rect;
        let (cx, cw) = LiberateDesktopShell::settings_content_bounds_for(swin);
        let y0 = swin.y + 84;

        let click = |shell: &mut LiberateDesktopShell, d: &mut DirtyRegionSet, r: Rect| {
            let x = (r.x + r.w / 2) as i32;
            let y = (r.y + r.h / 2) as i32;
            shell.handle_input(InputEventMsg::PointerButton { button: 0, pressed: true, x, y }, d);
            shell.handle_input(InputEventMsg::PointerButton { button: 0, pressed: false, x, y }, d);
        };

        // 1. 單螢幕下點擊多螢幕模式 (ExtendLeft) 應被灰階攔截
        click(&mut sh, &mut dirty, settings_hub::SettingsHubState::grid_cell_rect(cx, cw, y0 + 88, 3, 1, 30, 6));
        assert_eq!(sh.settings_hub().display_multi_mode, 0);

        // 2. 切換色彩描述檔至 Display P3
        click(&mut sh, &mut dirty, settings_hub::SettingsHubState::grid_cell_rect(cx, cw, y0 + 290, 3, 1, 30, 6));
        assert_eq!(
            sh.settings_hub().active_display_color_profile(),
            services_compositor::DisplayColorProfile::DisplayP3
        );

        // 3. 注入 2 台顯示器後多螢幕模式 (Mirror) 解鎖；未支援硬件能力仍保持灰階攔截
        sh.set_display_outputs(&[
            settings_hub::DisplayOutputInfo::default_primary(1920, 1080, true),
            settings_hub::DisplayOutputInfo {
                scanout_id: 1,
                name: alloc::string::String::from("VirtIO-GPU 2D · Display 2"),
                width: 1280,
                height: 800,
                refresh_hz: 60,
                color_depth_bits: 8,
                primary: false,
                supports_auto_brightness: false,
                supports_vrr: false,
                supports_10bit_hdr: false,
                supports_120hz: false,
            },
        ]);
        assert_eq!(sh.settings_hub().display_output_count, 2);
        click(&mut sh, &mut dirty, settings_hub::SettingsHubState::grid_cell_rect(cx, cw, y0 + 88, 3, 2, 30, 6));
        assert_eq!(sh.settings_hub().display_multi_mode, 2);
        assert!(!sh.settings_hub().display_vrr_enabled);
        assert!(!sh.settings_hub().display_auto_brightness);

        // 4. 點擊 150% 介面縮放：應啟用真正 GUI 邏輯 DPI 縮放，輔助放大鏡維持 1000
        click(&mut sh, &mut dirty, settings_hub::SettingsHubState::grid_cell_rect(cx, cw, y0 + 146, 5, 2, 32, 6));
        assert_eq!(sh.ui_scale_permille(), 1500);
        assert_eq!(sh.accessibility().zoom_permille, 1000);
        assert_eq!(sh.physical_surface().width, 1024);
        assert_eq!(sh.surface.width, 683);
        assert_eq!(sh.surface.height, 512);

        // 物理座標 (600, 300) 於 150% 縮放時精準映射至邏輯座標 (400, 200)
        sh.handle_input(InputEventMsg::PointerMove { x: 600, y: 300 }, &mut dirty);
        assert_eq!(sh.cursor_pos(), (600, 300));
        assert_eq!((sh.cursor_x, sh.cursor_y), (400, 200));

        let mut scene = SceneBuilder::new(LiberatePalette::DEEP_CANVAS);
        sh.build_scene(&mut scene);
        assert_eq!(scene.ui_scale_permille(), 1500);
        assert_eq!(scene.display_post_fx().zoom_permille, 1000);
    }

    #[test]
    fn verify_x11a_advanced_network_firewall_and_macos_privacy_matrix() {
        let surface = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut sh = LiberateDesktopShell::new(
            surface,
            InputModalityMask::POINTER | InputModalityMask::HW_KEYBOARD,
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);
        let _ = sh.launch_or_focus_app(SystemAppId::Settings, &mut dirty);
        for _ in 0..16 {
            sh.step_animations(16, 220, 0, &mut dirty);
        }

        let click = |shell: &mut LiberateDesktopShell, d: &mut DirtyRegionSet, r: Rect| {
            let x = (r.x + r.w / 2) as i32;
            let y = (r.y + r.h / 2) as i32;
            shell.handle_input(InputEventMsg::PointerButton { button: 0, pressed: true, x, y }, d);
            shell.handle_input(InputEventMsg::PointerButton { button: 0, pressed: false, x, y }, d);
        };

        // 1. 進階網絡：驗證 L3/L4 狀態防火牆入站策略與埠號規則直發 ShellNetworkAction
        sh.set_settings_tab(settings_hub::SettingsTab::AdvancedNetwork, &mut dirty);
        let swin = sh.windows.iter().find(|w| w.open && w.app == SystemAppId::Settings).unwrap().rect;
        let (cx, cw) = LiberateDesktopShell::settings_content_bounds_for(swin);
        let y0 = swin.y + 84;

        assert!(sh.settings_hub().fw_enabled);
        assert!(sh.settings_hub().fw_stealth_mode);
        click(&mut sh, &mut dirty, settings_hub::SettingsHubState::grid_cell_rect(cx, cw, y0 + 118, 2, 0, 30, 6));
        assert_eq!(sh.take_pending_network_ui_action(), Some(ShellNetworkAction::FirewallTogglePortRule(0)));

        click(&mut sh, &mut dirty, settings_hub::SettingsHubState::grid_cell_rect(cx, cw, y0 + 62, 3, 1, 30, 6));
        assert_eq!(sh.take_pending_network_ui_action(), Some(ShellNetworkAction::FirewallSetInboundPolicy(1)));

        // 2. 私隱與保安：驗證 macOS 風格 8 項私隱服務矩陣發送 SetGlobalPrivacyPerm
        sh.set_settings_tab(settings_hub::SettingsTab::PrivacyPermissions, &mut dirty);
        let cam_cell = security_ui::SecurityAndIdentityUi::settings_privacy_matrix_cell_rect(cx, cw, swin.y, 1);
        click(&mut sh, &mut dirty, cam_cell);
        assert_eq!(
            sh.pop_security_action(),
            Some(security_ui::ShellSecurityAction::SetGlobalPrivacyPerm {
                perm_bit: security_ui::PRIV_PERM_CAMERA,
                grant: true,
            })
        );
    }

    #[test]
    fn verify_x11b_macos_accessibility_groups_multisegment_menus_and_descriptions() {
        let surface = DisplaySurfaceInfo::desktop_default(1024, 768, 32);
        let mut sh = LiberateDesktopShell::new(
            surface,
            InputModalityMask::POINTER | InputModalityMask::HW_KEYBOARD,
        );
        let mut dirty = DirtyRegionSet::new(1024, 768);
        let _ = sh.launch_or_focus_app(SystemAppId::Settings, &mut dirty);
        for _ in 0..16 {
            sh.step_animations(16, 220, 0, &mut dirty);
        }
        sh.set_settings_tab(settings_hub::SettingsTab::Accessibility, &mut dirty);

        let swin = sh.windows.iter().find(|w| w.open && w.app == SystemAppId::Settings).unwrap().rect;
        let (cx, cw) = LiberateDesktopShell::settings_content_bounds_for(swin);
        let y0 = swin.y + 84;

        let scroll_and_click = |shell: &mut LiberateDesktopShell, d: &mut DirtyRegionSet, r: Rect| {
            let mid_y = (r.y + r.h / 2) as i32;
            for _ in 0..40 {
                let sc = shell.settings_scroll_y() as i32;
                let screen_y = mid_y - sc;
                if screen_y >= (swin.y as i32 + 88) && screen_y <= (swin.bottom() as i32 - 16) {
                    break;
                }
                let prev = shell.settings_scroll_y();
                let dy = if screen_y > (swin.bottom() as i32 - 16) { -2 } else { 2 };
                shell.handle_input(
                    InputEventMsg::PointerWheel {
                        delta_x: 0,
                        delta_y: dy,
                        x: (cx + 40) as i32,
                        y: (swin.y + 160) as i32,
                    },
                    d,
                );
                if shell.settings_scroll_y() == prev {
                    break;
                }
            }
            let sc = shell.settings_scroll_y() as i32;
            let x = (r.x + r.w / 2) as i32;
            let y = mid_y - sc;
            shell.handle_input(InputEventMsg::PointerButton { button: 0, pressed: true, x, y }, d);
            shell.handle_input(InputEventMsg::PointerButton { button: 0, pressed: false, x, y }, d);
        };

        // 1. 視覺組：一鍵直選「螢幕縮放 200%」（第 3 段 index=2，無需盲目循環點擊）
        let zoom_200 = settings_hub::SettingsHubState::a11y_segment_option_rect(
            cx,
            cw,
            y0 + settings_hub::SettingsHubState::A11Y_Y_VISION_ZOOM,
            42,
            4,
            2,
        );
        scroll_and_click(&mut sh, &mut dirty, zoom_200);
        assert_eq!(sh.accessibility().zoom_permille, 2000);

        // 2. 視覺組：一鍵直選「動態文字比例 130%」並驗證 SceneBuilder OpenType 文字比例獨立生效
        let text_130 = settings_hub::SettingsHubState::a11y_segment_option_rect(
            cx,
            cw,
            y0 + settings_hub::SettingsHubState::A11Y_Y_VISION_TEXT_SCALE,
            42,
            4,
            2,
        );
        scroll_and_click(&mut sh, &mut dirty, text_130);
        assert_eq!(sh.accessibility().text_scale_permille, 1300);
        assert_eq!(sh.ui_scale_permille(), 1000);

        // 3. 視覺組：一鍵直選「色彩濾鏡 -> 綠色弱 (Deuteranopia)」(第 4 段 index=3)
        let cf_deutan = settings_hub::SettingsHubState::a11y_segment_option_rect(
            cx,
            cw,
            y0 + settings_hub::SettingsHubState::A11Y_Y_VISION_COLOR_FILTER,
            42,
            5,
            3,
        );
        scroll_and_click(&mut sh, &mut dirty, cf_deutan);
        assert_eq!(
            sh.accessibility().color_filter,
            accessibility::ColorFilterMode::Deuteranopia
        );

        let mut scene = SceneBuilder::new(LiberatePalette::DEEP_CANVAS);
        sh.build_scene(&mut scene);
        assert_eq!(scene.text_scale_permille(), 1300);

        // 4. 聽覺組：點擊「單聲道音訊合併」同步更新 sound_mono_audio
        let mono_card = settings_hub::SettingsHubState::a11y_toggle_card_rect(
            cx,
            cw,
            y0,
            settings_hub::SettingsHubState::A11Y_Y_HEARING_MONO,
        );
        scroll_and_click(&mut sh, &mut dirty, mono_card);
        assert!(sh.settings_hub().sound_mono_audio);

        // 5. 動作與互動組：一鍵直選「指標大小 -> 2.5x 最大」(index=3)
        let cur_25x = settings_hub::SettingsHubState::a11y_segment_option_rect(
            cx,
            cw,
            y0 + settings_hub::SettingsHubState::A11Y_Y_MOTOR_CURSOR,
            42,
            4,
            3,
        );
        scroll_and_click(&mut sh, &mut dirty, cur_25x);
        assert_eq!(sh.accessibility().cursor_scale_permille, 2500);

        // 6. 動作與互動組：開啟「慢速鍵」並一鍵直選「500 ms 長」(index=2)
        let sk_hdr = Rect::new(
            cx,
            y0 + settings_hub::SettingsHubState::A11Y_Y_MOTOR_SLOW_KEYS,
            cw,
            36,
        );
        scroll_and_click(&mut sh, &mut dirty, sk_hdr);
        assert!(sh.accessibility().slow_keys_enabled);

        let sk_500 = settings_hub::SettingsHubState::a11y_segment_option_rect(
            cx,
            cw,
            y0 + settings_hub::SettingsHubState::A11Y_Y_MOTOR_SLOW_KEYS,
            46,
            4,
            2,
        );
        scroll_and_click(&mut sh, &mut dirty, sk_500);
        assert_eq!(sh.accessibility().slow_keys_delay_ms, 500);
    }
}
