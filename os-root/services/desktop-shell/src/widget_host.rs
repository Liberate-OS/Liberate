// services/desktop-shell/src/widget_host.rs
// 階段 X13-A：LiberateWidget (.lbw) 開放小工具套件標準與跨表面（桌面 / Start Menu / 鎖定畫面）統一 WidgetHost
// 純安全 Rust（繼承 crate 頂層 `#![forbid(unsafe_code)]`，相容 `no_std + alloc`）

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use abi::branding::{LiberatePalette, RgbColor, RgbaColor};
use services_compositor::{line_height_for_scale, measure_text_width, Rect, SceneBuilder, UiIconKind};
use services_i18n::{tr, LocaleId, TextKey};

pub const SURFACE_DESKTOP: u8 = 0x01;
pub const SURFACE_START_MENU: u8 = 0x02;
pub const SURFACE_LOCK_SCREEN: u8 = 0x04;
pub const SURFACE_ALL: u8 = SURFACE_DESKTOP | SURFACE_START_MENU | SURFACE_LOCK_SCREEN;

pub const MAX_PINNED_DESKTOP_WIDGETS: usize = 12;
pub const MAX_REGISTERED_WIDGETS: usize = 24;
pub const MAX_WIDGET_NODES: usize = 6;
pub const MAX_WIDGET_SETTINGS_ROWS: usize = 12;

/// 小工具封裝來源標記（X13-A 原生支援 `.lbw`，X13-B 擴展五大跨平台轉接器）
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WidgetOrigin {
    LiberateLbw,
    Win11Widget,
    WinGadget,
    AndroidAppWidget,
    MacDashboard,
    AppleWidgetKit,
}

impl WidgetOrigin {
    pub const fn badge(self) -> &'static str {
        match self {
            Self::LiberateLbw => "LBW",
            Self::Win11Widget => "WIN11",
            Self::WinGadget => "GADGET",
            Self::AndroidAppWidget => "ANDROID",
            Self::MacDashboard => "WDGT",
            Self::AppleWidgetKit => "WKIT",
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WidgetSizeClass {
    LockCompact,
    Small,
    Medium,
    Wide,
    Large,
}

impl WidgetSizeClass {
    pub fn parse(s: &str) -> Self {
        if s.eq_ignore_ascii_case("compact") || s.eq_ignore_ascii_case("lock") {
            Self::LockCompact
        } else if s.eq_ignore_ascii_case("small") {
            Self::Small
        } else if s.eq_ignore_ascii_case("wide") {
            Self::Wide
        } else if s.eq_ignore_ascii_case("large") {
            Self::Large
        } else {
            Self::Medium
        }
    }

    pub const fn desktop_default_dims(self) -> (u32, u32) {
        match self {
            Self::LockCompact | Self::Small => (236, 144),
            Self::Medium => (276, 152),
            Self::Wide => (336, 156),
            Self::Large => (336, 210),
        }
    }
}

/// 向下相容既有桌面小工具列舉，並以 `CustomPackage(u16)` 無縫擴展任意第三方套件索引
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DesktopWidgetKind {
    SystemTelemetry,
    SecurityIme,
    NetworkStatus,
    RemovableStorage,
    CustomPackage(u16),
}

impl DesktopWidgetKind {
    #[inline]
    pub const fn to_package_idx(self) -> usize {
        match self {
            Self::SystemTelemetry => 0,
            Self::SecurityIme => 1,
            Self::NetworkStatus => 2,
            Self::RemovableStorage => 3,
            Self::CustomPackage(idx) => idx as usize,
        }
    }

    #[inline]
    pub const fn from_package_idx(idx: usize) -> Self {
        match idx {
            0 => Self::SystemTelemetry,
            1 => Self::SecurityIme,
            2 => Self::NetworkStatus,
            3 => Self::RemovableStorage,
            other => Self::CustomPackage(other as u16),
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PinnedDesktopWidget {
    pub id: u32,
    pub kind: DesktopWidgetKind,
    pub rect: Rect,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WidgetTint {
    Primary,
    Forest,
    Violet,
    Indigo,
    Ocean,
    Crimson,
    CustomRgb(RgbColor),
}

impl WidgetTint {
    pub fn parse(s: &str) -> Self {
        let t = s.trim();
        if let Some(hex) = t.strip_prefix('#') {
            if hex.len() == 6 {
                if let (Ok(r), Ok(g), Ok(b)) = (
                    u8::from_str_radix(&hex[0..2], 16),
                    u8::from_str_radix(&hex[2..4], 16),
                    u8::from_str_radix(&hex[4..6], 16),
                ) {
                    return Self::CustomRgb(RgbColor::rgb(r, g, b));
                }
            }
        }
        if t.eq_ignore_ascii_case("forest") || t.eq_ignore_ascii_case("green") {
            Self::Forest
        } else if t.eq_ignore_ascii_case("violet") || t.eq_ignore_ascii_case("purple") {
            Self::Violet
        } else if t.eq_ignore_ascii_case("indigo") || t.eq_ignore_ascii_case("blue") {
            Self::Indigo
        } else if t.eq_ignore_ascii_case("ocean") || t.eq_ignore_ascii_case("teal") {
            Self::Ocean
        } else if t.eq_ignore_ascii_case("crimson") || t.eq_ignore_ascii_case("red") {
            Self::Crimson
        } else {
            Self::Primary
        }
    }

    pub const fn surface_rgb(self) -> RgbColor {
        match self {
            Self::Primary => LiberatePalette::PRIMARY,
            Self::Forest => LiberatePalette::STATUS_FOREST,
            Self::Violet => RgbColor::rgb(0x28, 0x18, 0x48),
            Self::Indigo => RgbColor::rgb(0x17, 0x20, 0x42),
            Self::Ocean => RgbColor::rgb(0x10, 0x2A, 0x3B),
            Self::Crimson => RgbColor::rgb(0x3B, 0x14, 0x26),
            Self::CustomRgb(c) => c,
        }
    }

    pub const fn stripe_rgb(self, theme_accent: RgbColor, theme_secondary: RgbColor) -> RgbColor {
        match self {
            Self::Primary => theme_accent,
            Self::Forest => LiberatePalette::STATUS_FOREST,
            Self::Violet => LiberatePalette::ACCENT_VIOLET,
            Self::Indigo => theme_secondary,
            Self::Ocean => RgbColor::rgb(0x38, 0xBD, 0xF8),
            Self::Crimson => LiberatePalette::ALERT_CRIMSON,
            Self::CustomRgb(c) => c,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WidgetTextTone {
    PrimaryWhite,
    AccentSecondary,
    SoftCream,
    MutedMist,
}

impl WidgetTextTone {
    pub fn parse(s: &str) -> Self {
        let t = s.trim();
        if t.eq_ignore_ascii_case("accent") || t.eq_ignore_ascii_case("secondary") {
            Self::AccentSecondary
        } else if t.eq_ignore_ascii_case("cream") || t.eq_ignore_ascii_case("soft") {
            Self::SoftCream
        } else if t.eq_ignore_ascii_case("muted") || t.eq_ignore_ascii_case("mist") {
            Self::MutedMist
        } else {
            Self::PrimaryWhite
        }
    }

    pub const fn color(self, secondary: RgbColor) -> RgbColor {
        match self {
            Self::PrimaryWhite => LiberatePalette::PURE_WHITE,
            Self::AccentSecondary => secondary,
            Self::SoftCream => LiberatePalette::SOFT_CREAM,
            Self::MutedMist => LiberatePalette::SURFACE_MIST,
        }
    }
}

/// `.lbw` 宣告式 UI 節點模板（支援 `${token}` 即時資料繫結，同時可直接承載 Adaptive Cards / RemoteViews 轉譯樹）
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WidgetNodeTpl {
    Text {
        scale: u8,
        tone: WidgetTextTone,
        template: String,
    },
    ColumnPair {
        left_tpl: String,
        right_tpl: String,
    },
    FactRow {
        label_tpl: String,
        value_tpl: String,
    },
    ProgressBar {
        label_tpl: String,
        pct_tpl: String,
    },
    StatusPill {
        text_tpl: String,
    },
    Divider,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WidgetParseError {
    EmptyInput,
    MissingPackageId,
    NoContentNodes,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiberateWidgetDef {
    pub id: String,
    pub version: String,
    pub author: String,
    pub source_path: String,
    pub origin: WidgetOrigin,
    pub surfaces: u8,
    pub default_size: WidgetSizeClass,
    pub icon: UiIconKind,
    pub tint: WidgetTint,
    pub title_default: String,
    pub title_zh_hk: Option<String>,
    pub title_zh_cn: Option<String>,
    pub title_ja_jp: Option<String>,
    pub title_ko_kr: Option<String>,
    pub lock_line1_tpl: Option<String>,
    pub lock_line2_tpl: Option<String>,
    pub nodes: Vec<WidgetNodeTpl>,
}

pub fn parse_widget_icon(s: &str) -> UiIconKind {
    let t = s.trim();
    if t.eq_ignore_ascii_case("wifi") || t.eq_ignore_ascii_case("wifi_signal") {
        UiIconKind::WifiSignal
    } else if t.eq_ignore_ascii_case("shield") || t.eq_ignore_ascii_case("shield_lock") {
        UiIconKind::ShieldLock
    } else if t.eq_ignore_ascii_case("drive") || t.eq_ignore_ascii_case("hard_drive") {
        UiIconKind::HardDrive
    } else if t.eq_ignore_ascii_case("folder") {
        UiIconKind::FolderGlyph
    } else if t.eq_ignore_ascii_case("globe") || t.eq_ignore_ascii_case("weather") {
        UiIconKind::GlobeBrowser
    } else if t.eq_ignore_ascii_case("terminal") {
        UiIconKind::TerminalGlyph
    } else if t.eq_ignore_ascii_case("code") {
        UiIconKind::CodeGlyph
    } else if t.eq_ignore_ascii_case("volume") || t.eq_ignore_ascii_case("audio") {
        UiIconKind::VolumeWave
    } else if t.eq_ignore_ascii_case("sliders") || t.eq_ignore_ascii_case("control") {
        UiIconKind::ControlSliders
    } else if t.eq_ignore_ascii_case("palette") {
        UiIconKind::PaletteSpark
    } else if t.eq_ignore_ascii_case("store") {
        UiIconKind::StoreBag
    } else if t.eq_ignore_ascii_case("doc") || t.eq_ignore_ascii_case("document") {
        UiIconKind::DocumentText
    } else if t.eq_ignore_ascii_case("search") {
        UiIconKind::SearchGlass
    } else if t.eq_ignore_ascii_case("package") {
        UiIconKind::AppPackage
    } else {
        UiIconKind::LiberateTiles
    }
}

fn parse_surfaces_mask(s: &str) -> u8 {
    let mut mask = 0u8;
    for part in s.split(',') {
        let p = part.trim();
        if p.eq_ignore_ascii_case("all") {
            return SURFACE_ALL;
        } else if p.eq_ignore_ascii_case("desktop") {
            mask |= SURFACE_DESKTOP;
        } else if p.eq_ignore_ascii_case("start") || p.eq_ignore_ascii_case("start_menu") {
            mask |= SURFACE_START_MENU;
        } else if p.eq_ignore_ascii_case("lock") || p.eq_ignore_ascii_case("lock_screen") {
            mask |= SURFACE_LOCK_SCREEN;
        }
    }
    if mask == 0 {
        SURFACE_ALL
    } else {
        mask
    }
}

fn parse_node_line(spec: &str) -> Option<WidgetNodeTpl> {
    let mut parts = spec.splitn(3, '|').map(str::trim);
    let kind = parts.next()?;
    if kind.eq_ignore_ascii_case("divider") {
        return Some(WidgetNodeTpl::Divider);
    }
    if kind.eq_ignore_ascii_case("text_primary") {
        let tpl = parts.next()?;
        return Some(WidgetNodeTpl::Text {
            scale: 1,
            tone: WidgetTextTone::PrimaryWhite,
            template: String::from(tpl),
        });
    }
    if kind.eq_ignore_ascii_case("metric") || kind.eq_ignore_ascii_case("headline") {
        let tpl = parts.next()?;
        return Some(WidgetNodeTpl::Text {
            scale: 2,
            tone: WidgetTextTone::PrimaryWhite,
            template: String::from(tpl),
        });
    }
    if kind.eq_ignore_ascii_case("text_secondary") {
        let tpl = parts.next()?;
        return Some(WidgetNodeTpl::Text {
            scale: 1,
            tone: WidgetTextTone::AccentSecondary,
            template: String::from(tpl),
        });
    }
    if kind.eq_ignore_ascii_case("text_cream") {
        let tpl = parts.next()?;
        return Some(WidgetNodeTpl::Text {
            scale: 1,
            tone: WidgetTextTone::SoftCream,
            template: String::from(tpl),
        });
    }
    if kind.eq_ignore_ascii_case("text_muted") {
        let tpl = parts.next()?;
        return Some(WidgetNodeTpl::Text {
            scale: 1,
            tone: WidgetTextTone::MutedMist,
            template: String::from(tpl),
        });
    }
    if kind.eq_ignore_ascii_case("text") {
        let a = parts.next()?;
        if let Some(b) = parts.next() {
            return Some(WidgetNodeTpl::Text {
                scale: 1,
                tone: WidgetTextTone::parse(a),
                template: String::from(b),
            });
        } else {
            return Some(WidgetNodeTpl::Text {
                scale: 1,
                tone: WidgetTextTone::PrimaryWhite,
                template: String::from(a),
            });
        }
    }
    if kind.eq_ignore_ascii_case("column_pair") || kind.eq_ignore_ascii_case("columns") {
        let l = parts.next()?;
        let r = parts.next().unwrap_or("");
        return Some(WidgetNodeTpl::ColumnPair {
            left_tpl: String::from(l),
            right_tpl: String::from(r),
        });
    }
    if kind.eq_ignore_ascii_case("fact_row") || kind.eq_ignore_ascii_case("fact") {
        let k = parts.next()?;
        let v = parts.next().unwrap_or("");
        return Some(WidgetNodeTpl::FactRow {
            label_tpl: String::from(k),
            value_tpl: String::from(v),
        });
    }
    if kind.eq_ignore_ascii_case("progress_bar") || kind.eq_ignore_ascii_case("gauge") {
        let k = parts.next()?;
        let pct = parts.next().unwrap_or("0");
        return Some(WidgetNodeTpl::ProgressBar {
            label_tpl: String::from(k),
            pct_tpl: String::from(pct),
        });
    }
    if kind.eq_ignore_ascii_case("status_pill") || kind.eq_ignore_ascii_case("pill") {
        let t = parts.next()?;
        return Some(WidgetNodeTpl::StatusPill {
            text_tpl: String::from(t),
        });
    }
    None
}

impl LiberateWidgetDef {
    /// 解析 `.lbw` (`lbw/1`) 開放小工具套件描述檔
    pub fn parse_lbw(source_path: &str, text: &str) -> Result<Self, WidgetParseError> {
        if text.trim().is_empty() {
            return Err(WidgetParseError::EmptyInput);
        }
        let mut id = String::new();
        let mut version = String::from("1.0.0");
        let mut author = String::from("Liberate Open Widget");
        let mut surfaces = SURFACE_ALL;
        let mut default_size = WidgetSizeClass::Medium;
        let mut icon = UiIconKind::LiberateTiles;
        let mut tint = WidgetTint::Primary;
        let mut title_default = String::new();
        let mut title_zh_hk = None;
        let mut title_zh_cn = None;
        let mut title_ja_jp = None;
        let mut title_ko_kr = None;
        let mut lock_line1_tpl = None;
        let mut lock_line2_tpl = None;
        let mut nodes = Vec::new();

        for raw_line in text.lines() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('[') {
                continue;
            }
            let line = if let Some(hash_pos) = trimmed.find(" #") {
                trimmed[..hash_pos].trim()
            } else {
                trimmed
            };
            let Some((k_raw, v_raw)) = line.split_once('=') else {
                continue;
            };
            let key = k_raw.trim();
            let val = v_raw.trim().trim_matches('"').trim_matches('\'');

            if key.eq_ignore_ascii_case("id") {
                id = String::from(val);
            } else if key.eq_ignore_ascii_case("version") && !val.is_empty() {
                version = String::from(val);
            } else if key.eq_ignore_ascii_case("author") && !val.is_empty() {
                author = String::from(val);
            } else if key.eq_ignore_ascii_case("surfaces") {
                surfaces = parse_surfaces_mask(val);
            } else if key.eq_ignore_ascii_case("default_size") || key.eq_ignore_ascii_case("size") {
                default_size = WidgetSizeClass::parse(val);
            } else if key.eq_ignore_ascii_case("icon") {
                icon = parse_widget_icon(val);
            } else if key.eq_ignore_ascii_case("tint") || key.eq_ignore_ascii_case("theme") {
                tint = WidgetTint::parse(val);
            } else if key.eq_ignore_ascii_case("title") || key.eq_ignore_ascii_case("title.en_us")
            {
                title_default = String::from(val);
            } else if key.eq_ignore_ascii_case("title.zh_hk") {
                title_zh_hk = Some(String::from(val));
            } else if key.eq_ignore_ascii_case("title.zh_cn") {
                title_zh_cn = Some(String::from(val));
            } else if key.eq_ignore_ascii_case("title.ja_jp") {
                title_ja_jp = Some(String::from(val));
            } else if key.eq_ignore_ascii_case("title.ko_kr") {
                title_ko_kr = Some(String::from(val));
            } else if key.eq_ignore_ascii_case("lock_line1") {
                lock_line1_tpl = Some(String::from(val));
            } else if key.eq_ignore_ascii_case("lock_line2") {
                lock_line2_tpl = Some(String::from(val));
            } else if key.eq_ignore_ascii_case("node") && nodes.len() < MAX_WIDGET_NODES {
                if let Some(n) = parse_node_line(val) {
                    nodes.push(n);
                }
            }
        }

        if id.is_empty() {
            return Err(WidgetParseError::MissingPackageId);
        }
        if nodes.is_empty() && lock_line1_tpl.is_none() {
            return Err(WidgetParseError::NoContentNodes);
        }
        if title_default.is_empty() {
            title_default = id.clone();
        }

        Ok(Self {
            id,
            version,
            author,
            source_path: String::from(source_path),
            origin: WidgetOrigin::LiberateLbw,
            surfaces,
            default_size,
            icon,
            tint,
            title_default,
            title_zh_hk,
            title_zh_cn,
            title_ja_jp,
            title_ko_kr,
            lock_line1_tpl,
            lock_line2_tpl,
            nodes,
        })
    }

    pub fn localized_title_tpl(&self, loc: LocaleId) -> &str {
        match loc {
            LocaleId::ZhHk => self
                .title_zh_hk
                .as_deref()
                .or(self.title_zh_cn.as_deref())
                .unwrap_or(self.title_default.as_str()),
            LocaleId::ZhCn => self
                .title_zh_cn
                .as_deref()
                .or(self.title_zh_hk.as_deref())
                .unwrap_or(self.title_default.as_str()),
            LocaleId::JaJp => self
                .title_ja_jp
                .as_deref()
                .unwrap_or(self.title_default.as_str()),
            LocaleId::KoKr => self
                .title_ko_kr
                .as_deref()
                .unwrap_or(self.title_default.as_str()),
            LocaleId::EnUs => self.title_default.as_str(),
        }
    }
}

/// 沙盒唯讀即時系統資料來源（供 `${token}` 宣告式綁定安全讀取）
pub struct WidgetLiveContext<'a> {
    pub loc: LocaleId,
    pub clock_full: &'a str,
    pub arch_name: &'a str,
    pub firmware_name: &'a str,
    pub render_backend: &'a str,
    pub dialect_name: &'a str,
    pub iommu_mode: &'a str,
    pub ime_name: &'a str,
    pub firewall_enabled: bool,
    pub wifi_enabled: bool,
    pub net_primary_status: &'a str,
    pub dns_profile: &'a str,
    pub removable_mounted_count: u8,
    pub removable_summary: &'a str,
    pub volume_pct: u8,
    pub sound_muted: bool,
}

impl<'a> WidgetLiveContext<'a> {
    fn split_clock(&self) -> (&'a str, &'a str) {
        let s = self.clock_full.trim();
        if let Some((d, t)) = s.rsplit_once(' ') {
            if t.contains(':') {
                return (t.trim(), d.trim());
            }
        }
        (s, "")
    }

    pub fn lookup_token<'b>(&'b self, token: &str, scratch: &'b mut String) -> Option<&'b str> {
        let (time_part, date_part) = self.split_clock();
        match token {
            "sys.arch" => Some(self.arch_name),
            "sys.firmware" => Some(self.firmware_name),
            "sys.render_backend" => Some(self.render_backend),
            "sys.dialect" => Some(self.dialect_name),
            "sys.clock" => Some(self.clock_full),
            "sys.clock_time" => Some(time_part),
            "sys.clock_date" => Some(date_part),
            "sec.iommu_mode" => Some(self.iommu_mode),
            "sec.ime_name" => Some(self.ime_name),
            "sec.firewall_state" => Some(if self.firewall_enabled {
                match self.loc {
                    LocaleId::ZhHk | LocaleId::ZhCn => "L3/L4 防火牆防護中",
                    _ => "Firewall Active",
                }
            } else {
                match self.loc {
                    LocaleId::ZhHk | LocaleId::ZhCn => "防火牆旁路",
                    _ => "Firewall Bypass",
                }
            }),
            "sec.trust_pct" => Some(if self.firewall_enabled { "96" } else { "68" }),
            "net.primary_status" => Some(self.net_primary_status),
            "net.dns_profile" => Some(self.dns_profile),
            "net.wifi_state" => Some(if self.wifi_enabled { "Wi-Fi ON" } else { "Wi-Fi OFF" }),
            "vfs.removable_summary" => Some(self.removable_summary),
            "vfs.mounted_count" => {
                scratch.clear();
                let _ = core::fmt::Write::write_fmt(
                    scratch,
                    format_args!("{}", self.removable_mounted_count),
                );
                Some(scratch.as_str())
            }
            "vfs.health_pct" => Some("100"),
            "audio.volume_pct" => {
                scratch.clear();
                let v = if self.sound_muted { 0 } else { self.volume_pct };
                let _ = core::fmt::Write::write_fmt(scratch, format_args!("{}", v));
                Some(scratch.as_str())
            }
            "i18n.telemetry_title" => Some(tr(self.loc, TextKey::WidgetsEmptyHint)),
            "i18n.security_header" => Some(tr(self.loc, TextKey::SecurityIommuHeader)),
            "i18n.ime_label" => Some(tr(self.loc, TextKey::SettingsImeLabel)),
            _ => None,
        }
    }
}

pub fn resolve_widget_template(tpl: &str, ctx: &WidgetLiveContext<'_>) -> String {
    if !tpl.contains("${") {
        return String::from(tpl);
    }
    let mut out = String::with_capacity(tpl.len() + 16);
    let mut scratch = String::new();
    let mut rest = tpl;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        if let Some(end) = after.find('}') {
            let key = after[..end].trim();
            if let Some(val) = ctx.lookup_token(key, &mut scratch) {
                out.push_str(val);
            } else {
                out.push_str(&rest[start..start + 2 + end + 1]);
            }
            rest = &after[end + 1..];
        } else {
            out.push_str(&rest[start..]);
            rest = "";
            break;
        }
    }
    out.push_str(rest);
    out
}

#[derive(Clone, Debug)]
pub enum EvaluatedWidgetNode {
    Text {
        scale: u8,
        tone: WidgetTextTone,
        text: String,
    },
    ColumnPair {
        left: String,
        right: String,
    },
    FactRow {
        label: String,
        value: String,
    },
    ProgressBar {
        label: String,
        pct_text: String,
        pct_val: u8,
    },
    StatusPill {
        text: String,
    },
    Divider,
}

#[derive(Clone, Debug, Default)]
pub struct EvaluatedWidgetView {
    pub title: String,
    pub lock_line1: String,
    pub lock_line2: String,
    pub nodes: Vec<EvaluatedWidgetNode>,
    pub settings_row_label: String,
}

#[derive(Clone, Debug)]
pub struct RegisteredWidgetEntry {
    pub def: LiberateWidgetDef,
    pub is_system_builtin: bool,
    pub eval: EvaluatedWidgetView,
}

impl RegisteredWidgetEntry {
    pub fn evaluate(&mut self, ctx: &WidgetLiveContext<'_>) {
        self.eval.title = resolve_widget_template(self.def.localized_title_tpl(ctx.loc), ctx);
        self.eval.nodes.clear();

        for n in &self.def.nodes {
            let ev = match n {
                WidgetNodeTpl::Text {
                    scale,
                    tone,
                    template,
                } => EvaluatedWidgetNode::Text {
                    scale: *scale,
                    tone: *tone,
                    text: resolve_widget_template(template, ctx),
                },
                WidgetNodeTpl::ColumnPair {
                    left_tpl,
                    right_tpl,
                } => EvaluatedWidgetNode::ColumnPair {
                    left: resolve_widget_template(left_tpl, ctx),
                    right: resolve_widget_template(right_tpl, ctx),
                },
                WidgetNodeTpl::FactRow {
                    label_tpl,
                    value_tpl,
                } => EvaluatedWidgetNode::FactRow {
                    label: resolve_widget_template(label_tpl, ctx),
                    value: resolve_widget_template(value_tpl, ctx),
                },
                WidgetNodeTpl::ProgressBar { label_tpl, pct_tpl } => {
                    let raw_p = resolve_widget_template(pct_tpl, ctx);
                    let cleaned = raw_p.trim().trim_end_matches('%').trim();
                    let val = cleaned.parse::<u16>().unwrap_or(0).min(100) as u8;
                    EvaluatedWidgetNode::ProgressBar {
                        label: resolve_widget_template(label_tpl, ctx),
                        pct_text: format!("{}%", val),
                        pct_val: val,
                    }
                }
                WidgetNodeTpl::StatusPill { text_tpl } => EvaluatedWidgetNode::StatusPill {
                    text: resolve_widget_template(text_tpl, ctx),
                },
                WidgetNodeTpl::Divider => EvaluatedWidgetNode::Divider,
            };
            self.eval.nodes.push(ev);
        }

        self.eval.lock_line1 = if let Some(ref l1) = self.def.lock_line1_tpl {
            resolve_widget_template(l1, ctx)
        } else {
            Self::fallback_node_summary(self.eval.nodes.first())
        };
        self.eval.lock_line2 = if let Some(ref l2) = self.def.lock_line2_tpl {
            resolve_widget_template(l2, ctx)
        } else {
            Self::fallback_node_summary(self.eval.nodes.get(1))
        };
        self.eval.settings_row_label = format!(
            "{}  (v{})",
            self.eval.title,
            self.def.version
        );
    }

    fn fallback_node_summary(node: Option<&EvaluatedWidgetNode>) -> String {
        match node {
            Some(EvaluatedWidgetNode::Text { text, .. }) => text.clone(),
            Some(EvaluatedWidgetNode::ColumnPair { left, right }) => {
                format!("{} · {}", left, right)
            }
            Some(EvaluatedWidgetNode::FactRow { label, value }) => {
                format!("{}: {}", label, value)
            }
            Some(EvaluatedWidgetNode::ProgressBar { label, pct_text, .. }) => {
                format!("{} {}", label, pct_text)
            }
            Some(EvaluatedWidgetNode::StatusPill { text }) => text.clone(),
            _ => String::new(),
        }
    }
}

#[inline]
fn clip_text_to_px(s: &str, max_px: u32, scale: u8) -> &str {
    if max_px == 0 || s.is_empty() {
        return "";
    }
    if measure_text_width(s, scale) <= max_px {
        return s;
    }
    let mut end = s.len();
    while end > 0 {
        end -= 1;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        if measure_text_width(&s[..end], scale) <= max_px {
            return &s[..end];
        }
    }
    ""
}

// =========================================================================
// 內建 `.lbw` 套件清單（連系統預設小工具亦統一透過 `.lbw` 解析器與渲染引擎驅動）
// =========================================================================

const BUILTIN_LBW_TELEMETRY: &str = r#"
format = "lbw/1"
id = "org.liberate.telemetry"
version = "1.0"
author = "Liberate Core"
surfaces = "desktop,start,lock"
default_size = "medium"
icon = "hard_drive"
tint = "primary"
title = "${i18n.telemetry_title}"
lock_line1 = "${sys.arch}"
lock_line2 = "${sys.firmware}"
node = "column_pair | ${sys.arch} | ${sys.firmware}"
node = "text_muted | ${sys.render_backend}"
node = "status_pill | ${sys.dialect}"
"#;

const BUILTIN_LBW_SECURITY_IME: &str = r#"
format = "lbw/1"
id = "org.liberate.security_ime"
version = "1.0"
author = "Liberate Security"
surfaces = "desktop,start,lock"
default_size = "medium"
icon = "shield_lock"
tint = "forest"
title = "${i18n.security_header}"
lock_line1 = "${sec.iommu_mode}"
lock_line2 = "${sec.ime_name}"
node = "text_primary | ${sec.iommu_mode}"
node = "fact_row | ${i18n.ime_label} | ${sec.ime_name}"
node = "progress_bar | ${sec.firewall_state} | ${sec.trust_pct}"
"#;

const BUILTIN_LBW_NETWORK: &str = r#"
format = "lbw/1"
id = "org.liberate.network"
version = "1.0"
author = "Liberate NetSup"
surfaces = "desktop,start,lock"
default_size = "medium"
icon = "wifi_signal"
tint = "indigo"
title = "Network & Link Telemetry"
title.zh_hk = "網絡與連線遙測"
title.zh_cn = "网络与连接遥测"
title.ja_jp = "ネットワーク状態"
title.ko_kr = "네트워크 상태"
lock_line1 = "${net.primary_status}"
lock_line2 = "${sys.render_backend}"
node = "text_primary | ${net.primary_status}"
node = "fact_row | DNS | ${net.dns_profile}"
node = "status_pill | ${sec.firewall_state}"
"#;

const BUILTIN_LBW_STORAGE: &str = r#"
format = "lbw/1"
id = "org.liberate.storage"
version = "1.0"
author = "Liberate VFS"
surfaces = "desktop,start,lock"
default_size = "medium"
icon = "folder"
tint = "violet"
title = "Removable & VFS Volumes"
title.zh_hk = "儲存與可卸載媒體"
title.zh_cn = "存储与可卸载媒体"
title.ja_jp = "リムーバブルメディア"
title.ko_kr = "이동식 미디어"
lock_line1 = "${vfs.removable_summary}"
lock_line2 = "/Volumes"
node = "text_cream | ${vfs.removable_summary}"
node = "fact_row | /Volumes | ${vfs.mounted_count} mounted"
node = "progress_bar | LBFS CoW Integrity | ${vfs.health_pct}"
"#;

const BUILTIN_LBW_HARBOUR_PULSE: &str = r#"
format = "lbw/1"
id = "org.liberate.harbour_pulse"
version = "1.2"
author = "Open LBW SDK"
surfaces = "desktop,start,lock"
default_size = "small"
icon = "globe"
tint = "ocean"
title = "World Clock & Audio Pulse"
title.zh_hk = "即時時鐘與音訊脈搏 (.lbw)"
title.zh_cn = "即时时钟与音频脉搏 (.lbw)"
title.ja_jp = "ワールドクロック (.lbw)"
title.ko_kr = "실시간 시계 (.lbw)"
lock_line1 = "UTC+8 ${sys.clock_time}"
lock_line2 = "Vol ${audio.volume_pct}% · ${net.wifi_state}"
node = "column_pair | ${sys.clock_time} | ${net.wifi_state}"
node = "progress_bar | Output Volume | ${audio.volume_pct}"
node = "fact_row | Date | ${sys.clock_date}"
"#;

#[derive(Clone, Debug)]
pub struct WidgetHost {
    pub registry: Vec<RegisteredWidgetEntry>,
    pub pinned_desktop: Vec<PinnedDesktopWidget>,
    pub start_menu_slots: Vec<u16>,
    pub lock_screen_slots: Vec<u16>,
    next_instance_id: u32,
    pub pending_vfs_rescan: bool,
    pub status_line1: String,
    pub status_line2: String,
}

impl Default for WidgetHost {
    fn default() -> Self {
        Self::new()
    }
}

impl WidgetHost {
    pub fn new() -> Self {
        let mut host = Self {
            registry: Vec::new(),
            pinned_desktop: Vec::new(),
            start_menu_slots: Vec::new(),
            lock_screen_slots: Vec::new(),
            next_instance_id: 1,
            pending_vfs_rescan: false,
            status_line1: String::new(),
            status_line2: String::new(),
        };

        let builtins = [
            ("/sys/widgets/telemetry.lbw", BUILTIN_LBW_TELEMETRY, true),
            ("/sys/widgets/security_ime.lbw", BUILTIN_LBW_SECURITY_IME, true),
            ("/sys/widgets/network.lbw", BUILTIN_LBW_NETWORK, true),
            ("/sys/widgets/storage.lbw", BUILTIN_LBW_STORAGE, true),
            ("/sys/widgets/harbour_pulse.lbw", BUILTIN_LBW_HARBOUR_PULSE, false),
        ];
        for (idx, &(path, src, is_sys)) in builtins.iter().enumerate() {
            if let Ok(def) = LiberateWidgetDef::parse_lbw(path, src) {
                host.registry.push(RegisteredWidgetEntry {
                    def,
                    is_system_builtin: is_sys,
                    eval: EvaluatedWidgetView::default(),
                });
                host.start_menu_slots.push(idx as u16);
                if idx < 4 {
                    host.lock_screen_slots.push(idx as u16);
                }
            }
        }
        host.rebuild_status_lines(LocaleId::ZhHk);
        host
    }

    #[inline]
    pub fn pinned_desktop(&self) -> &[PinnedDesktopWidget] {
        &self.pinned_desktop
    }

    #[inline]
    pub fn pinned_desktop_mut(&mut self) -> &mut Vec<PinnedDesktopWidget> {
        &mut self.pinned_desktop
    }

    pub fn clear_desktop_pins(&mut self) {
        self.pinned_desktop.clear();
    }

    pub fn is_package_pinned_on_desktop(&self, pkg_idx: usize) -> bool {
        let target_kind = DesktopWidgetKind::from_package_idx(pkg_idx);
        self.pinned_desktop.iter().any(|w| w.kind == target_kind)
    }

    pub fn is_package_on_start_menu(&self, pkg_idx: usize) -> bool {
        self.start_menu_slots.contains(&(pkg_idx as u16))
    }

    pub fn is_package_on_lock_screen(&self, pkg_idx: usize) -> bool {
        self.lock_screen_slots.contains(&(pkg_idx as u16))
    }

    pub fn toggle_start_menu_mount(&mut self, pkg_idx: usize, loc: LocaleId) {
        let Some(ent) = self.registry.get(pkg_idx) else {
            return;
        };
        if (ent.def.surfaces & SURFACE_START_MENU) == 0 {
            return;
        }
        let key = pkg_idx as u16;
        if let Some(pos) = self.start_menu_slots.iter().position(|&x| x == key) {
            self.start_menu_slots.remove(pos);
        } else {
            self.start_menu_slots.push(key);
        }
        self.rebuild_status_lines(loc);
    }

    pub fn toggle_lock_screen_mount(&mut self, pkg_idx: usize, loc: LocaleId) {
        let Some(ent) = self.registry.get(pkg_idx) else {
            return;
        };
        if (ent.def.surfaces & SURFACE_LOCK_SCREEN) == 0 {
            return;
        }
        let key = pkg_idx as u16;
        if let Some(pos) = self.lock_screen_slots.iter().position(|&x| x == key) {
            self.lock_screen_slots.remove(pos);
        } else {
            self.lock_screen_slots.push(key);
        }
        self.rebuild_status_lines(loc);
    }

    pub fn move_package_up_in_surfaces(&mut self, pkg_idx: usize) {
        let key = pkg_idx as u16;
        if let Some(pos) = self.start_menu_slots.iter().position(|&x| x == key) {
            if pos > 0 {
                self.start_menu_slots.swap(pos, pos - 1);
            }
        }
        if let Some(pos) = self.lock_screen_slots.iter().position(|&x| x == key) {
            if pos > 0 {
                self.lock_screen_slots.swap(pos, pos - 1);
            }
        }
    }

    pub fn move_lock_slot_up(&mut self, slot_pos: usize) {
        if slot_pos > 0 && slot_pos < self.lock_screen_slots.len() {
            self.lock_screen_slots.swap(slot_pos, slot_pos - 1);
        }
    }

    pub fn remove_lock_slot_at(&mut self, slot_pos: usize, loc: LocaleId) {
        if slot_pos < self.lock_screen_slots.len() {
            self.lock_screen_slots.remove(slot_pos);
            self.rebuild_status_lines(loc);
        }
    }

    /// 註冊或熱更新 `.lbw`（或跨平台轉譯後之 `LiberateWidgetDef`），回傳套件索引
    pub fn register_or_update_def(
        &mut self,
        def: LiberateWidgetDef,
        auto_mount_start: bool,
    ) -> usize {
        if let Some(existing_idx) = self
            .registry
            .iter()
            .position(|e| e.def.id == def.id || e.def.source_path == def.source_path)
        {
            self.registry[existing_idx].def = def;
            return existing_idx;
        }
        if self.registry.len() >= MAX_REGISTERED_WIDGETS {
            let replace_idx = self.registry.len() - 1;
            self.registry[replace_idx].def = def;
            return replace_idx;
        }
        let idx = self.registry.len();
        let allow_start = (def.surfaces & SURFACE_START_MENU) != 0;
        self.registry.push(RegisteredWidgetEntry {
            def,
            is_system_builtin: false,
            eval: EvaluatedWidgetView::default(),
        });
        if auto_mount_start && allow_start && !self.start_menu_slots.contains(&(idx as u16)) {
            self.start_menu_slots.push(idx as u16);
        }
        idx
    }

    pub fn install_lbw_text(
        &mut self,
        source_path: &str,
        lbw_text: &str,
        auto_mount_start: bool,
    ) -> Result<usize, WidgetParseError> {
        let def = LiberateWidgetDef::parse_lbw(source_path, lbw_text)?;
        Ok(self.register_or_update_def(def, auto_mount_start))
    }

    pub fn install_compat_bundle(
        &mut self,
        bundle_path: &str,
        files: &[(&str, &[u8])],
        auto_mount_start: bool,
    ) -> Result<usize, crate::widget_compat::WidgetCompatError> {
        let def = crate::widget_compat::translate_widget_bundle(bundle_path, files)?;
        Ok(self.register_or_update_def(def, auto_mount_start))
    }

    pub fn install_any_single_file(
        &mut self,
        source_path: &str,
        raw_bytes: &[u8],
        auto_mount_start: bool,
    ) -> Result<usize, crate::widget_compat::WidgetCompatError> {
        let fname = source_path.rsplit('/').next().unwrap_or(source_path);
        self.install_compat_bundle(source_path, &[(fname, raw_bytes)], auto_mount_start)
    }

    pub fn pin_desktop_at(&mut self, kind: DesktopWidgetKind, clamped_rect: Rect, loc: LocaleId) -> u32 {
        if self.pinned_desktop.len() >= MAX_PINNED_DESKTOP_WIDGETS {
            self.pinned_desktop.remove(0);
        }
        let id = self.next_instance_id;
        self.next_instance_id = self.next_instance_id.wrapping_add(1).max(1);
        self.pinned_desktop.push(PinnedDesktopWidget {
            id,
            kind,
            rect: clamped_rect,
        });
        self.rebuild_status_lines(loc);
        id
    }

    pub fn remove_desktop_by_id(&mut self, id: u32, loc: LocaleId) -> Option<PinnedDesktopWidget> {
        let pos = self.pinned_desktop.iter().position(|w| w.id == id)?;
        let removed = self.pinned_desktop.remove(pos);
        self.rebuild_status_lines(loc);
        Some(removed)
    }

    pub fn remove_desktop_by_package(&mut self, pkg_idx: usize, loc: LocaleId) -> bool {
        let kind = DesktopWidgetKind::from_package_idx(pkg_idx);
        if let Some(pos) = self.pinned_desktop.iter().position(|w| w.kind == kind) {
            self.pinned_desktop.remove(pos);
            self.rebuild_status_lines(loc);
            true
        } else {
            false
        }
    }

    pub fn refresh_bindings(&mut self, ctx: &WidgetLiveContext<'_>) {
        for entry in &mut self.registry {
            entry.evaluate(ctx);
        }
        self.rebuild_status_lines(ctx.loc);
    }

    pub fn rebuild_status_lines(&mut self, loc: LocaleId) {
        let lbw_ext_cnt = self
            .registry
            .iter()
            .filter(|e| !e.is_system_builtin && e.def.origin == WidgetOrigin::LiberateLbw)
            .count();
        let compat_cnt = self
            .registry
            .iter()
            .filter(|e| e.def.origin != WidgetOrigin::LiberateLbw)
            .count();
        match loc {
            LocaleId::ZhHk => {
                self.status_line1 = format!(
                    "WidgetHost 已載入 {} 款套件（{} 款開放 .lbw · {} 款跨平台 Win11/Gadget/Android/Apple）",
                    self.registry.len(),
                    lbw_ext_cnt,
                    compat_cnt
                );
                self.status_line2 = format!(
                    "已掛載：桌面 {} 個 · 開始選單 {} 個 · 鎖定畫面 {} 個（支援 /sys/widgets 與 ~/Widgets）",
                    self.pinned_desktop.len(),
                    self.start_menu_slots.len(),
                    self.lock_screen_slots.len()
                );
            }
            LocaleId::ZhCn => {
                self.status_line1 = format!(
                    "WidgetHost 已加载 {} 款组件包（{} 款开放 .lbw · {} 款跨平台 Win11/Gadget/Android/Apple）",
                    self.registry.len(),
                    lbw_ext_cnt,
                    compat_cnt
                );
                self.status_line2 = format!(
                    "已挂载：桌面 {} 个 · 开始菜单 {} 个 · 锁屏 {} 个（支持 /sys/widgets 与 ~/Widgets）",
                    self.pinned_desktop.len(),
                    self.start_menu_slots.len(),
                    self.lock_screen_slots.len()
                );
            }
            _ => {
                self.status_line1 = format!(
                    "WidgetHost: {} packages ({} open .lbw · {} Win11/Gadget/Android/wdgt/WidgetKit)",
                    self.registry.len(),
                    lbw_ext_cnt,
                    compat_cnt
                );
                self.status_line2 = format!(
                    "Mounted: Desktop {} · Start Menu {} · Lock Screen {}",
                    self.pinned_desktop.len(),
                    self.start_menu_slots.len(),
                    self.lock_screen_slots.len()
                );
            }
        }
    }

    // =====================================================================
    // 幾何計算與跨表面統一宣告式卡片渲染（零硬編碼分支、零每幀堆配置）
    // =====================================================================

    #[inline]
    pub const fn desktop_close_rect(r: Rect) -> Rect {
        Rect::new(r.right().saturating_sub(24), r.y + 8, 16, 16)
    }

    #[inline]
    pub const fn start_card_pin_btn_rect(r: Rect) -> Rect {
        Rect::new(r.right().saturating_sub(28), r.y + 10, 18, 18)
    }

    pub fn start_menu_slot_rect(
        &self,
        slot_pos: usize,
        x0: u32,
        y0: u32,
        w: u32,
        h: u32,
        pad_x: u32,
        grid_top: u32,
        gap: u32,
        dx: i32,
    ) -> Rect {
        if slot_pos >= self.start_menu_slots.len() {
            return Rect::EMPTY;
        }
        let cols: usize = if w >= 960 { 3 } else { 2 };
        let total_gap = gap * ((cols as u32).saturating_sub(1));
        let card_w = (w.saturating_sub(pad_x * 2 + total_gap) / (cols as u32)).clamp(210, 440);
        let card_h = 142u32;
        let row_gap = 12u32;

        let col = slot_pos % cols;
        let row = slot_pos / cols;
        let parallax = dx + ((col as i32) * dx) / 4;
        let raw_x = (x0 + pad_x + (col as u32) * (card_w + gap)) as i32 + parallax;
        let cx = raw_x.max(x0 as i32) as u32;
        let cy = grid_top + (row as u32) * (card_h + row_gap);
        if cx + card_w > x0 + w || cy + card_h > y0 + h.saturating_sub(6) {
            return Rect::EMPTY;
        }
        Rect::new(cx, cy, card_w, card_h)
    }

    pub fn start_menu_rect_for_kind(
        &self,
        kind: DesktopWidgetKind,
        x0: u32,
        y0: u32,
        w: u32,
        h: u32,
        pad_x: u32,
        grid_top: u32,
        gap: u32,
    ) -> Rect {
        let target_pkg = kind.to_package_idx() as u16;
        let Some(slot_pos) = self.start_menu_slots.iter().position(|&p| p == target_pkg) else {
            return Rect::EMPTY;
        };
        self.start_menu_slot_rect(slot_pos, x0, y0, w, h, pad_x, grid_top, gap, 0)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn render_widget_card<'a>(
        &'a self,
        scene: &mut SceneBuilder<'a>,
        pkg_idx: usize,
        r: Rect,
        layer_alpha: u8,
        surface_fill_alpha: u8,
        ambient_shadows: bool,
        accent: RgbColor,
        secondary: RgbColor,
        selected: bool,
        show_close: bool,
        show_pin_btn: bool,
        cursor_x: i32,
        cursor_y: i32,
    ) {
        let Some(entry) = self.registry.get(pkg_idx) else {
            return;
        };
        if r.is_empty() || r.w < 120 || r.h < 72 || layer_alpha == 0 {
            return;
        }
        let sa = |a: u8| -> u8 { (((a as u32) * (layer_alpha as u32) + 127) / 255) as u8 };

        if ambient_shadows && layer_alpha >= 96 {
            scene.drop_shadow(
                r,
                14,
                12,
                4,
                RgbaColor::rgba(0x07, 0x06, 0x13, sa(118)),
            );
        }

        let base_col = entry.def.tint.surface_rgb();
        let stripe_col = entry.def.tint.stripe_rgb(accent, secondary);
        let hov = r.contains_point(cursor_x, cursor_y);

        scene.rounded_rect(r, 13, RgbaColor::from_rgb(base_col, surface_fill_alpha));
        scene.rounded_border(
            r,
            13,
            if selected { 2 } else { 1 },
            RgbaColor::from_rgb(
                if selected || hov {
                    secondary
                } else {
                    LiberatePalette::SURFACE_MIST
                },
                sa(if selected {
                    228
                } else if hov {
                    155
                } else {
                    76
                }),
            ),
        );

        // 左側主題光條
        scene.rounded_rect(
            Rect::new(r.x + 3, r.y + 12, 3, r.h.saturating_sub(24)),
            2,
            RgbaColor::from_rgb(stripe_col, sa(232)),
        );

        // 頂部標題列：圖示 + 多語系標題 + 來源標準徽章 + 互動按鈕
        scene.icon(
            r.x + 12,
            r.y + 12,
            16,
            entry.def.icon,
            RgbaColor::from_rgb(secondary, layer_alpha),
        );

        let action_reserve = if show_close || show_pin_btn { 30u32 } else { 8u32 };
        let badge_str = entry.def.origin.badge();
        let show_origin_badge = !entry.is_system_builtin && r.w >= 216;
        let badge_w = if show_origin_badge {
            measure_text_width(badge_str, 1) + 12
        } else {
            0
        };

        if show_origin_badge {
            let bx = r.right().saturating_sub(action_reserve + badge_w + 4);
            let br = Rect::new(bx, r.y + 10, badge_w, 18);
            scene.rounded_rect(br, 5, RgbaColor::rgba(0x10, 0x0D, 0x22, sa(210)));
            scene.rounded_border(br, 5, 1, RgbaColor::from_rgb(secondary, sa(140)));
            let lh1 = line_height_for_scale(1);
            scene.text_rgba(
                br.x + 6,
                br.y + br.h.saturating_sub(lh1) / 2,
                1,
                badge_str,
                RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, layer_alpha),
            );
        }

        let title_max_w = r
            .w
            .saturating_sub(36 + action_reserve + if show_origin_badge { badge_w + 8 } else { 0 });
        scene.text_rgba(
            r.x + 33,
            r.y + 12,
            1,
            clip_text_to_px(entry.eval.title.as_str(), title_max_w, 1),
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, layer_alpha),
        );

        if show_pin_btn {
            let pr = Self::start_card_pin_btn_rect(r);
            let phov = pr.contains_point(cursor_x, cursor_y);
            scene.rounded_rect(
                pr,
                5,
                RgbaColor::from_rgb(
                    if phov { accent } else { LiberatePalette::ACCENT_VIOLET },
                    sa(if phov { 235 } else { 150 }),
                ),
            );
            scene.text_rgba(
                pr.x + 5,
                pr.y,
                1,
                "+",
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, layer_alpha),
            );
        }

        if show_close {
            let xr = Self::desktop_close_rect(r);
            let xhov = xr.contains_point(cursor_x, cursor_y);
            if xhov || selected || hov {
                scene.rounded_rect(
                    xr,
                    4,
                    RgbaColor::from_rgb(
                        if xhov {
                            LiberatePalette::ALERT_CRIMSON
                        } else {
                            LiberatePalette::ACCENT_VIOLET
                        },
                        sa(if xhov { 225 } else { 140 }),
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

        // 宣告式內容節點排版
        let inner_x = r.x + 14;
        let inner_w = r.w.saturating_sub(26);
        let max_bottom = r.bottom().saturating_sub(10);
        let mut cur_y = r.y + 38;

        for node in &entry.eval.nodes {
            match node {
                EvaluatedWidgetNode::Text { scale, tone, text } => {
                    let lh = line_height_for_scale(*scale);
                    if cur_y + lh > max_bottom {
                        break;
                    }
                    scene.text_rgba(
                        inner_x,
                        cur_y,
                        *scale,
                        clip_text_to_px(text.as_str(), inner_w, *scale),
                        RgbaColor::from_rgb(tone.color(secondary), layer_alpha),
                    );
                    cur_y += lh + 7;
                }
                EvaluatedWidgetNode::ColumnPair { left, right } => {
                    let lh = line_height_for_scale(1);
                    if cur_y + lh > max_bottom {
                        break;
                    }
                    let left_max = (inner_w * 2 / 5).max(60);
                    scene.text_rgba(
                        inner_x,
                        cur_y,
                        1,
                        clip_text_to_px(left.as_str(), left_max, 1),
                        RgbaColor::from_rgb(secondary, layer_alpha),
                    );
                    let rx = inner_x + left_max + 8;
                    let right_max = r.right().saturating_sub(rx + 12);
                    scene.text_rgba(
                        rx,
                        cur_y,
                        1,
                        clip_text_to_px(right.as_str(), right_max, 1),
                        RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, layer_alpha),
                    );
                    cur_y += lh + 8;
                }
                EvaluatedWidgetNode::FactRow { label, value } => {
                    let lh = line_height_for_scale(1);
                    if cur_y + lh > max_bottom {
                        break;
                    }
                    let lbl_max = (inner_w * 45 / 100).max(52);
                    scene.text_rgba(
                        inner_x,
                        cur_y,
                        1,
                        clip_text_to_px(label.as_str(), lbl_max, 1),
                        RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, sa(220)),
                    );
                    let val_max = inner_w.saturating_sub(lbl_max + 10);
                    let val_clipped = clip_text_to_px(value.as_str(), val_max, 1);
                    let vw = measure_text_width(val_clipped, 1);
                    scene.text_rgba(
                        inner_x + inner_w.saturating_sub(vw),
                        cur_y,
                        1,
                        val_clipped,
                        RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, layer_alpha),
                    );
                    cur_y += lh + 8;
                }
                EvaluatedWidgetNode::ProgressBar {
                    label,
                    pct_text,
                    pct_val,
                } => {
                    let lh = line_height_for_scale(1);
                    if cur_y + lh + 10 > max_bottom {
                        break;
                    }
                    let pw = measure_text_width(pct_text.as_str(), 1);
                    let lbl_max = inner_w.saturating_sub(pw + 10);
                    scene.text_rgba(
                        inner_x,
                        cur_y,
                        1,
                        clip_text_to_px(label.as_str(), lbl_max, 1),
                        RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, sa(232)),
                    );
                    scene.text_rgba(
                        inner_x + inner_w.saturating_sub(pw),
                        cur_y,
                        1,
                        pct_text.as_str(),
                        RgbaColor::from_rgb(secondary, layer_alpha),
                    );
                    let bar_y = cur_y + lh + 3;
                    let track = Rect::new(inner_x, bar_y, inner_w, 6);
                    scene.rounded_rect(track, 3, RgbaColor::rgba(0x0E, 0x0B, 0x1D, sa(210)));
                    let fill_w = ((inner_w as u64 * (*pct_val as u64)) / 100) as u32;
                    if fill_w > 0 {
                        scene.rounded_rect(
                            Rect::new(inner_x, bar_y, fill_w.max(4).min(inner_w), 6),
                            3,
                            RgbaColor::from_rgb(stripe_col, sa(240)),
                        );
                    }
                    cur_y += lh + 13;
                }
                EvaluatedWidgetNode::StatusPill { text } => {
                    let lh = line_height_for_scale(1);
                    if cur_y + 21 > max_bottom {
                        break;
                    }
                    let clipped = clip_text_to_px(text.as_str(), inner_w.saturating_sub(16), 1);
                    let tw = measure_text_width(clipped, 1);
                    let pill = Rect::new(inner_x, cur_y, (tw + 16).min(inner_w), 21);
                    scene.rounded_rect(pill, 10, RgbaColor::rgba(0x11, 0x0E, 0x24, sa(196)));
                    scene.rounded_border(pill, 10, 1, RgbaColor::from_rgb(secondary, sa(110)));
                    scene.text_rgba(
                        pill.x + 8,
                        pill.y + pill.h.saturating_sub(lh) / 2,
                        1,
                        clipped,
                        RgbaColor::from_rgb(secondary, layer_alpha),
                    );
                    cur_y += 25;
                }
                EvaluatedWidgetNode::Divider => {
                    if cur_y + 6 > max_bottom {
                        break;
                    }
                    scene.alpha_rect(
                        Rect::new(inner_x, cur_y + 2, inner_w, 1),
                        RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, sa(58)),
                    );
                    cur_y += 8;
                }
            }
        }
    }

    /// 鎖定畫面緊湊毛玻璃小工具列（取代 `lock_power.rs` 原有硬編碼 4 卡陣列）
    pub fn render_lock_screen_row<'a>(
        &'a self,
        scene: &mut SceneBuilder<'a>,
        margin_x: u32,
        wy: u32,
        avail_w: u32,
        accent: RgbColor,
        secondary: RgbColor,
    ) {
        if self.lock_screen_slots.is_empty() || avail_w < 200 {
            return;
        }
        let max_cols: usize = if avail_w >= 820 {
            4
        } else if avail_w >= 580 {
            3
        } else {
            2
        };
        let cols = self.lock_screen_slots.len().min(max_cols);
        if cols == 0 {
            return;
        }
        let gap: u32 = 12;
        let card_w =
            avail_w.saturating_sub(gap * ((cols as u32).saturating_sub(1))) / (cols as u32);
        let card_h: u32 = 86;

        for (i, &pkg_u16) in self.lock_screen_slots.iter().take(cols).enumerate() {
            let Some(entry) = self.registry.get(pkg_u16 as usize) else {
                continue;
            };
            let stripe = entry.def.tint.stripe_rgb(accent, secondary);
            let card = Rect::new(
                margin_x + (i as u32) * (card_w + gap),
                wy,
                card_w,
                card_h,
            );
            scene.rounded_rect(card, 10, RgbaColor::rgba(0x16, 0x13, 0x30, 182));
            scene.rounded_border(
                card,
                10,
                1,
                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 84),
            );
            scene.rounded_rect(
                Rect::new(card.x + 2, card.y + 10, 3, card.h.saturating_sub(20)),
                2,
                RgbaColor::from_rgb(stripe, 232),
            );
            scene.icon(
                card.x + 12,
                card.y + 11,
                16,
                entry.def.icon,
                RgbaColor::from_rgb(secondary, 240),
            );
            let max_title_w = card.w.saturating_sub(42);
            scene.text_rgba(
                card.x + 34,
                card.y + 11,
                1,
                clip_text_to_px(entry.eval.title.as_str(), max_title_w, 1),
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 248),
            );
            let max_line_w = card.w.saturating_sub(24);
            scene.text_rgba(
                card.x + 14,
                card.y + 38,
                1,
                clip_text_to_px(entry.eval.lock_line1.as_str(), max_line_w, 1),
                RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, 232),
            );
            scene.text_rgba(
                card.x + 14,
                card.y + 60,
                1,
                clip_text_to_px(entry.eval.lock_line2.as_str(), max_line_w, 1),
                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 188),
            );
        }
    }
}
