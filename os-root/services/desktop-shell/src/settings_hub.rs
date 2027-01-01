// services/desktop-shell/src/settings_hub.rs
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use abi::branding::{LiberatePalette, RgbColor, RgbaColor};
use abi::ipc_proto::VisualEffectsConfig;
use services_compositor::{DisplayColorProfile, line_height_for_scale, measure_text_width, Rect, SceneBuilder};
use services_i18n::LocaleId;

use crate::accessibility::{AccessibilityState, ColorFilterMode};
use crate::cursor_theme::CursorThemeManager;
use crate::wallpaper_media::{WallpaperMediaManager, MAX_VFS_MEDIA_CATALOG};
use crate::widget_host::{WidgetHost, MAX_WIDGET_SETTINGS_ROWS};
use crate::theme::{AccentPreset, PersonalizationTheme, ThemeMode, WallpaperFit};
use crate::{SettingsCategory, SystemAppId};

pub const X4_SETTINGS_BLOB_MAGIC: u8 = 0xB4;
pub const DEFAULT_PERSISTED_SETTINGS_BLOB: [u8; 16] = [
    0xB4, 0x00, 0xBC, 0x6B, 0x04, 0xFC, 0xFF, 0xE3,
    0xAB, 0xEB, 0x09, 0x81, 0x5C, 0x14, 0x05, 0x4B,
];

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SettingsGroup {
    NetworkConnectivity = 0,
    AppearanceDisplay = 1,
    SystemExperience = 2,
    SecurityAccountsCloud = 3,
    InputPeripherals = 4,
}

impl SettingsGroup {
    pub const ALL: [Self; 5] = [
        Self::NetworkConnectivity,
        Self::AppearanceDisplay,
        Self::SystemExperience,
        Self::SecurityAccountsCloud,
        Self::InputPeripherals,
    ];

    pub const fn label(self, loc: LocaleId) -> &'static str {
        match (loc, self) {
            (LocaleId::ZhHk, Self::NetworkConnectivity) => "網絡與連線",
            (LocaleId::ZhHk, Self::AppearanceDisplay) => "外觀與顯示",
            (LocaleId::ZhHk, Self::SystemExperience) => "系統與體驗",
            (LocaleId::ZhHk, Self::SecurityAccountsCloud) => "安全、帳戶與雲端",
            (LocaleId::ZhHk, Self::InputPeripherals) => "輸入與周邊裝置",

            (LocaleId::ZhCn, Self::NetworkConnectivity) => "网络与连接",
            (LocaleId::ZhCn, Self::AppearanceDisplay) => "外观与显示",
            (LocaleId::ZhCn, Self::SystemExperience) => "系统与体验",
            (LocaleId::ZhCn, Self::SecurityAccountsCloud) => "安全、帐户与云端",
            (LocaleId::ZhCn, Self::InputPeripherals) => "输入与外设",

            (LocaleId::JaJp, Self::NetworkConnectivity) => "ネットワークと接続",
            (LocaleId::JaJp, Self::AppearanceDisplay) => "外観とディスプレイ",
            (LocaleId::JaJp, Self::SystemExperience) => "システムと体験",
            (LocaleId::JaJp, Self::SecurityAccountsCloud) => "セキュリティとクラウド",
            (LocaleId::JaJp, Self::InputPeripherals) => "入力と周辺機器",

            (LocaleId::KoKr, Self::NetworkConnectivity) => "네트워크 및 연결",
            (LocaleId::KoKr, Self::AppearanceDisplay) => "화면 및 디스플레이",
            (LocaleId::KoKr, Self::SystemExperience) => "시스템 및 환경",
            (LocaleId::KoKr, Self::SecurityAccountsCloud) => "보안, 계정 및 클라우드",
            (LocaleId::KoKr, Self::InputPeripherals) => "입력 및 주변기기",

            (LocaleId::EnUs, Self::NetworkConnectivity) => "Network & Connectivity",
            (LocaleId::EnUs, Self::AppearanceDisplay) => "Appearance & Display",
            (LocaleId::EnUs, Self::SystemExperience) => "System & Experience",
            (LocaleId::EnUs, Self::SecurityAccountsCloud) => "Security, ID & Cloud",
            (LocaleId::EnUs, Self::InputPeripherals) => "Input & Peripherals",
        }
    }
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SettingsTab {
    // Group 1: 網絡與連線 (5)
    Wifi = 0,
    Bluetooth = 1,
    Cellular = 2,
    AdvancedNetwork = 3,
    Vpn = 4,

    // Group 2: 外觀與顯示 (5)
    UiAppearance = 5,
    Wallpaper = 6,
    DesktopTaskbar = 7,
    MenuBar = 8,
    Displays = 9,

    // Group 3: 系統與體驗 (7 + DateTime)
    Accessibility = 10,
    VoiceAssistant = 11,
    Search = 12,
    Notifications = 13,
    Sound = 14,
    FocusMode = 15,
    ScreenTime = 16,
    DateTime = 17,

    // Group 4: 安全、帳戶與雲端 (5 + Accounts/Privacy/System)
    LockScreen = 18,
    PasswordBiometrics = 19,
    AccountsIdentity = 20,
    InternetAccounts = 21,
    LiberatePay = 22,
    LiberateCloud = 23,
    PrivacyPermissions = 24,
    SystemStorage = 25,

    // Group 5: 輸入與周邊裝置 (4 + LanguageRegion/DeveloperMode)
    Keyboard = 26,
    LanguageRegion = 27,
    MouseTrackpad = 28,
    GameControllers = 29,
    PrintersScanners = 30,
    DeveloperMode = 31,
}

impl SettingsTab {
    pub const ALL: [Self; 32] = [
        Self::Wifi,
        Self::Bluetooth,
        Self::Cellular,
        Self::AdvancedNetwork,
        Self::Vpn,
        Self::UiAppearance,
        Self::Wallpaper,
        Self::DesktopTaskbar,
        Self::MenuBar,
        Self::Displays,
        Self::Accessibility,
        Self::VoiceAssistant,
        Self::Search,
        Self::Notifications,
        Self::Sound,
        Self::FocusMode,
        Self::ScreenTime,
        Self::DateTime,
        Self::LockScreen,
        Self::PasswordBiometrics,
        Self::AccountsIdentity,
        Self::InternetAccounts,
        Self::LiberatePay,
        Self::LiberateCloud,
        Self::PrivacyPermissions,
        Self::SystemStorage,
        Self::Keyboard,
        Self::LanguageRegion,
        Self::MouseTrackpad,
        Self::GameControllers,
        Self::PrintersScanners,
        Self::DeveloperMode,
    ];

    /// 用戶指定全部 26 個設定分頁（按 5 大邏輯分組排列）
    pub const REQUESTED_26: [Self; 26] = [
        Self::Wifi,
        Self::Bluetooth,
        Self::Cellular,
        Self::AdvancedNetwork,
        Self::Vpn,
        Self::UiAppearance,
        Self::Wallpaper,
        Self::DesktopTaskbar,
        Self::MenuBar,
        Self::Displays,
        Self::Accessibility,
        Self::VoiceAssistant,
        Self::Search,
        Self::Notifications,
        Self::Sound,
        Self::FocusMode,
        Self::ScreenTime,
        Self::LockScreen,
        Self::PasswordBiometrics,
        Self::InternetAccounts,
        Self::LiberatePay,
        Self::LiberateCloud,
        Self::Keyboard,
        Self::MouseTrackpad,
        Self::GameControllers,
        Self::PrintersScanners,
    ];

    pub const PINNED_CORE: [Self; 7] = [
        Self::AccountsIdentity,
        Self::LanguageRegion,
        Self::DateTime,
        Self::UiAppearance,
        Self::SystemStorage,
        Self::PrivacyPermissions,
        Self::DeveloperMode,
    ];

    pub const fn group(self) -> SettingsGroup {
        match self {
            Self::Wifi | Self::Bluetooth | Self::Cellular | Self::AdvancedNetwork | Self::Vpn => {
                SettingsGroup::NetworkConnectivity
            }
            Self::UiAppearance | Self::Wallpaper | Self::DesktopTaskbar | Self::MenuBar | Self::Displays => {
                SettingsGroup::AppearanceDisplay
            }
            Self::Accessibility
            | Self::VoiceAssistant
            | Self::Search
            | Self::Notifications
            | Self::Sound
            | Self::FocusMode
            | Self::ScreenTime
            | Self::DateTime => SettingsGroup::SystemExperience,
            Self::LockScreen
            | Self::PasswordBiometrics
            | Self::AccountsIdentity
            | Self::InternetAccounts
            | Self::LiberatePay
            | Self::LiberateCloud
            | Self::PrivacyPermissions
            | Self::SystemStorage => SettingsGroup::SecurityAccountsCloud,
            Self::Keyboard
            | Self::LanguageRegion
            | Self::MouseTrackpad
            | Self::GameControllers
            | Self::PrintersScanners
            | Self::DeveloperMode => SettingsGroup::InputPeripherals,
        }
    }

    pub const fn from_legacy(cat: SettingsCategory) -> Self {
        match cat {
            SettingsCategory::AccountsIdentity => Self::AccountsIdentity,
            SettingsCategory::LanguageRegion => Self::LanguageRegion,
            SettingsCategory::DateTime => Self::DateTime,
            SettingsCategory::AppearanceVfx => Self::UiAppearance,
            SettingsCategory::SystemStorage => Self::SystemStorage,
            SettingsCategory::PrivacyPermissions => Self::PrivacyPermissions,
            SettingsCategory::DeveloperMode => Self::DeveloperMode,
        }
    }

    pub const fn to_legacy(self) -> Option<SettingsCategory> {
        match self {
            Self::AccountsIdentity => Some(SettingsCategory::AccountsIdentity),
            Self::LanguageRegion => Some(SettingsCategory::LanguageRegion),
            Self::DateTime => Some(SettingsCategory::DateTime),
            Self::UiAppearance => Some(SettingsCategory::AppearanceVfx),
            Self::SystemStorage => Some(SettingsCategory::SystemStorage),
            Self::PrivacyPermissions => Some(SettingsCategory::PrivacyPermissions),
            Self::DeveloperMode => Some(SettingsCategory::DeveloperMode),
            _ => None,
        }
    }

    pub const fn is_visible(self, dev_mode: bool) -> bool {
        !matches!(self, Self::DeveloperMode) || dev_mode
    }

    /// 尚未實作硬體或雲端後端之設定分頁（統一顯示「此設定未啟用，請更新 Liberate。」）
    pub const fn is_unavailable(self) -> bool {
        matches!(
            self,
            Self::Cellular
                | Self::VoiceAssistant
                | Self::LiberatePay
                | Self::LiberateCloud
        )
    }

    pub const fn label(self, loc: LocaleId) -> &'static str {
        match (loc, self) {
            (LocaleId::ZhHk, Self::Wifi) => "Wi-Fi",
            (LocaleId::ZhHk, Self::Bluetooth) => "藍牙",
            (LocaleId::ZhHk, Self::Cellular) => "流動數據",
            (LocaleId::ZhHk, Self::AdvancedNetwork) => "進階網絡",
            (LocaleId::ZhHk, Self::Vpn) => "VPN",
            (LocaleId::ZhHk, Self::UiAppearance) => "UI 外觀",
            (LocaleId::ZhHk, Self::Wallpaper) => "背景圖片",
            (LocaleId::ZhHk, Self::DesktopTaskbar) => "桌面與工作列",
            (LocaleId::ZhHk, Self::MenuBar) => "選單列",
            (LocaleId::ZhHk, Self::Displays) => "顯示器",
            (LocaleId::ZhHk, Self::Accessibility) => "輔助使用",
            (LocaleId::ZhHk, Self::VoiceAssistant) => "語音助手",
            (LocaleId::ZhHk, Self::Search) => "搜尋",
            (LocaleId::ZhHk, Self::Notifications) => "通知",
            (LocaleId::ZhHk, Self::Sound) => "聲音",
            (LocaleId::ZhHk, Self::FocusMode) => "專注模式",
            (LocaleId::ZhHk, Self::ScreenTime) => "螢幕使用時間",
            (LocaleId::ZhHk, Self::DateTime) => "日期與時間",
            (LocaleId::ZhHk, Self::LockScreen) => "鎖定畫面",
            (LocaleId::ZhHk, Self::PasswordBiometrics) => "密碼與生物特徵解鎖",
            (LocaleId::ZhHk, Self::AccountsIdentity) => "帳戶與 Liberate ID",
            (LocaleId::ZhHk, Self::InternetAccounts) => "互聯網帳戶",
            (LocaleId::ZhHk, Self::LiberatePay) => "Liberate Pay",
            (LocaleId::ZhHk, Self::LiberateCloud) => "Liberate Cloud",
            (LocaleId::ZhHk, Self::PrivacyPermissions) => "私隱與保安",
            (LocaleId::ZhHk, Self::SystemStorage) => "系統與儲存",
            (LocaleId::ZhHk, Self::Keyboard) => "鍵盤",
            (LocaleId::ZhHk, Self::LanguageRegion) => "語言與地區",
            (LocaleId::ZhHk, Self::MouseTrackpad) => "滑鼠或觸控板",
            (LocaleId::ZhHk, Self::GameControllers) => "遊戲控制器",
            (LocaleId::ZhHk, Self::PrintersScanners) => "打印機與掃描器",
            (LocaleId::ZhHk, Self::DeveloperMode) => "開發人員模式",

            (LocaleId::ZhCn, Self::Wifi) => "Wi-Fi",
            (LocaleId::ZhCn, Self::Bluetooth) => "蓝牙",
            (LocaleId::ZhCn, Self::Cellular) => "移动数据",
            (LocaleId::ZhCn, Self::AdvancedNetwork) => "高级网络",
            (LocaleId::ZhCn, Self::Vpn) => "VPN",
            (LocaleId::ZhCn, Self::UiAppearance) => "UI 外观",
            (LocaleId::ZhCn, Self::Wallpaper) => "背景图片",
            (LocaleId::ZhCn, Self::DesktopTaskbar) => "桌面与任务栏",
            (LocaleId::ZhCn, Self::MenuBar) => "菜单栏",
            (LocaleId::ZhCn, Self::Displays) => "显示器",
            (LocaleId::ZhCn, Self::Accessibility) => "辅助功能",
            (LocaleId::ZhCn, Self::VoiceAssistant) => "语音助手",
            (LocaleId::ZhCn, Self::Search) => "搜索",
            (LocaleId::ZhCn, Self::Notifications) => "通知",
            (LocaleId::ZhCn, Self::Sound) => "声音",
            (LocaleId::ZhCn, Self::FocusMode) => "专注模式",
            (LocaleId::ZhCn, Self::ScreenTime) => "屏幕使用时间",
            (LocaleId::ZhCn, Self::DateTime) => "日期与时间",
            (LocaleId::ZhCn, Self::LockScreen) => "锁定画面",
            (LocaleId::ZhCn, Self::PasswordBiometrics) => "密码与生物特征解锁",
            (LocaleId::ZhCn, Self::AccountsIdentity) => "帐户与 Liberate ID",
            (LocaleId::ZhCn, Self::InternetAccounts) => "互联网帐户",
            (LocaleId::ZhCn, Self::LiberatePay) => "Liberate Pay",
            (LocaleId::ZhCn, Self::LiberateCloud) => "Liberate Cloud",
            (LocaleId::ZhCn, Self::PrivacyPermissions) => "隐私与安全性",
            (LocaleId::ZhCn, Self::SystemStorage) => "系统与存储",
            (LocaleId::ZhCn, Self::Keyboard) => "键盘",
            (LocaleId::ZhCn, Self::LanguageRegion) => "语言与地区",
            (LocaleId::ZhCn, Self::MouseTrackpad) => "鼠标或触控板",
            (LocaleId::ZhCn, Self::GameControllers) => "游戏控制器",
            (LocaleId::ZhCn, Self::PrintersScanners) => "打印机与扫描仪",
            (LocaleId::ZhCn, Self::DeveloperMode) => "开发人员模式",

            (LocaleId::JaJp, Self::Wifi) => "Wi-Fi",
            (LocaleId::JaJp, Self::Bluetooth) => "Bluetooth",
            (LocaleId::JaJp, Self::Cellular) => "モバイル通信",
            (LocaleId::JaJp, Self::AdvancedNetwork) => "詳細ネットワーク",
            (LocaleId::JaJp, Self::Vpn) => "VPN",
            (LocaleId::JaJp, Self::UiAppearance) => "UI 外観",
            (LocaleId::JaJp, Self::Wallpaper) => "壁紙",
            (LocaleId::JaJp, Self::DesktopTaskbar) => "デスクトップとバー",
            (LocaleId::JaJp, Self::MenuBar) => "メニューバー",
            (LocaleId::JaJp, Self::Displays) => "ディスプレイ",
            (LocaleId::JaJp, Self::Accessibility) => "アクセシビリティ",
            (LocaleId::JaJp, Self::VoiceAssistant) => "音声アシスタント",
            (LocaleId::JaJp, Self::Search) => "検索",
            (LocaleId::JaJp, Self::Notifications) => "通知",
            (LocaleId::JaJp, Self::Sound) => "サウンド",
            (LocaleId::JaJp, Self::FocusMode) => "集中モード",
            (LocaleId::JaJp, Self::ScreenTime) => "スクリーンタイム",
            (LocaleId::JaJp, Self::DateTime) => "日付と時刻",
            (LocaleId::JaJp, Self::LockScreen) => "ロック画面",
            (LocaleId::JaJp, Self::PasswordBiometrics) => "パスワードと生体認証",
            (LocaleId::JaJp, Self::AccountsIdentity) => "アカウント",
            (LocaleId::JaJp, Self::InternetAccounts) => "インターネット口座",
            (LocaleId::JaJp, Self::LiberatePay) => "Liberate Pay",
            (LocaleId::JaJp, Self::LiberateCloud) => "Liberate Cloud",
            (LocaleId::JaJp, Self::PrivacyPermissions) => "プライバシーとセキュリティ",
            (LocaleId::JaJp, Self::SystemStorage) => "システムとストレージ",
            (LocaleId::JaJp, Self::Keyboard) => "キーボード",
            (LocaleId::JaJp, Self::LanguageRegion) => "言語と地域",
            (LocaleId::JaJp, Self::MouseTrackpad) => "マウスとトラックパッド",
            (LocaleId::JaJp, Self::GameControllers) => "ゲームコントローラ",
            (LocaleId::JaJp, Self::PrintersScanners) => "プリンタとスキャナ",
            (LocaleId::JaJp, Self::DeveloperMode) => "開発者モード",

            (LocaleId::KoKr, Self::Wifi) => "Wi-Fi",
            (LocaleId::KoKr, Self::Bluetooth) => "Bluetooth",
            (LocaleId::KoKr, Self::Cellular) => "셀룰러 데이터",
            (LocaleId::KoKr, Self::AdvancedNetwork) => "고급 네트워크",
            (LocaleId::KoKr, Self::Vpn) => "VPN",
            (LocaleId::KoKr, Self::UiAppearance) => "UI 모양",
            (LocaleId::KoKr, Self::Wallpaper) => "배경화면",
            (LocaleId::KoKr, Self::DesktopTaskbar) => "바탕화면 및 작업 표시줄",
            (LocaleId::KoKr, Self::MenuBar) => "메뉴 막대",
            (LocaleId::KoKr, Self::Displays) => "디스플레이",
            (LocaleId::KoKr, Self::Accessibility) => "손쉬운 사용",
            (LocaleId::KoKr, Self::VoiceAssistant) => "음성 비서",
            (LocaleId::KoKr, Self::Search) => "검색",
            (LocaleId::KoKr, Self::Notifications) => "알림",
            (LocaleId::KoKr, Self::Sound) => "사운드",
            (LocaleId::KoKr, Self::FocusMode) => "집중 모드",
            (LocaleId::KoKr, Self::ScreenTime) => "스크린 타임",
            (LocaleId::KoKr, Self::DateTime) => "날짜 및 시간",
            (LocaleId::KoKr, Self::LockScreen) => "잠금 화면",
            (LocaleId::KoKr, Self::PasswordBiometrics) => "암호 및 생체 인증",
            (LocaleId::KoKr, Self::AccountsIdentity) => "계정 및 ID",
            (LocaleId::KoKr, Self::InternetAccounts) => "인터넷 계정",
            (LocaleId::KoKr, Self::LiberatePay) => "Liberate Pay",
            (LocaleId::KoKr, Self::LiberateCloud) => "Liberate Cloud",
            (LocaleId::KoKr, Self::PrivacyPermissions) => "개인정보 보호 및 보안",
            (LocaleId::KoKr, Self::SystemStorage) => "시스템 및 저장공간",
            (LocaleId::KoKr, Self::Keyboard) => "키보드",
            (LocaleId::KoKr, Self::LanguageRegion) => "언어 및 지역",
            (LocaleId::KoKr, Self::MouseTrackpad) => "마우스 및 트랙패드",
            (LocaleId::KoKr, Self::GameControllers) => "게임 컨트롤러",
            (LocaleId::KoKr, Self::PrintersScanners) => "프린터 및 스캐너",
            (LocaleId::KoKr, Self::DeveloperMode) => "개발자 모드",

            (LocaleId::EnUs, Self::Wifi) => "Wi-Fi",
            (LocaleId::EnUs, Self::Bluetooth) => "Bluetooth",
            (LocaleId::EnUs, Self::Cellular) => "Cellular",
            (LocaleId::EnUs, Self::AdvancedNetwork) => "Advanced Network",
            (LocaleId::EnUs, Self::Vpn) => "VPN",
            (LocaleId::EnUs, Self::UiAppearance) => "UI Appearance",
            (LocaleId::EnUs, Self::Wallpaper) => "Wallpaper",
            (LocaleId::EnUs, Self::DesktopTaskbar) => "Desktop & Taskbar",
            (LocaleId::EnUs, Self::MenuBar) => "Menu Bar",
            (LocaleId::EnUs, Self::Displays) => "Displays",
            (LocaleId::EnUs, Self::Accessibility) => "Accessibility",
            (LocaleId::EnUs, Self::VoiceAssistant) => "Voice Assistant",
            (LocaleId::EnUs, Self::Search) => "Search",
            (LocaleId::EnUs, Self::Notifications) => "Notifications",
            (LocaleId::EnUs, Self::Sound) => "Sound",
            (LocaleId::EnUs, Self::FocusMode) => "Focus Mode",
            (LocaleId::EnUs, Self::ScreenTime) => "Screen Time",
            (LocaleId::EnUs, Self::DateTime) => "Date & Time",
            (LocaleId::EnUs, Self::LockScreen) => "Lock Screen",
            (LocaleId::EnUs, Self::PasswordBiometrics) => "Password & Biometrics",
            (LocaleId::EnUs, Self::AccountsIdentity) => "Accounts & ID",
            (LocaleId::EnUs, Self::InternetAccounts) => "Internet Accounts",
            (LocaleId::EnUs, Self::LiberatePay) => "Liberate Pay",
            (LocaleId::EnUs, Self::LiberateCloud) => "Liberate Cloud",
            (LocaleId::EnUs, Self::PrivacyPermissions) => "Privacy & Security",
            (LocaleId::EnUs, Self::SystemStorage) => "System & Storage",
            (LocaleId::EnUs, Self::Keyboard) => "Keyboard",
            (LocaleId::EnUs, Self::LanguageRegion) => "Language & Region",
            (LocaleId::EnUs, Self::MouseTrackpad) => "Mouse & Trackpad",
            (LocaleId::EnUs, Self::GameControllers) => "Game Controllers",
            (LocaleId::EnUs, Self::PrintersScanners) => "Printers & Scanners",
            (LocaleId::EnUs, Self::DeveloperMode) => "Developer Mode",
        }
    }

    pub const fn search_aliases(self) -> &'static str {
        match self {
            Self::Wifi => "wifi wlan ssid wireless wpa3 無線網絡 无线网络",
            Self::Bluetooth => "bluetooth bt headset airpods trackpad 藍牙 蓝牙 ペアリング",
            Self::Cellular => "cellular mobile esim 5g lte hotspot roaming 流動數據 移动数据 熱點",
            Self::AdvancedNetwork => "firewall stealth conntrack port ipv6 proxy dns ppp irda 防火牆 隱身 埠 進階網絡",
            Self::Vpn => "vpn wireguard ikev2 openvpn tunnel killswitch 虛擬私人網絡",
            Self::UiAppearance => "appearance theme dark light accent color glass jelly vfx 外觀 主題 顏色 深色 淺色 毛玻璃",
            Self::Wallpaper => "wallpaper background picture fit fill 桌布 背景圖片 壁紙 배경화면",
            Self::DesktopTaskbar => "desktop taskbar dock pin widget icon 桌面 工作列 任务栏 小工具",
            Self::MenuBar => "menubar topbar clock control center 選單列 菜单栏 頂欄",
            Self::Displays => "display monitor resolution scale night shift warmth 顯示器 螢幕 解析度 夜覽",
            Self::Accessibility => "accessibility a11y voiceover assistivetouch zoom contrast colorblind sticky slow mouse keys 輔助使用 旁白 色盲 縮放",
            Self::VoiceAssistant => "voice assistant siri hey liberate npu speech 語音助手 语音助手",
            Self::Search => "search spotlight index files apps 搜尋 搜索 索引",
            Self::Notifications => "notifications alert banner badge toast 通知 提示橫幅",
            Self::Sound => "sound audio volume speaker mic mute mono 聲音 音量 喇叭 麥克風",
            Self::FocusMode => "focus dnd do not disturb quiet 專注模式 勿擾 专注",
            Self::ScreenTime => "screen time usage limit 螢幕使用時間 屏幕使用时间",
            Self::DateTime => "date time clock timezone utc 日期 時間 時區",
            Self::LockScreen => "lock screen slide curtain timeout power shutdown 鎖定畫面 鎖屏 滑動 關機",
            Self::PasswordBiometrics => "password pin biometric touchid faceid fingerprint 密碼 指紋 人臉 生物特徵",
            Self::AccountsIdentity => "account user login liberate id 帳戶 帳號 登入",
            Self::InternetAccounts => "internet mail caldav carddav imap oauth 互聯網帳戶 電郵 行事曆",
            Self::LiberatePay => "liberate pay wallet card nfc kms payment 付款 錢包 支付",
            Self::LiberateCloud => "liberate cloud sync backup drive keychain 雲端 同步 備份",
            Self::PrivacyPermissions => "privacy security permission tcc camera mic location sandbox capability 私隱 保安 隱私 權限 沙盒",
            Self::SystemStorage => "system storage disk floppy sd cdrom iso about 系統 儲存 磁碟 軟碟 光碟",
            Self::Keyboard => "keyboard shortcut repeat ime input 鍵盤 快捷鍵 輸入法",
            Self::LanguageRegion => "language region locale dialect jyutping 語言 地區 方言 粵語",
            Self::MouseTrackpad => "mouse trackpad cursor scroll tap 滑鼠 觸控板 游標",
            Self::GameControllers => "game controller gamepad joystick hid rumble 遊戲控制器 手掣 手柄",
            Self::PrintersScanners => "printer scanner ipp usb print cups 打印機 印表機 掃描器",
            Self::DeveloperMode => "developer debug kernel daemon vfsd netd gpud kmsd 開發人員",
        }
    }
}

pub const DNS_PROFILES: [&str; 4] = ["1.1.1.1 (Cloudflare)", "8.8.8.8 (Google)", "9.9.9.9 (Quad9)", "DHCP Auto"];
pub const VPN_PROFILES: [&str; 3] = ["WireGuard - HK Core", "IKEv2 - Enterprise", "OpenVPN - DevLab"];
pub const DESKTOP_WALLPAPERS: [&str; 4] = [
    "/sys/wallpapers/aurora_dark.png",
    "/sys/wallpapers/harbour_night.png",
    "/sys/wallpapers/mist_peaks.png",
    "/sys/wallpapers/solar_light.png",
];
pub const LOCK_WALLPAPERS: [&str; 3] = [
    "/sys/wallpapers/lock_horizon.png",
    "/sys/wallpapers/lock_aurora.png",
    "/sys/wallpapers/lock_minimal.png",
];
pub const FOCUS_PROFILES: [&str; 4] = ["Do Not Disturb", "Work Focus", "Sleep", "Gaming"];
pub const LOCK_TIMEOUTS: [&str; 4] = ["1 min", "5 min", "15 min", "Never"];
pub const INET_ACCOUNTS: [&str; 4] = [
    "Liberate ID (@liberate.os) - Mail & Drive",
    "Enterprise IMAP / SMTP - Work Mail",
    "CalDAV / CardDAV - Calendar & Contacts",
    "Git / OAuth Token - Developer Sync",
];

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SidebarRow {
    PinnedItem(SettingsTab),
    GroupHeader(SettingsGroup),
    TabItem(SettingsTab),
}

impl SidebarRow {
    pub const fn height_with_gap(self) -> u32 {
        match self {
            // 對齊 settings_nav_item_rect_for: 32px + 6px = 38px stride
            Self::PinnedItem(_) => 38,
            Self::GroupHeader(_) => 32,
            Self::TabItem(_) => 28,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum A11yPatch {
    ToggleVoiceOver,
    ToggleAssistiveTouch,
    ToggleHighContrast,
    ToggleInvertColors,
    ToggleReduceMotion,
    ToggleReduceTransparency,
    ToggleScreenFlash,
    CycleColorFilter,
    CycleZoom,
    CycleCursorScale,
    SetColorFilter(ColorFilterMode),
    SetZoomPermille(u16),
    SetTextScalePermille(u16),
    SetCursorScalePermille(u16),
    SetSlowKeysDelayMs(u32),
    ToggleStickyKeys,
    ToggleSlowKeys,
    ToggleMouseKeys,
}

#[allow(dead_code)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum HubStr {
    NotEnabledNotice,
    NotEnabledDetail,
    BiometricUnlockTitle,
    // Network
    AutoJoin,
    WifiDisconnected,
    Connected,
    Discoverable,
    Paired,
    Ipv6DualStack,
    FwSectionHdr,
    FwMasterToggle,
    FwStealthToggle,
    FwPolEstablished,
    FwPolStrictBlock,
    FwPolAllowAll,
    FwRulesHdr,
    FwRuleSsh22,
    FwRuleMdns5353,
    FwRuleIpp631,
    FwRuleSync8443,
    FwResetStats,
    FwStackSectionHdr,
    HttpProxy,
    DialupPppModem,
    IrdaObexExchange,
    PppReadyTitle,
    PppDisabledTitle,
    PppDisconnectedSub,
    IrdaListeningTitle,
    IrdaDisabledTitle,
    IrdaNoPeerSub,
    DialIsp,
    HangUp,
    IrdaScan,
    VpnTunnel,
    KillSwitch,
    SplitTunnel,
    Selected,
    Standby,
    // Appearance & Display
    Animations,
    Translucency,
    HoverJelly,
    AmbientShadows,
    DarkTheme,
    LightTheme,
    WpAuroraDark,
    WpHarbourNight,
    WpMistPeaks,
    WpSolarLight,
    LwpHorizon,
    LwpLockAurora,
    LwpMinimal,
    FitFill,
    FitContain,
    FitStretch,
    FitCenter,
    TaskbarSearch,
    DesktopIcons,
    DesktopWidgets,
    RecentApps,
    Clock24h,
    ShowSeconds,
    ShowInputSource,
    ControlCenter,
    AutoHideFullscreen,
    NightShift,
    Vsync60,
    WarmSoft,
    WarmBalanced,
    WarmDeep,
    DispMultiTitleSingle,
    DispMultiTitleMulti,
    DispExtendRight,
    DispExtendLeft,
    DispMirror,
    DispSingleBadge,
    DispUiScaleHdr,
    DispBrightnessLbl,
    DispColorProfileSRgb,
    DispColorProfileP3,
    DispColorProfileRec709,
    DispHwCapsHdr,
    DispAutoBrightness,
    DispDynamicRefreshVrr,
    DispHdr10Bit,
    DispRefresh120Hz,
    DispUnsupportedBadge,
    DispUnsupportedBannerTitle,
    DispUnsupportedBannerSub,
    // Accessibility
    VoiceOver,
    AssistiveTouch,
    HighContrast,
    InvertColors,
    ReduceMotion,
    ReduceTransparency,
    FlashOnAlert,
    FilterOff,
    FilterGray,
    FilterProtan,
    FilterDeutan,
    FilterTritan,
    Zoom100,
    Zoom150,
    Zoom200,
    Zoom300,
    Cursor10,
    Cursor15,
    Cursor20,
    Cursor25,
    StickyKeys,
    SlowKeys,
    MouseKeys,
    // Search / Notifications / Sound / Focus / ScreenTime
    IndexApps,
    IndexSettings,
    IndexDesktop,
    IndexVfsFiles,
    RecentSuggestions,
    AlertBanners,
    LockScreenPreviews,
    NotifSound,
    AppIconBadges,
    AppFiles,
    AppTerminal,
    AppSecurity,
    AppSandboxed,
    Allowed,
    Muted,
    MuteOutput,
    MuteMic,
    AlertEffects,
    MonoAudio,
    Active,
    DoNotDisturb,
    AllowCritical,
    AllowRepeated,
    ShareFocus,
    AutoOnFullscreen,
    FocusDnd,
    FocusWork,
    FocusPersonal,
    FocusSleep,
    TrackScreenTime,
    ScheduledDowntime,
    DailyLimitOff,
    DailyLimit2h,
    DailyLimit4h,
    DailyLimit8h,
    ResetToday,
    ScreenTimeSub,
    // Lock / Biometrics / Internet Accounts
    SlideUnlockCurtain,
    TabletPowerShade,
    ShowLockClock,
    ShowLockWidgets,
    LockTimeout1m,
    LockTimeout5m,
    LockTimeout15m,
    LockTimeoutNever,
    LockScreenNow,
    LockScreenHint,
    ManageAccountPass,
    AccountsBadge,
    PushInstantSync,
    MailSync,
    CalendarSync,
    ContactsSync,
    Paused,
    // Input & Peripherals
    ImeShortcutHint,
    RepeatSlow,
    RepeatNormal,
    RepeatFast,
    RepeatUltra,
    StandardFnKeys,
    AutoCapitalize,
    DoubleSpacePeriod,
    InputSourcesDialect,
    OpenBadge,
    Speed075,
    Speed100,
    Speed150,
    Speed200,
    NaturalScroll,
    TapToClick,
    TwoFingerRightClick,
    PalmRejection,
    SwapPrimaryButton,
    GamepadReadySub,
    Deadzone5,
    Deadzone10,
    Deadzone18,
    HapticRumble,
    DesktopStickNav,
    TwoSidedDuplex,
    EcoGrayscale,
    MdnsAutoDiscovery,
    DefaultBadge,
    IdleBadge,
    Scan150Dpi,
    Scan300Dpi,
    Scan600Dpi,
    MasterVolume,
    TestTone,
    NoAudioBadge,
    NoAudioOutputTitle,
    NoAudioOutputSub,
    AudioKindVirtio,
    AudioKindHda,
    AudioKindBtA2dp,
    AudioKindDp,
    AudioKindBeep,
    NoGamepadTitle,
    NoGamepadSub,
    GamepadTestRumble,
    GamepadRumbleOffHint,
    BtNoAdapterTitle,
    BtNoAdapterSub,
    BtScanNearby,
    BtScanning,
    BtRadioOffTitle,
    BtRadioOffSub,
    BtNoDevicesTitle,
    BtNoDevicesSub,
    BtA2dpConnected,
    BtGamepadConnected,
    BtHidConnected,
    BtPairNow,
    NetAdminDisabledSub,
    NetNoNicTitle,
    NetNoNicSub,
    WifiDhcpRenew,
    WifiRescan80211,
    WifiNo80211Title,
    WifiNo80211Sub,
    WifiWpa3KmsConnected,
    WifiWpa3KmsSaved,
    VpnDisconnectedTitle,
    VpnDisconnectedSub,
    VpnKillSwitchActiveTitle,
    VpnRekeyBtn,
    VpnProbeBtn,
    VpnResetStatsBtn,
    PrintNoLanDeviceTitle,
    PrintNoLanDeviceSub,
    PrintDiscoverBtn,
    PrintTestPageBtn,
    PrintScanNowBtn,
    InetDefaultBannerTitle,
    InetDefaultBannerSub,
    InetSyncNowBtn,
    InetRotateKmsBtn,
}

const fn tr_hub(loc: LocaleId, k: HubStr) -> &'static str {
    use HubStr::*;
    use LocaleId::*;
    match (loc, k) {
        // --- 統一未啟用提示 ---
        (ZhHk, NotEnabledNotice) => "此設定未啟用，請更新 Liberate。",
        (ZhCn, NotEnabledNotice) => "此设置未启用，请更新 Liberate。",
        (JaJp, NotEnabledNotice) => "この設定は無効です。Liberate をアップデートしてください。",
        (KoKr, NotEnabledNotice) => "이 설정은 활성화되지 않았습니다. Liberate를 업데이트하세요.",
        (EnUs, NotEnabledNotice) => "This setting is not enabled. Please update Liberate.",

        (ZhHk, NotEnabledDetail) => "此功能將於日後系統更新中開放使用。",
        (ZhCn, NotEnabledDetail) => "此功能将在后续系统更新中开放使用。",
        (JaJp, NotEnabledDetail) => "この機能は今後のシステムアップデートで提供予定です。",
        (KoKr, NotEnabledDetail) => "이 기능은 향후 시스템 업데이트에서 제공될 예정입니다.",
        (EnUs, NotEnabledDetail) => "This feature will become available in a future update.",

        (ZhHk, BiometricUnlockTitle) => "生物特徵解鎖（指紋與面容）",
        (ZhCn, BiometricUnlockTitle) => "生物特征解锁（指纹与面容）",
        (JaJp, BiometricUnlockTitle) => "生体認証ロック解除（指紋・顔）",
        (KoKr, BiometricUnlockTitle) => "생체 인식 잠금 해제 (지문·얼굴)",
        (EnUs, BiometricUnlockTitle) => "Biometric Unlock (Fingerprint & Face)",

        // --- 網絡與連線 ---
        (ZhHk, AutoJoin) => "自動加入",
        (ZhCn, AutoJoin) => "自动加入",
        (JaJp, AutoJoin) => "自動接続",
        (KoKr, AutoJoin) => "자동 연결",
        (EnUs, AutoJoin) => "Auto-Join",

        (ZhHk, WifiDisconnected) => "Wi-Fi 未連線",
        (ZhCn, WifiDisconnected) => "Wi-Fi 未连接",
        (JaJp, WifiDisconnected) => "Wi-Fi 未接続",
        (KoKr, WifiDisconnected) => "Wi-Fi 연결 안 됨",
        (EnUs, WifiDisconnected) => "Wi-Fi Disconnected",


        (ZhHk, Connected) => "已連線",
        (ZhCn, Connected) => "已连接",
        (JaJp, Connected) => "接続済み",
        (KoKr, Connected) => "연결됨",
        (EnUs, Connected) => "Connected",

        (ZhHk, Discoverable) => "允許被探索",
        (ZhCn, Discoverable) => "允许被发现",
        (JaJp, Discoverable) => "検出可能",
        (KoKr, Discoverable) => "검색 허용",
        (EnUs, Discoverable) => "Discoverable",

        (ZhHk, Paired) => "已配對",
        (ZhCn, Paired) => "已配对",
        (JaJp, Paired) => "ペアリング済",
        (KoKr, Paired) => "페어링됨",
        (EnUs, Paired) => "Paired",

        (ZhHk, Ipv6DualStack) => "IPv6 雙協定棧",
        (ZhCn, Ipv6DualStack) => "IPv6 双协议栈",
        (JaJp, Ipv6DualStack) => "IPv6 デュアルスタック",
        (KoKr, Ipv6DualStack) => "IPv6 듀얼 스택",
        (EnUs, Ipv6DualStack) => "IPv6 Dual-Stack",
        (ZhHk, FwSectionHdr) => "L3/L4 狀態防火牆（Stateful ConnTrack · 直連 net_sup 訊框閘門）：",
        (ZhCn, FwSectionHdr) => "L3/L4 状态防火墙（Stateful ConnTrack · 直连 net_sup 帧闸门）：",
        (JaJp, FwSectionHdr) => "L3/L4 ステートフルファイアウォール（ConnTrack 直結）：",
        (KoKr, FwSectionHdr) => "L3/L4 상태 기반 방화벽 (Stateful ConnTrack):",
        (EnUs, FwSectionHdr) => "L3/L4 Stateful Firewall (ConnTrack SPI · Direct net_sup Gate):",
        (ZhHk, FwMasterToggle) => "L3/L4 狀態防火牆",
        (ZhCn, FwMasterToggle) => "L3/L4 状态防火墙",
        (JaJp, FwMasterToggle) => "状態ファイアウォール",
        (KoKr, FwMasterToggle) => "상태 기반 방화벽",
        (EnUs, FwMasterToggle) => "Stateful Firewall",
        (ZhHk, FwStealthToggle) => "Stealth 隱身模式",
        (ZhCn, FwStealthToggle) => "Stealth 隐身模式",
        (JaJp, FwStealthToggle) => "ステルスモード",
        (KoKr, FwStealthToggle) => "스텔스 모드",
        (EnUs, FwStealthToggle) => "Stealth Mode",
        (ZhHk, FwPolEstablished) => "僅允許已建立連線",
        (ZhCn, FwPolEstablished) => "仅允许已建立连接",
        (JaJp, FwPolEstablished) => "確立済み通信のみ許可",
        (KoKr, FwPolEstablished) => "수립된 연결만 허용",
        (EnUs, FwPolEstablished) => "Allow Established",
        (ZhHk, FwPolStrictBlock) => "嚴格封鎖所有入站",
        (ZhCn, FwPolStrictBlock) => "严格封锁所有入站",
        (JaJp, FwPolStrictBlock) => "全受信を厳格遮断",
        (KoKr, FwPolStrictBlock) => "모든 인바운드 차단",
        (EnUs, FwPolStrictBlock) => "Block All Inbound",
        (ZhHk, FwPolAllowAll) => "允許全部入站",
        (ZhCn, FwPolAllowAll) => "允许全部入站",
        (JaJp, FwPolAllowAll) => "全受信を許可",
        (KoKr, FwPolAllowAll) => "모든 인바운드 허용",
        (EnUs, FwPolAllowAll) => "Allow All Inbound",
        (ZhHk, FwRulesHdr) => "入站埠號與系統服務規則（點擊切換放行／封鎖）：",
        (ZhCn, FwRulesHdr) => "入站端口与系统服务规则（点击切换放行／封锁）：",
        (JaJp, FwRulesHdr) => "受信ポート・サービス規則（クリックで許可／遮断）：",
        (KoKr, FwRulesHdr) => "인바운드 포트 및 서비스 규칙 (클릭하여 전환):",
        (EnUs, FwRulesHdr) => "Inbound Port & Service Rules (Click to Allow / Block):",
        (ZhHk, FwRuleSsh22) => "SSH 遠端管理 (TCP 22)",
        (ZhCn, FwRuleSsh22) => "SSH 远程管理 (TCP 22)",
        (JaJp, FwRuleSsh22) => "SSH 遠隔管理 (TCP 22)",
        (KoKr, FwRuleSsh22) => "SSH 원격 관리 (TCP 22)",
        (EnUs, FwRuleSsh22) => "SSH Admin (TCP 22)",
        (ZhHk, FwRuleMdns5353) => "mDNS 區域探索 (UDP 5353)",
        (ZhCn, FwRuleMdns5353) => "mDNS 局域发现 (UDP 5353)",
        (JaJp, FwRuleMdns5353) => "mDNS 探索 (UDP 5353)",
        (KoKr, FwRuleMdns5353) => "mDNS 탐색 (UDP 5353)",
        (EnUs, FwRuleMdns5353) => "mDNS Discovery (UDP 5353)",
        (ZhHk, FwRuleIpp631) => "IPP 列印服務 (TCP 631)",
        (ZhCn, FwRuleIpp631) => "IPP 打印服务 (TCP 631)",
        (JaJp, FwRuleIpp631) => "IPP 印刷 (TCP 631)",
        (KoKr, FwRuleIpp631) => "IPP 인쇄 (TCP 631)",
        (EnUs, FwRuleIpp631) => "IPP Printing (TCP 631)",
        (ZhHk, FwRuleSync8443) => "本機開發同步 (TCP 8443)",
        (ZhCn, FwRuleSync8443) => "本地开发同步 (TCP 8443)",
        (JaJp, FwRuleSync8443) => "開発同期 (TCP 8443)",
        (KoKr, FwRuleSync8443) => "로컬 동기화 (TCP 8443)",
        (EnUs, FwRuleSync8443) => "Local Sync (TCP 8443)",
        (ZhHk, FwResetStats) => "重設統計",
        (ZhCn, FwResetStats) => "重置统计",
        (JaJp, FwResetStats) => "統計リセット",
        (KoKr, FwResetStats) => "통계 초기화",
        (EnUs, FwResetStats) => "Reset Stats",
        (ZhHk, FwStackSectionHdr) => "TCP/IPv6 雙堆疊、代理、DNS 與傳統連線介面：",
        (ZhCn, FwStackSectionHdr) => "TCP/IPv6 双栈、代理、DNS 与传统连接接口：",
        (JaJp, FwStackSectionHdr) => "TCP/IPv6 デュアルスタック・プロキシ・DNS・レガシー接続：",
        (KoKr, FwStackSectionHdr) => "TCP/IPv6 듀얼 스택 · 프록시 · DNS · 레거시 연결:",
        (EnUs, FwStackSectionHdr) => "TCP/IPv6 Dual-Stack, Proxy, DNS & Legacy Interfaces:",

        (ZhHk, HttpProxy) => "HTTP 代理伺服器",
        (ZhCn, HttpProxy) => "HTTP 代理服务器",
        (JaJp, HttpProxy) => "HTTP プロキシ",
        (KoKr, HttpProxy) => "HTTP 프록시",
        (EnUs, HttpProxy) => "HTTP Proxy",

        (ZhHk, DialupPppModem) => "撥號 PPP 數據機",
        (ZhCn, DialupPppModem) => "拨号 PPP 调制解调器",
        (JaJp, DialupPppModem) => "ダイヤルアップ PPP",
        (KoKr, DialupPppModem) => "전화접속 PPP 모뎀",
        (EnUs, DialupPppModem) => "Dial-up PPP Modem",

        (ZhHk, IrdaObexExchange) => "紅外線 IrDA OBEX",
        (ZhCn, IrdaObexExchange) => "红外线 IrDA OBEX",
        (JaJp, IrdaObexExchange) => "赤外線 IrDA OBEX",
        (KoKr, IrdaObexExchange) => "적외선 IrDA OBEX",
        (EnUs, IrdaObexExchange) => "IrDA OBEX Exchange",

        (ZhHk, PppReadyTitle) => "PPP 數據機：待命 (56K V.90 · LCP/CHAP/IPCP)",
        (ZhCn, PppReadyTitle) => "PPP 调制解调器：就绪 (56K V.90 · LCP/CHAP/IPCP)",
        (JaJp, PppReadyTitle) => "PPP モデム：待機中 (56K V.90 · LCP/CHAP/IPCP)",
        (KoKr, PppReadyTitle) => "PPP 모뎀: 대기 중 (56K V.90 · LCP/CHAP/IPCP)",
        (EnUs, PppReadyTitle) => "PPP Modem: Ready (56K V.90 · LCP/CHAP/IPCP)",

        (ZhHk, PppDisabledTitle) => "PPP 數據機：已停用",
        (ZhCn, PppDisabledTitle) => "PPP 调制解调器：已停用",
        (JaJp, PppDisabledTitle) => "PPP モデム：無効",
        (KoKr, PppDisabledTitle) => "PPP 모뎀: 비활성화됨",
        (EnUs, PppDisabledTitle) => "PPP Modem: Disabled",

        (ZhHk, PppDisconnectedSub) => "未撥號  |  點擊右側「撥號連線」或終端執行 dial",
        (ZhCn, PppDisconnectedSub) => "未拨号  |  点击右侧「拨号连接」或终端执行 dial",
        (JaJp, PppDisconnectedSub) => "未接続  |  「ダイヤル」または dial コマンド",
        (KoKr, PppDisconnectedSub) => "연결 안 됨  |  [전화접속] 클릭 또는 dial 명령",
        (EnUs, PppDisconnectedSub) => "Disconnected  |  Click [Dial ISP] or run 'dial'",

        (ZhHk, IrdaListeningTitle) => "紅外線 SIR 115.2k：監聽中 (IrLAP/TinyTP/OBEX)",
        (ZhCn, IrdaListeningTitle) => "红外线 SIR 115.2k：监听中 (IrLAP/TinyTP/OBEX)",
        (JaJp, IrdaListeningTitle) => "赤外線 SIR 115.2k：待機中 (IrLAP/TinyTP/OBEX)",
        (KoKr, IrdaListeningTitle) => "적외선 SIR 115.2k: 수신 대기 (IrLAP/TinyTP/OBEX)",
        (EnUs, IrdaListeningTitle) => "IrDA SIR 115.2k: Listening (IrLAP/TinyTP/OBEX)",

        (ZhHk, IrdaDisabledTitle) => "紅外線 IrDA OBEX：已停用",
        (ZhCn, IrdaDisabledTitle) => "红外线 IrDA OBEX：已停用",
        (JaJp, IrdaDisabledTitle) => "赤外線 IrDA OBEX：無効",
        (KoKr, IrdaDisabledTitle) => "적외선 IrDA OBEX: 비활성화됨",
        (EnUs, IrdaDisabledTitle) => "IrDA OBEX: Disabled",

        (ZhHk, IrdaNoPeerSub) => "未探索鄰近裝置  |  點擊「掃描紅外線」或 irda-scan",
        (ZhCn, IrdaNoPeerSub) => "未发现附近设备  |  点击「扫描红外」或 irda-scan",
        (JaJp, IrdaNoPeerSub) => "周辺機器なし  |  「スキャン」または irda-scan",
        (KoKr, IrdaNoPeerSub) => "장치 없음  |  [스캔] 클릭 또는 irda-scan",
        (EnUs, IrdaNoPeerSub) => "No peer cached  |  Click [IrDA Scan] or 'irda-scan'",

        (ZhHk, DialIsp) => "撥號連線",
        (ZhCn, DialIsp) => "拨号连接",
        (JaJp, DialIsp) => "ダイヤル",
        (KoKr, DialIsp) => "전화접속",
        (EnUs, DialIsp) => "Dial ISP",

        (ZhHk, HangUp) => "掛斷",
        (ZhCn, HangUp) => "挂断",
        (JaJp, HangUp) => "切断",
        (KoKr, HangUp) => "연결 끊기",
        (EnUs, HangUp) => "Hang Up",

        (ZhHk, IrdaScan) => "掃描紅外線",
        (ZhCn, IrdaScan) => "扫描红外",
        (JaJp, IrdaScan) => "IrDA 探索",
        (KoKr, IrdaScan) => "IrDA 스캔",
        (EnUs, IrdaScan) => "IrDA Scan",

        (ZhHk, VpnTunnel) => "VPN 加密通道",
        (ZhCn, VpnTunnel) => "VPN 加密通道",
        (JaJp, VpnTunnel) => "VPN トンネル",
        (KoKr, VpnTunnel) => "VPN 터널",
        (EnUs, VpnTunnel) => "VPN Tunnel",

        (ZhHk, KillSwitch) => "斷線防洩漏",
        (ZhCn, KillSwitch) => "断线防泄漏",
        (JaJp, KillSwitch) => "キルスイッチ",
        (KoKr, KillSwitch) => "킬 스위치",
        (EnUs, KillSwitch) => "Kill-Switch",

        (ZhHk, SplitTunnel) => "分流通道",
        (ZhCn, SplitTunnel) => "分流通道",
        (JaJp, SplitTunnel) => "スプリット",
        (KoKr, SplitTunnel) => "분할 터널",
        (EnUs, SplitTunnel) => "Split Tunnel",

        (ZhHk, Selected) => "已選取",
        (ZhCn, Selected) => "已选择",
        (JaJp, Selected) => "選択中",
        (KoKr, Selected) => "선택됨",
        (EnUs, Selected) => "Selected",

        (ZhHk, Standby) => "待命",
        (ZhCn, Standby) => "待命",
        (JaJp, Standby) => "待機",
        (KoKr, Standby) => "대기",
        (EnUs, Standby) => "Standby",

        // --- 外觀與顯示 ---
        (ZhHk, Animations) => "流暢動畫",
        (ZhCn, Animations) => "流畅动画",
        (JaJp, Animations) => "アニメーション",
        (KoKr, Animations) => "애니메이션",
        (EnUs, Animations) => "Animations",

        (ZhHk, Translucency) => "毛玻璃半透明",
        (ZhCn, Translucency) => "毛玻璃半透明",
        (JaJp, Translucency) => "半透明効果",
        (KoKr, Translucency) => "반투명 효과",
        (EnUs, Translucency) => "Translucency",

        (ZhHk, HoverJelly) => "懸停果凍彈性",
        (ZhCn, HoverJelly) => "悬停果冻弹性",
        (JaJp, HoverJelly) => "ホバー弾性",
        (KoKr, HoverJelly) => "호버 탄성",
        (EnUs, HoverJelly) => "Hover Jelly",

        (ZhHk, AmbientShadows) => "環境柔和陰影",
        (ZhCn, AmbientShadows) => "环境柔和阴影",
        (JaJp, AmbientShadows) => "環境シャドウ",
        (KoKr, AmbientShadows) => "주변 그림자",
        (EnUs, AmbientShadows) => "Ambient Shadows",

        (ZhHk, DarkTheme) => "深色主題",
        (ZhCn, DarkTheme) => "深色主题",
        (JaJp, DarkTheme) => "ダークテーマ",
        (KoKr, DarkTheme) => "다크 테마",
        (EnUs, DarkTheme) => "Dark Theme",

        (ZhHk, LightTheme) => "淺色主題",
        (ZhCn, LightTheme) => "浅色主题",
        (JaJp, LightTheme) => "ライトテーマ",
        (KoKr, LightTheme) => "라이트 테마",
        (EnUs, LightTheme) => "Light Theme",

        (ZhHk, WpAuroraDark) => "極光深夜",
        (ZhCn, WpAuroraDark) => "极光深夜",
        (JaJp, WpAuroraDark) => "オーロラ・ダーク",
        (KoKr, WpAuroraDark) => "오로라 다크",
        (EnUs, WpAuroraDark) => "Aurora Dark",

        (ZhHk, WpHarbourNight) => "維港夜色",
        (ZhCn, WpHarbourNight) => "海港夜色",
        (JaJp, WpHarbourNight) => "ハーバーナイト",
        (KoKr, WpHarbourNight) => "하버 나이트",
        (EnUs, WpHarbourNight) => "Harbour Night",

        (ZhHk, WpMistPeaks) => "雲霧山巒",
        (ZhCn, WpMistPeaks) => "云雾山峦",
        (JaJp, WpMistPeaks) => "霧の山並み",
        (KoKr, WpMistPeaks) => "안개 봉우리",
        (EnUs, WpMistPeaks) => "Mist Peaks",

        (ZhHk, WpSolarLight) => "晨曦淺光",
        (ZhCn, WpSolarLight) => "晨曦浅光",
        (JaJp, WpSolarLight) => "ソーラーライト",
        (KoKr, WpSolarLight) => "솔라 라이트",
        (EnUs, WpSolarLight) => "Solar Light",

        (ZhHk, LwpHorizon) => "天際地平線",
        (ZhCn, LwpHorizon) => "天际地平线",
        (JaJp, LwpHorizon) => "ホライゾン",
        (KoKr, LwpHorizon) => "호라이즌",
        (EnUs, LwpHorizon) => "Horizon",

        (ZhHk, LwpLockAurora) => "鎖屏極光",
        (ZhCn, LwpLockAurora) => "锁屏极光",
        (JaJp, LwpLockAurora) => "ロックオーロラ",
        (KoKr, LwpLockAurora) => "잠금 오로라",
        (EnUs, LwpLockAurora) => "Lock Aurora",

        (ZhHk, LwpMinimal) => "極簡靜夜",
        (ZhCn, LwpMinimal) => "极简静夜",
        (JaJp, LwpMinimal) => "ミニマル",
        (KoKr, LwpMinimal) => "미니멀",
        (EnUs, LwpMinimal) => "Minimal",

        (ZhHk, FitFill) => "填滿",
        (ZhCn, FitFill) => "填充",
        (JaJp, FitFill) => "全画面",
        (KoKr, FitFill) => "채우기",
        (EnUs, FitFill) => "Fill",

        (ZhHk, FitContain) => "符合螢幕",
        (ZhCn, FitContain) => "适应屏幕",
        (JaJp, FitContain) => "フィット",
        (KoKr, FitContain) => "맞춤",
        (EnUs, FitContain) => "Fit",

        (ZhHk, FitStretch) => "延展",
        (ZhCn, FitStretch) => "拉伸",
        (JaJp, FitStretch) => "引き伸ばし",
        (KoKr, FitStretch) => "늘이기",
        (EnUs, FitStretch) => "Stretch",

        (ZhHk, FitCenter) => "置中",
        (ZhCn, FitCenter) => "居中",
        (JaJp, FitCenter) => "中央",
        (KoKr, FitCenter) => "가운데",
        (EnUs, FitCenter) => "Center",

        (ZhHk, TaskbarSearch) => "工作列搜尋框",
        (ZhCn, TaskbarSearch) => "任务栏搜索框",
        (JaJp, TaskbarSearch) => "タスクバー検索",
        (KoKr, TaskbarSearch) => "작업표시줄 검색",
        (EnUs, TaskbarSearch) => "Taskbar Search",

        (ZhHk, DesktopIcons) => "顯示桌面圖示",
        (ZhCn, DesktopIcons) => "显示桌面图标",
        (JaJp, DesktopIcons) => "デスクトップアイコン",
        (KoKr, DesktopIcons) => "바탕화면 아이콘",
        (EnUs, DesktopIcons) => "Desktop Icons",

        (ZhHk, DesktopWidgets) => "桌面與鎖屏小工具",
        (ZhCn, DesktopWidgets) => "桌面与锁屏小工具",
        (JaJp, DesktopWidgets) => "ウィジェット表示",
        (KoKr, DesktopWidgets) => "위젯 표시",
        (EnUs, DesktopWidgets) => "Desktop Widgets",

        (ZhHk, RecentApps) => "最近使用的應用程式",
        (ZhCn, RecentApps) => "最近使用的应用",
        (JaJp, RecentApps) => "最近使ったアプリ",
        (KoKr, RecentApps) => "최근 사용 앱",
        (EnUs, RecentApps) => "Recent Apps",

        (ZhHk, Clock24h) => "24 小時制時鐘",
        (ZhCn, Clock24h) => "24 小时制时钟",
        (JaJp, Clock24h) => "24 時間表示",
        (KoKr, Clock24h) => "24시간제 시계",
        (EnUs, Clock24h) => "24-Hour Clock",

        (ZhHk, ShowSeconds) => "顯示秒數",
        (ZhCn, ShowSeconds) => "显示秒数",
        (JaJp, ShowSeconds) => "秒を表示",
        (KoKr, ShowSeconds) => "초 표시",
        (EnUs, ShowSeconds) => "Show Seconds",

        (ZhHk, ShowInputSource) => "顯示輸入法來源",
        (ZhCn, ShowInputSource) => "显示输入法来源",
        (JaJp, ShowInputSource) => "入力ソースを表示",
        (KoKr, ShowInputSource) => "입력 소스 표시",
        (EnUs, ShowInputSource) => "Show Input Source",

        (ZhHk, ControlCenter) => "顯示控制中心",
        (ZhCn, ControlCenter) => "显示控制中心",
        (JaJp, ControlCenter) => "コントロールセンター",
        (KoKr, ControlCenter) => "제어 센터 표시",
        (EnUs, ControlCenter) => "Control Center",

        (ZhHk, AutoHideFullscreen) => "全螢幕自動隱藏",
        (ZhCn, AutoHideFullscreen) => "全屏自动隐藏",
        (JaJp, AutoHideFullscreen) => "フルスクリーン自動非表示",
        (KoKr, AutoHideFullscreen) => "전체 화면 자동 숨김",
        (EnUs, AutoHideFullscreen) => "Auto-Hide Fullscreen",






        (ZhHk, NightShift) => "夜覽護眼濾光",
        (ZhCn, NightShift) => "夜览护眼滤光",
        (JaJp, NightShift) => "Night Shift (暖色)",
        (KoKr, NightShift) => "야간 모드",
        (EnUs, NightShift) => "Night Shift",

        (ZhHk, Vsync60) => "垂直同步 60Hz",
        (ZhCn, Vsync60) => "垂直同步 60Hz",
        (JaJp, Vsync60) => "垂直同期 60Hz",
        (KoKr, Vsync60) => "수직 동기화 60Hz",
        (EnUs, Vsync60) => "VSync 60Hz",

        (ZhHk, WarmSoft) => "柔和暖光",
        (ZhCn, WarmSoft) => "柔和暖光",
        (JaJp, WarmSoft) => "ソフト暖色",
        (KoKr, WarmSoft) => "부드러운 난색",
        (EnUs, WarmSoft) => "Soft Warm",

        (ZhHk, WarmBalanced) => "均衡護眼",
        (ZhCn, WarmBalanced) => "均衡护眼",
        (JaJp, WarmBalanced) => "バランス",
        (KoKr, WarmBalanced) => "균형",
        (EnUs, WarmBalanced) => "Balanced",

        (ZhHk, WarmDeep) => "深琥珀色",
        (ZhCn, WarmDeep) => "深琥珀色",
        (JaJp, WarmDeep) => "深いアンバー",
        (KoKr, WarmDeep) => "진한 호박색",
        (EnUs, WarmDeep) => "Deep Amber",
        (ZhHk, DispMultiTitleSingle) => "顯示器排列（已偵測 1 台顯示器 · 單螢幕模式）",
        (ZhCn, DispMultiTitleSingle) => "显示器排列（已检测 1 台显示器 · 单屏幕模式）",
        (JaJp, DispMultiTitleSingle) => "ディスプレイ配置（1台検出・シングル画面）",
        (KoKr, DispMultiTitleSingle) => "디스플레이 배열 (1대 감지 · 단일 화면)",
        (EnUs, DispMultiTitleSingle) => "Display Arrangement (1 Display Detected · Single)",
        (ZhHk, DispMultiTitleMulti) => "顯示器排列（多螢幕模式 · 點選螢幕檢視規格）",
        (ZhCn, DispMultiTitleMulti) => "显示器排列（多屏幕模式 · 点选屏幕查看规格）",
        (JaJp, DispMultiTitleMulti) => "ディスプレイ配置（マルチ画面・クリックで選択）",
        (KoKr, DispMultiTitleMulti) => "디스플레이 배열 (다중 화면 · 클릭하여 선택)",
        (EnUs, DispMultiTitleMulti) => "Display Arrangement (Multi-Display · Click to Select)",
        (ZhHk, DispExtendRight) => "延伸（右側）",
        (ZhCn, DispExtendRight) => "扩展（右侧）",
        (JaJp, DispExtendRight) => "拡張（右）",
        (KoKr, DispExtendRight) => "확장 (오른쪽)",
        (EnUs, DispExtendRight) => "Extend Right",
        (ZhHk, DispExtendLeft) => "延伸（左側）",
        (ZhCn, DispExtendLeft) => "扩展（左侧）",
        (JaJp, DispExtendLeft) => "拡張（左）",
        (KoKr, DispExtendLeft) => "확장 (왼쪽)",
        (EnUs, DispExtendLeft) => "Extend Left",
        (ZhHk, DispMirror) => "鏡像顯示",
        (ZhCn, DispMirror) => "镜像显示",
        (JaJp, DispMirror) => "ミラーリング",
        (KoKr, DispMirror) => "미러링",
        (EnUs, DispMirror) => "Mirror",
        (ZhHk, DispSingleBadge) => "單螢幕",
        (ZhCn, DispSingleBadge) => "单屏幕",
        (JaJp, DispSingleBadge) => "単一",
        (KoKr, DispSingleBadge) => "단일",
        (EnUs, DispSingleBadge) => "Single",
        (ZhHk, DispUiScaleHdr) => "介面縮放比例（原生向量／OpenType 銳利 DPI 縮放，非放大鏡）：",
        (ZhCn, DispUiScaleHdr) => "界面缩放比例（原生矢量／OpenType 锐利 DPI 缩放，非放大镜）：",
        (JaJp, DispUiScaleHdr) => "UI スケーリング（ベクター／OpenType 論理 DPI 拡大）：",
        (KoKr, DispUiScaleHdr) => "UI 배율 (네이티브 벡터/OpenType 논리 DPI 스케일링):",
        (EnUs, DispUiScaleHdr) => "Interface Scaling (Crisp Logical Vector/Font DPI, Not Magnifier):",
        (ZhHk, DispBrightnessLbl) => "顯示器亮度",
        (ZhCn, DispBrightnessLbl) => "显示器亮度",
        (JaJp, DispBrightnessLbl) => "ディスプレイ輝度",
        (KoKr, DispBrightnessLbl) => "디스플레이 밝기",
        (EnUs, DispBrightnessLbl) => "Display Brightness",
        (ZhHk, DispColorProfileSRgb) => "sRGB 標準",
        (ZhCn, DispColorProfileSRgb) => "sRGB 标准",
        (JaJp, DispColorProfileSRgb) => "sRGB 標準",
        (KoKr, DispColorProfileSRgb) => "sRGB 표준",
        (EnUs, DispColorProfileSRgb) => "sRGB Standard",
        (ZhHk, DispColorProfileP3) => "Display P3 廣色域",
        (ZhCn, DispColorProfileP3) => "Display P3 广色域",
        (JaJp, DispColorProfileP3) => "Display P3",
        (KoKr, DispColorProfileP3) => "Display P3",
        (EnUs, DispColorProfileP3) => "Display P3",
        (ZhHk, DispColorProfileRec709) => "Rec.709 影視",
        (ZhCn, DispColorProfileRec709) => "Rec.709 影视",
        (JaJp, DispColorProfileRec709) => "Rec.709",
        (KoKr, DispColorProfileRec709) => "Rec.709",
        (EnUs, DispColorProfileRec709) => "Rec.709",
        (ZhHk, DispHwCapsHdr) => "硬件顯示特性與支援狀態（不支援之項目已自動灰階停用）：",
        (ZhCn, DispHwCapsHdr) => "硬件显示特性与支持状态（不支持之项目已自动灰阶停用）：",
        (JaJp, DispHwCapsHdr) => "ハードウェア表示機能（非対応項目はグレーアウト無効）：",
        (KoKr, DispHwCapsHdr) => "하드웨어 디스플레이 기능 (미지원 항목은 비활성화됨):",
        (EnUs, DispHwCapsHdr) => "Display Hardware Capabilities (Unsupported Items Greyed Out):",
        (ZhHk, DispAutoBrightness) => "自動亮度感測",
        (ZhCn, DispAutoBrightness) => "自动亮度传感",
        (JaJp, DispAutoBrightness) => "明るさ自動調節",
        (KoKr, DispAutoBrightness) => "자동 밝기 조절",
        (EnUs, DispAutoBrightness) => "Auto-Brightness",
        (ZhHk, DispDynamicRefreshVrr) => "動態更新率 (VRR)",
        (ZhCn, DispDynamicRefreshVrr) => "动态刷新率 (VRR)",
        (JaJp, DispDynamicRefreshVrr) => "可変リフレッシュ (VRR)",
        (KoKr, DispDynamicRefreshVrr) => "가변 주사율 (VRR)",
        (EnUs, DispDynamicRefreshVrr) => "Dynamic Refresh (VRR)",
        (ZhHk, DispHdr10Bit) => "10-bit HDR 輸出",
        (ZhCn, DispHdr10Bit) => "10-bit HDR 输出",
        (JaJp, DispHdr10Bit) => "10-bit HDR 出力",
        (KoKr, DispHdr10Bit) => "10-bit HDR 출력",
        (EnUs, DispHdr10Bit) => "10-bit HDR Output",
        (ZhHk, DispRefresh120Hz) => "120 Hz 高更新率",
        (ZhCn, DispRefresh120Hz) => "120 Hz 高刷新率",
        (JaJp, DispRefresh120Hz) => "120 Hz 高リフレッシュ",
        (KoKr, DispRefresh120Hz) => "120 Hz 고주사율",
        (EnUs, DispRefresh120Hz) => "120 Hz High Refresh",
        (ZhHk, DispUnsupportedBadge) => "不支援",
        (ZhCn, DispUnsupportedBadge) => "不支持",
        (JaJp, DispUnsupportedBadge) => "非対応",
        (KoKr, DispUnsupportedBadge) => "미지원",
        (EnUs, DispUnsupportedBadge) => "Unsupported",
        (ZhHk, DispUnsupportedBannerTitle) => "目前的顯示器不支援上述灰階硬件項目",
        (ZhCn, DispUnsupportedBannerTitle) => "目前的显示器不支持上述灰阶硬件项目",
        (JaJp, DispUnsupportedBannerTitle) => "現在のディスプレイはグレーアウト機能に非対応です",
        (KoKr, DispUnsupportedBannerTitle) => "현재 디스플레이는 비활성화된 하드웨어 기능을 지원하지 않습니다",
        (EnUs, DispUnsupportedBannerTitle) => "Current display does not support the greyed-out features above",
        (ZhHk, DispUnsupportedBannerSub) => "已如實偵測：8-bit/色版 (32bpp) · 60 Hz 固定更新率 · 無環境光感測器 · 無 VRR / 10-bit HDR",
        (ZhCn, DispUnsupportedBannerSub) => "已如实检测：8-bit/通道 (32bpp) · 60 Hz 固定刷新率 · 无环境光传感器 · 无 VRR / 10-bit HDR",
        (JaJp, DispUnsupportedBannerSub) => "検出仕様：8-bit/ch (32bpp)・60 Hz 固定・環境光センサーなし・VRR/HDR 非対応",
        (KoKr, DispUnsupportedBannerSub) => "감지 사양: 8-bit/ch (32bpp) · 60 Hz 고정 · 조도 센서 없음 · VRR/HDR 미지원",
        (EnUs, DispUnsupportedBannerSub) => "Detected: 8-bit/ch (32bpp) · Fixed 60 Hz · No ALS Sensor · No VRR / 10-bit HDR",

        // --- 輔助使用 ---
        (ZhHk, VoiceOver) => "旁白朗讀",
        (ZhCn, VoiceOver) => "旁白朗读",
        (JaJp, VoiceOver) => "VoiceOver 読み上げ",
        (KoKr, VoiceOver) => "VoiceOver 음성 안내",
        (EnUs, VoiceOver) => "VoiceOver",

        (ZhHk, AssistiveTouch) => "輔助觸控浮球",
        (ZhCn, AssistiveTouch) => "辅助触控浮球",
        (JaJp, AssistiveTouch) => "AssistiveTouch",
        (KoKr, AssistiveTouch) => "AssistiveTouch",
        (EnUs, AssistiveTouch) => "AssistiveTouch",

        (ZhHk, HighContrast) => "增強對比度",
        (ZhCn, HighContrast) => "增强对比度",
        (JaJp, HighContrast) => "高コントラスト",
        (KoKr, HighContrast) => "고대비 모드",
        (EnUs, HighContrast) => "High Contrast",

        (ZhHk, InvertColors) => "反轉螢幕顏色",
        (ZhCn, InvertColors) => "反转屏幕颜色",
        (JaJp, InvertColors) => "色を反転",
        (KoKr, InvertColors) => "색상 반전",
        (EnUs, InvertColors) => "Invert Colors",

        (ZhHk, ReduceMotion) => "減少動態效果",
        (ZhCn, ReduceMotion) => "减弱动态效果",
        (JaJp, ReduceMotion) => "視差効果を減らす",
        (KoKr, ReduceMotion) => "동작 줄이기",
        (EnUs, ReduceMotion) => "Reduce Motion",

        (ZhHk, ReduceTransparency) => "減少透明度",
        (ZhCn, ReduceTransparency) => "降低透明度",
        (JaJp, ReduceTransparency) => "透明度を下げる",
        (KoKr, ReduceTransparency) => "투명도 줄이기",
        (EnUs, ReduceTransparency) => "Reduce Transparency",

        (ZhHk, FlashOnAlert) => "提示時閃爍螢幕",
        (ZhCn, FlashOnAlert) => "提示时闪烁屏幕",
        (JaJp, FlashOnAlert) => "通知時に画面点滅",
        (KoKr, FlashOnAlert) => "알림 시 화면 깜박임",
        (EnUs, FlashOnAlert) => "Flash on Alert",

        (ZhHk, FilterOff) => "色彩濾鏡：關閉",
        (ZhCn, FilterOff) => "色彩滤镜：关闭",
        (JaJp, FilterOff) => "色フィルタ：オフ",
        (KoKr, FilterOff) => "색상 필터: 끔",
        (EnUs, FilterOff) => "Filter: Off",

        (ZhHk, FilterGray) => "色彩濾鏡：灰階",
        (ZhCn, FilterGray) => "色彩滤镜：灰度",
        (JaJp, FilterGray) => "色フィルタ：グレースケール",
        (KoKr, FilterGray) => "색상 필터: 흑백",
        (EnUs, FilterGray) => "Filter: Gray",

        (ZhHk, FilterProtan) => "色彩濾鏡：紅弱",
        (ZhCn, FilterProtan) => "色彩滤镜：红弱",
        (JaJp, FilterProtan) => "色フィルタ：第1色覚",
        (KoKr, FilterProtan) => "색상 필터: 적색약",
        (EnUs, FilterProtan) => "Filter: Protan",

        (ZhHk, FilterDeutan) => "色彩濾鏡：綠弱",
        (ZhCn, FilterDeutan) => "色彩滤镜：绿弱",
        (JaJp, FilterDeutan) => "色フィルタ：第2色覚",
        (KoKr, FilterDeutan) => "색상 필터: 녹색약",
        (EnUs, FilterDeutan) => "Filter: Deutan",

        (ZhHk, FilterTritan) => "色彩濾鏡：藍弱",
        (ZhCn, FilterTritan) => "色彩滤镜：蓝弱",
        (JaJp, FilterTritan) => "色フィルタ：第3色覚",
        (KoKr, FilterTritan) => "색상 필터: 청색약",
        (EnUs, FilterTritan) => "Filter: Tritan",

        (ZhHk, Zoom100) => "螢幕縮放：100%",
        (ZhCn, Zoom100) => "屏幕缩放：100%",
        (JaJp, Zoom100) => "拡大鏡：100%",
        (KoKr, Zoom100) => "화면 확대: 100%",
        (EnUs, Zoom100) => "Zoom: 100%",

        (ZhHk, Zoom150) => "螢幕縮放：150%",
        (ZhCn, Zoom150) => "屏幕缩放：150%",
        (JaJp, Zoom150) => "拡大鏡：150%",
        (KoKr, Zoom150) => "화면 확대: 150%",
        (EnUs, Zoom150) => "Zoom: 150%",

        (ZhHk, Zoom200) => "螢幕縮放：200%",
        (ZhCn, Zoom200) => "屏幕缩放：200%",
        (JaJp, Zoom200) => "拡大鏡：200%",
        (KoKr, Zoom200) => "화면 확대: 200%",
        (EnUs, Zoom200) => "Zoom: 200%",

        (ZhHk, Zoom300) => "螢幕縮放：300%",
        (ZhCn, Zoom300) => "屏幕缩放：300%",
        (JaJp, Zoom300) => "拡大鏡：300%",
        (KoKr, Zoom300) => "화면 확대: 300%",
        (EnUs, Zoom300) => "Zoom: 300%",

        (ZhHk, Cursor10) => "指標大小：1.0x",
        (ZhCn, Cursor10) => "指针大小：1.0x",
        (JaJp, Cursor10) => "カーソル：1.0x",
        (KoKr, Cursor10) => "커서 크기: 1.0x",
        (EnUs, Cursor10) => "Cursor: 1.0x",

        (ZhHk, Cursor15) => "指標大小：1.5x",
        (ZhCn, Cursor15) => "指针大小：1.5x",
        (JaJp, Cursor15) => "カーソル：1.5x",
        (KoKr, Cursor15) => "커서 크기: 1.5x",
        (EnUs, Cursor15) => "Cursor: 1.5x",

        (ZhHk, Cursor20) => "指標大小：2.0x",
        (ZhCn, Cursor20) => "指针大小：2.0x",
        (JaJp, Cursor20) => "カーソル：2.0x",
        (KoKr, Cursor20) => "커서 크기: 2.0x",
        (EnUs, Cursor20) => "Cursor: 2.0x",

        (ZhHk, Cursor25) => "指標大小：2.5x",
        (ZhCn, Cursor25) => "指针大小：2.5x",
        (JaJp, Cursor25) => "カーソル：2.5x",
        (KoKr, Cursor25) => "커서 크기: 2.5x",
        (EnUs, Cursor25) => "Cursor: 2.5x",

        (ZhHk, StickyKeys) => "相黏鍵",
        (ZhCn, StickyKeys) => "粘滞键",
        (JaJp, StickyKeys) => "固定キー",
        (KoKr, StickyKeys) => "고정 키",
        (EnUs, StickyKeys) => "Sticky Keys",

        (ZhHk, SlowKeys) => "慢速鍵",
        (ZhCn, SlowKeys) => "慢速键",
        (JaJp, SlowKeys) => "スローキー",
        (KoKr, SlowKeys) => "느린 키",
        (EnUs, SlowKeys) => "Slow Keys",

        (ZhHk, MouseKeys) => "滑鼠鍵",
        (ZhCn, MouseKeys) => "鼠标键",
        (JaJp, MouseKeys) => "マウスキー",
        (KoKr, MouseKeys) => "마우스 키",
        (EnUs, MouseKeys) => "Mouse Keys",

        // --- 搜尋 / 通知 / 聲音 / 專注 / 螢幕時間 ---
        (ZhHk, IndexApps) => "索引應用程式",
        (ZhCn, IndexApps) => "索引应用程序",
        (JaJp, IndexApps) => "アプリを索引",
        (KoKr, IndexApps) => "앱 색인",
        (EnUs, IndexApps) => "Index Apps",

        (ZhHk, IndexSettings) => "索引系統設定",
        (ZhCn, IndexSettings) => "索引系统设置",
        (JaJp, IndexSettings) => "設定を索引",
        (KoKr, IndexSettings) => "설정 색인",
        (EnUs, IndexSettings) => "Index Settings",

        (ZhHk, IndexDesktop) => "索引桌面項目",
        (ZhCn, IndexDesktop) => "索引桌面项目",
        (JaJp, IndexDesktop) => "デスクトップを索引",
        (KoKr, IndexDesktop) => "바탕화면 색인",
        (EnUs, IndexDesktop) => "Index Desktop",

        (ZhHk, IndexVfsFiles) => "索引本機檔案 (VFS)",
        (ZhCn, IndexVfsFiles) => "索引本地文件 (VFS)",
        (JaJp, IndexVfsFiles) => "VFS ファイルを索引",
        (KoKr, IndexVfsFiles) => "VFS 파일 색인",
        (EnUs, IndexVfsFiles) => "Index VFS Files",

        (ZhHk, RecentSuggestions) => "顯示最近搜尋建議",
        (ZhCn, RecentSuggestions) => "显示最近搜索建议",
        (JaJp, RecentSuggestions) => "最近の検索候補",
        (KoKr, RecentSuggestions) => "최근 검색 제안",
        (EnUs, RecentSuggestions) => "Recent Suggestions",

        (ZhHk, AlertBanners) => "顯示通知橫幅",
        (ZhCn, AlertBanners) => "显示通知横幅",
        (JaJp, AlertBanners) => "通知バナー表示",
        (KoKr, AlertBanners) => "알림 배너 표시",
        (EnUs, AlertBanners) => "Alert Banners",

        (ZhHk, LockScreenPreviews) => "鎖定畫面預覽",
        (ZhCn, LockScreenPreviews) => "锁定画面预览",
        (JaJp, LockScreenPreviews) => "ロック画面プレビュー",
        (KoKr, LockScreenPreviews) => "잠금 화면 미리보기",
        (EnUs, LockScreenPreviews) => "Lock Screen Previews",

        (ZhHk, NotifSound) => "通知提示音",
        (ZhCn, NotifSound) => "通知提示音",
        (JaJp, NotifSound) => "通知サウンド",
        (KoKr, NotifSound) => "알림 소리",
        (EnUs, NotifSound) => "Notification Sound",

        (ZhHk, AppIconBadges) => "應用程式標記圓點",
        (ZhCn, AppIconBadges) => "应用角标提示",
        (JaJp, AppIconBadges) => "アプリアイコンバッジ",
        (KoKr, AppIconBadges) => "앱 아이콘 배지",
        (EnUs, AppIconBadges) => "App Icon Badges",

        (ZhHk, AppFiles) => "檔案管理員",
        (ZhCn, AppFiles) => "文件管理器",
        (JaJp, AppFiles) => "ファイル",
        (KoKr, AppFiles) => "파일 탐색기",
        (EnUs, AppFiles) => "Files Explorer",

        (ZhHk, AppTerminal) => "終端機",
        (ZhCn, AppTerminal) => "终端",
        (JaJp, AppTerminal) => "ターミナル",
        (KoKr, AppTerminal) => "터미널",
        (EnUs, AppTerminal) => "Terminal",

        (ZhHk, AppSecurity) => "安全中心",
        (ZhCn, AppSecurity) => "安全中心",
        (JaJp, AppSecurity) => "セキュリティセンター",
        (KoKr, AppSecurity) => "보안 센터",
        (EnUs, AppSecurity) => "Security Center",

        (ZhHk, AppSandboxed) => "沙盒應用程式",
        (ZhCn, AppSandboxed) => "沙盒应用程序",
        (JaJp, AppSandboxed) => "サンドボックスアプリ",
        (KoKr, AppSandboxed) => "샌드박스 앱",
        (EnUs, AppSandboxed) => "Sandboxed Apps",

        (ZhHk, Allowed) => "允許",
        (ZhCn, Allowed) => "允许",
        (JaJp, Allowed) => "許可",
        (KoKr, Allowed) => "허용",
        (EnUs, Allowed) => "Allowed",

        (ZhHk, Muted) => "靜音",
        (ZhCn, Muted) => "静音",
        (JaJp, Muted) => "消音",
        (KoKr, Muted) => "음소거",
        (EnUs, Muted) => "Muted",

        (ZhHk, MuteOutput) => "靜音輸出",
        (ZhCn, MuteOutput) => "静音输出",
        (JaJp, MuteOutput) => "出力ミュート",
        (KoKr, MuteOutput) => "출력 음소거",
        (EnUs, MuteOutput) => "Mute Output",

        (ZhHk, MuteMic) => "靜音麥克風",
        (ZhCn, MuteMic) => "静音麦克风",
        (JaJp, MuteMic) => "マイクミュート",
        (KoKr, MuteMic) => "마이크 음소거",
        (EnUs, MuteMic) => "Mute Microphone",

        (ZhHk, AlertEffects) => "系統提示音效",
        (ZhCn, AlertEffects) => "系统提示音效",
        (JaJp, AlertEffects) => "警告音・効果音",
        (KoKr, AlertEffects) => "시스템 알림음",
        (EnUs, AlertEffects) => "Alert Effects",

        (ZhHk, MonoAudio) => "單聲道音訊",
        (ZhCn, MonoAudio) => "单声道音频",
        (JaJp, MonoAudio) => "モノラルオーディオ",
        (KoKr, MonoAudio) => "모노 오디오",
        (EnUs, MonoAudio) => "Mono Audio",

        (ZhHk, Active) => "使用中",
        (ZhCn, Active) => "使用中",
        (JaJp, Active) => "使用中",
        (KoKr, Active) => "사용 중",
        (EnUs, Active) => "Active",

        (ZhHk, DoNotDisturb) => "勿擾模式",
        (ZhCn, DoNotDisturb) => "勿扰模式",
        (JaJp, DoNotDisturb) => "おやすみモード",
        (KoKr, DoNotDisturb) => "방해 금지 모드",
        (EnUs, DoNotDisturb) => "Do Not Disturb",

        (ZhHk, AllowCritical) => "允許重要警示",
        (ZhCn, AllowCritical) => "允许重要警示",
        (JaJp, AllowCritical) => "重大な通知を許可",
        (KoKr, AllowCritical) => "긴급 알림 허용",
        (EnUs, AllowCritical) => "Allow Critical Alerts",

        (ZhHk, AllowRepeated) => "允許重複提醒",
        (ZhCn, AllowRepeated) => "允许重复提醒",
        (JaJp, AllowRepeated) => "繰り返し通知を許可",
        (KoKr, AllowRepeated) => "반복 알림 허용",
        (EnUs, AllowRepeated) => "Allow Repeated Calls",

        (ZhHk, ShareFocus) => "跨工作階段同步專注",
        (ZhCn, ShareFocus) => "跨会话同步专注状态",
        (JaJp, ShareFocus) => "集中状態を共有",
        (KoKr, ShareFocus) => "집중 상태 공유",
        (EnUs, ShareFocus) => "Share Focus State",

        (ZhHk, AutoOnFullscreen) => "全螢幕自動勿擾",
        (ZhCn, AutoOnFullscreen) => "全屏自动勿扰",
        (JaJp, AutoOnFullscreen) => "全画面時に自動有効",
        (KoKr, AutoOnFullscreen) => "전체 화면 자동 켜기",
        (EnUs, AutoOnFullscreen) => "Auto-On Fullscreen",

        (ZhHk, FocusDnd) => "勿擾",
        (ZhCn, FocusDnd) => "勿扰",
        (JaJp, FocusDnd) => "おやすみ",
        (KoKr, FocusDnd) => "방해 금지",
        (EnUs, FocusDnd) => "Do Not Disturb",

        (ZhHk, FocusWork) => "工作專注",
        (ZhCn, FocusWork) => "工作专注",
        (JaJp, FocusWork) => "仕事",
        (KoKr, FocusWork) => "업무",
        (EnUs, FocusWork) => "Work",

        (ZhHk, FocusPersonal) => "個人休閒",
        (ZhCn, FocusPersonal) => "个人休闲",
        (JaJp, FocusPersonal) => "パーソナル",
        (KoKr, FocusPersonal) => "개인",
        (EnUs, FocusPersonal) => "Personal",

        (ZhHk, FocusSleep) => "睡眠休息",
        (ZhCn, FocusSleep) => "睡眠休息",
        (JaJp, FocusSleep) => "睡眠",
        (KoKr, FocusSleep) => "수면",
        (EnUs, FocusSleep) => "Sleep",

        (ZhHk, TrackScreenTime) => "記錄螢幕使用時間",
        (ZhCn, TrackScreenTime) => "记录屏幕使用时间",
        (JaJp, TrackScreenTime) => "使用時間を記録",
        (KoKr, TrackScreenTime) => "스크린 타임 기록",
        (EnUs, TrackScreenTime) => "Track Screen Time",

        (ZhHk, ScheduledDowntime) => "排程停用時段",
        (ZhCn, ScheduledDowntime) => "定时停用时间",
        (JaJp, ScheduledDowntime) => "休止時間スケジュール",
        (KoKr, ScheduledDowntime) => "다운타임 예약",
        (EnUs, ScheduledDowntime) => "Scheduled Downtime",

        (ZhHk, DailyLimitOff) => "每日上限：關閉",
        (ZhCn, DailyLimitOff) => "每日上限：关闭",
        (JaJp, DailyLimitOff) => "1日の上限：オフ",
        (KoKr, DailyLimitOff) => "일일 제한: 끔",
        (EnUs, DailyLimitOff) => "Daily Limit: Off",

        (ZhHk, DailyLimit2h) => "每日上限：2 小時",
        (ZhCn, DailyLimit2h) => "每日上限：2 小时",
        (JaJp, DailyLimit2h) => "1日の上限：2 時間",
        (KoKr, DailyLimit2h) => "일일 제한: 2시간",
        (EnUs, DailyLimit2h) => "Daily Limit: 2h",

        (ZhHk, DailyLimit4h) => "每日上限：4 小時",
        (ZhCn, DailyLimit4h) => "每日上限：4 小时",
        (JaJp, DailyLimit4h) => "1日の上限：4 時間",
        (KoKr, DailyLimit4h) => "일일 제한: 4시간",
        (EnUs, DailyLimit4h) => "Daily Limit: 4h",

        (ZhHk, DailyLimit8h) => "每日上限：8 小時",
        (ZhCn, DailyLimit8h) => "每日上限：8 小时",
        (JaJp, DailyLimit8h) => "1日の上限：8 時間",
        (KoKr, DailyLimit8h) => "일일 제한: 8시간",
        (EnUs, DailyLimit8h) => "Daily Limit: 8h",

        (ZhHk, ResetToday) => "重設今日統計",
        (ZhCn, ResetToday) => "重置今日统计",
        (JaJp, ResetToday) => "本日の記録をリセット",
        (KoKr, ResetToday) => "오늘 기록 초기화",
        (EnUs, ResetToday) => "Reset Today",

        (ZhHk, ScreenTimeSub) => "前景視窗即時使用遙測",
        (ZhCn, ScreenTimeSub) => "前台窗口实时使用统计",
        (JaJp, ScreenTimeSub) => "アクティブウィンドウ使用統計",
        (KoKr, ScreenTimeSub) => "포그라운드 창 실시간 통계",
        (EnUs, ScreenTimeSub) => "Per-Window Foreground Telemetry",

        // --- 鎖定畫面 / 密碼 / 互聯網帳戶 ---
        (ZhHk, SlideUnlockCurtain) => "滑動解鎖幕簾",
        (ZhCn, SlideUnlockCurtain) => "滑动解锁幕帘",
        (JaJp, SlideUnlockCurtain) => "スライド解除カーテン",
        (KoKr, SlideUnlockCurtain) => "슬라이드 잠금 해제",
        (EnUs, SlideUnlockCurtain) => "Slide-to-Unlock Curtain",

        (ZhHk, TabletPowerShade) => "平板長按電源關機幕簾",
        (ZhCn, TabletPowerShade) => "平板长按电源关机幕帘",
        (JaJp, TabletPowerShade) => "電源長押しシャットダウン",
        (KoKr, TabletPowerShade) => "전원 길게 눌러 종료",
        (EnUs, TabletPowerShade) => "Tablet Hold-Power Shade",

        (ZhHk, ShowLockClock) => "鎖定畫面顯示特大時鐘",
        (ZhCn, ShowLockClock) => "锁定画面显示大时钟",
        (JaJp, ShowLockClock) => "ロック画面に大時計を表示",
        (KoKr, ShowLockClock) => "잠금 화면 시계 표시",
        (EnUs, ShowLockClock) => "Show Lock Clock",

        (ZhHk, ShowLockWidgets) => "鎖定畫面顯示小工具列",
        (ZhCn, ShowLockWidgets) => "锁定画面显示小工具栏",
        (JaJp, ShowLockWidgets) => "ロック画面ウィジェット",
        (KoKr, ShowLockWidgets) => "잠금 화면 위젯 표시",
        (EnUs, ShowLockWidgets) => "Show Lock Widgets",

        (ZhHk, LockTimeout1m) => "1 分鐘",
        (ZhCn, LockTimeout1m) => "1 分钟",
        (JaJp, LockTimeout1m) => "1 分",
        (KoKr, LockTimeout1m) => "1분",
        (EnUs, LockTimeout1m) => "1 min",

        (ZhHk, LockTimeout5m) => "5 分鐘",
        (ZhCn, LockTimeout5m) => "5 分钟",
        (JaJp, LockTimeout5m) => "5 分",
        (KoKr, LockTimeout5m) => "5분",
        (EnUs, LockTimeout5m) => "5 min",

        (ZhHk, LockTimeout15m) => "15 分鐘",
        (ZhCn, LockTimeout15m) => "15 分钟",
        (JaJp, LockTimeout15m) => "15 分",
        (KoKr, LockTimeout15m) => "15분",
        (EnUs, LockTimeout15m) => "15 min",

        (ZhHk, LockTimeoutNever) => "永不自動鎖定",
        (ZhCn, LockTimeoutNever) => "永不自动锁定",
        (JaJp, LockTimeoutNever) => "自動ロックしない",
        (KoKr, LockTimeoutNever) => "자동 잠금 안 함",
        (EnUs, LockTimeoutNever) => "Never",

        (ZhHk, LockScreenNow) => "立即鎖定畫面",
        (ZhCn, LockScreenNow) => "立即锁定画面",
        (JaJp, LockScreenNow) => "今すぐ画面をロック",
        (KoKr, LockScreenNow) => "지금 화면 잠그기",
        (EnUs, LockScreenNow) => "Lock Screen Now",

        (ZhHk, LockScreenHint) => "空白鍵 / 上滑",
        (ZhCn, LockScreenHint) => "空格键 / 上滑",
        (JaJp, LockScreenHint) => "Space / 上スワイプ",
        (KoKr, LockScreenHint) => "Space / 위로 스와이프",
        (EnUs, LockScreenHint) => "Space / Slide",

        (ZhHk, ManageAccountPass) => "前往管理帳戶密碼與登入憑證...",
        (ZhCn, ManageAccountPass) => "前往管理帐户密码与登录凭据...",
        (JaJp, ManageAccountPass) => "アカウントパスワードを管理...",
        (KoKr, ManageAccountPass) => "계정 암호 및 자격 증명 관리...",
        (EnUs, ManageAccountPass) => "Manage Account Password & Credentials...",

        (ZhHk, AccountsBadge) => "帳戶",
        (ZhCn, AccountsBadge) => "帐户",
        (JaJp, AccountsBadge) => "アカウント",
        (KoKr, AccountsBadge) => "계정",
        (EnUs, AccountsBadge) => "Accounts",

        (ZhHk, PushInstantSync) => "即時推送同步",
        (ZhCn, PushInstantSync) => "实时推送同步",
        (JaJp, PushInstantSync) => "プッシュ即時同期",
        (KoKr, PushInstantSync) => "실시간 푸시 동기화",
        (EnUs, PushInstantSync) => "Push Instant Sync",

        (ZhHk, MailSync) => "電子郵件同步",
        (ZhCn, MailSync) => "电子邮件同步",
        (JaJp, MailSync) => "メール同期",
        (KoKr, MailSync) => "메일 동기화",
        (EnUs, MailSync) => "Mail Sync",

        (ZhHk, CalendarSync) => "日曆同步 (CalDAV)",
        (ZhCn, CalendarSync) => "日历同步 (CalDAV)",
        (JaJp, CalendarSync) => "カレンダー (CalDAV)",
        (KoKr, CalendarSync) => "캘린더 (CalDAV)",
        (EnUs, CalendarSync) => "Calendar (CalDAV)",

        (ZhHk, ContactsSync) => "通訊錄同步 (CardDAV)",
        (ZhCn, ContactsSync) => "通讯录同步 (CardDAV)",
        (JaJp, ContactsSync) => "連絡先 (CardDAV)",
        (KoKr, ContactsSync) => "연락처 (CardDAV)",
        (EnUs, ContactsSync) => "Contacts (CardDAV)",

        (ZhHk, Paused) => "已暫停",
        (ZhCn, Paused) => "已暂停",
        (JaJp, Paused) => "一時停止",
        (KoKr, Paused) => "일시중지됨",
        (EnUs, Paused) => "Paused",

        // --- 輸入與周邊裝置 ---
        (ZhHk, ImeShortcutHint) => "快捷鍵：Ctrl + Space 循環切換輸入法來源",
        (ZhCn, ImeShortcutHint) => "快捷键：Ctrl + Space 循环切换输入法来源",
        (JaJp, ImeShortcutHint) => "ショートカット：Ctrl + Space で入力ソース切替",
        (KoKr, ImeShortcutHint) => "단축키: Ctrl + Space로 입력 소스 전환",
        (EnUs, ImeShortcutHint) => "Shortcut: Ctrl + Space to cycle input sources",

        (ZhHk, RepeatSlow) => "重複：慢",
        (ZhCn, RepeatSlow) => "重复：慢",
        (JaJp, RepeatSlow) => "リピート：遅い",
        (KoKr, RepeatSlow) => "반복: 느림",
        (EnUs, RepeatSlow) => "Repeat: Slow",

        (ZhHk, RepeatNormal) => "標準",
        (ZhCn, RepeatNormal) => "标准",
        (JaJp, RepeatNormal) => "標準",
        (KoKr, RepeatNormal) => "보통",
        (EnUs, RepeatNormal) => "Normal",

        (ZhHk, RepeatFast) => "快速",
        (ZhCn, RepeatFast) => "快速",
        (JaJp, RepeatFast) => "速い",
        (KoKr, RepeatFast) => "빠름",
        (EnUs, RepeatFast) => "Fast",

        (ZhHk, RepeatUltra) => "極速",
        (ZhCn, RepeatUltra) => "极速",
        (JaJp, RepeatUltra) => "最速",
        (KoKr, RepeatUltra) => "매우 빠름",
        (EnUs, RepeatUltra) => "Ultra",

        (ZhHk, StandardFnKeys) => "標準 F1-F12 功能鍵",
        (ZhCn, StandardFnKeys) => "标准 F1-F12 功能键",
        (JaJp, StandardFnKeys) => "標準 F1-F12 キー",
        (KoKr, StandardFnKeys) => "표준 F1-F12 기능 키",
        (EnUs, StandardFnKeys) => "Standard F1-F12 Keys",

        (ZhHk, AutoCapitalize) => "句首自動大寫",
        (ZhCn, AutoCapitalize) => "句首自动大写",
        (JaJp, AutoCapitalize) => "自動大文字化",
        (KoKr, AutoCapitalize) => "자동 대문자",
        (EnUs, AutoCapitalize) => "Auto-Capitalize",

        (ZhHk, DoubleSpacePeriod) => "連按兩下空白鍵輸入句號",
        (ZhCn, DoubleSpacePeriod) => "连按两下空格键输入句号",
        (JaJp, DoubleSpacePeriod) => "スペース2回でピリオド",
        (KoKr, DoubleSpacePeriod) => "스페이스 두 번으로 마침표",
        (EnUs, DoubleSpacePeriod) => "Double-Space Period",

        (ZhHk, InputSourcesDialect) => "輸入來源與方言設定...",
        (ZhCn, InputSourcesDialect) => "输入来源与方言设置...",
        (JaJp, InputSourcesDialect) => "入力ソースと言語設定...",
        (KoKr, InputSourcesDialect) => "입력 소스 및 언어 설정...",
        (EnUs, InputSourcesDialect) => "Input Sources & Dialect...",

        (ZhHk, OpenBadge) => "開啟",
        (ZhCn, OpenBadge) => "打开",
        (JaJp, OpenBadge) => "開く",
        (KoKr, OpenBadge) => "열기",
        (EnUs, OpenBadge) => "Open",

        (ZhHk, Speed075) => "速度 0.75x",
        (ZhCn, Speed075) => "速度 0.75x",
        (JaJp, Speed075) => "速度 0.75x",
        (KoKr, Speed075) => "속도 0.75x",
        (EnUs, Speed075) => "Speed 0.75x",

        (ZhHk, Speed100) => "標準 1.0x",
        (ZhCn, Speed100) => "标准 1.0x",
        (JaJp, Speed100) => "標準 1.0x",
        (KoKr, Speed100) => "표준 1.0x",
        (EnUs, Speed100) => "1.0x",

        (ZhHk, Speed150) => "快速 1.5x",
        (ZhCn, Speed150) => "快速 1.5x",
        (JaJp, Speed150) => "高速 1.5x",
        (KoKr, Speed150) => "빠름 1.5x",
        (EnUs, Speed150) => "1.5x",

        (ZhHk, Speed200) => "極速 2.0x",
        (ZhCn, Speed200) => "极速 2.0x",
        (JaJp, Speed200) => "最速 2.0x",
        (KoKr, Speed200) => "최고 2.0x",
        (EnUs, Speed200) => "2.0x",

        (ZhHk, NaturalScroll) => "自然捲動方向",
        (ZhCn, NaturalScroll) => "自然滚动方向",
        (JaJp, NaturalScroll) => "ナチュラルスクロール",
        (KoKr, NaturalScroll) => "자연스러운 스크롤",
        (EnUs, NaturalScroll) => "Natural Scrolling",

        (ZhHk, TapToClick) => "輕點一下即點按",
        (ZhCn, TapToClick) => "轻点一下即点按",
        (JaJp, TapToClick) => "タップでクリック",
        (KoKr, TapToClick) => "탭하여 클릭",
        (EnUs, TapToClick) => "Tap to Click",

        (ZhHk, TwoFingerRightClick) => "雙指點按作為右鍵",
        (ZhCn, TwoFingerRightClick) => "双指点按作为右键",
        (JaJp, TwoFingerRightClick) => "2本指で右クリック",
        (KoKr, TwoFingerRightClick) => "두 손가락 우클릭",
        (EnUs, TwoFingerRightClick) => "Two-Finger Right Click",

        (ZhHk, PalmRejection) => "打字防掌誤觸",
        (ZhCn, PalmRejection) => "打字防掌误触",
        (JaJp, PalmRejection) => "パームリジェクション",
        (KoKr, PalmRejection) => "손바닥 오작동 방지",
        (EnUs, PalmRejection) => "Palm Rejection",

        (ZhHk, SwapPrimaryButton) => "對調滑鼠左右鍵",
        (ZhCn, SwapPrimaryButton) => "对调鼠标左右键",
        (JaJp, SwapPrimaryButton) => "左右ボタン入替",
        (KoKr, SwapPrimaryButton) => "주/보조 버튼 바꾸기",
        (EnUs, SwapPrimaryButton) => "Swap Primary Button",


        (ZhHk, GamepadReadySub) => "4 軸類比搖桿 + 16 按鍵  |  低延遲輪詢",
        (ZhCn, GamepadReadySub) => "4 轴模拟摇杆 + 16 按键  |  低延迟轮询",
        (JaJp, GamepadReadySub) => "4 軸 + 16 ボタン  |  低遅延ポーリング",
        (KoKr, GamepadReadySub) => "4축 + 16버튼  |  저지연 폴링",
        (EnUs, GamepadReadySub) => "4 Axes + 16 Buttons  |  Low-Latency Polling",

        (ZhHk, Deadzone5) => "搖桿死區 5%",
        (ZhCn, Deadzone5) => "摇杆死区 5%",
        (JaJp, Deadzone5) => "デッドゾーン 5%",
        (KoKr, Deadzone5) => "데드존 5%",
        (EnUs, Deadzone5) => "Deadzone 5%",

        (ZhHk, Deadzone10) => "搖桿死區 10%",
        (ZhCn, Deadzone10) => "摇杆死区 10%",
        (JaJp, Deadzone10) => "デッドゾーン 10%",
        (KoKr, Deadzone10) => "데드존 10%",
        (EnUs, Deadzone10) => "Deadzone 10%",

        (ZhHk, Deadzone18) => "搖桿死區 18%",
        (ZhCn, Deadzone18) => "摇杆死区 18%",
        (JaJp, Deadzone18) => "デッドゾーン 18%",
        (KoKr, Deadzone18) => "데드존 18%",
        (EnUs, Deadzone18) => "Deadzone 18%",

        (ZhHk, HapticRumble) => "震動觸覺回饋",
        (ZhCn, HapticRumble) => "震动触觉反馈",
        (JaJp, HapticRumble) => "振動フィードバック",
        (KoKr, HapticRumble) => "진동 피드백",
        (EnUs, HapticRumble) => "Haptic Rumble",

        (ZhHk, DesktopStickNav) => "搖桿導覽桌面游標",
        (ZhCn, DesktopStickNav) => "摇杆导航桌面光标",
        (JaJp, DesktopStickNav) => "スティックでデスクトップ操作",
        (KoKr, DesktopStickNav) => "스틱으로 데스크톱 탐색",
        (EnUs, DesktopStickNav) => "Desktop Stick Nav",

        (ZhHk, TwoSidedDuplex) => "雙面列印",
        (ZhCn, TwoSidedDuplex) => "双面打印",
        (JaJp, TwoSidedDuplex) => "両面印刷",
        (KoKr, TwoSidedDuplex) => "양면 인쇄",
        (EnUs, TwoSidedDuplex) => "Two-Sided (Duplex)",

        (ZhHk, EcoGrayscale) => "省墨灰階",
        (ZhCn, EcoGrayscale) => "省墨灰度",
        (JaJp, EcoGrayscale) => "エコ・グレースケール",
        (KoKr, EcoGrayscale) => "절약 흑백 인쇄",
        (EnUs, EcoGrayscale) => "Eco Grayscale",

        (ZhHk, MdnsAutoDiscovery) => "mDNS 自動探索",
        (ZhCn, MdnsAutoDiscovery) => "mDNS 自动发现",
        (JaJp, MdnsAutoDiscovery) => "mDNS 自動検出",
        (KoKr, MdnsAutoDiscovery) => "mDNS 자동 검색",
        (EnUs, MdnsAutoDiscovery) => "mDNS Auto-Discovery",

        (ZhHk, DefaultBadge) => "預設",
        (ZhCn, DefaultBadge) => "默认",
        (JaJp, DefaultBadge) => "既定",
        (KoKr, DefaultBadge) => "기본",
        (EnUs, DefaultBadge) => "Default",

        (ZhHk, IdleBadge) => "閒置",
        (ZhCn, IdleBadge) => "空闲",
        (JaJp, IdleBadge) => "待機中",
        (KoKr, IdleBadge) => "유휴",
        (EnUs, IdleBadge) => "Idle",

        (ZhHk, Scan150Dpi) => "掃描 150 DPI",
        (ZhCn, Scan150Dpi) => "扫描 150 DPI",
        (JaJp, Scan150Dpi) => "スキャン 150 DPI",
        (KoKr, Scan150Dpi) => "스캔 150 DPI",
        (EnUs, Scan150Dpi) => "Scan 150 DPI",

        (ZhHk, Scan300Dpi) => "掃描 300 DPI",
        (ZhCn, Scan300Dpi) => "扫描 300 DPI",
        (JaJp, Scan300Dpi) => "スキャン 300 DPI",
        (KoKr, Scan300Dpi) => "스캔 300 DPI",
        (EnUs, Scan300Dpi) => "Scan 300 DPI",

        (ZhHk, Scan600Dpi) => "掃描 600 DPI",
        (ZhCn, Scan600Dpi) => "扫描 600 DPI",
        (JaJp, Scan600Dpi) => "スキャン 600 DPI",
        (KoKr, Scan600Dpi) => "스캔 600 DPI",
        (EnUs, Scan600Dpi) => "Scan 600 DPI",

        (ZhHk, MasterVolume) => "主輸出音量",
        (ZhCn, MasterVolume) => "主输出音量",
        (JaJp, MasterVolume) => "マスター音量",
        (KoKr, MasterVolume) => "마스터 볼륨",
        (EnUs, MasterVolume) => "Output Volume",

        (ZhHk, TestTone) => "測試音效",
        (ZhCn, TestTone) => "测试音效",
        (JaJp, TestTone) => "テスト音",
        (KoKr, TestTone) => "테스트 음",
        (EnUs, TestTone) => "Test Tone",
        (ZhHk, NoAudioBadge) => "無裝置",
        (ZhCn, NoAudioBadge) => "无设备",
        (JaJp, NoAudioBadge) => "装置なし",
        (KoKr, NoAudioBadge) => "장치 없음",
        (EnUs, NoAudioBadge) => "No Device",

        (ZhHk, NoAudioOutputTitle) => "未偵測到音訊輸出裝置",
        (ZhCn, NoAudioOutputTitle) => "未检测到音频输出设备",
        (JaJp, NoAudioOutputTitle) => "音声出力デバイスが検出されません",
        (KoKr, NoAudioOutputTitle) => "오디오 출력 장치를 찾을 수 없음",
        (EnUs, NoAudioOutputTitle) => "No Audio Output Device Detected",

        (ZhHk, NoAudioOutputSub) => "系統未偵測到任何音效輸出裝置，音量與測試音效選項已灰階停用",
        (ZhCn, NoAudioOutputSub) => "系统未检测到任何音频输出设备，音量与测试音效选项已灰阶停用",
        (JaJp, NoAudioOutputSub) => "オーディオ出力装置が未検出のため、音量・テスト音は無効です",
        (KoKr, NoAudioOutputSub) => "오디오 출력 장치가 감지되지 않아 관련 옵션이 비활성화되었습니다",
        (EnUs, NoAudioOutputSub) => "No audio output device detected; volume and test controls disabled",

        (ZhHk, AudioKindVirtio) => "VirtIO-Sound",
        (ZhCn, AudioKindVirtio) => "VirtIO-Sound",
        (JaJp, AudioKindVirtio) => "VirtIO-Sound",
        (KoKr, AudioKindVirtio) => "VirtIO-Sound",
        (EnUs, AudioKindVirtio) => "VirtIO-Sound",

        (ZhHk, AudioKindHda) => "Intel HDA",
        (ZhCn, AudioKindHda) => "Intel HDA",
        (JaJp, AudioKindHda) => "Intel HDA",
        (KoKr, AudioKindHda) => "Intel HDA",
        (EnUs, AudioKindHda) => "Intel HDA",

        (ZhHk, AudioKindBtA2dp) => "藍牙 A2DP",
        (ZhCn, AudioKindBtA2dp) => "蓝牙 A2DP",
        (JaJp, AudioKindBtA2dp) => "BT A2DP",
        (KoKr, AudioKindBtA2dp) => "BT A2DP",
        (EnUs, AudioKindBtA2dp) => "BT A2DP",

        (ZhHk, AudioKindDp) => "DisplayPort",
        (ZhCn, AudioKindDp) => "DisplayPort",
        (JaJp, AudioKindDp) => "DisplayPort",
        (KoKr, AudioKindDp) => "DisplayPort",
        (EnUs, AudioKindDp) => "DisplayPort",

        (ZhHk, AudioKindBeep) => "蜂鳴器後備",
        (ZhCn, AudioKindBeep) => "蜂鸣器后备",
        (JaJp, AudioKindBeep) => "PC スピーカー",
        (KoKr, AudioKindBeep) => "PC 스피커",
        (EnUs, AudioKindBeep) => "PC Speaker",

        (ZhHk, NoGamepadTitle) => "未偵測到遊戲控制器",
        (ZhCn, NoGamepadTitle) => "未检测到游戏控制器",
        (JaJp, NoGamepadTitle) => "ゲームコントローラが検出されません",
        (KoKr, NoGamepadTitle) => "게임 컨트롤러를 찾을 수 없음",
        (EnUs, NoGamepadTitle) => "No Game Controller Detected",

        (ZhHk, NoGamepadSub) => "請連接 VirtIO-HID / USB 手把或配對藍牙控制器",
        (ZhCn, NoGamepadSub) => "请连接 VirtIO-HID / USB 手柄或配对蓝牙控制器",
        (JaJp, NoGamepadSub) => "VirtIO-HID / USB または Bluetooth で接続してください",
        (KoKr, NoGamepadSub) => "VirtIO-HID / USB 또는 Bluetooth 컨트롤러를 연결하세요",
        (EnUs, NoGamepadSub) => "Attach a VirtIO-HID / USB gamepad or pair via Bluetooth",

        (ZhHk, GamepadTestRumble) => "測試震動回饋",
        (ZhCn, GamepadTestRumble) => "测试震动反馈",
        (JaJp, GamepadTestRumble) => "振動テスト",
        (KoKr, GamepadTestRumble) => "진동 테스트",
        (EnUs, GamepadTestRumble) => "Test Haptic Rumble",

        (ZhHk, GamepadRumbleOffHint) => "震動回饋已關閉",
        (ZhCn, GamepadRumbleOffHint) => "震动反馈已关闭",
        (JaJp, GamepadRumbleOffHint) => "振動オフ",
        (KoKr, GamepadRumbleOffHint) => "진동 꺼짐",
        (EnUs, GamepadRumbleOffHint) => "Haptic Rumble Off",

        (ZhHk, BtNoAdapterTitle) => "未偵測到藍牙 HCI 控制器",
        (ZhCn, BtNoAdapterTitle) => "未检测到蓝牙 HCI 控制器",
        (JaJp, BtNoAdapterTitle) => "Bluetooth HCI アダプタ未検出",
        (KoKr, BtNoAdapterTitle) => "Bluetooth HCI 어댑터를 찾을 수 없음",
        (EnUs, BtNoAdapterTitle) => "No Bluetooth HCI Adapter Detected",

        (ZhHk, BtNoAdapterSub) => "系統未偵測到藍牙控制器硬件，相關選項已停用",
        (ZhCn, BtNoAdapterSub) => "系统未检测到蓝牙控制器硬件，相关选项已停用",
        (JaJp, BtNoAdapterSub) => "Bluetooth ハードウェアが検出されないため無効です",
        (KoKr, BtNoAdapterSub) => "블루투스 하드웨어가 감지되지 않아 비활성화되었습니다",
        (EnUs, BtNoAdapterSub) => "No Bluetooth controller hardware detected; options disabled",



        (ZhHk, BtScanNearby) => "掃描附近藍牙裝置 (HCI Inquiry)",
        (ZhCn, BtScanNearby) => "扫描附近蓝牙设备 (HCI Inquiry)",
        (JaJp, BtScanNearby) => "周辺デバイスをスキャン (HCI Inquiry)",
        (KoKr, BtScanNearby) => "주변 기기 스캔 (HCI Inquiry)",
        (EnUs, BtScanNearby) => "Scan Nearby Devices (HCI Inquiry)",

        (ZhHk, BtScanning) => "HCI Inquiry 掃描中...",
        (ZhCn, BtScanning) => "HCI Inquiry 扫描中...",
        (JaJp, BtScanning) => "HCI スキャン中...",
        (KoKr, BtScanning) => "HCI 스캔 중...",
        (EnUs, BtScanning) => "HCI Inquiry Scanning...",

        (ZhHk, BtRadioOffTitle) => "藍牙射頻已關閉",
        (ZhCn, BtRadioOffTitle) => "蓝牙射频已关闭",
        (JaJp, BtRadioOffTitle) => "Bluetooth オフ",
        (KoKr, BtRadioOffTitle) => "Bluetooth 꺼짐",
        (EnUs, BtRadioOffTitle) => "Bluetooth Radio Off",

        (ZhHk, BtRadioOffSub) => "開啟上方藍牙開關以恢復 HCI 掃描及音訊／手把連線",
        (ZhCn, BtRadioOffSub) => "开启上方蓝牙开关以恢复 HCI 扫描及音频／手柄连接",
        (JaJp, BtRadioOffSub) => "上のスイッチをオンにして再接続します",
        (KoKr, BtRadioOffSub) => "상단 스위치를 켜서 연결을 복원하세요",
        (EnUs, BtRadioOffSub) => "Turn on Bluetooth above to scan and connect peripherals",

        (ZhHk, BtNoDevicesTitle) => "尚未發現附近藍牙裝置",
        (ZhCn, BtNoDevicesTitle) => "尚未发现附近蓝牙设备",
        (JaJp, BtNoDevicesTitle) => "周辺デバイスが見つかりません",
        (KoKr, BtNoDevicesTitle) => "발견된 주변 기기 없음",
        (EnUs, BtNoDevicesTitle) => "No Nearby Bluetooth Devices Found",

        (ZhHk, BtNoDevicesSub) => "請點擊上方「掃描附近藍牙裝置」發送 HCI Inquiry 廣播查詢",
        (ZhCn, BtNoDevicesSub) => "请点击上方“扫描附近蓝牙设备”发送 HCI Inquiry 广播查询",
        (JaJp, BtNoDevicesSub) => "上のスキャンボタンを押して HCI Inquiry を送信してください",
        (KoKr, BtNoDevicesSub) => "위 스캔 버튼을 눌러 HCI Inquiry를 실행하세요",
        (EnUs, BtNoDevicesSub) => "Click Scan Nearby Devices above to run HCI Inquiry",

        (ZhHk, BtA2dpConnected) => "A2DP 音訊 · 已連線",
        (ZhCn, BtA2dpConnected) => "A2DP 音频 · 已连接",
        (JaJp, BtA2dpConnected) => "A2DP 音声 · 接続済",
        (KoKr, BtA2dpConnected) => "A2DP 오디오 · 연결됨",
        (EnUs, BtA2dpConnected) => "A2DP Audio · Connected",

        (ZhHk, BtGamepadConnected) => "BT-HID 手把 · 已連線",
        (ZhCn, BtGamepadConnected) => "BT-HID 手柄 · 已连接",
        (JaJp, BtGamepadConnected) => "BT-HID パッド · 接続済",
        (KoKr, BtGamepadConnected) => "BT-HID 패드 · 연결됨",
        (EnUs, BtGamepadConnected) => "BT-HID Pad · Connected",

        (ZhHk, BtHidConnected) => "BT-HID · 已連線",
        (ZhCn, BtHidConnected) => "BT-HID · 已连接",
        (JaJp, BtHidConnected) => "BT-HID · 接続済",
        (KoKr, BtHidConnected) => "BT-HID · 연결됨",
        (EnUs, BtHidConnected) => "BT-HID · Connected",

        (ZhHk, BtPairNow) => "點擊配對",
        (ZhCn, BtPairNow) => "点击配对",
        (JaJp, BtPairNow) => "ペアリング",
        (KoKr, BtPairNow) => "페어링",
        (EnUs, BtPairNow) => "Click to Pair",

        (ZhHk, NetAdminDisabledSub) => "底層網卡收發閘門已停用；開啟上方開關以恢復 DHCP 與連線",
        (ZhCn, NetAdminDisabledSub) => "底层网卡收发闸门已停用；开启上方开关以恢复 DHCP 与连接",
        (JaJp, NetAdminDisabledSub) => "NIC 送受信ゲート停止中。上のスイッチで再開します",
        (KoKr, NetAdminDisabledSub) => "NIC 송수신 게이트가 비활성화되었습니다. 위 스위치로 복원하세요",
        (EnUs, NetAdminDisabledSub) => "NIC TX/RX gate disabled; turn on switch above to resume",

        (ZhHk, NetNoNicTitle) => "未偵測到網絡介面卡 (No NIC)",
        (ZhCn, NetNoNicTitle) => "未检测到网络接口卡 (No NIC)",
        (JaJp, NetNoNicTitle) => "ネットワークアダプタ未検出 (No NIC)",
        (KoKr, NetNoNicTitle) => "네트워크 어댑터를 찾을 수 없음 (No NIC)",
        (EnUs, NetNoNicTitle) => "No Network Interface Card Detected",

        (ZhHk, NetNoNicSub) => "未安裝相容有線或無線網絡介面卡，相關網絡選項已停用",
        (ZhCn, NetNoNicSub) => "未安装兼容有线或无线网络接口卡，相关网络选项已停用",
        (JaJp, NetNoNicSub) => "対応ネットワークアダプタが未接続のため無効です",
        (KoKr, NetNoNicSub) => "호환 네트워크 어댑터가 연결되지 않아 비활성화되었습니다",
        (EnUs, NetNoNicSub) => "No compatible wired or wireless NIC installed; controls disabled",

        (ZhHk, WifiDhcpRenew) => "DHCP 重新取址 / 續租",
        (ZhCn, WifiDhcpRenew) => "DHCP 重新取址 / 续租",
        (JaJp, WifiDhcpRenew) => "DHCP リース更新",
        (KoKr, WifiDhcpRenew) => "DHCP 임대 갱신",
        (EnUs, WifiDhcpRenew) => "DHCP Acquire / Renew",



        (ZhHk, WifiRescan80211) => "重新掃描 802.11 信標",
        (ZhCn, WifiRescan80211) => "重新扫描 802.11 信标",
        (JaJp, WifiRescan80211) => "802.11 再スキャン",
        (KoKr, WifiRescan80211) => "802.11 비콘 재스캔",
        (EnUs, WifiRescan80211) => "Rescan 802.11 Beacons",

        (ZhHk, WifiNo80211Title) => "有線橋接模式 (eth0 / virtio-net) · 未偵測到實體 802.11 射頻",
        (ZhCn, WifiNo80211Title) => "有线桥接模式 (eth0 / virtio-net) · 未检测到实体 802.11 射频",
        (JaJp, WifiNo80211Title) => "有線ブリッジ (eth0 / virtio-net) · 物理 802.11 未検出",
        (KoKr, WifiNo80211Title) => "유선 브리지 (eth0 / virtio-net) · 물리 802.11 라디오 없음",
        (EnUs, WifiNo80211Title) => "Wired Bridge Mode (eth0 / virtio-net) · No Physical 802.11 Radio",

        (ZhHk, WifiNo80211Sub) => "現正以有線網卡傳輸；此裝置未安裝實體 802.11 無線射頻模組",
        (ZhCn, WifiNo80211Sub) => "现正以有线网卡传输；此设备未安装实体 802.11 无线射频模块",
        (JaJp, WifiNo80211Sub) => "有線 NIC で通信中（物理 802.11 無線モジュール未搭載）",
        (KoKr, WifiNo80211Sub) => "유선 NIC로 통신 중 (물리 802.11 무선 모듈 미장착)",
        (EnUs, WifiNo80211Sub) => "Routing via wired NIC; no physical 802.11 wireless module installed",

        (ZhHk, WifiWpa3KmsConnected) => "WPA3-SAE · KMS · 已連線",
        (ZhCn, WifiWpa3KmsConnected) => "WPA3-SAE · KMS · 已连接",
        (JaJp, WifiWpa3KmsConnected) => "WPA3-SAE · KMS · 接続済",
        (KoKr, WifiWpa3KmsConnected) => "WPA3-SAE · KMS · 연결됨",
        (EnUs, WifiWpa3KmsConnected) => "WPA3-SAE · KMS · Connected",

        (ZhHk, WifiWpa3KmsSaved) => "WPA3-SAE · KMS 已封存",
        (ZhCn, WifiWpa3KmsSaved) => "WPA3-SAE · KMS 已封存",
        (JaJp, WifiWpa3KmsSaved) => "WPA3-SAE · KMS 保存済",
        (KoKr, WifiWpa3KmsSaved) => "WPA3-SAE · KMS 봉인됨",
        (EnUs, WifiWpa3KmsSaved) => "WPA3-SAE · KMS Sealed",

        (ZhHk, VpnDisconnectedTitle) => "VPN 隧道待機中 (wg0 未連線)",
        (ZhCn, VpnDisconnectedTitle) => "VPN 隧道待命中 (wg0 未连接)",
        (JaJp, VpnDisconnectedTitle) => "VPN トンネル待機中 (wg0 未接続)",
        (KoKr, VpnDisconnectedTitle) => "VPN 터널 대기 중 (wg0 미연결)",
        (EnUs, VpnDisconnectedTitle) => "VPN Tunnel Standby (wg0 Disconnected)",

        (ZhHk, VpnDisconnectedSub) => "開啟「VPN 加密通道」啟動 WireGuard AEAD 握手，或開啟「斷線防洩漏」鎖定出站明文",
        (ZhCn, VpnDisconnectedSub) => "开启“VPN 加密通道”启动 WireGuard AEAD 握手，或开启“断线防泄漏”锁定出站明文",
        (JaJp, VpnDisconnectedSub) => "VPN トンネルをオンにして AEAD 接続するかキルスイッチで保護してください",
        (KoKr, VpnDisconnectedSub) => "VPN 터널을 켜서 AEAD 핸드셰이크를 시작하거나 킬 스위치를 활성화하세요",
        (EnUs, VpnDisconnectedSub) => "Enable VPN Tunnel for AEAD handshake or arm Kill-Switch to block plaintext",

        (ZhHk, VpnKillSwitchActiveTitle) => "Kill-Switch 已鎖定出站明文流量 (Fail-Closed)",
        (ZhCn, VpnKillSwitchActiveTitle) => "Kill-Switch 已锁定出站明文流量 (Fail-Closed)",
        (JaJp, VpnKillSwitchActiveTitle) => "キルスイッチ作動中 · 平文送信を遮断 (Fail-Closed)",
        (KoKr, VpnKillSwitchActiveTitle) => "킬 스위치 작동 중 · 평문 송신 차단 (Fail-Closed)",
        (EnUs, VpnKillSwitchActiveTitle) => "Kill-Switch Active · Plaintext Egress Blocked (Fail-Closed)",

        (ZhHk, VpnRekeyBtn) => "輪換會話金鑰 (Rekey)",
        (ZhCn, VpnRekeyBtn) => "轮换会话密钥 (Rekey)",
        (JaJp, VpnRekeyBtn) => "セッション鍵更新 (Rekey)",
        (KoKr, VpnRekeyBtn) => "세션 키 교체 (Rekey)",
        (EnUs, VpnRekeyBtn) => "Rotate Session Keys (Rekey)",

        (ZhHk, VpnProbeBtn) => "測試出站防洩漏探測",
        (ZhCn, VpnProbeBtn) => "测试出站防泄漏探测",
        (JaJp, VpnProbeBtn) => "リーク遮断テスト",
        (KoKr, VpnProbeBtn) => "유출 차단 프로브 테스트",
        (EnUs, VpnProbeBtn) => "Run Egress Leak Probe",


        (ZhHk, VpnResetStatsBtn) => "重設隧道與攔截計數",
        (ZhCn, VpnResetStatsBtn) => "重设隧道与拦截计数",
        (JaJp, VpnResetStatsBtn) => "統計カウンタをリセット",
        (KoKr, VpnResetStatsBtn) => "통계 카운터 초기화",
        (EnUs, VpnResetStatsBtn) => "Reset Tunnel Counters",

        (ZhHk, PrintNoLanDeviceTitle) => "未偵測到區域網絡 IPP 打印機或 eSCL 掃描器",
        (ZhCn, PrintNoLanDeviceTitle) => "未检测到局域网 IPP 打印机或 eSCL 扫描仪",
        (JaJp, PrintNoLanDeviceTitle) => "LAN 上の IPP プリンタ / eSCL スキャナ未検出",
        (KoKr, PrintNoLanDeviceTitle) => "LAN IPP 프린터 또는 eSCL 스캐너 미감지",
        (EnUs, PrintNoLanDeviceTitle) => "No LAN IPP Printer or eSCL Scanner Detected",

        (ZhHk, PrintNoLanDeviceSub) => "內建 PDF 佇列已就緒；點擊「mDNS / IPP 探索」搜尋區域網絡印表機與掃描器",
        (ZhCn, PrintNoLanDeviceSub) => "内置 PDF 队列已就绪；点击“mDNS / IPP 发现”搜索局域网打印机与扫描仪",
        (JaJp, PrintNoLanDeviceSub) => "内蔵 PDF キュー有効。「mDNS / IPP 検索」で LAN 機器を探索します",
        (KoKr, PrintNoLanDeviceSub) => "내장 PDF 대기열 준비됨; mDNS / IPP 탐색으로 LAN 장치를 검색하세요",
        (EnUs, PrintNoLanDeviceSub) => "Built-in PDF queue ready; run mDNS / IPP discovery to scan LAN devices",

        (ZhHk, PrintDiscoverBtn) => "mDNS / IPP 探索",
        (ZhCn, PrintDiscoverBtn) => "mDNS / IPP 发现",
        (JaJp, PrintDiscoverBtn) => "mDNS / IPP 検索",
        (KoKr, PrintDiscoverBtn) => "mDNS / IPP 탐색",
        (EnUs, PrintDiscoverBtn) => "mDNS / IPP Discover",

        (ZhHk, PrintTestPageBtn) => "列印測試頁",
        (ZhCn, PrintTestPageBtn) => "打印测试页",
        (JaJp, PrintTestPageBtn) => "テストページ印刷",
        (KoKr, PrintTestPageBtn) => "테스트 페이지 인쇄",
        (EnUs, PrintTestPageBtn) => "Print Test Page",



        (ZhHk, PrintScanNowBtn) => "eSCL 立即掃描",
        (ZhCn, PrintScanNowBtn) => "eSCL 立即扫描",
        (JaJp, PrintScanNowBtn) => "eSCL スキャン実行",
        (KoKr, PrintScanNowBtn) => "eSCL 즉시 스캔",
        (EnUs, PrintScanNowBtn) => "eSCL Scan Now",

        (ZhHk, InetDefaultBannerTitle) => "KMS AEAD 憑證封存就緒  |  HTTPS WebDAV / CalDAV / CardDAV",
        (ZhCn, InetDefaultBannerTitle) => "KMS AEAD 凭证封存就绪  |  HTTPS WebDAV / CalDAV / CardDAV",
        (JaJp, InetDefaultBannerTitle) => "KMS AEAD 認証庫準備完了  |  HTTPS WebDAV / CalDAV / CardDAV",
        (KoKr, InetDefaultBannerTitle) => "KMS AEAD 자격 증명 금고 준비됨  |  HTTPS WebDAV / CalDAV",
        (EnUs, InetDefaultBannerTitle) => "KMS AEAD Credential Vault Ready  |  HTTPS WebDAV / CalDAV / CardDAV",

        (ZhHk, InetDefaultBannerSub) => "點擊「立即同步」透過 HTTPS WebDAV / CalDAV / CardDAV 寫入本機 CoW VFS",
        (ZhCn, InetDefaultBannerSub) => "点击“立即同步”通过 HTTPS WebDAV / CalDAV / CardDAV 写入本机 CoW VFS",
        (JaJp, InetDefaultBannerSub) => "「今すぐ同期」で HTTPS DAV からローカル CoW VFS へ同期します",
        (KoKr, InetDefaultBannerSub) => "지금 동기화를 눌러 HTTPS DAV에서 로컬 CoW VFS로 동기화합니다",
        (EnUs, InetDefaultBannerSub) => "Click Sync Now to synchronize via HTTPS DAV into local CoW VFS",

        (ZhHk, InetSyncNowBtn) => "立即同步 (DAV -> VFS)",
        (ZhCn, InetSyncNowBtn) => "立即同步 (DAV -> VFS)",
        (JaJp, InetSyncNowBtn) => "今すぐ同期 (DAV)",
        (KoKr, InetSyncNowBtn) => "지금 동기화 (DAV)",
        (EnUs, InetSyncNowBtn) => "Sync Now (DAV -> VFS)",

        (ZhHk, InetRotateKmsBtn) => "輪換 KMS 憑證",
        (ZhCn, InetRotateKmsBtn) => "轮换 KMS 凭证",
        (JaJp, InetRotateKmsBtn) => "KMS 鍵ローテート",
        (KoKr, InetRotateKmsBtn) => "KMS 토큰 교체",
        (EnUs, InetRotateKmsBtn) => "Rotate KMS Tokens",


    }
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AudioDeviceKind {
    NoneDetected,
    VirtioSoundPci,
    IntelHda,
    BluetoothA2dp,
    DisplayPortAudio,
    PcSpeakerBeep,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AudioOutputDeviceInfo {
    pub name: String,
    pub kind: AudioDeviceKind,
    pub connected: bool,
}

impl Default for AudioOutputDeviceInfo {
    fn default() -> Self {
        Self {
            name: String::new(),
            kind: AudioDeviceKind::NoneDetected,
            connected: false,
        }
    }
}

pub const MAX_AUDIO_OUTPUT_DEVICES: usize = 4;

const VOLUME_PCT_STRS: [&str; 101] = [
    "0%", "1%", "2%", "3%", "4%", "5%", "6%", "7%", "8%", "9%",
    "10%", "11%", "12%", "13%", "14%", "15%", "16%", "17%", "18%", "19%",
    "20%", "21%", "22%", "23%", "24%", "25%", "26%", "27%", "28%", "29%",
    "30%", "31%", "32%", "33%", "34%", "35%", "36%", "37%", "38%", "39%",
    "40%", "41%", "42%", "43%", "44%", "45%", "46%", "47%", "48%", "49%",
    "50%", "51%", "52%", "53%", "54%", "55%", "56%", "57%", "58%", "59%",
    "60%", "61%", "62%", "63%", "64%", "65%", "66%", "67%", "68%", "69%",
    "70%", "71%", "72%", "73%", "74%", "75%", "76%", "77%", "78%", "79%",
    "80%", "81%", "82%", "83%", "84%", "85%", "86%", "87%", "88%", "89%",
    "90%", "91%", "92%", "93%", "94%", "95%", "96%", "97%", "98%", "99%",
    "100%",
];


pub const MAX_GAMEPAD_DEVICES: usize = 4;

pub const RAW_GP_BTN_SOUTH: u16 = 1 << 0;
pub const RAW_GP_BTN_EAST: u16 = 1 << 1;
pub const RAW_GP_BTN_WEST: u16 = 1 << 2;
pub const RAW_GP_BTN_NORTH: u16 = 1 << 3;
pub const RAW_GP_BTN_LB: u16 = 1 << 4;
pub const RAW_GP_BTN_RB: u16 = 1 << 5;
pub const RAW_GP_BTN_SELECT: u16 = 1 << 6;
pub const RAW_GP_BTN_START: u16 = 1 << 7;
pub const RAW_GP_BTN_GUIDE: u16 = 1 << 8;
pub const RAW_GP_BTN_L3: u16 = 1 << 9;
pub const RAW_GP_BTN_R3: u16 = 1 << 10;

pub const LOG_GP_CONFIRM: u16 = 1 << 0;
pub const LOG_GP_BACK: u16 = 1 << 1;
pub const LOG_GP_ACTION_X: u16 = 1 << 2;
pub const LOG_GP_ACTION_Y: u16 = 1 << 3;
pub const LOG_GP_LB: u16 = 1 << 4;
pub const LOG_GP_RB: u16 = 1 << 5;
pub const LOG_GP_SELECT: u16 = 1 << 6;
pub const LOG_GP_START: u16 = 1 << 7;
pub const LOG_GP_GUIDE: u16 = 1 << 8;

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GamepadTransportKind {
    VirtioHid = 0,
    UsbHid = 1,
    BluetoothHid = 2,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GamepadDeviceSnapshot {
    pub name: String,
    pub transport: GamepadTransportKind,
    pub vendor_id: u16,
    pub product_id: u16,
    pub lx_permille: i16,
    pub ly_permille: i16,
    pub rx_permille: i16,
    pub ry_permille: i16,
    pub lt_permille: u16,
    pub rt_permille: u16,
    pub hat_x: i8,
    pub hat_y: i8,
    pub raw_buttons: u16,
    pub rumble_capable: bool,
}

impl Default for GamepadDeviceSnapshot {
    fn default() -> Self {
        Self {
            name: String::new(),
            transport: GamepadTransportKind::VirtioHid,
            vendor_id: 0,
            product_id: 0,
            lx_permille: 0,
            ly_permille: 0,
            rx_permille: 0,
            ry_permille: 0,
            lt_permille: 0,
            rt_permille: 0,
            hat_x: 0,
            hat_y: 0,
            raw_buttons: 0,
            rumble_capable: false,
        }
    }
}

pub const MAX_BT_DEVICES: usize = 6;

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BtProfileKind {
    Generic = 0,
    AudioSinkA2dp = 1,
    HidGamepad = 2,
    HidPeripheral = 3,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BtPeripheralSnapshot {
    pub name: String,
    pub bd_addr_str: String,
    pub profile: BtProfileKind,
    pub rssi_dbm: i8,
    pub paired: bool,
    pub connected: bool,
}

impl Default for BtPeripheralSnapshot {
    fn default() -> Self {
        Self {
            name: String::new(),
            bd_addr_str: String::new(),
            profile: BtProfileKind::Generic,
            rssi_dbm: -60,
            paired: false,
            connected: false,
        }
    }
}

pub const MAX_WIFI_BSS: usize = 6;

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WifiSecurityKind {
    Open = 0,
    Wpa2Psk = 1,
    Wpa3Sae = 2,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WifiBssSnapshot {
    pub ssid: String,
    pub bssid_str: String,
    pub channel: u8,
    pub rssi_dbm: i8,
    pub security: WifiSecurityKind,
    pub kms_sealed: bool,
    pub connected: bool,
}

impl Default for WifiBssSnapshot {
    fn default() -> Self {
        Self {
            ssid: String::new(),
            bssid_str: String::new(),
            channel: 0,
            rssi_dbm: -70,
            security: WifiSecurityKind::Wpa3Sae,
            kms_sealed: false,
            connected: false,
        }
    }
}

pub const MAX_INET_ACCOUNTS: usize = 4;

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum InetAccountProtoKind {
    WebDav = 0,
    MailHttps = 1,
    CalCardDav = 2,
    OAuthWebDav = 3,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InetAccountSnapshot {
    pub label: String,
    pub proto: InetAccountProtoKind,
    pub enabled: bool,
    pub kms_sealed: bool,
    pub synced_items: u32,
    pub last_sync_ok: bool,
}

impl Default for InetAccountSnapshot {
    fn default() -> Self {
        Self {
            label: String::new(),
            proto: InetAccountProtoKind::WebDav,
            enabled: false,
            kms_sealed: false,
            synced_items: 0,
            last_sync_ok: false,
        }
    }
}

pub const MAX_PRINT_QUEUES: usize = 4;

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PrintQueueProtoKind {
    BuiltInPdf = 0,
    IppEverywhere = 1,
    RawTcp9100 = 2,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrintQueueSnapshot {
    pub name: String,
    pub uri_label: String,
    pub proto: PrintQueueProtoKind,
    pub online: bool,
}

impl Default for PrintQueueSnapshot {
    fn default() -> Self {
        Self {
            name: String::new(),
            uri_label: String::new(),
            proto: PrintQueueProtoKind::BuiltInPdf,
            online: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisplayOutputInfo {
    pub scanout_id: u8,
    pub name: String,
    pub width: u32,
    pub height: u32,
    pub refresh_hz: u16,
    pub color_depth_bits: u8,
    pub primary: bool,
    pub supports_auto_brightness: bool,
    pub supports_vrr: bool,
    pub supports_10bit_hdr: bool,
    pub supports_120hz: bool,
}

impl DisplayOutputInfo {
    pub fn default_primary(w: u32, h: u32, virtio_gpu: bool) -> Self {
        Self {
            scanout_id: 0,
            name: String::from(if virtio_gpu {
                "VirtIO-GPU 2D · Display 1"
            } else {
                "UEFI GOP · Display 1"
            }),
            width: w.max(64),
            height: h.max(64),
            refresh_hz: 60,
            color_depth_bits: 8,
            primary: true,
            supports_auto_brightness: false,
            supports_vrr: false,
            supports_10bit_hdr: false,
            supports_120hz: false,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SettingsMutation {
    None,
    SelectTab(SettingsTab),
    SetThemeMode(ThemeMode),
    SetAccent(AccentPreset),
    SetDesktopWallpaper(&'static str),
    SetLockWallpaper(&'static str),
    SetWallpaperFit(WallpaperFit),
    ToggleVfx(usize),
    SetTaskbarSearchVisible(bool),
    ToggleClock24h,
    ToggleClockSeconds,
    PatchA11y(A11yPatch),
    SetZoomPermille(u16),
    SetUiScalePermille(u16),
    SetDisplayBrightnessPercent(u8),
    SetDisplayColorProfile(u8),
    SetDndEnabled(bool),
    SetSlideCurtainEnabled(bool),
    TriggerLockScreen,
    TogglePppModemReady,
    TriggerPppDialOrHangup,
    TriggerIrdaScan,
    SetAudioVolumePercent(u8),
    PlayAudioTestTone,
    TriggerGamepadRumble,
    BluetoothSetPower(bool),
    BluetoothSetDiscoverable(bool),
    BluetoothStartInquiry,
    BluetoothToggleDevice(u8),
    BluetoothAttachVirtualHci,
    BluetoothDetachVirtualHci,
    NetworkSetEnabled(bool),
    NetworkSetAutoJoin(bool),
    NetworkDhcpRenew,
    WifiAttachVirtual80211,
    WifiDetachVirtual80211,
    WifiScan80211,
    WifiSelectBss(u8),
    NetworkSetIpv6(bool),
    NetworkSetHttpProxy(bool),
    NetworkSetDnsProfile(u8),
    FirewallSetEnabled(bool),
    FirewallSetStealth(bool),
    FirewallSetInboundPolicy(u8),
    FirewallTogglePortRule(u8),
    FirewallResetStats,
    SelectVectorCursor(u8),
    SelectVfsCursor(u8),
    RescanVfsCursors,
    ApplyVfsMediaToDesktop(u8),
    ApplyVfsMediaToLock(u8),
    RescanVfsWallpapers,
    WidgetToggleDesktop(u8),
    WidgetToggleStartMenu(u8),
    WidgetToggleLockScreen(u8),
    WidgetMoveUp(u8),
    LockWidgetSlotMoveUp(u8),
    LockWidgetSlotRemove(u8),
    RescanVfsWidgets,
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

pub struct SettingsRenderCtx<'a> {
    pub loc: LocaleId,
    pub dev_mode: bool,
    pub theme: &'a PersonalizationTheme,
    pub vfx: VisualEffectsConfig,
    pub a11y: &'a AccessibilityState,
    pub cursor_mgr: &'a CursorThemeManager,
    pub wallpaper_mgr: &'a WallpaperMediaManager,
    pub widget_host: &'a WidgetHost,
    pub taskbar_search_visible: bool,
    pub clock_24h: bool,
    pub clock_show_seconds: bool,
    pub dnd_enabled: bool,
    pub slide_curtain_enabled: bool,
    pub current_ime_name: &'static str,
    pub surface_w: u32,
    pub surface_h: u32,
    pub cursor_x: i32,
    pub cursor_y: i32,
}

#[derive(Clone, Debug)]
pub struct SettingsHubState {
    pub active_tab: SettingsTab,
    pub sidebar_scroll_y: u32,
    pub search_focused: bool,
    pub search_query: String,

    // Group 1: Network & Connectivity
    pub wifi_enabled: bool,
    pub wifi_auto_join: bool,
    pub wifi_selected_ssid: usize,
    pub net_nic_present: bool,
    pub net_link_up: bool,
    pub wifi_80211_present: bool,
    pub wifi_is_virtual_80211: bool,
    pub wifi_banner_title: String,
    pub wifi_banner_sub: String,
    pub wifi_dhcp_badge_cache: String,
    pub net_active_dns_badge: String,
    pub wifi_bss_list: [WifiBssSnapshot; MAX_WIFI_BSS],
    pub wifi_bss_count: usize,
    wifi_bss_row_cache: [String; MAX_WIFI_BSS],
    pub bt_enabled: bool,
    pub bt_discoverable: bool,
    pub bt_connected_mask: u8,
    pub bt_adapter_present: bool,
    pub bt_is_virtual_hci: bool,
    pub bt_scanning: bool,
    pub bt_adapter_title: String,
    pub bt_adapter_sub: String,
    pub bt_devices: [BtPeripheralSnapshot; MAX_BT_DEVICES],
    pub bt_device_count: usize,
    bt_row_label_cache: [String; MAX_BT_DEVICES],
    pub cellular_enabled: bool,
    pub cellular_roaming: bool,
    pub cellular_low_data: bool,
    pub cellular_hotspot: bool,
    pub cellular_mode_idx: usize,
    pub net_ipv6_enabled: bool,
    pub net_http_proxy: bool,
    pub net_dns_idx: usize,
    pub fw_enabled: bool,
    pub fw_stealth_mode: bool,
    pub fw_inbound_policy: u8,
    pub fw_port_rule_mask: u8,
    pub fw_active_flows: u16,
    pub fw_allowed_pkts: u64,
    pub fw_blocked_pkts: u64,
    pub fw_stealth_drops: u64,
    pub fw_status_line1: String,
    pub fw_status_line2: String,
    pub ppp_dialup_ready: bool,
    pub ppp_connected: bool,
    pub ppp_status_line1: String,
    pub ppp_status_line2: String,
    pub irda_obex_enabled: bool,
    pub irda_peer_found: bool,
    pub irda_status_line1: String,
    pub irda_status_line2: String,
    pub vpn_connected: bool,
    pub vpn_kill_switch: bool,
    pub vpn_split_tunnel: bool,
    pub vpn_profile_idx: usize,
    pub vpn_banner_title: String,
    pub vpn_banner_sub: String,
    pub vpn_action0_badge: String,
    pub vpn_action1_badge: String,
    pub vpn_kill_switch_blocked: u64,

    // Group 2: Desktop / MenuBar / Displays
    pub desktop_show_system_icons: bool,
    pub desktop_show_widgets: bool,
    pub taskbar_show_recents: bool,
    pub menubar_show_ime: bool,
    pub menubar_show_control_center: bool,
    pub menubar_autohide_fullscreen: bool,
    pub display_night_shift: bool,
    pub display_warmth_idx: usize,
    pub display_vsync: bool,
    pub display_ui_scale_permille: u16,
    pub display_brightness_pct: u8,
    pub display_color_profile_idx: usize,
    pub display_multi_mode: u8,
    pub display_selected_idx: usize,
    pub display_auto_brightness: bool,
    pub display_vrr_enabled: bool,
    pub display_hdr10_enabled: bool,
    pub display_120hz_enabled: bool,
    pub display_outputs: [DisplayOutputInfo; 4],
    pub display_output_count: usize,
    pub display_spec_title_cache: String,
    pub display_spec_sub_cache: String,
    pub display_tile_labels: [String; 4],

    // Group 3: Voice, Search, Notifications, Sound, Focus, Screen Time
    pub voice_assistant_enabled: bool,
    pub voice_hey_liberate: bool,
    pub voice_offline_npu: bool,
    pub voice_allow_on_lock: bool,
    pub voice_style_idx: usize,
    pub search_include_apps: bool,
    pub search_include_settings: bool,
    pub search_include_desktop: bool,
    pub search_include_files: bool,
    pub search_recent_suggestions: bool,
    pub notif_banners_enabled: bool,
    pub notif_show_on_lock: bool,
    pub notif_sound_enabled: bool,
    pub notif_app_badges: bool,
    pub notif_app_mask: u8,
    pub sound_volume_idx: usize, // 0..4 -> 0, 25, 50, 75, 100% (向後相容)
    pub sound_volume_pct: u8,   // 0..=100 連續滑桿百分比
    pub audio_output_devices: [AudioOutputDeviceInfo; MAX_AUDIO_OUTPUT_DEVICES],
    pub audio_output_count: usize,
    pub sound_muted: bool,
    pub mic_muted: bool,
    pub sound_output_idx: usize,
    pub sound_alert_sfx: bool,
    pub sound_mono_audio: bool,
    pub focus_profile_idx: usize,
    pub focus_allow_critical: bool,
    pub focus_allow_repeated: bool,
    pub focus_share_across_devices: bool,
    pub focus_auto_fullscreen: bool,
    pub screen_time_enabled: bool,
    pub screen_time_downtime: bool,
    pub screen_time_limit_idx: usize,
    pub screen_time_app_ms: [u64; 6],
    screen_time_summary_cache: String,
    screen_time_row_cache: [String; 6],

    // Group 4: Lock Screen, Biometrics, Internet Accounts, Pay, Cloud
    pub lock_tablet_power_curtain: bool,
    pub lock_show_clock: bool,
    pub lock_show_media: bool,
    pub lock_timeout_idx: usize,
    pub bio_fingerprint_enabled: bool,
    pub bio_face_enabled: bool,
    pub auth_require_on_wake: bool,
    pub bio_for_pay_enabled: bool,
    pub inet_account_mask: u8,
    pub inet_push_sync: bool,
    pub inet_sync_calendar: bool,
    pub inet_sync_contacts: bool,
    pub inet_sync_mail: bool,
    pub inet_dav_sim_attached: bool,
    pub inet_kms_vault_locked: bool,
    pub inet_kms_key_epoch: u32,
    pub inet_vfs_files_written: u32,
    pub inet_banner_title: String,
    pub inet_banner_sub: String,
    pub inet_sync_badge: String,
    pub inet_kms_badge: String,
    pub inet_accounts: [InetAccountSnapshot; MAX_INET_ACCOUNTS],
    inet_account_badge_cache: [String; MAX_INET_ACCOUNTS],
    pub pay_enabled: bool,
    pub pay_double_press_shortcut: bool,
    pub pay_require_biometric: bool,
    pub pay_tokenized_pan: bool,
    pub pay_default_card_idx: usize,
    pub cloud_enabled: bool,
    pub cloud_sync_drive: bool,
    pub cloud_sync_keychain: bool,
    pub cloud_sync_photos: bool,
    pub cloud_auto_backup: bool,
    pub cloud_wifi_only: bool,

    // Group 5: Keyboard, Mouse/Trackpad, Game Controllers, Printers/Scanners
    pub kbd_repeat_rate_idx: usize,
    pub kbd_repeat_delay_idx: usize,
    pub kbd_fn_standard: bool,
    pub kbd_auto_cap: bool,
    pub kbd_period_shortcut: bool,
    pub mouse_speed_idx: usize,
    pub mouse_natural_scroll: bool,
    pub trackpad_tap_to_click: bool,
    pub trackpad_two_finger_right_click: bool,
    pub trackpad_palm_rejection: bool,
    pub mouse_primary_right: bool,
    pub gamepad_layout_idx: usize,
    pub gamepad_deadzone_idx: usize,
    pub gamepad_rumble: bool,
    pub gamepad_desktop_navigation: bool,
    pub gamepads: [GamepadDeviceSnapshot; MAX_GAMEPAD_DEVICES],
    pub gamepad_count: usize,
    pub gamepad_active_idx: usize,
    pub gamepad_rumble_test_count: u32,
    gamepad_banner_cache: String,
    gamepad_telemetry_cache: String,
    pub printer_default_idx: usize,
    pub print_duplex: bool,
    pub print_grayscale: bool,
    pub print_mdns_discovery: bool,
    pub scanner_dpi_idx: usize,
    pub print_has_network_device: bool,
    pub print_sim_attached: bool,
    pub print_scanner_available: bool,
    pub print_banner_title: String,
    pub print_banner_sub: String,
    pub print_discover_badge: String,
    pub print_job_badge: String,
    pub scanner_status_badge: String,
    pub print_queues: [PrintQueueSnapshot; MAX_PRINT_QUEUES],
    pub print_queue_count: usize,
    print_queue_row_cache: [String; MAX_PRINT_QUEUES],
}

impl Default for SettingsHubState {
    fn default() -> Self {
        let mut st = Self {
            active_tab: SettingsTab::AccountsIdentity,
            sidebar_scroll_y: 0,
            search_focused: false,
            search_query: String::new(),

            wifi_enabled: true,
            wifi_auto_join: true,
            wifi_selected_ssid: 0,
            net_nic_present: false,
            net_link_up: false,
            wifi_80211_present: false,
            wifi_is_virtual_80211: false,
            wifi_banner_title: String::new(),
            wifi_banner_sub: String::new(),
            wifi_dhcp_badge_cache: String::new(),
            net_active_dns_badge: String::new(),
            wifi_bss_list: [
                WifiBssSnapshot::default(),
                WifiBssSnapshot::default(),
                WifiBssSnapshot::default(),
                WifiBssSnapshot::default(),
                WifiBssSnapshot::default(),
                WifiBssSnapshot::default(),
            ],
            wifi_bss_count: 0,
            wifi_bss_row_cache: [
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
            ],
            bt_enabled: true,
            bt_discoverable: false,
            bt_connected_mask: 0,
            bt_adapter_present: false,
            bt_is_virtual_hci: false,
            bt_scanning: false,
            bt_adapter_title: String::new(),
            bt_adapter_sub: String::new(),
            bt_devices: [
                BtPeripheralSnapshot::default(),
                BtPeripheralSnapshot::default(),
                BtPeripheralSnapshot::default(),
                BtPeripheralSnapshot::default(),
                BtPeripheralSnapshot::default(),
                BtPeripheralSnapshot::default(),
            ],
            bt_device_count: 0,
            bt_row_label_cache: [
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
            ],
            cellular_enabled: true,
            cellular_roaming: false,
            cellular_low_data: false,
            cellular_hotspot: false,
            cellular_mode_idx: 0,
            net_ipv6_enabled: true,
            net_http_proxy: false,
            net_dns_idx: 0,
            fw_enabled: true,
            fw_stealth_mode: true,
            fw_inbound_policy: 0,
            fw_port_rule_mask: 0b0010,
            fw_active_flows: 0,
            fw_allowed_pkts: 0,
            fw_blocked_pkts: 0,
            fw_stealth_drops: 0,
            fw_status_line1: String::from("L3/L4 狀態閘門運作中 · 入站：僅允許已建立連線 · Stealth 開啟"),
            fw_status_line2: String::from("追蹤連線: 0  |  放行封包: 0  |  封鎖入站: 0  |  隱身丟棄: 0"),
            ppp_dialup_ready: true,
            ppp_connected: false,
            ppp_status_line1: String::from("PPP Modem: Ready (56K V.90 · LCP/CHAP/IPCP)"),
            ppp_status_line2: String::from("Disconnected  |  Click [Dial ISP] or run 'dial <num>'"),
            irda_obex_enabled: true,
            irda_peer_found: false,
            irda_status_line1: String::from("IrDA SIR 115.2k: Listening (IrLAP/TinyTP/OBEX)"),
            irda_status_line2: String::from("No peer cached  |  Click [IrDA Scan] or 'irda-scan'"),
            vpn_connected: false,
            vpn_kill_switch: false,
            vpn_split_tunnel: false,
            vpn_profile_idx: 0,
            vpn_banner_title: String::new(),
            vpn_banner_sub: String::new(),
            vpn_action0_badge: String::new(),
            vpn_action1_badge: String::new(),
            vpn_kill_switch_blocked: 0,

            desktop_show_system_icons: true,
            desktop_show_widgets: true,
            taskbar_show_recents: true,
            menubar_show_ime: true,
            menubar_show_control_center: true,
            menubar_autohide_fullscreen: false,
            display_night_shift: false,
            display_warmth_idx: 1,
            display_vsync: true,
            display_ui_scale_permille: 1000,
            display_brightness_pct: 100,
            display_color_profile_idx: 0,
            display_multi_mode: 0,
            display_selected_idx: 0,
            display_auto_brightness: false,
            display_vrr_enabled: false,
            display_hdr10_enabled: false,
            display_120hz_enabled: false,
            display_outputs: [
                DisplayOutputInfo::default_primary(1024, 768, false),
                DisplayOutputInfo::default_primary(1024, 768, false),
                DisplayOutputInfo::default_primary(1024, 768, false),
                DisplayOutputInfo::default_primary(1024, 768, false),
            ],
            display_output_count: 1,
            display_spec_title_cache: String::from("Display 1 · 1024×768 · 60 Hz"),
            display_spec_sub_cache: String::from("8-bit/ch (32bpp sRGB) · UI 100% (1024×768)"),
            display_tile_labels: [
                String::from("1 · 1024×768"),
                String::new(),
                String::new(),
                String::new(),
            ],

            voice_assistant_enabled: true,
            voice_hey_liberate: false,
            voice_offline_npu: true,
            voice_allow_on_lock: false,
            voice_style_idx: 0,
            search_include_apps: true,
            search_include_settings: true,
            search_include_desktop: true,
            search_include_files: true,
            search_recent_suggestions: true,
            notif_banners_enabled: true,
            notif_show_on_lock: true,
            notif_sound_enabled: true,
            notif_app_badges: true,
            notif_app_mask: 0b1111,
            sound_volume_idx: 3, // 75%
            sound_volume_pct: 75,
            audio_output_devices: [
                AudioOutputDeviceInfo::default(),
                AudioOutputDeviceInfo::default(),
                AudioOutputDeviceInfo::default(),
                AudioOutputDeviceInfo::default(),
            ],
            audio_output_count: 0,
            sound_muted: false,
            mic_muted: false,
            sound_output_idx: 0,
            sound_alert_sfx: true,
            sound_mono_audio: false,
            focus_profile_idx: 0,
            focus_allow_critical: true,
            focus_allow_repeated: true,
            focus_share_across_devices: false,
            focus_auto_fullscreen: false,
            screen_time_enabled: true,
            screen_time_downtime: false,
            screen_time_limit_idx: 0,
            screen_time_app_ms: [0; 6],
            screen_time_summary_cache: String::new(),
            screen_time_row_cache: [
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
            ],

            lock_tablet_power_curtain: true,
            lock_show_clock: true,
            lock_show_media: true,
            lock_timeout_idx: 1,
            bio_fingerprint_enabled: true,
            bio_face_enabled: false,
            auth_require_on_wake: true,
            bio_for_pay_enabled: true,
            inet_account_mask: 0b0101,
            inet_push_sync: true,
            inet_sync_calendar: true,
            inet_sync_contacts: true,
            inet_sync_mail: true,
            inet_dav_sim_attached: false,
            inet_kms_vault_locked: false,
            inet_kms_key_epoch: 1,
            inet_vfs_files_written: 0,
            inet_banner_title: String::new(),
            inet_banner_sub: String::new(),
            inet_sync_badge: String::from("Sync:0"),
            inet_kms_badge: String::from("KMS v1"),
            inet_accounts: [
                InetAccountSnapshot {
                    label: String::from(INET_ACCOUNTS[0]),
                    proto: InetAccountProtoKind::WebDav,
                    enabled: true,
                    kms_sealed: true,
                    synced_items: 0,
                    last_sync_ok: false,
                },
                InetAccountSnapshot {
                    label: String::from(INET_ACCOUNTS[1]),
                    proto: InetAccountProtoKind::MailHttps,
                    enabled: false,
                    kms_sealed: true,
                    synced_items: 0,
                    last_sync_ok: false,
                },
                InetAccountSnapshot {
                    label: String::from(INET_ACCOUNTS[2]),
                    proto: InetAccountProtoKind::CalCardDav,
                    enabled: true,
                    kms_sealed: true,
                    synced_items: 0,
                    last_sync_ok: false,
                },
                InetAccountSnapshot {
                    label: String::from(INET_ACCOUNTS[3]),
                    proto: InetAccountProtoKind::OAuthWebDav,
                    enabled: false,
                    kms_sealed: true,
                    synced_items: 0,
                    last_sync_ok: false,
                },
            ],
            inet_account_badge_cache: [
                String::new(),
                String::new(),
                String::new(),
                String::new(),
            ],
            pay_enabled: true,
            pay_double_press_shortcut: true,
            pay_require_biometric: true,
            pay_tokenized_pan: true,
            pay_default_card_idx: 0,
            cloud_enabled: true,
            cloud_sync_drive: true,
            cloud_sync_keychain: true,
            cloud_sync_photos: false,
            cloud_auto_backup: true,
            cloud_wifi_only: true,

            kbd_repeat_rate_idx: 2,
            kbd_repeat_delay_idx: 1,
            kbd_fn_standard: false,
            kbd_auto_cap: true,
            kbd_period_shortcut: true,
            mouse_speed_idx: 1,
            mouse_natural_scroll: true,
            trackpad_tap_to_click: true,
            trackpad_two_finger_right_click: true,
            trackpad_palm_rejection: true,
            mouse_primary_right: false,
            gamepad_layout_idx: 0,
            gamepad_deadzone_idx: 1,
            gamepad_rumble: true,
            gamepad_desktop_navigation: false,
            gamepads: [
                GamepadDeviceSnapshot::default(),
                GamepadDeviceSnapshot::default(),
                GamepadDeviceSnapshot::default(),
                GamepadDeviceSnapshot::default(),
            ],
            gamepad_count: 0,
            gamepad_active_idx: 0,
            gamepad_rumble_test_count: 0,
            gamepad_banner_cache: String::new(),
            gamepad_telemetry_cache: String::new(),
            printer_default_idx: 0,
            print_duplex: true,
            print_grayscale: false,
            print_mdns_discovery: true,
            scanner_dpi_idx: 1,
            print_has_network_device: false,
            print_sim_attached: false,
            print_scanner_available: false,
            print_banner_title: String::new(),
            print_banner_sub: String::new(),
            print_discover_badge: String::from("UDP:0"),
            print_job_badge: String::from("Jobs:0"),
            scanner_status_badge: String::from("Offline"),
            print_queues: [
                PrintQueueSnapshot {
                    name: String::from("Save as PDF (Built-in Queue)"),
                    uri_label: String::from("local://pdf-spool"),
                    proto: PrintQueueProtoKind::BuiltInPdf,
                    online: true,
                },
                PrintQueueSnapshot::default(),
                PrintQueueSnapshot::default(),
                PrintQueueSnapshot::default(),
            ],
            print_queue_count: 1,
            print_queue_row_cache: [
                String::from("Save as PDF (Built-in Queue)  [local://pdf-spool]"),
                String::new(),
                String::new(),
                String::new(),
            ],
        };
        st.refresh_screen_time_cache();
        st
    }
}

#[inline]
pub fn str_contains_ci(haystack: &str, needle: &str) -> bool {
    let n = needle.trim();
    if n.is_empty() {
        return true;
    }
    let hb = haystack.as_bytes();
    let nb = n.as_bytes();
    if nb.len() > hb.len() {
        return false;
    }
    let mut i = 0usize;
    while i + nb.len() <= hb.len() {
        let mut ok = true;
        let mut j = 0usize;
        while j < nb.len() {
            if !hb[i + j].eq_ignore_ascii_case(&nb[j]) {
                ok = false;
                break;
            }
            j += 1;
        }
        if ok {
            return true;
        }
        i += 1;
    }
    false
}

#[inline]
pub fn clip_str_to_px<'a>(s: &'a str, max_px: u32) -> &'a str {
    if max_px == 0 {
        return "";
    }
    if measure_text_width(s, 1) <= max_px {
        return s;
    }
    let mut best_end = 0usize;
    for (idx, ch) in s.char_indices() {
        let next_end = idx + ch.len_utf8();
        if measure_text_width(&s[..next_end], 1) > max_px {
            break;
        }
        best_end = next_end;
    }
    &s[..best_end]
}

impl SettingsHubState {
    /// 依據鍵盤重複速率檔位回傳 `(首次延遲 ms, 重複間隔 ms)`
    #[inline]
    pub const fn effective_kbd_repeat_timing_ms(&self) -> (u16, u16) {
        match self.kbd_repeat_rate_idx {
            0 => (500, 90),
            1 => (400, 55),
            2 => (300, 33),
            _ => (220, 20),
        }
    }

    pub fn pack_persisted_blob(
        &self,
        theme: &PersonalizationTheme,
        a11y: &AccessibilityState,
        taskbar_search_visible: bool,
        dnd_enabled: bool,
        slide_curtain_enabled: bool,
    ) -> [u8; 16] {
        let dwp_idx = DESKTOP_WALLPAPERS
            .iter()
            .position(|&p| p == theme.desktop_wallpaper_path.as_str())
            .unwrap_or(0) as u8;
        let lwp_idx = LOCK_WALLPAPERS
            .iter()
            .position(|&p| p == theme.lock_wallpaper_path.as_str())
            .unwrap_or(0) as u8;
        let zoom_bucket: u8 = match a11y.zoom_permille {
            0..=1124 => 0,
            1125..=1374 => 1,
            1375..=1749 => 2,
            _ => 3,
        };
        let mut b = [0u8; 16];
        b[0] = X4_SETTINGS_BLOB_MAGIC;
        b[1] = (theme.mode as u8 & 1)
            | (((theme.accent as u8).min(5) & 0x07) << 1)
            | ((dwp_idx & 0x03) << 4)
            | (((theme.wallpaper_fit as u8) & 0x03) << 6);
        b[2] = (lwp_idx & 0x03)
            | ((taskbar_search_visible as u8) << 2)
            | ((self.desktop_show_system_icons as u8) << 3)
            | ((self.desktop_show_widgets as u8) << 4)
            | ((self.taskbar_show_recents as u8) << 5)
            | ((self.display_night_shift as u8) << 6)
            | ((self.display_vsync as u8) << 7);
        b[3] = (self.menubar_show_ime as u8)
            | ((self.menubar_show_control_center as u8) << 1)
            | ((self.menubar_autohide_fullscreen as u8) << 2)
            | (((self.display_warmth_idx.min(2) as u8) & 0x03) << 3)
            | (((self.sound_volume_idx.min(4) as u8) & 0x07) << 5);
        b[4] = (self.sound_muted as u8)
            | ((self.mic_muted as u8) << 1)
            | ((self.sound_alert_sfx as u8) << 2)
            | ((self.sound_mono_audio as u8) << 3)
            | (((self.sound_output_idx.min(2) as u8) & 0x03) << 4)
            | ((dnd_enabled as u8) << 6)
            | ((self.focus_auto_fullscreen as u8) << 7);
        b[5] = ((self.focus_profile_idx.min(3) as u8) & 0x03)
            | ((self.focus_allow_critical as u8) << 2)
            | ((self.focus_allow_repeated as u8) << 3)
            | ((self.notif_banners_enabled as u8) << 4)
            | ((self.notif_show_on_lock as u8) << 5)
            | ((self.notif_sound_enabled as u8) << 6)
            | ((self.notif_app_badges as u8) << 7);
        b[6] = (self.notif_app_mask & 0x0F)
            | ((self.search_include_apps as u8) << 4)
            | ((self.search_include_settings as u8) << 5)
            | ((self.search_include_desktop as u8) << 6)
            | ((self.search_include_files as u8) << 7);
        b[7] = (self.search_recent_suggestions as u8)
            | ((self.screen_time_enabled as u8) << 1)
            | ((self.screen_time_downtime as u8) << 2)
            | (((self.screen_time_limit_idx.min(3) as u8) & 0x03) << 3)
            | ((slide_curtain_enabled as u8) << 5)
            | ((self.lock_tablet_power_curtain as u8) << 6)
            | ((self.lock_show_clock as u8) << 7);
        b[8] = (self.lock_show_media as u8)
            | (((self.lock_timeout_idx.min(3) as u8) & 0x03) << 1)
            | (((self.mouse_speed_idx.min(3) as u8) & 0x03) << 3)
            | ((self.mouse_natural_scroll as u8) << 5)
            | ((self.mouse_primary_right as u8) << 6)
            | ((self.trackpad_tap_to_click as u8) << 7);
        b[9] = (self.trackpad_two_finger_right_click as u8)
            | ((self.trackpad_palm_rejection as u8) << 1)
            | (((self.kbd_repeat_rate_idx.min(3) as u8) & 0x03) << 2)
            | ((self.kbd_fn_standard as u8) << 4)
            | ((self.kbd_auto_cap as u8) << 5)
            | ((self.kbd_period_shortcut as u8) << 6)
            | ((self.wifi_enabled as u8) << 7);
        b[10] = (self.wifi_auto_join as u8)
            | (((self.wifi_selected_ssid.min(2) as u8) & 0x03) << 1)
            | ((self.bt_enabled as u8) << 3)
            | ((self.bt_discoverable as u8) << 4)
            | ((self.bt_connected_mask & 0x07) << 5);
        b[11] = (self.net_ipv6_enabled as u8)
            | ((self.net_http_proxy as u8) << 1)
            | (((self.net_dns_idx.min(3) as u8) & 0x03) << 2)
            | ((self.vpn_connected as u8) << 4)
            | ((self.vpn_kill_switch as u8) << 5)
            | ((self.vpn_split_tunnel as u8) << 6)
            | ((self.ppp_dialup_ready as u8) << 7);
        b[12] = ((self.vpn_profile_idx.min(2) as u8) & 0x03)
            | ((self.irda_obex_enabled as u8) << 2)
            | ((self.inet_push_sync as u8) << 3)
            | ((self.inet_account_mask & 0x0F) << 4);
        b[13] = ((self.gamepad_layout_idx.min(2) as u8) & 0x03)
            | (((self.gamepad_deadzone_idx.min(2) as u8) & 0x03) << 2)
            | ((self.gamepad_rumble as u8) << 4)
            | ((self.gamepad_desktop_navigation as u8) << 5)
            | (((self.printer_default_idx.min(2) as u8) & 0x03) << 6);
        b[14] = (self.print_duplex as u8)
            | ((self.print_grayscale as u8) << 1)
            | (((self.scanner_dpi_idx.min(2) as u8) & 0x03) << 2)
            | ((a11y.high_contrast as u8) << 4)
            | ((a11y.invert_colors as u8) << 5)
            | ((a11y.reduce_motion as u8) << 6)
            | ((a11y.reduce_transparency as u8) << 7);
        b[15] = (self.sound_volume_pct.min(100) & 0x7F)
            | (((self.sound_output_idx.min(3) as u8) & 0x01) << 7);
        let _ = zoom_bucket;
        b
    }

    pub fn unpack_persisted_blob(
        &mut self,
        b: &[u8; 16],
        theme: &mut PersonalizationTheme,
        a11y: &mut AccessibilityState,
        taskbar_search_visible: &mut bool,
        dnd_enabled: &mut bool,
        slide_curtain_enabled: &mut bool,
    ) -> bool {
        if b[0] != X4_SETTINGS_BLOB_MAGIC {
            return false;
        }
        theme.mode = if (b[1] & 1) != 0 { ThemeMode::Light } else { ThemeMode::Dark };
        theme.accent = AccentPreset::ALL
            .get(((b[1] >> 1) & 0x07) as usize)
            .copied()
            .unwrap_or(AccentPreset::Violet);
        let dwp = DESKTOP_WALLPAPERS[((b[1] >> 4) & 0x03) as usize];
        theme.set_desktop_wallpaper(dwp);
        theme.wallpaper_fit = match (b[1] >> 6) & 0x03 {
            1 => WallpaperFit::Fit,
            2 => WallpaperFit::Stretch,
            3 => WallpaperFit::Center,
            _ => WallpaperFit::Fill,
        };

        let lwp = LOCK_WALLPAPERS[((b[2] & 0x03) as usize).min(LOCK_WALLPAPERS.len() - 1)];
        theme.set_lock_wallpaper(lwp);
        *taskbar_search_visible = (b[2] & (1 << 2)) != 0;
        self.desktop_show_system_icons = (b[2] & (1 << 3)) != 0;
        self.desktop_show_widgets = (b[2] & (1 << 4)) != 0;
        self.taskbar_show_recents = (b[2] & (1 << 5)) != 0;
        self.display_night_shift = (b[2] & (1 << 6)) != 0;
        self.display_vsync = (b[2] & (1 << 7)) != 0;

        self.menubar_show_ime = (b[3] & 1) != 0;
        self.menubar_show_control_center = (b[3] & (1 << 1)) != 0;
        self.menubar_autohide_fullscreen = (b[3] & (1 << 2)) != 0;
        self.display_warmth_idx = (((b[3] >> 3) & 0x03) as usize).min(2);
        self.sound_volume_idx = (((b[3] >> 5) & 0x07) as usize).min(4);

        self.sound_muted = (b[4] & 1) != 0;
        self.mic_muted = (b[4] & (1 << 1)) != 0;
        self.sound_alert_sfx = (b[4] & (1 << 2)) != 0;
        self.sound_mono_audio = (b[4] & (1 << 3)) != 0;
        self.sound_output_idx = (((b[4] >> 4) & 0x03) as usize).min(2);
        *dnd_enabled = (b[4] & (1 << 6)) != 0;
        self.focus_auto_fullscreen = (b[4] & (1 << 7)) != 0;

        self.focus_profile_idx = (b[5] & 0x03) as usize;
        self.focus_allow_critical = (b[5] & (1 << 2)) != 0;
        self.focus_allow_repeated = (b[5] & (1 << 3)) != 0;
        self.notif_banners_enabled = (b[5] & (1 << 4)) != 0;
        self.notif_show_on_lock = (b[5] & (1 << 5)) != 0;
        self.notif_sound_enabled = (b[5] & (1 << 6)) != 0;
        self.notif_app_badges = (b[5] & (1 << 7)) != 0;

        self.notif_app_mask = b[6] & 0x0F;
        self.search_include_apps = (b[6] & (1 << 4)) != 0;
        self.search_include_settings = (b[6] & (1 << 5)) != 0;
        self.search_include_desktop = (b[6] & (1 << 6)) != 0;
        self.search_include_files = (b[6] & (1 << 7)) != 0;

        self.search_recent_suggestions = (b[7] & 1) != 0;
        self.screen_time_enabled = (b[7] & (1 << 1)) != 0;
        self.screen_time_downtime = (b[7] & (1 << 2)) != 0;
        self.screen_time_limit_idx = ((b[7] >> 3) & 0x03) as usize;
        *slide_curtain_enabled = (b[7] & (1 << 5)) != 0;
        self.lock_tablet_power_curtain = (b[7] & (1 << 6)) != 0;
        self.lock_show_clock = (b[7] & (1 << 7)) != 0;

        self.lock_show_media = (b[8] & 1) != 0;
        self.lock_timeout_idx = ((b[8] >> 1) & 0x03) as usize;
        self.mouse_speed_idx = ((b[8] >> 3) & 0x03) as usize;
        self.mouse_natural_scroll = (b[8] & (1 << 5)) != 0;
        self.mouse_primary_right = (b[8] & (1 << 6)) != 0;
        self.trackpad_tap_to_click = (b[8] & (1 << 7)) != 0;

        self.trackpad_two_finger_right_click = (b[9] & 1) != 0;
        self.trackpad_palm_rejection = (b[9] & (1 << 1)) != 0;
        self.kbd_repeat_rate_idx = ((b[9] >> 2) & 0x03) as usize;
        self.kbd_fn_standard = (b[9] & (1 << 4)) != 0;
        self.kbd_auto_cap = (b[9] & (1 << 5)) != 0;
        self.kbd_period_shortcut = (b[9] & (1 << 6)) != 0;
        self.wifi_enabled = (b[9] & (1 << 7)) != 0;

        self.wifi_auto_join = (b[10] & 1) != 0;
        self.wifi_selected_ssid = (((b[10] >> 1) & 0x03) as usize).min(2);
        self.bt_enabled = (b[10] & (1 << 3)) != 0;
        self.bt_discoverable = (b[10] & (1 << 4)) != 0;
        self.bt_connected_mask = (b[10] >> 5) & 0x07;

        self.net_ipv6_enabled = (b[11] & 1) != 0;
        self.net_http_proxy = (b[11] & (1 << 1)) != 0;
        self.net_dns_idx = ((b[11] >> 2) & 0x03) as usize;
        self.vpn_connected = (b[11] & (1 << 4)) != 0;
        self.vpn_kill_switch = (b[11] & (1 << 5)) != 0;
        self.vpn_split_tunnel = (b[11] & (1 << 6)) != 0;
        self.ppp_dialup_ready = (b[11] & (1 << 7)) != 0;

        self.vpn_profile_idx = ((b[12] & 0x03) as usize).min(2);
        self.irda_obex_enabled = (b[12] & (1 << 2)) != 0;
        self.inet_push_sync = (b[12] & (1 << 3)) != 0;
        self.inet_account_mask = (b[12] >> 4) & 0x0F;

        self.gamepad_layout_idx = ((b[13] & 0x03) as usize).min(2);
        self.gamepad_deadzone_idx = (((b[13] >> 2) & 0x03) as usize).min(2);
        self.gamepad_rumble = (b[13] & (1 << 4)) != 0;
        self.gamepad_desktop_navigation = (b[13] & (1 << 5)) != 0;
        self.printer_default_idx = (((b[13] >> 6) & 0x03) as usize).min(2);

        self.print_duplex = (b[14] & 1) != 0;
        self.print_grayscale = (b[14] & (1 << 1)) != 0;
        self.scanner_dpi_idx = (((b[14] >> 2) & 0x03) as usize).min(2);
        a11y.high_contrast = (b[14] & (1 << 4)) != 0;
        a11y.invert_colors = (b[14] & (1 << 5)) != 0;
        a11y.reduce_motion = (b[14] & (1 << 6)) != 0;
        a11y.reduce_transparency = (b[14] & (1 << 7)) != 0;

        let restored_pct = (b[15] & 0x7F).min(100);
        self.set_sound_volume_pct(restored_pct);
        self.sound_output_idx = ((b[15] >> 7) & 0x01) as usize;
        true
    }

    #[inline]
    pub fn sound_volume_slider_rect(cx: u32, cw: u32, win_y: u32) -> Rect {
        let y0 = win_y + 84;
        let btn_w = 96u32.min(cw / 4).max(64);
        Rect::new(cx, y0, cw.saturating_sub(btn_w + 10), 36)
    }

    #[inline]
    pub fn sound_test_tone_rect(cx: u32, cw: u32, win_y: u32) -> Rect {
        let y0 = win_y + 84;
        let btn_w = 96u32.min(cw / 4).max(64);
        Rect::new(cx + cw.saturating_sub(btn_w), y0, btn_w, 36)
    }

    pub fn set_sound_volume_pct(&mut self, pct: u8) {
        let clamped = pct.min(100);
        self.sound_volume_pct = clamped;
        self.sound_volume_idx = match clamped {
            0 => 0,
            1..=37 => 1,
            38..=62 => 2,
            63..=87 => 3,
            _ => 4,
        };
        self.sound_muted = clamped == 0;
    }

    pub fn volume_pct_from_slider_x(slider: Rect, x: i32) -> u8 {
        if slider.w <= 20 {
            return 0;
        }
        let track_x = (slider.x + 12) as i32;
        let track_w = (slider.w - 24) as i32;
        let rel = (x - track_x).clamp(0, track_w);
        (((rel as u32) * 100 + (track_w as u32) / 2) / (track_w as u32)).min(100) as u8
    }

    pub fn set_display_outputs(&mut self, outputs: &[DisplayOutputInfo]) {
        if outputs.is_empty() {
            return;
        }
        let n = outputs.len().min(4);
        for i in 0..n {
            self.display_outputs[i] = outputs[i].clone();
        }
        self.display_output_count = n;
        if self.display_selected_idx >= n {
            self.display_selected_idx = 0;
        }
        self.rebuild_display_spec_caches();
    }

    pub fn set_display_ui_scale_permille(&mut self, permille: u16) {
        self.display_ui_scale_permille = permille.clamp(1000, 2000);
        self.rebuild_display_spec_caches();
    }

    pub fn set_display_brightness_pct(&mut self, pct: u8) {
        self.display_brightness_pct = pct.clamp(20, 100);
    }

    pub fn active_display_color_profile(&self) -> DisplayColorProfile {
        match self.display_color_profile_idx {
            1 => DisplayColorProfile::DisplayP3,
            2 => DisplayColorProfile::Rec709,
            _ => DisplayColorProfile::SRgb,
        }
    }

    pub fn rebuild_display_spec_caches(&mut self) {
        let idx = self.display_selected_idx.min(self.display_output_count.saturating_sub(1));
        let d = &self.display_outputs[idx];
        let s = self.display_ui_scale_permille.clamp(1000, 2000) as u32;
        let log_w = (d.width.saturating_mul(1000) + s - 1) / s;
        let log_h = (d.height.saturating_mul(1000) + s - 1) / s;
        let scale_pct = s / 10;
        self.display_spec_title_cache = alloc::format!(
            "{}  |  {}×{} @ {} Hz",
            d.name,
            d.width,
            d.height,
            d.refresh_hz
        );
        self.display_spec_sub_cache = alloc::format!(
            "{}-bit/ch (32bpp)  |  UI {}% ({}×{})",
            d.color_depth_bits,
            scale_pct,
            log_w,
            log_h
        );
        for i in 0..self.display_output_count.min(4) {
            let od = &self.display_outputs[i];
            self.display_tile_labels[i] = alloc::format!("{} · {}×{}", i + 1, od.width, od.height);
        }
    }

    #[inline]
    pub fn display_brightness_slider_rect(cx: u32, cw: u32, win_y: u32) -> Rect {
        Rect::new(cx, win_y + 84 + 244, cw, 38)
    }

    #[inline]
    pub fn brightness_pct_from_slider_x(slider_r: Rect, x: i32) -> u8 {
        let track_x = slider_r.x + 12;
        let track_w = slider_r.w.saturating_sub(24).max(1);
        let rel = (x - track_x as i32).clamp(0, track_w as i32) as u32;
        let pct = 20 + (rel * 80 + track_w / 2) / track_w;
        pct.clamp(20, 100) as u8
    }

    fn display_arrangement_tile_rect(cx: u32, cw: u32, y0: u32, count: usize, idx: usize, multi_mode: u8) -> Rect {
        let canvas = Rect::new(cx, y0, cw, 82);
        let cnt = count.clamp(1, 4);
        if idx >= cnt {
            return Rect::EMPTY;
        }
        let inner_y = canvas.y + 24;
        let inner_h = 48u32;
        if cnt == 1 {
            let tw = (cw / 3).clamp(112, 160);
            Rect::new(canvas.x + canvas.w.saturating_sub(tw) / 2, inner_y, tw, inner_h)
        } else if multi_mode == 2 {
            let tw = (cw / 3).clamp(112, 154);
            let base_x = canvas.x + canvas.w.saturating_sub(tw + 14) / 2;
            Rect::new(base_x + (idx as u32) * 14, inner_y + (idx as u32) * 3, tw, inner_h.saturating_sub(6))
        } else {
            let gap = 8u32;
            let tw = ((cw.saturating_sub(24 + gap * (cnt as u32 - 1))) / (cnt as u32)).clamp(84, 146);
            let total_w = tw * (cnt as u32) + gap * (cnt as u32 - 1);
            let start_x = canvas.x + canvas.w.saturating_sub(total_w) / 2;
            let visual_slot = if multi_mode == 1 { (cnt - 1 - idx) as u32 } else { idx as u32 };
            Rect::new(start_x + visual_slot * (tw + gap), inner_y, tw, inner_h)
        }
    }

    pub fn set_audio_output_devices(
        &mut self,
        devices: &[AudioOutputDeviceInfo],
    ) {
        self.audio_output_devices = [
            AudioOutputDeviceInfo::default(),
            AudioOutputDeviceInfo::default(),
            AudioOutputDeviceInfo::default(),
            AudioOutputDeviceInfo::default(),
        ];
        let n = devices.len().min(MAX_AUDIO_OUTPUT_DEVICES);
        for i in 0..n {
            self.audio_output_devices[i] = devices[i].clone();
        }
        self.audio_output_count = n;
        if n == 0 {
            self.sound_output_idx = 0;
        } else if self.sound_output_idx >= n {
            self.sound_output_idx = 0;
        }
    }

    pub fn active_audio_output_device(&self) -> Option<&AudioOutputDeviceInfo> {
        if self.audio_output_count == 0 {
            return None;
        }
        let idx = self.sound_output_idx.min(self.audio_output_count - 1);
        Some(&self.audio_output_devices[idx])
    }

    #[inline]
    pub const fn active_deadzone_permille(&self) -> i16 {
        match self.gamepad_deadzone_idx {
            0 => 50,
            1 => 100,
            _ => 180,
        }
    }

    #[inline]
    pub fn apply_axis_deadzone(raw_permille: i16, dz_permille: i16) -> i16 {
        let dz = dz_permille.clamp(0, 900) as i32;
        let v = (raw_permille as i32).clamp(-1000, 1000);
        let av = v.abs();
        if av <= dz {
            0
        } else {
            let scaled = ((av - dz) * 1000) / (1000 - dz);
            (v.signum() * scaled).clamp(-1000, 1000) as i16
        }
    }

    /// 依當前控制器按鍵佈局（Xbox ABXY / PlayStation / Nintendo BAYX）轉換實體鍵位為邏輯動作鍵位
    #[inline]
    pub const fn map_logical_gamepad_buttons(&self, raw_buttons: u16) -> u16 {
        let south = (raw_buttons & RAW_GP_BTN_SOUTH) != 0;
        let east = (raw_buttons & RAW_GP_BTN_EAST) != 0;
        let west = (raw_buttons & RAW_GP_BTN_WEST) != 0;
        let north = (raw_buttons & RAW_GP_BTN_NORTH) != 0;

        let (confirm, back, act_x, act_y) = if self.gamepad_layout_idx == 2 {
            // Nintendo (BAYX)：右側為 A(確認)、下方為 B(返回)、上方為 X、左側為 Y
            (east, south, north, west)
        } else {
            // Xbox (ABXY) / PlayStation (X/O)：下方為確認、右側為返回
            (south, east, west, north)
        };

        let mut out = raw_buttons & !(RAW_GP_BTN_SOUTH | RAW_GP_BTN_EAST | RAW_GP_BTN_WEST | RAW_GP_BTN_NORTH);
        if confirm {
            out |= LOG_GP_CONFIRM;
        }
        if back {
            out |= LOG_GP_BACK;
        }
        if act_x {
            out |= LOG_GP_ACTION_X;
        }
        if act_y {
            out |= LOG_GP_ACTION_Y;
        }
        out
    }

    pub fn active_gamepad(&self) -> Option<&GamepadDeviceSnapshot> {
        if self.gamepad_count == 0 {
            return None;
        }
        Some(&self.gamepads[self.gamepad_active_idx.min(self.gamepad_count - 1)])
    }

    pub fn filtered_active_gamepad_axes(&self) -> Option<(i16, i16, i16, i16)> {
        let gp = self.active_gamepad()?;
        let dz = self.active_deadzone_permille();
        Some((
            Self::apply_axis_deadzone(gp.lx_permille, dz),
            Self::apply_axis_deadzone(gp.ly_permille, dz),
            Self::apply_axis_deadzone(gp.rx_permille, dz),
            Self::apply_axis_deadzone(gp.ry_permille, dz),
        ))
    }

    pub fn refresh_gamepad_telemetry_cache(&mut self) {
        let Some(idx) = (if self.gamepad_count > 0 {
            Some(self.gamepad_active_idx.min(self.gamepad_count - 1))
        } else {
            None
        }) else {
            self.gamepad_banner_cache.clear();
            self.gamepad_telemetry_cache.clear();
            return;
        };
        let dz = self.active_deadzone_permille();
        let gp = &self.gamepads[idx];
        let bus_lbl = match gp.transport {
            GamepadTransportKind::VirtioHid => "VirtIO-HID",
            GamepadTransportKind::UsbHid => "USB-HID",
            GamepadTransportKind::BluetoothHid => "BT-HID",
        };
        let banner = if gp.vendor_id != 0 || gp.product_id != 0 {
            format!(
                "{}  |  {} ({:04X}:{:04X})  [{}/{}]",
                gp.name,
                bus_lbl,
                gp.vendor_id,
                gp.product_id,
                idx + 1,
                self.gamepad_count
            )
        } else {
            format!("{}  |  {}  [{}/{}]", gp.name, bus_lbl, idx + 1, self.gamepad_count)
        };
        let lx = Self::apply_axis_deadzone(gp.lx_permille, dz) / 10;
        let ly = Self::apply_axis_deadzone(gp.ly_permille, dz) / 10;
        let rx = Self::apply_axis_deadzone(gp.rx_permille, dz) / 10;
        let ry = Self::apply_axis_deadzone(gp.ry_permille, dz) / 10;
        let lt = gp.lt_permille / 10;
        let rt = gp.rt_permille / 10;
        let log_btns = self.map_logical_gamepad_buttons(gp.raw_buttons);
        let (ok_lbl, back_lbl, x_lbl, y_lbl) = match self.gamepad_layout_idx {
            1 => ("X:OK", "O:Back", "[]", "^"),
            2 => ("A(E):OK", "B(S):Back", "X(N)", "Y(W)"),
            _ => ("A:OK", "B:Back", "X", "Y"),
        };
        let mut btn_str = String::new();
        for (bit, tag) in [
            (LOG_GP_CONFIRM, ok_lbl),
            (LOG_GP_BACK, back_lbl),
            (LOG_GP_ACTION_X, x_lbl),
            (LOG_GP_ACTION_Y, y_lbl),
            (LOG_GP_LB, "LB"),
            (LOG_GP_RB, "RB"),
            (LOG_GP_SELECT, "SEL"),
            (LOG_GP_START, "START"),
            (LOG_GP_GUIDE, "HOME"),
        ] {
            if (log_btns & bit) != 0 {
                if !btn_str.is_empty() {
                    btn_str.push(' ');
                }
                btn_str.push_str(tag);
            }
        }
        if btn_str.is_empty() {
            btn_str.push('-');
        }
        let telem = format!(
            "LS({:+3}%,{:+3}%) RS({:+3}%,{:+3}%) LT:{}% RT:{}% BTN:[{}]",
            lx, ly, rx, ry, lt, rt, btn_str
        );
        self.gamepad_banner_cache = banner;
        self.gamepad_telemetry_cache = telem;
    }

    #[allow(clippy::too_many_arguments)]
    pub fn set_inet_accounts_snapshot(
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
        accounts: &[InetAccountSnapshot],
    ) {
        self.inet_push_sync = push_sync;
        self.inet_sync_mail = sync_mail;
        self.inet_sync_calendar = sync_calendar;
        self.inet_sync_contacts = sync_contacts;
        self.inet_account_mask = account_mask & 0x0F;
        self.inet_dav_sim_attached = dav_sim_attached;
        self.inet_kms_vault_locked = kms_vault_locked;
        self.inet_kms_key_epoch = kms_key_epoch;
        self.inet_vfs_files_written = vfs_files_written;
        self.inet_banner_title.clear();
        self.inet_banner_title.push_str(banner_title);
        self.inet_banner_sub.clear();
        self.inet_banner_sub.push_str(banner_sub);
        self.inet_sync_badge.clear();
        self.inet_sync_badge.push_str(sync_badge);
        self.inet_kms_badge.clear();
        self.inet_kms_badge.push_str(kms_badge);

        let n = accounts.len().min(MAX_INET_ACCOUNTS);
        for i in 0..n {
            self.inet_accounts[i] = accounts[i].clone();
            if accounts[i].enabled {
                if accounts[i].last_sync_ok {
                    self.inet_account_badge_cache[i] =
                        format!("KMS · VFS ({})", accounts[i].synced_items);
                } else if accounts[i].kms_sealed {
                    self.inet_account_badge_cache[i] = String::from("KMS Sealed");
                } else {
                    self.inet_account_badge_cache[i].clear();
                }
            } else {
                self.inet_account_badge_cache[i].clear();
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn set_print_scan_snapshot(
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
        queues: &[PrintQueueSnapshot],
    ) {
        self.print_has_network_device = has_network_device;
        self.print_sim_attached = sim_attached;
        self.print_scanner_available = scanner_available;
        self.print_duplex = duplex;
        self.print_grayscale = grayscale;
        self.print_mdns_discovery = mdns_discovery;
        self.scanner_dpi_idx = scanner_dpi_idx.min(2);
        self.print_banner_title.clear();
        self.print_banner_title.push_str(banner_title);
        self.print_banner_sub.clear();
        self.print_banner_sub.push_str(banner_sub);
        self.print_discover_badge.clear();
        self.print_discover_badge.push_str(discover_badge);
        self.print_job_badge.clear();
        self.print_job_badge.push_str(job_badge);
        self.scanner_status_badge.clear();
        self.scanner_status_badge.push_str(scanner_badge);

        let n = queues.len().min(MAX_PRINT_QUEUES);
        for i in 0..n {
            self.print_queues[i] = queues[i].clone();
            self.print_queue_row_cache[i] = if queues[i].uri_label.is_empty() {
                queues[i].name.clone()
            } else {
                format!("{}  [{}]", queues[i].name, queues[i].uri_label)
            };
        }
        for i in n..MAX_PRINT_QUEUES {
            self.print_queues[i] = PrintQueueSnapshot::default();
            self.print_queue_row_cache[i].clear();
        }
        self.print_queue_count = n;
        self.printer_default_idx = if n > 0 { default_idx.min(n - 1) } else { 0 };
    }

    #[allow(clippy::too_many_arguments)]
    pub fn set_vpn_snapshot(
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
    ) {
        self.vpn_connected = connected;
        self.vpn_kill_switch = kill_switch;
        self.vpn_split_tunnel = split_tunnel;
        self.vpn_profile_idx = profile_idx.min(VPN_PROFILES.len() - 1);
        self.vpn_banner_title.clear();
        self.vpn_banner_title.push_str(banner_title);
        self.vpn_banner_sub.clear();
        self.vpn_banner_sub.push_str(banner_sub);
        self.vpn_action0_badge.clear();
        self.vpn_action0_badge.push_str(action0_badge);
        self.vpn_action1_badge.clear();
        self.vpn_action1_badge.push_str(action1_badge);
        self.vpn_kill_switch_blocked = kill_switch_blocked;
    }

    #[allow(clippy::too_many_arguments)]
    pub fn set_network_interface_snapshot(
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
        bss_items: &[WifiBssSnapshot],
    ) {
        self.net_nic_present = nic_present;
        self.net_link_up = link_up;
        self.wifi_enabled = wifi_enabled;
        self.wifi_auto_join = auto_join;
        self.wifi_80211_present = radio_80211_present;
        self.wifi_is_virtual_80211 = is_virtual_80211;
        self.wifi_banner_title.clear();
        self.wifi_banner_title.push_str(banner_title);
        self.wifi_banner_sub.clear();
        self.wifi_banner_sub.push_str(banner_sub);
        self.wifi_dhcp_badge_cache.clear();
        self.wifi_dhcp_badge_cache.push_str(dhcp_badge);
        self.net_active_dns_badge.clear();
        self.net_active_dns_badge.push_str(active_dns_badge);

        let n = bss_items.len().min(MAX_WIFI_BSS);
        for i in 0..n {
            self.wifi_bss_list[i] = bss_items[i].clone();
            if bss_items[i].connected {
                self.wifi_selected_ssid = i;
            }
            self.wifi_bss_row_cache[i] = format!(
                "{}  [Ch {} · {} dBm · {}]",
                bss_items[i].ssid,
                bss_items[i].channel,
                bss_items[i].rssi_dbm,
                bss_items[i].bssid_str
            );
        }
        for i in n..MAX_WIFI_BSS {
            self.wifi_bss_list[i] = WifiBssSnapshot::default();
            self.wifi_bss_row_cache[i].clear();
        }
        self.wifi_bss_count = n;
    }

    pub fn set_bluetooth_snapshot(
        &mut self,
        adapter_present: bool,
        is_virtual_hci: bool,
        bt_enabled: bool,
        discoverable: bool,
        scanning: bool,
        adapter_title: &str,
        adapter_sub: &str,
        devices: &[BtPeripheralSnapshot],
    ) {
        self.bt_adapter_present = adapter_present;
        self.bt_is_virtual_hci = is_virtual_hci;
        self.bt_enabled = bt_enabled;
        self.bt_discoverable = discoverable;
        self.bt_scanning = scanning;
        self.bt_adapter_title.clear();
        self.bt_adapter_title.push_str(adapter_title);
        self.bt_adapter_sub.clear();
        self.bt_adapter_sub.push_str(adapter_sub);

        let n = devices.len().min(MAX_BT_DEVICES);
        let mut mask = 0u8;
        for i in 0..n {
            self.bt_devices[i] = devices[i].clone();
            self.bt_row_label_cache[i] = if devices[i].bd_addr_str.is_empty() {
                devices[i].name.clone()
            } else {
                format!("{}  [{}]", devices[i].name, devices[i].bd_addr_str)
            };
            if devices[i].connected && i < 8 {
                mask |= 1u8 << i;
            }
        }
        for i in n..MAX_BT_DEVICES {
            self.bt_devices[i] = BtPeripheralSnapshot::default();
            self.bt_row_label_cache[i].clear();
        }
        self.bt_device_count = n;
        self.bt_connected_mask = mask;
    }

    pub fn set_gamepads(&mut self, pads: &[GamepadDeviceSnapshot]) -> bool {
        let n = pads.len().min(MAX_GAMEPAD_DEVICES);
        let mut changed = n != self.gamepad_count;
        for i in 0..n {
            if self.gamepads[i] != pads[i] {
                self.gamepads[i] = pads[i].clone();
                changed = true;
            }
        }
        for i in n..MAX_GAMEPAD_DEVICES {
            if !self.gamepads[i].name.is_empty() {
                self.gamepads[i] = GamepadDeviceSnapshot::default();
                changed = true;
            }
        }
        self.gamepad_count = n;
        if n == 0 {
            self.gamepad_active_idx = 0;
        } else if self.gamepad_active_idx >= n {
            self.gamepad_active_idx = 0;
            changed = true;
        }
        if changed {
            self.refresh_gamepad_telemetry_cache();
        }
        changed
    }

    pub fn set_ppp_telemetry(
        &mut self,
        ready: bool,
        connected: bool,
        line1: String,
        line2: String,
    ) {
        self.ppp_dialup_ready = ready;
        self.ppp_connected = connected;
        self.ppp_status_line1 = line1;
        self.ppp_status_line2 = line2;
    }

    pub fn set_irda_telemetry(
        &mut self,
        enabled: bool,
        peer_found: bool,
        line1: String,
        line2: String,
    ) {
        self.irda_obex_enabled = enabled;
        self.irda_peer_found = peer_found;
        self.irda_status_line1 = line1;
        self.irda_status_line2 = line2;
    }

    #[allow(clippy::too_many_arguments)]
    pub fn set_firewall_snapshot(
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
        self.fw_enabled = enabled;
        self.fw_stealth_mode = stealth_mode;
        self.fw_inbound_policy = inbound_policy.min(2);
        self.fw_port_rule_mask = port_rule_mask & 0x0F;
        self.fw_active_flows = active_flows;
        self.fw_allowed_pkts = allowed_pkts;
        self.fw_blocked_pkts = blocked_pkts;
        self.fw_stealth_drops = stealth_drops;
        self.rebuild_firewall_status_lines();
    }

    pub fn rebuild_firewall_status_lines(&mut self) {
        let pol_str = match self.fw_inbound_policy {
            1 => "嚴格封鎖入站",
            2 => "允許全部入站",
            _ => "僅允許已建立連線",
        };
        if self.fw_enabled {
            self.fw_status_line1 = alloc::format!(
                "狀態防火牆運作中 · 策略：{} · Stealth {}",
                pol_str,
                if self.fw_stealth_mode { "開啟" } else { "關閉" }
            );
        } else {
            self.fw_status_line1 = String::from("警告：L3/L4 狀態防火牆已停用（所有入站訊框直接放行）");
        }
        self.fw_status_line2 = alloc::format!(
            "ConnTrack: {}  |  放行: {}  |  攔截: {}  |  Stealth 丟棄: {}",
            self.fw_active_flows,
            self.fw_allowed_pkts,
            self.fw_blocked_pkts,
            self.fw_stealth_drops
        );
    }

    pub fn widgets_rescan_btn_rect(cx: u32, cw: u32, win_y: u32) -> Rect {
        let y0 = win_y + 84;
        Rect::new(cx + cw.saturating_sub(92), y0 + 127, 92, 34)
    }

    pub fn widget_hub_action_btn_rect(
        cx: u32,
        cw: u32,
        win_y: u32,
        row: usize,
        btn_idx: usize,
    ) -> Rect {
        let y0 = win_y + 84;
        let rr = Self::list_row_rect(cx, cw, y0 + 178, row, 32, 6);
        match btn_idx {
            0 => Rect::new(rr.right().saturating_sub(204), rr.y + 4, 50, 24),
            1 => Rect::new(rr.right().saturating_sub(149), rr.y + 4, 50, 24),
            2 => Rect::new(rr.right().saturating_sub(94), rr.y + 4, 50, 24),
            _ => Rect::new(rr.right().saturating_sub(38), rr.y + 4, 32, 24),
        }
    }

    pub fn lock_widget_slot_btn_rect(
        cx: u32,
        cw: u32,
        win_y: u32,
        slot_row: usize,
        is_remove: bool,
    ) -> Rect {
        let y0 = win_y + 84;
        let rr = Self::list_row_rect(cx, cw, y0 + 216, slot_row, 30, 5);
        if is_remove {
            Rect::new(rr.right().saturating_sub(58), rr.y + 3, 52, 24)
        } else {
            Rect::new(rr.right().saturating_sub(98), rr.y + 3, 34, 24)
        }
    }

    pub fn wallpaper_rescan_btn_rect(cx: u32, cw: u32, win_y: u32) -> Rect {
        let y0 = win_y + 84;
        Rect::new(cx + cw.saturating_sub(92), y0 + 271, 92, 34)
    }

    pub fn wallpaper_media_desktop_btn_rect(cx: u32, cw: u32, win_y: u32, row: usize) -> Rect {
        let y0 = win_y + 84;
        let rr = Self::list_row_rect(cx, cw, y0 + 320, row, 32, 6);
        Rect::new(rr.right().saturating_sub(148), rr.y + 4, 68, 24)
    }

    pub fn wallpaper_media_lock_btn_rect(cx: u32, cw: u32, win_y: u32, row: usize) -> Rect {
        let y0 = win_y + 84;
        let rr = Self::list_row_rect(cx, cw, y0 + 320, row, 32, 6);
        Rect::new(rr.right().saturating_sub(74), rr.y + 4, 68, 24)
    }

    pub fn mouse_rescan_cursors_btn_rect(cx: u32, cw: u32, win_y: u32) -> Rect {
        let y0 = win_y + 84;
        Rect::new(cx + cw.saturating_sub(92), y0 + 250, 92, 34)
    }

    pub fn adv_net_fw_reset_btn_rect(cx: u32, cw: u32, win_y: u32) -> Rect {
        let y0 = win_y + 84;
        Rect::new(cx + cw.saturating_sub(88), y0 + 197, 88, 34)
    }

    pub fn adv_net_ppp_btn_rect(cx: u32, cw: u32, win_y: u32) -> Rect {
        let y0 = win_y + 84;
        Rect::new(cx + cw.saturating_sub(88), y0 + 503, 88, 34)
    }

    pub fn adv_net_irda_btn_rect(cx: u32, cw: u32, win_y: u32) -> Rect {
        let y0 = win_y + 84;
        Rect::new(cx + cw.saturating_sub(88), y0 + 555, 88, 34)
    }

    pub fn record_screen_time_ms(&mut self, app: SystemAppId, dt_ms: u32) {
        if !self.screen_time_enabled || dt_ms == 0 {
            return;
        }
        let idx = (app as usize).min(5);
        let prev_sec = self.screen_time_app_ms[idx] / 1000;
        self.screen_time_app_ms[idx] = self.screen_time_app_ms[idx].saturating_add(dt_ms as u64);
        let next_sec = self.screen_time_app_ms[idx] / 1000;
        if next_sec != prev_sec || self.screen_time_summary_cache.is_empty() {
            self.refresh_screen_time_cache();
        }
    }

    pub fn reset_screen_time(&mut self) {
        self.screen_time_app_ms = [0; 6];
        self.refresh_screen_time_cache();
    }

    pub fn total_screen_time_ms(&self) -> u64 {
        let mut sum = 0u64;
        for &v in &self.screen_time_app_ms {
            sum = sum.saturating_add(v);
        }
        sum
    }

    fn refresh_screen_time_cache(&mut self) {
        let total_secs = self.total_screen_time_ms() / 1000;
        let mins = total_secs / 60;
        let secs = total_secs % 60;
        let lim_str = match self.screen_time_limit_idx {
            1 => "Limit 2h",
            2 => "Limit 4h",
            3 => "Limit 8h",
            _ => "No Limit",
        };
        self.screen_time_summary_cache = format!("Active Today: {}m {:02}s  |  {}", mins, secs, lim_str);

        const APP_NAMES: [&str; 6] = ["Files", "Terminal", "Settings", "Security", "TextViewer", "Sandbox"];
        for i in 0..6 {
            let s = self.screen_time_app_ms[i] / 1000;
            self.screen_time_row_cache[i] = format!("{} - {}m {:02}s", APP_NAMES[i], s / 60, s % 60);
        }
    }

    pub fn matching_tabs(&self, loc: LocaleId, dev_mode: bool) -> Vec<SettingsTab> {
        let q = self.search_query.trim();
        let mut out = Vec::with_capacity(SettingsTab::ALL.len());
        for &tab in &SettingsTab::ALL {
            if !tab.is_visible(dev_mode) {
                continue;
            }
            if q.is_empty()
                || str_contains_ci(tab.label(loc), q)
                || str_contains_ci(tab.group().label(loc), q)
                || str_contains_ci(tab.search_aliases(), q)
            {
                out.push(tab);
            }
        }
        out
    }

    /// 側欄列：未搜尋時頂部對齊原有核心列（相容 `settings_nav_item_rect` 0..7），緊接下方展開 5 大分組與全部 26 個分頁
    pub fn sidebar_rows(&self, loc: LocaleId, dev_mode: bool) -> Vec<SidebarRow> {
        let q = self.search_query.trim();
        let mut rows = Vec::with_capacity(44);
        if !q.is_empty() {
            for tab in self.matching_tabs(loc, dev_mode) {
                rows.push(SidebarRow::TabItem(tab));
            }
            return rows;
        }
        for &core_tab in &SettingsTab::PINNED_CORE {
            if core_tab.is_visible(dev_mode) {
                rows.push(SidebarRow::PinnedItem(core_tab));
            }
        }
        for &grp in &SettingsGroup::ALL {
            rows.push(SidebarRow::GroupHeader(grp));
            for &tab in &SettingsTab::REQUESTED_26 {
                if tab.group() == grp && tab.is_visible(dev_mode) {
                    rows.push(SidebarRow::TabItem(tab));
                }
            }
        }
        rows
    }

    /// 右上角固定設定搜尋框（不佔用左側欄頂部座標，任何捲動位置隨時可點擊搜尋）
    pub fn header_search_rect(cx: u32, cw: u32, win_y: u32) -> Rect {
        let sw = (cw / 2).clamp(112, 184);
        if cw < 130 {
            return Rect::EMPTY;
        }
        Rect::new(cx + cw.saturating_sub(sw), win_y + 44, sw, 24)
    }

    pub fn header_search_clear_rect(cx: u32, cw: u32, win_y: u32) -> Rect {
        let sr = Self::header_search_rect(cx, cw, win_y);
        if sr.is_empty() {
            Rect::EMPTY
        } else {
            Rect::new(sr.right().saturating_sub(18), sr.y + 3, 15, 18)
        }
    }

    pub fn sidebar_list_clip_rect(win_r: Rect, side_w: u32) -> Rect {
        let top = win_r.y.saturating_add(52);
        let bot = win_r.bottom().saturating_sub(6);
        if bot <= top || side_w < 24 {
            Rect::EMPTY
        } else {
            Rect::new(win_r.x + 6, top, side_w.saturating_sub(12), bot - top)
        }
    }

    pub fn tab_sidebar_y_offset(&self, target: SettingsTab, loc: LocaleId, dev_mode: bool) -> Option<u32> {
        let mut y = 0u32;
        for row in self.sidebar_rows(loc, dev_mode) {
            if row == SidebarRow::TabItem(target) {
                return Some(y);
            }
            y += row.height_with_gap();
        }
        None
    }

    pub fn sidebar_total_height(&self, loc: LocaleId, dev_mode: bool) -> u32 {
        let mut h = 0u32;
        for row in self.sidebar_rows(loc, dev_mode) {
            h += row.height_with_gap();
        }
        h
    }

    pub fn sidebar_max_scroll(&self, win_r: Rect, side_w: u32, loc: LocaleId, dev_mode: bool) -> u32 {
        let clip = Self::sidebar_list_clip_rect(win_r, side_w);
        if clip.h == 0 {
            return 0;
        }
        self.sidebar_total_height(loc, dev_mode).saturating_sub(clip.h)
    }

    pub fn scroll_sidebar(&mut self, delta_y: i16, win_r: Rect, side_w: u32, loc: LocaleId, dev_mode: bool) -> bool {
        let max_s = self.sidebar_max_scroll(win_r, side_w, loc, dev_mode);
        let step = ((delta_y.unsigned_abs() as u32).max(1)) * 28;
        let next = if delta_y < 0 {
            self.sidebar_scroll_y.saturating_add(step).min(max_s)
        } else {
            self.sidebar_scroll_y.saturating_sub(step).min(max_s)
        };
        if next != self.sidebar_scroll_y {
            self.sidebar_scroll_y = next;
            true
        } else {
            false
        }
    }

    pub fn content_height_for(tab: SettingsTab) -> u32 {
        match tab {
            SettingsTab::Displays => 565,
            SettingsTab::Accessibility => 1015,
            SettingsTab::AdvancedNetwork => 615,
            SettingsTab::Wallpaper => 615,
            SettingsTab::ScreenTime | SettingsTab::GameControllers | SettingsTab::Bluetooth | SettingsTab::PrintersScanners | SettingsTab::InternetAccounts => 430,
            SettingsTab::LockScreen => 465,
            SettingsTab::DesktopTaskbar => 710,
            SettingsTab::UiAppearance | SettingsTab::Sound | SettingsTab::Wifi | SettingsTab::Vpn => 410,
            SettingsTab::AccountsIdentity => 400,
            SettingsTab::DateTime => 390,
            SettingsTab::Cellular
            | SettingsTab::Notifications
            | SettingsTab::LiberatePay
            | SettingsTab::LiberateCloud
            | SettingsTab::Keyboard => 380,
            SettingsTab::MouseTrackpad => 535,
            SettingsTab::PrivacyPermissions => 550,
            SettingsTab::DeveloperMode => 460,
            SettingsTab::LanguageRegion => 320,
            SettingsTab::SystemStorage => 490,
            _ => 360,
        }
    }

    pub fn handle_header_or_sidebar_click(
        &mut self,
        win_r: Rect,
        side_w: u32,
        cx: u32,
        cw: u32,
        x: i32,
        y: i32,
        loc: LocaleId,
        dev_mode: bool,
    ) -> Option<SettingsMutation> {
        let sr = Self::header_search_rect(cx, cw, win_r.y);
        if !sr.is_empty() && sr.contains_point(x, y) {
            if !self.search_query.is_empty()
                && Self::header_search_clear_rect(cx, cw, win_r.y).contains_point(x, y)
            {
                self.search_query.clear();
                self.sidebar_scroll_y = 0;
            }
            self.search_focused = true;
            return Some(SettingsMutation::None);
        }

        let clip = Self::sidebar_list_clip_rect(win_r, side_w);
        if !clip.contains_point(x, y) {
            return None;
        }
        self.search_focused = false;
        let max_s = self.sidebar_max_scroll(win_r, side_w, loc, dev_mode);
        let eff_s = self.sidebar_scroll_y.min(max_s);
        let rel_y = (y - clip.y as i32) as u32 + eff_s;

        let mut cur_y = 0u32;
        for row in self.sidebar_rows(loc, dev_mode) {
            let rh = row.height_with_gap();
            if rel_y >= cur_y && rel_y < cur_y + rh {
                match row {
                    SidebarRow::PinnedItem(tab) => {
                        if rel_y < cur_y + 32 {
                            self.active_tab = tab;
                            return Some(SettingsMutation::SelectTab(tab));
                        }
                        return Some(SettingsMutation::None);
                    }
                    SidebarRow::TabItem(tab) => {
                        self.active_tab = tab;
                        return Some(SettingsMutation::SelectTab(tab));
                    }
                    SidebarRow::GroupHeader(_) => return Some(SettingsMutation::None),
                }
            }
            cur_y += rh;
        }
        Some(SettingsMutation::None)
    }

    pub fn push_search_str(&mut self, text: &str) {
        for ch in text.chars() {
            if !ch.is_control() && self.search_query.len() + ch.len_utf8() <= 48 {
                self.search_query.push(ch);
            }
        }
        self.sidebar_scroll_y = 0;
    }

    pub fn backspace_search(&mut self) {
        self.search_query.pop();
        self.sidebar_scroll_y = 0;
    }

    pub(crate) fn grid_cell_rect(cx: u32, cw: u32, base_y: u32, cols: u32, idx: usize, row_h: u32, gap_y: u32) -> Rect {
        let gap_x = 12u32;
        let cols = cols.max(1);
        let cell_w = cw.saturating_sub(gap_x * (cols - 1)) / cols;
        let col = (idx as u32) % cols;
        let row = (idx as u32) / cols;
        Rect::new(
            cx + col * (cell_w + gap_x),
            base_y + row * (row_h + gap_y),
            cell_w,
            row_h,
        )
    }

    pub(crate) fn list_row_rect(cx: u32, cw: u32, base_y: u32, idx: usize, row_h: u32, gap_y: u32) -> Rect {
        Rect::new(cx, base_y + (idx as u32) * (row_h + gap_y), cw, row_h)
    }

    /// 處理全部 26 個新設定分頁點擊；若屬既有獨立處理分頁（LanguageRegion/DateTime/Accounts/Privacy/System/Dev）則回傳 `None`
    pub fn handle_pane_click(
        &mut self,
        win_r: Rect,
        cx: u32,
        cw: u32,
        x: i32,
        y_unscrolled: i32,
        taskbar_search_visible: bool,
        dnd_enabled: bool,
        slide_curtain_enabled: bool,
    ) -> Option<SettingsMutation> {
        self.search_focused = false;
        let y0 = win_r.y + 84;
        if self.active_tab.is_unavailable() {
            return Some(SettingsMutation::None);
        }
        match self.active_tab {
            SettingsTab::Wifi => {
                let has_hw = self.net_nic_present || self.wifi_80211_present;
                if Self::grid_cell_rect(cx, cw, y0, 2, 0, 34, 8).contains_point(x, y_unscrolled) {
                    if !has_hw && self.wifi_enabled {
                        return Some(SettingsMutation::None);
                    }
                    self.wifi_enabled = !self.wifi_enabled;
                    return Some(SettingsMutation::NetworkSetEnabled(self.wifi_enabled));
                }
                if Self::grid_cell_rect(cx, cw, y0, 2, 1, 34, 8).contains_point(x, y_unscrolled) {
                    if !self.wifi_80211_present {
                        return Some(SettingsMutation::None);
                    }
                    self.wifi_auto_join = !self.wifi_auto_join;
                    return Some(SettingsMutation::NetworkSetAutoJoin(self.wifi_auto_join));
                }
                if self.wifi_80211_present {
                    if Self::grid_cell_rect(cx, cw, y0 + 104, 2, 0, 30, 8).contains_point(x, y_unscrolled) {
                        if self.wifi_enabled && has_hw {
                            return Some(SettingsMutation::NetworkDhcpRenew);
                        }
                        return Some(SettingsMutation::None);
                    }
                    if Self::grid_cell_rect(cx, cw, y0 + 104, 2, 1, 30, 8).contains_point(x, y_unscrolled) {
                        if self.wifi_enabled {
                            return Some(SettingsMutation::WifiScan80211);
                        }
                        return Some(SettingsMutation::None);
                    }
                } else if Rect::new(cx, y0 + 104, cw, 30).contains_point(x, y_unscrolled) {
                    if self.wifi_enabled && self.net_nic_present {
                        return Some(SettingsMutation::NetworkDhcpRenew);
                    }
                    return Some(SettingsMutation::None);
                }
                if self.wifi_enabled && self.wifi_80211_present {
                    for i in 0..self.wifi_bss_count {
                        if Self::list_row_rect(cx, cw, y0 + 142, i, 32, 6).contains_point(x, y_unscrolled) {
                            self.wifi_selected_ssid = i;
                            return Some(SettingsMutation::WifiSelectBss(i as u8));
                        }
                    }
                }
                Some(SettingsMutation::None)
            }
            SettingsTab::Bluetooth => {
                if !self.bt_adapter_present {
                    return Some(SettingsMutation::None);
                }
                if Self::grid_cell_rect(cx, cw, y0, 2, 0, 34, 8).contains_point(x, y_unscrolled) {
                    self.bt_enabled = !self.bt_enabled;
                    if !self.bt_enabled {
                        self.bt_discoverable = false;
                    }
                    return Some(SettingsMutation::BluetoothSetPower(self.bt_enabled));
                }
                if Self::grid_cell_rect(cx, cw, y0, 2, 1, 34, 8).contains_point(x, y_unscrolled) {
                    if self.bt_enabled {
                        self.bt_discoverable = !self.bt_discoverable;
                        return Some(SettingsMutation::BluetoothSetDiscoverable(self.bt_discoverable));
                    }
                    return Some(SettingsMutation::None);
                }
                if Rect::new(cx, y0 + 96, cw, 30).contains_point(x, y_unscrolled) {
                    if self.bt_enabled {
                        return Some(SettingsMutation::BluetoothStartInquiry);
                    }
                    return Some(SettingsMutation::None);
                }
                if self.bt_enabled {
                    for i in 0..self.bt_device_count {
                        if Self::list_row_rect(cx, cw, y0 + 134, i, 32, 6).contains_point(x, y_unscrolled) {
                            return Some(SettingsMutation::BluetoothToggleDevice(i as u8));
                        }
                    }
                }
                Some(SettingsMutation::None)
            }
            SettingsTab::AdvancedNetwork => {
                if Self::grid_cell_rect(cx, cw, y0 + 22, 2, 0, 34, 8).contains_point(x, y_unscrolled) {
                    self.fw_enabled = !self.fw_enabled;
                    self.rebuild_firewall_status_lines();
                    return Some(SettingsMutation::FirewallSetEnabled(self.fw_enabled));
                }
                if Self::grid_cell_rect(cx, cw, y0 + 22, 2, 1, 34, 8).contains_point(x, y_unscrolled) {
                    if self.fw_enabled {
                        self.fw_stealth_mode = !self.fw_stealth_mode;
                        self.rebuild_firewall_status_lines();
                        return Some(SettingsMutation::FirewallSetStealth(self.fw_stealth_mode));
                    }
                    return Some(SettingsMutation::None);
                }
                for pi in 0..3usize {
                    if Self::grid_cell_rect(cx, cw, y0 + 62, 3, pi, 30, 6).contains_point(x, y_unscrolled) {
                        if self.fw_enabled {
                            self.fw_inbound_policy = pi as u8;
                            self.rebuild_firewall_status_lines();
                            return Some(SettingsMutation::FirewallSetInboundPolicy(pi as u8));
                        }
                        return Some(SettingsMutation::None);
                    }
                }
                for ri in 0..4usize {
                    if Self::grid_cell_rect(cx, cw, y0 + 118, 2, ri, 30, 6).contains_point(x, y_unscrolled) {
                        if self.fw_enabled && self.fw_inbound_policy != 1 {
                            self.fw_port_rule_mask ^= 1u8 << ri;
                            return Some(SettingsMutation::FirewallTogglePortRule(ri as u8));
                        }
                        return Some(SettingsMutation::None);
                    }
                }
                if Self::adv_net_fw_reset_btn_rect(cx, cw, win_r.y).contains_point(x, y_unscrolled) {
                    self.fw_allowed_pkts = 0;
                    self.fw_blocked_pkts = 0;
                    self.fw_stealth_drops = 0;
                    self.rebuild_firewall_status_lines();
                    return Some(SettingsMutation::FirewallResetStats);
                }
                for i in 0..4usize {
                    if Self::grid_cell_rect(cx, cw, y0 + 268, 2, i, 34, 8).contains_point(x, y_unscrolled) {
                        match i {
                            0 => {
                                self.net_ipv6_enabled = !self.net_ipv6_enabled;
                                return Some(SettingsMutation::NetworkSetIpv6(self.net_ipv6_enabled));
                            }
                            1 => {
                                self.net_http_proxy = !self.net_http_proxy;
                                return Some(SettingsMutation::NetworkSetHttpProxy(self.net_http_proxy));
                            }
                            2 => {
                                self.ppp_dialup_ready = !self.ppp_dialup_ready;
                                return Some(SettingsMutation::TogglePppModemReady);
                            }
                            _ => {
                                self.irda_obex_enabled = !self.irda_obex_enabled;
                                return Some(SettingsMutation::None);
                            }
                        }
                    }
                }
                for i in 0..DNS_PROFILES.len() {
                    if Self::list_row_rect(cx, cw, y0 + 360, i, 28, 5).contains_point(x, y_unscrolled) {
                        self.net_dns_idx = i;
                        return Some(SettingsMutation::NetworkSetDnsProfile(i as u8));
                    }
                }
                if Self::adv_net_ppp_btn_rect(cx, cw, win_r.y).contains_point(x, y_unscrolled) {
                    return Some(SettingsMutation::TriggerPppDialOrHangup);
                }
                if Self::adv_net_irda_btn_rect(cx, cw, win_r.y).contains_point(x, y_unscrolled) {
                    return Some(SettingsMutation::TriggerIrdaScan);
                }
                Some(SettingsMutation::None)
            }
            SettingsTab::Vpn => {
                for i in 0..3usize {
                    if Self::grid_cell_rect(cx, cw, y0, 3, i, 34, 8).contains_point(x, y_unscrolled) {
                        return match i {
                            0 => {
                                self.vpn_connected = !self.vpn_connected;
                                Some(SettingsMutation::VpnSetConnected(self.vpn_connected))
                            }
                            1 => {
                                self.vpn_kill_switch = !self.vpn_kill_switch;
                                Some(SettingsMutation::VpnSetKillSwitch(self.vpn_kill_switch))
                            }
                            _ => {
                                self.vpn_split_tunnel = !self.vpn_split_tunnel;
                                Some(SettingsMutation::VpnSetSplitTunnel(self.vpn_split_tunnel))
                            }
                        };
                    }
                }
                if Self::grid_cell_rect(cx, cw, y0 + 104, 2, 0, 30, 8).contains_point(x, y_unscrolled) {
                    return Some(SettingsMutation::VpnRekeyOrProbe);
                }
                if Self::grid_cell_rect(cx, cw, y0 + 104, 2, 1, 30, 8).contains_point(x, y_unscrolled) {
                    return Some(SettingsMutation::VpnResetCounters);
                }
                for i in 0..VPN_PROFILES.len() {
                    if Self::list_row_rect(cx, cw, y0 + 142, i, 32, 6).contains_point(x, y_unscrolled) {
                        self.vpn_profile_idx = i;
                        return Some(SettingsMutation::VpnSelectProfile(i as u8));
                    }
                }
                Some(SettingsMutation::None)
            }
            SettingsTab::UiAppearance => {
                for vi in 0..4usize {
                    if Self::grid_cell_rect(cx, cw, win_r.y + 114, 2, vi, 34, 10).contains_point(x, y_unscrolled) {
                        return Some(SettingsMutation::ToggleVfx(vi));
                    }
                }
                if Self::grid_cell_rect(cx, cw, win_r.y + 210, 2, 0, 34, 8).contains_point(x, y_unscrolled) {
                    return Some(SettingsMutation::SetThemeMode(ThemeMode::Dark));
                }
                if Self::grid_cell_rect(cx, cw, win_r.y + 210, 2, 1, 34, 8).contains_point(x, y_unscrolled) {
                    return Some(SettingsMutation::SetThemeMode(ThemeMode::Light));
                }
                for (i, &preset) in AccentPreset::ALL.iter().enumerate() {
                    if Self::grid_cell_rect(cx, cw, win_r.y + 256, 6, i, 32, 6).contains_point(x, y_unscrolled) {
                        return Some(SettingsMutation::SetAccent(preset));
                    }
                }
                Some(SettingsMutation::None)
            }
            SettingsTab::Wallpaper => {
                for (i, &wp) in DESKTOP_WALLPAPERS.iter().enumerate() {
                    if Self::grid_cell_rect(cx, cw, y0 + 26, 2, i, 30, 6).contains_point(x, y_unscrolled) {
                        return Some(SettingsMutation::SetDesktopWallpaper(wp));
                    }
                }
                for (i, &lwp) in LOCK_WALLPAPERS.iter().enumerate() {
                    if Self::grid_cell_rect(cx, cw, y0 + 132, 3, i, 30, 6).contains_point(x, y_unscrolled) {
                        return Some(SettingsMutation::SetLockWallpaper(lwp));
                    }
                }
                let fits = [
                    WallpaperFit::Fill,
                    WallpaperFit::Fit,
                    WallpaperFit::Stretch,
                    WallpaperFit::Center,
                ];
                for (i, &fit) in fits.iter().enumerate() {
                    if Self::grid_cell_rect(cx, cw, y0 + 202, 4, i, 30, 6).contains_point(x, y_unscrolled) {
                        return Some(SettingsMutation::SetWallpaperFit(fit));
                    }
                }
                if Self::wallpaper_rescan_btn_rect(cx, cw, win_r.y)
                    .contains_point(x, y_unscrolled)
                {
                    return Some(SettingsMutation::RescanVfsWallpapers);
                }
                for row in 0..MAX_VFS_MEDIA_CATALOG {
                    if Self::wallpaper_media_desktop_btn_rect(cx, cw, win_r.y, row)
                        .contains_point(x, y_unscrolled)
                    {
                        return Some(SettingsMutation::ApplyVfsMediaToDesktop(row as u8));
                    }
                    if Self::wallpaper_media_lock_btn_rect(cx, cw, win_r.y, row)
                        .contains_point(x, y_unscrolled)
                    {
                        return Some(SettingsMutation::ApplyVfsMediaToLock(row as u8));
                    }
                }
                Some(SettingsMutation::None)
            }
            SettingsTab::DesktopTaskbar => {
                for i in 0..4usize {
                    if Self::grid_cell_rect(cx, cw, y0, 2, i, 36, 10).contains_point(x, y_unscrolled) {
                        match i {
                            0 => return Some(SettingsMutation::SetTaskbarSearchVisible(!taskbar_search_visible)),
                            1 => self.desktop_show_system_icons = !self.desktop_show_system_icons,
                            2 => self.desktop_show_widgets = !self.desktop_show_widgets,
                            _ => self.taskbar_show_recents = !self.taskbar_show_recents,
                        }
                        return Some(SettingsMutation::None);
                    }
                }
                if Self::widgets_rescan_btn_rect(cx, cw, win_r.y).contains_point(x, y_unscrolled) {
                    return Some(SettingsMutation::RescanVfsWidgets);
                }
                for row in 0..MAX_WIDGET_SETTINGS_ROWS {
                    if Self::widget_hub_action_btn_rect(cx, cw, win_r.y, row, 0)
                        .contains_point(x, y_unscrolled)
                    {
                        return Some(SettingsMutation::WidgetToggleDesktop(row as u8));
                    }
                    if Self::widget_hub_action_btn_rect(cx, cw, win_r.y, row, 1)
                        .contains_point(x, y_unscrolled)
                    {
                        return Some(SettingsMutation::WidgetToggleStartMenu(row as u8));
                    }
                    if Self::widget_hub_action_btn_rect(cx, cw, win_r.y, row, 2)
                        .contains_point(x, y_unscrolled)
                    {
                        return Some(SettingsMutation::WidgetToggleLockScreen(row as u8));
                    }
                    if Self::widget_hub_action_btn_rect(cx, cw, win_r.y, row, 3)
                        .contains_point(x, y_unscrolled)
                    {
                        return Some(SettingsMutation::WidgetMoveUp(row as u8));
                    }
                }
                Some(SettingsMutation::None)
            }
            SettingsTab::MenuBar => {
                for i in 0..5usize {
                    if Self::grid_cell_rect(cx, cw, y0, 2, i, 36, 10).contains_point(x, y_unscrolled) {
                        match i {
                            0 => return Some(SettingsMutation::ToggleClock24h),
                            1 => return Some(SettingsMutation::ToggleClockSeconds),
                            2 => self.menubar_show_ime = !self.menubar_show_ime,
                            3 => self.menubar_show_control_center = !self.menubar_show_control_center,
                            _ => self.menubar_autohide_fullscreen = !self.menubar_autohide_fullscreen,
                        }
                        return Some(SettingsMutation::None);
                    }
                }
                Some(SettingsMutation::None)
            }
            SettingsTab::Displays => {
                for i in 0..self.display_output_count.min(4) {
                    if Self::display_arrangement_tile_rect(
                        cx,
                        cw,
                        y0,
                        self.display_output_count,
                        i,
                        self.display_multi_mode,
                    )
                    .contains_point(x, y_unscrolled)
                    {
                        self.display_selected_idx = i;
                        self.rebuild_display_spec_caches();
                        return Some(SettingsMutation::None);
                    }
                }
                if self.display_output_count >= 2 {
                    for i in 0..3usize {
                        if Self::grid_cell_rect(cx, cw, y0 + 88, 3, i, 30, 6).contains_point(x, y_unscrolled) {
                            self.display_multi_mode = i as u8;
                            return Some(SettingsMutation::None);
                        }
                    }
                }
                let scales = [1000u16, 1250, 1500, 1750, 2000];
                for (i, &sp) in scales.iter().enumerate() {
                    if Self::grid_cell_rect(cx, cw, y0 + 146, 5, i, 32, 6).contains_point(x, y_unscrolled) {
                        self.set_display_ui_scale_permille(sp);
                        return Some(SettingsMutation::SetUiScalePermille(sp));
                    }
                }
                let br_rect = Self::display_brightness_slider_rect(cx, cw, win_r.y);
                if br_rect.contains_point(x, y_unscrolled) {
                    let pct = Self::brightness_pct_from_slider_x(br_rect, x);
                    self.set_display_brightness_pct(pct);
                    return Some(SettingsMutation::SetDisplayBrightnessPercent(pct));
                }
                for i in 0..3usize {
                    if Self::grid_cell_rect(cx, cw, y0 + 290, 3, i, 30, 6).contains_point(x, y_unscrolled) {
                        self.display_color_profile_idx = i;
                        return Some(SettingsMutation::SetDisplayColorProfile(i as u8));
                    }
                }
                if Self::grid_cell_rect(cx, cw, y0 + 328, 2, 0, 34, 8).contains_point(x, y_unscrolled) {
                    self.display_night_shift = !self.display_night_shift;
                    return Some(SettingsMutation::None);
                }
                if Self::grid_cell_rect(cx, cw, y0 + 328, 2, 1, 34, 8).contains_point(x, y_unscrolled) {
                    self.display_vsync = !self.display_vsync;
                    return Some(SettingsMutation::None);
                }
                for i in 0..3usize {
                    if Self::grid_cell_rect(cx, cw, y0 + 370, 3, i, 28, 6).contains_point(x, y_unscrolled) {
                        self.display_warmth_idx = i;
                        return Some(SettingsMutation::None);
                    }
                }
                let sel_idx = self.display_selected_idx.min(self.display_output_count.saturating_sub(1));
                let cap_auto = self.display_outputs[sel_idx].supports_auto_brightness;
                let cap_vrr = self.display_outputs[sel_idx].supports_vrr;
                let cap_hdr = self.display_outputs[sel_idx].supports_10bit_hdr;
                let cap_120 = self.display_outputs[sel_idx].supports_120hz;
                if cap_auto && Self::grid_cell_rect(cx, cw, y0 + 424, 2, 0, 32, 8).contains_point(x, y_unscrolled) {
                    self.display_auto_brightness = !self.display_auto_brightness;
                } else if cap_vrr && Self::grid_cell_rect(cx, cw, y0 + 424, 2, 1, 32, 8).contains_point(x, y_unscrolled) {
                    self.display_vrr_enabled = !self.display_vrr_enabled;
                } else if cap_hdr && Self::grid_cell_rect(cx, cw, y0 + 424, 2, 2, 32, 8).contains_point(x, y_unscrolled) {
                    self.display_hdr10_enabled = !self.display_hdr10_enabled;
                } else if cap_120 && Self::grid_cell_rect(cx, cw, y0 + 424, 2, 3, 32, 8).contains_point(x, y_unscrolled) {
                    self.display_120hz_enabled = !self.display_120hz_enabled;
                }
                Some(SettingsMutation::None)
            }
            SettingsTab::Accessibility => {
                // 1. 視覺輔助 (Vision)
                if Self::a11y_toggle_card_rect(cx, cw, y0, Self::A11Y_Y_VISION_VOICEOVER)
                    .contains_point(x, y_unscrolled)
                {
                    return Some(SettingsMutation::PatchA11y(A11yPatch::ToggleVoiceOver));
                }
                let zoom_opts = [1000u16, 1500, 2000, 3000];
                for (i, &zp) in zoom_opts.iter().enumerate() {
                    if Self::a11y_segment_option_rect(cx, cw, y0 + Self::A11Y_Y_VISION_ZOOM, 42, 4, i)
                        .contains_point(x, y_unscrolled)
                    {
                        return Some(SettingsMutation::PatchA11y(A11yPatch::SetZoomPermille(zp)));
                    }
                }
                let text_scales = [1000u16, 1150, 1300, 1500];
                for (i, &tp) in text_scales.iter().enumerate() {
                    if Self::a11y_segment_option_rect(cx, cw, y0 + Self::A11Y_Y_VISION_TEXT_SCALE, 42, 4, i)
                        .contains_point(x, y_unscrolled)
                    {
                        return Some(SettingsMutation::PatchA11y(A11yPatch::SetTextScalePermille(tp)));
                    }
                }
                for (i, &cf) in ColorFilterMode::ALL.iter().enumerate() {
                    if Self::a11y_segment_option_rect(cx, cw, y0 + Self::A11Y_Y_VISION_COLOR_FILTER, 42, 5, i)
                        .contains_point(x, y_unscrolled)
                    {
                        return Some(SettingsMutation::PatchA11y(A11yPatch::SetColorFilter(cf)));
                    }
                }
                let vision_toggles = [
                    (Self::A11Y_Y_VISION_HIGH_CONTRAST, A11yPatch::ToggleHighContrast),
                    (Self::A11Y_Y_VISION_INVERT, A11yPatch::ToggleInvertColors),
                    (Self::A11Y_Y_VISION_REDUCE_MOTION, A11yPatch::ToggleReduceMotion),
                    (Self::A11Y_Y_VISION_REDUCE_TRANSP, A11yPatch::ToggleReduceTransparency),
                ];
                for &(ry, patch) in &vision_toggles {
                    if Self::a11y_toggle_card_rect(cx, cw, y0, ry).contains_point(x, y_unscrolled) {
                        return Some(SettingsMutation::PatchA11y(patch));
                    }
                }

                // 2. 聽覺輔助 (Hearing)
                if Self::a11y_toggle_card_rect(cx, cw, y0, Self::A11Y_Y_HEARING_FLASH)
                    .contains_point(x, y_unscrolled)
                {
                    return Some(SettingsMutation::PatchA11y(A11yPatch::ToggleScreenFlash));
                }
                if Self::a11y_toggle_card_rect(cx, cw, y0, Self::A11Y_Y_HEARING_MONO)
                    .contains_point(x, y_unscrolled)
                {
                    self.sound_mono_audio = !self.sound_mono_audio;
                    return Some(SettingsMutation::None);
                }

                // 3. 動作與互動 (Motor & Interaction)
                let cursor_scales = [1000u16, 1500, 2000, 2500];
                for (i, &cp) in cursor_scales.iter().enumerate() {
                    if Self::a11y_segment_option_rect(cx, cw, y0 + Self::A11Y_Y_MOTOR_CURSOR, 42, 4, i)
                        .contains_point(x, y_unscrolled)
                    {
                        return Some(SettingsMutation::PatchA11y(A11yPatch::SetCursorScalePermille(cp)));
                    }
                }
                if Self::a11y_toggle_card_rect(cx, cw, y0, Self::A11Y_Y_MOTOR_ASSISTIVE)
                    .contains_point(x, y_unscrolled)
                {
                    return Some(SettingsMutation::PatchA11y(A11yPatch::ToggleAssistiveTouch));
                }
                if Self::a11y_toggle_card_rect(cx, cw, y0, Self::A11Y_Y_MOTOR_STICKY)
                    .contains_point(x, y_unscrolled)
                {
                    return Some(SettingsMutation::PatchA11y(A11yPatch::ToggleStickyKeys));
                }
                let slow_delays = [150u32, 300, 500, 800];
                for (i, &ms) in slow_delays.iter().enumerate() {
                    if Self::a11y_segment_option_rect(cx, cw, y0 + Self::A11Y_Y_MOTOR_SLOW_KEYS, 46, 4, i)
                        .contains_point(x, y_unscrolled)
                    {
                        return Some(SettingsMutation::PatchA11y(A11yPatch::SetSlowKeysDelayMs(ms)));
                    }
                }
                if Rect::new(cx, y0 + Self::A11Y_Y_MOTOR_SLOW_KEYS, cw, 42)
                    .contains_point(x, y_unscrolled)
                {
                    return Some(SettingsMutation::PatchA11y(A11yPatch::ToggleSlowKeys));
                }
                if Self::a11y_toggle_card_rect(cx, cw, y0, Self::A11Y_Y_MOTOR_MOUSE_KEYS)
                    .contains_point(x, y_unscrolled)
                {
                    return Some(SettingsMutation::PatchA11y(A11yPatch::ToggleMouseKeys));
                }
                Some(SettingsMutation::None)
            }
            SettingsTab::Search => {
                for i in 0..5usize {
                    if Self::grid_cell_rect(cx, cw, y0, 2, i, 36, 10).contains_point(x, y_unscrolled) {
                        match i {
                            0 => self.search_include_apps = !self.search_include_apps,
                            1 => self.search_include_settings = !self.search_include_settings,
                            2 => self.search_include_desktop = !self.search_include_desktop,
                            3 => self.search_include_files = !self.search_include_files,
                            _ => self.search_recent_suggestions = !self.search_recent_suggestions,
                        }
                        return Some(SettingsMutation::None);
                    }
                }
                Some(SettingsMutation::None)
            }
            SettingsTab::Notifications => {
                for i in 0..4usize {
                    if Self::grid_cell_rect(cx, cw, y0, 2, i, 34, 8).contains_point(x, y_unscrolled) {
                        match i {
                            0 => self.notif_banners_enabled = !self.notif_banners_enabled,
                            1 => self.notif_show_on_lock = !self.notif_show_on_lock,
                            2 => self.notif_sound_enabled = !self.notif_sound_enabled,
                            _ => self.notif_app_badges = !self.notif_app_badges,
                        }
                        return Some(SettingsMutation::None);
                    }
                }
                for i in 0..4usize {
                    if Self::list_row_rect(cx, cw, y0 + 104, i, 30, 6).contains_point(x, y_unscrolled) {
                        self.notif_app_mask ^= 1u8 << i;
                        return Some(SettingsMutation::None);
                    }
                }
                Some(SettingsMutation::None)
            }
            SettingsTab::Sound => {
                if self.audio_output_count == 0 {
                    return Some(SettingsMutation::None);
                }
                let s_rect = Self::sound_volume_slider_rect(cx, cw, win_r.y);
                if s_rect.contains_point(x, y_unscrolled) {
                    let pct = Self::volume_pct_from_slider_x(s_rect, x);
                    self.set_sound_volume_pct(pct);
                    return Some(SettingsMutation::SetAudioVolumePercent(pct));
                }
                let t_rect = Self::sound_test_tone_rect(cx, cw, win_r.y);
                if t_rect.contains_point(x, y_unscrolled) {
                    return Some(SettingsMutation::PlayAudioTestTone);
                }
                for i in 0..4usize {
                    if Self::grid_cell_rect(cx, cw, y0 + 48, 2, i, 34, 8).contains_point(x, y_unscrolled) {
                        match i {
                            0 => {
                                self.sound_muted = !self.sound_muted;
                                if !self.sound_muted && self.sound_volume_pct == 0 {
                                    self.set_sound_volume_pct(50);
                                }
                            }
                            1 => self.mic_muted = !self.mic_muted,
                            2 => self.sound_alert_sfx = !self.sound_alert_sfx,
                            _ => self.sound_mono_audio = !self.sound_mono_audio,
                        }
                        return Some(SettingsMutation::None);
                    }
                }
                for i in 0..self.audio_output_count {
                    if Self::list_row_rect(cx, cw, y0 + 148, i, 30, 6).contains_point(x, y_unscrolled) {
                        self.sound_output_idx = i;
                        return Some(SettingsMutation::None);
                    }
                }
                Some(SettingsMutation::None)
            }
            SettingsTab::FocusMode => {
                for i in 0..5usize {
                    if Self::grid_cell_rect(cx, cw, y0, 2, i, 34, 8).contains_point(x, y_unscrolled) {
                        match i {
                            0 => return Some(SettingsMutation::SetDndEnabled(!dnd_enabled)),
                            1 => self.focus_allow_critical = !self.focus_allow_critical,
                            2 => self.focus_allow_repeated = !self.focus_allow_repeated,
                            3 => self.focus_share_across_devices = !self.focus_share_across_devices,
                            _ => self.focus_auto_fullscreen = !self.focus_auto_fullscreen,
                        }
                        return Some(SettingsMutation::None);
                    }
                }
                for i in 0..FOCUS_PROFILES.len() {
                    if Self::grid_cell_rect(cx, cw, y0 + 142, 2, i, 32, 6).contains_point(x, y_unscrolled) {
                        self.focus_profile_idx = i;
                        return Some(SettingsMutation::None);
                    }
                }
                Some(SettingsMutation::None)
            }
            SettingsTab::ScreenTime => {
                if Self::grid_cell_rect(cx, cw, y0, 2, 0, 34, 8).contains_point(x, y_unscrolled) {
                    self.screen_time_enabled = !self.screen_time_enabled;
                    return Some(SettingsMutation::None);
                }
                if Self::grid_cell_rect(cx, cw, y0, 2, 1, 34, 8).contains_point(x, y_unscrolled) {
                    self.screen_time_downtime = !self.screen_time_downtime;
                    return Some(SettingsMutation::None);
                }
                if Self::grid_cell_rect(cx, cw, y0 + 44, 2, 0, 32, 8).contains_point(x, y_unscrolled) {
                    self.screen_time_limit_idx = (self.screen_time_limit_idx + 1) % 4;
                    return Some(SettingsMutation::None);
                }
                if Self::grid_cell_rect(cx, cw, y0 + 44, 2, 1, 32, 8).contains_point(x, y_unscrolled) {
                    self.reset_screen_time();
                    return Some(SettingsMutation::None);
                }
                Some(SettingsMutation::None)
            }
            SettingsTab::LockScreen => {
                for i in 0..4usize {
                    if Self::grid_cell_rect(cx, cw, y0, 2, i, 34, 8).contains_point(x, y_unscrolled) {
                        match i {
                            0 => return Some(SettingsMutation::SetSlideCurtainEnabled(!slide_curtain_enabled)),
                            1 => self.lock_tablet_power_curtain = !self.lock_tablet_power_curtain,
                            2 => self.lock_show_clock = !self.lock_show_clock,
                            _ => self.lock_show_media = !self.lock_show_media,
                        }
                        return Some(SettingsMutation::None);
                    }
                }
                for i in 0..LOCK_TIMEOUTS.len() {
                    if Self::grid_cell_rect(cx, cw, y0 + 98, 4, i, 30, 6).contains_point(x, y_unscrolled) {
                        self.lock_timeout_idx = i;
                        return Some(SettingsMutation::None);
                    }
                }
                if Rect::new(cx, y0 + 144, cw, 34).contains_point(x, y_unscrolled) {
                    return Some(SettingsMutation::TriggerLockScreen);
                }
                for slot_row in 0..6usize {
                    if Self::lock_widget_slot_btn_rect(cx, cw, win_r.y, slot_row, false)
                        .contains_point(x, y_unscrolled)
                    {
                        return Some(SettingsMutation::LockWidgetSlotMoveUp(slot_row as u8));
                    }
                    if Self::lock_widget_slot_btn_rect(cx, cw, win_r.y, slot_row, true)
                        .contains_point(x, y_unscrolled)
                    {
                        return Some(SettingsMutation::LockWidgetSlotRemove(slot_row as u8));
                    }
                }
                Some(SettingsMutation::None)
            }
            SettingsTab::PasswordBiometrics => {
                if Rect::new(cx, y0 + 132, cw, 34).contains_point(x, y_unscrolled) {
                    self.active_tab = SettingsTab::AccountsIdentity;
                    return Some(SettingsMutation::SelectTab(SettingsTab::AccountsIdentity));
                }
                Some(SettingsMutation::None)
            }
            SettingsTab::InternetAccounts => {
                for i in 0..4usize {
                    if Self::grid_cell_rect(cx, cw, y0, 2, i, 34, 8).contains_point(x, y_unscrolled) {
                        return match i {
                            0 => {
                                self.inet_push_sync = !self.inet_push_sync;
                                Some(SettingsMutation::InetSetPushSync(self.inet_push_sync))
                            }
                            1 => {
                                self.inet_sync_mail = !self.inet_sync_mail;
                                Some(SettingsMutation::InetSetSyncMail(self.inet_sync_mail))
                            }
                            2 => {
                                self.inet_sync_calendar = !self.inet_sync_calendar;
                                Some(SettingsMutation::InetSetSyncCalendar(self.inet_sync_calendar))
                            }
                            _ => {
                                self.inet_sync_contacts = !self.inet_sync_contacts;
                                Some(SettingsMutation::InetSetSyncContacts(self.inet_sync_contacts))
                            }
                        };
                    }
                }
                for i in 0..2usize {
                    if Self::grid_cell_rect(cx, cw, y0 + 140, 2, i, 30, 8).contains_point(x, y_unscrolled) {
                        return if i == 0 {
                            Some(SettingsMutation::InetSyncNow)
                        } else {
                            Some(SettingsMutation::InetRotateKmsTokens)
                        };
                    }
                }
                for i in 0..INET_ACCOUNTS.len() {
                    if Self::list_row_rect(cx, cw, y0 + 178, i, 30, 5).contains_point(x, y_unscrolled) {
                        self.inet_account_mask ^= 1u8 << i;
                        return Some(SettingsMutation::InetToggleAccount(i as u8));
                    }
                }
                Some(SettingsMutation::None)
            }
            SettingsTab::Keyboard => {
                for i in 0..4usize {
                    if Self::grid_cell_rect(cx, cw, y0 + 48, 4, i, 30, 6).contains_point(x, y_unscrolled) {
                        self.kbd_repeat_rate_idx = i;
                        return Some(SettingsMutation::None);
                    }
                }
                for i in 0..3usize {
                    if Self::grid_cell_rect(cx, cw, y0 + 90, 2, i, 34, 8).contains_point(x, y_unscrolled) {
                        match i {
                            0 => self.kbd_fn_standard = !self.kbd_fn_standard,
                            1 => self.kbd_auto_cap = !self.kbd_auto_cap,
                            _ => self.kbd_period_shortcut = !self.kbd_period_shortcut,
                        }
                        return Some(SettingsMutation::None);
                    }
                }
                if Self::grid_cell_rect(cx, cw, y0 + 90, 2, 3, 34, 8).contains_point(x, y_unscrolled) {
                    self.active_tab = SettingsTab::LanguageRegion;
                    return Some(SettingsMutation::SelectTab(SettingsTab::LanguageRegion));
                }
                Some(SettingsMutation::None)
            }
            SettingsTab::MouseTrackpad => {
                for i in 0..4usize {
                    if Self::grid_cell_rect(cx, cw, y0, 4, i, 30, 6).contains_point(x, y_unscrolled) {
                        self.mouse_speed_idx = i;
                        return Some(SettingsMutation::None);
                    }
                }
                for i in 0..5usize {
                    if Self::grid_cell_rect(cx, cw, y0 + 44, 2, i, 34, 8).contains_point(x, y_unscrolled) {
                        match i {
                            0 => self.mouse_natural_scroll = !self.mouse_natural_scroll,
                            1 => self.trackpad_tap_to_click = !self.trackpad_tap_to_click,
                            2 => self.trackpad_two_finger_right_click = !self.trackpad_two_finger_right_click,
                            3 => self.trackpad_palm_rejection = !self.trackpad_palm_rejection,
                            _ => self.mouse_primary_right = !self.mouse_primary_right,
                        }
                        return Some(SettingsMutation::None);
                    }
                }
                // 3 款高精度 SDF 向量預設游標風格
                for vi in 0..3usize {
                    if Self::grid_cell_rect(cx, cw, y0 + 206, 3, vi, 30, 6)
                        .contains_point(x, y_unscrolled)
                    {
                        return Some(SettingsMutation::SelectVectorCursor(vi as u8));
                    }
                }
                if Self::mouse_rescan_cursors_btn_rect(cx, cw, win_r.y)
                    .contains_point(x, y_unscrolled)
                {
                    return Some(SettingsMutation::RescanVfsCursors);
                }
                // VFS 開放第三方游標包列表 (.cur / .ani / PNG+熱點描述檔)
                for ci in 0..crate::cursor_theme::MAX_VFS_CURSOR_ENTRIES {
                    if Self::list_row_rect(cx, cw, y0 + 298, ci, 30, 5)
                        .contains_point(x, y_unscrolled)
                    {
                        return Some(SettingsMutation::SelectVfsCursor(ci as u8));
                    }
                }
                Some(SettingsMutation::None)
            }
            SettingsTab::GameControllers => {
                if self.gamepad_count > 1 && Rect::new(cx, y0, cw, 44).contains_point(x, y_unscrolled) {
                    self.gamepad_active_idx = (self.gamepad_active_idx + 1) % self.gamepad_count;
                    self.refresh_gamepad_telemetry_cache();
                    return Some(SettingsMutation::None);
                }
                for i in 0..3usize {
                    if Self::grid_cell_rect(cx, cw, y0 + 114, 3, i, 30, 6).contains_point(x, y_unscrolled) {
                        self.gamepad_layout_idx = i;
                        self.refresh_gamepad_telemetry_cache();
                        return Some(SettingsMutation::None);
                    }
                }
                for i in 0..3usize {
                    if Self::grid_cell_rect(cx, cw, y0 + 152, 3, i, 30, 6).contains_point(x, y_unscrolled) {
                        self.gamepad_deadzone_idx = i;
                        self.refresh_gamepad_telemetry_cache();
                        return Some(SettingsMutation::None);
                    }
                }
                if Self::grid_cell_rect(cx, cw, y0 + 190, 2, 0, 34, 8).contains_point(x, y_unscrolled) {
                    self.gamepad_rumble = !self.gamepad_rumble;
                    return Some(SettingsMutation::None);
                }
                if Self::grid_cell_rect(cx, cw, y0 + 190, 2, 1, 34, 8).contains_point(x, y_unscrolled) {
                    self.gamepad_desktop_navigation = !self.gamepad_desktop_navigation;
                    return Some(SettingsMutation::None);
                }
                if self.gamepad_count > 0
                    && self.gamepad_rumble
                    && Rect::new(cx, y0 + 234, cw, 30).contains_point(x, y_unscrolled)
                {
                    self.gamepad_rumble_test_count = self.gamepad_rumble_test_count.saturating_add(1);
                    return Some(SettingsMutation::TriggerGamepadRumble);
                }
                Some(SettingsMutation::None)
            }
            SettingsTab::PrintersScanners => {
                for i in 0..3usize {
                    if Self::grid_cell_rect(cx, cw, y0, 3, i, 32, 6).contains_point(x, y_unscrolled) {
                        return match i {
                            0 => {
                                self.print_duplex = !self.print_duplex;
                                Some(SettingsMutation::PrintSetDuplex(self.print_duplex))
                            }
                            1 => {
                                self.print_grayscale = !self.print_grayscale;
                                Some(SettingsMutation::PrintSetGrayscale(self.print_grayscale))
                            }
                            _ => {
                                self.print_mdns_discovery = !self.print_mdns_discovery;
                                Some(SettingsMutation::PrintSetMdns(self.print_mdns_discovery))
                            }
                        };
                    }
                }
                for i in 0..2usize {
                    if Self::grid_cell_rect(cx, cw, y0 + 96, 2, i, 30, 8).contains_point(x, y_unscrolled) {
                        return if i == 0 {
                            Some(SettingsMutation::PrintDiscoverNow)
                        } else {
                            Some(SettingsMutation::PrintTestPage)
                        };
                    }
                }
                for i in 0..self.print_queue_count {
                    if Self::list_row_rect(cx, cw, y0 + 134, i, 30, 5).contains_point(x, y_unscrolled) {
                        self.printer_default_idx = i;
                        return Some(SettingsMutation::PrintSelectQueue(i as u8));
                    }
                }
                for i in 0..4usize {
                    if Self::grid_cell_rect(cx, cw, y0 + 278, 4, i, 30, 6).contains_point(x, y_unscrolled) {
                        if i < 3 {
                            self.scanner_dpi_idx = i;
                            return Some(SettingsMutation::ScannerSetDpi(i as u8));
                        } else {
                            return Some(SettingsMutation::ScannerTriggerEsclScan);
                        }
                    }
                }
                Some(SettingsMutation::None)
            }
            _ => None,
        }
    }

    pub fn apply_a11y_patch(a11y: &mut AccessibilityState, patch: A11yPatch) {
        match patch {
            A11yPatch::ToggleVoiceOver => a11y.voiceover_enabled = !a11y.voiceover_enabled,
            A11yPatch::ToggleAssistiveTouch => a11y.assistive_touch_enabled = !a11y.assistive_touch_enabled,
            A11yPatch::ToggleHighContrast => a11y.high_contrast = !a11y.high_contrast,
            A11yPatch::ToggleInvertColors => a11y.invert_colors = !a11y.invert_colors,
            A11yPatch::ToggleReduceMotion => a11y.reduce_motion = !a11y.reduce_motion,
            A11yPatch::ToggleReduceTransparency => a11y.reduce_transparency = !a11y.reduce_transparency,
            A11yPatch::ToggleScreenFlash => a11y.screen_flash_on_alert = !a11y.screen_flash_on_alert,
            A11yPatch::CycleColorFilter => {
                a11y.color_filter = match a11y.color_filter {
                    ColorFilterMode::None => ColorFilterMode::Grayscale,
                    ColorFilterMode::Grayscale => ColorFilterMode::Protanopia,
                    ColorFilterMode::Protanopia => ColorFilterMode::Deuteranopia,
                    ColorFilterMode::Deuteranopia => ColorFilterMode::Tritanopia,
                    ColorFilterMode::Tritanopia => ColorFilterMode::None,
                };
            }
            A11yPatch::CycleZoom => {
                a11y.zoom_permille = match a11y.zoom_permille {
                    0..=1124 => 1500,
                    1125..=1749 => 2000,
                    1750..=2499 => 3000,
                    _ => 1000,
                };
            }
            A11yPatch::CycleCursorScale => {
                a11y.cursor_scale_permille = match a11y.cursor_scale_permille {
                    0..=1124 => 1500,
                    1125..=1749 => 2000,
                    1750..=2249 => 2500,
                    _ => 1000,
                };
            }
            A11yPatch::SetColorFilter(mode) => a11y.set_color_filter(mode),
            A11yPatch::SetZoomPermille(zp) => a11y.set_zoom_permille(zp),
            A11yPatch::SetTextScalePermille(tp) => a11y.set_text_scale_permille(tp),
            A11yPatch::SetCursorScalePermille(cp) => a11y.set_cursor_scale_permille(cp),
            A11yPatch::SetSlowKeysDelayMs(ms) => a11y.set_slow_keys_delay_ms(ms),
            A11yPatch::ToggleStickyKeys => a11y.sticky_keys_enabled = !a11y.sticky_keys_enabled,
            A11yPatch::ToggleSlowKeys => a11y.slow_keys_enabled = !a11y.slow_keys_enabled,
            A11yPatch::ToggleMouseKeys => a11y.mouse_keys_enabled = !a11y.mouse_keys_enabled,
        }
    }

    pub(crate) const A11Y_Y_VISION_VOICEOVER: u32 = 24;
    pub(crate) const A11Y_Y_VISION_ZOOM: u32 = 76;
    pub(crate) const A11Y_Y_VISION_TEXT_SCALE: u32 = 154;
    pub(crate) const A11Y_Y_VISION_COLOR_FILTER: u32 = 232;
    pub(crate) const A11Y_Y_VISION_HIGH_CONTRAST: u32 = 310;
    pub(crate) const A11Y_Y_VISION_INVERT: u32 = 362;
    pub(crate) const A11Y_Y_VISION_REDUCE_MOTION: u32 = 414;
    pub(crate) const A11Y_Y_VISION_REDUCE_TRANSP: u32 = 466;

    pub(crate) const A11Y_Y_HEARING_FLASH: u32 = 546;
    pub(crate) const A11Y_Y_HEARING_MONO: u32 = 598;

    pub(crate) const A11Y_Y_MOTOR_CURSOR: u32 = 678;
    pub(crate) const A11Y_Y_MOTOR_ASSISTIVE: u32 = 756;
    pub(crate) const A11Y_Y_MOTOR_STICKY: u32 = 808;
    pub(crate) const A11Y_Y_MOTOR_SLOW_KEYS: u32 = 860;
    pub(crate) const A11Y_Y_MOTOR_MOUSE_KEYS: u32 = 944;

    #[inline]
    pub(crate) fn a11y_toggle_card_rect(cx: u32, cw: u32, y0: u32, rel_y: u32) -> Rect {
        Rect::new(cx, y0 + rel_y, cw, 46)
    }

    #[inline]
    pub(crate) fn a11y_segment_option_rect(
        cx: u32,
        cw: u32,
        card_y: u32,
        seg_offset_y: u32,
        cols: usize,
        idx: usize,
    ) -> Rect {
        if cols == 0 || idx >= cols {
            return Rect::EMPTY;
        }
        let track_x = cx + 10;
        let track_w = cw.saturating_sub(20);
        let gap = 4u32;
        let total_gap = gap * (cols.saturating_sub(1) as u32);
        let seg_w = track_w.saturating_sub(total_gap + 4) / (cols as u32);
        Rect::new(
            track_x + 2 + (idx as u32) * (seg_w + gap),
            card_y + seg_offset_y,
            seg_w,
            24,
        )
    }

    fn draw_a11y_section_header<'a, F: Fn(Rect) -> Rect>(
        scene: &mut SceneBuilder<'a>,
        shift: &F,
        cx: u32,
        cw: u32,
        raw_y: u32,
        title: &'a str,
        secondary: abi::branding::RgbColor,
    ) {
        let hr = shift(Rect::new(cx, raw_y, cw, 18));
        if hr.h >= 14 {
            let bar = Rect::new(hr.x, hr.y + 2, 3, 14);
            scene.rounded_rect(bar, 1, RgbaColor::from_rgb(secondary, 235));
            scene.text_rgba(
                hr.x + 9,
                hr.y,
                1,
                clip_str_to_px(title, cw.saturating_sub(12)),
                RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, 242),
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn draw_a11y_explained_toggle<'a, F: Fn(Rect) -> Rect>(
        scene: &mut SceneBuilder<'a>,
        shift: &F,
        raw_r: Rect,
        title: &'a str,
        desc: &'a str,
        on: bool,
        loc: LocaleId,
        accent: abi::branding::RgbColor,
        cursor_x: i32,
        cursor_y: i32,
    ) {
        let bg = shift(raw_r);
        if bg.is_empty() || bg.h < 10 {
            return;
        }
        let hov = bg.contains_point(cursor_x, cursor_y);
        scene.rounded_rect(
            bg,
            9,
            if on {
                RgbaColor::rgba(0x21, 0x1A, 0x42, 224)
            } else {
                RgbaColor::from_rgb(LiberatePalette::PRIMARY, 198)
            },
        );
        scene.rounded_border(
            bg,
            9,
            1,
            RgbaColor::from_rgb(
                if on || hov {
                    LiberatePalette::SECONDARY
                } else {
                    LiberatePalette::SURFACE_MIST
                },
                if on {
                    195
                } else if hov {
                    155
                } else {
                    68
                },
            ),
        );

        let pill_w = 54u32;
        let raw_pill = Rect::new(
            raw_r.right().saturating_sub(pill_w + 10),
            raw_r.y + 11,
            pill_w,
            24,
        );
        let pill = shift(raw_pill);
        if pill.h >= 18 {
            scene.rounded_rect(
                pill,
                12,
                if on {
                    RgbaColor::from_rgb(accent, 238)
                } else {
                    RgbaColor::rgba(0x13, 0x10, 0x26, 218)
                },
            );
            let sw_lbl = match (loc, on) {
                (LocaleId::ZhHk | LocaleId::ZhCn, true) => "開啟",
                (LocaleId::ZhHk | LocaleId::ZhCn, false) => "關閉",
                (LocaleId::JaJp, true) => "オン",
                (LocaleId::JaJp, false) => "オフ",
                (LocaleId::KoKr, true) => "켜짐",
                (LocaleId::KoKr, false) => "꺼짐",
                (LocaleId::EnUs, true) => "ON",
                (LocaleId::EnUs, false) => "OFF",
            };
            let lw = measure_text_width(sw_lbl, 1);
            let ty = pill.y + pill.h.saturating_sub(line_height_for_scale(1)) / 2;
            scene.text_rgba(
                pill.x + pill.w.saturating_sub(lw) / 2,
                ty,
                1,
                sw_lbl,
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 250),
            );
        }

        let max_tw = raw_r.w.saturating_sub(pill_w + 30);
        let tr = shift(Rect::new(raw_r.x + 12, raw_r.y + 5, max_tw, 18));
        if tr.h >= 14 {
            scene.text_rgba(
                tr.x,
                tr.y,
                1,
                clip_str_to_px(title, max_tw),
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 248),
            );
        }
        let dr = shift(Rect::new(raw_r.x + 12, raw_r.y + 24, max_tw, 17));
        if dr.h >= 13 {
            scene.text_rgba(
                dr.x,
                dr.y,
                1,
                clip_str_to_px(desc, max_tw),
                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 198),
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn draw_a11y_segmented_card<'a, F: Fn(Rect) -> Rect>(
        scene: &mut SceneBuilder<'a>,
        shift: &F,
        cx: u32,
        cw: u32,
        raw_y: u32,
        card_h: u32,
        seg_offset_y: u32,
        title: &'a str,
        desc: &'a str,
        header_toggle: Option<(bool, LocaleId)>,
        options: &[&'a str],
        selected_idx: usize,
        accent: abi::branding::RgbColor,
        secondary: abi::branding::RgbColor,
        cursor_x: i32,
        cursor_y: i32,
    ) {
        let raw_card = Rect::new(cx, raw_y, cw, card_h);
        let bg = shift(raw_card);
        if bg.is_empty() || bg.h < 12 {
            return;
        }
        scene.rounded_rect(bg, 10, RgbaColor::from_rgb(LiberatePalette::PRIMARY, 204));
        scene.rounded_border(
            bg,
            10,
            1,
            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 74),
        );

        let pill_reserve = if header_toggle.is_some() { 68u32 } else { 0u32 };
        if let Some((ton, loc)) = header_toggle {
            let pill = shift(Rect::new(raw_card.right().saturating_sub(64), raw_y + 9, 54, 24));
            if pill.h >= 18 {
                scene.rounded_rect(
                    pill,
                    12,
                    if ton {
                        RgbaColor::from_rgb(accent, 238)
                    } else {
                        RgbaColor::rgba(0x13, 0x10, 0x26, 218)
                    },
                );
                let sw_lbl = match (loc, ton) {
                    (LocaleId::ZhHk | LocaleId::ZhCn, true) => "開啟",
                    (LocaleId::ZhHk | LocaleId::ZhCn, false) => "關閉",
                    (LocaleId::JaJp, true) => "オン",
                    (LocaleId::JaJp, false) => "オフ",
                    (LocaleId::KoKr, true) => "켜짐",
                    (LocaleId::KoKr, false) => "꺼짐",
                    (LocaleId::EnUs, true) => "ON",
                    (LocaleId::EnUs, false) => "OFF",
                };
                let lw = measure_text_width(sw_lbl, 1);
                let ty = pill.y + pill.h.saturating_sub(line_height_for_scale(1)) / 2;
                scene.text_rgba(
                    pill.x + pill.w.saturating_sub(lw) / 2,
                    ty,
                    1,
                    sw_lbl,
                    RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 250),
                );
            }
        }

        let max_tw = cw.saturating_sub(24 + pill_reserve);
        let tr = shift(Rect::new(cx + 12, raw_y + 5, max_tw, 18));
        if tr.h >= 14 {
            scene.text_rgba(
                tr.x,
                tr.y,
                1,
                clip_str_to_px(title, max_tw),
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 248),
            );
        }
        let dr = shift(Rect::new(cx + 12, raw_y + 23, max_tw, 17));
        if dr.h >= 13 {
            scene.text_rgba(
                dr.x,
                dr.y,
                1,
                clip_str_to_px(desc, max_tw),
                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 198),
            );
        }

        let track_r = shift(Rect::new(
            cx + 10,
            raw_y + seg_offset_y.saturating_sub(2),
            cw.saturating_sub(20),
            28,
        ));
        if track_r.h >= 20 {
            scene.rounded_rect(track_r, 8, RgbaColor::rgba(0x10, 0x0D, 0x22, 228));
            scene.rounded_border(
                track_r,
                8,
                1,
                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 52),
            );
        }

        let cols = options.len();
        for (i, &opt_lbl) in options.iter().enumerate() {
            let sr = shift(Self::a11y_segment_option_rect(
                cx,
                cw,
                raw_y,
                seg_offset_y,
                cols,
                i,
            ));
            if sr.h < 18 {
                continue;
            }
            let sel = i == selected_idx;
            let hov = sr.contains_point(cursor_x, cursor_y);
            if sel {
                scene.rounded_rect(sr, 6, RgbaColor::from_rgb(accent, 238));
                scene.rounded_border(sr, 6, 1, RgbaColor::from_rgb(secondary, 225));
            } else if hov {
                scene.rounded_rect(sr, 6, RgbaColor::rgba(0x28, 0x21, 0x4A, 210));
            }
            let fitted = clip_str_to_px(opt_lbl, sr.w.saturating_sub(6));
            let lw = measure_text_width(fitted, 1);
            let ty = sr.y + sr.h.saturating_sub(line_height_for_scale(1)) / 2;
            scene.text_rgba(
                sr.x + sr.w.saturating_sub(lw) / 2,
                ty,
                1,
                fitted,
                RgbaColor::from_rgb(
                    if sel {
                        LiberatePalette::PURE_WHITE
                    } else {
                        LiberatePalette::SOFT_CREAM
                    },
                    if sel { 255 } else { 220 },
                ),
            );
        }
    }

    fn draw_disabled_pill<'a>(
        scene: &mut SceneBuilder<'a>,
        r: Rect,
        label: &'a str,
        badge: &'a str,
    ) {
        if r.is_empty() || r.w < 24 || r.h < 18 {
            return;
        }
        scene.rounded_rect(r, 9, RgbaColor::rgba(0x1A, 0x18, 0x26, 128));
        scene.rounded_border(r, 9, 1, RgbaColor::rgba(0x78, 0x76, 0x8C, 58));
        let ty = r.y + r.h.saturating_sub(line_height_for_scale(1)) / 2;
        scene.text_rgba(
            r.x + 12,
            ty,
            1,
            label,
            RgbaColor::rgba(0x8E, 0x8C, 0xA2, 148),
        );
        if !badge.is_empty() {
            let bw = measure_text_width(badge, 1);
            if r.w > bw + 28 {
                scene.text_rgba(
                    r.right().saturating_sub(bw + 12),
                    ty,
                    1,
                    badge,
                    RgbaColor::rgba(0x7A, 0x78, 0x8E, 138),
                );
            }
        }
    }

    fn draw_toggle_pill<'a>(
        scene: &mut SceneBuilder<'a>,
        r: Rect,
        label: &'a str,
        on: bool,
        accent: RgbColor,
        cursor_x: i32,
        cursor_y: i32,
    ) {
        if r.is_empty() || r.h < 18 {
            return;
        }
        let hov = r.contains_point(cursor_x, cursor_y);
        let bg = if on {
            accent.lerp(LiberatePalette::PRIMARY, 96)
        } else if hov {
            LiberatePalette::PRIMARY.lerp(LiberatePalette::SURFACE_MIST, 28)
        } else {
            LiberatePalette::PRIMARY
        };
        scene.rounded_rect(r, 9, RgbaColor::from_rgb(bg, if on { 224 } else { 196 }));
        scene.rounded_border(
            r,
            9,
            1,
            RgbaColor::from_rgb(
                if on || hov { LiberatePalette::SECONDARY } else { LiberatePalette::SURFACE_MIST },
                if on { 210 } else if hov { 150 } else { 64 },
            ),
        );
        let lh = line_height_for_scale(1);
        let track_w = 34u32;
        let track_h = 18u32;
        let max_lw = r.w.saturating_sub(track_w + 26);
        scene.text_rgba(
            r.x + 12,
            r.y + r.h.saturating_sub(lh) / 2,
            1,
            clip_str_to_px(label, max_lw),
            RgbaColor::from_rgb(
                if on { LiberatePalette::PURE_WHITE } else { LiberatePalette::SURFACE_MIST },
                if on { 250 } else { 225 },
            ),
        );
        if r.w >= track_w + 24 {
            let track = Rect::new(
                r.right().saturating_sub(track_w + 10),
                r.y + r.h.saturating_sub(track_h) / 2,
                track_w,
                track_h,
            );
            scene.rounded_rect(
                track,
                9,
                RgbaColor::from_rgb(
                    if on { accent } else { LiberatePalette::DEEP_CANVAS },
                    if on { 245 } else { 210 },
                ),
            );
            scene.rounded_border(
                track,
                9,
                1,
                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, if on { 160 } else { 80 }),
            );
            let knob_x = if on { track.x + track_w - 15 } else { track.x + 3 };
            scene.rounded_rect(
                Rect::new(knob_x, track.y + 3, 12, 12),
                6,
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 250),
            );
        }
    }

    fn draw_choice_row<'a>(
        scene: &mut SceneBuilder<'a>,
        r: Rect,
        label: &'a str,
        badge: &'a str,
        selected: bool,
        accent: RgbColor,
        cursor_x: i32,
        cursor_y: i32,
    ) {
        if r.is_empty() || r.h < 18 {
            return;
        }
        let hov = r.contains_point(cursor_x, cursor_y);
        let bg = if selected {
            accent
        } else if hov {
            LiberatePalette::PRIMARY.lerp(LiberatePalette::SURFACE_MIST, 28)
        } else {
            LiberatePalette::PRIMARY
        };
        scene.rounded_rect(r, 8, RgbaColor::from_rgb(bg, if selected { 222 } else { 188 }));
        scene.rounded_border(
            r,
            8,
            1,
            RgbaColor::from_rgb(
                if selected || hov { LiberatePalette::SECONDARY } else { LiberatePalette::SURFACE_MIST },
                if selected { 230 } else if hov { 145 } else { 58 },
            ),
        );
        let lh = line_height_for_scale(1);
        let ty = r.y + r.h.saturating_sub(lh) / 2;
        let bw = if badge.is_empty() { 0 } else { measure_text_width(badge, 1) + 14 };
        let max_lw = r.w.saturating_sub(bw + 22);
        scene.text_rgba(
            r.x + 12,
            ty,
            1,
            clip_str_to_px(label, max_lw),
            RgbaColor::from_rgb(
                if selected { LiberatePalette::PURE_WHITE } else { LiberatePalette::SURFACE_MIST },
                if selected { 255 } else { 230 },
            ),
        );
        if !badge.is_empty() && r.w > bw + 20 {
            let bx = r.right().saturating_sub(measure_text_width(badge, 1) + 12);
            scene.text_rgba(
                bx,
                ty,
                1,
                badge,
                RgbaColor::from_rgb(
                    if selected { LiberatePalette::SOFT_CREAM } else { LiberatePalette::SECONDARY },
                    235,
                ),
            );
        }
    }

    fn draw_info_banner<'a>(
        scene: &mut SceneBuilder<'a>,
        r: Rect,
        title: &'a str,
        subtitle: &'a str,
        secondary: RgbColor,
    ) {
        if r.is_empty() || r.h < 28 {
            return;
        }
        scene.rounded_rect(r, 10, RgbaColor::rgba(0x19, 0x16, 0x36, 205));
        scene.rounded_border(r, 10, 1, RgbaColor::from_rgb(secondary, 115));
        let max_w = r.w.saturating_sub(24);
        scene.text_rgba(
            r.x + 12,
            r.y + 7,
            1,
            clip_str_to_px(title, max_w),
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 248),
        );
        if r.h >= 38 {
            scene.text_rgba(
                r.x + 12,
                r.y + 24,
                1,
                clip_str_to_px(subtitle, max_w),
                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 195),
            );
        }
    }

    fn draw_unavailable_card<'a>(
        scene: &mut SceneBuilder<'a>,
        card: Rect,
        title: &'a str,
        loc: LocaleId,
        secondary: RgbColor,
    ) {
        if card.is_empty() || card.h < 40 {
            return;
        }
        scene.rounded_rect(card, 12, RgbaColor::rgba(0x1E, 0x19, 0x3C, 212));
        scene.rounded_border(card, 12, 1, RgbaColor::from_rgb(secondary, 145));
        scene.rounded_rect(
            Rect::new(card.x + 2, card.y + 14, 4, card.h.saturating_sub(28)),
            2,
            RgbaColor::from_rgb(secondary, 230),
        );
        let max_w = card.w.saturating_sub(32);
        scene.text_rgba(
            card.x + 18,
            card.y + 16,
            1,
            clip_str_to_px(title, max_w),
            RgbaColor::from_rgb(secondary, 240),
        );
        scene.text_rgba(
            card.x + 18,
            card.y + 46,
            1,
            clip_str_to_px(tr_hub(loc, HubStr::NotEnabledNotice), max_w),
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 250),
        );
        scene.text_rgba(
            card.x + 18,
            card.y + 76,
            1,
            clip_str_to_px(tr_hub(loc, HubStr::NotEnabledDetail), max_w),
            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 195),
        );
    }

    pub fn render_header_search_and_sidebar<'a>(
        &'a self,
        scene: &mut SceneBuilder<'a>,
        win_r: Rect,
        side_w: u32,
        cx: u32,
        cw: u32,
        ctx: &SettingsRenderCtx<'a>,
    ) {
        let accent = ctx.theme.accent.primary_color();
        let secondary = ctx.theme.accent.secondary_color();
        let lh = line_height_for_scale(1);

        // 右上角設定搜尋框
        let sr = Self::header_search_rect(cx, cw, win_r.y);
        if !sr.is_empty() {
            scene.rounded_rect(
                sr,
                8,
                RgbaColor::rgba(0x14, 0x11, 0x2B, if self.search_focused { 235 } else { 195 }),
            );
            scene.rounded_border(
                sr,
                8,
                1,
                RgbaColor::from_rgb(
                    if self.search_focused { secondary } else { LiberatePalette::SURFACE_MIST },
                    if self.search_focused { 235 } else { 88 },
                ),
            );
            let placeholder = match ctx.loc {
                LocaleId::ZhHk => "搜尋設定...",
                LocaleId::ZhCn => "搜索设置...",
                LocaleId::JaJp => "設定を検索...",
                LocaleId::KoKr => "설정 검색...",
                LocaleId::EnUs => "Search Settings...",
            };
            let display_str = if self.search_query.is_empty() {
                placeholder
            } else {
                self.search_query.as_str()
            };
            let max_sw = sr.w.saturating_sub(if self.search_query.is_empty() { 18 } else { 36 });
            scene.text_rgba(
                sr.x + 10,
                sr.y + sr.h.saturating_sub(lh) / 2,
                1,
                clip_str_to_px(display_str, max_sw),
                RgbaColor::from_rgb(
                    if self.search_query.is_empty() {
                        LiberatePalette::SURFACE_MIST
                    } else {
                        LiberatePalette::PURE_WHITE
                    },
                    if self.search_query.is_empty() { 165 } else { 248 },
                ),
            );
            if !self.search_query.is_empty() {
                let cr = Self::header_search_clear_rect(cx, cw, win_r.y);
                if !cr.is_empty() {
                    scene.rounded_rect(cr, 5, RgbaColor::from_rgb(LiberatePalette::PRIMARY, 195));
                    scene.text_rgba(
                        cr.x + 5,
                        cr.y + cr.h.saturating_sub(lh) / 2,
                        1,
                        "x",
                        RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, 230),
                    );
                }
            }
        }

        // 左側分組捲動清單
        let clip = Self::sidebar_list_clip_rect(win_r, side_w);
        if clip.is_empty() {
            return;
        }
        let saved = scene.intersect_clip_rect(clip);
        let max_s = self.sidebar_max_scroll(win_r, side_w, ctx.loc, ctx.dev_mode);
        let eff_s = self.sidebar_scroll_y.min(max_s);

        let mut cur_y = 0u32;
        for row in self.sidebar_rows(ctx.loc, ctx.dev_mode) {
            let rh = row.height_with_gap();
            if cur_y + rh > eff_s && cur_y < eff_s + clip.h {
                let draw_y = (clip.y as i32 + cur_y as i32 - eff_s as i32).max(0) as u32;
                match row {
                    SidebarRow::GroupHeader(grp) => {
                        scene.alpha_rect(
                            Rect::new(clip.x + 4, draw_y + 3, clip.w.saturating_sub(14), 1),
                            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 42),
                        );
                        scene.text_rgba(
                            clip.x + 6,
                            draw_y + 7,
                            1,
                            clip_str_to_px(grp.label(ctx.loc), clip.w.saturating_sub(14)),
                            RgbaColor::from_rgb(secondary, 215),
                        );
                    }
                    SidebarRow::PinnedItem(tab) | SidebarRow::TabItem(tab) => {
                        let box_h = if matches!(row, SidebarRow::PinnedItem(_)) { 32 } else { 26 };
                        let ir = Rect::new(win_r.x + 10, draw_y, side_w.saturating_sub(20), box_h);
                        let active = self.active_tab == tab;
                        let hov = ir.contains_point(ctx.cursor_x, ctx.cursor_y);
                        if active || hov {
                            scene.rounded_rect(
                                ir,
                                8,
                                RgbaColor::from_rgb(
                                    if active { accent } else { LiberatePalette::PRIMARY },
                                    if active { 222 } else { 140 },
                                ),
                            );
                            if active {
                                scene.rounded_border(
                                    ir,
                                    8,
                                    1,
                                    RgbaColor::from_rgb(secondary, 220),
                                );
                            }
                        }
                        scene.text_rgba(
                            ir.x + 12,
                            ir.y + ir.h.saturating_sub(lh) / 2,
                            1,
                            clip_str_to_px(tab.label(ctx.loc), ir.w.saturating_sub(18)),
                            RgbaColor::from_rgb(
                                if active { LiberatePalette::PURE_WHITE } else { LiberatePalette::SURFACE_MIST },
                                if active { 255 } else { 230 },
                            ),
                        );
                    }
                }
            }
            cur_y += rh;
        }
        scene.restore_clip(saved);

        if max_s > 0 {
            let total_h = self.sidebar_total_height(ctx.loc, ctx.dev_mode).max(1);
            let track = Rect::new(win_r.x + side_w.saturating_sub(5), clip.y, 3, clip.h);
            scene.rounded_rect(track, 1, RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 52));
            let thumb_h = ((clip.h as u64 * clip.h as u64) / total_h as u64).clamp(18, clip.h as u64) as u32;
            let travel = clip.h.saturating_sub(thumb_h);
            let thumb_y = clip.y + ((eff_s as u64 * travel as u64) / max_s as u64) as u32;
            scene.rounded_rect(
                Rect::new(track.x, thumb_y, 3, thumb_h),
                1,
                RgbaColor::from_rgb(secondary, 195),
            );
        }
    }

    /// 繪製全部 26 個新設定分頁內容；若為既有獨立渲染分頁則回傳 `false`
    pub fn render_pane<'a>(
        &'a self,
        scene: &mut SceneBuilder<'a>,
        win_r: Rect,
        cx: u32,
        cw: u32,
        scroll_y: u32,
        ctx: &SettingsRenderCtx<'a>,
    ) -> bool {
        let accent = ctx.theme.accent.primary_color();
        let secondary = ctx.theme.accent.secondary_color();
        let y0 = win_r.y + 84;
        let shift = |r: Rect| -> Rect {
            let sy = r.y as i32 - scroll_y as i32;
            if sy < 0 {
                Rect::EMPTY
            } else {
                Rect::new(r.x, sy as u32, r.w, r.h)
            }
        };
        let loc = ctx.loc;
        match self.active_tab {
            SettingsTab::Cellular
            | SettingsTab::VoiceAssistant
            | SettingsTab::LiberatePay
            | SettingsTab::LiberateCloud => {
                Self::draw_unavailable_card(
                    scene,
                    shift(Rect::new(cx, y0, cw, 114)),
                    self.active_tab.label(loc),
                    loc,
                    secondary,
                );
                true
            }
            SettingsTab::Wifi => {
                let has_hw = self.net_nic_present || self.wifi_80211_present;
                if has_hw || !self.wifi_enabled {
                    Self::draw_toggle_pill(
                        scene,
                        shift(Self::grid_cell_rect(cx, cw, y0, 2, 0, 34, 8)),
                        "Wi-Fi",
                        self.wifi_enabled && has_hw,
                        accent,
                        ctx.cursor_x,
                        ctx.cursor_y,
                    );
                } else {
                    Self::draw_disabled_pill(
                        scene,
                        shift(Self::grid_cell_rect(cx, cw, y0, 2, 0, 34, 8)),
                        "Wi-Fi",
                        "No NIC",
                    );
                }
                if self.wifi_80211_present {
                    Self::draw_toggle_pill(
                        scene,
                        shift(Self::grid_cell_rect(cx, cw, y0, 2, 1, 34, 8)),
                        tr_hub(loc, HubStr::AutoJoin),
                        self.wifi_auto_join,
                        accent,
                        ctx.cursor_x,
                        ctx.cursor_y,
                    );
                } else {
                    Self::draw_disabled_pill(
                        scene,
                        shift(Self::grid_cell_rect(cx, cw, y0, 2, 1, 34, 8)),
                        tr_hub(loc, HubStr::AutoJoin),
                        "No 802.11",
                    );
                }

                if !self.wifi_enabled {
                    Self::draw_info_banner(
                        scene,
                        shift(Rect::new(cx, y0 + 44, cw, 52)),
                        tr_hub(loc, HubStr::WifiDisconnected),
                        tr_hub(loc, HubStr::NetAdminDisabledSub),
                        secondary,
                    );
                } else if !has_hw {
                    Self::draw_info_banner(
                        scene,
                        shift(Rect::new(cx, y0 + 44, cw, 52)),
                        tr_hub(loc, HubStr::NetNoNicTitle),
                        tr_hub(loc, HubStr::NetNoNicSub),
                        secondary,
                    );
                } else {
                    Self::draw_info_banner(
                        scene,
                        shift(Rect::new(cx, y0 + 44, cw, 52)),
                        self.wifi_banner_title.as_str(),
                        self.wifi_banner_sub.as_str(),
                        if self.net_link_up { accent } else { secondary },
                    );
                }

                if self.wifi_80211_present {
                    Self::draw_choice_row(
                        scene,
                        shift(Self::grid_cell_rect(cx, cw, y0 + 104, 2, 0, 30, 8)),
                        tr_hub(loc, HubStr::WifiDhcpRenew),
                        self.wifi_dhcp_badge_cache.as_str(),
                        self.wifi_enabled && self.net_link_up,
                        accent,
                        ctx.cursor_x,
                        ctx.cursor_y,
                    );
                    Self::draw_choice_row(
                        scene,
                        shift(Self::grid_cell_rect(cx, cw, y0 + 104, 2, 1, 30, 8)),
                        tr_hub(loc, HubStr::WifiRescan80211),
                        "802.11",
                        self.wifi_enabled,
                        secondary,
                        ctx.cursor_x,
                        ctx.cursor_y,
                    );
                } else if has_hw && self.wifi_enabled {
                    Self::draw_choice_row(
                        scene,
                        shift(Rect::new(cx, y0 + 104, cw, 30)),
                        tr_hub(loc, HubStr::WifiDhcpRenew),
                        self.wifi_dhcp_badge_cache.as_str(),
                        self.net_link_up,
                        accent,
                        ctx.cursor_x,
                        ctx.cursor_y,
                    );
                } else {
                    Self::draw_disabled_pill(
                        scene,
                        shift(Rect::new(cx, y0 + 104, cw, 30)),
                        tr_hub(loc, HubStr::WifiDhcpRenew),
                        "Offline",
                    );
                }

                if !self.wifi_80211_present {
                    Self::draw_info_banner(
                        scene,
                        shift(Rect::new(cx, y0 + 144, cw, 52)),
                        tr_hub(loc, HubStr::WifiNo80211Title),
                        tr_hub(loc, HubStr::WifiNo80211Sub),
                        secondary,
                    );
                } else if self.wifi_enabled {
                    for i in 0..self.wifi_bss_count {
                        let bss = &self.wifi_bss_list[i];
                        let badge = if bss.connected {
                            if bss.kms_sealed {
                                tr_hub(loc, HubStr::WifiWpa3KmsConnected)
                            } else {
                                tr_hub(loc, HubStr::Connected)
                            }
                        } else if bss.kms_sealed {
                            tr_hub(loc, HubStr::WifiWpa3KmsSaved)
                        } else {
                            match bss.security {
                                WifiSecurityKind::Wpa3Sae => "WPA3-SAE",
                                WifiSecurityKind::Wpa2Psk => "WPA2-PSK",
                                WifiSecurityKind::Open => "OPEN",
                            }
                        };
                        Self::draw_choice_row(
                            scene,
                            shift(Self::list_row_rect(cx, cw, y0 + 142, i, 32, 6)),
                            self.wifi_bss_row_cache[i].as_str(),
                            badge,
                            bss.connected,
                            accent,
                            ctx.cursor_x,
                            ctx.cursor_y,
                        );
                    }
                }
                true
            }
            SettingsTab::Bluetooth => {
                if !self.bt_adapter_present {
                    Self::draw_disabled_pill(
                        scene,
                        shift(Self::grid_cell_rect(cx, cw, y0, 2, 0, 34, 8)),
                        SettingsTab::Bluetooth.label(loc),
                        "No HW",
                    );
                    Self::draw_disabled_pill(
                        scene,
                        shift(Self::grid_cell_rect(cx, cw, y0, 2, 1, 34, 8)),
                        tr_hub(loc, HubStr::Discoverable),
                        "--",
                    );
                    Self::draw_info_banner(
                        scene,
                        shift(Rect::new(cx, y0 + 44, cw, 52)),
                        tr_hub(loc, HubStr::BtNoAdapterTitle),
                        tr_hub(loc, HubStr::BtNoAdapterSub),
                        secondary,
                    );
                } else {
                    Self::draw_toggle_pill(
                        scene,
                        shift(Self::grid_cell_rect(cx, cw, y0, 2, 0, 34, 8)),
                        SettingsTab::Bluetooth.label(loc),
                        self.bt_enabled,
                        accent,
                        ctx.cursor_x,
                        ctx.cursor_y,
                    );
                    Self::draw_toggle_pill(
                        scene,
                        shift(Self::grid_cell_rect(cx, cw, y0, 2, 1, 34, 8)),
                        tr_hub(loc, HubStr::Discoverable),
                        self.bt_enabled && self.bt_discoverable,
                        accent,
                        ctx.cursor_x,
                        ctx.cursor_y,
                    );
                    Self::draw_info_banner(
                        scene,
                        shift(Rect::new(cx, y0 + 44, cw, 44)),
                        self.bt_adapter_title.as_str(),
                        self.bt_adapter_sub.as_str(),
                        accent,
                    );
                    let scan_lbl = if self.bt_scanning {
                        tr_hub(loc, HubStr::BtScanning)
                    } else {
                        tr_hub(loc, HubStr::BtScanNearby)
                    };
                    if self.bt_enabled {
                        Self::draw_choice_row(
                            scene,
                            shift(Rect::new(cx, y0 + 96, cw, 30)),
                            scan_lbl,
                            "HCI 5.3",
                            self.bt_scanning,
                            accent,
                            ctx.cursor_x,
                            ctx.cursor_y,
                        );
                    } else {
                        Self::draw_disabled_pill(
                            scene,
                            shift(Rect::new(cx, y0 + 96, cw, 30)),
                            scan_lbl,
                            "Off",
                        );
                    }

                    if !self.bt_enabled {
                        Self::draw_info_banner(
                            scene,
                            shift(Rect::new(cx, y0 + 134, cw, 50)),
                            tr_hub(loc, HubStr::BtRadioOffTitle),
                            tr_hub(loc, HubStr::BtRadioOffSub),
                            secondary,
                        );
                    } else if self.bt_device_count == 0 {
                        Self::draw_info_banner(
                            scene,
                            shift(Rect::new(cx, y0 + 134, cw, 50)),
                            tr_hub(loc, HubStr::BtNoDevicesTitle),
                            tr_hub(loc, HubStr::BtNoDevicesSub),
                            secondary,
                        );
                    } else {
                        for i in 0..self.bt_device_count {
                            let dev = &self.bt_devices[i];
                            let row_title = &self.bt_row_label_cache[i];
                            let badge = if dev.connected {
                                match dev.profile {
                                    BtProfileKind::AudioSinkA2dp => tr_hub(loc, HubStr::BtA2dpConnected),
                                    BtProfileKind::HidGamepad => tr_hub(loc, HubStr::BtGamepadConnected),
                                    BtProfileKind::HidPeripheral | BtProfileKind::Generic => {
                                        tr_hub(loc, HubStr::BtHidConnected)
                                    }
                                }
                            } else if dev.paired {
                                tr_hub(loc, HubStr::Paired)
                            } else {
                                tr_hub(loc, HubStr::BtPairNow)
                            };
                            Self::draw_choice_row(
                                scene,
                                shift(Self::list_row_rect(cx, cw, y0 + 134, i, 32, 6)),
                                row_title.as_str(),
                                badge,
                                dev.connected,
                                accent,
                                ctx.cursor_x,
                                ctx.cursor_y,
                            );
                        }
                    }
                }
                true
            }
            SettingsTab::AdvancedNetwork => {
                let fwh_r = shift(Rect::new(cx, y0, cw, 18));
                if !fwh_r.is_empty() {
                    scene.text_rgba(
                        fwh_r.x,
                        fwh_r.y,
                        1,
                        clip_str_to_px(tr_hub(loc, HubStr::FwSectionHdr), cw),
                        RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, 238),
                    );
                }
                Self::draw_toggle_pill(
                    scene,
                    shift(Self::grid_cell_rect(cx, cw, y0 + 22, 2, 0, 34, 8)),
                    tr_hub(loc, HubStr::FwMasterToggle),
                    self.fw_enabled,
                    accent,
                    ctx.cursor_x,
                    ctx.cursor_y,
                );
                let stealth_r = shift(Self::grid_cell_rect(cx, cw, y0 + 22, 2, 1, 34, 8));
                if self.fw_enabled {
                    Self::draw_toggle_pill(
                        scene,
                        stealth_r,
                        tr_hub(loc, HubStr::FwStealthToggle),
                        self.fw_stealth_mode,
                        accent,
                        ctx.cursor_x,
                        ctx.cursor_y,
                    );
                } else {
                    Self::draw_disabled_pill(
                        scene,
                        stealth_r,
                        tr_hub(loc, HubStr::FwStealthToggle),
                        "--",
                    );
                }

                let pol_labels = [
                    tr_hub(loc, HubStr::FwPolEstablished),
                    tr_hub(loc, HubStr::FwPolStrictBlock),
                    tr_hub(loc, HubStr::FwPolAllowAll),
                ];
                for (pi, &plbl) in pol_labels.iter().enumerate() {
                    let pr = shift(Self::grid_cell_rect(cx, cw, y0 + 62, 3, pi, 30, 6));
                    if self.fw_enabled {
                        Self::draw_choice_row(
                            scene,
                            pr,
                            plbl,
                            "",
                            self.fw_inbound_policy == (pi as u8),
                            accent,
                            ctx.cursor_x,
                            ctx.cursor_y,
                        );
                    } else {
                        Self::draw_disabled_pill(scene, pr, plbl, "--");
                    }
                }

                let r_hdr = shift(Rect::new(cx, y0 + 98, cw, 18));
                if !r_hdr.is_empty() {
                    scene.text_rgba(
                        r_hdr.x,
                        r_hdr.y,
                        1,
                        clip_str_to_px(tr_hub(loc, HubStr::FwRulesHdr), cw),
                        RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 225),
                    );
                }
                let rule_labels = [
                    tr_hub(loc, HubStr::FwRuleSsh22),
                    tr_hub(loc, HubStr::FwRuleMdns5353),
                    tr_hub(loc, HubStr::FwRuleIpp631),
                    tr_hub(loc, HubStr::FwRuleSync8443),
                ];
                for (ri, &rlbl) in rule_labels.iter().enumerate() {
                    let rr = shift(Self::grid_cell_rect(cx, cw, y0 + 118, 2, ri, 30, 6));
                    if !self.fw_enabled || self.fw_inbound_policy == 1 {
                        Self::draw_disabled_pill(scene, rr, rlbl, "--");
                    } else {
                        let allowed = (self.fw_port_rule_mask & (1u8 << ri)) != 0;
                        Self::draw_toggle_pill(
                            scene,
                            rr,
                            rlbl,
                            allowed,
                            accent,
                            ctx.cursor_x,
                            ctx.cursor_y,
                        );
                    }
                }

                let card_w = cw.saturating_sub(96);
                Self::draw_info_banner(
                    scene,
                    shift(Rect::new(cx, y0 + 192, card_w, 44)),
                    self.fw_status_line1.as_str(),
                    self.fw_status_line2.as_str(),
                    secondary,
                );
                Self::draw_choice_row(
                    scene,
                    shift(Self::adv_net_fw_reset_btn_rect(cx, cw, win_r.y)),
                    tr_hub(loc, HubStr::FwResetStats),
                    "",
                    false,
                    accent,
                    ctx.cursor_x,
                    ctx.cursor_y,
                );

                let st_hdr = shift(Rect::new(cx, y0 + 246, cw, 18));
                if !st_hdr.is_empty() {
                    scene.text_rgba(
                        st_hdr.x,
                        st_hdr.y,
                        1,
                        clip_str_to_px(tr_hub(loc, HubStr::FwStackSectionHdr), cw),
                        RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, 232),
                    );
                }
                let items = [
                    (tr_hub(loc, HubStr::Ipv6DualStack), self.net_ipv6_enabled),
                    (tr_hub(loc, HubStr::HttpProxy), self.net_http_proxy),
                    (tr_hub(loc, HubStr::DialupPppModem), self.ppp_dialup_ready),
                    (tr_hub(loc, HubStr::IrdaObexExchange), self.irda_obex_enabled),
                ];
                for (i, &(lbl, on)) in items.iter().enumerate() {
                    Self::draw_toggle_pill(
                        scene,
                        shift(Self::grid_cell_rect(cx, cw, y0 + 268, 2, i, 34, 8)),
                        lbl,
                        on,
                        accent,
                        ctx.cursor_x,
                        ctx.cursor_y,
                    );
                }
                for (i, &dns) in DNS_PROFILES.iter().enumerate() {
                    Self::draw_choice_row(
                        scene,
                        shift(Self::list_row_rect(cx, cw, y0 + 360, i, 28, 5)),
                        dns,
                        if self.net_dns_idx == i {
                            if !self.net_active_dns_badge.is_empty() {
                                self.net_active_dns_badge.as_str()
                            } else {
                                "DNS"
                            }
                        } else {
                            ""
                        },
                        self.net_dns_idx == i,
                        accent,
                        ctx.cursor_x,
                        ctx.cursor_y,
                    );
                }
                let (p1, p2) = if self.ppp_connected {
                    (self.ppp_status_line1.as_str(), self.ppp_status_line2.as_str())
                } else {
                    (
                        if self.ppp_dialup_ready {
                            tr_hub(loc, HubStr::PppReadyTitle)
                        } else {
                            tr_hub(loc, HubStr::PppDisabledTitle)
                        },
                        tr_hub(loc, HubStr::PppDisconnectedSub),
                    )
                };
                Self::draw_info_banner(
                    scene,
                    shift(Rect::new(cx, y0 + 498, card_w, 44)),
                    p1,
                    p2,
                    secondary,
                );
                Self::draw_choice_row(
                    scene,
                    shift(Self::adv_net_ppp_btn_rect(cx, cw, win_r.y)),
                    if self.ppp_connected {
                        tr_hub(loc, HubStr::HangUp)
                    } else {
                        tr_hub(loc, HubStr::DialIsp)
                    },
                    "",
                    self.ppp_connected,
                    accent,
                    ctx.cursor_x,
                    ctx.cursor_y,
                );
                let (i1, i2) = if self.irda_peer_found {
                    (self.irda_status_line1.as_str(), self.irda_status_line2.as_str())
                } else {
                    (
                        if self.irda_obex_enabled {
                            tr_hub(loc, HubStr::IrdaListeningTitle)
                        } else {
                            tr_hub(loc, HubStr::IrdaDisabledTitle)
                        },
                        tr_hub(loc, HubStr::IrdaNoPeerSub),
                    )
                };
                Self::draw_info_banner(
                    scene,
                    shift(Rect::new(cx, y0 + 550, card_w, 44)),
                    i1,
                    i2,
                    secondary,
                );
                Self::draw_choice_row(
                    scene,
                    shift(Self::adv_net_irda_btn_rect(cx, cw, win_r.y)),
                    tr_hub(loc, HubStr::IrdaScan),
                    "",
                    self.irda_peer_found,
                    accent,
                    ctx.cursor_x,
                    ctx.cursor_y,
                );
                true
            }
            SettingsTab::Vpn => {
                let items = [
                    (tr_hub(loc, HubStr::VpnTunnel), self.vpn_connected),
                    (tr_hub(loc, HubStr::KillSwitch), self.vpn_kill_switch),
                    (tr_hub(loc, HubStr::SplitTunnel), self.vpn_split_tunnel),
                ];
                for (i, &(lbl, on)) in items.iter().enumerate() {
                    Self::draw_toggle_pill(
                        scene,
                        shift(Self::grid_cell_rect(cx, cw, y0, 3, i, 34, 8)),
                        lbl,
                        on,
                        accent,
                        ctx.cursor_x,
                        ctx.cursor_y,
                    );
                }

                let (b_title, b_sub, b_tint) = if self.vpn_connected {
                    (
                        if !self.vpn_banner_title.is_empty() {
                            self.vpn_banner_title.as_str()
                        } else {
                            VPN_PROFILES[self.vpn_profile_idx.min(VPN_PROFILES.len() - 1)]
                        },
                        self.vpn_banner_sub.as_str(),
                        accent,
                    )
                } else if self.vpn_kill_switch {
                    (
                        tr_hub(loc, HubStr::VpnKillSwitchActiveTitle),
                        if !self.vpn_banner_sub.is_empty() {
                            self.vpn_banner_sub.as_str()
                        } else {
                            tr_hub(loc, HubStr::VpnDisconnectedSub)
                        },
                        RgbColor::rgb(0xE0, 0x56, 0x66),
                    )
                } else {
                    (
                        tr_hub(loc, HubStr::VpnDisconnectedTitle),
                        tr_hub(loc, HubStr::VpnDisconnectedSub),
                        secondary,
                    )
                };
                Self::draw_info_banner(
                    scene,
                    shift(Rect::new(cx, y0 + 44, cw, 52)),
                    b_title,
                    b_sub,
                    b_tint,
                );

                let a0_lbl = if self.vpn_connected {
                    tr_hub(loc, HubStr::VpnRekeyBtn)
                } else {
                    tr_hub(loc, HubStr::VpnProbeBtn)
                };
                let a1_lbl = tr_hub(loc, HubStr::VpnResetStatsBtn);
                Self::draw_choice_row(
                    scene,
                    shift(Self::grid_cell_rect(cx, cw, y0 + 104, 2, 0, 30, 8)),
                    a0_lbl,
                    self.vpn_action0_badge.as_str(),
                    self.vpn_connected,
                    accent,
                    ctx.cursor_x,
                    ctx.cursor_y,
                );
                Self::draw_choice_row(
                    scene,
                    shift(Self::grid_cell_rect(cx, cw, y0 + 104, 2, 1, 30, 8)),
                    a1_lbl,
                    self.vpn_action1_badge.as_str(),
                    !self.vpn_connected && self.vpn_kill_switch_blocked > 0,
                    secondary,
                    ctx.cursor_x,
                    ctx.cursor_y,
                );

                for (i, &prof) in VPN_PROFILES.iter().enumerate() {
                    let sel = self.vpn_profile_idx == i;
                    let badge = if sel && self.vpn_connected {
                        tr_hub(loc, HubStr::Connected)
                    } else if sel {
                        tr_hub(loc, HubStr::Selected)
                    } else {
                        tr_hub(loc, HubStr::Standby)
                    };
                    Self::draw_choice_row(
                        scene,
                        shift(Self::list_row_rect(cx, cw, y0 + 142, i, 32, 6)),
                        prof,
                        badge,
                        sel,
                        accent,
                        ctx.cursor_x,
                        ctx.cursor_y,
                    );
                }
                true
            }
            SettingsTab::UiAppearance => {
                let vfx_items = [
                    (tr_hub(loc, HubStr::Animations), ctx.vfx.animations),
                    (tr_hub(loc, HubStr::Translucency), ctx.vfx.translucency),
                    (tr_hub(loc, HubStr::HoverJelly), ctx.vfx.hover_jelly),
                    (tr_hub(loc, HubStr::AmbientShadows), ctx.vfx.ambient_shadows),
                ];
                for (i, &(lbl, on)) in vfx_items.iter().enumerate() {
                    Self::draw_toggle_pill(
                        scene,
                        shift(Self::grid_cell_rect(cx, cw, win_r.y + 114, 2, i, 34, 10)),
                        lbl,
                        on,
                        accent,
                        ctx.cursor_x,
                        ctx.cursor_y,
                    );
                }
                Self::draw_choice_row(
                    scene,
                    shift(Self::grid_cell_rect(cx, cw, win_r.y + 210, 2, 0, 34, 8)),
                    tr_hub(loc, HubStr::DarkTheme),
                    "",
                    ctx.theme.mode == ThemeMode::Dark,
                    accent,
                    ctx.cursor_x,
                    ctx.cursor_y,
                );
                Self::draw_choice_row(
                    scene,
                    shift(Self::grid_cell_rect(cx, cw, win_r.y + 210, 2, 1, 34, 8)),
                    tr_hub(loc, HubStr::LightTheme),
                    "",
                    ctx.theme.mode == ThemeMode::Light,
                    accent,
                    ctx.cursor_x,
                    ctx.cursor_y,
                );
                for (i, &preset) in AccentPreset::ALL.iter().enumerate() {
                    let sw = shift(Self::grid_cell_rect(cx, cw, win_r.y + 256, 6, i, 32, 6));
                    if !sw.is_empty() {
                        scene.rounded_rect(sw, 8, RgbaColor::from_rgb(preset.primary_color(), 238));
                        let sel = ctx.theme.accent == preset;
                        scene.rounded_border(
                            sw,
                            8,
                            if sel { 2 } else { 1 },
                            RgbaColor::from_rgb(
                                if sel { LiberatePalette::PURE_WHITE } else { LiberatePalette::SURFACE_MIST },
                                if sel { 255 } else { 110 },
                            ),
                        );
                    }
                }
                true
            }
            SettingsTab::Wallpaper => {
                let hdr_d = shift(Rect::new(cx, y0, cw, 20));
                if !hdr_d.is_empty() {
                    scene.text_rgba(
                        hdr_d.x,
                        hdr_d.y,
                        1,
                        clip_str_to_px(ctx.theme.desktop_wallpaper_path.as_str(), cw),
                        RgbaColor::from_rgb(secondary, 235),
                    );
                }
                let wp_names = [
                    tr_hub(loc, HubStr::WpAuroraDark),
                    tr_hub(loc, HubStr::WpHarbourNight),
                    tr_hub(loc, HubStr::WpMistPeaks),
                    tr_hub(loc, HubStr::WpSolarLight),
                ];
                for (i, &wp) in DESKTOP_WALLPAPERS.iter().enumerate() {
                    Self::draw_choice_row(
                        scene,
                        shift(Self::grid_cell_rect(cx, cw, y0 + 26, 2, i, 30, 6)),
                        wp_names[i],
                        "",
                        ctx.theme.desktop_wallpaper_path == wp,
                        accent,
                        ctx.cursor_x,
                        ctx.cursor_y,
                    );
                }
                let hdr_l = shift(Rect::new(cx, y0 + 108, cw, 20));
                if !hdr_l.is_empty() {
                    scene.text_rgba(
                        hdr_l.x,
                        hdr_l.y,
                        1,
                        clip_str_to_px(ctx.theme.lock_wallpaper_path.as_str(), cw),
                        RgbaColor::from_rgb(secondary, 235),
                    );
                }
                let lwp_names = [
                    tr_hub(loc, HubStr::LwpHorizon),
                    tr_hub(loc, HubStr::LwpLockAurora),
                    tr_hub(loc, HubStr::LwpMinimal),
                ];
                for (i, &lwp) in LOCK_WALLPAPERS.iter().enumerate() {
                    Self::draw_choice_row(
                        scene,
                        shift(Self::grid_cell_rect(cx, cw, y0 + 132, 3, i, 30, 6)),
                        lwp_names[i],
                        "",
                        ctx.theme.lock_wallpaper_path == lwp,
                        accent,
                        ctx.cursor_x,
                        ctx.cursor_y,
                    );
                }
                let fits = [
                    (WallpaperFit::Fill, tr_hub(loc, HubStr::FitFill)),
                    (WallpaperFit::Fit, tr_hub(loc, HubStr::FitContain)),
                    (WallpaperFit::Stretch, tr_hub(loc, HubStr::FitStretch)),
                    (WallpaperFit::Center, tr_hub(loc, HubStr::FitCenter)),
                ];
                for (i, &(fit, flbl)) in fits.iter().enumerate() {
                    Self::draw_choice_row(
                        scene,
                        shift(Self::grid_cell_rect(cx, cw, y0 + 202, 4, i, 30, 6)),
                        flbl,
                        "",
                        ctx.theme.wallpaper_fit == fit,
                        accent,
                        ctx.cursor_x,
                        ctx.cursor_y,
                    );
                }

                // 批次 X12-B：純 Rust 解碼之 VFS 圖片與動態影片背景獨立選擇區
                let is_hk = matches!(loc, LocaleId::ZhHk);
                let is_zh = matches!(loc, LocaleId::ZhHk | LocaleId::ZhCn);
                let mhdr = shift(Rect::new(cx, y0 + 244, cw, 18));
                if !mhdr.is_empty() {
                    let hdr_txt = if is_hk {
                        "VFS 圖片與動態影片背景（PNG / JPG / GIF / AVI / LBV · 桌面與鎖屏獨立套用）："
                    } else if is_zh {
                        "VFS 图片与动态视频背景（PNG / JPG / GIF / AVI / LBV · 桌面与锁屏独立应用）："
                    } else {
                        "VFS Image & Dynamic Video Wallpapers (Independent Desktop / Lock Screen):"
                    };
                    scene.text_rgba(
                        mhdr.x,
                        mhdr.y,
                        1,
                        clip_str_to_px(hdr_txt, cw),
                        RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, 240),
                    );
                }
                let card_w = cw.saturating_sub(100);
                Self::draw_info_banner(
                    scene,
                    shift(Rect::new(cx, y0 + 266, card_w, 44)),
                    ctx.wallpaper_mgr.status_line1.as_str(),
                    ctx.wallpaper_mgr.status_line2.as_str(),
                    secondary,
                );
                Self::draw_choice_row(
                    scene,
                    shift(Self::wallpaper_rescan_btn_rect(cx, cw, win_r.y)),
                    if is_zh { "掃描 VFS" } else { "Scan VFS" },
                    "",
                    false,
                    accent,
                    ctx.cursor_x,
                    ctx.cursor_y,
                );

                let btn_desk_lbl = if is_zh { "設為桌面" } else { "Desktop" };
                let btn_lock_lbl = if is_zh { "設為鎖屏" } else { "Lock" };
                let lh = line_height_for_scale(1);
                for (row, entry) in ctx.wallpaper_mgr.vfs_catalog.iter().enumerate() {
                    let rr = shift(Self::list_row_rect(cx, cw, y0 + 320, row, 32, 6));
                    if rr.is_empty() || rr.h < 22 {
                        continue;
                    }
                    let is_desk = ctx
                        .wallpaper_mgr
                        .desktop_media
                        .as_ref()
                        .map(|m| m.path.as_str())
                        == Some(entry.path.as_str());
                    let is_lock = ctx
                        .wallpaper_mgr
                        .lock_media
                        .as_ref()
                        .map(|m| m.path.as_str())
                        == Some(entry.path.as_str());

                    scene.rounded_rect(
                        rr,
                        8,
                        if is_desk || is_lock {
                            RgbaColor::rgba(0x21, 0x1A, 0x42, 222)
                        } else {
                            RgbaColor::from_rgb(LiberatePalette::PRIMARY, 196)
                        },
                    );
                    scene.rounded_border(
                        rr,
                        8,
                        1,
                        RgbaColor::from_rgb(
                            if is_desk || is_lock {
                                secondary
                            } else {
                                LiberatePalette::SURFACE_MIST
                            },
                            if is_desk || is_lock { 185 } else { 64 },
                        ),
                    );

                    let badge = entry.kind.badge();
                    let badge_r = Rect::new(rr.x + 8, rr.y + rr.h.saturating_sub(20) / 2, 42, 20);
                    scene.rounded_rect(
                        badge_r,
                        5,
                        if entry.kind.is_motion() {
                            RgbaColor::from_rgb(accent, 230)
                        } else {
                            RgbaColor::rgba(0x2A, 0x24, 0x4A, 225)
                        },
                    );
                    let bw = measure_text_width(badge, 1);
                    scene.text_rgba(
                        badge_r.x + badge_r.w.saturating_sub(bw) / 2,
                        badge_r.y + badge_r.h.saturating_sub(lh) / 2,
                        1,
                        badge,
                        RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 250),
                    );

                    let db = shift(Self::wallpaper_media_desktop_btn_rect(cx, cw, win_r.y, row));
                    let lb = shift(Self::wallpaper_media_lock_btn_rect(cx, cw, win_r.y, row));
                    let name_max = db.x.saturating_sub(badge_r.right() + 14);
                    scene.text_rgba(
                        badge_r.right() + 8,
                        rr.y + rr.h.saturating_sub(lh) / 2,
                        1,
                        clip_str_to_px(entry.name.as_str(), name_max),
                        RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 245),
                    );

                    for &(br, lbl, active) in &[
                        (db, btn_desk_lbl, is_desk),
                        (lb, btn_lock_lbl, is_lock),
                    ] {
                        if br.h < 18 {
                            continue;
                        }
                        let hov = br.contains_point(ctx.cursor_x, ctx.cursor_y);
                        scene.rounded_rect(
                            br,
                            6,
                            if active {
                                RgbaColor::from_rgb(accent, 242)
                            } else if hov {
                                RgbaColor::rgba(0x32, 0x28, 0x5E, 230)
                            } else {
                                RgbaColor::rgba(0x16, 0x12, 0x2E, 220)
                            },
                        );
                        scene.rounded_border(
                            br,
                            6,
                            1,
                            RgbaColor::from_rgb(
                                if active || hov {
                                    secondary
                                } else {
                                    LiberatePalette::SURFACE_MIST
                                },
                                if active { 225 } else { 80 },
                            ),
                        );
                        let lw = measure_text_width(lbl, 1);
                        scene.text_rgba(
                            br.x + br.w.saturating_sub(lw) / 2,
                            br.y + br.h.saturating_sub(lh) / 2,
                            1,
                            lbl,
                            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 250),
                        );
                    }
                }
                true
            }
            SettingsTab::DesktopTaskbar => {
                let is_hk = matches!(loc, LocaleId::ZhHk);
                let is_zh = matches!(loc, LocaleId::ZhHk | LocaleId::ZhCn);
                let items = [
                    (tr_hub(loc, HubStr::TaskbarSearch), ctx.taskbar_search_visible),
                    (tr_hub(loc, HubStr::DesktopIcons), self.desktop_show_system_icons),
                    (tr_hub(loc, HubStr::DesktopWidgets), self.desktop_show_widgets),
                    (tr_hub(loc, HubStr::RecentApps), self.taskbar_show_recents),
                ];
                for (i, &(lbl, on)) in items.iter().enumerate() {
                    Self::draw_toggle_pill(
                        scene,
                        shift(Self::grid_cell_rect(cx, cw, y0, 2, i, 36, 10)),
                        lbl,
                        on,
                        accent,
                        ctx.cursor_x,
                        ctx.cursor_y,
                    );
                }

                // 階段 X13-A：統一 WidgetHost 與開放 .lbw 小工具跨表面掛載中心
                let wh_hdr = shift(Rect::new(cx, y0 + 100, cw, 18));
                if !wh_hdr.is_empty() {
                    let hdr_txt = if is_hk {
                        "統一小工具中心（.lbw + Win11 / Gadget / Android / wdgt / WidgetKit 跨平台掛載）："
                    } else if is_zh {
                        "统一小组件中心（.lbw + Win11 / Gadget / Android / wdgt / WidgetKit 跨平台挂载）："
                    } else {
                        "Unified WidgetHost (.lbw + Win11 / Gadget / Android / wdgt / WidgetKit):"
                    };
                    scene.text_rgba(
                        wh_hdr.x,
                        wh_hdr.y,
                        1,
                        clip_str_to_px(hdr_txt, cw),
                        RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, 240),
                    );
                }
                Self::draw_info_banner(
                    scene,
                    shift(Rect::new(cx, y0 + 122, cw.saturating_sub(100), 44)),
                    ctx.widget_host.status_line1.as_str(),
                    ctx.widget_host.status_line2.as_str(),
                    secondary,
                );
                Self::draw_choice_row(
                    scene,
                    shift(Self::widgets_rescan_btn_rect(cx, cw, win_r.y)),
                    if is_zh { "掃描 VFS" } else { "Scan VFS" },
                    "",
                    false,
                    accent,
                    ctx.cursor_x,
                    ctx.cursor_y,
                );

                let lbl_desk = if is_zh { "桌面" } else { "Desk" };
                let lbl_start = if is_zh { "開始" } else { "Start" };
                let lbl_lock = if is_zh { "鎖屏" } else { "Lock" };
                let lh = line_height_for_scale(1);

                for (row, entry) in ctx
                    .widget_host
                    .registry
                    .iter()
                    .take(MAX_WIDGET_SETTINGS_ROWS)
                    .enumerate()
                {
                    let rr = shift(Self::list_row_rect(cx, cw, y0 + 178, row, 32, 6));
                    if rr.is_empty() || rr.h < 22 {
                        continue;
                    }
                    let on_desk = ctx.widget_host.is_package_pinned_on_desktop(row);
                    let on_start = ctx.widget_host.is_package_on_start_menu(row);
                    let on_lock = ctx.widget_host.is_package_on_lock_screen(row);

                    scene.rounded_rect(rr, 8, RgbaColor::from_rgb(LiberatePalette::PRIMARY, 198));
                    scene.rounded_border(
                        rr,
                        8,
                        1,
                        RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 68),
                    );

                    let badge = entry.def.origin.badge();
                    let bw = measure_text_width(badge, 1);
                    let br_w = (bw + 12).max(46);
                    let br = Rect::new(rr.x + 8, rr.y + rr.h.saturating_sub(20) / 2, br_w, 20);
                    scene.rounded_rect(br, 5, RgbaColor::rgba(0x28, 0x20, 0x4A, 228));
                    scene.text_rgba(
                        br.x + br.w.saturating_sub(bw) / 2,
                        br.y + br.h.saturating_sub(lh) / 2,
                        1,
                        badge,
                        RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, 248),
                    );

                    let b0 = shift(Self::widget_hub_action_btn_rect(cx, cw, win_r.y, row, 0));
                    let b1 = shift(Self::widget_hub_action_btn_rect(cx, cw, win_r.y, row, 1));
                    let b2 = shift(Self::widget_hub_action_btn_rect(cx, cw, win_r.y, row, 2));
                    let b3 = shift(Self::widget_hub_action_btn_rect(cx, cw, win_r.y, row, 3));

                    let title_max = b0.x.saturating_sub(br.right() + 14);
                    scene.text_rgba(
                        br.right() + 8,
                        rr.y + rr.h.saturating_sub(lh) / 2,
                        1,
                        clip_str_to_px(entry.eval.settings_row_label.as_str(), title_max),
                        RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 246),
                    );

                    for &(btn_r, lbl, active) in &[
                        (b0, lbl_desk, on_desk),
                        (b1, lbl_start, on_start),
                        (b2, lbl_lock, on_lock),
                        (b3, "↑", false),
                    ] {
                        if btn_r.h < 18 {
                            continue;
                        }
                        let hov = btn_r.contains_point(ctx.cursor_x, ctx.cursor_y);
                        scene.rounded_rect(
                            btn_r,
                            6,
                            if active {
                                RgbaColor::from_rgb(accent, 240)
                            } else if hov {
                                RgbaColor::rgba(0x32, 0x28, 0x5E, 228)
                            } else {
                                RgbaColor::rgba(0x14, 0x11, 0x2A, 220)
                            },
                        );
                        scene.rounded_border(
                            btn_r,
                            6,
                            1,
                            RgbaColor::from_rgb(
                                if active || hov {
                                    secondary
                                } else {
                                    LiberatePalette::SURFACE_MIST
                                },
                                if active { 225 } else { 78 },
                            ),
                        );
                        let lw = measure_text_width(lbl, 1);
                        scene.text_rgba(
                            btn_r.x + btn_r.w.saturating_sub(lw) / 2,
                            btn_r.y + btn_r.h.saturating_sub(lh) / 2,
                            1,
                            lbl,
                            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 250),
                        );
                    }
                }
                true
            }
            SettingsTab::MenuBar => {
                let items = [
                    (tr_hub(loc, HubStr::Clock24h), ctx.clock_24h),
                    (tr_hub(loc, HubStr::ShowSeconds), ctx.clock_show_seconds),
                    (tr_hub(loc, HubStr::ShowInputSource), self.menubar_show_ime),
                    (tr_hub(loc, HubStr::ControlCenter), self.menubar_show_control_center),
                    (tr_hub(loc, HubStr::AutoHideFullscreen), self.menubar_autohide_fullscreen),
                ];
                for (i, &(lbl, on)) in items.iter().enumerate() {
                    Self::draw_toggle_pill(
                        scene,
                        shift(Self::grid_cell_rect(cx, cw, y0, 2, i, 36, 10)),
                        lbl,
                        on,
                        accent,
                        ctx.cursor_x,
                        ctx.cursor_y,
                    );
                }
                true
            }
            SettingsTab::Displays => {
                let multi = self.display_output_count >= 2;
                let canvas_r = shift(Rect::new(cx, y0, cw, 82));
                if !canvas_r.is_empty() && canvas_r.h >= 24 {
                    scene.rounded_rect(canvas_r, 10, RgbaColor::rgba(0x12, 0x10, 0x24, 220));
                    scene.rounded_border(
                        canvas_r,
                        10,
                        1,
                        RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 78),
                    );
                    let arr_hdr = if multi {
                        tr_hub(loc, HubStr::DispMultiTitleMulti)
                    } else {
                        tr_hub(loc, HubStr::DispMultiTitleSingle)
                    };
                    scene.text_rgba(
                        canvas_r.x + 10,
                        canvas_r.y + 4,
                        1,
                        clip_str_to_px(arr_hdr, canvas_r.w.saturating_sub(20)),
                        RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, 235),
                    );
                    for i in 0..self.display_output_count.min(4) {
                        let tr = shift(Self::display_arrangement_tile_rect(
                            cx,
                            cw,
                            y0,
                            self.display_output_count,
                            i,
                            self.display_multi_mode,
                        ));
                        if tr.is_empty() {
                            continue;
                        }
                        let sel = i == self.display_selected_idx;
                        scene.rounded_rect(
                            tr,
                            7,
                            if sel {
                                RgbaColor::from_rgb(accent, 205)
                            } else {
                                RgbaColor::rgba(0x28, 0x22, 0x48, 210)
                            },
                        );
                        scene.rounded_border(
                            tr,
                            7,
                            if sel { 2 } else { 1 },
                            RgbaColor::from_rgb(
                                if sel { secondary } else { LiberatePalette::SURFACE_MIST },
                                if sel { 245 } else { 120 },
                            ),
                        );
                        let lbl = self.display_tile_labels[i].as_str();
                        let lw = measure_text_width(lbl, 1);
                        let ty = tr.y + tr.h.saturating_sub(line_height_for_scale(1)) / 2;
                        scene.text_rgba(
                            tr.x + tr.w.saturating_sub(lw) / 2,
                            ty,
                            1,
                            clip_str_to_px(lbl, tr.w.saturating_sub(8)),
                            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 250),
                        );
                    }
                }

                let multi_modes = [
                    tr_hub(loc, HubStr::DispExtendRight),
                    tr_hub(loc, HubStr::DispExtendLeft),
                    tr_hub(loc, HubStr::DispMirror),
                ];
                for (i, &mlbl) in multi_modes.iter().enumerate() {
                    let r = shift(Self::grid_cell_rect(cx, cw, y0 + 88, 3, i, 30, 6));
                    if !multi {
                        Self::draw_disabled_pill(scene, r, mlbl, tr_hub(loc, HubStr::DispSingleBadge));
                    } else {
                        Self::draw_choice_row(
                            scene,
                            r,
                            mlbl,
                            "",
                            self.display_multi_mode as usize == i,
                            accent,
                            ctx.cursor_x,
                            ctx.cursor_y,
                        );
                    }
                }

                let shdr_r = shift(Rect::new(cx, y0 + 124, cw, 18));
                if !shdr_r.is_empty() {
                    scene.text_rgba(
                        shdr_r.x,
                        shdr_r.y,
                        1,
                        clip_str_to_px(tr_hub(loc, HubStr::DispUiScaleHdr), cw),
                        RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, 235),
                    );
                }
                let scales = [
                    (1000u16, "100%"),
                    (1250, "125%"),
                    (1500, "150%"),
                    (1750, "175%"),
                    (2000, "200%"),
                ];
                for (i, &(sp, slbl)) in scales.iter().enumerate() {
                    Self::draw_choice_row(
                        scene,
                        shift(Self::grid_cell_rect(cx, cw, y0 + 146, 5, i, 32, 6)),
                        slbl,
                        "",
                        self.display_ui_scale_permille == sp,
                        accent,
                        ctx.cursor_x,
                        ctx.cursor_y,
                    );
                }

                Self::draw_info_banner(
                    scene,
                    shift(Rect::new(cx, y0 + 186, cw, 50)),
                    self.display_spec_title_cache.as_str(),
                    self.display_spec_sub_cache.as_str(),
                    secondary,
                );

                let br_rect = shift(Self::display_brightness_slider_rect(cx, cw, win_r.y));
                if !br_rect.is_empty() && br_rect.h >= 20 {
                    let br_pct = self.display_brightness_pct.clamp(20, 100);
                    let hov = br_rect.contains_point(ctx.cursor_x, ctx.cursor_y);
                    scene.rounded_rect(br_rect, 9, RgbaColor::from_rgb(LiberatePalette::PRIMARY, 206));
                    scene.rounded_border(
                        br_rect,
                        9,
                        1,
                        RgbaColor::from_rgb(
                            if hov { LiberatePalette::SECONDARY } else { LiberatePalette::SURFACE_MIST },
                            if hov { 190 } else { 72 },
                        ),
                    );
                    let track_x = br_rect.x + 12;
                    let track_w = br_rect.w.saturating_sub(24).max(16);
                    let track_y = br_rect.y + br_rect.h / 2 + 4;
                    scene.rounded_rect(
                        Rect::new(track_x, track_y, track_w, 6),
                        3,
                        RgbaColor::rgba(0x10, 0x0E, 0x24, 220),
                    );
                    let fill_w = (track_w * ((br_pct - 20) as u32)) / 80;
                    if fill_w > 0 {
                        scene.rounded_rect(
                            Rect::new(track_x, track_y, fill_w, 6),
                            3,
                            RgbaColor::from_rgb(secondary, 245),
                        );
                    }
                    let knob_x = track_x + fill_w.saturating_sub(7).min(track_w.saturating_sub(14));
                    scene.rounded_rect(
                        Rect::new(knob_x, track_y.saturating_sub(4), 14, 14),
                        7,
                        RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 255),
                    );
                    let pct_lbl = VOLUME_PCT_STRS[(br_pct as usize).min(100)];
                    scene.text_rgba(
                        track_x,
                        br_rect.y + 4,
                        1,
                        tr_hub(loc, HubStr::DispBrightnessLbl),
                        RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 235),
                    );
                    scene.text_rgba(
                        br_rect.right().saturating_sub(measure_text_width(pct_lbl, 1) + 12),
                        br_rect.y + 4,
                        1,
                        pct_lbl,
                        RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 250),
                    );
                }

                let profiles = [
                    tr_hub(loc, HubStr::DispColorProfileSRgb),
                    tr_hub(loc, HubStr::DispColorProfileP3),
                    tr_hub(loc, HubStr::DispColorProfileRec709),
                ];
                for (i, &plbl) in profiles.iter().enumerate() {
                    Self::draw_choice_row(
                        scene,
                        shift(Self::grid_cell_rect(cx, cw, y0 + 290, 3, i, 30, 6)),
                        plbl,
                        "",
                        self.display_color_profile_idx == i,
                        accent,
                        ctx.cursor_x,
                        ctx.cursor_y,
                    );
                }

                Self::draw_toggle_pill(
                    scene,
                    shift(Self::grid_cell_rect(cx, cw, y0 + 328, 2, 0, 34, 8)),
                    tr_hub(loc, HubStr::NightShift),
                    self.display_night_shift,
                    accent,
                    ctx.cursor_x,
                    ctx.cursor_y,
                );
                Self::draw_toggle_pill(
                    scene,
                    shift(Self::grid_cell_rect(cx, cw, y0 + 328, 2, 1, 34, 8)),
                    tr_hub(loc, HubStr::Vsync60),
                    self.display_vsync,
                    accent,
                    ctx.cursor_x,
                    ctx.cursor_y,
                );
                let warmths = [
                    tr_hub(loc, HubStr::WarmSoft),
                    tr_hub(loc, HubStr::WarmBalanced),
                    tr_hub(loc, HubStr::WarmDeep),
                ];
                for (i, &wlbl) in warmths.iter().enumerate() {
                    Self::draw_choice_row(
                        scene,
                        shift(Self::grid_cell_rect(cx, cw, y0 + 370, 3, i, 28, 6)),
                        wlbl,
                        "",
                        self.display_warmth_idx == i,
                        accent,
                        ctx.cursor_x,
                        ctx.cursor_y,
                    );
                }

                let hhdr_r = shift(Rect::new(cx, y0 + 404, cw, 18));
                if !hhdr_r.is_empty() {
                    scene.text_rgba(
                        hhdr_r.x,
                        hhdr_r.y,
                        1,
                        clip_str_to_px(tr_hub(loc, HubStr::DispHwCapsHdr), cw),
                        RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, 230),
                    );
                }
                let sel_idx = self.display_selected_idx.min(self.display_output_count.saturating_sub(1));
                let cur_d = &self.display_outputs[sel_idx];
                let hw_caps: [(&str, bool, bool); 4] = [
                    (tr_hub(loc, HubStr::DispAutoBrightness), cur_d.supports_auto_brightness, self.display_auto_brightness),
                    (tr_hub(loc, HubStr::DispDynamicRefreshVrr), cur_d.supports_vrr, self.display_vrr_enabled),
                    (tr_hub(loc, HubStr::DispHdr10Bit), cur_d.supports_10bit_hdr, self.display_hdr10_enabled),
                    (tr_hub(loc, HubStr::DispRefresh120Hz), cur_d.supports_120hz, self.display_120hz_enabled),
                ];
                let unsup_badge = tr_hub(loc, HubStr::DispUnsupportedBadge);
                let mut any_unsupported = false;
                for (i, &(lbl, supported, on)) in hw_caps.iter().enumerate() {
                    let r = shift(Self::grid_cell_rect(cx, cw, y0 + 424, 2, i, 32, 8));
                    if !supported {
                        any_unsupported = true;
                        Self::draw_disabled_pill(scene, r, lbl, unsup_badge);
                    } else {
                        Self::draw_toggle_pill(
                            scene,
                            r,
                            lbl,
                            on,
                            accent,
                            ctx.cursor_x,
                            ctx.cursor_y,
                        );
                    }
                }
                if any_unsupported {
                    Self::draw_info_banner(
                        scene,
                        shift(Rect::new(cx, y0 + 502, cw, 52)),
                        tr_hub(loc, HubStr::DispUnsupportedBannerTitle),
                        tr_hub(loc, HubStr::DispUnsupportedBannerSub),
                        secondary,
                    );
                }
                true
            }
            SettingsTab::Accessibility => {
                let is_hk = matches!(loc, LocaleId::ZhHk);
                let is_zh = matches!(loc, LocaleId::ZhHk | LocaleId::ZhCn);

                // =============================================================
                // 分組一：視覺輔助 (Vision)
                // =============================================================
                let hdr_vision = match loc {
                    LocaleId::ZhHk => "視覺輔助 · 螢幕朗讀、縮放、文字比例、色彩與對比",
                    LocaleId::ZhCn => "视觉辅助 · 屏幕朗读、缩放、文字比例、色彩与对比",
                    LocaleId::JaJp => "視覚サポート · 画面読み上げ・ズーム・文字サイズ・色彩",
                    LocaleId::KoKr => "시각 지원 · 화면 읽기 · 확대/축소 · 텍스트 크기 · 색상",
                    LocaleId::EnUs => "Vision · Screen Reader, Zoom, Text Size, Color & Contrast",
                };
                Self::draw_a11y_section_header(scene, &shift, cx, cw, y0, hdr_vision, secondary);

                Self::draw_a11y_explained_toggle(
                    scene,
                    &shift,
                    Self::a11y_toggle_card_rect(cx, cw, y0, Self::A11Y_Y_VISION_VOICEOVER),
                    tr_hub(loc, HubStr::VoiceOver),
                    if is_hk {
                        "為焦點視窗與控制項顯示即時語音字幕列及高可見度焦點框"
                    } else if is_zh {
                        "为焦点窗口与控件显示即时语音字幕栏及高可见度焦点框"
                    } else {
                        "Show live spoken caption bar and focus highlight for active controls"
                    },
                    ctx.a11y.voiceover_enabled,
                    loc,
                    accent,
                    ctx.cursor_x,
                    ctx.cursor_y,
                );

                let zoom_idx = match ctx.a11y.zoom_permille {
                    0..=1249 => 0,
                    1250..=1749 => 1,
                    1750..=2499 => 2,
                    _ => 3,
                };
                let zoom_segs: [&str; 4] = if is_zh {
                    ["100% 關閉", "150%", "200%", "300%"]
                } else {
                    ["100% Off", "150%", "200%", "300%"]
                };
                Self::draw_a11y_segmented_card(
                    scene,
                    &shift,
                    cx,
                    cw,
                    y0 + Self::A11Y_Y_VISION_ZOOM,
                    72,
                    42,
                    if is_hk {
                        "螢幕縮放倍率（焦點放大鏡）"
                    } else if is_zh {
                        "屏幕缩放倍率（焦点放大镜）"
                    } else {
                        "Screen Zoom (Pointer Magnifier)"
                    },
                    if is_hk {
                        "以滑鼠指標為中心即時放大畫面細節，獨立於顯示器邏輯 DPI 縮放"
                    } else if is_zh {
                        "以鼠标指针为中心即时放大画面细节，独立于显示器逻辑 DPI 缩放"
                    } else {
                        "Magnify screen details around pointer (independent of display DPI)"
                    },
                    None,
                    &zoom_segs,
                    zoom_idx,
                    accent,
                    secondary,
                    ctx.cursor_x,
                    ctx.cursor_y,
                );

                let ts_idx = match ctx.a11y.text_scale_permille {
                    0..=1074 => 0,
                    1075..=1224 => 1,
                    1225..=1399 => 2,
                    _ => 3,
                };
                let ts_segs: [&str; 4] = if is_zh {
                    ["100% 標準", "115% 適中", "130% 偏大", "150% 特大"]
                } else {
                    ["100% Default", "115%", "130% Large", "150% Max"]
                };
                Self::draw_a11y_segmented_card(
                    scene,
                    &shift,
                    cx,
                    cw,
                    y0 + Self::A11Y_Y_VISION_TEXT_SCALE,
                    72,
                    42,
                    if is_hk {
                        "動態文字比例"
                    } else if is_zh {
                        "动态文字比例"
                    } else {
                        "Dynamic Text Size"
                    },
                    if is_hk {
                        "原生放大系統介面 OpenType 字級，同時保留完整桌面視窗排版空間"
                    } else if is_zh {
                        "原生放大系统界面 OpenType 字号，同时保留完整桌面窗口排版空间"
                    } else {
                        "Scale system OpenType font size without shrinking window workspace"
                    },
                    None,
                    &ts_segs,
                    ts_idx,
                    accent,
                    secondary,
                    ctx.cursor_x,
                    ctx.cursor_y,
                );

                let cf_idx = ctx.a11y.color_filter as usize;
                let cf_segs: [&str; 5] = match loc {
                    LocaleId::ZhHk | LocaleId::ZhCn => ["關閉", "灰階", "紅色弱", "綠色弱", "藍黃弱"],
                    LocaleId::JaJp => ["オフ", "白黒", "1型色覚", "2型色覚", "3型色覚"],
                    LocaleId::KoKr => ["끔", "흑백", "적색약", "녹색약", "청황색약"],
                    LocaleId::EnUs => ["Off", "Gray", "Protan", "Deutan", "Tritan"],
                };
                Self::draw_a11y_segmented_card(
                    scene,
                    &shift,
                    cx,
                    cw,
                    y0 + Self::A11Y_Y_VISION_COLOR_FILTER,
                    72,
                    42,
                    if is_hk {
                        "色彩濾鏡"
                    } else if is_zh {
                        "色彩滤镜"
                    } else {
                        "Color Filters"
                    },
                    if is_hk {
                        "套用全螢幕色彩補償矩陣，協助色覺辨識差異或低干擾灰階閱讀"
                    } else if is_zh {
                        "应用全屏幕色彩补偿矩阵，协助色觉辨识差异或低干扰灰阶阅读"
                    } else {
                        "Apply full-screen color compensation matrix for color vision needs"
                    },
                    None,
                    &cf_segs,
                    cf_idx.min(4),
                    accent,
                    secondary,
                    ctx.cursor_x,
                    ctx.cursor_y,
                );

                Self::draw_a11y_explained_toggle(
                    scene,
                    &shift,
                    Self::a11y_toggle_card_rect(cx, cw, y0, Self::A11Y_Y_VISION_HIGH_CONTRAST),
                    tr_hub(loc, HubStr::HighContrast),
                    if is_hk {
                        "強化視窗邊框、分隔線與文字明暗對比，提升低視力環境辨識度"
                    } else if is_zh {
                        "强化窗口边框、分隔线与文字明暗对比，提升低视力环境辨识度"
                    } else {
                        "Increase contrast between text, borders, and surface backgrounds"
                    },
                    ctx.a11y.high_contrast,
                    loc,
                    accent,
                    ctx.cursor_x,
                    ctx.cursor_y,
                );
                Self::draw_a11y_explained_toggle(
                    scene,
                    &shift,
                    Self::a11y_toggle_card_rect(cx, cw, y0, Self::A11Y_Y_VISION_INVERT),
                    tr_hub(loc, HubStr::InvertColors),
                    if is_hk {
                        "反轉螢幕明暗與 RGB 色版，減輕白底強光眩光並輔助畏光閱讀"
                    } else if is_zh {
                        "反转屏幕明暗与 RGB 通道，减轻白底强光眩光并辅助畏光阅读"
                    } else {
                        "Invert display luminance and RGB channels to reduce bright glare"
                    },
                    ctx.a11y.invert_colors,
                    loc,
                    accent,
                    ctx.cursor_x,
                    ctx.cursor_y,
                );
                Self::draw_a11y_explained_toggle(
                    scene,
                    &shift,
                    Self::a11y_toggle_card_rect(cx, cw, y0, Self::A11Y_Y_VISION_REDUCE_MOTION),
                    tr_hub(loc, HubStr::ReduceMotion),
                    if is_hk {
                        "停用視窗彈簧過渡與果凍懸浮形變動畫，減少視覺晃動與暈眩感"
                    } else if is_zh {
                        "停用窗口弹簧过渡与果冻悬浮形变动画，减少视觉晃动与晕眩感"
                    } else {
                        "Disable spring window transitions and jelly hover motion effects"
                    },
                    ctx.a11y.reduce_motion,
                    loc,
                    accent,
                    ctx.cursor_x,
                    ctx.cursor_y,
                );
                Self::draw_a11y_explained_toggle(
                    scene,
                    &shift,
                    Self::a11y_toggle_card_rect(cx, cw, y0, Self::A11Y_Y_VISION_REDUCE_TRANSP),
                    tr_hub(loc, HubStr::ReduceTransparency),
                    if is_hk {
                        "將半透明毛玻璃面板改為實色背景，讓文字筆畫邊緣更清晰銳利"
                    } else if is_zh {
                        "将半透明毛玻璃面板改为实色背景，让文字笔画边缘更清晰锐利"
                    } else {
                        "Replace translucent acrylic surfaces with solid high-clarity fills"
                    },
                    ctx.a11y.reduce_transparency,
                    loc,
                    accent,
                    ctx.cursor_x,
                    ctx.cursor_y,
                );

                // =============================================================
                // 分組二：聽覺輔助 (Hearing)
                // =============================================================
                let hdr_hearing = match loc {
                    LocaleId::ZhHk => "聽覺輔助 · 視覺閃爍警示與單聲道音訊合併",
                    LocaleId::ZhCn => "听觉辅助 · 视觉闪烁警示与单声道音频合并",
                    LocaleId::JaJp => "聴覚サポート · 画面点滅通知・モノラルオーディオ",
                    LocaleId::KoKr => "청각 지원 · 알림 시 화면 깜빡임 · 모노 오디오",
                    LocaleId::EnUs => "Hearing · Visual Alert Flash & Stereo-to-Mono Audio",
                };
                Self::draw_a11y_section_header(scene, &shift, cx, cw, y0 + 522, hdr_hearing, secondary);

                Self::draw_a11y_explained_toggle(
                    scene,
                    &shift,
                    Self::a11y_toggle_card_rect(cx, cw, y0, Self::A11Y_Y_HEARING_FLASH),
                    tr_hub(loc, HubStr::FlashOnAlert),
                    if is_hk {
                        "當系統發出警示或通知音效時同步柔和閃爍畫面，避免遺漏重要提示"
                    } else if is_zh {
                        "当系统发出警示或通知音效时同步柔和闪烁画面，避免遗漏重要提示"
                    } else {
                        "Flash the display gently whenever an alert notification sound plays"
                    },
                    ctx.a11y.screen_flash_on_alert,
                    loc,
                    accent,
                    ctx.cursor_x,
                    ctx.cursor_y,
                );
                Self::draw_a11y_explained_toggle(
                    scene,
                    &shift,
                    Self::a11y_toggle_card_rect(cx, cw, y0, Self::A11Y_Y_HEARING_MONO),
                    if is_hk {
                        "單聲道音訊合併"
                    } else if is_zh {
                        "单声道音频合并"
                    } else {
                        "Mono Audio"
                    },
                    if is_hk {
                        "將左右立體聲道混合後等量輸出至雙耳，確保單耳聆聽不遺漏聲道細節"
                    } else if is_zh {
                        "将左右立体声道混合后等量输出至双耳，确保单耳聆听不遗漏声道细节"
                    } else {
                        "Combine left and right stereo channels equally into both speakers"
                    },
                    self.sound_mono_audio,
                    loc,
                    accent,
                    ctx.cursor_x,
                    ctx.cursor_y,
                );

                // =============================================================
                // 分組三：動作與互動 (Motor & Interaction)
                // =============================================================
                let hdr_motor = match loc {
                    LocaleId::ZhHk => "動作與互動 · 指標尺寸、輔助觸控與鍵盤輸入防誤觸",
                    LocaleId::ZhCn => "动作与交互 · 指针尺寸、辅助触控与键盘输入防误触",
                    LocaleId::JaJp => "身体機能と操作 · ポインタサイズ・AssistiveTouch・キー補助",
                    LocaleId::KoKr => "운동 및 상호작용 · 포인터 크기 · 보조 터치 · 키보드 보조",
                    LocaleId::EnUs => "Motor & Interaction · Pointer Size, AssistiveTouch & Keys",
                };
                Self::draw_a11y_section_header(scene, &shift, cx, cw, y0 + 654, hdr_motor, secondary);

                let cur_idx = match ctx.a11y.cursor_scale_permille {
                    0..=1249 => 0,
                    1250..=1749 => 1,
                    1750..=2249 => 2,
                    _ => 3,
                };
                let cur_segs: [&str; 4] = if is_zh {
                    ["1.0x 標準", "1.5x 偏大", "2.0x 特大", "2.5x 最大"]
                } else {
                    ["1.0x Normal", "1.5x Large", "2.0x XL", "2.5x Max"]
                };
                Self::draw_a11y_segmented_card(
                    scene,
                    &shift,
                    cx,
                    cw,
                    y0 + Self::A11Y_Y_MOTOR_CURSOR,
                    72,
                    42,
                    if is_hk {
                        "指標大小"
                    } else if is_zh {
                        "指针大小"
                    } else {
                        "Pointer Size"
                    },
                    if is_hk {
                        "放大滑鼠游標尺寸與高對比描邊，於高解像度或多視窗畫面更易追蹤"
                    } else if is_zh {
                        "放大鼠标光标尺寸与高对比描边，于高分辨率或多窗口画面更易追踪"
                    } else {
                        "Enlarge cursor size and outline for effortless tracking on screen"
                    },
                    None,
                    &cur_segs,
                    cur_idx,
                    accent,
                    secondary,
                    ctx.cursor_x,
                    ctx.cursor_y,
                );

                Self::draw_a11y_explained_toggle(
                    scene,
                    &shift,
                    Self::a11y_toggle_card_rect(cx, cw, y0, Self::A11Y_Y_MOTOR_ASSISTIVE),
                    tr_hub(loc, HubStr::AssistiveTouch),
                    if is_hk {
                        "於畫面顯示可拖曳懸浮輔助球，單手一鍵呼叫開始選單、控制中心與鎖屏"
                    } else if is_zh {
                        "于画面显示可拖拽悬浮辅助球，单手一键呼叫开始菜单、控制中心与锁屏"
                    } else {
                        "Show draggable floating orb for single-tap system and lock actions"
                    },
                    ctx.a11y.assistive_touch_enabled,
                    loc,
                    accent,
                    ctx.cursor_x,
                    ctx.cursor_y,
                );
                Self::draw_a11y_explained_toggle(
                    scene,
                    &shift,
                    Self::a11y_toggle_card_rect(cx, cw, y0, Self::A11Y_Y_MOTOR_STICKY),
                    tr_hub(loc, HubStr::StickyKeys),
                    if is_hk {
                        "允許依序單指按下 Shift / Ctrl / Alt 組合快捷鍵，無需同時按住多鍵"
                    } else if is_zh {
                        "允许依序单指按下 Shift / Ctrl / Alt 组合快捷键，无需同时按住多键"
                    } else {
                        "Press Shift, Ctrl, or Alt sequentially instead of holding chords"
                    },
                    ctx.a11y.sticky_keys_enabled,
                    loc,
                    accent,
                    ctx.cursor_x,
                    ctx.cursor_y,
                );

                let sk_idx = match ctx.a11y.slow_keys_delay_ms {
                    0..=224 => 0,
                    225..=399 => 1,
                    400..=649 => 2,
                    _ => 3,
                };
                let sk_segs: [&str; 4] = if is_zh {
                    ["150 ms 短", "300 ms 中", "500 ms 長", "800 ms 特長"]
                } else {
                    ["150 ms Short", "300 ms Med", "500 ms Long", "800 ms Max"]
                };
                Self::draw_a11y_segmented_card(
                    scene,
                    &shift,
                    cx,
                    cw,
                    y0 + Self::A11Y_Y_MOTOR_SLOW_KEYS,
                    78,
                    46,
                    tr_hub(loc, HubStr::SlowKeys),
                    if is_hk {
                        "設定按鍵需持續按住多久才觸發輸入，有效過濾手部震顫或短暫誤觸"
                    } else if is_zh {
                        "设置按键需持续按住多久才触发输入，有效过滤手部震颤或短暂误触"
                    } else {
                        "Require keys to be held for the selected delay to filter tremors"
                    },
                    Some((ctx.a11y.slow_keys_enabled, loc)),
                    &sk_segs,
                    sk_idx,
                    accent,
                    secondary,
                    ctx.cursor_x,
                    ctx.cursor_y,
                );

                Self::draw_a11y_explained_toggle(
                    scene,
                    &shift,
                    Self::a11y_toggle_card_rect(cx, cw, y0, Self::A11Y_Y_MOTOR_MOUSE_KEYS),
                    tr_hub(loc, HubStr::MouseKeys),
                    if is_hk {
                        "使用數字鍵盤 (1-9) 八方向精準移動游標，並以數字 5 鍵模擬滑鼠左鍵點擊"
                    } else if is_zh {
                        "使用数字键盘 (1-9) 八方向精准移动光标，并以数字 5 键模拟鼠标左键点击"
                    } else {
                        "Move pointer in 8 directions with Numpad 1-9 and click with Numpad 5"
                    },
                    ctx.a11y.mouse_keys_enabled,
                    loc,
                    accent,
                    ctx.cursor_x,
                    ctx.cursor_y,
                );
                true
            }
            SettingsTab::Search => {
                let items = [
                    (tr_hub(loc, HubStr::IndexApps), self.search_include_apps),
                    (tr_hub(loc, HubStr::IndexSettings), self.search_include_settings),
                    (tr_hub(loc, HubStr::IndexDesktop), self.search_include_desktop),
                    (tr_hub(loc, HubStr::IndexVfsFiles), self.search_include_files),
                    (tr_hub(loc, HubStr::RecentSuggestions), self.search_recent_suggestions),
                ];
                for (i, &(lbl, on)) in items.iter().enumerate() {
                    Self::draw_toggle_pill(
                        scene,
                        shift(Self::grid_cell_rect(cx, cw, y0, 2, i, 36, 10)),
                        lbl,
                        on,
                        accent,
                        ctx.cursor_x,
                        ctx.cursor_y,
                    );
                }
                true
            }
            SettingsTab::Notifications => {
                let items = [
                    (tr_hub(loc, HubStr::AlertBanners), self.notif_banners_enabled),
                    (tr_hub(loc, HubStr::LockScreenPreviews), self.notif_show_on_lock),
                    (tr_hub(loc, HubStr::NotifSound), self.notif_sound_enabled),
                    (tr_hub(loc, HubStr::AppIconBadges), self.notif_app_badges),
                ];
                for (i, &(lbl, on)) in items.iter().enumerate() {
                    Self::draw_toggle_pill(
                        scene,
                        shift(Self::grid_cell_rect(cx, cw, y0, 2, i, 34, 8)),
                        lbl,
                        on,
                        accent,
                        ctx.cursor_x,
                        ctx.cursor_y,
                    );
                }
                let apps = [
                    tr_hub(loc, HubStr::AppFiles),
                    tr_hub(loc, HubStr::AppTerminal),
                    tr_hub(loc, HubStr::AppSecurity),
                    tr_hub(loc, HubStr::AppSandboxed),
                ];
                for (i, &app_lbl) in apps.iter().enumerate() {
                    let on = (self.notif_app_mask & (1u8 << i)) != 0;
                    Self::draw_choice_row(
                        scene,
                        shift(Self::list_row_rect(cx, cw, y0 + 104, i, 30, 6)),
                        app_lbl,
                        if on { tr_hub(loc, HubStr::Allowed) } else { tr_hub(loc, HubStr::Muted) },
                        on,
                        accent,
                        ctx.cursor_x,
                        ctx.cursor_y,
                    );
                }
                true
            }
            SettingsTab::Sound => {
                let has_audio = self.audio_output_count > 0;
                let eff_pct = if !has_audio || self.sound_muted { 0u8 } else { self.sound_volume_pct.min(100) };
                let s_rect = shift(Self::sound_volume_slider_rect(cx, cw, win_r.y));
                if !s_rect.is_empty() && s_rect.h >= 20 {
                    if !has_audio {
                        Self::draw_disabled_pill(
                            scene,
                            s_rect,
                            tr_hub(loc, HubStr::MasterVolume),
                            tr_hub(loc, HubStr::NoAudioBadge),
                        );
                    } else {
                        let hov = s_rect.contains_point(ctx.cursor_x, ctx.cursor_y);
                        scene.rounded_rect(s_rect, 9, RgbaColor::from_rgb(LiberatePalette::PRIMARY, 206));
                        scene.rounded_border(
                            s_rect,
                            9,
                            1,
                            RgbaColor::from_rgb(
                                if hov { LiberatePalette::SECONDARY } else { LiberatePalette::SURFACE_MIST },
                                if hov { 190 } else { 72 },
                            ),
                        );
                        let track_x = s_rect.x + 12;
                        let track_w = s_rect.w.saturating_sub(24).max(16);
                        let track_y = s_rect.y + s_rect.h / 2 + 4;
                        let track = Rect::new(track_x, track_y, track_w, 6);
                        scene.rounded_rect(track, 3, RgbaColor::rgba(0x10, 0x0E, 0x24, 220));
                        let fill_w = (track_w * (eff_pct as u32)) / 100;
                        if fill_w > 0 {
                            scene.rounded_rect(
                                Rect::new(track_x, track_y, fill_w, 6),
                                3,
                                RgbaColor::from_rgb(accent, 245),
                            );
                        }
                        let knob_x = track_x + fill_w.saturating_sub(7).min(track_w.saturating_sub(14));
                        scene.rounded_rect(
                            Rect::new(knob_x, track_y.saturating_sub(4), 14, 14),
                            7,
                            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 255),
                        );
                        let pct_lbl = VOLUME_PCT_STRS[(eff_pct as usize).min(100)];
                        scene.text_rgba(
                            track_x,
                            s_rect.y + 4,
                            1,
                            tr_hub(loc, HubStr::MasterVolume),
                            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 235),
                        );
                        scene.text_rgba(
                            s_rect.right().saturating_sub(measure_text_width(pct_lbl, 1) + 12),
                            s_rect.y + 4,
                            1,
                            pct_lbl,
                            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 250),
                        );
                    }
                }
                let t_rect = shift(Self::sound_test_tone_rect(cx, cw, win_r.y));
                if !has_audio {
                    Self::draw_disabled_pill(
                        scene,
                        t_rect,
                        tr_hub(loc, HubStr::TestTone),
                        tr_hub(loc, HubStr::NoAudioBadge),
                    );
                } else {
                    Self::draw_choice_row(
                        scene,
                        t_rect,
                        tr_hub(loc, HubStr::TestTone),
                        "",
                        !self.sound_muted,
                        accent,
                        ctx.cursor_x,
                        ctx.cursor_y,
                    );
                }
                let items = [
                    (tr_hub(loc, HubStr::MuteOutput), self.sound_muted),
                    (tr_hub(loc, HubStr::MuteMic), self.mic_muted),
                    (tr_hub(loc, HubStr::AlertEffects), self.sound_alert_sfx),
                    (tr_hub(loc, HubStr::MonoAudio), self.sound_mono_audio),
                ];
                for (i, &(lbl, on)) in items.iter().enumerate() {
                    let r = shift(Self::grid_cell_rect(cx, cw, y0 + 48, 2, i, 34, 8));
                    if !has_audio {
                        Self::draw_disabled_pill(scene, r, lbl, "--");
                    } else {
                        Self::draw_toggle_pill(
                            scene,
                            r,
                            lbl,
                            on,
                            accent,
                            ctx.cursor_x,
                            ctx.cursor_y,
                        );
                    }
                }
                if self.audio_output_count == 0 {
                    Self::draw_info_banner(
                        scene,
                        shift(Rect::new(cx, y0 + 148, cw, 54)),
                        tr_hub(loc, HubStr::NoAudioOutputTitle),
                        tr_hub(loc, HubStr::NoAudioOutputSub),
                        secondary,
                    );
                } else {
                    for i in 0..self.audio_output_count {
                        let dev = &self.audio_output_devices[i];
                        let sel = self.sound_output_idx == i;
                        let kind_lbl = match dev.kind {
                            AudioDeviceKind::VirtioSoundPci => tr_hub(loc, HubStr::AudioKindVirtio),
                            AudioDeviceKind::IntelHda => tr_hub(loc, HubStr::AudioKindHda),
                            AudioDeviceKind::BluetoothA2dp => tr_hub(loc, HubStr::AudioKindBtA2dp),
                            AudioDeviceKind::DisplayPortAudio => tr_hub(loc, HubStr::AudioKindDp),
                            AudioDeviceKind::PcSpeakerBeep => tr_hub(loc, HubStr::AudioKindBeep),
                            AudioDeviceKind::NoneDetected => "",
                        };
                        let badge = if sel { tr_hub(loc, HubStr::Active) } else { kind_lbl };
                        Self::draw_choice_row(
                            scene,
                            shift(Self::list_row_rect(cx, cw, y0 + 148, i, 30, 6)),
                            dev.name.as_str(),
                            badge,
                            sel,
                            accent,
                            ctx.cursor_x,
                            ctx.cursor_y,
                        );
                    }
                }
                true
            }
            SettingsTab::FocusMode => {
                let items = [
                    (tr_hub(loc, HubStr::DoNotDisturb), ctx.dnd_enabled),
                    (tr_hub(loc, HubStr::AllowCritical), self.focus_allow_critical),
                    (tr_hub(loc, HubStr::AllowRepeated), self.focus_allow_repeated),
                    (tr_hub(loc, HubStr::ShareFocus), self.focus_share_across_devices),
                    (tr_hub(loc, HubStr::AutoOnFullscreen), self.focus_auto_fullscreen),
                ];
                for (i, &(lbl, on)) in items.iter().enumerate() {
                    Self::draw_toggle_pill(
                        scene,
                        shift(Self::grid_cell_rect(cx, cw, y0, 2, i, 34, 8)),
                        lbl,
                        on,
                        accent,
                        ctx.cursor_x,
                        ctx.cursor_y,
                    );
                }
                let focus_labels = [
                    tr_hub(loc, HubStr::FocusDnd),
                    tr_hub(loc, HubStr::FocusWork),
                    tr_hub(loc, HubStr::FocusPersonal),
                    tr_hub(loc, HubStr::FocusSleep),
                ];
                for (i, &fp) in focus_labels.iter().enumerate() {
                    Self::draw_choice_row(
                        scene,
                        shift(Self::grid_cell_rect(cx, cw, y0 + 142, 2, i, 32, 6)),
                        fp,
                        "",
                        self.focus_profile_idx == i,
                        accent,
                        ctx.cursor_x,
                        ctx.cursor_y,
                    );
                }
                true
            }
            SettingsTab::ScreenTime => {
                Self::draw_toggle_pill(
                    scene,
                    shift(Self::grid_cell_rect(cx, cw, y0, 2, 0, 34, 8)),
                    tr_hub(loc, HubStr::TrackScreenTime),
                    self.screen_time_enabled,
                    accent,
                    ctx.cursor_x,
                    ctx.cursor_y,
                );
                Self::draw_toggle_pill(
                    scene,
                    shift(Self::grid_cell_rect(cx, cw, y0, 2, 1, 34, 8)),
                    tr_hub(loc, HubStr::ScheduledDowntime),
                    self.screen_time_downtime,
                    accent,
                    ctx.cursor_x,
                    ctx.cursor_y,
                );
                let lim_lbl = match self.screen_time_limit_idx {
                    1 => tr_hub(loc, HubStr::DailyLimit2h),
                    2 => tr_hub(loc, HubStr::DailyLimit4h),
                    3 => tr_hub(loc, HubStr::DailyLimit8h),
                    _ => tr_hub(loc, HubStr::DailyLimitOff),
                };
                Self::draw_choice_row(
                    scene,
                    shift(Self::grid_cell_rect(cx, cw, y0 + 44, 2, 0, 32, 8)),
                    lim_lbl,
                    "",
                    self.screen_time_limit_idx > 0,
                    accent,
                    ctx.cursor_x,
                    ctx.cursor_y,
                );
                Self::draw_choice_row(
                    scene,
                    shift(Self::grid_cell_rect(cx, cw, y0 + 44, 2, 1, 32, 8)),
                    tr_hub(loc, HubStr::ResetToday),
                    "",
                    false,
                    accent,
                    ctx.cursor_x,
                    ctx.cursor_y,
                );
                Self::draw_info_banner(
                    scene,
                    shift(Rect::new(cx, y0 + 88, cw, 44)),
                    self.screen_time_summary_cache.as_str(),
                    tr_hub(loc, HubStr::ScreenTimeSub),
                    secondary,
                );
                for i in 0..6usize {
                    let active = self.screen_time_app_ms[i] > 0;
                    Self::draw_choice_row(
                        scene,
                        shift(Self::grid_cell_rect(cx, cw, y0 + 142, 2, i, 28, 6)),
                        self.screen_time_row_cache[i].as_str(),
                        "",
                        active,
                        accent,
                        ctx.cursor_x,
                        ctx.cursor_y,
                    );
                }
                true
            }
            SettingsTab::LockScreen => {
                let items = [
                    (tr_hub(loc, HubStr::SlideUnlockCurtain), ctx.slide_curtain_enabled),
                    (tr_hub(loc, HubStr::TabletPowerShade), self.lock_tablet_power_curtain),
                    (tr_hub(loc, HubStr::ShowLockClock), self.lock_show_clock),
                    (tr_hub(loc, HubStr::ShowLockWidgets), self.lock_show_media),
                ];
                for (i, &(lbl, on)) in items.iter().enumerate() {
                    Self::draw_toggle_pill(
                        scene,
                        shift(Self::grid_cell_rect(cx, cw, y0, 2, i, 34, 8)),
                        lbl,
                        on,
                        accent,
                        ctx.cursor_x,
                        ctx.cursor_y,
                    );
                }
                let timeouts = [
                    tr_hub(loc, HubStr::LockTimeout1m),
                    tr_hub(loc, HubStr::LockTimeout5m),
                    tr_hub(loc, HubStr::LockTimeout15m),
                    tr_hub(loc, HubStr::LockTimeoutNever),
                ];
                for (i, &tlbl) in timeouts.iter().enumerate() {
                    Self::draw_choice_row(
                        scene,
                        shift(Self::grid_cell_rect(cx, cw, y0 + 98, 4, i, 30, 6)),
                        tlbl,
                        "",
                        self.lock_timeout_idx == i,
                        accent,
                        ctx.cursor_x,
                        ctx.cursor_y,
                    );
                }
                Self::draw_choice_row(
                    scene,
                    shift(Rect::new(cx, y0 + 144, cw, 34)),
                    tr_hub(loc, HubStr::LockScreenNow),
                    tr_hub(loc, HubStr::LockScreenHint),
                    true,
                    accent,
                    ctx.cursor_x,
                    ctx.cursor_y,
                );
                let is_zh = matches!(loc, LocaleId::ZhHk | LocaleId::ZhCn);
                let lhdr = shift(Rect::new(cx, y0 + 192, cw, 18));
                if !lhdr.is_empty() {
                    let htxt = if is_zh {
                        "鎖定畫面已掛載小工具順序（由 WidgetHost 驅動）："
                    } else {
                        "Mounted Lock Screen Widgets (Driven by Unified WidgetHost):"
                    };
                    scene.text_rgba(
                        lhdr.x,
                        lhdr.y,
                        1,
                        clip_str_to_px(htxt, cw),
                        RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, 238),
                    );
                }
                let lh = line_height_for_scale(1);
                let rm_lbl = if is_zh { "移除" } else { "Hide" };
                for (srow, &pkg_u16) in ctx.widget_host.lock_screen_slots.iter().take(6).enumerate()
                {
                    let Some(entry) = ctx.widget_host.registry.get(pkg_u16 as usize) else {
                        continue;
                    };
                    let rr = shift(Self::list_row_rect(cx, cw, y0 + 216, srow, 30, 5));
                    if rr.is_empty() || rr.h < 20 {
                        continue;
                    }
                    scene.rounded_rect(rr, 7, RgbaColor::from_rgb(LiberatePalette::PRIMARY, 196));
                    scene.rounded_border(
                        rr,
                        7,
                        1,
                        RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 64),
                    );
                    let up_r = shift(Self::lock_widget_slot_btn_rect(cx, cw, win_r.y, srow, false));
                    let rm_r = shift(Self::lock_widget_slot_btn_rect(cx, cw, win_r.y, srow, true));
                    let tmax = up_r.x.saturating_sub(rr.x + 18);
                    scene.text_rgba(
                        rr.x + 10,
                        rr.y + rr.h.saturating_sub(lh) / 2,
                        1,
                        clip_str_to_px(entry.eval.title.as_str(), tmax),
                        RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 245),
                    );
                    for &(br, lbl) in &[(up_r, "↑"), (rm_r, rm_lbl)] {
                        if br.h < 16 {
                            continue;
                        }
                        scene.rounded_rect(br, 5, RgbaColor::rgba(0x1E, 0x18, 0x3C, 224));
                        scene.rounded_border(br, 5, 1, RgbaColor::from_rgb(secondary, 120));
                        let lw = measure_text_width(lbl, 1);
                        scene.text_rgba(
                            br.x + br.w.saturating_sub(lw) / 2,
                            br.y + br.h.saturating_sub(lh) / 2,
                            1,
                            lbl,
                            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 246),
                        );
                    }
                }
                true
            }
            SettingsTab::PasswordBiometrics => {
                Self::draw_unavailable_card(
                    scene,
                    shift(Rect::new(cx, y0, cw, 114)),
                    tr_hub(loc, HubStr::BiometricUnlockTitle),
                    loc,
                    secondary,
                );
                Self::draw_choice_row(
                    scene,
                    shift(Rect::new(cx, y0 + 132, cw, 34)),
                    tr_hub(loc, HubStr::ManageAccountPass),
                    tr_hub(loc, HubStr::AccountsBadge),
                    false,
                    accent,
                    ctx.cursor_x,
                    ctx.cursor_y,
                );
                true
            }
            SettingsTab::InternetAccounts => {
                let items = [
                    (tr_hub(loc, HubStr::PushInstantSync), self.inet_push_sync),
                    (tr_hub(loc, HubStr::MailSync), self.inet_sync_mail),
                    (tr_hub(loc, HubStr::CalendarSync), self.inet_sync_calendar),
                    (tr_hub(loc, HubStr::ContactsSync), self.inet_sync_contacts),
                ];
                for (i, &(lbl, on)) in items.iter().enumerate() {
                    Self::draw_toggle_pill(
                        scene,
                        shift(Self::grid_cell_rect(cx, cw, y0, 2, i, 34, 8)),
                        lbl,
                        on,
                        accent,
                        ctx.cursor_x,
                        ctx.cursor_y,
                    );
                }

                let b_title = if !self.inet_banner_title.is_empty() {
                    self.inet_banner_title.as_str()
                } else {
                    tr_hub(loc, HubStr::InetDefaultBannerTitle)
                };
                let b_sub = if !self.inet_banner_sub.is_empty() {
                    self.inet_banner_sub.as_str()
                } else {
                    tr_hub(loc, HubStr::InetDefaultBannerSub)
                };
                Self::draw_info_banner(
                    scene,
                    shift(Rect::new(cx, y0 + 84, cw, 48)),
                    b_title,
                    b_sub,
                    if self.inet_vfs_files_written > 0 { accent } else { secondary },
                );

                Self::draw_choice_row(
                    scene,
                    shift(Self::grid_cell_rect(cx, cw, y0 + 140, 2, 0, 30, 8)),
                    tr_hub(loc, HubStr::InetSyncNowBtn),
                    self.inet_sync_badge.as_str(),
                    self.inet_account_mask != 0,
                    accent,
                    ctx.cursor_x,
                    ctx.cursor_y,
                );
                Self::draw_choice_row(
                    scene,
                    shift(Self::grid_cell_rect(cx, cw, y0 + 140, 2, 1, 30, 8)),
                    tr_hub(loc, HubStr::InetRotateKmsBtn),
                    self.inet_kms_badge.as_str(),
                    !self.inet_kms_vault_locked,
                    accent,
                    ctx.cursor_x,
                    ctx.cursor_y,
                );

                for (i, &acc) in INET_ACCOUNTS.iter().enumerate() {
                    let on = (self.inet_account_mask & (1u8 << i)) != 0;
                    let badge = if on {
                        if !self.inet_account_badge_cache[i].is_empty() {
                            self.inet_account_badge_cache[i].as_str()
                        } else {
                            tr_hub(loc, HubStr::Active)
                        }
                    } else {
                        tr_hub(loc, HubStr::Paused)
                    };
                    Self::draw_choice_row(
                        scene,
                        shift(Self::list_row_rect(cx, cw, y0 + 178, i, 30, 5)),
                        acc,
                        badge,
                        on,
                        accent,
                        ctx.cursor_x,
                        ctx.cursor_y,
                    );
                }
                true
            }
            SettingsTab::Keyboard => {
                Self::draw_info_banner(
                    scene,
                    shift(Rect::new(cx, y0, cw, 42)),
                    ctx.current_ime_name,
                    tr_hub(loc, HubStr::ImeShortcutHint),
                    secondary,
                );
                let rates = [
                    tr_hub(loc, HubStr::RepeatSlow),
                    tr_hub(loc, HubStr::RepeatNormal),
                    tr_hub(loc, HubStr::RepeatFast),
                    tr_hub(loc, HubStr::RepeatUltra),
                ];
                for (i, &rlbl) in rates.iter().enumerate() {
                    Self::draw_choice_row(
                        scene,
                        shift(Self::grid_cell_rect(cx, cw, y0 + 48, 4, i, 30, 6)),
                        rlbl,
                        "",
                        self.kbd_repeat_rate_idx == i,
                        accent,
                        ctx.cursor_x,
                        ctx.cursor_y,
                    );
                }
                let items = [
                    (tr_hub(loc, HubStr::StandardFnKeys), self.kbd_fn_standard),
                    (tr_hub(loc, HubStr::AutoCapitalize), self.kbd_auto_cap),
                    (tr_hub(loc, HubStr::DoubleSpacePeriod), self.kbd_period_shortcut),
                ];
                for (i, &(lbl, on)) in items.iter().enumerate() {
                    Self::draw_toggle_pill(
                        scene,
                        shift(Self::grid_cell_rect(cx, cw, y0 + 90, 2, i, 34, 8)),
                        lbl,
                        on,
                        accent,
                        ctx.cursor_x,
                        ctx.cursor_y,
                    );
                }
                Self::draw_choice_row(
                    scene,
                    shift(Self::grid_cell_rect(cx, cw, y0 + 90, 2, 3, 34, 8)),
                    tr_hub(loc, HubStr::InputSourcesDialect),
                    tr_hub(loc, HubStr::OpenBadge),
                    false,
                    accent,
                    ctx.cursor_x,
                    ctx.cursor_y,
                );
                true
            }
            SettingsTab::MouseTrackpad => {
                let is_hk = matches!(loc, LocaleId::ZhHk);
                let is_zh = matches!(loc, LocaleId::ZhHk | LocaleId::ZhCn);
                let speeds = [
                    tr_hub(loc, HubStr::Speed075),
                    tr_hub(loc, HubStr::Speed100),
                    tr_hub(loc, HubStr::Speed150),
                    tr_hub(loc, HubStr::Speed200),
                ];
                for (i, &slbl) in speeds.iter().enumerate() {
                    Self::draw_choice_row(
                        scene,
                        shift(Self::grid_cell_rect(cx, cw, y0, 4, i, 30, 6)),
                        slbl,
                        "",
                        self.mouse_speed_idx == i,
                        accent,
                        ctx.cursor_x,
                        ctx.cursor_y,
                    );
                }
                let items = [
                    (tr_hub(loc, HubStr::NaturalScroll), self.mouse_natural_scroll),
                    (tr_hub(loc, HubStr::TapToClick), self.trackpad_tap_to_click),
                    (tr_hub(loc, HubStr::TwoFingerRightClick), self.trackpad_two_finger_right_click),
                    (tr_hub(loc, HubStr::PalmRejection), self.trackpad_palm_rejection),
                    (tr_hub(loc, HubStr::SwapPrimaryButton), self.mouse_primary_right),
                ];
                for (i, &(lbl, on)) in items.iter().enumerate() {
                    Self::draw_toggle_pill(
                        scene,
                        shift(Self::grid_cell_rect(cx, cw, y0 + 44, 2, i, 34, 8)),
                        lbl,
                        on,
                        accent,
                        ctx.cursor_x,
                        ctx.cursor_y,
                    );
                }

                // 高精度 SDF 向量游標與開放第三方游標包區塊
                let chdr = shift(Rect::new(cx, y0 + 184, cw, 18));
                if !chdr.is_empty() {
                    let hdr_txt = if is_hk {
                        "游標外觀：高精度 SDF 抗鋸齒向量游標與 VFS 第三方游標包 (.cur / .ani / PNG)"
                    } else if is_zh {
                        "光标外观：高精度 SDF 抗锯齿矢量光标与 VFS 第三方光标包 (.cur / .ani / PNG)"
                    } else {
                        "Cursor Theme: SDF Vector Presets & VFS Cursor Packages (.cur / .ani / PNG)"
                    };
                    scene.text_rgba(
                        chdr.x,
                        chdr.y,
                        1,
                        clip_str_to_px(hdr_txt, cw),
                        RgbaColor::from_rgb(LiberatePalette::SOFT_CREAM, 240),
                    );
                }

                let vec_labels = if is_hk {
                    ["深邃向量 (預設)", "純白高對比", "極光紫向量"]
                } else if is_zh {
                    ["深邃矢量 (默认)", "纯白高对比", "极光紫矢量"]
                } else {
                    ["Liberate Dark SDF", "Pure Light SDF", "Aurora Violet SDF"]
                };
                let using_vector = ctx.cursor_mgr.active_custom.is_none();
                let active_vec_idx = ctx.cursor_mgr.vector_style as usize;
                for (vi, &vlbl) in vec_labels.iter().enumerate() {
                    Self::draw_choice_row(
                        scene,
                        shift(Self::grid_cell_rect(cx, cw, y0 + 206, 3, vi, 30, 6)),
                        vlbl,
                        "",
                        using_vector && active_vec_idx == vi,
                        accent,
                        ctx.cursor_x,
                        ctx.cursor_y,
                    );
                }

                let card_w = cw.saturating_sub(100);
                Self::draw_info_banner(
                    scene,
                    shift(Rect::new(cx, y0 + 245, card_w, 44)),
                    ctx.cursor_mgr.status_line1.as_str(),
                    ctx.cursor_mgr.status_line2.as_str(),
                    secondary,
                );
                Self::draw_choice_row(
                    scene,
                    shift(Self::mouse_rescan_cursors_btn_rect(cx, cw, win_r.y)),
                    if is_zh { "掃描 VFS" } else { "Scan VFS" },
                    "",
                    false,
                    accent,
                    ctx.cursor_x,
                    ctx.cursor_y,
                );

                for (ci, entry) in ctx.cursor_mgr.vfs_catalog.iter().enumerate() {
                    let sel = ctx.cursor_mgr.selected_vfs_idx == Some(ci)
                        && ctx.cursor_mgr.active_custom.is_some();
                    Self::draw_choice_row(
                        scene,
                        shift(Self::list_row_rect(cx, cw, y0 + 298, ci, 30, 5)),
                        entry.name.as_str(),
                        entry.format.badge(),
                        sel,
                        accent,
                        ctx.cursor_x,
                        ctx.cursor_y,
                    );
                }
                true
            }
            SettingsTab::GameControllers => {
                if self.gamepad_count == 0 {
                    Self::draw_info_banner(
                        scene,
                        shift(Rect::new(cx, y0, cw, 50)),
                        tr_hub(loc, HubStr::NoGamepadTitle),
                        tr_hub(loc, HubStr::NoGamepadSub),
                        secondary,
                    );
                } else {
                    Self::draw_info_banner(
                        scene,
                        shift(Rect::new(cx, y0, cw, 44)),
                        self.gamepad_banner_cache.as_str(),
                        tr_hub(loc, HubStr::GamepadReadySub),
                        accent,
                    );
                }

                // 雙類比搖桿十字準星與按鍵即時讀數預覽卡
                let tcard = shift(Rect::new(cx, y0 + 52, cw, 54));
                if !tcard.is_empty() && tcard.h >= 36 {
                    scene.rounded_rect(tcard, 9, RgbaColor::from_rgb(LiberatePalette::PRIMARY, 196));
                    scene.rounded_border(tcard, 9, 1, RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 64));
                    let (lx, ly, rx, ry) = self.filtered_active_gamepad_axes().unwrap_or((0, 0, 0, 0));
                    for (sidx, (ax_x, ax_y)) in [(lx, ly), (rx, ry)].iter().copied().enumerate() {
                        let bx = tcard.x + 10 + (sidx as u32) * 46;
                        let by = tcard.y + 8;
                        let sbox = Rect::new(bx, by, 38, 38);
                        scene.rounded_rect(sbox, 7, RgbaColor::rgba(0x0F, 0x0D, 0x20, 225));
                        scene.rounded_border(sbox, 7, 1, RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 85));
                        scene.rounded_rect(Rect::new(bx + 18, by + 4, 2, 30), 0, RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 45));
                        scene.rounded_rect(Rect::new(bx + 4, by + 18, 30, 2), 0, RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 45));
                        let dx = ((ax_x as i32) * 13) / 1000;
                        let dy = ((ax_y as i32) * 13) / 1000;
                        let dot_x = ((bx as i32) + 16 + dx).max(0) as u32;
                        let dot_y = ((by as i32) + 16 + dy).max(0) as u32;
                        scene.rounded_rect(
                            Rect::new(dot_x, dot_y, 6, 6),
                            3,
                            RgbaColor::from_rgb(
                                if self.gamepad_count > 0 { accent } else { LiberatePalette::SURFACE_MIST },
                                if self.gamepad_count > 0 { 250 } else { 110 },
                            ),
                        );
                    }
                    let telem_lbl = if self.gamepad_count > 0 {
                        self.gamepad_telemetry_cache.as_str()
                    } else {
                        "LS(  0%,  0%) RS(  0%,  0%) LT:0% RT:0% BTN:[-]"
                    };
                    let text_x = tcard.x + 106;
                    if tcard.right() > text_x + 40 {
                        let lh = line_height_for_scale(1);
                        scene.text_rgba(
                            text_x,
                            tcard.y + tcard.h.saturating_sub(lh) / 2,
                            1,
                            telem_lbl,
                            RgbaColor::from_rgb(
                                if self.gamepad_count > 0 { LiberatePalette::PURE_WHITE } else { LiberatePalette::SURFACE_MIST },
                                if self.gamepad_count > 0 { 242 } else { 150 },
                            ),
                        );
                    }
                }

                let layouts = ["Xbox (ABXY)", "PlayStation (X/O)", "Nintendo (BAYX)"];
                for (i, &llbl) in layouts.iter().enumerate() {
                    Self::draw_choice_row(
                        scene,
                        shift(Self::grid_cell_rect(cx, cw, y0 + 114, 3, i, 30, 6)),
                        llbl,
                        "",
                        self.gamepad_layout_idx == i,
                        accent,
                        ctx.cursor_x,
                        ctx.cursor_y,
                    );
                }
                let dzs = [
                    tr_hub(loc, HubStr::Deadzone5),
                    tr_hub(loc, HubStr::Deadzone10),
                    tr_hub(loc, HubStr::Deadzone18),
                ];
                for (i, &dlbl) in dzs.iter().enumerate() {
                    Self::draw_choice_row(
                        scene,
                        shift(Self::grid_cell_rect(cx, cw, y0 + 152, 3, i, 30, 6)),
                        dlbl,
                        "",
                        self.gamepad_deadzone_idx == i,
                        accent,
                        ctx.cursor_x,
                        ctx.cursor_y,
                    );
                }
                Self::draw_toggle_pill(
                    scene,
                    shift(Self::grid_cell_rect(cx, cw, y0 + 190, 2, 0, 34, 8)),
                    tr_hub(loc, HubStr::HapticRumble),
                    self.gamepad_rumble,
                    accent,
                    ctx.cursor_x,
                    ctx.cursor_y,
                );
                Self::draw_toggle_pill(
                    scene,
                    shift(Self::grid_cell_rect(cx, cw, y0 + 190, 2, 1, 34, 8)),
                    tr_hub(loc, HubStr::DesktopStickNav),
                    self.gamepad_desktop_navigation,
                    accent,
                    ctx.cursor_x,
                    ctx.cursor_y,
                );
                if self.gamepad_count > 0 {
                    let rlbl = if self.gamepad_rumble {
                        tr_hub(loc, HubStr::GamepadTestRumble)
                    } else {
                        tr_hub(loc, HubStr::GamepadRumbleOffHint)
                    };
                    Self::draw_choice_row(
                        scene,
                        shift(Rect::new(cx, y0 + 234, cw, 30)),
                        rlbl,
                        if self.gamepad_rumble { tr_hub(loc, HubStr::Active) } else { "" },
                        self.gamepad_rumble,
                        accent,
                        ctx.cursor_x,
                        ctx.cursor_y,
                    );
                }
                true
            }
            SettingsTab::PrintersScanners => {
                let items = [
                    (tr_hub(loc, HubStr::TwoSidedDuplex), self.print_duplex),
                    (tr_hub(loc, HubStr::EcoGrayscale), self.print_grayscale),
                    (tr_hub(loc, HubStr::MdnsAutoDiscovery), self.print_mdns_discovery),
                ];
                for (i, &(lbl, on)) in items.iter().enumerate() {
                    Self::draw_toggle_pill(
                        scene,
                        shift(Self::grid_cell_rect(cx, cw, y0, 3, i, 32, 6)),
                        lbl,
                        on,
                        accent,
                        ctx.cursor_x,
                        ctx.cursor_y,
                    );
                }

                let (b_title, b_sub, b_tint) = if self.print_has_network_device {
                    (
                        self.print_banner_title.as_str(),
                        self.print_banner_sub.as_str(),
                        accent,
                    )
                } else {
                    (
                        tr_hub(loc, HubStr::PrintNoLanDeviceTitle),
                        if !self.print_banner_sub.is_empty() {
                            self.print_banner_sub.as_str()
                        } else {
                            tr_hub(loc, HubStr::PrintNoLanDeviceSub)
                        },
                        secondary,
                    )
                };
                Self::draw_info_banner(
                    scene,
                    shift(Rect::new(cx, y0 + 40, cw, 48)),
                    b_title,
                    b_sub,
                    b_tint,
                );

                Self::draw_choice_row(
                    scene,
                    shift(Self::grid_cell_rect(cx, cw, y0 + 96, 2, 0, 30, 8)),
                    tr_hub(loc, HubStr::PrintDiscoverBtn),
                    self.print_discover_badge.as_str(),
                    self.print_mdns_discovery,
                    accent,
                    ctx.cursor_x,
                    ctx.cursor_y,
                );
                Self::draw_choice_row(
                    scene,
                    shift(Self::grid_cell_rect(cx, cw, y0 + 96, 2, 1, 30, 8)),
                    tr_hub(loc, HubStr::PrintTestPageBtn),
                    self.print_job_badge.as_str(),
                    self.print_queue_count > 0,
                    accent,
                    ctx.cursor_x,
                    ctx.cursor_y,
                );

                for i in 0..self.print_queue_count {
                    let sel = self.printer_default_idx == i;
                    Self::draw_choice_row(
                        scene,
                        shift(Self::list_row_rect(cx, cw, y0 + 134, i, 30, 5)),
                        self.print_queue_row_cache[i].as_str(),
                        if sel { tr_hub(loc, HubStr::DefaultBadge) } else { tr_hub(loc, HubStr::IdleBadge) },
                        sel,
                        accent,
                        ctx.cursor_x,
                        ctx.cursor_y,
                    );
                }

                let dpis = [
                    tr_hub(loc, HubStr::Scan150Dpi),
                    tr_hub(loc, HubStr::Scan300Dpi),
                    tr_hub(loc, HubStr::Scan600Dpi),
                ];
                Self::draw_choice_row(
                    scene,
                    shift(Self::grid_cell_rect(cx, cw, y0 + 278, 4, 3, 30, 6)),
                    tr_hub(loc, HubStr::PrintScanNowBtn),
                    self.scanner_status_badge.as_str(),
                    self.print_scanner_available,
                    accent,
                    ctx.cursor_x,
                    ctx.cursor_y,
                );
                for (i, &dlbl) in dpis.iter().enumerate() {
                    Self::draw_choice_row(
                        scene,
                        shift(Self::grid_cell_rect(cx, cw, y0 + 278, 4, i, 30, 6)),
                        dlbl,
                        "",
                        self.scanner_dpi_idx == i,
                        accent,
                        ctx.cursor_x,
                        ctx.cursor_y,
                    );
                }
                true
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn verify_x3c_all_26_requested_tabs_sidebar_compat_and_interactions() {
        assert_eq!(SettingsGroup::ALL.len(), 5);
        assert_eq!(SettingsTab::REQUESTED_26.len(), 26);

        // 1. 驗證側欄未捲動時 0..6 座標精確命中原有核心列，且 dev_mode=false 時 idx=6 不會誤觸 DeveloperMode
        let mut hub = SettingsHubState::default();
        let win_r = Rect::new(80, 60, 720, 480);
        let side_w = 188u32;
        let cx = win_r.x + side_w + 18;
        let cw = win_r.w - side_w - 36;

        let nav6_y = (win_r.y + 52 + 6 * 38 + 10) as i32;
        let mut_off = hub.handle_header_or_sidebar_click(
            win_r, side_w, cx, cw, (win_r.x + 30) as i32, nav6_y, LocaleId::ZhHk, false,
        );
        assert_eq!(mut_off, Some(SettingsMutation::None));
        assert_ne!(hub.active_tab, SettingsTab::DeveloperMode);

        let mut_on = hub.handle_header_or_sidebar_click(
            win_r, side_w, cx, cw, (win_r.x + 30) as i32, nav6_y, LocaleId::ZhHk, true,
        );
        assert_eq!(mut_on, Some(SettingsMutation::SelectTab(SettingsTab::DeveloperMode)));

        // 2. 驗證設定搜尋支援全部 C1 + C2 分頁別名
        hub.push_search_str("liberate pay");
        assert_eq!(hub.matching_tabs(LocaleId::ZhHk, false), vec![SettingsTab::LiberatePay]);
        hub.search_query.clear();
        hub.push_search_str("打印機");
        assert_eq!(hub.matching_tabs(LocaleId::ZhHk, false), vec![SettingsTab::PrintersScanners]);
        hub.search_query.clear();

        // 3. 驗證 ScreenTime 即時統計與重設
        hub.record_screen_time_ms(SystemAppId::Terminal, 125_000);
        assert_eq!(hub.total_screen_time_ms(), 125_000);
        assert!(hub.screen_time_summary_cache.contains("2m 05s"));

        // 4. 驗證全部 26 個功能分頁渲染與點擊零 panic
        let theme = PersonalizationTheme::default();
        let vfx = VisualEffectsConfig::core_solo_full();
        let a11y = AccessibilityState::default();
        for &tab in &SettingsTab::REQUESTED_26 {
            hub.active_tab = tab;
            let ctx = SettingsRenderCtx {
                loc: LocaleId::ZhHk,
                dev_mode: true,
                theme: &theme,
                vfx,
                a11y: &a11y,
                cursor_mgr: &CursorThemeManager::default(),
                wallpaper_mgr: &WallpaperMediaManager::default(),
                widget_host: &WidgetHost::default(),
                taskbar_search_visible: true,
                clock_24h: true,
                clock_show_seconds: false,
                dnd_enabled: false,
                slide_curtain_enabled: true,
                current_ime_name: "倉頡",
                surface_w: 1024,
                surface_h: 768,
                cursor_x: (cx + 16) as i32,
                cursor_y: (win_r.y + 96) as i32,
            };
            let mut scene = SceneBuilder::new(LiberatePalette::DEEP_CANVAS);
            hub.render_header_search_and_sidebar(&mut scene, win_r, side_w, cx, cw, &ctx);
            assert!(hub.render_pane(&mut scene, win_r, cx, cw, 0, &ctx), "tab {:?} must render", tab);
            assert!(scene.command_count() > 0);
            let _ = hub.handle_pane_click(
                win_r, cx, cw, (cx + 14) as i32, (win_r.y + 96) as i32, true, false, true,
            );
        }
    }

    #[test]
    fn verify_x4b_unavailable_tabs_locked_and_five_locales_translated() {
        assert_eq!(
            tr_hub(LocaleId::ZhHk, HubStr::NotEnabledNotice),
            "此設定未啟用，請更新 Liberate。"
        );
        let mut hub = SettingsHubState::default();
        let win_r = Rect::new(80, 60, 720, 480);
        let cx = win_r.x + 206;
        let cw = win_r.w - 224;

        // 未啟用分頁點擊不應改變開關狀態
        for tab in [
            SettingsTab::Cellular,
            SettingsTab::VoiceAssistant,
            SettingsTab::LiberatePay,
            SettingsTab::LiberateCloud,
        ] {
            assert!(tab.is_unavailable());
            hub.active_tab = tab;
            let prev_cell = hub.cellular_enabled;
            let prev_voice = hub.voice_assistant_enabled;
            let prev_pay = hub.pay_enabled;
            let prev_cloud = hub.cloud_enabled;
            let m = hub.handle_pane_click(
                win_r, cx, cw, (cx + 20) as i32, (win_r.y + 96) as i32, true, false, true,
            );
            assert_eq!(m, Some(SettingsMutation::None));
            assert_eq!(hub.cellular_enabled, prev_cell);
            assert_eq!(hub.voice_assistant_enabled, prev_voice);
            assert_eq!(hub.pay_enabled, prev_pay);
            assert_eq!(hub.cloud_enabled, prev_cloud);
        }

        // PasswordBiometrics 仍保留跳轉至 AccountsIdentity 之按鈕
        hub.active_tab = SettingsTab::PasswordBiometrics;
        let jump = hub.handle_pane_click(
            win_r, cx, cw, (cx + 30) as i32, (win_r.y + 84 + 144) as i32, true, false, true,
        );
        assert_eq!(jump, Some(SettingsMutation::SelectTab(SettingsTab::AccountsIdentity)));
    }
}
