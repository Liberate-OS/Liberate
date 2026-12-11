// services/i18n/src/lib.rs
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

/// 系統介面語言識別碼（與 SystemSettingsState::locale_code 雙向轉換，可隨時擴充新語系）
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LocaleId {
    ZhHk = 0, // 繁體中文（香港）
    EnUs = 1, // English (United States)
}

impl LocaleId {
    pub const fn from_locale_bytes(code: &[u8; 8]) -> Self {
        if (code[0] == b'z' || code[0] == b'Z') && (code[1] == b'h' || code[1] == b'H') {
            Self::ZhHk
        } else {
            Self::EnUs
        }
    }

    pub const fn to_locale_bytes(self) -> [u8; 8] {
        match self {
            Self::ZhHk => *b"zh-HK\0\0\0",
            Self::EnUs => *b"en-US\0\0\0",
        }
    }

    pub const fn toggle_next(self) -> Self {
        match self {
            Self::ZhHk => Self::EnUs,
            Self::EnUs => Self::ZhHk,
        }
    }

    pub const fn short_badge(self) -> &'static str {
        match self {
            Self::ZhHk => "中",
            Self::EnUs => "EN",
        }
    }
}

/// 語意化多語言字串鍵值（GUI 元件嚴禁硬編碼任何顯示文字）
#[repr(u16)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TextKey {
    DesktopContext,
    MenuFile,
    MenuEdit,
    MenuView,
    MenuWindow,
    MenuHelp,
    ClockSample,
    SearchPlaceholder,
    AllAppsTab,
    WidgetsTab,
    FindSystemAppsHint,
    WidgetsEmptyHint,
    CatSystemTools,
    CatSecurityAdmin,
    CatInstalledApps,
    ModeDesktop,
    ModeTwoInOne,
    ModeFullscreen,
    ModeAutoHmi,
    AppFiles,
    AppTerminal,
    AppSettings,
    AppSecurity,
    BadgeNative,
    BadgeWin32,
    BadgeLinux,
    BadgeMac68k,
    SettingsLangLabel,
    SettingsLangCurrentName,
    SettingsSwitchAction,
    SettingsFormFactorLabel,
    SettingsBackendLabel,
    FilesVfsHeader,
    FilesStreamEncrypted,
    SecurityIommuHeader,
    SecurityMdmHeader,
    SecurityActiveEnforced,
    TerminalWelcome,
    TerminalPromptHint,
    OverlayMdmLockTitle,
    OverlaySafetyTitle,
    OverlaySystemTitle,
}

pub const ALL_TEXT_KEYS: &[TextKey] = &[
    TextKey::DesktopContext,
    TextKey::MenuFile,
    TextKey::MenuEdit,
    TextKey::MenuView,
    TextKey::MenuWindow,
    TextKey::MenuHelp,
    TextKey::ClockSample,
    TextKey::SearchPlaceholder,
    TextKey::AllAppsTab,
    TextKey::WidgetsTab,
    TextKey::FindSystemAppsHint,
    TextKey::WidgetsEmptyHint,
    TextKey::CatSystemTools,
    TextKey::CatSecurityAdmin,
    TextKey::CatInstalledApps,
    TextKey::ModeDesktop,
    TextKey::ModeTwoInOne,
    TextKey::ModeFullscreen,
    TextKey::ModeAutoHmi,
    TextKey::AppFiles,
    TextKey::AppTerminal,
    TextKey::AppSettings,
    TextKey::AppSecurity,
    TextKey::BadgeNative,
    TextKey::BadgeWin32,
    TextKey::BadgeLinux,
    TextKey::BadgeMac68k,
    TextKey::SettingsLangLabel,
    TextKey::SettingsLangCurrentName,
    TextKey::SettingsSwitchAction,
    TextKey::SettingsFormFactorLabel,
    TextKey::SettingsBackendLabel,
    TextKey::FilesVfsHeader,
    TextKey::FilesStreamEncrypted,
    TextKey::SecurityIommuHeader,
    TextKey::SecurityMdmHeader,
    TextKey::SecurityActiveEnforced,
    TextKey::TerminalWelcome,
    TextKey::TerminalPromptHint,
    TextKey::OverlayMdmLockTitle,
    TextKey::OverlaySafetyTitle,
    TextKey::OverlaySystemTitle,
];

pub const fn tr(locale: LocaleId, key: TextKey) -> &'static str {
    match locale {
        LocaleId::ZhHk => match key {
            TextKey::DesktopContext => "桌面",
            TextKey::MenuFile => "檔案",
            TextKey::MenuEdit => "編輯",
            TextKey::MenuView => "檢視",
            TextKey::MenuWindow => "視窗",
            TextKey::MenuHelp => "說明",
            TextKey::ClockSample => "12月11日 週五 15:46",
            TextKey::SearchPlaceholder => "搜尋...",
            TextKey::AllAppsTab => "所有應用程式",
            TextKey::WidgetsTab => "小工具",
            TextKey::FindSystemAppsHint => "搜尋已安裝程式與系統工具...",
            TextKey::WidgetsEmptyHint => "小工具面板就緒（尚未釘選第三方小工具）",
            TextKey::CatSystemTools => "七劃 · 系統與管理",
            TextKey::CatSecurityAdmin => "安全與防護",
            TextKey::CatInstalledApps => "已安裝應用程式",
            TextKey::ModeDesktop => "桌面模式",
            TextKey::ModeTwoInOne => "二合一觸控",
            TextKey::ModeFullscreen => "全螢幕",
            TextKey::ModeAutoHmi => "車載介面",
            TextKey::AppFiles => "檔案管理",
            TextKey::AppTerminal => "終端機",
            TextKey::AppSettings => "系統設定",
            TextKey::AppSecurity => "安全中心",
            TextKey::BadgeNative => "原生",
            TextKey::BadgeWin32 => "Win32",
            TextKey::BadgeLinux => "Linux",
            TextKey::BadgeMac68k => "Mac68k",
            TextKey::SettingsLangLabel => "系統顯示語言",
            TextKey::SettingsLangCurrentName => "繁體中文 (香港)",
            TextKey::SettingsSwitchAction => "點擊切換至 English",
            TextKey::SettingsFormFactorLabel => "組態與輸入策略",
            TextKey::SettingsBackendLabel => "圖形合成後端",
            TextKey::FilesVfsHeader => "已掛載 CoW 加密檔案系統資料流",
            TextKey::FilesStreamEncrypted => "BLAKE3 + 信封加密正常",
            TextKey::SecurityIommuHeader => "IOMMU 預設拒絕 DMA 防護閘門",
            TextKey::SecurityMdmHeader => "MDM 防重放與顯存世代隔離",
            TextKey::SecurityActiveEnforced => "已啟用 · 正常運作",
            TextKey::TerminalWelcome => "Liberate 終端機 (LB Kernel © HKERX)",
            TextKey::TerminalPromptHint => "輸入 uname / iommu / vfs 查詢即時核心狀態",
            TextKey::OverlayMdmLockTitle => "Liberate 受信任鎖定  |  MDM 強制保護中",
            TextKey::OverlaySafetyTitle => "Liberate 安全關鍵系統覆蓋層",
            TextKey::OverlaySystemTitle => "Liberate 系統通知覆蓋層",
        },
        LocaleId::EnUs => match key {
            TextKey::DesktopContext => "Desktop",
            TextKey::MenuFile => "File",
            TextKey::MenuEdit => "Edit",
            TextKey::MenuView => "View",
            TextKey::MenuWindow => "Window",
            TextKey::MenuHelp => "Help",
            TextKey::ClockSample => "Fri 11 Dec  15:46",
            TextKey::SearchPlaceholder => "Search...",
            TextKey::AllAppsTab => "All Apps",
            TextKey::WidgetsTab => "Widgets",
            TextKey::FindSystemAppsHint => "Search installed apps & tools...",
            TextKey::WidgetsEmptyHint => "Widgets board ready (no third-party widgets pinned)",
            TextKey::CatSystemTools => "System & Administration",
            TextKey::CatSecurityAdmin => "Security & Protection",
            TextKey::CatInstalledApps => "Installed Applications",
            TextKey::ModeDesktop => "Desktop",
            TextKey::ModeTwoInOne => "2-in-1 Touch",
            TextKey::ModeFullscreen => "Fullscreen",
            TextKey::ModeAutoHmi => "Auto HMI",
            TextKey::AppFiles => "Files",
            TextKey::AppTerminal => "Terminal",
            TextKey::AppSettings => "System Settings",
            TextKey::AppSecurity => "LB Guard",
            TextKey::BadgeNative => "Native",
            TextKey::BadgeWin32 => "Win32",
            TextKey::BadgeLinux => "Linux",
            TextKey::BadgeMac68k => "Mac68k",
            TextKey::SettingsLangLabel => "Display Language",
            TextKey::SettingsLangCurrentName => "English (United States)",
            TextKey::SettingsSwitchAction => "Click to switch to 繁體中文",
            TextKey::SettingsFormFactorLabel => "Form-Factor & Input Policy",
            TextKey::SettingsBackendLabel => "Graphics Compositor Tier",
            TextKey::FilesVfsHeader => "Mounted Encrypted CoW VFS Streams",
            TextKey::FilesStreamEncrypted => "BLAKE3 + Envelope Encryption Active",
            TextKey::SecurityIommuHeader => "IOMMU Default-Deny DMA Gate",
            TextKey::SecurityMdmHeader => "MDM Anti-Replay & VRAM Epoch Guard",
            TextKey::SecurityActiveEnforced => "Active · Enforced",
            TextKey::TerminalWelcome => "Liberate Terminal (LB Kernel © HKERX)",
            TextKey::TerminalPromptHint => "Run uname / iommu / vfs for live kernel telemetry",
            TextKey::OverlayMdmLockTitle => "Liberate Trusted Lock  |  MDM Enforced",
            TextKey::OverlaySafetyTitle => "Liberate Safety-Critical Overlay",
            TextKey::OverlaySystemTitle => "Liberate System Overlay",
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_i18n_locale_code_roundtrip_and_complete_translations() {
        assert_eq!(LocaleId::from_locale_bytes(&LocaleId::ZhHk.to_locale_bytes()), LocaleId::ZhHk);
        assert_eq!(LocaleId::from_locale_bytes(&LocaleId::EnUs.to_locale_bytes()), LocaleId::EnUs);
        assert_eq!(LocaleId::ZhHk.toggle_next(), LocaleId::EnUs);

        for &k in ALL_TEXT_KEYS {
            assert!(!tr(LocaleId::ZhHk, k).is_empty());
            assert!(!tr(LocaleId::EnUs, k).is_empty());
        }
    }
}
