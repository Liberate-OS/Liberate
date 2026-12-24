// services/i18n/src/lib.rs
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use abi::ipc_proto::{HardwarePerfTier, LanguageProfilePayload};

pub mod ime;
pub use ime::{to_simplified_zh, ImeEngine, ImeEventResult, JaScript, ZhScript, MAX_IME_CANDIDATES};

/// 第 1 層：書面顯示語言（控制整個 OS 介面與第三方 App 標準語系，維持標準書面寫法）
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LocaleId {
    ZhHk = 0, // 繁體中文（標準書面語）
    EnUs = 1, // English (Standard Written)
    KoKr = 2, // 한국어（標準書面韓文）
    JaJp = 3, // 日本語（標準書面日文）
    ZhCn = 4, // 简体中文（标准书面语）
}

pub const ALL_LOCALES: [LocaleId; 5] = [
    LocaleId::ZhHk,
    LocaleId::ZhCn,
    LocaleId::EnUs,
    LocaleId::KoKr,
    LocaleId::JaJp,
];

impl LocaleId {
    pub const fn from_locale_bytes(code: &[u8; 8]) -> Self {
        if (code[0] == b'z' || code[0] == b'Z') && (code[1] == b'h' || code[1] == b'H') {
            if ((code[3] == b'c' || code[3] == b'C') && (code[4] == b'n' || code[4] == b'N'))
                || ((code[3] == b's' || code[3] == b'S') && (code[4] == b'g' || code[4] == b'G'))
            {
                Self::ZhCn
            } else {
                Self::ZhHk
            }
        } else if (code[0] == b'k' || code[0] == b'K') && (code[1] == b'o' || code[1] == b'O') {
            Self::KoKr
        } else if (code[0] == b'j' || code[0] == b'J') && (code[1] == b'a' || code[1] == b'A') {
            Self::JaJp
        } else {
            Self::EnUs
        }
    }

    pub const fn to_locale_bytes(self) -> [u8; 8] {
        match self {
            Self::ZhHk => *b"zh-HK\0\0\0",
            Self::EnUs => *b"en-US\0\0\0",
            Self::KoKr => *b"ko-KR\0\0\0",
            Self::JaJp => *b"ja-JP\0\0\0",
            Self::ZhCn => *b"zh-CN\0\0\0",
        }
    }

    pub const fn toggle_next(self) -> Self {
        match self {
            Self::ZhHk => Self::EnUs,
            Self::EnUs => Self::KoKr,
            Self::KoKr => Self::JaJp,
            Self::JaJp => Self::ZhCn,
            Self::ZhCn => Self::ZhHk,
        }
    }

    pub const fn short_badge(self) -> &'static str {
        match self {
            Self::ZhHk => "繁",
            Self::EnUs => "EN",
            Self::KoKr => "한",
            Self::JaJp => "日",
            Self::ZhCn => "简",
        }
    }

    /// 安裝 OS (OOBE) 或切換語言時對應之預設口語方言
    pub const fn default_dialect(self) -> DialectId {
        match self {
            Self::ZhHk => DialectId::YueHk,
            Self::EnUs => DialectId::EnUsGeneral,
            Self::KoKr => DialectId::KoSeoul,
            Self::JaJp => DialectId::JaTokyo,
            Self::ZhCn => DialectId::CmnTw,
        }
    }

    /// 回傳該書面語言下轄之可選方言清單（供安裝程式 OOBE 第二步與「系統設定」篩選顯示）
    pub const fn available_dialects(self) -> &'static [DialectId] {
        match self {
            Self::ZhHk => &ZH_DIALECTS,
            Self::EnUs => &EN_DIALECTS,
            Self::KoKr => &KO_DIALECTS,
            Self::JaJp => &JA_DIALECTS,
            Self::ZhCn => &ZH_CN_DIALECTS,
        }
    }
}

/// 第 2 層：口語方言（專供語音助理、語音聽寫 STT/TTS 及 AI 對答使用，絕不破壞標準書面 UI）
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DialectId {
    // 繁體中文下轄方言
    YueHk = 0, // 廣東話（香港） yue-HK
    YueGz = 1, // 廣東話（廣州） yue-GZ
    NanTw = 2, // 臺灣閩南語 nan-TW
    Hak = 3,   // 客家話 hak
    CmnTw = 4, // 國語 / 普通話 cmn-TW

    // English 下轄口音／方言
    EnUsGeneral = 10,  // American English en-US
    EnGbReceived = 11, // British English en-GB
    EnHk = 12,         // Hong Kong English en-HK
    EnScots = 13,      // Scottish English / Scots sco-GB

    // 한국어 (韓文) 下轄方言
    KoSeoul = 20,  // 표준어 (서울·경기) 首爾標準語
    JjeKr = 21,    // 제주어 (濟州語) ISO 639-3 jje-KR
    KoGyeong = 22, // 경상도 방언 (慶尚道方言)
    KoJeolla = 23, // 전라도 방언 (全羅道方言)

    // 日本語 (日文) 下轄方言
    JaTokyo = 30,    // 標準語（東京）
    JaKansai = 31,   // 関西弁（大阪・京都 關西腔）
    JaHakata = 32,   // 博多弁（福岡 博多腔）
    JaTohoku = 33,   // 東北弁（東北腔）
    RyuOkinawa = 34, // 沖縄口（ウチナーグチ 沖繩語）
}

pub const ZH_CN_DIALECTS: [DialectId; 4] = [
    DialectId::CmnTw,
    DialectId::YueGz,
    DialectId::Hak,
    DialectId::YueHk,
];

pub const ZH_DIALECTS: [DialectId; 5] = [
    DialectId::YueHk,
    DialectId::YueGz,
    DialectId::NanTw,
    DialectId::Hak,
    DialectId::CmnTw,
];

pub const EN_DIALECTS: [DialectId; 4] = [
    DialectId::EnUsGeneral,
    DialectId::EnGbReceived,
    DialectId::EnHk,
    DialectId::EnScots,
];

pub const KO_DIALECTS: [DialectId; 4] = [
    DialectId::KoSeoul,
    DialectId::JjeKr,
    DialectId::KoGyeong,
    DialectId::KoJeolla,
];

pub const JA_DIALECTS: [DialectId; 5] = [
    DialectId::JaTokyo,
    DialectId::JaKansai,
    DialectId::JaHakata,
    DialectId::JaTohoku,
    DialectId::RyuOkinawa,
];

pub const ALL_DIALECTS: [DialectId; 18] = [
    DialectId::YueHk,
    DialectId::YueGz,
    DialectId::NanTw,
    DialectId::Hak,
    DialectId::CmnTw,
    DialectId::EnUsGeneral,
    DialectId::EnGbReceived,
    DialectId::EnHk,
    DialectId::EnScots,
    DialectId::KoSeoul,
    DialectId::JjeKr,
    DialectId::KoGyeong,
    DialectId::KoJeolla,
    DialectId::JaTokyo,
    DialectId::JaKansai,
    DialectId::JaHakata,
    DialectId::JaTohoku,
    DialectId::RyuOkinawa,
];

impl DialectId {
    pub const fn for_locale(locale: LocaleId) -> &'static [DialectId] {
        match locale {
            LocaleId::ZhHk => &ZH_DIALECTS,
            LocaleId::ZhCn => &ZH_CN_DIALECTS,
            LocaleId::EnUs => &EN_DIALECTS,
            LocaleId::KoKr => &KO_DIALECTS,
            LocaleId::JaJp => &JA_DIALECTS,
        }
    }

    pub const fn parent_locale(self) -> LocaleId {
        match self {
            Self::YueHk | Self::YueGz | Self::NanTw | Self::Hak | Self::CmnTw => LocaleId::ZhHk,
            Self::EnUsGeneral | Self::EnGbReceived | Self::EnHk | Self::EnScots => LocaleId::EnUs,
            Self::KoSeoul | Self::JjeKr | Self::KoGyeong | Self::KoJeolla => LocaleId::KoKr,
            Self::JaTokyo | Self::JaKansai | Self::JaHakata | Self::JaTohoku | Self::RyuOkinawa => {
                LocaleId::JaJp
            }
        }
    }

    pub const fn tag_str(self) -> &'static str {
        match self {
            Self::YueHk => "yue-HK",
            Self::YueGz => "yue-GZ",
            Self::NanTw => "nan-TW",
            Self::Hak => "hak",
            Self::CmnTw => "cmn-TW",
            Self::EnUsGeneral => "en-US",
            Self::EnGbReceived => "en-GB",
            Self::EnHk => "en-HK",
            Self::EnScots => "sco-GB",
            Self::KoSeoul => "ko-seoul",
            Self::JjeKr => "jje-KR",
            Self::KoGyeong => "ko-gyeong",
            Self::KoJeolla => "ko-jeolla",
            Self::JaTokyo => "ja-tokyo",
            Self::JaKansai => "ja-kansai",
            Self::JaHakata => "ja-hakata",
            Self::JaTohoku => "ja-tohoku",
            Self::RyuOkinawa => "ryu-JP",
        }
    }

    pub const fn to_dialect_bytes(self) -> [u8; 12] {
        let b = self.tag_str().as_bytes();
        let mut out = [0u8; 12];
        let mut i = 0usize;
        while i < b.len() && i < 12 {
            out[i] = b[i];
            i += 1;
        }
        out
    }

    pub fn from_dialect_bytes(raw: &[u8; 12], fallback_locale: LocaleId) -> Self {
        let len = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        let slice = &raw[..len];
        let mut i = 0usize;
        while i < ALL_DIALECTS.len() {
            let d = ALL_DIALECTS[i];
            if d.tag_str().as_bytes() == slice {
                return d;
            }
            i += 1;
        }
        fallback_locale.default_dialect()
    }

    /// 於「系統設定」及安裝程式 OOBE 顯示之地道名稱
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::YueHk => "廣東話（香港） · yue-HK",
            Self::YueGz => "廣東話（廣州） · yue-GZ",
            Self::NanTw => "臺灣閩南語 · nan-TW",
            Self::Hak => "客家話 · hak",
            Self::CmnTw => "國語 / 普通話 · cmn-TW",
            Self::EnUsGeneral => "English (United States)",
            Self::EnGbReceived => "English (United Kingdom)",
            Self::EnHk => "English (Hong Kong)",
            Self::EnScots => "Scottish English / Scots",
            Self::KoSeoul => "표준어 (서울·경기) · ko-seoul",
            Self::JjeKr => "제주어 (濟州語) · jje-KR",
            Self::KoGyeong => "경상도 방언 (부산·대구)",
            Self::KoJeolla => "전라도 방언 (광주·전주)",
            Self::JaTokyo => "標準語（東京） · ja-tokyo",
            Self::JaKansai => "関西弁（大阪・京都） · ja-kansai",
            Self::JaHakata => "博多弁（福岡） · ja-hakata",
            Self::JaTohoku => "東北弁 · ja-tohoku",
            Self::RyuOkinawa => "沖縄口（ウチナーグチ） · ryu-JP",
        }
    }

    /// 頂部選單列緊湊語言＋方言膠囊標記
    pub const fn menubar_pill_badge(self) -> &'static str {
        match self {
            Self::YueHk => "繁·粵",
            Self::YueGz => "繁·穗",
            Self::NanTw => "繁·閩",
            Self::Hak => "繁·客",
            Self::CmnTw => "繁·國",
            Self::EnUsGeneral => "EN·US",
            Self::EnGbReceived => "EN·UK",
            Self::EnHk => "EN·HK",
            Self::EnScots => "EN·SCO",
            Self::KoSeoul => "한·서울",
            Self::JjeKr => "한·제주",
            Self::KoGyeong => "한·경상",
            Self::KoJeolla => "한·전라",
            Self::JaTokyo => "日·東京",
            Self::JaKansai => "日·関西",
            Self::JaHakata => "日·博多",
            Self::JaTohoku => "日·東北",
            Self::RyuOkinawa => "日·沖縄",
        }
    }

    /// 判斷此口語方言是否適用於指定書面語系（繁體中文與簡體中文共用華語系口語方言）
    pub const fn supports_locale(self, locale: LocaleId) -> bool {
        let avail = locale.available_dialects();
        let mut i = 0usize;
        while i < avail.len() {
            if avail[i] as u8 == self as u8 {
                return true;
            }
            i += 1;
        }
        false
    }
}

/// 完整語言＋方言設定組合（供 OOBE 安裝精靈、桌面系統設定與雲端備份共用）
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LanguageProfile {
    pub written: LocaleId,
    pub dialect: DialectId,
    pub dictate_to_standard_written: bool,
}

impl Default for LanguageProfile {
    fn default() -> Self {
        Self::new(LocaleId::ZhHk, DialectId::YueHk)
    }
}

impl LanguageProfile {
    /// 建立語言＋方言組合；若傳入不屬於該書面語言之方言，自動正規化為該語言預設方言
    pub fn new(written: LocaleId, dialect: DialectId) -> Self {
        let valid_dialect = if dialect.supports_locale(written) {
            dialect
        } else {
            written.default_dialect()
        };
        Self {
            written,
            dialect: valid_dialect,
            dictate_to_standard_written: true,
        }
    }

    pub fn from_wire_bytes(
        locale_code: &[u8; 8],
        dialect_code: &[u8; 12],
        dictate_to_standard_written: bool,
    ) -> Self {
        let written = LocaleId::from_locale_bytes(locale_code);
        let parsed_dialect = DialectId::from_dialect_bytes(dialect_code, written);
        let mut p = Self::new(written, parsed_dialect);
        p.dictate_to_standard_written = dictate_to_standard_written;
        p
    }

    /// 切換書面顯示語言（若原方言不屬於新語言，自動切換至新語言之預設方言）
    pub fn set_written_locale(&mut self, written: LocaleId) {
        self.written = written;
        if !self.dialect.supports_locale(written) {
            self.dialect = written.default_dialect();
        }
    }

    /// 僅切換當前書面語言下轄之口語方言（不影響 UI 書面文字）
    pub fn set_dialect(&mut self, dialect: DialectId) -> bool {
        if !dialect.supports_locale(self.written) {
            return false;
        }
        self.dialect = dialect;
        true
    }

    /// 於當前書面語言之可選方言清單內循環切換下一個方言
    pub fn cycle_dialect_in_current_locale(&mut self) -> DialectId {
        let list = self.written.available_dialects();
        let mut pos = 0usize;
        let mut i = 0usize;
        while i < list.len() {
            if list[i] == self.dialect {
                pos = (i + 1) % list.len();
                break;
            }
            i += 1;
        }
        self.dialect = list[pos];
        self.dialect
    }

    pub const fn to_ipc_payload(self) -> LanguageProfilePayload {
        LanguageProfilePayload::new(
            self.written.to_locale_bytes(),
            self.dialect.to_dialect_bytes(),
            self.dictate_to_standard_written,
        )
    }
}


/// 系統鍵盤輸入法（獨立於書面顯示語言與語音方言，對應頂部 macOS 式選單列輸入法切換器）
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum InputMethodId {
    Quick = 0,           // 速成（支援繁／簡輸出切換）
    Cangjie = 1,         // 倉頡（支援繁／簡輸出切換）
    Jyutping = 2,        // 香港粵拼／廣東話拼音（支援繁／簡輸出切換）
    Abc = 3,             // English (ABC)
    Korean2Set = 4,      // 한국어 (두벌식 兩套式)
    JapaneseKana = 5,    // 日本語 (ローマ字)
    Pinyin = 6,          // 漢語拼音（支援繁／簡輸出切換、v→ü）
    Zhuyin = 7,          // 注音（台灣大千 ㄅㄆㄇㄈ，支援繁／簡輸出切換）
    Korean3Set = 8,      // 한국어 (세벌식 390 三套式)
    KoreanRomaja = 9,    // 한국어 (Romaja 羅馬字轉寫)
    JapaneseJisKana = 10,// 日本語 (かな入力 JIS 鍵位)
}

pub const ALL_INPUT_METHODS: [InputMethodId; 11] = [
    InputMethodId::Quick,
    InputMethodId::Cangjie,
    InputMethodId::Jyutping,
    InputMethodId::Abc,
    InputMethodId::Korean2Set,
    InputMethodId::JapaneseKana,
    InputMethodId::Pinyin,
    InputMethodId::Zhuyin,
    InputMethodId::Korean3Set,
    InputMethodId::KoreanRomaja,
    InputMethodId::JapaneseJisKana,
];

impl InputMethodId {
    pub const fn bit_mask(self) -> u16 {
        1u16 << (self as u8)
    }

    pub const fn all_valid_mask() -> u16 {
        (1u16 << ALL_INPUT_METHODS.len()) - 1
    }

    /// 預設啟用清爽組合（速成、倉頡、ABC），其餘輸入法按語系自動帶入或於系統設定勾選啟用
    pub const fn default_enabled_mask_for_locale(locale: LocaleId) -> u16 {
        let base = Self::Quick.bit_mask() | Self::Cangjie.bit_mask() | Self::Abc.bit_mask();
        base | Self::default_for_locale(locale).bit_mask()
    }

    pub const fn index(self) -> usize {
        self as usize
    }

    pub const fn from_index(idx: usize) -> Option<Self> {
        if idx < ALL_INPUT_METHODS.len() {
            Some(ALL_INPUT_METHODS[idx])
        } else {
            None
        }
    }

    pub const fn default_for_locale(locale: LocaleId) -> Self {
        match locale {
            LocaleId::ZhHk => Self::Quick,
            LocaleId::EnUs => Self::Abc,
            LocaleId::KoKr => Self::Korean2Set,
            LocaleId::JaJp => Self::JapaneseKana,
            LocaleId::ZhCn => Self::Pinyin,
        }
    }

    pub const fn cycle_next(self) -> Self {
        match self {
            Self::Quick => Self::Cangjie,
            Self::Cangjie => Self::Jyutping,
            Self::Jyutping => Self::Abc,
            Self::Abc => Self::Korean2Set,
            Self::Korean2Set => Self::JapaneseKana,
            Self::JapaneseKana => Self::Pinyin,
            Self::Pinyin => Self::Zhuyin,
            Self::Zhuyin => Self::Korean3Set,
            Self::Korean3Set => Self::KoreanRomaja,
            Self::KoreanRomaja => Self::JapaneseJisKana,
            Self::JapaneseJisKana => Self::Quick,
        }
    }

    pub const fn is_chinese(self) -> bool {
        matches!(
            self,
            Self::Quick | Self::Cangjie | Self::Jyutping | Self::Pinyin | Self::Zhuyin
        )
    }

    pub const fn is_japanese(self) -> bool {
        matches!(self, Self::JapaneseKana | Self::JapaneseJisKana)
    }

    /// 頂部選單列右側輸入法圖示字樣（仿效 macOS 輸入法選單）
    pub const fn menubar_badge(self) -> &'static str {
        match self {
            Self::Quick => "速",
            Self::Cangjie => "倉",
            Self::Jyutping => "粵",
            Self::Abc => "ABC",
            Self::Korean2Set => "한",
            Self::JapaneseKana => "あ",
            Self::Pinyin => "拼",
            Self::Zhuyin => "ㄅ",
            Self::Korean3Set => "세",
            Self::KoreanRomaja => "KR",
            Self::JapaneseJisKana => "か",
        }
    }

    /// 於「系統設定」顯示之完整輸入法名稱
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Quick => "速成 (Quick)",
            Self::Cangjie => "倉頡 (Cangjie)",
            Self::Jyutping => "粵拼 (Jyutping)",
            Self::Abc => "ABC (English)",
            Self::Korean2Set => "한국어 (두벌식)",
            Self::JapaneseKana => "日本語 (ローマ字)",
            Self::Pinyin => "漢語拼音 (Pinyin)",
            Self::Zhuyin => "注音 (ㄅㄆㄇㄈ)",
            Self::Korean3Set => "한국어 (세벌식 390)",
            Self::KoreanRomaja => "한국어 (Romaja)",
            Self::JapaneseJisKana => "日本語 (かな入力)",
        }
    }
}

/// 語意化多語言書面字串鍵值（GUI 元件嚴禁硬編碼顯示文字）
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
    AppTextViewer,
    AppSandbox,
    BadgeNative,
    BadgeWin32,
    BadgeLinux,
    BadgeMac68k,
    SettingsLangLabel,
    SettingsLangCurrentName,
    SettingsSwitchAction,
    SettingsDialectLabel,
    SettingsDialectSwitchAction,
    SettingsDialectNote,
    SettingsImeLabel,
    SettingsImeSwitchAction,
    SettingsFormFactorLabel,
    SettingsBackendLabel,
    SettingsVisualSection,
    PerfTierCoreSolo,
    PerfTierPentium3,
    PerfTierMinimal,
    VfxAnimations,
    VfxTranslucency,
    VfxHoverJelly,
    VfxAmbientShadows,
    ToggleOn,
    ToggleOff,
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
    TextKey::AppTextViewer,
    TextKey::AppSandbox,
    TextKey::BadgeNative,
    TextKey::BadgeWin32,
    TextKey::BadgeLinux,
    TextKey::BadgeMac68k,
    TextKey::SettingsLangLabel,
    TextKey::SettingsLangCurrentName,
    TextKey::SettingsSwitchAction,
    TextKey::SettingsDialectLabel,
    TextKey::SettingsDialectSwitchAction,
    TextKey::SettingsDialectNote,
    TextKey::SettingsImeLabel,
    TextKey::SettingsImeSwitchAction,
    TextKey::SettingsFormFactorLabel,
    TextKey::SettingsBackendLabel,
    TextKey::SettingsVisualSection,
    TextKey::PerfTierCoreSolo,
    TextKey::PerfTierPentium3,
    TextKey::PerfTierMinimal,
    TextKey::VfxAnimations,
    TextKey::VfxTranslucency,
    TextKey::VfxHoverJelly,
    TextKey::VfxAmbientShadows,
    TextKey::ToggleOn,
    TextKey::ToggleOff,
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
        LocaleId::ZhCn => match key {
            TextKey::DesktopContext => "桌面",
            TextKey::MenuFile => "文件",
            TextKey::MenuEdit => "编辑",
            TextKey::MenuView => "视图",
            TextKey::MenuWindow => "窗口",
            TextKey::MenuHelp => "帮助",
            TextKey::ClockSample => "12月13日 3:30 PM",
            TextKey::SearchPlaceholder => "搜索...",
            TextKey::AllAppsTab => "所有应用",
            TextKey::WidgetsTab => "小组件",
            TextKey::FindSystemAppsHint => "搜索已安装应用与系统工具...",
            TextKey::WidgetsEmptyHint => "小组件面板就绪（尚未固定第三方小组件）",
            TextKey::CatSystemTools => "系统与管理",
            TextKey::CatSecurityAdmin => "安全与防护",
            TextKey::CatInstalledApps => "已安装应用",
            TextKey::ModeDesktop => "桌面模式",
            TextKey::ModeTwoInOne => "二合一触控",
            TextKey::ModeFullscreen => "全屏",
            TextKey::ModeAutoHmi => "车载界面",
            TextKey::AppFiles => "文件管理",
            TextKey::AppTerminal => "终端",
            TextKey::AppSettings => "系统设置",
            TextKey::AppSecurity => "安全中心",
            TextKey::AppTextViewer => "文本查看器",
            TextKey::AppSandbox => "沙盒画布",
            TextKey::BadgeNative => "原生",
            TextKey::BadgeWin32 => "Win32",
            TextKey::BadgeLinux => "Linux",
            TextKey::BadgeMac68k => "Mac68k",
            TextKey::SettingsLangLabel => "系统显示语言（标准书面界面）",
            TextKey::SettingsLangCurrentName => "简体中文（标准书面语）",
            TextKey::SettingsSwitchAction => "切换语言",
            TextKey::SettingsDialectLabel => "语音助手及 AI 方言",
            TextKey::SettingsDialectSwitchAction => "切换方言",
            TextKey::SettingsDialectNote => "仅用于语音助手、听写与 AI 对话；界面维持标准书面语",
            TextKey::SettingsImeLabel => "键盘输入法（与顶部菜单栏同步）",
            TextKey::SettingsImeSwitchAction => "切换输入法",
            TextKey::SettingsFormFactorLabel => "形态与输入策略",
            TextKey::SettingsBackendLabel => "图形合成后端",
            TextKey::SettingsVisualSection => "视觉效果与硬件性能评级",
            TextKey::PerfTierCoreSolo => "极致设备画面特效",
            TextKey::PerfTierPentium3 => "入门设备画面特效",
            TextKey::PerfTierMinimal => "经典设备画面特效",
            TextKey::VfxAnimations => "窗口与分页动画",
            TextKey::VfxTranslucency => "毛玻璃半透明",
            TextKey::VfxHoverJelly => "悬停放大与果冻",
            TextKey::VfxAmbientShadows => "柔和环境阴影",
            TextKey::ToggleOn => "开",
            TextKey::ToggleOff => "关",
            TextKey::FilesVfsHeader => "CoW 加密文件系统（Merkle 验证已启用）",
            TextKey::FilesStreamEncrypted => "所有文件与数据流均以零拷贝加密存储",
            TextKey::SecurityIommuHeader => "硬件 IOMMU 默认拒绝 DMA 防护",
            TextKey::SecurityMdmHeader => "MDM 策略与双槽加密持久化",
            TextKey::SecurityActiveEnforced => "隔离防护已强制启用",
            TextKey::TerminalWelcome => "Liberate — LB Kernel 交互式终端",
            TextKey::TerminalPromptHint => "输入 help 查看命令；Tab 自动补全",
            TextKey::OverlayMdmLockTitle => "设备已由安全策略锁定",
            TextKey::OverlaySafetyTitle => "系统安全警告",
            TextKey::OverlaySystemTitle => "Liberate 系统通知",
        },
        LocaleId::ZhHk => match key {
            TextKey::DesktopContext => "桌面",
            TextKey::MenuFile => "檔案",
            TextKey::MenuEdit => "編輯",
            TextKey::MenuView => "檢視",
            TextKey::MenuWindow => "視窗",
            TextKey::MenuHelp => "說明",
            TextKey::ClockSample => "12月11日 週五 16:10",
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
            TextKey::AppTextViewer => "文字檢視器",
            TextKey::AppSandbox => "沙盒畫布",
            TextKey::BadgeNative => "原生",
            TextKey::BadgeWin32 => "Win32",
            TextKey::BadgeLinux => "Linux",
            TextKey::BadgeMac68k => "Mac68k",
            TextKey::SettingsLangLabel => "系統顯示語言（標準書面介面）",
            TextKey::SettingsLangCurrentName => "繁體中文（標準書面語）",
            TextKey::SettingsSwitchAction => "切換語言",
            TextKey::SettingsDialectLabel => "語音助理及 AI 方言",
            TextKey::SettingsDialectSwitchAction => "切換方言",
            TextKey::SettingsDialectNote => "僅用於語音助理、聽寫與 AI 對答；介面維持標準書面語",
            TextKey::SettingsImeLabel => "鍵盤輸入法（與頂部選單列同步）",
            TextKey::SettingsImeSwitchAction => "切換輸入法",
            TextKey::SettingsFormFactorLabel => "組態與輸入策略",
            TextKey::SettingsBackendLabel => "圖形合成後端",
            TextKey::SettingsVisualSection => "視覺效果與硬件性能評級",
            TextKey::PerfTierCoreSolo => "極致裝置畫面特效",
            TextKey::PerfTierPentium3 => "入門裝置畫面特效",
            TextKey::PerfTierMinimal => "經典裝置畫面特效",
            TextKey::VfxAnimations => "視窗與分頁動畫",
            TextKey::VfxTranslucency => "毛玻璃半透明",
            TextKey::VfxHoverJelly => "懸浮放大與果凍",
            TextKey::VfxAmbientShadows => "柔和環境陰影",
            TextKey::ToggleOn => "開",
            TextKey::ToggleOff => "關",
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
            TextKey::ClockSample => "Fri 11 Dec  16:10",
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
            TextKey::AppTextViewer => "Text Viewer",
            TextKey::AppSandbox => "Sandbox",
            TextKey::BadgeNative => "Native",
            TextKey::BadgeWin32 => "Win32",
            TextKey::BadgeLinux => "Linux",
            TextKey::BadgeMac68k => "Mac68k",
            TextKey::SettingsLangLabel => "Display Language (Written UI)",
            TextKey::SettingsLangCurrentName => "English (Standard Written)",
            TextKey::SettingsSwitchAction => "Switch",
            TextKey::SettingsDialectLabel => "Voice Assistant & AI Dialect",
            TextKey::SettingsDialectSwitchAction => "Change",
            TextKey::SettingsDialectNote => "Applies to Voice & AI only; UI stays in standard written text",
            TextKey::SettingsImeLabel => "Input Source (Synced with Menu Bar)",
            TextKey::SettingsImeSwitchAction => "Switch Input",
            TextKey::SettingsFormFactorLabel => "Form-Factor & Input Policy",
            TextKey::SettingsBackendLabel => "Graphics Compositor Tier",
            TextKey::SettingsVisualSection => "Visual Effects & Hardware Tier",
            TextKey::PerfTierCoreSolo => "Ultra Device Visual Effects",
            TextKey::PerfTierPentium3 => "Entry Device Visual Effects",
            TextKey::PerfTierMinimal => "Classic Device Visual Effects",
            TextKey::VfxAnimations => "UI Animations",
            TextKey::VfxTranslucency => "Translucency",
            TextKey::VfxHoverJelly => "Hover & Jelly",
            TextKey::VfxAmbientShadows => "Ambient Shadows",
            TextKey::ToggleOn => "ON",
            TextKey::ToggleOff => "OFF",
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
        LocaleId::KoKr => match key {
            TextKey::DesktopContext => "데스크톱",
            TextKey::MenuFile => "파일",
            TextKey::MenuEdit => "편집",
            TextKey::MenuView => "보기",
            TextKey::MenuWindow => "창",
            TextKey::MenuHelp => "도움말",
            TextKey::ClockSample => "12월 11일 (금) 16:10",
            TextKey::SearchPlaceholder => "검색...",
            TextKey::AllAppsTab => "모든 앱",
            TextKey::WidgetsTab => "위젯",
            TextKey::FindSystemAppsHint => "설치된 앱 및 시스템 도구 검색...",
            TextKey::WidgetsEmptyHint => "위젯 보드 준비 완료",
            TextKey::CatSystemTools => "시스템 및 관리",
            TextKey::CatSecurityAdmin => "보안 및 보호",
            TextKey::CatInstalledApps => "설치된 애플리케이션",
            TextKey::ModeDesktop => "데스크톱",
            TextKey::ModeTwoInOne => "2-in-1 터치",
            TextKey::ModeFullscreen => "전체 화면",
            TextKey::ModeAutoHmi => "차량용 HMI",
            TextKey::AppFiles => "파일 관리",
            TextKey::AppTerminal => "터미널",
            TextKey::AppSettings => "시스템 설정",
            TextKey::AppSecurity => "보안 센터",
            TextKey::AppTextViewer => "텍스트 뷰어",
            TextKey::AppSandbox => "샌드박스",
            TextKey::BadgeNative => "네이티브",
            TextKey::BadgeWin32 => "Win32",
            TextKey::BadgeLinux => "Linux",
            TextKey::BadgeMac68k => "Mac68k",
            TextKey::SettingsLangLabel => "시스템 표시 언어 (표준 문어 UI)",
            TextKey::SettingsLangCurrentName => "한국어 (표준 문어)",
            TextKey::SettingsSwitchAction => "언어 변경",
            TextKey::SettingsDialectLabel => "음성 비서 및 AI 방언",
            TextKey::SettingsDialectSwitchAction => "방언 변경",
            TextKey::SettingsDialectNote => "음성 비서·받아쓰기·AI 전용 (UI는 표준 문어체 유지)",
            TextKey::SettingsImeLabel => "키보드 입력기 (메뉴 막대와 동기화)",
            TextKey::SettingsImeSwitchAction => "입력기 전환",
            TextKey::SettingsFormFactorLabel => "폼팩터 및 입력 정책",
            TextKey::SettingsBackendLabel => "그래픽 컴포지터 백엔드",
            TextKey::SettingsVisualSection => "시각 효과 및 하드웨어 등급",
            TextKey::PerfTierCoreSolo => "울트라 기기 시각 효과",
            TextKey::PerfTierPentium3 => "입문 기기 시각 효과",
            TextKey::PerfTierMinimal => "클래식 기기 시각 효과",
            TextKey::VfxAnimations => "UI 애니메이션",
            TextKey::VfxTranslucency => "반투명 유리",
            TextKey::VfxHoverJelly => "호버 및 젤리",
            TextKey::VfxAmbientShadows => "부드러운 그림자",
            TextKey::ToggleOn => "켜짐",
            TextKey::ToggleOff => "꺼짐",
            TextKey::FilesVfsHeader => "마운트된 암호화 CoW VFS 스트림",
            TextKey::FilesStreamEncrypted => "BLAKE3 + 봉투 암호화 활성화됨",
            TextKey::SecurityIommuHeader => "IOMMU 기본 거부 DMA 보호 게이트",
            TextKey::SecurityMdmHeader => "MDM 재전송 방지 및 VRAM 세대 격리",
            TextKey::SecurityActiveEnforced => "활성화됨 · 강제 적용 중",
            TextKey::TerminalWelcome => "Liberate 터미널 (LB Kernel © HKERX)",
            TextKey::TerminalPromptHint => "uname / iommu / vfs 명령으로 커널 상태 확인",
            TextKey::OverlayMdmLockTitle => "Liberate 신뢰 잠금  |  MDM 보호 활성화",
            TextKey::OverlaySafetyTitle => "Liberate 안전 중요 시스템 오버레이",
            TextKey::OverlaySystemTitle => "Liberate 시스템 오버레이",
        },
        LocaleId::JaJp => match key {
            TextKey::DesktopContext => "デスクトップ",
            TextKey::MenuFile => "ファイル",
            TextKey::MenuEdit => "編集",
            TextKey::MenuView => "表示",
            TextKey::MenuWindow => "ウインドウ",
            TextKey::MenuHelp => "ヘルプ",
            TextKey::ClockSample => "12月11日(金) 16:10",
            TextKey::SearchPlaceholder => "検索...",
            TextKey::AllAppsTab => "すべてのアプリ",
            TextKey::WidgetsTab => "ウィジェット",
            TextKey::FindSystemAppsHint => "アプリとシステムツールを検索...",
            TextKey::WidgetsEmptyHint => "ウィジェットボード準備完了",
            TextKey::CatSystemTools => "システムと管理",
            TextKey::CatSecurityAdmin => "セキュリティと保護",
            TextKey::CatInstalledApps => "インストール済みアプリ",
            TextKey::ModeDesktop => "デスクトップ",
            TextKey::ModeTwoInOne => "2-in-1 タッチ",
            TextKey::ModeFullscreen => "フルスクリーン",
            TextKey::ModeAutoHmi => "車載 HMI",
            TextKey::AppFiles => "ファイル",
            TextKey::AppTerminal => "ターミナル",
            TextKey::AppSettings => "システム設定",
            TextKey::AppSecurity => "セキュリティ",
            TextKey::AppTextViewer => "テキストビューア",
            TextKey::AppSandbox => "サンドボックス",
            TextKey::BadgeNative => "ネイティブ",
            TextKey::BadgeWin32 => "Win32",
            TextKey::BadgeLinux => "Linux",
            TextKey::BadgeMac68k => "Mac68k",
            TextKey::SettingsLangLabel => "システム表示言語（標準書き言葉 UI）",
            TextKey::SettingsLangCurrentName => "日本語（標準書き言葉）",
            TextKey::SettingsSwitchAction => "言語切替",
            TextKey::SettingsDialectLabel => "音声アシスタント・AI方言",
            TextKey::SettingsDialectSwitchAction => "方言切替",
            TextKey::SettingsDialectNote => "音声認識とAI応答のみに適用（UIは標準語を維持）",
            TextKey::SettingsImeLabel => "キーボード入力ソース（メニューバーと連動）",
            TextKey::SettingsImeSwitchAction => "入力切替",
            TextKey::SettingsFormFactorLabel => "フォームファクタと入力方式",
            TextKey::SettingsBackendLabel => "グラフィックス合成バックエンド",
            TextKey::SettingsVisualSection => "視覚効果とハードウェア評価",
            TextKey::PerfTierCoreSolo => "アルティメット端末エフェクト",
            TextKey::PerfTierPentium3 => "エントリー端末エフェクト",
            TextKey::PerfTierMinimal => "クラシック端末エフェクト",
            TextKey::VfxAnimations => "アニメーション",
            TextKey::VfxTranslucency => "半透明ガラス",
            TextKey::VfxHoverJelly => "ホバー・ゼリー",
            TextKey::VfxAmbientShadows => "環境シャドウ",
            TextKey::ToggleOn => "ON",
            TextKey::ToggleOff => "OFF",
            TextKey::FilesVfsHeader => "マウント済み暗号化 CoW VFS ストリーム",
            TextKey::FilesStreamEncrypted => "BLAKE3 + エンベロープ暗号化 有効",
            TextKey::SecurityIommuHeader => "IOMMU デフォルト拒否 DMA ゲート",
            TextKey::SecurityMdmHeader => "MDM リプレイ防止・VRAM 世代分離",
            TextKey::SecurityActiveEnforced => "有効 · 強制保護中",
            TextKey::TerminalWelcome => "Liberate ターミナル (LB Kernel © HKERX)",
            TextKey::TerminalPromptHint => "uname / iommu / vfs でカーネル状態を確認",
            TextKey::OverlayMdmLockTitle => "Liberate トラステッドロック  |  MDM 保護中",
            TextKey::OverlaySafetyTitle => "Liberate 安全重要オーバーレイ",
            TextKey::OverlaySystemTitle => "Liberate システムオーバーレイ",
        },
    }
}


pub const fn perf_tier_key(tier: HardwarePerfTier) -> TextKey {
    match tier {
        HardwarePerfTier::CoreSoloOrAbove => TextKey::PerfTierCoreSolo,
        HardwarePerfTier::Pentium3Class => TextKey::PerfTierPentium3,
        HardwarePerfTier::EmbeddedMinimal => TextKey::PerfTierMinimal,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_four_written_locales_and_eighteen_dialects_hierarchy() {
        for &loc in &ALL_LOCALES {
            assert_eq!(LocaleId::from_locale_bytes(&loc.to_locale_bytes()), loc);
            assert!(loc.default_dialect().supports_locale(loc));
            assert!(!loc.available_dialects().is_empty());
            for &k in ALL_TEXT_KEYS {
                assert!(!tr(loc, k).is_empty());
            }
        }

        for &d in &ALL_DIALECTS {
            let parent = d.parent_locale();
            assert_eq!(DialectId::from_dialect_bytes(&d.to_dialect_bytes(), parent), d);
        }
    }

    #[test]
    fn verify_dialect_only_affects_voice_ai_payload_not_standard_written_ui() {
        // 1. 繁體中文：切換廣東話 (yue-HK) 與國語 (cmn-TW)，UI 書面字串維持 100% 相同，僅語音/AI 封包改變
        let mut zh_prof = LanguageProfile::new(LocaleId::ZhHk, DialectId::YueHk);
        let ui_before = tr(zh_prof.written, TextKey::AllAppsTab);
        assert_eq!(zh_prof.to_ipc_payload().dialect_str(), "yue-HK");
        assert!(zh_prof.set_dialect(DialectId::CmnTw));
        assert_eq!(tr(zh_prof.written, TextKey::AllAppsTab), ui_before);
        assert_eq!(zh_prof.to_ipc_payload().dialect_str(), "cmn-TW");

        // 拒絕混搭跨語言之方言（例如在繁體中文下直接套用濟州語會回傳 false）
        assert!(!zh_prof.set_dialect(DialectId::JjeKr));

        // 2. 韓文 (한국어)：首爾標準語 -> 切換至濟州語 (jje-KR)
        let mut ko_prof = LanguageProfile::new(LocaleId::KoKr, DialectId::KoSeoul);
        assert_eq!(ko_prof.cycle_dialect_in_current_locale(), DialectId::JjeKr);
        assert_eq!(ko_prof.to_ipc_payload().written_str(), "ko-KR");
        assert_eq!(ko_prof.to_ipc_payload().dialect_str(), "jje-KR");
        assert_eq!(tr(ko_prof.written, TextKey::AppSettings), "시스템 설정");

        // 3. 日文 (日本語)：東京標準語 -> 切換至關西腔 (ja-kansai)
        let mut ja_prof = LanguageProfile::new(LocaleId::JaJp, DialectId::JaTokyo);
        assert_eq!(ja_prof.cycle_dialect_in_current_locale(), DialectId::JaKansai);
        assert_eq!(ja_prof.to_ipc_payload().written_str(), "ja-JP");
        assert_eq!(ja_prof.to_ipc_payload().dialect_str(), "ja-kansai");
        assert_eq!(tr(ja_prof.written, TextKey::AppSettings), "システム設定");
    }

    #[test]
    fn verify_input_method_cycling_is_independent_of_display_language() {
        let mut ime = InputMethodId::default_for_locale(LocaleId::ZhHk);
        assert_eq!(ime, InputMethodId::Quick);
        assert_eq!(ime.menubar_badge(), "速");
        ime = ime.cycle_next();
        assert_eq!(ime.menubar_badge(), "倉");
        for &m in &ALL_INPUT_METHODS {
            assert!(!m.menubar_badge().is_empty());
            assert!(!m.display_name().is_empty());
        }
    }


    #[test]
    fn verify_zh_cn_locale_roundtrip_and_translations() {
        let b = LocaleId::ZhCn.to_locale_bytes();
        assert_eq!(LocaleId::from_locale_bytes(&b), LocaleId::ZhCn);
        assert_eq!(LocaleId::from_locale_bytes(b"zh-HK\0\0\0"), LocaleId::ZhHk);
        assert_eq!(LocaleId::ZhCn.short_badge(), "简");
        assert_eq!(tr(LocaleId::ZhCn, TextKey::AppSettings), "系统设置");
        assert_eq!(tr(LocaleId::ZhCn, TextKey::SettingsLangCurrentName), "简体中文（标准书面语）");
    }

}
