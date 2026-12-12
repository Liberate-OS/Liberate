// abi/src/ipc_proto.rs
#![forbid(unsafe_code)]

use bitflags::bitflags;

pub const MAX_HOISTED_MENU_ITEMS: usize = 6;
pub const MAX_MENU_ITEM_LABEL: usize = 12;
pub const MAX_APP_TITLE_BYTES: usize = 20;

/// 能力維度 1A：觀看距離分級（取代寫死 DeviceType，容納未來新型裝置）
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ViewingDistanceClass {
    HeadlessEmbedded = 0, // 無螢幕嵌入式／工業節點
    NearHandheld = 1,     // ~30cm 手機／掌機
    MediumDesktop = 2,    // ~55-75cm 傳統電腦／筆電／二合一平板
    AutomotiveDash = 3,   // ~80cm 車載儀表與中控 HMI
    FarTenFoot = 4,       // ~2.5m+ 智能電視／投影大屏
}

/// 能力維度 1B：異形屏／圓角／TV Overscan 安全邊距
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SafeAreaInsets {
    pub top: u16,
    pub bottom: u16,
    pub left: u16,
    pub right: u16,
}

impl SafeAreaInsets {
    pub const ZERO: Self = Self {
        top: 0,
        bottom: 0,
        left: 0,
        right: 0,
    };

    pub const fn uniform(px: u16) -> Self {
        Self {
            top: px,
            bottom: px,
            left: px,
            right: px,
        }
    }
}

/// 能力維度 1C：顯示表面中繼資料（支援 0 至多個顯示口）
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DisplaySurfaceInfo {
    pub display_id: u16,
    pub width: u32,
    pub height: u32,
    pub pitch: u32,
    pub bpp: u16,
    pub dpi: u16,
    pub distance_class: ViewingDistanceClass,
    pub safe_insets: SafeAreaInsets,
}

impl DisplaySurfaceInfo {
    pub const fn desktop_default(width: u32, height: u32, bpp: u16) -> Self {
        Self {
            display_id: 0,
            width,
            height,
            pitch: width * ((bpp as u32 + 7) / 8),
            bpp,
            dpi: 96,
            distance_class: ViewingDistanceClass::MediumDesktop,
            safe_insets: SafeAreaInsets::ZERO,
        }
    }

    pub const fn headless() -> Self {
        Self {
            display_id: 0,
            width: 0,
            height: 0,
            pitch: 0,
            bpp: 0,
            dpi: 0,
            distance_class: ViewingDistanceClass::HeadlessEmbedded,
            safe_insets: SafeAreaInsets::ZERO,
        }
    }

    /// 計算扣除安全邊距後之可用內容區 (x, y, w, h)
    pub const fn usable_rect(&self) -> (u32, u32, u32, u32) {
        let l = self.safe_insets.left as u32;
        let r = self.safe_insets.right as u32;
        let t = self.safe_insets.top as u32;
        let b = self.safe_insets.bottom as u32;
        let w = self.width.saturating_sub(l.saturating_add(r));
        let h = self.height.saturating_sub(t.saturating_add(b));
        (l, t, w, h)
    }
}

bitflags! {
    /// 能力維度 2A：運行期可熱插拔之輸入模態遮罩
    #[repr(transparent)]
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct InputModalityMask: u32 {
        const POINTER       = 1 << 0; // 滑鼠／觸控板游標
        const TOUCH         = 1 << 1; // 多點直接觸控
        const NAV_FOCUS     = 1 << 2; // 電視遙控方向鍵／無障礙焦點導航
        const HW_KEYBOARD   = 1 << 3; // 實體鍵盤（二合一拔除時即時清除此位元）
        const VOICE_GESTURE = 1 << 4; // 語音／空間手勢／新型感測器
        const ROTARY_DIAL   = 1 << 5; // 車載旋鈕／工業編碼器
    }
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TouchPhase {
    Began = 0,
    Moved = 1,
    Ended = 2,
    Cancelled = 3,
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum NavAction {
    Up = 0,
    Down = 1,
    Left = 2,
    Right = 3,
    Confirm = 4,
    Back = 5,
    Home = 6,
    ToggleAllApps = 7,
}

/// 能力維度 2B：統一輸入與模態熱切換 IPC 訊息
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum InputEventMsg {
    PointerMove { x: i32, y: i32 },
    PointerButton { button: u8, pressed: bool, x: i32, y: i32 },
    TouchContact { contact_id: u8, phase: TouchPhase, x: i32, y: i32 },
    KeyInput { keycode: u16, modifiers: u8, pressed: bool },
    SemanticNav { action: NavAction },
    ModalityChanged { active_mask: InputModalityMask },
}

/// 能力維度 3A：動態視窗與外殼佈局策略
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ShellLayoutPolicy {
    Headless = 0,
    FreeformDesktop = 1,    // 傳統電腦／插上鍵盤之二合一平板
    TiledSplit = 2,         // 純觸控平板／二合一拔除鍵盤模式
    FullscreenStack = 3,    // 智能手機／智能電視 10-foot 介面
    KioskAutomotiveHmi = 4, // 車載電腦／工業單一安全儀表
}

/// 能力維度 3B：雲端整體備份之版面組態標籤（跨組態同步設定與桌布，同時隔離不相容圖示座標）
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LayoutProfileTag {
    DesktopFreeform = 0,
    TabletTouch = 1,
    HandheldCompact = 2,
    TenFootTv = 3,
    AutomotiveHmi = 4,
}

impl LayoutProfileTag {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::DesktopFreeform),
            1 => Some(Self::TabletTouch),
            2 => Some(Self::HandheldCompact),
            3 => Some(Self::TenFootTv),
            4 => Some(Self::AutomotiveHmi),
            _ => None,
        }
    }
}

/// 依當前顯示距離與活動輸入模態即時推導最佳佈局策略
pub const fn derive_shell_layout_policy(
    surface: &DisplaySurfaceInfo,
    modalities: InputModalityMask,
) -> ShellLayoutPolicy {
    if surface.width == 0
        || surface.height == 0
        || matches!(surface.distance_class, ViewingDistanceClass::HeadlessEmbedded)
    {
        return ShellLayoutPolicy::Headless;
    }
    match surface.distance_class {
        ViewingDistanceClass::HeadlessEmbedded => ShellLayoutPolicy::Headless,
        ViewingDistanceClass::AutomotiveDash => ShellLayoutPolicy::KioskAutomotiveHmi,
        ViewingDistanceClass::FarTenFoot | ViewingDistanceClass::NearHandheld => {
            ShellLayoutPolicy::FullscreenStack
        }
        ViewingDistanceClass::MediumDesktop => {
            if modalities.contains(InputModalityMask::POINTER)
                || modalities.contains(InputModalityMask::HW_KEYBOARD)
            {
                ShellLayoutPolicy::FreeformDesktop
            } else if modalities.contains(InputModalityMask::TOUCH) {
                ShellLayoutPolicy::TiledSplit
            } else {
                ShellLayoutPolicy::FullscreenStack
            }
        }
    }
}

/// 能力維度 4：受信任覆蓋層（統一服務 MDM 遙距鎖屏與車載／工業緊急警示畫面）
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TrustedOverlayKind {
    None = 0,
    SystemToast = 1,
    MdmRemoteLock = 2,
    SafetyCriticalAlert = 3,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TrustedOverlayMsg {
    pub kind: TrustedOverlayKind,
    pub block_normal_input: bool,
    pub display_epoch: u16,
    pub status_len: u8,
    pub status_text: [u8; 40],
}

impl TrustedOverlayMsg {
    pub const fn none() -> Self {
        Self {
            kind: TrustedOverlayKind::None,
            block_normal_input: false,
            display_epoch: 0,
            status_len: 0,
            status_text: [0u8; 40],
        }
    }

    pub fn new(kind: TrustedOverlayKind, block_input: bool, epoch: u16, text: &str) -> Self {
        let b = text.as_bytes();
        let take = b.len().min(40);
        let mut status_text = [0u8; 40];
        status_text[..take].copy_from_slice(&b[..take]);
        Self {
            kind,
            block_normal_input: block_input,
            display_epoch: epoch,
            status_len: take as u8,
            status_text,
        }
    }

    pub fn text_str(&self) -> &str {
        core::str::from_utf8(&self.status_text[..self.status_len as usize]).unwrap_or("")
    }
}

/// 跨系統人格來源標記（將 Win32 / Linux / Classic Mac 應用程式選單統一搬上頂部選單列）
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AppPersonalityOrigin {
    NativeLiberate = 0,
    WindowsPe32Plus = 1,
    LinuxElf64 = 2,
    ClassicMac68k = 3,
}

impl AppPersonalityOrigin {
    pub const fn badge(self) -> &'static str {
        match self {
            Self::NativeLiberate => "NATIVE",
            Self::WindowsPe32Plus => "WIN32",
            Self::LinuxElf64 => "LINUX",
            Self::ClassicMac68k => "MAC68K",
        }
    }
}

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MenuTopItem {
    pub command_id: u16,
    pub label_len: u8,
    pub label: [u8; MAX_MENU_ITEM_LABEL],
}

impl MenuTopItem {
    pub const fn empty() -> Self {
        Self {
            command_id: 0,
            label_len: 0,
            label: [0u8; MAX_MENU_ITEM_LABEL],
        }
    }

    pub fn new(command_id: u16, text: &str) -> Self {
        let b = text.as_bytes();
        let take = b.len().min(MAX_MENU_ITEM_LABEL);
        let mut label = [0u8; MAX_MENU_ITEM_LABEL];
        label[..take].copy_from_slice(&b[..take]);
        Self {
            command_id,
            label_len: take as u8,
            label,
        }
    }

    pub fn label_str(&self) -> &str {
        core::str::from_utf8(&self.label[..self.label_len as usize]).unwrap_or("")
    }
}

/// 全域選單上移匯出封包（由 Win32 HMENU / Linux AppMenu / Native App 推送至頂部選單列）
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct GlobalMenuBarExport {
    pub window_id: u32,
    pub origin: AppPersonalityOrigin,
    pub app_title_len: u8,
    pub app_title: [u8; MAX_APP_TITLE_BYTES],
    pub item_count: u8,
    pub items: [MenuTopItem; MAX_HOISTED_MENU_ITEMS],
}

impl GlobalMenuBarExport {
    pub fn new(
        window_id: u32,
        origin: AppPersonalityOrigin,
        title: &str,
        menus: &[(&str, u16)],
    ) -> Self {
        let tb = title.as_bytes();
        let t_take = tb.len().min(MAX_APP_TITLE_BYTES);
        let mut app_title = [0u8; MAX_APP_TITLE_BYTES];
        app_title[..t_take].copy_from_slice(&tb[..t_take]);

        let mut items = [MenuTopItem::empty(); MAX_HOISTED_MENU_ITEMS];
        let count = menus.len().min(MAX_HOISTED_MENU_ITEMS);
        let mut i = 0usize;
        while i < count {
            items[i] = MenuTopItem::new(menus[i].1, menus[i].0);
            i += 1;
        }
        Self {
            window_id,
            origin,
            app_title_len: t_take as u8,
            app_title,
            item_count: count as u8,
            items,
        }
    }

    pub fn app_title_str(&self) -> &str {
        core::str::from_utf8(&self.app_title[..self.app_title_len as usize]).unwrap_or("")
    }
}

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct GlobalMenuCommandInvoke {
    pub window_id: u32,
    pub command_id: u16,
}


/// 雙層語言與方言設定 IPC 封包：
/// - `written_locale`：標準書面顯示語系（如 `zh-HK`、`ko-KR`、`ja-JP`、`en-US`），確保 GUI 與第三方 App 維持標準書面寫法
/// - `spoken_dialect`：口語方言標籤（如 `yue-HK`、`jje-KR`、`ja-kansai`），專供語音助理、STT/TTS 與 AI 對答模型使用
/// - `dictate_to_standard_written`：語音聽寫時以方言辨識，並自動轉寫為標準書面語輸出
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LanguageProfilePayload {
    pub written_locale: [u8; 8],
    pub spoken_dialect: [u8; 12],
    pub dictate_to_standard_written: bool,
}

impl LanguageProfilePayload {
    pub const fn new(
        written_locale: [u8; 8],
        spoken_dialect: [u8; 12],
        dictate_to_standard_written: bool,
    ) -> Self {
        Self {
            written_locale,
            spoken_dialect,
            dictate_to_standard_written,
        }
    }

    pub fn written_str(&self) -> &str {
        let len = self
            .written_locale
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.written_locale.len());
        core::str::from_utf8(&self.written_locale[..len]).unwrap_or("")
    }

    pub fn dialect_str(&self) -> &str {
        let len = self
            .spoken_dialect
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.spoken_dialect.len());
        core::str::from_utf8(&self.spoken_dialect[..len]).unwrap_or("")
    }
}


/// 開機硬件圖形與算力評估等級（決定預設開啟之視覺效果組合）
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HardwarePerfTier {
    /// 低於 Pentium III 或極低記憶體嵌入式 (< 64 MiB RAM 或掃描線延遲極高)：預設關閉特效以保反應速度
    EmbeddedMinimal = 0,
    /// Pentium III 級別經典硬體 (~450MHz-1.1GHz / 64-255 MiB RAM)：預設開啟流暢動畫、SWAR 半透明與局部果凍懸浮，省去全畫面重度模糊陰影
    Pentium3Class = 1,
    /// Intel Core Solo 或以上現代硬體 (>= 1.2GHz / >= 256 MiB RAM 或具硬體 GPU)：預設全開所有全畫面特效與柔和環境陰影
    CoreSoloOrAbove = 2,
}

/// 系統視覺與動畫效果開關設定（可由硬件評估自動初始化，並於「系統設定」由用戶自由開關）
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VisualEffectsConfig {
    /// 開啟／關閉視窗、縮小放大視窗及 Start Screen 分頁過渡非線性動畫
    pub animations: bool,
    /// 毛玻璃半透明混色效果（關閉時自動退回高對比純色表面）
    pub translucency: bool,
    /// 按鈕滑鼠懸浮放大與接近邊緣時之磁吸果凍拉扯變形效果
    pub hover_jelly: bool,
    /// 全畫面多層柔和環境陰影（Core Solo 或以上預設開啟；Pentium III 預設精簡以保 60 FPS）
    pub ambient_shadows: bool,
}

impl Default for VisualEffectsConfig {
    fn default() -> Self {
        Self::core_solo_full()
    }
}

impl VisualEffectsConfig {
    pub const BIT_ANIMATIONS: u8 = 1 << 0;
    pub const BIT_TRANSLUCENCY: u8 = 1 << 1;
    pub const BIT_HOVER_JELLY: u8 = 1 << 2;
    pub const BIT_AMBIENT_SHADOWS: u8 = 1 << 3;

    pub const fn core_solo_full() -> Self {
        Self {
            animations: true,
            translucency: true,
            hover_jelly: true,
            ambient_shadows: true,
        }
    }

    pub const fn pentium3_smooth() -> Self {
        Self {
            animations: true,
            translucency: true,
            hover_jelly: true,
            ambient_shadows: false,
        }
    }

    pub const fn minimal_fast() -> Self {
        Self {
            animations: false,
            translucency: false,
            hover_jelly: false,
            ambient_shadows: false,
        }
    }

    pub const fn to_bits(self) -> u8 {
        let mut b = 0u8;
        if self.animations {
            b |= Self::BIT_ANIMATIONS;
        }
        if self.translucency {
            b |= Self::BIT_TRANSLUCENCY;
        }
        if self.hover_jelly {
            b |= Self::BIT_HOVER_JELLY;
        }
        if self.ambient_shadows {
            b |= Self::BIT_AMBIENT_SHADOWS;
        }
        b
    }

    pub const fn from_bits(bits: u8) -> Self {
        Self {
            animations: (bits & Self::BIT_ANIMATIONS) != 0,
            translucency: (bits & Self::BIT_TRANSLUCENCY) != 0,
            hover_jelly: (bits & Self::BIT_HOVER_JELLY) != 0,
            ambient_shadows: (bits & Self::BIT_AMBIENT_SHADOWS) != 0,
        }
    }
}

/// 依據可用記憶體、單條 1024px 掃描線微基準耗時 (微秒) 與是否具備硬體 GPU，自動評估預設特效組合
pub const fn assess_hardware_visual_tier(
    usable_ram_mib: u32,
    bench_1024px_scanline_us: u32,
    has_hw_gpu: bool,
) -> (HardwarePerfTier, VisualEffectsConfig) {
    if has_hw_gpu || (usable_ram_mib >= 256 && bench_1024px_scanline_us <= 22) {
        (
            HardwarePerfTier::CoreSoloOrAbove,
            VisualEffectsConfig::core_solo_full(),
        )
    } else if usable_ram_mib >= 64 && bench_1024px_scanline_us <= 95 {
        (
            HardwarePerfTier::Pentium3Class,
            VisualEffectsConfig::pentium3_smooth(),
        )
    } else {
        (
            HardwarePerfTier::EmbeddedMinimal,
            VisualEffectsConfig::minimal_fast(),
        )
    }
}
