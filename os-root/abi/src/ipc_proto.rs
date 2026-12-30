// abi/src/ipc_proto.rs
#![forbid(unsafe_code)]

use bitflags::bitflags;

pub const MAX_HOISTED_MENU_ITEMS: usize = 6;
pub const MAX_MENU_ITEM_LABEL: usize = 16;
pub const MAX_MENU_SUBITEMS: usize = 6;
pub const MAX_MENU_SUBITEM_LABEL: usize = 24;
pub const MAX_MENU_SHORTCUT_LABEL: usize = 8;
pub const MAX_APP_TITLE_BYTES: usize = 20;

pub const MENU_SUBITEM_FLAG_ENABLED: u8 = 1 << 0;
pub const MENU_SUBITEM_FLAG_SEPARATOR: u8 = 1 << 1;
pub const MENU_SUBITEM_FLAG_CHECKED: u8 = 1 << 2;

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
    PointerWheel { delta_x: i16, delta_y: i16, x: i32, y: i32 },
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


// =============================================================================
// 階段 15C：可擴展多格式二進位 / 五大 Linux 發行版 / 16·32·64 位元執行模式 ABI
// =============================================================================

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BinaryFormatKind {
    Elf64,
    Elf32,
    Pe32Plus,
    Pe32,
    Win16Ne,
    DosMzCom,
    ClassicMac68k,
    MachO64,
    WebAssembly,
    /// 開放外掛槽位：供未來新作業系統或容器格式熱插拔擴展，無須改動核心
    Custom(u16),
}

impl BinaryFormatKind {
    pub const fn wire_code(self) -> u32 {
        match self {
            Self::Elf64 => 1,
            Self::Elf32 => 2,
            Self::Pe32Plus => 3,
            Self::Pe32 => 4,
            Self::Win16Ne => 5,
            Self::DosMzCom => 6,
            Self::ClassicMac68k => 7,
            Self::MachO64 => 8,
            Self::WebAssembly => 9,
            Self::Custom(id) => 0x0001_0000 | (id as u32),
        }
    }

    pub const fn badge_str(self) -> &'static str {
        match self {
            Self::Elf64 => "ELF64",
            Self::Elf32 => "ELF32",
            Self::Pe32Plus => "WIN64",
            Self::Pe32 => "WIN32",
            Self::Win16Ne => "WIN16",
            Self::DosMzCom => "DOS16",
            Self::ClassicMac68k => "MAC68K",
            Self::MachO64 => "MACHO",
            Self::WebAssembly => "WASM",
            Self::Custom(_) => "PLUGIN",
        }
    }

    pub fn from_manifest_tag(tag: &str) -> Option<Self> {
        let t = tag.trim();
        if t.eq_ignore_ascii_case("elf64") || t.eq_ignore_ascii_case("linux64") {
            Some(Self::Elf64)
        } else if t.eq_ignore_ascii_case("elf32") || t.eq_ignore_ascii_case("linux32") {
            Some(Self::Elf32)
        } else if t.eq_ignore_ascii_case("pe32plus") || t.eq_ignore_ascii_case("win64") || t.eq_ignore_ascii_case("pe64") {
            Some(Self::Pe32Plus)
        } else if t.eq_ignore_ascii_case("pe32") || t.eq_ignore_ascii_case("win32") {
            Some(Self::Pe32)
        } else if t.eq_ignore_ascii_case("win16") || t.eq_ignore_ascii_case("ne") {
            Some(Self::Win16Ne)
        } else if t.eq_ignore_ascii_case("dos") || t.eq_ignore_ascii_case("mz") || t.eq_ignore_ascii_case("dos16") {
            Some(Self::DosMzCom)
        } else if t.eq_ignore_ascii_case("mac68k") {
            Some(Self::ClassicMac68k)
        } else if t.eq_ignore_ascii_case("macho") || t.eq_ignore_ascii_case("macho64") {
            Some(Self::MachO64)
        } else if t.eq_ignore_ascii_case("wasm") {
            Some(Self::WebAssembly)
        } else {
            None
        }
    }

    pub const fn default_origin(self) -> AppPersonalityOrigin {
        match self {
            Self::Elf64 | Self::Elf32 => AppPersonalityOrigin::LinuxElf64,
            Self::Pe32Plus | Self::Pe32 | Self::Win16Ne | Self::DosMzCom => {
                AppPersonalityOrigin::WindowsPe32Plus
            }
            Self::ClassicMac68k => AppPersonalityOrigin::ClassicMac68k,
            Self::MachO64 | Self::WebAssembly | Self::Custom(_) => {
                AppPersonalityOrigin::NativeLiberate
            }
        }
    }

    pub fn from_manifest_str(s: &str) -> Option<Self> {
        match s {
            "elf64" | "linux64" | "native" => Some(Self::Elf64),
            "elf32" | "linux32" => Some(Self::Elf32),
            "pe32plus" | "pe64" | "win64" => Some(Self::Pe32Plus),
            "pe32" | "win32" => Some(Self::Pe32),
            "win16" | "ne" | "win16-ne" => Some(Self::Win16Ne),
            "dos" | "mz" | "dos16" | "com" => Some(Self::DosMzCom),
            "mac68k" | "classic-mac" => Some(Self::ClassicMac68k),
            "macho" | "macho64" => Some(Self::MachO64),
            "wasm" | "webassembly" => Some(Self::WebAssembly),
            _ => None,
        }
    }
}

/// 五大主流 GNU/Linux 發行版運行時設定檔（核心共享同一 Linux ABI，依發行版按需掛載唯讀 Sysroot）
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LinuxDistroFlavor {
    Generic,
    Debian,
    Ubuntu,
    Fedora,
    Arch,
    Gentoo,
    /// 預留未來新發行版或容器運行時設定檔
    Custom(u16),
}

impl LinuxDistroFlavor {
    pub const fn wire_code(self) -> u32 {
        match self {
            Self::Generic => 0,
            Self::Debian => 1,
            Self::Ubuntu => 2,
            Self::Fedora => 3,
            Self::Arch => 4,
            Self::Gentoo => 5,
            Self::Custom(id) => 0x0001_0000 | (id as u32),
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Generic => "Linux",
            Self::Debian => "Debian",
            Self::Ubuntu => "Ubuntu",
            Self::Fedora => "Fedora",
            Self::Arch => "Arch",
            Self::Gentoo => "Gentoo",
            Self::Custom(_) => "Linux-Custom",
        }
    }

    pub fn from_manifest_tag(tag: &str) -> Self {
        let t = tag.trim();
        if t.eq_ignore_ascii_case("debian") {
            Self::Debian
        } else if t.eq_ignore_ascii_case("ubuntu") {
            Self::Ubuntu
        } else if t.eq_ignore_ascii_case("fedora") || t.eq_ignore_ascii_case("rhel") {
            Self::Fedora
        } else if t.eq_ignore_ascii_case("arch") || t.eq_ignore_ascii_case("archlinux") {
            Self::Arch
        } else if t.eq_ignore_ascii_case("gentoo") {
            Self::Gentoo
        } else {
            Self::Generic
        }
    }

    pub const fn sysroot_mount(self) -> &'static str {
        match self {
            Self::Generic => "/sysroots/linux-generic",
            Self::Debian => "/sysroots/debian",
            Self::Ubuntu => "/sysroots/ubuntu",
            Self::Fedora => "/sysroots/fedora",
            Self::Arch => "/sysroots/arch",
            Self::Gentoo => "/sysroots/gentoo",
            Self::Custom(_) => "/sysroots/linux-custom",
        }
    }

    pub const fn default_ld_search_paths(self, is_64bit: bool) -> &'static [&'static str] {
        match (self, is_64bit) {
            (Self::Debian | Self::Ubuntu, true) => &[
                "/lib/x86_64-linux-gnu",
                "/usr/lib/x86_64-linux-gnu",
                "/lib/aarch64-linux-gnu",
                "/usr/lib/aarch64-linux-gnu",
                "/lib64",
                "/usr/lib",
            ],
            (Self::Debian | Self::Ubuntu, false) => &[
                "/lib/i386-linux-gnu",
                "/usr/lib/i386-linux-gnu",
                "/lib/arm-linux-gnueabihf",
                "/lib",
                "/usr/lib32",
            ],
            (Self::Fedora, true) => &["/lib64", "/usr/lib64", "/usr/local/lib64"],
            (Self::Fedora, false) => &["/lib", "/usr/lib", "/usr/local/lib"],
            (Self::Arch, true) => &["/usr/lib", "/lib64", "/usr/local/lib"],
            (Self::Arch, false) => &["/usr/lib32", "/lib"],
            (Self::Gentoo, true) => &["/lib64", "/usr/lib64", "/usr/local/lib64", "/usr/lib"],
            (Self::Gentoo, false) => &["/lib32", "/usr/lib32", "/lib"],
            (Self::Generic | Self::Custom(_), true) => &["/lib64", "/usr/lib64", "/usr/lib"],
            (Self::Generic | Self::Custom(_), false) => &["/lib", "/usr/lib", "/usr/lib32"],
        }
    }

    pub fn from_manifest_str(s: &str) -> Self {
        match s {
            "debian" | "deb" => Self::Debian,
            "ubuntu" | "ubu" => Self::Ubuntu,
            "fedora" | "rhel" | "rpm" => Self::Fedora,
            "arch" | "archlinux" => Self::Arch,
            "gentoo" | "portage" => Self::Gentoo,
            _ => Self::Generic,
        }
    }
}

/// CPU 執行模式分派（與二進位格式完全解耦）
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GuestExecutionMode {
    Native64 = 0,
    Compat32 = 1,
    Segmented16 = 2,
    RealMode16Jit = 3,
    TranslatedJit = 4,
}

#[inline]
fn copy_utf8_trunc<const N: usize>(text: &str) -> ([u8; N], u8) {
    let b = text.as_bytes();
    let mut take = b.len().min(N);
    while take > 0 && !text.is_char_boundary(take) {
        take -= 1;
    }
    let mut out = [0u8; N];
    out[..take].copy_from_slice(&b[..take]);
    (out, take as u8)
}

/// 頂部全域選單列下拉子項目（支援指令 ID、快捷鍵提示、分隔線與勾選／停用狀態）
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MenuSubItem {
    pub command_id: u16,
    pub flags: u8,
    pub label_len: u8,
    pub shortcut_len: u8,
    pub label: [u8; MAX_MENU_SUBITEM_LABEL],
    pub shortcut: [u8; MAX_MENU_SHORTCUT_LABEL],
}

impl MenuSubItem {
    pub const fn empty() -> Self {
        Self {
            command_id: 0,
            flags: 0,
            label_len: 0,
            shortcut_len: 0,
            label: [0u8; MAX_MENU_SUBITEM_LABEL],
            shortcut: [0u8; MAX_MENU_SHORTCUT_LABEL],
        }
    }

    pub fn new(command_id: u16, text: &str, shortcut: &str) -> Self {
        let (label, label_len) = copy_utf8_trunc::<MAX_MENU_SUBITEM_LABEL>(text);
        let (sc, shortcut_len) = copy_utf8_trunc::<MAX_MENU_SHORTCUT_LABEL>(shortcut);
        Self {
            command_id,
            flags: MENU_SUBITEM_FLAG_ENABLED,
            label_len,
            shortcut_len,
            label,
            shortcut: sc,
        }
    }

    pub fn with_state(
        command_id: u16,
        text: &str,
        shortcut: &str,
        enabled: bool,
        checked: bool,
    ) -> Self {
        let mut item = Self::new(command_id, text, shortcut);
        item.flags = (if enabled { MENU_SUBITEM_FLAG_ENABLED } else { 0 })
            | (if checked { MENU_SUBITEM_FLAG_CHECKED } else { 0 });
        item
    }

    pub const fn separator() -> Self {
        Self {
            command_id: 0,
            flags: MENU_SUBITEM_FLAG_SEPARATOR,
            label_len: 0,
            shortcut_len: 0,
            label: [0u8; MAX_MENU_SUBITEM_LABEL],
            shortcut: [0u8; MAX_MENU_SHORTCUT_LABEL],
        }
    }

    #[inline]
    pub const fn is_enabled(&self) -> bool {
        (self.flags & MENU_SUBITEM_FLAG_ENABLED) != 0 && !self.is_separator()
    }

    #[inline]
    pub const fn is_separator(&self) -> bool {
        (self.flags & MENU_SUBITEM_FLAG_SEPARATOR) != 0
    }

    #[inline]
    pub const fn is_checked(&self) -> bool {
        (self.flags & MENU_SUBITEM_FLAG_CHECKED) != 0
    }

    pub fn label_str(&self) -> &str {
        let n = (self.label_len as usize).min(MAX_MENU_SUBITEM_LABEL);
        core::str::from_utf8(&self.label[..n]).unwrap_or("")
    }

    pub fn shortcut_str(&self) -> &str {
        let n = (self.shortcut_len as usize).min(MAX_MENU_SHORTCUT_LABEL);
        core::str::from_utf8(&self.shortcut[..n]).unwrap_or("")
    }
}

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MenuTopItem {
    pub command_id: u16,
    pub label_len: u8,
    pub subitem_count: u8,
    pub label: [u8; MAX_MENU_ITEM_LABEL],
    pub subitems: [MenuSubItem; MAX_MENU_SUBITEMS],
}

impl MenuTopItem {
    pub const fn empty() -> Self {
        Self {
            command_id: 0,
            label_len: 0,
            subitem_count: 0,
            label: [0u8; MAX_MENU_ITEM_LABEL],
            subitems: [MenuSubItem::empty(); MAX_MENU_SUBITEMS],
        }
    }

    pub fn new(command_id: u16, text: &str) -> Self {
        let (label, label_len) = copy_utf8_trunc::<MAX_MENU_ITEM_LABEL>(text);
        Self {
            command_id,
            label_len,
            subitem_count: 0,
            label,
            subitems: [MenuSubItem::empty(); MAX_MENU_SUBITEMS],
        }
    }

    pub fn push_subitem(&mut self, item: MenuSubItem) -> bool {
        let idx = self.subitem_count as usize;
        if idx >= MAX_MENU_SUBITEMS {
            return false;
        }
        self.subitems[idx] = item;
        self.subitem_count += 1;
        true
    }

    pub fn subitems_slice(&self) -> &[MenuSubItem] {
        let n = (self.subitem_count as usize).min(MAX_MENU_SUBITEMS);
        &self.subitems[..n]
    }

    pub fn label_str(&self) -> &str {
        let n = (self.label_len as usize).min(MAX_MENU_ITEM_LABEL);
        core::str::from_utf8(&self.label[..n]).unwrap_or("")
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
        let (app_title, app_title_len) = copy_utf8_trunc::<MAX_APP_TITLE_BYTES>(title);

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
            app_title_len,
            app_title,
            item_count: count as u8,
            items,
        }
    }

    pub fn add_subitem(&mut self, top_idx: usize, item: MenuSubItem) -> bool {
        if top_idx >= (self.item_count as usize).min(MAX_HOISTED_MENU_ITEMS) {
            return false;
        }
        self.items[top_idx].push_subitem(item)
    }

    pub fn app_title_str(&self) -> &str {
        let n = (self.app_title_len as usize).min(MAX_APP_TITLE_BYTES);
        core::str::from_utf8(&self.app_title[..n]).unwrap_or("")
    }
}

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct GlobalMenuCommandInvoke {
    pub window_id: u32,
    pub command_id: u16,
}

// =============================================================================
// 階段 15B：User-Space 視窗沙盒共享 VMO 畫布與 4KB 雙向控制信箱頁 ABI（零 unsafe）
// =============================================================================

pub const USER_WIN_CANVAS_WIDTH: u32 = 320;
pub const USER_WIN_CANVAS_HEIGHT: u32 = 200;
pub const USER_WIN_CANVAS_PAGES: usize = 64; // 64 * 4096 = 262,144B >= 320*200*4 (256,000B)
pub const USER_WIN_MAILBOX_MAGIC: u32 = 0x4C42_574D; // "LBWM"
pub const USER_WIN_MAILBOX_VERSION: u32 = 1;

// 全部欄位嚴格 4-byte 對齊，方便 x86_64 / AArch64 / RISC-V 64 單指令讀寫
pub const MAILBOX_OFF_MAGIC: usize = 0x00;
pub const MAILBOX_OFF_VERSION: usize = 0x04;
pub const MAILBOX_OFF_WINDOW_ID: usize = 0x08;
pub const MAILBOX_OFF_CANVAS_W: usize = 0x0C;
pub const MAILBOX_OFF_CANVAS_H: usize = 0x10;
pub const MAILBOX_OFF_STRIDE_PX: usize = 0x14;
pub const MAILBOX_OFF_HOST_TICK: usize = 0x18;
pub const MAILBOX_OFF_USER_FRAME_SEQ: usize = 0x1C;
pub const MAILBOX_OFF_POINTER_X: usize = 0x20;
pub const MAILBOX_OFF_POINTER_Y: usize = 0x24;
pub const MAILBOX_OFF_POINTER_BTN: usize = 0x28;
pub const MAILBOX_OFF_KEY_EVENT: usize = 0x2C;
pub const MAILBOX_OFF_MENU_CMD_IN: usize = 0x30;
pub const MAILBOX_OFF_APP_THEME: usize = 0x34;
pub const MAILBOX_OFF_USER_PID: usize = 0x38;
pub const MAILBOX_OFF_MENU_DIRTY: usize = 0x3C;
pub const MAILBOX_OFF_CLIPBOARD_LEN: usize = 0x40;
pub const MAILBOX_OFF_CLIPBOARD_SEQ: usize = 0x44;
pub const MAILBOX_OFF_EXEC_FORMAT: usize = 0x48;
pub const MAILBOX_OFF_DISTRO_ID: usize = 0x4C;
pub const MAILBOX_OFF_KEY_RING_HEAD: usize = 0x50;
pub const MAILBOX_OFF_KEY_RING_TAIL: usize = 0x54;
pub const MAILBOX_OFF_CLIPBOARD_DATA: usize = 0x480;
pub const MAILBOX_CLIPBOARD_CAP: usize = 512;
pub const MAILBOX_OFF_KEY_RING_DATA: usize = 0x680;
pub const MAILBOX_KEY_RING_CAP: usize = 32;
pub const MAILBOX_OFF_MENU_WIRE: usize = 0x80;
pub const MAILBOX_MENU_WIRE_CAP: usize = 1024;

// 階段 21A：沙盒受控檔案 IPC 區域（位於 LBWM 共享信箱 0x700..0xFA0，跨 6 架構統一小端序）
pub const USER_IPC_ENDPOINT_VFS: u64 = 0x5646_5331; // "VFS1" -> SyscallId::IpcCall args[0]
pub const USER_VFS_IPC_MAGIC: u32 = 0x4C42_5646;    // "LBVF"

pub const MAILBOX_OFF_VFS_MAGIC: usize = 0x700;
pub const MAILBOX_OFF_VFS_OP: usize = 0x704;
pub const MAILBOX_OFF_VFS_STATUS: usize = 0x708;
pub const MAILBOX_OFF_VFS_FLAGS: usize = 0x70C;
pub const MAILBOX_OFF_VFS_OFFSET: usize = 0x710;
pub const MAILBOX_OFF_VFS_PATH_LEN: usize = 0x714;
pub const MAILBOX_OFF_VFS_DATA_LEN: usize = 0x718;
pub const MAILBOX_OFF_VFS_TOTAL_SIZE: usize = 0x71C;
pub const MAILBOX_OFF_VFS_PATH: usize = 0x720;
pub const MAILBOX_VFS_PATH_CAP: usize = 256;        // 0x720..0x820
pub const MAILBOX_OFF_VFS_DATA: usize = 0x820;
pub const MAILBOX_VFS_DATA_CAP: usize = 1984;       // 0x820..0xFE0

pub const VFS_IPC_OP_LIST: u32 = 1;
pub const VFS_IPC_OP_READ: u32 = 2;
pub const VFS_IPC_OP_WRITE: u32 = 3;
pub const VFS_IPC_OP_STAT: u32 = 4;
pub const VFS_IPC_OP_MKDIR: u32 = 5;
pub const VFS_IPC_OP_DELETE: u32 = 6;
pub const VFS_IPC_OP_RENAME: u32 = 7;

pub const VFS_IPC_WRITE_FLAG_TRUNCATE_AT_END: u32 = 1 << 0;

pub const VFS_IPC_KIND_FILE: u32 = 1;
pub const VFS_IPC_KIND_DIR: u32 = 2;

pub const VFS_IPC_OK: i32 = 0;
pub const VFS_IPC_ERR_ENOENT: i32 = -2;
pub const VFS_IPC_ERR_EIO: i32 = -5;
pub const VFS_IPC_ERR_EACCES: i32 = -13;
pub const VFS_IPC_ERR_EINVAL: i32 = -22;
pub const VFS_IPC_ERR_ENOSPC: i32 = -28;
pub const VFS_IPC_ERR_EEXIST: i32 = -17;
pub const VFS_IPC_ERR_ENAMETOOLONG: i32 = -36;
pub const VFS_IPC_ERR_ENOTEMPTY: i32 = -39;

// 系統字型引擎 IPC（共用 LBWM 共享信箱 0x700..0xF40 同步暫存區，直通 services-font JetBrains Mono / Inter / Noto CJK）
pub const USER_IPC_ENDPOINT_FONT: u64 = 0x464E_5431; // "FNT1" -> SyscallId::IpcCall args[0]
pub const USER_FONT_IPC_MAGIC: u32 = 0x4C42_4654;    // "LBFT"

pub const MAILBOX_OFF_FONT_MAGIC: usize = 0x700;     // u32 = USER_FONT_IPC_MAGIC
pub const MAILBOX_OFF_FONT_OP: usize = 0x704;        // u32 (1=DRAW_TEXT, 2=MEASURE_TEXT)
pub const MAILBOX_OFF_FONT_STATUS: usize = 0x708;    // i32 (0=OK 或負數 errno)
pub const MAILBOX_OFF_FONT_FAMILY: usize = 0x70C;    // u32 (0=UiSans/Inter, 1=Mono/JetBrains Mono)
pub const MAILBOX_OFF_FONT_WEIGHT: usize = 0x710;    // u32 (0=Regular, 1=Bold)
pub const MAILBOX_OFF_FONT_SIZE_PX: usize = 0x714;   // u32 (8..=32)
pub const MAILBOX_OFF_FONT_LINE_H: usize = 0x718;    // u32 (8..=48)
pub const MAILBOX_OFF_FONT_X: usize = 0x71C;         // u32 (畫布 X)
pub const MAILBOX_OFF_FONT_Y: usize = 0x720;         // u32 (畫布 Y)
pub const MAILBOX_OFF_FONT_MAX_W: usize = 0x724;     // u32 (最大裁切寬度，0 = 至畫布右緣)
pub const MAILBOX_OFF_FONT_COLOR: usize = 0x728;     // u32 (ARGB 0xAARRGGBB)
pub const MAILBOX_OFF_FONT_TEXT_LEN: usize = 0x72C;  // u32 (UTF-8 位元組長度)
pub const MAILBOX_OFF_FONT_OUT_W: usize = 0x730;     // u32 (量測／繪製像素寬度)
pub const MAILBOX_OFF_FONT_TEXT: usize = 0x740;      // UTF-8 字串負載
pub const MAILBOX_FONT_TEXT_CAP: usize = 2048;       // 0x740..0xF40

pub const FONT_IPC_OP_DRAW_TEXT: u32 = 1;
pub const FONT_IPC_OP_MEASURE_TEXT: u32 = 2;
pub const FONT_IPC_FAMILY_UI_SANS: u32 = 0;
pub const FONT_IPC_FAMILY_MONO: u32 = 1;
pub const FONT_IPC_WEIGHT_REGULAR: u32 = 0;
pub const FONT_IPC_WEIGHT_BOLD: u32 = 1;

// 標準沙盒選單指令 ID（供 Ring-3 / EL0 / U-Mode 外部程式與頂部全域選單列互動）
pub const SANDBOX_CMD_THEME_VIOLET: u16 = 101;
pub const SANDBOX_CMD_THEME_EMERALD: u16 = 102;
pub const SANDBOX_CMD_THEME_AMBER: u16 = 103;
pub const SANDBOX_CMD_CLEAR_CANVAS: u16 = 201;
pub const SANDBOX_CMD_TRIGGER_FAULT: u16 = 901;
pub const SANDBOX_CMD_GRACEFUL_EXIT: u16 = 902;
pub const SANDBOX_CMD_TRIGGER_HANG: u16 = 903;

#[inline]
pub fn mb_read_u32(page: &[u8; 4096], off: usize) -> u32 {
    if off + 4 > page.len() {
        return 0;
    }
    u32::from_le_bytes([page[off], page[off + 1], page[off + 2], page[off + 3]])
}

#[inline]
pub fn mb_write_u32(page: &mut [u8; 4096], off: usize, val: u32) {
    if off + 4 <= page.len() {
        page[off..off + 4].copy_from_slice(&val.to_le_bytes());
    }
}

#[inline]
pub fn mb_read_i32(page: &[u8; 4096], off: usize) -> i32 {
    mb_read_u32(page, off) as i32
}

#[inline]
pub fn mb_write_i32(page: &mut [u8; 4096], off: usize, val: i32) {
    mb_write_u32(page, off, val as u32);
}


/// 打包鍵盤事件至 32-bit 共享信箱字組：bit[0..16]=evdev keycode, bit[16..24]=modifiers, bit[24]=pressed
#[inline]
pub const fn pack_mailbox_key_event(keycode: u16, modifiers: u8, pressed: bool) -> u32 {
    (keycode as u32) | ((modifiers as u32) << 16) | (if pressed { 1u32 << 24 } else { 0 })
}

#[inline]
pub const fn unpack_mailbox_key_event(word: u32) -> (u16, u8, bool) {
    (
        (word & 0xFFFF) as u16,
        ((word >> 16) & 0xFF) as u8,
        ((word >> 24) & 1) != 0,
    )
}

/// 推入鍵盤事件至共享信箱 32 格環形緩衝（若佇列滿則覆蓋最舊一筆，永不阻塞宿主合成器）
pub fn mb_push_key_event(page: &mut [u8; 4096], keycode: u16, modifiers: u8, pressed: bool) {
    let head = mb_read_u32(page, MAILBOX_OFF_KEY_RING_HEAD) as usize % MAILBOX_KEY_RING_CAP;
    let tail = mb_read_u32(page, MAILBOX_OFF_KEY_RING_TAIL) as usize % MAILBOX_KEY_RING_CAP;
    let next_head = (head + 1) % MAILBOX_KEY_RING_CAP;
    let word = pack_mailbox_key_event(keycode, modifiers, pressed);
    mb_write_u32(page, MAILBOX_OFF_KEY_RING_DATA + head * 4, word);
    mb_write_u32(page, MAILBOX_OFF_KEY_EVENT, word);
    if next_head == tail {
        let adv_tail = (tail + 1) % MAILBOX_KEY_RING_CAP;
        mb_write_u32(page, MAILBOX_OFF_KEY_RING_TAIL, adv_tail as u32);
    }
    mb_write_u32(page, MAILBOX_OFF_KEY_RING_HEAD, next_head as u32);
}

/// 從共享信箱環形緩衝彈出一筆鍵盤事件
pub fn mb_pop_key_event(page: &mut [u8; 4096]) -> Option<(u16, u8, bool)> {
    let head = mb_read_u32(page, MAILBOX_OFF_KEY_RING_HEAD) as usize % MAILBOX_KEY_RING_CAP;
    let tail = mb_read_u32(page, MAILBOX_OFF_KEY_RING_TAIL) as usize % MAILBOX_KEY_RING_CAP;
    if head == tail {
        return None;
    }
    let word = mb_read_u32(page, MAILBOX_OFF_KEY_RING_DATA + tail * 4);
    let next_tail = (tail + 1) % MAILBOX_KEY_RING_CAP;
    mb_write_u32(page, MAILBOX_OFF_KEY_RING_TAIL, next_tail as u32);
    Some(unpack_mailbox_key_event(word))
}

/// 寫入 UTF-8 剪貼簿文字至共享信箱 512B 緩衝區並更新序號
pub fn mb_write_clipboard(page: &mut [u8; 4096], seq: u32, text: &str) -> usize {
    let b = text.as_bytes();
    let mut take = b.len().min(MAILBOX_CLIPBOARD_CAP);
    while take > 0 && !text.is_char_boundary(take) {
        take -= 1;
    }
    let dst = &mut page[MAILBOX_OFF_CLIPBOARD_DATA..MAILBOX_OFF_CLIPBOARD_DATA + MAILBOX_CLIPBOARD_CAP];
    dst.fill(0);
    dst[..take].copy_from_slice(&b[..take]);
    mb_write_u32(page, MAILBOX_OFF_CLIPBOARD_LEN, take as u32);
    mb_write_u32(page, MAILBOX_OFF_CLIPBOARD_SEQ, seq);
    take
}

/// 讀取共享信箱剪貼簿序號與 UTF-8 內容
pub fn mb_read_clipboard<'a>(page: &'a [u8; 4096]) -> (u32, &'a str) {
    let seq = mb_read_u32(page, MAILBOX_OFF_CLIPBOARD_SEQ);
    let len = (mb_read_u32(page, MAILBOX_OFF_CLIPBOARD_LEN) as usize).min(MAILBOX_CLIPBOARD_CAP);
    let slice = &page[MAILBOX_OFF_CLIPBOARD_DATA..MAILBOX_OFF_CLIPBOARD_DATA + len];
    (seq, core::str::from_utf8(slice).unwrap_or(""))
}

/// Liberate 原生與跨架構模擬執行支援之處理器架構識別（涵蓋 32/64 位元 x86、ARM、RISC-V 與 MIPS）
#[repr(u16)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TargetCpuArch {
    Any = 0,
    X86_64 = 1,
    Aarch64 = 2,
    Riscv64 = 3,
    X86_32 = 4,
    Arm32 = 5,
    Riscv32 = 6,
    Mips32 = 7,
    Mips64 = 8,
    LoongArch64 = 9,
    S390x = 10,
    Ppc32 = 11,
    Ppc64 = 12,
    Sparc32 = 13,
    Sparc64 = 14,
    Hexagon = 15,
}

impl TargetCpuArch {
    pub const fn from_id(id: u16) -> Self {
        match id {
            1 => Self::X86_64,
            2 => Self::Aarch64,
            3 => Self::Riscv64,
            4 => Self::X86_32,
            5 => Self::Arm32,
            6 => Self::Riscv32,
            7 => Self::Mips32,
            8 => Self::Mips64,
            9 => Self::LoongArch64,
            10 => Self::S390x,
            11 => Self::Ppc32,
            12 => Self::Ppc64,
            13 => Self::Sparc32,
            14 => Self::Sparc64,
            15 => Self::Hexagon,
            _ => Self::Any,
        }
    }

    pub const fn wire_code(self) -> u16 {
        self as u16
    }

    pub const fn is_32bit(self) -> bool {
        matches!(
            self,
            Self::X86_32
                | Self::Arm32
                | Self::Riscv32
                | Self::Mips32
                | Self::Ppc32
                | Self::Sparc32
                | Self::Hexagon
        )
    }

    pub const fn is_big_endian(self) -> bool {
        matches!(
            self,
            Self::S390x | Self::Ppc32 | Self::Ppc64 | Self::Sparc32 | Self::Sparc64
        )
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Any => "Universal",
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "AArch64",
            Self::Riscv64 => "RISC-V 64",
            Self::X86_32 => "x86 (32-bit)",
            Self::Arm32 => "ARM32",
            Self::Riscv32 => "RISC-V 32",
            Self::Mips32 => "MIPS32",
            Self::Mips64 => "MIPS64",
            Self::LoongArch64 => "LoongArch64",
            Self::S390x => "IBM Z (s390x)",
            Self::Ppc32 => "PowerPC 32",
            Self::Ppc64 => "PowerPC 64",
            Self::Sparc32 => "SPARC 32",
            Self::Sparc64 => "SPARC 64",
            Self::Hexagon => "Qualcomm Hexagon (VLIW)",
        }
    }

    pub const fn short_badge(self) -> &'static str {
        match self {
            Self::Any => "ANY",
            Self::X86_64 => "x64",
            Self::Aarch64 => "ARM64",
            Self::Riscv64 => "RV64",
            Self::X86_32 => "x86",
            Self::Arm32 => "ARM32",
            Self::Riscv32 => "RV32",
            Self::Mips32 => "MIPS32",
            Self::Mips64 => "MIPS64",
            Self::LoongArch64 => "LA64",
            Self::S390x => "s390x",
            Self::Ppc32 => "PPC32",
            Self::Ppc64 => "PPC64",
            Self::Sparc32 => "SPARC32",
            Self::Sparc64 => "SPARC64",
            Self::Hexagon => "HEXAGON",
        }
    }

    pub fn from_manifest_tag(tag: &str) -> Self {
        let t = tag.trim();
        if t.eq_ignore_ascii_case("x86_64") || t.eq_ignore_ascii_case("amd64") || t.eq_ignore_ascii_case("x64") {
            Self::X86_64
        } else if t.eq_ignore_ascii_case("aarch64") || t.eq_ignore_ascii_case("arm64") {
            Self::Aarch64
        } else if t.eq_ignore_ascii_case("riscv64") || t.eq_ignore_ascii_case("rv64") {
            Self::Riscv64
        } else if t.eq_ignore_ascii_case("x86_32")
            || t.eq_ignore_ascii_case("x86")
            || t.eq_ignore_ascii_case("i386")
            || t.eq_ignore_ascii_case("i686")
            || t.eq_ignore_ascii_case("ia32")
        {
            Self::X86_32
        } else if t.eq_ignore_ascii_case("arm32")
            || t.eq_ignore_ascii_case("arm")
            || t.eq_ignore_ascii_case("armv7")
            || t.eq_ignore_ascii_case("armhf")
        {
            Self::Arm32
        } else if t.eq_ignore_ascii_case("riscv32") || t.eq_ignore_ascii_case("rv32") {
            Self::Riscv32
        } else if t.eq_ignore_ascii_case("mips32")
            || t.eq_ignore_ascii_case("mips")
            || t.eq_ignore_ascii_case("mipsel")
        {
            Self::Mips32
        } else if t.eq_ignore_ascii_case("mips64") || t.eq_ignore_ascii_case("mips64el") {
            Self::Mips64
        } else if t.eq_ignore_ascii_case("loongarch64") || t.eq_ignore_ascii_case("la64") {
            Self::LoongArch64
        } else if t.eq_ignore_ascii_case("s390x")
            || t.eq_ignore_ascii_case("ibmz")
            || t.eq_ignore_ascii_case("zarch")
        {
            Self::S390x
        } else if t.eq_ignore_ascii_case("ppc32")
            || t.eq_ignore_ascii_case("powerpc")
            || t.eq_ignore_ascii_case("ppc")
        {
            Self::Ppc32
        } else if t.eq_ignore_ascii_case("ppc64") || t.eq_ignore_ascii_case("powerpc64") {
            Self::Ppc64
        } else if t.eq_ignore_ascii_case("sparc32") || t.eq_ignore_ascii_case("sparc") {
            Self::Sparc32
        } else if t.eq_ignore_ascii_case("sparc64") || t.eq_ignore_ascii_case("sparcv9") {
            Self::Sparc64
        } else if t.eq_ignore_ascii_case("hexagon")
            || t.eq_ignore_ascii_case("qdsp6")
            || t.eq_ignore_ascii_case("hexagonv60")
            || t.eq_ignore_ascii_case("hexagonv68")
            || t.eq_ignore_ascii_case("hexagonv73")
        {
            Self::Hexagon
        } else {
            Self::Any
        }
    }

    /// 判斷目標架構於當前宿主處理器上是否屬於跨架構模擬執行（永不阻擋，僅供系統彈出效能建議提示）
    pub const fn requires_emulation_on(self, host_arch_id: u16) -> bool {
        if matches!(self, Self::Any) || host_arch_id == 0 {
            return false;
        }
        (self as u16) != host_arch_id
    }
}

/// Liberate User-Space 原生應用程式與沙盒標準虛擬位址空間佈局（核心與 `liberate-sdk` 共用）
pub const USER_ABI_PAGE_SIZE: u64 = 4096;
pub const USER_ABI_ELF_MIN_VADDR: u64 = 0x0000_0000_0001_0000;
pub const USER_ABI_DEFAULT_IMAGE_BASE: u64 = 0x0000_0000_0040_0000;
pub const USER_ABI_DEFAULT_CODE_VADDR: u64 = 0x0000_0000_0040_6000;
pub const USER_ABI_ELF_MAX_VADDR: u64 = 0x0000_0000_007F_0000;

pub const USER_ABI_STACK_VADDR: u64 = 0x0000_0000_0080_0000;
pub const USER_ABI_STACK_PAGES: usize = 64; // 256 KiB NX User Stack (0x0080_0000..0x0084_0000)
pub const USER_ABI_STACK_SIZE: u64 = (USER_ABI_STACK_PAGES as u64) * USER_ABI_PAGE_SIZE;

/// 階段 27A-3b-3：System V ABI 標準啟動棧 Auxiliary Vector (`auxv`) 鍵值常數
pub const AT_NULL: u64 = 0;
pub const AT_IGNORE: u64 = 1;
pub const AT_EXECFD: u64 = 2;
pub const AT_PHDR: u64 = 3;
pub const AT_PHENT: u64 = 4;
pub const AT_PHNUM: u64 = 5;
pub const AT_PAGESZ: u64 = 6;
pub const AT_BASE: u64 = 7;
pub const AT_FLAGS: u64 = 8;
pub const AT_ENTRY: u64 = 9;
pub const AT_UID: u64 = 11;
pub const AT_EUID: u64 = 12;
pub const AT_GID: u64 = 13;
pub const AT_EGID: u64 = 14;
pub const AT_PLATFORM: u64 = 15;
pub const AT_HWCAP: u64 = 16;
pub const AT_CLKTCK: u64 = 17;
pub const AT_SECURE: u64 = 23;
pub const AT_RANDOM: u64 = 25;
pub const AT_EXECFN: u64 = 31;

pub const USER_ABI_MAILBOX_VADDR: u64 = 0x0000_0000_0090_0000;
/// 階段 22A：獨立 4 KiB 沙盒擴展控制頁（啟動參數 initial_open_path 與未來 UTF-8 IME 通道）
pub const USER_ABI_CTRL_VADDR: u64 = 0x0000_0000_0090_1000;
pub const USER_CTRL_PAGE_MAGIC: u32 = 0x4C42_4354; // "LBCT"
pub const USER_CTRL_PAGE_VERSION: u32 = 1;
pub const CTRL_OFF_MAGIC: usize = 0x0000;
pub const CTRL_OFF_VERSION: usize = 0x0004;
pub const CTRL_OFF_FLAGS: usize = 0x0008;
pub const CTRL_OFF_OPEN_PATH_LEN: usize = 0x0010;
pub const CTRL_OFF_OPEN_PATH: usize = 0x0014;
pub const CTRL_OPEN_PATH_CAP: usize = 128;         // 0x0014..0x0094
pub const CTRL_OFF_IME_SEQ: usize = 0x0100;
pub const CTRL_OFF_IME_LEN: usize = 0x0104;
pub const CTRL_OFF_IME_TEXT: usize = 0x0108;
pub const CTRL_IME_TEXT_CAP: usize = 256;          // 0x0108..0x0208
pub const CTRL_OFF_IME_ACK_SEQ: usize = 0x0208;
pub const CTRL_OFF_IME_PREEDIT_LEN: usize = 0x020C;
pub const CTRL_OFF_IME_PREEDIT: usize = 0x0210;
pub const CTRL_IME_PREEDIT_CAP: usize = 64;        // 0x0210..0x0250
pub const CTRL_OFF_IME_SPOT_X: usize = 0x0250;
pub const CTRL_OFF_IME_SPOT_Y: usize = 0x0254;
pub const USER_ABI_CANVAS_VADDR: u64 = 0x0000_0000_00A0_0000;
pub const USER_ABI_GUARD_VADDR: u64 = 0x0000_0000_00C0_0000;

pub const USER_ABI_HEAP_VADDR: u64 = 0x0000_0000_00D0_0000;
pub const USER_ABI_HEAP_PAGES: usize = 64; // 256 KiB 預映射 NX User Heap（0x00D0_0000..0x00D4_0000，距離 VFS_BLK_SHM 尚餘 832 KiB）
pub const USER_ABI_HEAP_SIZE: u64 = (USER_ABI_HEAP_PAGES as u64) * USER_ABI_PAGE_SIZE;

/// `SyscallId::CapInspect (6)` 沙盒執行期幾何查詢子功能碼
pub const USER_ABI_INSPECT_HEAP_BASE: u64 = 0;
pub const USER_ABI_INSPECT_HEAP_SIZE: u64 = 1;
pub const USER_ABI_INSPECT_STACK_TOP: u64 = 2;
pub const USER_ABI_INSPECT_MAILBOX_BASE: u64 = 3;
pub const USER_ABI_INSPECT_CANVAS_BASE: u64 = 4;
pub const USER_ABI_INSPECT_CTRL_BASE: u64 = 5;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct UserWindowMailboxHeader {
    pub magic: u32,
    pub version: u32,
    pub window_id: u32,
    pub canvas_w: u32,
    pub canvas_h: u32,
    pub stride_px: u32,
    pub host_tick: u32,
    pub user_frame_seq: u32,
    pub pointer_x: i32,
    pub pointer_y: i32,
    pub pointer_btn: u32,
    pub key_event: u32,
    pub menu_cmd_in: u32,
    pub app_theme: u32,
    pub user_pid: u32,
    pub menu_dirty: u32,
}

impl UserWindowMailboxHeader {
    pub const fn new_for_window(window_id: u32, user_pid: u32, canvas_w: u32, canvas_h: u32) -> Self {
        Self {
            magic: USER_WIN_MAILBOX_MAGIC,
            version: USER_WIN_MAILBOX_VERSION,
            window_id,
            canvas_w,
            canvas_h,
            stride_px: canvas_w,
            host_tick: 0,
            user_frame_seq: 0,
            pointer_x: -1,
            pointer_y: -1,
            pointer_btn: 0,
            key_event: 0,
            menu_cmd_in: 0,
            app_theme: 0,
            user_pid,
            menu_dirty: 0,
        }
    }

    pub fn write_to_page(&self, page: &mut [u8; 4096]) {
        mb_write_u32(page, MAILBOX_OFF_MAGIC, self.magic);
        mb_write_u32(page, MAILBOX_OFF_VERSION, self.version);
        mb_write_u32(page, MAILBOX_OFF_WINDOW_ID, self.window_id);
        mb_write_u32(page, MAILBOX_OFF_CANVAS_W, self.canvas_w);
        mb_write_u32(page, MAILBOX_OFF_CANVAS_H, self.canvas_h);
        mb_write_u32(page, MAILBOX_OFF_STRIDE_PX, self.stride_px);
        mb_write_u32(page, MAILBOX_OFF_HOST_TICK, self.host_tick);
        mb_write_u32(page, MAILBOX_OFF_USER_FRAME_SEQ, self.user_frame_seq);
        mb_write_i32(page, MAILBOX_OFF_POINTER_X, self.pointer_x);
        mb_write_i32(page, MAILBOX_OFF_POINTER_Y, self.pointer_y);
        mb_write_u32(page, MAILBOX_OFF_POINTER_BTN, self.pointer_btn);
        mb_write_u32(page, MAILBOX_OFF_KEY_EVENT, self.key_event);
        mb_write_u32(page, MAILBOX_OFF_MENU_CMD_IN, self.menu_cmd_in);
        mb_write_u32(page, MAILBOX_OFF_APP_THEME, self.app_theme);
        mb_write_u32(page, MAILBOX_OFF_USER_PID, self.user_pid);
        mb_write_u32(page, MAILBOX_OFF_MENU_DIRTY, self.menu_dirty);
    }

    pub fn read_from_page(page: &[u8; 4096]) -> Option<Self> {
        let magic = mb_read_u32(page, MAILBOX_OFF_MAGIC);
        if magic != USER_WIN_MAILBOX_MAGIC {
            return None;
        }
        Some(Self {
            magic,
            version: mb_read_u32(page, MAILBOX_OFF_VERSION),
            window_id: mb_read_u32(page, MAILBOX_OFF_WINDOW_ID),
            canvas_w: mb_read_u32(page, MAILBOX_OFF_CANVAS_W),
            canvas_h: mb_read_u32(page, MAILBOX_OFF_CANVAS_H),
            stride_px: mb_read_u32(page, MAILBOX_OFF_STRIDE_PX),
            host_tick: mb_read_u32(page, MAILBOX_OFF_HOST_TICK),
            user_frame_seq: mb_read_u32(page, MAILBOX_OFF_USER_FRAME_SEQ),
            pointer_x: mb_read_i32(page, MAILBOX_OFF_POINTER_X),
            pointer_y: mb_read_i32(page, MAILBOX_OFF_POINTER_Y),
            pointer_btn: mb_read_u32(page, MAILBOX_OFF_POINTER_BTN),
            key_event: mb_read_u32(page, MAILBOX_OFF_KEY_EVENT),
            menu_cmd_in: mb_read_u32(page, MAILBOX_OFF_MENU_CMD_IN),
            app_theme: mb_read_u32(page, MAILBOX_OFF_APP_THEME),
            user_pid: mb_read_u32(page, MAILBOX_OFF_USER_PID),
            menu_dirty: mb_read_u32(page, MAILBOX_OFF_MENU_DIRTY),
        })
    }
}

/// 將 `GlobalMenuBarExport` 以零 unsafe 純位元組格式寫入共享信箱頁 `0x80..`
pub fn encode_mailbox_menu_export(page: &mut [u8; 4096], menu: &GlobalMenuBarExport) {
    let mut cur = MAILBOX_OFF_MENU_WIRE;
    page[cur..cur + 4].copy_from_slice(&menu.window_id.to_le_bytes());
    cur += 4;
    page[cur] = menu.origin as u8;
    page[cur + 1] = menu.app_title_len.min(MAX_APP_TITLE_BYTES as u8);
    page[cur + 2] = menu.item_count.min(MAX_HOISTED_MENU_ITEMS as u8);
    page[cur + 3] = 0;
    cur += 4;
    page[cur..cur + MAX_APP_TITLE_BYTES].copy_from_slice(&menu.app_title);
    cur += MAX_APP_TITLE_BYTES;

    let top_n = (menu.item_count as usize).min(MAX_HOISTED_MENU_ITEMS);
    for ti in 0..top_n {
        let top = &menu.items[ti];
        page[cur..cur + 2].copy_from_slice(&top.command_id.to_le_bytes());
        page[cur + 2] = top.label_len.min(MAX_MENU_ITEM_LABEL as u8);
        page[cur + 3] = top.subitem_count.min(MAX_MENU_SUBITEMS as u8);
        cur += 4;
        page[cur..cur + MAX_MENU_ITEM_LABEL].copy_from_slice(&top.label);
        cur += MAX_MENU_ITEM_LABEL;

        let sub_n = (top.subitem_count as usize).min(MAX_MENU_SUBITEMS);
        for si in 0..sub_n {
            let sub = &top.subitems[si];
            page[cur..cur + 2].copy_from_slice(&sub.command_id.to_le_bytes());
            page[cur + 2] = sub.flags;
            page[cur + 3] = sub.label_len.min(MAX_MENU_SUBITEM_LABEL as u8);
            page[cur + 4] = sub.shortcut_len.min(MAX_MENU_SHORTCUT_LABEL as u8);
            page[cur + 5] = 0;
            cur += 6;
            page[cur..cur + MAX_MENU_SUBITEM_LABEL].copy_from_slice(&sub.label);
            cur += MAX_MENU_SUBITEM_LABEL;
            page[cur..cur + MAX_MENU_SHORTCUT_LABEL].copy_from_slice(&sub.shortcut);
            cur += MAX_MENU_SHORTCUT_LABEL;
        }
    }
    mb_write_u32(page, MAILBOX_OFF_MENU_DIRTY, 1);
}

/// 從共享信箱頁 `0x80..` 安全解碼外部行程匯出之 `GlobalMenuBarExport`
pub fn decode_mailbox_menu_export(page: &[u8; 4096]) -> Option<GlobalMenuBarExport> {
    if mb_read_u32(page, MAILBOX_OFF_MAGIC) != USER_WIN_MAILBOX_MAGIC {
        return None;
    }
    let mut cur = MAILBOX_OFF_MENU_WIRE;
    let window_id = u32::from_le_bytes([page[cur], page[cur + 1], page[cur + 2], page[cur + 3]]);
    cur += 4;
    let origin = match page[cur] {
        1 => AppPersonalityOrigin::WindowsPe32Plus,
        2 => AppPersonalityOrigin::LinuxElf64,
        3 => AppPersonalityOrigin::ClassicMac68k,
        _ => AppPersonalityOrigin::NativeLiberate,
    };
    let app_title_len = page[cur + 1].min(MAX_APP_TITLE_BYTES as u8);
    let item_count = page[cur + 2].min(MAX_HOISTED_MENU_ITEMS as u8);
    cur += 4;

    let mut app_title = [0u8; MAX_APP_TITLE_BYTES];
    app_title.copy_from_slice(&page[cur..cur + MAX_APP_TITLE_BYTES]);
    cur += MAX_APP_TITLE_BYTES;

    let mut items = [MenuTopItem::empty(); MAX_HOISTED_MENU_ITEMS];
    for ti in 0..(item_count as usize) {
        if cur + 4 + MAX_MENU_ITEM_LABEL > MAILBOX_OFF_MENU_WIRE + MAILBOX_MENU_WIRE_CAP {
            return None;
        }
        let command_id = u16::from_le_bytes([page[cur], page[cur + 1]]);
        let label_len = page[cur + 2].min(MAX_MENU_ITEM_LABEL as u8);
        let subitem_count = page[cur + 3].min(MAX_MENU_SUBITEMS as u8);
        cur += 4;
        let mut label = [0u8; MAX_MENU_ITEM_LABEL];
        label.copy_from_slice(&page[cur..cur + MAX_MENU_ITEM_LABEL]);
        cur += MAX_MENU_ITEM_LABEL;

        let mut subitems = [MenuSubItem::empty(); MAX_MENU_SUBITEMS];
        for si in 0..(subitem_count as usize) {
            if cur + 6 + MAX_MENU_SUBITEM_LABEL + MAX_MENU_SHORTCUT_LABEL
                > MAILBOX_OFF_MENU_WIRE + MAILBOX_MENU_WIRE_CAP
            {
                return None;
            }
            let scmd = u16::from_le_bytes([page[cur], page[cur + 1]]);
            let flags = page[cur + 2];
            let slen = page[cur + 3].min(MAX_MENU_SUBITEM_LABEL as u8);
            let klen = page[cur + 4].min(MAX_MENU_SHORTCUT_LABEL as u8);
            cur += 6;
            let mut slabel = [0u8; MAX_MENU_SUBITEM_LABEL];
            slabel.copy_from_slice(&page[cur..cur + MAX_MENU_SUBITEM_LABEL]);
            cur += MAX_MENU_SUBITEM_LABEL;
            let mut shortcut = [0u8; MAX_MENU_SHORTCUT_LABEL];
            shortcut.copy_from_slice(&page[cur..cur + MAX_MENU_SHORTCUT_LABEL]);
            cur += MAX_MENU_SHORTCUT_LABEL;
            subitems[si] = MenuSubItem {
                command_id: scmd,
                flags,
                label_len: slen,
                shortcut_len: klen,
                label: slabel,
                shortcut,
            };
        }
        items[ti] = MenuTopItem {
            command_id,
            label_len,
            subitem_count,
            label,
            subitems,
        };
    }

    Some(GlobalMenuBarExport {
        window_id,
        origin,
        app_title_len,
        app_title,
        item_count,
        items,
    })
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


// =============================================================================
// 階段 18A-1：User-Space VFS 系統服務 (`vfsd`) 與受控 Block I/O 跨端序共享 VMO 協定
// =============================================================================

/// 無頭系統服務專用共享 VMO 虛擬位址（低於 16 MiB，相容 32-bit Sv32 與 Big-Endian s390x Segment 0）
pub const USER_VFS_RPC_SHM_VADDR: u64 = 0x0000_0000_00F0_0000;
pub const USER_VFS_RPC_SHM_PAGES: usize = 32; // 128 KiB = 1,152B Header (含 1024B 長路徑) + 129,920B Data Window
pub const USER_VFS_RPC_SHM_SIZE: usize = USER_VFS_RPC_SHM_PAGES * (USER_ABI_PAGE_SIZE as usize);
pub const USER_VFS_RPC_HEADER_BYTES: usize = 1152;
pub const USER_VFS_RPC_MAX_DATA: usize = USER_VFS_RPC_SHM_SIZE - USER_VFS_RPC_HEADER_BYTES;
pub const USER_VFS_RPC_MAX_PATH: usize = 1024;

pub const USER_VFS_BLK_SHM_VADDR: u64 = 0x0000_0000_00E1_0000;
pub const USER_VFS_BLK_SHM_PAGES: usize = 3; // 12 KiB = 64B Header + 8,192B (16 sectors) Data Window
pub const USER_VFS_BLK_SHM_SIZE: usize = USER_VFS_BLK_SHM_PAGES * (USER_ABI_PAGE_SIZE as usize);
pub const USER_VFS_BLK_HEADER_BYTES: usize = 64;
pub const USER_VFS_BLK_MAX_SECTORS: usize = 16; // 單次可完整讀寫 14-sector LBFS v2 Inode Table
pub const USER_VFS_BLK_MAX_BYTES: usize = USER_VFS_BLK_MAX_SECTORS * 512;

/// 故意觸發硬體 MMU Page Fault 之哨兵位址（位於 Supervisor-only 0x00C0_0000 防護頁）
pub const USER_VFS_FAULT_INJECT_VADDR: u64 = USER_ABI_GUARD_VADDR + 0x42;

/// `vfsd` CSpace 內預先佈署之 32-bit 相容端點句柄（免除 riscv32 暫存器截斷）
pub const VFS_SVC_CAP_RPC_EP: u64 = 0x0001_0001;
pub const VFS_SVC_CAP_BLK_EP: u64 = 0x0001_0002;

/// `SYS_IPC_RECV` 於無頭服務事件迴圈之模式選擇碼
pub const VFS_IPC_MODE_READY_WAIT: u64 = 0; // 服務啟動完成，掛起等待首筆 RPC
pub const VFS_IPC_MODE_REPLY_WAIT: u64 = 1; // 提交當前 RPC 回覆並原子掛起等待下一筆

pub const VFS_RPC_SHM_MAGIC: u32 = 0x4C42_5652; // "LBVR"
pub const VFS_RPC_SHM_VERSION: u16 = 2;
/// `VfsRpcOp::WriteFileRange` 旗標：低 8 位為 LBFS inode flags，位元 8 表示寫入尾端截斷檔案
pub const VFS_RPC_WRITE_FLAG_TRUNCATE_AT_END: u16 = 1 << 8;

pub const VFS_BLK_SHM_MAGIC: u32 = 0x4C42_424B; // "LBBK"
pub const VFS_BLK_SHM_VERSION: u16 = 1;

// VFS RPC 狀態與錯誤碼（0 為成功，負數與 LbfsError / LbpError 一對一無損映射）
pub const VFS_RPC_OK: i32 = 0;
pub const VFS_RPC_ERR_IO: i32 = -1;
pub const VFS_RPC_ERR_DISK_TOO_SMALL: i32 = -2;
pub const VFS_RPC_ERR_NOT_MOUNTED: i32 = -3;
pub const VFS_RPC_ERR_CORRUPT_METADATA: i32 = -4;
pub const VFS_RPC_ERR_INVALID_PATH: i32 = -5;
pub const VFS_RPC_ERR_NAME_TOO_LONG: i32 = -6;
pub const VFS_RPC_ERR_NOT_FOUND: i32 = -7;
pub const VFS_RPC_ERR_ALREADY_EXISTS: i32 = -8;
pub const VFS_RPC_ERR_NOT_A_DIR: i32 = -9;
pub const VFS_RPC_ERR_IS_A_DIR: i32 = -10;
pub const VFS_RPC_ERR_DIR_NOT_EMPTY: i32 = -11;
pub const VFS_RPC_ERR_INODE_TABLE_FULL: i32 = -12;
pub const VFS_RPC_ERR_NO_SPACE: i32 = -13;
pub const VFS_RPC_ERR_FILE_TOO_LARGE: i32 = -14;
pub const VFS_RPC_ERR_CANNOT_REMOVE_ROOT: i32 = -15;

pub const VFS_RPC_ERR_LBP_TRUNCATED: i32 = -101;
pub const VFS_RPC_ERR_LBP_INVALID_MAGIC: i32 = -102;
pub const VFS_RPC_ERR_LBP_UNSUPPORTED_VER: i32 = -103;
pub const VFS_RPC_ERR_LBP_INTEGRITY: i32 = -104;
pub const VFS_RPC_ERR_LBP_INVALID_ID: i32 = -105;
pub const VFS_RPC_ERR_LBP_INVALID_VER: i32 = -106;
pub const VFS_RPC_ERR_LBP_INVALID_BIN: i32 = -107;
pub const VFS_RPC_ERR_LBP_INVALID_MANIFEST: i32 = -108;
pub const VFS_RPC_ERR_LBP_ID_MISMATCH: i32 = -109;
pub const VFS_RPC_ERR_LBP_EXEC_VIOLATION: i32 = -110;
pub const VFS_RPC_ERR_LBP_PROTECTED_SYS: i32 = -111;
pub const VFS_RPC_ERR_LBP_BUF_TOO_SMALL: i32 = -112;
pub const VFS_RPC_ERR_LBP_PAYLOAD_TOO_LARGE: i32 = -113;
pub const VFS_RPC_ERR_LBP_NOT_FOUND: i32 = -114;

pub const VFS_RPC_ERR_BAD_PROTOCOL: i32 = -200;
pub const VFS_RPC_ERR_SERVICE_RESTARTED: i32 = -201;

#[repr(u16)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum VfsRpcOp {
    MountOrFormat = 1,
    Stats = 2,
    Stat = 3,
    ListDir = 4,
    ReadFileRange = 5,
    WriteFile = 6,
    Mkdir = 7,
    Remove = 8,
    EnsureDefaultManifests = 9,
    ListInstalledPackages = 10,
    InstallLbpFromPath = 11,
    RemoveLbpPackage = 12,
    Ping = 13,
    InstallLbpBytes = 14,
    /// 階段 27A-2b：分塊 CoW 串流寫入（`offset` 指定起點，支援超過 128 KiB 單窗之大檔寫入）
    WriteFileRange = 15,
    /// 故障注入：令 User-Space `vfsd` 故意讀取 `0x00C0_0042` 觸發硬體 MMU `#PF` 以驗證崩潰重啟
    DebugCrash = 0x00FE,
}

impl VfsRpcOp {
    pub const fn from_u16(v: u16) -> Option<Self> {
        match v {
            1 => Some(Self::MountOrFormat),
            2 => Some(Self::Stats),
            3 => Some(Self::Stat),
            4 => Some(Self::ListDir),
            5 => Some(Self::ReadFileRange),
            6 => Some(Self::WriteFile),
            7 => Some(Self::Mkdir),
            8 => Some(Self::Remove),
            9 => Some(Self::EnsureDefaultManifests),
            10 => Some(Self::ListInstalledPackages),
            11 => Some(Self::InstallLbpFromPath),
            12 => Some(Self::RemoveLbpPackage),
            13 => Some(Self::Ping),
            14 => Some(Self::InstallLbpBytes),
            15 => Some(Self::WriteFileRange),
            0x00FE => Some(Self::DebugCrash),
            _ => None,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VfsRpcHeader {
    pub op: u16,
    pub status: i32,
    pub req_seq: u32,
    pub now_secs: u64,
    pub generation: u64,
    pub offset: u32,
    pub data_len: u32,
    pub max_out_len: u32,
    pub flags: u16,
    pub host_arch_id: u16,
    pub result_u32: u32,
    pub total_blocks: u32,
    pub used_blocks: u32,
    pub used_inodes: u16,
    pub max_inodes: u16,
    pub mounted: bool,
    pub active_slot: u8,
    pub path_len: u16,
    pub path: [u8; USER_VFS_RPC_MAX_PATH],
}

impl VfsRpcHeader {
    pub const fn new_request(op: VfsRpcOp, req_seq: u32, now_secs: u64) -> Self {
        Self {
            op: op as u16,
            status: 0,
            req_seq,
            now_secs,
            generation: 0,
            offset: 0,
            data_len: 0,
            max_out_len: 0,
            flags: 0,
            host_arch_id: 0,
            result_u32: 0,
            total_blocks: 0,
            used_blocks: 0,
            used_inodes: 0,
            max_inodes: 0,
            mounted: false,
            active_slot: 0,
            path_len: 0,
            path: [0u8; USER_VFS_RPC_MAX_PATH],
        }
    }

    pub fn set_path(&mut self, s: &str) -> bool {
        let b = s.as_bytes();
        if b.len() > USER_VFS_RPC_MAX_PATH {
            return false;
        }
        self.path.fill(0);
        self.path[..b.len()].copy_from_slice(b);
        self.path_len = b.len() as u16;
        true
    }

    pub fn path_str(&self) -> Option<&str> {
        let n = (self.path_len as usize).min(USER_VFS_RPC_MAX_PATH);
        core::str::from_utf8(&self.path[..n]).ok()
    }

    /// 以明確 Little-Endian 線路格式寫入共享 VMO 前 256 bytes（跨 LE 與 Big-Endian s390x 通用）
    pub fn write_to_shm(&self, shm: &mut [u8]) -> bool {
        if shm.len() < USER_VFS_RPC_HEADER_BYTES {
            return false;
        }
        shm[..USER_VFS_RPC_HEADER_BYTES].fill(0);
        shm[0x00..0x04].copy_from_slice(&VFS_RPC_SHM_MAGIC.to_le_bytes());
        shm[0x04..0x06].copy_from_slice(&VFS_RPC_SHM_VERSION.to_le_bytes());
        shm[0x06..0x08].copy_from_slice(&self.op.to_le_bytes());
        shm[0x08..0x0C].copy_from_slice(&self.status.to_le_bytes());
        shm[0x0C..0x10].copy_from_slice(&self.req_seq.to_le_bytes());
        shm[0x10..0x18].copy_from_slice(&self.now_secs.to_le_bytes());
        shm[0x18..0x20].copy_from_slice(&self.generation.to_le_bytes());
        shm[0x20..0x24].copy_from_slice(&self.offset.to_le_bytes());
        shm[0x24..0x28].copy_from_slice(&self.data_len.to_le_bytes());
        shm[0x28..0x2C].copy_from_slice(&self.max_out_len.to_le_bytes());
        shm[0x2C..0x2E].copy_from_slice(&self.flags.to_le_bytes());
        shm[0x2E..0x30].copy_from_slice(&self.host_arch_id.to_le_bytes());
        shm[0x30..0x34].copy_from_slice(&self.result_u32.to_le_bytes());
        shm[0x34..0x38].copy_from_slice(&self.total_blocks.to_le_bytes());
        shm[0x38..0x3C].copy_from_slice(&self.used_blocks.to_le_bytes());
        shm[0x3C..0x3E].copy_from_slice(&self.used_inodes.to_le_bytes());
        shm[0x3E..0x40].copy_from_slice(&self.max_inodes.to_le_bytes());
        shm[0x40] = u8::from(self.mounted);
        shm[0x41] = self.active_slot;
        let plen = self.path_len.min(USER_VFS_RPC_MAX_PATH as u16);
        shm[0x42..0x44].copy_from_slice(&plen.to_le_bytes());
        shm[0x80..0x80 + USER_VFS_RPC_MAX_PATH].copy_from_slice(&self.path);
        true
    }

    pub fn read_from_shm(shm: &[u8]) -> Option<Self> {
        if shm.len() < USER_VFS_RPC_HEADER_BYTES {
            return None;
        }
        let magic = u32::from_le_bytes([shm[0], shm[1], shm[2], shm[3]]);
        let ver = u16::from_le_bytes([shm[4], shm[5]]);
        if magic != VFS_RPC_SHM_MAGIC || ver != VFS_RPC_SHM_VERSION {
            return None;
        }
        let mut path = [0u8; USER_VFS_RPC_MAX_PATH];
        path.copy_from_slice(&shm[0x80..0x80 + USER_VFS_RPC_MAX_PATH]);
        let path_len = u16::from_le_bytes([shm[0x42], shm[0x43]]).min(USER_VFS_RPC_MAX_PATH as u16);
        Some(Self {
            op: u16::from_le_bytes([shm[0x06], shm[0x07]]),
            status: i32::from_le_bytes([shm[0x08], shm[0x09], shm[0x0A], shm[0x0B]]),
            req_seq: u32::from_le_bytes([shm[0x0C], shm[0x0D], shm[0x0E], shm[0x0F]]),
            now_secs: u64::from_le_bytes([
                shm[0x10], shm[0x11], shm[0x12], shm[0x13], shm[0x14], shm[0x15], shm[0x16], shm[0x17],
            ]),
            generation: u64::from_le_bytes([
                shm[0x18], shm[0x19], shm[0x1A], shm[0x1B], shm[0x1C], shm[0x1D], shm[0x1E], shm[0x1F],
            ]),
            offset: u32::from_le_bytes([shm[0x20], shm[0x21], shm[0x22], shm[0x23]]),
            data_len: u32::from_le_bytes([shm[0x24], shm[0x25], shm[0x26], shm[0x27]]),
            max_out_len: u32::from_le_bytes([shm[0x28], shm[0x29], shm[0x2A], shm[0x2B]]),
            flags: u16::from_le_bytes([shm[0x2C], shm[0x2D]]),
            host_arch_id: u16::from_le_bytes([shm[0x2E], shm[0x2F]]),
            result_u32: u32::from_le_bytes([shm[0x30], shm[0x31], shm[0x32], shm[0x33]]),
            total_blocks: u32::from_le_bytes([shm[0x34], shm[0x35], shm[0x36], shm[0x37]]),
            used_blocks: u32::from_le_bytes([shm[0x38], shm[0x39], shm[0x3A], shm[0x3B]]),
            used_inodes: u16::from_le_bytes([shm[0x3C], shm[0x3D]]),
            max_inodes: u16::from_le_bytes([shm[0x3E], shm[0x3F]]),
            mounted: shm[0x40] != 0,
            active_slot: shm[0x41],
            path_len,
            path,
        })
    }
}

pub const VFS_WIRE_MAX_NAME_BYTES: usize = 255;
pub const VFS_WIRE_DIR_ENTRY_BYTES: usize = 288;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VfsWireDirEntry {
    pub id: u16,
    pub parent_id: u16,
    pub kind: u8,
    pub flags: u8,
    pub name_len: u8,
    pub size_bytes: u32,
    pub mtime_secs: u64,
    pub name: [u8; VFS_WIRE_MAX_NAME_BYTES],
}

impl VfsWireDirEntry {
    pub fn encode(&self, out: &mut [u8]) -> bool {
        if out.len() < VFS_WIRE_DIR_ENTRY_BYTES {
            return false;
        }
        out[..VFS_WIRE_DIR_ENTRY_BYTES].fill(0);
        out[0..2].copy_from_slice(&self.id.to_le_bytes());
        out[2..4].copy_from_slice(&self.parent_id.to_le_bytes());
        out[4] = self.kind;
        out[5] = self.flags;
        out[6] = self.name_len.min(VFS_WIRE_MAX_NAME_BYTES as u8);
        out[8..12].copy_from_slice(&self.size_bytes.to_le_bytes());
        out[12..20].copy_from_slice(&self.mtime_secs.to_le_bytes());
        out[20..20 + VFS_WIRE_MAX_NAME_BYTES].copy_from_slice(&self.name);
        true
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < VFS_WIRE_DIR_ENTRY_BYTES {
            return None;
        }
        let mut name = [0u8; VFS_WIRE_MAX_NAME_BYTES];
        name.copy_from_slice(&raw[20..20 + VFS_WIRE_MAX_NAME_BYTES]);
        Some(Self {
            id: u16::from_le_bytes([raw[0], raw[1]]),
            parent_id: u16::from_le_bytes([raw[2], raw[3]]),
            kind: raw[4],
            flags: raw[5],
            name_len: raw[6].min(VFS_WIRE_MAX_NAME_BYTES as u8),
            size_bytes: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            mtime_secs: u64::from_le_bytes([
                raw[12], raw[13], raw[14], raw[15], raw[16], raw[17], raw[18], raw[19],
            ]),
            name,
        })
    }
}

pub const VFS_WIRE_INSTALLED_PKG_BYTES: usize = 256;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VfsWireInstalledPkg {
    pub pkg_id_len: u8,
    pub pkg_ver_len: u8,
    pub manifest_path_len: u8,
    pub bin_path_len: u8,
    pub arch_id: u16,
    pub requires_emulation: bool,
    pub binary_size: u32,
    pub digest: [u8; 32],
    pub pkg_id: [u8; 32],
    pub pkg_ver: [u8; 16],
    pub manifest_path: [u8; 64],
    pub bin_path: [u8; 64],
}

impl VfsWireInstalledPkg {
    pub fn encode(&self, out: &mut [u8]) -> bool {
        if out.len() < VFS_WIRE_INSTALLED_PKG_BYTES {
            return false;
        }
        out[..VFS_WIRE_INSTALLED_PKG_BYTES].fill(0);
        out[0] = self.pkg_id_len.min(32);
        out[1] = self.pkg_ver_len.min(16);
        out[2] = self.manifest_path_len.min(64);
        out[3] = self.bin_path_len.min(64);
        out[4..6].copy_from_slice(&self.arch_id.to_le_bytes());
        out[6] = u8::from(self.requires_emulation);
        out[8..12].copy_from_slice(&self.binary_size.to_le_bytes());
        out[12..44].copy_from_slice(&self.digest);
        out[44..76].copy_from_slice(&self.pkg_id);
        out[76..92].copy_from_slice(&self.pkg_ver);
        out[92..156].copy_from_slice(&self.manifest_path);
        out[156..220].copy_from_slice(&self.bin_path);
        true
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < VFS_WIRE_INSTALLED_PKG_BYTES {
            return None;
        }
        let mut digest = [0u8; 32];
        let mut pkg_id = [0u8; 32];
        let mut pkg_ver = [0u8; 16];
        let mut manifest_path = [0u8; 64];
        let mut bin_path = [0u8; 64];
        digest.copy_from_slice(&raw[12..44]);
        pkg_id.copy_from_slice(&raw[44..76]);
        pkg_ver.copy_from_slice(&raw[76..92]);
        manifest_path.copy_from_slice(&raw[92..156]);
        bin_path.copy_from_slice(&raw[156..220]);
        Some(Self {
            pkg_id_len: raw[0].min(32),
            pkg_ver_len: raw[1].min(16),
            manifest_path_len: raw[2].min(64),
            bin_path_len: raw[3].min(64),
            arch_id: u16::from_le_bytes([raw[4], raw[5]]),
            requires_emulation: raw[6] != 0,
            binary_size: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            digest,
            pkg_id,
            pkg_ver,
            manifest_path,
            bin_path,
        })
    }
}

#[repr(u16)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum VfsBlkOp {
    QueryCapacity = 1,
    ReadSectors = 2,
    WriteSectorsFlush = 3,
}

impl VfsBlkOp {
    pub const fn from_u16(v: u16) -> Option<Self> {
        match v {
            1 => Some(Self::QueryCapacity),
            2 => Some(Self::ReadSectors),
            3 => Some(Self::WriteSectorsFlush),
            _ => None,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VfsBlkShmHeader {
    pub op: u16,
    pub status: i32,
    pub sector_count: u32,
    pub start_lba: u64,
    pub capacity_sectors: u64,
}

impl VfsBlkShmHeader {
    pub const fn new_request(op: VfsBlkOp, start_lba: u64, sector_count: u32) -> Self {
        Self {
            op: op as u16,
            status: 0,
            sector_count,
            start_lba,
            capacity_sectors: 0,
        }
    }

    pub fn write_to_shm(&self, shm: &mut [u8]) -> bool {
        if shm.len() < USER_VFS_BLK_HEADER_BYTES {
            return false;
        }
        shm[..USER_VFS_BLK_HEADER_BYTES].fill(0);
        shm[0x00..0x04].copy_from_slice(&VFS_BLK_SHM_MAGIC.to_le_bytes());
        shm[0x04..0x06].copy_from_slice(&VFS_BLK_SHM_VERSION.to_le_bytes());
        shm[0x06..0x08].copy_from_slice(&self.op.to_le_bytes());
        shm[0x08..0x0C].copy_from_slice(&self.status.to_le_bytes());
        shm[0x0C..0x10].copy_from_slice(&self.sector_count.to_le_bytes());
        shm[0x10..0x18].copy_from_slice(&self.start_lba.to_le_bytes());
        shm[0x18..0x20].copy_from_slice(&self.capacity_sectors.to_le_bytes());
        true
    }

    pub fn read_from_shm(shm: &[u8]) -> Option<Self> {
        if shm.len() < USER_VFS_BLK_HEADER_BYTES {
            return None;
        }
        let magic = u32::from_le_bytes([shm[0], shm[1], shm[2], shm[3]]);
        let ver = u16::from_le_bytes([shm[4], shm[5]]);
        if magic != VFS_BLK_SHM_MAGIC || ver != VFS_BLK_SHM_VERSION {
            return None;
        }
        Some(Self {
            op: u16::from_le_bytes([shm[0x06], shm[0x07]]),
            status: i32::from_le_bytes([shm[0x08], shm[0x09], shm[0x0A], shm[0x0B]]),
            sector_count: u32::from_le_bytes([shm[0x0C], shm[0x0D], shm[0x0E], shm[0x0F]]),
            start_lba: u64::from_le_bytes([
                shm[0x10], shm[0x11], shm[0x12], shm[0x13], shm[0x14], shm[0x15], shm[0x16], shm[0x17],
            ]),
            capacity_sectors: u64::from_le_bytes([
                shm[0x18], shm[0x19], shm[0x1A], shm[0x1B], shm[0x1C], shm[0x1D], shm[0x1E], shm[0x1F],
            ]),
        })
    }
}


// =============================================================================
// 階段 18B-1：User-Space 網路系統服務 (`sys-netd`) 共享 VMO 與受控 NIC IPC 協議
// =============================================================================

/// `netd` RPC 請求／回傳共享 VMO（16 KiB：256B Header + 16,128B Payload 視窗）
pub const USER_NET_RPC_SHM_VADDR: u64 = 0x0000_0000_00E2_0000;
pub const USER_NET_RPC_SHM_PAGES: usize = 4;
pub const USER_NET_RPC_SHM_SIZE: usize = USER_NET_RPC_SHM_PAGES * (USER_ABI_PAGE_SIZE as usize);
pub const USER_NET_RPC_HEADER_BYTES: usize = 512;
pub const USER_NET_RPC_MAX_DATA: usize = USER_NET_RPC_SHM_SIZE - USER_NET_RPC_HEADER_BYTES;
pub const USER_NET_RPC_MAX_NAME: usize = 255;
pub const USER_NET_MAX_TCP_SOCKETS: usize = 64;

pub const NET_RPC_FLAG_NONBLOCK: u16 = 1 << 0;
pub const NET_RPC_FLAG_HTTP_TLS: u16 = 1 << 2;
pub const NET_TCP_POLL_CONNECTED: u16 = 1 << 0;
pub const NET_TCP_POLL_READABLE: u16 = 1 << 1;
pub const NET_TCP_POLL_WRITABLE: u16 = 1 << 2;
pub const NET_TCP_POLL_EOF: u16 = 1 << 3;
pub const NET_TCP_POLL_CLOSED: u16 = 1 << 4;
pub const NET_TCP_POLL_CONNECTING: u16 = 1 << 5;

/// `netd` 受控底層網卡訊框收發共享 VMO（4 KiB：64B Header + 單一乙太網路訊框緩衝）
pub const USER_NET_NIC_SHM_VADDR: u64 = 0x0000_0000_00E3_0000;
pub const USER_NET_NIC_SHM_PAGES: usize = 1;
pub const USER_NET_NIC_SHM_SIZE: usize = USER_NET_NIC_SHM_PAGES * (USER_ABI_PAGE_SIZE as usize);
pub const USER_NET_NIC_HEADER_BYTES: usize = 64;
pub const USER_NET_NIC_MAX_FRAME: usize = 1518;

/// `netd` 故障注入防護哨兵頁目標位址（共用 Supervisor-only Guard Page，跨 6 大架構觸發硬體異常）
pub const USER_NET_FAULT_INJECT_VADDR: u64 = USER_ABI_GUARD_VADDR + 0x42;

/// `netd` 預設鑄造之專屬 Capability 端點句柄
pub const NET_SVC_CAP_RPC_EP: u64 = 0x0002_0001;
pub const NET_SVC_CAP_NIC_EP: u64 = 0x0002_0002;

pub const NET_IPC_MODE_READY_WAIT: u64 = 1;
pub const NET_IPC_MODE_REPLY_WAIT: u64 = 2;

pub const NET_RPC_MAGIC: u32 = 0x4E52_5043; // "NRPC"
pub const NET_NIC_SHM_MAGIC: u32 = 0x4E4E_4943; // "NNIC"
pub const NET_IPC_VERSION: u16 = 1;

pub const NET_RPC_OK: i32 = 0;
pub const NET_RPC_ERR_BAD_PROTOCOL: i32 = -1;
pub const NET_RPC_ERR_NO_NIC: i32 = -2;
pub const NET_RPC_ERR_LINK_DOWN: i32 = -3;
pub const NET_RPC_ERR_TIMEOUT: i32 = -4;
pub const NET_RPC_ERR_INVALID_ARG: i32 = -5;
pub const NET_RPC_ERR_TX_FAILED: i32 = -6;
pub const NET_RPC_ERR_BUF_TOO_SMALL: i32 = -7;
pub const NET_RPC_ERR_ARP_UNRESOLVED: i32 = -8;
pub const NET_RPC_ERR_DNS_FAILED: i32 = -9;
pub const NET_RPC_ERR_DHCP_NAK: i32 = -10;
pub const NET_RPC_ERR_CONN_REFUSED: i32 = -11;
pub const NET_RPC_ERR_CONN_RESET: i32 = -12;
pub const NET_RPC_ERR_INVALID_STATE: i32 = -13;
pub const NET_RPC_ERR_HTTP_BAD_RESP: i32 = -14;
pub const NET_RPC_ERR_WOULD_BLOCK: i32 = -15;
pub const NET_RPC_ERR_IN_PROGRESS: i32 = -16;
pub const NET_RPC_ERR_NO_FREE_SOCKET: i32 = -17;
pub const NET_RPC_ERR_PERM_DENIED: i32 = -18;
pub const NET_RPC_ERR_ALREADY_CONN: i32 = -19;
pub const NET_RPC_ERR_TLS_FAILED: i32 = -20;
pub const NET_RPC_ERR_TLS_CERT_VERIFY: i32 = -21;

#[repr(u16)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum NetRpcOp {
    Ping = 1,
    GetStatus = 2,
    ConfigureIpv4 = 3,
    PollNic = 4,
    IcmpPing = 5,
    UdpSendRecv = 6,
    DnsQueryA = 7,
    DhcpAcquire = 8,
    DhcpRenew = 9,
    TcpConnect = 10,
    TcpSend = 11,
    TcpRecv = 12,
    TcpClose = 13,
    HttpGet = 14,
    TcpPoll = 15,
    CloseOwnerSockets = 16,
    DebugCrash = 0x00FF,
}

impl NetRpcOp {
    pub const fn from_u16(v: u16) -> Option<Self> {
        match v {
            1 => Some(Self::Ping),
            2 => Some(Self::GetStatus),
            3 => Some(Self::ConfigureIpv4),
            4 => Some(Self::PollNic),
            5 => Some(Self::IcmpPing),
            6 => Some(Self::UdpSendRecv),
            7 => Some(Self::DnsQueryA),
            8 => Some(Self::DhcpAcquire),
            9 => Some(Self::DhcpRenew),
            10 => Some(Self::TcpConnect),
            11 => Some(Self::TcpSend),
            12 => Some(Self::TcpRecv),
            13 => Some(Self::TcpClose),
            14 => Some(Self::HttpGet),
            15 => Some(Self::TcpPoll),
            16 => Some(Self::CloseOwnerSockets),
            0x00FF => Some(Self::DebugCrash),
            _ => None,
        }
    }
}

#[repr(u16)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum NetNicOp {
    QueryInfo = 1,
    TxFrame = 2,
    RxPollFrame = 3,
}

impl NetNicOp {
    pub const fn from_u16(v: u16) -> Option<Self> {
        match v {
            1 => Some(Self::QueryInfo),
            2 => Some(Self::TxFrame),
            3 => Some(Self::RxPollFrame),
            _ => None,
        }
    }
}

/// 跨架構固定 Little-Endian `NetRpcHeader`（佔用 `USER_NET_RPC_SHM` 首 256 B）
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NetRpcHeader {
    pub op: u16,
    pub flags: u16,
    pub req_seq: u32,
    pub status: i32,
    pub src_port: u16,
    pub dst_port: u16,
    pub arp_entries: u16,
    pub timeout_ms: u32,
    pub rtt_ms: u32,
    pub data_len: u32,
    pub max_out_len: u32,
    pub result_u32: u32,
    pub ipv4: [u8; 4],
    pub netmask: [u8; 4],
    pub gateway: [u8; 4],
    pub dns_server: [u8; 4],
    pub dst_ipv4: [u8; 4],
    pub mac: [u8; 6],
    pub link_up: bool,
    pub nic_online: bool,
    pub now_ms: u64,
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub name_len: u16,
    pub name: [u8; USER_NET_RPC_MAX_NAME],
    pub owner_id: u32,
}

impl NetRpcHeader {
    pub const fn new_request(op: NetRpcOp, req_seq: u32, now_ms: u64) -> Self {
        Self {
            op: op as u16,
            flags: 0,
            req_seq,
            status: NET_RPC_OK,
            src_port: 0,
            dst_port: 0,
            arp_entries: 0,
            timeout_ms: 0,
            rtt_ms: 0,
            data_len: 0,
            max_out_len: 0,
            result_u32: 0,
            ipv4: [0; 4],
            netmask: [0; 4],
            gateway: [0; 4],
            dns_server: [0; 4],
            dst_ipv4: [0; 4],
            mac: [0; 6],
            link_up: false,
            nic_online: false,
            now_ms,
            tx_packets: 0,
            rx_packets: 0,
            name_len: 0,
            name: [0; USER_NET_RPC_MAX_NAME],
            owner_id: 0,
        }
    }

    pub fn set_name(&mut self, s: &str) -> bool {
        let b = s.as_bytes();
        if b.len() > USER_NET_RPC_MAX_NAME {
            return false;
        }
        self.name.fill(0);
        self.name[..b.len()].copy_from_slice(b);
        self.name_len = b.len() as u16;
        true
    }

    pub fn name_str(&self) -> &str {
        let n = (self.name_len as usize).min(USER_NET_RPC_MAX_NAME);
        core::str::from_utf8(&self.name[..n]).unwrap_or("")
    }

    pub fn write_to_shm(&self, shm: &mut [u8]) -> bool {
        if shm.len() < USER_NET_RPC_HEADER_BYTES {
            return false;
        }
        shm[..USER_NET_RPC_HEADER_BYTES].fill(0);
        shm[0x00..0x04].copy_from_slice(&NET_RPC_MAGIC.to_le_bytes());
        shm[0x04..0x06].copy_from_slice(&NET_IPC_VERSION.to_le_bytes());
        shm[0x06..0x08].copy_from_slice(&self.op.to_le_bytes());
        shm[0x08..0x0C].copy_from_slice(&self.req_seq.to_le_bytes());
        shm[0x0C..0x10].copy_from_slice(&self.status.to_le_bytes());
        shm[0x10..0x12].copy_from_slice(&self.flags.to_le_bytes());
        shm[0x12..0x14].copy_from_slice(&self.src_port.to_le_bytes());
        shm[0x14..0x16].copy_from_slice(&self.dst_port.to_le_bytes());
        shm[0x16..0x18].copy_from_slice(&self.arp_entries.to_le_bytes());
        shm[0x18..0x1C].copy_from_slice(&self.timeout_ms.to_le_bytes());
        shm[0x1C..0x20].copy_from_slice(&self.rtt_ms.to_le_bytes());
        shm[0x20..0x24].copy_from_slice(&self.data_len.to_le_bytes());
        shm[0x24..0x28].copy_from_slice(&self.max_out_len.to_le_bytes());
        shm[0x28..0x2C].copy_from_slice(&self.result_u32.to_le_bytes());
        shm[0x2C..0x30].copy_from_slice(&self.ipv4);
        shm[0x30..0x34].copy_from_slice(&self.netmask);
        shm[0x34..0x38].copy_from_slice(&self.gateway);
        shm[0x38..0x3C].copy_from_slice(&self.dns_server);
        shm[0x3C..0x40].copy_from_slice(&self.dst_ipv4);
        shm[0x40..0x46].copy_from_slice(&self.mac);
        shm[0x46] = if self.link_up { 1 } else { 0 };
        shm[0x47] = if self.nic_online { 1 } else { 0 };
        shm[0x48..0x50].copy_from_slice(&self.now_ms.to_le_bytes());
        shm[0x50..0x58].copy_from_slice(&self.tx_packets.to_le_bytes());
        shm[0x58..0x60].copy_from_slice(&self.rx_packets.to_le_bytes());
        let nlen = self.name_len.min(USER_NET_RPC_MAX_NAME as u16);
        shm[0x60..0x62].copy_from_slice(&nlen.to_le_bytes());
        shm[0x64..0x64 + USER_NET_RPC_MAX_NAME].copy_from_slice(&self.name);
        shm[0x164..0x168].copy_from_slice(&self.owner_id.to_le_bytes());
        true
    }

    pub fn read_from_shm(shm: &[u8]) -> Option<Self> {
        if shm.len() < USER_NET_RPC_HEADER_BYTES {
            return None;
        }
        let magic = u32::from_le_bytes(shm[0x00..0x04].try_into().ok()?);
        let ver = u16::from_le_bytes(shm[0x04..0x06].try_into().ok()?);
        if magic != NET_RPC_MAGIC || ver != NET_IPC_VERSION {
            return None;
        }
        let mut name = [0u8; USER_NET_RPC_MAX_NAME];
        name.copy_from_slice(&shm[0x64..0x64 + USER_NET_RPC_MAX_NAME]);
        let name_len = u16::from_le_bytes(shm[0x60..0x62].try_into().ok()?)
            .min(USER_NET_RPC_MAX_NAME as u16);
        Some(Self {
            op: u16::from_le_bytes(shm[0x06..0x08].try_into().ok()?),
            req_seq: u32::from_le_bytes(shm[0x08..0x0C].try_into().ok()?),
            status: i32::from_le_bytes(shm[0x0C..0x10].try_into().ok()?),
            flags: u16::from_le_bytes(shm[0x10..0x12].try_into().ok()?),
            src_port: u16::from_le_bytes(shm[0x12..0x14].try_into().ok()?),
            dst_port: u16::from_le_bytes(shm[0x14..0x16].try_into().ok()?),
            arp_entries: u16::from_le_bytes(shm[0x16..0x18].try_into().ok()?),
            timeout_ms: u32::from_le_bytes(shm[0x18..0x1C].try_into().ok()?),
            rtt_ms: u32::from_le_bytes(shm[0x1C..0x20].try_into().ok()?),
            data_len: u32::from_le_bytes(shm[0x20..0x24].try_into().ok()?),
            max_out_len: u32::from_le_bytes(shm[0x24..0x28].try_into().ok()?),
            result_u32: u32::from_le_bytes(shm[0x28..0x2C].try_into().ok()?),
            ipv4: shm[0x2C..0x30].try_into().ok()?,
            netmask: shm[0x30..0x34].try_into().ok()?,
            gateway: shm[0x34..0x38].try_into().ok()?,
            dns_server: shm[0x38..0x3C].try_into().ok()?,
            dst_ipv4: shm[0x3C..0x40].try_into().ok()?,
            mac: shm[0x40..0x46].try_into().ok()?,
            link_up: shm[0x46] != 0,
            nic_online: shm[0x47] != 0,
            now_ms: u64::from_le_bytes(shm[0x48..0x50].try_into().ok()?),
            tx_packets: u64::from_le_bytes(shm[0x50..0x58].try_into().ok()?),
            rx_packets: u64::from_le_bytes(shm[0x58..0x60].try_into().ok()?),
            name_len,
            name,
            owner_id: u32::from_le_bytes(shm[0x164..0x168].try_into().ok()?),
        })
    }
}

/// 跨架構固定 Little-Endian `NetNicShmHeader`（佔用 `USER_NET_NIC_SHM` 首 64 B）
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NetNicShmHeader {
    pub op: u16,
    pub status: i32,
    pub frame_len: u32,
    pub mac: [u8; 6],
    pub link_up: bool,
    pub has_more: bool,
    pub now_ms: u64,
    pub tx_packets: u64,
    pub rx_packets: u64,
}

impl NetNicShmHeader {
    pub const fn new_request(op: NetNicOp, frame_len: u32) -> Self {
        Self {
            op: op as u16,
            status: NET_RPC_OK,
            frame_len,
            mac: [0; 6],
            link_up: false,
            has_more: false,
            now_ms: 0,
            tx_packets: 0,
            rx_packets: 0,
        }
    }

    pub fn write_to_shm(&self, shm: &mut [u8]) -> bool {
        if shm.len() < USER_NET_NIC_HEADER_BYTES {
            return false;
        }
        shm[..USER_NET_NIC_HEADER_BYTES].fill(0);
        shm[0x00..0x04].copy_from_slice(&NET_NIC_SHM_MAGIC.to_le_bytes());
        shm[0x04..0x06].copy_from_slice(&NET_IPC_VERSION.to_le_bytes());
        shm[0x06..0x08].copy_from_slice(&self.op.to_le_bytes());
        shm[0x08..0x0C].copy_from_slice(&self.status.to_le_bytes());
        shm[0x0C..0x10].copy_from_slice(&self.frame_len.to_le_bytes());
        shm[0x10..0x16].copy_from_slice(&self.mac);
        shm[0x16] = if self.link_up { 1 } else { 0 };
        shm[0x17] = if self.has_more { 1 } else { 0 };
        shm[0x18..0x20].copy_from_slice(&self.now_ms.to_le_bytes());
        shm[0x20..0x28].copy_from_slice(&self.tx_packets.to_le_bytes());
        shm[0x28..0x30].copy_from_slice(&self.rx_packets.to_le_bytes());
        true
    }

    pub fn read_from_shm(shm: &[u8]) -> Option<Self> {
        if shm.len() < USER_NET_NIC_HEADER_BYTES {
            return None;
        }
        let magic = u32::from_le_bytes(shm[0x00..0x04].try_into().ok()?);
        let ver = u16::from_le_bytes(shm[0x04..0x06].try_into().ok()?);
        if magic != NET_NIC_SHM_MAGIC || ver != NET_IPC_VERSION {
            return None;
        }
        Some(Self {
            op: u16::from_le_bytes(shm[0x06..0x08].try_into().ok()?),
            status: i32::from_le_bytes(shm[0x08..0x0C].try_into().ok()?),
            frame_len: u32::from_le_bytes(shm[0x0C..0x10].try_into().ok()?),
            mac: shm[0x10..0x16].try_into().ok()?,
            link_up: shm[0x16] != 0,
            has_more: shm[0x17] != 0,
            now_ms: u64::from_le_bytes(shm[0x18..0x20].try_into().ok()?),
            tx_packets: u64::from_le_bytes(shm[0x20..0x28].try_into().ok()?),
            rx_packets: u64::from_le_bytes(shm[0x28..0x30].try_into().ok()?),
        })
    }
}


// =============================================================================
// 階段 20B-1：User-Space 顯示系統服務 (`sys-gpud`) 共享 VMO 與受控 HW IPC 協議
// =============================================================================

/// `gpud` RPC 請求／回傳共享 VMO（16 KiB：256B Header + 髒矩形 / Backing 區段載荷視窗）
pub const USER_GPU_RPC_SHM_VADDR: u64 = 0x0000_0000_00E4_0000;
pub const USER_GPU_RPC_SHM_PAGES: usize = 4;
pub const USER_GPU_RPC_SHM_SIZE: usize = USER_GPU_RPC_SHM_PAGES * (USER_ABI_PAGE_SIZE as usize);
pub const USER_GPU_RPC_HEADER_BYTES: usize = 256;
pub const USER_GPU_RPC_MAX_DATA: usize = USER_GPU_RPC_SHM_SIZE - USER_GPU_RPC_HEADER_BYTES;
pub const USER_GPU_MAX_DIRTY_RECTS: usize = 32;

/// `gpud` 受控底層 VirtIO-GPU 硬體 IPC 共享 VMO（8 KiB：頁 0 為 64B Header，頁 1 為 4096B 零拷貝 ctrlq DMA 頁）
pub const USER_GPU_HW_SHM_VADDR: u64 = 0x0000_0000_00E5_0000;
pub const USER_GPU_HW_SHM_PAGES: usize = 2;
pub const USER_GPU_HW_SHM_SIZE: usize = USER_GPU_HW_SHM_PAGES * (USER_ABI_PAGE_SIZE as usize);
pub const USER_GPU_HW_HEADER_BYTES: usize = 64;
pub const USER_GPU_HW_CTRL_PAGE_OFFSET: usize = USER_ABI_PAGE_SIZE as usize;

/// `gpud` 故障注入防護哨兵頁目標位址（共用 Supervisor-only Guard Page，跨 6 大架構觸發硬體異常）
pub const USER_GPU_FAULT_INJECT_VADDR: u64 = USER_ABI_GUARD_VADDR + 0x84;

/// `gpud` 預設鑄造之專屬 Capability 端點句柄
pub const GPU_SVC_CAP_RPC_EP: u64 = 0x0003_0001;
pub const GPU_SVC_CAP_HW_EP: u64 = 0x0003_0002;

pub const GPU_IPC_MODE_READY_WAIT: u64 = 1;
pub const GPU_IPC_MODE_REPLY_WAIT: u64 = 2;

pub const GPU_RPC_MAGIC: u32 = 0x4752_5043; // "GRPC"
pub const GPU_HW_SHM_MAGIC: u32 = 0x4748_5731; // "GHW1"
pub const GPU_IPC_VERSION: u16 = 1;

pub const GPU_RPC_OK: i32 = 0;
pub const GPU_RPC_ERR_BAD_PROTOCOL: i32 = -1;
pub const GPU_RPC_ERR_NO_GPU: i32 = -2;
pub const GPU_RPC_ERR_NOT_INIT: i32 = -3;
pub const GPU_RPC_ERR_BUSY: i32 = -4;
pub const GPU_RPC_ERR_TIMEOUT: i32 = -5;
pub const GPU_RPC_ERR_INVALID_ARG: i32 = -6;
pub const GPU_RPC_ERR_BUF_TOO_SMALL: i32 = -7;
pub const GPU_RPC_ERR_BAD_RESP: i32 = -8;
pub const GPU_RPC_ERR_TRANSPORT: i32 = -9;

#[repr(u16)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GpuRpcOp {
    Ping = 1,
    GetStatus = 2,
    InitDevice = 3,
    QueryDisplayInfo = 4,
    CreateResource2d = 5,
    AttachBacking = 6,
    SetScanout = 7,
    Transfer2D = 8,
    FlushRects = 9,
    ResetDevice = 10,
    DebugCrash = 0xFF,
}

impl GpuRpcOp {
    pub const fn from_u16(v: u16) -> Option<Self> {
        match v {
            1 => Some(Self::Ping),
            2 => Some(Self::GetStatus),
            3 => Some(Self::InitDevice),
            4 => Some(Self::QueryDisplayInfo),
            5 => Some(Self::CreateResource2d),
            6 => Some(Self::AttachBacking),
            7 => Some(Self::SetScanout),
            8 => Some(Self::Transfer2D),
            9 => Some(Self::FlushRects),
            10 => Some(Self::ResetDevice),
            0xFF => Some(Self::DebugCrash),
            _ => None,
        }
    }
}

/// `gpud` 經由 `GPU_SVC_CAP_HW_EP` 呼叫之受控 VirtIO-GPU Transport 原語
#[repr(u16)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GpuHwOp {
    QueryInfo = 1,
    ReadStatus = 2,
    WriteStatus = 3,
    ReadFeatures = 4,
    WriteFeatures = 5,
    QueueMaxSize = 6,
    SetupQueue = 7,
    NotifyQueue = 8,
    AckIrq = 9,
    ReadConfigU8 = 10,
    WriteConfigU8 = 11,
}

impl GpuHwOp {
    pub const fn from_u16(v: u16) -> Option<Self> {
        match v {
            1 => Some(Self::QueryInfo),
            2 => Some(Self::ReadStatus),
            3 => Some(Self::WriteStatus),
            4 => Some(Self::ReadFeatures),
            5 => Some(Self::WriteFeatures),
            6 => Some(Self::QueueMaxSize),
            7 => Some(Self::SetupQueue),
            8 => Some(Self::NotifyQueue),
            9 => Some(Self::AckIrq),
            10 => Some(Self::ReadConfigU8),
            11 => Some(Self::WriteConfigU8),
            _ => None,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct GpuRpcHeader {
    pub magic: u32,
    pub version: u16,
    pub op: u16,
    pub req_seq: u32,
    pub status: i32,
    pub width: u32,
    pub height: u32,
    pub pitch: u32,
    pub scanout_id: u32,
    pub resource_id: u32,
    pub rect_x: u32,
    pub rect_y: u32,
    pub rect_w: u32,
    pub rect_h: u32,
    pub flags: u32,
    pub data_len: u32,
    pub flushed_rects: u64,
    pub ctrl_iova: u64,
    pub backing_pages: u32,
    pub backing_extents: u32,
    pub batch_flushed: u32,
    pub initialized: bool,
    pub scanout_ready: bool,
}

impl GpuRpcHeader {
    pub const fn new_request(op: GpuRpcOp, req_seq: u32) -> Self {
        Self {
            magic: GPU_RPC_MAGIC,
            version: GPU_IPC_VERSION,
            op: op as u16,
            req_seq,
            status: GPU_RPC_OK,
            width: 0,
            height: 0,
            pitch: 0,
            scanout_id: 0,
            resource_id: 1,
            rect_x: 0,
            rect_y: 0,
            rect_w: 0,
            rect_h: 0,
            flags: 0,
            data_len: 0,
            flushed_rects: 0,
            ctrl_iova: 0,
            backing_pages: 0,
            backing_extents: 0,
            batch_flushed: 0,
            initialized: false,
            scanout_ready: false,
        }
    }

    pub fn write_to_shm(&self, dst: &mut [u8]) -> bool {
        if dst.len() < USER_GPU_RPC_HEADER_BYTES {
            return false;
        }
        dst[0..4].copy_from_slice(&self.magic.to_le_bytes());
        dst[4..6].copy_from_slice(&self.version.to_le_bytes());
        dst[6..8].copy_from_slice(&self.op.to_le_bytes());
        dst[8..12].copy_from_slice(&self.req_seq.to_le_bytes());
        dst[12..16].copy_from_slice(&self.status.to_le_bytes());
        dst[16..20].copy_from_slice(&self.width.to_le_bytes());
        dst[20..24].copy_from_slice(&self.height.to_le_bytes());
        dst[24..28].copy_from_slice(&self.pitch.to_le_bytes());
        dst[28..32].copy_from_slice(&self.scanout_id.to_le_bytes());
        dst[32..36].copy_from_slice(&self.resource_id.to_le_bytes());
        dst[36..40].copy_from_slice(&self.rect_x.to_le_bytes());
        dst[40..44].copy_from_slice(&self.rect_y.to_le_bytes());
        dst[44..48].copy_from_slice(&self.rect_w.to_le_bytes());
        dst[48..52].copy_from_slice(&self.rect_h.to_le_bytes());
        dst[52..56].copy_from_slice(&self.flags.to_le_bytes());
        dst[56..60].copy_from_slice(&self.data_len.to_le_bytes());
        dst[60..64].copy_from_slice(&self.batch_flushed.to_le_bytes());
        dst[64..72].copy_from_slice(&self.flushed_rects.to_le_bytes());
        dst[72..80].copy_from_slice(&self.ctrl_iova.to_le_bytes());
        dst[80..84].copy_from_slice(&self.backing_pages.to_le_bytes());
        dst[84..88].copy_from_slice(&self.backing_extents.to_le_bytes());
        dst[88] = u8::from(self.initialized);
        dst[89] = u8::from(self.scanout_ready);
        dst[90..USER_GPU_RPC_HEADER_BYTES].fill(0);
        true
    }

    pub fn read_from_shm(src: &[u8]) -> Option<Self> {
        if src.len() < USER_GPU_RPC_HEADER_BYTES {
            return None;
        }
        let magic = u32::from_le_bytes(src[0..4].try_into().ok()?);
        let version = u16::from_le_bytes(src[4..6].try_into().ok()?);
        if magic != GPU_RPC_MAGIC || version != GPU_IPC_VERSION {
            return None;
        }
        Some(Self {
            magic,
            version,
            op: u16::from_le_bytes(src[6..8].try_into().ok()?),
            req_seq: u32::from_le_bytes(src[8..12].try_into().ok()?),
            status: i32::from_le_bytes(src[12..16].try_into().ok()?),
            width: u32::from_le_bytes(src[16..20].try_into().ok()?),
            height: u32::from_le_bytes(src[20..24].try_into().ok()?),
            pitch: u32::from_le_bytes(src[24..28].try_into().ok()?),
            scanout_id: u32::from_le_bytes(src[28..32].try_into().ok()?),
            resource_id: u32::from_le_bytes(src[32..36].try_into().ok()?),
            rect_x: u32::from_le_bytes(src[36..40].try_into().ok()?),
            rect_y: u32::from_le_bytes(src[40..44].try_into().ok()?),
            rect_w: u32::from_le_bytes(src[44..48].try_into().ok()?),
            rect_h: u32::from_le_bytes(src[48..52].try_into().ok()?),
            flags: u32::from_le_bytes(src[52..56].try_into().ok()?),
            data_len: u32::from_le_bytes(src[56..60].try_into().ok()?),
            batch_flushed: u32::from_le_bytes(src[60..64].try_into().ok()?),
            flushed_rects: u64::from_le_bytes(src[64..72].try_into().ok()?),
            ctrl_iova: u64::from_le_bytes(src[72..80].try_into().ok()?),
            backing_pages: u32::from_le_bytes(src[80..84].try_into().ok()?),
            backing_extents: u32::from_le_bytes(src[84..88].try_into().ok()?),
            initialized: src[88] != 0,
            scanout_ready: src[89] != 0,
        })
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct GpuHwShmHeader {
    pub magic: u32,
    pub version: u16,
    pub op: u16,
    pub req_seq: u32,
    pub status: i32,
    pub arg0: u64,
    pub arg1: u64,
    pub ret_val: u64,
    pub ctrl_iova: u64,
    pub device_id: u32,
    pub hw_version: u8,
}

impl GpuHwShmHeader {
    pub const fn new_request(op: GpuHwOp, req_seq: u32, arg0: u64, arg1: u64) -> Self {
        Self {
            magic: GPU_HW_SHM_MAGIC,
            version: GPU_IPC_VERSION,
            op: op as u16,
            req_seq,
            status: GPU_RPC_OK,
            arg0,
            arg1,
            ret_val: 0,
            ctrl_iova: 0,
            device_id: 0,
            hw_version: 2,
        }
    }

    pub fn write_to_shm(&self, dst: &mut [u8]) -> bool {
        if dst.len() < USER_GPU_HW_HEADER_BYTES {
            return false;
        }
        dst[0..4].copy_from_slice(&self.magic.to_le_bytes());
        dst[4..6].copy_from_slice(&self.version.to_le_bytes());
        dst[6..8].copy_from_slice(&self.op.to_le_bytes());
        dst[8..12].copy_from_slice(&self.req_seq.to_le_bytes());
        dst[12..16].copy_from_slice(&self.status.to_le_bytes());
        dst[16..24].copy_from_slice(&self.arg0.to_le_bytes());
        dst[24..32].copy_from_slice(&self.arg1.to_le_bytes());
        dst[32..40].copy_from_slice(&self.ret_val.to_le_bytes());
        dst[40..48].copy_from_slice(&self.ctrl_iova.to_le_bytes());
        dst[48..52].copy_from_slice(&self.device_id.to_le_bytes());
        dst[52] = self.hw_version;
        dst[53..USER_GPU_HW_HEADER_BYTES].fill(0);
        true
    }

    pub fn read_from_shm(src: &[u8]) -> Option<Self> {
        if src.len() < USER_GPU_HW_HEADER_BYTES {
            return None;
        }
        let magic = u32::from_le_bytes(src[0..4].try_into().ok()?);
        let version = u16::from_le_bytes(src[4..6].try_into().ok()?);
        if magic != GPU_HW_SHM_MAGIC || version != GPU_IPC_VERSION {
            return None;
        }
        Some(Self {
            magic,
            version,
            op: u16::from_le_bytes(src[6..8].try_into().ok()?),
            req_seq: u32::from_le_bytes(src[8..12].try_into().ok()?),
            status: i32::from_le_bytes(src[12..16].try_into().ok()?),
            arg0: u64::from_le_bytes(src[16..24].try_into().ok()?),
            arg1: u64::from_le_bytes(src[24..32].try_into().ok()?),
            ret_val: u64::from_le_bytes(src[32..40].try_into().ok()?),
            ctrl_iova: u64::from_le_bytes(src[40..48].try_into().ok()?),
            device_id: u32::from_le_bytes(src[48..52].try_into().ok()?),
            hw_version: src[52],
        })
    }
}


// =============================================================================
// 階段 25A：User-Space 金鑰管理與信封加密服務 (`kmsd`) 及 TEE 機密郵箱協定
// =============================================================================

/// `kmsd` RPC 請求／回傳共享 VMO（16 KiB：256B Header + 16,128B 加解密與狀態載荷視窗）
pub const USER_KMS_RPC_SHM_VADDR: u64 = 0x0000_0000_00E6_0000;
pub const USER_KMS_RPC_SHM_PAGES: usize = 4;
pub const USER_KMS_RPC_SHM_SIZE: usize = USER_KMS_RPC_SHM_PAGES * (USER_ABI_PAGE_SIZE as usize);
pub const USER_KMS_RPC_HEADER_BYTES: usize = 256;
pub const USER_KMS_RPC_MAX_DATA: usize = USER_KMS_RPC_SHM_SIZE - USER_KMS_RPC_HEADER_BYTES;

/// `kmsd` 受控 TEE 機密金鑰封裝共享 VMO（8 KiB：頁 0 為 64B Header，頁 1 為 4096B VMO_SECRET_LOCKED 機密交換頁）
pub const USER_KMS_SECRET_SHM_VADDR: u64 = 0x0000_0000_00E7_0000;
pub const USER_KMS_SECRET_SHM_PAGES: usize = 2;
pub const USER_KMS_SECRET_SHM_SIZE: usize =
    USER_KMS_SECRET_SHM_PAGES * (USER_ABI_PAGE_SIZE as usize);
pub const USER_KMS_SECRET_HEADER_BYTES: usize = 64;
pub const USER_KMS_SECRET_PAGE_OFFSET: usize = USER_ABI_PAGE_SIZE as usize;

/// `kmsd` 故障注入防護哨兵頁目標位址（共用 Supervisor-only Guard Page）
pub const USER_KMS_FAULT_INJECT_VADDR: u64 = USER_ABI_GUARD_VADDR + 0xC6;

/// `kmsd` 預設鑄造之專屬 Capability 端點句柄
pub const KMS_SVC_CAP_RPC_EP: u64 = 0x0004_0001;
pub const KMS_SVC_CAP_TEE_EP: u64 = 0x0004_0002;

pub const KMS_IPC_MODE_READY_WAIT: u64 = 1;
pub const KMS_IPC_MODE_REPLY_WAIT: u64 = 2;

pub const KMS_RPC_MAGIC: u32 = 0x4B4D_5352; // "KMSR"
pub const KMS_TEE_SHM_MAGIC: u32 = 0x4B54_4545; // "KTEE"
pub const KMS_IPC_VERSION: u16 = 1;

pub const KMS_RPC_OK: i32 = 0;
pub const KMS_RPC_ERR_BAD_PROTOCOL: i32 = -1;
pub const KMS_RPC_ERR_VAULT_LOCKED: i32 = -2;
pub const KMS_RPC_ERR_AUTH_FAILED: i32 = -3;
pub const KMS_RPC_ERR_UNSUPPORTED_CIPHER: i32 = -4;
pub const KMS_RPC_ERR_UNSUPPORTED_TEE: i32 = -5;
pub const KMS_RPC_ERR_INVALID_ARG: i32 = -6;
pub const KMS_RPC_ERR_BUF_TOO_SMALL: i32 = -7;
pub const KMS_RPC_ERR_SEAL_CORRUPT: i32 = -8;
pub const KMS_RPC_ERR_PERMISSION_DENIED: i32 = -9;
pub const KMS_RPC_ERR_SLOT_FULL: i32 = -10;

/// 可插拔加密演算法槽位識別碼（0x0001..0x7FFF 標準槽；0x8000..=0xFFFF 預留予自家加密演算法插件）
#[repr(transparent)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct CipherSuiteId(pub u16);

impl CipherSuiteId {
    pub const AES_256_XTS: Self = Self(0x0001);
    pub const CHACHA20_LIGHT: Self = Self(0x0002);
    pub const CUSTOM_MIN: u16 = 0x8000;
    pub const CUSTOM_SLOT_0: Self = Self(0x8000);

    pub const fn raw(self) -> u16 {
        self.0
    }

    pub const fn is_custom(self) -> bool {
        self.0 >= Self::CUSTOM_MIN
    }

    pub const fn name(self) -> &'static str {
        match self.0 {
            0x0001 => "AES-256-XTS",
            0x0002 => "ChaCha20-Light",
            0x8000 => "LB-Custom-0x8000",
            0x8001..=0xFFFF => "Custom-Plugin",
            _ => "Unknown-Cipher",
        }
    }
}

/// 分級資料保護等級（對應行動端與桌面端鎖屏金鑰隔離策略）
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum KeyProtectionClass {
    /// 系統啟動層：開機自動解封常駐，支撐系統卷、設定持久化與鎖屏服務
    System = 1,
    /// 個人機密層：鎖屏（F12 / MDM）即刻自 VMO_SECRET_LOCKED 覆寫清零，解鎖後重封載入
    PersonalSecret = 2,
}

impl KeyProtectionClass {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::System),
            2 => Some(Self::PersonalSecret),
            _ => None,
        }
    }
}

pub const fn tee_provider_from_u16(v: u16) -> Option<crate::TeeProviderId> {
    match v {
        0x0001 => Some(crate::TeeProviderId::DiscreteTpm2),
        0x0002 => Some(crate::TeeProviderId::ArmTrustZoneSmc),
        0x0003 => Some(crate::TeeProviderId::RiscvSbiTee),
        0x8000 => Some(crate::TeeProviderId::CustomCryptoChip0),
        _ => None,
    }
}

/// `ActivateAccountSession`／`ReleaseAccountSession` 並行會話控制旗標（攜帶於 `KmsRpcHeader::envelope_factor`）
pub const KMS_SESSION_MODE_LEGACY_EXCLUSIVE: u8 = 0;
pub const KMS_SESSION_MODE_FG_CONCURRENT: u8 = 1;
pub const KMS_SESSION_MODE_BG_CONCURRENT: u8 = 2;
pub const KMS_RELEASE_FLAG_LOCK_FG: u8 = 1;

#[repr(u16)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum KmsRpcOp {
    Ping = 1,
    GetStatus = 2,
    SetCipherSuite = 3,
    SealBlock = 4,
    OpenBlock = 5,
    LockPersonalVault = 6,
    UnlockPersonalVault = 7,
    MigrateSealerSlot = 8,
    RotateKek = 9,
    DeriveVolumeKey = 10,
    SealAccountBundle = 11,
    ActivateAccountSession = 12,
    RebindAccountFactor = 13,
    ReleaseAccountSession = 14,
    DebugCrash = 0xFF,
}

impl KmsRpcOp {
    pub const fn from_u16(v: u16) -> Option<Self> {
        match v {
            1 => Some(Self::Ping),
            2 => Some(Self::GetStatus),
            3 => Some(Self::SetCipherSuite),
            4 => Some(Self::SealBlock),
            5 => Some(Self::OpenBlock),
            6 => Some(Self::LockPersonalVault),
            7 => Some(Self::UnlockPersonalVault),
            8 => Some(Self::MigrateSealerSlot),
            9 => Some(Self::RotateKek),
            10 => Some(Self::DeriveVolumeKey),
            11 => Some(Self::SealAccountBundle),
            12 => Some(Self::ActivateAccountSession),
            13 => Some(Self::RebindAccountFactor),
            14 => Some(Self::ReleaseAccountSession),
            0xFF => Some(Self::DebugCrash),
            _ => None,
        }
    }
}

#[repr(u16)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum KmsTeeOp {
    ProbeProvider = 1,
    SealMasterKey = 2,
    UnsealMasterKey = 3,
    ZeroizeSecretPage = 4,
}

impl KmsTeeOp {
    pub const fn from_u16(v: u16) -> Option<Self> {
        match v {
            1 => Some(Self::ProbeProvider),
            2 => Some(Self::SealMasterKey),
            3 => Some(Self::UnsealMasterKey),
            4 => Some(Self::ZeroizeSecretPage),
            _ => None,
        }
    }
}

/// 跨端序 KMS RPC 共享記憶體標頭（256 Bytes，固定 Little-Endian 序列化）
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct KmsRpcHeader {
    pub magic: u32,
    pub version: u16,
    pub op: u16,
    pub req_seq: u32,
    pub status: i32,
    pub cipher_suite: u16,
    pub tee_provider: u16,
    pub key_class: u8,
    pub personal_unlocked: u8,
    pub active_slot_mask: u16,
    pub key_epoch: u32,
    pub data_len: u32,
    pub object_id: u64,
    pub nonce: [u8; 12],
    pub requests_served: u32,
    pub lock_zeroize_count: u32,
    pub envelope_factor: u8,
    pub auth_tag: [u8; 32],
    pub principal_id: [u8; 16],
}

impl KmsRpcHeader {
    pub const fn new_request(op: KmsRpcOp, req_seq: u32) -> Self {
        Self {
            magic: KMS_RPC_MAGIC,
            version: KMS_IPC_VERSION,
            op: op as u16,
            req_seq,
            status: KMS_RPC_OK,
            cipher_suite: CipherSuiteId::AES_256_XTS.raw(),
            tee_provider: crate::TeeProviderId::CustomCryptoChip0 as u16,
            key_class: KeyProtectionClass::System as u8,
            personal_unlocked: 0,
            active_slot_mask: 0,
            key_epoch: 1,
            data_len: 0,
            object_id: 0,
            nonce: [0u8; 12],
            requests_served: 0,
            lock_zeroize_count: 0,
            envelope_factor: 0,
            auth_tag: [0u8; 32],
            principal_id: [0u8; 16],
        }
    }

    pub fn write_to_shm(&self, dst: &mut [u8]) -> bool {
        if dst.len() < USER_KMS_RPC_HEADER_BYTES {
            return false;
        }
        dst[..USER_KMS_RPC_HEADER_BYTES].fill(0);
        dst[0..4].copy_from_slice(&self.magic.to_le_bytes());
        dst[4..6].copy_from_slice(&self.version.to_le_bytes());
        dst[6..8].copy_from_slice(&self.op.to_le_bytes());
        dst[8..12].copy_from_slice(&self.req_seq.to_le_bytes());
        dst[12..16].copy_from_slice(&self.status.to_le_bytes());
        dst[16..18].copy_from_slice(&self.cipher_suite.to_le_bytes());
        dst[18..20].copy_from_slice(&self.tee_provider.to_le_bytes());
        dst[20] = self.key_class;
        dst[21] = self.personal_unlocked;
        dst[22..24].copy_from_slice(&self.active_slot_mask.to_le_bytes());
        dst[24..28].copy_from_slice(&self.key_epoch.to_le_bytes());
        dst[28..32].copy_from_slice(&self.data_len.to_le_bytes());
        dst[32..40].copy_from_slice(&self.object_id.to_le_bytes());
        dst[40..52].copy_from_slice(&self.nonce);
        dst[52..56].copy_from_slice(&self.requests_served.to_le_bytes());
        dst[56..60].copy_from_slice(&self.lock_zeroize_count.to_le_bytes());
        dst[60] = self.envelope_factor;
        dst[64..96].copy_from_slice(&self.auth_tag);
        dst[96..112].copy_from_slice(&self.principal_id);
        true
    }

    pub fn read_from_shm(src: &[u8]) -> Option<Self> {
        if src.len() < USER_KMS_RPC_HEADER_BYTES {
            return None;
        }
        let magic = u32::from_le_bytes(src[0..4].try_into().ok()?);
        let version = u16::from_le_bytes(src[4..6].try_into().ok()?);
        if magic != KMS_RPC_MAGIC || version != KMS_IPC_VERSION {
            return None;
        }
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&src[40..52]);
        let mut auth_tag = [0u8; 32];
        auth_tag.copy_from_slice(&src[64..96]);
        let mut principal_id = [0u8; 16];
        principal_id.copy_from_slice(&src[96..112]);
        Some(Self {
            magic,
            version,
            op: u16::from_le_bytes(src[6..8].try_into().ok()?),
            req_seq: u32::from_le_bytes(src[8..12].try_into().ok()?),
            status: i32::from_le_bytes(src[12..16].try_into().ok()?),
            cipher_suite: u16::from_le_bytes(src[16..18].try_into().ok()?),
            tee_provider: u16::from_le_bytes(src[18..20].try_into().ok()?),
            key_class: src[20],
            personal_unlocked: src[21],
            active_slot_mask: u16::from_le_bytes(src[22..24].try_into().ok()?),
            key_epoch: u32::from_le_bytes(src[24..28].try_into().ok()?),
            data_len: u32::from_le_bytes(src[28..32].try_into().ok()?),
            object_id: u64::from_le_bytes(src[32..40].try_into().ok()?),
            nonce,
            requests_served: u32::from_le_bytes(src[52..56].try_into().ok()?),
            lock_zeroize_count: u32::from_le_bytes(src[56..60].try_into().ok()?),
            envelope_factor: src[60],
            auth_tag,
            principal_id,
        })
    }
}

/// `kmsd` 受控 TEE 機密交換郵箱標頭（64 Bytes，配合頁 1 之 VMO_SECRET_LOCKED 頁使用）
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct KmsTeeShmHeader {
    pub magic: u32,
    pub version: u16,
    pub op: u16,
    pub provider_id: u16,
    pub flags: u16,
    pub req_seq: u32,
    pub status: i32,
    pub payload_len: u32,
    pub ret_val: u64,
}

impl KmsTeeShmHeader {
    pub const fn new_request(op: KmsTeeOp, provider: crate::TeeProviderId, req_seq: u32) -> Self {
        Self {
            magic: KMS_TEE_SHM_MAGIC,
            version: KMS_IPC_VERSION,
            op: op as u16,
            provider_id: provider as u16,
            flags: 0,
            req_seq,
            status: KMS_RPC_OK,
            payload_len: 0,
            ret_val: 0,
        }
    }

    pub fn write_to_shm(&self, dst: &mut [u8]) -> bool {
        if dst.len() < USER_KMS_SECRET_HEADER_BYTES {
            return false;
        }
        dst[..USER_KMS_SECRET_HEADER_BYTES].fill(0);
        dst[0..4].copy_from_slice(&self.magic.to_le_bytes());
        dst[4..6].copy_from_slice(&self.version.to_le_bytes());
        dst[6..8].copy_from_slice(&self.op.to_le_bytes());
        dst[8..10].copy_from_slice(&self.provider_id.to_le_bytes());
        dst[10..12].copy_from_slice(&self.flags.to_le_bytes());
        dst[12..16].copy_from_slice(&self.req_seq.to_le_bytes());
        dst[16..20].copy_from_slice(&self.status.to_le_bytes());
        dst[20..24].copy_from_slice(&self.payload_len.to_le_bytes());
        dst[24..32].copy_from_slice(&self.ret_val.to_le_bytes());
        true
    }

    pub fn read_from_shm(src: &[u8]) -> Option<Self> {
        if src.len() < USER_KMS_SECRET_HEADER_BYTES {
            return None;
        }
        let magic = u32::from_le_bytes(src[0..4].try_into().ok()?);
        let version = u16::from_le_bytes(src[4..6].try_into().ok()?);
        if magic != KMS_TEE_SHM_MAGIC || version != KMS_IPC_VERSION {
            return None;
        }
        Some(Self {
            magic,
            version,
            op: u16::from_le_bytes(src[6..8].try_into().ok()?),
            provider_id: u16::from_le_bytes(src[8..10].try_into().ok()?),
            flags: u16::from_le_bytes(src[10..12].try_into().ok()?),
            req_seq: u32::from_le_bytes(src[12..16].try_into().ok()?),
            status: i32::from_le_bytes(src[16..20].try_into().ok()?),
            payload_len: u32::from_le_bytes(src[20..24].try_into().ok()?),
            ret_val: u64::from_le_bytes(src[24..32].try_into().ok()?),
        })
    }
}

#[cfg(test)]
mod step15b_mailbox_tests {
    use super::*;

    #[test]
    fn verify_user_window_mailbox_and_menu_wire_roundtrip() {
        let mut page = [0u8; 4096];
        let mut hdr = UserWindowMailboxHeader::new_for_window(42, 3, 320, 200);
        hdr.pointer_x = 128;
        hdr.pointer_y = 96;
        hdr.pointer_btn = 1;
        hdr.write_to_page(&mut page);

        let mut menu = GlobalMenuBarExport::new(
            42,
            AppPersonalityOrigin::NativeLiberate,
            "Sandbox Studio",
            &[("Palette", 10), ("Sandbox", 20)],
        );
        assert!(menu.add_subitem(0, MenuSubItem::new(SANDBOX_CMD_THEME_VIOLET, "Amethyst", "1")));
        assert!(menu.add_subitem(1, MenuSubItem::new(SANDBOX_CMD_TRIGGER_FAULT, "Trigger Fault", "")));
        encode_mailbox_menu_export(&mut page, &menu);

        let decoded_hdr = UserWindowMailboxHeader::read_from_page(&page).unwrap();
        assert_eq!(decoded_hdr.window_id, 42);
        assert_eq!(decoded_hdr.user_pid, 3);
        assert_eq!(decoded_hdr.pointer_x, 128);
        assert_eq!(decoded_hdr.menu_dirty, 1);

        let decoded_menu = decode_mailbox_menu_export(&page).unwrap();
        assert_eq!(decoded_menu, menu);
    }

    #[test]
    fn verify_step15c_binary_format_and_five_linux_distro_profiles() {
        assert_eq!(BinaryFormatKind::from_manifest_str("pe32"), Some(BinaryFormatKind::Pe32));
        assert_eq!(BinaryFormatKind::from_manifest_str("win16"), Some(BinaryFormatKind::Win16Ne));
        assert_eq!(BinaryFormatKind::from_manifest_str("dos"), Some(BinaryFormatKind::DosMzCom));
        assert_eq!(BinaryFormatKind::Custom(7).badge_str(), "PLUGIN");
        assert_eq!(BinaryFormatKind::Custom(7).wire_code(), 0x0001_0007);

        let distros = [
            ("debian", LinuxDistroFlavor::Debian, "/lib/x86_64-linux-gnu"),
            ("ubuntu", LinuxDistroFlavor::Ubuntu, "/usr/lib/x86_64-linux-gnu"),
            ("fedora", LinuxDistroFlavor::Fedora, "/usr/lib64"),
            ("arch", LinuxDistroFlavor::Arch, "/usr/lib"),
            ("gentoo", LinuxDistroFlavor::Gentoo, "/lib64"),
        ];
        for (name, expected, must_path) in distros {
            let parsed = LinuxDistroFlavor::from_manifest_str(name);
            assert_eq!(parsed, expected);
            assert!(parsed.default_ld_search_paths(true).contains(&must_path));
        }
    }

    #[test]
    fn verify_step15c3_mailbox_key_ring_and_clipboard_ipc() {
        let mut page = [0u8; 4096];
        mb_push_key_event(&mut page, 2, 0, true);
        mb_push_key_event(&mut page, 46, 0x02, true);
        assert_eq!(mb_pop_key_event(&mut page), Some((2, 0, true)));
        assert_eq!(mb_pop_key_event(&mut page), Some((46, 0x02, true)));
        assert_eq!(mb_pop_key_event(&mut page), None);

        let n = mb_write_clipboard(&mut page, 7, "Liberate IPC Clipboard 你好");
        assert!(n > 0);
        let (seq, txt) = mb_read_clipboard(&page);
        assert_eq!(seq, 7);
        assert_eq!(txt, "Liberate IPC Clipboard 你好");

        assert_eq!(BinaryFormatKind::from_manifest_tag("pe32"), Some(BinaryFormatKind::Pe32));
        assert_eq!(BinaryFormatKind::from_manifest_tag("win16"), Some(BinaryFormatKind::Win16Ne));
        assert_eq!(LinuxDistroFlavor::from_manifest_tag("gentoo"), LinuxDistroFlavor::Gentoo);
    }

    #[test]
    fn verify_step16a3_all_eight_cpu_architectures_and_emulation_policy() {
        let tags = [
            ("x86_64", TargetCpuArch::X86_64, 1u16, false),
            ("aarch64", TargetCpuArch::Aarch64, 2u16, false),
            ("riscv64", TargetCpuArch::Riscv64, 3u16, false),
            ("i686", TargetCpuArch::X86_32, 4u16, true),
            ("armv7", TargetCpuArch::Arm32, 5u16, true),
            ("riscv32", TargetCpuArch::Riscv32, 6u16, true),
            ("mips32", TargetCpuArch::Mips32, 7u16, true),
            ("mips64", TargetCpuArch::Mips64, 8u16, false),
            ("loongarch64", TargetCpuArch::LoongArch64, 9u16, false),
            ("s390x", TargetCpuArch::S390x, 10u16, false),
            ("ppc32", TargetCpuArch::Ppc32, 11u16, true),
            ("ppc64", TargetCpuArch::Ppc64, 12u16, false),
            ("sparc32", TargetCpuArch::Sparc32, 13u16, true),
            ("sparc64", TargetCpuArch::Sparc64, 14u16, false),
            ("hexagon", TargetCpuArch::Hexagon, 15u16, true),
        ];
        for (tag, expected, code, is_32) in tags {
            let parsed = TargetCpuArch::from_manifest_tag(tag);
            assert_eq!(parsed, expected);
            assert_eq!(parsed.wire_code(), code);
            assert_eq!(TargetCpuArch::from_id(code), expected);
            assert_eq!(parsed.is_32bit(), is_32);
        }
        assert!(!TargetCpuArch::X86_64.requires_emulation_on(1));
        assert!(TargetCpuArch::Mips64.requires_emulation_on(1));
        assert!(TargetCpuArch::Riscv32.requires_emulation_on(3));
        assert!(!TargetCpuArch::Any.requires_emulation_on(2));
    }

    #[test]
    fn verify_step18a1_vfs_rpc_and_blk_shm_little_endian_wire_roundtrip() {
        let mut rpc_shm = [0u8; USER_VFS_RPC_HEADER_BYTES + 320];
        let mut req = VfsRpcHeader::new_request(VfsRpcOp::WriteFile, 42, 1_797_700_000);
        assert!(req.set_path("/home/筆記.txt"));
        req.generation = 19;
        req.data_len = 128;
        req.flags = 0x08;
        req.host_arch_id = 10;
        req.mounted = true;
        req.active_slot = 1;
        req.total_blocks = 3072;
        req.used_blocks = 24;
        req.used_inodes = 11;
        req.max_inodes = 112;
        assert!(req.write_to_shm(&mut rpc_shm));

        let dec = VfsRpcHeader::read_from_shm(&rpc_shm).expect("valid VfsRpcHeader");
        assert_eq!(dec, req);
        assert_eq!(VfsRpcOp::from_u16(dec.op), Some(VfsRpcOp::WriteFile));
        assert_eq!(dec.path_str(), Some("/home/筆記.txt"));

        let mut name = [0u8; VFS_WIRE_MAX_NAME_BYTES];
        name[..9].copy_from_slice(b"hello.txt");
        let de = VfsWireDirEntry {
            id: 7,
            parent_id: 3,
            kind: 2,
            flags: 1,
            name_len: 9,
            size_bytes: 4096,
            mtime_secs: 1_797_700_123,
            name,
        };
        assert!(de.encode(&mut rpc_shm[USER_VFS_RPC_HEADER_BYTES..]));
        assert_eq!(
            VfsWireDirEntry::decode(&rpc_shm[USER_VFS_RPC_HEADER_BYTES..]),
            Some(de)
        );

        let pkg = VfsWireInstalledPkg {
            pkg_id_len: 8,
            pkg_ver_len: 5,
            manifest_path_len: 18,
            bin_path_len: 18,
            arch_id: 10,
            requires_emulation: false,
            binary_size: 30_736,
            digest: [0xA5; 32],
            pkg_id: [0x11; 32],
            pkg_ver: [0x22; 16],
            manifest_path: [0x33; 64],
            bin_path: [0x44; 64],
        };
        assert!(pkg.encode(&mut rpc_shm[USER_VFS_RPC_HEADER_BYTES..]));
        assert_eq!(
            VfsWireInstalledPkg::decode(&rpc_shm[USER_VFS_RPC_HEADER_BYTES..]),
            Some(pkg)
        );

        let mut blk_shm = [0u8; USER_VFS_BLK_HEADER_BYTES + 512];
        let mut bh = VfsBlkShmHeader::new_request(VfsBlkOp::ReadSectors, 0x0001_0080, 14);
        bh.capacity_sectors = 32_768;
        assert!(bh.write_to_shm(&mut blk_shm));
        let dec_b = VfsBlkShmHeader::read_from_shm(&blk_shm).expect("valid VfsBlkShmHeader");
        assert_eq!(dec_b, bh);
        assert_eq!(VfsBlkOp::from_u16(dec_b.op), Some(VfsBlkOp::ReadSectors));
    }

    #[test]
    fn verify_step18b1_net_ipc_shm_headers_roundtrip_and_non_overlapping_vmar() {
        assert!(USER_VFS_BLK_SHM_VADDR + (USER_VFS_BLK_SHM_SIZE as u64) <= USER_NET_RPC_SHM_VADDR);
        assert!(USER_NET_RPC_SHM_VADDR + (USER_NET_RPC_SHM_SIZE as u64) <= USER_NET_NIC_SHM_VADDR);

        let mut rpc_shm = [0u8; USER_NET_RPC_HEADER_BYTES + 64];
        let mut h = NetRpcHeader::new_request(NetRpcOp::IcmpPing, 42, 123_456);
        h.ipv4 = [10, 0, 2, 15];
        h.netmask = [255, 255, 255, 0];
        h.gateway = [10, 0, 2, 2];
        h.dns_server = [10, 0, 2, 3];
        h.dst_ipv4 = [10, 0, 2, 2];
        h.mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
        h.link_up = true;
        h.nic_online = true;
        h.timeout_ms = 1000;
        h.rtt_ms = 3;
        h.tx_packets = 17;
        h.rx_packets = 16;
        assert!(h.set_name("gateway.qemu.local"));
        assert!(h.write_to_shm(&mut rpc_shm));
        let dec = NetRpcHeader::read_from_shm(&rpc_shm).expect("valid NetRpcHeader");
        assert_eq!(dec, h);
        assert_eq!(dec.name_str(), "gateway.qemu.local");
        // verify_step27a4_long_dns_name_roundtrip: 255B RFC 1035 domain + owner_id
        let long_host = "a".repeat(255);
        let mut h2 = NetRpcHeader::new_request(NetRpcOp::DnsQueryA, 43, 123_457);
        h2.owner_id = 0xDEAD_BEEF;
        assert!(h2.set_name(&long_host));
        assert!(h2.write_to_shm(&mut rpc_shm));
        let dec2 = NetRpcHeader::read_from_shm(&rpc_shm).expect("valid 255B NetRpcHeader");
        assert_eq!(dec2.name_str(), long_host.as_str());
        assert_eq!(dec2.owner_id, 0xDEAD_BEEF);
        assert_eq!(NetRpcOp::from_u16(dec.op), Some(NetRpcOp::IcmpPing));

        let mut nic_shm = [0u8; USER_NET_NIC_HEADER_BYTES + 64];
        let mut nh = NetNicShmHeader::new_request(NetNicOp::TxFrame, 98);
        nh.mac = [0x52, 0x54, 0x00, 0xAA, 0xBB, 0xCC];
        nh.link_up = true;
        nh.has_more = true;
        nh.now_ms = 987_654;
        nh.tx_packets = 5;
        nh.rx_packets = 4;
        assert!(nh.write_to_shm(&mut nic_shm));
        let dec_n = NetNicShmHeader::read_from_shm(&nic_shm).expect("valid NetNicShmHeader");
        assert_eq!(dec_n, nh);
        assert_eq!(NetNicOp::from_u16(dec_n.op), Some(NetNicOp::TxFrame));
    }

    #[test]
    fn verify_step20b1_gpu_rpc_and_hw_shm_headers_roundtrip_and_vmar() {
        assert!(USER_NET_NIC_SHM_VADDR + (USER_NET_NIC_SHM_SIZE as u64) <= USER_GPU_RPC_SHM_VADDR);
        assert!(USER_GPU_RPC_SHM_VADDR + (USER_GPU_RPC_SHM_SIZE as u64) <= USER_GPU_HW_SHM_VADDR);

        let mut rpc_shm = [0u8; USER_GPU_RPC_HEADER_BYTES + 64];
        let mut h = GpuRpcHeader::new_request(GpuRpcOp::FlushRects, 77);
        h.width = 1024;
        h.height = 768;
        h.pitch = 4096;
        h.rect_x = 10;
        h.rect_y = 20;
        h.rect_w = 120;
        h.rect_h = 80;
        h.batch_flushed = 2;
        h.flushed_rects = 9;
        h.ctrl_iova = 0x2000_1000;
        h.backing_pages = 768;
        h.backing_extents = 2;
        h.initialized = true;
        h.scanout_ready = true;
        assert!(h.write_to_shm(&mut rpc_shm));
        let dec = GpuRpcHeader::read_from_shm(&rpc_shm).expect("valid GpuRpcHeader");
        assert_eq!(dec, h);
        assert_eq!(GpuRpcOp::from_u16(dec.op), Some(GpuRpcOp::FlushRects));

        let mut hw_shm = [0u8; USER_GPU_HW_HEADER_BYTES + 64];
        let mut gh = GpuHwShmHeader::new_request(GpuHwOp::SetupQueue, 88, 0, 16);
        gh.ret_val = 1;
        gh.ctrl_iova = 0x2000_1000;
        gh.device_id = 16;
        gh.hw_version = 2;
        assert!(gh.write_to_shm(&mut hw_shm));
        let dec_g = GpuHwShmHeader::read_from_shm(&hw_shm).expect("valid GpuHwShmHeader");
        assert_eq!(dec_g, gh);
        assert_eq!(GpuHwOp::from_u16(dec_g.op), Some(GpuHwOp::SetupQueue));
    }
}

/// 初始化 4 KiB 沙盒擴展控制頁（`"LBCT"` v1）
pub fn ctrl_init_page(page: &mut [u8; 4096]) {
    page.fill(0);
    mb_write_u32(page, CTRL_OFF_MAGIC, USER_CTRL_PAGE_MAGIC);
    mb_write_u32(page, CTRL_OFF_VERSION, USER_CTRL_PAGE_VERSION);
}

/// 寫入啟動目標檔案路徑至擴展控制頁（供 NotePad 等 App 啟動時直開指定檔案）
pub fn ctrl_write_open_path(page: &mut [u8; 4096], path: &str) {
    if mb_read_u32(page, CTRL_OFF_MAGIC) != USER_CTRL_PAGE_MAGIC {
        ctrl_init_page(page);
    }
    let bytes = path.as_bytes();
    let n = bytes.len().min(CTRL_OPEN_PATH_CAP);
    page[CTRL_OFF_OPEN_PATH..CTRL_OFF_OPEN_PATH + CTRL_OPEN_PATH_CAP].fill(0);
    page[CTRL_OFF_OPEN_PATH..CTRL_OFF_OPEN_PATH + n].copy_from_slice(&bytes[..n]);
    mb_write_u32(page, CTRL_OFF_OPEN_PATH_LEN, n as u32);
}

/// 從擴展控制頁讀取啟動目標檔案路徑
pub fn ctrl_read_open_path(page: &[u8; 4096]) -> &str {
    if mb_read_u32(page, CTRL_OFF_MAGIC) != USER_CTRL_PAGE_MAGIC {
        return "";
    }
    let n = (mb_read_u32(page, CTRL_OFF_OPEN_PATH_LEN) as usize).min(CTRL_OPEN_PATH_CAP);
    core::str::from_utf8(&page[CTRL_OFF_OPEN_PATH..CTRL_OFF_OPEN_PATH + n]).unwrap_or("")
}

#[inline]
fn ctrl_truncate_utf8_len(bytes: &[u8], max_bytes: usize) -> usize {
    if bytes.len() <= max_bytes {
        return bytes.len();
    }
    let mut end = max_bytes;
    while end > 0 && (bytes[end] & 0xC0) == 0x80 {
        end -= 1;
    }
    end
}

/// 免鎖追加已確認提交之 UTF-8 IME 字串至擴展控制頁（若尚未消費且空間足夠則追加，否則回傳 `false`）
pub fn ctrl_push_ime_commit(page: &mut [u8; 4096], text: &str) -> bool {
    if text.is_empty() {
        return true;
    }
    if mb_read_u32(page, CTRL_OFF_MAGIC) != USER_CTRL_PAGE_MAGIC {
        ctrl_init_page(page);
    }
    let seq = mb_read_u32(page, CTRL_OFF_IME_SEQ);
    let ack = mb_read_u32(page, CTRL_OFF_IME_ACK_SEQ);
    let cur_len = if seq == ack {
        page[CTRL_OFF_IME_TEXT..CTRL_OFF_IME_TEXT + CTRL_IME_TEXT_CAP].fill(0);
        0usize
    } else {
        (mb_read_u32(page, CTRL_OFF_IME_LEN) as usize).min(CTRL_IME_TEXT_CAP)
    };
    let tb = text.as_bytes();
    if cur_len.saturating_add(tb.len()) > CTRL_IME_TEXT_CAP {
        return false;
    }
    page[CTRL_OFF_IME_TEXT + cur_len..CTRL_OFF_IME_TEXT + cur_len + tb.len()].copy_from_slice(tb);
    mb_write_u32(page, CTRL_OFF_IME_LEN, (cur_len + tb.len()) as u32);
    let mut next_seq = seq.wrapping_add(1);
    if next_seq == 0 {
        next_seq = 1;
    }
    if next_seq == ack {
        next_seq = next_seq.wrapping_add(1);
        if next_seq == 0 {
            next_seq = 1;
        }
    }
    mb_write_u32(page, CTRL_OFF_IME_SEQ, next_seq);
    true
}

/// 讀取待消費之 UTF-8 IME 提交字串（若 `seq == ack_seq` 則回傳空字串）
pub fn ctrl_read_ime_commit(page: &[u8; 4096]) -> (u32, &str) {
    if mb_read_u32(page, CTRL_OFF_MAGIC) != USER_CTRL_PAGE_MAGIC {
        return (0, "");
    }
    let seq = mb_read_u32(page, CTRL_OFF_IME_SEQ);
    let ack = mb_read_u32(page, CTRL_OFF_IME_ACK_SEQ);
    if seq == ack {
        return (seq, "");
    }
    let len = (mb_read_u32(page, CTRL_OFF_IME_LEN) as usize).min(CTRL_IME_TEXT_CAP);
    let s = core::str::from_utf8(&page[CTRL_OFF_IME_TEXT..CTRL_OFF_IME_TEXT + len]).unwrap_or("");
    (seq, s)
}

/// 沙盒消費完 UTF-8 提交字串後寫回確認序號
pub fn ctrl_ack_ime_commit(page: &mut [u8; 4096], ack_seq: u32) {
    if mb_read_u32(page, CTRL_OFF_MAGIC) != USER_CTRL_PAGE_MAGIC {
        return;
    }
    mb_write_u32(page, CTRL_OFF_IME_ACK_SEQ, ack_seq);
}

/// 更新擴展控制頁內之 IME 預組字字串（自動按 UTF-8 字元邊界截斷至 64 B）
pub fn ctrl_set_ime_preedit(page: &mut [u8; 4096], preedit: &str) {
    if mb_read_u32(page, CTRL_OFF_MAGIC) != USER_CTRL_PAGE_MAGIC {
        ctrl_init_page(page);
    }
    let bytes = preedit.as_bytes();
    let n = ctrl_truncate_utf8_len(bytes, CTRL_IME_PREEDIT_CAP);
    page[CTRL_OFF_IME_PREEDIT..CTRL_OFF_IME_PREEDIT + CTRL_IME_PREEDIT_CAP].fill(0);
    if n > 0 {
        page[CTRL_OFF_IME_PREEDIT..CTRL_OFF_IME_PREEDIT + n].copy_from_slice(&bytes[..n]);
    }
    mb_write_u32(page, CTRL_OFF_IME_PREEDIT_LEN, n as u32);
}

/// 讀取擴展控制頁內之 IME 預組字字串
pub fn ctrl_read_ime_preedit(page: &[u8; 4096]) -> &str {
    if mb_read_u32(page, CTRL_OFF_MAGIC) != USER_CTRL_PAGE_MAGIC {
        return "";
    }
    let n = (mb_read_u32(page, CTRL_OFF_IME_PREEDIT_LEN) as usize).min(CTRL_IME_PREEDIT_CAP);
    core::str::from_utf8(&page[CTRL_OFF_IME_PREEDIT..CTRL_OFF_IME_PREEDIT + n]).unwrap_or("")
}

/// 回報沙盒游標於畫布內之相對座標（供桌面殼浮動候選窗貼齊游標）
pub fn ctrl_set_ime_spot(page: &mut [u8; 4096], x: u32, y: u32) {
    if mb_read_u32(page, CTRL_OFF_MAGIC) != USER_CTRL_PAGE_MAGIC {
        ctrl_init_page(page);
    }
    mb_write_u32(page, CTRL_OFF_IME_SPOT_X, x);
    mb_write_u32(page, CTRL_OFF_IME_SPOT_Y, y);
}

/// 讀取沙盒最後回報之游標相對座標
pub fn ctrl_read_ime_spot(page: &[u8; 4096]) -> (u32, u32) {
    if mb_read_u32(page, CTRL_OFF_MAGIC) != USER_CTRL_PAGE_MAGIC {
        return (0, 0);
    }
    (
        mb_read_u32(page, CTRL_OFF_IME_SPOT_X),
        mb_read_u32(page, CTRL_OFF_IME_SPOT_Y),
    )
}

#[cfg(test)]
mod step23a_ctrl_ime_tests {
    use super::*;

    #[test]
    fn verify_step23a_ctrl_page_ime_commit_ack_preedit_and_spot() {
        let mut page = [0u8; 4096];
        ctrl_init_page(&mut page);
        ctrl_write_open_path(&mut page, "/home/q23.txt");
        assert_eq!(ctrl_read_open_path(&page), "/home/q23.txt");

        assert!(ctrl_push_ime_commit(&mut page, "你好"));
        assert!(ctrl_push_ime_commit(&mut page, "香港"));
        let (seq, text) = ctrl_read_ime_commit(&page);
        assert!(seq >= 2);
        assert_eq!(text, "你好香港");

        ctrl_ack_ime_commit(&mut page, seq);
        assert_eq!(ctrl_read_ime_commit(&page).1, "");

        assert!(ctrl_push_ime_commit(&mut page, "한글日本語"));
        let (seq2, text2) = ctrl_read_ime_commit(&page);
        assert_ne!(seq2, seq);
        assert_eq!(text2, "한글日本語");

        let long_cjk = "你好世界香港繁體中文粵拼輸入法測試組字緩衝區上限驗證";
        ctrl_set_ime_preedit(&mut page, long_cjk);
        let pre = ctrl_read_ime_preedit(&page);
        assert!(pre.len() <= CTRL_IME_PREEDIT_CAP);
        assert!(long_cjk.starts_with(pre));

        ctrl_set_ime_spot(&mut page, 142, 76);
        assert_eq!(ctrl_read_ime_spot(&page), (142, 76));
        assert_eq!(ctrl_read_open_path(&page), "/home/q23.txt");
    }

    #[test]
    fn verify_step25a_kms_rpc_and_tee_shm_wire_roundtrip_and_non_overlap() {
        // 驗證四大系統服務 SHM 虛擬位址區間兩兩零重疊且全數低於 16 MiB（相容 Sv32 / s390x）
        let windows: [(u64, u64); 8] = [
            (USER_VFS_RPC_SHM_VADDR, USER_VFS_RPC_SHM_VADDR + USER_VFS_RPC_SHM_SIZE as u64),
            (USER_VFS_BLK_SHM_VADDR, USER_VFS_BLK_SHM_VADDR + USER_VFS_BLK_SHM_SIZE as u64),
            (USER_NET_RPC_SHM_VADDR, USER_NET_RPC_SHM_VADDR + USER_NET_RPC_SHM_SIZE as u64),
            (USER_NET_NIC_SHM_VADDR, USER_NET_NIC_SHM_VADDR + USER_NET_NIC_SHM_SIZE as u64),
            (USER_GPU_RPC_SHM_VADDR, USER_GPU_RPC_SHM_VADDR + USER_GPU_RPC_SHM_SIZE as u64),
            (USER_GPU_HW_SHM_VADDR, USER_GPU_HW_SHM_VADDR + USER_GPU_HW_SHM_SIZE as u64),
            (USER_KMS_RPC_SHM_VADDR, USER_KMS_RPC_SHM_VADDR + USER_KMS_RPC_SHM_SIZE as u64),
            (USER_KMS_SECRET_SHM_VADDR, USER_KMS_SECRET_SHM_VADDR + USER_KMS_SECRET_SHM_SIZE as u64),
        ];
        for (i, &(s1, e1)) in windows.iter().enumerate() {
            assert!(s1 < e1 && e1 <= 0x0100_0000);
            for (j, &(s2, e2)) in windows.iter().enumerate() {
                if i != j {
                    assert!(e1 <= s2 || e2 <= s1, "SHM overlap between {} and {}", i, j);
                }
            }
        }

        let mut rpc_buf = [0u8; USER_KMS_RPC_HEADER_BYTES];
        let mut req = KmsRpcHeader::new_request(KmsRpcOp::SealBlock, 77);
        req.cipher_suite = CipherSuiteId::CUSTOM_SLOT_0.raw();
        req.key_class = KeyProtectionClass::PersonalSecret as u8;
        req.personal_unlocked = 1;
        req.active_slot_mask = 0b1001;
        req.key_epoch = 4;
        req.data_len = 512;
        req.object_id = 0xDEAD_BEEF_1234_5678;
        req.nonce = *b"LB-NONCE-025";
        req.requests_served = 9;
        req.lock_zeroize_count = 2;
        req.auth_tag = [0xA5; 32];
        assert!(req.write_to_shm(&mut rpc_buf));
        let dec = KmsRpcHeader::read_from_shm(&rpc_buf).expect("decode KmsRpcHeader");
        assert_eq!(dec, req);
        assert!(CipherSuiteId(dec.cipher_suite).is_custom());
        assert_eq!(KeyProtectionClass::from_u8(dec.key_class), Some(KeyProtectionClass::PersonalSecret));

        let mut tee_buf = [0u8; USER_KMS_SECRET_HEADER_BYTES];
        let mut treq = KmsTeeShmHeader::new_request(
            KmsTeeOp::SealMasterKey,
            crate::TeeProviderId::CustomCryptoChip0,
            19,
        );
        treq.payload_len = 80;
        treq.ret_val = 0x55AA;
        assert!(treq.write_to_shm(&mut tee_buf));
        let tdec = KmsTeeShmHeader::read_from_shm(&tee_buf).expect("decode KmsTeeShmHeader");
        assert_eq!(tdec, treq);
        assert_eq!(tee_provider_from_u16(tdec.provider_id), Some(crate::TeeProviderId::CustomCryptoChip0));
    }

}
