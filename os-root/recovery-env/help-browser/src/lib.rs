// recovery-env/help-browser/src/lib.rs
// Liberate 安裝及修復工具 — 通過瀏覽器查閱說明（原生 ui-kit 流光玻璃風格，零 unsafe）

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use abi::branding::{LiberatePalette, RgbaColor};
use services_compositor::{measure_styled_text_width, Rect, SceneBuilder, UiIconKind};
use abi::ipc_proto::VisualEffectsConfig;
use services_font::{FontFamily, FontWeight, TextStyle};
use services_i18n::LocaleId;
use services_ui_kit::{
    draw_glass_surface, GlassSurfaceKind, GlassTheme, UiMotionBank, WidgetSlotId,
};

pub const KEY_ESC: u16 = 1;
pub const KEY_BACKSPACE: u16 = 14;
pub const KEY_ENTER: u16 = 28;
pub const KEY_UP: u16 = 103;
pub const KEY_PAGE_UP: u16 = 104;
pub const KEY_DOWN: u16 = 108;
pub const KEY_PAGE_DOWN: u16 = 109;

pub const MAX_URL_BYTES: usize = 128;
pub const MAX_HTTP_DOC_BYTES: usize = 4096;
const MAX_HTTP_LINES: usize = 96;
const MAX_HISTORY: usize = 8;

pub const fn default_recovery_vfx() -> VisualEffectsConfig {
    VisualEffectsConfig {
        animations: true,
        translucency: true,
        hover_jelly: true,
        ambient_shadows: false,
    }
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HelpTopicId {
    Overview = 0,
    InstallLiberate = 1,
    DataRestore = 2,
    AutoRepair = 3,
    DiskUtility = 4,
    BrowseHelp = 5,
}

pub const ALL_HELP_TOPICS: [HelpTopicId; 6] = [
    HelpTopicId::Overview,
    HelpTopicId::InstallLiberate,
    HelpTopicId::DataRestore,
    HelpTopicId::AutoRepair,
    HelpTopicId::DiskUtility,
    HelpTopicId::BrowseHelp,
];

impl HelpTopicId {
    pub const fn uri(self) -> &'static str {
        match self {
            Self::Overview => "help://tools",
            Self::InstallLiberate => "help://install",
            Self::DataRestore => "help://restore",
            Self::AutoRepair => "help://repair",
            Self::DiskUtility => "help://disk",
            Self::BrowseHelp => "help://support",
        }
    }

    pub const fn from_uri(uri: &str) -> Option<Self> {
        let b = uri.as_bytes();
        if eq_ascii(b, b"help://tools") || eq_ascii(b, b"about:help") {
            Some(Self::Overview)
        } else if eq_ascii(b, b"help://install") {
            Some(Self::InstallLiberate)
        } else if eq_ascii(b, b"help://restore") {
            Some(Self::DataRestore)
        } else if eq_ascii(b, b"help://repair") {
            Some(Self::AutoRepair)
        } else if eq_ascii(b, b"help://disk") {
            Some(Self::DiskUtility)
        } else if eq_ascii(b, b"help://support") {
            Some(Self::BrowseHelp)
        } else {
            None
        }
    }

    pub const fn sidebar_label(self, locale: LocaleId) -> &'static str {
        match (locale, self) {
            (LocaleId::ZhHk, Self::Overview) => "Liberate 安裝及修復工具",
            (LocaleId::ZhHk, Self::InstallLiberate) => "安裝 Liberate",
            (LocaleId::ZhHk, Self::DataRestore) => "資料還原",
            (LocaleId::ZhHk, Self::AutoRepair) => "自動系統修復",
            (LocaleId::ZhHk, Self::DiskUtility) => "磁碟工具程式",
            (LocaleId::ZhHk, Self::BrowseHelp) => "通過瀏覽器查閱說明",

            (LocaleId::ZhCn, Self::Overview) => "Liberate 安装及修复工具",
            (LocaleId::ZhCn, Self::InstallLiberate) => "安装 Liberate",
            (LocaleId::ZhCn, Self::DataRestore) => "数据还原",
            (LocaleId::ZhCn, Self::AutoRepair) => "自动系统修复",
            (LocaleId::ZhCn, Self::DiskUtility) => "磁盘工具",
            (LocaleId::ZhCn, Self::BrowseHelp) => "通过浏览器查阅说明",

            (LocaleId::JaJp, Self::Overview) => "Liberate インストールと修復",
            (LocaleId::JaJp, Self::InstallLiberate) => "Liberate をインストール",
            (LocaleId::JaJp, Self::DataRestore) => "データの復元",
            (LocaleId::JaJp, Self::AutoRepair) => "自動システム修復",
            (LocaleId::JaJp, Self::DiskUtility) => "ディスクユーティリティ",
            (LocaleId::JaJp, Self::BrowseHelp) => "ブラウザで説明を表示",

            (LocaleId::KoKr, Self::Overview) => "Liberate 설치 및 복구 도구",
            (LocaleId::KoKr, Self::InstallLiberate) => "Liberate 설치",
            (LocaleId::KoKr, Self::DataRestore) => "데이터 복원",
            (LocaleId::KoKr, Self::AutoRepair) => "자동 시스템 복구",
            (LocaleId::KoKr, Self::DiskUtility) => "디스크 유틸리티",
            (LocaleId::KoKr, Self::BrowseHelp) => "브라우저로 설명 보기",

            (LocaleId::EnUs, Self::Overview) => "Liberate Setup & Repair",
            (LocaleId::EnUs, Self::InstallLiberate) => "Install Liberate",
            (LocaleId::EnUs, Self::DataRestore) => "Data Restore",
            (LocaleId::EnUs, Self::AutoRepair) => "Automatic System Repair",
            (LocaleId::EnUs, Self::DiskUtility) => "Disk Utility",
            (LocaleId::EnUs, Self::BrowseHelp) => "Browse Help",
        }
    }
}

const fn eq_ascii(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DocLineTone {
    Heading,
    Subheading,
    Body,
    Bullet,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DocLine {
    pub tone: DocLineTone,
    pub text: &'static str,
}

impl DocLine {
    const fn h1(text: &'static str) -> Self {
        Self { tone: DocLineTone::Heading, text }
    }
    const fn h2(text: &'static str) -> Self {
        Self { tone: DocLineTone::Subheading, text }
    }
    const fn p(text: &'static str) -> Self {
        Self { tone: DocLineTone::Body, text }
    }
    const fn li(text: &'static str) -> Self {
        Self { tone: DocLineTone::Bullet, text }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum PageMode {
    BuiltIn(HelpTopicId),
    HttpDoc,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum BrowserStatus {
    Ready,
    Connecting,
    PageLoaded,
    HttpsUnsupported,
    ConnectionFailed,
    InvalidAddress,
}

impl BrowserStatus {
    const fn label(self, locale: LocaleId) -> &'static str {
        match (locale, self) {
            (LocaleId::ZhHk, Self::Ready) => "內建說明已就緒",
            (LocaleId::ZhHk, Self::Connecting) => "正在連線載入網頁...",
            (LocaleId::ZhHk, Self::PageLoaded) => "網頁載入完成",
            (LocaleId::ZhHk, Self::HttpsUnsupported) => "目前暫不支援加密網頁連線，請使用 http:// 網址或點選左側說明",
            (LocaleId::ZhHk, Self::ConnectionFailed) => "無法載入網頁，您仍可點選左側項目查閱內建說明",
            (LocaleId::ZhHk, Self::InvalidAddress) => "網址格式不正確，請輸入 http:// 開頭的網址或選擇左側項目",

            (LocaleId::ZhCn, Self::Ready) => "内置说明已就绪",
            (LocaleId::ZhCn, Self::Connecting) => "正在连接加载网页...",
            (LocaleId::ZhCn, Self::PageLoaded) => "网页加载完成",
            (LocaleId::ZhCn, Self::HttpsUnsupported) => "当前暂不支持加密网页连接，请使用 http:// 网址或点选左侧说明",
            (LocaleId::ZhCn, Self::ConnectionFailed) => "无法加载网页，您仍可点选左侧项目查阅内置说明",
            (LocaleId::ZhCn, Self::InvalidAddress) => "网址格式不正确，请输入 http:// 开头的网址或选择左侧项目",

            (LocaleId::JaJp, Self::Ready) => "内蔵ヘルプを表示しています",
            (LocaleId::JaJp, Self::Connecting) => "ページを読み込んでいます...",
            (LocaleId::JaJp, Self::PageLoaded) => "ページの読み込みが完了しました",
            (LocaleId::JaJp, Self::HttpsUnsupported) => "暗号化通信にはまだ対応していません。http:// または左側の項目をご利用ください",
            (LocaleId::JaJp, Self::ConnectionFailed) => "ページを読み込めませんでした。左側の内蔵ヘルプは引き続き閲覧できます",
            (LocaleId::JaJp, Self::InvalidAddress) => "アドレスが正しくありません。http:// から始まる URL を入力してください",

            (LocaleId::KoKr, Self::Ready) => "내장 설명이 준비되었습니다",
            (LocaleId::KoKr, Self::Connecting) => "웹 페이지를 불러오는 중...",
            (LocaleId::KoKr, Self::PageLoaded) => "웹 페이지를 불러왔습니다",
            (LocaleId::KoKr, Self::HttpsUnsupported) => "보안 연결은 아직 지원되지 않습니다. http:// 주소나 왼쪽 항목을 이용해 주십시오",
            (LocaleId::KoKr, Self::ConnectionFailed) => "페이지를 불러올 수 없습니다. 왼쪽의 내장 설명은 계속 볼 수 있습니다",
            (LocaleId::KoKr, Self::InvalidAddress) => "주소 형식이 올바르지 않습니다. http:// 로 시작하는 주소를 입력해 주십시오",

            (LocaleId::EnUs, Self::Ready) => "Built-in help ready",
            (LocaleId::EnUs, Self::Connecting) => "Loading web page...",
            (LocaleId::EnUs, Self::PageLoaded) => "Web page loaded",
            (LocaleId::EnUs, Self::HttpsUnsupported) => "Encrypted web links are not available yet; use http:// or the left menu",
            (LocaleId::EnUs, Self::ConnectionFailed) => "Could not load page. Built-in help topics remain available on the left",
            (LocaleId::EnUs, Self::InvalidAddress) => "Invalid address. Enter an http:// URL or select a topic on the left",
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HelpBrowserAction {
    None,
    Redraw,
    RequestHttpGet,
    Closed,
}

#[derive(Copy, Clone)]
struct HitBox {
    x: u32,
    y: u32,
    w: u32,
    h: u32,
}

impl HitBox {
    const fn new(x: u32, y: u32, w: u32, h: u32) -> Self {
        Self { x, y, w, h }
    }

    const fn contains(self, px: i32, py: i32) -> bool {
        if px < 0 || py < 0 {
            return false;
        }
        let ux = px as u32;
        let uy = py as u32;
        ux >= self.x
            && ux < self.x.saturating_add(self.w)
            && uy >= self.y
            && uy < self.y.saturating_add(self.h)
    }
}

pub struct HelpBrowserState {
    visible: bool,
    win_x: i32,
    win_y: i32,
    win_w: u32,
    win_h: u32,
    dragging: bool,
    drag_dx: i32,
    drag_dy: i32,
    vfx: VisualEffectsConfig,
    motion: UiMotionBank,
    mode: PageMode,
    history: [HelpTopicId; MAX_HISTORY],
    history_len: usize,
    history_idx: usize,
    scroll_line: usize,
    url_focused: bool,
    url_buf: [u8; MAX_URL_BYTES],
    url_len: usize,
    pending_http_fetch: bool,
    http_status_code: u16,
    http_body_buf: [u8; MAX_HTTP_DOC_BYTES],
    http_body_len: usize,
    http_lines: [(u16, u16); MAX_HTTP_LINES],
    http_line_count: usize,
    status: BrowserStatus,
}

impl Default for HelpBrowserState {
    fn default() -> Self {
        Self::new()
    }
}

impl HelpBrowserState {
    pub const fn new() -> Self {
        let mut st = Self {
            visible: false,
            win_x: 122,
            win_y: 68,
            win_w: 780,
            win_h: 560,
            dragging: false,
            drag_dx: 0,
            drag_dy: 0,
            vfx: default_recovery_vfx(),
            motion: UiMotionBank::new(),
            mode: PageMode::BuiltIn(HelpTopicId::Overview),
            history: [HelpTopicId::Overview; MAX_HISTORY],
            history_len: 1,
            history_idx: 0,
            scroll_line: 0,
            url_focused: false,
            url_buf: [0u8; MAX_URL_BYTES],
            url_len: 0,
            pending_http_fetch: false,
            http_status_code: 0,
            http_body_buf: [0u8; MAX_HTTP_DOC_BYTES],
            http_body_len: 0,
            http_lines: [(0, 0); MAX_HTTP_LINES],
            http_line_count: 0,
            status: BrowserStatus::Ready,
        };
        st.set_url_const(HelpTopicId::Overview.uri());
        st
    }

    const fn set_url_const(&mut self, s: &'static str) {
        let b = s.as_bytes();
        let n = if b.len() < MAX_URL_BYTES { b.len() } else { MAX_URL_BYTES };
        let mut i = 0;
        while i < n {
            self.url_buf[i] = b[i];
            i += 1;
        }
        self.url_len = n;
    }

    fn set_url_str(&mut self, s: &str) {
        let b = s.as_bytes();
        let mut n = b.len().min(MAX_URL_BYTES);
        while n > 0 && !s.is_char_boundary(n) {
            n -= 1;
        }
        self.url_buf[..n].copy_from_slice(&b[..n]);
        self.url_len = n;
    }

    #[inline]
    pub const fn is_visible(&self) -> bool {
        self.visible
    }

    #[inline]
    pub fn set_visual_effects(&mut self, vfx: VisualEffectsConfig) {
        self.vfx = vfx;
    }

    /// 回傳視窗完整包圍矩形（供局部髒矩形拖曳與開關視窗重繪使用）
    #[inline]
    pub fn window_rect(&self) -> Rect {
        let x = self.win_x.max(0) as u32;
        let y = self.win_y.max(0) as u32;
        Rect::new(x.saturating_sub(4), y.saturating_sub(4), self.win_w + 16, self.win_h + 18)
    }

    #[inline]
    pub fn show(&mut self, screen_w: u32, screen_h: u32) {
        self.visible = true;
        self.clamp_geometry(screen_w, screen_h);
    }

    #[inline]
    pub fn hide(&mut self) {
        self.visible = false;
        self.dragging = false;
        self.url_focused = false;
    }

    #[inline]
    pub fn contains_point(&self, px: i32, py: i32) -> bool {
        if !self.visible {
            return false;
        }
        HitBox::new(self.win_x.max(0) as u32, self.win_y.max(0) as u32, self.win_w, self.win_h)
            .contains(px, py)
    }

    #[inline]
    pub fn active_topic(&self) -> Option<HelpTopicId> {
        match self.mode {
            PageMode::BuiltIn(t) => Some(t),
            PageMode::HttpDoc => None,
        }
    }

    #[inline]
    pub fn url_str(&self) -> &str {
        core::str::from_utf8(&self.url_buf[..self.url_len]).unwrap_or("")
    }

    #[inline]
    pub fn status_str(&self, locale: LocaleId) -> &'static str {
        self.status.label(locale)
    }

    #[inline]
    pub fn window_origin(&self) -> (i32, i32) {
        (self.win_x, self.win_y)
    }

    #[inline]
    pub fn is_dragging(&self) -> bool {
        self.visible && self.dragging
    }

    #[inline]
    pub fn take_pending_http_url(&mut self) -> Option<&str> {
        if self.pending_http_fetch {
            self.pending_http_fetch = false;
            Some(self.url_str())
        } else {
            None
        }
    }

    pub fn clamp_geometry(&mut self, screen_w: u32, screen_h: u32) {
        let max_w = screen_w.saturating_sub(32).max(480);
        let max_h = screen_h.saturating_sub(56).max(340);
        self.win_w = self.win_w.min(max_w);
        self.win_h = self.win_h.min(max_h);
        let max_x = (screen_w.saturating_sub(self.win_w)) as i32;
        let max_y = (screen_h.saturating_sub(self.win_h)) as i32;
        self.win_x = self.win_x.clamp(8, max_x.max(8));
        self.win_y = self.win_y.clamp(36, max_y.max(36));
    }

    pub fn open_topic(&mut self, topic: HelpTopicId) {
        self.mode = PageMode::BuiltIn(topic);
        self.scroll_line = 0;
        self.url_focused = false;
        self.pending_http_fetch = false;
        self.set_url_str(topic.uri());
        self.status = BrowserStatus::Ready;

        if self.history_idx + 1 < self.history_len {
            self.history_len = self.history_idx + 1;
        }
        if self.history[self.history_idx] != topic {
            if self.history_len < MAX_HISTORY {
                self.history[self.history_len] = topic;
                self.history_idx = self.history_len;
                self.history_len += 1;
            } else {
                let mut i = 0;
                while i + 1 < MAX_HISTORY {
                    self.history[i] = self.history[i + 1];
                    i += 1;
                }
                self.history[MAX_HISTORY - 1] = topic;
                self.history_idx = MAX_HISTORY - 1;
            }
        }
    }

    pub fn navigate_current_url(&mut self) -> HelpBrowserAction {
        self.url_focused = false;
        self.scroll_line = 0;
        let mut copy = [0u8; MAX_URL_BYTES];
        copy[..self.url_len].copy_from_slice(&self.url_buf[..self.url_len]);
        let trimmed = core::str::from_utf8(&copy[..self.url_len]).unwrap_or("").trim();

        if let Some(topic) = HelpTopicId::from_uri(trimmed) {
            self.open_topic(topic);
            return HelpBrowserAction::Redraw;
        }

        if trimmed.starts_with("http://") {
            self.pending_http_fetch = true;
            self.status = BrowserStatus::Connecting;
            return HelpBrowserAction::RequestHttpGet;
        }

        if trimmed.starts_with("https://") {
            self.status = BrowserStatus::HttpsUnsupported;
            return HelpBrowserAction::Redraw;
        }

        self.status = BrowserStatus::InvalidAddress;
        HelpBrowserAction::Redraw
    }

    pub fn apply_http_response(&mut self, status_code: u16, raw_body: &[u8]) {
        self.mode = PageMode::HttpDoc;
        self.http_status_code = status_code;
        self.scroll_line = 0;
        self.sanitize_html_or_text_into_buf(raw_body);
        self.status = BrowserStatus::PageLoaded;
    }

    pub fn apply_http_error(&mut self, msg: &str) {
        self.mode = PageMode::HttpDoc;
        self.http_status_code = 0;
        self.scroll_line = 0;
        self.store_plain_http_text(msg);
        self.status = BrowserStatus::ConnectionFailed;
    }

    fn store_plain_http_text(&mut self, text: &str) {
        self.sanitize_html_or_text_into_buf(text.as_bytes());
    }

    fn sanitize_html_or_text_into_buf(&mut self, raw: &[u8]) {
        let mut out_len = 0usize;
        let mut in_tag = false;
        let mut tag_name = [0u8; 12];
        let mut tag_len = 0usize;
        let mut last_was_space = false;

        let mut i = 0usize;
        while i < raw.len() && out_len < MAX_HTTP_DOC_BYTES {
            let b = raw[i];
            if b == b'<' {
                in_tag = true;
                tag_len = 0;
                i += 1;
                continue;
            }
            if in_tag {
                if b == b'>' {
                    in_tag = false;
                    if matches!(
                        &tag_name[..tag_len],
                        b"br" | b"br/" | b"p" | b"/p" | b"li" | b"/h1" | b"/h2" | b"/h3" | b"/div" | b"/tr"
                    ) && out_len < MAX_HTTP_DOC_BYTES
                        && (out_len == 0 || self.http_body_buf[out_len - 1] != b'\n')
                    {
                        self.http_body_buf[out_len] = b'\n';
                        out_len += 1;
                        last_was_space = false;
                    }
                } else if tag_len < tag_name.len() && !b.is_ascii_whitespace() {
                    tag_name[tag_len] = b.to_ascii_lowercase();
                    tag_len += 1;
                }
                i += 1;
                continue;
            }

            if b == b'\r' {
                i += 1;
                continue;
            }
            if b == b'\n' {
                if out_len == 0 || self.http_body_buf[out_len - 1] != b'\n' {
                    self.http_body_buf[out_len] = b'\n';
                    out_len += 1;
                }
                last_was_space = false;
            } else if b == b'\t' || b == b' ' {
                if !last_was_space && out_len < MAX_HTTP_DOC_BYTES {
                    self.http_body_buf[out_len] = b' ';
                    out_len += 1;
                    last_was_space = true;
                }
            } else if (0x20..=0x7E).contains(&b) || b >= 0x80 {
                self.http_body_buf[out_len] = b;
                out_len += 1;
                last_was_space = false;
            }
            i += 1;
        }

        while out_len > 0 && core::str::from_utf8(&self.http_body_buf[..out_len]).is_err() {
            out_len -= 1;
        }
        self.http_body_len = out_len;
        self.rebuild_http_line_index();
    }

    fn rebuild_http_line_index(&mut self) {
        self.http_line_count = 0;
        let mut line_start = 0usize;
        let mut i = 0usize;
        while i <= self.http_body_len && self.http_line_count < MAX_HTTP_LINES {
            let at_end = i == self.http_body_len;
            let is_nl = !at_end && self.http_body_buf[i] == b'\n';
            let span = i.saturating_sub(line_start);
            if at_end || is_nl || span >= 74 {
                let mut cut = i;
                if !at_end && !is_nl {
                    if let Ok(s) = core::str::from_utf8(&self.http_body_buf[line_start..cut]) {
                        let mut valid = s.len();
                        while valid > 0 && !s.is_char_boundary(valid) {
                            valid -= 1;
                        }
                        cut = line_start + valid;
                    }
                }
                if cut > line_start || is_nl {
                    self.http_lines[self.http_line_count] = (line_start as u16, cut as u16);
                    self.http_line_count += 1;
                }
                line_start = if is_nl { i + 1 } else { cut };
                if !at_end && !is_nl {
                    continue;
                }
            }
            i += 1;
        }
    }

    fn current_total_lines(&self, locale: LocaleId) -> usize {
        match self.mode {
            PageMode::BuiltIn(t) => builtin_topic_lines(t, locale).len(),
            PageMode::HttpDoc => self.http_line_count.max(1),
        }
    }

    pub fn scroll_by(&mut self, delta: isize, locale: LocaleId) {
        let total = self.current_total_lines(locale);
        let max_scroll = total.saturating_sub(10);
        if delta < 0 {
            self.scroll_line = self.scroll_line.saturating_sub((-delta) as usize);
        } else {
            self.scroll_line = (self.scroll_line + (delta as usize)).min(max_scroll);
        }
    }

    pub fn handle_pointer_down(
        &mut self,
        px: i32,
        py: i32,
        screen_w: u32,
        screen_h: u32,
        locale: LocaleId,
    ) -> HelpBrowserAction {
        if !self.visible {
            return HelpBrowserAction::None;
        }
        self.clamp_geometry(screen_w, screen_h);
        let wx = self.win_x as u32;
        let wy = self.win_y as u32;
        let win_box = HitBox::new(wx, wy, self.win_w, self.win_h);
        if !win_box.contains(px, py) {
            self.url_focused = false;
            return HelpBrowserAction::None;
        }

        // 右上角原生關閉按鈕（同時相容左上舊座標）
        let close_right = HitBox::new(wx + self.win_w - 40, wy + 6, 30, 26);
        let close_left = HitBox::new(wx + 10, wy + 8, 20, 20);
        if close_right.contains(px, py) || close_left.contains(px, py) {
            self.hide();
            return HelpBrowserAction::Closed;
        }

        let bar_y = wy + 42;
        let back_box = HitBox::new(wx + 14, bar_y, 32, 28);
        let fwd_box = HitBox::new(wx + 50, bar_y, 32, 28);
        let go_box = HitBox::new(wx + self.win_w - 84, bar_y, 70, 28);
        let url_box = HitBox::new(wx + 90, bar_y, self.win_w.saturating_sub(182), 28);

        if back_box.contains(px, py) {
            if self.history_idx > 0 {
                self.history_idx -= 1;
                let t = self.history[self.history_idx];
                self.mode = PageMode::BuiltIn(t);
                self.scroll_line = 0;
                self.set_url_str(t.uri());
                self.status = BrowserStatus::Ready;
            }
            self.url_focused = false;
            return HelpBrowserAction::Redraw;
        }
        if fwd_box.contains(px, py) {
            if self.history_idx + 1 < self.history_len {
                self.history_idx += 1;
                let t = self.history[self.history_idx];
                self.mode = PageMode::BuiltIn(t);
                self.scroll_line = 0;
                self.set_url_str(t.uri());
                self.status = BrowserStatus::Ready;
            }
            self.url_focused = false;
            return HelpBrowserAction::Redraw;
        }
        if url_box.contains(px, py) {
            self.url_focused = true;
            return HelpBrowserAction::Redraw;
        }
        if go_box.contains(px, py) {
            return self.navigate_current_url();
        }

        self.url_focused = false;

        let title_box = HitBox::new(wx, wy, self.win_w.saturating_sub(44), 38);
        if title_box.contains(px, py) {
            self.dragging = true;
            self.drag_dx = px - self.win_x;
            self.drag_dy = py - self.win_y;
            return HelpBrowserAction::Redraw;
        }

        let body_y = wy + 78;
        let sidebar_w = 228u32;
        for (idx, &topic) in ALL_HELP_TOPICS.iter().enumerate() {
            let item_box = HitBox::new(wx + 14, body_y + 10 + (idx as u32) * 40, sidebar_w - 20, 34);
            if item_box.contains(px, py) {
                self.open_topic(topic);
                return HelpBrowserAction::Redraw;
            }
        }

        let up_btn = HitBox::new(wx + self.win_w - 32, body_y + 8, 22, 24);
        let dn_btn = HitBox::new(wx + self.win_w - 32, wy + self.win_h - 58, 22, 24);
        if up_btn.contains(px, py) {
            self.scroll_by(-3, locale);
            return HelpBrowserAction::Redraw;
        }
        if dn_btn.contains(px, py) {
            self.scroll_by(3, locale);
            return HelpBrowserAction::Redraw;
        }

        HelpBrowserAction::Redraw
    }

    pub fn handle_pointer_move(&mut self, px: i32, py: i32, screen_w: u32, screen_h: u32) -> bool {
        if !self.visible || !self.dragging {
            return false;
        }
        let next_x = px - self.drag_dx;
        let next_y = py - self.drag_dy;
        let prev = (self.win_x, self.win_y);
        self.win_x = next_x;
        self.win_y = next_y;
        self.clamp_geometry(screen_w, screen_h);
        (self.win_x, self.win_y) != prev
    }

    #[inline]
    pub fn handle_pointer_up(&mut self) {
        self.dragging = false;
    }

    pub fn handle_key(&mut self, key_code: u16, ascii: Option<u8>, locale: LocaleId) -> HelpBrowserAction {
        if !self.visible {
            return HelpBrowserAction::None;
        }
        if key_code == KEY_ESC {
            if self.url_focused {
                self.url_focused = false;
                return HelpBrowserAction::Redraw;
            }
            self.hide();
            return HelpBrowserAction::Closed;
        }

        if self.url_focused {
            if key_code == KEY_ENTER {
                return self.navigate_current_url();
            }
            if key_code == KEY_BACKSPACE {
                if self.url_len > 0 {
                    self.url_len -= 1;
                }
                return HelpBrowserAction::Redraw;
            }
            if let Some(ch) = ascii {
                if (0x21..=0x7E).contains(&ch) && self.url_len < MAX_URL_BYTES {
                    self.url_buf[self.url_len] = ch;
                    self.url_len += 1;
                    return HelpBrowserAction::Redraw;
                }
            }
            return HelpBrowserAction::None;
        }

        match key_code {
            KEY_UP => {
                self.scroll_by(-1, locale);
                HelpBrowserAction::Redraw
            }
            KEY_DOWN => {
                self.scroll_by(1, locale);
                HelpBrowserAction::Redraw
            }
            KEY_PAGE_UP => {
                self.scroll_by(-6, locale);
                HelpBrowserAction::Redraw
            }
            KEY_PAGE_DOWN => {
                self.scroll_by(6, locale);
                HelpBrowserAction::Redraw
            }
            _ => HelpBrowserAction::None,
        }
    }

    fn draw_slot_glass(
        &self,
        scene: &mut SceneBuilder<'_>,
        slot: u8,
        rect: Rect,
        radius: u16,
        kind: GlassSurfaceKind,
        theme: GlassTheme,
    ) {
        let sid = WidgetSlotId(slot);
        draw_glass_surface(
            scene,
            rect,
            radius,
            kind,
            self.motion.hover_permille(sid),
            self.motion.jelly_for(sid, rect, self.vfx),
            theme,
        );
    }

    /// 使用 `services-ui-kit` 流光玻璃材質與 `LiberatePalette` 繪製說明瀏覽器視窗
    #[inline(never)]
    pub fn render_window<'a>(&'a self, scene: &mut SceneBuilder<'a>, locale: LocaleId) {
        if !self.visible {
            return;
        }

        let wx = self.win_x.max(0) as u32;
        let wy = self.win_y.max(0) as u32;
        let ww = self.win_w;
        let wh = self.win_h;
        let theme = GlassTheme::new(self.vfx, 255);

        let win_rect = Rect::new(wx, wy, ww, wh);
        self.draw_slot_glass(
            scene,
            0,
            win_rect,
            14,
            GlassSurfaceKind::InspectorDrawer,
            theme,
        );

        // 1. 頂部深藍紫標題列 + 右上角原生關閉按鈕
        scene.rounded_rect(
            Rect::new(wx + 2, wy + 2, ww.saturating_sub(4), 36),
            12,
            RgbaColor::from_rgb(LiberatePalette::PRIMARY, 232),
        );
        scene.icon(
            wx + 16,
            wy + 11,
            16,
            UiIconKind::GlobeBrowser,
            RgbaColor::from_rgb(LiberatePalette::SECONDARY, 0xFF),
        );
        scene.text_styled(
            wx + 40,
            wy + 10,
            TextStyle::UI_BODY_BOLD,
            window_title_for_locale(locale),
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 0xFF),
        );

        let close_rect = Rect::new(wx + ww - 38, wy + 7, 26, 24);
        self.draw_slot_glass(scene, 1, close_rect, 7, GlassSurfaceKind::DangerPill, theme);
        scene.icon(
            close_rect.x + 7,
            close_rect.y + 6,
            12,
            UiIconKind::WinClose,
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 0xFF),
        );

        // 2. 導航與網址工具列
        let bar_y = wy + 43;
        let back_rect = Rect::new(wx + 14, bar_y, 32, 26);
        let fwd_rect = Rect::new(wx + 50, bar_y, 32, 26);
        self.draw_slot_glass(scene, 2, back_rect, 7, GlassSurfaceKind::HeaderPill, theme);
        self.draw_slot_glass(scene, 3, fwd_rect, 7, GlassSurfaceKind::HeaderPill, theme);

        let back_fg = if self.history_idx > 0 {
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 0xFF)
        } else {
            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 110)
        };
        let fwd_fg = if self.history_idx + 1 < self.history_len {
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 0xFF)
        } else {
            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 110)
        };
        scene.icon(back_rect.x + 9, back_rect.y + 6, 14, UiIconKind::BackChevron, back_fg);
        scene.icon(fwd_rect.x + 9, fwd_rect.y + 6, 14, UiIconKind::ChevronRight, fwd_fg);

        let url_rect = Rect::new(wx + 90, bar_y, ww.saturating_sub(182), 26);
        self.draw_slot_glass(scene, 4, url_rect, 7, GlassSurfaceKind::SegmentedTrack, theme);
        if self.url_focused {
            scene.rounded_border(
                url_rect,
                7,
                2,
                RgbaColor::from_rgb(LiberatePalette::SECONDARY, 225),
            );
        }
        scene.text_styled(
            url_rect.x + 10,
            bar_y + 4,
            TextStyle::UI_BODY,
            self.url_str(),
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 0xFF),
        );

        let go_rect = Rect::new(wx + ww - 84, bar_y, 70, 26);
        self.draw_slot_glass(scene, 5, go_rect, 7, GlassSurfaceKind::AccentPill, theme);
        let go_txt = go_label_for_locale(locale);
        let go_w = measure_styled_text_width(go_txt, TextStyle::UI_BODY_BOLD);
        scene.text_styled(
            go_rect.x + (70u32.saturating_sub(go_w)) / 2,
            bar_y + 4,
            TextStyle::UI_BODY_BOLD,
            go_txt,
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 0xFF),
        );

        // 3. 左側流光玻璃章節導航欄
        let body_y = wy + 76;
        let body_h = wh.saturating_sub(110);
        let sidebar_w = 228u32;
        self.draw_slot_glass(
            scene,
            6,
            Rect::new(wx + 10, body_y, sidebar_w, body_h),
            11,
            GlassSurfaceKind::FloatingSidebar,
            theme,
        );

        for (idx, &topic) in ALL_HELP_TOPICS.iter().enumerate() {
            let iy = body_y + 10 + (idx as u32) * 40;
            let item_rect = Rect::new(wx + 18, iy, sidebar_w - 16, 34);
            let selected = self.mode == PageMode::BuiltIn(topic);
            if selected {
                self.draw_slot_glass(
                    scene,
                    10 + (idx as u8),
                    item_rect,
                    8,
                    GlassSurfaceKind::CardSelected,
                    theme,
                );
            }
            scene.icon(
                item_rect.x + 10,
                iy + 10,
                14,
                UiIconKind::DocumentText,
                if selected {
                    RgbaColor::from_rgb(LiberatePalette::SECONDARY, 0xFF)
                } else {
                    RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 190)
                },
            );
            scene.text_styled(
                item_rect.x + 30,
                iy + 8,
                if selected { TextStyle::UI_BODY_BOLD } else { TextStyle::UI_BODY },
                topic.sidebar_label(locale),
                if selected {
                    RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 0xFF)
                } else {
                    RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 235)
                },
            );
        }

        // 4. 右側內容閱讀面板
        let pane_x = wx + sidebar_w + 18;
        let pane_w = ww.saturating_sub(sidebar_w + 28);
        self.draw_slot_glass(
            scene,
            7,
            Rect::new(pane_x, body_y, pane_w, body_h),
            11,
            GlassSurfaceKind::Card,
            theme,
        );

        let doc_x = pane_x + 16;
        let clip_rect = Rect::new(
            pane_x + 6,
            body_y + 6,
            pane_w.saturating_sub(34),
            body_h.saturating_sub(12),
        );
        scene.set_clip_rects(&[clip_rect]);

        let h1_style = TextStyle {
            family: FontFamily::UiSans,
            weight: FontWeight::Bold,
            size_px: 20,
            line_height: 26,
        };
        let h2_style = TextStyle {
            family: FontFamily::UiSans,
            weight: FontWeight::Bold,
            size_px: 15,
            line_height: 22,
        };
        let body_style = TextStyle {
            family: FontFamily::UiSans,
            weight: FontWeight::Regular,
            size_px: 14,
            line_height: 20,
        };

        let mut cur_y = body_y + 14;
        let max_y = body_y + body_h - 10;

        match self.mode {
            PageMode::BuiltIn(topic) => {
                let lines = builtin_topic_lines(topic, locale);
                for item in lines.iter().skip(self.scroll_line) {
                    if cur_y + 20 > max_y {
                        break;
                    }
                    match item.tone {
                        DocLineTone::Heading => {
                            scene.text_styled(
                                doc_x,
                                cur_y,
                                h1_style,
                                item.text,
                                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 0xFF),
                            );
                            cur_y += 32;
                        }
                        DocLineTone::Subheading => {
                            cur_y += 4;
                            scene.text_styled(
                                doc_x,
                                cur_y,
                                h2_style,
                                item.text,
                                RgbaColor::from_rgb(LiberatePalette::SECONDARY, 0xFF),
                            );
                            cur_y += 25;
                        }
                        DocLineTone::Body => {
                            scene.text_styled(
                                doc_x,
                                cur_y,
                                body_style,
                                item.text,
                                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 240),
                            );
                            cur_y += 22;
                        }
                        DocLineTone::Bullet => {
                            scene.rounded_rect(
                                Rect::new(doc_x + 3, cur_y + 7, 6, 6),
                                3,
                                RgbaColor::from_rgb(LiberatePalette::SECONDARY, 0xFF),
                            );
                            scene.text_styled(
                                doc_x + 16,
                                cur_y,
                                body_style,
                                item.text,
                                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 242),
                            );
                            cur_y += 22;
                        }
                    }
                }
            }
            PageMode::HttpDoc => {
                for &(start, end) in self.http_lines[..self.http_line_count].iter().skip(self.scroll_line) {
                    if cur_y + 20 > max_y {
                        break;
                    }
                    if let Ok(line_s) = core::str::from_utf8(&self.http_body_buf[start as usize..end as usize]) {
                        scene.text_styled(
                            doc_x,
                            cur_y,
                            body_style,
                            line_s,
                            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 240),
                        );
                    }
                    cur_y += 21;
                }
            }
        }
        scene.clear_clip();

        // 捲動控制列
        let sb_x = wx + ww - 32;
        self.draw_slot_glass(
            scene,
            8,
            Rect::new(sb_x, body_y + 8, 18, 22),
            5,
            GlassSurfaceKind::HeaderPill,
            theme,
        );
        scene.text_styled(
            sb_x + 5,
            body_y + 10,
            TextStyle::UI_BODY_BOLD,
            "^",
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 0xFF),
        );

        let track_y = body_y + 34;
        let track_h = body_h.saturating_sub(68);
        scene.rounded_rect(
            Rect::new(sb_x + 5, track_y, 8, track_h),
            4,
            RgbaColor::rgba(0x12, 0x0E, 0x24, 210),
        );
        let total = self.current_total_lines(locale).max(1);
        let thumb_h = (track_h / 4).clamp(20, track_h);
        let max_scroll = total.saturating_sub(10).max(1);
        let thumb_y = track_y
            + ((self.scroll_line.min(max_scroll) as u32) * track_h.saturating_sub(thumb_h))
                / (max_scroll as u32);
        scene.rounded_rect(
            Rect::new(sb_x + 5, thumb_y, 8, thumb_h),
            4,
            RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, 240),
        );

        self.draw_slot_glass(
            scene,
            9,
            Rect::new(sb_x, body_y + body_h - 30, 18, 22),
            5,
            GlassSurfaceKind::HeaderPill,
            theme,
        );
        scene.text_styled(
            sb_x + 5,
            body_y + body_h - 28,
            TextStyle::UI_BODY_BOLD,
            "v",
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 0xFF),
        );

        // 5. 底部狀態列
        let foot_y = wy + wh - 28;
        scene.rounded_rect(
            Rect::new(wx + 10, foot_y, ww.saturating_sub(20), 22),
            6,
            RgbaColor::from_rgb(LiberatePalette::PRIMARY, 196),
        );
        scene.text_styled(
            wx + 20,
            foot_y + 2,
            TextStyle::UI_BODY,
            self.status_str(locale),
            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 230),
        );
    }
}

const fn window_title_for_locale(locale: LocaleId) -> &'static str {
    match locale {
        LocaleId::ZhHk => "通過瀏覽器查閱說明",
        LocaleId::ZhCn => "通过浏览器查阅说明",
        LocaleId::JaJp => "ブラウザで説明を表示",
        LocaleId::KoKr => "브라우저로 설명 보기",
        LocaleId::EnUs => "Browse Help",
    }
}

const fn go_label_for_locale(locale: LocaleId) -> &'static str {
    match locale {
        LocaleId::ZhHk | LocaleId::ZhCn => "前往",
        LocaleId::JaJp => "移動",
        LocaleId::KoKr => "이동",
        LocaleId::EnUs => "Go",
    }
}

static ZH_HK_OVERVIEW: &[DocLine] = &[
    DocLine::h1("Liberate 安裝及修復工具"),
    DocLine::p("當您需要安裝系統、還原資料或解決電腦啟動問題時，可在此選用合適的工具。"),
    DocLine::h2("如何開啟本工具"),
    DocLine::li("在電腦開機期間按鍵盤 F8 鍵。"),
    DocLine::li("若電腦連續 3 次未能正常啟動，下次開機時會自動進入本畫面。"),
    DocLine::h2("主要功能一覽"),
    DocLine::li("安裝 Liberate：在全新硬碟安裝系統，或保留個人檔案重新安裝系統。"),
    DocLine::li("資料還原：將系統設定與狀態恢復至上一次正常運作的時間點。"),
    DocLine::li("自動系統修復：自動檢查並修復損壞或遺失的系統檔案。"),
    DocLine::li("磁碟工具程式：檢視硬碟容量、檢查磁碟健康狀態，或手動分割及格式化磁碟。"),
    DocLine::li("通過瀏覽器查閱說明：閱讀使用指南、常見問題，或連線瀏覽支援網頁。"),
];

static ZH_HK_INSTALL: &[DocLine] = &[
    DocLine::h1("安裝 Liberate"),
    DocLine::p("適用於在全新硬碟首次安裝系統，或為現有電腦重新安裝系統。"),
    DocLine::h2("安裝於全新空白硬碟"),
    DocLine::li("您無須先開啟磁碟工具手動格式化空白硬碟。"),
    DocLine::li("選擇目標硬碟後，安裝程式會自動完成磁碟分割與格式化，並建立所需空間。"),
    DocLine::li("安裝完成並重新啟動電腦後，即可直接開始使用 Liberate。"),
    DocLine::h2("重新安裝現有系統"),
    DocLine::li("預設會保留您的個人檔案、帳戶與資料夾，只重新安裝系統檔案。"),
    DocLine::li("如希望清空整隻硬碟重新開始，亦可在安裝選項中選擇抹除磁碟並全新安裝。"),
];

static ZH_HK_RESTORE: &[DocLine] = &[
    DocLine::h1("資料還原"),
    DocLine::p("如果電腦在更改設定或更新後出現異常，可將系統還原至先前的正常狀態。"),
    DocLine::h2("還原內容說明"),
    DocLine::li("將系統設定、桌面排列及啟動狀態恢復至上一次正常開機的紀錄。"),
    DocLine::li("您的個人文件、相片與下載檔案會完整保留，不會被刪除。"),
    DocLine::li("如有建立備份，亦可在此選擇從備份還原個人設定與資料。"),
];

static ZH_HK_REPAIR: &[DocLine] = &[
    DocLine::h1("自動系統修復"),
    DocLine::p("當系統檔案損壞或遺失導致無法進入桌面時，可使用此功能自動檢查並修復問題。"),
    DocLine::h2("修復方式"),
    DocLine::li("自動檢查啟動磁碟與所有系統檔案是否完整。"),
    DocLine::li("只針對損壞或缺失的系統檔案進行修復，無須重新安裝整個系統。"),
    DocLine::li("修復過程不會影響您的個人檔案與帳戶設定。"),
];

static ZH_HK_DISK: &[DocLine] = &[
    DocLine::h1("磁碟工具程式"),
    DocLine::p("提供硬碟空間檢視、磁碟檢查修復及手動分割與格式化等管理功能。"),
    DocLine::h2("主要用途"),
    DocLine::li("檢視電腦內各隻硬碟與分割區的使用容量及狀態。"),
    DocLine::li("檢查與修復磁碟：掃描磁碟結構並自動修正讀寫異常。"),
    DocLine::li("分割與格式化：手動調整分割區，或徹底抹除磁碟資料。"),
    DocLine::li("提示：一般安裝無須手動執行此步驟，直接使用「安裝 Liberate」即可自動完成。"),
];

static ZH_HK_SUPPORT: &[DocLine] = &[
    DocLine::h1("通過瀏覽器查閱說明"),
    DocLine::p("您可以隨時拖曳此視窗的標題列，一邊閱讀操作說明、一邊使用其他修復工具。"),
    DocLine::h2("瀏覽線上支援網頁"),
    DocLine::li("若電腦已連接網絡，可於上方網址列輸入 http:// 開頭的支援網址並按「前往」。"),
    DocLine::li("未連接網絡時，仍可隨時點選左側項目查閱所有內建說明。"),
    DocLine::h2("遇到系統錯誤畫面時的處理建議"),
    DocLine::li("系統軟件故障（深藍灰畫面）：建議先執行「自動系統修復」；若剛更改過設定，可嘗試「資料還原」。"),
    DocLine::li("故障（深灰畫面）：建議用「磁碟工具程式」檢查磁碟，並確認散熱口無積塵及內部零件無鬆脫。"),
];

static ZH_CN_OVERVIEW: &[DocLine] = &[
    DocLine::h1("Liberate 安装及修复工具"),
    DocLine::p("当您需要安装系统、还原数据或解决电脑启动问题时，可在此选用合适的工具。"),
    DocLine::li("开机期间按 F8 键，或连续 3 次未能正常启动时会自动进入本画面。"),
    DocLine::li("提供安装 Liberate、数据还原、自动系统修复、磁盘工具及使用说明浏览器。"),
];

static ZH_CN_INSTALL: &[DocLine] = &[
    DocLine::h1("安装 Liberate"),
    DocLine::li("您无须先开启磁盘工具手动格式化空白硬盘。"),
    DocLine::li("选择空白硬盘后，安装程序会自动完成磁盘分区与格式化。"),
    DocLine::li("在已有系统的电脑上重装时，默认保留您的个人文件与账户设置。"),
];

static ZH_CN_COMMON: &[DocLine] = &[
    DocLine::h1("数据还原、系统修复与磁盘管理说明"),
    DocLine::li("数据还原：将系统设置恢复至上一次正常启动的状态，个人文件完整保留。"),
    DocLine::li("自动系统修复：自动检查并修补损坏或缺失的系统文件，无须重装整个系统。"),
    DocLine::li("磁盘工具：查看磁盘容量、检查并修复磁盘错误，或手动分区及格式化。"),
];

static JA_JP_OVERVIEW: &[DocLine] = &[
    DocLine::h1("Liberate インストールと修復ツール"),
    DocLine::li("起動中に F8 キーを押すか、3 回連続で起動に失敗すると自動的にこの画面が開きます。"),
    DocLine::li("システムのインストール、データの復元、自動修復、ディスク管理を行えます。"),
];

static JA_JP_INSTALL: &[DocLine] = &[
    DocLine::h1("Liberate をインストール"),
    DocLine::li("事前にディスクユーティリティを開いて空のディスクを手動でフォーマットする必要はありません。"),
    DocLine::li("未フォーマットのディスクを選択すると、分割とフォーマットが自動的に行われます。"),
    DocLine::li("再インストール時は、個人のファイルやアカウントを残したままシステムを修復できます。"),
];

static JA_JP_COMMON: &[DocLine] = &[
    DocLine::h1("復元・自動修復・サポートのご案内"),
    DocLine::li("データの復元：システム設定を前回正常に起動した状態へ戻します。"),
    DocLine::li("自動システム修復：破損または不足しているシステムファイルのみを自動的に修復します。"),
    DocLine::li("ディスクユーティリティ：容量の確認、ディスクの検査と修復、手動フォーマットを行います。"),
];

static KO_KR_OVERVIEW: &[DocLine] = &[
    DocLine::h1("Liberate 설치 및 복구 도구"),
    DocLine::li("컴퓨터를 켤 때 F8 키를 누르거나 3회 연속 시작에 실패하면 자동으로 이 화면이 열립니다."),
    DocLine::li("시스템 설치, 데이터 복원, 자동 시스템 복구, 디스크 관리 및 도움말 보기를 제공합니다."),
];

static KO_KR_INSTALL: &[DocLine] = &[
    DocLine::h1("Liberate 설치"),
    DocLine::li("디스크 유틸리티를 먼저 열어 새 디스크를 수동으로 포맷할 필요가 없습니다."),
    DocLine::li("비어 있는 디스크를 선택하면 파티션 분할과 포맷이 자동으로 진행됩니다."),
    DocLine::li("다시 설치할 때에도 개인 파일과 계정을 그대로 유지한 채 시스템만 복구할 수 있습니다."),
];

static KO_KR_COMMON: &[DocLine] = &[
    DocLine::h1("데이터 복원, 자동 복구 및 디스크 관리 안내"),
    DocLine::li("데이터 복원: 개인 파일은 그대로 유지하고 시스템 설정을 이전 정상 상태로 되돌립니다."),
    DocLine::li("자동 시스템 복구: 손상되거나 누락된 시스템 파일만 찾아 자동으로 복구합니다."),
    DocLine::li("디스크 유틸리티: 디스크 용량 확인, 상태 검사 및 수동 포맷을 지원합니다."),
];

static EN_US_OVERVIEW: &[DocLine] = &[
    DocLine::h1("Liberate Setup & Repair Tools"),
    DocLine::p("Use these tools to install Liberate, restore your settings, or fix startup problems."),
    DocLine::h2("How to Open These Tools"),
    DocLine::li("Press F8 while turning on your computer."),
    DocLine::li("Opens automatically if your computer fails to start 3 times in a row."),
];

static EN_US_INSTALL: &[DocLine] = &[
    DocLine::h1("Install Liberate"),
    DocLine::h2("Installing on a Brand-New Blank Drive"),
    DocLine::li("You do not need to open Disk Utility first to format a blank drive manually."),
    DocLine::li("Selecting an unformatted drive automatically partitions and formats it for you."),
    DocLine::h2("Reinstalling on an Existing Drive"),
    DocLine::li("Keeps your personal files and user accounts intact by default while reinstalling system files."),
];

static EN_US_COMMON: &[DocLine] = &[
    DocLine::h1("Restore, Repair & Disk Management"),
    DocLine::li("Data Restore: Returns system settings to your last working state without deleting personal files."),
    DocLine::li("Automatic System Repair: Finds and replaces damaged or missing system files in place."),
    DocLine::li("Disk Utility: View drive capacity, check and repair disks, or partition and erase drives manually."),
];

pub fn builtin_topic_lines(topic: HelpTopicId, locale: LocaleId) -> &'static [DocLine] {
    match (locale, topic) {
        (LocaleId::ZhHk, HelpTopicId::Overview) => ZH_HK_OVERVIEW,
        (LocaleId::ZhHk, HelpTopicId::InstallLiberate) => ZH_HK_INSTALL,
        (LocaleId::ZhHk, HelpTopicId::DataRestore) => ZH_HK_RESTORE,
        (LocaleId::ZhHk, HelpTopicId::AutoRepair) => ZH_HK_REPAIR,
        (LocaleId::ZhHk, HelpTopicId::DiskUtility) => ZH_HK_DISK,
        (LocaleId::ZhHk, HelpTopicId::BrowseHelp) => ZH_HK_SUPPORT,

        (LocaleId::ZhCn, HelpTopicId::Overview) => ZH_CN_OVERVIEW,
        (LocaleId::ZhCn, HelpTopicId::InstallLiberate) => ZH_CN_INSTALL,
        (LocaleId::ZhCn, _) => ZH_CN_COMMON,

        (LocaleId::JaJp, HelpTopicId::Overview) => JA_JP_OVERVIEW,
        (LocaleId::JaJp, HelpTopicId::InstallLiberate) => JA_JP_INSTALL,
        (LocaleId::JaJp, _) => JA_JP_COMMON,

        (LocaleId::KoKr, HelpTopicId::Overview) => KO_KR_OVERVIEW,
        (LocaleId::KoKr, HelpTopicId::InstallLiberate) => KO_KR_INSTALL,
        (LocaleId::KoKr, _) => KO_KR_COMMON,

        (LocaleId::EnUs, HelpTopicId::Overview) => EN_US_OVERVIEW,
        (LocaleId::EnUs, HelpTopicId::InstallLiberate) => EN_US_INSTALL,
        (LocaleId::EnUs, _) => EN_US_COMMON,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_help_browser_user_friendly_copy_and_rendering() {
        let mut browser = HelpBrowserState::new();
        assert!(!browser.is_visible());
        browser.show(1024, 768);
        assert!(browser.is_visible());
        assert!(browser.window_rect().w > 400);
        assert_eq!(browser.active_topic(), Some(HelpTopicId::Overview));

        for &locale in &services_i18n::ALL_LOCALES {
            for &topic in &ALL_HELP_TOPICS {
                let label = topic.sidebar_label(locale);
                assert!(!label.contains("Tier"));
                assert!(!label.contains("macOS"));
                for line in builtin_topic_lines(topic, locale) {
                    assert!(!line.text.contains("macOS"));
                    assert!(!line.text.contains("Tier"));
                    assert!(!line.text.contains("BLAKE3"));
                }
            }
            let mut scene = SceneBuilder::with_capacity(LiberatePalette::DEEP_CANVAS, 128);
            browser.render_window(&mut scene, locale);
            assert!(scene.command_count() > 15);
        }
    }

    #[test]
    fn verify_help_browser_http_url_request_and_html_sanitizer() {
        let mut browser = HelpBrowserState::new();
        browser.show(1024, 768);

        let (wx, wy) = browser.window_origin();
        assert_eq!(
            browser.handle_pointer_down(wx + 120, wy + 48, 1024, 768, LocaleId::ZhHk),
            HelpBrowserAction::Redraw
        );
        while !browser.url_str().is_empty() {
            browser.handle_key(KEY_BACKSPACE, None, LocaleId::ZhHk);
        }
        for &b in b"http://10.0.2.2:8080/help.html" {
            browser.handle_key(0, Some(b), LocaleId::ZhHk);
        }
        assert_eq!(
            browser.handle_key(KEY_ENTER, None, LocaleId::ZhHk),
            HelpBrowserAction::RequestHttpGet
        );
        assert_eq!(
            browser.take_pending_http_url(),
            Some("http://10.0.2.2:8080/help.html")
        );

        browser.apply_http_response(
            200,
            b"<html><body><h1>Liberate Help</h1><p>Blank drive setup is automatic.</p></body></html>",
        );
        assert_eq!(browser.active_topic(), None);
        let mut scene = SceneBuilder::with_capacity(LiberatePalette::DEEP_CANVAS, 128);
        browser.render_window(&mut scene, LocaleId::ZhHk);
        assert!(scene.command_count() > 12);
    }
}
