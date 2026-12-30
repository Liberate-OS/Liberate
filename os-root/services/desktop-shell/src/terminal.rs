// services/desktop-shell/src/terminal.rs
#![forbid(unsafe_code)]

use crate::ShellSystemTelemetry;
use abi::ipc_proto::{HardwarePerfTier, VisualEffectsConfig};
use abi::DynamicQuotaBudget;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::{self, Write};
use services_i18n::{InputMethodId, LanguageProfile};

pub const MAX_TERM_LINES: usize = 2048;
pub const MAX_LINE_BYTES: usize = 16 * 1024;
pub const MAX_INPUT_BYTES: usize = 64 * 1024;
pub const MAX_HISTORY: usize = 256;
pub const MAX_TMP_FILES: usize = 256;
pub const MAX_TMP_NAME: usize = 255;
pub const MAX_TMP_DATA: usize = 64 * 1024;

/// Linux Evdev 常用鍵碼常數（對應 VirtIO-Keyboard 傳入之 keycode）
pub const KEY_ESC: u16 = 1;
pub const KEY_BACKSPACE: u16 = 14;
pub const KEY_TAB: u16 = 15;
pub const KEY_ENTER: u16 = 28;
pub const KEY_LEFTSHIFT: u16 = 42;
pub const KEY_RIGHTSHIFT: u16 = 54;
pub const KEY_SPACE: u16 = 57;
pub const KEY_KPENTER: u16 = 96;
pub const KEY_UP: u16 = 103;
pub const KEY_PAGE_UP: u16 = 104;
pub const KEY_DOWN: u16 = 108;
pub const KEY_PAGE_DOWN: u16 = 109;

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TermLineTone {
    Normal = 0,
    Prompt = 1,
    Accent = 2,
    Muted = 3,
    Error = 4,
}

pub const MAX_TERM_VFS_ENTRIES: usize = 256;
pub const MAX_TERM_VFS_PATH: usize = 1024;
pub const MAX_TERM_PREVIEW_BYTES: usize = 64 * 1024;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum VfsEntryKind {
    Dir,
    File,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VfsEntrySnapshot {
    pub kind: VfsEntryKind,
    pub flags: u8,
    pub size_bytes: u32,
    pub name: String,
}

impl VfsEntrySnapshot {
    pub const fn empty() -> Self {
        Self {
            kind: VfsEntryKind::File,
            flags: 0,
            size_bytes: 0,
            name: String::new(),
        }
    }

    pub fn from_name(kind: VfsEntryKind, flags: u8, size_bytes: u32, s: &str) -> Self {
        let mut end = s.len().min(255);
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        Self {
            kind,
            flags,
            size_bytes,
            name: String::from(&s[..end]),
        }
    }

    pub fn name_str(&self) -> &str {
        &self.name
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum VfsShellOp {
    None,
    ListDir,
    ListDesktopDir,
    ListDirTerm,
    ChangeDirTerm,
    ReadFile,
    ReadFileTerm,
    OpenFileViewer,
    MakeDir,
    WriteFile,
    Remove,
    PkgListTerm,
    PkgAvailTerm,
    PkgInstallTerm,
    PkgFetchTerm,
    PkgRemoveTerm,
    VfsStatTerm,
    VfsCrashTerm,
    NetStatTerm,
    NetPingTerm,
    NetDnsTerm,
    NetCrashTerm,
    NetDhcpTerm,
    NetHttpGetTerm,
    NetCapsTerm,
    NetGrantTerm,
    NetRevokeTerm,
    GpuStatTerm,
    GpuCrashTerm,
    VfsCapsTerm,
    VfsGrantTerm,
    VfsRevokeTerm,
    OpenAppTerm,
    ImeTerm,
    KmsStatTerm,
    KmsCrashTerm,
    KmsCmdTerm,
    IdentityCmdTerm,
    CloudSyncCmdTerm,
    RemovableCmdTerm,
    LegacyLinkCmdTerm,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VfsShellRequest {
    pub op: VfsShellOp,
    pub from_terminal: bool,
    pub path: String,
    pub data: Vec<u8>,
}

impl VfsShellRequest {
    pub const fn empty() -> Self {
        Self {
            op: VfsShellOp::None,
            from_terminal: false,
            path: String::new(),
            data: Vec::new(),
        }
    }

    pub fn new(op: VfsShellOp, p: &str, d: &[u8]) -> Self {
        let mut pend = p.len().min(MAX_TERM_VFS_PATH);
        while pend > 0 && !p.is_char_boundary(pend) {
            pend -= 1;
        }
        let dlen = d.len().min(MAX_TERM_PREVIEW_BYTES);
        Self {
            op,
            from_terminal: false,
            path: String::from(&p[..pend]),
            data: d[..dlen].to_vec(),
        }
    }

    pub fn from_terminal(op: VfsShellOp, p: &str, d: &[u8]) -> Self {
        let mut req = Self::new(op, p, d);
        req.from_terminal = true;
        req
    }

    pub fn path_str(&self) -> &str {
        if self.path.is_empty() {
            "/"
        } else {
            &self.path
        }
    }

    pub fn data_bytes(&self) -> &[u8] {
        &self.data
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TerminalKeyOutcome {
    Ignored,
    Redraw,
    RedrawAndSyncDisk,
    RedrawAndReboot,
    RedrawAndShutdown,
}

/// 終端機執行系統與 VFS 查詢指令時所讀取之即時核心狀態快照
/// 純整數 Hinnant 曆法：將 UNIX 秒數加上時區偏移（分鐘）轉為 `(年, 月, 日, 時, 分, 秒, 星期0=日)`
#[inline]
pub const fn unix_secs_to_local_parts(unix_secs: u64, tz_offset_min: i16) -> (u16, u8, u8, u8, u8, u8, u8) {
    let shifted = (unix_secs as i64) + (tz_offset_min as i64) * 60;
    let clamped = if shifted < 0 { 0u64 } else { shifted as u64 };
    let sod = clamped % 86_400;
    let days_since_epoch = clamped / 86_400;
    let z = (days_since_epoch as i64) + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = (y + if m <= 2 { 1 } else { 0 }) as u16;
    let weekday = ((days_since_epoch + 4) % 7) as u8;
    (
        year,
        m as u8,
        d as u8,
        (sod / 3_600) as u8,
        ((sod % 3_600) / 60) as u8,
        (sod % 60) as u8,
        weekday,
    )
}

#[derive(Copy, Clone, Debug)]

pub struct TerminalRuntimeView {
    pub telemetry: ShellSystemTelemetry,
    pub lang_profile: LanguageProfile,
    pub input_method: InputMethodId,
    pub perf_tier: HardwarePerfTier,
    pub vfx: VisualEffectsConfig,
    pub disk_sectors: u64,
    pub disk_generation: u64,
    pub disk_sync_count: u32,
    pub live_vfs_active: bool,
    pub fs_generation: u64,
    pub cow_vfs_epoch: u64,
    pub mdm_locked: bool,
    pub mdm_policy_seq: u64,
    pub gpu_active: bool,
    pub gpu_width: u32,
    pub gpu_height: u32,
    pub gpu_extents: u16,
    pub gpu_flushed_rects: u64,
    pub wall_clock_unix_secs: u64,
    pub tz_offset_min: i16,
}

impl Default for TerminalRuntimeView {
    fn default() -> Self {
        Self {
            telemetry: ShellSystemTelemetry::default(),
            lang_profile: LanguageProfile::default(),
            input_method: InputMethodId::Quick,
            perf_tier: HardwarePerfTier::CoreSoloOrAbove,
            vfx: VisualEffectsConfig::core_solo_full(),
            disk_sectors: 0,
            disk_generation: 0,
            disk_sync_count: 0,
            live_vfs_active: false,
            fs_generation: 0,
            cow_vfs_epoch: 1,
            mdm_locked: false,
            mdm_policy_seq: 0,
            gpu_active: false,
            gpu_width: 0,
            gpu_height: 0,
            gpu_extents: 0,
            gpu_flushed_rects: 0,
            wall_clock_unix_secs: 0,
            tz_offset_min: 480,
        }
    }
}

/// 動態配置 UTF-8 安全輸出列（防 OOM 上限由 `MAX_LINE_BYTES` / `DynamicQuotaBudget` 保護）
#[derive(Clone, Debug)]
pub struct TermLine {
    pub tone: TermLineTone,
    text: String,
}

impl TermLine {
    pub const fn empty() -> Self {
        Self {
            tone: TermLineTone::Normal,
            text: String::new(),
        }
    }

    pub const fn with_tone(tone: TermLineTone) -> Self {
        Self {
            tone,
            text: String::new(),
        }
    }

    pub fn as_str(&self) -> &str {
        &self.text
    }

    pub fn push_str_trunc(&mut self, s: &str) {
        self.push_str_capped(s, MAX_LINE_BYTES);
    }

    pub fn push_str_capped(&mut self, s: &str, max_bytes: usize) {
        let avail = max_bytes.saturating_sub(self.text.len());
        if avail == 0 || s.is_empty() {
            return;
        }
        let mut take = s.len().min(avail);
        while take > 0 && !s.is_char_boundary(take) {
            take -= 1;
        }
        if take > 0 {
            self.text.push_str(&s[..take]);
        }
    }

    pub fn truncate_bytes(&mut self, max_bytes: usize) {
        if self.text.len() > max_bytes {
            let mut end = max_bytes;
            while end > 0 && !self.text.is_char_boundary(end) {
                end -= 1;
            }
            self.text.truncate(end);
        }
    }
}

impl Write for TermLine {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.push_str_trunc(s);
        Ok(())
    }
}

#[derive(Clone, Debug)]
struct TmpVfsFile {
    name: String,
    data: String,
}

impl TmpVfsFile {
    fn name_str(&self) -> &str {
        &self.name
    }
}

/// 內建終端機完整狀態機（動態滾動緩衝、即時編輯列、雙 Shift 解碼、歷史紀錄與 `/tmp` 暫存 VFS）
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum SecretPromptMode {
    None,
    DevModeEnable,
}

#[derive(Clone)]
pub struct TerminalState {
    lines: VecDeque<TermLine>,
    max_lines: usize,
    max_line_bytes: usize,
    max_input_bytes: usize,
    max_history: usize,
    scroll_back_rows: usize,
    input: String,
    left_shift: bool,
    right_shift: bool,
    history: VecDeque<String>,
    history_cursor: Option<usize>,
    tmp_files: Vec<TmpVfsFile>,
    cwd: String,
    pending_vfs_req: Option<VfsShellRequest>,
    pending_crash_test: Option<u8>,
    pending_recovery_reboot: bool,
    pending_hard_reboot: bool,
    secret_mode: SecretPromptMode,
    secret_buf: [u8; 48],
    secret_len: usize,
    secret_mask: [u8; 48],
}

impl Default for TerminalState {
    fn default() -> Self {
        Self::new()
    }
}

const BUILTIN_CMDS: [&str; 72] = [
    "help", "sessions", "snapshot", "sys-heal", "cloud-backup", "cloud-restore", "dev-mode", "devmode", "logout", "uname", "sysinfo", "gpu", "gpu-stat", "gpu-crash", "kms-stat", "kms-crash", "kms-cipher", "kms-lock", "kms-unlock", "kms-slot", "kms-rotate", "whoami", "users", "useradd", "passwd", "login", "liberate-id", "vfs-caps", "vfs-grant", "vfs-revoke", "open", "run", "ime", "locale", "security", "disk", "df", "volumes", "eject", "pwd", "cd", "mkdir", "ls", "cat", "write", "rm", "sync", "vfs-stat", "vfs-crash", "vfs", "net-stat", "dhcp", "ping", "dns", "http-get", "dial", "hangup", "ppp-stat", "irda-scan", "irda-send", "irda-recv", "net-caps", "net-grant", "net-revoke", "net-crash", "net",
    "echo", "clear",
    "date", "reboot", "poweroff", "crash-test",
];

impl TerminalState {
    pub fn new() -> Self {
        let budget = DynamicQuotaBudget::default();
        let mut st = Self {
            lines: VecDeque::new(),
            max_lines: budget.terminal_scrollback_lines,
            max_line_bytes: budget.terminal_line_max_bytes,
            max_input_bytes: budget.terminal_input_max_bytes,
            max_history: budget.terminal_history_entries,
            scroll_back_rows: 0,
            input: String::new(),
            left_shift: false,
            right_shift: false,
            history: VecDeque::new(),
            history_cursor: None,
            tmp_files: Vec::new(),
            cwd: String::from("/"),
            pending_vfs_req: None,
            pending_crash_test: None,
            pending_recovery_reboot: false,
            pending_hard_reboot: false,
            secret_mode: SecretPromptMode::None,
            secret_buf: [0u8; 48],
            secret_len: 0,
            secret_mask: [b'*'; 48],
        };
        st.push_text(TermLineTone::Accent, "Liberate Interactive Shell (LB Kernel)");
        st.push_text(
            TermLineTone::Muted,
            "Type 'help' for commands, Tab to autocomplete, Up/Down for history.",
        );
        st
    }

    pub fn apply_quota_budget(&mut self, budget: DynamicQuotaBudget) {
        self.max_lines = budget.terminal_scrollback_lines.max(64);
        self.max_line_bytes = budget.terminal_line_max_bytes.max(1024);
        self.max_input_bytes = budget.terminal_input_max_bytes.max(1024);
        self.max_history = budget.terminal_history_entries.max(16);
        while self.lines.len() > self.max_lines {
            self.lines.pop_front();
        }
        while self.history.len() > self.max_history {
            self.history.pop_front();
        }
    }

    #[inline]
    pub fn scroll_back_rows(&self) -> usize {
        self.scroll_back_rows
    }

    pub fn set_scroll_back_rows(&mut self, rows: usize) {
        self.scroll_back_rows = rows;
    }

    /// 關閉終端機視窗後徹底重設本次工作階段（清空歷史輸出、輸入列與工作目錄）
    pub fn reset_session(&mut self) {
        let (ml, mlb, mib, mh) = (
            self.max_lines,
            self.max_line_bytes,
            self.max_input_bytes,
            self.max_history,
        );
        *self = Self::new();
        self.max_lines = ml;
        self.max_line_bytes = mlb;
        self.max_input_bytes = mib;
        self.max_history = mh;
    }

    pub fn cwd_str(&self) -> &str {
        if self.cwd.is_empty() {
            "/"
        } else {
            &self.cwd
        }
    }

    pub fn set_cwd(&mut self, p: &str) {
        let mut norm = alloc::vec![0u8; MAX_TERM_VFS_PATH];
        let n = services_vfs_server::normalize_path("/", p, &mut norm).unwrap_or(1);
        let s = core::str::from_utf8(&norm[..n]).unwrap_or("/");
        self.cwd.clear();
        self.cwd.push_str(s);
    }

    #[inline]
    pub fn take_pending_crash_test(&mut self) -> Option<u8> {
        self.pending_crash_test.take()
    }

    #[inline]
    pub fn take_pending_recovery_reboot(&mut self) -> bool {
        let v = self.pending_recovery_reboot;
        self.pending_recovery_reboot = false;
        v
    }

    #[inline]
    pub fn take_pending_hard_reboot(&mut self) -> bool {
        let v = self.pending_hard_reboot;
        self.pending_hard_reboot = false;
        v
    }

    pub fn take_pending_vfs_request(&mut self) -> Option<VfsShellRequest> {
        self.pending_vfs_req.take()
    }

    pub fn resolve_cmd_path(&self, raw: &str, out: &mut [u8; MAX_TERM_VFS_PATH]) -> usize {
        let trimmed = raw.trim();
        let target = if trimmed.is_empty() { "." } else { trimmed };
        services_vfs_server::normalize_path(self.cwd_str(), target, out).unwrap_or_else(|_| {
            out[0] = b'/';
            1
        })
    }

    pub fn line_count(&self) -> usize {
        self.lines.len()
    }

    pub fn line(&self, idx: usize) -> Option<&TermLine> {
        self.lines.get(idx)
    }

    pub fn input_str(&self) -> &str {
        &self.input
    }

    pub fn is_secret_prompt_active(&self) -> bool {
        self.secret_mode != SecretPromptMode::None
    }

    pub fn prompt_prefix(&self) -> &'static str {
        match self.secret_mode {
            SecretPromptMode::None => "lb@liberate:~$ ",
            SecretPromptMode::DevModeEnable => "Password: ",
        }
    }

    /// 供介面繪製使用之當前輸入字串（密碼輸入模式下僅回傳遮罩 `*`，絕不回顯明文）
    pub fn display_input_str(&self) -> &str {
        match self.secret_mode {
            SecretPromptMode::None => self.input_str(),
            SecretPromptMode::DevModeEnable => {
                let n = self.secret_len.min(self.secret_mask.len());
                core::str::from_utf8(&self.secret_mask[..n]).unwrap_or("")
            }
        }
    }

    fn scrub_secret_buf(&mut self) {
        for b in self.secret_buf.iter_mut() {
            *b = core::hint::black_box(0u8);
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        self.secret_len = 0;
    }

    pub fn clear_output(&mut self) {
        self.lines.clear();
        self.scroll_back_rows = 0;
    }

    pub fn clear_input(&mut self) -> bool {
        if self.input.is_empty() {
            return false;
        }
        self.input.clear();
        self.history_cursor = None;
        self.scroll_back_rows = 0;
        true
    }

    /// 將系統剪貼簿純文字貼入終端機當前輸入列（支援 UTF-8 並過濾控制字元）
    pub fn paste_str(&mut self, text: &str) -> usize {
        let mut added = 0usize;
        for ch in text.chars() {
            if ch == '\r' || ch == '\n' {
                if added > 0 && !self.input.ends_with(' ') && self.input.len() + 1 <= self.max_input_bytes {
                    self.input.push(' ');
                    added += 1;
                }
                continue;
            }
            if !ch.is_control() {
                let clen = ch.len_utf8();
                if self.input.len() + clen > self.max_input_bytes {
                    break;
                }
                self.input.push(ch);
                added += clen;
            }
        }
        if added > 0 {
            self.history_cursor = None;
            self.scroll_back_rows = 0;
        }
        added
    }

    pub fn last_line_str(&self) -> &str {
        self.lines.back().map(|l| l.as_str()).unwrap_or("")
    }

    pub fn push_line(&mut self, mut line: TermLine) {
        line.truncate_bytes(self.max_line_bytes);
        while self.lines.len() >= self.max_lines {
            self.lines.pop_front();
        }
        self.lines.push_back(line);
    }

    pub fn push_text(&mut self, tone: TermLineTone, text: &str) {
        let mut line = TermLine::with_tone(tone);
        line.push_str_capped(text, self.max_line_bytes);
        self.push_line(line);
    }

    fn record_history(&mut self) {
        if self.input.is_empty() {
            return;
        }
        // 避免連續重複紀錄相同指令
        if let Some(last) = self.history.back() {
            if last.as_str() == self.input.as_str() {
                return;
            }
        }
        while self.history.len() >= self.max_history {
            self.history.pop_front();
        }
        self.history.push_back(self.input.clone());
    }

    fn load_history_slot(&mut self, idx: usize) {
        if let Some(slot) = self.history.get(idx) {
            self.input.clear();
            self.input.push_str(slot);
        }
    }

    fn try_tab_complete(&mut self) -> bool {
        if self.input.is_empty() || self.input.contains(' ') {
            return false;
        }
        let prefix = self.input.as_str();
        let mut matched: Option<&str> = None;
        for &cmd in &BUILTIN_CMDS {
            if cmd.starts_with(prefix) {
                if matched.is_some() {
                    return false; // 多於一個候選，不強行猜測
                }
                matched = Some(cmd);
            }
        }
        if let Some(full) = matched {
            self.input.clear();
            self.input.push_str(full);
            self.scroll_back_rows = 0;
            return true;
        }
        false
    }

    /// 處理單次來自 VirtIO-Keyboard 之 Linux Evdev 按鍵事件
    pub fn handle_key_input(
        &mut self,
        keycode: u16,
        modifiers: u8,
        pressed: bool,
        ctx: &TerminalRuntimeView,
    ) -> TerminalKeyOutcome {
        match keycode {
            KEY_LEFTSHIFT => {
                self.left_shift = pressed;
                return TerminalKeyOutcome::Ignored;
            }
            KEY_RIGHTSHIFT => {
                self.right_shift = pressed;
                return TerminalKeyOutcome::Ignored;
            }
            _ => {}
        }

        if !pressed {
            return TerminalKeyOutcome::Ignored;
        }

        if self.secret_mode != SecretPromptMode::None {
            let shift = self.left_shift || self.right_shift || (modifiers & 0x01) != 0;
            return match keycode {
                KEY_ENTER | KEY_KPENTER => {
                    let slen = self.secret_len.min(self.secret_buf.len());
                    let mut masked = TermLine::with_tone(TermLineTone::Muted);
                    let _ = core::fmt::Write::write_str(&mut masked, "Password: ");
                    for _ in 0..slen {
                        let _ = core::fmt::Write::write_str(&mut masked, "*");
                    }
                    self.push_line(masked);
                    self.pending_vfs_req = Some(VfsShellRequest::from_terminal(
                        VfsShellOp::IdentityCmdTerm,
                        "dev-mode-enable",
                        &self.secret_buf[..slen],
                    ));
                    self.scrub_secret_buf();
                    self.secret_mode = SecretPromptMode::None;
                    TerminalKeyOutcome::Redraw
                }
                KEY_BACKSPACE => {
                    if self.secret_len > 0 {
                        self.secret_len -= 1;
                        self.secret_buf[self.secret_len] = core::hint::black_box(0u8);
                        TerminalKeyOutcome::Redraw
                    } else {
                        TerminalKeyOutcome::Ignored
                    }
                }
                KEY_ESC => {
                    self.scrub_secret_buf();
                    self.secret_mode = SecretPromptMode::None;
                    self.push_text(TermLineTone::Muted, "[dev-mode] Password prompt cancelled.");
                    TerminalKeyOutcome::Redraw
                }
                _ => {
                    if let Some(ch) = evdev_to_ascii(keycode, shift) {
                        if (0x20..=0x7E).contains(&ch) && self.secret_len < self.secret_buf.len() {
                            self.secret_buf[self.secret_len] = ch;
                            self.secret_len += 1;
                            return TerminalKeyOutcome::Redraw;
                        }
                    }
                    TerminalKeyOutcome::Ignored
                }
            };
        }

        match keycode {
            KEY_ENTER | KEY_KPENTER => self.execute_current_input(ctx),
            KEY_PAGE_UP => {
                let cap = self.lines.len().saturating_mul(8).max(64);
                let next = self.scroll_back_rows.saturating_add(6).min(cap);
                if next != self.scroll_back_rows {
                    self.scroll_back_rows = next;
                    TerminalKeyOutcome::Redraw
                } else {
                    TerminalKeyOutcome::Ignored
                }
            }
            KEY_PAGE_DOWN => {
                if self.scroll_back_rows > 0 {
                    self.scroll_back_rows = self.scroll_back_rows.saturating_sub(6);
                    TerminalKeyOutcome::Redraw
                } else {
                    TerminalKeyOutcome::Ignored
                }
            }
            KEY_BACKSPACE => {
                if self.input.pop().is_some() {
                    self.history_cursor = None;
                    self.scroll_back_rows = 0;
                    TerminalKeyOutcome::Redraw
                } else {
                    TerminalKeyOutcome::Ignored
                }
            }
            KEY_ESC => {
                if !self.input.is_empty() {
                    self.input.clear();
                    self.history_cursor = None;
                    self.scroll_back_rows = 0;
                    TerminalKeyOutcome::Redraw
                } else if self.scroll_back_rows > 0 {
                    self.scroll_back_rows = 0;
                    TerminalKeyOutcome::Redraw
                } else {
                    TerminalKeyOutcome::Ignored
                }
            }
            KEY_TAB => {
                if self.try_tab_complete() {
                    TerminalKeyOutcome::Redraw
                } else {
                    TerminalKeyOutcome::Ignored
                }
            }
            KEY_UP => {
                if self.history.is_empty() {
                    return TerminalKeyOutcome::Ignored;
                }
                let next_idx = match self.history_cursor {
                    None => self.history.len() - 1,
                    Some(cur) => cur.saturating_sub(1),
                };
                self.history_cursor = Some(next_idx);
                self.load_history_slot(next_idx);
                self.scroll_back_rows = 0;
                TerminalKeyOutcome::Redraw
            }
            KEY_DOWN => {
                let Some(cur) = self.history_cursor else {
                    return TerminalKeyOutcome::Ignored;
                };
                if cur + 1 < self.history.len() {
                    let next_idx = cur + 1;
                    self.history_cursor = Some(next_idx);
                    self.load_history_slot(next_idx);
                } else {
                    self.history_cursor = None;
                    self.input.clear();
                }
                self.scroll_back_rows = 0;
                TerminalKeyOutcome::Redraw
            }
            _ => {
                let shift = self.left_shift || self.right_shift || ((modifiers & 0x01) != 0);
                if let Some(ch) = evdev_to_ascii(keycode, shift) {
                    if self.input.len() < self.max_input_bytes {
                        self.input.push(ch as char);
                        self.history_cursor = None;
                        self.scroll_back_rows = 0;
                        return TerminalKeyOutcome::Redraw;
                    }
                }
                TerminalKeyOutcome::Ignored
            }
        }
    }

    /// 執行當前輸入緩衝區內之指令（供 `KEY_ENTER` 與 `NavAction::Confirm` 共用）
    pub fn execute_current_input(&mut self, ctx: &TerminalRuntimeView) -> TerminalKeyOutcome {
        self.record_history();
        let raw = core::mem::take(&mut self.input);
        self.history_cursor = None;
        self.scroll_back_rows = 0;

        let trimmed = raw.trim();

        let mut prompt_line = TermLine::with_tone(TermLineTone::Prompt);
        let _ = write!(prompt_line, "lb@liberate:~$ {}", trimmed);
        self.push_line(prompt_line);

        if trimmed.is_empty() {
            return TerminalKeyOutcome::Redraw;
        }

        let (cmd, rest) = split_first_word(trimmed);
        match cmd {
            "help" | "?" => {
                self.push_text(
                    TermLineTone::Accent,
                    "System: uname | sysinfo | gpu | date | disk | sync | reboot | poweroff",
                );
                self.push_text(
                    TermLineTone::Normal,
                    "LBFS  : ls [dir] | cd <dir> | pwd | cat <path> | mkdir <dir> | write <path> <text> | rm <path> | df",
                );
                self.push_text(
                    TermLineTone::Normal,
                    "Pkg   : pkg list | pkg avail | pkg install <file.lbp> | pkg remove <pkg_id>",
                );
                self.push_text(
                    TermLineTone::Normal,
                    "VFSd  : vfs-stat | vfs-crash (user-space vfsd IPC & #PF self-heal)",
                );
                self.push_text(
                    TermLineTone::Normal,
                    "Net   : net-stat | dhcp [renew] | ping <ip> | dns <domain> | http-get <url> | net-crash",
                );
                self.push_text(
                    TermLineTone::Normal,
                    "GPUd  : gpu-stat | gpu-crash (user-space sys-gpud IPC & #PF self-heal)",
                );
                self.push_text(
                    TermLineTone::Normal,
                    "KMSd  : kms-stat | kms-cipher <aes|chacha|0x8000> | kms-lock | kms-crash",
                );
                self.push_text(
                    TermLineTone::Normal,
                    "Auth  : whoami | users | useradd <user> [pw] | passwd | login | liberate-id",
                );
                self.push_text(TermLineTone::Muted, "Shell : echo <text> | clear | help");
                TerminalKeyOutcome::Redraw
            }
            "clear" | "cls" => {
                self.clear_output();
                TerminalKeyOutcome::Redraw
            }
            "ver" => {
                self.push_text(
                    TermLineTone::Accent,
                    alloc::format!("{} {} ({} {}) | {}", abi::branding::OS_NAME, abi::branding::OS_VERSION, abi::branding::KERNEL_NAME, abi::branding::KERNEL_VERSION, abi::branding::COPYRIGHT_NOTICE_ASCII).as_str(),
                );
                TerminalKeyOutcome::Redraw
            }
            "uname" => {
                let mut l = TermLine::with_tone(TermLineTone::Normal);
                if rest == "-a" || rest.is_empty() {
                    let _ = write!(
                        l,
                        "Liberate {} {} [{}]",
                        ctx.telemetry.arch_name,
                        ctx.telemetry.firmware_name,
                        ctx.telemetry.backend_tier.label()
                    );
                } else {
                    let _ = write!(l, "Liberate {}", ctx.telemetry.arch_name);
                }
                self.push_line(l);
                TerminalKeyOutcome::Redraw
            }
            "sysinfo" | "free" => {
                let tier_name = match ctx.perf_tier {
                    HardwarePerfTier::CoreSoloOrAbove => "Ultra",
                    HardwarePerfTier::Pentium3Class => "Entry",
                    HardwarePerfTier::EmbeddedMinimal => "Classic",
                };
                let mut l1 = TermLine::with_tone(TermLineTone::Normal);
                let _ = write!(
                    l1,
                    "Arch: {} | RAM: {} MiB | Tier: {}",
                    ctx.telemetry.arch_name, ctx.telemetry.usable_ram_mib, tier_name
                );
                self.push_line(l1);

                let mut l2 = TermLine::with_tone(TermLineTone::Muted);
                let _ = write!(
                    l2,
                    "VFX: anim={} glass={} jelly={} shadow={}",
                    on_off(ctx.vfx.animations),
                    on_off(ctx.vfx.translucency),
                    on_off(ctx.vfx.hover_jelly),
                    on_off(ctx.vfx.ambient_shadows),
                );
                self.push_line(l2);
                TerminalKeyOutcome::Redraw
            }
            "locale" | "lang" => {
                let loc_b = ctx.lang_profile.written.to_locale_bytes();
                let dia_b = ctx.lang_profile.dialect.to_dialect_bytes();
                let mut l1 = TermLine::with_tone(TermLineTone::Normal);
                let _ = write!(
                    l1,
                    "UI: {} | Dialect: {}",
                    wire_tag_str(&loc_b),
                    wire_tag_str(&dia_b),
                );
                self.push_line(l1);
                let mut l2 = TermLine::with_tone(TermLineTone::Muted);
                let _ = write!(
                    l2,
                    "IME: {} | Voice->StdText: {}",
                    ctx.input_method.display_name(),
                    on_off(ctx.lang_profile.dictate_to_standard_written),
                );
                self.push_line(l2);
                TerminalKeyOutcome::Redraw
            }
            "security" | "iommu" => {
                let mut l1 = TermLine::with_tone(TermLineTone::Normal);
                let _ = write!(
                    l1,
                    "IOMMU: {} | Units: {} | DMA-Prot: {}",
                    ctx.telemetry.iommu_mode_name,
                    ctx.telemetry.iommu_units,
                    ctx.telemetry.protected_dma_regions,
                );
                self.push_line(l1);
                let mut l2 = TermLine::with_tone(TermLineTone::Muted);
                let _ = write!(
                    l2,
                    "MDM Lock: {} | PolicySeq: {} | CoW Epoch: {}",
                    on_off(ctx.mdm_locked),
                    ctx.mdm_policy_seq,
                    ctx.cow_vfs_epoch,
                );
                self.push_line(l2);
                TerminalKeyOutcome::Redraw
            }
            "gpu" => {
                if ctx.gpu_active {
                    let mut l1 = TermLine::with_tone(TermLineTone::Accent);
                    let _ = write!(
                        l1,
                        "VirtIO-GPU 2D: active ({}x{} BGRX) | SG Extents: {}",
                        ctx.gpu_width, ctx.gpu_height, ctx.gpu_extents
                    );
                    self.push_line(l1);
                    let mut l2 = TermLine::with_tone(TermLineTone::Muted);
                    let _ = write!(
                        l2,
                        "Pipeline: DirtyRect TRANSFER_2D + FLUSH | Flushes: {}",
                        ctx.gpu_flushed_rects
                    );
                    self.push_line(l2);
                } else {
                    self.push_text(
                        TermLineTone::Muted,
                        "VirtIO-GPU 2D: inactive (Software VBE/GOP WC scanline)",
                    );
                }
                TerminalKeyOutcome::Redraw
            }
            "date" => {
                let mut l = TermLine::with_tone(TermLineTone::Accent);
                if ctx.wall_clock_unix_secs > 0 {
                    let (yr, mo, dy, hr, mn, sc, _) =
                        unix_secs_to_local_parts(ctx.wall_clock_unix_secs, ctx.tz_offset_min);
                    let tz_h = ctx.tz_offset_min / 60;
                    let sign = if tz_h >= 0 { '+' } else { '-' };
                    let _ = write!(
                        l,
                        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} (UTC{}{})",
                        yr,
                        mo,
                        dy,
                        hr,
                        mn,
                        sc,
                        sign,
                        tz_h.abs()
                    );
                } else {
                    let _ = write!(l, "RTC unavailable (monotonic uptime mode)");
                }
                self.push_line(l);
                TerminalKeyOutcome::Redraw
            }
            "reboot" => {
                let arg = rest.trim();
                if matches!(arg, "recovery" | "setup" | "repair") {
                    self.push_text(
                        TermLineTone::Accent,
                        "Restarting into Liberate Setup & Repair (flushing disk)...",
                    );
                    self.pending_recovery_reboot = true;
                } else if matches!(arg, "--hard" | "-f" | "firmware") {
                    self.push_text(
                        TermLineTone::Accent,
                        "Requesting hardware cold reset (flushing disk)...",
                    );
                    self.pending_hard_reboot = true;
                } else {
                    self.push_text(TermLineTone::Accent, "Restarting Liberate (flushing disk)...");
                }
                TerminalKeyOutcome::RedrawAndReboot
            }
            "poweroff" | "shutdown" => {
                self.push_text(TermLineTone::Accent, "Shutting down Liberate (flushing disk)...");
                TerminalKeyOutcome::RedrawAndShutdown
            }
            "crash-test" => {
                match rest.trim() {
                    "" | "sw" | "software" => {
                        self.push_text(TermLineTone::Error, "Triggering software fault crash screen...");
                        self.pending_crash_test = Some(0);
                    }
                    "hw" | "hardware" | "unknown" => {
                        self.push_text(TermLineTone::Error, "Triggering hardware/unknown fault crash screen...");
                        self.pending_crash_test = Some(1);
                    }
                    "nolog" | "hw-nolog" => {
                        self.push_text(TermLineTone::Error, "Triggering fault crash screen (log unavailable)...");
                        self.pending_crash_test = Some(2);
                    }
                    _ => {
                        self.push_text(TermLineTone::Normal, "Usage: crash-test [sw | hw | nolog]");
                    }
                }
                TerminalKeyOutcome::Redraw
            }
            "disk" => {
                let mut l1 = TermLine::with_tone(TermLineTone::Normal);
                if ctx.disk_sectors == 0 {
                    let _ = write!(l1, "VirtIO-Blk: not attached (RAM-only session)");
                } else {
                    let kib = ctx.disk_sectors / 2;
                    let _ = write!(
                        l1,
                        "VirtIO-Blk: {} sectors ({} KiB) | A/B Gen: {}",
                        ctx.disk_sectors, kib, ctx.disk_generation
                    );
                }
                self.push_line(l1);
                let mut l2 = TermLine::with_tone(TermLineTone::Muted);
                let _ = write!(
                    l2,
                    "Cipher: ChaCha20+BLAKE2s-256 | Flushes: {}",
                    ctx.disk_sync_count
                );
                self.push_line(l2);
                TerminalKeyOutcome::Redraw
            }
            "sync" => {
                if ctx.disk_sectors == 0 {
                    self.push_text(TermLineTone::Error, "sync: no VirtIO-Blk disk attached");
                    TerminalKeyOutcome::Redraw
                } else {
                    self.push_text(
                        TermLineTone::Accent,
                        "sync: scheduling A/B encrypted CoW commit & FLUSH...",
                    );
                    TerminalKeyOutcome::RedrawAndSyncDisk
                }
            }
            "echo" => {
                self.push_text(TermLineTone::Normal, rest);
                TerminalKeyOutcome::Redraw
            }
            "pwd" => {
                let mut buf = [0u8; MAX_TERM_VFS_PATH];
                let cs = self.cwd_str().as_bytes();
                let n = cs.len().min(MAX_TERM_VFS_PATH);
                buf[..n].copy_from_slice(&cs[..n]);
                self.push_text(TermLineTone::Normal, core::str::from_utf8(&buf[..n]).unwrap_or("/"));
                TerminalKeyOutcome::Redraw
            }
            "cd" => {
                self.cmd_cd(rest, ctx);
                TerminalKeyOutcome::Redraw
            }
            "mkdir" => {
                self.cmd_mkdir(rest, ctx);
                if ctx.live_vfs_active {
                    TerminalKeyOutcome::RedrawAndSyncDisk
                } else {
                    TerminalKeyOutcome::Redraw
                }
            }
            "df" => {
                let mut l = TermLine::with_tone(TermLineTone::Normal);
                let _ = write!(
                    l,
                    "LBFSv1 sectors={} gen={} syncs={} live_mount={}",
                    ctx.disk_sectors, ctx.fs_generation, ctx.disk_sync_count, ctx.live_vfs_active
                );
                self.push_line(l);
                TerminalKeyOutcome::Redraw
            }
            "ls" => {
                self.cmd_ls(rest, ctx);
                TerminalKeyOutcome::Redraw
            }
            "cat" => {
                self.cmd_cat(rest, ctx);
                TerminalKeyOutcome::Redraw
            }
            "write" => {
                self.cmd_write(rest, ctx);
                if ctx.live_vfs_active {
                    TerminalKeyOutcome::RedrawAndSyncDisk
                } else {
                    TerminalKeyOutcome::Redraw
                }
            }
            "rm" => {
                self.cmd_rm(rest, ctx);
                if ctx.live_vfs_active {
                    TerminalKeyOutcome::RedrawAndSyncDisk
                } else {
                    TerminalKeyOutcome::Redraw
                }
            }
            "pkg" | "lbp" => {
                let mutating = self.cmd_pkg(rest, ctx);
                if mutating && ctx.live_vfs_active {
                    TerminalKeyOutcome::RedrawAndSyncDisk
                } else {
                    TerminalKeyOutcome::Redraw
                }
            }
            "vfs-stat" | "vfsd" => {
                self.queue_vfsd_diag_op(VfsShellOp::VfsStatTerm, ctx);
                TerminalKeyOutcome::Redraw
            }
            "vfs-crash" => {
                self.queue_vfsd_diag_op(VfsShellOp::VfsCrashTerm, ctx);
                TerminalKeyOutcome::Redraw
            }
            "vfs" => {
                let (sub, _) = split_first_word(rest.trim());
                match sub {
                    "" | "stat" | "status" | "info" => {
                        self.queue_vfsd_diag_op(VfsShellOp::VfsStatTerm, ctx);
                    }
                    "crash" | "fault" | "kill" => {
                        self.queue_vfsd_diag_op(VfsShellOp::VfsCrashTerm, ctx);
                    }
                    _ => {
                        self.push_text(TermLineTone::Error, "usage: vfs-stat | vfs-crash");
                    }
                }
                TerminalKeyOutcome::Redraw
            }
            "net-stat" | "netd" => {
                self.pending_vfs_req =
                    Some(VfsShellRequest::from_terminal(VfsShellOp::NetStatTerm, "/", &[]));
                TerminalKeyOutcome::Redraw
            }
            "ping" => {
                let (target, _) = split_first_word(rest.trim());
                if target.is_empty() {
                    self.push_text(
                        TermLineTone::Error,
                        "usage: ping <ipv4> (e.g. ping 10.0.2.2)",
                    );
                } else {
                    self.pending_vfs_req = Some(VfsShellRequest::from_terminal(
                        VfsShellOp::NetPingTerm,
                        target,
                        &[],
                    ));
                }
                TerminalKeyOutcome::Redraw
            }
            "dns" | "nslookup" => {
                let (domain, _) = split_first_word(rest.trim());
                if domain.is_empty() {
                    self.push_text(
                        TermLineTone::Error,
                        "usage: dns <domain> (e.g. dns liberate.os)",
                    );
                } else {
                    self.pending_vfs_req = Some(VfsShellRequest::from_terminal(
                        VfsShellOp::NetDnsTerm,
                        domain,
                        &[],
                    ));
                }
                TerminalKeyOutcome::Redraw
            }
            "dhcp" => {
                let (mode, _) = split_first_word(rest.trim());
                let arg = if mode == "renew" { "renew" } else { "acquire" };
                self.pending_vfs_req =
                    Some(VfsShellRequest::from_terminal(VfsShellOp::NetDhcpTerm, arg, &[]));
                TerminalKeyOutcome::Redraw
            }
            "http-get" | "http" => {
                let (url, _) = split_first_word(rest.trim());
                if url.is_empty() {
                    self.push_text(
                        TermLineTone::Error,
                        "usage: http-get <http://host[:port]/path>",
                    );
                } else if url.len() > MAX_TERM_PREVIEW_BYTES {
                    self.push_text(
                        TermLineTone::Error,
                        "http-get: URL too long (max 512 bytes)",
                    );
                } else {
                    self.pending_vfs_req = Some(VfsShellRequest::from_terminal(
                        VfsShellOp::NetHttpGetTerm,
                        "/",
                        url.as_bytes(),
                    ));
                }
                TerminalKeyOutcome::Redraw
            }
            "dial" => {
                self.pending_vfs_req = Some(VfsShellRequest::from_terminal(
                    VfsShellOp::LegacyLinkCmdTerm,
                    "dial",
                    rest.trim().as_bytes(),
                ));
                TerminalKeyOutcome::Redraw
            }
            "hangup" => {
                self.pending_vfs_req = Some(VfsShellRequest::from_terminal(
                    VfsShellOp::LegacyLinkCmdTerm,
                    "hangup",
                    &[],
                ));
                TerminalKeyOutcome::Redraw
            }
            "ppp-stat" => {
                self.pending_vfs_req = Some(VfsShellRequest::from_terminal(
                    VfsShellOp::LegacyLinkCmdTerm,
                    "ppp-stat",
                    &[],
                ));
                TerminalKeyOutcome::Redraw
            }
            "irda-scan" => {
                self.pending_vfs_req = Some(VfsShellRequest::from_terminal(
                    VfsShellOp::LegacyLinkCmdTerm,
                    "irda-scan",
                    &[],
                ));
                TerminalKeyOutcome::Redraw
            }
            "irda-send" => {
                let arg = rest.trim();
                if arg.is_empty() {
                    self.push_text(TermLineTone::Error, "usage: irda-send <vfs_path>");
                } else {
                    self.pending_vfs_req = Some(VfsShellRequest::from_terminal(
                        VfsShellOp::LegacyLinkCmdTerm,
                        "irda-send",
                        arg.as_bytes(),
                    ));
                }
                TerminalKeyOutcome::Redraw
            }
            "irda-recv" => {
                let arg = rest.trim();
                if arg.is_empty() {
                    self.push_text(TermLineTone::Error, "usage: irda-recv <remote_name> [dst_vfs_path]");
                } else {
                    self.pending_vfs_req = Some(VfsShellRequest::from_terminal(
                        VfsShellOp::LegacyLinkCmdTerm,
                        "irda-recv",
                        arg.as_bytes(),
                    ));
                }
                TerminalKeyOutcome::Redraw
            }
            "volumes" => {
                self.pending_vfs_req = Some(VfsShellRequest::from_terminal(
                    VfsShellOp::RemovableCmdTerm,
                    "volumes",
                    rest.trim().as_bytes(),
                ));
                TerminalKeyOutcome::Redraw
            }
            "eject" => {
                self.pending_vfs_req = Some(VfsShellRequest::from_terminal(
                    VfsShellOp::RemovableCmdTerm,
                    "eject",
                    rest.trim().as_bytes(),
                ));
                TerminalKeyOutcome::Redraw
            }
            "snapshot" => {
                self.pending_vfs_req = Some(VfsShellRequest::from_terminal(
                    VfsShellOp::CloudSyncCmdTerm,
                    "snapshot",
                    rest.trim().as_bytes(),
                ));
                TerminalKeyOutcome::Redraw
            }
            "sys-heal" => {
                self.pending_vfs_req = Some(VfsShellRequest::from_terminal(
                    VfsShellOp::CloudSyncCmdTerm,
                    "sys-heal",
                    rest.trim().as_bytes(),
                ));
                TerminalKeyOutcome::Redraw
            }
            "cloud-backup" => {
                self.pending_vfs_req = Some(VfsShellRequest::from_terminal(
                    VfsShellOp::CloudSyncCmdTerm,
                    "cloud-backup",
                    rest.trim().as_bytes(),
                ));
                TerminalKeyOutcome::Redraw
            }
            "cloud-restore" => {
                self.pending_vfs_req = Some(VfsShellRequest::from_terminal(
                    VfsShellOp::CloudSyncCmdTerm,
                    "cloud-restore",
                    rest.trim().as_bytes(),
                ));
                TerminalKeyOutcome::Redraw
            }
            "net-caps" => {
                self.queue_net_caps_cmd(rest);
                TerminalKeyOutcome::Redraw
            }
            "net-grant" => {
                self.queue_net_grant_cmd(rest);
                TerminalKeyOutcome::Redraw
            }
            "net-revoke" => {
                self.queue_net_revoke_cmd(rest);
                TerminalKeyOutcome::Redraw
            }
            "net-crash" => {
                self.pending_vfs_req =
                    Some(VfsShellRequest::from_terminal(VfsShellOp::NetCrashTerm, "/", &[]));
                TerminalKeyOutcome::Redraw
            }
            "gpu-stat" => {
                self.pending_vfs_req =
                    Some(VfsShellRequest::from_terminal(VfsShellOp::GpuStatTerm, "/", &[]));
                TerminalKeyOutcome::Redraw
            }
            "gpu-crash" => {
                self.pending_vfs_req =
                    Some(VfsShellRequest::from_terminal(VfsShellOp::GpuCrashTerm, "/", &[]));
                TerminalKeyOutcome::Redraw
            }
            "kms-stat" => {
                self.pending_vfs_req =
                    Some(VfsShellRequest::from_terminal(VfsShellOp::KmsStatTerm, "/", &[]));
                TerminalKeyOutcome::Redraw
            }
            "kms-crash" => {
                self.pending_vfs_req =
                    Some(VfsShellRequest::from_terminal(VfsShellOp::KmsCrashTerm, "/", &[]));
                TerminalKeyOutcome::Redraw
            }
            sub @ ("kms-cipher" | "kms-lock" | "kms-unlock" | "kms-slot" | "kms-rotate") => {
                self.pending_vfs_req = Some(VfsShellRequest::from_terminal(
                    VfsShellOp::KmsCmdTerm,
                    sub,
                    rest.trim().as_bytes(),
                ));
                TerminalKeyOutcome::Redraw
            }
            "dev-mode" | "devmode" => {
                let sub_arg = rest.trim();
                if sub_arg.eq_ignore_ascii_case("off") || sub_arg.eq_ignore_ascii_case("disable") {
                    self.pending_vfs_req = Some(VfsShellRequest::from_terminal(
                        VfsShellOp::IdentityCmdTerm,
                        "dev-mode-disable",
                        &[],
                    ));
                } else if sub_arg.eq_ignore_ascii_case("status") {
                    self.pending_vfs_req = Some(VfsShellRequest::from_terminal(
                        VfsShellOp::IdentityCmdTerm,
                        "dev-mode-status",
                        &[],
                    ));
                } else if sub_arg.is_empty()
                    || sub_arg.eq_ignore_ascii_case("on")
                    || sub_arg.eq_ignore_ascii_case("enable")
                {
                    self.scrub_secret_buf();
                    self.secret_mode = SecretPromptMode::DevModeEnable;
                    self.push_text(
                        TermLineTone::Accent,
                        "[dev-mode] Enter account password to unlock Developer Mode (Esc to cancel):",
                    );
                } else {
                    self.push_text(
                        TermLineTone::Muted,
                        "Usage: dev-mode [on|off|status] (prompts for account password)",
                    );
                }
                TerminalKeyOutcome::Redraw
            }
            sub @ ("whoami" | "users" | "sessions" | "useradd" | "passwd" | "login" | "logout" | "liberate-id") => {
                self.pending_vfs_req = Some(VfsShellRequest::from_terminal(
                    VfsShellOp::IdentityCmdTerm,
                    sub,
                    rest.trim().as_bytes(),
                ));
                TerminalKeyOutcome::Redraw
            }
            "vfs-caps" => {
                self.queue_vfs_caps_cmd(rest);
                TerminalKeyOutcome::Redraw
            }
            "vfs-grant" => {
                self.queue_vfs_grant_cmd(rest);
                TerminalKeyOutcome::Redraw
            }
            "vfs-revoke" => {
                self.queue_vfs_revoke_cmd(rest);
                TerminalKeyOutcome::Redraw
            }
            "ime" => {
                self.pending_vfs_req = Some(VfsShellRequest::from_terminal(
                    VfsShellOp::ImeTerm,
                    "",
                    rest.trim().as_bytes(),
                ));
                TerminalKeyOutcome::Redraw
            }
            "open" => {
                self.queue_open_app_cmd("note-pad", rest);
                TerminalKeyOutcome::Redraw
            }
            "run" => {
                let (app_tok, arg_rest) = split_first_word(rest.trim());
                if app_tok.is_empty() {
                    self.push_text(TermLineTone::Error, "usage: run <app_name|/apps/bin/*.elf> [file_path]");
                } else {
                    self.queue_open_app_cmd(app_tok, arg_rest);
                }
                TerminalKeyOutcome::Redraw
            }
            "net" => {
                let (sub, sub_rest) = split_first_word(rest.trim());
                match sub {
                    "" | "stat" | "status" | "info" => {
                        self.pending_vfs_req = Some(VfsShellRequest::from_terminal(
                            VfsShellOp::NetStatTerm,
                            "/",
                            &[],
                        ));
                    }
                    "ping" => {
                        let (target, _) = split_first_word(sub_rest.trim());
                        if target.is_empty() {
                            self.push_text(TermLineTone::Error, "usage: net ping <ipv4>");
                        } else {
                            self.pending_vfs_req = Some(VfsShellRequest::from_terminal(
                                VfsShellOp::NetPingTerm,
                                target,
                                &[],
                            ));
                        }
                    }
                    "dns" | "nslookup" => {
                        let (domain, _) = split_first_word(sub_rest.trim());
                        if domain.is_empty() {
                            self.push_text(TermLineTone::Error, "usage: net dns <domain>");
                        } else {
                            self.pending_vfs_req = Some(VfsShellRequest::from_terminal(
                                VfsShellOp::NetDnsTerm,
                                domain,
                                &[],
                            ));
                        }
                    }
                    "dhcp" => {
                        let (mode, _) = split_first_word(sub_rest.trim());
                        let arg = if mode == "renew" { "renew" } else { "acquire" };
                        self.pending_vfs_req = Some(VfsShellRequest::from_terminal(
                            VfsShellOp::NetDhcpTerm,
                            arg,
                            &[],
                        ));
                    }
                    "http-get" | "http" => {
                        let (url, _) = split_first_word(sub_rest.trim());
                        if url.is_empty() {
                            self.push_text(
                                TermLineTone::Error,
                                "usage: net http-get <http://host[:port]/path>",
                            );
                        } else if url.len() > MAX_TERM_PREVIEW_BYTES {
                            self.push_text(
                                TermLineTone::Error,
                                "http-get: URL too long (max 512 bytes)",
                            );
                        } else {
                            self.pending_vfs_req = Some(VfsShellRequest::from_terminal(
                                VfsShellOp::NetHttpGetTerm,
                                "/",
                                url.as_bytes(),
                            ));
                        }
                    }
                    "caps" | "cap" | "acl" => {
                        self.queue_net_caps_cmd(sub_rest);
                    }
                    "grant" | "allow" => {
                        self.queue_net_grant_cmd(sub_rest);
                    }
                    "revoke" | "deny" => {
                        self.queue_net_revoke_cmd(sub_rest);
                    }
                    "dial" => {
                        self.pending_vfs_req = Some(VfsShellRequest::from_terminal(
                            VfsShellOp::LegacyLinkCmdTerm,
                            "dial",
                            sub_rest.trim().as_bytes(),
                        ));
                    }
                    "hangup" => {
                        self.pending_vfs_req = Some(VfsShellRequest::from_terminal(
                            VfsShellOp::LegacyLinkCmdTerm,
                            "hangup",
                            &[],
                        ));
                    }
                    "ppp" => {
                        self.pending_vfs_req = Some(VfsShellRequest::from_terminal(
                            VfsShellOp::LegacyLinkCmdTerm,
                            "ppp-stat",
                            &[],
                        ));
                    }
                    "irda" => {
                        self.pending_vfs_req = Some(VfsShellRequest::from_terminal(
                            VfsShellOp::LegacyLinkCmdTerm,
                            "irda-scan",
                            &[],
                        ));
                    }
                    "crash" | "fault" | "kill" => {
                        self.pending_vfs_req = Some(VfsShellRequest::from_terminal(
                            VfsShellOp::NetCrashTerm,
                            "/",
                            &[],
                        ));
                    }
                    _ => {
                        self.push_text(
                            TermLineTone::Error,
                            "usage: net-stat | dhcp | ping <ip> | dns <domain> | http-get <url> | net-crash",
                        );
                    }
                }
                TerminalKeyOutcome::Redraw
            }
            _ => {
                let mut err = TermLine::with_tone(TermLineTone::Error);
                let _ = write!(err, "unknown command: '{}' (try 'help')", cmd);
                self.push_line(err);
                TerminalKeyOutcome::Redraw
            }
        }
    }


    fn queue_vfsd_diag_op(&mut self, op: VfsShellOp, ctx: &TerminalRuntimeView) {
        if ctx.live_vfs_active {
            self.pending_vfs_req = Some(VfsShellRequest::from_terminal(op, "/", &[]));
        } else {
            self.push_text(
                TermLineTone::Muted,
                "(offline VFS: mount block disk to query or fault-inject user-space vfsd)",
            );
        }
    }

    fn cmd_pkg(&mut self, args: &str, ctx: &TerminalRuntimeView) -> bool {
        let (sub, sub_rest) = split_first_word(args.trim());
        match sub {
            "list" | "ls" => {
                if ctx.live_vfs_active {
                    self.pending_vfs_req = Some(VfsShellRequest::from_terminal(
                        VfsShellOp::PkgListTerm,
                        "/apps/pkgs",
                        &[],
                    ));
                } else {
                    self.push_text(
                        TermLineTone::Muted,
                        "(offline VFS: mount LBFS disk to list installed .lbp packages)",
                    );
                }
                false
            }
            "avail" | "repo" => {
                if ctx.live_vfs_active {
                    self.pending_vfs_req = Some(VfsShellRequest::from_terminal(
                        VfsShellOp::PkgAvailTerm,
                        "/apps/pkgs",
                        &[],
                    ));
                } else {
                    self.push_text(
                        TermLineTone::Muted,
                        "(offline VFS: mount LBFS disk to browse /apps/pkgs/*.lbp)",
                    );
                }
                false
            }
            "fetch" | "pull" => self.queue_pkg_fetch(sub_rest, ctx),
            "install" | "add" => {
                let target = sub_rest.trim();
                if target.is_empty() {
                    self.push_text(
                        TermLineTone::Error,
                        "usage: pkg install <path_or_name.lbp | http://host[:port]/pkg.lbp>",
                    );
                    return false;
                }
                if (target.len() >= 7 && target.as_bytes()[..7].eq_ignore_ascii_case(b"http://"))
                    || (target.len() >= 8 && target.as_bytes()[..8].eq_ignore_ascii_case(b"https://"))
                {
                    return self.queue_pkg_fetch(target, ctx);
                }
                if !ctx.live_vfs_active {
                    self.push_text(TermLineTone::Error, "pkg install: live LBFS disk not mounted");
                    return false;
                }
                if target.contains('/') {
                    let mut norm = [0u8; MAX_TERM_VFS_PATH];
                    let n = self.resolve_cmd_path(target, &mut norm);
                    let pstr = core::str::from_utf8(&norm[..n]).unwrap_or("/");
                    self.pending_vfs_req = Some(VfsShellRequest::from_terminal(
                        VfsShellOp::PkgInstallTerm,
                        pstr,
                        &[],
                    ));
                } else {
                    self.pending_vfs_req = Some(VfsShellRequest::from_terminal(
                        VfsShellOp::PkgInstallTerm,
                        target,
                        &[],
                    ));
                }
                true
            }
            "remove" | "rm" | "uninstall" => {
                let pkg_id = sub_rest.trim();
                if pkg_id.is_empty() {
                    self.push_text(TermLineTone::Error, "usage: pkg remove <pkg_id>");
                    return false;
                }
                if !ctx.live_vfs_active {
                    self.push_text(TermLineTone::Error, "pkg remove: live LBFS disk not mounted");
                    return false;
                }
                self.pending_vfs_req = Some(VfsShellRequest::from_terminal(
                    VfsShellOp::PkgRemoveTerm,
                    pkg_id,
                    &[],
                ));
                true
            }
            _ => {
                self.push_text(
                    TermLineTone::Accent,
                    "Usage: pkg list | pkg avail | pkg install <file.lbp|http://...> | pkg fetch <http://...> [blake3] | pkg remove <pkg_id>",
                );
                false
            }
        }
    }

    fn queue_vfs_caps_cmd(&mut self, raw_args: &str) {
        let (wid_tok, extra) = split_first_word(raw_args.trim());
        if !extra.trim().is_empty() {
            self.push_text(TermLineTone::Error, "usage: vfs-caps [window_id]");
            return;
        }
        if !wid_tok.is_empty()
            && !wid_tok.eq_ignore_ascii_case("all")
            && wid_tok.parse::<u32>().is_err()
        {
            self.push_text(TermLineTone::Error, "vfs-caps: window_id must be an integer");
            return;
        }
        self.pending_vfs_req = Some(VfsShellRequest::from_terminal(
            VfsShellOp::VfsCapsTerm,
            wid_tok,
            &[],
        ));
    }

    fn queue_vfs_grant_cmd(&mut self, raw_args: &str) {
        let (wid_tok, spec_rest) = split_first_word(raw_args.trim());
        let spec = spec_rest.trim();
        if wid_tok.is_empty() || spec.is_empty() {
            self.push_text(
                TermLineTone::Error,
                "usage: vfs-grant <wid> <dir_prefix> [ro|rw]",
            );
            return;
        }
        if wid_tok.parse::<u32>().ok().filter(|&w| w > 0).is_none() {
            self.push_text(
                TermLineTone::Error,
                "vfs-grant: <wid> must be a positive window ID",
            );
            return;
        }
        self.pending_vfs_req = Some(VfsShellRequest::from_terminal(
            VfsShellOp::VfsGrantTerm,
            wid_tok,
            spec.as_bytes(),
        ));
    }

    fn queue_vfs_revoke_cmd(&mut self, raw_args: &str) {
        let (wid_tok, target_rest) = split_first_word(raw_args.trim());
        let target = target_rest.trim();
        if wid_tok.is_empty() || target.is_empty() {
            self.push_text(
                TermLineTone::Error,
                "usage: vfs-revoke <wid> <dir_prefix|all>",
            );
            return;
        }
        if wid_tok.parse::<u32>().ok().filter(|&w| w > 0).is_none() {
            self.push_text(
                TermLineTone::Error,
                "vfs-revoke: <wid> must be a positive window ID",
            );
            return;
        }
        self.pending_vfs_req = Some(VfsShellRequest::from_terminal(
            VfsShellOp::VfsRevokeTerm,
            wid_tok,
            target.as_bytes(),
        ));
    }

    fn queue_open_app_cmd(&mut self, app_name: &str, raw_path: &str) {
        let trimmed = raw_path.trim();
        if trimmed.is_empty() {
            self.pending_vfs_req = Some(VfsShellRequest::from_terminal(
                VfsShellOp::OpenAppTerm,
                "",
                app_name.as_bytes(),
            ));
        } else {
            let mut norm = [0u8; MAX_TERM_VFS_PATH];
            let n = self.resolve_cmd_path(trimmed, &mut norm);
            let pstr = core::str::from_utf8(&norm[..n]).unwrap_or("/");
            self.pending_vfs_req = Some(VfsShellRequest::from_terminal(
                VfsShellOp::OpenAppTerm,
                pstr,
                app_name.as_bytes(),
            ));
        }
    }

    fn queue_net_caps_cmd(&mut self, raw_args: &str) {
        let (wid_tok, extra) = split_first_word(raw_args.trim());
        if !extra.trim().is_empty() {
            self.push_text(TermLineTone::Error, "usage: net-caps [window_id]");
            return;
        }
        if !wid_tok.is_empty()
            && !wid_tok.eq_ignore_ascii_case("all")
            && wid_tok.parse::<u32>().is_err()
        {
            self.push_text(TermLineTone::Error, "net-caps: window_id must be an integer");
            return;
        }
        self.pending_vfs_req = Some(VfsShellRequest::from_terminal(
            VfsShellOp::NetCapsTerm,
            wid_tok,
            &[],
        ));
    }

    fn queue_net_grant_cmd(&mut self, raw_args: &str) {
        let (wid_tok, spec_rest) = split_first_word(raw_args.trim());
        let spec = spec_rest.trim();
        if wid_tok.is_empty() || spec.is_empty() {
            self.push_text(
                TermLineTone::Error,
                "usage: net-grant <wid> <ip[/prefix]|any> [port|min-max|any] [tcp,udp,dns,icmp]",
            );
            return;
        }
        if wid_tok.parse::<u32>().ok().filter(|&w| w > 0).is_none() {
            self.push_text(
                TermLineTone::Error,
                "net-grant: <wid> must be a positive window ID",
            );
            return;
        }
        if spec.len() > MAX_TERM_PREVIEW_BYTES {
            self.push_text(TermLineTone::Error, "net-grant: policy string too long");
            return;
        }
        self.pending_vfs_req = Some(VfsShellRequest::from_terminal(
            VfsShellOp::NetGrantTerm,
            wid_tok,
            spec.as_bytes(),
        ));
    }

    fn queue_net_revoke_cmd(&mut self, raw_args: &str) {
        let (wid_tok, rest) = split_first_word(raw_args.trim());
        let (target_tok, extra) = split_first_word(rest.trim());
        if wid_tok.is_empty() || !extra.trim().is_empty() {
            self.push_text(
                TermLineTone::Error,
                "usage: net-revoke <wid> [slot_index | 0xHandle | all]",
            );
            return;
        }
        if wid_tok.parse::<u32>().ok().filter(|&w| w > 0).is_none() {
            self.push_text(
                TermLineTone::Error,
                "net-revoke: <wid> must be a positive window ID",
            );
            return;
        }
        let target = if target_tok.is_empty() { "all" } else { target_tok };
        self.pending_vfs_req = Some(VfsShellRequest::from_terminal(
            VfsShellOp::NetRevokeTerm,
            wid_tok,
            target.as_bytes(),
        ));
    }

    fn queue_pkg_fetch(&mut self, raw_args: &str, ctx: &TerminalRuntimeView) -> bool {
        let (raw_url, rest) = split_first_word(raw_args.trim());
        let (arg_hash, _) = split_first_word(rest.trim());
        if raw_url.is_empty() {
            self.push_text(
                TermLineTone::Error,
                "usage: pkg fetch <http://host[:port]/app.lbp> [expected_blake3_hex]",
            );
            return false;
        }
        let (clean_url, frag_hash) = match raw_url.find("#blake3=") {
            Some(idx) => (&raw_url[..idx], &raw_url[idx + 8..]),
            None => match raw_url.find("#sha=") {
                Some(idx) => (&raw_url[..idx], &raw_url[idx + 5..]),
                None => (raw_url, ""),
            },
        };
        let is_http = clean_url.len() >= 8
            && clean_url.as_bytes()[..7].eq_ignore_ascii_case(b"http://");
        let is_https = clean_url.len() >= 9
            && clean_url.as_bytes()[..8].eq_ignore_ascii_case(b"https://");
        if !is_http && !is_https {
            self.push_text(
                TermLineTone::Error,
                "pkg fetch: URL must start with http:// or https://",
            );
            return false;
        }
        if clean_url.len() > MAX_TERM_PREVIEW_BYTES {
            self.push_text(
                TermLineTone::Error,
                "pkg fetch: URL too long (max 512 bytes)",
            );
            return false;
        }
        let pin_hash = if !arg_hash.is_empty() { arg_hash } else { frag_hash };
        if !pin_hash.is_empty()
            && (pin_hash.len() < 8
                || pin_hash.len() > 64
                || !pin_hash.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            self.push_text(
                TermLineTone::Error,
                "pkg fetch: BLAKE3 pin must be 8..64 hex characters",
            );
            return false;
        }
        if !ctx.live_vfs_active {
            self.push_text(
                TermLineTone::Error,
                "pkg fetch: live LBFS disk not mounted",
            );
            return false;
        }
        self.pending_vfs_req = Some(VfsShellRequest::from_terminal(
            VfsShellOp::PkgFetchTerm,
            pin_hash,
            clean_url.as_bytes(),
        ));
        true
    }

    fn cmd_cd(&mut self, args: &str, ctx: &TerminalRuntimeView) {
        let target = if args.trim().is_empty() { "/home" } else { args.trim() };
        let mut norm = [0u8; MAX_TERM_VFS_PATH];
        let n = self.resolve_cmd_path(target, &mut norm);
        let pstr = core::str::from_utf8(&norm[..n]).unwrap_or("/");
        if ctx.live_vfs_active {
            self.pending_vfs_req = Some(VfsShellRequest::from_terminal(VfsShellOp::ChangeDirTerm, pstr, &[]));
            return;
        }
        match pstr {
            "/" | "/apps" | "/home" | "/sys" | "/tmp" | "/etc" | "/proc" => {
                self.set_cwd(pstr);
                let mut l = TermLine::with_tone(TermLineTone::Muted);
                let _ = write!(l, "cwd -> {}", self.cwd_str());
                self.push_line(l);
            }
            _ => {
                let mut err = TermLine::with_tone(TermLineTone::Error);
                let _ = write!(err, "cd: no such directory '{}'", pstr);
                self.push_line(err);
            }
        }
    }

    fn cmd_mkdir(&mut self, args: &str, ctx: &TerminalRuntimeView) {
        let (dir_arg, _) = split_first_word(args);
        if dir_arg.is_empty() {
            self.push_text(TermLineTone::Error, "usage: mkdir <dir>");
            return;
        }
        let mut norm = [0u8; MAX_TERM_VFS_PATH];
        let n = self.resolve_cmd_path(dir_arg, &mut norm);
        let pstr = core::str::from_utf8(&norm[..n]).unwrap_or("/");
        if ctx.live_vfs_active {
            self.pending_vfs_req = Some(VfsShellRequest::from_terminal(VfsShellOp::MakeDir, pstr, &[]));
            let mut ok = TermLine::with_tone(TermLineTone::Accent);
            let _ = write!(ok, "mkdir -> {}", pstr);
            self.push_line(ok);
        } else {
            let mut ok = TermLine::with_tone(TermLineTone::Accent);
            let _ = write!(ok, "mkdir (ram) -> {}", pstr);
            self.push_line(ok);
        }
    }

    fn cmd_ls(&mut self, path: &str, ctx: &TerminalRuntimeView) {
        let mut norm = [0u8; MAX_TERM_VFS_PATH];
        let n = self.resolve_cmd_path(path, &mut norm);
        let target = core::str::from_utf8(&norm[..n]).unwrap_or("/");

        if ctx.live_vfs_active {
            self.pending_vfs_req = Some(VfsShellRequest::from_terminal(VfsShellOp::ListDirTerm, target, &[]));
            return;
        }

        match target {
            "/" => {
                self.push_text(TermLineTone::Accent, "apps/   etc/   home/   proc/   sys/   tmp/");
            }
            "/apps" => {
                self.push_text(
                    TermLineTone::Accent,
                    "files.lba   security.lba   settings.lba   terminal.lba",
                );
            }
            "/home" => {
                self.push_text(TermLineTone::Normal, "README.txt   notes.txt");
            }
            "/sys" => {
                self.push_text(TermLineTone::Normal, "os-release   mdm.state (:lockmsg)   cloud.bak (:digest)");
            }
            "/etc" => {
                self.push_text(TermLineTone::Normal, "locale.conf   visual.conf");
            }
            "/proc" => {
                self.push_text(TermLineTone::Normal, "cpuinfo   iommu   disk   gpu");
            }
            "/tmp" => {
                let mut line = TermLine::with_tone(TermLineTone::Normal);
                for (count, f) in self.tmp_files.iter().enumerate() {
                    if count > 0 {
                        line.push_str_trunc("   ");
                    }
                    line.push_str_trunc(f.name_str());
                }
                if self.tmp_files.is_empty() {
                    self.push_text(TermLineTone::Muted, "(empty -- use 'write <name> <text>')");
                } else {
                    self.push_line(line);
                }
            }
            _ => {
                let mut err = TermLine::with_tone(TermLineTone::Error);
                let _ = write!(err, "ls: no such directory '{}'", path);
                self.push_line(err);
            }
        }
    }

    fn cmd_cat(&mut self, path: &str, ctx: &TerminalRuntimeView) {
        if path.trim().is_empty() {
            self.push_text(TermLineTone::Error, "usage: cat <path> (e.g. cat /home/README.txt)");
            return;
        }
        let mut norm = [0u8; MAX_TERM_VFS_PATH];
        let n = self.resolve_cmd_path(path, &mut norm);
        let pstr = core::str::from_utf8(&norm[..n]).unwrap_or("/");

        if ctx.live_vfs_active {
            match pstr {
                "/sys/mdm.state" => {
                    let mut l = TermLine::with_tone(TermLineTone::Normal);
                    let _ = write!(
                        l,
                        "locked={} seq={} enforce=HW_VRAM_EPOCH",
                        ctx.mdm_locked, ctx.mdm_policy_seq
                    );
                    self.push_line(l);
                    return;
                }
                "/sys/cloud.bak" => {
                    let loc_b = ctx.lang_profile.written.to_locale_bytes();
                    let dia_b = ctx.lang_profile.dialect.to_dialect_bytes();
                    let mut l = TermLine::with_tone(TermLineTone::Normal);
                    let _ = write!(
                        l,
                        "cow_epoch={} disk_gen={} locale={} dialect={}",
                        ctx.cow_vfs_epoch,
                        ctx.disk_generation,
                        wire_tag_str(&loc_b),
                        wire_tag_str(&dia_b)
                    );
                    self.push_line(l);
                    return;
                }
                _ => {
                    self.pending_vfs_req = Some(VfsShellRequest::from_terminal(VfsShellOp::ReadFileTerm, pstr, &[]));
                    return;
                }
            }
        }

        match path.trim() {
            "/sys/mdm.state" | "sys/mdm.state" => {
                let mut l = TermLine::with_tone(TermLineTone::Normal);
                let _ = write!(
                    l,
                    "locked={} seq={} enforce=HW_VRAM_EPOCH",
                    ctx.mdm_locked, ctx.mdm_policy_seq
                );
                self.push_line(l);
            }
            "/sys/cloud.bak" | "sys/cloud.bak" => {
                let loc_b = ctx.lang_profile.written.to_locale_bytes();
                let dia_b = ctx.lang_profile.dialect.to_dialect_bytes();
                let mut l = TermLine::with_tone(TermLineTone::Normal);
                let _ = write!(
                    l,
                    "cow_epoch={} disk_gen={} locale={} dialect={}",
                    ctx.cow_vfs_epoch,
                    ctx.disk_generation,
                    wire_tag_str(&loc_b),
                    wire_tag_str(&dia_b)
                );
                self.push_line(l);
            }
            "/etc/locale.conf" | "etc/locale.conf" => {
                let loc_b = ctx.lang_profile.written.to_locale_bytes();
                let dia_b = ctx.lang_profile.dialect.to_dialect_bytes();
                let mut l = TermLine::with_tone(TermLineTone::Normal);
                let _ = write!(
                    l,
                    "locale={} dialect={} ime={}",
                    wire_tag_str(&loc_b),
                    wire_tag_str(&dia_b),
                    ctx.input_method.menubar_badge()
                );
                self.push_line(l);
            }
            "/etc/visual.conf" | "etc/visual.conf" => {
                let mut l = TermLine::with_tone(TermLineTone::Normal);
                let _ = write!(
                    l,
                    "animations={} translucency={} jelly={} shadows={}",
                    on_off(ctx.vfx.animations),
                    on_off(ctx.vfx.translucency),
                    on_off(ctx.vfx.hover_jelly),
                    on_off(ctx.vfx.ambient_shadows)
                );
                self.push_line(l);
            }
            "/proc/cpuinfo" | "proc/cpuinfo" => {
                let mut l = TermLine::with_tone(TermLineTone::Normal);
                let _ = write!(
                    l,
                    "arch={} ram_mib={} kernel=LB-Kernel-0.1",
                    ctx.telemetry.arch_name, ctx.telemetry.usable_ram_mib
                );
                self.push_line(l);
            }
            "/proc/iommu" | "proc/iommu" => {
                let mut l = TermLine::with_tone(TermLineTone::Normal);
                let _ = write!(
                    l,
                    "mode={} units={} dma_regions={}",
                    ctx.telemetry.iommu_mode_name,
                    ctx.telemetry.iommu_units,
                    ctx.telemetry.protected_dma_regions
                );
                self.push_line(l);
            }
            "/proc/disk" | "proc/disk" => {
                let mut l = TermLine::with_tone(TermLineTone::Normal);
                let _ = write!(
                    l,
                    "virtio_blk_sectors={} ab_gen={} syncs={}",
                    ctx.disk_sectors, ctx.disk_generation, ctx.disk_sync_count
                );
                self.push_line(l);
            }
            "/proc/gpu" | "proc/gpu" => {
                let mut l = TermLine::with_tone(TermLineTone::Normal);
                let _ = write!(
                    l,
                    "active={} mode={} {}x{} extents={} rects={}",
                    ctx.gpu_active,
                    ctx.telemetry.backend_tier.label(),
                    ctx.gpu_width,
                    ctx.gpu_height,
                    ctx.gpu_extents,
                    ctx.gpu_flushed_rects
                );
                self.push_line(l);
            }
            _ => {
                let name = strip_tmp_prefix(path.trim());
                let found_data = self
                    .tmp_files
                    .iter()
                    .find(|f| f.name_str() == name)
                    .map(|f| f.data.clone());
                if let Some(data) = found_data {
                    for tline in data.lines() {
                        self.push_text(TermLineTone::Normal, tline);
                    }
                    if data.is_empty() {
                        self.push_text(TermLineTone::Normal, "");
                    }
                } else {
                    let mut err = TermLine::with_tone(TermLineTone::Error);
                    let _ = write!(err, "cat: '{}' not found", path.trim());
                    self.push_line(err);
                }
            }
        }
    }

    fn cmd_write(&mut self, args: &str, ctx: &TerminalRuntimeView) {
        let (raw_name, content) = split_first_word(args);
        if raw_name.is_empty() {
            self.push_text(TermLineTone::Error, "usage: write <path> <text>");
            return;
        }
        if ctx.live_vfs_active {
            let mut norm = [0u8; MAX_TERM_VFS_PATH];
            let n = self.resolve_cmd_path(raw_name, &mut norm);
            let pstr = core::str::from_utf8(&norm[..n]).unwrap_or("/home/note.txt");
            self.pending_vfs_req = Some(VfsShellRequest::from_terminal(
                VfsShellOp::WriteFile,
                pstr,
                content.as_bytes(),
            ));
            let mut ok = TermLine::with_tone(TermLineTone::Accent);
            let _ = write!(ok, "lbfs write {} ({} bytes)", pstr, content.len());
            self.push_line(ok);
            return;
        }

        let name = strip_tmp_prefix(raw_name);
        if name.is_empty() || name.contains('/') || name.contains("..") {
            self.push_text(TermLineTone::Error, "usage: write <filename> <text>");
            return;
        }
        let mut ntake = name.len().min(MAX_TMP_NAME);
        while ntake > 0 && !name.is_char_boundary(ntake) {
            ntake -= 1;
        }
        let mut dtake = content.len().min(MAX_TMP_DATA);
        while dtake > 0 && !content.is_char_boundary(dtake) {
            dtake -= 1;
        }
        let clean_name = &name[..ntake];
        let clean_data = &content[..dtake];

        if let Some(existing) = self.tmp_files.iter_mut().find(|f| f.name_str() == clean_name) {
            existing.data.clear();
            existing.data.push_str(clean_data);
        } else {
            if self.tmp_files.len() >= MAX_TMP_FILES {
                self.push_text(TermLineTone::Error, "write: /tmp file quota reached");
                return;
            }
            self.tmp_files.push(TmpVfsFile {
                name: String::from(clean_name),
                data: String::from(clean_data),
            });
        }

        let mut ok = TermLine::with_tone(TermLineTone::Accent);
        let _ = write!(ok, "wrote {} bytes -> /tmp/{}", dtake, clean_name);
        self.push_line(ok);
    }

    fn cmd_rm(&mut self, args: &str, ctx: &TerminalRuntimeView) {
        let raw = args.trim();
        if raw.is_empty() {
            self.push_text(TermLineTone::Error, "usage: rm <path>");
            return;
        }
        if ctx.live_vfs_active {
            let mut norm = [0u8; MAX_TERM_VFS_PATH];
            let n = self.resolve_cmd_path(raw, &mut norm);
            let pstr = core::str::from_utf8(&norm[..n]).unwrap_or("/");
            self.pending_vfs_req = Some(VfsShellRequest::from_terminal(VfsShellOp::Remove, pstr, &[]));
            let mut ok = TermLine::with_tone(TermLineTone::Muted);
            let _ = write!(ok, "lbfs rm {}", pstr);
            self.push_line(ok);
            return;
        }

        let name = strip_tmp_prefix(raw);
        if let Some(slot) = self.tmp_files.iter().position(|f| f.name_str() == name) {
            self.tmp_files.remove(slot);
            let mut ok = TermLine::with_tone(TermLineTone::Muted);
            let _ = write!(ok, "removed /tmp/{}", name);
            self.push_line(ok);
        } else {
            let mut err = TermLine::with_tone(TermLineTone::Error);
            let _ = write!(err, "rm: '/tmp/{}' not found", name);
            self.push_line(err);
        }
    }}

fn wire_tag_str(raw: &[u8]) -> &str {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    core::str::from_utf8(&raw[..end]).unwrap_or("unknown").trim()
}

#[inline]
const fn on_off(v: bool) -> &'static str {
    if v { "on" } else { "off" }
}

fn strip_tmp_prefix(p: &str) -> &str {
    if let Some(s) = p.strip_prefix("/tmp/") {
        s
    } else if let Some(s) = p.strip_prefix("tmp/") {
        s
    } else {
        p
    }
}

fn split_first_word(s: &str) -> (&str, &str) {
    let trimmed = s.trim();
    if let Some(idx) = trimmed.find(' ') {
        (&trimmed[..idx], trimmed[idx + 1..].trim())
    } else {
        (trimmed, "")
    }
}

/// 標準美式 QWERTY Linux Evdev 鍵碼轉 ASCII（供裸機 VirtIO-Keyboard 即時打字）
pub const fn evdev_to_ascii(keycode: u16, shift: bool) -> Option<u8> {
    let ch = match (keycode, shift) {
        (2, false) => b'1', (2, true) => b'!',
        (3, false) => b'2', (3, true) => b'@',
        (4, false) => b'3', (4, true) => b'#',
        (5, false) => b'4', (5, true) => b'$',
        (6, false) => b'5', (6, true) => b'%',
        (7, false) => b'6', (7, true) => b'^',
        (8, false) => b'7', (8, true) => b'&',
        (9, false) => b'8', (9, true) => b'*',
        (10, false) => b'9', (10, true) => b'(',
        (11, false) => b'0', (11, true) => b')',
        (12, false) => b'-', (12, true) => b'_',
        (13, false) => b'=', (13, true) => b'+',

        (16, false) => b'q', (16, true) => b'Q',
        (17, false) => b'w', (17, true) => b'W',
        (18, false) => b'e', (18, true) => b'E',
        (19, false) => b'r', (19, true) => b'R',
        (20, false) => b't', (20, true) => b'T',
        (21, false) => b'y', (21, true) => b'Y',
        (22, false) => b'u', (22, true) => b'U',
        (23, false) => b'i', (23, true) => b'I',
        (24, false) => b'o', (24, true) => b'O',
        (25, false) => b'p', (25, true) => b'P',
        (26, false) => b'[', (26, true) => b'{',
        (27, false) => b']', (27, true) => b'}',

        (30, false) => b'a', (30, true) => b'A',
        (31, false) => b's', (31, true) => b'S',
        (32, false) => b'd', (32, true) => b'D',
        (33, false) => b'f', (33, true) => b'F',
        (34, false) => b'g', (34, true) => b'G',
        (35, false) => b'h', (35, true) => b'H',
        (36, false) => b'j', (36, true) => b'J',
        (37, false) => b'k', (37, true) => b'K',
        (38, false) => b'l', (38, true) => b'L',
        (39, false) => b';', (39, true) => b':',
        (40, false) => b'\'', (40, true) => b'"',
        (41, false) => b'`', (41, true) => b'~',
        (43, false) => b'\\', (43, true) => b'|',

        (44, false) => b'z', (44, true) => b'Z',
        (45, false) => b'x', (45, true) => b'X',
        (46, false) => b'c', (46, true) => b'C',
        (47, false) => b'v', (47, true) => b'V',
        (48, false) => b'b', (48, true) => b'B',
        (49, false) => b'n', (49, true) => b'N',
        (50, false) => b'm', (50, true) => b'M',
        (51, false) => b',', (51, true) => b'<',
        (52, false) => b'.', (52, true) => b'>',
        (53, false) => b'/', (53, true) => b'?',
        (KEY_SPACE, _) => b' ',
        _ => return None,
    };
    Some(ch)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn type_ascii_str(term: &mut TerminalState, s: &str, ctx: &TerminalRuntimeView) {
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
            let (kc, sh) = found.expect("ascii char should map to evdev keycode");
            if sh {
                term.handle_key_input(KEY_LEFTSHIFT, 0, true, ctx);
            }
            term.handle_key_input(kc, 0, true, ctx);
            term.handle_key_input(kc, 0, false, ctx);
            if sh {
                term.handle_key_input(KEY_LEFTSHIFT, 0, false, ctx);
            }
        }
    }

    #[test]
    fn verify_step14a1_evdev_typing_vfs_commands_history_tab_and_sync() {
        let mut ctx = TerminalRuntimeView::default();
        ctx.disk_sectors = 8192;
        ctx.disk_generation = 3;
        ctx.disk_sync_count = 2;

        let mut term = TerminalState::new();

        // 1. Tab 補全 'sy' -> 'sysinfo' 不補全（多候選），'sysi' -> 'sysinfo' 精準補全並執行
        type_ascii_str(&mut term, "sysi", &ctx);
        assert_eq!(
            term.handle_key_input(KEY_TAB, 0, true, &ctx),
            TerminalKeyOutcome::Redraw
        );
        assert_eq!(term.input_str(), "sysinfo");
        assert_eq!(
            term.handle_key_input(KEY_ENTER, 0, true, &ctx),
            TerminalKeyOutcome::Redraw
        );
        assert!(term.line(term.line_count() - 2).unwrap().as_str().contains("512 MiB"));

        // 2. 寫入 /tmp 檔案並用 Shift 大寫與符號，再用 cat 讀回與 rm 刪除
        type_ascii_str(&mut term, "write hi.txt Hello_LB!", &ctx);
        term.handle_key_input(KEY_ENTER, 0, true, &ctx);
        type_ascii_str(&mut term, "cat /tmp/hi.txt", &ctx);
        term.handle_key_input(KEY_ENTER, 0, true, &ctx);
        assert_eq!(term.line(term.line_count() - 1).unwrap().as_str(), "Hello_LB!");

        type_ascii_str(&mut term, "cat /proc/disk", &ctx);
        term.handle_key_input(KEY_ENTER, 0, true, &ctx);
        assert!(term
            .line(term.line_count() - 1)
            .unwrap()
            .as_str()
            .contains("virtio_blk_sectors=8192"));

        // 3. 上鍵歷史回溯 + Backspace 編輯 + sync 指令觸發 RedrawAndSyncDisk
        term.handle_key_input(KEY_UP, 0, true, &ctx);
        assert_eq!(term.input_str(), "cat /proc/disk");
        term.handle_key_input(KEY_ESC, 0, true, &ctx);
        assert_eq!(term.input_str(), "");

        type_ascii_str(&mut term, "syncx", &ctx);
        term.handle_key_input(KEY_BACKSPACE, 0, true, &ctx);
        assert_eq!(term.input_str(), "sync");
        assert_eq!(
            term.handle_key_input(KEY_ENTER, 0, true, &ctx),
            TerminalKeyOutcome::RedrawAndSyncDisk
        );
    }

    #[test]
    fn verify_step18a4_terminal_vfs_stat_and_crash_commands_queue_ops() {
        let mut term = TerminalState::new();
        let mut ctx = TerminalRuntimeView::default();
        ctx.live_vfs_active = true;

        let _ = term.paste_str("vfs-stat");
        let _ = term.execute_current_input(&ctx);
        let req1 = term.take_pending_vfs_request().expect("vfs-stat request");
        assert_eq!(req1.op, VfsShellOp::VfsStatTerm);
        assert!(req1.from_terminal);

        let _ = term.paste_str("vfs-crash");
        let _ = term.execute_current_input(&ctx);
        let req2 = term.take_pending_vfs_request().expect("vfs-crash request");
        assert_eq!(req2.op, VfsShellOp::VfsCrashTerm);
        assert!(req2.from_terminal);

        let _ = term.paste_str("vfs crash");
        let _ = term.execute_current_input(&ctx);
        let req3 = term.take_pending_vfs_request().expect("vfs crash subcommand");
        assert_eq!(req3.op, VfsShellOp::VfsCrashTerm);
    }

    #[test]
    fn verify_step18b4_terminal_net_commands_queue_ops() {
        let mut term = TerminalState::new();
        let ctx = TerminalRuntimeView::default();

        let _ = term.paste_str("net-stat");
        let _ = term.execute_current_input(&ctx);
        let r1 = term.take_pending_vfs_request().expect("net-stat request");
        assert_eq!(r1.op, VfsShellOp::NetStatTerm);
        assert!(r1.from_terminal);

        let _ = term.paste_str("ping 10.0.2.2");
        let _ = term.execute_current_input(&ctx);
        let r2 = term.take_pending_vfs_request().expect("ping request");
        assert_eq!(r2.op, VfsShellOp::NetPingTerm);
        assert_eq!(r2.path_str(), "10.0.2.2");

        let _ = term.paste_str("dns liberate.os");
        let _ = term.execute_current_input(&ctx);
        let r3 = term.take_pending_vfs_request().expect("dns request");
        assert_eq!(r3.op, VfsShellOp::NetDnsTerm);
        assert_eq!(r3.path_str(), "liberate.os");

        let _ = term.paste_str("net-crash");
        let _ = term.execute_current_input(&ctx);
        let r4 = term.take_pending_vfs_request().expect("net-crash request");
        assert_eq!(r4.op, VfsShellOp::NetCrashTerm);

        let _ = term.paste_str("net ping 8.8.8.8");
        let _ = term.execute_current_input(&ctx);
        let r5 = term.take_pending_vfs_request().expect("net ping subcmd");
        assert_eq!(r5.op, VfsShellOp::NetPingTerm);
        assert_eq!(r5.path_str(), "8.8.8.8");

        let _ = term.paste_str("net crash");
        let _ = term.execute_current_input(&ctx);
        let r6 = term.take_pending_vfs_request().expect("net crash subcmd");
        assert_eq!(r6.op, VfsShellOp::NetCrashTerm);
    }

    #[test]
    fn verify_step18c3_terminal_dhcp_and_http_get_commands() {
        let mut term = TerminalState::new();
        let ctx = TerminalRuntimeView::default();

        let _ = term.paste_str("dhcp");
        let _ = term.execute_current_input(&ctx);
        let d1 = term.take_pending_vfs_request().expect("dhcp acquire");
        assert_eq!(d1.op, VfsShellOp::NetDhcpTerm);
        assert_eq!(d1.path_str(), "acquire");

        let _ = term.paste_str("net dhcp renew");
        let _ = term.execute_current_input(&ctx);
        let d2 = term.take_pending_vfs_request().expect("dhcp renew");
        assert_eq!(d2.op, VfsShellOp::NetDhcpTerm);
        assert_eq!(d2.path_str(), "renew");

        let url = "http://10.0.2.2:8000/hello.txt";
        let _ = term.paste_str("http-get http://10.0.2.2:8000/hello.txt");
        let _ = term.execute_current_input(&ctx);
        let h1 = term.take_pending_vfs_request().expect("http-get request");
        assert_eq!(h1.op, VfsShellOp::NetHttpGetTerm);
        assert_eq!(h1.data_bytes(), url.as_bytes());
    }

    #[test]
    fn verify_step19b1_terminal_pkg_fetch_and_http_install_routing() {
        let mut term = TerminalState::new();
        let mut ctx = TerminalRuntimeView::default();
        ctx.live_vfs_active = true;

        assert!(term.cmd_pkg(
            "fetch http://10.0.2.2:8088/repo/calc-pad.lbp 0123456789abcdef",
            &ctx,
        ));
        let req = term.pending_vfs_req.take().expect("PkgFetchTerm queued");
        assert_eq!(req.op, VfsShellOp::PkgFetchTerm);
        assert_eq!(req.path_str(), "0123456789abcdef");
        assert_eq!(
            core::str::from_utf8(req.data_bytes()).unwrap(),
            "http://10.0.2.2:8088/repo/calc-pad.lbp"
        );

        assert!(term.cmd_pkg(
            "install http://10.0.2.2:8088/calc-pad.lbp#blake3=fedcba98",
            &ctx,
        ));
        let req2 = term.pending_vfs_req.take().expect("pkg install http:// routed");
        assert_eq!(req2.op, VfsShellOp::PkgFetchTerm);
        assert_eq!(req2.path_str(), "fedcba98");
        assert_eq!(
            core::str::from_utf8(req2.data_bytes()).unwrap(),
            "http://10.0.2.2:8088/calc-pad.lbp"
        );
    }

    #[test]
    fn verify_step19b2_terminal_net_caps_grant_and_revoke_commands() {
        let mut term = TerminalState::new();
        let ctx = TerminalRuntimeView::default();

        let run_line = |t: &mut TerminalState, line: &str| -> TerminalKeyOutcome {
            let b = line.as_bytes();
            t.input.clear();
            t.input.push_str(core::str::from_utf8(b).unwrap_or(""));
            t.execute_current_input(&ctx)
        };

        assert_eq!(run_line(&mut term, "net-caps 9201"), TerminalKeyOutcome::Redraw);
        let r1 = term.pending_vfs_req.take().expect("NetCapsTerm");
        assert_eq!(r1.op, VfsShellOp::NetCapsTerm);
        assert_eq!(r1.path_str(), "9201");

        assert_eq!(
            run_line(&mut term, "net-grant 9201 10.0.2.0/24 8000-8010 tcp,dns"),
            TerminalKeyOutcome::Redraw
        );
        let r2 = term.pending_vfs_req.take().expect("NetGrantTerm");
        assert_eq!(r2.op, VfsShellOp::NetGrantTerm);
        assert_eq!(r2.path_str(), "9201");
        assert_eq!(
            core::str::from_utf8(r2.data_bytes()).unwrap(),
            "10.0.2.0/24 8000-8010 tcp,dns"
        );

        assert_eq!(run_line(&mut term, "net revoke 9201 0"), TerminalKeyOutcome::Redraw);
        let r3 = term.pending_vfs_req.take().expect("NetRevokeTerm");
        assert_eq!(r3.op, VfsShellOp::NetRevokeTerm);
        assert_eq!(r3.path_str(), "9201");
        assert_eq!(core::str::from_utf8(r3.data_bytes()).unwrap(), "0");
    }

    #[test]
    fn verify_step20b3_terminal_gpu_stat_and_gpu_crash_commands() {
        let mut term = TerminalState::new();
        let ctx = TerminalRuntimeView::default();
        let _ = term.paste_str("gpu-stat");
        let _ = term.execute_current_input(&ctx);
        let r1 = term.take_pending_vfs_request().expect("gpu-stat request");
        assert_eq!(r1.op, VfsShellOp::GpuStatTerm);

        let _ = term.paste_str("gpu-crash");
        let _ = term.execute_current_input(&ctx);
        let r2 = term.take_pending_vfs_request().expect("gpu-crash request");
        assert_eq!(r2.op, VfsShellOp::GpuCrashTerm);
    }

    #[test]
    fn verify_step26c1_terminal_https_routing() {
        let mut term = TerminalState::new();
        let mut ctx = TerminalRuntimeView::default();
        ctx.live_vfs_active = true;

        let _ = term.paste_str("http-get https://10.0.2.2:8443/help.html");
        let _ = term.execute_current_input(&ctx);
        let req1 = term
            .take_pending_vfs_request()
            .expect("https http-get must queue");
        assert_eq!(req1.op, VfsShellOp::NetHttpGetTerm);
        assert_eq!(req1.data_bytes(), b"https://10.0.2.2:8443/help.html");

        assert!(term.cmd_pkg(
            "fetch https://10.0.2.2:8443/app.lbp 0123456789abcdef",
            &ctx,
        ));
        let req2 = term
            .take_pending_vfs_request()
            .expect("https pkg fetch must queue");
        assert_eq!(req2.op, VfsShellOp::PkgFetchTerm);
        assert_eq!(req2.path_str(), "0123456789abcdef");
        assert_eq!(req2.data_bytes(), b"https://10.0.2.2:8443/app.lbp");

        assert!(term.cmd_pkg(
            "install https://10.0.2.2:8443/app.lbp#blake3=fedcba98",
            &ctx,
        ));
        let req3 = term
            .take_pending_vfs_request()
            .expect("https pkg install must route to PkgFetchTerm");
        assert_eq!(req3.op, VfsShellOp::PkgFetchTerm);
        assert_eq!(req3.path_str(), "fedcba98");
        assert_eq!(req3.data_bytes(), b"https://10.0.2.2:8443/app.lbp");
    }

    #[test]
    fn verify_step26c2c_terminal_snapshot_heal_and_cloud_sync_cmds() {
        let mut term = TerminalState::new();
        let ctx = TerminalRuntimeView::default();

        for (cmd, expected_sub, expected_arg) in [
            ("snapshot status", "snapshot", "status"),
            ("snapshot take", "snapshot", "take"),
            ("snapshot rollback", "snapshot", "rollback"),
            ("sys-heal scan", "sys-heal", "scan"),
            (
                "cloud-backup https://10.0.2.2:8443/backup.bin",
                "cloud-backup",
                "https://10.0.2.2:8443/backup.bin",
            ),
            (
                "cloud-restore https://10.0.2.2:8443/backup.bin",
                "cloud-restore",
                "https://10.0.2.2:8443/backup.bin",
            ),
        ] {
            let _ = term.paste_str(cmd);
            let _ = term.execute_current_input(&ctx);
            let req = term
                .take_pending_vfs_request()
                .expect("cloud sync command must queue VfsShellRequest");
            assert_eq!(req.op, VfsShellOp::CloudSyncCmdTerm);
            assert_eq!(req.path_str(), expected_sub);
            assert_eq!(req.data_bytes(), expected_arg.as_bytes());
        }
    }

    #[test]
    fn verify_step26c3_terminal_long_command_with_64_hex_pin_not_truncated() {
        let mut term = TerminalState::new();
        let ctx = TerminalRuntimeView::default();
        let pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert_eq!(pin.len(), 64);

        let cmd = "cloud-backup https://10.0.2.2:8443/backup/profile.bin 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert!(cmd.len() > 110);
        let pasted = term.paste_str(cmd);
        assert_eq!(pasted, cmd.len(), "long command with 64-hex PIN must not be truncated");
        assert_eq!(term.input_str(), cmd);

        let _ = term.execute_current_input(&ctx);
        let req = term
            .take_pending_vfs_request()
            .expect("cloud-backup must queue VfsShellRequest");
        assert_eq!(req.op, VfsShellOp::CloudSyncCmdTerm);
        assert_eq!(req.path_str(), "cloud-backup");
        let arg_str = core::str::from_utf8(req.data_bytes()).unwrap();
        let mut parts = arg_str.split_ascii_whitespace();
        assert_eq!(parts.next(), Some("https://10.0.2.2:8443/backup/profile.bin"));
        assert_eq!(parts.next(), Some(pin));
    }

    #[test]
    fn verify_step27a1_terminal_dynamic_scrollback_long_input_and_page_scroll() {
        let mut term = TerminalState::new();
        let ctx = TerminalRuntimeView::default();

        // 1) 超過 256 行歷史輸出與超長單行不截斷（驗證 2048 行預設回看）
        for i in 0..600usize {
            let msg = alloc::format!("line-{:04}: {}", i, "X".repeat(300));
            term.push_text(TermLineTone::Normal, &msg);
        }
        assert!(term.line_count() >= 600);
        assert!(term.last_line_str().len() > 300);

        // 2) PageUp / PageDown 捲動回看與輸入時自動回底
        let _ = term.handle_key_input(KEY_PAGE_UP, 0, true, &ctx);
        assert!(term.scroll_back_rows() > 0);
        let _ = term.handle_key_input(KEY_PAGE_DOWN, 0, true, &ctx);
        assert_eq!(term.scroll_back_rows(), 0);

        // 3) 4 KiB 超長指令貼上與歷史記憶（遠超舊 240B 與 4 條上限）
        let long_arg = "a".repeat(4096);
        let long_cmd = alloc::format!("echo {}", long_arg);
        assert_eq!(term.paste_str(&long_cmd), long_cmd.len());
        assert_eq!(term.input_str().len(), long_cmd.len());
        let _ = term.execute_current_input(&ctx);
        assert!(term.last_line_str().len() >= 4096);

        for i in 0..20usize {
            let c = alloc::format!("echo hist-{}", i);
            term.paste_str(&c);
            let _ = term.execute_current_input(&ctx);
        }
        // 上鍵連按 15 次仍可取回早期紀錄
        for _ in 0..15 {
            let _ = term.handle_key_input(KEY_UP, 0, true, &ctx);
        }
        assert_eq!(term.input_str(), "echo hist-5");
    }
}
