// services/desktop-shell/src/terminal.rs
#![forbid(unsafe_code)]

use crate::ShellSystemTelemetry;
use abi::ipc_proto::{HardwarePerfTier, VisualEffectsConfig};
use core::fmt::{self, Write};
use services_i18n::{InputMethodId, LanguageProfile};

pub const MAX_TERM_LINES: usize = 14;
pub const MAX_LINE_BYTES: usize = 72;
pub const MAX_INPUT_BYTES: usize = 56;
pub const MAX_HISTORY: usize = 4;
pub const MAX_TMP_FILES: usize = 6;
pub const MAX_TMP_NAME: usize = 20;
pub const MAX_TMP_DATA: usize = 96;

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
pub const KEY_DOWN: u16 = 108;

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TermLineTone {
    Normal = 0,
    Prompt = 1,
    Accent = 2,
    Muted = 3,
    Error = 4,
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

/// 固定容量零配置 UTF-8 安全輸出列
#[derive(Copy, Clone, Debug)]
pub struct TermLine {
    pub tone: TermLineTone,
    len: u8,
    bytes: [u8; MAX_LINE_BYTES],
}

impl TermLine {
    pub const fn empty() -> Self {
        Self {
            tone: TermLineTone::Normal,
            len: 0,
            bytes: [0u8; MAX_LINE_BYTES],
        }
    }

    pub const fn with_tone(tone: TermLineTone) -> Self {
        Self {
            tone,
            len: 0,
            bytes: [0u8; MAX_LINE_BYTES],
        }
    }

    pub fn as_str(&self) -> &str {
        let n = (self.len as usize).min(MAX_LINE_BYTES);
        core::str::from_utf8(&self.bytes[..n]).unwrap_or("")
    }

    pub fn push_str_trunc(&mut self, s: &str) {
        let mut tmp = [0u8; 4];
        for ch in s.chars() {
            let enc = ch.encode_utf8(&mut tmp).as_bytes();
            let cur = self.len as usize;
            if cur + enc.len() > MAX_LINE_BYTES {
                break;
            }
            self.bytes[cur..cur + enc.len()].copy_from_slice(enc);
            self.len = (cur + enc.len()) as u8;
        }
    }
}

impl Write for TermLine {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.push_str_trunc(s);
        Ok(())
    }
}

#[derive(Copy, Clone, Debug)]
struct TmpVfsFile {
    active: bool,
    name_len: u8,
    name: [u8; MAX_TMP_NAME],
    data_len: u8,
    data: [u8; MAX_TMP_DATA],
}

impl TmpVfsFile {
    const fn empty() -> Self {
        Self {
            active: false,
            name_len: 0,
            name: [0u8; MAX_TMP_NAME],
            data_len: 0,
            data: [0u8; MAX_TMP_DATA],
        }
    }

    fn name_str(&self) -> &str {
        core::str::from_utf8(&self.name[..(self.name_len as usize).min(MAX_TMP_NAME)]).unwrap_or("")
    }

    fn data_str(&self) -> &str {
        core::str::from_utf8(&self.data[..(self.data_len as usize).min(MAX_TMP_DATA)]).unwrap_or("")
    }
}

#[derive(Copy, Clone, Debug)]
struct HistorySlot {
    len: u8,
    bytes: [u8; MAX_INPUT_BYTES],
}

impl HistorySlot {
    const fn empty() -> Self {
        Self {
            len: 0,
            bytes: [0u8; MAX_INPUT_BYTES],
        }
    }
}

/// 內建終端機完整狀態機（滾動緩衝、即時編輯列、雙 Shift 解碼、歷史紀錄與 `/tmp` 暫存 VFS）
pub struct TerminalState {
    lines: [TermLine; MAX_TERM_LINES],
    line_count: usize,
    input: [u8; MAX_INPUT_BYTES],
    input_len: usize,
    left_shift: bool,
    right_shift: bool,
    history: [HistorySlot; MAX_HISTORY],
    history_count: usize,
    history_cursor: Option<usize>,
    tmp_files: [TmpVfsFile; MAX_TMP_FILES],
}

impl Default for TerminalState {
    fn default() -> Self {
        Self::new()
    }
}

const BUILTIN_CMDS: [&str; 17] = [
    "help", "uname", "sysinfo", "gpu", "locale", "security", "disk", "ls", "cat", "write", "rm", "sync",
    "echo", "clear",
    "date", "reboot", "poweroff",
];

impl TerminalState {
    pub fn new() -> Self {
        let mut st = Self {
            lines: [TermLine::empty(); MAX_TERM_LINES],
            line_count: 0,
            input: [0u8; MAX_INPUT_BYTES],
            input_len: 0,
            left_shift: false,
            right_shift: false,
            history: [HistorySlot::empty(); MAX_HISTORY],
            history_count: 0,
            history_cursor: None,
            tmp_files: [TmpVfsFile::empty(); MAX_TMP_FILES],
        };
        st.push_text(TermLineTone::Accent, "Liberate Interactive Shell (LB Kernel)");
        st.push_text(
            TermLineTone::Muted,
            "Type 'help' for commands, Tab to autocomplete, Up/Down for history.",
        );
        st
    }

    pub fn line_count(&self) -> usize {
        self.line_count
    }

    pub fn line(&self, idx: usize) -> Option<&TermLine> {
        if idx < self.line_count {
            Some(&self.lines[idx])
        } else {
            None
        }
    }

    pub fn input_str(&self) -> &str {
        core::str::from_utf8(&self.input[..self.input_len]).unwrap_or("")
    }

    pub fn clear_output(&mut self) {
        self.line_count = 0;
    }

    pub fn push_line(&mut self, line: TermLine) {
        if self.line_count < MAX_TERM_LINES {
            self.lines[self.line_count] = line;
            self.line_count += 1;
        } else {
            let mut i = 0usize;
            while i + 1 < MAX_TERM_LINES {
                self.lines[i] = self.lines[i + 1];
                i += 1;
            }
            self.lines[MAX_TERM_LINES - 1] = line;
        }
    }

    pub fn push_text(&mut self, tone: TermLineTone, text: &str) {
        let mut line = TermLine::with_tone(tone);
        line.push_str_trunc(text);
        self.push_line(line);
    }

    fn record_history(&mut self) {
        if self.input_len == 0 {
            return;
        }
        // 避免連續重複紀錄相同指令
        if self.history_count > 0 {
            let last = &self.history[self.history_count - 1];
            if (last.len as usize) == self.input_len
                && last.bytes[..self.input_len] == self.input[..self.input_len]
            {
                return;
            }
        }
        let mut slot = HistorySlot::empty();
        slot.len = self.input_len as u8;
        slot.bytes[..self.input_len].copy_from_slice(&self.input[..self.input_len]);

        if self.history_count < MAX_HISTORY {
            self.history[self.history_count] = slot;
            self.history_count += 1;
        } else {
            let mut i = 0usize;
            while i + 1 < MAX_HISTORY {
                self.history[i] = self.history[i + 1];
                i += 1;
            }
            self.history[MAX_HISTORY - 1] = slot;
        }
    }

    fn load_history_slot(&mut self, idx: usize) {
        if idx < self.history_count {
            let slot = self.history[idx];
            let n = (slot.len as usize).min(MAX_INPUT_BYTES);
            self.input[..n].copy_from_slice(&slot.bytes[..n]);
            self.input_len = n;
        }
    }

    fn try_tab_complete(&mut self) -> bool {
        if self.input_len == 0 || self.input[..self.input_len].contains(&b' ') {
            return false;
        }
        let prefix = self.input_str();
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
            let b = full.as_bytes();
            let take = b.len().min(MAX_INPUT_BYTES);
            self.input[..take].copy_from_slice(&b[..take]);
            self.input_len = take;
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

        match keycode {
            KEY_ENTER | KEY_KPENTER => self.execute_current_input(ctx),
            KEY_BACKSPACE => {
                if self.input_len > 0 {
                    self.input_len -= 1;
                    self.history_cursor = None;
                    TerminalKeyOutcome::Redraw
                } else {
                    TerminalKeyOutcome::Ignored
                }
            }
            KEY_ESC => {
                if self.input_len > 0 {
                    self.input_len = 0;
                    self.history_cursor = None;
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
                if self.history_count == 0 {
                    return TerminalKeyOutcome::Ignored;
                }
                let next_idx = match self.history_cursor {
                    None => self.history_count - 1,
                    Some(cur) => cur.saturating_sub(1),
                };
                self.history_cursor = Some(next_idx);
                self.load_history_slot(next_idx);
                TerminalKeyOutcome::Redraw
            }
            KEY_DOWN => {
                let Some(cur) = self.history_cursor else {
                    return TerminalKeyOutcome::Ignored;
                };
                if cur + 1 < self.history_count {
                    let next_idx = cur + 1;
                    self.history_cursor = Some(next_idx);
                    self.load_history_slot(next_idx);
                } else {
                    self.history_cursor = None;
                    self.input_len = 0;
                }
                TerminalKeyOutcome::Redraw
            }
            _ => {
                let shift = self.left_shift || self.right_shift || ((modifiers & 0x01) != 0);
                if let Some(ch) = evdev_to_ascii(keycode, shift) {
                    if self.input_len < MAX_INPUT_BYTES {
                        self.input[self.input_len] = ch;
                        self.input_len += 1;
                        self.history_cursor = None;
                        return TerminalKeyOutcome::Redraw;
                    }
                }
                TerminalKeyOutcome::Ignored
            }
        }
    }

    /// 執行當前輸入緩衝區內之指令（供 `KEY_ENTER` 與 `NavAction::Confirm` 共用）
    pub fn execute_current_input(&mut self, ctx: &TerminalRuntimeView) -> TerminalKeyOutcome {
        let mut cmd_copy = [0u8; MAX_INPUT_BYTES];
        let cmd_len = self.input_len;
        cmd_copy[..cmd_len].copy_from_slice(&self.input[..cmd_len]);
        self.record_history();
        self.input_len = 0;
        self.history_cursor = None;

        let raw = core::str::from_utf8(&cmd_copy[..cmd_len]).unwrap_or("");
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
                    "VFS   : ls [dir] | cat <path> | write <name> <text> | rm <name>",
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
                    "Liberate v0.14 (LB Kernel) | (C) HKERX",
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
                    HardwarePerfTier::CoreSoloOrAbove => "CoreSolo+",
                    HardwarePerfTier::Pentium3Class => "PentiumIII",
                    HardwarePerfTier::EmbeddedMinimal => "Minimal",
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
                self.push_text(TermLineTone::Accent, "Restarting Liberate (flushing disk)...");
                TerminalKeyOutcome::RedrawAndReboot
            }
            "poweroff" | "shutdown" => {
                self.push_text(TermLineTone::Accent, "Shutting down Liberate (flushing disk)...");
                TerminalKeyOutcome::RedrawAndShutdown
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
            "ls" => {
                self.cmd_ls(rest);
                TerminalKeyOutcome::Redraw
            }
            "cat" => {
                self.cmd_cat(rest, ctx);
                TerminalKeyOutcome::Redraw
            }
            "write" => {
                self.cmd_write(rest);
                TerminalKeyOutcome::Redraw
            }
            "rm" => {
                self.cmd_rm(rest);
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

    fn cmd_ls(&mut self, path: &str) {
        let target = if path.is_empty() { "/" } else { path.trim_end_matches('/') };
        match target {
            "" | "/" => {
                self.push_text(TermLineTone::Accent, "etc/   proc/   sys/   tmp/");
            }
            "/sys" | "sys" => {
                self.push_text(TermLineTone::Normal, "mdm.state (:lockmsg)   cloud.bak (:digest)");
            }
            "/etc" | "etc" => {
                self.push_text(TermLineTone::Normal, "locale.conf   visual.conf");
            }
            "/proc" | "proc" => {
                self.push_text(TermLineTone::Normal, "cpuinfo   iommu   disk   gpu");
            }
            "/tmp" | "tmp" => {
                let mut line = TermLine::with_tone(TermLineTone::Normal);
                let mut count = 0usize;
                for f in &self.tmp_files {
                    if f.active {
                        if count > 0 {
                            line.push_str_trunc("   ");
                        }
                        line.push_str_trunc(f.name_str());
                        count += 1;
                    }
                }
                if count == 0 {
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
        if path.is_empty() {
            self.push_text(TermLineTone::Error, "usage: cat <path> (e.g. cat /sys/mdm.state)");
            return;
        }
        match path {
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
                    "LANG={} VOICE_DIALECT={} IME={}",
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
                    "anim={} glass={} jelly={} shadow={}",
                    ctx.vfx.animations,
                    ctx.vfx.translucency,
                    ctx.vfx.hover_jelly,
                    ctx.vfx.ambient_shadows
                );
                self.push_line(l);
            }
            "/proc/cpuinfo" | "proc/cpuinfo" => {
                let mut l = TermLine::with_tone(TermLineTone::Normal);
                let _ = write!(
                    l,
                    "arch={} fw={} ram_mib={}",
                    ctx.telemetry.arch_name,
                    ctx.telemetry.firmware_name,
                    ctx.telemetry.usable_ram_mib
                );
                self.push_line(l);
            }
            "/proc/iommu" | "proc/iommu" => {
                let mut l = TermLine::with_tone(TermLineTone::Normal);
                let _ = write!(
                    l,
                    "mode={} units={} protected_regions={}",
                    ctx.telemetry.iommu_mode_name,
                    ctx.telemetry.iommu_units,
                    ctx.telemetry.protected_dma_regions
                );
                self.push_line(l);
            }
            "/proc/gpu" | "proc/gpu" => {
                let mut l = TermLine::with_tone(TermLineTone::Normal);
                let _ = write!(
                    l,
                    "virtio_gpu_2d={} res={}x{} sg_extents={} flushed_rects={}",
                    ctx.gpu_active,
                    ctx.gpu_width,
                    ctx.gpu_height,
                    ctx.gpu_extents,
                    ctx.gpu_flushed_rects
                );
                self.push_line(l);
            }
            "/proc/disk" | "proc/disk" => {
                let mut l = TermLine::with_tone(TermLineTone::Normal);
                let _ = write!(
                    l,
                    "virtio_blk_sectors={} ab_gen={} flushes={}",
                    ctx.disk_sectors, ctx.disk_generation, ctx.disk_sync_count
                );
                self.push_line(l);
            }
            _ => {
                let name = strip_tmp_prefix(path);
                if let Some(f) = self.tmp_files.iter().find(|f| f.active && f.name_str() == name) {
                    let mut l = TermLine::with_tone(TermLineTone::Normal);
                    l.push_str_trunc(f.data_str());
                    self.push_line(l);
                } else {
                    let mut err = TermLine::with_tone(TermLineTone::Error);
                    let _ = write!(err, "cat: '{}' not found", path);
                    self.push_line(err);
                }
            }
        }
    }

    fn cmd_write(&mut self, args: &str) {
        let (raw_name, content) = split_first_word(args);
        let name = strip_tmp_prefix(raw_name);
        if name.is_empty() || name.contains('/') || name.contains("..") {
            self.push_text(TermLineTone::Error, "usage: write <filename> <text>");
            return;
        }
        let target_slot = self
            .tmp_files
            .iter()
            .position(|f| f.active && f.name_str() == name)
            .or_else(|| self.tmp_files.iter().position(|f| !f.active));

        let Some(slot) = target_slot else {
            self.push_text(TermLineTone::Error, "write: /tmp full (max 6 files)");
            return;
        };

        let nb = name.as_bytes();
        let ntake = nb.len().min(MAX_TMP_NAME);
        let db = content.as_bytes();
        let dtake = db.len().min(MAX_TMP_DATA);

        let mut f = TmpVfsFile::empty();
        f.active = true;
        f.name_len = ntake as u8;
        f.name[..ntake].copy_from_slice(&nb[..ntake]);
        f.data_len = dtake as u8;
        f.data[..dtake].copy_from_slice(&db[..dtake]);
        self.tmp_files[slot] = f;

        let mut ok = TermLine::with_tone(TermLineTone::Accent);
        let _ = write!(ok, "wrote {} bytes -> /tmp/{}", dtake, self.tmp_files[slot].name_str());
        self.push_line(ok);
    }

    fn cmd_rm(&mut self, args: &str) {
        let name = strip_tmp_prefix(args.trim());
        if name.is_empty() {
            self.push_text(TermLineTone::Error, "usage: rm <filename>");
            return;
        }
        if let Some(slot) = self
            .tmp_files
            .iter()
            .position(|f| f.active && f.name_str() == name)
        {
            self.tmp_files[slot] = TmpVfsFile::empty();
            let mut ok = TermLine::with_tone(TermLineTone::Muted);
            let _ = write!(ok, "removed /tmp/{}", name);
            self.push_line(ok);
        } else {
            let mut err = TermLine::with_tone(TermLineTone::Error);
            let _ = write!(err, "rm: '/tmp/{}' not found", name);
            self.push_line(err);
        }
    }
}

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
}
