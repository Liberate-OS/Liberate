#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]
#![cfg_attr(target_arch = "hexagon", feature(asm_experimental_arch))]
#![deny(unsafe_code)]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use liberate_sdk::fs::{
    list_dir_with, read_to_string_with, remove_with, rename_with, write_file_with, DirEntry,
    FsEntryKind, FsError, LiveVfsTransport, VfsIpcTransport,
};
use liberate_sdk::{
    draw_text_clipped, liberate_app_main, AppPersonalityOrigin, DecodedKey, GlobalMenuBarExport,
    KeyDecoder, LiberateWindowApp, MenuSubItem, SandboxWindow, ScrollableTextView, ShortcutAction,
    TextPalette, TextViewport, CANVAS_HEIGHT, CANVAS_WIDTH, CELL_H, CELL_W,
    SANDBOX_CMD_GRACEFUL_EXIT, SANDBOX_CMD_THEME_AMBER, SANDBOX_CMD_THEME_EMERALD,
    SANDBOX_CMD_THEME_VIOLET, SANDBOX_CMD_TRIGGER_FAULT, SANDBOX_CMD_TRIGGER_HANG,
};

const CMD_NEW_NOTE: u16 = 501;
const CMD_SAVE_NOTE: u16 = 502;
const CMD_REFRESH_HOME: u16 = 503;
const CMD_COPY_CLIP: u16 = 504;
const CMD_PASTE_CLIP: u16 = 505;
const CMD_SELECT_ALL: u16 = 506;
const CMD_UNDO_EDIT: u16 = 507;
const CMD_SWITCH_DIR: u16 = 508;
const CMD_DELETE_NOTE: u16 = 509;
const CMD_RENAME_BAK: u16 = 510;

const MAX_EDITOR_BYTES: usize = 98_304; // 96 KiB（配合 256 KiB User Heap，解除 8 KiB 舊上限）
const MAX_UNDO_STEPS: usize = 32;
const MAX_UNDO_TOTAL_BYTES: usize = 65_536; // 64 KiB Undo 歷史緩衝池

const SIDEBAR_W: u32 = 86;
const HEADER_H: u32 = 16;
const STATUS_Y: u32 = CANVAS_HEIGHT - 14;
const EDITOR_VP: TextViewport = TextViewport {
    x: SIDEBAR_W + 2,
    y: HEADER_H,
    width: CANVAS_WIDTH - (SIDEBAR_W + 2),
    height: STATUS_Y - HEADER_H,
    show_line_numbers: true,
    gutter_width: 20,
};

// 固定狀態列與 EACCES 權限橫幅色彩（供視覺辨識與端到端像素驗證）
const STATUS_COLOR_READY: u32 = 0xFF4F_46E5;
const STATUS_COLOR_SAVED: u32 = 0xFF10_B981;
const STATUS_COLOR_DIRTY: u32 = 0xFFD9_7706;
const STATUS_COLOR_CLIP: u32 = 0xFF0E_A5E9;
const STATUS_COLOR_ERR: u32 = 0xFFE1_1D48;
const BANNER_EACCES_BG: u32 = 0xFF9F_1239;
const BANNER_EACCES_FG: u32 = 0xFFFF_E4E6;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum StatusTone {
    Ready,
    Saved,
    Dirty,
    Clipboard,
    Error,
}

impl StatusTone {
    const fn color(self) -> u32 {
        match self {
            Self::Ready => STATUS_COLOR_READY,
            Self::Saved => STATUS_COLOR_SAVED,
            Self::Dirty => STATUS_COLOR_DIRTY,
            Self::Clipboard => STATUS_COLOR_CLIP,
            Self::Error => STATUS_COLOR_ERR,
        }
    }
}

#[derive(Copy, Clone)]
struct ThemeColors {
    chrome_bg: u32,
    sidebar_bg: u32,
    sidebar_active: u32,
    border: u32,
    accent: u32,
    btn_bg: u32,
    text: TextPalette,
}

const THEMES: [ThemeColors; 3] = [
    ThemeColors {
        chrome_bg: 0xFF18_142C,
        sidebar_bg: 0xFF12_0F23,
        sidebar_active: 0xFF2B_2352,
        border: 0xFF33_2B5C,
        accent: 0xFF9C_7CF8,
        btn_bg: 0xFF28_2247,
        text: TextPalette::dark_violet(),
    },
    ThemeColors {
        chrome_bg: 0xFF0D_211D,
        sidebar_bg: 0xFF09_1815,
        sidebar_active: 0xFF17_3D_34,
        border: 0xFF20_4F_44,
        accent: 0xFF34_D399,
        btn_bg: 0xFF15_35_2E,
        text: TextPalette {
            bg: 0xFF0B_1A_17,
            gutter_bg: 0xFF10_24_20,
            gutter_fg: 0xFF5D_8C_80,
            active_line_bg: 0xFF15_30_2A,
            text_fg: 0xFFE6_FF_F7,
            cursor_fg: 0xFF34_D399,
            scrollbar_track: 0xFF13_2B_26,
            scrollbar_thumb: 0xFF34_D399,
        },
    },
    ThemeColors {
        chrome_bg: 0xFF26_1A11,
        sidebar_bg: 0xFF1B_120B,
        sidebar_active: 0xFF42_2C1B,
        border: 0xFF59_3B23,
        accent: 0xFFF5_9E0B,
        btn_bg: 0xFF3A_2718,
        text: TextPalette {
            bg: 0xFF1A_120C,
            gutter_bg: 0xFF24_1910,
            gutter_fg: 0xFF9C_7D5E,
            active_line_bg: 0xFF2E_1F14,
            text_fg: 0xFFFF_F5E6,
            cursor_fg: 0xFFF5_9E0B,
            scrollbar_track: 0xFF2D_1E14,
            scrollbar_thumb: 0xFFF5_9E0B,
        },
    },
];

struct StackBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> StackBuf<N> {
    const fn new() -> Self {
        Self { buf: [0u8; N], len: 0 }
    }

    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

impl<const N: usize> core::fmt::Write for StackBuf<N> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let b = s.as_bytes();
        let rem = N.saturating_sub(self.len);
        let mut take = b.len().min(rem);
        while take > 0 && take < b.len() && (b[take] & 0xC0) == 0x80 {
            take -= 1;
        }
        if take > 0 {
            self.buf[self.len..self.len + take].copy_from_slice(&b[..take]);
            self.len += take;
        }
        Ok(())
    }
}

fn prev_char_boundary(s: &str, idx: usize) -> usize {
    let mut i = idx.min(s.len());
    if i == 0 {
        return 0;
    }
    i -= 1;
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn next_char_boundary(s: &str, idx: usize) -> usize {
    let mut i = idx.min(s.len());
    if i >= s.len() {
        return s.len();
    }
    i += 1;
    while i < s.len() && !s.is_char_boundary(i) {
        i += 1;
    }
    i
}

fn byte_to_line_col(text: &str, byte_idx: usize) -> (usize, usize) {
    let clamped = byte_idx.min(text.len());
    let mut line = 0usize;
    let mut col = 0usize;
    for ch in text[..clamped].chars() {
        if ch == '\n' {
            line += 1;
            col = 0;
        } else {
            col += 1;
        }
    }
    (line, col)
}

fn line_col_to_byte(text: &str, target_line: usize, target_col: usize) -> usize {
    let mut cur_line = 0usize;
    let mut cur_col = 0usize;
    for (byte_pos, ch) in text.char_indices() {
        if cur_line == target_line {
            if cur_col == target_col || ch == '\n' {
                return byte_pos;
            }
            cur_col += 1;
        } else if ch == '\n' {
            cur_line += 1;
        }
    }
    text.len()
}

fn count_lines(text: &str) -> usize {
    text.bytes().filter(|&b| b == b'\n').count() + 1
}

fn current_line_slice(text: &str, cursor_byte: usize) -> &str {
    let pos = cursor_byte.min(text.len());
    let start = text[..pos].rfind('\n').map(|i| i + 1).unwrap_or(0);
    let end = text[pos..]
        .find('\n')
        .map(|off| pos + off)
        .unwrap_or(text.len());
    &text[start..end]
}

struct UndoSnapshot {
    content: String,
    cursor_byte: usize,
}

struct NotePadApp {
    active_dir: &'static str,
    files: Vec<DirEntry>,
    current_path: String,
    content: String,
    cursor_byte: usize,
    select_all: bool,
    dirty: bool,
    undo_stack: Vec<UndoSnapshot>,
    undo_total_bytes: usize,
    eacces_banner: Option<String>,
    view: ScrollableTextView,
    decoder: KeyDecoder,
    preedit: String,
    theme_idx: usize,
    prev_mouse_down: bool,
    last_clip_seq: u32,
    status_text: String,
    status_tone: StatusTone,
    initialized_fs: bool,
}

impl NotePadApp {
    fn new() -> Self {
        Self {
            active_dir: "/home",
            files: Vec::new(),
            current_path: String::from("/home/welcome.txt"),
            content: String::new(),
            cursor_byte: 0,
            select_all: false,
            dirty: false,
            undo_stack: Vec::new(),
            undo_total_bytes: 0,
            eacces_banner: None,
            view: ScrollableTextView::new(),
            decoder: KeyDecoder::new(),
            preedit: String::new(),
            theme_idx: 0,
            prev_mouse_down: false,
            last_clip_seq: 0,
            status_text: String::from("READY"),
            status_tone: StatusTone::Ready,
            initialized_fs: false,
        }
    }

    fn set_status(&mut self, tone: StatusTone, msg: &str) {
        self.status_tone = tone;
        self.status_text.clear();
        self.status_text.push_str(msg);
    }

    fn report_fs_error(&mut self, err: FsError, context_path: &str) {
        self.set_status(StatusTone::Error, err.short_label());
        if err == FsError::PermissionDenied {
            self.eacces_banner = Some(format!("EACCES -13 {} | vfs-grant", context_path));
        }
    }

    fn clear_eacces_banner(&mut self) {
        self.eacces_banner = None;
    }

    fn clear_undo(&mut self) {
        self.undo_stack.clear();
        self.undo_total_bytes = 0;
    }

    fn push_undo_snapshot(&mut self) {
        if let Some(last) = self.undo_stack.last() {
            if last.content == self.content && last.cursor_byte == self.cursor_byte {
                return;
            }
        }
        let snap_len = self.content.len();
        if snap_len > MAX_UNDO_TOTAL_BYTES {
            return;
        }
        while !self.undo_stack.is_empty()
            && (self.undo_stack.len() >= MAX_UNDO_STEPS
                || self.undo_total_bytes.saturating_add(snap_len) > MAX_UNDO_TOTAL_BYTES)
        {
            let removed = self.undo_stack.remove(0);
            self.undo_total_bytes = self.undo_total_bytes.saturating_sub(removed.content.len());
        }
        self.undo_total_bytes = self.undo_total_bytes.saturating_add(snap_len);
        self.undo_stack.push(UndoSnapshot {
            content: self.content.clone(),
            cursor_byte: self.cursor_byte,
        });
    }

    fn apply_undo(&mut self) {
        if let Some(snap) = self.undo_stack.pop() {
            self.undo_total_bytes = self.undo_total_bytes.saturating_sub(snap.content.len());
            self.content = snap.content;
            self.cursor_byte = snap.cursor_byte.min(self.content.len());
            self.select_all = false;
            self.dirty = true;
            self.sync_cursor_view();
            self.set_status(StatusTone::Ready, "UNDO OK");
        } else {
            self.set_status(StatusTone::Ready, "NO UNDO");
        }
    }

    fn sync_cursor_view(&mut self) {
        let (l, c) = byte_to_line_col(&self.content, self.cursor_byte);
        self.view.cursor_line = l;
        self.view.cursor_col = c;
        self.view.ensure_cursor_visible_for_text(&EDITOR_VP, &self.content);
    }

    fn refresh_dir_list<T: VfsIpcTransport>(&mut self, transport: &mut T) {
        let dir = self.active_dir;
        match list_dir_with(transport, dir) {
            Ok(mut entries) => {
                entries.retain(|e| e.kind == FsEntryKind::File);
                entries.sort_by(|a, b| a.name.cmp(&b.name));
                self.files = entries;
            }
            Err(e) => {
                self.files.clear();
                self.report_fs_error(e, dir);
            }
        }
    }

    fn switch_active_dir<T: VfsIpcTransport>(&mut self, transport: &mut T) {
        self.active_dir = if self.active_dir == "/home" {
            "/tmp"
        } else {
            "/home"
        };
        self.clear_eacces_banner();
        self.refresh_dir_list(transport);
        if self.status_tone != StatusTone::Error {
            self.set_status(
                StatusTone::Ready,
                if self.active_dir == "/tmp" {
                    "DIR /tmp"
                } else {
                    "DIR /home"
                },
            );
        }
    }

    fn open_file<T: VfsIpcTransport>(&mut self, transport: &mut T, path: &str) {
        match read_to_string_with(transport, path) {
            Ok(mut txt) => {
                if txt.len() > MAX_EDITOR_BYTES {
                    let mut cut = MAX_EDITOR_BYTES;
                    while cut > 0 && !txt.is_char_boundary(cut) {
                        cut -= 1;
                    }
                    txt.truncate(cut);
                }
                self.current_path = String::from(path);
                self.content = txt;
                self.cursor_byte = self.content.len();
                self.select_all = false;
                self.dirty = false;
                self.clear_undo();
                self.clear_eacces_banner();
                self.view.scroll_x = 0;
                self.view.scroll_y = 0;
                self.sync_cursor_view();
                self.set_status(StatusTone::Ready, "OPENED");
            }
            Err(FsError::NotFound) => {
                self.current_path = String::from(path);
                self.content.clear();
                self.cursor_byte = 0;
                self.select_all = false;
                self.dirty = true;
                self.clear_undo();
                self.clear_eacces_banner();
                self.sync_cursor_view();
                self.set_status(StatusTone::Dirty, "NEW FILE");
            }
            Err(e) => {
                self.current_path = String::from(path);
                self.report_fs_error(e, path);
            }
        }
    }

    fn bootstrap_fs<T: VfsIpcTransport>(&mut self, win: &SandboxWindow, transport: &mut T) {
        self.initialized_fs = true;
        let launch_path = win.initial_open_path();
        if !launch_path.is_empty() {
            if launch_path == "/tmp" || launch_path.starts_with("/tmp/") {
                self.active_dir = "/tmp";
            } else {
                self.active_dir = "/home";
            }
            self.refresh_dir_list(transport);
            self.open_file(transport, &launch_path);
            return;
        }

        self.refresh_dir_list(transport);
        if self.files.is_empty() && self.status_tone != StatusTone::Error {
            let starter = "Welcome to Liberate NotePad v1.1!\nCtrl+S Save | Ctrl+Z Undo | Ctrl+C/V Clip\n";
            let _ = write_file_with(transport, "/home/welcome.txt", starter.as_bytes());
            self.refresh_dir_list(transport);
        }
        if !self.files.is_empty() {
            let preferred = self
                .files
                .iter()
                .position(|e| {
                    e.name == "hello.txt" || e.name == "notes.txt" || e.name == "welcome.txt"
                })
                .unwrap_or(0);
            let path = format!("{}/{}", self.active_dir, self.files[preferred].name);
            self.open_file(transport, &path);
        } else if self.status_tone != StatusTone::Error {
            self.current_path = format!("{}/note1.txt", self.active_dir);
            self.content.clear();
            self.cursor_byte = 0;
            self.sync_cursor_view();
        }
    }

    fn create_new_note<T: VfsIpcTransport>(&mut self, transport: &mut T) {
        self.refresh_dir_list(transport);
        let mut idx = 1u32;
        let name = loop {
            let candidate = format!("note{}.txt", idx);
            if !self.files.iter().any(|e| e.name == candidate) || idx >= 99 {
                break candidate;
            }
            idx += 1;
        };
        let path = format!("{}/{}", self.active_dir, name);
        self.current_path = path;
        self.content.clear();
        self.cursor_byte = 0;
        self.select_all = false;
        self.dirty = true;
        self.clear_undo();
        self.clear_eacces_banner();
        self.view.scroll_x = 0;
        self.view.scroll_y = 0;
        self.sync_cursor_view();
        self.set_status(StatusTone::Dirty, "NEW NOTE");
    }

    fn save_current_file<T: VfsIpcTransport>(&mut self, transport: &mut T) {
        let path = self.current_path.clone();
        match write_file_with(transport, &path, self.content.as_bytes()) {
            Ok(_) => {
                self.dirty = false;
                self.clear_eacces_banner();
                self.refresh_dir_list(transport);
                self.set_status(StatusTone::Saved, "SAVED OK");
            }
            Err(e) => {
                self.report_fs_error(e, &path);
            }
        }
    }

    fn delete_current_file<T: VfsIpcTransport>(&mut self, transport: &mut T) {
        let path = self.current_path.clone();
        match remove_with(transport, &path) {
            Ok(()) => {
                self.clear_eacces_banner();
                self.clear_undo();
                self.refresh_dir_list(transport);
                if let Some(first) = self.files.first() {
                    let next_p = format!("{}/{}", self.active_dir, first.name);
                    self.open_file(transport, &next_p);
                } else {
                    self.current_path = format!("{}/note1.txt", self.active_dir);
                    self.content.clear();
                    self.cursor_byte = 0;
                    self.dirty = false;
                    self.sync_cursor_view();
                }
                self.set_status(StatusTone::Ready, "DELETED");
            }
            Err(e) => {
                self.report_fs_error(e, &path);
            }
        }
    }

    fn rename_current_to_bak<T: VfsIpcTransport>(&mut self, transport: &mut T) {
        let src = self.current_path.clone();
        let dst = if let Some(stem) = src.strip_suffix(".bak") {
            format!("{}.txt", stem)
        } else if let Some(stem) = src.strip_suffix(".txt") {
            format!("{}.bak", stem)
        } else {
            format!("{}.bak", src)
        };
        match rename_with(transport, &src, &dst) {
            Ok(()) => {
                self.current_path = dst;
                self.clear_eacces_banner();
                self.refresh_dir_list(transport);
                self.set_status(StatusTone::Saved, "RENAMED");
            }
            Err(e) => {
                self.report_fs_error(e, &src);
            }
        }
    }

    fn copy_to_clipboard(&mut self, win: &mut SandboxWindow) {
        let clip_src = if self.select_all {
            self.content.as_str()
        } else {
            let line = current_line_slice(&self.content, self.cursor_byte);
            if line.is_empty() {
                self.content.as_str()
            } else {
                line
            }
        };
        let (cur_seq, _) = win.read_clipboard();
        let next_seq = cur_seq.max(self.last_clip_seq).wrapping_add(1).max(1);
        win.write_clipboard(next_seq, clip_src);
        self.last_clip_seq = next_seq;
        self.set_status(StatusTone::Clipboard, "COPIED");
    }

    fn paste_from_clipboard(&mut self, win: &SandboxWindow) {
        let (seq, clip) = win.read_clipboard();
        if seq > self.last_clip_seq {
            self.last_clip_seq = seq;
        }
        if clip.is_empty() {
            self.set_status(StatusTone::Ready, "CLIP EMPTY");
            return;
        }
        self.push_undo_snapshot();
        if self.select_all {
            self.content.clear();
            self.cursor_byte = 0;
            self.select_all = false;
        }
        let mut inserted = 0usize;
        for ch in clip.chars() {
            if ch == '\r' {
                continue;
            }
            let out_ch = if ch == '\t' { ' ' } else { ch };
            if out_ch != '\n' && out_ch.is_control() {
                continue;
            }
            if self.content.len() + out_ch.len_utf8() > MAX_EDITOR_BYTES {
                break;
            }
            self.content.insert(self.cursor_byte, out_ch);
            self.cursor_byte += out_ch.len_utf8();
            inserted += 1;
        }
        if inserted > 0 {
            self.dirty = true;
            self.sync_cursor_view();
            self.set_status(StatusTone::Clipboard, "PASTED");
        }
    }

    fn insert_utf8_text(&mut self, text: &str, tone: StatusTone, label: &str) {
        if text.is_empty() {
            return;
        }
        let mut has_valid = false;
        for ch in text.chars() {
            if ch != '\r' && (ch == '\n' || ch == '\t' || !ch.is_control()) {
                has_valid = true;
                break;
            }
        }
        if !has_valid {
            return;
        }
        self.push_undo_snapshot();
        if self.select_all {
            self.content.clear();
            self.cursor_byte = 0;
            self.select_all = false;
        }
        let mut inserted = 0usize;
        for ch in text.chars() {
            if ch == '\r' {
                continue;
            }
            let out_ch = if ch == '\t' { ' ' } else { ch };
            if out_ch != '\n' && out_ch.is_control() {
                continue;
            }
            if self.content.len() + out_ch.len_utf8() > MAX_EDITOR_BYTES {
                break;
            }
            self.content.insert(self.cursor_byte, out_ch);
            self.cursor_byte += out_ch.len_utf8();
            inserted += 1;
        }
        if inserted > 0 {
            self.dirty = true;
            self.sync_cursor_view();
            self.set_status(tone, label);
        }
    }

    fn insert_char(&mut self, ch: char) {
        if self.content.len() + ch.len_utf8() > MAX_EDITOR_BYTES && !self.select_all {
            return;
        }
        self.push_undo_snapshot();
        if self.select_all {
            self.content.clear();
            self.cursor_byte = 0;
            self.select_all = false;
        }
        if self.content.len() + ch.len_utf8() <= MAX_EDITOR_BYTES {
            self.content.insert(self.cursor_byte, ch);
            self.cursor_byte += ch.len_utf8();
            self.dirty = true;
            self.sync_cursor_view();
            self.set_status(StatusTone::Dirty, "MODIFIED");
        }
    }

    fn handle_decoded_key<T: VfsIpcTransport>(
        &mut self,
        win: &mut SandboxWindow,
        transport: &mut T,
        key: DecodedKey,
    ) {
        match key {
            DecodedKey::Char(ch) => self.insert_char(ch),
            DecodedKey::Enter => self.insert_char('\n'),
            DecodedKey::Tab => {
                self.push_undo_snapshot();
                if self.select_all {
                    self.content.clear();
                    self.cursor_byte = 0;
                    self.select_all = false;
                }
                if self.content.len() + 2 <= MAX_EDITOR_BYTES {
                    self.content.insert_str(self.cursor_byte, "  ");
                    self.cursor_byte += 2;
                    self.dirty = true;
                    self.sync_cursor_view();
                    self.set_status(StatusTone::Dirty, "MODIFIED");
                }
            }
            DecodedKey::Backspace => {
                if self.select_all {
                    self.push_undo_snapshot();
                    self.content.clear();
                    self.cursor_byte = 0;
                    self.select_all = false;
                    self.dirty = true;
                    self.sync_cursor_view();
                    self.set_status(StatusTone::Dirty, "MODIFIED");
                } else if self.cursor_byte > 0 {
                    self.push_undo_snapshot();
                    let prev = prev_char_boundary(&self.content, self.cursor_byte);
                    self.content.remove(prev);
                    self.cursor_byte = prev;
                    self.dirty = true;
                    self.sync_cursor_view();
                    self.set_status(StatusTone::Dirty, "MODIFIED");
                }
            }
            DecodedKey::Delete => {
                if self.select_all {
                    self.push_undo_snapshot();
                    self.content.clear();
                    self.cursor_byte = 0;
                    self.select_all = false;
                    self.dirty = true;
                    self.sync_cursor_view();
                    self.set_status(StatusTone::Dirty, "MODIFIED");
                } else if self.cursor_byte < self.content.len() {
                    self.push_undo_snapshot();
                    self.content.remove(self.cursor_byte);
                    self.dirty = true;
                    self.sync_cursor_view();
                    self.set_status(StatusTone::Dirty, "MODIFIED");
                }
            }
            DecodedKey::Escape => {
                self.select_all = false;
                self.clear_eacces_banner();
            }
            DecodedKey::ArrowLeft => {
                self.select_all = false;
                self.cursor_byte = prev_char_boundary(&self.content, self.cursor_byte);
                self.sync_cursor_view();
            }
            DecodedKey::ArrowRight => {
                self.select_all = false;
                self.cursor_byte = next_char_boundary(&self.content, self.cursor_byte);
                self.sync_cursor_view();
            }
            DecodedKey::ArrowUp => {
                self.select_all = false;
                let (l, c) = byte_to_line_col(&self.content, self.cursor_byte);
                if l > 0 {
                    self.cursor_byte = line_col_to_byte(&self.content, l - 1, c);
                    self.sync_cursor_view();
                }
            }
            DecodedKey::ArrowDown => {
                self.select_all = false;
                let (l, c) = byte_to_line_col(&self.content, self.cursor_byte);
                let total = count_lines(&self.content);
                if l + 1 < total {
                    self.cursor_byte = line_col_to_byte(&self.content, l + 1, c);
                    self.sync_cursor_view();
                }
            }
            DecodedKey::Home => {
                self.select_all = false;
                let (l, _) = byte_to_line_col(&self.content, self.cursor_byte);
                self.cursor_byte = line_col_to_byte(&self.content, l, 0);
                self.sync_cursor_view();
            }
            DecodedKey::End => {
                self.select_all = false;
                let (l, _) = byte_to_line_col(&self.content, self.cursor_byte);
                self.cursor_byte = line_col_to_byte(&self.content, l, usize::MAX);
                self.sync_cursor_view();
            }
            DecodedKey::PageUp => {
                self.select_all = false;
                let (l, c) = byte_to_line_col(&self.content, self.cursor_byte);
                let nl = l.saturating_sub(EDITOR_VP.visible_rows());
                self.cursor_byte = line_col_to_byte(&self.content, nl, c);
                self.sync_cursor_view();
            }
            DecodedKey::PageDown => {
                self.select_all = false;
                let (l, c) = byte_to_line_col(&self.content, self.cursor_byte);
                let total = count_lines(&self.content);
                let nl = (l + EDITOR_VP.visible_rows()).min(total.saturating_sub(1));
                self.cursor_byte = line_col_to_byte(&self.content, nl, c);
                self.sync_cursor_view();
            }
            DecodedKey::Shortcut(ShortcutAction::Save) => self.save_current_file(transport),
            DecodedKey::Shortcut(ShortcutAction::Copy) => self.copy_to_clipboard(win),
            DecodedKey::Shortcut(ShortcutAction::Paste) => self.paste_from_clipboard(win),
            DecodedKey::Shortcut(ShortcutAction::Cut) => {
                self.copy_to_clipboard(win);
                if self.select_all {
                    self.push_undo_snapshot();
                    self.content.clear();
                    self.cursor_byte = 0;
                    self.select_all = false;
                    self.dirty = true;
                    self.sync_cursor_view();
                }
            }
            DecodedKey::Shortcut(ShortcutAction::SelectAll) => {
                self.select_all = true;
                self.set_status(StatusTone::Ready, "ALL SEL");
            }
            DecodedKey::Shortcut(ShortcutAction::NewFile) => self.create_new_note(transport),
            DecodedKey::Shortcut(ShortcutAction::OpenFile) => self.refresh_dir_list(transport),
            DecodedKey::Shortcut(ShortcutAction::Undo) => self.apply_undo(),
            DecodedKey::Shortcut(ShortcutAction::Quit) => win.exit(0),
        }
    }

    fn handle_pointer_click<T: VfsIpcTransport>(
        &mut self,
        win: &mut SandboxWindow,
        transport: &mut T,
        px: i32,
        py: i32,
    ) {
        if px < 0 || py < 0 {
            return;
        }
        let x = px as u32;
        let y = py as u32;

        // 1) 頂部工具列按鈕：[SAVE] [CPY] [PST]
        if y < HEADER_H {
            if (214..248).contains(&x) {
                self.save_current_file(transport);
            } else if (252..282).contains(&x) {
                self.copy_to_clipboard(win);
            } else if (286..316).contains(&x) {
                self.paste_from_clipboard(win);
            }
            return;
        }

        // 2) 左側 /home <-> /tmp 目錄切換與 [+][D][R] 按鈕
        if x < SIDEBAR_W && y < STATUS_Y {
            if (HEADER_H..HEADER_H + 14).contains(&y) {
                if x < 42 {
                    self.switch_active_dir(transport);
                } else if (43..56).contains(&x) {
                    self.create_new_note(transport);
                } else if (57..70).contains(&x) {
                    self.delete_current_file(transport);
                } else if (71..85).contains(&x) {
                    self.clear_eacces_banner();
                    self.refresh_dir_list(transport);
                    if self.status_tone != StatusTone::Error {
                        self.set_status(StatusTone::Ready, "REFRESHED");
                    }
                }
                return;
            }
            let list_top = HEADER_H + 16;
            if y >= list_top {
                let row = ((y - list_top) / 12) as usize;
                if row < self.files.len() {
                    let path = format!("{}/{}", self.active_dir, self.files[row].name);
                    self.open_file(transport, &path);
                }
            }
            return;
        }

        // 3) 右側編輯視口點擊定位游標
        if x >= EDITOR_VP.x && y >= EDITOR_VP.y && y < STATUS_Y {
            let rel_row = (y.saturating_sub(EDITOR_VP.y + 2) / CELL_H) as usize;
            let text_x = EDITOR_VP.text_origin_x();
            let rel_col = if x >= text_x {
                ((x - text_x) / CELL_W) as usize
            } else {
                0
            };
            let target_line = self.view.scroll_y.saturating_add(rel_row);
            let target_col = self.view.scroll_x.saturating_add(rel_col);
            self.select_all = false;
            self.cursor_byte = line_col_to_byte(&self.content, target_line, target_col);
            self.sync_cursor_view();
        }
    }

    fn step_with_transport<T: VfsIpcTransport>(
        &mut self,
        win: &mut SandboxWindow,
        transport: &mut T,
    ) {
        if !self.initialized_fs {
            self.bootstrap_fs(win, transport);
        }

        match win.take_menu_command() {
            CMD_NEW_NOTE => self.create_new_note(transport),
            CMD_SAVE_NOTE => self.save_current_file(transport),
            CMD_REFRESH_HOME => {
                self.clear_eacces_banner();
                self.refresh_dir_list(transport);
                if self.status_tone != StatusTone::Error {
                    self.set_status(StatusTone::Ready, "REFRESHED");
                }
            }
            CMD_SWITCH_DIR => self.switch_active_dir(transport),
            CMD_DELETE_NOTE => self.delete_current_file(transport),
            CMD_RENAME_BAK => self.rename_current_to_bak(transport),
            CMD_UNDO_EDIT => self.apply_undo(),
            CMD_COPY_CLIP => self.copy_to_clipboard(win),
            CMD_PASTE_CLIP => self.paste_from_clipboard(win),
            CMD_SELECT_ALL => {
                self.select_all = true;
                self.set_status(StatusTone::Ready, "ALL SEL");
            }
            SANDBOX_CMD_THEME_VIOLET => self.theme_idx = 0,
            SANDBOX_CMD_THEME_EMERALD => self.theme_idx = 1,
            SANDBOX_CMD_THEME_AMBER => self.theme_idx = 2,
            SANDBOX_CMD_GRACEFUL_EXIT => win.exit(0),
            SANDBOX_CMD_TRIGGER_HANG => win.enter_infinite_hang_loop_test(),
            SANDBOX_CMD_TRIGGER_FAULT => win.trigger_guard_page_fault_test(),
            _ => {}
        }

        // 先消費擴展控制頁內已提交的 UTF-8 IME 字串，確保與同幀的 Ctrl+S / Enter 保持時序一致
        let committed = win.poll_ime_commit();
        if !committed.is_empty() {
            self.insert_utf8_text(&committed, StatusTone::Dirty, "IME");
        }
        win.sync_ime_preedit(&mut self.preedit);

        while let Some(kev) = win.pop_key() {
            if let Some(decoded) = self.decoder.feed(kev) {
                self.handle_decoded_key(win, transport, decoded);
            }
        }

        let ptr = win.pointer();
        let down = (ptr.buttons & 1) != 0;
        if down && !self.prev_mouse_down {
            self.handle_pointer_click(win, transport, ptr.x, ptr.y);
        }
        self.prev_mouse_down = down;

        if let Some((sx, sy)) = self.render(win) {
            win.report_ime_spot(sx, sy);
        }
    }

    fn render(&self, win: &mut SandboxWindow) -> Option<(u32, u32)> {
        let th = THEMES[self.theme_idx % THEMES.len()];
        win.fill_canvas(th.chrome_bg);

        // 1) 頂部標題與快捷按鈕列
        win.fill_rect(0, 0, CANVAS_WIDTH, HEADER_H, th.chrome_bg);
        win.fill_rect(0, HEADER_H - 1, CANVAS_WIDTH, 1, th.border);
        draw_text_clipped(win, 4, 4, 46, "NOTEPAD", th.accent);

        let cur_in_active_dir = self
            .current_path
            .strip_prefix(self.active_dir)
            .and_then(|rest| rest.strip_prefix('/'));
        let short_name = cur_in_active_dir.unwrap_or(&self.current_path);
        let mut title_buf = StackBuf::<64>::new();
        let _ = core::fmt::Write::write_str(&mut title_buf, short_name);
        if self.dirty {
            let _ = core::fmt::Write::write_str(&mut title_buf, "*");
        }
        draw_text_clipped(win, 54, 4, 156, title_buf.as_str(), 0xFFF8_FAFC);

        // [SAVE] [CPY] [PST]
        win.fill_rect(214, 2, 34, 12, th.accent);
        draw_text_clipped(win, 219, 4, 26, "SAVE", 0xFF0F_172A);
        win.fill_rect(252, 2, 30, 12, th.btn_bg);
        draw_text_clipped(win, 258, 4, 22, "CPY", 0xFFE2_E8F0);
        win.fill_rect(286, 2, 30, 12, th.btn_bg);
        draw_text_clipped(win, 292, 4, 22, "PST", 0xFFE2_E8F0);

        // 2) 左側 /home <-> /tmp 檔案清單側欄
        win.fill_rect(0, HEADER_H, SIDEBAR_W, STATUS_Y - HEADER_H, th.sidebar_bg);
        win.fill_rect(SIDEBAR_W, HEADER_H, 2, STATUS_Y - HEADER_H, th.border);
        win.fill_rect(2, HEADER_H + 2, 39, 10, th.btn_bg);
        draw_text_clipped(win, 4, HEADER_H + 3, 36, self.active_dir, th.accent);
        win.fill_rect(43, HEADER_H + 2, 13, 10, th.btn_bg);
        draw_text_clipped(win, 46, HEADER_H + 3, 8, "+", 0xFFF8_FAFC);
        win.fill_rect(57, HEADER_H + 2, 13, 10, th.btn_bg);
        draw_text_clipped(win, 60, HEADER_H + 3, 8, "D", 0xFFFCA5A5);
        win.fill_rect(71, HEADER_H + 2, 13, 10, th.btn_bg);
        draw_text_clipped(win, 74, HEADER_H + 3, 8, "R", 0xFFF8_FAFC);
        win.fill_rect(0, HEADER_H + 14, SIDEBAR_W, 1, th.border);

        let list_top = HEADER_H + 16;
        let max_rows = ((STATUS_Y - list_top) / 12) as usize;
        for (idx, ent) in self.files.iter().take(max_rows).enumerate() {
            let ry = list_top + (idx as u32) * 12;
            let is_cur = cur_in_active_dir == Some(ent.name.as_str());
            if is_cur {
                win.fill_rect(2, ry, SIDEBAR_W - 4, 11, th.sidebar_active);
                win.fill_rect(2, ry, 2, 11, th.accent);
            }
            let fg = if is_cur { 0xFFFF_FFFF } else { 0xFFCB_D5E1 };
            draw_text_clipped(win, 6, ry + 2, SIDEBAR_W - 8, &ent.name, fg);
        }

        // 3) 右側可捲動多行編輯視口（如有 EACCES 權限拒絕橫幅則置頂顯示）
        let mut active_vp = EDITOR_VP;
        if let Some(ref msg) = self.eacces_banner {
            let banner_h = 13u32;
            win.fill_rect(EDITOR_VP.x, EDITOR_VP.y, EDITOR_VP.width, banner_h, BANNER_EACCES_BG);
            draw_text_clipped(
                win,
                EDITOR_VP.x + 4,
                EDITOR_VP.y + 2,
                EDITOR_VP.width.saturating_sub(6),
                msg,
                BANNER_EACCES_FG,
            );
            active_vp.y = EDITOR_VP.y + banner_h;
            active_vp.height = EDITOR_VP.height.saturating_sub(banner_h);
        }
        let (_, spot) = self
            .view
            .render_with_preedit(win, &active_vp, &th.text, &self.content, true, &self.preedit);

        // 4) 底部狀態列與彩色徽章
        win.fill_rect(0, STATUS_Y, CANVAS_WIDTH, CANVAS_HEIGHT - STATUS_Y, th.chrome_bg);
        win.fill_rect(0, STATUS_Y, CANVAS_WIDTH, 1, th.border);
        win.fill_rect(2, STATUS_Y + 2, 84, 10, self.status_tone.color());
        draw_text_clipped(win, 6, STATUS_Y + 3, 76, &self.status_text, 0xFF0B_1020);

        let mut pos_buf = StackBuf::<64>::new();
        let _ = core::fmt::Write::write_fmt(
            &mut pos_buf,
            format_args!(
                "L{}:C{} {}B U{}",
                self.view.cursor_line + 1,
                self.view.cursor_col + 1,
                self.content.len(),
                self.undo_stack.len()
            ),
        );
        draw_text_clipped(win, 92, STATUS_Y + 3, 148, pos_buf.as_str(), 0xFFCB_D5E1);
        draw_text_clipped(win, 244, STATUS_Y + 3, 74, "^S ^Z ^C", th.accent);
        spot
    }
}

impl LiberateWindowApp for NotePadApp {
    fn on_init(&mut self, win: &mut SandboxWindow) {
        let mut menu = GlobalMenuBarExport::new(
            win.window_id(),
            AppPersonalityOrigin::NativeLiberate,
            "NotePad v1.2",
            &[("File", 10), ("Edit", 20), ("Theme", 30)],
        );

        let _ = menu.add_subitem(0, MenuSubItem::new(CMD_NEW_NOTE, "New Note", "N"));
        let _ = menu.add_subitem(0, MenuSubItem::new(CMD_SAVE_NOTE, "Save File", "S"));
        let _ = menu.add_subitem(0, MenuSubItem::new(CMD_SWITCH_DIR, "Switch /home /tmp", ""));
        let _ = menu.add_subitem(0, MenuSubItem::new(CMD_RENAME_BAK, "Rename .bak/.txt", ""));
        let _ = menu.add_subitem(0, MenuSubItem::new(CMD_DELETE_NOTE, "Delete Current", ""));
        let _ = menu.add_subitem(0, MenuSubItem::new(CMD_REFRESH_HOME, "Refresh Dir", "R"));
        let _ = menu.add_subitem(0, MenuSubItem::separator());
        let _ = menu.add_subitem(0, MenuSubItem::new(SANDBOX_CMD_GRACEFUL_EXIT, "Quit NotePad", "Q"));

        let _ = menu.add_subitem(1, MenuSubItem::new(CMD_UNDO_EDIT, "Undo", "Z"));
        let _ = menu.add_subitem(1, MenuSubItem::new(CMD_COPY_CLIP, "Copy Line", "C"));
        let _ = menu.add_subitem(1, MenuSubItem::new(CMD_PASTE_CLIP, "Paste Clipboard", "V"));
        let _ = menu.add_subitem(1, MenuSubItem::new(CMD_SELECT_ALL, "Select All", "A"));

        let _ = menu.add_subitem(2, MenuSubItem::new(SANDBOX_CMD_THEME_VIOLET, "Liberate Violet", ""));
        let _ = menu.add_subitem(2, MenuSubItem::new(SANDBOX_CMD_THEME_EMERALD, "Emerald Forest", ""));
        let _ = menu.add_subitem(2, MenuSubItem::new(SANDBOX_CMD_THEME_AMBER, "Amber Paper", ""));
        let _ = menu.add_subitem(2, MenuSubItem::separator());
        let _ = menu.add_subitem(2, MenuSubItem::new(SANDBOX_CMD_TRIGGER_HANG, "Trigger #HANG", ""));
        let _ = menu.add_subitem(2, MenuSubItem::new(SANDBOX_CMD_TRIGGER_FAULT, "Trigger #PF", ""));
        win.publish_menu(&menu);
    }

    fn on_frame(&mut self, win: &mut SandboxWindow) {
        let mut live = LiveVfsTransport;
        self.step_with_transport(win, &mut live);
    }
}

liberate_app_main!(NotePadApp::new());

#[cfg(not(target_os = "none"))]
fn main() {}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeMap;
    use liberate_sdk::{
        mb_push_key_event, KEY_BACKSPACE, KEY_END, KEY_ENTER, MOD_CTRL, MOD_SHIFT,
        VFS_IPC_REGION_OFFSET,
    };

    struct HostMockVfs {
        files: BTreeMap<String, Vec<u8>>,
        deny_home: bool,
    }

    impl HostMockVfs {
        fn new() -> Self {
            Self {
                files: BTreeMap::new(),
                deny_home: false,
            }
        }
    }

    impl VfsIpcTransport for HostMockVfs {
        fn transact(&mut self, region: &mut [u8]) -> i64 {
            let rd = |off: usize| -> u32 {
                let r = off - VFS_IPC_REGION_OFFSET;
                u32::from_le_bytes([region[r], region[r + 1], region[r + 2], region[r + 3]])
            };
            let wr = |buf: &mut [u8], off: usize, v: u32| {
                let r = off - VFS_IPC_REGION_OFFSET;
                buf[r..r + 4].copy_from_slice(&v.to_le_bytes());
            };
            let op = rd(0x704);
            let offset = rd(0x710) as usize;
            let plen = rd(0x714) as usize;
            let dlen = rd(0x718) as usize;
            let pbase = 0x720 - VFS_IPC_REGION_OFFSET;
            let dbase = liberate_sdk::syscall::VFS_IPC_DATA_OFFSET - VFS_IPC_REGION_OFFSET;
            let path = String::from(core::str::from_utf8(&region[pbase..pbase + plen]).unwrap());

            if self.deny_home && (path == "/home" || path.starts_with("/home/")) {
                wr(region, 0x708, (-13i32) as u32);
                return -13;
            }
            if !path.starts_with("/home") && !path.starts_with("/tmp") {
                wr(region, 0x708, (-13i32) as u32);
                return -13;
            }

            match op {
                1 => {
                    let prefix = format!("{}/", path.trim_end_matches('/'));
                    let mut out = String::new();
                    for (k, v) in &self.files {
                        if let Some(name) = k.strip_prefix(&prefix) {
                            if !name.contains('/') {
                                out.push_str(&format!("F {} {}\n", v.len(), name));
                            }
                        }
                    }
                    let b = out.as_bytes();
                    region[dbase..dbase + b.len()].copy_from_slice(b);
                    wr(region, 0x708, 0);
                    wr(region, 0x718, b.len() as u32);
                    b.len() as i64
                }
                2 => {
                    let Some(data) = self.files.get(&path) else {
                        wr(region, 0x708, (-2i32) as u32);
                        return -2;
                    };
                    let slice = if offset >= data.len() {
                        &[][..]
                    } else {
                        &data[offset..(offset + 2048).min(data.len())]
                    };
                    region[dbase..dbase + slice.len()].copy_from_slice(slice);
                    wr(region, 0x708, 0);
                    wr(region, 0x718, slice.len() as u32);
                    wr(region, 0x71C, data.len() as u32);
                    slice.len() as i64
                }
                3 => {
                    let chunk = region[dbase..dbase + dlen].to_vec();
                    let ent = self.files.entry(path).or_default();
                    if offset == 0 {
                        *ent = chunk;
                    } else {
                        if ent.len() < offset + dlen {
                            ent.resize(offset + dlen, 0);
                        }
                        ent[offset..offset + dlen].copy_from_slice(&chunk);
                    }
                    wr(region, 0x708, 0);
                    wr(region, 0x718, dlen as u32);
                    wr(region, 0x71C, ent.len() as u32);
                    dlen as i64
                }
                6 => {
                    if self.files.remove(&path).is_some() {
                        wr(region, 0x708, 0);
                        0
                    } else {
                        wr(region, 0x708, (-2i32) as u32);
                        -2
                    }
                }
                7 => {
                    let dst = String::from(core::str::from_utf8(&region[dbase..dbase + dlen]).unwrap());
                    let Some(data) = self.files.remove(&path) else {
                        wr(region, 0x708, (-2i32) as u32);
                        return -2;
                    };
                    self.files.insert(dst, data);
                    wr(region, 0x708, 0);
                    0
                }
                _ => -22,
            }
        }
    }

    #[test]
    fn verify_step21c_notepad_edit_save_and_clipboard_roundtrip() {
        let mut win = SandboxWindow::new_test_instance();
        let mut vfs = HostMockVfs::new();
        vfs.files
            .insert(String::from("/home/hello.txt"), b"Hi ".to_vec());

        let mut app = NotePadApp::new();
        app.on_init(&mut win);
        app.step_with_transport(&mut win, &mut vfs);
        assert_eq!(app.current_path, "/home/hello.txt");
        assert_eq!(app.content, "Hi ");

        mb_push_key_event(win.mailbox_bytes_mut(), KEY_END, 0, true);
        mb_push_key_event(win.mailbox_bytes_mut(), 24, MOD_SHIFT, true);
        mb_push_key_event(win.mailbox_bytes_mut(), 31, MOD_SHIFT, true);
        mb_push_key_event(win.mailbox_bytes_mut(), 2, MOD_SHIFT, true);
        mb_push_key_event(win.mailbox_bytes_mut(), KEY_BACKSPACE, 0, true);
        mb_push_key_event(win.mailbox_bytes_mut(), 2, MOD_SHIFT, true);
        mb_push_key_event(win.mailbox_bytes_mut(), 31, MOD_CTRL, true);
        app.step_with_transport(&mut win, &mut vfs);

        assert_eq!(app.content, "Hi OS!");
        assert!(!app.dirty);
        assert_eq!(vfs.files.get("/home/hello.txt").unwrap().as_slice(), b"Hi OS!");
        assert_eq!(win.pixel_at(4, STATUS_Y + 4), Some(STATUS_COLOR_SAVED));

        mb_push_key_event(win.mailbox_bytes_mut(), 46, MOD_CTRL, true);
        app.step_with_transport(&mut win, &mut vfs);
        let (_, clip) = win.read_clipboard();
        assert_eq!(clip, "Hi OS!");

        mb_push_key_event(win.mailbox_bytes_mut(), KEY_ENTER, 0, true);
        mb_push_key_event(win.mailbox_bytes_mut(), 47, MOD_CTRL, true);
        mb_push_key_event(win.mailbox_bytes_mut(), 31, MOD_CTRL, true);
        app.step_with_transport(&mut win, &mut vfs);
        assert_eq!(app.content, "Hi OS!\nHi OS!");
        assert_eq!(
            vfs.files.get("/home/hello.txt").unwrap().as_slice(),
            b"Hi OS!\nHi OS!"
        );
    }

    #[test]
    fn verify_step22b_notepad_v11_initial_open_undo_dir_switch_and_eacces_banner() {
        let mut win = SandboxWindow::new_test_instance();
        win.set_test_initial_open_path("/tmp/scratch.txt");
        let mut vfs = HostMockVfs::new();
        vfs.files
            .insert(String::from("/tmp/scratch.txt"), b"TMP-OK".to_vec());
        vfs.files
            .insert(String::from("/home/welcome.txt"), b"HOME-TXT".to_vec());

        let mut app = NotePadApp::new();
        app.on_init(&mut win);
        app.step_with_transport(&mut win, &mut vfs);
        assert_eq!(app.active_dir, "/tmp");
        assert_eq!(app.current_path, "/tmp/scratch.txt");
        assert_eq!(app.content, "TMP-OK");

        // 輸入 "!" 再 Ctrl+Z 復原
        mb_push_key_event(win.mailbox_bytes_mut(), 2, MOD_SHIFT, true); // '!'
        app.step_with_transport(&mut win, &mut vfs);
        assert_eq!(app.content, "TMP-OK!");
        mb_push_key_event(win.mailbox_bytes_mut(), 44, MOD_CTRL, true); // Ctrl+Z
        app.step_with_transport(&mut win, &mut vfs);
        assert_eq!(app.content, "TMP-OK");

        // 改名 .txt -> .bak 再刪除
        app.rename_current_to_bak(&mut vfs);
        assert_eq!(app.current_path, "/tmp/scratch.bak");
        assert!(vfs.files.contains_key("/tmp/scratch.bak"));
        app.delete_current_file(&mut vfs);
        assert!(!vfs.files.contains_key("/tmp/scratch.bak"));

        // 切換回 /home 並在能力被撤銷時確認彈出 EACCES 紅燈與橫幅
        vfs.deny_home = true;
        app.switch_active_dir(&mut vfs);
        app.render(&mut win);
        assert_eq!(app.active_dir, "/home");
        assert!(app.eacces_banner.is_some());
        assert_eq!(win.pixel_at(4, STATUS_Y + 4), Some(STATUS_COLOR_ERR));
        assert_eq!(win.pixel_at(EDITOR_VP.x + 2, EDITOR_VP.y + 2), Some(BANNER_EACCES_BG));
    }

    #[test]
    fn verify_step23b_notepad_v12_utf8_ime_preedit_undo_and_clipboard() {
        let mut win = SandboxWindow::new_test_instance();
        let mut vfs = HostMockVfs::new();
        let mut app = NotePadApp::new();
        app.step_with_transport(&mut win, &mut vfs);

        // 1) 注入開頭 UTF-8 預組字與游標 spot 回報檢查
        win.set_test_ime_preedit("竹戈");
        app.step_with_transport(&mut win, &mut vfs);
        assert_eq!(app.preedit, "竹戈");
        let (sx0, sy0) = win.test_ime_spot();
        assert!(sx0 > EDITOR_VP.text_origin_x() && sy0 >= EDITOR_VP.y);

        // 2) 全選後經控制頁提交繁中、韓文與日文 UTF-8 字串並清空預組字
        app.select_all = true;
        win.set_test_ime_preedit("");
        assert!(win.push_test_ime_commit("香港"));
        app.step_with_transport(&mut win, &mut vfs);
        assert_eq!(app.content, "香港");
        assert_eq!(app.view.cursor_col, 2);

        assert!(win.push_test_ime_commit("한글日本語"));
        app.step_with_transport(&mut win, &mut vfs);
        assert_eq!(app.content, "香港한글日本語");
        assert_eq!(app.view.cursor_col, 7);

        // 3) 單次 Ctrl+Z Undo 必須完整復原整段提交詞「한글日本語」
        app.apply_undo();
        assert_eq!(app.content, "香港");

        // 4) UTF-8 剪貼簿貼上不再過濾非 ASCII CJK 字元
        win.write_clipboard(10, "世界!");
        app.paste_from_clipboard(&win);
        assert_eq!(app.content, "香港世界!");

        // 5) 存檔並驗證 sys-vfsd 落盤為完整 UTF-8 位元組
        app.save_current_file(&mut vfs);
        assert_eq!(app.status_tone, StatusTone::Saved);
        assert_eq!(
            vfs.files.get(&app.current_path).map(|v| v.as_slice()),
            Some("香港世界!".as_bytes())
        );

        // 6) 確認 CJK 雙倍格距計算正確
        assert_eq!(liberate_sdk::text::char_display_cols('A'), 1);
        assert_eq!(liberate_sdk::text::char_display_cols('香'), 2);
        assert_eq!(liberate_sdk::text::str_display_cols("A香한あ"), 7);
    }

}
