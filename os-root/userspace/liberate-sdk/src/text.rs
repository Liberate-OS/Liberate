//! Liberate User-Space 系統字型文字繪製與可捲動文字視口（`#![no_std]`、`#![forbid(unsafe_code)]`）
//!
//! 零內嵌點陣字型：執行期直接透過 `SyscallId::IpcCall("FNT1")` 呼叫系統唯一掛載的
//! `services-font` 動態 TrueType/OpenType 引擎（等寬預設 **JetBrains Mono**、UI 預設 **Inter**，
//! 並自動銜接 **Noto Sans CJK** 繁中／日／韓字元回退）。

#![forbid(unsafe_code)]

use abi::ipc_proto::{
    FONT_IPC_FAMILY_MONO, FONT_IPC_FAMILY_UI_SANS, FONT_IPC_WEIGHT_BOLD, FONT_IPC_WEIGHT_REGULAR,
    MAILBOX_FONT_TEXT_CAP, MAILBOX_OFF_FONT_COLOR, MAILBOX_OFF_FONT_FAMILY,
    MAILBOX_OFF_FONT_LINE_H, MAILBOX_OFF_FONT_MAGIC, MAILBOX_OFF_FONT_MAX_W, MAILBOX_OFF_FONT_OP,
    MAILBOX_OFF_FONT_SIZE_PX, MAILBOX_OFF_FONT_TEXT_LEN, MAILBOX_OFF_FONT_WEIGHT,
    MAILBOX_OFF_FONT_X, MAILBOX_OFF_FONT_Y, USER_FONT_IPC_MAGIC,
};
#[cfg(target_os = "none")]
use abi::ipc_proto::{FONT_IPC_OP_DRAW_TEXT, FONT_IPC_OP_MEASURE_TEXT, MAILBOX_OFF_FONT_OUT_W};

use crate::syscall::{transact_font_mailbox_ipc, FONT_IPC_HEADER_LEN};
use crate::window::{SandboxWindow, CANVAS_WIDTH};

/// JetBrains Mono 10px（`line_height = 12`）對應標準等寬格距（600/1000 em = 6px）
pub const GLYPH_W: u32 = 6;
pub const GLYPH_H: u32 = 10;
pub const CELL_W: u32 = 6;
pub const CELL_H: u32 = 12;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FontFamily {
    /// 系統比例介面字型（Inter + Noto Sans CJK）
    UiSans,
    /// 系統等寬程式碼／編輯器／終端機字型（JetBrains Mono + Noto Sans CJK）
    Mono,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FontWeight {
    Regular,
    Bold,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TextStyle {
    pub family: FontFamily,
    pub weight: FontWeight,
    pub size_px: u8,
    pub line_height: u8,
}

impl TextStyle {
    /// 編輯器與終端機標準等寬字型（JetBrains Mono 10px / 行高 12px）
    pub const fn mono() -> Self {
        Self {
            family: FontFamily::Mono,
            weight: FontWeight::Regular,
            size_px: 10,
            line_height: 12,
        }
    }

    /// 緊湊標題列／狀態列／側欄等寬字型（JetBrains Mono 9px / 行高 11px）
    pub const fn mono_compact() -> Self {
        Self {
            family: FontFamily::Mono,
            weight: FontWeight::Regular,
            size_px: 9,
            line_height: 11,
        }
    }

    /// 系統介面比例字型（Inter 10px / 行高 12px）
    pub const fn ui_sans() -> Self {
        Self {
            family: FontFamily::UiSans,
            weight: FontWeight::Regular,
            size_px: 10,
            line_height: 12,
        }
    }

    /// 系統介面粗體字型（Inter Bold 10px / 行高 12px）
    pub const fn ui_sans_bold() -> Self {
        Self {
            family: FontFamily::UiSans,
            weight: FontWeight::Bold,
            size_px: 10,
            line_height: 12,
        }
    }
}

#[inline]
fn put_u32(hdr: &mut [u8; FONT_IPC_HEADER_LEN], abs_off: usize, val: u32) {
    let rel = abs_off - MAILBOX_OFF_FONT_MAGIC;
    hdr[rel..rel + 4].copy_from_slice(&val.to_le_bytes());
}

#[inline]
fn get_u32(hdr: &[u8; FONT_IPC_HEADER_LEN], abs_off: usize) -> u32 {
    let rel = abs_off - MAILBOX_OFF_FONT_MAGIC;
    u32::from_le_bytes([hdr[rel], hdr[rel + 1], hdr[rel + 2], hdr[rel + 3]])
}

#[inline]
fn clamp_utf8_prefix(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn fill_font_header(
    hdr: &mut [u8; FONT_IPC_HEADER_LEN],
    op: u32,
    style: TextStyle,
    x: u32,
    y: u32,
    max_width: u32,
    color: u32,
    text_len: usize,
) {
    hdr.fill(0);
    put_u32(hdr, MAILBOX_OFF_FONT_MAGIC, USER_FONT_IPC_MAGIC);
    put_u32(hdr, MAILBOX_OFF_FONT_OP, op);
    put_u32(
        hdr,
        MAILBOX_OFF_FONT_FAMILY,
        match style.family {
            FontFamily::UiSans => FONT_IPC_FAMILY_UI_SANS,
            FontFamily::Mono => FONT_IPC_FAMILY_MONO,
        },
    );
    put_u32(
        hdr,
        MAILBOX_OFF_FONT_WEIGHT,
        match style.weight {
            FontWeight::Regular => FONT_IPC_WEIGHT_REGULAR,
            FontWeight::Bold => FONT_IPC_WEIGHT_BOLD,
        },
    );
    put_u32(hdr, MAILBOX_OFF_FONT_SIZE_PX, style.size_px as u32);
    put_u32(hdr, MAILBOX_OFF_FONT_LINE_H, style.line_height as u32);
    put_u32(hdr, MAILBOX_OFF_FONT_X, x);
    put_u32(hdr, MAILBOX_OFF_FONT_Y, y);
    put_u32(hdr, MAILBOX_OFF_FONT_MAX_W, max_width);
    put_u32(hdr, MAILBOX_OFF_FONT_COLOR, color);
    put_u32(hdr, MAILBOX_OFF_FONT_TEXT_LEN, text_len as u32);
}

/// 透過系統字型引擎量測字串像素寬度（支援 JetBrains Mono / Inter 與 CJK）
pub fn measure_text(style: TextStyle, text: &str) -> u32 {
    if text.is_empty() {
        return 0;
    }
    let clipped = clamp_utf8_prefix(text, MAILBOX_FONT_TEXT_CAP);
    #[cfg(target_os = "none")]
    {
        let mut hdr = [0u8; FONT_IPC_HEADER_LEN];
        fill_font_header(
            &mut hdr,
            FONT_IPC_OP_MEASURE_TEXT,
            style,
            0,
            0,
            0,
            0,
            clipped.len(),
        );
        let ret = transact_font_mailbox_ipc(&mut hdr, clipped.as_bytes());
        if ret >= 0 {
            get_u32(&hdr, MAILBOX_OFF_FONT_OUT_W)
        } else {
            (clipped.chars().count() as u32).saturating_mul(CELL_W)
        }
    }
    #[cfg(not(target_os = "none"))]
    {
        let _ = (get_u32, fill_font_header, transact_font_mailbox_ipc);
        let adv = ((style.size_px as u32) * 6).div_ceil(10).max(4);
        let mut w = 0u32;
        for ch in clipped.chars() {
            w = w.saturating_add(if ch.is_ascii() { adv } else { style.size_px as u32 });
        }
        w
    }
}

/// 以指定系統字型樣式在沙盒畫布繪製單行裁切文字（直通核心 `services-font`），回傳繪製寬度
pub fn draw_text_styled(
    win: &mut SandboxWindow,
    x: u32,
    y: u32,
    max_width: u32,
    text: &str,
    color: u32,
    style: TextStyle,
) -> u32 {
    if text.is_empty() || max_width == 0 || x >= CANVAS_WIDTH {
        return 0;
    }
    let clipped = clamp_utf8_prefix(text, MAILBOX_FONT_TEXT_CAP);
    #[cfg(target_os = "none")]
    {
        let _ = win;
        let mut hdr = [0u8; FONT_IPC_HEADER_LEN];
        fill_font_header(
            &mut hdr,
            FONT_IPC_OP_DRAW_TEXT,
            style,
            x,
            y,
            max_width,
            color,
            clipped.len(),
        );
        let ret = transact_font_mailbox_ipc(&mut hdr, clipped.as_bytes());
        if ret >= 0 {
            get_u32(&hdr, MAILBOX_OFF_FONT_OUT_W)
        } else {
            0
        }
    }
    #[cfg(not(target_os = "none"))]
    {
        // 離線宿主單元測試（無核心字型服務運行）：僅繪出最小幾何外框佔位以供版面測試驗證，零點陣字型表
        let adv = ((style.size_px as u32) * 6).div_ceil(10).max(4);
        let limit = x.saturating_add(max_width).min(CANVAS_WIDTH);
        let mut cx = x;
        let gh = (style.size_px as u32).saturating_sub(2).max(4);
        for ch in clipped.chars() {
            let cw = if ch.is_ascii() { adv } else { style.size_px as u32 };
            if cx.saturating_add(cw) > limit {
                break;
            }
            if ch != ' ' {
                win.fill_rect(cx + 1, y + 1, cw.saturating_sub(2).max(1), gh, color);
            }
            cx = cx.saturating_add(cw);
        }
        cx.saturating_sub(x)
    }
}

/// 以系統等寬字型（JetBrains Mono）繪製單行文字並限制最大寬度
#[inline]
pub fn draw_text_clipped(
    win: &mut SandboxWindow,
    x: u32,
    y: u32,
    max_width: u32,
    text: &str,
    color: u32,
) -> u32 {
    draw_text_styled(win, x, y, max_width, text, color, TextStyle::mono_compact())
}

/// 以系統等寬字型（JetBrains Mono）繪製單行文字至畫布右緣
#[inline]
pub fn draw_text(win: &mut SandboxWindow, x: u32, y: u32, text: &str, color: u32) -> u32 {
    draw_text_clipped(win, x, y, CANVAS_WIDTH.saturating_sub(x), text, color)
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TextViewport {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
    pub show_line_numbers: bool,
    pub gutter_width: u32,
}

impl TextViewport {
    pub const fn new(x: u32, y: u32, width: u32, height: u32) -> Self {
        Self {
            x,
            y,
            width,
            height,
            show_line_numbers: true,
            gutter_width: 22,
        }
    }

    pub const fn text_origin_x(&self) -> u32 {
        self.x + if self.show_line_numbers { self.gutter_width + 3 } else { 3 }
    }

    pub const fn text_width(&self) -> u32 {
        let used = if self.show_line_numbers { self.gutter_width + 8 } else { 8 };
        self.width.saturating_sub(used)
    }

    pub const fn visible_rows(&self) -> usize {
        let inner_h = self.height.saturating_sub(4);
        let rows = (inner_h / CELL_H) as usize;
        if rows == 0 { 1 } else { rows }
    }

    pub const fn visible_cols(&self) -> usize {
        let cols = (self.text_width() / CELL_W) as usize;
        if cols == 0 { 1 } else { cols }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TextPalette {
    pub bg: u32,
    pub gutter_bg: u32,
    pub gutter_fg: u32,
    pub active_line_bg: u32,
    pub text_fg: u32,
    pub cursor_fg: u32,
    pub scrollbar_track: u32,
    pub scrollbar_thumb: u32,
}

impl TextPalette {
    pub const fn dark_violet() -> Self {
        Self {
            bg: 0xFF13_1124,
            gutter_bg: 0xFF1A_1730,
            gutter_fg: 0xFF6E_6894,
            active_line_bg: 0xFF21_1D3B,
            text_fg: 0xFFEB_E8FF,
            cursor_fg: 0xFF9C_7CF8,
            scrollbar_track: 0xFF1E_1A36,
            scrollbar_thumb: 0xFF6B_5BA8,
        }
    }
}

/// 可捲動多行文字渲染狀態（統一使用系統 JetBrains Mono 整行光柵化與自動游標跟隨）
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct ScrollableTextView {
    pub scroll_y: usize,
    pub scroll_x: usize,
    pub cursor_line: usize,
    pub cursor_col: usize,
}


/// 計算單一 Unicode 字元於等寬格網中之視覺欄寬（ASCII 為 1 格，CJK／諺文／假名／全形為 2 格）
pub const fn char_display_cols(ch: char) -> usize {
    if ch.is_ascii() {
        return 1;
    }
    match ch as u32 {
        0x1100..=0x115F
        | 0x2E80..=0x303E
        | 0x3040..=0x30FF
        | 0x3130..=0x318F
        | 0x3400..=0x4DBF
        | 0x4E00..=0x9FFF
        | 0xAC00..=0xD7A3
        | 0xF900..=0xFAFF
        | 0xFE10..=0xFE6F
        | 0xFF00..=0xFF60
        | 0xFFE0..=0xFFE6
        | 0x20000..=0x2FFFF => 2,
        _ => 1,
    }
}

/// 計算字串於等寬格網中之總視覺欄寬
pub fn str_display_cols(s: &str) -> usize {
    let mut cols = 0usize;
    for ch in s.chars() {
        cols = cols.saturating_add(char_display_cols(ch));
    }
    cols
}

fn slice_from_char_col(line: &str, start_col: usize) -> &str {
    if start_col == 0 {
        return line;
    }
    match line.char_indices().nth(start_col) {
        Some((byte_idx, _)) => &line[byte_idx..],
        None => "",
    }
}

fn slice_char_prefix(s: &str, max_chars: usize) -> &str {
    if max_chars == 0 {
        return "";
    }
    match s.char_indices().nth(max_chars) {
        Some((byte_idx, _)) => &s[..byte_idx],
        None => s,
    }
}

impl ScrollableTextView {
    pub const fn new() -> Self {
        Self {
            scroll_y: 0,
            scroll_x: 0,
            cursor_line: 0,
            cursor_col: 0,
        }
    }

    /// 依據真實視覺格寬（CJK 雙寬 2 格、ASCII 1 格）自動調整捲動視窗，確保游標可見
    pub fn ensure_cursor_visible_for_text(&mut self, vp: &TextViewport, text: &str) {
        let rows = vp.visible_rows();
        let vis_cols = vp.visible_cols().max(2);
        if self.cursor_line < self.scroll_y {
            self.scroll_y = self.cursor_line;
        } else if self.cursor_line >= self.scroll_y.saturating_add(rows) {
            self.scroll_y = self.cursor_line.saturating_sub(rows - 1);
        }
        if self.cursor_col < self.scroll_x {
            self.scroll_x = self.cursor_col;
            return;
        }
        let line = text
            .split('\n')
            .nth(self.cursor_line)
            .map(|l| l.strip_suffix('\r').unwrap_or(l))
            .unwrap_or("");
        let target_limit = vis_cols.saturating_sub(2);
        loop {
            let tail = slice_from_char_col(line, self.scroll_x);
            let before = slice_char_prefix(tail, self.cursor_col.saturating_sub(self.scroll_x));
            let rel_cols = str_display_cols(before);
            if rel_cols <= target_limit || self.scroll_x >= self.cursor_col {
                break;
            }
            self.scroll_x += 1;
        }
    }

    pub fn ensure_cursor_visible(&mut self, vp: &TextViewport) {
        let rows = vp.visible_rows();
        let cols = vp.visible_cols();
        if self.cursor_line < self.scroll_y {
            self.scroll_y = self.cursor_line;
        } else if self.cursor_line >= self.scroll_y.saturating_add(rows) {
            self.scroll_y = self.cursor_line.saturating_sub(rows - 1);
        }
        if self.cursor_col < self.scroll_x {
            self.scroll_x = self.cursor_col;
        } else if self.cursor_col >= self.scroll_x.saturating_add(cols) {
            self.scroll_x = self.cursor_col.saturating_sub(cols - 1);
        }
    }

    pub fn scroll_by(&mut self, delta_lines: isize, total_lines: usize, vp: &TextViewport) {
        let rows = vp.visible_rows();
        let max_scroll = total_lines.saturating_sub(rows);
        if delta_lines < 0 {
            self.scroll_y = self.scroll_y.saturating_sub(delta_lines.unsigned_abs());
        } else {
            self.scroll_y = self.scroll_y.saturating_add(delta_lines as usize).min(max_scroll);
        }
    }

    /// 以系統 JetBrains Mono（自動銜接 Noto Sans CJK）繪製多行文字視口、內聯 IME 預組字、游標與捲軸
    ///
    /// 回傳 `(總行數, 畫布內游標像素座標)`，供呼叫端透過 `report_ime_spot` 讓浮動候選窗貼齊游標。
    pub fn render_with_preedit(
        &self,
        win: &mut SandboxWindow,
        vp: &TextViewport,
        palette: &TextPalette,
        text: &str,
        show_cursor: bool,
        preedit: &str,
    ) -> (usize, Option<(u32, u32)>) {
        if vp.width < 8 || vp.height < CELL_H {
            return (0, None);
        }
        win.fill_rect(vp.x, vp.y, vp.width, vp.height, palette.bg);
        if vp.show_line_numbers && vp.gutter_width < vp.width {
            win.fill_rect(vp.x, vp.y, vp.gutter_width, vp.height, palette.gutter_bg);
        }

        let style = TextStyle::mono();
        let vis_rows = vp.visible_rows();
        let vis_cols = vp.visible_cols();
        let text_x = vp.text_origin_x();
        let text_w = vp.text_width();

        let mut cursor_pixel_offset: Option<u32> = None;
        let mut total_lines = 0usize;
        for (line_idx, raw_line) in text.split('\n').enumerate() {
            total_lines = line_idx + 1;
            if line_idx < self.scroll_y || line_idx >= self.scroll_y.saturating_add(vis_rows) {
                continue;
            }
            let row_slot = line_idx - self.scroll_y;
            let row_y = vp.y + 2 + (row_slot as u32) * CELL_H;

            if line_idx == self.cursor_line {
                let hl_x = if vp.show_line_numbers {
                    vp.x + vp.gutter_width
                } else {
                    vp.x
                };
                let hl_w = vp.width.saturating_sub(hl_x - vp.x).saturating_sub(4);
                win.fill_rect(hl_x, row_y, hl_w, CELL_H, palette.active_line_bg);
            }

            if vp.show_line_numbers {
                let num = line_idx + 1;
                let mut digits = [b' '; 3];
                digits[2] = (num % 10) as u8 + b'0';
                if num >= 10 {
                    digits[1] = ((num / 10) % 10) as u8 + b'0';
                }
                if num >= 100 {
                    digits[0] = ((num / 100) % 10) as u8 + b'0';
                }
                if let Ok(s) = core::str::from_utf8(&digits) {
                    draw_text_styled(
                        win,
                        vp.x + 2,
                        row_y,
                        vp.gutter_width.saturating_sub(2),
                        s,
                        palette.gutter_fg,
                        style,
                    );
                }
            }

            let clean_line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
            let visible_tail = slice_from_char_col(clean_line, self.scroll_x);
            let visible_chunk = slice_char_prefix(visible_tail, vis_cols.saturating_add(4));
            let is_active_preedit = !preedit.is_empty()
                && line_idx == self.cursor_line
                && self.cursor_col >= self.scroll_x;

            if is_active_preedit {
                let rel_col = self.cursor_col - self.scroll_x;
                let before_cur = slice_char_prefix(visible_tail, rel_col);
                let after_cur = slice_from_char_col(visible_tail, rel_col);
                let before_w = if before_cur.is_empty() {
                    0
                } else {
                    draw_text_styled(win, text_x, row_y, text_w, before_cur, palette.text_fg, style)
                };
                let pre_x = text_x.saturating_add(before_w);
                let pre_avail = text_x.saturating_add(text_w).saturating_sub(pre_x);
                let pre_w = if pre_avail > 0 {
                    let mw = measure_text(style, preedit).min(pre_avail);
                    if mw > 0 {
                        win.fill_rect(pre_x, row_y, mw, CELL_H.saturating_sub(1), 0xFF33_2B5C);
                        win.fill_rect(pre_x, row_y + CELL_H.saturating_sub(1), mw, 1, palette.cursor_fg);
                    }
                    draw_text_styled(win, pre_x, row_y, pre_avail, preedit, 0xFFFF_F3B0, style)
                } else {
                    0
                };
                let after_x = pre_x.saturating_add(pre_w);
                let after_avail = text_x.saturating_add(text_w).saturating_sub(after_x);
                if after_avail > 0 && !after_cur.is_empty() {
                    let after_chunk = slice_char_prefix(after_cur, vis_cols.saturating_add(4));
                    draw_text_styled(win, after_x, row_y, after_avail, after_chunk, palette.text_fg, style);
                }
                if show_cursor {
                    cursor_pixel_offset = Some(before_w.saturating_add(pre_w));
                }
            } else {
                if !visible_chunk.is_empty() {
                    draw_text_styled(win, text_x, row_y, text_w, visible_chunk, palette.text_fg, style);
                }
                if show_cursor && line_idx == self.cursor_line && self.cursor_col >= self.scroll_x {
                    let rel_col = self.cursor_col - self.scroll_x;
                    let before_cur = slice_char_prefix(visible_tail, rel_col);
                    cursor_pixel_offset = Some(measure_text(style, before_cur));
                }
            }
        }

        let mut cursor_spot: Option<(u32, u32)> = None;
        if show_cursor
            && self.cursor_line >= self.scroll_y
            && self.cursor_line < self.scroll_y.saturating_add(vis_rows)
            && self.cursor_col >= self.scroll_x
            && self.cursor_col <= self.scroll_x.saturating_add(vis_cols.saturating_add(4))
        {
            let cur_row = self.cursor_line - self.scroll_y;
            let px_off = cursor_pixel_offset
                .unwrap_or_else(|| ((self.cursor_col - self.scroll_x).min(vis_cols) as u32) * CELL_W);
            let cur_x = text_x
                .saturating_add(px_off)
                .min(text_x.saturating_add(text_w));
            let cur_y = vp.y + 2 + (cur_row as u32) * CELL_H;
            win.fill_rect(cur_x, cur_y, 2, CELL_H.saturating_sub(1), palette.cursor_fg);
            cursor_spot = Some((cur_x, cur_y));
        }

        // 右側比例捲軸
        if total_lines > vis_rows && vp.width >= 6 {
            let sb_x = vp.x + vp.width - 3;
            let sb_y = vp.y + 2;
            let sb_h = vp.height.saturating_sub(4).max(8);
            win.fill_rect(sb_x, sb_y, 2, sb_h, palette.scrollbar_track);
            let thumb_h = ((vis_rows as u32 * sb_h) / (total_lines as u32)).max(6).min(sb_h);
            let max_scroll = total_lines.saturating_sub(vis_rows).max(1);
            let travel = sb_h.saturating_sub(thumb_h);
            let thumb_y = sb_y + ((self.scroll_y.min(max_scroll) as u32) * travel) / (max_scroll as u32);
            win.fill_rect(sb_x, thumb_y, 2, thumb_h, palette.scrollbar_thumb);
        }

        (total_lines, cursor_spot)
    }

    /// 以系統 JetBrains Mono 繪製多行文字視口、行號槽、作用中行高亮、游標與捲軸，回傳總行數
    #[inline]
    pub fn render(
        &self,
        win: &mut SandboxWindow,
        vp: &TextViewport,
        palette: &TextPalette,
        text: &str,
        show_cursor: bool,
    ) -> usize {
        self.render_with_preedit(win, vp, palette, text, show_cursor, "").0
    }
}
