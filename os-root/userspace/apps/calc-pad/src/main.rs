#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]
#![deny(unsafe_code)]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use liberate_sdk::{
    heap_used_bytes, liberate_app_main, AppPersonalityOrigin, GlobalMenuBarExport,
    LiberateWindowApp, MenuSubItem, SandboxWindow, CANVAS_WIDTH, SANDBOX_CMD_CLEAR_CANVAS,
    SANDBOX_CMD_GRACEFUL_EXIT, SANDBOX_CMD_THEME_AMBER, SANDBOX_CMD_THEME_EMERALD,
    SANDBOX_CMD_THEME_VIOLET, SANDBOX_CMD_TRIGGER_FAULT, SANDBOX_CMD_TRIGGER_HANG,
};

const CMD_COPY_RESULT: u16 = 301;
const CMD_CLEAR_SCRATCH: u16 = 302;

// --- .data 區段：非零初始化之原子主題調色盤（強制產生獨立 RW .data PT_LOAD 初始頁） ---
static THEME_PALETTES: [[AtomicU32; 5]; 3] = [
    // [bg, panel, btn, accent, highlight]
    [
        AtomicU32::new(0xFF16_122B),
        AtomicU32::new(0xFF22_1C42),
        AtomicU32::new(0xFF30_275C),
        AtomicU32::new(0xFF9C_7CF8),
        AtomicU32::new(0xFFF2_C94C),
    ],
    [
        AtomicU32::new(0xFF0D_211C),
        AtomicU32::new(0xFF15_352D),
        AtomicU32::new(0xFF1E_4B40),
        AtomicU32::new(0xFF34_D399),
        AtomicU32::new(0xFF6E_E7B7),
    ],
    [
        AtomicU32::new(0xFF23_170F),
        AtomicU32::new(0xFF36_2317),
        AtomicU32::new(0xFF4A_3020),
        AtomicU32::new(0xFFF5_9E0B),
        AtomicU32::new(0xFFFD_E68A),
    ],
];

// --- .bss 區段：零初始化之 128x68 手寫塗鴉點陣（2,304 個 AtomicU32 = 9,216 B > 2 頁零填充 .bss） ---
const PAD_W: usize = 128;
const PAD_H: usize = 68;
const PAD_WORDS: usize = (PAD_W * PAD_H) / 4;
static SCRATCHPAD_BITMAP: [AtomicU32; PAD_WORDS] = [const { AtomicU32::new(0) }; PAD_WORDS];

fn pad_set_px(px: i32, py: i32, val: u8) {
    if px < 0 || py < 0 || (px as usize) >= PAD_W || (py as usize) >= PAD_H {
        return;
    }
    let idx = (py as usize) * PAD_W + (px as usize);
    let word_i = idx / 4;
    let shift = (idx % 4) * 8;
    let mask = !(0xFFu32 << shift);
    let cur = SCRATCHPAD_BITMAP[word_i].load(Ordering::Relaxed);
    let next = (cur & mask) | ((val as u32) << shift);
    SCRATCHPAD_BITMAP[word_i].store(next, Ordering::Relaxed);
}

fn pad_get_px(px: usize, py: usize) -> u8 {
    let idx = py * PAD_W + px;
    let word = SCRATCHPAD_BITMAP[idx / 4].load(Ordering::Relaxed);
    ((word >> ((idx % 4) * 8)) & 0xFF) as u8
}

fn pad_clear_all() {
    for w in &SCRATCHPAD_BITMAP {
        w.store(0, Ordering::Relaxed);
    }
}

fn pad_draw_line(x0: i32, y0: i32, x1: i32, y1: i32, color_idx: u8) {
    let mut cx = x0;
    let mut cy = y0;
    let dx = (x1 - x0).abs();
    let sx = if x0 < x1 { 1 } else { -1 };
    let dy = -(y1 - y0).abs();
    let sy = if y0 < y1 { 1 } else { -1 };
    let mut err = dx + dy;
    loop {
        for oy in -1..=1 {
            for ox in -1..=1 {
                pad_set_px(cx + ox, cy + oy, color_idx);
            }
        }
        if cx == x1 && cy == y1 {
            break;
        }
        let e2 = 2 * err;
        if e2 >= dy {
            err += dy;
            cx += sx;
        }
        if e2 <= dx {
            err += dx;
            cy += sy;
        }
    }
}

// --- .rodata 區段：按鍵表、架構名稱與 5x7 點陣字型 ---
const KEYPAD_GRID: [[u8; 4]; 4] = [
    [b'7', b'8', b'9', b'/'],
    [b'4', b'5', b'6', b'*'],
    [b'1', b'2', b'3', b'-'],
    [b'C', b'0', b'=', b'+'],
];

const fn compiled_arch_badge() -> &'static str {
    #[cfg(target_arch = "x86_64")]
    {
        "X86_64"
    }
    #[cfg(target_arch = "aarch64")]
    {
        "AARCH64"
    }
    #[cfg(target_arch = "riscv64")]
    {
        "RISCV64"
    }
    #[cfg(target_arch = "riscv32")]
    {
        "RISCV32"
    }
    #[cfg(target_arch = "loongarch64")]
    {
        "LOONGARCH64"
    }
    #[cfg(target_arch = "s390x")]
    {
        "S390X"
    }
    #[cfg(not(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "riscv32",
        target_arch = "loongarch64",
        target_arch = "s390x"
    )))]
    {
        "GENERIC"
    }
}

const fn glyph_5x7(ch: u8) -> [u8; 7] {
    match ch.to_ascii_uppercase() {
        b'0' => [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E],
        b'1' => [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
        b'2' => [0x0E, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1F],
        b'3' => [0x1F, 0x02, 0x04, 0x06, 0x01, 0x11, 0x0E],
        b'4' => [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
        b'5' => [0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E],
        b'6' => [0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E],
        b'7' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        b'8' => [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
        b'9' => [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C],
        b'A' => [0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        b'B' => [0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E],
        b'C' => [0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E],
        b'D' => [0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C],
        b'E' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F],
        b'F' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10],
        b'G' => [0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F],
        b'H' => [0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        b'I' => [0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        b'K' => [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
        b'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F],
        b'M' => [0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11],
        b'N' => [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
        b'O' => [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        b'P' => [0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10],
        b'R' => [0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11],
        b'S' => [0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E],
        b'T' => [0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        b'U' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        b'V' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04],
        b'W' => [0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11],
        b'X' => [0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11],
        b'Y' => [0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04],
        b'+' => [0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00],
        b'-' => [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00],
        b'*' => [0x00, 0x15, 0x0E, 0x1F, 0x0E, 0x15, 0x00],
        b'/' => [0x01, 0x02, 0x02, 0x04, 0x08, 0x08, 0x10],
        b'=' => [0x00, 0x00, 0x1F, 0x00, 0x1F, 0x00, 0x00],
        b':' => [0x00, 0x04, 0x04, 0x00, 0x04, 0x04, 0x00],
        b'.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C],
        b'_' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1F],
        b'[' => [0x0E, 0x08, 0x08, 0x08, 0x08, 0x08, 0x0E],
        b']' => [0x0E, 0x02, 0x02, 0x02, 0x02, 0x02, 0x0E],
        _ => [0; 7],
    }
}

struct FixedLineBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> FixedLineBuf<N> {
    const fn new() -> Self {
        Self {
            buf: [0u8; N],
            len: 0,
        }
    }

    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

impl<const N: usize> core::fmt::Write for FixedLineBuf<N> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let b = s.as_bytes();
        let take = b.len().min(N.saturating_sub(self.len));
        self.buf[self.len..self.len + take].copy_from_slice(&b[..take]);
        self.len += take;
        Ok(())
    }
}

fn draw_text(win: &mut SandboxWindow, x: u32, y: u32, text: &str, scale: u32, color: u32) {
    let mut cx = x;
    let step = 6 * scale;
    for b in text.bytes() {
        if cx + 5 * scale > CANVAS_WIDTH {
            break;
        }
        if b != b' ' {
            let rows = glyph_5x7(b);
            for (ry, &bits) in rows.iter().enumerate() {
                for rx in 0..5u32 {
                    if (bits & (1 << (4 - rx))) != 0 {
                        win.fill_rect(
                            cx + rx * scale,
                            y + (ry as u32) * scale,
                            scale,
                            scale,
                            color,
                        );
                    }
                }
            }
        }
        cx += step;
    }
}

pub struct CalcPadApp {
    acc: i64,
    current: i64,
    pending_op: Option<u8>,
    entering_new: bool,
    div_zero_err: bool,
    history: Vec<String>,
    prev_left_down: bool,
    prev_pad_pos: Option<(i32, i32)>,
    flash_btn: Option<(usize, usize, u8)>,
    copied_flash_frames: u8,
}

impl CalcPadApp {
    pub fn new() -> Self {
        let mut history = Vec::with_capacity(6);
        history.push(String::from("SDK HEAP READY"));
        Self {
            acc: 0,
            current: 0,
            pending_op: None,
            entering_new: true,
            div_zero_err: false,
            history,
            prev_left_down: false,
            prev_pad_pos: None,
            flash_btn: None,
            copied_flash_frames: 0,
        }
    }

    pub fn display_value(&self) -> i64 {
        self.current
    }

    pub fn feed_token(&mut self, tok: u8) {
        if self.div_zero_err && tok != b'C' {
            self.clear_calc();
        }
        match tok {
            b'0'..=b'9' => {
                let digit = (tok - b'0') as i64;
                if self.entering_new {
                    self.current = digit;
                    self.entering_new = false;
                } else if self.current.abs() < 99_999_999 {
                    self.current = if self.current < 0 {
                        self.current * 10 - digit
                    } else {
                        self.current * 10 + digit
                    };
                }
            }
            b'B' => {
                if !self.entering_new {
                    self.current /= 10;
                }
            }
            b'C' => {
                self.clear_calc();
            }
            b'+' | b'-' | b'*' | b'/' => {
                if !self.entering_new {
                    if self.pending_op.is_some() {
                        self.evaluate_pending();
                    } else {
                        self.acc = self.current;
                    }
                } else if self.pending_op.is_none() {
                    self.acc = self.current;
                }
                self.pending_op = Some(tok);
                self.entering_new = true;
            }
            b'=' => {
                self.evaluate_pending();
            }
            _ => {}
        }
    }

    fn clear_calc(&mut self) {
        self.acc = 0;
        self.current = 0;
        self.pending_op = None;
        self.entering_new = true;
        self.div_zero_err = false;
    }

    fn evaluate_pending(&mut self) {
        let Some(op) = self.pending_op.take() else {
            self.entering_new = true;
            return;
        };
        let lhs = self.acc;
        let rhs = self.current;
        let res = match op {
            b'+' => Some(lhs.saturating_add(rhs)),
            b'-' => Some(lhs.saturating_sub(rhs)),
            b'*' => Some(lhs.saturating_mul(rhs)),
            b'/' => {
                if rhs == 0 {
                    None
                } else {
                    Some(lhs / rhs)
                }
            }
            _ => Some(rhs),
        };
        match res {
            Some(v) => {
                self.current = v;
                self.acc = v;
                self.entering_new = true;
                let entry = format!("{}{}{}{}{}", lhs, op as char, rhs, '=', v);
                if self.history.len() >= 4 {
                    self.history.remove(0);
                }
                self.history.push(entry);
            }
            None => {
                self.div_zero_err = true;
                self.current = 0;
                self.entering_new = true;
                if self.history.len() >= 4 {
                    self.history.remove(0);
                }
                self.history.push(String::from("ERR: DIV BY 0"));
            }
        }
    }

    fn export_clipboard(&mut self, win: &mut SandboxWindow) {
        let (cur_seq, _) = win.read_clipboard();
        let next_seq = cur_seq.wrapping_add(1).max(1);
        let msg = format!("CALCPAD [{}] = {}", compiled_arch_badge(), self.current);
        win.write_clipboard(next_seq, &msg);
        self.copied_flash_frames = 24;
    }

    fn decode_evdev_key(keycode: u16, modifiers: u8) -> Option<u8> {
        let shift = (modifiers & 0x01) != 0;
        match keycode {
            2..=10 => {
                if shift && keycode == 9 {
                    Some(b'*')
                } else {
                    Some(b'1' + (keycode as u8 - 2))
                }
            }
            11 | 82 => Some(b'0'),
            79 => Some(b'1'),
            80 => Some(b'2'),
            81 => Some(b'3'),
            75 => Some(b'4'),
            76 => Some(b'5'),
            77 => Some(b'6'),
            71 => Some(b'7'),
            72 => Some(b'8'),
            73 => Some(b'9'),
            12 | 74 => Some(b'-'),
            13 => Some(if shift { b'+' } else { b'=' }),
            78 => Some(b'+'),
            55 => Some(b'*'),
            53 | 98 => Some(b'/'),
            28 | 96 => Some(b'='),
            14 => Some(b'B'),
            1 | 46 => Some(b'C'),
            _ => None,
        }
    }
}

impl LiberateWindowApp for CalcPadApp {
    fn on_init(&mut self, win: &mut SandboxWindow) {
        let mut menu = GlobalMenuBarExport::new(
            win.window_id(),
            AppPersonalityOrigin::NativeLiberate,
            "CalcPad SDK",
            &[("CalcPad", 10), ("Sandbox", 20)],
        );
        let _ = menu.add_subitem(0, MenuSubItem::new(SANDBOX_CMD_THEME_VIOLET, "Amethyst Violet", "1"));
        let _ = menu.add_subitem(0, MenuSubItem::new(SANDBOX_CMD_THEME_EMERALD, "Emerald Forest", "2"));
        let _ = menu.add_subitem(0, MenuSubItem::new(SANDBOX_CMD_THEME_AMBER, "Warm Amber", "3"));
        let _ = menu.add_subitem(0, MenuSubItem::separator());
        let _ = menu.add_subitem(0, MenuSubItem::new(CMD_COPY_RESULT, "Copy Result", "Ctrl+C"));
        let _ = menu.add_subitem(0, MenuSubItem::new(SANDBOX_CMD_CLEAR_CANVAS, "Reset All", "C"));

        let _ = menu.add_subitem(1, MenuSubItem::new(SANDBOX_CMD_TRIGGER_HANG, "Trigger #HANG Loop", ""));
        let _ = menu.add_subitem(1, MenuSubItem::new(SANDBOX_CMD_TRIGGER_FAULT, "Trigger #PF Fault", ""));
        let _ = menu.add_subitem(1, MenuSubItem::separator());
        let _ = menu.add_subitem(1, MenuSubItem::new(SANDBOX_CMD_GRACEFUL_EXIT, "Exit CalcPad", "Q"));
        win.publish_menu(&menu);
    }

    fn on_frame(&mut self, win: &mut SandboxWindow) {
        // 1. 處理頂部選單與沙盒工具列指令
        match win.take_menu_command() {
            0 => {}
            SANDBOX_CMD_THEME_VIOLET => win.set_theme_id(0),
            SANDBOX_CMD_THEME_EMERALD => win.set_theme_id(1),
            SANDBOX_CMD_THEME_AMBER => win.set_theme_id(2),
            SANDBOX_CMD_CLEAR_CANVAS => {
                self.clear_calc();
                pad_clear_all();
            }
            CMD_COPY_RESULT => self.export_clipboard(win),
            CMD_CLEAR_SCRATCH => pad_clear_all(),
            SANDBOX_CMD_TRIGGER_HANG => win.enter_infinite_hang_loop_test(),
            SANDBOX_CMD_TRIGGER_FAULT => win.trigger_guard_page_fault_test(),
            SANDBOX_CMD_GRACEFUL_EXIT => win.exit(0),
            _ => {}
        }

        // 2. 處理鍵盤佇列事件
        while let Some(kev) = win.pop_key() {
            if !kev.pressed {
                continue;
            }
            let ctrl = (kev.modifiers & 0x02) != 0;
            if ctrl && kev.keycode == 46 {
                self.export_clipboard(win);
                continue;
            }
            if !ctrl && kev.keycode == 16 {
                win.exit(0);
            }
            if let Some(tok) = Self::decode_evdev_key(kev.keycode, kev.modifiers) {
                self.feed_token(tok);
            }
        }

        // 3. 處理滑鼠點擊（4x4 按鍵單次觸發 + 右下塗鴉板連續筆跡）
        let ptr = win.pointer();
        let left_down = (ptr.buttons & 1) != 0;
        let just_pressed = left_down && !self.prev_left_down;
        let theme_idx = (win.theme_id() as usize).min(2);

        let mut hover_cell: Option<(usize, usize)> = None;
        for (r, row) in KEYPAD_GRID.iter().enumerate() {
            for (c, &tok) in row.iter().enumerate() {
                let bx = 6 + (c as i32) * 42;
                let by = 56 + (r as i32) * 34;
                if ptr.x >= bx && ptr.x < bx + 38 && ptr.y >= by && ptr.y < by + 30 {
                    hover_cell = Some((r, c));
                    if just_pressed {
                        self.feed_token(tok);
                        self.flash_btn = Some((r, c, 6));
                    }
                }
            }
        }

        // 右下塗鴉板 [CLR] 按鈕 (x=280..312, y=110..120)
        if just_pressed && ptr.x >= 280 && ptr.x < 312 && ptr.y >= 110 && ptr.y < 120 {
            pad_clear_all();
        }

        // 右下塗鴉板畫布區 (x=182..310, y=122..190 -> 128x68)
        if left_down && ptr.x >= 182 && ptr.x < 310 && ptr.y >= 122 && ptr.y < 190 {
            let lx = ptr.x - 182;
            let ly = ptr.y - 122;
            let color_tag = (theme_idx as u8) + 1;
            if let Some((px, py)) = self.prev_pad_pos {
                pad_draw_line(px, py, lx, ly, color_tag);
            } else {
                pad_draw_line(lx, ly, lx, ly, color_tag);
            }
            self.prev_pad_pos = Some((lx, ly));
        } else {
            self.prev_pad_pos = None;
        }
        self.prev_left_down = left_down;

        // 4. 渲染整個 320x200 視窗畫面
        let pal = &THEME_PALETTES[theme_idx];
        let bg = pal[0].load(Ordering::Relaxed);
        let panel = pal[1].load(Ordering::Relaxed);
        let btn_col = pal[2].load(Ordering::Relaxed);
        let accent = pal[3].load(Ordering::Relaxed);
        let hi = pal[4].load(Ordering::Relaxed);
        let text_white = 0xFFF8_FAFCu32;
        let text_muted = 0xFF94_A3B8u32;

        win.fill_canvas(bg);

        // 頂部標題列 + 動態心跳點
        win.fill_rect(0, 0, CANVAS_WIDTH, 16, panel);
        win.fill_rect(0, 0, CANVAS_WIDTH, 2, accent);
        draw_text(win, 6, 5, "CALCPAD SDK", 1, text_white);
        draw_text(win, 82, 5, compiled_arch_badge(), 1, hi);
        let pulse_x = 260 + ((win.frame_seq().wrapping_mul(2)) % 48);
        win.fill_rect(258, 6, 54, 4, bg);
        win.fill_rect(pulse_x, 6, 6, 4, accent);

        // 左側：LCD 數字顯示幕 (x=6..170, y=20..52)
        win.fill_rect(6, 20, 164, 32, panel);
        win.stroke_rect(6, 20, 164, 32, accent);
        if self.copied_flash_frames > 0 {
            self.copied_flash_frames -= 1;
            draw_text(win, 10, 23, "CLIPBOARD COPIED", 1, hi);
        } else if let Some(op) = self.pending_op {
            let mut expr = FixedLineBuf::<24>::new();
            let _ = core::fmt::write(&mut expr, format_args!("{} {}", self.acc, op as char));
            draw_text(win, 10, 23, expr.as_str(), 1, text_muted);
        } else {
            draw_text(win, 10, 23, "READY", 1, text_muted);
        }

        let mut lcd_buf = FixedLineBuf::<20>::new();
        let lcd_str: &str = if self.div_zero_err {
            "ERR:DIV0"
        } else {
            let _ = core::fmt::write(&mut lcd_buf, format_args!("{}", self.current));
            lcd_buf.as_str()
        };
        let char_w = 12u32;
        let max_chars = 13usize;
        let shown = if lcd_str.len() > max_chars {
            &lcd_str[lcd_str.len() - max_chars..]
        } else {
            lcd_str
        };
        let text_w = (shown.len() as u32) * char_w;
        let lcd_x = 166u32.saturating_sub(text_w).max(10);
        draw_text(win, lcd_x, 34, shown, 2, hi);

        // 左側：4x4 計算機按鍵陣列
        let active_flash = match self.flash_btn {
            Some((fr, fc, rem)) if rem > 0 => {
                self.flash_btn = if rem > 1 { Some((fr, fc, rem - 1)) } else { None };
                Some((fr, fc))
            }
            _ => None,
        };

        for (r, row) in KEYPAD_GRID.iter().enumerate() {
            for (c, &tok) in row.iter().enumerate() {
                let bx = 6 + (c as u32) * 42;
                let by = 56 + (r as u32) * 34;
                let is_op = matches!(tok, b'/' | b'*' | b'-' | b'+' | b'=' | b'C');
                let fill = if active_flash == Some((r, c)) {
                    hi
                } else if hover_cell == Some((r, c)) {
                    accent
                } else {
                    btn_col
                };
                win.fill_rect(bx, by, 38, 30, fill);
                win.stroke_rect(bx, by, 38, 30, if is_op { accent } else { panel });
                let lbl_buf = [tok];
                let lbl = core::str::from_utf8(&lbl_buf).unwrap_or("?");
                let fg = if active_flash == Some((r, c)) {
                    bg
                } else if is_op && hover_cell != Some((r, c)) {
                    hi
                } else {
                    text_white
                };
                draw_text(win, bx + 14, by + 8, lbl, 2, fg);
            }
        }

        // 右上：32 KiB User Heap 動態紀錄區 (x=178..314, y=20..102)
        win.fill_rect(178, 20, 136, 82, panel);
        win.stroke_rect(178, 20, 136, 82, accent);
        let mut heap_hdr = FixedLineBuf::<20>::new();
        let _ = core::fmt::write(&mut heap_hdr, format_args!("HEAP {}B", heap_used_bytes()));
        draw_text(win, 182, 24, heap_hdr.as_str(), 1, accent);
        for (i, line) in self.history.iter().rev().take(4).enumerate() {
            let ly = 38 + (i as u32) * 15;
            let tone = if i == 0 { hi } else { text_white };
            draw_text(win, 182, ly, line, 1, tone);
        }

        // 右下：.bss 多頁支撐之互動手寫塗鴉板 (x=178..314, y=108..192)
        win.fill_rect(178, 108, 136, 84, panel);
        win.stroke_rect(178, 108, 136, 84, accent);
        draw_text(win, 182, 112, "SCRATCH", 1, text_white);
        win.fill_rect(280, 110, 30, 10, btn_col);
        draw_text(win, 286, 112, "CLR", 1, hi);

        win.fill_rect(182, 122, PAD_W as u32, PAD_H as u32, bg);
        for py in 0..PAD_H {
            for px in 0..PAD_W {
                let tag = pad_get_px(px, py);
                if tag != 0 {
                    let ink = match tag {
                        2 => 0xFF6E_E7B7,
                        3 => 0xFFFD_E68A,
                        _ => hi,
                    };
                    win.set_pixel(182 + (px as u32), 122 + (py as u32), ink);
                }
            }
        }
    }
}

liberate_app_main!(CalcPadApp::new());

#[cfg(not(target_os = "none"))]
fn main() {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_step16b3_calcpad_arithmetic_divzero_and_frame_render() {
        let mut app = CalcPadApp::new();
        for &t in b"12+34=" {
            app.feed_token(t);
        }
        assert_eq!(app.display_value(), 46);
        assert_eq!(app.history.last().unwrap(), "12+34=46");

        for &t in b"*2=" {
            app.feed_token(t);
        }
        assert_eq!(app.display_value(), 92);

        for &t in b"/0=" {
            app.feed_token(t);
        }
        assert!(app.div_zero_err);

        let mut win = SandboxWindow::new_test_instance();
        app.on_init(&mut win);
        app.on_frame(&mut win);
        assert_ne!(win.pixel_at(10, 8), Some(0));
    }
}
