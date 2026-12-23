#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]
#![deny(unsafe_code)]

extern crate alloc;

use alloc::format;
use core::sync::atomic::{AtomicU32, Ordering};

use liberate_sdk::{
    heap_used_bytes, http_get_ipv4, liberate_app_main, AppPersonalityOrigin, GlobalMenuBarExport,
    LiberateWindowApp, MenuSubItem, SandboxWindow, SdkNetError, SocketAddrV4, CANVAS_HEIGHT,
    CANVAS_WIDTH, SANDBOX_CMD_CLEAR_CANVAS, SANDBOX_CMD_GRACEFUL_EXIT, SANDBOX_CMD_THEME_AMBER,
    SANDBOX_CMD_THEME_EMERALD, SANDBOX_CMD_THEME_VIOLET, SANDBOX_CMD_TRIGGER_FAULT,
    SANDBOX_CMD_TRIGGER_HANG,
};

const CMD_PROBE_NOW: u16 = 401;
const CMD_PORT_8080: u16 = 402;
const CMD_PORT_80: u16 = 403;
const CMD_COPY_STATUS: u16 = 404;

// 狀態橫幅固定像素色彩（供視覺渲染與自動化測試像素驗證）
const BADGE_COLOR_DENIED: u32 = 0xFFE1_1D48;
const BADGE_COLOR_OK: u32 = 0xFF10_B981;
const BADGE_COLOR_ERR: u32 = 0xFFD9_7706;

// .data 區段：非零初始化之原子主題調色盤
static NP_PALETTES: [[AtomicU32; 4]; 3] = [
    [
        AtomicU32::new(0xFF13_1126),
        AtomicU32::new(0xFF1F_1B3A),
        AtomicU32::new(0xFF38_306B),
        AtomicU32::new(0xFF9C_7CF8),
    ],
    [
        AtomicU32::new(0xFF0B_1E1A),
        AtomicU32::new(0xFF13_312A),
        AtomicU32::new(0xFF21_5347),
        AtomicU32::new(0xFF34_D399),
    ],
    [
        AtomicU32::new(0xFF21_160E),
        AtomicU32::new(0xFF33_2216),
        AtomicU32::new(0xFF54_3722),
        AtomicU32::new(0xFFF5_9E0B),
    ],
];

// .bss 區段：零初始化之最近一次 HTTP 回應緩衝與探測歷程長條統計
static LAST_HTTP_BODY: [AtomicU32; 32] = [const { AtomicU32::new(0) }; 32];
static LATENCY_BARS: [AtomicU32; 16] = [const { AtomicU32::new(0) }; 16];

fn store_http_body(bytes: &[u8]) -> usize {
    for w in &LAST_HTTP_BODY {
        w.store(0, Ordering::Relaxed);
    }
    let n = bytes.len().min(120);
    let mut i = 0usize;
    while i < n {
        let mut word = 0u32;
        for b_idx in 0..4 {
            if i + b_idx < n {
                let mut ch = bytes[i + b_idx];
                if !(0x20..=0x7E).contains(&ch) {
                    ch = b' ';
                }
                word |= (ch as u32) << (b_idx * 8);
            }
        }
        LAST_HTTP_BODY[i / 4].store(word, Ordering::Relaxed);
        i += 4;
    }
    n
}

fn load_http_body(out: &mut [u8; 120]) -> usize {
    for (wi, w) in LAST_HTTP_BODY.iter().enumerate() {
        if wi * 4 >= 120 {
            break;
        }
        let v = w.load(Ordering::Relaxed).to_le_bytes();
        let end = (wi * 4 + 4).min(120);
        out[wi * 4..end].copy_from_slice(&v[..end - wi * 4]);
    }
    out.iter().position(|&b| b == 0).unwrap_or(120)
}

fn glyph_5x7(ch: u8) -> [u8; 7] {
    match ch.to_ascii_uppercase() {
        b'A' => [0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        b'B' => [0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E],
        b'C' => [0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E],
        b'D' => [0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C],
        b'E' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F],
        b'F' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10],
        b'G' => [0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F],
        b'H' => [0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        b'I' => [0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        b'J' => [0x07, 0x02, 0x02, 0x02, 0x12, 0x12, 0x0C],
        b'K' => [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
        b'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F],
        b'M' => [0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11],
        b'N' => [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
        b'O' => [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        b'P' => [0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10],
        b'Q' => [0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D],
        b'R' => [0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11],
        b'S' => [0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E],
        b'T' => [0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        b'U' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        b'V' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04],
        b'W' => [0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11],
        b'X' => [0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11],
        b'Y' => [0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04],
        b'Z' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F],
        b'0' => [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E],
        b'1' => [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
        b'2' => [0x0E, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1F],
        b'3' => [0x1E, 0x01, 0x01, 0x0E, 0x01, 0x01, 0x1E],
        b'4' => [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
        b'5' => [0x1F, 0x10, 0x10, 0x1E, 0x01, 0x01, 0x1E],
        b'6' => [0x0E, 0x10, 0x10, 0x1E, 0x11, 0x11, 0x0E],
        b'7' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        b'8' => [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
        b'9' => [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x01, 0x0E],
        b':' => [0x00, 0x04, 0x04, 0x00, 0x04, 0x04, 0x00],
        b'.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x06],
        b'/' => [0x01, 0x02, 0x02, 0x04, 0x08, 0x08, 0x10],
        b'-' => [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00],
        b'_' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1F],
        b'(' => [0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02],
        b')' => [0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08],
        b'#' => [0x0A, 0x1F, 0x0A, 0x0A, 0x1F, 0x0A, 0x00],
        b' ' => [0; 7],
        _ => [0x0E, 0x0A, 0x0A, 0x0A, 0x0A, 0x0A, 0x0E],
    }
}

fn draw_text_5x7(win: &mut SandboxWindow, mut x: u32, y: u32, text: &str, color: u32) {
    for b in text.bytes() {
        if x + 6 >= CANVAS_WIDTH {
            break;
        }
        let rows = glyph_5x7(b);
        for (ry, &bits) in rows.iter().enumerate() {
            for rx in 0..5u32 {
                if (bits & (1 << (4 - rx))) != 0 {
                    win.set_pixel(x + rx, y + (ry as u32), color);
                }
            }
        }
        x += 6;
    }
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum ProbeState {
    Denied,
    HttpOk(u16),
    NetErr(SdkNetError),
}

struct NetPulseApp {
    theme_idx: usize,
    target_port: u16,
    state: ProbeState,
    body_len: usize,
    probe_seq: u32,
    clip_seq: u32,
    prev_mouse_down: bool,
    initialized_probe: bool,
}

impl NetPulseApp {
    const fn new() -> Self {
        Self {
            theme_idx: 0,
            target_port: 8080,
            state: ProbeState::Denied,
            body_len: 0,
            probe_seq: 0,
            clip_seq: 0,
            prev_mouse_down: false,
            initialized_probe: false,
        }
    }

    fn publish_status_clipboard(&mut self, win: &mut SandboxWindow) {
        self.clip_seq = self.clip_seq.wrapping_add(1).max(1);
        match self.state {
            ProbeState::Denied => {
                win.write_clipboard(self.clip_seq, "NETPULSE:DENIED(-13)");
            }
            ProbeState::HttpOk(code) => {
                let mut raw = [0u8; 120];
                let n = load_http_body(&mut raw).min(self.body_len);
                let body_s = core::str::from_utf8(&raw[..n]).unwrap_or("");
                let msg = format!("NETPULSE:{}:{}", code, body_s);
                win.write_clipboard(self.clip_seq, &msg);
            }
            ProbeState::NetErr(e) => {
                let msg = format!("NETPULSE:ERR:{}", e.short_label());
                win.write_clipboard(self.clip_seq, &msg);
            }
        }
        win.push_mailbox();
    }

    fn run_http_probe(&mut self, win: &mut SandboxWindow) {
        let prev_state = self.state;
        let endpoint = SocketAddrV4::new([10, 0, 2, 2], self.target_port);
        let mut resp_buf = [0u8; 128];
        match http_get_ipv4(endpoint, "10.0.2.2", "/status", &mut resp_buf) {
            Ok(rep) => {
                self.body_len = store_http_body(&resp_buf[..rep.body_len]);
                self.state = ProbeState::HttpOk(rep.status_code);
                self.probe_seq = self.probe_seq.wrapping_add(1);
                let bar_idx = (self.probe_seq as usize) % LATENCY_BARS.len();
                LATENCY_BARS[bar_idx].store(24 + ((rep.body_len as u32) % 28), Ordering::Relaxed);
                self.publish_status_clipboard(win);
            }
            Err(err) => {
                let next_st = if err == SdkNetError::PermissionDenied {
                    ProbeState::Denied
                } else {
                    ProbeState::NetErr(err)
                };
                let changed = !self.initialized_probe || next_st != prev_state;
                self.state = next_st;
                if changed {
                    self.publish_status_clipboard(win);
                }
            }
        }
        self.initialized_probe = true;
    }
}

impl LiberateWindowApp for NetPulseApp {
    fn on_init(&mut self, win: &mut SandboxWindow) {
        let mut menu = GlobalMenuBarExport::new(
            win.window_id(),
            AppPersonalityOrigin::NativeLiberate,
            "NetPulse SDK",
            &[("Pulse", 10), ("Endpoint", 20), ("Sandbox", 30)],
        );
        let _ = menu.add_subitem(0, MenuSubItem::new(CMD_PROBE_NOW, "Probe /status Now", "R"));
        let _ = menu.add_subitem(0, MenuSubItem::new(CMD_COPY_STATUS, "Copy Status", "Ctrl+C"));
        let _ = menu.add_subitem(0, MenuSubItem::separator());
        let _ = menu.add_subitem(0, MenuSubItem::new(SANDBOX_CMD_CLEAR_CANVAS, "Clear History", "C"));
        let _ = menu.add_subitem(0, MenuSubItem::new(SANDBOX_CMD_GRACEFUL_EXIT, "Quit NetPulse", "Q"));

        let _ = menu.add_subitem(1, MenuSubItem::new(CMD_PORT_8080, "10.0.2.2:8080/status", "1"));
        let _ = menu.add_subitem(1, MenuSubItem::new(CMD_PORT_80, "10.0.2.2:80/status", "2"));

        let _ = menu.add_subitem(2, MenuSubItem::new(SANDBOX_CMD_THEME_VIOLET, "Liberate Violet", ""));
        let _ = menu.add_subitem(2, MenuSubItem::new(SANDBOX_CMD_THEME_EMERALD, "Emerald Matrix", ""));
        let _ = menu.add_subitem(2, MenuSubItem::new(SANDBOX_CMD_THEME_AMBER, "Amber Telemetry", ""));
        let _ = menu.add_subitem(2, MenuSubItem::separator());
        let _ = menu.add_subitem(2, MenuSubItem::new(SANDBOX_CMD_TRIGGER_HANG, "Trigger #HANG", ""));
        let _ = menu.add_subitem(2, MenuSubItem::new(SANDBOX_CMD_TRIGGER_FAULT, "Trigger #PF", ""));
        win.publish_menu(&menu);
    }

    fn on_frame(&mut self, win: &mut SandboxWindow) {
        let mut force_probe = !self.initialized_probe;

        match win.take_menu_command() {
            CMD_PROBE_NOW => force_probe = true,
            CMD_PORT_8080 => {
                self.target_port = 8080;
                force_probe = true;
            }
            CMD_PORT_80 => {
                self.target_port = 80;
                force_probe = true;
            }
            CMD_COPY_STATUS => self.publish_status_clipboard(win),
            SANDBOX_CMD_CLEAR_CANVAS => {
                for b in &LATENCY_BARS {
                    b.store(0, Ordering::Relaxed);
                }
            }
            SANDBOX_CMD_THEME_VIOLET => self.theme_idx = 0,
            SANDBOX_CMD_THEME_EMERALD => self.theme_idx = 1,
            SANDBOX_CMD_THEME_AMBER => self.theme_idx = 2,
            SANDBOX_CMD_GRACEFUL_EXIT => win.exit(0),
            SANDBOX_CMD_TRIGGER_HANG => win.enter_infinite_hang_loop_test(),
            SANDBOX_CMD_TRIGGER_FAULT => win.trigger_guard_page_fault_test(),
            _ => {}
        }

        while let Some(kev) = win.pop_key() {
            if kev.pressed && matches!(kev.keycode, 19 | 82 | 114) {
                force_probe = true;
            }
        }

        let ptr = win.pointer();
        let down = (ptr.buttons & 1) != 0;
        if down && !self.prev_mouse_down {
            if (232..=304).contains(&ptr.x) && (10..=32).contains(&ptr.y) {
                force_probe = true;
            }
        }
        self.prev_mouse_down = down;

        if force_probe || self.state == ProbeState::Denied {
            self.run_http_probe(win);
        }

        let pal = &NP_PALETTES[self.theme_idx % 3];
        let bg = pal[0].load(Ordering::Relaxed);
        let card = pal[1].load(Ordering::Relaxed);
        let border = pal[2].load(Ordering::Relaxed);
        let accent = pal[3].load(Ordering::Relaxed);

        win.fill_canvas(bg);

        win.fill_rect(12, 10, CANVAS_WIDTH - 24, 26, card);
        win.stroke_rect(12, 10, CANVAS_WIDTH - 24, 26, border);
        let hdr = format!("NETPULSE #{} PID:{}", win.window_id(), win.pid());
        draw_text_5x7(win, 20, 19, &hdr, 0xFFF8_FAFC);

        win.fill_rect(236, 14, 64, 18, accent);
        draw_text_5x7(win, 250, 19, "PROBE", 0xFF0F_172A);

        let badge_color = match self.state {
            ProbeState::Denied => BADGE_COLOR_DENIED,
            ProbeState::HttpOk(_) => BADGE_COLOR_OK,
            ProbeState::NetErr(_) => BADGE_COLOR_ERR,
        };
        win.fill_rect(16, 44, CANVAS_WIDTH - 32, 22, badge_color);
        match self.state {
            ProbeState::Denied => {
                draw_text_5x7(win, 24, 52, "CSPACE DEFAULT-DENY (-13 EACCES)", 0xFFFF_FFFF);
            }
            ProbeState::HttpOk(code) => {
                let ok_txt = format!("CSPACE AUTHORIZED - HTTP {} OK", code);
                draw_text_5x7(win, 24, 52, &ok_txt, 0xFF06_281E);
            }
            ProbeState::NetErr(e) => {
                draw_text_5x7(win, 24, 52, e.short_label(), 0xFF0F_172A);
            }
        }

        win.fill_rect(16, 74, CANVAS_WIDTH - 32, 86, card);
        win.stroke_rect(16, 74, CANVAS_WIDTH - 32, 86, border);
        let ep_line = format!("GET HTTP://10.0.2.2:{}/STATUS", self.target_port);
        draw_text_5x7(win, 24, 84, &ep_line, accent);

        match self.state {
            ProbeState::Denied => {
                let hint = format!(
                    "NET-GRANT {} 10.0.2.0/24 {} TCP",
                    win.window_id(),
                    self.target_port
                );
                draw_text_5x7(win, 24, 104, "RUN IN DESKTOP TERMINAL:", 0xFFCB_D5E1);
                draw_text_5x7(win, 24, 120, &hint, 0xFFFD_E047);
            }
            ProbeState::HttpOk(_) => {
                let mut raw = [0u8; 120];
                let n = load_http_body(&mut raw).min(self.body_len);
                let body_s = core::str::from_utf8(&raw[..n]).unwrap_or("");
                draw_text_5x7(win, 24, 104, "REMOTE PAYLOAD:", 0xFF94_A3B8);
                draw_text_5x7(win, 24, 120, body_s, 0xFFF8_FAFC);
            }
            ProbeState::NetErr(e) => {
                draw_text_5x7(win, 24, 108, e.short_label(), 0xFFFD_E047);
            }
        }

        let foot = format!("HEAP:{}B SEQ:{}", heap_used_bytes(), self.probe_seq);
        draw_text_5x7(win, 24, 144, &foot, 0xFF94_A3B8);

        let chart_y = CANVAS_HEIGHT.saturating_sub(48);
        win.fill_rect(16, chart_y, CANVAS_WIDTH - 32, 36, card);
        win.stroke_rect(16, chart_y, CANVAS_WIDTH - 32, 36, border);
        for (i, bar) in LATENCY_BARS.iter().enumerate() {
            let h = bar.load(Ordering::Relaxed).min(28);
            if h > 0 {
                let bx = 24 + (i as u32) * 17;
                let by = chart_y + 32 - h;
                win.fill_rect(bx, by, 11, h, accent);
            }
        }
    }
}

liberate_app_main!(NetPulseApp::new());
