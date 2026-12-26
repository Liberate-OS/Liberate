//! Liberate 視窗畫布、共享信箱鍵鼠／選單／剪貼簿安全封裝（`#![no_std]`）

use alloc::boxed::Box;
use alloc::string::String;
use core::sync::atomic::{compiler_fence, Ordering};

pub use abi::ipc_proto::{
    decode_mailbox_menu_export, encode_mailbox_menu_export, mb_pop_key_event, mb_push_key_event,
    mb_read_clipboard, mb_read_i32, mb_read_u32, mb_write_clipboard, mb_write_i32, mb_write_u32,
    AppPersonalityOrigin, BinaryFormatKind, GlobalMenuBarExport, LinuxDistroFlavor, MenuSubItem,
    UserWindowMailboxHeader, MAILBOX_OFF_APP_THEME, MAILBOX_OFF_DISTRO_ID, MAILBOX_OFF_EXEC_FORMAT,
    MAILBOX_OFF_HOST_TICK, MAILBOX_OFF_MENU_CMD_IN, MAILBOX_OFF_MENU_DIRTY,
    MAILBOX_OFF_POINTER_BTN, MAILBOX_OFF_POINTER_X, MAILBOX_OFF_POINTER_Y,
    MAILBOX_OFF_USER_FRAME_SEQ, SANDBOX_CMD_CLEAR_CANVAS, SANDBOX_CMD_GRACEFUL_EXIT,
    SANDBOX_CMD_THEME_AMBER, SANDBOX_CMD_THEME_EMERALD, SANDBOX_CMD_THEME_VIOLET,
    SANDBOX_CMD_TRIGGER_FAULT, SANDBOX_CMD_TRIGGER_HANG, USER_WIN_CANVAS_HEIGHT,
    USER_WIN_CANVAS_PAGES, USER_WIN_CANVAS_WIDTH,
};

use crate::syscall::{sys_exit, sys_yield, USER_ABI_MAILBOX_VADDR};

pub const CANVAS_WIDTH: u32 = USER_WIN_CANVAS_WIDTH;
pub const CANVAS_HEIGHT: u32 = USER_WIN_CANVAS_HEIGHT;
pub const CANVAS_PIXEL_COUNT: usize = (CANVAS_WIDTH as usize) * (CANVAS_HEIGHT as usize);

pub const COLOR_VIOLET_BG: u32 = 0xFF1A_1432;
pub const COLOR_VIOLET_ACCENT: u32 = 0xFF9C_7CF8;
pub const COLOR_VIOLET_BRUSH: u32 = 0xFFF2_C94C;

pub const COLOR_EMERALD_BG: u32 = 0xFF10_2A24;
pub const COLOR_EMERALD_ACCENT: u32 = 0xFF34_D399;
pub const COLOR_EMERALD_BRUSH: u32 = 0xFF6E_E7B7;

pub const COLOR_AMBER_BG: u32 = 0xFF2D_1E14;
pub const COLOR_AMBER_ACCENT: u32 = 0xFFF5_9E0B;
pub const COLOR_AMBER_BRUSH: u32 = 0xFFFD_E68A;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PointerState {
    pub x: i32,
    pub y: i32,
    pub buttons: u32,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct KeyPressEvent {
    pub keycode: u16,
    pub modifiers: u8,
    pub pressed: bool,
}

enum CanvasBacking {
    #[cfg(target_os = "none")]
    DirectMapped,
    #[cfg(not(target_os = "none"))]
    HostBuffer(alloc::vec::Vec<u32>),
}

impl CanvasBacking {
    fn new_default() -> Self {
        #[cfg(target_os = "none")]
        {
            Self::DirectMapped
        }
        #[cfg(not(target_os = "none"))]
        {
            Self::HostBuffer(alloc::vec![abi::endian::canvas_argb_to_le_wire(COLOR_VIOLET_BG); CANVAS_PIXEL_COUNT])
        }
    }

    #[inline]
    fn as_slice(&self) -> &[u32] {
        match self {
            #[cfg(target_os = "none")]
            Self::DirectMapped => unsafe {
                let ptr: *const u32 = core::ptr::without_provenance(crate::syscall::USER_ABI_CANVAS_VADDR as usize);
                core::slice::from_raw_parts(ptr, CANVAS_PIXEL_COUNT)
            },
            #[cfg(not(target_os = "none"))]
            Self::HostBuffer(v) => v.as_slice(),
        }
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [u32] {
        match self {
            #[cfg(target_os = "none")]
            Self::DirectMapped => unsafe {
                let ptr: *mut u32 =
                    core::ptr::without_provenance_mut(crate::syscall::USER_ABI_CANVAS_VADDR as usize);
                core::slice::from_raw_parts_mut(ptr, CANVAS_PIXEL_COUNT)
            },
            #[cfg(not(target_os = "none"))]
            Self::HostBuffer(v) => v.as_mut_slice(),
        }
    }
}

fn alloc_boxed_mailbox_page() -> Box<[u8; 4096]> {
    alloc::vec![0u8; 4096]
        .into_boxed_slice()
        .try_into()
        .unwrap_or_else(|_| Box::new([0u8; 4096]))
}

/// 沙盒視窗執行期安全介面（信箱影子頁配置於 32 KiB User Heap，畫布直寫共享 VMO）
pub struct SandboxWindow {
    mailbox_shadow: Box<[u8; 4096]>,
    canvas: CanvasBacking,
    live_hardware_mmio: bool,
    test_open_path: Option<String>,
    test_ctrl_page: Option<Box<[u8; 4096]>>,
}

impl SandboxWindow {
    pub fn attach_live_process() -> Self {
        let mut win = Self {
            mailbox_shadow: alloc_boxed_mailbox_page(),
            canvas: CanvasBacking::new_default(),
            live_hardware_mmio: cfg!(target_os = "none"),
            test_open_path: None,
            test_ctrl_page: None,
        };
        win.pull_mailbox();
        win
    }

    pub fn new_test_instance() -> Self {
        Self {
            mailbox_shadow: alloc_boxed_mailbox_page(),
            canvas: CanvasBacking::new_default(),
            live_hardware_mmio: false,
            test_open_path: None,
            test_ctrl_page: None,
        }
    }

    pub fn mailbox_bytes_mut(&mut self) -> &mut [u8; 4096] {
        &mut self.mailbox_shadow
    }

    /// 讀取微核心於 4 KiB 擴展控制頁寫入之啟動目標檔案路徑（無則回傳空字串）
    pub fn initial_open_path(&self) -> String {
        if let Some(ref p) = self.test_open_path {
            return p.clone();
        }
        if self.live_hardware_mmio {
            let mut buf = [0u8; abi::ipc_proto::CTRL_OPEN_PATH_CAP];
            let n = crate::syscall::read_ctrl_open_path(&mut buf);
            if n > 0 {
                if let Ok(s) = core::str::from_utf8(&buf[..n]) {
                    return String::from(s);
                }
            }
        }
        String::new()
    }

    /// 供宿主單元測試注入啟動目標檔案路徑
    pub fn set_test_initial_open_path(&mut self, path: &str) {
        if path.is_empty() {
            self.test_open_path = None;
        } else {
            self.test_open_path = Some(String::from(path));
        }
    }

    pub fn pull_mailbox(&mut self) {
        if self.live_hardware_mmio {
            let src: *const u8 = core::ptr::without_provenance(USER_ABI_MAILBOX_VADDR as usize);
            unsafe {
                core::ptr::copy_nonoverlapping(
                    src,
                    self.mailbox_shadow.as_mut_ptr(),
                    abi::ipc_proto::MAILBOX_OFF_VFS_MAGIC,
                );
            }
        }
    }

    pub fn push_mailbox(&self) {
        if self.live_hardware_mmio {
            let dst: *mut u8 = core::ptr::without_provenance_mut(USER_ABI_MAILBOX_VADDR as usize);
            unsafe {
                core::ptr::copy_nonoverlapping(
                    self.mailbox_shadow.as_ptr(),
                    dst,
                    abi::ipc_proto::MAILBOX_OFF_VFS_MAGIC,
                );
            }
        }
    }

    pub fn flush_canvas(&self) {
        compiler_fence(Ordering::Release);
    }

    pub fn window_id(&self) -> u32 {
        mb_read_u32(&self.mailbox_shadow, 8)
    }

    pub fn pid(&self) -> u32 {
        mb_read_u32(&self.mailbox_shadow, 12)
    }

    pub fn host_tick(&self) -> u32 {
        mb_read_u32(&self.mailbox_shadow, MAILBOX_OFF_HOST_TICK)
    }

    pub fn theme_id(&self) -> u32 {
        mb_read_u32(&self.mailbox_shadow, MAILBOX_OFF_APP_THEME)
    }

    pub fn set_theme_id(&mut self, theme: u32) {
        mb_write_u32(&mut self.mailbox_shadow, MAILBOX_OFF_APP_THEME, theme);
    }

    pub fn frame_seq(&self) -> u32 {
        mb_read_u32(&self.mailbox_shadow, MAILBOX_OFF_USER_FRAME_SEQ)
    }

    pub fn set_frame_seq(&mut self, seq: u32) {
        mb_write_u32(&mut self.mailbox_shadow, MAILBOX_OFF_USER_FRAME_SEQ, seq);
    }

    pub fn take_menu_command(&mut self) -> u16 {
        let cmd = mb_read_u32(&self.mailbox_shadow, MAILBOX_OFF_MENU_CMD_IN) as u16;
        if cmd != 0 {
            mb_write_u32(&mut self.mailbox_shadow, MAILBOX_OFF_MENU_CMD_IN, 0);
        }
        cmd
    }

    pub fn pop_key(&mut self) -> Option<KeyPressEvent> {
        mb_pop_key_event(&mut self.mailbox_shadow)
            .map(|(keycode, modifiers, pressed)| KeyPressEvent {
                keycode,
                modifiers,
                pressed,
            })
    }

    pub fn pointer(&self) -> PointerState {
        PointerState {
            x: mb_read_i32(&self.mailbox_shadow, MAILBOX_OFF_POINTER_X),
            y: mb_read_i32(&self.mailbox_shadow, MAILBOX_OFF_POINTER_Y),
            buttons: mb_read_u32(&self.mailbox_shadow, MAILBOX_OFF_POINTER_BTN),
        }
    }

    pub fn read_clipboard(&self) -> (u32, String) {
        let (seq, s) = mb_read_clipboard(&self.mailbox_shadow);
        (seq, String::from(s))
    }

    /// 從 4 KiB 擴展控制頁免鎖消費待處理之 UTF-8 IME 提交字串（無則回傳空字串）
    pub fn poll_ime_commit(&mut self) -> String {
        if let Some(ref mut page) = self.test_ctrl_page {
            let (seq, text) = abi::ipc_proto::ctrl_read_ime_commit(page);
            if text.is_empty() {
                return String::new();
            }
            let out = String::from(text);
            abi::ipc_proto::ctrl_ack_ime_commit(page, seq);
            return out;
        }
        if self.live_hardware_mmio {
            let mut buf = [0u8; abi::ipc_proto::CTRL_IME_TEXT_CAP];
            let n = crate::syscall::poll_ctrl_ime_commit(&mut buf);
            if n > 0 {
                if let Ok(s) = core::str::from_utf8(&buf[..n]) {
                    return String::from(s);
                }
            }
        }
        String::new()
    }

    /// 讀取擴展控制頁內之 IME 預組字 UTF-8 字串（供編輯器內聯底線顯示）
    pub fn ime_preedit(&self) -> String {
        if let Some(ref page) = self.test_ctrl_page {
            return String::from(abi::ipc_proto::ctrl_read_ime_preedit(page));
        }
        if self.live_hardware_mmio {
            let mut buf = [0u8; abi::ipc_proto::CTRL_IME_PREEDIT_CAP];
            let n = crate::syscall::read_ctrl_ime_preedit(&mut buf);
            if n > 0 {
                if let Ok(s) = core::str::from_utf8(&buf[..n]) {
                    return String::from(s);
                }
            }
        }
        String::new()
    }

    /// 原地同步擴展控制頁內之 IME 預組字至既有緩衝區（若內容未變則零堆積配置）
    pub fn sync_ime_preedit(&self, target: &mut String) {
        let mut buf = [0u8; abi::ipc_proto::CTRL_IME_PREEDIT_CAP];
        let n = if let Some(ref page) = self.test_ctrl_page {
            let s = abi::ipc_proto::ctrl_read_ime_preedit(page);
            let b = s.as_bytes();
            let take = b.len().min(buf.len());
            buf[..take].copy_from_slice(&b[..take]);
            take
        } else if self.live_hardware_mmio {
            crate::syscall::read_ctrl_ime_preedit(&mut buf)
        } else {
            0
        };
        let next = if n > 0 {
            core::str::from_utf8(&buf[..n]).unwrap_or("")
        } else {
            ""
        };
        if target.as_str() != next {
            target.clear();
            if !next.is_empty() {
                target.push_str(next);
            }
        }
    }

    /// 向擴展控制頁回報目前游標於畫布內之像素座標（供桌面殼浮動候選窗貼齊游標）
    pub fn report_ime_spot(&mut self, x: u32, y: u32) {
        if let Some(ref mut page) = self.test_ctrl_page {
            abi::ipc_proto::ctrl_set_ime_spot(page, x, y);
            return;
        }
        if self.live_hardware_mmio {
            crate::syscall::write_ctrl_ime_spot(x, y);
        }
    }

    /// 供宿主單元測試注入已確認之 UTF-8 IME 提交字串至模擬控制頁
    pub fn push_test_ime_commit(&mut self, text: &str) -> bool {
        let page = self.test_ctrl_page.get_or_insert_with(|| {
            let mut p = alloc_boxed_mailbox_page();
            abi::ipc_proto::ctrl_init_page(&mut p);
            p
        });
        abi::ipc_proto::ctrl_push_ime_commit(page, text)
    }

    /// 供宿主單元測試注入進行中 IME 預組字字串至模擬控制頁
    pub fn set_test_ime_preedit(&mut self, preedit: &str) {
        let page = self.test_ctrl_page.get_or_insert_with(|| {
            let mut p = alloc_boxed_mailbox_page();
            abi::ipc_proto::ctrl_init_page(&mut p);
            p
        });
        abi::ipc_proto::ctrl_set_ime_preedit(page, preedit);
    }

    /// 供宿主單元測試讀回編輯器最後上報之游標相對座標
    pub fn test_ime_spot(&self) -> (u32, u32) {
        match self.test_ctrl_page {
            Some(ref page) => abi::ipc_proto::ctrl_read_ime_spot(page),
            None => (0, 0),
        }
    }

    pub fn write_clipboard(&mut self, seq: u32, text: &str) {
        mb_write_clipboard(&mut self.mailbox_shadow, seq, text);
    }

    pub fn publish_menu(&mut self, menu: &GlobalMenuBarExport) {
        encode_mailbox_menu_export(&mut self.mailbox_shadow, menu);
        mb_write_u32(&mut self.mailbox_shadow, MAILBOX_OFF_MENU_DIRTY, 1);
    }

    pub fn fill_canvas(&mut self, color: u32) {
        self.canvas
            .as_mut_slice()
            .fill(abi::endian::canvas_argb_to_le_wire(color));
    }

    pub fn set_pixel(&mut self, x: u32, y: u32, color: u32) {
        if x < CANVAS_WIDTH && y < CANVAS_HEIGHT {
            let idx = (y as usize) * (CANVAS_WIDTH as usize) + (x as usize);
            self.canvas.as_mut_slice()[idx] = abi::endian::canvas_argb_to_le_wire(color);
        }
    }

    pub fn pixel_at(&self, x: u32, y: u32) -> Option<u32> {
        if x < CANVAS_WIDTH && y < CANVAS_HEIGHT {
            let idx = (y as usize) * (CANVAS_WIDTH as usize) + (x as usize);
            Some(abi::endian::canvas_argb_from_le_wire(
                self.canvas.as_slice()[idx],
            ))
        } else {
            None
        }
    }

    pub fn fill_rect(&mut self, x: u32, y: u32, w: u32, h: u32, color: u32) {
        let x_end = x.saturating_add(w).min(CANVAS_WIDTH);
        let y_end = y.saturating_add(h).min(CANVAS_HEIGHT);
        let wire = abi::endian::canvas_argb_to_le_wire(color);
        let pixels = self.canvas.as_mut_slice();
        for py in y..y_end {
            let row = (py as usize) * (CANVAS_WIDTH as usize);
            for px in x..x_end {
                pixels[row + (px as usize)] = wire;
            }
        }
    }

    pub fn stroke_rect(&mut self, x: u32, y: u32, w: u32, h: u32, color: u32) {
        if w == 0 || h == 0 {
            return;
        }
        self.fill_rect(x, y, w, 1, color);
        self.fill_rect(x, y + h - 1, w, 1, color);
        self.fill_rect(x, y, 1, h, color);
        self.fill_rect(x + w - 1, y, 1, h, color);
    }

    /// 供桌面工具列「#HANG」測試硬體 4ms Timer 強制搶佔（先清零信箱指令再進入死鎖迴圈）
    pub fn enter_infinite_hang_loop_test(&self) -> ! {
        self.push_mailbox();
        loop {
            core::hint::spin_loop();
        }
    }

    /// 供桌面工具列「#PF 測試」驗證硬體 MMU 越權讀取核心哨兵頁 (`0x00C0_0042`) 隔離與零洩漏回收
    pub fn trigger_guard_page_fault_test(&self) -> ! {
        self.push_mailbox();
        #[cfg(target_os = "none")]
        unsafe {
            let guard_ptr: *const u8 =
                core::ptr::without_provenance((crate::syscall::USER_ABI_GUARD_VADDR + 0x42) as usize);
            let _ = core::ptr::read_volatile(guard_ptr);
        }
        sys_exit(-14)
    }

    pub fn present_frame(&mut self) {
        let next_seq = self.frame_seq().wrapping_add(1);
        self.set_frame_seq(next_seq);
        self.flush_canvas();
        self.push_mailbox();
        let _ = sys_yield();
    }

    pub fn exit(&mut self, code: i64) -> ! {
        self.flush_canvas();
        self.push_mailbox();
        sys_exit(code)
    }
}

pub trait LiberateWindowApp {
    fn on_init(&mut self, _win: &mut SandboxWindow) {}
    fn on_frame(&mut self, win: &mut SandboxWindow);
}

#[macro_export]
macro_rules! liberate_app_main {
    ($app_expr:expr) => {
        #[cfg(target_os = "none")]
        #[doc(hidden)]
        #[allow(unsafe_code)]
        mod __liberate_boot_rt {
            use super::*;

            #[cfg(target_arch = "x86_64")]
            core::arch::global_asm!(
                ".section .text.boot, \"ax\"",
                ".global _start",
                "_start:",
                "and rsp, -16",
                "call __liberate_app_entry",
                "2: jmp 2b",
            );

            #[cfg(target_arch = "aarch64")]
            core::arch::global_asm!(
                ".section .text.boot, \"ax\"",
                ".global _start",
                "_start:",
                "mov x29, #0",
                "bl __liberate_app_entry",
                "2: b 2b",
            );

            #[cfg(target_arch = "riscv64")]
            core::arch::global_asm!(
                ".section .text.boot, \"ax\"",
                ".global _start",
                "_start:",
                "mv s0, zero",
                "call __liberate_app_entry",
                "2: j 2b",
            );

            #[cfg(target_arch = "riscv32")]
            core::arch::global_asm!(
                ".section .text.boot, \"ax\"",
                ".global _start",
                "_start:",
                "mv s0, zero",
                "call __liberate_app_entry",
                "2: j 2b",
            );

            #[cfg(target_arch = "loongarch64")]
            core::arch::global_asm!(
                ".section .text.boot, \"ax\"",
                ".global _start",
                "_start:",
                "move $fp, $zero",
                "bl __liberate_app_entry",
                "2: b 2b",
            );

            #[cfg(target_arch = "s390x")]
            core::arch::global_asm!(
                ".section .text.boot, \"ax\"",
                ".balign 8",
                ".global _start",
                "_start:",
                "nill %r15, 0xfff0",
                "aghi %r15, -160",
                "xgr  %r0, %r0",
                "stg  %r0, 0(%r15)",
                "brasl %r14, __liberate_app_entry",
                "2: j 2b",
            );

            #[cfg(target_arch = "hexagon")]
            core::arch::global_asm!(
                ".section .text.boot, \"ax\"",
                ".balign 4",
                ".global _start",
                "_start:",
                "r29 = and(r29, #-16)",
                "r30 = #0",
                "call __liberate_app_entry",
                "2: jump 2b",
            );

            #[unsafe(no_mangle)]
            pub extern "C" fn __liberate_app_entry() -> ! {
                let mut win = $crate::window::SandboxWindow::attach_live_process();
                let mut app = $app_expr;
                $crate::window::LiberateWindowApp::on_init(&mut app, &mut win);
                win.push_mailbox();
                loop {
                    win.pull_mailbox();
                    $crate::window::LiberateWindowApp::on_frame(&mut app, &mut win);
                    win.present_frame();
                }
            }

            #[panic_handler]
            fn _panic(_info: &core::panic::PanicInfo) -> ! {
                $crate::syscall::sys_exit(-1)
            }
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_step17a3_sdk_canvas_vmo_pixels_use_canonical_little_endian_wire_order() {
        let mut win = SandboxWindow::new_test_instance();
        assert_eq!(win.pixel_at(0, 0), Some(COLOR_VIOLET_BG));

        win.set_pixel(7, 9, COLOR_EMERALD_ACCENT);
        assert_eq!(win.pixel_at(7, 9), Some(COLOR_EMERALD_ACCENT));
        let raw_idx = 9 * (CANVAS_WIDTH as usize) + 7;
        assert_eq!(
            win.canvas.as_slice()[raw_idx].to_ne_bytes(),
            [0x99, 0xD3, 0x34, 0xFF]
        );

        win.fill_rect(10, 12, 4, 3, COLOR_AMBER_BRUSH);
        assert_eq!(win.pixel_at(13, 14), Some(COLOR_AMBER_BRUSH));
    }
}
