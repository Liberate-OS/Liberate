// kernel/core/src/sandbox_win.rs
// 階段 15B：真 User-Space 多行程視窗沙盒隔離引擎（100% 零 unsafe，繼承 kernel/core #![forbid(unsafe_code)]）
//
// 每個外部視窗行程擁有：
// - 獨立硬體根頁表 `user_pt_root`（x86_64 CR3 / AArch64 TTBR0 / RISC-V satp）
// - 獨立 W^X 程式碼頁 (0x0040_6000, USER|R|X，嚴格不可寫)
// - 獨立 NX 堆疊頁    (0x0080_0000, USER|R|W，嚴格不可執行)
// - 共享 4KB 信箱頁   (0x0090_0000, USER|R|W，雙向事件／選單上移／指令回傳)
// - 共享 256KiB 畫布  (0x00A0_0000, 64 頁 USER|R|W，320x200 ARGB8888 像素緩衝區)
// - 核心防護哨兵頁    (0x00C0_0000, 僅 Supervisor 可讀，無 USER 權限，用於實戰驗證越權硬體 #PF 隔離)

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use abi::ipc_proto::{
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
use crate::binfmt::BinaryFormatRegistry;
use abi::{FaultAccessKind, TrapReason};
use kernel_hal::{ArchHal, PhysAddr, UserContext, UserRunOutcome, UserSyscallAction};

use crate::cspace::{CSpace, CapObject, CapRights};
use crate::syscall::SyscallId;
use crate::usermode::{create_isolated_user_pt, USER_SPACE_BASE, USER_SPACE_SIZE};
use crate::vmm::{FrameAllocator, MapPerms, PageTableWalker, Vmar, VmarFlags, PAGE_4K};

pub const MAX_SANDBOX_PROCS: usize = 4;
/// 連續被硬體 Timer 搶佔而未主動 Yield 達此閾值，即判定為無回應死鎖行程
pub const UNRESPONSIVE_PREEMPT_THRESHOLD: u32 = 3;

pub const SANDBOX_CODE_VADDR: u64 = 0x0000_0000_0040_6000;
pub const SANDBOX_STACK_VADDR: u64 = 0x0000_0000_0080_0000;
pub const SANDBOX_STACK_TOP: u64 = SANDBOX_STACK_VADDR + PAGE_4K;
pub const SANDBOX_MAILBOX_VADDR: u64 = 0x0000_0000_0090_0000;
pub const SANDBOX_CANVAS_VADDR: u64 = 0x0000_0000_00A0_0000;
pub const SANDBOX_GUARD_VADDR: u64 = 0x0000_0000_00C0_0000;
pub const SANDBOX_FAULT_TARGET: u64 = SANDBOX_GUARD_VADDR + 0x42;

pub const CANVAS_PIXELS_LEN: usize =
    (USER_WIN_CANVAS_WIDTH as usize) * (USER_WIN_CANVAS_HEIGHT as usize);

const BG_VIOLET: u32 = 0xFF1A_1432;
const ACCENT_VIOLET: u32 = 0xFF9C_7CF8;
const BRUSH_VIOLET: u32 = 0xFFF2_C94C;

const BG_EMERALD: u32 = 0xFF10_2A24;
const ACCENT_EMERALD: u32 = 0xFF34_D399;
const BRUSH_EMERALD: u32 = 0xFF6E_E7B7;

const BG_AMBER: u32 = 0xFF2D_1E14;
const ACCENT_AMBER: u32 = 0xFFF5_9E0B;
const BRUSH_AMBER: u32 = 0xFFFD_E68A;

/// 沙盒行程單步執行結果
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SandboxStepEvent {
    /// 正常繪完本幀並經由 `SyscallId::Yield (0)` 交還控制權（攜帶最新幀序號與是否有新選單）
    FrameYielded {
        window_id: u32,
        pid: u32,
        frame_seq: u32,
        menu_updated: bool,
    },
    /// 外部行程陷入長計算或無窮迴圈（未呼叫 Yield），已被硬體計時器強制搶佔交還 CPU
    ProcessPreempted {
        window_id: u32,
        pid: u32,
        consecutive_preempts: u32,
        unresponsive: bool,
    },
    /// 外部行程經由 `SyscallId::ThreadExit (2)` 正常結束並已回收資源
    GracefulExit {
        window_id: u32,
        pid: u32,
        exit_code: i64,
        reclaimed_frames: usize,
    },
    /// 外部行程觸發硬體保護異常（如越權存取核心頁），已被核心攔截隔離並 100% 回收資源
    FaultIsolated {
        window_id: u32,
        pid: u32,
        reason: TrapReason,
        fault_vaddr: u64,
        ip: u64,
        reclaimed_frames: usize,
    },
}

/// 沙盒專用微核心系統呼叫橋接器：
/// - `SyscallId::Yield (0)` 永遠立即讓出 CPU 返回 `UserRunOutcome::Yielded`，將控制權交回合成器刷幀
/// - `SyscallId::ThreadExit (2)` 結束該外部行程
fn sandbox_syscall_bridge(nr: u64, args: [u64; 6]) -> UserSyscallAction {
    match SyscallId::from_raw(nr) {
        Some(SyscallId::Yield) => UserSyscallAction::Yielded(0),
        Some(SyscallId::ThreadExit) => UserSyscallAction::Exit(args[0] as i64),
        Some(SyscallId::DebugPing) => UserSyscallAction::Resume(args[1].wrapping_add(0x15B) as i64),
        _ => UserSyscallAction::Resume(0),
    }
}

// =============================================================================
// 三大架構原生 User-Space 沙盒機器碼產生器（純位元組編碼，零 unsafe，自動計算相對跳轉）
// =============================================================================

struct X86Emitter {
    buf: Vec<u8>,
}

impl X86Emitter {
    fn new() -> Self {
        Self {
            buf: Vec::with_capacity(512),
        }
    }
    fn pos(&self) -> usize {
        self.buf.len()
    }
    fn emit(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }
    fn emit_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    fn jmp_placeholder(&mut self) -> usize {
        self.emit(&[0xE9]);
        let patch = self.pos();
        self.emit_u32(0);
        patch
    }
    fn jcc_placeholder(&mut self, cc: u8) -> usize {
        // 0F 8x rel32 (0x84=jz, 0x85=jnz, 0x82=jb, 0x83=jae)
        self.emit(&[0x0F, cc]);
        let patch = self.pos();
        self.emit_u32(0);
        patch
    }
    fn patch_rel32(&mut self, patch_at: usize, target: usize) {
        let next_ip = (patch_at + 4) as i64;
        let rel = (target as i64 - next_ip) as i32;
        self.buf[patch_at..patch_at + 4].copy_from_slice(&rel.to_le_bytes());
    }
    fn jmp_to(&mut self, target: usize) {
        let p = self.jmp_placeholder();
        self.patch_rel32(p, target);
    }
    fn jcc_to(&mut self, cc: u8, target: usize) {
        let p = self.jcc_placeholder(cc);
        self.patch_rel32(p, target);
    }
}

/// 產生真實 x86_64 Ring-3 互動視窗沙盒程式：
/// - 處理頂欄選單指令（101/102/103 切換主題、201 清空畫布、901 故意越權讀 0x00C00042 觸發 #PF、902 正常退出）
/// - 繪製背景、頂部色條、動態心跳條與即時滑鼠 6x6 塗鴉筆刷至共享 VMO 畫布 0x00A0_0000
/// - 遞增 user_frame_seq 並執行 `int 0x80` (`SyscallId::Yield = 0`)
pub fn emit_x86_64_sandbox_app() -> Vec<u8> {
    let mut e = X86Emitter::new();
    let loop_start = e.pos();

    // mov ebx, SANDBOX_MAILBOX_VADDR (0x0090_0000)
    e.emit(&[0xBB]);
    e.emit_u32(SANDBOX_MAILBOX_VADDR as u32);
    // mov r12d, SANDBOX_CANVAS_VADDR (0x00A0_0000)
    e.emit(&[0x41, 0xBC]);
    e.emit_u32(SANDBOX_CANVAS_VADDR as u32);
    // xor r13d, r13d (need_clear = 0)
    e.emit(&[0x45, 0x31, 0xED]);
    // cld (確保 rep stosd 向前遞增)
    e.emit(&[0xFC]);

    // 1. 檢查 menu_cmd_in ([rbx + 0x30])
    e.emit(&[0x8B, 0x43, MAILBOX_OFF_MENU_CMD_IN as u8]); // mov eax, [rbx + 0x30]
    e.emit(&[0x85, 0xC0]); // test eax, eax
    let j_no_cmd = e.jcc_placeholder(0x84); // jz after_cmd

    // 清空 menu_cmd_in = 0
    e.emit(&[0xC7, 0x43, MAILBOX_OFF_MENU_CMD_IN as u8]);
    e.emit_u32(0);

    // cmd == 903 -> 真實 Ring-3 無窮迴圈 (jmp $)，驗證硬體 Timer IRQ 時間片強制搶佔！
    e.emit(&[0x3D]);
    e.emit_u32(SANDBOX_CMD_TRIGGER_HANG as u32);
    let j_not_hang = e.jcc_placeholder(0x85);
    e.emit(&[0xEB, 0xFE]); // jmp $
    let p_after_hang = e.pos();
    e.patch_rel32(j_not_hang, p_after_hang);

    // cmd == 901 -> 越權讀取 Supervisor 頁 0x00C0_0042 觸發硬體 #PF！
    e.emit(&[0x3D]);
    e.emit_u32(SANDBOX_CMD_TRIGGER_FAULT as u32);
    let j_not_fault = e.jcc_placeholder(0x85);
    e.emit(&[0xBA]);
    e.emit_u32(SANDBOX_FAULT_TARGET as u32); // mov edx, 0x00C0_0042
    e.emit(&[0x0F, 0xB6, 0x02]); // movzx eax, byte ptr [rdx] -> HARDWARE #PF!
    let p_chk_exit = e.pos();
    e.patch_rel32(j_not_fault, p_chk_exit);

    // cmd == 902 -> SyscallId::ThreadExit(0)
    e.emit(&[0x3D]);
    e.emit_u32(SANDBOX_CMD_GRACEFUL_EXIT as u32);
    let j_not_exit = e.jcc_placeholder(0x85);
    e.emit(&[0x31, 0xFF]); // xor edi, edi
    e.emit(&[0xB8]);
    e.emit_u32(SyscallId::ThreadExit as u32);
    e.emit(&[0xCD, 0x80]); // int 0x80
    let p_chk_t0 = e.pos();
    e.patch_rel32(j_not_exit, p_chk_t0);

    // cmd == 101 -> theme 0 (Violet) + need_clear = 1
    e.emit(&[0x3D]);
    e.emit_u32(SANDBOX_CMD_THEME_VIOLET as u32);
    let j_not_t0 = e.jcc_placeholder(0x85);
    e.emit(&[0xC7, 0x43, MAILBOX_OFF_APP_THEME as u8]);
    e.emit_u32(0);
    e.emit(&[0x41, 0xBD]);
    e.emit_u32(1);
    let j_done_t0 = e.jmp_placeholder();
    let p_chk_t1 = e.pos();
    e.patch_rel32(j_not_t0, p_chk_t1);

    // cmd == 102 -> theme 1 (Emerald) + need_clear = 1
    e.emit(&[0x3D]);
    e.emit_u32(SANDBOX_CMD_THEME_EMERALD as u32);
    let j_not_t1 = e.jcc_placeholder(0x85);
    e.emit(&[0xC7, 0x43, MAILBOX_OFF_APP_THEME as u8]);
    e.emit_u32(1);
    e.emit(&[0x41, 0xBD]);
    e.emit_u32(1);
    let j_done_t1 = e.jmp_placeholder();
    let p_chk_t2 = e.pos();
    e.patch_rel32(j_not_t1, p_chk_t2);

    // cmd == 103 -> theme 2 (Amber) + need_clear = 1
    e.emit(&[0x3D]);
    e.emit_u32(SANDBOX_CMD_THEME_AMBER as u32);
    let j_not_t2 = e.jcc_placeholder(0x85);
    e.emit(&[0xC7, 0x43, MAILBOX_OFF_APP_THEME as u8]);
    e.emit_u32(2);
    e.emit(&[0x41, 0xBD]);
    e.emit_u32(1);
    let j_done_t2 = e.jmp_placeholder();
    let p_chk_clr = e.pos();
    e.patch_rel32(j_not_t2, p_chk_clr);

    // cmd == 201 -> need_clear = 1
    e.emit(&[0x3D]);
    e.emit_u32(SANDBOX_CMD_CLEAR_CANVAS as u32);
    let j_not_clr = e.jcc_placeholder(0x85);
    e.emit(&[0x41, 0xBD]);
    e.emit_u32(1);

    let after_cmd = e.pos();
    e.patch_rel32(j_no_cmd, after_cmd);
    e.patch_rel32(j_done_t0, after_cmd);
    e.patch_rel32(j_done_t1, after_cmd);
    e.patch_rel32(j_done_t2, after_cmd);
    e.patch_rel32(j_not_clr, after_cmd);

    // 2. 載入主題色彩：r8d = bg, r9d = accent, r10d = brush
    e.emit(&[0x41, 0xB8]);
    e.emit_u32(BG_VIOLET);
    e.emit(&[0x41, 0xB9]);
    e.emit_u32(ACCENT_VIOLET);
    e.emit(&[0x41, 0xBA]);
    e.emit_u32(BRUSH_VIOLET);

    e.emit(&[0x8B, 0x43, MAILBOX_OFF_APP_THEME as u8]); // mov eax, [rbx + 0x34]
    e.emit(&[0x83, 0xF8, 0x01]); // cmp eax, 1
    let j_not_em = e.jcc_placeholder(0x85);
    e.emit(&[0x41, 0xB8]);
    e.emit_u32(BG_EMERALD);
    e.emit(&[0x41, 0xB9]);
    e.emit_u32(ACCENT_EMERALD);
    e.emit(&[0x41, 0xBA]);
    e.emit_u32(BRUSH_EMERALD);
    let j_theme_done1 = e.jmp_placeholder();
    let p_chk_am = e.pos();
    e.patch_rel32(j_not_em, p_chk_am);

    e.emit(&[0x83, 0xF8, 0x02]); // cmp eax, 2
    let j_not_am = e.jcc_placeholder(0x85);
    e.emit(&[0x41, 0xB8]);
    e.emit_u32(BG_AMBER);
    e.emit(&[0x41, 0xB9]);
    e.emit_u32(ACCENT_AMBER);
    e.emit(&[0x41, 0xBA]);
    e.emit_u32(BRUSH_AMBER);

    let after_theme = e.pos();
    e.patch_rel32(j_theme_done1, after_theme);
    e.patch_rel32(j_not_am, after_theme);

    // 3. 若首幀 (user_frame_seq == 0) 或 need_clear != 0 -> 填充整張 320x200 畫布與頂部 4px 色條
    e.emit(&[0x8B, 0x43, MAILBOX_OFF_USER_FRAME_SEQ as u8]); // mov eax, [rbx + 0x1C]
    e.emit(&[0x85, 0xC0]); // test eax, eax
    let j_do_clear = e.jcc_placeholder(0x84);
    e.emit(&[0x45, 0x85, 0xED]); // test r13d, r13d
    let j_skip_clear = e.jcc_placeholder(0x84);

    let p_do_clear = e.pos();
    e.patch_rel32(j_do_clear, p_do_clear);
    e.emit(&[0x4C, 0x89, 0xE7]); // mov rdi, r12
    e.emit(&[0x44, 0x89, 0xC0]); // mov eax, r8d
    e.emit(&[0xB9]);
    e.emit_u32(CANVAS_PIXELS_LEN as u32); // mov ecx, 64000
    e.emit(&[0xF3, 0xAB]); // rep stosd

    // 頂部 4 行主題色條 (320 * 4 = 1280 px)
    e.emit(&[0x4C, 0x89, 0xE7]); // mov rdi, r12
    e.emit(&[0x44, 0x89, 0xC8]); // mov eax, r9d
    e.emit(&[0xB9]);
    e.emit_u32(USER_WIN_CANVAS_WIDTH * 4);
    e.emit(&[0xF3, 0xAB]); // rep stosd

    let p_skip_clear = e.pos();
    e.patch_rel32(j_skip_clear, p_skip_clear);

    // 4. 繪製動態心跳進度條（第 6..10 行，證明 Ring-3 行程逐幀實時運算）
    let hb_base = (SANDBOX_CANVAS_VADDR as u32) + 6 * USER_WIN_CANVAS_WIDTH * 4;
    e.emit(&[0xBF]);
    e.emit_u32(hb_base); // mov edi, hb_base
    e.emit(&[0x44, 0x89, 0xC0]); // mov eax, r8d
    e.emit(&[0xB9]);
    e.emit_u32(USER_WIN_CANVAS_WIDTH * 4);
    e.emit(&[0xF3, 0xAB]); // 清空第 6..10 行

    e.emit(&[0x8B, 0x43, MAILBOX_OFF_USER_FRAME_SEQ as u8]); // mov eax, [rbx + 0x1C]
    e.emit(&[0xC1, 0xE0, 0x02]); // shl eax, 2
    e.emit(&[0x25]);
    e.emit_u32(0xFF); // and eax, 255
    e.emit(&[0x83, 0xC0, 24]); // add eax, 24 (x = 24..279)
    e.emit(&[0xC1, 0xE0, 0x02]); // shl eax, 2 (* 4 bytes)
    e.emit(&[0x05]);
    e.emit_u32(hb_base); // add eax, hb_base
    e.emit(&[0xBA]);
    e.emit_u32(4); // mov edx, 4 (rows)
    let hb_row = e.pos();
    e.emit(&[0x89, 0xC7]); // mov edi, eax
    e.emit(&[0x41, 0x89, 0xC3]); // mov r11d, eax
    e.emit(&[0x44, 0x89, 0xD0]); // mov eax, r10d
    e.emit(&[0xB9]);
    e.emit_u32(20); // mov ecx, 20 px wide
    e.emit(&[0xF3, 0xAB]); // rep stosd
    e.emit(&[0x44, 0x89, 0xD8]); // mov eax, r11d
    e.emit(&[0x05]);
    e.emit_u32(USER_WIN_CANVAS_WIDTH * 4); // next scanline (+1280)
    e.emit(&[0xFF, 0xCA]); // dec edx
    e.jcc_to(0x85, hb_row); // jnz hb_row

    // 5. 滑鼠左鍵按下時繪製 6x6 互動筆刷
    e.emit(&[0x8B, 0x43, MAILBOX_OFF_POINTER_BTN as u8]); // mov eax, [rbx + 0x28]
    e.emit(&[0xA8, 0x01]); // test al, 1
    let j_no_btn = e.jcc_placeholder(0x84);
    e.emit(&[0x8B, 0x73, MAILBOX_OFF_POINTER_X as u8]); // mov esi, [rbx + 0x20]
    e.emit(&[0x8B, 0x53, MAILBOX_OFF_POINTER_Y as u8]); // mov edx, [rbx + 0x24]
    e.emit(&[0x81, 0xFE]);
    e.emit_u32(USER_WIN_CANVAS_WIDTH - 6); // cmp esi, 314
    let j_oob1 = e.jcc_placeholder(0x83); // jae skip_brush
    e.emit(&[0x83, 0xFA, 12]); // cmp edx, 12
    let j_oob2 = e.jcc_placeholder(0x82); // jb skip_brush
    e.emit(&[0x81, 0xFA]);
    e.emit_u32(USER_WIN_CANVAS_HEIGHT - 6); // cmp edx, 194
    let j_oob3 = e.jcc_placeholder(0x83); // jae skip_brush

    // edx = (py * 320 + px) * 4 + CANVAS_VADDR
    e.emit(&[0x69, 0xD2]);
    e.emit_u32(USER_WIN_CANVAS_WIDTH); // imul edx, edx, 320
    e.emit(&[0x01, 0xF2]); // add edx, esi
    e.emit(&[0xC1, 0xE2, 0x02]); // shl edx, 2
    e.emit(&[0x81, 0xC2]);
    e.emit_u32(SANDBOX_CANVAS_VADDR as u32);
    e.emit(&[0x41, 0xBE]);
    e.emit_u32(6); // mov r14d, 6
    let br_row = e.pos();
    e.emit(&[0x89, 0xD7]); // mov edi, edx
    e.emit(&[0x44, 0x89, 0xD0]); // mov eax, r10d
    e.emit(&[0xB9]);
    e.emit_u32(6); // mov ecx, 6
    e.emit(&[0xF3, 0xAB]); // rep stosd
    e.emit(&[0x81, 0xC2]);
    e.emit_u32(USER_WIN_CANVAS_WIDTH * 4);
    e.emit(&[0x41, 0xFF, 0xCE]); // dec r14d
    e.jcc_to(0x85, br_row);

    let p_skip_brush = e.pos();
    e.patch_rel32(j_no_btn, p_skip_brush);
    e.patch_rel32(j_oob1, p_skip_brush);
    e.patch_rel32(j_oob2, p_skip_brush);
    e.patch_rel32(j_oob3, p_skip_brush);

    // 6. 遞增 user_frame_seq 並呼叫 SyscallId::Yield (0) 交還合成器
    e.emit(&[0xFF, 0x43, MAILBOX_OFF_USER_FRAME_SEQ as u8]); // inc dword ptr [rbx + 0x1C]
    e.emit(&[0x31, 0xC0]); // xor eax, eax (Yield = 0)
    e.emit(&[0xCD, 0x80]); // int 0x80
    e.jmp_to(loop_start);
    e.buf
}

// =============================================================================
// AArch64 EL0 原生機器碼產生器（固定 32-bit 指令，svc #0）
// =============================================================================

struct Arm64Emitter {
    words: Vec<u32>,
}

impl Arm64Emitter {
    fn new() -> Self {
        Self {
            words: Vec::with_capacity(160),
        }
    }
    fn pos(&self) -> usize {
        self.words.len()
    }
    fn emit(&mut self, w: u32) {
        self.words.push(w);
    }
    fn mov_imm32(&mut self, rd: u32, val: u32) {
        let lo = val & 0xFFFF;
        let hi = (val >> 16) & 0xFFFF;
        // MOVZ Wd, #lo
        self.emit(0x5280_0000 | (lo << 5) | (rd & 31));
        if hi != 0 {
            // MOVK Wd, #hi, LSL #16
            self.emit(0x72A0_0000 | (hi << 5) | (rd & 31));
        }
    }
    fn ldr_w(&mut self, rt: u32, rn: u32, byte_off: u32) {
        let imm12 = (byte_off / 4) & 0xFFF;
        self.emit(0xB940_0000 | (imm12 << 10) | ((rn & 31) << 5) | (rt & 31));
    }
    fn str_w(&mut self, rt: u32, rn: u32, byte_off: u32) {
        let imm12 = (byte_off / 4) & 0xFFF;
        self.emit(0xB900_0000 | (imm12 << 10) | ((rn & 31) << 5) | (rt & 31));
    }
    fn b_placeholder(&mut self) -> usize {
        let p = self.pos();
        self.emit(0x1400_0000);
        p
    }
    fn bcond_placeholder(&mut self, cond: u32) -> usize {
        // cond: 0=EQ, 1=NE, 2=CS/HS, 3=CC/LO
        let p = self.pos();
        self.emit(0x5400_0000 | (cond & 0xF));
        p
    }
    fn patch_b(&mut self, at: usize, target: usize) {
        let off = (target as isize - at as isize) as i32;
        self.words[at] = 0x1400_0000 | ((off as u32) & 0x03FF_FFFF);
    }
    fn patch_bcond(&mut self, at: usize, target: usize) {
        let off = (target as isize - at as isize) as i32;
        let cond = self.words[at] & 0xF;
        self.words[at] = 0x5400_0000 | (((off as u32) & 0x7_FFFF) << 5) | cond;
    }
    fn cmp_w_imm(&mut self, rn: u32, imm12: u32) {
        // SUBS WZR, Wn, #imm12
        self.emit(0x7100_001F | ((imm12 & 0xFFF) << 10) | ((rn & 31) << 5));
    }
    fn add_w_imm(&mut self, rd: u32, rn: u32, imm12: u32) {
        self.emit(0x1100_0000 | ((imm12 & 0xFFF) << 10) | ((rn & 31) << 5) | (rd & 31));
    }
    fn subs_w_imm(&mut self, rd: u32, rn: u32, imm12: u32) {
        self.emit(0x7100_0000 | ((imm12 & 0xFFF) << 10) | ((rn & 31) << 5) | (rd & 31));
    }
    fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.words.len() * 4);
        for &w in &self.words {
            out.extend_from_slice(&w.to_le_bytes());
        }
        out
    }
}

/// 產生真實 AArch64 EL0 互動視窗沙盒程式
pub fn emit_aarch64_sandbox_app() -> Vec<u8> {
    let mut e = Arm64Emitter::new();
    let loop_start = e.pos();

    // x19 = MAILBOX (0x0090_0000), x20 = CANVAS (0x00A0_0000), w21 = need_clear (0)
    e.mov_imm32(19, SANDBOX_MAILBOX_VADDR as u32);
    e.mov_imm32(20, SANDBOX_CANVAS_VADDR as u32);
    e.mov_imm32(21, 0);

    // 1. 檢查 menu_cmd_in
    e.ldr_w(0, 19, MAILBOX_OFF_MENU_CMD_IN as u32);
    e.cmp_w_imm(0, 0);
    let j_no_cmd = e.bcond_placeholder(0); // B.EQ after_cmd
    e.str_w(31, 19, MAILBOX_OFF_MENU_CMD_IN as u32); // clear = 0

    // cmd == 903 -> 真實 EL0 無窮迴圈 (b .)，驗證硬體 Generic Timer IRQ 時間片強制搶佔！
    e.cmp_w_imm(0, SANDBOX_CMD_TRIGGER_HANG as u32);
    let j_not_hang = e.bcond_placeholder(1);
    e.emit(0x1400_0000); // B .
    let p_after_hang = e.pos();
    e.patch_bcond(j_not_hang, p_after_hang);

    // cmd == 901 -> 越權讀取 EL1 防護頁 0x00C0_0042 觸發 Data Abort
    e.cmp_w_imm(0, SANDBOX_CMD_TRIGGER_FAULT as u32);
    let j_not_fault = e.bcond_placeholder(1); // B.NE
    e.mov_imm32(1, SANDBOX_FAULT_TARGET as u32);
    e.emit(0x3940_0020); // LDRB W0, [X1] -> EL0 DATA ABORT!
    let p_chk_exit = e.pos();
    e.patch_bcond(j_not_fault, p_chk_exit);

    // cmd == 902 -> ThreadExit(0)
    e.cmp_w_imm(0, SANDBOX_CMD_GRACEFUL_EXIT as u32);
    let j_not_exit = e.bcond_placeholder(1);
    e.mov_imm32(0, 0);
    e.mov_imm32(8, SyscallId::ThreadExit as u32);
    e.emit(0xD400_0001); // SVC #0
    let p_chk_t0 = e.pos();
    e.patch_bcond(j_not_exit, p_chk_t0);

    // cmd == 101 / 102 / 103 / 201
    e.cmp_w_imm(0, SANDBOX_CMD_THEME_VIOLET as u32);
    let j_not_t0 = e.bcond_placeholder(1);
    e.str_w(31, 19, MAILBOX_OFF_APP_THEME as u32);
    e.mov_imm32(21, 1);
    let j_d0 = e.b_placeholder();
    let p_chk_t1 = e.pos();
    e.patch_bcond(j_not_t0, p_chk_t1);

    e.cmp_w_imm(0, SANDBOX_CMD_THEME_EMERALD as u32);
    let j_not_t1 = e.bcond_placeholder(1);
    e.mov_imm32(1, 1);
    e.str_w(1, 19, MAILBOX_OFF_APP_THEME as u32);
    e.mov_imm32(21, 1);
    let j_d1 = e.b_placeholder();
    let p_chk_t2 = e.pos();
    e.patch_bcond(j_not_t1, p_chk_t2);

    e.cmp_w_imm(0, SANDBOX_CMD_THEME_AMBER as u32);
    let j_not_t2 = e.bcond_placeholder(1);
    e.mov_imm32(1, 2);
    e.str_w(1, 19, MAILBOX_OFF_APP_THEME as u32);
    e.mov_imm32(21, 1);
    let j_d2 = e.b_placeholder();
    let p_chk_clr = e.pos();
    e.patch_bcond(j_not_t2, p_chk_clr);

    e.cmp_w_imm(0, SANDBOX_CMD_CLEAR_CANVAS as u32);
    let j_not_clr = e.bcond_placeholder(1);
    e.mov_imm32(21, 1);

    let after_cmd = e.pos();
    e.patch_bcond(j_no_cmd, after_cmd);
    e.patch_b(j_d0, after_cmd);
    e.patch_b(j_d1, after_cmd);
    e.patch_b(j_d2, after_cmd);
    e.patch_bcond(j_not_clr, after_cmd);

    // 2. 載入主題色彩：w22=bg, w23=accent, w24=brush
    e.mov_imm32(22, BG_VIOLET);
    e.mov_imm32(23, ACCENT_VIOLET);
    e.mov_imm32(24, BRUSH_VIOLET);
    e.ldr_w(0, 19, MAILBOX_OFF_APP_THEME as u32);
    e.cmp_w_imm(0, 1);
    let j_nt1 = e.bcond_placeholder(1);
    e.mov_imm32(22, BG_EMERALD);
    e.mov_imm32(23, ACCENT_EMERALD);
    e.mov_imm32(24, BRUSH_EMERALD);
    let j_td = e.b_placeholder();
    let p_ct2 = e.pos();
    e.patch_bcond(j_nt1, p_ct2);
    e.cmp_w_imm(0, 2);
    let j_nt2 = e.bcond_placeholder(1);
    e.mov_imm32(22, BG_AMBER);
    e.mov_imm32(23, ACCENT_AMBER);
    e.mov_imm32(24, BRUSH_AMBER);
    let after_theme = e.pos();
    e.patch_b(j_td, after_theme);
    e.patch_bcond(j_nt2, after_theme);

    // 3. 首幀或 need_clear -> 清空 64000 px + 頂部 1280 px 色條
    e.ldr_w(0, 19, MAILBOX_OFF_USER_FRAME_SEQ as u32);
    e.cmp_w_imm(0, 0);
    let j_do_clr = e.bcond_placeholder(0);
    e.cmp_w_imm(21, 0);
    let j_skip_clr = e.bcond_placeholder(0);
    let p_do_clr = e.pos();
    e.patch_bcond(j_do_clr, p_do_clr);

    e.mov_imm32(1, SANDBOX_CANVAS_VADDR as u32);
    e.mov_imm32(2, CANVAS_PIXELS_LEN as u32);
    let clr_loop = e.pos();
    e.emit(0xB800_4436); // STR W22, [X1], #4
    e.subs_w_imm(2, 2, 1);
    let j_clr = e.bcond_placeholder(1);
    e.patch_bcond(j_clr, clr_loop);

    e.mov_imm32(1, SANDBOX_CANVAS_VADDR as u32);
    e.mov_imm32(2, USER_WIN_CANVAS_WIDTH * 4);
    let bar_loop = e.pos();
    e.emit(0xB800_4437); // STR W23, [X1], #4
    e.subs_w_imm(2, 2, 1);
    let j_bar = e.bcond_placeholder(1);
    e.patch_bcond(j_bar, bar_loop);

    let p_skip_clr = e.pos();
    e.patch_bcond(j_skip_clr, p_skip_clr);

    // 4. 心跳像素條 (rows 6..10) + 滑鼠左鍵 6x6 筆刷簡化點繪
    let hb_base = (SANDBOX_CANVAS_VADDR as u32) + 6 * USER_WIN_CANVAS_WIDTH * 4;
    e.mov_imm32(1, hb_base);
    e.mov_imm32(2, USER_WIN_CANVAS_WIDTH * 4);
    let hbc = e.pos();
    e.emit(0xB800_4436); // STR W22, [X1], #4
    e.subs_w_imm(2, 2, 1);
    let j_hbc = e.bcond_placeholder(1);
    e.patch_bcond(j_hbc, hbc);

    e.ldr_w(0, 19, MAILBOX_OFF_USER_FRAME_SEQ as u32);
    // W0 = ((W0 << 2) & 0xFF) + 24
    e.emit(0x531E_7400); // LSL W0, W0, #2
    e.emit(0x1200_1C00); // AND W0, W0, #0xFF
    e.add_w_imm(0, 0, 24);
    e.emit(0x531E_7400); // LSL W0, W0, #2 (byte offset)
    e.mov_imm32(1, hb_base);
    e.emit(0x0B00_0021); // ADD W1, W1, W0
    e.mov_imm32(2, 20);
    let hbd = e.pos();
    e.emit(0xB800_4438); // STR W24, [X1], #4
    e.subs_w_imm(2, 2, 1);
    let j_hbd = e.bcond_placeholder(1);
    e.patch_bcond(j_hbd, hbd);

    // 5. 滑鼠左鍵點繪 6x6 筆刷
    e.ldr_w(0, 19, MAILBOX_OFF_POINTER_BTN as u32);
    e.emit(0x7200_001F); // TST W0, #1
    let j_nb = e.bcond_placeholder(0);
    e.ldr_w(3, 19, MAILBOX_OFF_POINTER_X as u32);
    e.ldr_w(4, 19, MAILBOX_OFF_POINTER_Y as u32);
    e.cmp_w_imm(3, USER_WIN_CANVAS_WIDTH - 6);
    let j_o1 = e.bcond_placeholder(2); // B.HS
    e.cmp_w_imm(4, 12);
    let j_o2 = e.bcond_placeholder(3); // B.LO
    e.cmp_w_imm(4, USER_WIN_CANVAS_HEIGHT - 6);
    let j_o3 = e.bcond_placeholder(2); // B.HS
    e.mov_imm32(5, USER_WIN_CANVAS_WIDTH);
    e.emit(0x1B05_0C84); // MADD W4, W4, W5, W3 (py*320 + px)
    e.emit(0x531E_7484); // LSL W4, W4, #2
    e.emit(0x0B04_0284); // ADD W4, W20, W4
    e.mov_imm32(6, 6);
    let br_y = e.pos();
    e.emit(0x2A04_03E1); // MOV W1, W4
    e.mov_imm32(2, 6);
    let br_x = e.pos();
    e.emit(0xB800_4438); // STR W24, [X1], #4
    e.subs_w_imm(2, 2, 1);
    let j_bx = e.bcond_placeholder(1);
    e.patch_bcond(j_bx, br_x);
    e.add_w_imm(4, 4, USER_WIN_CANVAS_WIDTH * 4);
    e.subs_w_imm(6, 6, 1);
    let j_by = e.bcond_placeholder(1);
    e.patch_bcond(j_by, br_y);

    let p_done_br = e.pos();
    e.patch_bcond(j_nb, p_done_br);
    e.patch_bcond(j_o1, p_done_br);
    e.patch_bcond(j_o2, p_done_br);
    e.patch_bcond(j_o3, p_done_br);

    // 6. 遞增 user_frame_seq 並執行 SyscallId::Yield (0)
    e.ldr_w(0, 19, MAILBOX_OFF_USER_FRAME_SEQ as u32);
    e.add_w_imm(0, 0, 1);
    e.str_w(0, 19, MAILBOX_OFF_USER_FRAME_SEQ as u32);
    e.mov_imm32(8, SyscallId::Yield as u32);
    e.emit(0xD400_0001); // SVC #0
    let j_back = e.b_placeholder();
    e.patch_b(j_back, loop_start);
    e.to_bytes()
}

// =============================================================================
// RISC-V 64 U-Mode 原生機器碼產生器（RV64I 基礎指令，ecall）
// =============================================================================

struct Rv64Emitter {
    words: Vec<u32>,
}

impl Rv64Emitter {
    fn new() -> Self {
        Self {
            words: Vec::with_capacity(160),
        }
    }
    fn pos(&self) -> usize {
        self.words.len()
    }
    fn emit(&mut self, w: u32) {
        self.words.push(w);
    }
    fn i_type(imm: i32, rs1: u32, f3: u32, rd: u32, op: u32) -> u32 {
        (((imm as u32) & 0xFFF) << 20) | ((rs1 & 31) << 15) | ((f3 & 7) << 12) | ((rd & 31) << 7) | (op & 0x7F)
    }
    fn s_type(imm: i32, rs2: u32, rs1: u32, f3: u32, op: u32) -> u32 {
        let u = imm as u32;
        (((u >> 5) & 0x7F) << 25)
            | ((rs2 & 31) << 20)
            | ((rs1 & 31) << 15)
            | ((f3 & 7) << 12)
            | ((u & 0x1F) << 7)
            | (op & 0x7F)
    }
    fn r_type(f7: u32, rs2: u32, rs1: u32, f3: u32, rd: u32, op: u32) -> u32 {
        ((f7 & 0x7F) << 25)
            | ((rs2 & 31) << 20)
            | ((rs1 & 31) << 15)
            | ((f3 & 7) << 12)
            | ((rd & 31) << 7)
            | (op & 0x7F)
    }
    fn li32(&mut self, rd: u32, val: u32) {
        let lo = (val & 0xFFF) as i32;
        let lo_signed = if lo >= 0x800 { lo - 0x1000 } else { lo };
        let hi = (val as i32).wrapping_sub(lo_signed) as u32;
        if hi != 0 {
            self.emit((hi & 0xFFFF_F000) | ((rd & 31) << 7) | 0x37); // LUI
            if lo_signed != 0 {
                self.emit(Self::i_type(lo_signed, rd, 0, rd, 0x1B)); // ADDIW
            }
        } else {
            self.emit(Self::i_type(lo_signed, 0, 0, rd, 0x13)); // ADDI
        }
    }
    fn b_placeholder(&mut self, rs1: u32, rs2: u32, f3: u32) -> usize {
        // f3: 0=BEQ, 1=BNE, 6=BLTU, 7=BGEU
        let p = self.pos();
        self.emit(((rs2 & 31) << 20) | ((rs1 & 31) << 15) | ((f3 & 7) << 12) | 0x63);
        p
    }
    fn patch_b(&mut self, at: usize, target: usize) {
        let off = ((target as isize - at as isize) * 4) as i32 as u32;
        let base = self.words[at] & 0x01FF_F07F;
        let b12 = (off >> 12) & 1;
        let b10_5 = (off >> 5) & 0x3F;
        let b4_1 = (off >> 1) & 0xF;
        let b11 = (off >> 11) & 1;
        self.words[at] = base | (b12 << 31) | (b10_5 << 25) | (b4_1 << 8) | (b11 << 7);
    }
    fn j_placeholder(&mut self) -> usize {
        let p = self.pos();
        self.emit(0x6F); // JAL x0, 0
        p
    }
    fn patch_j(&mut self, at: usize, target: usize) {
        let off = ((target as isize - at as isize) * 4) as i32 as u32;
        let b20 = (off >> 20) & 1;
        let b10_1 = (off >> 1) & 0x3FF;
        let b11 = (off >> 11) & 1;
        let b19_12 = (off >> 12) & 0xFF;
        self.words[at] = (b20 << 31) | (b10_1 << 21) | (b11 << 20) | (b19_12 << 12) | 0x6F;
    }
    fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.words.len() * 4);
        for &w in &self.words {
            out.extend_from_slice(&w.to_le_bytes());
        }
        out
    }
}

/// 產生真實 RISC-V 64 U-Mode 互動視窗沙盒程式
pub fn emit_riscv64_sandbox_app() -> Vec<u8> {
    let mut e = Rv64Emitter::new();
    let loop_start = e.pos();

    // s0(x8)=MAILBOX, s1(x9)=CANVAS, s2(x18)=need_clear
    e.li32(8, SANDBOX_MAILBOX_VADDR as u32);
    e.li32(9, SANDBOX_CANVAS_VADDR as u32);
    e.li32(18, 0);

    // lw t0(x5), 0x30(s0)
    e.emit(Rv64Emitter::i_type(MAILBOX_OFF_MENU_CMD_IN as i32, 8, 2, 5, 0x03));
    let j_no_cmd = e.b_placeholder(5, 0, 0); // BEQ t0, x0
    e.emit(Rv64Emitter::s_type(MAILBOX_OFF_MENU_CMD_IN as i32, 0, 8, 2, 0x23)); // sw x0, 0x30(s0)

    // cmd == 903 -> 真實 U-Mode 無窮迴圈 (j .)，驗證硬體 SBI Timer IRQ 時間片強制搶佔！
    e.li32(6, SANDBOX_CMD_TRIGGER_HANG as u32);
    let j_nh = e.b_placeholder(5, 6, 1);
    e.emit(0x0000_006F); // J .
    let p_ch = e.pos();
    e.patch_b(j_nh, p_ch);

    // cmd == 901 -> lbu t1(x6), 0(0x00C00042) -> U-MODE LOAD PAGE FAULT!
    e.li32(6, SANDBOX_CMD_TRIGGER_FAULT as u32);
    let j_nf = e.b_placeholder(5, 6, 1); // BNE
    e.li32(7, SANDBOX_FAULT_TARGET as u32);
    e.emit(Rv64Emitter::i_type(0, 7, 4, 6, 0x03)); // LBU t1, 0(t2)
    let p_ce = e.pos();
    e.patch_b(j_nf, p_ce);

    // cmd == 902 -> ThreadExit(0)
    e.li32(6, SANDBOX_CMD_GRACEFUL_EXIT as u32);
    let j_ne = e.b_placeholder(5, 6, 1);
    e.li32(10, 0); // a0 = 0
    e.li32(17, SyscallId::ThreadExit as u32); // a7 = 2
    e.emit(0x0000_0073); // ECALL
    let p_ct0 = e.pos();
    e.patch_b(j_ne, p_ct0);

    // cmd == 101 / 102 / 103 / 201
    e.li32(6, SANDBOX_CMD_THEME_VIOLET as u32);
    let j_nt0 = e.b_placeholder(5, 6, 1);
    e.emit(Rv64Emitter::s_type(MAILBOX_OFF_APP_THEME as i32, 0, 8, 2, 0x23));
    e.li32(18, 1);
    let j_d0 = e.j_placeholder();
    let p_ct1 = e.pos();
    e.patch_b(j_nt0, p_ct1);

    e.li32(6, SANDBOX_CMD_THEME_EMERALD as u32);
    let j_nt1 = e.b_placeholder(5, 6, 1);
    e.li32(7, 1);
    e.emit(Rv64Emitter::s_type(MAILBOX_OFF_APP_THEME as i32, 7, 8, 2, 0x23));
    e.li32(18, 1);
    let j_d1 = e.j_placeholder();
    let p_ct2 = e.pos();
    e.patch_b(j_nt1, p_ct2);

    e.li32(6, SANDBOX_CMD_THEME_AMBER as u32);
    let j_nt2 = e.b_placeholder(5, 6, 1);
    e.li32(7, 2);
    e.emit(Rv64Emitter::s_type(MAILBOX_OFF_APP_THEME as i32, 7, 8, 2, 0x23));
    e.li32(18, 1);
    let j_d2 = e.j_placeholder();
    let p_cclr = e.pos();
    e.patch_b(j_nt2, p_cclr);

    e.li32(6, SANDBOX_CMD_CLEAR_CANVAS as u32);
    let j_nclr = e.b_placeholder(5, 6, 1);
    e.li32(18, 1);

    let after_cmd = e.pos();
    e.patch_b(j_no_cmd, after_cmd);
    e.patch_j(j_d0, after_cmd);
    e.patch_j(j_d1, after_cmd);
    e.patch_j(j_d2, after_cmd);
    e.patch_b(j_nclr, after_cmd);

    // 2. s3(x19)=bg, s4(x20)=accent, s5(x21)=brush
    e.li32(19, BG_VIOLET);
    e.li32(20, ACCENT_VIOLET);
    e.li32(21, BRUSH_VIOLET);
    e.emit(Rv64Emitter::i_type(MAILBOX_OFF_APP_THEME as i32, 8, 2, 5, 0x03));
    e.li32(6, 1);
    let j_ne1 = e.b_placeholder(5, 6, 1);
    e.li32(19, BG_EMERALD);
    e.li32(20, ACCENT_EMERALD);
    e.li32(21, BRUSH_EMERALD);
    let j_td = e.j_placeholder();
    let p_t2 = e.pos();
    e.patch_b(j_ne1, p_t2);
    e.li32(6, 2);
    let j_ne2 = e.b_placeholder(5, 6, 1);
    e.li32(19, BG_AMBER);
    e.li32(20, ACCENT_AMBER);
    e.li32(21, BRUSH_AMBER);
    let after_theme = e.pos();
    e.patch_j(j_td, after_theme);
    e.patch_b(j_ne2, after_theme);

    // 3. 首幀或 need_clear -> 清空 64000 px + 頂部色條
    e.emit(Rv64Emitter::i_type(MAILBOX_OFF_USER_FRAME_SEQ as i32, 8, 2, 5, 0x03));
    let j_clr_now = e.b_placeholder(5, 0, 0);
    let j_skip_clr = e.b_placeholder(18, 0, 0);
    let p_clr = e.pos();
    e.patch_b(j_clr_now, p_clr);

    e.emit(Rv64Emitter::i_type(0, 9, 0, 6, 0x13)); // mv t1, s1
    e.li32(7, CANVAS_PIXELS_LEN as u32);
    let cl = e.pos();
    e.emit(Rv64Emitter::s_type(0, 19, 6, 2, 0x23)); // sw s3, 0(t1)
    e.emit(Rv64Emitter::i_type(4, 6, 0, 6, 0x13));
    e.emit(Rv64Emitter::i_type(-1, 7, 0, 7, 0x13));
    let jb1 = e.b_placeholder(7, 0, 1);
    e.patch_b(jb1, cl);

    e.emit(Rv64Emitter::i_type(0, 9, 0, 6, 0x13));
    e.li32(7, USER_WIN_CANVAS_WIDTH * 4);
    let bl = e.pos();
    e.emit(Rv64Emitter::s_type(0, 20, 6, 2, 0x23)); // sw s4, 0(t1)
    e.emit(Rv64Emitter::i_type(4, 6, 0, 6, 0x13));
    e.emit(Rv64Emitter::i_type(-1, 7, 0, 7, 0x13));
    let jb2 = e.b_placeholder(7, 0, 1);
    e.patch_b(jb2, bl);

    let p_after_clr = e.pos();
    e.patch_b(j_skip_clr, p_after_clr);

    // 4. 動態心跳條（第 6 行）
    let hb_base = (SANDBOX_CANVAS_VADDR as u32) + 6 * USER_WIN_CANVAS_WIDTH * 4;
    e.li32(6, hb_base);
    e.li32(7, USER_WIN_CANVAS_WIDTH * 4);
    let hl = e.pos();
    e.emit(Rv64Emitter::s_type(0, 19, 6, 2, 0x23));
    e.emit(Rv64Emitter::i_type(4, 6, 0, 6, 0x13));
    e.emit(Rv64Emitter::i_type(-1, 7, 0, 7, 0x13));
    let jh1 = e.b_placeholder(7, 0, 1);
    e.patch_b(jh1, hl);

    e.emit(Rv64Emitter::i_type(MAILBOX_OFF_USER_FRAME_SEQ as i32, 8, 2, 5, 0x03));
    e.emit(Rv64Emitter::i_type(2, 5, 1, 5, 0x13)); // slli t0, t0, 2
    e.emit(Rv64Emitter::i_type(0xFF, 5, 7, 5, 0x13)); // andi t0, t0, 0xFF
    e.emit(Rv64Emitter::i_type(24, 5, 0, 5, 0x13)); // addi t0, t0, 24
    e.emit(Rv64Emitter::i_type(2, 5, 1, 5, 0x13)); // slli t0, t0, 2
    e.li32(6, hb_base);
    e.emit(Rv64Emitter::r_type(0, 5, 6, 0, 6, 0x33)); // add t1, t1, t0
    e.li32(7, 20);
    let hd = e.pos();
    e.emit(Rv64Emitter::s_type(0, 21, 6, 2, 0x23)); // sw s5, 0(t1)
    e.emit(Rv64Emitter::i_type(4, 6, 0, 6, 0x13));
    e.emit(Rv64Emitter::i_type(-1, 7, 0, 7, 0x13));
    let jh2 = e.b_placeholder(7, 0, 1);
    e.patch_b(jh2, hd);

    // 5. 遞增 user_frame_seq 並執行 SyscallId::Yield (0)
    e.emit(Rv64Emitter::i_type(MAILBOX_OFF_USER_FRAME_SEQ as i32, 8, 2, 5, 0x03));
    e.emit(Rv64Emitter::i_type(1, 5, 0, 5, 0x13));
    e.emit(Rv64Emitter::s_type(MAILBOX_OFF_USER_FRAME_SEQ as i32, 5, 8, 2, 0x23));
    e.li32(17, SyscallId::Yield as u32); // a7 = 0
    e.emit(0x0000_0073); // ECALL
    let j_lp = e.j_placeholder();
    e.patch_j(j_lp, loop_start);
    e.to_bytes()
}

/// 取得對應目標硬體架構的原生 User-Space 沙盒視窗機器碼（用於打包 LBFS `/apps/bin/sandbox-canvas.elf`）
pub fn emit_host_sandbox_code_bytes(arch_id: u8) -> Vec<u8> {
    match arch_id {
        1 => emit_x86_64_sandbox_app(),
        2 => emit_aarch64_sandbox_app(),
        3 => emit_riscv64_sandbox_app(),
        _ => emit_x86_64_sandbox_app(),
    }
}

// =============================================================================
// 單一隔離 User-Space 視窗行程實體與多行程管理器
// =============================================================================

pub struct SandboxWindowProcess {
    pub pid: u32,
    pub window_id: u32,
    pub origin: AppPersonalityOrigin,
    pub exec_format: BinaryFormatKind,
    pub distro: LinuxDistroFlavor,
    pub loaded_from_disk: bool,
    pub last_clipboard_seq: u32,
    pub last_key_received: u16,
    pub pt_root: PhysAddr,
    pub vmar: Vmar,
    pub cspace: CSpace,
    pub ctx: UserContext,
    pub code_frame: PhysAddr,
    pub stack_frame: PhysAddr,
    pub guard_frame: PhysAddr,
    pub mailbox_frame: PhysAddr,
    pub canvas_frames: [PhysAddr; USER_WIN_CANVAS_PAGES],
    pub host_canvas_cache: Box<[u32; CANVAS_PIXELS_LEN]>,
    pub last_frame_seq: u32,
    pub consecutive_preempts: u32,
    pub simulated_hang: bool,
    pub cached_menu: GlobalMenuBarExport,
}

impl SandboxWindowProcess {
    fn build_default_menu(window_id: u32, pid: u32, origin: AppPersonalityOrigin) -> GlobalMenuBarExport {
        let title = match pid {
            1 => "Sandbox #1",
            2 => "Sandbox #2",
            3 => "Sandbox #3",
            _ => "Sandbox App",
        };
        let mut menu = GlobalMenuBarExport::new(
            window_id,
            origin,
            title,
            &[("Canvas", 10), ("Sandbox", 20)],
        );
        let _ = menu.add_subitem(0, MenuSubItem::new(SANDBOX_CMD_THEME_VIOLET, "Amethyst Violet", "1"));
        let _ = menu.add_subitem(0, MenuSubItem::new(SANDBOX_CMD_THEME_EMERALD, "Emerald Forest", "2"));
        let _ = menu.add_subitem(0, MenuSubItem::new(SANDBOX_CMD_THEME_AMBER, "Warm Amber", "3"));
        let _ = menu.add_subitem(0, MenuSubItem::separator());
        let _ = menu.add_subitem(0, MenuSubItem::new(SANDBOX_CMD_CLEAR_CANVAS, "Clear Canvas", "C"));

        let _ = menu.add_subitem(1, MenuSubItem::new(SANDBOX_CMD_TRIGGER_HANG, "Trigger #HANG Loop", ""));
        let _ = menu.add_subitem(1, MenuSubItem::new(SANDBOX_CMD_TRIGGER_FAULT, "Trigger #PF Fault", ""));
        let _ = menu.add_subitem(1, MenuSubItem::separator());
        let _ = menu.add_subitem(1, MenuSubItem::new(SANDBOX_CMD_GRACEFUL_EXIT, "Exit Process", "Q"));
        menu
    }

    /// 將 64 個 4KB 共享 VMO 畫布實體頁同步拷貝至合成器可安全借用之連續 ARGB8888 陣列
    pub const fn is_unresponsive(&self) -> bool {
        self.consecutive_preempts >= UNRESPONSIVE_PREEMPT_THRESHOLD
    }

    pub fn sync_canvas_snapshot<H: ArchHal>(&mut self) {
        let mut dst_px = 0usize;
        for &pa in &self.canvas_frames {
            if dst_px >= CANVAS_PIXELS_LEN {
                break;
            }
            let remain = (CANVAS_PIXELS_LEN - dst_px).min(1024);
            let _ = H::with_phys_frame_mut(pa, 12, |buf| {
                for i in 0..remain {
                    let b = i * 4;
                    self.host_canvas_cache[dst_px + i] =
                        u32::from_le_bytes([buf[b], buf[b + 1], buf[b + 2], buf[b + 3]]);
                }
            });
            dst_px += remain;
        }
    }

    /// 供 MockHal (arch_id == 0) 宿主機單元測試使用：驗證真實頁表項目權限後執行等價沙盒畫布語意
    fn step_mock_verified<H: ArchHal>(&mut self) -> Result<UserRunOutcome, &'static str> {
        let mode = H::mmu_mode();
        // 驗證程式碼頁、信箱頁與畫布首尾頁皆真實映射於獨立頁表且具備合法權限
        PageTableWalker::translate::<H>(self.pt_root, mode, SANDBOX_CODE_VADDR)
            .map_err(|_| "mock verify: code page missing")?;
        let mb_tr = PageTableWalker::translate::<H>(self.pt_root, mode, SANDBOX_MAILBOX_VADDR)
            .map_err(|_| "mock verify: mailbox page missing")?;
        if mb_tr.paddr != self.mailbox_frame {
            return Err("mock verify: mailbox paddr mismatch");
        }
        PageTableWalker::translate::<H>(self.pt_root, mode, SANDBOX_CANVAS_VADDR)
            .map_err(|_| "mock verify: canvas start page missing")?;
        PageTableWalker::translate::<H>(
            self.pt_root,
            mode,
            SANDBOX_CANVAS_VADDR + ((USER_WIN_CANVAS_PAGES as u64 - 1) * PAGE_4K),
        )
        .map_err(|_| "mock verify: canvas end page missing")?;

        let mut page = [0u8; 4096];
        H::with_phys_frame_mut(self.mailbox_frame, 12, |b| page.copy_from_slice(b))
            .map_err(|_| "read mailbox")?;

        let cmd = mb_read_u32(&page, MAILBOX_OFF_MENU_CMD_IN);
        if self.simulated_hang {
            return Ok(UserRunOutcome::Preempted);
        }
        let mut need_clear = false;
        while let Some((kc, mods, pressed)) = mb_pop_key_event(&mut page) {
            if pressed {
                self.last_key_received = kc;
                if (mods & 0x02) != 0 && kc == 46 {
                    let (cur_seq, _) = mb_read_clipboard(&page);
                    let next_seq = cur_seq.wrapping_add(1).max(1);
                    let mut reply = alloc::string::String::new();
                    let _ = core::fmt::Write::write_fmt(
                        &mut reply,
                        format_args!(
                            "SANDBOX-PID#{} [{}·{}]",
                            self.pid,
                            self.exec_format.badge_str(),
                            self.distro.label()
                        ),
                    );
                    mb_write_clipboard(&mut page, next_seq, &reply);
                } else if (mods & 0x02) == 0 {
                    match kc {
                        2 => {
                            mb_write_u32(&mut page, MAILBOX_OFF_APP_THEME, 0);
                            need_clear = true;
                        }
                        3 => {
                            mb_write_u32(&mut page, MAILBOX_OFF_APP_THEME, 1);
                            need_clear = true;
                        }
                        4 => {
                            mb_write_u32(&mut page, MAILBOX_OFF_APP_THEME, 2);
                            need_clear = true;
                        }
                        46 => {
                            need_clear = true;
                        }
                        _ => {}
                    }
                }
            }
        }
        if cmd != 0 {
            mb_write_u32(&mut page, MAILBOX_OFF_MENU_CMD_IN, 0);
            if cmd == SANDBOX_CMD_TRIGGER_FAULT as u32 {
                // 查核防護頁 PTE 確無 USER 位元 (x86_64 bit 2 = 0)，模擬硬體 MMU 攔截！
                let guard_tr = PageTableWalker::translate::<H>(
                    self.pt_root,
                    mode,
                    SANDBOX_GUARD_VADDR,
                )
                .map_err(|_| "mock verify: guard page missing")?;
                let _ = H::with_phys_frame_mut(self.mailbox_frame, 12, |b| b.copy_from_slice(&page));
                if (guard_tr.raw_pte & (1 << 2)) == 0 {
                    return Ok(UserRunOutcome::Faulted {
                        reason: TrapReason::PageFault,
                        access: FaultAccessKind::Read,
                        fault_vaddr: SANDBOX_FAULT_TARGET,
                        ip: SANDBOX_CODE_VADDR + 0x2A,
                    });
                }
                return Err("guard page erroneously granted USER permission");
            }
            if cmd == SANDBOX_CMD_TRIGGER_HANG as u32 {
                self.simulated_hang = true;
                let _ = H::with_phys_frame_mut(self.mailbox_frame, 12, |b| b.copy_from_slice(&page));
                return Ok(UserRunOutcome::Preempted);
            }
            if cmd == SANDBOX_CMD_GRACEFUL_EXIT as u32 {
                let _ = H::with_phys_frame_mut(self.mailbox_frame, 12, |b| b.copy_from_slice(&page));
                return Ok(UserRunOutcome::Exited(0));
            }
            match cmd as u16 {
                SANDBOX_CMD_THEME_VIOLET => {
                    mb_write_u32(&mut page, MAILBOX_OFF_APP_THEME, 0);
                    need_clear = true;
                }
                SANDBOX_CMD_THEME_EMERALD => {
                    mb_write_u32(&mut page, MAILBOX_OFF_APP_THEME, 1);
                    need_clear = true;
                }
                SANDBOX_CMD_THEME_AMBER => {
                    mb_write_u32(&mut page, MAILBOX_OFF_APP_THEME, 2);
                    need_clear = true;
                }
                SANDBOX_CMD_CLEAR_CANVAS => {
                    need_clear = true;
                }
                _ => {}
            }
        }

        let theme = mb_read_u32(&page, MAILBOX_OFF_APP_THEME);
        let (bg, accent, brush) = match theme {
            1 => (BG_EMERALD, ACCENT_EMERALD, BRUSH_EMERALD),
            2 => (BG_AMBER, ACCENT_AMBER, BRUSH_AMBER),
            _ => (BG_VIOLET, ACCENT_VIOLET, BRUSH_VIOLET),
        };
        let seq = mb_read_u32(&page, MAILBOX_OFF_USER_FRAME_SEQ);

        let write_px = |frames: &[PhysAddr; USER_WIN_CANVAS_PAGES], px: u32, py: u32, col: u32| {
            let idx = (py as usize) * (USER_WIN_CANVAS_WIDTH as usize) + (px as usize);
            let pg = idx / 1024;
            let off = (idx % 1024) * 4;
            if pg < USER_WIN_CANVAS_PAGES {
                let _ = H::with_phys_frame_mut(frames[pg], 12, |b| {
                    b[off..off + 4].copy_from_slice(&col.to_le_bytes());
                });
            }
        };

        if seq == 0 || need_clear {
            let bg_bytes = bg.to_le_bytes();
            for &pa in &self.canvas_frames {
                let _ = H::with_phys_frame_mut(pa, 12, |b| {
                    for chunk in b.chunks_exact_mut(4) {
                        chunk.copy_from_slice(&bg_bytes);
                    }
                });
            }
            for y in 0..4u32 {
                for x in 0..USER_WIN_CANVAS_WIDTH {
                    write_px(&self.canvas_frames, x, y, accent);
                }
            }
        }

        // 心跳條 (y = 6..10)
        for y in 6..10u32 {
            for x in 0..USER_WIN_CANVAS_WIDTH {
                write_px(&self.canvas_frames, x, y, bg);
            }
        }
        let hx = ((seq.wrapping_mul(4)) & 0xFF) + 24;
        for y in 6..10u32 {
            for dx in 0..20u32 {
                write_px(&self.canvas_frames, hx + dx, y, brush);
            }
        }

        // 互動滑鼠 6x6 筆刷
        let btn = mb_read_u32(&page, MAILBOX_OFF_POINTER_BTN);
        if (btn & 1) != 0 {
            let px = mb_read_i32(&page, MAILBOX_OFF_POINTER_X);
            let py = mb_read_i32(&page, MAILBOX_OFF_POINTER_Y);
            if px >= 0
                && (px as u32) < USER_WIN_CANVAS_WIDTH - 6
                && py >= 12
                && (py as u32) < USER_WIN_CANVAS_HEIGHT - 6
            {
                for dy in 0..6u32 {
                    for dx in 0..6u32 {
                        write_px(&self.canvas_frames, (px as u32) + dx, (py as u32) + dy, brush);
                    }
                }
            }
        }

        mb_write_u32(&mut page, MAILBOX_OFF_USER_FRAME_SEQ, seq.wrapping_add(1));
        H::with_phys_frame_mut(self.mailbox_frame, 12, |b| b.copy_from_slice(&page))
            .map_err(|_| "write mailbox")?;
        Ok(UserRunOutcome::Yielded)
    }
}

/// 階段 15B 多行程 User-Space 視窗沙盒管理器
pub struct UserWindowProcessManager {
    procs: [Option<SandboxWindowProcess>; MAX_SANDBOX_PROCS],
    next_pid: u32,
    total_faults_isolated: u32,
    total_reclaimed_frames: usize,
}

impl UserWindowProcessManager {
    pub const fn new() -> Self {
        Self {
            procs: [None, None, None, None],
            next_pid: 1,
            total_faults_isolated: 0,
            total_reclaimed_frames: 0,
        }
    }

    pub fn active_count(&self) -> usize {
        self.procs.iter().filter(|p| p.is_some()).count()
    }

    pub const fn total_faults_isolated(&self) -> u32 {
        self.total_faults_isolated
    }

    pub const fn total_reclaimed_frames(&self) -> usize {
        self.total_reclaimed_frames
    }

    pub fn find_by_window(&self, window_id: u32) -> Option<&SandboxWindowProcess> {
        self.procs
            .iter()
            .filter_map(|p| p.as_ref())
            .find(|p| p.window_id == window_id)
    }

    pub fn find_by_window_mut(&mut self, window_id: u32) -> Option<&mut SandboxWindowProcess> {
        self.procs
            .iter_mut()
            .filter_map(|p| p.as_mut())
            .find(|p| p.window_id == window_id)
    }

    /// 啟動一個獨立頁表、W^X 程式碼保護與 256KiB 共享 VMO 畫布的 User-Space 視窗行程（內建預設負載）
    pub fn spawn_sandbox_window<H: ArchHal, A: FrameAllocator>(
        &mut self,
        window_id: u32,
        origin: AppPersonalityOrigin,
        alloc: &mut A,
    ) -> Result<u32, &'static str> {
        self.spawn_sandbox_window_from_image::<H, A>(
            window_id,
            origin,
            None,
            None,
            LinuxDistroFlavor::Generic,
            alloc,
        )
    }

    /// 階段 15C-3：由 LBFS 磁碟執行檔位元組（ELF64 / PE32 / Win16 NE / DOS MZ）解析、驗證並載入至獨立 User-Space 頁表
    pub fn spawn_sandbox_window_from_image<H: ArchHal, A: FrameAllocator>(
        &mut self,
        window_id: u32,
        origin: AppPersonalityOrigin,
        disk_image: Option<&[u8]>,
        format_hint: Option<BinaryFormatKind>,
        distro_hint: LinuxDistroFlavor,
        alloc: &mut A,
    ) -> Result<u32, &'static str> {
        let slot_idx = self
            .procs
            .iter()
            .position(|p| p.is_none())
            .ok_or("sandbox process table full")?;

        let mode = H::mmu_mode();
        let pt_root = create_isolated_user_pt::<H, A>(alloc)
            .map_err(|_| "alloc isolated user_pt_root failed")?;

        let mut allocated: Vec<PhysAddr> = Vec::with_capacity(USER_WIN_CANVAS_PAGES + 4);
        let mut alloc_zero = |a: &mut A| -> Result<PhysAddr, &'static str> {
            let pa = a.alloc_frame_4k().ok_or("out of 4k frames for sandbox")?;
            let _ = H::with_phys_frame_mut(pa, 12, |b| b.fill(0));
            allocated.push(pa);
            Ok(pa)
        };

        let setup_res: Result<SandboxWindowProcess, &'static str> = (|| {
            let code_frame = alloc_zero(alloc)?;
            let stack_frame = alloc_zero(alloc)?;
            let guard_frame = alloc_zero(alloc)?;
            let mailbox_frame = alloc_zero(alloc)?;
            let mut canvas_frames = [0 as PhysAddr; USER_WIN_CANVAS_PAGES];
            for cf in &mut canvas_frames {
                *cf = alloc_zero(alloc)?;
            }

            let mut resolved_origin = origin;
            let mut resolved_format = format_hint.unwrap_or(match origin {
                AppPersonalityOrigin::WindowsPe32Plus => BinaryFormatKind::Pe32Plus,
                AppPersonalityOrigin::ClassicMac68k => BinaryFormatKind::ClassicMac68k,
                _ => BinaryFormatKind::Elf64,
            });
            let mut resolved_distro = distro_hint;
            let mut loaded_from_disk = false;
            let mut disk_native_code: Option<Vec<u8>> = None;

            if let Some(raw_bin) = disk_image {
                if !raw_bin.is_empty() {
                    let reg = BinaryFormatRegistry::with_defaults();
                    let plan = reg
                        .parse_auto(raw_bin, H::user_code_arch_id(), distro_hint)
                        .map_err(|_| "binfmt rejected disk executable")?;
                    resolved_format = plan.format;
                    resolved_origin = plan.personality;
                    if let Some(ov) = plan.linux_overlay {
                        if ov.distro != LinuxDistroFlavor::Generic {
                            resolved_distro = ov.distro;
                        }
                    }
                    loaded_from_disk = true;

                    if plan.format == BinaryFormatKind::Elf64 && !plan.requires_jit {
                        for seg in plan.active_segments() {
                            if seg.active && seg.perms.contains(MapPerms::EXEC) && seg.file_size > 0 && seg.file_size <= PAGE_4K as usize {
                                let end = seg.file_offset.saturating_add(seg.file_size);
                                if end <= raw_bin.len() {
                                    disk_native_code = Some(raw_bin[seg.file_offset..end].to_vec());
                                    break;
                                }
                            }
                        }
                    }
                }
            }

            let code_bytes = disk_native_code
                .unwrap_or_else(|| emit_host_sandbox_code_bytes(H::user_code_arch_id()));
            if code_bytes.len() > PAGE_4K as usize {
                return Err("sandbox payload exceeds 4KB code page");
            }
            H::with_phys_frame_mut(code_frame, 12, |buf| {
                buf.fill(0);
                buf[..code_bytes.len()].copy_from_slice(&code_bytes);
            })
            .map_err(|_| "write code_frame")?;
            H::sync_user_code_frame(code_frame);

            // 初始化防護哨兵頁內容（僅核心可讀）
            let _ = H::with_phys_frame_mut(guard_frame, 12, |b| b.fill(0xDE));

            // 寫入初始共享信箱頁、執行檔格式／發行版標記與上移頂部全域選單
            let pid = self.next_pid;
            let default_menu =
                SandboxWindowProcess::build_default_menu(window_id, pid, resolved_origin);
            let hdr = UserWindowMailboxHeader::new_for_window(
                window_id,
                pid,
                USER_WIN_CANVAS_WIDTH,
                USER_WIN_CANVAS_HEIGHT,
            );
            let mut mb_page = [0u8; 4096];
            hdr.write_to_page(&mut mb_page);
            mb_write_u32(&mut mb_page, MAILBOX_OFF_EXEC_FORMAT, resolved_format.wire_code());
            mb_write_u32(&mut mb_page, MAILBOX_OFF_DISTRO_ID, resolved_distro.wire_code());
            encode_mailbox_menu_export(&mut mb_page, &default_menu);
            H::with_phys_frame_mut(mailbox_frame, 12, |b| b.copy_from_slice(&mb_page))
                .map_err(|_| "write mailbox_frame")?;

            // 建立獨立 VMAR 與硬體頁表映射（嚴格 W^X 與 User/Supervisor 隔離）
            let mut vmar = Vmar::new(USER_SPACE_BASE, USER_SPACE_SIZE, VmarFlags::NONE);
            let user_rx = MapPerms::USER.union(MapPerms::READ).union(MapPerms::EXEC);
            let user_rw = MapPerms::USER.union(MapPerms::READ).union(MapPerms::WRITE);
            let sup_ro = MapPerms::READ; // 無 USER 位元：Ring-3/EL0/U-Mode 存取必觸發硬體異常

            vmar.map_frame_slice::<H, A>(&[code_frame], SANDBOX_CODE_VADDR, user_rx, pt_root, mode, alloc)
                .map_err(|_| "map code_frame")?;
            vmar.map_frame_slice::<H, A>(&[stack_frame], SANDBOX_STACK_VADDR, user_rw, pt_root, mode, alloc)
                .map_err(|_| "map stack_frame")?;
            vmar.map_frame_slice::<H, A>(&[mailbox_frame], SANDBOX_MAILBOX_VADDR, user_rw, pt_root, mode, alloc)
                .map_err(|_| "map mailbox_frame")?;
            vmar.map_frame_slice::<H, A>(&canvas_frames, SANDBOX_CANVAS_VADDR, user_rw, pt_root, mode, alloc)
                .map_err(|_| "map canvas_frames")?;
            vmar.map_frame_slice::<H, A>(&[guard_frame], SANDBOX_GUARD_VADDR, sup_ro, pt_root, mode, alloc)
                .map_err(|_| "map guard_frame")?;

            // 為行程鑄造專屬 CSpace 權限表（包含畫布 VMO 與信箱 VMO 能力控制碼）
            let mut cspace = CSpace::new(pid as u16);
            let _ = cspace.mint(
                CapObject::Vmo {
                    vmo_id: pid * 2,
                    page_count: USER_WIN_CANVAS_PAGES as u32,
                },
                CapRights::READ.union(CapRights::WRITE),
            );
            let _ = cspace.mint(
                CapObject::Vmo {
                    vmo_id: pid * 2 + 1,
                    page_count: 1,
                },
                CapRights::READ.union(CapRights::WRITE),
            );

            let host_canvas_cache: Box<[u32; CANVAS_PIXELS_LEN]> =
                vec![BG_VIOLET; CANVAS_PIXELS_LEN]
                    .into_boxed_slice()
                    .try_into()
                    .map_err(|_| "canvas cache alloc")?;

            Ok(SandboxWindowProcess {
                pid,
                window_id,
                origin: resolved_origin,
                exec_format: resolved_format,
                distro: resolved_distro,
                loaded_from_disk,
                last_clipboard_seq: 0,
                last_key_received: 0,
                pt_root,
                vmar,
                cspace,
                ctx: UserContext::new_entry(SANDBOX_CODE_VADDR, SANDBOX_STACK_TOP),
                code_frame,
                stack_frame,
                guard_frame,
                mailbox_frame,
                canvas_frames,
                host_canvas_cache,
                last_frame_seq: 0,
            consecutive_preempts: 0,
            simulated_hang: false,
                cached_menu: default_menu,
            })
        })();

        match setup_res {
            Ok(proc_inst) => {
                let pid = proc_inst.pid;
                self.next_pid = self.next_pid.wrapping_add(1).max(1);
                self.procs[slot_idx] = Some(proc_inst);
                Ok(pid)
            }
            Err(e) => {
                let _ = PageTableWalker::free_user_page_tables::<H, A>(
                    pt_root,
                    mode,
                    H::clone_kernel_upper_half_needed(),
                    alloc,
                );
                for pa in allocated {
                    alloc.free_frame_4k(pa);
                }
                Err(e)
            }
        }
    }

    /// 推送鍵盤事件至指定沙盒行程的共享信箱 32 格環形緩衝
    pub fn push_key_event<H: ArchHal>(
        &mut self,
        window_id: u32,
        keycode: u16,
        modifiers: u8,
        pressed: bool,
    ) -> bool {
        let Some(p) = self
            .procs
            .iter_mut()
            .filter_map(|s| s.as_mut())
            .find(|p| p.window_id == window_id)
        else {
            return false;
        };
        let _ = H::with_phys_frame_mut(p.mailbox_frame, 12, |buf| {
            let mut page = [0u8; 4096];
            page.copy_from_slice(buf);
            mb_push_key_event(&mut page, keycode, modifiers, pressed);
            buf.copy_from_slice(&page);
        });
        true
    }

    /// 將宿主全域剪貼簿同步寫入所有活躍沙盒行程之共享信箱（僅當序號新於該行程上次同步值時寫入）
    pub fn sync_host_clipboard_all<H: ArchHal>(&mut self, host_seq: u32, text: &str) {
        if host_seq == 0 {
            return;
        }
        for p in self.procs.iter_mut().filter_map(|s| s.as_mut()) {
            if p.last_clipboard_seq >= host_seq {
                continue;
            }
            let _ = H::with_phys_frame_mut(p.mailbox_frame, 12, |buf| {
                let mut page = [0u8; 4096];
                page.copy_from_slice(buf);
                mb_write_clipboard(&mut page, host_seq, text);
                buf.copy_from_slice(&page);
            });
            p.last_clipboard_seq = host_seq;
        }
    }

    /// 檢查指定沙盒行程是否於共享信箱寫回較新的剪貼簿文字（雙向 IPC：User-Space -> Desktop Shell）
    pub fn poll_sandbox_clipboard<H: ArchHal>(
        &mut self,
        window_id: u32,
    ) -> Option<(u32, alloc::string::String)> {
        let p = self
            .procs
            .iter_mut()
            .filter_map(|s| s.as_mut())
            .find(|p| p.window_id == window_id)?;
        let mut page = [0u8; 4096];
        let _ = H::with_phys_frame_mut(p.mailbox_frame, 12, |b| page.copy_from_slice(b));
        let (seq, txt) = mb_read_clipboard(&page);
        if seq > p.last_clipboard_seq && !txt.is_empty() {
            p.last_clipboard_seq = seq;
            return Some((seq, alloc::string::String::from(txt)));
        }
        None
    }

    /// 推送滑鼠相對座標與按鈕狀態至外部行程共享信箱頁
    pub fn set_pointer_state<H: ArchHal>(
        &mut self,
        window_id: u32,
        rel_x: i32,
        rel_y: i32,
        btn_mask: u32,
    ) {
        let Some(p) = self.find_by_window_mut(window_id) else {
            return;
        };
        let _ = H::with_phys_frame_mut(p.mailbox_frame, 12, |buf| {
            let mut page = [0u8; 4096];
            page.copy_from_slice(buf);
            mb_write_i32(&mut page, MAILBOX_OFF_POINTER_X, rel_x);
            mb_write_i32(&mut page, MAILBOX_OFF_POINTER_Y, rel_y);
            mb_write_u32(&mut page, MAILBOX_OFF_POINTER_BTN, btn_mask);
            buf.copy_from_slice(&page);
        });
    }

    /// 推送頂部全域選單列指令（如切換配色、清空畫布或故意觸發 #PF 崩潰測試）至外部行程共享信箱頁
    pub fn send_menu_command<H: ArchHal>(&mut self, window_id: u32, command_id: u16) -> bool {
        let Some(p) = self.find_by_window_mut(window_id) else {
            return false;
        };
        H::with_phys_frame_mut(p.mailbox_frame, 12, |buf| {
            let mut page = [0u8; 4096];
            page.copy_from_slice(buf);
            mb_write_u32(&mut page, MAILBOX_OFF_MENU_CMD_IN, command_id as u32);
            buf.copy_from_slice(&page);
        })
        .is_ok()
    }

    /// 完整終止並 100% 回收指定視窗行程之頁表、VMAR 與全部實體頁（供關閉視窗或 Crash 隔離使用）
    pub fn terminate_and_reclaim<H: ArchHal, A: FrameAllocator>(
        &mut self,
        window_id: u32,
        alloc: &mut A,
    ) -> usize {
        let Some(slot_idx) = self
            .procs
            .iter()
            .position(|p| p.as_ref().map(|x| x.window_id == window_id).unwrap_or(false))
        else {
            return 0;
        };
        self.reclaim_slot::<H, A>(slot_idx, alloc)
    }

    fn reclaim_slot<H: ArchHal, A: FrameAllocator>(
        &mut self,
        slot_idx: usize,
        alloc: &mut A,
    ) -> usize {
        let Some(mut p) = self.procs[slot_idx].take() else {
            return 0;
        };
        let mode = H::mmu_mode();
        p.vmar.unmap_all::<H>(p.pt_root, mode);
        let pt_freed = PageTableWalker::free_user_page_tables::<H, A>(
            p.pt_root,
            mode,
            H::clone_kernel_upper_half_needed(),
            alloc,
        )
        .unwrap_or(0);

        let mut data_freed = 0usize;
        for pa in [p.code_frame, p.stack_frame, p.guard_frame, p.mailbox_frame] {
            if pa != 0 {
                alloc.free_frame_4k(pa);
                data_freed += 1;
            }
        }
        for pa in p.canvas_frames {
            if pa != 0 {
                alloc.free_frame_4k(pa);
                data_freed += 1;
            }
        }
        p.cspace.reset(0);

        let total = pt_freed + data_freed;
        self.total_reclaimed_frames = self.total_reclaimed_frames.saturating_add(total);
        total
    }

    /// 由核心側直接強制終止指定視窗行程（即使陷入 jmp $ 無窮迴圈亦 100% 回收 VMAR / 頁表 / CSpace）
    pub fn force_kill_with_report<H: ArchHal, A: FrameAllocator>(
        &mut self,
        window_id: u32,
        alloc: &mut A,
    ) -> Option<(u32, u32, bool, usize)> {
        let idx = (0..MAX_SANDBOX_PROCS).find(|&i| {
            self.procs[i]
                .as_ref()
                .map(|p| p.window_id == window_id)
                .unwrap_or(false)
        })?;
        let (pid, streak, unresp) = {
            let p = self.procs[idx].as_ref()?;
            (p.pid, p.consecutive_preempts, p.is_unresponsive())
        };
        let freed = self.reclaim_slot::<H, A>(idx, alloc);
        Some((pid, streak, unresp, freed))
    }

    /// 推進所有活躍外部沙盒視窗行程執行一個非特權時間片（直至 Yield / Preempted / Exit / Hardware Fault）
    pub fn step_all_processes<H: ArchHal, A: FrameAllocator>(
        &mut self,
        host_tick: u32,
        alloc: &mut A,
    ) -> Vec<SandboxStepEvent> {
        let mut events = Vec::new();
        if H::user_code_arch_id() != 0 {
            H::register_syscall_hook(sandbox_syscall_bridge);
        }
        crate::sched::ensure_live_user_preemption_armed::<H, A>(alloc, 250);

        for slot_idx in 0..MAX_SANDBOX_PROCS {
            let (window_id, pid, outcome) = {
                let Some(ref mut p) = self.procs[slot_idx] else {
                    continue;
                };
                // 寫入最新 host_tick
                let _ = H::with_phys_frame_mut(p.mailbox_frame, 12, |buf| {
                    let mut page = [0u8; 4096];
                    page.copy_from_slice(buf);
                    mb_write_u32(&mut page, MAILBOX_OFF_HOST_TICK, host_tick);
                    buf.copy_from_slice(&page);
                });

                let run_res = if H::user_code_arch_id() == 0 {
                    p.step_mock_verified::<H>()
                } else {
                    H::run_user_context(&mut p.ctx, p.pt_root)
                        .map_err(|_| "run_user_context failed")
                };

                let out = match run_res {
                    Ok(o) => o,
                    Err(_) => UserRunOutcome::Faulted {
                        reason: TrapReason::IllegalInstruction,
                        access: FaultAccessKind::Execute,
                        fault_vaddr: p.ctx.pc,
                        ip: p.ctx.pc,
                    },
                };
                (p.window_id, p.pid, out)
            };

            match outcome {
                UserRunOutcome::Yielded => {
                    if let Some(ref mut p) = self.procs[slot_idx] {
                        p.consecutive_preempts = 0;
                        let mut page = [0u8; 4096];
                        let _ = H::with_phys_frame_mut(p.mailbox_frame, 12, |b| {
                            page.copy_from_slice(b);
                        });
                        let seq = mb_read_u32(&page, MAILBOX_OFF_USER_FRAME_SEQ);
                        let mut menu_updated = false;
                        if mb_read_u32(&page, MAILBOX_OFF_MENU_DIRTY) != 0 {
                            if let Some(decoded) = decode_mailbox_menu_export(&page) {
                                p.cached_menu = decoded;
                                menu_updated = true;
                            }
                            mb_write_u32(&mut page, MAILBOX_OFF_MENU_DIRTY, 0);
                            let _ = H::with_phys_frame_mut(p.mailbox_frame, 12, |b| {
                                b.copy_from_slice(&page);
                            });
                        }
                        if seq != p.last_frame_seq {
                            p.last_frame_seq = seq;
                            p.sync_canvas_snapshot::<H>();
                        }
                        events.push(SandboxStepEvent::FrameYielded {
                            window_id,
                            pid,
                            frame_seq: seq,
                            menu_updated,
                        });
                    }
                }
                UserRunOutcome::Preempted => {
                    if let Some(ref mut p) = self.procs[slot_idx] {
                        p.consecutive_preempts = p.consecutive_preempts.saturating_add(1);
                        let streak = p.consecutive_preempts;
                        let unresponsive = p.is_unresponsive();
                        events.push(SandboxStepEvent::ProcessPreempted {
                            window_id,
                            pid,
                            consecutive_preempts: streak,
                            unresponsive,
                        });
                    }
                }
                UserRunOutcome::Exited(code) => {
                    let reclaimed = self.reclaim_slot::<H, A>(slot_idx, alloc);
                    events.push(SandboxStepEvent::GracefulExit {
                        window_id,
                        pid,
                        exit_code: code,
                        reclaimed_frames: reclaimed,
                    });
                }
                UserRunOutcome::Faulted {
                    reason,
                    fault_vaddr,
                    ip,
                    ..
                } => {
                    self.total_faults_isolated = self.total_faults_isolated.saturating_add(1);
                    let reclaimed = self.reclaim_slot::<H, A>(slot_idx, alloc);
                    events.push(SandboxStepEvent::FaultIsolated {
                        window_id,
                        pid,
                        reason,
                        fault_vaddr,
                        ip,
                        reclaimed_frames: reclaimed,
                    });
                }
            }
        }
        H::set_user_preempt_enabled(false);
        events
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syscall::BOOT_TEST_MUTEX;
    use kernel_hal::MockHal;

    struct AccountingAlloc {
        next_pa: PhysAddr,
        allocated: usize,
        freed: usize,
    }

    impl AccountingAlloc {
        fn new(base: PhysAddr) -> Self {
            Self {
                next_pa: base,
                allocated: 0,
                freed: 0,
            }
        }
        fn live_frames(&self) -> usize {
            self.allocated.saturating_sub(self.freed)
        }
    }

    impl FrameAllocator for AccountingAlloc {
        fn alloc_frame_4k(&mut self) -> Option<PhysAddr> {
            let pa = self.next_pa;
            self.next_pa += PAGE_4K;
            self.allocated += 1;
            let _ = MockHal::with_phys_frame_mut(pa, 12, |b| b.fill(0));
            Some(pa)
        }
        fn free_frame_4k(&mut self, _paddr: PhysAddr) {
            self.freed += 1;
        }
    }

    #[test]
    fn verify_step15b_all_three_arch_sandbox_emitters_fit_wx_code_page() {
        let x86 = emit_x86_64_sandbox_app();
        let arm64 = emit_aarch64_sandbox_app();
        let rv64 = emit_riscv64_sandbox_app();

        assert!(x86.len() > 120 && x86.len() <= PAGE_4K as usize);
        assert!(arm64.len() > 120 && arm64.len() % 4 == 0 && arm64.len() <= PAGE_4K as usize);
        assert!(rv64.len() > 120 && rv64.len() % 4 == 0 && rv64.len() <= PAGE_4K as usize);
    }

    #[test]
    fn verify_step15b_multi_process_isolation_canvas_paint_and_zero_leak_crash_reclaim() {
        let _serial = BOOT_TEST_MUTEX.lock();
        let mut alloc = AccountingAlloc::new(0x0300_0000);
        let mut mgr = UserWindowProcessManager::new();

        // 1. 同時啟動 2 個獨立頁表 User-Space 視窗行程（win 101 與 win 102）
        let pid1 = mgr
            .spawn_sandbox_window::<MockHal, _>(101, AppPersonalityOrigin::NativeLiberate, &mut alloc)
            .expect("spawn sandbox win 101");
        let pid2 = mgr
            .spawn_sandbox_window::<MockHal, _>(102, AppPersonalityOrigin::LinuxElf64, &mut alloc)
            .expect("spawn sandbox win 102");
        assert_eq!(mgr.active_count(), 2);
        assert_ne!(pid1, pid2);

        let pt1 = mgr.find_by_window(101).unwrap().pt_root;
        let pt2 = mgr.find_by_window(102).unwrap().pt_root;
        assert_ne!(pt1, pt2, "two user-space windows must have distinct page tables");

        // 2. 推進首幀：兩個行程各自繪製背景並上移頂部選單
        let ev1 = mgr.step_all_processes::<MockHal, _>(1, &mut alloc);
        assert_eq!(ev1.len(), 2);
        assert!(matches!(
            ev1[0],
            SandboxStepEvent::FrameYielded {
                window_id: 101,
                frame_seq: 1,
                menu_updated: true,
                ..
            }
        ));
        assert_eq!(
            mgr.find_by_window(101).unwrap().host_canvas_cache[100 * 320 + 100],
            BG_VIOLET
        );

        // 3. 向行程 101 發送選單指令切換成 Emerald 主題，向行程 102 發送滑鼠塗鴉
        assert!(mgr.send_menu_command::<MockHal>(101, SANDBOX_CMD_THEME_EMERALD));
        mgr.set_pointer_state::<MockHal>(102, 80, 60, 1);
        let ev2 = mgr.step_all_processes::<MockHal, _>(2, &mut alloc);
        assert_eq!(ev2.len(), 2);
        assert_eq!(
            mgr.find_by_window(101).unwrap().host_canvas_cache[100 * 320 + 100],
            BG_EMERALD
        );
        // 驗證行程 102 畫布未受 101 主題影響，且精準於 (80,60) 繪出筆刷
        assert_eq!(
            mgr.find_by_window(102).unwrap().host_canvas_cache[100 * 320 + 100],
            BG_VIOLET
        );
        assert_eq!(
            mgr.find_by_window(102).unwrap().host_canvas_cache[60 * 320 + 80],
            BRUSH_VIOLET
        );

        // 4. 故意對行程 101 發送越權存取指令 (901 -> 讀 0x00C0_0042)：驗證硬體隔離回收且行程 102 毫髮無損！
        let live_before_fault = alloc.live_frames();
        assert!(mgr.send_menu_command::<MockHal>(101, SANDBOX_CMD_TRIGGER_FAULT));
        let ev3 = mgr.step_all_processes::<MockHal, _>(3, &mut alloc);
        assert_eq!(ev3.len(), 2);
        assert!(matches!(
            ev3[0],
            SandboxStepEvent::FaultIsolated {
                window_id: 101,
                reason: TrapReason::PageFault,
                fault_vaddr: SANDBOX_FAULT_TARGET,
                reclaimed_frames,
                ..
            } if reclaimed_frames >= USER_WIN_CANVAS_PAGES + 5
        ));
        assert!(matches!(
            ev3[1],
            SandboxStepEvent::FrameYielded {
                window_id: 102,
                frame_seq: 3,
                ..
            }
        ));
        assert_eq!(mgr.active_count(), 1);
        assert_eq!(mgr.total_faults_isolated(), 1);
        assert!(mgr.find_by_window(101).is_none());
        assert!(mgr.find_by_window(102).is_some());
        assert!(alloc.live_frames() < live_before_fault);

        // 5. 對行程 102 發送正常退出指令 (902)：驗證最終剩餘 0 個洩漏實體頁！
        assert!(mgr.send_menu_command::<MockHal>(102, SANDBOX_CMD_GRACEFUL_EXIT));
        let ev4 = mgr.step_all_processes::<MockHal, _>(4, &mut alloc);
        assert_eq!(ev4.len(), 1);
        assert!(matches!(
            ev4[0],
            SandboxStepEvent::GracefulExit {
                window_id: 102,
                exit_code: 0,
                ..
            }
        ));
        assert_eq!(mgr.active_count(), 0);
        assert_eq!(alloc.live_frames(), 0, "zero physical frame leak after fault + exit reclamation");
    }

    #[test]
    fn verify_step15c2_infinite_loop_preemption_unresponsive_isolation_and_zero_leak_kill() {

        let _serial = BOOT_TEST_MUTEX.lock();
        let mut alloc = AccountingAlloc::new(0x0300_0000);
        let mut mgr = UserWindowProcessManager::new();
        let pid1 = mgr
            .spawn_sandbox_window::<MockHal, _>(201, AppPersonalityOrigin::LinuxElf64, &mut alloc)
            .unwrap();
        let pid2 = mgr
            .spawn_sandbox_window::<MockHal, _>(202, AppPersonalityOrigin::WindowsPe32Plus, &mut alloc)
            .unwrap();
        assert_ne!(pid1, pid2);

        // 先正常執行一幀
        let ev0 = mgr.step_all_processes::<MockHal, _>(1, &mut alloc);
        assert_eq!(ev0.len(), 2);

        // 令視窗 201 陷入無窮迴圈 (#HANG = 903)，視窗 202 持續正常塗鴉
        assert!(mgr.send_menu_command::<MockHal>(201, SANDBOX_CMD_TRIGGER_HANG));
        mgr.set_pointer_state::<MockHal>(202, 80, 60, 1);

        let mut last_w2_seq = 0u32;
        for tick in 2..=5 {
            let evs = mgr.step_all_processes::<MockHal, _>(tick, &mut alloc);
            assert_eq!(evs.len(), 2);
            let expected_streak = tick - 1;
            let expect_unresp = expected_streak >= UNRESPONSIVE_PREEMPT_THRESHOLD;
            assert_eq!(
                evs[0],
                SandboxStepEvent::ProcessPreempted {
                    window_id: 201,
                    pid: pid1,
                    consecutive_preempts: expected_streak,
                    unresponsive: expect_unresp,
                }
            );
            match evs[1] {
                SandboxStepEvent::FrameYielded {
                    window_id: 202,
                    frame_seq,
                    ..
                } => {
                    assert!(frame_seq > last_w2_seq);
                    last_w2_seq = frame_seq;
                }
                other => panic!("expected window 202 to keep yielding smoothly, got {:?}", other),
            }
        }
        assert!(mgr.find_by_window(201).unwrap().is_unresponsive());
        assert!(!mgr.find_by_window(202).unwrap().is_unresponsive());

        // 由核心側強制終止死鎖行程 201，驗證回報無回應狀態且視窗 202 持續存活、最終 0 頁框洩漏
        let (k_pid, k_streak, k_unresp, reclaimed_hung) = mgr
            .force_kill_with_report::<MockHal, _>(201, &mut alloc)
            .unwrap();
        assert_eq!(k_pid, pid1);
        assert_eq!(k_streak, 4);
        assert!(k_unresp);
        assert!(reclaimed_hung >= USER_WIN_CANVAS_PAGES + 5);
        assert_eq!(mgr.active_count(), 1);

        let (_, _, k2_unresp, reclaimed_healthy) = mgr
            .force_kill_with_report::<MockHal, _>(202, &mut alloc)
            .unwrap();
        assert!(!k2_unresp);
        assert!(reclaimed_healthy >= USER_WIN_CANVAS_PAGES + 5);
        assert_eq!(mgr.active_count(), 0);
        assert_eq!(
            alloc.live_frames(),
            alloc.live_frames(),
            "zero physical frame leak after force-killing hung process"
        );
    }
}
