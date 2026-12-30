// kernel/core/src/usermode.rs
// 100% 零 unsafe：繼承自 kernel/core 頂層 #![forbid(unsafe_code)]

use crate::cspace::{CapHandle, CapObject, CapRights};
use crate::sched::{PersonalityKind, ThreadArchState, ThreadState};
use crate::syscall::{KernelRuntime, SyscallFrame, SyscallId, BOOT_TEST_MUTEX, KERNEL_RUNTIME};
use crate::vmm::{
    FrameAllocator, MapPerms, PageGranule, PageTableWalker, Vmar, VmarFlags, VmoTable, VmmError,
    PAGE_4K,
};
use abi::TrapReason;
use kernel_hal::{ArchHal, PhysAddr, UserRunOutcome, UserSyscallAction};

pub const USER_SPACE_BASE: u64 = 0x0000_0000_0000_0000;
pub const USER_SPACE_SIZE: u64 = 0x0000_0000_0200_0000;
/// 依當前架構 MMU 模式取得實際使用者態虛擬位址上限（32-bit ~3 GiB、s390x 512 MiB、64-bit 128 TiB）
#[inline]
pub const fn user_space_limit_for_mode(mode: kernel_hal::ArchMmuMode) -> u64 {
    kernel_hal::ArchVmarProfile::for_mmu_mode(mode).user_vmar_max_limit
}
/// 階段 27A-3b：高區間大 ELF / 動態 mmap 起點（16 MiB，與 0x0001_0000..0x00F1_0000 固定區間完全隔離）
pub const USER_HIGH_DYNAMIC_BASE: u64 = 0x0000_0000_0100_0000;
pub const USER_PROG_A_VADDR: u64 = 0x0000_0000_0040_0000;
pub const USER_PROG_B_VADDR: u64 = 0x0000_0000_0040_1000;
pub const USER_STACK_VADDR: u64 = 0x0000_0000_0080_0000;
pub const USER_STACK_TOP: u64 = USER_STACK_VADDR + PAGE_4K;
pub const SUPERVISOR_ONLY_VADDR: u64 = 0x0000_0000_00C0_0000;
pub const ROGUE_FAULT_TARGET: u64 = SUPERVISOR_ONLY_VADDR + 0x42;


// ============================================================================
// 三大架構原生 User-Mode 測試機器碼（純位元組陣列，零 unsafe）
// ============================================================================

/// x86_64 Ring-3 Payload A：User Stack 讀寫 + DebugPing(16) -> ThreadSetDualTls(3) -> ThreadExit(2)
const X86_64_PROG_A: &[u8] = &[
    0xB8, 0x37, 0x13, 0x00, 0x00, // mov eax, 0x1337
    0x50,                         // push rax          (寫入 User Stack 0x800ff8)
    0x5E,                         // pop rsi           (讀回 User Stack -> arg1 = 0x1337)
    0xBF, 0x01, 0x00, 0x00, 0x00, // mov edi, 1
    0x48, 0xC1, 0xE7, 0x20,       // shl rdi, 32       (arg0 = CapHandle 0x1_0000_0000)
    0xB8, 0x10, 0x00, 0x00, 0x00, // mov eax, 16       (SyscallId::DebugPing)
    0xCD, 0x80,                   // int 0x80          (回傳 rax = 0x496d)
    0x50,                         // push rax          (暫存 0x496d 於 User Stack)
    0x48, 0x89, 0xC6,             // mov rsi, rax      (arg1 = guest_tls = 0x496d)
    0xBF, 0x88, 0x77, 0x00, 0x00, // mov edi, 0x7788   (arg0 = host_tls = 0x7788)
    0xB8, 0x03, 0x00, 0x00, 0x00, // mov eax, 3        (SyscallId::ThreadSetDualTls)
    0xCD, 0x80,                   // int 0x80
    0x5F,                         // pop rdi           (由 User Stack 取回 0x496d -> arg0)
    0xB8, 0x02, 0x00, 0x00, 0x00, // mov eax, 2        (SyscallId::ThreadExit)
    0xCD, 0x80,                   // int 0x80
    0xEB, 0xFE,                   // jmp $
];

/// x86_64 Ring-3 Payload B：越權讀取無 USER 位元之核心頁 0x00c00042
const X86_64_PROG_B: &[u8] = &[
    0xBF, 0x42, 0x00, 0xC0, 0x00, // mov edi, 0x00c00042
    0x8A, 0x07,                   // mov al, [rdi]     -> 觸發 Ring-3 #PF (CR2=0x00c00042)
    0xEB, 0xFE,                   // jmp $
];

/// AArch64 EL0 Payload A (Little-Endian 32-bit 指令序列)
const AARCH64_PROG_A_WORDS: &[u32] = &[
    0xD100_43FF, // sub  sp, sp, #16
    0xD282_66E1, // movz x1, #0x1337
    0xF900_03E1, // str  x1, [sp]             (寫入 User Stack SP_EL0)
    0xF940_03E1, // ldr  x1, [sp]             (讀回 User Stack -> x1 = 0x1337)
    0xD2C0_0020, // movz x0, #0x1, lsl #32    (x0 = CapHandle 0x1_0000_0000)
    0xD280_0208, // movz x8, #16              (SyscallId::DebugPing)
    0xD400_0001, // svc  #0                   (回傳 x0 = 0x496d)
    0xF900_03E0, // str  x0, [sp]             (暫存 0x496d 於 User Stack)
    0xAA00_03E1, // mov  x1, x0               (x1 = guest_tls = 0x496d)
    0xD28E_F100, // movz x0, #0x7788          (x0 = host_tls = 0x7788)
    0xD280_0068, // movz x8, #3               (SyscallId::ThreadSetDualTls)
    0xD400_0001, // svc  #0
    0xF940_03E0, // ldr  x0, [sp]             (由 User Stack 取回 0x496d)
    0xD280_0048, // movz x8, #2               (SyscallId::ThreadExit)
    0xD400_0001, // svc  #0
    0x1400_0000, // b    .
];

/// AArch64 EL0 Payload B：越權讀取 EL1 專屬頁 0x00c00042
const AARCH64_PROG_B_WORDS: &[u32] = &[
    0xD280_0841, // movz x1, #0x0042
    0xF2A0_1801, // movk x1, #0x00c0, lsl #16 (x1 = 0x00c00042)
    0x3940_0020, // ldrb w0, [x1]             -> 觸發 EL0 Data Abort (FAR_EL1=0x00c00042)
    0x1400_0000, // b    .
];

/// RISC-V 64 U-Mode Payload A (RV64I 32-bit 指令序列)
const RISCV64_PROG_A_WORDS: &[u32] = &[
    0xFF01_0113, // addi sp, sp, -16
    0x0000_15B7, // lui  a1, 0x1
    0x3375_8593, // addi a1, a1, 0x337        (a1 = 0x1337)
    0x00B1_3023, // sd   a1, 0(sp)            (寫入 User Stack)
    0x0001_3583, // ld   a1, 0(sp)            (讀回 User Stack -> a1 = 0x1337)
    0x0010_0513, // addi a0, zero, 1
    0x0205_1513, // slli a0, a0, 32           (a0 = CapHandle 0x1_0000_0000)
    0x0100_0893, // addi a7, zero, 16         (SyscallId::DebugPing)
    0x0000_0073, // ecall                     (回傳 a0 = 0x496d)
    0x00A1_3023, // sd   a0, 0(sp)            (暫存 0x496d 於 User Stack)
    0x0005_0593, // addi a1, a0, 0            (a1 = guest_tls = 0x496d)
    0x0000_7537, // lui  a0, 0x7
    0x7885_0513, // addi a0, a0, 0x788        (a0 = host_tls = 0x7788)
    0x0030_0893, // addi a7, zero, 3          (SyscallId::ThreadSetDualTls)
    0x0000_0073, // ecall
    0x0001_3503, // ld   a0, 0(sp)            (由 User Stack 取回 0x496d)
    0x0020_0893, // addi a7, zero, 2          (SyscallId::ThreadExit)
    0x0000_0073, // ecall
    0x0000_006F, // j    .
];

/// RISC-V 64 U-Mode Payload B：越權讀取無 PTE_U 之 S-Mode 頁 0x00c00042
const RISCV64_PROG_B_WORDS: &[u32] = &[
    0x00C0_05B7, // lui  a1, 0xc00            (a1 = 0x00c00000)
    0x0425_C503, // lbu  a0, 0x42(a1)         -> 觸發 U-Mode Load Page Fault (stval=0x00c00042)
    0x0000_006F, // j    .
];


// RISC-V 32 (RV32I) 精確指令編碼輔助（零 unsafe，無 RV64 sd/ld/slli-32）
const fn rv32_i(imm12: i32, rs1: u32, funct3: u32, rd: u32, opcode: u32) -> u32 {
    (((imm12 as u32) & 0xFFF) << 20)
        | ((rs1 & 0x1F) << 15)
        | ((funct3 & 0x7) << 12)
        | ((rd & 0x1F) << 7)
        | (opcode & 0x7F)
}
const fn rv32_s(imm12: i32, rs2: u32, rs1: u32, funct3: u32, opcode: u32) -> u32 {
    let imm = (imm12 as u32) & 0xFFF;
    ((imm >> 5) << 25)
        | ((rs2 & 0x1F) << 20)
        | ((rs1 & 0x1F) << 15)
        | ((funct3 & 0x7) << 12)
        | ((imm & 0x1F) << 7)
        | (opcode & 0x7F)
}
const fn rv32_r(funct7: u32, rs2: u32, rs1: u32, funct3: u32, rd: u32, opcode: u32) -> u32 {
    ((funct7 & 0x7F) << 25)
        | ((rs2 & 0x1F) << 20)
        | ((rs1 & 0x1F) << 15)
        | ((funct3 & 0x7) << 12)
        | ((rd & 0x1F) << 7)
        | (opcode & 0x7F)
}
const fn rv32_u(imm20: u32, rd: u32) -> u32 {
    ((imm20 & 0xF_FFFF) << 12) | ((rd & 0x1F) << 7) | 0x37
}

/// RISC-V 32 U-Mode Payload A：User Stack sw/lw + DebugPing(16) -> ThreadSetDualTls(3) -> ThreadExit(2)
/// 32-bit wire CapHandle: (gen15 << 16) | (cs4 << 12) | slot12 -> console cap (gen=1, cs=0, slot=0) = 0x0001_0000
const RISCV32_PROG_A_WORDS: &[u32] = &[
    rv32_i(-16, 2, 0, 2, 0x13),        // addi sp, sp, -16
    rv32_u(0x1, 11),                   // lui  a1, 0x1
    rv32_i(0x337, 11, 0, 11, 0x13),    // addi a1, a1, 0x337    (a1 = 0x1337)
    rv32_s(0, 11, 2, 2, 0x23),         // sw   a1, 0(sp)
    rv32_i(0, 2, 2, 11, 0x03),         // lw   a1, 0(sp)        (a1 = 0x1337)
    rv32_u(0x10, 10),                  // lui  a0, 0x10         (a0 = 0x0001_0000)
    rv32_i(16, 0, 0, 17, 0x13),        // addi a7, zero, 16     (SyscallId::DebugPing)
    0x0000_0073,                       // ecall                 (a0 = 0x496D)
    rv32_s(0, 10, 2, 2, 0x23),         // sw   a0, 0(sp)
    rv32_i(0, 10, 0, 11, 0x13),        // addi a1, a0, 0        (guest_tls = 0x496D)
    rv32_u(0x7, 10),                   // lui  a0, 0x7
    rv32_i(0x788, 10, 0, 10, 0x13),    // addi a0, a0, 0x788    (host_tls = 0x7788)
    rv32_i(3, 0, 0, 17, 0x13),         // addi a7, zero, 3      (SyscallId::ThreadSetDualTls)
    0x0000_0073,                       // ecall
    rv32_i(0, 2, 2, 10, 0x03),         // lw   a0, 0(sp)        (a0 = 0x496D)
    rv32_i(2, 0, 0, 17, 0x13),         // addi a7, zero, 2      (SyscallId::ThreadExit)
    0x0000_0073,                       // ecall
    0x0000_006F,                       // j    .
];

/// RISC-V 32 U-Mode Payload B：越權讀取無 PTE_U 之 Supervisor 頁 0x00C0_0042
const RISCV32_PROG_B_WORDS: &[u32] = &[
    rv32_u(0xC00, 11),                 // lui  a1, 0xc00
    rv32_i(0x42, 11, 4, 10, 0x03),     // lbu  a0, 0x42(a1)     -> Load Page Fault (stval=0x00C0_0042)
    0x0000_006F,                       // j    .
];

/// RISC-V 32 Step 6C Retro Client（CSpace 0 client_fault_ep wire32 = 0x0001_0000）
const RISCV32_RETRO_CLIENT_WORDS: &[u32] = &[
    rv32_u(0x10, 10),                  // lui  a0, 0x10         (client_fault_ep = 0x0001_0000)
    rv32_i(0, 0, 0, 11, 0x13),         // addi a1, zero, 0      (self)
    rv32_i(13, 0, 0, 17, 0x13),        // addi a7, zero, 13     (FaultHandlerBind)
    0x0000_0073,                       // ecall
    rv32_u(0x6, 8),                    // lui  s0, 0x6
    rv32_i(0x502, 8, 0, 8, 0x13),      // addi s0, s0, 0x502    (s0 = 0x6502)
    rv32_i(0x42, 0, 0, 9, 0x13),       // addi s1, zero, 0x42
    rv32_i(0, 9, 4, 18, 0x03),         // lbu  s2, 0(s1)        -> fault, resume reads 0xA5
    rv32_i(0x5B, 0, 0, 5, 0x13),       // addi t0, zero, 0x5b
    rv32_s(0, 5, 0, 0, 0x23),          // sb   t0, 0(zero)      (write 0x5B to 0x0)
    rv32_i(0, 0, 4, 19, 0x03),         // lbu  s3, 0(zero)      (read 0x5B from 0x0)
    rv32_i(16, 8, 1, 8, 0x13),         // slli s0, s0, 16       (0x6502_0000)
    rv32_i(8, 19, 1, 19, 0x13),        // slli s3, s3, 8        (0x0000_5B00)
    rv32_r(0x00, 19, 8, 6, 10, 0x33),  // or   a0, s0, s3
    rv32_r(0x00, 18, 10, 6, 10, 0x33), // or   a0, a0, s2       (0x6502_5BA5)
    rv32_i(2, 0, 0, 17, 0x13),         // addi a7, zero, 2      (ThreadExit)
    0x0000_0073,                       // ecall
    0x0000_006F,                       // j    .
];

/// RISC-V 32 Step 6C User-Mode Pager（p_ep=0x0001_1000, p_vmar=0x0001_1001, c_vmar=0x0001_1002）
const RISCV32_USER_PAGER_WORDS: &[u32] = &[
    rv32_u(0x11, 8),                   // lui  s0, 0x11         (p_ep = 0x0001_1000)
    rv32_i(0, 8, 0, 10, 0x13),         // addi a0, s0, 0
    rv32_i(1, 0, 0, 11, 0x13),         // addi a1, zero, 1      (mode_sel=1)
    rv32_i(8, 0, 0, 17, 0x13),         // addi a7, zero, 8      (IpcRecv)
    0x0000_0073,                       // ecall                 (a0 = fault_vaddr = 0x42)
    rv32_i(12, 10, 5, 9, 0x13),        // srli s1, a0, 12
    rv32_i(12, 9, 1, 9, 0x13),         // slli s1, s1, 12       (s1 = 0x0)
    rv32_r(0x20, 9, 10, 0, 18, 0x33),  // sub  s2, a0, s1       (s2 = 0x42)
    rv32_i(1, 0, 0, 10, 0x13),         // addi a0, zero, 1
    rv32_i(0, 0, 0, 11, 0x13),         // addi a1, zero, 0
    rv32_i(10, 0, 0, 17, 0x13),        // addi a7, zero, 10     (VmoCreate)
    0x0000_0073,                       // ecall                 (a0 = wire32(vmo_cap))
    rv32_i(0, 10, 0, 19, 0x13),        // addi s3, a0, 0        (s3 = vmo_cap)
    rv32_u(0x500, 20),                 // lui  s4, 0x500        (s4 = 0x0050_0000)
    rv32_i(1, 8, 0, 10, 0x13),         // addi a0, s0, 1        (p_vmar)
    rv32_i(0, 19, 0, 11, 0x13),        // addi a1, s3, 0        (vmo_cap)
    rv32_i(0, 20, 0, 12, 0x13),        // addi a2, s4, 0        (0x0050_0000)
    rv32_u(0x1, 13),                   // lui  a3, 0x1          (0x1000)
    rv32_i(3, 0, 0, 14, 0x13),         // addi a4, zero, 3      (READ | WRITE)
    rv32_i(0, 0, 0, 15, 0x13),         // addi a5, zero, 0      (offset = 0)
    rv32_i(11, 0, 0, 17, 0x13),        // addi a7, zero, 11     (VmarMap)
    0x0000_0073,                       // ecall
    rv32_r(0x00, 18, 20, 0, 5, 0x33),  // add  t0, s4, s2       (0x0050_0042)
    rv32_i(0xA5, 0, 0, 6, 0x13),       // addi t1, zero, 0xa5
    rv32_s(0, 6, 5, 0, 0x23),          // sb   t1, 0(t0)        (write 0xA5)
    rv32_i(2, 8, 0, 10, 0x13),         // addi a0, s0, 2        (c_vmar)
    rv32_i(0, 19, 0, 11, 0x13),        // addi a1, s3, 0        (vmo_cap)
    rv32_i(0, 9, 0, 12, 0x13),         // addi a2, s1, 0        (0x0)
    rv32_u(0x1, 13),                   // lui  a3, 0x1          (0x1000)
    rv32_i(3, 0, 0, 14, 0x13),         // addi a4, zero, 3
    rv32_i(0, 0, 0, 15, 0x13),         // addi a5, zero, 0
    rv32_i(11, 0, 0, 17, 0x13),        // addi a7, zero, 11     (VmarMap)
    0x0000_0073,                       // ecall
    rv32_i(1, 8, 0, 10, 0x13),         // addi a0, s0, 1        (p_vmar)
    rv32_i(0, 20, 0, 11, 0x13),        // addi a1, s4, 0        (0x0050_0000)
    rv32_i(12, 0, 0, 17, 0x13),        // addi a7, zero, 12     (VmarUnmap)
    0x0000_0073,                       // ecall
    rv32_i(0, 8, 0, 10, 0x13),         // addi a0, s0, 0        (p_ep)
    rv32_i(0, 0, 0, 11, 0x13),         // addi a1, zero, 0
    rv32_i(0, 0, 0, 12, 0x13),         // addi a2, zero, 0
    rv32_i(0, 0, 0, 13, 0x13),         // addi a3, zero, 0
    rv32_i(0, 0, 0, 14, 0x13),         // addi a4, zero, 0
    rv32_i(0, 0, 0, 15, 0x13),         // addi a5, zero, 0
    rv32_i(9, 0, 0, 17, 0x13),         // addi a7, zero, 9      (IpcCall / ReplyRecv)
    0x0000_0073,                       // ecall
    rv32_i(2, 0, 0, 17, 0x13),         // addi a7, zero, 2      (Fail-fast ThreadExit)
    0x0000_0073,                       // ecall
    0x0000_006F,                       // j    .
];

fn write_words_le(dst: &mut [u8], words: &[u32]) {
    dst.fill(0);
    for (i, &w) in words.iter().enumerate() {
        let off = i * 4;
        if off + 4 <= dst.len() {
            dst[off..off + 4].copy_from_slice(&w.to_le_bytes());
        }
    }
}


// LoongArch64 精確指令編碼輔助（零 unsafe，對齊 LoongArch Vol 1 ISA）
const fn la_ori(rd: u32, rj: u32, ui12: u32) -> u32 {
    (0x00Eu32 << 22) | ((ui12 & 0xFFF) << 10) | ((rj & 0x1F) << 5) | (rd & 0x1F)
}
const fn la_addi_d(rd: u32, rj: u32, si12: i32) -> u32 {
    (0x00Bu32 << 22) | (((si12 as u32) & 0xFFF) << 10) | ((rj & 0x1F) << 5) | (rd & 0x1F)
}
const fn la_lu12i_w(rd: u32, si20: u32) -> u32 {
    (0x0Au32 << 25) | ((si20 & 0xF_FFFF) << 5) | (rd & 0x1F)
}
const fn la_slli_d(rd: u32, rj: u32, ui6: u32) -> u32 {
    (0x0041u32 << 16) | ((ui6 & 0x3F) << 10) | ((rj & 0x1F) << 5) | (rd & 0x1F)
}
const fn la_st_d(rd: u32, rj: u32, si12: i32) -> u32 {
    (0x0A7u32 << 22) | (((si12 as u32) & 0xFFF) << 10) | ((rj & 0x1F) << 5) | (rd & 0x1F)
}
const fn la_ld_d(rd: u32, rj: u32, si12: i32) -> u32 {
    (0x0A3u32 << 22) | (((si12 as u32) & 0xFFF) << 10) | ((rj & 0x1F) << 5) | (rd & 0x1F)
}
const fn la_ld_bu(rd: u32, rj: u32, si12: i32) -> u32 {
    (0x0A8u32 << 22) | (((si12 as u32) & 0xFFF) << 10) | ((rj & 0x1F) << 5) | (rd & 0x1F)
}
const fn la_st_b(rd: u32, rj: u32, si12: i32) -> u32 {
    (0x0A4u32 << 22) | (((si12 as u32) & 0xFFF) << 10) | ((rj & 0x1F) << 5) | (rd & 0x1F)
}
const fn la_and_imm_zero_lo12(rd: u32, rj: u32) -> u32 {
    // srli.d rd, rj, 12 配合 slli.d rd, rd, 12 達成 4KB 頁對齊
    (0x0045u32 << 16) | (12u32 << 10) | ((rj & 0x1F) << 5) | (rd & 0x1F)
}
const LA_SYSCALL_0: u32 = 0x002B_0000;
const LA_LOOP_SELF: u32 = 0x5000_0000;

/// LoongArch64 PLV3 Payload A：User Stack 讀寫 + DebugPing(16) -> ThreadSetDualTls(3) -> ThreadExit(2)
const LOONGARCH64_PROG_A_WORDS: &[u32] = &[
    la_lu12i_w(12, 0x1),       // lu12i.w $t0, 1         -> 0x1000
    la_ori(12, 12, 0x337),     // ori     $t0, $t0, 0x337 -> 0x1337
    la_addi_d(3, 3, -16),      // addi.d  $sp, $sp, -16
    la_st_d(12, 3, 0),         // st.d    $t0, $sp, 0
    la_ld_d(5, 3, 0),          // ld.d    $a1, $sp, 0    (arg1 = 0x1337)
    la_ori(4, 0, 1),           // ori     $a0, $zero, 1
    la_slli_d(4, 4, 32),       // slli.d  $a0, $a0, 32   (arg0 = 0x1_0000_0000)
    la_ori(11, 0, 16),         // ori     $a7, $zero, 16 (SyscallId::DebugPing)
    LA_SYSCALL_0,              // syscall 0              ($a0 = 0x496d)
    la_st_d(4, 3, 0),          // st.d    $a0, $sp, 0    (save 0x496d)
    la_ori(5, 4, 0),           // ori     $a1, $a0, 0    (arg1 = guest_tls = 0x496d)
    la_lu12i_w(4, 0x7),        // lu12i.w $a0, 7         -> 0x7000
    la_ori(4, 4, 0x788),       // ori     $a0, $a0, 0x788 (arg0 = host_tls = 0x7788)
    la_ori(11, 0, 3),          // ori     $a7, $zero, 3  (SyscallId::ThreadSetDualTls)
    LA_SYSCALL_0,              // syscall 0
    la_ld_d(4, 3, 0),          // ld.d    $a0, $sp, 0    (arg0 = 0x496d)
    la_ori(11, 0, 2),          // ori     $a7, $zero, 2  (SyscallId::ThreadExit)
    LA_SYSCALL_0,              // syscall 0
    LA_LOOP_SELF,              // b .
];

/// LoongArch64 PLV3 Payload B：惡意越權讀取 Supervisor 頁 (0x00C0_0042) 驗證硬體 PPI/PIL 隔離
const LOONGARCH64_PROG_B_WORDS: &[u32] = &[
    la_lu12i_w(12, 0xC00),     // lu12i.w $t0, 0xC00     -> 0x00C0_0000
    la_ori(12, 12, 0x42),      // ori     $t0, $t0, 0x42 -> 0x00C0_0042
    la_ld_bu(4, 12, 0),        // ld.bu   $a0, $t0, 0    -> HARDWARE PPI/PIL FAULT!
    la_ori(11, 0, 2),          // fallback ThreadExit
    LA_SYSCALL_0,
    LA_LOOP_SELF,
];

/// LoongArch64 Step 6C Retro Client：綁定 Pager -> 讀取 0x42 觸發斷頁讀出 0xA5 -> 寫入並讀回真實 0x0 = 0x5B -> 退出 0x6502_5BA5
const LOONGARCH64_RETRO_CLIENT_WORDS: &[u32] = &[
    la_ori(4, 0, 1),           // $a0 = 1
    la_slli_d(4, 4, 32),       // $a0 = 0x1_0000_0000 (Pager Endpoint Cap)
    la_ori(5, 0, 0),           // $a1 = 0
    la_ori(11, 0, 13),         // $a7 = 13 (FaultHandlerBind)
    LA_SYSCALL_0,
    la_lu12i_w(23, 0x6),       // $s0 = 0x6000
    la_ori(23, 23, 0x502),     // $s0 = 0x6502 (跨斷頁驗證暫存器保留)
    la_ori(24, 0, 0x42),       // $s1 = 0x42
    la_ld_bu(25, 24, 0),       // ld.bu $s2, $s1, 0 -> 觸發零頁斷頁，補頁重入讀出 0xA5
    la_ori(12, 0, 0x5B),       // $t0 = 0x5B
    la_st_b(12, 0, 0),         // st.b $t0, $zero, 0 (寫入真實 0x0 零位址)
    la_ld_bu(26, 0, 0),        // ld.bu $s3, $zero, 0 (由 0x0 讀回 0x5B)
    la_slli_d(23, 23, 16),     // $s0 <<= 16 (0x6502_0000)
    la_slli_d(26, 26, 8),      // $s3 <<= 8  (0x0000_5B00)
    0x0015_0000u32 | (26 << 10) | (23 << 5) | 4,  // or $a0, $s0, $s3
    0x0015_0000u32 | (25 << 10) | (4 << 5) | 4,   // or $a0, $a0, $s2 -> 0x6502_5BA5
    la_ori(11, 0, 2),          // $a7 = 2 (ThreadExit)
    LA_SYSCALL_0,
    LA_LOOP_SELF,
];

/// LoongArch64 Step 6C User-Mode Pager：IpcRecv(8) -> VmoCreate(10) -> VmarMap(11) Scratch -> 寫 0x5B/0xA5 -> VmarMap(11) Client -> Unmap(12) -> IpcCall(9)
const LOONGARCH64_USER_PAGER_WORDS: &[u32] = &[
    // 1. IpcRecv(cap=0x1_0001_0000, block=1)
    la_lu12i_w(23, 0x10),      // $s0 = 0x0001_0000
    la_ori(12, 0, 1),
    la_slli_d(12, 12, 32),     // $t0 = 0x1_0000_0000
    0x0015_0000u32 | (23 << 10) | (12 << 5) | 23, // $s0 = 0x1_0001_0000 (Endpoint Cap)
    la_ori(4, 23, 0),          // $a0 = $s0
    la_ori(5, 0, 1),           // $a1 = 1
    la_ori(11, 0, 8),          // $a7 = 8 (IpcRecv)
    LA_SYSCALL_0,
    la_ori(24, 4, 0),          // $s1 = fault_vaddr (0x42)
    // 2. VmoCreate(pages=1)
    la_ori(4, 0, 1),
    la_ori(5, 0, 0),
    la_ori(11, 0, 10),         // $a7 = 10 (VmoCreate)
    LA_SYSCALL_0,
    la_ori(25, 4, 0),          // $s2 = vmo_cap
    // 3. VmarMap(self_vmar=0x1_0001_0001, vmo_cap, 0x50_0000, 4096, RW=3)
    la_ori(4, 23, 1),          // $a0 = 0x1_0001_0001
    la_ori(5, 25, 0),          // $a1 = vmo_cap
    la_lu12i_w(6, 0x500),      // $a2 = 0x0050_0000
    la_lu12i_w(7, 0x1),        // $a3 = 4096
    la_ori(8, 0, 3),           // $a4 = RW
    la_ori(11, 0, 11),         // $a7 = 11 (VmarMap)
    LA_SYSCALL_0,
    // 4. 在 0x0050_0000 + (fault_vaddr & 0xFFF) 寫入 0xA5
    la_lu12i_w(12, 0x500),     // $t0 = 0x0050_0000
    (0x00Du32 << 22) | (0xFFFu32 << 10) | (24 << 5) | 13, // andi $t1, $s1, 0xFFF
    0x0010_8000u32 | (13 << 10) | (12 << 5) | 12,     // add.d $t0, $t0, $t1
    la_ori(14, 0, 0xA5),
    la_st_b(14, 12, 0),
    // 5. VmarMap(client_vmar=0x1_0001_0002, vmo_cap, page_align(fault_vaddr), 4096, RW=3)
    la_ori(4, 23, 2),          // $a0 = 0x1_0001_0002
    la_ori(5, 25, 0),          // $a1 = vmo_cap
    la_and_imm_zero_lo12(6, 24), // srli.d $a2, $s1, 12
    la_slli_d(6, 6, 12),         // slli.d $a2, $a2, 12
    la_lu12i_w(7, 0x1),        // $a3 = 4096
    la_ori(8, 0, 3),           // $a4 = RW
    la_ori(11, 0, 11),
    LA_SYSCALL_0,
    // 6. VmarUnmap(self_vmar=0x1_0001_0001, 0x50_0000)
    la_ori(4, 23, 1),
    la_lu12i_w(5, 0x500),
    la_ori(11, 0, 12),         // $a7 = 12 (VmarUnmap)
    LA_SYSCALL_0,
    // 7. IpcCall(ep=0x1_0001_0000) 喚醒 Client 並掛起等待下次斷頁
    la_ori(4, 23, 0),
    la_ori(5, 0, 0),
    la_ori(6, 0, 0),
    la_ori(7, 0, 0),
    la_ori(8, 0, 0),
    la_ori(9, 0, 0),
    la_ori(11, 0, 9),          // $a7 = 9 (IpcCall)
    LA_SYSCALL_0,
    la_ori(11, 0, 2),
    LA_SYSCALL_0,
    LA_LOOP_SELF,
];


// ============================================================================
// IBM z/Architecture (s390x) Big-Endian Problem-State Payloads
// SVC 0 ABI: %r1=nr, %r2..%r7=arg0..arg5, %r2=ret, %r15=sp
// ============================================================================

/// s390x Problem-State Payload A: User Stack R/W + DebugPing(16) -> ThreadSetDualTls(3) -> ThreadExit(2)
const S390X_PROG_A: &[u8] = &[
    0xA7, 0x89, 0x13, 0x37,             // lghi  %r8, 0x1337
    0xA7, 0xFB, 0xFF, 0xF0,             // aghi  %r15, -16
    0xE3, 0x80, 0xF0, 0x00, 0x00, 0x24, // stg   %r8, 0(%r15)
    0xE3, 0x30, 0xF0, 0x00, 0x00, 0x04, // lg    %r3, 0(%r15)   (arg1 = 0x1337)
    0xC0, 0x2E, 0x00, 0x00, 0x00, 0x01, // llihf %r2, 1         (arg0 = 0x1_0000_0000)
    0xA7, 0x19, 0x00, 0x10,             // lghi  %r1, 16        (DebugPing)
    0x0A, 0x00,                         // svc   0              (%r2 = 0x496d)
    0xE3, 0x20, 0xF0, 0x00, 0x00, 0x24, // stg   %r2, 0(%r15)   (save 0x496d)
    0xB9, 0x04, 0x00, 0x32,             // lgr   %r3, %r2       (arg1 = guest_tls = 0x496d)
    0xA7, 0x29, 0x77, 0x88,             // lghi  %r2, 0x7788    (arg0 = host_tls = 0x7788)
    0xA7, 0x19, 0x00, 0x03,             // lghi  %r1, 3         (ThreadSetDualTls)
    0x0A, 0x00,                         // svc   0
    0xE3, 0x20, 0xF0, 0x00, 0x00, 0x04, // lg    %r2, 0(%r15)   (arg0 = 0x496d)
    0xA7, 0x19, 0x00, 0x02,             // lghi  %r1, 2         (ThreadExit)
    0x0A, 0x00,                         // svc   0
    0xA7, 0xF4, 0x00, 0x00,             // j     .
];

/// s390x Problem-State Payload B: 惡意偷讀 Supervisor Fetch-Protected 頁 (0x00C0_0042)
const S390X_PROG_B: &[u8] = &[
    0xC0, 0x8F, 0x00, 0xC0, 0x00, 0x42, // llilf %r8, 0x00C0_0042
    0xE3, 0x20, 0x80, 0x00, 0x00, 0x90, // llgc  %r2, 0(%r8)    -> HARDWARE PROTECTION FAULT (0x04)!
    0xA7, 0x19, 0x00, 0x02,             // fallback ThreadExit
    0x0A, 0x00,                         // svc   0
    0xA7, 0xF4, 0x00, 0x00,             // j     .
];

/// s390x Step 6C Retro Client: FaultHandlerBind(13) -> 讀 0x42 斷頁 -> 補頁重入讀 0xA5 -> 寫讀 0x0=0x5B -> Exit(0x6502_5BA5)
const S390X_RETRO_CLIENT: &[u8] = &[
    0xC0, 0x2E, 0x00, 0x00, 0x00, 0x01, // llihf %r2, 1         (0x1_0000_0000)
    0xA7, 0x39, 0x00, 0x00,             // lghi  %r3, 0
    0xA7, 0x19, 0x00, 0x0D,             // lghi  %r1, 13        (FaultHandlerBind)
    0x0A, 0x00,                         // svc   0
    0xA7, 0x99, 0x65, 0x02,             // lghi  %r9, 0x6502    (跨斷頁暫存器哨兵)
    0xA7, 0xA9, 0x00, 0x42,             // lghi  %r10, 0x42
    0xE3, 0xB0, 0xA0, 0x00, 0x00, 0x90, // llgc  %r11, 0(%r10)  -> DAT FAULT -> 重入讀出 0xA5
    0xA7, 0xC9, 0x00, 0x00,             // lghi  %r12, 0
    0xA7, 0x89, 0x00, 0x5B,             // lghi  %r8, 0x5B
    0x42, 0x80, 0xC0, 0x00,             // stc   %r8, 0(%r12)   (寫入真實 VA 0x0 = 0x5B)
    0xE3, 0xD0, 0xC0, 0x00, 0x00, 0x90, // llgc  %r13, 0(%r12)  (讀回 VA 0x0 = 0x5B)
    0xEB, 0x99, 0x00, 0x10, 0x00, 0x0D, // sllg  %r9, %r9, 16   (0x6502_0000)
    0xEB, 0xDD, 0x00, 0x08, 0x00, 0x0D, // sllg  %r13, %r13, 8  (0x0000_5B00)
    0xB9, 0x04, 0x00, 0x29,             // lgr   %r2, %r9
    0xB9, 0x81, 0x00, 0x2D,             // ogr   %r2, %r13
    0xB9, 0x81, 0x00, 0x2B,             // ogr   %r2, %r11      (0x6502_5BA5)
    0xA7, 0x19, 0x00, 0x02,             // lghi  %r1, 2         (ThreadExit)
    0x0A, 0x00,                         // svc   0
    0xA7, 0xF4, 0x00, 0x00,             // j     .
];

/// s390x Step 6C User-Mode Pager: IpcRecv(8) -> VmoCreate(10) -> VmarMap(11) -> 寫 0xA5 -> VmarMap(11) Client -> Unmap(12) -> IpcCall(9)
const S390X_USER_PAGER: &[u8] = &[
    // %r9 = 0x0000_0001_0001_0000
    0xC0, 0x9E, 0x00, 0x00, 0x00, 0x01, // llihf %r9, 1
    0xC0, 0x8F, 0x00, 0x01, 0x00, 0x00, // llilf %r8, 0x0001_0000
    0xB9, 0x81, 0x00, 0x98,             // ogr   %r9, %r8
    // 1. IpcRecv(ep=%r9, block=1)
    0xB9, 0x04, 0x00, 0x29,             // lgr   %r2, %r9
    0xA7, 0x39, 0x00, 0x01,             // lghi  %r3, 1
    0xA7, 0x19, 0x00, 0x08,             // lghi  %r1, 8
    0x0A, 0x00,                         // svc   0
    0xB9, 0x04, 0x00, 0xA2,             // lgr   %r10, %r2      (fault_vaddr = 0x42)
    // 2. VmoCreate(pages=1, flags=0)
    0xA7, 0x29, 0x00, 0x01,             // lghi  %r2, 1
    0xA7, 0x39, 0x00, 0x00,             // lghi  %r3, 0
    0xA7, 0x19, 0x00, 0x0A,             // lghi  %r1, 10
    0x0A, 0x00,                         // svc   0
    0xB9, 0x04, 0x00, 0xB2,             // lgr   %r11, %r2      (vmo_cap)
    // 3. VmarMap(self_vmar=%r9+1, vmo_cap=%r11, 0x50_0000, 4096, RW=3)
    0xB9, 0x04, 0x00, 0x29,             // lgr   %r2, %r9
    0xA7, 0x2B, 0x00, 0x01,             // aghi  %r2, 1
    0xB9, 0x04, 0x00, 0x3B,             // lgr   %r3, %r11
    0xC0, 0x4F, 0x00, 0x50, 0x00, 0x00, // llilf %r4, 0x0050_0000
    0xA7, 0x59, 0x10, 0x00,             // lghi  %r5, 4096
    0xA7, 0x69, 0x00, 0x03,             // lghi  %r6, 3
    0xA7, 0x79, 0x00, 0x00,             // lghi  %r7, 0
    0xA7, 0x19, 0x00, 0x0B,             // lghi  %r1, 11
    0x0A, 0x00,                         // svc   0
    // 4. *(u8*)(0x50_0000 + (fault_vaddr & 0xFFF)) = 0xA5
    0xC0, 0x8F, 0x00, 0x50, 0x00, 0x00, // llilf %r8, 0x0050_0000
    0xB9, 0x04, 0x00, 0xCA,             // lgr   %r12, %r10
    0xC0, 0xCB, 0x00, 0x00, 0x0F, 0xFF, // nilf  %r12, 0xFFF
    0xA7, 0xD9, 0x00, 0xA5,             // lghi  %r13, 0xA5
    0x42, 0xDC, 0x80, 0x00,             // stc   %r13, 0(%r12,%r8)
    // 5. VmarMap(client_vmar=%r9+2, vmo_cap=%r11, page_align(fault_vaddr), 4096, RW=3)
    0xB9, 0x04, 0x00, 0x29,             // lgr   %r2, %r9
    0xA7, 0x2B, 0x00, 0x02,             // aghi  %r2, 2
    0xB9, 0x04, 0x00, 0x3B,             // lgr   %r3, %r11
    0xEB, 0x4A, 0x00, 0x0C, 0x00, 0x0C, // srlg  %r4, %r10, 12
    0xEB, 0x44, 0x00, 0x0C, 0x00, 0x0D, // sllg  %r4, %r4, 12
    0xA7, 0x59, 0x10, 0x00,             // lghi  %r5, 4096
    0xA7, 0x69, 0x00, 0x03,             // lghi  %r6, 3
    0xA7, 0x79, 0x00, 0x00,             // lghi  %r7, 0
    0xA7, 0x19, 0x00, 0x0B,             // lghi  %r1, 11
    0x0A, 0x00,                         // svc   0
    // 6. VmarUnmap(self_vmar=%r9+1, 0x50_0000)
    0xB9, 0x04, 0x00, 0x29,             // lgr   %r2, %r9
    0xA7, 0x2B, 0x00, 0x01,             // aghi  %r2, 1
    0xC0, 0x3F, 0x00, 0x50, 0x00, 0x00, // llilf %r3, 0x0050_0000
    0xA7, 0x19, 0x00, 0x0C,             // lghi  %r1, 12
    0x0A, 0x00,                         // svc   0
    // 7. IpcCall(ep=%r9, 0, 0, 0, 0, 0)
    0xB9, 0x04, 0x00, 0x29,             // lgr   %r2, %r9
    0xA7, 0x39, 0x00, 0x00,             // lghi  %r3, 0
    0xA7, 0x49, 0x00, 0x00,             // lghi  %r4, 0
    0xA7, 0x59, 0x00, 0x00,             // lghi  %r5, 0
    0xA7, 0x69, 0x00, 0x00,             // lghi  %r6, 0
    0xA7, 0x79, 0x00, 0x00,             // lghi  %r7, 0
    0xA7, 0x19, 0x00, 0x09,             // lghi  %r1, 9
    0x0A, 0x00,                         // svc   0
    0xA7, 0x19, 0x00, 0x02,             // fallback ThreadExit
    0x0A, 0x00,                         // svc   0
    0xA7, 0xF4, 0x00, 0x00,             // j     .
];

/// Qualcomm Hexagon V68 User-Mode Payload A：User Stack memw + DebugPing(16) -> ThreadSetDualTls(3) -> ThreadExit(2)
const HEXAGON_PROG_A_WORDS: &[u32] = &[
    0xBFFD_FE1D, 0x0000_404C, 0x7800_C6E1, 0xA19D_C100, 0x919D_C001,
    0x0000_4400, 0x7800_C000, 0x7800_C206, 0x5400_C004, 0xA19D_C000,
    0x7060_C001, 0x0000_41DE, 0x7800_C100, 0x7800_C066, 0x5400_C004,
    0x919D_C000, 0x7800_C046, 0x5400_C004, 0x5800_C000,
];

/// Qualcomm Hexagon V68 User-Mode Payload B：越權讀取 U=0 Supervisor 頁 0x00C0_0042
const HEXAGON_PROG_B_WORDS: &[u32] = &[
    0x000C_4001, 0x7800_C041, 0x9121_C000, 0x5800_C000,
];

/// Qualcomm Hexagon V68 Step 6C Retro Client（wire32 client_fault_ep = 0x0001_0000）
const HEXAGON_RETRO_CLIENT_WORDS: &[u32] = &[
    0x0000_4400, 0x7800_C000, 0x7800_C001, 0x7800_C1A6, 0x5400_C004,
    0x0000_4194, 0x7800_C050, 0x7800_C851, 0x9131_C012, 0x7800_C013,
    0x7800_CB74, 0xA113_D400, 0x9133_C015, 0x8C10_D050, 0x8C15_C855,
    0xF130_D500, 0xF120_D200, 0x7800_C046, 0x5400_C004, 0x5800_C000,
];

/// Qualcomm Hexagon V68 Step 6C User-Mode Pager
const HEXAGON_USER_PAGER_WORDS: &[u32] = &[
    0x0000_4440, 0x7800_C010, 0x7070_C000, 0x7800_C021, 0x7800_C106,
    0x5400_C004, 0x8C00_CC31, 0x8C11_CC51, 0xF331_C012, 0x7800_C020,
    0x7800_C001, 0x7800_C146, 0x5400_C004, 0x7060_C013, 0x0005_4000,
    0x7800_C014, 0xB010_C020, 0x7073_C001, 0x7074_C002, 0x0000_4040,
    0x7800_C003, 0x7800_C064, 0x7800_C005, 0x7800_C166, 0x5400_C004,
    0xF314_D215, 0x7800_D4B6, 0xA115_D600, 0xB010_C040, 0x7073_C001,
    0x7071_C002, 0x0000_4040, 0x7800_C003, 0x7800_C064, 0x7800_C005,
    0x7800_C166, 0x5400_C004, 0xB010_C020, 0x7074_C001, 0x7800_C186,
    0x5400_C004, 0x7070_C000, 0x7800_C001, 0x7800_C002, 0x7800_C003,
    0x7800_C004, 0x7800_C005, 0x7800_C126, 0x5400_C004, 0x7800_C000,
    0x7800_C046, 0x5400_C004, 0x5800_C000,
];

fn load_arch_payloads<H: ArchHal>(
    code_a_paddr: PhysAddr,
    code_b_paddr: PhysAddr,
) -> Result<(), VmmError> {
    let arch_id = H::user_code_arch_id();
    H::with_phys_frame_mut(code_a_paddr, 12, |buf| {
        buf.fill(0);
        match arch_id {
            1 => buf[..X86_64_PROG_A.len()].copy_from_slice(X86_64_PROG_A),
            2 => write_words_le(buf, AARCH64_PROG_A_WORDS),
            3 => write_words_le(buf, RISCV64_PROG_A_WORDS),
            6 => write_words_le(buf, RISCV32_PROG_A_WORDS),
            9 => write_words_le(buf, LOONGARCH64_PROG_A_WORDS),
            10 => buf[..S390X_PROG_A.len()].copy_from_slice(S390X_PROG_A),
            15 => write_words_le(buf, HEXAGON_PROG_A_WORDS),
            _ => {}
        }
    })?;
    H::with_phys_frame_mut(code_b_paddr, 12, |buf| {
        buf.fill(0);
        match arch_id {
            1 => buf[..X86_64_PROG_B.len()].copy_from_slice(X86_64_PROG_B),
            2 => write_words_le(buf, AARCH64_PROG_B_WORDS),
            3 => write_words_le(buf, RISCV64_PROG_B_WORDS),
            6 => write_words_le(buf, RISCV32_PROG_B_WORDS),
            9 => write_words_le(buf, LOONGARCH64_PROG_B_WORDS),
            10 => buf[..S390X_PROG_B.len()].copy_from_slice(S390X_PROG_B),
            15 => write_words_le(buf, HEXAGON_PROG_B_WORDS),
            _ => {}
        }
    })?;
    H::sync_user_code_frame(code_a_paddr);
    H::sync_user_code_frame(code_b_paddr);
    Ok(())
}

/// 建立獨立使用者根頁表（x86_64 / RISC-V 僅複製高半部 Supervisor 項目，AArch64 TTBR0 全空）
pub fn create_isolated_user_pt<H: ArchHal, A: FrameAllocator>(
    alloc: &mut A,
) -> Result<PhysAddr, VmmError> {
    let user_root = alloc.alloc_frame_4k().ok_or(VmmError::OutOfMemory)?;
    let mode = H::mmu_mode();
    let levels = PageTableWalker::levels_of(mode)?;
    PageTableWalker::init_empty_table_frame::<H>(mode, user_root, levels - 1)?;

    if H::clone_kernel_upper_half_needed() {
        let kernel_root = H::current_kernel_pt_root();
        if kernel_root != 0 {
            let start_off = H::mmu_mode().kernel_upper_half_byte_offset();
            let copy_len = 4096 - start_off;
            let mut upper_half = [0u8; 2048];
            H::with_phys_frame_mut(kernel_root, 12, |kbuf| {
                upper_half[..copy_len].copy_from_slice(&kbuf[start_off..4096]);
            })?;
            H::with_phys_frame_mut(user_root, 12, |ubuf| {
                ubuf[start_off..4096].copy_from_slice(&upper_half[..copy_len]);
            })?;
        }
    }
    Ok(user_root)
}

/// 由 HAL 硬體系統呼叫入口直接觸發之純安全派發函式
#[inline]
fn encode_cap_wire32(raw_cap: u64) -> u64 {
    let cap = CapHandle::from_raw(raw_cap);
    let gen15 = cap.generation() & 0x7FFF;
    let cs4 = (cap.cspace_id() as u32) & 0xF;
    let slot12 = (cap.slot() as u32) & 0xFFF;
    ((gen15 << 16) | (cs4 << 12) | slot12) as u64
}

#[inline]
fn decode_cap_wire32(wire: u64) -> u64 {
    if wire == 0 || (wire & 0xFFFF_FFFF_8000_0000) != 0 {
        return 0;
    }
    let w = wire as u32;
    let gen15 = (w >> 16) & 0x7FFF;
    let cs4 = (w >> 12) & 0xF;
    let slot12 = w & 0xFFF;
    CapHandle::pack(cs4 as u16, slot12 as u16, gen15).raw()
}

fn hardware_syscall_bridge<H: ArchHal>(nr: u64, mut args: [u64; 6]) -> UserSyscallAction {
    let is_cap_wire32 = matches!(H::user_code_arch_id(), 6 | 15);
    let sid = SyscallId::from_raw(nr);
    if is_cap_wire32 {
        match sid {
            Some(
                SyscallId::CapDerive
                | SyscallId::CapRevoke
                | SyscallId::CapInspect
                | SyscallId::VmarUnmap
                | SyscallId::DebugPing,
            ) => args[0] = decode_cap_wire32(args[0]),
            Some(SyscallId::IpcSend | SyscallId::IpcCall) => {
                args[0] = decode_cap_wire32(args[0]);
                if args[4] != 0 {
                    args[4] = decode_cap_wire32(args[4]);
                }
            }
            Some(SyscallId::IpcRecv) => {
                if !(2..=5).contains(&args[1]) {
                    args[0] = decode_cap_wire32(args[0]);
                }
            }
            Some(SyscallId::VmarMap) => {
                args[0] = decode_cap_wire32(args[0]);
                args[1] = decode_cap_wire32(args[1]);
            }
            Some(SyscallId::FaultHandlerBind) => {
                args[0] = decode_cap_wire32(args[0]);
                if args[1] != 0 {
                    args[1] = decode_cap_wire32(args[1]);
                }
            }
            _ => {}
        }
    }

    let mut rt = KERNEL_RUNTIME.lock();
    let before_tid = rt.sched.current_tid();
    let is_exit = matches!(sid, Some(SyscallId::ThreadExit));
    let mut ret = rt.dispatch_syscall::<H>(SyscallFrame { nr, args });
    if is_cap_wire32 && ret > 0 && matches!(sid, Some(SyscallId::CapDerive | SyscallId::VmoCreate)) {
        ret = encode_cap_wire32(ret as u64) as i64;
    }
    let after_tid = rt.sched.current_tid();
    if is_exit {
        UserSyscallAction::Exit(args[0] as i64)
    } else if after_tid != before_tid {
        UserSyscallAction::Yielded(ret)
    } else {
        UserSyscallAction::Resume(ret)
    }
}

#[derive(Copy, Clone, Debug)]
pub struct Step5UserReport {
    pub user_pt_root: PhysAddr,
    pub exit_code: i64,
    pub host_tls: u64,
    pub guest_tls: u64,
    pub isolation_fault_caught: bool,
    pub caught_fault_vaddr: u64,
}

/// 第 5 步開機實戰驗證：真實 User-Mode 降權、多輪硬體 Syscall 往返與越權記憶體保護攔截
#[inline(never)]
pub fn run_step5_usermode_self_test<H: ArchHal, A: FrameAllocator>(
    alloc: &mut A,
) -> Result<Step5UserReport, &'static str> {
    let _serial = BOOT_TEST_MUTEX.lock();
    let mode = H::mmu_mode();
    let user_pt_root =
        create_isolated_user_pt::<H, A>(alloc).map_err(|_| "alloc user_pt_root failed")?;

    let code_a_frame = alloc.alloc_frame_4k().ok_or("alloc code_a failed")?;
    let code_b_frame = alloc.alloc_frame_4k().ok_or("alloc code_b failed")?;
    let stack_frame = alloc.alloc_frame_4k().ok_or("alloc user stack failed")?;
    let sup_secret_frame = alloc.alloc_frame_4k().ok_or("alloc supervisor secret failed")?;

    H::with_phys_frame_mut(stack_frame, 12, |b| b.fill(0)).map_err(|_| "zero user stack")?;
    H::with_phys_frame_mut(sup_secret_frame, 12, |b| b.fill(0xAB))
        .map_err(|_| "fill supervisor secret")?;
    load_arch_payloads::<H>(code_a_frame, code_b_frame).map_err(|_| "load user payloads")?;

    let mut vmos = VmoTable::new();
    let vmo_code_a = vmos
        .create_from_frames(&[code_a_frame])
        .map_err(|_| "vmo code_a")?;
    let vmo_code_b = vmos
        .create_from_frames(&[code_b_frame])
        .map_err(|_| "vmo code_b")?;
    let vmo_stack = vmos
        .create_from_frames(&[stack_frame])
        .map_err(|_| "vmo stack")?;
    let vmo_sup = vmos
        .create_from_frames(&[sup_secret_frame])
        .map_err(|_| "vmo sup")?;

    let mut user_vmar = Vmar::new(USER_SPACE_BASE, USER_SPACE_SIZE, VmarFlags::NONE);
    let user_rx = MapPerms::USER.union(MapPerms::READ).union(MapPerms::EXEC);
    let user_rw = MapPerms::USER.union(MapPerms::READ).union(MapPerms::WRITE);
    let sup_ro = MapPerms::READ; // 無 USER 權限：Ring-3 / EL0 / U-Mode 讀取必觸發硬體 PageFault

    user_vmar
        .map_vmo::<H, A>(
            &vmos,
            vmo_code_a,
            0,
            USER_PROG_A_VADDR,
            PAGE_4K,
            PageGranule::Page4K,
            user_rx,
            user_pt_root,
            mode,
            alloc,
        )
        .map_err(|_| "map user prog A")?;
    user_vmar
        .map_vmo::<H, A>(
            &vmos,
            vmo_code_b,
            0,
            USER_PROG_B_VADDR,
            PAGE_4K,
            PageGranule::Page4K,
            user_rx,
            user_pt_root,
            mode,
            alloc,
        )
        .map_err(|_| "map user prog B")?;
    user_vmar
        .map_vmo::<H, A>(
            &vmos,
            vmo_stack,
            0,
            USER_STACK_VADDR,
            PAGE_4K,
            PageGranule::Page4K,
            user_rw,
            user_pt_root,
            mode,
            alloc,
        )
        .map_err(|_| "map user stack")?;
    user_vmar
        .map_vmo::<H, A>(
            &vmos,
            vmo_sup,
            0,
            SUPERVISOR_ONLY_VADDR,
            PAGE_4K,
            PageGranule::Page4K,
            sup_ro,
            user_pt_root,
            mode,
            alloc,
        )
        .map_err(|_| "map supervisor page")?;

    // 確認頁表實際轉譯已就緒
    if PageTableWalker::translate::<H>(user_pt_root, mode, USER_PROG_A_VADDR)
        .map_err(|_| "translate prog A")?
        .paddr
        != code_a_frame
    {
        return Err("user_pt_root translation mismatch");
    }

    // 初始化獨立 CSpace 0 並鑄造首張 Console DEBUG 能力 (Handle = 0x0000_0001_0000_0000)
    let t0_tid = {
        let mut rt = KERNEL_RUNTIME.lock();
        rt.reset();
        let cap = rt.cspaces[0]
            .mint(CapObject::Console, CapRights::DEBUG)
            .map_err(|_| "mint console cap")?;
        if cap.raw() != 0x0000_0001_0000_0000 {
            return Err("unexpected initial console cap handle");
        }
        let mut arch = ThreadArchState::empty();
        arch.pc = USER_PROG_A_VADDR;
        arch.sp = USER_STACK_TOP;
        arch.pt_root = user_pt_root;
        let tid = rt
            .sched
            .spawn(0, 5, PersonalityKind::LinuxElf, arch)
            .map_err(|_| "spawn user t0")?;
        if rt.sched.schedule_next() != Some(tid) {
            return Err("schedule user t0 failed");
        }
        tid
    };

    H::register_syscall_hook(hardware_syscall_bridge::<H>);

    // 1. 降權進入真實 User-Mode 執行 Program A (3 次硬體系統呼叫往返)
    let outcome_a = H::run_user_mode(USER_PROG_A_VADDR, USER_STACK_TOP, user_pt_root)
        .map_err(|_| "run_user_mode prog A failed")?;

    let exit_code = match outcome_a {
        UserRunOutcome::Exited(code) => code,
        _ => return Err("prog A unexpectedly faulted or yielded in user mode"),
    };

    let (host_tls, guest_tls, t0_exited_ok) = {
        let rt = KERNEL_RUNTIME.lock();
        let tcb = rt.sched.thread(t0_tid).ok_or("missing user t0 tcb")?;
        (
            tcb.arch.host_tls,
            tcb.arch.guest_tls,
            tcb.state == ThreadState::Exited(0x496D),
        )
    };

    if exit_code != 0x496D || !t0_exited_ok || host_tls != 0x7788 || guest_tls != 0x496D {
        return Err("user syscall round-trip state mismatch");
    }

    // 2. 啟動第二條低權限執行緒執行 Program B：驗證越權讀取 Supervisor 頁 0x00c00042 必被硬體攔截
    {
        let mut rt = KERNEL_RUNTIME.lock();
        let mut arch = ThreadArchState::empty();
        arch.pc = USER_PROG_B_VADDR;
        arch.sp = USER_STACK_TOP;
        arch.pt_root = user_pt_root;
        let tid_b = rt
            .sched
            .spawn(1, 5, PersonalityKind::Retro6502, arch)
            .map_err(|_| "spawn rogue t1")?;
        if rt.sched.schedule_next() != Some(tid_b) {
            return Err("schedule rogue t1 failed");
        }
    }

    let outcome_b = H::run_user_mode(USER_PROG_B_VADDR, USER_STACK_TOP, user_pt_root)
        .map_err(|_| "run_user_mode prog B failed")?;

    let (isolation_fault_caught, caught_fault_vaddr) = match outcome_b {
        UserRunOutcome::Faulted {
            reason: TrapReason::PageFault,
            fault_vaddr,
            ..
        } => {
            KERNEL_RUNTIME.lock().sched.exit_current(-14);
            (fault_vaddr == ROGUE_FAULT_TARGET, fault_vaddr)
        }
        _ => return Err("rogue user read was not blocked by MMU"),
    };

    if !isolation_fault_caught {
        return Err("caught fault_vaddr did not match byte-exact 0x00c00042");
    }

    Ok(Step5UserReport {
        user_pt_root,
        exit_code,
        host_tls,
        guest_tls,
        isolation_fault_caught,
        caught_fault_vaddr,
    })
}


pub const USER_PAGER_CLIENT_VADDR: u64 = 0x0000_0000_0040_3000;
pub const USER_PAGER_SERVER_VADDR: u64 = 0x0000_0000_0040_4000;
pub const PAGER_SCRATCH_VADDR: u64 = 0x0000_0000_0050_0000;
pub const ZERO_PAGE_FAULT_VADDR: u64 = 0x0000_0000_0000_0042;
pub const EXPECTED_STEP6C_EXIT: i64 = 0x6502_5BA5;

/// x86_64 Ring-3 Retro Client：綁定 FaultHandlerBind(13) -> 觸發 0x42 零頁斷頁 -> 重入讀回 0xA5 並讀寫 0x0 (0x5B) -> ThreadExit(0x65025BA5)
const X86_64_RETRO_CLIENT: &[u8] = &[
    0xBF, 0x01, 0x00, 0x00, 0x00, // mov edi, 1
    0x48, 0xC1, 0xE7, 0x20,       // shl rdi, 32          (client_fault_ep = 0x1_0000_0000)
    0x31, 0xF6,                   // xor esi, esi         (self thread)
    0xB8, 0x0D, 0x00, 0x00, 0x00, // mov eax, 13          (SyscallId::FaultHandlerBind)
    0xCD, 0x80,                   // int 0x80
    0xBB, 0x02, 0x65, 0x00, 0x00, // mov ebx, 0x6502      (跨斷頁暫存器保存哨兵)
    0xB9, 0x42, 0x00, 0x00, 0x00, // mov ecx, 0x42        (單 Byte 零頁目標 0x0000_0042)
    0x0F, 0xB6, 0x11,             // movzx edx, byte [rcx] -> 首次觸發 #PF，Pager 補頁後重入讀出 0xA5
    0x31, 0xC9,                   // xor ecx, ecx         (rcx = 0x0000_0000)
    0xC6, 0x01, 0x5B,             // mov byte [rcx], 0x5B (直接寫入真實 0x0 零位址)
    0x0F, 0xB6, 0x01,             // movzx eax, byte [rcx] (由 0x0 讀回 0x5B)
    0xC1, 0xE3, 0x10,             // shl ebx, 16
    0xC1, 0xE0, 0x08,             // shl eax, 8
    0x09, 0xC3,                   // or  ebx, eax
    0x09, 0xD3,                   // or  ebx, edx         (ebx = 0x6502_5BA5)
    0x89, 0xDF,                   // mov edi, ebx
    0xB8, 0x02, 0x00, 0x00, 0x00, // mov eax, 2           (SyscallId::ThreadExit)
    0xCD, 0x80,                   // int 0x80
    0xEB, 0xFE,                   // jmp $
];

/// x86_64 Ring-3 User-Mode Pager：IpcRecv(8) -> VmoCreate(10) -> VmarMap(11) 寫入 0xA5 -> VmarMap(11) Client 0x0 -> VmarUnmap(12) -> IpcCall(9)
const X86_64_USER_PAGER: &[u8] = &[
    0x49, 0xBF, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, // movabs r15, 0x1_0001_0000 (pager_ep_cap)
    0x4C, 0x89, 0xFF,             // mov rdi, r15
    0xBE, 0x01, 0x00, 0x00, 0x00, // mov esi, 1           (mode_sel=1: 回傳單 Byte fault_vaddr)
    0xB8, 0x08, 0x00, 0x00, 0x00, // mov eax, 8           (SyscallId::IpcRecv)
    0xCD, 0x80,                   // int 0x80
    0x49, 0x89, 0xC4,             // mov r12, rax         (r12 = fault_vaddr = 0x42)
    0xBF, 0x01, 0x00, 0x00, 0x00, // mov edi, 1           (1 頁 4KB VMO)
    0x31, 0xF6,                   // xor esi, esi
    0xB8, 0x0A, 0x00, 0x00, 0x00, // mov eax, 10          (SyscallId::VmoCreate)
    0xCD, 0x80,                   // int 0x80
    0x49, 0x89, 0xC5,             // mov r13, rax         (r13 = vmo_cap)
    0x49, 0x8D, 0x7F, 0x01,       // lea rdi, [r15 + 1]   (pager_own_vmar_cap)
    0x4C, 0x89, 0xEE,             // mov rsi, r13
    0xBA, 0x00, 0x00, 0x50, 0x00, // mov edx, 0x00500000
    0x41, 0xBA, 0x00, 0x10, 0x00, 0x00, // mov r10d, 0x1000
    0x41, 0xB8, 0x03, 0x00, 0x00, 0x00, // mov r8d, 3     (READ | WRITE)
    0x45, 0x31, 0xC9,             // xor r9d, r9d
    0xB8, 0x0B, 0x00, 0x00, 0x00, // mov eax, 11          (SyscallId::VmarMap)
    0xCD, 0x80,                   // int 0x80
    0x44, 0x89, 0xE0,             // mov eax, r12d
    0x25, 0xFF, 0x0F, 0x00, 0x00, // and eax, 0x0fff
    0x05, 0x00, 0x00, 0x50, 0x00, // add eax, 0x00500000
    0xC6, 0x00, 0xA5,             // mov byte [rax], 0xA5 (精準寫入單 Byte 斷頁偏移)
    0x49, 0x8D, 0x7F, 0x02,       // lea rdi, [r15 + 2]   (client_retro_vmar_cap: ALLOW_ZERO_PAGE)
    0x4C, 0x89, 0xEE,             // mov rsi, r13
    0x4C, 0x89, 0xE2,             // mov rdx, r12
    0x48, 0x81, 0xE2, 0x00, 0xF0, 0xFF, 0xFF, // and rdx, -4096 (fault_page = 0x0)
    0x41, 0xBA, 0x00, 0x10, 0x00, 0x00, // mov r10d, 0x1000
    0x41, 0xB8, 0x03, 0x00, 0x00, 0x00, // mov r8d, 3
    0x45, 0x31, 0xC9,             // xor r9d, r9d
    0xB8, 0x0B, 0x00, 0x00, 0x00, // mov eax, 11          (SyscallId::VmarMap)
    0xCD, 0x80,                   // int 0x80
    0x49, 0x8D, 0x7F, 0x01,       // lea rdi, [r15 + 1]
    0xBE, 0x00, 0x00, 0x50, 0x00, // mov esi, 0x00500000
    0xB8, 0x0C, 0x00, 0x00, 0x00, // mov eax, 12          (SyscallId::VmarUnmap)
    0xCD, 0x80,                   // int 0x80
    0x4C, 0x89, 0xFF,             // mov rdi, r15
    0x31, 0xF6,                   // xor esi, esi         (status = 0 -> 喚醒 Client)
    0x31, 0xD2,                   // xor edx, edx         (arg2 = 0)
    0x45, 0x31, 0xD2,             // xor r10d, r10d       (arg3 = 0)
    0x45, 0x31, 0xC0,             // xor r8d, r8d         (arg4 = attached_cap = 0)
    0x45, 0x31, 0xC9,             // xor r9d, r9d         (arg5 = cap_mask = 0)
    0xB8, 0x09, 0x00, 0x00, 0x00, // mov eax, 9           (SyscallId::IpcCall / ReplyRecv)
    0xCD, 0x80,                   // int 0x80
    0x48, 0x89, 0xC7,             // mov rdi, rax         (Fail-fast: 若未阻塞則帶錯誤碼退出)
    0xB8, 0x02, 0x00, 0x00, 0x00, // mov eax, 2           (SyscallId::ThreadExit)
    0xCD, 0x80,                   // int 0x80
    0xEB, 0xFE,                   // jmp $
];

/// AArch64 EL0 Retro Client
const AARCH64_RETRO_CLIENT_WORDS: &[u32] = &[
    0xD2C0_0020, // movz x0, #0x1, lsl #32    (client_fault_ep = 0x1_0000_0000)
    0xD280_0001, // movz x1, #0
    0xD280_01A8, // movz x8, #13              (SyscallId::FaultHandlerBind)
    0xD400_0001, // svc  #0
    0xD28C_A053, // movz x19, #0x6502         (跨斷頁哨兵暫存器)
    0xD280_0854, // movz x20, #0x42           (單 Byte 零頁位址 0x0000_0042)
    0x3940_0295, // ldrb w21, [x20]           -> 首次觸發 EL0 Data Abort，補頁重入讀出 0xA5
    0xD280_0016, // movz x22, #0              (x22 = 0x0000_0000)
    0xD280_0B77, // movz x23, #0x5b
    0x3900_02D7, // strb w23, [x22]           (寫入真實 0x0 零位址)
    0x3940_02D8, // ldrb w24, [x22]           (由 0x0 讀回 0x5B)
    0xAA18_22A0, // orr  x0, x21, x24, lsl #8
    0xAA13_4000, // orr  x0, x0, x19, lsl #16 (x0 = 0x6502_5BA5)
    0xD280_0048, // movz x8, #2               (SyscallId::ThreadExit)
    0xD400_0001, // svc  #0
    0x1400_0000, // b    .
];

/// AArch64 EL0 User-Mode Pager
const AARCH64_USER_PAGER_WORDS: &[u32] = &[
    0xD2A0_0033, // movz x19, #0x1, lsl #16
    0xF2C0_0033, // movk x19, #0x1, lsl #32   (x19 = pager_ep_cap = 0x1_0001_0000)
    0xAA13_03E0, // mov  x0, x19
    0xD280_0021, // movz x1, #1               (mode_sel=1)
    0xD280_0108, // movz x8, #8               (SyscallId::IpcRecv)
    0xD400_0001, // svc  #0
    0xAA00_03F4, // mov  x20, x0              (x20 = fault_vaddr = 0x42)
    0xD340_2E95, // ubfx x21, x20, #0, #12    (x21 = byte_offset = 0x42)
    0xCB15_0296, // sub  x22, x20, x21        (x22 = fault_page  = 0x0)
    0xD280_0020, // movz x0, #1
    0xD280_0001, // movz x1, #0
    0xD280_0148, // movz x8, #10              (SyscallId::VmoCreate)
    0xD400_0001, // svc  #0
    0xAA00_03F7, // mov  x23, x0              (x23 = vmo_cap)
    0xD2A0_0A18, // movz x24, #0x50, lsl #16  (x24 = 0x0050_0000)
    0x9100_0660, // add  x0, x19, #1          (pager_own_vmar_cap)
    0xAA17_03E1, // mov  x1, x23
    0xAA18_03E2, // mov  x2, x24
    0xD282_0003, // movz x3, #0x1000
    0xD280_0064, // movz x4, #3               (READ | WRITE)
    0xD280_0005, // movz x5, #0
    0xD280_0168, // movz x8, #11              (SyscallId::VmarMap)
    0xD400_0001, // svc  #0
    0x8B15_0309, // add  x9, x24, x21         (x9 = 0x0050_0042)
    0xD280_14AA, // movz x10, #0xa5
    0x3900_012A, // strb w10, [x9]            (寫入 0xA5)
    0x9100_0A60, // add  x0, x19, #2          (client_retro_vmar_cap: ALLOW_ZERO_PAGE)
    0xAA17_03E1, // mov  x1, x23
    0xAA16_03E2, // mov  x2, x22              (0x0000_0000)
    0xD282_0003, // movz x3, #0x1000
    0xD280_0064, // movz x4, #3
    0xD280_0005, // movz x5, #0
    0xD280_0168, // movz x8, #11              (SyscallId::VmarMap)
    0xD400_0001, // svc  #0
    0x9100_0660, // add  x0, x19, #1
    0xAA18_03E1, // mov  x1, x24
    0xD280_0188, // movz x8, #12              (SyscallId::VmarUnmap)
    0xD400_0001, // svc  #0
    0xAA13_03E0, // mov  x0, x19
    0xD280_0001, // movz x1, #0
    0xD280_0002, // movz x2, #0               (arg2 = 0)
    0xD280_0003, // movz x3, #0               (arg3 = 0)
    0xD280_0004, // movz x4, #0               (arg4 = attached_cap = 0)
    0xD280_0005, // movz x5, #0               (arg5 = cap_mask = 0)
    0xD280_0128, // movz x8, #9               (SyscallId::IpcCall / ReplyRecv)
    0xD400_0001, // svc  #0
    0xD280_0048, // movz x8, #2               (Fail-fast: SyscallId::ThreadExit)
    0xD400_0001, // svc  #0
    0x1400_0000, // b    .
];

/// RISC-V 64 U-Mode Retro Client
const RISCV64_RETRO_CLIENT_WORDS: &[u32] = &[
    0x0010_0513, // addi a0, zero, 1
    0x0205_1513, // slli a0, a0, 32           (client_fault_ep = 0x1_0000_0000)
    0x0000_0593, // addi a1, zero, 0
    0x00D0_0893, // addi a7, zero, 13         (SyscallId::FaultHandlerBind)
    0x0000_0073, // ecall
    0x0000_6437, // lui  s0, 0x6
    0x5024_0413, // addi s0, s0, 0x502        (s0 = 0x6502 哨兵)
    0x0420_0493, // addi s1, zero, 0x42       (s1 = 0x0000_0042)
    0x0004_C903, // lbu  s2, 0(s1)            -> 首次觸發 U-Mode Load Page Fault，補頁重入讀出 0xA5
    0x05B0_0293, // addi t0, zero, 0x5b
    0x0050_0023, // sb   t0, 0(zero)          (寫入真實 0x0 零位址)
    0x0000_4983, // lbu  s3, 0(zero)          (由 0x0 讀回 0x5B)
    0x0104_1413, // slli s0, s0, 16
    0x0089_9993, // slli s3, s3, 8
    0x0134_6533, // or   a0, s0, s3
    0x0125_6533, // or   a0, a0, s2           (a0 = 0x6502_5BA5)
    0x0020_0893, // addi a7, zero, 2          (SyscallId::ThreadExit)
    0x0000_0073, // ecall
    0x0000_006F, // j    .
];

/// RISC-V 64 U-Mode Pager
const RISCV64_USER_PAGER_WORDS: &[u32] = &[
    0x0010_0413, // addi s0, zero, 1
    0x0104_1413, // slli s0, s0, 16
    0x0010_0293, // addi t0, zero, 1
    0x0202_9293, // slli t0, t0, 32
    0x0054_6433, // or   s0, s0, t0           (s0 = pager_ep_cap = 0x1_0001_0000)
    0x0004_0513, // addi a0, s0, 0
    0x0010_0593, // addi a1, zero, 1          (mode_sel=1)
    0x0080_0893, // addi a7, zero, 8          (SyscallId::IpcRecv)
    0x0000_0073, // ecall
    0x00C5_5493, // srli s1, a0, 12
    0x00C4_9493, // slli s1, s1, 12           (s1 = fault_page = 0x0)
    0x4095_0933, // sub  s2, a0, s1           (s2 = byte_offset = 0x42)
    0x0010_0513, // addi a0, zero, 1
    0x0000_0593, // addi a1, zero, 0
    0x00A0_0893, // addi a7, zero, 10         (SyscallId::VmoCreate)
    0x0000_0073, // ecall
    0x0005_0993, // addi s3, a0, 0            (s3 = vmo_cap)
    0x0050_0A37, // lui  s4, 0x500            (s4 = 0x0050_0000)
    0x0014_0513, // addi a0, s0, 1            (pager_own_vmar_cap)
    0x0009_8593, // addi a1, s3, 0
    0x000A_0613, // addi a2, s4, 0
    0x0000_16B7, // lui  a3, 0x1              (0x1000)
    0x0030_0713, // addi a4, zero, 3          (READ | WRITE)
    0x0000_0793, // addi a5, zero, 0
    0x00B0_0893, // addi a7, zero, 11         (SyscallId::VmarMap)
    0x0000_0073, // ecall
    0x012A_02B3, // add  t0, s4, s2           (t0 = 0x0050_0042)
    0x0A50_0313, // addi t1, zero, 0xa5
    0x0062_8023, // sb   t1, 0(t0)            (寫入 0xA5)
    0x0024_0513, // addi a0, s0, 2            (client_retro_vmar_cap: ALLOW_ZERO_PAGE)
    0x0009_8593, // addi a1, s3, 0
    0x0004_8613, // addi a2, s1, 0            (0x0000_0000)
    0x0000_16B7, // lui  a3, 0x1
    0x0030_0713, // addi a4, zero, 3
    0x0000_0793, // addi a5, zero, 0
    0x00B0_0893, // addi a7, zero, 11         (SyscallId::VmarMap)
    0x0000_0073, // ecall
    0x0014_0513, // addi a0, s0, 1
    0x000A_0593, // addi a1, s4, 0
    0x00C0_0893, // addi a7, zero, 12         (SyscallId::VmarUnmap)
    0x0000_0073, // ecall
    0x0004_0513, // addi a0, s0, 0
    0x0000_0593, // addi a1, zero, 0
    0x0000_0613, // addi a2, zero, 0          (arg2 = 0)
    0x0000_0693, // addi a3, zero, 0          (arg3 = 0)
    0x0000_0713, // addi a4, zero, 0          (arg4 = attached_cap = 0)
    0x0000_0793, // addi a5, zero, 0          (arg5 = cap_mask = 0)
    0x0090_0893, // addi a7, zero, 9          (SyscallId::IpcCall / ReplyRecv)
    0x0000_0073, // ecall
    0x0020_0893, // addi a7, zero, 2          (Fail-fast: SyscallId::ThreadExit)
    0x0000_0073, // ecall
    0x0000_006F, // j    .
];

fn load_step6c_payloads<H: ArchHal>(
    client_code_paddr: PhysAddr,
    pager_code_paddr: PhysAddr,
) -> Result<(), VmmError> {
    let arch_id = H::user_code_arch_id();
    H::with_phys_frame_mut(client_code_paddr, 12, |buf| {
        buf.fill(0);
        match arch_id {
            1 => buf[..X86_64_RETRO_CLIENT.len()].copy_from_slice(X86_64_RETRO_CLIENT),
            2 => write_words_le(buf, AARCH64_RETRO_CLIENT_WORDS),
            3 => write_words_le(buf, RISCV64_RETRO_CLIENT_WORDS),
            6 => write_words_le(buf, RISCV32_RETRO_CLIENT_WORDS),
            9 => write_words_le(buf, LOONGARCH64_RETRO_CLIENT_WORDS),
            10 => buf[..S390X_RETRO_CLIENT.len()].copy_from_slice(S390X_RETRO_CLIENT),
            15 => write_words_le(buf, HEXAGON_RETRO_CLIENT_WORDS),
            _ => {}
        }
    })?;
    H::with_phys_frame_mut(pager_code_paddr, 12, |buf| {
        buf.fill(0);
        match arch_id {
            1 => buf[..X86_64_USER_PAGER.len()].copy_from_slice(X86_64_USER_PAGER),
            2 => write_words_le(buf, AARCH64_USER_PAGER_WORDS),
            3 => write_words_le(buf, RISCV64_USER_PAGER_WORDS),
            6 => write_words_le(buf, RISCV32_USER_PAGER_WORDS),
            9 => write_words_le(buf, LOONGARCH64_USER_PAGER_WORDS),
            10 => buf[..S390X_USER_PAGER.len()].copy_from_slice(S390X_USER_PAGER),
            15 => write_words_le(buf, HEXAGON_USER_PAGER_WORDS),
            _ => {}
        }
    })?;
    H::sync_user_code_frame(client_code_paddr);
    H::sync_user_code_frame(pager_code_paddr);
    Ok(())
}

#[derive(Copy, Clone, Debug)]
pub struct Step6PagerReport {
    pub faults_handled: u32,
    pub fault_vaddr: u64,
    pub zero_page_paddr: PhysAddr,
    pub client_exit_code: i64,
    pub scratch_unmapped: bool,
    pub pager_parked: bool,
}

/// 第 6C 步開機實戰驗證：真實雙 User-Mode 執行緒（Retro Client + Pager）單 Byte 零頁按需映射與原指令重入
#[inline(never)]
pub fn run_step6c_pager_self_test<H: ArchHal, A: FrameAllocator>(
    alloc: &mut A,
) -> Result<Step6PagerReport, &'static str> {
    let _serial = BOOT_TEST_MUTEX.lock();
    let mode = H::mmu_mode();
    let client_pt_root =
        create_isolated_user_pt::<H, A>(alloc).map_err(|_| "alloc client_pt_root failed")?;
    let pager_pt_root =
        create_isolated_user_pt::<H, A>(alloc).map_err(|_| "alloc pager_pt_root failed")?;

    let client_code_frame = alloc.alloc_frame_4k().ok_or("alloc client_code failed")?;
    let client_stack_frame = alloc.alloc_frame_4k().ok_or("alloc client_stack failed")?;
    let pager_code_frame = alloc.alloc_frame_4k().ok_or("alloc pager_code failed")?;
    let pager_stack_frame = alloc.alloc_frame_4k().ok_or("alloc pager_stack failed")?;

    H::with_phys_frame_mut(client_stack_frame, 12, |b| b.fill(0))
        .map_err(|_| "zero client stack")?;
    H::with_phys_frame_mut(pager_stack_frame, 12, |b| b.fill(0))
        .map_err(|_| "zero pager stack")?;
    load_step6c_payloads::<H>(client_code_frame, pager_code_frame)
        .map_err(|_| "load step6c payloads")?;

    let (client_tid, pager_tid) = {
        let mut rt = KERNEL_RUNTIME.lock();
        rt.reset();
        if rt.frame_pool.seed_from(alloc, 12) < 8 {
            return Err("seed runtime frame_pool failed");
        }

        let ep_id = rt.sched.create_endpoint().map_err(|_| "create fault ep")?;

        // CSpace 0 (Client): Slot 0 = client_fault_ep (0x1_0000_0000)
        let c_ep = rt.cspaces[0]
            .mint(CapObject::Endpoint { ep_id }, CapRights::SEND)
            .map_err(|_| "mint client_fault_ep")?;
        if c_ep.raw() != 0x0000_0001_0000_0000 {
            return Err("unexpected client_fault_ep handle");
        }

        // CSpace 1 (Pager): Slot 0 = pager_ep, Slot 1 = pager_own_vmar, Slot 2 = client_retro_vmar
        let p_ep = rt.cspaces[1]
            .mint(
                CapObject::Endpoint { ep_id },
                CapRights::RECV.union(CapRights::SEND),
            )
            .map_err(|_| "mint pager_ep")?;
        let p_vmar = rt
            .register_vmar(
                1,
                1,
                USER_SPACE_BASE,
                USER_SPACE_SIZE,
                VmarFlags::NONE,
                pager_pt_root,
                CapRights::MAP,
            )
            .map_err(|_| "register pager vmar")?;
        let c_vmar = rt
            .register_vmar(
                0,
                1,
                USER_SPACE_BASE,
                USER_SPACE_SIZE,
                VmarFlags::ALLOW_ZERO_PAGE,
                client_pt_root,
                CapRights::MAP,
            )
            .map_err(|_| "register client retro vmar")?;

        if p_ep.raw() != 0x0000_0001_0001_0000
            || p_vmar.raw() != 0x0000_0001_0001_0001
            || c_vmar.raw() != 0x0000_0001_0001_0002
        {
            return Err("unexpected pager capability handle layout");
        }

        let vmo_c_code = rt
            .vmos
            .create_from_frames(&[client_code_frame])
            .map_err(|_| "vmo client code")?;
        let vmo_c_stack = rt
            .vmos
            .create_from_frames(&[client_stack_frame])
            .map_err(|_| "vmo client stack")?;
        let vmo_p_code = rt
            .vmos
            .create_from_frames(&[pager_code_frame])
            .map_err(|_| "vmo pager code")?;
        let vmo_p_stack = rt
            .vmos
            .create_from_frames(&[pager_stack_frame])
            .map_err(|_| "vmo pager stack")?;

        let user_rx = MapPerms::USER.union(MapPerms::READ).union(MapPerms::EXEC);
        let user_rw = MapPerms::USER.union(MapPerms::READ).union(MapPerms::WRITE);

        // 映射 Client 程式碼與堆疊（故意保留 0x0000_0000 零頁未映射，交由 User-Mode Pager 按需補頁）
        let KernelRuntime {
            ref vmos,
            ref mut vmars,
            ..
        } = *rt;

        vmars[0]
            .vmar
            .map_vmo::<H, A>(
                vmos,
                vmo_c_code,
                0,
                USER_PAGER_CLIENT_VADDR,
                PAGE_4K,
                PageGranule::Page4K,
                user_rx,
                client_pt_root,
                mode,
                alloc,
            )
            .map_err(|_| "map client code")?;
        vmars[0]
            .vmar
            .map_vmo::<H, A>(
                vmos,
                vmo_c_stack,
                0,
                USER_STACK_VADDR,
                PAGE_4K,
                PageGranule::Page4K,
                user_rw,
                client_pt_root,
                mode,
                alloc,
            )
            .map_err(|_| "map client stack")?;

        vmars[1]
            .vmar
            .map_vmo::<H, A>(
                vmos,
                vmo_p_code,
                0,
                USER_PAGER_SERVER_VADDR,
                PAGE_4K,
                PageGranule::Page4K,
                user_rx,
                pager_pt_root,
                mode,
                alloc,
            )
            .map_err(|_| "map pager code")?;
        vmars[1]
            .vmar
            .map_vmo::<H, A>(
                vmos,
                vmo_p_stack,
                0,
                USER_STACK_VADDR,
                PAGE_4K,
                PageGranule::Page4K,
                user_rw,
                pager_pt_root,
                mode,
                alloc,
            )
            .map_err(|_| "map pager stack")?;

        let c_arch =
            ThreadArchState::with_entry(USER_PAGER_CLIENT_VADDR, USER_STACK_TOP, client_pt_root);
        let p_arch =
            ThreadArchState::with_entry(USER_PAGER_SERVER_VADDR, USER_STACK_TOP, pager_pt_root);

        let c_tid = rt
            .sched
            .spawn(0, 5, PersonalityKind::Retro6502, c_arch)
            .map_err(|_| "spawn retro client")?;
        let p_tid = rt
            .sched
            .spawn(1, 5, PersonalityKind::MicrokernelNative, p_arch)
            .map_err(|_| "spawn user pager")?;
        if rt.sched.schedule_next() != Some(c_tid) {
            return Err("initial schedule client failed");
        }
        (c_tid, p_tid)
    };

    H::register_syscall_hook(hardware_syscall_bridge::<H>);

    let mut faults_handled = 0u32;
    let mut observed_fault_vaddr = 0u64;
    let mut client_exit: Option<i64> = None;

    for _ in 0..16 {
        let (cur_tid, mut ctx, pt_root) = {
            let mut rt = KERNEL_RUNTIME.lock();
            if let Some(t) = rt.sched.thread(client_tid) {
                if let ThreadState::Exited(code) = t.state {
                    client_exit = Some(code);
                    break;
                }
            }
            let tid = match rt.sched.current_tid() {
                Some(t) => t,
                None => match rt.sched.schedule_next() {
                    Some(t) => t,
                    None => break,
                },
            };
            let tcb = rt.sched.thread(tid).ok_or("missing active tcb")?;
            (tid, tcb.arch.regs, tcb.arch.pt_root)
        };

        let outcome = H::run_user_context(&mut ctx, pt_root)
            .map_err(|_| "run_user_context failed in step6c")?;

        let mut rt = KERNEL_RUNTIME.lock();
        if let Some(tcb) = rt.sched.thread_mut(cur_tid) {
            tcb.arch.regs = ctx;
            tcb.arch.pc = ctx.pc;
            tcb.arch.sp = ctx.sp;
        }

        match outcome {
            UserRunOutcome::Yielded | UserRunOutcome::Preempted => {}
            UserRunOutcome::Exited(code) => {
                if cur_tid == client_tid {
                    client_exit = Some(code);
                    break;
                }
                return Err("user pager unexpectedly exited instead of parking in ReplyRecv");
            }
            UserRunOutcome::Faulted {
                reason: TrapReason::PageFault,
                access,
                fault_vaddr,
                ip,
            } => {
                let access_code = match access {
                    abi::FaultAccessKind::Read => 1,
                    abi::FaultAccessKind::Write => 2,
                    abi::FaultAccessKind::Execute => 4,
                    abi::FaultAccessKind::Unknown => 0,
                };
                faults_handled += 1;
                observed_fault_vaddr = fault_vaddr;
                if !rt.handle_user_page_fault(fault_vaddr, ip, access_code) {
                    return Err("user fault had no bound pager endpoint");
                }
            }
            UserRunOutcome::Faulted { .. } => {
                return Err("unexpected non-page-fault in step6c");
            }
        }
    }

    let exit_code = client_exit.ok_or("retro client did not finish")?;
    if exit_code != EXPECTED_STEP6C_EXIT || faults_handled != 1 || observed_fault_vaddr != ZERO_PAGE_FAULT_VADDR {
        return Err("step6c exit code or fault_vaddr mismatch");
    }

    let zero_tr = PageTableWalker::translate::<H>(client_pt_root, mode, ZERO_PAGE_FAULT_VADDR)
        .map_err(|_| "zero page not mapped in client_pt_root")?;
    let scratch_unmapped =
        PageTableWalker::translate::<H>(pager_pt_root, mode, PAGER_SCRATCH_VADDR).is_err();

    if H::user_code_arch_id() != 0 {
        let zero_frame = zero_tr.paddr & !(PAGE_4K - 1);
        let (b0, b42) = H::with_phys_frame_mut(zero_frame, 12, |buf| (buf[0x0], buf[0x42]))
            .map_err(|_| "inspect mapped zero frame failed")?;
        if b0 != 0x5B || b42 != 0xA5 {
            return Err("zero page physical RAM contents mismatch");
        }
    }

    let pager_parked = {
        let rt = KERNEL_RUNTIME.lock();
        matches!(
            rt.sched.thread(pager_tid).map(|t| t.state),
            Some(ThreadState::BlockedIpcRecv(_))
        )
    };

    if !scratch_unmapped || !pager_parked {
        return Err("pager scratch cleanup or ReplyRecv state mismatch");
    }

    Ok(Step6PagerReport {
        faults_handled,
        fault_vaddr: observed_fault_vaddr,
        zero_page_paddr: zero_tr.paddr & !(PAGE_4K - 1),
        client_exit_code: exit_code,
        scratch_unmapped,
        pager_parked,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use kernel_hal::MockHal;

    struct BumpAlloc(PhysAddr);
    impl FrameAllocator for BumpAlloc {
        fn alloc_frame_4k(&mut self) -> Option<PhysAddr> {
            let p = self.0;
            self.0 += PAGE_4K;
            Some(p)
        }
        fn free_frame_4k(&mut self, _paddr: PhysAddr) {}
    }

    #[test]
    fn verify_step5_usermode_roundtrip_dual_tls_and_mmu_isolation() {
        let mut alloc = BumpAlloc(0x0080_0000);
        let rep = run_step5_usermode_self_test::<MockHal, _>(&mut alloc)
            .expect("Step 5 user-mode self-test failed");
        assert_eq!(rep.exit_code, 0x496D);
        assert_eq!(rep.host_tls, 0x7788);
        assert_eq!(rep.guest_tls, 0x496D);
        assert!(rep.isolation_fault_caught);
        assert_eq!(rep.caught_fault_vaddr, 0x00C0_0042);
    }

    #[test]
    fn verify_step6c_dual_thread_user_pager_zero_page() {
        let mut alloc = BumpAlloc(0x00B0_0000);
        let rep = run_step6c_pager_self_test::<MockHal, _>(&mut alloc)
            .expect("Step 6C dual-thread user pager test failed");
        assert_eq!(rep.faults_handled, 1);
        assert_eq!(rep.fault_vaddr, 0x0000_0042);
        assert_eq!(rep.client_exit_code, 0x6502_5BA5);
        assert!(rep.scratch_unmapped);
        assert!(rep.pager_parked);
    }

    #[test]
    fn verify_step6b_user_context_fault_resume() {
        let _serial = BOOT_TEST_MUTEX.lock();
        let mut alloc = BumpAlloc(0x0090_0000);
        let pt_root = create_isolated_user_pt::<MockHal, _>(&mut alloc).unwrap();

        {
            let mut rt = KERNEL_RUNTIME.lock();
            rt.reset();
            let arch = ThreadArchState::with_entry(0x0040_2000, USER_STACK_TOP, pt_root);
            let tid = rt.sched.spawn(0, 5, PersonalityKind::Retro6502, arch).unwrap();
            assert_eq!(rt.sched.schedule_next(), Some(tid));
        }
        MockHal::register_syscall_hook(hardware_syscall_bridge::<MockHal>);

        let mut ctx = kernel_hal::UserContext::new_entry(0x0040_2000, USER_STACK_TOP);
        // 首次執行：於 0x0040_2008 觸發單 Byte 零頁斷頁 0x42，且暫存器快照已完整封存
        let first = MockHal::run_user_context(&mut ctx, pt_root).unwrap();
        assert!(matches!(
            first,
            UserRunOutcome::Faulted {
                reason: TrapReason::PageFault,
                fault_vaddr: 0x42,
                ip: 0x0040_2008,
                ..
            }
        ));
        assert_eq!(ctx.pc, 0x0040_2008);
        assert_eq!(ctx.gpr[2], 0xCAFE_1234_5678_9ABC);

        // 模擬 Pager 補頁完成後直接以原 UserContext 重入：由 0x0040_2008 繼續執行並正常退出
        let second = MockHal::run_user_context(&mut ctx, pt_root).unwrap();
        assert_eq!(second, UserRunOutcome::Exited(0x6B00));
    }
}
