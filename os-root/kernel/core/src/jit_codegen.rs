// kernel/core/src/jit_codegen.rs
// 100% 零 unsafe：繼承自 kernel/core 頂層 #![forbid(unsafe_code)]

use crate::crypto::zeroize_bytes;
use crate::jit_ir::{
    BlockExitReason, FenceKind, GuestIsa, HostMemoryModel, IrBlock, IrOp, IrReg, JitError,
    SmcTranslationCache, TranslationBlockMeta, translate_guest_block,
};
use crate::vmm::{
    FrameAllocator, MapPerms, PageGranule, PageTableWalker, Vmar, VmoId, VmoTable, VmmError,
    PAGE_4K,
};
use kernel_hal::sync::SpinLock;
use kernel_hal::{ArchHal, PhysAddr, UserContext};

pub const JIT_SLOT_STRIDE: usize = 1024;
pub const SLOTS_PER_PAGE: usize = (PAGE_4K as usize) / JIT_SLOT_STRIDE; // 每頁 4 個 1KB 槽位
pub const MAX_JIT_CODE_PAGES: usize = 32;
pub const MAX_JIT_SLOTS: usize = SLOTS_PER_PAGE * MAX_JIT_CODE_PAGES;

/// GuestCpuState 固定 #[repr(C)] 欄位偏移（與 jit_ir::GuestCpuState 96-Byte 版面嚴格對齊）
const OFF_PC: u32 = 64;
const OFF_FLAGS: u32 = 72;
const OFF_RETIRED: u32 = 80;
const OFF_FENCES: u32 = 88;

/// 全域共用 W^X JIT 原生代碼快取管理器（約 1.1 KiB .bss，零大結構體堆疊分配）
pub static JIT_CODE_CACHE: SpinLock<WxJitCodeCache> = SpinLock::new(WxJitCodeCache::new());

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum JitCodegenError {
    UnsupportedHostArch,
    CodeBufferOverflow,
    WxViolation,
    ArenaNotInitialized,
    InvalidArenaConfig,
    CodeCacheFull,
    AliasMismatch,
    Ir(JitError),
    Vmm(VmmError),
}

impl From<JitError> for JitCodegenError {
    fn from(e: JitError) -> Self {
        Self::Ir(e)
    }
}

impl From<VmmError> for JitCodegenError {
    fn from(e: VmmError) -> Self {
        Self::Vmm(e)
    }
}

/// 原生機器碼生成目標架構
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum JitTargetArch {
    X86_64,
    Aarch64,
    Riscv64,
    Riscv32,
    LoongArch64,
    S390x,
    Hexagon,
}

impl JitTargetArch {
    pub fn from_hal<H: ArchHal>() -> Option<Self> {
        match H::user_code_arch_id() {
            1 => Some(Self::X86_64),
            2 => Some(Self::Aarch64),
            3 => Some(Self::Riscv64),
            6 => Some(Self::Riscv32),
            9 => Some(Self::LoongArch64),
            10 => Some(Self::S390x),
            15 => Some(Self::Hexagon),
            _ => None,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
            Self::Riscv64 => "riscv64",
            Self::Riscv32 => "riscv32",
            Self::LoongArch64 => "loongarch64",
            Self::S390x => "s390x",
            Self::Hexagon => "hexagon",
        }
    }

    pub const fn memory_model(self) -> HostMemoryModel {
        match self {
            Self::X86_64 | Self::S390x => HostMemoryModel::StrongTso,
            Self::Aarch64 | Self::Riscv64 | Self::Riscv32 | Self::LoongArch64 | Self::Hexagon => HostMemoryModel::WeaklyOrdered,
        }
    }
}

/// 編譯區塊結尾模式
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum JitEpilogueKind {
    /// 以原生 `ret` 返回 User-Mode 調度迴圈（回傳值 = BlockExitReason 編號）
    ReturnToDispatcher,
    /// 直接觸發微核心 `SyscallId::ThreadExit (2)` 帶回 `(reason << 32) | next_pc`
    SyscallExit,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CompiledNativeInfo {
    pub arch: JitTargetArch,
    pub native_len: usize,
    pub fences_emitted: u16,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CompiledTbHandle {
    pub arch: JitTargetArch,
    pub exec_entry_vaddr: u64,
    pub slot_index: usize,
    pub native_len: usize,
    pub fences_emitted: u16,
    pub meta: TranslationBlockMeta,
}

#[inline]
const fn reason_to_u32(reason: BlockExitReason) -> u32 {
    match reason {
        BlockExitReason::StepLimit => 0,
        BlockExitReason::GuestReturn => 1,
        BlockExitReason::GuestTrap => 2,
    }
}

#[inline]
pub const fn pack_jit_exit_tag(reason: BlockExitReason, next_pc: u64) -> u64 {
    ((reason_to_u32(reason) as u64) << 32) | (next_pc & 0xFFFF_FFFF)
}

/// 依目標架構設定 UserContext 進入 JIT 原生區塊所需之基底指標暫存器 (`state_vaddr`, `guest_mem_vaddr`)
pub fn prepare_jit_user_context(
    arch_id: u8,
    entry_pc: u64,
    user_sp: u64,
    state_vaddr: u64,
    guest_mem_vaddr: u64,
) -> UserContext {
    let mut ctx = UserContext::new_entry(entry_pc, user_sp);
    match arch_id {
        1 => {
            // x86_64 SysV64: rdi (gpr[5]) = state_ptr, rsi (gpr[4]) = guest_mem_base
            ctx.gpr[5] = state_vaddr;
            ctx.gpr[4] = guest_mem_vaddr;
        }
        2 => {
            // AArch64 AAPCS64: x0 (gpr[0]) = state_ptr, x1 (gpr[1]) = guest_mem_base
            ctx.gpr[0] = state_vaddr;
            ctx.gpr[1] = guest_mem_vaddr;
        }
        3 | 6 => {
            // RISC-V LP64/ILP32: a0/x10 (gpr[10]) = state_ptr, a1/x11 (gpr[11]) = guest_mem_base
            ctx.gpr[10] = state_vaddr;
            ctx.gpr[11] = guest_mem_vaddr;
        }
        9 => {
            // LoongArch64 LP64: $a0/$r4 (gpr[4]) = state_ptr, $a1/$r5 (gpr[5]) = guest_mem_base
            ctx.gpr[4] = state_vaddr;
            ctx.gpr[5] = guest_mem_vaddr;
        }
        10 => {
            // s390x ELF64 ABI: %r2 (gpr[2]) = state_ptr, %r3 (gpr[3]) = guest_mem_base
            ctx.gpr[2] = state_vaddr;
            ctx.gpr[3] = guest_mem_vaddr;
        }
        15 => {
            // Hexagon V68 EABI: r0 (gpr[0]) = state_ptr, r1 (gpr[1]) = guest_mem_base
            ctx.gpr[0] = state_vaddr;
            ctx.gpr[1] = guest_mem_vaddr;
        }
        _ => {
            ctx.gpr[0] = state_vaddr;
            ctx.gpr[1] = guest_mem_vaddr;
        }
    }
    ctx
}

/// 強制檢查頁表映射權限遵守 W^X（嚴禁同時具備 WRITE 與 EXEC）
pub const fn validate_wx_perms(perms: MapPerms) -> Result<(), JitCodegenError> {
    if perms.contains(MapPerms::WRITE) && perms.contains(MapPerms::EXEC) {
        Err(JitCodegenError::WxViolation)
    } else {
        Ok(())
    }
}

/// 以目標架構硬體斷點／陷阱指令填充未使用之代碼快取空間（防止滑板指令執行）
pub fn fill_arch_trap_padding(arch: JitTargetArch, dst: &mut [u8]) {
    match arch {
        JitTargetArch::X86_64 => dst.fill(0xCC), // int3
        JitTargetArch::Aarch64 => {
            let brk = 0xD420_0000u32.to_le_bytes(); // brk #0
            for chunk in dst.chunks_mut(4) {
                chunk.copy_from_slice(&brk[..chunk.len()]);
            }
        }
        JitTargetArch::Riscv64 | JitTargetArch::Riscv32 => {
            let ebreak = 0x0010_0073u32.to_le_bytes(); // ebreak
            for chunk in dst.chunks_mut(4) {
                chunk.copy_from_slice(&ebreak[..chunk.len()]);
            }
        }
        JitTargetArch::LoongArch64 => {
            let brk = 0x002A_0000u32.to_le_bytes(); // break 0
            for chunk in dst.chunks_mut(4) {
                chunk.copy_from_slice(&brk[..chunk.len()]);
            }
        }
        JitTargetArch::S390x => {
            let trap = 0x0001u16.to_be_bytes(); // Operation Exception (0x0001)
            for chunk in dst.chunks_mut(2) {
                chunk.copy_from_slice(&trap[..chunk.len()]);
            }
        }
        JitTargetArch::Hexagon => {
            // 獨立結尾之 immext (0x0000_C000)：Hexagon V68 硬體視為非法單字封包
            let trap = 0x0000_C000u32.to_le_bytes();
            for chunk in dst.chunks_mut(4) {
                chunk.copy_from_slice(&trap[..chunk.len()]);
            }
        }
    }
}

struct CodeEmitter<'a> {
    buf: &'a mut [u8],
    pos: usize,
    fences_emitted: u16,
}

impl<'a> CodeEmitter<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self {
            buf,
            pos: 0,
            fences_emitted: 0,
        }
    }

    fn emit_bytes(&mut self, bytes: &[u8]) -> Result<(), JitCodegenError> {
        let end = self
            .pos
            .checked_add(bytes.len())
            .ok_or(JitCodegenError::CodeBufferOverflow)?;
        if end > self.buf.len() {
            return Err(JitCodegenError::CodeBufferOverflow);
        }
        self.buf[self.pos..end].copy_from_slice(bytes);
        self.pos = end;
        Ok(())
    }

    fn emit_u32_le(&mut self, word: u32) -> Result<(), JitCodegenError> {
        self.emit_bytes(&word.to_le_bytes())
    }
}

// ============================================================================
// 後端 1：x86_64 原生無分支機器碼生成器（rdi = state_ptr, rsi = guest_mem_base）
// ============================================================================

#[inline]
fn x86_reg_off(reg: IrReg) -> u8 {
    (reg.idx() * 8) as u8
}

fn x86_ld_rax(em: &mut CodeEmitter<'_>, reg: IrReg) -> Result<(), JitCodegenError> {
    em.emit_bytes(&[0x48, 0x8B, 0x47, x86_reg_off(reg)]) // mov rax, [rdi + off]
}

fn x86_ld_rcx(em: &mut CodeEmitter<'_>, reg: IrReg) -> Result<(), JitCodegenError> {
    em.emit_bytes(&[0x48, 0x8B, 0x4F, x86_reg_off(reg)]) // mov rcx, [rdi + off]
}

fn x86_st_rax(em: &mut CodeEmitter<'_>, reg: IrReg) -> Result<(), JitCodegenError> {
    em.emit_bytes(&[0x48, 0x89, 0x47, x86_reg_off(reg)]) // mov [rdi + off], rax
}

fn x86_mov_eax_u32(em: &mut CodeEmitter<'_>, val: u32) -> Result<(), JitCodegenError> {
    let b = val.to_le_bytes();
    em.emit_bytes(&[0xB8, b[0], b[1], b[2], b[3]])
}

fn x86_mov_ecx_u32(em: &mut CodeEmitter<'_>, val: u32) -> Result<(), JitCodegenError> {
    let b = val.to_le_bytes();
    em.emit_bytes(&[0xB9, b[0], b[1], b[2], b[3]])
}

fn x86_update_zn_from_rax(em: &mut CodeEmitter<'_>) -> Result<(), JitCodegenError> {
    em.emit_bytes(&[0x48, 0x8B, 0x57, OFF_FLAGS as u8])?; // mov rdx, [rdi + 0x48]
    em.emit_bytes(&[0x48, 0x83, 0xE2, 0xFC])?;            // and rdx, -4 (!3)
    em.emit_bytes(&[0x85, 0xC0])?;                        // test eax, eax
    em.emit_bytes(&[0x0F, 0x94, 0xC1])?;                  // sete cl
    em.emit_bytes(&[0x0F, 0xB6, 0xC9])?;                  // movzx ecx, cl
    em.emit_bytes(&[0x48, 0x09, 0xCA])?;                  // or rdx, rcx
    em.emit_bytes(&[0x89, 0xC1])?;                        // mov ecx, eax
    em.emit_bytes(&[0xC1, 0xE9, 0x06])?;                  // shr ecx, 6
    em.emit_bytes(&[0x83, 0xE1, 0x02])?;                  // and ecx, 2 (FLAG_NEG)
    em.emit_bytes(&[0x48, 0x09, 0xCA])?;                  // or rdx, rcx
    em.emit_bytes(&[0x48, 0x89, 0x57, OFF_FLAGS as u8])   // mov [rdi + 0x48], rdx
}

fn x86_update_zn_carry_from_raw_rax(
    em: &mut CodeEmitter<'_>,
    invert_carry: bool,
) -> Result<(), JitCodegenError> {
    em.emit_bytes(&[0x48, 0x89, 0xC1])?;                  // mov rcx, rax
    em.emit_bytes(&[0x48, 0xC1, 0xE9, 0x06])?;            // shr rcx, 6
    em.emit_bytes(&[0x83, 0xE1, 0x06])?;                  // and ecx, 6 (FLAG_NEG | raw_carry)
    if invert_carry {
        em.emit_bytes(&[0x83, 0xF1, 0x04])?;              // xor ecx, 4 (6502 borrow -> carry)
    }
    em.emit_bytes(&[0x25, 0xFF, 0x00, 0x00, 0x00])?;      // and eax, 0xFF
    em.emit_bytes(&[0x48, 0x8B, 0x57, OFF_FLAGS as u8])?; // mov rdx, [rdi + 0x48]
    em.emit_bytes(&[0x48, 0x83, 0xE2, 0xF8])?;            // and rdx, -8 (!7)
    em.emit_bytes(&[0x48, 0x09, 0xCA])?;                  // or rdx, rcx
    em.emit_bytes(&[0x85, 0xC0])?;                        // test eax, eax
    em.emit_bytes(&[0x0F, 0x94, 0xC1])?;                  // sete cl
    em.emit_bytes(&[0x0F, 0xB6, 0xC9])?;                  // movzx ecx, cl
    em.emit_bytes(&[0x48, 0x09, 0xCA])?;                  // or rdx, rcx
    em.emit_bytes(&[0x48, 0x89, 0x57, OFF_FLAGS as u8])   // mov [rdi + 0x48], rdx
}

fn emit_x86_64_block(
    ir: &IrBlock,
    epilogue: JitEpilogueKind,
    em: &mut CodeEmitter<'_>,
) -> Result<(), JitCodegenError> {
    let total_ops = ir.op_count as u8;

    for &op in ir.ops() {
        match op {
            IrOp::Nop => em.emit_bytes(&[0x90])?,
            IrOp::LoadImm8 {
                dst,
                imm,
                update_zn,
            } => {
                x86_mov_eax_u32(em, imm as u32)?;
                x86_st_rax(em, dst)?;
                if update_zn {
                    x86_update_zn_from_rax(em)?;
                }
            }
            IrOp::Move8 {
                dst,
                src,
                update_zn,
            } => {
                x86_ld_rax(em, src)?;
                em.emit_bytes(&[0x25, 0xFF, 0x00, 0x00, 0x00])?;
                x86_st_rax(em, dst)?;
                if update_zn {
                    x86_update_zn_from_rax(em)?;
                }
            }
            IrOp::Add8 {
                dst,
                lhs,
                rhs,
                update_flags,
            } => {
                x86_ld_rax(em, lhs)?;
                em.emit_bytes(&[0x25, 0xFF, 0x00, 0x00, 0x00])?;
                x86_ld_rcx(em, rhs)?;
                em.emit_bytes(&[0x81, 0xE1, 0xFF, 0x00, 0x00, 0x00])?;
                em.emit_bytes(&[0x48, 0x01, 0xC8])?; // add rax, rcx
                if update_flags {
                    x86_update_zn_carry_from_raw_rax(em, false)?;
                } else {
                    em.emit_bytes(&[0x25, 0xFF, 0x00, 0x00, 0x00])?;
                }
                x86_st_rax(em, dst)?;
            }
            IrOp::AddImm8 {
                dst,
                src,
                imm,
                update_flags,
            } => {
                x86_ld_rax(em, src)?;
                em.emit_bytes(&[0x25, 0xFF, 0x00, 0x00, 0x00])?;
                em.emit_bytes(&[0x05, imm, 0x00, 0x00, 0x00])?; // add eax, imm8
                if update_flags {
                    x86_update_zn_carry_from_raw_rax(em, false)?;
                } else {
                    em.emit_bytes(&[0x25, 0xFF, 0x00, 0x00, 0x00])?;
                }
                x86_st_rax(em, dst)?;
            }
            IrOp::SubImm8 {
                dst,
                src,
                imm,
                update_flags,
            } => {
                x86_ld_rax(em, src)?;
                em.emit_bytes(&[0x25, 0xFF, 0x00, 0x00, 0x00])?;
                x86_mov_ecx_u32(em, imm as u32)?;
                em.emit_bytes(&[0x48, 0x29, 0xC8])?; // sub rax, rcx
                if update_flags {
                    x86_update_zn_carry_from_raw_rax(em, true)?;
                } else {
                    em.emit_bytes(&[0x25, 0xFF, 0x00, 0x00, 0x00])?;
                }
                x86_st_rax(em, dst)?;
            }
            IrOp::XorImm8 {
                dst,
                src,
                imm,
                update_zn,
            } => {
                x86_ld_rax(em, src)?;
                em.emit_bytes(&[0x25, 0xFF, 0x00, 0x00, 0x00])?;
                em.emit_bytes(&[0x35, imm, 0x00, 0x00, 0x00])?; // xor eax, imm8
                em.emit_bytes(&[0x25, 0xFF, 0x00, 0x00, 0x00])?;
                x86_st_rax(em, dst)?;
                if update_zn {
                    x86_update_zn_from_rax(em)?;
                }
            }
            IrOp::LoadGuest8 {
                dst,
                guest_addr,
                update_zn,
            } => {
                x86_mov_ecx_u32(em, guest_addr)?;
                em.emit_bytes(&[0x0F, 0xB6, 0x04, 0x0E])?; // movzx eax, byte ptr [rsi + rcx]
                x86_st_rax(em, dst)?;
                if update_zn {
                    x86_update_zn_from_rax(em)?;
                }
            }
            IrOp::LoadGuest8Indexed {
                dst,
                base_addr,
                index,
                update_zn,
            } => {
                x86_ld_rcx(em, index)?;
                em.emit_bytes(&[0x81, 0xE1, 0xFF, 0x00, 0x00, 0x00])?; // and ecx, 0xFF
                let b = base_addr.to_le_bytes();
                em.emit_bytes(&[0x81, 0xC1, b[0], b[1], b[2], b[3]])?; // add ecx, base_addr
                em.emit_bytes(&[0x0F, 0xB6, 0x04, 0x0E])?;             // movzx eax, byte ptr [rsi + rcx]
                x86_st_rax(em, dst)?;
                if update_zn {
                    x86_update_zn_from_rax(em)?;
                }
            }
            IrOp::StoreGuest8 { src, guest_addr } => {
                x86_ld_rax(em, src)?;
                x86_mov_ecx_u32(em, guest_addr)?;
                em.emit_bytes(&[0x88, 0x04, 0x0E])?; // mov byte ptr [rsi + rcx], al
            }
            IrOp::Fence { kind } => {
                match kind {
                    FenceKind::LoadAcquire => em.emit_bytes(&[0x0F, 0xAE, 0xE8])?, // lfence
                    FenceKind::StoreRelease => em.emit_bytes(&[0x0F, 0xAE, 0xF8])?, // sfence
                    FenceKind::SeqCst => em.emit_bytes(&[0x0F, 0xAE, 0xF0])?,      // mfence
                }
                em.emit_bytes(&[0x48, 0x83, 0x47, OFF_FENCES as u8, 0x01])?; // add qword [rdi+0x58], 1
                em.fences_emitted = em.fences_emitted.saturating_add(1);
            }
            IrOp::ExitBlock { next_pc, reason } => {
                em.emit_bytes(&[0x48, 0x83, 0x47, OFF_RETIRED as u8, total_ops])?;
                em.emit_bytes(&[0x48, 0xB8])?; // movabs rax, next_pc
                em.emit_bytes(&next_pc.to_le_bytes())?;
                em.emit_bytes(&[0x48, 0x89, 0x47, OFF_PC as u8])?; // mov [rdi + 0x40], rax

                match epilogue {
                    JitEpilogueKind::ReturnToDispatcher => {
                        x86_mov_eax_u32(em, reason_to_u32(reason))?;
                        em.emit_bytes(&[0xC3])?; // ret
                    }
                    JitEpilogueKind::SyscallExit => {
                        let tag = pack_jit_exit_tag(reason, next_pc);
                        em.emit_bytes(&[0x48, 0xBF])?; // movabs rdi, tag
                        em.emit_bytes(&tag.to_le_bytes())?;
                        x86_mov_eax_u32(em, 2)?;       // SyscallId::ThreadExit = 2
                        em.emit_bytes(&[0xCD, 0x80])?; // int 0x80
                    }
                }
                return Ok(());
            }
        }
    }
    Ok(())
}

// ============================================================================
// 後端 2：AArch64 原生無分支機器碼生成器（x0 = state_ptr, x1 = guest_mem_base）
// ============================================================================

#[inline]
const fn arm64_ldr_state(rt: u32, byte_off: u32) -> u32 {
    0xF940_0000 | (((byte_off / 8) & 0xFFF) << 10) | (rt & 0x1F)
}

#[inline]
const fn arm64_str_state(rt: u32, byte_off: u32) -> u32 {
    0xF900_0000 | (((byte_off / 8) & 0xFFF) << 10) | (rt & 0x1F)
}

#[inline]
const fn arm64_movz(rd: u32, imm16: u16, shift: u32) -> u32 {
    0xD280_0000 | (((shift / 16) & 0x3) << 21) | ((imm16 as u32) << 5) | (rd & 0x1F)
}

#[inline]
const fn arm64_movk(rd: u32, imm16: u16, shift: u32) -> u32 {
    0xF280_0000 | (((shift / 16) & 0x3) << 21) | ((imm16 as u32) << 5) | (rd & 0x1F)
}

#[inline]
const fn arm64_add_x(rd: u32, rn: u32, rm: u32) -> u32 {
    0x8B00_0000 | ((rm & 0x1F) << 16) | ((rn & 0x1F) << 5) | (rd & 0x1F)
}

#[inline]
const fn arm64_sub_x(rd: u32, rn: u32, rm: u32) -> u32 {
    0xCB00_0000 | ((rm & 0x1F) << 16) | ((rn & 0x1F) << 5) | (rd & 0x1F)
}

#[inline]
const fn arm64_and_x(rd: u32, rn: u32, rm: u32) -> u32 {
    0x8A00_0000 | ((rm & 0x1F) << 16) | ((rn & 0x1F) << 5) | (rd & 0x1F)
}

#[inline]
const fn arm64_bic_x(rd: u32, rn: u32, rm: u32) -> u32 {
    0x8A20_0000 | ((rm & 0x1F) << 16) | ((rn & 0x1F) << 5) | (rd & 0x1F)
}

#[inline]
const fn arm64_orr_x(rd: u32, rn: u32, rm: u32) -> u32 {
    0xAA00_0000 | ((rm & 0x1F) << 16) | ((rn & 0x1F) << 5) | (rd & 0x1F)
}

#[inline]
const fn arm64_eor_x(rd: u32, rn: u32, rm: u32) -> u32 {
    0xCA00_0000 | ((rm & 0x1F) << 16) | ((rn & 0x1F) << 5) | (rd & 0x1F)
}

#[inline]
const fn arm64_lsr_x(rd: u32, rn: u32, shift: u32) -> u32 {
    0xD340_FC00 | ((shift & 0x3F) << 16) | ((rn & 0x1F) << 5) | (rd & 0x1F)
}

#[inline]
const fn arm64_ldrb_zero_off(rt: u32, rn: u32) -> u32 {
    0x3940_0000 | ((rn & 0x1F) << 5) | (rt & 0x1F)
}

#[inline]
const fn arm64_strb_zero_off(rt: u32, rn: u32) -> u32 {
    0x3900_0000 | ((rn & 0x1F) << 5) | (rt & 0x1F)
}

fn arm64_load_u64(em: &mut CodeEmitter<'_>, rd: u32, val: u64) -> Result<(), JitCodegenError> {
    em.emit_u32_le(arm64_movz(rd, (val & 0xFFFF) as u16, 0))?;
    if ((val >> 16) & 0xFFFF) != 0 {
        em.emit_u32_le(arm64_movk(rd, ((val >> 16) & 0xFFFF) as u16, 16))?;
    }
    if ((val >> 32) & 0xFFFF) != 0 {
        em.emit_u32_le(arm64_movk(rd, ((val >> 32) & 0xFFFF) as u16, 32))?;
    }
    if ((val >> 48) & 0xFFFF) != 0 {
        em.emit_u32_le(arm64_movk(rd, ((val >> 48) & 0xFFFF) as u16, 48))?;
    }
    Ok(())
}

fn arm64_update_zn_from_x9(em: &mut CodeEmitter<'_>) -> Result<(), JitCodegenError> {
    em.emit_u32_le(arm64_ldr_state(11, OFF_FLAGS))?; // ldr  x11, [x0, #72]
    em.emit_u32_le(arm64_movz(12, 3, 0))?;           // movz x12, #3
    em.emit_u32_le(arm64_bic_x(11, 11, 12))?;        // bic  x11, x11, x12
    em.emit_u32_le(0xF100_001F | (9 << 5))?;         // cmp  x9, #0
    em.emit_u32_le(0x9A9F_17E0 | 10)?;               // cset x10, eq
    em.emit_u32_le(arm64_orr_x(11, 11, 10))?;        // orr  x11, x11, x10
    em.emit_u32_le(arm64_lsr_x(10, 9, 6))?;          // lsr  x10, x9, #6
    em.emit_u32_le(arm64_movz(12, 2, 0))?;           // movz x12, #2
    em.emit_u32_le(arm64_and_x(10, 10, 12))?;        // and  x10, x10, x12
    em.emit_u32_le(arm64_orr_x(11, 11, 10))?;        // orr  x11, x11, x10
    em.emit_u32_le(arm64_str_state(11, OFF_FLAGS))   // str  x11, [x0, #72]
}

fn arm64_update_zn_carry_from_raw_x9(
    em: &mut CodeEmitter<'_>,
    invert_carry: bool,
) -> Result<(), JitCodegenError> {
    em.emit_u32_le(arm64_lsr_x(10, 9, 6))?;          // lsr  x10, x9, #6
    em.emit_u32_le(arm64_movz(12, 6, 0))?;           // movz x12, #6
    em.emit_u32_le(arm64_and_x(10, 10, 12))?;        // and  x10, x10, x12
    if invert_carry {
        em.emit_u32_le(arm64_movz(12, 4, 0))?;       // movz x12, #4
        em.emit_u32_le(arm64_eor_x(10, 10, 12))?;    // eor  x10, x10, x12
    }
    em.emit_u32_le(arm64_movz(12, 0xFF, 0))?;        // movz x12, #0xff
    em.emit_u32_le(arm64_and_x(9, 9, 12))?;          // and  x9, x9, x12
    em.emit_u32_le(arm64_ldr_state(11, OFF_FLAGS))?; // ldr  x11, [x0, #72]
    em.emit_u32_le(arm64_movz(12, 7, 0))?;           // movz x12, #7
    em.emit_u32_le(arm64_bic_x(11, 11, 12))?;        // bic  x11, x11, x12
    em.emit_u32_le(arm64_orr_x(11, 11, 10))?;        // orr  x11, x11, x10
    em.emit_u32_le(0xF100_001F | (9 << 5))?;         // cmp  x9, #0
    em.emit_u32_le(0x9A9F_17E0 | 10)?;               // cset x10, eq
    em.emit_u32_le(arm64_orr_x(11, 11, 10))?;        // orr  x11, x11, x10
    em.emit_u32_le(arm64_str_state(11, OFF_FLAGS))   // str  x11, [x0, #72]
}

fn emit_aarch64_block(
    ir: &IrBlock,
    epilogue: JitEpilogueKind,
    em: &mut CodeEmitter<'_>,
) -> Result<(), JitCodegenError> {
    let total_ops = ir.op_count as u16;

    for &op in ir.ops() {
        match op {
            IrOp::Nop => em.emit_u32_le(0xD503_201F)?, // nop
            IrOp::LoadImm8 {
                dst,
                imm,
                update_zn,
            } => {
                em.emit_u32_le(arm64_movz(9, imm as u16, 0))?;
                em.emit_u32_le(arm64_str_state(9, (dst.idx() * 8) as u32))?;
                if update_zn {
                    arm64_update_zn_from_x9(em)?;
                }
            }
            IrOp::Move8 {
                dst,
                src,
                update_zn,
            } => {
                em.emit_u32_le(arm64_ldr_state(9, (src.idx() * 8) as u32))?;
                em.emit_u32_le(arm64_movz(12, 0xFF, 0))?;
                em.emit_u32_le(arm64_and_x(9, 9, 12))?;
                em.emit_u32_le(arm64_str_state(9, (dst.idx() * 8) as u32))?;
                if update_zn {
                    arm64_update_zn_from_x9(em)?;
                }
            }
            IrOp::Add8 {
                dst,
                lhs,
                rhs,
                update_flags,
            } => {
                em.emit_u32_le(arm64_ldr_state(9, (lhs.idx() * 8) as u32))?;
                em.emit_u32_le(arm64_ldr_state(10, (rhs.idx() * 8) as u32))?;
                em.emit_u32_le(arm64_movz(12, 0xFF, 0))?;
                em.emit_u32_le(arm64_and_x(9, 9, 12))?;
                em.emit_u32_le(arm64_and_x(10, 10, 12))?;
                em.emit_u32_le(arm64_add_x(9, 9, 10))?;
                if update_flags {
                    arm64_update_zn_carry_from_raw_x9(em, false)?;
                } else {
                    em.emit_u32_le(arm64_and_x(9, 9, 12))?;
                }
                em.emit_u32_le(arm64_str_state(9, (dst.idx() * 8) as u32))?;
            }
            IrOp::AddImm8 {
                dst,
                src,
                imm,
                update_flags,
            } => {
                em.emit_u32_le(arm64_ldr_state(9, (src.idx() * 8) as u32))?;
                em.emit_u32_le(arm64_movz(12, 0xFF, 0))?;
                em.emit_u32_le(arm64_and_x(9, 9, 12))?;
                em.emit_u32_le(arm64_movz(10, imm as u16, 0))?;
                em.emit_u32_le(arm64_add_x(9, 9, 10))?;
                if update_flags {
                    arm64_update_zn_carry_from_raw_x9(em, false)?;
                } else {
                    em.emit_u32_le(arm64_and_x(9, 9, 12))?;
                }
                em.emit_u32_le(arm64_str_state(9, (dst.idx() * 8) as u32))?;
            }
            IrOp::SubImm8 {
                dst,
                src,
                imm,
                update_flags,
            } => {
                em.emit_u32_le(arm64_ldr_state(9, (src.idx() * 8) as u32))?;
                em.emit_u32_le(arm64_movz(12, 0xFF, 0))?;
                em.emit_u32_le(arm64_and_x(9, 9, 12))?;
                em.emit_u32_le(arm64_movz(10, imm as u16, 0))?;
                em.emit_u32_le(arm64_sub_x(9, 9, 10))?;
                if update_flags {
                    arm64_update_zn_carry_from_raw_x9(em, true)?;
                } else {
                    em.emit_u32_le(arm64_and_x(9, 9, 12))?;
                }
                em.emit_u32_le(arm64_str_state(9, (dst.idx() * 8) as u32))?;
            }
            IrOp::XorImm8 {
                dst,
                src,
                imm,
                update_zn,
            } => {
                em.emit_u32_le(arm64_ldr_state(9, (src.idx() * 8) as u32))?;
                em.emit_u32_le(arm64_movz(10, imm as u16, 0))?;
                em.emit_u32_le(arm64_eor_x(9, 9, 10))?;
                em.emit_u32_le(arm64_movz(12, 0xFF, 0))?;
                em.emit_u32_le(arm64_and_x(9, 9, 12))?;
                em.emit_u32_le(arm64_str_state(9, (dst.idx() * 8) as u32))?;
                if update_zn {
                    arm64_update_zn_from_x9(em)?;
                }
            }
            IrOp::LoadGuest8 {
                dst,
                guest_addr,
                update_zn,
            } => {
                arm64_load_u64(em, 10, guest_addr as u64)?;
                em.emit_u32_le(arm64_add_x(10, 1, 10))?;    // add  x10, x1, x10
                em.emit_u32_le(arm64_ldrb_zero_off(9, 10))?; // ldrb w9, [x10]
                em.emit_u32_le(arm64_str_state(9, (dst.idx() * 8) as u32))?;
                if update_zn {
                    arm64_update_zn_from_x9(em)?;
                }
            }
            IrOp::LoadGuest8Indexed {
                dst,
                base_addr,
                index,
                update_zn,
            } => {
                em.emit_u32_le(arm64_ldr_state(10, (index.idx() * 8) as u32))?;
                em.emit_u32_le(arm64_movz(12, 0xFF, 0))?;
                em.emit_u32_le(arm64_and_x(10, 10, 12))?;
                arm64_load_u64(em, 12, base_addr as u64)?;
                em.emit_u32_le(arm64_add_x(10, 10, 12))?;
                em.emit_u32_le(arm64_add_x(10, 1, 10))?;
                em.emit_u32_le(arm64_ldrb_zero_off(9, 10))?;
                em.emit_u32_le(arm64_str_state(9, (dst.idx() * 8) as u32))?;
                if update_zn {
                    arm64_update_zn_from_x9(em)?;
                }
            }
            IrOp::StoreGuest8 { src, guest_addr } => {
                em.emit_u32_le(arm64_ldr_state(9, (src.idx() * 8) as u32))?;
                arm64_load_u64(em, 10, guest_addr as u64)?;
                em.emit_u32_le(arm64_add_x(10, 1, 10))?;     // add  x10, x1, x10
                em.emit_u32_le(arm64_strb_zero_off(9, 10))?; // strb w9, [x10]
            }
            IrOp::Fence { kind } => {
                let dmb_word = match kind {
                    FenceKind::LoadAcquire => 0xD503_39BF,  // dmb ishld
                    FenceKind::StoreRelease => 0xD503_3ABF, // dmb ishst
                    FenceKind::SeqCst => 0xD503_3BBF,       // dmb ish
                };
                em.emit_u32_le(dmb_word)?;
                em.emit_u32_le(arm64_ldr_state(11, OFF_FENCES))?;
                em.emit_u32_le(arm64_movz(12, 1, 0))?;
                em.emit_u32_le(arm64_add_x(11, 11, 12))?;
                em.emit_u32_le(arm64_str_state(11, OFF_FENCES))?;
                em.fences_emitted = em.fences_emitted.saturating_add(1);
            }
            IrOp::ExitBlock { next_pc, reason } => {
                em.emit_u32_le(arm64_ldr_state(11, OFF_RETIRED))?;
                em.emit_u32_le(arm64_movz(12, total_ops, 0))?;
                em.emit_u32_le(arm64_add_x(11, 11, 12))?;
                em.emit_u32_le(arm64_str_state(11, OFF_RETIRED))?;

                arm64_load_u64(em, 9, next_pc)?;
                em.emit_u32_le(arm64_str_state(9, OFF_PC))?;

                match epilogue {
                    JitEpilogueKind::ReturnToDispatcher => {
                        em.emit_u32_le(arm64_movz(0, reason_to_u32(reason) as u16, 0))?;
                        em.emit_u32_le(0xD65F_03C0)?; // ret
                    }
                    JitEpilogueKind::SyscallExit => {
                        let tag = pack_jit_exit_tag(reason, next_pc);
                        arm64_load_u64(em, 0, tag)?;
                        em.emit_u32_le(arm64_movz(8, 2, 0))?; // x8 = SyscallId::ThreadExit (2)
                        em.emit_u32_le(0xD400_0001)?;         // svc #0
                    }
                }
                return Ok(());
            }
        }
    }
    Ok(())
}

// ============================================================================
// 後端 3：RISC-V 64 (RV64I) 原生無分支機器碼生成器（a0 = state_ptr, a1 = guest_mem_base）
// ============================================================================

const RV_T0: u32 = 5;
const RV_T1: u32 = 6;
const RV_T2: u32 = 7;
const RV_A0: u32 = 10;
const RV_A1: u32 = 11;
const RV_A2: u32 = 12;
const RV_A7: u32 = 17;
const RV_T3: u32 = 28;

#[inline]
const fn rv_i(imm12: i32, rs1: u32, funct3: u32, rd: u32, opcode: u32) -> u32 {
    (((imm12 as u32) & 0xFFF) << 20)
        | ((rs1 & 0x1F) << 15)
        | ((funct3 & 0x7) << 12)
        | ((rd & 0x1F) << 7)
        | (opcode & 0x7F)
}

#[inline]
const fn rv_s(imm12: i32, rs2: u32, rs1: u32, funct3: u32, opcode: u32) -> u32 {
    let imm = (imm12 as u32) & 0xFFF;
    ((imm >> 5) << 25)
        | ((rs2 & 0x1F) << 20)
        | ((rs1 & 0x1F) << 15)
        | ((funct3 & 0x7) << 12)
        | ((imm & 0x1F) << 7)
        | (opcode & 0x7F)
}

#[inline]
const fn rv_r(funct7: u32, rs2: u32, rs1: u32, funct3: u32, rd: u32, opcode: u32) -> u32 {
    ((funct7 & 0x7F) << 25)
        | ((rs2 & 0x1F) << 20)
        | ((rs1 & 0x1F) << 15)
        | ((funct3 & 0x7) << 12)
        | ((rd & 0x1F) << 7)
        | (opcode & 0x7F)
}

/// 免符號擴展陷阱之 RV64I 64-bit 常數載入器（所有立即數皆嚴格介於 0..=0x7FF 正區間）
fn rv64_load_u64(em: &mut CodeEmitter<'_>, rd: u32, val: u64) -> Result<(), JitCodegenError> {
    if val <= 0x7FF {
        return em.emit_u32_le(rv_i(val as i32, 0, 0x0, rd, 0x13)); // addi rd, zero, val
    }
    let bytes = val.to_le_bytes();
    let mut top = 7usize;
    while top > 0 && bytes[top] == 0 {
        top -= 1;
    }
    em.emit_u32_le(rv_i(bytes[top] as i32, 0, 0x0, rd, 0x13))?;
    let mut pending_shift = 0u32;
    let mut idx = top;
    while idx > 0 {
        idx -= 1;
        pending_shift += 8;
        let b = bytes[idx];
        if b != 0 {
            em.emit_u32_le(rv_i(pending_shift as i32, rd, 0x1, rd, 0x13))?; // slli
            em.emit_u32_le(rv_i(b as i32, rd, 0x6, rd, 0x13))?;             // ori
            pending_shift = 0;
        }
    }
    if pending_shift > 0 {
        em.emit_u32_le(rv_i(pending_shift as i32, rd, 0x1, rd, 0x13))?;
    }
    Ok(())
}

fn rv64_update_zn_from_t0(em: &mut CodeEmitter<'_>) -> Result<(), JitCodegenError> {
    em.emit_u32_le(rv_i(OFF_FLAGS as i32, RV_A0, 0x3, RV_T2, 0x03))?; // ld    t2, 72(a0)
    em.emit_u32_le(rv_i(-4, RV_T2, 0x7, RV_T2, 0x13))?;               // andi  t2, t2, -4
    em.emit_u32_le(rv_i(1, RV_T0, 0x3, RV_T1, 0x13))?;                // sltiu t1, t0, 1 (seqz)
    em.emit_u32_le(rv_r(0x00, RV_T1, RV_T2, 0x6, RV_T2, 0x33))?;      // or    t2, t2, t1
    em.emit_u32_le(rv_i(6, RV_T0, 0x5, RV_T1, 0x13))?;                // srli  t1, t0, 6
    em.emit_u32_le(rv_i(2, RV_T1, 0x7, RV_T1, 0x13))?;                // andi  t1, t1, 2
    em.emit_u32_le(rv_r(0x00, RV_T1, RV_T2, 0x6, RV_T2, 0x33))?;      // or    t2, t2, t1
    em.emit_u32_le(rv_s(OFF_FLAGS as i32, RV_T2, RV_A0, 0x3, 0x23))   // sd    t2, 72(a0)
}

fn rv64_update_zn_carry_from_raw_t0(
    em: &mut CodeEmitter<'_>,
    invert_carry: bool,
) -> Result<(), JitCodegenError> {
    em.emit_u32_le(rv_i(6, RV_T0, 0x5, RV_T1, 0x13))?;                // srli  t1, t0, 6
    em.emit_u32_le(rv_i(6, RV_T1, 0x7, RV_T1, 0x13))?;                // andi  t1, t1, 6
    if invert_carry {
        em.emit_u32_le(rv_i(4, RV_T1, 0x4, RV_T1, 0x13))?;            // xori  t1, t1, 4
    }
    em.emit_u32_le(rv_i(0xFF, RV_T0, 0x7, RV_T0, 0x13))?;             // andi  t0, t0, 0xff
    em.emit_u32_le(rv_i(OFF_FLAGS as i32, RV_A0, 0x3, RV_T2, 0x03))?; // ld    t2, 72(a0)
    em.emit_u32_le(rv_i(-8, RV_T2, 0x7, RV_T2, 0x13))?;               // andi  t2, t2, -8
    em.emit_u32_le(rv_r(0x00, RV_T1, RV_T2, 0x6, RV_T2, 0x33))?;      // or    t2, t2, t1
    em.emit_u32_le(rv_i(1, RV_T0, 0x3, RV_T1, 0x13))?;                // sltiu t1, t0, 1
    em.emit_u32_le(rv_r(0x00, RV_T1, RV_T2, 0x6, RV_T2, 0x33))?;      // or    t2, t2, t1
    em.emit_u32_le(rv_s(OFF_FLAGS as i32, RV_T2, RV_A0, 0x3, 0x23))   // sd    t2, 72(a0)
}

fn emit_riscv64_block(
    ir: &IrBlock,
    epilogue: JitEpilogueKind,
    em: &mut CodeEmitter<'_>,
) -> Result<(), JitCodegenError> {
    let total_ops = ir.op_count as i32;

    for &op in ir.ops() {
        match op {
            IrOp::Nop => em.emit_u32_le(0x0000_0013)?, // nop (addi x0, x0, 0)
            IrOp::LoadImm8 {
                dst,
                imm,
                update_zn,
            } => {
                em.emit_u32_le(rv_i(imm as i32, 0, 0x0, RV_T0, 0x13))?;
                em.emit_u32_le(rv_s((dst.idx() * 8) as i32, RV_T0, RV_A0, 0x3, 0x23))?;
                if update_zn {
                    rv64_update_zn_from_t0(em)?;
                }
            }
            IrOp::Move8 {
                dst,
                src,
                update_zn,
            } => {
                em.emit_u32_le(rv_i((src.idx() * 8) as i32, RV_A0, 0x3, RV_T0, 0x03))?;
                em.emit_u32_le(rv_i(0xFF, RV_T0, 0x7, RV_T0, 0x13))?;
                em.emit_u32_le(rv_s((dst.idx() * 8) as i32, RV_T0, RV_A0, 0x3, 0x23))?;
                if update_zn {
                    rv64_update_zn_from_t0(em)?;
                }
            }
            IrOp::Add8 {
                dst,
                lhs,
                rhs,
                update_flags,
            } => {
                em.emit_u32_le(rv_i((lhs.idx() * 8) as i32, RV_A0, 0x3, RV_T0, 0x03))?;
                em.emit_u32_le(rv_i(0xFF, RV_T0, 0x7, RV_T0, 0x13))?;
                em.emit_u32_le(rv_i((rhs.idx() * 8) as i32, RV_A0, 0x3, RV_T1, 0x03))?;
                em.emit_u32_le(rv_i(0xFF, RV_T1, 0x7, RV_T1, 0x13))?;
                em.emit_u32_le(rv_r(0x00, RV_T1, RV_T0, 0x0, RV_T0, 0x33))?; // add t0, t0, t1
                if update_flags {
                    rv64_update_zn_carry_from_raw_t0(em, false)?;
                } else {
                    em.emit_u32_le(rv_i(0xFF, RV_T0, 0x7, RV_T0, 0x13))?;
                }
                em.emit_u32_le(rv_s((dst.idx() * 8) as i32, RV_T0, RV_A0, 0x3, 0x23))?;
            }
            IrOp::AddImm8 {
                dst,
                src,
                imm,
                update_flags,
            } => {
                em.emit_u32_le(rv_i((src.idx() * 8) as i32, RV_A0, 0x3, RV_T0, 0x03))?;
                em.emit_u32_le(rv_i(0xFF, RV_T0, 0x7, RV_T0, 0x13))?;
                em.emit_u32_le(rv_i(imm as i32, RV_T0, 0x0, RV_T0, 0x13))?; // addi t0, t0, imm
                if update_flags {
                    rv64_update_zn_carry_from_raw_t0(em, false)?;
                } else {
                    em.emit_u32_le(rv_i(0xFF, RV_T0, 0x7, RV_T0, 0x13))?;
                }
                em.emit_u32_le(rv_s((dst.idx() * 8) as i32, RV_T0, RV_A0, 0x3, 0x23))?;
            }
            IrOp::SubImm8 {
                dst,
                src,
                imm,
                update_flags,
            } => {
                em.emit_u32_le(rv_i((src.idx() * 8) as i32, RV_A0, 0x3, RV_T0, 0x03))?;
                em.emit_u32_le(rv_i(0xFF, RV_T0, 0x7, RV_T0, 0x13))?;
                em.emit_u32_le(rv_i(imm as i32, 0, 0x0, RV_T1, 0x13))?;
                em.emit_u32_le(rv_r(0x20, RV_T1, RV_T0, 0x0, RV_T0, 0x33))?; // sub t0, t0, t1
                if update_flags {
                    rv64_update_zn_carry_from_raw_t0(em, true)?;
                } else {
                    em.emit_u32_le(rv_i(0xFF, RV_T0, 0x7, RV_T0, 0x13))?;
                }
                em.emit_u32_le(rv_s((dst.idx() * 8) as i32, RV_T0, RV_A0, 0x3, 0x23))?;
            }
            IrOp::XorImm8 {
                dst,
                src,
                imm,
                update_zn,
            } => {
                em.emit_u32_le(rv_i((src.idx() * 8) as i32, RV_A0, 0x3, RV_T0, 0x03))?;
                em.emit_u32_le(rv_i(imm as i32, RV_T0, 0x4, RV_T0, 0x13))?; // xori t0, t0, imm
                em.emit_u32_le(rv_i(0xFF, RV_T0, 0x7, RV_T0, 0x13))?;
                em.emit_u32_le(rv_s((dst.idx() * 8) as i32, RV_T0, RV_A0, 0x3, 0x23))?;
                if update_zn {
                    rv64_update_zn_from_t0(em)?;
                }
            }
            IrOp::LoadGuest8 {
                dst,
                guest_addr,
                update_zn,
            } => {
                rv64_load_u64(em, RV_T1, guest_addr as u64)?;
                em.emit_u32_le(rv_r(0x00, RV_T1, RV_A1, 0x0, RV_T1, 0x33))?; // add t1, a1, t1
                em.emit_u32_le(rv_i(0, RV_T1, 0x4, RV_T0, 0x03))?;           // lbu t0, 0(t1)
                em.emit_u32_le(rv_s((dst.idx() * 8) as i32, RV_T0, RV_A0, 0x3, 0x23))?;
                if update_zn {
                    rv64_update_zn_from_t0(em)?;
                }
            }
            IrOp::LoadGuest8Indexed {
                dst,
                base_addr,
                index,
                update_zn,
            } => {
                em.emit_u32_le(rv_i((index.idx() * 8) as i32, RV_A0, 0x3, RV_T1, 0x03))?;
                em.emit_u32_le(rv_i(0xFF, RV_T1, 0x7, RV_T1, 0x13))?;
                rv64_load_u64(em, RV_T3, base_addr as u64)?;
                em.emit_u32_le(rv_r(0x00, RV_T3, RV_T1, 0x0, RV_T1, 0x33))?;
                em.emit_u32_le(rv_r(0x00, RV_T1, RV_A1, 0x0, RV_T1, 0x33))?;
                em.emit_u32_le(rv_i(0, RV_T1, 0x4, RV_T0, 0x03))?;
                em.emit_u32_le(rv_s((dst.idx() * 8) as i32, RV_T0, RV_A0, 0x3, 0x23))?;
                if update_zn {
                    rv64_update_zn_from_t0(em)?;
                }
            }
            IrOp::StoreGuest8 { src, guest_addr } => {
                em.emit_u32_le(rv_i((src.idx() * 8) as i32, RV_A0, 0x3, RV_T0, 0x03))?;
                rv64_load_u64(em, RV_T1, guest_addr as u64)?;
                em.emit_u32_le(rv_r(0x00, RV_T1, RV_A1, 0x0, RV_T1, 0x33))?; // add t1, a1, t1
                em.emit_u32_le(rv_s(0, RV_T0, RV_T1, 0x0, 0x23))?;           // sb  t0, 0(t1)
            }
            IrOp::Fence { kind } => {
                let fence_word = match kind {
                    FenceKind::LoadAcquire => 0x0230_000F,  // fence r, rw
                    FenceKind::StoreRelease => 0x0310_000F, // fence rw, w
                    FenceKind::SeqCst => 0x0FF0_000F,       // fence iorw, iorw
                };
                em.emit_u32_le(fence_word)?;
                em.emit_u32_le(rv_i(OFF_FENCES as i32, RV_A0, 0x3, RV_T2, 0x03))?;
                em.emit_u32_le(rv_i(1, RV_T2, 0x0, RV_T2, 0x13))?;
                em.emit_u32_le(rv_s(OFF_FENCES as i32, RV_T2, RV_A0, 0x3, 0x23))?;
                em.fences_emitted = em.fences_emitted.saturating_add(1);
            }
            IrOp::ExitBlock { next_pc, reason } => {
                em.emit_u32_le(rv_i(OFF_RETIRED as i32, RV_A0, 0x3, RV_T2, 0x03))?;
                em.emit_u32_le(rv_i(total_ops, RV_T2, 0x0, RV_T2, 0x13))?;
                em.emit_u32_le(rv_s(OFF_RETIRED as i32, RV_T2, RV_A0, 0x3, 0x23))?;

                rv64_load_u64(em, RV_T0, next_pc)?;
                em.emit_u32_le(rv_s(OFF_PC as i32, RV_T0, RV_A0, 0x3, 0x23))?;

                match epilogue {
                    JitEpilogueKind::ReturnToDispatcher => {
                        em.emit_u32_le(rv_i(reason_to_u32(reason) as i32, 0, 0x0, RV_A0, 0x13))?;
                        em.emit_u32_le(0x0000_8067)?; // ret (jalr zero, 0(ra))
                    }
                    JitEpilogueKind::SyscallExit => {
                        let tag = pack_jit_exit_tag(reason, next_pc);
                        rv64_load_u64(em, RV_A0, tag)?;
                        em.emit_u32_le(rv_i(2, 0, 0x0, RV_A7, 0x13))?; // a7 = SyscallId::ThreadExit (2)
                        em.emit_u32_le(0x0000_0073)?;                  // ecall
                    }
                }
                return Ok(());
            }
        }
    }
    Ok(())
}


// ============================================================================

// 後端 5：RISC-V 32 (RV32I ILP32) 原生無分支機器碼生成器（a0 = state_ptr, a1 = guest_mem_base）
// 寫入 GuestCpuState u64 欄位時同步清零高 32-bit；SyscallExit 採 a0=next_pc, a1=reason, a2="JIT3"
#[inline]
const fn rv32_u(imm20: u32, rd: u32) -> u32 {
    ((imm20 & 0xF_FFFF) << 12) | ((rd & 0x1F) << 7) | 0x37
}

fn rv32_load_u32(em: &mut CodeEmitter<'_>, rd: u32, val: u32) -> Result<(), JitCodegenError> {
    let hi = val.wrapping_add(0x800) >> 12;
    let lo = (val as i32).wrapping_sub((hi << 12) as i32);
    if hi == 0 {
        em.emit_u32_le(rv_i(lo, 0, 0x0, rd, 0x13)) // addi rd, zero, lo
    } else {
        em.emit_u32_le(rv32_u(hi, rd))?; // lui rd, hi
        if lo != 0 {
            em.emit_u32_le(rv_i(lo, rd, 0x0, rd, 0x13))?; // addi rd, rd, lo
        }
        Ok(())
    }
}

#[inline]
fn rv32_store_state_u32(
    em: &mut CodeEmitter<'_>,
    rs: u32,
    off: i32,
) -> Result<(), JitCodegenError> {
    em.emit_u32_le(rv_s(off, rs, RV_A0, 0x2, 0x23))?;     // sw rs, off(a0)
    em.emit_u32_le(rv_s(off + 4, 0, RV_A0, 0x2, 0x23))   // sw zero, off+4(a0)
}

fn rv32_update_zn_from_t0(em: &mut CodeEmitter<'_>) -> Result<(), JitCodegenError> {
    em.emit_u32_le(rv_i(OFF_FLAGS as i32, RV_A0, 0x2, RV_T2, 0x03))?; // lw    t2, 72(a0)
    em.emit_u32_le(rv_i(-4, RV_T2, 0x7, RV_T2, 0x13))?;               // andi  t2, t2, -4
    em.emit_u32_le(rv_i(1, RV_T0, 0x3, RV_T1, 0x13))?;                // sltiu t1, t0, 1
    em.emit_u32_le(rv_r(0x00, RV_T1, RV_T2, 0x6, RV_T2, 0x33))?;      // or    t2, t2, t1
    em.emit_u32_le(rv_i(6, RV_T0, 0x5, RV_T1, 0x13))?;                // srli  t1, t0, 6
    em.emit_u32_le(rv_i(2, RV_T1, 0x7, RV_T1, 0x13))?;                // andi  t1, t1, 2
    em.emit_u32_le(rv_r(0x00, RV_T1, RV_T2, 0x6, RV_T2, 0x33))?;      // or    t2, t2, t1
    rv32_store_state_u32(em, RV_T2, OFF_FLAGS as i32)
}

fn rv32_update_zn_carry_from_raw_t0(
    em: &mut CodeEmitter<'_>,
    invert_carry: bool,
) -> Result<(), JitCodegenError> {
    em.emit_u32_le(rv_i(6, RV_T0, 0x5, RV_T1, 0x13))?;                // srli  t1, t0, 6
    em.emit_u32_le(rv_i(6, RV_T1, 0x7, RV_T1, 0x13))?;                // andi  t1, t1, 6
    if invert_carry {
        em.emit_u32_le(rv_i(4, RV_T1, 0x4, RV_T1, 0x13))?;            // xori  t1, t1, 4
    }
    em.emit_u32_le(rv_i(0xFF, RV_T0, 0x7, RV_T0, 0x13))?;             // andi  t0, t0, 0xff
    em.emit_u32_le(rv_i(OFF_FLAGS as i32, RV_A0, 0x2, RV_T2, 0x03))?; // lw    t2, 72(a0)
    em.emit_u32_le(rv_i(-8, RV_T2, 0x7, RV_T2, 0x13))?;               // andi  t2, t2, -8
    em.emit_u32_le(rv_r(0x00, RV_T1, RV_T2, 0x6, RV_T2, 0x33))?;      // or    t2, t2, t1
    em.emit_u32_le(rv_i(1, RV_T0, 0x3, RV_T1, 0x13))?;                // sltiu t1, t0, 1
    em.emit_u32_le(rv_r(0x00, RV_T1, RV_T2, 0x6, RV_T2, 0x33))?;      // or    t2, t2, t1
    rv32_store_state_u32(em, RV_T2, OFF_FLAGS as i32)
}

fn emit_riscv32_block(
    ir: &IrBlock,
    epilogue: JitEpilogueKind,
    em: &mut CodeEmitter<'_>,
) -> Result<(), JitCodegenError> {
    let total_ops = ir.op_count as i32;

    for &op in ir.ops() {
        match op {
            IrOp::Nop => em.emit_u32_le(0x0000_0013)?, // nop
            IrOp::LoadImm8 {
                dst,
                imm,
                update_zn,
            } => {
                em.emit_u32_le(rv_i(imm as i32, 0, 0x0, RV_T0, 0x13))?;
                rv32_store_state_u32(em, RV_T0, (dst.idx() * 8) as i32)?;
                if update_zn {
                    rv32_update_zn_from_t0(em)?;
                }
            }
            IrOp::Move8 {
                dst,
                src,
                update_zn,
            } => {
                em.emit_u32_le(rv_i((src.idx() * 8) as i32, RV_A0, 0x2, RV_T0, 0x03))?;
                em.emit_u32_le(rv_i(0xFF, RV_T0, 0x7, RV_T0, 0x13))?;
                rv32_store_state_u32(em, RV_T0, (dst.idx() * 8) as i32)?;
                if update_zn {
                    rv32_update_zn_from_t0(em)?;
                }
            }
            IrOp::Add8 {
                dst,
                lhs,
                rhs,
                update_flags,
            } => {
                em.emit_u32_le(rv_i((lhs.idx() * 8) as i32, RV_A0, 0x2, RV_T0, 0x03))?;
                em.emit_u32_le(rv_i(0xFF, RV_T0, 0x7, RV_T0, 0x13))?;
                em.emit_u32_le(rv_i((rhs.idx() * 8) as i32, RV_A0, 0x2, RV_T1, 0x03))?;
                em.emit_u32_le(rv_i(0xFF, RV_T1, 0x7, RV_T1, 0x13))?;
                em.emit_u32_le(rv_r(0x00, RV_T1, RV_T0, 0x0, RV_T0, 0x33))?;
                if update_flags {
                    rv32_update_zn_carry_from_raw_t0(em, false)?;
                } else {
                    em.emit_u32_le(rv_i(0xFF, RV_T0, 0x7, RV_T0, 0x13))?;
                }
                rv32_store_state_u32(em, RV_T0, (dst.idx() * 8) as i32)?;
            }
            IrOp::AddImm8 {
                dst,
                src,
                imm,
                update_flags,
            } => {
                em.emit_u32_le(rv_i((src.idx() * 8) as i32, RV_A0, 0x2, RV_T0, 0x03))?;
                em.emit_u32_le(rv_i(0xFF, RV_T0, 0x7, RV_T0, 0x13))?;
                em.emit_u32_le(rv_i(imm as i32, RV_T0, 0x0, RV_T0, 0x13))?;
                if update_flags {
                    rv32_update_zn_carry_from_raw_t0(em, false)?;
                } else {
                    em.emit_u32_le(rv_i(0xFF, RV_T0, 0x7, RV_T0, 0x13))?;
                }
                rv32_store_state_u32(em, RV_T0, (dst.idx() * 8) as i32)?;
            }
            IrOp::SubImm8 {
                dst,
                src,
                imm,
                update_flags,
            } => {
                em.emit_u32_le(rv_i((src.idx() * 8) as i32, RV_A0, 0x2, RV_T0, 0x03))?;
                em.emit_u32_le(rv_i(0xFF, RV_T0, 0x7, RV_T0, 0x13))?;
                em.emit_u32_le(rv_i(imm as i32, 0, 0x0, RV_T1, 0x13))?;
                em.emit_u32_le(rv_r(0x20, RV_T1, RV_T0, 0x0, RV_T0, 0x33))?;
                if update_flags {
                    rv32_update_zn_carry_from_raw_t0(em, true)?;
                } else {
                    em.emit_u32_le(rv_i(0xFF, RV_T0, 0x7, RV_T0, 0x13))?;
                }
                rv32_store_state_u32(em, RV_T0, (dst.idx() * 8) as i32)?;
            }
            IrOp::XorImm8 {
                dst,
                src,
                imm,
                update_zn,
            } => {
                em.emit_u32_le(rv_i((src.idx() * 8) as i32, RV_A0, 0x2, RV_T0, 0x03))?;
                em.emit_u32_le(rv_i(imm as i32, RV_T0, 0x4, RV_T0, 0x13))?;
                em.emit_u32_le(rv_i(0xFF, RV_T0, 0x7, RV_T0, 0x13))?;
                rv32_store_state_u32(em, RV_T0, (dst.idx() * 8) as i32)?;
                if update_zn {
                    rv32_update_zn_from_t0(em)?;
                }
            }
            IrOp::LoadGuest8 {
                dst,
                guest_addr,
                update_zn,
            } => {
                rv32_load_u32(em, RV_T1, guest_addr as u32)?;
                em.emit_u32_le(rv_r(0x00, RV_T1, RV_A1, 0x0, RV_T1, 0x33))?;
                em.emit_u32_le(rv_i(0, RV_T1, 0x4, RV_T0, 0x03))?; // lbu t0, 0(t1)
                rv32_store_state_u32(em, RV_T0, (dst.idx() * 8) as i32)?;
                if update_zn {
                    rv32_update_zn_from_t0(em)?;
                }
            }
            IrOp::LoadGuest8Indexed {
                dst,
                base_addr,
                index,
                update_zn,
            } => {
                em.emit_u32_le(rv_i((index.idx() * 8) as i32, RV_A0, 0x2, RV_T1, 0x03))?;
                em.emit_u32_le(rv_i(0xFF, RV_T1, 0x7, RV_T1, 0x13))?;
                rv32_load_u32(em, RV_T3, base_addr as u32)?;
                em.emit_u32_le(rv_r(0x00, RV_T3, RV_T1, 0x0, RV_T1, 0x33))?;
                em.emit_u32_le(rv_r(0x00, RV_T1, RV_A1, 0x0, RV_T1, 0x33))?;
                em.emit_u32_le(rv_i(0, RV_T1, 0x4, RV_T0, 0x03))?; // lbu t0, 0(t1)
                rv32_store_state_u32(em, RV_T0, (dst.idx() * 8) as i32)?;
                if update_zn {
                    rv32_update_zn_from_t0(em)?;
                }
            }
            IrOp::StoreGuest8 { src, guest_addr } => {
                em.emit_u32_le(rv_i((src.idx() * 8) as i32, RV_A0, 0x2, RV_T0, 0x03))?;
                rv32_load_u32(em, RV_T1, guest_addr as u32)?;
                em.emit_u32_le(rv_r(0x00, RV_T1, RV_A1, 0x0, RV_T1, 0x33))?;
                em.emit_u32_le(rv_s(0, RV_T0, RV_T1, 0x0, 0x23))?; // sb t0, 0(t1)
            }
            IrOp::Fence { kind } => {
                let fence_word = match kind {
                    FenceKind::LoadAcquire => 0x0230_000F,
                    FenceKind::StoreRelease => 0x0310_000F,
                    FenceKind::SeqCst => 0x0FF0_000F,
                };
                em.emit_u32_le(fence_word)?;
                em.emit_u32_le(rv_i(OFF_FENCES as i32, RV_A0, 0x2, RV_T2, 0x03))?;
                em.emit_u32_le(rv_i(1, RV_T2, 0x0, RV_T2, 0x13))?;
                rv32_store_state_u32(em, RV_T2, OFF_FENCES as i32)?;
                em.fences_emitted = em.fences_emitted.saturating_add(1);
            }
            IrOp::ExitBlock { next_pc, reason } => {
                em.emit_u32_le(rv_i(OFF_RETIRED as i32, RV_A0, 0x2, RV_T2, 0x03))?;
                em.emit_u32_le(rv_i(total_ops, RV_T2, 0x0, RV_T2, 0x13))?;
                rv32_store_state_u32(em, RV_T2, OFF_RETIRED as i32)?;

                rv32_load_u32(em, RV_T0, next_pc as u32)?;
                rv32_store_state_u32(em, RV_T0, OFF_PC as i32)?;

                match epilogue {
                    JitEpilogueKind::ReturnToDispatcher => {
                        em.emit_u32_le(rv_i(reason_to_u32(reason) as i32, 0, 0x0, RV_A0, 0x13))?;
                        em.emit_u32_le(0x0000_8067)?; // ret
                    }
                    JitEpilogueKind::SyscallExit => {
                        // RV32 32-bit a0 無法容納 64-bit exit_tag：採 a0=next_pc, a1=reason, a2="JIT3"
                        rv32_load_u32(em, RV_A0, next_pc as u32)?;
                        em.emit_u32_le(rv_i(reason_to_u32(reason) as i32, 0, 0x0, RV_A1, 0x13))?;
                        rv32_load_u32(em, RV_A2, 0x4A49_5433)?;
                        em.emit_u32_le(rv_i(2, 0, 0x0, RV_A7, 0x13))?; // a7 = SyscallId::ThreadExit (2)
                        em.emit_u32_le(0x0000_0073)?;                  // ecall
                    }
                }
            }
        }
    }
    Ok(())
}

// 後端 4：LoongArch64 (LA64) 原生無分支機器碼生成器（$a0 = state_ptr, $a1 = guest_mem_base）
// ============================================================================

const LA_A0: u32 = 4;
const LA_A1: u32 = 5;
const LA_A7: u32 = 11;
const LA_T0: u32 = 12;
const LA_T1: u32 = 13;
const LA_T2: u32 = 14;
const LA_T3: u32 = 15;
const LA_T4: u32 = 16;

#[inline]
const fn la_2ri12(op10: u32, imm12: u32, rj: u32, rd: u32) -> u32 {
    (op10 << 22) | ((imm12 & 0xFFF) << 10) | ((rj & 0x1F) << 5) | (rd & 0x1F)
}

#[inline]
const fn la_3r(op17: u32, rk: u32, rj: u32, rd: u32) -> u32 {
    (op17 << 15) | ((rk & 0x1F) << 10) | ((rj & 0x1F) << 5) | (rd & 0x1F)
}

#[inline]
const fn la_shift6(op16: u32, ui6: u32, rj: u32, rd: u32) -> u32 {
    (op16 << 16) | ((ui6 & 0x3F) << 10) | ((rj & 0x1F) << 5) | (rd & 0x1F)
}

#[inline]
const fn la_addi_d(rd: u32, rj: u32, si12: i32) -> u32 {
    la_2ri12(0x00B, (si12 as u32) & 0xFFF, rj, rd)
}
#[inline]
const fn la_sltui(rd: u32, rj: u32, si12: i32) -> u32 {
    la_2ri12(0x009, (si12 as u32) & 0xFFF, rj, rd)
}
#[inline]
const fn la_andi(rd: u32, rj: u32, ui12: u32) -> u32 {
    la_2ri12(0x00D, ui12, rj, rd)
}
#[inline]
const fn la_ori(rd: u32, rj: u32, ui12: u32) -> u32 {
    la_2ri12(0x00E, ui12, rj, rd)
}
#[inline]
const fn la_xori(rd: u32, rj: u32, ui12: u32) -> u32 {
    la_2ri12(0x00F, ui12, rj, rd)
}
#[inline]
const fn la_ld_d(rd: u32, rj: u32, si12: i32) -> u32 {
    la_2ri12(0x0A3, (si12 as u32) & 0xFFF, rj, rd)
}
#[inline]
const fn la_st_d(rd: u32, rj: u32, si12: i32) -> u32 {
    la_2ri12(0x0A7, (si12 as u32) & 0xFFF, rj, rd)
}
#[inline]
const fn la_ld_bu(rd: u32, rj: u32, si12: i32) -> u32 {
    la_2ri12(0x0A8, (si12 as u32) & 0xFFF, rj, rd)
}
#[inline]
const fn la_st_b(rd: u32, rj: u32, si12: i32) -> u32 {
    la_2ri12(0x0A4, (si12 as u32) & 0xFFF, rj, rd)
}
#[inline]
const fn la_add_d(rd: u32, rj: u32, rk: u32) -> u32 {
    la_3r(0x00021, rk, rj, rd) // 0x0010_8000
}
#[inline]
const fn la_sub_d(rd: u32, rj: u32, rk: u32) -> u32 {
    la_3r(0x00023, rk, rj, rd) // 0x0011_8000
}
#[inline]
const fn la_and(rd: u32, rj: u32, rk: u32) -> u32 {
    la_3r(0x00029, rk, rj, rd) // 0x0014_8000
}
#[inline]
const fn la_or(rd: u32, rj: u32, rk: u32) -> u32 {
    la_3r(0x0002A, rk, rj, rd) // 0x0015_0000
}
#[inline]
const fn la_slli_d(rd: u32, rj: u32, ui6: u32) -> u32 {
    la_shift6(0x0041, ui6, rj, rd)
}
#[inline]
const fn la_srli_d(rd: u32, rj: u32, ui6: u32) -> u32 {
    la_shift6(0x0045, ui6, rj, rd)
}

/// 免符號擴展陷阱之 LA64 64-bit 常數載入器（LoongArch ori 為零擴展 12-bit 無號立即數）
fn la64_load_u64(em: &mut CodeEmitter<'_>, rd: u32, val: u64) -> Result<(), JitCodegenError> {
    if val <= 0xFFF {
        return em.emit_u32_le(la_ori(rd, 0, val as u32));
    }
    let bytes = val.to_le_bytes();
    let mut top = 7usize;
    while top > 0 && bytes[top] == 0 {
        top -= 1;
    }
    em.emit_u32_le(la_ori(rd, 0, bytes[top] as u32))?;
    let mut pending_shift = 0u32;
    let mut idx = top;
    while idx > 0 {
        idx -= 1;
        pending_shift += 8;
        let b = bytes[idx];
        if b != 0 {
            em.emit_u32_le(la_slli_d(rd, rd, pending_shift))?;
            em.emit_u32_le(la_ori(rd, rd, b as u32))?;
            pending_shift = 0;
        }
    }
    if pending_shift > 0 {
        em.emit_u32_le(la_slli_d(rd, rd, pending_shift))?;
    }
    Ok(())
}

fn la64_update_zn_from_t0(em: &mut CodeEmitter<'_>) -> Result<(), JitCodegenError> {
    em.emit_u32_le(la_ld_d(LA_T2, LA_A0, OFF_FLAGS as i32))?;
    em.emit_u32_le(la_addi_d(LA_T4, 0, -4))?;
    em.emit_u32_le(la_and(LA_T2, LA_T2, LA_T4))?;
    em.emit_u32_le(la_sltui(LA_T1, LA_T0, 1))?;
    em.emit_u32_le(la_or(LA_T2, LA_T2, LA_T1))?;
    em.emit_u32_le(la_srli_d(LA_T1, LA_T0, 6))?;
    em.emit_u32_le(la_andi(LA_T1, LA_T1, 2))?;
    em.emit_u32_le(la_or(LA_T2, LA_T2, LA_T1))?;
    em.emit_u32_le(la_st_d(LA_T2, LA_A0, OFF_FLAGS as i32))
}

fn la64_update_zn_carry_from_raw_t0(
    em: &mut CodeEmitter<'_>,
    invert_carry: bool,
) -> Result<(), JitCodegenError> {
    em.emit_u32_le(la_srli_d(LA_T1, LA_T0, 6))?;
    em.emit_u32_le(la_andi(LA_T1, LA_T1, 6))?;
    if invert_carry {
        em.emit_u32_le(la_xori(LA_T1, LA_T1, 4))?;
    }
    em.emit_u32_le(la_andi(LA_T0, LA_T0, 0xFF))?;
    em.emit_u32_le(la_ld_d(LA_T2, LA_A0, OFF_FLAGS as i32))?;
    em.emit_u32_le(la_addi_d(LA_T4, 0, -8))?;
    em.emit_u32_le(la_and(LA_T2, LA_T2, LA_T4))?;
    em.emit_u32_le(la_or(LA_T2, LA_T2, LA_T1))?;
    em.emit_u32_le(la_sltui(LA_T1, LA_T0, 1))?;
    em.emit_u32_le(la_or(LA_T2, LA_T2, LA_T1))?;
    em.emit_u32_le(la_st_d(LA_T2, LA_A0, OFF_FLAGS as i32))
}

fn emit_loongarch64_block(
    ir: &IrBlock,
    epilogue: JitEpilogueKind,
    em: &mut CodeEmitter<'_>,
) -> Result<(), JitCodegenError> {
    let total_ops = ir.op_count as i32;

    for &op in ir.ops() {
        match op {
            IrOp::Nop => em.emit_u32_le(la_andi(0, 0, 0))?, // nop (andi $zero, $zero, 0)
            IrOp::LoadImm8 {
                dst,
                imm,
                update_zn,
            } => {
                em.emit_u32_le(la_ori(LA_T0, 0, imm as u32))?;
                em.emit_u32_le(la_st_d(LA_T0, LA_A0, (dst.idx() * 8) as i32))?;
                if update_zn {
                    la64_update_zn_from_t0(em)?;
                }
            }
            IrOp::Move8 {
                dst,
                src,
                update_zn,
            } => {
                em.emit_u32_le(la_ld_d(LA_T0, LA_A0, (src.idx() * 8) as i32))?;
                em.emit_u32_le(la_andi(LA_T0, LA_T0, 0xFF))?;
                em.emit_u32_le(la_st_d(LA_T0, LA_A0, (dst.idx() * 8) as i32))?;
                if update_zn {
                    la64_update_zn_from_t0(em)?;
                }
            }
            IrOp::Add8 {
                dst,
                lhs,
                rhs,
                update_flags,
            } => {
                em.emit_u32_le(la_ld_d(LA_T0, LA_A0, (lhs.idx() * 8) as i32))?;
                em.emit_u32_le(la_andi(LA_T0, LA_T0, 0xFF))?;
                em.emit_u32_le(la_ld_d(LA_T1, LA_A0, (rhs.idx() * 8) as i32))?;
                em.emit_u32_le(la_andi(LA_T1, LA_T1, 0xFF))?;
                em.emit_u32_le(la_add_d(LA_T0, LA_T0, LA_T1))?;
                if update_flags {
                    la64_update_zn_carry_from_raw_t0(em, false)?;
                } else {
                    em.emit_u32_le(la_andi(LA_T0, LA_T0, 0xFF))?;
                }
                em.emit_u32_le(la_st_d(LA_T0, LA_A0, (dst.idx() * 8) as i32))?;
            }
            IrOp::AddImm8 {
                dst,
                src,
                imm,
                update_flags,
            } => {
                em.emit_u32_le(la_ld_d(LA_T0, LA_A0, (src.idx() * 8) as i32))?;
                em.emit_u32_le(la_andi(LA_T0, LA_T0, 0xFF))?;
                em.emit_u32_le(la_addi_d(LA_T0, LA_T0, imm as i32))?;
                if update_flags {
                    la64_update_zn_carry_from_raw_t0(em, false)?;
                } else {
                    em.emit_u32_le(la_andi(LA_T0, LA_T0, 0xFF))?;
                }
                em.emit_u32_le(la_st_d(LA_T0, LA_A0, (dst.idx() * 8) as i32))?;
            }
            IrOp::SubImm8 {
                dst,
                src,
                imm,
                update_flags,
            } => {
                em.emit_u32_le(la_ld_d(LA_T0, LA_A0, (src.idx() * 8) as i32))?;
                em.emit_u32_le(la_andi(LA_T0, LA_T0, 0xFF))?;
                em.emit_u32_le(la_ori(LA_T1, 0, imm as u32))?;
                em.emit_u32_le(la_sub_d(LA_T0, LA_T0, LA_T1))?;
                if update_flags {
                    la64_update_zn_carry_from_raw_t0(em, true)?;
                } else {
                    em.emit_u32_le(la_andi(LA_T0, LA_T0, 0xFF))?;
                }
                em.emit_u32_le(la_st_d(LA_T0, LA_A0, (dst.idx() * 8) as i32))?;
            }
            IrOp::XorImm8 {
                dst,
                src,
                imm,
                update_zn,
            } => {
                em.emit_u32_le(la_ld_d(LA_T0, LA_A0, (src.idx() * 8) as i32))?;
                em.emit_u32_le(la_xori(LA_T0, LA_T0, imm as u32))?;
                em.emit_u32_le(la_andi(LA_T0, LA_T0, 0xFF))?;
                em.emit_u32_le(la_st_d(LA_T0, LA_A0, (dst.idx() * 8) as i32))?;
                if update_zn {
                    la64_update_zn_from_t0(em)?;
                }
            }
            IrOp::LoadGuest8 {
                dst,
                guest_addr,
                update_zn,
            } => {
                la64_load_u64(em, LA_T1, guest_addr as u64)?;
                em.emit_u32_le(la_add_d(LA_T1, LA_A1, LA_T1))?;
                em.emit_u32_le(la_ld_bu(LA_T0, LA_T1, 0))?;
                em.emit_u32_le(la_st_d(LA_T0, LA_A0, (dst.idx() * 8) as i32))?;
                if update_zn {
                    la64_update_zn_from_t0(em)?;
                }
            }
            IrOp::LoadGuest8Indexed {
                dst,
                base_addr,
                index,
                update_zn,
            } => {
                em.emit_u32_le(la_ld_d(LA_T1, LA_A0, (index.idx() * 8) as i32))?;
                em.emit_u32_le(la_andi(LA_T1, LA_T1, 0xFF))?;
                la64_load_u64(em, LA_T3, base_addr as u64)?;
                em.emit_u32_le(la_add_d(LA_T1, LA_T1, LA_T3))?;
                em.emit_u32_le(la_add_d(LA_T1, LA_A1, LA_T1))?;
                em.emit_u32_le(la_ld_bu(LA_T0, LA_T1, 0))?;
                em.emit_u32_le(la_st_d(LA_T0, LA_A0, (dst.idx() * 8) as i32))?;
                if update_zn {
                    la64_update_zn_from_t0(em)?;
                }
            }
            IrOp::StoreGuest8 { src, guest_addr } => {
                em.emit_u32_le(la_ld_d(LA_T0, LA_A0, (src.idx() * 8) as i32))?;
                la64_load_u64(em, LA_T1, guest_addr as u64)?;
                em.emit_u32_le(la_add_d(LA_T1, LA_A1, LA_T1))?;
                em.emit_u32_le(la_st_b(LA_T0, LA_T1, 0))?;
            }
            IrOp::Fence { kind } => {
                let _ = kind;
                em.emit_u32_le(0x3872_0000)?; // dbar 0 (LoongArch full completion memory barrier)
                em.emit_u32_le(la_ld_d(LA_T2, LA_A0, OFF_FENCES as i32))?;
                em.emit_u32_le(la_addi_d(LA_T2, LA_T2, 1))?;
                em.emit_u32_le(la_st_d(LA_T2, LA_A0, OFF_FENCES as i32))?;
                em.fences_emitted = em.fences_emitted.saturating_add(1);
            }
            IrOp::ExitBlock { next_pc, reason } => {
                em.emit_u32_le(la_ld_d(LA_T2, LA_A0, OFF_RETIRED as i32))?;
                em.emit_u32_le(la_addi_d(LA_T2, LA_T2, total_ops))?;
                em.emit_u32_le(la_st_d(LA_T2, LA_A0, OFF_RETIRED as i32))?;

                la64_load_u64(em, LA_T0, next_pc)?;
                em.emit_u32_le(la_st_d(LA_T0, LA_A0, OFF_PC as i32))?;

                match epilogue {
                    JitEpilogueKind::ReturnToDispatcher => {
                        em.emit_u32_le(la_ori(LA_A0, 0, reason_to_u32(reason)))?;
                        em.emit_u32_le(0x4C00_0020)?; // jirl $zero, $ra, 0 (ret)
                    }
                    JitEpilogueKind::SyscallExit => {
                        let tag = pack_jit_exit_tag(reason, next_pc);
                        la64_load_u64(em, LA_A0, tag)?;
                        em.emit_u32_le(la_ori(LA_A7, 0, 2))?; // $a7 = SyscallId::ThreadExit (2)
                        em.emit_u32_le(0x002B_0000)?;         // syscall 0
                    }
                }
                return Ok(());
            }
        }
    }
    Ok(())
}


// ============================================================================
// 後端 5：IBM z/Architecture (s390x) 原生大端機器碼生成器
// ABI: %r2 = state_ptr (Little-Endian GuestCpuState), %r3 = guest_mem_base
// 利用硬體 LRVG (0xE3..0F) / STRVG (0xE3..2F) 零開銷直讀直寫 LE 狀態欄位
// Scratch: %r8, %r9, %r10, %r11；StrongTso 記憶體模型（零額外 TSO 柵欄）
// ============================================================================

const S390_R1: u8 = 1;
const S390_R2: u8 = 2;
const S390_R3: u8 = 3;
const S390_R4: u8 = 4;
const S390_R8: u8 = 8;
const S390_R9: u8 = 9;
const S390_R10: u8 = 10;
const S390_R11: u8 = 11;

fn s390_rre(em: &mut CodeEmitter<'_>, op2: u8, r1: u8, r2: u8) -> Result<(), JitCodegenError> {
    em.emit_bytes(&[0xB9, op2, 0x00, (r1 << 4) | (r2 & 0x0F)])
}

fn s390_ri_a7(em: &mut CodeEmitter<'_>, minor: u8, r1: u8, imm: i16) -> Result<(), JitCodegenError> {
    let ib = imm.to_be_bytes();
    em.emit_bytes(&[0xA7, (r1 << 4) | (minor & 0x0F), ib[0], ib[1]])
}

fn s390_ril_c0(em: &mut CodeEmitter<'_>, minor: u8, r1: u8, imm: u32) -> Result<(), JitCodegenError> {
    let ib = imm.to_be_bytes();
    em.emit_bytes(&[0xC0, (r1 << 4) | (minor & 0x0F), ib[0], ib[1], ib[2], ib[3]])
}

fn s390_rxy(
    em: &mut CodeEmitter<'_>,
    op1: u8,
    op2: u8,
    r1: u8,
    x2: u8,
    b2: u8,
    disp: u32,
) -> Result<(), JitCodegenError> {
    let dl = (disp & 0xFFF) as u16;
    let dh = ((disp >> 12) & 0xFF) as u8;
    em.emit_bytes(&[
        op1,
        (r1 << 4) | (x2 & 0x0F),
        (b2 << 4) | (((dl >> 8) as u8) & 0x0F),
        (dl & 0xFF) as u8,
        dh,
        op2,
    ])
}

fn s390_rsy_shift(
    em: &mut CodeEmitter<'_>,
    op2: u8,
    r1: u8,
    r3: u8,
    shift: u8,
) -> Result<(), JitCodegenError> {
    em.emit_bytes(&[0xEB, (r1 << 4) | (r3 & 0x0F), 0x00, shift & 0x3F, 0x00, op2])
}

fn s390_lrvg_state(em: &mut CodeEmitter<'_>, rd: u8, off: u32) -> Result<(), JitCodegenError> {
    s390_rxy(em, 0xE3, 0x0F, rd, 0, S390_R2, off) // LRVG rd, off(%r2)
}

fn s390_strvg_state(em: &mut CodeEmitter<'_>, rs: u8, off: u32) -> Result<(), JitCodegenError> {
    s390_rxy(em, 0xE3, 0x2F, rs, 0, S390_R2, off) // STRVG rs, off(%r2)
}

fn s390_load_u64(em: &mut CodeEmitter<'_>, rd: u8, val: u64) -> Result<(), JitCodegenError> {
    let hi = (val >> 32) as u32;
    let lo = val as u32;
    if hi == 0 {
        if lo <= 0x7FFF {
            s390_ri_a7(em, 0x09, rd, lo as i16) // LGHI rd, lo
        } else {
            s390_ril_c0(em, 0x0F, rd, lo) // LLILF rd, lo
        }
    } else {
        s390_ril_c0(em, 0x0E, rd, hi)?; // LLIHF rd, hi
        if lo != 0 {
            s390_ril_c0(em, 0x0D, rd, lo)?; // OILF rd, lo
        }
        Ok(())
    }
}

fn s390_mask_r8_u8(em: &mut CodeEmitter<'_>) -> Result<(), JitCodegenError> {
    s390_ri_a7(em, 0x09, S390_R11, 0x00FF)?;
    s390_rre(em, 0x80, S390_R8, S390_R11) // NGR %r8, %r11
}

fn s390_update_zn_from_r8(em: &mut CodeEmitter<'_>) -> Result<(), JitCodegenError> {
    s390_lrvg_state(em, S390_R9, OFF_FLAGS)?;
    s390_ri_a7(em, 0x09, S390_R11, -4)?;
    s390_rre(em, 0x80, S390_R9, S390_R11)?; // flags &= !3
    // Z flag: %r8 == 0 -> bit 0
    s390_rre(em, 0x02, S390_R8, S390_R8)?;  // LTGR %r8, %r8
    s390_ri_a7(em, 0x09, S390_R10, 1)?;
    em.emit_bytes(&[0xA7, 0x84, 0x00, 0x04])?; // BRC 8, +8 bytes
    s390_ri_a7(em, 0x09, S390_R10, 0)?;
    s390_rre(em, 0x81, S390_R9, S390_R10)?; // OGR %r9, %r10
    // N flag: (%r8 >> 6) & 2 -> bit 1
    s390_rsy_shift(em, 0x0C, S390_R10, S390_R8, 6)?; // SRLG %r10, %r8, 6
    s390_ri_a7(em, 0x09, S390_R11, 2)?;
    s390_rre(em, 0x80, S390_R10, S390_R11)?;
    s390_rre(em, 0x81, S390_R9, S390_R10)?;
    s390_strvg_state(em, S390_R9, OFF_FLAGS)
}

fn s390_update_zn_carry_from_raw_r8(
    em: &mut CodeEmitter<'_>,
    invert_carry: bool,
) -> Result<(), JitCodegenError> {
    // N|C = (%r8 >> 6) & 6
    s390_rsy_shift(em, 0x0C, S390_R10, S390_R8, 6)?; // SRLG %r10, %r8, 6
    s390_ri_a7(em, 0x09, S390_R11, 6)?;
    s390_rre(em, 0x80, S390_R10, S390_R11)?;
    if invert_carry {
        s390_ril_c0(em, 0x07, S390_R10, 4)?; // XILF %r10, 4
    }
    s390_mask_r8_u8(em)?;
    s390_lrvg_state(em, S390_R9, OFF_FLAGS)?;
    s390_ri_a7(em, 0x09, S390_R11, -8)?;
    s390_rre(em, 0x80, S390_R9, S390_R11)?; // flags &= !7
    s390_rre(em, 0x81, S390_R9, S390_R10)?; // apply N|C
    // Z flag: %r8 == 0 -> bit 0
    s390_rre(em, 0x02, S390_R8, S390_R8)?;
    s390_ri_a7(em, 0x09, S390_R10, 1)?;
    em.emit_bytes(&[0xA7, 0x84, 0x00, 0x04])?; // BRC 8, +8 bytes
    s390_ri_a7(em, 0x09, S390_R10, 0)?;
    s390_rre(em, 0x81, S390_R9, S390_R10)?;
    s390_strvg_state(em, S390_R9, OFF_FLAGS)
}

fn emit_s390x_block(
    ir: &IrBlock,
    epilogue: JitEpilogueKind,
    em: &mut CodeEmitter<'_>,
) -> Result<(), JitCodegenError> {
    let total_ops = ir.op_count as i16;

    for &op in ir.ops() {
        match op {
            IrOp::Nop => em.emit_bytes(&[0x07, 0x00])?, // bcr 0, 0
            IrOp::LoadImm8 {
                dst,
                imm,
                update_zn,
            } => {
                s390_ri_a7(em, 0x09, S390_R8, imm as i16)?;
                s390_strvg_state(em, S390_R8, (dst.idx() * 8) as u32)?;
                if update_zn {
                    s390_update_zn_from_r8(em)?;
                }
            }
            IrOp::Move8 {
                dst,
                src,
                update_zn,
            } => {
                s390_lrvg_state(em, S390_R8, (src.idx() * 8) as u32)?;
                s390_mask_r8_u8(em)?;
                s390_strvg_state(em, S390_R8, (dst.idx() * 8) as u32)?;
                if update_zn {
                    s390_update_zn_from_r8(em)?;
                }
            }
            IrOp::Add8 {
                dst,
                lhs,
                rhs,
                update_flags,
            } => {
                s390_lrvg_state(em, S390_R8, (lhs.idx() * 8) as u32)?;
                s390_mask_r8_u8(em)?;
                s390_lrvg_state(em, S390_R9, (rhs.idx() * 8) as u32)?;
                s390_ri_a7(em, 0x09, S390_R11, 0x00FF)?;
                s390_rre(em, 0x80, S390_R9, S390_R11)?;
                s390_rre(em, 0x08, S390_R8, S390_R9)?; // AGR %r8, %r9
                if update_flags {
                    s390_update_zn_carry_from_raw_r8(em, false)?;
                } else {
                    s390_mask_r8_u8(em)?;
                }
                s390_strvg_state(em, S390_R8, (dst.idx() * 8) as u32)?;
            }
            IrOp::AddImm8 {
                dst,
                src,
                imm,
                update_flags,
            } => {
                s390_lrvg_state(em, S390_R8, (src.idx() * 8) as u32)?;
                s390_mask_r8_u8(em)?;
                s390_ri_a7(em, 0x0B, S390_R8, imm as i16)?; // AGHI %r8, imm
                if update_flags {
                    s390_update_zn_carry_from_raw_r8(em, false)?;
                } else {
                    s390_mask_r8_u8(em)?;
                }
                s390_strvg_state(em, S390_R8, (dst.idx() * 8) as u32)?;
            }
            IrOp::SubImm8 {
                dst,
                src,
                imm,
                update_flags,
            } => {
                s390_lrvg_state(em, S390_R8, (src.idx() * 8) as u32)?;
                s390_mask_r8_u8(em)?;
                s390_ri_a7(em, 0x09, S390_R9, imm as i16)?;
                s390_rre(em, 0x09, S390_R8, S390_R9)?; // SGR %r8, %r9
                if update_flags {
                    s390_update_zn_carry_from_raw_r8(em, true)?;
                } else {
                    s390_mask_r8_u8(em)?;
                }
                s390_strvg_state(em, S390_R8, (dst.idx() * 8) as u32)?;
            }
            IrOp::XorImm8 {
                dst,
                src,
                imm,
                update_zn,
            } => {
                s390_lrvg_state(em, S390_R8, (src.idx() * 8) as u32)?;
                s390_ril_c0(em, 0x07, S390_R8, imm as u32)?; // XILF %r8, imm
                s390_mask_r8_u8(em)?;
                s390_strvg_state(em, S390_R8, (dst.idx() * 8) as u32)?;
                if update_zn {
                    s390_update_zn_from_r8(em)?;
                }
            }
            IrOp::LoadGuest8 {
                dst,
                guest_addr,
                update_zn,
            } => {
                s390_load_u64(em, S390_R9, guest_addr as u64)?;
                s390_rxy(em, 0xE3, 0x90, S390_R8, S390_R9, S390_R3, 0)?; // LLGC %r8, 0(%r9,%r3)
                s390_strvg_state(em, S390_R8, (dst.idx() * 8) as u32)?;
                if update_zn {
                    s390_update_zn_from_r8(em)?;
                }
            }
            IrOp::LoadGuest8Indexed {
                dst,
                base_addr,
                index,
                update_zn,
            } => {
                s390_lrvg_state(em, S390_R9, (index.idx() * 8) as u32)?;
                s390_ri_a7(em, 0x09, S390_R11, 0x00FF)?;
                s390_rre(em, 0x80, S390_R9, S390_R11)?;
                s390_load_u64(em, S390_R10, base_addr as u64)?;
                s390_rre(em, 0x08, S390_R9, S390_R10)?; // AGR %r9, %r10
                s390_rxy(em, 0xE3, 0x90, S390_R8, S390_R9, S390_R3, 0)?; // LLGC %r8, 0(%r9,%r3)
                s390_strvg_state(em, S390_R8, (dst.idx() * 8) as u32)?;
                if update_zn {
                    s390_update_zn_from_r8(em)?;
                }
            }
            IrOp::StoreGuest8 { src, guest_addr } => {
                s390_lrvg_state(em, S390_R8, (src.idx() * 8) as u32)?;
                s390_load_u64(em, S390_R9, guest_addr as u64)?;
                // RX STC %r8, 0(%r9,%r3) (可由 s390x_decode_exact_fault_va 精確解碼 SMC 斷頁 byte)
                em.emit_bytes(&[0x42, (S390_R8 << 4) | S390_R9, S390_R3 << 4, 0x00])?;
            }
            IrOp::Fence { kind } => {
                let _ = kind;
                em.emit_bytes(&[0x07, 0xE0])?; // bcr 14, 0 (fast serialization)
                s390_lrvg_state(em, S390_R9, OFF_FENCES)?;
                s390_ri_a7(em, 0x0B, S390_R9, 1)?;
                s390_strvg_state(em, S390_R9, OFF_FENCES)?;
                em.fences_emitted = em.fences_emitted.saturating_add(1);
            }
            IrOp::ExitBlock { next_pc, reason } => {
                s390_lrvg_state(em, S390_R9, OFF_RETIRED)?;
                s390_ri_a7(em, 0x0B, S390_R9, total_ops)?;
                s390_strvg_state(em, S390_R9, OFF_RETIRED)?;

                s390_load_u64(em, S390_R8, next_pc)?;
                s390_strvg_state(em, S390_R8, OFF_PC)?;

                match epilogue {
                    JitEpilogueKind::ReturnToDispatcher => {
                        s390_ri_a7(em, 0x09, S390_R2, reason_to_u32(reason) as i16)?;
                        em.emit_bytes(&[0x07, 0xFE])?; // br %r14
                    }
                    JitEpilogueKind::SyscallExit => {
                        let tag = pack_jit_exit_tag(reason, next_pc);
                        s390_load_u64(em, S390_R2, tag)?;
                        s390_ri_a7(em, 0x09, S390_R4, 0)?; // 清除 args[2] 防止誤撞 JIT3 哨兵
                        s390_ri_a7(em, 0x09, S390_R1, 2)?; // SyscallId::ThreadExit
                        em.emit_bytes(&[0x0A, 0x00])?;     // svc 0
                    }
                }
                return Ok(());
            }
        }
    }
    Ok(())
}


// ============================================================================
// 後端 6：Qualcomm Hexagon V68 (32-bit VLIW, LE) 原生無分支機器碼生成器
// 入口暫存器：r0 = state_ptr (存於 r14), r1 = guest_mem_base (存於 r15)
// 寫入 GuestCpuState u64 欄位同步清零高 32-bit；SyscallExit 採 r0=next_pc, r1=reason, r2="JIT3", r6=2, trap0(#1)
// 所有編碼皆與 LLVM target-cpu=hexagonv68 實測字組 100% 核對一致
// ============================================================================

const HEX_R0: u32 = 0;
const HEX_R1: u32 = 1;
const HEX_R2: u32 = 2;
const HEX_R6: u32 = 6;
const HEX_R8: u32 = 8;
const HEX_R9: u32 = 9;
const HEX_R10: u32 = 10;
const HEX_R11: u32 = 11;
const HEX_R14: u32 = 14;
const HEX_R15: u32 = 15;

const HEX_BARRIER: u32 = 0xA800_C000;
const HEX_TRAP0_1: u32 = 0x5400_C004;
const HEX_JUMPR_R31: u32 = 0x529F_C000;

#[inline]
const fn hex_immext(val: u32) -> u32 {
    let u = val >> 6;
    ((u >> 14) << 16) | 0x4000 | (u & 0x3FFF)
}

#[inline]
const fn hex_mov_rr(rd: u32, rs: u32) -> u32 {
    0x7060_C000 | ((rs & 0x1F) << 16) | (rd & 0x1F)
}

#[inline]
const fn hex_mov_imm_small(rd: u32, u9: u32) -> u32 {
    0x7800_C000 | ((u9 & 0x1FF) << 5) | (rd & 0x1F)
}

fn hex_load_u32(em: &mut CodeEmitter<'_>, rd: u32, val: u32) -> Result<(), JitCodegenError> {
    if val <= 0x1FF {
        em.emit_u32_le(hex_mov_imm_small(rd, val))
    } else {
        em.emit_u32_le(hex_immext(val))?;
        em.emit_u32_le(hex_mov_imm_small(rd, val & 0x3F))
    }
}

#[inline]
const fn hex_add_rr(rd: u32, rs: u32, rt: u32) -> u32 {
    0xF300_C000 | ((rs & 0x1F) << 16) | ((rt & 0x1F) << 8) | (rd & 0x1F)
}

/// Hexagon ISA `Rd = sub(a, b)` = `a - b`（編碼欄位：b 位於 [20:16]，a 位於 [12:8]）
#[inline]
const fn hex_sub_rr(rd: u32, a: u32, b: u32) -> u32 {
    0xF320_C000 | ((b & 0x1F) << 16) | ((a & 0x1F) << 8) | (rd & 0x1F)
}

#[inline]
const fn hex_xor_rr(rd: u32, rs: u32, rt: u32) -> u32 {
    0xF160_C000 | ((rs & 0x1F) << 16) | ((rt & 0x1F) << 8) | (rd & 0x1F)
}

#[inline]
const fn hex_or_rr(rd: u32, rs: u32, rt: u32) -> u32 {
    0xF120_C000 | ((rs & 0x1F) << 16) | ((rt & 0x1F) << 8) | (rd & 0x1F)
}

#[inline]
const fn hex_and_u8(rd: u32, rs: u32) -> u32 {
    0x7600_C000 | ((rs & 0x1F) << 16) | (0xFF << 5) | (rd & 0x1F)
}

#[inline]
const fn hex_add_imm(rd: u32, rs: u32, imm: i16) -> u32 {
    let u = (imm as i32 as u32) & 0xFFFF;
    0xB000_C000 | ((u >> 9) << 21) | ((rs & 0x1F) << 16) | ((u & 0x1FF) << 5) | (rd & 0x1F)
}

#[inline]
const fn hex_lsr_imm(rd: u32, rs: u32, sh: u32) -> u32 {
    0x8C00_C020 | ((rs & 0x1F) << 16) | ((sh & 0x1F) << 8) | (rd & 0x1F)
}

#[inline]
const fn hex_asl_imm(rd: u32, rs: u32, sh: u32) -> u32 {
    0x8C00_C040 | ((rs & 0x1F) << 16) | ((sh & 0x1F) << 8) | (rd & 0x1F)
}

#[inline]
const fn hex_memw_load(rd: u32, base: u32, off: u32) -> u32 {
    0x9180_C000 | ((base & 0x1F) << 16) | (((off / 4) & 0x7FF) << 5) | (rd & 0x1F)
}

#[inline]
const fn hex_memw_store(base: u32, off: u32, rt: u32) -> u32 {
    0xA180_C000 | ((base & 0x1F) << 16) | ((rt & 0x1F) << 8) | ((off / 4) & 0x3F)
}

#[inline]
const fn hex_memub_load0(rd: u32, base: u32) -> u32 {
    0x9120_C000 | ((base & 0x1F) << 16) | (rd & 0x1F)
}

#[inline]
const fn hex_memb_store0(base: u32, rt: u32) -> u32 {
    0xA100_C000 | ((base & 0x1F) << 16) | ((rt & 0x1F) << 8)
}

#[inline]
const fn hex_cmp_eq_zero(rs: u32) -> u32 {
    0x7500_C000 | ((rs & 0x1F) << 16)
}

#[inline]
const fn hex_tstbit_p0(rs: u32, bit: u32) -> u32 {
    0x8500_C000 | ((rs & 0x1F) << 16) | ((bit & 0x1F) << 8)
}

#[inline]
const fn hex_mux_p0_u8_or_zero(rd: u32, true_val: u32) -> u32 {
    0x7A00_C000 | ((true_val & 0xFF) << 5) | (rd & 0x1F)
}

#[inline]
fn hex_store_state_u32(
    em: &mut CodeEmitter<'_>,
    rs: u32,
    off: u32,
) -> Result<(), JitCodegenError> {
    em.emit_u32_le(hex_memw_store(HEX_R14, off, rs))?;
    em.emit_u32_le(hex_mov_imm_small(HEX_R11, 0))?;
    em.emit_u32_le(hex_memw_store(HEX_R14, off + 4, HEX_R11))
}

fn hex_update_zn_from_r8(em: &mut CodeEmitter<'_>) -> Result<(), JitCodegenError> {
    em.emit_u32_le(hex_memw_load(HEX_R10, HEX_R14, OFF_FLAGS as u32))?;
    em.emit_u32_le(hex_lsr_imm(HEX_R10, HEX_R10, 2))?;
    em.emit_u32_le(hex_asl_imm(HEX_R10, HEX_R10, 2))?;
    em.emit_u32_le(hex_cmp_eq_zero(HEX_R8))?;
    em.emit_u32_le(hex_mux_p0_u8_or_zero(HEX_R9, 1))?;
    em.emit_u32_le(hex_or_rr(HEX_R10, HEX_R10, HEX_R9))?;
    em.emit_u32_le(hex_tstbit_p0(HEX_R8, 7))?;
    em.emit_u32_le(hex_mux_p0_u8_or_zero(HEX_R9, 2))?;
    em.emit_u32_le(hex_or_rr(HEX_R10, HEX_R10, HEX_R9))?;
    hex_store_state_u32(em, HEX_R10, OFF_FLAGS as u32)
}

fn hex_update_zn_carry_from_raw_r8(
    em: &mut CodeEmitter<'_>,
    invert_carry: bool,
) -> Result<(), JitCodegenError> {
    em.emit_u32_le(hex_memw_load(HEX_R10, HEX_R14, OFF_FLAGS as u32))?;
    em.emit_u32_le(hex_lsr_imm(HEX_R10, HEX_R10, 3))?;
    em.emit_u32_le(hex_asl_imm(HEX_R10, HEX_R10, 3))?;
    em.emit_u32_le(hex_tstbit_p0(HEX_R8, 7))?;
    em.emit_u32_le(hex_mux_p0_u8_or_zero(HEX_R9, 2))?;
    em.emit_u32_le(hex_or_rr(HEX_R10, HEX_R10, HEX_R9))?;
    em.emit_u32_le(hex_tstbit_p0(HEX_R8, 8))?;
    em.emit_u32_le(hex_mux_p0_u8_or_zero(HEX_R9, 4))?;
    if invert_carry {
        em.emit_u32_le(hex_mov_imm_small(HEX_R11, 4))?;
        em.emit_u32_le(hex_xor_rr(HEX_R9, HEX_R9, HEX_R11))?;
    }
    em.emit_u32_le(hex_or_rr(HEX_R10, HEX_R10, HEX_R9))?;
    em.emit_u32_le(hex_and_u8(HEX_R8, HEX_R8))?;
    em.emit_u32_le(hex_cmp_eq_zero(HEX_R8))?;
    em.emit_u32_le(hex_mux_p0_u8_or_zero(HEX_R9, 1))?;
    em.emit_u32_le(hex_or_rr(HEX_R10, HEX_R10, HEX_R9))?;
    hex_store_state_u32(em, HEX_R10, OFF_FLAGS as u32)
}

fn emit_hexagon_block(
    ir: &IrBlock,
    epilogue: JitEpilogueKind,
    em: &mut CodeEmitter<'_>,
) -> Result<(), JitCodegenError> {
    let total_ops = ir.op_count as i16;
    // 保存 state_ptr (r0) 與 guest_mem_base (r1) 至 r14/r15，騰出 r0..r6 供 SyscallExit 使用
    em.emit_u32_le(hex_mov_rr(HEX_R14, HEX_R0))?;
    em.emit_u32_le(hex_mov_rr(HEX_R15, HEX_R1))?;

    for &op in ir.ops() {
        match op {
            IrOp::Nop => em.emit_u32_le(hex_mov_rr(HEX_R11, HEX_R11))?,
            IrOp::LoadImm8 {
                dst,
                imm,
                update_zn,
            } => {
                em.emit_u32_le(hex_mov_imm_small(HEX_R8, imm as u32))?;
                hex_store_state_u32(em, HEX_R8, (dst.idx() * 8) as u32)?;
                if update_zn {
                    hex_update_zn_from_r8(em)?;
                }
            }
            IrOp::Move8 {
                dst,
                src,
                update_zn,
            } => {
                em.emit_u32_le(hex_memw_load(HEX_R8, HEX_R14, (src.idx() * 8) as u32))?;
                em.emit_u32_le(hex_and_u8(HEX_R8, HEX_R8))?;
                hex_store_state_u32(em, HEX_R8, (dst.idx() * 8) as u32)?;
                if update_zn {
                    hex_update_zn_from_r8(em)?;
                }
            }
            IrOp::Add8 {
                dst,
                lhs,
                rhs,
                update_flags,
            } => {
                em.emit_u32_le(hex_memw_load(HEX_R8, HEX_R14, (lhs.idx() * 8) as u32))?;
                em.emit_u32_le(hex_and_u8(HEX_R8, HEX_R8))?;
                em.emit_u32_le(hex_memw_load(HEX_R9, HEX_R14, (rhs.idx() * 8) as u32))?;
                em.emit_u32_le(hex_and_u8(HEX_R9, HEX_R9))?;
                em.emit_u32_le(hex_add_rr(HEX_R8, HEX_R8, HEX_R9))?;
                if update_flags {
                    hex_update_zn_carry_from_raw_r8(em, false)?;
                } else {
                    em.emit_u32_le(hex_and_u8(HEX_R8, HEX_R8))?;
                }
                hex_store_state_u32(em, HEX_R8, (dst.idx() * 8) as u32)?;
            }
            IrOp::AddImm8 {
                dst,
                src,
                imm,
                update_flags,
            } => {
                em.emit_u32_le(hex_memw_load(HEX_R8, HEX_R14, (src.idx() * 8) as u32))?;
                em.emit_u32_le(hex_and_u8(HEX_R8, HEX_R8))?;
                em.emit_u32_le(hex_add_imm(HEX_R8, HEX_R8, imm as i16))?;
                if update_flags {
                    hex_update_zn_carry_from_raw_r8(em, false)?;
                } else {
                    em.emit_u32_le(hex_and_u8(HEX_R8, HEX_R8))?;
                }
                hex_store_state_u32(em, HEX_R8, (dst.idx() * 8) as u32)?;
            }
            IrOp::SubImm8 {
                dst,
                src,
                imm,
                update_flags,
            } => {
                em.emit_u32_le(hex_memw_load(HEX_R8, HEX_R14, (src.idx() * 8) as u32))?;
                em.emit_u32_le(hex_and_u8(HEX_R8, HEX_R8))?;
                em.emit_u32_le(hex_mov_imm_small(HEX_R9, imm as u32))?;
                em.emit_u32_le(hex_sub_rr(HEX_R8, HEX_R8, HEX_R9))?;
                if update_flags {
                    hex_update_zn_carry_from_raw_r8(em, true)?;
                } else {
                    em.emit_u32_le(hex_and_u8(HEX_R8, HEX_R8))?;
                }
                hex_store_state_u32(em, HEX_R8, (dst.idx() * 8) as u32)?;
            }
            IrOp::XorImm8 {
                dst,
                src,
                imm,
                update_zn,
            } => {
                em.emit_u32_le(hex_memw_load(HEX_R8, HEX_R14, (src.idx() * 8) as u32))?;
                em.emit_u32_le(hex_mov_imm_small(HEX_R9, imm as u32))?;
                em.emit_u32_le(hex_xor_rr(HEX_R8, HEX_R8, HEX_R9))?;
                em.emit_u32_le(hex_and_u8(HEX_R8, HEX_R8))?;
                hex_store_state_u32(em, HEX_R8, (dst.idx() * 8) as u32)?;
                if update_zn {
                    hex_update_zn_from_r8(em)?;
                }
            }
            IrOp::LoadGuest8 {
                dst,
                guest_addr,
                update_zn,
            } => {
                hex_load_u32(em, HEX_R9, guest_addr)?;
                em.emit_u32_le(hex_add_rr(HEX_R9, HEX_R9, HEX_R15))?;
                em.emit_u32_le(hex_memub_load0(HEX_R8, HEX_R9))?;
                hex_store_state_u32(em, HEX_R8, (dst.idx() * 8) as u32)?;
                if update_zn {
                    hex_update_zn_from_r8(em)?;
                }
            }
            IrOp::LoadGuest8Indexed {
                dst,
                base_addr,
                index,
                update_zn,
            } => {
                em.emit_u32_le(hex_memw_load(HEX_R8, HEX_R14, (index.idx() * 8) as u32))?;
                em.emit_u32_le(hex_and_u8(HEX_R8, HEX_R8))?;
                hex_load_u32(em, HEX_R9, base_addr)?;
                em.emit_u32_le(hex_add_rr(HEX_R9, HEX_R9, HEX_R8))?;
                em.emit_u32_le(hex_add_rr(HEX_R9, HEX_R9, HEX_R15))?;
                em.emit_u32_le(hex_memub_load0(HEX_R8, HEX_R9))?;
                hex_store_state_u32(em, HEX_R8, (dst.idx() * 8) as u32)?;
                if update_zn {
                    hex_update_zn_from_r8(em)?;
                }
            }
            IrOp::StoreGuest8 { src, guest_addr } => {
                em.emit_u32_le(hex_memw_load(HEX_R8, HEX_R14, (src.idx() * 8) as u32))?;
                hex_load_u32(em, HEX_R9, guest_addr)?;
                em.emit_u32_le(hex_add_rr(HEX_R9, HEX_R9, HEX_R15))?;
                em.emit_u32_le(hex_memb_store0(HEX_R9, HEX_R8))?;
            }
            IrOp::Fence { .. } => {
                em.emit_u32_le(HEX_BARRIER)?;
                em.emit_u32_le(hex_memw_load(HEX_R10, HEX_R14, OFF_FENCES as u32))?;
                em.emit_u32_le(hex_add_imm(HEX_R10, HEX_R10, 1))?;
                hex_store_state_u32(em, HEX_R10, OFF_FENCES as u32)?;
                em.fences_emitted = em.fences_emitted.saturating_add(1);
            }
            IrOp::ExitBlock { next_pc, reason } => {
                em.emit_u32_le(hex_memw_load(HEX_R10, HEX_R14, OFF_RETIRED as u32))?;
                em.emit_u32_le(hex_add_imm(HEX_R10, HEX_R10, total_ops))?;
                hex_store_state_u32(em, HEX_R10, OFF_RETIRED as u32)?;

                hex_load_u32(em, HEX_R8, next_pc as u32)?;
                hex_store_state_u32(em, HEX_R8, OFF_PC as u32)?;

                match epilogue {
                    JitEpilogueKind::ReturnToDispatcher => {
                        em.emit_u32_le(hex_mov_imm_small(HEX_R0, reason_to_u32(reason)))?;
                        em.emit_u32_le(HEX_JUMPR_R31)?;
                    }
                    JitEpilogueKind::SyscallExit => {
                        // Hexagon 32-bit r0 沿用與 RV32 一致之 "JIT3" 協定：r0=next_pc, r1=reason, r2="JIT3", r6=2
                        hex_load_u32(em, HEX_R0, next_pc as u32)?;
                        em.emit_u32_le(hex_mov_imm_small(HEX_R1, reason_to_u32(reason)))?;
                        hex_load_u32(em, HEX_R2, 0x4A49_5433)?;
                        em.emit_u32_le(hex_mov_imm_small(HEX_R6, 2))?;
                        em.emit_u32_le(HEX_TRAP0_1)?;
                    }
                }
            }
        }
    }
    Ok(())
}

/// 統一跨架構 IR 後端編譯入口：將 `IrBlock` 直接編譯為指定目標架構之原生機器碼
pub fn compile_ir_block(
    arch: JitTargetArch,
    ir: &IrBlock,
    epilogue: JitEpilogueKind,
    out_buf: &mut [u8],
) -> Result<CompiledNativeInfo, JitCodegenError> {
    fill_arch_trap_padding(arch, out_buf);
    let mut em = CodeEmitter::new(out_buf);
    match arch {
        JitTargetArch::X86_64 => emit_x86_64_block(ir, epilogue, &mut em)?,
        JitTargetArch::Aarch64 => emit_aarch64_block(ir, epilogue, &mut em)?,
        JitTargetArch::Riscv64 => emit_riscv64_block(ir, epilogue, &mut em)?,
        JitTargetArch::Riscv32 => emit_riscv32_block(ir, epilogue, &mut em)?,
        JitTargetArch::LoongArch64 => emit_loongarch64_block(ir, epilogue, &mut em)?,
        JitTargetArch::S390x => emit_s390x_block(ir, epilogue, &mut em)?,
        JitTargetArch::Hexagon => emit_hexagon_block(ir, epilogue, &mut em)?,
    }
    Ok(CompiledNativeInfo {
        arch,
        native_len: em.pos,
        fences_emitted: em.fences_emitted,
    })
}

// ============================================================================
// W^X VMO 雙視窗原生代碼快取封裝器（短暫 RW 寫入 + 即時卸載 + 恆定 RX 執行）
// ============================================================================

pub struct WxJitCodeCache {
    initialized: bool,
    arch: JitTargetArch,
    vmo_id: VmoId,
    page_count: usize,
    code_frames: [PhysAddr; MAX_JIT_CODE_PAGES],
    exec_rx_base: u64,
    stage_rw_vaddr: u64,
    slot_allocated: [bool; MAX_JIT_SLOTS],
    total_seals: u64,
    total_icache_flushes: u64,
    scratch: [u8; JIT_SLOT_STRIDE],
}

impl Default for WxJitCodeCache {
    fn default() -> Self {
        Self::new()
    }
}

impl WxJitCodeCache {
    pub const fn new() -> Self {
        Self {
            initialized: false,
            arch: JitTargetArch::X86_64,
            vmo_id: VmoId(0),
            page_count: 0,
            code_frames: [0; MAX_JIT_CODE_PAGES],
            exec_rx_base: 0,
            stage_rw_vaddr: 0,
            slot_allocated: [false; MAX_JIT_SLOTS],
            total_seals: 0,
            total_icache_flushes: 0,
            scratch: [0; JIT_SLOT_STRIDE],
        }
    }

    /// 原地重置快取管理器並清除暫存緩衝區（0 Bytes 堆疊分配）
    pub fn reset(&mut self) {
        self.initialized = false;
        self.vmo_id = VmoId(0);
        self.page_count = 0;
        self.code_frames.fill(0);
        self.exec_rx_base = 0;
        self.stage_rw_vaddr = 0;
        self.slot_allocated.fill(false);
        self.total_seals = 0;
        self.total_icache_flushes = 0;
        zeroize_bytes(&mut self.scratch);
    }

    pub fn reset_and_reclaim<H: ArchHal, A: FrameAllocator>(&mut self, alloc: &mut A) {
        for i in 0..self.page_count {
            let p = self.code_frames[i];
            if p != 0 {
                let _ = H::with_phys_frame_mut(p, 12, |buf| zeroize_bytes(buf));
                alloc.free_frame_4k(p);
            }
        }
        self.reset();
    }

    pub const fn total_seals(&self) -> u64 {
        self.total_seals
    }

    pub const fn total_icache_flushes(&self) -> u64 {
        self.total_icache_flushes
    }

    pub const fn exec_rx_base(&self) -> u64 {
        self.exec_rx_base
    }

    /// 建立由 VMO 承載之 W^X JIT 執行區（僅掛載 `USER | READ | EXEC` 唯讀執行視窗，不保留任何可寫映射）
    #[allow(clippy::too_many_arguments)]
    pub fn init_wx_arena<H: ArchHal, A: FrameAllocator>(
        &mut self,
        arch: JitTargetArch,
        vmos: &mut VmoTable,
        vmar: &mut Vmar,
        pt_root: PhysAddr,
        exec_rx_base: u64,
        stage_rw_vaddr: u64,
        page_count: usize,
        alloc: &mut A,
    ) -> Result<(), JitCodegenError> {
        self.reset();
        if page_count == 0
            || page_count > MAX_JIT_CODE_PAGES
            || (exec_rx_base & (PAGE_4K - 1)) != 0
            || (stage_rw_vaddr & (PAGE_4K - 1)) != 0
        {
            return Err(JitCodegenError::InvalidArenaConfig);
        }
        let exec_len = (page_count as u64) * PAGE_4K;
        let exec_end = exec_rx_base
            .checked_add(exec_len)
            .ok_or(JitCodegenError::InvalidArenaConfig)?;
        let stage_end = stage_rw_vaddr
            .checked_add(PAGE_4K)
            .ok_or(JitCodegenError::InvalidArenaConfig)?;
        if stage_rw_vaddr < exec_end && exec_rx_base < stage_end {
            return Err(JitCodegenError::InvalidArenaConfig);
        }

        let exec_perms = MapPerms::USER.union(MapPerms::READ).union(MapPerms::EXEC);
        validate_wx_perms(exec_perms)?;

        for i in 0..page_count {
            let frame = alloc
                .alloc_frame_4k()
                .ok_or(JitCodegenError::Vmm(VmmError::OutOfMemory))?;
            H::with_phys_frame_mut(frame, 12, |buf| fill_arch_trap_padding(arch, buf))
                .map_err(VmmError::Hal)?;
            H::sync_user_code_frame(frame);
            self.code_frames[i] = frame;
        }

        let vmo_id = vmos.create_from_frames(&self.code_frames[..page_count])?;
        vmar.map_vmo::<H, A>(
            vmos,
            vmo_id,
            0,
            exec_rx_base,
            exec_len,
            PageGranule::Page4K,
            exec_perms,
            pt_root,
            H::mmu_mode(),
            alloc,
        )?;

        self.initialized = true;
        self.arch = arch;
        self.vmo_id = vmo_id;
        self.page_count = page_count;
        self.exec_rx_base = exec_rx_base;
        self.stage_rw_vaddr = stage_rw_vaddr;
        Ok(())
    }

    fn alloc_slot(&mut self, smc_cache: &SmcTranslationCache) -> Result<usize, JitCodegenError> {
        let limit = self.page_count * SLOTS_PER_PAGE;
        for idx in 0..limit {
            let slot_off = (idx * JIT_SLOT_STRIDE) as u32;
            if !self.slot_allocated[idx] || !smc_cache.is_code_slot_active(slot_off) {
                self.slot_allocated[idx] = true;
                return Ok(idx);
            }
        }
        Err(JitCodegenError::CodeCacheFull)
    }

    /// 編譯 `IrBlock` -> 短暫掛載核心態 `RW+NX` 臨時視窗寫入 VMO -> 立即卸載可寫視窗 -> 同步 I-Cache -> 註冊 SMC 快取
    pub fn compile_and_seal_block<H: ArchHal, A: FrameAllocator>(
        &mut self,
        ir: &IrBlock,
        epilogue: JitEpilogueKind,
        smc_cache: &mut SmcTranslationCache,
        vmos: &VmoTable,
        vmar: &mut Vmar,
        pt_root: PhysAddr,
        alloc: &mut A,
    ) -> Result<CompiledTbHandle, JitCodegenError> {
        if !self.initialized {
            return Err(JitCodegenError::ArenaNotInitialized);
        }

        let arch = self.arch;
        let info = compile_ir_block(arch, ir, epilogue, &mut self.scratch)?;
        let slot_index = self.alloc_slot(smc_cache)?;
        let page_idx = slot_index / SLOTS_PER_PAGE;
        let in_page_off = (slot_index % SLOTS_PER_PAGE) * JIT_SLOT_STRIDE;
        let slot_byte_offset = slot_index * JIT_SLOT_STRIDE;
        let vmo_page_offset = (page_idx as u64) * PAGE_4K;

        // 1. 短暫掛載無 USER、無 EXEC 之純讀寫臨時視窗（嚴守 W^X）
        let stage_perms = MapPerms::READ.union(MapPerms::WRITE);
        validate_wx_perms(stage_perms)?;
        let mode = H::mmu_mode();
        vmar.map_vmo::<H, A>(
            vmos,
            self.vmo_id,
            vmo_page_offset,
            self.stage_rw_vaddr,
            PAGE_4K,
            PageGranule::Page4K,
            stage_perms,
            pt_root,
            mode,
            alloc,
        )?;

        // 2. 驗證臨時 RW 視窗與恆定 RX 執行視窗指向同一 VMO 實體頁
        let stage_paddr = PageTableWalker::translate::<H>(pt_root, mode, self.stage_rw_vaddr)
            .map(|t| t.paddr)
            .unwrap_or(0);
        let exec_page_vaddr = self.exec_rx_base + vmo_page_offset;
        let exec_paddr = PageTableWalker::translate::<H>(pt_root, mode, exec_page_vaddr)
            .map(|t| t.paddr)
            .unwrap_or(1);
        let expected_paddr = self.code_frames[page_idx];

        if stage_paddr != expected_paddr || exec_paddr != expected_paddr {
            let _ = vmar.unmap::<H>(self.stage_rw_vaddr, pt_root, mode);
            H::set_page_storage_key(expected_paddr, 0x80);
            zeroize_bytes(&mut self.scratch);
            return Err(JitCodegenError::AliasMismatch);
        }

        // 3. 將完整 1KB 槽位（原生機器碼 + 架構陷阱填充尾端）寫入實體頁，並即刻卸載 RW 視窗
        let scratch_copy = &self.scratch;
        let write_res = H::with_phys_frame_mut(expected_paddr, 12, |frame_buf| {
            frame_buf[in_page_off..in_page_off + JIT_SLOT_STRIDE].copy_from_slice(scratch_copy);
        });
        let unmap_res = vmar.unmap::<H>(self.stage_rw_vaddr, pt_root, mode);
        // 還原 s390x 實體頁 Storage Key 為 User (ACC=8)，防止無 USER 權限之 staging 視窗覆寫 RX 頁權限
        H::set_page_storage_key(expected_paddr, 0x80);
        zeroize_bytes(&mut self.scratch);

        write_res.map_err(VmmError::Hal)?;
        unmap_res?;

        // 4. 強制執行 D-Cache Clean to PoU 與全核 I-Cache Invalidate（支援 Apple Silicon HVF 與 RISC-V）
        H::sync_user_code_frame(expected_paddr);
        self.total_seals = self.total_seals.wrapping_add(1);
        self.total_icache_flushes = self.total_icache_flushes.wrapping_add(1);

        // 5. 註冊至單 Byte 區間精準比對之 SMC 轉譯區塊快取
        let meta = smc_cache.install_block(ir, slot_byte_offset as u32, info.native_len as u16)?;

        Ok(CompiledTbHandle {
            arch,
            exec_entry_vaddr: self.exec_rx_base + (slot_byte_offset as u64),
            slot_index,
            native_len: info.native_len,
            fences_emitted: info.fences_emitted,
            meta,
        })
    }

    /// 一步完成「客體機器碼解碼 -> 弱記憶體屏障插入 -> 原生碼生成 -> W^X VMO 封裝 -> SMC 監控註冊」
    #[allow(clippy::too_many_arguments)]
    pub fn compile_guest_and_seal<H: ArchHal, A: FrameAllocator>(
        &mut self,
        isa: GuestIsa,
        guest_pc: u64,
        guest_window: &[u8],
        enforce_guest_tso: bool,
        epilogue: JitEpilogueKind,
        smc_cache: &mut SmcTranslationCache,
        vmos: &VmoTable,
        vmar: &mut Vmar,
        pt_root: PhysAddr,
        alloc: &mut A,
    ) -> Result<CompiledTbHandle, JitCodegenError> {
        let ir = translate_guest_block(
            isa,
            guest_pc,
            guest_window,
            self.arch.memory_model(),
            enforce_guest_tso,
        )?;
        self.compile_and_seal_block::<H, A>(ir_ref(&ir), epilogue, smc_cache, vmos, vmar, pt_root, alloc)
    }
}

#[inline]
const fn ir_ref(ir: &IrBlock) -> &IrBlock {
    ir
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jit_ir::{JIT_SMC_CACHE, JIT_TEST_MUTEX};
    use crate::vmm::VmarFlags;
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

    fn contains_u32_word(code: &[u8], target_word: u32) -> bool {
        code.chunks_exact(4)
            .any(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]) == target_word)
    }

    fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn verify_step8b_all_three_native_backends_barriers_and_epilogues() {
        // 以 x86 Legacy TSO 讀寫區塊測試三大原生後端：MOV AL,0x55 -> MOV [0x0120],AL -> MOV AL,[0x0120] -> RET
        let x86_guest: [u8; 9] = [0xB0, 0x55, 0xA2, 0x20, 0x01, 0xA0, 0x20, 0x01, 0xC3];
        let mut buf = [0u8; JIT_SLOT_STRIDE];

        // 1. x86_64 原生後端：強 TSO 宿主無需額外屏障，驗證 SIB 記憶體定址與 ret / int 0x80 結尾
        let ir_x64 = translate_guest_block(
            GuestIsa::X86Legacy,
            0x0180,
            &x86_guest,
            JitTargetArch::X86_64.memory_model(),
            true,
        )
        .unwrap();
        let info_x64_ret = compile_ir_block(
            JitTargetArch::X86_64,
            &ir_x64,
            JitEpilogueKind::ReturnToDispatcher,
            &mut buf,
        )
        .unwrap();
        assert_eq!(info_x64_ret.fences_emitted, 0);
        assert!(contains_subslice(&buf[..info_x64_ret.native_len], &[0x88, 0x04, 0x0E])); // mov [rsi+rcx], al
        assert!(contains_subslice(&buf[..info_x64_ret.native_len], &[0x0F, 0xB6, 0x04, 0x0E])); // movzx eax, byte [rsi+rcx]
        assert_eq!(buf[info_x64_ret.native_len - 1], 0xC3); // ret
        assert_eq!(buf[info_x64_ret.native_len], 0xCC);     // W^X int3 trap padding

        let info_x64_sys = compile_ir_block(
            JitTargetArch::X86_64,
            &ir_x64,
            JitEpilogueKind::SyscallExit,
            &mut buf,
        )
        .unwrap();
        assert_eq!(
            &buf[info_x64_sys.native_len - 2..info_x64_sys.native_len],
            &[0xCD, 0x80]
        );

        // 2. AArch64 原生後端：弱記憶體序自動生成 `dmb ishst` (StoreRelease) 與 `dmb ishld` (LoadAcquire)
        let ir_arm = translate_guest_block(
            GuestIsa::X86Legacy,
            0x0180,
            &x86_guest,
            JitTargetArch::Aarch64.memory_model(),
            true,
        )
        .unwrap();
        let info_arm = compile_ir_block(
            JitTargetArch::Aarch64,
            &ir_arm,
            JitEpilogueKind::ReturnToDispatcher,
            &mut buf,
        )
        .unwrap();
        assert_eq!(info_arm.native_len % 4, 0);
        assert_eq!(info_arm.fences_emitted, 2);
        assert!(contains_u32_word(&buf[..info_arm.native_len], 0xD503_3ABF)); // dmb ishst
        assert!(contains_u32_word(&buf[..info_arm.native_len], 0xD503_39BF)); // dmb ishld
        assert!(contains_u32_word(&buf[..info_arm.native_len], 0xD65F_03C0)); // ret

        let info_arm_sys = compile_ir_block(
            JitTargetArch::Aarch64,
            &ir_arm,
            JitEpilogueKind::SyscallExit,
            &mut buf,
        )
        .unwrap();
        assert!(contains_u32_word(&buf[..info_arm_sys.native_len], 0xD400_0001)); // svc #0

        // 3. RISC-V 64 原生後端：弱記憶體序自動生成 `fence rw, w` 與 `fence r, rw`
        let ir_rv = translate_guest_block(
            GuestIsa::X86Legacy,
            0x0180,
            &x86_guest,
            JitTargetArch::Riscv64.memory_model(),
            true,
        )
        .unwrap();
        let info_rv = compile_ir_block(
            JitTargetArch::Riscv64,
            &ir_rv,
            JitEpilogueKind::ReturnToDispatcher,
            &mut buf,
        )
        .unwrap();
        assert_eq!(info_rv.native_len % 4, 0);
        assert_eq!(info_rv.fences_emitted, 2);
        assert!(contains_u32_word(&buf[..info_rv.native_len], 0x0310_000F)); // fence rw, w
        assert!(contains_u32_word(&buf[..info_rv.native_len], 0x0230_000F)); // fence r, rw
        assert!(contains_u32_word(&buf[..info_rv.native_len], 0x0000_8067)); // jalr zero, 0(ra)

        let info_rv_sys = compile_ir_block(
            JitTargetArch::Riscv64,
            &ir_rv,
            JitEpilogueKind::SyscallExit,
            &mut buf,
        )
        .unwrap();
        assert!(contains_u32_word(&buf[..info_rv_sys.native_len], 0x0000_0073)); // ecall
    }

    #[test]
    fn verify_step8b_wx_vmo_dual_view_sealing_and_smc_slot_recompilation() {
        let _guard = JIT_TEST_MUTEX.lock();
        let mut alloc = BumpAlloc(0x00E0_0000);
        let pt_root = alloc.alloc_frame_4k().unwrap();
        MockHal::with_phys_frame_mut(pt_root, 12, |b| b.fill(0)).unwrap();

        // 1. 驗證 W^X 鐵律：任何同時開啟 WRITE | EXEC 之權限組合必遭拒絕
        assert_eq!(
            validate_wx_perms(MapPerms::USER.union(MapPerms::READ).union(MapPerms::WRITE).union(MapPerms::EXEC)),
            Err(JitCodegenError::WxViolation)
        );

        let mut vmos = VmoTable::new();
        let mut vmar = Vmar::new(0x0000_0000, 0x0200_0000, VmarFlags::NONE);
        let mut smc_cache = JIT_SMC_CACHE.lock();
        smc_cache.reset();
        let mut code_cache = JIT_CODE_CACHE.lock();
        code_cache.reset();

        const EXEC_RX_BASE: u64 = 0x0060_0000;
        const STAGE_RW_VADDR: u64 = 0x0070_0000;

        code_cache
            .init_wx_arena::<MockHal, _>(
                JitTargetArch::Aarch64,
                &mut vmos,
                &mut vmar,
                pt_root,
                EXEC_RX_BASE,
                STAGE_RW_VADDR,
                1,
                &mut alloc,
            )
            .expect("init_wx_arena failed");

        // 2. 同一 4KB 客體頁編譯並封裝 TB0 (6502 SMC) 與 TB1 (相鄰常規區塊)
        let mut guest_page = [0u8; 4096];
        guest_page[0x0200..0x020A].copy_from_slice(&[
            0xA9, 0x10, 0xAA, 0xA9, 0x77, 0x8D, 0x01, 0x02, 0x8A, 0x60,
        ]);
        guest_page[0x0240..0x0245].copy_from_slice(&[0xA9, 0x42, 0xE8, 0x8A, 0x60]);

        let tb0_v1 = code_cache
            .compile_guest_and_seal::<MockHal, _>(
                GuestIsa::Mos6502,
                0x0200,
                &guest_page[0x0200..0x0210],
                false,
                JitEpilogueKind::SyscallExit,
                &mut smc_cache,
                &vmos,
                &mut vmar,
                pt_root,
                &mut alloc,
            )
            .expect("compile_guest_and_seal tb0_v1 failed");
        let tb1 = code_cache
            .compile_guest_and_seal::<MockHal, _>(
                GuestIsa::Mos6502,
                0x0240,
                &guest_page[0x0240..0x0250],
                false,
                JitEpilogueKind::SyscallExit,
                &mut smc_cache,
                &vmos,
                &mut vmar,
                pt_root,
                &mut alloc,
            )
            .expect("compile_guest_and_seal tb1 failed");

        assert_eq!(tb0_v1.exec_entry_vaddr, EXEC_RX_BASE);
        assert_eq!(tb1.exec_entry_vaddr, EXEC_RX_BASE + (JIT_SLOT_STRIDE as u64));
        assert_eq!(code_cache.total_seals(), 2);
        assert_eq!(code_cache.total_icache_flushes(), 2);

        // 3. 確認臨時 RW 寫入視窗已徹底卸載（位址空間內僅存唯讀 RX 執行視窗）
        assert!(
            PageTableWalker::translate::<MockHal>(pt_root, MockHal::mmu_mode(), STAGE_RW_VADDR)
                .is_err(),
            "ephemeral RW staging view must remain unmapped after sealing"
        );
        let rx_paddr =
            PageTableWalker::translate::<MockHal>(pt_root, MockHal::mmu_mode(), EXEC_RX_BASE)
                .unwrap()
                .paddr;

        // 確認 VMO 實體頁內確實已寫入 AArch64 `svc #0` 指令與尾端 `brk #0` 保護填充
        let (has_svc, has_brk_pad) = MockHal::with_phys_frame_mut(rx_paddr, 12, |raw| {
            let code_slice = &raw[..tb0_v1.native_len];
            let pad_word = u32::from_le_bytes([
                raw[JIT_SLOT_STRIDE - 4],
                raw[JIT_SLOT_STRIDE - 3],
                raw[JIT_SLOT_STRIDE - 2],
                raw[JIT_SLOT_STRIDE - 1],
            ]);
            (contains_u32_word(code_slice, 0xD400_0001), pad_word == 0xD420_0000)
        })
        .unwrap();
        assert!(has_svc && has_brk_pad);

        // 4. 模擬單 Byte 自修改代碼寫入 0x0201 -> TB0 失效並回收槽位 0，同頁 TB1 完整保留！
        guest_page[0x0201] = 0x77;
        let fault_res = smc_cache.on_guest_write_fault(0x0201, 1);
        assert_eq!(fault_res.invalidated_tbs, 1);
        assert_eq!(fault_res.preserved_tbs_on_page, 1);
        assert!(!smc_cache.is_code_slot_active(0));
        assert!(smc_cache.is_code_slot_active(JIT_SLOT_STRIDE as u32));

        // 重編譯修改後之 0x0200：自動回收已失效之槽位 0 並將 tb_epoch 升至 2
        let tb0_v2 = code_cache
            .compile_guest_and_seal::<MockHal, _>(
                GuestIsa::Mos6502,
                0x0200,
                &guest_page[0x0200..0x0210],
                false,
                JitEpilogueKind::SyscallExit,
                &mut smc_cache,
                &vmos,
                &mut vmar,
                pt_root,
                &mut alloc,
            )
            .expect("recompile tb0_v2 failed");
        assert_eq!(tb0_v2.slot_index, 0);
        assert_eq!(tb0_v2.meta.tb_epoch, 2);
        assert_ne!(tb0_v1.meta.guest_digest_b3, tb0_v2.meta.guest_digest_b3);

        code_cache.reset();
        smc_cache.reset();
    }

    #[test]
    fn verify_riscv32_jit_emits_pure_rv32i_without_ld_sd() {
        assert_eq!(JitTargetArch::Riscv32.memory_model(), HostMemoryModel::WeaklyOrdered);
        let mut ir = IrBlock::empty(GuestIsa::Mos6502, 0x0200);
        ir.push(IrOp::LoadImm8 { dst: IrReg::R0, imm: 0x10, update_zn: true }).unwrap();
        ir.push(IrOp::AddImm8 { dst: IrReg::R0, src: IrReg::R0, imm: 0x05, update_flags: true }).unwrap();
        ir.push(IrOp::StoreGuest8 { src: IrReg::R0, guest_addr: 0x0080 }).unwrap();
        ir.push(IrOp::Fence { kind: FenceKind::SeqCst }).unwrap();
        ir.push(IrOp::ExitBlock { next_pc: 0x0205, reason: BlockExitReason::GuestReturn }).unwrap();
        let mut out = [0u8; 512];
        let info = compile_ir_block(JitTargetArch::Riscv32, &ir, JitEpilogueKind::SyscallExit, &mut out)
            .expect("rv32 jit compile");
        assert!(info.native_len >= 16 && info.native_len % 4 == 0);
        assert_eq!(info.fences_emitted, 1);
        for chunk in out[..info.native_len].chunks_exact(4) {
            let w = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            let opcode = w & 0x7F;
            let funct3 = (w >> 12) & 0x7;
            if opcode == 0x03 || opcode == 0x23 {
                assert_ne!(funct3, 0x3, "RV32I JIT must never emit RV64 ld/sd (word=0x{:08x})", w);
            }
        }
    }


    #[test]
    fn verify_s390x_big_endian_jit_backend_and_strong_tso() {
        assert_eq!(JitTargetArch::S390x.memory_model(), HostMemoryModel::StrongTso);
        assert_eq!(JitTargetArch::S390x.name(), "s390x");
        let ctx = prepare_jit_user_context(10, 0x40_0000, 0x80_1000, 0x60_0000, 0x70_0000);
        assert_eq!(ctx.gpr[2], 0x60_0000);
        assert_eq!(ctx.gpr[3], 0x70_0000);
        let code = [0xA9u8, 0x10, 0x69, 0x05, 0x8D, 0x01, 0x02, 0x60]; // LDA #$10; ADC #$05; STA $0201; RTS
        let ir = translate_guest_block(
            GuestIsa::Mos6502,
            0x0200,
            &code,
            JitTargetArch::S390x.memory_model(),
            true,
        )
        .unwrap();
        let mut out = [0u8; JIT_SLOT_STRIDE];
        let info = compile_ir_block(JitTargetArch::S390x, &ir, JitEpilogueKind::SyscallExit, &mut out).unwrap();
        assert_eq!(info.fences_emitted, 0);
        assert!(info.native_len > 0 && info.native_len < JIT_SLOT_STRIDE);
        // 驗證結尾使用 0x0001 Operation Exception 陷阱填充，且最後以 svc 0 (0A 00) 結束
        assert_eq!(&out[info.native_len - 2..info.native_len], &[0x0A, 0x00]);
        assert_eq!(&out[JIT_SLOT_STRIDE - 2..JIT_SLOT_STRIDE], &[0x00, 0x01]);
        // 驗證包含 LRVG (E3..0F) 與 STRVG (E3..2F) 及 STC (42)
        assert!(out[..info.native_len].contains(&0x42));
        assert!(out[..info.native_len].windows(2).any(|w| w[0] == 0xE3));
    }

    #[test]
    fn verify_hexagon_v68_jit_backend_and_weak_ordering() {
        assert_eq!(JitTargetArch::Hexagon.memory_model(), HostMemoryModel::WeaklyOrdered);
        assert_eq!(JitTargetArch::Hexagon.name(), "hexagon");
        let ctx = prepare_jit_user_context(15, 0x0060_0000, 0x0080_1000, 0x0090_0000, 0x00A0_0000);
        assert_eq!(ctx.gpr[0], 0x0090_0000);
        assert_eq!(ctx.gpr[1], 0x00A0_0000);
        assert_eq!(hex_sub_rr(HEX_R8, HEX_R8, HEX_R9), 0xF329_C808);
        assert_eq!(hex_immext(0x4A49_5433), 0x04A4_6550);
        assert_eq!(hex_mov_imm_small(HEX_R8, 0x4A49_5433 & 0x3F), 0x7800_C668);

        let mut ir = IrBlock::empty(GuestIsa::Mos6502, 0x0200);
        ir.push(IrOp::LoadImm8 { dst: IrReg::R0, imm: 0x10, update_zn: true }).unwrap();
        ir.push(IrOp::AddImm8 { dst: IrReg::R0, src: IrReg::R0, imm: 0x05, update_flags: true }).unwrap();
        ir.push(IrOp::SubImm8 { dst: IrReg::R0, src: IrReg::R0, imm: 0x02, update_flags: true }).unwrap();
        ir.push(IrOp::XorImm8 { dst: IrReg::R0, src: IrReg::R0, imm: 0x0F, update_zn: true }).unwrap();
        ir.push(IrOp::StoreGuest8 { src: IrReg::R0, guest_addr: 0x0080 }).unwrap();
        ir.push(IrOp::Fence { kind: FenceKind::SeqCst }).unwrap();
        ir.push(IrOp::ExitBlock { next_pc: 0x0205, reason: BlockExitReason::GuestReturn }).unwrap();

        let mut out = [0u8; JIT_SLOT_STRIDE];
        let info = compile_ir_block(JitTargetArch::Hexagon, &ir, JitEpilogueKind::SyscallExit, &mut out)
            .expect("hexagon jit compile");
        assert!(info.native_len >= 16 && info.native_len % 4 == 0);
        assert_eq!(info.fences_emitted, 1);
        assert!(contains_u32_word(&out[..info.native_len], HEX_BARRIER));
        assert_eq!(&out[info.native_len - 4..info.native_len], &HEX_TRAP0_1.to_le_bytes());
        assert_eq!(&out[JIT_SLOT_STRIDE - 4..JIT_SLOT_STRIDE], &0x0000_C000u32.to_le_bytes());
    }
}
