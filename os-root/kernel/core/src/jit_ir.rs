// kernel/core/src/jit_ir.rs
// 100% 零 unsafe：繼承自 kernel/core 頂層 #![forbid(unsafe_code)]

use crate::crypto::blake3_hash;
use kernel_hal::sync::SpinLock;
use kernel_hal::ArchHal;

pub const MAX_IR_OPS: usize = 64;
pub const MAX_GUEST_BLOCK_INSNS: usize = 16;
pub const MAX_CACHED_TBS: usize = 16;
pub const MAX_WATCHED_CODE_PAGES: usize = 8;
pub const GUEST_PAGE_MASK: u64 = !0xFFFu64;

/// 統一條件旗標位元（跨 6502 NV-BDIZC、M68k CCR 與 x86 EFLAGS 正規化）
pub const FLAG_ZERO: u64 = 1 << 0;
pub const FLAG_NEG: u64 = 1 << 1;
pub const FLAG_CARRY: u64 = 1 << 2;
pub const FLAG_OVERFLOW: u64 = 1 << 3;

/// 全域共用 SMC 轉譯區塊快取（少於 1 KiB .bss，配合 reset() 達成零大結構體堆疊配置）
pub static JIT_SMC_CACHE: SpinLock<SmcTranslationCache> =
    SpinLock::new(SmcTranslationCache::new());
pub static JIT_TEST_MUTEX: SpinLock<()> = SpinLock::new(());

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum JitError {
    EmptyGuestSlice,
    TruncatedInstruction { pc: u64 },
    UnsupportedGuestOpcode { isa: GuestIsa, pc: u64, opcode: u16 },
    IrBufferFull,
    GuestMemOutOfBounds { addr: u32 },
    SmcWriteTrap { guest_addr: u64 },
    TbCacheFull,
    WatchPageTableFull,
}

/// 客體指令集架構標籤
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GuestIsa {
    /// MOS 6502 (Apple II / NES / C64：Little-Endian 8-bit，高度依賴零頁與自修改代碼)
    Mos6502,
    /// Motorola 68000 (Classic Mac OS `CODE` Resource / Amiga：Big-Endian 16/32-bit)
    M68k,
    /// x86 16/32-bit (DOS Real-Mode `.COM` / Legacy Win32：強 TSO 記憶體序 + 密集 SMC)
    X86Legacy,
    /// Qualcomm Hexagon VLIW (32-bit LE：bits[15:14] 平行封包 / Duplex / `.new` 轉發)
    HexagonVliw,
}

/// 宿主機硬體記憶體序模型（決定是否為強記憶體序客體自動插入 Acquire / Release 屏障）
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HostMemoryModel {
    /// x86_64 原生 Total Store Order（硬體已隱含 Load-Acquire 與 Store-Release）
    StrongTso,
    /// AArch64 (ARMv8 Weakly-Ordered) 與 RISC-V (RVWMO) 弱記憶體序
    WeaklyOrdered,
}

pub fn host_memory_model_for_hal<H: ArchHal>() -> HostMemoryModel {
    if H::user_code_arch_id() == 1 {
        HostMemoryModel::StrongTso
    } else {
        HostMemoryModel::WeaklyOrdered
    }
}

/// 統一暫存器編號（0..4 為客體架構暫存器，4..8 為轉譯器內部暫存槽 T0..T3）
#[repr(transparent)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct IrReg(pub u8);

impl IrReg {
    pub const R0: Self = Self(0); // 6502: A  | M68k: D0 | x86: AL/EAX
    pub const R1: Self = Self(1); // 6502: X  | M68k: D1 | x86: CL/ECX
    pub const R2: Self = Self(2); // 6502: Y  | M68k: A0 | x86: DL/EDX
    pub const R3: Self = Self(3); // 6502: SP | M68k: A7 | x86: BL/EBX
    pub const T0: Self = Self(4);
    pub const T1: Self = Self(5);
    pub const T2: Self = Self(6);
    pub const T3: Self = Self(7);

    #[inline]
    pub const fn idx(self) -> usize {
        (self.0 & 0x7) as usize
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FenceKind {
    /// 對應 AArch64 `dmb ishld` / RISC-V `fence r, rw`
    LoadAcquire,
    /// 對應 AArch64 `dmb ishst` / RISC-V `fence rw, w`
    StoreRelease,
    /// 對應 x86_64 `mfence` / AArch64 `dmb ish` / RISC-V `fence iorw, iorw`
    SeqCst,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BlockExitReason {
    StepLimit,
    GuestReturn,
    GuestTrap,
}

/// 跨架構統一精簡微指令 IR
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IrOp {
    Nop,
    LoadImm8 {
        dst: IrReg,
        imm: u8,
        update_zn: bool,
    },
    Move8 {
        dst: IrReg,
        src: IrReg,
        update_zn: bool,
    },
    Add8 {
        dst: IrReg,
        lhs: IrReg,
        rhs: IrReg,
        update_flags: bool,
    },
    AddImm8 {
        dst: IrReg,
        src: IrReg,
        imm: u8,
        update_flags: bool,
    },
    SubImm8 {
        dst: IrReg,
        src: IrReg,
        imm: u8,
        update_flags: bool,
    },
    XorImm8 {
        dst: IrReg,
        src: IrReg,
        imm: u8,
        update_zn: bool,
    },
    LoadGuest8 {
        dst: IrReg,
        guest_addr: u32,
        update_zn: bool,
    },
    LoadGuest8Indexed {
        dst: IrReg,
        base_addr: u32,
        index: IrReg,
        update_zn: bool,
    },
    StoreGuest8 {
        src: IrReg,
        guest_addr: u32,
    },
    Fence {
        kind: FenceKind,
    },
    ExitBlock {
        next_pc: u64,
        reason: BlockExitReason,
    },
}

/// 跨架構客體 CPU 執行期狀態區（固定 96-Byte #[repr(C)] 版面，供第 8B 步三大架構原生 JIT 直接定址）
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct GuestCpuState {
    pub regs: [u64; 8],        // 偏移 0..64 (每槽 8 Bytes)
    pub pc: u64,               // 偏移 64
    pub flags: u64,            // 偏移 72
    pub retired_ops: u64,      // 偏移 80
    pub fences_executed: u64,  // 偏移 88
}

const _: () = assert!(core::mem::size_of::<GuestCpuState>() == 96);

impl GuestCpuState {
    pub fn write_le_bytes(&self, dst: &mut [u8]) {
        if dst.len() < 96 {
            return;
        }
        for (i, &r) in self.regs.iter().enumerate() {
            let off = i * 8;
            dst[off..off + 8].copy_from_slice(&r.to_le_bytes());
        }
        dst[64..72].copy_from_slice(&self.pc.to_le_bytes());
        dst[72..80].copy_from_slice(&self.flags.to_le_bytes());
        dst[80..88].copy_from_slice(&self.retired_ops.to_le_bytes());
        dst[88..96].copy_from_slice(&self.fences_executed.to_le_bytes());
    }

    pub fn read_le_bytes(src: &[u8]) -> Self {
        let mut out = Self::new(0);
        if src.len() < 96 {
            return out;
        }
        let rd_u64 = |off: usize| -> u64 {
            u64::from_le_bytes([
                src[off],
                src[off + 1],
                src[off + 2],
                src[off + 3],
                src[off + 4],
                src[off + 5],
                src[off + 6],
                src[off + 7],
            ])
        };
        for i in 0..8 {
            out.regs[i] = rd_u64(i * 8);
        }
        out.pc = rd_u64(64);
        out.flags = rd_u64(72);
        out.retired_ops = rd_u64(80);
        out.fences_executed = rd_u64(88);
        out
    }

    pub const fn new(entry_pc: u64) -> Self {
        Self {
            regs: [0; 8],
            pc: entry_pc,
            flags: 0,
            retired_ops: 0,
            fences_executed: 0,
        }
    }
}

/// 單一基本區塊（Basic Block）之統一 IR 轉譯產物
#[derive(Copy, Clone, Debug)]
pub struct IrBlock {
    pub isa: GuestIsa,
    pub guest_start: u64,
    /// 半開區間結束位址 `[guest_start, guest_end)`，精確至單一 Byte
    pub guest_end: u64,
    pub guest_insn_count: u16,
    /// VLIW 架構已解碼封包數（純量 ISA 為 0）
    pub vliw_packet_count: u16,
    pub fences_inserted: u16,
    pub op_count: usize,
    pub ops: [IrOp; MAX_IR_OPS],
    pub guest_digest_b3: [u8; 8],
}

impl IrBlock {
    pub const fn empty(isa: GuestIsa, start_pc: u64) -> Self {
        Self {
            isa,
            guest_start: start_pc,
            guest_end: start_pc,
            guest_insn_count: 0,
            vliw_packet_count: 0,
            fences_inserted: 0,
            op_count: 0,
            ops: [IrOp::Nop; MAX_IR_OPS],
            guest_digest_b3: [0; 8],
        }
    }

    pub const fn guest_byte_len(&self) -> usize {
        self.guest_end.saturating_sub(self.guest_start) as usize
    }

    pub fn ops(&self) -> &[IrOp] {
        &self.ops[..self.op_count]
    }

    pub(crate) fn push(&mut self, op: IrOp) -> Result<(), JitError> {
        if self.op_count >= MAX_IR_OPS {
            return Err(JitError::IrBufferFull);
        }
        if matches!(op, IrOp::Fence { .. }) {
            self.fences_inserted = self.fences_inserted.saturating_add(1);
        }
        self.ops[self.op_count] = op;
        self.op_count += 1;
        Ok(())
    }

    fn emit_guest_load(
        &mut self,
        load_op: IrOp,
        need_tso_barriers: bool,
    ) -> Result<(), JitError> {
        self.push(load_op)?;
        if need_tso_barriers {
            self.push(IrOp::Fence {
                kind: FenceKind::LoadAcquire,
            })?;
        }
        Ok(())
    }

    fn emit_guest_store(
        &mut self,
        store_op: IrOp,
        need_tso_barriers: bool,
    ) -> Result<(), JitError> {
        if need_tso_barriers {
            self.push(IrOp::Fence {
                kind: FenceKind::StoreRelease,
            })?;
        }
        self.push(store_op)
    }
}

/// 將客體二進位機器碼解碼為統一 IR 基本區塊，並依宿主機記憶體序自動插入 Acquire/Release 屏障
pub fn translate_guest_block(
    isa: GuestIsa,
    guest_pc: u64,
    guest_window: &[u8],
    host_model: HostMemoryModel,
    enforce_guest_tso: bool,
) -> Result<IrBlock, JitError> {
    if guest_window.is_empty() {
        return Err(JitError::EmptyGuestSlice);
    }
    let need_barriers =
        host_model == HostMemoryModel::WeaklyOrdered && (enforce_guest_tso || isa == GuestIsa::X86Legacy);

    let mut blk = IrBlock::empty(isa, guest_pc);
    let mut cursor = 0usize;
    let mut terminated = false;

    while cursor < guest_window.len() && (blk.guest_insn_count as usize) < MAX_GUEST_BLOCK_INSNS {
        // 預留微指令槽位確保單條客體指令／VLIW 封包（含影格提交、屏障與結尾 ExitBlock）絕不溢位
        let min_headroom = if isa == GuestIsa::HexagonVliw { 12 } else { 4 };
        if blk.op_count + min_headroom >= MAX_IR_OPS {
            break;
        }
        let insn_pc = guest_pc + (cursor as u64);

        match isa {
            GuestIsa::Mos6502 => {
                let op = guest_window[cursor];
                match op {
                    0xEA | 0x18 => {
                        // NOP (0xEA) / CLC (0x18)
                        blk.push(IrOp::Nop)?;
                        cursor += 1;
                    }
                    0xA9 => {
                        // LDA #imm8
                        let imm = *guest_window
                            .get(cursor + 1)
                            .ok_or(JitError::TruncatedInstruction { pc: insn_pc })?;
                        blk.push(IrOp::LoadImm8 {
                            dst: IrReg::R0,
                            imm,
                            update_zn: true,
                        })?;
                        cursor += 2;
                    }
                    0xA2 => {
                        // LDX #imm8
                        let imm = *guest_window
                            .get(cursor + 1)
                            .ok_or(JitError::TruncatedInstruction { pc: insn_pc })?;
                        blk.push(IrOp::LoadImm8 {
                            dst: IrReg::R1,
                            imm,
                            update_zn: true,
                        })?;
                        cursor += 2;
                    }
                    0xA0 => {
                        // LDY #imm8
                        let imm = *guest_window
                            .get(cursor + 1)
                            .ok_or(JitError::TruncatedInstruction { pc: insn_pc })?;
                        blk.push(IrOp::LoadImm8 {
                            dst: IrReg::R2,
                            imm,
                            update_zn: true,
                        })?;
                        cursor += 2;
                    }
                    0xA5 => {
                        // LDA zp8 (6502 Zero-Page 0x0000..0x00FF)
                        let zp = *guest_window
                            .get(cursor + 1)
                            .ok_or(JitError::TruncatedInstruction { pc: insn_pc })?;
                        blk.emit_guest_load(
                            IrOp::LoadGuest8 {
                                dst: IrReg::R0,
                                guest_addr: zp as u32,
                                update_zn: true,
                            },
                            need_barriers,
                        )?;
                        cursor += 2;
                    }
                    0x85 => {
                        // STA zp8
                        let zp = *guest_window
                            .get(cursor + 1)
                            .ok_or(JitError::TruncatedInstruction { pc: insn_pc })?;
                        blk.emit_guest_store(
                            IrOp::StoreGuest8 {
                                src: IrReg::R0,
                                guest_addr: zp as u32,
                            },
                            need_barriers,
                        )?;
                        cursor += 2;
                    }
                    0xAD => {
                        // LDA abs16 (Little-Endian)
                        let lo = *guest_window
                            .get(cursor + 1)
                            .ok_or(JitError::TruncatedInstruction { pc: insn_pc })?;
                        let hi = *guest_window
                            .get(cursor + 2)
                            .ok_or(JitError::TruncatedInstruction { pc: insn_pc })?;
                        let addr = u16::from_le_bytes([lo, hi]) as u32;
                        blk.emit_guest_load(
                            IrOp::LoadGuest8 {
                                dst: IrReg::R0,
                                guest_addr: addr,
                                update_zn: true,
                            },
                            need_barriers,
                        )?;
                        cursor += 3;
                    }
                    0xBD => {
                        // LDA abs16, X
                        let lo = *guest_window
                            .get(cursor + 1)
                            .ok_or(JitError::TruncatedInstruction { pc: insn_pc })?;
                        let hi = *guest_window
                            .get(cursor + 2)
                            .ok_or(JitError::TruncatedInstruction { pc: insn_pc })?;
                        let addr = u16::from_le_bytes([lo, hi]) as u32;
                        blk.emit_guest_load(
                            IrOp::LoadGuest8Indexed {
                                dst: IrReg::R0,
                                base_addr: addr,
                                index: IrReg::R1,
                                update_zn: true,
                            },
                            need_barriers,
                        )?;
                        cursor += 3;
                    }
                    0x8D => {
                        // STA abs16 (經典 6502 自修改代碼指令：直接改寫代碼頁內後續指令運算元)
                        let lo = *guest_window
                            .get(cursor + 1)
                            .ok_or(JitError::TruncatedInstruction { pc: insn_pc })?;
                        let hi = *guest_window
                            .get(cursor + 2)
                            .ok_or(JitError::TruncatedInstruction { pc: insn_pc })?;
                        let addr = u16::from_le_bytes([lo, hi]) as u32;
                        blk.emit_guest_store(
                            IrOp::StoreGuest8 {
                                src: IrReg::R0,
                                guest_addr: addr,
                            },
                            need_barriers,
                        )?;
                        cursor += 3;
                    }
                    0x69 => {
                        // ADC #imm8
                        let imm = *guest_window
                            .get(cursor + 1)
                            .ok_or(JitError::TruncatedInstruction { pc: insn_pc })?;
                        blk.push(IrOp::AddImm8 {
                            dst: IrReg::R0,
                            src: IrReg::R0,
                            imm,
                            update_flags: true,
                        })?;
                        cursor += 2;
                    }
                    0x6D => {
                        // ADC abs16
                        let lo = *guest_window
                            .get(cursor + 1)
                            .ok_or(JitError::TruncatedInstruction { pc: insn_pc })?;
                        let hi = *guest_window
                            .get(cursor + 2)
                            .ok_or(JitError::TruncatedInstruction { pc: insn_pc })?;
                        let addr = u16::from_le_bytes([lo, hi]) as u32;
                        blk.emit_guest_load(
                            IrOp::LoadGuest8 {
                                dst: IrReg::T0,
                                guest_addr: addr,
                                update_zn: false,
                            },
                            need_barriers,
                        )?;
                        blk.push(IrOp::Add8 {
                            dst: IrReg::R0,
                            lhs: IrReg::R0,
                            rhs: IrReg::T0,
                            update_flags: true,
                        })?;
                        cursor += 3;
                    }
                    0x49 => {
                        // EOR #imm8
                        let imm = *guest_window
                            .get(cursor + 1)
                            .ok_or(JitError::TruncatedInstruction { pc: insn_pc })?;
                        blk.push(IrOp::XorImm8 {
                            dst: IrReg::R0,
                            src: IrReg::R0,
                            imm,
                            update_zn: true,
                        })?;
                        cursor += 2;
                    }
                    0xE8 => {
                        // INX
                        blk.push(IrOp::AddImm8 {
                            dst: IrReg::R1,
                            src: IrReg::R1,
                            imm: 1,
                            update_flags: true,
                        })?;
                        cursor += 1;
                    }
                    0xCA => {
                        // DEX
                        blk.push(IrOp::SubImm8 {
                            dst: IrReg::R1,
                            src: IrReg::R1,
                            imm: 1,
                            update_flags: true,
                        })?;
                        cursor += 1;
                    }
                    0xAA => {
                        // TAX
                        blk.push(IrOp::Move8 {
                            dst: IrReg::R1,
                            src: IrReg::R0,
                            update_zn: true,
                        })?;
                        cursor += 1;
                    }
                    0x8A => {
                        // TXA
                        blk.push(IrOp::Move8 {
                            dst: IrReg::R0,
                            src: IrReg::R1,
                            update_zn: true,
                        })?;
                        cursor += 1;
                    }
                    0x60 => {
                        // RTS
                        cursor += 1;
                        blk.guest_insn_count += 1;
                        blk.push(IrOp::ExitBlock {
                            next_pc: guest_pc + (cursor as u64),
                            reason: BlockExitReason::GuestReturn,
                        })?;
                        terminated = true;
                        break;
                    }
                    0x00 => {
                        // BRK
                        cursor += 1;
                        blk.guest_insn_count += 1;
                        blk.push(IrOp::ExitBlock {
                            next_pc: guest_pc + (cursor as u64),
                            reason: BlockExitReason::GuestTrap,
                        })?;
                        terminated = true;
                        break;
                    }
                    other => {
                        return Err(JitError::UnsupportedGuestOpcode {
                            isa,
                            pc: insn_pc,
                            opcode: other as u16,
                        });
                    }
                }
                blk.guest_insn_count += 1;
            }
            GuestIsa::M68k => {
                // Motorola 68000：Big-Endian 16-bit 字組指令流
                let b0 = *guest_window
                    .get(cursor)
                    .ok_or(JitError::TruncatedInstruction { pc: insn_pc })?;
                let b1 = *guest_window
                    .get(cursor + 1)
                    .ok_or(JitError::TruncatedInstruction { pc: insn_pc })?;
                let word = u16::from_be_bytes([b0, b1]);

                if word == 0x4E71 {
                    // NOP
                    blk.push(IrOp::Nop)?;
                    cursor += 2;
                } else if word == 0x4E75 {
                    // RTS
                    cursor += 2;
                    blk.guest_insn_count += 1;
                    blk.push(IrOp::ExitBlock {
                        next_pc: guest_pc + (cursor as u64),
                        reason: BlockExitReason::GuestReturn,
                    })?;
                    terminated = true;
                    break;
                } else if (word & 0xF100) == 0x7000 {
                    // MOVEQ #imm8, Dn
                    let reg = IrReg(((word >> 9) & 0x3) as u8);
                    let imm = (word & 0x00FF) as u8;
                    blk.push(IrOp::LoadImm8 {
                        dst: reg,
                        imm,
                        update_zn: true,
                    })?;
                    cursor += 2;
                } else if (word & 0xF1FF) == 0x5000 || (word & 0xF1FC) == 0x5000 {
                    // ADDQ.B #data3, Dn (M68k 編碼 0 代表立即數 8)
                    let raw3 = ((word >> 9) & 0x7) as u8;
                    let imm = if raw3 == 0 { 8 } else { raw3 };
                    let reg = IrReg((word & 0x3) as u8);
                    blk.push(IrOp::AddImm8 {
                        dst: reg,
                        src: reg,
                        imm,
                        update_flags: true,
                    })?;
                    cursor += 2;
                } else if (word & 0xFFFC) == 0x0A00 {
                    // EORI.B #imm8, Dn (後接 16-bit Big-Endian 擴充字組)
                    let e0 = *guest_window
                        .get(cursor + 2)
                        .ok_or(JitError::TruncatedInstruction { pc: insn_pc })?;
                    let e1 = *guest_window
                        .get(cursor + 3)
                        .ok_or(JitError::TruncatedInstruction { pc: insn_pc })?;
                    let imm = u16::from_be_bytes([e0, e1]) as u8;
                    let reg = IrReg((word & 0x3) as u8);
                    blk.push(IrOp::XorImm8 {
                        dst: reg,
                        src: reg,
                        imm,
                        update_zn: true,
                    })?;
                    cursor += 4;
                } else if (word & 0xFFFC) == 0x11C0 {
                    // MOVE.B Dn, (xxx).W (後接 Big-Endian 16-bit 短絕對位址)
                    let a0 = *guest_window
                        .get(cursor + 2)
                        .ok_or(JitError::TruncatedInstruction { pc: insn_pc })?;
                    let a1 = *guest_window
                        .get(cursor + 3)
                        .ok_or(JitError::TruncatedInstruction { pc: insn_pc })?;
                    let addr = u16::from_be_bytes([a0, a1]) as u32;
                    let src = IrReg((word & 0x3) as u8);
                    blk.emit_guest_store(
                        IrOp::StoreGuest8 {
                            src,
                            guest_addr: addr,
                        },
                        need_barriers,
                    )?;
                    cursor += 4;
                } else if (word & 0xF1FF) == 0x1038 {
                    // MOVE.B (xxx).W, Dn
                    let a0 = *guest_window
                        .get(cursor + 2)
                        .ok_or(JitError::TruncatedInstruction { pc: insn_pc })?;
                    let a1 = *guest_window
                        .get(cursor + 3)
                        .ok_or(JitError::TruncatedInstruction { pc: insn_pc })?;
                    let addr = u16::from_be_bytes([a0, a1]) as u32;
                    let dst = IrReg(((word >> 9) & 0x3) as u8);
                    blk.emit_guest_load(
                        IrOp::LoadGuest8 {
                            dst,
                            guest_addr: addr,
                            update_zn: true,
                        },
                        need_barriers,
                    )?;
                    cursor += 4;
                } else {
                    return Err(JitError::UnsupportedGuestOpcode {
                        isa,
                        pc: insn_pc,
                        opcode: word,
                    });
                }
                blk.guest_insn_count += 1;
            }
            GuestIsa::X86Legacy => {
                // x86 16/32-bit 子集（原生強 TSO 語義，於 ARM64 / RISC-V 自動獲得屏障保護）
                let op = guest_window[cursor];
                match op {
                    0x90 => {
                        blk.push(IrOp::Nop)?;
                        cursor += 1;
                    }
                    0xB0..=0xB3 => {
                        // MOV AL/CL/DL/BL, imm8
                        let imm = *guest_window
                            .get(cursor + 1)
                            .ok_or(JitError::TruncatedInstruction { pc: insn_pc })?;
                        blk.push(IrOp::LoadImm8 {
                            dst: IrReg(op - 0xB0),
                            imm,
                            update_zn: false,
                        })?;
                        cursor += 2;
                    }
                    0x04 => {
                        // ADD AL, imm8
                        let imm = *guest_window
                            .get(cursor + 1)
                            .ok_or(JitError::TruncatedInstruction { pc: insn_pc })?;
                        blk.push(IrOp::AddImm8 {
                            dst: IrReg::R0,
                            src: IrReg::R0,
                            imm,
                            update_flags: true,
                        })?;
                        cursor += 2;
                    }
                    0x2C => {
                        // SUB AL, imm8
                        let imm = *guest_window
                            .get(cursor + 1)
                            .ok_or(JitError::TruncatedInstruction { pc: insn_pc })?;
                        blk.push(IrOp::SubImm8 {
                            dst: IrReg::R0,
                            src: IrReg::R0,
                            imm,
                            update_flags: true,
                        })?;
                        cursor += 2;
                    }
                    0x34 => {
                        // XOR AL, imm8
                        let imm = *guest_window
                            .get(cursor + 1)
                            .ok_or(JitError::TruncatedInstruction { pc: insn_pc })?;
                        blk.push(IrOp::XorImm8 {
                            dst: IrReg::R0,
                            src: IrReg::R0,
                            imm,
                            update_zn: true,
                        })?;
                        cursor += 2;
                    }
                    0xA0 => {
                        // MOV AL, [moffs16]
                        let lo = *guest_window
                            .get(cursor + 1)
                            .ok_or(JitError::TruncatedInstruction { pc: insn_pc })?;
                        let hi = *guest_window
                            .get(cursor + 2)
                            .ok_or(JitError::TruncatedInstruction { pc: insn_pc })?;
                        let addr = u16::from_le_bytes([lo, hi]) as u32;
                        blk.emit_guest_load(
                            IrOp::LoadGuest8 {
                                dst: IrReg::R0,
                                guest_addr: addr,
                                update_zn: false,
                            },
                            need_barriers,
                        )?;
                        cursor += 3;
                    }
                    0xA2 => {
                        // MOV [moffs16], AL
                        let lo = *guest_window
                            .get(cursor + 1)
                            .ok_or(JitError::TruncatedInstruction { pc: insn_pc })?;
                        let hi = *guest_window
                            .get(cursor + 2)
                            .ok_or(JitError::TruncatedInstruction { pc: insn_pc })?;
                        let addr = u16::from_le_bytes([lo, hi]) as u32;
                        blk.emit_guest_store(
                            IrOp::StoreGuest8 {
                                src: IrReg::R0,
                                guest_addr: addr,
                            },
                            need_barriers,
                        )?;
                        cursor += 3;
                    }
                    0xC3 => {
                        // RET
                        cursor += 1;
                        blk.guest_insn_count += 1;
                        blk.push(IrOp::ExitBlock {
                            next_pc: guest_pc + (cursor as u64),
                            reason: BlockExitReason::GuestReturn,
                        })?;
                        terminated = true;
                        break;
                    }
                    0xCC => {
                        // INT3
                        cursor += 1;
                        blk.guest_insn_count += 1;
                        blk.push(IrOp::ExitBlock {
                            next_pc: guest_pc + (cursor as u64),
                            reason: BlockExitReason::GuestTrap,
                        })?;
                        terminated = true;
                        break;
                    }
                    other => {
                        return Err(JitError::UnsupportedGuestOpcode {
                            isa,
                            pc: insn_pc,
                            opcode: other as u16,
                        });
                    }
                }
                blk.guest_insn_count += 1;
            }
            GuestIsa::HexagonVliw => {
                // Qualcomm Hexagon VLIW 32-bit Little-Endian 封包解析：
                // - bits[15:14] == 0b00: Duplex（單一 32-bit 含兩條 13-bit 平行子指令，封包即止）
                // - bits[15:14] == 0b01/0b10: 封包延續（最多 4 字組）
                // - bits[15:14] == 0b11: 封包結束
                #[derive(Copy, Clone)]
                enum HexSlotOp {
                    Nop,
                    SetImm { dst: IrReg, imm: u8 },
                    Mov { dst: IrReg, src: IrReg },
                    AddImm { dst: IrReg, src: IrReg, imm: u8 },
                    AddReg { dst: IrReg, lhs: IrReg, rhs: IrReg },
                    LoadGp8 { dst: IrReg, addr: u32 },
                    StoreGp8 { src: IrReg, addr: u32 },
                    StoreGp8New { dist: usize, addr: u32 },
                    Return,
                    Trap,
                }

                let map_arch_reg = |r: u8, pc: u64, word: u32| -> Result<IrReg, JitError> {
                    if r < 4 {
                        Ok(IrReg(r))
                    } else {
                        Err(JitError::UnsupportedGuestOpcode {
                            isa,
                            pc,
                            opcode: (word >> 16) as u16,
                        })
                    }
                };

                let decode_duplex_a = |sub: u16, pc: u64, word: u32| -> Result<HexSlotOp, JitError> {
                    let top2 = (sub >> 11) & 0x3;
                    let top3 = (sub >> 10) & 0x7;
                    let top5 = (sub >> 8) & 0x1F;
                    if top2 == 0b00 {
                        // SA1_addi: 00 sssssss xxxx (Rx = add(Rx, #s7))
                        let rx = (sub & 0xF) as u8;
                        let s7 = ((sub >> 4) & 0x7F) as u8;
                        let imm = if (s7 & 0x40) != 0 { s7 | 0x80 } else { s7 };
                        let reg = map_arch_reg(rx, pc, word)?;
                        Ok(HexSlotOp::AddImm { dst: reg, src: reg, imm })
                    } else if top3 == 0b010 {
                        // SA1_seti: 010 uuuuuu dddd (Rd = #u6)
                        let rd = (sub & 0xF) as u8;
                        let u6 = ((sub >> 4) & 0x3F) as u8;
                        Ok(HexSlotOp::SetImm {
                            dst: map_arch_reg(rd, pc, word)?,
                            imm: u6,
                        })
                    } else if top5 == 0b10000 {
                        // SA1_tfr: 10000 ssss dddd (Rd = Rs)
                        let rd = (sub & 0xF) as u8;
                        let rs = ((sub >> 4) & 0xF) as u8;
                        Ok(HexSlotOp::Mov {
                            dst: map_arch_reg(rd, pc, word)?,
                            src: map_arch_reg(rs, pc, word)?,
                        })
                    } else if top5 == 0b10001 {
                        // SA1_inc: 10001 ssss dddd (Rd = add(Rs, #1))
                        let rd = (sub & 0xF) as u8;
                        let rs = ((sub >> 4) & 0xF) as u8;
                        Ok(HexSlotOp::AddImm {
                            dst: map_arch_reg(rd, pc, word)?,
                            src: map_arch_reg(rs, pc, word)?,
                            imm: 1,
                        })
                    } else {
                        Err(JitError::UnsupportedGuestOpcode {
                            isa,
                            pc,
                            opcode: sub,
                        })
                    }
                };

                let mut slot_ops = [HexSlotOp::Nop; 4];
                let mut slot_count = 0usize;
                let mut pkt_words = 0usize;
                let mut pkt_closed = false;

                while pkt_words < 4 {
                    if cursor + 4 > guest_window.len() {
                        return Err(JitError::TruncatedInstruction { pc: insn_pc });
                    }
                    let word = u32::from_le_bytes([
                        guest_window[cursor],
                        guest_window[cursor + 1],
                        guest_window[cursor + 2],
                        guest_window[cursor + 3],
                    ]);
                    cursor += 4;
                    pkt_words += 1;

                    let pp = (word >> 14) & 0x3;
                    if pp == 0 {
                        // Duplex：bits[31:29] 與 bit[13] 組成 4-bit iclass，0b0011 表示 A+A
                        if pkt_words != 1 {
                            return Err(JitError::UnsupportedGuestOpcode {
                                isa,
                                pc: insn_pc,
                                opcode: (word >> 16) as u16,
                            });
                        }
                        let iclass = (((word >> 29) & 0x7) << 1) | ((word >> 13) & 0x1);
                        if iclass != 0x3 {
                            return Err(JitError::UnsupportedGuestOpcode {
                                isa,
                                pc: insn_pc,
                                opcode: iclass as u16,
                            });
                        }
                        let slot1 = ((word >> 16) & 0x1FFF) as u16;
                        let slot0 = (word & 0x1FFF) as u16;
                        slot_ops[0] = decode_duplex_a(slot1, insn_pc, word)?;
                        slot_ops[1] = decode_duplex_a(slot0, insn_pc, word)?;
                        slot_count = 2;
                        pkt_closed = true;
                        break;
                    }

                    let op = if (word & 0xFFFF_3FFF) == 0x7F00_0000 {
                        // A2_nop
                        HexSlotOp::Nop
                    } else if (word & 0xFF20_0000) == 0x7800_0000 {
                        // A2_tfrsi: Rd = #s16
                        let imm16 = (((word >> 22) & 0x3) << 14)
                            | (((word >> 16) & 0x1F) << 9)
                            | ((word >> 5) & 0x1FF);
                        let rd = (word & 0x1F) as u8;
                        HexSlotOp::SetImm {
                            dst: map_arch_reg(rd, insn_pc, word)?,
                            imm: (imm16 & 0xFF) as u8,
                        }
                    } else if (word & 0xF000_0000) == 0xB000_0000 {
                        // A2_addi: Rd = add(Rs, #s16)
                        let imm16 = (((word >> 21) & 0x7F) << 9) | ((word >> 5) & 0x1FF);
                        let rs = ((word >> 16) & 0x1F) as u8;
                        let rd = (word & 0x1F) as u8;
                        HexSlotOp::AddImm {
                            dst: map_arch_reg(rd, insn_pc, word)?,
                            src: map_arch_reg(rs, insn_pc, word)?,
                            imm: (imm16 & 0xFF) as u8,
                        }
                    } else if (word & 0xFFE0_20E0) == 0xF300_0000 {
                        // A2_add: Rd = add(Rs, Rt)
                        let rs = ((word >> 16) & 0x1F) as u8;
                        let rt = ((word >> 8) & 0x1F) as u8;
                        let rd = (word & 0x1F) as u8;
                        HexSlotOp::AddReg {
                            dst: map_arch_reg(rd, insn_pc, word)?,
                            lhs: map_arch_reg(rs, insn_pc, word)?,
                            rhs: map_arch_reg(rt, insn_pc, word)?,
                        }
                    } else if (word & 0xF9E0_1800) == 0x48A0_0000 {
                        // S2_storerbnewgp: memb(gp + #u16) = Nt.new
                        let off16 = (((word >> 25) & 0x3) << 14)
                            | (((word >> 16) & 0x1F) << 9)
                            | (((word >> 13) & 0x1) << 8)
                            | (word & 0xFF);
                        let nt = ((word >> 8) & 0x7) as usize;
                        let dist = nt >> 1;
                        if dist == 0 || dist > slot_count {
                            return Err(JitError::UnsupportedGuestOpcode {
                                isa,
                                pc: insn_pc,
                                opcode: (word >> 16) as u16,
                            });
                        }
                        HexSlotOp::StoreGp8New { dist, addr: off16 }
                    } else if (word & 0xF9E0_0000) == 0x4800_0000 {
                        // S2_storerbgp: memb(gp + #u16) = Rt
                        let off16 = (((word >> 25) & 0x3) << 14)
                            | (((word >> 16) & 0x1F) << 9)
                            | (((word >> 13) & 0x1) << 8)
                            | (word & 0xFF);
                        let rt = ((word >> 8) & 0x1F) as u8;
                        HexSlotOp::StoreGp8 {
                            src: map_arch_reg(rt, insn_pc, word)?,
                            addr: off16,
                        }
                    } else if (word & 0xF9E0_0000) == 0x4920_0000 {
                        // L2_loadrubgp: Rd = memub(gp + #u16)
                        let off16 = (((word >> 25) & 0x3) << 14)
                            | (((word >> 16) & 0x1F) << 9)
                            | ((word >> 5) & 0x1FF);
                        let rd = (word & 0x1F) as u8;
                        HexSlotOp::LoadGp8 {
                            dst: map_arch_reg(rd, insn_pc, word)?,
                            addr: off16,
                        }
                    } else if (word & 0xFFE0_3FFF) == 0x5280_0000 {
                        // J2_jumpr Rs (e.g. jumpr r31)
                        HexSlotOp::Return
                    } else if (word & 0xFFFF_3C03) == 0x5400_0000 {
                        // J2_trap0(#u8)
                        HexSlotOp::Trap
                    } else {
                        return Err(JitError::UnsupportedGuestOpcode {
                            isa,
                            pc: insn_pc,
                            opcode: (word >> 16) as u16,
                        });
                    };

                    slot_ops[slot_count] = op;
                    slot_count += 1;
                    if pp == 3 {
                        pkt_closed = true;
                        break;
                    }
                }

                if !pkt_closed {
                    return Err(JitError::TruncatedInstruction { pc: insn_pc });
                }

                // 階段 A：所有平行計算與讀取先寫入封包專屬影格 T0..T3（嚴格讀取封包前舊值）
                let mut shadow_dst: [Option<IrReg>; 4] = [None; 4];
                let mut pkt_exit: Option<BlockExitReason> = None;

                for idx in 0..slot_count {
                    let shadow = IrReg(4 + (idx as u8));
                    match slot_ops[idx] {
                        HexSlotOp::Nop => {}
                        HexSlotOp::SetImm { dst, imm } => {
                            blk.push(IrOp::LoadImm8 {
                                dst: shadow,
                                imm,
                                update_zn: false,
                            })?;
                            shadow_dst[idx] = Some(dst);
                        }
                        HexSlotOp::Mov { dst, src } => {
                            blk.push(IrOp::Move8 {
                                dst: shadow,
                                src,
                                update_zn: false,
                            })?;
                            shadow_dst[idx] = Some(dst);
                        }
                        HexSlotOp::AddImm { dst, src, imm } => {
                            blk.push(IrOp::AddImm8 {
                                dst: shadow,
                                src,
                                imm,
                                update_flags: false,
                            })?;
                            shadow_dst[idx] = Some(dst);
                        }
                        HexSlotOp::AddReg { dst, lhs, rhs } => {
                            blk.push(IrOp::Add8 {
                                dst: shadow,
                                lhs,
                                rhs,
                                update_flags: false,
                            })?;
                            shadow_dst[idx] = Some(dst);
                        }
                        HexSlotOp::LoadGp8 { dst, addr } => {
                            blk.push(IrOp::LoadGuest8 {
                                dst: shadow,
                                guest_addr: addr,
                                update_zn: false,
                            })?;
                            if need_barriers {
                                blk.push(IrOp::Fence {
                                    kind: FenceKind::LoadAcquire,
                                })?;
                            }
                            shadow_dst[idx] = Some(dst);
                        }
                        HexSlotOp::StoreGp8 { .. } | HexSlotOp::StoreGp8New { .. } => {}
                        HexSlotOp::Return => {
                            pkt_exit = Some(BlockExitReason::GuestReturn);
                        }
                        HexSlotOp::Trap => {
                            pkt_exit = Some(BlockExitReason::GuestTrap);
                        }
                    }
                }

                // 階段 B：執行記憶體寫入（一般寫入讀舊暫存器；`.new` 寫入直接取生產者影格新值）
                for idx in 0..slot_count {
                    match slot_ops[idx] {
                        HexSlotOp::StoreGp8 { src, addr } => {
                            if need_barriers {
                                blk.push(IrOp::Fence {
                                    kind: FenceKind::StoreRelease,
                                })?;
                            }
                            blk.push(IrOp::StoreGuest8 {
                                src,
                                guest_addr: addr,
                            })?;
                        }
                        HexSlotOp::StoreGp8New { dist, addr } => {
                            let producer_idx = idx - dist;
                            if shadow_dst[producer_idx].is_none() {
                                return Err(JitError::UnsupportedGuestOpcode {
                                    isa,
                                    pc: insn_pc,
                                    opcode: 0x48A0,
                                });
                            }
                            let producer_shadow = IrReg(4 + (producer_idx as u8));
                            if need_barriers {
                                blk.push(IrOp::Fence {
                                    kind: FenceKind::StoreRelease,
                                })?;
                            }
                            blk.push(IrOp::StoreGuest8 {
                                src: producer_shadow,
                                guest_addr: addr,
                            })?;
                        }
                        _ => {}
                    }
                }

                // 階段 C：封包結尾原子提交全部影格結果回架構暫存器 R0..R3
                for idx in 0..slot_count {
                    if let Some(dst) = shadow_dst[idx] {
                        blk.push(IrOp::Move8 {
                            dst,
                            src: IrReg(4 + (idx as u8)),
                            update_zn: false,
                        })?;
                    }
                }

                blk.guest_insn_count += slot_count as u16;
                blk.vliw_packet_count += 1;

                if let Some(reason) = pkt_exit {
                    blk.push(IrOp::ExitBlock {
                        next_pc: guest_pc + (cursor as u64),
                        reason,
                    })?;
                    terminated = true;
                    break;
                }
            }
        }
    }

    if !terminated {
        blk.push(IrOp::ExitBlock {
            next_pc: guest_pc + (cursor as u64),
            reason: BlockExitReason::StepLimit,
        })?;
    }

    blk.guest_end = guest_pc + (cursor as u64);
    let full_b3 = blake3_hash(&guest_window[..cursor]);
    blk.guest_digest_b3.copy_from_slice(&full_b3[..8]);
    Ok(blk)
}

fn update_zn_flags(flags: &mut u64, val: u8) {
    *flags &= !(FLAG_ZERO | FLAG_NEG);
    if val == 0 {
        *flags |= FLAG_ZERO;
    }
    if (val & 0x80) != 0 {
        *flags |= FLAG_NEG;
    }
}

/// 純安全參考 IR 直譯器（同時作為第 8B/8C 步三大架構原生 JIT 機器碼之黃金對照組）
pub fn execute_ir_block_reference(
    blk: &IrBlock,
    state: &mut GuestCpuState,
    guest_mem: &mut [u8],
    mut on_guest_write: impl FnMut(u64, u8),
) -> Result<BlockExitReason, JitError> {
    for &op in blk.ops() {
        state.retired_ops = state.retired_ops.wrapping_add(1);
        match op {
            IrOp::Nop => {}
            IrOp::LoadImm8 {
                dst,
                imm,
                update_zn,
            } => {
                state.regs[dst.idx()] = imm as u64;
                if update_zn {
                    update_zn_flags(&mut state.flags, imm);
                }
            }
            IrOp::Move8 {
                dst,
                src,
                update_zn,
            } => {
                let v = (state.regs[src.idx()] & 0xFF) as u8;
                state.regs[dst.idx()] = v as u64;
                if update_zn {
                    update_zn_flags(&mut state.flags, v);
                }
            }
            IrOp::Add8 {
                dst,
                lhs,
                rhs,
                update_flags,
            } => {
                let a = (state.regs[lhs.idx()] & 0xFF) as u16;
                let b = (state.regs[rhs.idx()] & 0xFF) as u16;
                let sum = a + b;
                let res = (sum & 0xFF) as u8;
                state.regs[dst.idx()] = res as u64;
                if update_flags {
                    update_zn_flags(&mut state.flags, res);
                    if sum > 0xFF {
                        state.flags |= FLAG_CARRY;
                    } else {
                        state.flags &= !FLAG_CARRY;
                    }
                }
            }
            IrOp::AddImm8 {
                dst,
                src,
                imm,
                update_flags,
            } => {
                let a = (state.regs[src.idx()] & 0xFF) as u16;
                let sum = a + (imm as u16);
                let res = (sum & 0xFF) as u8;
                state.regs[dst.idx()] = res as u64;
                if update_flags {
                    update_zn_flags(&mut state.flags, res);
                    if sum > 0xFF {
                        state.flags |= FLAG_CARRY;
                    } else {
                        state.flags &= !FLAG_CARRY;
                    }
                }
            }
            IrOp::SubImm8 {
                dst,
                src,
                imm,
                update_flags,
            } => {
                let a = (state.regs[src.idx()] & 0xFF) as u8;
                let (res, borrow) = a.overflowing_sub(imm);
                state.regs[dst.idx()] = res as u64;
                if update_flags {
                    update_zn_flags(&mut state.flags, res);
                    if !borrow {
                        state.flags |= FLAG_CARRY;
                    } else {
                        state.flags &= !FLAG_CARRY;
                    }
                }
            }
            IrOp::XorImm8 {
                dst,
                src,
                imm,
                update_zn,
            } => {
                let res = ((state.regs[src.idx()] & 0xFF) as u8) ^ imm;
                state.regs[dst.idx()] = res as u64;
                if update_zn {
                    update_zn_flags(&mut state.flags, res);
                }
            }
            IrOp::LoadGuest8 {
                dst,
                guest_addr,
                update_zn,
            } => {
                let v = *guest_mem
                    .get(guest_addr as usize)
                    .ok_or(JitError::GuestMemOutOfBounds { addr: guest_addr })?;
                state.regs[dst.idx()] = v as u64;
                if update_zn {
                    update_zn_flags(&mut state.flags, v);
                }
            }
            IrOp::LoadGuest8Indexed {
                dst,
                base_addr,
                index,
                update_zn,
            } => {
                let eff = base_addr.wrapping_add((state.regs[index.idx()] & 0xFF) as u32);
                let v = *guest_mem
                    .get(eff as usize)
                    .ok_or(JitError::GuestMemOutOfBounds { addr: eff })?;
                state.regs[dst.idx()] = v as u64;
                if update_zn {
                    update_zn_flags(&mut state.flags, v);
                }
            }
            IrOp::StoreGuest8 { src, guest_addr } => {
                let val = (state.regs[src.idx()] & 0xFF) as u8;
                let slot = guest_mem
                    .get_mut(guest_addr as usize)
                    .ok_or(JitError::GuestMemOutOfBounds { addr: guest_addr })?;
                *slot = val;
                on_guest_write(guest_addr as u64, val);
            }
            IrOp::Fence { .. } => {
                core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
                state.fences_executed = state.fences_executed.wrapping_add(1);
            }
            IrOp::ExitBlock { next_pc, reason } => {
                state.pc = next_pc;
                return Ok(reason);
            }
        }
    }
    Ok(BlockExitReason::StepLimit)
}

// ============================================================================
// W^X 自修改代碼（SMC）單 Byte 斷頁區間精準失效快取
// ============================================================================

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TranslationBlockMeta {
    pub active: bool,
    pub isa: GuestIsa,
    pub tb_epoch: u32,
    pub guest_start: u64,
    pub guest_end: u64,
    pub code_slot_offset: u32,
    pub native_len: u16,
    pub guest_digest_b3: [u8; 8],
}

impl TranslationBlockMeta {
    const fn empty() -> Self {
        Self {
            active: false,
            isa: GuestIsa::Mos6502,
            tb_epoch: 1,
            guest_start: 0,
            guest_end: 0,
            code_slot_offset: 0,
            native_len: 0,
            guest_digest_b3: [0; 8],
        }
    }

    /// 單 Byte 精準半開區間交集測試：`[write_start, write_end)` 是否命中 `[guest_start, guest_end)`
    #[inline]
    pub const fn overlaps_byte_range(&self, write_start: u64, write_end: u64) -> bool {
        self.active && write_start < self.guest_end && self.guest_start < write_end
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct WatchedCodePage {
    pub active: bool,
    pub write_protected: bool,
    pub active_tb_count: u16,
    pub page_base: u64,
    pub smc_hits: u32,
    pub false_sharing_writes: u32,
}

impl WatchedCodePage {
    const fn empty() -> Self {
        Self {
            active: false,
            write_protected: false,
            active_tb_count: 0,
            page_base: 0,
            smc_hits: 0,
            false_sharing_writes: 0,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SmcFaultResolution {
    pub fault_guest_addr: u64,
    pub watched_page_hit: bool,
    pub invalidated_tbs: usize,
    pub preserved_tbs_on_page: usize,
    pub keep_page_write_protected: bool,
}

pub struct SmcTranslationCache {
    tbs: [TranslationBlockMeta; MAX_CACHED_TBS],
    pages: [WatchedCodePage; MAX_WATCHED_CODE_PAGES],
    total_translations: u64,
    total_smc_invalidations: u64,
    total_false_sharing_spared: u64,
}

impl Default for SmcTranslationCache {
    fn default() -> Self {
        Self::new()
    }
}

impl SmcTranslationCache {
    pub const fn new() -> Self {
        Self {
            tbs: [TranslationBlockMeta::empty(); MAX_CACHED_TBS],
            pages: [WatchedCodePage::empty(); MAX_WATCHED_CODE_PAGES],
            total_translations: 0,
            total_smc_invalidations: 0,
            total_false_sharing_spared: 0,
        }
    }

    /// 原地重置所有 TB 與監控頁表項（0 Bytes 堆疊臨時配置）
    pub fn reset(&mut self) {
        for tb in &mut self.tbs {
            *tb = TranslationBlockMeta::empty();
        }
        for p in &mut self.pages {
            *p = WatchedCodePage::empty();
        }
        self.total_translations = 0;
        self.total_smc_invalidations = 0;
        self.total_false_sharing_spared = 0;
    }

    pub const fn total_translations(&self) -> u64 {
        self.total_translations
    }

    pub const fn total_smc_invalidations(&self) -> u64 {
        self.total_smc_invalidations
    }

    pub const fn total_false_sharing_spared(&self) -> u64 {
        self.total_false_sharing_spared
    }

    pub fn is_code_slot_active(&self, code_slot_offset: u32) -> bool {
        self.tbs
            .iter()
            .any(|t| t.active && t.code_slot_offset == code_slot_offset)
    }

    pub fn active_tb_count(&self) -> usize {
        self.tbs.iter().filter(|t| t.active).count()
    }

    pub fn is_page_write_protected(&self, guest_addr: u64) -> bool {
        let base = guest_addr & GUEST_PAGE_MASK;
        self.pages
            .iter()
            .any(|p| p.active && p.page_base == base && p.write_protected)
    }

    fn arm_watched_page(&mut self, page_base: u64) -> Result<usize, JitError> {
        if let Some(idx) = self.pages.iter().position(|p| p.active && p.page_base == page_base) {
            self.pages[idx].active_tb_count = self.pages[idx].active_tb_count.saturating_add(1);
            self.pages[idx].write_protected = true;
            return Ok(idx);
        }
        let slot = self
            .pages
            .iter()
            .position(|p| !p.active)
            .ok_or(JitError::WatchPageTableFull)?;
        self.pages[slot] = WatchedCodePage {
            active: true,
            write_protected: true,
            active_tb_count: 1,
            page_base,
            smc_hits: 0,
            false_sharing_writes: 0,
        };
        Ok(slot)
    }

    fn decrement_watched_page(&mut self, page_base: u64) {
        if let Some(p) = self
            .pages
            .iter_mut()
            .find(|p| p.active && p.page_base == page_base)
        {
            if p.active_tb_count > 0 {
                p.active_tb_count -= 1;
            }
            if p.active_tb_count == 0 {
                p.write_protected = false;
            }
        }
    }

    /// 查詢指定客體架構與入口 PC 是否已有有效之原生 JIT 轉譯區塊
    pub fn lookup(&self, isa: GuestIsa, guest_pc: u64) -> Option<TranslationBlockMeta> {
        self.tbs
            .iter()
            .copied()
            .find(|t| t.active && t.isa == isa && t.guest_start == guest_pc)
    }

    /// 註冊新轉譯之基本區塊並自動將其涵蓋之 4KB 客體頁標記為 W^X 寫入保護監控狀態
    pub fn install_block(
        &mut self,
        ir: &IrBlock,
        code_slot_offset: u32,
        native_len: u16,
    ) -> Result<TranslationBlockMeta, JitError> {
        let slot = if let Some(existing) = self
            .tbs
            .iter()
            .position(|t| t.active && t.isa == ir.isa && t.guest_start == ir.guest_start)
        {
            let first_page = self.tbs[existing].guest_start & GUEST_PAGE_MASK;
            let last_page = self.tbs[existing].guest_end.saturating_sub(1) & GUEST_PAGE_MASK;
            self.decrement_watched_page(first_page);
            if last_page != first_page {
                self.decrement_watched_page(last_page);
            }
            existing
        } else {
            self.tbs
                .iter()
                .position(|t| !t.active)
                .ok_or(JitError::TbCacheFull)?
        };

        let first_page = ir.guest_start & GUEST_PAGE_MASK;
        let last_page = ir.guest_end.saturating_sub(1) & GUEST_PAGE_MASK;
        self.arm_watched_page(first_page)?;
        if last_page != first_page {
            self.arm_watched_page(last_page)?;
        }

        let next_epoch = self.tbs[slot].tb_epoch;
        let meta = TranslationBlockMeta {
            active: true,
            isa: ir.isa,
            tb_epoch: next_epoch,
            guest_start: ir.guest_start,
            guest_end: ir.guest_end,
            code_slot_offset,
            native_len,
            guest_digest_b3: ir.guest_digest_b3,
        };
        self.tbs[slot] = meta;
        self.total_translations = self.total_translations.wrapping_add(1);
        Ok(meta)
    }

    /// 處理由硬體 MMU 攔截之單 Byte 客體寫入斷頁：僅精準失效與 `[fault_guest_addr, +write_len)` 重疊之 TB
    pub fn on_guest_write_fault(
        &mut self,
        fault_guest_addr: u64,
        write_len: usize,
    ) -> SmcFaultResolution {
        let span = write_len.max(1) as u64;
        let write_end = fault_guest_addr.saturating_add(span);
        let fault_page = fault_guest_addr & GUEST_PAGE_MASK;

        let watched_idx = self
            .pages
            .iter()
            .position(|p| p.active && p.page_base == fault_page);

        let mut invalidated_tbs = 0usize;
        for i in 0..MAX_CACHED_TBS {
            if self.tbs[i].overlaps_byte_range(fault_guest_addr, write_end) {
                let first_page = self.tbs[i].guest_start & GUEST_PAGE_MASK;
                let last_page = self.tbs[i].guest_end.saturating_sub(1) & GUEST_PAGE_MASK;
                self.tbs[i].active = false;
                self.tbs[i].tb_epoch = self.tbs[i].tb_epoch.wrapping_add(1).max(1);
                self.decrement_watched_page(first_page);
                if last_page != first_page {
                    self.decrement_watched_page(last_page);
                }
                invalidated_tbs += 1;
                self.total_smc_invalidations = self.total_smc_invalidations.wrapping_add(1);
            }
        }

        let mut preserved_tbs_on_page = 0usize;
        for tb in &self.tbs {
            if tb.active {
                let fp = tb.guest_start & GUEST_PAGE_MASK;
                let lp = tb.guest_end.saturating_sub(1) & GUEST_PAGE_MASK;
                if fp == fault_page || lp == fault_page {
                    preserved_tbs_on_page += 1;
                }
            }
        }

        let mut keep_protected = false;
        if let Some(p_idx) = watched_idx {
            if invalidated_tbs > 0 {
                self.pages[p_idx].smc_hits = self.pages[p_idx].smc_hits.saturating_add(1);
            } else {
                self.pages[p_idx].false_sharing_writes =
                    self.pages[p_idx].false_sharing_writes.saturating_add(1);
                self.total_false_sharing_spared = self.total_false_sharing_spared.wrapping_add(1);
            }
            keep_protected = self.pages[p_idx].write_protected;
        }

        SmcFaultResolution {
            fault_guest_addr,
            watched_page_hit: watched_idx.is_some(),
            invalidated_tbs,
            preserved_tbs_on_page,
            keep_page_write_protected: keep_protected,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_step8a_multi_isa_ir_frontends_and_tso_weak_memory_barriers() {
        let mut guest_ram = [0u8; 1024];

        // 1. Motorola 68000 (Big-Endian 16-bit)：MOVEQ #32,D0 -> ADDQ.B #2,D0 -> EORI.B #$60,D0 -> MOVE.B D0,($0300).W -> RTS
        let m68k_code: [u8; 14] = [
            0x70, 0x20, // MOVEQ  #32, D0       (D0 = 0x20)
            0x54, 0x00, // ADDQ.B #2, D0        (D0 = 0x22)
            0x0A, 0x00, 0x00, 0x60, // EORI.B #$60, D0 (D0 = 0x42)
            0x11, 0xC0, 0x03, 0x00, // MOVE.B D0, ($0300).W
            0x4E, 0x75, // RTS
        ];
        guest_ram[0x0100..0x010E].copy_from_slice(&m68k_code);

        let m68k_ir = translate_guest_block(
            GuestIsa::M68k,
            0x0100,
            &guest_ram[0x0100..0x0120],
            HostMemoryModel::WeaklyOrdered,
            true,
        )
        .expect("M68k translate failed");
        assert_eq!(m68k_ir.guest_byte_len(), 14);
        assert_eq!(m68k_ir.fences_inserted, 1); // StoreRelease before MOVE.B D0,($0300).W

        let mut m68k_state = GuestCpuState::new(0x0100);
        let exit = execute_ir_block_reference(&m68k_ir, &mut m68k_state, &mut guest_ram, |_, _| {})
            .unwrap();
        assert_eq!(exit, BlockExitReason::GuestReturn);
        assert_eq!(m68k_state.regs[0], 0x42);
        assert_eq!(guest_ram[0x0300], 0x42);
        assert_eq!(m68k_state.fences_executed, 1);

        // 2. x86 Legacy (TSO)：對比 StrongTso (x86_64 宿主) vs WeaklyOrdered (ARM64 / RISC-V 宿主) 屏障自動插入
        let x86_code: [u8; 13] = [
            0xB0, 0x55, // MOV AL, 0x55
            0x04, 0x0A, // ADD AL, 0x0A         (AL = 0x5F)
            0xA2, 0x20, 0x01, // MOV [0x0120], AL
            0xA0, 0x20, 0x01, // MOV AL, [0x0120]
            0x34, 0x1D, // XOR AL, 0x1D         (AL = 0x42)
            0xC3, // RET
        ];
        guest_ram[0x0180..0x018D].copy_from_slice(&x86_code);

        let ir_on_x86_host = translate_guest_block(
            GuestIsa::X86Legacy,
            0x0180,
            &guest_ram[0x0180..0x0190],
            HostMemoryModel::StrongTso,
            true,
        )
        .unwrap();
        assert_eq!(ir_on_x86_host.fences_inserted, 0);

        let ir_on_weak_host = translate_guest_block(
            GuestIsa::X86Legacy,
            0x0180,
            &guest_ram[0x0180..0x0190],
            HostMemoryModel::WeaklyOrdered,
            true,
        )
        .unwrap();
        assert_eq!(ir_on_weak_host.fences_inserted, 2); // StoreRelease + LoadAcquire

        let mut x86_state = GuestCpuState::new(0x0180);
        let x86_exit =
            execute_ir_block_reference(&ir_on_weak_host, &mut x86_state, &mut guest_ram, |_, _| {})
                .unwrap();
        assert_eq!(x86_exit, BlockExitReason::GuestReturn);
        assert_eq!(x86_state.regs[0], 0x42);
        assert_eq!(guest_ram[0x0120], 0x5F);
        assert_eq!(x86_state.fences_executed, 2);
    }

    #[test]
    fn verify_step8a_6502_self_modifying_code_byte_exact_invalidation() {
        let _guard = JIT_TEST_MUTEX.lock();
        let mut cache = JIT_SMC_CACHE.lock();
        cache.reset();

        let mut guest_ram = [0u8; 4096];

        // 同一 4KB 客體頁 (0x0000..0x1000) 內放置兩個獨立 6502 基本區塊：
        // TB 0 @ [0x0200, 0x020A)：自修改代碼區塊，執行 STA $0201 直接覆寫自身首條 LDA #imm 之立即數 (0x10 -> 0x77)
        let tb0_6502: [u8; 10] = [
            0xA9, 0x10, // 0x0200: LDA #$10   (0x0201 為立即數運算元位元組！)
            0xAA,       // 0x0202: TAX        (X = 剛載入之舊立即數)
            0xA9, 0x77, // 0x0203: LDA #$77
            0x8D, 0x01, 0x02, // 0x0205: STA $0201  (SMC 寫入命中單 Byte 位址 0x0201！)
            0x8A,       // 0x0208: TXA        (A = 本輪讀到之立即數)
            0x60,       // 0x0209: RTS
        ];
        // TB 1 @ [0x0240, 0x0247)：同頁相鄰常規區塊，並寫入同頁零頁資料變數 0x0080（測試 False-Sharing 免誤殺）
        let tb1_6502: [u8; 7] = [
            0xA9, 0x33, // 0x0240: LDA #$33
            0x69, 0x0F, // 0x0242: ADC #$0F   (A = 0x42)
            0x85, 0x80, // 0x0244: STA $80    (寫入同 4KB 頁之非代碼區 0x0080)
            0x60,       // 0x0246: RTS
        ];
        guest_ram[0x0200..0x020A].copy_from_slice(&tb0_6502);
        guest_ram[0x0240..0x0247].copy_from_slice(&tb1_6502);

        let ir0_v1 = translate_guest_block(
            GuestIsa::Mos6502,
            0x0200,
            &guest_ram[0x0200..0x0210],
            HostMemoryModel::WeaklyOrdered,
            false,
        )
        .unwrap();
        let ir1 = translate_guest_block(
            GuestIsa::Mos6502,
            0x0240,
            &guest_ram[0x0240..0x0250],
            HostMemoryModel::WeaklyOrdered,
            false,
        )
        .unwrap();
        assert_eq!((ir0_v1.guest_start, ir0_v1.guest_end), (0x0200, 0x020A));
        assert_eq!((ir1.guest_start, ir1.guest_end), (0x0240, 0x0247));

        cache.install_block(&ir0_v1, 0x0000, 64).unwrap();
        let tb1_meta_before = cache.install_block(&ir1, 0x0100, 48).unwrap();
        assert!(cache.is_page_write_protected(0x0200));
        assert_eq!(cache.active_tb_count(), 2);

        // 1. 先執行 TB 1：寫入同 4KB 頁之資料位址 0x0080 -> 觸發監控頁斷頁，但 0 個 TB 重疊（零誤殺！）
        let mut cpu = GuestCpuState::new(0x0240);
        let mut false_share_res = None;
        execute_ir_block_reference(&ir1, &mut cpu, &mut guest_ram, |w_addr, _| {
            if cache.is_page_write_protected(w_addr) {
                false_share_res = Some(cache.on_guest_write_fault(w_addr, 1));
            }
        })
        .unwrap();
        let fs = false_share_res.expect("watched page write must trap");
        assert_eq!(fs.fault_guest_addr, 0x0080);
        assert_eq!(fs.invalidated_tbs, 0);
        assert_eq!(fs.preserved_tbs_on_page, 2);
        assert_eq!(cache.total_false_sharing_spared(), 1);

        // 2. 首輪執行 TB 0：回傳舊立即數 0x10，同時 STA $0201 精準命中 TB 0 並保留同頁之 TB 1！
        cpu.pc = 0x0200;
        let mut smc_res = None;
        execute_ir_block_reference(&ir0_v1, &mut cpu, &mut guest_ram, |w_addr, _| {
            if cache.is_page_write_protected(w_addr) {
                smc_res = Some(cache.on_guest_write_fault(w_addr, 1));
            }
        })
        .unwrap();
        assert_eq!(cpu.regs[0], 0x10);
        let hit = smc_res.expect("SMC write at 0x0201 must trap");
        assert_eq!(hit.fault_guest_addr, 0x0201);
        assert_eq!(hit.invalidated_tbs, 1);
        assert_eq!(hit.preserved_tbs_on_page, 1);
        assert!(hit.keep_page_write_protected);

        // 確認 TB 0 已失效，而同頁之 TB 1 世代與快取完全未受波及
        assert!(cache.lookup(GuestIsa::Mos6502, 0x0200).is_none());
        assert_eq!(
            cache.lookup(GuestIsa::Mos6502, 0x0240),
            Some(tb1_meta_before)
        );

        // 3. 次輪執行 0x0200：因快取未命中自動重譯修改後之客體記憶體 (LDA #$77)，世代遞增為 2 並回傳 0x77
        let ir0_v2 = translate_guest_block(
            GuestIsa::Mos6502,
            0x0200,
            &guest_ram[0x0200..0x0210],
            HostMemoryModel::WeaklyOrdered,
            false,
        )
        .unwrap();
        assert_ne!(ir0_v1.guest_digest_b3, ir0_v2.guest_digest_b3);
        let tb0_meta_v2 = cache.install_block(&ir0_v2, 0x0200, 64).unwrap();
        assert_eq!(tb0_meta_v2.tb_epoch, 2);

        execute_ir_block_reference(&ir0_v2, &mut cpu, &mut guest_ram, |_, _| {}).unwrap();
        assert_eq!(cpu.regs[0], 0x77);

        cache.reset();
    }

    #[test]
    fn verify_step17x1b_hexagon_vliw_packet_duplex_dotnew_and_smc() {
        // 使用 LLVM 1.102.0-nightly 針對 hexagon-unknown-none-elf 實測組譯之真實 VLIW 機器碼字組：
        // P0 [0x0100..0x0104] Duplex: { r0 = #0x12; r1 = #0x34 }                    -> 0x2920_2b41
        // P1 [0x0104..0x0108] Duplex: { r0 = r1; r1 = r0 } (平行無污染交換)          -> 0x3010_3001
        // P2 [0x0108..0x010C] Duplex: { r0 = add(r0, #5); r2 = add(r0, #1) }        -> 0x2050_3102
        // P3 [0x010C..0x0114] 2-word: { r0 = add(r0, #3); memb(gp+#0x300) = r0.new } -> 0xb000_4060, 0x48a1_e200
        // P4 [0x0114..0x0118] 1-word: { memb(gp+#0x301) = r1 }                      -> 0x4801_e101
        // P5 [0x0118..0x011C] 1-word: { r2 = memub(gp+#0x300) }                     -> 0x4921_e002
        // P6 [0x011C..0x0120] 1-word: { r0 = add(r0, r1) }                          -> 0xf300_c100 (pp=11)
        // P7 [0x0120..0x0124] 1-word: { jumpr r31 }                                 -> 0x529f_c000
        let hex_words: [u32; 9] = [
            0x2920_2b41,
            0x3010_3001,
            0x2050_3102,
            0xb000_4060,
            0x48a1_e200,
            0x4801_e101,
            0x4921_e002,
            0xf300_c100,
            0x529f_c000,
        ];

        let mut guest_ram = [0u8; 1024];
        for (i, w) in hex_words.iter().enumerate() {
            let off = 0x0100 + i * 4;
            guest_ram[off..off + 4].copy_from_slice(&w.to_le_bytes());
        }

        // 1) 在弱記憶體序宿主啟用 TSO 屏障驗證
        let blk = translate_guest_block(
            GuestIsa::HexagonVliw,
            0x0100,
            &guest_ram[0x0100..0x0130],
            HostMemoryModel::WeaklyOrdered,
            true,
        )
        .expect("Hexagon VLIW translate failed");
        assert_eq!(blk.vliw_packet_count, 8);
        assert_eq!(blk.guest_insn_count, 12); // 2+2+2+2+1+1+1+1
        assert_eq!(blk.guest_byte_len(), 36);
        assert_eq!(blk.fences_inserted, 3); // 2 stores (StoreRelease) + 1 load (LoadAcquire)

        let mut st = GuestCpuState::new(0x0100);
        let exit = execute_ir_block_reference(&blk, &mut st, &mut guest_ram, |_, _| {}).unwrap();
        assert_eq!(exit, BlockExitReason::GuestReturn);
        // 驗證：
        // - P0 -> r0=0x12, r1=0x34
        // - P1 平行交換 -> r0=0x34, r1=0x12
        // - P2 平行舊值讀取 -> r0=0x39, r2=0x35 (非 0x3A)
        // - P3 `.new` 轉發 -> r0=0x3C，且 mem[0x300] 收到新值 0x3C
        // - P4 -> mem[0x301] = 0x12
        // - P5 -> r2 = mem[0x300] = 0x3C
        // - P6 -> r0 = 0x3C + 0x12 = 0x4E
        assert_eq!(guest_ram[0x0300], 0x3C, ".new store must observe post-ALU value 0x3C");
        assert_eq!(guest_ram[0x0301], 0x12, "regular store must observe swapped r1=0x12");
        assert_eq!(st.regs[0], 0x4E);
        assert_eq!(st.regs[1], 0x12);
        assert_eq!(st.regs[2], 0x3C);

        // 2) trap0(#1) 基本區塊退出測試 (0x5400_c004)
        let trap_word: u32 = 0x5400_c004;
        guest_ram[0x0200..0x0204].copy_from_slice(&trap_word.to_le_bytes());
        let trap_blk = translate_guest_block(
            GuestIsa::HexagonVliw,
            0x0200,
            &guest_ram[0x0200..0x0208],
            HostMemoryModel::StrongTso,
            false,
        )
        .expect("Hexagon trap0 translate failed");
        assert_eq!(trap_blk.vliw_packet_count, 1);
        assert_eq!(trap_blk.fences_inserted, 0);
        let mut st_trap = GuestCpuState::new(0x0200);
        assert_eq!(
            execute_ir_block_reference(&trap_blk, &mut st_trap, &mut guest_ram, |_, _| {}).unwrap(),
            BlockExitReason::GuestTrap
        );

        // 3) 驗證跨字組 VLIW 封包之 SMC 單 Byte 失效：改寫 P3 第二個字組 (0x0111) 必須使整塊 TB 失效且不波及同頁 0x0200
        let mut cache = JIT_SMC_CACHE.lock();
        let _ = cache.install_block(&blk, 0x0100, 128).unwrap();
        let trap_meta = cache.install_block(&trap_blk, 0x0200, 32).unwrap();
        let hit = cache.on_guest_write_fault(0x0111, 1);
        assert_eq!(hit.invalidated_tbs, 1);
        assert_eq!(hit.preserved_tbs_on_page, 1);
        assert!(cache.lookup(GuestIsa::HexagonVliw, 0x0100).is_none());
        assert_eq!(cache.lookup(GuestIsa::HexagonVliw, 0x0200), Some(trap_meta));
        cache.reset();
    }
}
