// kernel/core/src/jit_runtime.rs
// 100% 零 unsafe：繼承自 kernel/core 頂層 #![forbid(unsafe_code)]

use crate::crypto::zeroize_bytes;
use crate::jit_codegen::{
    pack_jit_exit_tag, prepare_jit_user_context, CompiledTbHandle, JitEpilogueKind, JitTargetArch,
    JIT_CODE_CACHE,
};
use crate::jit_ir::{
    translate_guest_block, GuestCpuState, GuestIsa, HostMemoryModel, IrOp,
    SmcFaultResolution, FLAG_CARRY, FLAG_NEG, FLAG_ZERO, JIT_SMC_CACHE, JIT_TEST_MUTEX,
};
use crate::syscall::{KernelRuntime, SyscallId, BOOT_TEST_MUTEX, E_NOSYS, KERNEL_RUNTIME};
use crate::usermode::{create_isolated_user_pt, USER_SPACE_BASE, USER_SPACE_SIZE};
use crate::vmm::{
    FrameAllocator, MapPerms, PageGranule, PageTableWalker, Vmar, VmarFlags, VmoId, VmoTable,
    PAGE_4K,
};
use abi::{FaultAccessKind, TrapReason};
use kernel_hal::{ArchHal, PhysAddr, UserContext, UserRunOutcome, UserSyscallAction};

pub const JIT_EXEC_RX_BASE: u64 = 0x0000_0000_0060_0000;
pub const JIT_STAGE_RW_VADDR: u64 = 0x0000_0000_0070_0000;
pub const JIT_USER_STACK_VADDR: u64 = 0x0000_0000_0080_0000;
pub const JIT_USER_STACK_TOP: u64 = JIT_USER_STACK_VADDR + PAGE_4K;
pub const JIT_CPU_STATE_VADDR: u64 = 0x0000_0000_0090_0000;
pub const JIT_GUEST_RAM_VADDR: u64 = 0x0000_0000_00A0_0000;

/// User-Mode JIT 區塊結束專用系統呼叫橋接器（零鎖競爭，直接帶回打包之 `(reason << 32) | next_pc`）
fn jit_syscall_bridge(nr: u64, args: [u64; 6]) -> UserSyscallAction {
    if nr == SyscallId::ThreadExit as u64 {
        let code = if args[2] == 0x4A49_5433 && args[1] <= 2 {
            ((args[1] << 32) | (args[0] & 0xFFFF_FFFF)) as i64
        } else {
            args[0] as i64
        };
        UserSyscallAction::Exit(code)
    } else {
        UserSyscallAction::Resume(E_NOSYS)
    }
}

fn hw_pte_is_user_rx_wx_safe<H: ArchHal>(raw_pte: u64) -> bool {
    match H::user_code_arch_id() {
        1 => {
            // x86_64: Present(0)=1, RW(1)=0, User(2)=1, NX(63)=0
            (raw_pte & 0b111) == 0b101 && (raw_pte & (1u64 << 63)) == 0
        }
        2 => {
            // AArch64 L3 Page: Valid(1:0)=0b11, AP[1]/EL0(6)=1, AP[2]/RO(7)=1, UXN(54)=0
            (raw_pte & 0b11) == 0b11
                && (raw_pte & (1u64 << 6)) != 0
                && (raw_pte & (1u64 << 7)) != 0
                && (raw_pte & (1u64 << 54)) == 0
        }
        3 | 6 | 15 => {
            // RISC-V Sv32/Sv39/Sv48 & Hexagon SwTLB: V(0)=1, W(2)=0, X(3)=1, U(4)=1
            (raw_pte & 1) != 0
                && (raw_pte & (1u64 << 2)) == 0
                && (raw_pte & (1u64 << 3)) != 0
                && (raw_pte & (1u64 << 4)) != 0
        }
        9 => {
            // LoongArch64: V(0)=1, W(8)=0, NX(62)=0, PLV[3:2]==3
            (raw_pte & 1) != 0
                && (raw_pte & (1u64 << 8)) == 0
                && (raw_pte & (1u64 << 62)) == 0
                && ((raw_pte >> 2) & 0b11) == 3
        }
        10 => {
            // s390x Format-0 PTE: I(0x400)=0 (valid) 且 P(0x200)=1 (read-only RX)
            (raw_pte & 0x400) == 0 && (raw_pte & 0x200) != 0
        }
        _ => raw_pte != 0,
    }
}

fn mock_update_zn(flags: &mut u64, val: u8) {
    *flags &= !(FLAG_ZERO | FLAG_NEG);
    if val == 0 {
        *flags |= FLAG_ZERO;
    }
    if (val & 0x80) != 0 {
        *flags |= FLAG_NEG;
    }
}

/// 僅供宿主機單元測試 (`MockHal`, `arch_id == 0`) 使用：真實查驗頁表 `W^X` 與 `WRITE` 權限位元並模擬斷頁重入
#[inline(never)]
fn mock_execute_jit_context<H: ArchHal>(
    ctx: &mut UserContext,
    user_pt_root: PhysAddr,
    tb: &CompiledTbHandle,
    host_model: HostMemoryModel,
    enforce_tso: bool,
    guest_snapshot: &[u8; 16],
) -> Result<UserRunOutcome, &'static str> {
    let mode = H::mmu_mode();

    // 1. 驗證執行視窗在頁表與 VMAR 中確實為 USER | READ | EXEC 且不含 WRITE
    let code_tr = PageTableWalker::translate::<H>(user_pt_root, mode, tb.exec_entry_vaddr)
        .map_err(|_| "mock translate jit exec_entry failed")?;
    let code_perms = KERNEL_RUNTIME
        .lock()
        .vmars[0]
        .vmar
        .query_perms(tb.exec_entry_vaddr)
        .ok_or("mock query jit exec_entry perms failed")?;
    if !hw_pte_is_user_rx_wx_safe::<H>(code_tr.raw_pte)
        || !code_perms.contains(MapPerms::USER)
        || !code_perms.contains(MapPerms::EXEC)
        || code_perms.contains(MapPerms::WRITE)
    {
        return Err("mock detected W^X violation on JIT exec page");
    }

    let state_tr = PageTableWalker::translate::<H>(user_pt_root, mode, JIT_CPU_STATE_VADDR)
        .map_err(|_| "mock translate state_vaddr failed")?;
    let mut state = H::with_phys_frame_mut(state_tr.paddr & !(PAGE_4K - 1), 12, |buf| {
        GuestCpuState::read_le_bytes(buf)
    })
    .map_err(|_| "mock read state_frame failed")?;

    let ir = translate_guest_block(
        tb.meta.isa,
        tb.meta.guest_start,
        guest_snapshot,
        host_model,
        enforce_tso,
    )
    .map_err(|_| "mock re-decode snapshot failed")?;

    let start_op = if ctx.pc > tb.exec_entry_vaddr {
        (((ctx.pc - tb.exec_entry_vaddr) / 4) - 1) as usize
    } else {
        0
    };

    for (rel_idx, &op) in ir.ops()[start_op..].iter().enumerate() {
        let op_idx = start_op + rel_idx;
        match op {
            IrOp::Nop => {}
            IrOp::LoadImm8 {
                dst,
                imm,
                update_zn,
            } => {
                state.regs[dst.idx()] = imm as u64;
                if update_zn {
                    mock_update_zn(&mut state.flags, imm);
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
                    mock_update_zn(&mut state.flags, v);
                }
            }
            IrOp::Add8 {
                dst,
                lhs,
                rhs,
                update_flags,
            } => {
                let sum = ((state.regs[lhs.idx()] & 0xFF) as u16)
                    + ((state.regs[rhs.idx()] & 0xFF) as u16);
                let res = (sum & 0xFF) as u8;
                state.regs[dst.idx()] = res as u64;
                if update_flags {
                    mock_update_zn(&mut state.flags, res);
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
                let sum = ((state.regs[src.idx()] & 0xFF) as u16) + (imm as u16);
                let res = (sum & 0xFF) as u8;
                state.regs[dst.idx()] = res as u64;
                if update_flags {
                    mock_update_zn(&mut state.flags, res);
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
                let (res, borrow) = ((state.regs[src.idx()] & 0xFF) as u8).overflowing_sub(imm);
                state.regs[dst.idx()] = res as u64;
                if update_flags {
                    mock_update_zn(&mut state.flags, res);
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
                    mock_update_zn(&mut state.flags, res);
                }
            }
            IrOp::LoadGuest8 {
                dst,
                guest_addr,
                update_zn,
            } => {
                let va = JIT_GUEST_RAM_VADDR + (guest_addr as u64);
                let tr = PageTableWalker::translate::<H>(user_pt_root, mode, va)
                    .map_err(|_| "mock guest load unmapped")?;
                let v = H::with_phys_frame_mut(tr.paddr & !(PAGE_4K - 1), 12, |ram| {
                    ram[(guest_addr as usize) & 0xFFF]
                })
                .map_err(|_| "mock guest load phys failed")?;
                state.regs[dst.idx()] = v as u64;
                if update_zn {
                    mock_update_zn(&mut state.flags, v);
                }
            }
            IrOp::LoadGuest8Indexed {
                dst,
                base_addr,
                index,
                update_zn,
            } => {
                let eff = base_addr.wrapping_add((state.regs[index.idx()] & 0xFF) as u32);
                let va = JIT_GUEST_RAM_VADDR + (eff as u64);
                let tr = PageTableWalker::translate::<H>(user_pt_root, mode, va)
                    .map_err(|_| "mock guest indexed load unmapped")?;
                let v = H::with_phys_frame_mut(tr.paddr & !(PAGE_4K - 1), 12, |ram| {
                    ram[(eff as usize) & 0xFFF]
                })
                .map_err(|_| "mock guest indexed load phys failed")?;
                state.regs[dst.idx()] = v as u64;
                if update_zn {
                    mock_update_zn(&mut state.flags, v);
                }
            }
            IrOp::StoreGuest8 { src, guest_addr } => {
                let va = JIT_GUEST_RAM_VADDR + (guest_addr as u64);
                let tr = PageTableWalker::translate::<H>(user_pt_root, mode, va)
                    .map_err(|_| "mock guest store unmapped")?;
                let store_perms = KERNEL_RUNTIME
                    .lock()
                    .vmars[0]
                    .vmar
                    .query_perms(va)
                    .ok_or("mock guest store vmar unmapped")?;
                // 若頁表未開 WRITE 位元，精準模擬硬體 MMU 寫入斷頁並停在當前指令！
                if !store_perms.contains(MapPerms::WRITE) {
                    ctx.pc = tb.exec_entry_vaddr + (((op_idx + 1) * 4) as u64);
                    H::with_phys_frame_mut(state_tr.paddr & !(PAGE_4K - 1), 12, |buf| {
                        state.write_le_bytes(buf);
                    })
                    .map_err(|_| "mock save state on fault failed")?;
                    return Ok(UserRunOutcome::Faulted {
                        reason: TrapReason::PageFault,
                        access: FaultAccessKind::Write,
                        fault_vaddr: va,
                        ip: ctx.pc,
                    });
                }
                let val = (state.regs[src.idx()] & 0xFF) as u8;
                H::with_phys_frame_mut(tr.paddr & !(PAGE_4K - 1), 12, |ram| {
                    ram[(guest_addr as usize) & 0xFFF] = val;
                })
                .map_err(|_| "mock guest store phys failed")?;
            }
            IrOp::Fence { .. } => {
                state.fences_executed = state.fences_executed.wrapping_add(1);
            }
            IrOp::ExitBlock { next_pc, reason } => {
                state.retired_ops = state.retired_ops.wrapping_add(ir.op_count as u64);
                state.pc = next_pc;
                H::with_phys_frame_mut(state_tr.paddr & !(PAGE_4K - 1), 12, |buf| {
                    state.write_le_bytes(buf);
                })
                .map_err(|_| "mock save state on exit failed")?;
                let tag = pack_jit_exit_tag(reason, next_pc);
                return match jit_syscall_bridge(2, [tag, 0, 0, 0, 0, 0]) {
                    UserSyscallAction::Exit(code) => Ok(UserRunOutcome::Exited(code)),
                    _ => Err("unexpected jit_syscall_bridge action"),
                };
            }
        }
    }
    Err("mock ir block missing ExitBlock")
}

fn remap_guest_ram_perms<H: ArchHal, A: FrameAllocator>(
    vmos: &VmoTable,
    vmar: &mut Vmar,
    guest_ram_vmo: VmoId,
    user_pt_root: PhysAddr,
    writable: bool,
    alloc: &mut A,
) -> Result<(), &'static str> {
    let mode = H::mmu_mode();
    vmar.unmap::<H>(JIT_GUEST_RAM_VADDR, user_pt_root, mode)
        .map_err(|_| "unmap guest_ram for perm change failed")?;
    let mut perms = MapPerms::USER.union(MapPerms::READ);
    if writable {
        perms = perms.union(MapPerms::WRITE);
    }
    vmar.map_vmo::<H, A>(
        vmos,
        guest_ram_vmo,
        0,
        JIT_GUEST_RAM_VADDR,
        PAGE_4K,
        PageGranule::Page4K,
        perms,
        user_pt_root,
        mode,
        alloc,
    )
    .map_err(|_| "remap guest_ram perms failed")
}

#[allow(clippy::too_many_arguments)]
fn run_tb_with_smc_trap_recovery<H: ArchHal, A: FrameAllocator>(
    tb: &CompiledTbHandle,
    target_arch: JitTargetArch,
    enforce_tso: bool,
    user_pt_root: PhysAddr,
    guest_ram_frame: PhysAddr,
    guest_ram_vmo: VmoId,
    state_frame: PhysAddr,
    alloc: &mut A,
) -> Result<(GuestCpuState, Option<SmcFaultResolution>), &'static str> {
    let arch_id = H::user_code_arch_id();
    let mut guest_snap = [0u8; 16];
    let g_off = tb.meta.guest_start as usize;
    H::with_phys_frame_mut(guest_ram_frame, 12, |ram| {
        let end = (g_off + 16).min(ram.len());
        let len = end.saturating_sub(g_off);
        guest_snap[..len].copy_from_slice(&ram[g_off..end]);
    })
    .map_err(|_| "snapshot guest code slice failed")?;

    let mut ctx = prepare_jit_user_context(
        arch_id,
        tb.exec_entry_vaddr,
        JIT_USER_STACK_TOP,
        JIT_CPU_STATE_VADDR,
        JIT_GUEST_RAM_VADDR,
    );

    let first_outcome = if arch_id != 0 {
        H::run_user_context(&mut ctx, user_pt_root).map_err(|_| "hal run_user_context failed")?
    } else {
        mock_execute_jit_context::<H>(
            &mut ctx,
            user_pt_root,
            tb,
            target_arch.memory_model(),
            enforce_tso,
            &guest_snap,
        )?
    };

    let mut observed_fault: Option<SmcFaultResolution> = None;

    let exit_tag = match first_outcome {
        UserRunOutcome::Exited(code) => code as u64,
        UserRunOutcome::Faulted {
            reason: TrapReason::PageFault,
            access: FaultAccessKind::Write,
            fault_vaddr,
            ..
        } => {
            if !(JIT_GUEST_RAM_VADDR..JIT_GUEST_RAM_VADDR + PAGE_4K).contains(&fault_vaddr) {
                return Err("write fault outside watched guest RAM page");
            }
            let guest_fault_byte = fault_vaddr - JIT_GUEST_RAM_VADDR;
            let smc_res = JIT_SMC_CACHE.lock().on_guest_write_fault(guest_fault_byte, 1);
            observed_fault = Some(smc_res);

            // 短暫開放寫入權限讓原斷頁 Store 指令重入完成單次寫入
            {
                let mut rt = KERNEL_RUNTIME.lock();
                let KernelRuntime {
                    ref vmos,
                    ref mut vmars,
                    ..
                } = *rt;
                remap_guest_ram_perms::<H, A>(
                    vmos,
                    &mut vmars[0].vmar,
                    guest_ram_vmo,
                    user_pt_root,
                    true,
                    alloc,
                )?;
            }

            let resumed = if arch_id != 0 {
                H::run_user_context(&mut ctx, user_pt_root)
                    .map_err(|_| "hal resume after SMC fault failed")?
            } else {
                mock_execute_jit_context::<H>(
                    &mut ctx,
                    user_pt_root,
                    tb,
                    target_arch.memory_model(),
                    enforce_tso,
                    &guest_snap,
                )?
            };

            // 寫入完成返回核心後，立即將監控客體頁鎖回 USER | READ 唯讀保護狀態
            {
                let mut rt = KERNEL_RUNTIME.lock();
                let KernelRuntime {
                    ref vmos,
                    ref mut vmars,
                    ..
                } = *rt;
                remap_guest_ram_perms::<H, A>(
                    vmos,
                    &mut vmars[0].vmar,
                    guest_ram_vmo,
                    user_pt_root,
                    false,
                    alloc,
                )?;
            }

            match resumed {
                UserRunOutcome::Exited(code) => code as u64,
                _ => return Err("resumed JIT TB did not exit cleanly after SMC store"),
            }
        }
        _ => return Err("unexpected UserRunOutcome during JIT execution"),
    };

    zeroize_bytes(&mut guest_snap);

    let exit_reason_raw = (exit_tag >> 32) as u32;
    let exit_next_pc = exit_tag & 0xFFFF_FFFF;
    if exit_reason_raw != 1 || exit_next_pc != tb.meta.guest_end {
        return Err("JIT TB exit tag (GuestReturn / next_pc) mismatch");
    }

    let cpu_state = H::with_phys_frame_mut(state_frame, 12, |buf| GuestCpuState::read_le_bytes(buf))
        .map_err(|_| "read updated GuestCpuState failed")?;
    if cpu_state.pc != tb.meta.guest_end {
        return Err("GuestCpuState.pc did not match TB guest_end");
    }

    Ok((cpu_state, observed_fault))
}

#[derive(Copy, Clone, Debug)]
pub struct Step8JitSmcReport {
    pub backend_arch: &'static str,
    pub pre_smc_val: u8,
    pub post_smc_val: u8,
    pub x86_tso_val: u8,
    pub fences_executed: u64,
    pub smc_fault_byte: u64,
    pub smc_invalidated: usize,
    pub smc_preserved_on_page: usize,
    pub false_sharing_spared: u64,
    pub recompiled_epoch: u32,
}

/// 第 8C 步開機實機驗證：三大架構 User-Mode 原生 JIT 執行、W^X 雙視窗封裝、單 Byte SMC 斷頁精準重編譯與弱記憶體屏障
#[inline(never)]
pub fn run_step8c_jit_smc_boot_test<H: ArchHal, A: FrameAllocator>(
    alloc: &mut A,
) -> Result<Step8JitSmcReport, &'static str> {
    let _boot_guard = BOOT_TEST_MUTEX.lock();
    let _jit_guard = JIT_TEST_MUTEX.lock();

    if H::user_code_arch_id() != 0 && JitTargetArch::from_hal::<H>().is_none() {
        return Err("native JIT codegen backend pending for this arch");
    }
    let target_arch = JitTargetArch::from_hal::<H>().unwrap_or(JitTargetArch::Aarch64);
    let user_pt_root =
        create_isolated_user_pt::<H, A>(alloc).map_err(|_| "alloc jit user_pt_root failed")?;
    let stack_frame = alloc.alloc_frame_4k().ok_or("alloc jit stack_frame failed")?;
    let state_frame = alloc.alloc_frame_4k().ok_or("alloc jit state_frame failed")?;
    let guest_ram_frame = alloc
        .alloc_frame_4k()
        .ok_or("alloc jit guest_ram_frame failed")?;

    H::with_phys_frame_mut(stack_frame, 12, |b| b.fill(0)).map_err(|_| "zero jit stack")?;
    H::with_phys_frame_mut(state_frame, 12, |b| {
        b.fill(0);
        GuestCpuState::new(0x0200).write_le_bytes(b);
    })
    .map_err(|_| "init GuestCpuState frame")?;

    // 於同一 4KB 客體頁 (0x0000..0x1000) 部署 4 段跨架構測試程式
    H::with_phys_frame_mut(guest_ram_frame, 12, |ram| {
        ram.fill(0);
        // 1) 6502 TB_TARGET @ [0x0200, 0x0205): LDA #$10; ADC #$05; RTS -> 初始回傳 0x15
        ram[0x0200..0x0205].copy_from_slice(&[0xA9, 0x10, 0x69, 0x05, 0x60]);
        // 2) 6502 TB_PATCHER @ [0x0220, 0x0226): LDA #$77; STA $0201; RTS -> 自修改寫入單 Byte 0x0201！
        ram[0x0220..0x0226].copy_from_slice(&[0xA9, 0x77, 0x8D, 0x01, 0x02, 0x60]);
        // 3) 6502 TB_NEIGHBOR @ [0x0240, 0x0247): LDA #$33; ADC #$0F; STA $80; RTS -> 同頁非代碼寫入 0x0080 (0x42)
        ram[0x0240..0x0247].copy_from_slice(&[0xA9, 0x33, 0x69, 0x0F, 0x85, 0x80, 0x60]);
        // 4) x86 Legacy TB_X86_TSO @ [0x0300, 0x030B): MOV AL,[0x0080]; ADD AL,0x18; XOR AL,0xF0; MOV [0x0081],AL; RET -> 0xAA
        ram[0x0300..0x030B].copy_from_slice(&[
            0xA0, 0x80, 0x00, 0x04, 0x18, 0x34, 0xF0, 0xA2, 0x81, 0x00, 0xC3,
        ]);
    })
    .map_err(|_| "populate guest_ram_frame")?;

    JIT_SMC_CACHE.lock().reset();
    JIT_CODE_CACHE.lock().reset();

    let (guest_ram_vmo, tb_target_v1, tb_patcher, tb_neighbor) = {
        let mut rt = KERNEL_RUNTIME.lock();
        rt.reset();
        let KernelRuntime {
            ref mut vmos,
            ref mut vmars,
            ..
        } = *rt;
        let vmar = &mut vmars[0].vmar;
        vmar.reset(USER_SPACE_BASE, USER_SPACE_SIZE, VmarFlags::NONE);

        let mut code_cache = JIT_CODE_CACHE.lock();
        code_cache
            .init_wx_arena::<H, A>(
                target_arch,
                vmos,
                vmar,
                user_pt_root,
                JIT_EXEC_RX_BASE,
                JIT_STAGE_RW_VADDR,
                1,
                alloc,
            )
            .map_err(|_| "init_wx_arena failed in step8c")?;

        let vmo_stack = vmos
            .create_from_frames(&[stack_frame])
            .map_err(|_| "vmo jit stack")?;
        let vmo_state = vmos
            .create_from_frames(&[state_frame])
            .map_err(|_| "vmo jit state")?;
        let vmo_gram = vmos
            .create_from_frames(&[guest_ram_frame])
            .map_err(|_| "vmo jit guest_ram")?;

        let mode = H::mmu_mode();
        let user_rw = MapPerms::USER.union(MapPerms::READ).union(MapPerms::WRITE);
        let user_ro = MapPerms::USER.union(MapPerms::READ); // W^X 客體代碼頁寫入保護！

        vmar.map_vmo::<H, A>(
            vmos,
            vmo_stack,
            0,
            JIT_USER_STACK_VADDR,
            PAGE_4K,
            PageGranule::Page4K,
            user_rw,
            user_pt_root,
            mode,
            alloc,
        )
        .map_err(|_| "map jit user stack")?;
        vmar.map_vmo::<H, A>(
            vmos,
            vmo_state,
            0,
            JIT_CPU_STATE_VADDR,
            PAGE_4K,
            PageGranule::Page4K,
            user_rw,
            user_pt_root,
            mode,
            alloc,
        )
        .map_err(|_| "map jit cpu state")?;
        vmar.map_vmo::<H, A>(
            vmos,
            vmo_gram,
            0,
            JIT_GUEST_RAM_VADDR,
            PAGE_4K,
            PageGranule::Page4K,
            user_ro,
            user_pt_root,
            mode,
            alloc,
        )
        .map_err(|_| "map jit guest_ram ro")?;

        let mut smc_cache = JIT_SMC_CACHE.lock();
        let mut slice_a = [0u8; 16];
        let mut slice_p = [0u8; 16];
        let mut slice_n = [0u8; 16];
        H::with_phys_frame_mut(guest_ram_frame, 12, |ram| {
            slice_a.copy_from_slice(&ram[0x0200..0x0210]);
            slice_p.copy_from_slice(&ram[0x0220..0x0230]);
            slice_n.copy_from_slice(&ram[0x0240..0x0250]);
        })
        .map_err(|_| "read initial 6502 slices")?;

        let h_target = code_cache
            .compile_guest_and_seal::<H, A>(
                GuestIsa::Mos6502,
                0x0200,
                &slice_a,
                false,
                JitEpilogueKind::SyscallExit,
                &mut smc_cache,
                vmos,
                vmar,
                user_pt_root,
                alloc,
            )
            .map_err(|_| "compile tb_target_v1 failed")?;
        let h_patcher = code_cache
            .compile_guest_and_seal::<H, A>(
                GuestIsa::Mos6502,
                0x0220,
                &slice_p,
                false,
                JitEpilogueKind::SyscallExit,
                &mut smc_cache,
                vmos,
                vmar,
                user_pt_root,
                alloc,
            )
            .map_err(|_| "compile tb_patcher failed")?;
        let h_neighbor = code_cache
            .compile_guest_and_seal::<H, A>(
                GuestIsa::Mos6502,
                0x0240,
                &slice_n,
                false,
                JitEpilogueKind::SyscallExit,
                &mut smc_cache,
                vmos,
                vmar,
                user_pt_root,
                alloc,
            )
            .map_err(|_| "compile tb_neighbor failed")?;

        // 確認臨時 RW 寫入視窗已完全卸載，且執行視窗具備嚴格 W^X (RX, 無 W)
        if PageTableWalker::translate::<H>(user_pt_root, mode, JIT_STAGE_RW_VADDR).is_ok() {
            return Err("staging RW window leaked into user_pt_root");
        }
        let rx_tr = PageTableWalker::translate::<H>(user_pt_root, mode, JIT_EXEC_RX_BASE)
            .map_err(|_| "translate JIT_EXEC_RX_BASE failed")?;
        let rx_perms = vmar
            .query_perms(JIT_EXEC_RX_BASE)
            .ok_or("JIT_EXEC_RX_BASE missing from VMAR")?;
        if !hw_pte_is_user_rx_wx_safe::<H>(rx_tr.raw_pte)
            || rx_perms.contains(MapPerms::WRITE)
            || !rx_perms.contains(MapPerms::EXEC)
        {
            return Err("JIT_EXEC_RX_BASE violated W^X permissions");
        }

        (vmo_gram, h_target, h_patcher, h_neighbor)
    };

    H::register_syscall_hook(jit_syscall_bridge);

    let res = (|| -> Result<Step8JitSmcReport, &'static str> {
        // 階段 1：降權執行 TB_TARGET v1 (0x0200) -> 0 斷頁，回傳 0x10 + 0x05 = 0x15
        let (st1, flt1) = run_tb_with_smc_trap_recovery::<H, A>(
            &tb_target_v1,
            target_arch,
            false,
            user_pt_root,
            guest_ram_frame,
            guest_ram_vmo,
            state_frame,
            alloc,
        )?;
        if flt1.is_some() || (st1.regs[0] as u8) != 0x15 {
            return Err("stage 1 TB_TARGET v1 result mismatch");
        }
        let pre_smc_val = st1.regs[0] as u8;

        // 階段 2：降權執行同頁 TB_NEIGHBOR (0x0240) -> STA $80 觸發 0x0080 斷頁，但 0 個 TB 重疊（零誤殺！）
        let (st2, flt2) = run_tb_with_smc_trap_recovery::<H, A>(
            &tb_neighbor,
            target_arch,
            false,
            user_pt_root,
            guest_ram_frame,
            guest_ram_vmo,
            state_frame,
            alloc,
        )?;
        let fs_hit = flt2.ok_or("stage 2 STA $80 did not trigger watched page fault")?;
        if fs_hit.fault_guest_addr != 0x0080
            || fs_hit.invalidated_tbs != 0
            || fs_hit.preserved_tbs_on_page != 3
            || (st2.regs[0] as u8) != 0x42
        {
            return Err("stage 2 false-sharing write protection mismatch");
        }

        // 階段 3：降權執行 TB_PATCHER (0x0220) -> STA $0201 精準命中單 Byte 0x0201，僅失效 TB_TARGET (Inv=1, Kept=2)！
        let (_st3, flt3) = run_tb_with_smc_trap_recovery::<H, A>(
            &tb_patcher,
            target_arch,
            false,
            user_pt_root,
            guest_ram_frame,
            guest_ram_vmo,
            state_frame,
            alloc,
        )?;
        let smc_hit = flt3.ok_or("stage 3 STA $0201 did not trigger SMC page fault")?;
        if smc_hit.fault_guest_addr != 0x0201
            || smc_hit.invalidated_tbs != 1
            || smc_hit.preserved_tbs_on_page != 2
        {
            return Err("stage 3 byte-exact SMC invalidation count mismatch");
        }

        // 驗證快取狀態與實體 RAM：0x0200 已失效、同頁 0x0240 仍有效，且實體 RAM[0x0201] 已由 User-Mode 寫為 0x77
        {
            let smc = JIT_SMC_CACHE.lock();
            if smc.lookup(GuestIsa::Mos6502, 0x0200).is_some() {
                return Err("TB_TARGET 0x0200 remained cached after SMC write to 0x0201");
            }
            if smc.lookup(GuestIsa::Mos6502, 0x0240).is_none() {
                return Err("neighbor TB 0x0240 on same page was falsely invalidated");
            }
        }
        let patched_imm = H::with_phys_frame_mut(guest_ram_frame, 12, |ram| ram[0x0201])
            .map_err(|_| "inspect patched byte 0x0201 failed")?;
        if patched_imm != 0x77 {
            return Err("user-mode resumed store did not patch guest RAM[0x0201] to 0x77");
        }

        // 階段 4：重編譯修改後之 0x0200 -> 回收同一槽位 0 (0x0060_0000)、刷新 D/I-Cache，降權實測回傳新值 0x7C！
        let tb_target_v2 = {
            let mut rt = KERNEL_RUNTIME.lock();
            let KernelRuntime {
                ref vmos,
                ref mut vmars,
                ..
            } = *rt;
            let mut code_cache = JIT_CODE_CACHE.lock();
            let mut smc_cache = JIT_SMC_CACHE.lock();
            let mut slice_a2 = [0u8; 16];
            H::with_phys_frame_mut(guest_ram_frame, 12, |ram| {
                slice_a2.copy_from_slice(&ram[0x0200..0x0210]);
            })
            .map_err(|_| "read patched 0x0200 slice")?;

            code_cache
                .compile_guest_and_seal::<H, A>(
                    GuestIsa::Mos6502,
                    0x0200,
                    &slice_a2,
                    false,
                    JitEpilogueKind::SyscallExit,
                    &mut smc_cache,
                    vmos,
                    &mut vmars[0].vmar,
                    user_pt_root,
                    alloc,
                )
                .map_err(|_| "recompile tb_target_v2 failed")?
        };
        if tb_target_v2.exec_entry_vaddr != JIT_EXEC_RX_BASE || tb_target_v2.meta.tb_epoch != 2 {
            return Err("recompiled TB_TARGET v2 did not reuse slot 0 with epoch=2");
        }

        let (st4, flt4) = run_tb_with_smc_trap_recovery::<H, A>(
            &tb_target_v2,
            target_arch,
            false,
            user_pt_root,
            guest_ram_frame,
            guest_ram_vmo,
            state_frame,
            alloc,
        )?;
        if flt4.is_some() || (st4.regs[0] as u8) != 0x7C {
            return Err("stage 4 recompiled TB_TARGET v2 I-Cache/execution result mismatch");
        }
        let post_smc_val = st4.regs[0] as u8;

        // 階段 5：編譯並降權執行 x86 Legacy TSO 區塊 (0x0300) -> 驗證跨架構記憶體屏障與共享記憶體讀取
        let tb_x86_tso = {
            let mut rt = KERNEL_RUNTIME.lock();
            let KernelRuntime {
                ref vmos,
                ref mut vmars,
                ..
            } = *rt;
            let mut code_cache = JIT_CODE_CACHE.lock();
            let mut smc_cache = JIT_SMC_CACHE.lock();
            let mut slice_x86 = [0u8; 16];
            H::with_phys_frame_mut(guest_ram_frame, 12, |ram| {
                slice_x86.copy_from_slice(&ram[0x0300..0x0310]);
            })
            .map_err(|_| "read x86 tso slice")?;

            code_cache
                .compile_guest_and_seal::<H, A>(
                    GuestIsa::X86Legacy,
                    0x0300,
                    &slice_x86,
                    true,
                    JitEpilogueKind::SyscallExit,
                    &mut smc_cache,
                    vmos,
                    &mut vmars[0].vmar,
                    user_pt_root,
                    alloc,
                )
                .map_err(|_| "compile tb_x86_tso failed")?
        };

        let (st5, flt5) = run_tb_with_smc_trap_recovery::<H, A>(
            &tb_x86_tso,
            target_arch,
            true,
            user_pt_root,
            guest_ram_frame,
            guest_ram_vmo,
            state_frame,
            alloc,
        )?;
        let fs_x86 = flt5.ok_or("stage 5 MOV [0x0081],AL did not trap on watched page")?;
        if fs_x86.invalidated_tbs != 0
            || fs_x86.preserved_tbs_on_page != 4
            || (st5.regs[0] as u8) != 0xAA
        {
            return Err("stage 5 x86 TSO execution or false-sharing preservation mismatch");
        }

        let expected_fences = match target_arch.memory_model() {
            HostMemoryModel::StrongTso => 0,
            HostMemoryModel::WeaklyOrdered => 2,
        };
        if st5.fences_executed != expected_fences {
            return Err("stage 5 hardware TSO fence execution count mismatch");
        }

        let false_sharing_spared = JIT_SMC_CACHE.lock().total_false_sharing_spared();

        Ok(Step8JitSmcReport {
            backend_arch: target_arch.name(),
            pre_smc_val,
            post_smc_val,
            x86_tso_val: st5.regs[0] as u8,
            fences_executed: st5.fences_executed,
            smc_fault_byte: smc_hit.fault_guest_addr,
            smc_invalidated: smc_hit.invalidated_tbs,
            smc_preserved_on_page: smc_hit.preserved_tbs_on_page,
            false_sharing_spared,
            recompiled_epoch: tb_target_v2.meta.tb_epoch,
        })
    })();

    JIT_CODE_CACHE.lock().reset();
    JIT_SMC_CACHE.lock().reset();
    KERNEL_RUNTIME.lock().reset();

    res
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
    fn verify_step8c_usermode_jit_wx_smc_byte_exact_recompile_end_to_end() {
        let mut alloc = BumpAlloc(0x00F0_0000);
        let rep = run_step8c_jit_smc_boot_test::<MockHal, _>(&mut alloc)
            .expect("Step 8C JIT+SMC user-mode end-to-end test failed");
        assert_eq!(rep.pre_smc_val, 0x15);
        assert_eq!(rep.post_smc_val, 0x7C);
        assert_eq!(rep.x86_tso_val, 0xAA);
        assert_eq!(rep.fences_executed, 2);
        assert_eq!(rep.smc_fault_byte, 0x0201);
        assert_eq!(rep.smc_invalidated, 1);
        assert_eq!(rep.smc_preserved_on_page, 2);
        assert_eq!(rep.false_sharing_spared, 2);
        assert_eq!(rep.recompiled_epoch, 2);
    }
}
