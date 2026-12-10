// kernel/core/src/usermode.rs
// 100% 零 unsafe：繼承自 kernel/core 頂層 #![forbid(unsafe_code)]

use crate::cspace::{CapObject, CapRights};
use crate::sched::{PersonalityKind, ThreadArchState, ThreadState};
use crate::syscall::{KernelRuntime, SyscallFrame, SyscallId};
use crate::vmm::{
    FrameAllocator, MapPerms, PageGranule, PageTableWalker, Vmar, VmarFlags, VmoTable, VmmError,
    PAGE_4K,
};
use abi::TrapReason;
use kernel_hal::sync::SpinLock;
use kernel_hal::{ArchHal, PhysAddr, UserRunOutcome, UserSyscallAction};

pub const USER_SPACE_BASE: u64 = 0x0000_0000_0000_0000;
pub const USER_SPACE_SIZE: u64 = 0x0000_0000_0200_0000;
pub const USER_PROG_A_VADDR: u64 = 0x0000_0000_0040_0000;
pub const USER_PROG_B_VADDR: u64 = 0x0000_0000_0040_1000;
pub const USER_STACK_VADDR: u64 = 0x0000_0000_0080_0000;
pub const USER_STACK_TOP: u64 = USER_STACK_VADDR + PAGE_4K;
pub const SUPERVISOR_ONLY_VADDR: u64 = 0x0000_0000_00C0_0000;
pub const ROGUE_FAULT_TARGET: u64 = SUPERVISOR_ONLY_VADDR + 0x42;

static USER_RUNTIME: SpinLock<KernelRuntime> = SpinLock::new(KernelRuntime::new());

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

fn write_words_le(dst: &mut [u8], words: &[u32]) {
    dst.fill(0);
    for (i, &w) in words.iter().enumerate() {
        let off = i * 4;
        if off + 4 <= dst.len() {
            dst[off..off + 4].copy_from_slice(&w.to_le_bytes());
        }
    }
}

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
            _ => {}
        }
    })?;
    H::with_phys_frame_mut(code_b_paddr, 12, |buf| {
        buf.fill(0);
        match arch_id {
            1 => buf[..X86_64_PROG_B.len()].copy_from_slice(X86_64_PROG_B),
            2 => write_words_le(buf, AARCH64_PROG_B_WORDS),
            3 => write_words_le(buf, RISCV64_PROG_B_WORDS),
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
    H::with_phys_frame_mut(user_root, 12, |buf| buf.fill(0))?;

    if H::clone_kernel_upper_half_needed() {
        let kernel_root = H::current_kernel_pt_root();
        if kernel_root != 0 {
            let mut upper_half = [0u8; 2048];
            H::with_phys_frame_mut(kernel_root, 12, |kbuf| {
                upper_half.copy_from_slice(&kbuf[2048..4096]);
            })?;
            H::with_phys_frame_mut(user_root, 12, |ubuf| {
                ubuf[2048..4096].copy_from_slice(&upper_half);
            })?;
        }
    }
    Ok(user_root)
}

/// 由 HAL 硬體系統呼叫入口直接觸發之純安全派發函式
fn hardware_syscall_bridge<H: ArchHal>(nr: u64, args: [u64; 6]) -> UserSyscallAction {
    let mut rt = USER_RUNTIME.lock();
    let before_tid = rt.sched.current_tid();
    let is_exit = matches!(SyscallId::from_raw(nr), Some(SyscallId::ThreadExit));
    let ret = rt.dispatch_syscall::<H>(SyscallFrame { nr, args });
    let after_tid = rt.sched.current_tid();
    if is_exit {
        UserSyscallAction::Exit(args[0] as i64)
    } else if after_tid != before_tid || ret == crate::syscall::E_BLOCKED {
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
pub fn run_step5_usermode_self_test<H: ArchHal, A: FrameAllocator>(
    alloc: &mut A,
) -> Result<Step5UserReport, &'static str> {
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
        let mut rt = USER_RUNTIME.lock();
        *rt = KernelRuntime::new();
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
        let rt = USER_RUNTIME.lock();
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
        let mut rt = USER_RUNTIME.lock();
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
            USER_RUNTIME.lock().sched.exit_current(-14);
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
    fn verify_step6b_user_context_fault_resume() {
        let mut alloc = BumpAlloc(0x0090_0000);
        let pt_root = create_isolated_user_pt::<MockHal, _>(&mut alloc).unwrap();

        {
            let mut rt = USER_RUNTIME.lock();
            *rt = KernelRuntime::new();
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
