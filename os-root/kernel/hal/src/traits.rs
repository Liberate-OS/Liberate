// kernel/hal/src/traits.rs
use abi::{CapPtr, PageGranularityMask, TeeInvocation, ThreadArchConfig, TrapEvent};

pub type PhysAddr = u64;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum PhysRegionKind {
    Usable,
    BootloaderReclaimable,
    KernelAndModules,
    Framebuffer,
    AcpiReclaimable,
    Reserved,
}

#[derive(Copy, Clone, Debug)]
pub struct PhysMemRegion {
    pub base: PhysAddr,
    pub len: u64,
    pub kind: PhysRegionKind,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum PhysAccessStrategy {
    LinearHhdm { base_offset: usize },
    ScopedFixmap { slots_per_cpu: u8 },
}

/// 引導層傳入嘅 Framebuffer 顯示參數（供螢幕文字主控台與日後 Recovery GUI 使用）
#[derive(Copy, Clone, Debug)]
pub struct FramebufferInfo {
    pub phys_addr: PhysAddr,
    pub width: u32,
    pub height: u32,
    pub pitch: u32,
    pub bpp: u16,
}

#[derive(Copy, Clone, Debug)]
pub struct BootHandOff<'a> {
    pub phys_strategy: PhysAccessStrategy,
    pub memory_map: &'a [PhysMemRegion],
    pub framebuffer: Option<FramebufferInfo>,
    pub acpi_rsdp_phys: Option<PhysAddr>,
    pub dtb_phys: Option<PhysAddr>,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum IommuStatus {
    LockedDownStrict,
    DeferredToBusScan,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum HalError {
    UnsupportedFeature,
    InvalidAlignment,
    SecurityViolation,
    HardwareFault,
}

/// 微核心唯一硬體抽象契約
pub trait ArchHal {
    fn arch_name() -> &'static str;
    fn early_init();
    fn debug_write_str(s: &str);

    /// 綁定 Framebuffer 螢幕文字輸出（支援 HHDM 映射；無 Framebuffer 時自動退化為純序列埠）
    fn init_fb_console(fb: Option<FramebufferInfo>, hhdm_offset: usize);

    /// 接管架構原生中斷/異常向量表（x86_64 GDT+TSS+IDT / ARM64 VBAR_EL1 / RISC-V stvec）
    fn init_trap_handling();

    /// 觸發一條非破壞性硬體斷點（供啟動自檢驗證 Trap 入口與返回管線）
    fn trigger_test_breakpoint();

    /// 推進指令指標跳過已處理嘅 Trap 指令（x86 依 instruction_len、ARM64 +4、RISC-V 2/4 bytes）
    fn advance_ip_past_trap(event: &mut TrapEvent);

    fn init_phys_access(strategy: PhysAccessStrategy) -> Result<(), HalError>;

    fn with_phys_frame_mut<R, F>(paddr: PhysAddr, page_shift: u8, f: F) -> Result<R, HalError>
    where
        F: FnOnce(&mut [u8]) -> R;

    fn iommu_lockdown_early(handoff: &BootHandOff<'_>) -> Result<IommuStatus, HalError>;
    fn supported_page_granularities() -> PageGranularityMask;
    fn map_secret_page(vaddr: CapPtr, paddr: PhysAddr, page_shift: u8) -> Result<(), HalError>;

    fn unmap_and_zeroize_secret(
        vaddr: CapPtr,
        paddr: PhysAddr,
        page_shift: u8,
    ) -> Result<(), HalError>;

    fn sync_icache_range(start: CapPtr, len: usize);
    fn apply_thread_arch_config(cfg: &ThreadArchConfig) -> Result<bool, HalError>;
    fn scrub_crypto_registers();
    fn tee_invoke(req: &TeeInvocation) -> Result<u64, HalError>;
    /// 讀取當前核心頁表根實體位址（x86_64 CR3 / AArch64 TTBR1_EL1 / RISC-V satp）
    fn current_kernel_pt_root() -> PhysAddr;
    /// 探測當前硬體分頁模式（含 AArch64 MAIR_EL1 Device-nGnRnE 屬性索引）
    fn mmu_mode() -> ArchMmuMode;
    /// 刷新單一虛擬頁之 TLB 項目並執行必要記憶體/指令同步屏障
    fn tlb_flush_page(vaddr: u64);
    /// 註冊經 VMM 以 Device-nGnRnE 映射完成之 PL011 MMIO 虛擬位址（其他架構為 no-op）
    fn register_pl011_vaddr(_vaddr: u64) {}
    /// 透過兩個別名虛擬位址驗證硬體 MMU Aliasing（寫入 vaddr_write 並從 vaddr_read 讀回）
    fn probe_alias_u64(vaddr_write: u64, vaddr_read: u64, pattern: u64) -> u64;
    /// 全核心指令快取同步（供 IR JIT 系統呼叫使用）
    fn sync_icache_all() {}
    /// 回報計時器與中斷控制器所需之實體 MMIO 頁（x86_64 LAPIC / AArch64 GIC）
    fn timer_mmio_spec() -> TimerMmioSpec {
        TimerMmioSpec {
            phys_addrs: [0; 4],
            count: 0,
        }
    }
    /// 回傳當前啟用之硬體計時器後端名稱
    fn timer_backend_name() -> &'static str {
        "none"
    }
    /// 註冊計時器中斷發生時由 HAL 呼叫之純安全 Rust 回呼
    fn register_timer_hook(_hook: fn()) {}
    /// 接收 VMM 映射完成之 MMIO 虛擬位址並以指定頻率 (Hz) 啟動週期計時器
    fn timer_init(_mmio_vaddrs: &[u64], _hz: u32) -> Result<(), HalError> {
        Err(HalError::UnsupportedFeature)
    }
    /// 停止硬體計時器並屏蔽其來源
    fn timer_stop() {}
    /// 開啟當前 CPU 核心外部中斷 (x86_64 sti / AArch64 daifclr #2 / RISC-V sstatus.SIE)
    fn enable_irq() {}
    /// 關閉當前 CPU 核心外部中斷
    fn disable_irq() {}
    /// 讀取單調遞增硬體計數器（AArch64 CNTVCT_EL0 / RISC-V time）；不支援則回傳 0
    fn monotonic_ticks() -> u64 { 0 }
    /// 回報單調計數器頻率 (Hz)；若回傳 0 則退回迴圈上限計數
    fn monotonic_freq_hz() -> u64 { 0 }
    /// 回報最近一次由中斷控制器讀取之 INTID（供診斷用）
    fn last_timer_irq_id() -> u32 { 0xFFFF }
    /// 取得停表前之硬體計時器與中斷控制器即時快照
    fn timer_debug_snapshot() -> [u64; 6] { [0; 6] }
    /// 回傳目標架構機器碼識別碼 (1=x86_64, 2=aarch64, 3=riscv64, 0=mock)
    fn user_code_arch_id() -> u8 { 0 }
    /// 建立獨立使用者頁表時是否需要複製高半部核心根項目 (x86_64 CR3 與 RISC-V satp 為 true，AArch64 TTBR0 為 false)
    fn clone_kernel_upper_half_needed() -> bool { false }
    /// 針對剛寫入機器碼之實體頁執行 D-Cache Clean 至 PoU 並刷新 I-Cache（關鍵支援 Apple Silicon HVF）
    fn sync_user_code_frame(_paddr: PhysAddr) {}
    /// 註冊由硬體系統呼叫入口 (int 0x80 / svc #0 / ecall) 觸發之純安全核心派發回呼
    fn register_syscall_hook(_hook: fn(u64, [u64; 6]) -> UserSyscallAction) {}
    /// 切換至獨立使用者頁表並降權進入 Ring-3 / EL0 / U-Mode，直至 ThreadExit 或硬體保護異常返回核心
    /// 以完整 UserContext 切換至獨立使用者頁表並進入 Ring-3 / EL0 / U-Mode；返回時自動寫回最新暫存器快照
    fn run_user_context(
        _ctx: &mut UserContext,
        _user_pt_root: PhysAddr,
    ) -> Result<UserRunOutcome, HalError> {
        Err(HalError::UnsupportedFeature)
    }
    /// 向下相容單次入口：建立全新 UserContext 並委派予 run_user_context
    fn run_user_mode(
        user_pc: u64,
        user_sp: u64,
        user_pt_root: PhysAddr,
    ) -> Result<UserRunOutcome, HalError> {
        let mut ctx = UserContext::new_entry(user_pc, user_sp);
        Self::run_user_context(&mut ctx, user_pt_root)
    }
    fn wait_for_interrupt();

    /// 綁定跨架構硬體雙 TLS 暫存器與 UserContext：
    /// - x86_64: FS=0/GS=0 + IA32_FS_BASE (native_tls) + GS_BASE (personality_tls)
    /// - AArch64: TPIDR_EL0 (native_tls) + TPIDRRO_EL0 & x18 (personality_tls)
    /// - RISC-V 64: tp/x4 (native_tls) + gp/x3 (personality_tls)
    fn bind_dual_tls_context(
        ctx: &mut UserContext,
        native_tls: u64,
        personality_tls: u64,
    ) {
        if Self::user_code_arch_id() == 0 {
            HAL_MOCK_NATIVE_TLS.store(native_tls, core::sync::atomic::Ordering::Release);
            HAL_MOCK_PERSONALITY_TLS.store(personality_tls, core::sync::atomic::Ordering::Release);
            ctx.gpr[18] = personality_tls;
            ctx.gpr[4] = native_tls;
            ctx.gpr[3] = personality_tls;
            return;
        }
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        {
            let _ = ctx;
            hal_apply_x64_fs_gs_msrs(native_tls, personality_tls);
        }
        #[cfg(all(target_arch = "aarch64", target_os = "none"))]
        {
            ctx.gpr[18] = personality_tls;
            unsafe {
                core::arch::asm!(
                    "msr tpidr_el0, {nat}",
                    "msr tpidrro_el0, {per}",
                    "isb",
                    nat = in(reg) native_tls,
                    per = in(reg) personality_tls,
                    options(nomem, nostack, preserves_flags)
                );
            }
        }
        #[cfg(all(target_arch = "riscv64", target_os = "none"))]
        {
            ctx.gpr[4] = native_tls;
            ctx.gpr[3] = personality_tls;
        }
    }

    /// 讀回當前硬體／UserContext 雙 TLS 暫存器基底 `(native_tls, personality_tls)`
    #[allow(unreachable_code)]
    fn read_dual_tls_context(ctx: &UserContext) -> (u64, u64) {
        let _ = ctx;
        if Self::user_code_arch_id() == 0 {
            return (
                HAL_MOCK_NATIVE_TLS.load(core::sync::atomic::Ordering::Acquire),
                HAL_MOCK_PERSONALITY_TLS.load(core::sync::atomic::Ordering::Acquire),
            );
        }
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        {
            let _ = ctx;
            return hal_read_x64_fs_gs_msrs();
        }
        #[cfg(all(target_arch = "aarch64", target_os = "none"))]
        {
            let _ = ctx;
            let (nat, per): (u64, u64);
            unsafe {
                core::arch::asm!(
                    "mrs {nat}, tpidr_el0",
                    "mrs {per}, tpidrro_el0",
                    nat = out(reg) nat,
                    per = out(reg) per,
                    options(nomem, nostack, preserves_flags)
                );
            }
            return (nat, per);
        }
        #[cfg(all(target_arch = "riscv64", target_os = "none"))]
        {
            return (ctx.gpr[4], ctx.gpr[3]);
        }
        (0, 0)
    }
}

#[allow(dead_code)]
static HAL_MOCK_NATIVE_TLS: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
#[allow(dead_code)]
static HAL_MOCK_PERSONALITY_TLS: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
#[inline]
fn hal_apply_x64_fs_gs_msrs(fs_base: u64, gs_base: u64) {
    let fs_clean = if (fs_base >> 47) == 0 { fs_base } else { 0 };
    let gs_clean = if (gs_base >> 47) == 0 { gs_base } else { 0 };
    let fs_lo = fs_clean as u32;
    let fs_hi = (fs_clean >> 32) as u32;
    let gs_lo = gs_clean as u32;
    let gs_hi = (gs_clean >> 32) as u32;
    unsafe {
        core::arch::asm!(
            "xor eax, eax",
            "mov fs, ax",
            "mov gs, ax",
            out("eax") _,
            options(nostack)
        );
        core::arch::asm!(
            "wrmsr",
            in("ecx") 0xC000_0100u32,
            in("eax") fs_lo,
            in("edx") fs_hi,
            options(nomem, nostack, preserves_flags)
        );
        core::arch::asm!(
            "wrmsr",
            in("ecx") 0xC000_0101u32,
            in("eax") gs_lo,
            in("edx") gs_hi,
            options(nomem, nostack, preserves_flags)
        );
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
#[inline]
fn hal_read_x64_fs_gs_msrs() -> (u64, u64) {
    let (fs_lo, fs_hi): (u32, u32);
    let (gs_lo, gs_hi): (u32, u32);
    unsafe {
        core::arch::asm!(
            "rdmsr",
            in("ecx") 0xC000_0100u32,
            out("eax") fs_lo,
            out("edx") fs_hi,
            options(nomem, nostack, preserves_flags)
        );
        core::arch::asm!(
            "rdmsr",
            in("ecx") 0xC000_0101u32,
            out("eax") gs_lo,
            out("edx") gs_hi,
            options(nomem, nostack, preserves_flags)
        );
    }
    (
        ((fs_hi as u64) << 32) | (fs_lo as u64),
        ((gs_hi as u64) << 32) | (gs_lo as u64),
    )
}



/// 跨架構硬體分頁模式描述（供 kernel/core 零 unsafe 頁表遍歷器使用）
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ArchMmuMode {
    /// x86_64 4 級 (PML4) 或 5 級 (PML5) 4KB 分頁
    X86_64 { levels: u8, nx_enabled: bool },
    /// AArch64 4KB 基礎粒度分頁（39-bit 3 級 / 48-bit 4 級，附帶執行期探測之 MAIR 槽位）
    Aarch64 {
        levels: u8,
        normal_attr_idx: u8,
        device_attr_idx: u8,
    },
    /// RISC-V 64 Sv39 (3 級) / Sv48 (4 級) / Sv57 (5 級)
    Riscv64 { levels: u8 },
}


/// 硬體計時器與中斷控制器所需映射之 MMIO 實體頁清單（由 kernel/core VMM 統一映射）
#[derive(Copy, Clone, Debug)]
pub struct TimerMmioSpec {
    pub phys_addrs: [PhysAddr; 4],
    pub count: usize,
}


/// 跨架構完整使用者態暫存器上下文（280 Bytes，支援阻塞排程切換與單 Byte 斷頁原指令重入）
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct UserContext {
    pub pc: u64,
    pub sp: u64,
    pub flags: u64,
    pub gpr: [u64; 32],
}

const _: () = assert!(core::mem::size_of::<UserContext>() == 280);

impl UserContext {
    pub const fn empty() -> Self {
        Self {
            pc: 0,
            sp: 0,
            flags: 0,
            gpr: [0; 32],
        }
    }

    pub const fn new_entry(pc: u64, sp: u64) -> Self {
        Self {
            pc,
            sp,
            flags: 0,
            gpr: [0; 32],
        }
    }
}

/// 使用者態系統呼叫攔截動作（由 kernel/core 純安全派發器回傳予 HAL Trap 層）
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum UserSyscallAction {
    /// 將回傳值寫入 rax / x0 / a0 並直接返回 User-Mode 繼續執行
    Resume(i64),
    /// 執行緒因 IPC 阻塞或主動 Yield 讓出 CPU：保存完整 UserContext 並返回核心排程器
    Yielded(i64),
    /// 使用者執行緒呼叫 ThreadExit，切回核心頁表並結束執行緒
    Exit(i64),
}

/// 單次進入 User-Mode 執行直至讓出、正常退出或觸發硬體斷頁之結果
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum UserRunOutcome {
    /// 經硬體系統呼叫 ThreadExit 正常結束
    Exited(i64),
    /// 因同步 IPC 阻塞或 Yield 已保存上下文並讓出 CPU
    Yielded,
    /// 使用者態觸發斷頁或保護異常（UserContext 已停留在原斷頁指令，可供 Pager 補頁後重入）
    Faulted {
        reason: abi::TrapReason,
        access: abi::FaultAccessKind,
        fault_vaddr: u64,
        ip: u64,
    },
}
