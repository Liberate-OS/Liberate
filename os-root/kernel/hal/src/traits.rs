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
    /// 硬體低位核心保留頁（例如 IBM Z `s390x` 物理 `0x0000..0x2000` Prefix/Low-Core 區、x86 BIOS IVT/BDA）
    LowCoreReserved,
    Reserved,
}

/// 跨架構開機載入器協定種類（解耦 Limine 與 FDT / Multiboot2 / OpenFirmware / IBM Z IPL）
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum BootProtocolKind {
    Limine,
    FdtDirect,
    Multiboot2,
    OpenFirmware,
    S390Ipl,
    MockTest,
}

impl BootProtocolKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Limine => "Limine",
            Self::FdtDirect => "FDT/Direct",
            Self::Multiboot2 => "Multiboot2",
            Self::OpenFirmware => "OpenFirmware",
            Self::S390Ipl => "s390-IPL",
            Self::MockTest => "MockTest",
        }
    }
}

/// 平台主 I/O 匯流排拓撲提示（供 VirtioTransport 自動選擇 PCI / FDT-MMIO / s390x-CCW）
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum BootIoBusHint {
    AutoProbe,
    PciModern,
    MmioFdt,
    S390ChannelCcw,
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
    pub phys_addr: u64,
    pub width: u32,
    pub height: u32,
    pub pitch: u32,
    pub bpp: u16,
    pub red_mask_size: u8,
    pub red_mask_shift: u8,
    pub green_mask_size: u8,
    pub green_mask_shift: u8,
    pub blue_mask_size: u8,
    pub blue_mask_shift: u8,
    pub firmware: abi::BootFirmwareKind,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum BootFontRoleHint {
    UiSansRegular,
    UiSansBold,
    MonoRegular,
    CjkSuperOtc,
}

#[derive(Copy, Clone, Debug)]
pub struct BootFontModule {
    pub role: BootFontRoleHint,
    pub bytes: &'static [u8],
}

/// 跨啟動協定 `.lbp` 預載套件模組（統一服務 Limine module、FDT initrd 及 s390x IPL ramdisk）
#[derive(Copy, Clone, Debug)]
pub struct BootPackageModule<'a> {
    pub name: &'a str,
    pub bytes: &'static [u8],
}

pub struct BootHandOff<'a> {
    pub protocol: BootProtocolKind,
    pub io_bus_hint: BootIoBusHint,
    pub phys_strategy: PhysAccessStrategy,
    pub memory_map: &'a [PhysMemRegion],
    pub framebuffer: Option<FramebufferInfo>,
    pub acpi_rsdp_phys: Option<PhysAddr>,
    pub dtb_phys: Option<PhysAddr>,
    pub font_modules: &'a [BootFontModule],
    pub package_modules: &'a [BootPackageModule<'a>],
}

/// 純安全低位實體頁保留切割器：將 `[0, lowcore_end)` 從任何 `Usable` 區段切離為 `LowCoreReserved`，
/// 防止 `s390x`（`0x0000..0x2000` 硬體 Prefix 區）或 FDT/Multiboot2 裸機誤將物理第 0 頁分配予一般頁框。
pub fn carve_lowcore_reserved(
    src: &[PhysMemRegion],
    lowcore_end: PhysAddr,
    out: &mut [PhysMemRegion],
) -> usize {
    let mut n = 0usize;
    for r in src {
        if r.len == 0 || n >= out.len() {
            continue;
        }
        let end = r.base.saturating_add(r.len);
        if r.kind == PhysRegionKind::Usable && r.base < lowcore_end {
            let cut = end.min(lowcore_end);
            out[n] = PhysMemRegion {
                base: r.base,
                len: cut - r.base,
                kind: PhysRegionKind::LowCoreReserved,
            };
            n += 1;
            if cut < end && n < out.len() {
                out[n] = PhysMemRegion {
                    base: cut,
                    len: end - cut,
                    kind: PhysRegionKind::Usable,
                };
                n += 1;
            }
        } else {
            out[n] = *r;
            n += 1;
        }
    }
    n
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
    fn set_user_preempt_enabled(_enabled: bool) {}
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
    /// IBM z/Architecture (s390x) 原生硬體 Storage Key 設定（預設 no-op）
    /// 0x80 = User (ACC=8, F=0), 0x08 = Supervisor Fetch-Protected (ACC=0, F=1)
    fn set_page_storage_key(_paddr: PhysAddr, _key: u8) {}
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
    /// 啟用硬體 Write-Combining 頁表屬性（x86_64 IA32_PAT PA1=0x01 WC；AArch64 MAIR_EL1 Attr2=0x44 Normal-NC）
    fn enable_write_combining_support() {
        if Self::user_code_arch_id() == 0 {
            HAL_MOCK_WC_ENABLED.store(true, core::sync::atomic::Ordering::Release);
            return;
        }
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        unsafe {
            let (lo, hi): (u32, u32);
            core::arch::asm!(
                "rdmsr",
                in("ecx") 0x277u32,
                out("eax") lo,
                out("edx") hi,
                options(nomem, nostack, preserves_flags)
            );
            // 僅將 PA1 (bits 15:8, 對應 PWT=1, PCD=0, PAT=0) 設為 0x01 (Write-Combining)
            let new_lo = (lo & !0xFF00u32) | 0x0100u32;
            core::arch::asm!(
                "wrmsr",
                in("ecx") 0x277u32,
                in("eax") new_lo,
                in("edx") hi,
                options(nomem, nostack, preserves_flags)
            );
        }
        #[cfg(all(target_arch = "aarch64", target_os = "none"))]
        unsafe {
            let mut mair: u64;
            core::arch::asm!("mrs {m}, mair_el1", m = out(reg) mair, options(nomem, nostack, preserves_flags));
            // Attr2 (bits 23:16) = 0x44 (Inner/Outer Normal Non-Cacheable = Write-Combining)
            mair = (mair & !(0xFFu64 << 16)) | (0x44u64 << 16);
            core::arch::asm!(
                "msr mair_el1, {m}",
                "isb",
                m = in(reg) mair,
                options(nomem, nostack, preserves_flags)
            );
        }
        #[cfg(all(target_arch = "riscv64", target_os = "none"))]
        {
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        }
    }

    /// 排空 CPU Write-Combining 寫入合併緩衝區，確保像素即時推送至顯存匯流排
    fn flush_write_combining_buffer() {
        if Self::user_code_arch_id() == 0 {
            core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
            return;
        }
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        unsafe {
            core::arch::asm!("sfence", options(nostack, preserves_flags));
        }
        #[cfg(all(target_arch = "aarch64", target_os = "none"))]
        unsafe {
            core::arch::asm!("dsb ishst", options(nostack, preserves_flags));
        }
        #[cfg(all(any(target_arch = "riscv64", target_arch = "riscv32"), target_os = "none"))]
        unsafe {
            core::arch::asm!("fence iorw, iorw", options(nostack, preserves_flags));
        }
        #[cfg(all(target_arch = "loongarch64", target_os = "none"))]
        unsafe {
            core::arch::asm!("dbar 0", options(nostack, preserves_flags));
        }
        #[cfg(all(target_arch = "hexagon", target_os = "none"))]
        {
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        }
    }

    /// 取得當前硬體高半核頁表根實體位址（x86_64 CR3 / AArch64 TTBR1_EL1 / RISC-V satp）
    #[allow(unreachable_code)]
    /// 讀取當前 CPU 硬體實際啟用之高半核分頁層數（動態適配 LA48/LA57、ARM64 T1SZ 與 RISC-V Sv39/Sv48/Sv57）
    #[allow(unreachable_code)]
    fn active_kernel_paging_levels() -> u8 {
        if Self::user_code_arch_id() == 0 {
            return 4;
        }
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        unsafe {
            let cr4: u64;
            core::arch::asm!("mov {c}, cr4", c = out(reg) cr4, options(nomem, nostack, preserves_flags));
            return if (cr4 & (1u64 << 12)) != 0 { 5 } else { 4 };
        }
        #[cfg(all(target_arch = "aarch64", target_os = "none"))]
        unsafe {
            let tcr: u64;
            core::arch::asm!("mrs {t}, tcr_el1", t = out(reg) tcr, options(nomem, nostack, preserves_flags));
            let t1sz = (tcr >> 16) & 0x3F;
            return if t1sz <= 16 { 4 } else { 3 };
        }
        #[cfg(all(target_arch = "riscv64", target_os = "none"))]
        unsafe {
            let satp: u64;
            core::arch::asm!("csrr {s}, satp", s = out(reg) satp, options(nomem, nostack, preserves_flags));
            return match satp >> 60 {
                10 => 5,
                9 => 4,
                _ => 3,
            };
        }
        #[cfg(all(any(target_arch = "riscv32", target_arch = "hexagon"), target_os = "none"))]
        {
            return 2;
        }
        #[cfg(all(target_arch = "loongarch64", target_os = "none"))]
        unsafe {
            let pwch: u64;
            core::arch::asm!("csrrd {p}, 0x1d", p = out(reg) pwch, options(nomem, nostack));
            return if ((pwch >> 6) & 0x3F) != 0 { 4 } else { 3 };
        }
        4
    }

    /// 原子切換高半核頁表根至新建立之可寫頁表（保留 ARM64 ASID/CnP 與 RISC-V Sv 模式位元）
    fn activate_kernel_high_pt_root(new_root: PhysAddr) {
        let _ = new_root;
        if Self::user_code_arch_id() == 0 {
            return;
        }
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        unsafe {
            let clean = new_root & 0x000F_FFFF_FFFF_F000;
            core::arch::asm!("mov cr3, {c}", c = in(reg) clean, options(nostack, preserves_flags));
        }
        #[cfg(all(target_arch = "aarch64", target_os = "none"))]
        unsafe {
            let old_ttbr1: u64;
            core::arch::asm!("mrs {t}, ttbr1_el1", t = out(reg) old_ttbr1, options(nomem, nostack, preserves_flags));
            let val = (old_ttbr1 & !0x0000_FFFF_FFFF_F000) | (new_root & 0x0000_FFFF_FFFF_F000);
            core::arch::asm!(
                "dsb ishst",
                "msr ttbr1_el1, {t}",
                "isb",
                "tlbi vmalle1is",
                "dsb ish",
                "isb",
                t = in(reg) val,
                options(nostack, preserves_flags)
            );
        }
        #[cfg(all(target_arch = "riscv64", target_os = "none"))]
        unsafe {
            let old_satp: u64;
            core::arch::asm!("csrr {s}, satp", s = out(reg) old_satp, options(nomem, nostack, preserves_flags));
            let val = (old_satp & 0xFFFF_0000_0000_0000) | ((new_root >> 12) & 0x0FFF_FFFF_FFFF);
            core::arch::asm!(
                "csrw satp, {s}",
                "sfence.vma zero, zero",
                s = in(reg) val,
                options(nostack, preserves_flags)
            );
        }
        #[cfg(all(target_arch = "riscv32", target_os = "none"))]
        unsafe {
            let val: u32 = (1u32 << 31) | (((new_root >> 12) as u32) & 0x003F_FFFF);
            core::arch::asm!(
                "csrw satp, {s}",
                "sfence.vma zero, zero",
                s = in(reg) val,
                options(nostack, preserves_flags)
            );
        }
        #[cfg(all(target_arch = "loongarch64", target_os = "none"))]
        unsafe {
            let val = new_root & 0x0000_FFFF_FFFF_F000;
            core::arch::asm!(
                "csrwr {p}, 0x1a",
                "invtlb 0x0, $zero, $zero",
                "dbar 0",
                p = inout(reg) val => _,
                options(nostack)
            );
        }
        #[cfg(all(target_arch = "hexagon", target_os = "none"))]
        {
            crate::arch::hexagon::hex_activate_kernel_root(new_root);
        }
    }

    #[allow(unreachable_code)]
    fn kernel_high_pt_root() -> Option<PhysAddr> {
        if Self::user_code_arch_id() == 0 {
            return None;
        }
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        unsafe {
            let cr3: u64;
            core::arch::asm!("mov {c}, cr3", c = out(reg) cr3, options(nomem, nostack, preserves_flags));
            return Some(cr3 & 0x000F_FFFF_FFFF_F000);
        }
        #[cfg(all(target_arch = "aarch64", target_os = "none"))]
        unsafe {
            let ttbr1: u64;
            core::arch::asm!("mrs {t}, ttbr1_el1", t = out(reg) ttbr1, options(nomem, nostack, preserves_flags));
            return Some(ttbr1 & 0x0000_FFFF_FFFF_F000);
        }
        #[cfg(all(target_arch = "riscv64", target_os = "none"))]
        unsafe {
            let satp: u64;
            core::arch::asm!("csrr {s}, satp", s = out(reg) satp, options(nomem, nostack, preserves_flags));
            return Some((satp & 0x0FFF_FFFF_FFFF) << 12);
        }
        #[cfg(all(target_arch = "riscv32", target_os = "none"))]
        unsafe {
            let satp: u32;
            core::arch::asm!("csrr {s}, satp", s = out(reg) satp, options(nomem, nostack, preserves_flags));
            return Some(((satp & 0x003F_FFFF) as u64) << 12);
        }
        #[cfg(all(target_arch = "loongarch64", target_os = "none"))]
        unsafe {
            let pgdh: u64;
            core::arch::asm!("csrrd {p}, 0x1a", p = out(reg) pgdh, options(nomem, nostack));
            return Some(pgdh & 0x0000_FFFF_FFFF_F000);
        }
        #[cfg(all(target_arch = "hexagon", target_os = "none"))]
        {
            return Some(crate::HexagonHal::current_kernel_pt_root());
        }
        None
    }

    /// 刷新單一虛擬頁之硬體 TLB 快取
    fn flush_tlb_vaddr(vaddr: u64) {
        let _ = vaddr;
        if Self::user_code_arch_id() == 0 {
            return;
        }
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        unsafe {
            core::arch::asm!("invlpg [{v}]", v = in(reg) vaddr, options(nostack, preserves_flags));
        }
        #[cfg(all(target_arch = "aarch64", target_os = "none"))]
        unsafe {
            let page_op = (vaddr >> 12) & 0x0000_0FFF_FFFF_FFFF;
            core::arch::asm!(
                "dsb ishst",
                "tlbi vaae1is, {p}",
                "dsb ish",
                "isb",
                p = in(reg) page_op,
                options(nostack, preserves_flags)
            );
        }
        #[cfg(all(target_arch = "riscv64", target_os = "none"))]
        unsafe {
            core::arch::asm!("sfence.vma {v}, zero", v = in(reg) vaddr, options(nostack, preserves_flags));
        }
        #[cfg(all(target_arch = "riscv32", target_os = "none"))]
        unsafe {
            let va32 = vaddr as u32;
            core::arch::asm!("sfence.vma {v}, zero", v = in(reg) va32, options(nostack, preserves_flags));
        }
        #[cfg(all(target_arch = "loongarch64", target_os = "none"))]
        unsafe {
            core::arch::asm!("invtlb 0x6, $zero, {v}", "dbar 0", v = in(reg) vaddr, options(nostack));
        }
        #[cfg(all(target_arch = "hexagon", target_os = "none"))]
        {
            crate::arch::hexagon::hex_tlb_invalidate_vaddr(vaddr as u32);
        }
    }

    /// 經由已建立之 4KB Write-Combining 虛擬視窗安全寫入顯存片段（宿主測試環境自動轉發至 MockHal 實體頁）
    #[allow(unreachable_code)]
    fn write_wc_aperture_bytes(
        wc_page_vaddr: u64,
        mock_page_paddr: PhysAddr,
        in_page_off: usize,
        src: &[u8],
    ) -> Result<(), HalError> {
        let _ = (wc_page_vaddr, mock_page_paddr);
        if (wc_page_vaddr & 0xFFF) != 0
            || (mock_page_paddr & 0xFFF) != 0
            || in_page_off.saturating_add(src.len()) > 4096
        {
            return Err(HalError::UnsupportedFeature);
        }
        if src.is_empty() {
            return Ok(());
        }
        if Self::user_code_arch_id() == 0 {
            return Self::with_phys_frame_mut(mock_page_paddr, 12, |buf| {
                buf[in_page_off..in_page_off + src.len()].copy_from_slice(src);
            });
        }
        #[cfg(target_os = "none")]
        unsafe {
            let Ok(dst_va) = usize::try_from(wc_page_vaddr + (in_page_off as u64)) else { return Err(HalError::InvalidAlignment); };
            let dst = core::ptr::with_exposed_provenance_mut::<u8>(dst_va);
            core::ptr::copy_nonoverlapping(src.as_ptr(), dst, src.len());
            return Ok(());
        }
        Ok(())
    }

    /// 經由已建立之 4KB Write-Combining 虛擬視窗安全讀回顯存片段（供像素完整性自檢使用）
    #[allow(unreachable_code)]
    fn read_wc_aperture_bytes(
        wc_page_vaddr: u64,
        mock_page_paddr: PhysAddr,
        in_page_off: usize,
        dst: &mut [u8],
    ) -> Result<(), HalError> {
        let _ = (wc_page_vaddr, mock_page_paddr);
        if (wc_page_vaddr & 0xFFF) != 0
            || (mock_page_paddr & 0xFFF) != 0
            || in_page_off.saturating_add(dst.len()) > 4096
        {
            return Err(HalError::UnsupportedFeature);
        }
        if dst.is_empty() {
            return Ok(());
        }
        if Self::user_code_arch_id() == 0 {
            return Self::with_phys_frame_mut(mock_page_paddr, 12, |buf| {
                dst.copy_from_slice(&buf[in_page_off..in_page_off + dst.len()]);
            });
        }
        #[cfg(target_os = "none")]
        unsafe {
            let Ok(src_va) = usize::try_from(wc_page_vaddr + (in_page_off as u64)) else { return Err(HalError::InvalidAlignment); };
            let src = core::ptr::with_exposed_provenance::<u8>(src_va);
            core::ptr::copy_nonoverlapping(src, dst.as_mut_ptr(), dst.len());
            return Ok(());
        }
        Ok(())
    }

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
        #[cfg(all(any(target_arch = "riscv64", target_arch = "riscv32"), target_os = "none"))]
        {
            ctx.gpr[4] = native_tls;
            ctx.gpr[3] = personality_tls;
        }
        #[cfg(all(target_arch = "loongarch64", target_os = "none"))]
        {
            ctx.gpr[2] = native_tls;
            ctx.gpr[21] = personality_tls;
        }
        #[cfg(all(target_arch = "s390x", target_os = "none"))]
        {
            ctx.gpr[12] = native_tls;
            ctx.gpr[13] = personality_tls;
        }
        #[cfg(all(target_arch = "hexagon", target_os = "none"))]
        {
            ctx.gpr[26] = native_tls;
            ctx.gpr[27] = personality_tls;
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
        #[cfg(all(any(target_arch = "riscv64", target_arch = "riscv32"), target_os = "none"))]
        {
            return (ctx.gpr[4], ctx.gpr[3]);
        }
        #[cfg(all(target_arch = "loongarch64", target_os = "none"))]
        {
            return (ctx.gpr[2], ctx.gpr[21]);
        }
        #[cfg(all(target_arch = "s390x", target_os = "none"))]
        {
            return (ctx.gpr[12], ctx.gpr[13]);
        }
        #[cfg(all(target_arch = "hexagon", target_os = "none"))]
        {
            return (ctx.gpr[26], ctx.gpr[27]);
        }
        (0, 0)
    }
}

#[allow(dead_code)]
#[allow(dead_code)]
static HAL_MOCK_WC_ENABLED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
#[allow(dead_code)]
static HAL_MOCK_NATIVE_TLS: crate::sync::PortableAtomicU64 =
    crate::sync::PortableAtomicU64::new(0);
#[allow(dead_code)]
static HAL_MOCK_PERSONALITY_TLS: crate::sync::PortableAtomicU64 =
    crate::sync::PortableAtomicU64::new(0);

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
    /// x86_64 4 級 (PML4) 或 5 級 (PML5) 4KB 分頁（8-byte PTE，每頁 512 項）
    X86_64 { levels: u8, nx_enabled: bool },
    /// AArch64 4KB 基礎粒度分頁（39-bit 3 級 / 48-bit 4 級，附帶執行期探測之 MAIR 槽位）
    Aarch64 {
        levels: u8,
        normal_attr_idx: u8,
        device_attr_idx: u8,
    },
    /// RISC-V 64 Sv39 (3 級) / Sv48 (4 級) / Sv57 (5 級)（8-byte PTE，每頁 512 項）
    Riscv64 { levels: u8 },
    /// LoongArch64 3 級 / 4 級 4KB 分頁（PWCL/PWCH + LDDIR/LDPTE，8-byte PTE，每頁 512 項）
    LoongArch64 { levels: u8 },
    /// RISC-V 32 Sv32 2 級 4KB 分頁（4-byte PTE，每頁 1024 項，支援 34-bit 實體位址）
    Riscv32Sv32,
    /// x86 (IA-32) 32-bit 2 級 4KB 分頁（4-byte PDE/PTE，每頁 1024 項）
    X86_32,
    /// IBM Z (s390x) 64-bit Big-Endian DAT 分頁（3 級 Region-3/Segment/Page，4KB 表、8-byte BE PTE，主動高位無效位 I=1）
    S390xDat { levels: u8 },
}

impl ArchMmuMode {
    #[inline]
    pub const fn is_32bit_paging(self) -> bool {
        matches!(self, Self::Riscv32Sv32 | Self::X86_32)
    }

    #[inline]
    pub const fn is_big_endian_paging(self) -> bool {
        matches!(self, Self::S390xDat { .. })
    }

    #[inline]
    pub const fn pte_bytes(self) -> usize {
        if self.is_32bit_paging() { 4 } else { 8 }
    }

    #[inline]
    pub const fn entries_per_table(self) -> usize {
        if self.is_32bit_paging() { 1024 } else { 512 }
    }

    /// 32-bit 採 3G/1G 切分（User PDE `0..768`，Kernel PDE `768..1024`）；64-bit 採對半切分（User `0..256`，Kernel `256..512`）
    #[inline]
    pub const fn user_root_entry_limit(self, cloned_upper_half: bool) -> usize {
        if self.is_32bit_paging() {
            if cloned_upper_half { 768 } else { 1024 }
        } else if cloned_upper_half {
            256
        } else {
            512
        }
    }

    /// 建立獨立使用者根頁表時需由核心根頁表複製之位元組起點（32-bit: `3072..4096`；64-bit: `2048..4096`）
    #[inline]
    pub const fn kernel_upper_half_byte_offset(self) -> usize {
        if self.is_32bit_paging() { 3072 } else { 2048 }
    }
}

/// 跨 32/64 位元雙軌虛擬位址空間佈局契約（64-bit 高半核 HHDM vs 32-bit 3G/1G + ScopedFixmap）
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ArchVmarProfile {
    pub is_32bit: bool,
    pub user_vmar_base: u64,
    pub user_vmar_max_limit: u64,
    pub kernel_space_base: u64,
    pub kernel_fb_wc_base: u64,
    pub kernel_timer_mmio_base: u64,
    pub kernel_vmm_alias_a: u64,
    pub kernel_vmm_alias_b: u64,
    pub kernel_virtio_mmio_base: u64,
    pub kernel_fixmap_base: u64,
    pub kernel_fixmap_slots: usize,
}

impl ArchVmarProfile {
    pub const fn for_mmu_mode(mode: ArchMmuMode) -> Self {
        if matches!(mode, ArchMmuMode::S390xDat { .. }) {
            // IBM Z 3 級 DAT (TL=0, 每級 4KB 表)：RTX=0 (0..512MiB) 供使用者／直映 RAM，RTX=1 (2GiB+) 供核心別名與視窗
            return Self {
                is_32bit: false,
                user_vmar_base: 0x0000_0000_0000_0000,
                user_vmar_max_limit: 0x0000_0000_1FFF_F000,
                kernel_space_base: 0x0000_0000_8000_0000,
                kernel_fb_wc_base: 0x0000_0000_8400_0000,
                kernel_timer_mmio_base: 0x0000_0000_8000_2000,
                kernel_vmm_alias_a: 0x0000_0000_8001_0000,
                kernel_vmm_alias_b: 0x0000_0000_8002_0000,
                kernel_virtio_mmio_base: 0x0000_0000_8040_0000,
                kernel_fixmap_base: 0,
                kernel_fixmap_slots: 0,
            };
        }
        if mode.is_32bit_paging() {
            Self {
                is_32bit: true,
                user_vmar_base: 0x0000_0000,
                user_vmar_max_limit: 0x0000_0000_BFFF_F000,
                kernel_space_base: 0x0000_0000_C000_0000,
                kernel_fb_wc_base: 0x0000_0000_FE00_0000,
                kernel_timer_mmio_base: 0x0000_0000_FF00_2000,
                kernel_vmm_alias_a: 0x0000_0000_FF01_0000,
                kernel_vmm_alias_b: 0x0000_0000_FF02_0000,
                kernel_virtio_mmio_base: 0x0000_0000_FF40_0000,
                kernel_fixmap_base: 0x0000_0000_FF80_0000,
                kernel_fixmap_slots: 32,
            }
        } else {
            let max_limit = match mode {
                ArchMmuMode::Riscv64 { levels: 3 }
                | ArchMmuMode::Aarch64 { levels: 3, .. }
                | ArchMmuMode::LoongArch64 { levels: 3 }
                | ArchMmuMode::X86_64 { levels: 3, .. } => 0x0000_003F_FFFF_F000, // 39-bit canonical lower half (256 GiB)
                _ => 0x0000_7FFF_FFFF_F000, // 48-bit canonical lower half (128 TiB)
            };
            Self {
                is_32bit: false,
                user_vmar_base: 0x0000_0000_0000_0000,
                user_vmar_max_limit: max_limit,
                kernel_space_base: 0xFFFF_8000_0000_0000,
                kernel_fb_wc_base: 0xFFFF_FFFF_4000_0000,
                kernel_timer_mmio_base: 0xFFFF_FFFF_C000_2000,
                kernel_vmm_alias_a: 0xFFFF_FFFF_C001_0000,
                kernel_vmm_alias_b: 0xFFFF_FFFF_C002_0000,
                kernel_virtio_mmio_base: 0xFFFF_FFE0_1000_0000,
                kernel_fixmap_base: 0,
                kernel_fixmap_slots: 0,
            }
        }
    }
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

/// 使用者態 32-bit Compatibility Mode 旗標（儲存於 UserContext::flags 最高位，不影響硬體 RFLAGS 與 280B 佈局）
pub const USER_CTX_FLAG_COMPAT32: u64 = 1u64 << 63;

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

    #[inline]
    pub const fn is_compat32(&self) -> bool {
        (self.flags & USER_CTX_FLAG_COMPAT32) != 0
    }

    #[inline]
    pub fn set_compat32(&mut self, enable: bool) {
        if enable {
            self.flags |= USER_CTX_FLAG_COMPAT32;
        } else {
            self.flags &= !USER_CTX_FLAG_COMPAT32;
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
    /// 時間片耗盡：由硬體計時器中斷強制搶佔並保存完整 UserContext（防止無窮迴圈鎖死系統）
    Preempted,
    /// 使用者態觸發斷頁或保護異常（UserContext 已停留在原斷頁指令，可供 Pager 補頁後重入）
    Faulted {
        reason: abi::TrapReason,
        access: abi::FaultAccessKind,
        fault_vaddr: u64,
        ip: u64,
    },
}
