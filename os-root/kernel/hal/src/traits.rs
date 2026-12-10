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
    fn wait_for_interrupt();
}
