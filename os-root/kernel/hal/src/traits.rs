// kernel/hal/src/traits.rs
use abi::{CapPtr, PageGranularityMask, TeeInvocation, ThreadArchConfig};

/// 統一 64-bit 實體位址（令未來的 32-bit 核心亦原生支援 PAE / LPAE / Sv32 超過 4GB RAM）
pub type PhysAddr = u64;

/// 與特定 Bootloader 解耦嘅實體記憶體區段類型
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum PhysRegionKind {
    Usable,                // 可立即自由分配嘅乾淨 RAM
    BootloaderReclaimable, // 引導器頁表與堆疊（VMM 接管自訂頁表後可回收）
    KernelAndModules,      // 微核心本體與早期模組佔用
    Framebuffer,           // 顯示緩衝區
    AcpiReclaimable,       // ACPI 表格區
    Reserved,              // 硬體 / 韌體保留區或壞塊
}

/// 標準化實體記憶體區段描述子
#[derive(Copy, Clone, Debug)]
pub struct PhysMemRegion {
    pub base: PhysAddr,
    pub len: u64,
    pub kind: PhysRegionKind,
}

/// 實體記憶體存取策略（解耦 64-bit 全量直映 HHDM 與 32-bit Per-CPU 臨時窗口 Fixmap）
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum PhysAccessStrategy {
    LinearHhdm { base_offset: usize },
    ScopedFixmap { slots_per_cpu: u8 },
}

/// 引導層交給微核心嘅標準化硬體摘要
#[derive(Copy, Clone, Debug)]
pub struct BootHandOff<'a> {
    pub phys_strategy: PhysAccessStrategy,
    pub memory_map: &'a [PhysMemRegion],
    pub acpi_rsdp_phys: Option<PhysAddr>,
    pub dtb_phys: Option<PhysAddr>,
    pub framebuffer_ready: bool,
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
