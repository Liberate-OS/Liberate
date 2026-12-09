// kernel/hal/src/traits.rs
use abi::{CapPtr, PageGranularityMask, TeeInvocation, ThreadArchConfig};

/// 引導層交給微核心嘅標準化硬體摘要（與特定 Bootloader 解耦）
#[derive(Copy, Clone, Debug)]
pub struct BootHandOff {
    pub hhdm_offset: usize,
    pub acpi_rsdp_phys: Option<u64>,
    pub dtb_phys: Option<u64>,
    pub framebuffer_ready: bool,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum IommuStatus {
    LockedDownStrict,     // 已啟用硬體 IOMMU 預設阻斷未授權 DMA
    DeferredToBusScan,    // 需待 ACPI DMAR/IVRS 或 DTB SMMU 完整解析後鎖定
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum HalError {
    UnsupportedFeature,
    InvalidAlignment,
    SecurityViolation,
    HardwareFault,
}

/// 微核心唯一硬體抽象契約：新增任何未來處理器架構只需實作此 Trait
pub trait ArchHal {
    /// 架構識別名稱（例如 "x86_64", "aarch64", "riscv64", "mock_arch"）
    fn arch_name() -> &'static str;

    /// 初始化架構基礎異常向量、禁用核心態浮點/向量搶佔、準備早期除錯通道
    fn early_init();

    /// 輸出早期核心診斷訊息
    fn debug_write_str(s: &str);

    /// 開機早期鎖定 IOMMU（Intel VT-d / AMD-Vi / ARM SMMU / RISC-V IOMMU），防範物理 DMA 偷取金鑰
    fn iommu_lockdown_early(handoff: &BootHandOff) -> Result<IommuStatus, HalError>;

    /// 回報硬體 MMU 原生支援嘅分頁粒度（4KB / 16KB / 64KB）
    fn supported_page_granularities() -> PageGranularityMask;

    /// 映射 VMO_SECRET_LOCKED 機密頁（自動附加硬體記憶體加密位元如 AMD SME / Intel MKTME）
    fn map_secret_page(vaddr: CapPtr, paddr: u64, page_shift: u8) -> Result<(), HalError>;

    /// 解除機密頁映射並以 volatile 方式強制覆寫實體頁清零，再刷新跨核 TLB
    fn unmap_and_zeroize_secret(vaddr: CapPtr, hhdm_offset: usize, page_shift: u8);

    /// 跨 CPU 核心同步指令快取（I-Cache）與數據快取（D-Cache），支撐跨架構 IR JIT 轉譯器
    fn sync_icache_range(start: CapPtr, len: usize);

    /// 套用執行緒跨架構配置（開啟硬體 TSO 並隔離雙 TLS）；回傳 true 代表硬體原生支援 TSO
    fn apply_thread_arch_config(cfg: &ThreadArchConfig) -> Result<bool, HalError>;

    /// 清理並歸零硬體向量與加密加速暫存器（AES-NI / ARM Crypto / RISC-V Zk*），防範跨行程旁路攻擊
    fn scrub_crypto_registers();

    /// 特權安全晶片呼叫閘道（對應第 17 號 Syscall sys_tee_invoke，執行 ARM SMC / SBI TEE / 晶片郵箱）
    fn tee_invoke(req: &TeeInvocation) -> Result<u64, HalError>;

    /// 進入低功耗休眠等待下一次硬體中斷
    fn wait_for_interrupt();
}