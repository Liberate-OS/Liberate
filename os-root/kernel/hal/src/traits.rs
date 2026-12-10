// kernel/hal/src/traits.rs
use abi::{CapPtr, PageGranularityMask, TeeInvocation, ThreadArchConfig};

/// 統一 64-bit 實體位址（令未來的 32-bit 核心亦原生支援 PAE / LPAE / Sv32 超過 4GB RAM）
pub type PhysAddr = u64;

/// 實體記憶體存取策略（解耦 64-bit 全量直映 HHDM 與 32-bit Per-CPU 臨時窗口 Fixmap）
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum PhysAccessStrategy {
    /// 64-bit / 128-bit 架構：引導器已建立高半部線性直接映射（HHDM）
    LinearHhdm { base_offset: usize },
    /// 32-bit 架構（受限於 4GB 虛擬空間）：按需掛載 Per-CPU 臨時映射槽（Fixmap / KMap）
    ScopedFixmap { slots_per_cpu: u8 },
}

/// 引導層交給微核心嘅標準化硬體摘要（不再向 kernel/core 洩露 hhdm_offset）
#[derive(Copy, Clone, Debug)]
pub struct BootHandOff {
    pub phys_strategy: PhysAccessStrategy,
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

/// 微核心唯一硬體抽象契約：同時兼容 32-bit、64-bit 與未來 128-bit 處理器架構
pub trait ArchHal {
    fn arch_name() -> &'static str;
    fn early_init();
    fn debug_write_str(s: &str);

    /// 初始化實體頁存取窗口（64-bit 鎖定 HHDM 基底；32-bit 初始化 Per-CPU Fixmap 頁表槽）
    fn init_phys_access(strategy: PhysAccessStrategy) -> Result<(), HalError>;

    /// 安全臨時存取任意實體頁：閉包生命週期結束後，32-bit 架構可立即自動卸載 Fixmap 槽位
    fn with_phys_frame_mut<R, F>(paddr: PhysAddr, page_shift: u8, f: F) -> Result<R, HalError>
    where
        F: FnOnce(&mut [u8]) -> R;

    fn iommu_lockdown_early(handoff: &BootHandOff) -> Result<IommuStatus, HalError>;
    fn supported_page_granularities() -> PageGranularityMask;
    fn map_secret_page(vaddr: CapPtr, paddr: PhysAddr, page_shift: u8) -> Result<(), HalError>;

    /// 解除機密頁映射，並經由 with_phys_frame_mut 以 volatile 方式強制將實體頁覆寫清零
    fn unmap_and_zeroize_secret(
        vaddr: CapPtr,
        paddr: PhysAddr,
        page_shift: u8,
    ) -> Result<(), HalError>;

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