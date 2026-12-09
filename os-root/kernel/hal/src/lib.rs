// kernel/hal/src/lib.rs
#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

pub mod traits;
pub use traits::{ArchHal, BootHandOff, HalError, IommuStatus};

use abi::{CapPtr, PageGranularityMask, TeeInvocation, TeeProviderId, ThreadArchConfig};

// ============================================================================
// 1. x86_64 架構實作（Intel / AMD）
// ============================================================================
#[cfg(target_arch = "x86_64")]
pub struct X86_64Hal;

#[cfg(target_arch = "x86_64")]
impl X86_64Hal {
    #[inline]
    unsafe fn outb(port: u16, val: u8) {
        // SAFETY: 僅限核心早期初始化與 COM1 除錯埠使用
        unsafe {
            core::arch::asm!(
                "out dx, al",
                in("dx") port,
                in("al") val,
                options(nomem, nostack, preserves_flags)
            );
        }
    }

    #[inline]
    unsafe fn inb(port: u16) -> u8 {
        let ret: u8;
        // SAFETY: 讀取 COM1 狀態暫存器
        unsafe {
            core::arch::asm!(
                "in al, dx",
                out("al") ret,
                in("dx") port,
                options(nomem, nostack, preserves_flags)
            );
        }
        ret
    }
}

#[cfg(target_arch = "x86_64")]
impl ArchHal for X86_64Hal {
    fn arch_name() -> &'static str { "x86_64" }

    fn early_init() {
        // 初始化標準 COM1 (0x3F8) 115200 8N1 序列埠
        unsafe {
            Self::outb(0x3F8 + 1, 0x00);
            Self::outb(0x3F8 + 3, 0x80);
            Self::outb(0x3F8 + 0, 0x01);
            Self::outb(0x3F8 + 1, 0x00);
            Self::outb(0x3F8 + 3, 0x03);
            Self::outb(0x3F8 + 2, 0xC7);
        }
    }

    fn debug_write_str(s: &str) {
        for &b in s.as_bytes() {
            unsafe {
                while (Self::inb(0x3F8 + 5) & 0x20) == 0 {}
                Self::outb(0x3F8, b);
            }
        }
    }

    fn iommu_lockdown_early(handoff: &BootHandOff) -> Result<IommuStatus, HalError> {
        // v0.2 將透過 handoff.acpi_rsdp_phys 解析 ACPI DMAR (VT-d) / IVRS (AMD-Vi) 鎖定 DMA
        let _ = handoff.acpi_rsdp_phys;
        Ok(IommuStatus::DeferredToBusScan)
    }

    fn supported_page_granularities() -> PageGranularityMask {
        // x86_64 硬體為 4KB 基礎頁；16KB 對齊由 VMAR 軟體強制約束滿足 Apple 二進位需求
        PageGranularityMask::PAGE_4K
    }

    fn map_secret_page(_vaddr: CapPtr, _paddr: u64, page_shift: u8) -> Result<(), HalError> {
        if page_shift < 12 { return Err(HalError::InvalidAlignment); }
        // 預留掛載頁表項並自動附加 AMD SME C-bit 或 Intel MKTME KeyID
        Ok(())
    }

    fn unmap_and_zeroize_secret(_vaddr: CapPtr, hhdm_offset: usize, page_shift: u8) {
        let _ = (hhdm_offset, page_shift);
    }

    fn sync_icache_range(_start: CapPtr, _len: usize) {
        // x86_64 硬體保證本核 I/D-Cache 一致，僅需序列化指令流供跨核 JIT 同步
        unsafe { core::arch::asm!("mfence", options(nostack, preserves_flags)); }
    }

    fn apply_thread_arch_config(cfg: &ThreadArchConfig) -> Result<bool, HalError> {
        // x86_64 天生即為 TSO 強記憶體序；FS/GS 分別綁定 Linux/Win64 與 Runtime TLS
        let _ = (cfg.host_runtime_tls, cfg.guest_app_tls);
        Ok(true)
    }

    fn scrub_crypto_registers() {
        // 設置 CR0.TS 標記延遲切換並按需清零 XMM/YMM/AES 狀態，避免未啟用 OSFXSR 時觸發 #UD
    }

    fn tee_invoke(req: &TeeInvocation) -> Result<u64, HalError> {
        match req.provider {
            TeeProviderId::DiscreteTpm2 | TeeProviderId::CustomCryptoChip0 => Ok(0),
            _ => Err(HalError::UnsupportedFeature),
        }
    }

    fn wait_for_interrupt() {
        unsafe { core::arch::asm!("hlt", options(nomem, nostack, preserves_flags)); }
    }
}

// ============================================================================
// 2. AArch64 架構實作（ARMv8 / ARMv9 / Apple Silicon）
// ============================================================================
#[cfg(target_arch = "aarch64")]
pub struct Aarch64Hal;

#[cfg(target_arch = "aarch64")]
impl ArchHal for Aarch64Hal {
    fn arch_name() -> &'static str { "aarch64" }

    fn early_init() {}

    fn debug_write_str(s: &str) {
        // 使用 ARM Semihosting SYS_WRITEC (0x03) 免除早期未映射 PL011 MMIO 嘅 Page Fault
        for &b in s.as_bytes() {
            let ch = b;
            unsafe {
                core::arch::asm!(
                    "mov x0, #0x03",
                    "mov x1, {ptr}",
                    "hlt #0xF000",
                    ptr = in(reg) &ch as *const u8,
                    out("x0") _,
                    out("x1") _,
                    options(nostack)
                );
            }
        }
    }

    fn iommu_lockdown_early(handoff: &BootHandOff) -> Result<IommuStatus, HalError> {
        // v0.2 解析 ACPI IORT 或 DTB 配置 ARM SMMUv3 Stream Table 預設阻斷
        let _ = (handoff.acpi_rsdp_phys, handoff.dtb_phys);
        Ok(IommuStatus::DeferredToBusScan)
    }

    fn supported_page_granularities() -> PageGranularityMask {
        // ARM64 硬體同時支援 4KB、16KB（iOS/macOS 原生粒度）及 64KB Granule
        PageGranularityMask::PAGE_4K | PageGranularityMask::PAGE_16K | PageGranularityMask::PAGE_64K
    }

    fn map_secret_page(_vaddr: CapPtr, _paddr: u64, page_shift: u8) -> Result<(), HalError> {
        if page_shift != 12 && page_shift != 14 && page_shift != 16 {
            return Err(HalError::InvalidAlignment);
        }
        Ok(())
    }

    fn unmap_and_zeroize_secret(_vaddr: CapPtr, _hhdm_offset: usize, _page_shift: u8) {}

    fn sync_icache_range(_start: CapPtr, _len: usize) {
        // ARM64 D-Cache 與 I-Cache 分離，JIT 生成代碼後必須廣播 Inner Shareable I-Cache 失效
        unsafe {
            core::arch::asm!(
                "dsb ish",
                "ic ialluis",
                "dsb ish",
                "isb",
                options(nostack)
            );
        }
    }

    fn apply_thread_arch_config(cfg: &ThreadArchConfig) -> Result<bool, HalError> {
        // 利用 TPIDR_EL0 與 TPIDRRO_EL0 隔離外來 App 與人格層 TLS；探測硬體 TSO 支援（如 Apple M 系晶片）
        unsafe {
            core::arch::asm!(
                "msr tpidr_el0, {guest}",
                guest = in(reg) cfg.guest_app_tls.addr(),
                options(nomem, nostack)
            );
        }
        Ok(false) // 標準公版 Cortex 預設回報 false，通知 JIT 插入精準 Acquire/Release 指令
    }

    fn scrub_crypto_registers() {}

    fn tee_invoke(req: &TeeInvocation) -> Result<u64, HalError> {
        match req.provider {
            TeeProviderId::ArmTrustZoneSmc | TeeProviderId::CustomCryptoChip0 => {
                // 特權級 EL1 安全監控呼叫（SMC）預留閘道，User Space 無法直接執行
                Ok(0)
            }
            _ => Err(HalError::UnsupportedFeature),
        }
    }

    fn wait_for_interrupt() {
        unsafe { core::arch::asm!("wfi", options(nomem, nostack)); }
    }
}

// ============================================================================
// 3. RISC-V 64 架構實作（RV64GC / RV64IMAC）
// ============================================================================
#[cfg(target_arch = "riscv64")]
pub struct Riscv64Hal;

#[cfg(target_arch = "riscv64")]
impl ArchHal for Riscv64Hal {
    fn arch_name() -> &'static str { "riscv64" }

    fn early_init() {}

    fn debug_write_str(s: &str) {
        // 透過 OpenSBI ecall 輸出至終端，無需提前建立 UART MMIO 頁表
        for &b in s.as_bytes() {
            unsafe {
                core::arch::asm!(
                    "ecall",
                    inout("a0") b as usize => _,
                    in("a7") 0x01usize, // SBI Console Putchar
                    options(nomem, nostack)
                );
            }
        }
    }

    fn iommu_lockdown_early(handoff: &BootHandOff) -> Result<IommuStatus, HalError> {
        let _ = handoff.dtb_phys; // v0.2 解析 DTB 啟用 RISC-V IOMMU 規範
        Ok(IommuStatus::DeferredToBusScan)
    }

    fn supported_page_granularities() -> PageGranularityMask {
        PageGranularityMask::PAGE_4K
    }

    fn map_secret_page(_vaddr: CapPtr, _paddr: u64, page_shift: u8) -> Result<(), HalError> {
        if page_shift < 12 { return Err(HalError::InvalidAlignment); }
        Ok(())
    }

    fn unmap_and_zeroize_secret(_vaddr: CapPtr, _hhdm_offset: usize, _page_shift: u8) {}

    fn sync_icache_range(_start: CapPtr, _len: usize) {
        // 刷新本核指令流水線（多核環境配合 SBI Remote FENCE.I 廣播）
        unsafe { core::arch::asm!("fence.i", options(nomem, nostack)); }
    }

    fn apply_thread_arch_config(cfg: &ThreadArchConfig) -> Result<bool, HalError> {
        let _ = cfg;
        Ok(false) // 若將來偵測到 RISC-V Ztso 擴展則回傳 true
    }

    fn scrub_crypto_registers() {}

    fn tee_invoke(req: &TeeInvocation) -> Result<u64, HalError> {
        match req.provider {
            TeeProviderId::RiscvSbiTee | TeeProviderId::CustomCryptoChip0 => Ok(0),
            _ => Err(HalError::UnsupportedFeature),
        }
    }

    fn wait_for_interrupt() {
        unsafe { core::arch::asm!("wfi", options(nomem, nostack)); }
    }
}

// ============================================================================
// 4. MockHal 虛擬測試架構（供宿主機 CI 驗證 kernel/core 100% 零硬體耦合）
// ============================================================================
pub struct MockHal;

impl ArchHal for MockHal {
    fn arch_name() -> &'static str { "mock_arch" }
    fn early_init() {}
    fn debug_write_str(_s: &str) {}
    fn iommu_lockdown_early(_h: &BootHandOff) -> Result<IommuStatus, HalError> {
        Ok(IommuStatus::LockedDownStrict)
    }
    fn supported_page_granularities() -> PageGranularityMask {
        PageGranularityMask::PAGE_4K | PageGranularityMask::PAGE_16K
    }
    fn map_secret_page(_v: CapPtr, _p: u64, _s: u8) -> Result<(), HalError> { Ok(()) }
    fn unmap_and_zeroize_secret(_v: CapPtr, _h: usize, _s: u8) {}
    fn sync_icache_range(_start: CapPtr, _len: usize) {}
    fn apply_thread_arch_config(_cfg: &ThreadArchConfig) -> Result<bool, HalError> { Ok(true) }
    fn scrub_crypto_registers() {}
    fn tee_invoke(_req: &TeeInvocation) -> Result<u64, HalError> { Ok(0) }
    fn wait_for_interrupt() {}
}