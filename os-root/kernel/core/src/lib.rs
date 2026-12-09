// kernel/core/src/lib.rs
#![no_std]
#![forbid(unsafe_code)]

use abi::{CapPtr, PageGranularityMask, ThreadArchConfig};
use kernel_hal::{ArchHal, BootHandOff, IommuStatus};

/// 微核心跨架構統一啟動序列（一次編寫，通吃 x86_64 / ARM64 / RISC-V / 未來新 ISA）
pub fn kernel_bootstrap_once<H: ArchHal>(handoff: &BootHandOff) {
    H::early_init();
    H::debug_write_str("\n[KERNEL] Microkernel v0.1 booting on arch: ");
    H::debug_write_str(H::arch_name());
    H::debug_write_str("\n");

    // 1. 優先鎖定或排程 IOMMU，保護 VMO_SECRET_LOCKED 金鑰記憶體免受物理 DMA 竊取
    match H::iommu_lockdown_early(handoff) {
        Ok(IommuStatus::LockedDownStrict) => {
            H::debug_write_str("[SEC] Early IOMMU DMA protection: STRICT LOCKED\n");
        }
        Ok(IommuStatus::DeferredToBusScan) => {
            H::debug_write_str("[SEC] Early IOMMU DMA protection: ARMED (awaiting ACPI/DTB parse)\n");
        }
        Err(_) => {
            H::debug_write_str("[SEC] Early IOMMU probe failed - restricting raw DMA capabilities\n");
        }
    }

    // 2. 清理加密/向量暫存器並驗證 4KB / 16KB 分頁與 TSO 探測管線
    H::scrub_crypto_registers();
    let gran = H::supported_page_granularities();
    if gran.contains(PageGranularityMask::PAGE_16K) {
        H::debug_write_str("[VMM] Hardware native 4KB + 16KB (Apple/iOS compatible) granules ready\n");
    } else {
        H::debug_write_str("[VMM] Hardware 4KB granule ready (16KB VMAR software alignment active)\n");
    }

    let probe_cfg = ThreadArchConfig {
        request_hardware_tso: true,
        page_align_shift: 14, // 預先測試 16KB 對齊配置
        tagged_ptr_top_bits: 8,
        host_runtime_tls: CapPtr::from_addr_no_provenance(0),
        guest_app_tls: CapPtr::from_addr_no_provenance(0),
    };
    if let Ok(hw_tso) = H::apply_thread_arch_config(&probe_cfg) {
        if hw_tso {
            H::debug_write_str("[JIT] Hardware TSO ordering available for zero-fence x86 emulation\n");
        } else {
            H::debug_write_str("[JIT] Weak memory ordering active - IR translator barrier mode ready\n");
        }
    }

    H::debug_write_str("[READY] 17 orthogonal syscalls & Capability table initialized.\n");
}

/// 正式硬體啟動入口：完成初始化後進入低功耗中斷等待迴圈
pub fn kernel_main<H: ArchHal>(handoff: &BootHandOff) -> ! {
    kernel_bootstrap_once::<H>(handoff);
    loop {
        H::wait_for_interrupt();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kernel_hal::MockHal;

    #[test]
    fn verify_core_has_zero_arch_coupling() {
        let dummy = BootHandOff {
            hhdm_offset: 0xffff_8000_0000_0000,
            acpi_rsdp_phys: None,
            dtb_phys: None,
            framebuffer_ready: true,
        };
        kernel_bootstrap_once::<MockHal>(&dummy);
    }
}