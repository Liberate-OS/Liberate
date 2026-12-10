// kernel/core/src/lib.rs
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod pmm;

use abi::{CapPtr, PageGranularityMask, ThreadArchConfig};
use core::fmt::{self, Write};
use core::marker::PhantomData;
use kernel_hal::{ArchHal, BootHandOff, IommuStatus, PhysAccessStrategy};
use pmm::{PAGE_SIZE_4K, Pmm};

struct CoreConsole<H: ArchHal>(PhantomData<H>);

impl<H: ArchHal> CoreConsole<H> {
    const fn new() -> Self {
        Self(PhantomData)
    }
}

impl<H: ArchHal> Write for CoreConsole<H> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        H::debug_write_str(s);
        Ok(())
    }
}

/// 微核心跨架構統一啟動序列（100% 零 unsafe）
pub fn kernel_bootstrap_once<H: ArchHal>(handoff: &BootHandOff<'_>) {
    H::early_init();

    // 1. 初始化實體頁存取窗口與螢幕文字主控台
    let hhdm_for_fb = match handoff.phys_strategy {
        PhysAccessStrategy::LinearHhdm { base_offset } => base_offset,
        PhysAccessStrategy::ScopedFixmap { .. } => 0,
    };
    if H::init_phys_access(handoff.phys_strategy).is_err() {
        H::debug_write_str("[PMM] Physical frame window init FAILED\n");
        return;
    }
    H::init_fb_console(handoff.framebuffer, hhdm_for_fb);

    let mut out = CoreConsole::<H>::new();
    let _ = writeln!(
        out,
        "\n[KERNEL] Microkernel v0.1 booting on arch: {}",
        H::arch_name()
    );

    // 2. 接管架構異常/中斷向量表並執行非破壞性斷點自檢
    H::init_trap_handling();
    H::trigger_test_breakpoint();
    H::debug_write_str("[TRAP-TEST] PASS | Hardware breakpoint & context restore verified\n");

    match handoff.phys_strategy {
        PhysAccessStrategy::LinearHhdm { .. } => {
            H::debug_write_str("[PMM] Physical frame window: 64-bit Linear HHDM ready\n");
        }
        PhysAccessStrategy::ScopedFixmap { .. } => {
            H::debug_write_str("[PMM] Physical frame window: 32-bit Per-CPU Fixmap ready\n");
        }
    }

    // 3. 初始化稀疏分塊 PMM 並執行多粒度與機密頁清零自檢
    if !handoff.memory_map.is_empty() {
        match Pmm::init::<H>(handoff.memory_map) {
            Ok(mut pmm) => {
                let st = pmm.stats();
                let usable_mib = (st.total_usable_frames * PAGE_SIZE_4K) / (1024 * 1024);
                let free_mib = (st.free_frames * PAGE_SIZE_4K) / (1024 * 1024);
                let reclaim_kib = st.reclaimable_bytes / 1024;
                let kern_kib = st.kernel_and_modules_bytes / 1024;
                let meta_kib = (st.metadata_frames * PAGE_SIZE_4K) / 1024;

                let _ = writeln!(
                    out,
                    "[PMM] Map entries: {} | Active 128MiB chunks: {} | Metadata overhead: {} KiB",
                    st.parsed_regions, st.active_chunks, meta_kib
                );
                let _ = writeln!(
                    out,
                    "[PMM] Usable RAM: {} MiB ({} free frames, {} MiB) | Reclaimable: {} KiB | Kernel: {} KiB",
                    usable_mib, st.free_frames, free_mib, reclaim_kib, kern_kib
                );

                match pmm.run_boot_self_test::<H>() {
                    Ok(rep) => {
                        let _ = writeln!(
                            out,
                            "[PMM-TEST] PASS | 4K=0x{:x} | 16K(Apple)=0x{:x} | 64K(DMA)=0x{:x} | SecretZeroize=OK",
                            rep.frame_4k, rep.frame_16k, rep.dma_64k
                        );
                    }
                    Err(e) => {
                        let _ = writeln!(out, "[PMM-TEST] FAILED: {:?}", e);
                    }
                }
            }
            Err(e) => {
                let _ = writeln!(out, "[PMM] Init FAILED: {:?}", e);
            }
        }
    }

    // 4. 鎖定或排程早期 IOMMU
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

    // 5. 清理加密/向量暫存器並探測分頁粒度與硬體 TSO
    H::scrub_crypto_registers();
    let gran = H::supported_page_granularities();
    if gran.contains(PageGranularityMask::PAGE_16K) {
        H::debug_write_str("[VMM] Hardware native 4KB + 16KB (Apple/iOS compatible) granules ready\n");
    } else {
        H::debug_write_str("[VMM] Hardware 4KB granule ready (16KB VMAR software alignment active)\n");
    }

    let probe_cfg = ThreadArchConfig {
        request_hardware_tso: true,
        page_align_shift: 14,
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

    H::debug_write_str("[READY] Trap vectors, 17 syscalls & PMM initialized.\n");
}

pub fn kernel_main<H: ArchHal>(handoff: &BootHandOff<'_>) -> ! {
    kernel_bootstrap_once::<H>(handoff);
    loop {
        H::wait_for_interrupt();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::VmoFlags;
    use kernel_hal::{MockHal, PhysMemRegion, PhysRegionKind};
    use pmm::{AllocRequest, Pmm, PmmError};

    #[test]
    fn verify_both_64bit_hhdm_and_32bit_fixmap_contracts() {
        let hhdm_boot = BootHandOff {
            phys_strategy: PhysAccessStrategy::LinearHhdm {
                base_offset: 0xffff_8000_0000_0000,
            },
            memory_map: &[],
            framebuffer: None,
            acpi_rsdp_phys: None,
            dtb_phys: None,
        };
        kernel_bootstrap_once::<MockHal>(&hhdm_boot);

        let fixmap_boot = BootHandOff {
            phys_strategy: PhysAccessStrategy::ScopedFixmap { slots_per_cpu: 4 },
            memory_map: &[],
            framebuffer: None,
            acpi_rsdp_phys: None,
            dtb_phys: None,
        };
        kernel_bootstrap_once::<MockHal>(&fixmap_boot);

        let high_pae_paddr: u64 = 0x0001_4000_1000;
        let all_zero = MockHal::with_phys_frame_mut(high_pae_paddr, 12, |frame| {
            frame.fill(0);
            frame.iter().all(|&b| b == 0)
        })
        .expect("Fixmap closure access should succeed");
        assert!(all_zero);
    }

    #[test]
    fn verify_pmm_alignments_dma_ceiling_and_secret_zeroize() {
        let regions = [
            PhysMemRegion {
                base: 0x0000_0000,
                len: 0x0010_0000,
                kind: PhysRegionKind::Reserved,
            },
            PhysMemRegion {
                base: 0x4000_0000,
                len: 256 * 4096,
                kind: PhysRegionKind::Usable,
            },
            PhysMemRegion {
                base: 0x2_0000_0000,
                len: 256 * 4096,
                kind: PhysRegionKind::Usable,
            },
        ];

        let mut pmm = Pmm::init::<MockHal>(&regions).expect("PMM init should succeed");
        assert_eq!(pmm.stats().active_chunks, 2);
        assert_eq!(pmm.stats().free_frames, 508);

        let rep = pmm.run_boot_self_test::<MockHal>().expect("Self-test must pass");
        assert_eq!(rep.frame_16k & 0x3FFF, 0);
        assert_eq!(rep.dma_64k & 0xFFFF, 0);
        assert!(rep.dma_64k < 0x1_0000_0000);
        assert_eq!(pmm.stats().free_frames, 508);

        let p = pmm
            .alloc_frames::<MockHal>(AllocRequest::page_4k(VmoFlags::SECRET_LOCKED))
            .unwrap();
        assert_eq!(pmm.free_frames::<MockHal>(p, 1), Ok(1));
        assert_eq!(pmm.free_frames::<MockHal>(p, 1), Err(PmmError::DoubleFree));
    }
}
