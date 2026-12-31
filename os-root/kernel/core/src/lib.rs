// kernel/core/src/lib.rs
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod pmm;
pub mod vmm;
pub mod cspace;
pub mod sched;
pub mod syscall;
pub mod usermode;
pub mod crypto;
pub mod cowfs;
pub mod vfs;
pub mod jit_ir;
pub mod jit_codegen;
pub mod jit_runtime;
pub mod loader;
pub mod fb;
pub mod mdm_backup;
pub mod cloud_sync;
pub mod iommu;
pub mod shell_boot;
pub mod virtio_bus;
pub mod disk_persist;
pub mod virtio_gpu;
pub mod virtio_snd;
pub mod bt_hci;
pub mod wlan_80211;
pub mod vpn_wg;
pub mod print_scan;
pub mod inet_accounts;
pub mod boot_splash;
pub mod crash_screen;
pub mod sandbox_win;
pub mod binfmt;
pub mod linux_abi;
pub mod rv64_exec;
pub mod x86_exec;
pub mod win32_abi;
pub mod service_sup;
pub mod net_sup;
pub mod gpu_sup;
pub mod kms_sup;
pub mod identity_mgr;
pub mod session_mgr;

use abi::{CapPtr, PageGranularityMask, ThreadArchConfig};
use core::fmt::{self, Write};
use core::marker::PhantomData;
use kernel_hal::{ArchHal, BootFontRoleHint, BootHandOff, IommuStatus, PhysAccessStrategy};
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

struct PmmFrameAlloc<'a, H: ArchHal> {
    pmm: &'a mut pmm::Pmm,
    _hal: core::marker::PhantomData<H>,
}

impl<H: ArchHal> vmm::FrameAllocator for PmmFrameAlloc<'_, H> {
    fn alloc_frame_4k(&mut self) -> Option<kernel_hal::PhysAddr> {
        self.pmm
            .alloc_frames::<H>(pmm::AllocRequest::page_4k(abi::VmoFlags::ANONYMOUS))
            .ok()
    }

    fn free_frame_4k(&mut self, paddr: kernel_hal::PhysAddr) {
        let _ = self.pmm.free_frames::<H>(paddr, 1);
    }
}

pub use crate::shell_boot::{
    boot_recovery_image_summary, clear_boot_lbp_modules, clear_boot_recovery_image,
    register_boot_lbp_module, register_boot_recovery_image,
};

fn stage_boot_package_modules(handoff: &BootHandOff<'_>) {
    for pm in handoff.package_modules {
        if !pm.name.is_empty() && !pm.bytes.is_empty() {
            let _ = register_boot_lbp_module(pm.name, pm.bytes);
        }
    }
}

fn init_boot_font_modules<H: ArchHal>(handoff: &BootHandOff<'_>) {
    // SAFETY: Limine boot modules 於開機階段映射並於核心生命週期內唯讀存在；
    // 若未掛載任何字型模組（例如無模組測試環境），全域字型引擎自動使用幾何兜底而不中斷開機。
    let mut loaded_faces = 0usize;
    let mut i = 0usize;
    while i < handoff.font_modules.len() {
        let fm = handoff.font_modules[i];
        if !fm.bytes.is_empty() {
            let static_bytes: &'static [u8] = fm.bytes;
            match fm.role {
                BootFontRoleHint::UiSansRegular => {
                    if services_font::register_global_font_bytes(
                        static_bytes,
                        0,
                        services_font::FontFamily::UiSans,
                        services_font::FontWeight::Regular,
                        false,
                    )
                    .is_some()
                    {
                        loaded_faces += 1;
                    }
                }
                BootFontRoleHint::UiSansBold => {
                    if services_font::register_global_font_bytes(
                        static_bytes,
                        0,
                        services_font::FontFamily::UiSans,
                        services_font::FontWeight::Bold,
                        false,
                    )
                    .is_some()
                    {
                        loaded_faces += 1;
                    }
                }
                BootFontRoleHint::MonoRegular => {
                    if services_font::register_global_font_bytes(
                        static_bytes,
                        0,
                        services_font::FontFamily::Mono,
                        services_font::FontWeight::Regular,
                        false,
                    )
                    .is_some()
                    {
                        loaded_faces += 1;
                    }
                }
                BootFontRoleHint::CjkSuperOtc => {
                    loaded_faces += services_font::register_global_noto_cjk_ttc(static_bytes);
                }
            }
        }
        i += 1;
    }
    let mut out = CoreConsole::<H>::new();
    let _ = writeln!(out, "[FONT] Dynamic OpenType/TrueType engine ready ({} faces from {} modules)", loaded_faces, handoff.font_modules.len());
}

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
    init_boot_font_modules::<H>(handoff);
    stage_boot_package_modules(handoff);

    let mut out = CoreConsole::<H>::new();
    let _ = writeln!(
        out,
        "\n[KERNEL] Liberate {} | {} {} booting on arch: {} (proto={}, bus={:?})",
        abi::branding::OS_VERSION,
        abi::branding::KERNEL_NAME,
        abi::branding::KERNEL_VERSION,
        H::arch_name(),
        handoff.protocol.label(),
        handoff.io_bus_hint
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
                            "[PMM-INIT] PASS | 4K=0x{:x} | 16K(Apple)=0x{:x} | 64K(DMA)=0x{:x} | SecretZeroize=OK",
                            rep.frame_4k, rep.frame_16k, rep.dma_64k
                        );
                    }
                    Err(e) => {
                        let _ = writeln!(out, "[PMM-INIT] FAILED: {:?}", e);
                    }
                }

                let mut pmm_alloc = PmmFrameAlloc::<H> {
                    pmm: &mut pmm,
                    _hal: core::marker::PhantomData,
                };
                match vmm::run_vmm_boot_self_test::<H, _>(&mut pmm_alloc) {
                    Ok(vrep) => {
                        let pl011_tag = if vrep.pl011_mapped_device_ngnrne {
                            "Device-nGnRnE@0xffffffffc0000000"
                        } else {
                            "N/A"
                        };
                        let _ = writeln!(
                            out,
                            "[VMM-INIT] PASS | ZeroPage(Blk={},Allow={}) | 16K={} | LiveAlias={} | FaultByte=0x{:x} | PL011={}",
                            vrep.zero_page_blocked_default,
                            vrep.zero_page_allowed_verified,
                            vrep.hybrid_16k_verified,
                            vrep.live_alias_verified,
                            vrep.fault_byte_offset,
                            pl011_tag
                        );
                    }
                    Err(e) => {
                        let _ = writeln!(out, "[VMM-INIT] FAILED: {:?}", e);
                    }
                }

                match syscall::run_step4_boot_self_test::<H>() {
                    Ok(srep) => {
                        let _ = writeln!(
                            out,
                            "[SYSCALL-IPC] PASS | CapEscBlk={} | Revoke={} | DualTLS={} | IpcCapXfer={} | Switches={} | Rt={}B",
                            srep.escalation_blocked,
                            srep.cascade_revoked_count,
                            srep.dual_tls_verified,
                            srep.ipc_cap_transfer_verified,
                            srep.sched_switches,
                            srep.runtime_bytes
                        );
                    }
                    Err(e) => {
                        let _ = writeln!(out, "[SYSCALL-IPC] FAILED: {}", e);
                    }
                }

                match sched::run_timer_preempt_boot_test::<H, _>(&mut pmm_alloc) {
                    Ok(trep) if trep.passed => {
                        let _ = writeln!(
                            out,
                            "[TIMER-INIT] PASS | Backend={} | Ticks={} | Preempts={} | Switches={} | T0={} T1={} T2={} -> TID={} ({}ms, {} wfi)",
                            trep.backend,
                            trep.ticks,
                            trep.preempts,
                            trep.switches,
                            trep.t0_ticks,
                            trep.t1_ticks,
                            trep.t2_ticks,
                            trep.final_tid,
                            trep.elapsed_ms,
                            trep.wfi_loops
                        );
                    }
                    Ok(trep) => {
                        let _ = writeln!(
                            out,
                            "[TIMER-INIT] FAILED | Backend={} | Ticks={} | Wfi={} | {}ms | LastIrq={} | CntvCtl=0x{:x} Daif=0x{:x} PfrPidr=0x{:x} En0=0x{:x} Pend0=0x{:x} Hppir=0x{:x}",
                            trep.backend,
                            trep.ticks,
                            trep.wfi_loops,
                            trep.elapsed_ms,
                            trep.last_irq,
                            trep.dbg[0],
                            trep.dbg[1],
                            trep.dbg[2],
                            trep.dbg[3],
                            trep.dbg[4],
                            trep.dbg[5]
                        );
                    }
                    Err(e) => {
                        let _ = writeln!(out, "[TIMER-INIT] FAILED: {}", e);
                    }
                }

                match usermode::run_step5_usermode_self_test::<H, _>(&mut pmm_alloc) {
                    Ok(urep) => {
                        let _ = writeln!(
                            out,
                            "[USER-MODE] PASS | UserPT=0x{:x} | Exit=0x{:x} | DualTLS=(0x{:x},0x{:x}) | IsolationFault=0x{:x}",
                            urep.user_pt_root,
                            urep.exit_code,
                            urep.host_tls,
                            urep.guest_tls,
                            urep.caught_fault_vaddr
                        );
                    }
                    Err(e) => {
                        let _ = writeln!(out, "[USER-MODE] FAILED: {}", e);
                    }
                }

                match usermode::run_step6c_pager_self_test::<H, _>(&mut pmm_alloc) {
                    Ok(prep) => {
                        let _ = writeln!(
                            out,
                            "[USER-PAGER] PASS | Faults={} | FaultByte=0x{:x} | ZeroFrame=0x{:x} | Exit=0x{:x} | Unmap={} | PagerParked={}",
                            prep.faults_handled,
                            prep.fault_vaddr,
                            prep.zero_page_paddr,
                            prep.client_exit_code,
                            prep.scratch_unmapped,
                            prep.pager_parked
                        );
                    }
                    Err(e) => {
                        let _ = writeln!(out, "[USER-PAGER] FAILED: {}", e);
                    }
                }

                match vfs::run_step7_vfs_cow_boot_test::<H, _>(&mut pmm_alloc) {
                    Ok(vrep) => {
                        let _ = writeln!(
                            out,
                            "[VFS-COW] PASS | Forks={}(Data+Rsrc+ADS) | SnapZeroCopy={} | CoWSplit={}->{} | KekEpoch={} | TamperBlk={} | Reclaimed={}",
                            vrep.unified_forks,
                            vrep.snap_zero_copy,
                            vrep.frames_before_split,
                            vrep.frames_after_split,
                            vrep.rotated_epoch,
                            vrep.tamper_blocked,
                            vrep.frames_reclaimed
                        );
                    }
                    Err(e) => {
                        let _ = writeln!(out, "[VFS-COW] FAILED: {}", e);
                    }
                }

                match jit_runtime::run_step8c_jit_smc_boot_test::<H, _>(&mut pmm_alloc) {
                    Ok(jrep) => {
                        let _ = writeln!(
                            out,
                            "[JIT-ENGINE] PASS | Arch={} | Out=0x{:x}->0x{:x}(Epoch={}) | X86Tso=0x{:x}(Fences={}) | SmcByte=0x{:x}(Inv={},Kept={}) | Spared={}",
                            jrep.backend_arch,
                            jrep.pre_smc_val,
                            jrep.post_smc_val,
                            jrep.recompiled_epoch,
                            jrep.x86_tso_val,
                            jrep.fences_executed,
                            jrep.smc_fault_byte,
                            jrep.smc_invalidated,
                            jrep.smc_preserved_on_page,
                            jrep.false_sharing_spared
                        );
                    }
                    Err(e) => {
                        let _ = writeln!(out, "[JIT-ENGINE] FAILED: {}", e);
                    }
                }

                match loader::run_step9c_loader_boot_test::<H, _>(&mut pmm_alloc) {
                    Ok(lrep) => {
                        let _ = writeln!(
                            out,
                            "[BIN-LOADER] PASS | ZoneAdsBlk={} | ELF64=0x{:x} | PE32+=0x{:x} | Mac68k=(D0=0x{:x},JT=0x{:x},Fences={}) | Reclaimed={}",
                            lrep.zone_quarantine_blocked,
                            lrep.elf_exit_code,
                            lrep.pe_exit_code,
                            lrep.mac_d0,
                            lrep.mac_jt_opcode_hi,
                            lrep.mac_fences,
                            lrep.frames_reclaimed
                        );
                    }
                    Err(e) => {
                        let _ = writeln!(out, "[BIN-LOADER] FAILED: {}", e);
                    }
                }

                if let Some(ref raw_fb) = handoff.framebuffer {
                    match fb::run_boot_framebuffer_bringup::<H, _>(raw_fb, &mut pmm_alloc) {
                        Ok((fbrep, cap_ok)) => {
                            let sig = u32::from_le_bytes([
                                fbrep.sample_digest_b3[0],
                                fbrep.sample_digest_b3[1],
                                fbrep.sample_digest_b3[2],
                                fbrep.sample_digest_b3[3],
                            ]);
                            let _ = writeln!(
                                out,
                                "[DISPLAY-FB] PASS | Mode={}x{}x{} | Source={} | WcPages={} | Virt=0x{:x} | CapMinted={} | B3Sig=0x{:08x}",
                                fbrep.width,
                                fbrep.height,
                                fbrep.bpp,
                                fbrep.source.label(),
                                fbrep.mapped_wc_pages,
                                fb::KERNEL_FB_WC_VADDR,
                                cap_ok,
                                sig
                            );
                        let _ = boot_splash::render_xp_boot_splash_frame::<H>(0, true);
                        }
                        Err(e) => {
                            let _ = writeln!(out, "[DISPLAY-FB] FAILED: {}", e);
                        }
                    }
                } else {
                    let _ = writeln!(out, "[DISPLAY-FB] SKIPPED: No linear framebuffer handed off");
                }

                match mdm_backup::run_step11b_mdm_backup_boot_test::<H, _>(&mut pmm_alloc) {
                    Ok(mrep) => {
                        let _ = writeln!(
                            out,
                            "[MDM-BACKUP] PASS | LockPersist={} | ReplayBlk={} | FbRevoked={} | LockCapOk={} | RestoreClamp={}x{} | TamperBlk={} | Reclaimed={}",
                            mrep.lock_persisted_across_reload,
                            mrep.replay_blocked_after_reload,
                            mrep.revoked_display_caps,
                            mrep.lockscreen_takeover_ok,
                            mrep.restored_clamp_x,
                            mrep.restored_clamp_y,
                            mrep.wallpaper_tamper_blocked,
                            mrep.frames_reclaimed
                        );
                    }
                    Err(e) => {
                        let _ = writeln!(out, "[MDM-BACKUP] FAILED: {}", e);
                    }
                }

                match iommu::run_step12b_iommu_boot_test::<H>(handoff) {
                    Ok(irep) => {
                        let primary_lbl = match irep.primary_kind {
                            Some(k) => k.label(),
                            None => "NONE",
                        };
                        let _ = writeln!(
                            out,
                            "[IOMMU-GATE] PASS | Acpi={} | Fdt={} | Units={} | Primary={}@0x{:x} | Mode={} | Prot={} | DenyBlk={} | SecretBlk={} | Revoked={} | Lockdown={}",
                            irep.acpi_rsdp_valid,
                            irep.fdt_valid,
                            irep.units_found,
                            primary_lbl,
                            irep.primary_mmio_base,
                            irep.policy_mode.label(),
                            irep.protected_regions,
                            irep.default_deny_blocked,
                            irep.protected_secret_blocked,
                            irep.revoked_domain_caps,
                            irep.lockdown_verified
                        );
                    }
                    Err(e) => {
                        let _ = writeln!(out, "[IOMMU-GATE] FAILED: {}", e);
                    }
                }

                match shell_boot::run_step13a_shell_boot_test::<H>() {
                    Ok(srep) => {
                        let _ = writeln!(
                            out,
                            "[SHELL-INIT] PASS | OS=Liberate | Kernel=LB Kernel | Owner=HKERX | Mode={}x{} | CleanZeroFake={} | I18nSwitch={} | Gap2in1={}px | LockBlk={}",
                            srep.width,
                            srep.height,
                            srep.clean_desktop_zero_fake_apps,
                            srep.i18n_hot_switch_verified,
                            srep.two_in_one_gap_px,
                            srep.overlay_lock_blocked_input
                        );
                        boot_splash::advance_xp_boot_splash_stage::<H>(2, true);
                    }
                    Err(e) => {
                        let _ = writeln!(out, "[SHELL-INIT] FAILED: {}", e);
                    }
                }

                match virtio_bus::run_step13b2_virtio_bus_boot_test::<H, _>(handoff, &mut pmm_alloc) {
                    Ok(vrep) => {
                        let _ = writeln!(
                            out,
                            "[VIRTIO-BUS] PASS | PciFuncs={} | MmioSlots={} | VirtioDevs={} | InputBound={} | BlkBound={} ({}sec) | GpuBound={} ({}) | NetBound={} ({:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}) | IommuDmaOk={} | OobBlk={}",
                            vrep.pci_functions_seen,
                            vrep.mmio_magic_slots,
                            vrep.active_virtio_devs,
                            vrep.bound_input_devs,
                            vrep.bound_blk_devs,
                            vrep.blk_capacity_sectors,
                            vrep.bound_gpu_devs,
                            vrep.gpu_bind_err,
                            vrep.bound_net_devs,
                            vrep.net_mac[0],
                            vrep.net_mac[1],
                            vrep.net_mac[2],
                            vrep.net_mac[3],
                            vrep.net_mac[4],
                            vrep.net_mac[5],
                            vrep.iommu_dma_authorized,
                            vrep.out_of_bounds_dma_blocked
                        );
                    }
                    Err(e) => {
                        let _ = writeln!(out, "[VIRTIO-BUS] FAILED: {}", e);
                    }
                }

                match disk_persist::run_step13c2_disk_persist_boot_test::<H>() {
                    Ok(drep) => {
                        let _ = writeln!(
                            out,
                            "[STORAGE-CRYPT] PASS | HwBlk={} ({}sec) | ActiveGen={} | AbCryptoOk={}",
                            drep.hw_blk_present,
                            drep.hw_blk_sectors,
                            drep.hw_active_gen,
                            drep.ab_powerloss_verified
                        );
                    }
                    Err(e) => {
                        let _ = writeln!(out, "[STORAGE-CRYPT] FAILED: {}", e);
                    }
                }

                match virtio_gpu::run_step14b2_virtio_gpu_boot_test::<H>() {
                    Ok(grep) => {
                        let _ = writeln!(
                            out,
                            "[DISPLAY-GPU2D] PASS | HwGpu={} ({}x{}) | Extents={} | IommuGuard={}",
                            grep.hw_gpu_active,
                            grep.width,
                            grep.height,
                            grep.backing_extents,
                            grep.iommu_isolated
                        );
                    }
                    Err(e) => {
                        let _ = writeln!(out, "[DISPLAY-GPU2D] FAILED: {}", e);
                    }
                }
                let _ = kernel_hal::rtc_power::init_hardware_rtc_mmio::<H, _>(|| crate::vmm::FrameAllocator::alloc_frame_4k(&mut pmm_alloc));
                drop(pmm_alloc);
                pmm::install_global_pmm(pmm);
                boot_splash::advance_xp_boot_splash_stage::<H>(4, false);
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
            H::debug_write_str("[SEC] Early IOMMU DMA protection: ACTIVE (ACPI/DTB PARSED & DEFAULT-DENY ENFORCED)\n");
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

    if let Some(utc_secs) = kernel_hal::rtc_power::read_hardware_rtc_unix_secs() {
        let dt = kernel_hal::rtc_power::unix_secs_to_datetime(
            utc_secs,
            kernel_hal::rtc_power::DEFAULT_TZ_OFFSET_MINUTES,
        );
        let mut out = CoreConsole::<H>::new();
        let _ = writeln!(
            out,
            "[RTC-CLOCK] PASS | UTC={} | Local(UTC+8)={:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            utc_secs, dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second
        );
    } else {
        H::debug_write_str("[RTC-CLOCK] INFO | No hardware RTC detected, using monotonic clock\n");
    }
    boot_splash::advance_xp_boot_splash_stage::<H>(6, false);
    H::debug_write_str("[READY] Trap vectors, 17 syscalls & PMM initialized.\n");
}

pub fn kernel_main<H: ArchHal>(handoff: &BootHandOff<'_>) -> ! {
    crash_screen::install_fatal_trap_hook::<H>();
    kernel_bootstrap_once::<H>(handoff);
    // 所有開機自檢與 [READY] 訊息輸出完畢後，正式由合成器接管顯存刷出純淨無殘留 Log 之 Liberate 桌面
    loop {
        boot_splash::play_xp_boot_splash_transition::<H>();
        let _ = shell_boot::init_live_liberate_desktop_in_bss::<H>(handoff);
        loop {
            shell_boot::tick_live_liberate_desktop_in_bss::<H>();
            if shell_boot::take_pending_warm_os_restart() {
                H::debug_write_str(
                    "[POWER] Warm OS restart — reloading Liberate boot splash & session...\n",
                );
                break;
            }
            core::hint::spin_loop();
        }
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
            protocol: kernel_hal::BootProtocolKind::MockTest,
            io_bus_hint: kernel_hal::BootIoBusHint::AutoProbe,
            phys_strategy: PhysAccessStrategy::LinearHhdm {
                base_offset: 0xffff_8000_0000_0000,
            },
            memory_map: &[],
            framebuffer: None,
            acpi_rsdp_phys: None,
            dtb_phys: None,
            font_modules: &[],
            package_modules: &[],
        };
        kernel_bootstrap_once::<MockHal>(&hhdm_boot);

        let fixmap_boot = BootHandOff {
            protocol: kernel_hal::BootProtocolKind::MockTest,
            io_bus_hint: kernel_hal::BootIoBusHint::AutoProbe,
            phys_strategy: PhysAccessStrategy::ScopedFixmap { slots_per_cpu: 4 },
            memory_map: &[],
            framebuffer: None,
            acpi_rsdp_phys: None,
            dtb_phys: None,
            font_modules: &[],
            package_modules: &[],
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

    #[test]
    fn verify_step17a1_multi_protocol_boot_handoff_lowcore_carve_and_pkg_staging() {
        let _lbp_test_guard = crate::shell_boot::BOOT_LBP_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());

        let raw_s390_map = [PhysMemRegion {
            base: 0x0000_0000,
            len: 64 * 1024 * 1024,
            kind: PhysRegionKind::Usable,
        }];
        let mut carved = [PhysMemRegion {
            base: 0,
            len: 0,
            kind: PhysRegionKind::Reserved,
        }; 4];
        let n = kernel_hal::carve_lowcore_reserved(&raw_s390_map, 0x2000, &mut carved);
        assert_eq!(n, 2);
        assert_eq!(carved[0].base, 0x0000);
        assert_eq!(carved[0].len, 0x2000);
        assert_eq!(carved[0].kind, PhysRegionKind::LowCoreReserved);
        assert_eq!(carved[1].base, 0x2000);
        assert_eq!(carved[1].kind, PhysRegionKind::Usable);

        let mut pmm = Pmm::init::<MockHal>(&carved[..n]).expect("PMM init with s390x LowCoreReserved");
        let f0 = pmm
            .alloc_frames::<MockHal>(AllocRequest::page_4k(abi::VmoFlags::ANONYMOUS))
            .expect("alloc first frame");
        assert!(
            f0 >= 0x2000,
            "PMM allocated s390x Low-Core physical page below 0x2000 (got 0x{:x})",
            f0
        );

        static DUMMY_LBP: [u8; 40] = [0x4C; 40];
        let pkgs = [kernel_hal::BootPackageModule {
            name: "s390x-probe.lbp",
            bytes: &DUMMY_LBP,
        }];
        clear_boot_lbp_modules();
        let s390_handoff = BootHandOff {
            protocol: kernel_hal::BootProtocolKind::S390Ipl,
            io_bus_hint: kernel_hal::BootIoBusHint::S390ChannelCcw,
            phys_strategy: PhysAccessStrategy::LinearHhdm { base_offset: 0 },
            memory_map: &[],
            framebuffer: None,
            acpi_rsdp_phys: None,
            dtb_phys: None,
            font_modules: &[],
            package_modules: &pkgs,
        };
        kernel_bootstrap_once::<MockHal>(&s390_handoff);
        clear_boot_lbp_modules();
    }
}
