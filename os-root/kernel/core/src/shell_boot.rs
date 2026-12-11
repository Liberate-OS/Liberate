// kernel/core/src/shell_boot.rs
// 100% 零 unsafe：繼承自 kernel/core 頂層 #![forbid(unsafe_code)]

use crate::fb::{FramebufferManager, FRAMEBUFFER_MGR};
use crate::iommu::IOMMU_GATE;
use abi::branding::{LiberatePalette, RgbColor};
use abi::ipc_proto::{
    DisplaySurfaceInfo, InputEventMsg, InputModalityMask, NavAction, ShellLayoutPolicy,
    TrustedOverlayKind, TrustedOverlayMsg,
};
use kernel_hal::{ArchHal, BootHandOff, PhysRegionKind};
use services_compositor::{DirtyRegionSet, RenderBackendTier, SceneBuilder, ScanlineSink};
use services_desktop_shell::{LiberateDesktopShell, ShellSystemTelemetry, SystemAppId};
use services_i18n::{DialectId, LanguageProfile, LocaleId};

struct KernelWcFramebufferSink<'a, H: ArchHal> {
    fbm: &'a FramebufferManager,
    _marker: core::marker::PhantomData<H>,
}

impl<'a, H: ArchHal> KernelWcFramebufferSink<'a, H> {
    const fn new(fbm: &'a FramebufferManager) -> Self {
        Self {
            fbm,
            _marker: core::marker::PhantomData,
        }
    }
}

impl<'a, H: ArchHal> ScanlineSink for KernelWcFramebufferSink<'a, H> {
    fn write_rgb_strip(&mut self, x: u32, y: u32, pixels: &[RgbColor]) -> Result<(), &'static str> {
        self.fbm
            .present_rgb_span::<H>(x, y, pixels)
            .map_err(|_| "present_rgb_span to WC framebuffer failed")
    }

    fn flush(&mut self) {
        H::flush_write_combining_buffer();
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Step13aShellReport {
    pub live_fb_ready: bool,
    pub clean_desktop_zero_fake_apps: bool,
    pub i18n_hot_switch_verified: bool,
    pub menubar_hidden_in_all_apps: bool,
    pub width: u32,
    pub height: u32,
    pub two_in_one_gap_px: i32,
    pub overlay_lock_blocked_input: bool,
    pub final_scene_cmds: usize,
}

/// 開機階段純邏輯自檢（不提前寫入顯存，避免後續 [READY] 等開機 Log 覆寫污染桌面畫面）
#[inline(never)]
pub fn run_step13a_shell_boot_test<H: ArchHal>() -> Result<Step13aShellReport, &'static str> {
    let (w, h, bpp, live_fb_ready) = {
        let fbm = FRAMEBUFFER_MGR.lock();
        if fbm.is_mapped() {
            let info = fbm.info();
            (info.width, info.height, info.bpp, true)
        } else {
            (1024, 768, 32, false)
        }
    };

    let surface = DisplaySurfaceInfo::desktop_default(w, h, bpp);
    let pc_modalities = InputModalityMask::POINTER
        .union(InputModalityMask::HW_KEYBOARD)
        .union(InputModalityMask::TOUCH);
    let mut shell = LiberateDesktopShell::new(surface, pc_modalities);
    let mut dirty = DirtyRegionSet::new(w, h);

    // 1. 驗證開機為乾淨真實桌面（0 假 App、0 假開啟視窗、繁體中文預設）
    let clean_ok = shell.installed_external_app_count() == 0
        && shell.open_window_count() == 0
        && !shell.is_all_apps_open()
        && shell.is_top_menubar_visible()
        && shell.locale() == LocaleId::ZhHk;
    if !clean_ok {
        return Err("Desktop shell initial clean state check failed");
    }

    // 2. 驗證真實開啟「系統設定」視窗，測試繁中(廣東話) / 韓文(濟州語) / 日文(關西腔) / 英文熱切換且 UI 保持標準書面語
    let wid = shell.launch_or_focus_app(SystemAppId::Settings, &mut dirty);
    if wid == 0 || shell.open_window_count() != 1 || shell.active_menubar_title() != "系統設定" {
        return Err("Real Settings window launch or menu hoisting failed");
    }
    let yue_ok = shell.dialect() == DialectId::YueHk
        && shell.export_voice_ai_locale_payload().dialect_str() == "yue-HK";
    shell.set_locale(LocaleId::KoKr, &mut dirty);
    let jeju_ok = shell.set_dialect(DialectId::JjeKr, &mut dirty)
        && shell.active_menubar_title() == "시스템 설정"
        && shell.export_voice_ai_locale_payload().dialect_str() == "jje-KR";
    shell.set_locale(LocaleId::JaJp, &mut dirty);
    let kansai_ok = shell.set_dialect(DialectId::JaKansai, &mut dirty)
        && shell.active_menubar_title() == "システム設定"
        && shell.export_voice_ai_locale_payload().dialect_str() == "ja-kansai";
    shell.set_locale(LocaleId::EnUs, &mut dirty);
    let en_ok = shell.active_menubar_title() == "System Settings";
    shell.set_locale(LocaleId::ZhHk, &mut dirty);
    let zh_ok = shell.set_dialect(DialectId::YueHk, &mut dirty)
        && shell.active_menubar_title() == "系統設定";
    shell.close_window(wid, &mut dirty);
    let i18n_hot_switch_verified =
        yue_ok && jeju_ok && kansai_ok && en_ok && zh_ok && shell.open_window_count() == 0;
    if !i18n_hot_switch_verified {
        return Err("Multi-language hot switch or window close lifecycle failed");
    }

    // 3. 驗證左下角啟動按鈕打開「所有應用程式」並自動隱藏頂部選單列
    let start_btn = shell.start_button_rect();
    shell.handle_input(
        InputEventMsg::PointerButton {
            button: 0,
            pressed: true,
            x: (start_btn.x + start_btn.w / 2) as i32,
            y: (start_btn.y + start_btn.h / 2) as i32,
        },
        &mut dirty,
    );
    for tick in 1..=16 {
        shell.step_animations(40, 240, tick * 20, &mut dirty);
    }
    let menubar_hidden_in_all_apps = shell.is_all_apps_open() && !shell.is_top_menubar_visible();
    if !menubar_hidden_in_all_apps {
        return Err("Top Menu Bar failed to hide in All Apps mode");
    }

    // 4. 驗證二合一觸控彈簧與 MDM 鎖屏覆蓋層輸入阻斷
    shell.handle_input(
        InputEventMsg::ModalityChanged {
            active_mask: InputModalityMask::TOUCH,
        },
        &mut dirty,
    );
    if shell.layout_policy() != ShellLayoutPolicy::TiledSplit {
        return Err("2-in-1 touch modality failed to switch to TiledSplit");
    }
    for _ in 0..16 {
        shell.step_animations(40, 240, 240, &mut dirty);
    }
    let two_in_one_gap_px = shell.card_gap_px();

    shell.set_trusted_overlay(
        TrustedOverlayMsg::new(
            TrustedOverlayKind::MdmRemoteLock,
            true,
            3,
            "DEVICE LOCKED BY HKERX MDM",
        ),
        &mut dirty,
    );
    let allowed_while_locked = shell.handle_input(
        InputEventMsg::SemanticNav {
            action: NavAction::Right,
        },
        &mut dirty,
    );

    shell.set_trusted_overlay(TrustedOverlayMsg::none(), &mut dirty);
    shell.set_all_apps_open(false, &mut dirty);
    for _ in 0..16 {
        shell.step_animations(40, 240, 240, &mut dirty);
    }
    let mut scene = SceneBuilder::new(LiberatePalette::DEEP_CANVAS);
    shell.build_scene(&mut scene);

    Ok(Step13aShellReport {
        live_fb_ready,
        clean_desktop_zero_fake_apps: clean_ok,
        i18n_hot_switch_verified,
        menubar_hidden_in_all_apps,
        width: w,
        height: h,
        two_in_one_gap_px,
        overlay_lock_blocked_input: !allowed_while_locked,
        final_scene_cmds: scene.command_count(),
    })
}

/// 於所有開機串口與終端 Log（含 `[READY]`）全部列印完畢後呼叫：獨佔接管顯存並呈現 100% 純淨無殘留文字之 Liberate 桌面
#[inline(never)]
pub fn present_live_liberate_desktop<H: ArchHal>(handoff: &BootHandOff<'_>) -> usize {
    let fbm = FRAMEBUFFER_MGR.lock();
    if !fbm.is_mapped() {
        return 0;
    }
    let info = fbm.info();

    let mut usable_bytes: u64 = 0;
    for r in handoff.memory_map {
        if matches!(
            r.kind,
            PhysRegionKind::Usable | PhysRegionKind::BootloaderReclaimable
        ) {
            usable_bytes = usable_bytes.saturating_add(r.len);
        }
    }

    let arch_name = match H::user_code_arch_id() {
        1 => "x86_64",
        2 => "aarch64",
        3 => "riscv64",
        _ => "generic",
    };

    let (iommu_mode_name, iommu_units, protected_dma_regions) = {
        let gate = IOMMU_GATE.lock();
        (
            gate.policy_mode().label(),
            gate.unit_count() as u8,
            gate.protected_region_count() as u8,
        )
    };

    let telemetry = ShellSystemTelemetry {
        arch_name,
        firmware_name: info.source.label(),
        usable_ram_mib: ((usable_bytes >> 20) as u32).max(64),
        iommu_mode_name,
        iommu_units,
        protected_dma_regions,
        backend_tier: RenderBackendTier::SoftwareVbeGop,
    };

    let surface = DisplaySurfaceInfo::desktop_default(info.width, info.height, info.bpp);
    let modalities = InputModalityMask::POINTER
        .union(InputModalityMask::HW_KEYBOARD)
        .union(InputModalityMask::TOUCH);
    let shell = LiberateDesktopShell::new_with_profile(surface, modalities, LanguageProfile::new(LocaleId::ZhHk, DialectId::YueHk), telemetry);

    let mut dirty = DirtyRegionSet::new(info.width, info.height);
    dirty.mark_full();
    let mut scene = SceneBuilder::new(LiberatePalette::DEEP_CANVAS);
    shell.build_scene(&mut scene);

    let mut sink = KernelWcFramebufferSink::<H>::new(&fbm);
    scene.present_dirty(&dirty, &mut sink).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fb::{FramebufferBootInfo, FramebufferFirmwareSource, KERNEL_FB_WC_VADDR};
    use crate::syscall::{BOOT_TEST_MUTEX, KERNEL_RUNTIME};
    use crate::usermode::create_isolated_user_pt;
    use crate::vmm::{FrameAllocator, PAGE_4K};
    use kernel_hal::{MockHal, PhysAccessStrategy, PhysAddr};

    struct BumpAlloc(PhysAddr);
    impl FrameAllocator for BumpAlloc {
        fn alloc_frame_4k(&mut self) -> Option<PhysAddr> {
            let p = self.0;
            self.0 += PAGE_4K;
            let _ = MockHal::with_phys_frame_mut(p, 12, |b| b.fill(0));
            Some(p)
        }
        fn free_frame_4k(&mut self, _paddr: PhysAddr) {}
    }

    #[test]
    fn verify_step13a_kernel_fb_live_compositor_and_trusted_overlay_bridge() {
        let _b = BOOT_TEST_MUTEX.lock();
        KERNEL_RUNTIME.lock().reset();
        let mut alloc = BumpAlloc(0x01B0_0000);
        let vram_base: PhysAddr = 0xFD10_0000;
        for p in 0..8 {
            MockHal::with_phys_frame_mut(vram_base + p * PAGE_4K, 12, |b| b.fill(0)).unwrap();
        }
        let pt_root = create_isolated_user_pt::<MockHal, _>(&mut alloc).unwrap();
        {
            let mut fbm = FRAMEBUFFER_MGR.lock();
            let info = FramebufferBootInfo {
                phys_base: vram_base,
                width: 128,
                height: 64,
                pitch: 512,
                bpp: 32,
                red_mask_size: 8,
                red_mask_shift: 16,
                green_mask_size: 8,
                green_mask_shift: 8,
                blue_mask_size: 8,
                blue_mask_shift: 0,
                source: FramebufferFirmwareSource::UefiGop,
            };
            fbm.init_and_map_wc::<MockHal, _>(info, Some(pt_root), KERNEL_FB_WC_VADDR, &mut alloc)
                .unwrap();
        }

        let rep = run_step13a_shell_boot_test::<MockHal>().unwrap();
        assert!(rep.live_fb_ready);
        assert!(rep.clean_desktop_zero_fake_apps);
        assert!(rep.i18n_hot_switch_verified);
        assert!(rep.menubar_hidden_in_all_apps);
        assert_eq!(rep.two_in_one_gap_px, 20);
        assert!(rep.overlay_lock_blocked_input);

        let handoff = BootHandOff {
            phys_strategy: PhysAccessStrategy::LinearHhdm { base_offset: 0 },
            memory_map: &[],
            framebuffer: None,
            acpi_rsdp_phys: None,
            dtb_phys: None,
        };
        let strips = present_live_liberate_desktop::<MockHal>(&handoff);
        assert!(strips >= 64);

        let top_px = MockHal::with_phys_frame_mut(vram_base, 12, |vram| {
            u32::from_le_bytes([vram[0], vram[1], vram[2], vram[3]])
        })
        .unwrap();
        assert_ne!(top_px, 0);

        FRAMEBUFFER_MGR.lock().unmap_kernel_wc::<MockHal>().unwrap();
    }
}
