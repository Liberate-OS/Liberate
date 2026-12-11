// kernel/core/src/shell_boot.rs
// 100% 零 unsafe：繼承自 kernel/core 頂層 #![forbid(unsafe_code)]

use crate::fb::{FramebufferManager, FRAMEBUFFER_MGR};
use abi::branding::{LiberatePalette, RgbColor};
use abi::ipc_proto::{
    AppPersonalityOrigin, DisplaySurfaceInfo, GlobalMenuBarExport, InputEventMsg,
    InputModalityMask, NavAction, ShellLayoutPolicy, TrustedOverlayKind, TrustedOverlayMsg,
};
use kernel_hal::ArchHal;
use services_compositor::{DirtyRegionSet, SceneBuilder, ScanlineSink};
use services_desktop_shell::LiberateDesktopShell;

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
    pub live_fb_rendered: bool,
    pub width: u32,
    pub height: u32,
    pub two_in_one_gap_px: i32,
    pub overlay_lock_blocked_input: bool,
    pub final_scene_cmds: usize,
    pub strips_flushed: usize,
}

/// 第 13A 步開機整合驗證與實機桌面渲染：驗證二合一熱變形、跨平台選單上移、MDM 覆蓋層鎖定，最後於 QEMU 顯存點亮 Liberate 官方桌面
#[inline(never)]
pub fn run_step13a_shell_boot_test<H: ArchHal>() -> Result<Step13aShellReport, &'static str> {
    let fbm = FRAMEBUFFER_MGR.lock();
    let (w, h, bpp, live_fb) = if fbm.is_mapped() {
        let info = fbm.info();
        (info.width, info.height, info.bpp, true)
    } else {
        (1024, 768, 32, false)
    };

    let surface = DisplaySurfaceInfo::desktop_default(w, h, bpp);
    let pc_modalities = InputModalityMask::POINTER
        .union(InputModalityMask::HW_KEYBOARD)
        .union(InputModalityMask::TOUCH);
    let mut shell = LiberateDesktopShell::new(surface, pc_modalities);
    let mut dirty = DirtyRegionSet::new(w, h);

    // 1. 模擬二合一平板拔除鍵盤：確認切換 TiledSplit 並經可中斷彈簧將色塊間距推至 18px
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
    if two_in_one_gap_px != 18 {
        return Err("2-in-1 spring gap failed to converge to 18px");
    }

    // 2. 模擬 MDM 遙距鎖屏受信任覆蓋層接管並阻斷一般導航輸入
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
    if allowed_while_locked {
        return Err("TrustedOverlay MdmRemoteLock failed to block shell input");
    }

    // 3. 解除覆蓋層、接回鍵盤滑鼠恢復 PC 混合桌面模式，上移 Win32 Visual Studio 全域選單並觸發非線性入場動畫
    shell.set_trusted_overlay(TrustedOverlayMsg::none(), &mut dirty);
    shell.handle_input(
        InputEventMsg::ModalityChanged {
            active_mask: pc_modalities,
        },
        &mut dirty,
    );
    let vs_menu = GlobalMenuBarExport::new(
        101,
        AppPersonalityOrigin::WindowsPe32Plus,
        "Visual Studio",
        &[
            ("File", 1),
            ("Edit", 2),
            ("View", 3),
            ("Build", 4),
            ("Debug", 5),
            ("Help", 6),
        ],
    );
    shell.hoist_window_menu(vs_menu, &mut dirty);
    shell.trigger_overview_entrance(&mut dirty);
    for tick in 1..=12 {
        shell.step_animations(24, 240, tick * 20, &mut dirty);
    }

    let mut scene = SceneBuilder::new(LiberatePalette::DEEP_CANVAS);
    shell.build_scene(&mut scene);
    let final_scene_cmds = scene.command_count();

    let mut strips_flushed = 0usize;
    if live_fb {
        dirty.mark_full();
        let mut sink = KernelWcFramebufferSink::<H>::new(&fbm);
        strips_flushed = scene.present_dirty(&dirty, &mut sink)?;
    }

    Ok(Step13aShellReport {
        live_fb_rendered: live_fb,
        width: w,
        height: h,
        two_in_one_gap_px,
        overlay_lock_blocked_input: !allowed_while_locked,
        final_scene_cmds,
        strips_flushed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fb::{FramebufferBootInfo, FramebufferFirmwareSource, KERNEL_FB_WC_VADDR};
    use crate::syscall::{BOOT_TEST_MUTEX, KERNEL_RUNTIME};
    use crate::usermode::create_isolated_user_pt;
    use crate::vmm::{FrameAllocator, PAGE_4K};
    use kernel_hal::{MockHal, PhysAddr};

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
        assert!(rep.live_fb_rendered);
        assert_eq!(rep.two_in_one_gap_px, 18);
        assert!(rep.overlay_lock_blocked_input);
        assert!(rep.strips_flushed >= 64);

        // 驗證頂部選單列左上像素已寫入 Liberate 官方主色 #363559 (0x00363559)
        let top_px = MockHal::with_phys_frame_mut(vram_base, 12, |vram| {
            u32::from_le_bytes([vram[0], vram[1], vram[2], vram[3]])
        })
        .unwrap();
        assert_eq!(top_px, 0x0036_3559);

        FRAMEBUFFER_MGR.lock().unmap_kernel_wc::<MockHal>().unwrap();
    }
}
