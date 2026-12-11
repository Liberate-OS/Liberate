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
    pub default_boot_is_desktop: bool,
    pub menubar_hidden_in_all_apps: bool,
    pub width: u32,
    pub height: u32,
    pub two_in_one_gap_px: i32,
    pub overlay_lock_blocked_input: bool,
    pub final_scene_cmds: usize,
    pub strips_flushed: usize,
}

/// 第 13A 步開機整合驗證與實機現代桌面渲染：
/// 1. 驗證預設進入正常桌面且頂部選單列可見
/// 2. 驗證點擊左下角 Taskbar 啟動按鈕後打開 All Apps 並自動收起隱藏頂部選單列
/// 3. 驗證二合一觸控彈簧間距與 MDM 鎖屏覆蓋層後，回到正常現代桌面並單次刷入顯存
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

    // 1. 確認開機預設為正常桌面（All Apps 未開啟，且頂部 macOS 式選單列顯示）
    let default_boot_is_desktop = !shell.is_all_apps_open() && shell.is_top_menubar_visible();
    if !default_boot_is_desktop {
        return Err("Liberate shell must boot into normal Desktop with visible Menu Bar");
    }

    // 2. 模擬點擊左下角 Taskbar 啟動按鈕 -> 進入 All Apps 並驗證頂部選單列如 Launchpad 般自動隱藏
    let start_btn = shell.start_button_rect();
    let sx = (start_btn.x + start_btn.w / 2) as i32;
    let sy = (start_btn.y + start_btn.h / 2) as i32;
    shell.handle_input(
        InputEventMsg::PointerButton {
            button: 0,
            pressed: true,
            x: sx,
            y: sy,
        },
        &mut dirty,
    );
    if !shell.is_all_apps_open() {
        return Err("Bottom-left Taskbar button failed to open All Apps");
    }
    for tick in 1..=16 {
        shell.step_animations(40, 240, tick * 20, &mut dirty);
    }
    let menubar_hidden_in_all_apps = !shell.is_top_menubar_visible();
    if !menubar_hidden_in_all_apps {
        return Err("Top Menu Bar failed to hide when entering All Apps screen");
    }

    // 3. 驗證二合一觸控模態熱切換與 MDM 受信任覆蓋層輸入攔截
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

    // 4. 解除鎖定並再次點擊左下角啟動按鈕返回正常桌面，恢復頂部選單列與游標位置後渲染至 QEMU 顯存
    shell.set_trusted_overlay(TrustedOverlayMsg::none(), &mut dirty);
    shell.handle_input(
        InputEventMsg::ModalityChanged {
            active_mask: pc_modalities,
        },
        &mut dirty,
    );
    shell.handle_input(
        InputEventMsg::PointerButton {
            button: 0,
            pressed: true,
            x: sx,
            y: sy,
        },
        &mut dirty,
    );
    shell.handle_input(
        InputEventMsg::PointerMove {
            x: (w as i32 * 58) / 100,
            y: (h as i32 * 56) / 100,
        },
        &mut dirty,
    );
    for _ in 0..16 {
        shell.step_animations(40, 240, 240, &mut dirty);
    }
    if shell.is_all_apps_open() || !shell.is_top_menubar_visible() {
        return Err("Failed to return to normal Desktop and restore Menu Bar");
    }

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
        default_boot_is_desktop,
        menubar_hidden_in_all_apps,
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
        assert!(rep.default_boot_is_desktop);
        assert!(rep.menubar_hidden_in_all_apps);
        assert_eq!(rep.two_in_one_gap_px, 18);
        assert!(rep.overlay_lock_blocked_input);
        assert!(rep.strips_flushed >= 64);

        // 驗證頂部毛玻璃選單列已與極光桌布混色寫入顯存（非全黑空畫面）
        let top_px = MockHal::with_phys_frame_mut(vram_base, 12, |vram| {
            u32::from_le_bytes([vram[0], vram[1], vram[2], vram[3]])
        })
        .unwrap();
        assert_ne!(top_px, 0);

        FRAMEBUFFER_MGR.lock().unmap_kernel_wc::<MockHal>().unwrap();
    }
}
