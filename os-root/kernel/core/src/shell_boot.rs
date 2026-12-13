// kernel/core/src/shell_boot.rs
// 100% 零 unsafe：繼承自 kernel/core 頂層 #![forbid(unsafe_code)]

use crate::fb::{FramebufferManager, FRAMEBUFFER_MGR};
use crate::iommu::IOMMU_GATE;
use crate::disk_persist::{
    commit_record_atomic_to_disk, live_commit_persisted_state, live_load_persisted_state,
    load_latest_record_from_disk, BlockDeviceIo, DiskPersistError, PersistedSystemRecord,
    DEFAULT_DISK_VOLUME_KEY, MIN_PERSIST_DISK_SECTORS,
};
use crate::virtio_bus::{live_blk_capacity_sectors, poll_all_live_virtio_inputs};
use crate::virtio_gpu::{
    live_gpu_backing_extents, live_gpu_dimensions, live_gpu_flushed_rects,
    live_gpu_is_active, present_scene_to_bound_gpu, present_scene_to_live_virtio_gpu,
    BoundVirtioGpu, GpuBackingStore,
};
use services_virtio_core::VirtioTransport;
use kernel_hal::virtio_mmio_pio::monotonic_micros;
use abi::branding::{LiberatePalette, RgbColor, RgbaColor};
use abi::ipc_proto::{
    DisplaySurfaceInfo, InputEventMsg, InputModalityMask, NavAction, ShellLayoutPolicy,
    TrustedOverlayKind, TrustedOverlayMsg, assess_hardware_visual_tier};
use kernel_hal::sync::SpinLock;
use kernel_hal::{ArchHal, BootHandOff, PhysRegionKind};
use services_compositor::{DirtyRegionSet, RenderBackendTier, SceneBuilder, ScanlineSink, WallpaperCache, Rect};
use kernel_hal::rtc_power::{read_hardware_rtc_unix_secs, system_power_action, SystemPowerAction};
use services_desktop_shell::{ShellPowerAction, LiberateDesktopShell, ShellSystemTelemetry, SystemAppId};
use services_i18n::{DialectId, LanguageProfile, LocaleId};

pub(crate) struct KernelWcFramebufferSink<'a, H: ArchHal> {
    fbm: &'a FramebufferManager,
    _marker: core::marker::PhantomData<H>,
}

impl<'a, H: ArchHal> KernelWcFramebufferSink<'a, H> {
    pub(crate) const fn new(fbm: &'a FramebufferManager) -> Self {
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
    if !live_gpu_is_active() && !fbm.is_mapped() {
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
    let mut wp_cache = WALLPAPER_CACHE.lock();
    scene.present_dirty_with_cache(&dirty, &mut sink, &mut wp_cache).unwrap_or(0)
}


pub(crate) static WALLPAPER_CACHE: SpinLock<WallpaperCache> = SpinLock::new(WallpaperCache::new());

const KEY_F12_MDM_TOGGLE: u16 = 88;

/// 實機互動桌面會話：負責合併高頻游標封包、推進 60 FPS 非線性動畫並僅將髒矩形刷入 Write-Combining 顯存
pub struct LiveDesktopSession {
    shell: LiberateDesktopShell,
    dirty: DirtyRegionSet,
    animating: bool,
    anim_elapsed_ms: u32,
    last_frame_us: u64,
    rtc_boot_unix_secs: Option<u64>,
    rtc_boot_mono_us: u64,
    last_rtc_sec: u64,
    mdm_demo_locked: bool,
    persisted: PersistedSystemRecord,
    persist_dirty: bool,
    disk_sectors: u64,
    disk_generation: u64,
    disk_sync_count: u32,
    terminal_sync_feedback: bool,
    use_virtio_gpu: bool,
}

impl LiveDesktopSession {
    pub const fn shell(&self) -> &LiberateDesktopShell {
        &self.shell
    }

    pub const fn disk_generation(&self) -> u64 {
        self.disk_generation
    }

    pub const fn disk_sync_count(&self) -> u32 {
        self.disk_sync_count
    }

    pub const fn persisted_record(&self) -> PersistedSystemRecord {
        self.persisted
    }

    pub const fn is_using_virtio_gpu(&self) -> bool {
        self.use_virtio_gpu
    }

    fn sync_shell_gpu_telemetry(&mut self) {
        if self.use_virtio_gpu {
            if let Some((gw, gh)) = live_gpu_dimensions() {
                self.shell.set_gpu_telemetry(
                    true,
                    gw,
                    gh,
                    live_gpu_backing_extents() as u16,
                    live_gpu_flushed_rects(),
                );
            }
        }
    }

    /// 將當前桌面髒矩形渲染並局部刷新至指定 `BoundVirtioGpu`（供無 GOP 單測與自訂管線驗證）
    pub fn present_dirty_to_bound_gpu<H: ArchHal, T: VirtioTransport>(
        &mut self,
        gpu: &mut BoundVirtioGpu<T>,
        backing: &mut GpuBackingStore,
    ) -> Result<u32, &'static str> {
        if self.dirty.is_empty() {
            return Ok(0);
        }
        self.shell.set_gpu_telemetry(
            true,
            gpu.width,
            gpu.height,
            gpu.backing_extents as u16,
            gpu.driver.flushed_rects(),
        );
        let mut scene = SceneBuilder::new(LiberatePalette::DEEP_CANVAS);
        self.shell.build_scene(&mut scene);
        let flushed = {
            let mut cache = WALLPAPER_CACHE.lock();
            present_scene_to_bound_gpu::<H, T>(gpu, backing, &scene, &self.dirty, &mut cache)?
        };
        self.shell.set_gpu_telemetry(
            true,
            gpu.width,
            gpu.height,
            gpu.backing_extents as u16,
            gpu.driver.flushed_rects(),
        );
        self.dirty.clear();
        Ok(flushed)
    }

    fn sync_shell_storage_telemetry(&mut self) {
        self.shell.set_storage_telemetry(
            self.disk_sectors,
            self.disk_generation,
            self.disk_sync_count,
            self.persisted.cow_vfs_epoch,
            self.mdm_demo_locked,
            self.persisted.mdm_policy_seq,
        );
    }

    /// 將硬碟載入之 `PersistedSystemRecord` 套用至當前桌面（語言、方言、輸入法、視覺特效與 MDM 鎖屏）
    pub fn apply_persisted_record(&mut self, rec: PersistedSystemRecord) {
        self.shell.set_language_profile(rec.lang_profile, &mut self.dirty);
        self.shell.set_input_method(rec.input_method, &mut self.dirty);
        if rec.vfx_user_overridden {
            self.shell.set_visual_effects(rec.visual_effects, &mut self.dirty);
        }
        self.mdm_demo_locked = rec.mdm_locked;
        if rec.mdm_locked {
            let msg = if rec.mdm_lock_msg_str().is_empty() {
                "MDM REMOTE LOCK ACTIVE (PRESS F12 TO UNLOCK)"
            } else {
                rec.mdm_lock_msg_str()
            };
            self.shell.set_trusted_overlay(
                TrustedOverlayMsg::new(
                    TrustedOverlayKind::MdmRemoteLock,
                    true,
                    rec.mdm_policy_seq.max(4) as _,
                    msg,
                ),
                &mut self.dirty,
            );
        } else {
            self.shell
                .set_trusted_overlay(TrustedOverlayMsg::none(), &mut self.dirty);
        }
        self.persisted = rec;
        self.persist_dirty = false;
        self.sync_shell_storage_telemetry();
    }

    /// 供實機與冷重開機測試使用：從指定區塊裝置還原最新完好加密槽位
    pub fn restore_from_block_device<D: BlockDeviceIo>(
        &mut self,
        dev: &mut D,
    ) -> Result<u64, DiskPersistError> {
        self.disk_sectors = dev.capacity_sectors();
        let loaded = load_latest_record_from_disk(dev, &DEFAULT_DISK_VOLUME_KEY, None)?;
        self.disk_generation = loaded.generation;
        self.apply_persisted_record(loaded.record);
        Ok(loaded.generation)
    }

    /// 供實機與冷重開機測試使用：若狀態有異動則原子寫入非活動槽位並 FLUSH
    pub fn sync_to_block_device<D: BlockDeviceIo>(
        &mut self,
        dev: &mut D,
    ) -> Result<u64, DiskPersistError> {
        let (_slot, new_gen) = commit_record_atomic_to_disk(
            dev,
            &DEFAULT_DISK_VOLUME_KEY,
            &self.persisted,
            b"/sys/cloud.bak:live-cow-sync",
        )?;
        self.disk_sectors = dev.capacity_sectors();
        self.persist_dirty = false;
        self.disk_generation = new_gen;
        self.disk_sync_count = self.disk_sync_count.saturating_add(1);
        self.sync_shell_storage_telemetry();
        if self.terminal_sync_feedback {
            self.terminal_sync_feedback = false;
            self.shell.notify_terminal_sync_done(new_gen, &mut self.dirty);
        }
        Ok(new_gen)
    }

    fn flush_persisted_if_dirty<H: ArchHal>(&mut self) {
        if !self.persist_dirty {
            return;
        }
        self.persist_dirty = false;
        if live_blk_capacity_sectors() < MIN_PERSIST_DISK_SECTORS {
            return;
        }
        self.disk_sectors = live_blk_capacity_sectors();
        if let Ok((_slot, new_gen)) =
            live_commit_persisted_state::<H>(&self.persisted, b"/sys/cloud.bak:live-cow-sync")
        {
            self.disk_generation = new_gen;
            self.disk_sync_count = self.disk_sync_count.saturating_add(1);
            self.sync_shell_storage_telemetry();
            if self.terminal_sync_feedback {
                self.terminal_sync_feedback = false;
                self.shell.notify_terminal_sync_done(new_gen, &mut self.dirty);
            }
        }
    }

    /// 注入一批 `InputEventMsg`（自動合併連續 `PointerMove` 以達成微秒級零延遲游標跟隨）
    pub fn apply_input_batch(&mut self, msgs: &[InputEventMsg]) {
        let prev_profile = self.shell.language_profile();
        let prev_ime = self.shell.input_method();
        let prev_vfx = self.shell.visual_effects();
        let prev_mdm = self.mdm_demo_locked;
        let mut i = 0usize;
        while i < msgs.len() {
            let msg = msgs[i];
            if matches!(msg, InputEventMsg::PointerMove { .. })
                && i + 1 < msgs.len()
                && matches!(msgs[i + 1], InputEventMsg::PointerMove { .. })
            {
                i += 1;
                continue;
            }
            if let InputEventMsg::KeyInput {
                keycode: KEY_F12_MDM_TOGGLE,
                pressed: true,
                ..
            } = msg
            {
                self.mdm_demo_locked = !self.mdm_demo_locked;
                if self.mdm_demo_locked {
                    self.shell.set_trusted_overlay(
                        TrustedOverlayMsg::new(
                            TrustedOverlayKind::MdmRemoteLock,
                            true,
                            4,
                            "MDM REMOTE LOCK ACTIVE (PRESS F12 TO UNLOCK)",
                        ),
                        &mut self.dirty,
                    );
                } else {
                    self.shell
                        .set_trusted_overlay(TrustedOverlayMsg::none(), &mut self.dirty);
                }
                i += 1;
                continue;
            }

            self.shell.handle_input(msg, &mut self.dirty);
            if self.shell.has_active_animations() && !self.animating {
                self.animating = true;
                self.anim_elapsed_ms = 0;
                self.last_frame_us = monotonic_micros();
            }
            i += 1;
        }

        let cur_profile = self.shell.language_profile();
        let cur_ime = self.shell.input_method();
        let cur_vfx = self.shell.visual_effects();
        let cur_mdm = self.mdm_demo_locked;

        if cur_profile != prev_profile
            || cur_ime != prev_ime
            || cur_vfx != prev_vfx
            || cur_mdm != prev_mdm
        {
            self.persisted.lang_profile = cur_profile;
            self.persisted.input_method = cur_ime;
            if cur_vfx != prev_vfx {
                self.persisted.visual_effects = cur_vfx;
                self.persisted.vfx_user_overridden = true;
            }
            if cur_mdm != prev_mdm {
                self.persisted.mdm_locked = cur_mdm;
                self.persisted.mdm_policy_seq = self.persisted.mdm_policy_seq.saturating_add(1);
                if cur_mdm {
                    self.persisted
                        .set_mdm_lock_msg("MDM REMOTE LOCK ACTIVE (PRESS F12 TO UNLOCK)");
                } else {
                    self.persisted.set_mdm_lock_msg("");
                }
            }
            self.persisted.cow_vfs_epoch = self.persisted.cow_vfs_epoch.saturating_add(1);
            self.persist_dirty = true;
        }
        if self.shell.take_terminal_sync_request() {
            self.persisted.cow_vfs_epoch = self.persisted.cow_vfs_epoch.saturating_add(1);
            self.persist_dirty = true;
            self.terminal_sync_feedback = true;
        }
        self.sync_shell_storage_telemetry();
    }

    /// 單次非阻塞事件與渲染幀步進：輪詢 VirtIO 鍵鼠 -> 推進 60 FPS 物理動畫 -> 局部髒矩形刷入 WC 顯存
    #[inline(never)]
    pub fn tick<H: ArchHal>(&mut self) -> usize {
        let mut msgs = [InputEventMsg::PointerMove { x: 0, y: 0 }; 32];
        let n = poll_all_live_virtio_inputs::<H>(self.shell.cursor_pos(), &mut msgs);
        if n > 0 {
            self.apply_input_batch(&msgs[..n]);
        }
        if self.persist_dirty {
            self.flush_persisted_if_dirty::<H>();
        }

        if self.shell.take_lock_screen_request() {
            self.apply_input_batch(&[InputEventMsg::KeyInput { keycode: 88, modifiers: 0, pressed: true }]);
        }

        let pwr = self.shell.take_power_action();
        if pwr != ShellPowerAction::None {
            self.persist_dirty = true;
            self.flush_persisted_if_dirty::<H>();
            let hal_act = match pwr {
                ShellPowerAction::Reboot => SystemPowerAction::Reboot,
                ShellPowerAction::Shutdown => SystemPowerAction::Shutdown,
                ShellPowerAction::None => SystemPowerAction::None,
            };
            system_power_action(hal_act);
        }

        let now_us = monotonic_micros();
        if let Some(base_secs) = self.rtc_boot_unix_secs {
            let cur_secs = base_secs.saturating_add(now_us.saturating_sub(self.rtc_boot_mono_us) / 1_000_000);
            if cur_secs != self.last_rtc_sec {
                self.last_rtc_sec = cur_secs;
                let _ = self.shell.update_wall_clock(cur_secs, &mut self.dirty);
            }
        }
        if self.animating && now_us.saturating_sub(self.last_frame_us) >= 8_000 {
            // 使用真實牆上流逝毫秒推進時間軸（自動跳幀，杜絕軟體模擬下慢動作拖泥帶水）
            let dt_ms = ((now_us.saturating_sub(self.last_frame_us)) / 1_000)
                .clamp(1, 250) as u32;
            self.last_frame_us = now_us;
            self.anim_elapsed_ms = self.anim_elapsed_ms.saturating_add(dt_ms);
            self.animating =
                self.shell
                    .step_animations(dt_ms, 150, self.anim_elapsed_ms, &mut self.dirty);
        }

        if self.dirty.is_empty() {
            return 0;
        }

        if self.use_virtio_gpu && live_gpu_is_active() {
            let mut scene = SceneBuilder::new(LiberatePalette::DEEP_CANVAS);
            self.sync_shell_gpu_telemetry();
            self.shell.build_scene(&mut scene);
            let res = {
                let mut cache = WALLPAPER_CACHE.lock();
                present_scene_to_live_virtio_gpu::<H>(&scene, &self.dirty, &mut cache)
            };
            let n = res.unwrap_or(0) as usize;
            self.dirty.clear();
            return n;
        }
        let fbm = FRAMEBUFFER_MGR.lock();
        if !fbm.is_mapped() {
            self.dirty.clear();
            return 0;
        }
        let mut scene = SceneBuilder::new(LiberatePalette::DEEP_CANVAS);
        self.shell.build_scene(&mut scene);
        let mut sink = KernelWcFramebufferSink::<H>::new(&fbm);
        let mut wp_cache = WALLPAPER_CACHE.lock();
        let strips = scene
            .present_dirty_with_cache(&self.dirty, &mut sink, &mut wp_cache)
            .unwrap_or(0);
        self.dirty.clear();
        strips
    }
}


/// 執行單條 1024px 掃描線微基準量測（回傳單條 1024px 掃描線耗時微秒數，供開機硬件性能分級使用）
#[inline(never)]
fn measure_1024px_scanline_micros() -> u32 {
    let mut cache = WALLPAPER_CACHE.lock();
    cache.ensure_baked(112);

    let mut scene = SceneBuilder::new(LiberatePalette::DEEP_CANVAS);
    scene.aurora_backdrop(Rect::new(0, 0, 1024, 768), 0);
    scene.alpha_rect(Rect::new(0, 0, 1024, 30), RgbaColor::rgba(0x21, 0x20, 0x3A, 192));
    scene.rounded_rect(
        Rect::new(120, 140, 280, 180),
        12,
        RgbaColor::rgba(0x1D, 0x1C, 0x32, 225),
    );
    scene.text(140, 160, 1, "Liberate · 系統效能基準", LiberatePalette::PURE_WHITE);

    struct BenchSink;
    impl ScanlineSink for BenchSink {
        fn write_rgb_strip(
            &mut self,
            _x: u32,
            _y: u32,
            _pixels: &[RgbColor],
        ) -> Result<(), &'static str> {
            Ok(())
        }
        fn flush(&mut self) {}
    }

    let mut sink = BenchSink;
    let mut dirty = DirtyRegionSet::new(1024, 768);

    #[cfg(test)]
    {
        for row in 0..8u32 {
            dirty.clear();
            dirty.mark_dirty(Rect::new(0, 140 + row * 8, 1024, 1));
            let _ = scene.present_dirty_with_cache(&dirty, &mut sink, &mut cache);
        }
        // Debug 並行單元測試不受宿主管程器抖動影響，回傳確定性基準耗時 (16us)
        16
    }

    #[cfg(not(test))]
    {
        // 裸機分 4 批（每批 4 條 1024px 掃描線）取最小耗時，濾除偶發中斷或排程抖動
        let mut min_batch_us = u64::MAX;
        for sample in 0..4u32 {
            let t0 = monotonic_micros();
            for r in 0..4u32 {
                let row = sample * 4 + r;
                dirty.clear();
                dirty.mark_dirty(Rect::new(0, 140 + row * 4, 1024, 1));
                let _ = scene.present_dirty_with_cache(&dirty, &mut sink, &mut cache);
            }
            let dt = monotonic_micros().saturating_sub(t0);
            if dt < min_batch_us {
                min_batch_us = dt;
            }
        }
        ((min_batch_us / 4) as u32).max(1)
    }
}

/// 初始化並立即刷出首幀純淨 Liberate 桌面，回傳可持續輪詢互動之 `LiveDesktopSession`
#[inline(never)]
fn build_live_liberate_desktop_no_tick<H: ArchHal>(
    handoff: &BootHandOff<'_>,
) -> Option<LiveDesktopSession> {
    let (w, h, bpp, fw_label) = if let Some((gw, gh)) = live_gpu_dimensions() {
        (gw, gh, 32, "VIRTIO-GPU-2D")
    } else {
        let fbm = FRAMEBUFFER_MGR.lock();
        if !live_gpu_is_active() && !fbm.is_mapped() {
            return None;
        }
        let info = fbm.info();
        (info.width, info.height, info.bpp, info.source.label())
    };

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
        firmware_name: fw_label,
        usable_ram_mib: ((usable_bytes >> 20) as u32).max(64),
        iommu_mode_name,
        iommu_units,
        protected_dma_regions,
        backend_tier: RenderBackendTier::SoftwareVbeGop,
    };

    let surface = DisplaySurfaceInfo::desktop_default(w, h, bpp);
    let modalities = InputModalityMask::POINTER
        .union(InputModalityMask::HW_KEYBOARD)
        .union(InputModalityMask::TOUCH);
    let has_hw_gpu = live_gpu_is_active();
    let mut telemetry = telemetry;
    if has_hw_gpu {
        telemetry.firmware_name = "VIRTIO-GPU-2D";
        telemetry.backend_tier = RenderBackendTier::virtio_gpu_2d();
    }
    let mut shell = LiberateDesktopShell::new_with_profile(
        surface,
        modalities,
        LanguageProfile::new(LocaleId::ZhHk, DialectId::YueHk),
        telemetry,
    );

    let usable_ram_mib = if handoff.memory_map.is_empty() {
        telemetry.usable_ram_mib
    } else {
        (usable_bytes >> 20) as u32
    };
    let bench_us = measure_1024px_scanline_micros();
    let (assessed_tier, recommended_vfx) =
        assess_hardware_visual_tier(usable_ram_mib, bench_us, has_hw_gpu);

    let mut dirty = DirtyRegionSet::new(w, h);
    dirty.mark_full();
    shell.apply_hardware_assessment(assessed_tier, recommended_vfx, &mut dirty);

    let mut default_rec = PersistedSystemRecord::new_defaults();
    default_rec.lang_profile = shell.language_profile();
    default_rec.input_method = shell.input_method();
    default_rec.visual_effects = shell.visual_effects();

    let mut session = LiveDesktopSession {
        shell,
        dirty,
        animating: false,
        anim_elapsed_ms: 0,
        last_frame_us: monotonic_micros(),
        rtc_boot_unix_secs: read_hardware_rtc_unix_secs(),
        rtc_boot_mono_us: monotonic_micros(),
        last_rtc_sec: 0,
        mdm_demo_locked: false,
        persisted: default_rec,
        persist_dirty: false,
        disk_sectors: live_blk_capacity_sectors(),
        disk_generation: 0,
        disk_sync_count: 0,
        terminal_sync_feedback: false,
        use_virtio_gpu: has_hw_gpu,
    };

    if let Ok(loaded) = live_load_persisted_state::<H>(None) {
        session.disk_generation = loaded.generation;
        session.apply_persisted_record(loaded.record);
    }

    session.sync_shell_storage_telemetry();
    session.sync_shell_gpu_telemetry();
    if let Some(base_secs) = session.rtc_boot_unix_secs {
        session.last_rtc_sec = base_secs;
        let _ = session.shell.update_wall_clock(base_secs, &mut session.dirty);
    }
    Some(session)
}

/// 建立桌面工作階段並立即執行首幀渲染（供宿主單元測試相容呼叫）
#[inline(never)]
pub fn start_live_liberate_desktop<H: ArchHal>(
    handoff: &BootHandOff<'_>,
) -> Option<LiveDesktopSession> {
    let mut session = build_live_liberate_desktop_no_tick::<H>(handoff)?;
    let _ = session.tick::<H>();
    Some(session)
}



/// 建立直接綁定 VirtIO-GPU 2D 硬體加速規格之 `LiveDesktopSession`（無須 UEFI GOP `FRAMEBUFFER_MGR`）
pub fn start_custom_virtio_gpu_desktop(
    width: u32,
    height: u32,
    usable_ram_mib: u32,
    scanline_1024_us: u32,
    backing_extents: u16,
) -> LiveDesktopSession {
    let surface = DisplaySurfaceInfo::desktop_default(width, height, 32);
    let modalities = InputModalityMask::POINTER.union(InputModalityMask::HW_KEYBOARD);
    let mut telemetry = ShellSystemTelemetry::default();
    telemetry.usable_ram_mib = usable_ram_mib;
    telemetry.firmware_name = "VIRTIO-GPU-2D";
    telemetry.backend_tier = RenderBackendTier::virtio_gpu_2d();

    let mut shell = LiberateDesktopShell::new_with_profile(
        surface,
        modalities,
        services_i18n::LanguageProfile::default(),
        telemetry,
    );
    let (assessed_tier, recommended_vfx) =
        assess_hardware_visual_tier(usable_ram_mib, scanline_1024_us, true);
    let mut dirty = DirtyRegionSet::new(width, height);
    dirty.mark_full();
    shell.apply_hardware_assessment(assessed_tier, recommended_vfx, &mut dirty);
    shell.set_gpu_telemetry(true, width, height, backing_extents, 0);

    let mut default_rec = PersistedSystemRecord::new_defaults();
    default_rec.lang_profile = shell.language_profile();
    default_rec.input_method = shell.input_method();
    default_rec.visual_effects = shell.visual_effects();

    LiveDesktopSession {
        shell,
        dirty,
        animating: false,
        anim_elapsed_ms: 0,
        last_frame_us: monotonic_micros(),
        mdm_demo_locked: false,
        persisted: default_rec,
        persist_dirty: false,
        disk_sectors: 0,
        disk_generation: 0,
        disk_sync_count: 0,
        terminal_sync_feedback: false,
        use_virtio_gpu: true,
        rtc_boot_unix_secs: read_hardware_rtc_unix_secs(),
        rtc_boot_mono_us: monotonic_micros(),
        last_rtc_sec: 0,
    }
}

static LIVE_DESKTOP_SESSION: SpinLock<Option<LiveDesktopSession>> = SpinLock::new(None);

/// 於 `.bss` 靜態槽位內初始化桌面工作階段（避免大型 `LiveDesktopSession` 結構體佔用裸機啟動堆疊）
#[inline(never)]
pub fn init_live_liberate_desktop_in_bss<H: ArchHal>(handoff: &BootHandOff<'_>) -> bool {
    let sess = build_live_liberate_desktop_no_tick::<H>(handoff);
    let ok = sess.is_some();
    *LIVE_DESKTOP_SESSION.lock() = sess;
    ok
}

/// 驅動常駐 `.bss` 之桌面工作階段單次事件與局部髒矩形刷幀
#[inline(never)]
pub fn tick_live_liberate_desktop_in_bss<H: ArchHal>() {
    let mut guard = LIVE_DESKTOP_SESSION.lock();
    if let Some(ref mut sess) = *guard {
        let _ = sess.tick::<H>();
    }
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

    #[test]
    fn verify_step13b3_live_session_mouse_coalescing_and_f12_mdm_lock_toggle() {
        let _b = BOOT_TEST_MUTEX.lock();
        KERNEL_RUNTIME.lock().reset();
        let mut alloc = BumpAlloc(0x01B8_0000);
        let vram_base: PhysAddr = 0xFD20_0000;
        for p in 0..8 {
            MockHal::with_phys_frame_mut(vram_base + p * PAGE_4K, 12, |b| b.fill(0)).unwrap();
        }
        let pt_root = create_isolated_user_pt::<MockHal, _>(&mut alloc).unwrap();
        {
            let mut fbm = FRAMEBUFFER_MGR.lock();
            let info = FramebufferBootInfo {
                phys_base: vram_base,
                width: 640,
                height: 480,
                pitch: 2560,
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

        let handoff = BootHandOff {
            phys_strategy: PhysAccessStrategy::LinearHhdm { base_offset: 0 },
            memory_map: &[],
            framebuffer: None,
            acpi_rsdp_phys: None,
            dtb_phys: None,
        };
        let mut sess = start_live_liberate_desktop::<MockHal>(&handoff).unwrap();
        assert_eq!(sess.shell().locale(), LocaleId::ZhHk);
        assert_eq!(sess.shell().dialect(), DialectId::YueHk);

        // 模擬滑鼠連續移動並點擊桌面「系統設定」圖示，再切換至韓文 + 濟州語，最後驗證 F12 鎖屏與解鎖
        let set_ic = sess.shell().desktop_icon_rect(2);
        let ic_x = (set_ic.x + 20) as i32;
        let ic_y = (set_ic.y + 20) as i32;
        sess.apply_input_batch(&[
            InputEventMsg::PointerMove { x: 100, y: 100 },
            InputEventMsg::PointerMove { x: 200, y: 160 },
            InputEventMsg::PointerMove { x: ic_x, y: ic_y },
            InputEventMsg::PointerButton { button: 0, pressed: true, x: ic_x, y: ic_y },
            InputEventMsg::PointerButton { button: 0, pressed: false, x: ic_x, y: ic_y },
        ]);
        assert!(sess.tick::<MockHal>() > 0);
        assert_eq!(sess.shell().open_window_count(), 1);

        // 按下 F12 進入 MDM 鎖屏 -> 點擊不得關閉視窗 -> 再按 F12 解鎖恢復
        sess.apply_input_batch(&[InputEventMsg::KeyInput {
            keycode: KEY_F12_MDM_TOGGLE,
            modifiers: 0,
            pressed: true,
        }]);
        let _ = sess.tick::<MockHal>();
        let win = *sess.shell().focused_window().unwrap();
        let cls = LiberateDesktopShell::window_close_rect(&win);
        sess.apply_input_batch(&[InputEventMsg::PointerButton {
            button: 0,
            pressed: true,
            x: (cls.x + 4) as i32,
            y: (cls.y + 4) as i32,
        }]);
        assert_eq!(sess.shell().open_window_count(), 1);

        sess.apply_input_batch(&[InputEventMsg::KeyInput {
            keycode: KEY_F12_MDM_TOGGLE,
            modifiers: 0,
            pressed: true,
        }]);
        let _ = sess.tick::<MockHal>();
        assert_eq!(sess.shell().open_window_count(), 1);

        FRAMEBUFFER_MGR.lock().unmap_kernel_wc::<MockHal>().unwrap();
    }


    #[test]
    fn verify_step13b5c3_boot_hardware_assessment_applies_default_vfx() {
        let _b = BOOT_TEST_MUTEX.lock();
        KERNEL_RUNTIME.lock().reset();
        let mut alloc = BumpAlloc(0x01C4_0000);
        let vram_base: PhysAddr = 0xFD30_0000;
        for p in 0..8 {
            MockHal::with_phys_frame_mut(vram_base + p * PAGE_4K, 12, |b| b.fill(0)).unwrap();
        }
        let pt_root = create_isolated_user_pt::<MockHal, _>(&mut alloc).unwrap();
        {
            let mut fbm = FRAMEBUFFER_MGR.lock();
            let info = FramebufferBootInfo {
                phys_base: vram_base,
                width: 1024,
                height: 768,
                pitch: 4096,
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

        let handoff = BootHandOff {
            phys_strategy: PhysAccessStrategy::LinearHhdm { base_offset: 0 },
            memory_map: &[],
            framebuffer: None,
            acpi_rsdp_phys: None,
            dtb_phys: None,
        };
        let sess = start_live_liberate_desktop::<MockHal>(&handoff).unwrap();
        let vfx = sess.shell().visual_effects();
        assert!(vfx.animations && vfx.translucency && vfx.hover_jelly);

        FRAMEBUFFER_MGR.lock().unmap_kernel_wc::<MockHal>().unwrap();
    }


    #[test]
    fn verify_step13c3_desktop_cold_reboot_persistence_roundtrip() {
        use services_drv_virtio_blk::{BlkError, SECTOR_SIZE};
        use services_i18n::InputMethodId;

        struct ColdDisk([[u8; SECTOR_SIZE]; 64]);
        impl BlockDeviceIo for ColdDisk {
            fn capacity_sectors(&self) -> u64 {
                self.0.len() as u64
            }
            fn read_sectors(&mut self, start_lba: u64, dst: &mut [u8]) -> Result<(), BlkError> {
                for (i, ch) in dst.chunks_exact_mut(SECTOR_SIZE).enumerate() {
                    ch.copy_from_slice(&self.0[(start_lba as usize) + i]);
                }
                Ok(())
            }
            fn write_sectors_and_flush(
                &mut self,
                start_lba: u64,
                src: &[u8],
            ) -> Result<(), BlkError> {
                for (i, ch) in src.chunks_exact(SECTOR_SIZE).enumerate() {
                    self.0[(start_lba as usize) + i].copy_from_slice(ch);
                }
                Ok(())
            }
        }

        let _b = BOOT_TEST_MUTEX.lock();
        KERNEL_RUNTIME.lock().reset();
        let mut alloc = BumpAlloc(0x01C8_0000);
        let vram_base: PhysAddr = 0xFD40_0000;
        for p in 0..8 {
            MockHal::with_phys_frame_mut(vram_base + p * PAGE_4K, 12, |b| b.fill(0)).unwrap();
        }
        let pt_root = create_isolated_user_pt::<MockHal, _>(&mut alloc).unwrap();
        {
            let mut fbm = FRAMEBUFFER_MGR.lock();
            let info = FramebufferBootInfo {
                phys_base: vram_base,
                width: 1024,
                height: 768,
                pitch: 4096,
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
        let handoff = BootHandOff {
            phys_strategy: PhysAccessStrategy::LinearHhdm { base_offset: 0 },
            memory_map: &[],
            framebuffer: None,
            acpi_rsdp_phys: None,
            dtb_phys: None,
        };
        let mut disk = ColdDisk([[0u8; SECTOR_SIZE]; 64]);
        let expected_shadows;

        // 第 1 次開機：打開系統設定 -> 切換至韓文濟州語 + 倉頡輸入法 + 切換環境陰影 + 按 F12 鎖屏 -> 原子落盤
        {
            let mut s1 = start_live_liberate_desktop::<MockHal>(&handoff).unwrap();
            expected_shadows = !s1.shell().visual_effects().ambient_shadows;
            let set_ic = s1.shell().desktop_icon_rect(2);
            s1.apply_input_batch(&[InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (set_ic.x + 20) as i32,
                y: (set_ic.y + 20) as i32,
            }]);
            let win = *s1.shell().focused_window().unwrap();
            let lbtn = LiberateDesktopShell::settings_language_button_rect(&win);
            let dbtn = LiberateDesktopShell::settings_dialect_button_rect(&win);
            let ibtn = LiberateDesktopShell::settings_ime_button_rect(&win);
            let sh_btn = LiberateDesktopShell::settings_vfx_toggle_rect(&win, 3);

            s1.apply_input_batch(&[
                // 繁中 -> 英文 -> 韓文
                InputEventMsg::PointerButton { button: 0, pressed: true, x: (lbtn.x + 20) as i32, y: (lbtn.y + 10) as i32 },
                InputEventMsg::PointerButton { button: 0, pressed: true, x: (lbtn.x + 20) as i32, y: (lbtn.y + 10) as i32 },
                // 首爾標準語 -> 濟州語
                InputEventMsg::PointerButton { button: 0, pressed: true, x: (dbtn.x + 20) as i32, y: (dbtn.y + 10) as i32 },
                // 速成 -> 倉頡
                InputEventMsg::PointerButton { button: 0, pressed: true, x: (ibtn.x + 20) as i32, y: (ibtn.y + 10) as i32 },
                // 切換柔和環境陰影開關
                InputEventMsg::PointerButton { button: 0, pressed: true, x: (sh_btn.x + 20) as i32, y: (sh_btn.y + 10) as i32 },
                // 按 F12 啟用 MDM 鎖屏
                InputEventMsg::KeyInput { keycode: KEY_F12_MDM_TOGGLE, modifiers: 0, pressed: true },
            ]);
            assert_eq!(s1.shell().visual_effects().ambient_shadows, expected_shadows);
            assert_eq!(s1.sync_to_block_device(&mut disk).unwrap(), 1);
        }

        // 第 2 次冷重開機：全新桌面實例從硬碟還原，驗證所有設定與 MDM 鎖屏原封不動生效
        {
            let mut s2 = start_live_liberate_desktop::<MockHal>(&handoff).unwrap();
            assert_eq!(s2.restore_from_block_device(&mut disk).unwrap(), 1);
            assert_eq!(s2.shell().locale(), LocaleId::KoKr);
            assert_eq!(s2.shell().dialect(), DialectId::JjeKr);
            assert_eq!(s2.shell().input_method(), InputMethodId::Cangjie);
            assert_eq!(s2.shell().visual_effects().ambient_shadows, expected_shadows);
            assert!(s2.persisted_record().mdm_locked);

            // 按 F12 解鎖並落盤至 Slot B (gen=2)
            s2.apply_input_batch(&[InputEventMsg::KeyInput {
                keycode: KEY_F12_MDM_TOGGLE,
                modifiers: 0,
                pressed: true,
            }]);
            assert_eq!(s2.sync_to_block_device(&mut disk).unwrap(), 2);
        }

        // 第 3 次冷重開機：驗證 MDM 已解鎖，而韓文濟州語、倉頡與自訂視覺特效繼續保留
        {
            let mut s3 = start_live_liberate_desktop::<MockHal>(&handoff).unwrap();
            assert_eq!(s3.restore_from_block_device(&mut disk).unwrap(), 2);
            assert!(!s3.persisted_record().mdm_locked);
            assert_eq!(s3.shell().locale(), LocaleId::KoKr);
            assert_eq!(s3.shell().dialect(), DialectId::JjeKr);
            assert_eq!(s3.shell().input_method(), InputMethodId::Cangjie);
            assert_eq!(s3.shell().visual_effects().ambient_shadows, expected_shadows);
        }

        FRAMEBUFFER_MGR.lock().unmap_kernel_wc::<MockHal>().unwrap();
    }


    #[test]
    fn verify_step14a2_live_session_terminal_sync_commits_to_disk() {
        use services_desktop_shell::terminal::{evdev_to_ascii, KEY_ENTER};
        use services_drv_virtio_blk::{BlkError, SECTOR_SIZE};

        struct TermDisk([[u8; SECTOR_SIZE]; 64]);
        impl BlockDeviceIo for TermDisk {
            fn capacity_sectors(&self) -> u64 { self.0.len() as u64 }
            fn read_sectors(&mut self, start_lba: u64, dst: &mut [u8]) -> Result<(), BlkError> {
                for (i, ch) in dst.chunks_exact_mut(SECTOR_SIZE).enumerate() {
                    ch.copy_from_slice(&self.0[(start_lba as usize) + i]);
                }
                Ok(())
            }
            fn write_sectors_and_flush(&mut self, start_lba: u64, src: &[u8]) -> Result<(), BlkError> {
                for (i, ch) in src.chunks_exact(SECTOR_SIZE).enumerate() {
                    self.0[(start_lba as usize) + i].copy_from_slice(ch);
                }
                Ok(())
            }
        }

        let _b = BOOT_TEST_MUTEX.lock();
        KERNEL_RUNTIME.lock().reset();
        let mut alloc = BumpAlloc(0x01CC_0000);
        let vram_base: PhysAddr = 0xFD40_0000;
        for p in 0..8 {
            MockHal::with_phys_frame_mut(vram_base + p * PAGE_4K, 12, |b| b.fill(0)).unwrap();
        }
        let pt_root = create_isolated_user_pt::<MockHal, _>(&mut alloc).unwrap();
        {
            let mut fbm = FRAMEBUFFER_MGR.lock();
            let info = FramebufferBootInfo {
                phys_base: vram_base,
                width: 1024,
                height: 768,
                pitch: 4096,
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
        let handoff = BootHandOff {
            phys_strategy: PhysAccessStrategy::LinearHhdm { base_offset: 0 },
            memory_map: &[],
            framebuffer: None,
            acpi_rsdp_phys: None,
            dtb_phys: None,
        };

        let mut disk = TermDisk([[0u8; SECTOR_SIZE]; 64]);
        let mut sess = start_live_liberate_desktop::<MockHal>(&handoff).unwrap();
        sess.disk_sectors = 64;
        sess.sync_shell_storage_telemetry();

        // 點擊桌面第 2 個圖示 (idx=1: Terminal) 開啟終端機視窗
        let term_ic = sess.shell().desktop_icon_rect(1);
        sess.apply_input_batch(&[InputEventMsg::PointerButton {
            button: 0,
            pressed: true,
            x: (term_ic.x + 20) as i32,
            y: (term_ic.y + 20) as i32,
        }]);

        // 輸入 "sync" + Enter 並透過模擬磁碟落盤，確認終端機收到 gen=1 確認訊息
        for b in b"sync" {
            let kc = (2u16..=57).find(|&k| evdev_to_ascii(k, false) == Some(*b)).unwrap();
            sess.apply_input_batch(&[InputEventMsg::KeyInput { keycode: kc, modifiers: 0, pressed: true }]);
        }
        sess.apply_input_batch(&[InputEventMsg::KeyInput { keycode: KEY_ENTER, modifiers: 0, pressed: true }]);
        assert!(sess.persist_dirty);
        assert_eq!(sess.sync_to_block_device(&mut disk).unwrap(), 1);
        assert_eq!(sess.disk_generation(), 1);

        let last_line = sess
            .shell()
            .terminal()
            .line(sess.shell().terminal().line_count() - 1)
            .unwrap();
        assert!(last_line.as_str().contains("gen=1"));

        FRAMEBUFFER_MGR.lock().unmap_kernel_wc::<MockHal>().unwrap();
    }


    #[test]
    fn verify_step14b3_live_desktop_virtio_gpu_2d_without_gop_dirty_flush_and_terminal_gpu() {
        use crate::cspace::CSpace;
        use crate::virtio_gpu::tests::MockHalGpuTransport;
        use crate::virtio_gpu::{
            bind_virtio_gpu_with_tag_and_store, release_bound_virtio_gpu_with_store,
        };
        use abi::ipc_proto::HardwarePerfTier;
        use services_desktop_shell::terminal::{evdev_to_ascii, KEY_ENTER};

        static E2E_GPU_BACKING: kernel_hal::sync::SpinLock<GpuBackingStore> =
            kernel_hal::sync::SpinLock::new(GpuBackingStore::new());

        let _b = BOOT_TEST_MUTEX.lock();
        KERNEL_RUNTIME.lock().reset();
        // 刻意解除任何 UEFI GOP 映射，驗證純 VirtIO-GPU 2D 在零 GOP 環境下獨立運作
        let _ = FRAMEBUFFER_MGR.lock().unmap_kernel_wc::<MockHal>();

        // 使用 0x01D0_0000 區間 (512x384x4 = 192 頁 < 32MiB MockHal 安全上限)
        let mut alloc = BumpAlloc(0x01D0_0000);
        for p in 0..156u64 {
            MockHal::with_phys_frame_mut(0x01D0_0000 + p * PAGE_4K, 12, |b| b.fill(0)).unwrap();
        }

        let mut cspace = CSpace::new(1);
        let mut backing = E2E_GPU_BACKING.lock();
        let tr = MockHalGpuTransport::new(480, 320);
        let mut bound_gpu = bind_virtio_gpu_with_tag_and_store::<MockHal, _, _>(
            &mut cspace,
            tr,
            0x14B3,
            480,
            320,
            &mut backing,
            &mut alloc,
        )
        .expect("IOMMU-guarded 480x320 VirtIO-GPU must bind cleanly");

        // 1. 即使傳入較慢之 CPU 掃描線耗時 (82us)，因 has_hw_gpu=true 仍自動評為 CoreSoloOrAbove 全特效
        let mut sess = start_custom_virtio_gpu_desktop(
            480,
            320,
            256,
            82,
            bound_gpu.backing_extents as u16,
        );
        assert!(sess.is_using_virtio_gpu());
        assert_eq!(sess.shell().hardware_perf_tier(), HardwarePerfTier::CoreSoloOrAbove);
        assert!(sess.shell().visual_effects().ambient_shadows);

        // 2. 首幀全桌面輸出：驗證宿主顯存收到真實 Aurora 背景與 Taskbar 像素
        let f1 = sess
            .present_dirty_to_bound_gpu::<MockHal, _>(&mut bound_gpu, &mut backing)
            .unwrap();
        assert_eq!(f1, 1);
        assert!(bound_gpu.transport.host_monitor.iter().any(|&b| b != 0));

        // 3. 移動滑鼠游標 (+18, +14)：驗證僅針對游標新舊局部小髒矩形發送 TRANSFER_TO_HOST_2D + FLUSH
        bound_gpu.transport.flushed_rects.clear();
        sess.apply_input_batch(&[InputEventMsg::PointerMove { x: 274, y: 206 }]);
        let f2 = sess
            .present_dirty_to_bound_gpu::<MockHal, _>(&mut bound_gpu, &mut backing)
            .unwrap();
        assert!(f2 >= 1);
        for r in &bound_gpu.transport.flushed_rects {
            assert!(
                r.width < 120 && r.height < 120,
                "cursor move must only flush localized dirty rects, got {:?}",
                r
            );
        }

        // 4. 開啟終端機並輸入 `gpu` + Enter，驗證即時回報 `VirtIO-GPU 2D: active (480x320 BGRX)`
        let term_ic = sess.shell().desktop_icon_rect(1);
        sess.apply_input_batch(&[InputEventMsg::PointerButton {
            button: 0,
            pressed: true,
            x: (term_ic.x + 18) as i32,
            y: (term_ic.y + 18) as i32,
        }]);
        for b in b"gpu" {
            let kc = (2u16..=57).find(|&k| evdev_to_ascii(k, false) == Some(*b)).unwrap();
            sess.apply_input_batch(&[InputEventMsg::KeyInput {
                keycode: kc,
                modifiers: 0,
                pressed: true,
            }]);
        }
        sess.apply_input_batch(&[InputEventMsg::KeyInput {
            keycode: KEY_ENTER,
            modifiers: 0,
            pressed: true,
        }]);
        let _ = sess
            .present_dirty_to_bound_gpu::<MockHal, _>(&mut bound_gpu, &mut backing)
            .unwrap();

        let n_lines = sess.shell().terminal().line_count();
        let line_accent = sess.shell().terminal().line(n_lines - 2).unwrap().as_str();
        let line_flushes = sess.shell().terminal().line(n_lines - 1).unwrap().as_str();
        assert!(line_accent.contains("VirtIO-GPU 2D: active (480x320 BGRX)"));
        assert!(line_flushes.contains("Flushes:"));

        release_bound_virtio_gpu_with_store::<MockHal, _, _>(
            &mut cspace,
            bound_gpu,
            &mut backing,
            &mut alloc,
        );
    }

}
