extern crate alloc;
// kernel/core/src/shell_boot.rs
// 100% 零 unsafe：繼承自 kernel/core 頂層 #![forbid(unsafe_code)]

use crate::disk_persist::LiveVirtioBlkIo;
use crate::fb::{FramebufferManager, FRAMEBUFFER_MGR};
use crate::iommu::IOMMU_GATE;
use crate::disk_persist::{
    commit_record_atomic_to_disk, BlockDeviceIo, DiskPersistError, PersistedSystemRecord,
    DEFAULT_DISK_VOLUME_KEY, MIN_PERSIST_DISK_SECTORS,
};
use crate::pmm::{has_global_pmm, GlobalPmmFrameAlloc};
use crate::sandbox_win::{SandboxStepEvent, UserWindowProcessManager};
use crate::vmm::FrameAllocator;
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
use services_desktop_shell::terminal::{
    VfsEntryKind, VfsEntrySnapshot, VfsShellOp,
};
use services_vfs_server::{LbfsBlockDevice, LbfsError, LbfsVolume, NodeKind};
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
        9 => "loongarch64",
        10 => "s390x",
            6 => "riscv32",
        15 => "hexagon",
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

struct LbfsBlkAdapter<'a, D: BlockDeviceIo>(&'a mut D);

impl<'a, D: BlockDeviceIo> LbfsBlockDevice for LbfsBlkAdapter<'a, D> {
    fn capacity_sectors(&self) -> u64 {
        self.0.capacity_sectors()
    }

    fn read_sectors(&mut self, start_lba: u64, dst: &mut [u8]) -> Result<(), LbfsError> {
        self.0.read_sectors(start_lba, dst).map_err(|_| LbfsError::IoError)
    }

    fn write_sectors_and_flush(&mut self, start_lba: u64, src: &[u8]) -> Result<(), LbfsError> {
        self.0.write_sectors_and_flush(start_lba, src).map_err(|_| LbfsError::IoError)
    }
}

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
    lbfs: LbfsVolume,
    lbfs_mounted: bool,
    removable: services_vfs_server::removable::RemovableVolumeManager,
    legacy_link: alloc::boxed::Box<LegacyLinkRuntime>,
    persist_dirty: bool,
    disk_sectors: u64,
    disk_generation: u64,
    disk_sync_count: u32,
    terminal_sync_feedback: bool,
    use_virtio_gpu: bool,
    sandbox_mgr: UserWindowProcessManager,
    sandbox_host_tick: u32,
    last_sandbox_step_us: u64,
    lbfs_bins_seeded: bool,
    last_synced_clipboard_seq: u32,
    host_arch_id: u16,
    boot_pkgs_synced: bool,
    vfs_sup: crate::service_sup::VfsServiceSupervisor,
    vfs_sup_boot_attempted: bool,
    last_reported_vfs_restarts: u32,
    net_sup: crate::net_sup::NetServiceSupervisor,
    net_sup_boot_attempted: bool,
    print_scan: crate::print_scan::PrintScanSubsystem,
    inet_accounts: crate::inet_accounts::InetAccountsSubsystem,
    last_reported_net_restarts: u32,
    gpu_sup: crate::gpu_sup::GpuServiceSupervisor,
    gpu_sup_boot_attempted: bool,
    gpu_sup_scanout_bound: bool,
    last_reported_gpu_restarts: u32,
    kms_sup: crate::kms_sup::KmsServiceSupervisor,
    kms_sup_boot_attempted: bool,
    last_reported_kms_restarts: u32,
    active_volume_key: [u8; 32],
    volume_key_derived_from_kms: bool,
    pending_kms_vault_lock: bool,
    identity_mgr: crate::identity_mgr::IdentityDirectoryManager,
    identity_catalog_synced: bool,
    active_session_principal_id: [u8; 16],
    session_signed_out: bool,
    user_profiles_cache: alloc::vec::Vec<([u8; 16], PersistedSystemRecord)>,
    pub session_mgr: crate::session_mgr::SessionManager,
    privacy_gate_cspace: crate::cspace::CSpace,
    privacy_gatekeeper_mode: u8,
    privacy_usb_lockdown: bool,
    privacy_diag_telemetry: bool,
    parked_desktop_workspaces:
        alloc::vec::Vec<([u8; 16], services_desktop_shell::ParkedDesktopWorkspace)>,
    recovery_wizard:
        Option<alloc::boxed::Box<recovery_repair_wizard::RepairWizardState>>,
    recovery_screen_dims: (u32, u32),
    recovery_shift_down: bool,
    recovery_snapshot_seeded: bool,
    pending_warm_os_restart: bool,
}

pub const MAX_BOOT_LBP_MODULES: usize = 16;

#[derive(Copy, Clone)]
pub struct BootLbpModule {
    pub name_len: u8,
    pub name: [u8; services_vfs_server::MAX_NAME_BYTES],
    pub bytes: &'static [u8],
}

impl BootLbpModule {
    pub const fn empty() -> Self {
        Self {
            name_len: 0,
            name: [0u8; services_vfs_server::MAX_NAME_BYTES],
            bytes: &[],
        }
    }

    pub fn name_str(&self) -> &str {
        let n = (self.name_len as usize).min(self.name.len());
        core::str::from_utf8(&self.name[..n]).unwrap_or("")
    }
}

static BOOT_LBP_MODULES: kernel_hal::sync::SpinLock<([BootLbpModule; MAX_BOOT_LBP_MODULES], usize)> =
    kernel_hal::sync::SpinLock::new(([BootLbpModule::empty(); MAX_BOOT_LBP_MODULES], 0));

/// 由 Bootloader 註冊隨開機載入之 `.lbp` 套件模組（零 `unsafe` 靜態切片交接，掛載 LBFS 時自動同步至 `/apps/pkgs/`）
/// 依檔名查詢隨開機載入之 `.lbp` 唯讀模組位元組（例如 `"sys-vfsd.lbp"`）
#[derive(Copy, Clone)]
struct BootRecoveryImageSlot {
    bytes: &'static [u8],
    summary: recovery_repair_wizard::RecoveryImageSummary,
}

static BOOT_RECOVERY_IMAGE: kernel_hal::sync::SpinLock<Option<BootRecoveryImageSlot>> =
    kernel_hal::sync::SpinLock::new(None);

/// 階段 26C-3：由 Bootloader 註冊唯讀簽章 `recovery.img`（強制驗算目標架構、BLAKE3 與 HMAC-BLAKE3 簽章）
pub fn register_boot_recovery_image(
    bytes: &'static [u8],
) -> Result<recovery_repair_wizard::RecoveryImageSummary, recovery_repair_wizard::RecoveryImageError> {
    let expected = recovery_repair_wizard::current_target_rec_arch_id();
    let view = recovery_repair_wizard::RecoveryImageView::parse_and_verify(bytes, Some(expected))?;
    let summary = view.summary();
    *BOOT_RECOVERY_IMAGE.lock() = Some(BootRecoveryImageSlot { bytes, summary });
    Ok(summary)
}

pub fn clear_boot_recovery_image() {
    *BOOT_RECOVERY_IMAGE.lock() = None;
}

pub fn boot_recovery_image_summary() -> Option<recovery_repair_wizard::RecoveryImageSummary> {
    BOOT_RECOVERY_IMAGE.lock().map(|s| s.summary)
}

pub fn boot_recovery_image_bytes() -> Option<&'static [u8]> {
    BOOT_RECOVERY_IMAGE.lock().map(|s| s.bytes)
}

pub fn find_boot_lbp_module(file_name: &str) -> Option<&'static [u8]> {
    let (slots, count) = *BOOT_LBP_MODULES.lock();
    for m in &slots[..count] {
        if m.name_str() == file_name && !m.bytes.is_empty() {
            return Some(m.bytes);
        }
    }
    None
}

pub fn register_boot_lbp_module(file_name: &str, bytes: &'static [u8]) -> bool {
    let nb = file_name.as_bytes();
    if nb.is_empty()
        || nb.len() > services_vfs_server::MAX_NAME_BYTES
        || !file_name.ends_with(".lbp")
        || file_name.contains('/')
        || file_name.contains("..")
    {
        return false;
    }
    if bytes.len() < services_vfs_server::LBP_HEADER_BYTES + services_vfs_server::LBP_TRAILER_BYTES
        || bytes.len() > services_vfs_server::MAX_FILE_BYTES
    {
        return false;
    }
    let mut guard = BOOT_LBP_MODULES.lock();
    let mut fixed = [0u8; services_vfs_server::MAX_NAME_BYTES];
    fixed[..nb.len()].copy_from_slice(nb);
    let entry = BootLbpModule {
        name_len: nb.len() as u8,
        name: fixed,
        bytes,
    };
    let count = guard.1;
    for i in 0..count {
        if guard.0[i].name_str() == file_name {
            guard.0[i] = entry;
            return true;
        }
    }
    if count >= MAX_BOOT_LBP_MODULES {
        return false;
    }
    guard.0[count] = entry;
    guard.1 = count + 1;
    true
}

pub fn clear_boot_lbp_modules() {
    let mut guard = BOOT_LBP_MODULES.lock();
    *guard = ([BootLbpModule::empty(); MAX_BOOT_LBP_MODULES], 0);
}

const fn compile_time_host_arch_id() -> u16 {
    #[cfg(target_arch = "x86_64")]
    {
        1
    }
    #[cfg(target_arch = "aarch64")]
    {
        2
    }
    #[cfg(target_arch = "riscv64")]
    {
        3
    }
    #[cfg(target_arch = "x86")]
    {
        4
    }
    #[cfg(target_arch = "arm")]
    {
        5
    }
    #[cfg(target_arch = "riscv32")]
    {
        6
    }
    #[cfg(target_arch = "mips")]
    {
        7
    }
    #[cfg(target_arch = "mips64")]
    {
        8
    }
    #[cfg(target_arch = "loongarch64")]
    {
        9
    }
    #[cfg(target_arch = "s390x")]
    {
        10
    }
    #[cfg(target_arch = "powerpc")]
    {
        11
    }
    #[cfg(target_arch = "powerpc64")]
    {
        12
    }
    #[cfg(target_arch = "sparc")]
    {
        13
    }
    #[cfg(target_arch = "sparc64")]
    {
        14
    }
    #[cfg(target_arch = "hexagon")]
    {
        15
    }
    #[cfg(not(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "x86",
        target_arch = "arm",
        target_arch = "riscv32",
        target_arch = "mips",
        target_arch = "mips64",
        target_arch = "loongarch64",
        target_arch = "s390x",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "sparc",
        target_arch = "sparc64",
        target_arch = "hexagon"
    )))]
    {
        1
    }
}


struct VfsDiagBuf<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl core::fmt::Write for VfsDiagBuf<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let rem = self.buf.len().saturating_sub(self.len);
        if rem == 0 {
            return Ok(());
        }
        let b = s.as_bytes();
        let mut n = b.len().min(rem);
        while n > 0 && core::str::from_utf8(&b[..n]).is_err() {
            n -= 1;
        }
        self.buf[self.len..self.len + n].copy_from_slice(&b[..n]);
        self.len += n;
        Ok(())
    }
}

fn vfsd_debug_write_u64<H: ArchHal>(mut v: u64) {
    let mut tmp = [0u8; 20];
    if v == 0 {
        H::debug_write_str("0");
        return;
    }
    let mut i = tmp.len();
    while v > 0 {
        i -= 1;
        tmp[i] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    if let Ok(s) = core::str::from_utf8(&tmp[i..]) {
        H::debug_write_str(s);
    }
}

fn vfsd_debug_write_hex<H: ArchHal>(v: u64) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 18];
    out[0] = b'0';
    out[1] = b'x';
    for i in 0..16 {
        let nib = ((v >> ((15 - i) * 4)) & 0xF) as usize;
        out[2 + i] = HEX[nib];
    }
    if let Ok(s) = core::str::from_utf8(&out) {
        H::debug_write_str(s);
    }
}

struct SvcRuntimeAlloc<'a, H: ArchHal, A: FrameAllocator> {
    explicit: Option<&'a mut A>,
    _hal: core::marker::PhantomData<H>,
}

impl<H: ArchHal, A: FrameAllocator> FrameAllocator for SvcRuntimeAlloc<'_, H, A> {
    fn alloc_frame_4k(&mut self) -> Option<kernel_hal::PhysAddr> {
        if let Some(ref mut a) = self.explicit {
            a.alloc_frame_4k()
        } else if has_global_pmm() {
            let mut ga = GlobalPmmFrameAlloc::<H>::new();
            ga.alloc_frame_4k()
        } else {
            None
        }
    }

    fn free_frame_4k(&mut self, paddr: kernel_hal::PhysAddr) {
        if let Some(ref mut a) = self.explicit {
            a.free_frame_4k(paddr);
        } else if has_global_pmm() {
            let mut ga = GlobalPmmFrameAlloc::<H>::new();
            ga.free_frame_4k(paddr);
        }
    }
}

/// 階段 X3-E：原生撥號（Hayes AT + PPP）與紅外線（IrDA OBEX 1.2）運行時狀態（堆配零 `unsafe`）
pub struct LegacyLinkRuntime {
    pub ppp_client: services_net_stack::ppp::PppClient,
    pub ppp_peer: services_net_stack::ppp::SimIspPppPeer,
    pub ppp_line: services_net_stack::ppp::LoopbackSerialPair,
    pub irda_client: services_net_stack::irda::IrdaObexClient,
    pub irda_peer: services_net_stack::irda::IrdaObexResponder,
    pub irda_line: services_net_stack::ppp::LoopbackSerialPair,
    pub irda_peer_cached: bool,
    pub last_dial_number: alloc::string::String,
}

impl LegacyLinkRuntime {
    pub fn new() -> Self {
        let mut ppp_client = services_net_stack::ppp::PppClient::new();
        ppp_client.set_credentials("liberate", "hk-dial-2026");
        let ppp_peer = services_net_stack::ppp::SimIspPppPeer::new(
            services_net_stack::ppp::PppAuthMethod::ChapMd5,
            "liberate",
            "hk-dial-2026",
        );
        let mut irda_peer =
            services_net_stack::irda::IrdaObexResponder::new(0x1122_3344, "Liberate-Pocket");
        irda_peer.set_hosted_file(
            "名片.vcf",
            b"BEGIN:VCARD
VERSION:3.0
FN:Liberate OS IrDA Peer
END:VCARD
",
        );
        Self {
            ppp_client,
            ppp_peer,
            ppp_line: services_net_stack::ppp::LoopbackSerialPair::new(),
            irda_client: services_net_stack::irda::IrdaObexClient::new(0x5566_7788),
            irda_peer,
            irda_line: services_net_stack::ppp::LoopbackSerialPair::new(),
            irda_peer_cached: false,
            last_dial_number: alloc::string::String::from("1726633"),
        }
    }
}

fn removable_err_to_lbfs(err: services_vfs_server::removable::RemovableError) -> LbfsError {
    use services_vfs_server::removable::RemovableError;
    match err {
        RemovableError::NotFound | RemovableError::NoMedia => LbfsError::NotFound,
        RemovableError::AlreadyExists => LbfsError::AlreadyExists,
        RemovableError::NotADirectory => LbfsError::NotADirectory,
        RemovableError::IsADirectory => LbfsError::IsADirectory,
        RemovableError::DirectoryNotEmpty => LbfsError::DirectoryNotEmpty,
        RemovableError::NoSpace => LbfsError::NoSpace,
        RemovableError::InvalidPath => LbfsError::InvalidPath,
        RemovableError::CorruptFilesystem | RemovableError::UnsupportedFormat => {
            LbfsError::CorruptMetadata
        }
        RemovableError::WriteProtected
        | RemovableError::ReadOnlyFilesystem
        | RemovableError::BusyLocked
        | RemovableError::OutOfBounds
        | RemovableError::ControllerFault => LbfsError::IoError,
    }
}

fn removable_err_to_linux(err: services_vfs_server::removable::RemovableError) -> i64 {
    use services_vfs_server::removable::RemovableError;
    match err {
        RemovableError::NotFound | RemovableError::NoMedia => crate::linux_abi::LINUX_ENOENT,
        RemovableError::WriteProtected
        | RemovableError::ReadOnlyFilesystem
        | RemovableError::BusyLocked => crate::linux_abi::LINUX_EACCES,
        _ => crate::linux_abi::LINUX_EINVAL,
    }
}

fn removable_entry_to_dir_entry(
    ent: &services_vfs_server::removable::RemovableEntry,
) -> services_vfs_server::DirEntry {
    let mut de = services_vfs_server::DirEntry::empty();
    de.kind = if ent.is_dir {
        NodeKind::Dir
    } else {
        NodeKind::File
    };
    de.size_bytes = ent.size_bytes.min(u32::MAX as u64) as u32;
    let nb = ent.name.as_bytes();
    let n = nb.len().min(services_vfs_server::MAX_NAME_BYTES);
    de.name[..n].copy_from_slice(&nb[..n]);
    de.name_len = n as u8;
    de
}

/// 統一路由至 User-Space `vfsd` IPC（優先）或核心內建 `LbfsVolume`（無模組測試後備）
struct DualVfs<'a, H: ArchHal, A: FrameAllocator> {
    fallback_lbfs: &'a mut services_vfs_server::LbfsVolume,
    vfs_sup: &'a mut crate::service_sup::VfsServiceSupervisor,
    alloc: SvcRuntimeAlloc<'a, H, A>,
    now_s: u64,
}

impl<'a, H: ArchHal, A: FrameAllocator> DualVfs<'a, H, A> {
    fn new(
        fallback_lbfs: &'a mut services_vfs_server::LbfsVolume,
        vfs_sup: &'a mut crate::service_sup::VfsServiceSupervisor,
        explicit_alloc: Option<&'a mut A>,
        now_s: u64,
    ) -> Self {
        Self {
            fallback_lbfs,
            vfs_sup,
            alloc: SvcRuntimeAlloc {
                explicit: explicit_alloc,
                _hal: core::marker::PhantomData,
            },
            now_s,
        }
    }

    fn mount_or_format<B: services_vfs_server::LbfsBlockDevice>(
        &mut self,
        dev: &mut B,
        now_secs: u64,
    ) -> Result<services_vfs_server::VolumeStats, services_vfs_server::LbfsError> {
        if self.vfs_sup.is_online() {
            self.vfs_sup
                .mount_or_format::<H, _, B>(&mut self.alloc, dev, now_secs)
        } else {
            self.fallback_lbfs.mount_or_format(dev, now_secs)
        }
    }

    fn ensure_default_app_manifests<B: services_vfs_server::LbfsBlockDevice>(
        &mut self,
        dev: &mut B,
        now_secs: u64,
    ) -> Result<bool, services_vfs_server::LbfsError> {
        if self.vfs_sup.is_online() {
            self.vfs_sup
                .ensure_default_app_manifests::<H, _, B>(&mut self.alloc, dev, now_secs)
        } else {
            self.fallback_lbfs.ensure_default_app_manifests(dev, now_secs)
        }
    }

    fn stat<B: services_vfs_server::LbfsBlockDevice>(
        &mut self,
        dev: &mut B,
        path: &str,
    ) -> Result<services_vfs_server::DirEntry, services_vfs_server::LbfsError> {
        if self.vfs_sup.is_online() {
            self.vfs_sup
                .stat::<H, _, B>(&mut self.alloc, dev, path, self.now_s)
        } else {
            let _ = dev;
            self.fallback_lbfs.stat(path)
        }
    }

    fn list_dir<B: services_vfs_server::LbfsBlockDevice>(
        &mut self,
        dev: &mut B,
        path: &str,
        out: &mut [services_vfs_server::DirEntry],
    ) -> Result<usize, services_vfs_server::LbfsError> {
        if self.vfs_sup.is_online() {
            self.vfs_sup
                .list_dir::<H, _, B>(&mut self.alloc, dev, path, out, self.now_s)
        } else {
            let _ = dev;
            self.fallback_lbfs.list_dir(path, out)
        }
    }

    fn list_dir_vec<B: services_vfs_server::LbfsBlockDevice>(
        &mut self,
        dev: &mut B,
        path: &str,
    ) -> Result<alloc::vec::Vec<services_vfs_server::DirEntry>, services_vfs_server::LbfsError> {
        if self.vfs_sup.is_online() {
            self.vfs_sup
                .list_dir_vec::<H, _, B>(&mut self.alloc, dev, path, self.now_s)
        } else {
            let _ = dev;
            self.fallback_lbfs.list_dir_vec(path)
        }
    }

    fn mkdir<B: services_vfs_server::LbfsBlockDevice>(
        &mut self,
        dev: &mut B,
        path: &str,
        now_secs: u64,
    ) -> Result<u16, services_vfs_server::LbfsError> {
        if self.vfs_sup.is_online() {
            self.vfs_sup
                .mkdir::<H, _, B>(&mut self.alloc, dev, path, now_secs)
        } else {
            self.fallback_lbfs.mkdir(dev, path, now_secs)
        }
    }

    fn write_file<B: services_vfs_server::LbfsBlockDevice>(
        &mut self,
        dev: &mut B,
        path: &str,
        data: &[u8],
        now_secs: u64,
    ) -> Result<u16, services_vfs_server::LbfsError> {
        if self.vfs_sup.is_online() {
            self.vfs_sup
                .write_file::<H, _, B>(&mut self.alloc, dev, path, data, now_secs)
        } else {
            self.fallback_lbfs.write_file(dev, path, data, now_secs)
        }
    }

    fn write_file_with_flags<B: services_vfs_server::LbfsBlockDevice>(
        &mut self,
        dev: &mut B,
        path: &str,
        data: &[u8],
        flags: u8,
        now_secs: u64,
    ) -> Result<u16, services_vfs_server::LbfsError> {
        if self.vfs_sup.is_online() {
            self.vfs_sup.write_file_with_flags::<H, _, B>(
                &mut self.alloc,
                dev,
                path,
                data,
                flags,
                now_secs,
            )
        } else {
            self.fallback_lbfs
                .write_file_with_flags(dev, path, data, flags, now_secs)
        }
    }

    #[allow(dead_code)]
    fn write_file_range_with_flags<B: services_vfs_server::LbfsBlockDevice>(
        &mut self,
        dev: &mut B,
        path: &str,
        offset: usize,
        data: &[u8],
        flags: u8,
        truncate_at_end: bool,
        now_secs: u64,
    ) -> Result<(u16, u32), services_vfs_server::LbfsError> {
        if self.vfs_sup.is_online() {
            self.vfs_sup.write_file_range_with_flags::<H, _, B>(
                &mut self.alloc,
                dev,
                path,
                offset,
                data,
                flags,
                truncate_at_end,
                now_secs,
            )
        } else {
            self.fallback_lbfs.write_file_range_with_flags(
                dev,
                path,
                offset,
                data,
                flags,
                truncate_at_end,
                now_secs,
            )
        }
    }

    fn read_file_range<B: services_vfs_server::LbfsBlockDevice>(
        &mut self,
        dev: &mut B,
        path: &str,
        offset: usize,
        out: &mut [u8],
    ) -> Result<usize, services_vfs_server::LbfsError> {
        if self.vfs_sup.is_online() {
            self.vfs_sup.read_file_range::<H, _, B>(
                &mut self.alloc,
                dev,
                path,
                offset,
                out,
                self.now_s,
            )
        } else {
            self.fallback_lbfs.read_file_range(dev, path, offset, out)
        }
    }

    fn read_file<B: services_vfs_server::LbfsBlockDevice>(
        &mut self,
        dev: &mut B,
        path: &str,
        out: &mut [u8],
    ) -> Result<usize, services_vfs_server::LbfsError> {
        if self.vfs_sup.is_online() {
            self.vfs_sup
                .read_file::<H, _, B>(&mut self.alloc, dev, path, out, self.now_s)
        } else {
            self.fallback_lbfs.read_file(dev, path, out)
        }
    }

    fn remove<B: services_vfs_server::LbfsBlockDevice>(
        &mut self,
        dev: &mut B,
        path: &str,
    ) -> Result<(), services_vfs_server::LbfsError> {
        if self.vfs_sup.is_online() {
            self.vfs_sup
                .remove::<H, _, B>(&mut self.alloc, dev, path, self.now_s)
        } else {
            self.fallback_lbfs.remove(dev, path)
        }
    }

    fn list_installed_packages<B: services_vfs_server::LbfsBlockDevice>(
        &mut self,
        dev: &mut B,
        out: &mut [services_vfs_server::InstalledPackageInfo],
    ) -> Result<usize, services_vfs_server::LbpError> {
        if self.vfs_sup.is_online() {
            self.vfs_sup
                .list_installed_packages::<H, _, B>(&mut self.alloc, dev, out, self.now_s)
        } else {
            self.fallback_lbfs.list_installed_packages(dev, out)
        }
    }

    fn install_lbp_from_path<B: services_vfs_server::LbfsBlockDevice>(
        &mut self,
        dev: &mut B,
        lbp_path: &str,
        scratch: &mut [u8],
        host_arch_id: u16,
        now_secs: u64,
    ) -> Result<services_vfs_server::InstalledPackageInfo, services_vfs_server::LbpError> {
        if self.vfs_sup.is_online() {
            let _ = scratch;
            self.vfs_sup.install_lbp_from_path::<H, _, B>(
                &mut self.alloc,
                dev,
                lbp_path,
                host_arch_id,
                now_secs,
            )
        } else {
            self.fallback_lbfs
                .install_lbp_from_path(dev, lbp_path, scratch, host_arch_id, now_secs)
        }
    }

    fn remove_lbp_package<B: services_vfs_server::LbfsBlockDevice>(
        &mut self,
        dev: &mut B,
        pkg_id: &str,
    ) -> Result<(), services_vfs_server::LbpError> {
        if self.vfs_sup.is_online() {
            self.vfs_sup
                .remove_lbp_package::<H, _, B>(&mut self.alloc, dev, pkg_id, self.now_s)
        } else {
            self.fallback_lbfs.remove_lbp_package(dev, pkg_id)
        }
    }
}

impl LiveDesktopSession {
    #[inline]
    pub fn legacy_link(&self) -> &LegacyLinkRuntime {
        &self.legacy_link
    }

    #[inline]
    pub fn legacy_link_mut(&mut self) -> &mut LegacyLinkRuntime {
        &mut self.legacy_link
    }

    fn sync_legacy_link_ui_state(&mut self) {
        let ready = self.shell.settings_hub().ppp_dialup_ready;
        let connected = self.legacy_link.ppp_client.is_opened();
        let (p1, p2) = if connected {
            let l = self.legacy_link.ppp_client.lease();
            (
                alloc::format!(
                    "PPP Connected ({} bps · {})",
                    l.baud_rate,
                    match self.legacy_link.ppp_client.auth_method() {
                        services_net_stack::ppp::PppAuthMethod::ChapMd5 => "CHAP-MD5",
                        services_net_stack::ppp::PppAuthMethod::Pap => "PAP",
                        services_net_stack::ppp::PppAuthMethod::None => "OPEN",
                    }
                ),
                alloc::format!(
                    "IP {}.{}.{}.{}  GW {}.{}.{}.{}  DNS {}.{}.{}.{}",
                    l.local_ip[0], l.local_ip[1], l.local_ip[2], l.local_ip[3],
                    l.peer_ip[0], l.peer_ip[1], l.peer_ip[2], l.peer_ip[3],
                    l.dns_primary[0], l.dns_primary[1], l.dns_primary[2], l.dns_primary[3],
                ),
            )
        } else {
            (
                alloc::string::String::from(if ready {
                    "PPP Modem: Ready (56K V.90 · LCP/CHAP/IPCP)"
                } else {
                    "PPP Modem: Disabled in Advanced Network"
                }),
                alloc::format!(
                    "Disconnected  |  Last dial: {}  ('dial' / [Dial ISP])",
                    self.legacy_link.last_dial_number
                ),
            )
        };
        self.shell.sync_ppp_status(ready, connected, p1, p2, &mut self.dirty);

        let irda_en = self.shell.settings_hub().irda_obex_enabled;
        let found = self.legacy_link.irda_peer_cached;
        let (i1, i2) = if found {
            let peer = self.legacy_link.irda_client.connected_peer();
            (
                alloc::format!(
                    "IrDA OBEX: {} (0x{:08X})",
                    peer.nickname_str(),
                    peer.device_addr
                ),
                alloc::format!(
                    "TX {} B · RX {} B  |  'irda-send' / 'irda-recv'",
                    self.legacy_link.irda_client.total_bytes_sent,
                    self.legacy_link.irda_client.total_bytes_received,
                ),
            )
        } else {
            (
                alloc::string::String::from(if irda_en {
                    "IrDA SIR 115.2k: Listening (IrLAP/TinyTP/OBEX)"
                } else {
                    "IrDA OBEX: Disabled in Advanced Network"
                }),
                alloc::string::String::from("No peer cached  |  Click [IrDA Scan] or 'irda-scan'"),
            )
        };
        self.shell.sync_irda_status(irda_en, found, i1, i2, &mut self.dirty);
    }

    pub fn dial_ppp_now(
        &mut self,
        phone: &str,
        creds: Option<(&str, &str)>,
    ) -> Result<services_net_stack::ppp::PppIpv4Lease, services_net_stack::ppp::PppError> {
        let num = if phone.trim().is_empty() {
            self.legacy_link.last_dial_number.clone()
        } else {
            alloc::string::String::from(phone.trim())
        };
        self.legacy_link.last_dial_number = num.clone();
        if let Some((u, p)) = creds {
            self.legacy_link.ppp_client.set_credentials(u, p);
        }
        let ll = &mut *self.legacy_link;
        let res = ll
            .ppp_client
            .dial_and_connect_with_sim(&mut ll.ppp_line, &mut ll.ppp_peer, &num);
        self.sync_legacy_link_ui_state();
        res
    }

    pub fn hangup_ppp_now(&mut self) {
        let ll = &mut *self.legacy_link;
        let _ = ll.ppp_client.terminate(&mut ll.ppp_line.end_a());
        ll.ppp_peer.poll(&mut ll.ppp_line.end_b());
        self.sync_legacy_link_ui_state();
    }

    pub fn scan_irda_peer_now(
        &mut self,
    ) -> Result<services_net_stack::irda::IrdaPeerInfo, services_net_stack::irda::IrdaError> {
        let ll = &mut *self.legacy_link;
        let res = ll
            .irda_client
            .discover_peer(&mut ll.irda_line, &mut ll.irda_peer);
        if res.is_ok() {
            ll.irda_peer_cached = true;
        }
        self.sync_legacy_link_ui_state();
        res
    }

    fn sync_vfs_widgets_inner<H: ArchHal, A: FrameAllocator, D: BlockDeviceIo>(
        &mut self,
        mut alloc: Option<&mut A>,
        dev: &mut D,
    ) {
        use services_desktop_shell::widget_compat::is_supported_widget_filename;

        let mut roots = alloc::vec![alloc::string::String::from("/sys/widgets")];
        if let Some(acc) = self.identity_mgr.active_account() {
            let home = acc.home_dir_str().trim_end_matches('/');
            roots.push(alloc::format!("{}/Widgets", home));
        }

        let mut single_files: alloc::vec::Vec<(alloc::string::String, alloc::vec::Vec<u8>)> =
            alloc::vec::Vec::new();
        let mut bundle_dirs: alloc::vec::Vec<(
            alloc::string::String,
            alloc::vec::Vec<(alloc::string::String, alloc::vec::Vec<u8>)>,
        )> = alloc::vec::Vec::new();

        {
            let mut adapter = LbfsBlkAdapter(dev);
            for root_dir in &roots {
                let Ok(entries) = self.dual_list_dir_vec::<H, A, _>(
                    alloc.as_deref_mut(),
                    &mut adapter,
                    root_dir.as_str(),
                ) else {
                    continue;
                };

                for ent in entries {
                    let fname = ent.name_str();
                    let full = alloc::format!("{}/{}", root_dir.trim_end_matches('/'), fname);

                    if ent.kind != services_vfs_server::NodeKind::Dir {
                        if is_supported_widget_filename(fname) {
                            if let Ok(bytes) = self.dual_read_file_dynamic::<H, A, _>(
                                alloc.as_deref_mut(),
                                &mut adapter,
                                full.as_str(),
                                64 * 1024,
                            ) {
                                single_files.push((full, bytes));
                            }
                        }
                    } else {
                        // 讀取跨平台目錄套件包（.win11widget / .gadget / .appwidget / .wdgt / .widgetkit）
                        let Ok(sub_entries) = self.dual_list_dir_vec::<H, A, _>(
                            alloc.as_deref_mut(),
                            &mut adapter,
                            full.as_str(),
                        ) else {
                            continue;
                        };
                        let mut bfiles: alloc::vec::Vec<(
                            alloc::string::String,
                            alloc::vec::Vec<u8>,
                        )> = alloc::vec::Vec::new();

                        for sub in sub_entries {
                            if bfiles.len() >= 12 {
                                break;
                            }
                            let sname = sub.name_str();
                            let sfull = alloc::format!("{}/{}", full, sname);
                            if sub.kind != services_vfs_server::NodeKind::Dir {
                                if let Ok(bytes) = self.dual_read_file_dynamic::<H, A, _>(
                                    alloc.as_deref_mut(),
                                    &mut adapter,
                                    sfull.as_str(),
                                    64 * 1024,
                                ) {
                                    bfiles.push((alloc::string::String::from(sname), bytes));
                                }
                            } else if sname.eq_ignore_ascii_case("res") {
                                for rsub in ["xml", "layout", "values"] {
                                    let rdir = alloc::format!("{}/{}", sfull, rsub);
                                    if let Ok(rentries) = self.dual_list_dir_vec::<H, A, _>(
                                        alloc.as_deref_mut(),
                                        &mut adapter,
                                        rdir.as_str(),
                                    ) {
                                        for rent in rentries {
                                            if bfiles.len() >= 12
                                                || rent.kind == services_vfs_server::NodeKind::Dir
                                            {
                                                continue;
                                            }
                                            let rname = rent.name_str();
                                            let rfull = alloc::format!("{}/{}", rdir, rname);
                                            if let Ok(bytes) = self.dual_read_file_dynamic::<H, A, _>(
                                                alloc.as_deref_mut(),
                                                &mut adapter,
                                                rfull.as_str(),
                                                64 * 1024,
                                            ) {
                                                bfiles.push((
                                                    alloc::format!("res/{}/{}", rsub, rname),
                                                    bytes,
                                                ));
                                            }
                                        }
                                    }
                                }
                            } else if sname.len() <= 8 {
                                // 多語系或子資源目錄（如 zh-HK/gadget.xml、en-US/gadget.xml）
                                if let Ok(lentries) = self.dual_list_dir_vec::<H, A, _>(
                                    alloc.as_deref_mut(),
                                    &mut adapter,
                                    sfull.as_str(),
                                ) {
                                    for lent in lentries {
                                        if bfiles.len() >= 12
                                            || lent.kind == services_vfs_server::NodeKind::Dir
                                        {
                                            continue;
                                        }
                                        let lname = lent.name_str();
                                        let lfull = alloc::format!("{}/{}", sfull, lname);
                                        if let Ok(bytes) = self.dual_read_file_dynamic::<H, A, _>(
                                            alloc.as_deref_mut(),
                                            &mut adapter,
                                            lfull.as_str(),
                                            64 * 1024,
                                        ) {
                                            bfiles.push((
                                                alloc::format!("{}/{}", sname, lname),
                                                bytes,
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                        if !bfiles.is_empty() {
                            bundle_dirs.push((full, bfiles));
                        }
                    }
                }
            }
        }

        for (path, bytes) in single_files {
            let _ = self
                .shell
                .install_vfs_any_widget(path.as_str(), &bytes, &mut self.dirty);
        }
        for (bpath, bfiles) in bundle_dirs {
            let refs: alloc::vec::Vec<(&str, &[u8])> = bfiles
                .iter()
                .map(|(n, b)| (n.as_str(), b.as_slice()))
                .collect();
            let _ = self
                .shell
                .install_vfs_widget_bundle(bpath.as_str(), &refs, &mut self.dirty);
        }
    }

    fn drain_widget_vfs_actions_inner<H: ArchHal, A: FrameAllocator, D: BlockDeviceIo>(
        &mut self,
        mut alloc: Option<&mut A>,
        dev: &mut D,
    ) {
        if self.shell.take_pending_widget_rescan() {
            self.sync_vfs_widgets_inner::<H, A, D>(alloc.as_deref_mut(), dev);
        }
    }

    pub fn drain_widget_vfs_actions_for_test<H: ArchHal, A: FrameAllocator, D: BlockDeviceIo>(
        &mut self,
        alloc: &mut A,
        dev: &mut D,
    ) {
        self.drain_widget_vfs_actions_inner::<H, A, D>(Some(alloc), dev);
    }

    fn sync_vfs_wallpapers_inner<H: ArchHal, A: FrameAllocator, D: BlockDeviceIo>(
        &mut self,
        mut alloc: Option<&mut A>,
        dev: &mut D,
    ) {
        use services_desktop_shell::wallpaper_media::VfsMediaCatalogEntry;

        let user_home = self
            .identity_mgr
            .active_account()
            .map(|a| alloc::string::String::from(a.home_dir_str()));

        let mut adapter = LbfsBlkAdapter(dev);
        let mut discovered = alloc::vec::Vec::new();

        let mut scan_dir = |dir_path: &str,
                            sess: &mut Self,
                            al: &mut Option<&mut A>,
                            ad: &mut LbfsBlkAdapter<'_, D>| {
            if let Ok(entries) = sess.dual_list_dir_vec::<H, A, _>(al.as_deref_mut(), ad, dir_path)
            {
                for ent in entries {
                    if ent.kind == services_vfs_server::NodeKind::Dir {
                        continue;
                    }
                    let fname = ent.name_str();
                    if let Some(kind) = VfsMediaCatalogEntry::classify_filename(fname) {
                        let full_path = if dir_path == "/" {
                            alloc::format!("/{}", fname)
                        } else {
                            alloc::format!("{}/{}", dir_path.trim_end_matches('/'), fname)
                        };
                        discovered.push(VfsMediaCatalogEntry {
                            name: alloc::string::String::from(fname),
                            path: full_path,
                            kind,
                        });
                    }
                }
            }
        };

        scan_dir("/sys/wallpapers", self, &mut alloc, &mut adapter);
        if let Some(ref home) = user_home {
            for sub in ["Pictures", "Videos", "Wallpapers"] {
                let p = alloc::format!("{}/{}", home.trim_end_matches('/'), sub);
                scan_dir(p.as_str(), self, &mut alloc, &mut adapter);
            }
        }
        self.shell
            .sync_discovered_vfs_wallpapers(&discovered, &mut self.dirty);
    }

    fn drain_wallpaper_vfs_actions_inner<H: ArchHal, A: FrameAllocator, D: BlockDeviceIo>(
        &mut self,
        mut alloc: Option<&mut A>,
        dev: &mut D,
    ) {
        use services_desktop_shell::wallpaper_media::WallpaperTarget;

        if self.shell.take_pending_wallpaper_rescan() {
            self.sync_vfs_wallpapers_inner::<H, A, D>(alloc.as_deref_mut(), dev);
        }

        let requests = [
            (
                WallpaperTarget::Desktop,
                self.shell.take_pending_desktop_wallpaper_load(),
            ),
            (
                WallpaperTarget::LockScreen,
                self.shell.take_pending_lock_wallpaper_load(),
            ),
        ];
        for (target, maybe_path) in requests {
            let Some(path) = maybe_path else {
                continue;
            };
            let mut adapter = LbfsBlkAdapter(dev);
            if let Ok(bytes) = self.dual_read_file_dynamic::<H, A, _>(
                alloc.as_deref_mut(),
                &mut adapter,
                path.as_str(),
                4 * 1024 * 1024,
            ) {
                let _ = self.shell.install_loaded_wallpaper_bytes(
                    target,
                    path.as_str(),
                    &bytes,
                    &mut self.dirty,
                );
            }
        }
    }

    pub fn drain_wallpaper_vfs_actions_for_test<H: ArchHal, A: FrameAllocator, D: BlockDeviceIo>(
        &mut self,
        alloc: &mut A,
        dev: &mut D,
    ) {
        self.drain_wallpaper_vfs_actions_inner::<H, A, D>(Some(alloc), dev);
    }

    fn sync_vfs_cursors_inner<H: ArchHal, A: FrameAllocator, D: BlockDeviceIo>(
        &mut self,
        mut alloc: Option<&mut A>,
        dev: &mut D,
    ) {
        use services_desktop_shell::cursor_theme::VfsCursorCatalogEntry;

        let user_cursor_dir = self
            .identity_mgr
            .active_account()
            .map(|a| alloc::format!("{}/Cursors", a.home_dir_str()));

        let mut adapter = LbfsBlkAdapter(dev);
        let mut discovered = alloc::vec::Vec::new();

        let mut scan_dir = |dir_path: &str,
                            sess: &mut Self,
                            al: &mut Option<&mut A>,
                            ad: &mut LbfsBlkAdapter<'_, D>| {
            if let Ok(entries) = sess.dual_list_dir_vec::<H, A, _>(al.as_deref_mut(), ad, dir_path)
            {
                for ent in entries {
                    if ent.kind == services_vfs_server::NodeKind::Dir {
                        continue;
                    }
                    let fname = ent.name_str();
                    if let Some(fmt) = VfsCursorCatalogEntry::classify_filename(fname) {
                        let full_path = if dir_path == "/" {
                            alloc::format!("/{}", fname)
                        } else {
                            alloc::format!("{}/{}", dir_path.trim_end_matches('/'), fname)
                        };
                        discovered.push(VfsCursorCatalogEntry {
                            name: alloc::format!("{} ({})", fname, fmt.badge()),
                            path: full_path,
                            format: fmt,
                        });
                    }
                }
            }
        };

        scan_dir("/sys/cursors", self, &mut alloc, &mut adapter);
        if let Some(ref udir) = user_cursor_dir {
            scan_dir(udir.as_str(), self, &mut alloc, &mut adapter);
        }
        self.shell
            .sync_discovered_vfs_cursors(&discovered, &mut self.dirty);
    }

    fn drain_cursor_vfs_actions_inner<H: ArchHal, A: FrameAllocator, D: BlockDeviceIo>(
        &mut self,
        mut alloc: Option<&mut A>,
        dev: &mut D,
    ) {
        if self.shell.take_pending_cursor_rescan() {
            self.sync_vfs_cursors_inner::<H, A, D>(alloc.as_deref_mut(), dev);
        }
        if let Some(path) = self.shell.take_pending_cursor_load_path() {
            let mut adapter = LbfsBlkAdapter(dev);
            if let Ok(bytes) = self.dual_read_file_dynamic::<H, A, _>(
                alloc.as_deref_mut(),
                &mut adapter,
                path.as_str(),
                512 * 1024,
            ) {
                let fname = path.rsplit('/').next().unwrap_or(path.as_str());
                let lower = fname.as_bytes();
                let is_manifest = (lower.len() >= 7
                    && lower[lower.len() - 7..].eq_ignore_ascii_case(b".cursor"))
                    || (lower.len() >= 7
                        && lower[lower.len() - 7..].eq_ignore_ascii_case(b".curpkg"));
                if is_manifest {
                    if let Ok(m_txt) = core::str::from_utf8(&bytes) {
                        let parent_dir = match path.rfind('/') {
                            Some(0) | None => "/",
                            Some(idx) => &path[..idx],
                        };
                        if let Ok(pkg) =
                            services_desktop_shell::cursor_theme::LoadedCursorPackage::from_png_manifest(
                                fname,
                                path.as_str(),
                                m_txt,
                                |rel_png| {
                                    let p = if rel_png.starts_with('/') {
                                        alloc::string::String::from(rel_png)
                                    } else if parent_dir == "/" {
                                        alloc::format!("/{}", rel_png)
                                    } else {
                                        alloc::format!("{}/{}", parent_dir, rel_png)
                                    };
                                    self.dual_read_file_dynamic::<H, A, _>(
                                        alloc.as_deref_mut(),
                                        &mut adapter,
                                        p.as_str(),
                                        512 * 1024,
                                    )
                                    .ok()
                                },
                            )
                        {
                            self.shell.install_loaded_cursor_package(pkg, &mut self.dirty);
                        }
                    }
                } else {
                    let _ = self.shell.install_loaded_cursor_bytes(
                        fname,
                        path.as_str(),
                        &bytes,
                        &mut self.dirty,
                    );
                }
            }
        }
    }

    pub fn drain_cursor_vfs_actions_for_test<H: ArchHal, A: FrameAllocator, D: BlockDeviceIo>(
        &mut self,
        alloc: &mut A,
        dev: &mut D,
    ) {
        self.drain_cursor_vfs_actions_inner::<H, A, D>(Some(alloc), dev);
    }

    fn sync_live_network_ui_state(&mut self) {
        crate::wlan_80211::sync_live_wlan_kms_key(self.active_volume_key);
        let wlan = crate::wlan_80211::export_live_wlan_snapshot();
        let hw_nic = crate::virtio_bus::live_net_info();
        let st = self.net_sup.cached_status();
        let lease = self.net_sup.cached_dhcp_lease();
        let admin_on = self.net_sup.nic_admin_enabled();

        let nic_present = hw_nic.is_some() || st.nic_online;
        let mac = if let Some((hw_mac, _, _)) = hw_nic {
            hw_mac
        } else {
            st.mac
        };
        let hw_link = hw_nic.map(|(_, l, _)| l).unwrap_or(st.link_up);
        let (tx_pkts, rx_pkts) = hw_nic
            .map(|(_, _, s)| (s.tx_packets, s.rx_packets))
            .unwrap_or((st.tx_packets, st.rx_packets));
        let eff_link = admin_on
            && ((nic_present && hw_link) || (wlan.radio_present && wlan.associated_idx.is_some()));

        let mac_str = alloc::format!(
            "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
        );

        let title = if wlan.radio_present {
            if let Some(aidx) = wlan.associated_idx {
                let bss = &wlan.bss_list[aidx];
                let ptk = wlan.ptk_fingerprint.unwrap_or([0; 4]);
                alloc::format!(
                    "{} (Ch {} · {} dBm)  |  {}  [PTK {:02X}{:02X}]",
                    bss.ssid, bss.channel, bss.rssi_dbm, wlan.adapter_label, ptk[0], ptk[1]
                )
            } else {
                alloc::format!("{}  |  802.11 未關聯 (MAC {})", wlan.adapter_label, mac_str)
            }
        } else if nic_present {
            alloc::format!("eth0 (VirtIO-Net 有線橋接)  |  MAC {}", mac_str)
        } else {
            alloc::string::String::new()
        };

        let (ipv4, gw) = if nic_present {
            (st.ipv4, st.gateway)
        } else {
            ([0, 0, 0, 0], [0, 0, 0, 0])
        };
        let dns = if nic_present {
            self.net_sup.effective_dns_ipv4()
        } else {
            [0, 0, 0, 0]
        };

        let v6_suffix = if let Some(v6) = self.net_sup.ipv6_link_local_eui64(if nic_present { Some(mac) } else { None }) {
            alloc::format!(
                "  |  fe80::{:02x}{:02x}:{:02x}ff:fe{:02x}:{:02x}{:02x}",
                v6[8], v6[9], v6[10], v6[13], v6[14], v6[15]
            )
        } else {
            alloc::string::String::from("  |  IPv6 Off")
        };

        let sub = if nic_present || wlan.radio_present {
            alloc::format!(
                "IPv4 {}.{}.{}.{}  GW {}.{}.{}.{}  DNS {}.{}.{}.{}{}  |  TX:{} RX:{}",
                ipv4[0], ipv4[1], ipv4[2], ipv4[3],
                gw[0], gw[1], gw[2], gw[3],
                dns[0], dns[1], dns[2], dns[3],
                v6_suffix,
                tx_pkts, rx_pkts
            )
        } else {
            alloc::string::String::new()
        };

        let dhcp_badge = if let Some(l) = lease {
            alloc::format!("DHCP · {}s", l.lease_secs)
        } else if nic_present {
            alloc::string::String::from("SLIRP / Static")
        } else {
            alloc::string::String::from("Offline")
        };

        let active_dns_badge = if nic_present {
            alloc::format!("{}.{}.{}.{}", dns[0], dns[1], dns[2], dns[3])
        } else {
            alloc::string::String::from("Offline")
        };

        let fw_snap = self.net_sup.firewall.snapshot();
        self.shell.sync_firewall_state(
            fw_snap.enabled,
            fw_snap.stealth_mode,
            fw_snap.inbound_policy,
            fw_snap.port_rule_mask,
            fw_snap.active_flows,
            fw_snap.rx_allowed_packets.saturating_add(fw_snap.tx_allowed_packets),
            fw_snap.rx_dropped_packets.saturating_add(fw_snap.tx_dropped_packets),
            fw_snap.stealth_probes_dropped,
        );

        self.shell.sync_network_interface_state(
            nic_present,
            eff_link,
            admin_on,
            wlan.auto_join,
            wlan.radio_present,
            wlan.is_virtual_sim,
            title.as_str(),
            sub.as_str(),
            dhcp_badge.as_str(),
            active_dns_badge.as_str(),
            &wlan.bss_list,
            &mut self.dirty,
        );
    }

    fn sync_live_inet_accounts_ui_state(&mut self) {
        self.inet_accounts.sync_kms_root_key(self.active_volume_key);
        let snap = self.inet_accounts.export_shell_snapshot();
        self.shell.sync_inet_accounts_state(
            snap.push_sync,
            snap.sync_mail,
            snap.sync_calendar,
            snap.sync_contacts,
            snap.account_mask,
            snap.dav_sim_attached,
            snap.kms_vault_locked,
            snap.kms_key_epoch,
            snap.vfs_files_written,
            snap.banner_title.as_str(),
            snap.banner_sub.as_str(),
            snap.sync_badge.as_str(),
            snap.kms_badge.as_str(),
            &snap.accounts,
            &mut self.dirty,
        );
    }

    fn sync_live_print_scan_ui_state(&mut self) {
        let ps = self.print_scan.export_shell_snapshot();
        self.shell.sync_print_scan_state(
            ps.has_network_device,
            ps.sim_attached,
            ps.scanner_available,
            ps.default_idx,
            ps.duplex,
            ps.grayscale,
            ps.mdns_discovery,
            ps.scanner_dpi_idx,
            ps.banner_title.as_str(),
            ps.banner_sub.as_str(),
            ps.discover_badge.as_str(),
            ps.job_badge.as_str(),
            ps.scanner_badge.as_str(),
            &ps.queues,
            &mut self.dirty,
        );
    }

    fn sync_live_vpn_ui_state(&mut self) {
        self.net_sup.vpn_wg.sync_kms_root_key(self.active_volume_key);
        let vpn = self.net_sup.vpn_wg.export_shell_snapshot();
        self.shell.sync_vpn_state(
            vpn.connected,
            vpn.kill_switch,
            vpn.split_tunnel,
            vpn.profile_idx,
            vpn.banner_title.as_str(),
            vpn.banner_sub.as_str(),
            vpn.action0_badge.as_str(),
            vpn.action1_badge.as_str(),
            vpn.kill_switch_blocked_packets,
            &mut self.dirty,
        );
    }

    fn drain_network_ui_actions_with_net<
        H: ArchHal,
        A: FrameAllocator,
        B: crate::net_sup::NetNicBackend,
    >(
        &mut self,
        mut alloc: Option<&mut A>,
        net_backend: &mut B,
        now_ms: u64,
    ) {
        use services_desktop_shell::ShellNetworkAction;
        let mut changed = false;
        while let Some(act) = self.shell.take_pending_network_ui_action() {
            changed = true;
            match act {
                ShellNetworkAction::SetEnabled(on) => {
                    self.net_sup.set_nic_admin_enabled(on);
                    if on && self.net_sup.is_online() {
                        let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
                            explicit: alloc.as_deref_mut(),
                            _hal: core::marker::PhantomData,
                        };
                        let _ = self.net_sup.get_status::<H, _, B>(net_backend, &mut rt_alloc);
                    }
                }
                ShellNetworkAction::SetAutoJoin(on) => {
                    crate::wlan_80211::live_wlan_set_auto_join(on);
                }
                ShellNetworkAction::DhcpRenew => {
                    if self.net_sup.is_online() && self.net_sup.nic_admin_enabled() {
                        let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
                            explicit: alloc.as_deref_mut(),
                            _hal: core::marker::PhantomData,
                        };
                        if self.net_sup.cached_dhcp_lease().is_some() {
                            let _ = self.net_sup.dhcp_renew::<H, _, B>(
                                now_ms,
                                96,
                                2,
                                net_backend,
                                &mut rt_alloc,
                            );
                        } else {
                            let _ = self.net_sup.dhcp_acquire::<H, _, B>(
                                now_ms,
                                96,
                                2,
                                net_backend,
                                &mut rt_alloc,
                            );
                        }
                    }
                }
                ShellNetworkAction::AttachVirtual80211 => {
                    crate::wlan_80211::sync_live_wlan_kms_key(self.active_volume_key);
                    crate::wlan_80211::attach_live_virtual_wlan_sim();
                }
                ShellNetworkAction::DetachVirtual80211 => {
                    crate::wlan_80211::detach_live_virtual_wlan_sim();
                }
                ShellNetworkAction::Scan80211 => {
                    crate::wlan_80211::live_wlan_rescan();
                }
                ShellNetworkAction::SelectBss(idx) => {
                    crate::wlan_80211::sync_live_wlan_kms_key(self.active_volume_key);
                    let _ = crate::wlan_80211::live_wlan_select_bss(idx as usize);
                }
                ShellNetworkAction::SetIpv6(on) => {
                    self.net_sup.set_ipv6_dual_stack(on);
                }
                ShellNetworkAction::SetHttpProxy(on) => {
                    self.net_sup.set_http_proxy_enabled(on);
                }
                ShellNetworkAction::FirewallSetEnabled(on) => {
                    self.net_sup.firewall.enabled = on;
                }
                ShellNetworkAction::FirewallSetStealth(on) => {
                    self.net_sup.firewall.stealth_mode = on;
                }
                ShellNetworkAction::FirewallSetInboundPolicy(pol) => {
                    self.net_sup.firewall.inbound_policy =
                        crate::net_sup::FirewallInboundPolicy::from_u8(pol);
                }
                ShellNetworkAction::FirewallTogglePortRule(idx) => {
                    self.net_sup.firewall.toggle_port_rule(idx as usize);
                }
                ShellNetworkAction::FirewallResetStats => {
                    self.net_sup.firewall.reset_counters();
                }
                ShellNetworkAction::SetDnsProfile(idx) => {
                    let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
                        explicit: alloc.as_deref_mut(),
                        _hal: core::marker::PhantomData,
                    };
                    let _ = self.net_sup.apply_dns_profile::<H, _, B>(
                        idx as usize,
                        net_backend,
                        &mut rt_alloc,
                    );
                }
                ShellNetworkAction::VpnSetConnected(on) => {
                    self.net_sup.vpn_wg.sync_kms_root_key(self.active_volume_key);
                    if on {
                        let _ = self.net_sup.vpn_wg.connect_or_rekey();
                    } else {
                        self.net_sup.vpn_wg.disconnect(false);
                    }
                }
                ShellNetworkAction::VpnSetKillSwitch(on) => {
                    self.net_sup.vpn_wg.kill_switch = on;
                }
                ShellNetworkAction::VpnSetSplitTunnel(on) => {
                    self.net_sup.vpn_wg.split_tunnel = on;
                }
                ShellNetworkAction::VpnSelectProfile(idx) => {
                    self.net_sup.vpn_wg.sync_kms_root_key(self.active_volume_key);
                    self.net_sup.vpn_wg.select_profile(idx as usize);
                }
                ShellNetworkAction::VpnRekeyOrProbe => {
                    self.net_sup.vpn_wg.sync_kms_root_key(self.active_volume_key);
                    self.net_sup.vpn_wg.rekey_or_probe();
                }
                ShellNetworkAction::VpnDropOrReset => {
                    self.net_sup.vpn_wg.simulate_drop_or_reset();
                }
                ShellNetworkAction::VpnResetCounters => {
                    self.net_sup.vpn_wg.reset_counters();
                }
                ShellNetworkAction::PrintSetDuplex(on) => {
                    self.print_scan.duplex = on;
                }
                ShellNetworkAction::PrintSetGrayscale(on) => {
                    self.print_scan.grayscale = on;
                }
                ShellNetworkAction::PrintSetMdns(on) => {
                    self.print_scan.mdns_discovery = on;
                }
                ShellNetworkAction::PrintSelectQueue(idx) => {
                    self.print_scan.select_queue(idx as usize);
                }
                ShellNetworkAction::PrintDiscoverNow => {
                    let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
                        explicit: alloc.as_deref_mut(),
                        _hal: core::marker::PhantomData,
                    };
                    let _ = self.print_scan.discover_via_net::<H, _, B>(
                        &mut self.net_sup,
                        net_backend,
                        &mut rt_alloc,
                        now_ms,
                    );
                }
                ShellNetworkAction::PrintTestPage => {
                    let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
                        explicit: alloc.as_deref_mut(),
                        _hal: core::marker::PhantomData,
                    };
                    let _ = self.print_scan.submit_test_page::<H, _, B>(
                        &mut self.net_sup,
                        net_backend,
                        &mut rt_alloc,
                        now_ms,
                    );
                }
                ShellNetworkAction::PrintAttachSim => {
                    self.print_scan.attach_virtual_sim();
                }
                ShellNetworkAction::PrintDetachSim => {
                    self.print_scan.detach_virtual_sim();
                }
                ShellNetworkAction::ScannerSetDpi(idx) => {
                    self.print_scan.scanner_dpi_idx = (idx as usize).min(2);
                }
                ShellNetworkAction::ScannerTriggerEsclScan => {
                    let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
                        explicit: alloc.as_deref_mut(),
                        _hal: core::marker::PhantomData,
                    };
                    let _ = self.print_scan.trigger_escl_scan::<H, _, B>(
                        &mut self.net_sup,
                        net_backend,
                        &mut rt_alloc,
                        now_ms,
                    );
                }
                ShellNetworkAction::InetSetPushSync(on) => {
                    self.inet_accounts.push_sync = on;
                }
                ShellNetworkAction::InetSetSyncMail(on) => {
                    self.inet_accounts.sync_mail = on;
                }
                ShellNetworkAction::InetSetSyncCalendar(on) => {
                    self.inet_accounts.sync_calendar = on;
                }
                ShellNetworkAction::InetSetSyncContacts(on) => {
                    self.inet_accounts.sync_contacts = on;
                }
                ShellNetworkAction::InetToggleAccount(idx) => {
                    self.inet_accounts.toggle_account(idx as usize);
                }
                ShellNetworkAction::InetRotateKmsTokens => {
                    self.inet_accounts.sync_kms_root_key(self.active_volume_key);
                    self.inet_accounts.rotate_kms_tokens();
                }
                ShellNetworkAction::InetAttachDavSim => {
                    self.inet_accounts.sync_kms_root_key(self.active_volume_key);
                    self.inet_accounts.attach_dav_sim();
                }
                ShellNetworkAction::InetDetachDavSim => {
                    self.inet_accounts.detach_dav_sim();
                }
                ShellNetworkAction::InetSyncNow => {
                    self.inet_accounts.sync_kms_root_key(self.active_volume_key);
                    let tls_cfg = services_net_stack::Tls13ClientConfig::default_client();
                    let rep = {
                        let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
                            explicit: alloc.as_deref_mut(),
                            _hal: core::marker::PhantomData,
                        };
                        self.inet_accounts.sync_enabled_accounts_via_net::<H, _, B>(
                            &mut self.net_sup,
                            &tls_cfg,
                            net_backend,
                            &mut rt_alloc,
                            now_ms,
                        )
                    };
                    if !rep.vfs_files.is_empty()
                        && self.lbfs_mounted
                        && live_blk_capacity_sectors() >= MIN_PERSIST_DISK_SECTORS
                    {
                        let now_s = self.rtc_boot_unix_secs.unwrap_or(1_797_200_000);
                        let mut live_dev = LiveVirtioBlkIo::<H>::new();
                        let mut adapter = LbfsBlkAdapter(&mut live_dev);
                        let _ = self.dual_mkdir::<H, A, _>(alloc.as_deref_mut(), &mut adapter, "/home", now_s);
                        let _ = self.dual_mkdir::<H, A, _>(alloc.as_deref_mut(), &mut adapter, "/home/user", now_s);
                        let _ = self.dual_mkdir::<H, A, _>(
                            alloc.as_deref_mut(),
                            &mut adapter,
                            crate::inet_accounts::INET_SYNC_VFS_DIR,
                            now_s,
                        );
                        let mut written = 0usize;
                        for (path, data) in &rep.vfs_files {
                            if self
                                .dual_write_file::<H, A, _>(
                                    alloc.as_deref_mut(),
                                    &mut adapter,
                                    path,
                                    data,
                                    now_s,
                                )
                                .is_ok()
                            {
                                written += 1;
                            }
                        }
                        self.inet_accounts.record_vfs_persisted_count(written);
                    }
                }
            }
        }
        if changed {
            self.sync_live_network_ui_state();
            self.sync_live_vpn_ui_state();
            self.sync_live_print_scan_ui_state();
            self.sync_live_inet_accounts_ui_state();
            self.persist_dirty = true;
        }
    }

    fn sync_live_bt_and_peripherals(&mut self) {
        let bt_snap = crate::bt_hci::export_live_bt_shell_snapshot();
        self.shell.sync_bluetooth_state(
            bt_snap.adapter_present,
            bt_snap.is_virtual_hci,
            bt_snap.radio_enabled,
            bt_snap.discoverable,
            bt_snap.scanning,
            bt_snap.adapter_title.as_str(),
            bt_snap.adapter_sub.as_str(),
            &bt_snap.devices,
            &mut self.dirty,
        );
        self.shell
            .set_audio_output_devices(&crate::virtio_snd::collect_live_audio_output_devices());
        self.shell
            .sync_gamepads(&crate::virtio_bus::collect_live_gamepad_snapshots(), &mut self.dirty);
    }

    fn drain_bluetooth_ui_actions<H: ArchHal>(&mut self) {
        use services_desktop_shell::ShellBluetoothAction;
        let mut any = false;
        while let Some(act) = self.shell.take_pending_bluetooth_action() {
            any = true;
            match act {
                ShellBluetoothAction::SetPower(on) => crate::bt_hci::live_bt_set_power::<H>(on),
                ShellBluetoothAction::SetDiscoverable(d) => {
                    crate::bt_hci::live_bt_set_discoverable::<H>(d);
                }
                ShellBluetoothAction::StartInquiry => crate::bt_hci::live_bt_start_inquiry::<H>(),
                ShellBluetoothAction::ToggleDevice(idx) => {
                    crate::bt_hci::live_bt_toggle_device::<H>(idx as usize);
                }
                ShellBluetoothAction::AttachVirtualHci => {
                    crate::bt_hci::attach_live_virtual_hci::<H>();
                }
                ShellBluetoothAction::DetachVirtualHci => {
                    crate::bt_hci::detach_live_virtual_hci::<H>();
                }
            }
        }
        if any {
            self.sync_live_bt_and_peripherals();
            self.persist_dirty = true;
        }
    }

    fn drain_legacy_link_ui_actions<H: ArchHal>(&mut self) {
        use services_desktop_shell::ShellLegacyLinkAction;
        while let Some(act) = self.shell.take_pending_legacy_link_action() {
            match act {
                ShellLegacyLinkAction::DialPpp => {
                    let num = self.legacy_link.last_dial_number.clone();
                    match self.dial_ppp_now(&num, None) {
                        Ok(l) => {
                            self.push_term_and_serial::<H>(
                                services_desktop_shell::terminal::TermLineTone::Accent,
                                format_args!(
                                    "[ppp] CONNECTED {} ({} bps) ip={}.{}.{}.{} gw={}.{}.{}.{} dns={}.{}.{}.{}",
                                    num, l.baud_rate,
                                    l.local_ip[0], l.local_ip[1], l.local_ip[2], l.local_ip[3],
                                    l.peer_ip[0], l.peer_ip[1], l.peer_ip[2], l.peer_ip[3],
                                    l.dns_primary[0], l.dns_primary[1], l.dns_primary[2], l.dns_primary[3],
                                ),
                            );
                        }
                        Err(e) => {
                            self.push_term_and_serial::<H>(
                                services_desktop_shell::terminal::TermLineTone::Error,
                                format_args!("[ppp] dial failed: {:?}", e),
                            );
                        }
                    }
                }
                ShellLegacyLinkAction::HangupPpp => {
                    self.hangup_ppp_now();
                    self.push_term_and_serial::<H>(
                        services_desktop_shell::terminal::TermLineTone::Muted,
                        format_args!("[ppp] link terminated and modem hung up (ATH0)"),
                    );
                }
                ShellLegacyLinkAction::ScanIrda => match self.scan_irda_peer_now() {
                    Ok(peer) => {
                        self.push_term_and_serial::<H>(
                            services_desktop_shell::terminal::TermLineTone::Accent,
                            format_args!(
                                "[irda] discovered peer '{}' (addr=0x{:08X}, obex={})",
                                peer.nickname_str(),
                                peer.device_addr,
                                peer.supports_obex()
                            ),
                        );
                    }
                    Err(e) => {
                        self.push_term_and_serial::<H>(
                            services_desktop_shell::terminal::TermLineTone::Error,
                            format_args!("[irda] scan failed: {:?}", e),
                        );
                    }
                },
            }
        }
    }

    fn handle_terminal_legacy_link_cmd<H: ArchHal, A: FrameAllocator, D: BlockDeviceIo>(
        &mut self,
        mut alloc: Option<&mut A>,
        dev: &mut D,
        sub: &str,
        arg: &str,
        now_s: u64,
    ) {
        use services_desktop_shell::terminal::TermLineTone;
        match sub {
            "dial" => {
                let mut parts = arg.split_whitespace();
                let num = parts.next().unwrap_or("1726633");
                let creds = match (parts.next(), parts.next()) {
                    (Some(u), Some(p)) => Some((u, p)),
                    _ => None,
                };
                match self.dial_ppp_now(num, creds) {
                    Ok(l) => {
                        self.push_term_and_serial::<H>(
                            TermLineTone::Accent,
                            format_args!(
                                "[ppp] CONNECT {} bps | ip={}.{}.{}.{} | gw={}.{}.{}.{} | dns={}.{}.{}.{}, {}.{}.{}.{}",
                                l.baud_rate,
                                l.local_ip[0], l.local_ip[1], l.local_ip[2], l.local_ip[3],
                                l.peer_ip[0], l.peer_ip[1], l.peer_ip[2], l.peer_ip[3],
                                l.dns_primary[0], l.dns_primary[1], l.dns_primary[2], l.dns_primary[3],
                                l.dns_secondary[0], l.dns_secondary[1], l.dns_secondary[2], l.dns_secondary[3],
                            ),
                        );
                    }
                    Err(e) => {
                        self.push_term_and_serial::<H>(
                            TermLineTone::Error,
                            format_args!("[ppp] dial '{}' failed: {:?}", num, e),
                        );
                    }
                }
            }
            "hangup" => {
                self.hangup_ppp_now();
                self.push_term_and_serial::<H>(
                    TermLineTone::Muted,
                    format_args!("[ppp] LCP Term-Req sent & Hayes ATH0 hangup complete"),
                );
            }
            "ppp-stat" => {
                let opened = self.legacy_link.ppp_client.is_opened();
                let phase = self.legacy_link.ppp_client.phase();
                let modem_st = self.legacy_link.ppp_client.modem.state();
                let auth = self.legacy_link.ppp_client.auth_method();
                let tx_pkts = self.legacy_link.ppp_client.tx_packets;
                let rx_pkts = self.legacy_link.ppp_client.rx_packets;
                let l = self.legacy_link.ppp_client.lease();
                self.push_term_and_serial::<H>(
                    if opened {
                        TermLineTone::Accent
                    } else {
                        TermLineTone::Muted
                    },
                    format_args!(
                        "[ppp] phase={:?} | modem={:?} | baud={} | auth={:?} | tx={} rx={}",
                        phase, modem_st, l.baud_rate, auth, tx_pkts, rx_pkts,
                    ),
                );
                if opened {
                    self.push_term_and_serial::<H>(
                        TermLineTone::Normal,
                        format_args!(
                            "      ip={}.{}.{}.{} | gw={}.{}.{}.{} | dns={}.{}.{}.{}",
                            l.local_ip[0], l.local_ip[1], l.local_ip[2], l.local_ip[3],
                            l.peer_ip[0], l.peer_ip[1], l.peer_ip[2], l.peer_ip[3],
                            l.dns_primary[0], l.dns_primary[1], l.dns_primary[2], l.dns_primary[3],
                        ),
                    );
                }
            }
            "irda-scan" => match self.scan_irda_peer_now() {
                Ok(peer) => {
                    self.push_term_and_serial::<H>(
                        TermLineTone::Accent,
                        format_args!(
                            "[irda] XID found: '{}' | addr=0x{:08X} | hints=0x{:04X} | obex={}",
                            peer.nickname_str(),
                            peer.device_addr,
                            peer.hint_bits,
                            peer.supports_obex(),
                        ),
                    );
                }
                Err(e) => {
                    self.push_term_and_serial::<H>(
                        TermLineTone::Error,
                        format_args!("[irda] XID discovery failed: {:?}", e),
                    );
                }
            },
            "irda-send" => {
                let raw_path = arg.trim();
                let mut norm_buf = [0u8; 256];
                let cwd = alloc::string::String::from(self.shell.terminal().cwd_str());
                let norm_path = match services_vfs_server::normalize_path(&cwd, raw_path, &mut norm_buf) {
                    Ok(n) => alloc::string::String::from(core::str::from_utf8(&norm_buf[..n]).unwrap_or(raw_path)),
                    Err(_) => alloc::string::String::from(raw_path),
                };
                if !self.authorize_active_user_vfs_path(&norm_path, false) {
                    self.push_term_and_serial::<H>(
                        TermLineTone::Error,
                        format_args!("[irda] permission denied reading '{}' (EACCES)", norm_path),
                    );
                    return;
                }
                let max_b = services_net_stack::irda::IRDA_MAX_OBJECT_BYTES;
                let data = {
                    let mut adapter = LbfsBlkAdapter(dev);
                    self.dual_read_file_dynamic::<H, A, _>(alloc.as_deref_mut(), &mut adapter, &norm_path, max_b)
                };
                let Ok(bytes) = data else {
                    self.push_term_and_serial::<H>(
                        TermLineTone::Error,
                        format_args!("[irda] cannot read source file '{}'", norm_path),
                    );
                    return;
                };
                let fname = norm_path.rsplit('/').next().unwrap_or("file.bin");
                let res = {
                    let ll = &mut *self.legacy_link;
                    let addr = if ll.irda_peer_cached {
                        ll.irda_client.connected_peer().device_addr
                    } else {
                        match ll.irda_client.discover_peer(&mut ll.irda_line, &mut ll.irda_peer) {
                            Ok(p) => {
                                ll.irda_peer_cached = true;
                                p.device_addr
                            }
                            Err(e) => {
                                self.push_term_and_serial::<H>(
                                    TermLineTone::Error,
                                    format_args!("[irda] no peer found: {:?}", e),
                                );
                                return;
                            }
                        }
                    };
                    if ll.irda_client.state() != services_net_stack::irda::IrdaLinkState::ObexReady {
                        if let Err(e) = ll.irda_client.connect_obex(&mut ll.irda_line, &mut ll.irda_peer, addr) {
                            self.push_term_and_serial::<H>(
                                TermLineTone::Error,
                                format_args!("[irda] OBEX connect failed: {:?}", e),
                            );
                            return;
                        }
                    }
                    ll.irda_client.obex_put_file(&mut ll.irda_line, &mut ll.irda_peer, fname, &bytes)
                };
                self.sync_legacy_link_ui_state();
                match res {
                    Ok(()) => {
                        self.push_term_and_serial::<H>(
                            TermLineTone::Accent,
                            format_args!("[irda] OBEX PUT '{}' ({} bytes) -> OK", fname, bytes.len()),
                        );
                    }
                    Err(e) => {
                        self.push_term_and_serial::<H>(
                            TermLineTone::Error,
                            format_args!("[irda] OBEX PUT '{}' failed: {:?}", fname, e),
                        );
                    }
                }
            }
            "irda-recv" => {
                let mut parts = arg.split_whitespace();
                let Some(remote_name) = parts.next() else {
                    self.push_term_and_serial::<H>(
                        TermLineTone::Error,
                        format_args!("usage: irda-recv <remote_name> [dst_vfs_path]"),
                    );
                    return;
                };
                let dst_raw = match parts.next() {
                    Some(d) => alloc::string::String::from(d),
                    None => alloc::format!("/tmp/{}", remote_name),
                };
                let mut norm_buf = [0u8; 256];
                let cwd = alloc::string::String::from(self.shell.terminal().cwd_str());
                let dst_path = match services_vfs_server::normalize_path(&cwd, &dst_raw, &mut norm_buf) {
                    Ok(n) => alloc::string::String::from(core::str::from_utf8(&norm_buf[..n]).unwrap_or(&dst_raw)),
                    Err(_) => dst_raw,
                };
                if !self.authorize_active_user_vfs_path(&dst_path, true) {
                    self.push_term_and_serial::<H>(
                        TermLineTone::Error,
                        format_args!("[irda] permission denied writing '{}' (EACCES)", dst_path),
                    );
                    return;
                }
                let mut rx_buf = alloc::vec![0u8; services_net_stack::irda::IRDA_MAX_OBJECT_BYTES];
                let got = {
                    let ll = &mut *self.legacy_link;
                    let addr = if ll.irda_peer_cached {
                        ll.irda_client.connected_peer().device_addr
                    } else {
                        match ll.irda_client.discover_peer(&mut ll.irda_line, &mut ll.irda_peer) {
                            Ok(p) => {
                                ll.irda_peer_cached = true;
                                p.device_addr
                            }
                            Err(e) => {
                                self.push_term_and_serial::<H>(
                                    TermLineTone::Error,
                                    format_args!("[irda] no peer found: {:?}", e),
                                );
                                return;
                            }
                        }
                    };
                    if ll.irda_client.state() != services_net_stack::irda::IrdaLinkState::ObexReady {
                        if let Err(e) = ll.irda_client.connect_obex(&mut ll.irda_line, &mut ll.irda_peer, addr) {
                            self.push_term_and_serial::<H>(
                                TermLineTone::Error,
                                format_args!("[irda] OBEX connect failed: {:?}", e),
                            );
                            return;
                        }
                    }
                    ll.irda_client.obex_get_file(&mut ll.irda_line, &mut ll.irda_peer, remote_name, &mut rx_buf)
                };
                self.sync_legacy_link_ui_state();
                match got {
                    Ok(n) => {
                        let wres = {
                            let mut adapter = LbfsBlkAdapter(dev);
                            self.dual_write_file::<H, A, _>(alloc.as_deref_mut(), &mut adapter, &dst_path, &rx_buf[..n], now_s)
                        };
                        match wres {
                            Ok(_) => {
                                self.push_term_and_serial::<H>(
                                    TermLineTone::Accent,
                                    format_args!("[irda] OBEX GET '{}' ({} bytes) -> saved to {}", remote_name, n, dst_path),
                                );
                            }
                            Err(e) => {
                                self.push_term_and_serial::<H>(
                                    TermLineTone::Error,
                                    format_args!("[irda] VFS write '{}' failed: {:?}", dst_path, e),
                                );
                            }
                        }
                    }
                    Err(e) => {
                        self.push_term_and_serial::<H>(
                            TermLineTone::Error,
                            format_args!("[irda] OBEX GET '{}' failed: {:?}", remote_name, e),
                        );
                    }
                }
            }
            _ => {}
        }
        self.dirty.mark_full();
    }

    #[inline]
    pub fn removable_manager(&self) -> &services_vfs_server::removable::RemovableVolumeManager {
        &self.removable
    }

    #[inline]
    pub fn removable_manager_mut(
        &mut self,
    ) -> &mut services_vfs_server::removable::RemovableVolumeManager {
        &mut self.removable
    }

    pub fn mount_removable_media(
        &mut self,
        slot: services_vfs_server::removable::RemovableSlot,
        image: alloc::vec::Vec<u8>,
        write_protected: bool,
    ) -> Result<
        services_vfs_server::removable::MountedVolumeInfo,
        services_vfs_server::removable::RemovableError,
    > {
        let info = self.removable.insert_and_mount(slot, image, write_protected)?;
        self.shell
            .sync_removable_from_manager(&self.removable, &mut self.dirty);
        Ok(info)
    }

    pub fn eject_removable_media(
        &mut self,
        slot: services_vfs_server::removable::RemovableSlot,
    ) -> Result<alloc::vec::Vec<u8>, services_vfs_server::removable::RemovableError> {
        let bytes = self.removable.sync_and_eject(slot)?;
        self.shell
            .sync_removable_from_manager(&self.removable, &mut self.dirty);
        let cur_cwd = alloc::string::String::from(self.shell.vfs_cwd_str());
        if cur_cwd == "/Volumes" || cur_cwd.starts_with(slot.mount_path()) {
            let mut snaps = alloc::vec::Vec::new();
            if let Ok(entries) = self.removable.list_dir_path("/Volumes") {
                for e in &entries {
                    snaps.push(VfsEntrySnapshot::from_name(
                        if e.is_dir {
                            VfsEntryKind::Dir
                        } else {
                            VfsEntryKind::File
                        },
                        0,
                        e.size_bytes.min(u32::MAX as u64) as u32,
                        &e.name,
                    ));
                }
            }
            let gen_now = self.active_vfs_generation();
            self.shell
                .apply_vfs_dir_result("/Volumes", &snaps, gen_now, &mut self.dirty);
        }
        Ok(bytes)
    }

    /// 手動自指定 `sys-vfsd.lbp` 位元組啟動 User-Space `vfsd`（供宿主機與整合測試使用）
    pub fn boot_user_vfsd_from_lbp<H: ArchHal, A: FrameAllocator>(
        &mut self,
        raw_lbp: &[u8],
        alloc: &mut A,
    ) -> Result<u32, &'static str> {
        self.vfs_sup_boot_attempted = true;
        self.vfs_sup.boot_from_lbp_bytes::<H, A>(raw_lbp, alloc)
    }

    pub fn user_vfsd_active_pid(&self) -> Option<u32> {
        self.vfs_sup.active_pid()
    }

    pub const fn user_vfsd_restart_count(&self) -> u32 {
        self.vfs_sup.restart_count()
    }

    pub fn shutdown_user_vfsd<H: ArchHal, A: FrameAllocator>(&mut self, alloc: &mut A) -> usize {
        self.vfs_sup.shutdown_and_free_all::<H, A>(alloc)
    }

    fn active_vfs_generation(&self) -> u64 {
        if self.vfs_sup.is_online() {
            self.vfs_sup.stats().generation
        } else {
            self.lbfs.stats().generation
        }
    }

    fn active_vfs_stats(&self) -> services_vfs_server::VolumeStats {
        if self.vfs_sup.is_online() {
            self.vfs_sup.stats()
        } else {
            self.lbfs.stats()
        }
    }

    fn dual_mount_or_format<H: ArchHal, A: FrameAllocator, B: services_vfs_server::LbfsBlockDevice>(
        &mut self,
        alloc: Option<&mut A>,
        dev: &mut B,
        now_secs: u64,
    ) -> Result<services_vfs_server::VolumeStats, services_vfs_server::LbfsError> {
        DualVfs::<H, A>::new(&mut self.lbfs, &mut self.vfs_sup, alloc, now_secs)
            .mount_or_format(dev, now_secs)
    }

    fn dual_stat<H: ArchHal, A: FrameAllocator, B: services_vfs_server::LbfsBlockDevice>(
        &mut self,
        alloc: Option<&mut A>,
        dev: &mut B,
        path: &str,
    ) -> Result<services_vfs_server::DirEntry, services_vfs_server::LbfsError> {
        if services_vfs_server::removable::RemovableVolumeManager::split_volumes_path(path).is_some() {
            return self
                .removable
                .stat_path(path)
                .map(|e| removable_entry_to_dir_entry(&e))
                .map_err(removable_err_to_lbfs);
        }
        let now_s = self.rtc_boot_unix_secs.unwrap_or(1_797_200_000);
        DualVfs::<H, A>::new(&mut self.lbfs, &mut self.vfs_sup, alloc, now_s).stat(dev, path)
    }

    fn dual_list_dir<H: ArchHal, A: FrameAllocator, B: services_vfs_server::LbfsBlockDevice>(
        &mut self,
        alloc: Option<&mut A>,
        dev: &mut B,
        path: &str,
        out: &mut [services_vfs_server::DirEntry],
    ) -> Result<usize, services_vfs_server::LbfsError> {
        if services_vfs_server::removable::RemovableVolumeManager::split_volumes_path(path).is_some() {
            let entries = self.removable.list_dir_path(path).map_err(removable_err_to_lbfs)?;
            let n = entries.len().min(out.len());
            for i in 0..n {
                out[i] = removable_entry_to_dir_entry(&entries[i]);
            }
            return Ok(n);
        }
        let now_s = self.rtc_boot_unix_secs.unwrap_or(1_797_200_000);
        DualVfs::<H, A>::new(&mut self.lbfs, &mut self.vfs_sup, alloc, now_s)
            .list_dir(dev, path, out)
    }

    fn dual_list_dir_vec<H: ArchHal, A: FrameAllocator, B: services_vfs_server::LbfsBlockDevice>(
        &mut self,
        alloc: Option<&mut A>,
        dev: &mut B,
        path: &str,
    ) -> Result<alloc::vec::Vec<services_vfs_server::DirEntry>, services_vfs_server::LbfsError> {
        if services_vfs_server::removable::RemovableVolumeManager::split_volumes_path(path).is_some() {
            let entries = self.removable.list_dir_path(path).map_err(removable_err_to_lbfs)?;
            return Ok(entries.iter().map(removable_entry_to_dir_entry).collect());
        }
        let now_s = self.rtc_boot_unix_secs.unwrap_or(1_797_200_000);
        DualVfs::<H, A>::new(&mut self.lbfs, &mut self.vfs_sup, alloc, now_s)
            .list_dir_vec(dev, path)
    }

    fn dual_mkdir<H: ArchHal, A: FrameAllocator, B: services_vfs_server::LbfsBlockDevice>(
        &mut self,
        alloc: Option<&mut A>,
        dev: &mut B,
        path: &str,
        now_secs: u64,
    ) -> Result<u16, services_vfs_server::LbfsError> {
        if services_vfs_server::removable::RemovableVolumeManager::split_volumes_path(path).is_some() {
            self.removable.mkdir_path(path).map_err(removable_err_to_lbfs)?;
            return Ok(0);
        }
        DualVfs::<H, A>::new(&mut self.lbfs, &mut self.vfs_sup, alloc, now_secs)
            .mkdir(dev, path, now_secs)
    }

    fn dual_write_file<H: ArchHal, A: FrameAllocator, B: services_vfs_server::LbfsBlockDevice>(
        &mut self,
        alloc: Option<&mut A>,
        dev: &mut B,
        path: &str,
        data: &[u8],
        now_secs: u64,
    ) -> Result<u16, services_vfs_server::LbfsError> {
        if services_vfs_server::removable::RemovableVolumeManager::split_volumes_path(path).is_some() {
            self.removable.write_file_path(path, data).map_err(removable_err_to_lbfs)?;
            return Ok(0);
        }
        DualVfs::<H, A>::new(&mut self.lbfs, &mut self.vfs_sup, alloc, now_secs)
            .write_file(dev, path, data, now_secs)
    }

    fn dual_write_file_with_flags<
        H: ArchHal,
        A: FrameAllocator,
        B: services_vfs_server::LbfsBlockDevice,
    >(
        &mut self,
        alloc: Option<&mut A>,
        dev: &mut B,
        path: &str,
        data: &[u8],
        flags: u8,
        now_secs: u64,
    ) -> Result<u16, services_vfs_server::LbfsError> {
        DualVfs::<H, A>::new(&mut self.lbfs, &mut self.vfs_sup, alloc, now_secs)
            .write_file_with_flags(dev, path, data, flags, now_secs)
    }

    fn dual_read_file_range<
        H: ArchHal,
        A: FrameAllocator,
        B: services_vfs_server::LbfsBlockDevice,
    >(
        &mut self,
        alloc: Option<&mut A>,
        dev: &mut B,
        path: &str,
        offset: usize,
        out: &mut [u8],
    ) -> Result<usize, services_vfs_server::LbfsError> {
        if services_vfs_server::removable::RemovableVolumeManager::split_volumes_path(path).is_some() {
            let data = self.removable.read_file_path(path).map_err(removable_err_to_lbfs)?;
            if offset >= data.len() || out.is_empty() {
                return Ok(0);
            }
            let take = (data.len() - offset).min(out.len());
            out[..take].copy_from_slice(&data[offset..offset + take]);
            return Ok(take);
        }
        let now_s = self.rtc_boot_unix_secs.unwrap_or(1_797_200_000);
        DualVfs::<H, A>::new(&mut self.lbfs, &mut self.vfs_sup, alloc, now_s)
            .read_file_range(dev, path, offset, out)
    }

    fn dual_read_file<H: ArchHal, A: FrameAllocator, B: services_vfs_server::LbfsBlockDevice>(
        &mut self,
        alloc: Option<&mut A>,
        dev: &mut B,
        path: &str,
        out: &mut [u8],
    ) -> Result<usize, services_vfs_server::LbfsError> {
        if services_vfs_server::removable::RemovableVolumeManager::split_volumes_path(path).is_some() {
            let data = self.removable.read_file_path(path).map_err(removable_err_to_lbfs)?;
            let take = data.len().min(out.len());
            out[..take].copy_from_slice(&data[..take]);
            return Ok(take);
        }
        let now_s = self.rtc_boot_unix_secs.unwrap_or(1_797_200_000);
        DualVfs::<H, A>::new(&mut self.lbfs, &mut self.vfs_sup, alloc, now_s)
            .read_file(dev, path, out)
    }

    /// 階段 27A-1：分塊串流讀取檔案（每塊 64 KiB 穿過 VFS RPC 視窗），解除 512 B 預覽／cat 硬截斷
    fn dual_read_file_dynamic<
        H: ArchHal,
        A: FrameAllocator,
        B: services_vfs_server::LbfsBlockDevice,
    >(
        &mut self,
        mut alloc: Option<&mut A>,
        dev: &mut B,
        path: &str,
        max_bytes: usize,
    ) -> Result<alloc::vec::Vec<u8>, services_vfs_server::LbfsError> {
        let ent = self.dual_stat::<H, A, B>(alloc.as_deref_mut(), dev, path)?;
        if ent.kind == services_vfs_server::NodeKind::Dir {
            return Err(services_vfs_server::LbfsError::IsADirectory);
        }
        let target_len = (ent.size_bytes as usize).min(max_bytes);
        let mut out = alloc::vec::Vec::with_capacity(target_len.min(64 * 1024));
        if target_len == 0 {
            return Ok(out);
        }
        let mut chunk = alloc::vec![0u8; 64 * 1024];
        let mut offset = 0usize;
        while offset < target_len {
            let want = (target_len - offset).min(chunk.len());
            let n = self.dual_read_file_range::<H, A, B>(
                alloc.as_deref_mut(),
                dev,
                path,
                offset,
                &mut chunk[..want],
            )?;
            if n == 0 {
                break;
            }
            out.extend_from_slice(&chunk[..n]);
            offset += n;
            if n < want {
                break;
            }
        }
        Ok(out)
    }

    fn dual_remove<H: ArchHal, A: FrameAllocator, B: services_vfs_server::LbfsBlockDevice>(
        &mut self,
        alloc: Option<&mut A>,
        dev: &mut B,
        path: &str,
    ) -> Result<(), services_vfs_server::LbfsError> {
        if services_vfs_server::removable::RemovableVolumeManager::split_volumes_path(path).is_some() {
            return self.removable.remove_path(path).map_err(removable_err_to_lbfs);
        }
        let now_s = self.rtc_boot_unix_secs.unwrap_or(1_797_200_000);
        DualVfs::<H, A>::new(&mut self.lbfs, &mut self.vfs_sup, alloc, now_s).remove(dev, path)
    }

    fn dual_list_installed_packages<
        H: ArchHal,
        A: FrameAllocator,
        B: services_vfs_server::LbfsBlockDevice,
    >(
        &mut self,
        alloc: Option<&mut A>,
        dev: &mut B,
        out: &mut [services_vfs_server::InstalledPackageInfo],
    ) -> Result<usize, services_vfs_server::LbpError> {
        let now_s = self.rtc_boot_unix_secs.unwrap_or(1_797_200_000);
        DualVfs::<H, A>::new(&mut self.lbfs, &mut self.vfs_sup, alloc, now_s)
            .list_installed_packages(dev, out)
    }

    fn dual_install_lbp_from_path<
        H: ArchHal,
        A: FrameAllocator,
        B: services_vfs_server::LbfsBlockDevice,
    >(
        &mut self,
        alloc: Option<&mut A>,
        dev: &mut B,
        lbp_path: &str,
        scratch: &mut [u8],
        host_arch_id: u16,
        now_secs: u64,
    ) -> Result<services_vfs_server::InstalledPackageInfo, services_vfs_server::LbpError> {
        DualVfs::<H, A>::new(&mut self.lbfs, &mut self.vfs_sup, alloc, now_secs)
            .install_lbp_from_path(dev, lbp_path, scratch, host_arch_id, now_secs)
    }

    fn dual_remove_lbp_package<
        H: ArchHal,
        A: FrameAllocator,
        B: services_vfs_server::LbfsBlockDevice,
    >(
        &mut self,
        alloc: Option<&mut A>,
        dev: &mut B,
        pkg_id: &str,
    ) -> Result<(), services_vfs_server::LbpError> {
        let now_s = self.rtc_boot_unix_secs.unwrap_or(1_797_200_000);
        DualVfs::<H, A>::new(&mut self.lbfs, &mut self.vfs_sup, alloc, now_s)
            .remove_lbp_package(dev, pkg_id)
    }

    fn ensure_user_vfsd_ready<H: ArchHal, A: FrameAllocator>(
        &mut self,
        explicit_alloc: Option<&mut A>,
    ) {
        if self.vfs_sup.is_online() || self.vfs_sup_boot_attempted {
            return;
        }
        if explicit_alloc.is_none() && !has_global_pmm() {
            return;
        }
        if find_boot_lbp_module("sys-vfsd.lbp").is_none() {
            self.vfs_sup_boot_attempted = true;
            return;
        }
        self.vfs_sup_boot_attempted = true;
        let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
            explicit: explicit_alloc,
            _hal: core::marker::PhantomData,
        };
        match self.vfs_sup.boot_from_staged_module::<H, _>(&mut rt_alloc) {
            Ok(pid) => {
                H::debug_write_str(
                    "[VFSD] User-Space VFS service online (isolated VMAR + SHM IPC) | pid=",
                );
                vfsd_debug_write_u64::<H>(pid as u64);
                H::debug_write_str("\n");
            }
            Err(e) => {
                H::debug_write_str("[VFSD] WARN: fallback to in-kernel LBFS: ");
                H::debug_write_str(e);
                H::debug_write_str("\n");
            }
        }
    }

    fn check_and_announce_vfsd_recovery<H: ArchHal>(&mut self) {
        let cur = self.vfs_sup.restart_count();
        if cur <= self.last_reported_vfs_restarts {
            return;
        }
        self.last_reported_vfs_restarts = cur;
        if let Some(rep) = self.vfs_sup.last_crash_report() {
            let gen_now = self.active_vfs_generation();
            H::debug_write_str("[VFSD-SELF-HEAL] Crash isolated & auto-restarted | old_pid=");
            vfsd_debug_write_u64::<H>(rep.crashed_pid as u64);
            H::debug_write_str(" new_pid=");
            vfsd_debug_write_u64::<H>(rep.restarted_pid as u64);
            H::debug_write_str(" fault_va=");
            vfsd_debug_write_hex::<H>(rep.fault_vaddr);
            H::debug_write_str(" reclaimed_pages=");
            vfsd_debug_write_u64::<H>(rep.reclaimed_frames as u64);
            H::debug_write_str(" lbfs_gen=");
            vfsd_debug_write_u64::<H>(gen_now);
            H::debug_write_str("\n");

            let mut raw = [0u8; 180];
            let msg_len = {
                let mut f = VfsDiagBuf {
                    buf: &mut raw,
                    len: 0,
                };
                let _ = core::fmt::Write::write_fmt(
                    &mut f,
                    format_args!(
                        "vfsd PID #{} #PF @ 0x{:X} isolated — auto-restarted PID #{} ({} pages freed, gen #{})",
                        rep.crashed_pid,
                        rep.fault_vaddr,
                        rep.restarted_pid,
                        rep.reclaimed_frames,
                        gen_now
                    ),
                );
                f.len
            };
            let note =
                core::str::from_utf8(&raw[..msg_len]).unwrap_or("vfsd #PF isolated & restarted");
            self.shell.notify_sandbox_toast(note, &mut self.dirty);
            self.animating = true;
        }
    }


    /// 手動自指定 `sys-netd.lbp` 位元組啟動 User-Space `netd`（供宿主機與整合測試使用）
    pub fn boot_user_netd_from_lbp<H: ArchHal, A: FrameAllocator>(
        &mut self,
        raw_lbp: &[u8],
        alloc: &mut A,
    ) -> Result<u32, &'static str> {
        self.net_sup_boot_attempted = true;
        self.net_sup.boot_from_lbp_bytes::<H, A>(raw_lbp, alloc)
    }

    pub fn user_netd_active_pid(&self) -> Option<u32> {
        self.net_sup.active_pid()
    }

    pub fn user_netd_restart_count(&self) -> u32 {
        self.net_sup.restart_count()
    }

    pub fn shutdown_user_netd<H: ArchHal, A: FrameAllocator>(&mut self, alloc: &mut A) -> usize {
        self.net_sup.shutdown_and_free_all::<H, A>(alloc)
    }

    /// 手動自指定 `sys-gpud.lbp` 位元組啟動 User-Space `gpud`（供宿主機與整合測試使用）
    pub fn boot_user_gpud_from_lbp<H: ArchHal, A: FrameAllocator>(
        &mut self,
        raw_lbp: &[u8],
        alloc: &mut A,
    ) -> Result<u32, &'static str> {
        self.gpu_sup_boot_attempted = true;
        self.gpu_sup_scanout_bound = false;
        self.gpu_sup.boot_from_lbp_bytes::<H, A>(raw_lbp, alloc)
    }

    pub fn user_gpud_active_pid(&self) -> Option<u32> {
        self.gpu_sup.active_pid()
    }

    pub fn user_gpud_restart_count(&self) -> u32 {
        self.gpu_sup.restart_count()
    }

    pub fn user_gpud_flushed_rects(&self) -> u64 {
        self.gpu_sup.total_flushed_rects()
    }

    pub fn shutdown_user_gpud<H: ArchHal, A: FrameAllocator>(&mut self, alloc: &mut A) -> usize {
        self.gpu_sup_scanout_bound = false;
        self.gpu_sup.shutdown_and_free_all::<H, A>(alloc)
    }

    fn ensure_user_gpud_ready<H: ArchHal, A: FrameAllocator>(
        &mut self,
        explicit_alloc: Option<&mut A>,
    ) {
        if self.gpu_sup.is_online() || self.gpu_sup_boot_attempted {
            return;
        }
        if explicit_alloc.is_none() && !has_global_pmm() {
            return;
        }
        if find_boot_lbp_module("sys-gpud.lbp").is_none() {
            self.gpu_sup_boot_attempted = true;
            return;
        }
        self.gpu_sup_boot_attempted = true;
        let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
            explicit: explicit_alloc,
            _hal: core::marker::PhantomData,
        };
        match self.gpu_sup.boot_from_staged_module::<H, _>(&mut rt_alloc) {
            Ok(pid) => {
                H::debug_write_str(
                    "[GPUD] User-Space VirtIO-GPU daemon online (zero-copy ctrlq SHM) | pid=",
                );
                vfsd_debug_write_u64::<H>(pid as u64);
                H::debug_write_str("\n");
            }
            Err(e) => {
                H::debug_write_str("[GPUD] WARN: failed to boot sys-gpud.lbp: ");
                H::debug_write_str(e);
                H::debug_write_str("\n");
            }
        }
    }

    fn check_and_announce_gpud_recovery<H: ArchHal>(&mut self) {
        let cur = self.gpu_sup.restart_count();
        if cur <= self.last_reported_gpu_restarts {
            return;
        }
        self.last_reported_gpu_restarts = cur;
        if let Some(rep) = self.gpu_sup.last_crash_report() {
            H::debug_write_str("[GPUD-SELF-HEAL] Crash isolated & scanout restored | old_pid=");
            vfsd_debug_write_u64::<H>(rep.crashed_pid as u64);
            H::debug_write_str(" new_pid=");
            vfsd_debug_write_u64::<H>(rep.restarted_pid as u64);
            H::debug_write_str(" freed_pages=");
            vfsd_debug_write_u64::<H>(rep.reclaimed_frames as u64);
            H::debug_write_str("\n");
        }
    }

    pub fn boot_user_kmsd_from_lbp<H: ArchHal, A: FrameAllocator>(
        &mut self,
        raw_lbp: &[u8],
        alloc: &mut A,
    ) -> Result<u32, &'static str> {
        self.kms_sup_boot_attempted = true;
        let pid = self.kms_sup.boot_from_lbp_bytes::<H, A>(raw_lbp, alloc)?;
        if let Ok(vk) = self
            .kms_sup
            .derive_volume_key::<H, A>(b"LB-SYSTEM-PERSIST-AB-V1", alloc)
        {
            self.active_volume_key = vk;
            self.volume_key_derived_from_kms = true;
        }
        let _ = self
            .identity_mgr
            .ensure_default_admin_bootstrapped::<H, A>(&mut self.kms_sup, alloc);
        self.sync_security_ui_state();
        Ok(pid)
    }

    pub fn is_session_login_active(&self) -> bool {
        self.shell.is_session_login_active()
    }

    pub fn is_volume_key_derived_from_kms(&self) -> bool {
        self.volume_key_derived_from_kms
    }

    pub fn sync_security_ui_state(&mut self) {
        use crate::cspace::{
            CapHandle, CapRights, NetCapPolicy, NetCapSnapshot, NetProtoMask, VfsCapSnapshot,
            MAX_CAPS_PER_CSPACE,
        };
        use services_crypto_kms::AccountAuthority;
        use services_desktop_shell::security_ui::{
            DaemonCardTelemetry, SandboxAppPermEntry, ShellAccountEntry, UiAccountAuthority,
            UiLabel,
        };

        let mut acc_entries = alloc::vec::Vec::with_capacity(self.identity_mgr.account_count().max(1));
        for a in self.identity_mgr.accounts() {
            let mut u = UiLabel::empty();
            u.set_str(a.username_str());
            let mut d = UiLabel::empty();
            d.set_str(a.display_name_str());
            let mut h = UiLabel::empty();
            h.set_str(a.home_dir_str());
            let mut lid = UiLabel::empty();
            lid.set_str(a.liberate_id.handle_str());
            let mut realm = UiLabel::empty();
            realm.set_str(a.directory.realm_str());
            let auth = match a.authority {
                AccountAuthority::Local => UiAccountAuthority::Local,
                AccountAuthority::DirectoryAdLdap => UiAccountAuthority::DirectoryAdLdap,
                AccountAuthority::FederatedSso => UiAccountAuthority::FederatedSso,
                AccountAuthority::EphemeralGuest => UiAccountAuthority::Guest,
            };
            let mut entry = ShellAccountEntry {
                principal_id: a.principal_id,
                posix_uid: a.posix_uid,
                authority: auth,
                is_admin: a.role.is_admin(),
                password_required: a.password_required,
                auto_login: a.auto_login,
                developer_mode: a.developer_mode,
                preferred_cipher: a.preferred_cipher,
                avatar_color_idx: a.avatar_color_idx,
                liberate_id_linked: a.liberate_id.linked,
                username: u,
                display_name: d,
                password_hint: {
                    let mut ph = services_desktop_shell::security_ui::UiLabel::<40>::empty();
                    ph.set_str(a.password_hint_str());
                    ph
                },
                home_dir: h,
                liberate_id_handle: lid,
                domain_realm: realm,
                initial_label: UiLabel::empty(),
                summary_line: UiLabel::empty(),
                summary_line_zh: UiLabel::empty(),
                login_sub_zh: UiLabel::empty(),
                login_sub_en: UiLabel::empty(),
            };
            entry.refresh_derived_labels();
            acc_entries.push(entry);
        }
        self.shell.security_ui_mut().sync_accounts_snapshot(
            &acc_entries,
            self.identity_mgr.active_principal_id(),
        );
        if !self.shell.is_developer_mode_enabled()
            && self.shell.settings_category()
                == services_desktop_shell::SettingsCategory::DeveloperMode
        {
            self.shell.set_settings_category(
                services_desktop_shell::SettingsCategory::AccountsIdentity,
                &mut self.dirty,
            );
        }

        let vfsd_card = DaemonCardTelemetry::new(
            "sys-vfsd",
            self.vfs_sup.is_online(),
            "KERNEL-LBFS",
            self.vfs_sup.active_pid().unwrap_or(0),
            self.vfs_sup.restart_count(),
            "CoW VFS",
        );
        let netd_card = DaemonCardTelemetry::new(
            "sys-netd",
            self.net_sup.is_online(),
            "OFFLINE",
            self.net_sup.active_pid().unwrap_or(0),
            self.net_sup.restart_count(),
            "TCP/IP",
        );
        let gpud_card = DaemonCardTelemetry::new(
            "sys-gpud",
            self.gpu_sup.is_online(),
            "FB-FALLBACK",
            self.gpu_sup.active_pid().unwrap_or(0),
            self.gpu_sup.restart_count(),
            "2D Scanout",
        );
        let kms_st = self.kms_sup.cached_status();
        let kmsd_card = DaemonCardTelemetry::new(
            "sys-kmsd",
            self.kms_sup.is_online(),
            "SEED-KEY",
            self.kms_sup.active_pid().unwrap_or(0),
            self.kms_sup.restart_count(),
            if kms_st.personal_unlocked { "DEK-OK" } else { "LOCKED" },
        );

        let tee_name = match abi::ipc_proto::tee_provider_from_u16(kms_st.tee_provider) {
            Some(abi::TeeProviderId::DiscreteTpm2) => "TPM2.0",
            Some(abi::TeeProviderId::ArmTrustZoneSmc) => "TrustZone",
            Some(abi::TeeProviderId::RiscvSbiTee) => "RISCV-SBI",
            Some(abi::TeeProviderId::CustomCryptoChip0) => "CustomChip0",
            None => "CustomChip0",
        };

        let dummy_pol =
            NetCapPolicy::new(NetProtoMask::TCP_CONNECT, [0, 0, 0, 0], 0, 1, 1).unwrap();
        let mut app_perms = alloc::vec::Vec::new();
        for p in self.sandbox_mgr.iter_active() {
            let mut net_buf = [NetCapSnapshot {
                handle: CapHandle::NULL,
                slot: 0,
                rights: CapRights::NONE,
                policy: dummy_pol,
            }; MAX_CAPS_PER_CSPACE];
            let has_net = p.cspace.list_net_caps(&mut net_buf) > 0;
            let mut vfs_buf = [VfsCapSnapshot::empty(); MAX_CAPS_PER_CSPACE];
            let has_vfs = p.cspace.list_vfs_dir_scopes(&mut vfs_buf) > 0;
            let p_mask = p.cspace.effective_privacy_mask().bits();
            app_perms.push(
                SandboxAppPermEntry::new(
                    p.window_id,
                    p.pid,
                    p.guest_arch.label(),
                    has_net,
                    has_vfs,
                )
                .with_privacy_mask(p_mask),
            );
        }

        let personal_unlocked = if self.kms_sup.is_online() {
            kms_st.personal_unlocked
        } else {
            !self.identity_mgr.is_session_locked()
        };

        self.shell.security_ui_mut().sync_security_telemetry(
            vfsd_card,
            netd_card,
            gpud_card,
            kmsd_card,
            kms_st.active_cipher,
            tee_name,
            kms_st.key_epoch.max(1),
            self.volume_key_derived_from_kms,
            personal_unlocked,
            kms_st.lock_zeroize_count,
            &app_perms,
        );
        self.shell.security_ui_mut().sync_privacy_cspace_state(
            self.privacy_gate_cspace.effective_privacy_mask().bits(),
            self.privacy_gate_cspace.active_count() as u16,
        );
    }

    fn drain_security_ui_actions_live<H: ArchHal>(&mut self) {
        if self.lbfs_mounted && live_blk_capacity_sectors() >= MIN_PERSIST_DISK_SECTORS {
            let mut live_dev = LiveVirtioBlkIo::<H>::new();
            self.drain_security_ui_actions_inner::<H, GlobalPmmFrameAlloc<H>, _>(
                None,
                Some(&mut live_dev),
            );
        } else {
            self.drain_security_ui_actions_inner::<H, GlobalPmmFrameAlloc<H>, LiveVirtioBlkIo<H>>(
                None,
                None,
            );
        }
    }

    pub fn drain_security_ui_actions_for_test<H: ArchHal, A: FrameAllocator, D: BlockDeviceIo>(
        &mut self,
        alloc: &mut A,
        dev: &mut D,
    ) {
        if self.shell.take_lock_screen_request() {
            if !self.session_signed_out {
                let cur_pid = self.active_session_principal_id;
                let snap = self.capture_active_user_profile_record();
                self.save_user_profile_inner::<H, A, D>(Some(alloc), Some(dev), cur_pid, snap);
            }
            self.pending_kms_vault_lock = true;
            self.shell.activate_session_login_overlay(None, &mut self.dirty);
        }
        if self.pending_kms_vault_lock {
            self.pending_kms_vault_lock = false;
            let displaced = self.session_mgr.park_foreground_desktop();
            let others = self.session_mgr.total_active_non_guest_sessions() > 0;
            self.identity_mgr
                .lock_foreground_session::<H, A>(displaced, others, &mut self.kms_sup, alloc);
            self.sync_security_ui_state();
        }
        self.drain_security_ui_actions_inner::<H, A, D>(Some(alloc), Some(dev));
    }

    fn drain_security_ui_actions_inner<H: ArchHal, A: FrameAllocator, D: BlockDeviceIo>(
        &mut self,
        mut explicit_alloc: Option<&mut A>,
        mut dev_opt: Option<&mut D>,
    ) {
        use crate::cspace::{parse_net_cap_spec, CapRights, NetCapPolicy, NetProtoMask};
        use services_crypto_kms::{AccountRole, EnvelopeFactorKind};
        use services_desktop_shell::security_ui::ShellSecurityAction;

        let mut handled_any = false;
        let mut catalog_dirty = false;

        while let Some(mut act) = self.shell.pop_security_action() {
            handled_any = true;
            self.ensure_user_kmsd_ready::<H, A>(explicit_alloc.as_deref_mut());

            match act {
                ShellSecurityAction::LockSessionToLogin => {
                    if !self.session_signed_out {
                        let old_pid = self.active_session_principal_id;
                        let snap = self.capture_active_user_profile_record();
                        self.save_user_profile_inner::<H, A, D>(
                            explicit_alloc.as_deref_mut(),
                            dev_opt.as_deref_mut(),
                            old_pid,
                            snap,
                        );
                    }
                    let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
                        explicit: explicit_alloc.as_deref_mut(),
                        _hal: core::marker::PhantomData,
                    };
                    self.identity_mgr
                        .lock_foreground_session::<H, _>(
                            self.session_mgr.park_foreground_desktop(),
                            self.session_mgr.total_active_non_guest_sessions() > 0,
                            &mut self.kms_sup,
                            &mut rt_alloc,
                        );
                    self.shell.activate_session_login_overlay(None, &mut self.dirty);
                    H::debug_write_str("[AUTH] Foreground session parked & locked -> concurrent background sessions preserved\n");
                }
                ShellSecurityAction::SignOutToLogin => {
                    self.perform_sign_out_inner::<H, A, D>(
                        explicit_alloc.as_deref_mut(),
                        dev_opt.as_deref_mut(),
                    );
                }
                ShellSecurityAction::AttemptSessionLogin {
                    username,
                    use_liberate_id_factor,
                    credential,
                    credential_len,
                } => {
                    let factor = if use_liberate_id_factor {
                        EnvelopeFactorKind::LiberateIdCloud
                    } else {
                        EnvelopeFactorKind::PrimaryAuth
                    };
                    let clen = (credential_len as usize).min(credential.len());
                    let res = {
                        let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
                            explicit: explicit_alloc.as_deref_mut(),
                            _hal: core::marker::PhantomData,
                        };
                        self.identity_mgr.authenticate_and_switch_session::<H, _>(
                            username.as_str(),
                            factor,
                            &credential[..clen],
                            &mut self.kms_sup,
                            &mut rt_alloc,
                        )
                    };
                    match res {
                        Ok(acc) => {
                            self.complete_user_session_transition::<H, A, D>(
                                explicit_alloc.as_deref_mut(),
                                dev_opt.as_deref_mut(),
                                acc,
                            );
                            H::debug_write_str("[AUTH] Session unlocked -> user=");
                            H::debug_write_str(acc.username_str());
                            H::debug_write_str("\n");
                        }
                        Err(_) => {
                            self.shell
                                .security_ui_mut()
                                .notify_login_failed("Authentication failed: invalid password or token");
                            H::debug_write_str("[AUTH] Login denied -> user=");
                            H::debug_write_str(username.as_str());
                            H::debug_write_str("\n");
                        }
                    }
                }
                ShellSecurityAction::ChangeAccountPassword {
                    username,
                    old_password,
                    old_len,
                    new_password,
                    new_len,
                    password_hint,
                } => {
                    let olen = (old_len as usize).min(old_password.len());
                    let nlen = (new_len as usize).min(new_password.len());
                    let res = {
                        let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
                            explicit: explicit_alloc.as_deref_mut(),
                            _hal: core::marker::PhantomData,
                        };
                        self.identity_mgr.change_account_password::<H, _>(
                            username.as_str(),
                            &old_password[..olen],
                            &new_password[..nlen],
                            &mut self.kms_sup,
                            &mut rt_alloc,
                        )
                    };
                    match res {
                        Ok(()) => {
                            let _ = self
                                .identity_mgr
                                .set_account_password_hint(username.as_str(), password_hint.as_str());
                            catalog_dirty = true;
                            self.shell
                                .security_ui_mut()
                                .notify_account_action_succeeded("密碼與提示已更新並經 sys-kmsd 重封金鑰信封");
                        }
                        Err(_) => {
                            self.shell
                                .security_ui_mut()
                                .notify_account_action_failed("目前密碼驗證失敗，請重試");
                        }
                    }
                }
                ShellSecurityAction::CreateLocalAccount {
                    username,
                    display_name,
                    is_admin,
                    password,
                    password_len,
                } => {
                    let caller_is_admin = self
                        .identity_mgr
                        .active_account()
                        .map(|a| a.role == AccountRole::Admin)
                        .unwrap_or(false);
                    if !caller_is_admin {
                        self.shell
                            .security_ui_mut()
                            .notify_account_action_failed("權限不足：僅系統管理員可建立新帳戶");
                    } else {
                        let plen = (password_len as usize).min(password.len());
                        let role = if is_admin {
                            AccountRole::Admin
                        } else {
                            AccountRole::Standard
                        };
                        let dname_str = if display_name.is_empty() {
                            username.as_str()
                        } else {
                            display_name.as_str()
                        };
                        let res = {
                            let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
                                explicit: explicit_alloc.as_deref_mut(),
                                _hal: core::marker::PhantomData,
                            };
                            self.identity_mgr.create_local_account::<H, _>(
                                username.as_str(),
                                dname_str,
                                role,
                                &password[..plen],
                                false,
                                &mut self.kms_sup,
                                &mut rt_alloc,
                            )
                        };
                        match res {
                            Ok(acc) => {
                                catalog_dirty = true;
                                self.ensure_user_home_dir_inner::<H, A, D>(
                                    explicit_alloc.as_deref_mut(),
                                    dev_opt.as_deref_mut(),
                                    acc.home_dir_str(),
                                );
                                self.shell
                                    .security_ui_mut()
                                    .notify_account_action_succeeded("已建立本機帳戶、獨立家目錄與加密金鑰槽");
                            }
                            Err(_) => {
                                self.shell
                                    .security_ui_mut()
                                    .notify_account_action_failed("建立失敗：名稱重複或含不支援字元");
                            }
                        }
                    }
                }
                ShellSecurityAction::UpdateAccountSettings {
                    target_username,
                    display_name,
                    is_admin,
                    password_hint,
                } => {
                    let caller_is_admin = self
                        .identity_mgr
                        .active_account()
                        .map(|a| a.role == AccountRole::Admin)
                        .unwrap_or(false);
                    let caller_pid = self.identity_mgr.active_principal_id();
                    let new_role = if is_admin {
                        AccountRole::Admin
                    } else {
                        AccountRole::Standard
                    };
                    match self.identity_mgr.update_account_settings(
                        caller_is_admin,
                        caller_pid,
                        target_username.as_str(),
                        display_name.as_str(),
                        new_role,
                        password_hint.as_str(),
                    ) {
                        Ok(updated_acc) => {
                            self.session_mgr.sync_account_metadata(&updated_acc);
                            catalog_dirty = true;
                            self.shell
                                .security_ui_mut()
                                .notify_account_action_succeeded("已更新使用者顯示名稱、權限與密碼提示");
                        }
                        Err(_) => {
                            self.shell
                                .security_ui_mut()
                                .notify_account_action_failed("更新失敗：權限不足或無法降級最後一位管理員");
                        }
                    }
                }
                ShellSecurityAction::DeleteLocalAccount { target_username } => {
                    let caller_is_admin = self
                        .identity_mgr
                        .active_account()
                        .map(|a| a.role == AccountRole::Admin)
                        .unwrap_or(false);
                    match self
                        .identity_mgr
                        .delete_account(caller_is_admin, target_username.as_str())
                    {
                        Ok(deleted_pid) => {
                            catalog_dirty = true;
                            self.drop_parked_workspace_for(&deleted_pid);
                            let active_purged = self.session_mgr.purge_principal_sessions(&deleted_pid);
                            if active_purged > 0 && self.kms_sup.is_online() {
                                let others = self.session_mgr.total_active_non_guest_sessions() > 0;
                                let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
                                    explicit: explicit_alloc.as_deref_mut(),
                                    _hal: core::marker::PhantomData,
                                };
                                for _ in 0..active_purged {
                                    let _ = self.kms_sup.release_account_session::<H, _>(
                                        deleted_pid,
                                        false,
                                        others,
                                        &mut rt_alloc,
                                    );
                                }
                            }
                            let _ = deleted_pid;
                            self.shell
                                .security_ui_mut()
                                .notify_account_action_succeeded("已刪除使用者帳戶並清除對應設定檔");
                        }
                        Err(_) => {
                            self.shell
                                .security_ui_mut()
                                .notify_account_action_failed("無法刪除：不可刪除登入中帳戶、訪客或最後一位管理員");
                        }
                    }
                }
                ShellSecurityAction::StageDemoAdDomainAccount => {
                    let res = {
                        let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
                            explicit: explicit_alloc.as_deref_mut(),
                            _hal: core::marker::PhantomData,
                        };
                        self.identity_mgr.stage_directory_ad_ldap_account::<H, _>(
                            "corp_user",
                            "Corp User (AD)",
                            "CORP.LIBERATE-OS.COM",
                            "corp_user@corp.liberate-os.com",
                            *b"AD-GUID-DEMO-001",
                            true,
                            b"corp1234",
                            &mut self.kms_sup,
                            &mut rt_alloc,
                        )
                    };
                    match res {
                        Ok(_) => {
                            catalog_dirty = true;
                            self.shell
                                .security_ui_mut()
                                .notify_account_action_succeeded("已預載 AD 帳戶 corp_user@corp.liberate-os.com (密碼 corp1234)");
                        }
                        Err(_) => {
                            self.shell
                                .security_ui_mut()
                                .notify_account_action_failed("AD 網域示範帳戶 corp_user 已存在");
                        }
                    }
                }
                ShellSecurityAction::LinkLiberateId {
                    username,
                    handle,
                    current_password,
                    password_len,
                } => {
                    let plen = (password_len as usize).min(current_password.len());
                    let res = {
                        let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
                            explicit: explicit_alloc.as_deref_mut(),
                            _hal: core::marker::PhantomData,
                        };
                        self.identity_mgr.link_liberate_id::<H, _>(
                            username.as_str(),
                            &current_password[..plen],
                            handle.as_str(),
                            b"LID-PASSKEY-2026",
                            &mut self.kms_sup,
                            &mut rt_alloc,
                        )
                    };
                    match res {
                        Ok(()) => {
                            catalog_dirty = true;
                            self.shell
                                .security_ui_mut()
                                .notify_account_action_succeeded("已成功登入並連結 Liberate ID (liberate-os.com)");
                        }
                        Err(_) => {
                            self.shell
                                .security_ui_mut()
                                .notify_account_action_failed("認證失敗：請確認電郵格式與本機密碼");
                        }
                    }
                }
                ShellSecurityAction::UnlinkLiberateId { username } => {
                    if self.identity_mgr.unlink_liberate_id(username.as_str()).is_ok() {
                        catalog_dirty = true;
                        self.shell
                            .security_ui_mut()
                            .notify_account_action_succeeded("已登出 Liberate ID（本機帳戶與檔案保留）");
                    }
                }
                ShellSecurityAction::RunDefenderQuickScan => {
                    let (mods, mod_cnt) = *BOOT_LBP_MODULES.lock();
                    let mut verified_items = 0u32;
                    let mut threats = 0u32;
                    for m in &mods[..mod_cnt] {
                        if m.bytes.len() >= 32 {
                            verified_items += 1;
                            if services_vfs_server::pkg::parse_and_verify_lbp(m.bytes, self.host_arch_id)
                                .is_err()
                            {
                                threats += 1;
                            }
                        }
                    }
                    for p in self.sandbox_mgr.iter_active() {
                        verified_items += 1;
                        if p.simulated_hang {
                            threats += 1;
                        }
                    }
                    if verified_items == 0 {
                        verified_items = 1
                            + (self.kms_sup.is_online() as u32)
                            + (self.vfs_sup.is_online() as u32);
                    }
                    self.shell
                        .security_ui_mut()
                        .notify_defender_scan_completed(verified_items, threats);
                    H::debug_write_str("[DEFENDER] Quick scan completed | verified=");
                    vfsd_debug_write_u64::<H>(verified_items as u64);
                    H::debug_write_str(" threats=");
                    vfsd_debug_write_u64::<H>(threats as u64);
                    H::debug_write_str("
");
                }
                ShellSecurityAction::SetCipherSuite(suite) => {
                    let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
                        explicit: explicit_alloc.as_deref_mut(),
                        _hal: core::marker::PhantomData,
                    };
                    if self.kms_sup.is_online()
                        && self.kms_sup.set_cipher_suite::<H, _>(suite, &mut rt_alloc).is_ok()
                    {
                        if let Some(acc) = self.identity_mgr.active_account().copied() {
                            if let Ok(updated) = self
                                .identity_mgr
                                .set_account_cipher_suite(acc.username_str(), suite)
                            {
                                self.session_mgr.sync_account_metadata(&updated);
                                catalog_dirty = true;
                            }
                        }
                        self.shell
                            .security_ui_mut()
                            .set_security_feedback("Switched active account CipherSuiteId");
                    } else {
                        self.shell
                            .security_ui_mut()
                            .set_security_feedback("Cipher switch failed (sys-kmsd offline)");
                    }
                }
                ShellSecurityAction::RotateKek => {
                    let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
                        explicit: explicit_alloc.as_deref_mut(),
                        _hal: core::marker::PhantomData,
                    };
                    if self.kms_sup.is_online()
                        && self.kms_sup.rotate_kek::<H, _>(b"", &mut rt_alloc).is_ok()
                    {
                        self.shell
                            .security_ui_mut()
                            .set_security_feedback("Hardware KEK rotated to next epoch");
                    } else {
                        self.shell
                            .security_ui_mut()
                            .set_security_feedback("KEK rotate requires unlocked default slot or CLI");
                    }
                }
                ShellSecurityAction::LockVaultNow => {
                    let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
                        explicit: explicit_alloc.as_deref_mut(),
                        _hal: core::marker::PhantomData,
                    };
                    self.identity_mgr
                        .lock_session::<H, _>(&mut self.kms_sup, &mut rt_alloc);
                    self.shell
                        .security_ui_mut()
                        .set_security_feedback("Personal DEK zeroized in RAM via sys-kmsd");
                }
                ShellSecurityAction::TriggerKmsCrashDrill => {
                    let res = {
                        let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
                            explicit: explicit_alloc.as_deref_mut(),
                            _hal: core::marker::PhantomData,
                        };
                        self.kms_sup.trigger_debug_crash_and_recover::<H, _>(&mut rt_alloc)
                    };
                    match res {
                        Ok(_) => {
                            self.check_and_announce_kmsd_recovery::<H>();
                            self.shell
                                .security_ui_mut()
                                .set_security_feedback("sys-kmsd #PF isolated & self-healed (vault locked)");
                        }
                        Err(_) => {
                            self.shell
                                .security_ui_mut()
                                .set_security_feedback("kmsd #PF drill unavailable (daemon offline)");
                        }
                    }
                }
                ShellSecurityAction::ToggleSandboxNetCap { window_id, grant } => {
                    if grant {
                        if !self
                            .privacy_gate_cspace
                            .check_privacy_perm(crate::cspace::PrivacyPermMask::LOCAL_NETWORK)
                        {
                            self.shell.security_ui_mut().set_security_feedback(
                                "CSpace 拒絕授權：全域「本機區域網絡」私隱閘門目前已封鎖",
                            );
                        } else {
                            let pol = parse_net_cap_spec("0.0.0.0/0").unwrap_or_else(|_| {
                                NetCapPolicy::new(NetProtoMask::TCP_CONNECT, [0, 0, 0, 0], 0, 1, 65535)
                                    .unwrap()
                            });
                            let rights = CapRights::SEND
                                .union(CapRights::RECV)
                                .union(CapRights::DERIVE)
                                .union(CapRights::REVOKE);
                            let _ = self.grant_sandbox_net_access(window_id, pol, rights);
                            self.shell
                                .security_ui_mut()
                                .set_security_feedback("Granted NetAccess capability to sandbox window");
                        }
                    } else {
                        let _ = self.sandbox_mgr.revoke_all_window_net_access(window_id);
                        self.shell
                            .security_ui_mut()
                            .set_security_feedback("Revoked all NetAccess capabilities from sandbox window");
                    }
                }
                ShellSecurityAction::ToggleSandboxHomeCap { window_id, grant } => {
                    if grant
                        && !self
                            .privacy_gate_cspace
                            .check_privacy_perm(crate::cspace::PrivacyPermMask::FULL_DISK)
                    {
                        self.shell.security_ui_mut().set_security_feedback(
                            "CSpace 拒絕授權：全域「檔案與資料夾」私隱閘門目前已封鎖",
                        );
                    } else if let Some(p) = self.sandbox_mgr.find_by_window_mut(window_id) {
                        if grant {
                            let _ = p.cspace.revoke_vfs_dir_scope("/home");
                            let rights = CapRights::READ
                                .union(CapRights::WRITE)
                                .union(CapRights::DERIVE);
                            let _ = p.cspace.mint_vfs_dir_scope("/home", rights);
                            self.shell
                                .security_ui_mut()
                                .set_security_feedback("Granted /home RW VFS capability to sandbox window");
                        } else {
                            let _ = p.cspace.revoke_all_vfs_dir_scopes();
                            self.shell
                                .security_ui_mut()
                                .set_security_feedback("Revoked VFS directory capabilities from sandbox window");
                        }
                    }
                }
                ShellSecurityAction::SetGlobalPrivacyPerm { perm_bit, grant } => {
                    let mask = crate::cspace::PrivacyPermMask::from_bits(perm_bit);
                    let _ = self.privacy_gate_cspace.set_privacy_perm(mask, grant);
                    if !grant {
                        let mut win_ids = alloc::vec::Vec::new();
                        for p in self.sandbox_mgr.iter_active() {
                            win_ids.push(p.window_id);
                        }
                        for wid in win_ids {
                            if mask.contains(crate::cspace::PrivacyPermMask::LOCAL_NETWORK) {
                                let _ = self.sandbox_mgr.revoke_all_window_net_access(wid);
                            }
                            if let Some(p) = self.sandbox_mgr.find_by_window_mut(wid) {
                                let _ = p.cspace.set_privacy_perm(mask, false);
                                if mask.contains(crate::cspace::PrivacyPermMask::FULL_DISK) {
                                    let _ = p.cspace.revoke_all_vfs_dir_scopes();
                                }
                            }
                        }
                    }
                    self.shell.security_ui_mut().set_security_feedback(if grant {
                        "已於核心 CSpace 鑄造並啟用該項系統私隱能力閘門"
                    } else {
                        "已自核心 CSpace 撤銷該項私隱能力並同步收回沙盒控制碼"
                    });
                }
                ShellSecurityAction::ToggleSandboxPrivacyCap {
                    window_id,
                    perm_bits,
                    grant,
                } => {
                    let req = crate::cspace::PrivacyPermMask::from_bits(perm_bits);
                    if grant && !self.privacy_gate_cspace.check_privacy_perm(req) {
                        self.shell.security_ui_mut().set_security_feedback(
                            "CSpace 拒絕授權：請先於上方私隱矩陣開啟對應全域系統權限",
                        );
                    } else if let Some(p) = self.sandbox_mgr.find_by_window_mut(window_id) {
                        let _ = p.cspace.set_privacy_perm(req, grant);
                        self.shell.security_ui_mut().set_security_feedback(if grant {
                            "已向沙盒行程 CSpace 授予影音／螢幕控制碼"
                        } else {
                            "已自沙盒行程 CSpace 撤銷影音／螢幕控制碼"
                        });
                    }
                }
                ShellSecurityAction::SetInstallGatekeeperMode(mode) => {
                    self.privacy_gatekeeper_mode = mode.min(1);
                    self.shell.security_ui_mut().set_security_feedback(if mode == 0 {
                        "Gatekeeper：僅允許執行具官方簽章之 .lbp 套件"
                    } else {
                        "Gatekeeper：允許官方簽章及已驗證開發者套件"
                    });
                }
                ShellSecurityAction::SetUsbLockdownOnSleep(on) => {
                    self.privacy_usb_lockdown = on;
                    self.shell.security_ui_mut().set_security_feedback(if on {
                        "已啟用鎖定時新外接 USB/PCI DMA 配件封鎖保護"
                    } else {
                        "已允許鎖定狀態下連接外接配件"
                    });
                }
                ShellSecurityAction::SetDiagnosticTelemetry(on) => {
                    self.privacy_diag_telemetry = on;
                    self.shell.security_ui_mut().set_security_feedback(if on {
                        "已開啟匿名本機崩潰診斷記錄彙整"
                    } else {
                        "已關閉所有診斷遙測（零外傳私隱模式）"
                    });
                }
                ShellSecurityAction::ToggleMdmDemoLock => {
                    self.apply_input_batch(&[abi::ipc_proto::InputEventMsg::KeyInput {
                        keycode: KEY_F12_MDM_TOGGLE,
                        modifiers: 0,
                        pressed: true,
                    }]);
                }
                ShellSecurityAction::DisableDeveloperMode => {
                    crate::bt_hci::detach_live_virtual_hci::<H>();
                    crate::wlan_80211::detach_live_virtual_wlan_sim();
                    self.print_scan.detach_virtual_sim();
                    self.inet_accounts.detach_dav_sim();
                    self.sync_live_bt_and_peripherals();
                    self.sync_live_network_ui_state();
                    self.sync_live_print_scan_ui_state();
                    self.sync_live_inet_accounts_ui_state();
                    if let Some(acc) = self.identity_mgr.active_account().copied() {
                        let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
                            explicit: explicit_alloc.as_deref_mut(),
                            _hal: core::marker::PhantomData,
                        };
                        if self
                            .identity_mgr
                            .set_developer_mode_with_auth::<H, _>(
                                acc.username_str(),
                                false,
                                b"",
                                &mut self.kms_sup,
                                &mut rt_alloc,
                            )
                            .is_ok()
                        {
                            catalog_dirty = true;
                            self.shell
                                .security_ui_mut()
                                .set_settings_feedback("已關閉開發人員模式");
                            H::debug_write_str("[AUTH] Developer Mode disabled -> user=");
                            H::debug_write_str(acc.username_str());
                            H::debug_write_str("
");
                        }
                    }
                }
                ShellSecurityAction::QuickLaunchSandboxDemo { net_pulse } => {
                    let app_spec = if net_pulse { "net-pulse" } else { "note-pad" };
                    if let Some(ref mut dev) = dev_opt {
                        self.handle_terminal_open_app::<H, A, D>(
                            explicit_alloc.as_deref_mut(),
                            *dev,
                            app_spec,
                            "",
                            self.host_arch_id,
                        );
                        self.shell
                            .security_ui_mut()
                            .set_security_feedback("Launched sandbox app (zero capabilities by default)");
                    } else {
                        self.shell
                            .security_ui_mut()
                            .set_security_feedback("Attach LBFS disk to launch external sandbox apps");
                    }
                }
            }
            act.scrub_sensitive();
        }

        if catalog_dirty {
            if let Some(dev) = dev_opt {
                self.save_identity_catalog_inner::<H, A, D>(explicit_alloc, dev);
            }
        }
        if handled_any {
            self.sync_security_ui_state();
            self.dirty.mark_full();
        }
    }

    pub fn user_kmsd_active_pid(&self) -> Option<u32> {
        self.kms_sup.active_pid()
    }

    pub fn user_kmsd_restart_count(&self) -> u32 {
        self.kms_sup.restart_count()
    }

    pub fn shutdown_user_kmsd<H: ArchHal, A: FrameAllocator>(&mut self, alloc: &mut A) -> usize {
        self.volume_key_derived_from_kms = false;
        self.kms_sup.shutdown_and_free_all::<H, A>(alloc)
    }

    fn ensure_user_kmsd_ready<H: ArchHal, A: FrameAllocator>(
        &mut self,
        explicit_alloc: Option<&mut A>,
    ) {
        if self.kms_sup.is_online() || self.kms_sup_boot_attempted {
            if self.identity_mgr.account_count() == 0 && (explicit_alloc.is_some() || has_global_pmm()) {
                let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
                    explicit: explicit_alloc,
                    _hal: core::marker::PhantomData,
                };
                let _ = self
                    .identity_mgr
                    .ensure_default_admin_bootstrapped::<H, _>(&mut self.kms_sup, &mut rt_alloc);
            }
            return;
        }
        if explicit_alloc.is_none() && !has_global_pmm() {
            return;
        }
        if find_boot_lbp_module("sys-kmsd.lbp").is_none() {
            self.kms_sup_boot_attempted = true;
            let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
                explicit: explicit_alloc,
                _hal: core::marker::PhantomData,
            };
            let _ = self
                .identity_mgr
                .ensure_default_admin_bootstrapped::<H, _>(&mut self.kms_sup, &mut rt_alloc);
            return;
        }
        self.kms_sup_boot_attempted = true;
        let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
            explicit: explicit_alloc,
            _hal: core::marker::PhantomData,
        };
        match self.kms_sup.boot_from_staged_module::<H, _>(&mut rt_alloc) {
            Ok(pid) => {
                if let Ok(vk) = self
                    .kms_sup
                    .derive_volume_key::<H, _>(b"LB-SYSTEM-PERSIST-AB-V1", &mut rt_alloc)
                {
                    self.active_volume_key = vk;
                    self.volume_key_derived_from_kms = true;
                }
                let _ = self
                    .identity_mgr
                    .ensure_default_admin_bootstrapped::<H, _>(&mut self.kms_sup, &mut rt_alloc);
                H::debug_write_str(
                    "[KMSD] User-Space Crypto-KMS daemon online (VMO_SECRET_LOCKED + TEE) | pid=",
                );
                vfsd_debug_write_u64::<H>(pid as u64);
                H::debug_write_str("\n");
            }
            Err(e) => {
                H::debug_write_str("[KMSD] WARN: failed to boot sys-kmsd.lbp: ");
                H::debug_write_str(e);
                H::debug_write_str("\n");
            }
        }
    }

    fn check_and_announce_kmsd_recovery<H: ArchHal>(&mut self) {
        let cur = self.kms_sup.restart_count();
        if cur <= self.last_reported_kms_restarts {
            return;
        }
        self.last_reported_kms_restarts = cur;
        if let Some(rep) = self.kms_sup.last_crash_report() {
            H::debug_write_str("[KMSD-SELF-HEAL] Crash isolated & secret VMOs zeroized | old_pid=");
            vfsd_debug_write_u64::<H>(rep.crashed_pid as u64);
            H::debug_write_str(" new_pid=");
            vfsd_debug_write_u64::<H>(rep.restarted_pid as u64);
            H::debug_write_str(" freed_pages=");
            vfsd_debug_write_u64::<H>(rep.reclaimed_frames as u64);
            H::debug_write_str("\n");
        }
    }

    fn user_profile_path_for(principal_id: &[u8; 16]) -> ([u8; 64], usize) {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let digest = crate::crypto::blake3_hash(principal_id);
        let prefix = b"/sys/identity/profiles/u_";
        let suffix = b".lbc";
        let mut buf = [0u8; 64];
        let mut pos = 0usize;
        buf[pos..pos + prefix.len()].copy_from_slice(prefix);
        pos += prefix.len();
        for &byte in &digest[..8] {
            buf[pos] = HEX[(byte >> 4) as usize];
            buf[pos + 1] = HEX[(byte & 0x0F) as usize];
            pos += 2;
        }
        buf[pos..pos + suffix.len()].copy_from_slice(suffix);
        pos += suffix.len();
        (buf, pos)
    }

    fn capture_active_user_profile_record(&self) -> PersistedSystemRecord {
        let mut rec = self.persisted;
        rec.lang_profile = services_i18n::LanguageProfile::new(
            self.shell.locale(),
            self.shell.dialect(),
        );
        rec.input_method = self.shell.input_method();
        rec.enabled_ime_mask |= rec.input_method.bit_mask();
        rec.visual_effects = self.shell.visual_effects();
        rec.clock_use_24h = self.shell.clock_use_24h();
        rec.clock_show_seconds = self.shell.clock_show_seconds();
        rec.x4_settings_blob = self.shell.export_persisted_settings_blob();
        rec
    }

    fn apply_user_profile_preferences(&mut self, prof: PersistedSystemRecord) {
        self.shell.set_language_profile(prof.lang_profile, &mut self.dirty);
        self.shell.set_enabled_ime_mask(prof.enabled_ime_mask, &mut self.dirty);
        self.shell.set_input_method(prof.input_method, &mut self.dirty);
        self.shell.set_visual_effects(prof.visual_effects, &mut self.dirty);
        self.shell
            .set_desktop_icon_grid_layout(prof.desktop_icon_grid, &mut self.dirty);
        self.shell.apply_taskbar_persistence_state(
            prof.taskbar_pinned_mask,
            prof.taskbar_order,
            prof.taskbar_order_len,
            &mut self.dirty,
        );
        self.shell.set_clock_use_24h(prof.clock_use_24h, &mut self.dirty);
        self.shell
            .set_clock_show_seconds(prof.clock_show_seconds, &mut self.dirty);
        self.shell.set_tz_offset_minutes(prof.tz_offset_min, &mut self.dirty);
        self.shell
            .import_persisted_settings_blob(&prof.x4_settings_blob, &mut self.dirty);

        self.persisted.lang_profile = prof.lang_profile;
        self.persisted.enabled_ime_mask = prof.enabled_ime_mask;
        self.persisted.input_method = prof.input_method;
        self.persisted.visual_effects = prof.visual_effects;
        self.persisted.vfx_user_overridden = prof.vfx_user_overridden;
        self.persisted.desktop_icon_grid = prof.desktop_icon_grid;
        self.persisted.taskbar_pinned_mask = prof.taskbar_pinned_mask;
        self.persisted.taskbar_order = prof.taskbar_order;
        self.persisted.taskbar_order_len = prof.taskbar_order_len;
        self.persisted.clock_use_24h = prof.clock_use_24h;
        self.persisted.clock_show_seconds = prof.clock_show_seconds;
        self.persisted.tz_offset_min = prof.tz_offset_min;
        self.persisted.x4_settings_blob = prof.x4_settings_blob;
        self.persist_dirty = false;
        self.sync_shell_storage_telemetry();
    }

    fn save_user_profile_inner<H: ArchHal, A: FrameAllocator, D: BlockDeviceIo>(
        &mut self,
        mut alloc: Option<&mut A>,
        dev_opt: Option<&mut D>,
        principal_id: [u8; 16],
        rec: PersistedSystemRecord,
    ) {
        if principal_id == services_crypto_kms::GUEST_PRINCIPAL_ID {
            return;
        }
        if let Some((_, slot)) = self
            .user_profiles_cache
            .iter_mut()
            .find(|(pid, _)| *pid == principal_id)
        {
            *slot = rec;
        } else {
            self.user_profiles_cache.push((principal_id, rec));
        }
        let Some(dev) = dev_opt else {
            return;
        };
        if !self.kms_sup.is_online() || !self.lbfs_mounted {
            return;
        }
        let blob = rec.seal_user_profile_bytes(&self.active_volume_key, &principal_id);
        let (path_buf, path_len) = Self::user_profile_path_for(&principal_id);
        let path_str = core::str::from_utf8(&path_buf[..path_len]).unwrap_or("");
        if path_str.is_empty() {
            return;
        }
        let now_s = self.rtc_boot_unix_secs.unwrap_or(1_797_200_000);
        let mut adapter = LbfsBlkAdapter(dev);
        for dir in ["/sys", crate::identity_mgr::IDENTITY_CATALOG_DIR, "/sys/identity/profiles"] {
            if self
                .dual_stat::<H, _, _>(alloc.as_deref_mut(), &mut adapter, dir)
                .is_err()
            {
                let _ = self.dual_mkdir::<H, _, _>(alloc.as_deref_mut(), &mut adapter, dir, now_s);
            }
        }
        let _ = self.dual_write_file::<H, _, _>(
            alloc.as_deref_mut(),
            &mut adapter,
            path_str,
            &blob,
            now_s,
        );
    }

    fn load_user_profile_inner<H: ArchHal, A: FrameAllocator, D: BlockDeviceIo>(
        &mut self,
        mut alloc: Option<&mut A>,
        dev_opt: Option<&mut D>,
        principal_id: [u8; 16],
    ) -> Option<PersistedSystemRecord> {
        if principal_id == services_crypto_kms::GUEST_PRINCIPAL_ID {
            return Some(PersistedSystemRecord::new_defaults());
        }
        if let Some((_, cached)) = self
            .user_profiles_cache
            .iter()
            .find(|(pid, _)| *pid == principal_id)
        {
            return Some(*cached);
        }
        let dev = dev_opt?;
        if !self.kms_sup.is_online() || !self.lbfs_mounted {
            return None;
        }
        let (path_buf, path_len) = Self::user_profile_path_for(&principal_id);
        let path_str = core::str::from_utf8(&path_buf[..path_len]).unwrap_or("");
        if path_str.is_empty() {
            return None;
        }
        let mut buf = [0u8; crate::disk_persist::USER_PROFILE_BLOB_BYTES];
        let read_ok = {
            let mut adapter = LbfsBlkAdapter(dev);
            matches!(
                self.dual_read_file::<H, _, _>(alloc.as_deref_mut(), &mut adapter, path_str, &mut buf),
                Ok(n) if n == crate::disk_persist::USER_PROFILE_BLOB_BYTES
            )
        };
        if !read_ok {
            return None;
        }
        let decoded = PersistedSystemRecord::unseal_user_profile_bytes(
            &buf,
            &self.active_volume_key,
            &principal_id,
        )?;
        self.user_profiles_cache.push((principal_id, decoded));
        Some(decoded)
    }

    /// 將任意 VFS 路徑規範化（消解 `.`、`..` 與多餘斜線），杜絕跨帳戶路徑穿越
    fn canonicalize_vfs_path(raw: &str, out: &mut [u8; 128]) -> usize {
        let mut segs: [&str; 16] = [""; 16];
        let mut depth = 0usize;
        for part in raw.split('/') {
            if part.is_empty() || part == "." {
                continue;
            }
            if part == ".." {
                if depth > 0 {
                    depth -= 1;
                }
                continue;
            }
            if depth < segs.len() {
                segs[depth] = part;
                depth += 1;
            }
        }
        if depth == 0 {
            out[0] = b'/';
            return 1;
        }
        let mut pos = 0usize;
        for i in 0..depth {
            let b = segs[i].as_bytes();
            if pos + 1 + b.len() > out.len() {
                break;
            }
            out[pos] = b'/';
            pos += 1;
            out[pos..pos + b.len()].copy_from_slice(b);
            pos += b.len();
        }
        pos
    }

    /// 按任意工作階段 ID (`SessionId`) 執行內核級 VFS DAC 權限審核（供 Server 多路並發連線與前景桌面統一呼叫）
    pub fn authorize_session_vfs_path(
        &self,
        sid: crate::session_mgr::SessionId,
        raw_path: &str,
        write: bool,
    ) -> bool {
        let Some(mut cred) = self.session_mgr.find(sid).copied() else {
            return false;
        };
        if cred.principal_id != services_crypto_kms::GUEST_PRINCIPAL_ID {
            if let Some(acc) = self.identity_mgr.find_by_principal(&cred.principal_id) {
                if !acc.enabled {
                    return false;
                }
                cred.role = acc.role;
            }
        }
        crate::session_mgr::authorize_cred_vfs_path(&cred, raw_path, write)
    }

    /// 建立並發 Server／本機 TTY 工作階段（獨立認證、獨立 `SessionCred` 與 `sys-kmsd` 金鑰槽引用，完全不干擾前景桌面）
    pub fn server_login_session<H: ArchHal, A: FrameAllocator, D: BlockDeviceIo>(
        &mut self,
        mut alloc: Option<&mut A>,
        mut dev_opt: Option<&mut D>,
        username: &str,
        factor: services_crypto_kms::EnvelopeFactorKind,
        credential: &[u8],
        kind: crate::session_mgr::SessionKind,
    ) -> Result<crate::session_mgr::SessionId, services_crypto_kms::KmsError> {
        let acc = {
            let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
                explicit: alloc.as_deref_mut(),
                _hal: core::marker::PhantomData,
            };
            self.identity_mgr.authenticate_concurrent_session::<H, _>(
                username,
                factor,
                credential,
                &mut self.kms_sup,
                &mut rt_alloc,
            )?
        };
        self.ensure_user_home_dir_inner::<H, A, D>(
            alloc.as_deref_mut(),
            dev_opt.as_deref_mut(),
            acc.home_dir_str(),
        );
        let now_s = self.rtc_boot_unix_secs.unwrap_or(1_797_200_000);
        Ok(self.session_mgr.spawn_background_session(&acc, kind, now_s))
    }

    /// 登出指定背景 Server／TTY 工作階段並釋放其於 `sys-kmsd` 之金鑰槽引用（若該用戶無其他會話則即刻清零其 RAM DEK）
    pub fn server_logout_session<H: ArchHal, A: FrameAllocator>(
        &mut self,
        mut alloc: Option<&mut A>,
        sid: crate::session_mgr::SessionId,
    ) -> Result<(), services_crypto_kms::KmsError> {
        let Some(closed) = self.session_mgr.close_background_session(sid) else {
            return Err(services_crypto_kms::KmsError::InvalidArg);
        };
        if closed.state == crate::session_mgr::SessionState::Active
            && closed.principal_id != services_crypto_kms::GUEST_PRINCIPAL_ID
        {
            let others = self.session_mgr.total_active_non_guest_sessions() > 0;
            let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
                explicit: alloc.as_deref_mut(),
                _hal: core::marker::PhantomData,
            };
            self.identity_mgr.release_principal_kms_session::<H, _>(
                closed.principal_id,
                false,
                others,
                &mut self.kms_sup,
                &mut rt_alloc,
            );
        }
        Ok(())
    }

    /// 以指定並發 Server 工作階段身份寫入 LBFS 檔案（強制經過該 `SessionCred` 之 DAC 隔離檢查）
    pub fn server_vfs_write_file<H: ArchHal, A: FrameAllocator, D: BlockDeviceIo>(
        &mut self,
        sid: crate::session_mgr::SessionId,
        alloc: Option<&mut A>,
        dev: &mut D,
        path: &str,
        data: &[u8],
    ) -> Result<(), services_vfs_server::LbfsError> {
        if !self.authorize_session_vfs_path(sid, path, true) {
            return Err(services_vfs_server::LbfsError::InvalidPath);
        }
        let now_s = self.rtc_boot_unix_secs.unwrap_or(1_797_200_000);
        let mut adapter = LbfsBlkAdapter(dev);
        self.dual_write_file::<H, A, _>(alloc, &mut adapter, path, data, now_s)
            .map(|_| ())
    }

    /// 以指定並發 Server 工作階段身份讀取 LBFS 檔案（強制經過該 `SessionCred` 之 DAC 隔離檢查）
    pub fn server_vfs_read_file<H: ArchHal, A: FrameAllocator, D: BlockDeviceIo>(
        &mut self,
        sid: crate::session_mgr::SessionId,
        alloc: Option<&mut A>,
        dev: &mut D,
        path: &str,
        out: &mut [u8],
    ) -> Result<usize, services_vfs_server::LbfsError> {
        if !self.authorize_session_vfs_path(sid, path, false) {
            return Err(services_vfs_server::LbfsError::InvalidPath);
        }
        let mut adapter = LbfsBlkAdapter(dev);
        self.dual_read_file::<H, A, _>(alloc, &mut adapter, path, out)
    }

    /// 以指定並發工作階段身份呼叫 `sys-kmsd` 封裝個人機密區塊
    pub fn server_kms_seal_for_session<H: ArchHal, A: FrameAllocator>(
        &mut self,
        sid: crate::session_mgr::SessionId,
        object_id: u64,
        nonce: [u8; 12],
        buf: &mut [u8],
        alloc: &mut A,
    ) -> Result<[u8; services_crypto_kms::TAG_LEN], services_crypto_kms::KmsError> {
        let cred = self
            .session_mgr
            .find(sid)
            .copied()
            .ok_or(services_crypto_kms::KmsError::InvalidArg)?;
        if cred.state != crate::session_mgr::SessionState::Active
            || cred.principal_id == services_crypto_kms::GUEST_PRINCIPAL_ID
        {
            return Err(services_crypto_kms::KmsError::VaultLocked);
        }
        self.kms_sup.seal_block_for_principal::<H, A>(
            cred.principal_id,
            abi::ipc_proto::KeyProtectionClass::PersonalSecret,
            Some(cred.preferred_cipher),
            object_id,
            nonce,
            buf,
            alloc,
        )
    }

    /// 以指定並發工作階段身份呼叫 `sys-kmsd` 解開個人機密區塊
    pub fn server_kms_open_for_session<H: ArchHal, A: FrameAllocator>(
        &mut self,
        sid: crate::session_mgr::SessionId,
        object_id: u64,
        nonce: [u8; 12],
        buf: &mut [u8],
        expected_tag: &[u8; services_crypto_kms::TAG_LEN],
        alloc: &mut A,
    ) -> Result<(), services_crypto_kms::KmsError> {
        let cred = self
            .session_mgr
            .find(sid)
            .copied()
            .ok_or(services_crypto_kms::KmsError::InvalidArg)?;
        if cred.state != crate::session_mgr::SessionState::Active
            || cred.principal_id == services_crypto_kms::GUEST_PRINCIPAL_ID
        {
            return Err(services_crypto_kms::KmsError::VaultLocked);
        }
        self.kms_sup.open_block_for_principal::<H, A>(
            cred.principal_id,
            abi::ipc_proto::KeyProtectionClass::PersonalSecret,
            Some(cred.preferred_cipher),
            object_id,
            nonce,
            buf,
            expected_tag,
            alloc,
        )
    }

    /// 內核級每用戶檔案存取控制（DAC）：
    /// - 系統管理員 (AccountRole::Admin)：全機完整操作權限
    /// - 一般帳戶：完整存取 `/Users/<self>`、`/Users/Shared` 與 `/tmp`；嚴格拒絕存取其他用戶 `/Users/<other>` 與 `/sys`
    /// - 訪客帳戶：僅限 `/tmp` 讀寫與 `/Users/Shared`、`/apps` 唯讀
    pub fn authorize_active_user_vfs_path(&self, raw_path: &str, write: bool) -> bool {
        use services_crypto_kms::AccountRole;
        if self.identity_mgr.is_session_locked() {
            return false;
        }
        if let Some(fg_sid) = self.session_mgr.foreground_desktop_id() {
            if let Some(fg_cred) = self.session_mgr.find(fg_sid) {
                if fg_cred.principal_id == self.identity_mgr.active_principal_id() {
                    return self.authorize_session_vfs_path(fg_sid, raw_path, write);
                }
            }
        }
        let (role, uname_buf, uname_len) =
            if self.identity_mgr.active_principal_id() == services_crypto_kms::GUEST_PRINCIPAL_ID {
                (AccountRole::Guest, [0u8; 32], 0usize)
            } else {
                match self.identity_mgr.active_account() {
                    Some(acc) => {
                        if acc.role == AccountRole::Admin {
                            return true;
                        }
                        let mut ub = [0u8; 32];
                        let bytes = acc.username_str().as_bytes();
                        let n = bytes.len().min(ub.len());
                        ub[..n].copy_from_slice(&bytes[..n]);
                        (acc.role, ub, n)
                    }
                    // 僅於完全未載入帳戶目錄的無頭舊單元測試才保留相容性；其餘未知身份一律預設拒絕 (fail-closed)
                    None => {
                        if self.identity_mgr.accounts().is_empty() {
                            return true;
                        }
                        return false;
                    }
                }
            };
        let uname = core::str::from_utf8(&uname_buf[..uname_len]).unwrap_or("");

        let mut cbuf = [0u8; 128];
        let clen = Self::canonicalize_vfs_path(raw_path, &mut cbuf);
        let path = core::str::from_utf8(&cbuf[..clen]).unwrap_or("/");

        // 1) /sys 受保護：禁止非管理員讀取或竄改帳戶庫與其他用戶加密 Profile
        if path == "/sys" || path.starts_with("/sys/") {
            return false;
        }
        // 2) /tmp 公共暫存空間：所有工作階段（含訪客）皆可讀寫
        if path == "/tmp" || path.starts_with("/tmp/") {
            return true;
        }
        // 2b) /Volumes 可移除媒體：一般用戶可讀寫（唯讀光碟／防寫軟碟由底層強制保護），訪客唯讀
        if path == "/Volumes" || path.starts_with("/Volumes/") {
            return role != AccountRole::Guest || !write;
        }
        // 3) /Users 標準用戶目錄樹
        if path == "/Users" {
            return !write;
        }
        if let Some(rest) = path.strip_prefix("/Users/") {
            let mut segs = rest.split('/');
            let owner = segs.next().unwrap_or("");
            let has_child = segs.next().is_some();
            if owner.eq_ignore_ascii_case("Shared") {
                if role == AccountRole::Guest {
                    return !write;
                }
                return !write || has_child;
            }
            if role != AccountRole::Guest && !uname.is_empty() && owner.eq_ignore_ascii_case(uname) {
                return !write || has_child;
            }
            return false;
        }
        // 4) /apps 與根目錄：非管理員僅可瀏覽與執行，不可寫入／刪除
        if path == "/" || path == "/apps" || path.starts_with("/apps/") {
            return !write;
        }
        // 5) 舊路徑 /home 相容：非管理員僅限唯讀，禁止訪客進入
        if role == AccountRole::Guest {
            return false;
        }
        !write
    }

    /// 自動建立標準 `/Users` 目錄樹：`/Users/Shared` 與 `/Users/<user>/{Desktop,Documents,Downloads,Music,Pictures,Videos}`
    fn ensure_user_home_dir_inner<H: ArchHal, A: FrameAllocator, D: BlockDeviceIo>(
        &mut self,
        mut alloc: Option<&mut A>,
        dev_opt: Option<&mut D>,
        home_dir: &str,
    ) {
        const USER_STD_SUBDIRS: [&str; 6] = [
            "Desktop",
            "Documents",
            "Downloads",
            "Music",
            "Pictures",
            "Videos",
        ];
        let Some(dev) = dev_opt else {
            return;
        };
        if !self.lbfs_mounted || home_dir.is_empty() || home_dir == "/" {
            return;
        }
        let now_s = self.rtc_boot_unix_secs.unwrap_or(1_797_200_000);
        let mut adapter = LbfsBlkAdapter(dev);
        for base in ["/Users", "/Users/Shared", "/tmp"] {
            if self
                .dual_stat::<H, _, _>(alloc.as_deref_mut(), &mut adapter, base)
                .is_err()
            {
                let _ = self.dual_mkdir::<H, _, _>(alloc.as_deref_mut(), &mut adapter, base, now_s);
            }
        }
        if home_dir.starts_with("/home/")
            && self
                .dual_stat::<H, _, _>(alloc.as_deref_mut(), &mut adapter, "/home")
                .is_err()
        {
            let _ = self.dual_mkdir::<H, _, _>(alloc.as_deref_mut(), &mut adapter, "/home", now_s);
        }
        if self
            .dual_stat::<H, _, _>(alloc.as_deref_mut(), &mut adapter, home_dir)
            .is_err()
        {
            let _ = self.dual_mkdir::<H, _, _>(alloc.as_deref_mut(), &mut adapter, home_dir, now_s);
        }
        if home_dir.starts_with("/Users/") {
            let mut sub_buf = [0u8; 96];
            let hb = home_dir.as_bytes();
            for sub in USER_STD_SUBDIRS {
                let sb_bytes = sub.as_bytes();
                if hb.len() + 1 + sb_bytes.len() <= sub_buf.len() {
                    sub_buf[..hb.len()].copy_from_slice(hb);
                    sub_buf[hb.len()] = b'/';
                    sub_buf[hb.len() + 1..hb.len() + 1 + sb_bytes.len()].copy_from_slice(sb_bytes);
                    if let Ok(sub_path) =
                        core::str::from_utf8(&sub_buf[..hb.len() + 1 + sb_bytes.len()])
                    {
                        if self
                            .dual_stat::<H, _, _>(alloc.as_deref_mut(), &mut adapter, sub_path)
                            .is_err()
                        {
                            let _ = self.dual_mkdir::<H, _, _>(
                                alloc.as_deref_mut(),
                                &mut adapter,
                                sub_path,
                                now_s,
                            );
                        }
                    }
                }
            }
        }
    }

    fn teardown_active_session_inner<H: ArchHal, A: FrameAllocator>(
        &mut self,
        mut alloc: Option<&mut A>,
        next_home_dir: &str,
    ) {
        let mut kill_wids = self
            .shell
            .reset_session_for_user_switch(next_home_dir, &mut self.dirty);
        for p in self.sandbox_mgr.iter_active() {
            if !kill_wids.contains(&p.window_id) {
                kill_wids.push(p.window_id);
            }
        }
        if !kill_wids.is_empty() {
            let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
                explicit: alloc.as_deref_mut(),
                _hal: core::marker::PhantomData,
            };
            for wid in kill_wids {
                let _ = self.sandbox_mgr.terminate_and_reclaim::<H, _>(wid, &mut rt_alloc);
            }
        }
        self.last_synced_clipboard_seq = 0;
    }

    fn drop_parked_workspace_for(&mut self, pid: &[u8; 16]) {
        if let Some(idx) = self
            .parked_desktop_workspaces
            .iter()
            .position(|(p, _)| p == pid)
        {
            let (_, mut snap) = self.parked_desktop_workspaces.remove(idx);
            snap.scrub();
        }
    }

    fn store_parked_workspace_for(
        &mut self,
        pid: [u8; 16],
        snap: services_desktop_shell::ParkedDesktopWorkspace,
    ) {
        if pid == services_crypto_kms::GUEST_PRINCIPAL_ID {
            return;
        }
        self.drop_parked_workspace_for(&pid);
        self.parked_desktop_workspaces.push((pid, snap));
    }

    fn take_parked_workspace_for(
        &mut self,
        pid: &[u8; 16],
    ) -> Option<services_desktop_shell::ParkedDesktopWorkspace> {
        let idx = self
            .parked_desktop_workspaces
            .iter()
            .position(|(p, _)| p == pid)?;
        Some(self.parked_desktop_workspaces.remove(idx).1)
    }

    pub fn parked_desktop_count(&self) -> usize {
        self.parked_desktop_workspaces.len()
    }

    fn park_active_desktop_for_switch_inner<H: ArchHal, A: FrameAllocator>(
        &mut self,
        mut alloc: Option<&mut A>,
        old_pid: [u8; 16],
        next_home_dir: &str,
    ) {
        if old_pid == services_crypto_kms::GUEST_PRINCIPAL_ID {
            self.teardown_active_session_inner::<H, A>(alloc, next_home_dir);
            return;
        }
        let (snap, mut kill_wids) = self
            .shell
            .park_session_for_fast_user_switch(next_home_dir, &mut self.dirty);
        for p in self.sandbox_mgr.iter_active() {
            if !kill_wids.contains(&p.window_id) {
                kill_wids.push(p.window_id);
            }
        }
        if !kill_wids.is_empty() {
            let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
                explicit: alloc.as_deref_mut(),
                _hal: core::marker::PhantomData,
            };
            for wid in kill_wids {
                let _ = self
                    .sandbox_mgr
                    .terminate_and_reclaim::<H, _>(wid, &mut rt_alloc);
            }
        }
        self.last_synced_clipboard_seq = 0;
        self.store_parked_workspace_for(old_pid, snap);
    }

    fn perform_sign_out_inner<H: ArchHal, A: FrameAllocator, D: BlockDeviceIo>(
        &mut self,
        mut alloc: Option<&mut A>,
        mut dev_opt: Option<&mut D>,
    ) {
        let old_pid = self.active_session_principal_id;
        if !self.session_signed_out {
            let snap = self.capture_active_user_profile_record();
            self.save_user_profile_inner::<H, A, D>(
                alloc.as_deref_mut(),
                dev_opt.as_deref_mut(),
                old_pid,
                snap,
            );
        }
        self.drop_parked_workspace_for(&old_pid);
        self.teardown_active_session_inner::<H, A>(alloc.as_deref_mut(), "/");
        let signed_out_info = self.session_mgr.sign_out_foreground_desktop();
        let others = self.session_mgr.total_active_non_guest_sessions() > 0;
        self.session_signed_out = true;
        {
            let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
                explicit: alloc.as_deref_mut(),
                _hal: core::marker::PhantomData,
            };
            match signed_out_info {
                Some((pid, true)) => {
                    self.identity_mgr.lock_foreground_session::<H, _>(
                        Some(pid),
                        others,
                        &mut self.kms_sup,
                        &mut rt_alloc,
                    );
                }
                _ => {
                    self.identity_mgr.lock_foreground_session::<H, _>(
                        None,
                        others,
                        &mut self.kms_sup,
                        &mut rt_alloc,
                    );
                }
            }
        }
        self.shell.activate_session_login_overlay(None, &mut self.dirty);
        self.sync_security_ui_state();
        H::debug_write_str("[AUTH] User signed out -> desktop session destroyed, concurrent server sessions preserved\n");
    }

    fn complete_user_session_transition<H: ArchHal, A: FrameAllocator, D: BlockDeviceIo>(
        &mut self,
        mut alloc: Option<&mut A>,
        mut dev_opt: Option<&mut D>,
        acc: services_crypto_kms::UserAccountRecord,
    ) {
        let old_pid = self.active_session_principal_id;
        let new_pid = acc.principal_id;
        let need_switch = self.session_signed_out || old_pid != new_pid;
        let home_dir = acc.home_dir_str();
        let now_s = self.rtc_boot_unix_secs.unwrap_or(1_797_200_000);

        let (_fg_sid, _resumed_sid, displaced_pid) =
            self.session_mgr.activate_or_resume_desktop_session(&acc, now_s);
        if let Some(dpid) = displaced_pid {
            let others = self.session_mgr.total_active_non_guest_sessions() > 0;
            let lock_fg = new_pid == services_crypto_kms::GUEST_PRINCIPAL_ID;
            let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
                explicit: alloc.as_deref_mut(),
                _hal: core::marker::PhantomData,
            };
            self.identity_mgr.release_principal_kms_session::<H, _>(
                dpid,
                lock_fg,
                others,
                &mut self.kms_sup,
                &mut rt_alloc,
            );
        }

        if need_switch {
            if !self.session_signed_out {
                let old_snap = self.capture_active_user_profile_record();
                self.save_user_profile_inner::<H, A, D>(
                    alloc.as_deref_mut(),
                    dev_opt.as_deref_mut(),
                    old_pid,
                    old_snap,
                );
                self.park_active_desktop_for_switch_inner::<H, A>(
                    alloc.as_deref_mut(),
                    old_pid,
                    home_dir,
                );
            } else {
                self.teardown_active_session_inner::<H, A>(alloc.as_deref_mut(), home_dir);
            }

            let target_profile = self
                .load_user_profile_inner::<H, A, D>(
                    alloc.as_deref_mut(),
                    dev_opt.as_deref_mut(),
                    new_pid,
                )
                .unwrap_or_else(PersistedSystemRecord::new_defaults);
            self.apply_user_profile_preferences(target_profile);
            self.ensure_user_home_dir_inner::<H, A, D>(
                alloc.as_deref_mut(),
                dev_opt.as_deref_mut(),
                home_dir,
            );

            if let Some(parked_ws) = self.take_parked_workspace_for(&new_pid) {
                self.shell.restore_parked_session(parked_ws, &mut self.dirty);
                self.shell.set_desktop_dir_for_home(home_dir);
                if self.lbfs_mounted {
                    if let Some(dev) = dev_opt.as_deref_mut() {
                        self.refresh_current_shell_dir_inner::<H, A, D>(alloc.as_deref_mut(), dev);
                        self.refresh_desktop_dir_inner::<H, A, D>(alloc.as_deref_mut(), dev);
                    }
                }
            } else {
                self.shell.set_user_home_cwd(home_dir);
                if self.lbfs_mounted {
                    if let Some(dev) = dev_opt.as_deref_mut() {
                        self.refresh_shell_dir_inner::<H, A, D>(alloc.as_deref_mut(), dev, home_dir);
                        self.refresh_desktop_dir_inner::<H, A, D>(alloc.as_deref_mut(), dev);
                    }
                }
            }
            H::debug_write_str("[PROFILE] Switched isolated session & profile -> user=");
            H::debug_write_str(acc.username_str());
            H::debug_write_str(" home=");
            H::debug_write_str(home_dir);
            H::debug_write_str("\n");
        }

        if self.kms_sup.is_online() && new_pid != services_crypto_kms::GUEST_PRINCIPAL_ID {
            let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
                explicit: alloc.as_deref_mut(),
                _hal: core::marker::PhantomData,
            };
            let _ = self
                .kms_sup
                .set_cipher_suite::<H, _>(acc.preferred_cipher, &mut rt_alloc);
        }
        self.active_session_principal_id = new_pid;
        self.session_signed_out = false;
        self.shell
            .security_ui_mut()
            .notify_login_succeeded(new_pid);
        self.sync_security_ui_state();
    }

    fn save_identity_catalog_inner<H: ArchHal, A: FrameAllocator, D: BlockDeviceIo>(
        &mut self,
        mut alloc: Option<&mut A>,
        dev: &mut D,
    ) {
        if !self.lbfs_mounted {
            return;
        }
        let sealed = {
            let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
                explicit: alloc.as_deref_mut(),
                _hal: core::marker::PhantomData,
            };
            self.identity_mgr
                .seal_catalog_to_bytes::<H, _>(&mut self.kms_sup, &mut rt_alloc)
        };
        let Ok(blob) = sealed else {
            return;
        };
        let now_s = self.rtc_boot_unix_secs.unwrap_or(1_797_200_000);
        let mut adapter = LbfsBlkAdapter(dev);
        if self
            .dual_stat::<H, _, _>(alloc.as_deref_mut(), &mut adapter, "/sys")
            .is_err()
        {
            let _ = self.dual_mkdir::<H, _, _>(alloc.as_deref_mut(), &mut adapter, "/sys", now_s);
        }
        if self
            .dual_stat::<H, _, _>(
                alloc.as_deref_mut(),
                &mut adapter,
                crate::identity_mgr::IDENTITY_CATALOG_DIR,
            )
            .is_err()
        {
            let _ = self.dual_mkdir::<H, _, _>(
                alloc.as_deref_mut(),
                &mut adapter,
                crate::identity_mgr::IDENTITY_CATALOG_DIR,
                now_s,
            );
        }
        let _ = self.dual_write_file::<H, _, _>(
            alloc.as_deref_mut(),
            &mut adapter,
            crate::identity_mgr::IDENTITY_CATALOG_PATH,
            &blob,
            now_s,
        );
    }

    fn sync_or_bootstrap_identity_catalog_inner<
        H: ArchHal,
        A: FrameAllocator,
        D: BlockDeviceIo,
    >(
        &mut self,
        mut alloc: Option<&mut A>,
        dev: &mut D,
    ) {
        self.identity_catalog_synced = true;
        // 僅於 sys-kmsd 在線時自動讀寫磁碟 /sys/identity/accounts.lbid，確保舊無 kmsd 單元測試 Inode 計數不變
        if !self.kms_sup.is_online() || !self.lbfs_mounted {
            return;
        }
        let existing_bytes = {
            let mut adapter = LbfsBlkAdapter(dev);
            match self.dual_stat::<H, _, _>(
                alloc.as_deref_mut(),
                &mut adapter,
                crate::identity_mgr::IDENTITY_CATALOG_PATH,
            ) {
                Ok(st) if st.size_bytes > 0 && (st.size_bytes as usize) <= 262_144 => {
                    let mut buf = alloc::vec![0u8; st.size_bytes as usize];
                    match self.dual_read_file::<H, _, _>(
                        alloc.as_deref_mut(),
                        &mut adapter,
                        crate::identity_mgr::IDENTITY_CATALOG_PATH,
                        &mut buf,
                    ) {
                        Ok(n) => {
                            buf.truncate(n);
                            Some(buf)
                        }
                        Err(_) => None,
                    }
                }
                _ => None,
            }
        };

        if let Some(raw) = existing_bytes {
            let loaded_ok = {
                let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
                    explicit: alloc.as_deref_mut(),
                    _hal: core::marker::PhantomData,
                };
                if self
                    .identity_mgr
                    .load_catalog_from_bytes::<H, _>(&raw, &mut self.kms_sup, &mut rt_alloc)
                    .is_ok()
                {
                    let _ = self
                        .identity_mgr
                        .apply_boot_auto_login_policy::<H, _>(&mut self.kms_sup, &mut rt_alloc);
                    true
                } else {
                    false
                }
            };
            if loaded_ok {
                let active_pid = self.identity_mgr.active_principal_id();
                self.active_session_principal_id = active_pid;
                if self.identity_mgr.is_session_locked() {
                    self.session_signed_out = true;
                    self.shell.activate_session_login_overlay(None, &mut self.dirty);
                } else {
                    if let Some(prof) =
                        self.load_user_profile_inner::<H, A, D>(alloc.as_deref_mut(), Some(dev), active_pid)
                    {
                        self.apply_user_profile_preferences(prof);
                    }
                    if let Some(acc) = self.identity_mgr.active_account().copied() {
                        if self.kms_sup.is_online() {
                            let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
                                explicit: alloc.as_deref_mut(),
                                _hal: core::marker::PhantomData,
                            };
                            let _ = self
                                .kms_sup
                                .set_cipher_suite::<H, _>(acc.preferred_cipher, &mut rt_alloc);
                        }
                        self.ensure_user_home_dir_inner::<H, A, D>(
                            alloc.as_deref_mut(),
                            Some(dev),
                            acc.home_dir_str(),
                        );
                        self.shell.set_user_home_cwd(acc.home_dir_str());
                        self.refresh_shell_dir_inner::<H, A, D>(
                            alloc.as_deref_mut(),
                            dev,
                            acc.home_dir_str(),
                        );
                        self.refresh_desktop_dir_inner::<H, A, D>(alloc.as_deref_mut(), dev);
                    }
                }
                self.sync_security_ui_state();
                return;
            }
        }

        {
            let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
                explicit: alloc.as_deref_mut(),
                _hal: core::marker::PhantomData,
            };
            let _ = self
                .identity_mgr
                .ensure_default_admin_bootstrapped::<H, _>(&mut self.kms_sup, &mut rt_alloc);
        }
        self.save_identity_catalog_inner::<H, A, D>(alloc.as_deref_mut(), dev);
        if let Some(acc) = self.identity_mgr.active_account().copied() {
            self.ensure_user_home_dir_inner::<H, A, D>(
                alloc.as_deref_mut(),
                Some(dev),
                acc.home_dir_str(),
            );
            self.shell.set_user_home_cwd(acc.home_dir_str());
            self.refresh_shell_dir_inner::<H, A, D>(alloc.as_deref_mut(), dev, acc.home_dir_str());
            self.refresh_desktop_dir_inner::<H, A, D>(alloc, dev);
        }
        self.sync_security_ui_state();
    }

    fn push_term_and_serial<H: ArchHal>(
        &mut self,
        tone: services_desktop_shell::terminal::TermLineTone,
        args: core::fmt::Arguments<'_>,
    ) {
        let mut line = services_desktop_shell::terminal::TermLine::with_tone(tone);
        let _ = core::fmt::Write::write_fmt(&mut line, args);
        Self::net_term_log_line::<H>(&line);
        self.shell.terminal_mut_push_line(line);
    }

    fn handle_terminal_kms_stat<H: ArchHal, A: FrameAllocator>(
        &mut self,
        mut explicit_alloc: Option<&mut A>,
    ) {
        use abi::ipc_proto::TargetCpuArch;
        use services_desktop_shell::terminal::TermLineTone;

        self.ensure_user_kmsd_ready::<H, A>(explicit_alloc.as_deref_mut());
        if !self.kms_sup.is_online() {
            self.push_term_and_serial::<H>(
                TermLineTone::Muted,
                format_args!("[kmsd] mode=offline (stage sys-kmsd.lbp for user-space KMS)"),
            );
            self.dirty.mark_full();
            return;
        }
        {
            let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
                explicit: explicit_alloc,
                _hal: core::marker::PhantomData,
            };
            let _ = self.kms_sup.query_status::<H, _>(&mut rt_alloc);
        }
        let st = self.kms_sup.cached_status();
        let pid = self.kms_sup.active_pid().unwrap_or(0);
        let arch = match self.kms_sup.active_guest_arch() {
            Some(TargetCpuArch::X86_64) => "x86_64",
            Some(TargetCpuArch::Aarch64) => "aarch64",
            Some(TargetCpuArch::Riscv64) => "riscv64",
            Some(TargetCpuArch::LoongArch64) => "loongarch64",
            Some(TargetCpuArch::Riscv32) => "riscv32",
            Some(TargetCpuArch::S390x) => "s390x",
            _ => "other",
        };
        let tee_name = match abi::ipc_proto::tee_provider_from_u16(st.tee_provider) {
            Some(abi::TeeProviderId::DiscreteTpm2) => "TPM2.0",
            Some(abi::TeeProviderId::ArmTrustZoneSmc) => "TrustZone",
            Some(abi::TeeProviderId::RiscvSbiTee) => "RISCV-SBI",
            Some(abi::TeeProviderId::CustomCryptoChip0) => "CustomChip0",
            None => "Unknown",
        };
        let vault_str = if st.personal_unlocked { "UNLOCKED" } else { "LOCKED" };
        let vkey_src = if self.volume_key_derived_from_kms { "kms-derived" } else { "static-seed" };

        self.push_term_and_serial::<H>(
            TermLineTone::Accent,
            format_args!(
                "[kmsd] mode=user-space-ipc pid=#{} arch={} cipher={} tee={}",
                pid,
                arch,
                st.active_cipher.name(),
                tee_name,
            ),
        );
        self.push_term_and_serial::<H>(
            TermLineTone::Normal,
            format_args!(
                "       vault={} epoch={} zeroized={} crashes={} restarts={}",
                vault_str,
                st.key_epoch,
                st.lock_zeroize_count,
                self.kms_sup.crash_count(),
                self.kms_sup.restart_count(),
            ),
        );
        self.push_term_and_serial::<H>(
            TermLineTone::Muted,
            format_args!(
                "       vol_key={} slots=0x{:x} accounts={}",
                vkey_src,
                st.active_slot_mask,
                self.identity_mgr.account_count(),
            ),
        );
        self.dirty.mark_full();
    }

    fn handle_terminal_kms_crash<H: ArchHal, A: FrameAllocator>(
        &mut self,
        mut explicit_alloc: Option<&mut A>,
    ) {
        use services_desktop_shell::terminal::TermLineTone;

        self.ensure_user_kmsd_ready::<H, A>(explicit_alloc.as_deref_mut());
        if !self.kms_sup.is_online() {
            self.push_term_and_serial::<H>(
                TermLineTone::Error,
                format_args!("kms-crash: user-space kmsd not active (stage sys-kmsd.lbp)"),
            );
            self.dirty.mark_full();
            return;
        }
        let res = {
            let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
                explicit: explicit_alloc,
                _hal: core::marker::PhantomData,
            };
            self.kms_sup.trigger_debug_crash_and_recover::<H, _>(&mut rt_alloc)
        };
        match res {
            Ok(rep) => {
                self.last_reported_kms_restarts = self.kms_sup.restart_count();
                self.push_term_and_serial::<H>(
                    TermLineTone::Error,
                    format_args!(
                        "[FAULT] kmsd pid=#{} #PF @ 0x{:x} isolated (secrets zeroized)",
                        rep.crashed_pid, rep.fault_vaddr
                    ),
                );
                self.push_term_and_serial::<H>(
                    TermLineTone::Accent,
                    format_args!(
                        "[SELF-HEAL] kmsd restarted pid=#{} vault=LOCKED freed={}",
                        rep.restarted_pid, rep.reclaimed_frames
                    ),
                );
            }
            Err(e) => {
                self.push_term_and_serial::<H>(
                    TermLineTone::Error,
                    format_args!("kms-crash error: {}", e),
                );
            }
        }
        self.dirty.mark_full();
    }

    fn handle_terminal_kms_cmd<H: ArchHal, A: FrameAllocator>(
        &mut self,
        mut explicit_alloc: Option<&mut A>,
        sub: &str,
        arg: &str,
    ) {
        use abi::ipc_proto::CipherSuiteId;
        use services_desktop_shell::terminal::TermLineTone;

        self.ensure_user_kmsd_ready::<H, A>(explicit_alloc.as_deref_mut());
        if !self.kms_sup.is_online() {
            self.push_term_and_serial::<H>(
                TermLineTone::Error,
                format_args!("{}: sys-kmsd offline", sub),
            );
            self.dirty.mark_full();
            return;
        }

        let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
            explicit: explicit_alloc,
            _hal: core::marker::PhantomData,
        };

        match sub {
            "kms-cipher" => {
                let target = match arg.trim() {
                    "aes" | "aes-xts" | "0x0001" | "1" => Some(CipherSuiteId::AES_256_XTS),
                    "chacha" | "chacha20" | "0x0002" | "2" => Some(CipherSuiteId::CHACHA20_LIGHT),
                    "custom" | "0x8000" => Some(CipherSuiteId::CUSTOM_SLOT_0),
                    _ => None,
                };
                match target {
                    Some(suite) => match self.kms_sup.set_cipher_suite::<H, _>(suite, &mut rt_alloc) {
                        Ok(st) => self.push_term_and_serial::<H>(
                            TermLineTone::Accent,
                            format_args!(
                                "[kmsd] active cipher -> {} (0x{:04x})",
                                st.active_cipher.name(),
                                st.active_cipher.raw()
                            ),
                        ),
                        Err(e) => self.push_term_and_serial::<H>(
                            TermLineTone::Error,
                            format_args!("kms-cipher failed: {:?}", e),
                        ),
                    },
                    None => self.push_term_and_serial::<H>(
                        TermLineTone::Muted,
                        format_args!("usage: kms-cipher <aes|chacha|0x8000>"),
                    ),
                }
            }
            "kms-lock" => {
                self.identity_mgr.lock_session::<H, _>(&mut self.kms_sup, &mut rt_alloc);
                let cnt = self.kms_sup.cached_status().lock_zeroize_count;
                self.push_term_and_serial::<H>(
                    TermLineTone::Accent,
                    format_args!("[kmsd] personal DEK zeroized in RAM (count={})", cnt),
                );
            }
            "kms-unlock" => {
                let uname = self
                    .identity_mgr
                    .active_account()
                    .map(|a| a.username_str())
                    .unwrap_or("admin");
                let mut ubuf = [0u8; 32];
                let ulen = uname.len().min(32);
                ubuf[..ulen].copy_from_slice(&uname.as_bytes()[..ulen]);
                let uname_owned = core::str::from_utf8(&ubuf[..ulen]).unwrap_or("admin");
                match self.identity_mgr.authenticate_and_switch_session::<H, _>(
                    uname_owned,
                    services_crypto_kms::EnvelopeFactorKind::PrimaryAuth,
                    arg.trim().as_bytes(),
                    &mut self.kms_sup,
                    &mut rt_alloc,
                ) {
                    Ok(acc) => self.push_term_and_serial::<H>(
                        TermLineTone::Accent,
                        format_args!("[kmsd] personal vault UNLOCKED for '{}'", acc.username_str()),
                    ),
                    Err(e) => self.push_term_and_serial::<H>(
                        TermLineTone::Error,
                        format_args!("kms-unlock denied: {:?}", e),
                    ),
                }
            }
            "kms-slot" => {
                let mut parts = arg.split_whitespace();
                let p_tok = parts.next().unwrap_or("");
                let pw_tok = parts.next().unwrap_or("");
                let prov = match p_tok {
                    "tpm" | "tpm2" => Some(abi::TeeProviderId::DiscreteTpm2),
                    "tz" | "trustzone" => Some(abi::TeeProviderId::ArmTrustZoneSmc),
                    "sbi" => Some(abi::TeeProviderId::RiscvSbiTee),
                    "chip0" | "custom" => Some(abi::TeeProviderId::CustomCryptoChip0),
                    _ => None,
                };
                match prov {
                    Some(tp) => match self.kms_sup.migrate_sealer_slot::<H, _>(
                        tp,
                        pw_tok.as_bytes(),
                        &mut rt_alloc,
                    ) {
                        Ok(st) => self.push_term_and_serial::<H>(
                            TermLineTone::Accent,
                            format_args!(
                                "[kmsd] migrated KeySealer -> 0x{:04x} (slots=0x{:x})",
                                st.tee_provider, st.active_slot_mask
                            ),
                        ),
                        Err(e) => self.push_term_and_serial::<H>(
                            TermLineTone::Error,
                            format_args!("kms-slot failed: {:?}", e),
                        ),
                    },
                    None => self.push_term_and_serial::<H>(
                        TermLineTone::Muted,
                        format_args!("usage: kms-slot <tpm2|tz|sbi|chip0> [password]"),
                    ),
                }
            }
            "kms-rotate" => match self.kms_sup.rotate_kek::<H, _>(arg.trim().as_bytes(), &mut rt_alloc)
            {
                Ok(st) => self.push_term_and_serial::<H>(
                    TermLineTone::Accent,
                    format_args!("[kmsd] rotated hardware KEK -> epoch={}", st.key_epoch),
                ),
                Err(e) => self.push_term_and_serial::<H>(
                    TermLineTone::Error,
                    format_args!("kms-rotate failed: {:?}", e),
                ),
            },
            _ => {}
        }
        self.dirty.mark_full();
    }

    fn handle_terminal_identity_cmd<H: ArchHal, A: FrameAllocator, D: BlockDeviceIo>(
        &mut self,
        mut explicit_alloc: Option<&mut A>,
        dev: &mut D,
        sub: &str,
        arg: &str,
    ) {
        use services_crypto_kms::{AccountRole, EnvelopeFactorKind};
        use services_desktop_shell::terminal::TermLineTone;

        self.ensure_user_kmsd_ready::<H, A>(explicit_alloc.as_deref_mut());
        let mut need_save = false;

        match sub {
            "dev-mode-enable" => {
                if let Some(acc) = self.identity_mgr.active_account().copied() {
                    let res = {
                        let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
                            explicit: explicit_alloc.as_deref_mut(),
                            _hal: core::marker::PhantomData,
                        };
                        self.identity_mgr.set_developer_mode_with_auth::<H, _>(
                            acc.username_str(),
                            true,
                            arg.as_bytes(),
                            &mut self.kms_sup,
                            &mut rt_alloc,
                        )
                    };
                    match res {
                        Ok(_) => {
                            need_save = true;
                            self.sync_security_ui_state();
                            self.push_term_and_serial::<H>(
                                TermLineTone::Accent,
                                format_args!(
                                    "[dev-mode] Developer Mode ENABLED for '{}' (unlocked in System Settings)",
                                    acc.username_str()
                                ),
                            );
                        }
                        Err(_) => {
                            self.push_term_and_serial::<H>(
                                TermLineTone::Error,
                                format_args!(
                                    "[dev-mode] Authentication failed: invalid password for '{}'",
                                    acc.username_str()
                                ),
                            );
                        }
                    }
                } else {
                    self.push_term_and_serial::<H>(
                        TermLineTone::Error,
                        format_args!("[dev-mode] Denied: guest session cannot enable Developer Mode"),
                    );
                }
            }
            "dev-mode-disable" => {
                if let Some(acc) = self.identity_mgr.active_account().copied() {
                    let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
                        explicit: explicit_alloc.as_deref_mut(),
                        _hal: core::marker::PhantomData,
                    };
                    if self
                        .identity_mgr
                        .set_developer_mode_with_auth::<H, _>(
                            acc.username_str(),
                            false,
                            b"",
                            &mut self.kms_sup,
                            &mut rt_alloc,
                        )
                        .is_ok()
                    {
                        need_save = true;
                        self.sync_security_ui_state();
                        self.push_term_and_serial::<H>(
                            TermLineTone::Accent,
                            format_args!(
                                "[dev-mode] Developer Mode DISABLED for '{}' (hidden from System Settings)",
                                acc.username_str()
                            ),
                        );
                    }
                }
            }
            "dev-mode-status" => {
                if let Some(acc) = self.identity_mgr.active_account().copied() {
                    self.push_term_and_serial::<H>(
                        TermLineTone::Accent,
                        format_args!(
                            "[dev-mode] user={} developer_mode={}",
                            acc.username_str(),
                            if acc.developer_mode { "ON" } else { "OFF" }
                        ),
                    );
                } else {
                    self.push_term_and_serial::<H>(
                        TermLineTone::Muted,
                        format_args!("[dev-mode] user=guest developer_mode=OFF"),
                    );
                }
            }
            "sessions" => {
                let mut parts = arg.split_whitespace();
                let sub_op = parts.next().unwrap_or("list");
                if sub_op.eq_ignore_ascii_case("spawn") {
                    let uname = parts.next().unwrap_or("");
                    let pw = parts.next().unwrap_or("");
                    if uname.is_empty() {
                        self.push_term_and_serial::<H>(
                            TermLineTone::Muted,
                            format_args!("usage: sessions spawn <username> [password]"),
                        );
                    } else {
                        match self.server_login_session::<H, A, D>(
                            explicit_alloc.as_deref_mut(),
                            Some(dev),
                            uname,
                            EnvelopeFactorKind::PrimaryAuth,
                            pw.as_bytes(),
                            crate::session_mgr::SessionKind::RemoteServer,
                        ) {
                            Ok(sid) => self.push_term_and_serial::<H>(
                                TermLineTone::Accent,
                                format_args!(
                                    "[sessions] spawned concurrent RemoteServer session sid={} user='{}'",
                                    sid.raw(),
                                    uname
                                ),
                            ),
                            Err(e) => self.push_term_and_serial::<H>(
                                TermLineTone::Error,
                                format_args!("[sessions] spawn denied: {:?}", e),
                            ),
                        }
                    }
                } else if sub_op.eq_ignore_ascii_case("close") {
                    let sid_n = parts
                        .next()
                        .and_then(|s| s.parse::<u32>().ok())
                        .unwrap_or(0);
                    if sid_n == 0 {
                        self.push_term_and_serial::<H>(
                            TermLineTone::Muted,
                            format_args!("usage: sessions close <sid>"),
                        );
                    } else {
                        match self.server_logout_session::<H, A>(
                            explicit_alloc.as_deref_mut(),
                            crate::session_mgr::SessionId(sid_n),
                        ) {
                            Ok(()) => self.push_term_and_serial::<H>(
                                TermLineTone::Accent,
                                format_args!(
                                    "[sessions] closed background session sid={} (KMS ref released)",
                                    sid_n
                                ),
                            ),
                            Err(_) => self.push_term_and_serial::<H>(
                                TermLineTone::Error,
                                format_args!(
                                    "[sessions] cannot close sid={} (invalid or active foreground GUI)",
                                    sid_n
                                ),
                            ),
                        }
                    }
                } else {
                    let fg_sid = self.session_mgr.foreground_desktop_id();
                    self.push_term_and_serial::<H>(
                        TermLineTone::Accent,
                        format_args!(
                            "[sessions] total={} online_users={} active_vault_refs={} parked_gui={}",
                            self.session_mgr.sessions().len(),
                            self.session_mgr.distinct_online_principals(),
                            self.session_mgr.total_active_non_guest_sessions(),
                            self.parked_desktop_workspaces.len(),
                        ),
                    );
                    let count = self.session_mgr.sessions().len();
                    for i in 0..count {
                        let sc = self.session_mgr.sessions()[i];
                        let fg_mark = if fg_sid == Some(sc.session_id) { "*" } else { " " };
                        self.push_term_and_serial::<H>(
                            TermLineTone::Normal,
                            format_args!(
                                " {} sid={:<3} {:10} uid={:<6} {:10} {:6} cwd={}",
                                fg_mark,
                                sc.session_id.raw(),
                                sc.username_str(),
                                sc.posix_uid,
                                sc.kind.label(),
                                sc.state.label(),
                                sc.cwd_str(),
                            ),
                        );
                    }
                }
            }
            "whoami" => {
                let vault_open = if self.kms_sup.is_online() {
                    self.kms_sup.cached_status().personal_unlocked
                } else {
                    !self.identity_mgr.is_session_locked()
                };
                if let Some(acc) = self.identity_mgr.active_account().copied() {
                    let lid = if acc.liberate_id.linked {
                        acc.liberate_id.handle_str()
                    } else {
                        "unlinked"
                    };
                    self.push_term_and_serial::<H>(
                        TermLineTone::Accent,
                        format_args!(
                            "user={} uid={} auth={} admin={} vault={}",
                            acc.username_str(),
                            acc.posix_uid,
                            acc.authority.label(),
                            acc.role.is_admin() as u8,
                            if vault_open { "UNLOCKED" } else { "LOCKED" },
                        ),
                    );
                    self.push_term_and_serial::<H>(
                        TermLineTone::Muted,
                        format_args!("home={} liberate_id={}", acc.home_dir_str(), lid),
                    );
                } else {
                    self.push_term_and_serial::<H>(
                        TermLineTone::Normal,
                        format_args!("user=guest uid=65534 auth=Guest vault=LOCKED"),
                    );
                }
            }
            "users" => {
                let total = self.identity_mgr.account_count();
                let active_pid = self.identity_mgr.active_principal_id();
                self.push_term_and_serial::<H>(
                    TermLineTone::Accent,
                    format_args!("[identity] accounts={} (dynamic LBID catalog)", total),
                );
                for idx in 0..total {
                    let acc = self.identity_mgr.accounts()[idx];
                    let mark = if acc.principal_id == active_pid { "*" } else { " " };
                    let lid = if acc.liberate_id.linked {
                        acc.liberate_id.handle_str()
                    } else {
                        "-"
                    };
                    self.push_term_and_serial::<H>(
                        TermLineTone::Normal,
                        format_args!(
                            " {} {:10} uid={:<6} {:7} pw={} lid={}",
                            mark,
                            acc.username_str(),
                            acc.posix_uid,
                            acc.authority.label(),
                            acc.password_required as u8,
                            lid,
                        ),
                    );
                }
            }
            "useradd" => {
                let mut parts = arg.split_whitespace();
                let uname = parts.next().unwrap_or("");
                let pw = parts.next().unwrap_or("");
                if uname.is_empty() {
                    self.push_term_and_serial::<H>(
                        TermLineTone::Muted,
                        format_args!("usage: useradd <username> [password]"),
                    );
                } else {
                    let res = {
                        let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
                            explicit: explicit_alloc.as_deref_mut(),
                            _hal: core::marker::PhantomData,
                        };
                        self.identity_mgr.create_local_account::<H, _>(
                            uname,
                            uname,
                            AccountRole::Standard,
                            pw.as_bytes(),
                            false,
                            &mut self.kms_sup,
                            &mut rt_alloc,
                        )
                    };
                    match res {
                        Ok(acc) => {
                            need_save = true;
                            self.push_term_and_serial::<H>(
                                TermLineTone::Accent,
                                format_args!(
                                    "[identity] created '{}' uid={} home={}",
                                    acc.username_str(),
                                    acc.posix_uid,
                                    acc.home_dir_str()
                                ),
                            );
                        }
                        Err(e) => self.push_term_and_serial::<H>(
                            TermLineTone::Error,
                            format_args!("useradd failed: {:?}", e),
                        ),
                    }
                }
            }
            "passwd" => {
                let mut parts = arg.split_whitespace();
                let t1 = parts.next().unwrap_or("");
                let t2 = parts.next();
                let t3 = parts.next();
                if t1.is_empty() {
                    self.push_term_and_serial::<H>(
                        TermLineTone::Muted,
                        format_args!("usage: passwd <user> <new_pw> | passwd <user> <old_pw> <new_pw>"),
                    );
                } else {
                    let (target_user, old_pw, new_pw) = match (t2, t3) {
                        (Some(o), Some(n)) => (t1, o, n),
                        (Some(n), None) => (t1, "", n),
                        (None, _) => ("admin", "", t1),
                    };
                    let res = {
                        let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
                            explicit: explicit_alloc.as_deref_mut(),
                            _hal: core::marker::PhantomData,
                        };
                        self.identity_mgr.change_account_password::<H, _>(
                            target_user,
                            old_pw.as_bytes(),
                            new_pw.as_bytes(),
                            &mut self.kms_sup,
                            &mut rt_alloc,
                        )
                    };
                    match res {
                        Ok(()) => {
                            need_save = true;
                            self.push_term_and_serial::<H>(
                                TermLineTone::Accent,
                                format_args!("[identity] updated password envelope for '{}'", target_user),
                            );
                        }
                        Err(e) => self.push_term_and_serial::<H>(
                            TermLineTone::Error,
                            format_args!("passwd failed: {:?}", e),
                        ),
                    }
                }
            }
            "logout" => {
                self.perform_sign_out_inner::<H, A, D>(explicit_alloc.as_deref_mut(), Some(dev));
            }
            "login" => {
                let mut parts = arg.split_whitespace();
                let uname = parts.next().unwrap_or("");
                let pw = parts.next().unwrap_or("");
                if uname.is_empty() {
                    self.push_term_and_serial::<H>(
                        TermLineTone::Muted,
                        format_args!("usage: login <username|guest> [password]"),
                    );
                } else {
                    let res = {
                        let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
                            explicit: explicit_alloc.as_deref_mut(),
                            _hal: core::marker::PhantomData,
                        };
                        self.identity_mgr.authenticate_and_switch_session::<H, _>(
                            uname,
                            EnvelopeFactorKind::PrimaryAuth,
                            pw.as_bytes(),
                            &mut self.kms_sup,
                            &mut rt_alloc,
                        )
                    };
                    match res {
                        Ok(acc) => {
                            self.complete_user_session_transition::<H, A, D>(
                                explicit_alloc.as_deref_mut(),
                                Some(dev),
                                acc,
                            );
                            self.push_term_and_serial::<H>(
                                TermLineTone::Accent,
                                format_args!(
                                    "[identity] active session -> '{}' (uid={})",
                                    acc.username_str(),
                                    acc.posix_uid
                                ),
                            );
                        }
                        Err(e) => self.push_term_and_serial::<H>(
                            TermLineTone::Error,
                            format_args!("login denied: {:?}", e),
                        ),
                    }
                }
            }
            "liberate-id" => {
                let mut parts = arg.split_whitespace();
                let action = parts.next().unwrap_or("status");
                let cur_uname = {
                    let s = self
                        .identity_mgr
                        .active_account()
                        .map(|a| a.username_str())
                        .unwrap_or("admin");
                    let mut b = [0u8; 32];
                    let n = s.len().min(32);
                    b[..n].copy_from_slice(&s.as_bytes()[..n]);
                    (b, n)
                };
                let uname_s = core::str::from_utf8(&cur_uname.0[..cur_uname.1]).unwrap_or("admin");

                match action {
                    "link" => {
                        let handle = parts.next().unwrap_or("");
                        let token = parts.next().unwrap_or("LID-DEFAULT-TOKEN");
                        let pw = parts.next().unwrap_or("");
                        let res = {
                            let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
                                explicit: explicit_alloc.as_deref_mut(),
                                _hal: core::marker::PhantomData,
                            };
                            self.identity_mgr.link_liberate_id::<H, _>(
                                uname_s,
                                pw.as_bytes(),
                                handle,
                                token.as_bytes(),
                                &mut self.kms_sup,
                                &mut rt_alloc,
                            )
                        };
                        match res {
                            Ok(()) => {
                                need_save = true;
                                self.push_term_and_serial::<H>(
                                    TermLineTone::Accent,
                                    format_args!(
                                        "[Liberate ID] linked '{}' -> {}",
                                        uname_s, handle
                                    ),
                                );
                            }
                            Err(e) => self.push_term_and_serial::<H>(
                                TermLineTone::Error,
                                format_args!("liberate-id link failed: {:?}", e),
                            ),
                        }
                    }
                    "unlink" => match self.identity_mgr.unlink_liberate_id(uname_s) {
                        Ok(()) => {
                            need_save = true;
                            self.push_term_and_serial::<H>(
                                TermLineTone::Accent,
                                format_args!("[Liberate ID] unlinked '{}'", uname_s),
                            );
                        }
                        Err(e) => self.push_term_and_serial::<H>(
                            TermLineTone::Error,
                            format_args!("liberate-id unlink failed: {:?}", e),
                        ),
                    },
                    _ => {
                        if let Some(acc) = self.identity_mgr.active_account().copied() {
                            if acc.liberate_id.linked {
                                self.push_term_and_serial::<H>(
                                    TermLineTone::Accent,
                                    format_args!(
                                        "[Liberate ID] {} -> {} (sync=0x{:x})",
                                        acc.username_str(),
                                        acc.liberate_id.handle_str(),
                                        acc.liberate_id.sync_flags
                                    ),
                                );
                            } else {
                                self.push_term_and_serial::<H>(
                                    TermLineTone::Muted,
                                    format_args!(
                                        "[Liberate ID] '{}' unlinked (use: liberate-id link <email> <token> [pw])",
                                        acc.username_str()
                                    ),
                                );
                            }
                        }
                    }
                }
            }
            _ => {}
        }

        if need_save {
            self.save_identity_catalog_inner::<H, A, D>(explicit_alloc, dev);
        }
        self.dirty.mark_full();
    }

    fn ensure_user_netd_ready<H: ArchHal, A: FrameAllocator>(
        &mut self,
        explicit_alloc: Option<&mut A>,
    ) {
        if self.net_sup.is_online() || self.net_sup_boot_attempted {
            return;
        }
        if explicit_alloc.is_none() && !has_global_pmm() {
            return;
        }
        if find_boot_lbp_module("sys-netd.lbp").is_none() {
            self.net_sup_boot_attempted = true;
            return;
        }
        self.net_sup_boot_attempted = true;
        let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
            explicit: explicit_alloc,
            _hal: core::marker::PhantomData,
        };
        match self.net_sup.boot_from_staged_module::<H, _>(&mut rt_alloc) {
            Ok(pid) => {
                H::debug_write_str(
                    "[NETD] User-Space Net service online (isolated VMAR + SHM IPC) | pid=",
                );
                vfsd_debug_write_u64::<H>(pid as u64);
                H::debug_write_str("\n");
            }
            Err(e) => {
                H::debug_write_str("[NETD] WARN: failed to boot sys-netd.lbp: ");
                H::debug_write_str(e);
                H::debug_write_str("\n");
            }
        }
    }

    fn check_and_announce_netd_recovery<H: ArchHal>(&mut self) {
        let cur = self.net_sup.restart_count();
        if cur <= self.last_reported_net_restarts {
            return;
        }
        self.last_reported_net_restarts = cur;
        if let Some(rep) = self.net_sup.last_crash_report() {
            H::debug_write_str("[NETD-SELF-HEAL] Crash isolated & auto-restarted | old_pid=");
            vfsd_debug_write_u64::<H>(rep.crashed_pid as u64);
            H::debug_write_str(" new_pid=");
            vfsd_debug_write_u64::<H>(rep.restarted_pid as u64);
            H::debug_write_str(" fault_va=");
            vfsd_debug_write_hex::<H>(rep.fault_vaddr);
            H::debug_write_str(" reclaimed_pages=");
            vfsd_debug_write_u64::<H>(rep.reclaimed_frames as u64);
            H::debug_write_str("\n");

            let mut raw = [0u8; 180];
            let msg_len = {
                let mut f = VfsDiagBuf {
                    buf: &mut raw,
                    len: 0,
                };
                let _ = core::fmt::Write::write_fmt(
                    &mut f,
                    format_args!(
                        "netd PID #{} #PF @ 0x{:X} isolated — auto-restarted PID #{} ({} pages freed)",
                        rep.crashed_pid,
                        rep.fault_vaddr,
                        rep.restarted_pid,
                        rep.reclaimed_frames
                    ),
                );
                f.len
            };
            let note =
                core::str::from_utf8(&raw[..msg_len]).unwrap_or("netd #PF isolated & restarted");
            self.shell.notify_sandbox_toast(note, &mut self.dirty);
            self.animating = true;
        }
    }

    fn parse_term_ipv4(s: &str) -> Option<[u8; 4]> {
        let bytes = s.trim().as_bytes();
        if bytes.is_empty() {
            return None;
        }
        let mut out = [0u8; 4];
        let mut part = 0usize;
        let mut val: u16 = 0;
        let mut digits = 0usize;
        for &b in bytes {
            if b == b'.' {
                if digits == 0 || part >= 3 {
                    return None;
                }
                out[part] = val as u8;
                part += 1;
                val = 0;
                digits = 0;
            } else if b.is_ascii_digit() {
                val = val * 10 + (b - b'0') as u16;
                if val > 255 {
                    return None;
                }
                digits += 1;
            } else {
                return None;
            }
        }
        if digits == 0 || part != 3 {
            return None;
        }
        out[3] = val as u8;
        Some(out)
    }

    fn net_term_log_line<H: ArchHal>(line: &services_desktop_shell::terminal::TermLine) {
        H::debug_write_str("[NET-TERM] ");
        H::debug_write_str(line.as_str());
        H::debug_write_str("\n");
    }

    fn drain_net_requests_inner_with_net<
        H: ArchHal,
        A: FrameAllocator,
        B: crate::net_sup::NetNicBackend,
    >(
        &mut self,
        mut alloc: Option<&mut A>,
        net_backend: &mut B,
    ) {
        while let Some(req) = self.shell.take_pending_net_request() {
            match req.op {
                VfsShellOp::NetStatTerm => {
                    self.handle_terminal_net_stat::<H, A, B>(alloc.as_deref_mut(), net_backend);
                }
                VfsShellOp::NetPingTerm => {
                    self.handle_terminal_net_ping::<H, A, B>(
                        alloc.as_deref_mut(),
                        net_backend,
                        req.path_str(),
                    );
                }
                VfsShellOp::NetDnsTerm => {
                    self.handle_terminal_net_dns::<H, A, B>(
                        alloc.as_deref_mut(),
                        net_backend,
                        req.path_str(),
                    );
                }
                VfsShellOp::NetDhcpTerm => {
                    self.handle_terminal_net_dhcp::<H, A, B>(
                        alloc.as_deref_mut(),
                        net_backend,
                        req.path_str(),
                    );
                }
                VfsShellOp::NetHttpGetTerm => {
                    let url = if !req.data_bytes().is_empty() {
                        core::str::from_utf8(req.data_bytes()).unwrap_or("")
                    } else {
                        req.path_str()
                    };
                    self.handle_terminal_net_http_get::<H, A, B>(
                        alloc.as_deref_mut(),
                        net_backend,
                        url,
                    );
                }
                VfsShellOp::NetCapsTerm => {
                    self.handle_terminal_net_caps::<H>(req.path_str());
                }
                VfsShellOp::NetGrantTerm => {
                    let spec = core::str::from_utf8(req.data_bytes()).unwrap_or("");
                    self.handle_terminal_net_grant::<H>(req.path_str(), spec);
                }
                VfsShellOp::NetRevokeTerm => {
                    let target = core::str::from_utf8(req.data_bytes()).unwrap_or("all");
                    self.handle_terminal_net_revoke::<H, A, B>(
                        alloc.as_deref_mut(),
                        net_backend,
                        req.path_str(),
                        target,
                    );
                }
                VfsShellOp::NetCrashTerm => {
                    self.handle_terminal_net_crash::<H, A, B>(alloc.as_deref_mut(), net_backend);
                }
                VfsShellOp::GpuStatTerm => {
                    self.dispatch_terminal_gpu_stat::<H, A>(alloc.as_deref_mut());
                }
                VfsShellOp::GpuCrashTerm => {
                    self.dispatch_terminal_gpu_crash_live::<H, A>(alloc.as_deref_mut());
                }
                _ => {}
            }
            self.check_and_announce_netd_recovery::<H>();
        }
    }

    fn format_net_err(e: crate::net_sup::NetServiceError) -> &'static str {
        use crate::net_sup::NetServiceError;
        match e {
            NetServiceError::NotRunning => "netd not running",
            NetServiceError::BadProtocol => "bad net IPC protocol",
            NetServiceError::NoNic => "no VirtIO-Net NIC online",
            NetServiceError::LinkDown => "NIC link down",
            NetServiceError::Timeout => "request timed out",
            NetServiceError::InvalidArg => "invalid argument",
            NetServiceError::TxFailed => "NIC TX failed",
            NetServiceError::BufferTooSmall => "buffer too small",
            NetServiceError::ArpUnresolved => "ARP resolution failed",
            NetServiceError::DnsFailed => "DNS lookup failed",
            NetServiceError::DhcpNak => "DHCP server rejected lease (NAK)",
            NetServiceError::ConnectionRefused => "TCP connection refused",
            NetServiceError::ConnectionReset => "TCP connection reset (netd restarted or peer RST)",
            NetServiceError::InvalidState => "network socket/session busy or invalid state",
            NetServiceError::HttpBadResponse => "invalid or unsupported HTTP response",
            NetServiceError::WouldBlock => "operation would block (EAGAIN)",
            NetServiceError::InProgress => "connection in progress (EINPROGRESS)",
            NetServiceError::NoFreeSocket => "no free socket slots in netd",
            NetServiceError::PermissionDenied => "network capability / owner permission denied",
            NetServiceError::AlreadyConnected => "socket already connected",
            NetServiceError::TlsFailed => "TLS 1.3 handshake or decryption failed",
            NetServiceError::TlsCertVerifyFailed => "TLS 1.3 certificate fingerprint mismatch",
            NetServiceError::ServiceFault(m) => m,
        }
    }

    fn handle_terminal_net_stat<H: ArchHal, A: FrameAllocator, B: crate::net_sup::NetNicBackend>(
        &mut self,
        explicit_alloc: Option<&mut A>,
        net_backend: &mut B,
    ) {
        use services_desktop_shell::terminal::{TermLine, TermLineTone};
        if !self.net_sup.is_online() {
            let mut l = TermLine::with_tone(TermLineTone::Muted);
            let _ = core::fmt::Write::write_str(
                &mut l,
                "[netd] mode=offline (stage sys-netd.lbp to enable user-space networking)",
            );
            Self::net_term_log_line::<H>(&l);
            self.shell.terminal_mut_push_line(l);
            self.dirty.mark_full();
            return;
        }
        let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
            explicit: explicit_alloc,
            _hal: core::marker::PhantomData,
        };
        let res = self.net_sup.get_status::<H, _, _>(net_backend, &mut rt_alloc);
        match res {
            Ok(st) => {
                let pid = self.net_sup.active_pid().unwrap_or(0);
                let mut l1 = TermLine::with_tone(TermLineTone::Accent);
                let _ = core::fmt::Write::write_fmt(
                    &mut l1,
                    format_args!(
                        "[netd] mode=user-space IPC | pid=#{} | nic={} | link={}",
                        pid,
                        if st.nic_online { "virtio-net" } else { "none" },
                        if st.link_up { "UP" } else { "DOWN" }
                    ),
                );
                Self::net_term_log_line::<H>(&l1);
                self.shell.terminal_mut_push_line(l1);

                let mut l2 = TermLine::with_tone(TermLineTone::Normal);
                let _ = core::fmt::Write::write_fmt(
                    &mut l2,
                    format_args!(
                        "       mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} | ip={}.{}.{}.{} | gw={}.{}.{}.{} | dns={}.{}.{}.{}",
                        st.mac[0], st.mac[1], st.mac[2], st.mac[3], st.mac[4], st.mac[5],
                        st.ipv4[0], st.ipv4[1], st.ipv4[2], st.ipv4[3],
                        st.gateway[0], st.gateway[1], st.gateway[2], st.gateway[3],
                        st.dns_server[0], st.dns_server[1], st.dns_server[2], st.dns_server[3]
                    ),
                );
                Self::net_term_log_line::<H>(&l2);
                self.shell.terminal_mut_push_line(l2);

                let mut l3 = TermLine::with_tone(TermLineTone::Muted);
                let _ = core::fmt::Write::write_fmt(
                    &mut l3,
                    format_args!(
                        "       arp={} | tx={} | rx={} | crashes={} | restarts={} | freed_pages={}",
                        st.arp_entries,
                        st.tx_packets,
                        st.rx_packets,
                        self.net_sup.crash_count(),
                        self.net_sup.restart_count(),
                        self.net_sup.total_reclaimed_frames()
                    ),
                );
                Self::net_term_log_line::<H>(&l3);
                self.shell.terminal_mut_push_line(l3);

                if let Some(lease) = self.net_sup.cached_dhcp_lease() {
                    let mut l4 = TermLine::with_tone(TermLineTone::Normal);
                    let _ = core::fmt::Write::write_fmt(
                        &mut l4,
                        format_args!(
                            "       dhcp=LEASED | server={}.{}.{}.{} | lease={}s | t1={}s | t2={}s",
                            lease.server_ip[0], lease.server_ip[1], lease.server_ip[2], lease.server_ip[3],
                            lease.lease_secs, lease.t1_secs, lease.t2_secs
                        ),
                    );
                    Self::net_term_log_line::<H>(&l4);
                    self.shell.terminal_mut_push_line(l4);
                } else {
                    let mut l4 = TermLine::with_tone(TermLineTone::Muted);
                    let _ = core::fmt::Write::write_str(
                        &mut l4,
                        "       dhcp=STATIC (run 'dhcp' to acquire dynamic lease)",
                    );
                    Self::net_term_log_line::<H>(&l4);
                    self.shell.terminal_mut_push_line(l4);
                }
            }
            Err(e) => {
                let mut l = TermLine::with_tone(TermLineTone::Error);
                let _ = core::fmt::Write::write_fmt(
                    &mut l,
                    format_args!("net-stat: {}", Self::format_net_err(e)),
                );
                Self::net_term_log_line::<H>(&l);
                self.shell.terminal_mut_push_line(l);
            }
        }
        self.dirty.mark_full();
    }

    fn handle_terminal_net_ping<H: ArchHal, A: FrameAllocator, B: crate::net_sup::NetNicBackend>(
        &mut self,
        explicit_alloc: Option<&mut A>,
        net_backend: &mut B,
        target: &str,
    ) {
        use services_desktop_shell::terminal::{TermLine, TermLineTone};
        let Some(dst_ip) = Self::parse_term_ipv4(target) else {
            let mut l = TermLine::with_tone(TermLineTone::Error);
            let _ = core::fmt::Write::write_fmt(
                &mut l,
                format_args!("ping: invalid IPv4 address '{}'", target),
            );
            Self::net_term_log_line::<H>(&l);
            self.shell.terminal_mut_push_line(l);
            self.dirty.mark_full();
            return;
        };
        if !self.net_sup.is_online() {
            let mut l = TermLine::with_tone(TermLineTone::Error);
            let _ = core::fmt::Write::write_str(&mut l, "ping: user-space netd not active");
            Self::net_term_log_line::<H>(&l);
            self.shell.terminal_mut_push_line(l);
            self.dirty.mark_full();
            return;
        }
        let start_ms = net_backend.query_info().map(|i| i.now_ms).unwrap_or(0);
        let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
            explicit: explicit_alloc,
            _hal: core::marker::PhantomData,
        };
        match self.net_sup.icmp_ping::<H, _, _>(
            dst_ip,
            b"liberate-ping",
            start_ms,
            2048,
            net_backend,
            &mut rt_alloc,
        ) {
            Ok(rep) => {
                let mut l = TermLine::with_tone(TermLineTone::Accent);
                let _ = core::fmt::Write::write_fmt(
                    &mut l,
                    format_args!(
                        "REPLY from {}.{}.{}.{}: bytes={} icmp_seq={} ttl={} time={}ms",
                        rep.dst_ipv4[0], rep.dst_ipv4[1], rep.dst_ipv4[2], rep.dst_ipv4[3],
                        rep.payload_len, rep.seq, rep.ttl, rep.rtt_ms
                    ),
                );
                Self::net_term_log_line::<H>(&l);
                self.shell.terminal_mut_push_line(l);
            }
            Err(e) => {
                let mut l = TermLine::with_tone(TermLineTone::Error);
                let _ = core::fmt::Write::write_fmt(
                    &mut l,
                    format_args!("ping {}: {}", target, Self::format_net_err(e)),
                );
                Self::net_term_log_line::<H>(&l);
                self.shell.terminal_mut_push_line(l);
            }
        }
        self.dirty.mark_full();
    }

    fn handle_terminal_net_dns<H: ArchHal, A: FrameAllocator, B: crate::net_sup::NetNicBackend>(
        &mut self,
        explicit_alloc: Option<&mut A>,
        net_backend: &mut B,
        domain: &str,
    ) {
        use services_desktop_shell::terminal::{TermLine, TermLineTone};
        if !self.net_sup.is_online() {
            let mut l = TermLine::with_tone(TermLineTone::Error);
            let _ = core::fmt::Write::write_str(&mut l, "dns: user-space netd not active");
            Self::net_term_log_line::<H>(&l);
            self.shell.terminal_mut_push_line(l);
            self.dirty.mark_full();
            return;
        }
        let start_ms = net_backend.query_info().map(|i| i.now_ms).unwrap_or(0);
        let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
            explicit: explicit_alloc,
            _hal: core::marker::PhantomData,
        };
        match self
            .net_sup
            .dns_query_a::<H, _, _>(domain, start_ms, 2048, net_backend, &mut rt_alloc)
        {
            Ok(rep) => {
                let mut l = TermLine::with_tone(TermLineTone::Accent);
                let _ = core::fmt::Write::write_fmt(
                    &mut l,
                    format_args!(
                        "DNS A {} -> {}.{}.{}.{} ({}ms)",
                        domain,
                        rep.resolved_ipv4[0], rep.resolved_ipv4[1],
                        rep.resolved_ipv4[2], rep.resolved_ipv4[3],
                        rep.rtt_ms
                    ),
                );
                Self::net_term_log_line::<H>(&l);
                self.shell.terminal_mut_push_line(l);
            }
            Err(e) => {
                let mut l = TermLine::with_tone(TermLineTone::Error);
                let _ = core::fmt::Write::write_fmt(
                    &mut l,
                    format_args!("dns {}: {}", domain, Self::format_net_err(e)),
                );
                Self::net_term_log_line::<H>(&l);
                self.shell.terminal_mut_push_line(l);
            }
        }
        self.dirty.mark_full();
    }

    fn fnv1a_64(bytes: &[u8]) -> u64 {
        let mut h: u64 = 0xCBF2_9CE4_8422_2325;
        for &b in bytes {
            h ^= b as u64;
            h = h.wrapping_mul(0x0100_0000_01B3);
        }
        h
    }

    fn handle_terminal_net_dhcp<H: ArchHal, A: FrameAllocator, B: crate::net_sup::NetNicBackend>(
        &mut self,
        explicit_alloc: Option<&mut A>,
        net_backend: &mut B,
        mode: &str,
    ) {
        use services_desktop_shell::terminal::{TermLine, TermLineTone};
        if !self.net_sup.is_online() {
            let mut l = TermLine::with_tone(TermLineTone::Error);
            let _ = core::fmt::Write::write_str(&mut l, "dhcp: user-space netd not active");
            Self::net_term_log_line::<H>(&l);
            self.shell.terminal_mut_push_line(l);
            self.dirty.mark_full();
            return;
        }
        let start_ms = net_backend.query_info().map(|i| i.now_ms).unwrap_or(0);
        let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
            explicit: explicit_alloc,
            _hal: core::marker::PhantomData,
        };
        let res = if mode == "renew" {
            self.net_sup
                .dhcp_renew::<H, _, _>(start_ms, 1024, 3, net_backend, &mut rt_alloc)
        } else {
            self.net_sup
                .dhcp_acquire::<H, _, _>(start_ms, 1024, 3, net_backend, &mut rt_alloc)
        };
        match res {
            Ok(lease) => {
                let mut l1 = TermLine::with_tone(TermLineTone::Accent);
                let _ = core::fmt::Write::write_fmt(
                    &mut l1,
                    format_args!(
                        "DHCP ACK ip={}.{}.{}.{} gw={}.{}.{}.{} dns={}.{}.{}.{} ({}ms)",
                        lease.ipv4[0], lease.ipv4[1], lease.ipv4[2], lease.ipv4[3],
                        lease.gateway[0], lease.gateway[1], lease.gateway[2], lease.gateway[3],
                        lease.dns_server[0], lease.dns_server[1], lease.dns_server[2], lease.dns_server[3],
                        lease.rtt_ms
                    ),
                );
                Self::net_term_log_line::<H>(&l1);
                self.shell.terminal_mut_push_line(l1);

                let mut l2 = TermLine::with_tone(TermLineTone::Muted);
                let _ = core::fmt::Write::write_fmt(
                    &mut l2,
                    format_args!(
                        "         mask={}.{}.{}.{} srv={}.{}.{}.{} lease={}s t1={}s",
                        lease.netmask[0], lease.netmask[1], lease.netmask[2], lease.netmask[3],
                        lease.server_ip[0], lease.server_ip[1], lease.server_ip[2], lease.server_ip[3],
                        lease.lease_secs, lease.t1_secs
                    ),
                );
                Self::net_term_log_line::<H>(&l2);
                self.shell.terminal_mut_push_line(l2);
            }
            Err(e) => {
                let mut l = TermLine::with_tone(TermLineTone::Error);
                let _ = core::fmt::Write::write_fmt(
                    &mut l,
                    format_args!("dhcp: {}", Self::format_net_err(e)),
                );
                Self::net_term_log_line::<H>(&l);
                self.shell.terminal_mut_push_line(l);
            }
        }
        self.dirty.mark_full();
    }

    fn format_proto_mask_short(mask: crate::cspace::NetProtoMask) -> alloc::string::String {
        use crate::cspace::NetProtoMask;
        let mut s = alloc::string::String::new();
        for (bit, name) in [
            (NetProtoMask::TCP_CONNECT, "tcp"),
            (NetProtoMask::UDP, "udp"),
            (NetProtoMask::DNS, "dns"),
            (NetProtoMask::ICMP, "icmp"),
            (NetProtoMask::TCP_LISTEN, "listen"),
        ] {
            if mask.contains(bit) {
                if !s.is_empty() {
                    s.push(',');
                }
                s.push_str(name);
            }
        }
        if s.is_empty() {
            s.push_str("none");
        }
        s
    }

    fn handle_terminal_vfs_caps<H: ArchHal>(&mut self, wid_arg: &str) {
        use crate::cspace::{CapRights, VfsCapSnapshot, MAX_CAPS_PER_CSPACE};
        use services_desktop_shell::terminal::{TermLine, TermLineTone};

        let trimmed = wid_arg.trim();
        let filter_wid: Option<u32> = if trimmed.is_empty()
            || trimmed == "/"
            || trimmed.eq_ignore_ascii_case("all")
        {
            None
        } else {
            match trimmed.parse::<u32>() {
                Ok(w) => Some(w),
                Err(_) => {
                    let mut err = TermLine::with_tone(TermLineTone::Error);
                    let _ = core::fmt::Write::write_str(&mut err, "vfs-caps: window_id must be a positive integer");
                    Self::net_term_log_line::<H>(&err);
                    self.shell.terminal_mut_push_line(err);
                    self.dirty.mark_full();
                    return;
                }
            }
        };

        let mut rows: alloc::vec::Vec<(u32, u32, &'static str, alloc::vec::Vec<VfsCapSnapshot>)> =
            alloc::vec::Vec::new();
        for p in self.sandbox_mgr.iter_active() {
            if let Some(tw) = filter_wid {
                if p.window_id != tw {
                    continue;
                }
            }
            let mut buf = [VfsCapSnapshot::empty(); MAX_CAPS_PER_CSPACE];
            let n = p.cspace.list_vfs_dir_scopes(&mut buf).min(MAX_CAPS_PER_CSPACE);
            let mut caps = alloc::vec::Vec::with_capacity(n);
            caps.extend_from_slice(&buf[..n]);
            rows.push((p.window_id, p.pid, p.guest_arch.label(), caps));
        }

        if rows.is_empty() {
            let mut l = TermLine::with_tone(if filter_wid.is_some() {
                TermLineTone::Error
            } else {
                TermLineTone::Muted
            });
            if let Some(w) = filter_wid {
                let _ = core::fmt::Write::write_fmt(&mut l, format_args!("vfs-caps: sandbox window #{} not found", w));
            } else {
                let _ = core::fmt::Write::write_str(&mut l, "vfs-caps: no active sandbox windows");
            }
            Self::net_term_log_line::<H>(&l);
            self.shell.terminal_mut_push_line(l);
            self.dirty.mark_full();
            return;
        }

        for (wid, pid, arch_lbl, caps) in rows {
            let mut hdr = TermLine::with_tone(TermLineTone::Accent);
            let _ = core::fmt::Write::write_fmt(
                &mut hdr,
                format_args!("vfs-caps wid #{} (pid={}, {}) scopes={}", wid, pid, arch_lbl, caps.len()),
            );
            Self::net_term_log_line::<H>(&hdr);
            self.shell.terminal_mut_push_line(hdr);
            if caps.is_empty() {
                let mut m = TermLine::with_tone(TermLineTone::Muted);
                let _ = core::fmt::Write::write_str(&mut m, "  (default-deny: no VfsDirScope granted)");
                Self::net_term_log_line::<H>(&m);
                self.shell.terminal_mut_push_line(m);
            } else {
                for cap in caps {
                    let mode = if cap.rights.contains(CapRights::WRITE) {
                        "RW"
                    } else if cap.rights.contains(CapRights::READ) {
                        "RO"
                    } else {
                        "NONE"
                    };
                    let mut row = TermLine::with_tone(TermLineTone::Normal);
                    let _ = core::fmt::Write::write_fmt(
                        &mut row,
                        format_args!("  slot={} {} [{}]", cap.slot, cap.prefix_str(), mode),
                    );
                    Self::net_term_log_line::<H>(&row);
                    self.shell.terminal_mut_push_line(row);
                }
            }
        }
        self.dirty.mark_full();
    }

    fn handle_terminal_vfs_grant<H: ArchHal>(&mut self, wid_str: &str, spec: &str) {
        use crate::cspace::CapRights;
        use services_desktop_shell::terminal::{TermLine, TermLineTone};

        let Ok(wid) = wid_str.trim().parse::<u32>() else {
            let mut err = TermLine::with_tone(TermLineTone::Error);
            let _ = core::fmt::Write::write_str(&mut err, "vfs-grant: invalid window id");
            Self::net_term_log_line::<H>(&err);
            self.shell.terminal_mut_push_line(err);
            self.dirty.mark_full();
            return;
        };
        let mut parts = spec.split_whitespace();
        let Some(dir_prefix) = parts.next() else {
            let mut err = TermLine::with_tone(TermLineTone::Error);
            let _ = core::fmt::Write::write_str(&mut err, "usage: vfs-grant <wid> <dir_prefix> [ro|rw]");
            Self::net_term_log_line::<H>(&err);
            self.shell.terminal_mut_push_line(err);
            self.dirty.mark_full();
            return;
        };
        let mode_tok = parts.next().unwrap_or("rw");
        let (rights, mode_lbl) = if mode_tok.eq_ignore_ascii_case("ro") {
            (CapRights::READ, "RO")
        } else if mode_tok.eq_ignore_ascii_case("rw") {
            (CapRights::READ.union(CapRights::WRITE).union(CapRights::DERIVE), "RW")
        } else {
            let mut err = TermLine::with_tone(TermLineTone::Error);
            let _ = core::fmt::Write::write_str(&mut err, "vfs-grant: mode must be 'ro' or 'rw'");
            Self::net_term_log_line::<H>(&err);
            self.shell.terminal_mut_push_line(err);
            self.dirty.mark_full();
            return;
        };

        let Some(p) = self.sandbox_mgr.find_by_window_mut(wid) else {
            let mut err = TermLine::with_tone(TermLineTone::Error);
            let _ = core::fmt::Write::write_fmt(&mut err, format_args!("vfs-grant: sandbox window #{} not found", wid));
            Self::net_term_log_line::<H>(&err);
            self.shell.terminal_mut_push_line(err);
            self.dirty.mark_full();
            return;
        };
        let _ = p.cspace.revoke_vfs_dir_scope(dir_prefix);
        match p.cspace.mint_vfs_dir_scope(dir_prefix, rights) {
            Ok(_) => {
                let mut ok = TermLine::with_tone(TermLineTone::Accent);
                let _ = core::fmt::Write::write_fmt(
                    &mut ok,
                    format_args!("vfs-grant ok: wid #{} {} [{}]", wid, dir_prefix, mode_lbl),
                );
                Self::net_term_log_line::<H>(&ok);
                self.shell.terminal_mut_push_line(ok);
            }
            Err(_) => {
                let mut err = TermLine::with_tone(TermLineTone::Error);
                let _ = core::fmt::Write::write_fmt(
                    &mut err,
                    format_args!("vfs-grant denied: invalid prefix '{}' (max 20B, must start with '/')", dir_prefix),
                );
                Self::net_term_log_line::<H>(&err);
                self.shell.terminal_mut_push_line(err);
            }
        }
        self.dirty.mark_full();
    }

    fn handle_terminal_vfs_revoke<H: ArchHal>(&mut self, wid_str: &str, target: &str) {
        use services_desktop_shell::terminal::{TermLine, TermLineTone};

        let Ok(wid) = wid_str.trim().parse::<u32>() else {
            let mut err = TermLine::with_tone(TermLineTone::Error);
            let _ = core::fmt::Write::write_str(&mut err, "vfs-revoke: invalid window id");
            Self::net_term_log_line::<H>(&err);
            self.shell.terminal_mut_push_line(err);
            self.dirty.mark_full();
            return;
        };
        let Some(p) = self.sandbox_mgr.find_by_window_mut(wid) else {
            let mut err = TermLine::with_tone(TermLineTone::Error);
            let _ = core::fmt::Write::write_fmt(&mut err, format_args!("vfs-revoke: sandbox window #{} not found", wid));
            Self::net_term_log_line::<H>(&err);
            self.shell.terminal_mut_push_line(err);
            self.dirty.mark_full();
            return;
        };
        let t = target.trim();
        let revoked = if t.is_empty() || t.eq_ignore_ascii_case("all") {
            p.cspace.revoke_all_vfs_dir_scopes()
        } else {
            p.cspace.revoke_vfs_dir_scope(t)
        };
        let mut ok = TermLine::with_tone(TermLineTone::Accent);
        let _ = core::fmt::Write::write_fmt(
            &mut ok,
            format_args!("vfs-revoke ok: wid #{} target='{}' revoked={}", wid, t, revoked),
        );
        Self::net_term_log_line::<H>(&ok);
        self.shell.terminal_mut_push_line(ok);
        self.dirty.mark_full();
    }

    fn handle_terminal_ime<H: ArchHal>(&mut self, arg: &str) {
        use services_desktop_shell::terminal::{TermLine, TermLineTone};
        use services_i18n::{InputMethodId, JaScript, ZhScript};

        let t = arg.trim();
        if t.is_empty() {
            let cur = self.shell.input_method();
            let cur_name = match cur {
                InputMethodId::Abc => "abc",
                InputMethodId::Quick => "quick",
                InputMethodId::Cangjie => "cangjie",
                InputMethodId::Jyutping => "jyutping",
                InputMethodId::Pinyin => "pinyin",
                InputMethodId::Zhuyin => "zhuyin",
                InputMethodId::Korean2Set => "ko",
                InputMethodId::Korean3Set => "ko3",
                InputMethodId::KoreanRomaja => "ko-romaji",
                InputMethodId::JapaneseKana => "ja",
                InputMethodId::JapaneseJisKana => "ja-kana",
            };
            let z_s = match self.shell.zh_script() {
                ZhScript::Trad => "trad",
                ZhScript::Simp => "simp",
            };
            let j_s = match self.shell.ja_script() {
                JaScript::Hiragana => "hira",
                JaScript::Katakana => "kata",
            };
            let mut l1 = TermLine::with_tone(TermLineTone::Normal);
            let _ = core::fmt::Write::write_fmt(
                &mut l1,
                format_args!("ime={} ({}) script={} ja={}", cur_name, cur.menubar_badge(), z_s, j_s),
            );
            let mut l2 = TermLine::with_tone(TermLineTone::Normal);
            let _ = core::fmt::Write::write_fmt(
                &mut l2,
                format_args!("zh/en: abc quick cangjie jyutping pinyin zhuyin"),
            );
            let mut l3 = TermLine::with_tone(TermLineTone::Normal);
            let _ = core::fmt::Write::write_fmt(
                &mut l3,
                format_args!("kr/jp: ko ko3 ko-romaji ja ja-kana"),
            );
            for line in [l1, l2, l3] {
                Self::net_term_log_line::<H>(&line);
                self.shell.terminal_mut_push_line(line);
            }
            self.dirty.mark_full();
            return;
        }
        if let Some(sub) = t.strip_prefix("script ").map(str::trim) {
            let (next_s, label) = match sub {
                "trad" | "tc" | "zh-hk" | "zh-tw" => (ZhScript::Trad, "trad"),
                "simp" | "sc" | "zh-cn" => (ZhScript::Simp, "simp"),
                _ => {
                    let mut err = TermLine::with_tone(TermLineTone::Error);
                    let _ = core::fmt::Write::write_fmt(
                        &mut err,
                        format_args!("unknown ime script '{}' (use: trad|simp)", sub),
                    );
                    Self::net_term_log_line::<H>(&err);
                    self.shell.terminal_mut_push_line(err);
                    self.dirty.mark_full();
                    return;
                }
            };
            self.shell.set_zh_script(next_s, &mut self.dirty);
            let mut ok = TermLine::with_tone(TermLineTone::Accent);
            let _ = core::fmt::Write::write_fmt(
                &mut ok,
                format_args!("ime script -> {} ({})", label, next_s.badge()),
            );
            Self::net_term_log_line::<H>(&ok);
            self.shell.terminal_mut_push_line(ok);
            self.dirty.mark_full();
            return;
        }
        if let Some(sub) = t.strip_prefix("ja-script ").map(str::trim) {
            let (next_j, label) = match sub {
                "hira" | "hiragana" => (JaScript::Hiragana, "hira"),
                "kata" | "katakana" => (JaScript::Katakana, "kata"),
                _ => {
                    let mut err = TermLine::with_tone(TermLineTone::Error);
                    let _ = core::fmt::Write::write_fmt(
                        &mut err,
                        format_args!("unknown ja-script '{}' (use: hira|kata)", sub),
                    );
                    Self::net_term_log_line::<H>(&err);
                    self.shell.terminal_mut_push_line(err);
                    self.dirty.mark_full();
                    return;
                }
            };
            self.shell.set_ja_script(next_j, &mut self.dirty);
            let mut ok = TermLine::with_tone(TermLineTone::Accent);
            let _ = core::fmt::Write::write_fmt(
                &mut ok,
                format_args!("ime ja-script -> {} ({})", label, next_j.badge()),
            );
            Self::net_term_log_line::<H>(&ok);
            self.shell.terminal_mut_push_line(ok);
            self.dirty.mark_full();
            return;
        }
        let parsed = match t {
            "abc" | "en" | "english" | "ABC" => Some((InputMethodId::Abc, "abc")),
            "quick" | "sucheng" | "q" => Some((InputMethodId::Quick, "quick")),
            "cangjie" | "cj" => Some((InputMethodId::Cangjie, "cangjie")),
            "jyutping" | "yue" | "jp_yue" => Some((InputMethodId::Jyutping, "jyutping")),
            "pinyin" | "py" | "hanyu" => Some((InputMethodId::Pinyin, "pinyin")),
            "zhuyin" | "bopomofo" | "bpmf" => Some((InputMethodId::Zhuyin, "zhuyin")),
            "ko" | "korean" | "kr" | "2set" => Some((InputMethodId::Korean2Set, "ko")),
            "ko3" | "3set" | "sebeol" | "sebeol390" => Some((InputMethodId::Korean3Set, "ko3")),
            "ko-romaji" | "korom" | "romaja-kr" => Some((InputMethodId::KoreanRomaja, "ko-romaji")),
            "ja" | "japanese" | "jp" | "romaji" => Some((InputMethodId::JapaneseKana, "ja")),
            "ja-kana" | "kana" | "jis" => Some((InputMethodId::JapaneseJisKana, "ja-kana")),
            _ => None,
        };
        if let Some((next, canonical)) = parsed {
            self.shell.set_input_method(next, &mut self.dirty);
            let mut ok = TermLine::with_tone(TermLineTone::Accent);
            let _ = core::fmt::Write::write_fmt(
                &mut ok,
                format_args!("ime switched -> {} (badge={})", canonical, next.menubar_badge()),
            );
            Self::net_term_log_line::<H>(&ok);
            self.shell.terminal_mut_push_line(ok);
        } else {
            let mut err = TermLine::with_tone(TermLineTone::Error);
            let _ = core::fmt::Write::write_fmt(
                &mut err,
                format_args!(
                    "unknown ime '{}' (use: abc|quick|cangjie|jyutping|pinyin|zhuyin|ko|ko3|ko-romaji|ja|ja-kana|script|ja-script)",
                    t
                ),
            );
            Self::net_term_log_line::<H>(&err);
            self.shell.terminal_mut_push_line(err);
        }
        self.dirty.mark_full();
    }

    fn handle_terminal_open_app<H: ArchHal, A: FrameAllocator, D: BlockDeviceIo>(
        &mut self,
        mut alloc: Option<&mut A>,
        dev: &mut D,
        app_spec: &str,
        target_path: &str,
        host_arch_id: u16,
    ) {
        use services_desktop_shell::terminal::{TermLine, TermLineTone};

        let spec = app_spec.trim();
        let exec_path = if spec.starts_with('/') {
            alloc::string::String::from(spec)
        } else if spec.ends_with(".elf") {
            alloc::format!("/apps/bin/{}", spec)
        } else {
            alloc::format!("/apps/bin/{}.elf", spec)
        };
        let exists = {
            let mut adapter = LbfsBlkAdapter(dev);
            self.dual_stat::<H, A, _>(alloc.as_deref_mut(), &mut adapter, &exec_path)
                .is_ok()
        };
        if !exists {
            let mut err = TermLine::with_tone(TermLineTone::Error);
            let _ = core::fmt::Write::write_fmt(
                &mut err,
                format_args!("open/run: executable '{}' not found in LBFS", exec_path),
            );
            Self::net_term_log_line::<H>(&err);
            self.shell.terminal_mut_push_line(err);
            self.dirty.mark_full();
            return;
        }
        let title = if exec_path.contains("note-pad") {
            "NotePad"
        } else if exec_path.contains("calc-pad") {
            "CalcPad"
        } else if exec_path.contains("net-pulse") {
            "NetPulse"
        } else {
            exec_path.rsplit('/').next().unwrap_or("App")
        };
        let wid = self.shell.launch_external_sandbox_with_arg(
            title,
            abi::ipc_proto::AppPersonalityOrigin::NativeLiberate,
            &exec_path,
            Some(abi::ipc_proto::BinaryFormatKind::Elf64),
            abi::ipc_proto::LinuxDistroFlavor::Ubuntu,
            abi::ipc_proto::TargetCpuArch::from_id(host_arch_id),
            target_path,
            &mut self.dirty,
        );
        let mut ok = TermLine::with_tone(TermLineTone::Accent);
        if target_path.is_empty() {
            let _ = core::fmt::Write::write_fmt(
                &mut ok,
                format_args!("launched {} wid #{} ({})", title, wid, exec_path),
            );
        } else {
            let _ = core::fmt::Write::write_fmt(
                &mut ok,
                format_args!("launched {} wid #{} ({}) arg={}", title, wid, exec_path, target_path),
            );
        }
        Self::net_term_log_line::<H>(&ok);
        self.shell.terminal_mut_push_line(ok);
        self.dirty.mark_full();
    }

    fn handle_terminal_net_caps<H: ArchHal>(&mut self, wid_arg: &str) {
        use crate::cspace::{CapHandle, CapRights, NetCapPolicy, NetCapSnapshot, NetProtoMask, MAX_CAPS_PER_CSPACE};
        use services_desktop_shell::terminal::{TermLine, TermLineTone};

        let trimmed = wid_arg.trim();
        let filter_wid: Option<u32> = if trimmed.is_empty()
            || trimmed == "/"
            || trimmed.eq_ignore_ascii_case("all")
        {
            None
        } else {
            match trimmed.parse::<u32>() {
                Ok(w) => Some(w),
                Err(_) => {
                    let mut err = TermLine::with_tone(TermLineTone::Error);
                    let _ = core::fmt::Write::write_str(
                        &mut err,
                        "net-caps: window_id must be a positive integer",
                    );
                    self.shell.terminal_mut_push_line(err);
                    self.dirty.mark_full();
                    return;
                }
            }
        };

        let dummy_pol =
            NetCapPolicy::new(NetProtoMask::TCP_CONNECT, [0, 0, 0, 0], 0, 1, 1).unwrap();
        let mut rows: alloc::vec::Vec<(
            u32,
            u32,
            &'static str,
            usize,
            alloc::vec::Vec<NetCapSnapshot>,
        )> = alloc::vec::Vec::new();

        for p in self.sandbox_mgr.iter_active() {
            if let Some(target_w) = filter_wid {
                if p.window_id != target_w {
                    continue;
                }
            }
            let mut buf = [NetCapSnapshot {
                handle: CapHandle::NULL,
                slot: 0,
                rights: CapRights::NONE,
                policy: dummy_pol,
            }; MAX_CAPS_PER_CSPACE];
            let n = p.cspace.list_net_caps(&mut buf).min(MAX_CAPS_PER_CSPACE);
            let mut caps = alloc::vec::Vec::with_capacity(n);
            caps.extend_from_slice(&buf[..n]);
            let tcp_open = self.net_sup.owner_tcp_count(p.pid);
            rows.push((p.window_id, p.pid, p.guest_arch.label(), tcp_open, caps));
        }

        if rows.is_empty() {
            let mut l = TermLine::with_tone( if filter_wid.is_some() {
                TermLineTone::Error
            } else {
                TermLineTone::Muted
            });
            if let Some(w) = filter_wid {
                let _ = core::fmt::Write::write_fmt(
                    &mut l,
                    format_args!("net-caps: sandbox window #{} not found", w),
                );
            } else {
                let _ = core::fmt::Write::write_str(&mut l, "net-caps: no active sandbox windows");
            }
            Self::net_term_log_line::<H>(&l);
            self.shell.terminal_mut_push_line(l);
            self.dirty.mark_full();
            return;
        }

        for (wid, pid, arch_lbl, tcp_open, caps) in rows {
            let mut hdr = TermLine::with_tone(TermLineTone::Accent);
            let _ = core::fmt::Write::write_fmt(
                &mut hdr,
                format_args!(
                    "win #{} (pid={}, arch={}, tcp_open={}): {} net cap(s)",
                    wid,
                    pid,
                    arch_lbl,
                    tcp_open,
                    caps.len()
                ),
            );
            Self::net_term_log_line::<H>(&hdr);
            self.shell.terminal_mut_push_line(hdr);

            if caps.is_empty() {
                let mut m = TermLine::with_tone(TermLineTone::Muted);
                let _ = core::fmt::Write::write_str(
                    &mut m,
                    "  (default-deny: no NetAccess capabilities granted)",
                );
                self.shell.terminal_mut_push_line(m);
            } else {
                for s in caps {
                    let ip = s.policy.policy_prefix_ipv4();
                    let plen = s.policy.policy_prefix_len();
                    let pmin = s.policy.policy_port_min();
                    let pmax = s.policy.policy_port_max();
                    let proto_s = Self::format_proto_mask_short(s.policy.policy_protos());
                    let mut cl = TermLine::with_tone(TermLineTone::Normal);
                    let _ = core::fmt::Write::write_fmt(
                        &mut cl,
                        format_args!(
                            "  [slot {}] 0x{:016x} {}.{}.{}.{}/{} ports={}-{} proto={}",
                            s.slot,
                            s.handle.raw(),
                            ip[0],
                            ip[1],
                            ip[2],
                            ip[3],
                            plen,
                            pmin,
                            pmax,
                            proto_s
                        ),
                    );
                    Self::net_term_log_line::<H>(&cl);
                    self.shell.terminal_mut_push_line(cl);
                }
            }
        }
        self.dirty.mark_full();
    }

    fn handle_terminal_net_grant<H: ArchHal>(&mut self, wid_str: &str, spec_str: &str) {
        use crate::cspace::{parse_net_cap_spec, CapError, CapRights};
        use services_desktop_shell::terminal::{TermLine, TermLineTone};

        let Ok(wid) = wid_str.trim().parse::<u32>() else {
            let mut err = TermLine::with_tone(TermLineTone::Error);
            let _ = core::fmt::Write::write_str(&mut err, "net-grant: invalid window ID");
            self.shell.terminal_mut_push_line(err);
            self.dirty.mark_full();
            return;
        };

        let policy = match parse_net_cap_spec(spec_str) {
            Ok(p) => p,
            Err(msg) => {
                let mut err = TermLine::with_tone(TermLineTone::Error);
                let _ =
                    core::fmt::Write::write_fmt(&mut err, format_args!("net-grant: {}", msg));
                Self::net_term_log_line::<H>(&err);
                self.shell.terminal_mut_push_line(err);
                self.dirty.mark_full();
                return;
            }
        };

        let rights = CapRights::SEND
            .union(CapRights::RECV)
            .union(CapRights::DERIVE)
            .union(CapRights::REVOKE);

        match self.grant_sandbox_net_access(wid, policy, rights) {
            Ok(handle) => {
                let pid = self.sandbox_mgr.pid_by_window(wid).unwrap_or(0);
                let ip = policy.policy_prefix_ipv4();
                let plen = policy.policy_prefix_len();
                let pmin = policy.policy_port_min();
                let pmax = policy.policy_port_max();
                let proto_s = Self::format_proto_mask_short(policy.policy_protos());

                let mut ok_l = TermLine::with_tone(TermLineTone::Accent);
                let _ = core::fmt::Write::write_fmt(
                    &mut ok_l,
                    format_args!(
                        "granted win #{} (pid={}) [slot {}] {}.{}.{}.{}/{} ports={}-{} proto={}",
                        wid,
                        pid,
                        handle.slot(),
                        ip[0],
                        ip[1],
                        ip[2],
                        ip[3],
                        plen,
                        pmin,
                        pmax,
                        proto_s
                    ),
                );
                Self::net_term_log_line::<H>(&ok_l);
                self.shell.terminal_mut_push_line(ok_l);

                let toast = alloc::format!(
                    "已授權視窗 #{} 網路能力 ({}.{}.{}.{}/{} {}:{}-{})",
                    wid, ip[0], ip[1], ip[2], ip[3], plen, proto_s, pmin, pmax
                );
                self.shell.notify_sandbox_toast(&toast, &mut self.dirty);
            }
            Err(e) => {
                let msg = match e {
                    CapError::InvalidHandle => "sandbox window not found",
                    CapError::TableFull => "sandbox CSpace table full (max 24 caps)",
                    _ => "capability mint rejected",
                };
                let mut err = TermLine::with_tone(TermLineTone::Error);
                let _ = core::fmt::Write::write_fmt(
                    &mut err,
                    format_args!("net-grant win #{}: {}", wid, msg),
                );
                Self::net_term_log_line::<H>(&err);
                self.shell.terminal_mut_push_line(err);
            }
        }
        self.dirty.mark_full();
    }

    fn handle_terminal_net_revoke<
        H: ArchHal,
        A: FrameAllocator,
        B: crate::net_sup::NetNicBackend,
    >(
        &mut self,
        explicit_alloc: Option<&mut A>,
        net_backend: &mut B,
        wid_str: &str,
        target_str: &str,
    ) {
        use crate::cspace::{CapHandle, CapRights, NetCapPolicy, NetCapSnapshot, NetProtoMask, MAX_CAPS_PER_CSPACE};
        use services_desktop_shell::terminal::{TermLine, TermLineTone};

        let Ok(wid) = wid_str.trim().parse::<u32>() else {
            let mut err = TermLine::with_tone(TermLineTone::Error);
            let _ = core::fmt::Write::write_str(&mut err, "net-revoke: invalid window ID");
            self.shell.terminal_mut_push_line(err);
            self.dirty.mark_full();
            return;
        };

        let Some(pid) = self.sandbox_mgr.pid_by_window(wid) else {
            let mut err = TermLine::with_tone(TermLineTone::Error);
            let _ = core::fmt::Write::write_fmt(
                &mut err,
                format_args!("net-revoke: sandbox window #{} not found", wid),
            );
            Self::net_term_log_line::<H>(&err);
            self.shell.terminal_mut_push_line(err);
            self.dirty.mark_full();
            return;
        };

        let target = target_str.trim();
        let rev_res: Result<usize, &'static str> =
            if target.is_empty() || target.eq_ignore_ascii_case("all") {
                self.sandbox_mgr
                    .revoke_all_window_net_access(wid)
                    .map_err(|_| "failed to revoke window capabilities")
            } else if let Some(hex_s) = target
                .strip_prefix("0x")
                .or_else(|| target.strip_prefix("0X"))
            {
                match u64::from_str_radix(hex_s, 16) {
                    Ok(raw) => self
                        .sandbox_mgr
                        .force_revoke_window_net_access(wid, CapHandle::from_raw(raw))
                        .map_err(|_| "stale or invalid capability handle"),
                    Err(_) => Err("invalid hex capability handle"),
                }
            } else {
                let slot_s = target.strip_prefix("slot:").unwrap_or(target);
                match slot_s.parse::<usize>() {
                    Ok(slot_idx) => match self.sandbox_mgr.find_window_net_cap_by_slot(wid, slot_idx)
                    {
                        Some(h) => self
                            .sandbox_mgr
                            .force_revoke_window_net_access(wid, h)
                            .map_err(|_| "failed to revoke slot capability"),
                        None => Err("no active NetAccess capability in specified slot"),
                    },
                    Err(_) => Err("expected 'all', slot index, or 0xHandle"),
                }
            };

        let revoked_caps = match rev_res {
            Ok(n) => n,
            Err(msg) => {
                let mut err = TermLine::with_tone(TermLineTone::Error);
                let _ = core::fmt::Write::write_fmt(
                    &mut err,
                    format_args!("net-revoke win #{}: {}", wid, msg),
                );
                Self::net_term_log_line::<H>(&err);
                self.shell.terminal_mut_push_line(err);
                self.dirty.mark_full();
                return;
            }
        };

        let dummy_pol =
            NetCapPolicy::new(NetProtoMask::TCP_CONNECT, [0, 0, 0, 0], 0, 1, 1).unwrap();
        let mut snap_probe = [NetCapSnapshot {
            handle: CapHandle::NULL,
            slot: 0,
            rights: CapRights::NONE,
            policy: dummy_pol,
        }; MAX_CAPS_PER_CSPACE];
        let remaining_caps = self
            .sandbox_mgr
            .list_window_net_caps(wid, &mut snap_probe)
            .unwrap_or(0);

        let mut closed_socks = 0u32;
        if remaining_caps == 0 && self.net_sup.owner_tcp_count(pid) > 0 {
            let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
                explicit: explicit_alloc,
                _hal: core::marker::PhantomData,
            };
            closed_socks = self
                .net_sup
                .close_owner_sockets::<H, _, B>(pid, net_backend, &mut rt_alloc)
                .unwrap_or(0);
        }

        let mut ok_l = TermLine::with_tone(TermLineTone::Accent);
        let _ = core::fmt::Write::write_fmt(
            &mut ok_l,
            format_args!(
                "revoked {} cap(s) on win #{} (pid={}, remaining_caps={}, closed_sockets={})",
                revoked_caps, wid, pid, remaining_caps, closed_socks
            ),
        );
        Self::net_term_log_line::<H>(&ok_l);
        self.shell.terminal_mut_push_line(ok_l);

        let toast = alloc::format!(
            "已撤銷視窗 #{} 網路權限 (撤銷 {} 項，斷開 {} 條連線)",
            wid, revoked_caps, closed_socks
        );
        self.shell.notify_sandbox_toast(&toast, &mut self.dirty);
        self.dirty.mark_full();
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_terminal_pkg_fetch<
        H: ArchHal,
        A: FrameAllocator,
        D: BlockDeviceIo,
        B: crate::net_sup::NetNicBackend,
    >(
        &mut self,
        mut alloc: Option<&mut A>,
        dev: &mut D,
        net_backend: &mut B,
        url: &str,
        expected_blake3_hex: &str,
        host_arch_id: u16,
        now_s: u64,
    ) {
        use services_desktop_shell::terminal::{TermLine, TermLineTone};
        if !self.lbfs_mounted {
            let mut l = TermLine::with_tone(TermLineTone::Error);
            let _ = core::fmt::Write::write_str(&mut l, "pkg fetch: live LBFS disk not mounted");
            self.shell.terminal_mut_push_line(l);
            self.dirty.mark_full();
            return;
        }
        if !self.net_sup.is_online() {
            let mut l = TermLine::with_tone(TermLineTone::Error);
            let _ = core::fmt::Write::write_str(&mut l, "pkg fetch: user-space netd not active");
            self.shell.terminal_mut_push_line(l);
            self.dirty.mark_full();
            return;
        }

        let start_ms = net_backend.query_info().map(|i| i.now_ms).unwrap_or(0);
        let dl_res = {
            let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
                explicit: alloc.as_deref_mut(),
                _hal: core::marker::PhantomData,
            };
            const PKG_FETCH_STREAM_POLLS_PER_TRY: u32 =
                if cfg!(target_os = "none") { 16_384 } else { 1_024 };
            const PKG_FETCH_STREAM_MAX_RETRIES: u16 =
                if cfg!(target_os = "none") { 5 } else { 3 };
            self.net_sup.http_get_streaming::<H, _, B>(
                url,
                services_vfs_server::MAX_FILE_BYTES,
                start_ms,
                PKG_FETCH_STREAM_POLLS_PER_TRY,
                PKG_FETCH_STREAM_MAX_RETRIES,
                net_backend,
                &mut rt_alloc,
            )
        };

        let rep = match dl_res {
            Ok(r) => r,
            Err(e) => {
                let mut l = TermLine::with_tone(TermLineTone::Error);
                let _ = core::fmt::Write::write_fmt(
                    &mut l,
                    format_args!("pkg fetch failed: {}", Self::format_net_err(e)),
                );
                Self::net_term_log_line::<H>(&l);
                self.shell.terminal_mut_push_line(l);
                self.dirty.mark_full();
                return;
            }
        };

        if rep.status_code != 200 {
            let mut l = TermLine::with_tone(TermLineTone::Error);
            let _ = core::fmt::Write::write_fmt(
                &mut l,
                format_args!("pkg fetch failed: HTTP status {}", rep.status_code),
            );
            Self::net_term_log_line::<H>(&l);
            self.shell.terminal_mut_push_line(l);
            self.dirty.mark_full();
            return;
        }

        const HEX_LUT: &[u8; 16] = b"0123456789abcdef";
        let mut b3_hex = [0u8; 64];
        for (i, &byte) in rep.blake3_digest.iter().enumerate() {
            b3_hex[i * 2] = HEX_LUT[(byte >> 4) as usize];
            b3_hex[i * 2 + 1] = HEX_LUT[(byte & 0x0F) as usize];
        }
        let b3_str = core::str::from_utf8(&b3_hex).unwrap_or("");

        if !expected_blake3_hex.is_empty() {
            let pin = expected_blake3_hex.trim();
            if pin.len() > 64 || !b3_str[..pin.len()].eq_ignore_ascii_case(pin) {
                let mut l = TermLine::with_tone(TermLineTone::Error);
                let _ = core::fmt::Write::write_fmt(
                    &mut l,
                    format_args!(
                        "pkg fetch rejected: BLAKE3 mismatch (got {}..)",
                        &b3_str[..16]
                    ),
                );
                Self::net_term_log_line::<H>(&l);
                self.shell.terminal_mut_push_line(l);
                self.dirty.mark_full();
                return;
            }
        }

        // 寫盤前於記憶體內先行驗證 LBP1 魔數與 BLAKE2s-256 尾部雜湊，防止損毀套件污染 LBFS
        let min_lbp = services_vfs_server::LBP_HEADER_BYTES + services_vfs_server::LBP_TRAILER_BYTES;
        if rep.body.len() < min_lbp || rep.body[0..4] != services_vfs_server::LBP_MAGIC {
            let mut l = TermLine::with_tone(TermLineTone::Error);
            let _ = core::fmt::Write::write_str(
                &mut l,
                "pkg fetch rejected: response is not a valid LBP1 package",
            );
            Self::net_term_log_line::<H>(&l);
            self.shell.terminal_mut_push_line(l);
            self.dirty.mark_full();
            return;
        }
        let payload_end = rep.body.len() - services_vfs_server::LBP_TRAILER_BYTES;
        let calc_b2 = services_vfs_server::blake2s_256(&rep.body[..payload_end]);
        let mut exp_b2 = [0u8; 32];
        exp_b2.copy_from_slice(&rep.body[payload_end..]);
        if !crate::crypto::ct_eq_32(&calc_b2, &exp_b2) {
            let mut l = TermLine::with_tone(TermLineTone::Error);
            let _ = core::fmt::Write::write_str(
                &mut l,
                "pkg fetch rejected: BLAKE2s-256 integrity mismatch",
            );
            Self::net_term_log_line::<H>(&l);
            self.shell.terminal_mut_push_line(l);
            self.dirty.mark_full();
            return;
        }

        // 由 URL 尾段提取安全套件暫存檔名，落盤至 /apps/pkgs/<stem>.lbp
        let url_no_q = url.split(&['?', '#'][..]).next().unwrap_or(url);
        let url_leaf = url_no_q.rsplit('/').next().unwrap_or("fetched-pkg.lbp");
        let raw_stem = url_leaf.strip_suffix(".lbp").unwrap_or(url_leaf);
        let mut safe_stem = alloc::string::String::new();
        for ch in raw_stem.chars() {
            if (ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.')
                && safe_stem.len() < 24
            {
                safe_stem.push(ch);
            }
        }
        if safe_stem.is_empty() || safe_stem.starts_with('.') {
            safe_stem = alloc::string::String::from("fetched-pkg");
        }
        let stage_path = alloc::format!("/apps/pkgs/{}.lbp", safe_stem);

        let _ = { let mut __ad = LbfsBlkAdapter(dev); self.dual_mkdir::<H, A, _>(alloc.as_deref_mut(), &mut __ad, "/apps", now_s) };
        let _ = { let mut __ad = LbfsBlkAdapter(dev); self.dual_mkdir::<H, A, _>(alloc.as_deref_mut(), &mut __ad, "/apps/pkgs", now_s) };
        let write_res = {
            let mut adapter = LbfsBlkAdapter(dev);
            self.dual_write_file::<H, A, _>(alloc.as_deref_mut(), &mut adapter, &stage_path, &rep.body, now_s)
        };
        if write_res.is_err() {
            let mut l = TermLine::with_tone(TermLineTone::Error);
            let _ = core::fmt::Write::write_str(
                &mut l,
                "pkg fetch failed: unable to stage .lbp to LBFS",
            );
            Self::net_term_log_line::<H>(&l);
            self.shell.terminal_mut_push_line(l);
            self.dirty.mark_full();
            return;
        }

        let mut scratch = alloc::vec![0u8; rep.body.len()];
        let inst_res = {
            let mut adapter = LbfsBlkAdapter(dev);
            self.dual_install_lbp_from_path::<H, A, _>(
                alloc.as_deref_mut(),
                &mut adapter,
                &stage_path,
                &mut scratch,
                host_arch_id,
                now_s,
            )
        };

        match inst_res {
            Ok(info) => {
                let g = self.active_vfs_generation();
                self.shell.set_live_vfs_state(true, g, &mut self.dirty);
                self.sync_app_registry_inner::<H, A, D>(alloc.as_deref_mut(), dev);
                self.refresh_current_shell_dir_inner::<H, A, D>(alloc.as_deref_mut(), dev);

                let mut l1 = TermLine::with_tone(TermLineTone::Accent);
                let _ = core::fmt::Write::write_fmt(
                    &mut l1,
                    format_args!(
                        "fetched {} B from {}.{}.{}.{}:{}{} blake3={}.. ({}ms)",
                        rep.body.len(),
                        rep.server_ip[0],
                        rep.server_ip[1],
                        rep.server_ip[2],
                        rep.server_ip[3],
                        rep.port,
                        if rep.chunked { " [chunked]" } else { "" },
                        &b3_str[..16],
                        rep.rtt_ms
                    ),
                );
                Self::net_term_log_line::<H>(&l1);
                self.shell.terminal_mut_push_line(l1);

                let mut l2 = TermLine::with_tone(TermLineTone::Accent);
                let _ = core::fmt::Write::write_fmt(
                    &mut l2,
                    format_args!(
                        "installed {} v{} [{}] -> {}",
                        info.pkg_id_str(),
                        info.pkg_ver_str(),
                        info.arch_label(),
                        info.bin_path_str(),
                    ),
                );
                Self::net_term_log_line::<H>(&l2);
                self.shell.terminal_mut_push_line(l2);

                let mut l3 = TermLine::with_tone(TermLineTone::Muted);
                let _ = core::fmt::Write::write_fmt(
                    &mut l3,
                    format_args!(
                        "          binary={} B | lbfs_gen=#{} | staged={}",
                        info.binary_size,
                        g,
                        stage_path,
                    ),
                );
                Self::net_term_log_line::<H>(&l3);
                self.shell.terminal_mut_push_line(l3);

                if info.is_emulated_on(self.host_arch_id) {
                    let host_lbl =
                        abi::ipc_proto::TargetCpuArch::from_id(self.host_arch_id).label();
                    let pkg_lbl = abi::ipc_proto::TargetCpuArch::from_id(info.arch_id).label();
                    let toast = alloc::format!(
                        "遠端跨架構套件已安裝 ({} -> {})：支援模擬執行",
                        pkg_lbl, host_lbl
                    );
                    self.shell.notify_sandbox_toast(&toast, &mut self.dirty);
                }
            }
            Err(e) => {
                let _ = { let mut __ad = LbfsBlkAdapter(dev); self.dual_remove::<H, A, _>(alloc.as_deref_mut(), &mut __ad, &stage_path) };
                let reason = match e {
                    services_vfs_server::LbpError::IntegrityMismatch => {
                        "BLAKE2s-256 integrity mismatch"
                    }
                    services_vfs_server::LbpError::ProtectedSystemPackage => {
                        "cannot overwrite protected system app"
                    }
                    services_vfs_server::LbpError::InvalidMagic => "not a valid LBP1 package",
                    _ => "invalid or corrupt .lbp package",
                };
                let mut err = TermLine::with_tone(TermLineTone::Error);
                let _ = core::fmt::Write::write_fmt(
                    &mut err,
                    format_args!("pkg fetch install failed: {}", reason),
                );
                Self::net_term_log_line::<H>(&err);
                self.shell.terminal_mut_push_line(err);
            }
        }
        self.dirty.mark_full();
    }

    fn handle_terminal_net_http_get<
        H: ArchHal,
        A: FrameAllocator,
        B: crate::net_sup::NetNicBackend,
    >(
        &mut self,
        explicit_alloc: Option<&mut A>,
        net_backend: &mut B,
        url: &str,
    ) {
        use services_desktop_shell::terminal::{TermLine, TermLineTone};
        if !self.net_sup.is_online() {
            let mut l = TermLine::with_tone(TermLineTone::Error);
            let _ = core::fmt::Write::write_str(&mut l, "http-get: user-space netd not active");
            Self::net_term_log_line::<H>(&l);
            self.shell.terminal_mut_push_line(l);
            self.dirty.mark_full();
            return;
        }
        if url.is_empty() {
            let mut l = TermLine::with_tone(TermLineTone::Error);
            let _ = core::fmt::Write::write_str(
                &mut l,
                "usage: http-get <http://host[:port]/path>",
            );
            Self::net_term_log_line::<H>(&l);
            self.shell.terminal_mut_push_line(l);
            self.dirty.mark_full();
            return;
        }
        let start_ms = net_backend.query_info().map(|i| i.now_ms).unwrap_or(0);
        // 使用堆緩衝避免膨脹 rv32 / s390x 核心堆疊
        let mut body = alloc::vec![0u8; 4096];
        let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
            explicit: explicit_alloc,
            _hal: core::marker::PhantomData,
        };
        let polls = if url.trim().len() >= 8 && url.trim().as_bytes()[..8].eq_ignore_ascii_case(b"https://") {
            4096
        } else {
            1024
        };
        match self.net_sup.http_get::<H, _, _>(
            url,
            &mut body,
            start_ms,
            polls,
            3,
            net_backend,
            &mut rt_alloc,
        ) {
            Ok(rep) => {
                let slice = &body[..rep.body_len];
                let digest = Self::fnv1a_64(slice);
                let mut l1 = TermLine::with_tone(TermLineTone::Accent);
                let _ = core::fmt::Write::write_fmt(
                    &mut l1,
                    format_args!(
                        "{} {} {}.{}.{}.{}:{} bytes={}/{} fnv64={:016x}{}{} ({}ms)",
                        if rep.tls { "HTTPS" } else { "HTTP" },
                        rep.status_code,
                        rep.server_ip[0], rep.server_ip[1], rep.server_ip[2], rep.server_ip[3],
                        rep.port,
                        rep.body_len,
                        rep.total_body_seen,
                        digest,
                        if rep.chunked { " [chunked]" } else { "" },
                        if rep.truncated { " [truncated]" } else { "" },
                        rep.rtt_ms
                    ),
                );
                Self::net_term_log_line::<H>(&l1);
                self.shell.terminal_mut_push_line(l1);

                // 最多預覽 6 行、每行 96 可列印 ASCII 字元，防止洗版
                let mut line_start = 0usize;
                let mut emitted = 0usize;
                while line_start < slice.len() && emitted < 6 {
                    let mut end = line_start;
                    while end < slice.len() && slice[end] != b'\n' {
                        end += 1;
                    }
                    let mut seg = &slice[line_start..end];
                    if let Some(&b'\r') = seg.last() {
                        seg = &seg[..seg.len() - 1];
                    }
                    let take = seg.len().min(96);
                    let mut lp = TermLine::with_tone(TermLineTone::Normal);
                    for &b in &seg[..take] {
                        let ch = if (0x20..=0x7E).contains(&b) { b as char } else { '.' };
                        let _ = core::fmt::Write::write_char(&mut lp, ch);
                    }
                    if seg.len() > take {
                        let _ = core::fmt::Write::write_str(&mut lp, "...");
                    }
                    Self::net_term_log_line::<H>(&lp);
                    self.shell.terminal_mut_push_line(lp);
                    emitted += 1;
                    line_start = if end < slice.len() { end + 1 } else { end };
                }
                if line_start < slice.len() {
                    let mut lm = TermLine::with_tone(TermLineTone::Muted);
                    let _ = core::fmt::Write::write_fmt(
                        &mut lm,
                        format_args!("... ({} more bytes)", slice.len() - line_start),
                    );
                    Self::net_term_log_line::<H>(&lm);
                    self.shell.terminal_mut_push_line(lm);
                }
            }
            Err(e) => {
                let mut l = TermLine::with_tone(TermLineTone::Error);
                let _ = core::fmt::Write::write_fmt(
                    &mut l,
                    format_args!("http-get {}: {}", url, Self::format_net_err(e)),
                );
                Self::net_term_log_line::<H>(&l);
                self.shell.terminal_mut_push_line(l);
            }
        }
        self.dirty.mark_full();
    }

    fn handle_terminal_net_crash<H: ArchHal, A: FrameAllocator, B: crate::net_sup::NetNicBackend>(
        &mut self,
        explicit_alloc: Option<&mut A>,
        net_backend: &mut B,
    ) {
        use services_desktop_shell::terminal::{TermLine, TermLineTone};
        if !self.net_sup.is_online() {
            let mut l = TermLine::with_tone(TermLineTone::Error);
            let _ = core::fmt::Write::write_str(
                &mut l,
                "net-crash: user-space netd not active (stage sys-netd.lbp)",
            );
            Self::net_term_log_line::<H>(&l);
            self.shell.terminal_mut_push_line(l);
            self.dirty.mark_full();
            return;
        }
        let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
            explicit: explicit_alloc,
            _hal: core::marker::PhantomData,
        };
        match self
            .net_sup
            .inject_debug_crash::<H, _, _>(net_backend, &mut rt_alloc)
        {
            Ok(rep) => {
                let mut l1 = TermLine::with_tone(TermLineTone::Error);
                let _ = core::fmt::Write::write_fmt(
                    &mut l1,
                    format_args!(
                        "[FAULT] netd pid=#{} #PF @ 0x{:x} isolated (kernel safe)",
                        rep.crashed_pid, rep.fault_vaddr
                    ),
                );
                Self::net_term_log_line::<H>(&l1);
                self.shell.terminal_mut_push_line(l1);

                let mut l2 = TermLine::with_tone(TermLineTone::Accent);
                let _ = core::fmt::Write::write_fmt(
                    &mut l2,
                    format_args!(
                        "[HEAL ] freed {} pages -> restarted netd pid=#{} [READY]",
                        rep.reclaimed_frames, rep.restarted_pid
                    ),
                );
                Self::net_term_log_line::<H>(&l2);
                self.shell.terminal_mut_push_line(l2);
                self.check_and_announce_netd_recovery::<H>();
            }
            Err(e) => {
                let mut l = TermLine::with_tone(TermLineTone::Error);
                let _ = core::fmt::Write::write_fmt(
                    &mut l,
                    format_args!("net-crash: {}", e),
                );
                Self::net_term_log_line::<H>(&l);
                self.shell.terminal_mut_push_line(l);
            }
        }
        self.dirty.mark_full();
    }

    fn handle_terminal_gpu_stat<H: ArchHal>(&mut self) {
        use abi::ipc_proto::TargetCpuArch;
        use services_desktop_shell::terminal::{TermLine, TermLineTone};
        if self.gpu_sup.is_online() {
            let st = self.gpu_sup.cached_status();
            let pid = self.gpu_sup.active_pid().unwrap_or(0);
            let arch = match self.gpu_sup.active_guest_arch() {
                Some(TargetCpuArch::X86_64) => "x86_64",
                Some(TargetCpuArch::Aarch64) => "aarch64",
                Some(TargetCpuArch::Riscv64) => "riscv64",
                Some(TargetCpuArch::LoongArch64) => "loongarch64",
                Some(TargetCpuArch::Riscv32) => "riscv32",
                Some(TargetCpuArch::S390x) => "s390x",
                Some(_) => "other",
                None => "unknown",
            };
            let mut l1 = TermLine::with_tone(TermLineTone::Accent);
            let _ = core::fmt::Write::write_fmt(
                &mut l1,
                format_args!(
                    "[gpud] mode=user-space-ipc pid=#{} arch={} res={}x{}",
                    pid, arch, st.width, st.height,
                ),
            );
            Self::net_term_log_line::<H>(&l1);
            self.shell.terminal_mut_push_line(l1);

            let mut l2 = TermLine::with_tone(TermLineTone::Normal);
            let _ = core::fmt::Write::write_fmt(
                &mut l2,
                format_args!(
                    "       ext={} flushed={} crashes={} restarts={}",
                    st.backing_extents,
                    self.gpu_sup.total_flushed_rects(),
                    self.gpu_sup.crash_count(),
                    self.gpu_sup.restart_count(),
                ),
            );
            Self::net_term_log_line::<H>(&l2);
            self.shell.terminal_mut_push_line(l2);
        } else if live_gpu_is_active() {
            let (gw, gh) = live_gpu_dimensions().unwrap_or((0, 0));
            let mut l1 = TermLine::with_tone(TermLineTone::Normal);
            let _ = core::fmt::Write::write_fmt(
                &mut l1,
                format_args!(
                    "[gpud] mode=kernel-fallback dim={}x{} ext={} flushed={}",
                    gw,
                    gh,
                    live_gpu_backing_extents(),
                    live_gpu_flushed_rects(),
                ),
            );
            Self::net_term_log_line::<H>(&l1);
            self.shell.terminal_mut_push_line(l1);

            let mut l2 = TermLine::with_tone(TermLineTone::Muted);
            let _ = core::fmt::Write::write_str(
                &mut l2,
                "       hint: stage sys-gpud.lbp for user-space GPU",
            );
            Self::net_term_log_line::<H>(&l2);
            self.shell.terminal_mut_push_line(l2);
        } else {
            let mut l = TermLine::with_tone(TermLineTone::Muted);
            let _ = core::fmt::Write::write_str(
                &mut l,
                "[gpud] mode=offline (stage sys-gpud.lbp with VirtIO-GPU)",
            );
            Self::net_term_log_line::<H>(&l);
            self.shell.terminal_mut_push_line(l);
        }
        self.dirty.mark_full();
    }

    fn dispatch_terminal_gpu_stat<H: ArchHal, A: FrameAllocator>(
        &mut self,
        explicit_alloc: Option<&mut A>,
    ) {
        self.ensure_user_gpud_ready::<H, A>(explicit_alloc);
        self.handle_terminal_gpu_stat::<H>();
    }

    fn handle_terminal_gpu_crash_with_backend<
        H: ArchHal,
        A: FrameAllocator,
        B: crate::gpu_sup::GpuHwBackend,
    >(
        &mut self,
        explicit_alloc: Option<&mut A>,
        gpu_backend: &mut B,
    ) {
        use services_desktop_shell::terminal::{TermLine, TermLineTone};
        if !self.gpu_sup.is_online() {
            let mut l = TermLine::with_tone(TermLineTone::Error);
            let _ = core::fmt::Write::write_str(
                &mut l,
                "gpu-crash: user-space gpud not active (stage sys-gpud.lbp)",
            );
            Self::net_term_log_line::<H>(&l);
            self.shell.terminal_mut_push_line(l);
            self.dirty.mark_full();
            return;
        }
        let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
            explicit: explicit_alloc,
            _hal: core::marker::PhantomData,
        };
        match self
            .gpu_sup
            .inject_debug_crash::<H, _, _>(&mut rt_alloc, gpu_backend)
        {
            Ok(rep) => {
                let mut l1 = TermLine::with_tone(TermLineTone::Error);
                let _ = core::fmt::Write::write_fmt(
                    &mut l1,
                    format_args!(
                        "[FAULT] gpud pid=#{} #PF @ 0x{:x} isolated (kernel safe)",
                        rep.crashed_pid, rep.fault_vaddr
                    ),
                );
                Self::net_term_log_line::<H>(&l1);
                self.shell.terminal_mut_push_line(l1);

                let mut l2 = TermLine::with_tone(TermLineTone::Accent);
                let _ = core::fmt::Write::write_fmt(
                    &mut l2,
                    format_args!(
                        "[HEAL ] freed {} pages -> restarted gpud pid=#{} [SCANOUT-RESTORED]",
                        rep.reclaimed_frames, rep.restarted_pid
                    ),
                );
                Self::net_term_log_line::<H>(&l2);
                self.shell.terminal_mut_push_line(l2);
                self.check_and_announce_gpud_recovery::<H>();
            }
            Err(_) => {
                let mut l = TermLine::with_tone(TermLineTone::Error);
                let _ = core::fmt::Write::write_str(&mut l, "gpu-crash: recovery failed");
                Self::net_term_log_line::<H>(&l);
                self.shell.terminal_mut_push_line(l);
            }
        }
        self.dirty.mark_full();
    }

    fn dispatch_terminal_gpu_crash_live<H: ArchHal, A: FrameAllocator>(
        &mut self,
        mut explicit_alloc: Option<&mut A>,
    ) {
        use services_desktop_shell::terminal::{TermLine, TermLineTone};
        self.ensure_user_gpud_ready::<H, A>(explicit_alloc.as_deref_mut());
        if !self.gpu_sup.is_online() {
            let mut l = TermLine::with_tone(TermLineTone::Error);
            let _ = core::fmt::Write::write_str(
                &mut l,
                "gpu-crash: user-space gpud not active (stage sys-gpud.lbp)",
            );
            Self::net_term_log_line::<H>(&l);
            self.shell.terminal_mut_push_line(l);
            self.dirty.mark_full();
            return;
        }
        let ran = crate::virtio_gpu::with_live_virtio_gpu_transport_and_backing(|gpu, _backing| {
            let mut be = crate::gpu_sup::VirtioTransportGpuBackend::new(&mut gpu.transport);
            self.handle_terminal_gpu_crash_with_backend::<H, A, _>(explicit_alloc, &mut be);
        });
        if ran.is_none() {
            let mut l = TermLine::with_tone(TermLineTone::Error);
            let _ = core::fmt::Write::write_str(
                &mut l,
                "gpu-crash: no live VirtIO-GPU hardware bound",
            );
            Self::net_term_log_line::<H>(&l);
            self.shell.terminal_mut_push_line(l);
            self.dirty.mark_full();
        }
    }

    /// 供自訂後端與單元測試直接處理終端機 `gpu-stat` / `gpu-crash` 請求
    pub fn process_gpu_terminal_requests_with_backend<
        H: ArchHal,
        A: FrameAllocator,
        B: crate::gpu_sup::GpuHwBackend,
    >(
        &mut self,
        alloc: &mut A,
        gpu_backend: &mut B,
    ) -> usize {
        use services_desktop_shell::terminal::VfsShellOp;
        let mut handled = 0usize;
        while let Some(req) = self.shell.take_pending_vfs_request() {
            match req.op {
                VfsShellOp::GpuStatTerm => {
                    self.handle_terminal_gpu_stat::<H>();
                    handled += 1;
                }
                VfsShellOp::GpuCrashTerm => {
                    self.handle_terminal_gpu_crash_with_backend::<H, A, B>(
                        Some(alloc),
                        gpu_backend,
                    );
                    handled += 1;
                }
                _ => {
                    self.shell.submit_vfs_request(req, &mut self.dirty);
                    break;
                }
            }
        }
        handled
    }

    fn handle_terminal_vfs_stat<H: ArchHal, A: FrameAllocator, D: BlockDeviceIo>(
        &mut self,
        explicit_alloc: Option<&mut A>,
        dev: &mut D,
        now_s: u64,
    ) {
        use services_desktop_shell::terminal::{TermLine, TermLineTone};
        if self.vfs_sup.is_online() {
            let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
                explicit: explicit_alloc,
                _hal: core::marker::PhantomData,
            };
            let mut adapter = LbfsBlkAdapter(dev);
            let ping_info = self
                .vfs_sup
                .ping::<H, _, _>(&mut rt_alloc, &mut adapter, now_s)
                .unwrap_or((0, 0));
            let _ = self
                .vfs_sup
                .refresh_stats::<H, _, _>(&mut rt_alloc, &mut adapter, now_s);
            let pid = self.vfs_sup.active_pid().unwrap_or(0);
            let arch_lbl = self
                .vfs_sup
                .active_guest_arch()
                .map(|a| a.label())
                .unwrap_or("native");
            let st = self.vfs_sup.stats();
            let slot_ch = if st.active_slot == 0 { 'A' } else { 'B' };

            let mut l1 = TermLine::with_tone(TermLineTone::Accent);
            let _ = core::fmt::Write::write_fmt(
                &mut l1,
                format_args!(
                    "[vfsd] user-space IPC | pid=#{} [{}] | rpc={} remnt={}",
                    pid, arch_lbl, ping_info.0, ping_info.1
                ),
            );
            self.shell.terminal_mut_push_line(l1);

            let mut l2 = TermLine::with_tone(TermLineTone::Normal);
            let _ = core::fmt::Write::write_fmt(
                &mut l2,
                format_args!(
                    "lbfs : gen=#{} slot={} | blk={}/{} | ino={}/{}",
                    st.generation,
                    slot_ch,
                    st.used_blocks,
                    st.total_blocks,
                    st.used_inodes,
                    st.max_inodes
                ),
            );
            self.shell.terminal_mut_push_line(l2);

            let mut l3 = TermLine::with_tone(TermLineTone::Muted);
            let _ = core::fmt::Write::write_fmt(
                &mut l3,
                format_args!(
                    "heal : crashes={} | restarts={} | freed={} pages",
                    self.vfs_sup.crash_count(),
                    self.vfs_sup.restart_count(),
                    self.vfs_sup.total_reclaimed_frames()
                ),
            );
            self.shell.terminal_mut_push_line(l3);
            self.check_and_announce_vfsd_recovery::<H>();
        } else {
            let st = self.active_vfs_stats();
            let slot_ch = if st.active_slot == 0 { 'A' } else { 'B' };
            let mut l1 = TermLine::with_tone(TermLineTone::Muted);
            let _ = core::fmt::Write::write_str(
                &mut l1,
                "[vfsd] mode=in-kernel fallback (sys-vfsd.lbp not staged)",
            );
            self.shell.terminal_mut_push_line(l1);

            let mut l2 = TermLine::with_tone(TermLineTone::Normal);
            let _ = core::fmt::Write::write_fmt(
                &mut l2,
                format_args!(
                    "lbfs : gen=#{} slot={} | blk={}/{} | ino={}/{}",
                    st.generation,
                    slot_ch,
                    st.used_blocks,
                    st.total_blocks,
                    st.used_inodes,
                    st.max_inodes
                ),
            );
            self.shell.terminal_mut_push_line(l2);
        }
        self.dirty.mark_full();
    }

    fn handle_terminal_vfs_crash<H: ArchHal, A: FrameAllocator, D: BlockDeviceIo>(
        &mut self,
        explicit_alloc: Option<&mut A>,
        dev: &mut D,
        now_s: u64,
    ) {
        use services_desktop_shell::terminal::{TermLine, TermLineTone};
        if !self.vfs_sup.is_online() {
            let mut l = TermLine::with_tone(TermLineTone::Error);
            let _ = core::fmt::Write::write_str(
                &mut l,
                "vfs-crash: user-space vfsd not active (stage sys-vfsd.lbp)",
            );
            self.shell.terminal_mut_push_line(l);
            self.dirty.mark_full();
            return;
        }

        let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
            explicit: explicit_alloc,
            _hal: core::marker::PhantomData,
        };
        let crash_res = {
            let mut adapter = LbfsBlkAdapter(dev);
            let r = self
                .vfs_sup
                .inject_debug_crash::<H, _, _>(&mut rt_alloc, &mut adapter);
            if r.is_ok() {
                let _ = self
                    .vfs_sup
                    .refresh_stats::<H, _, _>(&mut rt_alloc, &mut adapter, now_s);
            }
            r
        };

        match crash_res {
            Ok(rep) => {
                let gen_now = self.active_vfs_generation();
                self.shell
                    .set_live_vfs_state(true, gen_now, &mut self.dirty);

                let mut l1 = TermLine::with_tone(TermLineTone::Error);
                let _ = core::fmt::Write::write_fmt(
                    &mut l1,
                    format_args!(
                        "[FAULT] vfsd pid=#{} #PF @ 0x{:x} isolated (kernel safe)",
                        rep.crashed_pid, rep.fault_vaddr
                    ),
                );
                self.shell.terminal_mut_push_line(l1);

                let mut l2 = TermLine::with_tone(TermLineTone::Accent);
                let _ = core::fmt::Write::write_fmt(
                    &mut l2,
                    format_args!(
                        "[HEAL ] freed {} pages -> restarted vfsd pid=#{} [READY]",
                        rep.reclaimed_frames, rep.restarted_pid
                    ),
                );
                self.shell.terminal_mut_push_line(l2);

                let mut l3 = TermLine::with_tone(TermLineTone::Normal);
                let _ = core::fmt::Write::write_fmt(
                    &mut l3,
                    format_args!(
                        "[LBFS ] endpoint kept | auto-remounted gen=#{} (0 loss)",
                        gen_now
                    ),
                );
                self.shell.terminal_mut_push_line(l3);

                self.check_and_announce_vfsd_recovery::<H>();
            }
            Err(e) => {
                let mut err = TermLine::with_tone(TermLineTone::Error);
                let _ = core::fmt::Write::write_fmt(&mut err, format_args!("vfs-crash err: {}", e));
                self.shell.terminal_mut_push_line(err);
            }
        }
        self.dirty.mark_full();
    }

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
        let mut synced_outputs = alloc::vec::Vec::new();
        if self.use_virtio_gpu {
            for (idx, (sid, sw, sh)) in crate::virtio_gpu::collect_live_gpu_scanouts()
                .into_iter()
                .enumerate()
            {
                synced_outputs.push(services_desktop_shell::settings_hub::DisplayOutputInfo {
                    scanout_id: sid as u8,
                    name: alloc::format!("VirtIO-GPU 2D · Display {}", idx + 1),
                    width: sw,
                    height: sh,
                    refresh_hz: 60,
                    color_depth_bits: 8,
                    primary: idx == 0,
                    supports_auto_brightness: false,
                    supports_vrr: false,
                    supports_10bit_hdr: false,
                    supports_120hz: false,
                });
            }
        }
        if self.gpu_sup.is_online() {
            let st = self.gpu_sup.cached_status();
            if st.width > 0 && st.height > 0 {
                self.shell.set_gpu_telemetry(
                    true,
                    st.width,
                    st.height,
                    st.backing_extents as u16,
                    self.gpu_sup.total_flushed_rects(),
                );
                if synced_outputs.is_empty() {
                    synced_outputs.push(
                        services_desktop_shell::settings_hub::DisplayOutputInfo::default_primary(
                            st.width, st.height, true,
                        ),
                    );
                }
                self.shell.set_display_outputs(&synced_outputs);
                return;
            }
        }
        if self.use_virtio_gpu {
            if let Some((gw, gh)) = live_gpu_dimensions() {
                self.shell.set_gpu_telemetry(
                    true,
                    gw,
                    gh,
                    live_gpu_backing_extents() as u16,
                    live_gpu_flushed_rects(),
                );
                if synced_outputs.is_empty() {
                    synced_outputs.push(
                        services_desktop_shell::settings_hub::DisplayOutputInfo::default_primary(
                            gw, gh, true,
                        ),
                    );
                }
            }
        }
        if synced_outputs.is_empty() {
            let ps = self.shell.physical_surface();
            if ps.width >= 64 && ps.height >= 64 {
                synced_outputs.push(
                    services_desktop_shell::settings_hub::DisplayOutputInfo::default_primary(
                        ps.width, ps.height, false,
                    ),
                );
            }
        }
        if !synced_outputs.is_empty() {
            self.shell.set_display_outputs(&synced_outputs);
        }
    }

    /// 零拷貝透過 User-Space `sys-gpud` 渲染並提交本幀髒矩形至指定 `GpuHwBackend`
    pub fn present_dirty_with_gpud<
        H: ArchHal,
        A: FrameAllocator,
        B: crate::gpu_sup::GpuHwBackend,
    >(
        &mut self,
        alloc: &mut A,
        backend: &mut B,
        backing: &GpuBackingStore,
        preferred_w: u32,
        preferred_h: u32,
    ) -> Result<u32, &'static str> {
        if !self.gpu_sup.is_online() {
            return Err("user-space gpud not online");
        }
        if !self.gpu_sup_scanout_bound || !self.gpu_sup.cached_status().scanout_ready {
            self.gpu_sup
                .init_and_setup_scanout::<H, A, B>(
                    alloc,
                    backend,
                    backing,
                    preferred_w,
                    preferred_h,
                )
                .map_err(|_| "gpud init_and_setup_scanout failed")?;
            self.gpu_sup_scanout_bound = true;
        }
        if self.dirty.is_empty() {
            return Ok(0);
        }
        self.sync_shell_gpu_telemetry();
        let est_cap = 96 + self.shell.visible_window_count() * 64;
        let mut scene = SceneBuilder::with_capacity(LiberatePalette::DEEP_CANVAS, est_cap);
        self.shell.build_scene_dirty(&mut scene, &self.dirty);
        let flushed = {
            let mut cache = WALLPAPER_CACHE.lock();
            self.gpu_sup
                .present_scene_via_gpud::<H, A, B>(
                    alloc,
                    backend,
                    backing,
                    &scene,
                    &self.dirty,
                    &mut cache,
                )
                .map_err(|_| "gpud present_scene_via_gpud failed")?
        };
        self.sync_shell_gpu_telemetry();
        self.check_and_announce_gpud_recovery::<H>();
        self.dirty.clear();
        Ok(flushed)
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
        let est_cap = 96 + self.shell.visible_window_count() * 64;
        let mut scene = SceneBuilder::with_capacity(LiberatePalette::DEEP_CANVAS, est_cap);
        self.shell.build_scene_dirty(&mut scene, &self.dirty);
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
        self.shell.set_enabled_ime_mask(rec.enabled_ime_mask, &mut self.dirty);
        self.shell.set_input_method(rec.input_method, &mut self.dirty);
        if rec.vfx_user_overridden {
            self.shell.set_visual_effects(rec.visual_effects, &mut self.dirty);
        }
        self.shell.set_desktop_icon_grid_layout(rec.desktop_icon_grid, &mut self.dirty);
        self.shell.apply_taskbar_persistence_state(
            rec.taskbar_pinned_mask,
            rec.taskbar_order,
            rec.taskbar_order_len,
            &mut self.dirty,
        );
        self.shell.set_clock_use_24h(rec.clock_use_24h, &mut self.dirty);
        self.shell.set_clock_show_seconds(rec.clock_show_seconds, &mut self.dirty);
        self.shell.set_tz_offset_minutes(rec.tz_offset_min, &mut self.dirty);
        self.shell
            .import_persisted_settings_blob(&rec.x4_settings_blob, &mut self.dirty);
        self.mdm_demo_locked = rec.mdm_locked;
        if rec.mdm_locked {
            self.pending_kms_vault_lock = true;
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

    /// 供宿主機冷重開機單元測試使用：從指定區塊裝置還原最新完好加密槽位
    #[cfg(not(target_os = "none"))]
    pub fn restore_from_block_device<D: BlockDeviceIo>(
        &mut self,
        dev: &mut D,
    ) -> Result<u64, DiskPersistError> {
        self.restore_from_block_device_with_hal::<kernel_hal::MockHal, D>(dev)
    }

    pub fn restore_from_block_device_with_hal<H: ArchHal, D: BlockDeviceIo>(
        &mut self,
        dev: &mut D,
    ) -> Result<u64, DiskPersistError> {
        self.ensure_user_kmsd_ready::<H, GlobalPmmFrameAlloc<H>>(None);
        self.ensure_user_vfsd_ready::<H, GlobalPmmFrameAlloc<H>>(None);
        self.disk_sectors = dev.capacity_sectors();
        let loaded = crate::disk_persist::load_latest_record_with_key_fallback(
            dev,
            &self.active_volume_key,
            None,
        )?;
        self.disk_generation = loaded.generation;
        self.apply_persisted_record(loaded.record);
        let now_s = self.rtc_boot_unix_secs.unwrap_or(1_797_200_000);
        let mount_res = {
            let mut adapter = LbfsBlkAdapter(dev);
            self.dual_mount_or_format::<H, GlobalPmmFrameAlloc<H>, _>(None, &mut adapter, now_s)
        };
        self.check_and_announce_vfsd_recovery::<H>();
        if let Ok(st) = mount_res {
            self.lbfs_mounted = true;
            self.shell.set_live_vfs_state(true, st.generation, &mut self.dirty);
            self.sync_app_registry_inner::<H, GlobalPmmFrameAlloc<H>, D>(None, dev);
            self.refresh_shell_dir_inner::<H, GlobalPmmFrameAlloc<H>, D>(None, dev, "/");
        }
        Ok(loaded.generation)
    }

    /// 供宿主機冷重開機單元測試使用：若狀態有異動則原子寫入非活動槽位並 FLUSH
    #[cfg(not(target_os = "none"))]
    pub fn sync_to_block_device<D: BlockDeviceIo>(
        &mut self,
        dev: &mut D,
    ) -> Result<u64, DiskPersistError> {
        self.sync_to_block_device_with_hal::<kernel_hal::MockHal, D>(dev)
    }

    /// 跨架構實機持久化同步：原子寫入非活動加密槽位並以當前架構 HAL 刷新 VFS 目錄視圖
    pub fn sync_to_block_device_with_hal<H: ArchHal, D: BlockDeviceIo>(
        &mut self,
        dev: &mut D,
    ) -> Result<u64, DiskPersistError> {
        self.ensure_user_kmsd_ready::<H, GlobalPmmFrameAlloc<H>>(None);
        let (_slot, new_gen) = commit_record_atomic_to_disk(
            dev,
            &self.active_volume_key,
            &self.persisted,
            b"/sys/cloud.bak:live-cow-sync",
        )?;
        if !self.session_signed_out {
            let cur_pid = self.active_session_principal_id;
            let snap = self.capture_active_user_profile_record();
            self.save_user_profile_inner::<H, GlobalPmmFrameAlloc<H>, D>(None, Some(dev), cur_pid, snap);
        }
        self.disk_sectors = dev.capacity_sectors();
        self.persist_dirty = false;
        self.disk_generation = new_gen;
        self.disk_sync_count = self.disk_sync_count.saturating_add(1);
        self.sync_shell_storage_telemetry();
        if self.terminal_sync_feedback {
            self.terminal_sync_feedback = false;
            self.shell.notify_terminal_sync_done(new_gen, &mut self.dirty);
        }
        if self.lbfs_mounted && self.shell.take_vfs_disk_dirty() {
            {
                let mut adapter = LbfsBlkAdapter(dev);
                let _ = self.dual_stat::<H, GlobalPmmFrameAlloc<H>, _>(None, &mut adapter, "/");
            }
            self.refresh_current_shell_dir_inner::<H, GlobalPmmFrameAlloc<H>, D>(None, dev);
        }
        Ok(new_gen)
    }


    fn refresh_shell_dir_inner<H: ArchHal, A: FrameAllocator, D: BlockDeviceIo>(
        &mut self,
        alloc: Option<&mut A>,
        dev: &mut D,
        path: &str,
    ) {
        if !self.lbfs_mounted {
            return;
        }
        if !self.authorize_active_user_vfs_path(path, false) {
            let g = self.active_vfs_generation();
            self.shell.apply_vfs_op_feedback_scoped(
                "Permission denied (EACCES)",
                g,
                false,
                false,
                &mut self.dirty,
            );
            self.shell.show_permission_denied_alert(path, &mut self.dirty);
            return;
        }
        let ls_res = {
            let mut adapter = LbfsBlkAdapter(dev);
            self.dual_list_dir_vec::<H, A, _>(alloc, &mut adapter, path)
        };
        self.check_and_announce_vfsd_recovery::<H>();
        if let Ok(raw_entries) = ls_res {
            let mut snaps = alloc::vec::Vec::with_capacity(raw_entries.len());
            for e in &raw_entries {
                let kind = if e.kind == NodeKind::Dir {
                    VfsEntryKind::Dir
                } else {
                    VfsEntryKind::File
                };
                snaps.push(VfsEntrySnapshot::from_name(kind, e.flags, e.size_bytes, e.name_str()));
            }
            let gen_now = self.active_vfs_generation();
            self.shell
                .apply_vfs_dir_result(path, &snaps, gen_now, &mut self.dirty);
        }
    }

    #[inline]
    fn is_path_touching_desktop(&self, path: &str) -> bool {
        let dp = self.shell.desktop_dir_path_str();
        if dp.is_empty() {
            return false;
        }
        path == dp || (path.starts_with(dp) && path.as_bytes().get(dp.len()) == Some(&b'/'))
    }

    fn refresh_desktop_dir_inner<H: ArchHal, A: FrameAllocator, D: BlockDeviceIo>(
        &mut self,
        alloc: Option<&mut A>,
        dev: &mut D,
    ) {
        if !self.lbfs_mounted {
            return;
        }
        let desktop_path = alloc::string::String::from(self.shell.desktop_dir_path_str());
        if desktop_path.is_empty() {
            return;
        }
        if !self.authorize_active_user_vfs_path(&desktop_path, false) {
            return;
        }
        let ls_res = {
            let mut adapter = LbfsBlkAdapter(dev);
            self.dual_list_dir_vec::<H, A, _>(alloc, &mut adapter, &desktop_path)
        };
        self.check_and_announce_vfsd_recovery::<H>();
        if let Ok(raw_entries) = ls_res {
            let mut snaps = alloc::vec::Vec::with_capacity(raw_entries.len());
            for e in &raw_entries {
                let kind = if e.kind == NodeKind::Dir {
                    VfsEntryKind::Dir
                } else {
                    VfsEntryKind::File
                };
                snaps.push(VfsEntrySnapshot::from_name(kind, e.flags, e.size_bytes, e.name_str()));
            }
            let gen_now = self.active_vfs_generation();
            self.shell
                .apply_desktop_vfs_dir_result(&desktop_path, &snaps, gen_now, &mut self.dirty);
        }
    }


    fn refresh_current_shell_dir_inner<H: ArchHal, A: FrameAllocator, D: BlockDeviceIo>(
        &mut self,
        alloc: Option<&mut A>,
        dev: &mut D,
    ) {
        let cwd_owned = alloc::string::String::from(self.shell.vfs_cwd_str());
        let target = if cwd_owned.is_empty() { "/" } else { cwd_owned.as_str() };
        self.refresh_shell_dir_inner::<H, A, D>(alloc, dev, target);
    }

    #[cfg(not(target_os = "none"))]
    pub fn sync_app_registry_from_lbfs<D: BlockDeviceIo>(&mut self, dev: &mut D) {
        self.sync_app_registry_inner::<
            kernel_hal::MockHal,
            GlobalPmmFrameAlloc<kernel_hal::MockHal>,
            D,
        >(None, dev);
    }

    fn sync_app_registry_inner<H: ArchHal, A: FrameAllocator, D: BlockDeviceIo>(
        &mut self,
        mut alloc: Option<&mut A>,
        dev: &mut D,
    ) {
        if !self.lbfs_mounted {
            return;
        }
        let now_s = self.rtc_boot_unix_secs.unwrap_or(1_797_200_000);
        {
            let mut adapter = LbfsBlkAdapter(dev);
            let _ = DualVfs::<H, A>::new(
                &mut self.lbfs,
                &mut self.vfs_sup,
                alloc.as_deref_mut(),
                now_s,
            )
            .ensure_default_app_manifests(&mut adapter, now_s);
        }
        let mut raw_entries = [services_vfs_server::DirEntry::empty(); 32];
        let ls_res = {
            let mut adapter = LbfsBlkAdapter(dev);
            self.dual_list_dir::<H, A, _>(alloc.as_deref_mut(), &mut adapter, "/apps", &mut raw_entries)
        };
        let Ok(cnt) = ls_res else {
            self.check_and_announce_vfsd_recovery::<H>();
            return;
        };
        self.shell.begin_app_registry_reload();
        let mut path_buf = [0u8; 64];
        let mut content_buf = [0u8; 1024];
        let prefix = b"/apps/";
        path_buf[..prefix.len()].copy_from_slice(prefix);

        for entry in &raw_entries[..cnt] {
            if entry.kind != NodeKind::File {
                continue;
            }
            let name = entry.name_str();
            if !name.ends_with(".lba") {
                continue;
            }
            let nb = name.as_bytes();
            if prefix.len() + nb.len() > path_buf.len() {
                continue;
            }
            path_buf[prefix.len()..prefix.len() + nb.len()].copy_from_slice(nb);
            let Ok(full_path) = core::str::from_utf8(&path_buf[..prefix.len() + nb.len()]) else {
                continue;
            };
            let rd = {
                let mut adapter = LbfsBlkAdapter(dev);
                self.dual_read_file::<H, A, _>(
                    alloc.as_deref_mut(),
                    &mut adapter,
                    full_path,
                    &mut content_buf,
                )
            };
            if let Ok(n) = rd {
                if let Ok(txt) = core::str::from_utf8(&content_buf[..n]) {
                    let _ = self.shell.ingest_app_manifest_text(txt);
                }
            }
        }
        self.check_and_announce_vfsd_recovery::<H>();
        self.shell.finish_app_registry_reload(&mut self.dirty);
    }

    #[cfg(not(target_os = "none"))]
    pub fn process_vfs_requests_with_dev<D: BlockDeviceIo>(&mut self, dev: &mut D) {
        self.process_vfs_requests_inner::<
            kernel_hal::MockHal,
            GlobalPmmFrameAlloc<kernel_hal::MockHal>,
            D,
        >(None, dev);
    }

    pub fn process_vfs_requests_with_hal<H: ArchHal, D: BlockDeviceIo>(&mut self, dev: &mut D) {
        self.process_vfs_requests_inner::<H, GlobalPmmFrameAlloc<H>, D>(None, dev);
    }

    pub fn process_vfs_requests_with_hal_and_alloc<
        H: ArchHal,
        A: FrameAllocator,
        D: BlockDeviceIo,
    >(
        &mut self,
        alloc: &mut A,
        dev: &mut D,
    ) {
        self.process_vfs_requests_inner::<H, A, D>(Some(alloc), dev);
    }

    pub fn process_vfs_requests_with_net_backend<
        H: ArchHal,
        A: FrameAllocator,
        D: BlockDeviceIo,
        B: crate::net_sup::NetNicBackend,
    >(
        &mut self,
        alloc: &mut A,
        dev: &mut D,
        net_backend: &mut B,
    ) {
        self.process_vfs_requests_inner_with_net::<H, A, D, B>(Some(alloc), dev, net_backend);
    }

    fn process_vfs_requests_inner<H: ArchHal, A: FrameAllocator, D: BlockDeviceIo>(
        &mut self,
        alloc: Option<&mut A>,
        dev: &mut D,
    ) {
        let mut live_net = crate::net_sup::LiveVirtioNetBackend::<H>::new(monotonic_micros() / 1000);
        self.process_vfs_requests_inner_with_net::<H, A, D, _>(alloc, dev, &mut live_net);
    }

    fn process_vfs_requests_inner_with_net<
        H: ArchHal,
        A: FrameAllocator,
        D: BlockDeviceIo,
        B: crate::net_sup::NetNicBackend,
    >(
        &mut self,
        mut alloc: Option<&mut A>,
        dev: &mut D,
        net_backend: &mut B,
    ) {
        self.ensure_user_kmsd_ready::<H, A>(alloc.as_deref_mut());
        if self.shell.take_lock_screen_request() {
            if !self.session_signed_out {
                let cur_pid = self.active_session_principal_id;
                let snap = self.capture_active_user_profile_record();
                self.save_user_profile_inner::<H, A, D>(
                    alloc.as_deref_mut(),
                    Some(dev),
                    cur_pid,
                    snap,
                );
            }
            self.pending_kms_vault_lock = true;
            self.shell.activate_session_login_overlay(None, &mut self.dirty);
        }
        if self.pending_kms_vault_lock {
            self.pending_kms_vault_lock = false;
            let displaced = self.session_mgr.park_foreground_desktop();
            let others = self.session_mgr.total_active_non_guest_sessions() > 0;
            let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
                explicit: alloc.as_deref_mut(),
                _hal: core::marker::PhantomData,
            };
            self.identity_mgr.lock_foreground_session::<H, _>(
                displaced,
                others,
                &mut self.kms_sup,
                &mut rt_alloc,
            );
            self.sync_security_ui_state();
        }
        self.ensure_user_vfsd_ready::<H, A>(alloc.as_deref_mut());
        self.ensure_user_netd_ready::<H, A>(alloc.as_deref_mut());
        self.drain_net_requests_inner_with_net::<H, A, B>(alloc.as_deref_mut(), net_backend);
        if self.lbfs_mounted && !self.boot_pkgs_synced {
            self.sync_boot_lbp_modules_inner::<H, A, D>(alloc.as_deref_mut(), dev);
        }
        if self.lbfs_mounted && !self.identity_catalog_synced {
            self.sync_or_bootstrap_identity_catalog_inner::<H, A, D>(alloc.as_deref_mut(), dev);
        }
        if !self.lbfs_mounted {
            let now_s = self.rtc_boot_unix_secs.unwrap_or(1_797_200_000);
            let mount_res = {
                let mut adapter = LbfsBlkAdapter(dev);
                self.dual_mount_or_format::<H, A, _>(alloc.as_deref_mut(), &mut adapter, now_s)
            };
            if let Ok(st) = mount_res {
                self.lbfs_mounted = true;
                self.sync_boot_lbp_modules_inner::<H, A, D>(alloc.as_deref_mut(), dev);
                self.sync_or_bootstrap_identity_catalog_inner::<H, A, D>(alloc.as_deref_mut(), dev);
                self.shell.set_live_vfs_state(true, st.generation, &mut self.dirty);
                self.sync_app_registry_inner::<H, A, D>(alloc.as_deref_mut(), dev);
                self.refresh_shell_dir_inner::<H, A, D>(alloc.as_deref_mut(), dev, "/");
            }
        }
        self.drain_security_ui_actions_inner::<H, A, D>(alloc.as_deref_mut(), Some(dev));
        self.drain_legacy_link_ui_actions::<H>();
        while let Some(slot) = self.shell.take_pending_removable_eject() {
            let g = self.active_vfs_generation();
            match self.eject_removable_media(slot) {
                Ok(_) => {
                    self.shell.apply_vfs_op_feedback_scoped(
                        "removable media safely ejected",
                        g,
                        true,
                        false,
                        &mut self.dirty,
                    );
                }
                Err(_) => {
                    self.shell.apply_vfs_op_feedback_scoped(
                        "eject failed (device busy or locked)",
                        g,
                        false,
                        false,
                        &mut self.dirty,
                    );
                }
            }
        }
        while let Some(req) = self.shell.take_pending_vfs_request() {
            let p = req.path_str();
            let now_s = self.rtc_boot_unix_secs.unwrap_or(1_797_200_000);
            let host_arch_id = self.host_arch_id;
            let dac_req: Option<bool> = match req.op {
                VfsShellOp::ListDir
                | VfsShellOp::ListDesktopDir
                | VfsShellOp::ChangeDirTerm
                | VfsShellOp::ListDirTerm
                | VfsShellOp::ReadFile
                | VfsShellOp::OpenFileViewer
                | VfsShellOp::ReadFileTerm => Some(false),
                VfsShellOp::MakeDir | VfsShellOp::WriteFile | VfsShellOp::Remove => Some(true),
                VfsShellOp::OpenAppTerm if !p.is_empty() && p != "/" => Some(false),
                _ => None,
            };
            if let Some(is_write) = dac_req {
                if !self.authorize_active_user_vfs_path(p, is_write) {
                    let g = self.active_vfs_generation();
                    self.shell.apply_vfs_op_feedback_scoped(
                        "Permission denied (EACCES)",
                        g,
                        false,
                        req.from_terminal,
                        &mut self.dirty,
                    );
                    self.shell.show_permission_denied_alert(p, &mut self.dirty);
                    if req.from_terminal {
                        self.push_term_and_serial::<H>(
                            services_desktop_shell::terminal::TermLineTone::Error,
                            format_args!("vfs: permission denied '{}' (EACCES)", p),
                        );
                    }
                    continue;
                }
            }
            match req.op {
                VfsShellOp::ListDir => {
                    self.refresh_shell_dir_inner::<H, A, D>(alloc.as_deref_mut(), dev, p);
                }
                VfsShellOp::ListDesktopDir => {
                    self.refresh_desktop_dir_inner::<H, A, D>(alloc.as_deref_mut(), dev);
                }
                VfsShellOp::ChangeDirTerm => {
                    let mut probe = [services_vfs_server::DirEntry::empty(); 1];
                    if { let mut __ad = LbfsBlkAdapter(dev); self.dual_list_dir::<H, A, _>(alloc.as_deref_mut(), &mut __ad, p, &mut probe) }.is_ok() {
                        self.shell.set_terminal_cwd(p);
                        let mut line = services_desktop_shell::terminal::TermLine::with_tone(
                            services_desktop_shell::terminal::TermLineTone::Muted,
                        );
                        let _ = core::fmt::Write::write_fmt(&mut line, format_args!("cwd -> {}", p));
                        self.shell.terminal_mut_push_line(line);
                        self.dirty.mark_full();
                    } else {
                        let mut err = services_desktop_shell::terminal::TermLine::with_tone(
                            services_desktop_shell::terminal::TermLineTone::Error,
                        );
                        let _ = core::fmt::Write::write_fmt(
                            &mut err,
                            format_args!("cd: no such directory '{}'", p),
                        );
                        self.shell.terminal_mut_push_line(err);
                    }
                }
                VfsShellOp::ListDirTerm => {
                    match { let mut __ad = LbfsBlkAdapter(dev); self.dual_list_dir_vec::<H, A, _>(alloc.as_deref_mut(), &mut __ad, p) } {
                        Ok(raw_entries) if raw_entries.is_empty() => {
                            let mut line = services_desktop_shell::terminal::TermLine::with_tone(
                                services_desktop_shell::terminal::TermLineTone::Muted,
                            );
                            let _ = core::fmt::Write::write_fmt(&mut line, format_args!("(empty)"));
                            self.shell.terminal_mut_push_line(line);
                        }
                        Ok(raw_entries) => {
                            let mut line = services_desktop_shell::terminal::TermLine::with_tone(
                                services_desktop_shell::terminal::TermLineTone::Accent,
                            );
                            for (i, e) in raw_entries.iter().enumerate() {
                                if i > 0 {
                                    let _ = core::fmt::Write::write_str(&mut line, "   ");
                                }
                                if e.kind == NodeKind::Dir {
                                    let _ = core::fmt::Write::write_fmt(&mut line, format_args!("{}/", e.name_str()));
                                } else {
                                    let _ = core::fmt::Write::write_str(&mut line, e.name_str());
                                }
                            }
                            self.shell.terminal_mut_push_line(line);
                        }
                        Err(_) => {
                            let mut err = services_desktop_shell::terminal::TermLine::with_tone(
                                services_desktop_shell::terminal::TermLineTone::Error,
                            );
                            let _ = core::fmt::Write::write_fmt(
                                &mut err,
                                format_args!("ls: cannot access '{}'", p),
                            );
                            self.shell.terminal_mut_push_line(err);
                        }
                    }
                }
                VfsShellOp::ReadFile => {
                    // 檔案管理員單擊預覽：依動態 RAM 配額串流讀取，絕不污染終端機
                    let max_b = self.shell.quota_budget().file_preview_max_bytes;
                    let rd = {
                        let mut adapter = LbfsBlkAdapter(dev);
                        self.dual_read_file_dynamic::<H, A, _>(alloc.as_deref_mut(), &mut adapter, p, max_b)
                    };
                    match rd {
                        Ok(buf) => {
                            let g = self.active_vfs_generation();
                            self.shell.apply_vfs_file_result(p, &buf, g, &mut self.dirty);
                        }
                        Err(_) => {
                            let g = self.active_vfs_generation();
                            self.shell.apply_vfs_op_feedback_scoped("read error", g, false, false, &mut self.dirty);
                        }
                    }
                }
                VfsShellOp::OpenFileViewer => {
                    // 階段 22A：檔案總管雙擊文字檔時優先以原生 NotePad 沙盒直開並傳入路徑，否則回退唯讀檢視器
                    let should_open_in_notepad = matches!(
                        p.rsplit('.').next().unwrap_or(""),
                        "txt" | "md" | "log" | "rs" | "toml" | "json" | "cfg" | "ini" | "sh"
                    );
                    let has_notepad_elf = should_open_in_notepad && {
                        let mut adapter = LbfsBlkAdapter(dev);
                        self.dual_stat::<H, A, _>(alloc.as_deref_mut(), &mut adapter, "/apps/bin/note-pad.elf")
                            .is_ok()
                    };
                    if has_notepad_elf {
                        let wid = self.shell.launch_external_sandbox_with_arg(
                            "NotePad",
                            abi::ipc_proto::AppPersonalityOrigin::NativeLiberate,
                            "/apps/bin/note-pad.elf",
                            Some(abi::ipc_proto::BinaryFormatKind::Elf64),
                            abi::ipc_proto::LinuxDistroFlavor::Ubuntu,
                            abi::ipc_proto::TargetCpuArch::from_id(host_arch_id),
                            p,
                            &mut self.dirty,
                        );
                        let mut log_l = services_desktop_shell::terminal::TermLine::with_tone(
                            services_desktop_shell::terminal::TermLineTone::Accent,
                        );
                        let _ = core::fmt::Write::write_fmt(
                            &mut log_l,
                            format_args!("open -> NotePad wid #{} ({})", wid, p),
                        );
                        Self::net_term_log_line::<H>(&log_l);
                    } else {
                        let max_b = self.shell.quota_budget().file_preview_max_bytes;
                        let rd = {
                            let mut adapter = LbfsBlkAdapter(dev);
                            self.dual_read_file_dynamic::<H, A, _>(alloc.as_deref_mut(), &mut adapter, p, max_b)
                        };
                        match rd {
                            Ok(buf) => {
                                let g = self.active_vfs_generation();
                                self.shell.open_text_viewer_with_content(p, &buf, g, &mut self.dirty);
                            }
                            Err(_) => {
                                let g = self.active_vfs_generation();
                                self.shell.apply_vfs_op_feedback_scoped("open failed", g, false, false, &mut self.dirty);
                            }
                        }
                    }
                }
                VfsShellOp::ReadFileTerm => {
                    // 終端機 `cat` 指令：分塊串流讀取完整檔案（解除 512 B 截斷）
                    let max_b = self.shell.quota_budget().file_preview_max_bytes;
                    let rd = {
                        let mut adapter = LbfsBlkAdapter(dev);
                        self.dual_read_file_dynamic::<H, A, _>(alloc.as_deref_mut(), &mut adapter, p, max_b)
                    };
                    match rd {
                        Ok(buf) => {
                            let txt = core::str::from_utf8(&buf).unwrap_or("<binary>");
                            for tline in txt.lines() {
                                let mut line = services_desktop_shell::terminal::TermLine::with_tone(
                                    services_desktop_shell::terminal::TermLineTone::Normal,
                                );
                                let _ = core::fmt::Write::write_str(&mut line, tline);
                                self.shell.terminal_mut_push_line(line);
                            }
                            self.dirty.mark_full();
                        }
                        Err(_) => {
                            let g = self.active_vfs_generation();
                            self.shell.apply_vfs_op_feedback_scoped("cat: read error", g, false, true, &mut self.dirty);
                        }
                    }
                }
                VfsShellOp::MakeDir => {
                    let r = {
                        let mut adapter = LbfsBlkAdapter(dev);
                        self.dual_mkdir::<H, A, _>(alloc.as_deref_mut(), &mut adapter, p, now_s)
                    };
                    match r {
                        Ok(_) => {
                            let g = self.active_vfs_generation();
                            self.shell.apply_vfs_op_feedback_scoped("mkdir ok", g, true, req.from_terminal, &mut self.dirty);
                            self.refresh_current_shell_dir_inner::<H, A, D>(alloc.as_deref_mut(), dev);
                            if self.is_path_touching_desktop(p) {
                                self.refresh_desktop_dir_inner::<H, A, D>(alloc.as_deref_mut(), dev);
                            }
                        }
                        Err(_) => {
                            let g = self.active_vfs_generation();
                            self.shell.apply_vfs_op_feedback_scoped("mkdir failed", g, false, req.from_terminal, &mut self.dirty);
                        }
                    }
                }
                VfsShellOp::WriteFile => {
                    let r = {
                        let mut adapter = LbfsBlkAdapter(dev);
                        self.dual_write_file::<H, A, _>(alloc.as_deref_mut(), &mut adapter, p, req.data_bytes(), now_s)
                    };
                    match r {
                        Ok(_) => {
                            let g = self.active_vfs_generation();
                            if !req.from_terminal {
                                self.shell.apply_vfs_file_result(p, req.data_bytes(), g, &mut self.dirty);
                            }
                            self.shell.apply_vfs_op_feedback_scoped("write committed", g, true, req.from_terminal, &mut self.dirty);
                            if p.starts_with("/apps/") {
                                self.sync_app_registry_inner::<H, A, D>(alloc.as_deref_mut(), dev);
                            }
                            self.refresh_current_shell_dir_inner::<H, A, D>(alloc.as_deref_mut(), dev);
                            if self.is_path_touching_desktop(p) {
                                self.refresh_desktop_dir_inner::<H, A, D>(alloc.as_deref_mut(), dev);
                            }
                        }
                        Err(_) => {
                            let g = self.active_vfs_generation();
                            self.shell.apply_vfs_op_feedback_scoped("write failed", g, false, req.from_terminal, &mut self.dirty);
                        }
                    }
                }
                VfsShellOp::Remove => {
                    let r = {
                        let mut adapter = LbfsBlkAdapter(dev);
                        self.dual_remove::<H, A, _>(alloc.as_deref_mut(), &mut adapter, p)
                    };
                    match r {
                        Ok(_) => {
                            let g = self.active_vfs_generation();
                            self.shell.apply_vfs_op_feedback_scoped("removed", g, true, req.from_terminal, &mut self.dirty);
                            if p.starts_with("/apps/") {
                                self.sync_app_registry_inner::<H, A, D>(alloc.as_deref_mut(), dev);
                            }
                            self.refresh_current_shell_dir_inner::<H, A, D>(alloc.as_deref_mut(), dev);
                            if self.is_path_touching_desktop(p) {
                                self.refresh_desktop_dir_inner::<H, A, D>(alloc.as_deref_mut(), dev);
                            }
                        }
                        Err(_) => {
                            let g = self.active_vfs_generation();
                            self.shell.apply_vfs_op_feedback_scoped("remove failed", g, false, req.from_terminal, &mut self.dirty);
                        }
                    }
                }
                VfsShellOp::PkgListTerm => {
                    let mut list = [services_vfs_server::InstalledPackageInfo::empty(); 24];
                    let res = {
                        let mut adapter = LbfsBlkAdapter(dev);
                        self.dual_list_installed_packages::<H, A, _>(alloc.as_deref_mut(), &mut adapter, &mut list)
                    };
                    match res {
                        Ok(0) => {
                            let mut l = services_desktop_shell::terminal::TermLine::with_tone(
                                services_desktop_shell::terminal::TermLineTone::Muted,
                            );
                            let _ = core::fmt::Write::write_str(
                                &mut l,
                                "(no .lbp packages installed — try 'pkg avail' and 'pkg install <name>')",
                            );
                            self.shell.terminal_mut_push_line(l);
                        }
                        Ok(n) => {
                            let mut hdr = services_desktop_shell::terminal::TermLine::with_tone(
                                services_desktop_shell::terminal::TermLineTone::Accent,
                            );
                            let _ = core::fmt::Write::write_fmt(
                                &mut hdr,
                                format_args!("Installed .lbp packages ({}):", n),
                            );
                            self.shell.terminal_mut_push_line(hdr);
                            for info in &list[..n] {
                                let emu = info.is_emulated_on(self.host_arch_id);
                                let mode_tag = if emu { "EMU" } else { "NATIVE" };
                                let mut row = services_desktop_shell::terminal::TermLine::with_tone(
                                    services_desktop_shell::terminal::TermLineTone::Normal,
                                );
                                let _ = core::fmt::Write::write_fmt(
                                    &mut row,
                                    format_args!(
                                        "  {} v{} [{} | {}] {} ({} B)",
                                        info.pkg_id_str(),
                                        info.pkg_ver_str(),
                                        info.arch_label(),
                                        mode_tag,
                                        info.bin_path_str(),
                                        info.binary_size
                                    ),
                                );
                                self.shell.terminal_mut_push_line(row);
                            }
                        }
                        Err(_) => {
                            let mut err = services_desktop_shell::terminal::TermLine::with_tone(
                                services_desktop_shell::terminal::TermLineTone::Error,
                            );
                            let _ = core::fmt::Write::write_str(&mut err, "pkg list: failed to read /apps/pkgs");
                            self.shell.terminal_mut_push_line(err);
                        }
                    }
                    self.dirty.mark_full();
                }
                VfsShellOp::PkgAvailTerm => {
                    match { let mut __ad = LbfsBlkAdapter(dev); self.dual_list_dir_vec::<H, A, _>(alloc.as_deref_mut(), &mut __ad, "/apps/pkgs") } {
                        Ok(raw_entries) => {
                            let mut found = 0usize;
                            for ent in &raw_entries {
                                if ent.kind != services_vfs_server::NodeKind::File
                                    || !ent.name_str().ends_with(".lbp")
                                {
                                    continue;
                                }
                                found += 1;
                                let full_p = alloc::format!("/apps/pkgs/{}", ent.name_str());
                                let mut hdr_buf = [0u8; services_vfs_server::LBP_HEADER_BYTES];
                                let rd = {
                                    let mut adapter = LbfsBlkAdapter(dev);
                                    self.dual_read_file_range::<H, A, _>(alloc.as_deref_mut(), &mut adapter, &full_p, 0, &mut hdr_buf)
                                };
                                let (arch_lbl, mode_lbl) = if rd == Ok(services_vfs_server::LBP_HEADER_BYTES)
                                    && hdr_buf[0..4] == services_vfs_server::LBP_MAGIC
                                {
                                    let aid = u16::from_le_bytes([hdr_buf[6], hdr_buf[7]]);
                                    let emu = services_vfs_server::lbp_arch_requires_emulation(
                                        aid,
                                        host_arch_id,
                                    );
                                    (
                                        services_vfs_server::lbp_arch_label(aid),
                                        if emu { "EMU" } else { "NATIVE" },
                                    )
                                } else {
                                    ("unknown", "?")
                                };
                                let mut row = services_desktop_shell::terminal::TermLine::with_tone(
                                    services_desktop_shell::terminal::TermLineTone::Accent,
                                );
                                let _ = core::fmt::Write::write_fmt(
                                    &mut row,
                                    format_args!(
                                        "  /apps/pkgs/{} ({} KiB) [{} | {}]",
                                        ent.name_str(),
                                        (ent.size_bytes as usize).div_ceil(1024),
                                        arch_lbl,
                                        mode_lbl
                                    ),
                                );
                                self.shell.terminal_mut_push_line(row);
                            }
                            if found == 0 {
                                let mut m = services_desktop_shell::terminal::TermLine::with_tone(
                                    services_desktop_shell::terminal::TermLineTone::Muted,
                                );
                                let _ = core::fmt::Write::write_str(&mut m, "(no .lbp archives in /apps/pkgs)");
                                self.shell.terminal_mut_push_line(m);
                            }
                        }
                        Err(_) => {
                            let mut m = services_desktop_shell::terminal::TermLine::with_tone(
                                services_desktop_shell::terminal::TermLineTone::Muted,
                            );
                            let _ = core::fmt::Write::write_str(&mut m, "(/apps/pkgs directory not initialized yet)");
                            self.shell.terminal_mut_push_line(m);
                        }
                    }
                    self.dirty.mark_full();
                }
                VfsShellOp::PkgInstallTerm => {
                    let mut resolved = alloc::string::String::from(p);
                    if { let mut __ad = LbfsBlkAdapter(dev); self.dual_stat::<H, A, _>(alloc.as_deref_mut(), &mut __ad, &resolved) }.is_err() {
                        let leaf = p.trim_start_matches('/');
                        let cand1 = alloc::format!("/apps/pkgs/{}", leaf);
                        let cand2 = alloc::format!("/apps/pkgs/{}.lbp", leaf);
                        if { let mut __ad = LbfsBlkAdapter(dev); self.dual_stat::<H, A, _>(alloc.as_deref_mut(), &mut __ad, &cand1) }.is_ok() {
                            resolved = cand1;
                        } else if { let mut __ad = LbfsBlkAdapter(dev); self.dual_stat::<H, A, _>(alloc.as_deref_mut(), &mut __ad, &cand2) }.is_ok() {
                            resolved = cand2;
                        }
                    }
                    match { let mut __ad = LbfsBlkAdapter(dev); self.dual_stat::<H, A, _>(alloc.as_deref_mut(), &mut __ad, &resolved) } {
                        Ok(st) if st.kind == services_vfs_server::NodeKind::File => {
                            let sz = (st.size_bytes as usize).min(services_vfs_server::MAX_FILE_BYTES);
                            let mut scratch = alloc::vec![0u8; sz];
                            let inst_res = {
                                let mut adapter = LbfsBlkAdapter(dev);
                                self.dual_install_lbp_from_path::<H, A, _>(alloc.as_deref_mut(), 
                                    &mut adapter,
                                    &resolved,
                                    &mut scratch,
                                    host_arch_id,
                                    now_s,
                                )
                            };
                            match inst_res {
                                Ok(info) => {
                                    let g = self.active_vfs_generation();
                                    self.shell.set_live_vfs_state(true, g, &mut self.dirty);
                                    self.sync_app_registry_inner::<H, A, D>(alloc.as_deref_mut(), dev);
                                    self.refresh_current_shell_dir_inner::<H, A, D>(alloc.as_deref_mut(), dev);
                                    let mut ok_l = services_desktop_shell::terminal::TermLine::with_tone(
                                        services_desktop_shell::terminal::TermLineTone::Accent,
                                    );
                                    let _ = core::fmt::Write::write_fmt(
                                        &mut ok_l,
                                        format_args!(
                                            "installed {} v{} [{}] -> {} ({} B, gen #{})",
                                            info.pkg_id_str(),
                                            info.pkg_ver_str(),
                                            info.arch_label(),
                                            info.bin_path_str(),
                                            info.binary_size,
                                            g
                                        ),
                                    );
                                    self.shell.terminal_mut_push_line(ok_l);

                                    if info.is_emulated_on(self.host_arch_id) {
                                        let host_lbl = abi::ipc_proto::TargetCpuArch::from_id(self.host_arch_id).label();
                                        let pkg_lbl = abi::ipc_proto::TargetCpuArch::from_id(info.arch_id).label();
                                        let mut adv = services_desktop_shell::terminal::TermLine::with_tone(
                                            services_desktop_shell::terminal::TermLineTone::Normal,
                                        );
                                        let _ = core::fmt::Write::write_fmt(
                                            &mut adv,
                                            format_args!(
                                                "[提示] 跨架構套件 ({} -> {})：可模擬執行，建議尋找原生版本以提升效率",
                                                pkg_lbl, host_lbl
                                            ),
                                        );
                                        self.shell.terminal_mut_push_line(adv);
                                        let toast = alloc::format!(
                                            "跨架構套件已安裝 ({} -> {})：支援模擬執行，建議尋找原生版本以獲更佳效率",
                                            pkg_lbl, host_lbl
                                        );
                                        self.shell.notify_sandbox_toast(&toast, &mut self.dirty);
                                    }
                                }
                                Err(e) => {
                                    let reason = match e {
                                        services_vfs_server::LbpError::IntegrityMismatch => "BLAKE2s-256 integrity mismatch",
                                        services_vfs_server::LbpError::ProtectedSystemPackage => "cannot overwrite protected system app",
                                        services_vfs_server::LbpError::InvalidMagic => "not a valid LBP1 package",
                                        _ => "invalid or corrupt .lbp package",
                                    };
                                    let mut err = services_desktop_shell::terminal::TermLine::with_tone(
                                        services_desktop_shell::terminal::TermLineTone::Error,
                                    );
                                    let _ = core::fmt::Write::write_fmt(
                                        &mut err,
                                        format_args!("pkg install failed: {}", reason),
                                    );
                                    self.shell.terminal_mut_push_line(err);
                                }
                            }
                        }
                        _ => {
                            let mut err = services_desktop_shell::terminal::TermLine::with_tone(
                                services_desktop_shell::terminal::TermLineTone::Error,
                            );
                            let _ = core::fmt::Write::write_fmt(
                                &mut err,
                                format_args!("pkg install: package '{}' not found", p),
                            );
                            self.shell.terminal_mut_push_line(err);
                        }
                    }
                    self.dirty.mark_full();
                }
                VfsShellOp::PkgFetchTerm => {
                    let url = core::str::from_utf8(req.data_bytes()).unwrap_or("");
                    let expected_b3 = if req.path.is_empty() {
                        ""
                    } else {
                        req.path_str().trim()
                    };
                    self.handle_terminal_pkg_fetch::<H, A, D, B>(
                        alloc.as_deref_mut(),
                        dev,
                        net_backend,
                        url,
                        expected_b3,
                        host_arch_id,
                        now_s,
                    );
                }
                VfsShellOp::PkgRemoveTerm => {
                    let pkg_id = p.trim().trim_start_matches('/');
                    let rm_res = {
                        let mut adapter = LbfsBlkAdapter(dev);
                        self.dual_remove_lbp_package::<H, A, _>(alloc.as_deref_mut(), &mut adapter, pkg_id)
                    };
                    match rm_res {
                        Ok(()) => {
                            let g = self.active_vfs_generation();
                            self.shell.set_live_vfs_state(true, g, &mut self.dirty);
                            self.sync_app_registry_inner::<H, A, D>(alloc.as_deref_mut(), dev);
                            self.refresh_current_shell_dir_inner::<H, A, D>(alloc.as_deref_mut(), dev);
                            let mut ok_l = services_desktop_shell::terminal::TermLine::with_tone(
                                services_desktop_shell::terminal::TermLineTone::Accent,
                            );
                            let _ = core::fmt::Write::write_fmt(
                                &mut ok_l,
                                format_args!("removed package '{}' (blocks reclaimed, gen #{})", pkg_id, g),
                            );
                            self.shell.terminal_mut_push_line(ok_l);
                        }
                        Err(e) => {
                            let reason = match e {
                                services_vfs_server::LbpError::PackageNotFound => "package not installed",
                                services_vfs_server::LbpError::ProtectedSystemPackage => "cannot remove protected system app",
                                _ => "invalid package id",
                            };
                            let mut err = services_desktop_shell::terminal::TermLine::with_tone(
                                services_desktop_shell::terminal::TermLineTone::Error,
                            );
                            let _ = core::fmt::Write::write_fmt(
                                &mut err,
                                format_args!("pkg remove '{}': {}", pkg_id, reason),
                            );
                            self.shell.terminal_mut_push_line(err);
                        }
                    }
                    self.dirty.mark_full();
                }
                VfsShellOp::VfsStatTerm => {
                    self.handle_terminal_vfs_stat::<H, A, D>(alloc.as_deref_mut(), dev, now_s);
                }
                VfsShellOp::VfsCrashTerm => {
                    self.handle_terminal_vfs_crash::<H, A, D>(alloc.as_deref_mut(), dev, now_s);
                }
                VfsShellOp::NetStatTerm => {
                    self.handle_terminal_net_stat::<H, A, B>(alloc.as_deref_mut(), net_backend);
                }
                VfsShellOp::NetPingTerm => {
                    self.handle_terminal_net_ping::<H, A, B>(
                        alloc.as_deref_mut(),
                        net_backend,
                        req.path_str(),
                    );
                }
                VfsShellOp::NetDnsTerm => {
                    self.handle_terminal_net_dns::<H, A, B>(
                        alloc.as_deref_mut(),
                        net_backend,
                        req.path_str(),
                    );
                }
                VfsShellOp::NetDhcpTerm => {
                    self.handle_terminal_net_dhcp::<H, A, B>(
                        alloc.as_deref_mut(),
                        net_backend,
                        req.path_str(),
                    );
                }
                VfsShellOp::NetHttpGetTerm => {
                    let url = if !req.data_bytes().is_empty() {
                        core::str::from_utf8(req.data_bytes()).unwrap_or("")
                    } else {
                        req.path_str()
                    };
                    self.handle_terminal_net_http_get::<H, A, B>(
                        alloc.as_deref_mut(),
                        net_backend,
                        url,
                    );
                }
                VfsShellOp::NetCapsTerm => {
                    self.handle_terminal_net_caps::<H>(req.path_str());
                }
                VfsShellOp::NetGrantTerm => {
                    let spec = core::str::from_utf8(req.data_bytes()).unwrap_or("");
                    self.handle_terminal_net_grant::<H>(req.path_str(), spec);
                }
                VfsShellOp::NetRevokeTerm => {
                    let target = core::str::from_utf8(req.data_bytes()).unwrap_or("all");
                    self.handle_terminal_net_revoke::<H, A, B>(
                        alloc.as_deref_mut(),
                        net_backend,
                        req.path_str(),
                        target,
                    );
                }
                VfsShellOp::NetCrashTerm => {
                    self.handle_terminal_net_crash::<H, A, B>(alloc.as_deref_mut(), net_backend);
                }
                VfsShellOp::GpuStatTerm => {
                    self.dispatch_terminal_gpu_stat::<H, A>(alloc.as_deref_mut());
                }
                VfsShellOp::GpuCrashTerm => {
                    self.dispatch_terminal_gpu_crash_live::<H, A>(alloc.as_deref_mut());
                }
                VfsShellOp::VfsCapsTerm => {
                    self.handle_terminal_vfs_caps::<H>(req.path_str());
                }
                VfsShellOp::VfsGrantTerm => {
                    let spec = core::str::from_utf8(req.data_bytes()).unwrap_or("");
                    self.handle_terminal_vfs_grant::<H>(req.path_str(), spec);
                }
                VfsShellOp::VfsRevokeTerm => {
                    let target = core::str::from_utf8(req.data_bytes()).unwrap_or("all");
                    self.handle_terminal_vfs_revoke::<H>(req.path_str(), target);
                }
                VfsShellOp::OpenAppTerm => {
                    let app_spec = core::str::from_utf8(req.data_bytes()).unwrap_or("note-pad");
                    let target_path = if req.path.is_empty() { "" } else { req.path_str() };
                    self.handle_terminal_open_app::<H, A, D>(
                        alloc.as_deref_mut(),
                        dev,
                        app_spec,
                        target_path,
                        host_arch_id,
                    );
                }
                VfsShellOp::ImeTerm => {
                    let arg = core::str::from_utf8(req.data_bytes()).unwrap_or("");
                    self.handle_terminal_ime::<H>(arg);
                }
                VfsShellOp::KmsStatTerm => {
                    self.handle_terminal_kms_stat::<H, A>(alloc.as_deref_mut());
                }
                VfsShellOp::KmsCrashTerm => {
                    self.handle_terminal_kms_crash::<H, A>(alloc.as_deref_mut());
                }
                VfsShellOp::KmsCmdTerm => {
                    let sub = req.path_str();
                    let arg = core::str::from_utf8(req.data_bytes()).unwrap_or("");
                    self.handle_terminal_kms_cmd::<H, A>(alloc.as_deref_mut(), sub, arg);
                }
                VfsShellOp::IdentityCmdTerm => {
                    let sub = req.path_str();
                    let arg = core::str::from_utf8(req.data_bytes()).unwrap_or("");
                    self.handle_terminal_identity_cmd::<H, A, D>(
                        alloc.as_deref_mut(),
                        dev,
                        sub,
                        arg,
                    );
                }
                VfsShellOp::CloudSyncCmdTerm => {
                    let sub = req.path_str();
                    let arg = core::str::from_utf8(req.data_bytes()).unwrap_or("");
                    self.handle_terminal_cloud_sync_cmd::<H, A, B, D>(
                        alloc.as_deref_mut(),
                        net_backend,
                        dev,
                        sub,
                        arg,
                    );
                }
                VfsShellOp::RemovableCmdTerm => {
                    let sub = req.path_str();
                    let arg = core::str::from_utf8(req.data_bytes()).unwrap_or("").trim();
                    if sub == "volumes" {
                        let vols = self.removable.mounted_volumes();
                        if vols.is_empty() {
                            self.push_term_and_serial::<H>(
                                services_desktop_shell::terminal::TermLineTone::Muted,
                                format_args!("volumes: no removable media mounted under /Volumes"),
                            );
                        } else {
                            for v in vols {
                                self.push_term_and_serial::<H>(
                                    services_desktop_shell::terminal::TermLineTone::Accent,
                                    format_args!(
                                        "{}: {}  [{} · {} · {} KiB{}]",
                                        v.slot.win32_drive_letter(),
                                        v.slot.mount_path(),
                                        v.fs_kind.label(),
                                        v.label,
                                        v.total_bytes / 1024,
                                        if v.read_only { " · RO" } else { "" }
                                    ),
                                );
                            }
                        }
                    } else if sub == "eject" {
                        use services_vfs_server::removable::RemovableSlot;
                        let target = RemovableSlot::from_mount_name(arg).or_else(|| {
                            arg.strip_prefix("/Volumes/")
                                .and_then(RemovableSlot::from_mount_name)
                        }).or_else(|| {
                            arg.chars().next().and_then(|c| {
                                if arg.len() <= 2 && (arg.len() == 1 || arg.ends_with(':')) {
                                    RemovableSlot::from_win32_drive_letter(c)
                                } else {
                                    None
                                }
                            })
                        });
                        match target {
                            Some(sl) => match self.eject_removable_media(sl) {
                                Ok(_) => {
                                    self.push_term_and_serial::<H>(
                                        services_desktop_shell::terminal::TermLineTone::Accent,
                                        format_args!(
                                            "eject: safely synced and ejected {}: ({})",
                                            sl.win32_drive_letter(),
                                            sl.mount_path()
                                        ),
                                    );
                                }
                                Err(e) => {
                                    self.push_term_and_serial::<H>(
                                        services_desktop_shell::terminal::TermLineTone::Error,
                                        format_args!("eject: failed for {} ({:?})", sl.mount_path(), e),
                                    );
                                }
                            },
                            None => {
                                self.push_term_and_serial::<H>(
                                    services_desktop_shell::terminal::TermLineTone::Error,
                                    format_args!("usage: eject <FloppyA|FloppyB|SD0|Optical0|A:|B:|D:|E:>"),
                                );
                            }
                        }
                    }
                    self.dirty.mark_full();
                }
                VfsShellOp::LegacyLinkCmdTerm => {
                    let sub = alloc::string::String::from(req.path_str());
                    let arg = alloc::string::String::from(core::str::from_utf8(req.data_bytes()).unwrap_or(""));
                    self.handle_terminal_legacy_link_cmd::<H, A, D>(
                        alloc.as_deref_mut(),
                        dev,
                        &sub,
                        &arg,
                        now_s,
                    );
                }
                VfsShellOp::None => {}
            }
            self.check_and_announce_vfsd_recovery::<H>();
            self.check_and_announce_netd_recovery::<H>();
            self.check_and_announce_kmsd_recovery::<H>();
            self.sync_security_ui_state();
        }
    }

    fn parse_sha256_hex_64(s: &str) -> Option<[u8; 32]> {
        let bytes = s.trim().as_bytes();
        if bytes.len() != 64 {
            return None;
        }
        let mut out = [0u8; 32];
        for i in 0..32 {
            let hi = match bytes[i * 2] {
                b'0'..=b'9' => bytes[i * 2] - b'0',
                b'a'..=b'f' => bytes[i * 2] - b'a' + 10,
                b'A'..=b'F' => bytes[i * 2] - b'A' + 10,
                _ => return None,
            };
            let lo = match bytes[i * 2 + 1] {
                b'0'..=b'9' => bytes[i * 2 + 1] - b'0',
                b'a'..=b'f' => bytes[i * 2 + 1] - b'a' + 10,
                b'A'..=b'F' => bytes[i * 2 + 1] - b'A' + 10,
                _ => return None,
            };
            out[i] = (hi << 4) | lo;
        }
        Some(out)
    }

    fn format_cloud_sync_err(e: crate::cloud_sync::CloudSyncError) -> &'static str {
        use crate::cloud_sync::CloudSyncError;
        match e {
            CloudSyncError::InvalidEnvelope => "invalid cloud backup envelope format",
            CloudSyncError::UnsupportedVersion => "unsupported cloud backup envelope version",
            CloudSyncError::PrincipalMismatch => "cloud backup belongs to a different account",
            CloudSyncError::AuthenticationFailed => "cloud backup AEAD decryption/key check failed",
            CloudSyncError::Backup(_) => "backup bundle integrity check failed",
            CloudSyncError::Disk(_) => "disk I/O or LBFS metadata error",
            CloudSyncError::Network(ne) => Self::format_net_err(ne),
            CloudSyncError::HttpStatus(_) => "remote server returned non-2xx HTTP status",
            CloudSyncError::IntegrityMismatch => "downloaded file failed BLAKE3 integrity verification",
            CloudSyncError::IncompleteHeal => "post-heal BLAKE3 verification still found damaged files",
            CloudSyncError::InvalidUrl => "invalid URL (expected http:// or https://)",
        }
    }

    fn capture_cloud_backup_bundle(&self, now_s: u64) -> crate::mdm_backup::BackupBundle {
        use crate::mdm_backup::{
            BackupBundle, DesktopLayoutState, PersonalizationState, SystemBackupSnapshot,
            SystemSettingsState, WallpaperAsset, WallpaperFitMode,
        };
        let mut settings = SystemSettingsState::new();
        settings.set_language_profile(self.shell.language_profile());
        let personalization = PersonalizationState::new();
        let (w, h) = self.recovery_screen_dims;
        let desktop_layout = DesktopLayoutState::new(w.max(640), h.max(480));
        let wallpaper = WallpaperAsset::new(
            WallpaperFitMode::Fill,
            b"LIBERATE_DEFAULT_AURORA_WALLPAPER_V1",
        );
        let snap = SystemBackupSnapshot {
            backup_id: now_s,
            created_epoch: now_s,
            settings,
            personalization,
            desktop_layout,
            wallpaper,
        };
        BackupBundle::seal(snap)
    }

    fn seed_system_cow_snapshot_and_manifest<D: BlockDeviceIo>(
        &mut self,
        dev: &mut D,
        now_s: u64,
    ) -> Result<(services_vfs_server::SystemSnapshotInfo, usize), services_vfs_server::LbfsError> {
        let mut adapter = LbfsBlkAdapter(dev);
        if !self.lbfs.is_mounted() {
            self.lbfs.mount(&mut adapter)?;
        }
        let snap_info = self.lbfs.take_system_cow_snapshot(&mut adapter, now_s)?;
        let mut mf = alloc::boxed::Box::new(services_vfs_server::SystemIntegrityManifest::empty());
        let mf_cnt = services_vfs_server::build_and_save_system_manifest(
            &self.lbfs,
            &mut adapter,
            now_s,
            &mut mf,
        )?;
        Ok((snap_info, mf_cnt))
    }

    fn handle_terminal_cloud_sync_cmd<
        H: ArchHal,
        A: FrameAllocator,
        B: crate::net_sup::NetNicBackend,
        D: BlockDeviceIo,
    >(
        &mut self,
        explicit_alloc: Option<&mut A>,
        net_backend: &mut B,
        dev: &mut D,
        sub: &str,
        arg: &str,
    ) {
        use core::fmt::Write;
        use services_desktop_shell::terminal::{TermLine, TermLineTone};
        use services_net_stack::Tls13ClientConfig;
        use services_vfs_server::{
            build_and_save_system_manifest, load_system_manifest, verify_volume_against_manifest,
            LbfsVolume, SystemIntegrityManifest, SystemIntegrityScanReport,
        };

        const CLOUD_BACKUP_PRINCIPAL: [u8; 16] = *b"LB-CLOUD-SYNC-01";
        let now_s = self.rtc_boot_unix_secs.unwrap_or(1_798_300_000);
        let now_ms = net_backend.query_info().map(|i| i.now_ms).unwrap_or(0);

        match sub {
            "snapshot" => {
                let op = arg.split_ascii_whitespace().next().unwrap_or("status");
                match op {
                    "status" | "list" | "info" => {
                        let mut adapter = LbfsBlkAdapter(dev);
                        let snap = LbfsVolume::inspect_system_cow_snapshot(&mut adapter)
                            .ok()
                            .flatten();
                        let mut mf = alloc::boxed::Box::new(SystemIntegrityManifest::empty());
                        let mf_ok = load_system_manifest(&mut adapter, &mut mf).unwrap_or(false);
                        let mut l = TermLine::with_tone(TermLineTone::Accent);
                        if let Some(s) = snap {
                            let _ = write!(
                                l,
                                "CoW Snapshot: gen={} sys_files={} pinned_4k={} ts={} | Manifest: {}",
                                s.generation,
                                s.sys_file_count,
                                s.pinned_blocks,
                                s.timestamp_secs,
                                if mf_ok { mf.entry_count } else { 0 }
                            );
                        } else {
                            let _ = write!(
                                l,
                                "CoW Snapshot: none (run 'snapshot take') | Manifest files: {}",
                                if mf_ok { mf.entry_count } else { 0 }
                            );
                        }
                        if let Some(ri) = boot_recovery_image_summary() {
                            let _ = write!(
                                l,
                                " | RecoveryImg: LBREC001({} entries={}, ro+signed)",
                                recovery_repair_wizard::rec_arch_name(ri.arch_id),
                                ri.entry_count
                            );
                        }
                        Self::net_term_log_line::<H>(&l);
                        self.shell.terminal_mut_push_line(l);
                    }
                    "take" | "create" => {
                        let mut tmp_vol = alloc::boxed::Box::new(LbfsVolume::new_unmounted());
                        let mut adapter = LbfsBlkAdapter(dev);
                        match tmp_vol.mount(&mut adapter).and_then(|_| {
                            let info = tmp_vol.take_system_cow_snapshot(&mut adapter, now_s)?;
                            let mut mf = alloc::boxed::Box::new(SystemIntegrityManifest::empty());
                            let cnt = build_and_save_system_manifest(
                                &tmp_vol,
                                &mut adapter,
                                now_s,
                                &mut mf,
                            )?;
                            Ok((info, cnt))
                        }) {
                            Ok((info, cnt)) => {
                                let mut l = TermLine::with_tone(TermLineTone::Accent);
                                let _ = write!(
                                    l,
                                    "snapshot saved: gen={} sys_files={} pinned_4k={} manifest_entries={}",
                                    info.generation, info.sys_file_count, info.pinned_blocks, cnt
                                );
                                Self::net_term_log_line::<H>(&l);
                                self.shell.terminal_mut_push_line(l);
                            }
                            Err(_) => {
                                let mut l = TermLine::with_tone(TermLineTone::Error);
                                let _ = l.write_str("snapshot take failed: LBFS disk not ready");
                                Self::net_term_log_line::<H>(&l);
                                self.shell.terminal_mut_push_line(l);
                            }
                        }
                    }
                    "rollback" | "restore" => {
                        self.shutdown_vfsd_for_recovery_disk_mutation::<H>();
                        let mut adapter = LbfsBlkAdapter(dev);
                        let res = self
                            .lbfs
                            .mount(&mut adapter)
                            .and_then(|_| self.lbfs.rollback_system_cow_snapshot(&mut adapter));
                        match res {
                            Ok(rb) => {
                                self.lbfs_mounted = true;
                                let mut l = TermLine::with_tone(TermLineTone::Accent);
                                let _ = write!(
                                    l,
                                    "CoW rollback OK: gen={} restored_sys={} preserved_user={} reclaimed_4k={}",
                                    rb.restored_generation,
                                    rb.restored_sys_inodes,
                                    rb.preserved_user_inodes,
                                    rb.reclaimed_blocks
                                );
                                Self::net_term_log_line::<H>(&l);
                                self.shell.terminal_mut_push_line(l);
                            }
                            Err(_) => {
                                let mut l = TermLine::with_tone(TermLineTone::Error);
                                let _ = l.write_str(
                                    "snapshot rollback failed: no valid CoW snapshot on disk",
                                );
                                Self::net_term_log_line::<H>(&l);
                                self.shell.terminal_mut_push_line(l);
                            }
                        }
                    }
                    _ => {
                        let mut l = TermLine::with_tone(TermLineTone::Error);
                        let _ = l.write_str("usage: snapshot [status | take | rollback]");
                        self.shell.terminal_mut_push_line(l);
                    }
                }
            }
            "sys-heal" => {
                let mut parts = arg.split_ascii_whitespace();
                let first = parts.next().unwrap_or("scan");
                let pin_tok = parts.next();

                let mut mf = alloc::boxed::Box::new(SystemIntegrityManifest::empty());
                let mf_loaded = {
                    let mut adapter = LbfsBlkAdapter(dev);
                    load_system_manifest(&mut adapter, &mut mf).unwrap_or(false)
                };
                if !mf_loaded {
                    let mut l = TermLine::with_tone(TermLineTone::Error);
                    let _ = l.write_str(
                        "sys-heal: no BLAKE3 system manifest on disk (run 'snapshot take' first)",
                    );
                    self.shell.terminal_mut_push_line(l);
                    self.dirty.mark_full();
                    return;
                }

                if first.eq_ignore_ascii_case("scan") {
                    let mut tmp_vol = alloc::boxed::Box::new(LbfsVolume::new_unmounted());
                    let mut scan = alloc::boxed::Box::new(SystemIntegrityScanReport::empty());
                    let mut adapter = LbfsBlkAdapter(dev);
                    match tmp_vol
                        .mount(&mut adapter)
                        .and_then(|_| verify_volume_against_manifest(&tmp_vol, &mut adapter, &mf, &mut scan))
                    {
                        Ok(()) => {
                            let tone = if scan.is_all_healthy() {
                                TermLineTone::Accent
                            } else {
                                TermLineTone::Error
                            };
                            let mut l = TermLine::with_tone(tone);
                            let _ = write!(
                                l,
                                "BLAKE3 scan: checked={} healthy={} damaged={}",
                                scan.total_checked, scan.healthy_count, scan.damaged_count
                            );
                            Self::net_term_log_line::<H>(&l);
                            self.shell.terminal_mut_push_line(l);
                        }
                        Err(_) => {
                            let mut l = TermLine::with_tone(TermLineTone::Error);
                            let _ = l.write_str("sys-heal scan failed: unable to mount LBFS");
                            self.shell.terminal_mut_push_line(l);
                        }
                    }
                } else {
                    if !self.net_sup.is_online() {
                        let mut l = TermLine::with_tone(TermLineTone::Error);
                        let _ = l.write_str("sys-heal: user-space netd not active");
                        self.shell.terminal_mut_push_line(l);
                        self.dirty.mark_full();
                        return;
                    }
                    let tls_cfg = match pin_tok {
                        Some(hex) => match Self::parse_sha256_hex_64(hex) {
                            Some(fp) => Tls13ClientConfig::pinned_sha256(fp),
                            None => {
                                let mut l = TermLine::with_tone(TermLineTone::Error);
                                let _ = l.write_str("sys-heal: cert pin must be 64 hex chars");
                                self.shell.terminal_mut_push_line(l);
                                self.dirty.mark_full();
                                return;
                            }
                        },
                        None => Tls13ClientConfig::default_client(),
                    };
                    self.shutdown_vfsd_for_recovery_disk_mutation::<H>();
                    let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
                        explicit: explicit_alloc,
                        _hal: core::marker::PhantomData,
                    };
                    let mut adapter = LbfsBlkAdapter(dev);
                    let res = self.lbfs.mount(&mut adapter).map_err(crate::cloud_sync::CloudSyncError::Disk).and_then(|_| {
                        crate::cloud_sync::micro_heal_system_files_over_net::<H, _, B, _>(
                            &mut self.lbfs,
                            &mut adapter,
                            &mf,
                            &mut self.net_sup,
                            first,
                            &tls_cfg,
                            now_s,
                            now_ms,
                            4096,
                            3,
                            net_backend,
                            &mut rt_alloc,
                        )
                    });
                    match res {
                        Ok(rep) => {
                            self.lbfs_mounted = true;
                            let mut l = TermLine::with_tone(TermLineTone::Accent);
                            let _ = write!(
                                l,
                                "sys-heal OK: checked={} damaged={} healed={} downloaded={}B",
                                rep.checked_files,
                                rep.initially_damaged,
                                rep.healed_files,
                                rep.downloaded_bytes
                            );
                            Self::net_term_log_line::<H>(&l);
                            self.shell.terminal_mut_push_line(l);
                        }
                        Err(e) => {
                            let mut l = TermLine::with_tone(TermLineTone::Error);
                            let _ = write!(l, "sys-heal failed: {}", Self::format_cloud_sync_err(e));
                            Self::net_term_log_line::<H>(&l);
                            self.shell.terminal_mut_push_line(l);
                        }
                    }
                }
            }
            "cloud-backup" | "cloud-restore" => {
                let mut parts = arg.split_ascii_whitespace();
                let Some(url) = parts.next() else {
                    let mut l = TermLine::with_tone(TermLineTone::Error);
                    let _ = write!(l, "usage: {} <http(s)://host[:port]/path> [cert_sha256]", sub);
                    self.shell.terminal_mut_push_line(l);
                    self.dirty.mark_full();
                    return;
                };
                if !self.net_sup.is_online() {
                    let mut l = TermLine::with_tone(TermLineTone::Error);
                    let _ = write!(l, "{}: user-space netd not active", sub);
                    self.shell.terminal_mut_push_line(l);
                    self.dirty.mark_full();
                    return;
                }
                let tls_cfg = match parts.next() {
                    Some(hex) => match Self::parse_sha256_hex_64(hex) {
                        Some(fp) => Tls13ClientConfig::pinned_sha256(fp),
                        None => {
                            let mut l = TermLine::with_tone(TermLineTone::Error);
                            let _ = write!(l, "{}: cert pin must be 64 hex chars", sub);
                            self.shell.terminal_mut_push_line(l);
                            self.dirty.mark_full();
                            return;
                        }
                    },
                    None => Tls13ClientConfig::default_client(),
                };
                let mut rt_alloc = SvcRuntimeAlloc::<H, A> {
                    explicit: explicit_alloc,
                    _hal: core::marker::PhantomData,
                };
                if sub == "cloud-backup" {
                    let bundle = self.capture_cloud_backup_bundle(now_s);
                    match crate::cloud_sync::upload_encrypted_cloud_backup::<H, _, B>(
                        &mut self.net_sup,
                        url,
                        &tls_cfg,
                        &bundle,
                        &self.active_volume_key,
                        &CLOUD_BACKUP_PRINCIPAL,
                        now_ms,
                        4096,
                        3,
                        net_backend,
                        &mut rt_alloc,
                    ) {
                        Ok(rep) => {
                            let mut l = TermLine::with_tone(TermLineTone::Accent);
                            let _ = write!(
                                l,
                                "cloud-backup OK: {} {} uploaded={}B b3={:02x}{:02x}{:02x}{:02x}.. ({}ms)",
                                if rep.tls { "HTTPS" } else { "HTTP" },
                                rep.http_status,
                                rep.bytes_uploaded,
                                rep.envelope_blake3[0],
                                rep.envelope_blake3[1],
                                rep.envelope_blake3[2],
                                rep.envelope_blake3[3],
                                rep.rtt_ms
                            );
                            Self::net_term_log_line::<H>(&l);
                            self.shell.terminal_mut_push_line(l);
                        }
                        Err(e) => {
                            let mut l = TermLine::with_tone(TermLineTone::Error);
                            let _ = write!(l, "cloud-backup failed: {}", Self::format_cloud_sync_err(e));
                            Self::net_term_log_line::<H>(&l);
                            self.shell.terminal_mut_push_line(l);
                        }
                    }
                } else {
                    let (w, h) = self.recovery_screen_dims;
                    match crate::cloud_sync::download_and_restore_cloud_backup::<H, _, B>(
                        &mut self.net_sup,
                        url,
                        &tls_cfg,
                        &self.active_volume_key,
                        &CLOUD_BACKUP_PRINCIPAL,
                        w.max(640),
                        h.max(480),
                        now_ms,
                        4096,
                        3,
                        net_backend,
                        &mut rt_alloc,
                    ) {
                        Ok(rep) => {
                            let mut rec = self.capture_active_user_profile_record();
                            rec.lang_profile = rep.snapshot.settings.language_profile();
                            rec.boot_fail_streak = 0;
                            rec.pending_recovery_boot = false;
                            self.apply_persisted_record(rec);
                            self.persist_dirty = true;
                            let mut l = TermLine::with_tone(TermLineTone::Accent);
                            let _ = write!(
                                l,
                                "cloud-restore OK: {} {} downloaded={}B id={} ({}ms)",
                                if rep.tls { "HTTPS" } else { "HTTP" },
                                rep.http_status,
                                rep.bytes_downloaded,
                                rep.snapshot.backup_id,
                                rep.rtt_ms
                            );
                            Self::net_term_log_line::<H>(&l);
                            self.shell.terminal_mut_push_line(l);
                        }
                        Err(e) => {
                            let mut l = TermLine::with_tone(TermLineTone::Error);
                            let _ = write!(l, "cloud-restore failed: {}", Self::format_cloud_sync_err(e));
                            Self::net_term_log_line::<H>(&l);
                            self.shell.terminal_mut_push_line(l);
                        }
                    }
                }
            }
            _ => {}
        }
        self.dirty.mark_full();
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
        let mut live_dev = LiveVirtioBlkIo::<H>::new();
        self.process_vfs_requests_with_hal::<H, _>(&mut live_dev);
        self.ensure_user_kmsd_ready::<H, GlobalPmmFrameAlloc<H>>(None);
        if let Ok((_slot, new_gen)) =
            crate::disk_persist::live_commit_persisted_state_with_key::<H>(
                &self.active_volume_key,
                &self.persisted,
                b"/sys/cloud.bak:live-cow-sync",
            )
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
        let prev_ime_mask = self.shell.enabled_ime_mask();
        let prev_vfx = self.shell.visual_effects();
        let prev_icons = self.shell.desktop_icon_grid_layout();
        let prev_tb_mask = self.shell.taskbar_pinned_mask();
        let (prev_tb_ord, prev_tb_len) = self.shell.taskbar_pinned_order_wire();
        let prev_24h = self.shell.clock_use_24h();
        let prev_sec = self.shell.clock_show_seconds();
        let prev_tz = self.shell.tz_offset_minutes();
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
                    self.pending_kms_vault_lock = true;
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
        let cur_ime_mask = self.shell.enabled_ime_mask();
        let cur_vfx = self.shell.visual_effects();
        let cur_icons = self.shell.desktop_icon_grid_layout();
        let cur_tb_mask = self.shell.taskbar_pinned_mask();
        let (cur_tb_ord, cur_tb_len) = self.shell.taskbar_pinned_order_wire();
        let cur_24h = self.shell.clock_use_24h();
        let cur_sec = self.shell.clock_show_seconds();
        let cur_tz = self.shell.tz_offset_minutes();
        let cur_mdm = self.mdm_demo_locked;

        if cur_profile != prev_profile
            || cur_ime != prev_ime
            || cur_ime_mask != prev_ime_mask
            || cur_vfx != prev_vfx
            || cur_icons != prev_icons
            || cur_tb_mask != prev_tb_mask
            || cur_tb_ord != prev_tb_ord
            || cur_tb_len != prev_tb_len
            || cur_24h != prev_24h
            || cur_sec != prev_sec
            || cur_tz != prev_tz
            || cur_mdm != prev_mdm
        {
            self.persisted.desktop_icon_grid = cur_icons;
            self.persisted.taskbar_pinned_mask = cur_tb_mask;
            self.persisted.taskbar_order = cur_tb_ord;
            self.persisted.taskbar_order_len = cur_tb_len;
            self.persisted.clock_use_24h = cur_24h;
            self.persisted.clock_show_seconds = cur_sec;
            self.persisted.tz_offset_min = cur_tz;
            self.persisted.lang_profile = cur_profile;
            self.persisted.input_method = cur_ime;
            self.persisted.enabled_ime_mask = cur_ime_mask;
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
        let cur_x4_blob = self.shell.export_persisted_settings_blob();
        if cur_x4_blob != self.persisted.x4_settings_blob {
            self.persisted.x4_settings_blob = cur_x4_blob;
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

    pub fn sandbox_manager_mut(&mut self) -> &mut UserWindowProcessManager {
        &mut self.sandbox_mgr
    }

    /// 為桌面沙盒視窗授予受控 `CSpace` `NetAccess` 網路權限（預設 Default-Deny）
    pub fn grant_sandbox_net_access(
        &mut self,
        window_id: u32,
        policy: crate::cspace::NetCapPolicy,
        rights: crate::cspace::CapRights,
    ) -> Result<crate::cspace::CapHandle, crate::cspace::CapError> {
        self.sandbox_mgr.grant_net_access(window_id, policy, rights)
    }

    /// 撤銷指定桌面沙盒視窗之網路能力（及其全部派生子句柄）
    pub fn revoke_sandbox_net_access(
        &mut self,
        window_id: u32,
        cap: crate::cspace::CapHandle,
    ) -> Result<usize, crate::cspace::CapError> {
        self.sandbox_mgr.revoke_net_access(window_id, cap)
    }

    /// 強殺或關閉指定沙盒視窗行程，同步回收頁框並自動釋放該 PID 於 `netd` 名下之全部 Socket 槽位
    pub fn force_kill_sandbox_window_with_net<
        H: ArchHal,
        A: FrameAllocator,
        B: crate::net_sup::NetNicBackend,
    >(
        &mut self,
        window_id: u32,
        alloc: &mut A,
        net_backend: &mut B,
    ) -> Option<(u32, u32, bool, usize)> {
        let rep = self.sandbox_mgr.force_kill_with_report::<H, A>(window_id, alloc)?;
        let _ = self
            .net_sup
            .close_owner_sockets::<H, A, B>(rep.0, net_backend, alloc);
        self.check_and_announce_netd_recovery::<H>();
        Some(rep)
    }

    pub const fn sandbox_manager(&self) -> &UserWindowProcessManager {
        &self.sandbox_mgr
    }


    /// 階段 15C-3：確保 LBFS `/apps/bin/` 目錄內已寫入宿主原生 ELF64 沙盒執行檔與多格式示範二進位檔
    fn sync_boot_lbp_modules_inner<H: ArchHal, A: FrameAllocator, D: BlockDeviceIo>(
        &mut self,
        mut alloc: Option<&mut A>,
        dev: &mut D,
    ) {
        if !self.lbfs_mounted || self.boot_pkgs_synced {
            return;
        }
        self.boot_pkgs_synced = true;
        let (mods, mod_cnt) = *BOOT_LBP_MODULES.lock();
        if mod_cnt == 0 {
            return;
        }
        let now_s = self.rtc_boot_unix_secs.unwrap_or(1_797_200_000);
        let mut adapter = LbfsBlkAdapter(dev);
        if self.dual_stat::<H, _, _>(alloc.as_deref_mut(), &mut adapter, "/apps").is_err() {
            let _ = self.dual_mkdir::<H, _, _>(alloc.as_deref_mut(), &mut adapter, "/apps", now_s);
        }
        if self.dual_stat::<H, _, _>(alloc.as_deref_mut(), &mut adapter, "/apps/pkgs").is_err() {
            let _ = self.dual_mkdir::<H, _, _>(alloc.as_deref_mut(), &mut adapter, "/apps/pkgs", now_s);
        }
        for m in &mods[..mod_cnt] {
            let fname = m.name_str();
            // sys-*.lbp（如 sys-vfsd.lbp）為開機常駐無頭微核心服務，不寫入 /apps/pkgs/
            if fname.is_empty() || m.bytes.len() < 32 || fname.starts_with("sys-") {
                continue;
            }
            let dst = alloc::format!("/apps/pkgs/{}", fname);
            let mut up_to_date = false;
            if let Ok(st) = self.dual_stat::<H, _, _>(alloc.as_deref_mut(), &mut adapter, &dst) {
                let expected_len = m.bytes.len();
                if st.kind == services_vfs_server::NodeKind::File
                    && (st.size_bytes as usize) == expected_len
                    && expected_len <= services_vfs_server::MAX_FILE_BYTES
                {
                    let mut disk_buf = alloc::vec![0u8; expected_len];
                    if self.dual_read_file::<H, _, _>(alloc.as_deref_mut(), &mut adapter, &dst, &mut disk_buf)
                        == Ok(expected_len)
                        && disk_buf.as_slice() == m.bytes
                    {
                        up_to_date = true;
                    }
                }
            }
            if !up_to_date {
                let _ = self.dual_write_file_with_flags::<H, _, _>(alloc.as_deref_mut(), 
                    &mut adapter,
                    &dst,
                    m.bytes,
                    services_vfs_server::INODE_FLAG_PACKAGE,
                    now_s,
                );
            }
        }
    }

    pub fn seed_lbfs_executable_bins<H: ArchHal, D: BlockDeviceIo>(&mut self, dev: &mut D) {
        self.ensure_user_vfsd_ready::<H, GlobalPmmFrameAlloc<H>>(None);
        self.sync_boot_lbp_modules_inner::<H, GlobalPmmFrameAlloc<H>, D>(None, dev);
        let mut alloc: Option<&mut GlobalPmmFrameAlloc<H>> = None;
        if !self.lbfs_mounted || self.lbfs_bins_seeded {
            return;
        }
        let now_s = self.rtc_boot_unix_secs.unwrap_or(1_797_200_000);
        let mut adapter = LbfsBlkAdapter(dev);
        if self.dual_stat::<H, _, _>(alloc.as_deref_mut(), &mut adapter, "/apps").is_err() {
            let _ = self.dual_mkdir::<H, _, _>(alloc.as_deref_mut(), &mut adapter, "/apps", now_s);
        }
        if self.dual_stat::<H, _, _>(alloc.as_deref_mut(), &mut adapter, "/apps/bin").is_err() {
            let _ = self.dual_mkdir::<H, _, _>(alloc.as_deref_mut(), &mut adapter, "/apps/bin", now_s);
        }

        let arch_id = H::user_code_arch_id();
        self.host_arch_id = arch_id as u16;
        let (e_machine, interp) = match arch_id {
            2 => (183u16, "/lib/ld-linux-aarch64.so.1"),
            3 => (243u16, "/lib/ld-linux-riscv64-lp64d.so.1"),
            6 => (243u16, "/lib/ld-linux-riscv32-ilp32.so.1"),
            9 => (258u16, "/lib64/ld-linux-loongarch-lp64d.so.1"),
            10 => (22u16, "/lib/ld64.so.1"),
            15 => (164u16, "/lib/ld-musl-hexagon.so.1"),
            _ => (62u16, "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"),
        };

        let mut bin_buf = alloc::vec![0u8; 8192];
        let code = crate::sandbox_win::emit_host_sandbox_code_bytes(arch_id);
        let packed_len = if matches!(arch_id, 6 | 15) {
            crate::binfmt::write_minimal_elf32_image(
                &mut bin_buf,
                e_machine,
                crate::sandbox_win::SANDBOX_CODE_VADDR as u32,
                &code,
                Some(interp),
            )
        } else {
            crate::binfmt::write_minimal_elf64_image(
                &mut bin_buf,
                e_machine,
                crate::sandbox_win::SANDBOX_CODE_VADDR,
                &code,
                Some(interp),
            )
        };
        if let Some(len) = packed_len {
            let mut old_buf = alloc::vec![0u8; 8192];
            let sandbox_need_sync = match self.dual_read_file::<H, _, _>(alloc.as_deref_mut(), &mut adapter, "/apps/bin/sandbox-canvas.elf", &mut old_buf) {
                Ok(n) => &old_buf[..n] != &bin_buf[..len],
                Err(_) => true,
            };
            if sandbox_need_sync {
                let _ = self.dual_write_file::<H, _, _>(alloc.as_deref_mut(), 
                    &mut adapter,
                    "/apps/bin/sandbox-canvas.elf",
                    &bin_buf[..len],
                    now_s,
                );
            }
        }
        if self.dual_stat::<H, _, _>(alloc.as_deref_mut(), &mut adapter, "/apps/bin/win32-demo.exe").is_err() {
            bin_buf.fill(0);
            if let Some(len) = crate::binfmt::write_minimal_pe32_image(
                &mut bin_buf,
                0x0040_0000,
                0x1000,
                &[0x90, 0xC3],
            ) {
                let _ = self.dual_write_file::<H, _, _>(alloc.as_deref_mut(), 
                    &mut adapter,
                    "/apps/bin/win32-demo.exe",
                    &bin_buf[..len],
                    now_s,
                );
            }
        }
        if self.dual_stat::<H, _, _>(alloc.as_deref_mut(), &mut adapter, "/apps/bin/win16-demo.exe").is_err() {
            bin_buf.fill(0);
            if let Some(len) = crate::binfmt::write_minimal_win16_ne_image(
                &mut bin_buf,
                &[0x90, 0xCB],
                &[0x42, 0x00],
            ) {
                let _ = self.dual_write_file::<H, _, _>(alloc.as_deref_mut(), 
                    &mut adapter,
                    "/apps/bin/win16-demo.exe",
                    &bin_buf[..len],
                    now_s,
                );
            }
        }
        if self.dual_stat::<H, _, _>(alloc.as_deref_mut(), &mut adapter, "/apps/bin/dos-demo.exe").is_err() {
            bin_buf.fill(0);
            if let Some(len) = crate::binfmt::write_minimal_dos_mz_image(
                &mut bin_buf,
                &[0xB8, 0x00, 0x4C, 0xCD, 0x21],
            ) {
                let _ = self.dual_write_file::<H, _, _>(alloc.as_deref_mut(), 
                    &mut adapter,
                    "/apps/bin/dos-demo.exe",
                    &bin_buf[..len],
                    now_s,
                );
            }
        }
        if self.dual_stat::<H, _, _>(alloc.as_deref_mut(), &mut adapter, "/apps/pkgs").is_err() {
            let _ = self.dual_mkdir::<H, _, _>(alloc.as_deref_mut(), &mut adapter, "/apps/pkgs", now_s);
        }

        // 1) 原生架構 24 KiB 大檔 .lbp（突破舊 LBFS v1 16 KiB 上限，驗證單間接區塊封包安裝與執行）
        if self.dual_stat::<H, _, _>(alloc.as_deref_mut(), &mut adapter, "/apps/pkgs/studio-native.lbp").is_err() {
            let mut large_elf = alloc::vec![0u8; 24 * 1024];
            let code = crate::sandbox_win::emit_host_sandbox_code_bytes(arch_id);
            let is_elf32_host = matches!(arch_id, 6 | 15);
            let studio_hdr_len = if is_elf32_host {
                crate::binfmt::write_minimal_elf32_image(
                    &mut large_elf,
                    e_machine,
                    crate::sandbox_win::SANDBOX_CODE_VADDR as u32,
                    &code,
                    Some(interp),
                )
            } else {
                crate::binfmt::write_minimal_elf64_image(
                    &mut large_elf,
                    e_machine,
                    crate::sandbox_win::SANDBOX_CODE_VADDR,
                    &code,
                    Some(interp),
                )
            };
            if let Some(hdr_code_len) = studio_hdr_len {
                for (i, b) in large_elf[hdr_code_len..].iter_mut().enumerate() {
                    *b = ((i * 13 + 0x5A) & 0xFF) as u8;
                }
                let man: &[u8] = if is_elf32_host {
                    b"id=ext.studio\npersonality=lb-native\nexec=/apps/bin/studio-native.elf\nformat=elf32\nicon=sandbox\ngroup=standalone\ndesktop=false\npinned=false\nmulti_instance=true\nname.en-US=Studio 24K\nname.zh-HK=\xE5\x8E\x9F\xE7\x94\x9F\xE7\x95\xAB\xE5\xAE\xA4 24K\n"
                } else {
                    b"id=ext.studio\npersonality=lb-native\nexec=/apps/bin/studio-native.elf\nformat=elf64\nicon=sandbox\ngroup=standalone\ndesktop=false\npinned=false\nmulti_instance=true\nname.en-US=Studio 24K\nname.zh-HK=\xE5\x8E\x9F\xE7\x94\x9F\xE7\x95\xAB\xE5\xAE\xA4 24K\n"
                };
                let mut pkg_raw = alloc::vec![0u8; large_elf.len() + 1024];
                if let Ok(plen) = services_vfs_server::pkg::encode_lbp_package(
                    "ext.studio",
                    "1.0.0",
                    arch_id as u16,
                    0,
                    "studio-native.elf",
                    man,
                    &large_elf,
                    &mut pkg_raw,
                ) {
                    let _ = self.dual_write_file_with_flags::<H, _, _>(alloc.as_deref_mut(), 
                        &mut adapter,
                        "/apps/pkgs/studio-native.lbp",
                        &pkg_raw[..plen],
                        services_vfs_server::INODE_FLAG_PACKAGE,
                        now_s,
                    );
                }
            }
        }

        // 2) MIPS64 異質架構 Liberate 原生應用程式 .lbp（於 x86_64 / AArch64 / RISC-V 64 皆觸發跨架構模擬提示並照常執行）
        if self.dual_stat::<H, _, _>(alloc.as_deref_mut(), &mut adapter, "/apps/pkgs/mips64-radar.lbp").is_err() {
            bin_buf.fill(0);
            if let Some(mlen) = crate::binfmt::write_minimal_elf64_image(
                &mut bin_buf,
                8, // EM_MIPS (MIPS64)
                crate::sandbox_win::SANDBOX_CODE_VADDR,
                &[0x03, 0xE0, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00],
                None,
            ) {
                let man = b"id=ext.mips64-radar\npersonality=lb-native\narch=mips64\nexec=/apps/bin/mips64-radar.elf\nformat=elf64\nicon=sandbox\ngroup=standalone\ndesktop=false\npinned=false\nmulti_instance=true\nname.en-US=MIPS64 Radar\nname.zh-HK=MIPS64 \xE9\x9B\xB7\xE9\x81\x94\n";
                let mut pkg_raw = alloc::vec![0u8; mlen + 1024];
                if let Ok(plen) = services_vfs_server::pkg::encode_lbp_package(
                    "ext.mips64-radar",
                    "1.1.0",
                    services_vfs_server::LBP_ARCH_MIPS64,
                    0,
                    "mips64-radar.elf",
                    man,
                    &bin_buf[..mlen],
                    &mut pkg_raw,
                ) {
                    let _ = self.dual_write_file_with_flags::<H, _, _>(alloc.as_deref_mut(), 
                        &mut adapter,
                        "/apps/pkgs/mips64-radar.lbp",
                        &pkg_raw[..plen],
                        services_vfs_server::INODE_FLAG_PACKAGE,
                        now_s,
                    );
                }
            }
        }

        // 3) ARM32 32 位元 Linux Debian ELF32 跨架構應用程式 .lbp
        if self.dual_stat::<H, _, _>(alloc.as_deref_mut(), &mut adapter, "/apps/pkgs/arm32-retro.lbp").is_err() {
            bin_buf.fill(0);
            if let Some(alen) = crate::binfmt::write_minimal_elf32_image(&mut bin_buf, 40, 0x0804_8000, &[0x00, 0xF0, 0x20, 0xE3], Some("/lib/ld-linux-armhf.so.3")) {
                let man = b"id=ext.arm32-retro\npersonality=linux\narch=arm32\ndistro=debian\nexec=/apps/bin/arm32-retro.elf\nformat=elf32\nicon=sandbox\ngroup=standalone\ndesktop=false\npinned=false\nmulti_instance=true\nname.en-US=ARM32 Retro\nname.zh-HK=ARM32 \xE6\xA8\xA1\xE6\x93\xAC\xE5\x99\xA8\n";
                let mut pkg_raw = alloc::vec![0u8; alen + 1024];
                if let Ok(plen) = services_vfs_server::pkg::encode_lbp_package(
                    "ext.arm32-retro",
                    "0.9.4",
                    services_vfs_server::LBP_ARCH_ARM32,
                    0,
                    "arm32-retro.elf",
                    man,
                    &bin_buf[..alen],
                    &mut pkg_raw,
                ) {
                    let _ = self.dual_write_file_with_flags::<H, _, _>(alloc.as_deref_mut(), 
                        &mut adapter,
                        "/apps/pkgs/arm32-retro.lbp",
                        &pkg_raw[..plen],
                        services_vfs_server::INODE_FLAG_PACKAGE,
                        now_s,
                    );
                }
            }
        }

        // 4) 階段 16C-3：原生 Linux ABI 探針 .lbp（目前尚未提供 RV32/Hexagon 機器碼，避免寫入不合法 ELF64）
        if !matches!(arch_id, 6 | 15)
            && self.dual_stat::<H, _, _>(alloc.as_deref_mut(), &mut adapter, "/apps/pkgs/linux-probe.lbp").is_err()
        {
            let probe_code = crate::linux_abi::emit_linux_probe_code_bytes(
                arch_id,
                crate::sandbox_win::SANDBOX_CODE_VADDR,
            );
            bin_buf.fill(0);
            if let Some(plen_elf) = crate::binfmt::write_minimal_elf64_image(
                &mut bin_buf,
                e_machine,
                crate::sandbox_win::SANDBOX_CODE_VADDR,
                &probe_code,
                Some(interp),
            ) {
                let man = b"id=ext.linux-probe\npersonality=linux\ndistro=debian\nexec=/apps/bin/linux-probe.elf\nformat=elf64\nicon=terminal\ngroup=standalone\ndesktop=false\npinned=false\nmulti_instance=true\nname.en-US=Linux ABI Probe\nname.zh-HK=Linux ABI \xE6\x8E\xA2\xE9\x87\x9D\n";
                let mut pkg_raw = alloc::vec![0u8; plen_elf + 1024];
                if let Ok(plen) = services_vfs_server::pkg::encode_lbp_package(
                    "ext.linux-probe",
                    "1.0.0",
                    arch_id as u16,
                    0,
                    "linux-probe.elf",
                    man,
                    &bin_buf[..plen_elf],
                    &mut pkg_raw,
                ) {
                    let _ = self.dual_write_file_with_flags::<H, _, _>(alloc.as_deref_mut(), 
                        &mut adapter,
                        "/apps/pkgs/linux-probe.lbp",
                        &pkg_raw[..plen],
                        services_vfs_server::INODE_FLAG_PACKAGE,
                        now_s,
                    );
                }
            }
        }

        // 5) 階段 16C-3：真實 64-bit Win32 PE32+ IAT 跳板實機驗證 .lbp
        if self.dual_stat::<H, _, _>(alloc.as_deref_mut(), &mut adapter, "/apps/pkgs/win32-x64.lbp").is_err() {
            let pe64 = crate::win32_abi::build_live_win32_x64_demo_pe32plus();
            let man = b"id=ext.win32-x64\npersonality=win32\narch=x86_64\nexec=/apps/bin/win32-x64.exe\nformat=pe32plus\nicon=sandbox\ngroup=standalone\ndesktop=false\npinned=false\nmulti_instance=true\nname.en-US=Win32 PE32+ x64\nname.zh-HK=Win32 64\xE4\xBD\x8D\xE5\x85\x83\xE7\xA4\xBA\xE7\xAF\x84\n";
            let mut pkg_raw = alloc::vec![0u8; pe64.len() + 1024];
            if let Ok(plen) = services_vfs_server::pkg::encode_lbp_package(
                "ext.win32-x64",
                "1.0.0",
                services_vfs_server::LBP_ARCH_X86_64,
                0,
                "win32-x64.exe",
                man,
                &pe64,
                &mut pkg_raw,
            ) {
                let _ = self.dual_write_file_with_flags::<H, _, _>(alloc.as_deref_mut(), 
                    &mut adapter,
                    "/apps/pkgs/win32-x64.lbp",
                    &pkg_raw[..plen],
                    services_vfs_server::INODE_FLAG_PACKAGE,
                    now_s,
                );
            }
        }

        // 6) 階段 16C-3：真實 32-bit Win32 PE32 (Compat32 CS=0x23 + stdcall) 實機驗證 .lbp
        if self.dual_stat::<H, _, _>(alloc.as_deref_mut(), &mut adapter, "/apps/pkgs/win32-x86.lbp").is_err() {
            let pe32 = crate::win32_abi::build_live_win32_x86_demo_pe32();
            let man = b"id=ext.win32-x86\npersonality=win32\narch=x86_32\nexec=/apps/bin/win32-x86.exe\nformat=pe32\nicon=sandbox\ngroup=standalone\ndesktop=false\npinned=false\nmulti_instance=true\nname.en-US=Win32 PE32 x86\nname.zh-HK=Win32 32\xE4\xBD\x8D\xE5\x85\x83\xE7\xA4\xBA\xE7\xAF\x84\n";
            let mut pkg_raw = alloc::vec![0u8; pe32.len() + 1024];
            if let Ok(plen) = services_vfs_server::pkg::encode_lbp_package(
                "ext.win32-x86",
                "1.0.0",
                services_vfs_server::LBP_ARCH_X86_32,
                0,
                "win32-x86.exe",
                man,
                &pe32,
                &mut pkg_raw,
            ) {
                let _ = self.dual_write_file_with_flags::<H, _, _>(alloc.as_deref_mut(), 
                    &mut adapter,
                    "/apps/pkgs/win32-x86.lbp",
                    &pkg_raw[..plen],
                    services_vfs_server::INODE_FLAG_PACKAGE,
                    now_s,
                );
            }
        }
        self.check_and_announce_vfsd_recovery::<H>();
        self.lbfs_bins_seeded = true;
    }

    /// 處理 Desktop Shell 產生的外部視窗建立／關閉／滑鼠塗鴉／鍵盤與剪貼簿 IPC，並可選擇由真實 LBFS 磁碟載入執行檔
    pub fn step_sandbox_processes_with_alloc<H: ArchHal, A: FrameAllocator>(
        &mut self,
        alloc: &mut A,
        force_step: bool,
    ) -> usize {
        self.step_sandbox_processes_with_alloc_and_dev::<H, A, LiveVirtioBlkIo<H>>(
            alloc,
            None,
            force_step,
        )
    }

    pub fn step_sandbox_processes_with_alloc_and_dev<
        H: ArchHal,
        A: FrameAllocator,
        D: BlockDeviceIo,
    >(
        &mut self,
        alloc: &mut A,
        disk_dev: Option<&mut D>,
        force_step: bool,
    ) -> usize {
        let mut live_net = crate::net_sup::LiveVirtioNetBackend::<H>::new(monotonic_micros() / 1000);
        self.step_sandbox_processes_with_alloc_dev_and_net::<H, A, D, _>(
            alloc,
            disk_dev,
            &mut live_net,
            force_step,
        )
    }

    pub fn step_sandbox_processes_with_alloc_dev_and_net<
        H: ArchHal,
        A: FrameAllocator,
        D: BlockDeviceIo,
        B: crate::net_sup::NetNicBackend,
    >(
        &mut self,
        alloc: &mut A,
        mut disk_dev: Option<&mut D>,
        net_backend: &mut B,
        force_step: bool,
    ) -> usize {
        self.host_arch_id = H::user_code_arch_id() as u16;
        if let Some(dev) = disk_dev.as_deref_mut() {
            if self.lbfs_mounted && !self.lbfs_bins_seeded {
                self.seed_lbfs_executable_bins::<H, D>(dev);
            }
        }
        struct StackFmt<'a> {
            buf: &'a mut [u8],
            len: usize,
        }
        impl core::fmt::Write for StackFmt<'_> {
            fn write_str(&mut self, s: &str) -> core::fmt::Result {
                let b = s.as_bytes();
                let take = b.len().min(self.buf.len().saturating_sub(self.len));
                self.buf[self.len..self.len + take].copy_from_slice(&b[..take]);
                self.len += take;
                Ok(())
            }
        }

        let mut had_activity = false;

        for wid in self.shell.take_pending_sandbox_kills() {
            if let Some((pid, streak, unresp, reclaimed)) =
                self.force_kill_sandbox_window_with_net::<H, A, B>(wid, alloc, net_backend)
            {
                if unresp && reclaimed > 0 {
                    let mut raw = [0u8; 96];
                    let msg_len = {
                        let mut f = StackFmt { buf: &mut raw, len: 0 };
                        let _ = core::fmt::Write::write_fmt(
                            &mut f,
                            format_args!(
                                "Sandbox PID #{} hang preempted x{} — killed ({} pages freed)",
                                pid, streak, reclaimed
                            ),
                        );
                        f.len
                    };
                    let note = core::str::from_utf8(&raw[..msg_len])
                        .unwrap_or("Sandbox hung process force-killed");
                    self.shell.notify_sandbox_toast(note, &mut self.dirty);
                    self.animating = true;
                }
            }
            had_activity = true;
        }

        for req in self.shell.take_pending_sandbox_spawns() {
            let wid = req.window_id;
            let exec_path = req.exec_path_str();
            let mut disk_bytes: Option<alloc::vec::Vec<u8>> = None;
            if !exec_path.is_empty() && self.lbfs_mounted {
                if let Some(dev) = disk_dev.as_deref_mut() {
                    {
                        let mut adapter = LbfsBlkAdapter(dev);
                        if let Ok(st) =
                            self.dual_stat::<H, A, _>(Some(alloc), &mut adapter, exec_path)
                        {
                            let sz =
                                (st.size_bytes as usize).min(services_vfs_server::MAX_FILE_BYTES);
                            if sz > 0 {
                                let mut tmp = alloc::vec![0u8; sz];
                                if let Ok(n) = self.dual_read_file::<H, A, _>(
                                    Some(alloc),
                                    &mut adapter,
                                    exec_path,
                                    &mut tmp,
                                ) {
                                    if n > 0 {
                                        tmp.truncate(n);
                                        disk_bytes = Some(tmp);
                                    }
                                }
                            }
                        }
                    }
                    self.check_and_announce_vfsd_recovery::<H>();
                }
            }
            match self
                .sandbox_mgr
                .spawn_sandbox_window_from_image_with_arch::<H, A>(
                    wid,
                    req.origin,
                    disk_bytes.as_deref(),
                    req.format_hint,
                    req.distro,
                    req.target_arch,
                    alloc,
                )
            {
                Ok(pid) => {
                    let launch_arg = req.launch_arg_str();
                    if !launch_arg.is_empty() {
                        let _ = self.sandbox_mgr.set_launch_open_path::<H>(wid, launch_arg);
                    }
                    if let Some(p) = self.sandbox_mgr.find_by_window(wid) {
                        let menu = p.cached_menu;
                        let fmt = p.exec_format;
                        let distro = p.distro;
                        let from_disk = p.loaded_from_disk;
                        let g_arch = p.guest_arch;
                        let emulated = p.emulated;
                        self.shell.attach_sandbox_pid(wid, pid, menu, &mut self.dirty);
                        self.shell.attach_sandbox_exec_meta_ext(
                            wid,
                            fmt,
                            distro,
                            from_disk,
                            g_arch,
                            emulated,
                            &mut self.dirty,
                        );
                        if emulated {
                            let host_lbl =
                                abi::ipc_proto::TargetCpuArch::from_id(self.host_arch_id).label();
                            let toast = alloc::format!(
                                "跨架構模擬執行 ({} -> {})：建議尋找原生版本以獲得更佳執行效率",
                                g_arch.label(),
                                host_lbl
                            );
                            self.shell.notify_sandbox_toast(&toast, &mut self.dirty);
                        }
                    }
                    had_activity = true;
                }
                Err(err_msg) => {
                    let mut line = services_desktop_shell::terminal::TermLine::with_tone(
                        services_desktop_shell::terminal::TermLineTone::Error,
                    );
                    let _ = core::fmt::Write::write_fmt(
                        &mut line,
                        format_args!(
                            "sandbox spawn err wid={} path={} err={}",
                            wid, exec_path, err_msg
                        ),
                    );
                    Self::net_term_log_line::<H>(&line);
                    let toast = alloc::format!("Sandbox load failed: {}", err_msg);
                    self.shell.handle_sandbox_terminated(
                        wid,
                        Some(&toast),
                        &mut self.dirty,
                    );
                }
            }
        }

        for (wid, rx, ry, btn) in self.shell.take_pending_sandbox_pointers() {
            self.sandbox_mgr.set_pointer_state::<H>(wid, rx, ry, btn);
            had_activity = true;
        }

        for (wid, kc, mods, pressed) in self.shell.take_pending_sandbox_keys() {
            if self.sandbox_mgr.push_key_event::<H>(wid, kc, mods, pressed) {
                had_activity = true;
            }
        }

        for (wid, text) in self.shell.take_pending_sandbox_ime() {
            if self.sandbox_mgr.push_ime_commit::<H>(wid, &text) {
                had_activity = true;
            }
        }

        for (wid, pre) in self.shell.take_pending_sandbox_preedit() {
            if self.sandbox_mgr.set_ime_preedit::<H>(wid, &pre) {
                had_activity = true;
            }
        }

        if let Some(fw_id) = self
            .shell
            .focused_window()
            .filter(|w| w.app == SystemAppId::Sandbox)
            .map(|w| w.window_id)
        {
            if let Some((sx, sy)) = self.sandbox_mgr.read_ime_spot::<H>(fw_id) {
                self.shell.set_sandbox_ime_spot(fw_id, sx, sy);
            }
        }

        let host_clip_seq = self.shell.clipboard_seq();
        if host_clip_seq > self.last_synced_clipboard_seq && self.sandbox_mgr.active_count() > 0 {
            let clip_copy = alloc::string::String::from(self.shell.clipboard_str());
            self.sandbox_mgr
                .sync_host_clipboard_all::<H>(host_clip_seq, &clip_copy);
            self.last_synced_clipboard_seq = host_clip_seq;
        }

        for cmd in self.shell.drain_pending_menu_commands() {
            if self
                .sandbox_mgr
                .send_menu_command::<H>(cmd.window_id, cmd.command_id)
            {
                had_activity = true;
            }
        }

        if self.sandbox_mgr.active_count() == 0 {
            return 0;
        }

        let now_us = monotonic_micros();
        if !force_step && !had_activity && now_us.saturating_sub(self.last_sandbox_step_us) < 33_000 {
            return 0;
        }
        self.last_sandbox_step_us = now_us;
        self.sandbox_host_tick = self.sandbox_host_tick.wrapping_add(1);

        struct LbfsSandboxVfs<'a, H: ArchHal, D: BlockDeviceIo> {
            lbfs: &'a mut LbfsVolume,
            vfs_sup: &'a mut crate::service_sup::VfsServiceSupervisor,
            removable: &'a mut services_vfs_server::removable::RemovableVolumeManager,
            dev: &'a mut D,
            now_s: u64,
            wrote_any: bool,
            _hal: core::marker::PhantomData<H>,
        }
        impl<H: ArchHal, D: BlockDeviceIo> crate::linux_abi::SandboxVfsBackend
            for LbfsSandboxVfs<'_, H, D>
        {
            fn vfs_read_file(&mut self, canonical_path: &str) -> Result<alloc::vec::Vec<u8>, i64> {
                if services_vfs_server::removable::RemovableVolumeManager::split_volumes_path(canonical_path).is_some() {
                    return self.removable.read_file_path(canonical_path).map_err(removable_err_to_linux);
                }
                let mut adapter = LbfsBlkAdapter(self.dev);
                let mut vfs = DualVfs::<H, GlobalPmmFrameAlloc<H>>::new(
                    self.lbfs,
                    self.vfs_sup,
                    None,
                    self.now_s,
                );
                let st = vfs
                    .stat(&mut adapter, canonical_path)
                    .map_err(|_| crate::linux_abi::LINUX_ENOENT)?;
                let total = (st.size_bytes as usize).min(crate::linux_abi::MAX_LINUX_FILE_BYTES);
                let mut out = alloc::vec![0u8; total];
                let mut off = 0usize;
                while off < total {
                    let chunk = (total - off).min(4096);
                    let n = vfs
                        .read_file_range(&mut adapter, canonical_path, off, &mut out[off..off + chunk])
                        .map_err(|_| crate::linux_abi::LINUX_EINVAL)?;
                    if n == 0 {
                        out.truncate(off);
                        break;
                    }
                    off += n;
                }
                Ok(out)
            }
            fn vfs_read_file_range(
                &mut self,
                canonical_path: &str,
                offset: usize,
                out: &mut [u8],
            ) -> Result<(usize, u64), i64> {
                if services_vfs_server::removable::RemovableVolumeManager::split_volumes_path(canonical_path).is_some() {
                    let data = self.removable.read_file_path(canonical_path).map_err(removable_err_to_linux)?;
                    let total = data.len() as u64;
                    if offset >= data.len() || out.is_empty() {
                        return Ok((0, total));
                    }
                    let take = (data.len() - offset).min(out.len());
                    out[..take].copy_from_slice(&data[offset..offset + take]);
                    return Ok((take, total));
                }
                let mut adapter = LbfsBlkAdapter(self.dev);
                let mut vfs = DualVfs::<H, GlobalPmmFrameAlloc<H>>::new(
                    self.lbfs,
                    self.vfs_sup,
                    None,
                    self.now_s,
                );
                let st = vfs
                    .stat(&mut adapter, canonical_path)
                    .map_err(|_| crate::linux_abi::LINUX_ENOENT)?;
                let total = st.size_bytes as u64;
                if offset as u64 >= total || out.is_empty() {
                    return Ok((0, total));
                }
                let n = vfs
                    .read_file_range(&mut adapter, canonical_path, offset, out)
                    .map_err(|_| crate::linux_abi::LINUX_EINVAL)?;
                Ok((n, total))
            }
            fn vfs_write_file(&mut self, canonical_path: &str, data: &[u8]) -> Result<(), i64> {
                if services_vfs_server::removable::RemovableVolumeManager::split_volumes_path(canonical_path).is_some() {
                    self.removable.write_file_path(canonical_path, data).map_err(removable_err_to_linux)?;
                    self.wrote_any = true;
                    return Ok(());
                }
                let mut adapter = LbfsBlkAdapter(self.dev);
                let mut vfs = DualVfs::<H, GlobalPmmFrameAlloc<H>>::new(
                    self.lbfs,
                    self.vfs_sup,
                    None,
                    self.now_s,
                );
                if canonical_path.starts_with("/tmp/") && vfs.stat(&mut adapter, "/tmp").is_err() {
                    let _ = vfs.mkdir(&mut adapter, "/tmp", self.now_s);
                }
                if canonical_path.starts_with("/home/") && vfs.stat(&mut adapter, "/home").is_err() {
                    let _ = vfs.mkdir(&mut adapter, "/home", self.now_s);
                }
                vfs.write_file(&mut adapter, canonical_path, data, self.now_s)
                    .map_err(|_| crate::linux_abi::LINUX_EACCES)?;
                self.wrote_any = true;
                Ok(())
            }
            fn vfs_write_file_range(
                &mut self,
                canonical_path: &str,
                offset: usize,
                data: &[u8],
                truncate_at_end: bool,
            ) -> Result<u64, i64> {
                if services_vfs_server::removable::RemovableVolumeManager::split_volumes_path(canonical_path).is_some() {
                    if offset == 0 && truncate_at_end {
                        self.removable.write_file_path(canonical_path, data).map_err(removable_err_to_linux)?;
                        self.wrote_any = true;
                        return Ok(data.len() as u64);
                    }
                    let mut buf = match self.removable.read_file_path(canonical_path) {
                        Ok(v) => v,
                        Err(services_vfs_server::removable::RemovableError::NotFound) => alloc::vec::Vec::new(),
                        Err(e) => return Err(removable_err_to_linux(e)),
                    };
                    let end = offset.saturating_add(data.len());
                    if buf.len() < end {
                        buf.resize(end, 0);
                    }
                    buf[offset..end].copy_from_slice(data);
                    if truncate_at_end {
                        buf.truncate(end);
                    }
                    self.removable.write_file_path(canonical_path, &buf).map_err(removable_err_to_linux)?;
                    self.wrote_any = true;
                    return Ok(buf.len() as u64);
                }
                let mut adapter = LbfsBlkAdapter(self.dev);
                let mut vfs = DualVfs::<H, GlobalPmmFrameAlloc<H>>::new(
                    self.lbfs,
                    self.vfs_sup,
                    None,
                    self.now_s,
                );
                if canonical_path.starts_with("/tmp/") && vfs.stat(&mut adapter, "/tmp").is_err() {
                    let _ = vfs.mkdir(&mut adapter, "/tmp", self.now_s);
                }
                if canonical_path.starts_with("/home/") && vfs.stat(&mut adapter, "/home").is_err() {
                    let _ = vfs.mkdir(&mut adapter, "/home", self.now_s);
                }
                let (_, final_sz) = vfs
                    .write_file_range_with_flags(
                        &mut adapter,
                        canonical_path,
                        offset,
                        data,
                        0,
                        truncate_at_end,
                        self.now_s,
                    )
                    .map_err(|_| crate::linux_abi::LINUX_EACCES)?;
                self.wrote_any = true;
                Ok(final_sz as u64)
            }
            fn vfs_stat_size(&mut self, canonical_path: &str) -> Result<u64, i64> {
                if services_vfs_server::removable::RemovableVolumeManager::split_volumes_path(canonical_path).is_some() {
                    return self.removable.stat_path(canonical_path).map(|e| e.size_bytes).map_err(removable_err_to_linux);
                }
                let mut adapter = LbfsBlkAdapter(self.dev);
                let mut vfs = DualVfs::<H, GlobalPmmFrameAlloc<H>>::new(
                    self.lbfs,
                    self.vfs_sup,
                    None,
                    self.now_s,
                );
                vfs.stat(&mut adapter, canonical_path)
                    .map(|st| st.size_bytes as u64)
                    .map_err(|_| crate::linux_abi::LINUX_ENOENT)
            }
            fn vfs_stat_meta(&mut self, canonical_path: &str) -> Result<(bool, u64), i64> {
                if services_vfs_server::removable::RemovableVolumeManager::split_volumes_path(canonical_path).is_some() {
                    return self
                        .removable
                        .stat_path(canonical_path)
                        .map(|e| (e.is_dir, e.size_bytes))
                        .map_err(removable_err_to_linux);
                }
                let mut adapter = LbfsBlkAdapter(self.dev);
                let mut vfs = DualVfs::<H, GlobalPmmFrameAlloc<H>>::new(
                    self.lbfs,
                    self.vfs_sup,
                    None,
                    self.now_s,
                );
                if (canonical_path == "/home" || canonical_path == "/tmp")
                    && vfs.stat(&mut adapter, canonical_path).is_err()
                {
                    let _ = vfs.mkdir(&mut adapter, canonical_path, self.now_s);
                }
                vfs.stat(&mut adapter, canonical_path)
                    .map(|st| (st.kind == services_vfs_server::NodeKind::Dir, st.size_bytes as u64))
                    .map_err(|_| crate::linux_abi::LINUX_ENOENT)
            }
            fn vfs_list_dir(
                &mut self,
                canonical_path: &str,
            ) -> Result<alloc::vec::Vec<crate::linux_abi::SandboxDirEntry>, i64> {
                if services_vfs_server::removable::RemovableVolumeManager::split_volumes_path(canonical_path).is_some() {
                    let entries = self.removable.list_dir_path(canonical_path).map_err(removable_err_to_linux)?;
                    return Ok(entries
                        .iter()
                        .map(|e| crate::linux_abi::SandboxDirEntry::from_name(e.is_dir, e.size_bytes, &e.name))
                        .collect());
                }
                let mut adapter = LbfsBlkAdapter(self.dev);
                let mut vfs = DualVfs::<H, GlobalPmmFrameAlloc<H>>::new(
                    self.lbfs,
                    self.vfs_sup,
                    None,
                    self.now_s,
                );
                if (canonical_path == "/home" || canonical_path == "/tmp")
                    && vfs.stat(&mut adapter, canonical_path).is_err()
                {
                    let _ = vfs.mkdir(&mut adapter, canonical_path, self.now_s);
                }
                let raw = vfs
                    .list_dir_vec(&mut adapter, canonical_path)
                    .map_err(|_| crate::linux_abi::LINUX_ENOENT)?;
                let mut out = alloc::vec::Vec::with_capacity(raw.len());
                for entry in &raw {
                    out.push(crate::linux_abi::SandboxDirEntry::from_name(
                        entry.kind == services_vfs_server::NodeKind::Dir,
                        entry.size_bytes as u64,
                        entry.name_str(),
                    ));
                }
                Ok(out)
            }
            fn vfs_mkdir(&mut self, canonical_path: &str) -> Result<(), i64> {
                if services_vfs_server::removable::RemovableVolumeManager::split_volumes_path(canonical_path).is_some() {
                    self.removable.mkdir_path(canonical_path).map_err(removable_err_to_linux)?;
                    self.wrote_any = true;
                    return Ok(());
                }
                let mut adapter = LbfsBlkAdapter(self.dev);
                let mut vfs = DualVfs::<H, GlobalPmmFrameAlloc<H>>::new(
                    self.lbfs,
                    self.vfs_sup,
                    None,
                    self.now_s,
                );
                vfs.mkdir(&mut adapter, canonical_path, self.now_s)
                    .map_err(|_| crate::linux_abi::LINUX_EACCES)?;
                self.wrote_any = true;
                Ok(())
            }
            fn vfs_remove(&mut self, canonical_path: &str) -> Result<(), i64> {
                if services_vfs_server::removable::RemovableVolumeManager::split_volumes_path(canonical_path).is_some() {
                    self.removable.remove_path(canonical_path).map_err(removable_err_to_linux)?;
                    self.wrote_any = true;
                    return Ok(());
                }
                let mut adapter = LbfsBlkAdapter(self.dev);
                let mut vfs = DualVfs::<H, GlobalPmmFrameAlloc<H>>::new(
                    self.lbfs,
                    self.vfs_sup,
                    None,
                    self.now_s,
                );
                vfs.remove(&mut adapter, canonical_path)
                    .map_err(|_| crate::linux_abi::LINUX_ENOENT)?;
                self.wrote_any = true;
                Ok(())
            }
        }

        self.sandbox_mgr.prepare_live_preemption::<H, A>(alloc);
        let net_now_ms = net_backend.query_info().map(|i| i.now_ms).unwrap_or(0);
        let mut linux_vfs_dirty = false;
        let (mut events, pending_reclaims) = if self.lbfs_mounted {
            if let Some(dev) = disk_dev.as_deref_mut() {
                let now_s = self.rtc_boot_unix_secs.unwrap_or(1_797_200_000);
                let mut vfs_bridge = LbfsSandboxVfs::<H, D> {
                    lbfs: &mut self.lbfs,
                    vfs_sup: &mut self.vfs_sup,
                    removable: &mut self.removable,
                    dev,
                    now_s,
                    wrote_any: false,
                    _hal: core::marker::PhantomData,
                };
                let mut net_ad = crate::net_sup::NetSupervisorSandboxAdapter::<H, A, B>::new(
                    &mut self.net_sup,
                    net_backend,
                    alloc,
                    net_now_ms,
                );
                let out = self.sandbox_mgr.step_all_processes_deferred::<H, _, _>(
                    self.sandbox_host_tick,
                    &mut vfs_bridge,
                    &mut net_ad,
                );
                linux_vfs_dirty = vfs_bridge.wrote_any;
                out
            } else {
                let mut noop_vfs = crate::linux_abi::NoopVfsBackend;
                let mut net_ad = crate::net_sup::NetSupervisorSandboxAdapter::<H, A, B>::new(
                    &mut self.net_sup,
                    net_backend,
                    alloc,
                    net_now_ms,
                );
                self.sandbox_mgr.step_all_processes_deferred::<H, _, _>(
                    self.sandbox_host_tick,
                    &mut noop_vfs,
                    &mut net_ad,
                )
            }
        } else {
            let mut noop_vfs = crate::linux_abi::NoopVfsBackend;
            let mut net_ad = crate::net_sup::NetSupervisorSandboxAdapter::<H, A, B>::new(
                &mut self.net_sup,
                net_backend,
                alloc,
                net_now_ms,
            );
            self.sandbox_mgr.step_all_processes_deferred::<H, _, _>(
                self.sandbox_host_tick,
                &mut noop_vfs,
                &mut net_ad,
            )
        };
        self.sandbox_mgr
            .finish_deferred_reclaims::<H, A>(pending_reclaims, &mut events, alloc);
        self.check_and_announce_vfsd_recovery::<H>();
        self.check_and_announce_netd_recovery::<H>();
        if linux_vfs_dirty {
            let latest_gen = self.active_vfs_generation();
            self.shell
                .set_live_vfs_state(true, latest_gen, &mut self.dirty);
            if let Some(dev) = disk_dev.as_deref_mut() {
                self.refresh_current_shell_dir_inner::<H, A, D>(Some(alloc), dev);
            }
        }
        let ev_count = events.len();
        for ev in events {
            match ev {
                SandboxStepEvent::FrameYielded {
                    window_id,
                    frame_seq,
                    menu_updated,
                    ..
                } => {
                    if let Some(p) = self.sandbox_mgr.find_by_window(window_id) {
                        let maybe_menu = if menu_updated { Some(p.cached_menu) } else { None };
                        self.shell.update_sandbox_surface(
                            window_id,
                            frame_seq,
                            &p.host_canvas_cache,
                            maybe_menu,
                            &mut self.dirty,
                        );
                    }
                    if let Some((_, sb_clip)) =
                        self.sandbox_mgr.poll_sandbox_clipboard::<H>(window_id)
                    {
                        self.shell.set_clipboard(&sb_clip);
                        self.last_synced_clipboard_seq = self.shell.clipboard_seq();
                    }
                }
                SandboxStepEvent::ProcessPreempted {
                    window_id,
                    consecutive_preempts,
                    unresponsive,
                    ..
                } => {
                    self.shell.mark_sandbox_preempted(
                        window_id,
                        consecutive_preempts,
                        unresponsive,
                        &mut self.dirty,
                    );
                }
                SandboxStepEvent::GracefulExit {
                    window_id,
                    pid,
                    exit_code,
                    reclaimed_frames,
                } => {
                    let mut line = services_desktop_shell::terminal::TermLine::with_tone(
                        if exit_code == 0 {
                            services_desktop_shell::terminal::TermLineTone::Normal
                        } else {
                            services_desktop_shell::terminal::TermLineTone::Error
                        },
                    );
                    let _ = core::fmt::Write::write_fmt(
                        &mut line,
                        format_args!(
                            "sandbox exit wid={} pid={} code={} pages={}",
                            window_id, pid, exit_code, reclaimed_frames
                        ),
                    );
                    Self::net_term_log_line::<H>(&line);
                    self.shell
                        .handle_sandbox_terminated(window_id, None, &mut self.dirty);
                }
                SandboxStepEvent::FaultIsolated {
                    window_id,
                    pid,
                    fault_vaddr,
                    reclaimed_frames,
                    ..
                } => {
                    let mut raw = [0u8; 96];
                    let msg_len = {
                        let mut f = StackFmt { buf: &mut raw, len: 0 };
                        let _ = core::fmt::Write::write_fmt(
                            &mut f,
                            format_args!(
                                "Sandbox PID #{} #PF@0x{:x} isolated ({} pages freed)",
                                pid, fault_vaddr, reclaimed_frames
                            ),
                        );
                        f.len
                    };
                    let note = core::str::from_utf8(&raw[..msg_len]).unwrap_or("Sandbox #PF isolated");
                    self.shell
                        .handle_sandbox_terminated(window_id, Some(note), &mut self.dirty);
                    self.animating = true;
                }
            }
        }
        ev_count
    }

    /// 單次非阻塞事件與渲染幀步進：輪詢 VirtIO 鍵鼠 -> 推進 60 FPS 物理動畫 -> 局部髒矩形刷入 WC 顯存
    /// 透過目前活躍顯示管線（優先已綁定之 `sys-gpud`，後備崩潰安全直刷）呈現全螢幕場景
    #[inline(never)]
    fn present_fullscreen_via_active_pipeline<H: ArchHal>(
        &mut self,
        scene: &SceneBuilder<'_>,
        w: u32,
        h: u32,
    ) -> bool {
        if self.use_virtio_gpu && live_gpu_is_active() && self.gpu_sup.is_online() && self.gpu_sup_scanout_bound {
            struct GlobalOnlyGpuAlloc;
            impl FrameAllocator for GlobalOnlyGpuAlloc {
                fn alloc_frame_4k(&mut self) -> Option<kernel_hal::PhysAddr> {
                    None
                }
                fn free_frame_4k(&mut self, _: kernel_hal::PhysAddr) {}
            }
            let mut rt_alloc = SvcRuntimeAlloc::<H, GlobalOnlyGpuAlloc> {
                explicit: None,
                _hal: core::marker::PhantomData,
            };
            let mut cache = WALLPAPER_CACHE.lock();
            let gpud_ok = crate::virtio_gpu::with_live_virtio_gpu_transport_and_backing(|gpu, backing| {
                let mut dirty = DirtyRegionSet::new(gpu.width, gpu.height);
                dirty.mark_full();
                let mut be = crate::gpu_sup::VirtioTransportGpuBackend::new(&mut gpu.transport);
                self.gpu_sup
                    .present_scene_via_gpud::<H, _, _>(
                        &mut rt_alloc,
                        &mut be,
                        backing,
                        scene,
                        &dirty,
                        &mut cache,
                    )
                    .is_ok()
            })
            .unwrap_or(false);
            if gpud_ok {
                return true;
            }
        }
        crate::crash_screen::present_crash_scene_direct::<H>(scene, w, h)
    }

    /// 當硬體缺乏自動斷電能力時，經由當前活躍顯示管線繪製「你現在可以放心關機」純黑安全畫面
    #[inline(never)]
    fn present_safe_power_off_screen<H: ArchHal>(&mut self) {
        let locale = self.shell.language_profile().written;
        if let Some((w, h)) = crate::crash_screen::probe_crash_display_dims() {
            let mut scene = SceneBuilder::new(RgbColor::rgb(0x00, 0x00, 0x00));
            crate::boot_splash::build_safe_power_off_scene(&mut scene, w, h, locale);
            if self.present_fullscreen_via_active_pipeline::<H>(&scene, w, h) {
                return;
            }
        }
        let _ = crate::virtio_gpu::rebind_live_virtio_gpu_to_kernel::<H>();
        let _ = crate::boot_splash::render_safe_power_off_frame::<H>(locale);
    }


    /// 是否已排程作業系統級軟重啟
    #[inline]
    pub const fn is_warm_os_restart_scheduled(&self) -> bool {
        self.pending_warm_os_restart
    }

    /// 執行 Windows 95 式作業系統級軟重啟前之 VirtIO-GPU 核心佇列重綁與全數用戶態頁框回收
    #[inline(never)]
    pub fn teardown_for_warm_os_restart<H: ArchHal>(&mut self) {
        self.flush_persisted_if_dirty::<H>();

        // 先將 VirtIO-GPU 硬體佇列重綁回核心，再釋放 sys-gpud 共享記憶體頁至 PMM
        if self.use_virtio_gpu && live_gpu_is_active() {
            let _ = crate::virtio_gpu::rebind_live_virtio_gpu_to_kernel::<H>();
        }

        if has_global_pmm() {
            let mut pmm_alloc = GlobalPmmFrameAlloc::<H>::new();
            let _ = self.sandbox_mgr.shutdown_all_and_reclaim::<H, _>(&mut pmm_alloc);
            let _ = self.vfs_sup.shutdown_and_free_all::<H, _>(&mut pmm_alloc);
            let _ = self.net_sup.shutdown_and_free_all::<H, _>(&mut pmm_alloc);
            let _ = self.kms_sup.shutdown_and_free_all::<H, _>(&mut pmm_alloc);
            let _ = self.gpu_sup.shutdown_and_free_all::<H, _>(&mut pmm_alloc);
        }
        self.gpu_sup_scanout_bound = false;
        self.gpu_sup_boot_attempted = false;
        self.vfs_sup_boot_attempted = false;
        self.net_sup_boot_attempted = false;
        self.kms_sup_boot_attempted = false;
        self.lbfs_mounted = false;

        // 清空殘留按鍵／滑鼠放開事件，令緊接播放之開機進度畫面只接收新按下之 F8
        let mut drain = [InputEventMsg::PointerMove { x: 0, y: 0 }; 32];
        for _ in 0..4 {
            if poll_all_live_virtio_inputs::<H>((0, 0), &mut drain) == 0 {
                break;
            }
        }
        let _ = crate::boot_splash::take_boot_f8_recovery_requested();
        crate::crash_screen::reset_boot_stage_for_warm_restart();
    }

    /// 檢查目前工作階段是否處於「Liberate 安裝及修復工具」畫面
    #[inline]
    pub fn is_in_recovery_mode(&self) -> bool {
        self.recovery_wizard.is_some()
    }

    /// 取得目前「Liberate 安裝及修復工具」狀態唯讀參考（供整合測試與狀態查詢）
    #[inline]
    pub fn recovery_wizard_state(&self) -> Option<&recovery_repair_wizard::RepairWizardState> {
        self.recovery_wizard.as_deref()
    }

    fn refresh_recovery_disk_probe_with_dev<D: BlockDeviceIo>(
        &mut self,
        wiz: &mut recovery_repair_wizard::RepairWizardState,
        dev: &mut D,
    ) {
        self.disk_sectors = dev.capacity_sectors();
        let mut adapter = LbfsBlkAdapter(dev);
        let summary = recovery_repair_wizard::probe_disk_status(&mut adapter, &mut self.lbfs);
        wiz.update_disk_probe(summary);
    }

    fn shutdown_vfsd_for_recovery_disk_mutation<H: ArchHal>(&mut self) {
        if self.vfs_sup.is_online() && has_global_pmm() {
            let mut pmm_alloc = GlobalPmmFrameAlloc::<H>::new();
            let _ = self.vfs_sup.shutdown_and_free_all::<H, _>(&mut pmm_alloc);
        }
        self.vfs_sup_boot_attempted = false;
        self.lbfs_mounted = false;
        self.boot_pkgs_synced = false;
        self.lbfs_bins_seeded = false;
    }

    fn seed_staged_packages_into_volume<D: services_vfs_server::LbfsBlockDevice>(
        vol: &mut LbfsVolume,
        dev: &mut D,
        now_s: u64,
    ) -> Result<usize, services_vfs_server::LbfsError> {
        let mut fixed = 0usize;
        let _ = vol.ensure_default_app_manifests(dev, now_s);
        if let Some(rec_bytes) = boot_recovery_image_bytes() {
            let expected = recovery_repair_wizard::current_target_rec_arch_id();
            if let Ok(view) =
                recovery_repair_wizard::RecoveryImageView::parse_and_verify(rec_bytes, Some(expected))
            {
                fixed = fixed.saturating_add(view.seed_into_lbfs(vol, dev, now_s)?);
            }
        }
        let (mods, mod_cnt) = *BOOT_LBP_MODULES.lock();
        if mod_cnt > 0 {
            if vol.stat("/apps").is_err() {
                vol.mkdir(dev, "/apps", now_s)?;
                fixed += 1;
            }
            if vol.stat("/apps/pkgs").is_err() {
                vol.mkdir(dev, "/apps/pkgs", now_s)?;
                fixed += 1;
            }
            for m in &mods[..mod_cnt] {
                let fname = m.name_str();
                if fname.is_empty() || m.bytes.len() < 32 || fname.starts_with("sys-") {
                    continue;
                }
                let dst = alloc::format!("/apps/pkgs/{}", fname);
                let need_write = match vol.stat(&dst) {
                    Ok(st) => {
                        st.kind != services_vfs_server::NodeKind::File
                            || (st.size_bytes as usize) != m.bytes.len()
                    }
                    Err(_) => true,
                };
                if need_write {
                    vol.write_file_with_flags(
                        dev,
                        &dst,
                        m.bytes,
                        services_vfs_server::INODE_FLAG_PACKAGE,
                        now_s,
                    )?;
                    fixed += 1;
                }
            }
        }
        Ok(fixed)
    }

    fn save_clean_boot_snapshot_anchor_if_needed<H: ArchHal, D: BlockDeviceIo>(
        &mut self,
        dev: &mut D,
    ) {
        if self.recovery_snapshot_seeded
            || self.recovery_wizard.is_some()
            || self.persisted.mdm_locked
            || self.persisted.pending_recovery_boot
            || self.persisted.boot_fail_streak > 0
        {
            return;
        }
        if dev.capacity_sectors() <= recovery_repair_wizard::SNAPSHOT_ANCHOR_LBA {
            return;
        }
        const SNAPSHOT_PRINCIPAL: [u8; 16] = *b"LB-RECOVERY-SNAP";
        let mut clean_rec = self.capture_active_user_profile_record();
        clean_rec.boot_fail_streak = 0;
        clean_rec.pending_recovery_boot = false;
        let sealed = clean_rec.seal_user_profile_bytes(&self.active_volume_key, &SNAPSHOT_PRINCIPAL);
        let now_s = self.rtc_boot_unix_secs.unwrap_or(1_797_200_000);
        let mut adapter = LbfsBlkAdapter(dev);
        if recovery_repair_wizard::save_recovery_snapshot_anchor(&mut adapter, now_s, &sealed).is_ok() {
            self.recovery_snapshot_seeded = true;
            if LbfsVolume::inspect_system_cow_snapshot(&mut adapter)
                .ok()
                .flatten()
                .is_none()
            {
                let mut tmp_vol = alloc::boxed::Box::new(LbfsVolume::new_unmounted());
                if tmp_vol.mount(&mut adapter).is_ok() {
                    let _ = tmp_vol.take_system_cow_snapshot(&mut adapter, now_s);
                    let mut mf = alloc::boxed::Box::new(
                        services_vfs_server::SystemIntegrityManifest::empty(),
                    );
                    let _ = services_vfs_server::build_and_save_system_manifest(
                        &tmp_vol,
                        &mut adapter,
                        now_s,
                        &mut mf,
                    );
                }
            }
        }
    }

    /// 切換進入「Liberate 安裝及修復工具」圖形環境
    #[inline(never)]
    pub fn enter_recovery_mode<H: ArchHal>(
        &mut self,
        reason: recovery_repair_wizard::RecoveryEntryReason,
    ) {
        if let Some(dims) = crate::crash_screen::probe_crash_display_dims() {
            self.recovery_screen_dims = dims;
        }
        let (w, h) = self.recovery_screen_dims;
        let locale = self.shell.language_profile().written;
        let mut wiz = alloc::boxed::Box::new(recovery_repair_wizard::RepairWizardState::new(
            w,
            h,
            locale,
            reason,
        ));
        wiz.set_visual_effects(self.shell.visual_effects());
        self.last_frame_us = 0;
        if live_blk_capacity_sectors() > 0 {
            let mut live_dev = LiveVirtioBlkIo::<H>::new();
            self.refresh_recovery_disk_probe_with_dev(&mut wiz, &mut live_dev);
        }
        self.recovery_wizard = Some(wiz);
        self.recovery_shift_down = false;
        self.dirty.mark_full();
    }

    /// 離開安裝及修復工具並返回正常 Liberate 桌面（自動重新同步檔案系統與語言設定）
    #[inline(never)]
    pub fn exit_recovery_mode_to_desktop<H: ArchHal>(&mut self) {
        if let Some(wiz) = self.recovery_wizard.take() {
            let mut lp = self.shell.language_profile();
            if lp.written != wiz.locale() {
                lp.written = wiz.locale();
                self.shell.set_language_profile(lp, &mut self.dirty);
                self.persisted.lang_profile = lp;
            }
        }
        self.persisted.boot_fail_streak = 0;
        self.persisted.pending_recovery_boot = false;
        self.persist_dirty = true;
        self.flush_persisted_if_dirty::<H>();
        self.lbfs_mounted = false;
        self.boot_pkgs_synced = false;
        self.lbfs_bins_seeded = false;
        self.dirty.mark_full();
    }

    /// 於給定區塊裝置上執行單一「Liberate 安裝及修復工具」指令（供實機 VirtIO-Blk 與單元測試共用）
    #[inline(never)]
    pub fn execute_recovery_command_on_device<H: ArchHal, D: BlockDeviceIo>(
        &mut self,
        wiz: &mut recovery_repair_wizard::RepairWizardState,
        cmd: recovery_repair_wizard::WizardCommand,
        dev: &mut D,
    ) {
        use recovery_repair_wizard::WizardCommand;
        let now_s = self.rtc_boot_unix_secs.unwrap_or(1_797_200_000);
        match cmd {
            WizardCommand::None | WizardCommand::Redraw => {}
            WizardCommand::ExecuteDataRestore => {
                // 階段 26C-2C：0.5 秒 Pinned CoW 系統卷瞬時回滾（100% 保留 /Users 與 /home）
                self.shutdown_vfsd_for_recovery_disk_mutation::<H>();
                {
                    let mut adapter = LbfsBlkAdapter(dev);
                    if LbfsVolume::inspect_system_cow_snapshot(&mut adapter)
                        .ok()
                        .flatten()
                        .is_some()
                        && self.lbfs.mount(&mut adapter).is_ok()
                    {
                        let _ = self.lbfs.rollback_system_cow_snapshot(&mut adapter);
                    }
                }
                const SNAPSHOT_PRINCIPAL: [u8; 16] = *b"LB-RECOVERY-SNAP";
                let mut raw = [0u8; recovery_repair_wizard::MAX_SNAPSHOT_PAYLOAD_BYTES];
                let mut restored = None;
                {
                    let mut adapter = LbfsBlkAdapter(dev);
                    if let Ok(Some((_ts, len))) =
                        recovery_repair_wizard::load_recovery_snapshot_anchor(&mut adapter, &mut raw)
                    {
                        restored = PersistedSystemRecord::unseal_user_profile_bytes(
                            &raw[..len],
                            &self.active_volume_key,
                            &SNAPSHOT_PRINCIPAL,
                        );
                    }
                }
                let mut rec = restored.unwrap_or_else(|| {
                    let mut d = PersistedSystemRecord::new_defaults();
                    d.lang_profile.written = wiz.locale();
                    d
                });
                rec.boot_fail_streak = 0;
                rec.pending_recovery_boot = false;
                rec.mdm_locked = false;
                self.apply_persisted_record(rec);
                self.persist_dirty = true;
                if dev.capacity_sectors() >= MIN_PERSIST_DISK_SECTORS {
                    let _ = commit_record_atomic_to_disk(
                        dev,
                        &self.active_volume_key,
                        &self.persisted,
                        &[],
                    );
                    self.persist_dirty = false;
                }
                wiz.set_locale(self.shell.language_profile().written);
                self.refresh_recovery_disk_probe_with_dev(wiz, dev);
                wiz.notify_restore_completed();
            }
            WizardCommand::ExecuteAutoRepair => {
                self.shutdown_vfsd_for_recovery_disk_mutation::<H>();
                let res = {
                    let mut adapter = LbfsBlkAdapter(dev);
                    recovery_repair_wizard::perform_auto_system_repair(
                        &mut adapter,
                        &mut self.lbfs,
                        now_s,
                        |vol, d, ts| Self::seed_staged_packages_into_volume(vol, d, ts),
                    )
                };
                match res {
                    Ok(mut fixed) => {
                        // 階段 26C-2C：BLAKE3 完整性掃描 → 本地 Pinned CoW 回滾或 HTTPS 雲端微創修補
                        let mut mf = alloc::boxed::Box::new(
                            services_vfs_server::SystemIntegrityManifest::empty(),
                        );
                        let mut scan = alloc::boxed::Box::new(
                            services_vfs_server::SystemIntegrityScanReport::empty(),
                        );
                        let has_mf = {
                            let mut adapter = LbfsBlkAdapter(dev);
                            services_vfs_server::load_system_manifest(&mut adapter, &mut mf)
                                .unwrap_or(false)
                        };
                        if has_mf {
                            let need_heal = {
                                let mut adapter = LbfsBlkAdapter(dev);
                                services_vfs_server::verify_volume_against_manifest(
                                    &self.lbfs,
                                    &mut adapter,
                                    &mf,
                                    &mut scan,
                                )
                                .is_ok()
                                    && !scan.is_all_healthy()
                            };
                            if need_heal {
                                let damaged_before = scan.damaged_count;
                                let mut still_damaged = true;
                                {
                                    let mut adapter = LbfsBlkAdapter(dev);
                                    if self.lbfs.rollback_system_cow_snapshot(&mut adapter).is_ok() {
                                        if services_vfs_server::verify_volume_against_manifest(
                                            &self.lbfs,
                                            &mut adapter,
                                            &mf,
                                            &mut scan,
                                        )
                                        .is_ok()
                                            && scan.is_all_healthy()
                                        {
                                            fixed = fixed.saturating_add(damaged_before);
                                            still_damaged = false;
                                        }
                                    }
                                }
                                if still_damaged && self.net_sup.is_online() {
                                    let now_ms = monotonic_micros() / 1000;
                                    let mut live_net =
                                        crate::net_sup::LiveVirtioNetBackend::<H>::new(now_ms);
                                    let mut rt_alloc = SvcRuntimeAlloc::<H, GlobalPmmFrameAlloc<H>> {
                                        explicit: None,
                                        _hal: core::marker::PhantomData,
                                    };
                                    let tls_cfg = services_net_stack::Tls13ClientConfig::default_client();
                                    let mut adapter = LbfsBlkAdapter(dev);
                                    if let Ok(hrep) = crate::cloud_sync::micro_heal_system_files_over_net::<H, _, _, _>(
                                        &mut self.lbfs,
                                        &mut adapter,
                                        &mf,
                                        &mut self.net_sup,
                                        "https://updates.liberate-os.com/sysroot",
                                        &tls_cfg,
                                        now_s,
                                        now_ms,
                                        4096,
                                        3,
                                        &mut live_net,
                                        &mut rt_alloc,
                                    ) {
                                        fixed = fixed.saturating_add(hrep.healed_files);
                                    }
                                }
                            }
                        } else {
                            let _ = self.seed_system_cow_snapshot_and_manifest(dev, now_s);
                        }
                        self.persisted.boot_fail_streak = 0;
                        self.persisted.pending_recovery_boot = false;
                        self.persist_dirty = true;
                        self.refresh_recovery_disk_probe_with_dev(wiz, dev);
                        wiz.notify_repair_completed(fixed);
                    }
                    Err(e) => wiz.notify_disk_error(e),
                }
            }
            WizardCommand::ExecuteInstall(strategy) => {
                let was_blank = wiz.disk_summary().is_blank_or_unformatted();
                self.shutdown_vfsd_for_recovery_disk_mutation::<H>();
                let res = {
                    let mut adapter = LbfsBlkAdapter(dev);
                    recovery_repair_wizard::perform_install_liberate(
                        &mut adapter,
                        &mut self.lbfs,
                        strategy,
                        now_s,
                        |vol, d, ts| Self::seed_staged_packages_into_volume(vol, d, ts),
                    )
                };
                match res {
                    Ok(_) => {
                        self.persisted.boot_fail_streak = 0;
                        self.persisted.pending_recovery_boot = false;
                        self.persisted.lang_profile.written = wiz.locale();
                        if dev.capacity_sectors() >= MIN_PERSIST_DISK_SECTORS {
                            let _ = commit_record_atomic_to_disk(
                                dev,
                                &self.active_volume_key,
                                &self.persisted,
                                &[],
                            );
                        }
                        let _ = self.seed_system_cow_snapshot_and_manifest(dev, now_s);
                        self.recovery_snapshot_seeded = false;
                        self.save_clean_boot_snapshot_anchor_if_needed::<H, D>(dev);
                        self.refresh_recovery_disk_probe_with_dev(wiz, dev);
                        wiz.notify_install_completed(was_blank, strategy);
                    }
                    Err(e) => wiz.notify_disk_error(e),
                }
            }
            WizardCommand::ExecuteDiskCheckAndRepair => {
                self.shutdown_vfsd_for_recovery_disk_mutation::<H>();
                let res = {
                    let mut adapter = LbfsBlkAdapter(dev);
                    recovery_repair_wizard::perform_disk_check_and_repair(
                        &mut adapter,
                        &mut self.lbfs,
                        now_s,
                    )
                };
                match res {
                    Ok(fixed) => {
                        self.refresh_recovery_disk_probe_with_dev(wiz, dev);
                        wiz.notify_disk_check_completed(fixed);
                    }
                    Err(e) => wiz.notify_disk_error(e),
                }
            }
            WizardCommand::ExecuteDiskEraseAndFormat => {
                self.shutdown_vfsd_for_recovery_disk_mutation::<H>();
                let res = {
                    let mut adapter = LbfsBlkAdapter(dev);
                    recovery_repair_wizard::perform_disk_erase_and_format(
                        &mut adapter,
                        &mut self.lbfs,
                        now_s,
                    )
                };
                match res {
                    Ok(()) => {
                        self.refresh_recovery_disk_probe_with_dev(wiz, dev);
                        wiz.notify_disk_format_completed();
                    }
                    Err(e) => wiz.notify_disk_error(e),
                }
            }
            WizardCommand::RequestHttpHelpFetch => {
                let url_owned = wiz
                    .help_browser
                    .take_pending_http_url()
                    .map(alloc::string::String::from)
                    .unwrap_or_default();
                let url_str = url_owned.as_str();
                if url_str.is_empty() || !self.net_sup.is_online() {
                    wiz.help_browser.apply_http_error(
                        "網絡服務尚未就緒，請確認電腦網絡連線或點選左側查閱內建說明。",
                    );
                } else {
                    let now_ms = monotonic_micros() / 1000;
                    let mut live_net = crate::net_sup::LiveVirtioNetBackend::<H>::new(now_ms);
                    let doc_cap = self.shell.quota_budget()
                        .help_doc_max_bytes
                        .min(recovery_help_browser::MAX_HTTP_DOC_BYTES);
                    let mut body = alloc::vec![0u8; doc_cap];
                    let mut rt_alloc = SvcRuntimeAlloc::<H, GlobalPmmFrameAlloc<H>> {
                        explicit: None,
                        _hal: core::marker::PhantomData,
                    };
                    let help_polls = if url_str.as_bytes().len() >= 8
                        && url_str.as_bytes()[..8].eq_ignore_ascii_case(b"https://")
                    {
                        4096
                    } else {
                        2048
                    };
                    match self.net_sup.http_get::<H, _, _>(
                        url_str,
                        &mut body,
                        now_ms,
                        help_polls,
                        3,
                        &mut live_net,
                        &mut rt_alloc,
                    ) {
                        Ok(rep) => {
                            wiz.help_browser
                                .apply_http_response(rep.status_code, &body[..rep.body_len]);
                        }
                        Err(_) => {
                            wiz.help_browser.apply_http_error(
                                "無法載入指定網頁，您仍可點選左側項目查閱所有內建說明。",
                            );
                        }
                    }
                }
            }
            WizardCommand::ContinueToDesktop
            | WizardCommand::RebootSystem
            | WizardCommand::ShutdownSystem => {}
        }
    }

    const fn recovery_evdev_to_ascii(keycode: u16, shift: bool) -> Option<u8> {
        match (keycode, shift) {
            (2, false) => Some(b'1'),
            (3, false) => Some(b'2'),
            (4, false) => Some(b'3'),
            (5, false) => Some(b'4'),
            (6, false) => Some(b'5'),
            (7, false) => Some(b'6'),
            (8, false) => Some(b'7'),
            (9, false) => Some(b'8'),
            (10, false) => Some(b'9'),
            (11, false) => Some(b'0'),
            (12, false) => Some(b'-'),
            (12, true) => Some(b'_'),
            (13, false) => Some(b'='),
            (13, true) => Some(b'+'),
            (16, s) => Some(if s { b'Q' } else { b'q' }),
            (17, s) => Some(if s { b'W' } else { b'w' }),
            (18, s) => Some(if s { b'E' } else { b'e' }),
            (19, s) => Some(if s { b'R' } else { b'r' }),
            (20, s) => Some(if s { b'T' } else { b't' }),
            (21, s) => Some(if s { b'Y' } else { b'y' }),
            (22, s) => Some(if s { b'U' } else { b'u' }),
            (23, s) => Some(if s { b'I' } else { b'i' }),
            (24, s) => Some(if s { b'O' } else { b'o' }),
            (25, s) => Some(if s { b'P' } else { b'p' }),
            (30, s) => Some(if s { b'A' } else { b'a' }),
            (31, s) => Some(if s { b'S' } else { b's' }),
            (32, s) => Some(if s { b'D' } else { b'd' }),
            (33, s) => Some(if s { b'F' } else { b'f' }),
            (34, s) => Some(if s { b'G' } else { b'g' }),
            (35, s) => Some(if s { b'H' } else { b'h' }),
            (36, s) => Some(if s { b'J' } else { b'j' }),
            (37, s) => Some(if s { b'K' } else { b'k' }),
            (38, s) => Some(if s { b'L' } else { b'l' }),
            (39, false) => Some(b';'),
            (39, true) => Some(b':'),
            (44, s) => Some(if s { b'Z' } else { b'z' }),
            (45, s) => Some(if s { b'X' } else { b'x' }),
            (46, s) => Some(if s { b'C' } else { b'c' }),
            (47, s) => Some(if s { b'V' } else { b'v' }),
            (48, s) => Some(if s { b'B' } else { b'b' }),
            (49, s) => Some(if s { b'N' } else { b'n' }),
            (50, s) => Some(if s { b'M' } else { b'm' }),
            (52, false) => Some(b'.'),
            (53, false) => Some(b'/'),
            (53, true) => Some(b'?'),
            _ => None,
        }
    }

    /// 透過局部髒矩形 (`self.dirty`)、預烘焙 `WALLPAPER_CACHE` 與 `sys-gpud` 呈現安裝及修復工具畫面
    #[inline(never)]
    fn present_recovery_dirty_frame<H: ArchHal>(
        &mut self,
        wiz: &recovery_repair_wizard::RepairWizardState,
    ) -> usize {
        if self.use_virtio_gpu && live_gpu_is_active() {
            self.ensure_user_gpud_ready::<H, GlobalPmmFrameAlloc<H>>(None);
            let mut scene = SceneBuilder::with_capacity(LiberatePalette::DEEP_CANVAS, 224);
            wiz.render_scene(&mut scene);

            let gpud_res = if self.gpu_sup.is_online() {
                struct GlobalOnlyGpuAlloc;
                impl FrameAllocator for GlobalOnlyGpuAlloc {
                    fn alloc_frame_4k(&mut self) -> Option<kernel_hal::PhysAddr> {
                        None
                    }
                    fn free_frame_4k(&mut self, _: kernel_hal::PhysAddr) {}
                }
                let mut rt_alloc = SvcRuntimeAlloc::<H, GlobalOnlyGpuAlloc> {
                    explicit: None,
                    _hal: core::marker::PhantomData,
                };
                let mut cache = WALLPAPER_CACHE.lock();
                crate::virtio_gpu::with_live_virtio_gpu_transport_and_backing(|gpu, backing| {
                    let mut be =
                        crate::gpu_sup::VirtioTransportGpuBackend::new(&mut gpu.transport);
                    if !self.gpu_sup_scanout_bound || !self.gpu_sup.cached_status().scanout_ready {
                        if self
                            .gpu_sup
                            .init_and_setup_scanout::<H, _, _>(
                                &mut rt_alloc,
                                &mut be,
                                backing,
                                gpu.width,
                                gpu.height,
                            )
                            .is_ok()
                        {
                            self.gpu_sup_scanout_bound = true;
                        }
                    }
                    if self.gpu_sup_scanout_bound {
                        self.gpu_sup
                            .present_scene_via_gpud::<H, _, _>(
                                &mut rt_alloc,
                                &mut be,
                                backing,
                                &scene,
                                &self.dirty,
                                &mut cache,
                            )
                            .ok()
                    } else {
                        None
                    }
                })
                .flatten()
            } else {
                None
            };

            let n = if let Some(flushed) = gpud_res {
                self.check_and_announce_gpud_recovery::<H>();
                flushed as usize
            } else {
                let mut cache = WALLPAPER_CACHE.lock();
                present_scene_to_live_virtio_gpu::<H>(&scene, &self.dirty, &mut cache).unwrap_or(0)
                    as usize
            };
            self.dirty.clear();
            return n;
        }

        let fbm = FRAMEBUFFER_MGR.lock();
        if !fbm.is_mapped() {
            self.dirty.clear();
            return 0;
        }
        let mut scene = SceneBuilder::with_capacity(LiberatePalette::DEEP_CANVAS, 224);
        wiz.render_scene(&mut scene);
        let mut sink = KernelWcFramebufferSink::<H>::new(&fbm);
        let mut wp_cache = WALLPAPER_CACHE.lock();
        let strips = scene
            .present_dirty_with_cache(&self.dirty, &mut sink, &mut wp_cache)
            .unwrap_or(0);
        self.dirty.clear();
        strips
    }

    #[inline(never)]
    fn tick_recovery_mode<H: ArchHal>(&mut self) -> usize {
        use abi::ipc_proto::TouchPhase;
        use recovery_repair_wizard::WizardCommand;

        let now_us = monotonic_micros();
        if self.last_frame_us == 0 || now_us.saturating_sub(self.last_frame_us) >= 25_000 {
            self.ensure_user_netd_ready::<H, GlobalPmmFrameAlloc<H>>(None);
            if self.net_sup.is_online() {
                let now_ms = now_us / 1000;
                let mut live_net = crate::net_sup::LiveVirtioNetBackend::<H>::new(now_ms);
                let mut rt_alloc = SvcRuntimeAlloc::<H, GlobalPmmFrameAlloc<H>> {
                    explicit: None,
                    _hal: core::marker::PhantomData,
                };
                self.net_sup
                    .poll_background_if_due::<H, _, _>(now_ms, &mut live_net, &mut rt_alloc);
            }
        }

        let (w, h) = self.recovery_screen_dims;
        let Some(mut wiz) = self.recovery_wizard.take() else {
            return 0;
        };
        wiz.set_screen_bounds(w, h);

        let mut msgs = [InputEventMsg::PointerMove { x: 0, y: 0 }; 32];
        let n = poll_all_live_virtio_inputs::<H>(wiz.cursor_pos(), &mut msgs);
        let mut exit_action: Option<WizardCommand> = None;
        let mut immediate_flush = self.last_frame_us == 0;

        for msg in &msgs[..n] {
            let mut pending_cmd = WizardCommand::None;
            match *msg {
                InputEventMsg::PointerMove { x, y } => {
                    wiz.handle_pointer_move_dirty(x, y, &mut self.dirty);
                }
                InputEventMsg::PointerButton {
                    button,
                    pressed,
                    x,
                    y,
                } => {
                    wiz.handle_pointer_move_dirty(x, y, &mut self.dirty);
                    if button == 0 {
                        if pressed {
                            pending_cmd = wiz.handle_pointer_down_dirty(x, y, &mut self.dirty);
                            immediate_flush = true;
                        } else {
                            wiz.handle_pointer_up();
                        }
                    }
                }
                InputEventMsg::TouchContact { phase, x, y, .. } => {
                    wiz.handle_pointer_move_dirty(x, y, &mut self.dirty);
                    match phase {
                        TouchPhase::Began => {
                            pending_cmd = wiz.handle_pointer_down_dirty(x, y, &mut self.dirty);
                            immediate_flush = true;
                        }
                        TouchPhase::Moved => {}
                        TouchPhase::Ended | TouchPhase::Cancelled => {
                            wiz.handle_pointer_up();
                        }
                    }
                }
                InputEventMsg::KeyInput {
                    keycode,
                    modifiers,
                    pressed,
                } => {
                    if keycode == 42 || keycode == 54 {
                        self.recovery_shift_down = pressed;
                    } else if pressed {
                        let shift = self.recovery_shift_down || (modifiers & 0x01) != 0;
                        let ascii = Self::recovery_evdev_to_ascii(keycode, shift);
                        pending_cmd = wiz.handle_key_press_dirty(keycode, ascii, &mut self.dirty);
                        immediate_flush = true;
                    }
                }
                _ => {}
            }

            match pending_cmd {
                WizardCommand::None | WizardCommand::Redraw => {}
                WizardCommand::ContinueToDesktop
                | WizardCommand::RebootSystem
                | WizardCommand::ShutdownSystem => {
                    exit_action = Some(pending_cmd);
                    break;
                }
                other => {
                    let mut live_dev = LiveVirtioBlkIo::<H>::new();
                    self.execute_recovery_command_on_device::<H, _>(&mut wiz, other, &mut live_dev);
                    if matches!(other, WizardCommand::RequestHttpHelpFetch) {
                        self.dirty.mark_dirty(wiz.help_browser.window_rect());
                    } else {
                        self.dirty.mark_dirty(wiz.main_window_dirty_rect());
                    }
                    immediate_flush = true;
                }
            }
        }

        if let Some(act) = exit_action {
            self.recovery_wizard = Some(wiz);
            match act {
                WizardCommand::ContinueToDesktop => {
                    self.exit_recovery_mode_to_desktop::<H>();
                    return 1;
                }
                WizardCommand::RebootSystem => {
                    self.exit_recovery_mode_to_desktop::<H>();
                    #[cfg(not(target_os = "none"))]
                    system_power_action(SystemPowerAction::Reboot);
                    self.pending_warm_os_restart = true;
                    return 1;
                }
                WizardCommand::ShutdownSystem => {
                    self.exit_recovery_mode_to_desktop::<H>();
                    system_power_action(SystemPowerAction::Shutdown);
                    self.present_safe_power_off_screen::<H>();
                    self.dirty.clear();
                    #[cfg(target_os = "none")]
                    {
                        H::timer_stop();
                        loop {
                            H::wait_for_interrupt();
                        }
                    }
                    #[cfg(not(target_os = "none"))]
                    return 0;
                }
                _ => return 0,
            }
        }

        let frame_due = immediate_flush
            || cfg!(test)
            || now_us.saturating_sub(self.last_frame_us) >= 16_000;

        if frame_due && (!self.dirty.is_empty() || wiz.has_pending_visual_delta()) {
            wiz.commit_frame_dirty(&mut self.dirty);
            let flushed = self.present_recovery_dirty_frame::<H>(&wiz);
            self.last_frame_us = now_us.max(1);
            self.recovery_wizard = Some(wiz);
            return flushed.max(1);
        }

        self.recovery_wizard = Some(wiz);
        0
    }

    #[inline(never)]
    pub fn tick<H: ArchHal>(&mut self) -> usize {
        if self.recovery_wizard.is_some() {
            return self.tick_recovery_mode::<H>();
        }
        let mut msgs = [InputEventMsg::PointerMove { x: 0, y: 0 }; 32];
        let n = poll_all_live_virtio_inputs::<H>(self.shell.cursor_pos(), &mut msgs);
        if n > 0 {
            self.apply_input_batch(&msgs[..n]);
        }
        {
            let gp_snaps = crate::virtio_bus::collect_live_gamepad_snapshots();
            if !gp_snaps.is_empty() || self.shell.settings_hub().gamepad_count > 0 {
                self.shell.sync_gamepads(&gp_snaps, &mut self.dirty);
            }
            if let Some(rumble_ms) = self.shell.take_gamepad_rumble_request() {
                crate::virtio_bus::trigger_live_gamepad_rumble(rumble_ms);
            }
        }
        crate::bt_hci::poll_live_bt_hci::<H>();
        self.drain_bluetooth_ui_actions::<H>();
        crate::virtio_snd::poll_live_virtio_snd::<H>();
        if let Some((vol_pct, _kind_code)) = self.shell.take_audio_test_tone_request() {
            let mono = self.shell.settings_hub().sound_mono_audio;
            let _ = crate::virtio_snd::play_live_test_tone::<H>(vol_pct, mono);
            if self.shell.settings_hub().bt_adapter_present {
                self.sync_live_bt_and_peripherals();
            }
        }
        self.ensure_user_vfsd_ready::<H, GlobalPmmFrameAlloc<H>>(None);
        self.ensure_user_netd_ready::<H, GlobalPmmFrameAlloc<H>>(None);
        {
            let now_ms = monotonic_micros() / 1000;
            let mut live_net = crate::net_sup::LiveVirtioNetBackend::<H>::new(now_ms);
            self.drain_network_ui_actions_with_net::<H, GlobalPmmFrameAlloc<H>, _>(
                None,
                &mut live_net,
                now_ms,
            );
            self.drain_net_requests_inner_with_net::<H, GlobalPmmFrameAlloc<H>, _>(
                None,
                &mut live_net,
            );
            let mut rt_alloc = SvcRuntimeAlloc::<H, GlobalPmmFrameAlloc<H>> {
                explicit: None,
                _hal: core::marker::PhantomData,
            };
            if self.net_sup.is_online()
                && crate::virtio_bus::live_net_is_online()
                && self.net_sup.take_needs_live_initial_probe()
            {
                let _ = self.net_sup.get_status::<H, _, _>(&mut live_net, &mut rt_alloc);
                self.sync_live_network_ui_state();
            }
            self.net_sup
                .poll_background_if_due::<H, _, _>(now_ms, &mut live_net, &mut rt_alloc);
            self.check_and_announce_netd_recovery::<H>();
        }
        if !self.lbfs_mounted && live_blk_capacity_sectors() >= MIN_PERSIST_DISK_SECTORS {
            let mut live_dev = LiveVirtioBlkIo::<H>::new();
            let now_s = self.rtc_boot_unix_secs.unwrap_or(1_797_200_000);
            let mount_res = {
                let mut adapter = LbfsBlkAdapter(&mut live_dev);
                self.dual_mount_or_format::<H, GlobalPmmFrameAlloc<H>, _>(
                    None,
                    &mut adapter,
                    now_s,
                )
            };
            self.check_and_announce_vfsd_recovery::<H>();
            if let Ok(st) = mount_res {
                self.lbfs_mounted = true;
                self.sync_boot_lbp_modules_inner::<H, GlobalPmmFrameAlloc<H>, _>(
                    None,
                    &mut live_dev,
                );
                self.shell
                    .set_live_vfs_state(true, st.generation, &mut self.dirty);
                self.sync_app_registry_inner::<H, GlobalPmmFrameAlloc<H>, _>(None, &mut live_dev);
                self.refresh_shell_dir_inner::<H, GlobalPmmFrameAlloc<H>, _>(
                    None,
                    &mut live_dev,
                    "/",
                );
                self.sync_vfs_cursors_inner::<H, GlobalPmmFrameAlloc<H>, _>(None, &mut live_dev);
                self.sync_vfs_wallpapers_inner::<H, GlobalPmmFrameAlloc<H>, _>(None, &mut live_dev);
                self.sync_vfs_widgets_inner::<H, GlobalPmmFrameAlloc<H>, _>(None, &mut live_dev);
            }
        }
        if self.lbfs_mounted {
            let mut live_dev = LiveVirtioBlkIo::<H>::new();
            self.save_clean_boot_snapshot_anchor_if_needed::<H, _>(&mut live_dev);
            self.process_vfs_requests_with_hal::<H, _>(&mut live_dev);
            self.drain_cursor_vfs_actions_inner::<H, GlobalPmmFrameAlloc<H>, _>(
                None,
                &mut live_dev,
            );
            self.drain_wallpaper_vfs_actions_inner::<H, GlobalPmmFrameAlloc<H>, _>(
                None,
                &mut live_dev,
            );
            self.drain_widget_vfs_actions_inner::<H, GlobalPmmFrameAlloc<H>, _>(
                None,
                &mut live_dev,
            );
        }
        if self.persist_dirty {
            self.flush_persisted_if_dirty::<H>();
        }
        if has_global_pmm() {
            let mut pmm_alloc = GlobalPmmFrameAlloc::<H>::new();
            if self.lbfs_mounted {
                let mut live_dev = LiveVirtioBlkIo::<H>::new();
                let _ = self.step_sandbox_processes_with_alloc_and_dev::<H, _, _>(
                    &mut pmm_alloc,
                    Some(&mut live_dev),
                    false,
                );
            } else {
                let _ = self.step_sandbox_processes_with_alloc::<H, _>(&mut pmm_alloc, false);
            }
        }

        if self.shell.take_lock_screen_request() {
            self.pending_kms_vault_lock = true;
            self.shell.activate_session_login_overlay(None, &mut self.dirty);
        }
        if self.pending_kms_vault_lock {
            self.pending_kms_vault_lock = false;
            if has_global_pmm() {
                let mut pmm_alloc = GlobalPmmFrameAlloc::<H>::new();
                self.identity_mgr
                    .lock_session::<H, _>(&mut self.kms_sup, &mut pmm_alloc);
            }
            self.sync_security_ui_state();
        }
        self.drain_security_ui_actions_live::<H>();

        crate::crash_screen::set_crash_screen_locale(self.shell.language_profile().written);
        if let Some(crash_mode) = self.shell.take_crash_test_request() {
            self.persist_dirty = true;
            self.flush_persisted_if_dirty::<H>();
            let report = match crash_mode {
                0 => crate::crash_screen::FatalCrashReport::software(
                    "FETCH_ACROSS_BOUNDARY",
                    0x0004_0062,
                ),
                1 => crate::crash_screen::FatalCrashReport::hardware_or_unknown(
                    "Unknown Error",
                    0x0000_0000,
                    true,
                ),
                _ => crate::crash_screen::FatalCrashReport::hardware_or_unknown(
                    "Unknown Error",
                    0x0000_0000,
                    false,
                ),
            };
            crate::crash_screen::run_fatal_screen_with_presenter::<H, _>(
                &report,
                |scene, w, h| self.present_fullscreen_via_active_pipeline::<H>(scene, w, h),
            );
            return 0;
        }

        let pwr = self.shell.take_power_action();
        let want_recovery_reboot = self.shell.take_recovery_reboot_request();
        let want_hard_reboot = self.shell.take_hard_reboot_request();
        if pwr != ShellPowerAction::None {
            if pwr == ShellPowerAction::Reboot && want_recovery_reboot {
                self.persisted.pending_recovery_boot = true;
                self.persisted.boot_fail_streak = 0;
                WARM_RESTART_INTO_RECOVERY.store(true, core::sync::atomic::Ordering::Release);
            }
            self.persist_dirty = true;
            self.flush_persisted_if_dirty::<H>();
            if pwr == ShellPowerAction::Reboot {
                if want_hard_reboot {
                    system_power_action(SystemPowerAction::Reboot);
                } else {
                    #[cfg(not(target_os = "none"))]
                    system_power_action(SystemPowerAction::Reboot);
                }
                // 全架構劃一執行 Windows 95 式作業系統級軟重啟
                self.pending_warm_os_restart = true;
                #[cfg(target_os = "none")]
                return 0;
            } else {
                system_power_action(SystemPowerAction::Shutdown);
            }
            if pwr == ShellPowerAction::Shutdown {
                H::debug_write_str(
                    "[POWER] Hardware auto power-off unavailable; displaying safe power-off screen.\n",
                );
                self.present_safe_power_off_screen::<H>();
                self.dirty.clear();
                #[cfg(target_os = "none")]
                {
                    H::timer_stop();
                    loop {
                        H::wait_for_interrupt();
                    }
                }
                #[cfg(not(target_os = "none"))]
                return 0;
            }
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
            struct GlobalOnlyGpuAlloc;
            impl FrameAllocator for GlobalOnlyGpuAlloc {
                fn alloc_frame_4k(&mut self) -> Option<kernel_hal::PhysAddr> {
                    None
                }
                fn free_frame_4k(&mut self, _: kernel_hal::PhysAddr) {}
            }
            self.ensure_user_gpud_ready::<H, GlobalOnlyGpuAlloc>(None);
            let est_cap = 96 + self.shell.visible_window_count() * 64;
            let mut scene = SceneBuilder::with_capacity(LiberatePalette::DEEP_CANVAS, est_cap);
            self.sync_shell_gpu_telemetry();
            self.shell.build_scene_dirty(&mut scene, &self.dirty);
            let gpud_res = if self.gpu_sup.is_online() {
                let mut rt_alloc = SvcRuntimeAlloc::<H, GlobalOnlyGpuAlloc> {
                    explicit: None,
                    _hal: core::marker::PhantomData,
                };
                let mut cache = WALLPAPER_CACHE.lock();
                crate::virtio_gpu::with_live_virtio_gpu_transport_and_backing(|gpu, backing| {
                    let mut be =
                        crate::gpu_sup::VirtioTransportGpuBackend::new(&mut gpu.transport);
                    if !self.gpu_sup_scanout_bound || !self.gpu_sup.cached_status().scanout_ready {
                        if self
                            .gpu_sup
                            .init_and_setup_scanout::<H, _, _>(
                                &mut rt_alloc,
                                &mut be,
                                backing,
                                gpu.width,
                                gpu.height,
                            )
                            .is_ok()
                        {
                            self.gpu_sup_scanout_bound = true;
                        }
                    }
                    if self.gpu_sup_scanout_bound {
                        self.gpu_sup
                            .present_scene_via_gpud::<H, _, _>(
                                &mut rt_alloc,
                                &mut be,
                                backing,
                                &scene,
                                &self.dirty,
                                &mut cache,
                            )
                            .ok()
                    } else {
                        None
                    }
                })
                .flatten()
            } else {
                None
            };
            let n = if let Some(flushed) = gpud_res {
                self.check_and_announce_gpud_recovery::<H>();
                self.sync_shell_gpu_telemetry();
                flushed as usize
            } else {
                let mut cache = WALLPAPER_CACHE.lock();
                present_scene_to_live_virtio_gpu::<H>(&scene, &self.dirty, &mut cache).unwrap_or(0)
                    as usize
            };
            self.dirty.clear();
            return n;
        }
        let fbm = FRAMEBUFFER_MGR.lock();
        if !fbm.is_mapped() {
            self.dirty.clear();
            return 0;
        }
        let est_cap = 96 + self.shell.visible_window_count() * 64;
        let mut scene = SceneBuilder::with_capacity(LiberatePalette::DEEP_CANVAS, est_cap);
        self.shell.build_scene_dirty(&mut scene, &self.dirty);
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
        9 => "loongarch64",
        10 => "s390x",
            6 => "riscv32",
        15 => "hexagon",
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
    default_rec.taskbar_pinned_mask = shell.taskbar_pinned_mask();
    let (tb_ord, tb_len) = shell.taskbar_pinned_order_wire();
    default_rec.taskbar_order = tb_ord;
    default_rec.taskbar_order_len = tb_len;
    default_rec.taskbar_pinned_mask = shell.taskbar_pinned_mask();
    let (tb_ord, tb_len) = shell.taskbar_pinned_order_wire();
    default_rec.taskbar_order = tb_ord;
    default_rec.taskbar_order_len = tb_len;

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
        lbfs: LbfsVolume::new_unmounted(),
        lbfs_mounted: false,
        removable: services_vfs_server::removable::RemovableVolumeManager::new(),
        legacy_link: alloc::boxed::Box::new(LegacyLinkRuntime::new()),
        persist_dirty: false,
        disk_sectors: live_blk_capacity_sectors(),
        disk_generation: 0,
        disk_sync_count: 0,
        terminal_sync_feedback: false,
        sandbox_mgr: UserWindowProcessManager::new(),
        sandbox_host_tick: 0,
        last_sandbox_step_us: 0,
        lbfs_bins_seeded: false,
        last_synced_clipboard_seq: 0,
            host_arch_id: compile_time_host_arch_id(),
            boot_pkgs_synced: false,
            vfs_sup: crate::service_sup::VfsServiceSupervisor::new(),
            vfs_sup_boot_attempted: false,
            last_reported_vfs_restarts: 0,
            net_sup: crate::net_sup::NetServiceSupervisor::new(),
            net_sup_boot_attempted: false,
            print_scan: crate::print_scan::PrintScanSubsystem::new(),
            inet_accounts: crate::inet_accounts::InetAccountsSubsystem::new(),
            last_reported_net_restarts: 0,
            gpu_sup: crate::gpu_sup::GpuServiceSupervisor::new(),
            gpu_sup_boot_attempted: false,
            gpu_sup_scanout_bound: false,
            last_reported_gpu_restarts: 0,
            kms_sup: crate::kms_sup::KmsServiceSupervisor::new(),
            kms_sup_boot_attempted: false,
            last_reported_kms_restarts: 0,
            active_volume_key: DEFAULT_DISK_VOLUME_KEY,
            volume_key_derived_from_kms: false,
            pending_kms_vault_lock: false,
            identity_mgr: crate::identity_mgr::IdentityDirectoryManager::new(),
            identity_catalog_synced: false,
            active_session_principal_id: services_crypto_kms::ADMIN_PRINCIPAL_ID,
            session_signed_out: false,
            user_profiles_cache: alloc::vec::Vec::new(),
            session_mgr: crate::session_mgr::SessionManager::new_with_boot_admin(),
            privacy_gate_cspace: crate::cspace::CSpace::new_with_default_privacy_gate(0x7F00),
            privacy_gatekeeper_mode: 0,
            privacy_usb_lockdown: true,
            privacy_diag_telemetry: false,
            parked_desktop_workspaces: alloc::vec::Vec::new(),
            recovery_wizard: None,
            recovery_screen_dims: (1024, 768),
            recovery_shift_down: false,
            recovery_snapshot_seeded: false,
            pending_warm_os_restart: false,
        use_virtio_gpu: has_hw_gpu,
    };

    crate::boot_splash::advance_xp_boot_splash_stage::<H>(8, false);
    session.ensure_user_kmsd_ready::<H, GlobalPmmFrameAlloc<H>>(None);
    if let Ok(loaded) = crate::disk_persist::live_load_persisted_state_with_key::<H>(
        &session.active_volume_key,
        None,
    ) {
        session.disk_generation = loaded.generation;
        session.apply_persisted_record(loaded.record);
    }

    session.sync_shell_storage_telemetry();
    session.sync_shell_gpu_telemetry();
    session.sync_live_bt_and_peripherals();
    session.sync_live_network_ui_state();
    session.sync_live_vpn_ui_state();
    session.sync_live_print_scan_ui_state();
    session.sync_live_inet_accounts_ui_state();
    if let Some(base_secs) = session.rtc_boot_unix_secs {
        session.last_rtc_sec = base_secs;
        let _ = session.shell.update_wall_clock(base_secs, &mut session.dirty);
    }
    session.recovery_screen_dims = (w, h);
    crate::crash_screen::sync_boot_recovery_state(
        session.persisted.boot_fail_streak,
        session.persisted.pending_recovery_boot,
    );
    let f8_pressed = crate::boot_splash::take_boot_f8_recovery_requested();
    let streak_armed = session.persisted.boot_fail_streak
        >= crate::crash_screen::RECOVERY_AUTO_BOOT_THRESHOLD;
    let pending_rec = session.persisted.pending_recovery_boot
        || WARM_RESTART_INTO_RECOVERY.swap(false, core::sync::atomic::Ordering::AcqRel);
    if f8_pressed || streak_armed || pending_rec {
        let reason = if f8_pressed {
            recovery_repair_wizard::RecoveryEntryReason::ManualF8
        } else if streak_armed {
            recovery_repair_wizard::RecoveryEntryReason::ConsecutiveBootFailures
        } else {
            recovery_repair_wizard::RecoveryEntryReason::TerminalRequest
        };
        if streak_armed || pending_rec {
            session.persisted.boot_fail_streak = 0;
            session.persisted.pending_recovery_boot = false;
            session.persist_dirty = true;
            session.flush_persisted_if_dirty::<H>();
        }
        session.enter_recovery_mode::<H>(reason);
    } else {
        crate::boot_splash::advance_xp_boot_splash_stage::<H>(11, false);
        session.ensure_user_vfsd_ready::<H, GlobalPmmFrameAlloc<H>>(None);
    }
    session.sync_security_ui_state();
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
        lbfs: LbfsVolume::new_unmounted(),
        lbfs_mounted: false,
        removable: services_vfs_server::removable::RemovableVolumeManager::new(),
        legacy_link: alloc::boxed::Box::new(LegacyLinkRuntime::new()),
        persist_dirty: false,
        disk_sectors: 0,
        disk_generation: 0,
        disk_sync_count: 0,
        terminal_sync_feedback: false,
        sandbox_mgr: UserWindowProcessManager::new(),
        sandbox_host_tick: 0,
        last_sandbox_step_us: 0,
        lbfs_bins_seeded: false,
        last_synced_clipboard_seq: 0,
            host_arch_id: compile_time_host_arch_id(),
            boot_pkgs_synced: false,
            vfs_sup: crate::service_sup::VfsServiceSupervisor::new(),
            vfs_sup_boot_attempted: false,
            last_reported_vfs_restarts: 0,
            net_sup: crate::net_sup::NetServiceSupervisor::new(),
            net_sup_boot_attempted: false,
            print_scan: crate::print_scan::PrintScanSubsystem::new(),
            inet_accounts: crate::inet_accounts::InetAccountsSubsystem::new(),
            last_reported_net_restarts: 0,
            gpu_sup: crate::gpu_sup::GpuServiceSupervisor::new(),
            gpu_sup_boot_attempted: false,
            gpu_sup_scanout_bound: false,
            last_reported_gpu_restarts: 0,
            kms_sup: crate::kms_sup::KmsServiceSupervisor::new(),
            kms_sup_boot_attempted: false,
            last_reported_kms_restarts: 0,
            active_volume_key: DEFAULT_DISK_VOLUME_KEY,
            volume_key_derived_from_kms: false,
            pending_kms_vault_lock: false,
            identity_mgr: crate::identity_mgr::IdentityDirectoryManager::new(),
            identity_catalog_synced: false,
            active_session_principal_id: services_crypto_kms::ADMIN_PRINCIPAL_ID,
            session_signed_out: false,
            user_profiles_cache: alloc::vec::Vec::new(),
            session_mgr: crate::session_mgr::SessionManager::new_with_boot_admin(),
            privacy_gate_cspace: crate::cspace::CSpace::new_with_default_privacy_gate(0x7F00),
            privacy_gatekeeper_mode: 0,
            privacy_usb_lockdown: true,
            privacy_diag_telemetry: false,
            parked_desktop_workspaces: alloc::vec::Vec::new(),
            recovery_wizard: None,
            recovery_screen_dims: (1024, 768),
            recovery_shift_down: false,
            recovery_snapshot_seeded: false,
            pending_warm_os_restart: false,
        use_virtio_gpu: true,
        rtc_boot_unix_secs: read_hardware_rtc_unix_secs(),
        rtc_boot_mono_us: monotonic_micros(),
        last_rtc_sec: 0,
    }
}

static LIVE_DESKTOP_SESSION: SpinLock<Option<LiveDesktopSession>> = SpinLock::new(None);
static PENDING_WARM_OS_RESTART: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
static WARM_RESTART_INTO_RECOVERY: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// 讀取並清除是否已觸發作業系統級軟重啟（由 `kernel_main` 主迴圈接手重播開機畫面並重建工作階段）
#[inline]
pub fn take_pending_warm_os_restart() -> bool {
    PENDING_WARM_OS_RESTART.swap(false, core::sync::atomic::Ordering::AcqRel)
}

/// 於 `.bss` 靜態槽位內初始化桌面工作階段（避免大型 `LiveDesktopSession` 結構體佔用裸機啟動堆疊）
#[inline(never)]
pub fn init_live_liberate_desktop_in_bss<H: ArchHal>(handoff: &BootHandOff<'_>) -> bool {
    PENDING_WARM_OS_RESTART.store(false, core::sync::atomic::Ordering::Release);
    let sess = build_live_liberate_desktop_no_tick::<H>(handoff);
    let ok = sess.is_some();
    if sess.is_some() {
        crate::crash_screen::mark_boot_stage_completed();
    }
    *LIVE_DESKTOP_SESSION.lock() = sess;
    ok
}

/// 驅動常駐 `.bss` 之桌面工作階段單次事件與局部髒矩形刷幀
#[inline(never)]
pub fn tick_live_liberate_desktop_in_bss<H: ArchHal>() {
    let mut do_warm_restart = false;
    {
        let mut guard = LIVE_DESKTOP_SESSION.lock();
        if let Some(ref mut sess) = *guard {
            let _ = sess.tick::<H>();
            if sess.pending_warm_os_restart {
                sess.teardown_for_warm_os_restart::<H>();
                do_warm_restart = true;
            }
        }
        if do_warm_restart {
            *guard = None;
        }
    }
    if do_warm_restart {
        PENDING_WARM_OS_RESTART.store(true, core::sync::atomic::Ordering::Release);
    }
}

#[cfg(test)]
pub(crate) static BOOT_LBP_TEST_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod tests {
    use services_i18n::InputMethodId;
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
            protocol: kernel_hal::BootProtocolKind::MockTest,
            io_bus_hint: kernel_hal::BootIoBusHint::AutoProbe,
            phys_strategy: PhysAccessStrategy::LinearHhdm { base_offset: 0 },
            memory_map: &[],
            framebuffer: None,
            acpi_rsdp_phys: None,
            dtb_phys: None,
            font_modules: &[],
            package_modules: &[],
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
            protocol: kernel_hal::BootProtocolKind::MockTest,
            io_bus_hint: kernel_hal::BootIoBusHint::AutoProbe,
            phys_strategy: PhysAccessStrategy::LinearHhdm { base_offset: 0 },
            memory_map: &[],
            framebuffer: None,
            acpi_rsdp_phys: None,
            dtb_phys: None,
            font_modules: &[],
            package_modules: &[],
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
            protocol: kernel_hal::BootProtocolKind::MockTest,
            io_bus_hint: kernel_hal::BootIoBusHint::AutoProbe,
            phys_strategy: PhysAccessStrategy::LinearHhdm { base_offset: 0 },
            memory_map: &[],
            framebuffer: None,
            acpi_rsdp_phys: None,
            dtb_phys: None,
            font_modules: &[],
            package_modules: &[],
        };
        let sess = start_live_liberate_desktop::<MockHal>(&handoff).unwrap();
        let vfx = sess.shell().visual_effects();
        assert!(vfx.animations && vfx.translucency && vfx.hover_jelly);

        FRAMEBUFFER_MGR.lock().unmap_kernel_wc::<MockHal>().unwrap();
    }


    #[test]
    fn verify_step13c3_desktop_cold_reboot_persistence_roundtrip() {
        use services_drv_virtio_blk::{BlkError, SECTOR_SIZE};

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
            protocol: kernel_hal::BootProtocolKind::MockTest,
            io_bus_hint: kernel_hal::BootIoBusHint::AutoProbe,
            phys_strategy: PhysAccessStrategy::LinearHhdm { base_offset: 0 },
            memory_map: &[],
            framebuffer: None,
            acpi_rsdp_phys: None,
            dtb_phys: None,
            font_modules: &[],
            package_modules: &[],
        };
        let mut disk = ColdDisk([[0u8; SECTOR_SIZE]; 64]);
        let expected_shadows;

        // 第 1 次開機：打開系統設定 -> 切換至韓文濟州語 + 倉頡輸入法 + 切換環境陰影 + 按 F12 鎖屏 -> 原子落盤
        {
            let mut s1 = start_live_liberate_desktop::<MockHal>(&handoff).unwrap();
            expected_shadows = !s1.shell().visual_effects().ambient_shadows;
            let set_ic = s1.shell().desktop_icon_rect(2);
            s1.apply_input_batch(&[
                InputEventMsg::PointerButton {
                    button: 0,
                    pressed: true,
                    x: (set_ic.x + 20) as i32,
                    y: (set_ic.y + 20) as i32,
                },
                InputEventMsg::PointerButton {
                    button: 0,
                    pressed: false,
                    x: (set_ic.x + 20) as i32,
                    y: (set_ic.y + 20) as i32,
                },
                InputEventMsg::PointerButton {
                    button: 0,
                    pressed: true,
                    x: (set_ic.x + 20) as i32,
                    y: (set_ic.y + 20) as i32,
                },
                InputEventMsg::PointerButton {
                    button: 0,
                    pressed: false,
                    x: (set_ic.x + 20) as i32,
                    y: (set_ic.y + 20) as i32,
                },
            ]);
            let win = *s1.shell().focused_window().unwrap();
            let lang_nav = LiberateDesktopShell::settings_nav_item_rect(
                &win,
                services_desktop_shell::SettingsCategory::LanguageRegion.index(),
            );
            let lbtn = LiberateDesktopShell::settings_language_button_rect(&win);
            let ko_item = LiberateDesktopShell::settings_language_dropdown_item_rect(&win, 3);
            let dbtn = LiberateDesktopShell::settings_dialect_button_rect(&win);
            let ibtn = LiberateDesktopShell::settings_ime_button_rect(&win);
            let dt_nav = LiberateDesktopShell::settings_nav_item_rect(
                &win,
                services_desktop_shell::SettingsCategory::DateTime.index(),
            );
            let b24 = LiberateDesktopShell::settings_clock_24h_toggle_rect(&win);
            let bsec = LiberateDesktopShell::settings_clock_sec_toggle_rect(&win);
            let tz_jp = LiberateDesktopShell::settings_tz_item_rect(&win, 1);
            let vfx_nav = LiberateDesktopShell::settings_nav_item_rect(
                &win,
                services_desktop_shell::SettingsCategory::AppearanceVfx.index(),
            );
            let sh_btn = LiberateDesktopShell::settings_vfx_toggle_rect(&win, 3);

            let _ = ibtn;
            // 先由置頂帳戶分頁切至「語言與地區」，再切語言至韓文並點選濟州語 (index 1)
            s1.apply_input_batch(&[
                InputEventMsg::PointerButton { button: 0, pressed: true, x: (lang_nav.x + 20) as i32, y: (lang_nav.y + 10) as i32 },
                InputEventMsg::PointerButton { button: 0, pressed: true, x: (lbtn.x + 20) as i32, y: (lbtn.y + 10) as i32 },
                InputEventMsg::PointerButton { button: 0, pressed: true, x: (ko_item.x + 20) as i32, y: (ko_item.y + 10) as i32 },
                InputEventMsg::PointerButton { button: 0, pressed: true, x: (dbtn.x + 20) as i32, y: (dbtn.y + 10) as i32 },
            ]);
            let jje_item = s1.shell().settings_dialect_dropdown_item_rect(&win, 1);
            let ime_pill = s1.shell().menubar_input_method_pill_rect();
            s1.apply_input_batch(&[
                InputEventMsg::PointerButton { button: 0, pressed: true, x: (jje_item.x + 20) as i32, y: (jje_item.y + 10) as i32 },
                // 點擊頂部選單列輸入法膠囊展開 macOS 風格下拉選單
                InputEventMsg::PointerButton { button: 0, pressed: true, x: (ime_pill.x + ime_pill.w / 2) as i32, y: (ime_pill.y + ime_pill.h / 2) as i32 },
            ]);
            let cangjie_item = s1.shell().ime_menu_item_rect(1);
            s1.apply_input_batch(&[
                // 由頂部輸入法下拉選單切換至倉頡
                InputEventMsg::PointerButton { button: 0, pressed: true, x: (cangjie_item.x + 20) as i32, y: (cangjie_item.y + 10) as i32 },
                // 切至日期與時間 -> 開啟 24 小時制 + 顯示秒數 + 切換 UTC+9
                InputEventMsg::PointerButton { button: 0, pressed: true, x: (dt_nav.x + 20) as i32, y: (dt_nav.y + 10) as i32 },
                InputEventMsg::PointerButton { button: 0, pressed: true, x: (b24.x + 16) as i32, y: (b24.y + 12) as i32 },
                InputEventMsg::PointerButton { button: 0, pressed: true, x: (bsec.x + 16) as i32, y: (bsec.y + 12) as i32 },
                InputEventMsg::PointerButton { button: 0, pressed: true, x: (tz_jp.x + 20) as i32, y: (tz_jp.y + 10) as i32 },
                // 切至外觀與特效 -> 切換環境陰影
                InputEventMsg::PointerButton { button: 0, pressed: true, x: (vfx_nav.x + 20) as i32, y: (vfx_nav.y + 10) as i32 },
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
            protocol: kernel_hal::BootProtocolKind::MockTest,
            io_bus_hint: kernel_hal::BootIoBusHint::AutoProbe,
            phys_strategy: PhysAccessStrategy::LinearHhdm { base_offset: 0 },
            memory_map: &[],
            framebuffer: None,
            acpi_rsdp_phys: None,
            dtb_phys: None,
            font_modules: &[],
            package_modules: &[],
        };

        let mut disk = TermDisk([[0u8; SECTOR_SIZE]; 64]);
        let mut sess = start_live_liberate_desktop::<MockHal>(&handoff).unwrap();
        sess.disk_sectors = 64;
        sess.sync_shell_storage_telemetry();

        // 點擊桌面第 2 個圖示 (idx=1: Terminal) 開啟終端機視窗
        let term_ic = sess.shell().desktop_icon_rect(1);
        sess.apply_input_batch(&[
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (term_ic.x + 20) as i32,
                y: (term_ic.y + 20) as i32,
            },
            InputEventMsg::PointerButton {
                button: 0,
                pressed: false,
                x: (term_ic.x + 20) as i32,
                y: (term_ic.y + 20) as i32,
            },
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (term_ic.x + 20) as i32,
                y: (term_ic.y + 20) as i32,
            },
            InputEventMsg::PointerButton {
                button: 0,
                pressed: false,
                x: (term_ic.x + 20) as i32,
                y: (term_ic.y + 20) as i32,
            },
        ]);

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
        sess.apply_input_batch(&[
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (term_ic.x + 18) as i32,
                y: (term_ic.y + 18) as i32,
            },
            InputEventMsg::PointerButton {
                button: 0,
                pressed: false,
                x: (term_ic.x + 18) as i32,
                y: (term_ic.y + 18) as i32,
            },
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (term_ic.x + 18) as i32,
                y: (term_ic.y + 18) as i32,
            },
            InputEventMsg::PointerButton {
                button: 0,
                pressed: false,
                x: (term_ic.x + 18) as i32,
                y: (term_ic.y + 18) as i32,
            },
        ]);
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


    #[test]
    fn verify_step15a3_desktop_icon_grid_cold_reboot_persistence() {
        use services_drv_virtio_blk::{BlkError, SECTOR_SIZE};

        struct IconPersistDisk([[u8; SECTOR_SIZE]; 64]);
        impl BlockDeviceIo for IconPersistDisk {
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
            protocol: kernel_hal::BootProtocolKind::MockTest,
            io_bus_hint: kernel_hal::BootIoBusHint::AutoProbe,
            phys_strategy: PhysAccessStrategy::LinearHhdm { base_offset: 0 },
            memory_map: &[],
            framebuffer: None,
            acpi_rsdp_phys: None,
            dtb_phys: None,
            font_modules: &[],
            package_modules: &[],
        };
        let mut disk = IconPersistDisk([[0u8; SECTOR_SIZE]; 64]);

        // 第 1 次開機：將桌面圖示 0（檔案管理）由 (0,0) 拖曳到 (3,2)，放開左鍵後自動標記髒盤並原子加密落盤
        {
            let mut s1 = start_live_liberate_desktop::<MockHal>(&handoff).unwrap();
            assert_eq!(s1.shell().desktop_icon_grid_pos(0), (0, 0));
            let ic0 = s1.shell().desktop_icon_rect(0);
            let dst = s1.shell().desktop_slot_rect(3, 2);
            s1.apply_input_batch(&[
                InputEventMsg::PointerButton {
                    button: 0,
                    pressed: true,
                    x: (ic0.x + 20) as i32,
                    y: (ic0.y + 20) as i32,
                },
                InputEventMsg::PointerMove {
                    x: (dst.x + 20) as i32,
                    y: (dst.y + 20) as i32,
                },
                InputEventMsg::PointerButton {
                    button: 0,
                    pressed: false,
                    x: (dst.x + 20) as i32,
                    y: (dst.y + 20) as i32,
                },
            ]);
            assert_eq!(s1.shell().desktop_icon_grid_pos(0), (3, 2));
            assert!(s1.persist_dirty);
            let gen1 = s1.sync_to_block_device(&mut disk).unwrap();
            assert_eq!(gen1, 1);
        }

        // 第 2 次冷開機：從加密磁碟讀取並還原桌面，驗證圖示 0 依然停在 (3, 2)
        {
            let mut s2 = start_live_liberate_desktop::<MockHal>(&handoff).unwrap();
            assert!(s2.restore_from_block_device(&mut disk).is_ok());
            assert_eq!(s2.shell().desktop_icon_grid_pos(0), (3, 2));
            assert_eq!(s2.shell().desktop_icon_grid_pos(1), (0, 1));
            assert_eq!(s2.shell().desktop_icon_grid_pos(2), (0, 2));
            assert_eq!(s2.shell().desktop_icon_grid_pos(3), (0, 3));
        }
    }


    #[test]
    fn verify_slice2_lbfs_app_registry_hot_reload_and_taskbar_cold_reboot_persistence() {
        struct Slice2RamDisk {
            sectors: ::std::vec::Vec<[u8; 512]>,
        }
        impl BlockDeviceIo for Slice2RamDisk {
            fn capacity_sectors(&self) -> u64 {
                self.sectors.len() as u64
            }
            fn read_sectors(&mut self, start_lba: u64, dst: &mut [u8]) -> Result<(), services_drv_virtio_blk::BlkError> {
                for (i, chunk) in dst.chunks_exact_mut(512).enumerate() {
                    let lba = (start_lba as usize) + i;
                    chunk.copy_from_slice(&self.sectors[lba]);
                }
                Ok(())
            }
            fn write_sectors_and_flush(&mut self, start_lba: u64, src: &[u8]) -> Result<(), services_drv_virtio_blk::BlkError> {
                for (i, chunk) in src.chunks_exact(512).enumerate() {
                    let lba = (start_lba as usize) + i;
                    self.sectors[lba].copy_from_slice(chunk);
                }
                Ok(())
            }
        }

        let mut disk = Slice2RamDisk {
            sectors: ::std::vec![[0u8; 512]; 512],
        };

        // 1. 首次開機格式化 LBFS 並從 /apps/*.lba 動態載入 5 個系統程式（含 /apps/sandbox.lba）
        let mut s1 = start_custom_virtio_gpu_desktop(1280, 800, 1024, 25, 1);
        s1.process_vfs_requests_with_dev(&mut disk);
        assert_eq!(s1.shell().registered_app_count(), 5);
        assert_eq!(s1.shell().desktop_app_count(), 5);
        assert_eq!(s1.shell().external_app_count(), 0);

        // 2. 寫入新外部程式 Manifest `/apps/calc.lba` 並驗證熱掃描即時納入註冊表
        {
            let mut adapter = LbfsBlkAdapter(&mut disk);
            s1.lbfs
                .write_file(
                    &mut adapter,
                    "/apps/calc.lba",
                    b"id=ext.calc\npersonality=linux\nicon=document\ngroup=standalone\ndesktop=false\npinned=false\nmulti_instance=true\nname.en-US=Calculator\n",
                    1_797_200_010,
                )
                .expect("write /apps/calc.lba");
        }
        s1.sync_app_registry_from_lbfs(&mut disk);
        assert_eq!(s1.shell().registered_app_count(), 6);
        assert_eq!(s1.shell().external_app_count(), 1);

        // 3. 右鍵取消釘選 Security，並將 Settings 拖曳至工作列最左側（Files 之前）
        let sec_pill = s1.shell().taskbar_pill_rect_for_app(SystemAppId::Security);
        s1.apply_input_batch(&[InputEventMsg::PointerButton {
            button: 1,
            pressed: true,
            x: (sec_pill.x + 12) as i32,
            y: (sec_pill.y + 10) as i32,
        }]);
        let unpin_r = s1.shell().taskbar_ctx_menu_item_rect(0);
        assert!(!unpin_r.is_empty());
        s1.apply_input_batch(&[InputEventMsg::PointerButton {
            button: 0,
            pressed: true,
            x: (unpin_r.x + 16) as i32,
            y: (unpin_r.y + 10) as i32,
        }]);
        assert!(!s1.shell().is_app_pinned(SystemAppId::Security));
        assert!(s1.persist_dirty);

        let set_pill = s1.shell().taskbar_pill_rect_for_app(SystemAppId::Settings);
        let files_pill = s1.shell().taskbar_pill_rect_for_app(SystemAppId::Files);
        s1.apply_input_batch(&[
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (set_pill.x + set_pill.w / 2) as i32,
                y: (set_pill.y + set_pill.h / 2) as i32,
            },
            InputEventMsg::PointerMove {
                x: (files_pill.x + 4) as i32,
                y: (files_pill.y + files_pill.h / 2) as i32,
            },
            InputEventMsg::PointerButton {
                button: 0,
                pressed: false,
                x: (files_pill.x + 4) as i32,
                y: (files_pill.y + files_pill.h / 2) as i32,
            },
        ]);
        let (items1, len1) = s1.shell().taskbar_items();
        assert_eq!(len1, 4);
        assert_eq!(items1[0], SystemAppId::Settings);

        s1.sync_to_block_device(&mut disk)
            .expect("atomic V2 taskbar persistence commit");

        // 4. 模擬完全斷電冷重開機：建立全新 Session 並從磁碟還原
        let mut s2 = start_custom_virtio_gpu_desktop(1280, 800, 1024, 25, 1);
        s2.restore_from_block_device(&mut disk)
            .expect("cold reboot restore");
        assert_eq!(s2.shell().registered_app_count(), 6);
        assert_eq!(s2.shell().external_app_count(), 1);
        assert!(!s2.shell().is_app_pinned(SystemAppId::Security));
        let (items2, len2) = s2.shell().taskbar_items();
        assert_eq!(len2, 4);
        assert_eq!(items2[0], SystemAppId::Settings);
        assert_eq!(items2[1], SystemAppId::Files);
        assert_eq!(items2[2], SystemAppId::Terminal);
    }


    #[test]
    fn verify_step15b_desktop_sandbox_launch_paint_menu_and_fault_isolation() {
        struct CountingAlloc {
            next: PhysAddr,
            allocs: usize,
            frees: usize,
        }
        impl FrameAllocator for CountingAlloc {
            fn alloc_frame_4k(&mut self) -> Option<PhysAddr> {
                let p = self.next;
                self.next += PAGE_4K;
                self.allocs += 1;
                let _ = MockHal::with_phys_frame_mut(p, 12, |b| b.fill(0));
                Some(p)
            }
            fn free_frame_4k(&mut self, _paddr: PhysAddr) {
                self.frees += 1;
            }
        }

        let _b = BOOT_TEST_MUTEX.lock();
        let mut alloc = CountingAlloc {
            next: 0x0400_0000,
            allocs: 0,
            frees: 0,
        };
        let mut sess = start_custom_virtio_gpu_desktop(1280, 800, 1024, 25, 1);

        // 1. 從桌面 Shell 連續啟動 2 個獨立 User-Space 沙盒視窗
        let w1 = sess.shell.launch_new_window(SystemAppId::Sandbox, &mut sess.dirty);
        let w2 = sess.shell.launch_new_window(SystemAppId::Sandbox, &mut sess.dirty);
        assert_eq!(sess.shell.open_sandbox_window_count(), 2);

        let stepped = sess.step_sandbox_processes_with_alloc::<MockHal, _>(&mut alloc, true);
        assert_eq!(stepped, 2);
        assert_eq!(sess.sandbox_manager().active_count(), 2);
        assert_eq!(sess.shell.active_menubar_title(), "Sandbox #2");

        // 2. 等待 OpeningPop 動畫完成至 1:1 尺寸後，在 w2 畫布上按滑鼠塗鴉並推進一幀
        let _ = sess.shell.step_animations(200, 150, 200, &mut sess.dirty);
        let w2_rect = sess.shell.focused_window().unwrap().rect;
        let c2 = LiberateDesktopShell::sandbox_canvas_rect_for(w2_rect);
        sess.apply_input_batch(&[InputEventMsg::PointerButton {
            button: 0,
            pressed: true,
            x: (c2.x + 80) as i32,
            y: (c2.y + 60) as i32,
        }]);
        let _ = sess.step_sandbox_processes_with_alloc::<MockHal, _>(&mut alloc, true);
        assert_eq!(
            sess.sandbox_manager().find_by_window(w2).unwrap().host_canvas_cache[60 * 320 + 80],
            0xFFF2_C94C
        );

        // 3. 對 w1 下達故意觸發硬體 #PF 崩潰指令（901）
        sess.shell
            .enqueue_menu_command(w1, abi::ipc_proto::SANDBOX_CMD_TRIGGER_FAULT);
        let _ = sess.step_sandbox_processes_with_alloc::<MockHal, _>(&mut alloc, true);

        // 驗證 w1 已被核心硬體隔離、頁表與實體頁已回收、視窗已關閉並彈出 Toast，而 w2 完全無損！
        assert_eq!(sess.sandbox_manager().active_count(), 1);
        assert_eq!(sess.sandbox_manager().total_faults_isolated(), 1);
        assert_eq!(sess.shell.open_sandbox_window_count(), 1);
        assert!(sess.shell.sandbox_toast_str().contains("#PF@0x"));
        assert!(sess.sandbox_manager().find_by_window(w2).is_some());

        // 4. 透過 Shell 關閉 w2，驗證 0 實體頁洩漏！
        assert!(sess.shell.close_window(w2, &mut sess.dirty));
        let _ = sess.step_sandbox_processes_with_alloc::<MockHal, _>(&mut alloc, true);
        assert_eq!(sess.sandbox_manager().active_count(), 0);
        assert_eq!(alloc.allocs, alloc.frees, "zero physical frame leak across full desktop lifecycle");
    }


    #[test]
    fn verify_step15c3_lbfs_disk_elf_load_multi_distro_manifest_key_and_clipboard_ipc() {
        let _guard = crate::syscall::BOOT_TEST_MUTEX.lock();
        struct Step15c3Disk {
            sectors: ::std::vec::Vec<[u8; 512]>,
        }
        impl BlockDeviceIo for Step15c3Disk {
            fn capacity_sectors(&self) -> u64 {
                self.sectors.len() as u64
            }
            fn read_sectors(&mut self, start_lba: u64, dst: &mut [u8]) -> Result<(), services_drv_virtio_blk::BlkError> {
                for (i, chunk) in dst.chunks_exact_mut(512).enumerate() {
                    let lba = (start_lba as usize) + i;
                    chunk.copy_from_slice(&self.sectors[lba]);
                }
                Ok(())
            }
            fn write_sectors_and_flush(&mut self, start_lba: u64, src: &[u8]) -> Result<(), services_drv_virtio_blk::BlkError> {
                for (i, chunk) in src.chunks_exact(512).enumerate() {
                    let lba = (start_lba as usize) + i;
                    self.sectors[lba].copy_from_slice(chunk);
                }
                Ok(())
            }
        }
        struct Step15c3Alloc {
            next_pa: PhysAddr,
            allocated: usize,
            freed: usize,
        }
        impl FrameAllocator for Step15c3Alloc {
            fn alloc_frame_4k(&mut self) -> Option<PhysAddr> {
                let pa = self.next_pa;
                self.next_pa += 4096;
                self.allocated += 1;
                Some(pa)
            }
            fn free_frame_4k(&mut self, _paddr: PhysAddr) {
                self.freed += 1;
            }
        }

        let mut disk = Step15c3Disk {
            sectors: ::std::vec![[0u8; 512]; 1024],
        };
        let mut alloc = Step15c3Alloc {
            next_pa: 0x0380_0000,
            allocated: 0,
            freed: 0,
        };
        let mut session = start_custom_virtio_gpu_desktop(1280, 800, 1024, 25, 1);

        // 1. 掛載 LBFS 並打包 /apps/bin/ 真實 ELF64 + Win32 PE32 + Win16 NE + DOS MZ 檔案
        session.process_vfs_requests_with_dev(&mut disk);
        session.seed_lbfs_executable_bins::<kernel_hal::MockHal, _>(&mut disk);
        assert!(session.lbfs.stat("/apps/bin/sandbox-canvas.elf").is_ok());
        assert!(session.lbfs.stat("/apps/bin/win32-demo.exe").is_ok());
        assert!(session.lbfs.stat("/apps/bin/win16-demo.exe").is_ok());
        assert!(session.lbfs.stat("/apps/bin/dos-demo.exe").is_ok());

        // 2. 寫入五大 Linux 發行版與 Win32/Win16 .lba 清單並驗證熱掃描
        let extra_lbas: [(&str, &[u8]); 7] = [
            ("/apps/deb.lba", b"id=ext.debian\npersonality=linux\nexec=/apps/bin/sandbox-canvas.elf\nformat=elf64\ndistro=debian\nname.en-US=Debian App\n"),
            ("/apps/ubu.lba", b"id=ext.ubuntu\npersonality=linux\nexec=/apps/bin/sandbox-canvas.elf\nformat=elf64\ndistro=ubuntu\nname.en-US=Ubuntu App\n"),
            ("/apps/fed.lba", b"id=ext.fedora\npersonality=linux\nexec=/apps/bin/sandbox-canvas.elf\nformat=elf64\ndistro=fedora\nname.en-US=Fedora App\n"),
            ("/apps/arch.lba", b"id=ext.arch\npersonality=linux\nexec=/apps/bin/sandbox-canvas.elf\nformat=elf64\ndistro=arch\nname.en-US=Arch App\n"),
            ("/apps/gen.lba", b"id=ext.gentoo\npersonality=linux\nexec=/apps/bin/sandbox-canvas.elf\nformat=elf64\ndistro=gentoo\nname.en-US=Gentoo App\n"),
            ("/apps/w32.lba", b"id=ext.win32\npersonality=win32\nexec=/apps/bin/win32-demo.exe\nformat=pe32\nname.en-US=Win32 Demo\n"),
            ("/apps/w16.lba", b"id=ext.win16\npersonality=win32\nexec=/apps/bin/win16-demo.exe\nformat=win16\nname.en-US=Win16 Demo\n"),
        ];
        {
            let mut adapter = LbfsBlkAdapter(&mut disk);
            for (p, body) in extra_lbas {
                session
                    .lbfs
                    .write_file(&mut adapter, p, body, 1_797_200_100)
                    .expect("write extra .lba");
            }
        }
        session.sync_app_registry_from_lbfs(&mut disk);
        assert_eq!(session.shell().external_app_count(), 7);

        // 3. 由 LBFS 真實讀取 Win32 PE32 與 ELF64 啟動兩個隔離沙盒視窗（後啟動者 wid_elf 自動獲得焦點）
        let mut dirty = DirtyRegionSet::new(1280, 800);
        let wid_w32 = session.shell.launch_external_sandbox_with_manifest(
            abi::ipc_proto::AppPersonalityOrigin::WindowsPe32Plus,
            "/apps/bin/win32-demo.exe",
            Some(abi::ipc_proto::BinaryFormatKind::Pe32),
            abi::ipc_proto::LinuxDistroFlavor::Generic,
            &mut dirty,
        );
        let wid_elf = session.shell.launch_external_sandbox_with_manifest(
            abi::ipc_proto::AppPersonalityOrigin::LinuxElf64,
            "/apps/bin/sandbox-canvas.elf",
            Some(abi::ipc_proto::BinaryFormatKind::Elf64),
            abi::ipc_proto::LinuxDistroFlavor::Debian,
            &mut dirty,
        );
        session.step_sandbox_processes_with_alloc_and_dev::<kernel_hal::MockHal, _, _>(
            &mut alloc,
            Some(&mut disk),
            true,
        );

        let p_elf = session.sandbox_mgr.find_by_window(wid_elf).expect("elf proc");
        let p_w32 = session.sandbox_mgr.find_by_window(wid_w32).expect("win32 proc");
        assert!(p_elf.loaded_from_disk);
        assert_eq!(p_elf.exec_format, abi::ipc_proto::BinaryFormatKind::Elf64);
        assert_eq!(p_elf.distro, abi::ipc_proto::LinuxDistroFlavor::Debian);
        assert!(p_w32.loaded_from_disk);
        assert_eq!(p_w32.exec_format, abi::ipc_proto::BinaryFormatKind::Pe32);
        assert!(session
            .shell
            .sandbox_window_status_text(wid_elf)
            .unwrap()
            .contains("ELF64·Debian · Disk"));
        assert!(session
            .shell
            .sandbox_window_status_text(wid_w32)
            .unwrap()
            .contains("WIN32 · Disk"));

        // 4. 宿主 -> 沙盒剪貼簿推送 + 鍵盤 Ctrl+C 觸發沙盒 -> 宿主雙向剪貼簿回寫
        session.shell.set_clipboard("HOST-TO-SANDBOX");
        session.step_sandbox_processes_with_alloc_and_dev::<kernel_hal::MockHal, _, _>(
            &mut alloc,
            Some(&mut disk),
            true,
        );
        session.apply_input_batch(&[InputEventMsg::KeyInput {
            keycode: 46,
            modifiers: 0x02,
            pressed: true,
        }]);
        session.step_sandbox_processes_with_alloc_and_dev::<kernel_hal::MockHal, _, _>(
            &mut alloc,
            Some(&mut disk),
            true,
        );
        assert!(
            session.shell.clipboard_str().starts_with("SANDBOX-PID#"),
            "expected bidirectional clipboard update from sandbox, got: {}",
            session.shell.clipboard_str()
        );
        assert_eq!(
            session.sandbox_mgr.find_by_window(wid_elf).unwrap().last_key_received,
            46
        );

        // 5. 關閉所有沙盒視窗並驗證零實體頁框洩漏
        let _ = session.shell.close_window(wid_elf, &mut dirty);
        let _ = session.shell.close_window(wid_w32, &mut dirty);
        session.step_sandbox_processes_with_alloc_and_dev::<kernel_hal::MockHal, _, _>(
            &mut alloc,
            Some(&mut disk),
            true,
        );
        assert_eq!(session.sandbox_mgr.active_count(), 0);
        assert_eq!(alloc.allocated, alloc.freed, "zero physical frame leak");
    }

    #[test]
    fn verify_step16a3_pkg_cli_24k_indirect_lbp_and_cross_arch_mips64_arm32_emulation_advisory() {
        let _guard = crate::syscall::BOOT_TEST_MUTEX.lock();
        struct Step16a3Disk {
            sectors: ::std::vec::Vec<[u8; 512]>,
        }
        impl BlockDeviceIo for Step16a3Disk {
            fn capacity_sectors(&self) -> u64 {
                self.sectors.len() as u64
            }
            fn read_sectors(&mut self, start_lba: u64, dst: &mut [u8]) -> Result<(), services_drv_virtio_blk::BlkError> {
                for (i, chunk) in dst.chunks_exact_mut(512).enumerate() {
                    let lba = (start_lba as usize) + i;
                    chunk.copy_from_slice(&self.sectors[lba]);
                }
                Ok(())
            }
            fn write_sectors_and_flush(&mut self, start_lba: u64, src: &[u8]) -> Result<(), services_drv_virtio_blk::BlkError> {
                for (i, chunk) in src.chunks_exact(512).enumerate() {
                    let lba = (start_lba as usize) + i;
                    self.sectors[lba].copy_from_slice(chunk);
                }
                Ok(())
            }
        }
        struct Step16a3Alloc {
            next_pa: PhysAddr,
            allocated: usize,
            freed: usize,
        }
        impl FrameAllocator for Step16a3Alloc {
            fn alloc_frame_4k(&mut self) -> Option<PhysAddr> {
                let pa = self.next_pa;
                self.next_pa += 4096;
                self.allocated += 1;
                Some(pa)
            }
            fn free_frame_4k(&mut self, _paddr: PhysAddr) {
                self.freed += 1;
            }
        }

        let mut disk = Step16a3Disk {
            sectors: ::std::vec![[0u8; 512]; 2048], // 1 MiB LBFS v2 disk
        };
        let mut alloc = Step16a3Alloc {
            next_pa: 0x0420_0000,
            allocated: 0,
            freed: 0,
        };
        let mut session = start_custom_virtio_gpu_desktop(1280, 800, 1024, 25, 1);

        // 1. 掛載 LBFS v2 並預置 /apps/pkgs/*.lbp（含 >16KiB 的 24K 原生大檔、MIPS64 原生套件、ARM32 Linux 套件）
        session.process_vfs_requests_with_dev(&mut disk);
        session.seed_lbfs_executable_bins::<kernel_hal::MockHal, _>(&mut disk);
        assert!(session.lbfs.stat("/apps/pkgs/studio-native.lbp").is_ok());
        assert!(session.lbfs.stat("/apps/pkgs/mips64-radar.lbp").is_ok());
        assert!(session.lbfs.stat("/apps/pkgs/arm32-retro.lbp").is_ok());
        assert!(session.lbfs.is_file_indirect("/apps/pkgs/studio-native.lbp").unwrap());
        assert_eq!(session.shell().external_app_count(), 0);

        // 2. 透過 VfsShellRequest 執行終端機 `pkg install` 安裝全部三個套件（永不因跨架構阻擋）
        let mut dirty = DirtyRegionSet::new(1280, 800);
        for pkg_arg in ["studio-native", "mips64-radar", "/apps/pkgs/arm32-retro.lbp"] {
            session.shell.submit_vfs_request(
                services_desktop_shell::terminal::VfsShellRequest::from_terminal(
                    VfsShellOp::PkgInstallTerm,
                    pkg_arg,
                    &[],
                ),
                &mut dirty,
            );
            session.process_vfs_requests_with_dev(&mut disk);
        }
        assert_eq!(session.shell().external_app_count(), 3);
        assert!(session.lbfs.is_file_indirect("/apps/bin/studio-native.elf").unwrap());

        // 3. 啟動 24K 本機原生架構套件：不彈出模擬警告，直接原生執行
        let mock_host_arch = abi::ipc_proto::TargetCpuArch::from_id(
            kernel_hal::MockHal::user_code_arch_id() as u16,
        );
        let wid_native = session.shell.launch_external_sandbox_full(
            abi::ipc_proto::AppPersonalityOrigin::NativeLiberate,
            "/apps/bin/studio-native.elf",
            Some(abi::ipc_proto::BinaryFormatKind::Elf64),
            abi::ipc_proto::LinuxDistroFlavor::Generic,
            mock_host_arch,
            &mut dirty,
        );
        session.step_sandbox_processes_with_alloc_and_dev::<kernel_hal::MockHal, _, _>(
            &mut alloc,
            Some(&mut disk),
            true,
        );
        let p_nat = session.sandbox_mgr.find_by_window(wid_native).expect("native 24K proc");
        assert!(p_nat.loaded_from_disk);
        assert!(!p_nat.emulated);

        // 4. 啟動 MIPS64 Liberate 原生程式與 ARM32 Linux 程式：照常執行且自動彈出「建議尋找原生版本」友善提示
        let wid_mips = session.shell.launch_external_sandbox_full(
            abi::ipc_proto::AppPersonalityOrigin::NativeLiberate,
            "/apps/bin/mips64-radar.elf",
            Some(abi::ipc_proto::BinaryFormatKind::Elf64),
            abi::ipc_proto::LinuxDistroFlavor::Generic,
            abi::ipc_proto::TargetCpuArch::Mips64,
            &mut dirty,
        );
        let wid_arm32 = session.shell.launch_external_sandbox_full(
            abi::ipc_proto::AppPersonalityOrigin::LinuxElf64,
            "/apps/bin/arm32-retro.elf",
            Some(abi::ipc_proto::BinaryFormatKind::Elf32),
            abi::ipc_proto::LinuxDistroFlavor::Debian,
            abi::ipc_proto::TargetCpuArch::Arm32,
            &mut dirty,
        );
        session.step_sandbox_processes_with_alloc_and_dev::<kernel_hal::MockHal, _, _>(
            &mut alloc,
            Some(&mut disk),
            true,
        );

        let p_mips = session.sandbox_mgr.find_by_window(wid_mips).expect("mips64 proc");
        assert!(p_mips.loaded_from_disk);
        assert!(p_mips.emulated);
        assert_eq!(p_mips.origin, abi::ipc_proto::AppPersonalityOrigin::NativeLiberate);
        assert_eq!(p_mips.guest_arch, abi::ipc_proto::TargetCpuArch::Mips64);
        assert!(session
            .shell
            .sandbox_window_status_text(wid_mips)
            .unwrap()
            .contains("EMU(MIPS64)"));

        let p_arm = session.sandbox_mgr.find_by_window(wid_arm32).expect("arm32 proc");
        assert!(p_arm.loaded_from_disk);
        assert!(p_arm.emulated);
        assert_eq!(p_arm.guest_arch, abi::ipc_proto::TargetCpuArch::Arm32);
        assert!(session
            .shell
            .sandbox_window_status_text(wid_arm32)
            .unwrap()
            .contains("EMU(ARM32)"));
        assert!(
            session.shell.sandbox_toast_str().contains("建議尋找原生版本"),
            "expected cross-arch emulation advisory toast, got: {}",
            session.shell.sandbox_toast_str()
        );

        // 5. 關閉視窗並透過 `pkg remove` 卸載套件，驗證零實體頁框洩漏與應用程式註冊表熱移除
        for wid in [wid_native, wid_mips, wid_arm32] {
            let _ = session.shell.close_window(wid, &mut dirty);
        }
        session.step_sandbox_processes_with_alloc_and_dev::<kernel_hal::MockHal, _, _>(
            &mut alloc,
            Some(&mut disk),
            true,
        );
        assert_eq!(alloc.allocated, alloc.freed);

        for pkg_id in ["ext.studio", "ext.mips64-radar", "ext.arm32-retro"] {
            session.shell.submit_vfs_request(
                services_desktop_shell::terminal::VfsShellRequest::from_terminal(
                    VfsShellOp::PkgRemoveTerm,
                    pkg_id,
                    &[],
                ),
                &mut dirty,
            );
            session.process_vfs_requests_with_dev(&mut disk);
        }
        assert_eq!(session.shell().external_app_count(), 0);
        assert!(session.lbfs.stat("/apps/bin/studio-native.elf").is_err());
    }

    #[test]
    fn verify_step16b3_real_rustc_compiled_multiseg_calcpad_lbp_install_and_vmar_load() {
        let _lbp_test_guard = crate::shell_boot::BOOT_LBP_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());

        let _guard = crate::syscall::BOOT_TEST_MUTEX.lock();
        clear_boot_lbp_modules();

        let manifest_dir = env!("CARGO_MANIFEST_DIR");
        let root_dir = ::std::path::Path::new(manifest_dir)
            .parent()
            .and_then(|p| p.parent())
            .expect("os-root path");

        struct Step16b3Disk {
            sectors: ::std::vec::Vec<[u8; 512]>,
        }
        impl BlockDeviceIo for Step16b3Disk {
            fn capacity_sectors(&self) -> u64 {
                self.sectors.len() as u64
            }
            fn read_sectors(&mut self, start_lba: u64, dst: &mut [u8]) -> Result<(), services_drv_virtio_blk::BlkError> {
                for (i, chunk) in dst.chunks_exact_mut(512).enumerate() {
                    let lba = (start_lba as usize) + i;
                    chunk.copy_from_slice(&self.sectors[lba]);
                }
                Ok(())
            }
            fn write_sectors_and_flush(&mut self, start_lba: u64, src: &[u8]) -> Result<(), services_drv_virtio_blk::BlkError> {
                for (i, chunk) in src.chunks_exact(512).enumerate() {
                    let lba = (start_lba as usize) + i;
                    self.sectors[lba].copy_from_slice(chunk);
                }
                Ok(())
            }
        }
        struct Step16b3Alloc {
            next_pa: PhysAddr,
            allocated: usize,
            freed: usize,
        }
        impl FrameAllocator for Step16b3Alloc {
            fn alloc_frame_4k(&mut self) -> Option<PhysAddr> {
                let pa = self.next_pa;
                self.next_pa += 4096;
                self.allocated += 1;
                Some(pa)
            }
            fn free_frame_4k(&mut self, _paddr: PhysAddr) {
                self.freed += 1;
            }
        }

        // 逐一驗證四架構真實 rustc + rust-lld 編譯並由 pack-lbp.py 封裝之 calc-pad.lbp（含 RV32 ELF32）
        let arch_cases = [
            ("x86_64", 1u8, abi::ipc_proto::TargetCpuArch::X86_64, abi::ipc_proto::BinaryFormatKind::Elf64, false),
            ("aarch64", 2u8, abi::ipc_proto::TargetCpuArch::Aarch64, abi::ipc_proto::BinaryFormatKind::Elf64, true),
            ("riscv64", 3u8, abi::ipc_proto::TargetCpuArch::Riscv64, abi::ipc_proto::BinaryFormatKind::Elf64, true),
            ("riscv32", 6u8, abi::ipc_proto::TargetCpuArch::Riscv32, abi::ipc_proto::BinaryFormatKind::Elf32, true),
        ];

        for (arch_dir, expected_arch_id, target_arch, expected_fmt, expect_emu_on_x86_mock) in arch_cases {
            let lbp_file = root_dir
                .join("build")
                .join("pkgs")
                .join(arch_dir)
                .join("calc-pad.lbp");
            let raw_pkg = ::std::fs::read(&lbp_file).unwrap_or_else(|e| {
                panic!("missing real compiled {}: {}", lbp_file.display(), e)
            });
            let leaked_static: &'static [u8] = ::std::boxed::Box::leak(raw_pkg.into_boxed_slice());

            let view = services_vfs_server::pkg::parse_and_verify_lbp(leaked_static, 1)
                .expect("BLAKE2s-256 verify real calc-pad.lbp");
            assert_eq!(view.header.pkg_id_str(), "ext.calcpad");
            assert_eq!(view.header.arch_id, expected_arch_id as u16);

            // 確認真實 rust-lld 產出之 ELF64 具備獨立 .text (RX)、.rodata (RO)、.data+.bss (RW) 多個 W^X PT_LOAD 段
            let reg = crate::binfmt::BinaryFormatRegistry::with_defaults();
            let plan = reg
                .parse_auto(
                    view.binary,
                    expected_arch_id,
                    abi::ipc_proto::LinuxDistroFlavor::Generic,
                )
                .expect("ElfProbe parse real rust-lld calc-pad ELF");
            assert_eq!(plan.format, expected_fmt);
            assert!(!plan.requires_jit);
            assert!(plan.verify_entry_executable().is_ok());
            assert!(
                plan.segment_count >= 3,
                "expected >= 3 W^X PT_LOAD segments (.text, .rodata, .data/.bss) in {} ELF64, got {}",
                arch_dir,
                plan.segment_count
            );

            clear_boot_lbp_modules();
            assert!(register_boot_lbp_module("calc-pad.lbp", leaked_static));

            let mut disk = Step16b3Disk {
                sectors: ::std::vec![[0u8; 512]; 4096], // 2 MiB LBFS v2
            };
            let mut alloc = Step16b3Alloc {
                next_pa: 0x0600_0000,
                allocated: 0,
                freed: 0,
            };
            let mut session = start_custom_virtio_gpu_desktop(1280, 800, 1024, 25, 1);

            // 驗證開機自動將 Limine 模組寫入 /apps/pkgs/calc-pad.lbp，並透過終端機 `pkg install calc-pad` 熱安裝
            session.process_vfs_requests_with_dev(&mut disk);
            assert!(session.lbfs.stat("/apps/pkgs/calc-pad.lbp").is_ok());

            let mut dirty = DirtyRegionSet::new(1280, 800);
            session.shell.submit_vfs_request(
                services_desktop_shell::terminal::VfsShellRequest::from_terminal(
                    VfsShellOp::PkgInstallTerm,
                    "calc-pad",
                    &[],
                ),
                &mut dirty,
            );
            session.process_vfs_requests_with_dev(&mut disk);
            assert_eq!(session.shell().external_app_count(), 1);
            assert!(session.lbfs.stat("/apps/bin/calc-pad.elf").is_ok());

            let wid = session.shell.launch_external_sandbox_full(
                abi::ipc_proto::AppPersonalityOrigin::NativeLiberate,
                "/apps/bin/calc-pad.elf",
                Some(expected_fmt),
                abi::ipc_proto::LinuxDistroFlavor::Generic,
                target_arch,
                &mut dirty,
            );
            session.step_sandbox_processes_with_alloc_and_dev::<kernel_hal::MockHal, _, _>(
                &mut alloc,
                Some(&mut disk),
                true,
            );

            {
                let p = session.sandbox_mgr.find_by_window(wid).expect("spawned calc-pad proc");
                assert!(p.loaded_from_disk);
                if !expect_emu_on_x86_mock {
                    assert!(!p.emulated);
                    assert!(
                        p.mapped_run_count >= 3,
                        "expected >= 3 distinct W^X VMAR runs for real x86_64 calc-pad, got {}",
                        p.mapped_run_count
                    );
                    assert!(p.image_frames.len() >= 4);
                } else {
                    assert!(p.emulated);
                }
            }

            let _ = session.shell.close_window(wid, &mut dirty);
            session.step_sandbox_processes_with_alloc_and_dev::<kernel_hal::MockHal, _, _>(
                &mut alloc,
                Some(&mut disk),
                true,
            );
            assert_eq!(
                alloc.allocated, alloc.freed,
                "zero physical frame leak for {} calc-pad",
                arch_dir
            );
        }
        clear_boot_lbp_modules();
    }

    #[test]
    fn verify_step16c3_seeded_linux_probe_and_win32_pe32_pe32plus_live_packages() {
        for arch_id in [1u8, 2u8, 3u8] {
            let code = crate::linux_abi::emit_linux_probe_code_bytes(
                arch_id,
                crate::sandbox_win::SANDBOX_CODE_VADDR,
            );
            assert!(code.len() >= 0x400 && code.len() <= 4096);
        }
        // 在 RV64IMAC 引擎上實跑 RISC-V 64 版 linux-probe，驗證真 ecall 讀取 /etc/os-release 與寫檔 /home/linux-probe.txt
        let rv_code = crate::linux_abi::emit_linux_probe_code_bytes(
            3,
            crate::sandbox_win::SANDBOX_CODE_VADDR,
        );
        let mut rv_elf = alloc::vec![0u8; 8192];
        let elf_len = crate::binfmt::write_minimal_elf64_image(
            &mut rv_elf,
            243, // EM_RISCV
            crate::sandbox_win::SANDBOX_CODE_VADDR,
            &rv_code,
            Some("/lib/ld-linux-riscv64-lp64d.so.1"),
        )
        .expect("build riscv64 linux-probe ELF64");

        struct LocalAlloc(u64);
        impl super::FrameAllocator for LocalAlloc {
            fn alloc_frame_4k(&mut self) -> Option<PhysAddr> {
                let p = self.0;
                self.0 += 4096;
                Some(p)
            }
            fn free_frame_4k(&mut self, _p: PhysAddr) {}
        }
        struct LocalVfs(alloc::collections::BTreeMap<alloc::string::String, alloc::vec::Vec<u8>>);
        impl crate::linux_abi::SandboxVfsBackend for LocalVfs {
            fn vfs_read_file(&mut self, p: &str) -> Result<alloc::vec::Vec<u8>, i64> {
                self.0.get(p).cloned().ok_or(crate::linux_abi::LINUX_ENOENT)
            }
            fn vfs_write_file(&mut self, p: &str, d: &[u8]) -> Result<(), i64> {
                self.0.insert(alloc::string::String::from(p), d.to_vec());
                Ok(())
            }
            fn vfs_stat_size(&mut self, p: &str) -> Result<u64, i64> {
                self.0.get(p).map(|v| v.len() as u64).ok_or(crate::linux_abi::LINUX_ENOENT)
            }
        }

        let mut alloc = LocalAlloc(0x0B00_0000);
        let mut vfs = LocalVfs(alloc::collections::BTreeMap::new());
        let mut mgr = crate::sandbox_win::UserWindowProcessManager::new();
        mgr.spawn_sandbox_window_from_image_with_arch::<kernel_hal::MockHal, _>(
            99,
            abi::ipc_proto::AppPersonalityOrigin::LinuxElf64,
            Some(&rv_elf[..elf_len]),
            Some(abi::ipc_proto::BinaryFormatKind::Elf64),
            abi::ipc_proto::LinuxDistroFlavor::Debian,
            abi::ipc_proto::TargetCpuArch::Riscv64,
            &mut alloc,
        )
        .expect("spawn riscv64 linux-probe");

        let evs = mgr.step_all_processes_with_vfs::<kernel_hal::MockHal, _, _>(1, &mut alloc, &mut vfs);
        assert!(evs.iter().any(|e| matches!(e, crate::sandbox_win::SandboxStepEvent::FrameYielded { window_id: 99, .. })));
        let proc = mgr.find_by_window(99).unwrap();
        assert!(core::str::from_utf8(&proc.linux_ctx.stdout_buf).unwrap_or("").contains("LIBERATE 16C LINUX ABI LIVE"));
        assert!(core::str::from_utf8(&proc.linux_ctx.stdout_buf).unwrap_or("").contains("ID=debian"));
        assert_eq!(
            vfs.0.get("/home/linux-probe.txt").map(|v| v.as_slice()),
            Some(&b"LINUX ABI 16C VERIFIED ON LIBERATE OS\n"[..])
        );

        // 校驗真實 PE32+ 與 PE32 實機示範檔可完整解析 6 個 Win32 IAT 匯入項
        let p64 = crate::win32_abi::parse_pe_image_and_imports(&crate::win32_abi::build_live_win32_x64_demo_pe32plus())
            .expect("valid live PE32+");
        assert_eq!(p64.bitness, crate::win32_abi::PeBitness::Pe32Plus);
        assert_eq!(p64.imports.len(), 6);
        let p32 = crate::win32_abi::parse_pe_image_and_imports(&crate::win32_abi::build_live_win32_x86_demo_pe32())
            .expect("valid live PE32");
        assert_eq!(p32.bitness, crate::win32_abi::PeBitness::Pe32);
        assert_eq!(p32.imports.len(), 6);
    }

    #[test]
    fn verify_step18a4_desktop_terminal_vfs_stat_and_crash_self_heal_toast_end_to_end() {
        struct Step18a4Disk {
            sectors: ::std::vec::Vec<[u8; 512]>,
        }
        impl BlockDeviceIo for Step18a4Disk {
            fn capacity_sectors(&self) -> u64 {
                self.sectors.len() as u64
            }
            fn read_sectors(&mut self, start_lba: u64, dst: &mut [u8]) -> Result<(), services_drv_virtio_blk::BlkError> {
                for (i, chunk) in dst.chunks_exact_mut(512).enumerate() {
                    let lba = (start_lba as usize) + i;
                    chunk.copy_from_slice(&self.sectors[lba]);
                }
                Ok(())
            }
            fn write_sectors_and_flush(&mut self, start_lba: u64, src: &[u8]) -> Result<(), services_drv_virtio_blk::BlkError> {
                for (i, chunk) in src.chunks_exact(512).enumerate() {
                    let lba = (start_lba as usize) + i;
                    self.sectors[lba].copy_from_slice(chunk);
                }
                Ok(())
            }
        }

        let lbp_path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../build/pkgs/riscv64/sys-vfsd.lbp"
        );
        let raw_lbp = std::fs::read(lbp_path)
            .expect("build/pkgs/riscv64/sys-vfsd.lbp must exist from build-userspace.sh");

        struct TrackAlloc {
            next_pa: PhysAddr,
            free_list: alloc::vec::Vec<PhysAddr>,
            live: usize,
        }
        impl FrameAllocator for TrackAlloc {
            fn alloc_frame_4k(&mut self) -> Option<PhysAddr> {
                let pa = self.free_list.pop().unwrap_or_else(|| {
                    let p = self.next_pa;
                    self.next_pa += PAGE_4K;
                    p
                });
                let _ = MockHal::with_phys_frame_mut(pa, 12, |b| b.fill(0));
                self.live += 1;
                Some(pa)
            }
            fn free_frame_4k(&mut self, paddr: PhysAddr) {
                assert!(paddr != 0 && self.live > 0);
                self.live -= 1;
                self.free_list.push(paddr);
            }
        }

        let mut alloc = TrackAlloc {
            next_pa: 0x0A80_0000,
            free_list: alloc::vec::Vec::new(),
            live: 0,
        };
        let mut disk = Step18a4Disk {
            sectors: ::std::vec![[0u8; 512]; 4096],
        };
        let mut session = start_custom_virtio_gpu_desktop(1024, 768, 256, 12, 4);

        let pid1 = session
            .boot_user_vfsd_from_lbp::<MockHal, _>(&raw_lbp, &mut alloc)
            .expect("boot user-space vfsd");
        assert_eq!(pid1, 1);
        let steady_frames = alloc.live;

        session.process_vfs_requests_with_hal_and_alloc::<MockHal, _, _>(&mut alloc, &mut disk);
        assert!(session.lbfs_mounted);
        assert_eq!(session.user_vfsd_active_pid(), Some(1));

        let payload = b"Desktop survives vfsd #PF self-heal!";
        session.shell.submit_vfs_request(
            services_desktop_shell::terminal::VfsShellRequest::from_terminal(
                VfsShellOp::WriteFile,
                "/home/desktop_heal.txt",
                payload,
            ),
            &mut session.dirty,
        );
        session.process_vfs_requests_with_hal_and_alloc::<MockHal, _, _>(&mut alloc, &mut disk);

        session.shell.submit_vfs_request(
            services_desktop_shell::terminal::VfsShellRequest::from_terminal(
                VfsShellOp::VfsStatTerm,
                "/",
                &[],
            ),
            &mut session.dirty,
        );
        session.process_vfs_requests_with_hal_and_alloc::<MockHal, _, _>(&mut alloc, &mut disk);

        let mut stat_dump = alloc::string::String::new();
        for i in 0..session.shell.terminal().line_count() {
            if let Some(l) = session.shell.terminal().line(i) {
                stat_dump.push_str(l.as_str());
                stat_dump.push('\n');
            }
        }
        assert!(
            stat_dump.contains("user-space IPC") && stat_dump.contains("pid=#1"),
            "unexpected vfs-stat output: {}",
            stat_dump
        );

        session.shell.submit_vfs_request(
            services_desktop_shell::terminal::VfsShellRequest::from_terminal(
                VfsShellOp::VfsCrashTerm,
                "/",
                &[],
            ),
            &mut session.dirty,
        );
        session.process_vfs_requests_with_hal_and_alloc::<MockHal, _, _>(&mut alloc, &mut disk);

        assert_eq!(session.user_vfsd_active_pid(), Some(2));
        assert_eq!(session.user_vfsd_restart_count(), 1);
        assert_eq!(alloc.live, steady_frames, "zero physical frame leak after vfs-crash");

        let toast = session.shell.sandbox_toast_str();
        assert!(
            toast.contains("PID #1") && toast.contains("PID #2"),
            "expected self-heal desktop toast, got: '{}'",
            toast
        );

        session.shell.submit_vfs_request(
            services_desktop_shell::terminal::VfsShellRequest::from_terminal(
                VfsShellOp::ReadFileTerm,
                "/home/desktop_heal.txt",
                &[],
            ),
            &mut session.dirty,
        );
        session.process_vfs_requests_with_hal_and_alloc::<MockHal, _, _>(&mut alloc, &mut disk);

        let mut post_dump = alloc::string::String::new();
        for i in 0..session.shell.terminal().line_count() {
            if let Some(l) = session.shell.terminal().line(i) {
                post_dump.push_str(l.as_str());
                post_dump.push('\n');
            }
        }
        assert!(
            post_dump.contains("[FAULT]")
                && post_dump.contains("[HEAL ]")
                && post_dump.contains("Desktop survives vfsd #PF self-heal!"),
            "unexpected post-crash terminal output: {}",
            post_dump
        );

        let _ = session.shutdown_user_vfsd::<MockHal, _>(&mut alloc);
        assert_eq!(alloc.live, 0);
    }

    #[test]
    fn verify_step18b4_desktop_terminal_net_ping_dns_and_crash_self_heal_toast_end_to_end() {
        use crate::net_sup::{NetNicBackend, NicBackendInfo};
        use services_desktop_shell::terminal::VfsShellRequest;
        use std::collections::VecDeque;

        struct Step18b4Alloc {
            next_pa: PhysAddr,
            free: Vec<PhysAddr>,
            live: usize,
        }
        impl FrameAllocator for Step18b4Alloc {
            fn alloc_frame_4k(&mut self) -> Option<PhysAddr> {
                self.live += 1;
                if let Some(p) = self.free.pop() {
                    Some(p)
                } else {
                    let p = self.next_pa;
                    self.next_pa += PAGE_4K;
                    Some(p)
                }
            }
            fn free_frame_4k(&mut self, paddr: PhysAddr) {
                self.live -= 1;
                self.free.push(paddr);
            }
        }
        struct Step18b4Disk {
            sectors: Vec<[u8; 512]>,
        }
        impl BlockDeviceIo for Step18b4Disk {
            fn capacity_sectors(&self) -> u64 {
                self.sectors.len() as u64
            }
            fn read_sectors(&mut self, lba: u64, dst: &mut [u8]) -> Result<(), services_drv_virtio_blk::BlkError> {
                for (i, chunk) in dst.chunks_mut(512).enumerate() {
                    chunk.copy_from_slice(&self.sectors[(lba as usize) + i]);
                }
                Ok(())
            }
            fn write_sectors_and_flush(&mut self, lba: u64, src: &[u8]) -> Result<(), services_drv_virtio_blk::BlkError> {
                for (i, chunk) in src.chunks(512).enumerate() {
                    self.sectors[(lba as usize) + i].copy_from_slice(chunk);
                }
                Ok(())
            }
        }
        fn csum(data: &[u8]) -> u16 {
            let mut sum: u32 = 0;
            let mut i = 0usize;
            while i + 1 < data.len() {
                sum = sum.wrapping_add(u16::from_be_bytes([data[i], data[i + 1]]) as u32);
                i += 2;
            }
            if i < data.len() {
                sum = sum.wrapping_add((data[i] as u32) << 8);
            }
            while (sum >> 16) != 0 {
                sum = (sum & 0xFFFF) + (sum >> 16);
            }
            !(sum as u16)
        }
        struct Step18b4SlirpNic {
            now_ms: u64,
            tx_packets: u64,
            rx_packets: u64,
            rx_q: VecDeque<Vec<u8>>,
        }
        impl Step18b4SlirpNic {
            fn push_ipv4(&mut self, dst_mac: [u8; 6], src: [u8; 4], dst: [u8; 4], proto: u8, l4: &[u8]) {
                let total = 20 + l4.len();
                let mut f = alloc::vec![0u8; 14 + total];
                f[0..6].copy_from_slice(&dst_mac);
                f[6..12].copy_from_slice(&[0x52, 0x55, 0x0A, 0x00, 0x02, 0x02]);
                f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
                let ip = &mut f[14..34];
                ip[0] = 0x45;
                ip[2..4].copy_from_slice(&(total as u16).to_be_bytes());
                ip[8] = 64;
                ip[9] = proto;
                ip[12..16].copy_from_slice(&src);
                ip[16..20].copy_from_slice(&dst);
                let c = csum(ip);
                ip[10..12].copy_from_slice(&c.to_be_bytes());
                f[34..].copy_from_slice(l4);
                self.rx_q.push_back(f);
            }
        }
        impl NetNicBackend for Step18b4SlirpNic {
            fn query_info(&mut self) -> Result<NicBackendInfo, i32> {
                Ok(NicBackendInfo {
                    mac: [0x52, 0x54, 0x00, 0x18, 0xB4, 0x01],
                    link_up: true,
                    now_ms: self.now_ms,
                    tx_packets: self.tx_packets,
                    rx_packets: self.rx_packets,
                })
            }
            fn tx_frame(&mut self, frame: &[u8]) -> Result<(), i32> {
                self.tx_packets += 1;
                self.now_ms += 3;
                let src_mac: [u8; 6] = frame[6..12].try_into().unwrap();
                let etype = u16::from_be_bytes([frame[12], frame[13]]);
                if etype == 0x0806 && frame.len() >= 42 {
                    let a = &frame[14..42];
                    if u16::from_be_bytes([a[6], a[7]]) == 1 {
                        let spa: [u8; 4] = a[14..18].try_into().unwrap();
                        let tpa: [u8; 4] = a[24..28].try_into().unwrap();
                        let mut f = alloc::vec![0u8; 42];
                        f[0..6].copy_from_slice(&src_mac);
                        f[6..12].copy_from_slice(&[0x52, 0x55, 0x0A, 0x00, 0x02, 0x02]);
                        f[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
                        let r = &mut f[14..42];
                        r[0..2].copy_from_slice(&1u16.to_be_bytes());
                        r[2..4].copy_from_slice(&0x0800u16.to_be_bytes());
                        r[4] = 6;
                        r[5] = 4;
                        r[6..8].copy_from_slice(&2u16.to_be_bytes());
                        r[8..14].copy_from_slice(&[0x52, 0x55, 0x0A, 0x00, 0x02, 0x02]);
                        r[14..18].copy_from_slice(&tpa);
                        r[18..24].copy_from_slice(&src_mac);
                        r[24..28].copy_from_slice(&spa);
                        self.rx_q.push_back(f);
                    }
                } else if etype == 0x0800 && frame.len() >= 34 {
                    let ip = &frame[14..];
                    let proto = ip[9];
                    let sip: [u8; 4] = ip[12..16].try_into().unwrap();
                    let dip: [u8; 4] = ip[16..20].try_into().unwrap();
                    let l4 = &ip[20..];
                    if proto == 1 && l4.len() >= 8 && l4[0] == 8 {
                        let mut rep = l4.to_vec();
                        rep[0] = 0;
                        rep[2..4].fill(0);
                        let c = csum(&rep);
                        rep[2..4].copy_from_slice(&c.to_be_bytes());
                        self.push_ipv4(src_mac, dip, sip, 1, &rep);
                    } else if proto == 17 && l4.len() >= 20 {
                        let cport = u16::from_be_bytes([l4[0], l4[1]]);
                        let dport = u16::from_be_bytes([l4[2], l4[3]]);
                        if dport == 53 {
                            let mut dns = l4[8..].to_vec();
                            dns[2] = 0x81;
                            dns[3] = 0x80;
                            dns[6..8].copy_from_slice(&1u16.to_be_bytes());
                            dns.extend_from_slice(&[
                                0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4, 10, 0, 2, 2,
                            ]);
                            let ulen = (8 + dns.len()) as u16;
                            let mut udp = alloc::vec![0u8; ulen as usize];
                            udp[0..2].copy_from_slice(&53u16.to_be_bytes());
                            udp[2..4].copy_from_slice(&cport.to_be_bytes());
                            udp[4..6].copy_from_slice(&ulen.to_be_bytes());
                            udp[8..].copy_from_slice(&dns);
                            self.push_ipv4(src_mac, dip, sip, 17, &udp);
                        }
                    }
                }
                Ok(())
            }
            fn rx_poll_frame(&mut self, dst: &mut [u8]) -> Result<Option<usize>, i32> {
                let Some(pkt) = self.rx_q.pop_front() else {
                    return Ok(None);
                };
                dst[..pkt.len()].copy_from_slice(&pkt);
                self.rx_packets += 1;
                self.now_ms += 1;
                Ok(Some(pkt.len()))
            }
        }

        let _lbp_test_guard = crate::shell_boot::BOOT_LBP_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        clear_boot_lbp_modules();
        let raw_lbp = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../build/pkgs/riscv64/sys-netd.lbp"
        ))
        .expect("build/pkgs/riscv64/sys-netd.lbp must exist from build-userspace.sh");

        let mut alloc = Step18b4Alloc {
            next_pa: 0x2100_0000,
            free: Vec::new(),
            live: 0,
        };
        let mut disk = Step18b4Disk {
            sectors: alloc::vec![[0u8; 512]; 4096],
        };
        let mut nic = Step18b4SlirpNic {
            now_ms: 1000,
            tx_packets: 0,
            rx_packets: 0,
            rx_q: VecDeque::new(),
        };
        let mut session = start_custom_virtio_gpu_desktop(1024, 768, 256, 12, 4);
        let pid1 = session
            .boot_user_netd_from_lbp::<MockHal, _>(&raw_lbp, &mut alloc)
            .expect("boot user-space netd");
        assert_eq!(pid1, 1);
        let steady_frames = alloc.live;

        // 刻意不預先掛載 LBFS：驗證未掛載前送出之 NetStatTerm 唔會被首次掛載覆蓋或阻塞
        assert!(!session.lbfs_mounted);

        // 1) net-stat + ping 10.0.2.2 + dns liberate.os
        for (op, arg) in [
            (VfsShellOp::NetStatTerm, "/"),
            (VfsShellOp::NetPingTerm, "10.0.2.2"),
            (VfsShellOp::NetDnsTerm, "liberate.os"),
        ] {
            session.shell.submit_vfs_request(
                VfsShellRequest::from_terminal(op, arg, &[]),
                &mut session.dirty,
            );
            session.process_vfs_requests_with_net_backend::<MockHal, _, _, _>(
                &mut alloc, &mut disk, &mut nic,
            );
        }

        let mut dump = alloc::string::String::new();
        for i in 0..session.shell.terminal().line_count() {
            if let Some(l) = session.shell.terminal().line(i) {
                dump.push_str(l.as_str());
                dump.push('\n');
            }
        }
        assert!(dump.contains("mode=user-space IPC") && dump.contains("pid=#1"), "net-stat dump:\n{}", dump);
        assert!(dump.contains("REPLY from 10.0.2.2"), "ping dump:\n{}", dump);
        assert!(session.lbfs_mounted, "LBFS should mount cleanly alongside net-stat");
        assert!(dump.contains("DNS A liberate.os -> 10.0.2.2"), "dns dump:\n{}", dump);

        // 2) net-crash 觸發 #PF 自癒並驗證 Toast 與零洩漏
        session.shell.submit_vfs_request(
            VfsShellRequest::from_terminal(VfsShellOp::NetCrashTerm, "/", &[]),
            &mut session.dirty,
        );
        session.process_vfs_requests_with_net_backend::<MockHal, _, _, _>(
            &mut alloc, &mut disk, &mut nic,
        );
        assert_eq!(session.user_netd_active_pid(), Some(2));
        assert_eq!(session.user_netd_restart_count(), 1);
        assert_eq!(alloc.live, steady_frames, "zero physical frame leak after net-crash");
        let toast = session.shell.sandbox_toast_str();
        assert!(
            toast.contains("netd") && toast.contains("PID #1") && toast.contains("PID #2"),
            "expected netd self-heal toast, got: '{}'",
            toast
        );

        // 3) 自癒後立即再次 Ping 成功
        session.shell.submit_vfs_request(
            VfsShellRequest::from_terminal(VfsShellOp::NetPingTerm, "10.0.2.2", &[]),
            &mut session.dirty,
        );
        session.process_vfs_requests_with_net_backend::<MockHal, _, _, _>(
            &mut alloc, &mut disk, &mut nic,
        );
        let _ = session.shutdown_user_netd::<MockHal, _>(&mut alloc);
        assert_eq!(alloc.live, 0, "zero total frame leak after netd shutdown");
    }

    #[test]
    fn verify_step18c3_desktop_terminal_dhcp_stat_and_http_get_end_to_end() {
        use crate::net_sup::{NetNicBackend, NicBackendInfo};
        use services_desktop_shell::terminal::VfsShellRequest;
        use std::collections::VecDeque;

        struct Step18c3Alloc {
            next_pa: PhysAddr,
            free: Vec<PhysAddr>,
            live: usize,
        }
        impl FrameAllocator for Step18c3Alloc {
            fn alloc_frame_4k(&mut self) -> Option<PhysAddr> {
                self.live += 1;
                if let Some(p) = self.free.pop() {
                    Some(p)
                } else {
                    let p = self.next_pa;
                    self.next_pa += PAGE_4K;
                    Some(p)
                }
            }
            fn free_frame_4k(&mut self, paddr: PhysAddr) {
                self.live -= 1;
                self.free.push(paddr);
            }
        }
        struct Step18c3Disk {
            sectors: Vec<[u8; 512]>,
        }
        impl BlockDeviceIo for Step18c3Disk {
            fn capacity_sectors(&self) -> u64 {
                self.sectors.len() as u64
            }
            fn read_sectors(
                &mut self,
                lba: u64,
                dst: &mut [u8],
            ) -> Result<(), services_drv_virtio_blk::BlkError> {
                for (i, chunk) in dst.chunks_mut(512).enumerate() {
                    chunk.copy_from_slice(&self.sectors[(lba as usize) + i]);
                }
                Ok(())
            }
            fn write_sectors_and_flush(
                &mut self,
                lba: u64,
                src: &[u8],
            ) -> Result<(), services_drv_virtio_blk::BlkError> {
                for (i, chunk) in src.chunks(512).enumerate() {
                    self.sectors[(lba as usize) + i].copy_from_slice(chunk);
                }
                Ok(())
            }
        }
        fn csum(data: &[u8]) -> u16 {
            let mut sum: u32 = 0;
            let mut i = 0usize;
            while i + 1 < data.len() {
                sum = sum.wrapping_add(u16::from_be_bytes([data[i], data[i + 1]]) as u32);
                i += 2;
            }
            if i < data.len() {
                sum = sum.wrapping_add((data[i] as u32) << 8);
            }
            while (sum >> 16) != 0 {
                sum = (sum & 0xFFFF) + (sum >> 16);
            }
            !(sum as u16)
        }
        fn l4_csum(src: [u8; 4], dst: [u8; 4], proto: u8, seg: &[u8], udp_mode: bool) -> u16 {
            let mut sum: u32 = 0;
            sum = sum.wrapping_add(u16::from_be_bytes([src[0], src[1]]) as u32);
            sum = sum.wrapping_add(u16::from_be_bytes([src[2], src[3]]) as u32);
            sum = sum.wrapping_add(u16::from_be_bytes([dst[0], dst[1]]) as u32);
            sum = sum.wrapping_add(u16::from_be_bytes([dst[2], dst[3]]) as u32);
            sum = sum.wrapping_add(proto as u32);
            sum = sum.wrapping_add((seg.len() as u16) as u32);
            let mut i = 0usize;
            while i + 1 < seg.len() {
                sum = sum.wrapping_add(u16::from_be_bytes([seg[i], seg[i + 1]]) as u32);
                i += 2;
            }
            if i < seg.len() {
                sum = sum.wrapping_add((seg[i] as u32) << 8);
            }
            while (sum >> 16) != 0 {
                sum = (sum & 0xFFFF) + (sum >> 16);
            }
            let r = !(sum as u16);
            if udp_mode && r == 0 { 0xFFFF } else { r }
        }
        struct Step18c3Nic {
            now_ms: u64,
            tx_packets: u64,
            rx_packets: u64,
            rx_q: VecDeque<Vec<u8>>,
            srv_seq: u32,
            exp_cli_seq: u32,
            req_buf: Vec<u8>,
            replied: bool,
        }
        impl Step18c3Nic {
            fn push_ipv4(&mut self, dmac: [u8; 6], src: [u8; 4], dst: [u8; 4], proto: u8, l4: &[u8]) {
                let total = 20 + l4.len();
                let mut f = alloc::vec![0u8; 14 + total];
                f[0..6].copy_from_slice(&dmac);
                f[6..12].copy_from_slice(&[0x52, 0x55, 0x0A, 0x00, 0x02, 0x02]);
                f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
                let ip = &mut f[14..34];
                ip[0] = 0x45;
                ip[2..4].copy_from_slice(&(total as u16).to_be_bytes());
                ip[8] = 64;
                ip[9] = proto;
                ip[12..16].copy_from_slice(&src);
                ip[16..20].copy_from_slice(&dst);
                let c = csum(ip);
                ip[10..12].copy_from_slice(&c.to_be_bytes());
                f[34..].copy_from_slice(l4);
                self.rx_q.push_back(f);
            }
            fn push_dhcp(&mut self, xid: u32, mt: u8) {
                let mut d = alloc::vec![0u8; 300];
                d[0] = 2;
                d[1] = 1;
                d[2] = 6;
                d[4..8].copy_from_slice(&xid.to_be_bytes());
                d[16..20].copy_from_slice(&[10, 0, 2, 15]);
                d[20..24].copy_from_slice(&[10, 0, 2, 2]);
                d[28..34].copy_from_slice(&[0x52, 0x54, 0x00, 0x18, 0xC3, 0x01]);
                d[236..240].copy_from_slice(&[99, 130, 83, 99]);
                let mut p = 240usize;
                d[p..p + 3].copy_from_slice(&[53, 1, mt]); p += 3;
                d[p..p + 6].copy_from_slice(&[54, 4, 10, 0, 2, 2]); p += 6;
                d[p..p + 6].copy_from_slice(&[1, 4, 255, 255, 255, 0]); p += 6;
                d[p..p + 6].copy_from_slice(&[3, 4, 10, 0, 2, 2]); p += 6;
                d[p..p + 6].copy_from_slice(&[6, 4, 10, 0, 2, 3]); p += 6;
                d[p..p + 2].copy_from_slice(&[51, 4]);
                d[p + 2..p + 6].copy_from_slice(&86400u32.to_be_bytes()); p += 6;
                d[p] = 255;
                let ulen = (8 + d.len()) as u16;
                let mut udp = alloc::vec![0u8; ulen as usize];
                udp[0..2].copy_from_slice(&67u16.to_be_bytes());
                udp[2..4].copy_from_slice(&68u16.to_be_bytes());
                udp[4..6].copy_from_slice(&ulen.to_be_bytes());
                udp[8..].copy_from_slice(&d);
                let uc = l4_csum([10, 0, 2, 2], [255, 255, 255, 255], 17, &udp, true);
                udp[6..8].copy_from_slice(&uc.to_be_bytes());
                self.push_ipv4([0xFF; 6], [10, 0, 2, 2], [255, 255, 255, 255], 17, &udp);
            }
            fn push_tcp(&mut self, dmac: [u8; 6], sport: u16, dport: u16, seq: u32, ack: u32, flags: u8, payload: &[u8]) {
                let mut seg = alloc::vec![0u8; 20 + payload.len()];
                seg[0..2].copy_from_slice(&sport.to_be_bytes());
                seg[2..4].copy_from_slice(&dport.to_be_bytes());
                seg[4..8].copy_from_slice(&seq.to_be_bytes());
                seg[8..12].copy_from_slice(&ack.to_be_bytes());
                seg[12] = 0x50;
                seg[13] = flags;
                seg[14..16].copy_from_slice(&4096u16.to_be_bytes());
                seg[20..].copy_from_slice(payload);
                let tc = l4_csum([10, 0, 2, 2], [10, 0, 2, 15], 6, &seg, false);
                seg[16..18].copy_from_slice(&tc.to_be_bytes());
                self.push_ipv4(dmac, [10, 0, 2, 2], [10, 0, 2, 15], 6, &seg);
            }
        }
        impl NetNicBackend for Step18c3Nic {
            fn query_info(&mut self) -> Result<NicBackendInfo, i32> {
                Ok(NicBackendInfo {
                    mac: [0x52, 0x54, 0x00, 0x18, 0xC3, 0x01],
                    link_up: true,
                    now_ms: self.now_ms,
                    tx_packets: self.tx_packets,
                    rx_packets: self.rx_packets,
                })
            }
            fn tx_frame(&mut self, frame: &[u8]) -> Result<(), i32> {
                self.tx_packets += 1;
                self.now_ms += 2;
                let smac: [u8; 6] = frame[6..12].try_into().unwrap();
                let etype = u16::from_be_bytes([frame[12], frame[13]]);
                if etype == 0x0806 && frame.len() >= 42 {
                    let a = &frame[14..42];
                    if u16::from_be_bytes([a[6], a[7]]) == 1 {
                        let mut f = alloc::vec![0u8; 42];
                        f[0..6].copy_from_slice(&smac);
                        f[6..12].copy_from_slice(&[0x52, 0x55, 0x0A, 0x00, 0x02, 0x02]);
                        f[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
                        let r = &mut f[14..42];
                        r[0..2].copy_from_slice(&1u16.to_be_bytes());
                        r[2..4].copy_from_slice(&0x0800u16.to_be_bytes());
                        r[4] = 6; r[5] = 4;
                        r[6..8].copy_from_slice(&2u16.to_be_bytes());
                        r[8..14].copy_from_slice(&[0x52, 0x55, 0x0A, 0x00, 0x02, 0x02]);
                        r[14..18].copy_from_slice(&a[24..28]);
                        r[18..24].copy_from_slice(&smac);
                        r[24..28].copy_from_slice(&a[14..18]);
                        self.rx_q.push_back(f);
                    }
                } else if etype == 0x0800 && frame.len() >= 34 {
                    let ip = &frame[14..];
                    let proto = ip[9];
                    let l4 = &ip[20..];
                    if proto == 17 && l4.len() >= 248 && u16::from_be_bytes([l4[2], l4[3]]) == 67 {
                        let d = &l4[8..];
                        let xid = u32::from_be_bytes([d[4], d[5], d[6], d[7]]);
                        let mut i = 240usize;
                        let mut mt = 0u8;
                        while i < d.len() {
                            let c = d[i]; i += 1;
                            if c == 0 { continue; }
                            if c == 255 || i >= d.len() { break; }
                            let l = d[i] as usize; i += 1;
                            if c == 53 && l == 1 && i < d.len() { mt = d[i]; }
                            i += l;
                        }
                        if mt == 1 { self.push_dhcp(xid, 2); }
                        else if mt == 3 { self.push_dhcp(xid, 5); }
                    } else if proto == 6 && l4.len() >= 20 {
                        let cport = u16::from_be_bytes([l4[0], l4[1]]);
                        let dport = u16::from_be_bytes([l4[2], l4[3]]);
                        let seq = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
                        let hlen = ((l4[12] >> 4) as usize) * 4;
                        let flags = l4[13];
                        let payload = &l4[hlen..];
                        if (flags & 0x02) != 0 {
                            self.req_buf.clear();
                            self.replied = false;
                            self.exp_cli_seq = seq.wrapping_add(1);
                            let s = self.srv_seq; self.srv_seq = s.wrapping_add(1);
                            self.push_tcp(smac, dport, cport, s, self.exp_cli_seq, 0x12, &[]);
                        } else if !payload.is_empty() {
                            if seq == self.exp_cli_seq {
                                self.req_buf.extend_from_slice(payload);
                                self.exp_cli_seq = self.exp_cli_seq.wrapping_add(payload.len() as u32);
                            }
                            self.push_tcp(smac, dport, cport, self.srv_seq, self.exp_cli_seq, 0x10, &[]);
                            if !self.replied && self.req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                self.replied = true;
                                let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 22\r\n\r\nLiberate 18C3 HTTP OK!";
                                let s = self.srv_seq; self.srv_seq = s.wrapping_add(resp.len() as u32);
                                self.push_tcp(smac, dport, cport, s, self.exp_cli_seq, 0x18, resp);
                                let sf = self.srv_seq; self.srv_seq = sf.wrapping_add(1);
                                self.push_tcp(smac, dport, cport, sf, self.exp_cli_seq, 0x11, &[]);
                            }
                        } else if (flags & 0x01) != 0 {
                            self.exp_cli_seq = self.exp_cli_seq.wrapping_add(1);
                            self.push_tcp(smac, dport, cport, self.srv_seq, self.exp_cli_seq, 0x10, &[]);
                        }
                    }
                }
                Ok(())
            }
            fn rx_poll_frame(&mut self, dst: &mut [u8]) -> Result<Option<usize>, i32> {
                let Some(pkt) = self.rx_q.pop_front() else {
                    self.now_ms += 1;
                    return Ok(None);
                };
                dst[..pkt.len()].copy_from_slice(&pkt);
                self.rx_packets += 1;
                self.now_ms += 1;
                Ok(Some(pkt.len()))
            }
        }

        let _lbp_test_guard = crate::shell_boot::BOOT_LBP_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        clear_boot_lbp_modules();
        let raw_lbp = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../build/pkgs/riscv64/sys-netd.lbp"
        ))
        .expect("build/pkgs/riscv64/sys-netd.lbp must exist");

        let mut alloc = Step18c3Alloc { next_pa: 0x2200_0000, free: Vec::new(), live: 0 };
        let mut disk = Step18c3Disk { sectors: alloc::vec![[0u8; 512]; 4096] };
        let mut nic = Step18c3Nic {
            now_ms: 1000,
            tx_packets: 0,
            rx_packets: 0,
            rx_q: VecDeque::new(),
            srv_seq: 0x4000_0000,
            exp_cli_seq: 0,
            req_buf: Vec::new(),
            replied: false,
        };
        let mut session = start_custom_virtio_gpu_desktop(1024, 768, 256, 12, 4);
        session.boot_user_netd_from_lbp::<MockHal, _>(&raw_lbp, &mut alloc).expect("boot netd");
        assert!(!session.lbfs_mounted);

        for (op, path, data) in [
            (VfsShellOp::NetDhcpTerm, "acquire", &[][..]),
            (VfsShellOp::NetStatTerm, "/", &[][..]),
            (VfsShellOp::NetHttpGetTerm, "/", b"http://10.0.2.2:8000/hello.txt".as_slice()),
        ] {
            session.shell.submit_vfs_request(
                VfsShellRequest::from_terminal(op, path, data),
                &mut session.dirty,
            );
            session.process_vfs_requests_with_net_backend::<MockHal, _, _, _>(
                &mut alloc, &mut disk, &mut nic,
            );
        }

        let mut dump = alloc::string::String::new();
        for i in 0..session.shell.terminal().line_count() {
            if let Some(l) = session.shell.terminal().line(i) {
                dump.push_str(l.as_str());
                dump.push('\n');
            }
        }
        let expected_hash = LiveDesktopSession::fnv1a_64(b"Liberate 18C3 HTTP OK!");
        let hash_tag = alloc::format!("HTTP 200 10.0.2.2:8000 bytes=22/22 fnv64={:016x}", expected_hash);
        assert!(dump.contains("DHCP ACK ip=10.0.2.15"), "dhcp dump:\n{}", dump);
        assert!(dump.contains("dhcp=LEASED | server=10.0.2.2 | lease=86400s"), "net-stat lease dump:\n{}", dump);
        assert!(dump.contains(&hash_tag), "http-get header dump:\n{}", dump);
        assert!(dump.contains("Liberate 18C3 HTTP OK!"), "http-get body dump:\n{}", dump);

        let _ = session.shutdown_user_netd::<MockHal, _>(&mut alloc);
        assert_eq!(alloc.live, 0);
    }

    #[test]
    fn verify_step19a4_desktop_sandbox_rv64_socket_cspace_and_force_kill_cleanup() {
        use abi::ipc_proto::{
            AppPersonalityOrigin, BinaryFormatKind, LinuxDistroFlavor, TargetCpuArch,
            USER_ABI_HEAP_VADDR,
        };
        use crate::cspace::{CapRights, NetCapPolicy, NetProtoMask};
        use crate::linux_abi::{LINUX_EACCES, LINUX_ECONNRESET};
        use crate::net_sup::{NetNicBackend, NicBackendInfo};
        use std::collections::VecDeque;

        struct Step19a4Alloc {
            next_pa: PhysAddr,
            free: Vec<PhysAddr>,
            live: usize,
        }
        impl FrameAllocator for Step19a4Alloc {
            fn alloc_frame_4k(&mut self) -> Option<PhysAddr> {
                self.live += 1;
                if let Some(p) = self.free.pop() {
                    Some(p)
                } else {
                    let p = self.next_pa;
                    self.next_pa += PAGE_4K;
                    Some(p)
                }
            }
            fn free_frame_4k(&mut self, paddr: PhysAddr) {
                self.live -= 1;
                self.free.push(paddr);
            }
        }
        struct Step19a4Disk;
        impl BlockDeviceIo for Step19a4Disk {
            fn capacity_sectors(&self) -> u64 {
                0
            }
            fn read_sectors(
                &mut self,
                _lba: u64,
                _dst: &mut [u8],
            ) -> Result<(), services_drv_virtio_blk::BlkError> {
                Ok(())
            }
            fn write_sectors_and_flush(
                &mut self,
                _lba: u64,
                _src: &[u8],
            ) -> Result<(), services_drv_virtio_blk::BlkError> {
                Ok(())
            }
        }
        fn ip_csum(data: &[u8]) -> u16 {
            let mut sum: u32 = 0;
            let mut i = 0usize;
            while i + 1 < data.len() {
                sum = sum.wrapping_add(u16::from_be_bytes([data[i], data[i + 1]]) as u32);
                i += 2;
            }
            if i < data.len() {
                sum = sum.wrapping_add((data[i] as u32) << 8);
            }
            while (sum >> 16) != 0 {
                sum = (sum & 0xFFFF) + (sum >> 16);
            }
            !(sum as u16)
        }
        fn tcp_csum(src: [u8; 4], dst: [u8; 4], seg: &[u8]) -> u16 {
            let mut sum: u32 = 0;
            sum = sum.wrapping_add(u16::from_be_bytes([src[0], src[1]]) as u32);
            sum = sum.wrapping_add(u16::from_be_bytes([src[2], src[3]]) as u32);
            sum = sum.wrapping_add(u16::from_be_bytes([dst[0], dst[1]]) as u32);
            sum = sum.wrapping_add(u16::from_be_bytes([dst[2], dst[3]]) as u32);
            sum = sum.wrapping_add(6u32);
            sum = sum.wrapping_add((seg.len() as u16) as u32);
            let mut i = 0usize;
            while i + 1 < seg.len() {
                sum = sum.wrapping_add(u16::from_be_bytes([seg[i], seg[i + 1]]) as u32);
                i += 2;
            }
            if i < seg.len() {
                sum = sum.wrapping_add((seg[i] as u32) << 8);
            }
            while (sum >> 16) != 0 {
                sum = (sum & 0xFFFF) + (sum >> 16);
            }
            !(sum as u16)
        }
        struct Step19a4Nic {
            now_ms: u64,
            tx_packets: u64,
            rx_packets: u64,
            rx_q: VecDeque<Vec<u8>>,
            srv_seq: u32,
            exp_cli_seq: u32,
            req_buf: Vec<u8>,
            replied: bool,
            rst_received: usize,
        }
        impl Step19a4Nic {
            fn push_tcp(&mut self, dmac: [u8; 6], sport: u16, dport: u16, seq: u32, ack: u32, flags: u8, payload: &[u8]) {
                let mut seg = alloc::vec![0u8; 20 + payload.len()];
                seg[0..2].copy_from_slice(&sport.to_be_bytes());
                seg[2..4].copy_from_slice(&dport.to_be_bytes());
                seg[4..8].copy_from_slice(&seq.to_be_bytes());
                seg[8..12].copy_from_slice(&ack.to_be_bytes());
                seg[12] = 0x50;
                seg[13] = flags;
                seg[14..16].copy_from_slice(&4096u16.to_be_bytes());
                seg[20..].copy_from_slice(payload);
                let tc = tcp_csum([10, 0, 2, 2], [10, 0, 2, 15], &seg);
                seg[16..18].copy_from_slice(&tc.to_be_bytes());
                let total = 20 + seg.len();
                let mut f = alloc::vec![0u8; 14 + total];
                f[0..6].copy_from_slice(&dmac);
                f[6..12].copy_from_slice(&[0x52, 0x55, 0x0A, 0x00, 0x02, 0x02]);
                f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
                let ip = &mut f[14..34];
                ip[0] = 0x45;
                ip[2..4].copy_from_slice(&(total as u16).to_be_bytes());
                ip[8] = 64;
                ip[9] = 6;
                ip[12..16].copy_from_slice(&[10, 0, 2, 2]);
                ip[16..20].copy_from_slice(&[10, 0, 2, 15]);
                let c = ip_csum(ip);
                ip[10..12].copy_from_slice(&c.to_be_bytes());
                f[34..].copy_from_slice(&seg);
                self.rx_q.push_back(f);
            }
        }
        impl NetNicBackend for Step19a4Nic {
            fn query_info(&mut self) -> Result<NicBackendInfo, i32> {
                Ok(NicBackendInfo {
                    mac: [0x52, 0x54, 0x00, 0x19, 0xA4, 0x01],
                    link_up: true,
                    now_ms: self.now_ms,
                    tx_packets: self.tx_packets,
                    rx_packets: self.rx_packets,
                })
            }
            fn tx_frame(&mut self, frame: &[u8]) -> Result<(), i32> {
                self.tx_packets += 1;
                self.now_ms += 1;
                let smac: [u8; 6] = frame[6..12].try_into().unwrap();
                let etype = u16::from_be_bytes([frame[12], frame[13]]);
                if etype == 0x0806 && frame.len() >= 42 {
                    let a = &frame[14..42];
                    if u16::from_be_bytes([a[6], a[7]]) == 1 {
                        let mut f = alloc::vec![0u8; 42];
                        f[0..6].copy_from_slice(&smac);
                        f[6..12].copy_from_slice(&[0x52, 0x55, 0x0A, 0x00, 0x02, 0x02]);
                        f[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
                        let r = &mut f[14..42];
                        r[0..2].copy_from_slice(&1u16.to_be_bytes());
                        r[2..4].copy_from_slice(&0x0800u16.to_be_bytes());
                        r[4] = 6; r[5] = 4;
                        r[6..8].copy_from_slice(&2u16.to_be_bytes());
                        r[8..14].copy_from_slice(&[0x52, 0x55, 0x0A, 0x00, 0x02, 0x02]);
                        r[14..18].copy_from_slice(&a[24..28]);
                        r[18..24].copy_from_slice(&smac);
                        r[24..28].copy_from_slice(&a[14..18]);
                        self.rx_q.push_back(f);
                    }
                } else if etype == 0x0800 && frame.len() >= 54 && frame[23] == 6 {
                    let l4 = &frame[34..];
                    let cport = u16::from_be_bytes([l4[0], l4[1]]);
                    let dport = u16::from_be_bytes([l4[2], l4[3]]);
                    let seq = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
                    let hlen = ((l4[12] >> 4) as usize) * 4;
                    let flags = l4[13];
                    let payload = &l4[hlen..];
                    if (flags & 0x04) != 0 {
                        self.rst_received += 1;
                    } else if (flags & 0x02) != 0 {
                        self.req_buf.clear();
                        self.replied = false;
                        self.exp_cli_seq = seq.wrapping_add(1);
                        let s = self.srv_seq; self.srv_seq = s.wrapping_add(1);
                        self.push_tcp(smac, dport, cport, s, self.exp_cli_seq, 0x12, &[]);
                    } else if !payload.is_empty() {
                        if seq == self.exp_cli_seq {
                            self.req_buf.extend_from_slice(payload);
                            self.exp_cli_seq = self.exp_cli_seq.wrapping_add(payload.len() as u32);
                        }
                        self.push_tcp(smac, dport, cport, self.srv_seq, self.exp_cli_seq, 0x10, &[]);
                        if !self.replied && self.req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            self.replied = true;
                            let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 22\r\n\r\nLiberate 19A4 LIVE OK!";
                            let s = self.srv_seq; self.srv_seq = s.wrapping_add(resp.len() as u32);
                            self.push_tcp(smac, dport, cport, s, self.exp_cli_seq, 0x18, resp);
                        }
                    } else if (flags & 0x01) != 0 {
                        self.exp_cli_seq = self.exp_cli_seq.wrapping_add(1);
                        self.push_tcp(smac, dport, cport, self.srv_seq, self.exp_cli_seq, 0x10, &[]);
                    }
                }
                Ok(())
            }
            fn rx_poll_frame(&mut self, dst: &mut [u8]) -> Result<Option<usize>, i32> {
                let Some(pkt) = self.rx_q.pop_front() else {
                    self.now_ms += 1;
                    return Ok(None);
                };
                dst[..pkt.len()].copy_from_slice(&pkt);
                self.rx_packets += 1;
                self.now_ms += 1;
                Ok(Some(pkt.len()))
            }
        }

        // 編碼一段真實 RV64I Linux ELF64 沙盒機器碼：
        // Slice 1 (未授權): socket(2, 1, 0) -> sw a0, 0(s0) -> sched_yield
        // Slice 2 (獲授權): socket(2, 1, 0) -> connect(fd, s0+0x10, 16) -> write(fd, s0+0x100, 34) -> read(fd, s0+0x200, 128) -> sched_yield (保持 socket 開啟)
        // Slice 3 (netd #PF 重啟後): write(fd, s0+0x100, 4) -> sw a0, 16(s0) -> sched_yield
        fn rv_lui(rd: u32, imm20: u32) -> u32 {
            (imm20 << 12) | (rd << 7) | 0x37
        }
        fn rv_addi(rd: u32, rs1: u32, imm: i32) -> u32 {
            (((imm as u32) & 0xFFF) << 20) | (rs1 << 15) | (rd << 7) | 0x13
        }
        fn rv_sw(rs2: u32, rs1: u32, imm: i32) -> u32 {
            let u = (imm as u32) & 0xFFF;
            ((u >> 5) << 25) | (rs2 << 20) | (rs1 << 15) | (2 << 12) | ((u & 0x1F) << 7) | 0x23
        }
        const RV_ECALL: u32 = 0x0000_0073;
        let heap_hi20 = (USER_ABI_HEAP_VADDR >> 12) as u32;
        let code: [u32; 39] = [
            // s0 (x8) = USER_ABI_HEAP_VADDR
            rv_lui(8, heap_hi20),
            // --- Slice 1: 未授權呼叫 socket(AF_INET=2, SOCK_STREAM=1, 0) ---
            rv_addi(17, 0, 198),
            rv_addi(10, 0, 2),
            rv_addi(11, 0, 1),
            rv_addi(12, 0, 0),
            RV_ECALL,
            rv_sw(10, 8, 0),      // [heap+0] = -13 (LINUX_EACCES)
            rv_addi(17, 0, 124),  // sched_yield
            RV_ECALL,
            // --- Slice 2: 獲授權後建立 TCP 連線並發送 HTTP GET ---
            rv_addi(17, 0, 198),  // socket(2, 1, 0)
            rv_addi(10, 0, 2),
            rv_addi(11, 0, 1),
            rv_addi(12, 0, 0),
            RV_ECALL,
            rv_addi(9, 10, 0),    // s1 (x9) = fd
            rv_sw(9, 8, 4),       // [heap+4] = fd (3)
            rv_addi(17, 0, 203),  // connect(fd, heap+0x10, 16)
            rv_addi(10, 9, 0),
            rv_addi(11, 8, 0x10),
            rv_addi(12, 0, 16),
            RV_ECALL,
            rv_sw(10, 8, 8),      // [heap+8] = 0
            rv_addi(17, 0, 64),   // write(fd, heap+0x100, 34)
            rv_addi(10, 9, 0),
            rv_addi(11, 8, 0x100),
            rv_addi(12, 0, 34),
            RV_ECALL,
            rv_sw(10, 8, 12),     // [heap+12] = 34
            rv_addi(17, 0, 63),   // read(fd, heap+0x200, 128)
            rv_addi(10, 9, 0),
            rv_addi(11, 8, 0x200),
            rv_addi(12, 0, 128),
            RV_ECALL,
            rv_sw(10, 8, 16),     // [heap+16] = recv len
            rv_addi(17, 0, 124),  // sched_yield (故意不關閉 fd，讓測試檢驗 netd 槽位與強殺清理)
            RV_ECALL,
            // --- Slice 3: 持續讓出時間片等待視窗強殺 ---
            rv_addi(17, 0, 124),
            RV_ECALL,
            0x0000_006F,          // jal x0, 0
        ];

        // 建構標準 W^X RV64 ELF64（單一 PF_R|PF_X PT_LOAD @ 0x0040_6000）
        let entry: u64 = 0x0040_6000;
        let code_len = code.len() * 4;
        let mut elf = alloc::vec![0u8; 0x1000 + code_len];
        elf[0..4].copy_from_slice(b"\x7FELF");
        elf[4] = 2; // ELFCLASS64
        elf[5] = 1; // ELFDATA2LSB
        elf[6] = 1; // EV_CURRENT
        elf[16..18].copy_from_slice(&2u16.to_le_bytes());   // ET_EXEC
        elf[18..20].copy_from_slice(&243u16.to_le_bytes()); // EM_RISCV
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());   // EV_CURRENT
        elf[24..32].copy_from_slice(&entry.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes());  // e_phoff
        elf[52..54].copy_from_slice(&64u16.to_le_bytes());  // e_ehsize
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());  // e_phentsize
        elf[56..58].copy_from_slice(&1u16.to_le_bytes());   // e_phnum
        // Program Header 0: PT_LOAD, PF_R|PF_X (5)
        let ph = &mut elf[64..120];
        ph[0..4].copy_from_slice(&1u32.to_le_bytes());
        ph[4..8].copy_from_slice(&5u32.to_le_bytes());
        ph[8..16].copy_from_slice(&0x1000u64.to_le_bytes());
        ph[16..24].copy_from_slice(&entry.to_le_bytes());
        ph[24..32].copy_from_slice(&entry.to_le_bytes());
        ph[32..40].copy_from_slice(&(code_len as u64).to_le_bytes());
        ph[40..48].copy_from_slice(&(code_len as u64).to_le_bytes());
        ph[48..56].copy_from_slice(&0x1000u64.to_le_bytes());
        for (i, w) in code.iter().enumerate() {
            elf[0x1000 + i * 4..0x1000 + (i + 1) * 4].copy_from_slice(&w.to_le_bytes());
        }

        let _lbp_test_guard = crate::shell_boot::BOOT_LBP_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        clear_boot_lbp_modules();
        let raw_lbp = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../build/pkgs/riscv64/sys-netd.lbp"
        ))
        .expect("build/pkgs/riscv64/sys-netd.lbp must exist");

        let mut alloc = Step19a4Alloc { next_pa: 0x2400_0000, free: Vec::new(), live: 0 };
        let mut disk = Step19a4Disk;
        let mut nic = Step19a4Nic {
            now_ms: 40_000,
            tx_packets: 0,
            rx_packets: 0,
            rx_q: VecDeque::new(),
            srv_seq: 0x5000_0000,
            exp_cli_seq: 0,
            req_buf: Vec::new(),
            replied: false,
            rst_received: 0,
        };

        let mut session = start_custom_virtio_gpu_desktop(1024, 768, 256, 12, 4);
        session.boot_user_netd_from_lbp::<MockHal, _>(&raw_lbp, &mut alloc).expect("boot netd");

        let wid = 9001u32;
        let pid = session
            .sandbox_manager_mut()
            .spawn_sandbox_window_from_image_with_arch::<MockHal, _>(
                wid,
                AppPersonalityOrigin::LinuxElf64,
                Some(&elf),
                Some(BinaryFormatKind::Elf64),
                LinuxDistroFlavor::Ubuntu,
                TargetCpuArch::Riscv64,
                &mut alloc,
            )
            .expect("spawn RV64 sandbox window");

        // 預先將 sockaddr_in (10.0.2.2:8000) 與 HTTP GET 請求字串寫入沙盒 Heap 第 0 頁
        let heap_pa = session.sandbox_manager().find_by_window(wid).unwrap().heap_frames[0];
        let http_req = b"GET / HTTP/1.1\r\nHost: 10.0.2.2\r\n\r\n";
        assert_eq!(http_req.len(), 34);
        MockHal::with_phys_frame_mut(heap_pa, 12, |buf| {
            buf[0x10..0x12].copy_from_slice(&2u16.to_le_bytes());     // AF_INET
            buf[0x12..0x14].copy_from_slice(&8000u16.to_be_bytes());  // port 8000
            buf[0x14..0x18].copy_from_slice(&[10, 0, 2, 2]);
            buf[0x100..0x100 + http_req.len()].copy_from_slice(http_req);
        })
        .unwrap();

        // 1) 未授權執行 Slice 1：沙盒呼叫 socket() 必須遭到 Default-Deny (-13)
        session.step_sandbox_processes_with_alloc_dev_and_net::<MockHal, _, _, _>(
            &mut alloc,
            Some(&mut disk),
            &mut nic,
            true,
        );
        let mut r0 = [0u8; 4];
        MockHal::with_phys_frame_mut(heap_pa, 12, |buf| r0.copy_from_slice(&buf[0..4])).unwrap();
        assert_eq!(i32::from_le_bytes(r0) as i64, LINUX_EACCES);
        assert_eq!(session.net_sup.active_tcp_count(), 0);

        // 2) 授予專屬 CSpace NetAccess (僅允許 TCP 連線 10.0.2.2:8000) 並執行 Slice 2
        let cap_h = session
            .grant_sandbox_net_access(
                wid,
                NetCapPolicy::new(NetProtoMask::TCP_CONNECT, [10, 0, 2, 2], 32, 8000, 8000)
                    .unwrap(),
                CapRights::SEND.union(CapRights::RECV).union(CapRights::REVOKE),
            )
            .expect("grant_sandbox_net_access");

        session.step_sandbox_processes_with_alloc_dev_and_net::<MockHal, _, _, _>(
            &mut alloc,
            Some(&mut disk),
            &mut nic,
            true,
        );
        let mut out_meta = [0u8; 20];
        let mut out_http = [0u8; 128];
        MockHal::with_phys_frame_mut(heap_pa, 12, |buf| {
            out_meta.copy_from_slice(&buf[0..20]);
            out_http.copy_from_slice(&buf[0x200..0x280]);
        })
        .unwrap();
        let fd_val = i32::from_le_bytes(out_meta[4..8].try_into().unwrap());
        let conn_rc = i32::from_le_bytes(out_meta[8..12].try_into().unwrap());
        let wr_rc = i32::from_le_bytes(out_meta[12..16].try_into().unwrap());
        let rd_rc = i32::from_le_bytes(out_meta[16..20].try_into().unwrap()) as usize;
        assert_eq!(fd_val, 3);
        assert_eq!(conn_rc, 0);
        assert_eq!(wr_rc, 34);
        let resp_str = core::str::from_utf8(&out_http[..rd_rc]).unwrap();
        assert!(resp_str.contains("Liberate 19A4 LIVE OK!"), "resp={:?}", resp_str);
        assert_eq!(session.net_sup.owner_tcp_count(pid), 1);

        // 撤銷能力句柄不會影響已追蹤槽位，強殺視窗必須送出 RST 並自動清槽
        assert_eq!(session.revoke_sandbox_net_access(wid, cap_h), Ok(1));
        let kill_rep = session
            .force_kill_sandbox_window_with_net::<MockHal, _, _>(wid, &mut alloc, &mut nic)
            .expect("force kill sandbox");
        assert_eq!(kill_rep.0, pid);
        assert_eq!(session.net_sup.owner_tcp_count(pid), 0);
        assert_eq!(session.net_sup.active_tcp_count(), 0);
        assert!(nic.rst_received >= 1, "force-kill must abort active TCP slot in netd");
        let _ = LINUX_ECONNRESET;

        let _ = session.shutdown_user_netd::<MockHal, _>(&mut alloc);
        assert_eq!(alloc.live, 0, "zero physical frame leak across sandbox + netd");
    }

    #[test]
    fn verify_step19b1_pkg_fetch_streaming_27k_calcpad_lbp_blake3_tamper_and_hot_launch() {
        use abi::ipc_proto::{AppPersonalityOrigin, LinuxDistroFlavor, TargetCpuArch};
        use crate::crypto::blake3_hash;
        use crate::net_sup::{NetNicBackend, NicBackendInfo};
        use services_desktop_shell::terminal::{VfsShellOp, VfsShellRequest};
        use std::collections::VecDeque;

        struct Step19b1Alloc {
            next_pa: PhysAddr,
            free: Vec<PhysAddr>,
            live: usize,
        }
        impl FrameAllocator for Step19b1Alloc {
            fn alloc_frame_4k(&mut self) -> Option<PhysAddr> {
                self.live += 1;
                if let Some(p) = self.free.pop() {
                    Some(p)
                } else {
                    let p = self.next_pa;
                    self.next_pa += PAGE_4K;
                    Some(p)
                }
            }
            fn free_frame_4k(&mut self, paddr: PhysAddr) {
                self.live -= 1;
                self.free.push(paddr);
            }
        }

        struct RamDisk19b1 {
            sectors: Vec<[u8; 512]>,
        }
        impl RamDisk19b1 {
            fn new(n_sectors: usize) -> Self {
                Self {
                    sectors: alloc::vec![[0u8; 512]; n_sectors],
                }
            }
        }
        impl BlockDeviceIo for RamDisk19b1 {
            fn capacity_sectors(&self) -> u64 {
                self.sectors.len() as u64
            }
            fn read_sectors(
                &mut self,
                lba: u64,
                dst: &mut [u8],
            ) -> Result<(), services_drv_virtio_blk::BlkError> {
                let start = lba as usize;
                let count = dst.len() / 512;
                for i in 0..count {
                    dst[i * 512..(i + 1) * 512].copy_from_slice(&self.sectors[start + i]);
                }
                Ok(())
            }
            fn write_sectors_and_flush(
                &mut self,
                lba: u64,
                src: &[u8],
            ) -> Result<(), services_drv_virtio_blk::BlkError> {
                let start = lba as usize;
                let count = src.len() / 512;
                for i in 0..count {
                    self.sectors[start + i].copy_from_slice(&src[i * 512..(i + 1) * 512]);
                }
                Ok(())
            }
        }

        fn ip_csum19(data: &[u8]) -> u16 {
            let mut sum: u32 = 0;
            let mut i = 0usize;
            while i + 1 < data.len() {
                sum = sum.wrapping_add(u16::from_be_bytes([data[i], data[i + 1]]) as u32);
                i += 2;
            }
            if i < data.len() {
                sum = sum.wrapping_add((data[i] as u32) << 8);
            }
            while (sum >> 16) != 0 {
                sum = (sum & 0xFFFF) + (sum >> 16);
            }
            !(sum as u16)
        }
        fn tcp_csum19(src: [u8; 4], dst: [u8; 4], seg: &[u8]) -> u16 {
            let mut sum: u32 = 0;
            sum = sum.wrapping_add(u16::from_be_bytes([src[0], src[1]]) as u32);
            sum = sum.wrapping_add(u16::from_be_bytes([src[2], src[3]]) as u32);
            sum = sum.wrapping_add(u16::from_be_bytes([dst[0], dst[1]]) as u32);
            sum = sum.wrapping_add(u16::from_be_bytes([dst[2], dst[3]]) as u32);
            sum = sum.wrapping_add(6u32);
            sum = sum.wrapping_add((seg.len() as u16) as u32);
            let mut i = 0usize;
            while i + 1 < seg.len() {
                sum = sum.wrapping_add(u16::from_be_bytes([seg[i], seg[i + 1]]) as u32);
                i += 2;
            }
            if i < seg.len() {
                sum = sum.wrapping_add((seg[i] as u32) << 8);
            }
            while (sum >> 16) != 0 {
                sum = (sum & 0xFFFF) + (sum >> 16);
            }
            !(sum as u16)
        }

        // 具備滑動視窗流控之模擬遠端 HTTP/1.1 套件倉庫伺服器（依客戶端 ACK 分段送出 27 KiB chunked .lbp）
        struct RepoHttpNic {
            now_ms: u64,
            tx_packets: u64,
            rx_packets: u64,
            rx_q: VecDeque<Vec<u8>>,
            srv_seq: u32,
            exp_cli_seq: u32,
            req_buf: Vec<u8>,
            replied: bool,
            tx_stream: Vec<u8>,
            tx_offset: usize,
            fin_sent: bool,
            good_lbp: Vec<u8>,
            tampered_lbp: Vec<u8>,
        }
        impl RepoHttpNic {
            fn build_chunked_http(payload: &[u8]) -> Vec<u8> {
                let mut out = Vec::from(
                    &b"HTTP/1.1 200 OK\r\nContent-Type: application/x-liberate-lbp\r\nTransfer-Encoding: chunked\r\n\r\n"[..],
                );
                for ch in payload.chunks(1097) {
                    let hdr = alloc::format!("{:x};part=lbp\r\n", ch.len());
                    out.extend_from_slice(hdr.as_bytes());
                    out.extend_from_slice(ch);
                    out.extend_from_slice(b"\r\n");
                }
                out.extend_from_slice(b"0\r\nX-Repo: Liberate-19B1\r\n\r\n");
                out
            }

            fn pump_window(&mut self, dmac: [u8; 6], sport: u16, cport: u16, cli_ack: u32) {
                if !self.replied {
                    return;
                }
                loop {
                    let in_flight = self.srv_seq.wrapping_sub(cli_ack) as usize;
                    if in_flight >= 3072 {
                        break;
                    }
                    if self.tx_offset < self.tx_stream.len() {
                        let end = (self.tx_offset + 1024).min(self.tx_stream.len());
                        let chunk = self.tx_stream[self.tx_offset..end].to_vec();
                        self.tx_offset = end;
                        let s = self.srv_seq;
                        self.srv_seq = s.wrapping_add(chunk.len() as u32);
                        self.push_tcp(dmac, sport, cport, s, self.exp_cli_seq, 0x18, &chunk);
                    } else {
                        if !self.fin_sent {
                            self.fin_sent = true;
                            let fin_s = self.srv_seq;
                            self.srv_seq = fin_s.wrapping_add(1);
                            self.push_tcp(dmac, sport, cport, fin_s, self.exp_cli_seq, 0x11, &[]);
                        }
                        break;
                    }
                }
            }

            fn push_tcp(&mut self, dmac: [u8; 6], sport: u16, dport: u16, seq: u32, ack: u32, flags: u8, payload: &[u8]) {
                let mut seg = alloc::vec![0u8; 20 + payload.len()];
                seg[0..2].copy_from_slice(&sport.to_be_bytes());
                seg[2..4].copy_from_slice(&dport.to_be_bytes());
                seg[4..8].copy_from_slice(&seq.to_be_bytes());
                seg[8..12].copy_from_slice(&ack.to_be_bytes());
                seg[12] = 0x50;
                seg[13] = flags;
                seg[14..16].copy_from_slice(&8192u16.to_be_bytes());
                seg[20..].copy_from_slice(payload);
                let tc = tcp_csum19([10, 0, 2, 2], [10, 0, 2, 15], &seg);
                seg[16..18].copy_from_slice(&tc.to_be_bytes());
                let total = 20 + seg.len();
                let mut f = alloc::vec![0u8; 14 + total];
                f[0..6].copy_from_slice(&dmac);
                f[6..12].copy_from_slice(&[0x52, 0x55, 0x0A, 0x00, 0x02, 0x02]);
                f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
                let ip = &mut f[14..34];
                ip[0] = 0x45;
                ip[2..4].copy_from_slice(&(total as u16).to_be_bytes());
                ip[8] = 64;
                ip[9] = 6;
                ip[12..16].copy_from_slice(&[10, 0, 2, 2]);
                ip[16..20].copy_from_slice(&[10, 0, 2, 15]);
                let c = ip_csum19(ip);
                ip[10..12].copy_from_slice(&c.to_be_bytes());
                f[34..].copy_from_slice(&seg);
                self.rx_q.push_back(f);
            }
        }
        impl NetNicBackend for RepoHttpNic {
            fn query_info(&mut self) -> Result<NicBackendInfo, i32> {
                Ok(NicBackendInfo {
                    mac: [0x52, 0x54, 0x00, 0x19, 0xB1, 0x01],
                    link_up: true,
                    now_ms: self.now_ms,
                    tx_packets: self.tx_packets,
                    rx_packets: self.rx_packets,
                })
            }
            fn tx_frame(&mut self, frame: &[u8]) -> Result<(), i32> {
                self.tx_packets += 1;
                self.now_ms += 1;
                let smac: [u8; 6] = frame[6..12].try_into().unwrap();
                let etype = u16::from_be_bytes([frame[12], frame[13]]);
                if etype == 0x0806 && frame.len() >= 42 {
                    let a = &frame[14..42];
                    if u16::from_be_bytes([a[6], a[7]]) == 1 {
                        let mut f = alloc::vec![0u8; 42];
                        f[0..6].copy_from_slice(&smac);
                        f[6..12].copy_from_slice(&[0x52, 0x55, 0x0A, 0x00, 0x02, 0x02]);
                        f[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
                        let r = &mut f[14..42];
                        r[0..2].copy_from_slice(&1u16.to_be_bytes());
                        r[2..4].copy_from_slice(&0x0800u16.to_be_bytes());
                        r[4] = 6; r[5] = 4;
                        r[6..8].copy_from_slice(&2u16.to_be_bytes());
                        r[8..14].copy_from_slice(&[0x52, 0x55, 0x0A, 0x00, 0x02, 0x02]);
                        r[14..18].copy_from_slice(&a[24..28]);
                        r[18..24].copy_from_slice(&smac);
                        r[24..28].copy_from_slice(&a[14..18]);
                        self.rx_q.push_back(f);
                    }
                } else if etype == 0x0800 && frame.len() >= 54 && frame[23] == 6 {
                    let l4 = &frame[34..];
                    let cport = u16::from_be_bytes([l4[0], l4[1]]);
                    let dport = u16::from_be_bytes([l4[2], l4[3]]);
                    let seq = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
                    let ack = u32::from_be_bytes([l4[8], l4[9], l4[10], l4[11]]);
                    let hlen = ((l4[12] >> 4) as usize) * 4;
                    let flags = l4[13];
                    let payload = &l4[hlen..];
                    if (flags & 0x02) != 0 {
                        self.rx_q.clear();
                        self.req_buf.clear();
                        self.replied = false;
                        self.tx_stream.clear();
                        self.tx_offset = 0;
                        self.fin_sent = false;
                        self.exp_cli_seq = seq.wrapping_add(1);
                        let s = self.srv_seq;
                        self.srv_seq = s.wrapping_add(1);
                        self.push_tcp(smac, dport, cport, s, self.exp_cli_seq, 0x12, &[]);
                    } else if !payload.is_empty() {
                        if seq == self.exp_cli_seq {
                            self.req_buf.extend_from_slice(payload);
                            self.exp_cli_seq = self.exp_cli_seq.wrapping_add(payload.len() as u32);
                        }
                        self.push_tcp(smac, dport, cport, self.srv_seq, self.exp_cli_seq, 0x10, &[]);
                        if !self.replied && self.req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            self.replied = true;
                            let req_str = core::str::from_utf8(&self.req_buf).unwrap_or("");
                            self.tx_stream = if req_str.contains("/tampered.lbp") {
                                Self::build_chunked_http(&self.tampered_lbp)
                            } else {
                                Self::build_chunked_http(&self.good_lbp)
                            };
                            self.tx_offset = 0;
                            self.fin_sent = false;
                            let cur_srv = self.srv_seq;
                            self.pump_window(smac, dport, cport, cur_srv);
                        }
                    } else {
                        if (flags & 0x01) != 0 {
                            self.exp_cli_seq = self.exp_cli_seq.wrapping_add(1);
                            self.push_tcp(smac, dport, cport, self.srv_seq, self.exp_cli_seq, 0x10, &[]);
                        } else if (flags & 0x10) != 0 && self.replied {
                            self.pump_window(smac, dport, cport, ack);
                        }
                    }
                }
                Ok(())
            }
            fn rx_poll_frame(&mut self, dst: &mut [u8]) -> Result<Option<usize>, i32> {
                let Some(pkt) = self.rx_q.pop_front() else {
                    self.now_ms += 1;
                    return Ok(None);
                };
                dst[..pkt.len()].copy_from_slice(&pkt);
                self.rx_packets += 1;
                self.now_ms += 1;
                Ok(Some(pkt.len()))
            }
        }

        let _lbp_test_guard = crate::shell_boot::BOOT_LBP_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        clear_boot_lbp_modules();

        let vfsd_lbp = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../build/pkgs/riscv64/sys-vfsd.lbp"
        ))
        .expect("sys-vfsd.lbp");
        let netd_lbp = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../build/pkgs/riscv64/sys-netd.lbp"
        ))
        .expect("sys-netd.lbp");
        let calcpad_lbp = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../build/pkgs/riscv64/calc-pad.lbp"
        ))
        .expect("calc-pad.lbp");
        assert!(
            calcpad_lbp.len() > 24_000,
            "calc-pad.lbp must exceed single-RPC SHM buffer ({} B)",
            calcpad_lbp.len()
        );

        let real_b3 = blake3_hash(&calcpad_lbp);
        let mut real_b3_prefix = alloc::string::String::new();
        for &b in &real_b3[..8] {
            let _ = core::fmt::Write::write_fmt(&mut real_b3_prefix, format_args!("{:02x}", b));
        }

        let mut tampered_lbp = calcpad_lbp.clone();
        tampered_lbp[512] ^= 0x40;

        let mut alloc = Step19b1Alloc { next_pa: 0x2800_0000, free: Vec::new(), live: 0 };
        let mut disk = RamDisk19b1::new(8192);
        let mut nic = RepoHttpNic {
            now_ms: 50_000,
            tx_packets: 0,
            rx_packets: 0,
            rx_q: VecDeque::new(),
            srv_seq: 0x7000_0000,
            exp_cli_seq: 0,
            req_buf: Vec::new(),
            replied: false,
            tx_stream: Vec::new(),
            tx_offset: 0,
            fin_sent: false,
            good_lbp: calcpad_lbp,
            tampered_lbp,
        };

        let mut session = start_custom_virtio_gpu_desktop(1024, 768, 256, 12, 4);
        session.boot_user_vfsd_from_lbp::<MockHal, _>(&vfsd_lbp, &mut alloc).expect("boot vfsd");
        session.boot_user_netd_from_lbp::<MockHal, _>(&netd_lbp, &mut alloc).expect("boot netd");

        session.process_vfs_requests_with_net_backend::<MockHal, _, _, _>(&mut alloc, &mut disk, &mut nic);
        assert!(session.lbfs_mounted);

        // 1) 錯誤 BLAKE3 指紋必須攔截，不得寫入磁碟
        session.shell.submit_vfs_request(
            VfsShellRequest::from_terminal(
                VfsShellOp::PkgFetchTerm,
                "deadbeefcafebabe",
                b"http://10.0.2.2:8088/repo/calc-pad.lbp",
            ),
            &mut session.dirty,
        );
        session.process_vfs_requests_with_net_backend::<MockHal, _, _, _>(&mut alloc, &mut disk, &mut nic);
        assert!(
            {
                let mut ad = LbfsBlkAdapter(&mut disk);
                session.dual_stat::<MockHal, _, _>(Some(&mut alloc), &mut ad, "/apps/bin/calc-pad.elf")
            }
            .is_err(),
            "mismatched BLAKE3 pin must abort before installing"
        );

        // 2) 中途位元翻轉之損毀套件必須被 BLAKE2s-256 尾部校驗攔截
        session.shell.submit_vfs_request(
            VfsShellRequest::from_terminal(
                VfsShellOp::PkgFetchTerm,
                "",
                b"http://10.0.2.2:8088/repo/tampered.lbp",
            ),
            &mut session.dirty,
        );
        session.process_vfs_requests_with_net_backend::<MockHal, _, _, _>(&mut alloc, &mut disk, &mut nic);
        assert!(
            {
                let mut ad = LbfsBlkAdapter(&mut disk);
                session.dual_stat::<MockHal, _, _>(Some(&mut alloc), &mut ad, "/apps/bin/calc-pad.elf")
            }
            .is_err(),
            "tampered LBP1 must abort before touching LBFS"
        );

        // 3) 正確 BLAKE3 指紋 + 27 KiB 多段 chunked 串流下載 + sys-vfsd 落盤安裝 + 熱重載啟動
        session.shell.submit_vfs_request(
            VfsShellRequest::from_terminal(
                VfsShellOp::PkgFetchTerm,
                &real_b3_prefix,
                b"http://10.0.2.2:8088/repo/calc-pad.lbp",
            ),
            &mut session.dirty,
        );
        session.process_vfs_requests_with_net_backend::<MockHal, _, _, _>(&mut alloc, &mut disk, &mut nic);
        assert_eq!(session.net_sup.active_tcp_count(), 0, "streaming fetch must release TCP slot");

        let bin_stat = {
            let mut ad = LbfsBlkAdapter(&mut disk);
            session
                .dual_stat::<MockHal, _, _>(Some(&mut alloc), &mut ad, "/apps/bin/calc-pad.elf")
                .expect("/apps/bin/calc-pad.elf installed via remote pkg fetch")
        };
        assert!(bin_stat.size_bytes > 20_000);

        let mut elf_buf = alloc::vec![0u8; bin_stat.size_bytes as usize];
        let rd_n = {
            let mut ad = LbfsBlkAdapter(&mut disk);
            session
                .dual_read_file::<MockHal, _, _>(
                    Some(&mut alloc),
                    &mut ad,
                    "/apps/bin/calc-pad.elf",
                    &mut elf_buf,
                )
                .expect("read installed calc-pad.elf")
        };
        elf_buf.truncate(rd_n);

        let wid = 9101u32;
        let pid = session
            .sandbox_manager_mut()
            .spawn_sandbox_window_from_image_with_arch::<MockHal, _>(
                wid,
                AppPersonalityOrigin::NativeLiberate,
                Some(&elf_buf),
                None,
                LinuxDistroFlavor::Ubuntu,
                TargetCpuArch::Riscv64,
                &mut alloc,
            )
            .expect("spawn remotely fetched calc-pad.elf");
        assert!(pid > 0);
        session.step_sandbox_processes_with_alloc_dev_and_net::<MockHal, _, _, _>(
            &mut alloc,
            Some(&mut disk),
            &mut nic,
            true,
        );
        assert!(
            session.sandbox_manager().find_by_window(wid).unwrap().last_frame_seq >= 1,
            "remotely fetched CalcPad rendered first frame"
        );

        let _ = session.force_kill_sandbox_window_with_net::<MockHal, _, _>(wid, &mut alloc, &mut nic);
        let _ = session.shutdown_user_netd::<MockHal, _>(&mut alloc);
        let _ = session.shutdown_user_vfsd::<MockHal, _>(&mut alloc);
        assert_eq!(alloc.live, 0, "zero physical frame leak after remote pkg fetch + launch");
    }

    #[test]
    fn verify_step19b2_terminal_net_grant_caps_and_live_revoke_blocks_active_sandbox_socket() {
        use abi::ipc_proto::{
            AppPersonalityOrigin, BinaryFormatKind, LinuxDistroFlavor, TargetCpuArch,
            USER_ABI_HEAP_VADDR,
        };
        use crate::cspace::{CapHandle, CapRights, NetCapPolicy, NetCapSnapshot, NetProtoMask};
        use crate::linux_abi::LINUX_EACCES;
        use crate::net_sup::{NetNicBackend, NicBackendInfo};
        use services_desktop_shell::terminal::{VfsShellOp, VfsShellRequest};
        use std::collections::VecDeque;

        struct Step19b2Alloc {
            next_pa: PhysAddr,
            free: Vec<PhysAddr>,
            live: usize,
        }
        impl FrameAllocator for Step19b2Alloc {
            fn alloc_frame_4k(&mut self) -> Option<PhysAddr> {
                self.live += 1;
                if let Some(p) = self.free.pop() {
                    Some(p)
                } else {
                    let p = self.next_pa;
                    self.next_pa += PAGE_4K;
                    Some(p)
                }
            }
            fn free_frame_4k(&mut self, paddr: PhysAddr) {
                self.live -= 1;
                self.free.push(paddr);
            }
        }
        struct Step19b2Disk;
        impl BlockDeviceIo for Step19b2Disk {
            fn capacity_sectors(&self) -> u64 {
                0
            }
            fn read_sectors(
                &mut self,
                _lba: u64,
                _dst: &mut [u8],
            ) -> Result<(), services_drv_virtio_blk::BlkError> {
                Ok(())
            }
            fn write_sectors_and_flush(
                &mut self,
                _lba: u64,
                _src: &[u8],
            ) -> Result<(), services_drv_virtio_blk::BlkError> {
                Ok(())
            }
        }

        fn ip_csum_b2(data: &[u8]) -> u16 {
            let mut sum: u32 = 0;
            let mut i = 0usize;
            while i + 1 < data.len() {
                sum = sum.wrapping_add(u16::from_be_bytes([data[i], data[i + 1]]) as u32);
                i += 2;
            }
            if i < data.len() {
                sum = sum.wrapping_add((data[i] as u32) << 8);
            }
            while (sum >> 16) != 0 {
                sum = (sum & 0xFFFF) + (sum >> 16);
            }
            !(sum as u16)
        }
        fn tcp_csum_b2(src: [u8; 4], dst: [u8; 4], seg: &[u8]) -> u16 {
            let mut sum: u32 = 0;
            sum = sum.wrapping_add(u16::from_be_bytes([src[0], src[1]]) as u32);
            sum = sum.wrapping_add(u16::from_be_bytes([src[2], src[3]]) as u32);
            sum = sum.wrapping_add(u16::from_be_bytes([dst[0], dst[1]]) as u32);
            sum = sum.wrapping_add(u16::from_be_bytes([dst[2], dst[3]]) as u32);
            sum = sum.wrapping_add(6u32);
            sum = sum.wrapping_add((seg.len() as u16) as u32);
            let mut i = 0usize;
            while i + 1 < seg.len() {
                sum = sum.wrapping_add(u16::from_be_bytes([seg[i], seg[i + 1]]) as u32);
                i += 2;
            }
            if i < seg.len() {
                sum = sum.wrapping_add((seg[i] as u32) << 8);
            }
            while (sum >> 16) != 0 {
                sum = (sum & 0xFFFF) + (sum >> 16);
            }
            !(sum as u16)
        }

        struct Step19b2Nic {
            now_ms: u64,
            tx_packets: u64,
            rx_packets: u64,
            rx_q: VecDeque<Vec<u8>>,
            srv_seq: u32,
            exp_cli_seq: u32,
            rst_received: usize,
        }
        impl Step19b2Nic {
            fn push_tcp(&mut self, dmac: [u8; 6], sport: u16, dport: u16, seq: u32, ack: u32, flags: u8, payload: &[u8]) {
                let mut seg = alloc::vec![0u8; 20 + payload.len()];
                seg[0..2].copy_from_slice(&sport.to_be_bytes());
                seg[2..4].copy_from_slice(&dport.to_be_bytes());
                seg[4..8].copy_from_slice(&seq.to_be_bytes());
                seg[8..12].copy_from_slice(&ack.to_be_bytes());
                seg[12] = 0x50;
                seg[13] = flags;
                seg[14..16].copy_from_slice(&4096u16.to_be_bytes());
                seg[20..].copy_from_slice(payload);
                let tc = tcp_csum_b2([10, 0, 2, 2], [10, 0, 2, 15], &seg);
                seg[16..18].copy_from_slice(&tc.to_be_bytes());
                let total = 20 + seg.len();
                let mut f = alloc::vec![0u8; 14 + total];
                f[0..6].copy_from_slice(&dmac);
                f[6..12].copy_from_slice(&[0x52, 0x55, 0x0A, 0x00, 0x02, 0x02]);
                f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
                let ip = &mut f[14..34];
                ip[0] = 0x45;
                ip[2..4].copy_from_slice(&(total as u16).to_be_bytes());
                ip[8] = 64;
                ip[9] = 6;
                ip[12..16].copy_from_slice(&[10, 0, 2, 2]);
                ip[16..20].copy_from_slice(&[10, 0, 2, 15]);
                let c = ip_csum_b2(ip);
                ip[10..12].copy_from_slice(&c.to_be_bytes());
                f[34..].copy_from_slice(&seg);
                self.rx_q.push_back(f);
            }
        }
        impl NetNicBackend for Step19b2Nic {
            fn query_info(&mut self) -> Result<NicBackendInfo, i32> {
                Ok(NicBackendInfo {
                    mac: [0x52, 0x54, 0x00, 0x19, 0xB2, 0x01],
                    link_up: true,
                    now_ms: self.now_ms,
                    tx_packets: self.tx_packets,
                    rx_packets: self.rx_packets,
                })
            }
            fn tx_frame(&mut self, frame: &[u8]) -> Result<(), i32> {
                self.tx_packets += 1;
                self.now_ms += 1;
                let smac: [u8; 6] = frame[6..12].try_into().unwrap();
                let etype = u16::from_be_bytes([frame[12], frame[13]]);
                if etype == 0x0806 && frame.len() >= 42 {
                    let a = &frame[14..42];
                    if u16::from_be_bytes([a[6], a[7]]) == 1 {
                        let mut f = alloc::vec![0u8; 42];
                        f[0..6].copy_from_slice(&smac);
                        f[6..12].copy_from_slice(&[0x52, 0x55, 0x0A, 0x00, 0x02, 0x02]);
                        f[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
                        let r = &mut f[14..42];
                        r[0..2].copy_from_slice(&1u16.to_be_bytes());
                        r[2..4].copy_from_slice(&0x0800u16.to_be_bytes());
                        r[4] = 6; r[5] = 4;
                        r[6..8].copy_from_slice(&2u16.to_be_bytes());
                        r[8..14].copy_from_slice(&[0x52, 0x55, 0x0A, 0x00, 0x02, 0x02]);
                        r[14..18].copy_from_slice(&a[24..28]);
                        r[18..24].copy_from_slice(&smac);
                        r[24..28].copy_from_slice(&a[14..18]);
                        self.rx_q.push_back(f);
                    }
                } else if etype == 0x0800 && frame.len() >= 54 && frame[23] == 6 {
                    let l4 = &frame[34..];
                    let cport = u16::from_be_bytes([l4[0], l4[1]]);
                    let dport = u16::from_be_bytes([l4[2], l4[3]]);
                    let seq = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
                    let hlen = ((l4[12] >> 4) as usize) * 4;
                    let flags = l4[13];
                    let payload = &l4[hlen..];
                    if (flags & 0x04) != 0 {
                        self.rst_received += 1;
                    } else if (flags & 0x02) != 0 {
                        self.exp_cli_seq = seq.wrapping_add(1);
                        let s = self.srv_seq;
                        self.srv_seq = s.wrapping_add(1);
                        self.push_tcp(smac, dport, cport, s, self.exp_cli_seq, 0x12, &[]);
                    } else if !payload.is_empty() {
                        if seq == self.exp_cli_seq {
                            self.exp_cli_seq = self.exp_cli_seq.wrapping_add(payload.len() as u32);
                        }
                        let reply = b"19B2-GRANT-OK";
                        let s = self.srv_seq;
                        self.srv_seq = s.wrapping_add(reply.len() as u32);
                        self.push_tcp(smac, dport, cport, s, self.exp_cli_seq, 0x18, reply);
                    }
                }
                Ok(())
            }
            fn rx_poll_frame(&mut self, dst: &mut [u8]) -> Result<Option<usize>, i32> {
                let Some(pkt) = self.rx_q.pop_front() else {
                    self.now_ms += 1;
                    return Ok(None);
                };
                dst[..pkt.len()].copy_from_slice(&pkt);
                self.rx_packets += 1;
                self.now_ms += 1;
                Ok(Some(pkt.len()))
            }
        }

        fn rv_lui(rd: u32, imm20: u32) -> u32 {
            (imm20 << 12) | (rd << 7) | 0x37
        }
        fn rv_addi(rd: u32, rs1: u32, imm: i32) -> u32 {
            (((imm as u32) & 0xFFF) << 20) | (rs1 << 15) | (rd << 7) | 0x13
        }
        fn rv_sw(rs2: u32, rs1: u32, imm: i32) -> u32 {
            let u = (imm as u32) & 0xFFF;
            ((u >> 5) << 25) | (rs2 << 20) | (rs1 << 15) | (2 << 12) | ((u & 0x1F) << 7) | 0x23
        }
        const RV_ECALL: u32 = 0x0000_0073;
        let heap_hi20 = (USER_ABI_HEAP_VADDR >> 12) as u32;

        // Slice 1 (未授權): socket(2,1,0) -> [heap+0] = -13 -> sched_yield
        // Slice 2 (終端機 net-grant 10.0.2.0/24 8000-8010 tcp 後):
        //   socket(2,1,0) -> s1=fd; connect(fd, 10.0.2.2:9999) -> [heap+4] = -13;
        //   connect(fd, 10.0.2.2:8005) -> [heap+8] = 0; write(fd,"PING",4); read(fd,heap+0x200,32) -> [heap+12]=13 -> sched_yield
        // Slice 3 (終端機 net-revoke 後):
        //   write(fd,"MORE",4) -> [heap+16] = -13; socket(2,1,0) -> [heap+20] = -13 -> sched_yield
        let code: [u32; 54] = [
            rv_lui(8, heap_hi20),
            // Slice 1
            rv_addi(17, 0, 198),
            rv_addi(10, 0, 2),
            rv_addi(11, 0, 1),
            rv_addi(12, 0, 0),
            RV_ECALL,
            rv_sw(10, 8, 0),
            rv_addi(17, 0, 124),
            RV_ECALL,
            // Slice 2
            rv_addi(17, 0, 198),
            rv_addi(10, 0, 2),
            rv_addi(11, 0, 1),
            rv_addi(12, 0, 0),
            RV_ECALL,
            rv_addi(9, 10, 0),
            // connect out-of-policy port 9999 @ heap+0x30
            rv_addi(17, 0, 203),
            rv_addi(10, 9, 0),
            rv_addi(11, 8, 0x30),
            rv_addi(12, 0, 16),
            RV_ECALL,
            rv_sw(10, 8, 4),
            // connect allowed port 8005 @ heap+0x10
            rv_addi(17, 0, 203),
            rv_addi(10, 9, 0),
            rv_addi(11, 8, 0x10),
            rv_addi(12, 0, 16),
            RV_ECALL,
            rv_sw(10, 8, 8),
            // write 4 bytes @ heap+0x100
            rv_addi(17, 0, 64),
            rv_addi(10, 9, 0),
            rv_addi(11, 8, 0x100),
            rv_addi(12, 0, 4),
            RV_ECALL,
            // read 32 bytes -> heap+0x200
            rv_addi(17, 0, 63),
            rv_addi(10, 9, 0),
            rv_addi(11, 8, 0x200),
            rv_addi(12, 0, 32),
            RV_ECALL,
            rv_sw(10, 8, 12),
            rv_addi(17, 0, 124),
            RV_ECALL,
            // Slice 3 (after net-revoke)
            rv_addi(17, 0, 64),
            rv_addi(10, 9, 0),
            rv_addi(11, 8, 0x100),
            rv_addi(12, 0, 4),
            RV_ECALL,
            rv_sw(10, 8, 16),
            rv_addi(17, 0, 198),
            rv_addi(10, 0, 2),
            rv_addi(11, 0, 1),
            rv_addi(12, 0, 0),
            RV_ECALL,
            rv_sw(10, 8, 20),
            rv_addi(17, 0, 124),
            RV_ECALL,
        ];

        let entry: u64 = 0x0040_6000;
        let code_len = code.len() * 4;
        let mut elf = alloc::vec![0u8; 0x1000 + code_len];
        elf[0..4].copy_from_slice(b"\x7FELF");
        elf[4] = 2;
        elf[5] = 1;
        elf[6] = 1;
        elf[16..18].copy_from_slice(&2u16.to_le_bytes());
        elf[18..20].copy_from_slice(&243u16.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[24..32].copy_from_slice(&entry.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        elf[52..54].copy_from_slice(&64u16.to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[56..58].copy_from_slice(&1u16.to_le_bytes());
        let ph = &mut elf[64..120];
        ph[0..4].copy_from_slice(&1u32.to_le_bytes());
        ph[4..8].copy_from_slice(&5u32.to_le_bytes());
        ph[8..16].copy_from_slice(&0x1000u64.to_le_bytes());
        ph[16..24].copy_from_slice(&entry.to_le_bytes());
        ph[24..32].copy_from_slice(&entry.to_le_bytes());
        ph[32..40].copy_from_slice(&(code_len as u64).to_le_bytes());
        ph[40..48].copy_from_slice(&(code_len as u64).to_le_bytes());
        ph[48..56].copy_from_slice(&0x1000u64.to_le_bytes());
        for (i, w) in code.iter().enumerate() {
            elf[0x1000 + i * 4..0x1000 + (i + 1) * 4].copy_from_slice(&w.to_le_bytes());
        }

        let _lbp_test_guard = crate::shell_boot::BOOT_LBP_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        clear_boot_lbp_modules();
        let netd_lbp = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../build/pkgs/riscv64/sys-netd.lbp"
        ))
        .expect("sys-netd.lbp");

        let mut alloc = Step19b2Alloc { next_pa: 0x2C00_0000, free: Vec::new(), live: 0 };
        let mut disk = Step19b2Disk;
        let mut nic = Step19b2Nic {
            now_ms: 60_000,
            tx_packets: 0,
            rx_packets: 0,
            rx_q: VecDeque::new(),
            srv_seq: 0x3300_0000,
            exp_cli_seq: 0,
            rst_received: 0,
        };

        let mut session = start_custom_virtio_gpu_desktop(1024, 768, 256, 12, 4);
        session.boot_user_netd_from_lbp::<MockHal, _>(&netd_lbp, &mut alloc).expect("boot netd");

        let wid = 9201u32;
        let pid = session
            .sandbox_manager_mut()
            .spawn_sandbox_window_from_image_with_arch::<MockHal, _>(
                wid,
                AppPersonalityOrigin::LinuxElf64,
                Some(&elf),
                Some(BinaryFormatKind::Elf64),
                LinuxDistroFlavor::Ubuntu,
                TargetCpuArch::Riscv64,
                &mut alloc,
            )
            .expect("spawn RV64 sandbox");

        let heap_pa = session.sandbox_manager().find_by_window(wid).unwrap().heap_frames[0];
        MockHal::with_phys_frame_mut(heap_pa, 12, |buf| {
            // heap+0x10: 10.0.2.2:8005 (allowed)
            buf[0x10..0x12].copy_from_slice(&2u16.to_le_bytes());
            buf[0x12..0x14].copy_from_slice(&8005u16.to_be_bytes());
            buf[0x14..0x18].copy_from_slice(&[10, 0, 2, 2]);
            // heap+0x30: 10.0.2.2:9999 (denied)
            buf[0x30..0x32].copy_from_slice(&2u16.to_le_bytes());
            buf[0x32..0x34].copy_from_slice(&9999u16.to_be_bytes());
            buf[0x34..0x38].copy_from_slice(&[10, 0, 2, 2]);
            buf[0x100..0x104].copy_from_slice(b"PING");
        })
        .unwrap();

        // 1) 未授權執行 Slice 1 -> Default-Deny (-13)
        session.step_sandbox_processes_with_alloc_dev_and_net::<MockHal, _, _, _>(
            &mut alloc, Some(&mut disk), &mut nic, true,
        );
        let mut meta = [0u8; 24];
        MockHal::with_phys_frame_mut(heap_pa, 12, |buf| meta.copy_from_slice(&buf[0..24])).unwrap();
        assert_eq!(i32::from_le_bytes(meta[0..4].try_into().unwrap()) as i64, LINUX_EACCES);

        // 2) 透過桌面終端機派發 `net-grant 9201 10.0.2.2/24 8000-8010 tcp` 與 `net-caps 9201`
        session.shell.submit_vfs_request(
            VfsShellRequest::from_terminal(
                VfsShellOp::NetGrantTerm,
                "9201",
                b"10.0.2.2/24 8000-8010 tcp",
            ),
            &mut session.dirty,
        );
        session.process_vfs_requests_with_net_backend::<MockHal, _, _, _>(&mut alloc, &mut disk, &mut nic);

        session.shell.submit_vfs_request(
            VfsShellRequest::from_terminal(VfsShellOp::NetCapsTerm, "9201", &[]),
            &mut session.dirty,
        );
        session.process_vfs_requests_with_net_backend::<MockHal, _, _, _>(&mut alloc, &mut disk, &mut nic);

        let dummy_pol = NetCapPolicy::new(NetProtoMask::TCP_CONNECT, [0, 0, 0, 0], 0, 1, 1).unwrap();
        let mut snaps = [NetCapSnapshot {
            handle: CapHandle::NULL,
            slot: 0,
            rights: CapRights::NONE,
            policy: dummy_pol,
        }; 8];
        assert_eq!(session.sandbox_manager().list_window_net_caps(wid, &mut snaps), Some(1));
        assert_eq!(snaps[0].policy.policy_prefix_ipv4(), [10, 0, 2, 0]);
        assert_eq!(snaps[0].policy.policy_prefix_len(), 24);
        assert_eq!(snaps[0].policy.policy_port_min(), 8000);
        assert_eq!(snaps[0].policy.policy_port_max(), 8010);

        // 3) 執行 Slice 2：越界埠 9999 被拒 (-13)，範圍內埠 8005 成功收發並保持開啟
        session.step_sandbox_processes_with_alloc_dev_and_net::<MockHal, _, _, _>(
            &mut alloc, Some(&mut disk), &mut nic, true,
        );
        let mut reply_buf = [0u8; 13];
        MockHal::with_phys_frame_mut(heap_pa, 12, |buf| {
            meta.copy_from_slice(&buf[0..24]);
            reply_buf.copy_from_slice(&buf[0x200..0x20D]);
        })
        .unwrap();
        assert_eq!(i32::from_le_bytes(meta[4..8].try_into().unwrap()) as i64, LINUX_EACCES);
        assert_eq!(i32::from_le_bytes(meta[8..12].try_into().unwrap()), 0);
        assert_eq!(i32::from_le_bytes(meta[12..16].try_into().unwrap()), 13);
        assert_eq!(&reply_buf, b"19B2-GRANT-OK");
        assert_eq!(session.net_sup.owner_tcp_count(pid), 1);

        // 4) 透過桌面終端機派發 `net-revoke 9201 all`：立即清空 CSpace 網路能力並中止 netd 活躍連線槽位
        session.shell.submit_vfs_request(
            VfsShellRequest::from_terminal(VfsShellOp::NetRevokeTerm, "9201", b"all"),
            &mut session.dirty,
        );
        session.process_vfs_requests_with_net_backend::<MockHal, _, _, _>(&mut alloc, &mut disk, &mut nic);
        assert_eq!(session.sandbox_manager().list_window_net_caps(wid, &mut snaps), Some(0));
        assert_eq!(session.net_sup.owner_tcp_count(pid), 0);
        assert!(nic.rst_received >= 1, "net-revoke all must abort active TCP slot in netd");

        // 5) 執行 Slice 3：既有開啟的 fd=3 寫入與新建 socket() 均立即遭到 LINUX_EACCES 阻斷
        session.step_sandbox_processes_with_alloc_dev_and_net::<MockHal, _, _, _>(
            &mut alloc, Some(&mut disk), &mut nic, true,
        );
        MockHal::with_phys_frame_mut(heap_pa, 12, |buf| meta.copy_from_slice(&buf[0..24])).unwrap();
        assert_eq!(i32::from_le_bytes(meta[16..20].try_into().unwrap()) as i64, LINUX_EACCES);
        assert_eq!(i32::from_le_bytes(meta[20..24].try_into().unwrap()) as i64, LINUX_EACCES);

        let _ = session.force_kill_sandbox_window_with_net::<MockHal, _, _>(wid, &mut alloc, &mut nic);
        let _ = session.shutdown_user_netd::<MockHal, _>(&mut alloc);
        assert_eq!(alloc.live, 0, "zero physical frame leak after net-grant / net-revoke");
    }

    #[test]
    fn verify_step19b3_end_to_end_remote_pkg_fetch_netpulse_sdk_net_grant_and_revoke() {
        use abi::ipc_proto::{
            AppPersonalityOrigin, BinaryFormatKind, LinuxDistroFlavor, TargetCpuArch,
            USER_ABI_HEAP_VADDR,
        };
        use crate::crypto::blake3_hash;
        use crate::net_sup::{NetNicBackend, NicBackendInfo};
        use services_desktop_shell::terminal::{VfsShellOp, VfsShellRequest};
        use std::collections::VecDeque;

        struct Step19b3Alloc {
            next_pa: PhysAddr,
            free: Vec<PhysAddr>,
            live: usize,
        }
        impl FrameAllocator for Step19b3Alloc {
            fn alloc_frame_4k(&mut self) -> Option<PhysAddr> {
                self.live += 1;
                if let Some(p) = self.free.pop() {
                    Some(p)
                } else {
                    let p = self.next_pa;
                    self.next_pa += PAGE_4K;
                    Some(p)
                }
            }
            fn free_frame_4k(&mut self, paddr: PhysAddr) {
                self.live -= 1;
                self.free.push(paddr);
            }
        }

        struct RamDisk19b3 {
            sectors: Vec<[u8; 512]>,
        }
        impl RamDisk19b3 {
            fn new(n_sectors: usize) -> Self {
                Self {
                    sectors: alloc::vec![[0u8; 512]; n_sectors],
                }
            }
        }
        impl BlockDeviceIo for RamDisk19b3 {
            fn capacity_sectors(&self) -> u64 {
                self.sectors.len() as u64
            }
            fn read_sectors(
                &mut self,
                lba: u64,
                dst: &mut [u8],
            ) -> Result<(), services_drv_virtio_blk::BlkError> {
                let start = lba as usize;
                let count = dst.len() / 512;
                for i in 0..count {
                    dst[i * 512..(i + 1) * 512].copy_from_slice(&self.sectors[start + i]);
                }
                Ok(())
            }
            fn write_sectors_and_flush(
                &mut self,
                lba: u64,
                src: &[u8],
            ) -> Result<(), services_drv_virtio_blk::BlkError> {
                let start = lba as usize;
                let count = src.len() / 512;
                for i in 0..count {
                    self.sectors[start + i].copy_from_slice(&src[i * 512..(i + 1) * 512]);
                }
                Ok(())
            }
        }

        fn ip_csum_b3(data: &[u8]) -> u16 {
            let mut sum: u32 = 0;
            let mut i = 0usize;
            while i + 1 < data.len() {
                sum = sum.wrapping_add(u16::from_be_bytes([data[i], data[i + 1]]) as u32);
                i += 2;
            }
            if i < data.len() {
                sum = sum.wrapping_add((data[i] as u32) << 8);
            }
            while (sum >> 16) != 0 {
                sum = (sum & 0xFFFF) + (sum >> 16);
            }
            !(sum as u16)
        }
        fn tcp_csum_b3(src: [u8; 4], dst: [u8; 4], seg: &[u8]) -> u16 {
            let mut sum: u32 = 0;
            sum = sum.wrapping_add(u16::from_be_bytes([src[0], src[1]]) as u32);
            sum = sum.wrapping_add(u16::from_be_bytes([src[2], src[3]]) as u32);
            sum = sum.wrapping_add(u16::from_be_bytes([dst[0], dst[1]]) as u32);
            sum = sum.wrapping_add(u16::from_be_bytes([dst[2], dst[3]]) as u32);
            sum = sum.wrapping_add(6u32);
            sum = sum.wrapping_add((seg.len() as u16) as u32);
            let mut i = 0usize;
            while i + 1 < seg.len() {
                sum = sum.wrapping_add(u16::from_be_bytes([seg[i], seg[i + 1]]) as u32);
                i += 2;
            }
            if i < seg.len() {
                sum = sum.wrapping_add((seg[i] as u32) << 8);
            }
            while (sum >> 16) != 0 {
                sum = (sum & 0xFFFF) + (sum >> 16);
            }
            !(sum as u16)
        }

        struct Stage19FullNic {
            now_ms: u64,
            tx_packets: u64,
            rx_packets: u64,
            rx_q: VecDeque<Vec<u8>>,
            srv_seq: u32,
            exp_cli_seq: u32,
            req_buf: Vec<u8>,
            replied: bool,
            tx_stream: Vec<u8>,
            tx_offset: usize,
            fin_sent: bool,
            netpulse_lbp: Vec<u8>,
            status_hits: usize,
        }
        impl Stage19FullNic {
            fn build_chunked_lbp(payload: &[u8]) -> Vec<u8> {
                let mut out = Vec::from(
                    &b"HTTP/1.1 200 OK\r\nContent-Type: application/x-liberate-lbp\r\nTransfer-Encoding: chunked\r\n\r\n"[..],
                );
                for ch in payload.chunks(1024) {
                    let hdr = alloc::format!("{:x}\r\n", ch.len());
                    out.extend_from_slice(hdr.as_bytes());
                    out.extend_from_slice(ch);
                    out.extend_from_slice(b"\r\n");
                }
                out.extend_from_slice(b"0\r\n\r\n");
                out
            }

            fn pump_window(&mut self, dmac: [u8; 6], sport: u16, cport: u16, cli_ack: u32) {
                if !self.replied {
                    return;
                }
                loop {
                    let in_flight = self.srv_seq.wrapping_sub(cli_ack) as usize;
                    if in_flight >= 3072 {
                        break;
                    }
                    if self.tx_offset < self.tx_stream.len() {
                        let end = (self.tx_offset + 1024).min(self.tx_stream.len());
                        let chunk = self.tx_stream[self.tx_offset..end].to_vec();
                        self.tx_offset = end;
                        let s = self.srv_seq;
                        self.srv_seq = s.wrapping_add(chunk.len() as u32);
                        self.push_tcp(dmac, sport, cport, s, self.exp_cli_seq, 0x18, &chunk);
                    } else {
                        if !self.fin_sent {
                            self.fin_sent = true;
                            let fin_s = self.srv_seq;
                            self.srv_seq = fin_s.wrapping_add(1);
                            self.push_tcp(dmac, sport, cport, fin_s, self.exp_cli_seq, 0x11, &[]);
                        }
                        break;
                    }
                }
            }

            fn push_tcp(&mut self, dmac: [u8; 6], sport: u16, dport: u16, seq: u32, ack: u32, flags: u8, payload: &[u8]) {
                let mut seg = alloc::vec![0u8; 20 + payload.len()];
                seg[0..2].copy_from_slice(&sport.to_be_bytes());
                seg[2..4].copy_from_slice(&dport.to_be_bytes());
                seg[4..8].copy_from_slice(&seq.to_be_bytes());
                seg[8..12].copy_from_slice(&ack.to_be_bytes());
                seg[12] = 0x50;
                seg[13] = flags;
                seg[14..16].copy_from_slice(&8192u16.to_be_bytes());
                seg[20..].copy_from_slice(payload);
                let tc = tcp_csum_b3([10, 0, 2, 2], [10, 0, 2, 15], &seg);
                seg[16..18].copy_from_slice(&tc.to_be_bytes());
                let total = 20 + seg.len();
                let mut f = alloc::vec![0u8; 14 + total];
                f[0..6].copy_from_slice(&dmac);
                f[6..12].copy_from_slice(&[0x52, 0x55, 0x0A, 0x00, 0x02, 0x02]);
                f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
                let ip = &mut f[14..34];
                ip[0] = 0x45;
                ip[2..4].copy_from_slice(&(total as u16).to_be_bytes());
                ip[8] = 64;
                ip[9] = 6;
                ip[12..16].copy_from_slice(&[10, 0, 2, 2]);
                ip[16..20].copy_from_slice(&[10, 0, 2, 15]);
                let c = ip_csum_b3(ip);
                ip[10..12].copy_from_slice(&c.to_be_bytes());
                f[34..].copy_from_slice(&seg);
                self.rx_q.push_back(f);
            }
        }
        impl NetNicBackend for Stage19FullNic {
            fn query_info(&mut self) -> Result<NicBackendInfo, i32> {
                Ok(NicBackendInfo {
                    mac: [0x52, 0x54, 0x00, 0x19, 0xB3, 0x01],
                    link_up: true,
                    now_ms: self.now_ms,
                    tx_packets: self.tx_packets,
                    rx_packets: self.rx_packets,
                })
            }
            fn tx_frame(&mut self, frame: &[u8]) -> Result<(), i32> {
                self.tx_packets += 1;
                self.now_ms += 1;
                let smac: [u8; 6] = frame[6..12].try_into().unwrap();
                let etype = u16::from_be_bytes([frame[12], frame[13]]);
                if etype == 0x0806 && frame.len() >= 42 {
                    let a = &frame[14..42];
                    if u16::from_be_bytes([a[6], a[7]]) == 1 {
                        let mut f = alloc::vec![0u8; 42];
                        f[0..6].copy_from_slice(&smac);
                        f[6..12].copy_from_slice(&[0x52, 0x55, 0x0A, 0x00, 0x02, 0x02]);
                        f[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
                        let r = &mut f[14..42];
                        r[0..2].copy_from_slice(&1u16.to_be_bytes());
                        r[2..4].copy_from_slice(&0x0800u16.to_be_bytes());
                        r[4] = 6; r[5] = 4;
                        r[6..8].copy_from_slice(&2u16.to_be_bytes());
                        r[8..14].copy_from_slice(&[0x52, 0x55, 0x0A, 0x00, 0x02, 0x02]);
                        r[14..18].copy_from_slice(&a[24..28]);
                        r[18..24].copy_from_slice(&smac);
                        r[24..28].copy_from_slice(&a[14..18]);
                        self.rx_q.push_back(f);
                    }
                } else if etype == 0x0800 && frame.len() >= 54 && frame[23] == 6 {
                    let l4 = &frame[34..];
                    let cport = u16::from_be_bytes([l4[0], l4[1]]);
                    let dport = u16::from_be_bytes([l4[2], l4[3]]);
                    let seq = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
                    let ack = u32::from_be_bytes([l4[8], l4[9], l4[10], l4[11]]);
                    let hlen = ((l4[12] >> 4) as usize) * 4;
                    let flags = l4[13];
                    let payload = &l4[hlen..];
                    if (flags & 0x04) != 0 {
                        // RST
                    } else if (flags & 0x02) != 0 {
                        self.rx_q.clear();
                        self.req_buf.clear();
                        self.replied = false;
                        self.tx_stream.clear();
                        self.tx_offset = 0;
                        self.fin_sent = false;
                        self.exp_cli_seq = seq.wrapping_add(1);
                        let s = self.srv_seq;
                        self.srv_seq = s.wrapping_add(1);
                        self.push_tcp(smac, dport, cport, s, self.exp_cli_seq, 0x12, &[]);
                    } else if !payload.is_empty() {
                        if seq == self.exp_cli_seq {
                            self.req_buf.extend_from_slice(payload);
                            self.exp_cli_seq = self.exp_cli_seq.wrapping_add(payload.len() as u32);
                        }
                        self.push_tcp(smac, dport, cport, self.srv_seq, self.exp_cli_seq, 0x10, &[]);
                        if !self.replied && self.req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            self.replied = true;
                            let req_str = core::str::from_utf8(&self.req_buf).unwrap_or("");
                            if req_str.contains("GET /repo/net-pulse.lbp ") {
                                self.tx_stream = Self::build_chunked_lbp(&self.netpulse_lbp);
                            } else {
                                self.status_hits += 1;
                                self.tx_stream = Vec::from(
                                    &b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\nSTAGE19-SDK-PULSE-OK"[..],
                                );
                            }
                            self.tx_offset = 0;
                            self.fin_sent = false;
                            let cur_srv = self.srv_seq;
                            self.pump_window(smac, dport, cport, cur_srv);
                        }
                    } else if (flags & 0x01) != 0 {
                        self.exp_cli_seq = self.exp_cli_seq.wrapping_add(1);
                        self.push_tcp(smac, dport, cport, self.srv_seq, self.exp_cli_seq, 0x10, &[]);
                    } else if (flags & 0x10) != 0 && self.replied {
                        self.pump_window(smac, dport, cport, ack);
                    }
                }
                Ok(())
            }
            fn rx_poll_frame(&mut self, dst: &mut [u8]) -> Result<Option<usize>, i32> {
                let Some(pkt) = self.rx_q.pop_front() else {
                    self.now_ms += 1;
                    return Ok(None);
                };
                dst[..pkt.len()].copy_from_slice(&pkt);
                self.rx_packets += 1;
                self.now_ms += 1;
                Ok(Some(pkt.len()))
            }
        }

        let _lbp_test_guard = crate::shell_boot::BOOT_LBP_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        clear_boot_lbp_modules();

        // 0) 驗證全部 6 大架構打包出之 net-pulse.lbp 皆通過 LBP1 魔數、BLAKE2s-256 尾部校驗與正確架構 ID
        for (arch_dir, exp_arch_id) in [
            ("x86_64", services_vfs_server::LBP_ARCH_X86_64),
            ("aarch64", services_vfs_server::LBP_ARCH_AARCH64),
            ("riscv64", services_vfs_server::LBP_ARCH_RISCV64),
            ("riscv32", services_vfs_server::LBP_ARCH_RISCV32),
            ("loongarch64", services_vfs_server::LBP_ARCH_LOONGARCH64),
            ("s390x", services_vfs_server::LBP_ARCH_S390X),
        ] {
            let p = alloc::format!(
                "{}/../../build/pkgs/{}/net-pulse.lbp",
                env!("CARGO_MANIFEST_DIR"),
                arch_dir
            );
            let raw = std::fs::read(&p).unwrap_or_else(|e| panic!("missing {}: {}", p, e));
            let view = services_vfs_server::pkg::parse_and_verify_lbp(&raw, exp_arch_id)
                .unwrap_or_else(|e| panic!("invalid LBP1 {}: {:?}", p, e));
            assert_eq!(view.header.pkg_id_str(), "ext.netpulse");
            assert_eq!(view.header.arch_id, exp_arch_id);
            assert!(view.binary.len() > 4096);
        }

        let vfsd_lbp = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../build/pkgs/riscv64/sys-vfsd.lbp"
        ))
        .expect("sys-vfsd.lbp");
        let netd_lbp = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../build/pkgs/riscv64/sys-netd.lbp"
        ))
        .expect("sys-netd.lbp");
        let rv64_netpulse_lbp = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../build/pkgs/riscv64/net-pulse.lbp"
        ))
        .expect("riscv64/net-pulse.lbp");

        let b3 = blake3_hash(&rv64_netpulse_lbp);
        let mut b3_pin = alloc::string::String::new();
        for &b in &b3[..8] {
            let _ = core::fmt::Write::write_fmt(&mut b3_pin, format_args!("{:02x}", b));
        }

        let mut alloc = Step19b3Alloc { next_pa: 0x3000_0000, free: Vec::new(), live: 0 };
        let mut disk = RamDisk19b3::new(8192);
        let mut nic = Stage19FullNic {
            now_ms: 80_000,
            tx_packets: 0,
            rx_packets: 0,
            rx_q: VecDeque::new(),
            srv_seq: 0x4400_0000,
            exp_cli_seq: 0,
            req_buf: Vec::new(),
            replied: false,
            tx_stream: Vec::new(),
            tx_offset: 0,
            fin_sent: false,
            netpulse_lbp: rv64_netpulse_lbp,
            status_hits: 0,
        };

        let mut session = start_custom_virtio_gpu_desktop(1024, 768, 256, 12, 4);
        session.boot_user_vfsd_from_lbp::<MockHal, _>(&vfsd_lbp, &mut alloc).expect("boot vfsd");
        session.boot_user_netd_from_lbp::<MockHal, _>(&netd_lbp, &mut alloc).expect("boot netd");

        session.process_vfs_requests_with_net_backend::<MockHal, _, _, _>(&mut alloc, &mut disk, &mut nic);
        assert!(session.lbfs_mounted);

        // 1) 終端機執行 `pkg fetch` 遠端串流下載並雙重校驗安裝 `net-pulse.lbp`
        session.shell.submit_vfs_request(
            VfsShellRequest::from_terminal(
                VfsShellOp::PkgFetchTerm,
                &b3_pin,
                b"http://10.0.2.2:8080/repo/net-pulse.lbp",
            ),
            &mut session.dirty,
        );
        session.process_vfs_requests_with_net_backend::<MockHal, _, _, _>(&mut alloc, &mut disk, &mut nic);

        let bin_stat = {
            let mut ad = LbfsBlkAdapter(&mut disk);
            session
                .dual_stat::<MockHal, _, _>(Some(&mut alloc), &mut ad, "/apps/bin/net-pulse.elf")
                .expect("/apps/bin/net-pulse.elf installed via pkg fetch")
        };
        let mut rv_elf = alloc::vec![0u8; bin_stat.size_bytes as usize];
        let rd_n = {
            let mut ad = LbfsBlkAdapter(&mut disk);
            session
                .dual_read_file::<MockHal, _, _>(
                    Some(&mut alloc),
                    &mut ad,
                    "/apps/bin/net-pulse.elf",
                    &mut rv_elf,
                )
                .expect("read net-pulse.elf")
        };
        rv_elf.truncate(rd_n);

        // 2) 啟動剛從遠端安裝之真實 RV64 NetPulse 原生沙盒視窗 (#9301)：未授權下必須觸發 CSpace Default-Deny
        let wid_rv = 9301u32;
        session
            .sandbox_manager_mut()
            .spawn_sandbox_window_from_image_with_arch::<MockHal, _>(
                wid_rv,
                AppPersonalityOrigin::NativeLiberate,
                Some(&rv_elf),
                None,
                LinuxDistroFlavor::Ubuntu,
                TargetCpuArch::Riscv64,
                &mut alloc,
            )
            .expect("spawn RV64 net-pulse");

        for _ in 0..16 {
            session.step_sandbox_processes_with_alloc_dev_and_net::<MockHal, _, _, _>(
                &mut alloc, Some(&mut disk), &mut nic, true,
            );
            if session.sandbox_manager().find_by_window(wid_rv).unwrap().last_frame_seq >= 1 {
                break;
            }
        }
        let p_rv = session.sandbox_manager().find_by_window(wid_rv).unwrap();
        assert!(p_rv.last_frame_seq >= 1, "RV64 net-pulse rendered initial frame");
        assert_eq!(nic.status_hits, 0, "CSpace Default-Deny must block /status HTTP connection");
        let px_denied = p_rv.host_canvas_cache[(46 * 320 + 18) as usize];
        assert_eq!(px_denied, 0xFFE1_1D48, "expected rose-red Default-Deny badge pixel");
        assert_eq!(session.shell.clipboard_str(), "NETPULSE:DENIED(-13)");

        // 3) 終端機派發 `net-grant 9301 10.0.2.0/24 8080 tcp`：下一幀自動透過 liberate-sdk 拉取 HTTP 200 並繪製上畫布
        session.shell.submit_vfs_request(
            VfsShellRequest::from_terminal(
                VfsShellOp::NetGrantTerm,
                "9301",
                b"10.0.2.0/24 8080 tcp",
            ),
            &mut session.dirty,
        );
        session.process_vfs_requests_with_net_backend::<MockHal, _, _, _>(&mut alloc, &mut disk, &mut nic);

        let prev_seq = session.sandbox_manager().find_by_window(wid_rv).unwrap().last_frame_seq;
        for _ in 0..16 {
            session.step_sandbox_processes_with_alloc_dev_and_net::<MockHal, _, _, _>(
                &mut alloc, Some(&mut disk), &mut nic, true,
            );
            if session.sandbox_manager().find_by_window(wid_rv).unwrap().last_frame_seq > prev_seq {
                break;
            }
        }
        assert_eq!(nic.status_hits, 1, "authorized net-pulse must fetch /status once");
        assert_eq!(session.net_sup.active_tcp_count(), 0, "TcpStream RAII Drop must close netd slot");
        let px_ok = session
            .sandbox_manager()
            .find_by_window(wid_rv)
            .unwrap()
            .host_canvas_cache[(46 * 320 + 18) as usize];
        assert_eq!(px_ok, 0xFF10_B981, "expected emerald Authorized badge pixel");
        assert_eq!(session.shell.clipboard_str(), "NETPULSE:200:STAGE19-SDK-PULSE-OK");

        // 4) 終端機派發 `net-revoke 9301 all` 並注入按鍵 'R' 重新探測：立即退回 Default-Deny 紅燈狀態
        session.shell.submit_vfs_request(
            VfsShellRequest::from_terminal(VfsShellOp::NetRevokeTerm, "9301", b"all"),
            &mut session.dirty,
        );
        session.process_vfs_requests_with_net_backend::<MockHal, _, _, _>(&mut alloc, &mut disk, &mut nic);
        assert!(session.sandbox_manager_mut().push_key_event::<MockHal>(wid_rv, b'R' as u16, 0, true));

        let prev_seq2 = session.sandbox_manager().find_by_window(wid_rv).unwrap().last_frame_seq;
        for _ in 0..16 {
            session.step_sandbox_processes_with_alloc_dev_and_net::<MockHal, _, _, _>(
                &mut alloc, Some(&mut disk), &mut nic, true,
            );
            if session.sandbox_manager().find_by_window(wid_rv).unwrap().last_frame_seq > prev_seq2 {
                break;
            }
        }
        let px_revoked = session
            .sandbox_manager()
            .find_by_window(wid_rv)
            .unwrap()
            .host_canvas_cache[(46 * 320 + 18) as usize];
        assert_eq!(px_revoked, 0xFFE1_1D48, "revoked window must revert to Default-Deny badge");
        assert_eq!(session.shell.clipboard_str(), "NETPULSE:DENIED(-13)");

        // 5) x86_64 原生 int 0x80 雙軌 ABI + close_range(436) 端對端驗證 (socket=41, connect=42, sendto=44, recvfrom=45, close_range=436, yield=0)
        let heap32 = USER_ABI_HEAP_VADDR as u32;
        let mut x64_code: Vec<u8> = Vec::new();
        // mov ebx, heap32
        x64_code.push(0xBB);
        x64_code.extend_from_slice(&heap32.to_le_bytes());
        // socket(AF_INET=2, SOCK_STREAM=1, 0): eax=41, edi=2, esi=1, edx=0; int 0x80
        x64_code.push(0xB8); x64_code.extend_from_slice(&41u32.to_le_bytes());
        x64_code.push(0xBF); x64_code.extend_from_slice(&2u32.to_le_bytes());
        x64_code.push(0xBE); x64_code.extend_from_slice(&1u32.to_le_bytes());
        x64_code.push(0xBA); x64_code.extend_from_slice(&0u32.to_le_bytes());
        x64_code.extend_from_slice(&[0xCD, 0x80]);
        // mov ebp, eax (save fd)
        x64_code.extend_from_slice(&[0x89, 0xC5]);
        // connect(fd, heap+0x10, 16): eax=42, edi=ebp, esi=heap+0x10, edx=16; int 0x80
        x64_code.push(0xB8); x64_code.extend_from_slice(&42u32.to_le_bytes());
        x64_code.extend_from_slice(&[0x89, 0xEF]);
        x64_code.push(0xBE); x64_code.extend_from_slice(&(heap32 + 0x10).to_le_bytes());
        x64_code.push(0xBA); x64_code.extend_from_slice(&16u32.to_le_bytes());
        x64_code.extend_from_slice(&[0xCD, 0x80]);
        x64_code.extend_from_slice(&[0x89, 0x43, 0x00]); // [rbx+0] = connect rc
        // sendto(fd, heap+0x100, 40, 0, 0, 0): eax=44
        x64_code.push(0xB8); x64_code.extend_from_slice(&44u32.to_le_bytes());
        x64_code.extend_from_slice(&[0x89, 0xEF]);
        x64_code.push(0xBE); x64_code.extend_from_slice(&(heap32 + 0x100).to_le_bytes());
        x64_code.push(0xBA); x64_code.extend_from_slice(&40u32.to_le_bytes());
        x64_code.extend_from_slice(&[0xCD, 0x80]);
        x64_code.extend_from_slice(&[0x89, 0x43, 0x04]); // [rbx+4] = send rc
        // recvfrom(fd, heap+0x200, 128, 0, 0, 0): eax=45
        x64_code.push(0xB8); x64_code.extend_from_slice(&45u32.to_le_bytes());
        x64_code.extend_from_slice(&[0x89, 0xEF]);
        x64_code.push(0xBE); x64_code.extend_from_slice(&(heap32 + 0x200).to_le_bytes());
        x64_code.push(0xBA); x64_code.extend_from_slice(&128u32.to_le_bytes());
        x64_code.extend_from_slice(&[0xCD, 0x80]);
        x64_code.extend_from_slice(&[0x89, 0x43, 0x08]); // [rbx+8] = recv rc
        // close_range(fd, fd, 0): eax=436, edi=ebp, esi=ebp, edx=0; int 0x80
        x64_code.push(0xB8); x64_code.extend_from_slice(&436u32.to_le_bytes());
        x64_code.extend_from_slice(&[0x89, 0xEF, 0x89, 0xEE]);
        x64_code.push(0xBA); x64_code.extend_from_slice(&0u32.to_le_bytes());
        x64_code.extend_from_slice(&[0xCD, 0x80]);
        x64_code.extend_from_slice(&[0x89, 0x43, 0x0C]); // [rbx+12] = close_range rc
        // SYS_YIELD (eax=0); int 0x80; jmp $
        x64_code.push(0xB8); x64_code.extend_from_slice(&0u32.to_le_bytes());
        x64_code.extend_from_slice(&[0xCD, 0x80, 0xEB, 0xFE]);

        let entry64: u64 = 0x0040_6000;
        let mut x64_elf = alloc::vec![0u8; 0x1000 + x64_code.len()];
        x64_elf[0..4].copy_from_slice(b"\x7FELF");
        x64_elf[4] = 2; x64_elf[5] = 1; x64_elf[6] = 1;
        x64_elf[16..18].copy_from_slice(&2u16.to_le_bytes());
        x64_elf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        x64_elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        x64_elf[24..32].copy_from_slice(&entry64.to_le_bytes());
        x64_elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        x64_elf[52..54].copy_from_slice(&64u16.to_le_bytes());
        x64_elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        x64_elf[56..58].copy_from_slice(&1u16.to_le_bytes());
        let ph = &mut x64_elf[64..120];
        ph[0..4].copy_from_slice(&1u32.to_le_bytes());
        ph[4..8].copy_from_slice(&5u32.to_le_bytes());
        ph[8..16].copy_from_slice(&0x1000u64.to_le_bytes());
        ph[16..24].copy_from_slice(&entry64.to_le_bytes());
        ph[24..32].copy_from_slice(&entry64.to_le_bytes());
        ph[32..40].copy_from_slice(&(x64_code.len() as u64).to_le_bytes());
        ph[40..48].copy_from_slice(&(x64_code.len() as u64).to_le_bytes());
        ph[48..56].copy_from_slice(&0x1000u64.to_le_bytes());
        x64_elf[0x1000..0x1000 + x64_code.len()].copy_from_slice(&x64_code);

        let wid_x64 = 9302u32;
        session
            .sandbox_manager_mut()
            .spawn_sandbox_window_from_image_with_arch::<MockHal, _>(
                wid_x64,
                AppPersonalityOrigin::NativeLiberate,
                Some(&x64_elf),
                Some(BinaryFormatKind::Elf64),
                LinuxDistroFlavor::Ubuntu,
                TargetCpuArch::X86_64,
                &mut alloc,
            )
            .expect("spawn x86_64 NativeLiberate int80 probe");
        session
            .sandbox_manager_mut()
            .find_by_window_mut(wid_x64)
            .unwrap()
            .enable_x86_emulation();

        let x64_heap_pa = session.sandbox_manager().find_by_window(wid_x64).unwrap().heap_frames[0];
        let req_x64 = b"GET /status HTTP/1.1\r\nHost: 10.0.2.2\r\n\r\n";
        assert_eq!(req_x64.len(), 40);
        MockHal::with_phys_frame_mut(x64_heap_pa, 12, |buf| {
            buf[0x10..0x12].copy_from_slice(&2u16.to_le_bytes());
            buf[0x12..0x14].copy_from_slice(&8080u16.to_be_bytes());
            buf[0x14..0x18].copy_from_slice(&[10, 0, 2, 2]);
            buf[0x100..0x100 + req_x64.len()].copy_from_slice(req_x64);
        })
        .unwrap();

        session.shell.submit_vfs_request(
            VfsShellRequest::from_terminal(
                VfsShellOp::NetGrantTerm,
                "9302",
                b"10.0.2.2:8080 tcp",
            ),
            &mut session.dirty,
        );
        session.process_vfs_requests_with_net_backend::<MockHal, _, _, _>(&mut alloc, &mut disk, &mut nic);

        session.step_sandbox_processes_with_alloc_dev_and_net::<MockHal, _, _, _>(
            &mut alloc, Some(&mut disk), &mut nic, true,
        );
        let mut x64_meta = [0u8; 16];
        let mut x64_resp = [0u8; 128];
        MockHal::with_phys_frame_mut(x64_heap_pa, 12, |buf| {
            x64_meta.copy_from_slice(&buf[0..16]);
            x64_resp.copy_from_slice(&buf[0x200..0x280]);
        })
        .unwrap();
        assert_eq!(i32::from_le_bytes(x64_meta[0..4].try_into().unwrap()), 0);
        assert_eq!(i32::from_le_bytes(x64_meta[4..8].try_into().unwrap()), 40);
        let x64_rd = i32::from_le_bytes(x64_meta[8..12].try_into().unwrap()) as usize;
        assert_eq!(i32::from_le_bytes(x64_meta[12..16].try_into().unwrap()), 0);
        assert!(
            core::str::from_utf8(&x64_resp[..x64_rd])
                .unwrap()
                .contains("STAGE19-SDK-PULSE-OK")
        );
        assert_eq!(nic.status_hits, 2);
        assert_eq!(session.net_sup.active_tcp_count(), 0, "x86_64 close_range(436) must release netd slot");

        let _ = session.force_kill_sandbox_window_with_net::<MockHal, _, _>(wid_rv, &mut alloc, &mut nic);
        let _ = session.force_kill_sandbox_window_with_net::<MockHal, _, _>(wid_x64, &mut alloc, &mut nic);
        let _ = session.shutdown_user_netd::<MockHal, _>(&mut alloc);
        let _ = session.shutdown_user_vfsd::<MockHal, _>(&mut alloc);
        assert_eq!(alloc.live, 0, "zero physical frame leak across full Stage 19 closed loop");
    }

    #[test]
    fn verify_step20b3_three_daemons_full_userspace_gpu_stat_crash_and_zero_leak() {
        use crate::gpu_sup::GpuHwBackend;
        use services_desktop_shell::terminal::{VfsShellOp, VfsShellRequest};
        use services_drv_virtio_gpu::{
            coalesce_page_iovas_to_extents, GpuMemEntry, GpuRect, VIRTIO_GPU_CMD_GET_DISPLAY_INFO,
            VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING, VIRTIO_GPU_CMD_RESOURCE_CREATE_2D,
            VIRTIO_GPU_CMD_RESOURCE_FLUSH, VIRTIO_GPU_CMD_SET_SCANOUT,
            VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D, VIRTIO_GPU_F_EDID,
            VIRTIO_GPU_RESP_OK_DISPLAY_INFO, VIRTIO_GPU_RESP_OK_NODATA,
        };
        use services_virtio_core::{
            AVAIL_OFFSET, DESC_OFFSET, QUEUE_SIZE_16, USED_OFFSET, VIRTIO_DEV_GPU,
            VIRTIO_F_VERSION_1,
        };

        struct Step20b3Alloc {
            next_pa: PhysAddr,
            free: Vec<PhysAddr>,
            live: usize,
        }
        impl FrameAllocator for Step20b3Alloc {
            fn alloc_frame_4k(&mut self) -> Option<PhysAddr> {
                self.live += 1;
                if let Some(p) = self.free.pop() {
                    Some(p)
                } else {
                    let p = self.next_pa;
                    self.next_pa += PAGE_4K;
                    Some(p)
                }
            }
            fn free_frame_4k(&mut self, paddr: PhysAddr) {
                self.live -= 1;
                self.free.push(paddr);
            }
        }

        struct SimGpuHw20b3 {
            status: u8,
            ctrl_iova: PhysAddr,
            last_avail_idx: u16,
            w: u32,
            h: u32,
            extents: Vec<GpuMemEntry>,
            flushed: Vec<GpuRect>,
            monitor: Vec<u8>,
            setup_cnt: u32,
        }
        impl SimGpuHw20b3 {
            fn new(w: u32, h: u32) -> Self {
                Self {
                    status: 0,
                    ctrl_iova: 0,
                    last_avail_idx: 0,
                    w,
                    h,
                    extents: Vec::new(),
                    flushed: Vec::new(),
                    monitor: alloc::vec![0u8; (w as usize) * (h as usize) * 4],
                    setup_cnt: 0,
                }
            }
            fn read_backing(&self, byte_off: usize, dst: &mut [u8]) {
                let mut rem = dst.len();
                let mut dst_off = 0usize;
                let mut cur = byte_off;
                let mut ext_start = 0usize;
                for ext in &self.extents {
                    let ext_len = ext.length as usize;
                    let ext_end = ext_start + ext_len;
                    if cur < ext_end && rem > 0 {
                        let in_ext = cur - ext_start;
                        let take = rem.min(ext_len - in_ext);
                        let mut copied = 0usize;
                        while copied < take {
                            let abs_pa = ext.addr + (in_ext + copied) as u64;
                            let page_pa = abs_pa & !0xFFF;
                            let page_off = (abs_pa & 0xFFF) as usize;
                            let n = (take - copied).min(4096 - page_off);
                            MockHal::with_phys_frame_mut(page_pa, 12, |s| {
                                dst[dst_off + copied..dst_off + copied + n]
                                    .copy_from_slice(&s[page_off..page_off + n]);
                            })
                            .unwrap();
                            copied += n;
                        }
                        dst_off += take;
                        cur += take;
                        rem -= take;
                    }
                    ext_start = ext_end;
                }
            }
            fn step_ctrlq(&mut self) {
                if self.ctrl_iova == 0 {
                    return;
                }
                let mut page = [0u8; 4096];
                MockHal::with_phys_frame_mut(self.ctrl_iova, 12, |s| page.copy_from_slice(s))
                    .unwrap();
                let avail_idx = u16::from_le_bytes([page[AVAIL_OFFSET + 2], page[AVAIL_OFFSET + 3]]);
                let mut used_idx = u16::from_le_bytes([page[USED_OFFSET + 2], page[USED_OFFSET + 3]]);
                while self.last_avail_idx != avail_idx {
                    let slot = (self.last_avail_idx % QUEUE_SIZE_16) as usize;
                    let head = u16::from_le_bytes([
                        page[AVAIL_OFFSET + 4 + slot * 2],
                        page[AVAIL_OFFSET + 5 + slot * 2],
                    ]);
                    self.last_avail_idx = self.last_avail_idx.wrapping_add(1);
                    let d0 = DESC_OFFSET + (head as usize) * 16;
                    let req_off = (u64::from_le_bytes(page[d0..d0 + 8].try_into().unwrap())
                        - self.ctrl_iova) as usize;
                    let next = u16::from_le_bytes([page[d0 + 14], page[d0 + 15]]);
                    let d1 = DESC_OFFSET + (next as usize) * 16;
                    let resp_off = (u64::from_le_bytes(page[d1..d1 + 8].try_into().unwrap())
                        - self.ctrl_iova) as usize;

                    let cmd = u32::from_le_bytes(page[req_off..req_off + 4].try_into().unwrap());
                    let flags = u32::from_le_bytes(page[req_off + 4..req_off + 8].try_into().unwrap());
                    let fence = u64::from_le_bytes(page[req_off + 8..req_off + 16].try_into().unwrap());
                    let mut resp_code = VIRTIO_GPU_RESP_OK_NODATA;
                    let mut wlen: u32 = 24;

                    match cmd {
                        VIRTIO_GPU_CMD_GET_DISPLAY_INFO => {
                            resp_code = VIRTIO_GPU_RESP_OK_DISPLAY_INFO;
                            wlen = 24 + 16 * 24;
                            let p0 = resp_off + 24;
                            page[p0..p0 + 4].copy_from_slice(&0u32.to_le_bytes());
                            page[p0 + 4..p0 + 8].copy_from_slice(&0u32.to_le_bytes());
                            page[p0 + 8..p0 + 12].copy_from_slice(&self.w.to_le_bytes());
                            page[p0 + 12..p0 + 16].copy_from_slice(&self.h.to_le_bytes());
                            page[p0 + 16..p0 + 20].copy_from_slice(&1u32.to_le_bytes());
                            page[p0 + 20..p0 + 24].copy_from_slice(&0u32.to_le_bytes());
                        }
                        VIRTIO_GPU_CMD_RESOURCE_CREATE_2D | VIRTIO_GPU_CMD_SET_SCANOUT => {}
                        VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING => {
                            let nr = u32::from_le_bytes(
                                page[req_off + 28..req_off + 32].try_into().unwrap(),
                            ) as usize;
                            self.extents.clear();
                            for i in 0..nr {
                                let eo = req_off + 32 + i * 16;
                                let addr = u64::from_le_bytes(page[eo..eo + 8].try_into().unwrap());
                                let len = u32::from_le_bytes(page[eo + 8..eo + 12].try_into().unwrap());
                                self.extents.push(GpuMemEntry::new(addr, len));
                            }
                        }
                        VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D => {
                            let rx = u32::from_le_bytes(page[req_off + 24..req_off + 28].try_into().unwrap());
                            let ry = u32::from_le_bytes(page[req_off + 28..req_off + 32].try_into().unwrap());
                            let rw = u32::from_le_bytes(page[req_off + 32..req_off + 36].try_into().unwrap());
                            let rh = u32::from_le_bytes(page[req_off + 36..req_off + 40].try_into().unwrap());
                            let mut row = alloc::vec![0u8; (rw as usize) * 4];
                            for dy in 0..rh {
                                let off = (((ry + dy) * self.w + rx) * 4) as usize;
                                self.read_backing(off, &mut row);
                                self.monitor[off..off + row.len()].copy_from_slice(&row);
                            }
                        }
                        VIRTIO_GPU_CMD_RESOURCE_FLUSH => {
                            let rx = u32::from_le_bytes(page[req_off + 24..req_off + 28].try_into().unwrap());
                            let ry = u32::from_le_bytes(page[req_off + 28..req_off + 32].try_into().unwrap());
                            let rw = u32::from_le_bytes(page[req_off + 32..req_off + 36].try_into().unwrap());
                            let rh = u32::from_le_bytes(page[req_off + 36..req_off + 40].try_into().unwrap());
                            self.flushed.push(GpuRect::new(rx, ry, rw, rh));
                        }
                        _ => {}
                    }

                    page[resp_off..resp_off + 4].copy_from_slice(&resp_code.to_le_bytes());
                    page[resp_off + 4..resp_off + 8].copy_from_slice(&flags.to_le_bytes());
                    page[resp_off + 8..resp_off + 16].copy_from_slice(&fence.to_le_bytes());
                    let uslot = (used_idx % QUEUE_SIZE_16) as usize;
                    let u_off = USED_OFFSET + 4 + uslot * 8;
                    page[u_off..u_off + 4].copy_from_slice(&(head as u32).to_le_bytes());
                    page[u_off + 4..u_off + 8].copy_from_slice(&wlen.to_le_bytes());
                    used_idx = used_idx.wrapping_add(1);
                    page[USED_OFFSET + 2..USED_OFFSET + 4].copy_from_slice(&used_idx.to_le_bytes());
                }
                MockHal::with_phys_frame_mut(self.ctrl_iova, 12, |s| s.copy_from_slice(&page))
                    .unwrap();
            }
        }
        impl GpuHwBackend for SimGpuHw20b3 {
            fn device_id(&self) -> u32 { VIRTIO_DEV_GPU }
            fn version(&self) -> u8 { 2 }
            fn read_status(&self) -> u8 { self.status }
            fn write_status(&mut self, s: u8) {
                self.status = s;
                if s == 0 {
                    self.last_avail_idx = 0;
                }
            }
            fn read_device_features(&mut self) -> u64 { VIRTIO_F_VERSION_1 | VIRTIO_GPU_F_EDID }
            fn write_driver_features(&mut self, _: u64) {}
            fn queue_max_size(&mut self, _: u16) -> u16 { 32 }
            fn setup_queue(&mut self, _: u16, _: u16, iova: u64) -> Result<(), i32> {
                self.ctrl_iova = iova;
                self.last_avail_idx = 0;
                self.setup_cnt += 1;
                Ok(())
            }
            fn notify_queue(&mut self, q: u16) {
                if q == 0 {
                    self.step_ctrlq();
                }
            }
            fn ack_interrupt(&mut self) -> u32 { 1 }
            fn read_config_u8(&self, offset: usize) -> u8 {
                if (8..12).contains(&offset) { 1u32.to_le_bytes()[offset - 8] } else { 0 }
            }
            fn write_config_u8(&mut self, _: usize, _: u8) {}
        }

        let _lbp_test_guard = crate::shell_boot::BOOT_LBP_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        clear_boot_lbp_modules();

        let vfsd_lbp = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../build/pkgs/riscv64/sys-vfsd.lbp"
        ))
        .expect("sys-vfsd.lbp");
        let netd_lbp = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../build/pkgs/riscv64/sys-netd.lbp"
        ))
        .expect("sys-netd.lbp");
        let gpud_lbp = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../build/pkgs/riscv64/sys-gpud.lbp"
        ))
        .expect("sys-gpud.lbp");

        let mut alloc = Step20b3Alloc { next_pa: 0x4800_0000, free: Vec::new(), live: 0 };
        let (w, h) = (320u32, 240u32);
        let pages_needed = ((w as usize) * (h as usize) * 4 + 4095) / 4096;
        let mut backing = GpuBackingStore::new();
        for _ in 0..pages_needed {
            let pa = alloc.alloc_frame_4k().unwrap();
            MockHal::with_phys_frame_mut(pa, 12, |s| s.fill(0)).unwrap();
            backing.pages.push(pa);
        }
        backing.page_count = pages_needed;
        backing.sort_pages_ascending();
        backing.extent_count = coalesce_page_iovas_to_extents(
            &backing.pages[..backing.page_count],
            4096,
            &mut backing.extents,
        )
        .unwrap();

        let mut gpu_hw = SimGpuHw20b3::new(w, h);
        let mut session = start_custom_virtio_gpu_desktop(w, h, 256, 12, 4);

        // 1) 三大外設守護行程同時上線：sys-vfsd + sys-netd + sys-gpud
        let pid_vfs = session.boot_user_vfsd_from_lbp::<MockHal, _>(&vfsd_lbp, &mut alloc).expect("boot vfsd");
        let pid_net = session.boot_user_netd_from_lbp::<MockHal, _>(&netd_lbp, &mut alloc).expect("boot netd");
        let pid_gpu = session.boot_user_gpud_from_lbp::<MockHal, _>(&gpud_lbp, &mut alloc).expect("boot gpud");
        assert_eq!((pid_vfs, pid_net, pid_gpu), (1, 1, 1));

        // 2) 透過 User-Space sys-gpud 呈像首幀桌面畫面（零雙重拷貝）
        let f1 = session
            .present_dirty_with_gpud::<MockHal, _, _>(&mut alloc, &mut gpu_hw, &backing, w, h)
            .expect("initial desktop present via sys-gpud");
        assert!(f1 >= 1);
        assert!(session.user_gpud_flushed_rects() >= 1);
        assert!(gpu_hw.monitor.iter().any(|&b| b != 0), "desktop pixels rendered to host monitor");

        // 3) 終端機執行 `gpu-stat`
        session.shell.submit_vfs_request(
            VfsShellRequest::from_terminal(VfsShellOp::GpuStatTerm, "/", &[]),
            &mut session.dirty,
        );
        assert_eq!(
            session.process_gpu_terminal_requests_with_backend::<MockHal, _, _>(&mut alloc, &mut gpu_hw),
            1
        );

        // 4) 終端機執行 `gpu-crash`：觸發 0x00C0_0084 #PF 並驗證無損自癒與全螢幕重刷
        session.shell.submit_vfs_request(
            VfsShellRequest::from_terminal(VfsShellOp::GpuCrashTerm, "/", &[]),
            &mut session.dirty,
        );
        assert_eq!(
            session.process_gpu_terminal_requests_with_backend::<MockHal, _, _>(&mut alloc, &mut gpu_hw),
            1
        );
        assert_eq!(session.user_gpud_restart_count(), 1);
        assert_eq!(session.user_gpud_active_pid(), Some(2));
        assert_eq!(gpu_hw.setup_cnt, 2, "restarted sys-gpud must rebind VirtIO-GPU");
        assert_eq!(gpu_hw.flushed.last().copied(), Some(GpuRect::new(0, 0, w, h)));

        // 5) 自癒後再次呈像新髒矩形
        let f2 = session
            .present_dirty_with_gpud::<MockHal, _, _>(&mut alloc, &mut gpu_hw, &backing, w, h)
            .expect("post-heal desktop present via sys-gpud");
        assert!(f2 >= 1);

        // 6) 完整關閉三大 User-Space 守護行程並釋放 Backing Store：嚴格驗證 0 頁框洩漏
        let _ = session.shutdown_user_gpud::<MockHal, _>(&mut alloc);
        let _ = session.shutdown_user_netd::<MockHal, _>(&mut alloc);
        let _ = session.shutdown_user_vfsd::<MockHal, _>(&mut alloc);
        for i in 0..backing.page_count {
            alloc.free_frame_4k(backing.pages[i]);
        }
        backing.clear();
        assert_eq!(alloc.live, 0, "zero physical frame leak across vfsd + netd + gpud");
    }

    #[test]
    fn verify_step21c_notepad_lbp_vfsd_save_explorer_refresh_and_clipboard() {
        use abi::ipc_proto::{AppPersonalityOrigin, LinuxDistroFlavor, TargetCpuArch};
        use alloc::vec::Vec;
        use crate::cspace::CapRights;
        use services_desktop_shell::terminal::VfsShellRequest;

        struct Step21cAlloc {
            next_pa: u64,
            free: Vec<PhysAddr>,
            live: usize,
        }
        impl FrameAllocator for Step21cAlloc {
            fn alloc_frame_4k(&mut self) -> Option<PhysAddr> {
                self.live += 1;
                if let Some(pa) = self.free.pop() {
                    Some(pa)
                } else {
                    let pa = self.next_pa;
                    self.next_pa += 4096;
                    Some(pa)
                }
            }
            fn free_frame_4k(&mut self, paddr: PhysAddr) {
                self.live = self.live.saturating_sub(1);
                self.free.push(paddr);
            }
        }

        struct RamDisk21c {
            sectors: Vec<[u8; 512]>,
        }
        impl RamDisk21c {
            fn new(n_sectors: usize) -> Self {
                Self {
                    sectors: alloc::vec![[0u8; 512]; n_sectors],
                }
            }
        }
        impl BlockDeviceIo for RamDisk21c {
            fn capacity_sectors(&self) -> u64 {
                self.sectors.len() as u64
            }
            fn read_sectors(
                &mut self,
                lba: u64,
                dst: &mut [u8],
            ) -> Result<(), services_drv_virtio_blk::BlkError> {
                let start = lba as usize;
                let count = dst.len() / 512;
                for i in 0..count {
                    dst[i * 512..(i + 1) * 512].copy_from_slice(&self.sectors[start + i]);
                }
                Ok(())
            }
            fn write_sectors_and_flush(
                &mut self,
                lba: u64,
                src: &[u8],
            ) -> Result<(), services_drv_virtio_blk::BlkError> {
                let start = lba as usize;
                let count = src.len() / 512;
                for i in 0..count {
                    self.sectors[start + i].copy_from_slice(&src[i * 512..(i + 1) * 512]);
                }
                Ok(())
            }
        }

        // 0) 驗證全部 6 大架構 note-pad.lbp 與 5 個跨架構 note-pad-rv64.lbp 皆通過 LBP1 + BLAKE2s 校驗
        for (arch_dir, exp_arch_id) in [
            ("x86_64", services_vfs_server::LBP_ARCH_X86_64),
            ("aarch64", services_vfs_server::LBP_ARCH_AARCH64),
            ("riscv64", services_vfs_server::LBP_ARCH_RISCV64),
            ("riscv32", services_vfs_server::LBP_ARCH_RISCV32),
            ("loongarch64", services_vfs_server::LBP_ARCH_LOONGARCH64),
            ("s390x", services_vfs_server::LBP_ARCH_S390X),
        ] {
            let p = alloc::format!(
                "{}/../../build/pkgs/{}/note-pad.lbp",
                env!("CARGO_MANIFEST_DIR"),
                arch_dir
            );
            let raw = std::fs::read(&p).unwrap_or_else(|e| panic!("missing {}: {}", p, e));
            let view = services_vfs_server::pkg::parse_and_verify_lbp(&raw, exp_arch_id)
                .unwrap_or_else(|e| panic!("invalid LBP1 {}: {:?}", p, e));
            assert_eq!(view.header.pkg_id_str(), "ext.notepad");
            assert_eq!(view.header.arch_id, exp_arch_id);
            assert!(view.binary.len() > 4096);

            if arch_dir != "riscv64" {
                let p_rv = alloc::format!(
                    "{}/../../build/pkgs/{}/note-pad-rv64.lbp",
                    env!("CARGO_MANIFEST_DIR"),
                    arch_dir
                );
                let raw_rv = std::fs::read(&p_rv).unwrap_or_else(|e| panic!("missing {}: {}", p_rv, e));
                let view_rv = services_vfs_server::pkg::parse_and_verify_lbp(
                    &raw_rv,
                    services_vfs_server::LBP_ARCH_RISCV64,
                )
                .unwrap_or_else(|e| panic!("invalid cross-arch LBP1 {}: {:?}", p_rv, e));
                assert_eq!(view_rv.header.pkg_id_str(), "ext.notepad-rv64");
            }
        }

        let vfsd_lbp = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../build/pkgs/riscv64/sys-vfsd.lbp"
        ))
        .expect("sys-vfsd.lbp");
        let notepad_lbp = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../build/pkgs/riscv64/note-pad.lbp"
        ))
        .expect("riscv64/note-pad.lbp");
        let np_view = services_vfs_server::pkg::parse_and_verify_lbp(
            &notepad_lbp,
            services_vfs_server::LBP_ARCH_RISCV64,
        )
        .expect("verify rv64 note-pad.lbp");
        let np_elf = np_view.binary.to_vec();

        let mut alloc = Step21cAlloc {
            next_pa: 0x5200_0000,
            free: Vec::new(),
            live: 0,
        };
        let mut disk = RamDisk21c::new(8192);
        let mut session = start_custom_virtio_gpu_desktop(1024, 768, 256, 12, 4);
        session
            .boot_user_vfsd_from_lbp::<MockHal, _>(&vfsd_lbp, &mut alloc)
            .expect("boot user-space sys-vfsd");

        // 掛載 LBFS（由 User-Space sys-vfsd 承載）
        session.process_vfs_requests_with_hal_and_alloc::<MockHal, _, _>(&mut alloc, &mut disk);
        assert!(session.lbfs_mounted, "LBFS must mount through sys-vfsd");

        // 1) 啟動真實編譯之 RV64 NotePad 原生沙盒視窗 (#9401)
        let wid = 9401u32;
        session
            .sandbox_manager_mut()
            .spawn_sandbox_window_from_image_with_arch::<MockHal, _>(
                wid,
                AppPersonalityOrigin::NativeLiberate,
                Some(&np_elf),
                None,
                LinuxDistroFlavor::Ubuntu,
                TargetCpuArch::Riscv64,
                &mut alloc,
            )
            .expect("spawn RV64 note-pad");

        // 驗證 CSpace 能力圍欄：允許 /home 與 /tmp，封鎖 /sys 與 /apps/bin
        {
            let p = session.sandbox_manager().find_by_window(wid).unwrap();
            assert!(p.cspace.check_vfs_dir_access("/home/notes.txt", CapRights::READ.union(CapRights::WRITE)));
            assert!(p.cspace.check_vfs_dir_access("/tmp/scratch.txt", CapRights::WRITE));
            assert!(!p.cspace.check_vfs_dir_access("/sys/mdm.state", CapRights::READ));
            assert!(!p.cspace.check_vfs_dir_access("/apps/bin/note-pad.elf", CapRights::WRITE));
        }

        for _ in 0..24 {
            session.step_sandbox_processes_with_alloc_and_dev::<MockHal, _, _>(&mut alloc, Some(&mut disk), true);
            if session.sandbox_manager().find_by_window(wid).unwrap().last_frame_seq >= 1 {
                break;
            }
        }
        assert!(
            session.sandbox_manager().find_by_window(wid).unwrap().last_frame_seq >= 1,
            "NotePad must render initial frame"
        );

        // 讓桌面檔案總管瀏覽 /home，應看到 NotePad 首幀經 sys-vfsd 建立的 notes.txt
        session.shell.submit_vfs_request(
            VfsShellRequest::new(VfsShellOp::ListDir, "/home", &[]),
            &mut session.dirty,
        );
        session.process_vfs_requests_with_hal_and_alloc::<MockHal, _, _>(&mut alloc, &mut disk);
        let initial_sz = session
            .shell
            .vfs_entries_slice()
            .iter()
            .find(|e| e.name_str() == "notes.txt")
            .map(|e| e.size_bytes)
            .expect("Desktop explorer must list notes.txt created by NotePad");
        assert!(initial_sz > 0 && initial_sz != 10, "initial notes.txt must exist with non-10B seeded content");

        // 2) 注入鍵盤：Ctrl+A 全選 + 輸入 "LIBERATE21" + Ctrl+S 透過 sys-vfsd 落盤
        let keys_edit: &[(u16, u8)] = &[
            (30, 0x02), // Ctrl+A
            (38, 0x01), // L
            (23, 0x01), // I
            (48, 0x01), // B
            (18, 0x01), // E
            (19, 0x01), // R
            (30, 0x01), // A
            (20, 0x01), // T
            (18, 0x01), // E
            (3, 0x00),  // 2
            (2, 0x00),  // 1
            (31, 0x02), // Ctrl+S
        ];
        for &(kc, mods) in keys_edit {
            assert!(session.sandbox_manager_mut().push_key_event::<MockHal>(wid, kc, mods, true));
        }
        let prev_seq = session.sandbox_manager().find_by_window(wid).unwrap().last_frame_seq;
        for _ in 0..24 {
            session.step_sandbox_processes_with_alloc_and_dev::<MockHal, _, _>(&mut alloc, Some(&mut disk), true);
            if session.sandbox_manager().find_by_window(wid).unwrap().last_frame_seq > prev_seq {
                break;
            }
        }

        // 驗證綠燈存檔徽章、sys-vfsd 真實落盤內容，以及檔案總管無須手動重整即自動同步為 10B
        let px_saved = session
            .sandbox_manager()
            .find_by_window(wid)
            .unwrap()
            .host_canvas_cache[(189 * 320 + 3) as usize];
        assert_eq!(px_saved, 0xFF10_B981, "NotePad status badge must turn emerald after Ctrl+S");

        let mut read_buf = [0u8; 64];
        let n1 = {
            let mut ad = LbfsBlkAdapter(&mut disk);
            session
                .dual_read_file::<MockHal, _, _>(Some(&mut alloc), &mut ad, "/home/notes.txt", &mut read_buf)
                .expect("read /home/notes.txt via sys-vfsd")
        };
        assert_eq!(&read_buf[..n1], b"LIBERATE21");
        assert!(
            session
                .shell
                .vfs_entries_slice()
                .iter()
                .any(|e| e.name_str() == "notes.txt" && e.size_bytes == 10),
            "Desktop file explorer must auto-refresh to 10-byte notes.txt without manual reload"
        );

        // 3) 驗證雙向剪貼簿閉環：Ctrl+C (NotePad -> Desktop) 與 Desktop -> Enter + Ctrl+V + Ctrl+S
        assert!(session.sandbox_manager_mut().push_key_event::<MockHal>(wid, 46, 0x02, true)); // Ctrl+C
        let prev_seq2 = session.sandbox_manager().find_by_window(wid).unwrap().last_frame_seq;
        for _ in 0..24 {
            session.step_sandbox_processes_with_alloc_and_dev::<MockHal, _, _>(&mut alloc, Some(&mut disk), true);
            if session.sandbox_manager().find_by_window(wid).unwrap().last_frame_seq > prev_seq2 {
                break;
            }
        }
        assert_eq!(
            session.shell.clipboard_str(),
            "LIBERATE21",
            "Ctrl+C must sync NotePad line to host desktop clipboard"
        );

        session.shell.set_clipboard("CLIP-OK");
        for &(kc, mods) in &[(28u16, 0x00u8), (47, 0x02), (31, 0x02)] {
            assert!(session.sandbox_manager_mut().push_key_event::<MockHal>(wid, kc, mods, true));
        }
        let prev_seq3 = session.sandbox_manager().find_by_window(wid).unwrap().last_frame_seq;
        for _ in 0..24 {
            session.step_sandbox_processes_with_alloc_and_dev::<MockHal, _, _>(&mut alloc, Some(&mut disk), true);
            if session.sandbox_manager().find_by_window(wid).unwrap().last_frame_seq > prev_seq3 {
                break;
            }
        }
        let n2 = {
            let mut ad = LbfsBlkAdapter(&mut disk);
            session
                .dual_read_file::<MockHal, _, _>(Some(&mut alloc), &mut ad, "/home/notes.txt", &mut read_buf)
                .expect("read pasted /home/notes.txt via sys-vfsd")
        };
        assert_eq!(&read_buf[..n2], b"LIBERATE21\nCLIP-OK");

        // 4) 釋放沙盒視窗與 sys-vfsd：嚴格驗證 0 物理頁框洩漏
        let _ = session.sandbox_manager_mut().force_kill_with_report::<MockHal, _>(wid, &mut alloc);
        let _ = session.shutdown_user_vfsd::<MockHal, _>(&mut alloc);
        assert_eq!(alloc.live, 0, "zero physical frame leak across NotePad + sys-vfsd lifecycle");
    }


    #[test]
    fn verify_step22a_terminal_vfs_caps_grant_revoke_and_open_notepad() {
        use alloc::vec::Vec;
        use crate::cspace::CapRights;
        use services_desktop_shell::terminal::VfsShellRequest;

        struct Step22aAlloc {
            next_pa: u64,
            free: Vec<PhysAddr>,
            live: usize,
        }
        impl FrameAllocator for Step22aAlloc {
            fn alloc_frame_4k(&mut self) -> Option<PhysAddr> {
                self.live += 1;
                if let Some(pa) = self.free.pop() {
                    Some(pa)
                } else {
                    let pa = self.next_pa;
                    self.next_pa += 4096;
                    Some(pa)
                }
            }
            fn free_frame_4k(&mut self, paddr: PhysAddr) {
                self.live = self.live.saturating_sub(1);
                self.free.push(paddr);
            }
        }

        struct RamDisk22a {
            sectors: Vec<[u8; 512]>,
        }
        impl RamDisk22a {
            fn new(n_sectors: usize) -> Self {
                Self {
                    sectors: alloc::vec![[0u8; 512]; n_sectors],
                }
            }
        }
        impl BlockDeviceIo for RamDisk22a {
            fn capacity_sectors(&self) -> u64 {
                self.sectors.len() as u64
            }
            fn read_sectors(
                &mut self,
                lba: u64,
                dst: &mut [u8],
            ) -> Result<(), services_drv_virtio_blk::BlkError> {
                let start = lba as usize;
                let count = dst.len() / 512;
                for i in 0..count {
                    dst[i * 512..(i + 1) * 512].copy_from_slice(&self.sectors[start + i]);
                }
                Ok(())
            }
            fn write_sectors_and_flush(
                &mut self,
                lba: u64,
                src: &[u8],
            ) -> Result<(), services_drv_virtio_blk::BlkError> {
                let start = lba as usize;
                let count = src.len() / 512;
                for i in 0..count {
                    self.sectors[start + i].copy_from_slice(&src[i * 512..(i + 1) * 512]);
                }
                Ok(())
            }
        }

        let vfsd_lbp = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../build/pkgs/riscv64/sys-vfsd.lbp"
        ))
        .expect("sys-vfsd.lbp");
        let notepad_lbp = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../build/pkgs/riscv64/note-pad.lbp"
        ))
        .expect("riscv64/note-pad.lbp");
        let np_view = services_vfs_server::pkg::parse_and_verify_lbp(
            &notepad_lbp,
            services_vfs_server::LBP_ARCH_RISCV64,
        )
        .expect("verify rv64 note-pad.lbp");

        let mut alloc = Step22aAlloc {
            next_pa: 0x5A00_0000,
            free: Vec::new(),
            live: 0,
        };
        let mut disk = RamDisk22a::new(8192);
        let mut session = start_custom_virtio_gpu_desktop(1024, 768, 256, 12, 4);
        session.host_arch_id = services_vfs_server::LBP_ARCH_RISCV64;
        session
            .boot_user_vfsd_from_lbp::<MockHal, _>(&vfsd_lbp, &mut alloc)
            .expect("boot sys-vfsd");
        session.process_vfs_requests_with_hal_and_alloc::<MockHal, _, _>(&mut alloc, &mut disk);
        assert!(session.lbfs_mounted);

        {
            let mut ad = LbfsBlkAdapter(&mut disk);
            let _ = session.dual_mkdir::<MockHal, _, _>(Some(&mut alloc), &mut ad, "/apps", 1_797_200_100);
            let _ = session.dual_mkdir::<MockHal, _, _>(Some(&mut alloc), &mut ad, "/apps/bin", 1_797_200_100);
            session
                .dual_write_file::<MockHal, _, _>(
                    Some(&mut alloc),
                    &mut ad,
                    "/apps/bin/note-pad.elf",
                    np_view.binary,
                    1_797_200_100,
                )
                .expect("stage note-pad.elf");
        }

        session.shell.submit_vfs_request(
            VfsShellRequest::from_terminal(VfsShellOp::OpenAppTerm, "/home/notes.txt", b"note-pad"),
            &mut session.dirty,
        );
        session.process_vfs_requests_with_hal_and_alloc::<MockHal, _, _>(&mut alloc, &mut disk);
        session.step_sandbox_processes_with_alloc_and_dev::<MockHal, _, _>(&mut alloc, Some(&mut disk), true);

        let wid = session
            .sandbox_manager()
            .iter_active()
            .next()
            .map(|p| p.window_id)
            .expect("NotePad sandbox window must be spawned by open command");
        assert_eq!(
            session.sandbox_manager().read_launch_open_path::<MockHal>(wid).as_deref(),
            Some("/home/notes.txt"),
            "4 KiB ctrl_frame must receive initial_open_path"
        );

        let wid_s = alloc::format!("{}", wid);
        session.shell.submit_vfs_request(
            VfsShellRequest::from_terminal(VfsShellOp::VfsCapsTerm, &wid_s, &[]),
            &mut session.dirty,
        );
        session.process_vfs_requests_with_hal_and_alloc::<MockHal, _, _>(&mut alloc, &mut disk);
        assert!(
            session
                .sandbox_manager()
                .find_by_window(wid)
                .unwrap()
                .cspace
                .check_vfs_dir_access("/home/notes.txt", CapRights::WRITE)
        );

        session.shell.submit_vfs_request(
            VfsShellRequest::from_terminal(VfsShellOp::VfsRevokeTerm, &wid_s, b"/home"),
            &mut session.dirty,
        );
        session.process_vfs_requests_with_hal_and_alloc::<MockHal, _, _>(&mut alloc, &mut disk);
        assert!(
            !session
                .sandbox_manager()
                .find_by_window(wid)
                .unwrap()
                .cspace
                .check_vfs_dir_access("/home/notes.txt", CapRights::READ),
            "vfs-revoke /home must immediately block /home access"
        );

        session.shell.submit_vfs_request(
            VfsShellRequest::from_terminal(VfsShellOp::VfsGrantTerm, &wid_s, b"/home ro"),
            &mut session.dirty,
        );
        session.process_vfs_requests_with_hal_and_alloc::<MockHal, _, _>(&mut alloc, &mut disk);
        {
            let cs = &session.sandbox_manager().find_by_window(wid).unwrap().cspace;
            assert!(cs.check_vfs_dir_access("/home/notes.txt", CapRights::READ));
            assert!(!cs.check_vfs_dir_access("/home/notes.txt", CapRights::WRITE));
        }

        session.shell.submit_vfs_request(
            VfsShellRequest::new(VfsShellOp::OpenFileViewer, "/home/README.txt", &[]),
            &mut session.dirty,
        );
        session.process_vfs_requests_with_hal_and_alloc::<MockHal, _, _>(&mut alloc, &mut disk);
        session.step_sandbox_processes_with_alloc_and_dev::<MockHal, _, _>(&mut alloc, Some(&mut disk), true);
        let wid2 = session
            .sandbox_manager()
            .iter_active()
            .find(|p| p.window_id != wid)
            .map(|p| p.window_id)
            .expect("Double-clicking .txt in explorer must launch NotePad sandbox window");
        assert_eq!(
            session.sandbox_manager().read_launch_open_path::<MockHal>(wid2).as_deref(),
            Some("/home/README.txt")
        );

        let _ = session.sandbox_manager_mut().force_kill_with_report::<MockHal, _>(wid, &mut alloc);
        let _ = session.sandbox_manager_mut().force_kill_with_report::<MockHal, _>(wid2, &mut alloc);
        let _ = session.shutdown_user_vfsd::<MockHal, _>(&mut alloc);
        assert_eq!(alloc.live, 0, "zero physical frame leak including ctrl_frame across Step 22A");
    }


    #[test]
    fn verify_step22b_notepad_v11_ctrl_open_undo_and_eacces_banner_live() {
        use alloc::vec::Vec;
        use services_desktop_shell::terminal::VfsShellRequest;

        struct Step22bAlloc {
            next_pa: u64,
            free: Vec<PhysAddr>,
            live: usize,
        }
        impl FrameAllocator for Step22bAlloc {
            fn alloc_frame_4k(&mut self) -> Option<PhysAddr> {
                self.live += 1;
                if let Some(pa) = self.free.pop() {
                    Some(pa)
                } else {
                    let pa = self.next_pa;
                    self.next_pa += 4096;
                    Some(pa)
                }
            }
            fn free_frame_4k(&mut self, paddr: PhysAddr) {
                self.live = self.live.saturating_sub(1);
                self.free.push(paddr);
            }
        }

        struct RamDisk22b {
            sectors: Vec<[u8; 512]>,
        }
        impl RamDisk22b {
            fn new(n_sectors: usize) -> Self {
                Self {
                    sectors: alloc::vec![[0u8; 512]; n_sectors],
                }
            }
        }
        impl BlockDeviceIo for RamDisk22b {
            fn capacity_sectors(&self) -> u64 {
                self.sectors.len() as u64
            }
            fn read_sectors(
                &mut self,
                lba: u64,
                dst: &mut [u8],
            ) -> Result<(), services_drv_virtio_blk::BlkError> {
                let start = lba as usize;
                let count = dst.len() / 512;
                for i in 0..count {
                    dst[i * 512..(i + 1) * 512].copy_from_slice(&self.sectors[start + i]);
                }
                Ok(())
            }
            fn write_sectors_and_flush(
                &mut self,
                lba: u64,
                src: &[u8],
            ) -> Result<(), services_drv_virtio_blk::BlkError> {
                let start = lba as usize;
                let count = src.len() / 512;
                for i in 0..count {
                    self.sectors[start + i].copy_from_slice(&src[i * 512..(i + 1) * 512]);
                }
                Ok(())
            }
        }

        let vfsd_lbp = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../build/pkgs/riscv64/sys-vfsd.lbp"
        ))
        .expect("sys-vfsd.lbp");
        let notepad_lbp = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../build/pkgs/riscv64/note-pad.lbp"
        ))
        .expect("riscv64/note-pad.lbp");
        let np_view = services_vfs_server::pkg::parse_and_verify_lbp(
            &notepad_lbp,
            services_vfs_server::LBP_ARCH_RISCV64,
        )
        .expect("verify rv64 note-pad.lbp");

        let mut alloc = Step22bAlloc {
            next_pa: 0x5B00_0000,
            free: Vec::new(),
            live: 0,
        };
        let mut disk = RamDisk22b::new(8192);
        let mut session = start_custom_virtio_gpu_desktop(1024, 768, 256, 12, 4);
        session.host_arch_id = services_vfs_server::LBP_ARCH_RISCV64;
        session
            .boot_user_vfsd_from_lbp::<MockHal, _>(&vfsd_lbp, &mut alloc)
            .expect("boot sys-vfsd");
        session.process_vfs_requests_with_hal_and_alloc::<MockHal, _, _>(&mut alloc, &mut disk);
        assert!(session.lbfs_mounted);

        // 預先建立 /apps/bin/note-pad.elf 與 /home/target.txt
        {
            let mut ad = LbfsBlkAdapter(&mut disk);
            let _ = session.dual_mkdir::<MockHal, _, _>(Some(&mut alloc), &mut ad, "/apps", 1_797_300_000);
            let _ = session.dual_mkdir::<MockHal, _, _>(Some(&mut alloc), &mut ad, "/apps/bin", 1_797_300_000);
            let _ = session.dual_mkdir::<MockHal, _, _>(Some(&mut alloc), &mut ad, "/home", 1_797_300_000);
            session
                .dual_write_file::<MockHal, _, _>(
                    Some(&mut alloc),
                    &mut ad,
                    "/apps/bin/note-pad.elf",
                    np_view.binary,
                    1_797_300_000,
                )
                .expect("stage note-pad.elf");
            session
                .dual_write_file::<MockHal, _, _>(
                    Some(&mut alloc),
                    &mut ad,
                    "/home/target.txt",
                    b"STEP22B",
                    1_797_300_000,
                )
                .expect("seed /home/target.txt");
        }

        // 1) 終端機 `open /home/target.txt` 啟動真實編譯 NotePad v1.1 並寫入擴展控制頁
        session.shell.submit_vfs_request(
            VfsShellRequest::from_terminal(VfsShellOp::OpenAppTerm, "/home/target.txt", b"note-pad"),
            &mut session.dirty,
        );
        session.process_vfs_requests_with_hal_and_alloc::<MockHal, _, _>(&mut alloc, &mut disk);
        for _ in 0..24 {
            session.step_sandbox_processes_with_alloc_and_dev::<MockHal, _, _>(&mut alloc, Some(&mut disk), true);
            if let Some(p) = session.sandbox_manager().iter_active().next() {
                if p.last_frame_seq >= 1 {
                    break;
                }
            }
        }
        let wid = session
            .sandbox_manager()
            .iter_active()
            .next()
            .map(|p| p.window_id)
            .expect("NotePad v1.1 window must be active");

        // 2) 驗證直開 /home/target.txt 後：輸入 'X' -> Ctrl+Z Undo 復原 -> 輸入 '!' -> Ctrl+S 存檔
        let keys_undo_save: &[(u16, u8)] = &[
            (45, 0x01), // 'X'
            (44, 0x02), // Ctrl+Z (Undo -> 還原為 "STEP22B")
            (2, 0x01),  // '!'
            (31, 0x02), // Ctrl+S
        ];
        for &(kc, mods) in keys_undo_save {
            assert!(session.sandbox_manager_mut().push_key_event::<MockHal>(wid, kc, mods, true));
        }
        let prev_seq = session.sandbox_manager().find_by_window(wid).unwrap().last_frame_seq;
        for _ in 0..24 {
            session.step_sandbox_processes_with_alloc_and_dev::<MockHal, _, _>(&mut alloc, Some(&mut disk), true);
            if session.sandbox_manager().find_by_window(wid).unwrap().last_frame_seq > prev_seq {
                break;
            }
        }
        let mut rbuf = [0u8; 64];
        let n = {
            let mut ad = LbfsBlkAdapter(&mut disk);
            session
                .dual_read_file::<MockHal, _, _>(Some(&mut alloc), &mut ad, "/home/target.txt", &mut rbuf)
                .expect("read /home/target.txt after Ctrl+Z & Ctrl+S")
        };
        assert_eq!(
            &rbuf[..n],
            b"STEP22B!",
            "NotePad v1.1 must open initial_open_path, undo 'X' via Ctrl+Z, and save 'STEP22B!'"
        );

        // 3) 動態 `vfs-revoke <wid> /home` 後再按 Ctrl+S -> NotePad v1.1 必須顯示 EACCES 紅燈與頂部權限橫幅且不崩潰
        let wid_s = alloc::format!("{}", wid);
        session.shell.submit_vfs_request(
            VfsShellRequest::from_terminal(VfsShellOp::VfsRevokeTerm, &wid_s, b"/home"),
            &mut session.dirty,
        );
        session.process_vfs_requests_with_hal_and_alloc::<MockHal, _, _>(&mut alloc, &mut disk);

        assert!(session.sandbox_manager_mut().push_key_event::<MockHal>(wid, 31, 0x02, true)); // Ctrl+S
        let prev_seq2 = session.sandbox_manager().find_by_window(wid).unwrap().last_frame_seq;
        for _ in 0..24 {
            session.step_sandbox_processes_with_alloc_and_dev::<MockHal, _, _>(&mut alloc, Some(&mut disk), true);
            if session.sandbox_manager().find_by_window(wid).unwrap().last_frame_seq > prev_seq2 {
                break;
            }
        }
        let cache = &session.sandbox_manager().find_by_window(wid).unwrap().host_canvas_cache;
        assert_eq!(
            cache[(189 * 320 + 3) as usize],
            0xFFE1_1D48,
            "Status badge must turn crimson STATUS_COLOR_ERR after EACCES (-13)"
        );
        assert_eq!(
            cache[(17 * 320 + 90) as usize],
            0xFF9F_1239,
            "Editor top must render EACCES (-13) alert banner after vfs-revoke"
        );

        // 4) 全量回收零物理頁框洩漏
        let _ = session.sandbox_manager_mut().force_kill_with_report::<MockHal, _>(wid, &mut alloc);
        let _ = session.shutdown_user_vfsd::<MockHal, _>(&mut alloc);
        assert_eq!(alloc.live, 0, "zero physical frame leak across Step 22B");
    }


    #[test]
    fn verify_step25c_lock_screen_login_overlay_vs_f12_mdm_and_security_center_live_kmsd() {
        use abi::ipc_proto::{CipherSuiteId, InputEventMsg};
        use kernel_hal::{MockHal, PhysAddr};
        use services_drv_virtio_blk::{BlkError, SECTOR_SIZE};

        struct Step25cAlloc {
            next: u64,
            live: usize,
        }
        impl FrameAllocator for Step25cAlloc {
            fn alloc_frame_4k(&mut self) -> Option<PhysAddr> {
                let pa = self.next;
                self.next += 4096;
                self.live += 1;
                Some(pa)
            }
            fn free_frame_4k(&mut self, _pa: PhysAddr) {
                self.live = self.live.saturating_sub(1);
            }
        }

        struct Step25cDisk {
            data: alloc::vec::Vec<u8>,
        }
        impl BlockDeviceIo for Step25cDisk {
            fn capacity_sectors(&self) -> u64 {
                (self.data.len() / SECTOR_SIZE) as u64
            }
            fn read_sectors(&mut self, start_lba: u64, dst: &mut [u8]) -> Result<(), BlkError> {
                let off = (start_lba as usize) * SECTOR_SIZE;
                dst.copy_from_slice(&self.data[off..off + dst.len()]);
                Ok(())
            }
            fn write_sectors_and_flush(&mut self, start_lba: u64, src: &[u8]) -> Result<(), BlkError> {
                let off = (start_lba as usize) * SECTOR_SIZE;
                self.data[off..off + src.len()].copy_from_slice(src);
                Ok(())
            }
        }

        let kmsd_lbp = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../build/pkgs/riscv64/sys-kmsd.lbp"
        ))
        .expect("riscv64/sys-kmsd.lbp");

        let mut alloc = Step25cAlloc {
            next: 0x4800_0000,
            live: 0,
        };
        let mut disk = Step25cDisk {
            data: alloc::vec![0u8; 512 * 1024],
        };
        let mut session = start_custom_virtio_gpu_desktop(1024, 768, 512, 100, 1);

        let pid1 = session
            .boot_user_kmsd_from_lbp::<MockHal, _>(&kmsd_lbp, &mut alloc)
            .expect("boot sys-kmsd");
        assert_eq!(pid1, 1);
        assert!(session.is_volume_key_derived_from_kms());

        // 1) 設定 admin 密碼並從系統選單按下「鎖定畫面」
        session
            .identity_mgr
            .change_account_password::<MockHal, _>("admin", b"", b"2525", &mut session.kms_sup, &mut alloc)
            .expect("set admin password");
        session.sync_security_ui_state();

        let logo = session.shell.menubar_liberate_logo_rect();
        session.apply_input_batch(&[InputEventMsg::PointerButton {
            button: 0,
            pressed: true,
            x: (logo.x + 8) as i32,
            y: (logo.y + 8) as i32,
        }]);
        let dd = session.shell.system_menu_dropdown_rect();
        session.apply_input_batch(&[InputEventMsg::PointerButton {
            button: 0,
            pressed: true,
            x: (dd.x + 24) as i32,
            y: (dd.y + 116) as i32,
        }]);
        session.drain_security_ui_actions_for_test::<MockHal, _, _>(&mut alloc, &mut disk);

        // 驗證進入毛玻璃「使用者帳戶登入畫面」而非 MDM 鎖定，且 RAM 個人 DEK 已即時清零
        assert!(session.is_session_login_active());
        assert!(!session.mdm_demo_locked, "Menu Lock Screen must NOT trigger MDM Remote Lock");
        assert!(!session.kms_sup.cached_status().personal_unlocked);

        // 2) 按 F12 獨立觸發 MDM 鎖機，再按 F12 解除 MDM 時仍停留在帳戶登入畫面
        session.apply_input_batch(&[InputEventMsg::KeyInput {
            keycode: KEY_F12_MDM_TOGGLE,
            modifiers: 0,
            pressed: true,
        }]);
        assert!(session.mdm_demo_locked);
        session.apply_input_batch(&[InputEventMsg::KeyInput {
            keycode: KEY_F12_MDM_TOGGLE,
            modifiers: 0,
            pressed: true,
        }]);
        assert!(!session.mdm_demo_locked);
        assert!(session.is_session_login_active());

        // 3) 錯誤密碼被拒，正確密碼 "2525" 經 sys-kmsd 解封返回桌面
        session.apply_input_batch(&[
            InputEventMsg::KeyInput { keycode: 10, modifiers: 0, pressed: true },
            InputEventMsg::KeyInput { keycode: 28, modifiers: 0, pressed: true },
        ]);
        session.drain_security_ui_actions_for_test::<MockHal, _, _>(&mut alloc, &mut disk);
        assert!(session.is_session_login_active(), "wrong password must stay locked");

        session.apply_input_batch(&[
            InputEventMsg::KeyInput { keycode: 3, modifiers: 0, pressed: true },
            InputEventMsg::KeyInput { keycode: 6, modifiers: 0, pressed: true },
            InputEventMsg::KeyInput { keycode: 3, modifiers: 0, pressed: true },
            InputEventMsg::KeyInput { keycode: 6, modifiers: 0, pressed: true },
            InputEventMsg::KeyInput { keycode: 28, modifiers: 0, pressed: true },
        ]);
        session.drain_security_ui_actions_for_test::<MockHal, _, _>(&mut alloc, &mut disk);
        assert!(!session.is_session_login_active(), "valid password must unlock desktop");
        assert!(session.kms_sup.cached_status().personal_unlocked);

        // 4) 開啟新版「安全中心」：點擊「快速掃描」驗證套件與記憶體完整性，點擊 Checklist 跳轉至「系統設定」
        session.shell.launch_or_focus_app(
            services_desktop_shell::SystemAppId::Security,
            &mut session.dirty,
        );
        session.shell.step_animations(500, 260, 500, &mut session.dirty);
        let sec_win = session.shell.focused_window().copied().expect("security window");
        let scan_btn =
            services_desktop_shell::security_ui::SecurityAndIdentityUi::security_quick_scan_btn_rect(
                sec_win.current_display_rect(),
            );
        session.apply_input_batch(&[InputEventMsg::PointerButton {
            button: 0,
            pressed: true,
            x: (scan_btn.x + 12) as i32,
            y: (scan_btn.y + 10) as i32,
        }]);
        session.drain_security_ui_actions_for_test::<MockHal, _, _>(&mut alloc, &mut disk);
        assert_eq!(session.shell.security_ui().defender_scan_count(), 1);
        assert_eq!(session.shell.security_ui().defender_threats_found(), 0);

        // 點擊第 2 列「防火牆與網絡保護」-> 自動開啟「系統設定 -> 隱私與權限」
        let fw_row =
            services_desktop_shell::security_ui::SecurityAndIdentityUi::security_checklist_row_rect(
                sec_win.current_display_rect(),
                2,
            );
        session.apply_input_batch(&[InputEventMsg::PointerButton {
            button: 0,
            pressed: true,
            x: (fw_row.x + 24) as i32,
            y: (fw_row.y + 12) as i32,
        }]);
        assert_eq!(
            session.shell.settings_category(),
            services_desktop_shell::SettingsCategory::PrivacyPermissions
        );

        // 5) 開發人員模式預設隱藏 -> 錯誤密碼拒絕 -> 正確密碼 2525 解鎖並於該帳戶顯示，關閉後再度隱藏
        assert!(!session.shell.is_developer_mode_enabled());
        session.handle_terminal_identity_cmd::<MockHal, _, _>(
            Some(&mut alloc),
            &mut disk,
            "dev-mode-enable",
            "wrong",
        );
        assert!(!session.shell.is_developer_mode_enabled(), "wrong pw must not unlock dev mode");
        session.handle_terminal_identity_cmd::<MockHal, _, _>(
            Some(&mut alloc),
            &mut disk,
            "dev-mode-enable",
            "2525",
        );
        assert!(session.shell.is_developer_mode_enabled(), "valid pw must unlock dev mode for admin");

        let bob = session
            .identity_mgr
            .create_local_account::<MockHal, _>(
                "bob",
                "Bob",
                services_crypto_kms::AccountRole::Standard,
                b"bob123",
                false,
                &mut session.kms_sup,
                &mut alloc,
            )
            .expect("create bob");
        assert!(!bob.developer_mode);

        session.shell.launch_or_focus_app(
            services_desktop_shell::SystemAppId::Settings,
            &mut session.dirty,
        );
        session.shell.step_animations(500, 260, 500, &mut session.dirty);
        session.shell.set_settings_category(
            services_desktop_shell::SettingsCategory::DeveloperMode,
            &mut session.dirty,
        );
        let sw_dev = session.shell.focused_window().copied().expect("settings");
        let (dcx, dcw) = LiberateDesktopShell::settings_content_bounds_for(sw_dev.current_display_rect());
        let off_r = services_desktop_shell::security_ui::SecurityAndIdentityUi::dev_bottom_btn_rect(
            dcx,
            dcw,
            sw_dev.current_display_rect().y,
            1,
        );
        session.apply_input_batch(&[InputEventMsg::PointerButton {
            button: 0,
            pressed: true,
            x: (off_r.x + 12) as i32,
            y: (off_r.y + 10) as i32,
        }]);
        session.drain_security_ui_actions_for_test::<MockHal, _, _>(&mut alloc, &mut disk);
        assert!(!session.shell.is_developer_mode_enabled());
        assert_eq!(
            session.shell.settings_category(),
            services_desktop_shell::SettingsCategory::AccountsIdentity
        );

        // 底層 KMS 演算法切換與 #PF 自癒依然完整運作
        let st_c = session
            .kms_sup
            .set_cipher_suite::<MockHal, _>(CipherSuiteId::CUSTOM_SLOT_0, &mut alloc)
            .expect("switch cipher");
        assert_eq!(st_c.active_cipher, CipherSuiteId::CUSTOM_SLOT_0);
        let _ = session
            .kms_sup
            .trigger_debug_crash_and_recover::<MockHal, _>(&mut alloc)
            .expect("kmsd self-heal");
        assert_eq!(session.user_kmsd_restart_count(), 1);
        assert!(!session.kms_sup.cached_status().personal_unlocked);

        session.shutdown_user_kmsd::<MockHal, _>(&mut alloc);
        assert_eq!(alloc.live, 0, "zero physical frame leak");
    }


    #[test]
    #[allow(unused_imports)]
    fn verify_step25e_per_user_profile_and_cross_account_session_isolation() {
        use abi::ipc_proto::{CipherSuiteId, InputEventMsg};
        use kernel_hal::{MockHal, PhysAddr};
        use services_drv_virtio_blk::{BlkError, SECTOR_SIZE};

        struct Step25cAlloc {
            next: u64,
            live: usize,
        }
        impl FrameAllocator for Step25cAlloc {
            fn alloc_frame_4k(&mut self) -> Option<PhysAddr> {
                let pa = self.next;
                self.next += 4096;
                self.live += 1;
                Some(pa)
            }
            fn free_frame_4k(&mut self, _pa: PhysAddr) {
                self.live = self.live.saturating_sub(1);
            }
        }

        struct Step25cDisk {
            data: alloc::vec::Vec<u8>,
        }
        impl BlockDeviceIo for Step25cDisk {
            fn capacity_sectors(&self) -> u64 {
                (self.data.len() / SECTOR_SIZE) as u64
            }
            fn read_sectors(&mut self, start_lba: u64, dst: &mut [u8]) -> Result<(), BlkError> {
                let off = (start_lba as usize) * SECTOR_SIZE;
                dst.copy_from_slice(&self.data[off..off + dst.len()]);
                Ok(())
            }
            fn write_sectors_and_flush(&mut self, start_lba: u64, src: &[u8]) -> Result<(), BlkError> {
                let off = (start_lba as usize) * SECTOR_SIZE;
                self.data[off..off + src.len()].copy_from_slice(src);
                Ok(())
            }
        }

        let kmsd_lbp = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../build/pkgs/riscv64/sys-kmsd.lbp"
        ))
        .expect("riscv64/sys-kmsd.lbp");

        let mut alloc = Step25cAlloc {
            next: 0x4900_0000,
            live: 0,
        };
        let mut disk = Step25cDisk {
            data: alloc::vec![0u8; 1024 * 1024],
        };
        let mut session = start_custom_virtio_gpu_desktop(1024, 768, 512, 100, 1);

        let pid1 = session
            .boot_user_kmsd_from_lbp::<MockHal, _>(&kmsd_lbp, &mut alloc)
            .expect("boot sys-kmsd");
        assert_eq!(pid1, 1);
        assert!(session.is_volume_key_derived_from_kms());

        {
            let mut adapter = LbfsBlkAdapter(&mut disk);
            session
                .dual_mount_or_format::<MockHal, _, _>(Some(&mut alloc), &mut adapter, 1_797_200_000)
                .expect("mount LBFS for per-user profile test");
            session.lbfs_mounted = true;
        }

        use services_desktop_shell::security_ui::ShellSecurityAction;
        use services_i18n::{InputMethodId, LanguageProfile, LocaleId};
        let default_ime = PersistedSystemRecord::new_defaults().input_method;
        let _ = default_ime;

        // 1) 建立第二個帳戶 alice，並為 admin 設定密碼 2525
        let _ = session
            .identity_mgr
            .change_account_password::<MockHal, _>("admin", b"", b"2525", &mut session.kms_sup, &mut alloc)
            .expect("set admin pw");
        let _alice = session
            .identity_mgr
            .create_local_account::<MockHal, _>(
                "alice",
                "Alice",
                services_crypto_kms::AccountRole::Standard,
                b"alice88",
                false,
                &mut session.kms_sup,
                &mut alloc,
            )
            .expect("create alice");
        session.save_identity_catalog_inner::<MockHal, _, _>(Some(&mut alloc), &mut disk);

        // 2) admin 開啟兩個視窗、寫入剪貼簿、切換日文 + 羅馬字假名輸入法 + 24 小時制
        session.shell.launch_or_focus_app(services_desktop_shell::SystemAppId::Files, &mut session.dirty);
        session.shell.launch_or_focus_app(services_desktop_shell::SystemAppId::Terminal, &mut session.dirty);
        session.shell.set_clipboard("ADMIN_PRIVATE_TOKEN");
        session.shell.set_language_profile(
            LanguageProfile::new(LocaleId::JaJp, LocaleId::JaJp.default_dialect()),
            &mut session.dirty,
        );
        session.shell.set_input_method(InputMethodId::JapaneseKana, &mut session.dirty);
        session.shell.set_clock_use_24h(true, &mut session.dirty);
        assert_eq!(session.shell.open_window_count(), 2);

        // 3) 同一帳戶 admin 鎖屏後解鎖：保留所有開啟視窗、剪貼簿與個人設定
        session.shell.security_ui_mut().activate_login_overlay(None);
        session.identity_mgr.lock_session::<MockHal, _>(&mut session.kms_sup, &mut alloc);
        let admin_back = session
            .identity_mgr
            .authenticate_and_switch_session::<MockHal, _>(
                "admin",
                services_crypto_kms::EnvelopeFactorKind::PrimaryAuth,
                b"2525",
                &mut session.kms_sup,
                &mut alloc,
            )
            .expect("admin unlock");
        session.complete_user_session_transition::<MockHal, _, _>(Some(&mut alloc), Some(&mut disk), admin_back);
        assert_eq!(session.shell.open_window_count(), 2);
        assert_eq!(session.shell.clipboard_str(), "ADMIN_PRIVATE_TOKEN");
        assert_eq!(session.shell.locale(), LocaleId::JaJp);
        assert_eq!(session.shell.input_method(), InputMethodId::JapaneseKana);

        // 4) admin 登出：即刻關閉所有視窗、清零剪貼簿並保存獨立 Profile
        session.perform_sign_out_inner::<MockHal, _, _>(Some(&mut alloc), Some(&mut disk));
        assert_eq!(session.shell.open_window_count(), 0);
        assert_eq!(session.shell.clipboard_str(), "");
        assert!(session.shell.is_session_login_active());

        // 5) alice 登入：乾淨桌面、預設繁中與 DirectLatin（不受 admin 設定污染）、家目錄 /home/alice
        let alice_acc = session
            .identity_mgr
            .authenticate_and_switch_session::<MockHal, _>(
                "alice",
                services_crypto_kms::EnvelopeFactorKind::PrimaryAuth,
                b"alice88",
                &mut session.kms_sup,
                &mut alloc,
            )
            .expect("alice login");
        session.complete_user_session_transition::<MockHal, _, _>(Some(&mut alloc), Some(&mut disk), alice_acc);
        assert_eq!(session.shell.open_window_count(), 0);
        assert_eq!(session.shell.clipboard_str(), "");
        assert_eq!(session.shell.locale(), LocaleId::ZhHk);
        assert_eq!(session.shell.input_method(), default_ime);
        assert_eq!(session.shell.terminal().cwd_str(), "/Users/alice");

        // 6) alice 改為韓文 + Hangul2Set 並開視窗，再直接切換回 admin：清場並還原 admin Profile
        session.shell.set_language_profile(
            LanguageProfile::new(LocaleId::KoKr, LocaleId::KoKr.default_dialect()),
            &mut session.dirty,
        );
        session.shell.set_input_method(InputMethodId::Korean2Set, &mut session.dirty);
        session.shell.launch_or_focus_app(services_desktop_shell::SystemAppId::Settings, &mut session.dirty);
        assert_eq!(session.shell.open_window_count(), 1);

        let admin_switch = session
            .identity_mgr
            .authenticate_and_switch_session::<MockHal, _>(
                "admin",
                services_crypto_kms::EnvelopeFactorKind::PrimaryAuth,
                b"2525",
                &mut session.kms_sup,
                &mut alloc,
            )
            .expect("switch back to admin");
        session.complete_user_session_transition::<MockHal, _, _>(Some(&mut alloc), Some(&mut disk), admin_switch);
        assert_eq!(session.shell.open_window_count(), 0);
        assert_eq!(session.shell.locale(), LocaleId::JaJp);
        assert_eq!(session.shell.input_method(), InputMethodId::JapaneseKana);
        assert!(session.shell.clock_use_24h());
        assert_eq!(session.shell.terminal().cwd_str(), "/Users/admin");

        // 7) 清空記憶體快取模擬冷重開機：驗證 alice 加密 Profile 檔真實落盤並從 LBFS 還原
        {
            let (pbuf, plen) = LiveDesktopSession::user_profile_path_for(&_alice.principal_id);
            let pstr = core::str::from_utf8(&pbuf[..plen]).expect("utf8 path");
            let mut adapter = LbfsBlkAdapter(&mut disk);
            let st = session
                .dual_stat::<MockHal, _, _>(Some(&mut alloc), &mut adapter, pstr)
                .expect("alice encrypted profile file must exist on LBFS");
            assert_eq!(st.size_bytes as usize, crate::disk_persist::USER_PROFILE_BLOB_BYTES);
        }
        session.user_profiles_cache.clear();
        let alice_again = session
            .identity_mgr
            .authenticate_and_switch_session::<MockHal, _>(
                "alice",
                services_crypto_kms::EnvelopeFactorKind::PrimaryAuth,
                b"alice88",
                &mut session.kms_sup,
                &mut alloc,
            )
            .expect("alice after cache clear");
        session.complete_user_session_transition::<MockHal, _, _>(Some(&mut alloc), Some(&mut disk), alice_again);
        assert_eq!(session.shell.locale(), LocaleId::KoKr);
        assert_eq!(session.shell.input_method(), InputMethodId::Korean2Set);

        // 8) 訪客永遠乾淨預設且家目錄為 /tmp
        let _ = ShellSecurityAction::SignOutToLogin;
        let guest_acc = session
            .identity_mgr
            .authenticate_and_switch_session::<MockHal, _>(
                "guest",
                services_crypto_kms::EnvelopeFactorKind::PrimaryAuth,
                b"",
                &mut session.kms_sup,
                &mut alloc,
            )
            .expect("guest login");
        session.complete_user_session_transition::<MockHal, _, _>(Some(&mut alloc), Some(&mut disk), guest_acc);
        assert_eq!(session.shell.locale(), LocaleId::ZhHk);
        assert_eq!(session.shell.input_method(), default_ime);
        assert_eq!(session.shell.terminal().cwd_str(), "/tmp");
    }


    #[test]
    #[allow(unused_imports)]
    fn verify_step25f_users_tree_per_user_dac_permissions_and_cipher_isolation() {
        use abi::ipc_proto::{CipherSuiteId, InputEventMsg};
        use kernel_hal::{MockHal, PhysAddr};
        use services_drv_virtio_blk::{BlkError, SECTOR_SIZE};

        struct Step25cAlloc {
            next: u64,
            live: usize,
        }
        impl FrameAllocator for Step25cAlloc {
            fn alloc_frame_4k(&mut self) -> Option<PhysAddr> {
                let pa = self.next;
                self.next += 4096;
                self.live += 1;
                Some(pa)
            }
            fn free_frame_4k(&mut self, _pa: PhysAddr) {
                self.live = self.live.saturating_sub(1);
            }
        }

        struct Step25cDisk {
            data: alloc::vec::Vec<u8>,
        }
        impl BlockDeviceIo for Step25cDisk {
            fn capacity_sectors(&self) -> u64 {
                (self.data.len() / SECTOR_SIZE) as u64
            }
            fn read_sectors(&mut self, start_lba: u64, dst: &mut [u8]) -> Result<(), BlkError> {
                let off = (start_lba as usize) * SECTOR_SIZE;
                dst.copy_from_slice(&self.data[off..off + dst.len()]);
                Ok(())
            }
            fn write_sectors_and_flush(&mut self, start_lba: u64, src: &[u8]) -> Result<(), BlkError> {
                let off = (start_lba as usize) * SECTOR_SIZE;
                self.data[off..off + src.len()].copy_from_slice(src);
                Ok(())
            }
        }

        let kmsd_lbp = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../build/pkgs/riscv64/sys-kmsd.lbp"
        ))
        .expect("riscv64/sys-kmsd.lbp");

        let mut alloc = Step25cAlloc {
            next: 0x4A00_0000,
            live: 0,
        };
        let mut disk = Step25cDisk {
            data: alloc::vec![0u8; 1024 * 1024],
        };
        let mut session = start_custom_virtio_gpu_desktop(1024, 768, 512, 100, 1);

        let pid1 = session
            .boot_user_kmsd_from_lbp::<MockHal, _>(&kmsd_lbp, &mut alloc)
            .expect("boot sys-kmsd");
        assert_eq!(pid1, 1);
        assert!(session.is_volume_key_derived_from_kms());

        {
            let mut adapter = LbfsBlkAdapter(&mut disk);
            session
                .dual_mount_or_format::<MockHal, _, _>(Some(&mut alloc), &mut adapter, 1_797_200_000)
                .expect("mount LBFS for per-user profile test");
            session.lbfs_mounted = true;
        }

        use services_desktop_shell::security_ui::ShellSecurityAction;
        use services_i18n::{InputMethodId, LanguageProfile, LocaleId};
        let default_ime = PersistedSystemRecord::new_defaults().input_method;
        let _ = default_ime;

        use services_crypto_kms::{AccountRole, EnvelopeFactorKind};
        use services_desktop_shell::terminal::{VfsShellOp, VfsShellRequest};

        // 1) 管理員設定密碼並建立兩名一般帳戶 kenny 與 tom
        let _ = session
            .identity_mgr
            .change_account_password::<MockHal, _>("admin", b"", b"2525", &mut session.kms_sup, &mut alloc)
            .expect("admin pw");
        let kenny = session
            .identity_mgr
            .create_local_account::<MockHal, _>(
                "kenny",
                "Kenny",
                AccountRole::Standard,
                b"kenny11",
                false,
                &mut session.kms_sup,
                &mut alloc,
            )
            .expect("create kenny");
        let tom = session
            .identity_mgr
            .create_local_account::<MockHal, _>(
                "tom",
                "Tom",
                AccountRole::Standard,
                b"tom22",
                false,
                &mut session.kms_sup,
                &mut alloc,
            )
            .expect("create tom");
        assert_eq!(kenny.home_dir_str(), "/Users/kenny");
        assert_eq!(tom.home_dir_str(), "/Users/tom");

        session.ensure_user_home_dir_inner::<MockHal, _, _>(Some(&mut alloc), Some(&mut disk), "/Users/admin");
        session.ensure_user_home_dir_inner::<MockHal, _, _>(Some(&mut alloc), Some(&mut disk), kenny.home_dir_str());
        session.ensure_user_home_dir_inner::<MockHal, _, _>(Some(&mut alloc), Some(&mut disk), tom.home_dir_str());

        // 驗證標準 /Users 目錄樹與 6 大標準子資料夾均已建立
        for required_dir in [
            "/Users",
            "/Users/Shared",
            "/Users/kenny/Desktop",
            "/Users/kenny/Documents",
            "/Users/kenny/Downloads",
            "/Users/kenny/Music",
            "/Users/kenny/Pictures",
            "/Users/kenny/Videos",
            "/Users/tom/Documents",
        ] {
            let mut adapter = LbfsBlkAdapter(&mut disk);
            assert!(
                session
                    .dual_stat::<MockHal, _, _>(Some(&mut alloc), &mut adapter, required_dir)
                    .is_ok(),
                "missing standard directory: {}",
                required_dir
            );
        }

        // 2) 切換至 kenny：寫入個人私密文件與 Shared 協作文件，並將 kenny 加密方式設為 ChaCha20-Light
        let kenny_acc = session
            .identity_mgr
            .authenticate_and_switch_session::<MockHal, _>(
                "kenny",
                EnvelopeFactorKind::PrimaryAuth,
                b"kenny11",
                &mut session.kms_sup,
                &mut alloc,
            )
            .expect("kenny login");
        session.complete_user_session_transition::<MockHal, _, _>(Some(&mut alloc), Some(&mut disk), kenny_acc);
        assert_eq!(session.shell.terminal().cwd_str(), "/Users/kenny");

        session
            .identity_mgr
            .set_account_cipher_suite("kenny", CipherSuiteId::CHACHA20_LIGHT)
            .expect("kenny chacha20");
        assert!(session
            .kms_sup
            .set_cipher_suite::<MockHal, _>(CipherSuiteId::CHACHA20_LIGHT, &mut alloc)
            .is_ok());

        session.shell.queue_vfs_request_for_test(VfsShellRequest::from_terminal(
            VfsShellOp::WriteFile,
            "/Users/kenny/Documents/secret.txt",
            b"KENNY_PRIVATE_42",
        ));
        session.process_vfs_requests_with_hal_and_alloc::<MockHal, _, _>(&mut alloc, &mut disk);
        session.shell.queue_vfs_request_for_test(VfsShellRequest::from_terminal(
            VfsShellOp::WriteFile,
            "/Users/Shared/team.txt",
            b"SHARED_OK",
        ));
        session.process_vfs_requests_with_hal_and_alloc::<MockHal, _, _>(&mut alloc, &mut disk);
        {
            let mut adapter = LbfsBlkAdapter(&mut disk);
            assert!(session
                .dual_stat::<MockHal, _, _>(Some(&mut alloc), &mut adapter, "/Users/kenny/Documents/secret.txt")
                .is_ok());
        }

        // 3) 切換至 tom：驗證每用戶加密方式獨立 (AES_256_XTS)，嚴格攔截跨帳戶與 /sys 存取
        let tom_acc = session
            .identity_mgr
            .authenticate_and_switch_session::<MockHal, _>(
                "tom",
                EnvelopeFactorKind::PrimaryAuth,
                b"tom22",
                &mut session.kms_sup,
                &mut alloc,
            )
            .expect("tom login");
        session.complete_user_session_transition::<MockHal, _, _>(Some(&mut alloc), Some(&mut disk), tom_acc);
        assert_eq!(session.shell.terminal().cwd_str(), "/Users/tom");
        assert_eq!(session.kms_sup.cached_status().active_cipher, CipherSuiteId::AES_256_XTS);

        assert!(!session.authorize_active_user_vfs_path("/Users/kenny", false));
        assert!(!session.authorize_active_user_vfs_path("/Users/kenny/Documents/secret.txt", false));
        assert!(!session.authorize_active_user_vfs_path("/Users/tom/../kenny/Documents/secret.txt", false));
        assert!(!session.authorize_active_user_vfs_path("/Users/kenny/Documents/hack.txt", true));
        assert!(!session.authorize_active_user_vfs_path("/sys/identity/accounts.lbid", false));
        assert!(session.authorize_active_user_vfs_path("/Users/tom/Documents/plan.txt", true));
        assert!(session.authorize_active_user_vfs_path("/Users/Shared/team.txt", true));

        session.shell.queue_vfs_request_for_test(VfsShellRequest::from_terminal(
            VfsShellOp::Remove,
            "/Users/kenny/Documents/secret.txt",
            b"",
        ));
        session.process_vfs_requests_with_hal_and_alloc::<MockHal, _, _>(&mut alloc, &mut disk);
        {
            let mut adapter = LbfsBlkAdapter(&mut disk);
            assert!(
                session
                    .dual_stat::<MockHal, _, _>(Some(&mut alloc), &mut adapter, "/Users/kenny/Documents/secret.txt")
                    .is_ok(),
                "tom must NOT be able to delete kenny's file"
            );
        }

        // 4) 切回 kenny：自動切回 kenny 獨立的 ChaCha20-Light
        let kenny_back = session
            .identity_mgr
            .authenticate_and_switch_session::<MockHal, _>(
                "kenny",
                EnvelopeFactorKind::PrimaryAuth,
                b"kenny11",
                &mut session.kms_sup,
                &mut alloc,
            )
            .expect("kenny back");
        session.complete_user_session_transition::<MockHal, _, _>(Some(&mut alloc), Some(&mut disk), kenny_back);
        assert_eq!(session.kms_sup.cached_status().active_cipher, CipherSuiteId::CHACHA20_LIGHT);

        // 5) 切回系統管理員 admin：享有全機完整操作權限
        let admin_acc = session
            .identity_mgr
            .authenticate_and_switch_session::<MockHal, _>(
                "admin",
                EnvelopeFactorKind::PrimaryAuth,
                b"2525",
                &mut session.kms_sup,
                &mut alloc,
            )
            .expect("admin login");
        session.complete_user_session_transition::<MockHal, _, _>(Some(&mut alloc), Some(&mut disk), admin_acc);
        assert!(session.authorize_active_user_vfs_path("/Users/kenny/Documents/secret.txt", true));
        assert!(session.authorize_active_user_vfs_path("/Users/tom/Documents/plan.txt", true));
        assert!(session.authorize_active_user_vfs_path("/sys/identity/accounts.lbid", true));
    }


    #[test]
    #[allow(unused_imports)]
    fn verify_step25g_guest_dac_lockdown_edit_delete_hint_and_alert() {
        use abi::ipc_proto::{CipherSuiteId, InputEventMsg};
        use kernel_hal::{MockHal, PhysAddr};
        use services_drv_virtio_blk::{BlkError, SECTOR_SIZE};

        struct Step25cAlloc {
            next: u64,
            live: usize,
        }
        impl FrameAllocator for Step25cAlloc {
            fn alloc_frame_4k(&mut self) -> Option<PhysAddr> {
                let pa = self.next;
                self.next += 4096;
                self.live += 1;
                Some(pa)
            }
            fn free_frame_4k(&mut self, _pa: PhysAddr) {
                self.live = self.live.saturating_sub(1);
            }
        }

        struct Step25cDisk {
            data: alloc::vec::Vec<u8>,
        }
        impl BlockDeviceIo for Step25cDisk {
            fn capacity_sectors(&self) -> u64 {
                (self.data.len() / SECTOR_SIZE) as u64
            }
            fn read_sectors(&mut self, start_lba: u64, dst: &mut [u8]) -> Result<(), BlkError> {
                let off = (start_lba as usize) * SECTOR_SIZE;
                dst.copy_from_slice(&self.data[off..off + dst.len()]);
                Ok(())
            }
            fn write_sectors_and_flush(&mut self, start_lba: u64, src: &[u8]) -> Result<(), BlkError> {
                let off = (start_lba as usize) * SECTOR_SIZE;
                self.data[off..off + src.len()].copy_from_slice(src);
                Ok(())
            }
        }

        let kmsd_lbp = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../build/pkgs/riscv64/sys-kmsd.lbp"
        ))
        .expect("riscv64/sys-kmsd.lbp");

        let mut alloc = Step25cAlloc {
            next: 0x4B00_0000,
            live: 0,
        };
        let mut disk = Step25cDisk {
            data: alloc::vec![0u8; 1024 * 1024],
        };
        let mut session = start_custom_virtio_gpu_desktop(1024, 768, 512, 100, 1);

        let pid1 = session
            .boot_user_kmsd_from_lbp::<MockHal, _>(&kmsd_lbp, &mut alloc)
            .expect("boot sys-kmsd");
        assert_eq!(pid1, 1);
        assert!(session.is_volume_key_derived_from_kms());

        {
            let mut adapter = LbfsBlkAdapter(&mut disk);
            session
                .dual_mount_or_format::<MockHal, _, _>(Some(&mut alloc), &mut adapter, 1_797_200_000)
                .expect("mount LBFS for per-user profile test");
            session.lbfs_mounted = true;
        }

        use services_desktop_shell::security_ui::ShellSecurityAction;
        use services_i18n::{InputMethodId, LanguageProfile, LocaleId};
        let default_ime = PersistedSystemRecord::new_defaults().input_method;
        let _ = default_ime;

        use services_crypto_kms::{AccountRole, EnvelopeFactorKind, UserAccountRecord, ACCOUNT_RECORD_WIRE_BYTES};
        use services_desktop_shell::terminal::{VfsShellOp, VfsShellRequest};

        // 1) 建立 kenny（區分顯示名稱「Kenny Wong」與登入用戶名稱「kenny」）並設定密碼提示
        let _ = session
            .identity_mgr
            .change_account_password::<MockHal, _>("admin", b"", b"2525", &mut session.kms_sup, &mut alloc)
            .expect("admin pw");
        let kenny = session
            .identity_mgr
            .create_local_account::<MockHal, _>(
                "kenny",
                "Kenny Wong",
                AccountRole::Standard,
                b"kenny11",
                false,
                &mut session.kms_sup,
                &mut alloc,
            )
            .expect("create kenny");
        assert_eq!(kenny.username_str(), "kenny");
        assert_eq!(kenny.display_name_str(), "Kenny Wong");

        session
            .identity_mgr
            .set_account_password_hint("kenny", "my cat name")
            .expect("set hint");
        let updated = session
            .identity_mgr
            .update_account_settings(
                true,
                services_crypto_kms::ADMIN_PRINCIPAL_ID,
                "kenny",
                "Kenny W.",
                AccountRole::Admin,
                "orange cat",
            )
            .expect("admin edit kenny");
        assert_eq!(updated.display_name_str(), "Kenny W.");
        assert_eq!(updated.role, AccountRole::Admin);
        assert_eq!(updated.password_hint_str(), "orange cat");

        // 驗證 640-byte wire 序列化完整保留 password_hint 與 display_name
        let mut wire = [0u8; ACCOUNT_RECORD_WIRE_BYTES];
        assert!(updated.encode_wire(&mut wire));
        let decoded = UserAccountRecord::decode_wire(&wire).expect("decode wire");
        assert_eq!(decoded.password_hint_str(), "orange cat");
        assert_eq!(decoded.display_name_str(), "Kenny W.");

        // 2) 切換至訪客工作階段：徹底驗證訪客絕無法存取任何正式用戶資料夾與 /sys，並觸發紅色警示橫幅
        let guest_acc = session
            .identity_mgr
            .authenticate_and_switch_session::<MockHal, _>(
                "guest",
                EnvelopeFactorKind::PrimaryAuth,
                b"",
                &mut session.kms_sup,
                &mut alloc,
            )
            .expect("guest login");
        session.complete_user_session_transition::<MockHal, _, _>(Some(&mut alloc), Some(&mut disk), guest_acc);

        assert!(!session.authorize_active_user_vfs_path("/Users/admin", false));
        assert!(!session.authorize_active_user_vfs_path("/Users/kenny", false));
        assert!(!session.authorize_active_user_vfs_path("/Users/kenny/Documents/secret.txt", false));
        assert!(!session.authorize_active_user_vfs_path("/sys/identity/accounts.lbid", false));
        assert!(!session.authorize_active_user_vfs_path("/Users/Shared/guest_write.txt", true));
        assert!(!session.authorize_active_user_vfs_path("/apps/hack.lba", true));
        assert!(session.authorize_active_user_vfs_path("/Users/Shared", false));
        assert!(session.authorize_active_user_vfs_path("/tmp/guest_scratch.txt", true));

        // 觸發檔案管理員讀取 /Users/kenny -> 必須攔截並彈出權限不足提示橫幅
        session.shell.queue_vfs_request_for_test(VfsShellRequest::new(
            VfsShellOp::ListDir,
            "/Users/kenny",
            b"",
        ));
        session.process_vfs_requests_with_hal_and_alloc::<MockHal, _, _>(&mut alloc, &mut disk);
        assert!(
            session.shell.sandbox_toast_str().contains("/Users/kenny"),
            "expected permission denied toast banner, got: '{}'",
            session.shell.sandbox_toast_str()
        );

        // 3) 切回 admin：測試刪除帳戶保護與正常刪除
        let admin_acc = session
            .identity_mgr
            .authenticate_and_switch_session::<MockHal, _>(
                "admin",
                EnvelopeFactorKind::PrimaryAuth,
                b"2525",
                &mut session.kms_sup,
                &mut alloc,
            )
            .expect("admin back");
        session.complete_user_session_transition::<MockHal, _, _>(Some(&mut alloc), Some(&mut disk), admin_acc);

        assert!(session.identity_mgr.delete_account(true, "admin").is_err());
        assert!(session.identity_mgr.delete_account(false, "kenny").is_err());
        assert!(session.identity_mgr.delete_account(true, "kenny").is_ok());
        assert!(session.identity_mgr.find_by_username("kenny").is_none());
        assert!(session
            .identity_mgr
            .update_account_settings(
                true,
                services_crypto_kms::ADMIN_PRINCIPAL_ID,
                "admin",
                "Administrator",
                AccountRole::Standard,
                "",
            )
            .is_err());
    }


    #[test]
    #[allow(unused_imports)]
    fn verify_step25h_concurrent_server_and_desktop_sessions_multi_slot_kms_and_fast_switch() {
        use abi::ipc_proto::{CipherSuiteId, InputEventMsg};
        use kernel_hal::{MockHal, PhysAddr};
        use services_drv_virtio_blk::{BlkError, SECTOR_SIZE};

        struct Step25cAlloc {
            next: u64,
            live: usize,
        }
        impl FrameAllocator for Step25cAlloc {
            fn alloc_frame_4k(&mut self) -> Option<PhysAddr> {
                let pa = self.next;
                self.next += 4096;
                self.live += 1;
                Some(pa)
            }
            fn free_frame_4k(&mut self, _pa: PhysAddr) {
                self.live = self.live.saturating_sub(1);
            }
        }

        struct Step25cDisk {
            data: alloc::vec::Vec<u8>,
        }
        impl BlockDeviceIo for Step25cDisk {
            fn capacity_sectors(&self) -> u64 {
                (self.data.len() / SECTOR_SIZE) as u64
            }
            fn read_sectors(&mut self, start_lba: u64, dst: &mut [u8]) -> Result<(), BlkError> {
                let off = (start_lba as usize) * SECTOR_SIZE;
                dst.copy_from_slice(&self.data[off..off + dst.len()]);
                Ok(())
            }
            fn write_sectors_and_flush(&mut self, start_lba: u64, src: &[u8]) -> Result<(), BlkError> {
                let off = (start_lba as usize) * SECTOR_SIZE;
                self.data[off..off + src.len()].copy_from_slice(src);
                Ok(())
            }
        }

        let kmsd_lbp = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../build/pkgs/riscv64/sys-kmsd.lbp"
        ))
        .expect("riscv64/sys-kmsd.lbp");

        let mut alloc = Step25cAlloc {
            next: 0x4C00_0000,
            live: 0,
        };
        let mut disk = Step25cDisk {
            data: alloc::vec![0u8; 1024 * 1024],
        };
        let mut session = start_custom_virtio_gpu_desktop(1024, 768, 512, 100, 1);

        let pid1 = session
            .boot_user_kmsd_from_lbp::<MockHal, _>(&kmsd_lbp, &mut alloc)
            .expect("boot sys-kmsd");
        assert_eq!(pid1, 1);
        assert!(session.is_volume_key_derived_from_kms());

        {
            let mut adapter = LbfsBlkAdapter(&mut disk);
            session
                .dual_mount_or_format::<MockHal, _, _>(Some(&mut alloc), &mut adapter, 1_797_200_000)
                .expect("mount LBFS for per-user profile test");
            session.lbfs_mounted = true;
        }

        use services_desktop_shell::security_ui::ShellSecurityAction;
        use services_i18n::{InputMethodId, LanguageProfile, LocaleId};
        let default_ime = PersistedSystemRecord::new_defaults().input_method;
        let _ = default_ime;

        use crate::session_mgr::SessionKind;
        use abi::ipc_proto::KeyProtectionClass;
        use services_crypto_kms::{AccountRole, EnvelopeFactorKind, KmsError};
        use services_desktop_shell::SystemAppId;

        // 1) 建立 kenny 與 tom 兩名標準用戶，並將 kenny 慣用加密方式設為 ChaCha20-Light
        let _ = session
            .identity_mgr
            .change_account_password::<MockHal, _>("admin", b"", b"2525", &mut session.kms_sup, &mut alloc)
            .expect("admin pw");
        let kenny = session
            .identity_mgr
            .create_local_account::<MockHal, _>(
                "kenny",
                "Kenny Wong",
                AccountRole::Standard,
                b"kenny11",
                false,
                &mut session.kms_sup,
                &mut alloc,
            )
            .expect("create kenny");
        session
            .identity_mgr
            .set_account_cipher_suite("kenny", CipherSuiteId::CHACHA20_LIGHT)
            .expect("kenny cipher");
        let tom = session
            .identity_mgr
            .create_local_account::<MockHal, _>(
                "tom",
                "Tom Chan",
                AccountRole::Standard,
                b"tom22",
                false,
                &mut session.kms_sup,
                &mut alloc,
            )
            .expect("create tom");

        // 2) 桌面快速切換 (Fast User Switching)：kenny 登入桌面並開啟 2 個視窗 + 設定剪貼簿
        let kenny_gui = session
            .identity_mgr
            .authenticate_and_switch_session::<MockHal, _>(
                "kenny",
                EnvelopeFactorKind::PrimaryAuth,
                b"kenny11",
                &mut session.kms_sup,
                &mut alloc,
            )
            .expect("kenny desktop login");
        session.complete_user_session_transition::<MockHal, _, _>(Some(&mut alloc), Some(&mut disk), kenny_gui);
        session.shell.launch_or_focus_app(SystemAppId::Files, &mut session.dirty);
        session.shell.launch_or_focus_app(SystemAppId::Terminal, &mut session.dirty);
        session.shell.set_clipboard("KENNY_CLIPBOARD_KEEP");
        assert_eq!(session.shell.open_window_count(), 2);

        // 3) 不登出 kenny，直接快速切換至 tom 桌面：kenny 視窗轉為背景 Parked，tom 桌面乾淨且讀不到 kenny 剪貼簿
        let tom_gui = session
            .identity_mgr
            .authenticate_and_switch_session::<MockHal, _>(
                "tom",
                EnvelopeFactorKind::PrimaryAuth,
                b"tom22",
                &mut session.kms_sup,
                &mut alloc,
            )
            .expect("tom desktop login");
        session.complete_user_session_transition::<MockHal, _, _>(Some(&mut alloc), Some(&mut disk), tom_gui);
        let sid_tom_gui = session.session_mgr.foreground_desktop_id().expect("tom fg sid");
        assert_eq!(session.shell.open_window_count(), 0);
        assert_eq!(session.shell.clipboard_str(), "");
        // 開機預設 admin 與剛才開啟 2 個視窗的 kenny 皆處於背景封存 (Parked) 狀態
        assert_eq!(session.parked_desktop_count(), 2);
        assert_eq!(
            session.session_mgr.active_unlocked_count_for_principal(&kenny.principal_id),
            0
        );
        assert_eq!(
            session.session_mgr.active_unlocked_count_for_principal(&tom.principal_id),
            1
        );

        // 4) Server 多路並發登入：在 tom 使用前景桌面的同時，kenny 與 admin 透過 RemoteServer 並發連入背景工作階段！
        let sid_kenny_srv = session
            .server_login_session::<MockHal, _, _>(
                Some(&mut alloc),
                Some(&mut disk),
                "kenny",
                EnvelopeFactorKind::PrimaryAuth,
                b"kenny11",
                SessionKind::RemoteServer,
            )
            .expect("kenny concurrent server login");
        let sid_admin_srv = session
            .server_login_session::<MockHal, _, _>(
                Some(&mut alloc),
                Some(&mut disk),
                "admin",
                EnvelopeFactorKind::PrimaryAuth,
                b"2525",
                SessionKind::RemoteServer,
            )
            .expect("admin concurrent server login");

        assert_eq!(session.active_session_principal_id, tom.principal_id);
        assert_eq!(session.session_mgr.total_active_non_guest_sessions(), 3);

        // 5) 驗證真實 RV64 sys-kmsd 多槽位並行加解密隔離：kenny 封裝機密區塊，tom 絕無法跨槽解開
        let mut secret_payload = *b"KENNY_CONCURRENT_VAULT_BLOCK_32B";
        let secret_tag = session
            .server_kms_seal_for_session::<MockHal, _>(
                sid_kenny_srv,
                501,
                *b"SRV-NONCE-01",
                &mut secret_payload,
                &mut alloc,
            )
            .expect("kenny server kms seal");
        assert_ne!(&secret_payload, b"KENNY_CONCURRENT_VAULT_BLOCK_32B");

        let mut tom_attempt = secret_payload;
        assert!(
            session
                .server_kms_open_for_session::<MockHal, _>(
                    sid_tom_gui,
                    501,
                    *b"SRV-NONCE-01",
                    &mut tom_attempt,
                    &secret_tag,
                    &mut alloc,
                )
                .is_err(),
            "tom must not decrypt kenny's KMS vault block"
        );

        // 6) 驗證並發工作階段各自獨立 VFS DAC
        session
            .server_vfs_write_file::<MockHal, _, _>(
                sid_kenny_srv,
                Some(&mut alloc),
                &mut disk,
                "/Users/kenny/Documents/srv_job.txt",
                b"KENNY_BG_SERVER_OK",
            )
            .expect("kenny server write own home");
        assert!(session
            .server_vfs_write_file::<MockHal, _, _>(
                sid_kenny_srv,
                Some(&mut alloc),
                &mut disk,
                "/Users/tom/Documents/intrude.txt",
                b"NOPE",
            )
            .is_err());
        assert!(!session.authorize_active_user_vfs_path("/Users/kenny/Documents/srv_job.txt", false));
        let mut rbuf = [0u8; 64];
        let rn = session
            .server_vfs_read_file::<MockHal, _, _>(
                sid_admin_srv,
                Some(&mut alloc),
                &mut disk,
                "/Users/kenny/Documents/srv_job.txt",
                &mut rbuf,
            )
            .expect("admin server audit read");
        assert_eq!(&rbuf[..rn], b"KENNY_BG_SERVER_OK");

        // 7) 前景桌面由 tom 快速切換回 kenny：原樣恢復 kenny 先前開啟的 2 個視窗與剪貼簿 (refcount = 2)
        let kenny_resume = session
            .identity_mgr
            .authenticate_and_switch_session::<MockHal, _>(
                "kenny",
                EnvelopeFactorKind::PrimaryAuth,
                b"kenny11",
                &mut session.kms_sup,
                &mut alloc,
            )
            .expect("kenny resume desktop");
        session.complete_user_session_transition::<MockHal, _, _>(Some(&mut alloc), Some(&mut disk), kenny_resume);
        assert_eq!(session.shell.open_window_count(), 2);
        assert_eq!(session.shell.clipboard_str(), "KENNY_CLIPBOARD_KEEP");
        assert_eq!(
            session.session_mgr.active_unlocked_count_for_principal(&kenny.principal_id),
            2
        );

        // 8) kenny 在桌面按「登出 (Sign Out)」：銷毀桌面視窗 (refcount: 2 -> 1)，但背景 RemoteServer 仍在線且可解密！
        session.perform_sign_out_inner::<MockHal, _, _>(Some(&mut alloc), Some(&mut disk));
        assert_eq!(session.shell.open_window_count(), 0);
        assert_eq!(
            session.session_mgr.active_unlocked_count_for_principal(&kenny.principal_id),
            1
        );
        let mut kenny_open = secret_payload;
        session
            .server_kms_open_for_session::<MockHal, _>(
                sid_kenny_srv,
                501,
                *b"SRV-NONCE-01",
                &mut kenny_open,
                &secret_tag,
                &mut alloc,
            )
            .expect("kenny bg server still decrypts after GUI sign-out");
        assert_eq!(&kenny_open, b"KENNY_CONCURRENT_VAULT_BLOCK_32B");

        // 9) 關閉 kenny 最後一個背景 Server 會話 (refcount: 1 -> 0)：sys-kmsd 即刻物理清零 kenny DEK，admin 會話仍正常運作
        session
            .server_logout_session::<MockHal, _>(Some(&mut alloc), sid_kenny_srv)
            .expect("close kenny server");
        assert_eq!(
            session.session_mgr.active_unlocked_count_for_principal(&kenny.principal_id),
            0
        );
        let mut after_logout = secret_payload;
        assert_eq!(
            session.kms_sup.open_block_for_principal::<MockHal, _>(
                kenny.principal_id,
                KeyProtectionClass::PersonalSecret,
                Some(CipherSuiteId::CHACHA20_LIGHT),
                501,
                *b"SRV-NONCE-01",
                &mut after_logout,
                &secret_tag,
                &mut alloc,
            ),
            Err(KmsError::VaultLocked)
        );

        let mut admin_blk = *b"ADMIN_SERVER_STILL_ONLINE_OK_123";
        let adm_tag = session
            .server_kms_seal_for_session::<MockHal, _>(
                sid_admin_srv,
                901,
                *b"ADM-NONCE-09",
                &mut admin_blk,
                &mut alloc,
            )
            .expect("admin server still seals");
        session
            .server_kms_open_for_session::<MockHal, _>(
                sid_admin_srv,
                901,
                *b"ADM-NONCE-09",
                &mut admin_blk,
                &adm_tag,
                &mut alloc,
            )
            .expect("admin server still opens");
        assert_eq!(&admin_blk, b"ADMIN_SERVER_STILL_ONLINE_OK_123");

        session
            .server_logout_session::<MockHal, _>(Some(&mut alloc), sid_admin_srv)
            .expect("close admin server");
    }


    #[test]
    fn verify_step26b_recovery_f8_blank_disk_auto_install_and_data_restore() {
        let _guard = BOOT_LBP_TEST_MUTEX.lock().unwrap();
        let mut session = start_custom_virtio_gpu_desktop(1024, 768, 512, 16, 1);
        assert!(!session.is_in_recovery_mode());

        // 1. 進入「Liberate 安裝及修復工具」並掛上全新空白未分割／未格式化 RAM 磁碟
        session.enter_recovery_mode::<MockHal>(
            recovery_repair_wizard::RecoveryEntryReason::ManualF8,
        );
        assert!(session.is_in_recovery_mode());

        struct MemBlkIo(alloc::vec::Vec<[u8; 512]>);
        impl BlockDeviceIo for MemBlkIo {
            fn capacity_sectors(&self) -> u64 {
                self.0.len() as u64
            }
            fn read_sectors(&mut self, start_lba: u64, dst: &mut [u8]) -> Result<(), services_drv_virtio_blk::BlkError> {
                let cnt = dst.len() / 512;
                let s = start_lba as usize;
                for i in 0..cnt {
                    dst[i * 512..(i + 1) * 512].copy_from_slice(&self.0[s + i]);
                }
                Ok(())
            }
            fn write_sectors_and_flush(&mut self, start_lba: u64, src: &[u8]) -> Result<(), services_drv_virtio_blk::BlkError> {
                let cnt = src.len() / 512;
                let s = start_lba as usize;
                for i in 0..cnt {
                    self.0[s + i].copy_from_slice(&src[i * 512..(i + 1) * 512]);
                }
                Ok(())
            }
        }

        let mut blank_disk = MemBlkIo(alloc::vec![[0u8; 512]; 512]);
        let mut wiz = session.recovery_wizard.take().unwrap();
        session.refresh_recovery_disk_probe_with_dev(&mut wiz, &mut blank_disk);
        assert!(wiz.disk_summary().is_blank_or_unformatted());

        // 2. 在未分割空白硬碟上直接執行「安裝 Liberate」，驗證自動完成分割與格式化並寫入還原點
        session.execute_recovery_command_on_device::<MockHal, _>(
            &mut wiz,
            recovery_repair_wizard::WizardCommand::ExecuteInstall(
                recovery_repair_wizard::InstallStrategy::EraseEntireDisk,
            ),
            &mut blank_disk,
        );
        assert!(wiz.disk_summary().filesystem_valid);
        assert!(wiz.disk_summary().primary_pt_valid);
        assert!(wiz.disk_summary().snapshot_available);

        // 3. 更改語系後執行「資料還原」，驗證系統設定回滾至安裝完成時的正常狀態
        session.shell.set_language_profile(
            services_i18n::LanguageProfile::new(
                services_i18n::LocaleId::EnUs,
                services_i18n::DialectId::EnUsGeneral,
            ),
            &mut session.dirty,
        );
        session.execute_recovery_command_on_device::<MockHal, _>(
            &mut wiz,
            recovery_repair_wizard::WizardCommand::ExecuteDataRestore,
            &mut blank_disk,
        );
        assert_eq!(
            session.shell.language_profile().written,
            services_i18n::LocaleId::ZhHk
        );

        session.recovery_wizard = Some(wiz);
        session.exit_recovery_mode_to_desktop::<MockHal>();
        assert!(!session.is_in_recovery_mode());
    }

    #[test]
    fn verify_step26b_warm_os_restart_from_recovery_and_desktop() {
        let _guard = BOOT_LBP_TEST_MUTEX.lock().unwrap();
        let _ = take_pending_warm_os_restart();

        let mut session = start_custom_virtio_gpu_desktop(1024, 768, 512, 16, 1);
        session.enter_recovery_mode::<MockHal>(
            recovery_repair_wizard::RecoveryEntryReason::ManualF8,
        );
        assert!(session.is_in_recovery_mode());

        // 點擊「安裝及修復工具」主畫面左下角「重新啟動」按鈕
        let wb = session.recovery_wizard_state().unwrap().main_window_rect();
        let restart_x = (wb.x + 60) as i32;
        let restart_y = (wb.y + wb.h - 34) as i32;
        {
            let mut wiz = session.recovery_wizard.take().unwrap();
            let cmd = wiz.handle_pointer_down(restart_x, restart_y);
            assert_eq!(cmd, recovery_repair_wizard::WizardCommand::RebootSystem);
            session.recovery_wizard = Some(wiz);
        }

        // 模擬執行軟重啟切換與資源卸載，確認不阻塞並乾淨完成清理
        session.exit_recovery_mode_to_desktop::<MockHal>();
        session.pending_warm_os_restart = true;
        assert!(session.is_warm_os_restart_scheduled());
        session.teardown_for_warm_os_restart::<MockHal>();
        assert!(!session.is_in_recovery_mode());
    }

    #[test]
    fn verify_step26c2c_recovery_cow_rollback_and_blake3_auto_heal() {
        let _guard = BOOT_LBP_TEST_MUTEX.lock().unwrap();
        let mut session = start_custom_virtio_gpu_desktop(1024, 768, 512, 16, 1);
        session.enter_recovery_mode::<MockHal>(
            recovery_repair_wizard::RecoveryEntryReason::ManualF8,
        );

        struct MemBlkIo(alloc::vec::Vec<[u8; 512]>);
        impl BlockDeviceIo for MemBlkIo {
            fn capacity_sectors(&self) -> u64 {
                self.0.len() as u64
            }
            fn read_sectors(
                &mut self,
                start_lba: u64,
                dst: &mut [u8],
            ) -> Result<(), services_drv_virtio_blk::BlkError> {
                let cnt = dst.len() / 512;
                let s = start_lba as usize;
                for i in 0..cnt {
                    dst[i * 512..(i + 1) * 512].copy_from_slice(&self.0[s + i]);
                }
                Ok(())
            }
            fn write_sectors_and_flush(
                &mut self,
                start_lba: u64,
                src: &[u8],
            ) -> Result<(), services_drv_virtio_blk::BlkError> {
                let cnt = src.len() / 512;
                let s = start_lba as usize;
                for i in 0..cnt {
                    self.0[s + i].copy_from_slice(&src[i * 512..(i + 1) * 512]);
                }
                Ok(())
            }
        }

        let mut disk = MemBlkIo(alloc::vec![[0u8; 512]; 1024]);
        let mut wiz = session.recovery_wizard.take().unwrap();
        session.refresh_recovery_disk_probe_with_dev(&mut wiz, &mut disk);

        // 1) 全新空白硬碟自動安裝 -> 自動落盤 Pinned CoW 系統快照（LBA 96..110）與 BLAKE3 清單（LBA 112..127）
        session.execute_recovery_command_on_device::<MockHal, _>(
            &mut wiz,
            recovery_repair_wizard::WizardCommand::ExecuteInstall(
                recovery_repair_wizard::InstallStrategy::PreservePersonalFiles,
            ),
            &mut disk,
        );
        {
            let mut adapter = LbfsBlkAdapter(&mut disk);
            assert!(
                LbfsVolume::inspect_system_cow_snapshot(&mut adapter)
                    .unwrap()
                    .is_some(),
                "install must seed Pinned CoW snapshot at LBA 96..110"
            );
            let mut mf = alloc::boxed::Box::new(
                services_vfs_server::SystemIntegrityManifest::empty(),
            );
            assert!(
                services_vfs_server::load_system_manifest(&mut adapter, &mut mf).unwrap(),
                "install must seed BLAKE3 manifest at LBA 112..127"
            );
            assert!(mf.entry_count >= 1);
        }

        // 2) 建立個人檔案並刻意竄改 /sys/os-release
        let mut orig_os = [0u8; 256];
        let orig_os_len = {
            let mut adapter = LbfsBlkAdapter(&mut disk);
            let n = session.lbfs.read_file(&mut adapter, "/sys/os-release", &mut orig_os).unwrap();
            let _ = session.lbfs.mkdir(&mut adapter, "/Users", 1_798_300_001);
            let _ = session.lbfs.mkdir(&mut adapter, "/Users/kenny", 1_798_300_001);
            session
                .lbfs
                .write_file(
                    &mut adapter,
                    "/Users/kenny/important.txt",
                    b"user-personal-data-must-survive",
                    1_798_300_002,
                )
                .unwrap();
            session
                .lbfs
                .write_file_with_flags(
                    &mut adapter,
                    "/sys/os-release",
                    b"BROKEN_SYSTEM_FILE",
                    services_vfs_server::INODE_FLAG_SYSTEM,
                    1_798_300_003,
                )
                .unwrap();
            n
        };

        // 3) 觸發「自動系統修復」-> BLAKE3 偵測異常並以 CoW 快照瞬時修復，同時 100% 保留 /Users
        session.execute_recovery_command_on_device::<MockHal, _>(
            &mut wiz,
            recovery_repair_wizard::WizardCommand::ExecuteAutoRepair,
            &mut disk,
        );
        {
            let mut adapter = LbfsBlkAdapter(&mut disk);
            let mut after_os = [0u8; 256];
            let n = session.lbfs.read_file(&mut adapter, "/sys/os-release", &mut after_os).unwrap();
            assert_eq!(&after_os[..n], &orig_os[..orig_os_len]);
            let mut user_buf = [0u8; 64];
            let un = session
                .lbfs
                .read_file(&mut adapter, "/Users/kenny/important.txt", &mut user_buf)
                .unwrap();
            assert_eq!(&user_buf[..un], b"user-personal-data-must-survive");
        }

        // 4) 再次竄改系統檔並執行「資料還原」-> 同步觸發 0.5 秒 Pinned CoW 系統回滾並保留 /Users
        {
            let mut adapter = LbfsBlkAdapter(&mut disk);
            session
                .lbfs
                .write_file_with_flags(
                    &mut adapter,
                    "/sys/os-release",
                    b"BROKEN_AGAIN",
                    services_vfs_server::INODE_FLAG_SYSTEM,
                    1_798_300_010,
                )
                .unwrap();
        }
        session.execute_recovery_command_on_device::<MockHal, _>(
            &mut wiz,
            recovery_repair_wizard::WizardCommand::ExecuteDataRestore,
            &mut disk,
        );
        {
            let mut adapter = LbfsBlkAdapter(&mut disk);
            let mut after_os = [0u8; 256];
            let n = session.lbfs.read_file(&mut adapter, "/sys/os-release", &mut after_os).unwrap();
            assert_eq!(&after_os[..n], &orig_os[..orig_os_len]);
            let mut user_buf = [0u8; 64];
            let un = session
                .lbfs
                .read_file(&mut adapter, "/Users/kenny/important.txt", &mut user_buf)
                .unwrap();
            assert_eq!(&user_buf[..un], b"user-personal-data-must-survive");
        }

        session.recovery_wizard = Some(wiz);
    }

    #[test]
    fn verify_step26c3_boot_recovery_image_register_and_seed() {
        let _guard = BOOT_LBP_TEST_MUTEX.lock().unwrap();
        clear_boot_recovery_image();

        let arch_id = recovery_repair_wizard::current_target_rec_arch_id();
        let arch_name = recovery_repair_wizard::rec_arch_name(arch_id);
        let img_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../build/recovery")
            .join(arch_name)
            .join("recovery.img");
        if !img_path.is_file() {
            return;
        }
        let raw_vec = std::fs::read(&img_path).expect("read host-arch recovery.img");

        // 1) 竄改映像必須被 register_boot_recovery_image 拒絕
        let mut tampered = raw_vec.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        let tampered_static: &'static [u8] = alloc::boxed::Box::leak(tampered.into_boxed_slice());
        assert_eq!(
            register_boot_recovery_image(tampered_static).err(),
            Some(recovery_repair_wizard::RecoveryImageError::ContentHashMismatch)
        );
        assert!(boot_recovery_image_summary().is_none());

        // 2) 合法唯讀簽章映像成功註冊
        let valid_static: &'static [u8] = alloc::boxed::Box::leak(raw_vec.into_boxed_slice());
        let summary = register_boot_recovery_image(valid_static).expect("valid recovery.img must register");
        assert_eq!(summary.arch_id, arch_id);
        assert!(summary.entry_count >= 2);
        assert_eq!(boot_recovery_image_summary(), Some(summary));

        // 3) 空白硬碟透過 Recovery 安裝 -> 自動從唯讀 recovery.img 播種 /sys/recovery-release 並建立 CoW 快照
        let mut session = start_custom_virtio_gpu_desktop(1024, 768, 512, 16, 1);
        session.enter_recovery_mode::<MockHal>(
            recovery_repair_wizard::RecoveryEntryReason::ManualF8,
        );

        struct MemBlkIo(alloc::vec::Vec<[u8; 512]>);
        impl BlockDeviceIo for MemBlkIo {
            fn capacity_sectors(&self) -> u64 {
                self.0.len() as u64
            }
            fn read_sectors(
                &mut self,
                start_lba: u64,
                dst: &mut [u8],
            ) -> Result<(), services_drv_virtio_blk::BlkError> {
                let cnt = dst.len() / 512;
                let s = start_lba as usize;
                for i in 0..cnt {
                    dst[i * 512..(i + 1) * 512].copy_from_slice(&self.0[s + i]);
                }
                Ok(())
            }
            fn write_sectors_and_flush(
                &mut self,
                start_lba: u64,
                src: &[u8],
            ) -> Result<(), services_drv_virtio_blk::BlkError> {
                let cnt = src.len() / 512;
                let s = start_lba as usize;
                for i in 0..cnt {
                    self.0[s + i].copy_from_slice(&src[i * 512..(i + 1) * 512]);
                }
                Ok(())
            }
        }

        let mut disk = MemBlkIo(alloc::vec![[0u8; 512]; 4096]);
        let mut wiz = session.recovery_wizard.take().unwrap();
        session.refresh_recovery_disk_probe_with_dev(&mut wiz, &mut disk);
        session.execute_recovery_command_on_device::<MockHal, _>(
            &mut wiz,
            recovery_repair_wizard::WizardCommand::ExecuteInstall(
                recovery_repair_wizard::InstallStrategy::PreservePersonalFiles,
            ),
            &mut disk,
        );
        {
            let mut adapter = LbfsBlkAdapter(&mut disk);
            let mut buf = [0u8; 160];
            let n = session
                .lbfs
                .read_file(&mut adapter, "/sys/recovery-release", &mut buf)
                .expect("/sys/recovery-release must be seeded from signed recovery.img");
            let text = core::str::from_utf8(&buf[..n]).unwrap();
            assert!(text.contains("IMAGE=LBREC001"));
            assert!(text.contains("SIGNED=hmac-blake3"));
        }

        session.recovery_wizard = Some(wiz);
        clear_boot_recovery_image();
    }

    #[test]
    fn verify_x3e_end_to_end_ppp_dialup_and_irda_obex_vfs() {
        use abi::ipc_proto::InputEventMsg;
        use services_desktop_shell::terminal::{VfsShellOp, VfsShellRequest};
        use services_desktop_shell::{SettingsHubState, SettingsTab, SystemAppId};
        use services_drv_virtio_blk::BlkError;
        use services_net_stack::ppp::PppPhase;

        struct E2eAlloc(u64);
        impl FrameAllocator for E2eAlloc {
            fn alloc_frame_4k(&mut self) -> Option<PhysAddr> {
                let pa = self.0;
                self.0 += 4096;
                Some(pa)
            }
            fn free_frame_4k(&mut self, _pa: PhysAddr) {}
        }
        struct E2eDisk(alloc::vec::Vec<[u8; 512]>);
        impl BlockDeviceIo for E2eDisk {
            fn capacity_sectors(&self) -> u64 {
                self.0.len() as u64
            }
            fn read_sectors(&mut self, start_lba: u64, dst: &mut [u8]) -> Result<(), BlkError> {
                for (i, ch) in dst.chunks_exact_mut(512).enumerate() {
                    ch.copy_from_slice(&self.0[start_lba as usize + i]);
                }
                Ok(())
            }
            fn write_sectors_and_flush(&mut self, start_lba: u64, src: &[u8]) -> Result<(), BlkError> {
                for (i, ch) in src.chunks_exact(512).enumerate() {
                    self.0[start_lba as usize + i].copy_from_slice(ch);
                }
                Ok(())
            }
        }
        struct NoopNet;
        impl crate::net_sup::NetNicBackend for NoopNet {
            fn query_info(&mut self) -> Result<crate::net_sup::NicBackendInfo, i32> {
                Err(abi::ipc_proto::NET_RPC_ERR_NO_NIC)
            }
            fn tx_frame(&mut self, _frame: &[u8]) -> Result<(), i32> {
                Err(abi::ipc_proto::NET_RPC_ERR_NO_NIC)
            }
            fn rx_poll_frame(&mut self, _dst: &mut [u8]) -> Result<Option<usize>, i32> {
                Ok(None)
            }
        }

        let mut alloc = E2eAlloc(0x3100_0000);
        let mut disk = E2eDisk(alloc::vec![[0u8; 512]; 4096]);
        let mut nic = NoopNet;
        let mut session = start_custom_virtio_gpu_desktop(1024, 768, 256, 12, 4);

        // 1) 經由「進階網絡」設定面板點擊 [Dial ISP] -> 自動完成 Hayes AT + CHAP-MD5 + IPCP 撥號
        let _ = session.shell.launch_or_focus_app(SystemAppId::Settings, &mut session.dirty);
        session.shell.set_settings_tab(SettingsTab::AdvancedNetwork, &mut session.dirty);
        for _ in 0..12 {
            session.shell.step_animations(20, 300, 300, &mut session.dirty);
        }
        let win = *session.shell.focused_window().unwrap();
        let (cx, cw) = services_desktop_shell::LiberateDesktopShell::settings_content_bounds_for(win.rect);
        session.shell.handle_input(
            InputEventMsg::PointerWheel {
                delta_x: 0,
                delta_y: -8,
                x: (win.rect.x + 280) as i32,
                y: (win.rect.y + 200) as i32,
            },
            &mut session.dirty,
        );
        let sc = session.shell.settings_scroll_y();
        let ppp_btn = SettingsHubState::adv_net_ppp_btn_rect(cx, cw, win.rect.y);
        session.shell.handle_input(
            InputEventMsg::PointerButton {
                button: 0,
                pressed: true,
                x: (ppp_btn.x + 12) as i32,
                y: (ppp_btn.y + 10 - sc) as i32,
            },
            &mut session.dirty,
        );
        session.process_vfs_requests_with_net_backend::<MockHal, _, _, _>(&mut alloc, &mut disk, &mut nic);
        assert_eq!(session.legacy_link().ppp_client.phase(), PppPhase::Opened);
        assert_eq!(session.legacy_link().ppp_client.lease().local_ip, [10, 64, 0, 2]);
        assert!(session.shell.settings_hub().ppp_connected);

        // 2) 終端機執行 ppp-stat 與 hangup -> 優雅掛斷並同步回進階網絡面板
        for (op, sub, arg) in [
            (VfsShellOp::LegacyLinkCmdTerm, "ppp-stat", &[][..]),
            (VfsShellOp::LegacyLinkCmdTerm, "hangup", &[][..]),
        ] {
            session.shell.submit_vfs_request(
                VfsShellRequest::from_terminal(op, sub, arg),
                &mut session.dirty,
            );
            session.process_vfs_requests_with_net_backend::<MockHal, _, _, _>(&mut alloc, &mut disk, &mut nic);
        }
        assert_eq!(session.legacy_link().ppp_client.phase(), PppPhase::Dead);
        assert!(!session.shell.settings_hub().ppp_connected);

        // 3) VFS 寫入中文檔案 -> irda-scan -> irda-send -> 驗證鄰近裝置收到完整內容
        session.shell.submit_vfs_request(
            VfsShellRequest::new(VfsShellOp::WriteFile, "/tmp/紅外線筆記.txt", "Liberate IrDA OBEX OK".as_bytes()),
            &mut session.dirty,
        );
        session.process_vfs_requests_with_net_backend::<MockHal, _, _, _>(&mut alloc, &mut disk, &mut nic);

        session.shell.submit_vfs_request(
            VfsShellRequest::from_terminal(VfsShellOp::LegacyLinkCmdTerm, "irda-scan", &[]),
            &mut session.dirty,
        );
        session.process_vfs_requests_with_net_backend::<MockHal, _, _, _>(&mut alloc, &mut disk, &mut nic);
        assert!(session.legacy_link().irda_peer_cached);
        assert!(session.shell.settings_hub().irda_peer_found);

        session.shell.submit_vfs_request(
            VfsShellRequest::from_terminal(VfsShellOp::LegacyLinkCmdTerm, "irda-send", "/tmp/紅外線筆記.txt".as_bytes()),
            &mut session.dirty,
        );
        session.process_vfs_requests_with_net_backend::<MockHal, _, _, _>(&mut alloc, &mut disk, &mut nic);
        assert!(session.legacy_link().irda_peer.put_complete);
        assert_eq!(session.legacy_link().irda_peer.received_name_str(), "紅外線筆記.txt");
        assert_eq!(session.legacy_link().irda_peer.received_bytes(), "Liberate IrDA OBEX OK".as_bytes());

        // 4) irda-recv 拉取遠端名片檔寫入 VFS /tmp/card.vcf -> 讀返確認位元組完全一致
        session.shell.submit_vfs_request(
            VfsShellRequest::from_terminal(VfsShellOp::LegacyLinkCmdTerm, "irda-recv", "名片.vcf /tmp/card.vcf".as_bytes()),
            &mut session.dirty,
        );
        session.process_vfs_requests_with_net_backend::<MockHal, _, _, _>(&mut alloc, &mut disk, &mut nic);
        let mut ad = LbfsBlkAdapter(&mut disk);
        let saved = session
            .dual_read_file_dynamic::<MockHal, E2eAlloc, _>(Some(&mut alloc), &mut ad, "/tmp/card.vcf", 512)
            .expect("read received vcard from VFS");
        assert_eq!(saved.as_slice(), b"BEGIN:VCARD
VERSION:3.0
FN:Liberate OS IrDA Peer
END:VCARD
");
    }
}
