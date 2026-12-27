// kernel/core/src/mdm_backup.rs
// 100% 零 unsafe：繼承自 kernel/core 頂層 #![forbid(unsafe_code)]

use crate::cowfs::{CowObjectStore, COW_STORE, COW_TEST_MUTEX};
use crate::crypto::{blake3_hash, zeroize_bytes};
use crate::cspace::{transfer_cap, CSpace, CapError, CapHandle, CapObject, CapRights};
use crate::fb::{
    FbError, FramebufferBootInfo, FramebufferFirmwareSource, FramebufferManager, FRAMEBUFFER_MGR,
    KERNEL_FB_WC_VADDR, USER_DEFAULT_FB_WC_VADDR,
};
use crate::syscall::{KernelRuntime, BOOT_TEST_MUTEX, KERNEL_RUNTIME};
use crate::usermode::{create_isolated_user_pt, USER_SPACE_BASE};
use crate::vfs::{VfsError, VfsManager, VfsOpenFlags, VFS_MANAGER};
use crate::vmm::{FrameAllocator, PageTableWalker, Vmar, VmarFlags};
use abi::branding::LiberatePalette;
use abi::ipc_proto::{LayoutProfileTag, VisualEffectsConfig};
use services_i18n::{DialectId, LanguageProfile, LocaleId};
use kernel_hal::{ArchHal, PhysAddr};

pub const MDM_STATE_MAGIC: [u8; 8] = *b"LIBMDM01";
pub const MDM_VFS_STATE_PATH: &str = "/sys/mdm.state";
pub const MDM_VFS_LOCKMSG_PATH: &str = "/sys/mdm.state:lockmsg";
pub const BACKUP_VFS_MAIN_PATH: &str = "/sys/cloud.bak";
pub const BACKUP_VFS_WALLPAPER_PATH: &str = "/sys/cloud.bak:wallpaper";
pub const BACKUP_VFS_DIGEST_PATH: &str = "/sys/cloud.bak:digest";
const MDM_STATE_WIRE_LEN: usize = 108;
const BACKUP_HDR_WIRE_LEN: usize = 80;
const BACKUP_ICON_WIRE_LEN: usize = 46;
const BACKUP_TAIL_WIRE_LEN: usize = 69;
const BACKUP_DIGEST_WIRE_LEN: usize = 40;

pub const MAX_DESKTOP_ICONS: usize = 16;
pub const MAX_WALLPAPER_BYTES: usize = 512;
pub const MAX_LABEL_BYTES: usize = 32;
pub const BACKUP_MAGIC: [u8; 8] = *b"LIBBKUP1";
pub const BACKUP_FORMAT_VERSION: u16 = 1;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MdmError {
    ReplayRejected { expected_min_seq: u64, received_seq: u64 },
    InvalidSignature,
    NotLocked,
    AlreadyLocked,
    UnauthorizedCapability,
    InvalidPayload,
    Vfs(VfsError),
    Fb(FbError),
}

impl From<VfsError> for MdmError {
    fn from(e: VfsError) -> Self {
        Self::Vfs(e)
    }
}

impl From<FbError> for MdmError {
    fn from(e: FbError) -> Self {
        Self::Fb(e)
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BackupError {
    InvalidMagic,
    UnsupportedVersion(u16),
    TruncatedBundle,
    ChecksumMismatch,
    WallpaperTooLarge,
    InvalidGeometry,
    SchemaMismatch,
    Vfs(VfsError),
}

impl From<VfsError> for BackupError {
    fn from(e: VfsError) -> Self {
        Self::Vfs(e)
    }
}

/// 裝置目前安全／鎖定狀態
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MdmLockState {
    Unlocked = 0,
    RemoteLocked = 1,
    WipePending = 2,
}

/// MDM 遠端管理指令類型
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MdmCommandKind {
    LockDevice = 1,
    UnlockDevice = 2,
    UpdatePolicy = 3,
    RequestWipe = 4,
}

/// 帶防重放序號與 BLAKE3 認證標籤之 MDM 指令封套
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MdmCommandEnvelope {
    pub device_id: [u8; 16],
    pub command_seq: u64,
    pub issued_epoch: u64,
    pub kind: MdmCommandKind,
    pub lock_screen_takeover: bool,
    pub block_user_input: bool,
    pub message_len: usize,
    pub lock_message: [u8; 64],
    pub auth_tag: [u8; 32],
}

impl MdmCommandEnvelope {
    pub fn new_signed(
        policy_key: &[u8; 32],
        device_id: [u8; 16],
        command_seq: u64,
        issued_epoch: u64,
        kind: MdmCommandKind,
        lock_screen_takeover: bool,
        block_user_input: bool,
        message: &str,
    ) -> Result<Self, MdmError> {
        let msg_bytes = message.as_bytes();
        if msg_bytes.len() > 64 {
            return Err(MdmError::InvalidPayload);
        }
        let mut lock_message = [0u8; 64];
        lock_message[..msg_bytes.len()].copy_from_slice(msg_bytes);

        let mut env = Self {
            device_id,
            command_seq,
            issued_epoch,
            kind,
            lock_screen_takeover,
            block_user_input,
            message_len: msg_bytes.len(),
            lock_message,
            auth_tag: [0u8; 32],
        };
        env.auth_tag = compute_mdm_auth_tag(policy_key, &env);
        Ok(env)
    }

    pub fn verify_tag(&self, policy_key: &[u8; 32]) -> bool {
        if self.message_len > 64 {
            return false;
        }
        let expected = compute_mdm_auth_tag(policy_key, self);
        ct_eq_32(&expected, &self.auth_tag)
    }
}

fn compute_mdm_auth_tag(policy_key: &[u8; 32], env: &MdmCommandEnvelope) -> [u8; 32] {
    let mut buf = [0u8; 146];
    buf[..32].copy_from_slice(policy_key);
    buf[32..48].copy_from_slice(&env.device_id);
    buf[48..56].copy_from_slice(&env.command_seq.to_le_bytes());
    buf[56..64].copy_from_slice(&env.issued_epoch.to_le_bytes());
    buf[64] = env.kind as u8;
    buf[65] = env.lock_screen_takeover as u8;
    buf[66] = env.block_user_input as u8;
    buf[67] = env.message_len as u8;
    buf[68..132].copy_from_slice(&env.lock_message);
    let digest = blake3_hash(&buf[..132]);
    zeroize_bytes(&mut buf);
    digest
}

#[inline]
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    let mut i = 0usize;
    while i < 32 {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

/// 遙距鎖定／MDM 控制器（維持單調序號、鎖定狀態與鎖屏接管決策）
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MdmController {
    device_id: [u8; 16],
    policy_key: [u8; 32],
    state: MdmLockState,
    last_accepted_seq: u64,
    last_applied_epoch: u64,
    lock_screen_active: bool,
    user_input_blocked: bool,
    display_takeover_requested: bool,
    message_len: usize,
    lock_message: [u8; 64],
}

impl MdmController {
    pub fn new(device_id: [u8; 16], policy_key: [u8; 32]) -> Self {
        Self {
            device_id,
            policy_key,
            state: MdmLockState::Unlocked,
            last_accepted_seq: 0,
            last_applied_epoch: 0,
            lock_screen_active: false,
            user_input_blocked: false,
            display_takeover_requested: false,
            message_len: 0,
            lock_message: [0u8; 64],
        }
    }

    pub const fn lock_state(&self) -> MdmLockState {
        self.state
    }

    pub const fn is_locked(&self) -> bool {
        !matches!(self.state, MdmLockState::Unlocked)
    }

    pub const fn last_accepted_seq(&self) -> u64 {
        self.last_accepted_seq
    }

    pub const fn is_lock_screen_active(&self) -> bool {
        self.lock_screen_active
    }

    pub const fn is_user_input_blocked(&self) -> bool {
        self.user_input_blocked
    }

    pub const fn display_takeover_requested(&self) -> bool {
        self.display_takeover_requested
    }

    pub fn lock_message_str(&self) -> &str {
        core::str::from_utf8(&self.lock_message[..self.message_len]).unwrap_or("")
    }

    #[inline]
    pub const fn device_tag(&self) -> u64 {
        u64::from_le_bytes([
            self.device_id[0],
            self.device_id[1],
            self.device_id[2],
            self.device_id[3],
            self.device_id[4],
            self.device_id[5],
            self.device_id[6],
            self.device_id[7],
        ])
    }

    /// 於受信任管理服務之 CSpace 鑄造綁定本裝置標籤之 MDM 政策控制碼
    pub fn mint_admin_cap(
        &self,
        owner_cspace: &mut CSpace,
        rights: CapRights,
    ) -> Result<CapHandle, CapError> {
        owner_cspace.mint(
            CapObject::MdmPolicy {
                device_tag: self.device_tag(),
            },
            rights,
        )
    }

    /// 驗證並套用 MDM 指令（透過 CSpace 核對 MdmPolicy + WRITE 權限、防重放序號與 BLAKE3 簽章）
    pub fn apply_command(
        &mut self,
        cspace: &CSpace,
        admin_cap: CapHandle,
        env: &MdmCommandEnvelope,
    ) -> Result<MdmLockState, MdmError> {
        let entry = cspace
            .lookup(admin_cap, CapRights::WRITE)
            .map_err(|_| MdmError::UnauthorizedCapability)?;
        match entry.object {
            CapObject::MdmPolicy { device_tag } if device_tag == self.device_tag() => {}
            _ => return Err(MdmError::UnauthorizedCapability),
        }
        if env.device_id != self.device_id {
            return Err(MdmError::InvalidPayload);
        }
        let expected_min = self.last_accepted_seq.saturating_add(1);
        if env.command_seq < expected_min {
            return Err(MdmError::ReplayRejected {
                expected_min_seq: expected_min,
                received_seq: env.command_seq,
            });
        }
        if !env.verify_tag(&self.policy_key) {
            return Err(MdmError::InvalidSignature);
        }

        // 通過防重放與簽章驗證後才更新單調序號
        self.last_accepted_seq = env.command_seq;
        self.last_applied_epoch = env.issued_epoch;

        match env.kind {
            MdmCommandKind::LockDevice => {
                self.state = MdmLockState::RemoteLocked;
                self.lock_screen_active = env.lock_screen_takeover;
                self.user_input_blocked = env.block_user_input || env.lock_screen_takeover;
                self.display_takeover_requested = env.lock_screen_takeover;
                self.message_len = env.message_len;
                self.lock_message.fill(0);
                self.lock_message[..env.message_len]
                    .copy_from_slice(&env.lock_message[..env.message_len]);
            }
            MdmCommandKind::UnlockDevice => {
                self.state = MdmLockState::Unlocked;
                self.lock_screen_active = false;
                self.user_input_blocked = false;
                self.display_takeover_requested = false;
                self.message_len = 0;
                self.lock_message.fill(0);
            }
            MdmCommandKind::UpdatePolicy => {
                if self.is_locked() {
                    self.user_input_blocked = env.block_user_input;
                    self.lock_screen_active = env.lock_screen_takeover;
                }
            }
            MdmCommandKind::RequestWipe => {
                self.state = MdmLockState::WipePending;
                self.lock_screen_active = true;
                self.user_input_blocked = true;
                self.display_takeover_requested = true;
            }
        }

        Ok(self.state)
    }

    /// 確認顯示伺服器／鎖屏服務已完成顯存接管後清除待處理旗標
    pub fn acknowledge_display_takeover(&mut self) {
        self.display_takeover_requested = false;
    }

    pub fn zeroize_keys(&mut self) {
        zeroize_bytes(&mut self.policy_key);
    }
}

// ============================================================================
// 雲端整體備份與還原（系統設定、個人化、桌面格局與桌面圖片）
// ============================================================================

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ThemeMode {
    SystemAuto = 0,
    Light = 1,
    Dark = 2,
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WallpaperFitMode {
    Fill = 0,
    Fit = 1,
    Stretch = 2,
    Center = 3,
}

/// 系統層設定（納入備份；不保存暫存 PID / 執行期控制碼）
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SystemSettingsState {
    pub locale_code: [u8; 8],     // 書面顯示語言，例如 b"zh-HK\0\0\0" / b"ko-KR\0\0\0" / b"ja-JP\0\0\0"
    pub dialect_code: [u8; 12],   // 語音與 AI 方言，例如 b"yue-HK\0..." / b"jje-KR\0..." / b"ja-kansai\0.."
    pub dictate_to_standard_written: bool,
    pub ui_scale_percent: u16,  // 例如 100 / 125 / 150 / 200
    pub auto_lock_seconds: u32,
    pub notifications_enabled: bool,
    pub font_smoothing: bool,
}

impl Default for SystemSettingsState {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemSettingsState {
    pub const fn new() -> Self {
        Self {
            locale_code: LocaleId::ZhHk.to_locale_bytes(),
            dialect_code: DialectId::YueHk.to_dialect_bytes(),
            dictate_to_standard_written: true,
            ui_scale_percent: 100,
            auto_lock_seconds: 300,
            notifications_enabled: true,
            font_smoothing: true,
        }
    }

    pub fn language_profile(&self) -> LanguageProfile {
        LanguageProfile::from_wire_bytes(
            &self.locale_code,
            &self.dialect_code,
            self.dictate_to_standard_written,
        )
    }

    pub fn set_language_profile(&mut self, profile: LanguageProfile) {
        self.locale_code = profile.written.to_locale_bytes();
        self.dialect_code = profile.dialect.to_dialect_bytes();
        self.dictate_to_standard_written = profile.dictate_to_standard_written;
    }
}

/// 個人化偏好設定
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PersonalizationState {
    pub theme: ThemeMode,
    pub primary_rgb: [u8; 3],
    pub accent_rgb: [u8; 3],
    pub show_seconds_on_clock: bool,
    pub dock_auto_hide: bool,
    pub visual_effects: VisualEffectsConfig,
}

impl Default for PersonalizationState {
    fn default() -> Self {
        Self::new()
    }
}

impl PersonalizationState {
    pub const fn new() -> Self {
        Self {
            theme: ThemeMode::Dark,
            primary_rgb: LiberatePalette::PRIMARY.to_array(),
            accent_rgb: LiberatePalette::SECONDARY.to_array(),
            show_seconds_on_clock: false,
            dock_auto_hide: false,
            visual_effects: VisualEffectsConfig::core_solo_full(),
        }
    }
}

/// 桌面圖示或捷徑格子項目
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DesktopIconSlot {
    pub occupied: bool,
    pub grid_col: u16,
    pub grid_row: u16,
    pub x_px: i32,
    pub y_px: i32,
    pub label_len: usize,
    pub label: [u8; MAX_LABEL_BYTES],
}

impl DesktopIconSlot {
    pub const fn empty() -> Self {
        Self {
            occupied: false,
            grid_col: 0,
            grid_row: 0,
            x_px: 0,
            y_px: 0,
            label_len: 0,
            label: [0u8; MAX_LABEL_BYTES],
        }
    }

    pub fn from_label(
        label: &str,
        grid_col: u16,
        grid_row: u16,
        x_px: i32,
        y_px: i32,
    ) -> Result<Self, BackupError> {
        let b = label.as_bytes();
        if b.len() > MAX_LABEL_BYTES {
            return Err(BackupError::InvalidGeometry);
        }
        let mut buf = [0u8; MAX_LABEL_BYTES];
        buf[..b.len()].copy_from_slice(b);
        Ok(Self {
            occupied: true,
            grid_col,
            grid_row,
            x_px,
            y_px,
            label_len: b.len(),
            label: buf,
        })
    }

    pub fn label_str(&self) -> &str {
        core::str::from_utf8(&self.label[..self.label_len]).unwrap_or("")
    }
}

/// 桌面格局（網格、圖示座標與工作區版面）
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DesktopLayoutState {
    pub profile_tag: LayoutProfileTag,
    pub screen_width: u32,
    pub screen_height: u32,
    pub grid_cols: u16,
    pub grid_rows: u16,
    pub active_workspace: u8,
    pub icon_count: usize,
    pub icons: [DesktopIconSlot; MAX_DESKTOP_ICONS],
}

impl Default for DesktopLayoutState {
    fn default() -> Self {
        Self::new(1024, 768)
    }
}

impl DesktopLayoutState {
    pub const fn new(screen_width: u32, screen_height: u32) -> Self {
        Self {
            profile_tag: LayoutProfileTag::DesktopFreeform,
            screen_width,
            screen_height,
            grid_cols: 12,
            grid_rows: 8,
            active_workspace: 0,
            icon_count: 0,
            icons: [DesktopIconSlot::empty(); MAX_DESKTOP_ICONS],
        }
    }

    pub fn add_icon(&mut self, slot: DesktopIconSlot) -> Result<(), BackupError> {
        if self.icon_count >= MAX_DESKTOP_ICONS {
            return Err(BackupError::InvalidGeometry);
        }
        self.icons[self.icon_count] = slot;
        self.icon_count += 1;
        Ok(())
    }

    /// 還原至可能不同之螢幕解析度時，自動夾緊圖示座標與網格索引，避免圖示飛出可視區域
    pub fn clamped_for_display(&self, target_width: u32, target_height: u32) -> Self {
        let mut out = *self;
        if target_width == 0 || target_height == 0 {
            return out;
        }
        out.screen_width = target_width;
        out.screen_height = target_height;
        let max_x = (target_width as i32).saturating_sub(32).max(0);
        let max_y = (target_height as i32).saturating_sub(32).max(0);

        let mut i = 0usize;
        while i < out.icon_count {
            if out.icons[i].occupied {
                if out.grid_cols > 0 && out.icons[i].grid_col >= out.grid_cols {
                    out.icons[i].grid_col = out.grid_cols - 1;
                }
                if out.grid_rows > 0 && out.icons[i].grid_row >= out.grid_rows {
                    out.icons[i].grid_row = out.grid_rows - 1;
                }
                if out.icons[i].x_px < 0 {
                    out.icons[i].x_px = 0;
                } else if out.icons[i].x_px > max_x {
                    out.icons[i].x_px = max_x;
                }
                if out.icons[i].y_px < 0 {
                    out.icons[i].y_px = 0;
                } else if out.icons[i].y_px > max_y {
                    out.icons[i].y_px = max_y;
                }
            }
            i += 1;
        }
        out
    }
}

/// 桌面圖片（桌布）資產與內容 BLAKE3 雜湊校驗
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct WallpaperAsset {
    pub fit: WallpaperFitMode,
    pub asset_id_b3: [u8; 32],
    pub data_len: usize,
    pub data: [u8; MAX_WALLPAPER_BYTES],
}

impl Default for WallpaperAsset {
    fn default() -> Self {
        Self::new(WallpaperFitMode::Fill, &[])
    }
}

impl WallpaperAsset {
    pub fn new(fit: WallpaperFitMode, image_bytes: &[u8]) -> Self {
        let take = image_bytes.len().min(MAX_WALLPAPER_BYTES);
        let mut data = [0u8; MAX_WALLPAPER_BYTES];
        data[..take].copy_from_slice(&image_bytes[..take]);
        let digest = blake3_hash(&data[..take]);
        Self {
            fit,
            asset_id_b3: digest,
            data_len: take,
            data,
        }
    }

    pub fn verify_integrity(&self) -> bool {
        if self.data_len > MAX_WALLPAPER_BYTES {
            return false;
        }
        let actual = blake3_hash(&self.data[..self.data_len]);
        ct_eq_32(&actual, &self.asset_id_b3)
    }

    pub fn bytes(&self) -> &[u8] {
        &self.data[..self.data_len]
    }
}

/// 完整可還原系統快照（系統設定 + 個人化 + 桌面格局 + 桌面圖片）
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SystemBackupSnapshot {
    pub backup_id: u64,
    pub created_epoch: u64,
    pub settings: SystemSettingsState,
    pub personalization: PersonalizationState,
    pub desktop_layout: DesktopLayoutState,
    pub wallpaper: WallpaperAsset,
}

impl SystemBackupSnapshot {
    pub fn compute_digest(&self) -> [u8; 32] {
        let mut raw = [0u8; 1024];
        let mut pos = 0usize;

        let push = |dst: &mut [u8], p: &mut usize, slice: &[u8]| {
            if *p + slice.len() <= dst.len() {
                dst[*p..*p + slice.len()].copy_from_slice(slice);
                *p += slice.len();
            }
        };

        push(&mut raw, &mut pos, &self.backup_id.to_le_bytes());
        push(&mut raw, &mut pos, &self.created_epoch.to_le_bytes());
        push(&mut raw, &mut pos, &self.settings.locale_code);
        push(&mut raw, &mut pos, &self.settings.dialect_code);
        push(&mut raw, &mut pos, &[self.settings.dictate_to_standard_written as u8]);
        push(&mut raw, &mut pos, &self.settings.ui_scale_percent.to_le_bytes());
        push(&mut raw, &mut pos, &self.settings.auto_lock_seconds.to_le_bytes());
        push(&mut raw, &mut pos, &[self.settings.notifications_enabled as u8, self.settings.font_smoothing as u8]);

        push(&mut raw, &mut pos, &[self.personalization.theme as u8]);
        push(&mut raw, &mut pos, &self.personalization.primary_rgb);
        push(&mut raw, &mut pos, &self.personalization.accent_rgb);
        push(&mut raw, &mut pos, &[self.personalization.show_seconds_on_clock as u8, self.personalization.dock_auto_hide as u8]);

        push(&mut raw, &mut pos, &[self.desktop_layout.profile_tag as u8]);
        push(&mut raw, &mut pos, &self.desktop_layout.screen_width.to_le_bytes());
        push(&mut raw, &mut pos, &self.desktop_layout.screen_height.to_le_bytes());
        push(&mut raw, &mut pos, &self.desktop_layout.grid_cols.to_le_bytes());
        push(&mut raw, &mut pos, &self.desktop_layout.grid_rows.to_le_bytes());
        push(&mut raw, &mut pos, &[self.desktop_layout.active_workspace]);
        push(&mut raw, &mut pos, &(self.desktop_layout.icon_count as u32).to_le_bytes());

        let mut i = 0usize;
        while i < self.desktop_layout.icon_count && i < MAX_DESKTOP_ICONS {
            let ic = &self.desktop_layout.icons[i];
            push(&mut raw, &mut pos, &[ic.occupied as u8]);
            push(&mut raw, &mut pos, &ic.grid_col.to_le_bytes());
            push(&mut raw, &mut pos, &ic.grid_row.to_le_bytes());
            push(&mut raw, &mut pos, &ic.x_px.to_le_bytes());
            push(&mut raw, &mut pos, &ic.y_px.to_le_bytes());
            push(&mut raw, &mut pos, &(ic.label_len as u32).to_le_bytes());
            push(&mut raw, &mut pos, &ic.label[..ic.label_len]);
            i += 1;
        }

        push(&mut raw, &mut pos, &[self.wallpaper.fit as u8]);
        push(&mut raw, &mut pos, &self.wallpaper.asset_id_b3);
        push(&mut raw, &mut pos, &(self.wallpaper.data_len as u32).to_le_bytes());

        let out = blake3_hash(&raw[..pos]);
        zeroize_bytes(&mut raw);
        out
    }
}

/// 可序列化／可傳輸之整體備份封包（含 Magic、版本、快照內容與 BLAKE3 封包校驗碼）
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BackupBundle {
    pub magic: [u8; 8],
    pub version: u16,
    pub snapshot: SystemBackupSnapshot,
    pub bundle_digest_b3: [u8; 32],
}

impl BackupBundle {
    pub fn seal(snapshot: SystemBackupSnapshot) -> Self {
        let bundle_digest_b3 = snapshot.compute_digest();
        Self {
            magic: BACKUP_MAGIC,
            version: BACKUP_FORMAT_VERSION,
            snapshot,
            bundle_digest_b3,
        }
    }

    /// 單一封包最大明文長度上限（80B 表頭 + 16×46B 圖示 + 35B 桌布頭 + 512B 桌布 + 32B 摘要 = 1,395 B）
    pub const MAX_SINGLE_BLOB_BYTES: usize = 2048;

    /// 將 `BackupBundle` 編碼為跨架構小端序單一二進位封包（供 TLS 1.3 加密雲端備份同步使用）
    pub fn encode_single_blob(&self, out: &mut [u8]) -> Result<usize, BackupError> {
        if self.magic != BACKUP_MAGIC {
            return Err(BackupError::InvalidMagic);
        }
        if self.version != BACKUP_FORMAT_VERSION {
            return Err(BackupError::UnsupportedVersion(self.version));
        }
        let s = &self.snapshot;
        if s.desktop_layout.icon_count > MAX_DESKTOP_ICONS || s.wallpaper.data_len > MAX_WALLPAPER_BYTES {
            return Err(BackupError::SchemaMismatch);
        }
        if !s.wallpaper.verify_integrity() {
            return Err(BackupError::ChecksumMismatch);
        }
        let expected = s.compute_digest();
        if !ct_eq_32(&expected, &self.bundle_digest_b3) {
            return Err(BackupError::ChecksumMismatch);
        }

        const HDR_LEN: usize = 80;
        const ICON_LEN: usize = 46;
        let wp_len = s.wallpaper.data_len;
        let total = HDR_LEN + s.desktop_layout.icon_count * ICON_LEN + 1 + 2 + 32 + wp_len + 32;
        if out.len() < total {
            return Err(BackupError::TruncatedBundle);
        }

        out[..total].fill(0);
        out[0..8].copy_from_slice(&self.magic);
        out[8..10].copy_from_slice(&self.version.to_le_bytes());
        out[10..18].copy_from_slice(&s.backup_id.to_le_bytes());
        out[18..26].copy_from_slice(&s.created_epoch.to_le_bytes());
        out[26..34].copy_from_slice(&s.settings.locale_code);
        out[34..36].copy_from_slice(&s.settings.ui_scale_percent.to_le_bytes());
        out[36..40].copy_from_slice(&s.settings.auto_lock_seconds.to_le_bytes());
        out[40] = s.settings.notifications_enabled as u8;
        out[41] = s.settings.font_smoothing as u8;
        out[42] = s.personalization.theme as u8;
        out[43..46].copy_from_slice(&s.personalization.accent_rgb);
        out[46] = s.personalization.show_seconds_on_clock as u8;
        out[47] = s.personalization.dock_auto_hide as u8;
        out[48..52].copy_from_slice(&s.desktop_layout.screen_width.to_le_bytes());
        out[52..56].copy_from_slice(&s.desktop_layout.screen_height.to_le_bytes());
        out[56..58].copy_from_slice(&s.desktop_layout.grid_cols.to_le_bytes());
        out[58..60].copy_from_slice(&s.desktop_layout.grid_rows.to_le_bytes());
        out[60] = s.desktop_layout.active_workspace;
        out[61] = s.desktop_layout.icon_count as u8;
        out[62..65].copy_from_slice(&s.personalization.primary_rgb);
        out[65] = s.desktop_layout.profile_tag as u8;
        out[66..78].copy_from_slice(&s.settings.dialect_code);
        out[78] = s.settings.dictate_to_standard_written as u8;
        out[79] = s.personalization.visual_effects.to_bits();

        let mut off = HDR_LEN;
        for i in 0..s.desktop_layout.icon_count {
            let ic = &s.desktop_layout.icons[i];
            out[off] = ic.occupied as u8;
            out[off + 1..off + 3].copy_from_slice(&ic.grid_col.to_le_bytes());
            out[off + 3..off + 5].copy_from_slice(&ic.grid_row.to_le_bytes());
            out[off + 5..off + 9].copy_from_slice(&ic.x_px.to_le_bytes());
            out[off + 9..off + 13].copy_from_slice(&ic.y_px.to_le_bytes());
            out[off + 13] = ic.label_len.min(MAX_LABEL_BYTES) as u8;
            out[off + 14..off + 46].copy_from_slice(&ic.label);
            off += ICON_LEN;
        }

        out[off] = s.wallpaper.fit as u8;
        off += 1;
        out[off..off + 2].copy_from_slice(&(wp_len as u16).to_le_bytes());
        off += 2;
        out[off..off + 32].copy_from_slice(&s.wallpaper.asset_id_b3);
        off += 32;
        out[off..off + wp_len].copy_from_slice(&s.wallpaper.data[..wp_len]);
        off += wp_len;
        out[off..off + 32].copy_from_slice(&self.bundle_digest_b3);
        off += 32;
        Ok(off)
    }

    /// 由單一二進位封包解碼並驗證 `BackupBundle`（不含任何執行期 PID / 控制碼）
    pub fn decode_single_blob(raw: &[u8]) -> Result<Self, BackupError> {
        const HDR_LEN: usize = 80;
        const ICON_LEN: usize = 46;
        if raw.len() < HDR_LEN + 1 + 2 + 32 + 32 {
            return Err(BackupError::TruncatedBundle);
        }
        let mut magic = [0u8; 8];
        magic.copy_from_slice(&raw[0..8]);
        if magic != BACKUP_MAGIC {
            return Err(BackupError::InvalidMagic);
        }
        let version = u16::from_le_bytes([raw[8], raw[9]]);
        if version != BACKUP_FORMAT_VERSION {
            return Err(BackupError::UnsupportedVersion(version));
        }
        let icon_count = raw[61] as usize;
        if icon_count > MAX_DESKTOP_ICONS {
            return Err(BackupError::SchemaMismatch);
        }
        let wp_hdr_off = HDR_LEN + icon_count * ICON_LEN;
        if raw.len() < wp_hdr_off + 1 + 2 + 32 + 32 {
            return Err(BackupError::TruncatedBundle);
        }
        let wp_fit = decode_wallpaper_fit(raw[wp_hdr_off]).ok_or(BackupError::SchemaMismatch)?;
        let wp_len = u16::from_le_bytes([raw[wp_hdr_off + 1], raw[wp_hdr_off + 2]]) as usize;
        if wp_len > MAX_WALLPAPER_BYTES {
            return Err(BackupError::SchemaMismatch);
        }
        let total = wp_hdr_off + 1 + 2 + 32 + wp_len + 32;
        if raw.len() != total {
            return Err(BackupError::TruncatedBundle);
        }

        let mut settings = SystemSettingsState::new();
        settings.locale_code.copy_from_slice(&raw[26..34]);
        settings.ui_scale_percent = u16::from_le_bytes([raw[34], raw[35]]);
        settings.auto_lock_seconds = u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]]);
        settings.notifications_enabled = raw[40] != 0;
        settings.font_smoothing = raw[41] != 0;
        settings.dialect_code.copy_from_slice(&raw[66..78]);
        settings.dictate_to_standard_written = raw[78] != 0;

        let mut personalization = PersonalizationState::new();
        personalization.theme = decode_theme_mode(raw[42]).ok_or(BackupError::SchemaMismatch)?;
        personalization.accent_rgb.copy_from_slice(&raw[43..46]);
        personalization.show_seconds_on_clock = raw[46] != 0;
        personalization.dock_auto_hide = raw[47] != 0;
        personalization.primary_rgb.copy_from_slice(&raw[62..65]);
        personalization.visual_effects = VisualEffectsConfig::from_bits(raw[79]);

        let mut desktop_layout = DesktopLayoutState::new(
            u32::from_le_bytes([raw[48], raw[49], raw[50], raw[51]]),
            u32::from_le_bytes([raw[52], raw[53], raw[54], raw[55]]),
        );
        desktop_layout.grid_cols = u16::from_le_bytes([raw[56], raw[57]]);
        desktop_layout.grid_rows = u16::from_le_bytes([raw[58], raw[59]]);
        desktop_layout.active_workspace = raw[60];
        desktop_layout.profile_tag =
            LayoutProfileTag::from_u8(raw[65]).ok_or(BackupError::SchemaMismatch)?;
        desktop_layout.icon_count = icon_count;

        let mut off = HDR_LEN;
        for i in 0..icon_count {
            let label_len = raw[off + 13] as usize;
            if label_len > MAX_LABEL_BYTES {
                return Err(BackupError::SchemaMismatch);
            }
            let mut label = [0u8; MAX_LABEL_BYTES];
            label.copy_from_slice(&raw[off + 14..off + 46]);
            desktop_layout.icons[i] = DesktopIconSlot {
                occupied: raw[off] != 0,
                grid_col: u16::from_le_bytes([raw[off + 1], raw[off + 2]]),
                grid_row: u16::from_le_bytes([raw[off + 3], raw[off + 4]]),
                x_px: i32::from_le_bytes([raw[off + 5], raw[off + 6], raw[off + 7], raw[off + 8]]),
                y_px: i32::from_le_bytes([
                    raw[off + 9],
                    raw[off + 10],
                    raw[off + 11],
                    raw[off + 12],
                ]),
                label_len,
                label,
            };
            off += ICON_LEN;
        }

        let mut asset_id_b3 = [0u8; 32];
        asset_id_b3.copy_from_slice(&raw[wp_hdr_off + 3..wp_hdr_off + 35]);
        let mut wp_data = [0u8; MAX_WALLPAPER_BYTES];
        let wp_data_off = wp_hdr_off + 35;
        wp_data[..wp_len].copy_from_slice(&raw[wp_data_off..wp_data_off + wp_len]);
        let wallpaper = WallpaperAsset {
            fit: wp_fit,
            asset_id_b3,
            data_len: wp_len,
            data: wp_data,
        };
        if !wallpaper.verify_integrity() {
            return Err(BackupError::ChecksumMismatch);
        }

        let mut bundle_digest_b3 = [0u8; 32];
        bundle_digest_b3.copy_from_slice(&raw[wp_data_off + wp_len..total]);

        let snapshot = SystemBackupSnapshot {
            backup_id: u64::from_le_bytes([
                raw[10], raw[11], raw[12], raw[13], raw[14], raw[15], raw[16], raw[17],
            ]),
            created_epoch: u64::from_le_bytes([
                raw[18], raw[19], raw[20], raw[21], raw[22], raw[23], raw[24], raw[25],
            ]),
            settings,
            personalization,
            desktop_layout,
            wallpaper,
        };
        let recomputed = snapshot.compute_digest();
        if !ct_eq_32(&recomputed, &bundle_digest_b3) {
            return Err(BackupError::ChecksumMismatch);
        }

        Ok(Self {
            magic,
            version,
            snapshot,
            bundle_digest_b3,
        })
    }

    pub fn verify_and_restore(
        &self,
        target_display_width: u32,
        target_display_height: u32,
    ) -> Result<SystemBackupSnapshot, BackupError> {
        self.verify_and_restore_for_profile(
            target_display_width,
            target_display_height,
            self.snapshot.desktop_layout.profile_tag,
        )
    }

    /// 跨裝置形態還原：同步設定、#363559/#FFDE59 主題與桌布；若目標為手機／TV／車機則自動隔離傳統桌面圖示
    pub fn verify_and_restore_for_profile(
        &self,
        target_display_width: u32,
        target_display_height: u32,
        target_profile: LayoutProfileTag,
    ) -> Result<SystemBackupSnapshot, BackupError> {
        if self.magic != BACKUP_MAGIC {
            return Err(BackupError::InvalidMagic);
        }
        if self.version != BACKUP_FORMAT_VERSION {
            return Err(BackupError::UnsupportedVersion(self.version));
        }
        if self.snapshot.desktop_layout.icon_count > MAX_DESKTOP_ICONS {
            return Err(BackupError::SchemaMismatch);
        }
        if !self.snapshot.wallpaper.verify_integrity() {
            return Err(BackupError::ChecksumMismatch);
        }
        let recomputed = self.snapshot.compute_digest();
        if !ct_eq_32(&recomputed, &self.bundle_digest_b3) {
            return Err(BackupError::ChecksumMismatch);
        }

        let mut restored = self.snapshot;
        if restored.desktop_layout.profile_tag != target_profile
            && matches!(
                target_profile,
                LayoutProfileTag::HandheldCompact
                    | LayoutProfileTag::TenFootTv
                    | LayoutProfileTag::AutomotiveHmi
            )
        {
            let mut clean_layout = DesktopLayoutState::new(target_display_width, target_display_height);
            clean_layout.profile_tag = target_profile;
            restored.desktop_layout = clean_layout;
        } else {
            restored.desktop_layout = restored
                .desktop_layout
                .clamped_for_display(target_display_width, target_display_height);
            restored.desktop_layout.profile_tag = target_profile;
        }
        Ok(restored)
    }
}

// ============================================================================
// 第 11B 步：加密 CoW VFS 具名資料流持久化、MDM 鎖屏顯存接管聯動與開機自檢
// ============================================================================

#[inline]
fn decode_lock_state(v: u8) -> Option<MdmLockState> {
    match v {
        0 => Some(MdmLockState::Unlocked),
        1 => Some(MdmLockState::RemoteLocked),
        2 => Some(MdmLockState::WipePending),
        _ => None,
    }
}

#[inline]
fn decode_theme_mode(v: u8) -> Option<ThemeMode> {
    match v {
        0 => Some(ThemeMode::SystemAuto),
        1 => Some(ThemeMode::Light),
        2 => Some(ThemeMode::Dark),
        _ => None,
    }
}

#[inline]
fn decode_wallpaper_fit(v: u8) -> Option<WallpaperFitMode> {
    match v {
        0 => Some(WallpaperFitMode::Fill),
        1 => Some(WallpaperFitMode::Fit),
        2 => Some(WallpaperFitMode::Stretch),
        3 => Some(WallpaperFitMode::Center),
        _ => None,
    }
}

fn read_exact_vfs_stream<H: ArchHal>(
    vfs: &VfsManager,
    store: &CowObjectStore,
    cspace: &CSpace,
    cap: CapHandle,
    offset: usize,
    dst: &mut [u8],
) -> Result<bool, VfsError> {
    let n = vfs.read_stream::<H>(store, cspace, cap, offset, dst)?;
    Ok(n == dst.len())
}

fn unlink_if_exists<H: ArchHal, A: FrameAllocator>(
    vfs: &mut VfsManager,
    store: &mut CowObjectStore,
    cspace: &CSpace,
    root_cap: CapHandle,
    path: &str,
    alloc: &mut A,
) -> Result<(), VfsError> {
    match vfs.unlink_stream::<H, A>(store, cspace, root_cap, path, alloc) {
        Ok(_) | Err(VfsError::NotFound) => Ok(()),
        Err(e) => Err(e),
    }
}

fn compute_mdm_state_mac(policy_key: &[u8; 32], header76: &[u8; 76]) -> [u8; 32] {
    let mut material = [0u8; 108];
    material[..32].copy_from_slice(policy_key);
    material[32..108].copy_from_slice(header76);
    let mac = blake3_hash(&material);
    zeroize_bytes(&mut material);
    mac
}

impl MdmController {
    /// 將 MDM 鎖定狀態與防重放序號封印寫入加密 CoW VFS（主資料流 `/sys/mdm.state` + 具名資料流 `:lockmsg`）
    #[inline(never)]
    pub fn persist_to_vfs<H: ArchHal, A: FrameAllocator>(
        &self,
        vfs: &mut VfsManager,
        store: &mut CowObjectStore,
        cspace: &mut CSpace,
        root_cap: CapHandle,
        alloc: &mut A,
    ) -> Result<(), MdmError> {
        let mut wire = [0u8; MDM_STATE_WIRE_LEN];
        wire[0..8].copy_from_slice(&MDM_STATE_MAGIC);
        wire[8..24].copy_from_slice(&self.device_id);
        wire[24..32].copy_from_slice(&self.last_accepted_seq.to_le_bytes());
        wire[32..40].copy_from_slice(&self.last_applied_epoch.to_le_bytes());
        wire[40] = self.state as u8;
        wire[41] = (self.lock_screen_active as u8)
            | ((self.user_input_blocked as u8) << 1)
            | ((self.display_takeover_requested as u8) << 2);
        wire[42..44].copy_from_slice(&(self.message_len as u16).to_le_bytes());

        let msg_digest = blake3_hash(&self.lock_message[..self.message_len]);
        wire[44..76].copy_from_slice(&msg_digest);

        let mut hdr76 = [0u8; 76];
        hdr76.copy_from_slice(&wire[0..76]);
        let mac = compute_mdm_state_mac(&self.policy_key, &hdr76);
        wire[76..108].copy_from_slice(&mac);
        zeroize_bytes(&mut hdr76);

        // 先清除舊節點，確保舊鎖屏文字在解鎖時同步完成 Crypto-Erase 並收回實體頁
        unlink_if_exists::<H, A>(vfs, store, cspace, root_cap, MDM_VFS_LOCKMSG_PATH, alloc)?;

        let create_rw = VfsOpenFlags::CREATE
            .union(VfsOpenFlags::READ)
            .union(VfsOpenFlags::WRITE);
        let state_cap = vfs.open_stream::<H>(store, cspace, root_cap, MDM_VFS_STATE_PATH, create_rw)?;
        let wres = vfs.write_stream::<H, A>(store, cspace, state_cap, 0, &wire, alloc);
        let _ = cspace.revoke(state_cap);
        zeroize_bytes(&mut wire);
        wres?;

        if self.message_len > 0 {
            let msg_cap =
                vfs.open_stream::<H>(store, cspace, root_cap, MDM_VFS_LOCKMSG_PATH, create_rw)?;
            let mres = vfs.write_stream::<H, A>(
                store,
                cspace,
                msg_cap,
                0,
                &self.lock_message[..self.message_len],
                alloc,
            );
            let _ = cspace.revoke(msg_cap);
            mres?;
        }

        Ok(())
    }

    /// 開機早期自加密 CoW VFS 載入 MDM 狀態並驗證金鑰 MAC 與 `:lockmsg` 跨流完整性
    #[inline(never)]
    pub fn load_from_vfs<H: ArchHal>(
        device_id: [u8; 16],
        policy_key: [u8; 32],
        vfs: &mut VfsManager,
        store: &mut CowObjectStore,
        cspace: &mut CSpace,
        root_cap: CapHandle,
    ) -> Result<Self, MdmError> {
        let state_cap =
            vfs.open_stream::<H>(store, cspace, root_cap, MDM_VFS_STATE_PATH, VfsOpenFlags::READ)?;
        let mut wire = [0u8; MDM_STATE_WIRE_LEN];
        let read_res = (|| -> Result<(), MdmError> {
            let slen = vfs.stream_len(store, cspace, state_cap)?;
            if slen != MDM_STATE_WIRE_LEN {
                return Err(MdmError::InvalidPayload);
            }
            if !read_exact_vfs_stream::<H>(vfs, store, cspace, state_cap, 0, &mut wire)? {
                return Err(MdmError::InvalidPayload);
            }
            Ok(())
        })();
        let _ = cspace.revoke(state_cap);
        read_res?;

        if wire[0..8] != MDM_STATE_MAGIC || wire[8..24] != device_id {
            zeroize_bytes(&mut wire);
            return Err(MdmError::InvalidPayload);
        }

        let mut hdr76 = [0u8; 76];
        hdr76.copy_from_slice(&wire[0..76]);
        let mut stored_mac = [0u8; 32];
        stored_mac.copy_from_slice(&wire[76..108]);
        let expected_mac = compute_mdm_state_mac(&policy_key, &hdr76);
        zeroize_bytes(&mut hdr76);
        if !ct_eq_32(&expected_mac, &stored_mac) {
            zeroize_bytes(&mut wire);
            return Err(MdmError::InvalidSignature);
        }

        let last_accepted_seq = u64::from_le_bytes([
            wire[24], wire[25], wire[26], wire[27], wire[28], wire[29], wire[30], wire[31],
        ]);
        let last_applied_epoch = u64::from_le_bytes([
            wire[32], wire[33], wire[34], wire[35], wire[36], wire[37], wire[38], wire[39],
        ]);
        let state = decode_lock_state(wire[40]).ok_or(MdmError::InvalidPayload)?;
        let flags = wire[41];
        let message_len = u16::from_le_bytes([wire[42], wire[43]]) as usize;
        if message_len > 64 {
            zeroize_bytes(&mut wire);
            return Err(MdmError::InvalidPayload);
        }
        let mut expected_msg_b3 = [0u8; 32];
        expected_msg_b3.copy_from_slice(&wire[44..76]);
        zeroize_bytes(&mut wire);

        let mut lock_message = [0u8; 64];
        if message_len > 0 {
            let msg_cap = vfs.open_stream::<H>(
                store,
                cspace,
                root_cap,
                MDM_VFS_LOCKMSG_PATH,
                VfsOpenFlags::READ,
            )?;
            let mres = (|| -> Result<(), MdmError> {
                let mlen = vfs.stream_len(store, cspace, msg_cap)?;
                if mlen != message_len {
                    return Err(MdmError::InvalidPayload);
                }
                if !read_exact_vfs_stream::<H>(
                    vfs,
                    store,
                    cspace,
                    msg_cap,
                    0,
                    &mut lock_message[..message_len],
                )? {
                    return Err(MdmError::InvalidPayload);
                }
                Ok(())
            })();
            let _ = cspace.revoke(msg_cap);
            mres?;
        }

        let actual_msg_b3 = blake3_hash(&lock_message[..message_len]);
        if !ct_eq_32(&actual_msg_b3, &expected_msg_b3) {
            return Err(MdmError::InvalidSignature);
        }

        Ok(Self {
            device_id,
            policy_key,
            state,
            last_accepted_seq,
            last_applied_epoch,
            lock_screen_active: (flags & 1) != 0,
            user_input_blocked: (flags & 2) != 0,
            display_takeover_requested: (flags & 4) != 0,
            message_len,
            lock_message,
        })
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MdmEnforcementOutcome {
    pub new_state: MdmLockState,
    pub persisted_seq: u64,
    pub revoked_display_caps: usize,
    pub lockscreen_fb_cap: Option<CapHandle>,
}

/// 原子整合原語：驗證並套用 MDM 指令 -> 立即持久化至加密 CoW VFS -> 若要求鎖屏接管則輪換顯存世代、拔除桌面映射並鑄造鎖屏控制碼
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn apply_mdm_command_with_lockscreen_and_vfs<H: ArchHal, A: FrameAllocator>(
    mdm: &mut MdmController,
    vfs: &mut VfsManager,
    store: &mut CowObjectStore,
    fbm: &mut FramebufferManager,
    system_cspace: &mut CSpace,
    admin_cap: CapHandle,
    vfs_root_cap: CapHandle,
    desktop_root_fb_cap: Option<CapHandle>,
    desktop_vmar: &mut Vmar,
    desktop_fb_vaddr: u64,
    desktop_pt_root: PhysAddr,
    env: &MdmCommandEnvelope,
    alloc: &mut A,
) -> Result<MdmEnforcementOutcome, MdmError> {
    let new_state = mdm.apply_command(system_cspace, admin_cap, env)?;
    mdm.persist_to_vfs::<H, A>(vfs, store, system_cspace, vfs_root_cap, alloc)?;

    let mut revoked_display_caps = 0usize;
    let mut lockscreen_fb_cap = None;

    if mdm.display_takeover_requested() && fbm.is_mapped() {
        if let Some(fb_cap) = desktop_root_fb_cap {
            revoked_display_caps = fbm.revoke_user_display_for_lockscreen::<H>(
                system_cspace,
                fb_cap,
                desktop_vmar,
                desktop_fb_vaddr,
                desktop_pt_root,
            )?;
        }
        let trusted_cap = fbm.mint_display_cap(
            system_cspace,
            CapRights::READ.union(CapRights::WRITE),
        )?;
        lockscreen_fb_cap = Some(trusted_cap);
        mdm.acknowledge_display_takeover();
        // 同步更新已確認接管之狀態至 VFS
        mdm.persist_to_vfs::<H, A>(vfs, store, system_cspace, vfs_root_cap, alloc)?;
    }

    Ok(MdmEnforcementOutcome {
        new_state,
        persisted_seq: mdm.last_accepted_seq(),
        revoked_display_caps,
        lockscreen_fb_cap,
    })
}

/// 以小視窗串流將完整備份封包寫入加密 CoW VFS（主資料流 `/sys/cloud.bak`、桌布流 `:wallpaper`、快速摘要流 `:digest`）
#[inline(never)]
pub fn save_backup_bundle_to_vfs<H: ArchHal, A: FrameAllocator>(
    bundle: &BackupBundle,
    vfs: &mut VfsManager,
    store: &mut CowObjectStore,
    cspace: &mut CSpace,
    root_cap: CapHandle,
    alloc: &mut A,
) -> Result<(), BackupError> {
    if bundle.magic != BACKUP_MAGIC {
        return Err(BackupError::InvalidMagic);
    }
    if bundle.version != BACKUP_FORMAT_VERSION {
        return Err(BackupError::UnsupportedVersion(bundle.version));
    }
    if bundle.snapshot.desktop_layout.icon_count > MAX_DESKTOP_ICONS {
        return Err(BackupError::SchemaMismatch);
    }
    if !bundle.snapshot.wallpaper.verify_integrity() {
        return Err(BackupError::ChecksumMismatch);
    }
    let expected = bundle.snapshot.compute_digest();
    if !ct_eq_32(&expected, &bundle.bundle_digest_b3) {
        return Err(BackupError::ChecksumMismatch);
    }

    unlink_if_exists::<H, A>(vfs, store, cspace, root_cap, BACKUP_VFS_WALLPAPER_PATH, alloc)?;
    unlink_if_exists::<H, A>(vfs, store, cspace, root_cap, BACKUP_VFS_DIGEST_PATH, alloc)?;

    let create_rw = VfsOpenFlags::CREATE
        .union(VfsOpenFlags::READ)
        .union(VfsOpenFlags::WRITE);

    let main_cap = vfs.open_stream::<H>(store, cspace, root_cap, BACKUP_VFS_MAIN_PATH, create_rw)?;
    let write_main_res = (|| -> Result<(), BackupError> {
        let s = &bundle.snapshot;
        let mut hdr = [0u8; BACKUP_HDR_WIRE_LEN];
        hdr[0..8].copy_from_slice(&bundle.magic);
        hdr[8..10].copy_from_slice(&bundle.version.to_le_bytes());
        hdr[10..18].copy_from_slice(&s.backup_id.to_le_bytes());
        hdr[18..26].copy_from_slice(&s.created_epoch.to_le_bytes());
        hdr[26..34].copy_from_slice(&s.settings.locale_code);
        hdr[34..36].copy_from_slice(&s.settings.ui_scale_percent.to_le_bytes());
        hdr[36..40].copy_from_slice(&s.settings.auto_lock_seconds.to_le_bytes());
        hdr[40] = s.settings.notifications_enabled as u8;
        hdr[41] = s.settings.font_smoothing as u8;
        hdr[42] = s.personalization.theme as u8;
        hdr[43..46].copy_from_slice(&s.personalization.accent_rgb);
        hdr[46] = s.personalization.show_seconds_on_clock as u8;
        hdr[47] = s.personalization.dock_auto_hide as u8;
        hdr[48..52].copy_from_slice(&s.desktop_layout.screen_width.to_le_bytes());
        hdr[52..56].copy_from_slice(&s.desktop_layout.screen_height.to_le_bytes());
        hdr[56..58].copy_from_slice(&s.desktop_layout.grid_cols.to_le_bytes());
        hdr[58..60].copy_from_slice(&s.desktop_layout.grid_rows.to_le_bytes());
        hdr[60] = s.desktop_layout.active_workspace;
        hdr[61] = s.desktop_layout.icon_count as u8;
        hdr[62..65].copy_from_slice(&s.personalization.primary_rgb);
        hdr[65] = s.desktop_layout.profile_tag as u8;
        hdr[66..78].copy_from_slice(&s.settings.dialect_code);
        hdr[78] = s.settings.dictate_to_standard_written as u8;
        hdr[79] = s.personalization.visual_effects.to_bits();

        let mut off = 0usize;
        vfs.write_stream::<H, A>(store, cspace, main_cap, off, &hdr, alloc)?;
        off += BACKUP_HDR_WIRE_LEN;

        let mut ibuf = [0u8; BACKUP_ICON_WIRE_LEN];
        for i in 0..s.desktop_layout.icon_count {
            let ic = &s.desktop_layout.icons[i];
            ibuf[0] = ic.occupied as u8;
            ibuf[1..3].copy_from_slice(&ic.grid_col.to_le_bytes());
            ibuf[3..5].copy_from_slice(&ic.grid_row.to_le_bytes());
            ibuf[5..9].copy_from_slice(&ic.x_px.to_le_bytes());
            ibuf[9..13].copy_from_slice(&ic.y_px.to_le_bytes());
            ibuf[13] = ic.label_len as u8;
            ibuf[14..46].copy_from_slice(&ic.label);
            vfs.write_stream::<H, A>(store, cspace, main_cap, off, &ibuf, alloc)?;
            off += BACKUP_ICON_WIRE_LEN;
        }

        let mut tail = [0u8; BACKUP_TAIL_WIRE_LEN];
        tail[0] = s.wallpaper.fit as u8;
        tail[1..33].copy_from_slice(&s.wallpaper.asset_id_b3);
        tail[33..37].copy_from_slice(&(s.wallpaper.data_len as u32).to_le_bytes());
        tail[37..69].copy_from_slice(&bundle.bundle_digest_b3);
        vfs.write_stream::<H, A>(store, cspace, main_cap, off, &tail, alloc)?;
        Ok(())
    })();
    let _ = cspace.revoke(main_cap);
    write_main_res?;

    // 獨立寫入 `:wallpaper` 具名資產流（128-Byte 串流分塊）
    let wp_bytes = bundle.snapshot.wallpaper.bytes();
    if !wp_bytes.is_empty() {
        let wp_cap =
            vfs.open_stream::<H>(store, cspace, root_cap, BACKUP_VFS_WALLPAPER_PATH, create_rw)?;
        let wp_res = (|| -> Result<(), BackupError> {
            let mut written = 0usize;
            while written < wp_bytes.len() {
                let take = 128.min(wp_bytes.len() - written);
                vfs.write_stream::<H, A>(
                    store,
                    cspace,
                    wp_cap,
                    written,
                    &wp_bytes[written..written + take],
                    alloc,
                )?;
                written += take;
            }
            Ok(())
        })();
        let _ = cspace.revoke(wp_cap);
        wp_res?;
    }

    // 獨立寫入 `:digest` 具名摘要流供雲端增量比對
    let mut dig = [0u8; BACKUP_DIGEST_WIRE_LEN];
    dig[0..8].copy_from_slice(&bundle.snapshot.backup_id.to_le_bytes());
    dig[8..40].copy_from_slice(&bundle.bundle_digest_b3);
    let dig_cap =
        vfs.open_stream::<H>(store, cspace, root_cap, BACKUP_VFS_DIGEST_PATH, create_rw)?;
    let dres = vfs.write_stream::<H, A>(store, cspace, dig_cap, 0, &dig, alloc);
    let _ = cspace.revoke(dig_cap);
    dres?;

    Ok(())
}

/// O(1) 讀取 `:digest` 具名資料流取得 `(backup_id, bundle_digest_b3)` 供雲端同步比對
#[inline(never)]
pub fn read_backup_digest_from_vfs<H: ArchHal>(
    vfs: &mut VfsManager,
    store: &mut CowObjectStore,
    cspace: &mut CSpace,
    root_cap: CapHandle,
) -> Result<(u64, [u8; 32]), BackupError> {
    let dig_cap =
        vfs.open_stream::<H>(store, cspace, root_cap, BACKUP_VFS_DIGEST_PATH, VfsOpenFlags::READ)?;
    let mut buf = [0u8; BACKUP_DIGEST_WIRE_LEN];
    let rres = (|| -> Result<(), BackupError> {
        if vfs.stream_len(store, cspace, dig_cap)? != BACKUP_DIGEST_WIRE_LEN {
            return Err(BackupError::TruncatedBundle);
        }
        if !read_exact_vfs_stream::<H>(vfs, store, cspace, dig_cap, 0, &mut buf)? {
            return Err(BackupError::TruncatedBundle);
        }
        Ok(())
    })();
    let _ = cspace.revoke(dig_cap);
    rres?;

    let backup_id = u64::from_le_bytes([
        buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
    ]);
    let mut b3 = [0u8; 32];
    b3.copy_from_slice(&buf[8..40]);
    Ok((backup_id, b3))
}

/// 自加密 CoW VFS 多具名資料流讀取完整備份封包、驗證 BLAKE3 完整性並依目標螢幕解析度夾緊桌面格局
#[inline(never)]
pub fn restore_backup_bundle_from_vfs<H: ArchHal>(
    vfs: &mut VfsManager,
    store: &mut CowObjectStore,
    cspace: &mut CSpace,
    root_cap: CapHandle,
    target_display_width: u32,
    target_display_height: u32,
) -> Result<SystemBackupSnapshot, BackupError> {
    let main_cap =
        vfs.open_stream::<H>(store, cspace, root_cap, BACKUP_VFS_MAIN_PATH, VfsOpenFlags::READ)?;

    let mut bundle = BackupBundle {
        magic: [0u8; 8],
        version: 0,
        snapshot: SystemBackupSnapshot {
            backup_id: 0,
            created_epoch: 0,
            settings: SystemSettingsState::new(),
            personalization: PersonalizationState::new(),
            desktop_layout: DesktopLayoutState::new(1024, 768),
            wallpaper: WallpaperAsset::new(WallpaperFitMode::Fill, &[]),
        },
        bundle_digest_b3: [0u8; 32],
    };

    let main_res = (|| -> Result<(), BackupError> {
        let total_len = vfs.stream_len(store, cspace, main_cap)?;
        if total_len < BACKUP_HDR_WIRE_LEN + BACKUP_TAIL_WIRE_LEN {
            return Err(BackupError::TruncatedBundle);
        }

        let mut hdr = [0u8; BACKUP_HDR_WIRE_LEN];
        if !read_exact_vfs_stream::<H>(vfs, store, cspace, main_cap, 0, &mut hdr)? {
            return Err(BackupError::TruncatedBundle);
        }

        bundle.magic.copy_from_slice(&hdr[0..8]);
        bundle.version = u16::from_le_bytes([hdr[8], hdr[9]]);
        if bundle.magic != BACKUP_MAGIC {
            return Err(BackupError::InvalidMagic);
        }
        if bundle.version != BACKUP_FORMAT_VERSION {
            return Err(BackupError::UnsupportedVersion(bundle.version));
        }

        let icon_count = hdr[61] as usize;
        if icon_count > MAX_DESKTOP_ICONS {
            return Err(BackupError::SchemaMismatch);
        }
        let expected_len = BACKUP_HDR_WIRE_LEN + icon_count * BACKUP_ICON_WIRE_LEN + BACKUP_TAIL_WIRE_LEN;
        if total_len < expected_len {
            return Err(BackupError::TruncatedBundle);
        }

        let s = &mut bundle.snapshot;
        s.backup_id = u64::from_le_bytes([
            hdr[10], hdr[11], hdr[12], hdr[13], hdr[14], hdr[15], hdr[16], hdr[17],
        ]);
        s.created_epoch = u64::from_le_bytes([
            hdr[18], hdr[19], hdr[20], hdr[21], hdr[22], hdr[23], hdr[24], hdr[25],
        ]);
        s.settings.locale_code.copy_from_slice(&hdr[26..34]);
        s.settings.dialect_code.copy_from_slice(&hdr[66..78]);
        s.settings.dictate_to_standard_written = hdr[78] != 0;
        s.personalization.visual_effects = VisualEffectsConfig::from_bits(hdr[79]);
        s.settings.ui_scale_percent = u16::from_le_bytes([hdr[34], hdr[35]]);
        s.settings.auto_lock_seconds = u32::from_le_bytes([hdr[36], hdr[37], hdr[38], hdr[39]]);
        s.settings.notifications_enabled = hdr[40] != 0;
        s.settings.font_smoothing = hdr[41] != 0;

        s.personalization.theme = decode_theme_mode(hdr[42]).ok_or(BackupError::SchemaMismatch)?;
        s.personalization.primary_rgb.copy_from_slice(&hdr[62..65]);
        s.personalization.accent_rgb.copy_from_slice(&hdr[43..46]);
        s.personalization.show_seconds_on_clock = hdr[46] != 0;
        s.personalization.dock_auto_hide = hdr[47] != 0;

        s.desktop_layout.screen_width = u32::from_le_bytes([hdr[48], hdr[49], hdr[50], hdr[51]]);
        s.desktop_layout.screen_height = u32::from_le_bytes([hdr[52], hdr[53], hdr[54], hdr[55]]);
        s.desktop_layout.grid_cols = u16::from_le_bytes([hdr[56], hdr[57]]);
        s.desktop_layout.grid_rows = u16::from_le_bytes([hdr[58], hdr[59]]);
        s.desktop_layout.active_workspace = hdr[60];
        s.desktop_layout.profile_tag = LayoutProfileTag::from_u8(hdr[65]).ok_or(BackupError::SchemaMismatch)?;
        s.desktop_layout.icon_count = icon_count;

        let mut off = BACKUP_HDR_WIRE_LEN;
        let mut ibuf = [0u8; BACKUP_ICON_WIRE_LEN];
        for i in 0..icon_count {
            if !read_exact_vfs_stream::<H>(vfs, store, cspace, main_cap, off, &mut ibuf)? {
                return Err(BackupError::TruncatedBundle);
            }
            let label_len = ibuf[13] as usize;
            if label_len > MAX_LABEL_BYTES {
                return Err(BackupError::SchemaMismatch);
            }
            let mut label = [0u8; MAX_LABEL_BYTES];
            label.copy_from_slice(&ibuf[14..46]);
            s.desktop_layout.icons[i] = DesktopIconSlot {
                occupied: ibuf[0] != 0,
                grid_col: u16::from_le_bytes([ibuf[1], ibuf[2]]),
                grid_row: u16::from_le_bytes([ibuf[3], ibuf[4]]),
                x_px: i32::from_le_bytes([ibuf[5], ibuf[6], ibuf[7], ibuf[8]]),
                y_px: i32::from_le_bytes([ibuf[9], ibuf[10], ibuf[11], ibuf[12]]),
                label_len,
                label,
            };
            off += BACKUP_ICON_WIRE_LEN;
        }

        let mut tail = [0u8; BACKUP_TAIL_WIRE_LEN];
        if !read_exact_vfs_stream::<H>(vfs, store, cspace, main_cap, off, &mut tail)? {
            return Err(BackupError::TruncatedBundle);
        }
        s.wallpaper.fit = decode_wallpaper_fit(tail[0]).ok_or(BackupError::SchemaMismatch)?;
        s.wallpaper.asset_id_b3.copy_from_slice(&tail[1..33]);
        let wp_len = u32::from_le_bytes([tail[33], tail[34], tail[35], tail[36]]) as usize;
        if wp_len > MAX_WALLPAPER_BYTES {
            return Err(BackupError::WallpaperTooLarge);
        }
        s.wallpaper.data_len = wp_len;
        s.wallpaper.data.fill(0);
        bundle.bundle_digest_b3.copy_from_slice(&tail[37..69]);
        Ok(())
    })();
    let _ = cspace.revoke(main_cap);
    main_res?;

    let wp_len = bundle.snapshot.wallpaper.data_len;
    if wp_len > 0 {
        let wp_cap = vfs.open_stream::<H>(
            store,
            cspace,
            root_cap,
            BACKUP_VFS_WALLPAPER_PATH,
            VfsOpenFlags::READ,
        )?;
        let wp_res = (|| -> Result<(), BackupError> {
            if vfs.stream_len(store, cspace, wp_cap)? != wp_len {
                return Err(BackupError::TruncatedBundle);
            }
            let mut done = 0usize;
            while done < wp_len {
                let take = 128.min(wp_len - done);
                if !read_exact_vfs_stream::<H>(
                    vfs,
                    store,
                    cspace,
                    wp_cap,
                    done,
                    &mut bundle.snapshot.wallpaper.data[done..done + take],
                )? {
                    return Err(BackupError::TruncatedBundle);
                }
                done += take;
            }
            Ok(())
        })();
        let _ = cspace.revoke(wp_cap);
        wp_res?;
    }

    bundle.verify_and_restore(target_display_width, target_display_height)
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Step11MdmBackupReport {
    pub lock_persisted_across_reload: bool,
    pub replay_blocked_after_reload: bool,
    pub revoked_display_caps: usize,
    pub lockscreen_takeover_ok: bool,
    pub restored_clamp_x: i32,
    pub restored_clamp_y: i32,
    pub wallpaper_tamper_blocked: bool,
    pub frames_reclaimed: bool,
}

#[inline(never)]
fn run_step11b_mdm_stage<H: ArchHal, A: FrameAllocator>(
    vfs: &mut VfsManager,
    store: &mut CowObjectStore,
    fbm: &mut FramebufferManager,
    root_cap: CapHandle,
    alloc: &mut A,
) -> Result<(bool, bool, usize, bool), &'static str> {
    let dev_id = [0x42u8; 16];
    let policy_key = [0xA5u8; 32];
    let mut mdm = MdmController::new(dev_id, policy_key);

    let desktop_pt_root =
        create_isolated_user_pt::<H, A>(alloc).map_err(|_| "alloc mdm desktop pt_root failed")?;

    let mut rt = KERNEL_RUNTIME.lock();
    let KernelRuntime {
        ref mut cspaces,
        ref mut vmars,
        ..
    } = *rt;

    // 1. 鑄造 MDM 管理控制碼、桌面顯存根控制碼 (+ 本地唯讀子控制碼) 及跨進程桌面控制碼 (cspaces[1])
    let admin_cap = mdm
        .mint_admin_cap(
            &mut cspaces[0],
            CapRights::READ
                .union(CapRights::WRITE)
                .union(CapRights::DERIVE)
                .union(CapRights::REVOKE),
        )
        .map_err(|_| "mint mdm admin cap failed")?;

    let desktop_root_fb_cap = fbm
        .mint_display_cap(
            &mut cspaces[0],
            CapRights::READ
                .union(CapRights::WRITE)
                .union(CapRights::DERIVE)
                .union(CapRights::GRANT)
                .union(CapRights::REVOKE),
        )
        .map_err(|_| "mint desktop root fb cap failed")?;
    let _local_observer_cap = cspaces[0]
        .derive(desktop_root_fb_cap, CapRights::READ)
        .map_err(|_| "derive local fb observer cap failed")?;
    let desktop_user_fb_cap = {
        let (left, right) = cspaces.split_at_mut(1);
        transfer_cap(
            &left[0],
            &mut right[0],
            desktop_root_fb_cap,
            CapRights::READ.union(CapRights::WRITE),
        )
        .map_err(|_| "transfer desktop fb cap failed")?
    };

    // 2. 桌面進程掛載線性顯存至 User-Mode VMAR (64 MiB 視窗涵蓋所有高解析度顯存)
    vmars[0]
        .vmar
        .reset(USER_SPACE_BASE, 0x0400_0000, VmarFlags::NONE);
    fbm.map_into_user_vmar::<H, A>(
        &cspaces[1],
        desktop_user_fb_cap,
        &mut vmars[0].vmar,
        USER_DEFAULT_FB_WC_VADDR,
        desktop_pt_root,
        alloc,
    )
    .map_err(|_| "desktop initial map_into_user_vmar failed")?;

    // 3. 觸發遠端鎖定指令 (seq = 1) -> 寫入加密 CoW VFS 並即時撤銷桌面顯存映射、輪換世代、授權鎖屏服務
    let lock_cmd = MdmCommandEnvelope::new_signed(
        &policy_key,
        dev_id,
        1,
        1733900000,
        MdmCommandKind::LockDevice,
        true,
        true,
        "MDM LOCKED - CONTACT ADMIN",
    )
    .map_err(|_| "sign mdm lock command failed")?;

    let outcome = apply_mdm_command_with_lockscreen_and_vfs::<H, A>(
        &mut mdm,
        vfs,
        store,
        fbm,
        &mut cspaces[0],
        admin_cap,
        root_cap,
        Some(desktop_root_fb_cap),
        &mut vmars[0].vmar,
        USER_DEFAULT_FB_WC_VADDR,
        desktop_pt_root,
        &lock_cmd,
        alloc,
    )
    .map_err(|_| "apply_mdm_command_with_lockscreen_and_vfs failed")?;

    if outcome.new_state != MdmLockState::RemoteLocked || outcome.revoked_display_caps != 2 {
        return Err("mdm lockstate or cascade display revoke count mismatch");
    }

    // 確認桌面進程頁表已拔除，且跨進程舊顯存控制碼因世代輪換被 O(1) 拒絕重新掛載
    if PageTableWalker::translate::<H>(desktop_pt_root, H::mmu_mode(), USER_DEFAULT_FB_WC_VADDR)
        .is_ok()
    {
        return Err("desktop VRAM mapping still active after MDM lock");
    }
    if fbm
        .map_into_user_vmar::<H, A>(
            &cspaces[1],
            desktop_user_fb_cap,
            &mut vmars[0].vmar,
            USER_DEFAULT_FB_WC_VADDR,
            desktop_pt_root,
            alloc,
        )
        .is_ok()
    {
        return Err("stale cross-CSpace desktop fb cap was not invalidated");
    }

    // 確認新鑄造之鎖屏顯存控制碼可成功接管顯存（隨即卸載保持乾淨）
    let lock_cap = outcome
        .lockscreen_fb_cap
        .ok_or("missing trusted lockscreen fb cap")?;
    fbm.map_into_user_vmar::<H, A>(
        &cspaces[0],
        lock_cap,
        &mut vmars[0].vmar,
        USER_DEFAULT_FB_WC_VADDR,
        desktop_pt_root,
        alloc,
    )
    .map_err(|_| "trusted lockscreen failed to map VRAM")?;
    vmars[0]
        .vmar
        .unmap::<H>(USER_DEFAULT_FB_WC_VADDR, desktop_pt_root, H::mmu_mode())
        .map_err(|_| "unmap lockscreen preview failed")?;

    // 4. 模擬冷重開機：從加密 CoW VFS 重新載入 MdmController，確認鎖定狀態與防重放序號均持久化
    let mut reloaded = MdmController::load_from_vfs::<H>(
        dev_id,
        policy_key,
        vfs,
        store,
        &mut cspaces[0],
        root_cap,
    )
    .map_err(|_| "reload MDM state from CoW VFS failed")?;

    let lock_persisted = reloaded.lock_state() == MdmLockState::RemoteLocked
        && reloaded.last_accepted_seq() == 1
        && reloaded.is_lock_screen_active()
        && reloaded.is_user_input_blocked()
        && reloaded.lock_message_str() == "MDM LOCKED - CONTACT ADMIN";
    if !lock_persisted {
        return Err("reloaded MDM lock state mismatch");
    }

    let replay_blocked = matches!(
        reloaded.apply_command(&cspaces[0], admin_cap, &lock_cmd),
        Err(MdmError::ReplayRejected {
            expected_min_seq: 2,
            received_seq: 1,
        })
    );
    if !replay_blocked {
        return Err("reloaded MDM failed to reject seq=1 replay");
    }

    // 5. 發送合法解鎖指令 (seq = 2)，確認 `:lockmsg` 已 Crypto-Erase 且狀態回復 Unlocked
    let unlock_cmd = MdmCommandEnvelope::new_signed(
        &policy_key,
        dev_id,
        2,
        1733900060,
        MdmCommandKind::UnlockDevice,
        false,
        false,
        "",
    )
    .map_err(|_| "sign mdm unlock command failed")?;
    let unlock_out = apply_mdm_command_with_lockscreen_and_vfs::<H, A>(
        &mut reloaded,
        vfs,
        store,
        fbm,
        &mut cspaces[0],
        admin_cap,
        root_cap,
        None,
        &mut vmars[0].vmar,
        USER_DEFAULT_FB_WC_VADDR,
        desktop_pt_root,
        &unlock_cmd,
        alloc,
    )
    .map_err(|_| "apply MDM unlock + persist failed")?;
    if unlock_out.new_state != MdmLockState::Unlocked {
        return Err("MDM unlock state mismatch");
    }

    let msg_erased = matches!(
        vfs.open_stream::<H>(store, &mut cspaces[0], root_cap, MDM_VFS_LOCKMSG_PATH, VfsOpenFlags::READ),
        Err(VfsError::NotFound)
    );
    if !msg_erased {
        return Err("MDM unlock did not Crypto-Erase :lockmsg stream");
    }

    mdm.zeroize_keys();
    reloaded.zeroize_keys();
    Ok((
        lock_persisted,
        replay_blocked,
        outcome.revoked_display_caps,
        true,
    ))
}

#[inline(never)]
fn run_step11b_backup_stage<H: ArchHal, A: FrameAllocator>(
    vfs: &mut VfsManager,
    store: &mut CowObjectStore,
    root_cap: CapHandle,
    target_w: u32,
    target_h: u32,
    alloc: &mut A,
) -> Result<(i32, i32, bool), &'static str> {
    let mut rt = KERNEL_RUNTIME.lock();
    let cspace = &mut rt.cspaces[0];

    let mut layout = DesktopLayoutState::new(1920, 1080);
    layout
        .add_icon(
            DesktopIconSlot::from_label("Terminal", 0, 0, 48, 64)
                .map_err(|_| "create icon 0 failed")?,
        )
        .map_err(|_| "add icon 0 failed")?;
    layout
        .add_icon(
            DesktopIconSlot::from_label("CloudDocs", 11, 7, 1850, 1020)
                .map_err(|_| "create icon 1 failed")?,
        )
        .map_err(|_| "add icon 1 failed")?;

    let mut settings = SystemSettingsState::new();
    settings.locale_code[..5].copy_from_slice(b"zh-HK");
    settings.ui_scale_percent = 150;
    settings.auto_lock_seconds = 180;

    let mut perso = PersonalizationState::new();
    perso.theme = ThemeMode::Dark;
    perso.accent_rgb = [0x00, 0xE5, 0xFF];
    perso.show_seconds_on_clock = true;

    let wallpaper = WallpaperAsset::new(WallpaperFitMode::Fill, b"LIBERATE-WALLPAPER-B3-V1");
    let snap = SystemBackupSnapshot {
        backup_id: 20261211,
        created_epoch: 1733900100,
        settings,
        personalization: perso,
        desktop_layout: layout,
        wallpaper,
    };
    let bundle = BackupBundle::seal(snap);

    save_backup_bundle_to_vfs::<H, A>(&bundle, vfs, store, cspace, root_cap, alloc)
        .map_err(|_| "save_backup_bundle_to_vfs failed")?;

    let (fast_id, fast_b3) = read_backup_digest_from_vfs::<H>(vfs, store, cspace, root_cap)
        .map_err(|_| "read_backup_digest_from_vfs failed")?;
    if fast_id != 20261211 || !ct_eq_32(&fast_b3, &bundle.bundle_digest_b3) {
        return Err("backup :digest stream mismatch");
    }

    let restored = restore_backup_bundle_from_vfs::<H>(
        vfs, store, cspace, root_cap, target_w, target_h,
    )
    .map_err(|_| "restore_backup_bundle_from_vfs failed")?;

    let expected_x = (target_w as i32).saturating_sub(32).max(0);
    let expected_y = (target_h as i32).saturating_sub(32).max(0);
    if restored.settings.ui_scale_percent != 150
        || restored.personalization.theme != ThemeMode::Dark
        || restored.desktop_layout.icons[1].x_px != expected_x
        || restored.desktop_layout.icons[1].y_px != expected_y
        || restored.wallpaper.bytes() != b"LIBERATE-WALLPAPER-B3-V1"
    {
        return Err("restored snapshot settings/layout/wallpaper mismatch");
    }

    // 篡改 `:wallpaper` 具名資產流第 0 位元組 -> 驗證還原閘門必以 ChecksumMismatch 攔截
    let wp_cap = vfs
        .open_stream::<H>(
            store,
            cspace,
            root_cap,
            BACKUP_VFS_WALLPAPER_PATH,
            VfsOpenFlags::READ.union(VfsOpenFlags::WRITE),
        )
        .map_err(|_| "open :wallpaper for tamper test failed")?;
    let mut b0 = [0u8; 1];
    let _ = vfs.read_stream::<H>(store, cspace, wp_cap, 0, &mut b0);
    b0[0] ^= 0xFF;
    let tw = vfs.write_stream::<H, A>(store, cspace, wp_cap, 0, &b0, alloc);
    let _ = cspace.revoke(wp_cap);
    tw.map_err(|_| "write tamper byte to :wallpaper failed")?;

    let tamper_blocked = matches!(
        restore_backup_bundle_from_vfs::<H>(vfs, store, cspace, root_cap, target_w, target_h),
        Err(BackupError::ChecksumMismatch)
    );
    if !tamper_blocked {
        return Err("tampered :wallpaper stream was not blocked");
    }

    Ok((
        restored.desktop_layout.icons[1].x_px,
        restored.desktop_layout.icons[1].y_px,
        tamper_blocked,
    ))
}

/// 第 11B 步開機整合自檢：MDM 持久化＋鎖屏顯存世代撤銷＋雲端多流備份還原與篡改攔截
#[inline(never)]
pub fn run_step11b_mdm_backup_boot_test<H: ArchHal, A: FrameAllocator>(
    alloc: &mut A,
) -> Result<Step11MdmBackupReport, &'static str> {
    let _b = BOOT_TEST_MUTEX.lock();
    let _c = COW_TEST_MUTEX.lock();

    let mut store = COW_STORE.lock();
    store.reset();
    store.init_volume_kek::<H>(b"liberate-step11b-mdm-backup-kek-v1", 1);

    let mut vfs = VFS_MANAGER.lock();
    vfs.reset();

    let root_cap = {
        let mut rt = KERNEL_RUNTIME.lock();
        rt.reset();
        let rights = CapRights::READ
            .union(CapRights::WRITE)
            .union(CapRights::DERIVE)
            .union(CapRights::GRANT)
            .union(CapRights::REVOKE);
        vfs.mount(&mut rt.cspaces[0], 0, rights)
            .map_err(|_| "step11b vfs mount failed")?
    };

    let mut fbm = FRAMEBUFFER_MGR.lock();
    let mut temp_fb_frames: [PhysAddr; 2] = [0; 2];
    let mut used_temp_fb = false;

    if !fbm.is_mapped() {
        let f0 = alloc.alloc_frame_4k().ok_or("alloc temp fb frame 0 failed")?;
        let f1 = alloc.alloc_frame_4k().ok_or("alloc temp fb frame 1 failed")?;
        let _ = H::with_phys_frame_mut(f0, 12, |b| b.fill(0));
        let _ = H::with_phys_frame_mut(f1, 12, |b| b.fill(0));
        temp_fb_frames = [f0, f1];
        let pt_tmp = create_isolated_user_pt::<H, A>(alloc).map_err(|_| "alloc temp fb pt failed")?;
        let mock_info = FramebufferBootInfo {
            phys_base: f0,
            width: 64,
            height: 32,
            pitch: 256,
            bpp: 32,
            red_mask_size: 8,
            red_mask_shift: 16,
            green_mask_size: 8,
            green_mask_shift: 8,
            blue_mask_size: 8,
            blue_mask_shift: 0,
            source: FramebufferFirmwareSource::UefiGop,
        };
        fbm.init_and_map_wc::<H, A>(mock_info, Some(pt_tmp), KERNEL_FB_WC_VADDR, alloc)
            .map_err(|_| "init temp mock framebuffer failed")?;
        used_temp_fb = true;
    }

    let (disp_w, disp_h) = (fbm.info().width, fbm.info().height);

    let stage_res = (|| -> Result<Step11MdmBackupReport, &'static str> {
        let (lock_persisted, replay_blocked, revoked_caps, lock_takeover_ok) =
            run_step11b_mdm_stage::<H, A>(&mut vfs, &mut store, &mut fbm, root_cap, alloc)?;

        let (clamp_x, clamp_y, tamper_blocked) =
            run_step11b_backup_stage::<H, A>(&mut vfs, &mut store, root_cap, disp_w, disp_h, alloc)?;

        Ok(Step11MdmBackupReport {
            lock_persisted_across_reload: lock_persisted,
            replay_blocked_after_reload: replay_blocked,
            revoked_display_caps: revoked_caps,
            lockscreen_takeover_ok: lock_takeover_ok,
            restored_clamp_x: clamp_x,
            restored_clamp_y: clamp_y,
            wallpaper_tamper_blocked: tamper_blocked,
            frames_reclaimed: false,
        })
    })();

    store.reset_and_reclaim::<H, A>(alloc);
    let cow_reclaimed = store.active_physical_frames() == 0;
    vfs.reset();
    KERNEL_RUNTIME.lock().reset();

    if used_temp_fb {
        let _ = fbm.unmap_kernel_wc::<H>();
        for &p in &temp_fb_frames {
            if p != 0 {
                alloc.free_frame_4k(p);
            }
        }
    } else if fbm.is_mapped() {
        // 實機環境保留高半核 WC 顯存並為系統進程重鑄最新世代顯存控制碼
        let mut rt = KERNEL_RUNTIME.lock();
        let _ = fbm.mint_display_cap(
            &mut rt.cspaces[0],
            CapRights::READ
                .union(CapRights::WRITE)
                .union(CapRights::DERIVE)
                .union(CapRights::GRANT)
                .union(CapRights::REVOKE),
        );
    }

    let mut rep = stage_res?;
    if !cow_reclaimed {
        return Err("failed to reclaim CoW VFS frames after step11b");
    }
    rep.frames_reclaimed = true;
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_step11a_mdm_lock_unlock_and_replay_protection() {
        use crate::syscall::{BOOT_TEST_MUTEX, KERNEL_RUNTIME};

        let _guard = BOOT_TEST_MUTEX.lock();
        let mut rt = KERNEL_RUNTIME.lock();
        rt.reset();

        let key = [0x5Au8; 32];
        let dev_id = [0x11u8; 16];
        let mut mdm = MdmController::new(dev_id, key);
        assert_eq!(mdm.lock_state(), MdmLockState::Unlocked);
        assert!(!mdm.is_lock_screen_active());

        let admin_cap = mdm
            .mint_admin_cap(
                &mut rt.cspaces[0],
                CapRights::READ
                    .union(CapRights::WRITE)
                    .union(CapRights::DERIVE)
                    .union(CapRights::REVOKE),
            )
            .unwrap();
        let readonly_cap = rt.cspaces[0].derive(admin_cap, CapRights::READ).unwrap();
        let wrong_dev_cap = rt.cspaces[0]
            .mint(
                CapObject::MdmPolicy {
                    device_tag: 0xDEAD_BEEF_CAFE_BABE,
                },
                CapRights::READ.union(CapRights::WRITE),
            )
            .unwrap();

        let lock_cmd = MdmCommandEnvelope::new_signed(
            &key,
            dev_id,
            1,
            1700000000,
            MdmCommandKind::LockDevice,
            true,
            true,
            "Lost Device - Contact IT",
        )
        .unwrap();

        // 僅具 READ 權限或綁定錯裝置之控制碼均必遭 CSpace 拒絕
        assert_eq!(
            mdm.apply_command(&rt.cspaces[0], readonly_cap, &lock_cmd),
            Err(MdmError::UnauthorizedCapability)
        );
        assert_eq!(
            mdm.apply_command(&rt.cspaces[0], wrong_dev_cap, &lock_cmd),
            Err(MdmError::UnauthorizedCapability)
        );
        assert_eq!(mdm.lock_state(), MdmLockState::Unlocked);

        // 合法管理控制碼鎖定指令生效
        let st = mdm.apply_command(&rt.cspaces[0], admin_cap, &lock_cmd).unwrap();
        assert_eq!(st, MdmLockState::RemoteLocked);
        assert!(mdm.is_lock_screen_active());
        assert!(mdm.is_user_input_blocked());
        assert!(mdm.display_takeover_requested());
        assert_eq!(mdm.lock_message_str(), "Lost Device - Contact IT");

        // 重放舊序號 (seq = 1) 必須被拒絕
        assert_eq!(
            mdm.apply_command(&rt.cspaces[0], admin_cap, &lock_cmd),
            Err(MdmError::ReplayRejected {
                expected_min_seq: 2,
                received_seq: 1,
            })
        );

        // 合法解鎖指令 (seq = 2) 恢復正常狀態
        let unlock_cmd = MdmCommandEnvelope::new_signed(
            &key,
            dev_id,
            2,
            1700000100,
            MdmCommandKind::UnlockDevice,
            false,
            false,
            "",
        )
        .unwrap();
        assert_eq!(
            mdm.apply_command(&rt.cspaces[0], admin_cap, &unlock_cmd).unwrap(),
            MdmLockState::Unlocked
        );
        assert!(!mdm.is_lock_screen_active());
        assert!(!mdm.is_user_input_blocked());

        rt.reset();
    }

    #[test]
    fn verify_step11a_full_backup_bundle_restore_layout_clamp_and_tamper_detection() {
        let mut layout = DesktopLayoutState::new(1920, 1080);
        layout
            .add_icon(DesktopIconSlot::from_label("Terminal", 0, 0, 48, 64).unwrap())
            .unwrap();
        layout
            .add_icon(DesktopIconSlot::from_label("FarCornerDoc", 11, 7, 1850, 1020).unwrap())
            .unwrap();

        let mut settings = SystemSettingsState::new();
        settings.ui_scale_percent = 150;
        settings.auto_lock_seconds = 120;

        let mut perso = PersonalizationState::new();
        perso.theme = ThemeMode::Dark;
        perso.accent_rgb = [0xFF, 0x55, 0x00];
        perso.show_seconds_on_clock = true;

        let wallpaper = WallpaperAsset::new(WallpaperFitMode::Fill, b"PNG_WALLPAPER_PAYLOAD_V1");

        let snap = SystemBackupSnapshot {
            backup_id: 42,
            created_epoch: 1700000500,
            settings,
            personalization: perso,
            desktop_layout: layout,
            wallpaper,
        };

        let mut bundle = BackupBundle::seal(snap);

        // 還原至較小螢幕 (1024x768) 時自動夾緊越界座標，同時完整保留設定、個人化與桌布
        let restored = bundle.verify_and_restore(1024, 768).unwrap();
        assert_eq!(restored.settings.ui_scale_percent, 150);
        assert_eq!(restored.personalization.theme, ThemeMode::Dark);
        assert_eq!(restored.desktop_layout.screen_width, 1024);
        assert_eq!(restored.desktop_layout.screen_height, 768);
        assert_eq!(restored.desktop_layout.icons[1].x_px, 992);
        assert_eq!(restored.desktop_layout.icons[1].y_px, 736);
        assert_eq!(restored.wallpaper.bytes(), b"PNG_WALLPAPER_PAYLOAD_V1");
        assert!(restored.wallpaper.verify_integrity());

        // 篡改桌布像素或封包摘要時必被 ChecksumMismatch 攔截
        bundle.snapshot.wallpaper.data[0] ^= 0xFF;
        assert_eq!(
            bundle.verify_and_restore(1024, 768),
            Err(BackupError::ChecksumMismatch)
        );
    }

    struct Step11BumpAlloc {
        next: PhysAddr,
        freed: usize,
    }

    impl FrameAllocator for Step11BumpAlloc {
        fn alloc_frame_4k(&mut self) -> Option<PhysAddr> {
            let p = self.next;
            self.next += crate::vmm::PAGE_4K;
            let _ = kernel_hal::MockHal::with_phys_frame_mut(p, 12, |b| b.fill(0));
            Some(p)
        }

        fn free_frame_4k(&mut self, _paddr: PhysAddr) {
            self.freed += 1;
        }
    }

    #[test]
    fn verify_step11b_mdm_vfs_persistence_tamper_and_reboot_lock_enforcement() {
        use kernel_hal::MockHal;

        let _b = BOOT_TEST_MUTEX.lock();
        let _c = COW_TEST_MUTEX.lock();
        let mut alloc = Step11BumpAlloc {
            next: 0x0190_0000,
            freed: 0,
        };

        let mut rt = KERNEL_RUNTIME.lock();
        rt.reset();
        let mut store = COW_STORE.lock();
        store.reset();
        store.init_volume_kek::<MockHal>(b"step11b-mdm-persist-kek", 1);
        let mut vfs = VFS_MANAGER.lock();
        vfs.reset();
        let root_cap = vfs
            .mount(
                &mut rt.cspaces[0],
                0,
                CapRights::READ
                    .union(CapRights::WRITE)
                    .union(CapRights::DERIVE)
                    .union(CapRights::GRANT)
                    .union(CapRights::REVOKE),
            )
            .unwrap();

        let dev_id = [0x77u8; 16];
        let key = [0x33u8; 32];
        let mut mdm = MdmController::new(dev_id, key);
        let admin_cap = mdm
            .mint_admin_cap(&mut rt.cspaces[0], CapRights::READ.union(CapRights::WRITE))
            .unwrap();

        let lock_cmd = MdmCommandEnvelope::new_signed(
            &key,
            dev_id,
            1,
            1733900500,
            MdmCommandKind::LockDevice,
            true,
            true,
            "FIND-MY LOCKED",
        )
        .unwrap();
        mdm.apply_command(&rt.cspaces[0], admin_cap, &lock_cmd)
            .unwrap();
        mdm.persist_to_vfs::<MockHal, _>(&mut vfs, &mut store, &mut rt.cspaces[0], root_cap, &mut alloc)
            .unwrap();

        // 驗證冷載入成功
        let reloaded = MdmController::load_from_vfs::<MockHal>(
            dev_id,
            key,
            &mut vfs,
            &mut store,
            &mut rt.cspaces[0],
            root_cap,
        )
        .unwrap();
        assert_eq!(reloaded.lock_state(), MdmLockState::RemoteLocked);
        assert_eq!(reloaded.lock_message_str(), "FIND-MY LOCKED");

        // 篡改 `:lockmsg` 具名流內容 -> 跨流 BLAKE3 驗證必以 InvalidSignature 攔截
        let mcap = vfs
            .open_stream::<MockHal>(
                &mut store,
                &mut rt.cspaces[0],
                root_cap,
                MDM_VFS_LOCKMSG_PATH,
                VfsOpenFlags::READ.union(VfsOpenFlags::WRITE),
            )
            .unwrap();
        vfs.write_stream::<MockHal, _>(&mut store, &rt.cspaces[0], mcap, 0, b"X", &mut alloc)
            .unwrap();
        let _ = rt.cspaces[0].revoke(mcap);

        assert_eq!(
            MdmController::load_from_vfs::<MockHal>(
                dev_id,
                key,
                &mut vfs,
                &mut store,
                &mut rt.cspaces[0],
                root_cap
            ),
            Err(MdmError::InvalidSignature)
        );

        store.reset_and_reclaim::<MockHal, _>(&mut alloc);
        assert_eq!(store.active_physical_frames(), 0);
        vfs.reset();
        rt.reset();
    }

    #[test]
    fn verify_step11b_end_to_end_mdm_lockscreen_and_multistream_cloud_backup() {
        use kernel_hal::MockHal;

        let mut alloc = Step11BumpAlloc {
            next: 0x0198_0000,
            freed: 0,
        };
        let rep = run_step11b_mdm_backup_boot_test::<MockHal, _>(&mut alloc)
            .expect("Step 11B end-to-end MDM + lockscreen VRAM revoke + cloud backup test failed");
        assert!(rep.lock_persisted_across_reload);
        assert!(rep.replay_blocked_after_reload);
        assert_eq!(rep.revoked_display_caps, 2);
        assert!(rep.lockscreen_takeover_ok);
        assert_eq!(rep.restored_clamp_x, 32);
        assert_eq!(rep.restored_clamp_y, 0);
        assert!(rep.wallpaper_tamper_blocked);
        assert!(rep.frames_reclaimed);
    }


    #[test]
    fn verify_step13a_liberate_palette_defaults_and_cross_profile_layout_tag() {
        let perso = PersonalizationState::new();
        assert_eq!(perso.primary_rgb, [0x36, 0x35, 0x59]);
        assert_eq!(perso.accent_rgb, [0xFF, 0xDE, 0x59]);

        let mut pc_layout = DesktopLayoutState::new(1920, 1080);
        pc_layout.profile_tag = LayoutProfileTag::DesktopFreeform;
        pc_layout
            .add_icon(DesktopIconSlot::from_label("VisualStudio", 2, 1, 320, 180).unwrap())
            .unwrap();

        let snap = SystemBackupSnapshot {
            backup_id: 1301,
            created_epoch: 1765400000,
            settings: SystemSettingsState::new(),
            personalization: perso,
            desktop_layout: pc_layout,
            wallpaper: WallpaperAsset::new(WallpaperFitMode::Fill, b"LIBERATE-TWILIGHT-WP"),
        };
        let bundle = BackupBundle::seal(snap);

        // 還原至車載 HMI 組態時：保留 #363559/#FFDE59 品牌配色與桌布，但自動隔離傳統桌面圖示
        let car_restored = bundle
            .verify_and_restore_for_profile(1280, 480, LayoutProfileTag::AutomotiveHmi)
            .unwrap();
        assert_eq!(car_restored.personalization.primary_rgb, [0x36, 0x35, 0x59]);
        assert_eq!(car_restored.personalization.accent_rgb, [0xFF, 0xDE, 0x59]);
        assert_eq!(car_restored.wallpaper.bytes(), b"LIBERATE-TWILIGHT-WP");
        assert_eq!(car_restored.desktop_layout.profile_tag, LayoutProfileTag::AutomotiveHmi);
        assert_eq!(car_restored.desktop_layout.icon_count, 0);
    }


    #[test]
    fn verify_language_and_dialect_cloud_backup_vfs_roundtrip() {
        use kernel_hal::MockHal;

        let _b = BOOT_TEST_MUTEX.lock();
        let _c = COW_TEST_MUTEX.lock();
        let mut alloc = Step11BumpAlloc {
            next: 0x01A2_0000,
            freed: 0,
        };

        let mut rt = KERNEL_RUNTIME.lock();
        rt.reset();
        let mut store = COW_STORE.lock();
        store.reset();
        store.init_volume_kek::<MockHal>(b"dialect-cloud-backup-kek-v1", 1);
        let mut vfs = VFS_MANAGER.lock();
        vfs.reset();
        let root_cap = vfs
            .mount(
                &mut rt.cspaces[0],
                0,
                CapRights::READ
                    .union(CapRights::WRITE)
                    .union(CapRights::DERIVE)
                    .union(CapRights::GRANT)
                    .union(CapRights::REVOKE),
            )
            .unwrap();

        // 測試 1：儲存韓文書面語 (ko-KR) + 濟州語方言 (jje-KR) 至加密 CoW VFS 並讀回
        let mut settings = SystemSettingsState::new();
        settings.set_language_profile(LanguageProfile::new(LocaleId::KoKr, DialectId::JjeKr));
        let snap_ko = SystemBackupSnapshot {
            backup_id: 8801,
            created_epoch: 1765450000,
            settings,
            personalization: PersonalizationState::new(),
            desktop_layout: DesktopLayoutState::new(1920, 1080),
            wallpaper: WallpaperAsset::new(WallpaperFitMode::Fill, b"JEJU-AURORA-WP"),
        };
        let bundle_ko = BackupBundle::seal(snap_ko);
        save_backup_bundle_to_vfs::<MockHal, _>(
            &bundle_ko,
            &mut vfs,
            &mut store,
            &mut rt.cspaces[0],
            root_cap,
            &mut alloc,
        )
        .unwrap();

        let restored_ko = restore_backup_bundle_from_vfs::<MockHal>(
            &mut vfs,
            &mut store,
            &mut rt.cspaces[0],
            root_cap,
            1024,
            768,
        )
        .unwrap();
        assert_eq!(
            restored_ko.settings.language_profile(),
            LanguageProfile::new(LocaleId::KoKr, DialectId::JjeKr)
        );

        // 測試 2：覆寫儲存日文書面語 (ja-JP) + 關西腔方言 (ja-kansai) 並跨組態還原至車載介面
        let mut settings_ja = SystemSettingsState::new();
        settings_ja.set_language_profile(LanguageProfile::new(LocaleId::JaJp, DialectId::JaKansai));
        let bundle_ja = BackupBundle::seal(SystemBackupSnapshot {
            backup_id: 8802,
            created_epoch: 1765450200,
            settings: settings_ja,
            personalization: PersonalizationState::new(),
            desktop_layout: DesktopLayoutState::new(1920, 1080),
            wallpaper: WallpaperAsset::new(WallpaperFitMode::Fill, b"OSAKA-NIGHT-WP"),
        });
        let car_ja = bundle_ja
            .verify_and_restore_for_profile(1280, 480, LayoutProfileTag::AutomotiveHmi)
            .unwrap();
        assert_eq!(
            car_ja.settings.language_profile(),
            LanguageProfile::new(LocaleId::JaJp, DialectId::JaKansai)
        );

        store.reset_and_reclaim::<MockHal, _>(&mut alloc);
        vfs.reset();
        rt.reset();
    }

}
