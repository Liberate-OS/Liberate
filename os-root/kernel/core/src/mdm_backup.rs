// kernel/core/src/mdm_backup.rs
// 100% 零 unsafe：繼承自 kernel/core 頂層 #![forbid(unsafe_code)]

use crate::crypto::{blake3_hash, zeroize_bytes};
use crate::cspace::{CSpace, CapError, CapHandle, CapObject, CapRights};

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
    pub locale_code: [u8; 8],     // 例如 b"zh-HK\0\0\0"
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
        let mut locale_code = [0u8; 8];
        locale_code[0] = b'e';
        locale_code[1] = b'n';
        locale_code[2] = b'-';
        locale_code[3] = b'U';
        locale_code[4] = b'S';
        Self {
            locale_code,
            ui_scale_percent: 100,
            auto_lock_seconds: 300,
            notifications_enabled: true,
            font_smoothing: true,
        }
    }
}

/// 個人化偏好設定
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PersonalizationState {
    pub theme: ThemeMode,
    pub accent_rgb: [u8; 3],
    pub show_seconds_on_clock: bool,
    pub dock_auto_hide: bool,
}

impl Default for PersonalizationState {
    fn default() -> Self {
        Self::new()
    }
}

impl PersonalizationState {
    pub const fn new() -> Self {
        Self {
            theme: ThemeMode::SystemAuto,
            accent_rgb: [0x00, 0x99, 0xFF],
            show_seconds_on_clock: false,
            dock_auto_hide: false,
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
        push(&mut raw, &mut pos, &self.settings.ui_scale_percent.to_le_bytes());
        push(&mut raw, &mut pos, &self.settings.auto_lock_seconds.to_le_bytes());
        push(&mut raw, &mut pos, &[self.settings.notifications_enabled as u8, self.settings.font_smoothing as u8]);

        push(&mut raw, &mut pos, &[self.personalization.theme as u8]);
        push(&mut raw, &mut pos, &self.personalization.accent_rgb);
        push(&mut raw, &mut pos, &[self.personalization.show_seconds_on_clock as u8, self.personalization.dock_auto_hide as u8]);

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

    pub fn verify_and_restore(
        &self,
        target_display_width: u32,
        target_display_height: u32,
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
        restored.desktop_layout = restored
            .desktop_layout
            .clamped_for_display(target_display_width, target_display_height);
        Ok(restored)
    }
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
}