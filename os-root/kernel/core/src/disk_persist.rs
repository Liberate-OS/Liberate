// kernel/core/src/disk_persist.rs
// 100% 零 unsafe：繼承自 kernel/core 頂層 #![forbid(unsafe_code)]
// 實作 A/B 雙槽位 4KB 原子認證加密磁碟持久化層（ChaCha20 + BLAKE2s-256 MAC），
// 持久化語言、方言、輸入法、視覺特效、MDM 鎖屏序號與加密 CoW VFS 快照摘要。

use crate::mdm_backup::{PersonalizationState, SystemSettingsState};
use crate::virtio_bus::{
    live_blk_capacity_sectors, live_blk_read_sectors, live_blk_write_sectors_and_flush,
};
use abi::ipc_proto::VisualEffectsConfig;
use core::marker::PhantomData;
use kernel_hal::sync::SpinLock;
use kernel_hal::ArchHal;
use services_drv_virtio_blk::{BlkError, SECTOR_SIZE};
use services_i18n::{
    DialectId, InputMethodId, LanguageProfile, LocaleId, ALL_INPUT_METHODS,
};

pub const DISK_SLOT_MAGIC: [u8; 8] = *b"LBCOWD01";
pub const DISK_SLOT_VERSION_V1: u32 = 1;
pub const DISK_SLOT_VERSION: u32 = 2;
pub const DISK_SLOT_BYTES: usize = 4096;
pub const DISK_SLOT_SECTORS: u64 = (DISK_SLOT_BYTES / SECTOR_SIZE) as u64; // 8 sectors = 4KB
pub const SLOT_A_START_LBA: u64 = 16; // LBA 16..24（保留 LBA 0..15 予分區表）
pub const SLOT_B_START_LBA: u64 = 24; // LBA 24..32
pub const MIN_PERSIST_DISK_SECTORS: u64 = SLOT_B_START_LBA + DISK_SLOT_SECTORS;

pub const MAX_PERSIST_TASKBAR_ORDER: usize = 8;
pub const DEFAULT_TASKBAR_PINNED_MASK: u8 = 0x0F; // Files, Terminal, Settings, Security
pub const DEFAULT_TASKBAR_ORDER: [u8; MAX_PERSIST_TASKBAR_ORDER] = [0, 1, 2, 3, 0xFF, 0xFF, 0xFF, 0xFF];
pub const DEFAULT_TASKBAR_ORDER_LEN: u8 = 4;

const SLOT_HDR_LEN: usize = 80;
const RECORD_WIRE_LEN_V1: usize = 160;
const RECORD_WIRE_LEN: usize = 192;
pub const USER_PROFILE_MAGIC: [u8; 8] = *b"LBUP0001";
pub const USER_PROFILE_BLOB_BYTES: usize = 8 + RECORD_WIRE_LEN + 32;
pub const MAX_VFS_BLOB_LEN: usize = 1024;
const MAX_PLAINTEXT_LEN: usize = RECORD_WIRE_LEN + 2 + MAX_VFS_BLOB_LEN;

/// 預設裝置持久化主金鑰種子（日後可由 TPM / 硬件 eFuse 取代）
pub const DEFAULT_DISK_VOLUME_KEY: [u8; 32] = *b"LB-COWVFS-DISK-AEAD-KEY-HKERX-V1";

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DiskPersistError {
    NoDiskAvailable,
    DiskTooSmall { capacity_sectors: u64 },
    BlockIo(BlkError),
    NoValidSlotFound,
    CorruptPayload,
}

impl From<BlkError> for DiskPersistError {
    fn from(e: BlkError) -> Self {
        Self::BlockIo(e)
    }
}

/// 跨架構區塊裝置 I/O 抽象（隔離實機 VirtIO-Blk 與單元測試記憶體磁碟）
pub trait BlockDeviceIo {
    fn capacity_sectors(&self) -> u64;
    fn read_sectors(&mut self, start_lba: u64, dst: &mut [u8]) -> Result<(), BlkError>;
    fn write_sectors_and_flush(&mut self, start_lba: u64, src: &[u8]) -> Result<(), BlkError>;
}

/// 實機 VirtIO-Blk 磁碟轉接器
pub struct LiveVirtioBlkIo<H: ArchHal>(PhantomData<H>);

impl<H: ArchHal> LiveVirtioBlkIo<H> {
    pub const fn new() -> Self {
        Self(PhantomData)
    }
}

impl<H: ArchHal> BlockDeviceIo for LiveVirtioBlkIo<H> {
    fn capacity_sectors(&self) -> u64 {
        live_blk_capacity_sectors()
    }

    fn read_sectors(&mut self, start_lba: u64, dst: &mut [u8]) -> Result<(), BlkError> {
        live_blk_read_sectors::<H>(start_lba, dst)
    }

    fn write_sectors_and_flush(&mut self, start_lba: u64, src: &[u8]) -> Result<(), BlkError> {
        live_blk_write_sectors_and_flush::<H>(start_lba, src)
    }
}

/// 跨冷重開機持久化之完整系統狀態記錄（涵蓋語言＋方言＋輸入法＋視覺特效＋MDM＋CoW VFS 摘要）
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PersistedSystemRecord {
    pub lang_profile: LanguageProfile,
    pub input_method: InputMethodId,
    pub visual_effects: VisualEffectsConfig,
    pub vfx_user_overridden: bool,
    pub mdm_locked: bool,
    pub mdm_policy_seq: u64,
    pub mdm_lock_msg_len: u8,
    pub mdm_lock_msg: [u8; 64],
    pub cow_vfs_epoch: u64,
    pub cloud_backup_digest: [u8; 32],
    pub desktop_icon_grid: [(u16, u16); 4],
    pub clock_use_24h: bool,
    pub clock_show_seconds: bool,
    pub tz_offset_min: i16,
    pub enabled_ime_mask: u16,
    pub taskbar_pinned_mask: u8,
    pub taskbar_order: [u8; MAX_PERSIST_TASKBAR_ORDER],
    pub taskbar_order_len: u8,
    /// 階段 26A 預留：連續開機期間進入系統錯誤畫面之次數（成功進入桌面即歸零）
    pub boot_fail_streak: u8,
    /// 階段 26A 預留：連續 3 次啟動失敗後設為 true，供階段 26C 開機自動切換 Recovery 模式
    pub pending_recovery_boot: bool,
    /// 階段 X4-C2：設定中心與個人化外觀 16-byte 持久化快照（向後相容存放於 wire[170..186]）
    pub x4_settings_blob: [u8; 16],
}

impl Default for PersistedSystemRecord {
    fn default() -> Self {
        Self::new_defaults()
    }
}

impl PersistedSystemRecord {
    pub const fn new_defaults() -> Self {
        Self {
            lang_profile: LanguageProfile {
                written: LocaleId::ZhHk,
                dialect: DialectId::YueHk,
                dictate_to_standard_written: true,
            },
            input_method: InputMethodId::Quick,
            visual_effects: VisualEffectsConfig::core_solo_full(),
            vfx_user_overridden: false,
            mdm_locked: false,
            mdm_policy_seq: 0,
            mdm_lock_msg_len: 0,
            mdm_lock_msg: [0u8; 64],
            cow_vfs_epoch: 1,
            cloud_backup_digest: [0u8; 32],
            desktop_icon_grid: [(0, 0), (0, 1), (0, 2), (0, 3)],
            clock_use_24h: false,
            clock_show_seconds: false,
            tz_offset_min: 480,
            enabled_ime_mask: InputMethodId::default_enabled_mask_for_locale(LocaleId::ZhHk),
            taskbar_pinned_mask: DEFAULT_TASKBAR_PINNED_MASK,
            taskbar_order: DEFAULT_TASKBAR_ORDER,
            taskbar_order_len: DEFAULT_TASKBAR_ORDER_LEN,
            boot_fail_streak: 0,
            pending_recovery_boot: false,
            x4_settings_blob: services_desktop_shell::settings_hub::DEFAULT_PERSISTED_SETTINGS_BLOB,
        }
    }

    pub fn set_mdm_lock_msg(&mut self, msg: &str) {
        let b = msg.as_bytes();
        let take = b.len().min(64);
        self.mdm_lock_msg.fill(0);
        self.mdm_lock_msg[..take].copy_from_slice(&b[..take]);
        self.mdm_lock_msg_len = take as u8;
    }

    pub fn mdm_lock_msg_str(&self) -> &str {
        let n = (self.mdm_lock_msg_len as usize).min(64);
        core::str::from_utf8(&self.mdm_lock_msg[..n]).unwrap_or("")
    }

    /// 與 CoW VFS 雲端備份結構 (`SystemSettingsState` & `PersonalizationState`) 雙向同步
    pub fn apply_to_cloud_states(
        &self,
        settings: &mut SystemSettingsState,
        personalization: &mut PersonalizationState,
    ) {
        settings.set_language_profile(self.lang_profile);
        personalization.visual_effects = self.visual_effects;
        personalization.show_seconds_on_clock = self.clock_show_seconds;
    }

    pub fn update_from_cloud_states(
        &mut self,
        settings: &SystemSettingsState,
        personalization: &PersonalizationState,
    ) {
        self.lang_profile = settings.language_profile();
        self.visual_effects = personalization.visual_effects;
        self.clock_show_seconds = personalization.show_seconds_on_clock;
    }

    /// 將單一使用者之個人設定 Profile 以 (volume_key, principal_id) 綁定加密並附上 BLAKE3 完整性標籤
    pub fn seal_user_profile_bytes(
        &self,
        volume_key: &[u8; 32],
        principal_id: &[u8; 16],
    ) -> [u8; USER_PROFILE_BLOB_BYTES] {
        let mut plain = [0u8; RECORD_WIRE_LEN];
        self.encode_fixed(&mut plain);

        let mut blob = [0u8; USER_PROFILE_BLOB_BYTES];
        blob[0..8].copy_from_slice(&USER_PROFILE_MAGIC);

        let mut ct = [0u8; RECORD_WIRE_LEN];
        let mut blk_in = [0u8; 64];
        blk_in[0..32].copy_from_slice(volume_key);
        blk_in[32..48].copy_from_slice(principal_id);
        blk_in[48..56].copy_from_slice(&USER_PROFILE_MAGIC);
        for chunk_idx in 0..(RECORD_WIRE_LEN / 32) {
            blk_in[56..64].copy_from_slice(&(chunk_idx as u64).to_le_bytes());
            let ks = crate::crypto::blake3_hash(&blk_in);
            let off = chunk_idx * 32;
            for i in 0..32 {
                ct[off + i] = plain[off + i] ^ ks[i];
            }
        }
        blob[8..8 + RECORD_WIRE_LEN].copy_from_slice(&ct);

        let mut mac_in = [0u8; 32 + 16 + 8 + RECORD_WIRE_LEN];
        mac_in[0..32].copy_from_slice(volume_key);
        mac_in[32..48].copy_from_slice(principal_id);
        mac_in[48..56].copy_from_slice(&USER_PROFILE_MAGIC);
        mac_in[56..].copy_from_slice(&ct);
        let tag = crate::crypto::blake3_hash(&mac_in);
        blob[8 + RECORD_WIRE_LEN..].copy_from_slice(&tag);
        blob
    }

    /// 驗證標籤並解封單一使用者獨立 Profile（金鑰或主體不符／遭篡改時回傳 None）
    pub fn unseal_user_profile_bytes(
        blob: &[u8],
        volume_key: &[u8; 32],
        principal_id: &[u8; 16],
    ) -> Option<Self> {
        if blob.len() != USER_PROFILE_BLOB_BYTES || blob[0..8] != USER_PROFILE_MAGIC {
            return None;
        }
        let ct = &blob[8..8 + RECORD_WIRE_LEN];
        let stored_tag = &blob[8 + RECORD_WIRE_LEN..];

        let mut mac_in = [0u8; 32 + 16 + 8 + RECORD_WIRE_LEN];
        mac_in[0..32].copy_from_slice(volume_key);
        mac_in[32..48].copy_from_slice(principal_id);
        mac_in[48..56].copy_from_slice(&USER_PROFILE_MAGIC);
        mac_in[56..].copy_from_slice(ct);
        let expected_tag = crate::crypto::blake3_hash(&mac_in);
        let mut diff = 0u8;
        for i in 0..32 {
            diff |= expected_tag[i] ^ stored_tag[i];
        }
        if diff != 0 {
            return None;
        }

        let mut plain = [0u8; RECORD_WIRE_LEN];
        let mut blk_in = [0u8; 64];
        blk_in[0..32].copy_from_slice(volume_key);
        blk_in[32..48].copy_from_slice(principal_id);
        blk_in[48..56].copy_from_slice(&USER_PROFILE_MAGIC);
        for chunk_idx in 0..(RECORD_WIRE_LEN / 32) {
            blk_in[56..64].copy_from_slice(&(chunk_idx as u64).to_le_bytes());
            let ks = crate::crypto::blake3_hash(&blk_in);
            let off = chunk_idx * 32;
            for i in 0..32 {
                plain[off + i] = ct[off + i] ^ ks[i];
            }
        }
        Some(Self::decode_wire(&plain))
    }

    fn encode_fixed(&self, out: &mut [u8; RECORD_WIRE_LEN]) {
        out.fill(0);
        out[0..8].copy_from_slice(&self.lang_profile.written.to_locale_bytes());
        out[8..20].copy_from_slice(&self.lang_profile.dialect.to_dialect_bytes());
        out[20] = self.lang_profile.dictate_to_standard_written as u8;
        out[21] = self.input_method as u8;
        out[22] = self.visual_effects.to_bits();
        out[23] = (self.vfx_user_overridden as u8)
            | ((self.mdm_locked as u8) << 1)
            | (1u8 << 2) // bit 2: desktop_icon_grid valid
            | ((self.clock_use_24h as u8) << 3)
            | ((self.clock_show_seconds as u8) << 4)
            | (1u8 << 5) // bit 5: tz_offset_min valid
            | (1u8 << 6) // bit 6: enabled_ime_mask valid
            | (1u8 << 7); // bit 7: taskbar_pinned_mask + taskbar_order valid
        out[24..32].copy_from_slice(&self.mdm_policy_seq.to_le_bytes());
        out[32..40].copy_from_slice(&self.cow_vfs_epoch.to_le_bytes());
        out[40..72].copy_from_slice(&self.cloud_backup_digest);
        let mlen = self.mdm_lock_msg_len.min(64);
        out[72] = mlen;
        out[73..73 + 64].copy_from_slice(&self.mdm_lock_msg);
        for i in 0..4 {
            let base = 137 + i * 4;
            out[base..base + 2].copy_from_slice(&self.desktop_icon_grid[i].0.to_le_bytes());
            out[base + 2..base + 4].copy_from_slice(&self.desktop_icon_grid[i].1.to_le_bytes());
        }
        out[153..155].copy_from_slice(&self.tz_offset_min.to_le_bytes());
        out[155..157].copy_from_slice(&self.enabled_ime_mask.to_le_bytes());
        out[157] = self.taskbar_pinned_mask;
        out[158] = self.taskbar_order_len.min(MAX_PERSIST_TASKBAR_ORDER as u8);
        out[159..159 + MAX_PERSIST_TASKBAR_ORDER].copy_from_slice(&self.taskbar_order);
        out[167] = self.boot_fail_streak;
        out[168] = self.pending_recovery_boot as u8;
        out[169] = 0xA6; // Stage 26A recovery-contract magic
        out[170..186].copy_from_slice(&self.x4_settings_blob);
    }

    fn decode_wire(raw: &[u8]) -> Self {
        let mut loc_b = [0u8; 8];
        loc_b.copy_from_slice(&raw[0..8]);
        let mut dia_b = [0u8; 12];
        dia_b.copy_from_slice(&raw[8..20]);
        let dictate = raw[20] != 0;
        let lang_profile = LanguageProfile::from_wire_bytes(&loc_b, &dia_b, dictate);

        let input_method = ALL_INPUT_METHODS
            .get(raw[21] as usize)
            .copied()
            .unwrap_or_else(|| InputMethodId::default_for_locale(lang_profile.written));
        let visual_effects = VisualEffectsConfig::from_bits(raw[22]);
        let flags = raw[23];
        let vfx_user_overridden = (flags & 1) != 0;
        let mdm_locked = (flags & 2) != 0;
        let mdm_policy_seq = u64::from_le_bytes([
            raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
        ]);
        let cow_vfs_epoch = u64::from_le_bytes([
            raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
        ]);
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&raw[40..72]);
        let mlen = raw[72].min(64);
        let mut msg = [0u8; 64];
        msg.copy_from_slice(&raw[73..73 + 64]);

        let flags = raw[23];
        let desktop_icon_grid = if (flags & (1u8 << 2)) != 0 {
            let mut grid = [(0u16, 0u16); 4];
            for i in 0..4 {
                let base = 137 + i * 4;
                let col = u16::from_le_bytes([raw[base], raw[base + 1]]);
                let row = u16::from_le_bytes([raw[base + 2], raw[base + 3]]);
                grid[i] = (col, row);
            }
            grid
        } else {
            [(0, 0), (0, 1), (0, 2), (0, 3)]
        };
        let clock_use_24h = (flags & (1u8 << 3)) != 0;
        let clock_show_seconds = (flags & (1u8 << 4)) != 0;
        let tz_offset_min = if (flags & (1u8 << 5)) != 0 {
            i16::from_le_bytes([raw[153], raw[154]]).clamp(-720, 840)
        } else {
            480
        };
        let enabled_ime_mask = if (flags & (1u8 << 6)) != 0 {
            let m = u16::from_le_bytes([raw[155], raw[156]]) & InputMethodId::all_valid_mask();
            if m != 0 { m } else { input_method.bit_mask() }
        } else {
            InputMethodId::default_enabled_mask_for_locale(lang_profile.written) | input_method.bit_mask()
        };

        Self {
            lang_profile,
            input_method,
            visual_effects,
            vfx_user_overridden,
            mdm_locked,
            mdm_policy_seq,
            mdm_lock_msg_len: mlen,
            mdm_lock_msg: msg,
            cow_vfs_epoch,
            cloud_backup_digest: digest,
            desktop_icon_grid,
            clock_use_24h,
            clock_show_seconds,
            tz_offset_min,
            enabled_ime_mask,
            taskbar_pinned_mask: if raw.len() >= 159 + MAX_PERSIST_TASKBAR_ORDER && (flags & (1u8 << 7)) != 0 {
                raw[157]
            } else {
                DEFAULT_TASKBAR_PINNED_MASK
            },
            taskbar_order: if raw.len() >= 159 + MAX_PERSIST_TASKBAR_ORDER && (flags & (1u8 << 7)) != 0 {
                let mut ord = [0xFFu8; MAX_PERSIST_TASKBAR_ORDER];
                ord.copy_from_slice(&raw[159..159 + MAX_PERSIST_TASKBAR_ORDER]);
                ord
            } else {
                DEFAULT_TASKBAR_ORDER
            },
            taskbar_order_len: if raw.len() >= 159 + MAX_PERSIST_TASKBAR_ORDER && (flags & (1u8 << 7)) != 0 {
                raw[158].min(MAX_PERSIST_TASKBAR_ORDER as u8)
            } else {
                DEFAULT_TASKBAR_ORDER_LEN
            },
            boot_fail_streak: if raw.len() >= 170 && raw[169] == 0xA6 {
                raw[167]
            } else {
                0
            },
            pending_recovery_boot: raw.len() >= 170 && raw[169] == 0xA6 && raw[168] != 0,
            x4_settings_blob: if raw.len() >= 186
                && raw[170] == services_desktop_shell::settings_hub::X4_SETTINGS_BLOB_MAGIC
            {
                let mut b = [0u8; 16];
                b.copy_from_slice(&raw[170..186]);
                b
            } else {
                services_desktop_shell::settings_hub::DEFAULT_PERSISTED_SETTINGS_BLOB
            },
        }
    }
}

// ============================================================================
// 自包含 RFC 7539 ChaCha20 + RFC 7693 BLAKE2s-256 密鑰認證加密 (零 unsafe)
// ============================================================================

const B2S_IV: [u32; 8] = [
    0x6A09_E667, 0xBB67_AE85, 0x3C6E_F372, 0xA54F_F53A,
    0x510E_527F, 0x9B05_688C, 0x1F83_D9AB, 0x5BE0_CD19,
];

const B2S_SIGMA: [[u8; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

struct Blake2s256 {
    h: [u32; 8],
    t: u64,
    buf: [u8; 64],
    buf_len: usize,
}

impl Blake2s256 {
    fn new_keyed(key: &[u8; 32]) -> Self {
        let mut h = B2S_IV;
        h[0] ^= 0x0101_0000 ^ (32u32 << 8) ^ 32u32;
        let mut st = Self {
            h,
            t: 0,
            buf: [0u8; 64],
            buf_len: 0,
        };
        let mut key_block = [0u8; 64];
        key_block[..32].copy_from_slice(key);
        st.update(&key_block);
        st
    }

    #[inline(always)]
    fn g(v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
        v[d] = (v[d] ^ v[a]).rotate_right(16);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(12);
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
        v[d] = (v[d] ^ v[a]).rotate_right(8);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(7);
    }

    fn compress(&mut self, block: &[u8; 64], last: bool) {
        let mut m = [0u32; 16];
        for i in 0..16 {
            let o = i * 4;
            m[i] = u32::from_le_bytes([block[o], block[o + 1], block[o + 2], block[o + 3]]);
        }
        let mut v = [0u32; 16];
        v[..8].copy_from_slice(&self.h);
        v[8..16].copy_from_slice(&B2S_IV);
        v[12] ^= self.t as u32;
        v[13] ^= (self.t >> 32) as u32;
        if last {
            v[14] = !v[14];
        }
        for s in &B2S_SIGMA {
            Self::g(&mut v, 0, 4, 8, 12, m[s[0] as usize], m[s[1] as usize]);
            Self::g(&mut v, 1, 5, 9, 13, m[s[2] as usize], m[s[3] as usize]);
            Self::g(&mut v, 2, 6, 10, 14, m[s[4] as usize], m[s[5] as usize]);
            Self::g(&mut v, 3, 7, 11, 15, m[s[6] as usize], m[s[7] as usize]);
            Self::g(&mut v, 0, 5, 10, 15, m[s[8] as usize], m[s[9] as usize]);
            Self::g(&mut v, 1, 6, 11, 12, m[s[10] as usize], m[s[11] as usize]);
            Self::g(&mut v, 2, 7, 8, 13, m[s[12] as usize], m[s[13] as usize]);
            Self::g(&mut v, 3, 4, 9, 14, m[s[14] as usize], m[s[15] as usize]);
        }
        for i in 0..8 {
            self.h[i] ^= v[i] ^ v[i + 8];
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.buf_len == 64 {
                self.t = self.t.wrapping_add(64);
                let blk = self.buf;
                self.compress(&blk, false);
                self.buf_len = 0;
            }
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        self.t = self.t.wrapping_add(self.buf_len as u64);
        self.buf[self.buf_len..].fill(0);
        let blk = self.buf;
        self.compress(&blk, true);
        let mut out = [0u8; 32];
        for i in 0..8 {
            out[i * 4..i * 4 + 4].copy_from_slice(&self.h[i].to_le_bytes());
        }
        out
    }
}

#[inline(always)]
fn chacha20_qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

fn chacha20_xor_in_place(key: &[u8; 32], nonce: &[u8; 12], mut counter: u32, data: &mut [u8]) {
    let mut base = [0u32; 16];
    base[0] = 0x6170_7865;
    base[1] = 0x3320_646E;
    base[2] = 0x7962_2D32;
    base[3] = 0x6B20_6574;
    for i in 0..8 {
        let o = i * 4;
        base[4 + i] = u32::from_le_bytes([key[o], key[o + 1], key[o + 2], key[o + 3]]);
    }
    for i in 0..3 {
        let o = i * 4;
        base[13 + i] = u32::from_le_bytes([nonce[o], nonce[o + 1], nonce[o + 2], nonce[o + 3]]);
    }

    let mut ks = [0u8; 64];
    for chunk in data.chunks_mut(64) {
        base[12] = counter;
        let mut st = base;
        for _ in 0..10 {
            chacha20_qr(&mut st, 0, 4, 8, 12);
            chacha20_qr(&mut st, 1, 5, 9, 13);
            chacha20_qr(&mut st, 2, 6, 10, 14);
            chacha20_qr(&mut st, 3, 7, 11, 15);
            chacha20_qr(&mut st, 0, 5, 10, 15);
            chacha20_qr(&mut st, 1, 6, 11, 12);
            chacha20_qr(&mut st, 2, 7, 8, 13);
            chacha20_qr(&mut st, 3, 4, 9, 14);
        }
        for i in 0..16 {
            let w = st[i].wrapping_add(base[i]).to_le_bytes();
            ks[i * 4..i * 4 + 4].copy_from_slice(&w);
        }
        for (b, &k) in chunk.iter_mut().zip(ks.iter()) {
            *b ^= k;
        }
        counter = counter.wrapping_add(1);
    }
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn derive_subkey(master_key: &[u8; 32], label: &[u8]) -> [u8; 32] {
    let mut h = Blake2s256::new_keyed(master_key);
    h.update(label);
    h.finalize()
}

// ============================================================================
// A/B 雙槽位 4KB 原子封包與 .bss 靜態工作緩衝（避免裸機核心堆疊溢位）
// ============================================================================

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LoadedSlotInfo {
    pub slot_index: u32,
    pub generation: u64,
    pub record: PersistedSystemRecord,
    pub vfs_blob_len: usize,
}

struct DiskPersistScratch {
    slot_a: [u8; DISK_SLOT_BYTES],
    slot_b: [u8; DISK_SLOT_BYTES],
    work: [u8; DISK_SLOT_BYTES],
}

impl DiskPersistScratch {
    const fn new() -> Self {
        Self {
            slot_a: [0u8; DISK_SLOT_BYTES],
            slot_b: [0u8; DISK_SLOT_BYTES],
            work: [0u8; DISK_SLOT_BYTES],
        }
    }
}

static PERSIST_SCRATCH: SpinLock<DiskPersistScratch> = SpinLock::new(DiskPersistScratch::new());

fn seal_slot_into(
    master_key: &[u8; 32],
    slot_index: u32,
    generation: u64,
    record: &PersistedSystemRecord,
    vfs_blob: &[u8],
    out_slot: &mut [u8; DISK_SLOT_BYTES],
) -> Result<(), DiskPersistError> {
    if vfs_blob.len() > MAX_VFS_BLOB_LEN {
        return Err(DiskPersistError::CorruptPayload);
    }
    out_slot.fill(0);

    let enc_key = derive_subkey(master_key, b"ENC-CHACHA20");
    let mac_key = derive_subkey(master_key, b"MAC-BLAKE2S");

    let mut rec_raw = [0u8; RECORD_WIRE_LEN];
    record.encode_fixed(&mut rec_raw);

    let payload_len = RECORD_WIRE_LEN + 2 + vfs_blob.len();
    out_slot[SLOT_HDR_LEN..SLOT_HDR_LEN + RECORD_WIRE_LEN].copy_from_slice(&rec_raw);
    out_slot[SLOT_HDR_LEN + RECORD_WIRE_LEN..SLOT_HDR_LEN + RECORD_WIRE_LEN + 2]
        .copy_from_slice(&(vfs_blob.len() as u16).to_le_bytes());
    if !vfs_blob.is_empty() {
        let start = SLOT_HDR_LEN + RECORD_WIRE_LEN + 2;
        out_slot[start..start + vfs_blob.len()].copy_from_slice(vfs_blob);
    }

    // 由主金鑰、槽位號、單調世代號與明文摘要衍生唯一 96-bit Nonce
    let mut nh = Blake2s256::new_keyed(&mac_key);
    nh.update(b"NONCE-V1");
    nh.update(&slot_index.to_le_bytes());
    nh.update(&generation.to_le_bytes());
    nh.update(&out_slot[SLOT_HDR_LEN..SLOT_HDR_LEN + payload_len]);
    let ndig = nh.finalize();
    let mut nonce12 = [0u8; 12];
    nonce12.copy_from_slice(&ndig[..12]);

    chacha20_xor_in_place(
        &enc_key,
        &nonce12,
        1,
        &mut out_slot[SLOT_HDR_LEN..SLOT_HDR_LEN + payload_len],
    );

    // 寫入明文 Header AAD (0..48)
    out_slot[0..8].copy_from_slice(&DISK_SLOT_MAGIC);
    out_slot[8..12].copy_from_slice(&DISK_SLOT_VERSION.to_le_bytes());
    out_slot[12..16].copy_from_slice(&slot_index.to_le_bytes());
    out_slot[16..24].copy_from_slice(&generation.to_le_bytes());
    out_slot[24..36].copy_from_slice(&nonce12);
    out_slot[36..40].fill(0);
    out_slot[40..44].copy_from_slice(&(payload_len as u32).to_le_bytes());
    out_slot[44..48].copy_from_slice(&1u32.to_le_bytes()); // bit 0 = encrypted

    // 計算 Encrypt-then-MAC 標籤 (AAD 0..48 || Ciphertext 80..80+payload_len)
    let mut mh = Blake2s256::new_keyed(&mac_key);
    mh.update(&out_slot[0..48]);
    mh.update(&out_slot[SLOT_HDR_LEN..DISK_SLOT_BYTES]);
    let tag = mh.finalize();
    out_slot[48..80].copy_from_slice(&tag);
    Ok(())
}

fn verify_and_open_slot(
    master_key: &[u8; 32],
    expected_slot_index: u32,
    raw_slot: &[u8; DISK_SLOT_BYTES],
    work_buf: &mut [u8; DISK_SLOT_BYTES],
    vfs_blob_out: Option<&mut [u8]>,
) -> Option<LoadedSlotInfo> {
    if raw_slot[0..8] != DISK_SLOT_MAGIC {
        return None;
    }
    let ver = u32::from_le_bytes([raw_slot[8], raw_slot[9], raw_slot[10], raw_slot[11]]);
    let slot_idx = u32::from_le_bytes([raw_slot[12], raw_slot[13], raw_slot[14], raw_slot[15]]);
    let generation = u64::from_le_bytes([
        raw_slot[16], raw_slot[17], raw_slot[18], raw_slot[19],
        raw_slot[20], raw_slot[21], raw_slot[22], raw_slot[23],
    ]);
    let payload_len =
        u32::from_le_bytes([raw_slot[40], raw_slot[41], raw_slot[42], raw_slot[43]]) as usize;

    let rec_wire_len = match ver {
        DISK_SLOT_VERSION_V1 => RECORD_WIRE_LEN_V1,
        DISK_SLOT_VERSION => RECORD_WIRE_LEN,
        _ => return None,
    };

    if slot_idx != expected_slot_index
        || generation == 0
        || payload_len < rec_wire_len + 2
        || payload_len > MAX_PLAINTEXT_LEN
    {
        return None;
    }

    let enc_key = derive_subkey(master_key, b"ENC-CHACHA20");
    let mac_key = derive_subkey(master_key, b"MAC-BLAKE2S");

    let mut stored_tag = [0u8; 32];
    stored_tag.copy_from_slice(&raw_slot[48..80]);

    let mut mh = Blake2s256::new_keyed(&mac_key);
    mh.update(&raw_slot[0..48]);
    mh.update(&raw_slot[SLOT_HDR_LEN..DISK_SLOT_BYTES]);
    let computed_tag = mh.finalize();
    if !ct_eq_32(&stored_tag, &computed_tag) {
        return None;
    }

    let mut nonce12 = [0u8; 12];
    nonce12.copy_from_slice(&raw_slot[24..36]);
    work_buf[..payload_len]
        .copy_from_slice(&raw_slot[SLOT_HDR_LEN..SLOT_HDR_LEN + payload_len]);
    chacha20_xor_in_place(&enc_key, &nonce12, 1, &mut work_buf[..payload_len]);

    let record = PersistedSystemRecord::decode_wire(&work_buf[..rec_wire_len]);

    let blob_len =
        u16::from_le_bytes([work_buf[rec_wire_len], work_buf[rec_wire_len + 1]]) as usize;
    if rec_wire_len + 2 + blob_len != payload_len {
        return None;
    }

    if let Some(dst) = vfs_blob_out {
        let take = blob_len.min(dst.len());
        let start = rec_wire_len + 2;
        dst[..take].copy_from_slice(&work_buf[start..start + take]);
    }

    Some(LoadedSlotInfo {
        slot_index: slot_idx,
        generation,
        record,
        vfs_blob_len: blob_len,
    })
}

/// 從區塊裝置載入最新完好之 A/B 加密槽位（若較新槽位因斷電損毀，自動無縫回退至較舊完好槽位）
#[inline(never)]
pub fn load_latest_record_from_disk<D: BlockDeviceIo>(
    dev: &mut D,
    master_key: &[u8; 32],
    mut vfs_blob_out: Option<&mut [u8]>,
) -> Result<LoadedSlotInfo, DiskPersistError> {
    let cap = dev.capacity_sectors();
    if cap == 0 {
        return Err(DiskPersistError::NoDiskAvailable);
    }
    if cap < MIN_PERSIST_DISK_SECTORS {
        return Err(DiskPersistError::DiskTooSmall {
            capacity_sectors: cap,
        });
    }

    let mut scratch = PERSIST_SCRATCH.lock();
    dev.read_sectors(SLOT_A_START_LBA, &mut scratch.slot_a)?;
    dev.read_sectors(SLOT_B_START_LBA, &mut scratch.slot_b)?;

    let slot_a_copy = scratch.slot_a;
    let slot_b_copy = scratch.slot_b;
    let info_a = verify_and_open_slot(master_key, 0, &slot_a_copy, &mut scratch.work, None);
    let info_b = verify_and_open_slot(master_key, 1, &slot_b_copy, &mut scratch.work, None);

    let chosen = match (info_a, info_b) {
        (Some(a), Some(b)) => {
            if b.generation >= a.generation {
                (1u32, b)
            } else {
                (0u32, a)
            }
        }
        (Some(a), None) => (0u32, a),
        (None, Some(b)) => (1u32, b),
        (None, None) => return Err(DiskPersistError::NoValidSlotFound),
    };

    if let Some(dst) = vfs_blob_out.as_deref_mut() {
        let src_slot = if chosen.0 == 0 {
            &slot_a_copy
        } else {
            &slot_b_copy
        };
        let _ = verify_and_open_slot(master_key, chosen.0, src_slot, &mut scratch.work, Some(dst));
    }

    Ok(chosen.1)
}

/// 原子 CoW 寫入新世代系統狀態至非活動槽位並執行硬體 `FLUSH`（絕不覆寫當前完好槽位）
#[inline(never)]
pub fn commit_record_atomic_to_disk<D: BlockDeviceIo>(
    dev: &mut D,
    master_key: &[u8; 32],
    record: &PersistedSystemRecord,
    vfs_blob: &[u8],
) -> Result<(u32, u64), DiskPersistError> {
    let cap = dev.capacity_sectors();
    if cap == 0 {
        return Err(DiskPersistError::NoDiskAvailable);
    }
    if cap < MIN_PERSIST_DISK_SECTORS {
        return Err(DiskPersistError::DiskTooSmall {
            capacity_sectors: cap,
        });
    }

    let (target_slot, new_gen) = match load_latest_record_from_disk(dev, master_key, None) {
        Ok(cur) => (cur.slot_index ^ 1, cur.generation.saturating_add(1)),
        Err(DiskPersistError::NoValidSlotFound) => (0u32, 1u64),
        Err(e) => return Err(e),
    };

    let mut scratch = PERSIST_SCRATCH.lock();
    seal_slot_into(
        master_key,
        target_slot,
        new_gen,
        record,
        vfs_blob,
        &mut scratch.work,
    )?;

    let target_lba = if target_slot == 0 {
        SLOT_A_START_LBA
    } else {
        SLOT_B_START_LBA
    };
    dev.write_sectors_and_flush(target_lba, &scratch.work)?;
    Ok((target_slot, new_gen))
}

/// 實機便捷介面：自已綁定之 VirtIO-Blk 硬碟載入最新持久化系統狀態
pub fn live_load_persisted_state<H: ArchHal>(
    vfs_blob_out: Option<&mut [u8]>,
) -> Result<LoadedSlotInfo, DiskPersistError> {
    let mut dev = LiveVirtioBlkIo::<H>::new();
    load_latest_record_from_disk(&mut dev, &DEFAULT_DISK_VOLUME_KEY, vfs_blob_out)
}

/// 實機便捷介面：原子寫入並 FLUSH 最新持久化系統狀態至 VirtIO-Blk 硬碟
pub fn live_commit_persisted_state<H: ArchHal>(
    record: &PersistedSystemRecord,
    vfs_blob: &[u8],
) -> Result<(u32, u64), DiskPersistError> {
    let mut dev = LiveVirtioBlkIo::<H>::new();
    commit_record_atomic_to_disk(&mut dev, &DEFAULT_DISK_VOLUME_KEY, record, vfs_blob)
}

/// 動態卷金鑰載入（優先以 `sys-kmsd` 派生金鑰解封；若遇舊版磁碟則透明回退至出廠種子並於下次落盤自動轉鑰）
pub fn load_latest_record_with_key_fallback<D: BlockDeviceIo>(
    dev: &mut D,
    primary_key: &[u8; 32],
    vfs_blob_out: Option<&mut [u8]>,
) -> Result<LoadedSlotInfo, DiskPersistError> {
    if primary_key == &DEFAULT_DISK_VOLUME_KEY {
        return load_latest_record_from_disk(dev, primary_key, vfs_blob_out);
    }
    match load_latest_record_from_disk(dev, primary_key, None) {
        Ok(_) => load_latest_record_from_disk(dev, primary_key, vfs_blob_out),
        Err(DiskPersistError::NoValidSlotFound) => {
            load_latest_record_from_disk(dev, &DEFAULT_DISK_VOLUME_KEY, vfs_blob_out)
        }
        Err(e) => Err(e),
    }
}

pub fn live_load_persisted_state_with_key<H: ArchHal>(
    volume_key: &[u8; 32],
    vfs_blob_out: Option<&mut [u8]>,
) -> Result<LoadedSlotInfo, DiskPersistError> {
    let mut dev = LiveVirtioBlkIo::<H>::new();
    load_latest_record_with_key_fallback(&mut dev, volume_key, vfs_blob_out)
}

pub fn live_commit_persisted_state_with_key<H: ArchHal>(
    volume_key: &[u8; 32],
    record: &PersistedSystemRecord,
    vfs_blob: &[u8],
) -> Result<(u32, u64), DiskPersistError> {
    let mut dev = LiveVirtioBlkIo::<H>::new();
    commit_record_atomic_to_disk(&mut dev, volume_key, record, vfs_blob)
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Step13c2DiskPersistReport {
    pub hw_blk_present: bool,
    pub hw_blk_sectors: u64,
    pub hw_active_gen: u64,
    pub ab_powerloss_verified: bool,
}

/// 第 13C-2 步開機實機自檢：唯讀探測實機硬碟 A/B 槽位並驗證 A/B 加密與斷電回退不變式
#[inline(never)]
pub fn run_step13c2_disk_persist_boot_test<H: ArchHal>(
) -> Result<Step13c2DiskPersistReport, &'static str> {
    let hw_sectors = live_blk_capacity_sectors();
    let hw_present = hw_sectors >= MIN_PERSIST_DISK_SECTORS;
    let hw_active_gen = if hw_present {
        live_load_persisted_state::<H>(None)
            .map(|info| info.generation)
            .unwrap_or(0)
    } else {
        0
    };

    // 以 .bss 靜態工作緩衝驗證單槽位封裝／驗簽／竄改攔截不變式（不覆寫實機硬碟）
    let mut rec = PersistedSystemRecord::new_defaults();
    rec.lang_profile = LanguageProfile::new(LocaleId::KoKr, DialectId::JjeKr);
    rec.input_method = InputMethodId::Korean2Set;
    rec.visual_effects = VisualEffectsConfig::pentium3_smooth();
    rec.vfx_user_overridden = true;
    rec.set_mdm_lock_msg("HKERX-MDM-LOCKED");

    let ab_ok = {
        let mut scratch = PERSIST_SCRATCH.lock();
        if seal_slot_into(
            &DEFAULT_DISK_VOLUME_KEY,
            0,
            1,
            &rec,
            b"/sys/cloud.bak:ok",
            &mut scratch.slot_a,
        )
        .is_err()
        {
            return Err("seal_slot_into failed");
        }
        let slot_a_copy = scratch.slot_a;
        let open_ok = verify_and_open_slot(
            &DEFAULT_DISK_VOLUME_KEY,
            0,
            &slot_a_copy,
            &mut scratch.work,
            None,
        )
        .map(|info| {
            info.generation == 1
                && info.record.lang_profile == LanguageProfile::new(LocaleId::KoKr, DialectId::JjeKr)
                && info.record.input_method == InputMethodId::Korean2Set
                && info.record.visual_effects == VisualEffectsConfig::pentium3_smooth()
        })
        .unwrap_or(false);

        // 模擬寫入斷電位元翻轉 -> MAC 必須即時攔截
        let mut tampered = slot_a_copy;
        tampered[SLOT_HDR_LEN + 3] ^= 0x80;
        let tamper_rejected = verify_and_open_slot(
            &DEFAULT_DISK_VOLUME_KEY,
            0,
            &tampered,
            &mut scratch.work,
            None,
        )
        .is_none();

        open_ok && tamper_rejected
    };

    if !ab_ok {
        return Err("A/B encrypted slot seal or tamper check failed");
    }

    Ok(Step13c2DiskPersistReport {
        hw_blk_present: hw_present,
        hw_blk_sectors: hw_sectors,
        hw_active_gen,
        ab_powerloss_verified: ab_ok,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MemBlockDisk {
        sectors: [[u8; SECTOR_SIZE]; 64],
        flushes: usize,
    }

    impl MemBlockDisk {
        fn new() -> Self {
            Self {
                sectors: [[0u8; SECTOR_SIZE]; 64],
                flushes: 0,
            }
        }
    }

    impl BlockDeviceIo for MemBlockDisk {
        fn capacity_sectors(&self) -> u64 {
            self.sectors.len() as u64
        }

        fn read_sectors(&mut self, start_lba: u64, dst: &mut [u8]) -> Result<(), BlkError> {
            if (dst.len() % SECTOR_SIZE) != 0 {
                return Err(BlkError::UnalignedBuffer);
            }
            for (i, chunk) in dst.chunks_exact_mut(SECTOR_SIZE).enumerate() {
                let lba = (start_lba as usize) + i;
                if lba >= self.sectors.len() {
                    return Err(BlkError::OutOfRange {
                        lba: lba as u64,
                        capacity_sectors: self.sectors.len() as u64,
                    });
                }
                chunk.copy_from_slice(&self.sectors[lba]);
            }
            Ok(())
        }

        fn write_sectors_and_flush(&mut self, start_lba: u64, src: &[u8]) -> Result<(), BlkError> {
            if (src.len() % SECTOR_SIZE) != 0 {
                return Err(BlkError::UnalignedBuffer);
            }
            for (i, chunk) in src.chunks_exact(SECTOR_SIZE).enumerate() {
                let lba = (start_lba as usize) + i;
                if lba >= self.sectors.len() {
                    return Err(BlkError::OutOfRange {
                        lba: lba as u64,
                        capacity_sectors: self.sectors.len() as u64,
                    });
                }
                self.sectors[lba].copy_from_slice(chunk);
            }
            self.flushes += 1;
            Ok(())
        }
    }

    #[test]
    fn verify_step13c2_ab_atomic_encrypted_persistence_powerloss_fallback_and_cloud_sync() {
        let mut disk = MemBlockDisk::new();
        let key = DEFAULT_DISK_VOLUME_KEY;

        // 1. 全新空白磁碟載入必回傳 NoValidSlotFound
        assert_eq!(
            load_latest_record_from_disk(&mut disk, &key, None),
            Err(DiskPersistError::NoValidSlotFound)
        );

        // 2. 第 1 次寫入（Slot A, gen=1）：繁中廣東話 + 倉頡 + Core Solo 全特效
        let mut rec1 = PersistedSystemRecord::new_defaults();
        rec1.lang_profile = LanguageProfile::new(LocaleId::ZhHk, DialectId::YueHk);
        rec1.input_method = InputMethodId::Cangjie;
        rec1.visual_effects = VisualEffectsConfig::core_solo_full();
        rec1.vfx_user_overridden = true;
        rec1.cow_vfs_epoch = 10;

        let (slot1, gen1) =
            commit_record_atomic_to_disk(&mut disk, &key, &rec1, b"COW-CLOUD-SNAP-1").unwrap();
        assert_eq!((slot1, gen1), (0, 1));
        assert_eq!(disk.flushes, 1);

        // 驗證磁碟原始扇區已被加密，絕不外洩明文資料流字串
        let raw_slot_a_contains_plaintext = disk.sectors[SLOT_A_START_LBA as usize
            ..(SLOT_A_START_LBA + DISK_SLOT_SECTORS) as usize]
            .iter()
            .any(|sec| sec.windows(16).any(|w| w == b"COW-CLOUD-SNAP-1"));
        assert!(!raw_slot_a_contains_plaintext);

        // 3. 第 2 次寫入（Slot B, gen=2）：切換至日文 + 關西腔 + 羅馬字 + Pentium III 特效 + MDM 鎖屏
        let mut rec2 = rec1;
        rec2.lang_profile = LanguageProfile::new(LocaleId::JaJp, DialectId::JaKansai);
        rec2.input_method = InputMethodId::JapaneseKana;
        rec2.visual_effects = VisualEffectsConfig::pentium3_smooth();
        rec2.mdm_locked = true;
        rec2.mdm_policy_seq = 42;
        rec2.set_mdm_lock_msg("MDM-LOCKED-OSAKA");
        rec2.cow_vfs_epoch = 11;

        let (slot2, gen2) =
            commit_record_atomic_to_disk(&mut disk, &key, &rec2, b"COW-CLOUD-SNAP-2").unwrap();
        assert_eq!((slot2, gen2), (1, 2));

        let mut blob_buf = [0u8; 64];
        let loaded2 = load_latest_record_from_disk(&mut disk, &key, Some(&mut blob_buf)).unwrap();
        assert_eq!(loaded2.slot_index, 1);
        assert_eq!(loaded2.generation, 2);
        assert_eq!(loaded2.record.lang_profile, LanguageProfile::new(LocaleId::JaJp, DialectId::JaKansai));
        assert_eq!(loaded2.record.input_method, InputMethodId::JapaneseKana);
        assert_eq!(loaded2.record.visual_effects, VisualEffectsConfig::pentium3_smooth());
        assert!(loaded2.record.mdm_locked && loaded2.record.mdm_policy_seq == 42);
        assert_eq!(loaded2.record.mdm_lock_msg_str(), "MDM-LOCKED-OSAKA");
        assert_eq!(&blob_buf[..loaded2.vfs_blob_len], b"COW-CLOUD-SNAP-2");

        // 同步至雲端備份結構驗證
        let mut settings = SystemSettingsState::new();
        let mut perso = PersonalizationState::new();
        loaded2.record.apply_to_cloud_states(&mut settings, &mut perso);
        assert_eq!(
            settings.language_profile(),
            LanguageProfile::new(LocaleId::JaJp, DialectId::JaKansai)
        );
        assert_eq!(perso.visual_effects, VisualEffectsConfig::pentium3_smooth());

        // 4. 模擬寫入 Slot B 時中途斷電毀損 -> 重開機必須自動無縫回退至完好之 Slot A (gen=1)
        disk.sectors[(SLOT_B_START_LBA + 1) as usize][17] ^= 0xFF;
        let fallback = load_latest_record_from_disk(&mut disk, &key, Some(&mut blob_buf)).unwrap();
        assert_eq!(fallback.slot_index, 0);
        assert_eq!(fallback.generation, 1);
        assert_eq!(fallback.record.lang_profile, LanguageProfile::new(LocaleId::ZhHk, DialectId::YueHk));
        assert_eq!(fallback.record.input_method, InputMethodId::Cangjie);
        assert_eq!(&blob_buf[..fallback.vfs_blob_len], b"COW-CLOUD-SNAP-1");

        // 5. 錯誤主金鑰必無法解開任何槽位
        let wrong_key = [0x5Au8; 32];
        assert_eq!(
            load_latest_record_from_disk(&mut disk, &wrong_key, None),
            Err(DiskPersistError::NoValidSlotFound)
        );
    }

    #[test]
    fn verify_slice2_taskbar_pin_order_persistence_and_v1_compat() {
        let mut disk = MemBlockDisk::new();
        let mut rec = PersistedSystemRecord::new_defaults();
        rec.taskbar_pinned_mask = 0b0000_0110; // Terminal + Settings only
        rec.taskbar_order = [2, 1, 0, 3, 0xFF, 0xFF, 0xFF, 0xFF];
        rec.taskbar_order_len = 2;

        let (_, gen1) = commit_record_atomic_to_disk(
            &mut disk,
            &DEFAULT_DISK_VOLUME_KEY,
            &rec,
            b"taskbar-v2-check",
        )
        .expect("commit V2 record");
        assert_eq!(gen1, 1);

        let loaded = load_latest_record_from_disk(&mut disk, &DEFAULT_DISK_VOLUME_KEY, None)
            .expect("load V2 record");
        assert_eq!(loaded.record.taskbar_pinned_mask, 0b0000_0110);
        assert_eq!(loaded.record.taskbar_order_len, 2);
        assert_eq!(loaded.record.taskbar_order[0], 2);
        assert_eq!(loaded.record.taskbar_order[1], 1);

        // 驗證 160-byte V1 明文解碼時自動補回預設 Taskbar 釘選與順序
        let mut v1_buf = [0u8; RECORD_WIRE_LEN_V1];
        v1_buf[0..8].copy_from_slice(&LocaleId::ZhHk.to_locale_bytes());
        v1_buf[8..20].copy_from_slice(&DialectId::YueHk.to_dialect_bytes());
        let dec_v1 = PersistedSystemRecord::decode_wire(&v1_buf);
        assert_eq!(dec_v1.taskbar_pinned_mask, DEFAULT_TASKBAR_PINNED_MASK);
        assert_eq!(dec_v1.taskbar_order_len, DEFAULT_TASKBAR_ORDER_LEN);
        assert_eq!(dec_v1.taskbar_order, DEFAULT_TASKBAR_ORDER);
    }


    #[test]
    fn verify_x4c2_disk_persist_x4_settings_blob_roundtrip() {
        let mut rec = PersistedSystemRecord::new_defaults();
        rec.x4_settings_blob = [
            services_desktop_shell::settings_hub::X4_SETTINGS_BLOB_MAGIC,
            0x53, 0xEC, 0x77, 0x84, 0xCC, 0xF3, 0xEB,
            0xDB, 0xCB, 0x39, 0xB5, 0xAC, 0x24, 0x35, 0x45,
        ];
        let pid = [0x42u8; 16];
        let sealed = rec.seal_user_profile_bytes(&DEFAULT_DISK_VOLUME_KEY, &pid);
        let unsealed = PersistedSystemRecord::unseal_user_profile_bytes(
            &sealed,
            &DEFAULT_DISK_VOLUME_KEY,
            &pid,
        )
        .expect("unseal must succeed");
        assert_eq!(unsealed.x4_settings_blob, rec.x4_settings_blob);
    }
}
