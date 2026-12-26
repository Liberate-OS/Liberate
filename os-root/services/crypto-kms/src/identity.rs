//! Liberate 統一身份與多帳戶金鑰信封契約（Step 25B-1）
//!
//! 設計重點（防鎖死）：
//! - **無硬性本地帳戶上限**：以 640-Byte 固定 Little-Endian 紀錄構成動態 `LBID` 目錄流（存於 LBFS `/sys/identity/accounts.lbid`），
//!   上層可以 `Vec<UserAccountRecord>` 無限擴充帳戶數，同時保持本 crate 100% `#![no_std]` 零 Heap 依賴。
//! - **預設管理員 `admin`**：`ADMIN_PRINCIPAL_ID`（`posix_uid = 1000`），預設支援免密開機自動登入以相容無頭實機測試，
//!   設密碼後自動切換為需驗證解封。
//! - **來源（`AccountAuthority`）與雲端連結（`LiberateIdLink`）正交分離**：
//!   - 支援本機帳戶（`Local`）、企業網域帳戶（`DirectoryAdLdap`：預留 Realm、UPN、`objectGUID` 與離線快取驗證槽）、
//!     聯邦單一登入（`FederatedSso`）與免密臨時訪客（`EphemeralGuest`）。
//!   - 任何本機或網域帳戶均可隨時綁定／解除綁定 **Liberate ID**，不改變 `principal_id`、`posix_uid`、家目錄或檔案加密金鑰。

use abi::ipc_proto::{tee_provider_from_u16, CipherSuiteId};
use abi::TeeProviderId;

use crate::{KmsError, SealedKeySlot};

pub const LBID_CATALOG_MAGIC: [u8; 4] = *b"LBID";
pub const LBID_CATALOG_VERSION: u16 = 1;
pub const LBID_CATALOG_HEADER_BYTES: usize = 32;

pub const SEALED_SLOT_WIRE_BYTES: usize = 84;
pub const ENVELOPE_FACTORS_PER_ACCOUNT: usize = 3;
pub const ACCOUNT_KEY_BUNDLE_WIRE_BYTES: usize =
    SEALED_SLOT_WIRE_BYTES * ENVELOPE_FACTORS_PER_ACCOUNT; // 252 Bytes
pub const ACCOUNT_RECORD_WIRE_BYTES: usize = 640;

pub const ADMIN_PRINCIPAL_ID: [u8; 16] = *b"LB-LOCAL-ADMIN01";
pub const GUEST_PRINCIPAL_ID: [u8; 16] = *b"LB-LOCAL-GUEST00";
pub const DEFAULT_ADMIN_UID: u32 = 1000;
pub const DEFAULT_DOMAIN_UID_BASE: u32 = 100_000;

/// Liberate ID 雲端同步能力位元遮罩
pub const LIBERATE_ID_SYNC_SETTINGS: u16 = 1 << 0;
pub const LIBERATE_ID_SYNC_DESKTOP_LAYOUT: u16 = 1 << 1;
pub const LIBERATE_ID_SYNC_WALLPAPER: u16 = 1 << 2;
pub const LIBERATE_ID_SYNC_IME_DICTIONARY: u16 = 1 << 3;
pub const LIBERATE_ID_SYNC_CLOUD_VAULT: u16 = 1 << 4;
pub const LIBERATE_ID_SYNC_DEFAULT_ALL: u16 = LIBERATE_ID_SYNC_SETTINGS
    | LIBERATE_ID_SYNC_DESKTOP_LAYOUT
    | LIBERATE_ID_SYNC_WALLPAPER
    | LIBERATE_ID_SYNC_IME_DICTIONARY;

/// 帳戶權威來源（與 Liberate ID 雲端連結正交）
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AccountAuthority {
    Local = 1,
    DirectoryAdLdap = 2,
    FederatedSso = 3,
    EphemeralGuest = 4,
}

impl AccountAuthority {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Local),
            2 => Some(Self::DirectoryAdLdap),
            3 => Some(Self::FederatedSso),
            4 => Some(Self::EphemeralGuest),
            _ => None,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Local => "Local",
            Self::DirectoryAdLdap => "AD/LDAP",
            Self::FederatedSso => "SSO",
            Self::EphemeralGuest => "Guest",
        }
    }
}

/// 系統權限角色
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AccountRole {
    Admin = 1,
    Standard = 2,
    DomainUser = 3,
    DomainAdmin = 4,
    Guest = 5,
}

impl AccountRole {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Admin),
            2 => Some(Self::Standard),
            3 => Some(Self::DomainUser),
            4 => Some(Self::DomainAdmin),
            5 => Some(Self::Guest),
            _ => None,
        }
    }

    pub const fn is_admin(self) -> bool {
        matches!(self, Self::Admin | Self::DomainAdmin)
    }
}

/// 保護同一把個人機密 DEK 之三組獨立解封因子槽位
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EnvelopeFactorKind {
    /// 主驗證因子：本地密碼／PIN，或 AD / LDAP 網域離線快取驗證金鑰
    PrimaryAuth = 0,
    /// 雲端連結因子：Liberate ID 通行權杖／Passkey 派生驗證器
    LiberateIdCloud = 1,
    /// 緊急救援因子：供 `recovery-env` 忘記密碼時無損救回個人加密卷之恢復金鑰
    RecoveryKey = 2,
}

impl EnvelopeFactorKind {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::PrimaryAuth),
            1 => Some(Self::LiberateIdCloud),
            2 => Some(Self::RecoveryKey),
            _ => None,
        }
    }
}

/// Active Directory / LDAP 企業網域綁定中繼資料預留結構
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DirectoryBindingInfo {
    pub realm_len: u8,
    pub realm: [u8; 47],
    pub upn_len: u8,
    pub upn: [u8; 63],
    pub object_guid: [u8; 16],
    pub offline_cache_allowed: bool,
}

impl DirectoryBindingInfo {
    pub const fn empty() -> Self {
        Self {
            realm_len: 0,
            realm: [0u8; 47],
            upn_len: 0,
            upn: [0u8; 63],
            object_guid: [0u8; 16],
            offline_cache_allowed: false,
        }
    }

    pub fn new(realm_str: &str, upn_str: &str, object_guid: [u8; 16], offline_cache: bool) -> Self {
        let mut info = Self::empty();
        let rb = realm_str.as_bytes();
        let rl = rb.len().min(47);
        info.realm[..rl].copy_from_slice(&rb[..rl]);
        info.realm_len = rl as u8;

        let ub = upn_str.as_bytes();
        let ul = ub.len().min(63);
        info.upn[..ul].copy_from_slice(&ub[..ul]);
        info.upn_len = ul as u8;

        info.object_guid = object_guid;
        info.offline_cache_allowed = offline_cache;
        info
    }

    pub fn realm_str(&self) -> &str {
        core::str::from_utf8(&self.realm[..(self.realm_len as usize).min(47)]).unwrap_or("")
    }

    pub fn upn_str(&self) -> &str {
        core::str::from_utf8(&self.upn[..(self.upn_len as usize).min(63)]).unwrap_or("")
    }
}

/// Liberate ID 雲端帳戶連結狀態（可隨時附加於本機帳戶或解除連結）
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LiberateIdLink {
    pub linked: bool,
    pub sync_flags: u16,
    pub token_epoch: u32,
    pub cloud_uuid: [u8; 16],
    pub handle_len: u8,
    pub handle: [u8; 47],
}

impl LiberateIdLink {
    pub const fn unlinked() -> Self {
        Self {
            linked: false,
            sync_flags: 0,
            token_epoch: 0,
            cloud_uuid: [0u8; 16],
            handle_len: 0,
            handle: [0u8; 47],
        }
    }

    pub fn linked_new(handle_str: &str, cloud_uuid: [u8; 16], sync_flags: u16, epoch: u32) -> Self {
        let mut l = Self::unlinked();
        l.linked = true;
        l.sync_flags = sync_flags;
        l.token_epoch = epoch;
        l.cloud_uuid = cloud_uuid;
        let hb = handle_str.as_bytes();
        let hl = hb.len().min(47);
        l.handle[..hl].copy_from_slice(&hb[..hl]);
        l.handle_len = hl as u8;
        l
    }

    pub fn handle_str(&self) -> &str {
        if !self.linked {
            return "";
        }
        core::str::from_utf8(&self.handle[..(self.handle_len as usize).min(47)]).unwrap_or("")
    }
}

pub fn encode_sealed_slot_wire(slot: &SealedKeySlot, out: &mut [u8]) -> bool {
    if out.len() < SEALED_SLOT_WIRE_BYTES {
        return false;
    }
    out[..SEALED_SLOT_WIRE_BYTES].fill(0);
    out[0] = slot.active as u8;
    out[2..4].copy_from_slice(&(slot.provider as u16).to_le_bytes());
    out[4..8].copy_from_slice(&slot.key_epoch.to_le_bytes());
    out[8..20].copy_from_slice(&slot.salt);
    out[20..52].copy_from_slice(&slot.wrapped_key);
    out[52..84].copy_from_slice(&slot.seal_tag);
    true
}

pub fn decode_sealed_slot_wire(src: &[u8]) -> Option<SealedKeySlot> {
    if src.len() < SEALED_SLOT_WIRE_BYTES {
        return None;
    }
    let active = src[0] != 0;
    let raw_prov = u16::from_le_bytes([src[2], src[3]]);
    let provider = if active {
        tee_provider_from_u16(raw_prov)?
    } else {
        tee_provider_from_u16(raw_prov).unwrap_or(TeeProviderId::CustomCryptoChip0)
    };
    let key_epoch = u32::from_le_bytes([src[4], src[5], src[6], src[7]]);
    let mut salt = [0u8; 12];
    salt.copy_from_slice(&src[8..20]);
    let mut wrapped_key = [0u8; 32];
    wrapped_key.copy_from_slice(&src[20..52]);
    let mut seal_tag = [0u8; 32];
    seal_tag.copy_from_slice(&src[52..84]);
    Some(SealedKeySlot {
        active,
        provider,
        key_epoch,
        salt,
        wrapped_key,
        seal_tag,
    })
}

/// 單一帳戶之多因子個人金鑰信封組（252 Bytes Wire）
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AccountKeyBundle {
    pub slots: [SealedKeySlot; ENVELOPE_FACTORS_PER_ACCOUNT],
}

impl AccountKeyBundle {
    pub const fn empty() -> Self {
        Self {
            slots: [SealedKeySlot::empty(); ENVELOPE_FACTORS_PER_ACCOUNT],
        }
    }

    pub const fn slot(&self, factor: EnvelopeFactorKind) -> &SealedKeySlot {
        &self.slots[factor as usize]
    }

    pub fn slot_mut(&mut self, factor: EnvelopeFactorKind) -> &mut SealedKeySlot {
        &mut self.slots[factor as usize]
    }

    pub fn encode_wire(&self, out: &mut [u8]) -> bool {
        if out.len() < ACCOUNT_KEY_BUNDLE_WIRE_BYTES {
            return false;
        }
        for i in 0..ENVELOPE_FACTORS_PER_ACCOUNT {
            let off = i * SEALED_SLOT_WIRE_BYTES;
            if !encode_sealed_slot_wire(&self.slots[i], &mut out[off..off + SEALED_SLOT_WIRE_BYTES])
            {
                return false;
            }
        }
        true
    }

    pub fn decode_wire(src: &[u8]) -> Option<Self> {
        if src.len() < ACCOUNT_KEY_BUNDLE_WIRE_BYTES {
            return None;
        }
        let mut slots = [SealedKeySlot::empty(); ENVELOPE_FACTORS_PER_ACCOUNT];
        for i in 0..ENVELOPE_FACTORS_PER_ACCOUNT {
            let off = i * SEALED_SLOT_WIRE_BYTES;
            slots[i] = decode_sealed_slot_wire(&src[off..off + SEALED_SLOT_WIRE_BYTES])?;
        }
        Some(Self { slots })
    }
}

/// 完整使用者帳戶持久化紀錄（640 Bytes 跨端序固定 Wire 區塊）
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct UserAccountRecord {
    pub principal_id: [u8; 16],
    pub posix_uid: u32,
    pub authority: AccountAuthority,
    pub role: AccountRole,
    pub enabled: bool,
    pub password_required: bool,
    pub auto_login: bool,
    pub developer_mode: bool,
    pub preferred_cipher: CipherSuiteId,
    pub avatar_color_idx: u8,
    pub username_len: u8,
    pub username: [u8; 31],
    pub display_name_len: u8,
    pub display_name: [u8; 47],
    pub home_dir_len: u8,
    pub home_dir: [u8; 47],
    pub directory: DirectoryBindingInfo,
    pub liberate_id: LiberateIdLink,
    pub password_hint_len: u8,
    pub password_hint: [u8; 35],
    pub key_bundle: AccountKeyBundle,
}

impl UserAccountRecord {
    /// 建立系統出廠預設管理員帳戶 `admin`（UID 1000，預設免密自動登入）
    pub fn new_default_admin(key_bundle: AccountKeyBundle) -> Self {
        Self::new_local(
            ADMIN_PRINCIPAL_ID,
            DEFAULT_ADMIN_UID,
            "admin",
            "Administrator",
            "/Users/admin",
            AccountRole::Admin,
            false,
            true,
            0,
            key_bundle,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_local(
        principal_id: [u8; 16],
        posix_uid: u32,
        username_str: &str,
        display_str: &str,
        home_str: &str,
        role: AccountRole,
        password_required: bool,
        auto_login: bool,
        avatar_color_idx: u8,
        key_bundle: AccountKeyBundle,
    ) -> Self {
        let mut rec = Self {
            principal_id,
            posix_uid,
            authority: AccountAuthority::Local,
            role,
            enabled: true,
            password_required,
            auto_login,
            developer_mode: false,
            preferred_cipher: CipherSuiteId::AES_256_XTS,
            avatar_color_idx,
            username_len: 0,
            username: [0u8; 31],
            display_name_len: 0,
            display_name: [0u8; 47],
            home_dir_len: 0,
            home_dir: [0u8; 47],
            directory: DirectoryBindingInfo::empty(),
            liberate_id: LiberateIdLink::unlinked(),
            password_hint_len: 0,
            password_hint: [0u8; 35],
            key_bundle,
        };
        rec.set_username(username_str);
        rec.set_display_name(display_str);
        rec.set_home_dir(home_str);
        rec
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_directory_ad_ldap(
        principal_id: [u8; 16],
        posix_uid: u32,
        username_str: &str,
        display_str: &str,
        home_str: &str,
        role: AccountRole,
        directory: DirectoryBindingInfo,
        key_bundle: AccountKeyBundle,
    ) -> Self {
        let mut rec = Self::new_local(
            principal_id,
            posix_uid,
            username_str,
            display_str,
            home_str,
            role,
            true,
            false,
            2,
            key_bundle,
        );
        rec.authority = AccountAuthority::DirectoryAdLdap;
        rec.directory = directory;
        rec
    }

    pub fn set_username(&mut self, s: &str) {
        self.username.fill(0);
        let b = s.as_bytes();
        let l = b.len().min(31);
        self.username[..l].copy_from_slice(&b[..l]);
        self.username_len = l as u8;
    }

    pub fn set_display_name(&mut self, s: &str) {
        self.display_name.fill(0);
        let b = s.as_bytes();
        let l = b.len().min(47);
        self.display_name[..l].copy_from_slice(&b[..l]);
        self.display_name_len = l as u8;
    }

    pub fn set_home_dir(&mut self, s: &str) {
        self.home_dir.fill(0);
        let b = s.as_bytes();
        let l = b.len().min(47);
        self.home_dir[..l].copy_from_slice(&b[..l]);
        self.home_dir_len = l as u8;
    }

    pub fn username_str(&self) -> &str {
        core::str::from_utf8(&self.username[..(self.username_len as usize).min(31)]).unwrap_or("")
    }

    pub fn display_name_str(&self) -> &str {
        core::str::from_utf8(&self.display_name[..(self.display_name_len as usize).min(47)])
            .unwrap_or("")
    }

    pub fn password_hint_str(&self) -> &str {
        let n = (self.password_hint_len as usize).min(self.password_hint.len());
        core::str::from_utf8(&self.password_hint[..n]).unwrap_or("")
    }

    pub fn set_password_hint(&mut self, hint: &str) {
        self.password_hint.fill(0);
        let trimmed = hint.trim();
        let b = trimmed.as_bytes();
        let mut n = b.len().min(self.password_hint.len());
        while n > 0 && !trimmed.is_char_boundary(n) {
            n -= 1;
        }
        self.password_hint[..n].copy_from_slice(&b[..n]);
        self.password_hint_len = n as u8;
    }

    pub fn home_dir_str(&self) -> &str {
        core::str::from_utf8(&self.home_dir[..(self.home_dir_len as usize).min(47)]).unwrap_or("")
    }

    pub fn link_liberate_id(&mut self, link: LiberateIdLink, cloud_slot: SealedKeySlot) {
        self.liberate_id = link;
        *self.key_bundle.slot_mut(EnvelopeFactorKind::LiberateIdCloud) = cloud_slot;
    }

    pub fn unlink_liberate_id(&mut self) {
        self.liberate_id = LiberateIdLink::unlinked();
        *self.key_bundle.slot_mut(EnvelopeFactorKind::LiberateIdCloud) = SealedKeySlot::empty();
    }

    pub fn encode_wire(&self, out: &mut [u8]) -> bool {
        if out.len() < ACCOUNT_RECORD_WIRE_BYTES {
            return false;
        }
        out[..ACCOUNT_RECORD_WIRE_BYTES].fill(0);
        out[0..16].copy_from_slice(&self.principal_id);
        out[16..20].copy_from_slice(&self.posix_uid.to_le_bytes());
        out[20] = self.authority as u8;
        out[21] = self.role as u8;
        let flags = (self.enabled as u8)
            | ((self.password_required as u8) << 1)
            | ((self.auto_login as u8) << 2)
            | ((self.liberate_id.linked as u8) << 3)
            | ((self.directory.offline_cache_allowed as u8) << 4)
            | ((self.developer_mode as u8) << 5);
        out[22] = flags;
        out[23] = self.avatar_color_idx;
        out[24] = self.username_len.min(31);
        out[25..56].copy_from_slice(&self.username);
        out[56] = self.display_name_len.min(47);
        out[57..104].copy_from_slice(&self.display_name);
        out[104] = self.home_dir_len.min(47);
        out[105..152].copy_from_slice(&self.home_dir);

        out[152] = self.directory.realm_len.min(47);
        out[153..200].copy_from_slice(&self.directory.realm);
        out[200] = self.directory.upn_len.min(63);
        out[201..264].copy_from_slice(&self.directory.upn);
        out[264..280].copy_from_slice(&self.directory.object_guid);

        out[280..282].copy_from_slice(&self.liberate_id.sync_flags.to_le_bytes());
        out[282..286].copy_from_slice(&self.liberate_id.token_epoch.to_le_bytes());
        out[286..302].copy_from_slice(&self.liberate_id.cloud_uuid);
        out[302] = self.liberate_id.handle_len.min(47);
        out[303..350].copy_from_slice(&self.liberate_id.handle);
        let cipher_wire: u16 = match self.preferred_cipher {
            CipherSuiteId::CHACHA20_LIGHT => 0x0002,
            CipherSuiteId::CUSTOM_SLOT_0 => 0x8000,
            _ => 0x0001,
        };
        out[350..352].copy_from_slice(&cipher_wire.to_le_bytes());

        if !self
            .key_bundle
            .encode_wire(&mut out[352..352 + ACCOUNT_KEY_BUNDLE_WIRE_BYTES])
        {
            return false;
        }
        let hlen = (self.password_hint_len as usize).min(35);
        out[604] = hlen as u8;
        out[605..605 + hlen].copy_from_slice(&self.password_hint[..hlen]);
        true
    }

    pub fn decode_wire(src: &[u8]) -> Option<Self> {
        if src.len() < ACCOUNT_RECORD_WIRE_BYTES {
            return None;
        }
        let mut principal_id = [0u8; 16];
        principal_id.copy_from_slice(&src[0..16]);
        let posix_uid = u32::from_le_bytes([src[16], src[17], src[18], src[19]]);
        let authority = AccountAuthority::from_u8(src[20])?;
        let role = AccountRole::from_u8(src[21])?;
        let flags = src[22];
        let enabled = (flags & (1 << 0)) != 0;
        let password_required = (flags & (1 << 1)) != 0;
        let auto_login = (flags & (1 << 2)) != 0;
        let lid_linked = (flags & (1 << 3)) != 0;
        let dir_offline = (flags & (1 << 4)) != 0;
        let developer_mode = (flags & (1 << 5)) != 0;
        let avatar_color_idx = src[23];

        let username_len = src[24].min(31);
        let mut username = [0u8; 31];
        username.copy_from_slice(&src[25..56]);

        let display_name_len = src[56].min(47);
        let mut display_name = [0u8; 47];
        display_name.copy_from_slice(&src[57..104]);

        let home_dir_len = src[104].min(47);
        let mut home_dir = [0u8; 47];
        home_dir.copy_from_slice(&src[105..152]);

        let realm_len = src[152].min(47);
        let mut realm = [0u8; 47];
        realm.copy_from_slice(&src[153..200]);
        let upn_len = src[200].min(63);
        let mut upn = [0u8; 63];
        upn.copy_from_slice(&src[201..264]);
        let mut object_guid = [0u8; 16];
        object_guid.copy_from_slice(&src[264..280]);

        let sync_flags = u16::from_le_bytes([src[280], src[281]]);
        let token_epoch = u32::from_le_bytes([src[282], src[283], src[284], src[285]]);
        let mut cloud_uuid = [0u8; 16];
        cloud_uuid.copy_from_slice(&src[286..302]);
        let handle_len = src[302].min(47);
        let mut handle = [0u8; 47];
        handle.copy_from_slice(&src[303..350]);

        let preferred_cipher = match u16::from_le_bytes([src[350], src[351]]) {
            0x0002 => CipherSuiteId::CHACHA20_LIGHT,
            0x8000 => CipherSuiteId::CUSTOM_SLOT_0,
            _ => CipherSuiteId::AES_256_XTS,
        };
        let key_bundle =
            AccountKeyBundle::decode_wire(&src[352..352 + ACCOUNT_KEY_BUNDLE_WIRE_BYTES])?;
        let password_hint_len = src[604].min(35);
        let mut password_hint = [0u8; 35];
        password_hint[..password_hint_len as usize]
            .copy_from_slice(&src[605..605 + password_hint_len as usize]);

        Some(Self {
            principal_id,
            posix_uid,
            authority,
            role,
            enabled,
            password_required,
            auto_login,
            developer_mode,
            preferred_cipher,
            avatar_color_idx,
            username_len,
            username,
            display_name_len,
            display_name,
            home_dir_len,
            home_dir,
            directory: DirectoryBindingInfo {
                realm_len,
                realm,
                upn_len,
                upn,
                object_guid,
                offline_cache_allowed: dir_offline,
            },
            liberate_id: LiberateIdLink {
                linked: lid_linked,
                sync_flags,
                token_epoch,
                cloud_uuid,
                handle_len,
                handle,
            },
            password_hint_len,
            password_hint,
            key_bundle,
        })
    }
}

/// `LBID` 動態帳戶目錄標頭（後接任意 `account_count` 筆 640B `UserAccountRecord`）
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AccountCatalogHeader {
    pub flags: u16,
    pub account_count: u32,
    pub next_local_uid: u32,
    pub active_principal_id: [u8; 16],
}

pub const fn lbid_catalog_required_bytes(account_count: usize) -> usize {
    LBID_CATALOG_HEADER_BYTES + account_count * ACCOUNT_RECORD_WIRE_BYTES
}

pub fn encode_lbid_catalog(
    accounts: &[UserAccountRecord],
    next_local_uid: u32,
    active_principal_id: [u8; 16],
    out: &mut [u8],
) -> Result<usize, KmsError> {
    let total = lbid_catalog_required_bytes(accounts.len());
    if out.len() < total {
        return Err(KmsError::BufferTooSmall);
    }
    out[..LBID_CATALOG_HEADER_BYTES].fill(0);
    out[0..4].copy_from_slice(&LBID_CATALOG_MAGIC);
    out[4..6].copy_from_slice(&LBID_CATALOG_VERSION.to_le_bytes());
    out[6..8].copy_from_slice(&0u16.to_le_bytes());
    out[8..12].copy_from_slice(&(accounts.len() as u32).to_le_bytes());
    out[12..16].copy_from_slice(&next_local_uid.to_le_bytes());
    out[16..32].copy_from_slice(&active_principal_id);

    for (idx, acc) in accounts.iter().enumerate() {
        let off = LBID_CATALOG_HEADER_BYTES + idx * ACCOUNT_RECORD_WIRE_BYTES;
        if !acc.encode_wire(&mut out[off..off + ACCOUNT_RECORD_WIRE_BYTES]) {
            return Err(KmsError::InvalidArg);
        }
    }
    Ok(total)
}

pub fn decode_lbid_catalog_header(src: &[u8]) -> Result<AccountCatalogHeader, KmsError> {
    if src.len() < LBID_CATALOG_HEADER_BYTES {
        return Err(KmsError::SealCorrupt);
    }
    if src[0..4] != LBID_CATALOG_MAGIC {
        return Err(KmsError::SealCorrupt);
    }
    let ver = u16::from_le_bytes([src[4], src[5]]);
    if ver != LBID_CATALOG_VERSION {
        return Err(KmsError::BadProtocol);
    }
    let flags = u16::from_le_bytes([src[6], src[7]]);
    let account_count = u32::from_le_bytes([src[8], src[9], src[10], src[11]]);
    let next_local_uid = u32::from_le_bytes([src[12], src[13], src[14], src[15]]);
    let mut active_principal_id = [0u8; 16];
    active_principal_id.copy_from_slice(&src[16..32]);
    if src.len() < lbid_catalog_required_bytes(account_count as usize) {
        return Err(KmsError::SealCorrupt);
    }
    Ok(AccountCatalogHeader {
        flags,
        account_count,
        next_local_uid,
        active_principal_id,
    })
}

pub fn decode_lbid_catalog_entry(src: &[u8], index: usize) -> Result<UserAccountRecord, KmsError> {
    let hdr = decode_lbid_catalog_header(src)?;
    if index >= hdr.account_count as usize {
        return Err(KmsError::InvalidArg);
    }
    let off = LBID_CATALOG_HEADER_BYTES + index * ACCOUNT_RECORD_WIRE_BYTES;
    UserAccountRecord::decode_wire(&src[off..off + ACCOUNT_RECORD_WIRE_BYTES])
        .ok_or(KmsError::SealCorrupt)
}
