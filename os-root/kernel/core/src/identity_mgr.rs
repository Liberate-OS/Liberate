// kernel/core/src/identity_mgr.rs
// 階段 25B-2b：Liberate 統一多帳戶目錄管理、LBFS 加密身份庫 (`LBIE`/`LBID`) 與會話金鑰切換器
// 100% 零 unsafe（繼承自 kernel/core 頂層 #![forbid(unsafe_code)]）

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;

use abi::ipc_proto::{CipherSuiteId, KeyProtectionClass};
use kernel_hal::ArchHal;
use services_crypto_kms::{
    decode_lbid_catalog_entry, decode_lbid_catalog_header, encode_lbid_catalog, kdf_derive_32,
    lbid_catalog_required_bytes, zeroize_bytes, AccountAuthority, AccountKeyBundle, AccountRole,
    DirectoryBindingInfo, EnvelopeFactorKind, KmsError, LiberateIdLink, UserAccountRecord,
    ADMIN_PRINCIPAL_ID, DEFAULT_ADMIN_UID, DEFAULT_DOMAIN_UID_BASE, GUEST_PRINCIPAL_ID,
    LIBERATE_ID_SYNC_DEFAULT_ALL, TAG_LEN,
};

use crate::crypto::blake3_hash;
use crate::kms_sup::KmsServiceSupervisor;
use crate::vmm::FrameAllocator;

pub const IDENTITY_CATALOG_DIR: &str = "/sys/identity";
pub const IDENTITY_CATALOG_PATH: &str = "/sys/identity/accounts.lbid";

/// 加密身份庫外層信封標頭（64 Bytes："LBIE" + version + suite + nonce12 + payload_len + aead_tag32）
pub const LBIE_ENVELOPE_MAGIC: [u8; 4] = *b"LBIE";
pub const LBIE_ENVELOPE_VERSION: u16 = 1;
pub const LBIE_ENVELOPE_HEADER_BYTES: usize = 64;
const LBIE_OBJECT_ID: u64 = 0x4C42_4944_0000_0025;

/// 動態多帳戶目錄與活躍登入會話管理器（本地帳戶數量無硬上限，並預留 AD/LDAP 與 Liberate ID）
pub struct IdentityDirectoryManager {
    accounts: Vec<UserAccountRecord>,
    next_local_uid: u32,
    next_domain_uid: u32,
    active_principal_id: [u8; 16],
    session_locked: bool,
    nonce_counter: u64,
    catalog_digest: [u8; 32],
}

impl Default for IdentityDirectoryManager {
    fn default() -> Self {
        Self::new()
    }
}

impl IdentityDirectoryManager {
    pub const fn new() -> Self {
        Self {
            accounts: Vec::new(),
            next_local_uid: DEFAULT_ADMIN_UID + 1,
            next_domain_uid: DEFAULT_DOMAIN_UID_BASE + 1,
            active_principal_id: ADMIN_PRINCIPAL_ID,
            session_locked: false,
            nonce_counter: 1,
            catalog_digest: [0u8; 32],
        }
    }

    pub fn accounts(&self) -> &[UserAccountRecord] {
        &self.accounts
    }

    pub fn account_count(&self) -> usize {
        self.accounts.len()
    }

    pub const fn active_principal_id(&self) -> [u8; 16] {
        self.active_principal_id
    }

    pub const fn is_session_locked(&self) -> bool {
        self.session_locked
    }

    pub const fn catalog_digest(&self) -> [u8; 32] {
        self.catalog_digest
    }

    pub fn active_account(&self) -> Option<&UserAccountRecord> {
        self.find_by_principal(&self.active_principal_id)
    }

    pub fn find_by_principal(&self, pid: &[u8; 16]) -> Option<&UserAccountRecord> {
        self.accounts.iter().find(|a| &a.principal_id == pid)
    }

    pub fn find_by_username(&self, username: &str) -> Option<&UserAccountRecord> {
        self.accounts
            .iter()
            .find(|a| a.username_str().eq_ignore_ascii_case(username))
    }

    fn find_index_by_username(&self, username: &str) -> Option<usize> {
        self.accounts
            .iter()
            .position(|a| a.username_str().eq_ignore_ascii_case(username))
    }

    fn next_nonce(&mut self, tag_prefix: &[u8; 4]) -> [u8; 12] {
        let c = self.nonce_counter;
        self.nonce_counter = self.nonce_counter.wrapping_add(1).max(1);
        let mut n = [0u8; 12];
        n[0..4].copy_from_slice(tag_prefix);
        n[4..12].copy_from_slice(&c.to_le_bytes());
        n
    }

    fn derive_local_principal_id(uid: u32, username: &str) -> [u8; 16] {
        let mut info = [0u8; 36];
        info[0..4].copy_from_slice(&uid.to_le_bytes());
        let ub = username.as_bytes();
        let take = ub.len().min(32);
        info[4..4 + take].copy_from_slice(&ub[..take]);
        let dig = kdf_derive_32(b"LB-LOCAL-PRINCIPAL-NAMESPACE-01!", b"LOCAL-PID", &info);
        let mut pid = [0u8; 16];
        pid.copy_from_slice(&dig[0..16]);
        pid
    }

    /// 出廠初始化：若目錄尚無任何帳戶，建立預設 `admin`（UID 1000，預設免密開機自動登入）並啟動個人會話
    pub fn ensure_default_admin_bootstrapped<H: ArchHal, A: FrameAllocator>(
        &mut self,
        kms: &mut KmsServiceSupervisor,
        alloc: &mut A,
    ) -> Result<(), KmsError> {
        if !self.accounts.is_empty() {
            return Ok(());
        }
        let nonce = self.next_nonce(b"ADM0");
        let bundle = if kms.is_online() {
            kms.seal_account_bundle::<H, A>(
                ADMIN_PRINCIPAL_ID,
                b"",
                Some(b"LB-ADMIN-RECOVERY-DEFAULT"),
                nonce,
                alloc,
            )?
        } else {
            AccountKeyBundle::empty()
        };
        let admin = UserAccountRecord::new_default_admin(bundle);
        if kms.is_online() {
            let _ = kms.activate_account_session::<H, A>(
                admin.principal_id,
                admin.key_bundle.slot(EnvelopeFactorKind::PrimaryAuth),
                b"",
                alloc,
            )?;
        }
        self.accounts.push(admin);
        self.next_local_uid = DEFAULT_ADMIN_UID + 1;
        self.active_principal_id = ADMIN_PRINCIPAL_ID;
        self.session_locked = false;
        Ok(())
    }

    /// 新增本地使用者帳戶（數量無硬性上限，自動分配 UID 1001+ 與 `/Users/<username>` 及獨立 `sys-kmsd` 金鑰信封）
    pub fn create_local_account<H: ArchHal, A: FrameAllocator>(
        &mut self,
        username: &str,
        display_name: &str,
        role: AccountRole,
        password: &[u8],
        auto_login: bool,
        kms: &mut KmsServiceSupervisor,
        alloc: &mut A,
    ) -> Result<UserAccountRecord, KmsError> {
        let uname = username.trim();
        if uname.is_empty()
            || uname.len() > 24
            || uname.bytes().any(|b| !(b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))
        {
            return Err(KmsError::InvalidArg);
        }
        if self.find_by_username(uname).is_some() {
            return Err(KmsError::SlotFull);
        }

        let uid = self.next_local_uid;
        self.next_local_uid = self.next_local_uid.saturating_add(1);
        let pid = Self::derive_local_principal_id(uid, uname);
        let nonce = self.next_nonce(b"USR+");

        let bundle = if kms.is_online() {
            kms.seal_account_bundle::<H, A>(pid, password, None, nonce, alloc)?
        } else {
            AccountKeyBundle::empty()
        };

        let mut home_buf = [0u8; 47];
        home_buf[0..7].copy_from_slice(b"/Users/");
        let take = uname.len().min(41);
        home_buf[7..7 + take].copy_from_slice(&uname.as_bytes()[..take]);
        let home_str = core::str::from_utf8(&home_buf[..7 + take]).unwrap_or("/home");

        let disp = if display_name.trim().is_empty() {
            uname
        } else {
            display_name.trim()
        };
        let pw_req = !password.is_empty();
        let eff_auto = auto_login && !pw_req;
        if eff_auto {
            for a in &mut self.accounts {
                a.auto_login = false;
            }
        }

        let avatar_idx = ((self.accounts.len()) % 8) as u8;
        let rec = UserAccountRecord::new_local(
            pid,
            uid,
            uname,
            disp,
            home_str,
            role,
            pw_req,
            eff_auto,
            avatar_idx,
            bundle,
        );
        self.accounts.push(rec);
        Ok(rec)
    }

    /// 預載或快取企業 Active Directory / LDAP 網域帳戶（支援手提電腦斷網離線驗證解封個人卷）
    #[allow(clippy::too_many_arguments)]
    pub fn stage_directory_ad_ldap_account<H: ArchHal, A: FrameAllocator>(
        &mut self,
        username: &str,
        display_name: &str,
        realm: &str,
        upn: &str,
        object_guid: [u8; 16],
        is_domain_admin: bool,
        cached_verifier: &[u8],
        kms: &mut KmsServiceSupervisor,
        alloc: &mut A,
    ) -> Result<UserAccountRecord, KmsError> {
        let uname = username.trim();
        if uname.is_empty() || realm.trim().is_empty() || cached_verifier.is_empty() {
            return Err(KmsError::InvalidArg);
        }
        if self.find_by_username(uname).is_some() || self.find_by_principal(&object_guid).is_some() {
            return Err(KmsError::SlotFull);
        }
        let uid = self.next_domain_uid;
        self.next_domain_uid = self.next_domain_uid.saturating_add(1);
        let nonce = self.next_nonce(b"DOM+");
        let bundle = if kms.is_online() {
            kms.seal_account_bundle::<H, A>(object_guid, cached_verifier, None, nonce, alloc)?
        } else {
            AccountKeyBundle::empty()
        };

        let mut home_buf = [0u8; 47];
        home_buf[0..7].copy_from_slice(b"/Users/");
        let take = uname.len().min(41);
        home_buf[7..7 + take].copy_from_slice(&uname.as_bytes()[..take]);
        let home_str = core::str::from_utf8(&home_buf[..7 + take]).unwrap_or("/home");

        let role = if is_domain_admin {
            AccountRole::DomainAdmin
        } else {
            AccountRole::DomainUser
        };
        let dir_info = DirectoryBindingInfo::new(realm.trim(), upn.trim(), object_guid, true);
        let rec = UserAccountRecord::new_directory_ad_ldap(
            object_guid,
            uid,
            uname,
            if display_name.trim().is_empty() { uname } else { display_name.trim() },
            home_str,
            role,
            dir_info,
            bundle,
        );
        self.accounts.push(rec);
        Ok(rec)
    }

    /// 修改帳戶密碼（透過 `sys-kmsd` 原地重封 `PrimaryAuth` 信封槽，無須重新加密磁碟個人檔案）
    pub fn change_account_password<H: ArchHal, A: FrameAllocator>(
        &mut self,
        username: &str,
        current_password: &[u8],
        new_password: &[u8],
        kms: &mut KmsServiceSupervisor,
        alloc: &mut A,
    ) -> Result<(), KmsError> {
        let idx = self
            .find_index_by_username(username)
            .ok_or(KmsError::InvalidArg)?;
        let salt = self.next_nonce(b"PWD*");
        if kms.is_online() {
            let updated = kms.rebind_account_factor::<H, A>(
                &self.accounts[idx].key_bundle,
                EnvelopeFactorKind::PrimaryAuth,
                current_password,
                EnvelopeFactorKind::PrimaryAuth,
                new_password,
                salt,
                alloc,
            )?;
            self.accounts[idx].key_bundle = updated;
        }
        self.accounts[idx].password_required = !new_password.is_empty();
        if self.accounts[idx].password_required {
            self.accounts[idx].auto_login = false;
        }
        Ok(())
    }

    /// 設定或清除指定帳戶之登入密碼提示（不包含明文密碼，僅供登入畫面提示用）
    pub fn set_account_password_hint(
        &mut self,
        username: &str,
        hint: &str,
    ) -> Result<(), KmsError> {
        let idx = self
            .find_index_by_username(username)
            .ok_or(KmsError::InvalidArg)?;
        self.accounts[idx].set_password_hint(hint);
        Ok(())
    }

    /// 編輯使用者設定（顯示名稱、管理員／標準用戶角色、密碼提示）；內建防鎖死與權限檢查
    pub fn update_account_settings(
        &mut self,
        caller_is_admin: bool,
        caller_principal_id: [u8; 16],
        target_username: &str,
        new_display_name: &str,
        new_role: AccountRole,
        new_password_hint: &str,
    ) -> Result<UserAccountRecord, KmsError> {
        if target_username.trim().eq_ignore_ascii_case("guest") {
            return Err(KmsError::InvalidArg);
        }
        let idx = self
            .find_index_by_username(target_username.trim())
            .ok_or(KmsError::InvalidArg)?;
        let target_pid = self.accounts[idx].principal_id;
        if !caller_is_admin && target_pid != caller_principal_id {
            return Err(KmsError::AuthFailed);
        }
        if new_role == AccountRole::Guest {
            return Err(KmsError::InvalidArg);
        }
        if caller_is_admin {
            if self.accounts[idx].role == AccountRole::Admin && new_role != AccountRole::Admin {
                let admin_count = self
                    .accounts
                    .iter()
                    .filter(|a| a.enabled && a.role == AccountRole::Admin)
                    .count();
                if admin_count <= 1 {
                    return Err(KmsError::InvalidArg);
                }
            }
            self.accounts[idx].role = new_role;
        }
        if !new_display_name.trim().is_empty() {
            self.accounts[idx].set_display_name(new_display_name);
        }
        self.accounts[idx].set_password_hint(new_password_hint);
        Ok(self.accounts[idx])
    }

    /// 刪除本機／網域帳戶（僅管理員可操作；禁止刪除目前登入中帳戶、訪客或最後一位系統管理員）
    pub fn delete_account(
        &mut self,
        caller_is_admin: bool,
        target_username: &str,
    ) -> Result<[u8; 16], KmsError> {
        if !caller_is_admin {
            return Err(KmsError::AuthFailed);
        }
        if target_username.trim().eq_ignore_ascii_case("guest") {
            return Err(KmsError::InvalidArg);
        }
        let idx = self
            .find_index_by_username(target_username.trim())
            .ok_or(KmsError::InvalidArg)?;
        let acc = self.accounts[idx];
        if acc.principal_id == self.active_principal_id {
            return Err(KmsError::InvalidArg);
        }
        if acc.role == AccountRole::Admin {
            let admin_count = self
                .accounts
                .iter()
                .filter(|a| a.enabled && a.role == AccountRole::Admin)
                .count();
            if admin_count <= 1 {
                return Err(KmsError::InvalidArg);
            }
        }
        self.accounts.remove(idx);
        Ok(acc.principal_id)
    }

    /// 更新指定帳戶之專屬慣用加密演算法槽（於切換使用者時同步套用至 sys-kmsd）
    pub fn set_account_cipher_suite(
        &mut self,
        username: &str,
        suite: abi::ipc_proto::CipherSuiteId,
    ) -> Result<UserAccountRecord, KmsError> {
        let idx = self
            .find_index_by_username(username)
            .ok_or(KmsError::InvalidArg)?;
        self.accounts[idx].preferred_cipher = suite;
        Ok(self.accounts[idx])
    }

    /// 驗證使用者帳戶密碼後啟用或停用該帳戶專屬之「開發人員模式」（訪客帳戶永遠禁止啟用）
    pub fn set_developer_mode_with_auth<H: ArchHal, A: FrameAllocator>(
        &mut self,
        username: &str,
        enable: bool,
        password: &[u8],
        kms: &mut KmsServiceSupervisor,
        alloc: &mut A,
    ) -> Result<bool, KmsError> {
        if username.eq_ignore_ascii_case("guest") {
            return Err(KmsError::InvalidArg);
        }
        let idx = self
            .find_index_by_username(username)
            .ok_or(KmsError::InvalidArg)?;
        if self.accounts[idx].authority == AccountAuthority::EphemeralGuest {
            return Err(KmsError::InvalidArg);
        }
        if enable {
            let acc = self.accounts[idx];
            if kms.is_online() {
                kms.activate_account_session::<H, A>(
                    acc.principal_id,
                    acc.key_bundle.slot(EnvelopeFactorKind::PrimaryAuth),
                    password,
                    alloc,
                )?;
            } else if acc.password_required && password.is_empty() {
                return Err(KmsError::AuthFailed);
            }
            self.accounts[idx].developer_mode = true;
            Ok(true)
        } else {
            self.accounts[idx].developer_mode = false;
            Ok(false)
        }
    }

    /// 將現有本地或網域帳戶連結至雲端「Liberate ID」（不改變 UID、家目錄或個人檔案加密金鑰）
    pub fn link_liberate_id<H: ArchHal, A: FrameAllocator>(
        &mut self,
        username: &str,
        current_primary_cred: &[u8],
        liberate_id_handle: &str,
        cloud_verifier_token: &[u8],
        kms: &mut KmsServiceSupervisor,
        alloc: &mut A,
    ) -> Result<(), KmsError> {
        let handle = liberate_id_handle.trim();
        if handle.is_empty() || !handle.contains('@') || cloud_verifier_token.is_empty() {
            return Err(KmsError::InvalidArg);
        }
        let idx = self
            .find_index_by_username(username)
            .ok_or(KmsError::InvalidArg)?;
        let salt = self.next_nonce(b"LID+");
        let cloud_hash = blake3_hash(handle.as_bytes());
        let mut cloud_uuid = [0u8; 16];
        cloud_uuid.copy_from_slice(&cloud_hash[0..16]);
        let next_epoch = self.accounts[idx].liberate_id.token_epoch.saturating_add(1);

        if kms.is_online() {
            let updated = kms.rebind_account_factor::<H, A>(
                &self.accounts[idx].key_bundle,
                EnvelopeFactorKind::PrimaryAuth,
                current_primary_cred,
                EnvelopeFactorKind::LiberateIdCloud,
                cloud_verifier_token,
                salt,
                alloc,
            )?;
            let cloud_slot = *updated.slot(EnvelopeFactorKind::LiberateIdCloud);
            self.accounts[idx].key_bundle = updated;
            self.accounts[idx].link_liberate_id(
                LiberateIdLink::linked_new(
                    handle,
                    cloud_uuid,
                    LIBERATE_ID_SYNC_DEFAULT_ALL,
                    next_epoch,
                ),
                cloud_slot,
            );
        } else {
            self.accounts[idx].liberate_id = LiberateIdLink::linked_new(
                handle,
                cloud_uuid,
                LIBERATE_ID_SYNC_DEFAULT_ALL,
                next_epoch,
            );
        }
        Ok(())
    }

    pub fn unlink_liberate_id(&mut self, username: &str) -> Result<(), KmsError> {
        let idx = self
            .find_index_by_username(username)
            .ok_or(KmsError::InvalidArg)?;
        self.accounts[idx].unlink_liberate_id();
        Ok(())
    }

    /// 釋放單一帳戶在 `sys-kmsd` 中之 1 份活躍會話引用（僅於該帳戶引用歸零時清零其 DEK，不干擾其他並發在線用戶）
    pub fn release_principal_kms_session<H: ArchHal, A: FrameAllocator>(
        &mut self,
        principal_id: [u8; 16],
        lock_foreground: bool,
        any_other_active_sessions: bool,
        kms: &mut KmsServiceSupervisor,
        alloc: &mut A,
    ) {
        if principal_id == GUEST_PRINCIPAL_ID {
            return;
        }
        if kms.is_online() {
            let _ = kms.release_account_session::<H, A>(
                principal_id,
                lock_foreground,
                any_other_active_sessions,
                alloc,
            );
        }
    }

    /// 鎖定前景桌面工作階段（若有其他背景 Server 會話並存則僅釋放前景帳戶之 1 份引用，否則清零前景 DEK）
    pub fn lock_foreground_session<H: ArchHal, A: FrameAllocator>(
        &mut self,
        displaced_fg_pid: Option<[u8; 16]>,
        any_other_active_sessions: bool,
        kms: &mut KmsServiceSupervisor,
        alloc: &mut A,
    ) {
        self.session_locked = true;
        if let Some(pid) = displaced_fg_pid {
            self.release_principal_kms_session::<H, A>(
                pid,
                true,
                any_other_active_sessions,
                kms,
                alloc,
            );
        } else if !any_other_active_sessions && kms.is_online() {
            let _ = kms.lock_personal_vault::<H, A>(alloc);
        }
    }

    /// 日常鎖屏／登出至登入畫面：即時通知 `sys-kmsd` 覆寫清零 RAM 內之個人 DEK 與機密交換頁
    pub fn lock_session<H: ArchHal, A: FrameAllocator>(
        &mut self,
        kms: &mut KmsServiceSupervisor,
        alloc: &mut A,
    ) {
        self.session_locked = true;
        if kms.is_online() {
            let _ = kms.lock_personal_vault::<H, A>(alloc);
        }
    }

    /// Server／TTY 並發背景登入驗證：解封目標帳戶於 `sys-kmsd` 之獨立金鑰槽（或遞增引用計數），絕不篡改前景桌面身份
    pub fn authenticate_concurrent_session<H: ArchHal, A: FrameAllocator>(
        &mut self,
        username: &str,
        factor: EnvelopeFactorKind,
        credential: &[u8],
        kms: &mut KmsServiceSupervisor,
        alloc: &mut A,
    ) -> Result<UserAccountRecord, KmsError> {
        if username.trim().eq_ignore_ascii_case("guest") {
            let mut guest = UserAccountRecord::new_local(
                GUEST_PRINCIPAL_ID,
                65534,
                "guest",
                "Guest Session",
                "/tmp",
                AccountRole::Guest,
                false,
                false,
                7,
                AccountKeyBundle::empty(),
            );
            guest.authority = AccountAuthority::EphemeralGuest;
            return Ok(guest);
        }
        let acc = *self
            .find_by_username(username.trim())
            .ok_or(KmsError::AuthFailed)?;
        if !acc.enabled {
            return Err(KmsError::AuthFailed);
        }
        if acc.password_required && credential.is_empty() && factor == EnvelopeFactorKind::PrimaryAuth
        {
            return Err(KmsError::AuthFailed);
        }
        if kms.is_online() {
            let slot = acc.key_bundle.slot(factor);
            if !slot.active {
                return Err(KmsError::AuthFailed);
            }
            kms.activate_account_session_with_mode::<H, A>(
                acc.principal_id,
                slot,
                credential,
                acc.preferred_cipher,
                abi::ipc_proto::KMS_SESSION_MODE_BG_CONCURRENT,
                alloc,
            )?;
        }
        Ok(acc)
    }

    /// 驗證憑證並登入／切換至指定帳戶會話（支援主密碼／AD 快取憑證或 Liberate ID 通行權杖）
    pub fn authenticate_and_switch_session<H: ArchHal, A: FrameAllocator>(
        &mut self,
        username: &str,
        factor: EnvelopeFactorKind,
        credential: &[u8],
        kms: &mut KmsServiceSupervisor,
        alloc: &mut A,
    ) -> Result<UserAccountRecord, KmsError> {
        if username.trim().eq_ignore_ascii_case("guest") {
            self.active_principal_id = GUEST_PRINCIPAL_ID;
            self.session_locked = false;
            let mut guest = UserAccountRecord::new_local(
                GUEST_PRINCIPAL_ID,
                65534,
                "guest",
                "Guest Session",
                "/tmp",
                AccountRole::Guest,
                false,
                false,
                7,
                AccountKeyBundle::empty(),
            );
            guest.authority = AccountAuthority::EphemeralGuest;
            return Ok(guest);
        }

        let acc = *self
            .find_by_username(username.trim())
            .ok_or(KmsError::AuthFailed)?;
        if !acc.enabled {
            return Err(KmsError::AuthFailed);
        }
        if acc.password_required && credential.is_empty() && factor == EnvelopeFactorKind::PrimaryAuth
        {
            return Err(KmsError::AuthFailed);
        }
        if kms.is_online() {
            let slot = acc.key_bundle.slot(factor);
            let mode = if self.session_locked || self.active_principal_id != acc.principal_id {
                abi::ipc_proto::KMS_SESSION_MODE_FG_CONCURRENT
            } else {
                abi::ipc_proto::KMS_SESSION_MODE_LEGACY_EXCLUSIVE
            };
            kms.activate_account_session_with_mode::<H, A>(
                acc.principal_id,
                slot,
                credential,
                acc.preferred_cipher,
                mode,
                alloc,
            )?;
        }
        self.active_principal_id = acc.principal_id;
        self.session_locked = false;
        Ok(acc)
    }

    /// 開機自動登入判斷：僅當存在唯一或指定之免密 `auto_login` 帳戶時自動解封會話，否則停留於帳戶登入畫面
    pub fn apply_boot_auto_login_policy<H: ArchHal, A: FrameAllocator>(
        &mut self,
        kms: &mut KmsServiceSupervisor,
        alloc: &mut A,
    ) -> bool {
        let candidate = self
            .accounts
            .iter()
            .find(|a| a.enabled && a.auto_login && !a.password_required)
            .copied();
        if let Some(acc) = candidate {
            if kms.is_online()
                && kms
                    .activate_account_session::<H, A>(
                        acc.principal_id,
                        acc.key_bundle.slot(EnvelopeFactorKind::PrimaryAuth),
                        b"",
                        alloc,
                    )
                    .is_err()
            {
                self.session_locked = true;
                return false;
            }
            self.active_principal_id = acc.principal_id;
            self.session_locked = false;
            true
        } else {
            self.lock_session::<H, A>(kms, alloc);
            false
        }
    }

    /// 將整個動態帳戶目錄序列化並經 `sys-kmsd` `System` 金鑰認證加密為可寫入 `/sys/identity/accounts.lbid` 之封包
    pub fn seal_catalog_to_bytes<H: ArchHal, A: FrameAllocator>(
        &mut self,
        kms: &mut KmsServiceSupervisor,
        alloc: &mut A,
    ) -> Result<Vec<u8>, KmsError> {
        let payload_len = lbid_catalog_required_bytes(self.accounts.len());
        let mut out = vec![0u8; LBIE_ENVELOPE_HEADER_BYTES + payload_len];
        let written = encode_lbid_catalog(
            &self.accounts,
            self.next_local_uid,
            self.active_principal_id,
            &mut out[LBIE_ENVELOPE_HEADER_BYTES..],
        )?;
        if written != payload_len {
            return Err(KmsError::InvalidArg);
        }

        let nonce = self.next_nonce(b"LBIE");
        let suite = if kms.is_online() {
            kms.cached_status().active_cipher
        } else {
            CipherSuiteId::AES_256_XTS
        };
        let tag: [u8; TAG_LEN] = if kms.is_online() {
            kms.seal_block::<H, A>(
                KeyProtectionClass::System,
                Some(suite),
                LBIE_OBJECT_ID,
                nonce,
                &mut out[LBIE_ENVELOPE_HEADER_BYTES..],
                alloc,
            )?
        } else {
            blake3_hash(&out[LBIE_ENVELOPE_HEADER_BYTES..])
        };

        out[0..4].copy_from_slice(&LBIE_ENVELOPE_MAGIC);
        out[4..6].copy_from_slice(&LBIE_ENVELOPE_VERSION.to_le_bytes());
        out[6..8].copy_from_slice(&suite.raw().to_le_bytes());
        out[8..20].copy_from_slice(&nonce);
        out[20..24].copy_from_slice(&(payload_len as u32).to_le_bytes());
        out[24] = kms.is_online() as u8;
        out[32..64].copy_from_slice(&tag);

        self.catalog_digest = blake3_hash(&out);
        Ok(out)
    }

    /// 從 `/sys/identity/accounts.lbid` 讀回並透過 `sys-kmsd` 驗簽解密還原完整多帳戶清單
    pub fn load_catalog_from_bytes<H: ArchHal, A: FrameAllocator>(
        &mut self,
        raw: &[u8],
        kms: &mut KmsServiceSupervisor,
        alloc: &mut A,
    ) -> Result<(), KmsError> {
        if raw.len() < LBIE_ENVELOPE_HEADER_BYTES || raw[0..4] != LBIE_ENVELOPE_MAGIC {
            return Err(KmsError::SealCorrupt);
        }
        let ver = u16::from_le_bytes([raw[4], raw[5]]);
        if ver != LBIE_ENVELOPE_VERSION {
            return Err(KmsError::BadProtocol);
        }
        let suite = CipherSuiteId(u16::from_le_bytes([raw[6], raw[7]]));
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&raw[8..20]);
        let payload_len = u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]) as usize;
        let was_kms_encrypted = raw[24] != 0;
        if raw.len() < LBIE_ENVELOPE_HEADER_BYTES + payload_len {
            return Err(KmsError::SealCorrupt);
        }
        let mut tag = [0u8; TAG_LEN];
        tag.copy_from_slice(&raw[32..64]);

        let mut payload =
            raw[LBIE_ENVELOPE_HEADER_BYTES..LBIE_ENVELOPE_HEADER_BYTES + payload_len].to_vec();
        if was_kms_encrypted {
            if !kms.is_online() {
                zeroize_bytes(&mut payload);
                return Err(KmsError::VaultLocked);
            }
            kms.open_block::<H, A>(
                KeyProtectionClass::System,
                Some(suite),
                LBIE_OBJECT_ID,
                nonce,
                &mut payload,
                &tag,
                alloc,
            )?;
        } else if blake3_hash(&payload) != tag {
            zeroize_bytes(&mut payload);
            return Err(KmsError::AuthFailed);
        }

        let hdr = decode_lbid_catalog_header(&payload)?;
        let count = hdr.account_count as usize;
        let mut loaded_accounts = Vec::with_capacity(count);
        let mut max_domain_uid = DEFAULT_DOMAIN_UID_BASE;
        for i in 0..count {
            let entry = decode_lbid_catalog_entry(&payload, i)?;
            if entry.authority == AccountAuthority::DirectoryAdLdap && entry.posix_uid > max_domain_uid
            {
                max_domain_uid = entry.posix_uid;
            }
            loaded_accounts.push(entry);
        }
        zeroize_bytes(&mut payload);

        if loaded_accounts.is_empty() {
            return Err(KmsError::SealCorrupt);
        }
        self.accounts = loaded_accounts;
        self.next_local_uid = hdr.next_local_uid.max(DEFAULT_ADMIN_UID + 1);
        self.next_domain_uid = max_domain_uid + 1;
        self.active_principal_id = hdr.active_principal_id;
        self.catalog_digest = blake3_hash(raw);
        Ok(())
    }
}
