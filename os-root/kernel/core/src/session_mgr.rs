//! Liberate 內核級多用戶並發工作階段管理器（Step 25H：Server + 桌面統一 `SessionManager`）
//!
//! - 每個登入連線（桌面 GUI、本機 TTY 或遠端無頭 Server／SSH 會話）皆分配獨立 `SessionId` 與不可偽造之 `SessionCred`。
//! - 支援**桌面快速切換（Fast User Switching）**：切換用戶時原帳戶之 `DesktopGui` 會話轉入 `SessionState::Parked`（保留視窗與工作狀態），
//!   只有執行「登出（Sign Out）」時才徹底銷毀會話。
//! - 支援**多路 Server 並發登入**：多名用戶可同時持有 `SessionState::Active` 之 `RemoteServer`／`LocalTty` 會話並各自獨立通過 DAC 存取其 `/Users/<self>`。

extern crate alloc;
use alloc::vec::Vec;

use abi::ipc_proto::CipherSuiteId;
use services_crypto_kms::{
    AccountAuthority, AccountRole, UserAccountRecord, ADMIN_PRINCIPAL_ID, DEFAULT_ADMIN_UID,
    GUEST_PRINCIPAL_ID,
};

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SessionId(pub u32);

impl SessionId {
    pub const fn raw(self) -> u32 {
        self.0
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SessionKind {
    /// 圖形桌面工作階段（同一時間僅一個前景 `Active`，其餘可處於 `Parked` 背景掛起）
    DesktopGui,
    /// 本機虛擬終端機工作階段
    LocalTty,
    /// 遠端伺服器／SSH／管理工作階段（可多用戶無上限並發 `Active`）
    RemoteServer,
}

impl SessionKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::DesktopGui => "DesktopGUI",
            Self::LocalTty => "LocalTTY",
            Self::RemoteServer => "RemoteSrv",
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SessionState {
    /// 活躍執行中（持有對應帳戶於 `sys-kmsd` 之 1 份活躍金鑰槽引用）
    Active,
    /// 桌面背景掛起（螢幕鎖定或已快速切換至其他桌面用戶；保留桌面視窗現場，不佔用 RAM 明文 DEK）
    Parked,
}

impl SessionState {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Active => "ACTIVE",
            Self::Parked => "PARKED",
        }
    }
}

/// 由內核持有、User-Space 不可偽造之單一工作階段安全憑證
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SessionCred {
    pub session_id: SessionId,
    pub principal_id: [u8; 16],
    pub posix_uid: u32,
    pub role: AccountRole,
    pub authority: AccountAuthority,
    pub kind: SessionKind,
    pub state: SessionState,
    pub preferred_cipher: CipherSuiteId,
    pub created_unix_secs: u64,
    username_len: u8,
    username: [u8; 32],
    cwd_len: u8,
    cwd: [u8; 128],
}

impl SessionCred {
    pub fn from_account(
        session_id: SessionId,
        acc: &UserAccountRecord,
        kind: SessionKind,
        state: SessionState,
        now_secs: u64,
    ) -> Self {
        let mut s = Self {
            session_id,
            principal_id: acc.principal_id,
            posix_uid: acc.posix_uid,
            role: acc.role,
            authority: acc.authority,
            kind,
            state,
            preferred_cipher: acc.preferred_cipher,
            created_unix_secs: now_secs,
            username_len: 0,
            username: [0u8; 32],
            cwd_len: 0,
            cwd: [0u8; 128],
        };
        s.set_username(acc.username_str());
        let home = acc.home_dir_str();
        s.set_cwd(if home.is_empty() { "/" } else { home });
        s
    }

    pub fn boot_default_admin() -> Self {
        let mut s = Self {
            session_id: SessionId(1),
            principal_id: ADMIN_PRINCIPAL_ID,
            posix_uid: DEFAULT_ADMIN_UID,
            role: AccountRole::Admin,
            authority: AccountAuthority::Local,
            kind: SessionKind::DesktopGui,
            state: SessionState::Active,
            preferred_cipher: CipherSuiteId::AES_256_XTS,
            created_unix_secs: 0,
            username_len: 0,
            username: [0u8; 32],
            cwd_len: 0,
            cwd: [0u8; 128],
        };
        s.set_username("admin");
        s.set_cwd("/Users/admin");
        s
    }

    pub fn username_str(&self) -> &str {
        let n = (self.username_len as usize).min(self.username.len());
        core::str::from_utf8(&self.username[..n]).unwrap_or("")
    }

    pub fn cwd_str(&self) -> &str {
        let n = (self.cwd_len as usize).min(self.cwd.len());
        core::str::from_utf8(&self.cwd[..n]).unwrap_or("/")
    }

    pub fn set_username(&mut self, name: &str) {
        self.username.fill(0);
        let b = name.trim().as_bytes();
        let n = b.len().min(self.username.len());
        self.username[..n].copy_from_slice(&b[..n]);
        self.username_len = n as u8;
    }

    pub fn set_cwd(&mut self, path: &str) {
        self.cwd.fill(0);
        let b = path.trim().as_bytes();
        let n = b.len().min(self.cwd.len());
        self.cwd[..n].copy_from_slice(&b[..n]);
        self.cwd_len = n as u8;
    }
}

/// 將任意 VFS 路徑規範化（消解 `.`、`..` 與重複斜線），防止跨用戶目錄穿越
pub fn canonicalize_vfs_path(raw: &str, out: &mut [u8; 128]) -> usize {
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

/// 依據指定 `SessionCred` 執行內核級 VFS DAC 權限審核（前景桌面與背景 Server 會話共用同一套安全規則）
pub fn authorize_cred_vfs_path(cred: &SessionCred, raw_path: &str, write: bool) -> bool {
    if cred.state != SessionState::Active {
        return false;
    }
    let role = if cred.principal_id == GUEST_PRINCIPAL_ID {
        AccountRole::Guest
    } else {
        cred.role
    };
    if role == AccountRole::Admin {
        return true;
    }
    let uname = cred.username_str();

    let mut cbuf = [0u8; 128];
    let clen = canonicalize_vfs_path(raw_path, &mut cbuf);
    let path = core::str::from_utf8(&cbuf[..clen]).unwrap_or("/");

    if path == "/sys" || path.starts_with("/sys/") {
        return false;
    }
    if path == "/tmp" || path.starts_with("/tmp/") {
        return true;
    }
    if path == "/Volumes" || path.starts_with("/Volumes/") {
        return role != AccountRole::Guest || !write;
    }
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
    if path == "/" || path == "/apps" || path.starts_with("/apps/") {
        return !write;
    }
    if role == AccountRole::Guest {
        return false;
    }
    !write
}

/// 多用戶工作階段註冊表（管理前景/掛起桌面與多路並發 Server 會話）
pub struct SessionManager {
    sessions: Vec<SessionCred>,
    foreground_desktop: Option<SessionId>,
    next_sid: u32,
}

impl Default for SessionManager {
    fn default() -> Self {
        Self::new_with_boot_admin()
    }
}

impl SessionManager {
    pub fn new_with_boot_admin() -> Self {
        let mut sessions = Vec::with_capacity(8);
        sessions.push(SessionCred::boot_default_admin());
        Self {
            sessions,
            foreground_desktop: Some(SessionId(1)),
            next_sid: 2,
        }
    }

    fn alloc_sid(&mut self) -> SessionId {
        let sid = SessionId(self.next_sid);
        self.next_sid = self.next_sid.wrapping_add(1).max(1);
        sid
    }

    pub fn sessions(&self) -> &[SessionCred] {
        &self.sessions
    }

    pub const fn foreground_desktop_id(&self) -> Option<SessionId> {
        self.foreground_desktop
    }

    pub fn find(&self, sid: SessionId) -> Option<&SessionCred> {
        self.sessions.iter().find(|s| s.session_id == sid)
    }

    pub fn find_mut(&mut self, sid: SessionId) -> Option<&mut SessionCred> {
        self.sessions.iter_mut().find(|s| s.session_id == sid)
    }

    pub fn foreground_cred(&self) -> Option<&SessionCred> {
        self.foreground_desktop.and_then(|sid| self.find(sid))
    }

    /// 同步帳戶權限角色或慣用加密方式更新至所有在線工作階段
    pub fn sync_account_metadata(&mut self, acc: &UserAccountRecord) {
        for s in &mut self.sessions {
            if s.principal_id == acc.principal_id {
                s.role = acc.role;
                s.preferred_cipher = acc.preferred_cipher;
                s.set_username(acc.username_str());
            }
        }
    }

    /// 計算指定帳戶目前處於 `Active`（已解鎖）狀態之會話數（1:1 對應 `sys-kmsd` 槽位 `session_refcount`）
    pub fn active_unlocked_count_for_principal(&self, pid: &[u8; 16]) -> usize {
        self.sessions
            .iter()
            .filter(|s| &s.principal_id == pid && s.state == SessionState::Active)
            .count()
    }

    /// 計算全系統非訪客之 `Active`（已解鎖）總會話數
    pub fn total_active_non_guest_sessions(&self) -> usize {
        self.sessions
            .iter()
            .filter(|s| s.principal_id != GUEST_PRINCIPAL_ID && s.state == SessionState::Active)
            .count()
    }

    /// 計算目前在線（含前景、背景掛起桌面與並發 Server 會話）之不重複帳戶數
    pub fn distinct_online_principals(&self) -> usize {
        let mut seen: Vec<[u8; 16]> = Vec::new();
        for s in &self.sessions {
            if !seen.contains(&s.principal_id) {
                seen.push(s.principal_id);
            }
        }
        seen.len()
    }

    /// 將當前前景桌面會話轉入 `Parked`（螢幕鎖定或準備切換用戶）；若前景為臨時訪客則直接移除
    pub fn park_foreground_desktop(&mut self) -> Option<[u8; 16]> {
        let sid = self.foreground_desktop?;
        let idx = self.sessions.iter().position(|s| s.session_id == sid)?;
        let was_active = self.sessions[idx].state == SessionState::Active;
        let pid = self.sessions[idx].principal_id;
        if pid == GUEST_PRINCIPAL_ID {
            self.sessions.remove(idx);
            self.foreground_desktop = None;
            return None;
        }
        self.sessions[idx].state = SessionState::Parked;
        if was_active {
            Some(pid)
        } else {
            None
        }
    }

    /// 登入或快速切換至目標桌面帳戶：
    /// - 自動將上一位仍在 `Active` 的桌面用戶轉為 `Parked`（並回傳其 `principal_id` 以供釋放 KMS 引用）；
    /// - 若目標用戶已有 `Parked` 桌面會話則無縫恢復，否則建立新 `DesktopGui` 會話。
    pub fn activate_or_resume_desktop_session(
        &mut self,
        acc: &UserAccountRecord,
        now_secs: u64,
    ) -> (SessionId, bool /* resumed_parked */, Option<[u8; 16]> /* displaced_active_pid */) {
        let mut displaced: Option<[u8; 16]> = None;
        if let Some(cur_sid) = self.foreground_desktop {
            if let Some(idx) = self.sessions.iter().position(|s| s.session_id == cur_sid) {
                let cur_pid = self.sessions[idx].principal_id;
                if cur_pid != acc.principal_id {
                    if cur_pid == GUEST_PRINCIPAL_ID {
                        self.sessions.remove(idx);
                        self.foreground_desktop = None;
                    } else {
                        if self.sessions[idx].state == SessionState::Active {
                            displaced = Some(cur_pid);
                        }
                        self.sessions[idx].state = SessionState::Parked;
                    }
                }
            }
        }

        if acc.principal_id != GUEST_PRINCIPAL_ID {
            if let Some(idx) = self.sessions.iter().position(|s| {
                s.kind == SessionKind::DesktopGui && s.principal_id == acc.principal_id
            }) {
                let was_parked = self.sessions[idx].state == SessionState::Parked;
                self.sessions[idx].state = SessionState::Active;
                self.sessions[idx].role = acc.role;
                self.sessions[idx].preferred_cipher = acc.preferred_cipher;
                self.sessions[idx].set_username(acc.username_str());
                let sid = self.sessions[idx].session_id;
                self.foreground_desktop = Some(sid);
                return (sid, was_parked, displaced);
            }
        }

        let sid = self.alloc_sid();
        let cred = SessionCred::from_account(
            sid,
            acc,
            SessionKind::DesktopGui,
            SessionState::Active,
            now_secs,
        );
        self.sessions.push(cred);
        self.foreground_desktop = Some(sid);
        (sid, false, displaced)
    }

    /// 登出當前前景桌面會話（徹底移除會話紀錄）
    pub fn sign_out_foreground_desktop(&mut self) -> Option<([u8; 16], bool /* was_active */)> {
        let sid = self.foreground_desktop.take()?;
        let idx = self.sessions.iter().position(|s| s.session_id == sid)?;
        let cred = self.sessions.remove(idx);
        if cred.principal_id == GUEST_PRINCIPAL_ID {
            return None;
        }
        Some((cred.principal_id, cred.state == SessionState::Active))
    }

    /// 建立並發背景 Server／本機 TTY 工作階段（完全不影響前景桌面會話）
    pub fn spawn_background_session(
        &mut self,
        acc: &UserAccountRecord,
        kind: SessionKind,
        now_secs: u64,
    ) -> SessionId {
        let effective_kind = if kind == SessionKind::DesktopGui {
            SessionKind::RemoteServer
        } else {
            kind
        };
        let sid = self.alloc_sid();
        let cred = SessionCred::from_account(
            sid,
            acc,
            effective_kind,
            SessionState::Active,
            now_secs,
        );
        self.sessions.push(cred);
        sid
    }

    /// 關閉指定背景（或非前景）工作階段；禁止直接用此函式強殺當前前景桌面會話
    pub fn close_background_session(&mut self, sid: SessionId) -> Option<SessionCred> {
        if self.foreground_desktop == Some(sid) {
            return None;
        }
        let idx = self.sessions.iter().position(|s| s.session_id == sid)?;
        Some(self.sessions.remove(idx))
    }

    /// 當管理員刪除某個用戶帳戶時，一併清理其所有殘留會話
    pub fn purge_principal_sessions(&mut self, pid: &[u8; 16]) -> usize {
        let mut active_removed = 0usize;
        let mut i = 0usize;
        while i < self.sessions.len() {
            if &self.sessions[i].principal_id == pid {
                let removed = self.sessions.remove(i);
                if self.foreground_desktop == Some(removed.session_id) {
                    self.foreground_desktop = None;
                }
                if removed.state == SessionState::Active && removed.principal_id != GUEST_PRINCIPAL_ID
                {
                    active_removed += 1;
                }
            } else {
                i += 1;
            }
        }
        active_removed
    }
}
