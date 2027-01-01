// kernel/core/src/cspace.rs
// 100% 零 unsafe：繼承自 kernel/core 頂層 #![forbid(unsafe_code)]

extern crate alloc;

pub const MAX_CAPS_PER_CSPACE: usize = 24;
pub const MAX_VFS_SCOPE_PREFIX_BYTES: usize = 1024;
pub const MAX_VFS_CAP_SNAP_PATH: usize = 128;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CapError {
    TableFull,
    InvalidHandle,
    StaleHandle,
    PermissionDenied,
    RightsEscalation,
    WrongCSpace,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CapRights(u32);

impl CapRights {
    pub const NONE: Self = Self(0);
    pub const READ: Self = Self(1 << 0);
    pub const WRITE: Self = Self(1 << 1);
    pub const EXEC: Self = Self(1 << 2);
    pub const MAP: Self = Self(1 << 3);
    pub const SEND: Self = Self(1 << 4);
    pub const RECV: Self = Self(1 << 5);
    pub const GRANT: Self = Self(1 << 6);
    pub const DERIVE: Self = Self(1 << 7);
    pub const REVOKE: Self = Self(1 << 8);
    pub const CRYPTO: Self = Self(1 << 9);
    pub const DEBUG: Self = Self(1 << 10);
    pub const ALL: Self = Self(0x7FF);

    pub const fn from_bits(bits: u32) -> Self {
        Self(bits & Self::ALL.0)
    }

    pub const fn bits(self) -> u32 {
        self.0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn intersect(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    pub const fn contains(self, required: Self) -> bool {
        (self.0 & required.0) == required.0
    }
}

/// 不可偽造之 64-bit 能力控制碼：generation(32b) | cspace_id(16b) | slot(16b)
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CapHandle(u64);

impl CapHandle {
    pub const NULL: Self = Self(0);

    pub const fn pack(cspace_id: u16, slot: u16, generation: u32) -> Self {
        Self(((generation as u64) << 32) | ((cspace_id as u64) << 16) | (slot as u64))
    }

    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    pub const fn raw(self) -> u64 {
        self.0
    }

    pub const fn slot(self) -> usize {
        (self.0 & 0xFFFF) as usize
    }

    pub const fn cspace_id(self) -> u16 {
        ((self.0 >> 16) & 0xFFFF) as u16
    }

    pub const fn generation(self) -> u32 {
        (self.0 >> 32) as u32
    }
}

/// macOS TCC 風格之細粒度私隱與系統服務能力遮罩（綁定於每個進程及全域閘門之 `CSpace`）
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PrivacyPermMask(u16);

#[allow(dead_code)]
impl PrivacyPermMask {
    pub const NONE: Self = Self(0);
    /// 定位服務 (Location Services)
    pub const LOCATION: Self = Self(1 << 0);
    /// 相機視訊擷取 (Camera)
    pub const CAMERA: Self = Self(1 << 1);
    /// 咪高風音訊輸入 (Microphone)
    pub const MICROPHONE: Self = Self(1 << 2);
    /// 螢幕錄影與系統音訊擷取 (Screen Recording)
    pub const SCREEN_CAPTURE: Self = Self(1 << 3);
    /// 藍牙周邊裝置存取 (Bluetooth)
    pub const BLUETOOTH: Self = Self(1 << 4);
    /// 輔助使用輸入控制 (Accessibility Control)
    pub const ACCESSIBILITY_CTRL: Self = Self(1 << 5);
    /// 本機區域網絡探索 (Local Network)
    pub const LOCAL_NETWORK: Self = Self(1 << 6);
    /// 檔案與個人資料夾存取 (Files & Folders / VFS Gate)
    pub const FULL_DISK: Self = Self(1 << 7);

    /// 出廠預設全域上限：開啟藍牙、本機網絡與受控個人資料夾，其餘敏感感測器預設封鎖
    pub const DEFAULT_SYSTEM_GATE: Self =
        Self(Self::BLUETOOTH.0 | Self::LOCAL_NETWORK.0 | Self::FULL_DISK.0);
    pub const ALL: Self = Self(0x00FF);

    pub const fn from_bits(bits: u16) -> Self {
        Self(bits & Self::ALL.0)
    }

    pub const fn bits(self) -> u16 {
        self.0
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn intersect(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    pub const fn without(self, mask: Self) -> Self {
        Self(self.0 & !mask.0)
    }

    pub const fn contains(self, required: Self) -> bool {
        !required.is_empty() && (self.0 & required.0) == required.0
    }
}

/// 網路能力協定權限遮罩（配合 `CapObject::NetAccess` 實施微核心 Default-Deny 網路隔離）
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NetProtoMask(u16);

impl NetProtoMask {
    pub const NONE: Self = Self(0);
    pub const ICMP: Self = Self(1 << 0);
    pub const UDP: Self = Self(1 << 1);
    pub const DNS: Self = Self(1 << 2);
    pub const TCP_CONNECT: Self = Self(1 << 3);
    pub const TCP_LISTEN: Self = Self(1 << 4);
    pub const OUTBOUND_DEFAULT: Self =
        Self(Self::ICMP.0 | Self::UDP.0 | Self::DNS.0 | Self::TCP_CONNECT.0);
    pub const ALL: Self = Self(0x001F);

    pub const fn from_bits(bits: u16) -> Self {
        Self(bits & Self::ALL.0)
    }

    pub const fn bits(self) -> u16 {
        self.0
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn intersect(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    pub const fn contains(self, required: Self) -> bool {
        (self.0 & required.0) == required.0
    }
}

/// 安全計算 IPv4 CIDR 遮罩（避免 `prefix_len == 0` 時 32-bit 位移溢位）
#[inline]
pub const fn ipv4_cidr_mask(prefix_len: u8) -> Option<u32> {
    if prefix_len == 0 {
        Some(0)
    } else if prefix_len <= 32 {
        Some(!0u32 << (32 - prefix_len))
    } else {
        None
    }
}

/// 不可偽造之細粒度網路存取範圍（12 bytes，不增加 `CapObject` 既有 24-byte 體積）
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NetCapPolicy {
    pub proto_mask: NetProtoMask,
    pub prefix_len: u8,
    pub allowed_ipv4: [u8; 4],
    pub port_min: u16,
    pub port_max: u16,
}

impl NetCapPolicy {
    /// 建立並正規化網路存取策略（自動遮除 CIDR 主機位元；非法前綴或空協定回傳 `None`）
    pub const fn new(
        proto_mask: NetProtoMask,
        allowed_ipv4: [u8; 4],
        prefix_len: u8,
        port_min: u16,
        port_max: u16,
    ) -> Option<Self> {
        let clean_proto = NetProtoMask::from_bits(proto_mask.bits());
        if clean_proto.is_empty() || port_min > port_max {
            return None;
        }
        let Some(mask) = ipv4_cidr_mask(prefix_len) else {
            return None;
        };
        let canon_ip = (u32::from_be_bytes(allowed_ipv4) & mask).to_be_bytes();
        Some(Self {
            proto_mask: clean_proto,
            prefix_len,
            allowed_ipv4: canon_ip,
            port_min,
            port_max,
        })
    }

    /// 預設完整對外連網策略（允許 ICMP / UDP / DNS / TCP Connect，不限目標 IPv4，埠 `1..=65535`）
    pub const fn full_outbound() -> Self {
        Self {
            proto_mask: NetProtoMask::OUTBOUND_DEFAULT,
            prefix_len: 0,
            allowed_ipv4: [0, 0, 0, 0],
            port_min: 1,
            port_max: u16::MAX,
        }
    }

    pub const fn is_valid(&self) -> bool {
        if self.proto_mask.is_empty()
            || self.proto_mask.bits() != NetProtoMask::from_bits(self.proto_mask.bits()).bits()
            || self.port_min > self.port_max
        {
            return false;
        }
        let Some(mask) = ipv4_cidr_mask(self.prefix_len) else {
            return false;
        };
        (u32::from_be_bytes(self.allowed_ipv4) & !mask) == 0
    }

    /// 檢查 `narrower` 是否嚴格為本策略之單調子集（供 `CSpace::derive_net_access` 防提權驗證）
    pub const fn contains_policy(&self, narrower: &Self) -> bool {
        if !self.is_valid() || !narrower.is_valid() {
            return false;
        }
        if !self.proto_mask.contains(narrower.proto_mask) {
            return false;
        }
        if narrower.prefix_len < self.prefix_len {
            return false;
        }
        let Some(parent_mask) = ipv4_cidr_mask(self.prefix_len) else {
            return false;
        };
        let self_net = u32::from_be_bytes(self.allowed_ipv4) & parent_mask;
        let child_net = u32::from_be_bytes(narrower.allowed_ipv4) & parent_mask;
        if self_net != child_net {
            return false;
        }
        narrower.port_min >= self.port_min && narrower.port_max <= self.port_max
    }

    /// 僅檢查協定權限（例如 POSIX `socket(AF_INET, SOCK_STREAM, 0)` 建立尚未指定目標位址時）
    pub const fn allows_proto(&self, proto: NetProtoMask) -> bool {
        !proto.is_empty() && self.is_valid() && self.proto_mask.contains(proto)
    }

    /// 檢查協定與目標 IPv4 子網（適用於 ICMP 等無 L4 埠號協定）
    pub const fn allows_ip(&self, proto: NetProtoMask, dst_ip: [u8; 4]) -> bool {
        if !self.allows_proto(proto) {
            return false;
        }
        let Some(mask) = ipv4_cidr_mask(self.prefix_len) else {
            return false;
        };
        (u32::from_be_bytes(dst_ip) & mask) == (u32::from_be_bytes(self.allowed_ipv4) & mask)
    }

    /// 檢查協定、目標 IPv4 子網與非零目標埠號（適用於 TCP `connect` / UDP `sendto` / DNS）
    pub const fn allows_endpoint(
        &self,
        proto: NetProtoMask,
        dst_ip: [u8; 4],
        dst_port: u16,
    ) -> bool {
        dst_port != 0
            && self.allows_ip(proto, dst_ip)
            && dst_port >= self.port_min
            && dst_port <= self.port_max
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub enum CapObject {
    Null,
    Vmo { vmo_id: u32, page_count: u32 },
    Vmar { vmar_id: u16, base: u64, size: u64, allow_zero_page: bool },
    Thread { tid: u16 },
    Endpoint { ep_id: u16 },
    Irq { vector: u32 },
    IoPort { base: u16, len: u16 },
    TeeProvider { provider_id: u8 },
    Console,
    VfsRoot {
        mount_id: u16,
    },
    VfsStream {
        inode_id: u32,
        fork_slot: u8,
        cow_slot: u16,
        cow_gen: u32,
    },
    Framebuffer {
        fb_id: u16,
        width: u16,
        height: u16,
    },
    MdmPolicy {
        device_tag: u64,
    },
    DmaDomain {
        domain_id: u16,
        epoch: u32,
    },
    NetAccess(NetCapPolicy),
    VfsDirScope {
        scope_id: u16,
        prefix_len: u16,
    },
    PrivacyGate {
        perm_mask: PrivacyPermMask,
    },
}

#[derive(Copy, Clone, Debug)]
pub struct CapEntry {
    pub active: bool,
    pub generation: u32,
    pub parent_slot: Option<u16>,
    pub rights: CapRights,
    pub object: CapObject,
}

impl CapEntry {
    const fn empty() -> Self {
        Self {
            active: false,
            generation: 1,
            parent_slot: None,
            rights: CapRights::NONE,
            object: CapObject::Null,
        }
    }
}

/// 每個進程／OS 人格伺服器獨享之能力空間（CSpace）
pub struct CSpace {
    cspace_id: u16,
    entries: alloc::vec::Vec<CapEntry>,
    vfs_prefixes: alloc::vec::Vec<alloc::string::String>,
}

/// 沙盒目錄能力快照（供 `vfs-caps` 查詢與能力稽核，支援 128B 長前綴）
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VfsCapSnapshot {
    pub handle: CapHandle,
    pub slot: u16,
    pub rights: CapRights,
    pub root_prefix: [u8; MAX_VFS_CAP_SNAP_PATH],
    pub prefix_len: u16,
}

impl VfsCapSnapshot {
    pub const fn empty() -> Self {
        Self {
            handle: CapHandle::NULL,
            slot: 0,
            rights: CapRights::NONE,
            root_prefix: [0u8; MAX_VFS_CAP_SNAP_PATH],
            prefix_len: 0,
        }
    }

    pub fn prefix_str(&self) -> &str {
        let len = (self.prefix_len as usize).min(self.root_prefix.len());
        core::str::from_utf8(&self.root_prefix[..len]).unwrap_or("")
    }
}

impl CSpace {
    pub const fn new(cspace_id: u16) -> Self {
        Self {
            cspace_id,
            entries: alloc::vec::Vec::new(),
            vfs_prefixes: alloc::vec::Vec::new(),
        }
    }

    pub fn reset(&mut self, cspace_id: u16) {
        self.cspace_id = cspace_id;
        self.entries.clear();
        self.vfs_prefixes.clear();
    }

    fn resolve_vfs_prefix(&self, scope_id: u16) -> Option<&str> {
        self.vfs_prefixes.get(scope_id as usize).map(|s| s.as_str())
    }

    fn intern_vfs_prefix(&mut self, trimmed: &str) -> Result<u16, CapError> {
        if let Some(pos) = self.vfs_prefixes.iter().position(|s| s.as_str() == trimmed) {
            return Ok(pos as u16);
        }
        if self.vfs_prefixes.len() >= (u16::MAX as usize) {
            return Err(CapError::TableFull);
        }
        let id = self.vfs_prefixes.len() as u16;
        self.vfs_prefixes.push(alloc::string::String::from(trimmed));
        Ok(id)
    }

    pub const fn id(&self) -> u16 {
        self.cspace_id
    }

    fn alloc_slot(&mut self) -> Result<usize, CapError> {
        if let Some(pos) = self.entries.iter().position(|e| !e.active) {
            return Ok(pos);
        }
        if self.entries.len() >= (u16::MAX as usize) {
            return Err(CapError::TableFull);
        }
        let pos = self.entries.len();
        self.entries.push(CapEntry::empty());
        Ok(pos)
    }

    /// 鑄造根能力（僅核心初始化或建立新內核物件時呼叫）
    pub fn mint(&mut self, object: CapObject, rights: CapRights) -> Result<CapHandle, CapError> {
        let slot = self.alloc_slot()?;
        let entry = &mut self.entries[slot];
        entry.active = true;
        entry.parent_slot = None;
        entry.rights = rights;
        entry.object = object;
        Ok(CapHandle::pack(self.cspace_id, slot as u16, entry.generation))
    }

    /// 驗證控制碼歸屬、世代與必要權限
    pub fn lookup(&self, handle: CapHandle, required: CapRights) -> Result<&CapEntry, CapError> {
        if handle.cspace_id() != self.cspace_id {
            return Err(CapError::WrongCSpace);
        }
        let slot = handle.slot();
        let entry = self.entries.get(slot).ok_or(CapError::InvalidHandle)?;
        if !entry.active {
            return Err(CapError::StaleHandle);
        }
        if entry.generation != handle.generation() {
            return Err(CapError::StaleHandle);
        }
        if !entry.rights.contains(required) {
            return Err(CapError::PermissionDenied);
        }
        Ok(entry)
    }

    /// 單調權限縮減派生（Derive）：子能力權限必須嚴格為父能力之子集，禁止提權
    pub fn derive(&mut self, src: CapHandle, new_rights: CapRights) -> Result<CapHandle, CapError> {
        let parent_entry = *self.lookup(src, CapRights::DERIVE)?;
        if !parent_entry.rights.contains(new_rights) {
            return Err(CapError::RightsEscalation);
        }
        let dst_slot = self.alloc_slot()?;
        let dst = &mut self.entries[dst_slot];
        dst.active = true;
        dst.parent_slot = Some(src.slot() as u16);
        dst.rights = new_rights;
        dst.object = parent_entry.object;
        Ok(CapHandle::pack(self.cspace_id, dst_slot as u16, dst.generation))
    }

    /// 級聯撤銷（Cascade Revoke）：撤銷指定能力及同一 CSpace 內所有由其派生之子孫能力
    pub fn revoke(&mut self, target: CapHandle) -> Result<usize, CapError> {
        let _ = self.lookup(target, CapRights::REVOKE)?;
        let root_slot = target.slot();

        let mut marked = alloc::vec![false; self.entries.len()];
        marked[root_slot] = true;

        let mut changed = true;
        while changed {
            changed = false;
            for i in 0..self.entries.len() {
                if marked[i] || !self.entries[i].active {
                    continue;
                }
                if let Some(parent) = self.entries[i].parent_slot {
                    if marked[parent as usize] {
                        marked[i] = true;
                        changed = true;
                    }
                }
            }
        }

        let mut count = 0usize;
        for (i, &should_revoke) in marked.iter().enumerate() {
            if should_revoke {
                let e = &mut self.entries[i];
                e.active = false;
                e.parent_slot = None;
                e.rights = CapRights::NONE;
                e.object = CapObject::Null;
                e.generation = e.generation.wrapping_add(1).max(1);
                count += 1;
            }
        }
        Ok(count)
    }

    pub fn active_count(&self) -> usize {
        self.entries.iter().filter(|e| e.active).count()
    }

    /// 鑄造受控目錄能力根（支援高達 1024 B 完整正規化長前綴，如 `"/Users/administrator/Documents"`）
    pub fn mint_vfs_dir_scope(
        &mut self,
        root_prefix: &str,
        rights: CapRights,
    ) -> Result<CapHandle, CapError> {
        let trimmed = if root_prefix.len() > 1 {
            root_prefix.trim_end_matches('/')
        } else {
            root_prefix
        };
        let bytes = trimmed.as_bytes();
        if bytes.is_empty()
            || bytes[0] != b'/'
            || bytes.len() > MAX_VFS_SCOPE_PREFIX_BYTES
            || trimmed.split('/').any(|seg| seg == "..")
        {
            return Err(CapError::PermissionDenied);
        }
        let scope_id = self.intern_vfs_prefix(trimmed)?;
        self.mint(
            CapObject::VfsDirScope {
                scope_id,
                prefix_len: bytes.len() as u16,
            },
            rights,
        )
    }

    /// 驗證已正規化路徑是否落於本 CSpace 有效 `VfsDirScope` 能力子樹內且具備所需讀寫權
    pub fn check_vfs_dir_access(&self, canonical_path: &str, required: CapRights) -> bool {
        let pb = canonical_path.as_bytes();
        if pb.is_empty() || pb[0] != b'/' {
            return false;
        }
        for entry in &self.entries {
            if !entry.active || !entry.rights.contains(required) {
                continue;
            }
            if let CapObject::VfsDirScope { scope_id, .. } = entry.object {
                let Some(prefix_s) = self.resolve_vfs_prefix(scope_id) else {
                    continue;
                };
                let prefix = prefix_s.as_bytes();
                let plen = prefix.len();
                if plen == 0 {
                    continue;
                }
                if prefix == b"/" {
                    return true;
                }
                if pb == prefix {
                    return true;
                }
                if pb.len() > plen && &pb[..plen] == prefix && pb[plen] == b'/' {
                    return true;
                }
            }
        }
        false
    }

    /// 撤銷指定目錄前綴對應的 `VfsDirScope` 能力（含派生子能力）
    pub fn revoke_vfs_dir_scope(&mut self, root_prefix: &str) -> usize {
        let trimmed = if root_prefix.len() > 1 {
            root_prefix.trim_end_matches('/')
        } else {
            root_prefix
        };
        let mut to_revoke = alloc::vec::Vec::new();
        for (idx, entry) in self.entries.iter().enumerate() {
            if !entry.active {
                continue;
            }
            if let CapObject::VfsDirScope { scope_id, .. } = entry.object {
                if self.resolve_vfs_prefix(scope_id) == Some(trimmed) {
                    to_revoke.push((
                        idx,
                        CapHandle::pack(self.cspace_id, idx as u16, entry.generation),
                    ));
                }
            }
        }
        let mut total = 0usize;
        for (idx, h) in to_revoke {
            if self.entries[idx].active {
                self.entries[idx].rights = self.entries[idx].rights.union(CapRights::REVOKE);
                if let Ok(cnt) = self.revoke(h) {
                    total = total.saturating_add(cnt);
                }
            }
        }
        total
    }

    /// 於本 CSpace 鑄造根網路能力（自動正規化並驗證 `NetCapPolicy`）
    pub fn mint_net_access(
        &mut self,
        policy: NetCapPolicy,
        rights: CapRights,
    ) -> Result<CapHandle, CapError> {
        let Some(canon) = NetCapPolicy::new(
            policy.proto_mask,
            policy.allowed_ipv4,
            policy.prefix_len,
            policy.port_min,
            policy.port_max,
        ) else {
            return Err(CapError::PermissionDenied);
        };
        self.mint(CapObject::NetAccess(canon), rights)
    }

    /// 單調收窄派生網路能力：同時強制 `CapRights`、協定遮罩、IPv4 CIDR 與埠區間皆不可提權，並綁定 `parent_slot` 支援級聯撤銷
    pub fn derive_net_access(
        &mut self,
        src: CapHandle,
        new_rights: CapRights,
        narrower: NetCapPolicy,
    ) -> Result<CapHandle, CapError> {
        let parent_entry = *self.lookup(src, CapRights::DERIVE)?;
        if !parent_entry.rights.contains(new_rights) {
            return Err(CapError::RightsEscalation);
        }
        let CapObject::NetAccess(parent_policy) = parent_entry.object else {
            return Err(CapError::PermissionDenied);
        };
        let Some(canon_child) = NetCapPolicy::new(
            narrower.proto_mask,
            narrower.allowed_ipv4,
            narrower.prefix_len,
            narrower.port_min,
            narrower.port_max,
        ) else {
            return Err(CapError::RightsEscalation);
        };
        if !parent_policy.contains_policy(&canon_child) {
            return Err(CapError::RightsEscalation);
        }
        let dst_slot = self.alloc_slot()?;
        let dst = &mut self.entries[dst_slot];
        dst.active = true;
        dst.parent_slot = Some(src.slot() as u16);
        dst.rights = new_rights;
        dst.object = CapObject::NetAccess(canon_child);
        Ok(CapHandle::pack(
            self.cspace_id,
            dst_slot as u16,
            dst.generation,
        ))
    }

    /// 以顯式 `CapHandle` 驗證協定權限
    pub fn check_net_proto(
        &self,
        handle: CapHandle,
        required_rights: CapRights,
        proto: NetProtoMask,
    ) -> Result<NetCapPolicy, CapError> {
        let entry = self.lookup(handle, required_rights)?;
        let CapObject::NetAccess(policy) = entry.object else {
            return Err(CapError::PermissionDenied);
        };
        if !policy.allows_proto(proto) {
            return Err(CapError::PermissionDenied);
        }
        Ok(policy)
    }

    /// 以顯式 `CapHandle` 驗證無埠協定（如 ICMP）與目標 IPv4
    pub fn check_net_ip(
        &self,
        handle: CapHandle,
        required_rights: CapRights,
        proto: NetProtoMask,
        dst_ip: [u8; 4],
    ) -> Result<NetCapPolicy, CapError> {
        let entry = self.lookup(handle, required_rights)?;
        let CapObject::NetAccess(policy) = entry.object else {
            return Err(CapError::PermissionDenied);
        };
        if !policy.allows_ip(proto, dst_ip) {
            return Err(CapError::PermissionDenied);
        }
        Ok(policy)
    }

    /// 以顯式 `CapHandle` 驗證協定、目標 IPv4 子網與目標埠號
    pub fn check_net_endpoint(
        &self,
        handle: CapHandle,
        required_rights: CapRights,
        proto: NetProtoMask,
        dst_ip: [u8; 4],
        dst_port: u16,
    ) -> Result<NetCapPolicy, CapError> {
        let entry = self.lookup(handle, required_rights)?;
        let CapObject::NetAccess(policy) = entry.object else {
            return Err(CapError::PermissionDenied);
        };
        if !policy.allows_endpoint(proto, dst_ip, dst_port) {
            return Err(CapError::PermissionDenied);
        }
        Ok(policy)
    }

    /// 供 POSIX / `linux_abi` 沙盒於 `socket()` 建立階段查詢本 CSpace 是否持有匹配協定之 `NetAccess` 句柄（無則 Default-Deny）
    pub fn find_net_proto_cap(
        &self,
        required_rights: CapRights,
        proto: NetProtoMask,
    ) -> Result<(CapHandle, NetCapPolicy), CapError> {
        for (slot, entry) in self.entries.iter().enumerate() {
            if !entry.active || !entry.rights.contains(required_rights) {
                continue;
            }
            if let CapObject::NetAccess(policy) = entry.object {
                if policy.allows_proto(proto) {
                    let h = CapHandle::pack(self.cspace_id, slot as u16, entry.generation);
                    return Ok((h, policy));
                }
            }
        }
        Err(CapError::PermissionDenied)
    }

    /// 供 POSIX / `linux_abi` 沙盒於 `connect()` / `sendto()` 階段查詢匹配目標 IP:Port 之 `NetAccess` 句柄
    pub fn find_net_endpoint_cap(
        &self,
        required_rights: CapRights,
        proto: NetProtoMask,
        dst_ip: [u8; 4],
        dst_port: u16,
    ) -> Result<(CapHandle, NetCapPolicy), CapError> {
        for (slot, entry) in self.entries.iter().enumerate() {
            if !entry.active || !entry.rights.contains(required_rights) {
                continue;
            }
            if let CapObject::NetAccess(policy) = entry.object {
                if policy.allows_endpoint(proto, dst_ip, dst_port) {
                    let h = CapHandle::pack(self.cspace_id, slot as u16, entry.generation);
                    return Ok((h, policy));
                }
            }
        }
        Err(CapError::PermissionDenied)
    }
}

/// 跨 CSpace 授權轉移（供同步 IPC 傳遞能力控制碼至另一個進程／人格伺服器）
pub fn transfer_cap(
    src: &CSpace,
    dst: &mut CSpace,
    handle: CapHandle,
    mask: CapRights,
) -> Result<CapHandle, CapError> {
    let entry = src.lookup(handle, CapRights::GRANT)?;
    let granted_rights = entry.rights.intersect(mask);
    dst.mint(entry.object, granted_rights)
}



/// 供終端機 `net-caps` 與桌面管理介面檢視之單一 `NetAccess` 能力快照
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NetCapSnapshot {
    pub handle: CapHandle,
    pub slot: u16,
    pub rights: CapRights,
    pub policy: NetCapPolicy,
}

impl NetCapPolicy {
    pub const fn policy_protos(&self) -> NetProtoMask {
        self.proto_mask
    }

    pub const fn policy_prefix_ipv4(&self) -> [u8; 4] {
        self.allowed_ipv4
    }

    pub const fn policy_prefix_len(&self) -> u8 {
        self.prefix_len
    }

    pub const fn policy_port_min(&self) -> u16 {
        self.port_min
    }

    pub const fn policy_port_max(&self) -> u16 {
        self.port_max
    }
}

fn parse_ipv4_octets_strict(s: &str) -> Result<[u8; 4], &'static str> {
    let mut out = [0u8; 4];
    let mut count = 0usize;
    for part in s.split('.') {
        if count >= 4 || part.is_empty() {
            return Err("invalid IPv4 address");
        }
        out[count] = part.parse::<u8>().map_err(|_| "invalid IPv4 octet")?;
        count += 1;
    }
    if count != 4 {
        return Err("invalid IPv4 address");
    }
    Ok(out)
}

fn parse_port_range_token(tok: &str) -> Result<(u16, u16), &'static str> {
    if tok.is_empty() || tok == "*" || tok.eq_ignore_ascii_case("any") {
        return Ok((1, u16::MAX));
    }
    let sep = tok.find('-').or_else(|| tok.find(':'));
    if let Some(pos) = sep {
        let lo = tok[..pos]
            .parse::<u16>()
            .map_err(|_| "invalid min port")?;
        let hi = tok[pos + 1..]
            .parse::<u16>()
            .map_err(|_| "invalid max port")?;
        if lo == 0 || lo > hi {
            return Err("port range must satisfy 1 <= min <= max");
        }
        Ok((lo, hi))
    } else {
        let p = tok.parse::<u16>().map_err(|_| "invalid port")?;
        if p == 0 {
            return Err("port must be between 1 and 65535");
        }
        Ok((p, p))
    }
}

fn parse_proto_mask_token(tok: &str) -> Result<NetProtoMask, &'static str> {
    if tok.is_empty() {
        return Ok(NetProtoMask::TCP_CONNECT
            .union(NetProtoMask::UDP)
            .union(NetProtoMask::DNS));
    }
    let mut mask = NetProtoMask::NONE;
    for item in tok.split(&[',', '+', '|'][..]) {
        let t = item.trim();
        if t.is_empty() {
            continue;
        }
        if t.eq_ignore_ascii_case("tcp") || t.eq_ignore_ascii_case("tcp-connect") {
            mask = mask.union(NetProtoMask::TCP_CONNECT);
        } else if t.eq_ignore_ascii_case("listen") || t.eq_ignore_ascii_case("tcp-listen") {
            mask = mask.union(NetProtoMask::TCP_LISTEN);
        } else if t.eq_ignore_ascii_case("udp") {
            mask = mask.union(NetProtoMask::UDP);
        } else if t.eq_ignore_ascii_case("dns") {
            mask = mask.union(NetProtoMask::DNS);
        } else if t.eq_ignore_ascii_case("icmp") || t.eq_ignore_ascii_case("ping") {
            mask = mask.union(NetProtoMask::ICMP);
        } else if t.eq_ignore_ascii_case("outbound") || t.eq_ignore_ascii_case("default") {
            mask = mask.union(NetProtoMask::OUTBOUND_DEFAULT);
        } else if t == "*" || t.eq_ignore_ascii_case("all") {
            mask = mask.union(NetProtoMask::ALL);
        } else {
            return Err("unknown protocol (expected tcp,udp,dns,icmp,listen,all)");
        }
    }
    if mask.is_empty() {
        return Err("empty protocol mask");
    }
    Ok(mask)
}

/// 解析 `net-grant` 權限描述字串：`<ip[/prefix]|ip:port|any> [port|min-max|any] [tcp,udp,dns,icmp]`
pub fn parse_net_cap_spec(spec: &str) -> Result<NetCapPolicy, &'static str> {
    let mut parts = spec.split_ascii_whitespace();
    let Some(addr_tok) = parts.next() else {
        return Err("missing target IPv4/CIDR");
    };
    let second_tok = parts.next();
    let third_tok = parts.next();
    if parts.next().is_some() {
        return Err("too many arguments for net-grant");
    }

    let mut inline_ports: Option<(u16, u16)> = None;
    let (raw_ip, prefix_len) = if addr_tok == "*"
        || addr_tok.eq_ignore_ascii_case("any")
        || addr_tok == "0.0.0.0/0"
    {
        ([0, 0, 0, 0], 0u8)
    } else if let Some(slash) = addr_tok.find('/') {
        let ip = parse_ipv4_octets_strict(&addr_tok[..slash])?;
        let plen = addr_tok[slash + 1..]
            .parse::<u8>()
            .map_err(|_| "invalid CIDR prefix length")?;
        if plen > 32 {
            return Err("CIDR prefix length must be 0..=32");
        }
        (ip, plen)
    } else if let Some(colon) = addr_tok.find(':') {
        let ip = parse_ipv4_octets_strict(&addr_tok[..colon])?;
        inline_ports = Some(parse_port_range_token(&addr_tok[colon + 1..])?);
        (ip, 32u8)
    } else {
        (parse_ipv4_octets_strict(addr_tok)?, 32u8)
    };

    let mask_u32 = if prefix_len == 0 {
        0u32
    } else {
        !0u32 << (32 - prefix_len)
    };
    let norm_ip = (u32::from_be_bytes(raw_ip) & mask_u32).to_be_bytes();

    let default_protos = NetProtoMask::TCP_CONNECT
        .union(NetProtoMask::UDP)
        .union(NetProtoMask::DNS);

    let ((port_min, port_max), protos) = if let Some(ports) = inline_ports {
        if third_tok.is_some() {
            return Err("ports already specified in ip:port");
        }
        let pr = match second_tok {
            Some(t) => parse_proto_mask_token(t)?,
            None => default_protos,
        };
        (ports, pr)
    } else {
        match (second_tok, third_tok) {
            (None, None) => ((1u16, u16::MAX), default_protos),
            (Some(t1), None) => {
                let looks_like_port = t1 == "*"
                    || t1.eq_ignore_ascii_case("any")
                    || t1.bytes().next().map(|b| b.is_ascii_digit()).unwrap_or(false);
                if looks_like_port {
                    (parse_port_range_token(t1)?, default_protos)
                } else {
                    ((1u16, u16::MAX), parse_proto_mask_token(t1)?)
                }
            }
            (Some(t1), Some(t2)) => (parse_port_range_token(t1)?, parse_proto_mask_token(t2)?),
            (None, Some(_)) => unreachable!(),
        }
    };

    NetCapPolicy::new(protos, norm_ip, prefix_len, port_min, port_max).ok_or("invalid CIDR/port/proto policy")
}

impl CSpace {
    /// 列出此 `CSpace` 內所有有效 `CapObject::VfsDirScope` 能力快照，回傳有效總數
    pub fn list_vfs_dir_scopes(&self, out: &mut [VfsCapSnapshot]) -> usize {
        let mut written = 0usize;
        for (idx, entry) in self.entries.iter().enumerate() {
            if !entry.active {
                continue;
            }
            if let CapObject::VfsDirScope { scope_id, .. } = entry.object {
                let prefix_s = self.resolve_vfs_prefix(scope_id).unwrap_or("");
                if written < out.len() {
                    let mut buf = [0u8; MAX_VFS_CAP_SNAP_PATH];
                    let mut take = prefix_s.len().min(MAX_VFS_CAP_SNAP_PATH);
                    while take > 0 && !prefix_s.is_char_boundary(take) {
                        take -= 1;
                    }
                    buf[..take].copy_from_slice(&prefix_s.as_bytes()[..take]);
                    out[written] = VfsCapSnapshot {
                        handle: CapHandle::pack(self.cspace_id, idx as u16, entry.generation),
                        slot: idx as u16,
                        rights: entry.rights,
                        root_prefix: buf,
                        prefix_len: take as u16,
                    };
                }
                written += 1;
            }
        }
        written
    }

    /// 撤銷此 `CSpace` 內所有 `CapObject::VfsDirScope` 目錄能力
    pub fn revoke_all_vfs_dir_scopes(&mut self) -> usize {
        let mut targets: alloc::vec::Vec<alloc::string::String> = alloc::vec::Vec::new();
        for entry in &self.entries {
            if !entry.active {
                continue;
            }
            if let CapObject::VfsDirScope { scope_id, .. } = entry.object {
                if let Some(s) = self.resolve_vfs_prefix(scope_id) {
                    if !targets.iter().any(|t| t.as_str() == s) {
                        targets.push(alloc::string::String::from(s));
                    }
                }
            }
        }
        let mut revoked = 0usize;
        for s in &targets {
            loop {
                let cnt = self.revoke_vfs_dir_scope(s);
                if cnt == 0 {
                    break;
                }
                revoked = revoked.saturating_add(cnt);
            }
        }
        revoked
    }

    /// 列出此 `CSpace` 內所有有效 `CapObject::NetAccess` 能力快照，回傳有效總數
    pub fn list_net_caps(&self, out: &mut [NetCapSnapshot]) -> usize {
        let mut total = 0usize;
        for idx in 0..self.entries.len() {
            let gen_val = self.entries[idx].generation;
            if gen_val == 0 {
                continue;
            }
            let cand = CapHandle::pack(self.cspace_id, idx as u16, gen_val);
            let Ok(entry) = self.lookup(cand, CapRights::NONE) else {
                continue;
            };
            if let CapObject::NetAccess(policy) = entry.object {
                if total < out.len() {
                    out[total] = NetCapSnapshot {
                        handle: cand,
                        slot: idx as u16,
                        rights: entry.rights,
                        policy,
                    };
                }
                total += 1;
            }
        }
        total
    }

    pub fn find_net_cap_by_slot(&self, slot_idx: usize) -> Option<CapHandle> {
        let entry = self.entries.get(slot_idx)?;
        if !entry.active || entry.generation == 0 {
            return None;
        }
        if matches!(entry.object, CapObject::NetAccess(_)) {
            Some(CapHandle::pack(self.cspace_id, slot_idx as u16, entry.generation))
        } else {
            None
        }
    }

    /// 核心監督器強制級聯撤銷指定 `NetAccess` 控制碼（即使該派生子能力本身未帶 `REVOKE` 權限位元）
    pub fn force_revoke_net_cap(&mut self, target: CapHandle) -> Result<usize, CapError> {
        let entry = self.lookup(target, CapRights::NONE)?;
        let is_net = matches!(entry.object, CapObject::NetAccess(_));
        if !is_net {
            return Err(CapError::InvalidHandle);
        }
        let slot_idx = target.slot();
        if slot_idx >= self.entries.len() {
            return Err(CapError::InvalidHandle);
        }
        self.entries[slot_idx].rights = self.entries[slot_idx].rights.union(CapRights::REVOKE);
        self.revoke(target)
    }

    /// 一次撤銷此 `CSpace` 內所有有效 `NetAccess` 網路能力，回傳總撤銷槽位數
    /// 建立預載出廠私隱能力上限之全域私隱閘門 `CSpace`
    pub fn new_with_default_privacy_gate(cspace_id: u16) -> Self {
        let mut sp = Self::new(cspace_id);
        let _ = sp.mint_privacy_gate(
            PrivacyPermMask::DEFAULT_SYSTEM_GATE,
            CapRights::READ.union(CapRights::DERIVE).union(CapRights::REVOKE),
        );
        sp
    }

    /// 鑄造私隱與系統服務能力控制碼
    pub fn mint_privacy_gate(
        &mut self,
        perms: PrivacyPermMask,
        rights: CapRights,
    ) -> Result<CapHandle, CapError> {
        let clean = PrivacyPermMask::from_bits(perms.bits());
        if clean.is_empty() {
            return Err(CapError::PermissionDenied);
        }
        self.mint(CapObject::PrivacyGate { perm_mask: clean }, rights)
    }

    /// 彙總此 `CSpace` 目前持有且具備 `READ` 權限之所有有效私隱能力位元
    pub fn effective_privacy_mask(&self) -> PrivacyPermMask {
        let mut acc = PrivacyPermMask::NONE;
        for e in &self.entries {
            if e.active && e.rights.contains(CapRights::READ) {
                if let CapObject::PrivacyGate { perm_mask } = e.object {
                    acc = acc.union(perm_mask);
                }
            }
        }
        acc
    }

    /// 驗證此 `CSpace` 是否具備指定之私隱能力控制碼
    pub fn check_privacy_perm(&self, required: PrivacyPermMask) -> bool {
        self.effective_privacy_mask().contains(required)
    }

    /// 撤銷此 `CSpace` 內所有 `PrivacyGate` 控制碼
    pub fn revoke_all_privacy_gates(&mut self) -> usize {
        let mut targets = [CapHandle::NULL; MAX_CAPS_PER_CSPACE];
        let mut count = 0usize;
        for (idx, e) in self.entries.iter().enumerate() {
            if e.active && matches!(e.object, CapObject::PrivacyGate { .. }) && count < MAX_CAPS_PER_CSPACE {
                targets[count] = CapHandle::pack(self.cspace_id, idx as u16, e.generation);
                count += 1;
            }
        }
        let mut revoked = 0usize;
        for &h in &targets[..count] {
            if let Ok(n) = self.revoke(h) {
                revoked += n;
            }
        }
        revoked
    }

    /// 原子更新此 `CSpace` 之私隱能力集合（先撤銷舊 `PrivacyGate` 控制碼再按新位元重鑄，防止殘留控制碼越權）
    pub fn set_privacy_perm(
        &mut self,
        delta: PrivacyPermMask,
        grant: bool,
    ) -> Result<PrivacyPermMask, CapError> {
        let cur = self.effective_privacy_mask();
        let next = if grant {
            cur.union(PrivacyPermMask::from_bits(delta.bits()))
        } else {
            cur.without(delta)
        };
        let _ = self.revoke_all_privacy_gates();
        if !next.is_empty() {
            let _ = self.mint_privacy_gate(
                next,
                CapRights::READ.union(CapRights::DERIVE).union(CapRights::REVOKE),
            )?;
        }
        Ok(next)
    }

    pub fn revoke_all_net_caps(&mut self) -> usize {
        let mut total_revoked = 0usize;
        let max_iters = self.entries.len();
        for _ in 0..max_iters {
            let mut one = [NetCapSnapshot {
                handle: CapHandle::NULL,
                slot: 0,
                rights: CapRights::NONE,
                policy: NetCapPolicy::new(NetProtoMask::TCP_CONNECT, [0, 0, 0, 0], 0, 1, 1)
                    .unwrap(),
            }; 1];
            if self.list_net_caps(&mut one) == 0 {
                break;
            }
            match self.force_revoke_net_cap(one[0].handle) {
                Ok(n) if n > 0 => total_revoked += n,
                _ => break,
            }
        }
        total_revoked
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_step19a1_default_deny_and_cidr_port_proto_filtering() {
        // 確保新增 NetAccess 不會膨脹 CapObject 既有 24-byte 佈局
        assert!(core::mem::size_of::<CapObject>() <= 24);

        let mut cspace = CSpace::new(7);
        let vmo_cap = cspace
            .mint(
                CapObject::Vmo {
                    vmo_id: 1,
                    page_count: 4,
                },
                CapRights::READ.union(CapRights::WRITE).union(CapRights::SEND),
            )
            .expect("mint vmo");

        let net_rw = CapRights::SEND.union(CapRights::RECV);

        // 1) Default-Deny：未鑄造 NetAccess 時，POSIX 查詢與拿 VMO 句柄冒充均被拒絕
        assert_eq!(
            cspace.find_net_proto_cap(net_rw, NetProtoMask::TCP_CONNECT),
            Err(CapError::PermissionDenied)
        );
        assert_eq!(
            cspace.find_net_endpoint_cap(net_rw, NetProtoMask::TCP_CONNECT, [10, 0, 2, 2], 80),
            Err(CapError::PermissionDenied)
        );
        assert_eq!(
            cspace.check_net_proto(vmo_cap, CapRights::SEND, NetProtoMask::TCP_CONNECT),
            Err(CapError::PermissionDenied)
        );

        // 2) 非法前綴 (>32)、空協定或反轉埠區間一律拒絕建立
        assert!(NetCapPolicy::new(NetProtoMask::NONE, [0; 4], 0, 1, 80).is_none());
        assert!(NetCapPolicy::new(NetProtoMask::TCP_CONNECT, [0; 4], 33, 1, 80).is_none());
        assert!(NetCapPolicy::new(NetProtoMask::TCP_CONNECT, [0; 4], 24, 8080, 80).is_none());

        // 3) 鑄造 10.0.2.99/24（應自動正規化為 10.0.2.0/24），僅允許 TCP_CONNECT + DNS，埠 8000..=8080
        let pol = NetCapPolicy::new(
            NetProtoMask::TCP_CONNECT.union(NetProtoMask::DNS),
            [10, 0, 2, 99],
            24,
            8000,
            8080,
        )
        .expect("valid policy");
        assert_eq!(pol.allowed_ipv4, [10, 0, 2, 0]);

        let h_net = cspace.mint_net_access(pol, net_rw).expect("mint net");
        assert!(cspace
            .check_net_endpoint(h_net, net_rw, NetProtoMask::TCP_CONNECT, [10, 0, 2, 2], 8000)
            .is_ok());
        assert!(cspace
            .check_net_endpoint(h_net, net_rw, NetProtoMask::TCP_CONNECT, [10, 0, 2, 254], 8080)
            .is_ok());
        // 跨子網、越界埠、埠 0 與未授權協定（UDP）全數攔截
        assert_eq!(
            cspace.check_net_endpoint(h_net, net_rw, NetProtoMask::TCP_CONNECT, [10, 0, 3, 2], 8000),
            Err(CapError::PermissionDenied)
        );
        assert_eq!(
            cspace.check_net_endpoint(h_net, net_rw, NetProtoMask::TCP_CONNECT, [10, 0, 2, 2], 80),
            Err(CapError::PermissionDenied)
        );
        assert_eq!(
            cspace.check_net_endpoint(h_net, net_rw, NetProtoMask::TCP_CONNECT, [10, 0, 2, 2], 0),
            Err(CapError::PermissionDenied)
        );
        assert_eq!(
            cspace.check_net_endpoint(h_net, net_rw, NetProtoMask::UDP, [10, 0, 2, 2], 8000),
            Err(CapError::PermissionDenied)
        );
    }

    #[test]
    fn verify_step19a1_monotonic_attenuation_cascade_revoke_and_transfer() {
        let mut cs_a = CSpace::new(10);
        let mut cs_b = CSpace::new(20);

        let root_rights = CapRights::SEND
            .union(CapRights::RECV)
            .union(CapRights::DERIVE)
            .union(CapRights::REVOKE)
            .union(CapRights::GRANT);
        let root = cs_a
            .mint_net_access(NetCapPolicy::full_outbound(), root_rights)
            .expect("mint full_outbound root");

        // 1) 第一層收窄：0.0.0.0/0 -> 10.0.0.0/8，協定收窄為 TCP_CONNECT | DNS，埠收窄為 80..=8080
        let p_sub = NetCapPolicy::new(
            NetProtoMask::TCP_CONNECT.union(NetProtoMask::DNS),
            [10, 0, 0, 0],
            8,
            80,
            8080,
        )
        .unwrap();
        let child_rights = CapRights::SEND
            .union(CapRights::RECV)
            .union(CapRights::DERIVE)
            .union(CapRights::GRANT);
        let child = cs_a
            .derive_net_access(root, child_rights, p_sub)
            .expect("derive /8 child");

        // 2) 測試各種提權企圖（放大 CIDR、跳出子網、放寬埠號、偷加 UDP 協定、偷加 REVOKE 權限）
        let p_wider_cidr =
            NetCapPolicy::new(NetProtoMask::TCP_CONNECT, [10, 0, 0, 0], 4, 80, 8080).unwrap();
        assert_eq!(
            cs_a.derive_net_access(child, CapRights::SEND, p_wider_cidr),
            Err(CapError::RightsEscalation)
        );

        let p_other_net =
            NetCapPolicy::new(NetProtoMask::TCP_CONNECT, [192, 168, 1, 0], 24, 80, 8080).unwrap();
        assert_eq!(
            cs_a.derive_net_access(child, CapRights::SEND, p_other_net),
            Err(CapError::RightsEscalation)
        );

        let p_wider_port =
            NetCapPolicy::new(NetProtoMask::TCP_CONNECT, [10, 0, 2, 0], 24, 22, 8080).unwrap();
        assert_eq!(
            cs_a.derive_net_access(child, CapRights::SEND, p_wider_port),
            Err(CapError::RightsEscalation)
        );

        let p_extra_proto = NetCapPolicy::new(
            NetProtoMask::TCP_CONNECT.union(NetProtoMask::UDP),
            [10, 0, 2, 0],
            24,
            80,
            8080,
        )
        .unwrap();
        assert_eq!(
            cs_a.derive_net_access(child, CapRights::SEND, p_extra_proto),
            Err(CapError::RightsEscalation)
        );

        assert_eq!(
            cs_a.derive_net_access(child, root_rights, p_sub),
            Err(CapError::RightsEscalation)
        );

        // 3) 第二層收窄：10.0.0.0/8 -> 10.0.2.2/32 單一主機單一埠 8000，且剝奪 DERIVE / GRANT
        let p_host =
            NetCapPolicy::new(NetProtoMask::TCP_CONNECT, [10, 0, 2, 2], 32, 8000, 8000).unwrap();
        let leaf_rw = CapRights::SEND.union(CapRights::RECV);
        let leaf = cs_a
            .derive_net_access(child, leaf_rw, p_host)
            .expect("derive /32 leaf");
        assert!(cs_a
            .check_net_endpoint(leaf, leaf_rw, NetProtoMask::TCP_CONNECT, [10, 0, 2, 2], 8000)
            .is_ok());
        assert_eq!(
            cs_a.check_net_endpoint(leaf, leaf_rw, NetProtoMask::TCP_CONNECT, [10, 0, 2, 3], 8000),
            Err(CapError::PermissionDenied)
        );
        // leaf 無 DERIVE 權限，禁止再派生
        assert_eq!(
            cs_a.derive_net_access(leaf, CapRights::SEND, p_host),
            Err(CapError::PermissionDenied)
        );

        // 4) 跨 CSpace 轉移 child 至沙盒 cs_b（僅授予 SEND | RECV），並拒絕跨 CSpace 混用句柄
        let sandbox_cap = transfer_cap(&cs_a, &mut cs_b, child, leaf_rw).expect("transfer_cap");
        assert_eq!(
            cs_b.check_net_proto(child, CapRights::SEND, NetProtoMask::TCP_CONNECT),
            Err(CapError::WrongCSpace)
        );
        let (found_h, _) = cs_b
            .find_net_endpoint_cap(leaf_rw, NetProtoMask::TCP_CONNECT, [10, 0, 2, 2], 8080)
            .expect("posix find in cs_b");
        assert_eq!(found_h, sandbox_cap);

        // 5) 級聯撤銷 root：root + child + leaf 三個槽位一次過失效並推進 generation
        let revoked = cs_a.revoke(root).expect("cascade revoke root");
        assert_eq!(revoked, 3);
        assert_eq!(cs_a.active_count(), 0);
        assert_eq!(
            cs_a.check_net_proto(leaf, CapRights::SEND, NetProtoMask::TCP_CONNECT),
            Err(CapError::StaleHandle)
        );
        assert_eq!(
            cs_a.find_net_proto_cap(CapRights::SEND, NetProtoMask::TCP_CONNECT),
            Err(CapError::PermissionDenied)
        );
    }

    #[test]
    fn verify_step27a2b_cspace_long_vfs_dir_scope_1024b_and_size_invariant() {
        assert!(core::mem::size_of::<CapObject>() <= 24);
        let mut cs = CSpace::new(77);
        let long_dir = "/Users/administrator/Documents/Projects/LiberateOS-2026/Stage27A-LongPrefix";
        assert!(long_dir.len() > 64);

        let rw = CapRights::READ.union(CapRights::WRITE).union(CapRights::DERIVE);
        let h = cs.mint_vfs_dir_scope(long_dir, rw).expect("mint long dir scope");
        let child_h = cs.derive(h, CapRights::READ).expect("derive read-only child");
        assert!(child_h != CapHandle::NULL);

        let allowed_file = alloc::format!("{}/subdir/report.txt", long_dir);
        assert!(cs.check_vfs_dir_access(&allowed_file, CapRights::READ.union(CapRights::WRITE)));
        assert!(!cs.check_vfs_dir_access("/Users/administrator/Documents/Projects/Other/a.txt", CapRights::READ));
        assert!(!cs.check_vfs_dir_access("/sys/os-release", CapRights::READ));

        let mut snaps = [VfsCapSnapshot::empty(); 4];
        let cnt = cs.list_vfs_dir_scopes(&mut snaps);
        assert_eq!(cnt, 2);
        assert_eq!(snaps[0].prefix_str(), long_dir);

        assert_eq!(cs.revoke_vfs_dir_scope(long_dir), 2);
        assert!(!cs.check_vfs_dir_access(&allowed_file, CapRights::READ));
    }

    #[test]
    fn verify_x11a_cspace_privacy_gate_capabilities_and_size_invariant() {
        assert!(core::mem::size_of::<CapObject>() <= 24);
        let mut sp = CSpace::new_with_default_privacy_gate(0x77);
        assert!(sp.check_privacy_perm(PrivacyPermMask::BLUETOOTH));
        assert!(sp.check_privacy_perm(PrivacyPermMask::LOCAL_NETWORK));
        assert!(sp.check_privacy_perm(PrivacyPermMask::FULL_DISK));
        assert!(!sp.check_privacy_perm(PrivacyPermMask::CAMERA));
        assert!(!sp.check_privacy_perm(PrivacyPermMask::MICROPHONE));

        sp.set_privacy_perm(PrivacyPermMask::CAMERA, true).unwrap();
        assert!(sp.check_privacy_perm(PrivacyPermMask::CAMERA));
        sp.set_privacy_perm(PrivacyPermMask::CAMERA, false).unwrap();
        assert!(!sp.check_privacy_perm(PrivacyPermMask::CAMERA));
    }
}
