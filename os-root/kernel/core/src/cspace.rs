// kernel/core/src/cspace.rs
// 100% 零 unsafe：繼承自 kernel/core 頂層 #![forbid(unsafe_code)]

pub const MAX_CAPS_PER_CSPACE: usize = 24;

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
    entries: [CapEntry; MAX_CAPS_PER_CSPACE],
}

impl CSpace {
    pub const fn new(cspace_id: u16) -> Self {
        Self {
            cspace_id,
            entries: [CapEntry::empty(); MAX_CAPS_PER_CSPACE],
        }
    }

    pub fn reset(&mut self, cspace_id: u16) {
        self.cspace_id = cspace_id;
        for e in &mut self.entries {
            e.active = false;
            e.generation = 1;
            e.parent_slot = None;
            e.rights = CapRights::NONE;
            e.object = CapObject::Null;
        }
    }

    pub const fn id(&self) -> u16 {
        self.cspace_id
    }

    fn alloc_slot(&self) -> Result<usize, CapError> {
        self.entries
            .iter()
            .position(|e| !e.active)
            .ok_or(CapError::TableFull)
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

        let mut marked = [false; MAX_CAPS_PER_CSPACE];
        marked[root_slot] = true;

        let mut changed = true;
        while changed {
            changed = false;
            for i in 0..MAX_CAPS_PER_CSPACE {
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
