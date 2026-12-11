// kernel/core/src/vfs.rs
// 100% 零 unsafe：繼承自 kernel/core 頂層 #![forbid(unsafe_code)]

use crate::cowfs::{
    verify_merkle_proof, CowFsError, CowObjectStore, CowStreamId, COW_STORE, COW_TEST_MUTEX,
};
use crate::crypto::{ct_eq_32, Blake3Hasher, CryptoError};
use crate::cspace::{transfer_cap, CSpace, CapError, CapHandle, CapObject, CapRights};
use crate::syscall::{BOOT_TEST_MUTEX, KERNEL_RUNTIME};
use crate::vmm::FrameAllocator;
use kernel_hal::sync::SpinLock;
use kernel_hal::{ArchHal, PhysAddr};

pub const MAX_VFS_INODES: usize = 8;
pub const MAX_FORKS_PER_INODE: usize = 4;
pub const MAX_VFS_PATH_LEN: usize = 64;
pub const MAX_STREAM_NAME_LEN: usize = 24;

pub static VFS_MANAGER: SpinLock<VfsManager> = SpinLock::new(VfsManager::new());

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum VfsError {
    NotMounted,
    WrongMount,
    InvalidPath,
    PathTooLong,
    PathTraversalBlocked,
    InvalidStreamName,
    UnsupportedStreamType,
    NotFound,
    AlreadyExists,
    InodeTableFull,
    ForkTableFull,
    ReadOnlySnapshot,
    CannotUnlinkPrimaryStream,
    StaleStreamCapability,
    Cap(CapError),
    Cow(CowFsError),
}

impl From<CapError> for VfsError {
    fn from(e: CapError) -> Self {
        Self::Cap(e)
    }
}

impl From<CowFsError> for VfsError {
    fn from(e: CowFsError) -> Self {
        Self::Cow(e)
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VfsOpenFlags(u32);

impl VfsOpenFlags {
    pub const READ: Self = Self(1 << 0);
    pub const WRITE: Self = Self(1 << 1);
    pub const CREATE: Self = Self(1 << 2);

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }
}

/// 辨識呼叫端使用之 OS 人格路徑語法
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum StreamFlavor {
    /// 標準預設主資料流 (`/dir/file`、`file::$DATA` 或 `file/..namedfork/data`)
    PrimaryData,
    /// Classic Mac / macOS HFS+ / APFS Resource Fork (`file/..namedfork/rsrc`)
    AppleResourceFork,
    /// Apple 具名附屬分支 (`file/..namedfork/<name>`)
    AppleNamedFork,
    /// Windows NTFS Alternate Data Stream (`file:Stream` 或 `file:Stream:$DATA`)
    NtfsAds,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ParsedVfsPath {
    base_path: [u8; MAX_VFS_PATH_LEN],
    base_len: usize,
    stream_name: [u8; MAX_STREAM_NAME_LEN],
    stream_len: usize,
    pub flavor: StreamFlavor,
}

impl ParsedVfsPath {
    pub fn base_path_bytes(&self) -> &[u8] {
        &self.base_path[..self.base_len]
    }

    pub fn stream_name_bytes(&self) -> &[u8] {
        &self.stream_name[..self.stream_len]
    }

    pub const fn is_primary(&self) -> bool {
        self.stream_len == 0
    }
}

fn eq_ascii_nocase(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    for i in 0..a.len() {
        if !a[i].eq_ignore_ascii_case(&b[i]) {
            return false;
        }
    }
    true
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    (0..=(haystack.len() - needle.len())).find(|&i| &haystack[i..i + needle.len()] == needle)
}

fn validate_stream_ident(raw: &[u8]) -> Result<(), VfsError> {
    if raw.is_empty() || raw.len() > MAX_STREAM_NAME_LEN {
        return Err(VfsError::InvalidStreamName);
    }
    for &b in raw {
        if b <= 0x1F || b == 0x7F || b == b'/' || b == b'\\' || b == b':' {
            return Err(VfsError::InvalidStreamName);
        }
    }
    Ok(())
}

fn validate_base_segments(base: &[u8]) -> Result<(), VfsError> {
    if base.len() < 2 || base[0] != b'/' || base.len() > MAX_VFS_PATH_LEN {
        return Err(VfsError::InvalidPath);
    }
    for seg in base[1..].split(|&b| b == b'/') {
        if seg.is_empty() {
            return Err(VfsError::InvalidPath);
        }
        if seg == b"." || seg == b".." {
            return Err(VfsError::PathTraversalBlocked);
        }
        for &b in seg {
            if b <= 0x1F || b == 0x7F || b == b':' {
                return Err(VfsError::InvalidPath);
            }
        }
    }
    Ok(())
}

/// 跨 OS 人格統一路徑解析器：同時支援 POSIX、Windows NTFS ADS (`:stream:$DATA`) 與 Apple (`..namedfork/rsrc`)
pub fn parse_vfs_path(raw_path: &str) -> Result<ParsedVfsPath, VfsError> {
    let mut bytes = raw_path.as_bytes();
    if bytes.is_empty() {
        return Err(VfsError::InvalidPath);
    }

    // 相容 Windows / DOS 磁碟機前綴（如 "C:\apps\file:ads" -> "\apps\file:ads"）
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        bytes = &bytes[2..];
    }

    // 正規化 '\' -> '/' 並折疊連續斜線至固定 128-Byte 工作緩衝區
    let mut norm = [0u8; 128];
    let mut nlen = 0usize;
    if bytes[0] != b'/' && bytes[0] != b'\\' {
        return Err(VfsError::InvalidPath);
    }

    for &b in bytes {
        let ch = if b == b'\\' { b'/' } else { b };
        if ch == b'/' && nlen > 0 && norm[nlen - 1] == b'/' {
            continue;
        }
        if nlen >= norm.len() {
            return Err(VfsError::PathTooLong);
        }
        norm[nlen] = ch;
        nlen += 1;
    }
    while nlen > 1 && norm[nlen - 1] == b'/' {
        nlen -= 1;
    }
    let clean = &norm[..nlen];

    // 1. 優先檢查 Classic Mac / APFS / HFS+ `..namedfork/<fork>` 語法
    const NAMEDFORK_MARKER: &[u8] = b"/..namedfork/";
    if let Some(pos) = find_subslice(clean, NAMEDFORK_MARKER) {
        let base_part = &clean[..pos];
        let fork_part = &clean[pos + NAMEDFORK_MARKER.len()..];
        validate_base_segments(base_part)?;
        validate_stream_ident(fork_part)?;

        let mut out = ParsedVfsPath {
            base_path: [0u8; MAX_VFS_PATH_LEN],
            base_len: base_part.len(),
            stream_name: [0u8; MAX_STREAM_NAME_LEN],
            stream_len: 0,
            flavor: StreamFlavor::PrimaryData,
        };
        out.base_path[..base_part.len()].copy_from_slice(base_part);

        if fork_part == b"data" {
            out.flavor = StreamFlavor::PrimaryData;
        } else if fork_part == b"rsrc" {
            out.stream_name[..4].copy_from_slice(b"rsrc");
            out.stream_len = 4;
            out.flavor = StreamFlavor::AppleResourceFork;
        } else {
            out.stream_name[..fork_part.len()].copy_from_slice(fork_part);
            out.stream_len = fork_part.len();
            out.flavor = StreamFlavor::AppleNamedFork;
        }
        return Ok(out);
    }

    // 2. 檢查最後一個檔名區段是否帶有 Windows NTFS ADS `:stream[:$DATA]`
    let last_slash = clean
        .iter()
        .rposition(|&b| b == b'/')
        .ok_or(VfsError::InvalidPath)?;
    let dir_prefix = &clean[..last_slash];
    let final_seg = &clean[last_slash + 1..];
    if final_seg.is_empty() {
        return Err(VfsError::InvalidPath);
    }

    if let Some(colon_rel) = final_seg.iter().position(|&b| b == b':') {
        let file_only = &final_seg[..colon_rel];
        if file_only.is_empty() {
            return Err(VfsError::InvalidPath);
        }
        let ads_spec = &final_seg[colon_rel + 1..];
        if ads_spec.is_empty() {
            return Err(VfsError::InvalidStreamName);
        }

        // 解析可選之 `:<$TYPE>` 後綴（僅支援 NTFS 資料流 `:$DATA`）
        let stream_ident = if let Some(second_colon) = ads_spec.iter().position(|&b| b == b':') {
            let name_part = &ads_spec[..second_colon];
            let type_part = &ads_spec[second_colon + 1..];
            if !eq_ascii_nocase(type_part, b"$DATA") {
                return Err(VfsError::UnsupportedStreamType);
            }
            name_part
        } else {
            if eq_ascii_nocase(ads_spec, b"$DATA") {
                return Err(VfsError::InvalidStreamName);
            }
            ads_spec
        };

        let base_total = dir_prefix.len() + 1 + file_only.len();
        if base_total > MAX_VFS_PATH_LEN {
            return Err(VfsError::PathTooLong);
        }
        let mut base_buf = [0u8; MAX_VFS_PATH_LEN];
        base_buf[..dir_prefix.len()].copy_from_slice(dir_prefix);
        base_buf[dir_prefix.len()] = b'/';
        base_buf[dir_prefix.len() + 1..base_total].copy_from_slice(file_only);
        validate_base_segments(&base_buf[..base_total])?;

        let mut out = ParsedVfsPath {
            base_path: base_buf,
            base_len: base_total,
            stream_name: [0u8; MAX_STREAM_NAME_LEN],
            stream_len: 0,
            flavor: StreamFlavor::PrimaryData,
        };

        if !stream_ident.is_empty() {
            validate_stream_ident(stream_ident)?;
            out.stream_name[..stream_ident.len()].copy_from_slice(stream_ident);
            out.stream_len = stream_ident.len();
            out.flavor = StreamFlavor::NtfsAds;
        }
        return Ok(out);
    }

    // 3. 標準 POSIX / 預設主資料流路徑
    if clean.len() > MAX_VFS_PATH_LEN {
        return Err(VfsError::PathTooLong);
    }
    validate_base_segments(clean)?;
    let mut out = ParsedVfsPath {
        base_path: [0u8; MAX_VFS_PATH_LEN],
        base_len: clean.len(),
        stream_name: [0u8; MAX_STREAM_NAME_LEN],
        stream_len: 0,
        flavor: StreamFlavor::PrimaryData,
    };
    out.base_path[..clean.len()].copy_from_slice(clean);
    Ok(out)
}

#[derive(Copy, Clone)]
struct ForkEntry {
    active: bool,
    name_len: u8,
    name: [u8; MAX_STREAM_NAME_LEN],
    cow_id: CowStreamId,
}

impl ForkEntry {
    const fn empty() -> Self {
        Self {
            active: false,
            name_len: 0,
            name: [0u8; MAX_STREAM_NAME_LEN],
            cow_id: CowStreamId::EMPTY,
        }
    }

    fn matches_name(&self, target: &[u8]) -> bool {
        self.active && (self.name_len as usize) == target.len() && &self.name[..target.len()] == target
    }
}

#[derive(Copy, Clone)]
struct VfsInode {
    in_use: bool,
    read_only_snap: bool,
    mount_id: u16,
    inode_id: u32,
    path_len: u8,
    path: [u8; MAX_VFS_PATH_LEN],
    forks: [ForkEntry; MAX_FORKS_PER_INODE],
}

impl VfsInode {
    const fn empty() -> Self {
        Self {
            in_use: false,
            read_only_snap: false,
            mount_id: 0,
            inode_id: 0,
            path_len: 0,
            path: [0u8; MAX_VFS_PATH_LEN],
            forks: [ForkEntry::empty(); MAX_FORKS_PER_INODE],
        }
    }

    fn matches_base_path(&self, mount_id: u16, target: &[u8]) -> bool {
        self.in_use
            && self.mount_id == mount_id
            && (self.path_len as usize) == target.len()
            && &self.path[..target.len()] == target
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VfsInodeStat {
    pub inode_id: u32,
    pub fork_count: usize,
    pub total_logical_bytes: usize,
    pub read_only_snap: bool,
    pub manifest_b3_root: [u8; 32],
}

pub struct VfsManager {
    mounted: bool,
    mount_id: u16,
    next_inode_id: u32,
    inodes: [VfsInode; MAX_VFS_INODES],
}

impl Default for VfsManager {
    fn default() -> Self {
        Self::new()
    }
}

impl VfsManager {
    pub const fn new() -> Self {
        Self {
            mounted: false,
            mount_id: 0,
            next_inode_id: 100,
            inodes: [VfsInode::empty(); MAX_VFS_INODES],
        }
    }

    /// 原地重置所有 Inode 與具名資料流表項（0 Bytes 堆疊臨時物件分配）
    pub fn reset(&mut self) {
        self.mounted = false;
        self.mount_id = 0;
        self.next_inode_id = 100;
        for inode in &mut self.inodes {
            inode.in_use = false;
            inode.read_only_snap = false;
            inode.mount_id = 0;
            inode.inode_id = 0;
            inode.path_len = 0;
            inode.path.fill(0);
            for fork in &mut inode.forks {
                fork.active = false;
                fork.name_len = 0;
                fork.name.fill(0);
                fork.cow_id = CowStreamId::EMPTY;
            }
        }
    }

    /// 掛載 VFS 並於擁有者 CSpace 鑄造根目錄能力控制碼（無此能力者無法執行路徑解析或列舉附屬流）
    pub fn mount(
        &mut self,
        owner_cspace: &mut CSpace,
        mount_id: u16,
        rights: CapRights,
    ) -> Result<CapHandle, VfsError> {
        self.reset();
        self.mounted = true;
        self.mount_id = mount_id;
        let cap = owner_cspace.mint(CapObject::VfsRoot { mount_id }, rights)?;
        Ok(cap)
    }

    fn verify_root_cap(
        &self,
        cspace: &CSpace,
        root_cap: CapHandle,
        required: CapRights,
    ) -> Result<u16, VfsError> {
        if !self.mounted {
            return Err(VfsError::NotMounted);
        }
        let entry = cspace.lookup(root_cap, required)?;
        match entry.object {
            CapObject::VfsRoot { mount_id } if mount_id == self.mount_id => Ok(mount_id),
            CapObject::VfsRoot { .. } => Err(VfsError::WrongMount),
            _ => Err(VfsError::Cap(CapError::InvalidHandle)),
        }
    }

    fn resolve_stream_cap(
        &self,
        cspace: &CSpace,
        stream_cap: CapHandle,
        required: CapRights,
    ) -> Result<(usize, usize, CowStreamId), VfsError> {
        if !self.mounted {
            return Err(VfsError::NotMounted);
        }
        let entry = cspace.lookup(stream_cap, required)?;
        let (inode_id, fork_slot, cow_slot, cow_gen) = match entry.object {
            CapObject::VfsStream {
                inode_id,
                fork_slot,
                cow_slot,
                cow_gen,
            } => (inode_id, fork_slot as usize, cow_slot, cow_gen),
            _ => return Err(VfsError::Cap(CapError::InvalidHandle)),
        };

        let inode_idx = self
            .inodes
            .iter()
            .position(|n| n.in_use && n.inode_id == inode_id)
            .ok_or(VfsError::StaleStreamCapability)?;

        let fork = self.inodes[inode_idx]
            .forks
            .get(fork_slot)
            .filter(|f| f.active)
            .ok_or(VfsError::StaleStreamCapability)?;

        let expected_cow = CowStreamId::from_parts(cow_slot, cow_gen);
        if fork.cow_id != expected_cow {
            return Err(VfsError::StaleStreamCapability);
        }
        Ok((inode_idx, fork_slot, expected_cow))
    }

    fn find_inode_idx(&self, mount_id: u16, base_path: &[u8]) -> Option<usize> {
        self.inodes
            .iter()
            .position(|n| n.matches_base_path(mount_id, base_path))
    }

    fn compute_inode_manifest_root(
        &self,
        store: &CowObjectStore,
        inode_idx: usize,
    ) -> Result<(usize, usize, [u8; 32]), VfsError> {
        let inode = &self.inodes[inode_idx];
        let mut h = Blake3Hasher::new_derive_key("LIBERATE-OS-VFS-INODE-MANIFEST-V1");

        let mut fork_count = 0usize;
        let mut total_bytes = 0usize;
        for (slot_idx, fork) in inode.forks.iter().enumerate() {
            if fork.active {
                let info = store.stream_info(fork.cow_id)?;
                h.update(&[slot_idx as u8, fork.name_len]);
                h.update(&fork.name[..fork.name_len as usize]);
                h.update(&(info.logical_len as u64).to_le_bytes());
                h.update(&info.merkle_root);
                fork_count += 1;
                total_bytes = total_bytes.saturating_add(info.logical_len);
            }
        }
        Ok((fork_count, total_bytes, h.finalize()))
    }

    /// 開啟或建立主資料流、NTFS ADS 或 Apple Resource Fork，並鑄造細粒度 `CapObject::VfsStream` 控制碼
    pub fn open_stream<H: ArchHal>(
        &mut self,
        store: &mut CowObjectStore,
        cspace: &mut CSpace,
        root_cap: CapHandle,
        raw_path: &str,
        flags: VfsOpenFlags,
    ) -> Result<CapHandle, VfsError> {
        let mut req_root = CapRights::READ;
        if flags.contains(VfsOpenFlags::WRITE) || flags.contains(VfsOpenFlags::CREATE) {
            req_root = req_root.union(CapRights::WRITE);
        }
        let mount_id = self.verify_root_cap(cspace, root_cap, req_root)?;
        let parsed = parse_vfs_path(raw_path)?;

        let inode_idx = match self.find_inode_idx(mount_id, parsed.base_path_bytes()) {
            Some(idx) => idx,
            None => {
                if !flags.contains(VfsOpenFlags::CREATE) {
                    return Err(VfsError::NotFound);
                }
                let free_idx = self
                    .inodes
                    .iter()
                    .position(|n| !n.in_use)
                    .ok_or(VfsError::InodeTableFull)?;
                let inode_id = self.next_inode_id;
                self.next_inode_id = self.next_inode_id.wrapping_add(1);

                // 新建 Inode 時自動配置 Slot 0 預設主資料流 ""
                let primary_cow =
                    store.create_stream::<H>(inode_id as u64, 0, parsed.base_path_bytes())?;

                let node = &mut self.inodes[free_idx];
                node.in_use = true;
                node.read_only_snap = false;
                node.mount_id = mount_id;
                node.inode_id = inode_id;
                node.path_len = parsed.base_len as u8;
                node.path.fill(0);
                node.path[..parsed.base_len].copy_from_slice(parsed.base_path_bytes());
                for f in &mut node.forks {
                    *f = ForkEntry::empty();
                }
                node.forks[0].active = true;
                node.forks[0].name_len = 0;
                node.forks[0].cow_id = primary_cow;
                free_idx
            }
        };

        if self.inodes[inode_idx].read_only_snap
            && (flags.contains(VfsOpenFlags::WRITE) || flags.contains(VfsOpenFlags::CREATE))
        {
            return Err(VfsError::ReadOnlySnapshot);
        }

        let stream_bytes = parsed.stream_name_bytes();
        let fork_slot = match self.inodes[inode_idx]
            .forks
            .iter()
            .position(|f| f.matches_name(stream_bytes))
        {
            Some(slot) => slot,
            None => {
                if !flags.contains(VfsOpenFlags::CREATE) {
                    return Err(VfsError::NotFound);
                }
                let free_fork = self.inodes[inode_idx]
                    .forks
                    .iter()
                    .position(|f| !f.active)
                    .ok_or(VfsError::ForkTableFull)?;
                let inode_id = self.inodes[inode_idx].inode_id;
                let cow_id =
                    store.create_stream::<H>(inode_id as u64, free_fork as u16, stream_bytes)?;
                let fork = &mut self.inodes[inode_idx].forks[free_fork];
                fork.active = true;
                fork.name_len = stream_bytes.len() as u8;
                fork.name.fill(0);
                fork.name[..stream_bytes.len()].copy_from_slice(stream_bytes);
                fork.cow_id = cow_id;
                free_fork
            }
        };

        let inode_id = self.inodes[inode_idx].inode_id;
        let cow_id = self.inodes[inode_idx].forks[fork_slot].cow_id;

        let mut minted_rights = CapRights::DERIVE.union(CapRights::GRANT).union(CapRights::REVOKE);
        if flags.contains(VfsOpenFlags::READ) {
            minted_rights = minted_rights.union(CapRights::READ);
        }
        if flags.contains(VfsOpenFlags::WRITE) && !self.inodes[inode_idx].read_only_snap {
            minted_rights = minted_rights.union(CapRights::WRITE);
        }

        let handle = cspace.mint(
            CapObject::VfsStream {
                inode_id,
                fork_slot: fork_slot as u8,
                cow_slot: cow_id.slot() as u16,
                cow_gen: cow_id.generation(),
            },
            minted_rights,
        )?;
        Ok(handle)
    }

    pub fn write_stream<H: ArchHal, A: FrameAllocator>(
        &self,
        store: &mut CowObjectStore,
        cspace: &CSpace,
        stream_cap: CapHandle,
        offset: usize,
        data: &[u8],
        alloc: &mut A,
    ) -> Result<usize, VfsError> {
        let (inode_idx, _fork_slot, cow_id) =
            self.resolve_stream_cap(cspace, stream_cap, CapRights::WRITE)?;
        if self.inodes[inode_idx].read_only_snap {
            return Err(VfsError::ReadOnlySnapshot);
        }
        let written = store.write_at::<H, A>(cow_id, offset, data, alloc)?;
        Ok(written)
    }

    pub fn stream_len(
        &self,
        store: &CowObjectStore,
        cspace: &CSpace,
        stream_cap: CapHandle,
    ) -> Result<usize, VfsError> {
        let (_inode_idx, _fork_slot, cow_id) =
            self.resolve_stream_cap(cspace, stream_cap, CapRights::READ)?;
        Ok(store.stream_info(cow_id)?.logical_len)
    }

    pub fn read_stream<H: ArchHal>(
        &self,
        store: &CowObjectStore,
        cspace: &CSpace,
        stream_cap: CapHandle,
        offset: usize,
        dst: &mut [u8],
    ) -> Result<usize, VfsError> {
        let (_inode_idx, _fork_slot, cow_id) =
            self.resolve_stream_cap(cspace, stream_cap, CapRights::READ)?;
        let n = store.read_at::<H>(cow_id, offset, dst)?;
        Ok(n)
    }

    /// 原子零拷貝快照整個多分支檔案（主資料流 + Resource Fork + 所有 NTFS ADS 一併共享底層密文頁）
    pub fn snapshot_inode<H: ArchHal>(
        &mut self,
        store: &mut CowObjectStore,
        cspace: &CSpace,
        root_cap: CapHandle,
        src_raw_path: &str,
        dst_raw_path: &str,
    ) -> Result<u32, VfsError> {
        let mount_id =
            self.verify_root_cap(cspace, root_cap, CapRights::READ.union(CapRights::WRITE))?;
        let src_parsed = parse_vfs_path(src_raw_path)?;
        let dst_parsed = parse_vfs_path(dst_raw_path)?;
        if !src_parsed.is_primary() || !dst_parsed.is_primary() {
            return Err(VfsError::InvalidPath);
        }

        let src_idx = self
            .find_inode_idx(mount_id, src_parsed.base_path_bytes())
            .ok_or(VfsError::NotFound)?;
        if self
            .find_inode_idx(mount_id, dst_parsed.base_path_bytes())
            .is_some()
        {
            return Err(VfsError::AlreadyExists);
        }
        let dst_idx = self
            .inodes
            .iter()
            .position(|n| !n.in_use)
            .ok_or(VfsError::InodeTableFull)?;

        let src_forks = self.inodes[src_idx].forks;
        let mut cloned_forks = [ForkEntry::empty(); MAX_FORKS_PER_INODE];
        for i in 0..MAX_FORKS_PER_INODE {
            if src_forks[i].active {
                let snap_cow = store.snapshot_stream::<H>(src_forks[i].cow_id, true)?;
                cloned_forks[i] = src_forks[i];
                cloned_forks[i].cow_id = snap_cow;
            }
        }

        let snap_inode_id = self.next_inode_id;
        self.next_inode_id = self.next_inode_id.wrapping_add(1);

        let dst_node = &mut self.inodes[dst_idx];
        dst_node.in_use = true;
        dst_node.read_only_snap = true;
        dst_node.mount_id = mount_id;
        dst_node.inode_id = snap_inode_id;
        dst_node.path_len = dst_parsed.base_len as u8;
        dst_node.path.fill(0);
        dst_node.path[..dst_parsed.base_len].copy_from_slice(dst_parsed.base_path_bytes());
        dst_node.forks = cloned_forks;

        Ok(snap_inode_id)
    }

    /// 單獨卸載並秒級密碼學銷毀（Crypto-Erase）指定具名附屬資料流（如移除 `:Zone.Identifier`）
    pub fn unlink_stream<H: ArchHal, A: FrameAllocator>(
        &mut self,
        store: &mut CowObjectStore,
        cspace: &CSpace,
        root_cap: CapHandle,
        raw_path: &str,
        alloc: &mut A,
    ) -> Result<usize, VfsError> {
        let mount_id = self.verify_root_cap(cspace, root_cap, CapRights::WRITE)?;
        let parsed = parse_vfs_path(raw_path)?;
        if parsed.is_primary() {
            return Err(VfsError::CannotUnlinkPrimaryStream);
        }

        let inode_idx = self
            .find_inode_idx(mount_id, parsed.base_path_bytes())
            .ok_or(VfsError::NotFound)?;
        if self.inodes[inode_idx].read_only_snap {
            return Err(VfsError::ReadOnlySnapshot);
        }

        let stream_bytes = parsed.stream_name_bytes();
        let fork_slot = self.inodes[inode_idx]
            .forks
            .iter()
            .position(|f| f.matches_name(stream_bytes))
            .ok_or(VfsError::NotFound)?;

        let cow_id = self.inodes[inode_idx].forks[fork_slot].cow_id;
        self.inodes[inode_idx].forks[fork_slot] = ForkEntry::empty();
        let freed = store.crypto_erase_stream::<H, A>(cow_id, alloc)?;
        Ok(freed)
    }

    pub fn stat_path(
        &self,
        store: &CowObjectStore,
        cspace: &CSpace,
        root_cap: CapHandle,
        raw_path: &str,
    ) -> Result<VfsInodeStat, VfsError> {
        let mount_id = self.verify_root_cap(cspace, root_cap, CapRights::READ)?;
        let parsed = parse_vfs_path(raw_path)?;
        let inode_idx = self
            .find_inode_idx(mount_id, parsed.base_path_bytes())
            .ok_or(VfsError::NotFound)?;
        let (fork_count, total_logical_bytes, manifest_b3_root) =
            self.compute_inode_manifest_root(store, inode_idx)?;
        Ok(VfsInodeStat {
            inode_id: self.inodes[inode_idx].inode_id,
            fork_count,
            total_logical_bytes,
            read_only_snap: self.inodes[inode_idx].read_only_snap,
            manifest_b3_root,
        })
    }

    pub fn verify_stream_scrub<H: ArchHal>(
        &self,
        store: &CowObjectStore,
        cspace: &CSpace,
        stream_cap: CapHandle,
    ) -> Result<bool, VfsError> {
        let (_inode_idx, _fork_slot, cow_id) =
            self.resolve_stream_cap(cspace, stream_cap, CapRights::READ)?;
        let info = store.stream_info(cow_id)?;
        let proof0 = store.prove_block(cow_id, 0)?;
        if !verify_merkle_proof(&proof0, &info.merkle_root) {
            return Err(VfsError::Cow(CowFsError::MerkleRootMismatch));
        }
        let _ = store.verify_deep_scrub::<H>(cow_id)?;
        Ok(true)
    }

    pub fn stream_block_paddr(
        &self,
        store: &CowObjectStore,
        cspace: &CSpace,
        stream_cap: CapHandle,
        block_index: usize,
    ) -> Result<Option<PhysAddr>, VfsError> {
        let (_inode_idx, _fork_slot, cow_id) =
            self.resolve_stream_cap(cspace, stream_cap, CapRights::READ)?;
        Ok(store.block_paddr(cow_id, block_index)?)
    }
}

#[derive(Copy, Clone, Debug)]
pub struct Step7VfsBootReport {
    pub unified_forks: usize,
    pub snap_zero_copy: bool,
    pub frames_before_split: usize,
    pub frames_after_split: usize,
    pub rotated_epoch: u32,
    pub tamper_blocked: bool,
    pub frames_reclaimed: bool,
}

/// 第 7 步開機實機整合驗證：多人格具名附屬流（Data + Apple rsrc + Windows ADS）、CSpace 沙盒降權、零拷貝快照、KEK 輪換與竄改攔截
#[inline(never)]
pub fn run_step7_vfs_cow_boot_test<H: ArchHal, A: FrameAllocator>(
    alloc: &mut A,
) -> Result<Step7VfsBootReport, &'static str> {
    let _boot_guard = BOOT_TEST_MUTEX.lock();
    let _cow_guard = COW_TEST_MUTEX.lock();

    let mut rt = KERNEL_RUNTIME.lock();
    rt.reset();
    let mut store = COW_STORE.lock();
    store.reset();
    store.init_volume_kek::<H>(b"liberate-step7c-boot-volume-kek-v1", 1);

    let mut vfs = VFS_MANAGER.lock();
    vfs.reset();

    let res = (|| -> Result<Step7VfsBootReport, &'static str> {
        let root_rights = CapRights::READ
            .union(CapRights::WRITE)
            .union(CapRights::DERIVE)
            .union(CapRights::GRANT)
            .union(CapRights::REVOKE);
        let root_cap = vfs
            .mount(&mut rt.cspaces[0], 0, root_rights)
            .map_err(|_| "vfs mount failed")?;

        let create_rw = VfsOpenFlags::CREATE
            .union(VfsOpenFlags::READ)
            .union(VfsOpenFlags::WRITE);

        // 1. 同一檔案掛載三種 OS 人格資料流：主執行檔流 + Classic Mac Resource Fork + Windows NTFS ADS
        let main_cap = vfs
            .open_stream::<H>(
                &mut store,
                &mut rt.cspaces[0],
                root_cap,
                "/apps/HyperCard.app",
                create_rw,
            )
            .map_err(|_| "open primary stream failed")?;
        vfs.write_stream::<H, A>(
            &mut store,
            &rt.cspaces[0],
            main_cap,
            0,
            b"ELF64+PE32-UNIFIED-MAIN-BINARY-V1",
            alloc,
        )
        .map_err(|_| "write primary stream failed")?;

        let rsrc_cap = vfs
            .open_stream::<H>(
                &mut store,
                &mut rt.cspaces[0],
                root_cap,
                "/apps/HyperCard.app/..namedfork/rsrc",
                create_rw,
            )
            .map_err(|_| "open apple rsrc fork failed")?;
        vfs.write_stream::<H, A>(
            &mut store,
            &rt.cspaces[0],
            rsrc_cap,
            0,
            b"RSRC:CODE#0+MENU#128+ICON#256",
            alloc,
        )
        .map_err(|_| "write apple rsrc fork failed")?;

        let ads_cap = vfs
            .open_stream::<H>(
                &mut store,
                &mut rt.cspaces[0],
                root_cap,
                "C:\\apps\\HyperCard.app:Zone.Identifier:$DATA",
                create_rw,
            )
            .map_err(|_| "open windows ntfs ads failed")?;
        vfs.write_stream::<H, A>(
            &mut store,
            &rt.cspaces[0],
            ads_cap,
            0,
            b"[ZoneTransfer]\nZoneId=3\n",
            alloc,
        )
        .map_err(|_| "write windows ntfs ads failed")?;

        // 驗證 `::$DATA` 與 `/..namedfork/data` 均無縫對應回同一主資料流且不額外增生分支
        let ntfs_data_alias = vfs
            .open_stream::<H>(
                &mut store,
                &mut rt.cspaces[0],
                root_cap,
                "/apps/HyperCard.app::$DATA",
                VfsOpenFlags::READ,
            )
            .map_err(|_| "open ::$DATA alias failed")?;
        let mut check_buf = [0u8; 64];
        let n_alias = vfs
            .read_stream::<H>(&store, &rt.cspaces[0], ntfs_data_alias, 0, &mut check_buf)
            .map_err(|_| "read ::$DATA alias failed")?;
        if &check_buf[..n_alias] != b"ELF64+PE32-UNIFIED-MAIN-BINARY-V1" {
            return Err("ntfs ::$DATA alias content mismatch");
        }

        let live_stat_v1 = vfs
            .stat_path(&store, &rt.cspaces[0], root_cap, "/apps/HyperCard.app")
            .map_err(|_| "stat live v1 failed")?;
        if live_stat_v1.fork_count != 3 || live_stat_v1.total_logical_bytes != (33 + 29 + 24) {
            return Err("unified 3-fork inode stat mismatch");
        }

        // 驗證實體 RAM 靜態密文保護（主資料流實體頁絕不洩露明文標頭）
        let p_main_v1 = vfs
            .stream_block_paddr(&store, &rt.cspaces[0], main_cap, 0)
            .map_err(|_| "query main paddr v1")?
            .ok_or("missing main paddr v1")?;
        let leaked = H::with_phys_frame_mut(p_main_v1, 12, |ram| {
            &ram[0..10] == b"ELF64+PE32"
        })
        .map_err(|_| "inspect physical cipher page failed")?;
        if leaked {
            return Err("plaintext leaked in physical RAM frame");
        }

        // 2. 驗證 CSpace 沙盒能力降權隔離：CSpace 1 僅獲授唯讀 rsrc 控制碼，寫入與越權開檔必被攔截
        let sandbox_rsrc_ro = {
            let (left, right) = rt.cspaces.split_at_mut(1);
            transfer_cap(&left[0], &mut right[0], rsrc_cap, CapRights::READ)
                .map_err(|_| "transfer rsrc cap to sandbox failed")?
        };
        let n_rsrc = vfs
            .read_stream::<H>(&store, &rt.cspaces[1], sandbox_rsrc_ro, 0, &mut check_buf)
            .map_err(|_| "sandbox read rsrc failed")?;
        if &check_buf[..n_rsrc] != b"RSRC:CODE#0+MENU#128+ICON#256" {
            return Err("sandbox rsrc payload mismatch");
        }
        if !matches!(
            vfs.write_stream::<H, A>(
                &mut store,
                &rt.cspaces[1],
                sandbox_rsrc_ro,
                0,
                b"HACK",
                alloc
            ),
            Err(VfsError::Cap(CapError::PermissionDenied))
        ) {
            return Err("sandbox write to read-only rsrc cap was not blocked");
        }
        if !matches!(
            vfs.open_stream::<H>(
                &mut store,
                &mut rt.cspaces[1],
                root_cap,
                "/apps/HyperCard.app:Zone.Identifier",
                VfsOpenFlags::READ,
            ),
            Err(VfsError::Cap(CapError::WrongCSpace))
        ) {
            return Err("cross-cspace root_cap misuse was not blocked");
        }

        // 3. 多流原子零拷貝快照（3 個資料流全數共享密文實體頁，0 新頁配置）
        let frames_before_snap = store.active_physical_frames();
        vfs.snapshot_inode::<H>(
            &mut store,
            &rt.cspaces[0],
            root_cap,
            "/apps/HyperCard.app",
            "/snaps/HyperCard.app@v1",
        )
        .map_err(|_| "snapshot_inode failed")?;
        let frames_after_snap = store.active_physical_frames();
        let snap_zero_copy =
            frames_before_snap == 3 && frames_after_snap == 3 && store.shared_physical_frames() == 3;
        if !snap_zero_copy {
            return Err("multi-fork snapshot was not zero-copy");
        }

        // 4. 原檔案覆寫主資料流觸發單流 CoW 分裂 (3 -> 4 頁)，並對原檔案 `:Zone.Identifier` 執行 Crypto-Erase
        vfs.write_stream::<H, A>(
            &mut store,
            &rt.cspaces[0],
            main_cap,
            0,
            b"ELF64+PE32-PATCHED-MAIN-BINARY-V2",
            alloc,
        )
        .map_err(|_| "cow write primary v2 failed")?;
        let frames_after_split = store.active_physical_frames();
        if frames_after_split != 4 {
            return Err("expected single-block CoW split 3 -> 4 frames");
        }

        vfs.unlink_stream::<H, A>(
            &mut store,
            &rt.cspaces[0],
            root_cap,
            "/apps/HyperCard.app:Zone.Identifier",
            alloc,
        )
        .map_err(|_| "unlink live Zone.Identifier failed")?;

        // 原檔案舊 ADS 控制碼立即失效，且分支數減為 2；快照內之 3 個分支與複合 BLAKE3 根維持 V1 不變
        if !matches!(
            vfs.read_stream::<H>(&store, &rt.cspaces[0], ads_cap, 0, &mut check_buf),
            Err(VfsError::StaleStreamCapability)
                | Err(VfsError::Cow(CowFsError::Crypto(CryptoError::KeyErased)))
        ) {
            return Err("erased ADS capability still readable");
        }

        // 5. O(1) 主金鑰輪換至 Epoch 2 + Merkle 包含證明與深度巡檢
        let rotated_epoch = store
            .rotate_volume_kek::<H>(b"liberate-step7c-rotated-kek-v2")
            .map_err(|_| "rotate_volume_kek failed")?;
        if rotated_epoch != 2 {
            return Err("unexpected rotated KEK epoch");
        }
        vfs.verify_stream_scrub::<H>(&store, &rt.cspaces[0], main_cap)
            .map_err(|_| "deep scrub live main failed")?;

        let live_stat_v2 = vfs
            .stat_path(&store, &rt.cspaces[0], root_cap, "/apps/HyperCard.app")
            .map_err(|_| "stat live v2 failed")?;
        if live_stat_v2.fork_count != 2 || ct_eq_32(&live_stat_v2.manifest_b3_root, &live_stat_v1.manifest_b3_root) {
            return Err("live composite BLAKE3 manifest did not reflect mutation");
        }

        let snap_stat = vfs
            .stat_path(&store, &rt.cspaces[0], root_cap, "/snaps/HyperCard.app@v1")
            .map_err(|_| "stat snapshot after KEK rotation failed")?;
        if snap_stat.fork_count != 3 || !ct_eq_32(&snap_stat.manifest_b3_root, &live_stat_v1.manifest_b3_root) {
            return Err("snapshot composite BLAKE3 manifest changed after live mutation");
        }

        let snap_ads_cap = vfs
            .open_stream::<H>(
                &mut store,
                &mut rt.cspaces[0],
                root_cap,
                "/snaps/HyperCard.app@v1:Zone.Identifier",
                VfsOpenFlags::READ,
            )
            .map_err(|_| "open snapshot ADS failed")?;
        let n_snap_ads = vfs
            .read_stream::<H>(&store, &rt.cspaces[0], snap_ads_cap, 0, &mut check_buf)
            .map_err(|_| "read snapshot ADS failed")?;
        if &check_buf[..n_snap_ads] != b"[ZoneTransfer]\nZoneId=3\n" {
            return Err("snapshot ADS payload corrupted");
        }

        // 6. 實體 RAM 位元翻轉竄改測試：精準攔截受損活頁，且唯讀快照完全不受波及
        let p_main_v2 = vfs
            .stream_block_paddr(&store, &rt.cspaces[0], main_cap, 0)
            .map_err(|_| "query main paddr v2")?
            .ok_or("missing main paddr v2")?;
        if p_main_v2 == p_main_v1 {
            return Err("CoW write did not allocate distinct physical frame");
        }
        H::with_phys_frame_mut(p_main_v2, 12, |ram| {
            ram[19] ^= 0x80;
        })
        .map_err(|_| "inject RAM bitflip failed")?;

        let tamper_blocked = matches!(
            vfs.read_stream::<H>(&store, &rt.cspaces[0], main_cap, 0, &mut check_buf),
            Err(VfsError::Cow(CowFsError::TamperDetected { paddr, block_index: 0 })) if paddr == p_main_v2
        );
        if !tamper_blocked {
            return Err("physical RAM bitflip tamper was not intercepted by VFS/CoW");
        }

        let snap_main_cap = vfs
            .open_stream::<H>(
                &mut store,
                &mut rt.cspaces[0],
                root_cap,
                "/snaps/HyperCard.app@v1/..namedfork/data",
                VfsOpenFlags::READ,
            )
            .map_err(|_| "open snapshot ..namedfork/data failed")?;
        let n_snap_main = vfs
            .read_stream::<H>(&store, &rt.cspaces[0], snap_main_cap, 0, &mut check_buf)
            .map_err(|_| "read snapshot ..namedfork/data failed")?;
        if &check_buf[..n_snap_main] != b"ELF64+PE32-UNIFIED-MAIN-BINARY-V1" {
            return Err("snapshot primary data affected by live frame tamper");
        }

        Ok(Step7VfsBootReport {
            unified_forks: live_stat_v1.fork_count,
            snap_zero_copy,
            frames_before_split: frames_after_snap,
            frames_after_split,
            rotated_epoch,
            tamper_blocked,
            frames_reclaimed: false,
        })
    })();

    // 無論測試成敗均將所有密文實體頁清零並歸還 PMM（零實體記憶體洩漏）
    store.reset_and_reclaim::<H, A>(alloc);
    let reclaimed = store.active_physical_frames() == 0;
    vfs.reset();
    rt.reset();

    let mut report = res?;
    if !reclaimed {
        return Err("failed to reclaim all CoW physical frames");
    }
    report.frames_reclaimed = true;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vmm::PAGE_4K;
    use kernel_hal::MockHal;

    struct BumpReclaimAlloc {
        next: PhysAddr,
        live: usize,
    }

    impl FrameAllocator for BumpReclaimAlloc {
        fn alloc_frame_4k(&mut self) -> Option<PhysAddr> {
            let p = self.next;
            self.next += PAGE_4K;
            self.live += 1;
            Some(p)
        }

        fn free_frame_4k(&mut self, _paddr: PhysAddr) {
            assert!(self.live > 0, "stray free_frame_4k");
            self.live -= 1;
        }
    }

    #[test]
    fn verify_multi_personality_vfs_path_parser_and_traversal_defense() {
        let p_posix = parse_vfs_path("/apps/HyperCard.app").unwrap();
        assert_eq!(p_posix.base_path_bytes(), b"/apps/HyperCard.app");
        assert!(p_posix.is_primary());
        assert_eq!(p_posix.flavor, StreamFlavor::PrimaryData);

        let p_mac_rsrc = parse_vfs_path("/apps/HyperCard.app/..namedfork/rsrc").unwrap();
        assert_eq!(p_mac_rsrc.base_path_bytes(), b"/apps/HyperCard.app");
        assert_eq!(p_mac_rsrc.stream_name_bytes(), b"rsrc");
        assert_eq!(p_mac_rsrc.flavor, StreamFlavor::AppleResourceFork);

        let p_mac_data = parse_vfs_path("/apps/HyperCard.app/..namedfork/data").unwrap();
        assert_eq!(p_mac_data.base_path_bytes(), b"/apps/HyperCard.app");
        assert!(p_mac_data.is_primary());

        let p_mac_custom = parse_vfs_path("/apps/HyperCard.app/..namedfork/FinderInfo").unwrap();
        assert_eq!(p_mac_custom.stream_name_bytes(), b"FinderInfo");
        assert_eq!(p_mac_custom.flavor, StreamFlavor::AppleNamedFork);

        let p_ntfs = parse_vfs_path("C:\\apps\\HyperCard.app:Zone.Identifier:$data").unwrap();
        assert_eq!(p_ntfs.base_path_bytes(), b"/apps/HyperCard.app");
        assert_eq!(p_ntfs.stream_name_bytes(), b"Zone.Identifier");
        assert_eq!(p_ntfs.flavor, StreamFlavor::NtfsAds);

        let p_ntfs_default = parse_vfs_path("D:\\apps\\HyperCard.app::$DATA").unwrap();
        assert_eq!(p_ntfs_default.base_path_bytes(), b"/apps/HyperCard.app");
        assert!(p_ntfs_default.is_primary());

        // 安全性攔截：目錄穿越、非法串流屬性與空串流名
        assert_eq!(
            parse_vfs_path("/apps/../etc/shadow"),
            Err(VfsError::PathTraversalBlocked)
        );
        assert_eq!(
            parse_vfs_path("/apps/HyperCard.app:Zone:$INDEX_ALLOCATION"),
            Err(VfsError::UnsupportedStreamType)
        );
        assert_eq!(
            parse_vfs_path("/apps/HyperCard.app:"),
            Err(VfsError::InvalidStreamName)
        );
    }

    #[test]
    fn verify_step7c_vfs_ads_rsrc_cspace_cow_snapshot_and_tamper_end_to_end() {
        let mut alloc = BumpReclaimAlloc {
            next: 0x00D8_0000,
            live: 0,
        };
        let rep = run_step7_vfs_cow_boot_test::<MockHal, _>(&mut alloc)
            .expect("Step 7C VFS+CoW end-to-end self-test failed");
        assert_eq!(rep.unified_forks, 3);
        assert!(rep.snap_zero_copy);
        assert_eq!(rep.frames_before_split, 3);
        assert_eq!(rep.frames_after_split, 4);
        assert_eq!(rep.rotated_epoch, 2);
        assert!(rep.tamper_blocked);
        assert!(rep.frames_reclaimed);
        assert_eq!(alloc.live, 0, "all PMM frames must be reclaimed");
    }
}
