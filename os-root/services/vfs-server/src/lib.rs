#![no_std]
#![forbid(unsafe_code)]

//! Liberate Filesystem v1 (LBFS v1)
//!
//! 特性：
//! - 100% 零 `unsafe`、`no_std`、無堆記憶體配置，跨 x86_64 / aarch64 / riscv64 通用。
//! - 磁碟幾何避開 LBA 0..63（保留開機與 `disk_persist.rs` 系統設定 A/B 槽）。
//! - A/B 雙超級區塊（LBA 64..73 與 LBA 80..89）搭配 RFC 7693 BLAKE2s-256 校驗與單調世代號，
//!   寫入新檔案與覆寫皆採 Copy-on-Write（CoW）：先落盤新資料區塊，再原子提交備用 Superblock，
//!   任何斷電或半途損毀皆自動無損回滾至前一世代。
//! - 預置標準目錄樹：`/sys`、`/apps`（含 `.lba` Manifest 鋪路多 OS Personality 啟動器，預留 `.lbp` 作安裝封包 鋪路多 OS Personality 啟動器）、`/home`、`/tmp`。

pub mod manifest;
pub mod pkg;
pub use manifest::{
    blake3_hash, build_and_save_system_manifest, clear_system_manifest,
    hash_lbfs_file_blake3, load_system_manifest, reconstruct_inode_path,
    save_system_manifest, verify_volume_against_manifest, Blake3Hasher,
    DamagedSystemFile, IntegrityIssueKind, SystemIntegrityManifest,
    SystemIntegrityScanReport, SystemManifestEntry, LBFS_SYS_MANIFEST_LBA,
    LBFS_SYS_MANIFEST_SECTORS, MANIFEST_MAGIC, MAX_MANIFEST_ENTRIES,
    MAX_MANIFEST_PATH_BYTES,
};
pub use pkg::{
    lbp_arch_label, lbp_arch_requires_emulation, InstalledPackageInfo, LbpError, LbpHeader,
    LbpPackageView, LBP_ARCH_AARCH64, LBP_ARCH_ANY, LBP_ARCH_ARM32, LBP_ARCH_LOONGARCH64,
    LBP_ARCH_MIPS32, LBP_ARCH_MIPS64, LBP_ARCH_PPC32, LBP_ARCH_PPC64, LBP_ARCH_RISCV32,
    LBP_ARCH_RISCV64, LBP_ARCH_S390X, LBP_ARCH_SPARC32, LBP_ARCH_SPARC64, LBP_ARCH_X86_32,
    LBP_ARCH_X86_64,
    LBP_HEADER_BYTES, LBP_MAGIC, LBP_TRAILER_BYTES, LBP_VERSION,
};

pub const SECTOR_SIZE: usize = 512;
pub const BLOCK_SECTORS: usize = 8;
pub const BLOCK_SIZE: usize = SECTOR_SIZE * BLOCK_SECTORS; // 4,096 bytes

/// LBFS 分區幾何常數（避開 LBA 16..32 加密設定槽）
pub const LBFS_META_SLOT_A_LBA: u64 = 64; // 9 sectors: [64] superblock + [65..73] inode table (4 KiB)
pub const LBFS_META_SLOT_B_LBA: u64 = 80; // 15 sectors: [80] superblock + [81..94] inode table (7 KiB)
pub const LBFS_SYS_SNAP_LBA: u64 = 96; // 15 sectors: [96] pinned CoW snapshot superblock + [97..110] inode table
pub const LBFS_SYS_SNAP_SECTORS: u64 = 15;
pub const LBFS_DATA_START_LBA: u64 = 128; // 4 KiB CoW data blocks start here

pub const LBFS_MAGIC: [u8; 8] = *b"LBFSv001";
pub const LBFS_VERSION_V1: u32 = 1;
pub const LBFS_VERSION: u32 = 2;

pub const MAX_INODES_V1: usize = 64;
pub const MAX_INODES: usize = 112; // 14 sectors = 7,168 bytes，嚴格落在 Slot A (65..78) 與 Slot B (81..94)
pub const INODE_WIRE_BYTES: usize = 64;
pub const INODE_TABLE_BYTES_V1: usize = MAX_INODES_V1 * INODE_WIRE_BYTES; // 4,096 bytes = 8 sectors
pub const INODE_TABLE_BYTES: usize = MAX_INODES * INODE_WIRE_BYTES; // 7,168 bytes = 14 sectors
pub const MAX_NAME_BYTES: usize = 39;
pub const MAX_DIRECT_CONTIGUOUS_BLOCKS: usize = 4; // <= 16 KiB 優先使用零開銷連續直接區塊
pub const MAX_BLOCKS_PER_FILE: usize = 1024; // 單間接區塊可索引 1,024 個 4 KiB 區塊 = 4 MiB 單檔上限
pub const MAX_FILE_BYTES: usize = BLOCK_SIZE * MAX_BLOCKS_PER_FILE;
pub const MAX_BITMAP_BYTES_V1: usize = 128;
pub const MAX_BITMAP_BYTES: usize = 384; // 完整利用 Superblock [64..448]，追蹤 3,072 區塊 = 12 MiB 資料區
pub const MAX_DATA_BLOCKS: usize = MAX_BITMAP_BYTES * 8;
pub const ROOT_INODE_ID: u16 = 1;
pub const INVALID_BLOCK: u16 = 0xFFFF;

pub const INODE_FLAG_SYSTEM: u8 = 1 << 0;
pub const INODE_FLAG_APP_MANIFEST: u8 = 1 << 1;
pub const INODE_FLAG_INDIRECT: u8 = 1 << 2;
pub const INODE_FLAG_PACKAGE: u8 = 1 << 3;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LbfsError {
    IoError,
    DiskTooSmall,
    NotMounted,
    CorruptMetadata,
    InvalidPath,
    NameTooLong,
    NotFound,
    AlreadyExists,
    NotADirectory,
    IsADirectory,
    DirectoryNotEmpty,
    InodeTableFull,
    NoSpace,
    FileTooLarge,
    CannotRemoveRoot,
}

/// 與驅動解耦之最小磁區讀寫介面（由 VirtIO-Blk 或測試用 RAM 磁碟實作）
pub trait LbfsBlockDevice {
    fn capacity_sectors(&self) -> u64;
    fn read_sectors(&mut self, start_lba: u64, dst: &mut [u8]) -> Result<(), LbfsError>;
    fn write_sectors_and_flush(&mut self, start_lba: u64, src: &[u8]) -> Result<(), LbfsError>;
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum NodeKind {
    Free = 0,
    Dir = 1,
    File = 2,
}

impl NodeKind {
    const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Free),
            1 => Some(Self::Dir),
            2 => Some(Self::File),
            _ => None,
        }
    }
}

/// 單一磁碟 Inode（固定 64 位元組小端序編碼，支援 UTF-8 中／日／韓／英檔名）
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LbfsInode {
    pub id: u16,
    pub parent_id: u16,
    pub kind: NodeKind,
    pub flags: u8,
    pub block_start: u16,
    pub block_count: u16,
    pub size_bytes: u32,
    pub mtime_secs: u64,
    pub name_len: u8,
    pub name: [u8; MAX_NAME_BYTES],
}

impl LbfsInode {
    pub const fn free() -> Self {
        Self {
            id: 0,
            parent_id: 0,
            kind: NodeKind::Free,
            flags: 0,
            block_start: INVALID_BLOCK,
            block_count: 0,
            size_bytes: 0,
            mtime_secs: 0,
            name_len: 0,
            name: [0u8; MAX_NAME_BYTES],
        }
    }

    pub fn name_str(&self) -> &str {
        let n = (self.name_len as usize).min(MAX_NAME_BYTES);
        core::str::from_utf8(&self.name[..n]).unwrap_or("")
    }

    fn encode(&self, out: &mut [u8; INODE_WIRE_BYTES]) {
        out.fill(0);
        out[0..2].copy_from_slice(&self.id.to_le_bytes());
        out[2..4].copy_from_slice(&self.parent_id.to_le_bytes());
        out[4] = self.kind as u8;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.block_start.to_le_bytes());
        out[8..10].copy_from_slice(&self.block_count.to_le_bytes());
        out[10..14].copy_from_slice(&self.size_bytes.to_le_bytes());
        out[14..22].copy_from_slice(&self.mtime_secs.to_le_bytes());
        out[22] = self.name_len;
        out[23..62].copy_from_slice(&self.name);
        // [62..64] reserved zero
    }

    fn decode(raw: &[u8; INODE_WIRE_BYTES]) -> Result<Self, LbfsError> {
        let kind = NodeKind::from_u8(raw[4]).ok_or(LbfsError::CorruptMetadata)?;
        let name_len = raw[22];
        if (name_len as usize) > MAX_NAME_BYTES {
            return Err(LbfsError::CorruptMetadata);
        }
        let mut name = [0u8; MAX_NAME_BYTES];
        name.copy_from_slice(&raw[23..62]);
        if kind != NodeKind::Free && core::str::from_utf8(&name[..name_len as usize]).is_err() {
            return Err(LbfsError::CorruptMetadata);
        }
        Ok(Self {
            id: u16::from_le_bytes([raw[0], raw[1]]),
            parent_id: u16::from_le_bytes([raw[2], raw[3]]),
            kind,
            flags: raw[5],
            block_start: u16::from_le_bytes([raw[6], raw[7]]),
            block_count: u16::from_le_bytes([raw[8], raw[9]]),
            size_bytes: u32::from_le_bytes([raw[10], raw[11], raw[12], raw[13]]),
            mtime_secs: u64::from_le_bytes([
                raw[14], raw[15], raw[16], raw[17], raw[18], raw[19], raw[20], raw[21],
            ]),
            name_len,
            name,
        })
    }
}

/// 供目錄列舉與 UI 渲染使用的輕量項目摘要
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DirEntry {
    pub id: u16,
    pub parent_id: u16,
    pub kind: NodeKind,
    pub flags: u8,
    pub size_bytes: u32,
    pub mtime_secs: u64,
    pub name_len: u8,
    pub name: [u8; MAX_NAME_BYTES],
}

impl DirEntry {
    pub const fn empty() -> Self {
        Self {
            id: 0,
            parent_id: 0,
            kind: NodeKind::Free,
            flags: 0,
            size_bytes: 0,
            mtime_secs: 0,
            name_len: 0,
            name: [0u8; MAX_NAME_BYTES],
        }
    }

    pub fn from_inode(node: &LbfsInode) -> Self {
        Self {
            id: node.id,
            parent_id: node.parent_id,
            kind: node.kind,
            flags: node.flags,
            size_bytes: node.size_bytes,
            mtime_secs: node.mtime_secs,
            name_len: node.name_len,
            name: node.name,
        }
    }

    pub fn name_str(&self) -> &str {
        let n = (self.name_len as usize).min(MAX_NAME_BYTES);
        core::str::from_utf8(&self.name[..n]).unwrap_or("")
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VolumeStats {
    pub mounted: bool,
    pub generation: u64,
    pub active_slot: u8, // 0 = A, 1 = B
    pub total_blocks: u32,
    pub used_blocks: u32,
    pub used_inodes: u16,
    pub max_inodes: u16,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SystemSnapshotInfo {
    pub generation: u64,
    pub timestamp_secs: u64,
    pub sys_file_count: u16,
    pub pinned_blocks: u32,
    pub inode_table_hash: [u8; 32],
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SystemRollbackReport {
    pub restored_generation: u64,
    pub snapshot_timestamp_secs: u64,
    pub restored_sys_inodes: u16,
    pub preserved_user_inodes: u16,
    pub reclaimed_blocks: u32,
}

#[derive(Copy, Clone, Debug)]
struct Superblock {
    generation: u64,
    data_start_lba: u64,
    total_data_blocks: u32,
    inode_count: u16,
    snap_timestamp_secs: u64,
    snap_sys_files: u16,
    snap_pinned_blocks: u32,
    free_bitmap: [u8; MAX_BITMAP_BYTES],
    inode_table_hash: [u8; 32],
}

impl Superblock {
    const fn empty() -> Self {
        Self {
            generation: 0,
            data_start_lba: LBFS_DATA_START_LBA,
            total_data_blocks: 0,
            inode_count: MAX_INODES as u16,
            snap_timestamp_secs: 0,
            snap_sys_files: 0,
            snap_pinned_blocks: 0,
            free_bitmap: [0u8; MAX_BITMAP_BYTES],
            inode_table_hash: [0u8; 32],
        }
    }

    fn encode(&self) -> [u8; SECTOR_SIZE] {
        let mut buf = [0u8; SECTOR_SIZE];
        buf[0..8].copy_from_slice(&LBFS_MAGIC);
        buf[8..12].copy_from_slice(&LBFS_VERSION.to_le_bytes());
        buf[12..20].copy_from_slice(&self.generation.to_le_bytes());
        buf[20..28].copy_from_slice(&self.data_start_lba.to_le_bytes());
        buf[28..32].copy_from_slice(&self.total_data_blocks.to_le_bytes());
        buf[32..34].copy_from_slice(&(MAX_INODES as u16).to_le_bytes());
        buf[34..42].copy_from_slice(&self.snap_timestamp_secs.to_le_bytes());
        buf[42..44].copy_from_slice(&self.snap_sys_files.to_le_bytes());
        buf[44..48].copy_from_slice(&self.snap_pinned_blocks.to_le_bytes());
        buf[64..64 + MAX_BITMAP_BYTES].copy_from_slice(&self.free_bitmap);
        buf[448..480].copy_from_slice(&self.inode_table_hash);
        let sb_hash = blake2s_256(&buf[..480]);
        buf[480..512].copy_from_slice(&sb_hash);
        buf
    }

    fn decode(raw: &[u8; SECTOR_SIZE]) -> Result<Self, LbfsError> {
        if raw[0..8] != LBFS_MAGIC {
            return Err(LbfsError::CorruptMetadata);
        }
        let ver = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
        if ver != LBFS_VERSION_V1 && ver != LBFS_VERSION {
            return Err(LbfsError::CorruptMetadata);
        }
        let expected_hash = blake2s_256(&raw[..480]);
        if !ct_eq_32(&expected_hash, &raw[480..512]) {
            return Err(LbfsError::CorruptMetadata);
        }
        let generation = u64::from_le_bytes([
            raw[12], raw[13], raw[14], raw[15], raw[16], raw[17], raw[18], raw[19],
        ]);
        let data_start_lba = u64::from_le_bytes([
            raw[20], raw[21], raw[22], raw[23], raw[24], raw[25], raw[26], raw[27],
        ]);
        let total_data_blocks = u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]);
        let max_inodes = u16::from_le_bytes([raw[32], raw[33]]);
        let snap_timestamp_secs = u64::from_le_bytes([
            raw[34], raw[35], raw[36], raw[37], raw[38], raw[39], raw[40], raw[41],
        ]);
        let snap_sys_files = u16::from_le_bytes([raw[42], raw[43]]);
        let snap_pinned_blocks = u32::from_le_bytes([raw[44], raw[45], raw[46], raw[47]]);
        let valid_inodes = (ver == LBFS_VERSION_V1 && max_inodes as usize == MAX_INODES_V1)
            || (ver == LBFS_VERSION && max_inodes as usize == MAX_INODES);
        if generation == 0
            || data_start_lba < LBFS_DATA_START_LBA
            || total_data_blocks == 0
            || (total_data_blocks as usize) > MAX_DATA_BLOCKS
            || !valid_inodes
        {
            return Err(LbfsError::CorruptMetadata);
        }
        let mut free_bitmap = [0u8; MAX_BITMAP_BYTES];
        let bm_len = if ver == LBFS_VERSION_V1 {
            MAX_BITMAP_BYTES_V1
        } else {
            MAX_BITMAP_BYTES
        };
        free_bitmap[..bm_len].copy_from_slice(&raw[64..64 + bm_len]);
        let mut inode_table_hash = [0u8; 32];
        inode_table_hash.copy_from_slice(&raw[448..480]);
        Ok(Self {
            generation,
            data_start_lba,
            total_data_blocks,
            inode_count: max_inodes,
            snap_timestamp_secs,
            snap_sys_files,
            snap_pinned_blocks,
            free_bitmap,
            inode_table_hash,
        })
    }
}

/// Liberate 持久化檔案系統掛載實例（記憶體中僅保留 ~4.6 KiB 元資料，資料區塊直接對接磁碟）
pub struct LbfsVolume {
    mounted: bool,
    active_slot: u8, // 0 = Slot A (LBA 64), 1 = Slot B (LBA 80)
    sb: Superblock,
    inodes: [LbfsInode; MAX_INODES],
    pinned_bitmap: [u8; MAX_BITMAP_BYTES],
}

impl Default for LbfsVolume {
    fn default() -> Self {
        Self::new_unmounted()
    }
}

impl LbfsVolume {
    pub const fn new_unmounted() -> Self {
        Self {
            mounted: false,
            active_slot: 0,
            sb: Superblock::empty(),
            inodes: [LbfsInode::free(); MAX_INODES],
            pinned_bitmap: [0u8; MAX_BITMAP_BYTES],
        }
    }

    pub const fn is_mounted(&self) -> bool {
        self.mounted
    }

    pub fn stats(&self) -> VolumeStats {
        let mut used_blocks = 0u32;
        for b in 0..self.sb.total_data_blocks {
            if self.is_block_used(b as usize) || self.is_block_pinned(b as usize) {
                used_blocks += 1;
            }
        }
        let mut used_inodes = 0u16;
        for node in &self.inodes {
            if node.kind != NodeKind::Free {
                used_inodes += 1;
            }
        }
        VolumeStats {
            mounted: self.mounted,
            generation: self.sb.generation,
            active_slot: self.active_slot,
            total_blocks: self.sb.total_data_blocks,
            used_blocks,
            used_inodes,
            max_inodes: MAX_INODES as u16,
        }
    }

    /// 嘗試從磁碟 A/B 雙超級區塊掛載最新且雜湊校驗通過的世代；若磁碟尚未格式化則回傳 `Err(CorruptMetadata)`
    pub fn mount<D: LbfsBlockDevice>(&mut self, dev: &mut D) -> Result<VolumeStats, LbfsError> {
        let cap = dev.capacity_sectors();
        if cap < LBFS_DATA_START_LBA + (BLOCK_SECTORS as u64) * 4 {
            return Err(LbfsError::DiskTooSmall);
        }

        let cand_a = Self::read_meta_slot(dev, LBFS_META_SLOT_A_LBA).ok();
        let cand_b = Self::read_meta_slot(dev, LBFS_META_SLOT_B_LBA).ok();

        let (chosen_slot, sb, inodes) = match (cand_a, cand_b) {
            (Some((sa, ia)), Some((sb_b, ib))) => {
                if sb_b.generation > sa.generation {
                    (1u8, sb_b, ib)
                } else {
                    (0u8, sa, ia)
                }
            }
            (Some((sa, ia)), None) => (0u8, sa, ia),
            (None, Some((sb_b, ib))) => (1u8, sb_b, ib),
            (None, None) => return Err(LbfsError::CorruptMetadata),
        };

        self.mounted = true;
        self.active_slot = chosen_slot;
        self.sb = sb;
        self.inodes = inodes;
        self.pinned_bitmap = [0u8; MAX_BITMAP_BYTES];
        let _ = self.reload_pinned_snapshot_bitmap(dev);
        Ok(self.stats())
    }

    /// 掛載現有 LBFS 分區；若偵測到空白或未格式化磁碟，自動格式化並播種 Liberate 預設目錄樹
    pub fn mount_or_format<D: LbfsBlockDevice>(
        &mut self,
        dev: &mut D,
        now_secs: u64,
    ) -> Result<VolumeStats, LbfsError> {
        match self.mount(dev) {
            Ok(st) => Ok(st),
            Err(LbfsError::CorruptMetadata) => {
                self.format_and_seed_default_tree(dev, now_secs)?;
                Ok(self.stats())
            }
            Err(e) => Err(e),
        }
    }

    /// 格式化磁碟為全新 LBFS v1 並建立標準系統目錄、App Manifest 描述檔與歡迎檔案
    pub fn format_and_seed_default_tree<D: LbfsBlockDevice>(
        &mut self,
        dev: &mut D,
        now_secs: u64,
    ) -> Result<(), LbfsError> {
        let cap = dev.capacity_sectors();
        if cap < LBFS_DATA_START_LBA + (BLOCK_SECTORS as u64) * 8 {
            return Err(LbfsError::DiskTooSmall);
        }
        let avail_blocks = ((cap - LBFS_DATA_START_LBA) / (BLOCK_SECTORS as u64))
            .min(MAX_DATA_BLOCKS as u64) as u32;

        self.mounted = true;
        self.active_slot = 1; // 首次 commit 會寫入 Slot A (0)
        self.sb = Superblock {
            generation: 0,
            data_start_lba: LBFS_DATA_START_LBA,
            total_data_blocks: avail_blocks,
            inode_count: MAX_INODES as u16,
            snap_timestamp_secs: 0,
            snap_sys_files: 0,
            snap_pinned_blocks: 0,
            free_bitmap: [0u8; MAX_BITMAP_BYTES],
            inode_table_hash: [0u8; 32],
        };
        self.inodes = [LbfsInode::free(); MAX_INODES];
        self.pinned_bitmap = [0u8; MAX_BITMAP_BYTES];
        let zero_sec = [0u8; SECTOR_SIZE];
        let _ = dev.write_sectors_and_flush(LBFS_SYS_SNAP_LBA, &zero_sec);
        let _ = manifest::clear_system_manifest(dev);

        // Inode 1: Root "/"
        let mut root = LbfsInode::free();
        root.id = ROOT_INODE_ID;
        root.parent_id = ROOT_INODE_ID;
        root.kind = NodeKind::Dir;
        root.flags = INODE_FLAG_SYSTEM;
        root.mtime_secs = now_secs;
        root.name_len = 1;
        root.name[0] = b'/';
        self.inodes[0] = root;
        self.commit(dev)?;

        // 建立標準階層目錄
        self.mkdir(dev, "/sys", now_secs)?;
        self.mkdir(dev, "/apps", now_secs)?;
        self.mkdir(dev, "/home", now_secs)?;
        self.mkdir(dev, "/tmp", now_secs)?;

        // 寫入系統版本描述
        self.write_file_with_flags(
            dev,
            "/sys/os-release",
            b"NAME=Liberate\nVERSION=0.1\nKERNEL=LB Kernel\nFS=LBFSv1\n",
            INODE_FLAG_SYSTEM,
            now_secs,
        )?;

        // 預置統一 App Manifest（由 Desktop Shell 動態掃描 /apps/*.lba 建立桌面圖示、Start Menu 與工作列）
        self.seed_default_app_manifests(dev, now_secs)?;

        // 使用者目錄初始歡迎檔案
        self.write_file(
            dev,
            "/home/README.txt",
            "歡迎使用 Liberate (LB Kernel)！\n本磁碟採用 LBFS v1 CoW 斷電保護檔案系統，您在終端機或檔案管理建立的檔案都會永久保存。\n".as_bytes(),
            now_secs,
        )?;
        self.write_file(
            dev,
            "/home/notes.txt",
            "Liberate 開發筆記：\n- 已完成 LBFS v1 磁碟持久化\n- 下一步：統一 App Registry 與多系統相容層\n".as_bytes(),
            now_secs,
        )?;

        Ok(())
    }

    fn seed_default_app_manifests<D: LbfsBlockDevice>(
        &mut self,
        dev: &mut D,
        now_secs: u64,
    ) -> Result<(), LbfsError> {
        let manifests: [(&str, &[u8]); 5] = [
            (
                "/apps/files.lba",
                b"id=liberate.files\npersonality=lb-native\nicon=folder\ngroup=system-tools\ndesktop=true\npinned=true\nmulti_instance=true\nname.zh-HK=\xe6\xaa\x94\xe6\xa1\x88\xe7\xae\xa1\xe7\x90\x86\nname.en-US=Files\n",
            ),
            (
                "/apps/terminal.lba",
                b"id=liberate.terminal\npersonality=lb-native\nicon=terminal\ngroup=system-tools\ndesktop=true\npinned=true\nmulti_instance=true\nname.zh-HK=\xe7\xb5\x82\xe7\xab\xaf\xe6\xa9\x9f\nname.en-US=Terminal\n",
            ),
            (
                "/apps/settings.lba",
                b"id=liberate.settings\npersonality=lb-native\nicon=settings\ngroup=system-tools\ndesktop=true\npinned=true\nmulti_instance=false\nname.zh-HK=\xe7\xb3\xbb\xe7\xb5\xb1\xe8\xa8\xad\xe5\xae\x9a\nname.en-US=Settings\n",
            ),
            (
                "/apps/security.lba",
                b"id=liberate.security\npersonality=lb-native\nicon=shield\ngroup=security\ndesktop=true\npinned=true\nmulti_instance=false\nname.zh-HK=\xe5\xae\x89\xe5\x85\xa8\xe4\xb8\xad\xe5\xbf\x83\nname.en-US=Security\n",
            ),
            (
                "/apps/sandbox.lba",
                b"id=liberate.sandbox\npersonality=lb-native\nicon=sandbox\ngroup=standalone\ndesktop=true\npinned=true\nmulti_instance=true\nname.zh-HK=\xe6\xb2\x99\xe7\x9b\x92\xe7\x95\xab\xe5\xb8\x83\nname.en-US=Sandbox\n",
            ),
        ];
        for (path, body) in manifests {
            self.write_file_with_flags(
                dev,
                path,
                body,
                INODE_FLAG_SYSTEM | INODE_FLAG_APP_MANIFEST,
                now_secs,
            )?;
        }
        Ok(())
    }

    /// 掛載既有磁碟時確保 `/apps` 目錄存在且至少包含基本系統 Manifest（不覆蓋使用者已修改或自訂新增之 `.lba` 檔案）
    pub fn ensure_default_app_manifests<D: LbfsBlockDevice>(
        &mut self,
        dev: &mut D,
        now_secs: u64,
    ) -> Result<bool, LbfsError> {
        self.ensure_mounted()?;
        if self.stat("/apps").is_err() {
            self.mkdir(dev, "/apps", now_secs)?;
        }
        let mut entries = [DirEntry::empty(); 32];
        let cnt = self.list_dir("/apps", &mut entries)?;
        let has_manifest = entries[..cnt]
            .iter()
            .any(|e| e.kind == NodeKind::File && e.name_str().ends_with(".lba"));
        if !has_manifest {
            self.seed_default_app_manifests(dev, now_secs)?;
            return Ok(true);
        }
        if self.stat("/apps/sandbox.lba").is_err() {
            self.write_file_with_flags(
                dev,
                "/apps/sandbox.lba",
                b"id=liberate.sandbox\npersonality=lb-native\nicon=sandbox\ngroup=standalone\ndesktop=true\npinned=true\nmulti_instance=true\nname.zh-HK=\xe6\xb2\x99\xe7\x9b\x92\xe7\x95\xab\xe5\xb8\x83\nname.en-US=Sandbox\n",
                INODE_FLAG_SYSTEM | INODE_FLAG_APP_MANIFEST,
                now_secs,
            )?;
            return Ok(true);
        }
        Ok(false)
    }

    pub fn stat(&self, path: &str) -> Result<DirEntry, LbfsError> {
        self.ensure_mounted()?;
        let idx = self.resolve_path_idx(path)?;
        Ok(DirEntry::from_inode(&self.inodes[idx]))
    }

    /// 列出指定目錄內之所有直接子項目（目錄優先排序，其次按名稱排序）
    pub fn list_dir(&self, path: &str, out: &mut [DirEntry]) -> Result<usize, LbfsError> {
        self.ensure_mounted()?;
        let dir_idx = self.resolve_path_idx(path)?;
        let dir = &self.inodes[dir_idx];
        if dir.kind != NodeKind::Dir {
            return Err(LbfsError::NotADirectory);
        }
        let dir_id = dir.id;
        let mut count = 0usize;
        for node in &self.inodes {
            if node.kind != NodeKind::Free && node.id != dir_id && node.parent_id == dir_id {
                if count < out.len() {
                    out[count] = DirEntry::from_inode(node);
                    count += 1;
                }
            }
        }
        // 原地插入排序：目錄置頂，同類型按名稱字典序排列
        for i in 1..count {
            let mut j = i;
            while j > 0 {
                let swap = {
                    let a = &out[j - 1];
                    let b = &out[j];
                    match (a.kind, b.kind) {
                        (NodeKind::File, NodeKind::Dir) => true,
                        (NodeKind::Dir, NodeKind::File) => false,
                        _ => a.name_str() > b.name_str(),
                    }
                };
                if swap {
                    out.swap(j - 1, j);
                    j -= 1;
                } else {
                    break;
                }
            }
        }
        Ok(count)
    }

    pub fn mkdir<D: LbfsBlockDevice>(
        &mut self,
        dev: &mut D,
        path: &str,
        now_secs: u64,
    ) -> Result<u16, LbfsError> {
        self.ensure_mounted()?;
        let (parent_id, leaf) = self.split_parent_and_leaf(path)?;
        if self.find_child_idx(parent_id, leaf).is_some() {
            return Err(LbfsError::AlreadyExists);
        }
        let slot = self.alloc_inode_slot()?;
        let new_id = (slot as u16) + 1;
        let mut node = LbfsInode::free();
        node.id = new_id;
        node.parent_id = parent_id;
        node.kind = NodeKind::Dir;
        node.mtime_secs = now_secs;
        Self::set_inode_name(&mut node, leaf)?;
        self.inodes[slot] = node;
        self.commit(dev)?;
        Ok(new_id)
    }

    pub fn write_file<D: LbfsBlockDevice>(
        &mut self,
        dev: &mut D,
        path: &str,
        data: &[u8],
        now_secs: u64,
    ) -> Result<u16, LbfsError> {
        self.write_file_with_flags(dev, path, data, 0, now_secs)
    }

    pub fn write_file_with_flags<D: LbfsBlockDevice>(
        &mut self,
        dev: &mut D,
        path: &str,
        data: &[u8],
        flags: u8,
        now_secs: u64,
    ) -> Result<u16, LbfsError> {
        self.ensure_mounted()?;
        if data.len() > MAX_FILE_BYTES {
            return Err(LbfsError::FileTooLarge);
        }
        let (parent_id, leaf) = self.split_parent_and_leaf(path)?;
        let existing_idx = self.find_child_idx(parent_id, leaf);
        if let Some(idx) = existing_idx {
            if self.inodes[idx].kind == NodeKind::Dir {
                return Err(LbfsError::IsADirectory);
            }
        }

        let target_idx = match existing_idx {
            Some(idx) => idx,
            None => self.alloc_inode_slot()?,
        };
        let old_node = if existing_idx.is_some() {
            Some(self.inodes[target_idx])
        } else {
            None
        };

        let needed_blocks = if data.is_empty() {
            0usize
        } else {
            data.len().div_ceil(BLOCK_SIZE)
        };

        // CoW 策略：先配置全新空閒區塊並落盤，絕不覆蓋舊資料；<=16KiB 優先連續直接區塊，大檔或碎裂自動啟用單間接索引區塊
        let mut alloc_blks = [INVALID_BLOCK; MAX_BLOCKS_PER_FILE + 1];
        let mut alloc_count = 0usize;
        let mut final_flags = flags & !INODE_FLAG_INDIRECT;

        let new_block_start = if needed_blocks == 0 {
            INVALID_BLOCK
        } else if needed_blocks <= MAX_DIRECT_CONTIGUOUS_BLOCKS
            && self.find_free_contiguous_blocks(needed_blocks).is_ok()
        {
            let start = self.find_free_contiguous_blocks(needed_blocks)?;
            let mut blk_buf = [0u8; BLOCK_SIZE];
            for bi in 0..needed_blocks {
                blk_buf.fill(0);
                let off = bi * BLOCK_SIZE;
                let copy_len = (data.len() - off).min(BLOCK_SIZE);
                blk_buf[..copy_len].copy_from_slice(&data[off..off + copy_len]);
                let lba = self.block_to_lba(start + bi);
                dev.write_sectors_and_flush(lba, &blk_buf)?;
                alloc_blks[bi] = (start + bi) as u16;
            }
            alloc_count = needed_blocks;
            start as u16
        } else {
            // 單間接模式：1 個 4 KiB 間接索引區塊 + needed_blocks 個離散資料區塊
            let total_need = needed_blocks + 1;
            self.find_free_scattered_blocks(&mut alloc_blks[..total_need])?;
            let indirect_blk = alloc_blks[0];
            let mut blk_buf = [0u8; BLOCK_SIZE];

            for bi in 0..needed_blocks {
                blk_buf.fill(0);
                let off = bi * BLOCK_SIZE;
                let copy_len = (data.len() - off).min(BLOCK_SIZE);
                blk_buf[..copy_len].copy_from_slice(&data[off..off + copy_len]);
                let phys_blk = alloc_blks[1 + bi] as usize;
                let lba = self.block_to_lba(phys_blk);
                dev.write_sectors_and_flush(lba, &blk_buf)?;
            }

            blk_buf.fill(0);
            for bi in 0..needed_blocks {
                let b_idx = alloc_blks[1 + bi] as u32;
                blk_buf[bi * 4..bi * 4 + 4].copy_from_slice(&b_idx.to_le_bytes());
            }
            let ind_lba = self.block_to_lba(indirect_blk as usize);
            dev.write_sectors_and_flush(ind_lba, &blk_buf)?;

            alloc_count = total_need;
            final_flags |= INODE_FLAG_INDIRECT;
            indirect_blk
        };

        let prev_bitmap = self.sb.free_bitmap;
        let prev_inode = self.inodes[target_idx];

        for &blk in &alloc_blks[..alloc_count] {
            if blk != INVALID_BLOCK {
                self.mark_blocks(blk as usize, 1, true);
            }
        }
        if let Some(prev) = old_node {
            if let Err(e) = self.free_inode_blocks(dev, &prev) {
                self.sb.free_bitmap = prev_bitmap;
                return Err(e);
            }
        }

        let id = (target_idx as u16) + 1;
        let mut node = LbfsInode::free();
        node.id = id;
        node.parent_id = parent_id;
        node.kind = NodeKind::File;
        node.flags = final_flags;
        node.block_start = new_block_start;
        node.block_count = needed_blocks as u16;
        node.size_bytes = data.len() as u32;
        node.mtime_secs = now_secs;
        if let Err(e) = Self::set_inode_name(&mut node, leaf) {
            self.sb.free_bitmap = prev_bitmap;
            return Err(e);
        }
        self.inodes[target_idx] = node;

        if let Err(e) = self.commit(dev) {
            self.sb.free_bitmap = prev_bitmap;
            self.inodes[target_idx] = prev_inode;
            return Err(e);
        }
        Ok(id)
    }

    /// 由指定位元組偏移分段讀取檔案（同時透明支援直接連續區塊與單間接大檔）
    pub fn read_file_range<D: LbfsBlockDevice>(
        &self,
        dev: &mut D,
        path: &str,
        offset: usize,
        out: &mut [u8],
    ) -> Result<usize, LbfsError> {
        self.ensure_mounted()?;
        let idx = self.resolve_path_idx(path)?;
        let node = &self.inodes[idx];
        if node.kind == NodeKind::Dir {
            return Err(LbfsError::IsADirectory);
        }
        let file_size = node.size_bytes as usize;
        if offset >= file_size || out.is_empty() || node.block_start == INVALID_BLOCK || node.block_count == 0 {
            return Ok(0);
        }
        let total = (file_size - offset).min(out.len());
        let is_indirect = (node.flags & INODE_FLAG_INDIRECT) != 0;
        let mut ind_buf = [0u8; BLOCK_SIZE];
        if is_indirect {
            let ind_lba = self.block_to_lba(node.block_start as usize);
            dev.read_sectors(ind_lba, &mut ind_buf)?;
        }

        let mut blk_buf = [0u8; BLOCK_SIZE];
        let mut written = 0usize;
        let blocks = node.block_count as usize;
        let mut bi = offset / BLOCK_SIZE;
        let mut in_blk_off = offset % BLOCK_SIZE;

        while written < total && bi < blocks {
            let phys_blk = if is_indirect {
                let off = bi * 4;
                if off + 4 > BLOCK_SIZE {
                    return Err(LbfsError::CorruptMetadata);
                }
                u32::from_le_bytes([
                    ind_buf[off],
                    ind_buf[off + 1],
                    ind_buf[off + 2],
                    ind_buf[off + 3],
                ]) as usize
            } else {
                (node.block_start as usize) + bi
            };
            if phys_blk >= (self.sb.total_data_blocks as usize) {
                return Err(LbfsError::CorruptMetadata);
            }
            let lba = self.block_to_lba(phys_blk);
            dev.read_sectors(lba, &mut blk_buf)?;
            let take = (total - written).min(BLOCK_SIZE - in_blk_off);
            out[written..written + take].copy_from_slice(&blk_buf[in_blk_off..in_blk_off + take]);
            written += take;
            bi += 1;
            in_blk_off = 0;
        }
        Ok(written)
    }

    /// 讀取檔案完整內容至呼叫端緩衝區，回傳實際讀入位元組數
    pub fn read_file<D: LbfsBlockDevice>(
        &self,
        dev: &mut D,
        path: &str,
        out: &mut [u8],
    ) -> Result<usize, LbfsError> {
        self.read_file_range(dev, path, 0, out)
    }

    /// 刪除檔案或空目錄，並完整回收資料區塊與間接索引區塊後原子提交
    pub fn remove<D: LbfsBlockDevice>(&mut self, dev: &mut D, path: &str) -> Result<(), LbfsError> {
        self.ensure_mounted()?;
        let idx = self.resolve_path_idx(path)?;
        let node = self.inodes[idx];
        if node.id == ROOT_INODE_ID {
            return Err(LbfsError::CannotRemoveRoot);
        }
        if node.kind == NodeKind::Dir {
            for child in &self.inodes {
                if child.kind != NodeKind::Free && child.id != node.id && child.parent_id == node.id {
                    return Err(LbfsError::DirectoryNotEmpty);
                }
            }
        }
        let prev_bitmap = self.sb.free_bitmap;
        self.free_inode_blocks(dev, &node)?;
        self.inodes[idx] = LbfsInode::free();
        if let Err(e) = self.commit(dev) {
            self.sb.free_bitmap = prev_bitmap;
            self.inodes[idx] = node;
            return Err(e);
        }
        Ok(())
    }

    /// 回傳指定檔案目前佔用的起始資料區塊（或間接索引區塊）編號（供測試驗證 CoW 行為）
    pub fn file_block_start(&self, path: &str) -> Result<u16, LbfsError> {
        self.ensure_mounted()?;
        let idx = self.resolve_path_idx(path)?;
        Ok(self.inodes[idx].block_start)
    }

    /// 查詢指定檔案是否採用 LBFS v2 單間接區塊索引儲存
    pub fn is_file_indirect(&self, path: &str) -> Result<bool, LbfsError> {
        self.ensure_mounted()?;
        let idx = self.resolve_path_idx(path)?;
        Ok((self.inodes[idx].flags & INODE_FLAG_INDIRECT) != 0)
    }

    // -------------------------------------------------------------------------
    // 內部元資料序列化、A/B 提交與路徑解析
    // -------------------------------------------------------------------------

    fn ensure_mounted(&self) -> Result<(), LbfsError> {
        if self.mounted {
            Ok(())
        } else {
            Err(LbfsError::NotMounted)
        }
    }

    fn block_to_lba(&self, block_idx: usize) -> u64 {
        self.sb.data_start_lba + (block_idx as u64) * (BLOCK_SECTORS as u64)
    }

    fn is_block_used(&self, block_idx: usize) -> bool {
        let byte_i = block_idx / 8;
        let bit_i = block_idx % 8;
        if byte_i >= MAX_BITMAP_BYTES {
            return true;
        }
        (self.sb.free_bitmap[byte_i] & (1u8 << bit_i)) != 0
    }

    pub fn is_block_pinned(&self, block_idx: usize) -> bool {
        let byte_i = block_idx / 8;
        let bit_i = block_idx % 8;
        if byte_i >= MAX_BITMAP_BYTES {
            return false;
        }
        (self.pinned_bitmap[byte_i] & (1u8 << bit_i)) != 0
    }

    fn is_block_unavailable(&self, block_idx: usize) -> bool {
        self.is_block_used(block_idx) || self.is_block_pinned(block_idx)
    }

    pub(crate) fn inodes_snapshot(&self) -> &[LbfsInode; MAX_INODES] {
        &self.inodes
    }

    /// 判定 Inode 是否隸屬系統受控子樹（`/sys` 或 `/apps`），與 `/Users`、`/home`、`/tmp` 嚴格隔離
    pub fn is_system_subtree_inode(inodes: &[LbfsInode; MAX_INODES], idx: usize) -> bool {
        if idx >= MAX_INODES || inodes[idx].kind == NodeKind::Free || inodes[idx].id == ROOT_INODE_ID {
            return false;
        }
        let mut cur = idx;
        let mut depth = 0usize;
        while depth < 16 {
            let node = &inodes[cur];
            if node.kind == NodeKind::Free {
                return false;
            }
            if node.parent_id == ROOT_INODE_ID {
                let top = node.name_str();
                return top == "sys" || top == "apps";
            }
            let pid = node.parent_id;
            let mut found = None;
            for (k, cand) in inodes.iter().enumerate() {
                if cand.kind != NodeKind::Free && cand.id == pid {
                    found = Some(k);
                    break;
                }
            }
            let Some(pidx) = found else {
                return false;
            };
            cur = pidx;
            depth += 1;
        }
        false
    }

    fn set_bitmap_bit(bm: &mut [u8; MAX_BITMAP_BYTES], block_idx: usize) {
        let byte_i = block_idx / 8;
        let bit_i = block_idx % 8;
        if byte_i < MAX_BITMAP_BYTES {
            bm[byte_i] |= 1u8 << bit_i;
        }
    }

    fn collect_inodes_blocks<D: LbfsBlockDevice>(
        dev: &mut D,
        data_start_lba: u64,
        total_data_blocks: u32,
        inodes: &[LbfsInode; MAX_INODES],
        system_only: bool,
        out_bm: &mut [u8; MAX_BITMAP_BYTES],
    ) -> Result<(u16, u32), LbfsError> {
        out_bm.fill(0);
        let limit = (total_data_blocks as usize).min(MAX_DATA_BLOCKS);
        let mut ind_buf = [0u8; BLOCK_SIZE];
        let mut file_cnt = 0u16;
        for i in 1..MAX_INODES {
            let node = &inodes[i];
            if node.kind != NodeKind::File {
                continue;
            }
            if system_only && !Self::is_system_subtree_inode(inodes, i) {
                continue;
            }
            file_cnt = file_cnt.saturating_add(1);
            if node.block_start == INVALID_BLOCK || node.block_count == 0 {
                continue;
            }
            if (node.flags & INODE_FLAG_INDIRECT) == 0 {
                let start = node.block_start as usize;
                let cnt = node.block_count as usize;
                for b in start..start.saturating_add(cnt) {
                    if b < limit {
                        Self::set_bitmap_bit(out_bm, b);
                    }
                }
            } else {
                let ind_blk = node.block_start as usize;
                if ind_blk < limit {
                    Self::set_bitmap_bit(out_bm, ind_blk);
                    let ind_lba = data_start_lba + (ind_blk as u64) * (BLOCK_SECTORS as u64);
                    dev.read_sectors(ind_lba, &mut ind_buf)?;
                    let cnt = (node.block_count as usize).min(MAX_BLOCKS_PER_FILE);
                    for bi in 0..cnt {
                        let off = bi * 4;
                        let b_idx = u32::from_le_bytes([
                            ind_buf[off],
                            ind_buf[off + 1],
                            ind_buf[off + 2],
                            ind_buf[off + 3],
                        ]) as usize;
                        if b_idx < limit {
                            Self::set_bitmap_bit(out_bm, b_idx);
                        }
                    }
                }
            }
        }
        let mut blk_cnt = 0u32;
        for b in 0..limit {
            if (out_bm[b / 8] & (1u8 << (b % 8))) != 0 {
                blk_cnt += 1;
            }
        }
        Ok((file_cnt, blk_cnt))
    }

    fn reload_pinned_snapshot_bitmap<D: LbfsBlockDevice>(&mut self, dev: &mut D) -> Result<bool, LbfsError> {
        self.pinned_bitmap.fill(0);
        if dev.capacity_sectors() < LBFS_SYS_SNAP_LBA + LBFS_SYS_SNAP_SECTORS {
            return Ok(false);
        }
        let Ok((snap_sb, snap_inodes)) = Self::read_meta_slot(dev, LBFS_SYS_SNAP_LBA) else {
            return Ok(false);
        };
        if snap_sb.data_start_lba != self.sb.data_start_lba {
            return Ok(false);
        }
        let mut bm = [0u8; MAX_BITMAP_BYTES];
        let _ = Self::collect_inodes_blocks(
            dev,
            self.sb.data_start_lba,
            self.sb.total_data_blocks,
            &snap_inodes,
            true,
            &mut bm,
        )?;
        self.pinned_bitmap = bm;
        Ok(true)
    }

    /// 查詢磁碟 `LBA 96..110` 是否已建立有效之 Pinned CoW 系統快照
    pub fn inspect_system_cow_snapshot<D: LbfsBlockDevice>(
        dev: &mut D,
    ) -> Result<Option<SystemSnapshotInfo>, LbfsError> {
        if dev.capacity_sectors() < LBFS_SYS_SNAP_LBA + LBFS_SYS_SNAP_SECTORS {
            return Ok(None);
        }
        match Self::read_meta_slot(dev, LBFS_SYS_SNAP_LBA) {
            Ok((sb, _)) => Ok(Some(SystemSnapshotInfo {
                generation: sb.generation,
                timestamp_secs: sb.snap_timestamp_secs,
                sys_file_count: sb.snap_sys_files,
                pinned_blocks: sb.snap_pinned_blocks,
                inode_table_hash: sb.inode_table_hash,
            })),
            Err(_) => Ok(None),
        }
    }

    /// 建立唯讀 Pinned CoW 系統快照（寫入 `LBA 96..110` 並釘選 `/sys`、`/apps` 全部資料塊防覆寫）
    #[inline(never)]
    pub fn take_system_cow_snapshot<D: LbfsBlockDevice>(
        &mut self,
        dev: &mut D,
        now_secs: u64,
    ) -> Result<SystemSnapshotInfo, LbfsError> {
        self.ensure_mounted()?;
        if dev.capacity_sectors() < LBFS_SYS_SNAP_LBA + LBFS_SYS_SNAP_SECTORS {
            return Err(LbfsError::DiskTooSmall);
        }
        let mut new_pinned = [0u8; MAX_BITMAP_BYTES];
        let (sys_files, pinned_blocks) = Self::collect_inodes_blocks(
            dev,
            self.sb.data_start_lba,
            self.sb.total_data_blocks,
            &self.inodes,
            true,
            &mut new_pinned,
        )?;
        let it_raw = self.encode_inode_table();
        let it_hash = blake2s_256(&it_raw);
        let mut snap_sb = self.sb;
        snap_sb.inode_count = MAX_INODES as u16;
        snap_sb.snap_timestamp_secs = now_secs;
        snap_sb.snap_sys_files = sys_files;
        snap_sb.snap_pinned_blocks = pinned_blocks;
        snap_sb.inode_table_hash = it_hash;
        let sb_raw = snap_sb.encode();
        dev.write_sectors_and_flush(LBFS_SYS_SNAP_LBA + 1, &it_raw)?;
        dev.write_sectors_and_flush(LBFS_SYS_SNAP_LBA, &sb_raw)?;
        self.pinned_bitmap = new_pinned;
        Ok(SystemSnapshotInfo {
            generation: snap_sb.generation,
            timestamp_secs: now_secs,
            sys_file_count: sys_files,
            pinned_blocks,
            inode_table_hash: it_hash,
        })
    }

    /// 0.5 秒瞬時 CoW 系統卷回滾：原子還原 `/sys` 與 `/apps` 至快照世代，100% 保留 `/Users`、`/home` 與 `/tmp`
    #[inline(never)]
    pub fn rollback_system_cow_snapshot<D: LbfsBlockDevice>(
        &mut self,
        dev: &mut D,
    ) -> Result<SystemRollbackReport, LbfsError> {
        self.ensure_mounted()?;
        if dev.capacity_sectors() < LBFS_SYS_SNAP_LBA + LBFS_SYS_SNAP_SECTORS {
            return Err(LbfsError::DiskTooSmall);
        }
        let (snap_sb, snap_inodes) = Self::read_meta_slot(dev, LBFS_SYS_SNAP_LBA)?;
        if snap_sb.data_start_lba != self.sb.data_start_lba {
            return Err(LbfsError::CorruptMetadata);
        }

        let prev_used = self.stats().used_blocks;
        let mut merged = [LbfsInode::free(); MAX_INODES];
        merged[0] = self.inodes[0];

        // 1) 完整保留目前磁碟上所有非系統子樹（/Users、/home、/tmp 及其所有檔案與子目錄）
        let mut preserved_user_inodes = 0u16;
        for i in 1..MAX_INODES {
            if self.inodes[i].kind != NodeKind::Free && !Self::is_system_subtree_inode(&self.inodes, i) {
                merged[i] = self.inodes[i];
                preserved_user_inodes = preserved_user_inodes.saturating_add(1);
            }
        }

        // 2) 將快照中之 /sys 與 /apps 子樹免衝突合入（若原槽位已被新用戶檔佔用則自動重配並修正 parent_id）
        let mut id_map = [0u16; MAX_INODES + 1];
        id_map[ROOT_INODE_ID as usize] = ROOT_INODE_ID;
        let mut placed_slots = [0usize; MAX_INODES];
        let mut placed_orig_parent = [0u16; MAX_INODES];
        let mut restored_sys_inodes = 0usize;

        for i in 1..MAX_INODES {
            let node = snap_inodes[i];
            if node.kind == NodeKind::Free || !Self::is_system_subtree_inode(&snap_inodes, i) {
                continue;
            }
            let orig_id = node.id as usize;
            if orig_id == 0 || orig_id > MAX_INODES {
                return Err(LbfsError::CorruptMetadata);
            }
            let pref_idx = orig_id - 1;
            let target_idx = if merged[pref_idx].kind == NodeKind::Free {
                pref_idx
            } else {
                let mut free_i = None;
                for k in 1..MAX_INODES {
                    if merged[k].kind == NodeKind::Free {
                        free_i = Some(k);
                        break;
                    }
                }
                free_i.ok_or(LbfsError::InodeTableFull)?
            };
            let new_id = (target_idx as u16) + 1;
            id_map[orig_id] = new_id;
            let mut moved = node;
            moved.id = new_id;
            merged[target_idx] = moved;
            placed_slots[restored_sys_inodes] = target_idx;
            placed_orig_parent[restored_sys_inodes] = node.parent_id;
            restored_sys_inodes += 1;
        }

        for p in 0..restored_sys_inodes {
            let orig_pid = placed_orig_parent[p] as usize;
            if orig_pid == 0 || orig_pid > MAX_INODES || id_map[orig_pid] == 0 {
                return Err(LbfsError::CorruptMetadata);
            }
            merged[placed_slots[p]].parent_id = id_map[orig_pid];
        }

        // 3) 依合併後之完整目錄樹重建區塊位圖，零資料拷貝即回收受損舊系統檔殘留塊
        let mut new_bitmap = [0u8; MAX_BITMAP_BYTES];
        let _ = Self::collect_inodes_blocks(
            dev,
            self.sb.data_start_lba,
            self.sb.total_data_blocks,
            &merged,
            false,
            &mut new_bitmap,
        )?;
        let mut new_pinned = [0u8; MAX_BITMAP_BYTES];
        let _ = Self::collect_inodes_blocks(
            dev,
            self.sb.data_start_lba,
            self.sb.total_data_blocks,
            &snap_inodes,
            true,
            &mut new_pinned,
        )?;

        let old_inodes = self.inodes;
        let old_bitmap = self.sb.free_bitmap;
        self.inodes = merged;
        self.sb.free_bitmap = new_bitmap;
        if let Err(e) = self.commit(dev) {
            self.inodes = old_inodes;
            self.sb.free_bitmap = old_bitmap;
            return Err(e);
        }
        self.pinned_bitmap = new_pinned;
        let new_used = self.stats().used_blocks;
        Ok(SystemRollbackReport {
            restored_generation: snap_sb.generation,
            snapshot_timestamp_secs: snap_sb.snap_timestamp_secs,
            restored_sys_inodes: restored_sys_inodes as u16,
            preserved_user_inodes,
            reclaimed_blocks: prev_used.saturating_sub(new_used),
        })
    }

    fn mark_blocks(&mut self, start: usize, count: usize, used: bool) {
        for b in start..start.saturating_add(count) {
            let byte_i = b / 8;
            let bit_i = b % 8;
            if byte_i < MAX_BITMAP_BYTES {
                if used {
                    self.sb.free_bitmap[byte_i] |= 1u8 << bit_i;
                } else {
                    self.sb.free_bitmap[byte_i] &= !(1u8 << bit_i);
                }
            }
        }
    }

    fn find_free_contiguous_blocks(&self, count: usize) -> Result<usize, LbfsError> {
        let limit = (self.sb.total_data_blocks as usize).min(MAX_DATA_BLOCKS);
        let mut run_start = 0usize;
        let mut run_len = 0usize;
        for b in 0..limit {
            if !self.is_block_unavailable(b) {
                if run_len == 0 {
                    run_start = b;
                }
                run_len += 1;
                if run_len >= count {
                    return Ok(run_start);
                }
            } else {
                run_len = 0;
            }
        }
        Err(LbfsError::NoSpace)
    }

    fn find_free_scattered_blocks(&self, out: &mut [u16]) -> Result<(), LbfsError> {
        let limit = (self.sb.total_data_blocks as usize).min(MAX_DATA_BLOCKS);
        let mut found = 0usize;
        for b in 0..limit {
            if found >= out.len() {
                break;
            }
            if !self.is_block_unavailable(b) {
                out[found] = b as u16;
                found += 1;
            }
        }
        if found < out.len() {
            return Err(LbfsError::NoSpace);
        }
        Ok(())
    }

    fn free_inode_blocks<D: LbfsBlockDevice>(
        &mut self,
        dev: &mut D,
        node: &LbfsInode,
    ) -> Result<(), LbfsError> {
        if node.block_start == INVALID_BLOCK || node.block_count == 0 {
            return Ok(());
        }
        if (node.flags & INODE_FLAG_INDIRECT) == 0 {
            self.mark_blocks(node.block_start as usize, node.block_count as usize, false);
            return Ok(());
        }
        let mut ind_buf = [0u8; BLOCK_SIZE];
        let ind_lba = self.block_to_lba(node.block_start as usize);
        dev.read_sectors(ind_lba, &mut ind_buf)?;
        let count = (node.block_count as usize).min(MAX_BLOCKS_PER_FILE);
        for bi in 0..count {
            let off = bi * 4;
            let b_idx = u32::from_le_bytes([
                ind_buf[off],
                ind_buf[off + 1],
                ind_buf[off + 2],
                ind_buf[off + 3],
            ]) as usize;
            if b_idx < (self.sb.total_data_blocks as usize) {
                self.mark_blocks(b_idx, 1, false);
            }
        }
        self.mark_blocks(node.block_start as usize, 1, false);
        Ok(())
    }

    fn alloc_inode_slot(&self) -> Result<usize, LbfsError> {
        for (i, node) in self.inodes.iter().enumerate() {
            if node.kind == NodeKind::Free {
                return Ok(i);
            }
        }
        Err(LbfsError::InodeTableFull)
    }

    fn set_inode_name(node: &mut LbfsInode, name: &str) -> Result<(), LbfsError> {
        let bytes = name.as_bytes();
        if bytes.is_empty() || name == "." || name == ".." || bytes.contains(&b'/') || bytes.contains(&0) {
            return Err(LbfsError::InvalidPath);
        }
        if bytes.len() > MAX_NAME_BYTES {
            return Err(LbfsError::NameTooLong);
        }
        node.name.fill(0);
        node.name[..bytes.len()].copy_from_slice(bytes);
        node.name_len = bytes.len() as u8;
        Ok(())
    }

    fn find_inode_idx_by_id(&self, id: u16) -> Option<usize> {
        if id == 0 || (id as usize) > MAX_INODES {
            return None;
        }
        let idx = (id as usize) - 1;
        if self.inodes[idx].kind != NodeKind::Free && self.inodes[idx].id == id {
            Some(idx)
        } else {
            None
        }
    }

    fn find_child_idx(&self, parent_id: u16, name: &str) -> Option<usize> {
        for (i, node) in self.inodes.iter().enumerate() {
            if node.kind != NodeKind::Free
                && node.id != parent_id
                && node.parent_id == parent_id
                && node.name_str() == name
            {
                return Some(i);
            }
        }
        None
    }

    /// 支援正規絕對路徑（含 `.` 與 `..` 正規化，且無法穿越根目錄之上）
    fn resolve_path_idx(&self, path: &str) -> Result<usize, LbfsError> {
        if !path.starts_with('/') {
            return Err(LbfsError::InvalidPath);
        }
        let mut cur_id = ROOT_INODE_ID;
        for seg in path.split('/') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                let cur_idx = self.find_inode_idx_by_id(cur_id).ok_or(LbfsError::NotFound)?;
                cur_id = self.inodes[cur_idx].parent_id;
                continue;
            }
            let cur_idx = self.find_inode_idx_by_id(cur_id).ok_or(LbfsError::NotFound)?;
            if self.inodes[cur_idx].kind != NodeKind::Dir {
                return Err(LbfsError::NotADirectory);
            }
            let next_idx = self.find_child_idx(cur_id, seg).ok_or(LbfsError::NotFound)?;
            cur_id = self.inodes[next_idx].id;
        }
        self.find_inode_idx_by_id(cur_id).ok_or(LbfsError::NotFound)
    }

    fn split_parent_and_leaf<'a>(&self, path: &'a str) -> Result<(u16, &'a str), LbfsError> {
        if !path.starts_with('/') {
            return Err(LbfsError::InvalidPath);
        }
        let trimmed = path.trim_end_matches('/');
        if trimmed.is_empty() {
            return Err(LbfsError::InvalidPath);
        }
        let (parent_path, leaf) = match trimmed.rfind('/') {
            Some(0) => ("/", &trimmed[1..]),
            Some(pos) => (&trimmed[..pos], &trimmed[pos + 1..]),
            None => return Err(LbfsError::InvalidPath),
        };
        if leaf.is_empty() || leaf == "." || leaf == ".." {
            return Err(LbfsError::InvalidPath);
        }
        let parent_idx = self.resolve_path_idx(parent_path)?;
        if self.inodes[parent_idx].kind != NodeKind::Dir {
            return Err(LbfsError::NotADirectory);
        }
        Ok((self.inodes[parent_idx].id, leaf))
    }

    fn encode_inode_table(&self) -> [u8; INODE_TABLE_BYTES] {
        let mut raw = [0u8; INODE_TABLE_BYTES];
        for (i, node) in self.inodes.iter().enumerate() {
            let mut entry = [0u8; INODE_WIRE_BYTES];
            node.encode(&mut entry);
            raw[i * INODE_WIRE_BYTES..(i + 1) * INODE_WIRE_BYTES].copy_from_slice(&entry);
        }
        raw
    }

    fn read_meta_slot<D: LbfsBlockDevice>(
        dev: &mut D,
        base_lba: u64,
    ) -> Result<(Superblock, [LbfsInode; MAX_INODES]), LbfsError> {
        let mut sb_raw = [0u8; SECTOR_SIZE];
        dev.read_sectors(base_lba, &mut sb_raw)?;
        let sb = Superblock::decode(&sb_raw)?;

        let inode_cnt = (sb.inode_count as usize).min(MAX_INODES);
        let it_bytes = inode_cnt * INODE_WIRE_BYTES;
        let mut it_raw = [0u8; INODE_TABLE_BYTES];
        dev.read_sectors(base_lba + 1, &mut it_raw[..it_bytes])?;
        let actual_it_hash = blake2s_256(&it_raw[..it_bytes]);
        if !ct_eq_32(&actual_it_hash, &sb.inode_table_hash) {
            return Err(LbfsError::CorruptMetadata);
        }

        let mut inodes = [LbfsInode::free(); MAX_INODES];
        for i in 0..inode_cnt {
            let mut entry = [0u8; INODE_WIRE_BYTES];
            entry.copy_from_slice(&it_raw[i * INODE_WIRE_BYTES..(i + 1) * INODE_WIRE_BYTES]);
            inodes[i] = LbfsInode::decode(&entry)?;
        }
        if inodes[0].kind != NodeKind::Dir || inodes[0].id != ROOT_INODE_ID {
            return Err(LbfsError::CorruptMetadata);
        }
        Ok((sb, inodes))
    }

    /// 原子提交至備用 A/B 元資料槽（先寫 Inode Table，再寫入含雜湊校驗之 Superblock）
    fn commit<D: LbfsBlockDevice>(&mut self, dev: &mut D) -> Result<(), LbfsError> {
        let next_slot = if self.active_slot == 0 { 1u8 } else { 0u8 };
        let base_lba = if next_slot == 0 {
            LBFS_META_SLOT_A_LBA
        } else {
            LBFS_META_SLOT_B_LBA
        };

        let it_raw = self.encode_inode_table();
        self.sb.inode_count = MAX_INODES as u16;
        self.sb.inode_table_hash = blake2s_256(&it_raw);
        self.sb.generation = self.sb.generation.saturating_add(1);
        let sb_raw = self.sb.encode();

        // 先落盤 Inode Table，再提交 Superblock，確保斷電時若 Superblock 寫入不完整不會破壞另一槽
        dev.write_sectors_and_flush(base_lba + 1, &it_raw)?;
        dev.write_sectors_and_flush(base_lba, &sb_raw)?;
        self.active_slot = next_slot;
        Ok(())
    }
}

/// 簡易路徑正規化工具（支援從 `cwd` 解析相對路徑與絕對路徑，例如 `/home` + `../apps` -> `/apps`）
pub fn normalize_path(cwd: &str, input: &str, out: &mut [u8]) -> Result<usize, LbfsError> {
    let mut segs: [&str; 16] = [""; 16];
    let mut depth = 0usize;

    fn push_path<'a>(
        p: &'a str,
        segs: &mut [&'a str; 16],
        depth: &mut usize,
    ) -> Result<(), LbfsError> {
        for s in p.split('/') {
            if s.is_empty() || s == "." {
                continue;
            }
            if s == ".." {
                if *depth > 0 {
                    *depth -= 1;
                }
            } else {
                if *depth >= segs.len() {
                    return Err(LbfsError::InvalidPath);
                }
                segs[*depth] = s;
                *depth += 1;
            }
        }
        Ok(())
    }

    if !input.starts_with('/') {
        push_path(cwd, &mut segs, &mut depth)?;
    }
    push_path(input, &mut segs, &mut depth)?;

    if depth == 0 {
        if out.is_empty() {
            return Err(LbfsError::NameTooLong);
        }
        out[0] = b'/';
        return Ok(1);
    }

    let mut pos = 0usize;
    for seg in &segs[..depth] {
        let b = seg.as_bytes();
        if pos + 1 + b.len() > out.len() {
            return Err(LbfsError::NameTooLong);
        }
        out[pos] = b'/';
        pos += 1;
        out[pos..pos + b.len()].copy_from_slice(b);
        pos += b.len();
    }
    Ok(pos)
}

// =============================================================================
// 輕量內建 RFC 7693 BLAKE2s-256（純無 unsafe、零相依，專供 LBFS 元資料完整性校驗）
// =============================================================================

const BLAKE2S_IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];

const BLAKE2S_SIGMA: [[usize; 16]; 10] = [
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

fn blake2s_compress(h: &mut [u32; 8], block: &[u8; 64], t: u64, last: bool) {
    let mut m = [0u32; 16];
    for i in 0..16 {
        m[i] = u32::from_le_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    let mut v = [0u32; 16];
    v[..8].copy_from_slice(h);
    v[8..16].copy_from_slice(&BLAKE2S_IV);
    v[12] ^= t as u32;
    v[13] ^= (t >> 32) as u32;
    if last {
        v[14] = !v[14];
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

    for s in &BLAKE2S_SIGMA {
        g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }

    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

pub fn blake2s_256(data: &[u8]) -> [u8; 32] {
    let mut h = BLAKE2S_IV;
    h[0] ^= 0x0101_0000 ^ 32;
    let mut offset = 0usize;
    let mut t = 0u64;
    let mut block = [0u8; 64];

    if data.is_empty() {
        blake2s_compress(&mut h, &block, 0, true);
    } else {
        while data.len() - offset > 64 {
            block.copy_from_slice(&data[offset..offset + 64]);
            t += 64;
            blake2s_compress(&mut h, &block, t, false);
            offset += 64;
        }
        block.fill(0);
        let rem = data.len() - offset;
        block[..rem].copy_from_slice(&data[offset..]);
        t += rem as u64;
        blake2s_compress(&mut h, &block, t, true);
    }

    let mut out = [0u8; 32];
    for i in 0..8 {
        out[i * 4..i * 4 + 4].copy_from_slice(&h[i].to_le_bytes());
    }
    out
}

fn ct_eq_32(a: &[u8; 32], b: &[u8]) -> bool {
    if b.len() != 32 {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// 供單元測試與無實體磁碟環境使用之固定容量 RAM 磁碟實作
pub struct RamBlockDisk<const SECTORS: usize> {
    pub sectors: [[u8; SECTOR_SIZE]; SECTORS],
}

impl<const SECTORS: usize> RamBlockDisk<SECTORS> {
    pub const fn new() -> Self {
        Self {
            sectors: [[0u8; SECTOR_SIZE]; SECTORS],
        }
    }
}

impl<const SECTORS: usize> Default for RamBlockDisk<SECTORS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const SECTORS: usize> LbfsBlockDevice for RamBlockDisk<SECTORS> {
    fn capacity_sectors(&self) -> u64 {
        SECTORS as u64
    }

    fn read_sectors(&mut self, start_lba: u64, dst: &mut [u8]) -> Result<(), LbfsError> {
        if dst.len() % SECTOR_SIZE != 0 {
            return Err(LbfsError::IoError);
        }
        let count = dst.len() / SECTOR_SIZE;
        let end = (start_lba as usize).checked_add(count).ok_or(LbfsError::IoError)?;
        if end > SECTORS {
            return Err(LbfsError::IoError);
        }
        for i in 0..count {
            dst[i * SECTOR_SIZE..(i + 1) * SECTOR_SIZE]
                .copy_from_slice(&self.sectors[(start_lba as usize) + i]);
        }
        Ok(())
    }

    fn write_sectors_and_flush(&mut self, start_lba: u64, src: &[u8]) -> Result<(), LbfsError> {
        if src.len() % SECTOR_SIZE != 0 {
            return Err(LbfsError::IoError);
        }
        let count = src.len() / SECTOR_SIZE;
        let end = (start_lba as usize).checked_add(count).ok_or(LbfsError::IoError)?;
        if end > SECTORS {
            return Err(LbfsError::IoError);
        }
        for i in 0..count {
            self.sectors[(start_lba as usize) + i]
                .copy_from_slice(&src[i * SECTOR_SIZE..(i + 1) * SECTOR_SIZE]);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_blake2s_256_rfc7693_abc_vector() {
        let digest = blake2s_256(b"abc");
        let expected: [u8; 32] = [
            0x50, 0x8c, 0x5e, 0x8c, 0x32, 0x7c, 0x14, 0xe2,
            0xe1, 0xa7, 0x2b, 0xa3, 0x4e, 0xeb, 0x45, 0x2f,
            0x37, 0x45, 0x8b, 0x20, 0x9e, 0xd6, 0x3a, 0x29,
            0x4d, 0x99, 0x9b, 0x4c, 0x86, 0x67, 0x59, 0x82,
        ];
        assert_eq!(digest, expected);
    }

    #[test]
    fn verify_step16a_format_seed_and_cold_reboot_remount() {
        let mut disk = RamBlockDisk::<512>::new();
        // 先在 LBA 16..32 寫入標記，驗證 LBFS 絕對不觸碰系統加密設定區
        disk.sectors[16][0..8].copy_from_slice(b"SYSCFG_A");
        disk.sectors[24][0..8].copy_from_slice(b"SYSCFG_B");

        let mut vol = LbfsVolume::new_unmounted();
        let st = vol.mount_or_format(&mut disk, 1_797_200_000).unwrap();
        assert!(st.mounted);
        assert!(st.generation >= 10);

        // 確認預設目錄與 Manifest 皆存在
        let mut entries = [DirEntry::empty(); 16];
        let n_root = vol.list_dir("/", &mut entries).unwrap();
        assert_eq!(n_root, 4);
        assert_eq!(entries[0].name_str(), "apps");
        assert_eq!(entries[1].name_str(), "home");
        assert_eq!(entries[2].name_str(), "sys");
        assert_eq!(entries[3].name_str(), "tmp");

        let n_apps = vol.list_dir("/apps", &mut entries).unwrap();
        assert_eq!(n_apps, 5);
        assert_eq!(entries[0].name_str(), "files.lba");
        assert_eq!(entries[1].name_str(), "sandbox.lba");
        assert_eq!(entries[2].name_str(), "security.lba");
        assert_eq!(entries[3].name_str(), "settings.lba");
        assert_eq!(entries[4].name_str(), "terminal.lba");

        // 新增目錄與 UTF-8 中文檔名檔案
        vol.mkdir(&mut disk, "/home/專案", 1_797_200_010).unwrap();
        vol.write_file(
            &mut disk,
            "/home/專案/計畫.txt",
            "第一階段：真實磁碟檔案系統！".as_bytes(),
            1_797_200_020,
        )
        .unwrap();

        // 模擬冷重啟：全新 LbfsVolume 從同一磁碟重新掛載
        let mut vol2 = LbfsVolume::new_unmounted();
        let st2 = vol2.mount(&mut disk).unwrap();
        assert_eq!(st2.generation, vol.stats().generation);

        let mut read_buf = [0u8; 256];
        let n = vol2
            .read_file(&mut disk, "/home/專案/../專案/計畫.txt", &mut read_buf)
            .unwrap();
        assert_eq!(
            core::str::from_utf8(&read_buf[..n]).unwrap(),
            "第一階段：真實磁碟檔案系統！"
        );

        // 確認 LBA 16..32 系統加密設定區完好無損
        assert_eq!(&disk.sectors[16][0..8], b"SYSCFG_A");
        assert_eq!(&disk.sectors[24][0..8], b"SYSCFG_B");
    }

    #[test]
    fn verify_step16a_cow_overwrite_and_power_loss_rollback() {
        let mut disk = RamBlockDisk::<512>::new();
        let mut vol = LbfsVolume::new_unmounted();
        vol.mount_or_format(&mut disk, 1_797_200_000).unwrap();

        vol.write_file(&mut disk, "/home/doc.txt", b"VERSION_1_SAFE", 100)
            .unwrap();
        let blk_v1 = vol.file_block_start("/home/doc.txt").unwrap();
        let gen_v1 = vol.stats().generation;

        // CoW 覆寫：新資料必落在不同資料區塊，不破壞舊區塊
        vol.write_file(&mut disk, "/home/doc.txt", b"VERSION_2_NEW", 200)
            .unwrap();
        let blk_v2 = vol.file_block_start("/home/doc.txt").unwrap();
        assert_ne!(blk_v1, blk_v2);
        assert_eq!(vol.stats().generation, gen_v1 + 1);

        // 模擬 v2 提交時 Superblock 半途損毀（破壞目前最新 Slot）
        let latest_slot_lba = if vol.stats().active_slot == 0 {
            LBFS_META_SLOT_A_LBA
        } else {
            LBFS_META_SLOT_B_LBA
        };
        disk.sectors[latest_slot_lba as usize][100] ^= 0xFF;

        // 重開機掛載：自動回滾到完好無損的 v1 世代與內容！
        let mut recovered = LbfsVolume::new_unmounted();
        let st = recovered.mount(&mut disk).unwrap();
        assert_eq!(st.generation, gen_v1);

        let mut buf = [0u8; 64];
        let n = recovered.read_file(&mut disk, "/home/doc.txt", &mut buf).unwrap();
        assert_eq!(&buf[..n], b"VERSION_1_SAFE");
    }

    #[test]
    fn verify_step16a_remove_and_block_reclamation() {
        let mut disk = RamBlockDisk::<256>::new(); // 16 個 4 KiB 資料區塊
        let mut vol = LbfsVolume::new_unmounted();
        vol.mount_or_format(&mut disk, 1).unwrap();

        vol.mkdir(&mut disk, "/tmp/work", 2).unwrap();
        vol.write_file(&mut disk, "/tmp/work/a.bin", &[0x5Au8; 6000], 3)
            .unwrap();
        // 非空目錄不可直接刪除
        assert_eq!(vol.remove(&mut disk, "/tmp/work"), Err(LbfsError::DirectoryNotEmpty));

        let used_before = vol.stats().used_blocks;
        // 反覆建立、覆寫、刪除 20 輪，驗證資料區塊 100% 回收絕不洩漏
        for i in 0..20u64 {
            vol.write_file(&mut disk, "/tmp/work/a.bin", &[i as u8; 5000], 10 + i)
                .unwrap();
        }
        vol.remove(&mut disk, "/tmp/work/a.bin").unwrap();
        vol.remove(&mut disk, "/tmp/work").unwrap();
        assert!(vol.stats().used_blocks < used_before);
    }

    #[test]
    fn verify_normalize_path_dot_and_dotdot() {
        let mut buf = [0u8; 64];
        let n = normalize_path("/home/docs", "../../apps/./files.lba", &mut buf).unwrap();
        assert_eq!(core::str::from_utf8(&buf[..n]).unwrap(), "/apps/files.lba");

        let n2 = normalize_path("/home", "../../../../../sys", &mut buf).unwrap();
        assert_eq!(core::str::from_utf8(&buf[..n2]).unwrap(), "/sys");

        let n3 = normalize_path("/home", "..", &mut buf).unwrap();
        assert_eq!(core::str::from_utf8(&buf[..n3]).unwrap(), "/");
    }


    extern crate std;

    struct V2TestRamDisk {
        sectors: std::vec::Vec<[u8; SECTOR_SIZE]>,
    }

    impl V2TestRamDisk {
        fn new(sector_count: usize) -> Self {
            Self {
                sectors: std::vec![[0u8; SECTOR_SIZE]; sector_count],
            }
        }
    }

    impl LbfsBlockDevice for V2TestRamDisk {
        fn capacity_sectors(&self) -> u64 {
            self.sectors.len() as u64
        }

        fn read_sectors(&mut self, start_lba: u64, dst: &mut [u8]) -> Result<(), LbfsError> {
            if dst.len() % SECTOR_SIZE != 0 {
                return Err(LbfsError::IoError);
            }
            let n = dst.len() / SECTOR_SIZE;
            let start = start_lba as usize;
            if start + n > self.sectors.len() {
                return Err(LbfsError::IoError);
            }
            for i in 0..n {
                dst[i * SECTOR_SIZE..(i + 1) * SECTOR_SIZE]
                    .copy_from_slice(&self.sectors[start + i]);
            }
            Ok(())
        }

        fn write_sectors_and_flush(&mut self, start_lba: u64, src: &[u8]) -> Result<(), LbfsError> {
            if src.len() % SECTOR_SIZE != 0 {
                return Err(LbfsError::IoError);
            }
            let n = src.len() / SECTOR_SIZE;
            let start = start_lba as usize;
            if start + n > self.sectors.len() {
                return Err(LbfsError::IoError);
            }
            for i in 0..n {
                self.sectors[start + i]
                    .copy_from_slice(&src[i * SECTOR_SIZE..(i + 1) * SECTOR_SIZE]);
            }
            Ok(())
        }
    }

    #[test]
    fn verify_step16a_v2_large_indirect_file_fragmented_cow_and_reclaim() {
        extern crate std;
        let mut dev = V2TestRamDisk::new(8192); // 4 MiB RAM disk
        let mut vol = LbfsVolume::new_unmounted();
        let st0 = vol.mount_or_format(&mut dev, 1_797_300_000).expect("format v2");
        assert_eq!(st0.max_inodes, MAX_INODES as u16);

        // 製造磁碟碎裂：寫入 6 個小檔再刪除偶數檔，迫使大檔跨離散區塊配置
        for i in 0..6u8 {
            let p = std::format!("/tmp/frag{}.bin", i);
            vol.write_file(&mut dev, &p, &[0xA0 + i; 4096], 1_797_300_001).unwrap();
        }
        for i in (0..6u8).step_by(2) {
            let p = std::format!("/tmp/frag{}.bin", i);
            vol.remove(&mut dev, &p).unwrap();
        }
        let baseline_used = vol.stats().used_blocks;

        // 寫入 300 KiB 大檔（75 個資料區塊 + 1 個間接區塊 = 76 區塊）
        let mut big_a = std::vec![0u8; 300 * 1024];
        for (idx, b) in big_a.iter_mut().enumerate() {
            *b = ((idx * 31 + 17) & 0xFF) as u8;
        }
        vol.write_file(&mut dev, "/apps/large-app.elf", &big_a, 1_797_300_010)
            .expect("write 300 KiB indirect file");
        assert!(vol.is_file_indirect("/apps/large-app.elf").unwrap());
        assert_eq!(vol.stats().used_blocks, baseline_used + 76);

        // 冷重啟重新掛載並驗證完整讀取與分段串流讀取
        let mut vol2 = LbfsVolume::new_unmounted();
        vol2.mount(&mut dev).expect("cold remount v2");
        let mut rd_full = std::vec![0u8; big_a.len()];
        assert_eq!(vol2.read_file(&mut dev, "/apps/large-app.elf", &mut rd_full).unwrap(), big_a.len());
        assert_eq!(rd_full, big_a);

        let mut slice_buf = [0u8; 5000];
        let off = 123_456usize;
        assert_eq!(
            vol2.read_file_range(&mut dev, "/apps/large-app.elf", off, &mut slice_buf).unwrap(),
            slice_buf.len()
        );
        assert_eq!(&slice_buf[..], &big_a[off..off + slice_buf.len()]);

        // CoW 覆寫為 320 KiB（80 + 1 = 81 區塊），確認舊 76 區塊全數回收
        let old_ind = vol2.file_block_start("/apps/large-app.elf").unwrap();
        let big_b = std::vec![0x5Cu8; 320 * 1024];
        vol2.write_file(&mut dev, "/apps/large-app.elf", &big_b, 1_797_300_020)
            .expect("cow overwrite 320 KiB");
        assert_ne!(vol2.file_block_start("/apps/large-app.elf").unwrap(), old_ind);
        assert_eq!(vol2.stats().used_blocks, baseline_used + 81);

        // 刪除大檔後驗證 100% 資料與間接區塊回收，無任何洩漏
        vol2.remove(&mut dev, "/apps/large-app.elf").expect("remove large file");
        assert_eq!(vol2.stats().used_blocks, baseline_used);
    }

    #[test]
    fn verify_step16a_v1_to_v2_seamless_upgrade() {
        extern crate std;
        let mut dev = V2TestRamDisk::new(2048);
        // 手動建構一個標準 LBFS v1（ver=1, max_inodes=64, 128B bitmap）的 Slot A 磁碟映像
        let mut root = LbfsInode::free();
        root.id = ROOT_INODE_ID;
        root.parent_id = ROOT_INODE_ID;
        root.kind = NodeKind::Dir;
        root.flags = INODE_FLAG_SYSTEM;
        root.name_len = 1;
        root.name[0] = b'/';

        let mut hello = LbfsInode::free();
        hello.id = 2;
        hello.parent_id = ROOT_INODE_ID;
        hello.kind = NodeKind::File;
        hello.block_start = 0;
        hello.block_count = 1;
        hello.size_bytes = 11;
        hello.name_len = 9;
        hello.name[..9].copy_from_slice(b"legacy.tx");

        let mut blk0 = [0u8; BLOCK_SIZE];
        blk0[..11].copy_from_slice(b"HELLO-V1-FS");
        dev.write_sectors_and_flush(LBFS_DATA_START_LBA, &blk0).unwrap();

        let mut it_v1 = [0u8; INODE_TABLE_BYTES_V1];
        let mut e0 = [0u8; INODE_WIRE_BYTES];
        let mut e1 = [0u8; INODE_WIRE_BYTES];
        root.encode(&mut e0);
        hello.encode(&mut e1);
        it_v1[0..64].copy_from_slice(&e0);
        it_v1[64..128].copy_from_slice(&e1);
        let it_hash = blake2s_256(&it_v1);

        let mut sb_v1 = [0u8; SECTOR_SIZE];
        sb_v1[0..8].copy_from_slice(&LBFS_MAGIC);
        sb_v1[8..12].copy_from_slice(&LBFS_VERSION_V1.to_le_bytes());
        sb_v1[12..20].copy_from_slice(&1u64.to_le_bytes());
        sb_v1[20..28].copy_from_slice(&LBFS_DATA_START_LBA.to_le_bytes());
        sb_v1[28..32].copy_from_slice(&200u32.to_le_bytes());
        sb_v1[32..34].copy_from_slice(&(MAX_INODES_V1 as u16).to_le_bytes());
        sb_v1[64] = 0b0000_0001; // block 0 used
        sb_v1[448..480].copy_from_slice(&it_hash);
        let sb_hash = blake2s_256(&sb_v1[..480]);
        sb_v1[480..512].copy_from_slice(&sb_hash);

        dev.write_sectors_and_flush(LBFS_META_SLOT_A_LBA + 1, &it_v1).unwrap();
        dev.write_sectors_and_flush(LBFS_META_SLOT_A_LBA, &sb_v1).unwrap();

        // 以 LBFS v2 掛載既有 v1 磁碟，驗證舊檔完好且寫入大檔後無痛升級為 v2
        let mut vol = LbfsVolume::new_unmounted();
        let st = vol.mount(&mut dev).expect("mount legacy v1 disk");
        assert_eq!(st.generation, 1);
        let mut out = [0u8; 32];
        let n = vol.read_file(&mut dev, "/legacy.tx", &mut out).unwrap();
        assert_eq!(&out[..n], b"HELLO-V1-FS");

        let big = std::vec![0x7Au8; 64 * 1024];
        vol.write_file(&mut dev, "/upgraded.bin", &big, 1_797_300_099)
            .expect("upgrade to v2 with 64 KiB file");
        let mut vol2 = LbfsVolume::new_unmounted();
        let st2 = vol2.mount(&mut dev).expect("remount upgraded v2");
        assert_eq!(st2.generation, 2);
        assert_eq!(st2.max_inodes, MAX_INODES as u16);
        let mut out_big = std::vec![0u8; big.len()];
        assert_eq!(vol2.read_file(&mut dev, "/upgraded.bin", &mut out_big).unwrap(), big.len());
        assert_eq!(out_big, big);
    }

    #[test]
    fn verify_step26c2a_blake3_vectors_and_cow_system_snapshot_rollback() {
        // 1) 驗證標準 BLAKE3-256 官方測試向量（空字串、abc 與 >1024B 串流分塊等價性）
        let h_empty = manifest::blake3_hash(b"");
        assert_eq!(
            h_empty,
            [
                0xaf, 0x13, 0x49, 0xb9, 0xf5, 0xf9, 0xa1, 0xa6, 0xa0, 0x40, 0x4d, 0xea, 0x36, 0xdc,
                0xc9, 0x49, 0x9b, 0xcb, 0x25, 0xc9, 0xad, 0xc1, 0x12, 0xb7, 0xcc, 0x9a, 0x93, 0xca,
                0xe4, 0x1f, 0x32, 0x62,
            ]
        );
        let h_abc = manifest::blake3_hash(b"abc");
        assert_eq!(
            h_abc,
            [
                0x64, 0x37, 0xb3, 0xac, 0x38, 0x46, 0x51, 0x33, 0xff, 0xb6, 0x3b, 0x75, 0x27, 0x3a,
                0x8d, 0xb5, 0x48, 0xc5, 0x58, 0x46, 0x5d, 0x79, 0xdb, 0x03, 0xfd, 0x35, 0x9c, 0x6c,
                0xd5, 0xbd, 0x9d, 0x85,
            ]
        );
        let mut seq2500 = [0u8; 2500];
        for (i, b) in seq2500.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        let h_full = manifest::blake3_hash(&seq2500);
        let mut h_stream = manifest::Blake3Hasher::new();
        for chunk in seq2500.chunks(37) {
            h_stream.update(chunk);
        }
        assert_eq!(h_stream.finalize(), h_full);
        seq2500[1700] ^= 0x01;
        assert_ne!(manifest::blake3_hash(&seq2500), h_full);

        // 2) 初始化磁碟、寫入大型間接系統檔（20 KiB）與個人檔案，拍下 CoW 系統快照＋BLAKE3 清單
        let mut disk = V2TestRamDisk::new(2048); // 1 MiB RAM 磁碟
        let mut vol = LbfsVolume::new_unmounted();
        vol.format_and_seed_default_tree(&mut disk, 1_797_200_000).unwrap();
        vol.mkdir(&mut disk, "/apps/pkgs", 1_797_200_001).unwrap();
        vol.mkdir(&mut disk, "/Users", 1_797_200_001).unwrap();
        vol.mkdir(&mut disk, "/Users/kenny", 1_797_200_001).unwrap();

        let mut pkg_payload = [0u8; 20_480]; // 5 blocks -> 觸發單間接區塊
        for (i, b) in pkg_payload.iter_mut().enumerate() {
            *b = ((i * 7 + 13) & 0xFF) as u8;
        }
        vol.write_file_with_flags(
            &mut disk,
            "/apps/pkgs/core-tool.lbp",
            &pkg_payload,
            INODE_FLAG_PACKAGE,
            1_797_200_002,
        )
        .unwrap();
        vol.write_file(&mut disk, "/Users/kenny/doc.txt", b"original user doc", 1_797_200_003)
            .unwrap();

        let snap_info = vol.take_system_cow_snapshot(&mut disk, 1_797_200_010).unwrap();
        assert!(snap_info.sys_file_count >= 2);
        assert!(snap_info.pinned_blocks >= 6);

        let mut mf = manifest::SystemIntegrityManifest::empty();
        let mf_cnt = manifest::build_and_save_system_manifest(&vol, &mut disk, 1_797_200_011, &mut mf).unwrap();
        assert_eq!(mf_cnt, snap_info.sys_file_count as usize);

        let orig_pkg_blk = vol.file_block_start("/apps/pkgs/core-tool.lbp").unwrap();
        assert!(vol.is_block_pinned(orig_pkg_blk as usize));

        // 3) 模擬系統損毀：竄改 /sys/os-release、刪除大型系統檔、新增垃圾系統檔，同時寫入與更新 /Users 檔案
        vol.write_file_with_flags(&mut disk, "/sys/os-release", b"CORRUPTED_SYS", INODE_FLAG_SYSTEM, 1_797_200_020)
            .unwrap();
        vol.remove(&mut disk, "/apps/pkgs/core-tool.lbp").unwrap();
        // 即使系統檔已刪除，其快照塊仍受 pinned_bitmap 保護，新寫入之用戶檔絕不覆寫該區塊
        vol.write_file(&mut disk, "/Users/kenny/new_work.txt", b"created after snapshot", 1_797_200_021)
            .unwrap();
        let user_blk = vol.file_block_start("/Users/kenny/new_work.txt").unwrap();
        assert_ne!(user_blk, orig_pkg_blk);
        vol.write_file(&mut disk, "/Users/kenny/doc.txt", b"updated user doc v2", 1_797_200_022)
            .unwrap();
        vol.write_file_with_flags(&mut disk, "/sys/bad-update.bin", b"junk", INODE_FLAG_SYSTEM, 1_797_200_023)
            .unwrap();

        // 4) 透過磁碟載入之 BLAKE3 清單掃描：應精準抓出 2 個受損系統檔
        let mut loaded_mf = manifest::SystemIntegrityManifest::empty();
        assert!(manifest::load_system_manifest(&mut disk, &mut loaded_mf).unwrap());
        let mut scan = manifest::SystemIntegrityScanReport::empty();
        manifest::verify_volume_against_manifest(&vol, &mut disk, &loaded_mf, &mut scan).unwrap();
        assert!(!scan.is_all_healthy());
        assert_eq!(scan.damaged_count, 2);

        // 5) 執行 0.5 秒 CoW 系統回滾：系統檔完全復原，/Users 所有新舊檔案 100% 保留
        let rb = vol.rollback_system_cow_snapshot(&mut disk).unwrap();
        assert_eq!(rb.restored_generation, snap_info.generation);
        assert!(rb.preserved_user_inodes >= 4);
        assert!(vol.stat("/sys/bad-update.bin").is_err());

        let mut scan2 = manifest::SystemIntegrityScanReport::empty();
        manifest::verify_volume_against_manifest(&vol, &mut disk, &loaded_mf, &mut scan2).unwrap();
        assert!(scan2.is_all_healthy(), "all system files must pass BLAKE3 after CoW rollback");

        let mut read_pkg = [0u8; 20_480];
        assert_eq!(vol.read_file(&mut disk, "/apps/pkgs/core-tool.lbp", &mut read_pkg).unwrap(), 20_480);
        assert_eq!(&read_pkg[..], &pkg_payload[..]);

        let mut ubuf = [0u8; 64];
        let n1 = vol.read_file(&mut disk, "/Users/kenny/doc.txt", &mut ubuf).unwrap();
        assert_eq!(&ubuf[..n1], b"updated user doc v2");
        let n2 = vol.read_file(&mut disk, "/Users/kenny/new_work.txt", &mut ubuf).unwrap();
        assert_eq!(&ubuf[..n2], b"created after snapshot");

        // 6) 冷重掛載驗證持久性與 pinned_bitmap 自動恢復
        let mut cold = LbfsVolume::new_unmounted();
        cold.mount(&mut disk).unwrap();
        assert!(cold.is_block_pinned(orig_pkg_blk as usize));
        let mut scan3 = manifest::SystemIntegrityScanReport::empty();
        manifest::verify_volume_against_manifest(&cold, &mut disk, &loaded_mf, &mut scan3).unwrap();
        assert!(scan3.is_all_healthy());
    }
}
