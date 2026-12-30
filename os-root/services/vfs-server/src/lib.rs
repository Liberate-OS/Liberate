#![no_std]
#![forbid(unsafe_code)]

//! Liberate Filesystem v3 (LBFS v3 — Hybrid Inline + CoW Block-Indexed Metadata)
//!
//! 特性：
//! - 100% 零 `unsafe`、`no_std` + `alloc`，跨全 7 大 CPU 架構通用。
//! - 磁碟幾何嚴格避開 LBA 0..63（保留開機與 `disk_persist.rs` 系統加密設定 A/B 槽）與 LBA 112..127（BLAKE3 系統完整性清單）。
//! - A/B 雙超級區塊（LBA 64 與 LBA 80）搭配 RFC 7693 BLAKE2s-256 校驗與單調世代號；
//!   支援 255 位元組 UTF-8 檔名（`NAME_MAX`）、4,096 Inode、`u32` 區塊定址（最高 1 GiB 分區）、
//!   直接／單間接／雙重間接大檔（最高 64 MiB）與分塊 CoW 串流寫入（`write_file_range_with_flags`）。
//! - 小磁碟（<=10 MiB）與少檔量自動內聯於原槽位（零資料塊開銷）；大磁碟與數千檔案自動無縫溢出至資料區 CoW 索引塊，
//!   並 100% 向下相容舊版 LBFS v1/v2 磁碟映像（掛載即讀，下次寫入原子升級至 v3）。
//! - 磁碟 Inode 預留 POSIX `mode`/`uid`/`gid`/`u64 size` 欄位以無縫對接階段 27B Linux 人格層。

extern crate alloc;

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

pub mod manifest;
pub mod pkg;
pub mod removable;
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
    LbpPackageView, LBP_ARCH_AARCH64, LBP_ARCH_ANY, LBP_ARCH_ARM32, LBP_ARCH_HEXAGON,
    LBP_ARCH_LOONGARCH64, LBP_ARCH_MIPS32, LBP_ARCH_MIPS64, LBP_ARCH_PPC32, LBP_ARCH_PPC64,
    LBP_ARCH_RISCV32, LBP_ARCH_RISCV64, LBP_ARCH_S390X, LBP_ARCH_SPARC32, LBP_ARCH_SPARC64,
    LBP_ARCH_X86_32, LBP_ARCH_X86_64, LBP_HEADER_BYTES, LBP_MAGIC, LBP_MAX_BIN_NAME_BYTES,
    LBP_TRAILER_BYTES, LBP_VERSION,
};

pub const SECTOR_SIZE: usize = 512;
pub const BLOCK_SECTORS: usize = 8;
pub const BLOCK_SIZE: usize = SECTOR_SIZE * BLOCK_SECTORS; // 4,096 bytes

/// LBFS 分區幾何常數（避開 LBA 16..32 加密設定槽與 LBA 112..127 完整性清單）
pub const LBFS_META_SLOT_A_LBA: u64 = 64;
pub const LBFS_META_SLOT_B_LBA: u64 = 80;
pub const LBFS_SYS_SNAP_LBA: u64 = 96;
pub const LBFS_SYS_SNAP_SECTORS: u64 = 15;
pub const LBFS_DATA_START_LBA: u64 = 128; // 4 KiB CoW 資料區塊起點

pub const LBFS_MAGIC: [u8; 8] = *b"LBFSv001";
pub const LBFS_INODE_STREAM_MAGIC: [u8; 4] = *b"LBI3";
pub const LBFS_VERSION_V1: u32 = 1;
pub const LBFS_VERSION_V2: u32 = 2;
pub const LBFS_VERSION: u32 = 3;

pub const MAX_INODES_V1: usize = 64;
pub const MAX_INODES_V2: usize = 112;
pub const MAX_INODES: usize = 4096;

pub const MAX_NAME_BYTES_V2: usize = 39;
pub const MAX_NAME_BYTES: usize = 255;

pub const MAX_DATA_BLOCKS_V1: usize = 1024;
pub const MAX_DATA_BLOCKS_V2: usize = 3072;
pub const MAX_DATA_BLOCKS: usize = 262_144; // 262,144 × 4 KiB = 1 GiB

pub const MAX_BITMAP_BYTES_V1: usize = 128;
pub const MAX_BITMAP_BYTES_V2: usize = 384;
pub const INLINE_BITMAP_BYTES: usize = 320; // 內聯於 512B Superblock，<= 2,560 塊 (10 MiB) 零資料塊開銷
pub const INLINE_INODE_TABLE_BYTES: usize = 14 * SECTOR_SIZE; // 7 KiB 內聯槽（LBA base+1..base+14）

pub const INODE_WIRE_BYTES: usize = 64; // 舊版 v1/v2 固定 64B 線路格式
pub const INODE_TABLE_BYTES_V1: usize = MAX_INODES_V1 * INODE_WIRE_BYTES;
pub const INODE_TABLE_BYTES_V2: usize = MAX_INODES_V2 * INODE_WIRE_BYTES;
pub const INODE_TABLE_BYTES: usize = INODE_TABLE_BYTES_V2;

pub const MAX_DIRECT_CONTIGUOUS_BLOCKS: usize = 4; // <= 16 KiB 優先直接連續區塊
pub const PTRS_PER_INDIRECT_BLOCK: usize = BLOCK_SIZE / 4; // 1,024 個 u32 區塊指針
pub const MAX_SINGLE_INDIRECT_BLOCKS: usize = PTRS_PER_INDIRECT_BLOCK; // 4 MiB
pub const MAX_BLOCKS_PER_FILE: usize = 16_384; // 64 MiB（超過 1,024 塊自動啟用雙重間接區塊）
pub const MAX_FILE_BYTES: usize = MAX_BLOCKS_PER_FILE * BLOCK_SIZE;

pub const ROOT_INODE_ID: u16 = 1;
pub const INVALID_BLOCK_V2: u16 = u16::MAX;
pub const INVALID_BLOCK: u32 = u32::MAX;

pub const INODE_FLAG_SYSTEM: u8 = 1 << 0;
pub const INODE_FLAG_APP_MANIFEST: u8 = 1 << 1;
pub const INODE_FLAG_PACKAGE: u8 = 1 << 2;
pub const INODE_FLAG_INDIRECT: u8 = 1 << 4;
pub const INODE_FLAG_DOUBLE_INDIRECT: u8 = 1 << 5;

const DEFAULT_DIR_MODE: u16 = 0o755;
const DEFAULT_FILE_MODE: u16 = 0o644;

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

/// 統一底層 512-byte 區塊裝置抽象（同時支援 VirtIO-Blk 實體磁碟與單元測試 RAM 磁碟）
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
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Free),
            1 => Some(Self::Dir),
            2 => Some(Self::File),
            _ => None,
        }
    }
}

/// LBFS v3 記憶體內稀疏 Inode（含 255B UTF-8 檔名、u32 區塊定址與 POSIX statx 預留欄位）
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LbfsInode {
    pub id: u16,
    pub parent_id: u16,
    pub kind: NodeKind,
    pub flags: u8,
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub block_start: u32,
    pub block_count: u32,
    pub size_bytes: u64,
    pub mtime_secs: u64,
    pub name: String,
}

impl LbfsInode {
    pub const fn free() -> Self {
        Self {
            id: 0,
            parent_id: 0,
            kind: NodeKind::Free,
            flags: 0,
            mode: 0,
            uid: 0,
            gid: 0,
            block_start: INVALID_BLOCK,
            block_count: 0,
            size_bytes: 0,
            mtime_secs: 0,
            name: String::new(),
        }
    }

    #[inline]
    pub fn name_str(&self) -> &str {
        &self.name
    }

    /// 供舊版 v1/v2 相容單元測試使用之 64B 線路編碼
    #[cfg(test)]
    fn encode_legacy_v2(&self, out: &mut [u8; INODE_WIRE_BYTES]) {
        out.fill(0);
        out[0..2].copy_from_slice(&self.id.to_le_bytes());
        out[2..4].copy_from_slice(&self.parent_id.to_le_bytes());
        out[4] = self.kind as u8;
        out[5] = self.flags & !INODE_FLAG_DOUBLE_INDIRECT;
        let bs = if self.block_start == INVALID_BLOCK {
            INVALID_BLOCK_V2
        } else {
            self.block_start as u16
        };
        out[6..8].copy_from_slice(&bs.to_le_bytes());
        out[8..10].copy_from_slice(&(self.block_count as u16).to_le_bytes());
        out[10..14].copy_from_slice(&(self.size_bytes as u32).to_le_bytes());
        out[14..22].copy_from_slice(&self.mtime_secs.to_le_bytes());
        let nb = self.name.as_bytes();
        let nlen = nb.len().min(MAX_NAME_BYTES_V2);
        out[22] = nlen as u8;
        out[23..23 + nlen].copy_from_slice(&nb[..nlen]);
    }

    fn decode_legacy_v2(raw: &[u8; INODE_WIRE_BYTES]) -> Result<Self, LbfsError> {
        let kind = NodeKind::from_u8(raw[4]).ok_or(LbfsError::CorruptMetadata)?;
        let name_len = raw[22] as usize;
        if name_len > MAX_NAME_BYTES_V2 {
            return Err(LbfsError::CorruptMetadata);
        }
        let name_str = if kind == NodeKind::Free {
            String::new()
        } else {
            let s = core::str::from_utf8(&raw[23..23 + name_len])
                .map_err(|_| LbfsError::CorruptMetadata)?;
            String::from(s)
        };
        let raw_bs = u16::from_le_bytes([raw[6], raw[7]]);
        let block_start = if raw_bs == INVALID_BLOCK_V2 {
            INVALID_BLOCK
        } else {
            raw_bs as u32
        };
        Ok(Self {
            id: u16::from_le_bytes([raw[0], raw[1]]),
            parent_id: u16::from_le_bytes([raw[2], raw[3]]),
            kind,
            flags: raw[5],
            mode: if kind == NodeKind::Dir {
                DEFAULT_DIR_MODE
            } else {
                DEFAULT_FILE_MODE
            },
            uid: 0,
            gid: 0,
            block_start,
            block_count: u16::from_le_bytes([raw[8], raw[9]]) as u32,
            size_bytes: u32::from_le_bytes([raw[10], raw[11], raw[12], raw[13]]) as u64,
            mtime_secs: u64::from_le_bytes([
                raw[14], raw[15], raw[16], raw[17], raw[18], raw[19], raw[20], raw[21],
            ]),
            name: name_str,
        })
    }

    fn encode_v3_record(&self, out: &mut Vec<u8>) {
        let nb = self.name.as_bytes();
        let nlen = nb.len().min(MAX_NAME_BYTES);
        out.extend_from_slice(&self.id.to_le_bytes());
        out.extend_from_slice(&self.parent_id.to_le_bytes());
        out.push(self.kind as u8);
        out.push(self.flags);
        out.extend_from_slice(&self.mode.to_le_bytes());
        out.extend_from_slice(&self.uid.to_le_bytes());
        out.extend_from_slice(&self.gid.to_le_bytes());
        out.extend_from_slice(&self.block_start.to_le_bytes());
        out.extend_from_slice(&self.block_count.to_le_bytes());
        out.extend_from_slice(&self.size_bytes.to_le_bytes());
        out.extend_from_slice(&self.mtime_secs.to_le_bytes());
        out.push(nlen as u8);
        out.push(0u8);
        out.extend_from_slice(&nb[..nlen]);
    }

    fn decode_v3_record(raw: &[u8]) -> Result<(Self, usize), LbfsError> {
        if raw.len() < 42 {
            return Err(LbfsError::CorruptMetadata);
        }
        let id = u16::from_le_bytes([raw[0], raw[1]]);
        let parent_id = u16::from_le_bytes([raw[2], raw[3]]);
        let kind = NodeKind::from_u8(raw[4]).ok_or(LbfsError::CorruptMetadata)?;
        if kind == NodeKind::Free || id == 0 || (id as usize) > MAX_INODES {
            return Err(LbfsError::CorruptMetadata);
        }
        let flags = raw[5];
        let mode = u16::from_le_bytes([raw[6], raw[7]]);
        let uid = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
        let gid = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
        let block_start = u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]);
        let block_count = u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]);
        let size_bytes = u64::from_le_bytes([
            raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
        ]);
        let mtime_secs = u64::from_le_bytes([
            raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
        ]);
        let nlen = raw[40] as usize;
        if nlen == 0 || nlen > MAX_NAME_BYTES || 42 + nlen > raw.len() {
            return Err(LbfsError::CorruptMetadata);
        }
        let name_s = core::str::from_utf8(&raw[42..42 + nlen])
            .map_err(|_| LbfsError::CorruptMetadata)?;
        Ok((
            Self {
                id,
                parent_id,
                kind,
                flags,
                mode,
                uid,
                gid,
                block_start,
                block_count,
                size_bytes,
                mtime_secs,
                name: String::from(name_s),
            },
            42 + nlen,
        ))
    }
}

/// 供目錄列舉與 UI 渲染使用的項目摘要（支援完整 255 B UTF-8 檔名）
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
        let mut name = [0u8; MAX_NAME_BYTES];
        let nb = node.name.as_bytes();
        let n = nb.len().min(MAX_NAME_BYTES);
        name[..n].copy_from_slice(&nb[..n]);
        Self {
            id: node.id,
            parent_id: node.parent_id,
            kind: node.kind,
            flags: node.flags,
            size_bytes: node.size_bytes.min(u32::MAX as u64) as u32,
            mtime_secs: node.mtime_secs,
            name_len: n as u8,
            name,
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
    version: u32,
    generation: u64,
    data_start_lba: u64,
    total_data_blocks: u32,
    inode_count: u16,
    snap_timestamp_secs: u64,
    snap_sys_files: u16,
    snap_pinned_blocks: u32,
    inode_stream_bytes: u32,
    inode_index_blk: u32,
    bitmap_bytes: u32,
    bitmap_index_blk: u32,
    bitmap_hash: [u8; 32],
    inline_bitmap: [u8; MAX_BITMAP_BYTES_V2], // v1/v2 用前 128/384B；v3 用前 320B
    inode_table_hash: [u8; 32],
}

impl Superblock {
    const fn empty() -> Self {
        Self {
            version: LBFS_VERSION,
            generation: 0,
            data_start_lba: LBFS_DATA_START_LBA,
            total_data_blocks: 0,
            inode_count: MAX_INODES as u16,
            snap_timestamp_secs: 0,
            snap_sys_files: 0,
            snap_pinned_blocks: 0,
            inode_stream_bytes: 0,
            inode_index_blk: INVALID_BLOCK,
            bitmap_bytes: 0,
            bitmap_index_blk: INVALID_BLOCK,
            bitmap_hash: [0u8; 32],
            inline_bitmap: [0u8; MAX_BITMAP_BYTES_V2],
            inode_table_hash: [0u8; 32],
        }
    }

    fn encode_v3(&self) -> [u8; SECTOR_SIZE] {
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
        buf[48..52].copy_from_slice(&self.inode_stream_bytes.to_le_bytes());
        buf[52..56].copy_from_slice(&self.inode_index_blk.to_le_bytes());
        buf[56..60].copy_from_slice(&self.bitmap_bytes.to_le_bytes());
        buf[60..64].copy_from_slice(&self.bitmap_index_blk.to_le_bytes());
        buf[64..96].copy_from_slice(&self.bitmap_hash);
        buf[96..96 + INLINE_BITMAP_BYTES].copy_from_slice(&self.inline_bitmap[..INLINE_BITMAP_BYTES]);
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
        if ver != LBFS_VERSION_V1 && ver != LBFS_VERSION_V2 && ver != LBFS_VERSION {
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

        let valid_inodes = match ver {
            LBFS_VERSION_V1 => max_inodes as usize == MAX_INODES_V1,
            LBFS_VERSION_V2 => max_inodes as usize == MAX_INODES_V2,
            LBFS_VERSION => max_inodes >= 64 && (max_inodes as usize) <= MAX_INODES,
            _ => false,
        };
        if generation == 0
            || data_start_lba < LBFS_DATA_START_LBA
            || total_data_blocks == 0
            || (total_data_blocks as usize) > MAX_DATA_BLOCKS
            || !valid_inodes
        {
            return Err(LbfsError::CorruptMetadata);
        }

        let mut inode_table_hash = [0u8; 32];
        inode_table_hash.copy_from_slice(&raw[448..480]);
        let mut inline_bitmap = [0u8; MAX_BITMAP_BYTES_V2];
        let mut bitmap_hash = [0u8; 32];

        if ver == LBFS_VERSION {
            let inode_stream_bytes = u32::from_le_bytes([raw[48], raw[49], raw[50], raw[51]]);
            let inode_index_blk = u32::from_le_bytes([raw[52], raw[53], raw[54], raw[55]]);
            let bitmap_bytes = u32::from_le_bytes([raw[56], raw[57], raw[58], raw[59]]);
            let bitmap_index_blk = u32::from_le_bytes([raw[60], raw[61], raw[62], raw[63]]);
            bitmap_hash.copy_from_slice(&raw[64..96]);
            inline_bitmap[..INLINE_BITMAP_BYTES]
                .copy_from_slice(&raw[96..96 + INLINE_BITMAP_BYTES]);
            Ok(Self {
                version: ver,
                generation,
                data_start_lba,
                total_data_blocks,
                inode_count: max_inodes,
                snap_timestamp_secs,
                snap_sys_files,
                snap_pinned_blocks,
                inode_stream_bytes,
                inode_index_blk,
                bitmap_bytes,
                bitmap_index_blk,
                bitmap_hash,
                inline_bitmap,
                inode_table_hash,
            })
        } else {
            let bm_len = if ver == LBFS_VERSION_V1 {
                MAX_BITMAP_BYTES_V1
            } else {
                MAX_BITMAP_BYTES_V2
            };
            inline_bitmap[..bm_len].copy_from_slice(&raw[64..64 + bm_len]);
            Ok(Self {
                version: ver,
                generation,
                data_start_lba,
                total_data_blocks,
                inode_count: max_inodes,
                snap_timestamp_secs,
                snap_sys_files,
                snap_pinned_blocks,
                inode_stream_bytes: (max_inodes as u32) * (INODE_WIRE_BYTES as u32),
                inode_index_blk: INVALID_BLOCK,
                bitmap_bytes: bm_len as u32,
                bitmap_index_blk: INVALID_BLOCK,
                bitmap_hash,
                inline_bitmap,
                inode_table_hash,
            })
        }
    }
}

/// Liberate 持久化檔案系統 v3 掛載實例（未掛載時零堆配置；掛載後按實際檔案與磁碟容量動態伸縮）
pub struct LbfsVolume {
    mounted: bool,
    active_slot: u8, // 0 = Slot A (LBA 64), 1 = Slot B (LBA 80)
    sb: Superblock,
    inodes: Vec<LbfsInode>,
    free_bitmap: Vec<u8>,
    pinned_bitmap: Vec<u8>,
    active_meta_blocks: Vec<u32>,
    snap_meta_blocks: Vec<u32>,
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
            inodes: Vec::new(),
            free_bitmap: Vec::new(),
            pinned_bitmap: Vec::new(),
            active_meta_blocks: Vec::new(),
            snap_meta_blocks: Vec::new(),
        }
    }

    pub const fn is_mounted(&self) -> bool {
        self.mounted
    }

    pub fn stats(&self) -> VolumeStats {
        let limit = self.sb.total_data_blocks as usize;
        let full_bytes = limit / 8;
        let rem_bits = limit % 8;
        let mut used_blocks = 0u32;
        for byte_i in 0..full_bytes {
            let u = self.free_bitmap.get(byte_i).copied().unwrap_or(0);
            let p = self.pinned_bitmap.get(byte_i).copied().unwrap_or(0);
            used_blocks += (u | p).count_ones();
        }
        if rem_bits > 0 {
            let mask = (1u8 << rem_bits) - 1;
            let u = self.free_bitmap.get(full_bytes).copied().unwrap_or(0);
            let p = self.pinned_bitmap.get(full_bytes).copied().unwrap_or(0);
            used_blocks += ((u | p) & mask).count_ones();
        }
        let mut used_inodes = 0u16;
        for node in &self.inodes {
            if node.kind != NodeKind::Free {
                used_inodes = used_inodes.saturating_add(1);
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

    /// 嘗試從磁碟 A/B 雙超級區塊掛載最新且雜湊校驗通過的世代（向下相容 LBFS v1/v2/v3）
    pub fn mount<D: LbfsBlockDevice>(&mut self, dev: &mut D) -> Result<VolumeStats, LbfsError> {
        let cap = dev.capacity_sectors();
        if cap < LBFS_DATA_START_LBA + (BLOCK_SECTORS as u64) * 4 {
            return Err(LbfsError::DiskTooSmall);
        }

        let cand_a = Self::read_meta_slot(dev, LBFS_META_SLOT_A_LBA, true).ok();
        let cand_b = Self::read_meta_slot(dev, LBFS_META_SLOT_B_LBA, true).ok();

        let (chosen_slot, sb, inodes, bitmap, meta_blocks) = match (cand_a, cand_b) {
            (Some((sa, ia, ba, ma)), Some((sb_b, ib, bb, mb))) => {
                if sb_b.generation > sa.generation {
                    (1u8, sb_b, ib, bb, mb)
                } else {
                    (0u8, sa, ia, ba, ma)
                }
            }
            (Some((sa, ia, ba, ma)), None) => (0u8, sa, ia, ba, ma),
            (None, Some((sb_b, ib, bb, mb))) => (1u8, sb_b, ib, bb, mb),
            (None, None) => return Err(LbfsError::CorruptMetadata),
        };

        self.mounted = true;
        self.active_slot = chosen_slot;
        self.sb = sb;
        self.inodes = inodes;
        self.free_bitmap = bitmap;
        self.active_meta_blocks = meta_blocks;
        self.pinned_bitmap = vec![0u8; self.free_bitmap.len()];
        self.snap_meta_blocks.clear();
        let _ = self.reload_pinned_snapshot_bitmap(dev);
        Ok(self.stats())
    }

    /// 掛載現有 LBFS 分區；若偵測到空白或未格式化磁碟，自動格式化為 LBFS v3 並播種預設目錄樹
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

    /// 格式化磁碟為全新 LBFS v3 並建立標準系統目錄、App Manifest 描述檔與歡迎檔案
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
        let bm_bytes = (avail_blocks as usize).div_ceil(8);

        self.mounted = true;
        self.active_slot = 1; // 首次 commit 會寫入 Slot A (0)
        self.sb = Superblock {
            version: LBFS_VERSION,
            generation: 0,
            data_start_lba: LBFS_DATA_START_LBA,
            total_data_blocks: avail_blocks,
            inode_count: MAX_INODES as u16,
            snap_timestamp_secs: 0,
            snap_sys_files: 0,
            snap_pinned_blocks: 0,
            inode_stream_bytes: 0,
            inode_index_blk: INVALID_BLOCK,
            bitmap_bytes: bm_bytes as u32,
            bitmap_index_blk: INVALID_BLOCK,
            bitmap_hash: [0u8; 32],
            inline_bitmap: [0u8; MAX_BITMAP_BYTES_V2],
            inode_table_hash: [0u8; 32],
        };
        self.inodes.clear();
        self.free_bitmap = vec![0u8; bm_bytes];
        self.pinned_bitmap = vec![0u8; bm_bytes];
        self.active_meta_blocks.clear();
        self.snap_meta_blocks.clear();

        let zero_sec = [0u8; SECTOR_SIZE];
        let _ = dev.write_sectors_and_flush(LBFS_SYS_SNAP_LBA, &zero_sec);
        let _ = manifest::clear_system_manifest(dev);

        // Inode 1: Root "/"
        let mut root = LbfsInode::free();
        root.id = ROOT_INODE_ID;
        root.parent_id = ROOT_INODE_ID;
        root.kind = NodeKind::Dir;
        root.flags = INODE_FLAG_SYSTEM;
        root.mode = DEFAULT_DIR_MODE;
        root.mtime_secs = now_secs;
        root.name.push('/');
        self.inodes.push(root);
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
            alloc::format!("NAME={}\nVERSION={}\nKERNEL={}\nKERNEL_VERSION={}\nFS=LBFSv1\n", abi::branding::OS_NAME, abi::branding::OS_VERSION, abi::branding::KERNEL_NAME, abi::branding::KERNEL_VERSION).as_bytes(),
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
        let defaults: [(&str, &[u8]); 5] = [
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
        let mut changed = false;
        for (path, body) in defaults {
            if self.stat(path).is_err() {
                self.write_file_with_flags(
                    dev,
                    path,
                    body,
                    INODE_FLAG_SYSTEM | INODE_FLAG_APP_MANIFEST,
                    now_secs,
                )?;
                changed = true;
            }
        }
        Ok(changed)
    }

    pub fn stat(&self, path: &str) -> Result<DirEntry, LbfsError> {
        self.ensure_mounted()?;
        let idx = self.resolve_path_idx(path)?;
        Ok(DirEntry::from_inode(&self.inodes[idx]))
    }

    /// 列出指定目錄內所有直接子項目並回傳動態向量（目錄優先排序，其次按名稱排序）
    pub fn list_dir_vec(&self, path: &str) -> Result<Vec<DirEntry>, LbfsError> {
        self.ensure_mounted()?;
        let dir_idx = self.resolve_path_idx(path)?;
        let dir = &self.inodes[dir_idx];
        if dir.kind != NodeKind::Dir {
            return Err(LbfsError::NotADirectory);
        }
        let dir_id = dir.id;
        let mut items: Vec<DirEntry> = Vec::new();
        for node in &self.inodes {
            if node.kind != NodeKind::Free && node.id != dir_id && node.parent_id == dir_id {
                items.push(DirEntry::from_inode(node));
            }
        }
        items.sort_by(|a, b| match (a.kind, b.kind) {
            (NodeKind::Dir, NodeKind::File) => core::cmp::Ordering::Less,
            (NodeKind::File, NodeKind::Dir) => core::cmp::Ordering::Greater,
            _ => a.name_str().cmp(b.name_str()),
        });
        Ok(items)
    }

    /// 分頁列舉目錄子項目：從 `start_idx` 起寫入至 `out`，回傳 `(本頁實際寫入筆數, 該目錄總子項目數)`
    pub fn list_dir_page(
        &self,
        path: &str,
        start_idx: usize,
        out: &mut [DirEntry],
    ) -> Result<(usize, usize), LbfsError> {
        let items = self.list_dir_vec(path)?;
        let total = items.len();
        if start_idx >= total || out.is_empty() {
            return Ok((0, total));
        }
        let take = (total - start_idx).min(out.len());
        out[..take].copy_from_slice(&items[start_idx..start_idx + take]);
        Ok((take, total))
    }

    /// 列出指定目錄內之直接子項目（向下相容 API，回傳寫入 `out` 之筆數）
    pub fn list_dir(&self, path: &str, out: &mut [DirEntry]) -> Result<usize, LbfsError> {
        let (written, _) = self.list_dir_page(path, 0, out)?;
        Ok(written)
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
        Self::validate_name(leaf)?;
        let slot = self.alloc_inode_slot()?;
        let new_id = (slot as u16) + 1;
        let mut node = LbfsInode::free();
        node.id = new_id;
        node.parent_id = parent_id;
        node.kind = NodeKind::Dir;
        node.mode = DEFAULT_DIR_MODE;
        node.mtime_secs = now_secs;
        node.name = String::from(leaf);

        let prev_len = self.inodes.len();
        let prev_slot = if slot < prev_len {
            Some(self.inodes[slot].clone())
        } else {
            None
        };
        if slot == self.inodes.len() {
            self.inodes.push(node);
        } else {
            self.inodes[slot] = node;
        }
        if let Err(e) = self.commit(dev) {
            if let Some(old) = prev_slot {
                self.inodes[slot] = old;
            } else {
                self.inodes.truncate(prev_len);
            }
            return Err(e);
        }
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
        let (id, _) =
            self.write_file_range_with_flags(dev, path, 0, data, flags, true, now_secs)?;
        Ok(id)
    }

    /// 階段 27A-2：分塊 CoW 串流寫入檔案（支援直接／單間接／雙重間接自動升降級，僅拷貝受修改區塊）
    pub fn write_file_range_with_flags<D: LbfsBlockDevice>(
        &mut self,
        dev: &mut D,
        path: &str,
        offset: usize,
        data: &[u8],
        flags: u8,
        truncate_at_end: bool,
        now_secs: u64,
    ) -> Result<(u16, u32), LbfsError> {
        self.ensure_mounted()?;
        let write_end = offset.checked_add(data.len()).ok_or(LbfsError::FileTooLarge)?;
        if write_end > MAX_FILE_BYTES {
            return Err(LbfsError::FileTooLarge);
        }
        let (parent_id, leaf) = self.split_parent_and_leaf(path)?;
        Self::validate_name(leaf)?;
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
        let old_node = existing_idx.map(|i| self.inodes[i].clone());
        let old_size = old_node.as_ref().map(|n| n.size_bytes as usize).unwrap_or(0);
        let new_size = if truncate_at_end {
            write_end
        } else {
            old_size.max(write_end)
        };
        if new_size > MAX_FILE_BYTES {
            return Err(LbfsError::FileTooLarge);
        }

        let (old_data_blocks, old_indirect_blocks) = if let Some(ref prev) = old_node {
            self.load_inode_block_lists(dev, prev)?
        } else {
            (Vec::new(), Vec::new())
        };

        let new_block_count = if new_size == 0 {
            0usize
        } else {
            new_size.div_ceil(BLOCK_SIZE)
        };

        let mut work_bm = self.free_bitmap.clone();
        let mut blocks_to_free: Vec<u32> = Vec::new();
        let mut final_flags = flags & !(INODE_FLAG_INDIRECT | INODE_FLAG_DOUBLE_INDIRECT);

        // 完整覆寫 <= 16 KiB 時優先使用直接連續區塊（零間接區塊開銷，與舊版 CoW 測試完全對齊）
        let whole_file_overwrite = offset == 0 && truncate_at_end;
        let (new_block_start, new_blocks_vec): (u32, Vec<u32>) = if new_block_count == 0 {
            blocks_to_free.extend_from_slice(&old_data_blocks);
            blocks_to_free.extend_from_slice(&old_indirect_blocks);
            (INVALID_BLOCK, Vec::new())
        } else if whole_file_overwrite
            && new_block_count <= MAX_DIRECT_CONTIGUOUS_BLOCKS
            && self
                .find_free_contiguous_in(&work_bm, new_block_count)
                .is_ok()
        {
            let start = self.find_free_contiguous_in(&work_bm, new_block_count)?;
            let mut blk_buf = [0u8; BLOCK_SIZE];
            let mut blks = Vec::with_capacity(new_block_count);
            for bi in 0..new_block_count {
                let phys = (start + bi) as u32;
                Self::set_bm_bit(&mut work_bm, phys as usize, true);
                blk_buf.fill(0);
                let off = bi * BLOCK_SIZE;
                let copy_len = data.len().saturating_sub(off).min(BLOCK_SIZE);
                if copy_len > 0 {
                    blk_buf[..copy_len].copy_from_slice(&data[off..off + copy_len]);
                }
                let lba = self.block_to_lba(phys as usize);
                dev.write_sectors_and_flush(lba, &blk_buf)?;
                blks.push(phys);
            }
            blocks_to_free.extend_from_slice(&old_data_blocks);
            blocks_to_free.extend_from_slice(&old_indirect_blocks);
            (start as u32, blks)
        } else {
            // 僅對受寫入、補零或尾段截斷影響的區塊執行 CoW 複製與寫盤，未動區塊零複製
            let mut cur_blocks: Vec<u32> = Vec::with_capacity(new_block_count);
            let keep_old = old_data_blocks.len().min(new_block_count);
            cur_blocks.extend_from_slice(&old_data_blocks[..keep_old]);
            if old_data_blocks.len() > new_block_count {
                blocks_to_free.extend_from_slice(&old_data_blocks[new_block_count..]);
            }
            // 若檔案成長，先為新擴展區塊補上 INVALID_BLOCK 佔位
            while cur_blocks.len() < new_block_count {
                cur_blocks.push(INVALID_BLOCK);
            }

            let first_touched = if data.is_empty() {
                new_block_count
            } else {
                offset / BLOCK_SIZE
            };
            let last_touched_excl = if data.is_empty() {
                new_block_count
            } else {
                write_end.div_ceil(BLOCK_SIZE).min(new_block_count)
            };
            let trunc_tail_blk = if truncate_at_end && new_size < old_size && (new_size % BLOCK_SIZE) != 0 {
                Some(new_size / BLOCK_SIZE)
            } else {
                None
            };

            let mut blk_buf = [0u8; BLOCK_SIZE];
            for bi in 0..new_block_count {
                let in_write = bi >= first_touched && bi < last_touched_excl;
                let is_new_gap = cur_blocks[bi] == INVALID_BLOCK;
                let is_trunc_tail = trunc_tail_blk == Some(bi);
                if !in_write && !is_new_gap && !is_trunc_tail {
                    continue;
                }

                let blk_start_byte = bi * BLOCK_SIZE;
                let blk_end_byte = blk_start_byte + BLOCK_SIZE;
                let w_lo = offset.max(blk_start_byte);
                let w_hi = write_end.min(blk_end_byte);
                let covers_full_blk = in_write && w_lo == blk_start_byte && w_hi == blk_end_byte;

                if !covers_full_blk && cur_blocks[bi] != INVALID_BLOCK {
                    let old_lba = self.block_to_lba(cur_blocks[bi] as usize);
                    dev.read_sectors(old_lba, &mut blk_buf)?;
                } else {
                    blk_buf.fill(0);
                }

                if in_write && w_hi > w_lo {
                    let dst_lo = w_lo - blk_start_byte;
                    let src_lo = w_lo - offset;
                    let take = w_hi - w_lo;
                    blk_buf[dst_lo..dst_lo + take].copy_from_slice(&data[src_lo..src_lo + take]);
                }
                if blk_end_byte > new_size {
                    let valid_in_blk = new_size.saturating_sub(blk_start_byte).min(BLOCK_SIZE);
                    blk_buf[valid_in_blk..].fill(0);
                }

                let new_phys = self.alloc_one_free_block_in(&mut work_bm)?;
                let new_lba = self.block_to_lba(new_phys as usize);
                dev.write_sectors_and_flush(new_lba, &blk_buf)?;

                if cur_blocks[bi] != INVALID_BLOCK {
                    blocks_to_free.push(cur_blocks[bi]);
                }
                cur_blocks[bi] = new_phys;
            }

            // 寫入新的 CoW 單間接或雙重間接索引結構（若 1..=4 塊連續且原本無間接結構亦可直接內聯）
            let is_contiguous_direct = cur_blocks.len() <= MAX_DIRECT_CONTIGUOUS_BLOCKS
                && cur_blocks
                    .windows(2)
                    .all(|w| w[1] == w[0].wrapping_add(1));

            blocks_to_free.extend_from_slice(&old_indirect_blocks);

            if is_contiguous_direct {
                (cur_blocks[0], cur_blocks)
            } else if cur_blocks.len() <= MAX_SINGLE_INDIRECT_BLOCKS {
                let ind_blk = self.alloc_one_free_block_in(&mut work_bm)?;
                let mut ind_buf = [0u8; BLOCK_SIZE];
                for (bi, &b_idx) in cur_blocks.iter().enumerate() {
                    ind_buf[bi * 4..bi * 4 + 4].copy_from_slice(&b_idx.to_le_bytes());
                }
                dev.write_sectors_and_flush(self.block_to_lba(ind_blk as usize), &ind_buf)?;
                final_flags |= INODE_FLAG_INDIRECT;
                (ind_blk, cur_blocks)
            } else {
                // 雙重間接區塊：1 個 L2 根索引塊 -> 多個 L1 間接塊 -> 實際資料塊
                let l1_count = cur_blocks.len().div_ceil(PTRS_PER_INDIRECT_BLOCK);
                let mut l2_buf = vec![0u8; BLOCK_SIZE];
                let mut l1_buf = vec![0u8; BLOCK_SIZE];
                for l1_i in 0..l1_count {
                    let l1_blk = self.alloc_one_free_block_in(&mut work_bm)?;
                    l2_buf[l1_i * 4..l1_i * 4 + 4].copy_from_slice(&l1_blk.to_le_bytes());
                    l1_buf.fill(0);
                    let base = l1_i * PTRS_PER_INDIRECT_BLOCK;
                    let end = (base + PTRS_PER_INDIRECT_BLOCK).min(cur_blocks.len());
                    for (slot, &b_idx) in cur_blocks[base..end].iter().enumerate() {
                        l1_buf[slot * 4..slot * 4 + 4].copy_from_slice(&b_idx.to_le_bytes());
                    }
                    dev.write_sectors_and_flush(self.block_to_lba(l1_blk as usize), &l1_buf)?;
                }
                let l2_blk = self.alloc_one_free_block_in(&mut work_bm)?;
                dev.write_sectors_and_flush(self.block_to_lba(l2_blk as usize), &l2_buf)?;
                final_flags |= INODE_FLAG_DOUBLE_INDIRECT;
                (l2_blk, cur_blocks)
            }
        };

        for &fb in &blocks_to_free {
            if fb != INVALID_BLOCK {
                Self::set_bm_bit(&mut work_bm, fb as usize, false);
            }
        }

        let id = (target_idx as u16) + 1;
        let mut node = LbfsInode::free();
        node.id = id;
        node.parent_id = parent_id;
        node.kind = NodeKind::File;
        node.flags = final_flags;
        node.mode = old_node.as_ref().map(|n| n.mode).unwrap_or(DEFAULT_FILE_MODE);
        node.uid = old_node.as_ref().map(|n| n.uid).unwrap_or(0);
        node.gid = old_node.as_ref().map(|n| n.gid).unwrap_or(0);
        node.block_start = new_block_start;
        node.block_count = new_blocks_vec.len() as u32;
        node.size_bytes = new_size as u64;
        node.mtime_secs = now_secs;
        node.name = String::from(leaf);

        let prev_bitmap = core::mem::replace(&mut self.free_bitmap, work_bm);
        let prev_len = self.inodes.len();
        let prev_inode = if target_idx < prev_len {
            Some(core::mem::replace(&mut self.inodes[target_idx], node))
        } else {
            self.inodes.push(node);
            None
        };

        if let Err(e) = self.commit(dev) {
            self.free_bitmap = prev_bitmap;
            if let Some(old) = prev_inode {
                self.inodes[target_idx] = old;
            } else {
                self.inodes.truncate(prev_len);
            }
            return Err(e);
        }
        Ok((id, new_size as u32))
    }

    /// 由指定位元組偏移分段讀取檔案（透明支援直接連續、單間接與雙重間接大檔）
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
        if offset >= file_size
            || out.is_empty()
            || node.block_start == INVALID_BLOCK
            || node.block_count == 0
        {
            return Ok(0);
        }
        let total = (file_size - offset).min(out.len());
        let is_double = (node.flags & INODE_FLAG_DOUBLE_INDIRECT) != 0;
        let is_single = !is_double && (node.flags & INODE_FLAG_INDIRECT) != 0;

        let mut l2_buf: Option<Vec<u8>> = None;
        let mut l1_buf: Option<Vec<u8>> = None;
        let mut cached_l1_idx: Option<usize> = None;

        if is_double {
            let mut buf = vec![0u8; BLOCK_SIZE];
            dev.read_sectors(self.block_to_lba(node.block_start as usize), &mut buf)?;
            l2_buf = Some(buf);
            l1_buf = Some(vec![0u8; BLOCK_SIZE]);
        } else if is_single {
            let mut buf = vec![0u8; BLOCK_SIZE];
            dev.read_sectors(self.block_to_lba(node.block_start as usize), &mut buf)?;
            l1_buf = Some(buf);
        }

        let mut blk_buf = [0u8; BLOCK_SIZE];
        let mut written = 0usize;
        let blocks = node.block_count as usize;
        let mut bi = offset / BLOCK_SIZE;
        let mut in_blk_off = offset % BLOCK_SIZE;

        while written < total && bi < blocks {
            let phys_blk = if is_double {
                let l1_idx = bi / PTRS_PER_INDIRECT_BLOCK;
                let l1_slot = bi % PTRS_PER_INDIRECT_BLOCK;
                if l1_idx >= PTRS_PER_INDIRECT_BLOCK {
                    return Err(LbfsError::CorruptMetadata);
                }
                if cached_l1_idx != Some(l1_idx) {
                    let l2 = l2_buf.as_ref().ok_or(LbfsError::CorruptMetadata)?;
                    let l1_blk = u32::from_le_bytes([
                        l2[l1_idx * 4],
                        l2[l1_idx * 4 + 1],
                        l2[l1_idx * 4 + 2],
                        l2[l1_idx * 4 + 3],
                    ]) as usize;
                    if l1_blk >= (self.sb.total_data_blocks as usize) {
                        return Err(LbfsError::CorruptMetadata);
                    }
                    let l1 = l1_buf.as_mut().ok_or(LbfsError::CorruptMetadata)?;
                    dev.read_sectors(self.block_to_lba(l1_blk), l1)?;
                    cached_l1_idx = Some(l1_idx);
                }
                let l1 = l1_buf.as_ref().ok_or(LbfsError::CorruptMetadata)?;
                u32::from_le_bytes([
                    l1[l1_slot * 4],
                    l1[l1_slot * 4 + 1],
                    l1[l1_slot * 4 + 2],
                    l1[l1_slot * 4 + 3],
                ]) as usize
            } else if is_single {
                if bi >= PTRS_PER_INDIRECT_BLOCK {
                    return Err(LbfsError::CorruptMetadata);
                }
                let l1 = l1_buf.as_ref().ok_or(LbfsError::CorruptMetadata)?;
                u32::from_le_bytes([
                    l1[bi * 4],
                    l1[bi * 4 + 1],
                    l1[bi * 4 + 2],
                    l1[bi * 4 + 3],
                ]) as usize
            } else {
                (node.block_start as usize) + bi
            };

            if phys_blk >= (self.sb.total_data_blocks as usize) {
                return Err(LbfsError::CorruptMetadata);
            }
            dev.read_sectors(self.block_to_lba(phys_blk), &mut blk_buf)?;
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

    /// 刪除檔案或空目錄，並完整回收資料區塊與各級間接索引區塊後原子提交
    pub fn remove<D: LbfsBlockDevice>(&mut self, dev: &mut D, path: &str) -> Result<(), LbfsError> {
        self.ensure_mounted()?;
        let idx = self.resolve_path_idx(path)?;
        let node = self.inodes[idx].clone();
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
        let (data_blks, ind_blks) = self.load_inode_block_lists(dev, &node)?;
        let prev_bitmap = self.free_bitmap.clone();
        for &b in data_blks.iter().chain(ind_blks.iter()) {
            if b != INVALID_BLOCK {
                Self::set_bm_bit(&mut self.free_bitmap, b as usize, false);
            }
        }
        self.inodes[idx] = LbfsInode::free();
        self.trim_trailing_free_inodes();
        if let Err(e) = self.commit(dev) {
            self.free_bitmap = prev_bitmap;
            while self.inodes.len() <= idx {
                self.inodes.push(LbfsInode::free());
            }
            self.inodes[idx] = node;
            return Err(e);
        }
        Ok(())
    }

    /// 回傳指定檔案目前佔用的起始資料區塊（或間接索引根區塊）編號
    pub fn file_block_start(&self, path: &str) -> Result<u32, LbfsError> {
        self.ensure_mounted()?;
        let idx = self.resolve_path_idx(path)?;
        Ok(self.inodes[idx].block_start)
    }

    /// 查詢指定檔案是否採用單間接或雙重間接區塊索引儲存
    pub fn is_file_indirect(&self, path: &str) -> Result<bool, LbfsError> {
        self.ensure_mounted()?;
        let idx = self.resolve_path_idx(path)?;
        Ok((self.inodes[idx].flags & (INODE_FLAG_INDIRECT | INODE_FLAG_DOUBLE_INDIRECT)) != 0)
    }

    /// 查詢指定檔案是否採用 LBFS v3 雙重間接區塊索引儲存（> 4 MiB）
    pub fn is_file_double_indirect(&self, path: &str) -> Result<bool, LbfsError> {
        self.ensure_mounted()?;
        let idx = self.resolve_path_idx(path)?;
        Ok((self.inodes[idx].flags & INODE_FLAG_DOUBLE_INDIRECT) != 0)
    }

    // -------------------------------------------------------------------------
    // 內部元資料序列化、CoW 溢出串流、A/B 提交與 Pinned CoW 系統快照
    // -------------------------------------------------------------------------

    fn ensure_mounted(&self) -> Result<(), LbfsError> {
        if self.mounted {
            Ok(())
        } else {
            Err(LbfsError::NotMounted)
        }
    }

    #[inline]
    fn block_to_lba_base(data_start_lba: u64, block_idx: usize) -> u64 {
        data_start_lba + (block_idx as u64) * (BLOCK_SECTORS as u64)
    }

    #[inline]
    fn block_to_lba(&self, block_idx: usize) -> u64 {
        Self::block_to_lba_base(self.sb.data_start_lba, block_idx)
    }

    #[inline]
    fn get_bm_bit(bm: &[u8], block_idx: usize) -> bool {
        let byte_i = block_idx / 8;
        let bit_i = block_idx % 8;
        match bm.get(byte_i) {
            Some(&b) => (b & (1u8 << bit_i)) != 0,
            None => false,
        }
    }

    #[inline]
    fn set_bm_bit(bm: &mut [u8], block_idx: usize, used: bool) {
        let byte_i = block_idx / 8;
        let bit_i = block_idx % 8;
        if let Some(slot) = bm.get_mut(byte_i) {
            if used {
                *slot |= 1u8 << bit_i;
            } else {
                *slot &= !(1u8 << bit_i);
            }
        }
    }

    pub fn is_block_pinned(&self, block_idx: usize) -> bool {
        Self::get_bm_bit(&self.pinned_bitmap, block_idx)
    }

    fn is_block_unavailable_in(&self, bm: &[u8], block_idx: usize) -> bool {
        if block_idx >= (self.sb.total_data_blocks as usize) {
            return true;
        }
        Self::get_bm_bit(bm, block_idx) || Self::get_bm_bit(&self.pinned_bitmap, block_idx)
    }

    fn find_free_contiguous_in(&self, bm: &[u8], count: usize) -> Result<usize, LbfsError> {
        let limit = self.sb.total_data_blocks as usize;
        let mut run_start = 0usize;
        let mut run_len = 0usize;
        for b in 0..limit {
            if !self.is_block_unavailable_in(bm, b) {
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

    fn alloc_one_free_block_in(&self, bm: &mut [u8]) -> Result<u32, LbfsError> {
        let limit = self.sb.total_data_blocks as usize;
        for b in 0..limit {
            if !self.is_block_unavailable_in(bm, b) {
                Self::set_bm_bit(bm, b, true);
                return Ok(b as u32);
            }
        }
        Err(LbfsError::NoSpace)
    }

    fn load_inode_block_lists<D: LbfsBlockDevice>(
        &self,
        dev: &mut D,
        node: &LbfsInode,
    ) -> Result<(Vec<u32>, Vec<u32>), LbfsError> {
        let mut data_blks = Vec::new();
        let mut ind_blks = Vec::new();
        if node.kind != NodeKind::File || node.block_start == INVALID_BLOCK || node.block_count == 0 {
            return Ok((data_blks, ind_blks));
        }
        let count = (node.block_count as usize).min(MAX_BLOCKS_PER_FILE);
        let is_double = (node.flags & INODE_FLAG_DOUBLE_INDIRECT) != 0;
        let is_single = !is_double && (node.flags & INODE_FLAG_INDIRECT) != 0;

        if !is_double && !is_single {
            data_blks.reserve(count);
            for bi in 0..count {
                data_blks.push(node.block_start.saturating_add(bi as u32));
            }
        } else if is_single {
            ind_blks.push(node.block_start);
            let mut l1_buf = vec![0u8; BLOCK_SIZE];
            dev.read_sectors(self.block_to_lba(node.block_start as usize), &mut l1_buf)?;
            let take = count.min(PTRS_PER_INDIRECT_BLOCK);
            data_blks.reserve(take);
            for bi in 0..take {
                let b_idx = u32::from_le_bytes([
                    l1_buf[bi * 4],
                    l1_buf[bi * 4 + 1],
                    l1_buf[bi * 4 + 2],
                    l1_buf[bi * 4 + 3],
                ]);
                data_blks.push(b_idx);
            }
        } else {
            ind_blks.push(node.block_start);
            let mut l2_buf = vec![0u8; BLOCK_SIZE];
            dev.read_sectors(self.block_to_lba(node.block_start as usize), &mut l2_buf)?;
            let l1_count = count.div_ceil(PTRS_PER_INDIRECT_BLOCK).min(PTRS_PER_INDIRECT_BLOCK);
            let mut l1_buf = vec![0u8; BLOCK_SIZE];
            data_blks.reserve(count);
            for l1_i in 0..l1_count {
                let l1_blk = u32::from_le_bytes([
                    l2_buf[l1_i * 4],
                    l2_buf[l1_i * 4 + 1],
                    l2_buf[l1_i * 4 + 2],
                    l2_buf[l1_i * 4 + 3],
                ]);
                if (l1_blk as usize) >= (self.sb.total_data_blocks as usize) {
                    return Err(LbfsError::CorruptMetadata);
                }
                ind_blks.push(l1_blk);
                dev.read_sectors(self.block_to_lba(l1_blk as usize), &mut l1_buf)?;
                let base = l1_i * PTRS_PER_INDIRECT_BLOCK;
                let slots = (count - base).min(PTRS_PER_INDIRECT_BLOCK);
                for slot in 0..slots {
                    let b_idx = u32::from_le_bytes([
                        l1_buf[slot * 4],
                        l1_buf[slot * 4 + 1],
                        l1_buf[slot * 4 + 2],
                        l1_buf[slot * 4 + 3],
                    ]);
                    data_blks.push(b_idx);
                }
            }
        }
        Ok((data_blks, ind_blks))
    }

    pub(crate) fn inodes_snapshot(&self) -> &[LbfsInode] {
        &self.inodes
    }

    /// 判定 Inode 是否隸屬系統受控子樹（`/sys` 或 `/apps`），與 `/Users`、`/home`、`/tmp` 嚴格隔離
    pub fn is_system_subtree_inode(inodes: &[LbfsInode], idx: usize) -> bool {
        if idx >= inodes.len() || inodes[idx].kind == NodeKind::Free || inodes[idx].id == ROOT_INODE_ID {
            return false;
        }
        let mut cur = idx;
        let mut depth = 0usize;
        while depth < 64 {
            let node = &inodes[cur];
            if node.kind == NodeKind::Free {
                return false;
            }
            if node.parent_id == ROOT_INODE_ID {
                let top = node.name_str();
                return top == "sys" || top == "apps";
            }
            let pid = node.parent_id;
            let fast_idx = (pid as usize).wrapping_sub(1);
            let found = if fast_idx < inodes.len()
                && inodes[fast_idx].kind != NodeKind::Free
                && inodes[fast_idx].id == pid
            {
                Some(fast_idx)
            } else {
                inodes
                    .iter()
                    .position(|cand| cand.kind != NodeKind::Free && cand.id == pid)
            };
            let Some(pidx) = found else {
                return false;
            };
            cur = pidx;
            depth += 1;
        }
        false
    }

    fn collect_inodes_blocks<D: LbfsBlockDevice>(
        dev: &mut D,
        data_start_lba: u64,
        total_data_blocks: u32,
        inodes: &[LbfsInode],
        system_only: bool,
        out_bm: &mut [u8],
    ) -> Result<(u16, u32), LbfsError> {
        out_bm.fill(0);
        let limit = (total_data_blocks as usize).min(MAX_DATA_BLOCKS);
        let mut l2_buf = vec![0u8; BLOCK_SIZE];
        let mut l1_buf = vec![0u8; BLOCK_SIZE];
        let mut file_cnt = 0u16;
        for i in 1..inodes.len() {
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
            let is_double = (node.flags & INODE_FLAG_DOUBLE_INDIRECT) != 0;
            let is_single = !is_double && (node.flags & INODE_FLAG_INDIRECT) != 0;
            let cnt = (node.block_count as usize).min(MAX_BLOCKS_PER_FILE);

            if !is_double && !is_single {
                let start = node.block_start as usize;
                for b in start..start.saturating_add(cnt) {
                    if b < limit {
                        Self::set_bm_bit(out_bm, b, true);
                    }
                }
            } else if is_single {
                let ind_blk = node.block_start as usize;
                if ind_blk < limit {
                    Self::set_bm_bit(out_bm, ind_blk, true);
                    dev.read_sectors(Self::block_to_lba_base(data_start_lba, ind_blk), &mut l1_buf)?;
                    for bi in 0..cnt.min(PTRS_PER_INDIRECT_BLOCK) {
                        let b_idx = u32::from_le_bytes([
                            l1_buf[bi * 4],
                            l1_buf[bi * 4 + 1],
                            l1_buf[bi * 4 + 2],
                            l1_buf[bi * 4 + 3],
                        ]) as usize;
                        if b_idx < limit {
                            Self::set_bm_bit(out_bm, b_idx, true);
                        }
                    }
                }
            } else {
                let l2_blk = node.block_start as usize;
                if l2_blk < limit {
                    Self::set_bm_bit(out_bm, l2_blk, true);
                    dev.read_sectors(Self::block_to_lba_base(data_start_lba, l2_blk), &mut l2_buf)?;
                    let l1_count = cnt.div_ceil(PTRS_PER_INDIRECT_BLOCK).min(PTRS_PER_INDIRECT_BLOCK);
                    for l1_i in 0..l1_count {
                        let l1_blk = u32::from_le_bytes([
                            l2_buf[l1_i * 4],
                            l2_buf[l1_i * 4 + 1],
                            l2_buf[l1_i * 4 + 2],
                            l2_buf[l1_i * 4 + 3],
                        ]) as usize;
                        if l1_blk < limit {
                            Self::set_bm_bit(out_bm, l1_blk, true);
                            dev.read_sectors(
                                Self::block_to_lba_base(data_start_lba, l1_blk),
                                &mut l1_buf,
                            )?;
                            let base = l1_i * PTRS_PER_INDIRECT_BLOCK;
                            let slots = (cnt - base).min(PTRS_PER_INDIRECT_BLOCK);
                            for slot in 0..slots {
                                let b_idx = u32::from_le_bytes([
                                    l1_buf[slot * 4],
                                    l1_buf[slot * 4 + 1],
                                    l1_buf[slot * 4 + 2],
                                    l1_buf[slot * 4 + 3],
                                ]) as usize;
                                if b_idx < limit {
                                    Self::set_bm_bit(out_bm, b_idx, true);
                                }
                            }
                        }
                    }
                }
            }
        }
        let mut blk_cnt = 0u32;
        for b in 0..limit {
            if Self::get_bm_bit(out_bm, b) {
                blk_cnt += 1;
            }
        }
        Ok((file_cnt, blk_cnt))
    }

    fn reload_pinned_snapshot_bitmap<D: LbfsBlockDevice>(&mut self, dev: &mut D) -> Result<bool, LbfsError> {
        self.pinned_bitmap.fill(0);
        self.snap_meta_blocks.clear();
        if dev.capacity_sectors() < LBFS_SYS_SNAP_LBA + LBFS_SYS_SNAP_SECTORS {
            return Ok(false);
        }
        let Ok((snap_sb, snap_inodes, _, snap_meta)) = Self::read_meta_slot(dev, LBFS_SYS_SNAP_LBA, false) else {
            return Ok(false);
        };
        if snap_sb.data_start_lba != self.sb.data_start_lba {
            return Ok(false);
        }
        let mut bm = vec![0u8; self.free_bitmap.len()];
        let _ = Self::collect_inodes_blocks(
            dev,
            self.sb.data_start_lba,
            self.sb.total_data_blocks,
            &snap_inodes,
            true,
            &mut bm,
        )?;
        for &mb in &snap_meta {
            Self::set_bm_bit(&mut bm, mb as usize, true);
        }
        self.pinned_bitmap = bm;
        self.snap_meta_blocks = snap_meta;
        Ok(true)
    }

    /// 查詢磁碟 `LBA 96` 是否已建立有效之 Pinned CoW 系統快照
    pub fn inspect_system_cow_snapshot<D: LbfsBlockDevice>(
        dev: &mut D,
    ) -> Result<Option<SystemSnapshotInfo>, LbfsError> {
        if dev.capacity_sectors() < LBFS_SYS_SNAP_LBA + LBFS_SYS_SNAP_SECTORS {
            return Ok(None);
        }
        match Self::read_meta_slot(dev, LBFS_SYS_SNAP_LBA, false) {
            Ok((sb, _, _, _)) => Ok(Some(SystemSnapshotInfo {
                generation: sb.generation,
                timestamp_secs: sb.snap_timestamp_secs,
                sys_file_count: sb.snap_sys_files,
                pinned_blocks: sb.snap_pinned_blocks,
                inode_table_hash: sb.inode_table_hash,
            })),
            Err(_) => Ok(None),
        }
    }

    /// 建立唯讀 Pinned CoW 系統快照（寫入 `LBA 96` 並釘選 `/sys`、`/apps` 與快照元資料塊防覆寫）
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
        let mut new_pinned = vec![0u8; self.free_bitmap.len()];
        let (sys_files, mut pinned_blocks) = Self::collect_inodes_blocks(
            dev,
            self.sb.data_start_lba,
            self.sb.total_data_blocks,
            &self.inodes,
            true,
            &mut new_pinned,
        )?;
        let it_stream = self.encode_inode_stream_v3();
        let it_hash = blake2s_256(&it_stream);

        let mut snap_meta = Vec::new();
        let snap_inode_index_blk = if it_stream.len() <= INLINE_INODE_TABLE_BYTES {
            let sec_len = it_stream.len().div_ceil(SECTOR_SIZE) * SECTOR_SIZE;
            let mut padded = vec![0u8; sec_len.max(SECTOR_SIZE)];
            padded[..it_stream.len()].copy_from_slice(&it_stream);
            dev.write_sectors_and_flush(LBFS_SYS_SNAP_LBA + 1, &padded)?;
            INVALID_BLOCK
        } else {
            let mut combined_bm = self.free_bitmap.clone();
            for (dst, &p) in combined_bm.iter_mut().zip(new_pinned.iter()) {
                *dst |= p;
            }
            let idx_blk = self.write_cow_stream(dev, &mut combined_bm, &it_stream, &mut snap_meta)?;
            for &mb in &snap_meta {
                if !Self::get_bm_bit(&new_pinned, mb as usize) {
                    Self::set_bm_bit(&mut new_pinned, mb as usize, true);
                    pinned_blocks = pinned_blocks.saturating_add(1);
                }
            }
            idx_blk
        };

        let mut snap_sb = self.sb;
        snap_sb.version = LBFS_VERSION;
        snap_sb.inode_count = MAX_INODES as u16;
        snap_sb.snap_timestamp_secs = now_secs;
        snap_sb.snap_sys_files = sys_files;
        snap_sb.snap_pinned_blocks = pinned_blocks;
        snap_sb.inode_stream_bytes = it_stream.len() as u32;
        snap_sb.inode_index_blk = snap_inode_index_blk;
        snap_sb.bitmap_bytes = 0;
        snap_sb.bitmap_index_blk = INVALID_BLOCK;
        snap_sb.bitmap_hash = [0u8; 32];
        snap_sb.inline_bitmap = [0u8; MAX_BITMAP_BYTES_V2];
        snap_sb.inode_table_hash = it_hash;

        let sb_raw = snap_sb.encode_v3();
        dev.write_sectors_and_flush(LBFS_SYS_SNAP_LBA, &sb_raw)?;
        self.pinned_bitmap = new_pinned;
        self.snap_meta_blocks = snap_meta;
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
        let (snap_sb, snap_inodes, _, snap_meta) =
            Self::read_meta_slot(dev, LBFS_SYS_SNAP_LBA, false)?;
        if snap_sb.data_start_lba != self.sb.data_start_lba {
            return Err(LbfsError::CorruptMetadata);
        }

        let prev_used = self.stats().used_blocks;
        let max_len = self.inodes.len().max(snap_inodes.len()).max(1);
        let mut merged = vec![LbfsInode::free(); max_len];
        merged[0] = self.inodes[0].clone();

        // 1) 完整保留目前磁碟上所有非系統子樹（/Users、/home、/tmp 及其所有檔案與子目錄）
        let mut preserved_user_inodes = 0u16;
        for i in 1..self.inodes.len() {
            if self.inodes[i].kind != NodeKind::Free
                && !Self::is_system_subtree_inode(&self.inodes, i)
            {
                merged[i] = self.inodes[i].clone();
                preserved_user_inodes = preserved_user_inodes.saturating_add(1);
            }
        }

        // 2) 將快照中之 /sys 與 /apps 子樹免衝突合入（若原槽位已被新用戶檔佔用則自動重配並修正 parent_id）
        let mut id_map = vec![0u16; MAX_INODES + 1];
        id_map[ROOT_INODE_ID as usize] = ROOT_INODE_ID;
        let mut placed_slots: Vec<usize> = Vec::new();
        let mut placed_orig_parent: Vec<u16> = Vec::new();

        for i in 1..snap_inodes.len() {
            let node = &snap_inodes[i];
            if node.kind == NodeKind::Free || !Self::is_system_subtree_inode(&snap_inodes, i) {
                continue;
            }
            let orig_id = node.id as usize;
            if orig_id == 0 || orig_id > MAX_INODES {
                return Err(LbfsError::CorruptMetadata);
            }
            let pref_idx = orig_id - 1;
            let target_idx = if pref_idx < merged.len() && merged[pref_idx].kind == NodeKind::Free {
                pref_idx
            } else if let Some(free_i) = merged.iter().enumerate().skip(1).find(|(_, n)| n.kind == NodeKind::Free).map(|(k, _)| k) {
                free_i
            } else if merged.len() < MAX_INODES {
                let k = merged.len();
                merged.push(LbfsInode::free());
                k
            } else {
                return Err(LbfsError::InodeTableFull);
            };
            let new_id = (target_idx as u16) + 1;
            id_map[orig_id] = new_id;
            let mut moved = node.clone();
            moved.id = new_id;
            merged[target_idx] = moved;
            placed_slots.push(target_idx);
            placed_orig_parent.push(node.parent_id);
        }

        for p in 0..placed_slots.len() {
            let orig_pid = placed_orig_parent[p] as usize;
            if orig_pid == 0 || orig_pid > MAX_INODES || id_map[orig_pid] == 0 {
                return Err(LbfsError::CorruptMetadata);
            }
            merged[placed_slots[p]].parent_id = id_map[orig_pid];
        }
        while merged.len() > 1 && merged.last().map(|n| n.kind == NodeKind::Free).unwrap_or(false) {
            merged.pop();
        }

        // 3) 依合併後之完整目錄樹重建區塊位圖（暫保留 active_meta_blocks 供本次原子提交）
        let mut new_bitmap = vec![0u8; self.free_bitmap.len()];
        let _ = Self::collect_inodes_blocks(
            dev,
            self.sb.data_start_lba,
            self.sb.total_data_blocks,
            &merged,
            false,
            &mut new_bitmap,
        )?;
        for &mb in &self.active_meta_blocks {
            Self::set_bm_bit(&mut new_bitmap, mb as usize, true);
        }
        let mut new_pinned = vec![0u8; self.free_bitmap.len()];
        let _ = Self::collect_inodes_blocks(
            dev,
            self.sb.data_start_lba,
            self.sb.total_data_blocks,
            &snap_inodes,
            true,
            &mut new_pinned,
        )?;
        for &mb in &snap_meta {
            Self::set_bm_bit(&mut new_pinned, mb as usize, true);
        }

        let old_inodes = core::mem::replace(&mut self.inodes, merged);
        let old_bitmap = core::mem::replace(&mut self.free_bitmap, new_bitmap);
        let old_pinned = core::mem::replace(&mut self.pinned_bitmap, new_pinned);
        if let Err(e) = self.commit(dev) {
            self.inodes = old_inodes;
            self.free_bitmap = old_bitmap;
            self.pinned_bitmap = old_pinned;
            return Err(e);
        }
        self.snap_meta_blocks = snap_meta;
        let new_used = self.stats().used_blocks;
        Ok(SystemRollbackReport {
            restored_generation: snap_sb.generation,
            snapshot_timestamp_secs: snap_sb.snap_timestamp_secs,
            restored_sys_inodes: placed_slots.len() as u16,
            preserved_user_inodes,
            reclaimed_blocks: prev_used.saturating_sub(new_used),
        })
    }

    fn trim_trailing_free_inodes(&mut self) {
        while self.inodes.len() > 1
            && self
                .inodes
                .last()
                .map(|n| n.kind == NodeKind::Free)
                .unwrap_or(false)
        {
            self.inodes.pop();
        }
    }

    fn alloc_inode_slot(&self) -> Result<usize, LbfsError> {
        for (i, node) in self.inodes.iter().enumerate() {
            if node.kind == NodeKind::Free {
                return Ok(i);
            }
        }
        if self.inodes.len() < MAX_INODES {
            Ok(self.inodes.len())
        } else {
            Err(LbfsError::InodeTableFull)
        }
    }

    fn validate_name(name: &str) -> Result<(), LbfsError> {
        let bytes = name.as_bytes();
        if bytes.is_empty()
            || name == "."
            || name == ".."
            || bytes.contains(&b'/')
            || bytes.contains(&0)
        {
            return Err(LbfsError::InvalidPath);
        }
        if bytes.len() > MAX_NAME_BYTES {
            return Err(LbfsError::NameTooLong);
        }
        Ok(())
    }

    fn find_inode_idx_by_id(&self, id: u16) -> Option<usize> {
        if id == 0 {
            return None;
        }
        let idx = (id as usize) - 1;
        if idx < self.inodes.len() && self.inodes[idx].kind != NodeKind::Free && self.inodes[idx].id == id {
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

    fn encode_inode_stream_v3(&self) -> Vec<u8> {
        let active_cnt = self
            .inodes
            .iter()
            .filter(|n| n.kind != NodeKind::Free)
            .count();
        let mut out = Vec::with_capacity(8 + active_cnt * 64);
        out.extend_from_slice(&LBFS_INODE_STREAM_MAGIC);
        out.extend_from_slice(&(active_cnt as u32).to_le_bytes());
        for node in &self.inodes {
            if node.kind != NodeKind::Free {
                node.encode_v3_record(&mut out);
            }
        }
        out
    }

    fn decode_inode_stream_v3(raw: &[u8]) -> Result<Vec<LbfsInode>, LbfsError> {
        if raw.len() < 8 || raw[0..4] != LBFS_INODE_STREAM_MAGIC {
            return Err(LbfsError::CorruptMetadata);
        }
        let count = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]) as usize;
        if count == 0 || count > MAX_INODES {
            return Err(LbfsError::CorruptMetadata);
        }
        let mut parsed = Vec::with_capacity(count);
        let mut pos = 8usize;
        let mut max_id = 1usize;
        for _ in 0..count {
            let (node, consumed) = LbfsInode::decode_v3_record(&raw[pos..])?;
            max_id = max_id.max(node.id as usize);
            parsed.push(node);
            pos += consumed;
        }
        let mut inodes = vec![LbfsInode::free(); max_id];
        for node in parsed {
            let slot = (node.id as usize) - 1;
            if inodes[slot].kind != NodeKind::Free {
                return Err(LbfsError::CorruptMetadata);
            }
            inodes[slot] = node;
        }
        if inodes.is_empty() || inodes[0].kind != NodeKind::Dir || inodes[0].id != ROOT_INODE_ID {
            return Err(LbfsError::CorruptMetadata);
        }
        Ok(inodes)
    }

    fn write_cow_stream<D: LbfsBlockDevice>(
        &self,
        dev: &mut D,
        work_bm: &mut [u8],
        payload: &[u8],
        out_meta_blks: &mut Vec<u32>,
    ) -> Result<u32, LbfsError> {
        let n_blks = payload.len().div_ceil(BLOCK_SIZE).max(1);
        if n_blks > PTRS_PER_INDIRECT_BLOCK {
            return Err(LbfsError::NoSpace);
        }
        let idx_blk = self.alloc_one_free_block_in(work_bm)?;
        out_meta_blks.push(idx_blk);

        let mut idx_buf = vec![0u8; BLOCK_SIZE];
        let mut blk_buf = [0u8; BLOCK_SIZE];
        for bi in 0..n_blks {
            let data_blk = self.alloc_one_free_block_in(work_bm)?;
            out_meta_blks.push(data_blk);
            idx_buf[bi * 4..bi * 4 + 4].copy_from_slice(&data_blk.to_le_bytes());

            blk_buf.fill(0);
            let off = bi * BLOCK_SIZE;
            let take = payload.len().saturating_sub(off).min(BLOCK_SIZE);
            if take > 0 {
                blk_buf[..take].copy_from_slice(&payload[off..off + take]);
            }
            dev.write_sectors_and_flush(self.block_to_lba(data_blk as usize), &blk_buf)?;
        }
        dev.write_sectors_and_flush(self.block_to_lba(idx_blk as usize), &idx_buf)?;
        Ok(idx_blk)
    }

    fn read_cow_stream<D: LbfsBlockDevice>(
        dev: &mut D,
        data_start_lba: u64,
        total_data_blocks: u32,
        index_blk: u32,
        byte_len: usize,
        expected_hash: &[u8; 32],
        out_meta_blks: &mut Vec<u32>,
    ) -> Result<Vec<u8>, LbfsError> {
        let limit = total_data_blocks as usize;
        if (index_blk as usize) >= limit || byte_len == 0 || byte_len > PTRS_PER_INDIRECT_BLOCK * BLOCK_SIZE {
            return Err(LbfsError::CorruptMetadata);
        }
        out_meta_blks.push(index_blk);
        let mut idx_buf = vec![0u8; BLOCK_SIZE];
        dev.read_sectors(Self::block_to_lba_base(data_start_lba, index_blk as usize), &mut idx_buf)?;

        let n_blks = byte_len.div_ceil(BLOCK_SIZE);
        let mut out = vec![0u8; byte_len];
        let mut blk_buf = [0u8; BLOCK_SIZE];
        for bi in 0..n_blks {
            let data_blk = u32::from_le_bytes([
                idx_buf[bi * 4],
                idx_buf[bi * 4 + 1],
                idx_buf[bi * 4 + 2],
                idx_buf[bi * 4 + 3],
            ]);
            if (data_blk as usize) >= limit {
                return Err(LbfsError::CorruptMetadata);
            }
            out_meta_blks.push(data_blk);
            dev.read_sectors(Self::block_to_lba_base(data_start_lba, data_blk as usize), &mut blk_buf)?;
            let off = bi * BLOCK_SIZE;
            let take = (byte_len - off).min(BLOCK_SIZE);
            out[off..off + take].copy_from_slice(&blk_buf[..take]);
        }
        let actual_hash = blake2s_256(&out);
        if !ct_eq_32(&actual_hash, expected_hash) {
            return Err(LbfsError::CorruptMetadata);
        }
        Ok(out)
    }

    fn read_meta_slot<D: LbfsBlockDevice>(
        dev: &mut D,
        base_lba: u64,
        require_bitmap: bool,
    ) -> Result<(Superblock, Vec<LbfsInode>, Vec<u8>, Vec<u32>), LbfsError> {
        let mut sb_raw = [0u8; SECTOR_SIZE];
        dev.read_sectors(base_lba, &mut sb_raw)?;
        let sb = Superblock::decode(&sb_raw)?;

        let expected_bm_len = (sb.total_data_blocks as usize).div_ceil(8);
        let mut meta_blks: Vec<u32> = Vec::new();

        if sb.version == LBFS_VERSION_V1 || sb.version == LBFS_VERSION_V2 {
            let inode_cnt = (sb.inode_count as usize).min(MAX_INODES_V2);
            let it_bytes = inode_cnt * INODE_WIRE_BYTES;
            let mut it_raw = vec![0u8; it_bytes];
            dev.read_sectors(base_lba + 1, &mut it_raw)?;
            let actual_it_hash = blake2s_256(&it_raw);
            if !ct_eq_32(&actual_it_hash, &sb.inode_table_hash) {
                return Err(LbfsError::CorruptMetadata);
            }
            let mut inodes = vec![LbfsInode::free(); inode_cnt];
            for i in 0..inode_cnt {
                let mut entry = [0u8; INODE_WIRE_BYTES];
                entry.copy_from_slice(&it_raw[i * INODE_WIRE_BYTES..(i + 1) * INODE_WIRE_BYTES]);
                inodes[i] = LbfsInode::decode_legacy_v2(&entry)?;
            }
            if inodes.is_empty() || inodes[0].kind != NodeKind::Dir || inodes[0].id != ROOT_INODE_ID {
                return Err(LbfsError::CorruptMetadata);
            }
            while inodes.len() > 1
                && inodes.last().map(|n| n.kind == NodeKind::Free).unwrap_or(false)
            {
                inodes.pop();
            }
            let mut bm = vec![0u8; expected_bm_len];
            let copy_len = expected_bm_len.min(sb.bitmap_bytes as usize).min(sb.inline_bitmap.len());
            bm[..copy_len].copy_from_slice(&sb.inline_bitmap[..copy_len]);
            return Ok((sb, inodes, bm, meta_blks));
        }

        // LBFS v3
        let bm = if sb.bitmap_bytes == 0 {
            if require_bitmap {
                return Err(LbfsError::CorruptMetadata);
            }
            Vec::new()
        } else if sb.bitmap_index_blk == INVALID_BLOCK {
            let blen = sb.bitmap_bytes as usize;
            if blen > INLINE_BITMAP_BYTES || blen < expected_bm_len {
                return Err(LbfsError::CorruptMetadata);
            }
            sb.inline_bitmap[..expected_bm_len].to_vec()
        } else {
            let blen = sb.bitmap_bytes as usize;
            if blen < expected_bm_len {
                return Err(LbfsError::CorruptMetadata);
            }
            let mut full = Self::read_cow_stream(
                dev,
                sb.data_start_lba,
                sb.total_data_blocks,
                sb.bitmap_index_blk,
                blen,
                &sb.bitmap_hash,
                &mut meta_blks,
            )?;
            full.truncate(expected_bm_len);
            full
        };

        let it_len = sb.inode_stream_bytes as usize;
        if it_len < 8 {
            return Err(LbfsError::CorruptMetadata);
        }
        let it_raw = if sb.inode_index_blk == INVALID_BLOCK {
            if it_len > INLINE_INODE_TABLE_BYTES {
                return Err(LbfsError::CorruptMetadata);
            }
            let sec_len = it_len.div_ceil(SECTOR_SIZE) * SECTOR_SIZE;
            let mut padded = vec![0u8; sec_len];
            dev.read_sectors(base_lba + 1, &mut padded)?;
            padded.truncate(it_len);
            let actual_it_hash = blake2s_256(&padded);
            if !ct_eq_32(&actual_it_hash, &sb.inode_table_hash) {
                return Err(LbfsError::CorruptMetadata);
            }
            padded
        } else {
            Self::read_cow_stream(
                dev,
                sb.data_start_lba,
                sb.total_data_blocks,
                sb.inode_index_blk,
                it_len,
                &sb.inode_table_hash,
                &mut meta_blks,
            )?
        };
        let inodes = Self::decode_inode_stream_v3(&it_raw)?;
        Ok((sb, inodes, bm, meta_blks))
    }

    /// 原子提交至備用 A/B 元資料槽（先寫 CoW Inode/Bitmap 串流，最後原子落盤 Superblock）
    fn commit<D: LbfsBlockDevice>(&mut self, dev: &mut D) -> Result<(), LbfsError> {
        let next_slot = if self.active_slot == 0 { 1u8 } else { 0u8 };
        let base_lba = if next_slot == 0 {
            LBFS_META_SLOT_A_LBA
        } else {
            LBFS_META_SLOT_B_LBA
        };

        let it_stream = self.encode_inode_stream_v3();
        let it_hash = blake2s_256(&it_stream);

        let need_inode_spill = it_stream.len() > INLINE_INODE_TABLE_BYTES;
        let need_bitmap_spill = self.free_bitmap.len() > INLINE_BITMAP_BYTES;

        let mut work_bm = self.free_bitmap.clone();
        let mut new_meta_blks: Vec<u32> = Vec::new();

        // 預留本次 CoW 元資料所需區塊（排除目前 active_meta_blocks 與 pinned_bitmap，確保舊槽可安全回滾）
        let inode_index_blk = if need_inode_spill {
            self.write_cow_stream(dev, &mut work_bm, &it_stream, &mut new_meta_blks)?
        } else {
            let sec_len = it_stream.len().div_ceil(SECTOR_SIZE) * SECTOR_SIZE;
            let mut padded = vec![0u8; sec_len.max(SECTOR_SIZE)];
            padded[..it_stream.len()].copy_from_slice(&it_stream);
            dev.write_sectors_and_flush(base_lba + 1, &padded)?;
            INVALID_BLOCK
        };

        let (bitmap_index_blk, bitmap_hash, inline_bitmap) = if need_bitmap_spill {
            // 先配置新位圖串流區塊並同步更新 work_bm（先釋放舊 active_meta_blocks，再寫入最終位圖）
            let n_bm_blks = self.free_bitmap.len().div_ceil(BLOCK_SIZE).max(1);
            if n_bm_blks > PTRS_PER_INDIRECT_BLOCK {
                return Err(LbfsError::NoSpace);
            }
            let bm_idx_blk = self.alloc_one_free_block_in(&mut work_bm)?;
            new_meta_blks.push(bm_idx_blk);
            let mut bm_data_blks = Vec::with_capacity(n_bm_blks);
            for _ in 0..n_bm_blks {
                let b = self.alloc_one_free_block_in(&mut work_bm)?;
                new_meta_blks.push(b);
                bm_data_blks.push(b);
            }
            // 在新世代位圖中回收上一世代元資料塊（其磁碟內容於本次提交期間未被覆寫）
            for &old_mb in &self.active_meta_blocks {
                Self::set_bm_bit(&mut work_bm, old_mb as usize, false);
            }
            let mut idx_buf = vec![0u8; BLOCK_SIZE];
            let mut blk_buf = [0u8; BLOCK_SIZE];
            for (bi, &data_blk) in bm_data_blks.iter().enumerate() {
                idx_buf[bi * 4..bi * 4 + 4].copy_from_slice(&data_blk.to_le_bytes());
                blk_buf.fill(0);
                let off = bi * BLOCK_SIZE;
                let take = work_bm.len().saturating_sub(off).min(BLOCK_SIZE);
                if take > 0 {
                    blk_buf[..take].copy_from_slice(&work_bm[off..off + take]);
                }
                dev.write_sectors_and_flush(self.block_to_lba(data_blk as usize), &blk_buf)?;
            }
            dev.write_sectors_and_flush(self.block_to_lba(bm_idx_blk as usize), &idx_buf)?;
            let bhash = blake2s_256(&work_bm);
            (bm_idx_blk, bhash, [0u8; MAX_BITMAP_BYTES_V2])
        } else {
            for &old_mb in &self.active_meta_blocks {
                Self::set_bm_bit(&mut work_bm, old_mb as usize, false);
            }
            let mut inl = [0u8; MAX_BITMAP_BYTES_V2];
            let n = work_bm.len().min(INLINE_BITMAP_BYTES);
            inl[..n].copy_from_slice(&work_bm[..n]);
            (INVALID_BLOCK, [0u8; 32], inl)
        };

        let mut next_sb = self.sb;
        next_sb.version = LBFS_VERSION;
        next_sb.inode_count = MAX_INODES as u16;
        next_sb.inode_stream_bytes = it_stream.len() as u32;
        next_sb.inode_index_blk = inode_index_blk;
        next_sb.bitmap_bytes = work_bm.len() as u32;
        next_sb.bitmap_index_blk = bitmap_index_blk;
        next_sb.bitmap_hash = bitmap_hash;
        next_sb.inline_bitmap = inline_bitmap;
        next_sb.inode_table_hash = it_hash;
        next_sb.generation = self.sb.generation.saturating_add(1);

        let sb_raw = next_sb.encode_v3();
        dev.write_sectors_and_flush(base_lba, &sb_raw)?;

        self.sb = next_sb;
        self.free_bitmap = work_bm;
        self.active_meta_blocks = new_meta_blks;
        self.active_slot = next_slot;
        Ok(())
    }
}

/// 路徑正規化工具（支援最多 64 層巢狀目錄、`.` 與 `..` 正規化，無法穿越根目錄之上）
pub fn normalize_path(cwd: &str, input: &str, out: &mut [u8]) -> Result<usize, LbfsError> {
    let mut segs: [&str; 64] = [""; 64];
    let mut depth = 0usize;

    fn push_path<'a>(
        p: &'a str,
        segs: &mut [&'a str; 64],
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
        root.name = String::from("/");

        let mut hello = LbfsInode::free();
        hello.id = 2;
        hello.parent_id = ROOT_INODE_ID;
        hello.kind = NodeKind::File;
        hello.block_start = 0;
        hello.block_count = 1;
        hello.size_bytes = 11;
        hello.name = String::from("legacy.tx");

        let mut blk0 = [0u8; BLOCK_SIZE];
        blk0[..11].copy_from_slice(b"HELLO-V1-FS");
        dev.write_sectors_and_flush(LBFS_DATA_START_LBA, &blk0).unwrap();

        let mut it_v1 = [0u8; INODE_TABLE_BYTES_V1];
        let mut e0 = [0u8; INODE_WIRE_BYTES];
        let mut e1 = [0u8; INODE_WIRE_BYTES];
        root.encode_legacy_v2(&mut e0);
        hello.encode_legacy_v2(&mut e1);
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

    struct SparseTestDisk {
        cap_sectors: u64,
        sectors: std::collections::BTreeMap<u64, [u8; SECTOR_SIZE]>,
    }

    impl SparseTestDisk {
        fn new(cap_sectors: u64) -> Self {
            Self {
                cap_sectors,
                sectors: std::collections::BTreeMap::new(),
            }
        }
    }

    impl LbfsBlockDevice for SparseTestDisk {
        fn capacity_sectors(&self) -> u64 {
            self.cap_sectors
        }

        fn read_sectors(&mut self, start_lba: u64, dst: &mut [u8]) -> Result<(), LbfsError> {
            if dst.len() % SECTOR_SIZE != 0 {
                return Err(LbfsError::IoError);
            }
            let n = dst.len() / SECTOR_SIZE;
            if start_lba.saturating_add(n as u64) > self.cap_sectors {
                return Err(LbfsError::IoError);
            }
            for i in 0..n {
                let lba = start_lba + (i as u64);
                let slice = &mut dst[i * SECTOR_SIZE..(i + 1) * SECTOR_SIZE];
                if let Some(sec) = self.sectors.get(&lba) {
                    slice.copy_from_slice(sec);
                } else {
                    slice.fill(0);
                }
            }
            Ok(())
        }

        fn write_sectors_and_flush(&mut self, start_lba: u64, src: &[u8]) -> Result<(), LbfsError> {
            if src.len() % SECTOR_SIZE != 0 {
                return Err(LbfsError::IoError);
            }
            let n = src.len() / SECTOR_SIZE;
            if start_lba.saturating_add(n as u64) > self.cap_sectors {
                return Err(LbfsError::IoError);
            }
            for i in 0..n {
                let lba = start_lba + (i as u64);
                let mut sec = [0u8; SECTOR_SIZE];
                sec.copy_from_slice(&src[i * SECTOR_SIZE..(i + 1) * SECTOR_SIZE]);
                self.sectors.insert(lba, sec);
            }
            Ok(())
        }
    }

    #[test]
    fn verify_step27a2a_lbfs_v3_255b_names_spilled_inodes_64m_disk_double_indirect_and_streaming_write() {
        // 1) 建立 64 MiB 稀疏磁碟（131,072 sectors -> 16,368 資料塊 > 2,560 -> 強制觸發 CoW 位圖溢出）
        let mut disk = SparseTestDisk::new(131_072);
        let mut vol = LbfsVolume::new_unmounted();
        let st = vol.mount_or_format(&mut disk, 1_798_000_000).expect("format 64MiB v3");
        assert_eq!(st.max_inodes, MAX_INODES as u16);
        assert_eq!(st.total_blocks, 16_368);

        // 2) 測試 255 B ASCII 檔名與多層巢狀路徑（20 層）
        let mut deep_dir = String::from("/home");
        for lvl in 0..18usize {
            deep_dir.push_str(&std::format!("/lvl{:02}", lvl));
            vol.mkdir(&mut disk, &deep_dir, 1_798_000_001).unwrap();
        }
        let long_name = std::format!("{}.txt", "a".repeat(251));
        assert_eq!(long_name.len(), 255);
        let long_path = std::format!("{}/{}", deep_dir, long_name);
        vol.write_file(&mut disk, &long_path, b"LONG_255B_OK", 1_798_000_002)
            .expect("255B filename write");
        assert_eq!(vol.stat(&long_path).unwrap().name_str(), long_name.as_str());

        // 3) 建立 300 個檔案，強制令 Inode 串流超越 7 KiB 內聯槽並溢出至資料區 CoW 索引塊
        vol.mkdir(&mut disk, "/home/many", 1_798_000_003).unwrap();
        for i in 0..300usize {
            let p = std::format!("/home/many/entry-{:04}-payload-name.dat", i);
            vol.write_file(&mut disk, &p, &[i as u8; 16], 1_798_000_010)
                .unwrap();
        }
        let mut page1 = [DirEntry::empty(); 64];
        let (got1, total_many) = vol.list_dir_page("/home/many", 0, &mut page1).unwrap();
        assert_eq!(got1, 64);
        assert_eq!(total_many, 300);
        let (got_last, _) = vol.list_dir_page("/home/many", 256, &mut page1).unwrap();
        assert_eq!(got_last, 44);

        // 4) 建立 Pinned CoW 系統快照（於溢出 Inode 串流下運作）
        let snap = vol.take_system_cow_snapshot(&mut disk, 1_798_000_020).unwrap();
        assert!(snap.sys_file_count >= 5);

        // 5) 分塊串流寫入 4.5 MiB 大檔（1,152 塊 > 1,024 -> 觸發雙重間接區塊），驗證零區塊洩漏
        let baseline_used = vol.stats().used_blocks;
        let big_len = 4_718_592usize; // 4.5 MiB
        let chunk_sz = 262_144usize;  // 256 KiB per chunk
        let mut off = 0usize;
        while off < big_len {
            let take = (big_len - off).min(chunk_sz);
            let mut chunk = vec![0u8; take];
            for (k, b) in chunk.iter_mut().enumerate() {
                *b = (((off + k) * 13 + 7) & 0xFF) as u8;
            }
            let is_last = off + take == big_len;
            vol.write_file_range_with_flags(
                &mut disk,
                "/tmp/huge-4p5m.bin",
                off,
                &chunk,
                0,
                is_last,
                1_798_000_030,
            )
            .expect("streaming chunk write");
            off += take;
        }
        assert!(vol.is_file_double_indirect("/tmp/huge-4p5m.bin").unwrap());
        assert_eq!(vol.stat("/tmp/huge-4p5m.bin").unwrap().size_bytes as usize, big_len);

        // 中段 CoW 單塊修補（不截斷檔案）
        vol.write_file_range_with_flags(
            &mut disk,
            "/tmp/huge-4p5m.bin",
            4_300_000,
            b"PATCHED-DOUBLE-INDIRECT",
            0,
            false,
            1_798_000_031,
        )
        .unwrap();

        // 6) 冷重掛載並驗證長檔名、300 檔、4.5 MiB 雙重間接讀檔與修補位元組
        let mut vol2 = LbfsVolume::new_unmounted();
        let st2 = vol2.mount(&mut disk).expect("cold remount 64MiB spilled v3");
        assert_eq!(st2.used_inodes, vol.stats().used_inodes);

        let mut tiny = [0u8; 32];
        let ln = vol2.read_file(&mut disk, &long_path, &mut tiny).unwrap();
        assert_eq!(&tiny[..ln], b"LONG_255B_OK");

        let mut check_patch = [0u8; 23];
        vol2.read_file_range(&mut disk, "/tmp/huge-4p5m.bin", 4_300_000, &mut check_patch).unwrap();
        assert_eq!(&check_patch, b"PATCHED-DOUBLE-INDIRECT");

        let mut check_tail = [0u8; 64];
        let tail_off = big_len - 64;
        vol2.read_file_range(&mut disk, "/tmp/huge-4p5m.bin", tail_off, &mut check_tail).unwrap();
        for (k, &b) in check_tail.iter().enumerate() {
            assert_eq!(b, (((tail_off + k) * 13 + 7) & 0xFF) as u8);
        }

        // 刪除 4.5 MiB 大檔後驗證雙重間接與資料塊 100% 回收
        vol2.remove(&mut disk, "/tmp/huge-4p5m.bin").unwrap();
        assert_eq!(vol2.stats().used_blocks, baseline_used);

        // 7) 竄改系統檔後執行 CoW 回滾：驗證 255B 長檔名與 300 筆個人檔案 100% 保留
        vol2.write_file_with_flags(&mut disk, "/sys/os-release", b"BROKEN", INODE_FLAG_SYSTEM, 1_798_000_040)
            .unwrap();
        let rb = vol2.rollback_system_cow_snapshot(&mut disk).unwrap();
        assert!(rb.preserved_user_inodes >= 320);
        assert_eq!(vol2.read_file(&mut disk, &long_path, &mut tiny).unwrap(), 12);
        let mut os_rel = [0u8; 128];
        let osn = vol2.read_file(&mut disk, "/sys/os-release", &mut os_rel).unwrap();
        assert!(core::str::from_utf8(&os_rel[..osn]).unwrap().contains("NAME=Liberate"));
    }
}
