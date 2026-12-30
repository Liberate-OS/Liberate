#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]
#![cfg_attr(target_arch = "hexagon", feature(asm_experimental_arch))]
#![deny(unsafe_code)]

//! Liberate User-Space VFS Daemon (`vfsd`)
//!
//! - 100% `#![deny(unsafe_code)]` 獨立無頭 User-Space 服務行程（支援 6 大 CPU 架構）。
//! - 透過 `VFS_BLK_SHM` 與受控端點 `VFS_SVC_CAP_BLK_EP` 驅動 LBFS v2（A/B Superblock + BLAKE2s + CoW）。
//! - Crash-Only 自癒：若舊行程崩潰重啟，新行程收到任何檔案請求皆自動重掛載磁碟最新完整世代。
//! - 內建 `VfsRpcOp::DebugCrash` 故障注入（讀取 `0x00C0_0042` 觸發硬體 MMU `#PF`）。

extern crate alloc;

use core::sync::atomic::{AtomicU32, Ordering};

use liberate_sdk::{
    liberate_service_main, LiberateHeadlessService, ServiceShmContext, VfsBlkOp, VfsBlkShmHeader,
    VfsRpcHeader, VfsRpcOp, VfsWireDirEntry, VfsWireInstalledPkg, USER_VFS_BLK_HEADER_BYTES,
    USER_VFS_BLK_MAX_SECTORS, USER_VFS_RPC_HEADER_BYTES, USER_VFS_RPC_MAX_DATA,
    VFS_RPC_ERR_ALREADY_EXISTS, VFS_RPC_ERR_BAD_PROTOCOL, VFS_RPC_ERR_CANNOT_REMOVE_ROOT,
    VFS_RPC_ERR_CORRUPT_METADATA, VFS_RPC_ERR_DIR_NOT_EMPTY, VFS_RPC_ERR_DISK_TOO_SMALL,
    VFS_RPC_ERR_FILE_TOO_LARGE, VFS_RPC_ERR_INODE_TABLE_FULL, VFS_RPC_ERR_INVALID_PATH,
    VFS_RPC_ERR_IO, VFS_RPC_ERR_IS_A_DIR, VFS_RPC_ERR_LBP_BUF_TOO_SMALL,
    VFS_RPC_ERR_LBP_EXEC_VIOLATION, VFS_RPC_ERR_LBP_ID_MISMATCH, VFS_RPC_ERR_LBP_INTEGRITY,
    VFS_RPC_ERR_LBP_INVALID_BIN, VFS_RPC_ERR_LBP_INVALID_ID, VFS_RPC_ERR_LBP_INVALID_MAGIC,
    VFS_RPC_ERR_LBP_INVALID_MANIFEST, VFS_RPC_ERR_LBP_INVALID_VER, VFS_RPC_ERR_LBP_NOT_FOUND,
    VFS_RPC_ERR_LBP_PAYLOAD_TOO_LARGE, VFS_RPC_ERR_LBP_PROTECTED_SYS, VFS_RPC_ERR_LBP_TRUNCATED,
    VFS_RPC_ERR_LBP_UNSUPPORTED_VER, VFS_RPC_ERR_NAME_TOO_LONG, VFS_RPC_ERR_NOT_A_DIR,
    VFS_RPC_ERR_NOT_FOUND, VFS_RPC_ERR_NOT_MOUNTED, VFS_RPC_ERR_NO_SPACE, VFS_RPC_OK,
    VFS_RPC_WRITE_FLAG_TRUNCATE_AT_END, VFS_WIRE_DIR_ENTRY_BYTES,
    VFS_WIRE_INSTALLED_PKG_BYTES, VFS_WIRE_MAX_NAME_BYTES,
};
use services_vfs_server::{
    DirEntry, InstalledPackageInfo, LbfsBlockDevice, LbfsError, LbfsVolume, LbpError, VolumeStats,
    SECTOR_SIZE,
};

const LBP_INSTALL_SCRATCH_BYTES: usize = 131_072;
const MAX_PKG_LIST_SCRATCH: usize = 32;
const MAX_DIR_SCRATCH: usize = 128;
const DEFAULT_FALLBACK_UNIX_SECS: u64 = 1_797_200_000;

/// 非零 `.data` 區段標記（確保產生標準三段式 W^X PT_LOAD：RX .text / R .rodata / RW .data+.bss）
static VFSD_PROTOCOL_COOKIE: AtomicU32 = AtomicU32::new(0x5646_5344); // "VFSD"

fn map_lbfs_err(e: LbfsError) -> i32 {
    match e {
        LbfsError::IoError => VFS_RPC_ERR_IO,
        LbfsError::DiskTooSmall => VFS_RPC_ERR_DISK_TOO_SMALL,
        LbfsError::NotMounted => VFS_RPC_ERR_NOT_MOUNTED,
        LbfsError::CorruptMetadata => VFS_RPC_ERR_CORRUPT_METADATA,
        LbfsError::InvalidPath => VFS_RPC_ERR_INVALID_PATH,
        LbfsError::NameTooLong => VFS_RPC_ERR_NAME_TOO_LONG,
        LbfsError::NotFound => VFS_RPC_ERR_NOT_FOUND,
        LbfsError::AlreadyExists => VFS_RPC_ERR_ALREADY_EXISTS,
        LbfsError::NotADirectory => VFS_RPC_ERR_NOT_A_DIR,
        LbfsError::IsADirectory => VFS_RPC_ERR_IS_A_DIR,
        LbfsError::DirectoryNotEmpty => VFS_RPC_ERR_DIR_NOT_EMPTY,
        LbfsError::InodeTableFull => VFS_RPC_ERR_INODE_TABLE_FULL,
        LbfsError::NoSpace => VFS_RPC_ERR_NO_SPACE,
        LbfsError::FileTooLarge => VFS_RPC_ERR_FILE_TOO_LARGE,
        LbfsError::CannotRemoveRoot => VFS_RPC_ERR_CANNOT_REMOVE_ROOT,
    }
}

fn map_lbp_err(e: LbpError) -> i32 {
    match e {
        LbpError::Truncated => VFS_RPC_ERR_LBP_TRUNCATED,
        LbpError::InvalidMagic => VFS_RPC_ERR_LBP_INVALID_MAGIC,
        LbpError::UnsupportedVersion(_) => VFS_RPC_ERR_LBP_UNSUPPORTED_VER,
        LbpError::IntegrityMismatch => VFS_RPC_ERR_LBP_INTEGRITY,
        LbpError::InvalidPackageId => VFS_RPC_ERR_LBP_INVALID_ID,
        LbpError::InvalidVersionString => VFS_RPC_ERR_LBP_INVALID_VER,
        LbpError::InvalidBinaryName => VFS_RPC_ERR_LBP_INVALID_BIN,
        LbpError::InvalidManifest => VFS_RPC_ERR_LBP_INVALID_MANIFEST,
        LbpError::ManifestIdMismatch => VFS_RPC_ERR_LBP_ID_MISMATCH,
        LbpError::ManifestExecViolation => VFS_RPC_ERR_LBP_EXEC_VIOLATION,
        LbpError::ProtectedSystemPackage => VFS_RPC_ERR_LBP_PROTECTED_SYS,
        LbpError::BufferTooSmall => VFS_RPC_ERR_LBP_BUF_TOO_SMALL,
        LbpError::PayloadTooLarge => VFS_RPC_ERR_LBP_PAYLOAD_TOO_LARGE,
        LbpError::PackageNotFound => VFS_RPC_ERR_LBP_NOT_FOUND,
        LbpError::Vfs(ve) => map_lbfs_err(ve),
    }
}

fn dir_entry_to_wire(d: &DirEntry) -> VfsWireDirEntry {
    let mut name = [0u8; VFS_WIRE_MAX_NAME_BYTES];
    let n = (d.name_len as usize)
        .min(VFS_WIRE_MAX_NAME_BYTES)
        .min(d.name.len());
    name[..n].copy_from_slice(&d.name[..n]);
    VfsWireDirEntry {
        id: d.id,
        parent_id: d.parent_id,
        kind: d.kind as u8,
        flags: d.flags,
        name_len: n as u8,
        size_bytes: d.size_bytes,
        mtime_secs: d.mtime_secs,
        name,
    }
}

fn installed_pkg_to_wire(p: &InstalledPackageInfo) -> VfsWireInstalledPkg {
    VfsWireInstalledPkg {
        pkg_id_len: p.pkg_id_len,
        pkg_ver_len: p.pkg_ver_len,
        manifest_path_len: p.manifest_path_len,
        bin_path_len: p.bin_path_len,
        arch_id: p.arch_id,
        requires_emulation: p.requires_emulation,
        binary_size: p.binary_size,
        digest: p.digest,
        pkg_id: p.pkg_id,
        pkg_ver: p.pkg_ver,
        manifest_path: p.manifest_path,
        bin_path: p.bin_path,
    }
}

fn fill_header_stats(hdr: &mut VfsRpcHeader, st: VolumeStats) {
    hdr.mounted = st.mounted;
    hdr.generation = st.generation;
    hdr.active_slot = st.active_slot;
    hdr.total_blocks = st.total_blocks;
    hdr.used_blocks = st.used_blocks;
    hdr.used_inodes = st.used_inodes;
    hdr.max_inodes = st.max_inodes;
}

/// 透過 `VFS_BLK_SHM` 共享視窗執行磁區讀寫之 User-Space `LbfsBlockDevice` 配接器
struct IpcBlockDevice<'a, 'b> {
    shm: &'a mut ServiceShmContext<'b>,
    cached_capacity_sectors: u64,
}

impl<'a, 'b> IpcBlockDevice<'a, 'b> {
    fn new(shm: &'a mut ServiceShmContext<'b>, cached_capacity_sectors: u64) -> Self {
        Self {
            shm,
            cached_capacity_sectors,
        }
    }

    fn refresh_capacity(&mut self) -> Result<u64, LbfsError> {
        let req = VfsBlkShmHeader::new_request(VfsBlkOp::QueryCapacity, 0, 0);
        if !req.write_to_shm(self.shm.blk_bytes_mut()) {
            return Err(LbfsError::IoError);
        }
        let rc = self.shm.invoke_block_ipc();
        let Some(resp) = VfsBlkShmHeader::read_from_shm(self.shm.blk_bytes()) else {
            return Err(LbfsError::IoError);
        };
        if rc < 0 || resp.status < 0 || resp.capacity_sectors == 0 {
            return Err(LbfsError::IoError);
        }
        self.cached_capacity_sectors = resp.capacity_sectors;
        Ok(resp.capacity_sectors)
    }
}

impl LbfsBlockDevice for IpcBlockDevice<'_, '_> {
    fn capacity_sectors(&self) -> u64 {
        self.cached_capacity_sectors
    }

    fn read_sectors(&mut self, start_lba: u64, dst: &mut [u8]) -> Result<(), LbfsError> {
        if dst.is_empty() {
            return Ok(());
        }
        if dst.len() % SECTOR_SIZE != 0 {
            return Err(LbfsError::IoError);
        }
        if self.cached_capacity_sectors == 0 {
            self.refresh_capacity()?;
        }
        let total_sectors = dst.len() / SECTOR_SIZE;
        let mut done_sectors = 0usize;
        while done_sectors < total_sectors {
            let chunk_sec = (total_sectors - done_sectors).min(USER_VFS_BLK_MAX_SECTORS);
            let chunk_bytes = chunk_sec * SECTOR_SIZE;
            let cur_lba = start_lba
                .checked_add(done_sectors as u64)
                .ok_or(LbfsError::IoError)?;
            let req = VfsBlkShmHeader::new_request(VfsBlkOp::ReadSectors, cur_lba, chunk_sec as u32);
            if !req.write_to_shm(self.shm.blk_bytes_mut()) {
                return Err(LbfsError::IoError);
            }
            let rc = self.shm.invoke_block_ipc();
            let blk_raw = self.shm.blk_bytes();
            let Some(resp) = VfsBlkShmHeader::read_from_shm(blk_raw) else {
                return Err(LbfsError::IoError);
            };
            if rc < 0 || resp.status < 0 {
                return Err(LbfsError::IoError);
            }
            if resp.capacity_sectors > 0 {
                self.cached_capacity_sectors = resp.capacity_sectors;
            }
            let dst_off = done_sectors * SECTOR_SIZE;
            dst[dst_off..dst_off + chunk_bytes].copy_from_slice(
                &blk_raw[USER_VFS_BLK_HEADER_BYTES..USER_VFS_BLK_HEADER_BYTES + chunk_bytes],
            );
            done_sectors += chunk_sec;
        }
        Ok(())
    }

    fn write_sectors_and_flush(&mut self, start_lba: u64, src: &[u8]) -> Result<(), LbfsError> {
        if src.is_empty() {
            return Ok(());
        }
        if src.len() % SECTOR_SIZE != 0 {
            return Err(LbfsError::IoError);
        }
        if self.cached_capacity_sectors == 0 {
            self.refresh_capacity()?;
        }
        let total_sectors = src.len() / SECTOR_SIZE;
        let mut done_sectors = 0usize;
        while done_sectors < total_sectors {
            let chunk_sec = (total_sectors - done_sectors).min(USER_VFS_BLK_MAX_SECTORS);
            let chunk_bytes = chunk_sec * SECTOR_SIZE;
            let cur_lba = start_lba
                .checked_add(done_sectors as u64)
                .ok_or(LbfsError::IoError)?;
            let req =
                VfsBlkShmHeader::new_request(VfsBlkOp::WriteSectorsFlush, cur_lba, chunk_sec as u32);
            {
                let blk_mut = self.shm.blk_bytes_mut();
                if !req.write_to_shm(blk_mut) {
                    return Err(LbfsError::IoError);
                }
                let src_off = done_sectors * SECTOR_SIZE;
                blk_mut[USER_VFS_BLK_HEADER_BYTES..USER_VFS_BLK_HEADER_BYTES + chunk_bytes]
                    .copy_from_slice(&src[src_off..src_off + chunk_bytes]);
            }
            let rc = self.shm.invoke_block_ipc();
            let Some(resp) = VfsBlkShmHeader::read_from_shm(self.shm.blk_bytes()) else {
                return Err(LbfsError::IoError);
            };
            if rc < 0 || resp.status < 0 {
                return Err(LbfsError::IoError);
            }
            if resp.capacity_sectors > 0 {
                self.cached_capacity_sectors = resp.capacity_sectors;
            }
            done_sectors += chunk_sec;
        }
        Ok(())
    }
}

/// 置於 `.bss` 區段之 `vfsd` 完整服務狀態（不佔用 16 KiB User Stack）
pub struct VfsDaemonState {
    vol: LbfsVolume,
    cached_capacity_sectors: u64,
    requests_served: u32,
    auto_remounts: u32,
    dir_scratch: [DirEntry; MAX_DIR_SCRATCH],
    pkg_scratch: [InstalledPackageInfo; MAX_PKG_LIST_SCRATCH],
    lbp_scratch: [u8; LBP_INSTALL_SCRATCH_BYTES],
}

impl VfsDaemonState {
    pub const fn new_const() -> Self {
        Self {
            vol: LbfsVolume::new_unmounted(),
            cached_capacity_sectors: 0,
            requests_served: 0,
            auto_remounts: 0,
            dir_scratch: [DirEntry::empty(); MAX_DIR_SCRATCH],
            pkg_scratch: [InstalledPackageInfo::empty(); MAX_PKG_LIST_SCRATCH],
            lbp_scratch: [0u8; LBP_INSTALL_SCRATCH_BYTES],
        }
    }

    fn ensure_mounted(
        &mut self,
        shm: &mut ServiceShmContext<'_>,
        now_secs: u64,
    ) -> Result<(), i32> {
        if self.vol.is_mounted() {
            return Ok(());
        }
        let ts = if now_secs == 0 {
            DEFAULT_FALLBACK_UNIX_SECS
        } else {
            now_secs
        };
        let mut blk = IpcBlockDevice::new(shm, self.cached_capacity_sectors);
        blk.refresh_capacity().map_err(map_lbfs_err)?;
        let res = self.vol.mount_or_format(&mut blk, ts).map_err(map_lbfs_err);
        self.cached_capacity_sectors = blk.capacity_sectors();
        if res.is_ok() {
            self.auto_remounts = self.auto_remounts.wrapping_add(1);
        }
        res.map(|_| ())
    }
}

impl LiberateHeadlessService for VfsDaemonState {
    fn handle_rpc_turn(&mut self, shm: &mut ServiceShmContext<'_>) -> i32 {
        let _cookie = VFSD_PROTOCOL_COOKIE.load(Ordering::Relaxed);
        let Some(req) = VfsRpcHeader::read_from_shm(shm.rpc_bytes()) else {
            return VFS_RPC_ERR_BAD_PROTOCOL;
        };
        let Some(op) = VfsRpcOp::from_u16(req.op) else {
            let mut resp = req;
            resp.status = VFS_RPC_ERR_BAD_PROTOCOL;
            resp.data_len = 0;
            let _ = resp.write_to_shm(shm.rpc_bytes_mut());
            return VFS_RPC_ERR_BAD_PROTOCOL;
        };

        if op == VfsRpcOp::DebugCrash {
            return shm.trigger_fault_injection();
        }

        self.requests_served = self.requests_served.wrapping_add(1);
        let mut resp = req;
        resp.status = VFS_RPC_OK;
        resp.data_len = 0;
        resp.result_u32 = 0;

        let now_s = if req.now_secs == 0 {
            DEFAULT_FALLBACK_UNIX_SECS
        } else {
            req.now_secs
        };

        match op {
            VfsRpcOp::Ping => {
                resp.result_u32 = self.requests_served;
                resp.flags = (self.auto_remounts.min(u16::MAX as u32)) as u16;
                fill_header_stats(&mut resp, self.vol.stats());
                let (_, data_win) = shm.rpc_header_and_data_mut();
                let tag = b"VFSD-LIVE";
                data_win[..tag.len()].copy_from_slice(tag);
                resp.data_len = tag.len() as u32;
            }
            VfsRpcOp::MountOrFormat => {
                let mut blk = IpcBlockDevice::new(shm, self.cached_capacity_sectors);
                let res = blk
                    .refresh_capacity()
                    .and_then(|_| self.vol.mount_or_format(&mut blk, now_s));
                self.cached_capacity_sectors = blk.capacity_sectors();
                match res {
                    Ok(st) => fill_header_stats(&mut resp, st),
                    Err(e) => resp.status = map_lbfs_err(e),
                }
            }
            VfsRpcOp::Stats => match self.ensure_mounted(shm, now_s) {
                Ok(()) => fill_header_stats(&mut resp, self.vol.stats()),
                Err(code) => resp.status = code,
            },
            VfsRpcOp::Stat => match self.ensure_mounted(shm, now_s) {
                Ok(()) => match req.path_str() {
                    Some(path) => match self.vol.stat(path) {
                        Ok(entry) => {
                            let wire = dir_entry_to_wire(&entry);
                            let (_, data_win) = shm.rpc_header_and_data_mut();
                            let _ = wire.encode(&mut data_win[..VFS_WIRE_DIR_ENTRY_BYTES]);
                            resp.data_len = VFS_WIRE_DIR_ENTRY_BYTES as u32;
                            fill_header_stats(&mut resp, self.vol.stats());
                        }
                        Err(e) => resp.status = map_lbfs_err(e),
                    },
                    None => resp.status = VFS_RPC_ERR_INVALID_PATH,
                },
                Err(code) => resp.status = code,
            },
            VfsRpcOp::ListDir => match self.ensure_mounted(shm, now_s) {
                Ok(()) => match req.path_str() {
                    Some(path) => {
                        let start_idx = req.offset as usize;
                        let max_fit = (USER_VFS_RPC_MAX_DATA / VFS_WIRE_DIR_ENTRY_BYTES)
                            .min(self.dir_scratch.len());
                        let req_lim = if req.max_out_len == 0 {
                            max_fit
                        } else {
                            (req.max_out_len as usize).min(max_fit)
                        };
                        match self
                            .vol
                            .list_dir_page(path, start_idx, &mut self.dir_scratch[..req_lim])
                        {
                            Ok((n, total)) => {
                                let (_, data_win) = shm.rpc_header_and_data_mut();
                                for (i, entry) in self.dir_scratch[..n].iter().enumerate() {
                                    let off = i * VFS_WIRE_DIR_ENTRY_BYTES;
                                    let _ = dir_entry_to_wire(entry)
                                        .encode(&mut data_win[off..off + VFS_WIRE_DIR_ENTRY_BYTES]);
                                }
                                resp.result_u32 = n as u32;
                                resp.max_out_len = total as u32;
                                resp.data_len = (n * VFS_WIRE_DIR_ENTRY_BYTES) as u32;
                                fill_header_stats(&mut resp, self.vol.stats());
                            }
                            Err(e) => resp.status = map_lbfs_err(e),
                        }
                    }
                    None => resp.status = VFS_RPC_ERR_INVALID_PATH,
                },
                Err(code) => resp.status = code,
            },
            VfsRpcOp::ReadFileRange => match self.ensure_mounted(shm, now_s) {
                Ok(()) => match req.path_str() {
                    Some(path) => {
                        let want = (req.max_out_len as usize).min(USER_VFS_RPC_MAX_DATA);
                        let cap_cached = self.cached_capacity_sectors;
                        let mut local_buf = [0u8; 4096];
                        // 直接分批由 IpcBlockDevice 讀入，寫入共享 VMO 資料窗，避免借用衝突與大堆疊開銷
                        let mut total_read = 0usize;
                        let mut cur_off = req.offset as usize;
                        let mut err_code: Option<i32> = None;
                        while total_read < want {
                            let step = (want - total_read).min(local_buf.len());
                            let rd = {
                                let mut blk = IpcBlockDevice::new(shm, cap_cached);
                                self.vol
                                    .read_file_range(&mut blk, path, cur_off, &mut local_buf[..step])
                            };
                            match rd {
                                Ok(0) => break,
                                Ok(n) => {
                                    let (_, data_win) = shm.rpc_header_and_data_mut();
                                    data_win[total_read..total_read + n]
                                        .copy_from_slice(&local_buf[..n]);
                                    total_read += n;
                                    cur_off += n;
                                    if n < step {
                                        break;
                                    }
                                }
                                Err(e) => {
                                    err_code = Some(map_lbfs_err(e));
                                    break;
                                }
                            }
                        }
                        if let Some(ec) = err_code {
                            resp.status = ec;
                        } else {
                            resp.data_len = total_read as u32;
                            resp.result_u32 = total_read as u32;
                            fill_header_stats(&mut resp, self.vol.stats());
                        }
                    }
                    None => resp.status = VFS_RPC_ERR_INVALID_PATH,
                },
                Err(code) => resp.status = code,
            },
            VfsRpcOp::WriteFile => match self.ensure_mounted(shm, now_s) {
                Ok(()) => match req.path_str() {
                    Some(path) => {
                        let in_len = (req.data_len as usize).min(USER_VFS_RPC_MAX_DATA);
                        if in_len > self.lbp_scratch.len() {
                            resp.status = VFS_RPC_ERR_FILE_TOO_LARGE;
                        } else {
                            self.lbp_scratch[..in_len].copy_from_slice(
                                &shm.rpc_bytes()[USER_VFS_RPC_HEADER_BYTES
                                    ..USER_VFS_RPC_HEADER_BYTES + in_len],
                            );
                            let mut blk = IpcBlockDevice::new(shm, self.cached_capacity_sectors);
                            let res = self.vol.write_file_with_flags(
                                &mut blk,
                                path,
                                &self.lbp_scratch[..in_len],
                                (req.flags & 0xFF) as u8,
                                now_s,
                            );
                            self.cached_capacity_sectors = blk.capacity_sectors();
                            match res {
                                Ok(ino) => {
                                    resp.result_u32 = ino as u32;
                                    fill_header_stats(&mut resp, self.vol.stats());
                                }
                                Err(e) => resp.status = map_lbfs_err(e),
                            }
                        }
                    }
                    None => resp.status = VFS_RPC_ERR_INVALID_PATH,
                },
                Err(code) => resp.status = code,
            },
            VfsRpcOp::WriteFileRange => match self.ensure_mounted(shm, now_s) {
                Ok(()) => match req.path_str() {
                    Some(path) => {
                        let in_len = (req.data_len as usize).min(USER_VFS_RPC_MAX_DATA);
                        if in_len > self.lbp_scratch.len() {
                            resp.status = VFS_RPC_ERR_FILE_TOO_LARGE;
                        } else {
                            self.lbp_scratch[..in_len].copy_from_slice(
                                &shm.rpc_bytes()[USER_VFS_RPC_HEADER_BYTES
                                    ..USER_VFS_RPC_HEADER_BYTES + in_len],
                            );
                            let inode_flags = (req.flags & 0xFF) as u8;
                            let truncate_end =
                                (req.flags & VFS_RPC_WRITE_FLAG_TRUNCATE_AT_END) != 0;
                            let mut blk = IpcBlockDevice::new(shm, self.cached_capacity_sectors);
                            let res = self.vol.write_file_range_with_flags(
                                &mut blk,
                                path,
                                req.offset as usize,
                                &self.lbp_scratch[..in_len],
                                inode_flags,
                                truncate_end,
                                now_s,
                            );
                            self.cached_capacity_sectors = blk.capacity_sectors();
                            match res {
                                Ok((ino, final_sz)) => {
                                    resp.result_u32 = ino as u32;
                                    resp.max_out_len = final_sz;
                                    fill_header_stats(&mut resp, self.vol.stats());
                                }
                                Err(e) => resp.status = map_lbfs_err(e),
                            }
                        }
                    }
                    None => resp.status = VFS_RPC_ERR_INVALID_PATH,
                },
                Err(code) => resp.status = code,
            },
            VfsRpcOp::Mkdir => match self.ensure_mounted(shm, now_s) {
                Ok(()) => match req.path_str() {
                    Some(path) => {
                        let mut blk = IpcBlockDevice::new(shm, self.cached_capacity_sectors);
                        let res = self.vol.mkdir(&mut blk, path, now_s);
                        self.cached_capacity_sectors = blk.capacity_sectors();
                        match res {
                            Ok(ino) => {
                                resp.result_u32 = ino as u32;
                                fill_header_stats(&mut resp, self.vol.stats());
                            }
                            Err(e) => resp.status = map_lbfs_err(e),
                        }
                    }
                    None => resp.status = VFS_RPC_ERR_INVALID_PATH,
                },
                Err(code) => resp.status = code,
            },
            VfsRpcOp::Remove => match self.ensure_mounted(shm, now_s) {
                Ok(()) => match req.path_str() {
                    Some(path) => {
                        let mut blk = IpcBlockDevice::new(shm, self.cached_capacity_sectors);
                        let res = self.vol.remove(&mut blk, path);
                        self.cached_capacity_sectors = blk.capacity_sectors();
                        match res {
                            Ok(()) => fill_header_stats(&mut resp, self.vol.stats()),
                            Err(e) => resp.status = map_lbfs_err(e),
                        }
                    }
                    None => resp.status = VFS_RPC_ERR_INVALID_PATH,
                },
                Err(code) => resp.status = code,
            },
            VfsRpcOp::EnsureDefaultManifests => match self.ensure_mounted(shm, now_s) {
                Ok(()) => {
                    let mut blk = IpcBlockDevice::new(shm, self.cached_capacity_sectors);
                    let res = self.vol.ensure_default_app_manifests(&mut blk, now_s);
                    self.cached_capacity_sectors = blk.capacity_sectors();
                    match res {
                        Ok(changed) => {
                            resp.result_u32 = u32::from(changed);
                            fill_header_stats(&mut resp, self.vol.stats());
                        }
                        Err(e) => resp.status = map_lbfs_err(e),
                    }
                }
                Err(code) => resp.status = code,
            },
            VfsRpcOp::ListInstalledPackages => match self.ensure_mounted(shm, now_s) {
                Ok(()) => {
                    let mut blk = IpcBlockDevice::new(shm, self.cached_capacity_sectors);
                    let res = self
                        .vol
                        .list_installed_packages(&mut blk, &mut self.pkg_scratch);
                    self.cached_capacity_sectors = blk.capacity_sectors();
                    match res {
                        Ok(cnt) => {
                            let max_fit = USER_VFS_RPC_MAX_DATA / VFS_WIRE_INSTALLED_PKG_BYTES;
                            let n = cnt.min(max_fit);
                            let (_, data_win) = shm.rpc_header_and_data_mut();
                            for (i, pkg) in self.pkg_scratch[..n].iter().enumerate() {
                                let off = i * VFS_WIRE_INSTALLED_PKG_BYTES;
                                let _ = installed_pkg_to_wire(pkg).encode(
                                    &mut data_win[off..off + VFS_WIRE_INSTALLED_PKG_BYTES],
                                );
                            }
                            resp.result_u32 = n as u32;
                            resp.data_len = (n * VFS_WIRE_INSTALLED_PKG_BYTES) as u32;
                            fill_header_stats(&mut resp, self.vol.stats());
                        }
                        Err(e) => resp.status = map_lbp_err(e),
                    }
                }
                Err(code) => resp.status = code,
            },
            VfsRpcOp::InstallLbpFromPath => match self.ensure_mounted(shm, now_s) {
                Ok(()) => match req.path_str() {
                    Some(path) => {
                        let mut blk = IpcBlockDevice::new(shm, self.cached_capacity_sectors);
                        let res = self.vol.install_lbp_from_path(
                            &mut blk,
                            path,
                            &mut self.lbp_scratch,
                            req.host_arch_id,
                            now_s,
                        );
                        self.cached_capacity_sectors = blk.capacity_sectors();
                        match res {
                            Ok(info) => {
                                let (_, data_win) = shm.rpc_header_and_data_mut();
                                let _ = installed_pkg_to_wire(&info)
                                    .encode(&mut data_win[..VFS_WIRE_INSTALLED_PKG_BYTES]);
                                resp.data_len = VFS_WIRE_INSTALLED_PKG_BYTES as u32;
                                fill_header_stats(&mut resp, self.vol.stats());
                            }
                            Err(e) => resp.status = map_lbp_err(e),
                        }
                    }
                    None => resp.status = VFS_RPC_ERR_INVALID_PATH,
                },
                Err(code) => resp.status = code,
            },
            VfsRpcOp::InstallLbpBytes => match self.ensure_mounted(shm, now_s) {
                Ok(()) => {
                    let in_len = (req.data_len as usize).min(USER_VFS_RPC_MAX_DATA);
                    if in_len > self.lbp_scratch.len() {
                        resp.status = VFS_RPC_ERR_LBP_PAYLOAD_TOO_LARGE;
                    } else {
                        self.lbp_scratch[..in_len].copy_from_slice(
                            &shm.rpc_bytes()
                                [USER_VFS_RPC_HEADER_BYTES..USER_VFS_RPC_HEADER_BYTES + in_len],
                        );
                        let mut blk = IpcBlockDevice::new(shm, self.cached_capacity_sectors);
                        let res = self.vol.install_lbp_bytes(
                            &mut blk,
                            &self.lbp_scratch[..in_len],
                            req.host_arch_id,
                            now_s,
                        );
                        self.cached_capacity_sectors = blk.capacity_sectors();
                        match res {
                            Ok(info) => {
                                let (_, data_win) = shm.rpc_header_and_data_mut();
                                let _ = installed_pkg_to_wire(&info)
                                    .encode(&mut data_win[..VFS_WIRE_INSTALLED_PKG_BYTES]);
                                resp.data_len = VFS_WIRE_INSTALLED_PKG_BYTES as u32;
                                fill_header_stats(&mut resp, self.vol.stats());
                            }
                            Err(e) => resp.status = map_lbp_err(e),
                        }
                    }
                }
                Err(code) => resp.status = code,
            },
            VfsRpcOp::RemoveLbpPackage => match self.ensure_mounted(shm, now_s) {
                Ok(()) => match req.path_str() {
                    Some(pkg_id) => {
                        let mut blk = IpcBlockDevice::new(shm, self.cached_capacity_sectors);
                        let res = self.vol.remove_lbp_package(&mut blk, pkg_id);
                        self.cached_capacity_sectors = blk.capacity_sectors();
                        match res {
                            Ok(()) => fill_header_stats(&mut resp, self.vol.stats()),
                            Err(e) => resp.status = map_lbp_err(e),
                        }
                    }
                    None => resp.status = VFS_RPC_ERR_LBP_INVALID_ID,
                },
                Err(code) => resp.status = code,
            },
            VfsRpcOp::DebugCrash => unreachable!(),
        }

        let _ = resp.write_to_shm(shm.rpc_bytes_mut());
        resp.status
    }
}

liberate_service_main!(VfsDaemonState, VfsDaemonState::new_const());

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::boxed::Box;
    use alloc::vec::Vec;
    use liberate_sdk::VFS_RPC_ERR_SERVICE_RESTARTED;
    use services_vfs_server::{pkg::encode_lbp_package, RamBlockDisk, LBP_ARCH_S390X};

    fn serve_ramdisk_blk_ipc<const N: usize>(disk: &mut RamBlockDisk<N>, blk_shm: &mut [u8]) -> i32 {
        let Some(mut hdr) = VfsBlkShmHeader::read_from_shm(blk_shm) else {
            return VFS_RPC_ERR_BAD_PROTOCOL;
        };
        hdr.capacity_sectors = disk.capacity_sectors();
        match VfsBlkOp::from_u16(hdr.op) {
            Some(VfsBlkOp::QueryCapacity) => {
                hdr.status = 0;
                hdr.write_to_shm(blk_shm);
                0
            }
            Some(VfsBlkOp::ReadSectors) => {
                let bytes = (hdr.sector_count as usize) * SECTOR_SIZE;
                let res = disk.read_sectors(
                    hdr.start_lba,
                    &mut blk_shm[USER_VFS_BLK_HEADER_BYTES..USER_VFS_BLK_HEADER_BYTES + bytes],
                );
                hdr.status = if res.is_ok() { 0 } else { VFS_RPC_ERR_IO };
                hdr.write_to_shm(blk_shm);
                hdr.status
            }
            Some(VfsBlkOp::WriteSectorsFlush) => {
                let bytes = (hdr.sector_count as usize) * SECTOR_SIZE;
                let mut tmp = alloc::vec![0u8; bytes];
                tmp.copy_from_slice(
                    &blk_shm[USER_VFS_BLK_HEADER_BYTES..USER_VFS_BLK_HEADER_BYTES + bytes],
                );
                let res = disk.write_sectors_and_flush(hdr.start_lba, &tmp);
                hdr.status = if res.is_ok() { 0 } else { VFS_RPC_ERR_IO };
                hdr.write_to_shm(blk_shm);
                hdr.status
            }
            None => VFS_RPC_ERR_BAD_PROTOCOL,
        }
    }

    #[test]
    fn verify_step18a2_vfsd_rpc_24k_indirect_lbp_and_crash_only_restart_recovery() {
        let mut disk = Box::new(RamBlockDisk::<512>::new()); // 512 sectors = 256 KiB RAM Disk
        let mut daemon1 = Box::new(VfsDaemonState::new_const());
        let mut rpc_buf = Vec::new();
        let mut blk_buf = Vec::new();

        // 1. MountOrFormat + 寫入 24 KiB 間接區塊大檔
        let mut big_payload = alloc::vec![0u8; 24 * 1024];
        for (i, b) in big_payload.iter_mut().enumerate() {
            *b = ((i * 17 + 0x3D) & 0xFF) as u8;
        }

        let gen_after_write = {
            let mut blk_fn = |b: &mut [u8]| serve_ramdisk_blk_ipc(&mut *disk, b);
            ServiceShmContext::with_test_buffers(&mut rpc_buf, &mut blk_buf, &mut blk_fn, |shm| {
                let req = VfsRpcHeader::new_request(VfsRpcOp::MountOrFormat, 1, 1_797_700_000);
                req.write_to_shm(shm.rpc_bytes_mut());
                assert_eq!(daemon1.handle_rpc_turn(shm), VFS_RPC_OK);
                let r_mnt = VfsRpcHeader::read_from_shm(shm.rpc_bytes()).unwrap();
                assert!(r_mnt.mounted);
                assert!(r_mnt.generation >= 1);

                let mut mk = VfsRpcHeader::new_request(VfsRpcOp::Mkdir, 2, 1_797_700_001);
                assert!(mk.set_path("/home/docs"));
                mk.write_to_shm(shm.rpc_bytes_mut());
                assert_eq!(daemon1.handle_rpc_turn(shm), VFS_RPC_OK);

                let mut wr = VfsRpcHeader::new_request(VfsRpcOp::WriteFile, 3, 1_797_700_002);
                assert!(wr.set_path("/home/docs/big24k.bin"));
                wr.data_len = big_payload.len() as u32;
                wr.write_to_shm(shm.rpc_bytes_mut());
                shm.rpc_bytes_mut()
                    [USER_VFS_RPC_HEADER_BYTES..USER_VFS_RPC_HEADER_BYTES + big_payload.len()]
                    .copy_from_slice(&big_payload);
                assert_eq!(daemon1.handle_rpc_turn(shm), VFS_RPC_OK);
                let r_wr = VfsRpcHeader::read_from_shm(shm.rpc_bytes()).unwrap();
                assert!(r_wr.generation > r_mnt.generation);

                // 2. 注入 OP_DEBUG_CRASH 模擬舊行程 (PID N) 觸發硬體 #PF 崩潰
                let cr = VfsRpcHeader::new_request(VfsRpcOp::DebugCrash, 4, 1_797_700_003);
                cr.write_to_shm(shm.rpc_bytes_mut());
                assert_eq!(daemon1.handle_rpc_turn(shm), VFS_RPC_ERR_SERVICE_RESTARTED);
                assert!(shm.was_fault_injected());

                r_wr.generation
            })
        };

        // 3. 丟棄舊 daemon1，啟動全新零狀態 daemon2 (PID N+1)，不先發 Mount 直接讀檔驗證自癒重掛載
        drop(daemon1);
        let mut daemon2 = Box::new(VfsDaemonState::new_const());
        {
            let mut blk_fn = |b: &mut [u8]| serve_ramdisk_blk_ipc(&mut *disk, b);
            ServiceShmContext::with_test_buffers(&mut rpc_buf, &mut blk_buf, &mut blk_fn, |shm| {
                let mut rd = VfsRpcHeader::new_request(VfsRpcOp::ReadFileRange, 5, 1_797_700_010);
                assert!(rd.set_path("/home/docs/big24k.bin"));
                rd.offset = 0;
                rd.max_out_len = 32 * 1024;
                rd.write_to_shm(shm.rpc_bytes_mut());
                assert_eq!(daemon2.handle_rpc_turn(shm), VFS_RPC_OK);

                let r_rd = VfsRpcHeader::read_from_shm(shm.rpc_bytes()).unwrap();
                assert_eq!(r_rd.generation, gen_after_write);
                assert_eq!(r_rd.data_len as usize, big_payload.len());
                assert_eq!(
                    &shm.rpc_bytes()
                        [USER_VFS_RPC_HEADER_BYTES..USER_VFS_RPC_HEADER_BYTES + big_payload.len()],
                    &big_payload[..]
                );

                // 4. 驗證透過 InstallLbpBytes 安裝 Big-Endian s390x .lbp 封包並列出
                let man = b"id=ext.vfsd-demo\npersonality=lb-native\narch=s390x\nexec=/apps/bin/vfsd-demo.elf\nformat=elf64\nicon=sandbox\ngroup=standalone\ndesktop=false\npinned=false\nmulti_instance=true\nname.en-US=VFSD Demo\nname.zh-HK=VFSD \xE6\xB8\xAC\xE8\xA9\xA6\n";
                let fake_elf = [0x7F, b'E', b'L', b'F', 2, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
                let mut pkg_raw = alloc::vec![0u8; 1024];
                let plen = encode_lbp_package(
                    "ext.vfsd-demo",
                    "1.2.0",
                    LBP_ARCH_S390X,
                    0,
                    "vfsd-demo.elf",
                    man,
                    &fake_elf,
                    &mut pkg_raw,
                )
                .expect("encode lbp");

                let mut ins =
                    VfsRpcHeader::new_request(VfsRpcOp::InstallLbpBytes, 6, 1_797_700_020);
                ins.host_arch_id = LBP_ARCH_S390X;
                ins.data_len = plen as u32;
                ins.write_to_shm(shm.rpc_bytes_mut());
                shm.rpc_bytes_mut()[USER_VFS_RPC_HEADER_BYTES..USER_VFS_RPC_HEADER_BYTES + plen]
                    .copy_from_slice(&pkg_raw[..plen]);
                assert_eq!(daemon2.handle_rpc_turn(shm), VFS_RPC_OK);

                let ls =
                    VfsRpcHeader::new_request(VfsRpcOp::ListInstalledPackages, 7, 1_797_700_021);
                ls.write_to_shm(shm.rpc_bytes_mut());
                assert_eq!(daemon2.handle_rpc_turn(shm), VFS_RPC_OK);
                let r_ls = VfsRpcHeader::read_from_shm(shm.rpc_bytes()).unwrap();
                assert_eq!(r_ls.result_u32, 1);
                let wpkg = VfsWireInstalledPkg::decode(
                    &shm.rpc_bytes()[USER_VFS_RPC_HEADER_BYTES..],
                )
                .unwrap();
                assert_eq!(&wpkg.pkg_id[..wpkg.pkg_id_len as usize], b"ext.vfsd-demo");
                assert_eq!(wpkg.arch_id, LBP_ARCH_S390X);
            });
        }
        assert_eq!(daemon2.auto_remounts, 1);
    }
}
