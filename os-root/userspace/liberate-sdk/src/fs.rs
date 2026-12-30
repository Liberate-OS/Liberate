//! Liberate User-Space 受控檔案 I/O 套件（`#![no_std]`、100% `#![forbid(unsafe_code)]`）
//!
//! 透過既有 `SyscallId::IpcCall` (`"VFS1"`) 與共享信箱 `0x700..0xFA0` 區間與微核心溝通，
//! 由核心 `CSpace` 目錄能力圍欄驗證後直通 User-Space `sys-vfsd`（LBFS v2 CoW）落盤。

#![forbid(unsafe_code)]

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use abi::ipc_proto::{
    MAILBOX_OFF_VFS_DATA, MAILBOX_OFF_VFS_DATA_LEN, MAILBOX_OFF_VFS_FLAGS, MAILBOX_OFF_VFS_MAGIC,
    MAILBOX_OFF_VFS_OFFSET, MAILBOX_OFF_VFS_OP, MAILBOX_OFF_VFS_PATH, MAILBOX_OFF_VFS_PATH_LEN,
    MAILBOX_OFF_VFS_STATUS, MAILBOX_OFF_VFS_TOTAL_SIZE, MAILBOX_VFS_DATA_CAP, MAILBOX_VFS_PATH_CAP,
    CTRL_OPEN_PATH_CAP, USER_VFS_IPC_MAGIC, VFS_IPC_ERR_EACCES, VFS_IPC_ERR_EEXIST,
    VFS_IPC_ERR_EINVAL, VFS_IPC_ERR_EIO, VFS_IPC_ERR_ENAMETOOLONG, VFS_IPC_ERR_ENOENT,
    VFS_IPC_ERR_ENOSPC, VFS_IPC_ERR_ENOTEMPTY, VFS_IPC_KIND_DIR, VFS_IPC_OK, VFS_IPC_OP_DELETE,
    VFS_IPC_OP_LIST, VFS_IPC_OP_MKDIR, VFS_IPC_OP_READ, VFS_IPC_OP_RENAME, VFS_IPC_OP_STAT,
    VFS_IPC_OP_WRITE,
    VFS_IPC_WRITE_FLAG_TRUNCATE_AT_END,
};

use crate::syscall::{transact_vfs_mailbox_ipc, VFS_IPC_REGION_LEN, VFS_IPC_REGION_OFFSET};

const REL_MAGIC: usize = MAILBOX_OFF_VFS_MAGIC - VFS_IPC_REGION_OFFSET;
const REL_OP: usize = MAILBOX_OFF_VFS_OP - VFS_IPC_REGION_OFFSET;
const REL_STATUS: usize = MAILBOX_OFF_VFS_STATUS - VFS_IPC_REGION_OFFSET;
const REL_FLAGS: usize = MAILBOX_OFF_VFS_FLAGS - VFS_IPC_REGION_OFFSET;
const REL_OFFSET: usize = MAILBOX_OFF_VFS_OFFSET - VFS_IPC_REGION_OFFSET;
const REL_PATH_LEN: usize = MAILBOX_OFF_VFS_PATH_LEN - VFS_IPC_REGION_OFFSET;
const REL_DATA_LEN: usize = MAILBOX_OFF_VFS_DATA_LEN - VFS_IPC_REGION_OFFSET;
const REL_TOTAL_SIZE: usize = MAILBOX_OFF_VFS_TOTAL_SIZE - VFS_IPC_REGION_OFFSET;
const REL_PATH: usize = MAILBOX_OFF_VFS_PATH - VFS_IPC_REGION_OFFSET;
const REL_DATA: usize = MAILBOX_OFF_VFS_DATA - VFS_IPC_REGION_OFFSET;

/// 單檔案最大安全上限（與微核心 `MAX_LINUX_FILE_BYTES` 對齊）
pub const MAX_FS_FILE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FsError {
    NotFound,
    Io,
    PermissionDenied,
    InvalidInput,
    NoSpace,
    AlreadyExists,
    NameTooLong,
    DirectoryNotEmpty,
    InvalidUtf8,
    Protocol(i32),
}

impl FsError {
    pub const fn from_status(code: i32) -> Self {
        match code {
            VFS_IPC_ERR_ENOENT => Self::NotFound,
            VFS_IPC_ERR_EIO => Self::Io,
            VFS_IPC_ERR_EACCES => Self::PermissionDenied,
            VFS_IPC_ERR_EINVAL => Self::InvalidInput,
            VFS_IPC_ERR_ENOSPC => Self::NoSpace,
            VFS_IPC_ERR_EEXIST => Self::AlreadyExists,
            VFS_IPC_ERR_ENAMETOOLONG => Self::NameTooLong,
            VFS_IPC_ERR_ENOTEMPTY => Self::DirectoryNotEmpty,
            other => Self::Protocol(other),
        }
    }

    pub const fn short_label(self) -> &'static str {
        match self {
            Self::NotFound => "NOT FOUND (-2)",
            Self::Io => "VFS IO ERROR (-5)",
            Self::PermissionDenied => "CAP DENIED (-13)",
            Self::InvalidInput => "INVALID PATH (-22)",
            Self::NoSpace => "FILE TOO LARGE (-28)",
            Self::AlreadyExists => "ALREADY EXISTS (-17)",
            Self::NameTooLong => "PATH TOO LONG (-36)",
            Self::DirectoryNotEmpty => "DIR NOT EMPTY (-39)",
            Self::InvalidUtf8 => "INVALID UTF-8",
            Self::Protocol(_) => "VFS IPC ERROR",
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FsEntryKind {
    File,
    Dir,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirEntry {
    pub name: String,
    pub kind: FsEntryKind,
    pub size_bytes: u64,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FileMeta {
    pub kind: FsEntryKind,
    pub size_bytes: u64,
}

/// 檔案 IPC 傳輸層抽象（實機走共享信箱 + `SYS_IPC_CALL`，宿主測試可注入模擬後端）
pub trait VfsIpcTransport {
    fn transact(&mut self, region: &mut [u8]) -> i64;
}

pub struct LiveVfsTransport;

impl VfsIpcTransport for LiveVfsTransport {
    fn transact(&mut self, region: &mut [u8]) -> i64 {
        transact_vfs_mailbox_ipc(region)
    }
}

#[inline]
fn rd_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn rd_i32(buf: &[u8], off: usize) -> i32 {
    rd_u32(buf, off) as i32
}

#[inline]
fn wr_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn prepare_request(
    region: &mut [u8],
    op: u32,
    path: &str,
    offset: u32,
    flags: u32,
    payload: &[u8],
) -> Result<(), FsError> {
    let pb = path.as_bytes();
    if pb.is_empty() {
        return Err(FsError::InvalidInput);
    }
    if pb.len() > MAILBOX_VFS_PATH_CAP {
        return Err(FsError::NameTooLong);
    }
    if payload.len() > MAILBOX_VFS_DATA_CAP {
        return Err(FsError::InvalidInput);
    }
    region.fill(0);
    wr_u32(region, REL_MAGIC, USER_VFS_IPC_MAGIC);
    wr_u32(region, REL_OP, op);
    wr_u32(region, REL_FLAGS, flags);
    wr_u32(region, REL_OFFSET, offset);
    wr_u32(region, REL_PATH_LEN, pb.len() as u32);
    wr_u32(region, REL_DATA_LEN, payload.len() as u32);
    region[REL_PATH..REL_PATH + pb.len()].copy_from_slice(pb);
    if !payload.is_empty() {
        region[REL_DATA..REL_DATA + payload.len()].copy_from_slice(payload);
    }
    Ok(())
}

fn check_status(region: &[u8], raw_ret: i64) -> Result<(usize, u32, u32), FsError> {
    let status = rd_i32(region, REL_STATUS);
    if status != VFS_IPC_OK {
        return Err(FsError::from_status(status));
    }
    if raw_ret < 0 {
        return Err(FsError::from_status(raw_ret as i32));
    }
    let dlen = rd_u32(region, REL_DATA_LEN) as usize;
    let total = rd_u32(region, REL_TOTAL_SIZE);
    let flags = rd_u32(region, REL_FLAGS);
    Ok((dlen, total, flags))
}

/// 查詢指定受控路徑之類型與位元組大小
pub fn stat_with<T: VfsIpcTransport>(transport: &mut T, path: &str) -> Result<FileMeta, FsError> {
    let mut region = vec![0u8; VFS_IPC_REGION_LEN];
    prepare_request(&mut region, VFS_IPC_OP_STAT, path, 0, 0, &[])?;
    let ret = transport.transact(&mut region);
    let (_, total, kind_bits) = check_status(&region, ret)?;
    let kind = if kind_bits == VFS_IPC_KIND_DIR {
        FsEntryKind::Dir
    } else {
        FsEntryKind::File
    };
    Ok(FileMeta {
        kind,
        size_bytes: total as u64,
    })
}

/// 列出指定受控目錄（例如 `"/home"` 或 `"/tmp"`）之所有項目（自動多頁游標分頁，突破單頁信箱上限）
pub fn list_dir_with<T: VfsIpcTransport>(
    transport: &mut T,
    path: &str,
) -> Result<Vec<DirEntry>, FsError> {
    let mut region = vec![0u8; VFS_IPC_REGION_LEN];
    let mut out = Vec::new();
    let mut cursor = 0usize;

    loop {
        prepare_request(&mut region, VFS_IPC_OP_LIST, path, cursor as u32, 0, &[])?;
        let ret = transport.transact(&mut region);
        let (dlen, total_u32, _) = check_status(&region, ret)?;
        let take = dlen.min(MAILBOX_VFS_DATA_CAP);
        let text = core::str::from_utf8(&region[REL_DATA..REL_DATA + take])
            .map_err(|_| FsError::InvalidUtf8)?;

        let mut page_count = 0usize;
        for line in text.lines() {
            if line.is_empty() {
                continue;
            }
            let mut parts = line.splitn(3, ' ');
            let Some(kind_tok) = parts.next() else {
                continue;
            };
            let Some(size_tok) = parts.next() else {
                continue;
            };
            let Some(name_tok) = parts.next() else {
                continue;
            };
            if name_tok.is_empty() {
                continue;
            }
            let kind = if kind_tok == "D" {
                FsEntryKind::Dir
            } else {
                FsEntryKind::File
            };
            let size_bytes = size_tok.parse::<u64>().unwrap_or(0);
            out.push(DirEntry {
                name: String::from(name_tok),
                kind,
                size_bytes,
            });
            page_count += 1;
        }
        cursor = cursor.saturating_add(page_count);
        let total = total_u32 as usize;
        if page_count == 0 || total == 0 || cursor >= total {
            break;
        }
    }
    Ok(out)
}

/// 階段 27A-2c：串流分塊讀取（最高單次 `MAILBOX_VFS_DATA_CAP` 位元組），回傳 `(實讀數, 檔案總長度)`
pub fn read_chunk_with<T: VfsIpcTransport>(
    transport: &mut T,
    path: &str,
    offset: u32,
    out: &mut [u8],
) -> Result<(usize, u32), FsError> {
    let mut region = vec![0u8; VFS_IPC_REGION_LEN];
    prepare_request(&mut region, VFS_IPC_OP_READ, path, offset, 0, &[])?;
    let ret = transport.transact(&mut region);
    let (dlen, total_u32, _) = check_status(&region, ret)?;
    let take = dlen.min(MAILBOX_VFS_DATA_CAP).min(out.len());
    out[..take].copy_from_slice(&region[REL_DATA..REL_DATA + take]);
    Ok((take, total_u32))
}

/// 階段 27A-2c：串流分塊寫入（單次不超過 `MAILBOX_VFS_DATA_CAP` 位元組），回傳 `(實寫數, 寫入後總長度)`
pub fn write_chunk_with<T: VfsIpcTransport>(
    transport: &mut T,
    path: &str,
    offset: u32,
    data: &[u8],
    truncate_at_end: bool,
) -> Result<(usize, u32), FsError> {
    if data.len() > MAILBOX_VFS_DATA_CAP {
        return Err(FsError::InvalidInput);
    }
    let mut region = vec![0u8; VFS_IPC_REGION_LEN];
    let flags = if truncate_at_end {
        VFS_IPC_WRITE_FLAG_TRUNCATE_AT_END
    } else {
        0
    };
    prepare_request(&mut region, VFS_IPC_OP_WRITE, path, offset, flags, data)?;
    let ret = transport.transact(&mut region);
    let (written, total_u32, _) = check_status(&region, ret)?;
    Ok((written, total_u32))
}

/// 完整讀取指定受控檔案之原始位元組（自動 2 KiB 分塊讀取，最高支援 64 KiB）
pub fn read_bytes_with<T: VfsIpcTransport>(
    transport: &mut T,
    path: &str,
) -> Result<Vec<u8>, FsError> {
    let mut region = vec![0u8; VFS_IPC_REGION_LEN];
    let mut out = Vec::new();
    let mut offset = 0usize;

    loop {
        prepare_request(&mut region, VFS_IPC_OP_READ, path, offset as u32, 0, &[])?;
        let ret = transport.transact(&mut region);
        let (dlen, total_u32, _) = check_status(&region, ret)?;
        let take = dlen.min(MAILBOX_VFS_DATA_CAP);
        let total = (total_u32 as usize).min(MAX_FS_FILE_BYTES);
        if out.is_empty() && total > 0 {
            out.reserve(total);
        }
        if take == 0 {
            break;
        }
        out.extend_from_slice(&region[REL_DATA..REL_DATA + take]);
        offset = offset.saturating_add(take);
        if offset >= total || offset >= MAX_FS_FILE_BYTES {
            break;
        }
    }
    Ok(out)
}

/// 讀取指定受控檔案並解碼為 UTF-8 字串
pub fn read_to_string_with<T: VfsIpcTransport>(
    transport: &mut T,
    path: &str,
) -> Result<String, FsError> {
    let bytes = read_bytes_with(transport, path)?;
    String::from_utf8(bytes).map_err(|_| FsError::InvalidUtf8)
}

/// 覆寫指定受控檔案並同步落盤至 `sys-vfsd`（自動 2 KiB 分塊並於末塊截斷，支援 0 位元組空檔）
pub fn write_file_with<T: VfsIpcTransport>(
    transport: &mut T,
    path: &str,
    data: &[u8],
) -> Result<usize, FsError> {
    if data.len() > MAX_FS_FILE_BYTES {
        return Err(FsError::NoSpace);
    }
    let mut region = vec![0u8; VFS_IPC_REGION_LEN];
    if data.is_empty() {
        prepare_request(
            &mut region,
            VFS_IPC_OP_WRITE,
            path,
            0,
            VFS_IPC_WRITE_FLAG_TRUNCATE_AT_END,
            &[],
        )?;
        let ret = transport.transact(&mut region);
        let _ = check_status(&region, ret)?;
        return Ok(0);
    }

    let mut offset = 0usize;
    while offset < data.len() {
        let end = (offset + MAILBOX_VFS_DATA_CAP).min(data.len());
        let flags = if end == data.len() {
            VFS_IPC_WRITE_FLAG_TRUNCATE_AT_END
        } else {
            0
        };
        prepare_request(
            &mut region,
            VFS_IPC_OP_WRITE,
            path,
            offset as u32,
            flags,
            &data[offset..end],
        )?;
        let ret = transport.transact(&mut region);
        let (written, _, _) = check_status(&region, ret)?;
        if written == 0 {
            return Err(FsError::Io);
        }
        offset = offset.saturating_add(written);
    }
    Ok(offset)
}

/// 列出受控目錄項目（例如 `list_dir("/home")`）
pub fn list_dir(path: &str) -> Result<Vec<DirEntry>, FsError> {
    let mut live = LiveVfsTransport;
    list_dir_with(&mut live, path)
}

/// 讀取受控檔案為位元組向量
pub fn read_bytes(path: &str) -> Result<Vec<u8>, FsError> {
    let mut live = LiveVfsTransport;
    read_bytes_with(&mut live, path)
}

/// 讀取受控文字檔為 UTF-8 `String`
pub fn read_to_string(path: &str) -> Result<String, FsError> {
    let mut live = LiveVfsTransport;
    read_to_string_with(&mut live, path)
}

/// 寫入受控檔案至 `sys-vfsd` 並自動觸發桌面檔案總管刷新
pub fn write_file(path: &str, data: &[u8]) -> Result<usize, FsError> {
    let mut live = LiveVfsTransport;
    write_file_with(&mut live, path, data)
}

/// 查詢受控路徑元資料（目錄／檔案與大小）
pub fn stat(path: &str) -> Result<FileMeta, FsError> {
    let mut live = LiveVfsTransport;
    stat_with(&mut live, path)
}

/// 於受控能力子樹內建立新目錄（例如 `"/home/docs"`）
pub fn create_dir_with<T: VfsIpcTransport>(transport: &mut T, path: &str) -> Result<(), FsError> {
    let mut region = vec![0u8; VFS_IPC_REGION_LEN];
    prepare_request(&mut region, VFS_IPC_OP_MKDIR, path, 0, 0, &[])?;
    let ret = transport.transact(&mut region);
    let _ = check_status(&region, ret)?;
    Ok(())
}

/// 刪除受控能力子樹內之檔案或空目錄（核心嚴拒刪除 `/`、`/home`、`/tmp`）
pub fn remove_with<T: VfsIpcTransport>(transport: &mut T, path: &str) -> Result<(), FsError> {
    let mut region = vec![0u8; VFS_IPC_REGION_LEN];
    prepare_request(&mut region, VFS_IPC_OP_DELETE, path, 0, 0, &[])?;
    let ret = transport.transact(&mut region);
    let _ = check_status(&region, ret)?;
    Ok(())
}

/// 於受控能力子樹內重新命名／移動檔案（來源與目標皆受核心 CSpace 雙重檢查）
pub fn rename_with<T: VfsIpcTransport>(
    transport: &mut T,
    from: &str,
    to: &str,
) -> Result<(), FsError> {
    let tb = to.as_bytes();
    if tb.is_empty() {
        return Err(FsError::InvalidInput);
    }
    if tb.len() > MAILBOX_VFS_PATH_CAP {
        return Err(FsError::NameTooLong);
    }
    let mut region = vec![0u8; VFS_IPC_REGION_LEN];
    prepare_request(&mut region, VFS_IPC_OP_RENAME, from, 0, 0, tb)?;
    let ret = transport.transact(&mut region);
    let _ = check_status(&region, ret)?;
    Ok(())
}

/// 建立受控目錄
pub fn create_dir(path: &str) -> Result<(), FsError> {
    let mut live = LiveVfsTransport;
    create_dir_with(&mut live, path)
}

/// 刪除受控檔案或空目錄
pub fn remove(path: &str) -> Result<(), FsError> {
    let mut live = LiveVfsTransport;
    remove_with(&mut live, path)
}

/// 重新命名受控檔案
pub fn rename(from: &str, to: &str) -> Result<(), FsError> {
    let mut live = LiveVfsTransport;
    rename_with(&mut live, from, to)
}

/// 從 4 KiB 擴展控制頁讀取微核心傳入之啟動目標檔案路徑
pub fn initial_open_path() -> Option<String> {
    let mut buf = [0u8; CTRL_OPEN_PATH_CAP];
    let n = crate::syscall::read_ctrl_open_path(&mut buf);
    if n == 0 {
        return None;
    }
    core::str::from_utf8(&buf[..n])
        .ok()
        .filter(|s| !s.is_empty())
        .map(String::from)
}
