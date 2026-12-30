//! 階段 16C-2：Win32 PE32+ 真實區段與 IAT 匯入表解析＋安全 Microsoft x64 API 跳板（`#![forbid(unsafe_code)]`）

extern crate alloc;

use abi::ipc_proto::{
    USER_ABI_HEAP_SIZE, USER_ABI_HEAP_VADDR, USER_WIN_CANVAS_HEIGHT, USER_WIN_CANVAS_WIDTH,
};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::linux_abi::{
    resolve_confined_path, PathAccessClass, SandboxVfsBackend, UserMemAccess, LINUX_ENOENT,
};
use crate::vmm::MapPerms;

/// 未映射之 Win32 Thunk 陷阱位址區間（每槽 16 位元組，最多 64 個 API 綁定）
pub const WIN32_THUNK_BASE: u64 = 0x00FF_0000;
pub const WIN32_THUNK_STRIDE: u64 = 16;
pub const MAX_WIN32_THUNKS: usize = 512;
pub const WIN32_THUNK_END: u64 = WIN32_THUNK_BASE + (MAX_WIN32_THUNKS as u64) * WIN32_THUNK_STRIDE;

pub const WIN32_INVALID_HANDLE_VALUE: u64 = u64::MAX;
pub const WIN32_STD_INPUT_HANDLE: i32 = -10;
pub const WIN32_STD_OUTPUT_HANDLE: i32 = -11;
pub const WIN32_STD_ERROR_HANDLE: i32 = -12;

pub const WIN32_HANDLE_STDIN: u64 = 0x100;
pub const WIN32_HANDLE_STDOUT: u64 = 0x101;
pub const WIN32_HANDLE_STDERR: u64 = 0x102;
pub const WIN32_HANDLE_HEAP: u64 = 0x200;

pub const WIN32_GENERIC_READ: u32 = 0x8000_0000;
pub const WIN32_GENERIC_WRITE: u32 = 0x4000_0000;
pub const WIN32_CREATE_ALWAYS: u32 = 2;
pub const WIN32_OPEN_EXISTING: u32 = 3;
pub const WIN32_OPEN_ALWAYS: u32 = 4;

pub const WIN32_DRIVE_UNKNOWN: u64 = 0;
pub const WIN32_DRIVE_NO_ROOT_DIR: u64 = 1;
pub const WIN32_DRIVE_REMOVABLE: u64 = 2;
pub const WIN32_DRIVE_FIXED: u64 = 3;
pub const WIN32_DRIVE_REMOTE: u64 = 4;
pub const WIN32_DRIVE_CDROM: u64 = 5;
pub const WIN32_DRIVE_RAMDISK: u64 = 6;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Win32ApiKind {
    GetStdHandle,
    WriteFile,
    ReadFile,
    CreateFileA,
    CloseHandle,
    GetLogicalDrives,
    GetDriveTypeA,
    VirtualAlloc,
    VirtualFree,
    GetProcessHeap,
    HeapAlloc,
    HeapFree,
    GetCurrentProcessId,
    GetTickCount,
    GetTickCount64,
    Sleep,
    ExitProcess,
    MessageBoxA,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeSectionSpec {
    pub name: String,
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_offset: u32,
    pub raw_size: u32,
    pub perms: MapPerms,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeImportBinding {
    pub dll: String,
    pub symbol: String,
    pub iat_vaddr: u64,
    pub thunk_vaddr: u64,
    pub api: Win32ApiKind,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PeBitness {
    Pe32,
    Pe32Plus,
}

#[derive(Clone, Debug)]
pub struct ParsedPe32PlusImage {
    pub bitness: PeBitness,
    pub image_base: u64,
    pub entry_vaddr: u64,
    pub sections: Vec<PeSectionSpec>,
    pub imports: Vec<PeImportBinding>,
}

/// 32-bit Win32 `stdcall` API 之堆疊參數個數（供被呼叫方清理 `esp += 4 + argc * 4`）
pub const fn win32_stdcall_stack_arg_count(api: Win32ApiKind) -> usize {
    match api {
        Win32ApiKind::GetProcessHeap
        | Win32ApiKind::GetCurrentProcessId
        | Win32ApiKind::GetTickCount
        | Win32ApiKind::GetTickCount64
        | Win32ApiKind::GetLogicalDrives
        | Win32ApiKind::Unknown => 0,
        Win32ApiKind::GetStdHandle
        | Win32ApiKind::CloseHandle
        | Win32ApiKind::Sleep
        | Win32ApiKind::GetDriveTypeA
        | Win32ApiKind::ExitProcess => 1,
        Win32ApiKind::VirtualFree | Win32ApiKind::HeapAlloc | Win32ApiKind::HeapFree => 3,
        Win32ApiKind::VirtualAlloc | Win32ApiKind::MessageBoxA => 4,
        Win32ApiKind::WriteFile | Win32ApiKind::ReadFile => 5,
        Win32ApiKind::CreateFileA => 7,
    }
}

fn read_u16_le(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
}
fn read_u32_le(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}
fn read_u64_le(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(off..off + 8)?.try_into().ok()?))
}

fn rva_to_file_offset(sections: &[PeSectionSpec], rva: u32) -> Option<usize> {
    for s in sections {
        let span = s.virtual_size.max(s.raw_size);
        if rva >= s.virtual_address && rva < s.virtual_address.saturating_add(span) {
            let delta = rva - s.virtual_address;
            if delta < s.raw_size {
                return Some((s.raw_offset + delta) as usize);
            }
        }
    }
    None
}

fn read_cstr_at(b: &[u8], off: usize, max_len: usize) -> Option<String> {
    let slice = b.get(off..)?;
    let limit = slice.len().min(max_len);
    let end = slice[..limit].iter().position(|&c| c == 0)?;
    core::str::from_utf8(&slice[..end]).ok().map(String::from)
}

pub fn classify_win32_api(dll: &str, sym: &str) -> Win32ApiKind {
    if dll.eq_ignore_ascii_case("kernel32.dll") {
        match sym {
            "GetStdHandle" => Win32ApiKind::GetStdHandle,
            "WriteFile" => Win32ApiKind::WriteFile,
            "ReadFile" => Win32ApiKind::ReadFile,
            "CreateFileA" => Win32ApiKind::CreateFileA,
            "CloseHandle" => Win32ApiKind::CloseHandle,
            "GetLogicalDrives" => Win32ApiKind::GetLogicalDrives,
            "GetDriveTypeA" => Win32ApiKind::GetDriveTypeA,
            "VirtualAlloc" => Win32ApiKind::VirtualAlloc,
            "VirtualFree" => Win32ApiKind::VirtualFree,
            "GetProcessHeap" => Win32ApiKind::GetProcessHeap,
            "HeapAlloc" => Win32ApiKind::HeapAlloc,
            "HeapFree" => Win32ApiKind::HeapFree,
            "GetCurrentProcessId" => Win32ApiKind::GetCurrentProcessId,
            "GetTickCount" => Win32ApiKind::GetTickCount,
            "GetTickCount64" => Win32ApiKind::GetTickCount64,
            "Sleep" => Win32ApiKind::Sleep,
            "ExitProcess" => Win32ApiKind::ExitProcess,
            _ => Win32ApiKind::Unknown,
        }
    } else if dll.eq_ignore_ascii_case("user32.dll") {
        match sym {
            "MessageBoxA" => Win32ApiKind::MessageBoxA,
            _ => Win32ApiKind::Unknown,
        }
    } else {
        Win32ApiKind::Unknown
    }
}

/// 統一解析 PE32（`0x10B`, i386 32-bit, 4-byte IAT）與 PE32+（`0x20B`, x86_64 64-bit, 8-byte IAT）
pub fn parse_pe_image_and_imports(raw: &[u8]) -> Result<ParsedPe32PlusImage, &'static str> {
    if raw.len() < 0x100 || &raw[0..2] != b"MZ" {
        return Err("pe: invalid MZ header");
    }
    let pe_off = read_u32_le(raw, 0x3C).ok_or("pe: missing e_lfanew")? as usize;
    if raw.get(pe_off..pe_off + 4) != Some(b"PE\0\0") {
        return Err("pe: missing PE signature");
    }
    let coff_off = pe_off + 4;
    let machine = read_u16_le(raw, coff_off).ok_or("pe: truncated COFF")?;
    let num_sections = read_u16_le(raw, coff_off + 2).ok_or("pe: missing num_sections")? as usize;
    let opt_size = read_u16_le(raw, coff_off + 16).ok_or("pe: missing opt_size")? as usize;
    let opt_off = coff_off + 20;
    if opt_size < 112 || raw.len() < opt_off + opt_size {
        return Err("pe: optional header too small");
    }
    let opt_magic = read_u16_le(raw, opt_off).ok_or("pe: missing optional magic")?;

    let (bitness, entry_rva, image_base, import_dir_rva) = match (machine, opt_magic) {
        (0x014C, 0x10B) => {
            let entry = read_u32_le(raw, opt_off + 16).ok_or("pe32: missing entry RVA")?;
            let base = read_u32_le(raw, opt_off + 28).ok_or("pe32: missing ImageBase")? as u64;
            let num_rvas = read_u32_le(raw, opt_off + 92).unwrap_or(0);
            let imp_rva = if num_rvas >= 2 {
                read_u32_le(raw, opt_off + 96 + 8).unwrap_or(0)
            } else {
                0
            };
            (PeBitness::Pe32, entry, base, imp_rva)
        }
        (0x8664, 0x20B) => {
            if opt_size < 128 {
                return Err("pe32+: optional header too small");
            }
            let entry = read_u32_le(raw, opt_off + 16).ok_or("pe32+: missing entry RVA")?;
            let base = read_u64_le(raw, opt_off + 24).ok_or("pe32+: missing ImageBase")?;
            let num_rvas = read_u32_le(raw, opt_off + 108).unwrap_or(0);
            let imp_rva = if num_rvas >= 2 {
                read_u32_le(raw, opt_off + 112 + 8).unwrap_or(0)
            } else {
                0
            };
            (PeBitness::Pe32Plus, entry, base, imp_rva)
        }
        _ => return Err("pe: unsupported machine/magic (expected i386/0x10B or amd64/0x20B)"),
    };

    let sec_table_off = opt_off + opt_size;
    let mut sections = Vec::new();
    for i in 0..num_sections.min(16) {
        let so = sec_table_off + i * 40;
        if so + 40 > raw.len() {
            return Err("pe: truncated section header");
        }
        let name_raw = &raw[so..so + 8];
        let name_end = name_raw.iter().position(|&c| c == 0).unwrap_or(8);
        let name = String::from(core::str::from_utf8(&name_raw[..name_end]).unwrap_or(".sec"));
        let virtual_size = read_u32_le(raw, so + 8).unwrap_or(0);
        let virtual_address = read_u32_le(raw, so + 12).unwrap_or(0);
        let raw_size = read_u32_le(raw, so + 16).unwrap_or(0);
        let raw_offset = read_u32_le(raw, so + 20).unwrap_or(0);
        let ch = read_u32_le(raw, so + 36).unwrap_or(0);

        let exec = (ch & 0x2000_0000) != 0;
        let write = (ch & 0x8000_0000) != 0;
        if exec && write {
            return Err("pe: section violates W^X (R|W|X)");
        }
        let perms = if exec {
            MapPerms::USER.union(MapPerms::READ).union(MapPerms::EXEC)
        } else if write {
            MapPerms::USER.union(MapPerms::READ).union(MapPerms::WRITE)
        } else {
            MapPerms::USER.union(MapPerms::READ)
        };

        sections.push(PeSectionSpec {
            name,
            virtual_address,
            virtual_size,
            raw_offset,
            raw_size,
            perms,
        });
    }

    let iat_stride: usize = if bitness == PeBitness::Pe32 { 4 } else { 8 };
    let mut imports = Vec::new();
    if import_dir_rva != 0 {
        if let Some(mut desc_off) = rva_to_file_offset(&sections, import_dir_rva) {
            while desc_off + 20 <= raw.len() && imports.len() < MAX_WIN32_THUNKS {
                let orig_first_thunk = read_u32_le(raw, desc_off).unwrap_or(0);
                let name_rva = read_u32_le(raw, desc_off + 12).unwrap_or(0);
                let first_thunk = read_u32_le(raw, desc_off + 16).unwrap_or(0);
                if orig_first_thunk == 0 && name_rva == 0 && first_thunk == 0 {
                    break;
                }
                if let Some(dll_off) = rva_to_file_offset(&sections, name_rva) {
                    if let Some(dll_name) = read_cstr_at(raw, dll_off, 64) {
                        let lookup_rva = if orig_first_thunk != 0 {
                            orig_first_thunk
                        } else {
                            first_thunk
                        };
                        if let Some(mut thunk_file_off) = rva_to_file_offset(&sections, lookup_rva) {
                            let mut idx = 0u64;
                            while thunk_file_off + iat_stride <= raw.len()
                                && imports.len() < MAX_WIN32_THUNKS
                            {
                                let (is_zero, is_ord, ord_or_rva) = if bitness == PeBitness::Pe32 {
                                    let e = read_u32_le(raw, thunk_file_off).unwrap_or(0);
                                    (e == 0, (e & 0x8000_0000) != 0, e & 0x7FFF_FFFF)
                                } else {
                                    let e = read_u64_le(raw, thunk_file_off).unwrap_or(0);
                                    (e == 0, (e & (1u64 << 63)) != 0, e as u32)
                                };
                                if is_zero {
                                    break;
                                }
                                let sym_name = if is_ord {
                                    format!("#{}", ord_or_rva & 0xFFFF)
                                } else if let Some(ibn_off) =
                                    rva_to_file_offset(&sections, ord_or_rva.wrapping_add(2))
                                {
                                    read_cstr_at(raw, ibn_off, 64)
                                        .unwrap_or_else(|| String::from("?"))
                                } else {
                                    String::from("?")
                                };
                                let thunk_idx = imports.len() as u64;
                                let api = classify_win32_api(&dll_name, &sym_name);
                                imports.push(PeImportBinding {
                                    dll: dll_name.clone(),
                                    symbol: sym_name,
                                    iat_vaddr: image_base
                                        .wrapping_add(first_thunk as u64 + idx * (iat_stride as u64)),
                                    thunk_vaddr: WIN32_THUNK_BASE + thunk_idx * WIN32_THUNK_STRIDE,
                                    api,
                                });
                                thunk_file_off += iat_stride;
                                idx += 1;
                            }
                        }
                    }
                }
                desc_off += 20;
            }
        }
    }

    Ok(ParsedPe32PlusImage {
        bitness,
        image_base,
        entry_vaddr: image_base.wrapping_add(entry_rva as u64),
        sections,
        imports,
    })
}

/// 向下相容別名：同時接受 PE32 (`0x10B`) 與 PE32+ (`0x20B`)
pub fn parse_pe32plus_image_and_imports(raw: &[u8]) -> Result<ParsedPe32PlusImage, &'static str> {
    parse_pe_image_and_imports(raw)
}

/// 擷取 Windows 路徑（含 `\\.\X:`、`\??\X:`）之磁碟機代號
pub fn win32_drive_letter_from_path(win_path: &str) -> Option<char> {
    let trimmed = win_path.trim();
    let after_dev = if let Some(rest) = trimmed
        .strip_prefix(r"\\.\")
        .or_else(|| trimmed.strip_prefix("//./"))
        .or_else(|| trimmed.strip_prefix(r"\??\"))
    {
        rest
    } else {
        trimmed
    };
    let bytes = after_dev.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        Some((bytes[0] as char).to_ascii_uppercase())
    } else {
        None
    }
}

/// 將 Windows 路徑正規化並套用 Capability 目錄沙盒：
/// - `A:` / `B:` -> `/Volumes/FloppyA` / `/Volumes/FloppyB`（軟碟機）
/// - `D:` -> `/Volumes/Optical0`（光碟機，唯讀）
/// - `E:` -> `/Volumes/SD0`（SD 記憶卡）
/// - `C:` / 相對路徑 -> `/home` 沙盒隔離
pub fn translate_win32_confined_path(win_path: &str) -> Result<String, i64> {
    let trimmed = win_path.trim();
    if let Some(letter) = win32_drive_letter_from_path(trimmed) {
        if matches!(letter, 'A' | 'B' | 'D' | 'E') {
            return services_vfs_server::removable::RemovableVolumeManager::translate_win32_removable_path(trimmed)
                .ok_or(crate::linux_abi::LINUX_EACCES);
        }
    }
    let stripped = if trimmed.len() >= 2 && trimmed.as_bytes()[1] == b':' {
        &trimmed[2..]
    } else {
        trimmed
    };
    let unix_like: String = stripped
        .chars()
        .map(|c| if c == '\\' { '/' } else { c })
        .collect();
    let (canon, cls) = resolve_confined_path("/home", &unix_like)?;
    match cls {
        PathAccessClass::WritableSandbox => Ok(canon),
        PathAccessClass::VirtualReadOnly => Err(crate::linux_abi::LINUX_EACCES),
    }
}

#[derive(Clone, Debug)]
struct Win32FileHandle {
    path: String,
    readable: bool,
    writable: bool,
    dirty: bool,
    offset: usize,
    data: Vec<u8>,
}

/// 單一 Win32 PE32+ 行程之 API 跳板與句柄表狀態
pub struct Win32PersonalityState {
    pub pid: u32,
    pub is_pe32: bool,
    pub bindings: Vec<PeImportBinding>,
    pub heap_cursor: u64,
    pub api_calls_handled: u32,
    pub console_buf: Vec<u8>,
    pub console_dirty: bool,
    pub logical_drives_mask: u32,
    handles: Vec<Option<Win32FileHandle>>,
}

impl Win32PersonalityState {
    pub fn new(pid: u32) -> Self {
        Self {
            pid,
            is_pe32: false,
            bindings: Vec::new(),
            heap_cursor: USER_ABI_HEAP_VADDR,
            api_calls_handled: 0,
            console_buf: Vec::new(),
            console_dirty: false,
            logical_drives_mask: 1u32 << 2, // C: 系統磁碟預設存在
            handles: alloc::vec![None; 16],
        }
    }

    #[inline]
    pub fn set_logical_drives_mask(&mut self, mask: u32) {
        self.logical_drives_mask = mask | (1u32 << 2);
    }

    pub fn console_str(&self) -> &str {
        core::str::from_utf8(&self.console_buf).unwrap_or("")
    }

    pub fn take_console_dirty(&mut self) -> bool {
        let d = self.console_dirty;
        self.console_dirty = false;
        d
    }

    fn append_console(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        self.console_buf.extend_from_slice(bytes);
        if self.console_buf.len() > 2048 {
            let excess = self.console_buf.len() - 2048;
            self.console_buf.drain(0..excess);
        }
        self.console_dirty = true;
    }

    pub fn resolve_thunk(&self, fault_vaddr: u64) -> Option<Win32ApiKind> {
        if fault_vaddr < WIN32_THUNK_BASE || fault_vaddr >= WIN32_THUNK_END {
            return None;
        }
        let delta = fault_vaddr - WIN32_THUNK_BASE;
        if (delta % WIN32_THUNK_STRIDE) != 0 {
            return None;
        }
        let idx = (delta / WIN32_THUNK_STRIDE) as usize;
        self.bindings.get(idx).map(|b| b.api)
    }

    pub fn flush_all<V: SandboxVfsBackend>(&mut self, vfs: &mut V) {
        for slot in &mut self.handles {
            if let Some(h) = slot.as_mut() {
                if h.dirty && vfs.vfs_write_file(&h.path, &h.data).is_ok() {
                    h.dirty = false;
                }
            }
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Win32ThunkOutcome {
    Continue(u64),
    Yielded(u64),
    Exited(i64),
}

/// 依 Microsoft x64 呼叫慣例（`args = [rcx, rdx, r8, r9, stack5, stack6, stack7]`）分派安全 Win32 API 跳板
pub fn dispatch_win32_thunk<M: UserMemAccess, V: SandboxVfsBackend>(
    state: &mut Win32PersonalityState,
    api: Win32ApiKind,
    args: [u64; 7],
    host_tick: u32,
    mem: &M,
    vfs: &mut V,
) -> Win32ThunkOutcome {
    state.api_calls_handled = state.api_calls_handled.saturating_add(1);

    match api {
        Win32ApiKind::GetStdHandle => {
            let h = match args[0] as i32 {
                WIN32_STD_INPUT_HANDLE => WIN32_HANDLE_STDIN,
                WIN32_STD_OUTPUT_HANDLE => WIN32_HANDLE_STDOUT,
                WIN32_STD_ERROR_HANDLE => WIN32_HANDLE_STDERR,
                _ => WIN32_INVALID_HANDLE_VALUE,
            };
            Win32ThunkOutcome::Continue(h)
        }
        Win32ApiKind::GetCurrentProcessId => Win32ThunkOutcome::Continue(state.pid as u64),
        Win32ApiKind::GetTickCount => Win32ThunkOutcome::Continue(((host_tick as u64) * 16) & 0xFFFF_FFFF),
        Win32ApiKind::GetTickCount64 => Win32ThunkOutcome::Continue((host_tick as u64) * 16),
        Win32ApiKind::Sleep => Win32ThunkOutcome::Yielded(0),
        Win32ApiKind::ExitProcess => {
            state.flush_all(vfs);
            Win32ThunkOutcome::Exited(args[0] as u32 as i64)
        }
        Win32ApiKind::GetProcessHeap => Win32ThunkOutcome::Continue(WIN32_HANDLE_HEAP),
        Win32ApiKind::VirtualAlloc => {
            let sz = (args[1] as usize).max(1);
            let aligned_sz = (sz + 15) & !15;
            let limit = USER_ABI_HEAP_VADDR + USER_ABI_HEAP_SIZE;
            if state.heap_cursor.saturating_add(aligned_sz as u64) <= limit {
                let ptr = state.heap_cursor;
                state.heap_cursor += aligned_sz as u64;
                Win32ThunkOutcome::Continue(ptr)
            } else {
                Win32ThunkOutcome::Continue(0)
            }
        }
        Win32ApiKind::VirtualFree | Win32ApiKind::HeapFree => Win32ThunkOutcome::Continue(1),
        Win32ApiKind::HeapAlloc => {
            // HeapAlloc(hHeap, dwFlags, dwBytes)
            let sz = (args[2] as usize).max(1);
            let aligned_sz = (sz + 15) & !15;
            let limit = USER_ABI_HEAP_VADDR + USER_ABI_HEAP_SIZE;
            if state.heap_cursor.saturating_add(aligned_sz as u64) <= limit {
                let ptr = state.heap_cursor;
                state.heap_cursor += aligned_sz as u64;
                Win32ThunkOutcome::Continue(ptr)
            } else {
                Win32ThunkOutcome::Continue(0)
            }
        }
        Win32ApiKind::CreateFileA => {
            let Ok(raw_path) = mem.read_user_cstr(args[0], 128) else {
                return Win32ThunkOutcome::Continue(WIN32_INVALID_HANDLE_VALUE);
            };
            let Ok(canon) = translate_win32_confined_path(&raw_path) else {
                return Win32ThunkOutcome::Continue(WIN32_INVALID_HANDLE_VALUE);
            };
            let access = args[1] as u32;
            let disp = args[4] as u32;
            let readable = (access & WIN32_GENERIC_READ) != 0;
            let writable = (access & WIN32_GENERIC_WRITE) != 0;
            if writable && canon.starts_with("/Volumes/Optical0") {
                return Win32ThunkOutcome::Continue(WIN32_INVALID_HANDLE_VALUE);
            }

            let Some(slot_idx) = state.handles.iter().position(|h| h.is_none()) else {
                return Win32ThunkOutcome::Continue(WIN32_INVALID_HANDLE_VALUE);
            };

            let (data, dirty) = match (vfs.vfs_read_file(&canon), disp) {
                (Ok(_), WIN32_CREATE_ALWAYS) if writable => (Vec::new(), true),
                (Ok(existing), _) => (existing, false),
                (Err(LINUX_ENOENT), WIN32_CREATE_ALWAYS | WIN32_OPEN_ALWAYS) if writable => {
                    (Vec::new(), true)
                }
                _ => return Win32ThunkOutcome::Continue(WIN32_INVALID_HANDLE_VALUE),
            };

            state.handles[slot_idx] = Some(Win32FileHandle {
                path: canon,
                readable,
                writable,
                dirty,
                offset: 0,
                data,
            });
            Win32ThunkOutcome::Continue(0x300 + slot_idx as u64)
        }
        Win32ApiKind::WriteFile => {
            // WriteFile(hFile, lpBuffer, nNumberOfBytesToWrite, lpNumberOfBytesWritten, lpOverlapped)
            let h = args[0];
            let buf_va = args[1];
            let count = (args[2] as usize).min(4096);
            let out_written_va = args[3];

            let mut kbuf = alloc::vec![0u8; count];
            if count > 0 && mem.read_user_bytes(buf_va, &mut kbuf).is_err() {
                return Win32ThunkOutcome::Continue(0);
            }

            let ok = if h == WIN32_HANDLE_STDOUT || h == WIN32_HANDLE_STDERR {
                state.append_console(&kbuf);
                true
            } else if h >= 0x300 {
                let idx = (h - 0x300) as usize;
                if let Some(Some(fh)) = state.handles.get_mut(idx) {
                    if !fh.writable {
                        false
                    } else {
                        let end = fh.offset.saturating_add(count);
                        if end > fh.data.len() {
                            fh.data.resize(end, 0);
                        }
                        fh.data[fh.offset..end].copy_from_slice(&kbuf);
                        fh.offset = end;
                        fh.dirty = true;
                        if vfs.vfs_write_file(&fh.path, &fh.data).is_ok() {
                            fh.dirty = false;
                            true
                        } else {
                            false
                        }
                    }
                } else {
                    false
                }
            } else {
                false
            };

            if ok && out_written_va != 0 {
                let _ = mem.write_user_bytes(out_written_va, &(count as u32).to_le_bytes());
            }
            Win32ThunkOutcome::Continue(if ok { 1 } else { 0 })
        }
        Win32ApiKind::ReadFile => {
            let h = args[0];
            let buf_va = args[1];
            let count = (args[2] as usize).min(4096);
            let out_read_va = args[3];
            if h < 0x300 {
                return Win32ThunkOutcome::Continue(0);
            }
            let idx = (h - 0x300) as usize;
            let Some(Some(fh)) = state.handles.get_mut(idx) else {
                return Win32ThunkOutcome::Continue(0);
            };
            if !fh.readable {
                return Win32ThunkOutcome::Continue(0);
            }
            let take = count.min(fh.data.len().saturating_sub(fh.offset));
            if take > 0 && mem.write_user_bytes(buf_va, &fh.data[fh.offset..fh.offset + take]).is_err() {
                return Win32ThunkOutcome::Continue(0);
            }
            fh.offset += take;
            if out_read_va != 0 {
                let _ = mem.write_user_bytes(out_read_va, &(take as u32).to_le_bytes());
            }
            Win32ThunkOutcome::Continue(1)
        }
        Win32ApiKind::CloseHandle => {
            let h = args[0];
            if h >= 0x300 {
                let idx = (h - 0x300) as usize;
                if let Some(fh) = state.handles.get_mut(idx).and_then(|s| s.take()) {
                    if fh.dirty {
                        let _ = vfs.vfs_write_file(&fh.path, &fh.data);
                    }
                    return Win32ThunkOutcome::Continue(1);
                }
                return Win32ThunkOutcome::Continue(0);
            }
            Win32ThunkOutcome::Continue(1)
        }
        Win32ApiKind::GetLogicalDrives => {
            let mask = probe_effective_logical_drives(state, vfs);
            Win32ThunkOutcome::Continue(mask as u64)
        }
        Win32ApiKind::GetDriveTypeA => {
            if args[0] == 0 {
                return Win32ThunkOutcome::Continue(WIN32_DRIVE_FIXED);
            }
            let Ok(raw_root) = mem.read_user_cstr(args[0], 64) else {
                return Win32ThunkOutcome::Continue(WIN32_DRIVE_UNKNOWN);
            };
            let mask = probe_effective_logical_drives(state, vfs);
            let dtype = match win32_drive_letter_from_path(&raw_root) {
                Some('A') => {
                    if (mask & (1u32 << 0)) != 0 {
                        WIN32_DRIVE_REMOVABLE
                    } else {
                        WIN32_DRIVE_NO_ROOT_DIR
                    }
                }
                Some('B') => {
                    if (mask & (1u32 << 1)) != 0 {
                        WIN32_DRIVE_REMOVABLE
                    } else {
                        WIN32_DRIVE_NO_ROOT_DIR
                    }
                }
                Some('C') => WIN32_DRIVE_FIXED,
                Some('D') => {
                    if (mask & (1u32 << 3)) != 0 {
                        WIN32_DRIVE_CDROM
                    } else {
                        WIN32_DRIVE_NO_ROOT_DIR
                    }
                }
                Some('E') => {
                    if (mask & (1u32 << 4)) != 0 {
                        WIN32_DRIVE_REMOVABLE
                    } else {
                        WIN32_DRIVE_NO_ROOT_DIR
                    }
                }
                Some(_) => WIN32_DRIVE_NO_ROOT_DIR,
                None => WIN32_DRIVE_UNKNOWN,
            };
            Win32ThunkOutcome::Continue(dtype)
        }
        Win32ApiKind::MessageBoxA => {
            // MessageBoxA(hWnd, lpText, lpCaption, uType)
            let text = mem.read_user_cstr(args[1], 128).unwrap_or_else(|_| String::from("(empty)"));
            let cap = mem.read_user_cstr(args[2], 64).unwrap_or_else(|_| String::from("Win32"));
            let line = format!("[MSGBOX] {}: {}\n", cap, text);
            state.append_console(line.as_bytes());
            Win32ThunkOutcome::Yielded(1) // IDOK
        }
        Win32ApiKind::Unknown => Win32ThunkOutcome::Continue(0),
    }
}

fn probe_effective_logical_drives<V: crate::linux_abi::SandboxVfsBackend>(
    state: &Win32PersonalityState,
    vfs: &mut V,
) -> u32 {
    let mut mask = state.logical_drives_mask | (1u32 << 2);
    for (bit, mount_path) in [
        (0u32, "/Volumes/FloppyA"),
        (1u32, "/Volumes/FloppyB"),
        (3u32, "/Volumes/Optical0"),
        (4u32, "/Volumes/SD0"),
    ] {
        if (mask & (1u32 << bit)) == 0 {
            if vfs.vfs_stat_meta(mount_path).is_ok()
                || vfs.vfs_list_dir(mount_path).map(|v| !v.is_empty()).unwrap_or(false)
            {
                mask |= 1u32 << bit;
            }
        }
    }
    mask
}

/// 繪製 Win32 PE32+ 視窗控制台與 API 跳板統計到 320x200 沙盒畫布
pub fn render_win32_console_to_canvas(state: &Win32PersonalityState, canvas: &mut [u32]) {
    let mut proxy = crate::linux_abi::LinuxPersonalityState::new(
        state.pid,
        abi::ipc_proto::LinuxDistroFlavor::Generic,
    );
    proxy.syscalls_handled = state.api_calls_handled;
    let tag = if state.is_pe32 { "PE32 32-BIT" } else { "PE32+ 64-BIT" };
    let hdr = format!(
        "WIN32 {} [THUNKS {}]\n{}",
        tag,
        state.bindings.len(),
        state.console_str()
    );
    proxy.stdout_buf.extend_from_slice(hdr.as_bytes());
    crate::linux_abi::render_linux_console_to_canvas(&proxy, canvas);
    // 頂部改用經典 Win32 靛藍橫條區分
    let w = USER_WIN_CANVAS_WIDTH as usize;
    let _ = USER_WIN_CANVAS_HEIGHT;
    for y in 0..2usize {
        for x in 0..w {
            canvas[y * w + x] = 0xFF60_A5FAu32;
        }
    }
}

/// 建構最小合法 PE32+（`.text` R|X + `.idata` R|W，含真實 `KERNEL32.dll`／`USER32.dll` 匯入目錄）供測試與驗證
pub fn build_minimal_pe32plus_with_imports(
    image_base: u64,
    text_code: &[u8],
    imports: &[(&str, &[&str])],
) -> Vec<u8> {
    let mut img = alloc::vec![0u8; 0x3000];
    // DOS Header
    img[0..2].copy_from_slice(b"MZ");
    img[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());

    let pe = 0x80usize;
    img[pe..pe + 4].copy_from_slice(b"PE\0\0");
    // COFF Header
    img[pe + 4..pe + 6].copy_from_slice(&0x8664u16.to_le_bytes()); // AMD64
    img[pe + 6..pe + 8].copy_from_slice(&2u16.to_le_bytes()); // 2 sections: .text, .idata
    img[pe + 20..pe + 22].copy_from_slice(&240u16.to_le_bytes()); // SizeOfOptionalHeader
    img[pe + 22..pe + 24].copy_from_slice(&0x0022u16.to_le_bytes()); // EXECUTABLE | LARGE_ADDRESS_AWARE

    // Optional Header (PE32+)
    let opt = pe + 24;
    img[opt..opt + 2].copy_from_slice(&0x20Bu16.to_le_bytes());
    img[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // AddressOfEntryPoint (.text)
    img[opt + 24..opt + 32].copy_from_slice(&image_base.to_le_bytes());
    img[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // SectionAlignment
    img[opt + 36..opt + 40].copy_from_slice(&0x1000u32.to_le_bytes()); // FileAlignment
    img[opt + 56..opt + 60].copy_from_slice(&0x3000u32.to_le_bytes()); // SizeOfImage
    img[opt + 60..opt + 64].copy_from_slice(&0x1000u32.to_le_bytes()); // SizeOfHeaders
    img[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes()); // SUBSYSTEM_WINDOWS_CUI
    img[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes
    // DataDirectory[1]: Import Table @ RVA 0x2000
    img[opt + 112 + 8..opt + 112 + 12].copy_from_slice(&0x2000u32.to_le_bytes());
    img[opt + 112 + 12..opt + 112 + 16].copy_from_slice(&0x0400u32.to_le_bytes());

    // Section 0: .text (RVA 0x1000, Raw 0x1000, R|X)
    let s0 = opt + 240;
    img[s0..s0 + 5].copy_from_slice(b".text");
    img[s0 + 8..s0 + 12].copy_from_slice(&0x1000u32.to_le_bytes());
    img[s0 + 12..s0 + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    img[s0 + 16..s0 + 20].copy_from_slice(&0x1000u32.to_le_bytes());
    img[s0 + 20..s0 + 24].copy_from_slice(&0x1000u32.to_le_bytes());
    img[s0 + 36..s0 + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes()); // R|X|CODE

    // Section 1: .idata (RVA 0x2000, Raw 0x2000, R|W)
    let s1 = s0 + 40;
    img[s1..s1 + 6].copy_from_slice(b".idata");
    img[s1 + 8..s1 + 12].copy_from_slice(&0x1000u32.to_le_bytes());
    img[s1 + 12..s1 + 16].copy_from_slice(&0x2000u32.to_le_bytes());
    img[s1 + 16..s1 + 20].copy_from_slice(&0x1000u32.to_le_bytes());
    img[s1 + 20..s1 + 24].copy_from_slice(&0x2000u32.to_le_bytes());
    img[s1 + 36..s1 + 40].copy_from_slice(&0xC000_0040u32.to_le_bytes()); // R|W|INITIALIZED_DATA

    let copy_len = text_code.len().min(0x1000);
    img[0x1000..0x1000 + copy_len].copy_from_slice(&text_code[..copy_len]);

    // 寫入 Import Descriptors @ 0x2000，IAT @ 0x2100，名稱與 Hint/Name 表 @ 0x2300
    let mut desc_cur = 0x2000usize;
    let mut iat_cur = 0x2100usize;
    let mut str_cur = 0x2300usize;
    for &(dll, syms) in imports {
        let dll_rva = str_cur as u32;
        img[str_cur..str_cur + dll.len()].copy_from_slice(dll.as_bytes());
        str_cur += dll.len() + 1;

        let first_thunk_rva = iat_cur as u32;
        img[desc_cur..desc_cur + 4].copy_from_slice(&first_thunk_rva.to_le_bytes()); // OriginalFirstThunk
        img[desc_cur + 12..desc_cur + 16].copy_from_slice(&dll_rva.to_le_bytes());
        img[desc_cur + 16..desc_cur + 20].copy_from_slice(&first_thunk_rva.to_le_bytes()); // FirstThunk
        desc_cur += 20;

        for &sym in syms {
            if (str_cur & 1) != 0 {
                str_cur += 1;
            }
            let ibn_rva = str_cur as u64;
            str_cur += 2; // 2-byte hint = 0
            img[str_cur..str_cur + sym.len()].copy_from_slice(sym.as_bytes());
            str_cur += sym.len() + 1;
            img[iat_cur..iat_cur + 8].copy_from_slice(&ibn_rva.to_le_bytes());
            iat_cur += 8;
        }
        iat_cur += 8; // null terminator entry
    }
    img
}

/// 建構最小合法 32-bit PE32（`0x014C` / `0x10B`，`.text` R|X + `.idata` R|W，4-byte IAT）供測試與實機驗證
pub fn build_minimal_pe32_with_imports(
    image_base: u32,
    text_code: &[u8],
    imports: &[(&str, &[&str])],
) -> Vec<u8> {
    let mut img = alloc::vec![0u8; 0x3000];
    img[0..2].copy_from_slice(b"MZ");
    img[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());

    let pe = 0x80usize;
    img[pe..pe + 4].copy_from_slice(b"PE\0\0");
    // COFF Header (IMAGE_FILE_MACHINE_I386 = 0x014C)
    img[pe + 4..pe + 6].copy_from_slice(&0x014Cu16.to_le_bytes());
    img[pe + 6..pe + 8].copy_from_slice(&2u16.to_le_bytes()); // .text, .idata
    img[pe + 20..pe + 22].copy_from_slice(&224u16.to_le_bytes()); // SizeOfOptionalHeader (PE32 = 224)
    img[pe + 22..pe + 24].copy_from_slice(&0x0102u16.to_le_bytes()); // EXECUTABLE | 32BIT_MACHINE

    // Optional Header (PE32 = 0x10B)
    let opt = pe + 24;
    img[opt..opt + 2].copy_from_slice(&0x10Bu16.to_le_bytes());
    img[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // AddressOfEntryPoint
    img[opt + 28..opt + 32].copy_from_slice(&image_base.to_le_bytes()); // ImageBase (u32 @ +28)
    img[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // SectionAlignment
    img[opt + 36..opt + 40].copy_from_slice(&0x1000u32.to_le_bytes()); // FileAlignment
    img[opt + 56..opt + 60].copy_from_slice(&0x3000u32.to_le_bytes()); // SizeOfImage
    img[opt + 60..opt + 64].copy_from_slice(&0x1000u32.to_le_bytes()); // SizeOfHeaders
    img[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes()); // SUBSYSTEM_WINDOWS_CUI
    img[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes (@ +92)
    // DataDirectory[1]: Import Table @ RVA 0x2000 (DataDir starts @ +96)
    img[opt + 96 + 8..opt + 96 + 12].copy_from_slice(&0x2000u32.to_le_bytes());
    img[opt + 96 + 12..opt + 96 + 16].copy_from_slice(&0x0400u32.to_le_bytes());

    // Section 0: .text (RVA 0x1000, Raw 0x1000, R|X)
    let s0 = opt + 224;
    img[s0..s0 + 5].copy_from_slice(b".text");
    img[s0 + 8..s0 + 12].copy_from_slice(&0x1000u32.to_le_bytes());
    img[s0 + 12..s0 + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    img[s0 + 16..s0 + 20].copy_from_slice(&0x1000u32.to_le_bytes());
    img[s0 + 20..s0 + 24].copy_from_slice(&0x1000u32.to_le_bytes());
    img[s0 + 36..s0 + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());

    // Section 1: .idata (RVA 0x2000, Raw 0x2000, R|W)
    let s1 = s0 + 40;
    img[s1..s1 + 6].copy_from_slice(b".idata");
    img[s1 + 8..s1 + 12].copy_from_slice(&0x1000u32.to_le_bytes());
    img[s1 + 12..s1 + 16].copy_from_slice(&0x2000u32.to_le_bytes());
    img[s1 + 16..s1 + 20].copy_from_slice(&0x1000u32.to_le_bytes());
    img[s1 + 20..s1 + 24].copy_from_slice(&0x2000u32.to_le_bytes());
    img[s1 + 36..s1 + 40].copy_from_slice(&0xC000_0040u32.to_le_bytes());

    let copy_len = text_code.len().min(0x1000);
    img[0x1000..0x1000 + copy_len].copy_from_slice(&text_code[..copy_len]);

    let mut desc_cur = 0x2000usize;
    let mut iat_cur = 0x2100usize;
    let mut str_cur = 0x2300usize;
    for &(dll, syms) in imports {
        let dll_rva = str_cur as u32;
        img[str_cur..str_cur + dll.len()].copy_from_slice(dll.as_bytes());
        str_cur += dll.len() + 1;

        let first_thunk_rva = iat_cur as u32;
        img[desc_cur..desc_cur + 4].copy_from_slice(&first_thunk_rva.to_le_bytes());
        img[desc_cur + 12..desc_cur + 16].copy_from_slice(&dll_rva.to_le_bytes());
        img[desc_cur + 16..desc_cur + 20].copy_from_slice(&first_thunk_rva.to_le_bytes());
        desc_cur += 20;

        for &sym in syms {
            if (str_cur & 1) != 0 {
                str_cur += 1;
            }
            let ibn_rva = str_cur as u32;
            str_cur += 2;
            img[str_cur..str_cur + sym.len()].copy_from_slice(sym.as_bytes());
            str_cur += sym.len() + 1;
            img[iat_cur..iat_cur + 4].copy_from_slice(&ibn_rva.to_le_bytes());
            iat_cur += 4;
        }
        iat_cur += 4;
    }
    img
}


/// 建構真實可執行 64-bit PE32+ 實機驗證程式（Microsoft x64 ABI -> GetStdHandle / CreateFileA / WriteFile / CloseHandle / MessageBoxA / Sleep）
pub fn build_live_win32_x64_demo_pe32plus() -> Vec<u8> {
    const BASE: u64 = 0x0040_0000;
    const TEXT_VA: u64 = BASE + 0x1000;
    const IAT_GET_STD: u64 = BASE + 0x2100;
    const IAT_CREATE_FILE: u64 = BASE + 0x2108;
    const IAT_WRITE_FILE: u64 = BASE + 0x2110;
    const IAT_CLOSE_HANDLE: u64 = BASE + 0x2118;
    const IAT_SLEEP: u64 = BASE + 0x2120;
    const IAT_MSG_BOX: u64 = BASE + 0x2130; // +0x2128 為 KERNEL32 終止空槽

    const S_OUT: &[u8] = b"WIN32 PE32+ 64-BIT LIVE!\nSAVED C:\\home\\win32-x64.txt\n";
    const S_PATH: &[u8] = b"C:\\home\\win32-x64.txt\0";
    const S_DATA: &[u8] = b"WIN32 PE32+ 64-BIT IAT THUNK OK\n";
    const S_MB_TXT: &[u8] = b"64-bit PE32+ IAT Thunk OK!\0";
    const S_MB_CAP: &[u8] = b"Liberate Win64\0";

    const OFF_OUT: usize = 0x300;
    const OFF_PATH: usize = 0x360;
    const OFF_DATA: usize = 0x390;
    const OFF_MB_TXT: usize = 0x3D0;
    const OFF_MB_CAP: usize = 0x410;
    const WRITTEN_VA: u64 = USER_ABI_HEAP_VADDR + 0x40;

    let mut text = alloc::vec![0u8; 0x500];
    text[OFF_OUT..OFF_OUT + S_OUT.len()].copy_from_slice(S_OUT);
    text[OFF_PATH..OFF_PATH + S_PATH.len()].copy_from_slice(S_PATH);
    text[OFF_DATA..OFF_DATA + S_DATA.len()].copy_from_slice(S_DATA);
    text[OFF_MB_TXT..OFF_MB_TXT + S_MB_TXT.len()].copy_from_slice(S_MB_TXT);
    text[OFF_MB_CAP..OFF_MB_CAP + S_MB_CAP.len()].copy_from_slice(S_MB_CAP);

    let mut c: Vec<u8> = Vec::with_capacity(512);
    let mov_rcx = |b: &mut Vec<u8>, v: u64| { b.extend_from_slice(&[0x48, 0xB9]); b.extend_from_slice(&v.to_le_bytes()); };
    let mov_rdx = |b: &mut Vec<u8>, v: u64| { b.extend_from_slice(&[0x48, 0xBA]); b.extend_from_slice(&v.to_le_bytes()); };
    let mov_r8  = |b: &mut Vec<u8>, v: u64| { b.extend_from_slice(&[0x49, 0xB8]); b.extend_from_slice(&v.to_le_bytes()); };
    let mov_r9  = |b: &mut Vec<u8>, v: u64| { b.extend_from_slice(&[0x49, 0xB9]); b.extend_from_slice(&v.to_le_bytes()); };
    let call_iat = |b: &mut Vec<u8>, iat_va: u64| {
        b.extend_from_slice(&[0x48, 0xB8]);
        b.extend_from_slice(&iat_va.to_le_bytes());
        b.extend_from_slice(&[0xFF, 0x10]); // call qword ptr [rax]
    };

    // 分配 32B shadow space + 32B 堆疊參數空間（維持 16B 對齊）
    c.extend_from_slice(&[0x48, 0x83, 0xEC, 0x48]); // sub rsp, 0x48

    // 1. hOut = GetStdHandle(-11) -> r12
    mov_rcx(&mut c, (WIN32_STD_OUTPUT_HANDLE as i64) as u64);
    call_iat(&mut c, IAT_GET_STD);
    c.extend_from_slice(&[0x49, 0x89, 0xC4]); // mov r12, rax

    // 2. WriteFile(hOut, S_OUT, len, WRITTEN_VA, 0)
    c.extend_from_slice(&[0x4C, 0x89, 0xE1]); // mov rcx, r12
    mov_rdx(&mut c, TEXT_VA + OFF_OUT as u64);
    mov_r8(&mut c, S_OUT.len() as u64);
    mov_r9(&mut c, WRITTEN_VA);
    c.extend_from_slice(&[0x48, 0xC7, 0x44, 0x24, 0x20, 0x00, 0x00, 0x00, 0x00]); // mov qword [rsp+0x20], 0
    call_iat(&mut c, IAT_WRITE_FILE);

    // 3. hFile = CreateFileA(S_PATH, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0) -> r13
    mov_rcx(&mut c, TEXT_VA + OFF_PATH as u64);
    mov_rdx(&mut c, WIN32_GENERIC_WRITE as u64);
    mov_r8(&mut c, 0);
    mov_r9(&mut c, 0);
    c.extend_from_slice(&[0x48, 0xC7, 0x44, 0x24, 0x20, WIN32_CREATE_ALWAYS as u8, 0, 0, 0]); // arg5
    c.extend_from_slice(&[0x48, 0xC7, 0x44, 0x24, 0x28, 0, 0, 0, 0]); // arg6
    c.extend_from_slice(&[0x48, 0xC7, 0x44, 0x24, 0x30, 0, 0, 0, 0]); // arg7
    call_iat(&mut c, IAT_CREATE_FILE);
    c.extend_from_slice(&[0x49, 0x89, 0xC5]); // mov r13, rax

    // 4. WriteFile(hFile, S_DATA, len, WRITTEN_VA, 0)
    c.extend_from_slice(&[0x4C, 0x89, 0xE9]); // mov rcx, r13
    mov_rdx(&mut c, TEXT_VA + OFF_DATA as u64);
    mov_r8(&mut c, S_DATA.len() as u64);
    mov_r9(&mut c, WRITTEN_VA);
    c.extend_from_slice(&[0x48, 0xC7, 0x44, 0x24, 0x20, 0, 0, 0, 0]);
    call_iat(&mut c, IAT_WRITE_FILE);

    // 5. CloseHandle(hFile)
    c.extend_from_slice(&[0x4C, 0x89, 0xE9]);
    call_iat(&mut c, IAT_CLOSE_HANDLE);

    // 6. MessageBoxA(0, S_MB_TXT, S_MB_CAP, 0)
    mov_rcx(&mut c, 0);
    mov_rdx(&mut c, TEXT_VA + OFF_MB_TXT as u64);
    mov_r8(&mut c, TEXT_VA + OFF_MB_CAP as u64);
    mov_r9(&mut c, 0);
    call_iat(&mut c, IAT_MSG_BOX);

    // 7. loop: Sleep(16)
    let loop_pos = c.len();
    mov_rcx(&mut c, 16);
    call_iat(&mut c, IAT_SLEEP);
    let rel = (loop_pos as isize) - ((c.len() + 2) as isize);
    c.extend_from_slice(&[0xEB, rel as i8 as u8]);

    assert!(c.len() <= OFF_OUT);
    text[..c.len()].copy_from_slice(&c);

    build_minimal_pe32plus_with_imports(
        BASE,
        &text,
        &[
            ("KERNEL32.dll", &["GetStdHandle", "CreateFileA", "WriteFile", "CloseHandle", "Sleep"]),
            ("USER32.dll", &["MessageBoxA"]),
        ],
    )
}

/// 建構真實可執行 32-bit PE32 實機驗證程式（x86 32-bit Compat32 `CS=0x23` + `stdcall` 堆疊慣例）
pub fn build_live_win32_x86_demo_pe32() -> Vec<u8> {
    const BASE: u32 = 0x0040_0000;
    const TEXT_VA: u32 = BASE + 0x1000;
    const IAT_GET_STD: u32 = BASE + 0x2100;
    const IAT_CREATE_FILE: u32 = BASE + 0x2104;
    const IAT_WRITE_FILE: u32 = BASE + 0x2108;
    const IAT_CLOSE_HANDLE: u32 = BASE + 0x210C;
    const IAT_SLEEP: u32 = BASE + 0x2110;
    const IAT_MSG_BOX: u32 = BASE + 0x2118; // +0x2114 為 KERNEL32 終止空槽

    const S_OUT: &[u8] = b"WIN32 PE32 32-BIT WOW64 LIVE!\nSAVED C:\\home\\win32-x86.txt\n";
    const S_PATH: &[u8] = b"C:\\home\\win32-x86.txt\0";
    const S_DATA: &[u8] = b"WIN32 PE32 32-BIT STDCALL OK\n";
    const S_MB_TXT: &[u8] = b"32-bit PE32 Compat32 OK!\0";
    const S_MB_CAP: &[u8] = b"Liberate Win32\0";

    const OFF_OUT: usize = 0x200;
    const OFF_PATH: usize = 0x260;
    const OFF_DATA: usize = 0x290;
    const OFF_MB_TXT: usize = 0x2D0;
    const OFF_MB_CAP: usize = 0x310;
    const WRITTEN_VA: u32 = (USER_ABI_HEAP_VADDR + 0x80) as u32;

    let mut text = alloc::vec![0u8; 0x400];
    text[OFF_OUT..OFF_OUT + S_OUT.len()].copy_from_slice(S_OUT);
    text[OFF_PATH..OFF_PATH + S_PATH.len()].copy_from_slice(S_PATH);
    text[OFF_DATA..OFF_DATA + S_DATA.len()].copy_from_slice(S_DATA);
    text[OFF_MB_TXT..OFF_MB_TXT + S_MB_TXT.len()].copy_from_slice(S_MB_TXT);
    text[OFF_MB_CAP..OFF_MB_CAP + S_MB_CAP.len()].copy_from_slice(S_MB_CAP);

    let mut c: Vec<u8> = Vec::with_capacity(256);
    let push_u32 = |b: &mut Vec<u8>, v: u32| { b.push(0x68); b.extend_from_slice(&v.to_le_bytes()); };
    let call_iat32 = |b: &mut Vec<u8>, iat_va: u32| { b.extend_from_slice(&[0xFF, 0x15]); b.extend_from_slice(&iat_va.to_le_bytes()); };

    // 1. hOut = GetStdHandle(-11) -> ebx
    push_u32(&mut c, WIN32_STD_OUTPUT_HANDLE as u32);
    call_iat32(&mut c, IAT_GET_STD);
    c.extend_from_slice(&[0x89, 0xC3]); // mov ebx, eax

    // 2. WriteFile(hOut, S_OUT, len, WRITTEN_VA, 0) (stdcall: 由右至左壓棧)
    push_u32(&mut c, 0);
    push_u32(&mut c, WRITTEN_VA);
    push_u32(&mut c, S_OUT.len() as u32);
    push_u32(&mut c, TEXT_VA + OFF_OUT as u32);
    c.push(0x53); // push ebx
    call_iat32(&mut c, IAT_WRITE_FILE);

    // 3. hFile = CreateFileA(S_PATH, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0) -> esi
    push_u32(&mut c, 0);
    push_u32(&mut c, 0);
    push_u32(&mut c, WIN32_CREATE_ALWAYS);
    push_u32(&mut c, 0);
    push_u32(&mut c, 0);
    push_u32(&mut c, WIN32_GENERIC_WRITE);
    push_u32(&mut c, TEXT_VA + OFF_PATH as u32);
    call_iat32(&mut c, IAT_CREATE_FILE);
    c.extend_from_slice(&[0x89, 0xC6]); // mov esi, eax

    // 4. WriteFile(hFile, S_DATA, len, WRITTEN_VA, 0)
    push_u32(&mut c, 0);
    push_u32(&mut c, WRITTEN_VA);
    push_u32(&mut c, S_DATA.len() as u32);
    push_u32(&mut c, TEXT_VA + OFF_DATA as u32);
    c.push(0x56); // push esi
    call_iat32(&mut c, IAT_WRITE_FILE);

    // 5. CloseHandle(hFile)
    c.push(0x56);
    call_iat32(&mut c, IAT_CLOSE_HANDLE);

    // 6. MessageBoxA(0, S_MB_TXT, S_MB_CAP, 0)
    push_u32(&mut c, 0);
    push_u32(&mut c, TEXT_VA + OFF_MB_CAP as u32);
    push_u32(&mut c, TEXT_VA + OFF_MB_TXT as u32);
    push_u32(&mut c, 0);
    call_iat32(&mut c, IAT_MSG_BOX);

    // 7. loop: Sleep(16)
    let loop_pos = c.len();
    push_u32(&mut c, 16);
    call_iat32(&mut c, IAT_SLEEP);
    let rel = (loop_pos as isize) - ((c.len() + 2) as isize);
    c.extend_from_slice(&[0xEB, rel as i8 as u8]);

    assert!(c.len() <= OFF_OUT);
    text[..c.len()].copy_from_slice(&c);

    build_minimal_pe32_with_imports(
        BASE,
        &text,
        &[
            ("KERNEL32.dll", &["GetStdHandle", "CreateFileA", "WriteFile", "CloseHandle", "Sleep"]),
            ("USER32.dll", &["MessageBoxA"]),
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeMap;

    struct SimpleMem {
        base: u64,
        buf: core::cell::RefCell<Vec<u8>>,
    }
    impl SimpleMem {
        fn new(base: u64, len: usize) -> Self {
            Self {
                base,
                buf: core::cell::RefCell::new(alloc::vec![0u8; len]),
            }
        }
        fn put(&self, va: u64, data: &[u8]) {
            let o = (va - self.base) as usize;
            self.buf.borrow_mut()[o..o + data.len()].copy_from_slice(data);
        }
        fn get(&self, va: u64, len: usize) -> Vec<u8> {
            let o = (va - self.base) as usize;
            self.buf.borrow()[o..o + len].to_vec()
        }
    }
    impl UserMemAccess for SimpleMem {
        fn read_user_bytes(&self, vaddr: u64, dst: &mut [u8]) -> Result<(), i64> {
            let b = self.buf.borrow();
            let o = vaddr.checked_sub(self.base).ok_or(-14i64)? as usize;
            if o + dst.len() > b.len() {
                return Err(-14);
            }
            dst.copy_from_slice(&b[o..o + dst.len()]);
            Ok(())
        }
        fn write_user_bytes(&self, vaddr: u64, src: &[u8]) -> Result<(), i64> {
            let mut b = self.buf.borrow_mut();
            let o = vaddr.checked_sub(self.base).ok_or(-14i64)? as usize;
            if o + src.len() > b.len() {
                return Err(-14);
            }
            b[o..o + src.len()].copy_from_slice(src);
            Ok(())
        }
    }
    struct MemVfs(BTreeMap<String, Vec<u8>>);
    impl SandboxVfsBackend for MemVfs {
        fn vfs_read_file(&mut self, p: &str) -> Result<Vec<u8>, i64> {
            self.0.get(p).cloned().ok_or(LINUX_ENOENT)
        }
        fn vfs_write_file(&mut self, p: &str, data: &[u8]) -> Result<(), i64> {
            self.0.insert(String::from(p), data.to_vec());
            Ok(())
        }
        fn vfs_stat_size(&mut self, p: &str) -> Result<u64, i64> {
            self.0.get(p).map(|v| v.len() as u64).ok_or(LINUX_ENOENT)
        }
    }

    #[test]
    fn verify_step16c2_pe32plus_iat_parse_and_win32_api_thunks() {
        let pe = build_minimal_pe32plus_with_imports(
            0x0040_0000,
            &[0x90, 0xC3],
            &[
                ("KERNEL32.dll", &["GetStdHandle", "CreateFileA", "WriteFile", "CloseHandle", "ExitProcess"]),
                ("USER32.dll", &["MessageBoxA"]),
            ],
        );
        let parsed = parse_pe32plus_image_and_imports(&pe).expect("parse PE32+");
        assert_eq!(parsed.image_base, 0x0040_0000);
        assert_eq!(parsed.entry_vaddr, 0x0040_1000);
        assert_eq!(parsed.sections.len(), 2);
        assert_eq!(parsed.imports.len(), 6);
        assert_eq!(parsed.imports[0].api, Win32ApiKind::GetStdHandle);
        assert_eq!(parsed.imports[5].api, Win32ApiKind::MessageBoxA);

        let mut st = Win32PersonalityState::new(9);
        st.bindings = parsed.imports;
        let mem = SimpleMem::new(USER_ABI_HEAP_VADDR, 4096);
        let mut vfs = MemVfs(BTreeMap::new());

        // 1. 禁止存取 C:\Windows\System32\cmd.exe
        mem.put(USER_ABI_HEAP_VADDR + 0x10, b"C:\\Windows\\System32\\cmd.exe\0");
        assert_eq!(
            dispatch_win32_thunk(
                &mut st,
                Win32ApiKind::CreateFileA,
                [USER_ABI_HEAP_VADDR + 0x10, WIN32_GENERIC_WRITE as u64, 0, 0, WIN32_CREATE_ALWAYS as u64, 0, 0],
                10,
                &mem,
                &mut vfs
            ),
            Win32ThunkOutcome::Continue(WIN32_INVALID_HANDLE_VALUE)
        );

        // 2. 允許建立並寫入 C:\home\win32_note.txt -> 落盤至 /home/win32_note.txt
        mem.put(USER_ABI_HEAP_VADDR + 0x80, b"C:\\home\\win32_note.txt\0");
        mem.put(USER_ABI_HEAP_VADDR + 0xC0, b"Hello from PE32+!");
        let h = match dispatch_win32_thunk(
            &mut st,
            Win32ApiKind::CreateFileA,
            [USER_ABI_HEAP_VADDR + 0x80, (WIN32_GENERIC_READ | WIN32_GENERIC_WRITE) as u64, 0, 0, WIN32_CREATE_ALWAYS as u64, 0, 0],
            10,
            &mem,
            &mut vfs,
        ) {
            Win32ThunkOutcome::Continue(v) => v,
            _ => panic!("CreateFileA failed"),
        };
        assert_ne!(h, WIN32_INVALID_HANDLE_VALUE);
        assert_eq!(
            dispatch_win32_thunk(
                &mut st,
                Win32ApiKind::WriteFile,
                [h, USER_ABI_HEAP_VADDR + 0xC0, 17, USER_ABI_HEAP_VADDR + 0x100, 0, 0, 0],
                10,
                &mem,
                &mut vfs,
            ),
            Win32ThunkOutcome::Continue(1)
        );
        assert_eq!(u32::from_le_bytes(mem.get(USER_ABI_HEAP_VADDR + 0x100, 4).try_into().unwrap()), 17);
        assert_eq!(vfs.0.get("/home/win32_note.txt").unwrap(), b"Hello from PE32+!");

        // 3. MessageBoxA + ExitProcess(0)
        mem.put(USER_ABI_HEAP_VADDR + 0x120, b"Win32 Thunk Ready\0");
        mem.put(USER_ABI_HEAP_VADDR + 0x160, b"Liberate\0");
        assert_eq!(
            dispatch_win32_thunk(
                &mut st,
                Win32ApiKind::MessageBoxA,
                [0, USER_ABI_HEAP_VADDR + 0x120, USER_ABI_HEAP_VADDR + 0x160, 0, 0, 0, 0],
                10,
                &mem,
                &mut vfs,
            ),
            Win32ThunkOutcome::Yielded(1)
        );
        assert!(st.console_str().contains("[MSGBOX] Liberate: Win32 Thunk Ready"));
        assert_eq!(
            dispatch_win32_thunk(&mut st, Win32ApiKind::ExitProcess, [0; 7], 10, &mem, &mut vfs),
            Win32ThunkOutcome::Exited(0)
        );
    }

    #[test]
    fn verify_step16c2_pe32_32bit_iat_parse_and_stdcall_arg_counts() {
        let pe32 = build_minimal_pe32_with_imports(
            0x0040_0000,
            &[0x90, 0xC3],
            &[
                ("KERNEL32.dll", &["GetStdHandle", "CreateFileA", "WriteFile", "CloseHandle", "ExitProcess"]),
                ("USER32.dll", &["MessageBoxA"]),
            ],
        );
        let parsed = parse_pe_image_and_imports(&pe32).expect("parse 32-bit PE32");
        assert_eq!(parsed.bitness, PeBitness::Pe32);
        assert_eq!(parsed.image_base, 0x0040_0000);
        assert_eq!(parsed.entry_vaddr, 0x0040_1000);
        assert_eq!(parsed.imports.len(), 6);
        // 4-byte IAT stride 驗證
        assert_eq!(parsed.imports[1].iat_vaddr - parsed.imports[0].iat_vaddr, 4);
        assert_eq!(parsed.imports[2].iat_vaddr - parsed.imports[1].iat_vaddr, 4);
        // Low 2GB thunk address 驗證（確保 32-bit u32 指標零截斷）
        assert!(parsed.imports[0].thunk_vaddr < 0x8000_0000);
        assert_eq!(win32_stdcall_stack_arg_count(Win32ApiKind::CreateFileA), 7);
        assert_eq!(win32_stdcall_stack_arg_count(Win32ApiKind::WriteFile), 5);
        assert_eq!(win32_stdcall_stack_arg_count(Win32ApiKind::MessageBoxA), 4);
        assert_eq!(win32_stdcall_stack_arg_count(Win32ApiKind::ExitProcess), 1);
    }

    #[test]
    fn verify_x3d2a_win32_removable_drive_path_translation() {
        assert_eq!(win32_drive_letter_from_path(r"a:\boot.ini"), Some('A'));
        assert_eq!(win32_drive_letter_from_path(r"\\.\b:"), Some('B'));
        assert_eq!(win32_drive_letter_from_path(r"\??\d:\README.TXT"), Some('D'));
        assert_eq!(win32_drive_letter_from_path(r"e:/DCIM/01.RAW"), Some('E'));

        assert_eq!(
            translate_win32_confined_path(r"A:\DOS\AUTOEXEC.BAT").as_deref(),
            Ok("/Volumes/FloppyA/DOS/AUTOEXEC.BAT")
        );
        assert_eq!(
            translate_win32_confined_path(r"\\.\B:\SAVE.DAT").as_deref(),
            Ok("/Volumes/FloppyB/SAVE.DAT")
        );
        assert_eq!(
            translate_win32_confined_path(r"D:\setup.exe").as_deref(),
            Ok("/Volumes/Optical0/setup.exe")
        );
        assert_eq!(
            translate_win32_confined_path(r"E:\DCIM\photo.jpg").as_deref(),
            Ok("/Volumes/SD0/DCIM/photo.jpg")
        );
        assert_eq!(
            translate_win32_confined_path(r"A:\..\sys\secret"),
            Err(crate::linux_abi::LINUX_EACCES)
        );
        assert_eq!(
            translate_win32_confined_path(r"C:\home\win32_note.txt").as_deref(),
            Ok("/home/win32_note.txt")
        );
        assert_eq!(
            translate_win32_confined_path(r"C:\Windows\System32\cmd.exe"),
            Err(crate::linux_abi::LINUX_EACCES)
        );
    }

    #[test]
    fn verify_x3d2b_win32_floppy_ab_cdrom_sd_thunks_and_io() {
        assert_eq!(classify_win32_api("KERNEL32.dll", "GetLogicalDrives"), Win32ApiKind::GetLogicalDrives);
        assert_eq!(classify_win32_api("KERNEL32.dll", "GetDriveTypeA"), Win32ApiKind::GetDriveTypeA);
        assert_eq!(win32_stdcall_stack_arg_count(Win32ApiKind::GetLogicalDrives), 0);
        assert_eq!(win32_stdcall_stack_arg_count(Win32ApiKind::GetDriveTypeA), 1);

        struct RemovableTestVfs {
            files: BTreeMap<String, Vec<u8>>,
        }
        impl crate::linux_abi::SandboxVfsBackend for RemovableTestVfs {
            fn vfs_read_file(&mut self, p: &str) -> Result<Vec<u8>, i64> {
                self.files.get(p).cloned().ok_or(crate::linux_abi::LINUX_ENOENT)
            }
            fn vfs_write_file(&mut self, p: &str, data: &[u8]) -> Result<(), i64> {
                self.files.insert(String::from(p), data.to_vec());
                Ok(())
            }
            fn vfs_stat_size(&mut self, p: &str) -> Result<u64, i64> {
                self.files.get(p).map(|v| v.len() as u64).ok_or(crate::linux_abi::LINUX_ENOENT)
            }
        }

        let mut vfs = RemovableTestVfs { files: BTreeMap::new() };
        vfs.files.insert(String::from("/Volumes/Optical0/README.TXT"), b"ISO9660".to_vec());
        let mem = SimpleMem::new(USER_ABI_HEAP_VADDR, 4096);
        let mut st = Win32PersonalityState::new(77);
        // 掛載 A:, B:, C:, D:, E: -> bits 0,1,2,3,4 = 0b11111 = 0x1F
        st.set_logical_drives_mask(0b1_1111);

        assert_eq!(
            dispatch_win32_thunk(&mut st, Win32ApiKind::GetLogicalDrives, [0; 7], 1, &mem, &mut vfs),
            Win32ThunkOutcome::Continue(0x1F)
        );

        for (off, root, expected) in [
            (0x10u64, b"A:\\\0".as_slice(), WIN32_DRIVE_REMOVABLE),
            (0x20u64, b"B:\\\0".as_slice(), WIN32_DRIVE_REMOVABLE),
            (0x30u64, b"C:\\\0".as_slice(), WIN32_DRIVE_FIXED),
            (0x40u64, b"D:\\\0".as_slice(), WIN32_DRIVE_CDROM),
            (0x50u64, b"E:\\\0".as_slice(), WIN32_DRIVE_REMOVABLE),
            (0x60u64, b"Z:\\\0".as_slice(), WIN32_DRIVE_NO_ROOT_DIR),
        ] {
            mem.put(USER_ABI_HEAP_VADDR + off, root);
            assert_eq!(
                dispatch_win32_thunk(
                    &mut st,
                    Win32ApiKind::GetDriveTypeA,
                    [USER_ABI_HEAP_VADDR + off, 0, 0, 0, 0, 0, 0],
                    1,
                    &mem,
                    &mut vfs,
                ),
                Win32ThunkOutcome::Continue(expected)
            );
        }

        // Win32 寫入軟碟 A:\CONFIG.SYS -> 落盤至 /Volumes/FloppyA/CONFIG.SYS
        let p_a = USER_ABI_HEAP_VADDR + 0x100;
        let payload_va = USER_ABI_HEAP_VADDR + 0x180;
        let written_va = USER_ABI_HEAP_VADDR + 0x1C0;
        mem.put(p_a, b"A:\\CONFIG.SYS\0");
        mem.put(payload_va, b"FILES=40\r\n");
        let Win32ThunkOutcome::Continue(h_a) = dispatch_win32_thunk(
            &mut st,
            Win32ApiKind::CreateFileA,
            [p_a, WIN32_GENERIC_WRITE as u64, 0, 0, WIN32_CREATE_ALWAYS as u64, 0, 0],
            2,
            &mem,
            &mut vfs,
        ) else {
            panic!("CreateFileA A: failed");
        };
        assert_ne!(h_a, WIN32_INVALID_HANDLE_VALUE);
        assert_eq!(
            dispatch_win32_thunk(
                &mut st,
                Win32ApiKind::WriteFile,
                [h_a, payload_va, 10, written_va, 0, 0, 0],
                2,
                &mem,
                &mut vfs,
            ),
            Win32ThunkOutcome::Continue(1)
        );
        let _ = dispatch_win32_thunk(&mut st, Win32ApiKind::CloseHandle, [h_a, 0, 0, 0, 0, 0, 0], 2, &mem, &mut vfs);
        assert_eq!(vfs.files.get("/Volumes/FloppyA/CONFIG.SYS").map(|v| v.as_slice()), Some(b"FILES=40\r\n".as_slice()));

        // Win32 嘗試以 GENERIC_WRITE 開啟光碟 D:\README.TXT -> 必須拒絕
        let p_d = USER_ABI_HEAP_VADDR + 0x200;
        mem.put(p_d, b"D:\\README.TXT\0");
        assert_eq!(
            dispatch_win32_thunk(
                &mut st,
                Win32ApiKind::CreateFileA,
                [p_d, WIN32_GENERIC_WRITE as u64, 0, 0, WIN32_CREATE_ALWAYS as u64, 0, 0],
                3,
                &mem,
                &mut vfs,
            ),
            Win32ThunkOutcome::Continue(WIN32_INVALID_HANDLE_VALUE)
        );
    }
}
