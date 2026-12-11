// kernel/core/src/loader.rs
// 100% 零 unsafe：繼承自 kernel/core 頂層 #![forbid(unsafe_code)]

use crate::cowfs::CowObjectStore;
use crate::cspace::{CSpace, CapHandle};
use crate::sched::PersonalityKind;
use crate::vfs::{parse_vfs_path, VfsError, VfsManager, VfsOpenFlags, MAX_VFS_PATH_LEN};
use crate::vmm::{FrameAllocator, MapPerms, PAGE_4K};
use kernel_hal::ArchHal;

pub const MAX_LOAD_SEGMENTS: usize = 6;
pub const DEFAULT_USER_SPACE_LIMIT: u64 = 0x0000_0000_0200_0000;
pub const DEFAULT_PIE_BASE: u64 = 0x0000_0000_0040_0000;
pub const MAC_M68K_CODE_VADDR: u64 = 0x0000_0000_0001_0000;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ExecArch {
    X86_64,
    Aarch64,
    Riscv64,
    M68k,
}

impl ExecArch {
    pub fn host_from_hal<H: ArchHal>() -> Self {
        match H::user_code_arch_id() {
            1 => Self::X86_64,
            2 => Self::Aarch64,
            3 => Self::Riscv64,
            _ => Self::Aarch64,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BinarySourceFork {
    /// 自預設主資料流讀取（Linux ELF64 / Windows PE32+）
    PrimaryData,
    /// 自 `/..namedfork/rsrc` 具名資源分支讀取（Classic Mac `CODE` + `DATA`）
    AppleResourceFork,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LoaderError {
    Vfs(VfsError),
    QuarantinedByZoneAds { zone_id: u8 },
    UnknownBinaryFormat,
    MalformedHeader,
    TruncatedSegment,
    UnsupportedMachine(u16),
    ArchMismatch { expected: ExecArch, found: ExecArch },
    WxSegmentViolation,
    ExecutableStackForbidden,
    SegmentOverlap,
    TooManySegments,
    ZeroPageForbidden,
    AddressOutOfBounds,
    EntryPointUnmapped,
    MissingCodeResource,
}

impl From<VfsError> for LoaderError {
    fn from(e: VfsError) -> Self {
        Self::Vfs(e)
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LoaderPolicy {
    pub expected_host_arch: ExecArch,
    pub enforce_zone_ads_gate: bool,
    pub allow_untrusted_zone: bool,
    pub allow_zero_page: bool,
    pub pie_base: u64,
    pub user_space_limit: u64,
}

impl LoaderPolicy {
    pub fn strict_for_hal<H: ArchHal>() -> Self {
        Self {
            expected_host_arch: ExecArch::host_from_hal::<H>(),
            enforce_zone_ads_gate: true,
            allow_untrusted_zone: false,
            allow_zero_page: false,
            pie_base: DEFAULT_PIE_BASE,
            user_space_limit: DEFAULT_USER_SPACE_LIMIT,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LoadSegment {
    pub active: bool,
    pub vaddr: u64,
    pub mem_size: u64,
    pub file_offset: usize,
    pub file_size: usize,
    pub perms: MapPerms,
}

impl LoadSegment {
    pub const fn empty() -> Self {
        Self {
            active: false,
            vaddr: 0,
            mem_size: 0,
            file_offset: 0,
            file_size: 0,
            perms: MapPerms::READ,
        }
    }
}

/// 跨 ELF `PT_TLS`、Windows `IMAGE_TLS_DIRECTORY64` 與 Classic Mac `DATA#128` 之統一客體 TLS 範本描述
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TlsTemplate {
    pub present: bool,
    pub init_file_offset: usize,
    pub init_size: usize,
    pub total_size: usize,
    pub align: usize,
    /// Windows PE32+ `AddressOfIndex`（載入時需寫入 TLS Slot 索引 0）；其餘人格為 0
    pub pe_tls_index_vaddr: u64,
}

impl TlsTemplate {
    pub const fn empty() -> Self {
        Self {
            present: false,
            init_file_offset: 0,
            init_size: 0,
            total_size: 0,
            align: 8,
            pe_tls_index_vaddr: 0,
        }
    }
}

/// Classic Mac `CODE#0` A5-World 全域與跳躍表版面資訊
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MacA5Layout {
    pub present: bool,
    pub above_a5_size: u32,
    pub below_a5_size: u32,
    pub jump_table_size: u32,
}

impl MacA5Layout {
    pub const fn empty() -> Self {
        Self {
            present: false,
            above_a5_size: 0,
            below_a5_size: 0,
            jump_table_size: 0,
        }
    }
}

/// 經驗證後可直接交由第 9B 步 VMM 與雙 TLS 建構器映射之執行檔載入藍圖
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LoadedImagePlan {
    pub personality: PersonalityKind,
    pub arch: ExecArch,
    pub source_fork: BinarySourceFork,
    pub image_base: u64,
    pub entry_pc: u64,
    pub segment_count: usize,
    pub segments: [LoadSegment; MAX_LOAD_SEGMENTS],
    pub tls: TlsTemplate,
    pub mac_a5: MacA5Layout,
}

impl LoadedImagePlan {
    pub const fn empty() -> Self {
        Self {
            personality: PersonalityKind::MicrokernelNative,
            arch: ExecArch::X86_64,
            source_fork: BinarySourceFork::PrimaryData,
            image_base: 0,
            entry_pc: 0,
            segment_count: 0,
            segments: [LoadSegment::empty(); MAX_LOAD_SEGMENTS],
            tls: TlsTemplate::empty(),
            mac_a5: MacA5Layout::empty(),
        }
    }

    pub fn active_segments(&self) -> &[LoadSegment] {
        &self.segments[..self.segment_count]
    }

    fn push_segment(
        &mut self,
        seg: LoadSegment,
        policy: &LoaderPolicy,
    ) -> Result<(), LoaderError> {
        if seg.mem_size == 0 || seg.file_size > (seg.mem_size as usize) {
            return Err(LoaderError::MalformedHeader);
        }
        if seg.perms.contains(MapPerms::WRITE) && seg.perms.contains(MapPerms::EXEC) {
            return Err(LoaderError::WxSegmentViolation);
        }
        if !policy.allow_zero_page && seg.vaddr < PAGE_4K {
            return Err(LoaderError::ZeroPageForbidden);
        }
        let seg_end = seg
            .vaddr
            .checked_add(seg.mem_size)
            .ok_or(LoaderError::AddressOutOfBounds)?;
        if seg_end > policy.user_space_limit {
            return Err(LoaderError::AddressOutOfBounds);
        }

        // 以 4KB 頁邊界檢查區段重疊，杜絕同一實體頁被兩個區段分別映射為 RW 與 RX 繞過 W^X
        let new_page_start = seg.vaddr & !(PAGE_4K - 1);
        let new_page_end = seg_end
            .checked_add(PAGE_4K - 1)
            .ok_or(LoaderError::AddressOutOfBounds)?
            & !(PAGE_4K - 1);

        for existing in &self.segments[..self.segment_count] {
            let ex_start = existing.vaddr & !(PAGE_4K - 1);
            let ex_end = (existing.vaddr + existing.mem_size + (PAGE_4K - 1)) & !(PAGE_4K - 1);
            if new_page_start < ex_end && ex_start < new_page_end {
                return Err(LoaderError::SegmentOverlap);
            }
        }

        if self.segment_count >= MAX_LOAD_SEGMENTS {
            return Err(LoaderError::TooManySegments);
        }
        self.segments[self.segment_count] = seg;
        self.segment_count += 1;
        Ok(())
    }

    fn verify_entry_executable(&self) -> Result<(), LoaderError> {
        let valid = self.active_segments().iter().any(|s| {
            s.perms.contains(MapPerms::EXEC)
                && self.entry_pc >= s.vaddr
                && self.entry_pc < s.vaddr + s.mem_size
        });
        if valid {
            Ok(())
        } else {
            Err(LoaderError::EntryPointUnmapped)
        }
    }
}

// ============================================================================
// 純安全無 panic 位元組讀取輔助函式
// ============================================================================

#[inline]
fn rd_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let s = buf.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

#[inline]
fn rd_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let s = buf.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn rd_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    let s = buf.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

#[inline]
fn rd_u16_be(buf: &[u8], off: usize) -> Option<u16> {
    let s = buf.get(off..off.checked_add(2)?)?;
    Some(u16::from_be_bytes([s[0], s[1]]))
}

#[inline]
fn rd_i16_be(buf: &[u8], off: usize) -> Option<i16> {
    let s = buf.get(off..off.checked_add(2)?)?;
    Some(i16::from_be_bytes([s[0], s[1]]))
}

#[inline]
fn rd_u32_be(buf: &[u8], off: usize) -> Option<u32> {
    let s = buf.get(off..off.checked_add(4)?)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_exact_stream<H: ArchHal>(
    vfs: &VfsManager,
    store: &CowObjectStore,
    cspace: &CSpace,
    stream_cap: CapHandle,
    offset: usize,
    dst: &mut [u8],
) -> Result<(), LoaderError> {
    let n = vfs.read_stream::<H>(store, cspace, stream_cap, offset, dst)?;
    if n != dst.len() {
        return Err(LoaderError::TruncatedSegment);
    }
    Ok(())
}

fn build_substream_path<'a>(
    base_bytes: &[u8],
    suffix: &[u8],
    out_buf: &'a mut [u8; 96],
) -> Result<&'a str, LoaderError> {
    let total = base_bytes
        .len()
        .checked_add(suffix.len())
        .ok_or(LoaderError::Vfs(VfsError::PathTooLong))?;
    if total > out_buf.len() {
        return Err(LoaderError::Vfs(VfsError::PathTooLong));
    }
    out_buf[..base_bytes.len()].copy_from_slice(base_bytes);
    out_buf[base_bytes.len()..total].copy_from_slice(suffix);
    core::str::from_utf8(&out_buf[..total]).map_err(|_| LoaderError::Vfs(VfsError::InvalidPath))
}

/// 檢查 NTFS `:Zone.Identifier` 具名附屬資料流（Mark-of-the-Web 隔離防護）
fn check_zone_identifier_gate<H: ArchHal>(
    vfs: &mut VfsManager,
    store: &mut CowObjectStore,
    cspace: &mut CSpace,
    root_cap: CapHandle,
    base_path_bytes: &[u8],
    policy: &LoaderPolicy,
) -> Result<(), LoaderError> {
    if !policy.enforce_zone_ads_gate || policy.allow_untrusted_zone {
        return Ok(());
    }

    let mut path_buf = [0u8; 96];
    let ads_path = build_substream_path(base_path_bytes, b":Zone.Identifier", &mut path_buf)?;

    let ads_cap = match vfs.open_stream::<H>(store, cspace, root_cap, ads_path, VfsOpenFlags::READ)
    {
        Ok(cap) => cap,
        Err(VfsError::NotFound) => return Ok(()),
        Err(e) => return Err(LoaderError::Vfs(e)),
    };

    let mut ads_data = [0u8; 128];
    let read_res = vfs.read_stream::<H>(store, cspace, ads_cap, 0, &mut ads_data);
    let _ = cspace.revoke(ads_cap);
    let n = read_res?;

    let slice = &ads_data[..n];
    for win in slice.windows(8) {
        if &win[..7] == b"ZoneId=" {
            let digit = win[7];
            if digit >= b'3' && digit <= b'9' {
                return Err(LoaderError::QuarantinedByZoneAds {
                    zone_id: digit - b'0',
                });
            }
        }
    }
    Ok(())
}

// ============================================================================
// 1. Linux / Microkernel ELF64 串流解析器（PT_LOAD + PT_TLS + W^X 驗證）
// ============================================================================

fn parse_elf64_open_stream<H: ArchHal>(
    vfs: &VfsManager,
    store: &CowObjectStore,
    cspace: &CSpace,
    stream_cap: CapHandle,
    stream_len: usize,
    policy: &LoaderPolicy,
) -> Result<LoadedImagePlan, LoaderError> {
    if stream_len < 64 {
        return Err(LoaderError::MalformedHeader);
    }
    let mut ehdr = [0u8; 64];
    read_exact_stream::<H>(vfs, store, cspace, stream_cap, 0, &mut ehdr)?;

    if &ehdr[0..4] != b"\x7FELF" || ehdr[4] != 2 || ehdr[5] != 1 || ehdr[6] != 1 {
        return Err(LoaderError::MalformedHeader);
    }

    let e_type = rd_u16_le(&ehdr, 16).ok_or(LoaderError::MalformedHeader)?;
    if e_type != 2 && e_type != 3 {
        return Err(LoaderError::MalformedHeader);
    }

    let e_machine = rd_u16_le(&ehdr, 18).ok_or(LoaderError::MalformedHeader)?;
    let arch = match e_machine {
        62 => ExecArch::X86_64,
        183 => ExecArch::Aarch64,
        243 => ExecArch::Riscv64,
        other => return Err(LoaderError::UnsupportedMachine(other)),
    };
    if arch != policy.expected_host_arch {
        return Err(LoaderError::ArchMismatch {
            expected: policy.expected_host_arch,
            found: arch,
        });
    }

    let slide = if e_type == 3 { policy.pie_base } else { 0 };
    let e_entry = rd_u64_le(&ehdr, 24).ok_or(LoaderError::MalformedHeader)?;
    let entry_pc = e_entry
        .checked_add(slide)
        .ok_or(LoaderError::MalformedHeader)?;
    let e_phoff = rd_u64_le(&ehdr, 32).ok_or(LoaderError::MalformedHeader)? as usize;
    let e_phentsize = rd_u16_le(&ehdr, 54).ok_or(LoaderError::MalformedHeader)? as usize;
    let e_phnum = rd_u16_le(&ehdr, 56).ok_or(LoaderError::MalformedHeader)? as usize;

    if !(56..=128).contains(&e_phentsize) || e_phnum == 0 || e_phnum > 16 {
        return Err(LoaderError::MalformedHeader);
    }
    let ph_table_end = e_phoff
        .checked_add(
            e_phnum
                .checked_mul(e_phentsize)
                .ok_or(LoaderError::MalformedHeader)?,
        )
        .ok_or(LoaderError::MalformedHeader)?;
    if ph_table_end > stream_len {
        return Err(LoaderError::TruncatedSegment);
    }

    let mut plan = LoadedImagePlan::empty();
    plan.personality = PersonalityKind::LinuxElf;
    plan.arch = arch;
    plan.source_fork = BinarySourceFork::PrimaryData;
    plan.entry_pc = entry_pc;

    let mut lowest_vaddr = u64::MAX;
    let mut phdr = [0u8; 56];

    for idx in 0..e_phnum {
        let off = e_phoff + idx * e_phentsize;
        read_exact_stream::<H>(vfs, store, cspace, stream_cap, off, &mut phdr)?;

        let p_type = rd_u32_le(&phdr, 0).ok_or(LoaderError::MalformedHeader)?;
        let p_flags = rd_u32_le(&phdr, 4).ok_or(LoaderError::MalformedHeader)?;
        let p_offset = rd_u64_le(&phdr, 8).ok_or(LoaderError::MalformedHeader)?;
        let p_vaddr = rd_u64_le(&phdr, 16).ok_or(LoaderError::MalformedHeader)?;
        let p_filesz = rd_u64_le(&phdr, 32).ok_or(LoaderError::MalformedHeader)?;
        let p_memsz = rd_u64_le(&phdr, 40).ok_or(LoaderError::MalformedHeader)?;
        let p_align = rd_u64_le(&phdr, 48).ok_or(LoaderError::MalformedHeader)?;

        match p_type {
            1 => {
                // PT_LOAD
                if p_memsz == 0 {
                    continue;
                }
                if p_filesz > p_memsz {
                    return Err(LoaderError::MalformedHeader);
                }
                let file_end = p_offset
                    .checked_add(p_filesz)
                    .ok_or(LoaderError::TruncatedSegment)?;
                if file_end > (stream_len as u64) {
                    return Err(LoaderError::TruncatedSegment);
                }

                let mut perms = MapPerms::USER;
                if (p_flags & 0x4) != 0 {
                    perms = perms.union(MapPerms::READ);
                }
                if (p_flags & 0x2) != 0 {
                    perms = perms.union(MapPerms::WRITE);
                }
                if (p_flags & 0x1) != 0 {
                    perms = perms.union(MapPerms::EXEC);
                }

                let vaddr = p_vaddr
                    .checked_add(slide)
                    .ok_or(LoaderError::AddressOutOfBounds)?;
                if vaddr < lowest_vaddr {
                    lowest_vaddr = vaddr & !(PAGE_4K - 1);
                }

                plan.push_segment(
                    LoadSegment {
                        active: true,
                        vaddr,
                        mem_size: p_memsz,
                        file_offset: p_offset as usize,
                        file_size: p_filesz as usize,
                        perms,
                    },
                    policy,
                )?;
            }
            7 => {
                // PT_TLS
                if p_filesz > p_memsz {
                    return Err(LoaderError::MalformedHeader);
                }
                let file_end = p_offset
                    .checked_add(p_filesz)
                    .ok_or(LoaderError::TruncatedSegment)?;
                if file_end > (stream_len as u64) {
                    return Err(LoaderError::TruncatedSegment);
                }
                plan.tls = TlsTemplate {
                    present: true,
                    init_file_offset: p_offset as usize,
                    init_size: p_filesz as usize,
                    total_size: p_memsz as usize,
                    align: (p_align.max(8)) as usize,
                    pe_tls_index_vaddr: 0,
                };
            }
            0x6474_E551 => {
                // PT_GNU_STACK：嚴格禁止可執行堆疊
                if (p_flags & 0x1) != 0 {
                    return Err(LoaderError::ExecutableStackForbidden);
                }
            }
            _ => {}
        }
    }

    if plan.segment_count == 0 {
        return Err(LoaderError::MalformedHeader);
    }
    plan.image_base = if lowest_vaddr == u64::MAX {
        0
    } else {
        lowest_vaddr
    };
    plan.verify_entry_executable()?;
    Ok(plan)
}

// ============================================================================
// 2. Windows PE32+ (64-bit) 串流解析器（Sections + IMAGE_TLS_DIRECTORY64 + W^X）
// ============================================================================

fn pe_va_to_file_offset(va: u64, segments: &[LoadSegment], need_writable: bool) -> Option<usize> {
    for seg in segments {
        if !seg.active {
            continue;
        }
        let seg_file_end = seg.vaddr.checked_add(seg.file_size as u64)?;
        let seg_mem_end = seg.vaddr.checked_add(seg.mem_size)?;
        if need_writable {
            if va >= seg.vaddr && va.checked_add(4)? <= seg_mem_end && seg.perms.contains(MapPerms::WRITE) {
                let delta = (va - seg.vaddr) as usize;
                return Some(seg.file_offset.saturating_add(delta));
            }
        } else if va >= seg.vaddr && va < seg_file_end {
            let delta = (va - seg.vaddr) as usize;
            return seg.file_offset.checked_add(delta);
        }
    }
    None
}

fn parse_pe32plus_open_stream<H: ArchHal>(
    vfs: &VfsManager,
    store: &CowObjectStore,
    cspace: &CSpace,
    stream_cap: CapHandle,
    stream_len: usize,
    policy: &LoaderPolicy,
) -> Result<LoadedImagePlan, LoaderError> {
    if stream_len < 128 {
        return Err(LoaderError::MalformedHeader);
    }

    let mut dos = [0u8; 64];
    read_exact_stream::<H>(vfs, store, cspace, stream_cap, 0, &mut dos)?;
    if &dos[0..2] != b"MZ" {
        return Err(LoaderError::MalformedHeader);
    }

    let pe_off = rd_u32_le(&dos, 0x3C).ok_or(LoaderError::MalformedHeader)? as usize;
    let opt_off = pe_off
        .checked_add(24)
        .ok_or(LoaderError::MalformedHeader)?;
    if pe_off < 0x40 || opt_off > stream_len {
        return Err(LoaderError::MalformedHeader);
    }

    let mut nt_hdr = [0u8; 24];
    read_exact_stream::<H>(vfs, store, cspace, stream_cap, pe_off, &mut nt_hdr)?;
    if &nt_hdr[0..4] != b"PE\0\0" {
        return Err(LoaderError::MalformedHeader);
    }

    let machine = rd_u16_le(&nt_hdr, 4).ok_or(LoaderError::MalformedHeader)?;
    let arch = match machine {
        0x8664 => ExecArch::X86_64,
        0xAA64 => ExecArch::Aarch64,
        0x5064 => ExecArch::Riscv64,
        other => return Err(LoaderError::UnsupportedMachine(other)),
    };
    if arch != policy.expected_host_arch {
        return Err(LoaderError::ArchMismatch {
            expected: policy.expected_host_arch,
            found: arch,
        });
    }

    let num_sections = rd_u16_le(&nt_hdr, 6).ok_or(LoaderError::MalformedHeader)? as usize;
    let opt_hdr_size = rd_u16_le(&nt_hdr, 20).ok_or(LoaderError::MalformedHeader)? as usize;
    if !(1..=12).contains(&num_sections) || !(112..=240).contains(&opt_hdr_size) {
        return Err(LoaderError::MalformedHeader);
    }

    let sec_table_off = opt_off
        .checked_add(opt_hdr_size)
        .ok_or(LoaderError::MalformedHeader)?;
    let sec_table_end = sec_table_off
        .checked_add(num_sections * 40)
        .ok_or(LoaderError::MalformedHeader)?;
    if sec_table_end > stream_len {
        return Err(LoaderError::TruncatedSegment);
    }

    let mut opt = [0u8; 240];
    read_exact_stream::<H>(
        vfs,
        store,
        cspace,
        stream_cap,
        opt_off,
        &mut opt[..opt_hdr_size],
    )?;

    let magic = rd_u16_le(&opt, 0).ok_or(LoaderError::MalformedHeader)?;
    if magic != 0x020B {
        return Err(LoaderError::MalformedHeader);
    }

    let entry_rva = rd_u32_le(&opt, 16).ok_or(LoaderError::MalformedHeader)? as u64;
    let image_base = rd_u64_le(&opt, 24).ok_or(LoaderError::MalformedHeader)?;
    let sec_align = rd_u32_le(&opt, 32).ok_or(LoaderError::MalformedHeader)? as u64;
    let num_rva_sizes = rd_u32_le(&opt, 108).ok_or(LoaderError::MalformedHeader)? as usize;

    if (image_base & (PAGE_4K - 1)) != 0 || sec_align < PAGE_4K || !sec_align.is_power_of_two() {
        return Err(LoaderError::MalformedHeader);
    }

    let (tls_dir_rva, tls_dir_size) = if num_rva_sizes > 9 && opt_hdr_size >= 192 {
        (
            rd_u32_le(&opt, 184).unwrap_or(0) as u64,
            rd_u32_le(&opt, 188).unwrap_or(0) as usize,
        )
    } else {
        (0, 0)
    };

    let mut plan = LoadedImagePlan::empty();
    plan.personality = PersonalityKind::WindowsPe;
    plan.arch = arch;
    plan.source_fork = BinarySourceFork::PrimaryData;
    plan.image_base = image_base;
    plan.entry_pc = image_base
        .checked_add(entry_rva)
        .ok_or(LoaderError::AddressOutOfBounds)?;

    let mut sec = [0u8; 40];
    for idx in 0..num_sections {
        let off = sec_table_off + idx * 40;
        read_exact_stream::<H>(vfs, store, cspace, stream_cap, off, &mut sec)?;

        let virt_size = rd_u32_le(&sec, 8).ok_or(LoaderError::MalformedHeader)? as u64;
        let virt_rva = rd_u32_le(&sec, 12).ok_or(LoaderError::MalformedHeader)? as u64;
        let raw_size = rd_u32_le(&sec, 16).ok_or(LoaderError::MalformedHeader)? as u64;
        let raw_ptr = rd_u32_le(&sec, 20).ok_or(LoaderError::MalformedHeader)? as usize;
        let chars = rd_u32_le(&sec, 36).ok_or(LoaderError::MalformedHeader)?;

        let mem_size = virt_size.max(raw_size);
        if mem_size == 0 {
            continue;
        }
        let copy_size = if virt_size == 0 {
            raw_size
        } else {
            virt_size.min(raw_size)
        } as usize;

        if copy_size > 0 {
            let raw_end = raw_ptr
                .checked_add(copy_size)
                .ok_or(LoaderError::TruncatedSegment)?;
            if raw_end > stream_len {
                return Err(LoaderError::TruncatedSegment);
            }
        }

        let mut perms = MapPerms::USER;
        if (chars & 0x4000_0000) != 0 {
            perms = perms.union(MapPerms::READ);
        }
        if (chars & 0x8000_0000) != 0 {
            perms = perms.union(MapPerms::WRITE);
        }
        if (chars & 0x2000_0000) != 0 {
            perms = perms.union(MapPerms::EXEC);
        }

        let seg_vaddr = image_base
            .checked_add(virt_rva)
            .ok_or(LoaderError::AddressOutOfBounds)?;

        plan.push_segment(
            LoadSegment {
                active: true,
                vaddr: seg_vaddr,
                mem_size,
                file_offset: raw_ptr,
                file_size: copy_size,
                perms,
            },
            policy,
        )?;
    }

    if plan.segment_count == 0 {
        return Err(LoaderError::MalformedHeader);
    }
    plan.verify_entry_executable()?;

    // 解析 IMAGE_TLS_DIRECTORY64（40 Bytes）
    if tls_dir_rva != 0 {
        if tls_dir_size < 40 {
            return Err(LoaderError::MalformedHeader);
        }
        let tls_dir_va = image_base
            .checked_add(tls_dir_rva)
            .ok_or(LoaderError::MalformedHeader)?;
        let tls_dir_off = pe_va_to_file_offset(tls_dir_va, plan.active_segments(), false)
            .ok_or(LoaderError::MalformedHeader)?;
        let tls_dir_end = tls_dir_off
            .checked_add(40)
            .ok_or(LoaderError::TruncatedSegment)?;
        if tls_dir_end > stream_len {
            return Err(LoaderError::TruncatedSegment);
        }

        let mut tls_dir = [0u8; 40];
        read_exact_stream::<H>(vfs, store, cspace, stream_cap, tls_dir_off, &mut tls_dir)?;

        let start_raw_va = rd_u64_le(&tls_dir, 0).ok_or(LoaderError::MalformedHeader)?;
        let end_raw_va = rd_u64_le(&tls_dir, 8).ok_or(LoaderError::MalformedHeader)?;
        let index_va = rd_u64_le(&tls_dir, 16).ok_or(LoaderError::MalformedHeader)?;
        let zero_fill = rd_u32_le(&tls_dir, 32).ok_or(LoaderError::MalformedHeader)? as usize;
        let tls_chars = rd_u32_le(&tls_dir, 36).ok_or(LoaderError::MalformedHeader)?;

        if end_raw_va < start_raw_va {
            return Err(LoaderError::MalformedHeader);
        }
        let init_size = (end_raw_va - start_raw_va) as usize;
        let init_file_offset = if init_size > 0 {
            let off = pe_va_to_file_offset(start_raw_va, plan.active_segments(), false)
                .ok_or(LoaderError::MalformedHeader)?;
            if off.checked_add(init_size).ok_or(LoaderError::TruncatedSegment)? > stream_len {
                return Err(LoaderError::TruncatedSegment);
            }
            off
        } else {
            0
        };

        // 確認 AddressOfIndex 指向可寫資料段
        if index_va != 0 && pe_va_to_file_offset(index_va, plan.active_segments(), true).is_none() {
            return Err(LoaderError::MalformedHeader);
        }

        let align_nibble = (tls_chars >> 20) & 0xF;
        let align = if align_nibble == 0 {
            8
        } else {
            1usize << ((align_nibble - 1) as usize)
        };

        plan.tls = TlsTemplate {
            present: true,
            init_file_offset,
            init_size,
            total_size: init_size
                .checked_add(zero_fill)
                .ok_or(LoaderError::MalformedHeader)?,
            align: align.max(8),
            pe_tls_index_vaddr: index_va,
        };
    }

    Ok(plan)
}

// ============================================================================
// 3. Classic Mac `/..namedfork/rsrc` Big-Endian Resource Map 串流解析器
// ============================================================================

fn parse_mac_rsrc_open_stream<H: ArchHal>(
    vfs: &VfsManager,
    store: &CowObjectStore,
    cspace: &CSpace,
    rsrc_cap: CapHandle,
    rsrc_len: usize,
    policy: &LoaderPolicy,
) -> Result<LoadedImagePlan, LoaderError> {
    if rsrc_len < 46 {
        return Err(LoaderError::MalformedHeader);
    }

    let mut rhdr = [0u8; 16];
    read_exact_stream::<H>(vfs, store, cspace, rsrc_cap, 0, &mut rhdr)?;

    let data_off = rd_u32_be(&rhdr, 0).ok_or(LoaderError::MalformedHeader)? as usize;
    let map_off = rd_u32_be(&rhdr, 4).ok_or(LoaderError::MalformedHeader)? as usize;
    let data_len = rd_u32_be(&rhdr, 8).ok_or(LoaderError::MalformedHeader)? as usize;
    let map_len = rd_u32_be(&rhdr, 12).ok_or(LoaderError::MalformedHeader)? as usize;

    let data_end = data_off
        .checked_add(data_len)
        .ok_or(LoaderError::TruncatedSegment)?;
    let map_end = map_off
        .checked_add(map_len)
        .ok_or(LoaderError::TruncatedSegment)?;
    if data_off < 16 || data_end > rsrc_len || map_end > rsrc_len || !(30..=256).contains(&map_len)
    {
        return Err(LoaderError::MalformedHeader);
    }

    let mut map_buf = [0u8; 256];
    read_exact_stream::<H>(
        vfs,
        store,
        cspace,
        rsrc_cap,
        map_off,
        &mut map_buf[..map_len],
    )?;
    let map = &map_buf[..map_len];

    let type_list_rel = rd_u16_be(map, 24).ok_or(LoaderError::MalformedHeader)? as usize;
    if type_list_rel + 2 > map_len {
        return Err(LoaderError::MalformedHeader);
    }

    let num_types_m1 = rd_u16_be(map, type_list_rel).ok_or(LoaderError::MalformedHeader)?;
    if num_types_m1 == 0xFFFF {
        return Err(LoaderError::MissingCodeResource);
    }
    let type_count = (num_types_m1 as usize) + 1;
    if type_count > 16 {
        return Err(LoaderError::MalformedHeader);
    }

    let mut mac_a5 = MacA5Layout::empty();
    let mut code1_seg: Option<(usize, usize, u16)> = None;
    let mut data128_item: Option<(usize, usize)> = None;

    for t_idx in 0..type_count {
        let t_off = type_list_rel
            .checked_add(2 + t_idx * 8)
            .ok_or(LoaderError::MalformedHeader)?;
        if t_off + 8 > map_len {
            return Err(LoaderError::MalformedHeader);
        }
        let res_type = [map[t_off], map[t_off + 1], map[t_off + 2], map[t_off + 3]];
        let res_count = (rd_u16_be(map, t_off + 4).ok_or(LoaderError::MalformedHeader)? as usize) + 1;
        let ref_rel = rd_u16_be(map, t_off + 6).ok_or(LoaderError::MalformedHeader)? as usize;
        if res_count > 16 {
            return Err(LoaderError::MalformedHeader);
        }

        // Inside Macintosh 規範：ref_list 偏移係相對於 Type List 起點
        let ref_base = type_list_rel
            .checked_add(ref_rel)
            .ok_or(LoaderError::MalformedHeader)?;

        for r_idx in 0..res_count {
            let r_off = ref_base
                .checked_add(r_idx * 12)
                .ok_or(LoaderError::MalformedHeader)?;
            if r_off + 12 > map_len {
                return Err(LoaderError::MalformedHeader);
            }
            let res_id = rd_i16_be(map, r_off).ok_or(LoaderError::MalformedHeader)?;
            let attr_data = rd_u32_be(map, r_off + 4).ok_or(LoaderError::MalformedHeader)?;
            let item_rel = (attr_data & 0x00FF_FFFF) as usize;
            let item_abs = data_off
                .checked_add(item_rel)
                .ok_or(LoaderError::TruncatedSegment)?;
            if item_abs.checked_add(4).ok_or(LoaderError::TruncatedSegment)? > data_end {
                return Err(LoaderError::TruncatedSegment);
            }

            let mut len_bytes = [0u8; 4];
            read_exact_stream::<H>(vfs, store, cspace, rsrc_cap, item_abs, &mut len_bytes)?;
            let payload_len = u32::from_be_bytes(len_bytes) as usize;
            let payload_off = item_abs + 4;
            if payload_off
                .checked_add(payload_len)
                .ok_or(LoaderError::TruncatedSegment)?
                > data_end
            {
                return Err(LoaderError::TruncatedSegment);
            }

            if &res_type == b"CODE" && res_id == 0 {
                if payload_len < 16 {
                    return Err(LoaderError::MalformedHeader);
                }
                let mut c0 = [0u8; 16];
                read_exact_stream::<H>(vfs, store, cspace, rsrc_cap, payload_off, &mut c0)?;
                mac_a5 = MacA5Layout {
                    present: true,
                    above_a5_size: rd_u32_be(&c0, 0).unwrap_or(32),
                    below_a5_size: rd_u32_be(&c0, 4).unwrap_or(64),
                    jump_table_size: rd_u32_be(&c0, 8).unwrap_or(16),
                };
            } else if &res_type == b"CODE" && res_id == 1 {
                // Classic Mac CODE#1：前 4 Bytes 為 Segment Header [entry_off: u16 BE, flags: u16 BE]，其後為 M68k 機器碼
                if payload_len < 6 {
                    return Err(LoaderError::MalformedHeader);
                }
                let mut shdr = [0u8; 4];
                read_exact_stream::<H>(vfs, store, cspace, rsrc_cap, payload_off, &mut shdr)?;
                let entry_off = u16::from_be_bytes([shdr[0], shdr[1]]);
                let m68k_len = payload_len - 4;
                if (entry_off as usize) >= m68k_len {
                    return Err(LoaderError::EntryPointUnmapped);
                }
                code1_seg = Some((payload_off + 4, m68k_len, entry_off));
            } else if &res_type == b"DATA" && res_id == 128 {
                data128_item = Some((payload_off, payload_len));
            }
        }
    }

    let (m68k_file_off, m68k_len, entry_off) =
        code1_seg.ok_or(LoaderError::MissingCodeResource)?;

    let mut plan = LoadedImagePlan::empty();
    plan.personality = PersonalityKind::ClassicMacM68k;
    plan.arch = ExecArch::M68k;
    plan.source_fork = BinarySourceFork::AppleResourceFork;
    plan.image_base = MAC_M68K_CODE_VADDR;
    plan.entry_pc = MAC_M68K_CODE_VADDR + (entry_off as u64);
    plan.mac_a5 = mac_a5;

    plan.push_segment(
        LoadSegment {
            active: true,
            vaddr: MAC_M68K_CODE_VADDR,
            mem_size: m68k_len as u64,
            file_offset: m68k_file_off,
            file_size: m68k_len,
            perms: MapPerms::USER.union(MapPerms::READ).union(MapPerms::EXEC),
        },
        policy,
    )?;

    let a5_globals_total = if mac_a5.present {
        (mac_a5.below_a5_size as usize).saturating_add(mac_a5.above_a5_size as usize)
    } else {
        0
    };
    if let Some((d_off, d_len)) = data128_item {
        plan.tls = TlsTemplate {
            present: true,
            init_file_offset: d_off,
            init_size: d_len,
            total_size: a5_globals_total.max(d_len).max(16),
            align: 16,
            pe_tls_index_vaddr: 0,
        };
    } else if a5_globals_total > 0 {
        plan.tls = TlsTemplate {
            present: true,
            init_file_offset: 0,
            init_size: 0,
            total_size: a5_globals_total,
            align: 16,
            pe_tls_index_vaddr: 0,
        };
    }

    plan.verify_entry_executable()?;
    Ok(plan)
}

// ============================================================================
// 統一 VFS 多人格執行檔自動嗅探與驗證入口
// ============================================================================

#[inline(never)]
pub fn inspect_vfs_executable<H: ArchHal>(
    vfs: &mut VfsManager,
    store: &mut CowObjectStore,
    cspace: &mut CSpace,
    root_cap: CapHandle,
    raw_path: &str,
    policy: &LoaderPolicy,
) -> Result<LoadedImagePlan, LoaderError> {
    let parsed = parse_vfs_path(raw_path)?;
    let mut base_copy = [0u8; MAX_VFS_PATH_LEN];
    let base_len = parsed.base_path_bytes().len();
    base_copy[..base_len].copy_from_slice(parsed.base_path_bytes());

    // 1. 先執行 NTFS `:Zone.Identifier` ADS 隔離檢查
    check_zone_identifier_gate::<H>(vfs, store, cspace, root_cap, &base_copy[..base_len], policy)?;

    // 2. 若呼叫端直接指定 `/..namedfork/rsrc`，直接以 Classic Mac Resource Fork 解析
    if parsed.stream_name_bytes() == b"rsrc" {
        let rsrc_cap = vfs.open_stream::<H>(store, cspace, root_cap, raw_path, VfsOpenFlags::READ)?;
        let res = (|| -> Result<LoadedImagePlan, LoaderError> {
            let rlen = vfs.stream_len(store, cspace, rsrc_cap)?;
            parse_mac_rsrc_open_stream::<H>(vfs, store, cspace, rsrc_cap, rlen, policy)
        })();
        let _ = cspace.revoke(rsrc_cap);
        return res;
    }

    // 3. 開啟主資料流嗅探 Magic（`\x7FELF` -> ELF64；`MZ` -> PE32+；0-Byte 空主資料流 -> 自動切換 `/..namedfork/rsrc`）
    let main_cap = vfs.open_stream::<H>(store, cspace, root_cap, raw_path, VfsOpenFlags::READ)?;
    let main_len_res = vfs.stream_len(store, cspace, main_cap);
    let main_len = match main_len_res {
        Ok(n) => n,
        Err(e) => {
            let _ = cspace.revoke(main_cap);
            return Err(LoaderError::Vfs(e));
        }
    };

    if main_len == 0 {
        let _ = cspace.revoke(main_cap);
        let mut rsrc_path_buf = [0u8; 96];
        let rsrc_path = build_substream_path(
            &base_copy[..base_len],
            b"/..namedfork/rsrc",
            &mut rsrc_path_buf,
        )?;
        let rsrc_cap = match vfs.open_stream::<H>(
            store,
            cspace,
            root_cap,
            rsrc_path,
            VfsOpenFlags::READ,
        ) {
            Ok(c) => c,
            Err(VfsError::NotFound) => return Err(LoaderError::UnknownBinaryFormat),
            Err(e) => return Err(LoaderError::Vfs(e)),
        };
        let res = (|| -> Result<LoadedImagePlan, LoaderError> {
            let rlen = vfs.stream_len(store, cspace, rsrc_cap)?;
            parse_mac_rsrc_open_stream::<H>(vfs, store, cspace, rsrc_cap, rlen, policy)
        })();
        let _ = cspace.revoke(rsrc_cap);
        return res;
    }

    let mut magic = [0u8; 4];
    let magic_n = match vfs.read_stream::<H>(store, cspace, main_cap, 0, &mut magic) {
        Ok(n) => n,
        Err(e) => {
            let _ = cspace.revoke(main_cap);
            return Err(LoaderError::Vfs(e));
        }
    };

    let res = if magic_n >= 4 && &magic == b"\x7FELF" {
        parse_elf64_open_stream::<H>(vfs, store, cspace, main_cap, main_len, policy)
    } else if magic_n >= 2 && &magic[0..2] == b"MZ" {
        parse_pe32plus_open_stream::<H>(vfs, store, cspace, main_cap, main_len, policy)
    } else {
        Err(LoaderError::UnknownBinaryFormat)
    };

    let _ = cspace.revoke(main_cap);
    res
}

// ============================================================================
// 零大堆疊緩衝區之 VFS 測試執行檔合成器（供宿主機單元測試與第 9C 步三大架構實機啟動共用）
// ============================================================================

/// 以精簡小區塊直接寫入 VFS 合成標準 64-bit ELF（含 `.text` RX、`.data/.bss` RW 與 `PT_TLS`）
#[allow(clippy::too_many_arguments)]
pub fn write_elf64_image_to_vfs<H: ArchHal, A: FrameAllocator>(
    vfs: &VfsManager,
    store: &mut CowObjectStore,
    cspace: &CSpace,
    stream_cap: CapHandle,
    arch: ExecArch,
    code_vaddr: u64,
    code_bytes: &[u8],
    data_vaddr: u64,
    data_bytes: &[u8],
    bss_extra: usize,
    tdata_bytes: &[u8],
    tbss_extra: usize,
    force_wx_violation: bool,
    alloc: &mut A,
) -> Result<(), VfsError> {
    let e_machine: u16 = match arch {
        ExecArch::X86_64 => 62,
        ExecArch::Aarch64 => 183,
        ExecArch::Riscv64 => 243,
        ExecArch::M68k => 4,
    };

    let phnum: u16 = if !tdata_bytes.is_empty() || tbss_extra > 0 {
        3
    } else {
        2
    };
    let code_file_off: u64 = 0x180;
    let data_file_off: u64 = 0x280;
    let tls_file_off: u64 = 0x340;

    let mut ehdr = [0u8; 64];
    ehdr[0..4].copy_from_slice(b"\x7FELF");
    ehdr[4] = 2; // 64-bit
    ehdr[5] = 1; // Little-Endian
    ehdr[6] = 1; // EV_CURRENT
    ehdr[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    ehdr[18..20].copy_from_slice(&e_machine.to_le_bytes());
    ehdr[20..24].copy_from_slice(&1u32.to_le_bytes());
    ehdr[24..32].copy_from_slice(&code_vaddr.to_le_bytes());
    ehdr[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff = 64
    ehdr[52..54].copy_from_slice(&64u16.to_le_bytes());
    ehdr[54..56].copy_from_slice(&56u16.to_le_bytes());
    ehdr[56..58].copy_from_slice(&phnum.to_le_bytes());
    vfs.write_stream::<H, A>(store, cspace, stream_cap, 0, &ehdr, alloc)?;

    let encode_phdr = |p_type: u32,
                       p_flags: u32,
                       p_off: u64,
                       p_va: u64,
                       p_fsz: u64,
                       p_msz: u64,
                       p_align: u64|
     -> [u8; 56] {
        let mut p = [0u8; 56];
        p[0..4].copy_from_slice(&p_type.to_le_bytes());
        p[4..8].copy_from_slice(&p_flags.to_le_bytes());
        p[8..16].copy_from_slice(&p_off.to_le_bytes());
        p[16..24].copy_from_slice(&p_va.to_le_bytes());
        p[24..32].copy_from_slice(&p_va.to_le_bytes());
        p[32..40].copy_from_slice(&p_fsz.to_le_bytes());
        p[40..48].copy_from_slice(&p_msz.to_le_bytes());
        p[48..56].copy_from_slice(&p_align.to_le_bytes());
        p
    };

    let text_flags = if force_wx_violation { 0x7 } else { 0x5 }; // PF_R|PF_X (或故意 PF_R|PF_W|PF_X)
    let ph0 = encode_phdr(
        1,
        text_flags,
        code_file_off,
        code_vaddr,
        code_bytes.len() as u64,
        code_bytes.len().max(16) as u64,
        PAGE_4K,
    );
    vfs.write_stream::<H, A>(store, cspace, stream_cap, 64, &ph0, alloc)?;

    let data_memsz = (data_bytes.len() + bss_extra).max(16) as u64;
    let ph1 = encode_phdr(
        1,
        0x6, // PF_R | PF_W
        data_file_off,
        data_vaddr,
        data_bytes.len() as u64,
        data_memsz,
        PAGE_4K,
    );
    vfs.write_stream::<H, A>(store, cspace, stream_cap, 120, &ph1, alloc)?;

    if phnum == 3 {
        let ph2 = encode_phdr(
            7, // PT_TLS
            0x4,
            tls_file_off,
            data_vaddr + 0x100,
            tdata_bytes.len() as u64,
            (tdata_bytes.len() + tbss_extra) as u64,
            16,
        );
        vfs.write_stream::<H, A>(store, cspace, stream_cap, 176, &ph2, alloc)?;
    }

    if !code_bytes.is_empty() {
        vfs.write_stream::<H, A>(
            store,
            cspace,
            stream_cap,
            code_file_off as usize,
            code_bytes,
            alloc,
        )?;
    }
    if !data_bytes.is_empty() {
        vfs.write_stream::<H, A>(
            store,
            cspace,
            stream_cap,
            data_file_off as usize,
            data_bytes,
            alloc,
        )?;
    }
    if !tdata_bytes.is_empty() {
        vfs.write_stream::<H, A>(
            store,
            cspace,
            stream_cap,
            tls_file_off as usize,
            tdata_bytes,
            alloc,
        )?;
    }
    Ok(())
}

/// 以精簡小區塊寫入 VFS 合成標準 64-bit Windows PE32+（含 `.text` RX、`.data` RW、`.rdata` `IMAGE_TLS_DIRECTORY64`）
#[allow(clippy::too_many_arguments)]
pub fn write_pe32plus_image_to_vfs<H: ArchHal, A: FrameAllocator>(
    vfs: &VfsManager,
    store: &mut CowObjectStore,
    cspace: &CSpace,
    stream_cap: CapHandle,
    arch: ExecArch,
    image_base: u64,
    code_bytes: &[u8],
    data_bytes: &[u8],
    tls_init_bytes: &[u8],
    tls_zero_fill: u32,
    force_wx_violation: bool,
    alloc: &mut A,
) -> Result<(), VfsError> {
    let machine: u16 = match arch {
        ExecArch::X86_64 => 0x8664,
        ExecArch::Aarch64 => 0xAA64,
        ExecArch::Riscv64 => 0x5064,
        ExecArch::M68k => 0x0268,
    };

    let pe_off: usize = 0x80;
    let opt_off: usize = pe_off + 24;
    let opt_size: usize = 240;
    let sec_off: usize = opt_off + opt_size; // 0x188

    let text_rva: u32 = 0x1000;
    let data_rva: u32 = 0x2000;
    let rdata_rva: u32 = 0x3000;

    let text_raw_off: u32 = 0x240;
    let data_raw_off: u32 = 0x340;
    let rdata_raw_off: u32 = 0x400;

    // DOS Header
    let mut dos = [0u8; 64];
    dos[0..2].copy_from_slice(b"MZ");
    dos[0x3C..0x40].copy_from_slice(&(pe_off as u32).to_le_bytes());
    vfs.write_stream::<H, A>(store, cspace, stream_cap, 0, &dos, alloc)?;

    // NT Signature + COFF Header (3 sections: .text, .data, .rdata)
    let mut nt = [0u8; 24];
    nt[0..4].copy_from_slice(b"PE\0\0");
    nt[4..6].copy_from_slice(&machine.to_le_bytes());
    nt[6..8].copy_from_slice(&3u16.to_le_bytes());
    nt[20..22].copy_from_slice(&(opt_size as u16).to_le_bytes());
    nt[22..24].copy_from_slice(&0x0022u16.to_le_bytes()); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE
    vfs.write_stream::<H, A>(store, cspace, stream_cap, pe_off, &nt, alloc)?;

    // Optional Header PE32+ (240 bytes)
    let mut opt = [0u8; 240];
    opt[0..2].copy_from_slice(&0x020Bu16.to_le_bytes());
    opt[16..20].copy_from_slice(&text_rva.to_le_bytes()); // AddressOfEntryPoint
    opt[20..24].copy_from_slice(&text_rva.to_le_bytes()); // BaseOfCode
    opt[24..32].copy_from_slice(&image_base.to_le_bytes());
    opt[32..36].copy_from_slice(&0x1000u32.to_le_bytes()); // SectionAlignment = 4096
    opt[36..40].copy_from_slice(&0x0040u32.to_le_bytes()); // FileAlignment
    opt[56..60].copy_from_slice(&0x4000u32.to_le_bytes()); // SizeOfImage
    opt[60..64].copy_from_slice(&text_raw_off.to_le_bytes());
    opt[68..70].copy_from_slice(&3u16.to_le_bytes()); // IMAGE_SUBSYSTEM_WINDOWS_CUI
    opt[108..112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes = 16
    // DataDirectory[9] = IMAGE_DIRECTORY_ENTRY_TLS @ rdata_rva (40 bytes)
    opt[184..188].copy_from_slice(&rdata_rva.to_le_bytes());
    opt[188..192].copy_from_slice(&40u32.to_le_bytes());
    vfs.write_stream::<H, A>(store, cspace, stream_cap, opt_off, &opt, alloc)?;

    let encode_sec = |name: &[u8; 8],
                      vsize: u32,
                      rva: u32,
                      raw_sz: u32,
                      raw_ptr: u32,
                      chars: u32|
     -> [u8; 40] {
        let mut s = [0u8; 40];
        s[0..8].copy_from_slice(name);
        s[8..12].copy_from_slice(&vsize.to_le_bytes());
        s[12..16].copy_from_slice(&rva.to_le_bytes());
        s[16..20].copy_from_slice(&raw_sz.to_le_bytes());
        s[20..24].copy_from_slice(&raw_ptr.to_le_bytes());
        s[36..40].copy_from_slice(&chars.to_le_bytes());
        s
    };

    let text_chars = if force_wx_violation {
        0xE000_0020 // MEM_WRITE | MEM_READ | MEM_EXECUTE
    } else {
        0x6000_0020 // MEM_READ | MEM_EXECUTE | CNT_CODE
    };
    let s_text = encode_sec(
        b".text\0\0\0",
        code_bytes.len().max(16) as u32,
        text_rva,
        code_bytes.len() as u32,
        text_raw_off,
        text_chars,
    );
    vfs.write_stream::<H, A>(store, cspace, stream_cap, sec_off, &s_text, alloc)?;

    // `.data` 區段尾端保留 8 Bytes 供 `_tls_index` (`data_rva + 0x40`)
    let data_vsize = (data_bytes.len().max(0x48)) as u32;
    let s_data = encode_sec(
        b".data\0\0\0",
        data_vsize,
        data_rva,
        data_bytes.len() as u32,
        data_raw_off,
        0xC000_0040, // MEM_READ | MEM_WRITE | CNT_INITIALIZED_DATA
    );
    vfs.write_stream::<H, A>(store, cspace, stream_cap, sec_off + 40, &s_data, alloc)?;

    // `.rdata` 區段前 40 Bytes 為 IMAGE_TLS_DIRECTORY64，緊接為 TLS 初始資料範本
    let rdata_total_len = (40 + tls_init_bytes.len()) as u32;
    let s_rdata = encode_sec(
        b".rdata\0\0",
        rdata_total_len,
        rdata_rva,
        rdata_total_len,
        rdata_raw_off,
        0x4000_0040, // MEM_READ | CNT_INITIALIZED_DATA
    );
    vfs.write_stream::<H, A>(store, cspace, stream_cap, sec_off + 80, &s_rdata, alloc)?;

    if !code_bytes.is_empty() {
        vfs.write_stream::<H, A>(
            store,
            cspace,
            stream_cap,
            text_raw_off as usize,
            code_bytes,
            alloc,
        )?;
    }
    if !data_bytes.is_empty() {
        vfs.write_stream::<H, A>(
            store,
            cspace,
            stream_cap,
            data_raw_off as usize,
            data_bytes,
            alloc,
        )?;
    }

    let tls_raw_start_va = image_base + (rdata_rva as u64) + 40;
    let tls_raw_end_va = tls_raw_start_va + (tls_init_bytes.len() as u64);
    let tls_index_va = image_base + (data_rva as u64) + 0x40;

    let mut tls_dir = [0u8; 40];
    tls_dir[0..8].copy_from_slice(&tls_raw_start_va.to_le_bytes());
    tls_dir[8..16].copy_from_slice(&tls_raw_end_va.to_le_bytes());
    tls_dir[16..24].copy_from_slice(&tls_index_va.to_le_bytes());
    tls_dir[24..32].copy_from_slice(&0u64.to_le_bytes()); // No legacy DLL callbacks
    tls_dir[32..36].copy_from_slice(&tls_zero_fill.to_le_bytes());
    tls_dir[36..40].copy_from_slice(&0x0050_0000u32.to_le_bytes()); // 16-byte align
    vfs.write_stream::<H, A>(
        store,
        cspace,
        stream_cap,
        rdata_raw_off as usize,
        &tls_dir,
        alloc,
    )?;

    if !tls_init_bytes.is_empty() {
        vfs.write_stream::<H, A>(
            store,
            cspace,
            stream_cap,
            (rdata_raw_off as usize) + 40,
            tls_init_bytes,
            alloc,
        )?;
    }
    Ok(())
}

/// 合成標準 Big-Endian Classic Mac Resource Fork（含 `CODE#0` A5-World、`CODE#1` M68k 機器碼與 `DATA#128`）
#[allow(clippy::too_many_arguments)]
pub fn write_mac_rsrc_fork_to_vfs<H: ArchHal, A: FrameAllocator>(
    vfs: &VfsManager,
    store: &mut CowObjectStore,
    cspace: &CSpace,
    rsrc_stream_cap: CapHandle,
    above_a5: u32,
    below_a5: u32,
    m68k_code: &[u8],
    a5_init_data: &[u8],
    alloc: &mut A,
) -> Result<(), VfsError> {
    let data_off: usize = 0x20;
    // Item 0: CODE#0 (4-byte len + 16-byte A5 header = 20 bytes)
    let item_code0_rel: usize = 0;
    let item_code0_total: usize = 4 + 16;
    // Item 1: CODE#1 (4-byte len + 4-byte seg header + m68k_code)
    let item_code1_rel: usize = item_code0_total;
    let item_code1_payload_len: usize = 4 + m68k_code.len();
    let item_code1_total: usize = 4 + item_code1_payload_len;
    // Item 2: DATA#128 (4-byte len + a5_init_data)
    let item_data_rel: usize = item_code1_rel + item_code1_total;
    let item_data_total: usize = 4 + a5_init_data.len();

    let data_len: usize = item_data_rel + item_data_total;
    let map_off: usize = (data_off + data_len + 15) & !15;
    // Map layout: 28-byte map hdr + 2-byte num_types + 2*8-byte Type entries (16) + 3*12-byte Ref entries (36) = 82 bytes
    let map_len: usize = 82;

    let mut rhdr = [0u8; 16];
    rhdr[0..4].copy_from_slice(&(data_off as u32).to_be_bytes());
    rhdr[4..8].copy_from_slice(&(map_off as u32).to_be_bytes());
    rhdr[8..12].copy_from_slice(&(data_len as u32).to_be_bytes());
    rhdr[12..16].copy_from_slice(&(map_len as u32).to_be_bytes());
    vfs.write_stream::<H, A>(store, cspace, rsrc_stream_cap, 0, &rhdr, alloc)?;

    // Write CODE#0 item
    let mut c0_item = [0u8; 20];
    c0_item[0..4].copy_from_slice(&16u32.to_be_bytes());
    c0_item[4..8].copy_from_slice(&above_a5.to_be_bytes());
    c0_item[8..12].copy_from_slice(&below_a5.to_be_bytes());
    c0_item[12..16].copy_from_slice(&16u32.to_be_bytes());
    c0_item[16..20].copy_from_slice(&32u32.to_be_bytes());
    vfs.write_stream::<H, A>(
        store,
        cspace,
        rsrc_stream_cap,
        data_off + item_code0_rel,
        &c0_item,
        alloc,
    )?;

    // Write CODE#1 header + M68k payload
    let mut c1_hdr = [0u8; 8];
    c1_hdr[0..4].copy_from_slice(&(item_code1_payload_len as u32).to_be_bytes());
    c1_hdr[4..6].copy_from_slice(&0u16.to_be_bytes()); // entry_offset = 0
    c1_hdr[6..8].copy_from_slice(&0x0001u16.to_be_bytes());
    vfs.write_stream::<H, A>(
        store,
        cspace,
        rsrc_stream_cap,
        data_off + item_code1_rel,
        &c1_hdr,
        alloc,
    )?;
    if !m68k_code.is_empty() {
        vfs.write_stream::<H, A>(
            store,
            cspace,
            rsrc_stream_cap,
            data_off + item_code1_rel + 8,
            m68k_code,
            alloc,
        )?;
    }

    // Write DATA#128 item
    let d_len_be = (a5_init_data.len() as u32).to_be_bytes();
    vfs.write_stream::<H, A>(
        store,
        cspace,
        rsrc_stream_cap,
        data_off + item_data_rel,
        &d_len_be,
        alloc,
    )?;
    if !a5_init_data.is_empty() {
        vfs.write_stream::<H, A>(
            store,
            cspace,
            rsrc_stream_cap,
            data_off + item_data_rel + 4,
            a5_init_data,
            alloc,
        )?;
    }

    // Build 82-byte Resource Map
    let mut map = [0u8; 82];
    map[24..26].copy_from_slice(&28u16.to_be_bytes()); // type_list_rel = 28
    map[26..28].copy_from_slice(&82u16.to_be_bytes()); // name_list_rel = 82 (end)

    // Type List @ 28: 2 types ("CODE" x2, "DATA" x1) -> num_types_minus_1 = 1
    map[28..30].copy_from_slice(&1u16.to_be_bytes());
    // Type[0] @ 30..38: "CODE", count_m1 = 1 (2 items), ref_rel_from_type_list = 18 (2 + 16)
    map[30..34].copy_from_slice(b"CODE");
    map[34..36].copy_from_slice(&1u16.to_be_bytes());
    map[36..38].copy_from_slice(&18u16.to_be_bytes());
    // Type[1] @ 38..46: "DATA", count_m1 = 0 (1 item), ref_rel_from_type_list = 42 (18 + 2*12)
    map[38..42].copy_from_slice(b"DATA");
    map[42..44].copy_from_slice(&0u16.to_be_bytes());
    map[44..46].copy_from_slice(&42u16.to_be_bytes());

    let put_ref = |dst: &mut [u8], id: i16, rel24: usize| {
        dst[0..2].copy_from_slice(&id.to_be_bytes());
        dst[2..4].copy_from_slice(&(-1i16).to_be_bytes());
        dst[4..8].copy_from_slice(&((rel24 as u32) & 0x00FF_FFFF).to_be_bytes());
        dst[8..12].copy_from_slice(&0u32.to_be_bytes());
    };
    // Ref[0] CODE#0 @ 46..58, Ref[1] CODE#1 @ 58..70, Ref[2] DATA#128 @ 70..82
    put_ref(&mut map[46..58], 0, item_code0_rel);
    put_ref(&mut map[58..70], 1, item_code1_rel);
    put_ref(&mut map[70..82], 128, item_data_rel);

    vfs.write_stream::<H, A>(store, cspace, rsrc_stream_cap, map_off, &map, alloc)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cowfs::{COW_STORE, COW_TEST_MUTEX};
    use crate::cspace::CapRights;
    use crate::syscall::{BOOT_TEST_MUTEX, KERNEL_RUNTIME};
    use crate::vfs::VFS_MANAGER;
    use kernel_hal::{MockHal, PhysAddr};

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
            assert!(self.live > 0);
            self.live -= 1;
        }
    }

    fn root_rights() -> CapRights {
        CapRights::READ
            .union(CapRights::WRITE)
            .union(CapRights::DERIVE)
            .union(CapRights::GRANT)
            .union(CapRights::REVOKE)
    }

    #[test]
    fn verify_step9a_elf64_pt_load_pt_tls_wx_and_arch_validation() {
        let _b = BOOT_TEST_MUTEX.lock();
        let _c = COW_TEST_MUTEX.lock();
        let mut alloc = BumpReclaimAlloc {
            next: 0x0100_0000,
            live: 0,
        };

        let mut rt = KERNEL_RUNTIME.lock();
        rt.reset();
        let mut store = COW_STORE.lock();
        store.reset();
        store.init_volume_kek::<MockHal>(b"step9a-elf-kek", 1);
        let mut vfs = VFS_MANAGER.lock();
        let root_cap = vfs.mount(&mut rt.cspaces[0], 0, root_rights()).unwrap();

        let create_rw = VfsOpenFlags::CREATE
            .union(VfsOpenFlags::READ)
            .union(VfsOpenFlags::WRITE);

        // 1. 寫入標準 AArch64 ELF64（含 .text RX、.data/.bss RW 與 PT_TLS .tdata/.tbss）
        let elf_cap = vfs
            .open_stream::<MockHal>(
                &mut store,
                &mut rt.cspaces[0],
                root_cap,
                "/bin/hello_elf",
                create_rw,
            )
            .unwrap();
        write_elf64_image_to_vfs::<MockHal, _>(
            &vfs,
            &mut store,
            &rt.cspaces[0],
            elf_cap,
            ExecArch::Aarch64,
            0x0040_0000,
            &[0x01, 0x00, 0x00, 0xD4], // svc #0
            0x0040_4000,
            b"ELF-DATA",
            32,
            b"TLS-INIT-8B!",
            20,
            false,
            &mut alloc,
        )
        .unwrap();

        let policy = LoaderPolicy::strict_for_hal::<MockHal>(); // MockHal default = Aarch64
        let plan = inspect_vfs_executable::<MockHal>(
            &mut vfs,
            &mut store,
            &mut rt.cspaces[0],
            root_cap,
            "/bin/hello_elf",
            &policy,
        )
        .expect("valid ELF64 should parse");

        assert_eq!(plan.personality, PersonalityKind::LinuxElf);
        assert_eq!(plan.arch, ExecArch::Aarch64);
        assert_eq!(plan.entry_pc, 0x0040_0000);
        assert_eq!(plan.segment_count, 2);
        assert!(plan.tls.present);
        assert_eq!(plan.tls.init_size, 12);
        assert_eq!(plan.tls.total_size, 32);
        assert_eq!(plan.tls.align, 16);

        // 2. 架構不符攔截（以 x86_64 宿主策略載入 AArch64 ELF）
        let mut x64_policy = policy;
        x64_policy.expected_host_arch = ExecArch::X86_64;
        assert_eq!(
            inspect_vfs_executable::<MockHal>(
                &mut vfs,
                &mut store,
                &mut rt.cspaces[0],
                root_cap,
                "/bin/hello_elf",
                &x64_policy
            ),
            Err(LoaderError::ArchMismatch {
                expected: ExecArch::X86_64,
                found: ExecArch::Aarch64,
            })
        );

        // 3. 違反 W^X (PF_W | PF_X) 之惡意 ELF64 區段必被拒絕
        let bad_cap = vfs
            .open_stream::<MockHal>(
                &mut store,
                &mut rt.cspaces[0],
                root_cap,
                "/bin/bad_wx_elf",
                create_rw,
            )
            .unwrap();
        write_elf64_image_to_vfs::<MockHal, _>(
            &vfs,
            &mut store,
            &rt.cspaces[0],
            bad_cap,
            ExecArch::Aarch64,
            0x0040_0000,
            &[0xC0, 0x03, 0x5F, 0xD6],
            0x0040_4000,
            b"D",
            0,
            b"",
            0,
            true,
            &mut alloc,
        )
        .unwrap();
        assert_eq!(
            inspect_vfs_executable::<MockHal>(
                &mut vfs,
                &mut store,
                &mut rt.cspaces[0],
                root_cap,
                "/bin/bad_wx_elf",
                &policy
            ),
            Err(LoaderError::WxSegmentViolation)
        );

        store.reset_and_reclaim::<MockHal, _>(&mut alloc);
        vfs.reset();
        rt.reset();
        assert_eq!(alloc.live, 0);
    }

    #[test]
    fn verify_step9a_pe32plus_sections_tls_dir_and_zone_ads_quarantine() {
        let _b = BOOT_TEST_MUTEX.lock();
        let _c = COW_TEST_MUTEX.lock();
        let mut alloc = BumpReclaimAlloc {
            next: 0x0104_0000,
            live: 0,
        };

        let mut rt = KERNEL_RUNTIME.lock();
        rt.reset();
        let mut store = COW_STORE.lock();
        store.reset();
        store.init_volume_kek::<MockHal>(b"step9a-pe-kek", 1);
        let mut vfs = VFS_MANAGER.lock();
        let root_cap = vfs.mount(&mut rt.cspaces[0], 0, root_rights()).unwrap();

        let create_rw = VfsOpenFlags::CREATE
            .union(VfsOpenFlags::READ)
            .union(VfsOpenFlags::WRITE);

        // 1. 建立 Windows PE32+ (x86_64) 主資料流並附加 NTFS `:Zone.Identifier` (ZoneId=3)
        let pe_cap = vfs
            .open_stream::<MockHal>(
                &mut store,
                &mut rt.cspaces[0],
                root_cap,
                "C:\\apps\\WinTool.exe",
                create_rw,
            )
            .unwrap();
        write_pe32plus_image_to_vfs::<MockHal, _>(
            &vfs,
            &mut store,
            &rt.cspaces[0],
            pe_cap,
            ExecArch::X86_64,
            0x0040_0000,
            &[0xB8, 0x02, 0x00, 0x00, 0x00, 0xCD, 0x80],
            b"WIN64-DATA",
            b"WIN-TLS!",
            24,
            false,
            &mut alloc,
        )
        .unwrap();

        let ads_cap = vfs
            .open_stream::<MockHal>(
                &mut store,
                &mut rt.cspaces[0],
                root_cap,
                "C:\\apps\\WinTool.exe:Zone.Identifier:$DATA",
                create_rw,
            )
            .unwrap();
        vfs.write_stream::<MockHal, _>(
            &mut store,
            &rt.cspaces[0],
            ads_cap,
            0,
            b"[ZoneTransfer]\r\nZoneId=3\r\n",
            &mut alloc,
        )
        .unwrap();

        let mut policy = LoaderPolicy::strict_for_hal::<MockHal>();
        policy.expected_host_arch = ExecArch::X86_64;

        // 2. 預設嚴格策略必攔截帶有外部未受信任 ZoneId=3 之執行檔
        assert_eq!(
            inspect_vfs_executable::<MockHal>(
                &mut vfs,
                &mut store,
                &mut rt.cspaces[0],
                root_cap,
                "/apps/WinTool.exe",
                &policy
            ),
            Err(LoaderError::QuarantinedByZoneAds { zone_id: 3 })
        );

        // 3. 對 `:Zone.Identifier` 執行 Crypto-Erase 解除隔離後即可正常解析 PE32+ 與 IMAGE_TLS_DIRECTORY64
        vfs.unlink_stream::<MockHal, _>(
            &mut store,
            &rt.cspaces[0],
            root_cap,
            "/apps/WinTool.exe:Zone.Identifier",
            &mut alloc,
        )
        .unwrap();

        let plan = inspect_vfs_executable::<MockHal>(
            &mut vfs,
            &mut store,
            &mut rt.cspaces[0],
            root_cap,
            "C:\\apps\\WinTool.exe",
            &policy,
        )
        .expect("unblocked PE32+ should parse");

        assert_eq!(plan.personality, PersonalityKind::WindowsPe);
        assert_eq!(plan.arch, ExecArch::X86_64);
        assert_eq!(plan.image_base, 0x0040_0000);
        assert_eq!(plan.entry_pc, 0x0040_1000);
        assert_eq!(plan.segment_count, 3);
        assert!(plan.tls.present);
        assert_eq!(plan.tls.init_size, 8);
        assert_eq!(plan.tls.total_size, 32);
        assert_eq!(plan.tls.pe_tls_index_vaddr, 0x0040_2040);

        store.reset_and_reclaim::<MockHal, _>(&mut alloc);
        vfs.reset();
        rt.reset();
        assert_eq!(alloc.live, 0);
    }

    #[test]
    fn verify_step9a_classic_mac_namedfork_rsrc_m68k_code_and_a5_world() {
        let _b = BOOT_TEST_MUTEX.lock();
        let _c = COW_TEST_MUTEX.lock();
        let mut alloc = BumpReclaimAlloc {
            next: 0x0108_0000,
            live: 0,
        };

        let mut rt = KERNEL_RUNTIME.lock();
        rt.reset();
        let mut store = COW_STORE.lock();
        store.reset();
        store.init_volume_kek::<MockHal>(b"step9a-mac-kek", 1);
        let mut vfs = VFS_MANAGER.lock();
        let root_cap = vfs.mount(&mut rt.cspaces[0], 0, root_rights()).unwrap();

        let create_rw = VfsOpenFlags::CREATE
            .union(VfsOpenFlags::READ)
            .union(VfsOpenFlags::WRITE);

        // 建立 Classic Mac 應用程式：0-Byte 主資料流 + `/..namedfork/rsrc` Big-Endian Resource Map
        let rsrc_cap = vfs
            .open_stream::<MockHal>(
                &mut store,
                &mut rt.cspaces[0],
                root_cap,
                "/apps/MacCalc.app/..namedfork/rsrc",
                create_rw,
            )
            .unwrap();

        // M68k: MOVEQ #32,D0; ADDQ.B #2,D0; RTS
        let m68k_code: [u8; 6] = [0x70, 0x20, 0x54, 0x00, 0x4E, 0x75];
        write_mac_rsrc_fork_to_vfs::<MockHal, _>(
            &vfs,
            &mut store,
            &rt.cspaces[0],
            rsrc_cap,
            32,
            64,
            &m68k_code,
            b"A5-QUICKDRAW-GLOBALS",
            &mut alloc,
        )
        .unwrap();

        // 以標準主路徑 `/apps/MacCalc.app` 呼叫載入器 -> 見主資料流為 0 Bytes 自動路由至 `/..namedfork/rsrc`
        let policy = LoaderPolicy::strict_for_hal::<MockHal>();
        let plan = inspect_vfs_executable::<MockHal>(
            &mut vfs,
            &mut store,
            &mut rt.cspaces[0],
            root_cap,
            "/apps/MacCalc.app",
            &policy,
        )
        .expect("Classic Mac Resource Fork app should parse");

        assert_eq!(plan.personality, PersonalityKind::ClassicMacM68k);
        assert_eq!(plan.arch, ExecArch::M68k);
        assert_eq!(plan.source_fork, BinarySourceFork::AppleResourceFork);
        assert_eq!(plan.entry_pc, MAC_M68K_CODE_VADDR);
        assert_eq!(plan.segment_count, 1);
        assert_eq!(plan.segments[0].file_size, 6);
        assert!(plan.mac_a5.present);
        assert_eq!(plan.mac_a5.above_a5_size, 32);
        assert_eq!(plan.mac_a5.below_a5_size, 64);
        assert!(plan.tls.present);
        assert_eq!(plan.tls.init_size, 20);
        assert_eq!(plan.tls.total_size, 96);

        store.reset_and_reclaim::<MockHal, _>(&mut alloc);
        vfs.reset();
        rt.reset();
        assert_eq!(alloc.live, 0);
    }
}
