// kernel/core/src/loader.rs
// 100% 零 unsafe：繼承自 kernel/core 頂層 #![forbid(unsafe_code)]

use crate::cowfs::CowObjectStore;
use crate::crypto::{blake3_hash, zeroize_bytes};
use crate::cspace::{CSpace, CapHandle};
use crate::jit_codegen::{
    prepare_jit_user_context, JitCodegenError, JitEpilogueKind, JitTargetArch, JIT_CODE_CACHE,
};
use crate::jit_ir::{GuestCpuState, GuestIsa, JIT_SMC_CACHE};
use crate::sched::{PersonalityKind, ThreadArchState};
use crate::vfs::{parse_vfs_path, VfsError, VfsManager, VfsOpenFlags, MAX_VFS_PATH_LEN};
use crate::vmm::{
    FrameAllocator, MapPerms, PageGranule, PageTableWalker, Vmar, VmoTable, VmmError, PAGE_4K,
};
use kernel_hal::{ArchHal, PhysAddr, UserContext};

pub const MAX_LOAD_SEGMENTS: usize = 6;
pub const DEFAULT_USER_SPACE_LIMIT: u64 = 0x0000_0000_0200_0000;
pub const DEFAULT_PIE_BASE: u64 = 0x0000_0000_0040_0000;
pub const MAC_M68K_CODE_VADDR: u64 = 0x0000_0000_0001_0000;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ExecArch {
    X86_64,
    Aarch64,
    Riscv64,
    Riscv32,
    Mips64,
    LoongArch64,
    S390x,
    Ppc64,
    Sparc64,
    Hexagon,
    M68k,
}

impl ExecArch {
    pub fn host_from_hal<H: ArchHal>() -> Self {
        match H::user_code_arch_id() {
            1 => Self::X86_64,
            2 => Self::Aarch64,
            3 => Self::Riscv64,
            6 => Self::Riscv32,
            8 => Self::Mips64,
            9 => Self::LoongArch64,
            10 => Self::S390x,
            12 => Self::Ppc64,
            14 => Self::Sparc64,
            15 => Self::Hexagon,
            _ => Self::Aarch64,
        }
    }

    pub const fn accepts_elf_endian(self, endian: abi::endian::DataEndian) -> bool {
        match self {
            Self::X86_64 | Self::Riscv64 | Self::Riscv32 | Self::LoongArch64 | Self::Hexagon => {
                matches!(endian, abi::endian::DataEndian::Little)
            }
            Self::S390x | Self::Sparc64 | Self::M68k => {
                matches!(endian, abi::endian::DataEndian::Big)
            }
            Self::Aarch64 | Self::Mips64 | Self::Ppc64 => true,
        }
    }

    pub const fn default_elf_endian(self) -> abi::endian::DataEndian {
        match self {
            Self::S390x | Self::Ppc64 | Self::Sparc64 | Self::M68k => abi::endian::DataEndian::Big,
            Self::X86_64
            | Self::Aarch64
            | Self::Riscv64
            | Self::Riscv32
            | Self::Mips64
            | Self::LoongArch64
            | Self::Hexagon => {
                abi::endian::DataEndian::Little
            }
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
    Vmm(VmmError),
    Jit(JitCodegenError),
    OutOfMemory,
    TlsBlockTooLarge,
    PayloadFrameLimitExceeded,
}

impl From<VmmError> for LoaderError {
    fn from(e: VmmError) -> Self {
        Self::Vmm(e)
    }
}

impl From<JitCodegenError> for LoaderError {
    fn from(e: JitCodegenError) -> Self {
        Self::Jit(e)
    }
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
    pub endian: abi::endian::DataEndian,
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
            endian: abi::endian::DataEndian::Little,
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

    if &ehdr[0..4] != b"\x7FELF" || ehdr[4] != 2 || ehdr[6] != 1 {
        return Err(LoaderError::MalformedHeader);
    }
    let endian = abi::endian::DataEndian::from_elf_ei_data(ehdr[5])
        .ok_or(LoaderError::MalformedHeader)?;

    let e_type = endian.read_u16(&ehdr, 16).ok_or(LoaderError::MalformedHeader)?;
    if e_type != 2 && e_type != 3 {
        return Err(LoaderError::MalformedHeader);
    }

    let e_machine = endian.read_u16(&ehdr, 18).ok_or(LoaderError::MalformedHeader)?;
    let arch = match e_machine {
        62 => ExecArch::X86_64,
        183 => ExecArch::Aarch64,
        // 註：Step 9C 暫沿用 ELF64 容器承載 RV32I 雙 TLS；完整 ELF32 (EI_CLASS=1) 容器分流於階段 18 獨立拆分
        243 => if policy.expected_host_arch == ExecArch::Riscv32 {
            ExecArch::Riscv32
        } else {
            ExecArch::Riscv64
        },
        8 | 10 => ExecArch::Mips64,
        258 => ExecArch::LoongArch64,
        22 => ExecArch::S390x,
        21 => ExecArch::Ppc64,
        43 => ExecArch::Sparc64,
        164 => ExecArch::Hexagon,
        other => return Err(LoaderError::UnsupportedMachine(other)),
    };
    if !arch.accepts_elf_endian(endian) {
        return Err(LoaderError::MalformedHeader);
    }
    if arch != policy.expected_host_arch {
        return Err(LoaderError::ArchMismatch {
            expected: policy.expected_host_arch,
            found: arch,
        });
    }

    let slide = if e_type == 3 { policy.pie_base } else { 0 };
    let e_entry = endian.read_u64(&ehdr, 24).ok_or(LoaderError::MalformedHeader)?;
    let entry_pc = e_entry
        .checked_add(slide)
        .ok_or(LoaderError::MalformedHeader)?;
    let e_phoff = usize::try_from(endian.read_u64(&ehdr, 32).ok_or(LoaderError::MalformedHeader)?)
        .map_err(|_| LoaderError::TruncatedSegment)?;
    let e_phentsize = endian.read_u16(&ehdr, 54).ok_or(LoaderError::MalformedHeader)? as usize;
    let e_phnum = endian.read_u16(&ehdr, 56).ok_or(LoaderError::MalformedHeader)? as usize;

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
    plan.endian = endian;
    plan.source_fork = BinarySourceFork::PrimaryData;
    plan.entry_pc = entry_pc;

    let mut lowest_vaddr = u64::MAX;
    let mut phdr = [0u8; 56];

    for idx in 0..e_phnum {
        let off = e_phoff + idx * e_phentsize;
        read_exact_stream::<H>(vfs, store, cspace, stream_cap, off, &mut phdr)?;

        let p_type = endian.read_u32(&phdr, 0).ok_or(LoaderError::MalformedHeader)?;
        let p_flags = endian.read_u32(&phdr, 4).ok_or(LoaderError::MalformedHeader)?;
        let p_offset = endian.read_u64(&phdr, 8).ok_or(LoaderError::MalformedHeader)?;
        let p_vaddr = endian.read_u64(&phdr, 16).ok_or(LoaderError::MalformedHeader)?;
        let p_filesz = endian.read_u64(&phdr, 32).ok_or(LoaderError::MalformedHeader)?;
        let p_memsz = endian.read_u64(&phdr, 40).ok_or(LoaderError::MalformedHeader)?;
        let p_align = endian.read_u64(&phdr, 48).ok_or(LoaderError::MalformedHeader)?;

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
        0x5032 => ExecArch::Riscv32,
        0x6264 => ExecArch::LoongArch64,
        0x5390 => ExecArch::S390x, // Liberate internal PE32+ tag (COFF has no official s390x machine id)
        0x4858 => ExecArch::Hexagon, // Liberate internal PE32+ tag ("HX")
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
    plan.endian = abi::endian::DataEndian::Big;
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
        ExecArch::Riscv64 | ExecArch::Riscv32 => 243,
        ExecArch::Mips64 => 8,
        ExecArch::LoongArch64 => 258,
        ExecArch::S390x => 22,
        ExecArch::Ppc64 => 21,
        ExecArch::Sparc64 => 43,
        ExecArch::Hexagon => 164,
        ExecArch::M68k => 4,
    };
    let endian = arch.default_elf_endian();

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
    ehdr[5] = endian.to_elf_ei_data();
    ehdr[6] = 1; // EV_CURRENT
    endian.write_u16(&mut ehdr, 16, 2); // ET_EXEC
    endian.write_u16(&mut ehdr, 18, e_machine);
    endian.write_u32(&mut ehdr, 20, 1);
    endian.write_u64(&mut ehdr, 24, code_vaddr);
    endian.write_u64(&mut ehdr, 32, 64); // e_phoff = 64
    endian.write_u16(&mut ehdr, 52, 64);
    endian.write_u16(&mut ehdr, 54, 56);
    endian.write_u16(&mut ehdr, 56, phnum);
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
        endian.write_u32(&mut p, 0, p_type);
        endian.write_u32(&mut p, 4, p_flags);
        endian.write_u64(&mut p, 8, p_off);
        endian.write_u64(&mut p, 16, p_va);
        endian.write_u64(&mut p, 24, p_va);
        endian.write_u64(&mut p, 32, p_fsz);
        endian.write_u64(&mut p, 40, p_msz);
        endian.write_u64(&mut p, 48, p_align);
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
        ExecArch::Riscv32 => 0x5032,
        ExecArch::LoongArch64 => 0x6264,
        ExecArch::S390x => 0x5390,
        ExecArch::Hexagon => 0x4858,
        ExecArch::M68k
        | ExecArch::Mips64
        | ExecArch::Ppc64
        | ExecArch::Sparc64 => 0x0268,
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

// ============================================================================
// 第 9B 步：VMM 按頁串流映射器、三大人格雙 TLS 記憶體建構器與硬體暫存器綁定
// ============================================================================

pub const LOADER_JIT_EXEC_RX_BASE: u64 = 0x0000_0000_0060_0000;
pub const LOADER_JIT_STAGE_RW_VADDR: u64 = 0x0000_0000_0070_0000;
pub const LOADER_USER_STACK_VADDR: u64 = 0x0000_0000_0080_0000;
pub const LOADER_USER_STACK_PAGES: usize = 2;
pub const LOADER_USER_STACK_TOP: u64 =
    LOADER_USER_STACK_VADDR + ((LOADER_USER_STACK_PAGES as u64) * PAGE_4K);
pub const LOADER_USER_INITIAL_SP: u64 = LOADER_USER_STACK_TOP - 16;

pub const LOADER_NATIVE_TLS_VADDR: u64 = 0x0000_0000_00B0_0000;
pub const LOADER_PERSONALITY_TLS_VADDR: u64 = 0x0000_0000_00B0_1000;

/// ELF TCB 樞紐設於頁內 +0x800，同時相容 x86_64 Variant II 負偏移與 ARM64/RV64 Variant I 正偏移
pub const ELF_TCB_PIVOT_OFFSET: usize = 0x0800;
pub const ELF_TCB_PIVOT_VADDR: u64 = LOADER_PERSONALITY_TLS_VADDR + (ELF_TCB_PIVOT_OFFSET as u64);

/// Windows 64-bit TEB / PEB / TlsArray 固定頁內版面
pub const WIN_TEB_VADDR: u64 = LOADER_PERSONALITY_TLS_VADDR;
pub const WIN_PEB_OFFSET: usize = 0x0200;
pub const WIN_PEB_VADDR: u64 = LOADER_PERSONALITY_TLS_VADDR + (WIN_PEB_OFFSET as u64);
pub const WIN_TLS_ARRAY_OFFSET: usize = 0x0300;
pub const WIN_TLS_ARRAY_VADDR: u64 = LOADER_PERSONALITY_TLS_VADDR + (WIN_TLS_ARRAY_OFFSET as u64);
pub const WIN_TLS_DATA_OFFSET: usize = 0x0400;
pub const WIN_TLS_DATA_VADDR: u64 = LOADER_PERSONALITY_TLS_VADDR + (WIN_TLS_DATA_OFFSET as u64);

/// Classic Mac A5-World 與 M68k JIT GuestCpuState 固定頁內版面
pub const MAC_A5_PIVOT_OFFSET: usize = 0x0400;
pub const MAC_A5_WORLD_VADDR: u64 = LOADER_PERSONALITY_TLS_VADDR + (MAC_A5_PIVOT_OFFSET as u64);
pub const MAC_JIT_CPU_STATE_OFFSET: usize = 0x0800;
pub const MAC_JIT_CPU_STATE_VADDR: u64 =
    LOADER_PERSONALITY_TLS_VADDR + (MAC_JIT_CPU_STATE_OFFSET as u64);

pub const MICROKERNEL_TCB_MAGIC: u64 = 0x4C49_424F_535F_5443; // "LIBOS_TC"
pub const MAX_IMAGE_PAYLOAD_FRAMES: usize = 24;
const VMO_CHUNK_PAGES: usize = 4;

#[inline]
const fn align_up_usize(val: usize, align: usize) -> usize {
    let a = if align.is_power_of_two() && align >= 8 {
        align
    } else {
        16
    };
    (val + (a - 1)) & !(a - 1)
}

#[inline]
const fn personality_tag_id(p: PersonalityKind) -> u64 {
    match p {
        PersonalityKind::MicrokernelNative => 0,
        PersonalityKind::LinuxElf => 1,
        PersonalityKind::WindowsPe => 2,
        PersonalityKind::Retro6502 => 3,
        PersonalityKind::ClassicMacM68k | PersonalityKind::RetroM68k => 4,
        PersonalityKind::DosReal16 => 5,
    }
}

/// 雙 TLS 虛擬位址與硬體暫存器對應描述
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DualTlsBinding {
    /// 微核心原生系統 TCB 基底 (`0x00B0_0000`)
    pub microkernel_tcb_vaddr: u64,
    /// 客體人格錨點（ELF `tp` / Windows `TEB` / Classic Mac `A5`）
    pub personality_anchor_vaddr: u64,
    /// 客體靜態 TLS 資料首個位元組之虛擬位址（`.tdata[0]` / `.tls[0]` / `DATA#128[0]`）
    pub tls_payload_vaddr: u64,
    /// 綁定至硬體主暫存器（`IA32_FS_BASE` / `TPIDR_EL0` / `tp`）之值
    pub hw_native_reg: u64,
    /// 綁定至硬體副暫存器（`IA32_GS_BASE` / `TPIDRRO_EL0`+`x18` / `gp`）之值
    pub hw_personality_reg: u64,
    /// BLAKE3 衍生之堆疊／TCB 防溢位金絲雀值
    pub abi_canary: u64,
}

/// 已完成 VMM 映射、W^X 檢驗、雙 TLS 建構與硬體暫存器準備之可執行進程映像
pub struct LoadedProcessImage {
    pub plan: LoadedImagePlan,
    pub pt_root: PhysAddr,
    pub dual_tls: DualTlsBinding,
    pub entry_ctx: UserContext,
    pub uses_jit_arena: bool,
    pub mapped_segment_pages: usize,
    pub payload_frame_count: usize,
    pub payload_frames: [PhysAddr; MAX_IMAGE_PAYLOAD_FRAMES],
}

impl LoadedProcessImage {
    fn track_frame(&mut self, paddr: PhysAddr) -> Result<(), LoaderError> {
        if self.payload_frame_count >= MAX_IMAGE_PAYLOAD_FRAMES {
            return Err(LoaderError::PayloadFrameLimitExceeded);
        }
        self.payload_frames[self.payload_frame_count] = paddr;
        self.payload_frame_count += 1;
        Ok(())
    }

    /// 將此進程之雙 TLS 基底正式寫入當前 CPU 硬體暫存器與 `entry_ctx`
    pub fn activate_dual_tls_on_cpu<H: ArchHal>(&mut self) {
        H::bind_dual_tls_context(
            &mut self.entry_ctx,
            self.dual_tls.hw_native_reg,
            self.dual_tls.hw_personality_reg,
        );
    }

    /// 轉換為排程器 `ThreadArchState`（保留全部已綁定之 UserContext GPR 與入口 PC/SP）
    pub fn to_thread_arch_state(&self) -> ThreadArchState {
        let mut arch =
            ThreadArchState::with_entry(self.entry_ctx.pc, self.entry_ctx.sp, self.pt_root);
        arch.regs = self.entry_ctx;
        arch
    }

    /// 清零並歸還所有為此映像配置之資料／程式碼／堆疊／雙 TLS／JIT 實體頁至 PMM
    pub fn reclaim_payload_frames<H: ArchHal, A: FrameAllocator>(&mut self, alloc: &mut A) -> usize {
        let mut freed = 0usize;
        for i in 0..self.payload_frame_count {
            let p = self.payload_frames[i];
            if p != 0 {
                let _ = H::with_phys_frame_mut(p, 12, |buf| zeroize_bytes(buf));
                alloc.free_frame_4k(p);
                self.payload_frames[i] = 0;
                freed += 1;
            }
        }
        self.payload_frame_count = 0;
        if self.uses_jit_arena {
            JIT_CODE_CACHE.lock().reset_and_reclaim::<H, A>(alloc);
            JIT_SMC_CACHE.lock().reset();
            self.uses_jit_arena = false;
        }
        freed
    }
}

fn hw_pte_respects_wx<H: ArchHal>(raw_pte: u64) -> bool {
    match H::user_code_arch_id() {
        1 => {
            // x86_64: Present=1，且不可同時具備 RW(bit 1)=1 與 NX(bit 63)=0
            let present = (raw_pte & 1) != 0;
            let writable = (raw_pte & (1u64 << 1)) != 0;
            let executable = (raw_pte & (1u64 << 63)) == 0;
            present && !(writable && executable)
        }
        2 => {
            // AArch64: Valid=0b11，不可同時具備 AP[2](bit 7)=0 (RW) 與 UXN(bit 54)=0 (Exec)
            let valid = (raw_pte & 0b11) == 0b11;
            let writable = (raw_pte & (1u64 << 7)) == 0;
            let executable = (raw_pte & (1u64 << 54)) == 0;
            valid && !(writable && executable)
        }
        3 | 6 | 15 => {
            // RISC-V Sv32/Sv39/Sv48 & Hexagon SwTLB: V(bit 0)=1，不可同時具備 W(bit 2)=1 與 X(bit 3)=1
            let valid = (raw_pte & 1) != 0;
            let writable = (raw_pte & (1u64 << 2)) != 0;
            let executable = (raw_pte & (1u64 << 3)) != 0;
            valid && !(writable && executable)
        }
        9 => {
            // LoongArch64: V(0)=1，不可同時具備 W(8)=1 與 NX(62)=0
            let valid = (raw_pte & 1) != 0;
            let writable = (raw_pte & (1u64 << 8)) != 0;
            let executable = (raw_pte & (1u64 << 62)) == 0;
            valid && !(writable && executable)
        }
        10 => {
            // s390x Format-0 PTE: I(0x400)=0 表示有效（RX 頁另以 P=1 與 VMAR 權限強制 W^X）
            (raw_pte & 0x400) == 0
        }
        _ => raw_pte != 0,
    }
}

/// 以 128-Byte 串流視窗自加密 VFS 複製指定區間至單一已分配 4KB 實體頁（零 4KB 堆疊陣列）
#[allow(clippy::too_many_arguments)]
fn stream_vfs_into_frame<H: ArchHal>(
    vfs: &VfsManager,
    store: &CowObjectStore,
    cspace: &CSpace,
    stream_cap: CapHandle,
    file_offset: usize,
    frame_paddr: PhysAddr,
    in_frame_offset: usize,
    len: usize,
) -> Result<(), LoaderError> {
    if len == 0 {
        return Ok(());
    }
    if in_frame_offset.saturating_add(len) > (PAGE_4K as usize) {
        return Err(LoaderError::AddressOutOfBounds);
    }
    let mut chunk = [0u8; 128];
    let mut done = 0usize;
    while done < len {
        let take = 128.min(len - done);
        read_exact_stream::<H>(
            vfs,
            store,
            cspace,
            stream_cap,
            file_offset + done,
            &mut chunk[..take],
        )?;
        let dst_off = in_frame_offset + done;
        H::with_phys_frame_mut(frame_paddr, 12, |fbuf| {
            fbuf[dst_off..dst_off + take].copy_from_slice(&chunk[..take]);
        })
        .map_err(VmmError::Hal)?;
        done += take;
    }
    zeroize_bytes(&mut chunk);
    Ok(())
}

/// 分批（每批最多 4 頁以適配 VmoSlot 容量）將實體頁陣列封裝為 VMO 並映射進 VMAR + 硬體頁表
#[allow(clippy::too_many_arguments)]
fn map_frames_chunked<H: ArchHal, A: FrameAllocator>(
    vmos: &mut VmoTable,
    vmar: &mut Vmar,
    pt_root: PhysAddr,
    base_vaddr: u64,
    frames: &[PhysAddr],
    perms: MapPerms,
    alloc: &mut A,
) -> Result<(), LoaderError> {
    if perms.contains(MapPerms::WRITE) && perms.contains(MapPerms::EXEC) {
        return Err(LoaderError::WxSegmentViolation);
    }
    let mode = H::mmu_mode();
    let mut idx = 0usize;
    while idx < frames.len() {
        let batch = VMO_CHUNK_PAGES.min(frames.len() - idx);
        let chunk_va = base_vaddr + ((idx as u64) * PAGE_4K);
        let chunk_len = (batch as u64) * PAGE_4K;
        let vmo_id = vmos.create_from_frames(&frames[idx..idx + batch])?;
        vmar.map_vmo::<H, A>(
            vmos,
            vmo_id,
            0,
            chunk_va,
            chunk_len,
            PageGranule::Page4K,
            perms,
            pt_root,
            mode,
            alloc,
        )?;
        for p in 0..batch {
            let va = chunk_va + ((p as u64) * PAGE_4K);
            let tr = PageTableWalker::translate::<H>(pt_root, mode, va)?;
            if !hw_pte_respects_wx::<H>(tr.raw_pte) {
                return Err(LoaderError::WxSegmentViolation);
            }
        }
        idx += batch;
    }
    Ok(())
}

fn write_microkernel_system_tcb<H: ArchHal>(
    native_frame: PhysAddr,
    personality: PersonalityKind,
    peer_tls_vaddr: u64,
    canary: u64,
) -> Result<(), LoaderError> {
    H::with_phys_frame_mut(native_frame, 12, |buf| {
        buf.fill(0);
        buf[0x00..0x08].copy_from_slice(&LOADER_NATIVE_TLS_VADDR.to_le_bytes());
        buf[0x08..0x10].copy_from_slice(&personality_tag_id(personality).to_le_bytes());
        buf[0x10..0x18].copy_from_slice(&(LOADER_NATIVE_TLS_VADDR + 0x0100).to_le_bytes());
        buf[0x18..0x20].copy_from_slice(&canary.to_le_bytes());
        buf[0x20..0x28].copy_from_slice(&peer_tls_vaddr.to_le_bytes());
        buf[0x28..0x30].copy_from_slice(&canary.to_le_bytes());
        buf[0x30..0x38].copy_from_slice(&MICROKERNEL_TCB_MAGIC.to_le_bytes());
    })
    .map_err(VmmError::Hal)?;
    Ok(())
}

fn open_source_stream_for_plan<H: ArchHal>(
    vfs: &mut VfsManager,
    store: &mut CowObjectStore,
    cspace: &mut CSpace,
    root_cap: CapHandle,
    raw_path: &str,
    source_fork: BinarySourceFork,
) -> Result<CapHandle, LoaderError> {
    match source_fork {
        BinarySourceFork::PrimaryData => {
            Ok(vfs.open_stream::<H>(store, cspace, root_cap, raw_path, VfsOpenFlags::READ)?)
        }
        BinarySourceFork::AppleResourceFork => {
            let parsed = parse_vfs_path(raw_path)?;
            if parsed.stream_name_bytes() == b"rsrc" {
                Ok(vfs.open_stream::<H>(store, cspace, root_cap, raw_path, VfsOpenFlags::READ)?)
            } else {
                let mut base_copy = [0u8; MAX_VFS_PATH_LEN];
                let blen = parsed.base_path_bytes().len();
                base_copy[..blen].copy_from_slice(parsed.base_path_bytes());
                let mut rsrc_buf = [0u8; 96];
                let rsrc_path =
                    build_substream_path(&base_copy[..blen], b"/..namedfork/rsrc", &mut rsrc_buf)?;
                Ok(vfs.open_stream::<H>(store, cspace, root_cap, rsrc_path, VfsOpenFlags::READ)?)
            }
        }
    }
}

/// 一步完成：VFS 嗅探與 Zone.Identifier 閘門 -> 按頁串流映射與 .bss 清零 -> 三大人格雙 TLS 建構 -> 硬體雙 TLS 綁定
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn materialize_vfs_executable<H: ArchHal, A: FrameAllocator>(
    vfs: &mut VfsManager,
    store: &mut CowObjectStore,
    cspace: &mut CSpace,
    root_cap: CapHandle,
    raw_path: &str,
    policy: &LoaderPolicy,
    vmos: &mut VmoTable,
    vmar: &mut Vmar,
    pt_root: PhysAddr,
    alloc: &mut A,
) -> Result<LoadedProcessImage, LoaderError> {
    let plan = inspect_vfs_executable::<H>(vfs, store, cspace, root_cap, raw_path, policy)?;

    let mut canary_seed = [0u8; 40];
    let path_bytes = raw_path.as_bytes();
    let take_p = path_bytes.len().min(32);
    canary_seed[..take_p].copy_from_slice(&path_bytes[..take_p]);
    canary_seed[32..40].copy_from_slice(&plan.entry_pc.to_le_bytes());
    let b3 = blake3_hash(&canary_seed);
    let abi_canary = u64::from_le_bytes([b3[0], b3[1], b3[2], b3[3], b3[4], b3[5], b3[6], 0x00]);

    let mut img = LoadedProcessImage {
        plan,
        pt_root,
        dual_tls: DualTlsBinding {
            microkernel_tcb_vaddr: LOADER_NATIVE_TLS_VADDR,
            personality_anchor_vaddr: LOADER_PERSONALITY_TLS_VADDR,
            tls_payload_vaddr: LOADER_PERSONALITY_TLS_VADDR,
            hw_native_reg: LOADER_NATIVE_TLS_VADDR,
            hw_personality_reg: LOADER_PERSONALITY_TLS_VADDR,
            abi_canary,
        },
        entry_ctx: UserContext::new_entry(plan.entry_pc, LOADER_USER_INITIAL_SP),
        uses_jit_arena: false,
        mapped_segment_pages: 0,
        payload_frame_count: 0,
        payload_frames: [0; MAX_IMAGE_PAYLOAD_FRAMES],
    };

    let src_cap =
        open_source_stream_for_plan::<H>(vfs, store, cspace, root_cap, raw_path, plan.source_fork)?;

    let build_res = (|| -> Result<(), LoaderError> {
        // 1. 按頁配置、清零（含 .bss）並以 128-Byte 串流視窗載入所有執行檔區段
        for seg in plan.active_segments() {
            let map_base = seg.vaddr & !(PAGE_4K - 1);
            let seg_end = seg
                .vaddr
                .checked_add(seg.mem_size)
                .ok_or(LoaderError::AddressOutOfBounds)?;
            let map_end = seg_end
                .checked_add(PAGE_4K - 1)
                .ok_or(LoaderError::AddressOutOfBounds)?
                & !(PAGE_4K - 1);
            let page_count = ((map_end - map_base) / PAGE_4K) as usize;
            if page_count == 0 || page_count > 12 {
                return Err(LoaderError::AddressOutOfBounds);
            }

            let mut seg_frames = [0 as PhysAddr; 12];
            for slot in &mut seg_frames[..page_count] {
                let frame = alloc.alloc_frame_4k().ok_or(LoaderError::OutOfMemory)?;
                H::with_phys_frame_mut(frame, 12, |buf| buf.fill(0)).map_err(VmmError::Hal)?;
                img.track_frame(frame)?;
                *slot = frame;
            }

            // 串流寫入檔案初始化區間 [0..seg.file_size)，其餘自動保留為 0 (.bss)
            let mut copied = 0usize;
            while copied < seg.file_size {
                let cur_va = seg.vaddr + (copied as u64);
                let p_idx = ((cur_va - map_base) / PAGE_4K) as usize;
                let in_page_off = (cur_va & (PAGE_4K - 1)) as usize;
                let page_rem = (PAGE_4K as usize) - in_page_off;
                let to_copy = page_rem.min(seg.file_size - copied);

                stream_vfs_into_frame::<H>(
                    vfs,
                    store,
                    cspace,
                    src_cap,
                    seg.file_offset + copied,
                    seg_frames[p_idx],
                    in_page_off,
                    to_copy,
                )?;
                copied += to_copy;
            }

            if seg.perms.contains(MapPerms::EXEC) {
                for &frame in &seg_frames[..page_count] {
                    H::sync_user_code_frame(frame);
                }
            }

            map_frames_chunked::<H, A>(
                vmos,
                vmar,
                pt_root,
                map_base,
                &seg_frames[..page_count],
                seg.perms,
                alloc,
            )?;
            img.mapped_segment_pages += page_count;
        }

        // 2. 配置並映射隔離之 User Stack（2 * 4KB = 8 KiB，USER | READ | WRITE，嚴禁 EXEC）
        let user_rw = MapPerms::USER.union(MapPerms::READ).union(MapPerms::WRITE);
        let mut stack_frames = [0 as PhysAddr; LOADER_USER_STACK_PAGES];
        for sf in &mut stack_frames {
            let frame = alloc.alloc_frame_4k().ok_or(LoaderError::OutOfMemory)?;
            H::with_phys_frame_mut(frame, 12, |buf| buf.fill(0)).map_err(VmmError::Hal)?;
            img.track_frame(frame)?;
            *sf = frame;
        }
        map_frames_chunked::<H, A>(
            vmos,
            vmar,
            pt_root,
            LOADER_USER_STACK_VADDR,
            &stack_frames,
            user_rw,
            alloc,
        )?;

        // 3. 配置雙 TLS 實體頁（Page A: 微核心原生 SystemTcb；Page B: 客體 OS 人格專屬 TLS / TEB / A5-World）
        let native_tls_frame = alloc.alloc_frame_4k().ok_or(LoaderError::OutOfMemory)?;
        H::with_phys_frame_mut(native_tls_frame, 12, |b| b.fill(0)).map_err(VmmError::Hal)?;
        img.track_frame(native_tls_frame)?;

        let foreign_tls_frame = alloc.alloc_frame_4k().ok_or(LoaderError::OutOfMemory)?;
        H::with_phys_frame_mut(foreign_tls_frame, 12, |b| b.fill(0)).map_err(VmmError::Hal)?;
        img.track_frame(foreign_tls_frame)?;

        match plan.personality {
            PersonalityKind::LinuxElf | PersonalityKind::MicrokernelNative => {
                // Linux ELF64 TCB：x86_64 採用 Variant II（負偏移），AArch64 / RISC-V 64 採用 Variant I
                let align = plan.tls.align.max(16);
                let aligned_total = align_up_usize(plan.tls.total_size, align);
                if aligned_total > 0x0700 {
                    return Err(LoaderError::TlsBlockTooLarge);
                }

                let tcb_end = plan.endian;
                let (elf_tp_vaddr, tls_data_in_page) = match plan.arch {
                    ExecArch::X86_64 | ExecArch::S390x | ExecArch::Sparc64 => {
                        // ELF TLS Variant II（x86_64 %fs / s390x %a0:%a1 / SPARC64 %g7）：負向靜態 TLS + 客體端序 TCB 標頭
                        let data_off = ELF_TCB_PIVOT_OFFSET - aligned_total;
                        let tp_va = ELF_TCB_PIVOT_VADDR;
                        let data_va = LOADER_PERSONALITY_TLS_VADDR + (data_off as u64);
                        H::with_phys_frame_mut(foreign_tls_frame, 12, |buf| {
                            tcb_end.write_u64(buf, ELF_TCB_PIVOT_OFFSET, tp_va);
                            tcb_end.write_u64(buf, ELF_TCB_PIVOT_OFFSET + 8, tp_va + 16);
                            tcb_end.write_u64(buf, ELF_TCB_PIVOT_OFFSET + 16, data_va);
                            tcb_end.write_u64(buf, ELF_TCB_PIVOT_OFFSET + 0x28, abi_canary);
                        })
                        .map_err(VmmError::Hal)?;
                        (tp_va, data_off)
                    }
                    ExecArch::Aarch64 | ExecArch::M68k => {
                        let hdr_padded = align_up_usize(16, align);
                        let data_off = ELF_TCB_PIVOT_OFFSET + hdr_padded;
                        if data_off + aligned_total > (PAGE_4K as usize) {
                            return Err(LoaderError::TlsBlockTooLarge);
                        }
                        let tp_va = ELF_TCB_PIVOT_VADDR;
                        let data_va = LOADER_PERSONALITY_TLS_VADDR + (data_off as u64);
                        H::with_phys_frame_mut(foreign_tls_frame, 12, |buf| {
                            tcb_end.write_u64(buf, ELF_TCB_PIVOT_OFFSET, data_va);
                            tcb_end.write_u64(buf, ELF_TCB_PIVOT_OFFSET + 8, tp_va);
                        })
                        .map_err(VmmError::Hal)?;
                        (tp_va, data_off)
                    }
                    ExecArch::Riscv64
                    | ExecArch::Riscv32
                    | ExecArch::LoongArch64 | ExecArch::Hexagon
                    | ExecArch::Ppc64
                    | ExecArch::Mips64 => {
                        // ELF TLS Variant I (TP 指向靜態 TLS 區起點，前 16 Bytes [tp-16..tp) 為客體端序 TCB 標頭)
                        let data_off = ELF_TCB_PIVOT_OFFSET;
                        if data_off + aligned_total > (PAGE_4K as usize) {
                            return Err(LoaderError::TlsBlockTooLarge);
                        }
                        let tp_va = ELF_TCB_PIVOT_VADDR;
                        H::with_phys_frame_mut(foreign_tls_frame, 12, |buf| {
                            tcb_end.write_u64(buf, ELF_TCB_PIVOT_OFFSET - 16, tp_va);
                            tcb_end.write_u64(buf, ELF_TCB_PIVOT_OFFSET - 8, tp_va);
                        })
                        .map_err(VmmError::Hal)?;
                        (tp_va, data_off)
                    }
                };

                if plan.tls.present && plan.tls.init_size > 0 {
                    stream_vfs_into_frame::<H>(
                        vfs,
                        store,
                        cspace,
                        src_cap,
                        plan.tls.init_file_offset,
                        foreign_tls_frame,
                        tls_data_in_page,
                        plan.tls.init_size,
                    )?;
                }

                write_microkernel_system_tcb::<H>(
                    native_tls_frame,
                    plan.personality,
                    elf_tp_vaddr,
                    abi_canary,
                )?;

                // ELF64 執行緒主暫存器 (FS / TPIDR_EL0 / tp) 指向 ELF TCB，副暫存器 (GS / TPIDRRO_EL0+x18 / gp) 指向微核心 SystemTcb
                img.dual_tls = DualTlsBinding {
                    microkernel_tcb_vaddr: LOADER_NATIVE_TLS_VADDR,
                    personality_anchor_vaddr: elf_tp_vaddr,
                    tls_payload_vaddr: LOADER_PERSONALITY_TLS_VADDR + (tls_data_in_page as u64),
                    hw_native_reg: elf_tp_vaddr,
                    hw_personality_reg: LOADER_NATIVE_TLS_VADDR,
                    abi_canary,
                };
            }
            PersonalityKind::WindowsPe => {
                // Windows 64-bit TEB (0x00B0_1000) + PEB (0x00B0_1200) + TlsArray (0x00B0_1300) + Module0 TLS (0x00B0_1400)
                if WIN_TLS_DATA_OFFSET.saturating_add(plan.tls.total_size) > (PAGE_4K as usize) {
                    return Err(LoaderError::TlsBlockTooLarge);
                }
                if plan.tls.present && plan.tls.init_size > 0 {
                    stream_vfs_into_frame::<H>(
                        vfs,
                        store,
                        cspace,
                        src_cap,
                        plan.tls.init_file_offset,
                        foreign_tls_frame,
                        WIN_TLS_DATA_OFFSET,
                        plan.tls.init_size,
                    )?;
                }

                H::with_phys_frame_mut(foreign_tls_frame, 12, |buf| {
                    // TEB (NT_TIB64 + ClientId + ThreadLocalStoragePointer + PEB)
                    buf[0x00..0x08].copy_from_slice(&u64::MAX.to_le_bytes()); // ExceptionList = -1
                    buf[0x08..0x10].copy_from_slice(&LOADER_USER_STACK_TOP.to_le_bytes()); // StackBase
                    buf[0x10..0x18].copy_from_slice(&LOADER_USER_STACK_VADDR.to_le_bytes()); // StackLimit
                    buf[0x30..0x38].copy_from_slice(&WIN_TEB_VADDR.to_le_bytes()); // NtCurrentTeb() Self
                    buf[0x40..0x48].copy_from_slice(&1u64.to_le_bytes()); // UniqueProcess
                    buf[0x48..0x50].copy_from_slice(&1u64.to_le_bytes()); // UniqueThread
                    buf[0x58..0x60].copy_from_slice(&WIN_TLS_ARRAY_VADDR.to_le_bytes()); // ThreadLocalStoragePointer
                    buf[0x60..0x68].copy_from_slice(&WIN_PEB_VADDR.to_le_bytes()); // ProcessEnvironmentBlock

                    // PEB @ +0x200
                    buf[WIN_PEB_OFFSET + 0x02] = 0; // BeingDebugged = 0
                    buf[WIN_PEB_OFFSET + 0x10..WIN_PEB_OFFSET + 0x18]
                        .copy_from_slice(&plan.image_base.to_le_bytes()); // ImageBaseAddress

                    // TlsArray[0] @ +0x300 -> Module 0 TLS block (0x00B0_1400)
                    buf[WIN_TLS_ARRAY_OFFSET..WIN_TLS_ARRAY_OFFSET + 8]
                        .copy_from_slice(&WIN_TLS_DATA_VADDR.to_le_bytes());
                })
                .map_err(VmmError::Hal)?;

                // 將 `.data` 內之 `_tls_index` (AddressOfIndex) 重定位寫入 Slot 0
                if plan.tls.present && plan.tls.pe_tls_index_vaddr != 0 {
                    let idx_va = plan.tls.pe_tls_index_vaddr;
                    let idx_off = (idx_va & (PAGE_4K - 1)) as usize;
                    if idx_off + 4 > (PAGE_4K as usize) {
                        return Err(LoaderError::MalformedHeader);
                    }
                    let tr = PageTableWalker::translate::<H>(pt_root, H::mmu_mode(), idx_va)?;
                    let idx_frame = tr.paddr & !(PAGE_4K - 1);
                    H::with_phys_frame_mut(idx_frame, 12, |dbuf| {
                        dbuf[idx_off..idx_off + 4].copy_from_slice(&0u32.to_le_bytes());
                    })
                    .map_err(VmmError::Hal)?;
                }

                write_microkernel_system_tcb::<H>(
                    native_tls_frame,
                    plan.personality,
                    WIN_TEB_VADDR,
                    abi_canary,
                )?;

                // Windows PE32+：主暫存器保留微核心 SystemTcb，副暫存器 (GS / x18+TPIDRRO_EL0 / gp) 指向 Windows 64-bit TEB
                img.dual_tls = DualTlsBinding {
                    microkernel_tcb_vaddr: LOADER_NATIVE_TLS_VADDR,
                    personality_anchor_vaddr: WIN_TEB_VADDR,
                    tls_payload_vaddr: WIN_TLS_DATA_VADDR,
                    hw_native_reg: LOADER_NATIVE_TLS_VADDR,
                    hw_personality_reg: WIN_TEB_VADDR,
                    abi_canary,
                };
            }
            PersonalityKind::ClassicMacM68k
            | PersonalityKind::RetroM68k
            | PersonalityKind::Retro6502
            | PersonalityKind::DosReal16 => {
                // Classic Mac A5-World：負偏移 [A5 - below_a5 .. A5) 承載 DATA#128 全域變數，[A5 + 0x20] 為 Big-Endian M68k 跳躍表
                let raw_below = if plan.mac_a5.present {
                    plan.mac_a5.below_a5_size as usize
                } else {
                    64
                };
                let below_a5 = align_up_usize(raw_below.max(plan.tls.init_size).max(16), 16);
                if below_a5 > 0x0380 {
                    return Err(LoaderError::TlsBlockTooLarge);
                }
                let globals_in_page = MAC_A5_PIVOT_OFFSET - below_a5;

                if plan.tls.present && plan.tls.init_size > 0 {
                    stream_vfs_into_frame::<H>(
                        vfs,
                        store,
                        cspace,
                        src_cap,
                        plan.tls.init_file_offset,
                        foreign_tls_frame,
                        globals_in_page,
                        plan.tls.init_size,
                    )?;
                }

                let mut m68k_cpu = GuestCpuState::new(plan.entry_pc);
                m68k_cpu.regs[2] = MAC_A5_WORLD_VADDR; // A5 / A0 World Anchor
                m68k_cpu.regs[3] = LOADER_USER_INITIAL_SP; // A7 Stack Pointer

                H::with_phys_frame_mut(foreign_tls_frame, 12, |buf| {
                    // QuickDraw thePort 指標 @ [A5 + 0] (Big-Endian 32-bit) + 64-bit A5 自指標 @ [A5 + 0x10]
                    let qd_port_be = ((MAC_A5_WORLD_VADDR as u32).wrapping_sub(8)).to_be_bytes();
                    buf[MAC_A5_PIVOT_OFFSET..MAC_A5_PIVOT_OFFSET + 4].copy_from_slice(&qd_port_be);
                    buf[MAC_A5_PIVOT_OFFSET + 0x10..MAC_A5_PIVOT_OFFSET + 0x18]
                        .copy_from_slice(&MAC_A5_WORLD_VADDR.to_le_bytes());

                    // Classic Mac Jump Table Entry 0 @ [A5 + 0x20]：0x4EF9 (JMP abs.L) + entry_pc (BE32)
                    let jt_off = MAC_A5_PIVOT_OFFSET + 0x20;
                    buf[jt_off..jt_off + 2].copy_from_slice(&0x4EF9u16.to_be_bytes());
                    buf[jt_off + 2..jt_off + 6]
                        .copy_from_slice(&(plan.entry_pc as u32).to_be_bytes());

                    // M68k JIT 執行期狀態區 @ +0x800 (MAC_JIT_CPU_STATE_VADDR)
                    m68k_cpu.write_le_bytes(&mut buf[MAC_JIT_CPU_STATE_OFFSET..]);
                })
                .map_err(VmmError::Hal)?;

                write_microkernel_system_tcb::<H>(
                    native_tls_frame,
                    plan.personality,
                    MAC_A5_WORLD_VADDR,
                    abi_canary,
                )?;

                // 透過第 8B 步 WxJitCodeCache 將 `/..namedfork/rsrc` 之 M68k `CODE#1` 編譯並封裝為宿主原生 W^X 機器碼
                let host_jit_arch =
                    JitTargetArch::from_hal::<H>().unwrap_or(JitTargetArch::Aarch64);
                let code_seg = plan.segments[0];
                let mut m68k_window = [0u8; 64];
                let entry_delta = (plan.entry_pc - code_seg.vaddr) as usize;
                let avail = code_seg.file_size.saturating_sub(entry_delta).min(64);
                if avail == 0 {
                    return Err(LoaderError::EntryPointUnmapped);
                }
                read_exact_stream::<H>(
                    vfs,
                    store,
                    cspace,
                    src_cap,
                    code_seg.file_offset + entry_delta,
                    &mut m68k_window[..avail],
                )?;

                let compiled_tb = {
                    let mut code_cache = JIT_CODE_CACHE.lock();
                    let mut smc_cache = JIT_SMC_CACHE.lock();
                    smc_cache.reset();
                    code_cache.init_wx_arena::<H, A>(
                        host_jit_arch,
                        vmos,
                        vmar,
                        pt_root,
                        LOADER_JIT_EXEC_RX_BASE,
                        LOADER_JIT_STAGE_RW_VADDR,
                        1,
                        alloc,
                    )?;
                    code_cache.compile_guest_and_seal::<H, A>(
                        GuestIsa::M68k,
                        plan.entry_pc,
                        &m68k_window[..avail],
                        true,
                        JitEpilogueKind::SyscallExit,
                        &mut smc_cache,
                        vmos,
                        vmar,
                        pt_root,
                        alloc,
                    )?
                };
                zeroize_bytes(&mut m68k_window);
                img.uses_jit_arena = true;

                img.entry_ctx = prepare_jit_user_context(
                    H::user_code_arch_id(),
                    compiled_tb.exec_entry_vaddr,
                    LOADER_USER_INITIAL_SP,
                    MAC_JIT_CPU_STATE_VADDR,
                    LOADER_PERSONALITY_TLS_VADDR,
                );

                img.dual_tls = DualTlsBinding {
                    microkernel_tcb_vaddr: LOADER_NATIVE_TLS_VADDR,
                    personality_anchor_vaddr: MAC_A5_WORLD_VADDR,
                    tls_payload_vaddr: LOADER_PERSONALITY_TLS_VADDR + (globals_in_page as u64),
                    hw_native_reg: LOADER_NATIVE_TLS_VADDR,
                    hw_personality_reg: MAC_A5_WORLD_VADDR,
                    abi_canary,
                };
            }
        }

        // 4. 將雙 TLS 實體頁映射進使用者位址空間 (0x00B0_0000 與 0x00B0_1000)
        map_frames_chunked::<H, A>(
            vmos,
            vmar,
            pt_root,
            LOADER_NATIVE_TLS_VADDR,
            &[native_tls_frame, foreign_tls_frame],
            user_rw,
            alloc,
        )?;

        Ok(())
    })();

    let _ = cspace.revoke(src_cap);

    if let Err(e) = build_res {
        img.reclaim_payload_frames::<H, A>(alloc);
        return Err(e);
    }

    // 5. 綁定硬體雙 TLS 暫存器並寫入 entry_ctx
    img.activate_dual_tls_on_cpu::<H>();
    Ok(img)
}

// ============================================================================
// 第 9C 步：三大人格（ELF64 / PE32+ / Classic Mac rsrc）User-Mode 雙 TLS 實機執行驗證
// ============================================================================

pub const EXPECTED_STEP9C_ELF_EXIT: i64 = 0x454C_4676;
pub const EXPECTED_STEP9C_PE_EXIT: i64 = 0x5045_0097;

/// x86_64 Ring-3 Linux ELF64：同時讀取 %fs (Variant II 負偏移 .tdata/.tbss)、%gs (SystemTcb+0x30) 與 .data/.bss
const X86_64_ELF64_DUAL_TLS_CODE: &[u8] = &[
    0x31, 0xC9,                         // xor ecx, ecx
    0x64, 0x48, 0x8B, 0x01,             // mov rax, qword ptr fs:[rcx]    (TCB self = 0x00B0_1800)
    0x0F, 0xB6, 0x50, 0xF0,             // movzx edx, byte ptr [rax - 16] (.tdata[0] = 0x22)
    0x0F, 0xB6, 0x70, 0xF8,             // movzx esi, byte ptr [rax - 8]  (.tbss[0]  = 0x00)
    0x01, 0xF2,                         // add edx, esi
    0xB9, 0x30, 0x00, 0x00, 0x00,       // mov ecx, 0x30
    0x65, 0x0F, 0xB6, 0x31,             // movzx esi, byte ptr gs:[rcx]   (SystemTcb magic[0] = 0x43)
    0x01, 0xF2,                         // add edx, esi
    0xB9, 0x00, 0x40, 0x40, 0x00,       // mov ecx, 0x00404000            (.data base)
    0x0F, 0xB6, 0x31,                   // movzx esi, byte ptr [rcx]      (.data[0] = 0x11)
    0x01, 0xF2,                         // add edx, esi                   (edx = 0x76)
    0x0F, 0xB6, 0x71, 0x08,             // movzx esi, byte ptr [rcx + 8]  (.bss[0]  = 0x00)
    0x01, 0xF2,                         // add edx, esi
    0x88, 0x51, 0x08,                   // mov byte ptr [rcx + 8], dl     (寫回 .bss[0] = 0x76)
    0xBF, 0x00, 0x46, 0x4C, 0x45,       // mov edi, 0x454C4600
    0x09, 0xD7,                         // or  edi, edx                   (0x454C_4676)
    0xB8, 0x02, 0x00, 0x00, 0x00,       // mov eax, 2                     (SyscallId::ThreadExit)
    0xCD, 0x80,                         // int 0x80
];

/// AArch64 EL0 Linux ELF64：同時讀取 TPIDR_EL0 (Variant I +16 .tdata)、TPIDRRO_EL0 (SystemTcb+0x30) 與 .data/.bss
const AARCH64_ELF64_DUAL_TLS_WORDS: &[u32] = &[
    0xD53B_D049, // mrs  x9, tpidr_el0
    0xD53B_D06A, // mrs  x10, tpidrro_el0
    0x3940_412B, // ldrb w11, [x9, #16]        (.tdata[0] = 0x22)
    0x3940_612C, // ldrb w12, [x9, #24]        (.tbss[0]  = 0x00)
    0x8B0C_016B, // add  x11, x11, x12
    0x3940_C14C, // ldrb w12, [x10, #48]       (SystemTcb magic[0] = 0x43)
    0x8B0C_016B, // add  x11, x11, x12
    0xD288_000D, // movz x13, #0x4000
    0xF2A0_080D, // movk x13, #0x0040, lsl #16 (x13 = 0x0040_4000)
    0x3940_01AC, // ldrb w12, [x13, #0]        (.data[0] = 0x11)
    0x8B0C_016B, // add  x11, x11, x12
    0x3940_21AC, // ldrb w12, [x13, #8]        (.bss[0]  = 0x00)
    0x8B0C_016B, // add  x11, x11, x12         (x11 = 0x76)
    0x3900_21AB, // strb w11, [x13, #8]        (寫回 .bss[0] = 0x76)
    0xD288_C000, // movz x0, #0x4600
    0xF2A8_A980, // movk x0, #0x454c, lsl #16
    0xAA0B_0000, // orr  x0, x0, x11           (x0 = 0x454C_4676)
    0xD280_0048, // movz x8, #2                (SyscallId::ThreadExit)
    0xD400_0001, // svc  #0
];

/// RISC-V 64 U-Mode Linux ELF64：同時讀取 tp (0(tp) .tdata) 與 gp (48(gp) SystemTcb) 及 .data/.bss
const RISCV64_ELF64_DUAL_TLS_WORDS: &[u32] = &[
    0x0002_4283, // lbu  t0, 0(tp)             (.tdata[0] = 0x22)
    0x0082_4303, // lbu  t1, 8(tp)             (.tbss[0]  = 0x00)
    0x0062_82B3, // add  t0, t0, t1
    0x0301_C303, // lbu  t1, 48(gp)            (SystemTcb magic[0] = 0x43)
    0x0062_82B3, // add  t0, t0, t1
    0x0040_43B7, // lui  t2, 0x404             (t2 = 0x0040_4000)
    0x0003_C303, // lbu  t1, 0(t2)             (.data[0] = 0x11)
    0x0062_82B3, // add  t0, t0, t1
    0x0083_C303, // lbu  t1, 8(t2)             (.bss[0]  = 0x00)
    0x0062_82B3, // add  t0, t0, t1            (t0 = 0x76)
    0x0053_8423, // sb   t0, 8(t2)             (寫回 .bss[0] = 0x76)
    0x454C_4537, // lui  a0, 0x454c4
    0x6005_0513, // addi a0, a0, 0x600         (a0 = 0x454C_4600)
    0x0055_6533, // or   a0, a0, t0            (a0 = 0x454C_4676)
    0x0020_0893, // addi a7, zero, 2           (SyscallId::ThreadExit)
    0x0000_0073, // ecall
];

/// x86_64 Ring-3 Windows PE32+：循 gs:[0x30] NtCurrentTeb() -> PEB -> TlsArray[_tls_index] 與 fs:[0x08] SystemTcb
const X86_64_PE32_DUAL_TLS_CODE: &[u8] = &[
    0xB9, 0x30, 0x00, 0x00, 0x00,       // mov ecx, 0x30
    0x65, 0x48, 0x8B, 0x01,             // mov rax, qword ptr gs:[rcx]    (NtCurrentTeb() = 0x00B0_1000)
    0x48, 0x8B, 0x50, 0x60,             // mov rdx, qword ptr [rax+0x60]  (PEB = 0x00B0_1200)
    0x48, 0x8B, 0x52, 0x10,             // mov rdx, qword ptr [rdx+0x10]  (PEB.ImageBase = 0x0040_0000)
    0x48, 0xC1, 0xEA, 0x10,             // shr rdx, 16                    (edx = 0x40)
    0xB9, 0x00, 0x20, 0x40, 0x00,       // mov ecx, 0x00402000            (.data)
    0x8B, 0x71, 0x40,                   // mov esi, dword ptr [rcx+0x40]  (_tls_index = 0)
    0x48, 0x8B, 0x78, 0x58,             // mov rdi, qword ptr [rax+0x58]  (TlsArray = 0x00B0_1300)
    0x48, 0x8B, 0x3C, 0xF7,             // mov rdi, qword ptr [rdi+rsi*8] (Module0 .tls = 0x00B0_1400)
    0x0F, 0xB6, 0x37,                   // movzx esi, byte ptr [rdi]      (.tls[0] = 0x50)
    0x01, 0xF2,                         // add edx, esi
    0x0F, 0xB6, 0x77, 0x08,             // movzx esi, byte ptr [rdi+8]    (.tls zero-fill = 0x00)
    0x01, 0xF2,                         // add edx, esi
    0x0F, 0xB6, 0x31,                   // movzx esi, byte ptr [rcx]      (.data[0] = 0x05)
    0x01, 0xF2,                         // add edx, esi
    0xBF, 0x08, 0x00, 0x00, 0x00,       // mov edi, 8
    0x64, 0x0F, 0xB6, 0x37,             // movzx esi, byte ptr fs:[rdi]   (SystemTcb.personality = 0x02)
    0x01, 0xF2,                         // add edx, esi                   (edx = 0x97)
    0x88, 0x51, 0x08,                   // mov byte ptr [rcx+8], dl       (寫回 .data[8] = 0x97)
    0xBF, 0x00, 0x00, 0x45, 0x50,       // mov edi, 0x50450000
    0x09, 0xD7,                         // or  edi, edx                   (0x5045_0097)
    0xB8, 0x02, 0x00, 0x00, 0x00,       // mov eax, 2                     (SyscallId::ThreadExit)
    0xCD, 0x80,                         // int 0x80
];

/// AArch64 EL0 Windows PE32+：循 Windows ARM64 x18 ([x18,#0x30] TEB) -> PEB -> TlsArray[_tls_index] 與 TPIDR_EL0 SystemTcb
const AARCH64_PE32_DUAL_TLS_WORDS: &[u32] = &[
    0xF940_1A49, // ldr  x9, [x18, #0x30]      (NtCurrentTeb() via x18)
    0xF940_312A, // ldr  x10, [x9, #0x60]      (TEB->PEB)
    0xF940_094A, // ldr  x10, [x10, #0x10]     (PEB->ImageBaseAddress = 0x0040_0000)
    0xD350_FD4B, // lsr  x11, x10, #16         (x11 = 0x40)
    0xD284_000D, // movz x13, #0x2000
    0xF2A0_080D, // movk x13, #0x0040, lsl #16 (x13 = 0x0040_2000)
    0xB940_41AC, // ldr  w12, [x13, #0x40]     (_tls_index = 0)
    0xF940_2D2E, // ldr  x14, [x9, #0x58]      (TEB->ThreadLocalStoragePointer)
    0x8B0C_018C, // add  x12, x12, x12
    0x8B0C_018C, // add  x12, x12, x12
    0x8B0C_018C, // add  x12, x12, x12         (x12 = _tls_index * 8)
    0x8B0C_01CE, // add  x14, x14, x12
    0xF940_01CE, // ldr  x14, [x14, #0]        (Module0 .tls = 0x00B0_1400)
    0x3940_01CC, // ldrb w12, [x14, #0]        (.tls[0] = 0x50)
    0x8B0C_016B, // add  x11, x11, x12
    0x3940_21CC, // ldrb w12, [x14, #8]        (.tls zero-fill = 0x00)
    0x8B0C_016B, // add  x11, x11, x12
    0x3940_01AC, // ldrb w12, [x13, #0]        (.data[0] = 0x05)
    0x8B0C_016B, // add  x11, x11, x12
    0xD53B_D04F, // mrs  x15, tpidr_el0        (Microkernel SystemTcb)
    0x3940_21EC, // ldrb w12, [x15, #8]        (SystemTcb.personality = 0x02)
    0x8B0C_016B, // add  x11, x11, x12         (x11 = 0x97)
    0x3900_21AB, // strb w11, [x13, #8]        (寫回 .data[8] = 0x97)
    0xD2AA_08A0, // movz x0, #0x5045, lsl #16
    0xAA0B_0000, // orr  x0, x0, x11           (x0 = 0x5045_0097)
    0xD280_0048, // movz x8, #2                (SyscallId::ThreadExit)
    0xD400_0001, // svc  #0
];


/// RISC-V 32 U-Mode Windows PE32+（小端低 32-bit 指標讀取：以 lw 取代 ld/lwu，其餘全數 RV32I）
const RISCV32_PE32_DUAL_TLS_WORDS: &[u32] = &[
    0x0301_A283, // lw   t0, 48(gp)            (TEB->Self)
    0x0602_A303, // lw   t1, 96(t0)            (TEB->PEB)
    0x0103_2303, // lw   t1, 16(t1)            (PEB->ImageBaseAddress = 0x0040_0000)
    0x0103_5313, // srli t1, t1, 16            (t1 = 0x40)
    0x0040_23B7, // lui  t2, 0x402             (t2 = 0x0040_2000)
    0x0403_AE03, // lw   t3, 64(t2)            (_tls_index = 0)
    0x003E_1E13, // slli t3, t3, 3
    0x0582_AE83, // lw   t4, 88(t0)            (TEB->ThreadLocalStoragePointer)
    0x01CE_8EB3, // add  t4, t4, t3
    0x000E_AE83, // lw   t4, 0(t4)             (Module0 .tls = 0x00B0_1400)
    0x000E_CE03, // lbu  t3, 0(t4)             (.tls[0] = 0x50)
    0x01C3_0333, // add  t1, t1, t3
    0x008E_CE03, // lbu  t3, 8(t4)             (.tls zero-fill = 0x00)
    0x01C3_0333, // add  t1, t1, t3
    0x0003_CE03, // lbu  t3, 0(t2)             (.data[0] = 0x05)
    0x01C3_0333, // add  t1, t1, t3
    0x0082_4E03, // lbu  t3, 8(tp)             (SystemTcb.personality = 0x02)
    0x01C3_0333, // add  t1, t1, t3            (t1 = 0x97)
    0x0063_8423, // sb   t1, 8(t2)             (寫回 .data[8] = 0x97)
    0x5045_0537, // lui  a0, 0x50450
    0x0065_6533, // or   a0, a0, t1            (a0 = 0x5045_0097)
    0x0020_0893, // addi a7, zero, 2           (SyscallId::ThreadExit)
    0x0000_0073, // ecall
];

/// RISC-V 64 U-Mode Windows PE32+：循 48(gp) TEB -> PEB -> TlsArray[_tls_index] 與 8(tp) SystemTcb
const RISCV64_PE32_DUAL_TLS_WORDS: &[u32] = &[
    0x0301_B283, // ld   t0, 48(gp)            (TEB->Self)
    0x0602_B303, // ld   t1, 96(t0)            (TEB->PEB)
    0x0103_3303, // ld   t1, 16(t1)            (PEB->ImageBaseAddress = 0x0040_0000)
    0x0103_5313, // srli t1, t1, 16            (t1 = 0x40)
    0x0040_23B7, // lui  t2, 0x402             (t2 = 0x0040_2000)
    0x0403_EE03, // lwu  t3, 64(t2)            (_tls_index = 0)
    0x003E_1E13, // slli t3, t3, 3
    0x0582_BE83, // ld   t4, 88(t0)            (TEB->ThreadLocalStoragePointer)
    0x01CE_8EB3, // add  t4, t4, t3
    0x000E_BE83, // ld   t4, 0(t4)             (Module0 .tls = 0x00B0_1400)
    0x000E_CE03, // lbu  t3, 0(t4)             (.tls[0] = 0x50)
    0x01C3_0333, // add  t1, t1, t3
    0x008E_CE03, // lbu  t3, 8(t4)             (.tls zero-fill = 0x00)
    0x01C3_0333, // add  t1, t1, t3
    0x0003_CE03, // lbu  t3, 0(t2)             (.data[0] = 0x05)
    0x01C3_0333, // add  t1, t1, t3
    0x0082_4E03, // lbu  t3, 8(tp)             (SystemTcb.personality = 0x02)
    0x01C3_0333, // add  t1, t1, t3            (t1 = 0x97)
    0x0063_8423, // sb   t1, 8(t2)             (寫回 .data[8] = 0x97)
    0x5045_0537, // lui  a0, 0x50450
    0x0065_6533, // or   a0, a0, t1            (a0 = 0x5045_0097)
    0x0020_0893, // addi a7, zero, 2           (SyscallId::ThreadExit)
    0x0000_0073, // ecall
];


/// LoongArch64 PLV3 Linux ELF64：同時讀取 $tp ($r2, Variant-I .tdata) 與 $r21 (48($r21) SystemTcb) 及 .data/.bss
const LOONGARCH64_ELF64_DUAL_TLS_WORDS: &[u32] = &[
    (0x0A8u32 << 22) | (0 << 10)  | (2 << 5)  | 12, // ld.bu   $t0, $tp, 0   (.tdata[0] = 0x22)
    (0x0A8u32 << 22) | (8 << 10)  | (2 << 5)  | 13, // ld.bu   $t1, $tp, 8   (.tbss[0]  = 0x00)
    0x0010_8000u32   | (13 << 10) | (12 << 5) | 12, // add.d   $t0, $t0, $t1
    (0x0A8u32 << 22) | (48 << 10) | (21 << 5) | 13, // ld.bu   $t1, $r21, 48 (SystemTcb.magic[0] = 0x43)
    0x0010_8000u32   | (13 << 10) | (12 << 5) | 12, // add.d   $t0, $t0, $t1
    (0x0Au32 << 25)  | (0x404 << 5) | 14,           // lu12i.w $t2, 0x404    ($t2 = 0x0040_4000)
    (0x0A8u32 << 22) | (0 << 10)  | (14 << 5) | 13, // ld.bu   $t1, $t2, 0   (.data[0] = 0x11)
    0x0010_8000u32   | (13 << 10) | (12 << 5) | 12, // add.d   $t0, $t0, $t1
    (0x0A8u32 << 22) | (8 << 10)  | (14 << 5) | 13, // ld.bu   $t1, $t2, 8   (.bss[0]  = 0x00)
    0x0010_8000u32   | (13 << 10) | (12 << 5) | 12, // add.d   $t0, $t0, $t1 ($t0 = 0x76)
    (0x0A4u32 << 22) | (8 << 10)  | (14 << 5) | 12, // st.b    $t0, $t2, 8   (寫回 .bss[0] = 0x76)
    (0x0Au32 << 25)  | (0x454C4 << 5) | 4,          // lu12i.w $a0, 0x454c4
    (0x00Eu32 << 22) | (0x600 << 10) | (4 << 5) | 4,// ori     $a0, $a0, 0x600 ($a0 = 0x454C_4600)
    0x0015_0000u32   | (12 << 10) | (4 << 5)  | 4,  // or      $a0, $a0, $t0 ($a0 = 0x454C_4676)
    (0x00Eu32 << 22) | (2 << 10)  | (0 << 5)  | 11, // ori     $a7, $zero, 2 (SyscallId::ThreadExit)
    0x002B_0000,                                    // syscall 0
];

/// LoongArch64 PLV3 Windows PE32+：循 48($r21) TEB -> PEB -> TlsArray[_tls_index] 與 8($tp) SystemTcb
const LOONGARCH64_PE32_DUAL_TLS_WORDS: &[u32] = &[
    (0x0A3u32 << 22) | (48 << 10) | (21 << 5) | 12, // ld.d    $t0, $r21, 48 (TEB->Self)
    (0x0A3u32 << 22) | (96 << 10) | (12 << 5) | 13, // ld.d    $t1, $t0, 96  (TEB->PEB)
    (0x0A3u32 << 22) | (16 << 10) | (13 << 5) | 13, // ld.d    $t1, $t1, 16  (PEB->ImageBase = 0x0040_0000)
    (0x0045u32 << 16)| (16 << 10) | (13 << 5) | 13, // srli.d  $t1, $t1, 16  ($t1 = 0x40)
    (0x0Au32 << 25)  | (0x402 << 5) | 14,           // lu12i.w $t2, 0x402    ($t2 = 0x0040_2000)
    (0x0AAu32 << 22) | (64 << 10) | (14 << 5) | 15, // ld.wu   $t3, $t2, 64  (_tls_index = 0)
    (0x0041u32 << 16)| (3 << 10)  | (15 << 5) | 15, // slli.d  $t3, $t3, 3
    (0x0A3u32 << 22) | (88 << 10) | (12 << 5) | 16, // ld.d    $t4, $t0, 88  (TEB->ThreadLocalStoragePointer)
    0x0010_8000u32   | (15 << 10) | (16 << 5) | 16, // add.d   $t4, $t4, $t3
    (0x0A3u32 << 22) | (0 << 10)  | (16 << 5) | 16, // ld.d    $t4, $t4, 0   (Module0 .tls = 0x00B0_1400)
    (0x0A8u32 << 22) | (0 << 10)  | (16 << 5) | 15, // ld.bu   $t3, $t4, 0   (.tls[0] = 0x50)
    0x0010_8000u32   | (15 << 10) | (13 << 5) | 13, // add.d   $t1, $t1, $t3
    (0x0A8u32 << 22) | (8 << 10)  | (16 << 5) | 15, // ld.bu   $t3, $t4, 8   (.tls zero-fill = 0x00)
    0x0010_8000u32   | (15 << 10) | (13 << 5) | 13, // add.d   $t1, $t1, $t3
    (0x0A8u32 << 22) | (0 << 10)  | (14 << 5) | 15, // ld.bu   $t3, $t2, 0   (.data[0] = 0x05)
    0x0010_8000u32   | (15 << 10) | (13 << 5) | 13, // add.d   $t1, $t1, $t3
    (0x0A8u32 << 22) | (8 << 10)  | (2 << 5)  | 15, // ld.bu   $t3, $tp, 8   (SystemTcb.personality = 0x02)
    0x0010_8000u32   | (15 << 10) | (13 << 5) | 13, // add.d   $t1, $t1, $t3 ($t1 = 0x97)
    (0x0A4u32 << 22) | (8 << 10)  | (14 << 5) | 13, // st.b    $t1, $t2, 8   (寫回 .data[8] = 0x97)
    (0x0Au32 << 25)  | (0x50450 << 5) | 4,          // lu12i.w $a0, 0x50450  ($a0 = 0x5045_0000)
    0x0015_0000u32   | (13 << 10) | (4 << 5)  | 4,  // or      $a0, $a0, $t1 ($a0 = 0x5045_0097)
    (0x00Eu32 << 22) | (2 << 10)  | (0 << 5)  | 11, // ori     $a7, $zero, 2 (SyscallId::ThreadExit)
    0x002B_0000,                                    // syscall 0
];


/// IBM Z (s390x) Problem-State Linux ELF64（Variant II Big-Endian TCB：%r12=elf_tp, %r13=SystemTcb）
const S390X_ELF64_DUAL_TLS_CODE: &[u8] = &[
    0xE3, 0x80, 0xC0, 0x10, 0x00, 0x04, // lg    %r8, 16(%r12)   (TCB->data_va, BE64)
    0xE3, 0x90, 0x80, 0x00, 0x00, 0x90, // llgc  %r9, 0(%r8)     (.tdata[0] = 0x22)
    0xE3, 0xA0, 0x80, 0x08, 0x00, 0x90, // llgc  %r10, 8(%r8)    (.tbss[0]  = 0x00)
    0xB9, 0x08, 0x00, 0x9A,             // agr   %r9, %r10
    0xE3, 0xA0, 0xD0, 0x30, 0x00, 0x90, // llgc  %r10, 48(%r13)  (SystemTcb.magic[0] = 0x43)
    0xB9, 0x08, 0x00, 0x9A,             // agr   %r9, %r10
    0xC0, 0x8F, 0x00, 0x40, 0x40, 0x00, // llilf %r8, 0x0040_4000
    0xE3, 0xA0, 0x80, 0x00, 0x00, 0x90, // llgc  %r10, 0(%r8)    (.data[0] = 0x11)
    0xB9, 0x08, 0x00, 0x9A,             // agr   %r9, %r10
    0xE3, 0xA0, 0x80, 0x08, 0x00, 0x90, // llgc  %r10, 8(%r8)    (.bss[0]  = 0x00)
    0xB9, 0x08, 0x00, 0x9A,             // agr   %r9, %r10       (%r9 = 0x76)
    0x42, 0x90, 0x80, 0x08,             // stc   %r9, 8(%r8)     (寫回 .bss[0] = 0x76)
    0xC0, 0x2F, 0x45, 0x4C, 0x46, 0x00, // llilf %r2, 0x454C_4600
    0xB9, 0x81, 0x00, 0x29,             // ogr   %r2, %r9        (0x454C_4676)
    0xA7, 0x19, 0x00, 0x02,             // lghi  %r1, 2          (SyscallId::ThreadExit)
    0x0A, 0x00,                         // svc   0
];

/// IBM Z (s390x) Problem-State Windows PE32+（%r12=SystemTcb, %r13=TEB；以 LRVG/LRV 直讀 Little-Endian 結構）
const S390X_PE32_DUAL_TLS_CODE: &[u8] = &[
    0xE3, 0x80, 0xD0, 0x30, 0x00, 0x0F, // lrvg  %r8, 0x30(%r13)  (TEB->Self, LE64)
    0xE3, 0x90, 0x80, 0x60, 0x00, 0x0F, // lrvg  %r9, 0x60(%r8)   (TEB->PEB, LE64)
    0xE3, 0x90, 0x90, 0x10, 0x00, 0x0F, // lrvg  %r9, 0x10(%r9)   (PEB->ImageBase = 0x0040_0000)
    0xEB, 0x99, 0x00, 0x10, 0x00, 0x0C, // srlg  %r9, %r9, 16     (%r9 = 0x40)
    0xC0, 0xAF, 0x00, 0x40, 0x20, 0x00, // llilf %r10, 0x0040_2000
    0xE3, 0xB0, 0xA0, 0x40, 0x00, 0x1E, // lrv   %r11, 0x40(%r10) (_tls_index LE32 = 0)
    0xB9, 0x16, 0x00, 0xBB,             // llgfr %r11, %r11
    0xEB, 0xBB, 0x00, 0x03, 0x00, 0x0D, // sllg  %r11, %r11, 3
    0xE3, 0x70, 0x80, 0x58, 0x00, 0x0F, // lrvg  %r7, 0x58(%r8)   (TEB->ThreadLocalStoragePointer)
    0xB9, 0x08, 0x00, 0x7B,             // agr   %r7, %r11
    0xE3, 0x70, 0x70, 0x00, 0x00, 0x0F, // lrvg  %r7, 0(%r7)      (Module0 .tls = 0x00B0_1400)
    0xE3, 0xB0, 0x70, 0x00, 0x00, 0x90, // llgc  %r11, 0(%r7)     (.tls[0] = 0x50)
    0xB9, 0x08, 0x00, 0x9B,             // agr   %r9, %r11
    0xE3, 0xB0, 0x70, 0x08, 0x00, 0x90, // llgc  %r11, 8(%r7)     (.tls zero-fill = 0x00)
    0xB9, 0x08, 0x00, 0x9B,             // agr   %r9, %r11
    0xE3, 0xB0, 0xA0, 0x00, 0x00, 0x90, // llgc  %r11, 0(%r10)    (.data[0] = 0x05)
    0xB9, 0x08, 0x00, 0x9B,             // agr   %r9, %r11
    0xE3, 0xB0, 0xC0, 0x08, 0x00, 0x90, // llgc  %r11, 8(%r12)    (SystemTcb.personality = 0x02)
    0xB9, 0x08, 0x00, 0x9B,             // agr   %r9, %r11        (%r9 = 0x97)
    0x42, 0x90, 0xA0, 0x08,             // stc   %r9, 8(%r10)     (寫回 .data[8] = 0x97)
    0xC0, 0x2F, 0x50, 0x45, 0x00, 0x00, // llilf %r2, 0x5045_0000
    0xB9, 0x81, 0x00, 0x29,             // ogr   %r2, %r9         (0x5045_0097)
    0xA7, 0x19, 0x00, 0x02,             // lghi  %r1, 2           (SyscallId::ThreadExit)
    0x0A, 0x00,                         // svc   0
];

/// Qualcomm Hexagon V68 Linux ELF64 Dual-TLS（r26=Variant-I tp, r27=SystemTcb, trap0(#1)）
const HEXAGON_ELF64_DUAL_TLS_WORDS: &[u32] = &[0x913AC008, 0x913AC109, 0xF308C908, 0x913BC609, 0xF308C908, 0x00044100, 0x7800C00A, 0x912AC009, 0xF308C908, 0x912AC109, 0xF308C908, 0xA10AC808, 0x04547118, 0x7800C000, 0xF120C800, 0x7800C046, 0x5400C004, 0x5800C000];

/// Qualcomm Hexagon V68 Windows PE32+ Dual-TLS（r26=SystemTcb, r27=TEB, trap0(#1)）
const HEXAGON_PE32_DUAL_TLS_WORDS: &[u32] = &[0x919BC188, 0x9188C309, 0x9189C089, 0x8C09D029, 0x00044080, 0x7800C00A, 0x918AC20B, 0x8C0BC34B, 0x9188C2CC, 0xF30CCB0C, 0x918CC00C, 0x912CC00B, 0xF309CB09, 0x912CC10B, 0xF309CB09, 0x912AC00B, 0xF309CB09, 0x913AC10B, 0xF309CB09, 0xA10AC908, 0x05045400, 0x7800C000, 0xF120C900, 0x7800C046, 0x5400C004, 0x5800C000];

/// Classic Mac Big-Endian Motorola 68000 `CODE#1`（讀取 -(A5) DATA#128 與 A5+0x20 跳躍表並寫回 A5+8）
const CLASSIC_MAC_M68K_CODE1: &[u8] = &[
    0x10, 0x38, 0x03, 0xC0, // MOVE.B ($03C0).W, D0  (DATA#128[0] = 0x60)
    0x54, 0x00,             // ADDQ.B #2, D0         (D0 = 0x62)
    0x0A, 0x00, 0x00, 0x0A, // EORI.B #$0A, D0       (D0 = 0x68)
    0x12, 0x38, 0x04, 0x20, // MOVE.B ($0420).W, D1  (JumpTable[0] = 0x4E of JMP)
    0x11, 0xC0, 0x04, 0x08, // MOVE.B D0, ($0408).W  (寫入 A5 + 8 全域槽位 = 0x68)
    0x4E, 0x75,             // RTS
];

fn encode_u32_le_words(words: &[u32], out: &mut [u8]) -> usize {
    let total = words.len() * 4;
    for (i, &w) in words.iter().enumerate() {
        let off = i * 4;
        out[off..off + 4].copy_from_slice(&w.to_le_bytes());
    }
    total
}

fn encode_step9c_elf_code(arch: ExecArch, out: &mut [u8; 128]) -> usize {
    out.fill(0);
    // 確保三個架構陣列在所有編譯目標下均被檢驗且零 dead_code 警告
    let _all_lens = (
        X86_64_ELF64_DUAL_TLS_CODE.len(),
        AARCH64_ELF64_DUAL_TLS_WORDS.len(),
        RISCV64_ELF64_DUAL_TLS_WORDS.len(),
        LOONGARCH64_ELF64_DUAL_TLS_WORDS.len(),
    );
    match arch {
        ExecArch::X86_64 => {
            let n = X86_64_ELF64_DUAL_TLS_CODE.len();
            out[..n].copy_from_slice(X86_64_ELF64_DUAL_TLS_CODE);
            n
        }
        ExecArch::S390x => {
            let n = S390X_ELF64_DUAL_TLS_CODE.len();
            out[..n].copy_from_slice(S390X_ELF64_DUAL_TLS_CODE);
            n
        }
        ExecArch::Aarch64
        | ExecArch::M68k
        | ExecArch::Mips64
        | ExecArch::Ppc64
        | ExecArch::Sparc64 => encode_u32_le_words(AARCH64_ELF64_DUAL_TLS_WORDS, out),
        ExecArch::Hexagon => encode_u32_le_words(HEXAGON_ELF64_DUAL_TLS_WORDS, out),
        ExecArch::Riscv64 | ExecArch::Riscv32 => encode_u32_le_words(RISCV64_ELF64_DUAL_TLS_WORDS, out),
        ExecArch::LoongArch64 => encode_u32_le_words(LOONGARCH64_ELF64_DUAL_TLS_WORDS, out),
    }
}

fn encode_step9c_pe32_code(arch: ExecArch, out: &mut [u8; 128]) -> usize {
    out.fill(0);
    let _all_lens = (
        X86_64_PE32_DUAL_TLS_CODE.len(),
        AARCH64_PE32_DUAL_TLS_WORDS.len(),
        RISCV64_PE32_DUAL_TLS_WORDS.len(),
        LOONGARCH64_PE32_DUAL_TLS_WORDS.len(),
    );
    match arch {
        ExecArch::X86_64 => {
            let n = X86_64_PE32_DUAL_TLS_CODE.len();
            out[..n].copy_from_slice(X86_64_PE32_DUAL_TLS_CODE);
            n
        }
        ExecArch::S390x => {
            let n = S390X_PE32_DUAL_TLS_CODE.len();
            out[..n].copy_from_slice(S390X_PE32_DUAL_TLS_CODE);
            n
        }
        ExecArch::Aarch64
        | ExecArch::M68k
        | ExecArch::Mips64
        | ExecArch::Ppc64
        | ExecArch::Sparc64 => encode_u32_le_words(AARCH64_PE32_DUAL_TLS_WORDS, out),
        ExecArch::Hexagon => encode_u32_le_words(HEXAGON_PE32_DUAL_TLS_WORDS, out),
        ExecArch::Riscv64 => encode_u32_le_words(RISCV64_PE32_DUAL_TLS_WORDS, out),
        ExecArch::Riscv32 => encode_u32_le_words(RISCV32_PE32_DUAL_TLS_WORDS, out),
        ExecArch::LoongArch64 => encode_u32_le_words(LOONGARCH64_PE32_DUAL_TLS_WORDS, out),
    }
}

fn loader_syscall_bridge(nr: u64, args: [u64; 6]) -> kernel_hal::UserSyscallAction {
    if nr == crate::syscall::SyscallId::ThreadExit as u64 {
        let code = if args[2] == 0x4A49_5433 && args[1] <= 2 {
            ((args[1] << 32) | (args[0] & 0xFFFF_FFFF)) as i64
        } else {
            args[0] as i64
        };
        kernel_hal::UserSyscallAction::Exit(code)
    } else {
        kernel_hal::UserSyscallAction::Resume(crate::syscall::E_NOSYS)
    }
}

/// 宿主機 `cargo test` (`MockHal`, `arch_id == 0`) 模擬執行器：直接查驗頁表、硬體雙 TLS 綁定與實體頁內容
#[inline(never)]
fn mock_execute_loaded_image<H: ArchHal>(
    img: &mut LoadedProcessImage,
) -> Result<i64, &'static str> {
    use crate::jit_codegen::pack_jit_exit_tag;
    use crate::jit_ir::{execute_ir_block_reference, translate_guest_block, HostMemoryModel};

    let mode = H::mmu_mode();
    let (hw_nat, hw_per) = H::read_dual_tls_context(&img.entry_ctx);

    match img.plan.personality {
        PersonalityKind::LinuxElf | PersonalityKind::MicrokernelNative => {
            if hw_nat != ELF_TCB_PIVOT_VADDR || hw_per != LOADER_NATIVE_TLS_VADDR {
                return Err("mock ELF64 dual-TLS hardware registers mismatch");
            }
            let tls_p = PageTableWalker::translate::<H>(img.pt_root, mode, LOADER_PERSONALITY_TLS_VADDR)
                .map_err(|_| "mock translate ELF personality TLS failed")?
                .paddr;
            let sys_p = PageTableWalker::translate::<H>(img.pt_root, mode, LOADER_NATIVE_TLS_VADDR)
                .map_err(|_| "mock translate ELF system TCB failed")?
                .paddr;
            let dat_p = PageTableWalker::translate::<H>(img.pt_root, mode, 0x0040_4000)
                .map_err(|_| "mock translate ELF .data failed")?
                .paddr;

            let (td0, tb0) = H::with_phys_frame_mut(tls_p & !(PAGE_4K - 1), 12, |ram| {
                (ram[ELF_TCB_PIVOT_OFFSET + 16], ram[ELF_TCB_PIVOT_OFFSET + 24])
            })
            .map_err(|_| "mock read ELF TLS frame")?;
            let magic0 = H::with_phys_frame_mut(sys_p & !(PAGE_4K - 1), 12, |ram| ram[0x30])
                .map_err(|_| "mock read system TCB")?;
            let sum = H::with_phys_frame_mut(dat_p & !(PAGE_4K - 1), 12, |ram| {
                let s = td0
                    .wrapping_add(tb0)
                    .wrapping_add(magic0)
                    .wrapping_add(ram[0])
                    .wrapping_add(ram[8]);
                ram[8] = s;
                s
            })
            .map_err(|_| "mock update ELF .bss")?;
            Ok(0x454C_4600i64 | (sum as i64))
        }
        PersonalityKind::WindowsPe => {
            if hw_nat != LOADER_NATIVE_TLS_VADDR || hw_per != WIN_TEB_VADDR {
                return Err("mock PE32+ dual-TLS hardware registers mismatch");
            }
            let teb_p = PageTableWalker::translate::<H>(img.pt_root, mode, WIN_TEB_VADDR)
                .map_err(|_| "mock translate WIN_TEB failed")?
                .paddr;
            let sys_p = PageTableWalker::translate::<H>(img.pt_root, mode, LOADER_NATIVE_TLS_VADDR)
                .map_err(|_| "mock translate SystemTcb failed")?
                .paddr;
            let dat_p = PageTableWalker::translate::<H>(img.pt_root, mode, 0x0040_2000)
                .map_err(|_| "mock translate PE .data failed")?
                .paddr;

            let (d0, tls_idx) = H::with_phys_frame_mut(dat_p & !(PAGE_4K - 1), 12, |ram| {
                (ram[0], rd_u32_le(ram, 0x40).unwrap_or(u32::MAX) as usize)
            })
            .map_err(|_| "mock read PE .data")?;
            let (img_hi, tls0, tls_z) = H::with_phys_frame_mut(teb_p & !(PAGE_4K - 1), 12, |ram| {
                let peb_va = rd_u64_le(ram, 0x60).unwrap_or(0);
                let peb_off = (peb_va - WIN_TEB_VADDR) as usize;
                let base_va = rd_u64_le(ram, peb_off + 0x10).unwrap_or(0);
                let arr_va = rd_u64_le(ram, 0x58).unwrap_or(0);
                let arr_off = (arr_va - WIN_TEB_VADDR) as usize;
                let blk_va = rd_u64_le(ram, arr_off + tls_idx * 8).unwrap_or(0);
                let blk_off = (blk_va - WIN_TEB_VADDR) as usize;
                (((base_va >> 16) & 0xFF) as u8, ram[blk_off], ram[blk_off + 8])
            })
            .map_err(|_| "mock read TEB/PEB")?;
            let pid_tag = H::with_phys_frame_mut(sys_p & !(PAGE_4K - 1), 12, |ram| ram[8])
                .map_err(|_| "mock read SystemTcb personality tag")?;

            let sum = img_hi
                .wrapping_add(tls0)
                .wrapping_add(tls_z)
                .wrapping_add(d0)
                .wrapping_add(pid_tag);
            H::with_phys_frame_mut(dat_p & !(PAGE_4K - 1), 12, |ram| {
                ram[8] = sum;
            })
            .map_err(|_| "mock write PE .data[8]")?;
            Ok(0x5045_0000i64 | (sum as i64))
        }
        PersonalityKind::ClassicMacM68k
        | PersonalityKind::RetroM68k
        | PersonalityKind::Retro6502
        | PersonalityKind::DosReal16 => {
            if hw_nat != LOADER_NATIVE_TLS_VADDR || hw_per != MAC_A5_WORLD_VADDR {
                return Err("mock ClassicMac dual-TLS hardware registers mismatch");
            }
            let code_p = PageTableWalker::translate::<H>(img.pt_root, mode, MAC_M68K_CODE_VADDR)
                .map_err(|_| "mock translate M68k CODE#1 failed")?
                .paddr;
            let a5_p = PageTableWalker::translate::<H>(img.pt_root, mode, LOADER_PERSONALITY_TLS_VADDR)
                .map_err(|_| "mock translate Mac A5-World page failed")?
                .paddr;

            let mut code_win = [0u8; 32];
            H::with_phys_frame_mut(code_p & !(PAGE_4K - 1), 12, |ram| {
                code_win.copy_from_slice(&ram[..32]);
            })
            .map_err(|_| "mock read M68k code window")?;

            let ir = translate_guest_block(
                GuestIsa::M68k,
                img.plan.entry_pc,
                &code_win[..img.plan.segments[0].file_size],
                HostMemoryModel::WeaklyOrdered,
                true,
            )
            .map_err(|_| "mock translate M68k IR failed")?;

            let tag = H::with_phys_frame_mut(a5_p & !(PAGE_4K - 1), 12, |a5_page| {
                let mut cpu = GuestCpuState::read_le_bytes(&a5_page[MAC_JIT_CPU_STATE_OFFSET..]);
                let reason = execute_ir_block_reference(&ir, &mut cpu, a5_page, |_, _| {})
                    .unwrap_or(crate::jit_ir::BlockExitReason::GuestTrap);
                cpu.write_le_bytes(&mut a5_page[MAC_JIT_CPU_STATE_OFFSET..]);
                pack_jit_exit_tag(reason, cpu.pc)
            })
            .map_err(|_| "mock execute M68k IR on A5 page failed")?;
            Ok(tag as i64)
        }
    }
}

fn execute_loaded_image_usermode<H: ArchHal>(
    img: &mut LoadedProcessImage,
) -> Result<i64, &'static str> {
    img.activate_dual_tls_on_cpu::<H>();
    if H::user_code_arch_id() != 0 {
        match H::run_user_context(&mut img.entry_ctx, img.pt_root)
            .map_err(|_| "H::run_user_context failed in step9c")?
        {
            kernel_hal::UserRunOutcome::Exited(code) => Ok(code),
            _ => Err("loaded user-mode process faulted or did not exit cleanly"),
        }
    } else {
        mock_execute_loaded_image::<H>(img)
    }
}

#[derive(Copy, Clone, Debug)]
pub struct Step9LoaderReport {
    pub zone_quarantine_blocked: bool,
    pub elf_exit_code: i64,
    pub pe_exit_code: i64,
    pub mac_d0: u8,
    pub mac_jt_opcode_hi: u8,
    pub mac_fences: u64,
    pub frames_reclaimed: bool,
}

#[inline(never)]
fn run_step9c_elf_stage<H: ArchHal, A: FrameAllocator>(
    vfs: &mut VfsManager,
    store: &mut CowObjectStore,
    root_cap: CapHandle,
    policy: &LoaderPolicy,
    alloc: &mut A,
) -> Result<i64, &'static str> {
    use crate::syscall::{KernelRuntime, KERNEL_RUNTIME};
    use crate::usermode::{create_isolated_user_pt, USER_SPACE_BASE, USER_SPACE_SIZE};
    use crate::vmm::VmarFlags;

    let pt_root = create_isolated_user_pt::<H, A>(alloc).map_err(|_| "alloc elf pt_root failed")?;
    let mut img = {
        let mut rt = KERNEL_RUNTIME.lock();
        let KernelRuntime {
            ref mut cspaces,
            ref mut vmos,
            ref mut vmars,
            ..
        } = *rt;
        vmos.reset();
        vmars[0].vmar.reset(USER_SPACE_BASE, USER_SPACE_SIZE, VmarFlags::NONE);
        materialize_vfs_executable::<H, A>(
            vfs,
            store,
            &mut cspaces[0],
            root_cap,
            "/bin/linux_dual_tls.elf",
            policy,
            vmos,
            &mut vmars[0].vmar,
            pt_root,
            alloc,
        )
        .map_err(|_| "materialize ELF64 failed")?
    };

    let run_res = (|| -> Result<i64, &'static str> {
        let code = execute_loaded_image_usermode::<H>(&mut img)?;
        if code != EXPECTED_STEP9C_ELF_EXIT {
            return Err("ELF64 dual-TLS user-mode exit code mismatch");
        }
        let bss_paddr = PageTableWalker::translate::<H>(pt_root, H::mmu_mode(), 0x0040_4000)
            .map_err(|_| "translate ELF .bss page failed")?
            .paddr;
        let bss_val = H::with_phys_frame_mut(bss_paddr & !(PAGE_4K - 1), 12, |ram| ram[8])
            .map_err(|_| "inspect ELF .bss byte failed")?;
        if bss_val != 0x76 {
            return Err("ELF64 user-mode write to .bss[0] did not persist");
        }
        Ok(code)
    })();

    let _ = img.reclaim_payload_frames::<H, A>(alloc);
    run_res
}

#[inline(never)]
fn run_step9c_pe32_stage<H: ArchHal, A: FrameAllocator>(
    vfs: &mut VfsManager,
    store: &mut CowObjectStore,
    root_cap: CapHandle,
    policy: &LoaderPolicy,
    alloc: &mut A,
) -> Result<(bool, i64), &'static str> {
    use crate::syscall::{KernelRuntime, KERNEL_RUNTIME};
    use crate::usermode::{create_isolated_user_pt, USER_SPACE_BASE, USER_SPACE_SIZE};
    use crate::vmm::VmarFlags;

    let pt_root = create_isolated_user_pt::<H, A>(alloc).map_err(|_| "alloc pe pt_root failed")?;

    // 1. 驗證 NTFS `:Zone.Identifier` (ZoneId=3) 預設攔截未受信任外部執行檔
    let zone_blocked = {
        let mut rt = KERNEL_RUNTIME.lock();
        let KernelRuntime {
            ref mut cspaces,
            ref mut vmos,
            ref mut vmars,
            ..
        } = *rt;
        vmos.reset();
        vmars[0].vmar.reset(USER_SPACE_BASE, USER_SPACE_SIZE, VmarFlags::NONE);
        let blocked = matches!(
            materialize_vfs_executable::<H, A>(
                vfs,
                store,
                &mut cspaces[0],
                root_cap,
                r"C:\apps\win64_teb.exe",
                policy,
                vmos,
                &mut vmars[0].vmar,
                pt_root,
                alloc,
            ),
            Err(LoaderError::QuarantinedByZoneAds { zone_id: 3 })
        );
        if !blocked {
            return Err("NTFS :Zone.Identifier ZoneId=3 quarantine gate did not block PE32+");
        }
        // 對 `:Zone.Identifier` 具名資料流執行秒級 Crypto-Erase 解除封鎖
        vfs.unlink_stream::<H, A>(
            store,
            &cspaces[0],
            root_cap,
            r"C:\apps\win64_teb.exe:Zone.Identifier",
            alloc,
        )
        .map_err(|_| "Crypto-Erase :Zone.Identifier failed")?;
        blocked
    };

    // 2. 解除封鎖後正式載入 PE32+ 並建構 64-bit TEB + PEB + TlsArray + _tls_index
    let mut img = {
        let mut rt = KERNEL_RUNTIME.lock();
        let KernelRuntime {
            ref mut cspaces,
            ref mut vmos,
            ref mut vmars,
            ..
        } = *rt;
        vmos.reset();
        vmars[0].vmar.reset(USER_SPACE_BASE, USER_SPACE_SIZE, VmarFlags::NONE);
        materialize_vfs_executable::<H, A>(
            vfs,
            store,
            &mut cspaces[0],
            root_cap,
            r"C:\apps\win64_teb.exe",
            policy,
            vmos,
            &mut vmars[0].vmar,
            pt_root,
            alloc,
        )
        .map_err(|_| "materialize unblocked PE32+ failed")?
    };

    let run_res = (|| -> Result<(bool, i64), &'static str> {
        let code = execute_loaded_image_usermode::<H>(&mut img)?;
        if code != EXPECTED_STEP9C_PE_EXIT {
            return Err("PE32+ TEB/PEB dual-TLS user-mode exit code mismatch");
        }
        let data_paddr = PageTableWalker::translate::<H>(pt_root, H::mmu_mode(), 0x0040_2000)
            .map_err(|_| "translate PE .data page failed")?
            .paddr;
        let written = H::with_phys_frame_mut(data_paddr & !(PAGE_4K - 1), 12, |ram| ram[8])
            .map_err(|_| "inspect PE .data[8] byte failed")?;
        if written != 0x97 {
            return Err("PE32+ user-mode write to .data[8] did not persist");
        }
        Ok((zone_blocked, code))
    })();

    let _ = img.reclaim_payload_frames::<H, A>(alloc);
    run_res
}

#[inline(never)]
fn run_step9c_mac68k_stage<H: ArchHal, A: FrameAllocator>(
    vfs: &mut VfsManager,
    store: &mut CowObjectStore,
    root_cap: CapHandle,
    policy: &LoaderPolicy,
    alloc: &mut A,
) -> Result<(u8, u8, u64), &'static str> {
    use crate::jit_codegen::pack_jit_exit_tag;
    use crate::jit_ir::BlockExitReason;
    use crate::syscall::{KernelRuntime, KERNEL_RUNTIME};
    use crate::usermode::{create_isolated_user_pt, USER_SPACE_BASE, USER_SPACE_SIZE};
    use crate::vmm::VmarFlags;

    let pt_root = create_isolated_user_pt::<H, A>(alloc).map_err(|_| "alloc mac pt_root failed")?;
    let mut img = {
        let mut rt = KERNEL_RUNTIME.lock();
        let KernelRuntime {
            ref mut cspaces,
            ref mut vmos,
            ref mut vmars,
            ..
        } = *rt;
        vmos.reset();
        vmars[0].vmar.reset(USER_SPACE_BASE, USER_SPACE_SIZE, VmarFlags::NONE);
        // 傳入 0-Byte 主路徑 `/apps/System7Calc.app`，驗證載入器自動切換 `/..namedfork/rsrc` 並啟動 W^X M68k JIT
        materialize_vfs_executable::<H, A>(
            vfs,
            store,
            &mut cspaces[0],
            root_cap,
            "/apps/System7Calc.app",
            policy,
            vmos,
            &mut vmars[0].vmar,
            pt_root,
            alloc,
        )
        .map_err(|_| "materialize Classic Mac Resource Fork app failed")?
    };

    let run_res = (|| -> Result<(u8, u8, u64), &'static str> {
        let exit_raw = execute_loaded_image_usermode::<H>(&mut img)? as u64;
        let expected_end = MAC_M68K_CODE_VADDR + (CLASSIC_MAC_M68K_CODE1.len() as u64);
        if exit_raw != pack_jit_exit_tag(BlockExitReason::GuestReturn, expected_end) {
            return Err("Classic Mac M68k JIT exit tag mismatch");
        }

        let a5_paddr = PageTableWalker::translate::<H>(
            pt_root,
            H::mmu_mode(),
            LOADER_PERSONALITY_TLS_VADDR,
        )
        .map_err(|_| "translate Classic Mac A5-World page failed")?
        .paddr;

        let (cpu, stored_a5_plus_8) =
            H::with_phys_frame_mut(a5_paddr & !(PAGE_4K - 1), 12, |ram| {
                let st = GuestCpuState::read_le_bytes(&ram[MAC_JIT_CPU_STATE_OFFSET..]);
                (st, ram[MAC_A5_PIVOT_OFFSET + 8])
            })
            .map_err(|_| "read Classic Mac A5-World result failed")?;

        let d0 = (cpu.regs[0] & 0xFF) as u8;
        let d1 = (cpu.regs[1] & 0xFF) as u8;
        let expected_fences = if matches!(policy.expected_host_arch, ExecArch::X86_64 | ExecArch::S390x) {
            0
        } else {
            3
        };
        if d0 != 0x68 || d1 != 0x4E || stored_a5_plus_8 != 0x68 || cpu.fences_executed != expected_fences {
            return Err("Classic Mac M68k A5-World globals / JumpTable / fence count mismatch");
        }
        Ok((d0, d1, cpu.fences_executed))
    })();

    let _ = img.reclaim_payload_frames::<H, A>(alloc);
    run_res
}

/// 第 9C 步開機實機驗證：自加密 CoW VFS 載入 ELF64、PE32+（含 Zone.Identifier 閘門）與 Classic Mac rsrc 並於 User-Mode 驗證雙 TLS
#[inline(never)]
pub fn run_step9c_loader_boot_test<H: ArchHal, A: FrameAllocator>(
    alloc: &mut A,
) -> Result<Step9LoaderReport, &'static str> {
    if H::user_code_arch_id() != 0 && JitTargetArch::from_hal::<H>().is_none() {
        return Err("native Step 9C loader self-test pending JIT backend");
    }
    use crate::cowfs::{COW_STORE, COW_TEST_MUTEX};
    use crate::cspace::CapRights;
    use crate::jit_ir::JIT_TEST_MUTEX;
    use crate::syscall::{BOOT_TEST_MUTEX, KERNEL_RUNTIME};
    use crate::vfs::VFS_MANAGER;

    let _b = BOOT_TEST_MUTEX.lock();
    let _c = COW_TEST_MUTEX.lock();
    let _j = JIT_TEST_MUTEX.lock();

    let policy = LoaderPolicy::strict_for_hal::<H>();
    let mut store = COW_STORE.lock();
    store.reset();
    store.init_volume_kek::<H>(b"liberate-step9c-loader-volume-kek-v1", 1);

    let mut vfs = VFS_MANAGER.lock();
    vfs.reset();

    let root_cap = {
        let mut rt = KERNEL_RUNTIME.lock();
        rt.reset();
        let rights = CapRights::READ
            .union(CapRights::WRITE)
            .union(CapRights::DERIVE)
            .union(CapRights::GRANT)
            .union(CapRights::REVOKE);
        vfs.mount(&mut rt.cspaces[0], 0, rights)
            .map_err(|_| "step9c vfs mount failed")?
    };

    let populate_res = (|| -> Result<(), &'static str> {
        let mut rt = KERNEL_RUNTIME.lock();
        let cspace = &mut rt.cspaces[0];
        let create_rw = VfsOpenFlags::CREATE
            .union(VfsOpenFlags::READ)
            .union(VfsOpenFlags::WRITE);
        let mut code_buf = [0u8; 128];

        // 1. 寫入原生架構 Linux ELF64 執行檔（含 .text RX、.data/.bss RW 與 PT_TLS .tdata/.tbss）
        let elf_len = encode_step9c_elf_code(policy.expected_host_arch, &mut code_buf);
        let elf_cap = vfs
            .open_stream::<H>(&mut store, cspace, root_cap, "/bin/linux_dual_tls.elf", create_rw)
            .map_err(|_| "create /bin/linux_dual_tls.elf failed")?;
        write_elf64_image_to_vfs::<H, A>(
            &vfs,
            &mut store,
            cspace,
            elf_cap,
            policy.expected_host_arch,
            0x0040_0000,
            &code_buf[..elf_len],
            0x0040_4000,
            &[0x11, 0, 0, 0, 0, 0, 0, 0],
            24,
            &[0x22, 0, 0, 0, 0, 0, 0, 0],
            8,
            false,
            alloc,
        )
        .map_err(|_| "write ELF64 image to VFS failed")?;

        // 2. 寫入原生架構 Windows PE32+ 執行檔與 NTFS `:Zone.Identifier:$DATA` 具名資料流
        let pe_len = encode_step9c_pe32_code(policy.expected_host_arch, &mut code_buf);
        let pe_cap = vfs
            .open_stream::<H>(&mut store, cspace, root_cap, r"C:\apps\win64_teb.exe", create_rw)
            .map_err(|_| "create C:\\apps\\win64_teb.exe failed")?;
        let mut pe_data = [0u8; 0x48];
        pe_data[0] = 0x05;
        pe_data[0x40..0x44].copy_from_slice(&0xEEEE_EEEEu32.to_le_bytes()); // 待重定位為 0 之 _tls_index
        write_pe32plus_image_to_vfs::<H, A>(
            &vfs,
            &mut store,
            cspace,
            pe_cap,
            policy.expected_host_arch,
            0x0040_0000,
            &code_buf[..pe_len],
            &pe_data,
            &[0x50, 0, 0, 0, 0, 0, 0, 0],
            16,
            false,
            alloc,
        )
        .map_err(|_| "write PE32+ image to VFS failed")?;

        let ads_cap = vfs
            .open_stream::<H>(
                &mut store,
                cspace,
                root_cap,
                r"C:\apps\win64_teb.exe:Zone.Identifier:$DATA",
                create_rw,
            )
            .map_err(|_| "create PE32+ :Zone.Identifier ADS failed")?;
        vfs.write_stream::<H, A>(
            &mut store,
            cspace,
            ads_cap,
            0,
            b"[ZoneTransfer]\r\nZoneId=3\r\n",
            alloc,
        )
        .map_err(|_| "write PE32+ :Zone.Identifier ADS failed")?;

        // 3. 寫入 Classic Mac 應用程式（0-Byte 主資料流 + `/..namedfork/rsrc` Big-Endian Resource Map）
        let rsrc_cap = vfs
            .open_stream::<H>(
                &mut store,
                cspace,
                root_cap,
                "/apps/System7Calc.app/..namedfork/rsrc",
                create_rw,
            )
            .map_err(|_| "create Classic Mac ..namedfork/rsrc failed")?;
        write_mac_rsrc_fork_to_vfs::<H, A>(
            &vfs,
            &mut store,
            cspace,
            rsrc_cap,
            32,
            64,
            CLASSIC_MAC_M68K_CODE1,
            b"\x60MAC-A5-WORLD",
            alloc,
        )
        .map_err(|_| "write Classic Mac Resource Fork failed")?;

        zeroize_bytes(&mut code_buf);
        Ok(())
    })();

    H::register_syscall_hook(loader_syscall_bridge);

    let exec_res = match populate_res {
        Err(e) => Err(e),
        Ok(()) => (|| -> Result<Step9LoaderReport, &'static str> {
            let elf_exit = run_step9c_elf_stage::<H, A>(&mut vfs, &mut store, root_cap, &policy, alloc)?;
            let (zone_blk, pe_exit) =
                run_step9c_pe32_stage::<H, A>(&mut vfs, &mut store, root_cap, &policy, alloc)?;
            let (mac_d0, mac_jt, mac_fences) =
                run_step9c_mac68k_stage::<H, A>(&mut vfs, &mut store, root_cap, &policy, alloc)?;

            Ok(Step9LoaderReport {
                zone_quarantine_blocked: zone_blk,
                elf_exit_code: elf_exit,
                pe_exit_code: pe_exit,
                mac_d0,
                mac_jt_opcode_hi: mac_jt,
                mac_fences,
                frames_reclaimed: false,
            })
        })(),
    };

    store.reset_and_reclaim::<H, A>(alloc);
    let all_cow_reclaimed = store.active_physical_frames() == 0;
    vfs.reset();
    JIT_CODE_CACHE.lock().reset();
    JIT_SMC_CACHE.lock().reset();
    KERNEL_RUNTIME.lock().reset();

    let mut rep = exec_res?;
    if !all_cow_reclaimed {
        return Err("failed to reclaim VFS CoW frames after step9c");
    }
    rep.frames_reclaimed = true;
    Ok(rep)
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

    #[test]
    fn verify_step9b_materialize_elf64_vmm_wx_and_variant_tcb_across_archs() {
        use crate::usermode::{create_isolated_user_pt, USER_SPACE_BASE, USER_SPACE_SIZE};
        use crate::vmm::VmarFlags;

        let _b = BOOT_TEST_MUTEX.lock();
        let _c = COW_TEST_MUTEX.lock();
        let mut alloc = BumpReclaimAlloc {
            next: 0x0110_0000,
            live: 0,
        };

        let mut rt = KERNEL_RUNTIME.lock();
        rt.reset();
        let mut store = COW_STORE.lock();
        store.reset();
        store.init_volume_kek::<MockHal>(b"step9b-elf-vmm-kek", 1);
        let mut vfs = VFS_MANAGER.lock();
        let root_cap = vfs.mount(&mut rt.cspaces[0], 0, root_rights()).unwrap();

        let create_rw = VfsOpenFlags::CREATE
            .union(VfsOpenFlags::READ)
            .union(VfsOpenFlags::WRITE);

        // 測試 x86_64 Variant II（負偏移 TLS + %fs:0 自指標）與 RISC-V 64 Variant I（tp-8 自指標 + tp+0 .tdata）
        for &(arch, path) in &[
            (ExecArch::X86_64, "/bin/elf_x64"),
            (ExecArch::Aarch64, "/bin/elf_arm64"),
            (ExecArch::Riscv64, "/bin/elf_rv64"),
        ] {
            let cap = vfs
                .open_stream::<MockHal>(&mut store, &mut rt.cspaces[0], root_cap, path, create_rw)
                .unwrap();
            write_elf64_image_to_vfs::<MockHal, _>(
                &vfs,
                &mut store,
                &rt.cspaces[0],
                cap,
                arch,
                0x0040_0000,
                &[0x90, 0x90, 0x90, 0x90],
                0x0040_4000,
                b"DATA-INIT",
                40, // .bss 尾端必須自動清零
                b"ELF-TDATA!",
                22, // .tbss 尾端必須自動清零
                false,
                &mut alloc,
            )
            .unwrap();

            let pt_root = create_isolated_user_pt::<MockHal, _>(&mut alloc).unwrap();
            let mut vmos = VmoTable::new();
            let mut vmar = Vmar::new(USER_SPACE_BASE, USER_SPACE_SIZE, VmarFlags::NONE);
            let mut policy = LoaderPolicy::strict_for_hal::<MockHal>();
            policy.expected_host_arch = arch;

            let mut img = materialize_vfs_executable::<MockHal, _>(
                &mut vfs,
                &mut store,
                &mut rt.cspaces[0],
                root_cap,
                path,
                &policy,
                &mut vmos,
                &mut vmar,
                pt_root,
                &mut alloc,
            )
            .expect("materialize ELF64 failed");

            // 1. 驗證 W^X 區段權限與 .bss 自動清零
            assert_eq!(
                vmar.query_perms(0x0040_0000),
                Some(MapPerms::USER.union(MapPerms::READ).union(MapPerms::EXEC))
            );
            assert_eq!(
                vmar.query_perms(0x0040_4000),
                Some(MapPerms::USER.union(MapPerms::READ).union(MapPerms::WRITE))
            );
            let data_paddr =
                PageTableWalker::translate::<MockHal>(pt_root, MockHal::mmu_mode(), 0x0040_4000)
                    .unwrap()
                    .paddr;
            MockHal::with_phys_frame_mut(data_paddr, 12, |ram| {
                assert_eq!(&ram[..9], b"DATA-INIT");
                assert!(ram[9..49].iter().all(|&b| b == 0), ".bss must be zeroed");
            })
            .unwrap();

            // 2. 驗證雙 TLS 硬體綁定與各架構專屬 ELF TCB 偏移
            let (hw_nat, hw_per) = MockHal::read_dual_tls_context(&img.entry_ctx);
            assert_eq!(hw_nat, ELF_TCB_PIVOT_VADDR);
            assert_eq!(hw_per, LOADER_NATIVE_TLS_VADDR);

            let tls_paddr = PageTableWalker::translate::<MockHal>(
                pt_root,
                MockHal::mmu_mode(),
                LOADER_PERSONALITY_TLS_VADDR,
            )
            .unwrap()
            .paddr;
            let payload_off = (img.dual_tls.tls_payload_vaddr - LOADER_PERSONALITY_TLS_VADDR) as usize;
            MockHal::with_phys_frame_mut(tls_paddr, 12, |ram| {
                assert_eq!(&ram[payload_off..payload_off + 10], b"ELF-TDATA!");
                assert!(ram[payload_off + 10..payload_off + 32].iter().all(|&b| b == 0));
                if arch == ExecArch::X86_64 {
                    assert!(img.dual_tls.tls_payload_vaddr < ELF_TCB_PIVOT_VADDR);
                    assert_eq!(
                        rd_u64_le(ram, ELF_TCB_PIVOT_OFFSET),
                        Some(ELF_TCB_PIVOT_VADDR)
                    );
                    assert_eq!(
                        rd_u64_le(ram, ELF_TCB_PIVOT_OFFSET + 0x28),
                        Some(img.dual_tls.abi_canary)
                    );
                } else if arch == ExecArch::Riscv64 {
                    assert_eq!(img.dual_tls.tls_payload_vaddr, ELF_TCB_PIVOT_VADDR);
                    assert_eq!(
                        rd_u64_le(ram, ELF_TCB_PIVOT_OFFSET - 8),
                        Some(ELF_TCB_PIVOT_VADDR)
                    );
                } else {
                    assert_eq!(
                        img.dual_tls.tls_payload_vaddr,
                        ELF_TCB_PIVOT_VADDR + 16
                    );
                }
            })
            .unwrap();

            let expected_frames = img.payload_frame_count;
            assert_eq!(img.reclaim_payload_frames::<MockHal, _>(&mut alloc), expected_frames);
        }

        store.reset_and_reclaim::<MockHal, _>(&mut alloc);
        vfs.reset();
        rt.reset();
    }

    #[test]
    fn verify_step9b_materialize_pe32plus_teb_peb_tls_array_and_index_reloc() {
        use crate::usermode::{create_isolated_user_pt, USER_SPACE_BASE, USER_SPACE_SIZE};
        use crate::vmm::VmarFlags;

        let _b = BOOT_TEST_MUTEX.lock();
        let _c = COW_TEST_MUTEX.lock();
        let mut alloc = BumpReclaimAlloc {
            next: 0x0120_0000,
            live: 0,
        };

        let mut rt = KERNEL_RUNTIME.lock();
        rt.reset();
        let mut store = COW_STORE.lock();
        store.reset();
        store.init_volume_kek::<MockHal>(b"step9b-pe-vmm-kek", 1);
        let mut vfs = VFS_MANAGER.lock();
        let root_cap = vfs.mount(&mut rt.cspaces[0], 0, root_rights()).unwrap();

        let create_rw = VfsOpenFlags::CREATE
            .union(VfsOpenFlags::READ)
            .union(VfsOpenFlags::WRITE);
        let pe_cap = vfs
            .open_stream::<MockHal>(
                &mut store,
                &mut rt.cspaces[0],
                root_cap,
                r"C:\apps\WinApp64.exe",
                create_rw,
            )
            .unwrap();

        // 故意在 .data 預填非零垃圾值，驗證載入器會將 _tls_index (0x0040_2040) 精準覆寫為 0u32
        let dirty_data = [0xEEu8; 0x48];
        write_pe32plus_image_to_vfs::<MockHal, _>(
            &vfs,
            &mut store,
            &rt.cspaces[0],
            pe_cap,
            ExecArch::Aarch64,
            0x0040_0000,
            &[0x01, 0x00, 0x00, 0xD4],
            &dirty_data,
            b"WIN-TLS!",
            16,
            false,
            &mut alloc,
        )
        .unwrap();

        let pt_root = create_isolated_user_pt::<MockHal, _>(&mut alloc).unwrap();
        let mut vmos = VmoTable::new();
        let mut vmar = Vmar::new(USER_SPACE_BASE, USER_SPACE_SIZE, VmarFlags::NONE);
        let policy = LoaderPolicy::strict_for_hal::<MockHal>();

        let mut img = materialize_vfs_executable::<MockHal, _>(
            &mut vfs,
            &mut store,
            &mut rt.cspaces[0],
            root_cap,
            r"C:\apps\WinApp64.exe",
            &policy,
            &mut vmos,
            &mut vmar,
            pt_root,
            &mut alloc,
        )
        .expect("materialize PE32+ failed");

        // 1. 驗證硬體雙 TLS 暫存器：native = Microkernel TCB (0xB00000)，personality = Windows TEB (0xB01000)
        let (hw_nat, hw_per) = MockHal::read_dual_tls_context(&img.entry_ctx);
        assert_eq!(hw_nat, LOADER_NATIVE_TLS_VADDR);
        assert_eq!(hw_per, WIN_TEB_VADDR);
        assert_eq!(img.entry_ctx.gpr[18], WIN_TEB_VADDR); // ARM64 x18 = TEB
        assert_eq!(img.entry_ctx.gpr[3], WIN_TEB_VADDR);  // RV64  gp  = TEB
        assert_eq!(img.entry_ctx.gpr[4], LOADER_NATIVE_TLS_VADDR); // RV64 tp = Native TCB

        // 2. 查驗實體頁內 Windows 64-bit TEB (+0x30, +0x58, +0x60)、PEB (+0x10) 與 Module0 TLS 區塊
        let teb_paddr =
            PageTableWalker::translate::<MockHal>(pt_root, MockHal::mmu_mode(), WIN_TEB_VADDR)
                .unwrap()
                .paddr;
        MockHal::with_phys_frame_mut(teb_paddr, 12, |ram| {
            assert_eq!(rd_u64_le(ram, 0x30), Some(WIN_TEB_VADDR));
            assert_eq!(rd_u64_le(ram, 0x58), Some(WIN_TLS_ARRAY_VADDR));
            assert_eq!(rd_u64_le(ram, 0x60), Some(WIN_PEB_VADDR));
            assert_eq!(rd_u64_le(ram, WIN_PEB_OFFSET + 0x10), Some(0x0040_0000));
            assert_eq!(
                rd_u64_le(ram, WIN_TLS_ARRAY_OFFSET),
                Some(WIN_TLS_DATA_VADDR)
            );
            assert_eq!(
                &ram[WIN_TLS_DATA_OFFSET..WIN_TLS_DATA_OFFSET + 8],
                b"WIN-TLS!"
            );
            assert!(
                ram[WIN_TLS_DATA_OFFSET + 8..WIN_TLS_DATA_OFFSET + 24]
                    .iter()
                    .all(|&b| b == 0)
            );
        })
        .unwrap();

        // 3. 查驗 `.data` 區段之 `_tls_index` (0x0040_2040) 已被重定位為 0u32
        let data_paddr =
            PageTableWalker::translate::<MockHal>(pt_root, MockHal::mmu_mode(), 0x0040_2000)
                .unwrap()
                .paddr;
        MockHal::with_phys_frame_mut(data_paddr, 12, |ram| {
            assert_eq!(rd_u32_le(ram, 0x40), Some(0));
            assert_eq!(ram[0], 0xEE);
        })
        .unwrap();

        let count = img.payload_frame_count;
        assert_eq!(img.reclaim_payload_frames::<MockHal, _>(&mut alloc), count);
        store.reset_and_reclaim::<MockHal, _>(&mut alloc);
        vfs.reset();
        rt.reset();
    }

    #[test]
    fn verify_step9b_materialize_classic_mac_rsrc_a5_world_and_wx_m68k_jit() {
        use crate::jit_ir::JIT_TEST_MUTEX;
        use crate::usermode::{create_isolated_user_pt, USER_SPACE_BASE, USER_SPACE_SIZE};
        use crate::vmm::VmarFlags;

        let _b = BOOT_TEST_MUTEX.lock();
        let _c = COW_TEST_MUTEX.lock();
        let _j = JIT_TEST_MUTEX.lock();
        let mut alloc = BumpReclaimAlloc {
            next: 0x0130_0000,
            live: 0,
        };

        let mut rt = KERNEL_RUNTIME.lock();
        rt.reset();
        let mut store = COW_STORE.lock();
        store.reset();
        store.init_volume_kek::<MockHal>(b"step9b-mac-vmm-kek", 1);
        let mut vfs = VFS_MANAGER.lock();
        let root_cap = vfs.mount(&mut rt.cspaces[0], 0, root_rights()).unwrap();

        let create_rw = VfsOpenFlags::CREATE
            .union(VfsOpenFlags::READ)
            .union(VfsOpenFlags::WRITE);
        let rsrc_cap = vfs
            .open_stream::<MockHal>(
                &mut store,
                &mut rt.cspaces[0],
                root_cap,
                "/apps/Finder68k.app/..namedfork/rsrc",
                create_rw,
            )
            .unwrap();

        // Big-Endian M68k CODE#1: MOVE.B ($03C0).W, D0; ADDQ.B #5, D0; MOVE.B D0, ($0408).W; RTS
        let m68k_code: [u8; 12] = [
            0x10, 0x38, 0x03, 0xC0, // MOVE.B ($03C0).W, D0 (讀取 A5 - 64 之 DATA#128 首 Byte)
            0x5A, 0x00,             // ADDQ.B #5, D0
            0x11, 0xC0, 0x04, 0x08, // MOVE.B D0, ($0408).W (寫回 A5 + 8)
            0x4E, 0x75,             // RTS
        ];
        write_mac_rsrc_fork_to_vfs::<MockHal, _>(
            &vfs,
            &mut store,
            &rt.cspaces[0],
            rsrc_cap,
            32,
            64,
            &m68k_code,
            b"=MAC-A5-GLOBAL",
            &mut alloc,
        )
        .unwrap();

        let pt_root = create_isolated_user_pt::<MockHal, _>(&mut alloc).unwrap();
        let mut vmos = VmoTable::new();
        let mut vmar = Vmar::new(USER_SPACE_BASE, USER_SPACE_SIZE, VmarFlags::NONE);
        let policy = LoaderPolicy::strict_for_hal::<MockHal>();

        let mut img = materialize_vfs_executable::<MockHal, _>(
            &mut vfs,
            &mut store,
            &mut rt.cspaces[0],
            root_cap,
            "/apps/Finder68k.app",
            &policy,
            &mut vmos,
            &mut vmar,
            pt_root,
            &mut alloc,
        )
        .expect("materialize Classic Mac rsrc app failed");

        assert!(img.uses_jit_arena);
        assert_eq!(img.entry_ctx.pc, LOADER_JIT_EXEC_RX_BASE);
        // 確認臨時 RW 寫入視窗已卸載，且 JIT 執行區維持嚴格 W^X (USER | READ | EXEC)
        assert!(
            PageTableWalker::translate::<MockHal>(
                pt_root,
                MockHal::mmu_mode(),
                LOADER_JIT_STAGE_RW_VADDR
            )
            .is_err()
        );
        assert_eq!(
            vmar.query_perms(LOADER_JIT_EXEC_RX_BASE),
            Some(MapPerms::USER.union(MapPerms::READ).union(MapPerms::EXEC))
        );

        let (hw_nat, hw_per) = MockHal::read_dual_tls_context(&img.entry_ctx);
        assert_eq!(hw_nat, LOADER_NATIVE_TLS_VADDR);
        assert_eq!(hw_per, MAC_A5_WORLD_VADDR);

        let a5_paddr = PageTableWalker::translate::<MockHal>(
            pt_root,
            MockHal::mmu_mode(),
            LOADER_PERSONALITY_TLS_VADDR,
        )
        .unwrap()
        .paddr;
        MockHal::with_phys_frame_mut(a5_paddr, 12, |ram| {
            // A5 - 64 (0x03C0) 必為 DATA#128 初始值 0x3D
            assert_eq!(ram[0x03C0], 0x3D);
            assert_eq!(&ram[0x03C1..0x03CE], b"MAC-A5-GLOBAL");
            // A5 + 0x20 (0x0420) 必為 Classic Mac Jump Table `JMP 0x00010000` (0x4EF9 0001 0000)
            assert_eq!(rd_u16_be(ram, 0x0420), Some(0x4EF9));
            assert_eq!(rd_u32_be(ram, 0x0422), Some(MAC_M68K_CODE_VADDR as u32));
            // GuestCpuState @ 0x0800 已寫入 entry_pc 與 A5 暫存器
            let gst = GuestCpuState::read_le_bytes(&ram[MAC_JIT_CPU_STATE_OFFSET..]);
            assert_eq!(gst.pc, MAC_M68K_CODE_VADDR);
            assert_eq!(gst.regs[2], MAC_A5_WORLD_VADDR);
        })
        .unwrap();

        let count = img.payload_frame_count;
        assert_eq!(img.reclaim_payload_frames::<MockHal, _>(&mut alloc), count);
        store.reset_and_reclaim::<MockHal, _>(&mut alloc);
        vfs.reset();
        rt.reset();
    }


    #[test]
    fn verify_step9c_three_personalities_dual_tls_usermode_end_to_end() {
        let mut alloc = BumpReclaimAlloc {
            next: 0x0140_0000,
            live: 0,
        };
        let rep = run_step9c_loader_boot_test::<MockHal, _>(&mut alloc)
            .expect("Step 9C 3-personality VFS loader + Dual-TLS user-mode test failed");
        assert!(rep.zone_quarantine_blocked);
        assert_eq!(rep.elf_exit_code, EXPECTED_STEP9C_ELF_EXIT);
        assert_eq!(rep.pe_exit_code, EXPECTED_STEP9C_PE_EXIT);
        assert_eq!(rep.mac_d0, 0x68);
        assert_eq!(rep.mac_jt_opcode_hi, 0x4E);
        assert_eq!(rep.mac_fences, 3);
        assert!(rep.frames_reclaimed);
    }


    #[test]
    fn verify_step17a3_big_endian_s390x_vfs_stream_and_be_tcb() {
        use crate::usermode::{create_isolated_user_pt, USER_SPACE_BASE, USER_SPACE_SIZE};
        use crate::vmm::VmarFlags;

        let _b = BOOT_TEST_MUTEX.lock();
        let _c = COW_TEST_MUTEX.lock();
        let mut alloc = BumpReclaimAlloc {
            next: 0x0190_0000,
            live: 0,
        };

        let mut rt = KERNEL_RUNTIME.lock();
        rt.reset();
        let mut store = COW_STORE.lock();
        store.reset();
        store.init_volume_kek::<MockHal>(b"step17a3-s390x-be-kek", 1);
        let mut vfs = VFS_MANAGER.lock();
        let root_cap = vfs.mount(&mut rt.cspaces[0], 0, root_rights()).unwrap();

        let create_rw = VfsOpenFlags::CREATE
            .union(VfsOpenFlags::READ)
            .union(VfsOpenFlags::WRITE);
        let cap = vfs
            .open_stream::<MockHal>(&mut store, &mut rt.cspaces[0], root_cap, "/bin/s390x_be", create_rw)
            .unwrap();

        write_elf64_image_to_vfs::<MockHal, _>(
            &vfs,
            &mut store,
            &rt.cspaces[0],
            cap,
            ExecArch::S390x,
            0x0040_0000,
            &[0x0A, 0x01, 0x07, 0xFE], // s390x `svc 1; br %r14`
            0x0040_4000,
            b"IBMZ-BE!",
            24,
            b"S390X-TLS!",
            16,
            false,
            &mut alloc,
        )
        .unwrap();

        // 確認落盤為 ELFDATA2MSB (2) 與 Big-Endian EM_S390 (0x0016)
        let mut ehdr = [0u8; 24];
        read_exact_stream::<MockHal>(&vfs, &store, &rt.cspaces[0], cap, 0, &mut ehdr).unwrap();
        assert_eq!(ehdr[5], 2);
        assert_eq!(&ehdr[18..20], &[0x00, 0x16]);

        let pt_root = create_isolated_user_pt::<MockHal, _>(&mut alloc).unwrap();
        let mut vmos = VmoTable::new();
        let mut vmar = Vmar::new(USER_SPACE_BASE, USER_SPACE_SIZE, VmarFlags::NONE);
        let mut policy = LoaderPolicy::strict_for_hal::<MockHal>();
        policy.expected_host_arch = ExecArch::S390x;

        let mut img = materialize_vfs_executable::<MockHal, _>(
            &mut vfs,
            &mut store,
            &mut rt.cspaces[0],
            root_cap,
            "/bin/s390x_be",
            &policy,
            &mut vmos,
            &mut vmar,
            pt_root,
            &mut alloc,
        )
        .expect("materialize s390x Big-Endian ELF64 + TCB");

        let tls_paddr = PageTableWalker::translate::<MockHal>(
            pt_root,
            MockHal::mmu_mode(),
            LOADER_PERSONALITY_TLS_VADDR,
        )
        .unwrap()
        .paddr;
        MockHal::with_phys_frame_mut(tls_paddr, 12, |ram| {
            let self_be = u64::from_be_bytes(
                ram[ELF_TCB_PIVOT_OFFSET..ELF_TCB_PIVOT_OFFSET + 8]
                    .try_into()
                    .unwrap(),
            );
            let canary_be = u64::from_be_bytes(
                ram[ELF_TCB_PIVOT_OFFSET + 0x28..ELF_TCB_PIVOT_OFFSET + 0x30]
                    .try_into()
                    .unwrap(),
            );
            assert_eq!(self_be, ELF_TCB_PIVOT_VADDR, "s390x TCB self ptr must be Big-Endian");
            assert_eq!(canary_be, img.dual_tls.abi_canary, "s390x TCB canary must be Big-Endian");
        })
        .unwrap();

        let expected = img.payload_frame_count;
        assert_eq!(img.reclaim_payload_frames::<MockHal, _>(&mut alloc), expected);
        store.reset_and_reclaim::<MockHal, _>(&mut alloc);
        vfs.reset();
        rt.reset();
    }
}
