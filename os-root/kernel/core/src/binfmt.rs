// kernel/core/src/binfmt.rs
// 階段 15C-1：反鎖死可插拔多格式二進位載入器（100% 零 unsafe、零 heap alloc）
// 支援：Linux ELF64/ELF32（含 Debian/Ubuntu/Fedora/Arch/Gentoo Sysroot + PT_INTERP）、
//       Windows PE32+ (Win64) / PE32 (Win32 低 2GB 約束) / Win16 NE / DOS MZ，
//       並透過 BinaryFormatProbe Trait 預留任意新作業系統／容器格式熱插拔擴展空間。

use abi::ipc_proto::{
    AppPersonalityOrigin, BinaryFormatKind, GuestExecutionMode, LinuxDistroFlavor,
};
use crate::vmm::{MapPerms, PAGE_4K};

pub const MAX_EXT_SEGMENTS: usize = 8;
pub const MAX_INTERP_PATH_BYTES: usize = 96;
pub const MAX_FORMAT_PROBES: usize = 16;

/// Win32 (PE32) 使用者空間嚴格低 2GB 上限（防 64-bit 指標截斷相容性炸裂）
pub const WIN32_LOW_2GB_LIMIT: u64 = 0x0000_0000_7FFF_F000;
/// ELF32 使用者空間 32-bit 上限
pub const ELF32_USER_LIMIT: u64 = 0x0000_0000_BFFF_F000;
/// 64-bit 標準低半部使用者位址上限
pub const USER_64BIT_LIMIT: u64 = 0x0000_7FFF_FFFF_F000;
/// DOS 16-bit 實模式 1MB + 64KB HMA 位址空間上限
pub const DOS_16BIT_HMA_LIMIT: u64 = 0x0000_0000_0010_FFF0;
/// DOS 實模式預設程式載入基底（對應段位址 0x1000:0000）
pub const DOS_DEFAULT_LOAD_BASE: u64 = 0x0000_0000_0001_0000;
/// Win16 NE 保護模式分段位址上限（16MB 286/386 線性視窗）
pub const WIN16_SEGMENTED_LIMIT: u64 = 0x0000_0000_0100_0000;
/// Win16 NE 每個段在線性沙盒空間中的槽距（64KB）
pub const WIN16_SEG_STRIDE: u64 = 0x0000_0000_0001_0000;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BinaryExecArch {
    X86_64,
    X86_32,
    X86_16,
    Aarch64,
    Arm32,
    Riscv64,
    Riscv32,
    Mips32,
    Mips64,
    LoongArch64,
    S390x,
    Ppc32,
    Ppc64,
    Sparc32,
    Sparc64,
    Hexagon,
    M68k,
    Wasm32,
    Custom(u16),
}

impl BinaryExecArch {
    pub const fn host_from_id(host_arch_id: u8) -> Self {
        match host_arch_id {
            1 => Self::X86_64,
            2 => Self::Aarch64,
            3 => Self::Riscv64,
            4 => Self::X86_32,
            5 => Self::Arm32,
            6 => Self::Riscv32,
            7 => Self::Mips32,
            8 => Self::Mips64,
            9 => Self::LoongArch64,
            10 => Self::S390x,
            11 => Self::Ppc32,
            12 => Self::Ppc64,
            13 => Self::Sparc32,
            14 => Self::Sparc64,
            15 => Self::Hexagon,
            _ => Self::X86_64,
        }
    }

    pub const fn to_target_arch(self) -> abi::ipc_proto::TargetCpuArch {
        match self {
            Self::X86_64 => abi::ipc_proto::TargetCpuArch::X86_64,
            Self::Aarch64 => abi::ipc_proto::TargetCpuArch::Aarch64,
            Self::Riscv64 => abi::ipc_proto::TargetCpuArch::Riscv64,
            Self::X86_32 | Self::X86_16 => abi::ipc_proto::TargetCpuArch::X86_32,
            Self::Arm32 => abi::ipc_proto::TargetCpuArch::Arm32,
            Self::Riscv32 => abi::ipc_proto::TargetCpuArch::Riscv32,
            Self::Mips32 => abi::ipc_proto::TargetCpuArch::Mips32,
            Self::Mips64 => abi::ipc_proto::TargetCpuArch::Mips64,
            Self::LoongArch64 => abi::ipc_proto::TargetCpuArch::LoongArch64,
            Self::S390x => abi::ipc_proto::TargetCpuArch::S390x,
            Self::Ppc32 => abi::ipc_proto::TargetCpuArch::Ppc32,
            Self::Ppc64 => abi::ipc_proto::TargetCpuArch::Ppc64,
            Self::Sparc32 => abi::ipc_proto::TargetCpuArch::Sparc32,
            Self::Sparc64 => abi::ipc_proto::TargetCpuArch::Sparc64,
            Self::Hexagon => abi::ipc_proto::TargetCpuArch::Hexagon,
            Self::M68k | Self::Wasm32 | Self::Custom(_) => abi::ipc_proto::TargetCpuArch::Any,
        }
    }

    pub const fn accepts_elf_endian(self, endian: abi::endian::DataEndian) -> bool {
        match self {
            // 固定小端序架構
            Self::X86_64
            | Self::X86_32
            | Self::X86_16
            | Self::Riscv64
            | Self::Riscv32
            | Self::LoongArch64
            | Self::Hexagon
            | Self::Wasm32 => matches!(endian, abi::endian::DataEndian::Little),
            // 固定大端序架構（IBM Z s390x、SPARC 32/64、Motorola 68k）
            Self::S390x | Self::Sparc32 | Self::Sparc64 | Self::M68k => {
                matches!(endian, abi::endian::DataEndian::Big)
            }
            // 雙端序架構（AArch64/ARM、MIPS/MIPSEL、PowerPC BE/LE）
            Self::Aarch64
            | Self::Arm32
            | Self::Mips32
            | Self::Mips64
            | Self::Ppc32
            | Self::Ppc64
            | Self::Custom(_) => true,
        }
    }

    pub const fn is_64bit(self) -> bool {
        matches!(
            self,
            Self::X86_64
                | Self::Aarch64
                | Self::Riscv64
                | Self::Mips64
                | Self::LoongArch64
                | Self::S390x
                | Self::Ppc64
                | Self::Sparc64
        )
    }

    pub const fn resolve_exec_mode(
        self,
        host_arch_id: u8,
        format: BinaryFormatKind,
    ) -> (GuestExecutionMode, bool) {
        let host = Self::host_from_id(host_arch_id);
        match format {
            BinaryFormatKind::DosMzCom => (GuestExecutionMode::RealMode16Jit, true),
            BinaryFormatKind::Win16Ne => {
                // x86_64 行受控 LDT / 分段沙盒，非 x86 一律經 JIT 翻譯
                let need_jit = !matches!(host, Self::X86_64);
                (GuestExecutionMode::Segmented16, need_jit)
            }
            BinaryFormatKind::Pe32 | BinaryFormatKind::Elf32 => match (host, self) {
                (Self::X86_64, Self::X86_32) | (Self::X86_32, Self::X86_32) => {
                    (GuestExecutionMode::Compat32, false)
                }
                (Self::Aarch64, Self::Arm32) | (Self::Arm32, Self::Arm32) => {
                    (GuestExecutionMode::Compat32, false)
                }
                (Self::Riscv32, Self::Riscv32) => (GuestExecutionMode::Compat32, false),
                (Self::Mips64, Self::Mips32) | (Self::Mips32, Self::Mips32) => {
                    (GuestExecutionMode::Compat32, false)
                }
                (Self::Ppc64, Self::Ppc32) | (Self::Ppc32, Self::Ppc32) => {
                    (GuestExecutionMode::Compat32, false)
                }
                (Self::Sparc64, Self::Sparc32) | (Self::Sparc32, Self::Sparc32) => {
                    (GuestExecutionMode::Compat32, false)
                }
                (Self::Hexagon, Self::Hexagon) => (GuestExecutionMode::Compat32, false),
                _ => (GuestExecutionMode::TranslatedJit, true),
            },
            BinaryFormatKind::Elf64 | BinaryFormatKind::Pe32Plus => {
                if matches!(
                    (host, self),
                    (Self::X86_64, Self::X86_64)
                        | (Self::Aarch64, Self::Aarch64)
                        | (Self::Riscv64, Self::Riscv64)
                        | (Self::Mips64, Self::Mips64)
                        | (Self::LoongArch64, Self::LoongArch64)
                        | (Self::S390x, Self::S390x)
                        | (Self::Ppc64, Self::Ppc64)
                        | (Self::Sparc64, Self::Sparc64)
                ) {
                    (GuestExecutionMode::Native64, false)
                } else {
                    (GuestExecutionMode::TranslatedJit, true)
                }
            }
            BinaryFormatKind::ClassicMac68k => (GuestExecutionMode::TranslatedJit, true),
            BinaryFormatKind::MachO64 => {
                if matches!(
                    (host, self),
                    (Self::X86_64, Self::X86_64) | (Self::Aarch64, Self::Aarch64)
                ) {
                    (GuestExecutionMode::Native64, false)
                } else {
                    (GuestExecutionMode::TranslatedJit, true)
                }
            }
            BinaryFormatKind::WebAssembly | BinaryFormatKind::Custom(_) => {
                (GuestExecutionMode::TranslatedJit, true)
            }
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BinFmtError {
    UnknownFormat,
    MalformedHeader,
    TruncatedImage,
    UnsupportedMachine(u16),
    WxSegmentViolation,
    ExecutableStackForbidden,
    TooManySegments,
    ZeroPageForbidden,
    Win32AddressCeilingExceeded,
    AddressOutOfBounds,
    EntryPointUnmapped,
    MissingSegments,
}

/// 依二進位格式自動衍生的 VMAR 安全與相容性位址策略
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VmarAddressPolicy {
    pub addr_ceiling: u64,
    pub allow_zero_page: bool,
    pub enable_a20_wrap_aliasing: bool,
    pub strict_wx: bool,
    pub requires_ldt_segments: bool,
}

impl VmarAddressPolicy {
    pub const fn modern_64bit() -> Self {
        Self {
            addr_ceiling: USER_64BIT_LIMIT,
            allow_zero_page: false,
            enable_a20_wrap_aliasing: false,
            strict_wx: true,
            requires_ldt_segments: false,
        }
    }

    pub const fn win32_low_2gb() -> Self {
        Self {
            addr_ceiling: WIN32_LOW_2GB_LIMIT,
            allow_zero_page: false,
            enable_a20_wrap_aliasing: false,
            strict_wx: true,
            requires_ldt_segments: false,
        }
    }

    pub const fn elf32_compat() -> Self {
        Self {
            addr_ceiling: ELF32_USER_LIMIT,
            allow_zero_page: false,
            enable_a20_wrap_aliasing: false,
            strict_wx: true,
            requires_ldt_segments: false,
        }
    }

    pub const fn win16_segmented() -> Self {
        Self {
            addr_ceiling: WIN16_SEGMENTED_LIMIT,
            allow_zero_page: true,
            enable_a20_wrap_aliasing: false,
            strict_wx: true,
            requires_ldt_segments: true,
        }
    }

    pub const fn dos_16bit_real_mode() -> Self {
        Self {
            addr_ceiling: DOS_16BIT_HMA_LIMIT,
            allow_zero_page: true,
            enable_a20_wrap_aliasing: true,
            // 實模式 Guest 程式碼可自修改，由 ir-translator 經 W^X 雙視圖 JIT 承載執行
            strict_wx: false,
            requires_ldt_segments: false,
        }
    }
}

/// Linux 多發行版動態連結器與唯讀 Sysroot Overlay 運行時資訊
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LinuxRuntimeOverlay {
    pub distro: LinuxDistroFlavor,
    pub interp_path: [u8; MAX_INTERP_PATH_BYTES],
    pub interp_len: u8,
    pub is_dynamic: bool,
    pub is_musl: bool,
    pub is_64bit: bool,
}

impl LinuxRuntimeOverlay {
    pub const fn new(distro: LinuxDistroFlavor, is_64bit: bool) -> Self {
        Self {
            distro,
            interp_path: [0u8; MAX_INTERP_PATH_BYTES],
            interp_len: 0,
            is_dynamic: false,
            is_musl: false,
            is_64bit,
        }
    }

    pub fn set_interp_bytes(&mut self, raw: &[u8]) {
        let trimmed = match raw.iter().position(|&b| b == 0) {
            Some(pos) => &raw[..pos],
            None => raw,
        };
        let n = trimmed.len().min(MAX_INTERP_PATH_BYTES);
        self.interp_path[..n].copy_from_slice(&trimmed[..n]);
        self.interp_len = n as u8;
        self.is_dynamic = n > 0;
        let (is_musl, is_debian_gnu) = {
            let s = self.interp_str();
            (
                s.contains("ld-musl"),
                s.contains("linux-gnu") && s.contains("x86_64-linux-gnu"),
            )
        };
        self.is_musl = is_musl;
        if self.distro == LinuxDistroFlavor::Generic && is_debian_gnu {
            self.distro = LinuxDistroFlavor::Debian;
        }
    }

    pub fn interp_str(&self) -> &str {
        let n = (self.interp_len as usize).min(MAX_INTERP_PATH_BYTES);
        core::str::from_utf8(&self.interp_path[..n]).unwrap_or("")
    }

    pub const fn sysroot_mount(&self) -> &'static str {
        self.distro.sysroot_mount()
    }

    pub const fn ld_search_paths(&self) -> &'static [&'static str] {
        self.distro.default_ld_search_paths(self.is_64bit)
    }
}

/// 16-bit DOS MZ 實模式載入佈局（供 ir-translator 8086 前端初始化 CS:IP / SS:SP）
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DosRealModeLayout {
    pub init_cs: u16,
    pub init_ip: u16,
    pub init_ss: u16,
    pub init_sp: u16,
    pub header_bytes: usize,
    pub image_bytes: usize,
    pub reloc_count: u16,
    pub min_extra_paragraphs: u16,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ParsedBinarySegment {
    pub active: bool,
    pub vaddr: u64,
    pub mem_size: u64,
    pub file_offset: usize,
    pub file_size: usize,
    pub perms: MapPerms,
    pub seg_flags: u16,
}

impl ParsedBinarySegment {
    pub const fn empty() -> Self {
        Self {
            active: false,
            vaddr: 0,
            mem_size: 0,
            file_offset: 0,
            file_size: 0,
            perms: MapPerms::READ,
            seg_flags: 0,
        }
    }
}

/// 統一解耦之多格式執行檔載入藍圖（與具體檔案系統與視窗合成器解耦）
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ExtBinaryImagePlan {
    pub format: BinaryFormatKind,
    pub personality: AppPersonalityOrigin,
    pub guest_arch: BinaryExecArch,
    pub exec_mode: GuestExecutionMode,
    pub vmar_policy: VmarAddressPolicy,
    pub image_base: u64,
    pub entry_pc: u64,
    pub initial_sp: u64,
    pub segments: [ParsedBinarySegment; MAX_EXT_SEGMENTS],
    pub segment_count: usize,
    pub linux_overlay: Option<LinuxRuntimeOverlay>,
    pub dos_layout: Option<DosRealModeLayout>,
    pub win16_seg_count: u16,
    pub win16_auto_data_seg: u16,
    pub image_endian: abi::endian::DataEndian,
    pub requires_jit: bool,
    pub plugin_tag: u16,
}

impl ExtBinaryImagePlan {
    pub const fn empty(format: BinaryFormatKind, vmar_policy: VmarAddressPolicy) -> Self {
        Self {
            format,
            personality: format.default_origin(),
            guest_arch: BinaryExecArch::X86_64,
            exec_mode: GuestExecutionMode::Native64,
            vmar_policy,
            image_base: 0,
            entry_pc: 0,
            initial_sp: 0,
            segments: [ParsedBinarySegment::empty(); MAX_EXT_SEGMENTS],
            segment_count: 0,
            linux_overlay: None,
            dos_layout: None,
            win16_seg_count: 0,
            win16_auto_data_seg: 0,
            image_endian: abi::endian::DataEndian::Little,
            requires_jit: false,
            plugin_tag: 0,
        }
    }

    pub fn active_segments(&self) -> &[ParsedBinarySegment] {
        &self.segments[..self.segment_count]
    }

    pub fn push_segment(&mut self, seg: ParsedBinarySegment) -> Result<(), BinFmtError> {
        if seg.mem_size == 0 || seg.file_size > (seg.mem_size as usize) {
            return Err(BinFmtError::MalformedHeader);
        }
        if self.vmar_policy.strict_wx
            && seg.perms.contains(MapPerms::WRITE)
            && seg.perms.contains(MapPerms::EXEC)
        {
            return Err(BinFmtError::WxSegmentViolation);
        }
        if !self.vmar_policy.allow_zero_page && seg.vaddr < PAGE_4K {
            return Err(BinFmtError::ZeroPageForbidden);
        }
        let end = seg
            .vaddr
            .checked_add(seg.mem_size)
            .ok_or(BinFmtError::AddressOutOfBounds)?;
        if end > self.vmar_policy.addr_ceiling {
            return if self.format == BinaryFormatKind::Pe32 {
                Err(BinFmtError::Win32AddressCeilingExceeded)
            } else {
                Err(BinFmtError::AddressOutOfBounds)
            };
        }
        if self.segment_count >= MAX_EXT_SEGMENTS {
            return Err(BinFmtError::TooManySegments);
        }
        self.segments[self.segment_count] = seg;
        self.segment_count += 1;
        Ok(())
    }

    pub fn verify_entry_executable(&self) -> Result<(), BinFmtError> {
        if self.segment_count == 0 {
            return Err(BinFmtError::MissingSegments);
        }
        for seg in self.active_segments() {
            let end = seg.vaddr.saturating_add(seg.mem_size);
            if self.entry_pc >= seg.vaddr
                && self.entry_pc < end
                && seg.perms.contains(MapPerms::EXEC)
            {
                return Ok(());
            }
        }
        Err(BinFmtError::EntryPointUnmapped)
    }
}

/// 可插拔二進位格式探測器介面（未來任何新 OS / 容器格式皆可實作此 Trait 動態註冊）
pub trait BinaryFormatProbe: Sync {
    fn probe_name(&self) -> &'static str;
    fn format_kind(&self) -> BinaryFormatKind;
    fn matches(&self, bytes: &[u8]) -> bool;
    fn parse(
        &self,
        bytes: &[u8],
        host_arch_id: u8,
        distro_hint: LinuxDistroFlavor,
    ) -> Result<ExtBinaryImagePlan, BinFmtError>;
}

#[inline]
fn rd_u16_le(b: &[u8], off: usize) -> Result<u16, BinFmtError> {
    if off + 2 > b.len() {
        return Err(BinFmtError::TruncatedImage);
    }
    Ok(u16::from_le_bytes([b[off], b[off + 1]]))
}

#[inline]
fn rd_u32_le(b: &[u8], off: usize) -> Result<u32, BinFmtError> {
    if off + 4 > b.len() {
        return Err(BinFmtError::TruncatedImage);
    }
    Ok(u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]]))
}

#[inline]
fn rd_u64_le(b: &[u8], off: usize) -> Result<u64, BinFmtError> {
    if off + 8 > b.len() {
        return Err(BinFmtError::TruncatedImage);
    }
    Ok(u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ]))
}

#[inline]
fn rd_u16_end(b: &[u8], off: usize, endian: abi::endian::DataEndian) -> Result<u16, BinFmtError> {
    endian.read_u16(b, off).ok_or(BinFmtError::TruncatedImage)
}

#[inline]
fn rd_u32_end(b: &[u8], off: usize, endian: abi::endian::DataEndian) -> Result<u32, BinFmtError> {
    endian.read_u32(b, off).ok_or(BinFmtError::TruncatedImage)
}

#[inline]
fn rd_u64_end(b: &[u8], off: usize, endian: abi::endian::DataEndian) -> Result<u64, BinFmtError> {
    endian.read_u64(b, off).ok_or(BinFmtError::TruncatedImage)
}

#[inline]
fn elf_flags_to_perms(p_flags: u32) -> MapPerms {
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
    perms
}

// =============================================================================
// 1. Linux / Native ELF64 探測器（含 PT_INTERP 與五大發行版 Sysroot 設定檔）
// =============================================================================
pub struct Elf64Probe;
pub static ELF64_PROBE: Elf64Probe = Elf64Probe;

impl BinaryFormatProbe for Elf64Probe {
    fn probe_name(&self) -> &'static str {
        "elf64-linux-native"
    }
    fn format_kind(&self) -> BinaryFormatKind {
        BinaryFormatKind::Elf64
    }
    fn matches(&self, bytes: &[u8]) -> bool {
        bytes.len() >= 64
            && &bytes[0..4] == b"\x7fELF"
            && bytes[4] == 2 // ELFCLASS64
            && matches!(bytes[5], 1 | 2) // ELFDATA2LSB | ELFDATA2MSB
    }
    fn parse(
        &self,
        bytes: &[u8],
        host_arch_id: u8,
        distro_hint: LinuxDistroFlavor,
    ) -> Result<ExtBinaryImagePlan, BinFmtError> {
        if !self.matches(bytes) {
            return Err(BinFmtError::MalformedHeader);
        }
        let endian = abi::endian::DataEndian::from_elf_ei_data(bytes[5])
            .ok_or(BinFmtError::MalformedHeader)?;
        let e_machine = rd_u16_end(bytes, 18, endian)?;
        let guest_arch = match e_machine {
            62 => BinaryExecArch::X86_64,
            183 => BinaryExecArch::Aarch64,
            243 => BinaryExecArch::Riscv64,
            8 | 10 => BinaryExecArch::Mips64,
            258 => BinaryExecArch::LoongArch64,
            22 => BinaryExecArch::S390x,
            21 => BinaryExecArch::Ppc64,
            43 => BinaryExecArch::Sparc64,
            other => return Err(BinFmtError::UnsupportedMachine(other)),
        };
        if !guest_arch.accepts_elf_endian(endian) {
            return Err(BinFmtError::MalformedHeader);
        }
        let e_entry = rd_u64_end(bytes, 24, endian)?;
        let e_phoff =
            usize::try_from(rd_u64_end(bytes, 32, endian)?).map_err(|_| BinFmtError::TruncatedImage)?;
        let e_phentsize = rd_u16_end(bytes, 54, endian)? as usize;
        let e_phnum = rd_u16_end(bytes, 56, endian)? as usize;
        if e_phentsize < 56 || e_phnum == 0 {
            return Err(BinFmtError::MalformedHeader);
        }

        let mut plan =
            ExtBinaryImagePlan::empty(BinaryFormatKind::Elf64, VmarAddressPolicy::modern_64bit());
        plan.guest_arch = guest_arch;
        plan.image_endian = endian;
        let (mode, need_jit) =
            guest_arch.resolve_exec_mode(host_arch_id, BinaryFormatKind::Elf64);
        plan.exec_mode = mode;
        plan.requires_jit = need_jit;
        plan.entry_pc = e_entry;

        let mut overlay = LinuxRuntimeOverlay::new(distro_hint, true);
        let mut min_vaddr = u64::MAX;

        for idx in 0..e_phnum {
            let ph = e_phoff
                .checked_add(idx * e_phentsize)
                .ok_or(BinFmtError::MalformedHeader)?;
            if ph + 56 > bytes.len() {
                return Err(BinFmtError::TruncatedImage);
            }
            let p_type = rd_u32_end(bytes, ph, endian)?;
            let p_flags = rd_u32_end(bytes, ph + 4, endian)?;
            let p_offset = usize::try_from(rd_u64_end(bytes, ph + 8, endian)?)
                .map_err(|_| BinFmtError::TruncatedImage)?;
            let p_vaddr = rd_u64_end(bytes, ph + 16, endian)?;
            let p_filesz = usize::try_from(rd_u64_end(bytes, ph + 32, endian)?)
                .map_err(|_| BinFmtError::TruncatedImage)?;
            let p_memsz = rd_u64_end(bytes, ph + 40, endian)?;

            match p_type {
                1 => {
                    if p_memsz == 0 {
                        continue;
                    }
                    if p_offset.checked_add(p_filesz).map_or(true, |e| e > bytes.len()) {
                        return Err(BinFmtError::TruncatedImage);
                    }
                    if p_vaddr < min_vaddr {
                        min_vaddr = p_vaddr;
                    }
                    plan.push_segment(ParsedBinarySegment {
                        active: true,
                        vaddr: p_vaddr,
                        mem_size: p_memsz,
                        file_offset: p_offset,
                        file_size: p_filesz,
                        perms: elf_flags_to_perms(p_flags),
                        seg_flags: p_flags as u16,
                    })?;
                }
                3 => {
                    if p_offset.checked_add(p_filesz).map_or(true, |e| e > bytes.len()) {
                        return Err(BinFmtError::TruncatedImage);
                    }
                    overlay.set_interp_bytes(&bytes[p_offset..p_offset + p_filesz]);
                }
                0x6474_e551 => {
                    if (p_flags & 0x1) != 0 {
                        return Err(BinFmtError::ExecutableStackForbidden);
                    }
                }
                _ => {}
            }
        }

        plan.image_base = if min_vaddr == u64::MAX { 0 } else { min_vaddr };
        plan.linux_overlay = Some(overlay);
        plan.verify_entry_executable()?;
        Ok(plan)
    }
}

// =============================================================================
// 2. Linux ELF32 探測器（支援 i386 / ARM32 多發行版 32-bit 應用程式）
// =============================================================================
pub struct Elf32Probe;
pub static ELF32_PROBE: Elf32Probe = Elf32Probe;

impl BinaryFormatProbe for Elf32Probe {
    fn probe_name(&self) -> &'static str {
        "elf32-linux-compat"
    }
    fn format_kind(&self) -> BinaryFormatKind {
        BinaryFormatKind::Elf32
    }
    fn matches(&self, bytes: &[u8]) -> bool {
        bytes.len() >= 52
            && &bytes[0..4] == b"\x7fELF"
            && bytes[4] == 1 // ELFCLASS32
            && matches!(bytes[5], 1 | 2) // ELFDATA2LSB | ELFDATA2MSB
    }
    fn parse(
        &self,
        bytes: &[u8],
        host_arch_id: u8,
        distro_hint: LinuxDistroFlavor,
    ) -> Result<ExtBinaryImagePlan, BinFmtError> {
        if !self.matches(bytes) {
            return Err(BinFmtError::MalformedHeader);
        }
        let endian = abi::endian::DataEndian::from_elf_ei_data(bytes[5])
            .ok_or(BinFmtError::MalformedHeader)?;
        let e_machine = rd_u16_end(bytes, 18, endian)?;
        let guest_arch = match e_machine {
            3 => BinaryExecArch::X86_32,
            40 => BinaryExecArch::Arm32,
            243 => BinaryExecArch::Riscv32,
            8 | 10 => BinaryExecArch::Mips32,
            20 => BinaryExecArch::Ppc32,
            2 | 18 => BinaryExecArch::Sparc32,
            164 => BinaryExecArch::Hexagon,
            4 => BinaryExecArch::M68k,
            other => return Err(BinFmtError::UnsupportedMachine(other)),
        };
        if !guest_arch.accepts_elf_endian(endian) {
            return Err(BinFmtError::MalformedHeader);
        }
        let e_entry = rd_u32_end(bytes, 24, endian)? as u64;
        let e_phoff = rd_u32_end(bytes, 28, endian)? as usize;
        let e_phentsize = rd_u16_end(bytes, 42, endian)? as usize;
        let e_phnum = rd_u16_end(bytes, 44, endian)? as usize;
        if e_phentsize < 32 || e_phnum == 0 {
            return Err(BinFmtError::MalformedHeader);
        }

        let mut plan =
            ExtBinaryImagePlan::empty(BinaryFormatKind::Elf32, VmarAddressPolicy::elf32_compat());
        plan.guest_arch = guest_arch;
        plan.image_endian = endian;
        let (mode, need_jit) =
            guest_arch.resolve_exec_mode(host_arch_id, BinaryFormatKind::Elf32);
        plan.exec_mode = mode;
        plan.requires_jit = need_jit;
        plan.entry_pc = e_entry;

        let mut overlay = LinuxRuntimeOverlay::new(distro_hint, false);
        let mut min_vaddr = u64::MAX;

        for idx in 0..e_phnum {
            let ph = e_phoff
                .checked_add(idx * e_phentsize)
                .ok_or(BinFmtError::MalformedHeader)?;
            if ph + 32 > bytes.len() {
                return Err(BinFmtError::TruncatedImage);
            }
            let p_type = rd_u32_end(bytes, ph, endian)?;
            let p_offset = rd_u32_end(bytes, ph + 4, endian)? as usize;
            let p_vaddr = rd_u32_end(bytes, ph + 8, endian)? as u64;
            let p_filesz = rd_u32_end(bytes, ph + 16, endian)? as usize;
            let p_memsz = rd_u32_end(bytes, ph + 20, endian)? as u64;
            let p_flags = rd_u32_end(bytes, ph + 24, endian)?;

            match p_type {
                1 => {
                    if p_memsz == 0 {
                        continue;
                    }
                    if p_offset.checked_add(p_filesz).map_or(true, |e| e > bytes.len()) {
                        return Err(BinFmtError::TruncatedImage);
                    }
                    if p_vaddr < min_vaddr {
                        min_vaddr = p_vaddr;
                    }
                    plan.push_segment(ParsedBinarySegment {
                        active: true,
                        vaddr: p_vaddr,
                        mem_size: p_memsz,
                        file_offset: p_offset,
                        file_size: p_filesz,
                        perms: elf_flags_to_perms(p_flags),
                        seg_flags: p_flags as u16,
                    })?;
                }
                3 => {
                    if p_offset.checked_add(p_filesz).map_or(true, |e| e > bytes.len()) {
                        return Err(BinFmtError::TruncatedImage);
                    }
                    overlay.set_interp_bytes(&bytes[p_offset..p_offset + p_filesz]);
                }
                0x6474_e551 => {
                    if (p_flags & 0x1) != 0 {
                        return Err(BinFmtError::ExecutableStackForbidden);
                    }
                }
                _ => {}
            }
        }

        plan.image_base = if min_vaddr == u64::MAX { 0 } else { min_vaddr };
        plan.linux_overlay = Some(overlay);
        plan.verify_entry_executable()?;
        Ok(plan)
    }
}

// =============================================================================
// 3 & 4. Windows PE32+ (Win64) 與 PE32 (Win32 強制低 2GB 約束) 共用核心解析
// =============================================================================
fn pe_header_magic(bytes: &[u8]) -> Option<(usize, u16)> {
    if bytes.len() < 0x40 || &bytes[0..2] != b"MZ" {
        return None;
    }
    let pe_off = u32::from_le_bytes([bytes[0x3C], bytes[0x3D], bytes[0x3E], bytes[0x3F]]) as usize;
    if pe_off < 0x40 || pe_off + 26 > bytes.len() {
        return None;
    }
    if &bytes[pe_off..pe_off + 4] != b"PE\0\0" {
        return None;
    }
    let opt_magic = u16::from_le_bytes([bytes[pe_off + 24], bytes[pe_off + 25]]);
    Some((pe_off, opt_magic))
}

fn parse_pe_common(
    bytes: &[u8],
    host_arch_id: u8,
    expect_pe32_plus: bool,
) -> Result<ExtBinaryImagePlan, BinFmtError> {
    let (pe_off, opt_magic) = pe_header_magic(bytes).ok_or(BinFmtError::MalformedHeader)?;
    let expected_magic = if expect_pe32_plus { 0x020Bu16 } else { 0x010Bu16 };
    if opt_magic != expected_magic {
        return Err(BinFmtError::MalformedHeader);
    }

    let machine = rd_u16_le(bytes, pe_off + 4)?;
    let num_sections = rd_u16_le(bytes, pe_off + 6)? as usize;
    let opt_hdr_size = rd_u16_le(bytes, pe_off + 20)? as usize;
    let opt_off = pe_off + 24;
    if num_sections == 0 || opt_hdr_size < 32 || opt_off + opt_hdr_size > bytes.len() {
        return Err(BinFmtError::MalformedHeader);
    }

    let guest_arch = match (expect_pe32_plus, machine) {
        (true, 0x8664) => BinaryExecArch::X86_64,
        (true, 0xAA64) => BinaryExecArch::Aarch64,
        (true, 0x5064) => BinaryExecArch::Riscv64,
        (true, 0x6264) => BinaryExecArch::LoongArch64,
        (false, 0x014C) => BinaryExecArch::X86_32,
        (false, 0x01C0 | 0x01C2 | 0x01C4) => BinaryExecArch::Arm32,
        (false, 0x5032) => BinaryExecArch::Riscv32,
        (false, 0x0166) => BinaryExecArch::Mips32,
        _ => return Err(BinFmtError::UnsupportedMachine(machine)),
    };

    let entry_rva = rd_u32_le(bytes, opt_off + 16)? as u64;
    let image_base = if expect_pe32_plus {
        rd_u64_le(bytes, opt_off + 24)?
    } else {
        rd_u32_le(bytes, opt_off + 28)? as u64
    };

    let (fmt, policy) = if expect_pe32_plus {
        (BinaryFormatKind::Pe32Plus, VmarAddressPolicy::modern_64bit())
    } else {
        (BinaryFormatKind::Pe32, VmarAddressPolicy::win32_low_2gb())
    };

    let mut plan = ExtBinaryImagePlan::empty(fmt, policy);
    plan.guest_arch = guest_arch;
    let (mode, need_jit) = guest_arch.resolve_exec_mode(host_arch_id, fmt);
    plan.exec_mode = mode;
    plan.requires_jit = need_jit;
    plan.image_base = image_base;
    plan.entry_pc = image_base
        .checked_add(entry_rva)
        .ok_or(BinFmtError::AddressOutOfBounds)?;

    let sec_table_off = opt_off + opt_hdr_size;
    for idx in 0..num_sections {
        let sh = sec_table_off + idx * 40;
        if sh + 40 > bytes.len() {
            return Err(BinFmtError::TruncatedImage);
        }
        let vsize = rd_u32_le(bytes, sh + 8)? as u64;
        let vaddr_rva = rd_u32_le(bytes, sh + 12)? as u64;
        let raw_size = rd_u32_le(bytes, sh + 16)? as usize;
        let raw_ptr = rd_u32_le(bytes, sh + 20)? as usize;
        let chars = rd_u32_le(bytes, sh + 36)?;

        if raw_size > 0 && raw_ptr.checked_add(raw_size).map_or(true, |e| e > bytes.len()) {
            return Err(BinFmtError::TruncatedImage);
        }
        let mem_size = vsize.max(raw_size as u64);
        if mem_size == 0 {
            continue;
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
        let abs_vaddr = image_base
            .checked_add(vaddr_rva)
            .ok_or(BinFmtError::AddressOutOfBounds)?;
        plan.push_segment(ParsedBinarySegment {
            active: true,
            vaddr: abs_vaddr,
            mem_size,
            file_offset: raw_ptr,
            file_size: raw_size.min(mem_size as usize),
            perms,
            seg_flags: (chars >> 16) as u16,
        })?;
    }

    plan.verify_entry_executable()?;
    Ok(plan)
}

pub struct Pe32PlusProbe;
pub static PE32PLUS_PROBE: Pe32PlusProbe = Pe32PlusProbe;

impl BinaryFormatProbe for Pe32PlusProbe {
    fn probe_name(&self) -> &'static str {
        "pe32plus-win64"
    }
    fn format_kind(&self) -> BinaryFormatKind {
        BinaryFormatKind::Pe32Plus
    }
    fn matches(&self, bytes: &[u8]) -> bool {
        matches!(pe_header_magic(bytes), Some((_, 0x020B)))
    }
    fn parse(
        &self,
        bytes: &[u8],
        host_arch_id: u8,
        _distro_hint: LinuxDistroFlavor,
    ) -> Result<ExtBinaryImagePlan, BinFmtError> {
        parse_pe_common(bytes, host_arch_id, true)
    }
}

pub struct Pe32Probe;
pub static PE32_PROBE: Pe32Probe = Pe32Probe;

impl BinaryFormatProbe for Pe32Probe {
    fn probe_name(&self) -> &'static str {
        "pe32-win32-low2gb"
    }
    fn format_kind(&self) -> BinaryFormatKind {
        BinaryFormatKind::Pe32
    }
    fn matches(&self, bytes: &[u8]) -> bool {
        matches!(pe_header_magic(bytes), Some((_, 0x010B)))
    }
    fn parse(
        &self,
        bytes: &[u8],
        host_arch_id: u8,
        _distro_hint: LinuxDistroFlavor,
    ) -> Result<ExtBinaryImagePlan, BinFmtError> {
        parse_pe_common(bytes, host_arch_id, false)
    }
}

// =============================================================================
// 5. 16-bit Windows New Executable (Win16 NE) 探測器
// =============================================================================
fn ne_header_offset(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 0x40 || &bytes[0..2] != b"MZ" {
        return None;
    }
    let ne_off = u32::from_le_bytes([bytes[0x3C], bytes[0x3D], bytes[0x3E], bytes[0x3F]]) as usize;
    if ne_off < 0x40 || ne_off + 64 > bytes.len() {
        return None;
    }
    if &bytes[ne_off..ne_off + 2] != b"NE" {
        return None;
    }
    Some(ne_off)
}

pub struct Win16NeProbe;
pub static WIN16_NE_PROBE: Win16NeProbe = Win16NeProbe;

impl BinaryFormatProbe for Win16NeProbe {
    fn probe_name(&self) -> &'static str {
        "win16-ne-segmented"
    }
    fn format_kind(&self) -> BinaryFormatKind {
        BinaryFormatKind::Win16Ne
    }
    fn matches(&self, bytes: &[u8]) -> bool {
        ne_header_offset(bytes).is_some()
    }
    fn parse(
        &self,
        bytes: &[u8],
        host_arch_id: u8,
        _distro_hint: LinuxDistroFlavor,
    ) -> Result<ExtBinaryImagePlan, BinFmtError> {
        let ne_off = ne_header_offset(bytes).ok_or(BinFmtError::MalformedHeader)?;
        let auto_data = rd_u16_le(bytes, ne_off + 0x0E)?;
        let init_ip = rd_u16_le(bytes, ne_off + 0x14)?;
        let init_cs = rd_u16_le(bytes, ne_off + 0x16)?;
        let init_sp = rd_u16_le(bytes, ne_off + 0x18)?;
        let init_ss = rd_u16_le(bytes, ne_off + 0x1A)?;
        let seg_count = rd_u16_le(bytes, ne_off + 0x1C)?;
        let seg_tab_rel = rd_u16_le(bytes, ne_off + 0x22)? as usize;
        let align_raw = rd_u16_le(bytes, ne_off + 0x32)?;
        let align_shift = if align_raw == 0 { 9u32 } else { (align_raw as u32).min(15) };

        if seg_count == 0 || init_cs == 0 || init_cs > seg_count {
            return Err(BinFmtError::MalformedHeader);
        }
        let seg_tab_off = ne_off + seg_tab_rel;
        if seg_tab_off + (seg_count as usize) * 8 > bytes.len() {
            return Err(BinFmtError::TruncatedImage);
        }

        let mut plan = ExtBinaryImagePlan::empty(
            BinaryFormatKind::Win16Ne,
            VmarAddressPolicy::win16_segmented(),
        );
        plan.guest_arch = BinaryExecArch::X86_16;
        let (mode, need_jit) =
            BinaryExecArch::X86_16.resolve_exec_mode(host_arch_id, BinaryFormatKind::Win16Ne);
        plan.exec_mode = mode;
        plan.requires_jit = need_jit;
        plan.image_base = WIN16_SEG_STRIDE;
        plan.win16_seg_count = seg_count;
        plan.win16_auto_data_seg = auto_data;
        plan.entry_pc =
            WIN16_SEG_STRIDE + ((init_cs - 1) as u64) * WIN16_SEG_STRIDE + (init_ip as u64);
        if init_ss > 0 && init_ss <= seg_count {
            plan.initial_sp =
                WIN16_SEG_STRIDE + ((init_ss - 1) as u64) * WIN16_SEG_STRIDE + (init_sp as u64);
        }

        for idx in 0..(seg_count as usize) {
            let e = seg_tab_off + idx * 8;
            let sector_off = rd_u16_le(bytes, e)? as usize;
            let raw_len = rd_u16_le(bytes, e + 2)? as usize;
            let flags = rd_u16_le(bytes, e + 4)?;
            let min_alloc = rd_u16_le(bytes, e + 6)? as u64;

            let file_off = sector_off << align_shift;
            let file_len = if sector_off == 0 {
                0
            } else if raw_len == 0 {
                65536
            } else {
                raw_len
            };
            let mem_size = if min_alloc == 0 {
                (file_len as u64).max(PAGE_4K)
            } else {
                min_alloc.max(file_len as u64)
            };
            if file_len > 0 && file_off.checked_add(file_len).map_or(true, |x| x > bytes.len()) {
                return Err(BinFmtError::TruncatedImage);
            }
            let is_data = (flags & 0x0001) != 0;
            let perms = if is_data {
                MapPerms::USER.union(MapPerms::READ).union(MapPerms::WRITE)
            } else {
                MapPerms::USER.union(MapPerms::READ).union(MapPerms::EXEC)
            };
            plan.push_segment(ParsedBinarySegment {
                active: true,
                vaddr: WIN16_SEG_STRIDE + (idx as u64) * WIN16_SEG_STRIDE,
                mem_size,
                file_offset: file_off,
                file_size: file_len,
                perms,
                seg_flags: flags,
            })?;
        }

        plan.verify_entry_executable()?;
        Ok(plan)
    }
}

// =============================================================================
// 6. 16-bit MS-DOS MZ 實模式執行檔探測器（Zero-Page + A20 迴繞 + JIT 前端）
// =============================================================================
pub struct DosMzProbe;
pub static DOS_MZ_PROBE: DosMzProbe = DosMzProbe;

impl BinaryFormatProbe for DosMzProbe {
    fn probe_name(&self) -> &'static str {
        "dos16-mz-realmode"
    }
    fn format_kind(&self) -> BinaryFormatKind {
        BinaryFormatKind::DosMzCom
    }
    fn matches(&self, bytes: &[u8]) -> bool {
        bytes.len() >= 28
            && &bytes[0..2] == b"MZ"
            && pe_header_magic(bytes).is_none()
            && ne_header_offset(bytes).is_none()
    }
    fn parse(
        &self,
        bytes: &[u8],
        host_arch_id: u8,
        _distro_hint: LinuxDistroFlavor,
    ) -> Result<ExtBinaryImagePlan, BinFmtError> {
        if !self.matches(bytes) {
            return Err(BinFmtError::MalformedHeader);
        }
        let e_cblp = rd_u16_le(bytes, 0x02)? as usize;
        let e_cp = rd_u16_le(bytes, 0x04)? as usize;
        let e_crlc = rd_u16_le(bytes, 0x06)?;
        let e_cparhdr = rd_u16_le(bytes, 0x08)? as usize;
        let e_minalloc = rd_u16_le(bytes, 0x0A)?;
        let e_ss = rd_u16_le(bytes, 0x0E)?;
        let e_sp = rd_u16_le(bytes, 0x10)?;
        let e_ip = rd_u16_le(bytes, 0x14)?;
        let e_cs = rd_u16_le(bytes, 0x16)?;

        let hdr_bytes = e_cparhdr * 16;
        if hdr_bytes < 28 || hdr_bytes >= bytes.len() {
            return Err(BinFmtError::MalformedHeader);
        }
        let file_total = if e_cp == 0 {
            bytes.len()
        } else {
            let full_pages = e_cp.saturating_sub(1) * 512;
            let last_page = if e_cblp == 0 { 512 } else { e_cblp };
            (full_pages + last_page).min(bytes.len())
        };
        if file_total <= hdr_bytes {
            return Err(BinFmtError::TruncatedImage);
        }
        let img_bytes = file_total - hdr_bytes;
        let extra_bytes = (e_minalloc as u64) * 16;
        let total_mem = (img_bytes as u64).saturating_add(extra_bytes).max(PAGE_4K);

        let mut plan = ExtBinaryImagePlan::empty(
            BinaryFormatKind::DosMzCom,
            VmarAddressPolicy::dos_16bit_real_mode(),
        );
        plan.guest_arch = BinaryExecArch::X86_16;
        let (mode, need_jit) =
            BinaryExecArch::X86_16.resolve_exec_mode(host_arch_id, BinaryFormatKind::DosMzCom);
        plan.exec_mode = mode;
        plan.requires_jit = need_jit;
        plan.image_base = DOS_DEFAULT_LOAD_BASE;
        plan.entry_pc = DOS_DEFAULT_LOAD_BASE + ((e_cs as u64) << 4) + (e_ip as u64);
        plan.initial_sp = DOS_DEFAULT_LOAD_BASE + ((e_ss as u64) << 4) + (e_sp as u64);
        plan.dos_layout = Some(DosRealModeLayout {
            init_cs: e_cs,
            init_ip: e_ip,
            init_ss: e_ss,
            init_sp: e_sp,
            header_bytes: hdr_bytes,
            image_bytes: img_bytes,
            reloc_count: e_crlc,
            min_extra_paragraphs: e_minalloc,
        });

        // 8086 實模式程式碼與資料共享 64KB 段，由 ir-translator JIT 雙視圖保障宿主 W^X
        plan.push_segment(ParsedBinarySegment {
            active: true,
            vaddr: DOS_DEFAULT_LOAD_BASE,
            mem_size: total_mem,
            file_offset: hdr_bytes,
            file_size: img_bytes,
            perms: MapPerms::USER
                .union(MapPerms::READ)
                .union(MapPerms::WRITE)
                .union(MapPerms::EXEC),
            seg_flags: 0,
        })?;

        plan.verify_entry_executable()?;
        Ok(plan)
    }
}

// =============================================================================
// 零 Heap 可插拔格式註冊表（內建 6 大格式 + 10 個動態外掛槽位）
// =============================================================================
pub struct BinaryFormatRegistry {
    probes: [Option<&'static dyn BinaryFormatProbe>; MAX_FORMAT_PROBES],
    count: usize,
}

impl BinaryFormatRegistry {
    pub const fn empty() -> Self {
        Self {
            probes: [None; MAX_FORMAT_PROBES],
            count: 0,
        }
    }

    pub const fn with_defaults() -> Self {
        let mut probes: [Option<&'static dyn BinaryFormatProbe>; MAX_FORMAT_PROBES] =
            [None; MAX_FORMAT_PROBES];
        probes[0] = Some(&ELF64_PROBE);
        probes[1] = Some(&ELF32_PROBE);
        probes[2] = Some(&PE32PLUS_PROBE);
        probes[3] = Some(&PE32_PROBE);
        probes[4] = Some(&WIN16_NE_PROBE);
        probes[5] = Some(&DOS_MZ_PROBE);
        Self { probes, count: 6 }
    }

    /// 動態掛載新作業系統或容器格式探測器（零堆配置、不需改動既有解析鏈）
    pub fn register_probe(&mut self, probe: &'static dyn BinaryFormatProbe) -> bool {
        if self.count >= MAX_FORMAT_PROBES {
            return false;
        }
        self.probes[self.count] = Some(probe);
        self.count += 1;
        true
    }

    pub const fn probe_count(&self) -> usize {
        self.count
    }

    pub fn detect_format(&self, bytes: &[u8]) -> Option<BinaryFormatKind> {
        for i in 0..self.count {
            if let Some(p) = self.probes[i] {
                if p.matches(bytes) {
                    return Some(p.format_kind());
                }
            }
        }
        None
    }

    pub fn parse_auto(
        &self,
        bytes: &[u8],
        host_arch_id: u8,
        distro_hint: LinuxDistroFlavor,
    ) -> Result<ExtBinaryImagePlan, BinFmtError> {
        for i in 0..self.count {
            if let Some(p) = self.probes[i] {
                if p.matches(bytes) {
                    return p.parse(bytes, host_arch_id, distro_hint);
                }
            }
        }
        Err(BinFmtError::UnknownFormat)
    }
}

// =============================================================================
// 零 Heap 標準多格式二進位寫入器（供 no_std 核心打包 LBFS /apps/bin/ 與單元測試共用）
// =============================================================================
/// 多段 ELF64 `PT_LOAD` 建構描述（支援獨立 `.text` RX、`.rodata` RO、`.data`/`.bss` RW）
#[derive(Copy, Clone, Debug)]
pub struct Elf64LoadSegmentSpec<'a> {
    pub vaddr: u64,
    /// ELF `p_flags`：`PF_X = 1`, `PF_W = 2`, `PF_R = 4`（例如 RX=5, RO=4, RW=6）
    pub p_flags: u32,
    pub file_bytes: &'a [u8],
    pub mem_size: u64,
}

pub fn write_multiseg_elf64_image(
    out: &mut [u8],
    e_machine: u16,
    entry_pc: u64,
    segments: &[Elf64LoadSegmentSpec<'_>],
    interp_path: Option<&str>,
) -> Option<usize> {
    if segments.is_empty() || segments.len() > MAX_EXT_SEGMENTS {
        return None;
    }
    let has_interp = interp_path.map(|s| !s.is_empty()).unwrap_or(false);
    let phnum = segments.len() + 1 + usize::from(has_interp);
    let phoff: usize = 64;
    let ph_end = phoff.checked_add(phnum.checked_mul(56)?)?;
    let interp_off: usize = (ph_end + 15) & !15;
    let interp_bytes = interp_path.map(|s| s.as_bytes()).unwrap_or(&[]);
    let after_interp = if has_interp {
        interp_off.checked_add(interp_bytes.len() + 1)?
    } else {
        interp_off
    };
    if after_interp > 0x1000 {
        return None;
    }

    // 計算每個 PT_LOAD 在檔案內的偏移，保持 (p_offset % 4096) == (p_vaddr % 4096) 符合標準 ELF 規範
    let mut file_cursor: usize = 0x1000;
    let mut seg_offsets = [0usize; MAX_EXT_SEGMENTS];
    for (i, seg) in segments.iter().enumerate() {
        let page_aligned = (file_cursor + 0xFFF) & !0xFFF;
        let vaddr_rem = (seg.vaddr as usize) & 0xFFF;
        let off = page_aligned.checked_add(vaddr_rem)?;
        seg_offsets[i] = off;
        file_cursor = off.checked_add(seg.file_bytes.len())?;
    }
    let total_len = file_cursor.max(0x1010);
    if out.len() < total_len {
        return None;
    }
    out[..total_len].fill(0);

    out[0..4].copy_from_slice(b"\x7fELF");
    out[4] = 2; // ELFCLASS64
    out[5] = 1; // ELFDATA2LSB
    out[6] = 1; // EV_CURRENT
    out[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    out[18..20].copy_from_slice(&e_machine.to_le_bytes());
    out[20..24].copy_from_slice(&1u32.to_le_bytes());
    out[24..32].copy_from_slice(&entry_pc.to_le_bytes());
    out[32..40].copy_from_slice(&(phoff as u64).to_le_bytes());
    out[52..54].copy_from_slice(&64u16.to_le_bytes());
    out[54..56].copy_from_slice(&56u16.to_le_bytes());
    out[56..58].copy_from_slice(&(phnum as u16).to_le_bytes());

    let mut ph_cursor = phoff;
    for (i, seg) in segments.iter().enumerate() {
        let fsz = seg.file_bytes.len() as u64;
        let msz = seg.mem_size.max(fsz);
        if msz == 0 {
            return None;
        }
        let off = seg_offsets[i];
        out[ph_cursor..ph_cursor + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        out[ph_cursor + 4..ph_cursor + 8].copy_from_slice(&seg.p_flags.to_le_bytes());
        out[ph_cursor + 8..ph_cursor + 16].copy_from_slice(&(off as u64).to_le_bytes());
        out[ph_cursor + 16..ph_cursor + 24].copy_from_slice(&seg.vaddr.to_le_bytes());
        out[ph_cursor + 24..ph_cursor + 32].copy_from_slice(&seg.vaddr.to_le_bytes());
        out[ph_cursor + 32..ph_cursor + 40].copy_from_slice(&fsz.to_le_bytes());
        out[ph_cursor + 40..ph_cursor + 48].copy_from_slice(&msz.to_le_bytes());
        out[ph_cursor + 48..ph_cursor + 56].copy_from_slice(&4096u64.to_le_bytes());
        if !seg.file_bytes.is_empty() {
            out[off..off + seg.file_bytes.len()].copy_from_slice(seg.file_bytes);
        }
        ph_cursor += 56;
    }

    // PT_GNU_STACK (NX RW)
    out[ph_cursor..ph_cursor + 4].copy_from_slice(&0x6474_e551u32.to_le_bytes());
    out[ph_cursor + 4..ph_cursor + 8].copy_from_slice(&6u32.to_le_bytes());
    ph_cursor += 56;

    if has_interp {
        let interp_len_nul = interp_bytes.len() + 1;
        out[interp_off..interp_off + interp_bytes.len()].copy_from_slice(interp_bytes);
        out[interp_off + interp_bytes.len()] = 0;
        out[ph_cursor..ph_cursor + 4].copy_from_slice(&3u32.to_le_bytes()); // PT_INTERP
        out[ph_cursor + 4..ph_cursor + 8].copy_from_slice(&4u32.to_le_bytes());
        out[ph_cursor + 8..ph_cursor + 16].copy_from_slice(&(interp_off as u64).to_le_bytes());
        out[ph_cursor + 32..ph_cursor + 40].copy_from_slice(&(interp_len_nul as u64).to_le_bytes());
        out[ph_cursor + 40..ph_cursor + 48].copy_from_slice(&(interp_len_nul as u64).to_le_bytes());
    }

    Some(total_len)
}

pub fn write_minimal_elf64_image(
    out: &mut [u8],
    e_machine: u16,
    code_vaddr: u64,
    code_bytes: &[u8],
    interp_path: Option<&str>,
) -> Option<usize> {
    let phnum: u16 = if interp_path.is_some() { 3 } else { 2 };
    let phoff: usize = 64;
    let interp_off: usize = 0x200;
    let code_off: usize = 0x1000;
    let interp_bytes = interp_path.map(|s| s.as_bytes()).unwrap_or(&[]);
    if interp_bytes.len() + 1 > code_off - interp_off {
        return None;
    }
    let total_len = code_off.checked_add(code_bytes.len().max(16))?;
    if out.len() < total_len {
        return None;
    }
    out[..total_len].fill(0);

    let is_be = matches!(e_machine, 22 | 43); // EM_S390 / EM_SPARCV9 Big-Endian
    let w16 = |b: &mut [u8], off: usize, v: u16| {
        b[off..off + 2].copy_from_slice(&if is_be { v.to_be_bytes() } else { v.to_le_bytes() });
    };
    let w32 = |b: &mut [u8], off: usize, v: u32| {
        b[off..off + 4].copy_from_slice(&if is_be { v.to_be_bytes() } else { v.to_le_bytes() });
    };
    let w64 = |b: &mut [u8], off: usize, v: u64| {
        b[off..off + 8].copy_from_slice(&if is_be { v.to_be_bytes() } else { v.to_le_bytes() });
    };

    out[0..4].copy_from_slice(b"\x7fELF");
    out[4] = 2; // 64-bit
    out[5] = if is_be { 2 } else { 1 }; // ELFDATA2MSB / ELFDATA2LSB
    out[6] = 1; // version
    w16(out, 16, 2); // ET_EXEC
    w16(out, 18, e_machine);
    w32(out, 20, 1);
    w64(out, 24, code_vaddr);
    w64(out, 32, phoff as u64);
    w16(out, 52, 64);
    w16(out, 54, 56);
    w16(out, 56, phnum);

    let p0 = phoff;
    w32(out, p0, 1); // PT_LOAD
    w32(out, p0 + 4, 5); // PF_R | PF_X
    w64(out, p0 + 8, code_off as u64);
    w64(out, p0 + 16, code_vaddr);
    w64(out, p0 + 24, code_vaddr);
    w64(out, p0 + 32, code_bytes.len() as u64);
    w64(out, p0 + 40, code_bytes.len().max(4096) as u64);
    w64(out, p0 + 48, 4096);

    let p1 = phoff + 56;
    w32(out, p1, 0x6474_e551); // PT_GNU_STACK
    w32(out, p1 + 4, 6); // PF_R | PF_W

    if !interp_bytes.is_empty() {
        let interp_len_nul = interp_bytes.len() + 1;
        out[interp_off..interp_off + interp_bytes.len()].copy_from_slice(interp_bytes);
        out[interp_off + interp_bytes.len()] = 0;
        let p2 = phoff + 112;
        w32(out, p2, 3); // PT_INTERP
        w32(out, p2 + 4, 4); // PF_R
        w64(out, p2 + 8, interp_off as u64);
        w64(out, p2 + 32, interp_len_nul as u64);
        w64(out, p2 + 40, interp_len_nul as u64);
    }

    out[code_off..code_off + code_bytes.len()].copy_from_slice(code_bytes);
    Some(total_len)
}

pub fn write_minimal_elf32_image(
    out: &mut [u8],
    e_machine: u16,
    code_vaddr: u32,
    code_bytes: &[u8],
    interp_path: Option<&str>,
) -> Option<usize> {
    let phnum: u16 = if interp_path.is_some() { 2 } else { 1 };
    let phoff: usize = 52;
    let interp_off: usize = 0x100;
    let code_off: usize = 0x1000;
    let total_len = code_off.checked_add(code_bytes.len().max(16))?;
    if out.len() < total_len {
        return None;
    }
    out[..total_len].fill(0);

    out[0..4].copy_from_slice(b"\x7fELF");
    out[4] = 1; // 32-bit
    out[5] = 1; // LE
    out[6] = 1;
    out[16..18].copy_from_slice(&2u16.to_le_bytes());
    out[18..20].copy_from_slice(&e_machine.to_le_bytes());
    out[20..24].copy_from_slice(&1u32.to_le_bytes());
    out[24..28].copy_from_slice(&code_vaddr.to_le_bytes());
    out[28..32].copy_from_slice(&(phoff as u32).to_le_bytes());
    out[40..42].copy_from_slice(&52u16.to_le_bytes());
    out[42..44].copy_from_slice(&32u16.to_le_bytes());
    out[44..46].copy_from_slice(&phnum.to_le_bytes());

    let p0 = phoff;
    out[p0..p0 + 4].copy_from_slice(&1u32.to_le_bytes());
    out[p0 + 4..p0 + 8].copy_from_slice(&(code_off as u32).to_le_bytes());
    out[p0 + 8..p0 + 12].copy_from_slice(&code_vaddr.to_le_bytes());
    out[p0 + 12..p0 + 16].copy_from_slice(&code_vaddr.to_le_bytes());
    out[p0 + 16..p0 + 20].copy_from_slice(&(code_bytes.len() as u32).to_le_bytes());
    out[p0 + 20..p0 + 24].copy_from_slice(&(code_bytes.len().max(4096) as u32).to_le_bytes());
    out[p0 + 24..p0 + 28].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X

    if let Some(ip) = interp_path {
        let ib = ip.as_bytes();
        if ib.len() + 1 > code_off - interp_off {
            return None;
        }
        out[interp_off..interp_off + ib.len()].copy_from_slice(ib);
        out[interp_off + ib.len()] = 0;
        let p1 = phoff + 32;
        out[p1..p1 + 4].copy_from_slice(&3u32.to_le_bytes());
        out[p1 + 4..p1 + 8].copy_from_slice(&(interp_off as u32).to_le_bytes());
        out[p1 + 16..p1 + 20].copy_from_slice(&((ib.len() + 1) as u32).to_le_bytes());
        out[p1 + 20..p1 + 24].copy_from_slice(&((ib.len() + 1) as u32).to_le_bytes());
        out[p1 + 24..p1 + 28].copy_from_slice(&4u32.to_le_bytes());
    }

    out[code_off..code_off + code_bytes.len()].copy_from_slice(code_bytes);
    Some(total_len)
}

pub fn write_minimal_pe32_image(
    out: &mut [u8],
    image_base: u32,
    code_rva: u32,
    code_bytes: &[u8],
) -> Option<usize> {
    let pe_off: usize = 0x80;
    let opt_hdr_size: usize = 96;
    let sec_off = pe_off + 24 + opt_hdr_size;
    let raw_off: usize = 0x200;
    let total_len = raw_off.checked_add(code_bytes.len().max(64))?;
    if out.len() < total_len {
        return None;
    }
    out[..total_len].fill(0);

    out[0..2].copy_from_slice(b"MZ");
    out[0x3C..0x40].copy_from_slice(&(pe_off as u32).to_le_bytes());

    out[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
    out[pe_off + 4..pe_off + 6].copy_from_slice(&0x014Cu16.to_le_bytes()); // i386
    out[pe_off + 6..pe_off + 8].copy_from_slice(&1u16.to_le_bytes()); // 1 section
    out[pe_off + 20..pe_off + 22].copy_from_slice(&(opt_hdr_size as u16).to_le_bytes());

    let opt = pe_off + 24;
    out[opt..opt + 2].copy_from_slice(&0x010Bu16.to_le_bytes()); // PE32 magic
    out[opt + 16..opt + 20].copy_from_slice(&code_rva.to_le_bytes());
    out[opt + 28..opt + 32].copy_from_slice(&image_base.to_le_bytes());

    out[sec_off..sec_off + 5].copy_from_slice(b".text");
    out[sec_off + 8..sec_off + 12].copy_from_slice(&(code_bytes.len().max(4096) as u32).to_le_bytes());
    out[sec_off + 12..sec_off + 16].copy_from_slice(&code_rva.to_le_bytes());
    out[sec_off + 16..sec_off + 20].copy_from_slice(&(code_bytes.len() as u32).to_le_bytes());
    out[sec_off + 20..sec_off + 24].copy_from_slice(&(raw_off as u32).to_le_bytes());
    out[sec_off + 36..sec_off + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes()); // RX

    out[raw_off..raw_off + code_bytes.len()].copy_from_slice(code_bytes);
    Some(total_len)
}

pub fn write_minimal_win16_ne_image(
    out: &mut [u8],
    code_bytes: &[u8],
    data_bytes: &[u8],
) -> Option<usize> {
    let ne_off: usize = 0x80;
    let seg_tab_rel: usize = 64;
    let align_shift: u16 = 4; // 16-byte sectors
    let code_sec: u16 = 0x10; // offset 0x100
    let data_sec: u16 = 0x20; // offset 0x200
    if code_bytes.len() > 0x100 {
        return None;
    }
    let total_len = 0x200usize.checked_add(data_bytes.len().max(64))?;
    if out.len() < total_len {
        return None;
    }
    out[..total_len].fill(0);

    out[0..2].copy_from_slice(b"MZ");
    out[0x3C..0x40].copy_from_slice(&(ne_off as u32).to_le_bytes());

    out[ne_off..ne_off + 2].copy_from_slice(b"NE");
    out[ne_off + 0x0E..ne_off + 0x10].copy_from_slice(&2u16.to_le_bytes()); // autodata = seg 2
    out[ne_off + 0x14..ne_off + 0x16].copy_from_slice(&0x0000u16.to_le_bytes()); // IP = 0
    out[ne_off + 0x16..ne_off + 0x18].copy_from_slice(&1u16.to_le_bytes()); // CS = seg 1
    out[ne_off + 0x18..ne_off + 0x1A].copy_from_slice(&0x1000u16.to_le_bytes()); // SP = 0x1000
    out[ne_off + 0x1A..ne_off + 0x1C].copy_from_slice(&2u16.to_le_bytes()); // SS = seg 2
    out[ne_off + 0x1C..ne_off + 0x1E].copy_from_slice(&2u16.to_le_bytes()); // 2 segments
    out[ne_off + 0x22..ne_off + 0x24].copy_from_slice(&(seg_tab_rel as u16).to_le_bytes());
    out[ne_off + 0x32..ne_off + 0x34].copy_from_slice(&align_shift.to_le_bytes());
    out[ne_off + 0x36] = 0x02; // Target OS = Windows

    let s1 = ne_off + seg_tab_rel;
    out[s1..s1 + 2].copy_from_slice(&code_sec.to_le_bytes());
    out[s1 + 2..s1 + 4].copy_from_slice(&(code_bytes.len() as u16).to_le_bytes());
    out[s1 + 4..s1 + 6].copy_from_slice(&0x0000u16.to_le_bytes()); // CODE
    out[s1 + 6..s1 + 8].copy_from_slice(&0x1000u16.to_le_bytes());

    let s2 = s1 + 8;
    out[s2..s2 + 2].copy_from_slice(&data_sec.to_le_bytes());
    out[s2 + 2..s2 + 4].copy_from_slice(&(data_bytes.len() as u16).to_le_bytes());
    out[s2 + 4..s2 + 6].copy_from_slice(&0x0001u16.to_le_bytes()); // DATA
    out[s2 + 6..s2 + 8].copy_from_slice(&0x2000u16.to_le_bytes());

    out[0x100..0x100 + code_bytes.len()].copy_from_slice(code_bytes);
    out[0x200..0x200 + data_bytes.len()].copy_from_slice(data_bytes);
    Some(total_len)
}

pub fn write_minimal_dos_mz_image(out: &mut [u8], code_bytes: &[u8]) -> Option<usize> {
    let hdr_paras: u16 = 2; // 32 bytes
    let hdr_bytes = (hdr_paras as usize) * 16;
    let total = hdr_bytes.checked_add(code_bytes.len().max(16))?;
    if out.len() < total {
        return None;
    }
    out[..total].fill(0);

    let pages = ((total + 511) / 512) as u16;
    let rem = (total % 512) as u16;

    out[0..2].copy_from_slice(b"MZ");
    out[0x02..0x04].copy_from_slice(&rem.to_le_bytes());
    out[0x04..0x06].copy_from_slice(&pages.to_le_bytes());
    out[0x08..0x0A].copy_from_slice(&hdr_paras.to_le_bytes());
    out[0x0A..0x0C].copy_from_slice(&0x0100u16.to_le_bytes()); // minalloc 4KB
    out[0x0E..0x10].copy_from_slice(&0x0000u16.to_le_bytes()); // SS
    out[0x10..0x12].copy_from_slice(&0x0FFEu16.to_le_bytes()); // SP
    out[0x14..0x16].copy_from_slice(&0x0000u16.to_le_bytes()); // IP
    out[0x16..0x18].copy_from_slice(&0x0000u16.to_le_bytes()); // CS

    out[hdr_bytes..hdr_bytes + code_bytes.len()].copy_from_slice(code_bytes);
    Some(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_step15c1_five_linux_distros_elf64_and_elf32_interp_profiles() {
        let reg = BinaryFormatRegistry::with_defaults();
        assert_eq!(reg.probe_count(), 6);
        let mut buf = [0u8; 4608];

        let cases = [
            (LinuxDistroFlavor::Debian, "/lib64/ld-linux-x86-64.so.2", "/sysroots/debian", false),
            (LinuxDistroFlavor::Ubuntu, "/lib64/ld-linux-x86-64.so.2", "/sysroots/ubuntu", false),
            (LinuxDistroFlavor::Fedora, "/lib64/ld-linux-x86-64.so.2", "/sysroots/fedora", false),
            (LinuxDistroFlavor::Arch, "/lib64/ld-linux-x86-64.so.2", "/sysroots/arch", false),
            (LinuxDistroFlavor::Gentoo, "/lib/ld-musl-x86_64.so.1", "/sysroots/gentoo", true),
        ];
        for (distro, interp, expected_sysroot, expect_musl) in cases {
            let n = write_minimal_elf64_image(&mut buf, 62, 0x0040_1000, &[0x90, 0xC3], Some(interp)).unwrap();
            let plan = reg.parse_auto(&buf[..n], 1, distro).unwrap();
            assert_eq!(plan.format, BinaryFormatKind::Elf64);
            assert_eq!(plan.exec_mode, GuestExecutionMode::Native64);
            assert!(!plan.requires_jit);
            let ov = plan.linux_overlay.unwrap();
            assert_eq!(ov.distro, distro);
            assert_eq!(ov.sysroot_mount(), expected_sysroot);
            assert_eq!(ov.interp_str(), interp);
            assert_eq!(ov.is_musl, expect_musl);
        }

        // 驗證 32-bit ELF32（Debian i386）在 x86_64 走 Compat32、在 AArch64 自動轉 TranslatedJit
        let n32 = write_minimal_elf32_image(&mut buf, 3, 0x0804_8000, &[0x90, 0xC3], Some("/lib/ld-linux.so.2")).unwrap();
        let p_x64 = reg.parse_auto(&buf[..n32], 1, LinuxDistroFlavor::Debian).unwrap();
        assert_eq!(p_x64.format, BinaryFormatKind::Elf32);
        assert_eq!(p_x64.exec_mode, GuestExecutionMode::Compat32);
        assert!(!p_x64.requires_jit);
        assert!(p_x64.linux_overlay.unwrap().ld_search_paths().contains(&"/lib/i386-linux-gnu"));

        let p_arm = reg.parse_auto(&buf[..n32], 2, LinuxDistroFlavor::Ubuntu).unwrap();
        assert_eq!(p_arm.exec_mode, GuestExecutionMode::TranslatedJit);
        assert!(p_arm.requires_jit);
    }

    #[test]
    fn verify_step15c1_win32_pe32_low2gb_win16_ne_and_dos16_mz_compatibility() {
        let reg = BinaryFormatRegistry::with_defaults();
        let mut buf = [0u8; 1024];

        // 1. Win32 PE32：正常低 2GB 區間通過（x86_64=Compat32, RISC-V=TranslatedJit）
        let n_ok = write_minimal_pe32_image(&mut buf, 0x0040_0000, 0x1000, &[0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3]).unwrap();
        let p_w32 = reg.parse_auto(&buf[..n_ok], 1, LinuxDistroFlavor::Generic).unwrap();
        assert_eq!(p_w32.format, BinaryFormatKind::Pe32);
        assert_eq!(p_w32.exec_mode, GuestExecutionMode::Compat32);
        assert_eq!(p_w32.vmar_policy.addr_ceiling, WIN32_LOW_2GB_LIMIT);
        assert!(!p_w32.vmar_policy.allow_zero_page);

        let p_w32_rv = reg.parse_auto(&buf[..n_ok], 3, LinuxDistroFlavor::Generic).unwrap();
        assert_eq!(p_w32_rv.exec_mode, GuestExecutionMode::TranslatedJit);
        assert!(p_w32_rv.requires_jit);

        // 2. Win32 PE32：刻意越過 2GB 上限 (0x8000_0000) 必須被嚴格拒絕
        let n_bad = write_minimal_pe32_image(&mut buf, 0x8000_0000, 0x1000, &[0x90, 0xC3]).unwrap();
        assert_eq!(
            reg.parse_auto(&buf[..n_bad], 1, LinuxDistroFlavor::Generic),
            Err(BinFmtError::Win32AddressCeilingExceeded)
        );

        // 3. Win16 NE (Windows 3.x 16-bit)：啟用 Segmented16 + LDT + ZeroPage
        let n_ne = write_minimal_win16_ne_image(&mut buf, &[0xB8, 0x00, 0x4C, 0xCD, 0x21], b"WIN16DATA").unwrap();
        let p_ne = reg.parse_auto(&buf[..n_ne], 1, LinuxDistroFlavor::Generic).unwrap();
        assert_eq!(p_ne.format, BinaryFormatKind::Win16Ne);
        assert_eq!(p_ne.exec_mode, GuestExecutionMode::Segmented16);
        assert!(p_ne.vmar_policy.allow_zero_page);
        assert!(p_ne.vmar_policy.requires_ldt_segments);
        assert_eq!(p_ne.win16_seg_count, 2);
        assert_eq!(p_ne.win16_auto_data_seg, 2);
        assert_eq!(p_ne.segment_count, 2);

        // 4. DOS 16-bit MZ：啟用 RealMode16Jit + ZeroPage + A20 迴繞別名
        let n_dos = write_minimal_dos_mz_image(&mut buf, &[0xB4, 0x4C, 0xCD, 0x21]).unwrap();
        let p_dos = reg.parse_auto(&buf[..n_dos], 1, LinuxDistroFlavor::Generic).unwrap();
        assert_eq!(p_dos.format, BinaryFormatKind::DosMzCom);
        assert_eq!(p_dos.exec_mode, GuestExecutionMode::RealMode16Jit);
        assert!(p_dos.vmar_policy.allow_zero_page);
        assert!(p_dos.vmar_policy.enable_a20_wrap_aliasing);
        assert!(p_dos.requires_jit);
        let dl = p_dos.dos_layout.unwrap();
        assert_eq!(dl.init_cs, 0);
        assert_eq!(dl.init_sp, 0x0FFE);
    }

    #[test]
    fn verify_step15c1_extensible_plugin_format_probe_registration() {
        struct FutureWasmPluginProbe;
        static WASM_PLUGIN: FutureWasmPluginProbe = FutureWasmPluginProbe;

        impl BinaryFormatProbe for FutureWasmPluginProbe {
            fn probe_name(&self) -> &'static str {
                "plugin-future-wasm-v1"
            }
            fn format_kind(&self) -> BinaryFormatKind {
                BinaryFormatKind::Custom(0x5741)
            }
            fn matches(&self, bytes: &[u8]) -> bool {
                bytes.len() >= 8 && &bytes[0..4] == b"\x00asm"
            }
            fn parse(
                &self,
                bytes: &[u8],
                _host_arch_id: u8,
                _distro_hint: LinuxDistroFlavor,
            ) -> Result<ExtBinaryImagePlan, BinFmtError> {
                let mut plan = ExtBinaryImagePlan::empty(
                    self.format_kind(),
                    VmarAddressPolicy::modern_64bit(),
                );
                plan.guest_arch = BinaryExecArch::Wasm32;
                plan.exec_mode = GuestExecutionMode::TranslatedJit;
                plan.requires_jit = true;
                plan.plugin_tag = 0x5741;
                plan.image_base = 0x0010_0000;
                plan.entry_pc = 0x0010_0000;
                plan.push_segment(ParsedBinarySegment {
                    active: true,
                    vaddr: 0x0010_0000,
                    mem_size: PAGE_4K,
                    file_offset: 0,
                    file_size: bytes.len(),
                    perms: MapPerms::USER.union(MapPerms::READ).union(MapPerms::EXEC),
                    seg_flags: 0,
                })?;
                Ok(plan)
            }
        }

        let mut reg = BinaryFormatRegistry::with_defaults();
        let wasm_bytes = b"\x00asm\x01\x00\x00\x00";
        assert_eq!(reg.detect_format(wasm_bytes), None);

        assert!(reg.register_probe(&WASM_PLUGIN));
        assert_eq!(reg.detect_format(wasm_bytes), Some(BinaryFormatKind::Custom(0x5741)));
        let plan = reg.parse_auto(wasm_bytes, 2, LinuxDistroFlavor::Generic).unwrap();
        assert_eq!(plan.plugin_tag, 0x5741);
        assert_eq!(plan.exec_mode, GuestExecutionMode::TranslatedJit);
        assert!(plan.requires_jit);
    }

    #[test]
    fn verify_step17a3_big_endian_elf64_s390x_ppc64_sparc64_and_elf32_ppc32_sparc32_parsing() {
        use abi::endian::DataEndian;

        fn build_be_elf64(e_machine: u16, ei_data: u8, entry: u64) -> [u8; 256] {
            let mut b = [0u8; 256];
            b[0..4].copy_from_slice(b"\x7fELF");
            b[4] = 2; // ELFCLASS64
            b[5] = ei_data;
            b[6] = 1;
            let end = DataEndian::from_elf_ei_data(ei_data).unwrap();
            end.write_u16(&mut b, 16, 2); // ET_EXEC
            end.write_u16(&mut b, 18, e_machine);
            end.write_u32(&mut b, 20, 1);
            end.write_u64(&mut b, 24, entry);
            end.write_u64(&mut b, 32, 64); // e_phoff
            end.write_u16(&mut b, 52, 64);
            end.write_u16(&mut b, 54, 56); // e_phentsize
            end.write_u16(&mut b, 56, 2);  // e_phnum = 2 (RX + RW)

            // Phdr 0: PT_LOAD RX @ 0x40_0000
            end.write_u32(&mut b, 64, 1);
            end.write_u32(&mut b, 68, 0x5); // PF_R | PF_X
            end.write_u64(&mut b, 72, 192);
            end.write_u64(&mut b, 80, 0x0040_0000);
            end.write_u64(&mut b, 96, 32);
            end.write_u64(&mut b, 104, 4096);

            // Phdr 1: PT_GNU_STACK NX (RW, no X)
            end.write_u32(&mut b, 120, 0x6474_e551);
            end.write_u32(&mut b, 124, 0x6);
            b
        }

        fn build_be_elf32(e_machine: u16, ei_data: u8, entry: u32) -> [u8; 192] {
            let mut b = [0u8; 192];
            b[0..4].copy_from_slice(b"\x7fELF");
            b[4] = 1; // ELFCLASS32
            b[5] = ei_data;
            b[6] = 1;
            let end = DataEndian::from_elf_ei_data(ei_data).unwrap();
            end.write_u16(&mut b, 16, 2);
            end.write_u16(&mut b, 18, e_machine);
            end.write_u32(&mut b, 20, 1);
            end.write_u32(&mut b, 24, entry);
            end.write_u32(&mut b, 28, 52); // e_phoff
            end.write_u16(&mut b, 40, 52);
            end.write_u16(&mut b, 42, 32); // e_phentsize
            end.write_u16(&mut b, 44, 1);  // e_phnum

            // Phdr 0: PT_LOAD RX @ 0x0040_0000
            end.write_u32(&mut b, 52, 1);
            end.write_u32(&mut b, 56, 128);
            end.write_u32(&mut b, 60, 0x0040_0000);
            end.write_u32(&mut b, 68, 16);
            end.write_u32(&mut b, 72, 4096);
            end.write_u32(&mut b, 76, 0x5);
            b
        }

        let reg = BinaryFormatRegistry::with_defaults();

        // 1. IBM Z (s390x, e_machine=22, host_arch_id=10) Big-Endian 原生執行藍圖
        let s390_img = build_be_elf64(22, 2, 0x0040_0100);
        let s390_plan = reg.parse_auto(&s390_img, 10, LinuxDistroFlavor::Debian).expect("s390x BE ELF64");
        assert_eq!(s390_plan.guest_arch, BinaryExecArch::S390x);
        assert_eq!(s390_plan.image_endian, DataEndian::Big);
        assert_eq!(s390_plan.entry_pc, 0x0040_0100);
        assert!(!s390_plan.requires_jit, "s390x ELF64 on s390x host (id=10) must be Native64");

        // 2. PowerPC64 (21) 與 SPARC64 (43) Big-Endian ELF64
        let ppc64_plan = reg.parse_auto(&build_be_elf64(21, 2, 0x0040_0200), 12, LinuxDistroFlavor::Fedora).expect("ppc64 BE");
        assert_eq!(ppc64_plan.guest_arch, BinaryExecArch::Ppc64);
        assert_eq!(ppc64_plan.image_endian, DataEndian::Big);
        assert!(!ppc64_plan.requires_jit);

        let sparc64_plan = reg.parse_auto(&build_be_elf64(43, 2, 0x0040_0300), 14, LinuxDistroFlavor::Generic).expect("sparc64 BE");
        assert_eq!(sparc64_plan.guest_arch, BinaryExecArch::Sparc64);
        assert!(!sparc64_plan.requires_jit);

        // 3. PowerPC32 (20) 與 SPARC32 (2) Big-Endian ELF32
        let ppc32_plan = reg.parse_auto(&build_be_elf32(20, 2, 0x0040_0080), 11, LinuxDistroFlavor::Debian).expect("ppc32 BE");
        assert_eq!(ppc32_plan.guest_arch, BinaryExecArch::Ppc32);
        assert_eq!(ppc32_plan.image_endian, DataEndian::Big);
        assert!(!ppc32_plan.requires_jit);

        let sparc32_plan = reg.parse_auto(&build_be_elf32(2, 2, 0x0040_0040), 13, LinuxDistroFlavor::Generic).expect("sparc32 BE");
        assert_eq!(sparc32_plan.guest_arch, BinaryExecArch::Sparc32);
        assert!(!sparc32_plan.requires_jit);

        // 4. 端序與架構矛盾防呆：Little-Endian s390x 或 Big-Endian x86_64 必須被拒絕
        assert_eq!(
            reg.parse_auto(&build_be_elf64(22, 1, 0x0040_0000), 10, LinuxDistroFlavor::Generic),
            Err(BinFmtError::MalformedHeader)
        );
        assert_eq!(
            reg.parse_auto(&build_be_elf64(62, 2, 0x0040_0000), 1, LinuxDistroFlavor::Generic),
            Err(BinFmtError::MalformedHeader)
        );
    }

    #[test]
    fn verify_step17x1_hexagon_elf32_le_parsing_and_endian_guard() {
        use abi::endian::DataEndian;
        let reg = BinaryFormatRegistry::with_defaults();

        let build_elf32 = |e_machine: u16, ei_data: u8, entry: u32| -> [u8; 96] {
            let mut buf = [0u8; 96];
            buf[0..4].copy_from_slice(b"\x7fELF");
            buf[4] = 1; // ELF32
            buf[5] = ei_data;
            buf[6] = 1;
            let w16 = |b: &mut [u8], off: usize, v: u16| {
                let bytes = if ei_data == 2 { v.to_be_bytes() } else { v.to_le_bytes() };
                b[off..off + 2].copy_from_slice(&bytes);
            };
            let w32 = |b: &mut [u8], off: usize, v: u32| {
                let bytes = if ei_data == 2 { v.to_be_bytes() } else { v.to_le_bytes() };
                b[off..off + 4].copy_from_slice(&bytes);
            };
            w16(&mut buf, 16, 2); // ET_EXEC
            w16(&mut buf, 18, e_machine);
            w32(&mut buf, 20, 1);
            w32(&mut buf, 24, entry);
            w32(&mut buf, 28, 52); // e_phoff
            w16(&mut buf, 40, 52); // e_ehsize
            w16(&mut buf, 42, 32); // e_phentsize
            w16(&mut buf, 44, 1);  // e_phnum
            // PT_LOAD (RX)
            w32(&mut buf, 52, 1);
            w32(&mut buf, 56, 0);
            w32(&mut buf, 60, entry & !0xFFF);
            w32(&mut buf, 64, entry & !0xFFF);
            w32(&mut buf, 68, 96);
            w32(&mut buf, 72, 4096);
            w32(&mut buf, 76, 5); // PF_R | PF_X
            w32(&mut buf, 80, 4096);
            buf
        };

        // 1. Qualcomm Hexagon (EM_HEXAGON=164, ELF32 LE) on Hexagon host (id=15) -> native
        let hex_le = build_elf32(164, 1, 0x0040_6000);
        let native_plan = reg
            .parse_auto(&hex_le, 15, LinuxDistroFlavor::Generic)
            .expect("hexagon ELF32 LE native");
        assert_eq!(native_plan.guest_arch, BinaryExecArch::Hexagon);
        assert_eq!(native_plan.guest_arch.to_target_arch(), abi::ipc_proto::TargetCpuArch::Hexagon);
        assert_eq!(native_plan.image_endian, DataEndian::Little);
        assert_eq!(native_plan.entry_pc, 0x0040_6000);
        assert!(!native_plan.requires_jit, "Hexagon ELF32 on Hexagon host must not require JIT");

        // 2. Hexagon ELF32 on x86_64 host (id=1) -> cross-arch JIT
        let x86_plan = reg
            .parse_auto(&hex_le, 1, LinuxDistroFlavor::Generic)
            .expect("hexagon ELF32 on x86_64");
        assert!(x86_plan.requires_jit);

        // 3. Reject Big-Endian Hexagon ELF32
        let hex_be = build_elf32(164, 2, 0x0040_6000);
        assert_eq!(
            reg.parse_auto(&hex_be, 15, LinuxDistroFlavor::Generic),
            Err(BinFmtError::MalformedHeader)
        );
    }
}
