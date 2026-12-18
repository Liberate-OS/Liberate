// kernel/core/src/iommu.rs
// 100% 零 unsafe：繼承自 kernel/core 頂層 #![forbid(unsafe_code)]

use crate::cspace::{transfer_cap, CSpace, CapError, CapHandle, CapObject, CapRights};
use crate::syscall::{BOOT_TEST_MUTEX, KERNEL_RUNTIME};
use crate::vmm::PAGE_4K;
use kernel_hal::sync::SpinLock;
use kernel_hal::{ArchHal, BootHandOff, HalError, PhysAddr, PhysRegionKind};

pub const MAX_IOMMU_UNITS: usize = 8;
pub const MAX_PROTECTED_DMA_REGIONS: usize = 16;
pub const MAX_DMA_DOMAINS: usize = 8;
pub const MAX_DMA_MAPPINGS: usize = 64;

const MAX_ACPI_TABLE_LEN: usize = 65_536;
const MAX_ACPI_SDT_ENTRIES: usize = 64;
const MAX_FDT_TOTAL_SIZE: usize = 2 * 1024 * 1024;
const MAX_FDT_DEPTH: usize = 16;
const MAX_FDT_TOKENS: usize = 8_192;

const FDT_MAGIC: u32 = 0xD00D_FEED;
const FDT_BEGIN_NODE: u32 = 1;
const FDT_END_NODE: u32 = 2;
const FDT_PROP: u32 = 3;
const FDT_NOP: u32 = 4;
const FDT_END: u32 = 9;

pub static IOMMU_GATE: SpinLock<IommuDmaGate> = SpinLock::new(IommuDmaGate::new());

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IommuError {
    Hal(HalError),
    Cap(CapError),
    MalformedAcpiRsdp,
    AcpiChecksumFailed,
    MalformedAcpiTable,
    MalformedFdtHeader,
    MalformedFdtStructure,
    TooManyUnits,
    TooManyProtectedRegions,
    TooManyDomains,
    TooManyMappings,
    DomainNotFound,
    DeviceAlreadyAttached,
    UnauthorizedCapability,
    UnalignedAddress,
    ZeroIovaForbidden,
    AddressOverflow,
    ProtectedMemoryViolation,
    IovaOverlap,
    DefaultDenyBlocked,
}

impl From<HalError> for IommuError {
    fn from(e: HalError) -> Self {
        Self::Hal(e)
    }
}

impl From<CapError> for IommuError {
    fn from(e: CapError) -> Self {
        Self::Cap(e)
    }
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IommuKind {
    IntelVtd = 1,
    AmdVi = 2,
    ArmSmmuV2 = 3,
    ArmSmmuV3 = 4,
    RiscvIommu = 5,
    RiscvIopmp = 6,
    VirtioIommu = 7,
}

impl IommuKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::IntelVtd => "INTEL-VTD",
            Self::AmdVi => "AMD-VI",
            Self::ArmSmmuV2 => "ARM-SMMUV2",
            Self::ArmSmmuV3 => "ARM-SMMUV3",
            Self::RiscvIommu => "RISCV-IOMMU",
            Self::RiscvIopmp => "RISCV-IOPMP",
            Self::VirtioIommu => "VIRTIO-IOMMU",
        }
    }
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IommuDiscoverySource {
    AcpiDmar = 1,
    AcpiIvrs = 2,
    AcpiIort = 3,
    DeviceTree = 4,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct IommuUnit {
    pub active: bool,
    pub kind: IommuKind,
    pub source: IommuDiscoverySource,
    pub mmio_base: PhysAddr,
    pub mmio_size: u64,
    pub segment_or_id: u16,
    pub host_addr_width: u8,
    pub include_all_devices: bool,
}

impl IommuUnit {
    pub const fn empty() -> Self {
        Self {
            active: false,
            kind: IommuKind::IntelVtd,
            source: IommuDiscoverySource::AcpiDmar,
            mmio_base: 0,
            mmio_size: 0,
            segment_or_id: 0,
            host_addr_width: 48,
            include_all_devices: false,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct IommuDiscoveryReport {
    pub acpi_rsdp_valid: bool,
    pub fdt_valid: bool,
    pub units_found: usize,
    pub primary_kind: Option<IommuKind>,
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DmaPolicyMode {
    /// 預設拒絕 DMA（已偵測硬體 IOMMU，所有裝置未顯式授權前禁止 DMA）
    DefaultDenyEnforced = 1,
    /// 預設拒絕 DMA（無硬體 IOMMU 降級防護：閘門維持軟硬體隔離與黑名單攔截）
    DefaultDenyNoHardware = 2,
    /// 緊急鎖定（例如 MDM 遙距鎖定或安全隔離，全面阻斷所有既有與新增 DMA）
    LockdownAllBlocked = 3,
}

impl DmaPolicyMode {
    pub const fn label(self) -> &'static str {
        match self {
            Self::DefaultDenyEnforced => "DENY-HW",
            Self::DefaultDenyNoHardware => "DENY-NOHW",
            Self::LockdownAllBlocked => "LOCKDOWN",
        }
    }
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ProtectedRegionKind {
    KernelImage = 1,
    PageTables = 2,
    SecretLockedVmo = 3,
    Framebuffer = 4,
    MdmState = 5,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ProtectedMemoryRegion {
    pub active: bool,
    pub base: PhysAddr,
    pub len: u64,
    pub kind: ProtectedRegionKind,
}

impl ProtectedMemoryRegion {
    pub const fn empty() -> Self {
        Self {
            active: false,
            base: 0,
            len: 0,
            kind: ProtectedRegionKind::KernelImage,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DmaPerms(u8);

impl DmaPerms {
    pub const NONE: Self = Self(0);
    pub const READ: Self = Self(1 << 0);
    pub const WRITE: Self = Self(1 << 1);
    pub const READ_WRITE: Self = Self((1 << 0) | (1 << 1));

    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DmaDomain {
    pub active: bool,
    pub domain_id: u16,
    pub epoch: u32,
    pub device_id: u32,
    pub attached_unit_idx: u8,
}

impl DmaDomain {
    pub const fn empty() -> Self {
        Self {
            active: false,
            domain_id: 0,
            epoch: 0,
            device_id: 0,
            attached_unit_idx: 0,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DmaMapping {
    pub active: bool,
    pub domain_id: u16,
    pub iova: u64,
    pub phys_base: PhysAddr,
    pub len: u64,
    pub perms: DmaPerms,
}

impl DmaMapping {
    pub const fn empty() -> Self {
        Self {
            active: false,
            domain_id: 0,
            iova: 0,
            phys_base: 0,
            len: 0,
            perms: DmaPerms::NONE,
        }
    }
}

// ============================================================================
// 1. 純安全跨頁實體記憶體串流讀取與位元組解碼輔助函式（零 unsafe）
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
fn rd_u32_be(buf: &[u8], off: usize) -> Option<u32> {
    let s = buf.get(off..off.checked_add(4)?)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn rd_u64_be(buf: &[u8], off: usize) -> Option<u64> {
    let s = buf.get(off..off.checked_add(8)?)?;
    Some(u64::from_be_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

#[inline]
fn ranges_overlap(a_start: u64, a_len: u64, b_start: u64, b_len: u64) -> Option<bool> {
    let a_end = a_start.checked_add(a_len)?;
    let b_end = b_start.checked_add(b_len)?;
    Some(a_start < b_end && b_start < a_end)
}

/// 透過 HAL 逐 4KB 頁安全讀取任意實體記憶體區間（自動處理跨頁邊界，零 unsafe）
fn read_phys_bytes<H: ArchHal>(mut phys_addr: PhysAddr, mut dst: &mut [u8]) -> Result<(), IommuError> {
    while !dst.is_empty() {
        let page_base = phys_addr & !(PAGE_4K - 1);
        let in_page = (phys_addr - page_base) as usize;
        let take = ((PAGE_4K as usize) - in_page).min(dst.len());
        H::with_phys_frame_mut(page_base, 12, |frame| {
            dst[..take].copy_from_slice(&frame[in_page..in_page + take]);
        })?;
        phys_addr = phys_addr
            .checked_add(take as u64)
            .ok_or(IommuError::AddressOverflow)?;
        dst = &mut dst[take..];
    }
    Ok(())
}

/// 以 128-Byte 串流視窗計算 ACPI 表總和校驗（Sum mod 256 == 0）
fn verify_acpi_checksum<H: ArchHal>(phys_addr: PhysAddr, len: usize) -> Result<bool, IommuError> {
    if len == 0 || len > MAX_ACPI_TABLE_LEN {
        return Ok(false);
    }
    let mut chunk = [0u8; 128];
    let mut done = 0usize;
    let mut sum = 0u8;
    while done < len {
        let take = chunk.len().min(len - done);
        let cur_pa = phys_addr
            .checked_add(done as u64)
            .ok_or(IommuError::AddressOverflow)?;
        read_phys_bytes::<H>(cur_pa, &mut chunk[..take])?;
        for &b in &chunk[..take] {
            sum = sum.wrapping_add(b);
        }
        done += take;
    }
    Ok(sum == 0)
}

fn push_discovered_unit(
    out: &mut [IommuUnit; MAX_IOMMU_UNITS],
    count: &mut usize,
    unit: IommuUnit,
) -> Result<(), IommuError> {
    if unit.mmio_base == 0 || (unit.mmio_base & (PAGE_4K - 1)) != 0 {
        return Err(IommuError::UnalignedAddress);
    }
    // 忽略重複回報相同 MMIO 基底之單元
    for existing in &out[..*count] {
        if existing.active && existing.mmio_base == unit.mmio_base {
            return Ok(());
        }
    }
    if *count >= MAX_IOMMU_UNITS {
        return Err(IommuError::TooManyUnits);
    }
    out[*count] = unit;
    *count += 1;
    Ok(())
}

// ============================================================================
// 2. ACPI 安全解析器（RSDP v1/v2 -> RSDT/XSDT -> DMAR / IVRS / IORT）
// ============================================================================

fn parse_dmar_table<H: ArchHal>(
    table_phys: PhysAddr,
    table_len: usize,
    out: &mut [IommuUnit; MAX_IOMMU_UNITS],
    count: &mut usize,
) -> Result<(), IommuError> {
    if table_len < 48 {
        return Err(IommuError::MalformedAcpiTable);
    }
    let mut hdr = [0u8; 48];
    read_phys_bytes::<H>(table_phys, &mut hdr)?;
    let haw = hdr[36].saturating_add(1);

    let mut off = 48usize;
    let mut sub = [0u8; 16];
    while off + 4 <= table_len {
        let cur_pa = table_phys
            .checked_add(off as u64)
            .ok_or(IommuError::AddressOverflow)?;
        read_phys_bytes::<H>(cur_pa, &mut sub[..4])?;
        let stype = rd_u16_le(&sub, 0).ok_or(IommuError::MalformedAcpiTable)?;
        let slen = rd_u16_le(&sub, 2).ok_or(IommuError::MalformedAcpiTable)? as usize;
        if slen < 4 || off.saturating_add(slen) > table_len {
            return Err(IommuError::MalformedAcpiTable);
        }
        if stype == 0 {
            // Type 0 = DRHD (DMA Remapping Hardware Unit Definition)
            if slen < 16 {
                return Err(IommuError::MalformedAcpiTable);
            }
            read_phys_bytes::<H>(cur_pa, &mut sub)?;
            let flags = sub[4];
            let segment = rd_u16_le(&sub, 6).ok_or(IommuError::MalformedAcpiTable)?;
            let reg_base = rd_u64_le(&sub, 8).ok_or(IommuError::MalformedAcpiTable)?;
            push_discovered_unit(
                out,
                count,
                IommuUnit {
                    active: true,
                    kind: IommuKind::IntelVtd,
                    source: IommuDiscoverySource::AcpiDmar,
                    mmio_base: reg_base,
                    mmio_size: PAGE_4K,
                    segment_or_id: segment,
                    host_addr_width: haw,
                    include_all_devices: (flags & 1) != 0,
                },
            )?;
        }
        off += slen;
    }
    Ok(())
}

fn parse_ivrs_table<H: ArchHal>(
    table_phys: PhysAddr,
    table_len: usize,
    out: &mut [IommuUnit; MAX_IOMMU_UNITS],
    count: &mut usize,
) -> Result<(), IommuError> {
    if table_len < 48 {
        return Err(IommuError::MalformedAcpiTable);
    }
    let mut hdr = [0u8; 48];
    read_phys_bytes::<H>(table_phys, &mut hdr)?;
    let ivinfo = rd_u32_le(&hdr, 36).unwrap_or(0);
    let raw_pa_bits = ((ivinfo >> 15) & 0x7F) as u8;
    let haw = if raw_pa_bits >= 32 { raw_pa_bits } else { 48 };

    let mut off = 48usize;
    let mut entry = [0u8; 24];
    while off + 4 <= table_len {
        let cur_pa = table_phys
            .checked_add(off as u64)
            .ok_or(IommuError::AddressOverflow)?;
        read_phys_bytes::<H>(cur_pa, &mut entry[..4])?;
        let etype = entry[0];
        let elen = rd_u16_le(&entry, 2).ok_or(IommuError::MalformedAcpiTable)? as usize;
        if elen < 4 || off.saturating_add(elen) > table_len {
            return Err(IommuError::MalformedAcpiTable);
        }
        if matches!(etype, 0x10 | 0x11 | 0x40) {
            // IVHD Hardware Definition
            if elen < 24 {
                return Err(IommuError::MalformedAcpiTable);
            }
            read_phys_bytes::<H>(cur_pa, &mut entry)?;
            let iommu_base = rd_u64_le(&entry, 8).ok_or(IommuError::MalformedAcpiTable)?;
            let segment = rd_u16_le(&entry, 16).ok_or(IommuError::MalformedAcpiTable)?;
            push_discovered_unit(
                out,
                count,
                IommuUnit {
                    active: true,
                    kind: IommuKind::AmdVi,
                    source: IommuDiscoverySource::AcpiIvrs,
                    mmio_base: iommu_base,
                    mmio_size: 0x4000,
                    segment_or_id: segment,
                    host_addr_width: haw,
                    include_all_devices: true,
                },
            )?;
        }
        off += elen;
    }
    Ok(())
}

fn parse_iort_table<H: ArchHal>(
    table_phys: PhysAddr,
    table_len: usize,
    out: &mut [IommuUnit; MAX_IOMMU_UNITS],
    count: &mut usize,
) -> Result<(), IommuError> {
    if table_len < 48 {
        return Err(IommuError::MalformedAcpiTable);
    }
    let mut hdr = [0u8; 48];
    read_phys_bytes::<H>(table_phys, &mut hdr)?;
    let node_count = (rd_u32_le(&hdr, 36).unwrap_or(0) as usize).min(32);
    let mut off = rd_u32_le(&hdr, 40).unwrap_or(0) as usize;
    if off < 48 || off > table_len {
        return Err(IommuError::MalformedAcpiTable);
    }

    let mut nbuf = [0u8; 32];
    for idx in 0..node_count {
        if off + 16 > table_len {
            return Err(IommuError::MalformedAcpiTable);
        }
        let cur_pa = table_phys
            .checked_add(off as u64)
            .ok_or(IommuError::AddressOverflow)?;
        read_phys_bytes::<H>(cur_pa, &mut nbuf[..16])?;
        let ntype = nbuf[0];
        let nlen = rd_u16_le(&nbuf, 1).ok_or(IommuError::MalformedAcpiTable)? as usize;
        if nlen < 16 || off.saturating_add(nlen) > table_len {
            return Err(IommuError::MalformedAcpiTable);
        }
        if ntype == 4 && nlen >= 24 {
            // IORT Type 4 = ARM SMMUv3
            read_phys_bytes::<H>(cur_pa, &mut nbuf[..24])?;
            let base = rd_u64_le(&nbuf, 16).ok_or(IommuError::MalformedAcpiTable)?;
            push_discovered_unit(
                out,
                count,
                IommuUnit {
                    active: true,
                    kind: IommuKind::ArmSmmuV3,
                    source: IommuDiscoverySource::AcpiIort,
                    mmio_base: base,
                    mmio_size: 0x2_0000,
                    segment_or_id: idx as u16,
                    host_addr_width: 48,
                    include_all_devices: true,
                },
            )?;
        } else if ntype == 3 && nlen >= 32 {
            // IORT Type 3 = ARM SMMUv1/v2
            read_phys_bytes::<H>(cur_pa, &mut nbuf)?;
            let base = rd_u64_le(&nbuf, 16).ok_or(IommuError::MalformedAcpiTable)?;
            let span = rd_u64_le(&nbuf, 24).unwrap_or(0x1_0000).max(PAGE_4K);
            push_discovered_unit(
                out,
                count,
                IommuUnit {
                    active: true,
                    kind: IommuKind::ArmSmmuV2,
                    source: IommuDiscoverySource::AcpiIort,
                    mmio_base: base,
                    mmio_size: span,
                    segment_or_id: idx as u16,
                    host_addr_width: 48,
                    include_all_devices: true,
                },
            )?;
        }
        off += nlen;
    }
    Ok(())
}

/// 驗證 RSDP v1/v2 並遍歷 RSDT / XSDT 解析所有 Intel DMAR、AMD IVRS 與 ARM IORT 單元
#[inline(never)]
pub fn parse_acpi_iommu_tables<H: ArchHal>(
    rsdp_phys: PhysAddr,
    out: &mut [IommuUnit; MAX_IOMMU_UNITS],
    count: &mut usize,
) -> Result<(), IommuError> {
    if rsdp_phys == 0 {
        return Err(IommuError::MalformedAcpiRsdp);
    }
    let mut rsdp = [0u8; 36];
    read_phys_bytes::<H>(rsdp_phys, &mut rsdp)?;
    if &rsdp[0..8] != b"RSD PTR " {
        return Err(IommuError::MalformedAcpiRsdp);
    }
    if !verify_acpi_checksum::<H>(rsdp_phys, 20)? {
        return Err(IommuError::AcpiChecksumFailed);
    }

    let revision = rsdp[15];
    let (root_sdt_phys, entry_size) = if revision >= 2 {
        let ext_len = rd_u32_le(&rsdp, 20).ok_or(IommuError::MalformedAcpiRsdp)? as usize;
        if !(36..=128).contains(&ext_len) {
            return Err(IommuError::MalformedAcpiRsdp);
        }
        if !verify_acpi_checksum::<H>(rsdp_phys, ext_len)? {
            return Err(IommuError::AcpiChecksumFailed);
        }
        let xsdt = rd_u64_le(&rsdp, 24).ok_or(IommuError::MalformedAcpiRsdp)?;
        if xsdt != 0 {
            (xsdt, 8usize)
        } else {
            let rsdt = rd_u32_le(&rsdp, 16).ok_or(IommuError::MalformedAcpiRsdp)? as u64;
            (rsdt, 4usize)
        }
    } else {
        let rsdt = rd_u32_le(&rsdp, 16).ok_or(IommuError::MalformedAcpiRsdp)? as u64;
        (rsdt, 4usize)
    };

    if root_sdt_phys == 0 {
        return Err(IommuError::MalformedAcpiRsdp);
    }

    let mut root_hdr = [0u8; 36];
    read_phys_bytes::<H>(root_sdt_phys, &mut root_hdr)?;
    let root_sig = &root_hdr[0..4];
    if (entry_size == 8 && root_sig != b"XSDT") || (entry_size == 4 && root_sig != b"RSDT") {
        return Err(IommuError::MalformedAcpiTable);
    }
    let root_len = rd_u32_le(&root_hdr, 4).ok_or(IommuError::MalformedAcpiTable)? as usize;
    if root_len < 36 || root_len > MAX_ACPI_TABLE_LEN {
        return Err(IommuError::MalformedAcpiTable);
    }
    if !verify_acpi_checksum::<H>(root_sdt_phys, root_len)? {
        return Err(IommuError::AcpiChecksumFailed);
    }

    let num_entries = ((root_len - 36) / entry_size).min(MAX_ACPI_SDT_ENTRIES);
    let mut ptr_buf = [0u8; 8];
    let mut sdt_hdr = [0u8; 36];

    for idx in 0..num_entries {
        let ent_pa = root_sdt_phys
            .checked_add((36 + idx * entry_size) as u64)
            .ok_or(IommuError::AddressOverflow)?;
        read_phys_bytes::<H>(ent_pa, &mut ptr_buf[..entry_size])?;
        let tbl_pa = if entry_size == 8 {
            rd_u64_le(&ptr_buf, 0).unwrap_or(0)
        } else {
            rd_u32_le(&ptr_buf, 0).unwrap_or(0) as u64
        };
        if tbl_pa == 0 {
            continue;
        }
        read_phys_bytes::<H>(tbl_pa, &mut sdt_hdr)?;
        let sig = [sdt_hdr[0], sdt_hdr[1], sdt_hdr[2], sdt_hdr[3]];
        if &sig != b"DMAR" && &sig != b"IVRS" && &sig != b"IORT" {
            continue;
        }
        let tlen = rd_u32_le(&sdt_hdr, 4).ok_or(IommuError::MalformedAcpiTable)? as usize;
        if tlen < 48 || tlen > MAX_ACPI_TABLE_LEN {
            return Err(IommuError::MalformedAcpiTable);
        }
        if !verify_acpi_checksum::<H>(tbl_pa, tlen)? {
            return Err(IommuError::AcpiChecksumFailed);
        }

        if &sig == b"DMAR" {
            parse_dmar_table::<H>(tbl_pa, tlen, out, count)?;
        } else if &sig == b"IVRS" {
            parse_ivrs_table::<H>(tbl_pa, tlen, out, count)?;
        } else {
            parse_iort_table::<H>(tbl_pa, tlen, out, count)?;
        }
    }

    Ok(())
}

// ============================================================================
// 3. Flattened DeviceTree (FDT / DTB) 安全解析器（ARM SMMU / RISC-V IOMMU & IOPMP）
// ============================================================================

fn read_fdt_cstr<H: ArchHal>(
    base_phys: PhysAddr,
    max_len: usize,
    out: &mut [u8],
) -> Result<usize, IommuError> {
    let take = out.len().min(max_len);
    if take == 0 {
        return Ok(0);
    }
    read_phys_bytes::<H>(base_phys, &mut out[..take])?;
    for (i, &b) in out[..take].iter().enumerate() {
        if b == 0 {
            return Ok(i);
        }
    }
    Ok(take)
}

fn match_iommu_compatible(raw_list: &[u8]) -> Option<IommuKind> {
    for part in raw_list.split(|&b| b == 0) {
        if part.is_empty() {
            continue;
        }
        if part == b"arm,smmu-v3" {
            return Some(IommuKind::ArmSmmuV3);
        }
        if part == b"arm,mmu-500" || part == b"arm,smmu-v2" || part == b"arm,smmu-v1" {
            return Some(IommuKind::ArmSmmuV2);
        }
        if part == b"riscv,iommu" || part == b"riscv,iommu-pci" {
            return Some(IommuKind::RiscvIommu);
        }
        if part == b"riscv,iopmp" {
            return Some(IommuKind::RiscvIopmp);
        }
        if part == b"virtio,iommu" {
            return Some(IommuKind::VirtioIommu);
        }
    }
    None
}

/// 安全遍歷 Flattened DeviceTree (FDT/DTB) 並擷取 ARM SMMU / RISC-V IOMMU / IOPMP / VirtIO-IOMMU 單元
#[inline(never)]
pub fn parse_fdt_iommu_nodes<H: ArchHal>(
    dtb_phys: PhysAddr,
    out: &mut [IommuUnit; MAX_IOMMU_UNITS],
    count: &mut usize,
) -> Result<(), IommuError> {
    if dtb_phys == 0 {
        return Err(IommuError::MalformedFdtHeader);
    }
    let mut hdr = [0u8; 40];
    read_phys_bytes::<H>(dtb_phys, &mut hdr)?;
    let magic = rd_u32_be(&hdr, 0).ok_or(IommuError::MalformedFdtHeader)?;
    let totalsize = rd_u32_be(&hdr, 4).ok_or(IommuError::MalformedFdtHeader)? as usize;
    let off_struct = rd_u32_be(&hdr, 8).ok_or(IommuError::MalformedFdtHeader)? as usize;
    let off_strings = rd_u32_be(&hdr, 12).ok_or(IommuError::MalformedFdtHeader)? as usize;
    let version = rd_u32_be(&hdr, 20).ok_or(IommuError::MalformedFdtHeader)?;
    let size_strings = rd_u32_be(&hdr, 32).ok_or(IommuError::MalformedFdtHeader)? as usize;
    let size_struct = rd_u32_be(&hdr, 36).ok_or(IommuError::MalformedFdtHeader)? as usize;

    if magic != FDT_MAGIC
        || version < 16
        || !(40..=MAX_FDT_TOTAL_SIZE).contains(&totalsize)
        || (off_struct & 3) != 0
        || off_struct.checked_add(size_struct).unwrap_or(usize::MAX) > totalsize
        || off_strings.checked_add(size_strings).unwrap_or(usize::MAX) > totalsize
    {
        return Err(IommuError::MalformedFdtHeader);
    }

    let struct_end = off_struct + size_struct;
    let mut cursor = off_struct;
    let mut depth = 0usize;
    let mut addr_cells_stack = [2u32; MAX_FDT_DEPTH];
    let mut size_cells_stack = [2u32; MAX_FDT_DEPTH];
    let mut node_kind_stack: [Option<IommuKind>; MAX_FDT_DEPTH] = [None; MAX_FDT_DEPTH];
    let mut node_base_stack = [0u64; MAX_FDT_DEPTH];
    let mut node_size_stack = [0u64; MAX_FDT_DEPTH];
    let mut node_has_reg = [false; MAX_FDT_DEPTH];

    let mut tok_buf = [0u8; 4];
    let mut prop_hdr = [0u8; 8];
    let mut name_buf = [0u8; 48];
    let mut val_buf = [0u8; 128];
    let mut tokens_seen = 0usize;
    let mut unit_seq = 0u16;

    while cursor + 4 <= struct_end {
        tokens_seen += 1;
        if tokens_seen > MAX_FDT_TOKENS {
            return Err(IommuError::MalformedFdtStructure);
        }
        let tok_pa = dtb_phys
            .checked_add(cursor as u64)
            .ok_or(IommuError::AddressOverflow)?;
        read_phys_bytes::<H>(tok_pa, &mut tok_buf)?;
        let token = rd_u32_be(&tok_buf, 0).unwrap_or(0);
        cursor += 4;

        match token {
            FDT_BEGIN_NODE => {
                if depth >= MAX_FDT_DEPTH {
                    return Err(IommuError::MalformedFdtStructure);
                }
                // 略過 NUL 結尾之節點名稱（以 64-Byte 小窗掃描至 NUL 並 4-Byte 對齊）
                let mut found_nul = false;
                let mut scanned = 0usize;
                while cursor + scanned < struct_end && scanned < 256 {
                    let take = 64.min(struct_end - (cursor + scanned));
                    let npa = dtb_phys
                        .checked_add((cursor + scanned) as u64)
                        .ok_or(IommuError::AddressOverflow)?;
                    read_phys_bytes::<H>(npa, &mut val_buf[..take])?;
                    if let Some(pos) = val_buf[..take].iter().position(|&b| b == 0) {
                        scanned += pos + 1;
                        found_nul = true;
                        break;
                    }
                    scanned += take;
                }
                if !found_nul {
                    return Err(IommuError::MalformedFdtStructure);
                }
                cursor = (cursor + scanned + 3) & !3;

                let parent_ac = if depth > 0 { addr_cells_stack[depth - 1] } else { 2 };
                let parent_sc = if depth > 0 { size_cells_stack[depth - 1] } else { 2 };
                addr_cells_stack[depth] = parent_ac;
                size_cells_stack[depth] = parent_sc;
                node_kind_stack[depth] = None;
                node_base_stack[depth] = 0;
                node_size_stack[depth] = 0;
                node_has_reg[depth] = false;
                depth += 1;
            }
            FDT_END_NODE => {
                if depth == 0 {
                    return Err(IommuError::MalformedFdtStructure);
                }
                depth -= 1;
                if let Some(kind) = node_kind_stack[depth] {
                    if node_has_reg[depth] && node_base_stack[depth] != 0 {
                        let msize = node_size_stack[depth].max(PAGE_4K);
                        push_discovered_unit(
                            out,
                            count,
                            IommuUnit {
                                active: true,
                                kind,
                                source: IommuDiscoverySource::DeviceTree,
                                mmio_base: node_base_stack[depth],
                                mmio_size: msize,
                                segment_or_id: unit_seq,
                                host_addr_width: 48,
                                include_all_devices: true,
                            },
                        )?;
                        unit_seq = unit_seq.wrapping_add(1);
                    }
                }
            }
            FDT_PROP => {
                if depth == 0 || cursor + 8 > struct_end {
                    return Err(IommuError::MalformedFdtStructure);
                }
                let ph_pa = dtb_phys
                    .checked_add(cursor as u64)
                    .ok_or(IommuError::AddressOverflow)?;
                read_phys_bytes::<H>(ph_pa, &mut prop_hdr)?;
                let prop_len = rd_u32_be(&prop_hdr, 0).unwrap_or(0) as usize;
                let nameoff = rd_u32_be(&prop_hdr, 4).unwrap_or(0) as usize;
                cursor += 8;

                let padded_len = prop_len
                    .checked_add(3)
                    .ok_or(IommuError::MalformedFdtStructure)?
                    & !3;
                if cursor.saturating_add(padded_len) > struct_end || nameoff >= size_strings {
                    return Err(IommuError::MalformedFdtStructure);
                }

                let name_pa = dtb_phys
                    .checked_add((off_strings + nameoff) as u64)
                    .ok_or(IommuError::AddressOverflow)?;
                let nlen = read_fdt_cstr::<H>(name_pa, size_strings - nameoff, &mut name_buf)?;
                let pname = &name_buf[..nlen];
                let d_idx = depth - 1;
                let val_pa = dtb_phys
                    .checked_add(cursor as u64)
                    .ok_or(IommuError::AddressOverflow)?;

                if pname == b"#address-cells" && prop_len == 4 {
                    read_phys_bytes::<H>(val_pa, &mut val_buf[..4])?;
                    let ac = rd_u32_be(&val_buf, 0).unwrap_or(2);
                    if (1..=2).contains(&ac) {
                        addr_cells_stack[d_idx] = ac;
                    }
                } else if pname == b"#size-cells" && prop_len == 4 {
                    read_phys_bytes::<H>(val_pa, &mut val_buf[..4])?;
                    let sc = rd_u32_be(&val_buf, 0).unwrap_or(2);
                    if (1..=2).contains(&sc) {
                        size_cells_stack[d_idx] = sc;
                    }
                } else if pname == b"compatible" && prop_len > 0 {
                    let take = prop_len.min(val_buf.len());
                    read_phys_bytes::<H>(val_pa, &mut val_buf[..take])?;
                    if let Some(kind) = match_iommu_compatible(&val_buf[..take]) {
                        node_kind_stack[d_idx] = Some(kind);
                    }
                } else if pname == b"reg" && prop_len >= 8 {
                    let p_ac = if d_idx > 0 { addr_cells_stack[d_idx - 1] } else { 2 } as usize;
                    let p_sc = if d_idx > 0 { size_cells_stack[d_idx - 1] } else { 2 } as usize;
                    let need = (p_ac + p_sc) * 4;
                    if prop_len >= need && need <= val_buf.len() {
                        read_phys_bytes::<H>(val_pa, &mut val_buf[..need])?;
                        let base = if p_ac == 2 {
                            rd_u64_be(&val_buf, 0).unwrap_or(0)
                        } else {
                            rd_u32_be(&val_buf, 0).unwrap_or(0) as u64
                        };
                        let sz = if p_sc == 2 {
                            rd_u64_be(&val_buf, p_ac * 4).unwrap_or(0)
                        } else {
                            rd_u32_be(&val_buf, p_ac * 4).unwrap_or(0) as u64
                        };
                        node_base_stack[d_idx] = base;
                        node_size_stack[d_idx] = sz;
                        node_has_reg[d_idx] = true;
                    }
                }

                cursor += padded_len;
            }
            FDT_NOP => {}
            FDT_END => {
                if depth != 0 {
                    return Err(IommuError::MalformedFdtStructure);
                }
                return Ok(());
            }
            _ => return Err(IommuError::MalformedFdtStructure),
        }
    }
    Err(IommuError::MalformedFdtStructure)
}

// ============================================================================
// 4. Default-Deny DMA 防護閘門（CSpace 能力授權 + 受保護記憶體黑名單 + 世代撤銷）
// ============================================================================

pub struct IommuDmaGate {
    policy_mode: DmaPolicyMode,
    unit_count: usize,
    units: [IommuUnit; MAX_IOMMU_UNITS],
    protected_count: usize,
    protected: [ProtectedMemoryRegion; MAX_PROTECTED_DMA_REGIONS],
    domains: [DmaDomain; MAX_DMA_DOMAINS],
    mappings: [DmaMapping; MAX_DMA_MAPPINGS],
    next_domain_id: u16,
    iotlb_invalidation_epoch: u64,
}

impl Default for IommuDmaGate {
    fn default() -> Self {
        Self::new()
    }
}

impl IommuDmaGate {
    pub const fn new() -> Self {
        Self {
            policy_mode: DmaPolicyMode::DefaultDenyNoHardware,
            unit_count: 0,
            units: [IommuUnit::empty(); MAX_IOMMU_UNITS],
            protected_count: 0,
            protected: [ProtectedMemoryRegion::empty(); MAX_PROTECTED_DMA_REGIONS],
            domains: [DmaDomain::empty(); MAX_DMA_DOMAINS],
            mappings: [DmaMapping::empty(); MAX_DMA_MAPPINGS],
            next_domain_id: 1,
            iotlb_invalidation_epoch: 0,
        }
    }

    pub fn reset(&mut self) {
        *self = Self::new();
    }

    pub const fn policy_mode(&self) -> DmaPolicyMode {
        self.policy_mode
    }

    pub const fn unit_count(&self) -> usize {
        self.unit_count
    }

    pub fn units(&self) -> &[IommuUnit] {
        &self.units[..self.unit_count]
    }

    pub const fn iotlb_invalidation_epoch(&self) -> u64 {
        self.iotlb_invalidation_epoch
    }

    /// 早期開機探索：同時安全解析 ACPI (RSDP) 與 DeviceTree (DTB)，並即刻進入 Default-Deny DMA 模式
    pub fn discover_from_firmware<H: ArchHal>(
        &mut self,
        acpi_rsdp_phys: Option<PhysAddr>,
        dtb_phys: Option<PhysAddr>,
    ) -> Result<IommuDiscoveryReport, IommuError> {
        self.unit_count = 0;
        self.units = [IommuUnit::empty(); MAX_IOMMU_UNITS];

        let mut acpi_ok = false;
        let mut fdt_ok = false;

        if let Some(rsdp) = acpi_rsdp_phys {
            if rsdp != 0 {
                parse_acpi_iommu_tables::<H>(rsdp, &mut self.units, &mut self.unit_count)?;
                acpi_ok = true;
            }
        }
        if let Some(dtb) = dtb_phys {
            if dtb != 0 {
                parse_fdt_iommu_nodes::<H>(dtb, &mut self.units, &mut self.unit_count)?;
                fdt_ok = true;
            }
        }

        if self.policy_mode != DmaPolicyMode::LockdownAllBlocked {
            self.policy_mode = if self.unit_count > 0 {
                DmaPolicyMode::DefaultDenyEnforced
            } else {
                DmaPolicyMode::DefaultDenyNoHardware
            };
        }
        self.iotlb_invalidation_epoch = self.iotlb_invalidation_epoch.wrapping_add(1);

        let primary_kind = if self.unit_count > 0 {
            Some(self.units[0].kind)
        } else {
            None
        };

        Ok(IommuDiscoveryReport {
            acpi_rsdp_valid: acpi_ok,
            fdt_valid: fdt_ok,
            units_found: self.unit_count,
            primary_kind,
        })
    }

    /// 登記禁止任何 DMA 觸及之受保護實體區段（核心、頁表、VMO_SECRET_LOCKED、顯存、MDM 狀態）
    pub fn register_protected_region(
        &mut self,
        base: PhysAddr,
        len: u64,
        kind: ProtectedRegionKind,
    ) -> Result<(), IommuError> {
        if len == 0 || (base & (PAGE_4K - 1)) != 0 || (len & (PAGE_4K - 1)) != 0 {
            return Err(IommuError::UnalignedAddress);
        }
        let _ = base.checked_add(len).ok_or(IommuError::AddressOverflow)?;
        if self.protected_count >= MAX_PROTECTED_DMA_REGIONS {
            return Err(IommuError::TooManyProtectedRegions);
        }
        self.protected[self.protected_count] = ProtectedMemoryRegion {
            active: true,
            base,
            len,
            kind,
        };
        self.protected_count += 1;
        Ok(())
    }

    /// 為單一硬體裝置建立隔離 DMA Domain，並於系統 CSpace 鑄造綁定世代之 `CapObject::DmaDomain`
    pub fn create_domain_for_device(
        &mut self,
        owner_cspace: &mut CSpace,
        device_id: u32,
        rights: CapRights,
    ) -> Result<(u16, CapHandle), IommuError> {
        if self.policy_mode == DmaPolicyMode::LockdownAllBlocked {
            return Err(IommuError::DefaultDenyBlocked);
        }
        if self.domains.iter().any(|d| d.active && d.device_id == device_id) {
            return Err(IommuError::DeviceAlreadyAttached);
        }
        let slot = self
            .domains
            .iter()
            .position(|d| !d.active)
            .ok_or(IommuError::TooManyDomains)?;

        let domain_id = self.next_domain_id;
        self.next_domain_id = self.next_domain_id.wrapping_add(1).max(1);
        let epoch = self.domains[slot].epoch.wrapping_add(1).max(1);

        let cap = owner_cspace.mint(CapObject::DmaDomain { domain_id, epoch }, rights)?;
        self.domains[slot] = DmaDomain {
            active: true,
            domain_id,
            epoch,
            device_id,
            attached_unit_idx: 0,
        };
        Ok((domain_id, cap))
    }

    /// 驗證 `CapObject::DmaDomain` 能力、世代與受保護記憶體黑名單後，顯式授予單一 4KB 對齊 DMA 視窗
    pub fn grant_dma_mapping(
        &mut self,
        cspace: &CSpace,
        domain_cap: CapHandle,
        iova: u64,
        phys_base: PhysAddr,
        len: u64,
        perms: DmaPerms,
    ) -> Result<(), IommuError> {
        if self.policy_mode == DmaPolicyMode::LockdownAllBlocked {
            return Err(IommuError::DefaultDenyBlocked);
        }
        if perms == DmaPerms::NONE {
            return Err(IommuError::DefaultDenyBlocked);
        }
        if iova == 0 {
            return Err(IommuError::ZeroIovaForbidden);
        }
        if len == 0
            || (iova & (PAGE_4K - 1)) != 0
            || (phys_base & (PAGE_4K - 1)) != 0
            || (len & (PAGE_4K - 1)) != 0
        {
            return Err(IommuError::UnalignedAddress);
        }
        let _ = iova.checked_add(len).ok_or(IommuError::AddressOverflow)?;
        let _ = phys_base.checked_add(len).ok_or(IommuError::AddressOverflow)?;

        // 1. CSpace 能力與世代雙重校驗
        let entry = cspace
            .lookup(domain_cap, CapRights::WRITE)
            .map_err(|_| IommuError::UnauthorizedCapability)?;
        let (domain_id, cap_epoch) = match entry.object {
            CapObject::DmaDomain { domain_id, epoch } => (domain_id, epoch),
            _ => return Err(IommuError::UnauthorizedCapability),
        };

        let dom = self
            .domains
            .iter()
            .find(|d| d.active && d.domain_id == domain_id)
            .ok_or(IommuError::DomainNotFound)?;
        if dom.epoch != cap_epoch {
            return Err(IommuError::UnauthorizedCapability);
        }

        // 2. 強制攔截任何觸及核心、頁表、VMO_SECRET_LOCKED 或受保護顯存之實體區段
        for p in &self.protected[..self.protected_count] {
            if p.active
                && ranges_overlap(phys_base, len, p.base, p.len)
                    .ok_or(IommuError::AddressOverflow)?
            {
                return Err(IommuError::ProtectedMemoryViolation);
            }
        }

        // 3. 檢查同 Domain 內 IOVA 不得重疊
        for m in &self.mappings {
            if m.active
                && m.domain_id == domain_id
                && ranges_overlap(iova, len, m.iova, m.len).ok_or(IommuError::AddressOverflow)?
            {
                return Err(IommuError::IovaOverlap);
            }
        }

        let slot = self
            .mappings
            .iter()
            .position(|m| !m.active)
            .ok_or(IommuError::TooManyMappings)?;
        self.mappings[slot] = DmaMapping {
            active: true,
            domain_id,
            iova,
            phys_base,
            len,
            perms,
        };
        Ok(())
    }

    /// Default-Deny 裝置 DMA 存取檢查：未綁定 Domain、越界或權限不足一律阻斷
    pub fn check_dma_access(
        &self,
        device_id: u32,
        iova: u64,
        len: u64,
        is_write: bool,
    ) -> Result<PhysAddr, IommuError> {
        if self.policy_mode == DmaPolicyMode::LockdownAllBlocked || len == 0 {
            return Err(IommuError::DefaultDenyBlocked);
        }
        let req_end = iova.checked_add(len).ok_or(IommuError::AddressOverflow)?;
        let dom = self
            .domains
            .iter()
            .find(|d| d.active && d.device_id == device_id)
            .ok_or(IommuError::DefaultDenyBlocked)?;

        let need_perm = if is_write { DmaPerms::WRITE } else { DmaPerms::READ };
        for m in &self.mappings {
            if !m.active || m.domain_id != dom.domain_id {
                continue;
            }
            let m_end = m.iova.saturating_add(m.len);
            if iova >= m.iova && req_end <= m_end && m.perms.contains(need_perm) {
                let offset = iova - m.iova;
                return Ok(m.phys_base + offset);
            }
        }
        Err(IommuError::DefaultDenyBlocked)
    }

    /// 撤銷單一裝置 Domain：輪換世代（跨 CSpace 即刻作廢）、清空全部 DMA 映射並推進 IOTLB 刷新世代
    pub fn revoke_domain(
        &mut self,
        owner_cspace: &mut CSpace,
        domain_cap: CapHandle,
        domain_id: u16,
    ) -> Result<usize, IommuError> {
        let dom = self
            .domains
            .iter_mut()
            .find(|d| d.active && d.domain_id == domain_id)
            .ok_or(IommuError::DomainNotFound)?;
        dom.active = false;
        dom.epoch = dom.epoch.wrapping_add(1).max(1);

        for m in &mut self.mappings {
            if m.active && m.domain_id == domain_id {
                *m = DmaMapping::empty();
            }
        }
        self.iotlb_invalidation_epoch = self.iotlb_invalidation_epoch.wrapping_add(1);
        let revoked_caps = owner_cspace.revoke(domain_cap)?;
        Ok(revoked_caps)
    }

    /// 緊急鎖定模式（對接 MDM 遙距鎖定）：全面清零所有 DMA 映射並輪換所有 Domain 世代
    pub fn enter_lockdown(&mut self) {
        self.policy_mode = DmaPolicyMode::LockdownAllBlocked;
        for d in &mut self.domains {
            if d.active {
                d.active = false;
                d.epoch = d.epoch.wrapping_add(1).max(1);
            }
        }
        for m in &mut self.mappings {
            *m = DmaMapping::empty();
        }
        self.iotlb_invalidation_epoch = self.iotlb_invalidation_epoch.wrapping_add(1);
    }
}


impl IommuDmaGate {
    pub const fn protected_region_count(&self) -> usize {
        self.protected_count
    }

    pub fn is_phys_protected(&self, base: PhysAddr, len: u64) -> bool {
        for p in &self.protected[..self.protected_count] {
            if p.active && ranges_overlap(base, len, p.base, p.len).unwrap_or(true) {
                return true;
            }
        }
        false
    }

    /// 解除緊急鎖定並恢復至符合目前硬體狀態之 Default-Deny 模式（保留受保護記憶體黑名單與探索結果）
    pub fn restore_default_deny_mode(&mut self) {
        self.policy_mode = if self.unit_count > 0 {
            DmaPolicyMode::DefaultDenyEnforced
        } else {
            DmaPolicyMode::DefaultDenyNoHardware
        };
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Step12IommuReport {
    pub acpi_rsdp_valid: bool,
    pub fdt_valid: bool,
    pub units_found: usize,
    pub primary_kind: Option<IommuKind>,
    pub primary_mmio_base: PhysAddr,
    pub policy_mode: DmaPolicyMode,
    pub protected_regions: usize,
    pub default_deny_blocked: bool,
    pub protected_secret_blocked: bool,
    pub revoked_domain_caps: usize,
    pub lockdown_verified: bool,
}

/// 第 12B 步開機實機自檢：解析 Limine 移交之 ACPI RSDP / FDT DTB、登記核心與顯存黑名單並驗證 Default-Deny DMA 閘門
#[inline(never)]
pub fn run_step12b_iommu_boot_test<H: ArchHal>(
    handoff: &BootHandOff<'_>,
) -> Result<Step12IommuReport, &'static str> {
    let _b = BOOT_TEST_MUTEX.lock();
    let mut rt = KERNEL_RUNTIME.lock();
    rt.reset();

    let mut gate = IOMMU_GATE.lock();
    gate.reset();

    // 1. 解析韌體移交之真實 ACPI RSDP 與 FDT DTB
    let disc = gate
        .discover_from_firmware::<H>(handoff.acpi_rsdp_phys, handoff.dtb_phys)
        .map_err(|_| "firmware ACPI/DTB IOMMU discovery failed")?;

    // 2. 自動登記核心映像與顯存為不可 DMA 存取之受保護實體區段
    let mut first_kernel_pa: Option<PhysAddr> = None;
    for r in handoff.memory_map {
        if gate.protected_region_count() >= MAX_PROTECTED_DMA_REGIONS - 2 {
            break;
        }
        let kind = match r.kind {
            PhysRegionKind::KernelAndModules | PhysRegionKind::LowCoreReserved => ProtectedRegionKind::KernelImage,
            PhysRegionKind::Framebuffer => ProtectedRegionKind::Framebuffer,
            _ => continue,
        };
        let aligned_base = r.base & !(PAGE_4K - 1);
        let aligned_end = r
            .base
            .saturating_add(r.len)
            .saturating_add(PAGE_4K - 1)
            & !(PAGE_4K - 1);
        let aligned_len = aligned_end.saturating_sub(aligned_base);
        if aligned_len == 0 {
            continue;
        }
        if kind == ProtectedRegionKind::KernelImage && first_kernel_pa.is_none() {
            first_kernel_pa = Some(aligned_base);
        }
        let _ = gate.register_protected_region(aligned_base, aligned_len, kind);
    }

    if let Some(ref fb) = handoff.framebuffer {
        if fb.phys_addr != 0
            && fb.pitch != 0
            && fb.height != 0
            && gate.protected_region_count() < MAX_PROTECTED_DMA_REGIONS - 1
        {
            let fb_base = fb.phys_addr & !(PAGE_4K - 1);
            let fb_bytes = (fb.pitch as u64).saturating_mul(fb.height as u64);
            let fb_end = fb
                .phys_addr
                .saturating_add(fb_bytes)
                .saturating_add(PAGE_4K - 1)
                & !(PAGE_4K - 1);
            let fb_len = fb_end.saturating_sub(fb_base);
            if fb_len > 0 && !gate.is_phys_protected(fb_base, PAGE_4K) {
                let _ = gate.register_protected_region(
                    fb_base,
                    fb_len,
                    ProtectedRegionKind::Framebuffer,
                );
            }
        }
    }

    // 登記一個機密金鑰頁區段供即時驗證 ProtectedMemoryViolation 攔截
    let mut secret_pa: PhysAddr = 0x0200_0000;
    while gate.is_phys_protected(secret_pa, PAGE_4K) {
        secret_pa = secret_pa.saturating_add(0x0010_0000);
    }
    gate.register_protected_region(secret_pa, PAGE_4K, ProtectedRegionKind::SecretLockedVmo)
        .map_err(|_| "register VMO_SECRET_LOCKED protected region failed")?;

    // 3. 驗證未授權裝置觸發 Default-Deny 阻斷
    let test_dev_id: u32 = 0x0000_0200;
    let default_deny_blocked = matches!(
        gate.check_dma_access(test_dev_id, 0x0050_0000, PAGE_4K, false),
        Err(IommuError::DefaultDenyBlocked)
    );
    if !default_deny_blocked {
        return Err("unattached device was not blocked by Default-Deny DMA gate");
    }

    // 4. 透過 CSpace 鑄造與跨進程授予 DmaDomain 能力，並驗證權限與黑名單隔離
    let full_rights = CapRights::READ
        .union(CapRights::WRITE)
        .union(CapRights::DERIVE)
        .union(CapRights::GRANT)
        .union(CapRights::REVOKE);
    let (dom_id, root_cap) = gate
        .create_domain_for_device(&mut rt.cspaces[0], test_dev_id, full_rights)
        .map_err(|_| "create_domain_for_device failed")?;
    let ro_cap = rt.cspaces[0]
        .derive(root_cap, CapRights::READ)
        .map_err(|_| "derive readonly dma domain cap failed")?;
    let driver_cap = {
        let (left, right) = rt.cspaces.split_at_mut(1);
        transfer_cap(
            &left[0],
            &mut right[0],
            root_cap,
            CapRights::READ.union(CapRights::WRITE),
        )
        .map_err(|_| "transfer dma domain cap failed")?
    };

    // 唯讀控制碼無權新增 DMA 映射
    if !matches!(
        gate.grant_dma_mapping(
            &rt.cspaces[0],
            ro_cap,
            0x0050_0000,
            0x0300_0000,
            PAGE_4K,
            DmaPerms::READ,
        ),
        Err(IommuError::UnauthorizedCapability)
    ) {
        return Err("readonly DmaDomain cap was allowed to grant DMA mapping");
    }

    // 嘗試對 VMO_SECRET_LOCKED 與核心映像建立 DMA 映射必遭攔截
    let secret_blocked = matches!(
        gate.grant_dma_mapping(
            &rt.cspaces[1],
            driver_cap,
            0x0050_0000,
            secret_pa,
            PAGE_4K,
            DmaPerms::READ,
        ),
        Err(IommuError::ProtectedMemoryViolation)
    );
    if !secret_blocked {
        return Err("DMA mapping to VMO_SECRET_LOCKED was not blocked");
    }
    if let Some(kpa) = first_kernel_pa {
        if !matches!(
            gate.grant_dma_mapping(
                &rt.cspaces[1],
                driver_cap,
                0x0050_0000,
                kpa,
                PAGE_4K,
                DmaPerms::READ,
            ),
            Err(IommuError::ProtectedMemoryViolation)
        ) {
            return Err("DMA mapping to KernelImage was not blocked");
        }
    }

    // 挑選非受保護測試緩衝區驗證合法只讀映射與寫入攔截
    let mut safe_buf_pa: PhysAddr = 0x0300_0000;
    while gate.is_phys_protected(safe_buf_pa, PAGE_4K) {
        safe_buf_pa = safe_buf_pa.saturating_add(0x0010_0000);
    }
    gate.grant_dma_mapping(
        &rt.cspaces[1],
        driver_cap,
        0x0050_0000,
        safe_buf_pa,
        PAGE_4K,
        DmaPerms::READ,
    )
    .map_err(|_| "grant authorized READ DMA mapping failed")?;

    if gate.check_dma_access(test_dev_id, 0x0050_0100, 128, false) != Ok(safe_buf_pa + 0x100) {
        return Err("authorized DMA READ translation mismatch");
    }
    if !matches!(
        gate.check_dma_access(test_dev_id, 0x0050_0100, 128, true),
        Err(IommuError::DefaultDenyBlocked)
    ) {
        return Err("unauthorized DMA WRITE on READ-only mapping was not blocked");
    }

    // 5. 撤銷 Domain 驗證級聯撤銷、IOTLB 世代遞增與跨 CSpace 舊控制碼作廢
    let prev_epoch = gate.iotlb_invalidation_epoch();
    let revoked_caps = gate
        .revoke_domain(&mut rt.cspaces[0], root_cap, dom_id)
        .map_err(|_| "revoke_domain failed")?;
    if revoked_caps != 2 || gate.iotlb_invalidation_epoch() != prev_epoch + 1 {
        return Err("revoke_domain cap count or IOTLB epoch mismatch");
    }
    if !matches!(
        gate.check_dma_access(test_dev_id, 0x0050_0100, 128, false),
        Err(IommuError::DefaultDenyBlocked)
    ) {
        return Err("DMA access still permitted after revoke_domain");
    }

    // 6. 驗證 MDM 緊急 Lockdown 封鎖全部新建 Domain，完成後恢復常態 Default-Deny 待命
    gate.enter_lockdown();
    let lockdown_ok = matches!(
        gate.create_domain_for_device(&mut rt.cspaces[0], test_dev_id, full_rights),
        Err(IommuError::DefaultDenyBlocked)
    );
    gate.restore_default_deny_mode();
    if !lockdown_ok {
        return Err("IOMMU lockdown failed to block domain creation");
    }

    let primary_mmio_base = if disc.units_found > 0 {
        gate.units()[0].mmio_base
    } else {
        0
    };
    let report = Step12IommuReport {
        acpi_rsdp_valid: disc.acpi_rsdp_valid,
        fdt_valid: disc.fdt_valid,
        units_found: disc.units_found,
        primary_kind: disc.primary_kind,
        primary_mmio_base,
        policy_mode: gate.policy_mode(),
        protected_regions: gate.protected_region_count(),
        default_deny_blocked,
        protected_secret_blocked: secret_blocked,
        revoked_domain_caps: revoked_caps,
        lockdown_verified: lockdown_ok,
    };

    rt.reset();
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kernel_hal::MockHal;

    fn write_mock_phys(phys_addr: PhysAddr, data: &[u8]) {
        let mut cur = phys_addr;
        let mut src = data;
        while !src.is_empty() {
            let page = cur & !(PAGE_4K - 1);
            let off = (cur - page) as usize;
            let take = ((PAGE_4K as usize) - off).min(src.len());
            MockHal::with_phys_frame_mut(page, 12, |buf| {
                buf[off..off + take].copy_from_slice(&src[..take]);
            })
            .unwrap();
            cur += take as u64;
            src = &src[take..];
        }
    }

    fn acpi_fix_checksum(buf: &mut [u8], checksum_off: usize) {
        buf[checksum_off] = 0;
        let mut sum = 0u8;
        for &b in buf.iter() {
            sum = sum.wrapping_add(b);
        }
        buf[checksum_off] = 0u8.wrapping_sub(sum);
    }

    #[test]
    fn verify_step12a_acpi_rsdp_xsdt_dmar_ivrs_iort_and_checksum_defense() {
        let rsdp_pa: PhysAddr = 0x01A0_0000;
        let xsdt_pa: PhysAddr = 0x01A0_1000;
        let dmar_pa: PhysAddr = 0x01A0_2000;
        let ivrs_pa: PhysAddr = 0x01A0_3000;
        let iort_pa: PhysAddr = 0x01A0_4000;

        for &pa in &[rsdp_pa, xsdt_pa, dmar_pa, ivrs_pa, iort_pa] {
            MockHal::with_phys_frame_mut(pa, 12, |b| b.fill(0)).unwrap();
        }

        // 1. 構造 Intel DMAR (48B header + 16B DRHD @ 0xFED9_0000, HAW=39)
        let mut dmar = [0u8; 64];
        dmar[0..4].copy_from_slice(b"DMAR");
        dmar[4..8].copy_from_slice(&64u32.to_le_bytes());
        dmar[8] = 1;
        dmar[36] = 38; // HAW = 38 + 1 = 39 bits
        dmar[48..50].copy_from_slice(&0u16.to_le_bytes()); // Type 0 = DRHD
        dmar[50..52].copy_from_slice(&16u16.to_le_bytes());
        dmar[52] = 0x01; // INCLUDE_PCI_ALL
        dmar[54..56].copy_from_slice(&0u16.to_le_bytes()); // Segment 0
        dmar[56..64].copy_from_slice(&0xFED9_0000u64.to_le_bytes());
        acpi_fix_checksum(&mut dmar, 9);
        write_mock_phys(dmar_pa, &dmar);

        // 2. 構造 AMD IVRS (48B header + 24B IVHD @ 0xFEDC_0000)
        let mut ivrs = [0u8; 72];
        ivrs[0..4].copy_from_slice(b"IVRS");
        ivrs[4..8].copy_from_slice(&72u32.to_le_bytes());
        ivrs[8] = 2;
        ivrs[36..40].copy_from_slice(&(48u32 << 15).to_le_bytes());
        ivrs[48] = 0x10; // IVHD
        ivrs[50..52].copy_from_slice(&24u16.to_le_bytes());
        ivrs[56..64].copy_from_slice(&0xFEDC_0000u64.to_le_bytes());
        ivrs[64..66].copy_from_slice(&1u16.to_le_bytes());
        acpi_fix_checksum(&mut ivrs, 9);
        write_mock_phys(ivrs_pa, &ivrs);

        // 3. 構造 ARM64 IORT (48B header + 24B SMMUv3 node @ 0x0905_0000)
        let mut iort = [0u8; 72];
        iort[0..4].copy_from_slice(b"IORT");
        iort[4..8].copy_from_slice(&72u32.to_le_bytes());
        iort[36..40].copy_from_slice(&1u32.to_le_bytes()); // node_count = 1
        iort[40..44].copy_from_slice(&48u32.to_le_bytes()); // node_offset = 48
        iort[48] = 4; // SMMUv3
        iort[49..51].copy_from_slice(&24u16.to_le_bytes());
        iort[64..72].copy_from_slice(&0x0905_0000u64.to_le_bytes());
        acpi_fix_checksum(&mut iort, 9);
        write_mock_phys(iort_pa, &iort);

        // 4. 構造 XSDT 指向 DMAR / IVRS / IORT
        let mut xsdt = [0u8; 60];
        xsdt[0..4].copy_from_slice(b"XSDT");
        xsdt[4..8].copy_from_slice(&60u32.to_le_bytes());
        xsdt[36..44].copy_from_slice(&dmar_pa.to_le_bytes());
        xsdt[44..52].copy_from_slice(&ivrs_pa.to_le_bytes());
        xsdt[52..60].copy_from_slice(&iort_pa.to_le_bytes());
        acpi_fix_checksum(&mut xsdt, 9);
        write_mock_phys(xsdt_pa, &xsdt);

        // 5. 構造 ACPI 2.0 RSDP
        let mut rsdp = [0u8; 36];
        rsdp[0..8].copy_from_slice(b"RSD PTR ");
        rsdp[15] = 2;
        rsdp[20..24].copy_from_slice(&36u32.to_le_bytes());
        rsdp[24..32].copy_from_slice(&xsdt_pa.to_le_bytes());
        acpi_fix_checksum(&mut rsdp[..20], 8);
        acpi_fix_checksum(&mut rsdp, 32);
        write_mock_phys(rsdp_pa, &rsdp);

        let mut gate = IommuDmaGate::new();
        let rep = gate
            .discover_from_firmware::<MockHal>(Some(rsdp_pa), None)
            .expect("ACPI DMAR/IVRS/IORT discovery failed");
        assert!(rep.acpi_rsdp_valid);
        assert!(!rep.fdt_valid);
        assert_eq!(rep.units_found, 3);
        assert_eq!(gate.policy_mode(), DmaPolicyMode::DefaultDenyEnforced);
        assert_eq!(gate.units()[0].kind, IommuKind::IntelVtd);
        assert_eq!(gate.units()[0].mmio_base, 0xFED9_0000);
        assert_eq!(gate.units()[0].host_addr_width, 39);
        assert_eq!(gate.units()[1].kind, IommuKind::AmdVi);
        assert_eq!(gate.units()[1].mmio_base, 0xFEDC_0000);
        assert_eq!(gate.units()[2].kind, IommuKind::ArmSmmuV3);
        assert_eq!(gate.units()[2].mmio_base, 0x0905_0000);

        // 篡改 DMAR 單一位元組 -> 必須被 ACPI Checksum 驗證攔截
        dmar[56] ^= 0x10;
        write_mock_phys(dmar_pa, &dmar);
        assert_eq!(
            gate.discover_from_firmware::<MockHal>(Some(rsdp_pa), None),
            Err(IommuError::AcpiChecksumFailed)
        );
    }

    #[test]
    fn verify_step12a_fdt_dtb_smmuv3_and_riscv_iommu_nested_parsing() {
        let dtb_pa: PhysAddr = 0x01A4_0000;
        MockHal::with_phys_frame_mut(dtb_pa, 12, |b| b.fill(0)).unwrap();

        let strings = b"#address-cells\0#size-cells\0compatible\0reg\0";
        let off_ac = 0u32;
        let off_sc = 15u32;
        let off_compat = 27u32;
        let off_reg = 38u32;

        let mut st = [0u8; 512];
        let mut pos = 0usize;
        let push_u32 = |buf: &mut [u8], p: &mut usize, v: u32| {
            buf[*p..*p + 4].copy_from_slice(&v.to_be_bytes());
            *p += 4;
        };
        let push_bytes_padded = |buf: &mut [u8], p: &mut usize, b: &[u8]| {
            buf[*p..*p + b.len()].copy_from_slice(b);
            *p += b.len();
            while (*p & 3) != 0 {
                buf[*p] = 0;
                *p += 1;
            }
        };

        // Root node `/` (#address-cells=2, #size-cells=2)
        push_u32(&mut st, &mut pos, FDT_BEGIN_NODE);
        push_bytes_padded(&mut st, &mut pos, b"\0");
        push_u32(&mut st, &mut pos, FDT_PROP);
        push_u32(&mut st, &mut pos, 4);
        push_u32(&mut st, &mut pos, off_ac);
        push_u32(&mut st, &mut pos, 2);
        push_u32(&mut st, &mut pos, FDT_PROP);
        push_u32(&mut st, &mut pos, 4);
        push_u32(&mut st, &mut pos, off_sc);
        push_u32(&mut st, &mut pos, 2);

        // Child 1: `smmuv3@9050000` (arm,smmu-v3, 64-bit reg)
        push_u32(&mut st, &mut pos, FDT_BEGIN_NODE);
        push_bytes_padded(&mut st, &mut pos, b"smmuv3@9050000\0");
        push_u32(&mut st, &mut pos, FDT_PROP);
        push_u32(&mut st, &mut pos, 12);
        push_u32(&mut st, &mut pos, off_compat);
        push_bytes_padded(&mut st, &mut pos, b"arm,smmu-v3\0");
        push_u32(&mut st, &mut pos, FDT_PROP);
        push_u32(&mut st, &mut pos, 16);
        push_u32(&mut st, &mut pos, off_reg);
        push_u32(&mut st, &mut pos, 0);
        push_u32(&mut st, &mut pos, 0x0905_0000);
        push_u32(&mut st, &mut pos, 0);
        push_u32(&mut st, &mut pos, 0x0002_0000);
        push_u32(&mut st, &mut pos, FDT_END_NODE);

        // Child 2: nested bus `soc` with #address-cells=1, #size-cells=1 containing `iommu@30100000`
        push_u32(&mut st, &mut pos, FDT_BEGIN_NODE);
        push_bytes_padded(&mut st, &mut pos, b"soc\0");
        push_u32(&mut st, &mut pos, FDT_PROP);
        push_u32(&mut st, &mut pos, 4);
        push_u32(&mut st, &mut pos, off_ac);
        push_u32(&mut st, &mut pos, 1);
        push_u32(&mut st, &mut pos, FDT_PROP);
        push_u32(&mut st, &mut pos, 4);
        push_u32(&mut st, &mut pos, off_sc);
        push_u32(&mut st, &mut pos, 1);

        push_u32(&mut st, &mut pos, FDT_BEGIN_NODE);
        push_bytes_padded(&mut st, &mut pos, b"iommu@30100000\0");
        push_u32(&mut st, &mut pos, FDT_PROP);
        push_u32(&mut st, &mut pos, 12);
        push_u32(&mut st, &mut pos, off_compat);
        push_bytes_padded(&mut st, &mut pos, b"riscv,iommu\0");
        push_u32(&mut st, &mut pos, FDT_PROP);
        push_u32(&mut st, &mut pos, 8);
        push_u32(&mut st, &mut pos, off_reg);
        push_u32(&mut st, &mut pos, 0x3010_0000);
        push_u32(&mut st, &mut pos, 0x0000_4000);
        push_u32(&mut st, &mut pos, FDT_END_NODE);

        push_u32(&mut st, &mut pos, FDT_END_NODE); // end soc
        push_u32(&mut st, &mut pos, FDT_END_NODE); // end root
        push_u32(&mut st, &mut pos, FDT_END);

        let off_struct = 40usize;
        let off_strings = off_struct + pos;
        let totalsize = off_strings + strings.len();

        let mut hdr = [0u8; 40];
        hdr[0..4].copy_from_slice(&FDT_MAGIC.to_be_bytes());
        hdr[4..8].copy_from_slice(&(totalsize as u32).to_be_bytes());
        hdr[8..12].copy_from_slice(&(off_struct as u32).to_be_bytes());
        hdr[12..16].copy_from_slice(&(off_strings as u32).to_be_bytes());
        hdr[20..24].copy_from_slice(&17u32.to_be_bytes()); // version 17
        hdr[24..28].copy_from_slice(&16u32.to_be_bytes()); // last_comp_version
        hdr[32..36].copy_from_slice(&(strings.len() as u32).to_be_bytes());
        hdr[36..40].copy_from_slice(&(pos as u32).to_be_bytes());

        write_mock_phys(dtb_pa, &hdr);
        write_mock_phys(dtb_pa + (off_struct as u64), &st[..pos]);
        write_mock_phys(dtb_pa + (off_strings as u64), strings);

        let mut gate = IommuDmaGate::new();
        let rep = gate
            .discover_from_firmware::<MockHal>(None, Some(dtb_pa))
            .expect("FDT SMMUv3 + RISC-V IOMMU discovery failed");
        assert!(rep.fdt_valid);
        assert_eq!(rep.units_found, 2);
        assert_eq!(gate.units()[0].kind, IommuKind::ArmSmmuV3);
        assert_eq!(gate.units()[0].mmio_base, 0x0905_0000);
        assert_eq!(gate.units()[0].mmio_size, 0x0002_0000);
        assert_eq!(gate.units()[1].kind, IommuKind::RiscvIommu);
        assert_eq!(gate.units()[1].mmio_base, 0x3010_0000);
        assert_eq!(gate.units()[1].mmio_size, 0x0000_4000);
    }

    #[test]
    fn verify_step12a_default_deny_dma_protected_secret_isolation_and_lockdown() {
        let _b = BOOT_TEST_MUTEX.lock();
        let mut rt = KERNEL_RUNTIME.lock();
        rt.reset();

        let mut gate = IommuDmaGate::new();
        // 登記受保護區段：微核心映像與 VMO_SECRET_LOCKED 金鑰頁
        gate.register_protected_region(0x0010_0000, 0x0004_0000, ProtectedRegionKind::KernelImage)
            .unwrap();
        gate.register_protected_region(0x0200_0000, PAGE_4K, ProtectedRegionKind::SecretLockedVmo)
            .unwrap();

        let nvme_dev_id: u32 = 0x0000_0100; // PCI Bus 0, Dev 2, Fn 0

        // 1. Default-Deny：未建立 Domain 前任何 DMA 請求必遭阻斷
        assert_eq!(
            gate.check_dma_access(nvme_dev_id, 0x0040_0000, 4096, false),
            Err(IommuError::DefaultDenyBlocked)
        );

        let full_rights = CapRights::READ
            .union(CapRights::WRITE)
            .union(CapRights::DERIVE)
            .union(CapRights::GRANT)
            .union(CapRights::REVOKE);
        let (dom_id, root_dom_cap) = gate
            .create_domain_for_device(&mut rt.cspaces[0], nvme_dev_id, full_rights)
            .unwrap();
        let readonly_dom_cap = rt.cspaces[0].derive(root_dom_cap, CapRights::READ).unwrap();
        let driver_dom_cap = {
            let (left, right) = rt.cspaces.split_at_mut(1);
            transfer_cap(
                &left[0],
                &mut right[0],
                root_dom_cap,
                CapRights::READ.union(CapRights::WRITE),
            )
            .unwrap()
        };

        // 2. 唯讀控制碼無權建立 DMA 映射
        assert_eq!(
            gate.grant_dma_mapping(
                &rt.cspaces[0],
                readonly_dom_cap,
                0x0040_0000,
                0x0300_0000,
                PAGE_4K,
                DmaPerms::READ_WRITE,
            ),
            Err(IommuError::UnauthorizedCapability)
        );

        // 3. 即使持有合法驅動控制碼，嘗試映射 VMO_SECRET_LOCKED 或核心映像必觸發 ProtectedMemoryViolation
        assert_eq!(
            gate.grant_dma_mapping(
                &rt.cspaces[1],
                driver_dom_cap,
                0x0040_0000,
                0x0200_0000,
                PAGE_4K,
                DmaPerms::READ,
            ),
            Err(IommuError::ProtectedMemoryViolation)
        );
        assert_eq!(
            gate.grant_dma_mapping(
                &rt.cspaces[1],
                driver_dom_cap,
                0x0040_0000,
                0x0011_0000,
                PAGE_4K,
                DmaPerms::READ,
            ),
            Err(IommuError::ProtectedMemoryViolation)
        );

        // 4. 合法 DMA 緩衝區 (0x0300_0000, 只讀權限) 授權成功，但寫入與越界存取必被攔截
        gate.grant_dma_mapping(
            &rt.cspaces[1],
            driver_dom_cap,
            0x0040_0000,
            0x0300_0000,
            PAGE_4K,
            DmaPerms::READ,
        )
        .unwrap();
        assert_eq!(
            gate.check_dma_access(nvme_dev_id, 0x0040_0100, 256, false),
            Ok(0x0300_0100)
        );
        assert_eq!(
            gate.check_dma_access(nvme_dev_id, 0x0040_0100, 256, true),
            Err(IommuError::DefaultDenyBlocked)
        );
        assert_eq!(
            gate.check_dma_access(nvme_dev_id, 0x0040_0F00, 512, false),
            Err(IommuError::DefaultDenyBlocked)
        );

        // 5. 撤銷 Domain 後，IOTLB 世代遞增、既有映射清空，且跨進程舊控制碼因世代輪換失效
        let prev_iotlb = gate.iotlb_invalidation_epoch();
        let revoked_caps = gate
            .revoke_domain(&mut rt.cspaces[0], root_dom_cap, dom_id)
            .unwrap();
        assert_eq!(revoked_caps, 2);
        assert_eq!(gate.iotlb_invalidation_epoch(), prev_iotlb + 1);
        assert_eq!(
            gate.check_dma_access(nvme_dev_id, 0x0040_0100, 256, false),
            Err(IommuError::DefaultDenyBlocked)
        );
        assert_eq!(
            gate.grant_dma_mapping(
                &rt.cspaces[1],
                driver_dom_cap,
                0x0040_0000,
                0x0300_0000,
                PAGE_4K,
                DmaPerms::READ,
            ),
            Err(IommuError::DomainNotFound)
        );

        // 6. 驗證 MDM 緊急 Lockdown 全面封鎖所有裝置建立 Domain
        gate.enter_lockdown();
        assert_eq!(gate.policy_mode(), DmaPolicyMode::LockdownAllBlocked);
        assert_eq!(
            gate.create_domain_for_device(&mut rt.cspaces[0], nvme_dev_id, full_rights),
            Err(IommuError::DefaultDenyBlocked)
        );

        rt.reset();
    }

    #[test]
    fn verify_step12b_boot_handoff_discovery_and_live_default_deny_gate() {
        use kernel_hal::{PhysAccessStrategy, PhysMemRegion};

        let rsdp_pa: PhysAddr = 0x01A8_0000;
        let xsdt_pa: PhysAddr = 0x01A8_1000;
        let dmar_pa: PhysAddr = 0x01A8_2000;
        for &pa in &[rsdp_pa, xsdt_pa, dmar_pa] {
            MockHal::with_phys_frame_mut(pa, 12, |b| b.fill(0)).unwrap();
        }

        let mut dmar = [0u8; 64];
        dmar[0..4].copy_from_slice(b"DMAR");
        dmar[4..8].copy_from_slice(&64u32.to_le_bytes());
        dmar[36] = 38;
        dmar[48..50].copy_from_slice(&0u16.to_le_bytes());
        dmar[50..52].copy_from_slice(&16u16.to_le_bytes());
        dmar[52] = 0x01;
        dmar[56..64].copy_from_slice(&0xFED9_0000u64.to_le_bytes());
        acpi_fix_checksum(&mut dmar, 9);
        write_mock_phys(dmar_pa, &dmar);

        let mut xsdt = [0u8; 44];
        xsdt[0..4].copy_from_slice(b"XSDT");
        xsdt[4..8].copy_from_slice(&44u32.to_le_bytes());
        xsdt[36..44].copy_from_slice(&dmar_pa.to_le_bytes());
        acpi_fix_checksum(&mut xsdt, 9);
        write_mock_phys(xsdt_pa, &xsdt);

        let mut rsdp = [0u8; 36];
        rsdp[0..8].copy_from_slice(b"RSD PTR ");
        rsdp[15] = 2;
        rsdp[20..24].copy_from_slice(&36u32.to_le_bytes());
        rsdp[24..32].copy_from_slice(&xsdt_pa.to_le_bytes());
        acpi_fix_checksum(&mut rsdp[..20], 8);
        acpi_fix_checksum(&mut rsdp, 32);
        write_mock_phys(rsdp_pa, &rsdp);

        let regions = [
            PhysMemRegion {
                base: 0x0010_0000,
                len: 0x0004_0000,
                kind: PhysRegionKind::KernelAndModules,
            },
            PhysMemRegion {
                base: 0xFD00_0000,
                len: 0x0030_0000,
                kind: PhysRegionKind::Framebuffer,
            },
        ];

        let handoff = BootHandOff {
            protocol: kernel_hal::BootProtocolKind::MockTest,
            io_bus_hint: kernel_hal::BootIoBusHint::AutoProbe,
            phys_strategy: PhysAccessStrategy::LinearHhdm { base_offset: 0 },
            memory_map: &regions,
            framebuffer: None,
            acpi_rsdp_phys: Some(rsdp_pa),
            dtb_phys: None,
            font_modules: &[],
            package_modules: &[],
        };

        let rep = run_step12b_iommu_boot_test::<MockHal>(&handoff)
            .expect("Step 12B IOMMU boot self-test failed");
        assert!(rep.acpi_rsdp_valid);
        assert!(!rep.fdt_valid);
        assert_eq!(rep.units_found, 1);
        assert_eq!(rep.primary_kind, Some(IommuKind::IntelVtd));
        assert_eq!(rep.primary_mmio_base, 0xFED9_0000);
        assert_eq!(rep.policy_mode, DmaPolicyMode::DefaultDenyEnforced);
        assert_eq!(rep.protected_regions, 3);
        assert!(rep.default_deny_blocked);
        assert!(rep.protected_secret_blocked);
        assert_eq!(rep.revoked_domain_caps, 2);
        assert!(rep.lockdown_verified);
    }

}
