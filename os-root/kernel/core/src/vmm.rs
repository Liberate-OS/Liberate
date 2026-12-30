// kernel/core/src/vmm.rs
// 100% 零 unsafe：繼承自 kernel/core 頂層 #![forbid(unsafe_code)]

extern crate alloc;

use kernel_hal::{ArchHal, ArchMmuMode, HalError, PhysAddr};

pub const PAGE_4K: u64 = 4096;
pub const PAGE_16K: u64 = 16384;

/// 高半核心專用動態 MMIO 與自檢別名區（同時位於 x86_64、AArch64 39/48-bit 與 RISC-V Sv39/48 合法高半空間）
pub const ARM64_PL011_PHYS: PhysAddr = 0x0900_0000;
pub const ARM64_PL011_VADDR: u64 = 0xFFFF_FFFF_C000_0000;
pub const VMM_TEST_ALIAS_A: u64 = 0xFFFF_FFFF_C001_0000;
pub const VMM_TEST_ALIAS_B: u64 = 0xFFFF_FFFF_C002_0000;

pub const MAX_VMOS: usize = 16;
pub const MAX_FRAMES_PER_VMO: usize = 8;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum VmmError {
    Unaligned,
    ZeroPageForbidden,
    OutOfBounds,
    Overlap,
    OutOfMemory,
    TableFull,
    InvalidVmo,
    NotMapped,
    HugePageConflict,
    UnsupportedMode,
    Hal(HalError),
}

impl From<HalError> for VmmError {
    fn from(e: HalError) -> Self {
        Self::Hal(e)
    }
}

/// 頁表實體頁配置器介面（由 PMM 轉接實作）
pub trait FrameAllocator {
    fn alloc_frame_4k(&mut self) -> Option<PhysAddr>;
    fn free_frame_4k(&mut self, paddr: PhysAddr);
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PageGranule {
    Page4K,
    Page16K,
}

impl PageGranule {
    pub const fn size(self) -> u64 {
        match self {
            Self::Page4K => PAGE_4K,
            Self::Page16K => PAGE_16K,
        }
    }

    pub const fn subpages_4k(self) -> usize {
        match self {
            Self::Page4K => 1,
            Self::Page16K => 4,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MapPerms(u16);

impl MapPerms {
    pub const NONE: Self = Self(0);
    pub const READ: Self = Self(1 << 0);
    pub const WRITE_COMBINE: Self = Self(1 << 6);
    pub const WRITE: Self = Self(1 << 1);
    pub const EXEC: Self = Self(1 << 2);
    pub const USER: Self = Self(1 << 3);
    pub const DEVICE_MMIO: Self = Self(1 << 4);
    pub const SECRET: Self = Self(1 << 5);

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn contains(self, flag: Self) -> bool {
        (self.0 & flag.0) == flag.0
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VmarFlags(u32);

impl VmarFlags {
    pub const NONE: Self = Self(0);
    /// 顯式解封 0x0 零頁（供 DOS IVT/BDA、6502 Zero Page、m68k Vector Table 使用）
    pub const ALLOW_ZERO_PAGE: Self = Self(1 << 0);

    pub const fn contains(self, flag: Self) -> bool {
        (self.0 & flag.0) == flag.0
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VmoId(pub usize);

struct VmoSlot {
    in_use: bool,
    frame_count: usize,
    frames: alloc::vec::Vec<PhysAddr>,
}


/// 虛擬記憶體物件表（同一 VMO 可多重映射至多個虛擬位址 Aliasing，動態容量無硬上限）
pub struct VmoTable {
    slots: alloc::vec::Vec<VmoSlot>,
}

impl VmoTable {
    pub const fn new() -> Self {
        Self {
            slots: alloc::vec::Vec::new(),
        }
    }

    pub fn reset(&mut self) {
        for slot in &mut self.slots {
            slot.in_use = false;
            slot.frame_count = 0;
            slot.frames.clear();
        }
    }

    pub fn create_from_frames(&mut self, frames: &[PhysAddr]) -> Result<VmoId, VmmError> {
        if frames.is_empty() {
            return Err(VmmError::InvalidVmo);
        }
        for &p in frames {
            if (p & (PAGE_4K - 1)) != 0 {
                return Err(VmmError::Unaligned);
            }
        }
        if let Some(i) = self.slots.iter().position(|s| !s.in_use) {
            let slot = &mut self.slots[i];
            slot.in_use = true;
            slot.frame_count = frames.len();
            slot.frames.clear();
            slot.frames.extend_from_slice(frames);
            return Ok(VmoId(i));
        }
        let i = self.slots.len();
        let mut vec = alloc::vec::Vec::with_capacity(frames.len());
        vec.extend_from_slice(frames);
        self.slots.push(VmoSlot {
            in_use: true,
            frame_count: frames.len(),
            frames: vec,
        });
        Ok(VmoId(i))
    }

    pub fn frame_at(&self, id: VmoId, page_index: usize) -> Result<PhysAddr, VmmError> {
        let slot = self.slots.get(id.0).ok_or(VmmError::InvalidVmo)?;
        if !slot.in_use || page_index >= slot.frame_count {
            return Err(VmmError::InvalidVmo);
        }
        Ok(slot.frames[page_index])
    }

    pub fn frame_count(&self, id: VmoId) -> Result<usize, VmmError> {
        let slot = self.slots.get(id.0).ok_or(VmmError::InvalidVmo)?;
        if !slot.in_use {
            return Err(VmmError::InvalidVmo);
        }
        Ok(slot.frame_count)
    }

    /// 釋放單一 VMO 槽位並選擇性將其底層 4KB 實體頁全數歸還予配置器（用於行程結束或 Crash 隔離回收）
    pub fn release_vmo<A: FrameAllocator>(
        &mut self,
        id: VmoId,
        alloc: Option<&mut A>,
    ) -> Result<usize, VmmError> {
        let slot = self.slots.get_mut(id.0).ok_or(VmmError::InvalidVmo)?;
        if !slot.in_use {
            return Err(VmmError::InvalidVmo);
        }
        let count = slot.frame_count;
        if let Some(a) = alloc {
            for i in 0..count {
                let pa = slot.frames[i];
                if pa != 0 {
                    a.free_frame_4k(pa);
                }
            }
        }
        slot.in_use = false;
        slot.frame_count = 0;
        slot.frames.clear();
        Ok(count)
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VmarMapping {
    pub active: bool,
    pub vaddr: u64,
    pub len: u64,
    pub vmo_id: VmoId,
    pub vmo_offset: u64,
    pub granule: PageGranule,
    pub perms: MapPerms,
}

impl VmarMapping {
    const fn empty() -> Self {
        Self {
            active: false,
            vaddr: 0,
            len: 0,
            vmo_id: VmoId(0),
            vmo_offset: 0,
            granule: PageGranule::Page4K,
            perms: MapPerms::READ,
        }
    }
}

/// 精準到單 Byte 之斷頁解析結果（供 6502/m68k MMIO 與自修改代碼追蹤使用）
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FaultResolution {
    pub vmo_id: VmoId,
    pub vmo_byte_offset: u64,
    pub mapping_base: u64,
    pub perms: MapPerms,
    pub granule: PageGranule,
}

/// 虛擬位址區間管理器（VMAR）
pub struct Vmar {
    base: u64,
    size: u64,
    flags: VmarFlags,
    mappings: alloc::vec::Vec<VmarMapping>,
}

impl Vmar {
    pub const fn new(base: u64, size: u64, flags: VmarFlags) -> Self {
        Self {
            base,
            size,
            flags,
            mappings: alloc::vec::Vec::new(),
        }
    }

    pub fn reset(&mut self, base: u64, size: u64, flags: VmarFlags) {
        self.base = base;
        self.size = size;
        self.flags = flags;
        self.mappings.clear();
    }

    /// 將連續實體顯存區間以 Write-Combining (嚴格 W^X) 掛載進使用者 VMAR（不消耗 4 頁 VmoSlot 上限）
    #[allow(clippy::too_many_arguments)]
    pub fn map_phys_wc_aperture<H: ArchHal, A: FrameAllocator>(
        &mut self,
        phys_base: PhysAddr,
        vaddr: u64,
        len: u64,
        perms: MapPerms,
        pt_root: PhysAddr,
        mode: VmmMmuMode,
        alloc: &mut A,
    ) -> Result<(), VmmError> {
        if len == 0
            || (vaddr & (PAGE_4K - 1)) != 0
            || (phys_base & (PAGE_4K - 1)) != 0
            || (len & (PAGE_4K - 1)) != 0
            || perms.contains(MapPerms::EXEC)
        {
            return Err(VmmError::InvalidVmo);
        }
        let end = vaddr.checked_add(len).ok_or(VmmError::InvalidVmo)?;
        if vaddr < self.base || end > self.base.saturating_add(self.size) || self.overlaps(vaddr, end) {
            return Err(VmmError::InvalidVmo);
        }
        if vaddr == 0 && !self.flags.contains(VmarFlags::ALLOW_ZERO_PAGE) {
            return Err(VmmError::InvalidVmo);
        }
        let slot_idx = if let Some(pos) = self.mappings.iter().position(|m| !m.active) {
            pos
        } else {
            let pos = self.mappings.len();
            self.mappings.push(VmarMapping::empty());
            pos
        };
        let pages = (len / PAGE_4K) as usize;
        let wc_perms = perms.union(MapPerms::WRITE_COMBINE);
        map_contiguous_wc_pages::<H, A>(
            pt_root,
            mode,
            vaddr,
            phys_base,
            pages,
            wc_perms.contains(MapPerms::USER),
            alloc,
        )?;
        let m = &mut self.mappings[slot_idx];
        m.active = true;
        m.vaddr = vaddr;
        m.len = len;
        m.vmo_id = VmoId(0);
        m.vmo_offset = 0;
        m.granule = PageGranule::Page4K;
        m.perms = wc_perms;
        Ok(())
    }

    pub fn query_perms(&self, vaddr: u64) -> Option<MapPerms> {
        for m in &self.mappings {
            if m.active && vaddr >= m.vaddr && vaddr < m.vaddr.saturating_add(m.len) {
                return Some(m.perms);
            }
        }
        None
    }

    fn overlaps(&self, start: u64, end: u64) -> bool {
        for m in &self.mappings {
            if !m.active {
                continue;
            }
            let m_end = m.vaddr.saturating_add(m.len);
            if start < m_end && end > m.vaddr {
                return true;
            }
        }
        false
    }

    #[allow(clippy::too_many_arguments)]
    pub fn map_vmo<H: ArchHal, A: FrameAllocator>(
        &mut self,
        vmos: &VmoTable,
        vmo_id: VmoId,
        vmo_offset: u64,
        vaddr: u64,
        len: u64,
        granule: PageGranule,
        perms: MapPerms,
        pt_root: PhysAddr,
        mode: ArchMmuMode,
        alloc: &mut A,
    ) -> Result<(), VmmError> {
        let gsize = granule.size();
        if len == 0 || (vaddr & (gsize - 1)) != 0 || (len & (gsize - 1)) != 0 || (vmo_offset & (PAGE_4K - 1)) != 0 {
            return Err(VmmError::Unaligned);
        }
        if vaddr < PAGE_4K && !self.flags.contains(VmarFlags::ALLOW_ZERO_PAGE) {
            return Err(VmmError::ZeroPageForbidden);
        }

        let end = vaddr.checked_add(len).ok_or(VmmError::OutOfBounds)?;
        let region_end = self.base.checked_add(self.size).ok_or(VmmError::OutOfBounds)?;
        if vaddr < self.base || end > region_end {
            return Err(VmmError::OutOfBounds);
        }
        if self.overlaps(vaddr, end) {
            return Err(VmmError::Overlap);
        }

        let slot_idx = if let Some(pos) = self.mappings.iter().position(|m| !m.active) {
            pos
        } else {
            let pos = self.mappings.len();
            self.mappings.push(VmarMapping::empty());
            pos
        };

        let total_4k_pages = (len / PAGE_4K) as usize;
        let base_page_idx = (vmo_offset / PAGE_4K) as usize;

        // 預先驗證所有 VMO 頁都存在，確保原子性
        for i in 0..total_4k_pages {
            let _ = vmos.frame_at(vmo_id, base_page_idx + i)?;
        }

        // 逐頁寫入硬體 4KB 頁表（Page16K 展開為 4 個連續 4KB 硬體 PTE）；失敗時自動回滾
        for i in 0..total_4k_pages {
            let paddr = vmos.frame_at(vmo_id, base_page_idx + i)?;
            let page_va = vaddr + (i as u64) * PAGE_4K;
            if let Err(e) = PageTableWalker::map_4k::<H, A>(pt_root, mode, page_va, paddr, perms, alloc) {
                for rev in 0..i {
                    let _ = PageTableWalker::unmap_4k::<H>(pt_root, mode, vaddr + (rev as u64) * PAGE_4K);
                }
                return Err(e);
            }
        }

        self.mappings[slot_idx] = VmarMapping {
            active: true,
            vaddr,
            len,
            vmo_id,
            vmo_offset,
            granule,
            perms,
        };
        Ok(())
    }

    /// 將外部持有之多頁 4KB 實體框切片（例如 64 頁視窗共享畫布）原子映射入本 VMAR；失敗自動回滾
    #[allow(clippy::too_many_arguments)]
    pub fn map_frame_slice<H: ArchHal, A: FrameAllocator>(
        &mut self,
        frames: &[PhysAddr],
        vaddr: u64,
        perms: MapPerms,
        pt_root: PhysAddr,
        mode: ArchMmuMode,
        alloc: &mut A,
    ) -> Result<(), VmmError> {
        if frames.is_empty() || (vaddr & (PAGE_4K - 1)) != 0 {
            return Err(VmmError::Unaligned);
        }
        if vaddr < PAGE_4K && !self.flags.contains(VmarFlags::ALLOW_ZERO_PAGE) {
            return Err(VmmError::ZeroPageForbidden);
        }
        for &p in frames {
            if p == 0 || (p & (PAGE_4K - 1)) != 0 {
                return Err(VmmError::Unaligned);
            }
        }
        let len = (frames.len() as u64)
            .checked_mul(PAGE_4K)
            .ok_or(VmmError::OutOfBounds)?;
        let end = vaddr.checked_add(len).ok_or(VmmError::OutOfBounds)?;
        let region_end = self
            .base
            .checked_add(self.size)
            .ok_or(VmmError::OutOfBounds)?;
        if vaddr < self.base || end > region_end {
            return Err(VmmError::OutOfBounds);
        }
        if self.overlaps(vaddr, end) {
            return Err(VmmError::Overlap);
        }
        let slot_idx = if let Some(pos) = self.mappings.iter().position(|m| !m.active) {
            pos
        } else {
            let pos = self.mappings.len();
            self.mappings.push(VmarMapping::empty());
            pos
        };

        for (i, &paddr) in frames.iter().enumerate() {
            let page_va = vaddr + (i as u64) * PAGE_4K;
            if let Err(e) =
                PageTableWalker::map_4k::<H, A>(pt_root, mode, page_va, paddr, perms, alloc)
            {
                for rev in 0..i {
                    let _ = PageTableWalker::unmap_4k::<H>(
                        pt_root,
                        mode,
                        vaddr + (rev as u64) * PAGE_4K,
                    );
                }
                return Err(e);
            }
        }

        self.mappings[slot_idx] = VmarMapping {
            active: true,
            vaddr,
            len,
            vmo_id: VmoId(usize::MAX),
            vmo_offset: 0,
            granule: PageGranule::Page4K,
            perms,
        };
        Ok(())
    }

    pub fn unmap<H: ArchHal>(
        &mut self,
        vaddr: u64,
        pt_root: PhysAddr,
        mode: ArchMmuMode,
    ) -> Result<(), VmmError> {
        let pos = self
            .mappings
            .iter()
            .position(|m| m.active && m.vaddr == vaddr)
            .ok_or(VmmError::NotMapped)?;
        let m = self.mappings[pos];
        let pages = (m.len / PAGE_4K) as usize;
        for i in 0..pages {
            let _ = PageTableWalker::unmap_4k::<H>(pt_root, mode, m.vaddr + (i as u64) * PAGE_4K);
        }
        self.mappings[pos].active = false;
        Ok(())
    }

    /// 卸載此 VMAR 內所有活躍映射（用於獨立 User-Space 行程終止或崩潰清理）
    pub fn unmap_all<H: ArchHal>(&mut self, pt_root: PhysAddr, mode: ArchMmuMode) {
        for pos in 0..self.mappings.len() {
            if !self.mappings[pos].active {
                continue;
            }
            let m = self.mappings[pos];
            let pages = (m.len / PAGE_4K) as usize;
            for i in 0..pages {
                let _ = PageTableWalker::unmap_4k::<H>(pt_root, mode, m.vaddr + (i as u64) * PAGE_4K);
            }
            self.mappings[pos].active = false;
        }
    }

    /// 依精準單 Byte 虛擬位址查詢所屬 VMO 與精確 Byte 偏移
    pub fn lookup_fault(&self, fault_vaddr: u64) -> Option<FaultResolution> {
        for m in &self.mappings {
            if !m.active {
                continue;
            }
            let end = m.vaddr.saturating_add(m.len);
            if fault_vaddr >= m.vaddr && fault_vaddr < end {
                return Some(FaultResolution {
                    vmo_id: m.vmo_id,
                    vmo_byte_offset: m.vmo_offset + (fault_vaddr - m.vaddr),
                    mapping_base: m.vaddr,
                    perms: m.perms,
                    granule: m.granule,
                });
            }
        }
        None
    }
}

/// 跨三大架構零 unsafe 多級頁表遍歷器
pub struct PageTableWalker;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TranslatedEntry {
    pub paddr: PhysAddr,
    pub raw_pte: u64,
}

impl PageTableWalker {
    fn free_branch_subtree<H: ArchHal, A: FrameAllocator>(
        table_pa: PhysAddr,
        level: u8,
        entry_limit: usize,
        mode: ArchMmuMode,
        alloc: &mut A,
    ) -> Result<usize, VmmError> {
        let mut freed = 0usize;
        if level >= 1 {
            for idx in 0..entry_limit {
                let pte = Self::read_pte::<H>(mode, table_pa, idx)?;
                if let Some(child_pa) = Self::decode_branch(mode, pte)? {
                    if level > 1 {
                        freed += Self::free_branch_subtree::<H, A>(
                            child_pa,
                            level - 1,
                            Self::entries_at_level(mode, level - 1),
                            mode,
                            alloc,
                        )?;
                    } else {
                        // level == 1 之 child_pa 為 L0/PT 葉頁表本身（其項目指向 VMO 資料頁而非頁表）
                        alloc.free_frame_4k(child_pa);
                        freed += 1;
                    }
                    Self::write_pte::<H>(mode, table_pa, idx, Self::empty_entry_value(mode, level))?;
                }
            }
        }
        alloc.free_frame_4k(table_pa);
        Ok(freed + 1)
    }

    /// 完整回收獨立 User-Space 行程之多級頁表實體框（保留共享高半核心區，絕不誤釋核心頁表）
    pub fn free_user_page_tables<H: ArchHal, A: FrameAllocator>(
        user_pt_root: PhysAddr,
        mode: ArchMmuMode,
        cloned_upper_half: bool,
        alloc: &mut A,
    ) -> Result<usize, VmmError> {
        let levels = Self::levels_of(mode)?;
        let root_limit = mode.user_root_entry_limit(cloned_upper_half);
        Self::free_branch_subtree::<H, A>(user_pt_root, levels - 1, root_limit, mode, alloc)
    }

    #[inline]
    fn entries_at_level(mode: ArchMmuMode, level: u8) -> usize {
        if matches!(mode, ArchMmuMode::S390xDat { .. }) {
            if level == 0 { 256 } else { 512 }
        } else {
            mode.entries_per_table()
        }
    }

    #[inline]
    fn empty_entry_value(mode: ArchMmuMode, level: u8) -> u64 {
        match mode {
            ArchMmuMode::S390xDat { .. } => {
                // IBM Z DAT 主動高位無效位：Page Table I=bit53 (0x400)，Segment/Region I=bit58 (0x20)
                if level == 0 {
                    0x0000_0000_0000_0400
                } else if level == 1 {
                    0x0000_0000_0000_0020
                } else {
                    // Region-3 Table Entry: I=1 (0x20) | TT=0b01 (0x04)
                    0x0000_0000_0000_0024
                }
            }
            _ => 0,
        }
    }

    fn zero_table_frame<H: ArchHal>(paddr: PhysAddr) -> Result<(), VmmError> {
        H::with_phys_frame_mut(paddr, 12, |buf| {
            buf.fill(0);
        })?;
        Ok(())
    }

    pub fn init_empty_table_frame<H: ArchHal>(
        mode: ArchMmuMode,
        paddr: PhysAddr,
        level: u8,
    ) -> Result<(), VmmError> {
        let empty = Self::empty_entry_value(mode, level);
        if empty == 0 {
            H::with_phys_frame_mut(paddr, 12, |buf| {
                buf.fill(0);
            })?;
            return Ok(());
        }
        let raw = if mode.is_big_endian_paging() {
            empty.to_be_bytes()
        } else {
            empty.to_le_bytes()
        };
        H::with_phys_frame_mut(paddr, 12, |buf| {
            for chunk in buf.chunks_exact_mut(8) {
                chunk.copy_from_slice(&raw);
            }
        })?;
        Ok(())
    }

    pub fn levels_of(mode: ArchMmuMode) -> Result<u8, VmmError> {
        match mode {
            ArchMmuMode::Riscv32Sv32 | ArchMmuMode::X86_32 => Ok(2),
            ArchMmuMode::S390xDat { levels } => {
                if (2..=3).contains(&levels) {
                    Ok(levels)
                } else {
                    Err(VmmError::UnsupportedMode)
                }
            }
            ArchMmuMode::X86_64 { levels, .. }
            | ArchMmuMode::Aarch64 { levels, .. }
            | ArchMmuMode::Riscv64 { levels }
            | ArchMmuMode::LoongArch64 { levels } => {
                if (3..=5).contains(&levels) {
                    Ok(levels)
                } else {
                    Err(VmmError::UnsupportedMode)
                }
            }
        }
    }

    #[inline]
    fn level_index(mode: ArchMmuMode, vaddr: u64, level: u8) -> usize {
        if matches!(mode, ArchMmuMode::S390xDat { .. }) {
            // IBM Z DAT: L0 PX=[19:12] (8-bit, 256), L1 SX=[30:20] (TL=0 -> 9-bit, 512), L2 RTX=[41:31] (TL=0 -> 9-bit, 512)
            match level {
                0 => ((vaddr >> 12) & 0xFF) as usize,
                1 => ((vaddr >> 20) & 0x1FF) as usize,
                _ => ((vaddr >> 31) & 0x1FF) as usize,
            }
        } else if mode.is_32bit_paging() {
            ((vaddr >> (12 + (level as u32) * 10)) & 0x3FF) as usize
        } else {
            ((vaddr >> (12 + (level as u32) * 9)) & 0x1FF) as usize
        }
    }

    fn read_pte<H: ArchHal>(mode: ArchMmuMode, table_paddr: PhysAddr, idx: usize) -> Result<u64, VmmError> {
        if mode.is_32bit_paging() {
            let off = idx * 4;
            let val = H::with_phys_frame_mut(table_paddr, 12, |buf| {
                u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as u64
            })?;
            Ok(val)
        } else {
            let off = idx * 8;
            let is_be = mode.is_big_endian_paging();
            let val = H::with_phys_frame_mut(table_paddr, 12, |buf| {
                let raw = [
                    buf[off],
                    buf[off + 1],
                    buf[off + 2],
                    buf[off + 3],
                    buf[off + 4],
                    buf[off + 5],
                    buf[off + 6],
                    buf[off + 7],
                ];
                if is_be { u64::from_be_bytes(raw) } else { u64::from_le_bytes(raw) }
            })?;
            Ok(val)
        }
    }

    fn write_pte<H: ArchHal>(mode: ArchMmuMode, table_paddr: PhysAddr, idx: usize, val: u64) -> Result<(), VmmError> {
        if mode.is_32bit_paging() {
            let off = idx * 4;
            let bytes = (val as u32).to_le_bytes();
            H::with_phys_frame_mut(table_paddr, 12, |buf| {
                buf[off..off + 4].copy_from_slice(&bytes);
            })?;
            Ok(())
        } else {
            let off = idx * 8;
            let bytes = if mode.is_big_endian_paging() {
                val.to_be_bytes()
            } else {
                val.to_le_bytes()
            };
            H::with_phys_frame_mut(table_paddr, 12, |buf| {
                buf[off..off + 8].copy_from_slice(&bytes);
            })?;
            Ok(())
        }
    }

    fn decode_branch(mode: ArchMmuMode, pte: u64) -> Result<Option<PhysAddr>, VmmError> {
        match mode {
            ArchMmuMode::X86_64 { .. } => {
                if (pte & 1) == 0 {
                    return Ok(None);
                }
                if (pte & (1 << 7)) != 0 {
                    return Err(VmmError::HugePageConflict);
                }
                Ok(Some(pte & 0x000F_FFFF_FFFF_F000))
            }
            ArchMmuMode::Aarch64 { .. } => {
                let kind = pte & 0b11;
                if kind == 0 {
                    return Ok(None);
                }
                if kind == 0b01 {
                    return Err(VmmError::HugePageConflict);
                }
                if kind != 0b11 {
                    return Err(VmmError::UnsupportedMode);
                }
                Ok(Some(pte & 0x0000_FFFF_FFFF_F000))
            }
            ArchMmuMode::Riscv64 { .. } => {
                if (pte & 1) == 0 {
                    return Ok(None);
                }
                if (pte & 0b1110) != 0 {
                    return Err(VmmError::HugePageConflict);
                }
                Ok(Some(((pte >> 10) & 0x0000_0FFF_FFFF_FFFF) << 12))
            }
            ArchMmuMode::LoongArch64 { .. } => {
                if (pte & (1u64 << 6)) != 0 {
                    return Err(VmmError::HugePageConflict);
                }
                let child = pte & 0x0000_FFFF_FFFF_F000;
                if child == 0 { Ok(None) } else { Ok(Some(child)) }
            }
            ArchMmuMode::Riscv32Sv32 => {
                if (pte & 1) == 0 {
                    return Ok(None);
                }
                if (pte & 0b1110) != 0 {
                    return Err(VmmError::HugePageConflict);
                }
                Ok(Some(((pte >> 10) & 0x003F_FFFF) << 12))
            }
            ArchMmuMode::X86_32 => {
                if (pte & 1) == 0 {
                    return Ok(None);
                }
                if (pte & (1 << 7)) != 0 {
                    return Err(VmmError::HugePageConflict);
                }
                Ok(Some(pte & 0xFFFF_F000))
            }
            ArchMmuMode::S390xDat { .. } => {
                // I (IBM bit 58 = 0x20): 1=Invalid, 0=Valid
                if (pte & 0x20) != 0 {
                    return Ok(None);
                }
                // FC (IBM bit 53 = 0x400): 1=Large 1MiB Segment/2GiB Region
                if (pte & 0x400) != 0 {
                    return Err(VmmError::HugePageConflict);
                }
                let tt = (pte >> 2) & 0b11;
                if tt == 0b00 {
                    // Segment Table Entry -> Page Table Origin (2KB aligned, we allocate 4KB aligned)
                    Ok(Some(pte & 0xFFFF_FFFF_FFFF_F800))
                } else {
                    // Region-3 Table Entry -> Segment Table Origin (4KB aligned)
                    Ok(Some(pte & 0xFFFF_FFFF_FFFF_F000))
                }
            }
        }
    }

    fn encode_branch(mode: ArchMmuMode, level: u8, child_paddr: PhysAddr, user: bool) -> u64 {
        match mode {
            ArchMmuMode::X86_64 { .. } => {
                let mut f = (1u64 << 0) | (1u64 << 1); // P | W
                if user {
                    f |= 1u64 << 2; // U
                }
                (child_paddr & 0x000F_FFFF_FFFF_F000) | f
            }
            ArchMmuMode::Aarch64 { .. } => (child_paddr & 0x0000_FFFF_FFFF_F000) | 0b11,
            ArchMmuMode::Riscv64 { .. } => (((child_paddr >> 12) & 0x0000_0FFF_FFFF_FFFF) << 10) | 1,
            ArchMmuMode::LoongArch64 { .. } => child_paddr & 0x0000_FFFF_FFFF_F000,
            ArchMmuMode::Riscv32Sv32 => (((child_paddr >> 12) & 0x003F_FFFF) << 10) | 1,
            ArchMmuMode::X86_32 => {
                let mut f = (1u64 << 0) | (1u64 << 1); // P | W
                if user {
                    f |= 1u64 << 2; // U
                }
                (child_paddr & 0xFFFF_F000) | f
            }
            ArchMmuMode::S390xDat { .. } => {
                if level >= 2 {
                    // Region-3 Table Entry: Segment Table Origin | I=0 | TT=0b01 (0x04) | TL=0b00 (4KB, 512 entries)
                    (child_paddr & 0xFFFF_FFFF_FFFF_F000) | 0x04
                } else {
                    // Segment Table Entry: Page Table Origin | FC=0 | P=0 | I=0 | TT=0b00
                    child_paddr & 0xFFFF_FFFF_FFFF_F000
                }
            }
        }
    }

    fn encode_leaf(mode: ArchMmuMode, paddr: PhysAddr, perms: MapPerms) -> u64 {
        match mode {
            ArchMmuMode::X86_64 { nx_enabled, .. } => {
                let mut f = (1u64 << 0) | (1u64 << 5); // P | A
                if perms.contains(MapPerms::WRITE) {
                    f |= (1u64 << 1) | (1u64 << 6); // W | D
                }
                if perms.contains(MapPerms::USER) {
                    f |= 1u64 << 2; // U
                }
                if perms.contains(MapPerms::DEVICE_MMIO) {
                    f |= (1u64 << 3) | (1u64 << 4); // PWT | PCD
                }
                if nx_enabled && !perms.contains(MapPerms::EXEC) {
                    f |= 1u64 << 63; // NX
                }
                (paddr & 0x000F_FFFF_FFFF_F000) | f
            }
            ArchMmuMode::Aarch64 {
                normal_attr_idx,
                device_attr_idx,
                ..
            } => {
                let attr_idx = if perms.contains(MapPerms::DEVICE_MMIO) {
                    device_attr_idx
                } else {
                    normal_attr_idx
                } as u64;

                let ap: u64 = match (perms.contains(MapPerms::USER), perms.contains(MapPerms::WRITE)) {
                    (false, true) => 0b00,  // EL1 RW
                    (false, false) => 0b10, // EL1 RO
                    (true, true) => 0b01,   // EL1/EL0 RW
                    (true, false) => 0b11,  // EL1/EL0 RO
                };

                // Device-nGnRnE 使用 Outer Shareable (0b10)，Normal WB 使用 Inner Shareable (0b11)
                let sh: u64 = if perms.contains(MapPerms::DEVICE_MMIO) {
                    0b10
                } else {
                    0b11
                };

                let mut f = 0b11u64 // Valid L3 Page
                    | ((attr_idx & 0x7) << 2)
                    | (ap << 6)
                    | (sh << 8)
                    | (1u64 << 10); // AF = 1

                if perms.contains(MapPerms::USER)
                    || !perms.contains(MapPerms::EXEC)
                    || perms.contains(MapPerms::DEVICE_MMIO)
                {
                    f |= 1u64 << 53; // PXN
                }
                if !perms.contains(MapPerms::USER)
                    || !perms.contains(MapPerms::EXEC)
                    || perms.contains(MapPerms::DEVICE_MMIO)
                {
                    f |= 1u64 << 54; // UXN
                }

                (paddr & 0x0000_FFFF_FFFF_F000) | f
            }
            ArchMmuMode::Riscv64 { .. } => {
                let mut f = (1u64 << 0) | (1u64 << 6); // V | A
                if perms.contains(MapPerms::READ) || perms.contains(MapPerms::WRITE) {
                    f |= 1u64 << 1; // R（RISC-V 禁止 W=1, R=0）
                }
                if perms.contains(MapPerms::WRITE) {
                    f |= (1u64 << 2) | (1u64 << 7); // W | D
                }
                if perms.contains(MapPerms::EXEC) {
                    f |= 1u64 << 3; // X
                }
                if perms.contains(MapPerms::USER) {
                    f |= 1u64 << 4; // U
                }
                (((paddr >> 12) & 0x0000_0FFF_FFFF_FFFF) << 10) | f
            }
            ArchMmuMode::LoongArch64 { .. } => {
                // V(0) | P(7)；可寫時設 D(1) | W(8)；MAT[5:4]: 0=SUC(MMIO), 1=CC(RAM), 2=WUC(WC)
                let mut f = (1u64 << 0) | (1u64 << 7);
                if perms.contains(MapPerms::WRITE) {
                    f |= (1u64 << 1) | (1u64 << 8);
                }
                if perms.contains(MapPerms::USER) {
                    f |= 0b11u64 << 2; // PLV3
                } else {
                    f |= 1u64 << 6; // Global kernel page
                }
                if perms.contains(MapPerms::DEVICE_MMIO) {
                    // MAT = 0 (_CACHE_SUC Strong-ordered UnCached)
                } else if perms.contains(MapPerms::WRITE_COMBINE) {
                    f |= 2u64 << 4; // MAT = 2 (_CACHE_WUC Weak-ordered Write-Combining)
                } else {
                    f |= 1u64 << 4; // MAT = 1 (_CACHE_CC Coherent Cached)
                }
                if !perms.contains(MapPerms::READ)
                    && !perms.contains(MapPerms::WRITE)
                    && !perms.contains(MapPerms::EXEC)
                {
                    f |= 1u64 << 61; // NR
                }
                if !perms.contains(MapPerms::EXEC)
                    || perms.contains(MapPerms::DEVICE_MMIO)
                    || perms.contains(MapPerms::WRITE_COMBINE)
                {
                    f |= 1u64 << 62; // NX
                }
                (paddr & 0x0000_FFFF_FFFF_F000) | f
            }
            ArchMmuMode::Riscv32Sv32 => {
                let mut f = (1u64 << 0) | (1u64 << 6); // V | A
                if perms.contains(MapPerms::READ) || perms.contains(MapPerms::WRITE) {
                    f |= 1u64 << 1; // R
                }
                if perms.contains(MapPerms::WRITE) {
                    f |= (1u64 << 2) | (1u64 << 7); // W | D
                }
                if perms.contains(MapPerms::EXEC) && !perms.contains(MapPerms::DEVICE_MMIO) {
                    f |= 1u64 << 3; // X
                }
                if perms.contains(MapPerms::USER) {
                    f |= 1u64 << 4; // U
                }
                (((paddr >> 12) & 0x003F_FFFF) << 10) | f
            }
            ArchMmuMode::X86_32 => {
                let mut f = (1u64 << 0) | (1u64 << 5); // P | A
                if perms.contains(MapPerms::WRITE) {
                    f |= (1u64 << 1) | (1u64 << 6); // W | D
                }
                if perms.contains(MapPerms::USER) {
                    f |= 1u64 << 2; // U
                }
                if perms.contains(MapPerms::DEVICE_MMIO) {
                    f |= (1u64 << 3) | (1u64 << 4); // PWT | PCD
                } else if perms.contains(MapPerms::WRITE_COMBINE) {
                    f |= 1u64 << 3; // PWT=1, PCD=0 -> PA1 WC
                }
                (paddr & 0xFFFF_F000) | f
            }
            ArchMmuMode::S390xDat { .. } => {
                // IBM Z Page Table Entry: PFRA[63:12] | I=0 (valid) | P=bit54 (0x200, read-only if !WRITE)
                let mut f = 0u64;
                if !perms.contains(MapPerms::WRITE) {
                    f |= 0x200; // DAT-Protection bit P=1 (read-only)
                }
                (paddr & 0xFFFF_FFFF_FFFF_F000) | f
            }
        }
    }

    fn decode_leaf(mode: ArchMmuMode, pte: u64) -> Option<PhysAddr> {
        match mode {
            ArchMmuMode::X86_64 { .. } => {
                if (pte & 1) == 0 { None } else { Some(pte & 0x000F_FFFF_FFFF_F000) }
            }
            ArchMmuMode::Aarch64 { .. } | ArchMmuMode::LoongArch64 { .. } => {
                let ok = if matches!(mode, ArchMmuMode::Aarch64 { .. }) {
                    (pte & 0b11) == 0b11
                } else {
                    (pte & 1) != 0
                };
                if !ok { None } else { Some(pte & 0x0000_FFFF_FFFF_F000) }
            }
            ArchMmuMode::Riscv64 { .. } => {
                if (pte & 1) == 0 || (pte & 0b1110) == 0 {
                    None
                } else {
                    Some(((pte >> 10) & 0x0000_0FFF_FFFF_FFFF) << 12)
                }
            }
            ArchMmuMode::Riscv32Sv32 => {
                if (pte & 1) == 0 || (pte & 0b1110) == 0 {
                    None
                } else {
                    Some(((pte >> 10) & 0x003F_FFFF) << 12)
                }
            }
            ArchMmuMode::X86_32 => {
                if (pte & 1) == 0 { None } else { Some(pte & 0xFFFF_F000) }
            }
            ArchMmuMode::S390xDat { .. } => {
                // IBM Z Page Table Entry: I (IBM bit 53 = 0x400) == 0 表示有效
                if (pte & 0x400) != 0 { None } else { Some(pte & 0xFFFF_FFFF_FFFF_F000) }
            }
        }
    }

    /// 由硬體葉節點 PTE 還原權限位元（供動態 `brk`/`mmap`/`mprotect` 跨頁檢核使用）
    pub fn decode_leaf_perms(mode: ArchMmuMode, pte: u64) -> Option<MapPerms> {
        match mode {
            ArchMmuMode::X86_64 { nx_enabled, .. } => {
                if (pte & 1) == 0 {
                    return None;
                }
                let mut p = MapPerms::READ;
                if (pte & (1 << 1)) != 0 {
                    p = p.union(MapPerms::WRITE);
                }
                if (pte & (1 << 2)) != 0 {
                    p = p.union(MapPerms::USER);
                }
                if !nx_enabled || (pte & (1u64 << 63)) == 0 {
                    p = p.union(MapPerms::EXEC);
                }
                Some(p)
            }
            ArchMmuMode::Aarch64 { .. } => {
                if (pte & 0b11) != 0b11 {
                    return None;
                }
                let mut p = MapPerms::READ;
                let ap = (pte >> 6) & 0b11;
                let is_user = ap == 0b01 || ap == 0b11;
                if is_user {
                    p = p.union(MapPerms::USER);
                }
                if ap == 0b00 || ap == 0b01 {
                    p = p.union(MapPerms::WRITE);
                }
                let xn = if is_user {
                    (pte & (1u64 << 54)) != 0
                } else {
                    (pte & (1u64 << 53)) != 0
                };
                if !xn {
                    p = p.union(MapPerms::EXEC);
                }
                Some(p)
            }
            ArchMmuMode::Riscv64 { .. } | ArchMmuMode::Riscv32Sv32 => {
                if (pte & 1) == 0 || (pte & 0b1110) == 0 {
                    return None;
                }
                let mut p = MapPerms::NONE;
                if (pte & (1 << 1)) != 0 {
                    p = p.union(MapPerms::READ);
                }
                if (pte & (1 << 2)) != 0 {
                    p = p.union(MapPerms::WRITE);
                }
                if (pte & (1 << 3)) != 0 {
                    p = p.union(MapPerms::EXEC);
                }
                if (pte & (1 << 4)) != 0 {
                    p = p.union(MapPerms::USER);
                }
                Some(p)
            }
            ArchMmuMode::LoongArch64 { .. } => {
                if (pte & 1) == 0 {
                    return None;
                }
                let mut p = MapPerms::NONE;
                if (pte & (1u64 << 61)) == 0 {
                    p = p.union(MapPerms::READ);
                }
                if (pte & (1u64 << 8)) != 0 {
                    p = p.union(MapPerms::WRITE);
                }
                if ((pte >> 2) & 0b11) == 0b11 {
                    p = p.union(MapPerms::USER);
                }
                if (pte & (1u64 << 62)) == 0 {
                    p = p.union(MapPerms::EXEC);
                }
                Some(p)
            }
            ArchMmuMode::X86_32 => {
                if (pte & 1) == 0 {
                    return None;
                }
                let mut p = MapPerms::READ.union(MapPerms::EXEC);
                if (pte & (1 << 1)) != 0 {
                    p = p.union(MapPerms::WRITE);
                }
                if (pte & (1 << 2)) != 0 {
                    p = p.union(MapPerms::USER);
                }
                Some(p)
            }
            ArchMmuMode::S390xDat { .. } => {
                if (pte & 0x400) != 0 {
                    return None;
                }
                let mut p = MapPerms::USER.union(MapPerms::READ).union(MapPerms::EXEC);
                if (pte & 0x200) == 0 {
                    p = p.union(MapPerms::WRITE);
                }
                Some(p)
            }
        }
    }

    /// 查詢動態高區（`>= 0x00D4_0000` 且 `< user_space_limit`）之使用者態頁表有效權限
    pub fn lookup_dynamic_user_perms<H: ArchHal>(
        root_paddr: PhysAddr,
        mode: ArchMmuMode,
        vaddr: u64,
    ) -> Option<MapPerms> {
        const DYN_MIN_VA: u64 =
            abi::ipc_proto::USER_ABI_HEAP_VADDR + abi::ipc_proto::USER_ABI_HEAP_SIZE;
        let limit = crate::usermode::user_space_limit_for_mode(mode);
        if root_paddr == 0 || vaddr < DYN_MIN_VA || vaddr >= limit {
            return None;
        }
        let tr = Self::translate::<H>(root_paddr, mode, vaddr).ok()?;
        let perms = Self::decode_leaf_perms(mode, tr.raw_pte)?;
        if perms.contains(MapPerms::USER) {
            Some(perms)
        } else {
            None
        }
    }

    /// 映射單一 4KB 頁（自動配置並清零缺失嘅中間頁表，無嵌套實體頁鎖）
    pub fn map_4k<H: ArchHal, A: FrameAllocator>(
        root_paddr: PhysAddr,
        mode: ArchMmuMode,
        vaddr: u64,
        paddr: PhysAddr,
        perms: MapPerms,
        alloc: &mut A,
    ) -> Result<(), VmmError> {
        if (root_paddr & (PAGE_4K - 1)) != 0 || (vaddr & (PAGE_4K - 1)) != 0 || (paddr & (PAGE_4K - 1)) != 0 {
            return Err(VmmError::Unaligned);
        }
        if mode.is_32bit_paging() && (vaddr >> 32) != 0 {
            return Err(VmmError::OutOfBounds);
        }
        if matches!(mode, ArchMmuMode::Riscv32Sv32) && (paddr >> 34) != 0 {
            return Err(VmmError::OutOfBounds);
        }
        if matches!(mode, ArchMmuMode::X86_32) && (paddr >> 32) != 0 {
            return Err(VmmError::OutOfBounds);
        }
        let levels = Self::levels_of(mode)?;
        let mut table = root_paddr;

        for level in (1..levels).rev() {
            let idx = Self::level_index(mode, vaddr, level);
            let pte = Self::read_pte::<H>(mode, table, idx)?;
            let next_table = match Self::decode_branch(mode, pte)? {
                Some(child) => {
                    // x86_64 / x86_32 若子樹新增 User 映射，同步補上中間層 U 位元
                    if matches!(mode, ArchMmuMode::X86_64 { .. } | ArchMmuMode::X86_32)
                        && perms.contains(MapPerms::USER)
                        && (pte & (1 << 2)) == 0
                    {
                        Self::write_pte::<H>(mode, table, idx, pte | (1 << 2))?;
                    }
                    child
                }
                None => {
                    let fresh = alloc.alloc_frame_4k().ok_or(VmmError::OutOfMemory)?;
                    Self::init_empty_table_frame::<H>(mode, fresh, level - 1)?;
                    let branch = Self::encode_branch(mode, level, fresh, perms.contains(MapPerms::USER));
                    Self::write_pte::<H>(mode, table, idx, branch)?;
                    fresh
                }
            };
            table = next_table;
        }

        let leaf_idx = Self::level_index(mode, vaddr, 0);
        let leaf = Self::encode_leaf(mode, paddr, perms);
        Self::write_pte::<H>(mode, table, leaf_idx, leaf)?;
        if matches!(mode, ArchMmuMode::S390xDat { .. }) {
            // IBM Z: User 頁用 ACC=8 (0x80)，Supervisor 頁用 ACC=0 + Fetch-Protect F=1 (0x08)
            let skey = if perms.contains(MapPerms::USER) { 0x80 } else { 0x08 };
            H::set_page_storage_key(paddr, skey);
        }
        H::tlb_flush_page(vaddr);
        Ok(())
    }

    pub fn unmap_4k<H: ArchHal>(
        root_paddr: PhysAddr,
        mode: ArchMmuMode,
        vaddr: u64,
    ) -> Result<PhysAddr, VmmError> {
        if (vaddr & (PAGE_4K - 1)) != 0 {
            return Err(VmmError::Unaligned);
        }
        if mode.is_32bit_paging() && (vaddr >> 32) != 0 {
            return Err(VmmError::OutOfBounds);
        }
        let levels = Self::levels_of(mode)?;
        let mut table = root_paddr;
        for level in (1..levels).rev() {
            let idx = Self::level_index(mode, vaddr, level);
            let pte = Self::read_pte::<H>(mode, table, idx)?;
            table = Self::decode_branch(mode, pte)?.ok_or(VmmError::NotMapped)?;
        }
        let leaf_idx = Self::level_index(mode, vaddr, 0);
        let old = Self::read_pte::<H>(mode, table, leaf_idx)?;
        let old_paddr = Self::decode_leaf(mode, old).ok_or(VmmError::NotMapped)?;
        Self::write_pte::<H>(mode, table, leaf_idx, Self::empty_entry_value(mode, 0))?;
        H::tlb_flush_page(vaddr);
        Ok(old_paddr)
    }

    pub fn translate<H: ArchHal>(
        root_paddr: PhysAddr,
        mode: ArchMmuMode,
        vaddr: u64,
    ) -> Result<TranslatedEntry, VmmError> {
        if mode.is_32bit_paging() && (vaddr >> 32) != 0 {
            return Err(VmmError::OutOfBounds);
        }
        let levels = Self::levels_of(mode)?;
        let mut table = root_paddr;
        for level in (1..levels).rev() {
            let idx = Self::level_index(mode, vaddr, level);
            let pte = Self::read_pte::<H>(mode, table, idx)?;
            table = Self::decode_branch(mode, pte)?.ok_or(VmmError::NotMapped)?;
        }
        let leaf_idx = Self::level_index(mode, vaddr, 0);
        let raw_pte = Self::read_pte::<H>(mode, table, leaf_idx)?;
        let frame = Self::decode_leaf(mode, raw_pte).ok_or(VmmError::NotMapped)?;
        Ok(TranslatedEntry {
            paddr: frame + (vaddr & (PAGE_4K - 1)),
            raw_pte,
        })
    }
}

#[derive(Copy, Clone, Debug)]
pub struct VmmBootReport {
    pub pl011_mapped_device_ngnrne: bool,
    pub zero_page_blocked_default: bool,
    pub zero_page_allowed_verified: bool,
    pub hybrid_16k_verified: bool,
    pub live_alias_verified: bool,
    pub fault_byte_offset: u64,
}

/// 開機 VMM 自檢：於 ARM64 正式映射 PL011 Device-nGnRnE，並於三大架構驗證零頁、16KB 與硬體 Aliasing


pub type VmmMmuMode = ArchMmuMode;
pub const AARCH64_MAIR_WC_ATTR_IDX: u64 = 2;

fn walk_and_patch_4k<H: ArchHal>(
    pt_root: PhysAddr,
    vaddr: u64,
    shifts: &[u32],
    arch_kind: u8,
) -> Result<(), VmmError> {
    let mut table = pt_root;
    for (i, &sh) in shifts.iter().enumerate() {
        let idx = ((vaddr >> sh) & 0x1FF) as usize;
        let off = idx * 8;
        let is_leaf = i + 1 == shifts.len();
        if !is_leaf {
            let entry = H::with_phys_frame_mut(table, 12, |buf| {
                u64::from_le_bytes([
                    buf[off], buf[off + 1], buf[off + 2], buf[off + 3],
                    buf[off + 4], buf[off + 5], buf[off + 6], buf[off + 7],
                ])
            })
            .map_err(VmmError::Hal)?;
            let valid = match arch_kind {
                1 => (entry & 1) != 0,
                2 => (entry & 0b11) == 0b11,
                _ => (entry & 1) != 0 && (entry & 0b1110) == 0,
            };
            if !valid {
                return Err(VmmError::InvalidVmo);
            }
            table = match arch_kind {
                1 => entry & 0x000F_FFFF_FFFF_F000,
                2 => entry & 0x0000_FFFF_FFFF_F000,
                _ => ((entry >> 10) & 0x0FFF_FFFF_FFFF) << 12,
            };
        } else {
            H::with_phys_frame_mut(table, 12, |buf| {
                let mut pte = u64::from_le_bytes([
                    buf[off], buf[off + 1], buf[off + 2], buf[off + 3],
                    buf[off + 4], buf[off + 5], buf[off + 6], buf[off + 7],
                ]);
                match arch_kind {
                    1 => {
                        // x86_64: PWT=1 (bit 3), PCD=0 (bit 4), PAT=0 (bit 7) -> IA32_PAT PA1 (0x01 WC), NX=1
                        pte = (pte & !((1u64 << 4) | (1u64 << 7))) | (1u64 << 3) | (1u64 << 63);
                    }
                    2 => {
                        // AArch64: AttrIndx=2 (MAIR_EL1 0x44 Normal-NC), SH=0b10 (Outer Shareable), UXN=1, PXN=1
                        pte = (pte & !((0b111u64 << 2) | (0b11u64 << 8)))
                            | (AARCH64_MAIR_WC_ATTR_IDX << 2)
                            | (0b10u64 << 8)
                            | (1u64 << 54)
                            | (1u64 << 53);
                    }
                    _ => {
                        // RISC-V Sv39/Sv48: PBMT[62:61]=0 (相容無 Svpbmt CPU), X=0 (嚴守 W^X)
                        pte &= !((0b11u64 << 61) | (1u64 << 3));
                    }
                }
                buf[off..off + 8].copy_from_slice(&pte.to_le_bytes());
            })
            .map_err(VmmError::Hal)?;
        }
    }
    H::flush_tlb_vaddr(vaddr);
    Ok(())
}

#[allow(unreachable_patterns)]
pub fn apply_wc_leaf_pte_4k<H: ArchHal>(
    pt_root: PhysAddr,
    mode: VmmMmuMode,
    vaddr: u64,
) -> Result<(), VmmError> {
    match mode {
        VmmMmuMode::X86_64 { .. } => walk_and_patch_4k::<H>(pt_root, vaddr, &[39, 30, 21, 12], 1)?,
        VmmMmuMode::Aarch64 { .. } => walk_and_patch_4k::<H>(pt_root, vaddr, &[39, 30, 21, 12], 2)?,
        VmmMmuMode::Riscv64 { levels: 4, .. } => walk_and_patch_4k::<H>(pt_root, vaddr, &[39, 30, 21, 12], 3)?,
        VmmMmuMode::Riscv64 { levels: 5, .. } => walk_and_patch_4k::<H>(pt_root, vaddr, &[48, 39, 30, 21, 12], 3)?,
        VmmMmuMode::Riscv64 { .. } => walk_and_patch_4k::<H>(pt_root, vaddr, &[30, 21, 12], 3)?,
        VmmMmuMode::LoongArch64 { .. } | VmmMmuMode::Riscv32Sv32 | VmmMmuMode::X86_32 | VmmMmuMode::S390xDat { .. } => {
            // encode_leaf 已於 map_4k 直接寫入精準 WC / W^X 硬體位元（_CACHE_WUC / PWT / X=0）
            H::tlb_flush_page(vaddr);
        }
        _ => return Err(VmmError::InvalidVmo),
    }
    Ok(())
}

/// 將連續實體裝置區間（GOP / VBE / ramfb Linear Framebuffer）以 4KB Write-Combining 映射至指定虛擬視窗
#[allow(clippy::too_many_arguments)]
pub fn map_contiguous_wc_pages<H: ArchHal, A: FrameAllocator>(
    pt_root: PhysAddr,
    mode: VmmMmuMode,
    virt_base: u64,
    phys_base: PhysAddr,
    page_count: usize,
    user_accessible: bool,
    alloc: &mut A,
) -> Result<(), VmmError> {
    if page_count == 0 || (virt_base & (PAGE_4K - 1)) != 0 || (phys_base & (PAGE_4K - 1)) != 0 {
        return Err(VmmError::InvalidVmo);
    }
    let mut perms = MapPerms::READ.union(MapPerms::WRITE).union(MapPerms::WRITE_COMBINE);
    if user_accessible {
        perms = perms.union(MapPerms::USER);
    }
    for i in 0..page_count {
        let va = virt_base + ((i as u64) * PAGE_4K);
        let pa = phys_base + ((i as u64) * PAGE_4K);
        PageTableWalker::map_4k::<H, A>(
            pt_root,
            mode,
            va,
            pa,
            perms,
            alloc,
        )?;
        apply_wc_leaf_pte_4k::<H>(pt_root, mode, va)?;
    }
    Ok(())
}

/// 卸載連續裝置虛擬視窗並刷新 TLB（絕不將顯存實體頁誤退回 PMM 一般記憶體池）

fn copy_pt_frame_128b_chunks<H: ArchHal>(src: PhysAddr, dst: PhysAddr) -> Result<(), VmmError> {
    let mut chunk = [0u8; 128];
    let mut off = 0usize;
    while off < 4096 {
        H::with_phys_frame_mut(src, 12, |sbuf| {
            chunk.copy_from_slice(&sbuf[off..off + 128]);
        })
        .map_err(VmmError::Hal)?;
        H::with_phys_frame_mut(dst, 12, |dbuf| {
            dbuf[off..off + 128].copy_from_slice(&chunk);
        })
        .map_err(VmmError::Hal)?;
        off += 128;
    }
    Ok(())
}

fn shifts_for_paging_levels(levels: u8) -> Result<&'static [u32], VmmError> {
    match levels {
        5 => Ok(&[48, 39, 30, 21, 12]),
        4 => Ok(&[39, 30, 21, 12]),
        3 => Ok(&[30, 21, 12]),
        2 => Ok(&[22, 12]),
        _ => Err(VmmError::InvalidVmo),
    }
}

/// 以 CoW 脊柱複製方式將連續線性顯存映射至高半核 WC 視窗（零寫入 Limine 唯讀啟動頁表，支援 3/4/5 層頁表）
pub fn install_kernel_wc_aperture_cow<H: ArchHal, A: FrameAllocator>(
    old_root: PhysAddr,
    levels: u8,
    virt_base: u64,
    phys_base: PhysAddr,
    page_count: usize,
    alloc: &mut A,
) -> Result<PhysAddr, VmmError> {
    if page_count == 0 || (virt_base & (PAGE_4K - 1)) != 0 || (phys_base & (PAGE_4K - 1)) != 0 {
        return Err(VmmError::InvalidVmo);
    }
    let shifts = shifts_for_paging_levels(levels)?;
    let arch_id = H::user_code_arch_id();

    let new_root = alloc.alloc_frame_4k().ok_or(VmmError::OutOfMemory)?;
    copy_pt_frame_128b_chunks::<H>(old_root, new_root)?;

    let mut owned = [0 as PhysAddr; 32];
    owned[0] = new_root;
    let mut owned_len = 1usize;

    for i in 0..page_count {
        let va = virt_base + ((i as u64) * PAGE_4K);
        let pa = phys_base + ((i as u64) * PAGE_4K);
        let mut table = new_root;

        for (lvl_idx, &sh) in shifts.iter().enumerate() {
            let idx = ((va >> sh) & 0x1FF) as usize;
            let off = idx * 8;
            let is_leaf = lvl_idx + 1 == shifts.len();

            if !is_leaf {
                let entry = H::with_phys_frame_mut(table, 12, |buf| {
                    u64::from_le_bytes([
                        buf[off], buf[off + 1], buf[off + 2], buf[off + 3],
                        buf[off + 4], buf[off + 5], buf[off + 6], buf[off + 7],
                    ])
                })
                .map_err(VmmError::Hal)?;

                let (is_valid, is_huge, orig_child) = match arch_id {
                    1 => (
                        (entry & 1) != 0,
                        (entry & (1u64 << 7)) != 0,
                        entry & 0x000F_FFFF_FFFF_F000,
                    ),
                    2 => (
                        (entry & 1) != 0,
                        (entry & 0b11) == 0b01,
                        entry & 0x0000_FFFF_FFFF_F000,
                    ),
                    9 => (
                        (entry & 0x0000_FFFF_FFFF_F000) != 0,
                        (entry & (1u64 << 6)) != 0,
                        entry & 0x0000_FFFF_FFFF_F000,
                    ),
                    _ => (
                        (entry & 1) != 0,
                        (entry & 1) != 0 && (entry & 0b1110) != 0,
                        ((entry >> 10) & 0x0FFF_FFFF_FFFF) << 12,
                    ),
                };

                if is_valid && is_huge {
                    return Err(VmmError::InvalidVmo);
                }

                let next_table = if !is_valid {
                    let fresh = alloc.alloc_frame_4k().ok_or(VmmError::OutOfMemory)?;
                    H::with_phys_frame_mut(fresh, 12, |b| b.fill(0)).map_err(VmmError::Hal)?;
                    if owned_len < owned.len() {
                        owned[owned_len] = fresh;
                        owned_len += 1;
                    }
                    let new_desc = match arch_id {
                        1 => (fresh & 0x000F_FFFF_FFFF_F000) | 0b11,
                        2 => (fresh & 0x0000_FFFF_FFFF_F000) | 0b11,
                        9 => fresh & 0x0000_FFFF_FFFF_F000,
                        _ => (((fresh >> 12) & 0x0FFF_FFFF_FFFF) << 10) | 0b0001,
                    };
                    H::with_phys_frame_mut(table, 12, |buf| {
                        buf[off..off + 8].copy_from_slice(&new_desc.to_le_bytes());
                    })
                    .map_err(VmmError::Hal)?;
                    fresh
                } else if owned[..owned_len].contains(&orig_child) {
                    orig_child
                } else {
                    let cloned = alloc.alloc_frame_4k().ok_or(VmmError::OutOfMemory)?;
                    copy_pt_frame_128b_chunks::<H>(orig_child, cloned)?;
                    if owned_len < owned.len() {
                        owned[owned_len] = cloned;
                        owned_len += 1;
                    }
                    let new_desc = match arch_id {
                        1 => (cloned & 0x000F_FFFF_FFFF_F000) | 0b11,
                        2 => (cloned & 0x0000_FFFF_FFFF_F000) | 0b11,
                        9 => cloned & 0x0000_FFFF_FFFF_F000,
                        _ => (((cloned >> 12) & 0x0FFF_FFFF_FFFF) << 10) | 0b0001,
                    };
                    H::with_phys_frame_mut(table, 12, |buf| {
                        buf[off..off + 8].copy_from_slice(&new_desc.to_le_bytes());
                    })
                    .map_err(VmmError::Hal)?;
                    cloned
                };
                table = next_table;
            } else {
                let leaf_pte = match arch_id {
                    1 => {
                        // x86_64: Present(0)=1, RW(1)=1, PWT(3)=1 (PA1=WC), NX(63)=1 (W^X)
                        (pa & 0x000F_FFFF_FFFF_F000) | 0b11 | (1u64 << 3) | (1u64 << 63)
                    }
                    2 => {
                        // AArch64: L3 Page(0b11), AttrIndx=2 (WC), SH=0b10, AF(10)=1, PXN(53)=1, UXN(54)=1
                        (pa & 0x0000_FFFF_FFFF_F000)
                            | 0b11
                            | (AARCH64_MAIR_WC_ATTR_IDX << 2)
                            | (0b10u64 << 8)
                            | (1u64 << 10)
                            | (1u64 << 53)
                            | (1u64 << 54)
                    }
                    9 => {
                        // LoongArch64: V(0)|D(1)|MAT=_CACHE_WUC(2<<4)|G(6)|P(7)|W(8)|NX(62)
                        (pa & 0x0000_FFFF_FFFF_F000)
                            | (1u64 << 0)
                            | (1u64 << 1)
                            | (2u64 << 4)
                            | (1u64 << 6)
                            | (1u64 << 7)
                            | (1u64 << 8)
                            | (1u64 << 62)
                    }
                    _ => {
                        // RISC-V: V(0)|R(1)|W(2), X(3)=0 (W^X), A(6)=1, D(7)=1, PBMT=0
                        (((pa >> 12) & 0x0FFF_FFFF_FFFF) << 10) | 0b0111 | (1u64 << 6) | (1u64 << 7)
                    }
                };
                H::with_phys_frame_mut(table, 12, |buf| {
                    buf[off..off + 8].copy_from_slice(&leaf_pte.to_le_bytes());
                })
                .map_err(VmmError::Hal)?;
            }
        }
    }
    Ok(new_root)
}

/// 按指定硬體層數查驗高半核 4KB 葉節點之 (實體位址, 原始 PTE)
pub fn translate_kernel_high_4k<H: ArchHal>(
    pt_root: PhysAddr,
    levels: u8,
    vaddr: u64,
) -> Result<(PhysAddr, u64), VmmError> {
    let shifts = shifts_for_paging_levels(levels)?;
    let arch_id = H::user_code_arch_id();
    let mut table = pt_root;
    for (i, &sh) in shifts.iter().enumerate() {
        let idx = ((vaddr >> sh) & 0x1FF) as usize;
        let off = idx * 8;
        let entry = H::with_phys_frame_mut(table, 12, |buf| {
            u64::from_le_bytes([
                buf[off], buf[off + 1], buf[off + 2], buf[off + 3],
                buf[off + 4], buf[off + 5], buf[off + 6], buf[off + 7],
            ])
        })
        .map_err(VmmError::Hal)?;
        if i + 1 < shifts.len() {
            let valid = match arch_id {
                1 => (entry & 1) != 0 && (entry & (1u64 << 7)) == 0,
                2 => (entry & 0b11) == 0b11,
                9 => (entry & 0x0000_FFFF_FFFF_F000) != 0 && (entry & (1u64 << 6)) == 0,
                _ => (entry & 1) != 0 && (entry & 0b1110) == 0,
            };
            if !valid {
                return Err(VmmError::InvalidVmo);
            }
            table = match arch_id {
                1 => entry & 0x000F_FFFF_FFFF_F000,
                2 | 9 => entry & 0x0000_FFFF_FFFF_F000,
                _ => ((entry >> 10) & 0x0FFF_FFFF_FFFF) << 12,
            };
        } else {
            let paddr = match arch_id {
                1 => entry & 0x000F_FFFF_FFFF_F000,
                2 | 9 => entry & 0x0000_FFFF_FFFF_F000,
                _ => ((entry >> 10) & 0x0FFF_FFFF_FFFF) << 12,
            };
            return Ok((paddr, entry));
        }
    }
    Err(VmmError::InvalidVmo)
}

pub fn unmap_contiguous_wc_pages<H: ArchHal>(
    pt_root: PhysAddr,
    mode: VmmMmuMode,
    virt_base: u64,
    page_count: usize,
) -> Result<(), VmmError> {
    for i in 0..page_count {
        let va = virt_base + ((i as u64) * PAGE_4K);
        PageTableWalker::unmap_4k::<H>(pt_root, mode, va)?;
        H::flush_tlb_vaddr(va);
    }
    Ok(())
}

pub fn run_vmm_boot_self_test<H: ArchHal, A: FrameAllocator>(
    alloc: &mut A,
) -> Result<VmmBootReport, VmmError> {
    let kernel_root = H::current_kernel_pt_root();
    let mode = H::mmu_mode();

    // 1. 若為 AArch64，立即將 PL011 (0x0900_0000) 映射為 Device-nGnRnE 並啟用雙通道串口
    let mut pl011_mapped = false;
    if matches!(mode, ArchMmuMode::Aarch64 { .. }) && kernel_root != 0 {
        let mmio_perms = MapPerms::READ
            .union(MapPerms::WRITE)
            .union(MapPerms::DEVICE_MMIO);
        PageTableWalker::map_4k::<H, A>(
            kernel_root,
            mode,
            ARM64_PL011_VADDR,
            ARM64_PL011_PHYS,
            mmio_perms,
            alloc,
        )?;
        let tr = PageTableWalker::translate::<H>(kernel_root, mode, ARM64_PL011_VADDR)?;
        if tr.paddr == ARM64_PL011_PHYS {
            H::register_pl011_vaddr(ARM64_PL011_VADDR);
            pl011_mapped = true;
        }
    }

    // 2. 在獨立 User 根頁表中驗證：預設封鎖零頁 / ALLOW_ZERO_PAGE / 16KB 混合粒度 / VMO Aliasing / 單 Byte 斷頁查詢
    let user_root = alloc.alloc_frame_4k().ok_or(VmmError::OutOfMemory)?;
    {
        let m = H::mmu_mode();
        PageTableWalker::init_empty_table_frame::<H>(m, user_root, PageTableWalker::levels_of(m)? - 1)?;
    }

    let f0 = alloc.alloc_frame_4k().ok_or(VmmError::OutOfMemory)?;
    let f1 = alloc.alloc_frame_4k().ok_or(VmmError::OutOfMemory)?;
    let f2 = alloc.alloc_frame_4k().ok_or(VmmError::OutOfMemory)?;
    let f3 = alloc.alloc_frame_4k().ok_or(VmmError::OutOfMemory)?;

    let mut vmos = VmoTable::new();
    let vmo_16k = vmos.create_from_frames(&[f0, f1, f2, f3])?;

    let user_rw = MapPerms::USER.union(MapPerms::READ).union(MapPerms::WRITE);
    let user_ro = MapPerms::USER.union(MapPerms::READ);

    // 2a. 預設禁止映射 0x0
    let mut strict_vmar = Vmar::new(0, 0x0010_0000, VmarFlags::NONE);
    let zero_blocked = matches!(
        strict_vmar.map_vmo::<H, A>(
            &vmos,
            vmo_16k,
            0,
            0x0,
            PAGE_4K,
            PageGranule::Page4K,
            user_rw,
            user_root,
            mode,
            alloc,
        ),
        Err(VmmError::ZeroPageForbidden)
    );

    // 2b. 開啟 ALLOW_ZERO_PAGE 後成功映射 0x0（DOS / 6502 / m68k）
    let mut retro_vmar = Vmar::new(0, 0x0010_0000, VmarFlags::ALLOW_ZERO_PAGE);
    retro_vmar.map_vmo::<H, A>(
        &vmos,
        vmo_16k,
        0,
        0x0,
        PAGE_4K,
        PageGranule::Page4K,
        user_rw,
        user_root,
        mode,
        alloc,
    )?;
    let zero_ok = PageTableWalker::translate::<H>(user_root, mode, 0x0)?.paddr == f0;

    // 2c. 16KB 混合粒度對齊驗證（0x1000 必拒，0x4000 展開 4 個 4KB 硬體頁）
    let unaligned_rejected = matches!(
        retro_vmar.map_vmo::<H, A>(
            &vmos,
            vmo_16k,
            0,
            0x1000,
            PAGE_16K,
            PageGranule::Page16K,
            user_rw,
            user_root,
            mode,
            alloc,
        ),
        Err(VmmError::Unaligned)
    );
    retro_vmar.map_vmo::<H, A>(
        &vmos,
        vmo_16k,
        0,
        0x4000,
        PAGE_16K,
        PageGranule::Page16K,
        user_rw,
        user_root,
        mode,
        alloc,
    )?;
    // 2d. 同一 VMO Aliasing 映射至 0x1_0000 (RO)
    retro_vmar.map_vmo::<H, A>(
        &vmos,
        vmo_16k,
        0,
        0x1_0000,
        PAGE_16K,
        PageGranule::Page16K,
        user_ro,
        user_root,
        mode,
        alloc,
    )?;
    let hybrid_16k_ok = unaligned_rejected
        && PageTableWalker::translate::<H>(user_root, mode, 0x4000)?.paddr == f0
        && PageTableWalker::translate::<H>(user_root, mode, 0x7000)?.paddr == f3
        && PageTableWalker::translate::<H>(user_root, mode, 0x1_3000)?.paddr == f3;

    let fault_res = retro_vmar
        .lookup_fault(0x1_1234)
        .ok_or(VmmError::NotMapped)?;

    // 3. 在真實核心頁表中以硬件 MMU 執行實戰雙重映射寫讀驗證（ALIAS_A 寫入 -> ALIAS_B 讀回）
    let mut live_alias_ok = false;
    if kernel_root != 0 {
        let profile = kernel_hal::ArchVmarProfile::for_mmu_mode(mode);
        let alias_a = profile.kernel_vmm_alias_a;
        let alias_b = profile.kernel_vmm_alias_b;
        let kern_rw = MapPerms::READ.union(MapPerms::WRITE);
        let shared_frame = alloc.alloc_frame_4k().ok_or(VmmError::OutOfMemory)?;
        PageTableWalker::zero_table_frame::<H>(shared_frame)?;

        PageTableWalker::map_4k::<H, A>(
            kernel_root,
            mode,
            alias_a,
            shared_frame,
            kern_rw,
            alloc,
        )?;
        PageTableWalker::map_4k::<H, A>(
            kernel_root,
            mode,
            alias_b,
            shared_frame,
            kern_rw,
            alloc,
        )?;

        const PATTERN: u64 = 0xCAFE_BABE_1337_C0DE;
        let readback = H::probe_alias_u64(alias_a, alias_b, PATTERN);
        live_alias_ok = readback == PATTERN;

        let _ = PageTableWalker::unmap_4k::<H>(kernel_root, mode, alias_a);
        let _ = PageTableWalker::unmap_4k::<H>(kernel_root, mode, alias_b);
        alloc.free_frame_4k(shared_frame);
    }

    Ok(VmmBootReport {
        pl011_mapped_device_ngnrne: pl011_mapped,
        zero_page_blocked_default: zero_blocked,
        zero_page_allowed_verified: zero_ok,
        hybrid_16k_verified: hybrid_16k_ok,
        live_alias_verified: live_alias_ok,
        fault_byte_offset: fault_res.vmo_byte_offset,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use kernel_hal::MockHal;

    struct BumpMockAlloc {
        next: PhysAddr,
    }

    impl BumpMockAlloc {
        fn new(base: PhysAddr) -> Self {
            Self { next: base }
        }
    }

    impl FrameAllocator for BumpMockAlloc {
        fn alloc_frame_4k(&mut self) -> Option<PhysAddr> {
            let p = self.next;
            self.next += PAGE_4K;
            Some(p)
        }
        fn free_frame_4k(&mut self, _paddr: PhysAddr) {}
    }

    #[test]
    fn verify_vmm_zero_page_16k_aliasing_and_aarch64_device_ngnrne() {
        let mut alloc = BumpMockAlloc::new(0x0020_0000);
        // 初始化 MockHal 核心根頁表
        PageTableWalker::zero_table_frame::<MockHal>(MockHal::current_kernel_pt_root()).unwrap();

        let rep = run_vmm_boot_self_test::<MockHal, _>(&mut alloc).expect("VMM self-test failed");
        assert!(rep.pl011_mapped_device_ngnrne);
        assert!(rep.zero_page_blocked_default);
        assert!(rep.zero_page_allowed_verified);
        assert!(rep.hybrid_16k_verified);
        assert!(rep.live_alias_verified);
        assert_eq!(rep.fault_byte_offset, 0x1234);

        // 驗證 ARM64 PL011 PTE 位元確實設定 Device-nGnRnE (AttrIndx=2) + AF(10) + PXN(53) + UXN(54)
        let tr = PageTableWalker::translate::<MockHal>(
            MockHal::current_kernel_pt_root(),
            MockHal::mmu_mode(),
            ARM64_PL011_VADDR,
        )
        .unwrap();
        assert_eq!(tr.paddr, ARM64_PL011_PHYS);
        assert_eq!((tr.raw_pte >> 2) & 0x7, 2); // device_attr_idx
        assert_ne!(tr.raw_pte & (1 << 10), 0);  // AF
        assert_ne!(tr.raw_pte & (1 << 53), 0);  // PXN
        assert_ne!(tr.raw_pte & (1 << 54), 0);  // UXN
    }

    #[test]
    fn verify_x86_64_and_riscv64_pte_walkers() {
        let mut alloc = BumpMockAlloc::new(0x0040_0000);

        // x86_64 4-level + NX
        let x86_root = alloc.alloc_frame_4k().unwrap();
        PageTableWalker::zero_table_frame::<MockHal>(x86_root).unwrap();
        let x86_mode = ArchMmuMode::X86_64 { levels: 4, nx_enabled: true };
        PageTableWalker::map_4k::<MockHal, _>(
            x86_root,
            x86_mode,
            0xFFFF_FFFF_C000_0000,
            0x0001_2000,
            MapPerms::READ.union(MapPerms::WRITE).union(MapPerms::DEVICE_MMIO),
            &mut alloc,
        )
        .unwrap();
        let x86_tr = PageTableWalker::translate::<MockHal>(x86_root, x86_mode, 0xFFFF_FFFF_C000_0123).unwrap();
        assert_eq!(x86_tr.paddr, 0x0001_2123);
        assert_ne!(x86_tr.raw_pte & (1 << 63), 0); // NX set
        assert_ne!(x86_tr.raw_pte & (1 << 4), 0);  // PCD set for MMIO

        // RISC-V Sv39 (3-level)
        let rv_root = alloc.alloc_frame_4k().unwrap();
        PageTableWalker::zero_table_frame::<MockHal>(rv_root).unwrap();
        let rv_mode = ArchMmuMode::Riscv64 { levels: 3 };
        PageTableWalker::map_4k::<MockHal, _>(
            rv_root,
            rv_mode,
            0xFFFF_FFFF_C000_0000,
            0x0005_6000,
            MapPerms::READ.union(MapPerms::WRITE),
            &mut alloc,
        )
        .unwrap();
        let rv_tr = PageTableWalker::translate::<MockHal>(rv_root, rv_mode, 0xFFFF_FFFF_C000_0456).unwrap();
        assert_eq!(rv_tr.paddr, 0x0005_6456);
        assert_eq!(rv_tr.raw_pte & 0b1100_0111, 0b1100_0111); // D|A|W|R|V
    }

    #[test]
    fn verify_step17a2_sv32_x86_32_loongarch64_walkers_and_3g_1g_upper_half_preservation() {
        struct CountingAlloc {
            next: PhysAddr,
            live_frames: usize,
        }
        impl FrameAllocator for CountingAlloc {
            fn alloc_frame_4k(&mut self) -> Option<PhysAddr> {
                let p = self.next;
                self.next += PAGE_4K;
                self.live_frames += 1;
                Some(p)
            }
            fn free_frame_4k(&mut self, _paddr: PhysAddr) {
                self.live_frames = self.live_frames.checked_sub(1).expect("double free");
            }
        }

        let mut alloc = CountingAlloc {
            next: 0x0060_0000,
            live_frames: 0,
        };

        // 1. 驗證 32-bit 3G/1G ArchVmarProfile 各區段嚴格單調遞增且零重疊
        let p32 = kernel_hal::ArchVmarProfile::for_mmu_mode(ArchMmuMode::Riscv32Sv32);
        assert!(p32.is_32bit);
        assert!(p32.user_vmar_max_limit < p32.kernel_space_base);
        assert_eq!(p32.kernel_space_base, 0xC000_0000);
        assert!(p32.kernel_fb_wc_base + 0x0100_0000 <= p32.kernel_timer_mmio_base);
        assert!(p32.kernel_vmm_alias_b + PAGE_4K <= p32.kernel_virtio_mmio_base);
        assert!(p32.kernel_virtio_mmio_base + 0x0040_0000 <= p32.kernel_fixmap_base);

        // 2. RISC-V 32 Sv32：驗證 1024 項 4-byte PTE、34-bit 高位實體位址 (>4 GiB) 與 3G/1G 高半核保留回收
        let sv32_kern_root = alloc.alloc_frame_4k().unwrap();
        PageTableWalker::zero_table_frame::<MockHal>(sv32_kern_root).unwrap();
        PageTableWalker::map_4k::<MockHal, _>(
            sv32_kern_root,
            ArchMmuMode::Riscv32Sv32,
            0xC000_1000,
            0x0080_1000,
            MapPerms::READ.union(MapPerms::EXEC),
            &mut alloc,
        )
        .unwrap();
        let baseline_kern_frames = alloc.live_frames;

        let sv32_user_root = alloc.alloc_frame_4k().unwrap();
        PageTableWalker::zero_table_frame::<MockHal>(sv32_user_root).unwrap();
        // 複製 32-bit 高 1GiB 核心根目錄 (bytes 3072..4096 = PDE 768..1024)
        let off32 = ArchMmuMode::Riscv32Sv32.kernel_upper_half_byte_offset();
        assert_eq!(off32, 3072);
        let mut upper_1g = [0u8; 1024];
        MockHal::with_phys_frame_mut(sv32_kern_root, 12, |kb| {
            upper_1g.copy_from_slice(&kb[off32..4096]);
        })
        .unwrap();
        MockHal::with_phys_frame_mut(sv32_user_root, 12, |ub| {
            ub[off32..4096].copy_from_slice(&upper_1g);
        })
        .unwrap();

        let high_34bit_pa: PhysAddr = 0x0002_4000_5000; // 9 GiB + 20 KiB
        PageTableWalker::map_4k::<MockHal, _>(
            sv32_user_root,
            ArchMmuMode::Riscv32Sv32,
            0xBFFF_E000,
            high_34bit_pa,
            MapPerms::USER.union(MapPerms::READ).union(MapPerms::WRITE),
            &mut alloc,
        )
        .unwrap();
        // 超過 32-bit 虛擬位址必須被拒絕
        assert_eq!(
            PageTableWalker::map_4k::<MockHal, _>(
                sv32_user_root,
                ArchMmuMode::Riscv32Sv32,
                0x1_0000_0000,
                0x0010_0000,
                MapPerms::USER.union(MapPerms::READ),
                &mut alloc,
            ),
            Err(VmmError::OutOfBounds)
        );
        let tr_sv32 = PageTableWalker::translate::<MockHal>(
            sv32_user_root,
            ArchMmuMode::Riscv32Sv32,
            0xBFFF_E789,
        )
        .unwrap();
        assert_eq!(tr_sv32.paddr, high_34bit_pa + 0x789);
        assert_eq!(
            PageTableWalker::translate::<MockHal>(
                sv32_user_root,
                ArchMmuMode::Riscv32Sv32,
                0xC000_1040,
            )
            .unwrap()
            .paddr,
            0x0080_1040
        );
        let freed_sv32 = PageTableWalker::free_user_page_tables::<MockHal, _>(
            sv32_user_root,
            ArchMmuMode::Riscv32Sv32,
            true,
            &mut alloc,
        )
        .unwrap();
        assert_eq!(freed_sv32, 2, "must free user root + user L0 PT without touching shared kernel L0 PT");
        assert_eq!(alloc.live_frames, baseline_kern_frames, "zero frame leak and kernel PT intact");

        // 3. x86_32 (IA-32) 4-byte PDE/PTE + Write-Combining PWT 位元
        let x32_root = alloc.alloc_frame_4k().unwrap();
        PageTableWalker::zero_table_frame::<MockHal>(x32_root).unwrap();
        map_contiguous_wc_pages::<MockHal, _>(
            x32_root,
            ArchMmuMode::X86_32,
            0xFE00_0000,
            0xFD00_0000,
            1,
            false,
            &mut alloc,
        )
        .unwrap();
        let tr_x32 =
            PageTableWalker::translate::<MockHal>(x32_root, ArchMmuMode::X86_32, 0xFE00_0321)
                .unwrap();
        assert_eq!(tr_x32.paddr, 0xFD00_0321);
        assert_ne!(tr_x32.raw_pte & (1 << 3), 0, "X86_32 WC must set PWT=1");

        // 4. LoongArch64 4-level (LDDIR/LDPTE): 驗證 PLV3, _CACHE_WUC (2<<4) 與 NX (1<<62)
        let la_root = alloc.alloc_frame_4k().unwrap();
        PageTableWalker::zero_table_frame::<MockHal>(la_root).unwrap();
        let la_mode = ArchMmuMode::LoongArch64 { levels: 4 };
        PageTableWalker::map_4k::<MockHal, _>(
            la_root,
            la_mode,
            0x0000_0000_00A0_0000,
            0x0123_4000,
            MapPerms::USER
                .union(MapPerms::READ)
                .union(MapPerms::WRITE)
                .union(MapPerms::WRITE_COMBINE),
            &mut alloc,
        )
        .unwrap();
        let tr_la =
            PageTableWalker::translate::<MockHal>(la_root, la_mode, 0x0000_0000_00A0_0ABC).unwrap();
        assert_eq!(tr_la.paddr, 0x0123_4ABC);
        assert_eq!((tr_la.raw_pte >> 2) & 0b11, 0b11, "LoongArch64 USER must set PLV=3");
        assert_eq!((tr_la.raw_pte >> 4) & 0b11, 2, "LoongArch64 WC must set MAT=_CACHE_WUC (2)");
        assert_ne!(tr_la.raw_pte & (1u64 << 62), 0, "LoongArch64 WC must enforce NX=1");
    }

    #[test]
    fn verify_s390x_big_endian_dat_map_translate_unmap_and_free() {
        let _b = crate::syscall::BOOT_TEST_MUTEX.lock();
        struct LocalAlloc {
            next: PhysAddr,
            allocs: usize,
            frees: usize,
        }
        impl FrameAllocator for LocalAlloc {
            fn alloc_frame_4k(&mut self) -> Option<PhysAddr> {
                let p = self.next;
                self.next += PAGE_4K;
                self.allocs += 1;
                Some(p)
            }
            fn free_frame_4k(&mut self, _paddr: PhysAddr) {
                self.frees += 1;
            }
        }
        let mut alloc = LocalAlloc {
            next: 0x0500_0000,
            allocs: 0,
            frees: 0,
        };
        let mode = ArchMmuMode::S390xDat { levels: 3 };
        let root = alloc.alloc_frame_4k().unwrap();
        PageTableWalker::init_empty_table_frame::<MockHal>(mode, root, 2).unwrap();

        // 驗證 Big-Endian 頁表寫入與解析：同時涵蓋 RTX=0 (User) 與 RTX=1 (2GiB Kernel Alias)
        let va_user = 0x0000_0000_0040_0000u64;
        let pa_user = 0x0520_0000u64;
        let va_kern = 0x0000_0000_8001_0000u64;
        let pa_kern = 0x0520_1000u64;

        PageTableWalker::map_4k::<MockHal, _>(
            root, mode, va_user, pa_user, MapPerms::READ.union(MapPerms::EXEC).union(MapPerms::USER), &mut alloc,
        ).unwrap();
        PageTableWalker::map_4k::<MockHal, _>(
            root, mode, va_kern, pa_kern, MapPerms::READ.union(MapPerms::WRITE), &mut alloc,
        ).unwrap();

        let t_u = PageTableWalker::translate::<MockHal>(root, mode, va_user + 0x42).unwrap();
        assert_eq!(t_u.paddr, pa_user + 0x42);
        assert_eq!(t_u.raw_pte & 0x400, 0); // I=0 (valid)
        assert_eq!(t_u.raw_pte & 0x200, 0x200); // P=1 (read-only since no WRITE)

        let t_k = PageTableWalker::translate::<MockHal>(root, mode, va_kern + 0x18).unwrap();
        assert_eq!(t_k.paddr, pa_kern + 0x18);
        assert_eq!(t_k.raw_pte & 0x200, 0); // P=0 (writable)

        // 確認底層記憶體確為 Big-Endian 位元組序 (RTX=0 位址高位在前)
        let first_be = MockHal::with_phys_frame_mut(root, 12, |b| {
            u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
        }).unwrap();
        assert_eq!(first_be & 0x24, 0x04); // I=0, TT=0b01

        assert_eq!(PageTableWalker::unmap_4k::<MockHal>(root, mode, va_user).unwrap(), pa_user);
        assert!(PageTableWalker::translate::<MockHal>(root, mode, va_user).is_err());

        let freed = PageTableWalker::free_user_page_tables::<MockHal, _>(root, mode, false, &mut alloc).unwrap();
        assert_eq!(freed, alloc.allocs);
        assert_eq!(alloc.allocs, alloc.frees);
    }
}
