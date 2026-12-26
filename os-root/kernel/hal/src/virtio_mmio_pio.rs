// kernel/hal/src/virtio_mmio_pio.rs
// 封裝跨架構高半核 Uncached/Device-nGnRnE MMIO 映射、volatile 暫存器讀寫與 x86 PCI Config I/O

use crate::sync::SpinLock;
use crate::{ArchHal, HalError, PhysAddr};

/// 跨 x86_64 (4/5-level)、AArch64 (TTBR1 39/48-bit) 與 RISC-V (Sv39/48/57) 皆合法且未佔用之高半核 MMIO 視窗
#[cfg(target_pointer_width = "64")]
pub const KERNEL_VIRTIO_MMIO_WINDOW_BASE: u64 = 0xFFFF_FFE0_1000_0000;
/// 32-bit 核心高 1GiB 空間專用動態 MMIO 視窗（`0xFF40_0000..0xFF42_0000`，避開 `0xFF80_0000` Fixmap 區）
#[cfg(target_pointer_width = "32")]
pub const KERNEL_VIRTIO_MMIO_WINDOW_BASE: u64 = 0x0000_0000_FF40_0000;
pub const MAX_MMIO_SLOTS: usize = 32;
/// 單頁可重用之跨架構 PCIe ECAM 設定空間視窗（位於 VirtIO MMIO 32 槽位之後，零消耗一般 BAR 槽位）
pub const KERNEL_PCI_ECAM_WINDOW_VADDR: u64 =
    KERNEL_VIRTIO_MMIO_WINDOW_BASE + (MAX_MMIO_SLOTS as u64) * 4096;

static PCI_ECAM_BASE: crate::sync::PortableAtomicU64 = crate::sync::PortableAtomicU64::new(0);
static PCI_ECAM_LOCK: SpinLock<PhysAddr> = SpinLock::new(0);

/// 註冊由 FDT (`pci-host-ecam-generic`) 或 ACPI MCFG 探測所得之 PCIe ECAM 實體基底位址
pub fn register_pci_ecam_base(ecam_phys: PhysAddr) {
    PCI_ECAM_BASE.store(ecam_phys & !0xFFF, core::sync::atomic::Ordering::Release);
}

#[inline]
pub fn pci_ecam_base() -> PhysAddr {
    PCI_ECAM_BASE.load(core::sync::atomic::Ordering::Acquire)
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MmioBusError {
    Hal(HalError),
    UnalignedPhysAddr,
    OutOfMmioSlots,
    OutOfPageTableFrames,
    InvalidSlotOrOffset,
    HugePageConflict,
    UnsupportedPagingMode,
}

impl From<HalError> for MmioBusError {
    fn from(e: HalError) -> Self {
        Self::Hal(e)
    }
}

struct MmioSlotTracker {
    count: usize,
    phys_pages: [PhysAddr; MAX_MMIO_SLOTS],
}

impl MmioSlotTracker {
    const fn new() -> Self {
        Self {
            count: 0,
            phys_pages: [0; MAX_MMIO_SLOTS],
        }
    }
}

static MMIO_SLOTS: SpinLock<MmioSlotTracker> = SpinLock::new(MmioSlotTracker::new());

#[cfg(not(target_os = "none"))]
struct HostMockBusState {
    pci_cfg: [[u8; 256]; 4], // 模擬 Bus 0, Dev 0..4, Fn 0 之 256B PCI Config Space
    mmio_pages: [[u8; 4096]; MAX_MMIO_SLOTS],
}

#[cfg(not(target_os = "none"))]
impl HostMockBusState {
    const fn new() -> Self {
        Self {
            pci_cfg: [[0; 256]; 4],
            mmio_pages: [[0; 4096]; MAX_MMIO_SLOTS],
        }
    }
}

#[cfg(not(target_os = "none"))]
static HOST_MOCK_BUS: SpinLock<HostMockBusState> = SpinLock::new(HostMockBusState::new());

/// 僅供宿主端 `cargo test` 注入模擬 PCI Config Space 與 MMIO 暫存器內容
#[cfg(not(target_os = "none"))]
pub fn host_mock_reset_and_seed_pci(dev_slot: usize, cfg_bytes: &[u8; 256]) {
    let mut trk = MMIO_SLOTS.lock();
    *trk = MmioSlotTracker::new();
    let mut bus = HOST_MOCK_BUS.lock();
    *bus = HostMockBusState::new();
    PCI_ECAM_BASE.store(0, core::sync::atomic::Ordering::Release);
    if dev_slot < 4 {
        bus.pci_cfg[dev_slot] = *cfg_bytes;
    }
}

#[cfg(not(target_os = "none"))]
pub fn host_mock_write_mmio_u32_at_phys(phys_addr: PhysAddr, val: u32) {
    let page = phys_addr & !0xFFF;
    let off = (phys_addr & 0xFFF) as usize;
    let slot = {
        let mut trk = MMIO_SLOTS.lock();
        if let Some(idx) = trk.phys_pages[..trk.count].iter().position(|&p| p == page) {
            idx
        } else {
            let idx = trk.count;
            trk.phys_pages[idx] = page;
            trk.count += 1;
            idx
        }
    };
    let mut bus = HOST_MOCK_BUS.lock();
    bus.mmio_pages[slot][off..off + 4].copy_from_slice(&val.to_le_bytes());
}

/// 讀取 32-bit PCI Configuration Space（x86_64 使用 0xCF8/0xCFC Mechanism #1）
pub fn pci_cfg_read32(bus: u8, dev: u8, func: u8, offset: u8) -> u32 {
    if dev >= 32 || func >= 8 {
        return 0xFFFF_FFFF;
    }
    let aligned_off = offset & 0xFC;

    #[cfg(all(any(target_arch = "x86_64", target_arch = "x86"), target_os = "none"))]
    {
        let addr: u32 = 0x8000_0000
            | ((bus as u32) << 16)
            | ((dev as u32) << 11)
            | ((func as u32) << 8)
            | (aligned_off as u32);
        let val: u32;
        // SAFETY: Ring 0 存取標準 x86 PCI 0xCF8/0xCFC I/O 埠，不影響記憶體安全
        unsafe {
            core::arch::asm!(
                "out dx, eax",
                in("dx") 0x0CF8u16,
                in("eax") addr,
                options(nomem, nostack, preserves_flags)
            );
            core::arch::asm!(
                "in eax, dx",
                out("eax") val,
                in("dx") 0x0CFCu16,
                options(nomem, nostack, preserves_flags)
            );
        }
        val
    }

    #[cfg(all(not(any(target_arch = "x86_64", target_arch = "x86")), target_os = "none"))]
    {
        let _ = (bus, aligned_off);
        0xFFFF_FFFF
    }

    #[cfg(not(target_os = "none"))]
    {
        if bus != 0 || func != 0 || (dev as usize) >= 4 {
            return 0xFFFF_FFFF;
        }
        let st = HOST_MOCK_BUS.lock();
        let o = aligned_off as usize;
        let c = &st.pci_cfg[dev as usize];
        if c[0] == 0 && c[1] == 0 {
            0xFFFF_FFFF
        } else {
            u32::from_le_bytes([c[o], c[o + 1], c[o + 2], c[o + 3]])
        }
    }
}

pub fn pci_cfg_write32(bus: u8, dev: u8, func: u8, offset: u8, val: u32) {
    if dev >= 32 || func >= 8 {
        return;
    }
    let aligned_off = offset & 0xFC;

    #[cfg(all(any(target_arch = "x86_64", target_arch = "x86"), target_os = "none"))]
    {
        let addr: u32 = 0x8000_0000
            | ((bus as u32) << 16)
            | ((dev as u32) << 11)
            | ((func as u32) << 8)
            | (aligned_off as u32);
        // SAFETY: Ring 0 寫入標準 x86 PCI 0xCF8/0xCFC I/O 埠
        unsafe {
            core::arch::asm!(
                "out dx, eax",
                in("dx") 0x0CF8u16,
                in("eax") addr,
                options(nomem, nostack, preserves_flags)
            );
            core::arch::asm!(
                "out dx, eax",
                in("dx") 0x0CFCu16,
                in("eax") val,
                options(nomem, nostack, preserves_flags)
            );
        }
    }

    #[cfg(all(not(any(target_arch = "x86_64", target_arch = "x86")), target_os = "none"))]
    {
        let _ = (bus, aligned_off, val);
    }

    #[cfg(not(target_os = "none"))]
    {
        if bus == 0 && func == 0 && (dev as usize) < 4 {
            let mut st = HOST_MOCK_BUS.lock();
            let o = aligned_off as usize;
            st.pci_cfg[dev as usize][o..o + 4].copy_from_slice(&val.to_le_bytes());
        }
    }
}


/// 跨架構 PCI 設定空間讀取：x86/x86_64 走 PIO 0xCF8/0xCFC；ARM64 / LoongArch64 / RISC-V / PPC 若已註冊 ECAM 則走單頁重用 MMIO 視窗
pub fn pci_cfg_read32_ecam<H, F>(
    bus: u8,
    dev: u8,
    func: u8,
    offset: u8,
    mut alloc_pt_frame: F,
) -> u32
where
    H: ArchHal,
    F: FnMut() -> Option<PhysAddr>,
{
    let ecam = pci_ecam_base();
    if ecam == 0 || dev >= 32 || func >= 8 {
        return pci_cfg_read32(bus, dev, func, offset);
    }
    let aligned_off = (offset & 0xFC) as usize;
    let cfg_page = ecam
        .saturating_add((bus as u64) << 20)
        .saturating_add((dev as u64) << 15)
        .saturating_add((func as u64) << 12);

    #[cfg(target_os = "none")]
    {
        let mut cur_mapped = PCI_ECAM_LOCK.lock();
        if *cur_mapped != cfg_page {
            if arch_map_mmio_4k::<H, F>(KERNEL_PCI_ECAM_WINDOW_VADDR, cfg_page, &mut alloc_pt_frame).is_err() {
                return 0xFFFF_FFFF;
            }
            *cur_mapped = cfg_page;
        }
        let va = KERNEL_PCI_ECAM_WINDOW_VADDR + (aligned_off as u64);
        #[cfg(target_arch = "aarch64")]
        unsafe {
            let out: u32;
            core::arch::asm!("ldr {0:w}, [{1}]", out(reg) out, in(reg) va, options(nostack, preserves_flags));
            out
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            u32::from_le(unsafe { core::ptr::read_volatile((va as usize) as *const u32) })
        }
    }

    #[cfg(not(target_os = "none"))]
    {
        let _ = (cfg_page, aligned_off, &mut alloc_pt_frame, &PCI_ECAM_LOCK);
        pci_cfg_read32(bus, dev, func, offset)
    }
}

pub fn pci_cfg_write32_ecam<H, F>(
    bus: u8,
    dev: u8,
    func: u8,
    offset: u8,
    val: u32,
    mut alloc_pt_frame: F,
) where
    H: ArchHal,
    F: FnMut() -> Option<PhysAddr>,
{
    let ecam = pci_ecam_base();
    if ecam == 0 || dev >= 32 || func >= 8 {
        pci_cfg_write32(bus, dev, func, offset, val);
        return;
    }
    let aligned_off = (offset & 0xFC) as usize;
    let cfg_page = ecam
        .saturating_add((bus as u64) << 20)
        .saturating_add((dev as u64) << 15)
        .saturating_add((func as u64) << 12);

    #[cfg(target_os = "none")]
    {
        let mut cur_mapped = PCI_ECAM_LOCK.lock();
        if *cur_mapped != cfg_page {
            if arch_map_mmio_4k::<H, F>(KERNEL_PCI_ECAM_WINDOW_VADDR, cfg_page, &mut alloc_pt_frame).is_err() {
                return;
            }
            *cur_mapped = cfg_page;
        }
        let va = KERNEL_PCI_ECAM_WINDOW_VADDR + (aligned_off as u64);
        #[cfg(target_arch = "aarch64")]
        unsafe {
            core::arch::asm!("str {0:w}, [{1}]", in(reg) val, in(reg) va, options(nostack, preserves_flags));
        }
        #[cfg(not(target_arch = "aarch64"))]
        unsafe {
            core::ptr::write_volatile((va as usize) as *mut u32, val.to_le());
        }
    }

    #[cfg(not(target_os = "none"))]
    {
        let _ = (cfg_page, aligned_off, &mut alloc_pt_frame);
        pci_cfg_write32(bus, dev, func, offset, val);
    }
}

#[inline]
pub fn pci_cfg_read8(bus: u8, dev: u8, func: u8, offset: u8) -> u8 {
    let w = pci_cfg_read32(bus, dev, func, offset & 0xFC);
    ((w >> ((offset & 3) * 8)) & 0xFF) as u8
}

#[inline]
pub fn pci_cfg_read16(bus: u8, dev: u8, func: u8, offset: u8) -> u16 {
    let w = pci_cfg_read32(bus, dev, func, offset & 0xFC);
    ((w >> ((offset & 2) * 8)) & 0xFFFF) as u16
}

/// 將單一 4KB 對齊之實體 MMIO 頁映射至高半核 `KERNEL_VIRTIO_MMIO_WINDOW_BASE` 槽位（若已映射則直接重用）
pub fn map_mmio_page_slot<H, F>(phys_page: PhysAddr, mut alloc_pt_frame: F) -> Result<usize, MmioBusError>
where
    H: ArchHal,
    F: FnMut() -> Option<PhysAddr>,
{
    if phys_page == 0 || (phys_page & 0xFFF) != 0 {
        return Err(MmioBusError::UnalignedPhysAddr);
    }

    let mut trk = MMIO_SLOTS.lock();
    if let Some(existing) = trk.phys_pages[..trk.count].iter().position(|&p| p == phys_page) {
        return Ok(existing);
    }
    if trk.count >= MAX_MMIO_SLOTS {
        return Err(MmioBusError::OutOfMmioSlots);
    }
    let slot = trk.count;
    let vaddr = KERNEL_VIRTIO_MMIO_WINDOW_BASE + (slot as u64) * 4096;

    #[cfg(target_os = "none")]
    arch_map_mmio_4k::<H, F>(vaddr, phys_page, &mut alloc_pt_frame)?;

    #[cfg(not(target_os = "none"))]
    {
        let _ = (vaddr, &mut alloc_pt_frame);
    }

    trk.phys_pages[slot] = phys_page;
    trk.count += 1;
    Ok(slot)
}

#[cfg(all(
    target_os = "none",
    not(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "riscv32",
        target_arch = "loongarch64",
        target_arch = "hexagon"
    ))
))]
fn arch_map_mmio_4k<H, F>(_vaddr: u64, _phys_page: PhysAddr, _alloc_pt: &mut F) -> Result<(), MmioBusError>
where
    H: ArchHal,
    F: FnMut() -> Option<PhysAddr>,
{
    Err(MmioBusError::UnsupportedPagingMode)
}



#[cfg(all(target_arch = "hexagon", target_os = "none"))]
fn arch_map_mmio_4k<H, F>(vaddr: u64, phys_page: PhysAddr, alloc_pt: &mut F) -> Result<(), MmioBusError>
where
    H: ArchHal,
    F: FnMut() -> Option<PhysAddr>,
{
    if (phys_page >> 34) != 0 || (vaddr >> 32) != 0 {
        return Err(MmioBusError::UnsupportedPagingMode);
    }
    let root_pa = H::current_kernel_pt_root();
    let pde_idx = ((vaddr >> 22) & 0x3FF) as usize;
    let pte_idx = ((vaddr >> 12) & 0x3FF) as usize;

    let pde = H::with_phys_frame_mut(root_pa, 12, |f| {
        let off = pde_idx * 4;
        u32::from_le_bytes([f[off], f[off + 1], f[off + 2], f[off + 3]])
    })?;

    let l0_pa = if (pde & 1) != 0 {
        if (pde & 0x0E) != 0 {
            return Err(MmioBusError::HugePageConflict);
        }
        (((pde >> 10) & 0x003F_FFFF) as u64) << 12
    } else {
        let new_pt = alloc_pt().ok_or(MmioBusError::OutOfPageTableFrames)?;
        if (new_pt >> 34) != 0 {
            return Err(MmioBusError::UnsupportedPagingMode);
        }
        H::with_phys_frame_mut(new_pt, 12, |f| f.fill(0))?;
        let new_pde = (((new_pt >> 12) as u32) << 10) | 0x01;
        H::with_phys_frame_mut(root_pa, 12, |f| {
            let off = pde_idx * 4;
            f[off..off + 4].copy_from_slice(&new_pde.to_le_bytes());
        })?;
        new_pt
    };

    let leaf_pte = (((phys_page >> 12) as u32) << 10) | 0xC7;
    H::with_phys_frame_mut(l0_pa, 12, |f| {
        let off = pte_idx * 4;
        f[off..off + 4].copy_from_slice(&leaf_pte.to_le_bytes());
    })?;

    crate::arch::hexagon::hex_tlb_invalidate_vaddr(vaddr as u32);
    Ok(())
}

#[cfg(all(target_arch = "riscv32", target_os = "none"))]
fn arch_map_mmio_4k<H, F>(vaddr: u64, phys_page: PhysAddr, alloc_pt: &mut F) -> Result<(), MmioBusError>
where
    H: ArchHal,
    F: FnMut() -> Option<PhysAddr>,
{
    if (phys_page >> 34) != 0 || (vaddr >> 32) != 0 {
        return Err(MmioBusError::UnsupportedPagingMode);
    }
    let satp: u32;
    // SAFETY: 唯讀查詢當前 S-Mode Sv32 satp 根頁表位址
    unsafe {
        core::arch::asm!("csrr {}, satp", out(reg) satp, options(nomem, nostack, preserves_flags));
    }
    let root_pa = ((satp & 0x003F_FFFF) as u64) << 12;
    let pde_idx = ((vaddr >> 22) & 0x3FF) as usize;
    let pte_idx = ((vaddr >> 12) & 0x3FF) as usize;

    let pde = H::with_phys_frame_mut(root_pa, 12, |f| {
        let off = pde_idx * 4;
        u32::from_le_bytes([f[off], f[off + 1], f[off + 2], f[off + 3]])
    })?;

    let l0_pa = if (pde & 1) != 0 {
        if (pde & 0x0E) != 0 {
            return Err(MmioBusError::HugePageConflict);
        }
        (((pde >> 10) & 0x003F_FFFF) as u64) << 12
    } else {
        let new_pt = alloc_pt().ok_or(MmioBusError::OutOfPageTableFrames)?;
        if (new_pt >> 34) != 0 {
            return Err(MmioBusError::UnsupportedPagingMode);
        }
        H::with_phys_frame_mut(new_pt, 12, |f| f.fill(0))?;
        let new_pde = (((new_pt >> 12) as u32) << 10) | 0x01; // V=1 (pointer to L0)
        H::with_phys_frame_mut(root_pa, 12, |f| {
            let off = pde_idx * 4;
            f[off..off + 4].copy_from_slice(&new_pde.to_le_bytes());
        })?;
        new_pt
    };

    let leaf_pte = (((phys_page >> 12) as u32) << 10) | 0xC7; // V|R|W|A|D
    H::with_phys_frame_mut(l0_pa, 12, |f| {
        let off = pte_idx * 4;
        f[off..off + 4].copy_from_slice(&leaf_pte.to_le_bytes());
    })?;

    let va32 = vaddr as u32;
    // SAFETY: 刷新剛更新之單一 MMIO 頁 Sv32 TLB 並同步記憶體視圖
    unsafe {
        core::arch::asm!(
            "sfence.vma {v}, zero",
            "fence iorw, iorw",
            v = in(reg) va32,
            options(nostack)
        );
    }
    Ok(())
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
fn arch_map_mmio_4k<H, F>(vaddr: u64, phys_page: PhysAddr, alloc_pt: &mut F) -> Result<(), MmioBusError>
where
    H: ArchHal,
    F: FnMut() -> Option<PhysAddr>,
{
    let (cr3, cr4): (u64, u64);
    // SAFETY: 唯讀查詢當前核心 CR3 / CR4 分頁設定
    unsafe {
        core::arch::asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags));
        core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
    }
    let la57 = (cr4 & (1 << 12)) != 0;
    let shifts: &[u32] = if la57 { &[48, 39, 30, 21] } else { &[39, 30, 21] };
    let mut table_pa = cr3 & 0x000F_FFFF_FFFF_F000;

    for &sh in shifts {
        let idx = ((vaddr >> sh) & 0x1FF) as usize;
        let entry = H::with_phys_frame_mut(table_pa, 12, |f| {
            u64::from_le_bytes([
                f[idx * 8], f[idx * 8 + 1], f[idx * 8 + 2], f[idx * 8 + 3],
                f[idx * 8 + 4], f[idx * 8 + 5], f[idx * 8 + 6], f[idx * 8 + 7],
            ])
        })?;
        if (entry & 1) != 0 {
            if (entry & (1 << 7)) != 0 {
                return Err(MmioBusError::HugePageConflict);
            }
            table_pa = entry & 0x000F_FFFF_FFFF_F000;
        } else {
            let new_pt = alloc_pt().ok_or(MmioBusError::OutOfPageTableFrames)?;
            H::with_phys_frame_mut(new_pt, 12, |f| f.fill(0))?;
            let new_entry = (new_pt & 0x000F_FFFF_FFFF_F000) | 0x03; // P | RW
            H::with_phys_frame_mut(table_pa, 12, |f| {
                f[idx * 8..idx * 8 + 8].copy_from_slice(&new_entry.to_le_bytes());
            })?;
            table_pa = new_pt;
        }
    }

    let pt_idx = ((vaddr >> 12) & 0x1FF) as usize;
    // PRESENT (1) | WRITABLE (2) | PWT (8) | PCD (16) | NX (1<<63) => Uncacheable MMIO
    let leaf = (phys_page & 0x000F_FFFF_FFFF_F000) | 0x1B | (1u64 << 63);
    H::with_phys_frame_mut(table_pa, 12, |f| {
        f[pt_idx * 8..pt_idx * 8 + 8].copy_from_slice(&leaf.to_le_bytes());
    })?;
    // SAFETY: 刷新新映射之單一高半核 MMIO 虛擬頁 TLB
    unsafe {
        core::arch::asm!("invlpg [{}]", in(reg) vaddr, options(nostack, preserves_flags));
    }
    Ok(())
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
fn arch_map_mmio_4k<H, F>(vaddr: u64, phys_page: PhysAddr, alloc_pt: &mut F) -> Result<(), MmioBusError>
where
    H: ArchHal,
    F: FnMut() -> Option<PhysAddr>,
{
    let (ttbr1, tcr, mair): (u64, u64, u64);
    // SAFETY: 唯讀查詢當前 EL1 高半核頁表根與 MAIR 屬性索引
    unsafe {
        core::arch::asm!("mrs {}, ttbr1_el1", out(reg) ttbr1, options(nomem, nostack, preserves_flags));
        core::arch::asm!("mrs {}, tcr_el1", out(reg) tcr, options(nomem, nostack, preserves_flags));
        core::arch::asm!("mrs {}, mair_el1", out(reg) mair, options(nomem, nostack, preserves_flags));
    }
    let t1sz = ((tcr >> 16) & 0x3F) as u32;
    let shifts: &[u32] = if t1sz <= 16 { &[39, 30, 21] } else { &[30, 21] };
    let mut table_pa = ttbr1 & 0x0000_FFFF_FFFF_F000;

    let mut dev_attr_idx = 0u64;
    for i in 0..8u64 {
        let byte = (mair >> (i * 8)) & 0xFF;
        if byte == 0x00 || byte == 0x04 {
            dev_attr_idx = i;
            if byte == 0x00 {
                break;
            }
        }
    }

    for &sh in shifts {
        let idx = ((vaddr >> sh) & 0x1FF) as usize;
        let entry = H::with_phys_frame_mut(table_pa, 12, |f| {
            u64::from_le_bytes([
                f[idx * 8], f[idx * 8 + 1], f[idx * 8 + 2], f[idx * 8 + 3],
                f[idx * 8 + 4], f[idx * 8 + 5], f[idx * 8 + 6], f[idx * 8 + 7],
            ])
        })?;
        if (entry & 1) != 0 {
            if (entry & 0b11) == 0b01 {
                return Err(MmioBusError::HugePageConflict);
            }
            table_pa = entry & 0x0000_FFFF_FFFF_F000;
        } else {
            let new_pt = alloc_pt().ok_or(MmioBusError::OutOfPageTableFrames)?;
            H::with_phys_frame_mut(new_pt, 12, |f| f.fill(0))?;
            let new_entry = (new_pt & 0x0000_FFFF_FFFF_F000) | 0b11;
            H::with_phys_frame_mut(table_pa, 12, |f| {
                f[idx * 8..idx * 8 + 8].copy_from_slice(&new_entry.to_le_bytes());
            })?;
            table_pa = new_pt;
        }
    }

    let l3_idx = ((vaddr >> 12) & 0x1FF) as usize;
    // L3 Page (0b11) | Device-nGnRnE AttrIndx | AF (1<<10) | PXN | UXN (3<<53)
    let leaf = (phys_page & 0x0000_FFFF_FFFF_F000)
        | 0b11
        | (dev_attr_idx << 2)
        | (1u64 << 10)
        | (3u64 << 53);
    H::with_phys_frame_mut(table_pa, 12, |f| {
        f[l3_idx * 8..l3_idx * 8 + 8].copy_from_slice(&leaf.to_le_bytes());
    })?;
    // SAFETY: 同步頁表寫入並刷新新映射 MMIO 虛擬頁之 TLB
    unsafe {
        core::arch::asm!(
            "dsb ishst",
            "tlbi vaae1is, {0}",
            "dsb ish",
            "isb",
            in(reg) (vaddr >> 12),
            options(nostack, preserves_flags)
        );
    }
    Ok(())
}

#[cfg(all(target_arch = "riscv64", target_os = "none"))]
fn arch_map_mmio_4k<H, F>(vaddr: u64, phys_page: PhysAddr, alloc_pt: &mut F) -> Result<(), MmioBusError>
where
    H: ArchHal,
    F: FnMut() -> Option<PhysAddr>,
{
    let satp: u64;
    // SAFETY: 唯讀查詢當前 S-Mode satp 分頁暫存器
    unsafe {
        core::arch::asm!("csrr {}, satp", out(reg) satp, options(nomem, nostack, preserves_flags));
    }
    let mode = satp >> 60;
    let shifts: &[u32] = match mode {
        8 => &[30, 21],
        9 => &[39, 30, 21],
        10 => &[48, 39, 30, 21],
        _ => return Err(MmioBusError::UnsupportedPagingMode),
    };
    let mut table_pa = (satp & ((1u64 << 44) - 1)) << 12;

    for &sh in shifts {
        let idx = ((vaddr >> sh) & 0x1FF) as usize;
        let entry = H::with_phys_frame_mut(table_pa, 12, |f| {
            u64::from_le_bytes([
                f[idx * 8], f[idx * 8 + 1], f[idx * 8 + 2], f[idx * 8 + 3],
                f[idx * 8 + 4], f[idx * 8 + 5], f[idx * 8 + 6], f[idx * 8 + 7],
            ])
        })?;
        if (entry & 1) != 0 {
            if (entry & 0x0E) != 0 {
                return Err(MmioBusError::HugePageConflict);
            }
            table_pa = ((entry >> 10) & ((1u64 << 44) - 1)) << 12;
        } else {
            let new_pt = alloc_pt().ok_or(MmioBusError::OutOfPageTableFrames)?;
            H::with_phys_frame_mut(new_pt, 12, |f| f.fill(0))?;
            let new_entry = ((new_pt >> 12) << 10) | 0x01; // V=1 non-leaf
            H::with_phys_frame_mut(table_pa, 12, |f| {
                f[idx * 8..idx * 8 + 8].copy_from_slice(&new_entry.to_le_bytes());
            })?;
            table_pa = new_pt;
        }
    }

    let l0_idx = ((vaddr >> 12) & 0x1FF) as usize;
    // V (1) | R (2) | W (4) | A (64) | D (128) = 0xC7
    let leaf = ((phys_page >> 12) << 10) | 0xC7;
    H::with_phys_frame_mut(table_pa, 12, |f| {
        f[l0_idx * 8..l0_idx * 8 + 8].copy_from_slice(&leaf.to_le_bytes());
    })?;
    // SAFETY: 刷新新映射之單一 MMIO 虛擬頁 TLB
    unsafe {
        core::arch::asm!("sfence.vma {}, zero", in(reg) vaddr, options(nostack, preserves_flags));
    }
    Ok(())
}


#[cfg(all(target_arch = "loongarch64", target_os = "none"))]
fn arch_map_mmio_4k<H, F>(vaddr: u64, phys_page: PhysAddr, alloc_pt: &mut F) -> Result<(), MmioBusError>
where
    H: ArchHal,
    F: FnMut() -> Option<PhysAddr>,
{
    let (pgdh, pwch): (u64, u64);
    // SAFETY: 唯讀查詢 LoongArch64 高半核頁表根 PGDH 與層數設定 PWCH
    unsafe {
        core::arch::asm!("csrrd {}, 0x1a", out(reg) pgdh, options(nomem, nostack));
        core::arch::asm!("csrrd {}, 0x1d", out(reg) pwch, options(nomem, nostack));
    }
    let levels = if ((pwch >> 6) & 0x3F) != 0 { 4 } else { 3 };
    let shifts: &[u32] = if levels == 4 { &[39, 30, 21] } else { &[30, 21] };
    let mut table_pa = pgdh & 0x0000_FFFF_FFFF_F000;
    if table_pa == 0 {
        return Err(MmioBusError::UnsupportedPagingMode);
    }

    for &sh in shifts {
        let idx = ((vaddr >> sh) & 0x1FF) as usize;
        let entry = H::with_phys_frame_mut(table_pa, 12, |f| {
            u64::from_le_bytes([
                f[idx * 8], f[idx * 8 + 1], f[idx * 8 + 2], f[idx * 8 + 3],
                f[idx * 8 + 4], f[idx * 8 + 5], f[idx * 8 + 6], f[idx * 8 + 7],
            ])
        })?;
        if (entry & (1u64 << 6)) != 0 {
            return Err(MmioBusError::HugePageConflict);
        }
        let child = entry & 0x0000_FFFF_FFFF_F000;
        if child != 0 {
            table_pa = child;
        } else {
            let new_pt = alloc_pt().ok_or(MmioBusError::OutOfPageTableFrames)?;
            H::with_phys_frame_mut(new_pt, 12, |f| f.fill(0))?;
            let new_entry = new_pt & 0x0000_FFFF_FFFF_F000;
            H::with_phys_frame_mut(table_pa, 12, |f| {
                f[idx * 8..idx * 8 + 8].copy_from_slice(&new_entry.to_le_bytes());
            })?;
            table_pa = new_pt;
        }
    }

    let l0_idx = ((vaddr >> 12) & 0x1FF) as usize;
    // V(0) | D(1) | MAT=0 (SUC Strong-ordered UnCached) | G(6) | P(7) | W(8) | NX(62)
    let leaf = (phys_page & 0x0000_FFFF_FFFF_F000)
        | (1u64 << 0)
        | (1u64 << 1)
        | (1u64 << 6)
        | (1u64 << 7)
        | (1u64 << 8)
        | (1u64 << 62);
    H::with_phys_frame_mut(table_pa, 12, |f| {
        f[l0_idx * 8..l0_idx * 8 + 8].copy_from_slice(&leaf.to_le_bytes());
    })?;
    unsafe {
        core::arch::asm!("invtlb 0x6, $zero, {}", "dbar 0", in(reg) vaddr, options(nostack));
    }
    Ok(())
}

#[inline]
fn validate_slot_off(slot: usize, offset: usize, size: usize) -> Option<u64> {
    if slot >= MAX_MMIO_SLOTS || offset.checked_add(size)? > 4096 || (offset & (size - 1)) != 0 {
        return None;
    }
    let count = MMIO_SLOTS.lock().count;
    if slot >= count {
        return None;
    }
    Some(KERNEL_VIRTIO_MMIO_WINDOW_BASE + (slot as u64) * 4096 + (offset as u64))
}

pub fn mmio_read_u8(slot: usize, offset: usize) -> u8 {
    let Some(va) = validate_slot_off(slot, offset, 1) else { return 0; };
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    // SAFETY: 使用單暫存器 [Xn] 定址確保 Apple Silicon HVF Stage-2 MMIO 陷阱 100% 具 ESR_EL2.ISV=1
    unsafe {
        let out: u32;
        core::arch::asm!("ldrb {0:w}, [{1}]", out(reg) out, in(reg) va, options(nostack, preserves_flags));
        out as u8
    }
    #[cfg(all(not(target_arch = "aarch64"), target_os = "none"))]
    unsafe { core::ptr::read_volatile((va as usize) as *const u8) }
    #[cfg(not(target_os = "none"))]
    { let _ = va; HOST_MOCK_BUS.lock().mmio_pages[slot][offset] }
}

pub fn mmio_write_u8(slot: usize, offset: usize, val: u8) {
    let Some(va) = validate_slot_off(slot, offset, 1) else { return; };
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    unsafe {
        core::arch::asm!("strb {0:w}, [{1}]", in(reg) (val as u32), in(reg) va, options(nostack, preserves_flags));
    }
    #[cfg(all(not(target_arch = "aarch64"), target_os = "none"))]
    unsafe { core::ptr::write_volatile((va as usize) as *mut u8, val) }
    #[cfg(not(target_os = "none"))]
    { let _ = va; HOST_MOCK_BUS.lock().mmio_pages[slot][offset] = val; }
}

pub fn mmio_read_u16(slot: usize, offset: usize) -> u16 {
    let Some(va) = validate_slot_off(slot, offset, 2) else { return 0; };
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    unsafe {
        let out: u32;
        core::arch::asm!("ldrh {0:w}, [{1}]", out(reg) out, in(reg) va, options(nostack, preserves_flags));
        out as u16
    }
    #[cfg(all(not(target_arch = "aarch64"), target_os = "none"))]
    { u16::from_le(unsafe { core::ptr::read_volatile((va as usize) as *const u16) }) }
    #[cfg(not(target_os = "none"))]
    {
        let _ = va;
        let b = &HOST_MOCK_BUS.lock().mmio_pages[slot];
        u16::from_le_bytes([b[offset], b[offset + 1]])
    }
}

pub fn mmio_write_u16(slot: usize, offset: usize, val: u16) {
    let Some(va) = validate_slot_off(slot, offset, 2) else { return; };
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    unsafe {
        core::arch::asm!("strh {0:w}, [{1}]", in(reg) (val as u32), in(reg) va, options(nostack, preserves_flags));
    }
    #[cfg(all(not(target_arch = "aarch64"), target_os = "none"))]
    unsafe { core::ptr::write_volatile((va as usize) as *mut u16, val.to_le()) }
    #[cfg(not(target_os = "none"))]
    {
        let _ = va;
        HOST_MOCK_BUS.lock().mmio_pages[slot][offset..offset + 2].copy_from_slice(&val.to_le_bytes());
    }
}

pub fn mmio_read_u32(slot: usize, offset: usize) -> u32 {
    let Some(va) = validate_slot_off(slot, offset, 4) else { return 0; };
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    unsafe {
        let out: u32;
        core::arch::asm!("ldr {0:w}, [{1}]", out(reg) out, in(reg) va, options(nostack, preserves_flags));
        out
    }
    #[cfg(all(not(target_arch = "aarch64"), target_os = "none"))]
    { u32::from_le(unsafe { core::ptr::read_volatile((va as usize) as *const u32) }) }
    #[cfg(not(target_os = "none"))]
    {
        let _ = va;
        let b = &HOST_MOCK_BUS.lock().mmio_pages[slot];
        u32::from_le_bytes([b[offset], b[offset + 1], b[offset + 2], b[offset + 3]])
    }
}

pub fn mmio_write_u32(slot: usize, offset: usize, val: u32) {
    let Some(va) = validate_slot_off(slot, offset, 4) else { return; };
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    unsafe {
        core::arch::asm!("str {0:w}, [{1}]", in(reg) val, in(reg) va, options(nostack, preserves_flags));
    }
    #[cfg(all(not(target_arch = "aarch64"), target_os = "none"))]
    unsafe { core::ptr::write_volatile((va as usize) as *mut u32, val.to_le()) }
    #[cfg(not(target_os = "none"))]
    {
        let _ = va;
        HOST_MOCK_BUS.lock().mmio_pages[slot][offset..offset + 4].copy_from_slice(&val.to_le_bytes());
    }
}

/// 跨架構單調微秒時鐘（供桌面合成器推進 60 FPS 非線性彈簧與 Quartic Ease-Out 動畫）
pub fn monotonic_micros() -> u64 {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    unsafe {
        use core::sync::atomic::{AtomicU64, Ordering};
        static TSC_PER_US: AtomicU64 = AtomicU64::new(0);

        #[inline(always)]
        fn rdtsc64() -> u64 {
            let (lo, hi): (u32, u32);
            // SAFETY: Ring 0 唯讀查詢 x86_64 時間戳記計數器
            unsafe {
                core::arch::asm!("rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags));
            }
            ((hi as u64) << 32) | (lo as u64)
        }

        let mut rate = TSC_PER_US.load(Ordering::Relaxed);
        if rate == 0 {
            // 透過標準 8254 PIT Channel 2 靜音計時 2000us (2386 ticks @ 1.193182 MHz) 一次性校準真實 TSC 速率
            let mut p61: u8;
            core::arch::asm!("in al, 0x61", out("al") p61, options(nomem, nostack, preserves_flags));
            rate = 1_000; // QEMU TCG 預設 1 GHz 虛擬 TSC 基準
            if p61 != 0xFF {
                let gate_on = (p61 & !0x02) | 0x01; // 強制關閉揚聲器音訊 (bit 1=0)，開啟計數閘門 (bit 0=1)
                core::arch::asm!("out 0x61, al", in("al") gate_on, options(nomem, nostack, preserves_flags));
                core::arch::asm!("out 0x43, al", in("al") 0xB0u8, options(nomem, nostack, preserves_flags));
                let reload: u16 = 2386;
                core::arch::asm!("out 0x42, al", in("al") (reload as u8), options(nomem, nostack, preserves_flags));
                core::arch::asm!("out 0x42, al", in("al") ((reload >> 8) as u8), options(nomem, nostack, preserves_flags));

                let t0 = rdtsc64();
                let mut spins = 0u32;
                loop {
                    let st: u8;
                    core::arch::asm!("in al, 0x61", out("al") st, options(nomem, nostack, preserves_flags));
                    if (st & 0x20) != 0 {
                        let dt = rdtsc64().wrapping_sub(t0);
                        rate = (dt / 2_000).clamp(100, 10_000);
                        break;
                    }
                    spins += 1;
                    if spins >= 2_000_000 {
                        break;
                    }
                    core::hint::spin_loop();
                }
                core::arch::asm!("out 0x61, al", in("al") (p61 & !0x03), options(nomem, nostack, preserves_flags));
            }
            TSC_PER_US.store(rate, Ordering::Relaxed);
        }
        rdtsc64() / rate
    }
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    unsafe {
        let (cnt, frq): (u64, u64);
        core::arch::asm!("mrs {}, cntvct_el0", out(reg) cnt, options(nomem, nostack, preserves_flags));
        core::arch::asm!("mrs {}, cntfrq_el0", out(reg) frq, options(nomem, nostack, preserves_flags));
        let f = (frq / 1_000_000).max(1);
        cnt / f
    }
    #[cfg(all(target_arch = "riscv64", target_os = "none"))]
    unsafe {
        let t: u64;
        core::arch::asm!("csrr {}, time", out(reg) t, options(nomem, nostack, preserves_flags));
        t / 10 // QEMU RISC-V virt timebase = 10 MHz
    }
    #[cfg(all(target_arch = "loongarch64", target_os = "none"))]
    {
        let ticks = crate::LoongArch64Hal::monotonic_ticks();
        let div = (crate::LoongArch64Hal::monotonic_freq_hz() / 1_000_000).max(1);
        ticks / div
    }
    #[cfg(all(target_arch = "riscv32", target_os = "none"))]
    unsafe {
        let (mut hi1, mut lo, mut hi2): (u32, u32, u32);
        loop {
            core::arch::asm!("csrr {}, timeh", out(reg) hi1, options(nomem, nostack, preserves_flags));
            core::arch::asm!("csrr {}, time", out(reg) lo, options(nomem, nostack, preserves_flags));
            core::arch::asm!("csrr {}, timeh", out(reg) hi2, options(nomem, nostack, preserves_flags));
            if hi1 == hi2 {
                break;
            }
        }
        (((hi1 as u64) << 32) | (lo as u64)) / 10
    }
    #[cfg(all(target_arch = "s390x", target_os = "none"))]
    {
        crate::arch::s390x::tod_micros()
    }
    #[cfg(all(target_arch = "hexagon", target_os = "none"))]
    {
        let ticks = crate::HexagonHal::read_qtimer_ticks();
        (ticks / 96) * 5 + ((ticks % 96) * 5) / 96
    }
    #[cfg(all(
        target_os = "none",
        not(any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "riscv32",
            target_arch = "loongarch64",
            target_arch = "s390x",
            target_arch = "hexagon"
        ))
    ))]
    {
        static FALLBACK_US: crate::sync::PortableAtomicU64 = crate::sync::PortableAtomicU64::new(0);
        FALLBACK_US.fetch_add(16_667, core::sync::atomic::Ordering::Relaxed) + 16_667
    }
    #[cfg(not(target_os = "none"))]
    {
        use core::sync::atomic::{AtomicU64, Ordering};
        static MOCK_US: AtomicU64 = AtomicU64::new(0);
        MOCK_US.fetch_add(16_667, Ordering::Relaxed) + 16_667
    }
}
