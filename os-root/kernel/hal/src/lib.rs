// kernel/hal/src/lib.rs
#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

pub mod traits;
pub use traits::{
    ArchHal, BootHandOff, HalError, IommuStatus, PhysAccessStrategy, PhysAddr, PhysMemRegion,
    PhysRegionKind,
};

use abi::{CapPtr, PageGranularityMask, TeeInvocation, TeeProviderId, ThreadArchConfig};

mod phys_window {
    use super::{HalError, PhysAccessStrategy, PhysAddr};
    use core::sync::atomic::{AtomicUsize, Ordering};

    static PHYS_WINDOW_STATE: AtomicUsize = AtomicUsize::new(0);

    pub fn init(strategy: PhysAccessStrategy) -> Result<(), HalError> {
        match strategy {
            PhysAccessStrategy::LinearHhdm { base_offset } => {
                if cfg!(target_pointer_width = "32") {
                    return Err(HalError::UnsupportedFeature);
                }
                if base_offset == 0 || (base_offset & 0xFFF) != 0 {
                    return Err(HalError::InvalidAlignment);
                }
                PHYS_WINDOW_STATE.store(base_offset, Ordering::Release);
                Ok(())
            }
            PhysAccessStrategy::ScopedFixmap { slots_per_cpu } => {
                if slots_per_cpu == 0 {
                    return Err(HalError::InvalidAlignment);
                }
                PHYS_WINDOW_STATE.store(slots_per_cpu as usize, Ordering::Release);
                Ok(())
            }
        }
    }

    #[cfg(target_pointer_width = "64")]
    pub fn with_frame_mut<R, F>(paddr: PhysAddr, page_shift: u8, f: F) -> Result<R, HalError>
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        if !(12..=16).contains(&page_shift) {
            return Err(HalError::InvalidAlignment);
        }
        let frame_size = 1usize << page_shift;
        if (paddr & ((frame_size as u64) - 1)) != 0 {
            return Err(HalError::InvalidAlignment);
        }

        let hhdm_base = PHYS_WINDOW_STATE.load(Ordering::Acquire);
        if hhdm_base == 0 {
            return Err(HalError::HardwareFault);
        }

        let paddr_usize = usize::try_from(paddr).map_err(|_| HalError::HardwareFault)?;
        let virt_addr = hhdm_base
            .checked_add(paddr_usize)
            .ok_or(HalError::HardwareFault)?;

        let ptr = core::ptr::with_exposed_provenance_mut::<u8>(virt_addr);
        // SAFETY: 呼叫方保證該實體頁屬於受控 RAM 且非嵌套獨佔存取；HHDM 已由引導器線性映射
        let slice = unsafe { core::slice::from_raw_parts_mut(ptr, frame_size) };
        Ok(f(slice))
    }

    #[cfg(target_pointer_width = "32")]
    pub fn with_frame_mut<R, F>(paddr: PhysAddr, page_shift: u8, _f: F) -> Result<R, HalError>
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        if page_shift != 12 || (paddr & 0xFFF) != 0 {
            return Err(HalError::InvalidAlignment);
        }
        if PHYS_WINDOW_STATE.load(Ordering::Acquire) == 0 {
            return Err(HalError::HardwareFault);
        }
        Err(HalError::UnsupportedFeature)
    }

    pub fn zeroize_frame_volatile<H: super::ArchHal>(
        paddr: PhysAddr,
        page_shift: u8,
    ) -> Result<(), HalError> {
        H::with_phys_frame_mut(paddr, page_shift, |buf| {
            for byte in buf.iter_mut() {
                // SAFETY: write_volatile 防止編譯器將釋放前嘅金鑰清零優化刪除
                unsafe {
                    core::ptr::write_volatile(byte, 0);
                }
            }
        })
    }
}

// ============================================================================
// 1. x86_64 架構實作
// ============================================================================
#[cfg(target_arch = "x86_64")]
pub struct X86_64Hal;

#[cfg(target_arch = "x86_64")]
impl X86_64Hal {
    #[inline]
    unsafe fn outb(port: u16, val: u8) {
        unsafe {
            core::arch::asm!(
                "out dx, al",
                in("dx") port,
                in("al") val,
                options(nomem, nostack, preserves_flags)
            );
        }
    }

    #[inline]
    unsafe fn inb(port: u16) -> u8 {
        let ret: u8;
        unsafe {
            core::arch::asm!(
                "in al, dx",
                out("al") ret,
                in("dx") port,
                options(nomem, nostack, preserves_flags)
            );
        }
        ret
    }
}

#[cfg(target_arch = "x86_64")]
impl ArchHal for X86_64Hal {
    fn arch_name() -> &'static str { "x86_64" }

    fn early_init() {
        unsafe {
            Self::outb(0x3F8 + 1, 0x00);
            Self::outb(0x3F8 + 3, 0x80);
            Self::outb(0x3F8 + 0, 0x01);
            Self::outb(0x3F8 + 1, 0x00);
            Self::outb(0x3F8 + 3, 0x03);
            Self::outb(0x3F8 + 2, 0xC7);
        }
    }

    fn debug_write_str(s: &str) {
        for &b in s.as_bytes() {
            unsafe {
                while (Self::inb(0x3F8 + 5) & 0x20) == 0 {}
                Self::outb(0x3F8, b);
            }
        }
    }

    fn init_phys_access(strategy: PhysAccessStrategy) -> Result<(), HalError> {
        phys_window::init(strategy)
    }

    fn with_phys_frame_mut<R, F>(paddr: PhysAddr, page_shift: u8, f: F) -> Result<R, HalError>
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        phys_window::with_frame_mut(paddr, page_shift, f)
    }

    fn iommu_lockdown_early(handoff: &BootHandOff<'_>) -> Result<IommuStatus, HalError> {
        let _ = handoff.acpi_rsdp_phys;
        Ok(IommuStatus::DeferredToBusScan)
    }

    fn supported_page_granularities() -> PageGranularityMask {
        PageGranularityMask::PAGE_4K
    }

    fn map_secret_page(_vaddr: CapPtr, _paddr: PhysAddr, page_shift: u8) -> Result<(), HalError> {
        if page_shift < 12 { return Err(HalError::InvalidAlignment); }
        Ok(())
    }

    fn unmap_and_zeroize_secret(
        _vaddr: CapPtr,
        paddr: PhysAddr,
        page_shift: u8,
    ) -> Result<(), HalError> {
        phys_window::zeroize_frame_volatile::<Self>(paddr, page_shift)
    }

    fn sync_icache_range(_start: CapPtr, _len: usize) {
        unsafe { core::arch::asm!("mfence", options(nostack, preserves_flags)); }
    }

    fn apply_thread_arch_config(cfg: &ThreadArchConfig) -> Result<bool, HalError> {
        let _ = (cfg.host_runtime_tls, cfg.guest_app_tls);
        Ok(true)
    }

    fn scrub_crypto_registers() {}

    fn tee_invoke(req: &TeeInvocation) -> Result<u64, HalError> {
        match req.provider {
            TeeProviderId::DiscreteTpm2 | TeeProviderId::CustomCryptoChip0 => Ok(0),
            _ => Err(HalError::UnsupportedFeature),
        }
    }

    fn wait_for_interrupt() {
        unsafe { core::arch::asm!("hlt", options(nomem, nostack, preserves_flags)); }
    }
}

// ============================================================================
// 2. AArch64 架構實作
// ============================================================================
#[cfg(target_arch = "aarch64")]
pub struct Aarch64Hal;

#[cfg(target_arch = "aarch64")]
impl ArchHal for Aarch64Hal {
    fn arch_name() -> &'static str { "aarch64" }
    fn early_init() {}

    fn debug_write_str(s: &str) {
        for &b in s.as_bytes() {
            let ch = b;
            unsafe {
                core::arch::asm!(
                    "mov x0, #0x03",
                    "mov x1, {ptr}",
                    "hlt #0xF000",
                    ptr = in(reg) &ch as *const u8,
                    out("x0") _,
                    out("x1") _,
                    options(nostack)
                );
            }
        }
    }

    fn init_phys_access(strategy: PhysAccessStrategy) -> Result<(), HalError> {
        phys_window::init(strategy)
    }

    fn with_phys_frame_mut<R, F>(paddr: PhysAddr, page_shift: u8, f: F) -> Result<R, HalError>
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        phys_window::with_frame_mut(paddr, page_shift, f)
    }

    fn iommu_lockdown_early(handoff: &BootHandOff<'_>) -> Result<IommuStatus, HalError> {
        let _ = (handoff.acpi_rsdp_phys, handoff.dtb_phys);
        Ok(IommuStatus::DeferredToBusScan)
    }

    fn supported_page_granularities() -> PageGranularityMask {
        PageGranularityMask::PAGE_4K | PageGranularityMask::PAGE_16K | PageGranularityMask::PAGE_64K
    }

    fn map_secret_page(_vaddr: CapPtr, _paddr: PhysAddr, page_shift: u8) -> Result<(), HalError> {
        if page_shift != 12 && page_shift != 14 && page_shift != 16 {
            return Err(HalError::InvalidAlignment);
        }
        Ok(())
    }

    fn unmap_and_zeroize_secret(
        _vaddr: CapPtr,
        paddr: PhysAddr,
        page_shift: u8,
    ) -> Result<(), HalError> {
        phys_window::zeroize_frame_volatile::<Self>(paddr, page_shift)
    }

    fn sync_icache_range(_start: CapPtr, _len: usize) {
        unsafe {
            core::arch::asm!(
                "dsb ish",
                "ic ialluis",
                "dsb ish",
                "isb",
                options(nostack)
            );
        }
    }

    fn apply_thread_arch_config(cfg: &ThreadArchConfig) -> Result<bool, HalError> {
        unsafe {
            core::arch::asm!(
                "msr tpidr_el0, {guest}",
                guest = in(reg) cfg.guest_app_tls.addr(),
                options(nomem, nostack)
            );
        }
        Ok(false)
    }

    fn scrub_crypto_registers() {}

    fn tee_invoke(req: &TeeInvocation) -> Result<u64, HalError> {
        match req.provider {
            TeeProviderId::ArmTrustZoneSmc | TeeProviderId::CustomCryptoChip0 => Ok(0),
            _ => Err(HalError::UnsupportedFeature),
        }
    }

    fn wait_for_interrupt() {
        unsafe { core::arch::asm!("wfi", options(nomem, nostack)); }
    }
}

// ============================================================================
// 3. RISC-V 64 架構實作
// ============================================================================
#[cfg(target_arch = "riscv64")]
pub struct Riscv64Hal;

#[cfg(target_arch = "riscv64")]
impl ArchHal for Riscv64Hal {
    fn arch_name() -> &'static str { "riscv64" }
    fn early_init() {}

    fn debug_write_str(s: &str) {
        for &b in s.as_bytes() {
            unsafe {
                core::arch::asm!(
                    "ecall",
                    inout("a0") b as usize => _,
                    in("a7") 0x01usize,
                    options(nomem, nostack)
                );
            }
        }
    }

    fn init_phys_access(strategy: PhysAccessStrategy) -> Result<(), HalError> {
        phys_window::init(strategy)
    }

    fn with_phys_frame_mut<R, F>(paddr: PhysAddr, page_shift: u8, f: F) -> Result<R, HalError>
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        phys_window::with_frame_mut(paddr, page_shift, f)
    }

    fn iommu_lockdown_early(handoff: &BootHandOff<'_>) -> Result<IommuStatus, HalError> {
        let _ = handoff.dtb_phys;
        Ok(IommuStatus::DeferredToBusScan)
    }

    fn supported_page_granularities() -> PageGranularityMask {
        PageGranularityMask::PAGE_4K
    }

    fn map_secret_page(_vaddr: CapPtr, _paddr: PhysAddr, page_shift: u8) -> Result<(), HalError> {
        if page_shift < 12 { return Err(HalError::InvalidAlignment); }
        Ok(())
    }

    fn unmap_and_zeroize_secret(
        _vaddr: CapPtr,
        paddr: PhysAddr,
        page_shift: u8,
    ) -> Result<(), HalError> {
        phys_window::zeroize_frame_volatile::<Self>(paddr, page_shift)
    }

    fn sync_icache_range(_start: CapPtr, _len: usize) {
        unsafe { core::arch::asm!("fence.i", options(nomem, nostack)); }
    }

    fn apply_thread_arch_config(cfg: &ThreadArchConfig) -> Result<bool, HalError> {
        let _ = cfg;
        Ok(false)
    }

    fn scrub_crypto_registers() {}

    fn tee_invoke(req: &TeeInvocation) -> Result<u64, HalError> {
        match req.provider {
            TeeProviderId::RiscvSbiTee | TeeProviderId::CustomCryptoChip0 => Ok(0),
            _ => Err(HalError::UnsupportedFeature),
        }
    }

    fn wait_for_interrupt() {
        unsafe { core::arch::asm!("wfi", options(nomem, nostack)); }
    }
}

// ============================================================================
// 4. MockHal 虛擬測試架構（宿主機測試專用稀疏持久化 RAM 模擬器，裸機編譯零體積開銷）
// ============================================================================
#[cfg(not(target_os = "none"))]
mod mock_ram {
    use super::{HalError, PhysAddr};
    use core::cell::UnsafeCell;
    use core::sync::atomic::{AtomicBool, Ordering};

    const MOCK_SLOTS: usize = 64;

    struct MockRamPool {
        tags: [u64; MOCK_SLOTS],
        used: [bool; MOCK_SLOTS],
        frames: [[u8; 4096]; MOCK_SLOTS],
    }

    struct SyncPool {
        lock: AtomicBool,
        data: UnsafeCell<MockRamPool>,
    }

    // SAFETY: 所有訪問均受 AtomicBool 自旋鎖序列化保護
    unsafe impl Sync for SyncPool {}

    static POOL: SyncPool = SyncPool {
        lock: AtomicBool::new(false),
        data: UnsafeCell::new(MockRamPool {
            tags: [0; MOCK_SLOTS],
            used: [false; MOCK_SLOTS],
            frames: [[0xAA; 4096]; MOCK_SLOTS],
        }),
    };

    struct LockGuard<'a>(&'a AtomicBool);
    impl Drop for LockGuard<'_> {
        fn drop(&mut self) {
            self.0.store(false, Ordering::Release);
        }
    }

    pub fn with_frame<R, F>(paddr: PhysAddr, f: F) -> Result<R, HalError>
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        while POOL
            .lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        let _guard = LockGuard(&POOL.lock);

        // SAFETY: 已取得自旋鎖獨佔權，且 PMM 保證絕不嵌套呼叫 with_phys_frame_mut
        let pool = unsafe { &mut *POOL.data.get() };

        let mut slot = None;
        for i in 0..MOCK_SLOTS {
            if pool.used[i] && pool.tags[i] == paddr {
                slot = Some(i);
                break;
            }
        }
        if slot.is_none() {
            for i in 0..MOCK_SLOTS {
                if !pool.used[i] {
                    pool.used[i] = true;
                    pool.tags[i] = paddr;
                    pool.frames[i] = [0xAA; 4096];
                    slot = Some(i);
                    break;
                }
            }
        }

        let idx = slot.ok_or(HalError::HardwareFault)?;
        Ok(f(&mut pool.frames[idx]))
    }
}

pub struct MockHal;

impl ArchHal for MockHal {
    fn arch_name() -> &'static str { "mock_arch" }
    fn early_init() {}
    fn debug_write_str(_s: &str) {}

    fn init_phys_access(strategy: PhysAccessStrategy) -> Result<(), HalError> {
        match strategy {
            PhysAccessStrategy::LinearHhdm { base_offset } if base_offset == 0 => {
                Err(HalError::InvalidAlignment)
            }
            PhysAccessStrategy::ScopedFixmap { slots_per_cpu } if slots_per_cpu == 0 => {
                Err(HalError::InvalidAlignment)
            }
            _ => Ok(()),
        }
    }

    fn with_phys_frame_mut<R, F>(paddr: PhysAddr, page_shift: u8, f: F) -> Result<R, HalError>
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        if page_shift != 12 || (paddr & 0xFFF) != 0 {
            return Err(HalError::InvalidAlignment);
        }
        #[cfg(not(target_os = "none"))]
        {
            mock_ram::with_frame(paddr, f)
        }
        #[cfg(target_os = "none")]
        {
            let mut dummy = [0u8; 4096];
            Ok(f(&mut dummy))
        }
    }

    fn iommu_lockdown_early(_h: &BootHandOff<'_>) -> Result<IommuStatus, HalError> {
        Ok(IommuStatus::LockedDownStrict)
    }

    fn supported_page_granularities() -> PageGranularityMask {
        PageGranularityMask::PAGE_4K | PageGranularityMask::PAGE_16K
    }

    fn map_secret_page(_v: CapPtr, _p: PhysAddr, _s: u8) -> Result<(), HalError> { Ok(()) }

    fn unmap_and_zeroize_secret(
        _v: CapPtr,
        paddr: PhysAddr,
        page_shift: u8,
    ) -> Result<(), HalError> {
        phys_window::zeroize_frame_volatile::<Self>(paddr, page_shift)
    }

    fn sync_icache_range(_start: CapPtr, _len: usize) {}
    fn apply_thread_arch_config(_cfg: &ThreadArchConfig) -> Result<bool, HalError> { Ok(true) }
    fn scrub_crypto_registers() {}
    fn tee_invoke(_req: &TeeInvocation) -> Result<u64, HalError> { Ok(0) }
    fn wait_for_interrupt() {}
}
