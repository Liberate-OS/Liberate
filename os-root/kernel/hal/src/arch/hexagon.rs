// kernel/hal/src/arch/hexagon.rs
// Qualcomm Hexagon V68 (32-bit VLIW, 3G/1G Wired + Software-TLB 2-Level 4KB Paging + ScopedFixmap) 硬體抽象層

use crate::sync::PortableAtomicU64;
use crate::traits::*;
use crate::{
    fb_console, phys_window, register_global_syscall_hook, register_global_timer_hook, HalError,
    USER_PREEMPT_ACTIVE,
};
use abi::{
    CapPtr, FaultAccessKind, PageGranularityMask, TeeInvocation, TeeProviderId, ThreadArchConfig,
    TrapEvent, TrapReason,
};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

pub const KERNEL_VA_PA_OFF: u32 = 0xC000_0000;
pub const UART0_PHYS: PhysAddr = 0x1000_0000;
pub const QTIMER_AC_PHYS: PhysAddr = 0xFC90_0000;
pub const L2VIC_PHYS: PhysAddr = 0xFC91_0000;
pub const QTIMER_VIEW0_PHYS: PhysAddr = 0xFC92_1000;
pub const VIRTIO_MMIO_BASE_PHYS: PhysAddr = 0x1100_0000;
pub const VIRTIO_MMIO_STRIDE: PhysAddr = 0x0000_1000;
pub const VIRTIO_MMIO_COUNT: usize = 8;

/// 常駐 Wired TLB[16..19] 早期 MMIO 虛擬位址（與 PDE[1021] VirtIO 0xFF40_0000..0xFF4F_FFFF 零重疊）
pub const EARLY_UART0_VADDR: usize = 0xFF70_0000;
pub const EARLY_QTIMER_AC_VADDR: usize = 0xFF70_1000;
pub const EARLY_L2VIC_VADDR: usize = 0xFF70_2000;
pub const EARLY_QTIMER_VIEW0_VADDR: usize = 0xFF70_3000;

/// 32 MiB 唯讀 LBPK 啟動包視窗（QEMU -device loader 載入於 PA 0x0C00_0000，Wired 於 VA 0xCC00_0000）
pub const BOOTPACK_PHYS: PhysAddr = 0x0C00_0000;
pub const BOOTPACK_VADDR: usize = 0xCC00_0000;
pub const BOOTPACK_MAX_BYTES: usize = 32 * 1024 * 1024;

pub const QTIMER_FREQ_HZ: u64 = 19_200_000;
const DYNAMIC_TLB_FIRST: u32 = 24;
const DYNAMIC_TLB_LIMIT: u32 = 128;

#[repr(C, align(4096))]
pub struct HexagonPageTable {
    pub entries: [AtomicU32; 1024],
}

impl HexagonPageTable {
    pub const fn new() -> Self {
        Self {
            entries: [const { AtomicU32::new(0) }; 1024],
        }
    }
}

static HEX_KERNEL_ROOT_PT: HexagonPageTable = HexagonPageTable::new();
static HEX_KERNEL_ROOT_PA: AtomicU32 = AtomicU32::new(0);
static HEX_ACTIVE_PT_ROOT_PA: AtomicU32 = AtomicU32::new(0);
static HEX_TLB_RR_CURSOR: AtomicU32 = AtomicU32::new(0);

static HEX_TIMER_INTERVAL: AtomicU32 = AtomicU32::new(192_000);
static HEX_TIMER_ACTIVE: AtomicBool = AtomicBool::new(false);
static HEX_LAST_IRQ_ID: AtomicU32 = AtomicU32::new(0xFFFF);
static HEX_QTIMER_AC_VA: AtomicU32 = AtomicU32::new(EARLY_QTIMER_AC_VADDR as u32);
static HEX_L2VIC_VA: AtomicU32 = AtomicU32::new(EARLY_L2VIC_VADDR as u32);
static HEX_QTIMER_VIEW_VA: AtomicU32 = AtomicU32::new(EARLY_QTIMER_VIEW0_VADDR as u32);
static HEX_BOOT_DTB_PHYS: PortableAtomicU64 = PortableAtomicU64::new(0);
static HEX_QTIMER_VID: AtomicU32 = AtomicU32::new(0xFFFF);
static HEX_USER_ENTER_TICKS: PortableAtomicU64 = PortableAtomicU64::new(0);
static HEX_PREEMPT_LOG_COUNT: AtomicU32 = AtomicU32::new(0);

#[inline]
pub const fn sym_addr_to_pa(addr: usize) -> u32 {
    let a = addr as u32;
    if a >= KERNEL_VA_PA_OFF {
        a - KERNEL_VA_PA_OFF
    } else {
        a
    }
}

#[cfg(all(target_arch = "hexagon", target_os = "none"))]
#[inline]
pub fn hex_tlb_invalidate_vaddr(va: u32) {
    let vpn = va >> 12;
    let idx = unsafe { hexagon_traps::_hex_tlbp(vpn) };
    if (idx & 0x8000_0000) == 0 && idx >= DYNAMIC_TLB_FIRST && idx < DYNAMIC_TLB_LIMIT {
        unsafe {
            hexagon_traps::_hex_tlbw(0, 0, idx);
        }
    }
}

#[cfg(not(all(target_arch = "hexagon", target_os = "none")))]
#[inline]
pub fn hex_tlb_invalidate_vaddr(_va: u32) {}

#[cfg(all(target_arch = "hexagon", target_os = "none"))]
pub fn hex_tlb_flush_all_dynamic() {
    for idx in DYNAMIC_TLB_FIRST..DYNAMIC_TLB_LIMIT {
        unsafe {
            hexagon_traps::_hex_tlbw(0, 0, idx);
        }
    }
}

#[cfg(not(all(target_arch = "hexagon", target_os = "none")))]
pub fn hex_tlb_flush_all_dynamic() {}

pub fn hex_activate_kernel_root(new_root: PhysAddr) {
    let pa32 = new_root as u32;
    HEX_KERNEL_ROOT_PA.store(pa32, Ordering::Release);
    HEX_ACTIVE_PT_ROOT_PA.store(pa32, Ordering::Release);
    hex_tlb_flush_all_dynamic();
}

pub struct HexagonHal;

impl HexagonHal {
    pub fn set_boot_dtb_phys(dtb_phys: u64) {
        HEX_BOOT_DTB_PHYS.store(dtb_phys, Ordering::Release);
    }

    pub fn boot_dtb_phys() -> u64 {
        HEX_BOOT_DTB_PHYS.load(Ordering::Acquire)
    }

    pub fn init_kernel_page_tables() -> PhysAddr {
        let fixmap_l0_pa = sym_addr_to_pa(phys_window::fixmap_l0_table_vaddr());
        let fixmap_pde = ((fixmap_l0_pa >> 12) << 10) | 0x1;
        HEX_KERNEL_ROOT_PT.entries[phys_window::KERNEL_FIXMAP_32_PDE_INDEX]
            .store(fixmap_pde, Ordering::Release);

        let root_pa = sym_addr_to_pa(core::ptr::addr_of!(HEX_KERNEL_ROOT_PT) as usize);
        HEX_KERNEL_ROOT_PA.store(root_pa, Ordering::Release);
        HEX_ACTIVE_PT_ROOT_PA.store(root_pa, Ordering::Release);

        phys_window::activate_32bit_fixmap_hw(phys_window::Fixmap32PteKind::Riscv32Sv32, true);
        root_pa as u64
    }

    #[cfg(all(target_arch = "hexagon", target_os = "none"))]
    #[inline]
    fn mmio_uart_base() -> usize {
        let sc: u32;
        unsafe {
            core::arch::asm!("{} = syscfg", out(reg) sc, options(nomem, nostack));
        }
        if (sc & 1) != 0 {
            EARLY_UART0_VADDR
        } else {
            UART0_PHYS as usize
        }
    }

    #[cfg(all(target_arch = "hexagon", target_os = "none"))]
    fn uart_putc(byte: u8) {
        let base = Self::mmio_uart_base();
        unsafe {
            let fr = core::ptr::with_exposed_provenance::<u32>(base + 0x18);
            for _ in 0..10_000u32 {
                if (core::ptr::read_volatile(fr) & (1u32 << 5)) == 0 {
                    break;
                }
                core::hint::spin_loop();
            }
            let dr = core::ptr::with_exposed_provenance_mut::<u32>(base);
            core::ptr::write_volatile(dr, byte as u32);
        }
    }

    #[cfg(all(target_arch = "hexagon", target_os = "none"))]
    pub fn read_qtimer_ticks() -> u64 {
        let sc: u32;
        unsafe {
            core::arch::asm!("{} = syscfg", out(reg) sc, options(nomem, nostack));
        }
        let base = if (sc & 1) != 0 {
            HEX_QTIMER_VIEW_VA.load(Ordering::Acquire) as usize
        } else {
            QTIMER_VIEW0_PHYS as usize
        };
        unsafe {
            let lo_ptr = core::ptr::with_exposed_provenance::<u32>(base);
            let hi_ptr = core::ptr::with_exposed_provenance::<u32>(base + 4);
            loop {
                let hi1 = core::ptr::read_volatile(hi_ptr);
                let lo = core::ptr::read_volatile(lo_ptr);
                let hi2 = core::ptr::read_volatile(hi_ptr);
                if hi1 == hi2 {
                    return ((hi1 as u64) << 32) | (lo as u64);
                }
            }
        }
    }

    #[cfg(all(target_arch = "hexagon", target_os = "none"))]
    pub(crate) fn arm_qtimer_countdown(ticks: u32) {
        let ac_va = HEX_QTIMER_AC_VA.load(Ordering::Acquire) as usize;
        let l2_va = HEX_L2VIC_VA.load(Ordering::Acquire) as usize;
        let vw_va = HEX_QTIMER_VIEW_VA.load(Ordering::Acquire) as usize;
        unsafe {
            core::ptr::write_volatile(
                core::ptr::with_exposed_provenance_mut::<u32>(ac_va + 0x40),
                0x3F,
            );
            let qvid = HEX_QTIMER_VID.load(Ordering::Acquire);
            let target_vid = if qvid < 128 { qvid } else { 2 };
            let target_word = (target_vid / 32) as usize;
            let target_bit = 1u32 << (target_vid % 32);
            for w in 0..4usize {
                let mask = if w == target_word { target_bit } else { 0 };
                core::ptr::write_volatile(
                    core::ptr::with_exposed_provenance_mut::<u32>(l2_va + 0x200 + w * 4),
                    mask,
                );
            }
            core::ptr::write_volatile(
                core::ptr::with_exposed_provenance_mut::<u32>(vw_va + 0x28),
                ticks.max(1920),
            );
            core::ptr::write_volatile(
                core::ptr::with_exposed_provenance_mut::<u32>(vw_va + 0x2C),
                1,
            );
        }
    }

    #[cfg(all(target_arch = "hexagon", target_os = "none"))]
    pub(crate) fn mask_qtimer_hw() {
        let vw_va = HEX_QTIMER_VIEW_VA.load(Ordering::Acquire) as usize;
        unsafe {
            core::ptr::write_volatile(
                core::ptr::with_exposed_provenance_mut::<u32>(vw_va + 0x2C),
                2,
            );
        }
    }

    #[cfg(all(target_arch = "hexagon", target_os = "none"))]
    pub(crate) fn arm_user_quantum() {
        let interval = HEX_TIMER_INTERVAL.load(Ordering::Acquire).max(19_200);
        unsafe {
            core::arch::asm!("imask = {}", in(reg) 0u32, options(nomem, nostack));
            let mut sc: u32;
            core::arch::asm!("{} = syscfg", out(reg) sc, options(nomem, nostack));
            sc |= 1 << 4;
            core::arch::asm!("syscfg = {}", in(reg) sc, options(nomem, nostack));
        }
        Self::arm_qtimer_countdown(interval);
    }

    #[cfg(all(target_arch = "hexagon", target_os = "none"))]
    pub(crate) fn disarm_user_quantum() {
        Self::mask_qtimer_hw();
    }

    #[cfg(all(target_arch = "hexagon", target_os = "none"))]
    pub(crate) fn handle_timer_irq(vid: u32) {
        HEX_LAST_IRQ_ID.store(vid, Ordering::Release);
        if HEX_TIMER_ACTIVE.load(Ordering::Acquire) {
            let _ = HEX_QTIMER_VID.compare_exchange(
                0xFFFF,
                vid,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
            let interval = HEX_TIMER_INTERVAL.load(Ordering::Acquire).max(19_200);
            Self::arm_qtimer_countdown(interval);
            crate::dispatch_timer_irq();
        } else {
            Self::mask_qtimer_hw();
        }
    }
}

impl ArchHal for HexagonHal {
    fn arch_name() -> &'static str {
        "hexagon"
    }

    fn early_init() {
        let _ = Self::init_kernel_page_tables();
        hex_tlb_flush_all_dynamic();
    }

    fn debug_write_str(s: &str) {
        #[cfg(all(target_arch = "hexagon", target_os = "none"))]
        for &b in s.as_bytes() {
            if b == b'\n' {
                Self::uart_putc(b'\r');
            }
            Self::uart_putc(b);
        }
        fb_console::write_str(s);
    }

    fn init_fb_console(fb: Option<FramebufferInfo>, hhdm_offset: usize) {
        fb_console::init(fb, hhdm_offset);
    }

    fn init_trap_handling() {
        #[cfg(all(target_arch = "hexagon", target_os = "none"))]
        hexagon_traps::init_evb();
    }

    fn trigger_test_breakpoint() {
        #[cfg(all(target_arch = "hexagon", target_os = "none"))]
        unsafe {
            core::arch::asm!("trap1(#0x55)", options(nostack));
        }
    }

    fn advance_ip_past_trap(event: &mut TrapEvent) {
        // Hexagon 硬體於 trap0/trap1 進入異常時已自動將 ELR 設為下一封包位址 (PC + 4)
        if event.instruction_len > 0 {
            event.instruction_ptr = event
                .instruction_ptr
                .saturating_add(event.instruction_len as u64);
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
        if page_shift < 12 {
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
        Self::sync_icache_all();
    }

    fn sync_icache_all() {
        #[cfg(all(target_arch = "hexagon", target_os = "none"))]
        unsafe {
            core::arch::asm!("isync", options(nostack));
        }
    }

    fn apply_thread_arch_config(cfg: &ThreadArchConfig) -> Result<bool, HalError> {
        let _ = cfg;
        Ok(false)
    }

    fn scrub_crypto_registers() {}

    fn tee_invoke(req: &TeeInvocation) -> Result<u64, HalError> {
        match req.provider {
            TeeProviderId::CustomCryptoChip0 => Ok(0),
            _ => Err(HalError::UnsupportedFeature),
        }
    }

    fn current_kernel_pt_root() -> PhysAddr {
        let pa = HEX_KERNEL_ROOT_PA.load(Ordering::Acquire);
        if pa != 0 {
            pa as u64
        } else {
            sym_addr_to_pa(core::ptr::addr_of!(HEX_KERNEL_ROOT_PT) as usize) as u64
        }
    }

    fn mmu_mode() -> ArchMmuMode {
        ArchMmuMode::Riscv32Sv32
    }

    fn tlb_flush_page(vaddr: u64) {
        hex_tlb_invalidate_vaddr(vaddr as u32);
    }

    fn probe_alias_u64(vaddr_write: u64, vaddr_read: u64, pattern: u64) -> u64 {
        #[cfg(all(target_arch = "hexagon", target_os = "none"))]
        unsafe {
            let w = core::ptr::with_exposed_provenance_mut::<u64>(vaddr_write as usize);
            let r = core::ptr::with_exposed_provenance::<u64>(vaddr_read as usize);
            w.write_volatile(pattern);
            core::sync::atomic::fence(Ordering::SeqCst);
            r.read_volatile()
        }
        #[cfg(not(all(target_arch = "hexagon", target_os = "none")))]
        {
            let _ = (vaddr_write, vaddr_read);
            pattern
        }
    }

    fn timer_mmio_spec() -> TimerMmioSpec {
        TimerMmioSpec {
            phys_addrs: [QTIMER_AC_PHYS, L2VIC_PHYS, QTIMER_VIEW0_PHYS, 0],
            count: 3,
        }
    }

    fn timer_backend_name() -> &'static str {
        "QTimer-19.2MHz-L2VIC"
    }

    fn register_timer_hook(hook: fn()) {
        register_global_timer_hook(hook);
    }

    fn timer_init(mmio_vaddrs: &[u64], hz: u32) -> Result<(), HalError> {
        #[cfg(all(target_arch = "hexagon", target_os = "none"))]
        if mmio_vaddrs.len() >= 3 && mmio_vaddrs[2] != 0 {
            let vmm_cntfrq_ptr =
                core::ptr::with_exposed_provenance::<u32>((mmio_vaddrs[2] as usize) + 0x10);
            let _ = unsafe { core::ptr::read_volatile(vmm_cntfrq_ptr) };
        }
        let _ = mmio_vaddrs;
        let interval = ((QTIMER_FREQ_HZ / (hz.max(1) as u64)) as u32).max(19_200);
        HEX_TIMER_INTERVAL.store(interval, Ordering::Release);
        HEX_TIMER_ACTIVE.store(true, Ordering::Release);
        #[cfg(all(target_arch = "hexagon", target_os = "none"))]
        Self::arm_qtimer_countdown(interval);
        Ok(())
    }

    fn set_user_preempt_enabled(enabled: bool) {
        HEX_TIMER_ACTIVE.store(false, Ordering::Release);
        USER_PREEMPT_ACTIVE.store(enabled, Ordering::Release);
    }

    fn timer_stop() {
        HEX_TIMER_ACTIVE.store(false, Ordering::Release);
        #[cfg(all(target_arch = "hexagon", target_os = "none"))]
        {
            Self::disable_irq();
            Self::mask_qtimer_hw();
        }
    }

    fn enable_irq() {
        #[cfg(all(target_arch = "hexagon", target_os = "none"))]
        unsafe {
            core::arch::asm!("imask = {}", in(reg) 0u32, options(nomem, nostack));
            let mut sc: u32;
            core::arch::asm!("{} = syscfg", out(reg) sc, options(nomem, nostack));
            sc |= 1 << 4;
            core::arch::asm!("syscfg = {}", in(reg) sc, options(nomem, nostack));
            let mut ssr: u32;
            core::arch::asm!("{} = ssr", out(reg) ssr, options(nomem, nostack));
            ssr |= 1 << 18;
            core::arch::asm!("ssr = {}", in(reg) ssr, options(nomem, nostack));
            core::arch::asm!("isync", options(nostack));
        }
    }

    fn disable_irq() {
        #[cfg(all(target_arch = "hexagon", target_os = "none"))]
        unsafe {
            let mut ssr: u32;
            core::arch::asm!("{} = ssr", out(reg) ssr, options(nomem, nostack));
            ssr &= !(1u32 << 18);
            core::arch::asm!("ssr = {}", in(reg) ssr, options(nomem, nostack));
            core::arch::asm!("isync", options(nostack));
        }
    }

    fn monotonic_ticks() -> u64 {
        #[cfg(all(target_arch = "hexagon", target_os = "none"))]
        {
            Self::read_qtimer_ticks()
        }
        #[cfg(not(all(target_arch = "hexagon", target_os = "none")))]
        {
            0
        }
    }

    fn monotonic_freq_hz() -> u64 {
        #[cfg(all(target_arch = "hexagon", target_os = "none"))]
        {
            QTIMER_FREQ_HZ
        }
        #[cfg(not(all(target_arch = "hexagon", target_os = "none")))]
        {
            0
        }
    }

    fn last_timer_irq_id() -> u32 {
        HEX_LAST_IRQ_ID.load(Ordering::Acquire)
    }

    fn timer_debug_snapshot() -> [u64; 6] {
        #[cfg(all(target_arch = "hexagon", target_os = "none"))]
        unsafe {
            let ssr: u32;
            let syscfg: u32;
            let imask: u32;
            core::arch::asm!("{} = ssr", out(reg) ssr, options(nomem, nostack));
            core::arch::asm!("{} = syscfg", out(reg) syscfg, options(nomem, nostack));
            core::arch::asm!("{} = imask", out(reg) imask, options(nomem, nostack));
            let vw = HEX_QTIMER_VIEW_VA.load(Ordering::Acquire) as usize;
            let ctl = core::ptr::read_volatile(
                core::ptr::with_exposed_provenance::<u32>(vw + 0x2C),
            );
            [
                ctl as u64,
                ssr as u64,
                syscfg as u64,
                imask as u64,
                HEX_LAST_IRQ_ID.load(Ordering::Acquire) as u64,
                Self::read_qtimer_ticks(),
            ]
        }
        #[cfg(not(all(target_arch = "hexagon", target_os = "none")))]
        {
            [0; 6]
        }
    }

    fn user_code_arch_id() -> u8 {
        15
    }

    fn clone_kernel_upper_half_needed() -> bool {
        true
    }

    fn sync_user_code_frame(_paddr: PhysAddr) {
        #[cfg(all(target_arch = "hexagon", target_os = "none"))]
        unsafe {
            core::sync::atomic::fence(Ordering::SeqCst);
            core::arch::asm!("isync", options(nostack));
        }
    }

    fn register_syscall_hook(hook: fn(u64, [u64; 6]) -> UserSyscallAction) {
        register_global_syscall_hook(hook);
    }

    fn run_user_context(
        ctx: &mut UserContext,
        user_pt_root: PhysAddr,
    ) -> Result<UserRunOutcome, HalError> {
        #[cfg(all(target_arch = "hexagon", target_os = "none"))]
        {
            Ok(hexagon_traps::run_user_ctx(ctx, user_pt_root))
        }
        #[cfg(not(all(target_arch = "hexagon", target_os = "none")))]
        {
            let _ = (ctx, user_pt_root);
            Err(HalError::UnsupportedFeature)
        }
    }

    fn wait_for_interrupt() {
        for _ in 0..256u32 {
            core::hint::spin_loop();
        }
    }
}

#[cfg(all(target_arch = "hexagon", target_os = "none"))]
pub(crate) mod hexagon_traps {
    use super::*;
    use crate::sync::SpinLock;
    use core::fmt::Write;

    const USER_TRAP_STACK_SIZE: usize = 65536;

    #[repr(C, align(16))]
    struct TrapStack([u8; USER_TRAP_STACK_SIZE]);

    static mut HEX_USER_TRAP_STACK: TrapStack = TrapStack([0; USER_TRAP_STACK_SIZE]);

    #[unsafe(no_mangle)]
    static HEX_USER_TRAP_STACK_TOP: AtomicU32 = AtomicU32::new(0);

    #[unsafe(no_mangle)]
    static mut HEX_TRAP_SCRATCH: [u32; 8] = [0; 8];

    static HEX_SAVED_KERNEL_SP: AtomicU32 = AtomicU32::new(0);
    static HEX_ACTIVE_USER_CTX: SpinLock<UserContext> = SpinLock::new(UserContext::empty());
    static HEX_USER_OUTCOME: SpinLock<UserRunOutcome> = SpinLock::new(UserRunOutcome::Exited(0));

    #[repr(C)]
    pub struct HexTrapFrame {
        pub r: [u32; 32], // 0..128
        pub elr: u32,     // 128
        pub ssr: u32,     // 132
        pub badva: u32,   // 136
        pub vec_id: u32,  // 140
        pub preds: u32,   // 144
        pub usr: u32,     // 148
        pub lc0: u32,     // 152
        pub sa0: u32,     // 156
        pub lc1: u32,     // 160
        pub sa1: u32,     // 164
        pub m0: u32,      // 168
        pub m1: u32,      // 172
        pub ugp: u32,     // 176
        pub pad: [u32; 3],
    }

    const _: () = assert!(core::mem::size_of::<HexTrapFrame>() == 192);

    struct HexWriter;
    impl Write for HexWriter {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            HexagonHal::debug_write_str(s);
            Ok(())
        }
    }

    core::arch::global_asm!(
        ".section .text.evb, \"ax\"",
        ".balign 1024",
        ".global _hexagon_evb_base",
        "_hexagon_evb_base:",
        "jump _hex_v0",
        "jump _hex_v1",
        "jump _hex_v2",
        "jump _hex_v3",
        "jump _hex_v4_tlbx",
        "jump _hex_v3",
        "jump _hex_v6_tlbrw",
        "jump _hex_v3",
        "jump _hex_v8_trap0",
        "jump _hex_v9_trap1",
        "jump _hex_v3",
        "jump _hex_v11_fp",
        "jump _hex_v12_dbg",
        "jump _hex_v3",
        "jump _hex_v3",
        "jump _hex_v3",
        ".rept 32",
        "jump _hex_v16_irq",
        ".endr",

        "_hex_v0:       sgp0 = r10; r10 = #0;  jump _hex_trap_common",
        "_hex_v1:       sgp0 = r10; r10 = #1;  jump _hex_trap_common",
        "_hex_v2:       sgp0 = r10; r10 = #2;  jump _hex_trap_common",
        "_hex_v3:       sgp0 = r10; r10 = #3;  jump _hex_trap_common",
        "_hex_v4_tlbx:  sgp0 = r10; r10 = #4;  jump _hex_trap_common",
        "_hex_v6_tlbrw: sgp0 = r10; r10 = #6;  jump _hex_trap_common",
        "_hex_v8_trap0: sgp0 = r10; r10 = #8;  jump _hex_trap_common",
        "_hex_v9_trap1: sgp0 = r10; r10 = #9;  jump _hex_trap_common",
        "_hex_v11_fp:   sgp0 = r10; r10 = #11; jump _hex_trap_common",
        "_hex_v12_dbg:  sgp0 = r10; r10 = #12; jump _hex_trap_common",
        "_hex_v16_irq:  sgp0 = r10; r10 = #16; jump _hex_trap_common",

        "_hex_trap_common:",
        "sgp1 = r11",
        "r11 = ##HEX_TRAP_SCRATCH",
        "memw(r11 + #0) = r12",
        "memw(r11 + #4) = r13",
        "r12 = p3:0",
        "memw(r11 + #8) = r12",
        "r12 = ssr",
        "p0 = tstbit(r12, #16)",
        "if (!p0) jump 1f",
        "r13 = ##HEX_USER_TRAP_STACK_TOP",
        "r13 = memw(r13 + #0)",
        "jump 2f",
        "1:",
        "r13 = r29",
        "2:",
        "r13 = add(r13, #-192)",
        "r13 = and(r13, #-16)",
        "memw(r13 + #0)   = r0",
        "memw(r13 + #4)   = r1",
        "memw(r13 + #8)   = r2",
        "memw(r13 + #12)  = r3",
        "memw(r13 + #16)  = r4",
        "memw(r13 + #20)  = r5",
        "memw(r13 + #24)  = r6",
        "memw(r13 + #28)  = r7",
        "memw(r13 + #32)  = r8",
        "memw(r13 + #36)  = r9",
        "memw(r13 + #56)  = r14",
        "memw(r13 + #60)  = r15",
        "memw(r13 + #64)  = r16",
        "memw(r13 + #68)  = r17",
        "memw(r13 + #72)  = r18",
        "memw(r13 + #76)  = r19",
        "memw(r13 + #80)  = r20",
        "memw(r13 + #84)  = r21",
        "memw(r13 + #88)  = r22",
        "memw(r13 + #92)  = r23",
        "memw(r13 + #96)  = r24",
        "memw(r13 + #100) = r25",
        "memw(r13 + #104) = r26",
        "memw(r13 + #108) = r27",
        "memw(r13 + #112) = r28",
        "memw(r13 + #116) = r29",
        "memw(r13 + #120) = r30",
        "memw(r13 + #124) = r31",
        "memw(r13 + #140) = r10",
        "r12 = sgp0",
        "memw(r13 + #40)  = r12",
        "r12 = sgp1",
        "memw(r13 + #44)  = r12",
        "r12 = memw(r11 + #0)",
        "memw(r13 + #48)  = r12",
        "r12 = memw(r11 + #4)",
        "memw(r13 + #52)  = r12",
        "r12 = memw(r11 + #8)",
        "memw(r13 + #144) = r12",
        "r12 = elr",
        "memw(r13 + #128) = r12",
        "r12 = ssr",
        "memw(r13 + #132) = r12",
        "r12 = badva",
        "memw(r13 + #136) = r12",
        "r12 = usr",
        "memw(r13 + #148) = r12",
        "r12 = lc0",
        "memw(r13 + #152) = r12",
        "r12 = sa0",
        "memw(r13 + #156) = r12",
        "r12 = lc1",
        "memw(r13 + #160) = r12",
        "r12 = sa1",
        "memw(r13 + #164) = r12",
        "r12 = m0",
        "memw(r13 + #168) = r12",
        "r12 = m1",
        "memw(r13 + #172) = r12",
        "r12 = ugp",
        "memw(r13 + #176) = r12",

        "r12 = #0",
        "ssr = r12",
        "isync",
        "r29 = r13",
        "r30 = #0",
        "r0 = r13",
        "call rust_hexagon_trap_dispatch",

        "r13 = r29",
        "r12 = memw(r13 + #132)",
        "r11 = ##0x00020000",
        "r12 = or(r12, r11)",
        "ssr = r12",
        "isync",
        "r12 = memw(r13 + #128)",
        "elr = r12",
        "r12 = memw(r13 + #148)",
        "usr = r12",
        "r12 = memw(r13 + #152)",
        "lc0 = r12",
        "r12 = memw(r13 + #156)",
        "sa0 = r12",
        "r12 = memw(r13 + #160)",
        "lc1 = r12",
        "r12 = memw(r13 + #164)",
        "sa1 = r12",
        "r12 = memw(r13 + #168)",
        "m0 = r12",
        "r12 = memw(r13 + #172)",
        "m1 = r12",
        "r12 = memw(r13 + #176)",
        "ugp = r12",
        "r12 = memw(r13 + #144)",
        "p3:0 = r12",

        "r0  = memw(r13 + #0)",
        "r1  = memw(r13 + #4)",
        "r2  = memw(r13 + #8)",
        "r3  = memw(r13 + #12)",
        "r4  = memw(r13 + #16)",
        "r5  = memw(r13 + #20)",
        "r6  = memw(r13 + #24)",
        "r7  = memw(r13 + #28)",
        "r8  = memw(r13 + #32)",
        "r9  = memw(r13 + #36)",
        "r10 = memw(r13 + #40)",
        "r11 = memw(r13 + #44)",
        "r12 = memw(r13 + #48)",
        "r14 = memw(r13 + #56)",
        "r15 = memw(r13 + #60)",
        "r16 = memw(r13 + #64)",
        "r17 = memw(r13 + #68)",
        "r18 = memw(r13 + #72)",
        "r19 = memw(r13 + #76)",
        "r20 = memw(r13 + #80)",
        "r21 = memw(r13 + #84)",
        "r22 = memw(r13 + #88)",
        "r23 = memw(r13 + #92)",
        "r24 = memw(r13 + #96)",
        "r25 = memw(r13 + #100)",
        "r26 = memw(r13 + #104)",
        "r27 = memw(r13 + #108)",
        "r28 = memw(r13 + #112)",
        "r29 = memw(r13 + #116)",
        "r30 = memw(r13 + #120)",
        "r31 = memw(r13 + #124)",
        "r13 = memw(r13 + #52)",
        "rte",

        ".balign 4",
        ".global _hex_tlbw",
        "_hex_tlbw:",
        "{{ tlbw(r1:0, r2) }}",
        "isync",
        "jumpr r31",

        ".balign 4",
        ".global _hex_tlbp",
        "_hex_tlbp:",
        "{{ r0 = tlbp(r0) }}",
        "jumpr r31",

        ".balign 4",
        ".global _hex_ciad",
        "_hex_ciad:",
        "ciad(r0)",
        "isync",
        "jumpr r31",

        ".balign 4",
        ".global hexagon_enter_user_ctx",
        "hexagon_enter_user_ctx:",
        "r29 = add(r29, #-64)",
        "memw(r29 + #0)  = r16",
        "memw(r29 + #4)  = r17",
        "memw(r29 + #8)  = r18",
        "memw(r29 + #12) = r19",
        "memw(r29 + #16) = r20",
        "memw(r29 + #20) = r21",
        "memw(r29 + #24) = r22",
        "memw(r29 + #28) = r23",
        "memw(r29 + #32) = r24",
        "memw(r29 + #36) = r25",
        "memw(r29 + #40) = r26",
        "memw(r29 + #44) = r27",
        "memw(r29 + #48) = r28",
        "memw(r29 + #52) = r30",
        "memw(r29 + #56) = r31",
        "memw(r1 + #0)   = r29",
        "r10 = memw(r0 + #0)",
        "elr = r10",
        "ssr = r2",
        "r10 = memw(r0 + #16)",
        "r10 = and(r10, #0xff)",
        "p3:0 = r10",
        "r10 = #0",
        "usr = r10",
        "r10 = memw(r0 + #232)",
        "ugp = r10",
        "r1  = memw(r0 + #32)",
        "r2  = memw(r0 + #40)",
        "r3  = memw(r0 + #48)",
        "r4  = memw(r0 + #56)",
        "r5  = memw(r0 + #64)",
        "r6  = memw(r0 + #72)",
        "r7  = memw(r0 + #80)",
        "r8  = memw(r0 + #88)",
        "r9  = memw(r0 + #96)",
        "r10 = memw(r0 + #104)",
        "r11 = memw(r0 + #112)",
        "r12 = memw(r0 + #120)",
        "r13 = memw(r0 + #128)",
        "r14 = memw(r0 + #136)",
        "r15 = memw(r0 + #144)",
        "r16 = memw(r0 + #152)",
        "r17 = memw(r0 + #160)",
        "r18 = memw(r0 + #168)",
        "r19 = memw(r0 + #176)",
        "r20 = memw(r0 + #184)",
        "r21 = memw(r0 + #192)",
        "r22 = memw(r0 + #200)",
        "r23 = memw(r0 + #208)",
        "r24 = memw(r0 + #216)",
        "r25 = memw(r0 + #224)",
        "r26 = memw(r0 + #232)",
        "r27 = memw(r0 + #240)",
        "r28 = memw(r0 + #248)",
        "r29 = memw(r0 + #256)",
        "r30 = memw(r0 + #264)",
        "r31 = memw(r0 + #272)",
        "r0  = memw(r0 + #24)",
        "rte",

        ".balign 4",
        ".global hexagon_exit_user",
        "hexagon_exit_user:",
        "r10 = #0",
        "ssr = r10",
        "isync",
        "r29 = r0",
        "r16 = memw(r29 + #0)",
        "r17 = memw(r29 + #4)",
        "r18 = memw(r29 + #8)",
        "r19 = memw(r29 + #12)",
        "r20 = memw(r29 + #16)",
        "r21 = memw(r29 + #20)",
        "r22 = memw(r29 + #24)",
        "r23 = memw(r29 + #28)",
        "r24 = memw(r29 + #32)",
        "r25 = memw(r29 + #36)",
        "r26 = memw(r29 + #40)",
        "r27 = memw(r29 + #44)",
        "r28 = memw(r29 + #48)",
        "r30 = memw(r29 + #52)",
        "r31 = memw(r29 + #56)",
        "r29 = add(r29, #64)",
        "jumpr r31",
    );

    unsafe extern "C" {
        static _hexagon_evb_base: u8;
        pub(super) fn _hex_tlbw(lo: u32, hi: u32, idx: u32);
        pub(super) fn _hex_tlbp(vpn: u32) -> u32;
        fn _hex_ciad(mask: u32);
        fn hexagon_enter_user_ctx(
            ctx_ptr: *const UserContext,
            saved_sp_slot: *mut u32,
            user_ssr: u32,
        );
        fn hexagon_exit_user(saved_sp: u32) -> !;
    }

    #[inline]
    fn read_ram_u32_wired(pa: u32) -> Option<u32> {
        if pa >= 0x1000_0000 || (pa & 3) != 0 {
            return None;
        }
        let va = (KERNEL_VA_PA_OFF + pa) as usize;
        let val = unsafe {
            core::ptr::read_volatile(core::ptr::with_exposed_provenance::<u32>(va))
        };
        Some(val)
    }

    /// 經高半核 256MiB Wired 視窗走訪 2-Level 4KB 頁表並重填 Dynamic TLB[24..127]
    fn try_refill_sw_tlb(
        badva: u32,
        is_exec: bool,
        is_write: bool,
        from_user: bool,
        pin_slot: Option<u32>,
    ) -> bool {
        if from_user && badva >= KERNEL_VA_PA_OFF {
            return false;
        }
        let root_pa = if badva >= KERNEL_VA_PA_OFF {
            HexagonHal::current_kernel_pt_root() as u32
        } else {
            let active = HEX_ACTIVE_PT_ROOT_PA.load(Ordering::Acquire);
            if active != 0 {
                active
            } else {
                HexagonHal::current_kernel_pt_root() as u32
            }
        };
        if root_pa == 0 {
            return false;
        }

        let pde_idx = ((badva >> 22) & 0x3FF) * 4;
        let Some(pde) = read_ram_u32_wired(root_pa + pde_idx) else {
            return false;
        };
        if (pde & 1) == 0 {
            return false;
        }

        let pte = if (pde & 0x0E) != 0 {
            // 4 MiB Superpage leaf PDE
            let mega_ppn = (pde >> 10) & 0x003F_FC00;
            let sub_ppn = (badva >> 12) & 0x3FF;
            ((mega_ppn | sub_ppn) << 10) | (pde & 0x3FF)
        } else {
            let l0_pa = ((pde >> 10) & 0x003F_FFFF) << 12;
            let pte_idx = ((badva >> 12) & 0x3FF) * 4;
            let Some(leaf) = read_ram_u32_wired(l0_pa + pte_idx) else {
                return false;
            };
            leaf
        };

        if (pte & 1) == 0 || (pte & 0x0E) == 0 {
            return false;
        }

        let r_bit = (pte >> 1) & 1;
        let w_bit = (pte >> 2) & 1;
        let x_bit = (pte >> 3) & 1;
        let u_bit = (pte >> 4) & 1;

        if from_user && u_bit == 0 {
            return false;
        }
        if is_exec && x_bit == 0 {
            return false;
        }
        if is_write && w_bit == 0 {
            return false;
        }
        if !is_exec && !is_write && r_bit == 0 {
            return false;
        }

        let ppn = (pte >> 10) & 0x003F_FFFF;
        let pa = (ppn as u64) << 12;
        let perm_nib = (x_bit << 3) | (w_bit << 2) | (r_bit << 1) | u_bit;
        let cache_nib: u32 = if pa >= 0x1000_0000 { 0x4 } else { 0x7 };
        let lo = (perm_nib << 28) | (cache_nib << 24) | ((ppn << 1) & 0x00FF_FFFE) | 1;
        let vpn = badva >> 12;
        let hi = 0xC000_0000 | (vpn & 0x000F_FFFF);

        let existing = unsafe { _hex_tlbp(vpn) };
        let slot = if (existing & 0x8000_0000) == 0 {
            if existing < DYNAMIC_TLB_FIRST {
                return false;
            }
            existing
        } else {
            let span = DYNAMIC_TLB_LIMIT - DYNAMIC_TLB_FIRST;
            let mut seq = HEX_TLB_RR_CURSOR.fetch_add(1, Ordering::Relaxed);
            let mut cand = DYNAMIC_TLB_FIRST + (seq % span);
            if Some(cand) == pin_slot {
                seq = HEX_TLB_RR_CURSOR.fetch_add(1, Ordering::Relaxed);
                cand = DYNAMIC_TLB_FIRST + (seq % span);
            }
            cand
        };

        unsafe {
            _hex_tlbw(lo, hi, slot);
        }
        true
    }

    fn save_hex_user_ctx(frame: &HexTrapFrame) {
        let mut ctx = HEX_ACTIVE_USER_CTX.lock();
        ctx.pc = frame.elr as u64;
        ctx.sp = frame.r[29] as u64;
        ctx.flags = (ctx.flags & !0xFFu64) | ((frame.preds & 0xFF) as u64);
        for i in 0..32 {
            ctx.gpr[i] = frame.r[i] as u64;
        }
    }

    fn user_abort_or_exit(outcome: UserRunOutcome) -> ! {
        *HEX_USER_OUTCOME.lock() = outcome;
        HEX_ACTIVE_PT_ROOT_PA.store(
            HexagonHal::current_kernel_pt_root() as u32,
            Ordering::Release,
        );
        hex_tlb_flush_all_dynamic();
        let saved_sp = HEX_SAVED_KERNEL_SP.load(Ordering::Acquire);
        unsafe { hexagon_exit_user(saved_sp) }
    }

    #[unsafe(no_mangle)]
    extern "C" fn rust_hexagon_trap_dispatch(frame: &mut HexTrapFrame) {
        let cause = frame.ssr & 0xFF;
        let from_user = (frame.ssr & (1u32 << 16)) != 0;

        // 1. L1 硬體中斷 (EVB + 0x40..0xBC)
        if frame.vec_id == 16 {
            let vid: u32;
            unsafe {
                core::arch::asm!("{} = vid", out(reg) vid, options(nomem, nostack));
            }
            let qvid_now = HEX_QTIMER_VID.load(Ordering::Acquire);
            let is_timer = qvid_now == 0xFFFF || vid == qvid_now;
            if is_timer {
                HexagonHal::handle_timer_irq(vid);
            }
            unsafe {
                _hex_ciad(0xFFFF_FFFF);
            }
            if from_user && is_timer && crate::USER_PREEMPT_ACTIVE.load(Ordering::Acquire) {
                let n = HEX_PREEMPT_LOG_COUNT.fetch_add(1, Ordering::Relaxed);
                if n < 8 {
                    let qvid = HEX_QTIMER_VID.load(Ordering::Acquire);
                    let enter_t = HEX_USER_ENTER_TICKS.load(Ordering::Acquire);
                    let dt = HexagonHal::read_qtimer_ticks().wrapping_sub(enter_t);
                    let mut w = HexWriter;
                    let _ = writeln!(
                        w,
                        "[HEX-PREEMPT] #{} vid={} qvid={} elr=0x{:08x} sp=0x{:08x} badva=0x{:08x} r0=0x{:08x} r6=0x{:08x} dt={}t",
                        n + 1, vid, qvid, frame.elr, frame.r[29], frame.badva, frame.r[0], frame.r[6], dt
                    );
                }
                HexagonHal::disarm_user_quantum();
                save_hex_user_ctx(frame);
                user_abort_or_exit(UserRunOutcome::Preempted);
            }
            return;
        }

        // 2. Software-TLB Miss 快速重填 (vec 4 = TLB Miss X, vec 6 = TLB Miss RW)
        // Hexagon V68: TLBMISSX_NORMAL = 0x61 (elr 本頁), TLBMISSX_NEXTPAGE = 0x62 (跨 4KB 頁邊界次頁)
        // 僅當 elr 本頁已在 TLB 內且為 0x62 或處於 VLIW 跨頁尾段 (offset >= 0xFF4) 時，才重填次頁並釘選本頁 slot
        let (tlb_miss_x_va, tlb_miss_x_pin) = if frame.vec_id == 4 {
            let elr_slot = unsafe { _hex_tlbp(frame.elr >> 12) };
            let elr_in_tlb = (elr_slot & 0x8000_0000) == 0;
            let next_va = (frame.elr & !0xFFF).wrapping_add(0x1000);
            if elr_in_tlb && (cause == 0x62 || (frame.elr & 0xFFF) >= 0xFF4) {
                (next_va, Some(elr_slot))
            } else {
                let pin = if (frame.elr & 0xFFF) >= 0xFF4 {
                    let ns = unsafe { _hex_tlbp(next_va >> 12) };
                    if (ns & 0x8000_0000) == 0 { Some(ns) } else { None }
                } else {
                    None
                };
                (frame.elr, pin)
            }
        } else {
            (frame.elr, None)
        };
        if frame.vec_id == 4 || frame.vec_id == 6 {
            let is_exec = frame.vec_id == 4;
            let is_write = !is_exec && (cause & 1) != 0;
            let target_va = if is_exec { tlb_miss_x_va } else { frame.badva };
            let pin_slot = if is_exec { tlb_miss_x_pin } else { None };
            if try_refill_sw_tlb(target_va, is_exec, is_write, from_user, pin_slot) {
                return;
            }
        }

        // 3. User-Mode 系統呼叫 trap0(#1) (vec 8; 硬體已令 frame.elr = PC + 4)
        if frame.vec_id == 8 && from_user {
            let args = [
                frame.r[0] as u64,
                frame.r[1] as u64,
                frame.r[2] as u64,
                frame.r[3] as u64,
                frame.r[4] as u64,
                frame.r[5] as u64,
            ];
            let nr = frame.r[6] as u64;
            match crate::dispatch_user_syscall(nr, args) {
                UserSyscallAction::Resume(ret) => {
                    frame.r[0] = ret as u32;
                    return;
                }
                UserSyscallAction::Yielded(ret) => {
                    frame.r[0] = ret as u32;
                    save_hex_user_ctx(frame);
                    user_abort_or_exit(UserRunOutcome::Yielded);
                }
                UserSyscallAction::Exit(code) => {
                    frame.r[0] = 0;
                    save_hex_user_ctx(frame);
                    user_abort_or_exit(UserRunOutcome::Exited(code));
                }
            }
        }

        // 4. 斷點 / 頁保護異常 / 對齊 / 非法指令分類
        let (reason, access, fault_vaddr) = match frame.vec_id {
            9 | 12 => (
                TrapReason::Breakpoint,
                FaultAccessKind::Execute,
                frame.elr as u64,
            ),
            4 => (
                TrapReason::PageFault,
                FaultAccessKind::Execute,
                tlb_miss_x_va as u64,
            ),
            6 => {
                let acc = if (cause & 1) != 0 {
                    FaultAccessKind::Write
                } else {
                    FaultAccessKind::Read
                };
                (TrapReason::PageFault, acc, frame.badva as u64)
            }
            2 => match cause {
                0x11 | 0x14 => (
                    TrapReason::PageFault,
                    FaultAccessKind::Execute,
                    frame.badva as u64,
                ),
                0x22 | 0x24 => (
                    TrapReason::PageFault,
                    FaultAccessKind::Read,
                    frame.badva as u64,
                ),
                0x23 | 0x25 => (
                    TrapReason::PageFault,
                    FaultAccessKind::Write,
                    frame.badva as u64,
                ),
                0x1D | 0x20 => (
                    TrapReason::MisalignedAccess,
                    FaultAccessKind::Read,
                    frame.badva as u64,
                ),
                0x21 => (
                    TrapReason::MisalignedAccess,
                    FaultAccessKind::Write,
                    frame.badva as u64,
                ),
                0x01 | 0x15 | 0x1B => (
                    TrapReason::IllegalInstruction,
                    FaultAccessKind::Execute,
                    frame.elr as u64,
                ),
                _ => (
                    TrapReason::GeneralProtection,
                    FaultAccessKind::Unknown,
                    frame.badva as u64,
                ),
            },
            _ => (
                TrapReason::OtherFault,
                FaultAccessKind::Unknown,
                frame.badva as u64,
            ),
        };

        let mut event = TrapEvent {
            reason,
            access,
            arch_code: ((frame.vec_id as u64) << 16) | (cause as u64),
            instruction_ptr: frame.elr as u64,
            fault_vaddr,
            instruction_len: 0,
        };

        if crate::dispatch_core_trap(&mut event) {
            frame.elr = event.instruction_ptr as u32;
            return;
        }

        if from_user {
            save_hex_user_ctx(frame);
            user_abort_or_exit(UserRunOutcome::Faulted {
                reason: event.reason,
                access: event.access,
                fault_vaddr: event.fault_vaddr,
                ip: frame.elr as u64,
            });
        }

        let mut w = HexWriter;
        let _ = writeln!(
            w,
            "\n[HEX-TRAP] unhandled vec={} ssr=0x{:08x} elr=0x{:08x} badva=0x{:08x}",
            frame.vec_id, frame.ssr, frame.elr, frame.badva
        );
        let kind = if frame.vec_id == 4 || frame.vec_id == 6 {
            crate::FatalTrapKind::SoftwareFault
        } else {
            crate::FatalTrapKind::HardwareOrUnknown
        };
        let code_name = match frame.vec_id {
            4 => "FETCH_ACROSS_BOUNDARY",
            6 => "KERNEL_PAGE_FAULT",
            _ => "HEXAGON_UNHANDLED_TRAP",
        };
        crate::dispatch_fatal_trap(&crate::FatalTrapInfo {
            kind,
            code_name,
            error_code: ((frame.vec_id as u64) << 16) | ((frame.ssr & 0xFF) as u64),
            ip: frame.elr as u64,
            fault_vaddr: frame.badva as u64,
        });
        loop {
            HexagonHal::wait_for_interrupt();
        }
    }

    pub fn run_user_ctx(ctx: &mut UserContext, user_pt_root: PhysAddr) -> UserRunOutcome {
        let mut entry_snapshot = *ctx;
        entry_snapshot.gpr[29] = entry_snapshot.sp;
        *HEX_ACTIVE_USER_CTX.lock() = entry_snapshot;

        let trap_top =
            core::ptr::addr_of!(HEX_USER_TRAP_STACK) as u32 + USER_TRAP_STACK_SIZE as u32;
        HEX_USER_TRAP_STACK_TOP.store(trap_top, Ordering::Release);
        HEX_ACTIVE_PT_ROOT_PA.store(user_pt_root as u32, Ordering::Release);
        hex_tlb_flush_all_dynamic();

        let preempt_on = crate::USER_PREEMPT_ACTIVE.load(Ordering::Acquire);
        // SSR: UM(1<<16) | EX(1<<17) [+ IE(1<<18) 若啟用時間片搶佔]
        let user_ssr: u32 = if preempt_on { 0x0007_0000 } else { 0x0003_0000 };

        if preempt_on {
            HEX_USER_ENTER_TICKS.store(HexagonHal::read_qtimer_ticks(), Ordering::Release);
            HexagonHal::arm_user_quantum();
        }
        unsafe {
            hexagon_enter_user_ctx(
                &raw const entry_snapshot,
                HEX_SAVED_KERNEL_SP.as_ptr(),
                user_ssr,
            );
        }
        if preempt_on {
            HexagonHal::disarm_user_quantum();
        }

        HEX_ACTIVE_PT_ROOT_PA.store(
            HexagonHal::current_kernel_pt_root() as u32,
            Ordering::Release,
        );
        hex_tlb_flush_all_dynamic();

        *ctx = *HEX_ACTIVE_USER_CTX.lock();
        *HEX_USER_OUTCOME.lock()
    }

    pub fn init_evb() {
        let trap_top =
            core::ptr::addr_of!(HEX_USER_TRAP_STACK) as u32 + USER_TRAP_STACK_SIZE as u32;
        HEX_USER_TRAP_STACK_TOP.store(trap_top, Ordering::Release);
        let evb_addr = core::ptr::addr_of!(_hexagon_evb_base) as u32;
        unsafe {
            core::arch::asm!("evb = {}", in(reg) evb_addr, options(nomem, nostack));
            let mut ssr: u32;
            core::arch::asm!("{} = ssr", out(reg) ssr, options(nomem, nostack));
            ssr &= !((1u32 << 16) | (1u32 << 17) | (1u32 << 18));
            core::arch::asm!("ssr = {}", in(reg) ssr, options(nomem, nostack));
            core::arch::asm!("isync", options(nostack));
        }
    }
}
