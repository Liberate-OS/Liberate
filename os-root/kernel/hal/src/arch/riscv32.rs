// kernel/hal/src/arch/riscv32.rs
// RISC-V 32 (RV32IMAC, Sv32 3G/1G + ScopedFixmap) 硬體抽象層

use crate::sync::PortableAtomicU64;
use crate::traits::*;
use crate::{
    fb_console, phys_window, register_global_syscall_hook, register_global_timer_hook, HalError,
    USER_PREEMPT_ACTIVE,
};
use abi::{CapPtr, PageGranularityMask, TeeInvocation, TeeProviderId, ThreadArchConfig, TrapEvent};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

pub const KERNEL_VA_PA_OFF: u32 = 0x4000_0000;
pub const UART0_PHYS: PhysAddr = 0x1000_0000;
pub const GOLDFISH_RTC_PHYS: PhysAddr = 0x0010_1000;
pub const SIFIVE_TEST_PHYS: PhysAddr = 0x0010_0000;
pub const VIRTIO_MMIO_BASE_PHYS: PhysAddr = 0x1000_1000;
pub const VIRTIO_MMIO_STRIDE: PhysAddr = 0x0000_1000;
pub const VIRTIO_MMIO_COUNT: usize = 8;

/// 固定早期 MMIO 虛擬位址（掛載於 RV32_MMIO_PDE_PT, PDE[1021] = 0xFF40_0000）
pub const EARLY_UART0_VADDR: usize = 0xFF70_0000;
pub const EARLY_RTC_VADDR: usize = 0xFF70_1000;
pub const EARLY_SIFIVE_TEST_VADDR: usize = 0xFF70_2000;
/// 32 MiB 唯讀啟動包視窗（QEMU -device loader 載入於 PA 0x8C00_0000，映射至 VA 0xCC00_0000）
pub const BOOTPACK_PHYS: PhysAddr = 0x8C00_0000;
pub const BOOTPACK_VADDR: usize = 0xCC00_0000;
pub const BOOTPACK_MAX_BYTES: usize = 32 * 1024 * 1024;

static RV32_TIMER_INTERVAL: PortableAtomicU64 = PortableAtomicU64::new(10_000_000);
static RV32_TIMER_ACTIVE: AtomicBool = AtomicBool::new(false);
static RV32_BOOT_DTB_PHYS: PortableAtomicU64 = PortableAtomicU64::new(0);
static RV32_BOOT_HART_ID: AtomicU32 = AtomicU32::new(0);

#[repr(C, align(4096))]
pub struct Sv32PageTable {
    pub entries: [AtomicU32; 1024],
}

impl Sv32PageTable {
    pub const fn new() -> Self {
        Self {
            entries: [const { AtomicU32::new(0) }; 1024],
        }
    }
}

static RV32_KERNEL_ROOT_PT: Sv32PageTable = Sv32PageTable::new();
static RV32_MMIO_PDE_PT: Sv32PageTable = Sv32PageTable::new();

#[inline]
pub const fn sym_addr_to_pa(addr: usize) -> u32 {
    let a = addr as u32;
    if a >= 0xC000_0000 {
        a - KERNEL_VA_PA_OFF
    } else {
        a
    }
}

pub struct Riscv32Hal;

impl Riscv32Hal {
    pub fn set_boot_info(hart_id: u32, dtb_phys: u64) {
        RV32_BOOT_HART_ID.store(hart_id, Ordering::Release);
        RV32_BOOT_DTB_PHYS.store(dtb_phys, Ordering::Release);
    }

    pub fn boot_dtb_phys() -> u64 {
        RV32_BOOT_DTB_PHYS.load(Ordering::Acquire)
    }

    pub fn boot_hart_id() -> u32 {
        RV32_BOOT_HART_ID.load(Ordering::Acquire)
    }

    /// 建構正式 Sv32 3G/1G 高半核根頁表（涵蓋 0xC040_0000..0xC140_0000 16MiB 核心區、
    /// PDE[1021] 早期 MMIO 視窗、PDE[1022] ScopedFixmap 葉表；此時 CPU 已身處高半核，無需 Identity Map）
    pub fn init_sv32_kernel_tables() -> PhysAddr {
        let fixmap_l0_pa = sym_addr_to_pa(phys_window::fixmap_l0_table_vaddr());
        let fixmap_pde = ((fixmap_l0_pa >> 12) << 10) | 0x1;
        RV32_KERNEL_ROOT_PT.entries[phys_window::KERNEL_FIXMAP_32_PDE_INDEX]
            .store(fixmap_pde, Ordering::Release);

        let mmio_pa = sym_addr_to_pa(core::ptr::addr_of!(RV32_MMIO_PDE_PT) as usize);
        let mmio_pde = ((mmio_pa >> 12) << 10) | 0x1;
        RV32_KERNEL_ROOT_PT.entries[1021].store(mmio_pde, Ordering::Release);

        let uart_pte = (((UART0_PHYS as u32) >> 12) << 10) | 0xC7; // V|R|W|A|D
        RV32_MMIO_PDE_PT.entries[768].store(uart_pte, Ordering::Release);

        let rtc_pte = (((GOLDFISH_RTC_PHYS as u32) >> 12) << 10) | 0xC7;
        RV32_MMIO_PDE_PT.entries[769].store(rtc_pte, Ordering::Release);

        let test_pte = (((SIFIVE_TEST_PHYS as u32) >> 12) << 10) | 0xC7;
        RV32_MMIO_PDE_PT.entries[770].store(test_pte, Ordering::Release);

        // 4 x 4MiB megapage：0xC040_0000..0xC140_0000 -> 0x8040_0000..0x8140_0000
        for i in 0u32..6 {
            let pa = 0x8040_0000u32 + i * 0x0040_0000;
            let pde = (((pa >> 22) & 0x3FF) << 20) | 0xCF; // V|R|W|X|A|D
            RV32_KERNEL_ROOT_PT.entries[769 + i as usize].store(pde, Ordering::Release);
        }

        // 8 x 4MiB 唯讀 megapage：VA 0xCC00_0000..0xCE00_0000 -> PA 0x8C00_0000..0x8E00_0000 (LBPK 字型與套件)
        for i in 0u32..8 {
            let pa = (BOOTPACK_PHYS as u32) + i * 0x0040_0000;
            let pde = (((pa >> 22) & 0x3FF) << 20) | 0xC3; // V|R|A|D (Strict RO, W=0, X=0)
            RV32_KERNEL_ROOT_PT.entries[816 + i as usize].store(pde, Ordering::Release);
        }

        phys_window::activate_32bit_fixmap_hw(
            phys_window::Fixmap32PteKind::Riscv32Sv32,
            true,
        );

        sym_addr_to_pa(core::ptr::addr_of!(RV32_KERNEL_ROOT_PT) as usize) as u64
    }

    #[cfg(all(target_arch = "riscv32", target_os = "none"))]
    pub fn sbi_set_timer(stime_value: u64) {
        let lo = stime_value as u32;
        let hi = (stime_value >> 32) as u32;
        unsafe {
            core::arch::asm!(
                "ecall",
                inout("a0") lo => _,
                inout("a1") hi => _,
                in("a6") 0i32,
                in("a7") 0x5449_4D45i32,
                options(nostack)
            );
        }
    }

    #[cfg(all(target_arch = "riscv32", target_os = "none"))]
    pub fn arm_user_quantum() {
        let deadline = Self::rdtime().wrapping_add(40_000); // 4ms @ 10MHz
        Self::sbi_set_timer(deadline);
        unsafe {
            core::arch::asm!("csrs sie, {}", in(reg) (1u32 << 5), options(nomem, nostack));
        }
    }

    #[cfg(all(target_arch = "riscv32", target_os = "none"))]
    pub fn disarm_user_quantum() {
        Self::sbi_set_timer(u64::MAX);
        unsafe {
            core::arch::asm!("csrc sie, {}", in(reg) (1u32 << 5), options(nomem, nostack));
        }
    }

    #[cfg(all(target_arch = "riscv32", target_os = "none"))]
    pub fn handle_timer_irq() {
        if RV32_TIMER_ACTIVE.load(Ordering::Acquire) {
            let interval = RV32_TIMER_INTERVAL.load(Ordering::Acquire);
            Self::sbi_set_timer(Self::rdtime().wrapping_add(interval));
            crate::dispatch_timer_irq();
        } else {
            Self::sbi_set_timer(u64::MAX);
        }
    }

    #[cfg(all(target_arch = "riscv32", target_os = "none"))]
    pub fn rdtime() -> u64 {
        let (mut hi, mut lo, mut hi2): (u32, u32, u32);
        unsafe {
            loop {
                core::arch::asm!("csrr {h}, timeh", h = out(reg) hi, options(nomem, nostack));
                core::arch::asm!("csrr {l}, time", l = out(reg) lo, options(nomem, nostack));
                core::arch::asm!("csrr {h}, timeh", h = out(reg) hi2, options(nomem, nostack));
                if hi == hi2 {
                    break;
                }
            }
        }
        ((hi as u64) << 32) | (lo as u64)
    }

    #[cfg(all(target_arch = "riscv32", target_os = "none"))]
    fn uart_putc(byte: u8) {
        unsafe {
            let lsr = core::ptr::with_exposed_provenance::<u8>(EARLY_UART0_VADDR + 5);
            for _ in 0..10_000u32 {
                if (core::ptr::read_volatile(lsr) & 0x20) != 0 {
                    break;
                }
                core::hint::spin_loop();
            }
            let thr = core::ptr::with_exposed_provenance_mut::<u8>(EARLY_UART0_VADDR);
            core::ptr::write_volatile(thr, byte);
        }
    }
}

impl ArchHal for Riscv32Hal {
    fn arch_name() -> &'static str {
        "riscv32"
    }

    fn early_init() {
        #[cfg(all(target_arch = "riscv32", target_os = "none"))]
        unsafe {
            let root_pa = Self::init_sv32_kernel_tables() as u32;
            let satp = (1u32 << 31) | (root_pa >> 12); // Sv32 mode = 1
            core::arch::asm!(
                "csrw satp, {s}",
                "sfence.vma zero, zero",
                s = in(reg) satp,
                options(nostack)
            );
        }
    }

    fn debug_write_str(s: &str) {
        #[cfg(all(target_arch = "riscv32", target_os = "none"))]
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
        #[cfg(all(target_arch = "riscv32", target_os = "none"))]
        unsafe {
            core::arch::asm!("csrc sstatus, {m}", m = in(reg) (1u32 << 1), options(nostack));
            riscv32_traps::init_stvec();
        }
    }

    fn trigger_test_breakpoint() {
        #[cfg(all(target_arch = "riscv32", target_os = "none"))]
        unsafe {
            core::arch::asm!("ebreak", options(nostack, preserves_flags));
        }
    }

    fn advance_ip_past_trap(event: &mut TrapEvent) {
        event.instruction_ptr = event
            .instruction_ptr
            .saturating_add(event.instruction_len.max(2) as u64);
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
        #[cfg(all(target_arch = "riscv32", target_os = "none"))]
        unsafe {
            core::arch::asm!("fence.i", options(nostack));
        }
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

    fn current_kernel_pt_root() -> PhysAddr {
        #[cfg(all(target_arch = "riscv32", target_os = "none"))]
        {
            let satp: u32;
            unsafe {
                core::arch::asm!("csrr {}, satp", out(reg) satp, options(nomem, nostack));
            }
            ((satp & 0x003F_FFFF) as u64) << 12
        }
        #[cfg(not(all(target_arch = "riscv32", target_os = "none")))]
        {
            sym_addr_to_pa(core::ptr::addr_of!(RV32_KERNEL_ROOT_PT) as usize) as u64
        }
    }

    fn mmu_mode() -> ArchMmuMode {
        ArchMmuMode::Riscv32Sv32
    }

    fn tlb_flush_page(vaddr: u64) {
        #[cfg(all(target_arch = "riscv32", target_os = "none"))]
        unsafe {
            let va32 = vaddr as u32;
            core::arch::asm!("sfence.vma {v}, zero", v = in(reg) va32, options(nostack));
        }
        let _ = vaddr;
    }

    fn probe_alias_u64(vaddr_write: u64, vaddr_read: u64, pattern: u64) -> u64 {
        #[cfg(all(target_arch = "riscv32", target_os = "none"))]
        unsafe {
            let w = core::ptr::with_exposed_provenance_mut::<u64>(vaddr_write as usize);
            let r = core::ptr::with_exposed_provenance::<u64>(vaddr_read as usize);
            w.write_volatile(pattern);
            core::arch::asm!("fence rw, rw", options(nostack, preserves_flags));
            r.read_volatile()
        }
        #[cfg(not(all(target_arch = "riscv32", target_os = "none")))]
        {
            let _ = (vaddr_write, vaddr_read);
            pattern
        }
    }

    fn timer_backend_name() -> &'static str {
        "SBI-TIME-RV32"
    }

    fn register_timer_hook(hook: fn()) {
        register_global_timer_hook(hook);
    }

    fn timer_init(_mmio_vaddrs: &[u64], hz: u32) -> Result<(), HalError> {
        let interval = (10_000_000u64 / hz.max(1) as u64).max(10_000);
        RV32_TIMER_INTERVAL.store(interval, Ordering::Release);
        RV32_TIMER_ACTIVE.store(true, Ordering::Release);
        #[cfg(all(target_arch = "riscv32", target_os = "none"))]
        {
            Self::sbi_set_timer(Self::rdtime().wrapping_add(interval));
            unsafe {
                core::arch::asm!("csrs sie, {}", in(reg) (1u32 << 5), options(nomem, nostack));
            }
        }
        Ok(())
    }

    fn set_user_preempt_enabled(enabled: bool) {
        RV32_TIMER_ACTIVE.store(false, Ordering::Release);
        USER_PREEMPT_ACTIVE.store(enabled, Ordering::Release);
    }

    fn timer_stop() {
        RV32_TIMER_ACTIVE.store(false, Ordering::Release);
        #[cfg(all(target_arch = "riscv32", target_os = "none"))]
        {
            Self::disable_irq();
            Self::sbi_set_timer(u64::MAX);
        }
    }

    fn enable_irq() {
        #[cfg(all(target_arch = "riscv32", target_os = "none"))]
        unsafe {
            core::arch::asm!("csrs sie, {}", in(reg) (1u32 << 5), options(nomem, nostack));
            core::arch::asm!("csrs sstatus, {}", in(reg) (1u32 << 1), options(nomem, nostack));
        }
    }

    fn disable_irq() {
        #[cfg(all(target_arch = "riscv32", target_os = "none"))]
        unsafe {
            core::arch::asm!("csrc sstatus, {}", in(reg) (1u32 << 1), options(nomem, nostack));
            core::arch::asm!("csrc sie, {}", in(reg) (1u32 << 5), options(nomem, nostack));
        }
    }

    fn monotonic_ticks() -> u64 {
        #[cfg(all(target_arch = "riscv32", target_os = "none"))]
        {
            Self::rdtime()
        }
        #[cfg(not(all(target_arch = "riscv32", target_os = "none")))]
        {
            0
        }
    }

    fn monotonic_freq_hz() -> u64 {
        #[cfg(all(target_arch = "riscv32", target_os = "none"))]
        {
            10_000_000
        }
        #[cfg(not(all(target_arch = "riscv32", target_os = "none")))]
        {
            0
        }
    }

    fn user_code_arch_id() -> u8 {
        6
    }

    fn clone_kernel_upper_half_needed() -> bool {
        true
    }

    fn sync_user_code_frame(_paddr: PhysAddr) {
        #[cfg(all(target_arch = "riscv32", target_os = "none"))]
        unsafe {
            core::arch::asm!("fence rw, rw", "fence.i", options(nostack));
        }
    }

    fn register_syscall_hook(hook: fn(u64, [u64; 6]) -> UserSyscallAction) {
        register_global_syscall_hook(hook);
    }

    fn run_user_context(
        ctx: &mut UserContext,
        user_pt_root: PhysAddr,
    ) -> Result<UserRunOutcome, HalError> {
        #[cfg(all(target_arch = "riscv32", target_os = "none"))]
        {
            Ok(riscv32_traps::run_user_ctx(ctx, user_pt_root))
        }
        #[cfg(not(all(target_arch = "riscv32", target_os = "none")))]
        {
            let _ = (ctx, user_pt_root);
            Err(HalError::UnsupportedFeature)
        }
    }

    fn wait_for_interrupt() {
        #[cfg(all(target_arch = "riscv32", target_os = "none"))]
        unsafe {
            core::arch::asm!("wfi", options(nomem, nostack));
        }
    }
}


#[cfg(all(target_arch = "riscv32", target_os = "none"))]
mod riscv32_traps {
    use super::Riscv32Hal;
    use crate::traits::{ArchHal, PhysAddr, UserContext, UserRunOutcome, UserSyscallAction};
    use abi::{FaultAccessKind, TrapEvent, TrapReason};
    use core::arch::global_asm;
    use core::fmt::Write;
    use core::sync::atomic::{AtomicU32, Ordering};

    #[repr(C)]
    pub struct Rv32TrapFrame {
        pub x: [u32; 32],
        pub sepc: u32,
        pub sstatus: u32,
        pub scause: u32,
        pub stval: u32,
    }

    struct HexWriter;
    impl Write for HexWriter {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            <Riscv32Hal as ArchHal>::debug_write_str(s);
            Ok(())
        }
    }

    #[unsafe(no_mangle)]
    static mut RISCV32_KERNEL_GP: u32 = 0;

    const USER_TRAP_STACK_SIZE: usize = 8192;
    #[repr(C, align(16))]
    struct AlignedTrapStack([u8; USER_TRAP_STACK_SIZE]);
    static mut RV32_USER_TRAP_STACK: AlignedTrapStack = AlignedTrapStack([0; USER_TRAP_STACK_SIZE]);
    static RV32_SAVED_KERNEL_SP: AtomicU32 = AtomicU32::new(0);
    static RV32_SAVED_KERNEL_SATP: AtomicU32 = AtomicU32::new(0);
    static RV32_USER_OUTCOME: crate::sync::SpinLock<UserRunOutcome> =
        crate::sync::SpinLock::new(UserRunOutcome::Exited(0));
    static RV32_ACTIVE_USER_CTX: crate::sync::SpinLock<UserContext> =
        crate::sync::SpinLock::new(UserContext::empty());

    fn save_rv32_user_ctx(frame: &Rv32TrapFrame) {
        let mut ctx = RV32_ACTIVE_USER_CTX.lock();
        ctx.pc = frame.sepc as u64;
        ctx.sp = frame.x[2] as u64;
        ctx.flags = frame.sstatus as u64;
        for i in 0..32 {
            ctx.gpr[i] = frame.x[i] as u64;
        }
    }

    global_asm!(
        ".section .text",
        ".balign 4",
        ".global riscv32_stvec_entry",
        "riscv32_stvec_entry:",
        "    csrrw sp, sscratch, sp",
        "    bnez sp, 1f",
        "    csrr sp, sscratch",
        "1:",
        "    addi sp, sp, -144",
        "    sw zero, 0(sp)",
        "    sw x1,   4(sp)",
        "    csrr x1, sscratch",
        "    sw x1,   8(sp)",
        "    csrw sscratch, zero",
        "    sw x3,  12(sp)",
        "    .option push",
        "    .option norelax",
        "    la x1, RISCV32_KERNEL_GP",
        "    lw x3, 0(x1)",
        "    .option pop",
        "    sw x4,  16(sp)",
        "    sw x5,  20(sp)",
        "    sw x6,  24(sp)",
        "    sw x7,  28(sp)",
        "    sw x8,  32(sp)",
        "    sw x9,  36(sp)",
        "    sw x10, 40(sp)",
        "    sw x11, 44(sp)",
        "    sw x12, 48(sp)",
        "    sw x13, 52(sp)",
        "    sw x14, 56(sp)",
        "    sw x15, 60(sp)",
        "    sw x16, 64(sp)",
        "    sw x17, 68(sp)",
        "    sw x18, 72(sp)",
        "    sw x19, 76(sp)",
        "    sw x20, 80(sp)",
        "    sw x21, 84(sp)",
        "    sw x22, 88(sp)",
        "    sw x23, 92(sp)",
        "    sw x24, 96(sp)",
        "    sw x25, 100(sp)",
        "    sw x26, 104(sp)",
        "    sw x27, 108(sp)",
        "    sw x28, 112(sp)",
        "    sw x29, 116(sp)",
        "    sw x30, 120(sp)",
        "    sw x31, 124(sp)",
        "    csrr t0, sepc",
        "    csrr t1, sstatus",
        "    sw t0, 128(sp)",
        "    sw t1, 132(sp)",
        "    mv a0, sp",
        "    call rust_riscv32_trap_dispatch",
        "    lw t0, 128(sp)",
        "    lw t1, 132(sp)",
        "    csrw sepc, t0",
        "    csrw sstatus, t1",
        "    andi t0, t1, 0x100",
        "    bnez t0, 2f",
        "    addi t0, sp, 144",
        "    csrw sscratch, t0",
        "2:",
        "    lw x1,   4(sp)",
        "    lw x3,  12(sp)",
        "    lw x4,  16(sp)",
        "    lw x5,  20(sp)",
        "    lw x6,  24(sp)",
        "    lw x7,  28(sp)",
        "    lw x8,  32(sp)",
        "    lw x9,  36(sp)",
        "    lw x10, 40(sp)",
        "    lw x11, 44(sp)",
        "    lw x12, 48(sp)",
        "    lw x13, 52(sp)",
        "    lw x14, 56(sp)",
        "    lw x15, 60(sp)",
        "    lw x16, 64(sp)",
        "    lw x17, 68(sp)",
        "    lw x18, 72(sp)",
        "    lw x19, 76(sp)",
        "    lw x20, 80(sp)",
        "    lw x21, 84(sp)",
        "    lw x22, 88(sp)",
        "    lw x23, 92(sp)",
        "    lw x24, 96(sp)",
        "    lw x25, 100(sp)",
        "    lw x26, 104(sp)",
        "    lw x27, 108(sp)",
        "    lw x28, 112(sp)",
        "    lw x29, 116(sp)",
        "    lw x30, 120(sp)",
        "    lw x31, 124(sp)",
        "    lw x2,   8(sp)",
        "    sret",

        ".balign 4",
        ".global riscv32_enter_user_ctx",
        "riscv32_enter_user_ctx:",
        "    addi sp, sp, -64",
        "    sw ra,   0(sp)",
        "    sw s0,   4(sp)",
        "    sw s1,   8(sp)",
        "    sw s2,  12(sp)",
        "    sw s3,  16(sp)",
        "    sw s4,  20(sp)",
        "    sw s5,  24(sp)",
        "    sw s6,  28(sp)",
        "    sw s7,  32(sp)",
        "    sw s8,  36(sp)",
        "    sw s9,  40(sp)",
        "    sw s10, 44(sp)",
        "    sw s11, 48(sp)",
        "    sw gp,  52(sp)",
        "    sw tp,  56(sp)",
        "    sw sp,   0(a1)",
        "    csrw sscratch, a2",
        "    csrw satp, a3",
        "    sfence.vma zero, zero",
        "    lw t0,   0(a0)",
        "    csrw sepc, t0",
        "    li t0, 0x40122",
        "    csrc sstatus, t0",
        "    csrs sstatus, a4",
        "    lw x1,  32(a0)",
        "    lw x2,   8(a0)",
        "    lw x3,  48(a0)",
        "    lw x4,  56(a0)",
        "    lw x5,  64(a0)",
        "    lw x6,  72(a0)",
        "    lw x7,  80(a0)",
        "    lw x8,  88(a0)",
        "    lw x9,  96(a0)",
        "    lw x11, 112(a0)",
        "    lw x12, 120(a0)",
        "    lw x13, 128(a0)",
        "    lw x14, 136(a0)",
        "    lw x15, 144(a0)",
        "    lw x16, 152(a0)",
        "    lw x17, 160(a0)",
        "    lw x18, 168(a0)",
        "    lw x19, 176(a0)",
        "    lw x20, 184(a0)",
        "    lw x21, 192(a0)",
        "    lw x22, 200(a0)",
        "    lw x23, 208(a0)",
        "    lw x24, 216(a0)",
        "    lw x25, 224(a0)",
        "    lw x26, 232(a0)",
        "    lw x27, 240(a0)",
        "    lw x28, 248(a0)",
        "    lw x29, 256(a0)",
        "    lw x30, 264(a0)",
        "    lw x31, 272(a0)",
        "    lw x10, 104(a0)",
        "    sret",

        ".balign 4",
        ".global riscv32_exit_user",
        "riscv32_exit_user:",
        "    csrw sscratch, zero",
        "    csrw satp, a1",
        "    sfence.vma zero, zero",
        "    mv sp, a0",
        "    lw ra,   0(sp)",
        "    lw s0,   4(sp)",
        "    lw s1,   8(sp)",
        "    lw s2,  12(sp)",
        "    lw s3,  16(sp)",
        "    lw s4,  20(sp)",
        "    lw s5,  24(sp)",
        "    lw s6,  28(sp)",
        "    lw s7,  32(sp)",
        "    lw s8,  36(sp)",
        "    lw s9,  40(sp)",
        "    lw s10, 44(sp)",
        "    lw s11, 48(sp)",
        "    lw gp,  52(sp)",
        "    lw tp,  56(sp)",
        "    addi sp, sp, 64",
        "    ret",
    );

    unsafe extern "C" {
        static riscv32_stvec_entry: u8;
        fn riscv32_enter_user_ctx(
            ctx_ptr: *const UserContext,
            saved_sp_slot: *mut u32,
            trap_stack_top: u32,
            user_satp: u32,
            extra_sstatus: u32,
        );
        fn riscv32_exit_user(saved_sp: u32, kernel_satp: u32) -> !;
    }

    fn user_abort_or_exit(outcome: UserRunOutcome) -> ! {
        *RV32_USER_OUTCOME.lock() = outcome;
        let saved_sp = RV32_SAVED_KERNEL_SP.load(Ordering::Acquire);
        let k_satp = RV32_SAVED_KERNEL_SATP.load(Ordering::Acquire);
        unsafe { riscv32_exit_user(saved_sp, k_satp) }
    }

    #[unsafe(no_mangle)]
    extern "C" fn rust_riscv32_trap_dispatch(frame: &mut Rv32TrapFrame) {
        let scause: u32;
        let stval: u32;
        unsafe {
            core::arch::asm!("csrr {}, scause", out(reg) scause, options(nomem, nostack));
            core::arch::asm!("csrr {}, stval", out(reg) stval, options(nomem, nostack));
        }
        frame.scause = scause;
        frame.stval = stval;

        let is_interrupt = (scause & 0x8000_0000) != 0;
        let code = scause & 0x7FFF_FFFF;
        let from_user = (frame.sstatus & 0x100) == 0;

        if is_interrupt {
            if code == 5 {
                Riscv32Hal::handle_timer_irq();
                if from_user && crate::USER_PREEMPT_ACTIVE.load(Ordering::Acquire) {
                    Riscv32Hal::disarm_user_quantum();
                    save_rv32_user_ctx(frame);
                    user_abort_or_exit(UserRunOutcome::Preempted);
                }
            }
            return;
        }

        let (reason, access, fault_vaddr) = match code {
            3 => (TrapReason::Breakpoint, FaultAccessKind::Execute, frame.sepc as u64),
            2 => (TrapReason::IllegalInstruction, FaultAccessKind::Execute, frame.sepc as u64),
            4 => (TrapReason::MisalignedAccess, FaultAccessKind::Read, stval as u64),
            6 => (TrapReason::MisalignedAccess, FaultAccessKind::Write, stval as u64),
            12 => (TrapReason::PageFault, FaultAccessKind::Execute, stval as u64),
            13 => (TrapReason::PageFault, FaultAccessKind::Read, stval as u64),
            15 => (TrapReason::PageFault, FaultAccessKind::Write, stval as u64),
            8 | 9 => (TrapReason::GuestSyscall, FaultAccessKind::Unknown, 0),
            _ => (TrapReason::OtherFault, FaultAccessKind::Unknown, stval as u64),
        };

        if from_user && matches!(reason, TrapReason::GuestSyscall) {
            let args = [
                frame.x[10] as u64, frame.x[11] as u64, frame.x[12] as u64,
                frame.x[13] as u64, frame.x[14] as u64, frame.x[15] as u64,
            ];
            match crate::dispatch_user_syscall(frame.x[17] as u64, args) {
                UserSyscallAction::Resume(ret) => {
                    frame.x[10] = ret as u32;
                    frame.sepc = frame.sepc.wrapping_add(4);
                    return;
                }
                UserSyscallAction::Yielded(ret) => {
                    frame.x[10] = ret as u32;
                    frame.sepc = frame.sepc.wrapping_add(4);
                    save_rv32_user_ctx(frame);
                    user_abort_or_exit(UserRunOutcome::Yielded);
                }
                UserSyscallAction::Exit(code) => {
                    frame.x[10] = 0;
                    frame.sepc = frame.sepc.wrapping_add(4);
                    save_rv32_user_ctx(frame);
                    user_abort_or_exit(UserRunOutcome::Exited(code));
                }
            }
        }

        let insn_len: u8 = match reason {
            TrapReason::GuestSyscall => 4,
            TrapReason::Breakpoint if !from_user => unsafe {
                let first_half =
                    core::ptr::with_exposed_provenance::<u16>(frame.sepc as usize).read_unaligned();
                if (first_half & 0b11) != 0b11 { 2 } else { 4 }
            },
            TrapReason::Breakpoint => 2,
            _ => 0,
        };

        let mut event = TrapEvent {
            reason,
            access,
            arch_code: scause as u64,
            instruction_ptr: frame.sepc as u64,
            fault_vaddr,
            instruction_len: insn_len,
        };

        if crate::dispatch_core_trap(&mut event) {
            frame.sepc = event.instruction_ptr as u32;
            return;
        }

        if from_user {
            save_rv32_user_ctx(frame);
            user_abort_or_exit(UserRunOutcome::Faulted {
                reason: event.reason,
                access: event.access,
                fault_vaddr: event.fault_vaddr,
                ip: frame.sepc as u64,
            });
        }

        let mut w = HexWriter;
        let _ = writeln!(
            w,
            "\n[RV32-TRAP] unhandled scause=0x{:08x} sepc=0x{:08x} stval=0x{:08x} sstatus=0x{:08x}",
            scause, frame.sepc, stval, frame.sstatus
        );
        loop {
            Riscv32Hal::wait_for_interrupt();
        }
    }

    pub fn run_user_ctx(ctx: &mut UserContext, user_pt_root: PhysAddr) -> UserRunOutcome {
        let mut entry_snapshot = *ctx;
        entry_snapshot.gpr[2] = entry_snapshot.sp;
        *RV32_ACTIVE_USER_CTX.lock() = entry_snapshot;
        unsafe {
            let k_satp: u32;
            core::arch::asm!("csrr {}, satp", out(reg) k_satp, options(nomem, nostack));
            RV32_SAVED_KERNEL_SATP.store(k_satp, Ordering::Release);
            let user_satp: u32 = (1u32 << 31) | (((user_pt_root >> 12) as u32) & 0x003F_FFFF);
            let trap_top =
                core::ptr::addr_of!(RV32_USER_TRAP_STACK.0) as u32 + USER_TRAP_STACK_SIZE as u32;
            let preempt_on = crate::USER_PREEMPT_ACTIVE.load(Ordering::Acquire);
            let extra_sstatus: u32 = if preempt_on { 0x20 } else { 0 };
            if preempt_on {
                Riscv32Hal::arm_user_quantum();
            }
            riscv32_enter_user_ctx(
                &raw const entry_snapshot,
                RV32_SAVED_KERNEL_SP.as_ptr(),
                trap_top,
                user_satp,
                extra_sstatus,
            );
            if preempt_on {
                Riscv32Hal::disarm_user_quantum();
            }
        }
        *ctx = *RV32_ACTIVE_USER_CTX.lock();
        *RV32_USER_OUTCOME.lock()
    }

    pub fn init_stvec() {
        let addr = core::ptr::addr_of!(riscv32_stvec_entry) as u32;
        unsafe {
            let cur_gp: u32;
            core::arch::asm!("mv {}, gp", out(reg) cur_gp, options(nomem, nostack));
            RISCV32_KERNEL_GP = cur_gp;
            core::arch::asm!(
                "csrw sscratch, zero",
                "csrw stvec, {a}",
                a = in(reg) addr,
                options(nostack)
            );
        }
    }
}
