// kernel/hal/src/lib.rs
#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

pub mod traits;
pub use traits::{
    ArchHal, ArchMmuMode, ArchVmarProfile, BootFontModule, BootFontRoleHint, BootHandOff, FramebufferInfo, HalError, IommuStatus, PhysAccessStrategy, PhysAddr,
    BootIoBusHint, BootPackageModule, BootProtocolKind, carve_lowcore_reserved, PhysMemRegion,
    PhysRegionKind, TimerMmioSpec, UserContext, UserRunOutcome, UserSyscallAction,
};

#[allow(unused_imports)]
use abi::{
    CapPtr, PageGranularityMask, TeeInvocation, TeeProviderId, ThreadArchConfig, TrapEvent,
    TrapReason,
};

// ============================================================================
// 零依賴 8x8 點陣字型與 Framebuffer 螢幕主控台（日後 Recovery GUI 早期畫面共用）
// ============================================================================
#[allow(dead_code)]
mod fb_console {
    use super::FramebufferInfo;
    use core::cell::UnsafeCell;
    use core::sync::atomic::{AtomicBool, Ordering};

    const FONT_8X8_SPACE: [u8; 8] = [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    const FONT_8X8_BLOCK: [u8; 8] = [0x7E, 0x81, 0xA5, 0x81, 0xBD, 0x99, 0x81, 0x7E];

    fn glyph_for(ch: char) -> [u8; 8] {
        match ch {
            ' ' => FONT_8X8_SPACE,
            '[' => [0x78, 0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x78],
            ']' => [0x1E, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x1E],
            ':' => [0x00, 0x18, 0x18, 0x00, 0x00, 0x18, 0x18, 0x00],
            '.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x18],
            '-' => [0x00, 0x00, 0x00, 0x00, 0x7E, 0x00, 0x00, 0x00],
            '+' => [0x00, 0x00, 0x18, 0x18, 0x7E, 0x18, 0x18, 0x00],
            '/' => [0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x00, 0x00],
            '(' => [0x0C, 0x18, 0x30, 0x30, 0x30, 0x18, 0x0C, 0x00],
            ')' => [0x30, 0x18, 0x0C, 0x0C, 0x0C, 0x18, 0x30, 0x00],
            '=' => [0x00, 0x00, 0x7E, 0x00, 0x7E, 0x00, 0x00, 0x00],
            '|' => [0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x00],
            '&' => [0x38, 0x6C, 0x38, 0x76, 0xDC, 0xCC, 0x76, 0x00],
            ',' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x18, 0x30],
            '0' => [0x3C, 0x66, 0x6E, 0x76, 0x66, 0x66, 0x3C, 0x00],
            '1' => [0x18, 0x38, 0x18, 0x18, 0x18, 0x18, 0x7E, 0x00],
            '2' => [0x3C, 0x66, 0x06, 0x1C, 0x30, 0x60, 0x7E, 0x00],
            '3' => [0x3C, 0x66, 0x06, 0x1C, 0x06, 0x66, 0x3C, 0x00],
            '4' => [0x0C, 0x1C, 0x3C, 0x6C, 0x7E, 0x0C, 0x0C, 0x00],
            '5' => [0x7E, 0x60, 0x7C, 0x06, 0x06, 0x66, 0x3C, 0x00],
            '6' => [0x1C, 0x30, 0x60, 0x7C, 0x66, 0x66, 0x3C, 0x00],
            '7' => [0x7E, 0x66, 0x06, 0x0C, 0x18, 0x18, 0x18, 0x00],
            '8' => [0x3C, 0x66, 0x66, 0x3C, 0x66, 0x66, 0x3C, 0x00],
            '9' => [0x3C, 0x66, 0x66, 0x3E, 0x06, 0x0C, 0x38, 0x00],
            'A' | 'a' => [0x18, 0x3C, 0x66, 0x66, 0x7E, 0x66, 0x66, 0x00],
            'B' | 'b' => [0x7C, 0x66, 0x66, 0x7C, 0x66, 0x66, 0x7C, 0x00],
            'C' | 'c' => [0x3C, 0x66, 0x60, 0x60, 0x60, 0x66, 0x3C, 0x00],
            'D' | 'd' => [0x78, 0x6C, 0x66, 0x66, 0x66, 0x6C, 0x78, 0x00],
            'E' | 'e' => [0x7E, 0x60, 0x60, 0x7C, 0x60, 0x60, 0x7E, 0x00],
            'F' | 'f' => [0x7E, 0x60, 0x60, 0x7C, 0x60, 0x60, 0x60, 0x00],
            'G' | 'g' => [0x3C, 0x66, 0x60, 0x6E, 0x66, 0x66, 0x3E, 0x00],
            'H' | 'h' => [0x66, 0x66, 0x66, 0x7E, 0x66, 0x66, 0x66, 0x00],
            'I' | 'i' => [0x7E, 0x18, 0x18, 0x18, 0x18, 0x18, 0x7E, 0x00],
            'J' | 'j' => [0x1E, 0x0C, 0x0C, 0x0C, 0x6C, 0x6C, 0x38, 0x00],
            'K' | 'k' => [0x66, 0x6C, 0x78, 0x70, 0x78, 0x6C, 0x66, 0x00],
            'L' | 'l' => [0x60, 0x60, 0x60, 0x60, 0x60, 0x60, 0x7E, 0x00],
            'M' | 'm' => [0x63, 0x77, 0x7F, 0x6B, 0x63, 0x63, 0x63, 0x00],
            'N' | 'n' => [0x66, 0x76, 0x7E, 0x7E, 0x6E, 0x66, 0x66, 0x00],
            'O' | 'o' => [0x3C, 0x66, 0x66, 0x66, 0x66, 0x66, 0x3C, 0x00],
            'P' | 'p' => [0x7C, 0x66, 0x66, 0x7C, 0x60, 0x60, 0x60, 0x00],
            'Q' | 'q' => [0x3C, 0x66, 0x66, 0x66, 0x6A, 0x6C, 0x36, 0x00],
            'R' | 'r' => [0x7C, 0x66, 0x66, 0x7C, 0x6C, 0x66, 0x66, 0x00],
            'S' | 's' => [0x3E, 0x60, 0x60, 0x3C, 0x06, 0x06, 0x7C, 0x00],
            'T' | 't' => [0x7E, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x00],
            'U' | 'u' => [0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x3C, 0x00],
            'V' | 'v' => [0x66, 0x66, 0x66, 0x66, 0x66, 0x3C, 0x18, 0x00],
            'W' | 'w' => [0x63, 0x63, 0x63, 0x6B, 0x7F, 0x77, 0x63, 0x00],
            'X' | 'x' => [0x66, 0x66, 0x3C, 0x18, 0x3C, 0x66, 0x66, 0x00],
            'Y' | 'y' => [0x66, 0x66, 0x66, 0x3C, 0x18, 0x18, 0x18, 0x00],
            'Z' | 'z' => [0x7E, 0x06, 0x0C, 0x18, 0x30, 0x60, 0x7E, 0x00],
            _ => FONT_8X8_BLOCK,
        }
    }

    struct ConsoleState {
        ready: bool,
        base_vaddr: usize,
        width: usize,
        height: usize,
        pitch: usize,
        cursor_x: usize,
        cursor_y: usize,
    }

    struct SyncConsole {
        lock: AtomicBool,
        state: UnsafeCell<ConsoleState>,
    }

    // SAFETY: 受 AtomicBool 自旋鎖保護
    unsafe impl Sync for SyncConsole {}

    static CONSOLE: SyncConsole = SyncConsole {
        lock: AtomicBool::new(false),
        state: UnsafeCell::new(ConsoleState {
            ready: false,
            base_vaddr: 0,
            width: 0,
            height: 0,
            pitch: 0,
            cursor_x: 12,
            cursor_y: 28,
        }),
    };

    pub fn init(fb: Option<FramebufferInfo>, hhdm_offset: usize) {
        let Some(info) = fb else { return };
        if info.bpp != 32 || info.phys_addr == 0 || hhdm_offset == 0 {
            return;
        }
        let Ok(p_usize) = usize::try_from(info.phys_addr) else { return };
        let Some(vaddr) = hhdm_offset.checked_add(p_usize) else { return };

        while CONSOLE
            .lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        // SAFETY: 已取得鎖
        let st = unsafe { &mut *CONSOLE.state.get() };
        st.ready = true;
        st.base_vaddr = vaddr;
        st.width = info.width as usize;
        st.height = info.height as usize;
        st.pitch = info.pitch as usize;
        st.cursor_x = 12;
        st.cursor_y = 28;
        CONSOLE.lock.store(false, Ordering::Release);
    }

    fn draw_char(st: &ConsoleState, x: usize, y: usize, ch: char, fg: u32, bg: u32) {
        if x + 8 > st.width || y + 8 > st.height {
            return;
        }
        let glyph = glyph_for(ch);
        let base = core::ptr::with_exposed_provenance_mut::<u8>(st.base_vaddr);
        for (row, &bits) in glyph.iter().enumerate() {
            for col in 0..8 {
                let color = if (bits & (0x80 >> col)) != 0 { fg } else { bg };
                let off = (y + row) * st.pitch + (x + col) * 4;
                // SAFETY: 座標已邊界檢查，寫入 32-bit 像素
                unsafe {
                    base.add(off).cast::<u32>().write_volatile(color.to_le());
                }
            }
        }
    }

    pub fn write_str(s: &str) {
        while CONSOLE
            .lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        // SAFETY: 已取得鎖
        let st = unsafe { &mut *CONSOLE.state.get() };
        if !st.ready {
            CONSOLE.lock.store(false, Ordering::Release);
            return;
        }

        let fg = 0x00_E6_F4_F1u32;
        let bg = 0x00_0B_10_1Bu32;

        for ch in s.chars() {
            match ch {
                '\n' => {
                    st.cursor_x = 12;
                    st.cursor_y += 12;
                }
                '\r' => {
                    st.cursor_x = 12;
                }
                _ => {
                    if st.cursor_x + 10 >= st.width {
                        st.cursor_x = 12;
                        st.cursor_y += 12;
                    }
                    if st.cursor_y + 10 >= st.height {
                        st.cursor_y = 28;
                    }
                    draw_char(st, st.cursor_x, st.cursor_y, ch, fg, bg);
                    st.cursor_x += 9;
                }
            }
        }
        CONSOLE.lock.store(false, Ordering::Release);
    }
}

// ============================================================================
// 供 kernel/core (#![forbid(unsafe_code)]) 使用之零依賴自旋鎖與計時器回呼槽
// ============================================================================
pub mod sync {
/// 跨 32/64 位元無鎖、中斷重入安全之 64-bit 原子計數與狀態原語：
/// - 具備原生 64-bit 原子指令架構：直接封裝 `AtomicU64`
/// - 32-bit 無 `AtomicU64` 架構（如 `riscv32imac`、`mips32`、`sparc32`）：以高低雙 `AtomicU32` 無鎖實作，絕不於 Timer ISR 死鎖
#[cfg(target_has_atomic = "64")]
pub struct PortableAtomicU64(core::sync::atomic::AtomicU64);

#[cfg(target_has_atomic = "64")]
impl PortableAtomicU64 {
    pub const fn new(v: u64) -> Self {
        Self(core::sync::atomic::AtomicU64::new(v))
    }
    #[inline]
    pub fn load(&self, order: core::sync::atomic::Ordering) -> u64 {
        self.0.load(order)
    }
    #[inline]
    pub fn store(&self, val: u64, order: core::sync::atomic::Ordering) {
        self.0.store(val, order);
    }
    #[inline]
    pub fn fetch_add(&self, val: u64, order: core::sync::atomic::Ordering) -> u64 {
        self.0.fetch_add(val, order)
    }
}

#[cfg(not(target_has_atomic = "64"))]
pub struct PortableAtomicU64 {
    lo: core::sync::atomic::AtomicU32,
    hi: core::sync::atomic::AtomicU32,
}

#[cfg(not(target_has_atomic = "64"))]
impl PortableAtomicU64 {
    pub const fn new(v: u64) -> Self {
        Self {
            lo: core::sync::atomic::AtomicU32::new(v as u32),
            hi: core::sync::atomic::AtomicU32::new((v >> 32) as u32),
        }
    }
    #[inline]
    pub fn load(&self, _order: core::sync::atomic::Ordering) -> u64 {
        use core::sync::atomic::Ordering;
        loop {
            let h1 = self.hi.load(Ordering::Acquire);
            let l = self.lo.load(Ordering::Acquire);
            let h2 = self.hi.load(Ordering::Acquire);
            if h1 == h2 {
                return ((h1 as u64) << 32) | (l as u64);
            }
        }
    }
    #[inline]
    pub fn store(&self, val: u64, _order: core::sync::atomic::Ordering) {
        use core::sync::atomic::Ordering;
        self.hi.store((val >> 32) as u32, Ordering::Release);
        self.lo.store(val as u32, Ordering::Release);
    }
    #[inline]
    pub fn fetch_add(&self, val: u64, _order: core::sync::atomic::Ordering) -> u64 {
        use core::sync::atomic::Ordering;
        let add_lo = val as u32;
        let add_hi = (val >> 32) as u32;
        loop {
            let old_hi = self.hi.load(Ordering::Acquire);
            let old_lo = self.lo.load(Ordering::Acquire);
            let (new_lo, carry) = old_lo.overflowing_add(add_lo);
            if self
                .lo
                .compare_exchange_weak(old_lo, new_lo, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                let hi_delta = add_hi.wrapping_add(if carry { 1 } else { 0 });
                let prev_hi = if hi_delta != 0 {
                    self.hi.fetch_add(hi_delta, Ordering::AcqRel)
                } else {
                    old_hi
                };
                return ((prev_hi as u64) << 32) | (old_lo as u64);
            }
        }
    }
}

    use core::cell::UnsafeCell;
    use core::ops::{Deref, DerefMut};
    use core::sync::atomic::{AtomicBool, Ordering};

    pub struct SpinLock<T> {
        locked: AtomicBool,
        data: UnsafeCell<T>,
    }

    // SAFETY: 同一時間僅允許單一持鎖者存取內部資料
    unsafe impl<T: Send> Sync for SpinLock<T> {}
    unsafe impl<T: Send> Send for SpinLock<T> {}

    pub struct SpinLockGuard<'a, T> {
        lock: &'a SpinLock<T>,
    }

    impl<T> SpinLock<T> {
        pub const fn new(val: T) -> Self {
            Self {
                locked: AtomicBool::new(false),
                data: UnsafeCell::new(val),
            }
        }

        pub fn lock(&self) -> SpinLockGuard<'_, T> {
            while self
                .locked
                .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
            {
                core::hint::spin_loop();
            }
            SpinLockGuard { lock: self }
        }

        /// 供硬體中斷處理器呼叫：避免與被中斷之臨界區產生單核死鎖
        pub fn try_lock(&self) -> Option<SpinLockGuard<'_, T>> {
            if self
                .locked
                .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                Some(SpinLockGuard { lock: self })
            } else {
                None
            }
        }
    }

    impl<T> Deref for SpinLockGuard<'_, T> {
        type Target = T;
        fn deref(&self) -> &Self::Target {
            // SAFETY: 已取得自旋鎖獨佔權
            unsafe { &*self.lock.data.get() }
        }
    }

    impl<T> DerefMut for SpinLockGuard<'_, T> {
        fn deref_mut(&mut self) -> &mut Self::Target {
            // SAFETY: 已取得自旋鎖獨佔權
            unsafe { &mut *self.lock.data.get() }
        }
    }

    impl<T> Drop for SpinLockGuard<'_, T> {
        fn drop(&mut self) {
            self.lock.locked.store(false, Ordering::Release);
        }
    }
}

static GLOBAL_SYSCALL_HOOK: core::sync::atomic::AtomicPtr<()> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());

#[allow(dead_code)]
fn register_global_syscall_hook(hook: fn(u64, [u64; 6]) -> UserSyscallAction) {
    GLOBAL_SYSCALL_HOOK.store(hook as *mut (), core::sync::atomic::Ordering::Release);
}

#[allow(dead_code)]
fn dispatch_user_syscall(nr: u64, args: [u64; 6]) -> UserSyscallAction {
    let ptr = GLOBAL_SYSCALL_HOOK.load(core::sync::atomic::Ordering::Acquire);
    if !ptr.is_null() {
        // SAFETY: 僅由 register_global_syscall_hook 寫入合法 fn(u64, [u64; 6]) -> UserSyscallAction
        let hook: fn(u64, [u64; 6]) -> UserSyscallAction = unsafe { core::mem::transmute(ptr) };
        hook(nr, args)
    } else {
        UserSyscallAction::Resume(-1)
    }
}

#[cfg(target_arch = "x86_64")]
static X86_TIMER_INIT_COUNT: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(250_000);

#[allow(unused_macros)]
macro_rules! static_x86_timer_quantum_helpers {
    () => {
        #[inline]
        #[allow(dead_code)]
        pub(crate) fn arm_user_quantum() {
            #[cfg(target_os = "none")]
            unsafe {
                let cnt = X86_TIMER_INIT_COUNT
                    .load(core::sync::atomic::Ordering::Acquire)
                    .max(10_000);
                let lvt_oneshot: u32 = 32;
                if X86_USE_X2APIC.load(core::sync::atomic::Ordering::Acquire) {
                    Self::wrmsr(0x832, lvt_oneshot as u64);
                    Self::wrmsr(0x838, cnt as u64);
                } else {
                    let base = X86_LAPIC_VADDR.load(core::sync::atomic::Ordering::Acquire);
                    if base != 0 {
                        core::ptr::with_exposed_provenance_mut::<u32>(base + 0x320)
                            .write_volatile(lvt_oneshot);
                        core::ptr::with_exposed_provenance_mut::<u32>(base + 0x380)
                            .write_volatile(cnt);
                    }
                }
            }
        }

        #[inline]
        #[allow(dead_code)]
        pub(crate) fn disarm_user_quantum() {
            #[cfg(target_os = "none")]
            unsafe {
                let masked: u32 = (1 << 16) | 32;
                if X86_USE_X2APIC.load(core::sync::atomic::Ordering::Acquire) {
                    Self::wrmsr(0x832, masked as u64);
                    Self::wrmsr(0x838, 0);
                } else {
                    let base = X86_LAPIC_VADDR.load(core::sync::atomic::Ordering::Acquire);
                    if base != 0 {
                        core::ptr::with_exposed_provenance_mut::<u32>(base + 0x320)
                            .write_volatile(masked);
                        core::ptr::with_exposed_provenance_mut::<u32>(base + 0x380)
                            .write_volatile(0);
                    }
                }
            }
        }
    };
}

pub(crate) static USER_PREEMPT_ACTIVE: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

static GLOBAL_TIMER_HOOK: core::sync::atomic::AtomicPtr<()> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());

#[allow(dead_code)]
fn register_global_timer_hook(hook: fn()) {
    GLOBAL_TIMER_HOOK.store(hook as *mut (), core::sync::atomic::Ordering::Release);
}

#[allow(dead_code)]
fn dispatch_timer_irq() {
    let ptr = GLOBAL_TIMER_HOOK.load(core::sync::atomic::Ordering::Acquire);
    if !ptr.is_null() {
        // SAFETY: 僅能由 register_global_timer_hook 存入合法 fn() 函式指標
        let hook: fn() = unsafe { core::mem::transmute(ptr) };
        hook();
    }
}

/// 跨架構統一 Trap 處理入口（回傳 true 代表核心已就地消化並可安全返回）
#[allow(dead_code)]
fn dispatch_core_trap(event: &mut TrapEvent) -> bool {
    match event.reason {
        TrapReason::Breakpoint => {
            #[cfg(target_arch = "x86_64")]
            X86_64Hal::advance_ip_past_trap(event);
            #[cfg(target_arch = "aarch64")]
            Aarch64Hal::advance_ip_past_trap(event);
            #[cfg(target_arch = "riscv64")]
            Riscv64Hal::advance_ip_past_trap(event);
            true
        }
        _ => false,
    }
}

#[allow(dead_code)]
pub mod phys_window {
    use super::{HalError, PhysAccessStrategy, PhysAddr};
    use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, AtomicUsize, Ordering};

    /// 32-bit 核心高 1GiB 空間專用 Per-CPU ScopedFixmap 視窗（PDE 1022: `0xFF80_0000..0xFFC0_0000`）
    pub const KERNEL_FIXMAP_32_BASE: usize = 0xFF80_0000;
    pub const KERNEL_FIXMAP_32_PDE_INDEX: usize = 1022;
    pub const KERNEL_FIXMAP_BITMAP_PAGES: usize = 32;

    #[repr(u8)]
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum Fixmap32PteKind {
        Unconfigured = 0,
        Riscv32Sv32 = 1,
        X86_32 = 2,
    }

    #[repr(C, align(4096))]
    pub struct Fixmap32LeafTable {
        pub entries: [AtomicU32; 1024],
    }

    impl Fixmap32LeafTable {
        const fn new() -> Self {
            Self {
                entries: [const { AtomicU32::new(0) }; 1024],
            }
        }
    }

    static PHYS_WINDOW_STATE: AtomicUsize = AtomicUsize::new(0);
    static FIXMAP_32_L0_PT: Fixmap32LeafTable = Fixmap32LeafTable::new();
    static FIXMAP_BUSY_BITMAP: AtomicU32 = AtomicU32::new(0);
    static FIXMAP_PTE_KIND: AtomicU8 = AtomicU8::new(Fixmap32PteKind::Unconfigured as u8);
    static FIXMAP_HW_MMU_ACTIVE: AtomicBool = AtomicBool::new(false);

    #[cfg(not(target_os = "none"))]
    static MOCK_FIXMAP_BACKING: crate::sync::SpinLock<[[u8; 4096]; KERNEL_FIXMAP_BITMAP_PAGES]> =
        crate::sync::SpinLock::new([[0u8; 4096]; KERNEL_FIXMAP_BITMAP_PAGES]);

    pub fn hhdm_offset() -> usize {
        PHYS_WINDOW_STATE.load(Ordering::Acquire)
    }

    /// 回傳靜態 `.bss` 4KB 對齊之 `FIXMAP_32_L0_PT` 核心虛擬位址（供 32-bit 啟動器掛入根頁表 `PDE[1022]`）
    pub fn fixmap_l0_table_vaddr() -> usize {
        core::ptr::addr_of!(FIXMAP_32_L0_PT) as usize
    }

    pub fn read_fixmap_pte_raw(slot: usize) -> u32 {
        if slot < 1024 {
            FIXMAP_32_L0_PT.entries[slot].load(Ordering::Acquire)
        } else {
            0
        }
    }

    /// 由 32-bit 架構 HAL 於啟用分頁並掛妥 `PDE[1022] -> FIXMAP_32_L0_PT` 後呼叫
    pub fn activate_32bit_fixmap_hw(kind: Fixmap32PteKind, hw_mmu_live: bool) {
        FIXMAP_PTE_KIND.store(kind as u8, Ordering::Release);
        FIXMAP_HW_MMU_ACTIVE.store(hw_mmu_live, Ordering::Release);
    }

    #[inline]
    pub fn encode_fixmap_32_pte(kind: Fixmap32PteKind, paddr: PhysAddr) -> Result<u32, HalError> {
        if (paddr & 0xFFF) != 0 {
            return Err(HalError::InvalidAlignment);
        }
        match kind {
            Fixmap32PteKind::Riscv32Sv32 => {
                // Sv32 支援 34-bit 實體位址（22-bit PPN，最高 16 GiB RAM）
                if (paddr >> 34) != 0 {
                    return Err(HalError::HardwareFault);
                }
                let ppn = ((paddr >> 12) as u32) & 0x003F_FFFF;
                Ok((ppn << 10) | 0xC7) // V(1) | R(2) | W(4) | A(64) | D(128)
            }
            Fixmap32PteKind::X86_32 => {
                if (paddr >> 32) != 0 {
                    return Err(HalError::HardwareFault);
                }
                Ok((paddr as u32 & 0xFFFF_F000) | 0x63) // P(1) | W(2) | A(32) | D(64)
            }
            Fixmap32PteKind::Unconfigured => Err(HalError::UnsupportedFeature),
        }
    }

    #[inline]
    fn flush_fixmap_tlb_page(va: usize) {
        #[cfg(all(target_arch = "riscv32", target_os = "none"))]
        // SAFETY: 僅刷新當前核心剛更新之單一 Fixmap 虛擬頁 TLB
        unsafe {
            core::arch::asm!("sfence.vma {}, zero", in(reg) va, options(nostack, preserves_flags));
        }
        #[cfg(all(target_arch = "x86", target_os = "none"))]
        // SAFETY: 僅刷新當前核心剛更新之單一 Fixmap 虛擬頁 TLB
        unsafe {
            core::arch::asm!("invlpg [{}]", in(reg) va, options(nostack, preserves_flags));
        }
        let _ = va;
    }

    struct FixmapRunGuard {
        base_slot: usize,
        num_pages: usize,
        mask: u32,
        flush_hw: bool,
    }

    impl Drop for FixmapRunGuard {
        fn drop(&mut self) {
            for i in 0..self.num_pages {
                let slot = self.base_slot + i;
                FIXMAP_32_L0_PT.entries[slot].store(0, Ordering::SeqCst);
                if self.flush_hw {
                    flush_fixmap_tlb_page(KERNEL_FIXMAP_32_BASE + slot * 4096);
                }
            }
            FIXMAP_BUSY_BITMAP.fetch_and(!self.mask, Ordering::Release);
        }
    }

    fn acquire_fixmap_run(
        paddr: PhysAddr,
        page_shift: u8,
        kind: Fixmap32PteKind,
        slot_cap: usize,
        flush_hw: bool,
    ) -> Result<FixmapRunGuard, HalError> {
        if !(12..=16).contains(&page_shift) {
            return Err(HalError::InvalidAlignment);
        }
        let frame_size = 1u64 << page_shift;
        if (paddr & (frame_size - 1)) != 0 {
            return Err(HalError::InvalidAlignment);
        }
        let num_pages = 1usize << (page_shift - 12);
        let limit = slot_cap.min(KERNEL_FIXMAP_BITMAP_PAGES);
        if num_pages > limit {
            return Err(HalError::HardwareFault);
        }

        // 預先編碼所有連續頁 PTE（確保若超過 32/34-bit 實體位址上限時零副作用退出）
        let mut encoded = [0u32; 16];
        for (i, slot_pte) in encoded.iter_mut().enumerate().take(num_pages) {
            *slot_pte = encode_fixmap_32_pte(kind, paddr + (i as u64) * 4096)?;
        }

        let block_bits: u32 = if num_pages == 32 {
            u32::MAX
        } else {
            (1u32 << num_pages) - 1
        };

        let (base_slot, mask) = loop {
            let cur = FIXMAP_BUSY_BITMAP.load(Ordering::Acquire);
            let mut found = None;
            for base in 0..=(limit - num_pages) {
                let candidate = block_bits << base;
                if (cur & candidate) == 0 {
                    found = Some((base, candidate));
                    break;
                }
            }
            let Some((base, candidate)) = found else {
                return Err(HalError::HardwareFault);
            };
            if FIXMAP_BUSY_BITMAP
                .compare_exchange_weak(cur, cur | candidate, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                break (base, candidate);
            }
        };

        for (i, &pte) in encoded.iter().enumerate().take(num_pages) {
            let slot = base_slot + i;
            FIXMAP_32_L0_PT.entries[slot].store(pte, Ordering::SeqCst);
            if flush_hw {
                flush_fixmap_tlb_page(KERNEL_FIXMAP_32_BASE + slot * 4096);
            }
        }

        Ok(FixmapRunGuard {
            base_slot,
            num_pages,
            mask,
            flush_hw,
        })
    }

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
                let cap = (slots_per_cpu as usize).min(KERNEL_FIXMAP_BITMAP_PAGES);
                PHYS_WINDOW_STATE.store(cap, Ordering::Release);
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
        // SAFETY: 呼叫方保證該實體頁屬於受控 RAM 且非同頁重疊可變借用
        let slice = unsafe { core::slice::from_raw_parts_mut(ptr, frame_size) };
        Ok(f(slice))
    }

    #[cfg(target_pointer_width = "32")]
    pub fn with_frame_mut<R, F>(paddr: PhysAddr, page_shift: u8, f: F) -> Result<R, HalError>
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let slot_cap = PHYS_WINDOW_STATE.load(Ordering::Acquire);
        if slot_cap == 0 || !FIXMAP_HW_MMU_ACTIVE.load(Ordering::Acquire) {
            return Err(HalError::HardwareFault);
        }
        let kind = match FIXMAP_PTE_KIND.load(Ordering::Acquire) {
            1 => Fixmap32PteKind::Riscv32Sv32,
            2 => Fixmap32PteKind::X86_32,
            _ => return Err(HalError::UnsupportedFeature),
        };
        let guard = acquire_fixmap_run(paddr, page_shift, kind, slot_cap, true)?;
        let virt_addr = KERNEL_FIXMAP_32_BASE + guard.base_slot * 4096;
        let frame_size = guard.num_pages * 4096;
        let ptr = core::ptr::with_exposed_provenance_mut::<u8>(virt_addr);
        // SAFETY: FIXMAP_32_L0_PT[base_slot..base_slot+num_pages] 已映射並刷新 TLB，離開作用域由 FixmapRunGuard 自動卸載
        let slice = unsafe { core::slice::from_raw_parts_mut(ptr, frame_size) };
        Ok(f(slice))
    }

    /// 供跨平台宿主單元測試直接驗證 ScopedFixmap PTE 寫入、嵌套槽位分配、34-bit 實體位址編碼與 RAII 自動清零
    #[cfg(not(target_os = "none"))]
    pub fn host_test_scoped_fixmap_run<R, F>(
        kind: Fixmap32PteKind,
        slot_cap: usize,
        paddr: PhysAddr,
        page_shift: u8,
        f: F,
    ) -> Result<(usize, u32, R), HalError>
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let guard = acquire_fixmap_run(paddr, page_shift, kind, slot_cap, false)?;
        let slot = guard.base_slot;
        let live_pte = read_fixmap_pte_raw(slot);
        let mut scratch = [0u8; 16 * 4096];
        let byte_len = guard.num_pages * 4096;
        {
            let pool = MOCK_FIXMAP_BACKING.lock();
            for i in 0..guard.num_pages {
                scratch[i * 4096..(i + 1) * 4096].copy_from_slice(&pool[slot + i]);
            }
        }
        let ret = f(&mut scratch[..byte_len]);
        {
            let mut pool = MOCK_FIXMAP_BACKING.lock();
            for i in 0..guard.num_pages {
                pool[slot + i].copy_from_slice(&scratch[i * 4096..(i + 1) * 4096]);
            }
        }
        Ok((slot, live_pte, ret))
    }

    pub fn zeroize_frame_volatile<H: super::ArchHal>(
        paddr: PhysAddr,
        page_shift: u8,
    ) -> Result<(), HalError> {
        H::with_phys_frame_mut(paddr, page_shift, |buf| {
            for byte in buf.iter_mut() {
                // SAFETY: write_volatile 防止編譯器刪除機密清零
                unsafe {
                    core::ptr::write_volatile(byte, 0);
                }
            }
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn verify_step17a2_scoped_fixmap_32bit_sv32_34bit_pa_nested_and_raii_unmap() {
            assert_eq!(fixmap_l0_table_vaddr() & 0xFFF, 0, "FIXMAP_32_L0_PT must be 4KB-aligned");

            // 34-bit Sv32 高位實體位址 (> 4 GiB: 10 GiB + 0x3000) + 嵌套雙槽位同時映射與資料拷貝
            let high_sv32_pa: PhysAddr = 0x0002_8000_3000;
            let dst_sv32_pa: PhysAddr = 0x0001_4000_8000;

            let (outer_slot, outer_pte, copied_ok) = host_test_scoped_fixmap_run(
                Fixmap32PteKind::Riscv32Sv32,
                2,
                high_sv32_pa,
                12,
                |src_buf| {
                    src_buf[..8].copy_from_slice(b"SV32PAE!");
                    let (inner_slot, inner_pte, exhausted_third) = host_test_scoped_fixmap_run(
                        Fixmap32PteKind::Riscv32Sv32,
                        2,
                        dst_sv32_pa,
                        12,
                        |dst_buf| {
                            dst_buf[..8].copy_from_slice(&src_buf[..8]);
                            // 容量設為 2 槽位時，第 3 層嵌套必須安全拒絕而不死鎖
                            let third = host_test_scoped_fixmap_run(
                                Fixmap32PteKind::Riscv32Sv32,
                                2,
                                0x0020_0000,
                                12,
                                |_| (),
                            );
                            third.is_err() && &dst_buf[..8] == b"SV32PAE!"
                        },
                    )
                    .expect("nested slot 1 fixmap must succeed");
                    assert_eq!(inner_slot, 1);
                    assert_eq!(((inner_pte >> 10) as u64) << 12, dst_sv32_pa);
                    assert_eq!(read_fixmap_pte_raw(inner_slot), 0, "RAII must zero inner slot PTE on drop");
                    exhausted_third
                },
            )
            .expect("outer slot 0 fixmap must succeed");

            assert_eq!(outer_slot, 0);
            assert_eq!(((outer_pte >> 10) as u64) << 12, high_sv32_pa);
            assert!(copied_ok);
            assert_eq!(read_fixmap_pte_raw(0), 0, "RAII must zero outer slot PTE on drop");

            // 驗證 16KB (4 連續頁) 多粒度映射與 X86_32 >4GB 實體位址防呆
            let (_s16, pte16, len16) = host_test_scoped_fixmap_run(
                Fixmap32PteKind::X86_32,
                8,
                0x3F00_0000,
                14,
                |buf16k| buf16k.len(),
            )
            .expect("16KB contiguous fixmap run");
            assert_eq!(len16, 16384);
            assert_eq!((pte16 & 0xFFFF_F000) as u64, 0x3F00_0000);
            assert!(encode_fixmap_32_pte(Fixmap32PteKind::X86_32, high_sv32_pa).is_err());
        }
    }
}

// ============================================================================
// 1. x86_64 架構實作（純 .text W^X 安全 IDT Stubs + GDT 32-bit/LDT 槽位 + TSS IST1）
// ============================================================================
#[cfg(target_arch = "x86_64")]
static X86_LAPIC_VADDR: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
#[cfg(target_arch = "x86_64")]
static X86_USE_X2APIC: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

#[cfg(target_arch = "x86_64")]
pub struct X86_64Hal;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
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

    #[inline]
    unsafe fn rdmsr(msr: u32) -> u64 {
        let lo: u32;
        let hi: u32;
        unsafe {
            core::arch::asm!(
                "rdmsr",
                in("ecx") msr,
                out("eax") lo,
                out("edx") hi,
                options(nomem, nostack, preserves_flags)
            );
        }
        ((hi as u64) << 32) | (lo as u64)
    }

    #[inline]
    unsafe fn wrmsr(msr: u32, val: u64) {
        let lo = val as u32;
        let hi = (val >> 32) as u32;
        unsafe {
            core::arch::asm!(
                "wrmsr",
                in("ecx") msr,
                in("eax") lo,
                in("edx") hi,
                options(nomem, nostack, preserves_flags)
            );
        }
    }

    static_x86_timer_quantum_helpers!();

    #[inline]
    fn lapic_eoi() {
        if X86_USE_X2APIC.load(core::sync::atomic::Ordering::Acquire) {
            unsafe { Self::wrmsr(0x80B, 0); }
        } else {
            let base = X86_LAPIC_VADDR.load(core::sync::atomic::Ordering::Acquire);
            if base != 0 {
                unsafe {
                    core::ptr::with_exposed_provenance_mut::<u32>(base + 0x0B0).write_volatile(0);
                }
            }
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod x86_64_traps {
    use super::{dispatch_core_trap, ArchHal, TrapEvent};
    use abi::{FaultAccessKind, TrapReason};
    use core::cell::UnsafeCell;

    // 0:Null, 1:KCode64, 2:KData64, 3:UData32/64, 4:UCode32, 5:UCode64, 6..7:TSS(16B), 8..9:LDT(16B預留)
    const GDT_ENTRIES: usize = 10;
    #[cfg(not(target_os = "none"))]
    const IDT_ENTRIES: usize = 8192;
    #[cfg(target_os = "none")]
    const IDT_ENTRIES: usize = 256;
    const IST1_STACK_SIZE: usize = 16 * 1024;

    #[repr(C)]
    struct Tss64 {
        reserved0: u32,        // 0x00
        rsp: [[u32; 2]; 3],    // 0x04..0x1C (RSP0 @ 0x04, RSP1 @ 0x0C, RSP2 @ 0x14)
        reserved1: [u32; 2],   // 0x1C..0x24
        ist: [[u32; 2]; 7],    // 0x24..0x5C (IST1 @ 0x24 .. IST7 @ 0x54)
        reserved2: [u32; 2],   // 0x5C..0x64
        reserved3: u16,        // 0x64..0x66
        iopb_offset: u16,      // 0x66..0x68 (total = 104 bytes)
    }

    const _: () = assert!(core::mem::size_of::<Tss64>() == 104);

    impl Tss64 {
        const fn empty() -> Self {
            Self {
                reserved0: 0,
                rsp: [[0; 2]; 3],
                reserved1: [0; 2],
                ist: [[0; 2]; 7],
                reserved2: [0; 2],
                reserved3: 0,
                iopb_offset: core::mem::size_of::<Tss64>() as u16,
            }
        }

        #[inline]
        fn set_rsp0(&mut self, val: u64) {
            self.rsp[0] = [val as u32, (val >> 32) as u32];
        }

        #[inline]
        fn set_ist1(&mut self, val: u64) {
            self.ist[0] = [val as u32, (val >> 32) as u32];
        }
    }

    #[derive(Copy, Clone)]
    #[repr(C, align(16))]
    struct IdtEntry {
        offset_low: u16,
        selector: u16,
        ist: u8,
        type_attr: u8,
        offset_mid: u16,
        offset_high: u32,
        reserved: u32,
    }

    impl IdtEntry {
        const fn empty() -> Self {
            Self {
                offset_low: 0,
                selector: 0,
                ist: 0,
                type_attr: 0,
                offset_mid: 0,
                offset_high: 0,
                reserved: 0,
            }
        }

        fn set_handler(&mut self, handler_addr: u64, selector: u16, ist: u8) {
            self.offset_low = handler_addr as u16;
            self.selector = selector;
            self.ist = ist;
            self.type_attr = 0x8E; // Present, DPL=0, 64-bit Interrupt Gate
            self.offset_mid = (handler_addr >> 16) as u16;
            self.offset_high = (handler_addr >> 32) as u32;
            self.reserved = 0;
        }

        fn set_user_handler(&mut self, handler_addr: u64, selector: u16, ist: u8) {
            self.set_handler(handler_addr, selector, ist);
            self.type_attr = 0xEE; // Present, DPL=3, 64-bit Interrupt Gate (User Syscall)
        }
    }

    #[repr(C, packed)]
    struct DescriptorPtr {
        limit: u16,
        base: u64,
    }

    #[repr(C)]
    pub struct X86TrapFrame {
        pub r15: u64,
        pub r14: u64,
        pub r13: u64,
        pub r12: u64,
        pub r11: u64,
        pub r10: u64,
        pub r9: u64,
        pub r8: u64,
        pub rbp: u64,
        pub rdi: u64,
        pub rsi: u64,
        pub rdx: u64,
        pub rcx: u64,
        pub rbx: u64,
        pub rax: u64,
        pub vector: u64,
        pub error_code: u64,
        pub rip: u64,
        pub cs: u64,
        pub rflags: u64,
        pub rsp: u64,
        pub ss: u64,
    }

    struct TrapTables {
        gdt: [u64; GDT_ENTRIES],
        tss: Tss64,
        ist1_stack: [u8; IST1_STACK_SIZE],
        idt: [IdtEntry; IDT_ENTRIES],
    }

    struct SyncTables(UnsafeCell<TrapTables>);
    // SAFETY: 單核啟動初始化
    unsafe impl Sync for SyncTables {}

    static TABLES: SyncTables = SyncTables(UnsafeCell::new(TrapTables {
        gdt: [0; GDT_ENTRIES],
        tss: Tss64::empty(),
        ist1_stack: [0; IST1_STACK_SIZE],
        idt: [IdtEntry::empty(); IDT_ENTRIES],
    }));

    fn read_cr2() -> u64 {
        let val: u64;
        // SAFETY: 讀取精確未對齊 4KB 之單 Byte 斷頁位址
        unsafe {
            core::arch::asm!("mov {}, cr2", out(reg) val, options(nomem, nostack, preserves_flags));
        }
        val
    }

    fn write_hex_u64(v: u64) {
        let hex = b"0123456789abcdef";
        super::X86_64Hal::debug_write_str("0x");
        for i in (0..16).rev() {
            let b = [hex[((v >> (i * 4)) & 0xF) as usize]];
            if let Ok(s) = core::str::from_utf8(&b) {
                super::X86_64Hal::debug_write_str(s);
            }
        }
    }

    #[unsafe(no_mangle)]
    extern "C" fn rust_x86_trap_dispatch(frame: &mut X86TrapFrame) {
        let vec = frame.vector;
        let err = frame.error_code;

        let from_user_irq = (frame.cs & 3) == 3;
        if vec == 32 {
            super::dispatch_timer_irq();
            super::X86_64Hal::lapic_eoi();
            if from_user_irq
                && super::USER_PREEMPT_ACTIVE.load(core::sync::atomic::Ordering::Acquire)
            {
                super::X86_64Hal::disarm_user_quantum();
                save_x86_user_ctx(frame);
                user_abort_or_exit(super::UserRunOutcome::Preempted);
            }
            return;
        }
        if vec >= 33 && vec != 0x80 {
            // Spurious 或其他已屏蔽外部中斷直接安全返回
            return;
        }

        let from_user = (frame.cs & 3) == 3;
        if from_user && vec == 0x80 {
            let args = [
                frame.rdi, frame.rsi, frame.rdx,
                frame.r10, frame.r8,  frame.r9,
            ];
            match super::dispatch_user_syscall(frame.rax, args) {
                super::UserSyscallAction::Resume(ret) => {
                    frame.rax = ret as u64;
                    return;
                }
                super::UserSyscallAction::Yielded(ret) => {
                    frame.rax = ret as u64;
                    save_x86_user_ctx(frame);
                    user_abort_or_exit(super::UserRunOutcome::Yielded);
                }
                super::UserSyscallAction::Exit(code) => {
                    frame.rax = 0;
                    save_x86_user_ctx(frame);
                    user_abort_or_exit(super::UserRunOutcome::Exited(code));
                }
            }
        }

        let (reason, access, fault_vaddr, insn_len) = match vec {
            0 => (TrapReason::DivideByZero, FaultAccessKind::Unknown, 0, 0),
            // x86_64 int3 (#BP) 為硬體 Trap，CPU 壓棧嘅 RIP 已經指向 int3 之後嘅指令，故 insn_len = 0
            3 => (TrapReason::Breakpoint, FaultAccessKind::Execute, frame.rip, 0),
            6 => (TrapReason::IllegalInstruction, FaultAccessKind::Execute, frame.rip, 0),
            13 => (TrapReason::GeneralProtection, FaultAccessKind::Unknown, 0, 0),
            14 => {
                let acc = if (err & (1 << 4)) != 0 {
                    FaultAccessKind::Execute
                } else if (err & (1 << 1)) != 0 {
                    FaultAccessKind::Write
                } else {
                    FaultAccessKind::Read
                };
                (TrapReason::PageFault, acc, read_cr2(), 0)
            }
            17 => (TrapReason::MisalignedAccess, FaultAccessKind::Unknown, read_cr2(), 0),
            0x80 => (TrapReason::GuestSyscall, FaultAccessKind::Unknown, frame.rip, 0),
            _ => (TrapReason::OtherFault, FaultAccessKind::Unknown, 0, 0),
        };

        let mut event = TrapEvent {
            reason,
            access,
            arch_code: vec,
            instruction_ptr: frame.rip,
            fault_vaddr,
            instruction_len: insn_len,
        };

        if dispatch_core_trap(&mut event) {
            frame.rip = event.instruction_ptr;
            return;
        }

        if from_user {
            save_x86_user_ctx(frame);
            user_abort_or_exit(super::UserRunOutcome::Faulted {
                reason: event.reason,
                access: event.access,
                fault_vaddr: event.fault_vaddr,
                ip: frame.rip,
            });
        }

        super::X86_64Hal::debug_write_str("\n[TRAP/x86_64] Unhandled exception vec=");
        write_hex_u64(vec);
        super::X86_64Hal::debug_write_str(" err=");
        write_hex_u64(err);
        super::X86_64Hal::debug_write_str(" rip=");
        write_hex_u64(frame.rip);
        super::X86_64Hal::debug_write_str(" vaddr=");
        write_hex_u64(event.fault_vaddr);
        super::X86_64Hal::debug_write_str("\n");
        loop {
            super::X86_64Hal::wait_for_interrupt();
        }
    }

    // 全部放喺 .text（嚴格遵守 W^X，無任何執行期自修改代碼）
    core::arch::global_asm!(
        ".section .text",
        ".macro IDT_STUB_NOERR vec",
        ".balign 16",
        ".global x86_idt_stub_\\vec",
        "x86_idt_stub_\\vec:",
        "    push 0",
        "    push \\vec",
        "    jmp x86_common_trap_entry",
        ".endm",
        ".macro IDT_STUB_ERR vec",
        ".balign 16",
        ".global x86_idt_stub_\\vec",
        "x86_idt_stub_\\vec:",
        "    push \\vec",
        "    jmp x86_common_trap_entry",
        ".endm",
        "IDT_STUB_NOERR 0",  "IDT_STUB_NOERR 1",  "IDT_STUB_NOERR 2",  "IDT_STUB_NOERR 3",
        "IDT_STUB_NOERR 4",  "IDT_STUB_NOERR 5",  "IDT_STUB_NOERR 6",  "IDT_STUB_NOERR 7",
        "IDT_STUB_ERR   8",  "IDT_STUB_NOERR 9",  "IDT_STUB_ERR   10", "IDT_STUB_ERR   11",
        "IDT_STUB_ERR   12", "IDT_STUB_ERR   13", "IDT_STUB_ERR   14", "IDT_STUB_NOERR 15",
        "IDT_STUB_NOERR 16", "IDT_STUB_ERR   17", "IDT_STUB_NOERR 18", "IDT_STUB_NOERR 19",
        "IDT_STUB_NOERR 20", "IDT_STUB_ERR   21", "IDT_STUB_NOERR 22", "IDT_STUB_NOERR 23",
        "IDT_STUB_NOERR 24", "IDT_STUB_NOERR 25", "IDT_STUB_NOERR 26", "IDT_STUB_NOERR 27",
        "IDT_STUB_NOERR 28", "IDT_STUB_NOERR 29", "IDT_STUB_ERR   30", "IDT_STUB_NOERR 31",
        ".balign 16",
        ".global x86_idt_stub_irq",
        "x86_idt_stub_irq:",
        "    push 0",
        "    push 255",
        "    jmp x86_common_trap_entry",
        ".balign 16",
        ".global x86_idt_stub_syscall",
        "x86_idt_stub_syscall:",
        "    push 0",
        "    push 128",
        "    jmp x86_common_trap_entry",
        ".balign 16",
        ".global x86_idt_stub_timer",
        "x86_idt_stub_timer:",
        "    push 0",
        "    push 32",
        "    jmp x86_common_trap_entry",
        ".balign 16",
        "x86_common_trap_entry:",
        "    push rax",
        "    push rbx",
        "    push rcx",
        "    push rdx",
        "    push rsi",
        "    push rdi",
        "    push rbp",
        "    push r8",
        "    push r9",
        "    push r10",
        "    push r11",
        "    push r12",
        "    push r13",
        "    push r14",
        "    push r15",
        "    mov rdi, rsp",
        "    call rust_x86_trap_dispatch",
        "    pop r15",
        "    pop r14",
        "    pop r13",
        "    pop r12",
        "    pop r11",
        "    pop r10",
        "    pop r9",
        "    pop r8",
        "    pop rbp",
        "    pop rdi",
        "    pop rsi",
        "    pop rdx",
        "    pop rcx",
        "    pop rbx",
        "    pop rax",
        "    add rsp, 16",
        "    iretq"
    );

    unsafe extern "C" {
        fn x86_idt_stub_0();  fn x86_idt_stub_1();  fn x86_idt_stub_2();  fn x86_idt_stub_3();
        fn x86_idt_stub_4();  fn x86_idt_stub_5();  fn x86_idt_stub_6();  fn x86_idt_stub_7();
        fn x86_idt_stub_8();  fn x86_idt_stub_9();  fn x86_idt_stub_10(); fn x86_idt_stub_11();
        fn x86_idt_stub_12(); fn x86_idt_stub_13(); fn x86_idt_stub_14(); fn x86_idt_stub_15();
        fn x86_idt_stub_16(); fn x86_idt_stub_17(); fn x86_idt_stub_18(); fn x86_idt_stub_19();
        fn x86_idt_stub_20(); fn x86_idt_stub_21(); fn x86_idt_stub_22(); fn x86_idt_stub_23();
        fn x86_idt_stub_24(); fn x86_idt_stub_25(); fn x86_idt_stub_26(); fn x86_idt_stub_27();
        fn x86_idt_stub_28(); fn x86_idt_stub_29(); fn x86_idt_stub_30(); fn x86_idt_stub_31();
        fn x86_idt_stub_irq();
        fn x86_idt_stub_syscall();
        fn x86_idt_stub_timer();
    }

    pub fn init_gdt_tss_idt() {
        let exc_stubs: [unsafe extern "C" fn(); 32] = [
            x86_idt_stub_0,  x86_idt_stub_1,  x86_idt_stub_2,  x86_idt_stub_3,
            x86_idt_stub_4,  x86_idt_stub_5,  x86_idt_stub_6,  x86_idt_stub_7,
            x86_idt_stub_8,  x86_idt_stub_9,  x86_idt_stub_10, x86_idt_stub_11,
            x86_idt_stub_12, x86_idt_stub_13, x86_idt_stub_14, x86_idt_stub_15,
            x86_idt_stub_16, x86_idt_stub_17, x86_idt_stub_18, x86_idt_stub_19,
            x86_idt_stub_20, x86_idt_stub_21, x86_idt_stub_22, x86_idt_stub_23,
            x86_idt_stub_24, x86_idt_stub_25, x86_idt_stub_26, x86_idt_stub_27,
            x86_idt_stub_28, x86_idt_stub_29, x86_idt_stub_30, x86_idt_stub_31,
        ];

        // SAFETY: 單核早期初始化 GDT、TSS IST1 與 IDT
        unsafe {
            let t = &mut *TABLES.0.get();
            t.tss.set_ist1(t.ist1_stack.as_ptr() as u64 + IST1_STACK_SIZE as u64);

            t.gdt[1] = 0x00AF_9A00_0000_FFFF; // 0x08: Kernel Code 64-bit
            t.gdt[2] = 0x00CF_9200_0000_FFFF; // 0x10: Kernel Data 64-bit
            t.gdt[3] = 0x00CF_F200_0000_FFFF; // 0x18: User Data 32/64-bit
            t.gdt[4] = 0x00CF_FA00_0000_FFFF; // 0x20: User Code 32-bit Compat
            t.gdt[5] = 0x00AF_FA00_0000_FFFF; // 0x28: User Code 64-bit

            let tss_addr = core::ptr::addr_of!(t.tss) as u64;
            let tss_limit = (core::mem::size_of::<Tss64>() - 1) as u64;
            t.gdt[6] = (tss_limit & 0xFFFF)
                | ((tss_addr & 0xFF_FFFF) << 16)
                | (0x89u64 << 40)
                | (((tss_limit >> 16) & 0xF) << 48)
                | (((tss_addr >> 24) & 0xFF) << 56);
            t.gdt[7] = tss_addr >> 32;
            t.gdt[8] = 0; // 0x40: LDT 16-byte 預留槽位低 8 bytes
            t.gdt[9] = 0; // LDT 16-byte 預留槽位高 8 bytes

            let gdtr = DescriptorPtr {
                limit: (core::mem::size_of::<[u64; GDT_ENTRIES]>() - 1) as u16,
                base: t.gdt.as_ptr() as u64,
            };

            // 注意：push/retfq 會使用堆疊，不可標註 options(nostack)
            core::arch::asm!(
                "lgdt [{gdtr}]",
                "push 0x08",
                "lea rax, [rip + 2f]",
                "push rax",
                "retfq",
                "2:",
                "mov ax, 0x10",
                "mov ds, ax",
                "mov es, ax",
                "mov ss, ax",
                "mov ax, 0x30",
                "ltr ax",
                gdtr = in(reg) &gdtr,
                out("rax") _,
            );

            for i in 0..32 {
                let ist = if i == 8 || i == 2 { 1 } else { 0 };
                t.idt[i].set_handler(exc_stubs[i] as usize as u64, 0x08, ist);
            }
            let irq_addr = x86_idt_stub_irq as *const () as usize as u64;
            for i in 32..IDT_ENTRIES {
                t.idt[i].set_handler(irq_addr, 0x08, 0);
            }
            t.idt[32].set_handler(x86_idt_stub_timer as *const () as usize as u64, 0x08, 0);
            t.idt[0x80].set_user_handler(x86_idt_stub_syscall as *const () as usize as u64, 0x08, 0);

            let idtr = DescriptorPtr {
                limit: (core::mem::size_of::<[IdtEntry; IDT_ENTRIES]>() - 1) as u16,
                base: t.idt.as_ptr() as u64,
            };
            core::arch::asm!("lidt [{idtr}]", idtr = in(reg) &idtr, options(nostack));
        }
    }

    const USER_TRAP_STACK_SIZE: usize = 8192;
    #[repr(C, align(16))]
    struct AlignedTrapStack([u8; USER_TRAP_STACK_SIZE]);
    static mut X86_USER_TRAP_STACK: AlignedTrapStack = AlignedTrapStack([0; USER_TRAP_STACK_SIZE]);
    static X86_SAVED_KERNEL_RSP: core::sync::atomic::AtomicU64 =
        core::sync::atomic::AtomicU64::new(0);
    static X86_SAVED_KERNEL_CR3: core::sync::atomic::AtomicU64 =
        core::sync::atomic::AtomicU64::new(0);
    static X86_USER_OUTCOME: super::sync::SpinLock<super::UserRunOutcome> =
        super::sync::SpinLock::new(super::UserRunOutcome::Exited(0));
    static X86_ACTIVE_USER_CTX: super::sync::SpinLock<super::UserContext> =
        super::sync::SpinLock::new(super::UserContext::empty());

    fn save_x86_user_ctx(frame: &X86TrapFrame) {
        let mut ctx = X86_ACTIVE_USER_CTX.lock();
        ctx.pc = frame.rip;
        ctx.sp = frame.rsp;
        let compat_bit = if (frame.cs & 0xFFFC) == 0x20 {
            crate::traits::USER_CTX_FLAG_COMPAT32
        } else {
            0
        };
        ctx.flags = (frame.rflags & 0x003F_FFFF) | compat_bit;
        ctx.gpr[0] = frame.rax;
        ctx.gpr[1] = frame.rbx;
        ctx.gpr[2] = frame.rcx;
        ctx.gpr[3] = frame.rdx;
        ctx.gpr[4] = frame.rsi;
        ctx.gpr[5] = frame.rdi;
        ctx.gpr[6] = frame.rbp;
        ctx.gpr[7] = frame.r8;
        ctx.gpr[8] = frame.r9;
        ctx.gpr[9] = frame.r10;
        ctx.gpr[10] = frame.r11;
        ctx.gpr[11] = frame.r12;
        ctx.gpr[12] = frame.r13;
        ctx.gpr[13] = frame.r14;
        ctx.gpr[14] = frame.r15;
    }

    core::arch::global_asm!(
        ".section .text",
        ".balign 16",
        ".global x86_enter_user_ctx",
        "x86_enter_user_ctx:",
        "    push rbp",
        "    push rbx",
        "    push r12",
        "    push r13",
        "    push r14",
        "    push r15",
        "    mov qword ptr [rsi], rsp",
        "    mov rsp, rdx",
        "    mov cr3, rcx",
        "    push 0x1b",
        "    push qword ptr [rdi + 8]",
        "    mov rax, qword ptr [rdi + 16]",
        "    and rax, 0xcd5",
        "    or rax, 0x002",
        "    or rax, r8",
        "    push rax",
        "    push r9",
        "    push qword ptr [rdi]",
        "    mov ax, 0x1b",
        "    mov ds, ax",
        "    mov es, ax",
        "    mov rax, qword ptr [rdi + 24]",
        "    mov rbx, qword ptr [rdi + 32]",
        "    mov rcx, qword ptr [rdi + 40]",
        "    mov rdx, qword ptr [rdi + 48]",
        "    mov rsi, qword ptr [rdi + 56]",
        "    mov rbp, qword ptr [rdi + 72]",
        "    mov r8,  qword ptr [rdi + 80]",
        "    mov r9,  qword ptr [rdi + 88]",
        "    mov r10, qword ptr [rdi + 96]",
        "    mov r11, qword ptr [rdi + 104]",
        "    mov r12, qword ptr [rdi + 112]",
        "    mov r13, qword ptr [rdi + 120]",
        "    mov r14, qword ptr [rdi + 128]",
        "    mov r15, qword ptr [rdi + 136]",
        "    mov rdi, qword ptr [rdi + 64]",
        "    iretq",
        ".balign 16",
        ".global x86_exit_user",
        "x86_exit_user:",
        "    cli",
        "    mov cr3, rsi",
        "    mov ax, 0x10",
        "    mov ds, ax",
        "    mov es, ax",
        "    mov ss, ax",
        "    mov rsp, rdi",
        "    pop r15",
        "    pop r14",
        "    pop r13",
        "    pop r12",
        "    pop rbx",
        "    pop rbp",
        "    ret"
    );

    unsafe extern "C" {
        fn x86_enter_user_ctx(
            ctx_ptr: *const super::UserContext,
            saved_rsp_slot: *mut u64,
            trap_stack_top: u64,
            user_cr3: u64,
            extra_rflags: u64,
            user_cs: u64,
        );
        fn x86_exit_user(saved_rsp: u64, kernel_cr3: u64) -> !;
    }

    fn user_abort_or_exit(outcome: super::UserRunOutcome) -> ! {
        *X86_USER_OUTCOME.lock() = outcome;
        let saved_rsp = X86_SAVED_KERNEL_RSP.load(core::sync::atomic::Ordering::Acquire);
        let k_cr3 = X86_SAVED_KERNEL_CR3.load(core::sync::atomic::Ordering::Acquire);
        unsafe {
            (*TABLES.0.get()).tss.set_rsp0(0);
            x86_exit_user(saved_rsp, k_cr3)
        }
    }

    pub fn run_user_ctx(
        ctx: &mut super::UserContext,
        user_pt_root: super::PhysAddr,
    ) -> super::UserRunOutcome {
        let k_cr3 = super::X86_64Hal::current_kernel_pt_root();
        X86_SAVED_KERNEL_CR3.store(k_cr3, core::sync::atomic::Ordering::Release);
        let entry_snapshot = *ctx;
        *X86_ACTIVE_USER_CTX.lock() = entry_snapshot;
        let preempt_on =
            super::USER_PREEMPT_ACTIVE.load(core::sync::atomic::Ordering::Acquire);
        let extra_rflags: u64 = if preempt_on { 0x200 } else { 0 };
        unsafe {
            let trap_top =
                core::ptr::addr_of!(X86_USER_TRAP_STACK.0) as u64 + USER_TRAP_STACK_SIZE as u64;
            (*TABLES.0.get()).tss.set_rsp0(trap_top);
            if preempt_on {
                super::X86_64Hal::arm_user_quantum();
            }
            // 確保 IA32_EFER.SCE (bit 0) 關閉，使 Ring-3 `syscall (0F 05)` 穩定經 #UD 進入微核心 Linux 人格翻譯層
            {
                let efer_lo: u32;
                let efer_hi: u32;
                core::arch::asm!(
                    "rdmsr",
                    in("ecx") 0xC000_0080u32,
                    out("eax") efer_lo,
                    out("edx") efer_hi,
                    options(nomem, nostack, preserves_flags)
                );
                if (efer_lo & 1) != 0 {
                    let cleared = efer_lo & !1u32;
                    core::arch::asm!(
                        "wrmsr",
                        in("ecx") 0xC000_0080u32,
                        in("eax") cleared,
                        in("edx") efer_hi,
                        options(nomem, nostack, preserves_flags)
                    );
                }
            }
            let user_cs: u64 = if entry_snapshot.is_compat32() { 0x23 } else { 0x2b };
            x86_enter_user_ctx(
                &raw const entry_snapshot,
                X86_SAVED_KERNEL_RSP.as_ptr(),
                trap_top,
                user_pt_root,
                extra_rflags,
                user_cs,
            );
            if preempt_on {
                super::X86_64Hal::disarm_user_quantum();
            }
        }
        *ctx = *X86_ACTIVE_USER_CTX.lock();
        let res = *X86_USER_OUTCOME.lock();
        res
    }
}

#[cfg(target_arch = "x86_64")]
impl ArchHal for X86_64Hal {
    fn arch_name() -> &'static str { "x86_64" }

    fn early_init() {
        #[cfg(target_os = "none")]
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
        #[cfg(target_os = "none")]
        for &b in s.as_bytes() {
            unsafe {
                while (Self::inb(0x3F8 + 5) & 0x20) == 0 {}
                Self::outb(0x3F8, b);
            }
        }
        fb_console::write_str(s);
    }

    fn init_fb_console(fb: Option<FramebufferInfo>, hhdm_offset: usize) {
        fb_console::init(fb, hhdm_offset);
    }

    fn init_trap_handling() {
        #[cfg(target_os = "none")]
        x86_64_traps::init_gdt_tss_idt();
    }

    fn trigger_test_breakpoint() {
        #[cfg(target_os = "none")]
        unsafe {
            core::arch::asm!("int3", options(nostack, preserves_flags));
        }
    }

    fn advance_ip_past_trap(event: &mut TrapEvent) {
        // x86_64 int3 (#BP) 硬體已推進 RIP，instruction_len 為 0 時不重複推進
        event.instruction_ptr = event
            .instruction_ptr
            .saturating_add(event.instruction_len as u64);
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
        Self::sync_icache_all();
    }

    fn sync_icache_all() {
        #[cfg(target_os = "none")]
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

    fn current_kernel_pt_root() -> PhysAddr {
        #[cfg(target_os = "none")]
        {
            let cr3: u64;
            unsafe {
                core::arch::asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags));
            }
            cr3 & 0x000F_FFFF_FFFF_F000
        }
        #[cfg(not(target_os = "none"))]
        { 0 }
    }

    fn mmu_mode() -> ArchMmuMode {
        #[cfg(target_os = "none")]
        {
            let cr4: u64;
            let efer_lo: u32;
            unsafe {
                core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
                core::arch::asm!(
                    "rdmsr",
                    in("ecx") 0xC000_0080u32,
                    out("eax") efer_lo,
                    out("edx") _,
                    options(nomem, nostack, preserves_flags)
                );
            }
            let levels = if (cr4 & (1 << 12)) != 0 { 5 } else { 4 };
            let nx_enabled = (efer_lo & (1 << 11)) != 0;
            ArchMmuMode::X86_64 { levels, nx_enabled }
        }
        #[cfg(not(target_os = "none"))]
        { ArchMmuMode::X86_64 { levels: 4, nx_enabled: true } }
    }

    fn tlb_flush_page(vaddr: u64) {
        #[cfg(target_os = "none")]
        unsafe {
            core::arch::asm!("invlpg [{}]", in(reg) vaddr, options(nostack, preserves_flags));
        }
        let _ = vaddr;
    }

    fn probe_alias_u64(vaddr_write: u64, vaddr_read: u64, pattern: u64) -> u64 {
        #[cfg(target_os = "none")]
        unsafe {
            let w = core::ptr::with_exposed_provenance_mut::<u64>(vaddr_write as usize);
            let r = core::ptr::with_exposed_provenance::<u64>(vaddr_read as usize);
            w.write_volatile(pattern);
            core::arch::asm!("mfence", options(nostack, preserves_flags));
            r.read_volatile()
        }
        #[cfg(not(target_os = "none"))]
        {
            let _ = (vaddr_write, vaddr_read);
            pattern
        }
    }

    fn timer_mmio_spec() -> TimerMmioSpec {
        #[cfg(target_os = "none")]
        {
            let msr = unsafe { Self::rdmsr(0x1B) };
            if (msr & (1 << 10)) != 0 {
                TimerMmioSpec { phys_addrs: [0; 4], count: 0 }
            } else {
                let base = msr & 0x000F_FFFF_FFFF_F000;
                TimerMmioSpec {
                    phys_addrs: [base, 0, 0, 0],
                    count: 1,
                }
            }
        }
        #[cfg(not(target_os = "none"))]
        { TimerMmioSpec { phys_addrs: [0; 4], count: 0 } }
    }

    fn timer_backend_name() -> &'static str {
        if X86_USE_X2APIC.load(core::sync::atomic::Ordering::Acquire) {
            "x2APIC-Timer"
        } else {
            "xAPIC-Timer"
        }
    }

    fn register_timer_hook(hook: fn()) {
        register_global_timer_hook(hook);
    }

    fn timer_init(mmio_vaddrs: &[u64], hz: u32) -> Result<(), HalError> {
        #[cfg(target_os = "none")]
        unsafe {
            // 徹底屏蔽舊式 8259 PIC，由 Local APIC 獨立掌管計時器中斷
            Self::outb(0x21, 0xFF);
            Self::outb(0xA1, 0xFF);

            let mut msr = Self::rdmsr(0x1B);
            if (msr & (1 << 11)) == 0 {
                msr |= 1 << 11;
                Self::wrmsr(0x1B, msr);
            }

            // QEMU LAPIC 基準時脈約 1GHz，除頻 16 => 62.5MHz
            let initial_count = (62_500_000u32 / hz.max(1)).max(10_000);
            X86_TIMER_INIT_COUNT.store(initial_count, core::sync::atomic::Ordering::Release);
            let lvt_periodic: u32 = (1 << 17) | 32;

            if (msr & (1 << 10)) != 0 {
                X86_USE_X2APIC.store(true, core::sync::atomic::Ordering::Release);
                Self::wrmsr(0x80F, 0x1FF); // SVR: Enable + Spurious 0xFF
                Self::wrmsr(0x808, 0);     // TPR: Accept all
                Self::wrmsr(0x83E, 0x3);   // Divide by 16
                Self::wrmsr(0x832, lvt_periodic as u64);
                Self::wrmsr(0x838, initial_count as u64);
            } else {
                let vaddr = *mmio_vaddrs.first().ok_or(HalError::InvalidAlignment)? as usize;
                if vaddr == 0 {
                    return Err(HalError::InvalidAlignment);
                }
                X86_USE_X2APIC.store(false, core::sync::atomic::Ordering::Release);
                X86_LAPIC_VADDR.store(vaddr, core::sync::atomic::Ordering::Release);

                let wr = |off: usize, val: u32| {
                    core::ptr::with_exposed_provenance_mut::<u32>(vaddr + off).write_volatile(val);
                };
                wr(0x0F0, 0x1FF); // SVR
                wr(0x080, 0);     // TPR
                wr(0x3E0, 0x3);   // Divide by 16
                wr(0x320, lvt_periodic);
                wr(0x380, initial_count);
            }
            Ok(())
        }
        #[cfg(not(target_os = "none"))]
        {
            let _ = (mmio_vaddrs, hz);
            Ok(())
        }
    }

    fn timer_stop() {
        #[cfg(target_os = "none")]
        unsafe {
            core::arch::asm!("cli", options(nomem, nostack));
            let masked: u32 = (1 << 16) | 32;
            if X86_USE_X2APIC.load(core::sync::atomic::Ordering::Acquire) {
                Self::wrmsr(0x832, masked as u64);
                Self::wrmsr(0x838, 0);
            } else {
                let base = X86_LAPIC_VADDR.load(core::sync::atomic::Ordering::Acquire);
                if base != 0 {
                    core::ptr::with_exposed_provenance_mut::<u32>(base + 0x320).write_volatile(masked);
                    core::ptr::with_exposed_provenance_mut::<u32>(base + 0x380).write_volatile(0);
                }
            }
        }
    }

    fn enable_irq() {
        #[cfg(target_os = "none")]
        unsafe { core::arch::asm!("sti", options(nomem, nostack)); }
    }

    fn disable_irq() {
        #[cfg(target_os = "none")]
        unsafe { core::arch::asm!("cli", options(nomem, nostack)); }
    }

    fn set_user_preempt_enabled(enabled: bool) {
        USER_PREEMPT_ACTIVE.store(enabled, core::sync::atomic::Ordering::Release);
        #[cfg(target_os = "none")]
        Self::disarm_user_quantum();
    }

    fn user_code_arch_id() -> u8 { 1 }
    fn clone_kernel_upper_half_needed() -> bool { true }
    fn sync_user_code_frame(_paddr: PhysAddr) {
        Self::sync_icache_all();
    }
    fn register_syscall_hook(hook: fn(u64, [u64; 6]) -> UserSyscallAction) {
        register_global_syscall_hook(hook);
    }
    fn run_user_context(
        ctx: &mut UserContext,
        user_pt_root: PhysAddr,
    ) -> Result<UserRunOutcome, HalError> {
        #[cfg(target_os = "none")]
        {
            Ok(x86_64_traps::run_user_ctx(ctx, user_pt_root))
        }
        #[cfg(not(target_os = "none"))]
        {
            let _ = (ctx, user_pt_root);
            Err(HalError::UnsupportedFeature)
        }
    }

    fn wait_for_interrupt() {
        #[cfg(target_os = "none")]
        unsafe { core::arch::asm!("hlt", options(nomem, nostack, preserves_flags)); }
    }
}

// ============================================================================
// 2. AArch64 架構實作（修正 TrapFrame 堆疊對齊 + AT S1E1W 無異常 PL011 探測）
// ============================================================================
#[cfg(target_arch = "aarch64")]
#[allow(dead_code)]
static AARCH64_PL011_VADDR: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
#[cfg(target_arch = "aarch64")]
#[allow(dead_code)]
static AARCH64_GICC_VADDR: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
#[cfg(target_arch = "aarch64")]
#[allow(dead_code)]
static AARCH64_GICD_VADDR: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
#[cfg(target_arch = "aarch64")]
#[allow(dead_code)]
static AARCH64_GICR_SGI_VADDR: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
#[cfg(target_arch = "aarch64")]
static AARCH64_GIC_VERSION: core::sync::atomic::AtomicU8 =
    core::sync::atomic::AtomicU8::new(0);
#[cfg(target_arch = "aarch64")]
#[allow(dead_code)]
static AARCH64_TIMER_INTERVAL: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
#[cfg(target_arch = "aarch64")]
static AARCH64_TIMER_ACTIVE: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
#[cfg(target_arch = "aarch64")]
static AARCH64_LAST_IRQ_ID: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(0xFFFF);

#[cfg(target_arch = "aarch64")]
pub struct Aarch64Hal;

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
impl Aarch64Hal {
    /// 利用 ARMv8 硬體位址轉譯指令無異常檢查 vaddr 係咪喺頁表入面可寫
    #[inline]
    fn is_mapped_el1_write(vaddr: usize) -> bool {
        let par: u64;
        // SAFETY: AT S1E1W 只查詢 MMU 並寫入 PAR_EL1，唔會觸發 Data Abort
        unsafe {
            core::arch::asm!(
                "at s1e1w, {va}",
                "isb",
                "mrs {par}, par_el1",
                va = in(reg) vaddr,
                par = out(reg) par,
                options(nomem, nostack)
            );
        }
        (par & 1) == 0
    }

    fn try_write_pl011(s: &str) {
        let uart_base = AARCH64_PL011_VADDR.load(core::sync::atomic::Ordering::Acquire);
        if uart_base == 0 {
            return;
        }
        let dr_ptr = core::ptr::with_exposed_provenance_mut::<u32>(uart_base);
        let fr_ptr = core::ptr::with_exposed_provenance::<u32>(uart_base + 0x18);
        const UART_FR_TXFF: u32 = 1 << 5;
        for &b in s.as_bytes() {
            // SAFETY: 該虛擬頁已由 VMM 映射為 Device-nGnRnE 並經 AT S1E1W 驗證可寫
            unsafe {
                let mut guard = 0usize;
                while (fr_ptr.read_volatile() & UART_FR_TXFF) != 0 && guard < 2_000 {
                    guard += 1;
                }
                dr_ptr.write_volatile(b as u32);
                core::arch::asm!("dsb sy", options(nostack, preserves_flags));
            }
        }
    }

    #[inline]
    #[allow(dead_code)]
    pub(crate) fn arm_user_quantum() {
        #[cfg(target_os = "none")]
        unsafe {
            let interval = AARCH64_TIMER_INTERVAL
                .load(core::sync::atomic::Ordering::Acquire)
                .max(50_000);
            let now: u64;
            core::arch::asm!("mrs {}, cntvct_el0", out(reg) now, options(nomem, nostack));
            let next = now.wrapping_add(interval);
            core::arch::asm!(
                "msr cntv_cval_el0, {next}",
                "msr cntv_ctl_el0, {ctl}",
                "isb",
                next = in(reg) next,
                ctl = in(reg) 1u64,
                options(nostack)
            );
        }
    }

    #[inline]
    #[allow(dead_code)]
    pub(crate) fn disarm_user_quantum() {
        #[cfg(target_os = "none")]
        unsafe {
            core::arch::asm!(
                "msr cntv_ctl_el0, {ctl}",
                "isb",
                ctl = in(reg) 2u64,
                options(nostack)
            );
        }
    }

    pub(crate) fn handle_gic_irq() -> u32 {
        let ver = AARCH64_GIC_VERSION.load(core::sync::atomic::Ordering::Acquire);
        if ver == 2 {
            let gicc = AARCH64_GICC_VADDR.load(core::sync::atomic::Ordering::Acquire);
            if gicc == 0 {
                return 0xFFFF;
            }
            let iar = unsafe {
                core::ptr::with_exposed_provenance::<u32>(gicc + 0x00C).read_volatile()
            };
            let intid = iar & 0x3FF;
            AARCH64_LAST_IRQ_ID.store(intid, core::sync::atomic::Ordering::Release);
            if intid == 27 {
                if AARCH64_TIMER_ACTIVE.load(core::sync::atomic::Ordering::Acquire) {
                    let interval = AARCH64_TIMER_INTERVAL.load(core::sync::atomic::Ordering::Acquire);
                    unsafe {
                        let now: u64;
                        core::arch::asm!("mrs {}, cntvct_el0", out(reg) now, options(nomem, nostack));
                        let next = now.wrapping_add(interval);
                        core::arch::asm!(
                            "msr cntv_cval_el0, {next}",
                            "isb",
                            next = in(reg) next,
                            options(nostack)
                        );
                    }
                } else {
                    unsafe {
                        core::arch::asm!(
                            "msr cntv_ctl_el0, {ctl}",
                            "isb",
                            ctl = in(reg) 2u64,
                            options(nostack)
                        );
                    }
                }
                dispatch_timer_irq();
            }
            if intid < 1020 {
                unsafe {
                    core::ptr::with_exposed_provenance_mut::<u32>(gicc + 0x010).write_volatile(iar);
                    core::arch::asm!("dsb sy", options(nostack));
                }
            }
            intid
        } else if ver == 3 {
            let iar: u64;
            unsafe {
                core::arch::asm!(
                    "mrs {iar}, S3_0_C12_C12_0",
                    "dsb sy",
                    iar = out(reg) iar,
                    options(nostack)
                );
            }
            let intid = (iar & 0x00FF_FFFF) as u32;
            AARCH64_LAST_IRQ_ID.store(intid, core::sync::atomic::Ordering::Release);
            if intid == 27 {
                if AARCH64_TIMER_ACTIVE.load(core::sync::atomic::Ordering::Acquire) {
                    let interval = AARCH64_TIMER_INTERVAL.load(core::sync::atomic::Ordering::Acquire);
                    unsafe {
                        let now: u64;
                        core::arch::asm!("mrs {}, cntvct_el0", out(reg) now, options(nomem, nostack));
                        let next = now.wrapping_add(interval);
                        core::arch::asm!(
                            "msr cntv_cval_el0, {next}",
                            "isb",
                            next = in(reg) next,
                            options(nostack)
                        );
                    }
                } else {
                    unsafe {
                        core::arch::asm!(
                            "msr cntv_ctl_el0, {ctl}",
                            "isb",
                            ctl = in(reg) 2u64,
                            options(nostack)
                        );
                    }
                }
                dispatch_timer_irq();
            }
            if intid < 1020 {
                unsafe {
                    core::arch::asm!(
                        "msr S3_0_C12_C12_1, {iar}",
                        "isb",
                        iar = in(reg) iar,
                        options(nostack)
                    );
                }
            }
            intid
        } else {
            0xFFFF
        }
    }
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
mod aarch64_traps {
    use super::{dispatch_core_trap, ArchHal, TrapEvent};
    use abi::{FaultAccessKind, TrapReason};

    // 精確對應 aarch64_trap_entry 由 sp+0 向上嘅壓棧版面
    #[repr(C)]
    pub struct Aarch64TrapFrame {
        pub esr_el1: u64,  // sp + 0
        pub far_el1: u64,  // sp + 8
        pub spsr_el1: u64, // sp + 16
        pub _pad: u64,     // sp + 24
        pub lr: u64,       // sp + 32
        pub elr_el1: u64,  // sp + 40
        pub x: [u64; 30],  // sp + 48 .. sp + 288
    }

    fn read_esr_el1() -> u64 {
        let v: u64;
        unsafe { core::arch::asm!("mrs {}, esr_el1", out(reg) v, options(nomem, nostack)); }
        v
    }

    fn read_far_el1() -> u64 {
        let v: u64;
        unsafe { core::arch::asm!("mrs {}, far_el1", out(reg) v, options(nomem, nostack)); }
        v
    }

    fn write_hex_u64(v: u64) {
        let hex = b"0123456789abcdef";
        super::Aarch64Hal::try_write_pl011("0x");
        for i in (0..16).rev() {
            let b = [hex[((v >> (i * 4)) & 0xF) as usize]];
            if let Ok(s) = core::str::from_utf8(&b) {
                super::Aarch64Hal::try_write_pl011(s);
            }
        }
    }

    #[unsafe(no_mangle)]
    extern "C" fn rust_aarch64_trap_dispatch(frame: &mut Aarch64TrapFrame) {
        let esr = read_esr_el1();
        let far = read_far_el1();
        frame.esr_el1 = esr;
        frame.far_el1 = far;

        let ec = (esr >> 26) & 0x3F;
        let (reason, access, fault_vaddr) = match ec {
            0x3C => (TrapReason::Breakpoint, FaultAccessKind::Execute, frame.elr_el1),
            0x20 | 0x21 => (TrapReason::PageFault, FaultAccessKind::Execute, far),
            0x24 | 0x25 => {
                let acc = if (esr & (1 << 6)) != 0 {
                    FaultAccessKind::Write
                } else {
                    FaultAccessKind::Read
                };
                (TrapReason::PageFault, acc, far)
            }
            0x26 => (TrapReason::MisalignedAccess, FaultAccessKind::Unknown, far),
            0x15 | 0x11 => (TrapReason::GuestSyscall, FaultAccessKind::Unknown, 0),
            _ => (TrapReason::OtherFault, FaultAccessKind::Unknown, far),
        };

        let insn_len = if matches!(reason, TrapReason::GuestSyscall) { 0 } else { 4 };
        let mut event = TrapEvent {
            reason,
            access,
            arch_code: esr,
            instruction_ptr: frame.elr_el1,
            fault_vaddr,
            instruction_len: insn_len,
        };

        let from_user = (frame.spsr_el1 & 0xF) == 0;
        if from_user && matches!(reason, TrapReason::GuestSyscall) {
            let args = [
                frame.x[0], frame.x[1], frame.x[2],
                frame.x[3], frame.x[4], frame.x[5],
            ];
            match super::dispatch_user_syscall(frame.x[8], args) {
                super::UserSyscallAction::Resume(ret) => {
                    frame.x[0] = ret as u64;
                    return;
                }
                super::UserSyscallAction::Yielded(ret) => {
                    frame.x[0] = ret as u64;
                    save_arm64_user_ctx(frame);
                    user_abort_or_exit(super::UserRunOutcome::Yielded);
                }
                super::UserSyscallAction::Exit(code) => {
                    frame.x[0] = 0;
                    save_arm64_user_ctx(frame);
                    user_abort_or_exit(super::UserRunOutcome::Exited(code));
                }
            }
        }

        if dispatch_core_trap(&mut event) {
            frame.elr_el1 = event.instruction_ptr;
            return;
        }

        if from_user {
            save_arm64_user_ctx(frame);
            user_abort_or_exit(super::UserRunOutcome::Faulted {
                reason: event.reason,
                access: event.access,
                fault_vaddr: event.fault_vaddr,
                ip: frame.elr_el1,
            });
        }

        super::Aarch64Hal::try_write_pl011("\n[TRAP/aarch64] esr=");
        write_hex_u64(esr);
        super::Aarch64Hal::try_write_pl011(" elr=");
        write_hex_u64(frame.elr_el1);
        super::Aarch64Hal::try_write_pl011(" far=");
        write_hex_u64(far);
        super::Aarch64Hal::try_write_pl011("\n");

        loop {
            super::Aarch64Hal::wait_for_interrupt();
        }
    }

    core::arch::global_asm!(
        ".section .text",
        ".balign 2048",
        ".global aarch64_vbar_el1",
        "aarch64_vbar_el1:",
        // 1. Current EL with SP0 (Sync / IRQ / FIQ / SError)
        ".balign 128", "b aarch64_trap_entry",
        ".balign 128", "b aarch64_irq_entry",
        ".balign 128", "b aarch64_irq_entry",
        ".balign 128", "b aarch64_trap_entry",
        // 2. Current EL with SPx (Sync / IRQ / FIQ / SError)
        ".balign 128", "b aarch64_trap_entry",
        ".balign 128", "b aarch64_irq_entry",
        ".balign 128", "b aarch64_irq_entry",
        ".balign 128", "b aarch64_trap_entry",
        // 3. Lower EL using AArch64 (Sync / IRQ / FIQ / SError)
        ".balign 128", "b aarch64_trap_entry",
        ".balign 128", "b aarch64_irq_entry",
        ".balign 128", "b aarch64_irq_entry",
        ".balign 128", "b aarch64_trap_entry",
        // 4. Lower EL using AArch32 (Sync / IRQ / FIQ / SError)
        ".balign 128", "b aarch64_trap_entry",
        ".balign 128", "b aarch64_irq_entry",
        ".balign 128", "b aarch64_irq_entry",
        ".balign 128", "b aarch64_trap_entry",
        "aarch64_trap_entry:",
        "    stp x28, x29, [sp, #-16]!",
        "    stp x26, x27, [sp, #-16]!",
        "    stp x24, x25, [sp, #-16]!",
        "    stp x22, x23, [sp, #-16]!",
        "    stp x20, x21, [sp, #-16]!",
        "    stp x18, x19, [sp, #-16]!",
        "    stp x16, x17, [sp, #-16]!",
        "    stp x14, x15, [sp, #-16]!",
        "    stp x12, x13, [sp, #-16]!",
        "    stp x10, x11, [sp, #-16]!",
        "    stp x8,  x9,  [sp, #-16]!",
        "    stp x6,  x7,  [sp, #-16]!",
        "    stp x4,  x5,  [sp, #-16]!",
        "    stp x2,  x3,  [sp, #-16]!",
        "    stp x0,  x1,  [sp, #-16]!",
        "    mrs x9, elr_el1",
        "    mrs x10, spsr_el1",
        "    stp x30, x9,  [sp, #-16]!",
        "    stp x10, xzr, [sp, #-16]!",
        "    sub sp, sp, #16",
        "    mov x0, sp",
        "    bl rust_aarch64_trap_dispatch",
        "    add sp, sp, #16",
        "    ldp x10, x11, [sp], #16",
        "    ldp x30, x9,  [sp], #16",
        "    msr elr_el1, x9",
        "    msr spsr_el1, x10",
        "    ldp x0,  x1,  [sp], #16",
        "    ldp x2,  x3,  [sp], #16",
        "    ldp x4,  x5,  [sp], #16",
        "    ldp x6,  x7,  [sp], #16",
        "    ldp x8,  x9,  [sp], #16",
        "    ldp x10, x11, [sp], #16",
        "    ldp x12, x13, [sp], #16",
        "    ldp x14, x15, [sp], #16",
        "    ldp x16, x17, [sp], #16",
        "    ldp x18, x19, [sp], #16",
        "    ldp x20, x21, [sp], #16",
        "    ldp x22, x23, [sp], #16",
        "    ldp x24, x25, [sp], #16",
        "    ldp x26, x27, [sp], #16",
        "    ldp x28, x29, [sp], #16",
        "    eret",
        "aarch64_irq_entry:",
        "    stp x28, x29, [sp, #-16]!",
        "    stp x26, x27, [sp, #-16]!",
        "    stp x24, x25, [sp, #-16]!",
        "    stp x22, x23, [sp, #-16]!",
        "    stp x20, x21, [sp, #-16]!",
        "    stp x18, x19, [sp, #-16]!",
        "    stp x16, x17, [sp, #-16]!",
        "    stp x14, x15, [sp, #-16]!",
        "    stp x12, x13, [sp, #-16]!",
        "    stp x10, x11, [sp, #-16]!",
        "    stp x8,  x9,  [sp, #-16]!",
        "    stp x6,  x7,  [sp, #-16]!",
        "    stp x4,  x5,  [sp, #-16]!",
        "    stp x2,  x3,  [sp, #-16]!",
        "    stp x0,  x1,  [sp, #-16]!",
        "    mrs x9, elr_el1",
        "    mrs x10, spsr_el1",
        "    stp x30, x9,  [sp, #-16]!",
        "    stp x10, xzr, [sp, #-16]!",
        "    sub sp, sp, #16",
        "    mov x0, sp",
        "    bl rust_aarch64_irq_dispatch",
        "    add sp, sp, #16",
        "    ldp x10, x11, [sp], #16",
        "    ldp x30, x9,  [sp], #16",
        "    msr elr_el1, x9",
        "    msr spsr_el1, x10",
        "    ldp x0,  x1,  [sp], #16",
        "    ldp x2,  x3,  [sp], #16",
        "    ldp x4,  x5,  [sp], #16",
        "    ldp x6,  x7,  [sp], #16",
        "    ldp x8,  x9,  [sp], #16",
        "    ldp x10, x11, [sp], #16",
        "    ldp x12, x13, [sp], #16",
        "    ldp x14, x15, [sp], #16",
        "    ldp x16, x17, [sp], #16",
        "    ldp x18, x19, [sp], #16",
        "    ldp x20, x21, [sp], #16",
        "    ldp x22, x23, [sp], #16",
        "    ldp x24, x25, [sp], #16",
        "    ldp x26, x27, [sp], #16",
        "    ldp x28, x29, [sp], #16",
        "    eret"
    );

    #[unsafe(no_mangle)]
    extern "C" fn rust_aarch64_irq_dispatch(frame: &mut Aarch64TrapFrame) {
        let intid = super::Aarch64Hal::handle_gic_irq();
        let from_user = (frame.spsr_el1 & 0xF) == 0;
        if from_user
            && intid == 27
            && super::USER_PREEMPT_ACTIVE.load(core::sync::atomic::Ordering::Acquire)
        {
            super::Aarch64Hal::disarm_user_quantum();
            save_arm64_user_ctx(frame);
            user_abort_or_exit(super::UserRunOutcome::Preempted);
        }
    }

    unsafe extern "C" {
        static aarch64_vbar_el1: u8;
    }

    pub fn init_vbar_el1() {
        let vbar = core::ptr::addr_of!(aarch64_vbar_el1) as u64;
        unsafe {
            core::arch::asm!(
                "msr daifset, #0x7",
                "mrs {tmp}, spsel",
                "cbnz {tmp}, 2f",
                "mov {tmp}, sp",
                "msr spsel, #1",
                "mov sp, {tmp}",
                "2:",
                "msr vbar_el1, {vbar}",
                "isb",
                vbar = in(reg) vbar,
                tmp = out(reg) _,
                options(nostack)
            );
        }
    }

    static ARM64_SAVED_KERNEL_SP: core::sync::atomic::AtomicU64 =
        core::sync::atomic::AtomicU64::new(0);
    static ARM64_SAVED_TTBR0: core::sync::atomic::AtomicU64 =
        core::sync::atomic::AtomicU64::new(0);
    static ARM64_SAVED_TCR: core::sync::atomic::AtomicU64 =
        core::sync::atomic::AtomicU64::new(0);
    static ARM64_SAVED_DAIF: core::sync::atomic::AtomicU64 =
        core::sync::atomic::AtomicU64::new(0);
    static ARM64_USER_OUTCOME: super::sync::SpinLock<super::UserRunOutcome> =
        super::sync::SpinLock::new(super::UserRunOutcome::Exited(0));
    static ARM64_ACTIVE_USER_CTX: super::sync::SpinLock<super::UserContext> =
        super::sync::SpinLock::new(super::UserContext::empty());

    fn save_arm64_user_ctx(frame: &Aarch64TrapFrame) {
        let user_sp: u64;
        unsafe {
            core::arch::asm!("mrs {}, sp_el0", out(reg) user_sp, options(nomem, nostack));
        }
        let mut ctx = ARM64_ACTIVE_USER_CTX.lock();
        ctx.pc = frame.elr_el1;
        ctx.sp = user_sp;
        ctx.flags = frame.spsr_el1;
        ctx.gpr[..30].copy_from_slice(&frame.x[..30]);
        ctx.gpr[30] = frame.lr;
    }

    core::arch::global_asm!(
        ".section .text",
        ".balign 16",
        ".global aarch64_enter_user_ctx",
        "aarch64_enter_user_ctx:",
        "    stp x29, x30, [sp, #-16]!",
        "    stp x27, x28, [sp, #-16]!",
        "    stp x25, x26, [sp, #-16]!",
        "    stp x23, x24, [sp, #-16]!",
        "    stp x21, x22, [sp, #-16]!",
        "    stp x19, x20, [sp, #-16]!",
        "    mov x9, sp",
        "    str x9, [x1]",
        "    ldr x9, [x0]",
        "    msr elr_el1, x9",
        "    ldr x9, [x0, #8]",
        "    msr sp_el0, x9",
        "    ldr x9, [x0, #16]",
        "    and x9, x9, #0xf0000000",
        "    orr x9, x9, x2",
        "    msr spsr_el1, x9",
        "    ldp x2,  x3,  [x0, #40]",
        "    ldp x4,  x5,  [x0, #56]",
        "    ldp x6,  x7,  [x0, #72]",
        "    ldp x8,  x9,  [x0, #88]",
        "    ldp x10, x11, [x0, #104]",
        "    ldp x12, x13, [x0, #120]",
        "    ldp x14, x15, [x0, #136]",
        "    ldp x16, x17, [x0, #152]",
        "    ldp x18, x19, [x0, #168]",
        "    ldp x20, x21, [x0, #184]",
        "    ldp x22, x23, [x0, #200]",
        "    ldp x24, x25, [x0, #216]",
        "    ldp x26, x27, [x0, #232]",
        "    ldp x28, x29, [x0, #248]",
        "    ldr x30,      [x0, #264]",
        "    ldr x1,       [x0, #32]",
        "    ldr x0,       [x0, #24]",
        "    isb",
        "    eret",
        ".balign 16",
        ".global aarch64_exit_user",
        "aarch64_exit_user:",
        "    mov sp, x0",
        "    ldp x19, x20, [sp], #16",
        "    ldp x21, x22, [sp], #16",
        "    ldp x23, x24, [sp], #16",
        "    ldp x25, x26, [sp], #16",
        "    ldp x27, x28, [sp], #16",
        "    ldp x29, x30, [sp], #16",
        "    ret"
    );

    unsafe extern "C" {
        fn aarch64_enter_user_ctx(ctx_ptr: *const super::UserContext, saved_sp_slot: *mut u64, spsr_daif_mask: u64);
        fn aarch64_exit_user(saved_sp: u64) -> !;
    }

    fn user_abort_or_exit(outcome: super::UserRunOutcome) -> ! {
        *ARM64_USER_OUTCOME.lock() = outcome;
        let saved_sp = ARM64_SAVED_KERNEL_SP.load(core::sync::atomic::Ordering::Acquire);
        let old_ttbr0 = ARM64_SAVED_TTBR0.load(core::sync::atomic::Ordering::Acquire);
        let old_tcr = ARM64_SAVED_TCR.load(core::sync::atomic::Ordering::Acquire);
        let old_daif = ARM64_SAVED_DAIF.load(core::sync::atomic::Ordering::Acquire);
        unsafe {
            core::arch::asm!(
                "msr ttbr0_el1, {ttbr0}",
                "msr tcr_el1, {tcr}",
                "dsb ish",
                "tlbi vmalle1is",
                "dsb ish",
                "isb",
                "msr daif, {daif}",
                ttbr0 = in(reg) old_ttbr0,
                tcr = in(reg) old_tcr,
                daif = in(reg) old_daif,
                options(nostack)
            );
            aarch64_exit_user(saved_sp)
        }
    }

    pub fn run_user_ctx(
        ctx: &mut super::UserContext,
        user_pt_root: super::PhysAddr,
    ) -> super::UserRunOutcome {
        let entry_snapshot = *ctx;
        *ARM64_ACTIVE_USER_CTX.lock() = entry_snapshot;
        unsafe {
            let old_ttbr0: u64;
            let old_tcr: u64;
            let old_daif: u64;
            core::arch::asm!("mrs {}, ttbr0_el1", out(reg) old_ttbr0, options(nomem, nostack));
            core::arch::asm!("mrs {}, tcr_el1", out(reg) old_tcr, options(nomem, nostack));
            core::arch::asm!("mrs {}, daif", out(reg) old_daif, options(nomem, nostack));

            ARM64_SAVED_TTBR0.store(old_ttbr0, core::sync::atomic::Ordering::Release);
            ARM64_SAVED_TCR.store(old_tcr, core::sync::atomic::Ordering::Release);
            ARM64_SAVED_DAIF.store(old_daif, core::sync::atomic::Ordering::Release);

            let t1sz = (old_tcr >> 16) & 0x3F;
            let new_tcr = (old_tcr & !0xFFFFu64) | t1sz | 0x3500;

            core::arch::asm!(
                "msr tcr_el1, {tcr}",
                "isb",
                "msr ttbr0_el1, {ttbr0}",
                "dsb ish",
                "tlbi vmalle1is",
                "ic ialluis",
                "dsb ish",
                "isb",
                tcr = in(reg) new_tcr,
                ttbr0 = in(reg) user_pt_root,
                options(nostack)
            );

            let preempt_on =
                super::USER_PREEMPT_ACTIVE.load(core::sync::atomic::Ordering::Acquire);
            let spsr_daif_mask: u64 = if preempt_on { 0x340 } else { 0x3c0 };
            if preempt_on {
                super::Aarch64Hal::arm_user_quantum();
            }
            aarch64_enter_user_ctx(
                &raw const entry_snapshot,
                ARM64_SAVED_KERNEL_SP.as_ptr(),
                spsr_daif_mask,
            );
            if preempt_on {
                super::Aarch64Hal::disarm_user_quantum();
            }
        }
        *ctx = *ARM64_ACTIVE_USER_CTX.lock();
        let res = *ARM64_USER_OUTCOME.lock();
        res
    }
}

#[cfg(target_arch = "aarch64")]
impl ArchHal for Aarch64Hal {
    fn arch_name() -> &'static str { "aarch64" }
    fn early_init() {}

    fn debug_write_str(s: &str) {
        fb_console::write_str(s);
        #[cfg(target_os = "none")]
        Self::try_write_pl011(s);
    }

    fn init_fb_console(fb: Option<FramebufferInfo>, hhdm_offset: usize) {
        fb_console::init(fb, hhdm_offset);
    }

    fn init_trap_handling() {
        #[cfg(target_os = "none")]
        aarch64_traps::init_vbar_el1();
    }

    fn trigger_test_breakpoint() {
        #[cfg(target_os = "none")]
        unsafe {
            core::arch::asm!("brk #0", options(nostack, preserves_flags));
        }
    }

    fn advance_ip_past_trap(event: &mut TrapEvent) {
        event.instruction_ptr = event
            .instruction_ptr
            .saturating_add(event.instruction_len as u64);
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
        Self::sync_icache_all();
    }

    fn sync_icache_all() {
        #[cfg(target_os = "none")]
        unsafe {
            core::arch::asm!("dsb ish", "ic ialluis", "dsb ish", "isb", options(nostack));
        }
    }

    fn apply_thread_arch_config(cfg: &ThreadArchConfig) -> Result<bool, HalError> {
        #[cfg(target_os = "none")]
        unsafe {
            core::arch::asm!(
                "msr tpidr_el0, {guest}",
                guest = in(reg) cfg.guest_app_tls.addr(),
                options(nomem, nostack)
            );
        }
        let _ = cfg;
        Ok(false)
    }

    fn scrub_crypto_registers() {}

    fn tee_invoke(req: &TeeInvocation) -> Result<u64, HalError> {
        match req.provider {
            TeeProviderId::ArmTrustZoneSmc | TeeProviderId::CustomCryptoChip0 => Ok(0),
            _ => Err(HalError::UnsupportedFeature),
        }
    }

    fn current_kernel_pt_root() -> PhysAddr {
        #[cfg(target_os = "none")]
        {
            let ttbr1: u64;
            unsafe {
                core::arch::asm!("mrs {}, ttbr1_el1", out(reg) ttbr1, options(nomem, nostack));
            }
            ttbr1 & 0x0000_FFFF_FFFF_F000
        }
        #[cfg(not(target_os = "none"))]
        { 0 }
    }

    fn mmu_mode() -> ArchMmuMode {
        #[cfg(target_os = "none")]
        {
            let tcr: u64;
            let mut mair: u64;
            unsafe {
                core::arch::asm!("mrs {}, tcr_el1", out(reg) tcr, options(nomem, nostack));
                core::arch::asm!("mrs {}, mair_el1", out(reg) mair, options(nomem, nostack));
            }
            let t1sz = ((tcr >> 16) & 0x3F) as u8;
            let va_bits = 64u8.saturating_sub(t1sz);
            let levels = if va_bits > 39 { 4 } else { 3 };

            let mut normal_idx: Option<u8> = None;
            let mut device_idx: Option<u8> = None;
            for i in 0u8..8u8 {
                let attr = ((mair >> (i * 8)) & 0xFF) as u8;
                if normal_idx.is_none() && (attr == 0xFF || (attr & 0xF0) == 0xF0) {
                    normal_idx = Some(i);
                }
                if device_idx.is_none() && attr == 0x00 {
                    device_idx = Some(i);
                }
            }

            let normal_attr_idx = normal_idx.unwrap_or(0);
            let device_attr_idx = match device_idx {
                Some(idx) => idx,
                None => {
                    // 若 MAIR_EL1 未預載 0x00 (Device-nGnRnE)，於非 Normal 槽位寫入 0x00 並同步
                    let chosen = if normal_attr_idx == 7 { 6 } else { 7 };
                    let mask = !(0xFFu64 << (chosen * 8));
                    mair &= mask;
                    unsafe {
                        core::arch::asm!(
                            "msr mair_el1, {m}",
                            "isb",
                            m = in(reg) mair,
                            options(nostack)
                        );
                    }
                    chosen
                }
            };

            ArchMmuMode::Aarch64 {
                levels,
                normal_attr_idx,
                device_attr_idx,
            }
        }
        #[cfg(not(target_os = "none"))]
        {
            ArchMmuMode::Aarch64 {
                levels: 4,
                normal_attr_idx: 0,
                device_attr_idx: 1,
            }
        }
    }

    fn tlb_flush_page(vaddr: u64) {
        #[cfg(target_os = "none")]
        unsafe {
            let va_arg = (vaddr >> 12) & 0x0000_0FFF_FFFF_FFFF;
            core::arch::asm!(
                "dsb ishst",
                "tlbi vaae1is, {va}",
                "dsb ish",
                "isb",
                va = in(reg) va_arg,
                options(nostack)
            );
        }
        let _ = vaddr;
    }

    fn register_pl011_vaddr(vaddr: u64) {
        #[cfg(target_os = "none")]
        {
            if vaddr != 0 && Self::is_mapped_el1_write(vaddr as usize) {
                AARCH64_PL011_VADDR.store(vaddr as usize, core::sync::atomic::Ordering::Release);
            }
        }
        let _ = vaddr;
    }

    fn probe_alias_u64(vaddr_write: u64, vaddr_read: u64, pattern: u64) -> u64 {
        #[cfg(target_os = "none")]
        unsafe {
            let w = core::ptr::with_exposed_provenance_mut::<u64>(vaddr_write as usize);
            let r = core::ptr::with_exposed_provenance::<u64>(vaddr_read as usize);
            w.write_volatile(pattern);
            core::arch::asm!("dsb ish", options(nostack, preserves_flags));
            r.read_volatile()
        }
        #[cfg(not(target_os = "none"))]
        {
            let _ = (vaddr_write, vaddr_read);
            pattern
        }
    }

    fn timer_mmio_spec() -> TimerMmioSpec {
        // QEMU virt: GICD (0x0800_0000), GICC (0x0801_0000), GICR_RD (0x080A_0000), GICR_SGI (0x080B_0000)
        TimerMmioSpec {
            phys_addrs: [0x0800_0000, 0x0801_0000, 0x080A_0000, 0x080B_0000],
            count: 4,
        }
    }

    fn timer_backend_name() -> &'static str {
        match AARCH64_GIC_VERSION.load(core::sync::atomic::Ordering::Acquire) {
            2 => "GICv2+CNTV",
            3 => "GICv3+CNTV",
            _ => "ARM-CNTV",
        }
    }

    fn register_timer_hook(hook: fn()) {
        register_global_timer_hook(hook);
    }

    fn timer_init(mmio_vaddrs: &[u64], hz: u32) -> Result<(), HalError> {
        #[cfg(target_os = "none")]
        unsafe {
            if mmio_vaddrs.len() < 4 || mmio_vaddrs[0] == 0 || mmio_vaddrs[1] == 0 {
                return Err(HalError::InvalidAlignment);
            }
            let gicd = mmio_vaddrs[0] as usize;
            let gicc = mmio_vaddrs[1] as usize;
            let gicr_rd = mmio_vaddrs[2] as usize;
            let gicr_sgi = mmio_vaddrs[3] as usize;

            AARCH64_GICD_VADDR.store(gicd, core::sync::atomic::Ordering::Release);
            AARCH64_GICR_SGI_VADDR.store(gicr_sgi, core::sync::atomic::Ordering::Release);

            // 先屏蔽物理與虛擬計時器，避免初始化 GIC 期間搶先觸發
            core::arch::asm!(
                "msr cntp_ctl_el0, {ctl}",
                "msr cntv_ctl_el0, {ctl}",
                "isb",
                ctl = in(reg) 2u64,
                options(nostack)
            );
            AARCH64_LAST_IRQ_ID.store(0xFFFF, core::sync::atomic::Ordering::Release);

            // GICv2 (4KB GICD) 於 +0xFE8 必回報 ArchRev=1/2；GICv3 (64KB GICD，含 HVF hv_gic) 於 +0xFE8 為 0
            let pidr2_v2 = core::ptr::with_exposed_provenance::<u32>(gicd + 0xFE8).read_volatile();
            let gicv2_rev = (pidr2_v2 >> 4) & 0xF;

            if gicv2_rev == 1 || gicv2_rev == 2 {
                AARCH64_GICC_VADDR.store(gicc, core::sync::atomic::Ordering::Release);
                AARCH64_GIC_VERSION.store(2, core::sync::atomic::Ordering::Release);

                core::ptr::with_exposed_provenance_mut::<u32>(gicd + 0x000).write_volatile(0x0);
                core::ptr::with_exposed_provenance_mut::<u32>(gicd + 0x180).write_volatile(0xFFFF_FFFF);
                core::ptr::with_exposed_provenance_mut::<u32>(gicd + 0x280).write_volatile(0xFFFF_FFFF);
                core::ptr::with_exposed_provenance_mut::<u32>(gicd + 0x380).write_volatile(0xFFFF_FFFF);
                core::ptr::with_exposed_provenance_mut::<u32>(gicd + 0x080).write_volatile(0x0000_0000);
                core::ptr::with_exposed_provenance_mut::<u32>(gicd + 0x418).write_volatile(0x8080_8080);
                core::ptr::with_exposed_provenance_mut::<u32>(gicd + 0x100).write_volatile(1 << 27);
                core::ptr::with_exposed_provenance_mut::<u32>(gicd + 0x000).write_volatile(0x3);

                core::ptr::with_exposed_provenance_mut::<u32>(gicc + 0x004).write_volatile(0xFF);
                core::ptr::with_exposed_provenance_mut::<u32>(gicc + 0x008).write_volatile(0x0);
                core::ptr::with_exposed_provenance_mut::<u32>(gicc + 0x000).write_volatile(0x3);
                core::arch::asm!("dsb sy", "isb", options(nostack));

                for _ in 0..16 {
                    let stale = core::ptr::with_exposed_provenance::<u32>(gicc + 0x00C).read_volatile();
                    if (stale & 0x3FF) >= 1020 {
                        break;
                    }
                    core::ptr::with_exposed_provenance_mut::<u32>(gicc + 0x010).write_volatile(stale);
                }
            } else {
                AARCH64_GIC_VERSION.store(3, core::sync::atomic::Ordering::Release);

                // 1. 啟用 GICD Affinity Routing (ARE) 與 Group 0/1
                let gicd_ctlr = core::ptr::with_exposed_provenance_mut::<u32>(gicd + 0x000);
                gicd_ctlr.write_volatile(gicd_ctlr.read_volatile() | (1 << 4));
                for _ in 0..100_000 {
                    if (gicd_ctlr.read_volatile() & (1 << 31)) == 0 {
                        break;
                    }
                }
                gicd_ctlr.write_volatile(gicd_ctlr.read_volatile() | 0x13);
                for _ in 0..100_000 {
                    if (gicd_ctlr.read_volatile() & (1 << 31)) == 0 {
                        break;
                    }
                }

                // 2. 喚醒 CPU 0 Redistributor (GICR_WAKER)
                let waker_ptr = core::ptr::with_exposed_provenance_mut::<u32>(gicr_rd + 0x014);
                let waker = waker_ptr.read_volatile();
                if (waker & (1 << 1)) != 0 {
                    waker_ptr.write_volatile(waker & !(1 << 1));
                    for _ in 0..100_000 {
                        if (waker_ptr.read_volatile() & (1 << 2)) == 0 {
                            break;
                        }
                    }
                }

                // 3. 在 GICR_SGI 清理殘留 PPI (16..31)，將 PPI 27 設為 Group 1 並啟用
                core::ptr::with_exposed_provenance_mut::<u32>(gicr_sgi + 0x180).write_volatile(0xFFFF_0000);
                core::ptr::with_exposed_provenance_mut::<u32>(gicr_sgi + 0x280).write_volatile(0xFFFF_0000);
                core::ptr::with_exposed_provenance_mut::<u32>(gicr_sgi + 0x380).write_volatile(0xFFFF_0000);
                let igrp0 = core::ptr::with_exposed_provenance_mut::<u32>(gicr_sgi + 0x080);
                igrp0.write_volatile(igrp0.read_volatile() | (1 << 27));
                core::ptr::with_exposed_provenance_mut::<u32>(gicr_sgi + 0x418).write_volatile(0x8080_8080);
                core::ptr::with_exposed_provenance_mut::<u32>(gicr_sgi + 0x100).write_volatile(1 << 27);

                let gicr_ctlr = core::ptr::with_exposed_provenance::<u32>(gicr_rd + 0x000);
                for _ in 0..100_000 {
                    if (gicr_ctlr.read_volatile() & (1 << 3)) == 0 {
                        break;
                    }
                }
                core::arch::asm!("dsb sy", "isb", options(nostack));

                // 4. 配置 GICv3 ICC 系統暫存器：SRE=1、EOImode=0、清空殘留 Active 優先級、開啟 Group 1
                let sre: u64;
                core::arch::asm!("mrs {}, S3_0_C12_C12_5", out(reg) sre, options(nomem, nostack));
                if (sre & 1) == 0 {
                    core::arch::asm!(
                        "msr S3_0_C12_C12_5, {sre}",
                        "isb",
                        sre = in(reg) (sre | 1),
                        options(nostack)
                    );
                }

                let icc_ctlr: u64;
                core::arch::asm!("mrs {}, S3_0_C12_C12_4", out(reg) icc_ctlr, options(nomem, nostack));
                if (icc_ctlr & (1 << 1)) != 0 {
                    core::arch::asm!(
                        "msr S3_0_C12_C12_4, {ctlr}",
                        "isb",
                        ctlr = in(reg) (icc_ctlr & !(1u64 << 1)),
                        options(nostack)
                    );
                }

                let ap1r0: u64;
                core::arch::asm!("mrs {}, S3_0_C12_C9_0", out(reg) ap1r0, options(nomem, nostack));
                if ap1r0 != 0 {
                    core::arch::asm!("msr S3_0_C12_C9_0, xzr", options(nostack));
                }

                core::arch::asm!(
                    "msr S3_0_C4_C6_0, {pmr}",
                    "msr S3_0_C12_C12_3, xzr",
                    "msr S3_0_C12_C12_7, {en}",
                    "isb",
                    pmr = in(reg) 0xFFu64,
                    en = in(reg) 1u64,
                    options(nostack)
                );

                for _ in 0..16 {
                    let iar: u64;
                    core::arch::asm!("mrs {}, S3_0_C12_C12_0", out(reg) iar, options(nostack));
                    if (iar & 0x00FF_FFFF) >= 1020 {
                        break;
                    }
                    core::arch::asm!(
                        "msr S3_0_C12_C12_1, {iar}",
                        "isb",
                        iar = in(reg) iar,
                        options(nostack)
                    );
                }
            }

            let cntfrq: u64;
            let now: u64;
            core::arch::asm!("mrs {}, cntfrq_el0", out(reg) cntfrq, options(nomem, nostack));
            core::arch::asm!("mrs {}, cntvct_el0", out(reg) now, options(nomem, nostack));
            let freq = if cntfrq == 0 { 24_000_000 } else { cntfrq };
            let interval = (freq / hz.max(1) as u64).max(10_000);
            let next = now.wrapping_add(interval);

            AARCH64_TIMER_INTERVAL.store(interval, core::sync::atomic::Ordering::Release);
            AARCH64_TIMER_ACTIVE.store(true, core::sync::atomic::Ordering::Release);

            core::arch::asm!(
                "msr cntv_cval_el0, {next}",
                "msr cntv_ctl_el0, {ctl}",
                "isb",
                next = in(reg) next,
                ctl = in(reg) 1u64,
                options(nostack)
            );
            Ok(())
        }
        #[cfg(not(target_os = "none"))]
        {
            let _ = (mmio_vaddrs, hz);
            Ok(())
        }
    }

    fn timer_stop() {
        AARCH64_TIMER_ACTIVE.store(false, core::sync::atomic::Ordering::Release);
        #[cfg(target_os = "none")]
        unsafe {
            core::arch::asm!(
                "msr daifset, #0x3",
                "msr cntv_ctl_el0, {ctl}",
                "isb",
                ctl = in(reg) 2u64,
                options(nostack)
            );
        }
    }

    fn enable_irq() {
        #[cfg(target_os = "none")]
        unsafe {
            core::arch::asm!("msr daifclr, #0x3", "isb", options(nomem, nostack));
        }
    }

    fn disable_irq() {
        #[cfg(target_os = "none")]
        unsafe {
            core::arch::asm!("msr daifset, #0x3", "isb", options(nomem, nostack));
        }
    }

    fn set_user_preempt_enabled(enabled: bool) {
        AARCH64_TIMER_ACTIVE.store(false, core::sync::atomic::Ordering::Release);
        USER_PREEMPT_ACTIVE.store(enabled, core::sync::atomic::Ordering::Release);
        #[cfg(target_os = "none")]
        Self::disarm_user_quantum();
    }

    fn monotonic_ticks() -> u64 {
        #[cfg(target_os = "none")]
        {
            let v: u64;
            unsafe { core::arch::asm!("mrs {}, cntvct_el0", out(reg) v, options(nomem, nostack)); }
            v
        }
        #[cfg(not(target_os = "none"))]
        { 0 }
    }

    fn monotonic_freq_hz() -> u64 {
        #[cfg(target_os = "none")]
        {
            let f: u64;
            unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) f, options(nomem, nostack)); }
            f
        }
        #[cfg(not(target_os = "none"))]
        { 0 }
    }

    fn last_timer_irq_id() -> u32 {
        AARCH64_LAST_IRQ_ID.load(core::sync::atomic::Ordering::Acquire)
    }

    fn timer_debug_snapshot() -> [u64; 6] {
        #[cfg(target_os = "none")]
        unsafe {
            let cntv_ctl: u64;
            let daif: u64;
            let pfr0: u64;
            core::arch::asm!("mrs {}, cntv_ctl_el0", out(reg) cntv_ctl, options(nomem, nostack));
            core::arch::asm!("mrs {}, daif", out(reg) daif, options(nomem, nostack));
            core::arch::asm!("mrs {}, id_aa64pfr0_el1", out(reg) pfr0, options(nomem, nostack));

            let ver = AARCH64_GIC_VERSION.load(core::sync::atomic::Ordering::Acquire);
            let gicd = AARCH64_GICD_VADDR.load(core::sync::atomic::Ordering::Acquire);
            let pidr2 = if gicd != 0 {
                core::ptr::with_exposed_provenance::<u32>(gicd + 0xFE8).read_volatile() as u64
            } else { 0 };

            let (en0, pend0, hppir) = if ver == 3 {
                let sgi = AARCH64_GICR_SGI_VADDR.load(core::sync::atomic::Ordering::Acquire);
                let e = if sgi != 0 {
                    core::ptr::with_exposed_provenance::<u32>(sgi + 0x100).read_volatile() as u64
                } else { 0 };
                let p = if sgi != 0 {
                    core::ptr::with_exposed_provenance::<u32>(sgi + 0x200).read_volatile() as u64
                } else { 0 };
                let h: u64;
                core::arch::asm!("mrs {}, S3_0_C12_C12_2", out(reg) h, options(nomem, nostack));
                (e, p, h)
            } else {
                let gicc = AARCH64_GICC_VADDR.load(core::sync::atomic::Ordering::Acquire);
                let e = if gicd != 0 {
                    core::ptr::with_exposed_provenance::<u32>(gicd + 0x100).read_volatile() as u64
                } else { 0 };
                let p = if gicd != 0 {
                    core::ptr::with_exposed_provenance::<u32>(gicd + 0x200).read_volatile() as u64
                } else { 0 };
                let h = if gicc != 0 {
                    core::ptr::with_exposed_provenance::<u32>(gicc + 0x018).read_volatile() as u64
                } else { 0xFFFF };
                (e, p, h)
            };

            [
                cntv_ctl,
                daif,
                (((pfr0 >> 24) & 0xF) << 32) | pidr2,
                en0,
                pend0,
                hppir,
            ]
        }
        #[cfg(not(target_os = "none"))]
        { [0; 6] }
    }

    fn user_code_arch_id() -> u8 { 2 }
    fn clone_kernel_upper_half_needed() -> bool { false }
    fn sync_user_code_frame(paddr: PhysAddr) {
        #[cfg(target_os = "none")]
        {
            let hhdm = phys_window::hhdm_offset();
            if hhdm != 0 {
                if let Ok(p) = usize::try_from(paddr) {
                    let base = hhdm.wrapping_add(p);
                    for off in (0..4096usize).step_by(16) {
                        let line = base.wrapping_add(off);
                        unsafe {
                            core::arch::asm!(
                                "dc cvau, {}",
                                in(reg) line,
                                options(nostack, preserves_flags)
                            );
                        }
                    }
                }
            }
            unsafe {
                core::arch::asm!("dsb ish", "ic ialluis", "dsb ish", "isb", options(nostack));
            }
        }
        let _ = paddr;
    }
    fn register_syscall_hook(hook: fn(u64, [u64; 6]) -> UserSyscallAction) {
        register_global_syscall_hook(hook);
    }
    fn run_user_context(
        ctx: &mut UserContext,
        user_pt_root: PhysAddr,
    ) -> Result<UserRunOutcome, HalError> {
        #[cfg(target_os = "none")]
        {
            Ok(aarch64_traps::run_user_ctx(ctx, user_pt_root))
        }
        #[cfg(not(target_os = "none"))]
        {
            let _ = (ctx, user_pt_root);
            Err(HalError::UnsupportedFeature)
        }
    }

    fn wait_for_interrupt() {
        #[cfg(target_os = "none")]
        unsafe {
            core::arch::asm!("wfi", options(nomem, nostack));
        }
    }
}

// ============================================================================
// 3. RISC-V 64 架構實作（已通過驗證）
// ============================================================================
#[cfg(target_arch = "riscv64")]
static RISCV_TIMER_INTERVAL: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
#[cfg(target_arch = "riscv64")]
static RISCV_TIMER_ACTIVE: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

#[cfg(target_arch = "riscv64")]
pub struct Riscv64Hal;

#[cfg(all(target_arch = "riscv64", target_os = "none"))]
impl Riscv64Hal {
    #[inline]
    fn rdtime() -> u64 {
        let t: u64;
        unsafe {
            core::arch::asm!("csrr {}, time", out(reg) t, options(nomem, nostack));
        }
        t
    }

    #[inline]
    fn sbi_set_timer(stime: u64) {
        let err: isize;
        unsafe {
            core::arch::asm!(
                "ecall",
                inout("a0") stime as usize => err,
                in("a6") 0usize,
                in("a7") 0x54494D45usize, // SBI TIME extension
                options(nomem, nostack)
            );
            if err != 0 {
                core::arch::asm!(
                    "ecall",
                    inout("a0") stime as usize => _,
                    in("a7") 0x00usize, // Legacy SBI set_timer fallback
                    options(nomem, nostack)
                );
            }
        }
    }

    #[inline]
    #[allow(dead_code)]
    pub(crate) fn arm_user_quantum() {
        #[cfg(target_os = "none")]
        {
            let interval = RISCV_TIMER_INTERVAL
                .load(core::sync::atomic::Ordering::Acquire)
                .max(10_000);
            Self::sbi_set_timer(Self::rdtime().wrapping_add(interval));
            unsafe {
                core::arch::asm!("csrs sie, {}", in(reg) (1usize << 5), options(nomem, nostack));
            }
        }
    }

    #[inline]
    #[allow(dead_code)]
    pub(crate) fn disarm_user_quantum() {
        #[cfg(target_os = "none")]
        {
            Self::sbi_set_timer(u64::MAX);
        }
    }

    pub(crate) fn handle_timer_irq() {
        if RISCV_TIMER_ACTIVE.load(core::sync::atomic::Ordering::Acquire) {
            let interval = RISCV_TIMER_INTERVAL.load(core::sync::atomic::Ordering::Acquire);
            Self::sbi_set_timer(Self::rdtime().wrapping_add(interval));
        } else {
            Self::sbi_set_timer(u64::MAX);
        }
        dispatch_timer_irq();
    }
}

#[cfg(all(target_arch = "riscv64", target_os = "none"))]
mod riscv64_traps {
    use super::{dispatch_core_trap, ArchHal, TrapEvent};
    use abi::{FaultAccessKind, TrapReason};

    #[repr(C)]
    pub struct RiscvTrapFrame {
        pub x: [u64; 32],
        pub sepc: u64,
        pub sstatus: u64,
        pub scause: u64,
        pub stval: u64,
    }

    fn read_scause() -> u64 {
        let v: u64;
        unsafe { core::arch::asm!("csrr {}, scause", out(reg) v, options(nomem, nostack)); }
        v
    }

    fn read_stval() -> u64 {
        let v: u64;
        unsafe { core::arch::asm!("csrr {}, stval", out(reg) v, options(nomem, nostack)); }
        v
    }

    #[unsafe(no_mangle)]
    extern "C" fn rust_riscv64_trap_dispatch(frame: &mut RiscvTrapFrame) {
        let scause = read_scause();
        let stval = read_stval();
        frame.scause = scause;
        frame.stval = stval;

        let is_interrupt = (scause >> 63) != 0;
        let code = scause & !(1u64 << 63);

        let from_user_irq = (frame.sstatus & (1 << 8)) == 0;
        if is_interrupt {
            if code == 5 {
                super::Riscv64Hal::handle_timer_irq();
                if from_user_irq
                    && super::USER_PREEMPT_ACTIVE.load(core::sync::atomic::Ordering::Acquire)
                {
                    super::Riscv64Hal::disarm_user_quantum();
                    save_rv64_user_ctx(frame);
                    user_abort_or_exit(super::UserRunOutcome::Preempted);
                }
            }
            return;
        }

        let (reason, access, fault_vaddr) = match code {
            3 => (TrapReason::Breakpoint, FaultAccessKind::Execute, frame.sepc),
            2 => (TrapReason::IllegalInstruction, FaultAccessKind::Execute, frame.sepc),
            4 => (TrapReason::MisalignedAccess, FaultAccessKind::Read, stval),
            6 => (TrapReason::MisalignedAccess, FaultAccessKind::Write, stval),
            12 => (TrapReason::PageFault, FaultAccessKind::Execute, stval),
            13 => (TrapReason::PageFault, FaultAccessKind::Read, stval),
            15 => (TrapReason::PageFault, FaultAccessKind::Write, stval),
            8 | 9 => (TrapReason::GuestSyscall, FaultAccessKind::Unknown, 0),
            _ => (TrapReason::OtherFault, FaultAccessKind::Unknown, stval),
        };

        let from_user = (frame.sstatus & (1 << 8)) == 0;

        if from_user && matches!(reason, TrapReason::GuestSyscall) {
            let args = [
                frame.x[10], frame.x[11], frame.x[12],
                frame.x[13], frame.x[14], frame.x[15],
            ];
            match super::dispatch_user_syscall(frame.x[17], args) {
                super::UserSyscallAction::Resume(ret) => {
                    frame.x[10] = ret as u64;
                    frame.sepc = frame.sepc.wrapping_add(4);
                    return;
                }
                super::UserSyscallAction::Yielded(ret) => {
                    frame.x[10] = ret as u64;
                    frame.sepc = frame.sepc.wrapping_add(4);
                    save_rv64_user_ctx(frame);
                    user_abort_or_exit(super::UserRunOutcome::Yielded);
                }
                super::UserSyscallAction::Exit(code) => {
                    frame.x[10] = 0;
                    frame.sepc = frame.sepc.wrapping_add(4);
                    save_rv64_user_ctx(frame);
                    user_abort_or_exit(super::UserRunOutcome::Exited(code));
                }
            }
        }

        let insn_len: u8 = match reason {
            TrapReason::GuestSyscall => 4,
            TrapReason::Breakpoint if !from_user => unsafe {
                let first_half =
                    core::ptr::with_exposed_provenance::<u16>(frame.sepc as usize).read_volatile();
                if (first_half & 0b11) != 0b11 { 2 } else { 4 }
            },
            TrapReason::Breakpoint => 2,
            _ => 0,
        };

        let mut event = TrapEvent {
            reason,
            access,
            arch_code: scause,
            instruction_ptr: frame.sepc,
            fault_vaddr,
            instruction_len: insn_len,
        };

        if dispatch_core_trap(&mut event) {
            frame.sepc = event.instruction_ptr;
            return;
        }

        if from_user {
            save_rv64_user_ctx(frame);
            user_abort_or_exit(super::UserRunOutcome::Faulted {
                reason: event.reason,
                access: event.access,
                fault_vaddr: event.fault_vaddr,
                ip: frame.sepc,
            });
        }

        loop {
            super::Riscv64Hal::wait_for_interrupt();
        }
    }

    #[unsafe(no_mangle)]
    static mut RISCV_KERNEL_GP: u64 = 0;

    const USER_TRAP_STACK_SIZE: usize = 8192;
    #[repr(C, align(16))]
    struct AlignedTrapStack([u8; USER_TRAP_STACK_SIZE]);
    static mut RV64_USER_TRAP_STACK: AlignedTrapStack = AlignedTrapStack([0; USER_TRAP_STACK_SIZE]);
    static RV64_SAVED_KERNEL_SP: core::sync::atomic::AtomicU64 =
        core::sync::atomic::AtomicU64::new(0);
    static RV64_SAVED_KERNEL_SATP: core::sync::atomic::AtomicU64 =
        core::sync::atomic::AtomicU64::new(0);
    static RV64_USER_OUTCOME: super::sync::SpinLock<super::UserRunOutcome> =
        super::sync::SpinLock::new(super::UserRunOutcome::Exited(0));
    static RV64_ACTIVE_USER_CTX: super::sync::SpinLock<super::UserContext> =
        super::sync::SpinLock::new(super::UserContext::empty());

    fn save_rv64_user_ctx(frame: &RiscvTrapFrame) {
        let mut ctx = RV64_ACTIVE_USER_CTX.lock();
        ctx.pc = frame.sepc;
        ctx.sp = frame.x[2];
        ctx.flags = frame.sstatus;
        ctx.gpr = frame.x;
    }

    core::arch::global_asm!(
        ".section .text",
        ".balign 4",
        ".global riscv64_stvec_entry",
        "riscv64_stvec_entry:",
        "    csrrw sp, sscratch, sp",
        "    bnez sp, 1f",
        "    csrr sp, sscratch",
        "1:",
        "    addi sp, sp, -288",
        "    sd zero, 0(sp)",
        "    sd x1,  8(sp)",
        "    csrr x1, sscratch",
        "    sd x1,  16(sp)",
        "    csrw sscratch, zero",
        "    sd x3,  24(sp)",
        "    .option push",
        "    .option norelax",
        "    la x1, RISCV_KERNEL_GP",
        "    ld x3, 0(x1)",
        "    .option pop",
        "    sd x4,  32(sp)",
        "    sd x5,  40(sp)",
        "    sd x6,  48(sp)",
        "    sd x7,  56(sp)",
        "    sd x8,  64(sp)",
        "    sd x9,  72(sp)",
        "    sd x10, 80(sp)",
        "    sd x11, 88(sp)",
        "    sd x12, 96(sp)",
        "    sd x13, 104(sp)",
        "    sd x14, 112(sp)",
        "    sd x15, 120(sp)",
        "    sd x16, 128(sp)",
        "    sd x17, 136(sp)",
        "    sd x18, 144(sp)",
        "    sd x19, 152(sp)",
        "    sd x20, 160(sp)",
        "    sd x21, 168(sp)",
        "    sd x22, 176(sp)",
        "    sd x23, 184(sp)",
        "    sd x24, 192(sp)",
        "    sd x25, 200(sp)",
        "    sd x26, 208(sp)",
        "    sd x27, 216(sp)",
        "    sd x28, 224(sp)",
        "    sd x29, 232(sp)",
        "    sd x30, 240(sp)",
        "    sd x31, 248(sp)",
        "    csrr t0, sepc",
        "    csrr t1, sstatus",
        "    sd t0, 256(sp)",
        "    sd t1, 264(sp)",
        "    mv a0, sp",
        "    call rust_riscv64_trap_dispatch",
        "    ld t0, 256(sp)",
        "    ld t1, 264(sp)",
        "    csrw sepc, t0",
        "    csrw sstatus, t1",
        "    andi t0, t1, 0x100",
        "    bnez t0, 2f",
        "    addi t0, sp, 288",
        "    csrw sscratch, t0",
        "2:",
        "    ld x1,  8(sp)",
        "    ld x3,  24(sp)",
        "    ld x4,  32(sp)",
        "    ld x5,  40(sp)",
        "    ld x6,  48(sp)",
        "    ld x7,  56(sp)",
        "    ld x8,  64(sp)",
        "    ld x9,  72(sp)",
        "    ld x10, 80(sp)",
        "    ld x11, 88(sp)",
        "    ld x12, 96(sp)",
        "    ld x13, 104(sp)",
        "    ld x14, 112(sp)",
        "    ld x15, 120(sp)",
        "    ld x16, 128(sp)",
        "    ld x17, 136(sp)",
        "    ld x18, 144(sp)",
        "    ld x19, 152(sp)",
        "    ld x20, 160(sp)",
        "    ld x21, 168(sp)",
        "    ld x22, 176(sp)",
        "    ld x23, 184(sp)",
        "    ld x24, 192(sp)",
        "    ld x25, 200(sp)",
        "    ld x26, 208(sp)",
        "    ld x27, 216(sp)",
        "    ld x28, 224(sp)",
        "    ld x29, 232(sp)",
        "    ld x30, 240(sp)",
        "    ld x31, 248(sp)",
        "    ld x2,  16(sp)",
        "    sret",
        ".balign 4",
        ".global riscv64_enter_user_ctx",
        "riscv64_enter_user_ctx:",
        "    addi sp, sp, -128",
        "    sd ra,  0(sp)",
        "    sd s0,  8(sp)",
        "    sd s1,  16(sp)",
        "    sd s2,  24(sp)",
        "    sd s3,  32(sp)",
        "    sd s4,  40(sp)",
        "    sd s5,  48(sp)",
        "    sd s6,  56(sp)",
        "    sd s7,  64(sp)",
        "    sd s8,  72(sp)",
        "    sd s9,  80(sp)",
        "    sd s10, 88(sp)",
        "    sd s11, 96(sp)",
        "    sd gp,  104(sp)",
        "    sd tp,  112(sp)",
        "    sd sp,  0(a1)",
        "    csrw sscratch, a2",
        "    csrw satp, a3",
        "    sfence.vma zero, zero",
        "    ld t0, 0(a0)",
        "    csrw sepc, t0",
        "    li t0, 0x40122",
        "    csrc sstatus, t0",
        "    csrs sstatus, a4",
        "    ld x1,  32(a0)",
        "    ld x2,  8(a0)",
        "    ld x3,  48(a0)",
        "    ld x4,  56(a0)",
        "    ld x5,  64(a0)",
        "    ld x6,  72(a0)",
        "    ld x7,  80(a0)",
        "    ld x8,  88(a0)",
        "    ld x9,  96(a0)",
        "    ld x11, 112(a0)",
        "    ld x12, 120(a0)",
        "    ld x13, 128(a0)",
        "    ld x14, 136(a0)",
        "    ld x15, 144(a0)",
        "    ld x16, 152(a0)",
        "    ld x17, 160(a0)",
        "    ld x18, 168(a0)",
        "    ld x19, 176(a0)",
        "    ld x20, 184(a0)",
        "    ld x21, 192(a0)",
        "    ld x22, 200(a0)",
        "    ld x23, 208(a0)",
        "    ld x24, 216(a0)",
        "    ld x25, 224(a0)",
        "    ld x26, 232(a0)",
        "    ld x27, 240(a0)",
        "    ld x28, 248(a0)",
        "    ld x29, 256(a0)",
        "    ld x30, 264(a0)",
        "    ld x31, 272(a0)",
        "    ld x10, 104(a0)",
        "    sret",
        ".balign 4",
        ".global riscv64_exit_user",
        "riscv64_exit_user:",
        "    csrw sscratch, zero",
        "    csrw satp, a1",
        "    sfence.vma zero, zero",
        "    mv sp, a0",
        "    ld ra,  0(sp)",
        "    ld s0,  8(sp)",
        "    ld s1,  16(sp)",
        "    ld s2,  24(sp)",
        "    ld s3,  32(sp)",
        "    ld s4,  40(sp)",
        "    ld s5,  48(sp)",
        "    ld s6,  56(sp)",
        "    ld s7,  64(sp)",
        "    ld s8,  72(sp)",
        "    ld s9,  80(sp)",
        "    ld s10, 88(sp)",
        "    ld s11, 96(sp)",
        "    ld gp,  104(sp)",
        "    ld tp,  112(sp)",
        "    addi sp, sp, 128",
        "    ret"
    );

    unsafe extern "C" {
        static riscv64_stvec_entry: u8;
        fn riscv64_enter_user_ctx(
            ctx_ptr: *const super::UserContext,
            saved_sp_slot: *mut u64,
            trap_stack_top: u64,
            user_satp: u64,
            extra_sstatus: u64,
        );
        fn riscv64_exit_user(saved_sp: u64, kernel_satp: u64) -> !;
    }

    fn user_abort_or_exit(outcome: super::UserRunOutcome) -> ! {
        *RV64_USER_OUTCOME.lock() = outcome;
        let saved_sp = RV64_SAVED_KERNEL_SP.load(core::sync::atomic::Ordering::Acquire);
        let k_satp = RV64_SAVED_KERNEL_SATP.load(core::sync::atomic::Ordering::Acquire);
        unsafe { riscv64_exit_user(saved_sp, k_satp) }
    }

    pub fn run_user_ctx(
        ctx: &mut super::UserContext,
        user_pt_root: super::PhysAddr,
    ) -> super::UserRunOutcome {
        let mut entry_snapshot = *ctx;
        entry_snapshot.gpr[2] = entry_snapshot.sp;
        *RV64_ACTIVE_USER_CTX.lock() = entry_snapshot;
        unsafe {
            let k_satp: u64;
            core::arch::asm!("csrr {}, satp", out(reg) k_satp, options(nomem, nostack));
            RV64_SAVED_KERNEL_SATP.store(k_satp, core::sync::atomic::Ordering::Release);
            let mode_asid = k_satp & 0xFFFF_F000_0000_0000;
            let user_satp = mode_asid | ((user_pt_root >> 12) & 0x0000_0FFF_FFFF_FFFF);
            let trap_top =
                core::ptr::addr_of!(RV64_USER_TRAP_STACK.0) as u64 + USER_TRAP_STACK_SIZE as u64;
            let preempt_on =
                super::USER_PREEMPT_ACTIVE.load(core::sync::atomic::Ordering::Acquire);
            let extra_sstatus: u64 = if preempt_on { 0x20 } else { 0 };
            if preempt_on {
                super::Riscv64Hal::arm_user_quantum();
            }
            riscv64_enter_user_ctx(
                &raw const entry_snapshot,
                RV64_SAVED_KERNEL_SP.as_ptr(),
                trap_top,
                user_satp,
                extra_sstatus,
            );
            if preempt_on {
                super::Riscv64Hal::disarm_user_quantum();
            }
        }
        *ctx = *RV64_ACTIVE_USER_CTX.lock();
        let res = *RV64_USER_OUTCOME.lock();
        res
    }

    pub fn init_stvec() {
        let addr = core::ptr::addr_of!(riscv64_stvec_entry) as u64;
        unsafe {
            let cur_gp: u64;
            core::arch::asm!("mv {}, gp", out(reg) cur_gp, options(nomem, nostack));
            RISCV_KERNEL_GP = cur_gp;
            core::arch::asm!(
                "csrw sscratch, zero",
                "csrw stvec, {addr}",
                addr = in(reg) addr,
                options(nostack)
            );
        }
    }
}

#[cfg(target_arch = "riscv64")]
impl ArchHal for Riscv64Hal {
    fn arch_name() -> &'static str { "riscv64" }
    fn early_init() {}

    fn debug_write_str(s: &str) {
        #[cfg(target_os = "none")]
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
        fb_console::write_str(s);
    }

    fn init_fb_console(fb: Option<FramebufferInfo>, hhdm_offset: usize) {
        fb_console::init(fb, hhdm_offset);
    }

    fn init_trap_handling() {
        #[cfg(target_os = "none")]
        riscv64_traps::init_stvec();
    }

    fn trigger_test_breakpoint() {
        #[cfg(target_os = "none")]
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
        Self::sync_icache_all();
    }

    fn sync_icache_all() {
        #[cfg(target_os = "none")]
        unsafe { core::arch::asm!("fence.i", options(nostack)); }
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
        #[cfg(target_os = "none")]
        {
            let satp: u64;
            unsafe {
                core::arch::asm!("csrr {}, satp", out(reg) satp, options(nomem, nostack));
            }
            (satp & 0x0000_0FFF_FFFF_FFFF) << 12
        }
        #[cfg(not(target_os = "none"))]
        { 0 }
    }

    fn mmu_mode() -> ArchMmuMode {
        #[cfg(target_os = "none")]
        {
            let satp: u64;
            unsafe {
                core::arch::asm!("csrr {}, satp", out(reg) satp, options(nomem, nostack));
            }
            let levels = match satp >> 60 {
                8 => 3,  // Sv39
                9 => 4,  // Sv48
                10 => 5, // Sv57
                _ => 3,
            };
            ArchMmuMode::Riscv64 { levels }
        }
        #[cfg(not(target_os = "none"))]
        { ArchMmuMode::Riscv64 { levels: 3 } }
    }

    fn tlb_flush_page(vaddr: u64) {
        #[cfg(target_os = "none")]
        unsafe {
            core::arch::asm!("sfence.vma {}, zero", in(reg) vaddr, options(nostack));
        }
        let _ = vaddr;
    }

    fn probe_alias_u64(vaddr_write: u64, vaddr_read: u64, pattern: u64) -> u64 {
        #[cfg(target_os = "none")]
        unsafe {
            let w = core::ptr::with_exposed_provenance_mut::<u64>(vaddr_write as usize);
            let r = core::ptr::with_exposed_provenance::<u64>(vaddr_read as usize);
            w.write_volatile(pattern);
            core::arch::asm!("fence rw, rw", options(nostack, preserves_flags));
            r.read_volatile()
        }
        #[cfg(not(target_os = "none"))]
        {
            let _ = (vaddr_write, vaddr_read);
            pattern
        }
    }

    fn timer_backend_name() -> &'static str {
        "SBI-TIME"
    }

    fn register_timer_hook(hook: fn()) {
        register_global_timer_hook(hook);
    }

    fn timer_init(_mmio_vaddrs: &[u64], hz: u32) -> Result<(), HalError> {
        #[cfg(target_os = "none")]
        {
            // QEMU virt timebase = 10 MHz
            let interval = (10_000_000u64 / hz.max(1) as u64).max(10_000);
            RISCV_TIMER_INTERVAL.store(interval, core::sync::atomic::Ordering::Release);
            RISCV_TIMER_ACTIVE.store(true, core::sync::atomic::Ordering::Release);
            Self::sbi_set_timer(Self::rdtime().wrapping_add(interval));
            unsafe {
                core::arch::asm!("csrs sie, {}", in(reg) (1usize << 5), options(nomem, nostack));
            }
        }
        let _ = hz;
        Ok(())
    }

    fn set_user_preempt_enabled(enabled: bool) {
        RISCV_TIMER_ACTIVE.store(false, core::sync::atomic::Ordering::Release);
        USER_PREEMPT_ACTIVE.store(enabled, core::sync::atomic::Ordering::Release);
        #[cfg(target_os = "none")]
        Self::disarm_user_quantum();
    }

    fn timer_stop() {
        RISCV_TIMER_ACTIVE.store(false, core::sync::atomic::Ordering::Release);
        #[cfg(target_os = "none")]
        {
            Self::disable_irq();
            Self::sbi_set_timer(u64::MAX);
        }
    }

    fn enable_irq() {
        #[cfg(target_os = "none")]
        unsafe {
            core::arch::asm!("csrs sie, {}", in(reg) (1usize << 5), options(nomem, nostack));
            core::arch::asm!("csrs sstatus, {}", in(reg) (1usize << 1), options(nomem, nostack));
        }
    }

    fn disable_irq() {
        #[cfg(target_os = "none")]
        unsafe {
            core::arch::asm!("csrc sstatus, {}", in(reg) (1usize << 1), options(nomem, nostack));
            core::arch::asm!("csrc sie, {}", in(reg) (1usize << 5), options(nomem, nostack));
        }
    }

    fn monotonic_ticks() -> u64 {
        #[cfg(target_os = "none")]
        { Self::rdtime() }
        #[cfg(not(target_os = "none"))]
        { 0 }
    }

    fn monotonic_freq_hz() -> u64 {
        #[cfg(target_os = "none")]
        { 10_000_000 }
        #[cfg(not(target_os = "none"))]
        { 0 }
    }

    fn user_code_arch_id() -> u8 { 3 }
    fn clone_kernel_upper_half_needed() -> bool { true }
    fn sync_user_code_frame(_paddr: PhysAddr) {
        #[cfg(target_os = "none")]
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
        #[cfg(target_os = "none")]
        {
            Ok(riscv64_traps::run_user_ctx(ctx, user_pt_root))
        }
        #[cfg(not(target_os = "none"))]
        {
            let _ = (ctx, user_pt_root);
            Err(HalError::UnsupportedFeature)
        }
    }

    fn wait_for_interrupt() {
        #[cfg(target_os = "none")]
        unsafe { core::arch::asm!("wfi", options(nomem, nostack)); }
    }
}

// ============================================================================
// 4. MockHal 虛擬測試架構
// ============================================================================
#[cfg(not(target_os = "none"))]
mod mock_ram {
    use super::{HalError, PhysAddr};
    use core::cell::UnsafeCell;
    use core::sync::atomic::{AtomicBool, Ordering};

    #[cfg(not(target_os = "none"))]

    const MOCK_SLOTS: usize = 8192;

    #[cfg(target_os = "none")]

    const MOCK_SLOTS: usize = 256;

    struct MockRamPool {
        tags: [u64; MOCK_SLOTS],
        used: [bool; MOCK_SLOTS],
        frames: [[u8; 4096]; MOCK_SLOTS],
    }

    struct SyncPool {
        lock: AtomicBool,
        data: UnsafeCell<MockRamPool>,
    }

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
                    pool.frames[i] = if paddr == 0x0010_0000 { [0x00; 4096] } else { [0xAA; 4096] };
                    slot = Some(i);
                    break;
                }
            }
        }

        let idx = slot.ok_or(HalError::HardwareFault)?;
        Ok(f(&mut pool.frames[idx]))
    }
}

static MOCK_TIMER_ACTIVE: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

pub struct MockHal;

impl ArchHal for MockHal {
    fn arch_name() -> &'static str { "mock_arch" }
    fn early_init() {}
    fn debug_write_str(_s: &str) {}
    fn init_fb_console(_fb: Option<FramebufferInfo>, _hhdm_offset: usize) {}
    fn init_trap_handling() {}
    fn trigger_test_breakpoint() {}
    fn advance_ip_past_trap(event: &mut TrapEvent) {
        event.instruction_ptr = event.instruction_ptr.saturating_add(4);
    }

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
    fn current_kernel_pt_root() -> PhysAddr { 0x0010_0000 }
    fn mmu_mode() -> ArchMmuMode {
        ArchMmuMode::Aarch64 {
            levels: 4,
            normal_attr_idx: 0,
            device_attr_idx: 2,
        }
    }
    fn tlb_flush_page(_vaddr: u64) {}
    fn probe_alias_u64(_vaddr_write: u64, _vaddr_read: u64, pattern: u64) -> u64 { pattern }
    fn timer_backend_name() -> &'static str { "MockTimer" }
    fn register_timer_hook(hook: fn()) { register_global_timer_hook(hook); }
    fn timer_init(_mmio_vaddrs: &[u64], _hz: u32) -> Result<(), HalError> {
        MOCK_TIMER_ACTIVE.store(true, core::sync::atomic::Ordering::Release);
        Ok(())
    }
    fn timer_stop() {
        MOCK_TIMER_ACTIVE.store(false, core::sync::atomic::Ordering::Release);
    }
    fn set_user_preempt_enabled(enabled: bool) {
        USER_PREEMPT_ACTIVE.store(enabled, core::sync::atomic::Ordering::Release);
    }
    fn register_syscall_hook(hook: fn(u64, [u64; 6]) -> UserSyscallAction) {
        register_global_syscall_hook(hook);
    }
    fn run_user_context(
        ctx: &mut UserContext,
        _user_pt_root: PhysAddr,
    ) -> Result<UserRunOutcome, HalError> {
        // Step 6C 模擬：Retro Client (0x0040_3000) 與 User-Mode Pager (0x0040_4000)
        if ctx.pc == 0x0040_3000 {
            let _ = dispatch_user_syscall(13, [0x0000_0001_0000_0000, 0, 0, 0, 0, 0]);
            ctx.pc = 0x0040_301C;
            ctx.gpr[1] = 0x6502;
            ctx.gpr[2] = 0x0000_0042;
            return Ok(UserRunOutcome::Faulted {
                reason: TrapReason::PageFault,
                access: abi::FaultAccessKind::Read,
                fault_vaddr: 0x0000_0042,
                ip: 0x0040_301C,
            });
        }
        if ctx.pc == 0x0040_4000 {
            let fault_va = match dispatch_user_syscall(8, [0x0000_0001_0001_0000, 1, 0, 0, 0, 0]) {
                UserSyscallAction::Resume(v) | UserSyscallAction::Yielded(v) => v as u64,
                UserSyscallAction::Exit(c) => return Ok(UserRunOutcome::Exited(c)),
            };
            let vmo_cap = match dispatch_user_syscall(10, [1, 0, 0, 0, 0, 0]) {
                UserSyscallAction::Resume(v) | UserSyscallAction::Yielded(v) => v as u64,
                UserSyscallAction::Exit(c) => return Ok(UserRunOutcome::Exited(c)),
            };
            let _ = dispatch_user_syscall(
                11,
                [0x0000_0001_0001_0001, vmo_cap, 0x0050_0000, 4096, 3, 0],
            );
            let _ = dispatch_user_syscall(
                11,
                [
                    0x0000_0001_0001_0002,
                    vmo_cap,
                    fault_va & !0xFFFu64,
                    4096,
                    3,
                    0,
                ],
            );
            let _ = dispatch_user_syscall(12, [0x0000_0001_0001_0001, 0x0050_0000, 0, 0, 0, 0]);
            ctx.pc = 0x0040_4040;
            return match dispatch_user_syscall(9, [0x0000_0001_0001_0000, 0, 0, 0, 0, 0]) {
                UserSyscallAction::Yielded(_) => Ok(UserRunOutcome::Yielded),
                UserSyscallAction::Resume(_) => Ok(UserRunOutcome::Yielded),
                UserSyscallAction::Exit(c) => Ok(UserRunOutcome::Exited(c)),
            };
        }
        if ctx.pc == 0x0040_301C {
            if ctx.gpr[1] != 0x6502 || ctx.gpr[2] != 0x0000_0042 {
                return Err(HalError::InvalidAlignment);
            }
            ctx.pc = 0x0040_3030;
            return match dispatch_user_syscall(2, [0x6502_5BA5, 0, 0, 0, 0, 0]) {
                UserSyscallAction::Exit(code) => Ok(UserRunOutcome::Exited(code)),
                UserSyscallAction::Resume(v) | UserSyscallAction::Yielded(v) => {
                    Ok(UserRunOutcome::Exited(v))
                }
            };
        }
        if ctx.pc == 0x0040_1000 {
            return Ok(UserRunOutcome::Faulted {
                reason: TrapReason::PageFault,
                access: abi::FaultAccessKind::Read,
                fault_vaddr: 0x00C0_0042,
                ip: ctx.pc,
            });
        }
        // Step 6B 模擬：0x0040_2000 首次執行至 0x0040_2008 觸發 0x42 零頁斷頁；補頁重入後驗證 gpr 完整保留
        if ctx.pc == 0x0040_2000 {
            ctx.pc = 0x0040_2008;
            ctx.gpr[1] = 0x0000_0042;
            ctx.gpr[2] = 0xCAFE_1234_5678_9ABC;
            return Ok(UserRunOutcome::Faulted {
                reason: TrapReason::PageFault,
                access: abi::FaultAccessKind::Read,
                fault_vaddr: 0x0000_0042,
                ip: 0x0040_2008,
            });
        }
        if ctx.pc == 0x0040_2008 {
            if ctx.gpr[1] != 0x0000_0042 || ctx.gpr[2] != 0xCAFE_1234_5678_9ABC {
                return Err(HalError::InvalidAlignment);
            }
            ctx.pc = 0x0040_2010;
            return match dispatch_user_syscall(2, [0x6B00, 0, 0, 0, 0, 0]) {
                UserSyscallAction::Exit(code) => Ok(UserRunOutcome::Exited(code)),
                UserSyscallAction::Resume(v) | UserSyscallAction::Yielded(v) => {
                    Ok(UserRunOutcome::Exited(v))
                }
            };
        }
        let r1 = match dispatch_user_syscall(16, [0x0000_0001_0000_0000, 0x1337, 0, 0, 0, 0]) {
            UserSyscallAction::Resume(v) => v,
            UserSyscallAction::Yielded(v) => {
                ctx.gpr[0] = v as u64;
                return Ok(UserRunOutcome::Yielded);
            }
            UserSyscallAction::Exit(c) => return Ok(UserRunOutcome::Exited(c)),
        };
        let _ = dispatch_user_syscall(3, [0x7788, r1 as u64, 0, 0, 0, 0]);
        match dispatch_user_syscall(2, [r1 as u64, 0, 0, 0, 0, 0]) {
            UserSyscallAction::Exit(code) => Ok(UserRunOutcome::Exited(code)),
            UserSyscallAction::Resume(v) | UserSyscallAction::Yielded(v) => {
                Ok(UserRunOutcome::Exited(v))
            }
        }
    }
    fn enable_irq() {}
    fn disable_irq() {}
    fn wait_for_interrupt() {
        if MOCK_TIMER_ACTIVE.load(core::sync::atomic::Ordering::Acquire) {
            dispatch_timer_irq();
        }
    }
}
pub mod virtio_mmio_pio;
pub mod ccw_bus;
pub mod rtc_power;
