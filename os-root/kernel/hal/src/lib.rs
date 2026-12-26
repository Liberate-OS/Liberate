// kernel/hal/src/lib.rs
#![no_std]
#![cfg_attr(target_arch = "hexagon", feature(asm_experimental_arch))]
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
pub(crate) mod fb_console {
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
        crate::kernel_log::record_str(s);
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

pub(crate) static GLOBAL_SYSCALL_HOOK: core::sync::atomic::AtomicPtr<()> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());

#[allow(dead_code)]
pub(crate) fn register_global_syscall_hook(hook: fn(u64, [u64; 6]) -> UserSyscallAction) {
    GLOBAL_SYSCALL_HOOK.store(hook as *mut (), core::sync::atomic::Ordering::Release);
}

#[allow(dead_code)]
pub(crate) fn dispatch_user_syscall(nr: u64, args: [u64; 6]) -> UserSyscallAction {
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
pub(crate) static X86_TIMER_INIT_COUNT: core::sync::atomic::AtomicU32 =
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


// ============================================================================
// 階段 26A：零配置 4 KiB 核心日誌環形緩衝區與未處理致命異常回呼掛鉤
// ============================================================================

pub mod kernel_log {
    use crate::sync::SpinLock;

    pub const KERNEL_LOG_RING_BYTES: usize = 4096;

    struct KernelLogRing {
        buf: [u8; KERNEL_LOG_RING_BYTES],
        write_pos: usize,
        len: usize,
    }

    impl KernelLogRing {
        const fn new() -> Self {
            Self {
                buf: [0u8; KERNEL_LOG_RING_BYTES],
                write_pos: 0,
                len: 0,
            }
        }

        fn push_bytes(&mut self, bytes: &[u8]) {
            for &b in bytes {
                if b == b'\r' {
                    continue;
                }
                self.buf[self.write_pos] = b;
                self.write_pos = (self.write_pos + 1) % KERNEL_LOG_RING_BYTES;
                if self.len < KERNEL_LOG_RING_BYTES {
                    self.len += 1;
                }
            }
        }

        fn clear(&mut self) {
            self.write_pos = 0;
            self.len = 0;
        }

        fn copy_tail_lines(&self, out: &mut [u8], max_lines: usize) -> usize {
            if self.len == 0 || out.is_empty() || max_lines == 0 {
                return 0;
            }
            let start_phys = (self.write_pos + KERNEL_LOG_RING_BYTES - self.len)
                % KERNEL_LOG_RING_BYTES;

            let mut trimmed_len = self.len;
            while trimmed_len > 0 {
                let idx = (start_phys + trimmed_len - 1) % KERNEL_LOG_RING_BYTES;
                if self.buf[idx] == b'\n' {
                    trimmed_len -= 1;
                } else {
                    break;
                }
            }
            if trimmed_len == 0 {
                return 0;
            }

            let mut lines_found = 0usize;
            let mut slice_start = 0usize;
            let mut pos = trimmed_len;
            while pos > 0 {
                pos -= 1;
                let idx = (start_phys + pos) % KERNEL_LOG_RING_BYTES;
                if self.buf[idx] == b'\n' {
                    lines_found += 1;
                    if lines_found == max_lines {
                        slice_start = pos + 1;
                        break;
                    }
                }
            }

            let mut total = trimmed_len - slice_start;
            if total > out.len() {
                slice_start += total - out.len();
                while slice_start < trimmed_len {
                    let idx = (start_phys + slice_start) % KERNEL_LOG_RING_BYTES;
                    slice_start += 1;
                    if self.buf[idx] == b'\n' {
                        break;
                    }
                }
                total = trimmed_len.saturating_sub(slice_start);
            }

            for i in 0..total {
                let idx = (start_phys + slice_start + i) % KERNEL_LOG_RING_BYTES;
                let b = self.buf[idx];
                out[i] = if b == b'\n' || (0x20..=0x7E).contains(&b) {
                    b
                } else {
                    b' '
                };
            }
            total
        }
    }

    static KERNEL_LOG: SpinLock<KernelLogRing> = SpinLock::new(KernelLogRing::new());

    /// 將核心輸出字串無死鎖寫入靜態環形緩衝區（若鎖正被佔用則略過以免二次卡死）
    #[inline]
    pub fn record_str(s: &str) {
        if s.is_empty() {
            return;
        }
        if let Some(mut ring) = KERNEL_LOG.try_lock() {
            ring.push_bytes(s.as_bytes());
        }
    }

    /// 崩潰安全擷取最後 `max_lines` 行核心日誌；若緩衝區鎖定中或無紀錄則回傳 `None`
    pub fn snapshot_tail_lines(out: &mut [u8], max_lines: usize) -> Option<usize> {
        let ring = KERNEL_LOG.try_lock()?;
        let n = ring.copy_tail_lines(out, max_lines);
        if n == 0 {
            None
        } else {
            Some(n)
        }
    }

    /// 清空核心日誌緩衝區（供單元測試與模擬「無法顯示」情境使用）
    pub fn clear() {
        if let Some(mut ring) = KERNEL_LOG.try_lock() {
            ring.clear();
        }
    }
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FatalTrapKind {
    SoftwareFault = 0,
    HardwareOrUnknown = 1,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FatalTrapInfo {
    pub kind: FatalTrapKind,
    pub code_name: &'static str,
    pub error_code: u64,
    pub ip: u64,
    pub fault_vaddr: u64,
}

pub(crate) static GLOBAL_FATAL_TRAP_HOOK: core::sync::atomic::AtomicPtr<()> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());

/// 註冊核心致命錯誤畫面回呼（供未處理核心硬體例外直接跳轉呈現錯誤畫面）
pub fn register_fatal_trap_hook(hook: fn(&FatalTrapInfo) -> !) {
    GLOBAL_FATAL_TRAP_HOOK.store(hook as *mut (), core::sync::atomic::Ordering::Release);
}

/// 觸發已註冊之核心致命錯誤畫面回呼；若尚未註冊則返回由底層架構停機
#[allow(dead_code)]
pub fn dispatch_fatal_trap(info: &FatalTrapInfo) {
    let ptr = GLOBAL_FATAL_TRAP_HOOK.load(core::sync::atomic::Ordering::Acquire);
    if !ptr.is_null() {
        // SAFETY: 僅能由 register_fatal_trap_hook 存入合法 fn(&FatalTrapInfo) -> ! 函式指標
        let hook: fn(&FatalTrapInfo) -> ! = unsafe { core::mem::transmute(ptr) };
        hook(info);
    }
}

pub(crate) static GLOBAL_TIMER_HOOK: core::sync::atomic::AtomicPtr<()> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());

#[allow(dead_code)]
pub(crate) fn register_global_timer_hook(hook: fn()) {
    GLOBAL_TIMER_HOOK.store(hook as *mut (), core::sync::atomic::Ordering::Release);
}

#[allow(dead_code)]
pub(crate) fn dispatch_timer_irq() {
    let ptr = GLOBAL_TIMER_HOOK.load(core::sync::atomic::Ordering::Acquire);
    if !ptr.is_null() {
        // SAFETY: 僅能由 register_global_timer_hook 存入合法 fn() 函式指標
        let hook: fn() = unsafe { core::mem::transmute(ptr) };
        hook();
    }
}

/// 跨架構統一 Trap 處理入口（回傳 true 代表核心已就地消化並可安全返回）
#[allow(dead_code)]
pub(crate) fn dispatch_core_trap(event: &mut TrapEvent) -> bool {
    match event.reason {
        TrapReason::Breakpoint => {
            #[cfg(target_arch = "x86_64")]
            X86_64Hal::advance_ip_past_trap(event);
            #[cfg(target_arch = "aarch64")]
            Aarch64Hal::advance_ip_past_trap(event);
            #[cfg(target_arch = "riscv64")]
            Riscv64Hal::advance_ip_past_trap(event);
            #[cfg(target_arch = "riscv32")]
            Riscv32Hal::advance_ip_past_trap(event);
            #[cfg(target_arch = "s390x")]
            S390xHal::advance_ip_past_trap(event);
            #[cfg(target_arch = "hexagon")]
            HexagonHal::advance_ip_past_trap(event);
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
    static PHYS_WINDOW_INITIALIZED: AtomicBool = AtomicBool::new(false);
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
        #[cfg(all(target_arch = "hexagon", target_os = "none"))]
        {
            crate::arch::hexagon::hex_tlb_invalidate_vaddr(va as u32);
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
                if (base_offset == 0 && !cfg!(target_arch = "s390x")) || (base_offset & 0xFFF) != 0 {
                    return Err(HalError::InvalidAlignment);
                }
                PHYS_WINDOW_STATE.store(base_offset, Ordering::Release);
                PHYS_WINDOW_INITIALIZED.store(true, Ordering::Release);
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
        if hhdm_base == 0
            && !(cfg!(target_arch = "s390x") && PHYS_WINDOW_INITIALIZED.load(Ordering::Acquire))
        {
            return Err(HalError::HardwareFault);
        }

        let paddr_usize = usize::try_from(paddr).map_err(|_| HalError::HardwareFault)?;
        let virt_addr = hhdm_base
            .checked_add(paddr_usize)
            .ok_or(HalError::HardwareFault)?;
        if virt_addr == 0 {
            return Err(HalError::HardwareFault);
        }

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
// 4. MockHal 虛擬測試架構
// ============================================================================
#[cfg(not(target_os = "none"))]
mod mock_ram {
    use super::{HalError, PhysAddr};
    use core::cell::UnsafeCell;
    use core::sync::atomic::{AtomicBool, Ordering};

    const MOCK_SLOTS: usize = 8192;
    const HASH_SIZE: usize = 16384; // 負載因子 <= 0.5，確保 O(1) 探測
    const HASH_MASK: usize = HASH_SIZE - 1;

    struct MockRamPool {
        next_slot: usize,
        buckets: [u16; HASH_SIZE], // 0 = 空桶；非零 = slot_idx + 1
        tags: [u64; MOCK_SLOTS],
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
            next_slot: 0,
            buckets: [0; HASH_SIZE],
            tags: [0; MOCK_SLOTS],
            frames: [[0xAA; 4096]; MOCK_SLOTS],
        }),
    };

    struct LockGuard<'a>(&'a AtomicBool);
    impl Drop for LockGuard<'_> {
        fn drop(&mut self) {
            self.0.store(false, Ordering::Release);
        }
    }

    #[inline]
    const fn hash_paddr(paddr: PhysAddr) -> usize {
        (((paddr >> 12).wrapping_mul(0x9E37_79B9_7F4A_7C15)) >> 50) as usize & HASH_MASK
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
        let mut h = hash_paddr(paddr);
        let slot_idx = loop {
            let entry = pool.buckets[h];
            if entry == 0 {
                if pool.next_slot >= MOCK_SLOTS {
                    return Err(HalError::HardwareFault);
                }
                let idx = pool.next_slot;
                pool.next_slot += 1;
                pool.tags[idx] = paddr;
                pool.frames[idx] = if paddr == 0x0010_0000 {
                    [0x00; 4096]
                } else {
                    [0xAA; 4096]
                };
                pool.buckets[h] = (idx + 1) as u16;
                break idx;
            }
            let idx = (entry - 1) as usize;
            if pool.tags[idx] == paddr {
                break idx;
            }
            h = (h + 1) & HASH_MASK;
        };

        Ok(f(&mut pool.frames[slot_idx]))
    }
}

#[cfg(not(target_os = "none"))]
static MOCK_TIMER_ACTIVE: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

#[cfg(not(target_os = "none"))]
pub struct MockHal;

#[cfg(not(target_os = "none"))]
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
pub mod arch;
#[cfg(target_arch = "x86_64")]
pub use arch::X86_64Hal;
#[cfg(target_arch = "aarch64")]
pub use arch::Aarch64Hal;
#[cfg(target_arch = "riscv64")]
pub use arch::Riscv64Hal;
pub use arch::LoongArch64Hal;
#[cfg(target_arch = "riscv32")]
pub use arch::Riscv32Hal;
#[cfg(target_arch = "s390x")]
pub use arch::S390xHal;
#[cfg(target_arch = "hexagon")]
pub use arch::HexagonHal;
pub mod virtio_mmio_pio;
pub mod ccw_bus;
pub mod rtc_power;
