// kernel/boot-limine/src/main.rs
#![no_std]
#![no_main]
#![cfg_attr(target_arch = "hexagon", feature(asm_experimental_arch))]

use core::alloc::{GlobalAlloc, Layout};
use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, Ordering};
#[cfg(not(any(target_arch = "riscv32", target_arch = "s390x", target_arch = "hexagon")))]
use core::hint::black_box;
use core::panic::PanicInfo;
use kernel_hal::ArchHal;
#[cfg(not(any(target_arch = "riscv32", target_arch = "s390x", target_arch = "hexagon")))]
use kernel_hal::{
    BootFontModule, BootFontRoleHint, BootHandOff, BootIoBusHint, BootProtocolKind,
    FramebufferInfo, PhysAccessStrategy, PhysMemRegion, PhysRegionKind,
};

#[cfg(target_arch = "x86_64")]
type SelectedHal = kernel_hal::X86_64Hal;
#[cfg(target_arch = "aarch64")]
type SelectedHal = kernel_hal::Aarch64Hal;
#[cfg(target_arch = "riscv64")]
type SelectedHal = kernel_hal::Riscv64Hal;
#[cfg(target_arch = "loongarch64")]
type SelectedHal = kernel_hal::LoongArch64Hal;
#[cfg(target_arch = "riscv32")]
type SelectedHal = kernel_hal::Riscv32Hal;
#[cfg(target_arch = "s390x")]
type SelectedHal = kernel_hal::S390xHal;
#[cfg(target_arch = "hexagon")]
type SelectedHal = kernel_hal::HexagonHal;

#[cfg(not(any(target_arch = "riscv32", target_arch = "s390x", target_arch = "hexagon")))]
const MAX_BOOT_MEM_REGIONS: usize = 128;
const EARLY_FALLBACK_HEAP_BYTES: usize = 64 * 1024;

#[repr(C, align(16))]
struct EarlyFallbackBuf([u8; EARLY_FALLBACK_HEAP_BYTES]);

#[repr(C, align(16))]
struct FreeNode {
    size: usize,
    next: *mut FreeNode,
}

struct HeapInner {
    head: *mut FreeNode,
    total_bytes: usize,
    used_bytes: usize,
}

/// SMP 安全、支援任意對齊與 O(1) 相鄰空閒區塊合併之全域核心動態配置器
pub struct LiberateHeapAllocator {
    lock: AtomicBool,
    fallback_seeded: AtomicBool,
    inner: core::cell::UnsafeCell<HeapInner>,
    fallback: core::cell::UnsafeCell<EarlyFallbackBuf>,
}

// SAFETY: inner 與 fallback 僅在持有 lock 原子自旋鎖期間存取
unsafe impl Sync for LiberateHeapAllocator {}

impl LiberateHeapAllocator {
    pub const fn new() -> Self {
        Self {
            lock: AtomicBool::new(false),
            fallback_seeded: AtomicBool::new(false),
            inner: core::cell::UnsafeCell::new(HeapInner {
                head: core::ptr::null_mut(),
                total_bytes: 0,
                used_bytes: 0,
            }),
            fallback: core::cell::UnsafeCell::new(EarlyFallbackBuf([0; EARLY_FALLBACK_HEAP_BYTES])),
        }
    }

    #[inline]
    fn acquire(&self) {
        while self
            .lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
    }

    #[inline]
    fn release(&self) {
        self.lock.store(false, Ordering::Release);
    }

    /// 將地址排序之空閒區塊插入串列並自動與前後相鄰區塊合併，徹底避免長期視窗開關碎片化
    unsafe fn insert_free_block_locked(inner: &mut HeapInner, block_addr: usize, block_size: usize) {
        let mut prev: *mut FreeNode = core::ptr::null_mut();
        let mut curr: *mut FreeNode = inner.head;
        while !curr.is_null() && (curr as usize) < block_addr {
            prev = curr;
            curr = unsafe { (*curr).next };
        }

        let mut merged_size = block_size;
        let mut merged_next = curr;
        if !curr.is_null() && block_addr.saturating_add(merged_size) == (curr as usize) {
            merged_size += unsafe { (*curr).size };
            merged_next = unsafe { (*curr).next };
        }

        if !prev.is_null() && (prev as usize).saturating_add(unsafe { (*prev).size }) == block_addr {
            unsafe {
                (*prev).size += merged_size;
                (*prev).next = merged_next;
            }
        } else {
            let node = block_addr as *mut FreeNode;
            unsafe {
                (*node).size = merged_size;
                (*node).next = merged_next;
                if prev.is_null() {
                    inner.head = node;
                } else {
                    (*prev).next = node;
                }
            }
        }
    }

    /// 於 Limine HHDM 就緒後注入按系統可用 RAM 動態劃撥之主記憶體池
    pub unsafe fn init_primary(&self, base: *mut u8, len: usize) {
        let start = ((base as usize).saturating_add(15)) & !15;
        let end = ((base as usize).saturating_add(len)) & !15;
        if end <= start || end - start < 64 {
            return;
        }
        let usable_len = end - start;
        self.acquire();
        unsafe {
            let inner = &mut *self.inner.get();
            Self::insert_free_block_locked(inner, start, usable_len);
            inner.total_bytes = inner.total_bytes.saturating_add(usable_len);
        }
        self.release();
    }
}

unsafe impl GlobalAlloc for LiberateHeapAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() == 0 {
            return layout.align() as *mut u8;
        }
        let align = layout.align().max(16);
        let Some(padded) = layout.size().max(16).checked_add(15) else {
            return core::ptr::null_mut();
        };
        let alloc_size = padded & !15;

        self.acquire();
        let result = unsafe {
            let inner = &mut *self.inner.get();
            if inner.head.is_null() && !self.fallback_seeded.swap(true, Ordering::Relaxed) {
                let fb_ptr = (*self.fallback.get()).0.as_mut_ptr();
                Self::insert_free_block_locked(inner, fb_ptr as usize, EARLY_FALLBACK_HEAP_BYTES);
                inner.total_bytes = inner.total_bytes.saturating_add(EARLY_FALLBACK_HEAP_BYTES);
            }

            let mut prev: *mut FreeNode = core::ptr::null_mut();
            let mut curr: *mut FreeNode = inner.head;
            let mut found: *mut u8 = core::ptr::null_mut();

            while !curr.is_null() {
                let curr_addr = curr as usize;
                let curr_size = (*curr).size;
                let curr_next = (*curr).next;

                if let Some(sum) = curr_addr.checked_add(align - 1) {
                    let aligned_start = sum & !(align - 1);
                    let front_pad = aligned_start - curr_addr;
                    if let Some(needed) = front_pad.checked_add(alloc_size) {
                        if needed <= curr_size {
                            let back_rem = curr_size - needed;
                            let next_after_alloc = if back_rem >= 16 {
                                let back_node = (aligned_start + alloc_size) as *mut FreeNode;
                                (*back_node).size = back_rem;
                                (*back_node).next = curr_next;
                                back_node
                            } else {
                                curr_next
                            };

                            if front_pad >= 16 {
                                (*curr).size = front_pad;
                                (*curr).next = next_after_alloc;
                            } else if prev.is_null() {
                                inner.head = next_after_alloc;
                            } else {
                                (*prev).next = next_after_alloc;
                            }

                            inner.used_bytes = inner.used_bytes.saturating_add(alloc_size);
                            found = aligned_start as *mut u8;
                            break;
                        }
                    }
                }
                prev = curr;
                curr = curr_next;
            }
            found
        };
        self.release();
        result
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ptr.is_null() || layout.size() == 0 {
            return;
        }
        let alloc_size = (layout.size().max(16) + 15) & !15;
        self.acquire();
        unsafe {
            let inner = &mut *self.inner.get();
            Self::insert_free_block_locked(inner, ptr as usize, alloc_size);
            inner.used_bytes = inner.used_bytes.saturating_sub(alloc_size);
        }
        self.release();
    }
}

#[global_allocator]
static GLOBAL_HEAP_ALLOCATOR: LiberateHeapAllocator = LiberateHeapAllocator::new();

struct HalDebugWriter;

impl Write for HalDebugWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        SelectedHal::debug_write_str(s);
        Ok(())
    }
}


#[cfg(not(any(target_arch = "riscv32", target_arch = "s390x", target_arch = "hexagon")))]
mod limine_entry {
    use super::*;
use limine::memmap;
use limine::request::{FramebufferRequest, HhdmRequest, MemmapRequest, StackSizeRequest};
use limine::{BaseRevision, RequestsEndMarker, RequestsStartMarker};

#[used]
#[unsafe(link_section = ".requests_start_marker")]
static _START_MARKER: RequestsStartMarker = RequestsStartMarker::new();

#[used]
#[unsafe(link_section = ".requests")]
#[allow(dead_code)]
static STACK_SIZE_REQUEST: StackSizeRequest = StackSizeRequest::new(0x80000);

#[used]
#[unsafe(link_section = ".requests")]
static BASE_REVISION: BaseRevision = BaseRevision::new();

#[used]
#[unsafe(link_section = ".requests")]
static HHDM_REQUEST: HhdmRequest = HhdmRequest::new();

#[used]
#[unsafe(link_section = ".requests")]
static MEMORY_MAP_REQUEST: MemmapRequest = MemmapRequest::new();

#[used]
#[unsafe(link_section = ".requests")]
static FRAMEBUFFER_REQUEST: FramebufferRequest = FramebufferRequest::new();


const LIMINE_COMMON_MAGIC: [u64; 2] = [0xc7b1_dd30_df4c_8b88, 0x0a82_e883_a194_f07b];

#[repr(C)]
#[allow(dead_code)]
struct RawFirmwareTypeResponse {
    revision: u64,
    firmware_type: u64,
}

#[repr(C)]
struct RawFirmwareTypeRequest {
    id: [u64; 4],
    revision: u64,
    response: core::cell::UnsafeCell<*const RawFirmwareTypeResponse>,
}

// SAFETY: Limine 於進入 _start() 前單執行緒填妥 response，核心啟動後僅作唯讀查詢
unsafe impl Sync for RawFirmwareTypeRequest {}

#[repr(C)]
#[allow(dead_code)]
struct RawEfiSystemTableResponse {
    revision: u64,
    address: *const core::ffi::c_void,
}

#[repr(C)]
struct RawEfiSystemTableRequest {
    id: [u64; 4],
    revision: u64,
    response: core::cell::UnsafeCell<*const RawEfiSystemTableResponse>,
}

unsafe impl Sync for RawEfiSystemTableRequest {}

#[used]
#[unsafe(link_section = ".requests")]
static RAW_FIRMWARE_TYPE_REQ: RawFirmwareTypeRequest = RawFirmwareTypeRequest {
    id: [
        LIMINE_COMMON_MAGIC[0],
        LIMINE_COMMON_MAGIC[1],
        0x8c2f_75d9_0bef_28a8,
        0x7045_a468_8eac_00c3,
    ],
    revision: 0,
    response: core::cell::UnsafeCell::new(core::ptr::null()),
};

#[used]
#[unsafe(link_section = ".requests")]
static RAW_EFI_SYSTBL_REQ: RawEfiSystemTableRequest = RawEfiSystemTableRequest {
    id: [
        LIMINE_COMMON_MAGIC[0],
        LIMINE_COMMON_MAGIC[1],
        0x5ceb_a516_3eaa_f6d6,
        0x0a69_8161_0cf6_5fcc,
    ],
    revision: 0,
    response: core::cell::UnsafeCell::new(core::ptr::null()),
};


#[repr(C)]
#[allow(dead_code)]
struct RawRsdpResponse {
    revision: u64,
    address: *const core::ffi::c_void,
}

#[repr(C)]
struct RawRsdpRequest {
    id: [u64; 4],
    revision: u64,
    response: core::cell::UnsafeCell<*const RawRsdpResponse>,
}

// SAFETY: Limine 於進入 _start() 前單執行緒填妥 response，核心啟動後僅作唯讀查詢
unsafe impl Sync for RawRsdpRequest {}

#[repr(C)]
#[allow(dead_code)]
struct RawDtbResponse {
    revision: u64,
    dtb_ptr: *const core::ffi::c_void,
}

#[repr(C)]
struct RawDtbRequest {
    id: [u64; 4],
    revision: u64,
    response: core::cell::UnsafeCell<*const RawDtbResponse>,
}

unsafe impl Sync for RawDtbRequest {}

#[used]
#[unsafe(link_section = ".requests")]
static RAW_RSDP_REQ: RawRsdpRequest = RawRsdpRequest {
    id: [
        LIMINE_COMMON_MAGIC[0],
        LIMINE_COMMON_MAGIC[1],
        0xc5e7_7b6b_397e_7b43,
        0x2763_7845_accd_cf3c,
    ],
    revision: 0,
    response: core::cell::UnsafeCell::new(core::ptr::null()),
};

#[used]
#[unsafe(link_section = ".requests")]
static RAW_DTB_REQ: RawDtbRequest = RawDtbRequest {
    id: [
        LIMINE_COMMON_MAGIC[0],
        LIMINE_COMMON_MAGIC[1],
        0xb40d_db48_fb54_bac7,
        0x5450_8149_3f81_ffb7,
    ],
    revision: 0,
    response: core::cell::UnsafeCell::new(core::ptr::null()),
};

#[used]
#[unsafe(link_section = ".requests_end_marker")]
static _END_MARKER: RequestsEndMarker = RequestsEndMarker::new();


fn detect_boot_firmware() -> abi::BootFirmwareKind {
    // SAFETY: 透過 volatile 讀取 UnsafeCell 內由 Limine 填寫之回應指標，防止 LTO 將靜態空指標常數摺疊
    unsafe {
        let ft_resp = core::ptr::read_volatile(RAW_FIRMWARE_TYPE_REQ.response.get());
        if !ft_resp.is_null() {
            let ft = core::ptr::read_volatile(core::ptr::addr_of!((*ft_resp).firmware_type));
            return match ft {
                0 => abi::BootFirmwareKind::X86LegacyBios,
                1 => abi::BootFirmwareKind::Uefi32,
                2 => abi::BootFirmwareKind::Uefi64,
                3 => abi::BootFirmwareKind::Sbi,
                _ => abi::BootFirmwareKind::Unknown,
            };
        }

        let efi_resp = core::ptr::read_volatile(RAW_EFI_SYSTBL_REQ.response.get());
        if !efi_resp.is_null() {
            let sys_tbl = core::ptr::read_volatile(core::ptr::addr_of!((*efi_resp).address));
            if !sys_tbl.is_null() {
                return abi::BootFirmwareKind::Uefi64;
            }
        }
    }

    #[cfg(target_arch = "x86_64")]
    {
        abi::BootFirmwareKind::X86LegacyBios
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        abi::BootFirmwareKind::Sbi
    }
}

#[inline]
fn normalize_limine_phys(addr: usize, hhdm_offset: usize) -> Option<u64> {
    if addr == 0 {
        return None;
    }
    if hhdm_offset != 0 && addr >= hhdm_offset {
        Some((addr - hhdm_offset) as u64)
    } else {
        Some(addr as u64)
    }
}

fn collect_acpi_rsdp_phys(hhdm_offset: usize) -> Option<u64> {
    // SAFETY: 透過 volatile 讀取 Limine 填入之 RSDP 回應指標，防止編譯器常數摺疊
    unsafe {
        let resp = core::ptr::read_volatile(RAW_RSDP_REQ.response.get());
        if resp.is_null() {
            return None;
        }
        let ptr = core::ptr::read_volatile(core::ptr::addr_of!((*resp).address));
        normalize_limine_phys(ptr.addr(), hhdm_offset)
    }
}

fn collect_dtb_phys(hhdm_offset: usize) -> Option<u64> {
    // SAFETY: 透過 volatile 讀取 Limine 填入之 DTB 回應指標，防止編譯器常數摺疊
    unsafe {
        let resp = core::ptr::read_volatile(RAW_DTB_REQ.response.get());
        if resp.is_null() {
            return None;
        }
        let ptr = core::ptr::read_volatile(core::ptr::addr_of!((*resp).dtb_ptr));
        normalize_limine_phys(ptr.addr(), hhdm_offset)
    }
}

fn collect_framebuffer(hhdm_offset: usize, memmap_fb_phys: Option<u64>) -> Option<FramebufferInfo> {
    let fb_resp = FRAMEBUFFER_REQUEST.response()?;
    let fb = fb_resp.framebuffers().first().copied()?;

    let fb_virt = fb.address().addr();
    let fb_phys = if let Some(exact_pa) = memmap_fb_phys {
        exact_pa
    } else if hhdm_offset != 0 && fb_virt >= hhdm_offset {
        (fb_virt - hhdm_offset) as u64
    } else {
        fb_virt as u64
    };

    let firmware = detect_boot_firmware();

    let (r_sz, r_sh, g_sz, g_sh, b_sz, b_sh) = if fb.red_mask_size != 0 || fb.green_mask_size != 0 {
        (
            fb.red_mask_size,
            fb.red_mask_shift,
            fb.green_mask_size,
            fb.green_mask_shift,
            fb.blue_mask_size,
            fb.blue_mask_shift,
        )
    } else if fb.bpp == 16 {
        (5, 11, 6, 5, 5, 0)
    } else {
        (8, 16, 8, 8, 8, 0)
    };

    Some(FramebufferInfo {
        phys_addr: fb_phys,
        width: fb.width as u32,
        height: fb.height as u32,
        pitch: fb.pitch as u32,
        bpp: fb.bpp,
        red_mask_size: r_sz,
        red_mask_shift: r_sh,
        green_mask_size: g_sz,
        green_mask_shift: g_sh,
        blue_mask_size: b_sz,
        blue_mask_shift: b_sh,
        firmware,
    })
}

fn classify_font_module_path(path_bytes: &[u8]) -> Option<BootFontRoleHint> {
    let mut i = 0usize;
    while i < path_bytes.len() {
        let rem = &path_bytes[i..];
        if rem.starts_with(b"Inter-Regular.ttf") {
            return Some(BootFontRoleHint::UiSansRegular);
        }
        if rem.starts_with(b"Inter-Bold.ttf") {
            return Some(BootFontRoleHint::UiSansBold);
        }
        if rem.starts_with(b"JetBrainsMono-Regular.ttf") {
            return Some(BootFontRoleHint::MonoRegular);
        }
        if rem.starts_with(b"NotoSansCJK-Regular.ttc") {
            return Some(BootFontRoleHint::CjkSuperOtc);
        }
        i += 1;
    }
    None
}

#[repr(C)]
#[allow(dead_code)]
struct RawLimineFile {
    revision: u64,
    address: *const u8,
    size: u64,
    path: *const u8,
    cmdline: *const u8,
}

#[repr(C)]
#[allow(dead_code)]
struct RawModuleResponse {
    revision: u64,
    module_count: u64,
    modules: *const *const RawLimineFile,
}

#[repr(C)]
struct RawModuleRequest {
    id: [u64; 4],
    revision: u64,
    response: core::cell::UnsafeCell<*const RawModuleResponse>,
}

// SAFETY: Limine 於進入 _start() 前單執行緒填妥 response，核心啟動後僅作唯讀查詢
unsafe impl Sync for RawModuleRequest {}

#[used]
#[unsafe(link_section = ".requests")]
static RAW_MODULE_REQ: RawModuleRequest = RawModuleRequest {
    id: [
        LIMINE_COMMON_MAGIC[0],
        LIMINE_COMMON_MAGIC[1],
        0x3e7e_2797_02be_32af,
        0xca1c_4f3b_d128_0cee,
    ],
    revision: 0,
    response: core::cell::UnsafeCell::new(core::ptr::null()),
};

fn collect_font_modules(hhdm_offset: usize) -> ([BootFontModule; 4], usize) {
    let mut out = [BootFontModule {
        role: BootFontRoleHint::UiSansRegular,
        bytes: &[],
    }; 4];
    let mut count = 0usize;
    // SAFETY: Limine 在跳轉至 _start 前已填入 RAW_MODULE_REQ.response
    let resp_ptr = unsafe { core::ptr::read_volatile(RAW_MODULE_REQ.response.get()) };
    if resp_ptr.is_null() {
        return (out, 0);
    }
    let resp = unsafe { &*resp_ptr };
    if resp.modules.is_null() || resp.module_count == 0 {
        return (out, 0);
    }
    let total = (resp.module_count as usize).min(32);
    let mut i = 0usize;
    while i < total && count < out.len() {
        let f_ptr = unsafe { *resp.modules.add(i) };
        i += 1;
        if f_ptr.is_null() {
            continue;
        }
        let f = unsafe { &*f_ptr };
        if f.path.is_null() || f.address.is_null() || f.size == 0 {
            continue;
        }
        let mut path_len = 0usize;
        while path_len < 256 {
            let b = unsafe { *f.path.add(path_len) };
            if b == 0 {
                break;
            }
            path_len += 1;
        }
        let path_bytes = unsafe { core::slice::from_raw_parts(f.path, path_len) };
        let Some(role) = classify_font_module_path(path_bytes) else {
            continue;
        };
        let len = f.size as usize;
        let addr_val = f.address as usize;
        let virt = if addr_val >= hhdm_offset {
            addr_val
        } else {
            addr_val.saturating_add(hhdm_offset)
        };
        if virt == 0 {
            continue;
        }
        // SAFETY: Limine 保證載入之 boot module 記憶體於整個核心生命週期有效且唯讀
        let slice: &'static [u8] = unsafe { core::slice::from_raw_parts(virt as *const u8, len) };
        out[count] = BootFontModule { role, bytes: slice };
        count += 1;
    }
    (out, count)
}

fn is_recovery_img_module(path_bytes: &[u8]) -> bool {
    let Ok(s) = core::str::from_utf8(path_bytes) else {
        return false;
    };
    let Some(leaf) = s.trim().rsplit(['/', ':']).next() else {
        return false;
    };
    leaf.eq_ignore_ascii_case("recovery.img")
}

fn extract_lbp_leaf_filename(path_bytes: &[u8]) -> Option<&str> {
    let s = core::str::from_utf8(path_bytes).ok()?.trim();
    let leaf = s.rsplit(['/', ':']).next()?;
    if leaf.len() < 5 || leaf.len() > 39 {
        return None;
    }
    let ext = &leaf[leaf.len() - 4..];
    if ext.eq_ignore_ascii_case(".lbp") {
        Some(leaf)
    } else {
        None
    }
}

fn collect_and_register_package_modules(hhdm_offset: usize) -> usize {
    // SAFETY: Limine 在跳轉至 _start 前已填入 RAW_MODULE_REQ.response
    let resp_ptr = unsafe { core::ptr::read_volatile(RAW_MODULE_REQ.response.get()) };
    if resp_ptr.is_null() {
        return 0;
    }
    let resp = unsafe { &*resp_ptr };
    if resp.modules.is_null() || resp.module_count == 0 {
        return 0;
    }
    let total = (resp.module_count as usize).min(32);
    let mut staged = 0usize;
    let mut i = 0usize;
    while i < total {
        let f_ptr = unsafe { *resp.modules.add(i) };
        i += 1;
        if f_ptr.is_null() {
            continue;
        }
        let f = unsafe { &*f_ptr };
        if f.path.is_null() || f.address.is_null() || f.size == 0 {
            continue;
        }
        let mut path_len = 0usize;
        while path_len < 256 {
            let b = unsafe { *f.path.add(path_len) };
            if b == 0 {
                break;
            }
            path_len += 1;
        }
        let path_bytes = unsafe { core::slice::from_raw_parts(f.path, path_len) };
        let is_rec_img = is_recovery_img_module(path_bytes);
        let leaf_lbp = if is_rec_img {
            None
        } else {
            extract_lbp_leaf_filename(path_bytes)
        };
        if !is_rec_img && leaf_lbp.is_none() {
            continue;
        }
        let len = f.size as usize;
        let addr_val = f.address as usize;
        let virt = if addr_val >= hhdm_offset {
            addr_val
        } else {
            addr_val.saturating_add(hhdm_offset)
        };
        if virt == 0 {
            continue;
        }
        // SAFETY: Limine 保證載入之 boot module 記憶體於整個核心生命週期有效且唯讀（且已標為 KernelAndModules）
        let slice: &'static [u8] = unsafe { core::slice::from_raw_parts(virt as *const u8, len) };
        if is_rec_img {
            if kernel_core::register_boot_recovery_image(slice).is_ok() {
                staged += 1;
            }
        } else if let Some(leaf_name) = leaf_lbp {
            if kernel_core::register_boot_lbp_module(leaf_name, slice) {
                staged += 1;
            }
        }
    }
    staged
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    SelectedHal::early_init();

    black_box(&_START_MARKER);
    black_box(&RAW_FIRMWARE_TYPE_REQ);
    black_box(&RAW_EFI_SYSTBL_REQ);
    black_box(&RAW_RSDP_REQ);
    black_box(&RAW_DTB_REQ);
    black_box(&RAW_MODULE_REQ);
    black_box(&_END_MARKER);

    let rev_ok = BASE_REVISION.is_supported()
        || matches!(BASE_REVISION.actual_revision(), Some(2..=6));
    assert!(
        rev_ok,
        "Unsupported Limine base revision: {:?}",
        BASE_REVISION.actual_revision()
    );

    let hhdm_offset = HHDM_REQUEST
        .response()
        .expect("Limine HHDM response missing")
        .offset as usize;

    let mm_resp = MEMORY_MAP_REQUEST
        .response()
        .expect("Limine Memmap response missing");

    let mut regions = [PhysMemRegion {
        base: 0,
        len: 0,
        kind: PhysRegionKind::Reserved,
    }; MAX_BOOT_MEM_REGIONS];
    let mut region_count = 0usize;
    let mut memmap_fb_phys: Option<u64> = None;

    for entry in mm_resp.entries() {
        if entry.type_ == memmap::MEMMAP_FRAMEBUFFER && memmap_fb_phys.is_none() {
            memmap_fb_phys = Some(entry.base);
        }
        if region_count >= MAX_BOOT_MEM_REGIONS {
            break;
        }
        let kind = if entry.type_ == memmap::MEMMAP_USABLE {
            PhysRegionKind::Usable
        } else if entry.type_ == memmap::MEMMAP_BOOTLOADER_RECLAIMABLE {
            PhysRegionKind::BootloaderReclaimable
        } else if entry.type_ == memmap::MEMMAP_ACPI_RECLAIMABLE {
            PhysRegionKind::AcpiReclaimable
        } else if entry.type_ == memmap::MEMMAP_EXECUTABLE_AND_MODULES {
            PhysRegionKind::KernelAndModules
        } else if entry.type_ == memmap::MEMMAP_FRAMEBUFFER {
            PhysRegionKind::Framebuffer
        } else {
            PhysRegionKind::Reserved
        };

        regions[region_count] = PhysMemRegion {
            base: entry.base,
            len: entry.length,
            kind,
        };
        region_count += 1;
    }

    // 按全機可用實體 RAM 比例動態劃撥 Kernel Heap（低端舊機自動收斂、現代大記憶體裝置自動擴容至最高 128 MiB）
    let mut total_usable_bytes: u64 = 0;
    let mut best_idx: Option<usize> = None;
    let mut best_len: u64 = 0;
    for idx in 0..region_count {
        if regions[idx].kind == PhysRegionKind::Usable {
            total_usable_bytes = total_usable_bytes.saturating_add(regions[idx].len);
            if regions[idx].len > best_len {
                best_len = regions[idx].len;
                best_idx = Some(idx);
            }
        }
    }
    if let Some(bidx) = best_idx {
        let min_heap: u64 = 2 * 1024 * 1024;
        let max_heap: u64 = 128 * 1024 * 1024;
        let mut target_heap = (total_usable_bytes / 8).clamp(min_heap, max_heap);
        let max_from_best = (best_len / 2) & !0xFFF;
        if target_heap > max_from_best {
            target_heap = max_from_best;
        }
        target_heap &= !0xFFF;

        if target_heap >= 256 * 1024 {
            let reg_base = regions[bidx].base;
            let reg_end = reg_base.saturating_add(regions[bidx].len);
            let heap_phys_end = reg_end & !0xFFF;
            let heap_phys_base = heap_phys_end.saturating_sub(target_heap) & !0xFFF;
            let actual_heap_len = heap_phys_end.saturating_sub(heap_phys_base);

            if heap_phys_base >= reg_base && actual_heap_len >= 256 * 1024 {
                let remain_front = heap_phys_base - reg_base;
                let reserved_tail = reg_end - heap_phys_base;
                if remain_front == 0 {
                    regions[bidx].len = reserved_tail;
                    regions[bidx].kind = PhysRegionKind::KernelAndModules;
                } else {
                    regions[bidx].len = remain_front;
                    if region_count < MAX_BOOT_MEM_REGIONS {
                        let mut k = region_count;
                        while k > bidx + 1 {
                            regions[k] = regions[k - 1];
                            k -= 1;
                        }
                        regions[bidx + 1] = PhysMemRegion {
                            base: heap_phys_base,
                            len: reserved_tail,
                            kind: PhysRegionKind::KernelAndModules,
                        };
                        region_count += 1;
                    }
                }
                let heap_virt = hhdm_offset.saturating_add(heap_phys_base as usize) as *mut u8;
                // SAFETY: 該實體區段已由 Usable 切離並標為 KernelAndModules，透過 Limine HHDM 線性映射獨佔讀寫
                unsafe {
                    GLOBAL_HEAP_ALLOCATOR.init_primary(heap_virt, actual_heap_len as usize);
                }
            }
        }
    }

    let fb_info = collect_framebuffer(hhdm_offset, memmap_fb_phys);
    let (font_mods, font_mod_cnt) = collect_font_modules(hhdm_offset);
    let _staged_pkgs = collect_and_register_package_modules(hhdm_offset);

    let handoff = BootHandOff {
        protocol: BootProtocolKind::Limine,
        io_bus_hint: BootIoBusHint::AutoProbe,
        phys_strategy: PhysAccessStrategy::LinearHhdm {
            base_offset: hhdm_offset,
        },
        memory_map: &regions[..region_count],
        framebuffer: fb_info,
        acpi_rsdp_phys: collect_acpi_rsdp_phys(hhdm_offset),
        dtb_phys: collect_dtb_phys(hhdm_offset),
        font_modules: &font_mods[..font_mod_cnt],
        package_modules: &[],
    };

    kernel_core::kernel_main::<SelectedHal>(&handoff)
}

}

#[panic_handler]
fn rust_panic(info: &PanicInfo) -> ! {
    let mut w = HalDebugWriter;
    let _ = write!(w, "\n[PANIC] ");
    if let Some(loc) = info.location() {
        let _ = write!(w, "{}:{}: ", loc.file(), loc.line());
    }
    let _ = writeln!(w, "{}", info.message());
    SelectedHal::debug_write_str("[PANIC] Entering kernel fatal error screen...\n");
    kernel_core::crash_screen::trigger_kernel_panic_screen::<SelectedHal>();
}


#[cfg(all(target_arch = "riscv32", target_os = "none"))]
mod rv32_boot {
    use super::GLOBAL_HEAP_ALLOCATOR;
    use core::arch::global_asm;
    use kernel_hal::arch::riscv32::Riscv32Hal;
    use kernel_hal::{
        ArchHal, BootFontModule, BootFontRoleHint, BootHandOff, BootIoBusHint,
        BootPackageModule, BootProtocolKind, PhysAccessStrategy, PhysMemRegion, PhysRegionKind,
    };

    const RV32_HEAP_VADDR: usize = 0xC140_0000;
    const RV32_HEAP_BYTES: usize = 8 * 1024 * 1024; // 8 MiB (0x8140_0000..0x81C0_0000)

    unsafe extern "C" {
        static _kernel_virt_end: u8;
    }

    global_asm!(
        ".section .text.boot, \"ax\"",
        ".global _start",
        "_start:",
        "    .option push",
        "    .option norelax",
        "    mv   s0, a0",                    // 保存 hart_id
        "    mv   s1, a1",                    // 保存 dtb_phys
        "    csrw sie, zero",
        "    csrw sip, zero",
        "    lui  t0, 0x10000",               // 早期 NS16550a 實體 UART0 標記 'R'
        "    li   t1, 0x52",
        "    sb   t1, 0(t0)",
        // 清零 .bss (換算 VMA 0xC04x -> PA 0x804x)
        "    lui  t2, 0x40000",
        "    lui  t0, %hi(__bss_start)",
        "    addi t0, t0, %lo(__bss_start)",
        "    sub  t0, t0, t2",
        "    lui  t1, %hi(__bss_end)",
        "    addi t1, t1, %lo(__bss_end)",
        "    sub  t1, t1, t2",
        "    bgeu t0, t1, 2f",
        "1:  sw   zero, 0(t0)",
        "    addi t0, t0, 4",
        "    bltu t0, t1, 1b",
        "2:",
        // 建立臨時 Sv32 啟動根頁表 (_rv32_boot_root_pt)
        "    lui  t0, %hi(_rv32_boot_root_pt)",
        "    addi t0, t0, %lo(_rv32_boot_root_pt)",
        "    sub  t0, t0, t2",                // t0 = PA(_rv32_boot_root_pt)
        // 臨時映射 UART0 4MiB megapage (VA=PA=0x1000_0000, PDE[64], offset=256)
        "    lui  t3, 0x04000",
        "    ori  t3, t3, 0xCF",
        "    sw   t3, 256(t0)",
        // 映射 6 x 4MiB (0x8040_0000..0x81C0_0000)：Identity PDE[513..=518] 與高半核 PDE[769..=774]
        "    li   t4, 2052",                  // 513 * 4
        "    add  t4, t0, t4",
        "    li   t5, 3076",                  // 769 * 4
        "    add  t5, t0, t5",
        "    lui  t3, 0x20100",
        "    ori  t3, t3, 0xCF",              // ((0x8040_0000 >> 22) << 20) | V|R|W|X|A|D
        "    lui  t6, 0x00100",               // 每 4MiB PPN[1] 增量
        "    li   t1, 6",
        "3:  sw   t3, 0(t4)",
        "    sw   t3, 0(t5)",
        "    addi t4, t4, 4",
        "    addi t5, t5, 4",
        "    add  t3, t3, t6",
        "    addi t1, t1, -1",
        "    bnez t1, 3b",
        // 開啟 Sv32 分頁 (MODE=1 << 31)
        "    srli t2, t0, 12",
        "    lui  t3, 0x80000",
        "    or   t2, t2, t3",
        "    csrw satp, t2",
        "    sfence.vma zero, zero",
        // Sv32 已啟用標記 'S'
        "    lui  t0, 0x10000",
        "    li   t1, 0x53",
        "    sb   t1, 0(t0)",
        // 跳躍進入高半核 0xC040_xxxx
        "    lui  t0, %hi(_rv32_high_half_entry)",
        "    addi t0, t0, %lo(_rv32_high_half_entry)",
        "    jr   t0",
        "    .option pop",

        ".section .text",
        ".global _rv32_high_half_entry",
        "_rv32_high_half_entry:",
        "    lui  sp, %hi(_rv32_boot_stack_top)",
        "    addi sp, sp, %lo(_rv32_boot_stack_top)",
        "    mv   a0, s0",
        "    mv   a1, s1",
        "    call rv32_rust_entry",
        "4:  wfi",
        "    j    4b",

        ".section .bss.boot, \"aw\", @nobits",
        ".balign 4096",
        "_rv32_boot_root_pt:",
        "    .space 4096",
        ".balign 16",
        "_rv32_boot_stack:",
        "    .space 524288",
        "_rv32_boot_stack_top:",
    );


    fn rd_u32_le(buf: &[u8], off: usize) -> u32 {
        u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
    }

    fn write_dec_u32(mut v: u32) {
        let mut tmp = [0u8; 10];
        let mut n = 0usize;
        if v == 0 {
            Riscv32Hal::debug_write_str("0");
            return;
        }
        while v > 0 {
            tmp[n] = b'0' + (v % 10) as u8;
            v /= 10;
            n += 1;
        }
        let mut out = [0u8; 10];
        for i in 0..n {
            out[i] = tmp[n - 1 - i];
        }
        if let Ok(s) = core::str::from_utf8(&out[..n]) {
            Riscv32Hal::debug_write_str(s);
        }
    }

    fn load_rv32_bootpack(
        font_out: &mut [BootFontModule; 4],
        pkg_out: &mut [BootPackageModule<'static>; kernel_core::shell_boot::MAX_BOOT_LBP_MODULES],
    ) -> (usize, usize, u32) {
        // SAFETY: VA 0xCC00_0000..0xCE00_0000 已於 RV32_KERNEL_ROOT_PT 映射為唯讀 32 MiB 視窗，
        // 對應 PA 0x8C00_0000..0x8E00_0000 且自 Usable RAM 切離，整個核心生命週期唯讀不變。
        let window: &'static [u8] = unsafe {
            let ptr: *const u8 = core::ptr::with_exposed_provenance(
                kernel_hal::arch::riscv32::BOOTPACK_VADDR,
            );
            core::slice::from_raw_parts(ptr, kernel_hal::arch::riscv32::BOOTPACK_MAX_BYTES)
        };
        if &window[0..4] != b"LBPK" || rd_u32_le(window, 4) != 1 {
            return (0, 0, 0);
        }
        let count = rd_u32_le(window, 8) as usize;
        let total = rd_u32_le(window, 12) as usize;
        if count > 16 || total < 16 || total > window.len() {
            return (0, 0, 0);
        }
        let table_end = 16 + count * 80;
        if table_end > total {
            return (0, 0, 0);
        }
        let mut fcnt = 0usize;
        let mut pcnt = 0usize;
        for i in 0..count {
            let base = 16 + i * 80;
            let kind = rd_u32_le(window, base);
            let off = rd_u32_le(window, base + 4) as usize;
            let sz = rd_u32_le(window, base + 8) as usize;
            let nlen = (rd_u32_le(window, base + 12) as usize).min(64);
            let Some(end) = off.checked_add(sz) else {
                continue;
            };
            if off < table_end || end > total {
                continue;
            }
            let payload: &'static [u8] = &window[off..end];
            match kind {
                1 | 2 | 3 | 4 if fcnt < font_out.len() => {
                    let role = match kind {
                        1 => BootFontRoleHint::UiSansRegular,
                        2 => BootFontRoleHint::UiSansBold,
                        3 => BootFontRoleHint::MonoRegular,
                        _ => BootFontRoleHint::CjkSuperOtc,
                    };
                    font_out[fcnt] = BootFontModule { role, bytes: payload };
                    fcnt += 1;
                }
                10 if pcnt < pkg_out.len() => {
                    if let Ok(name) = core::str::from_utf8(&window[base + 16..base + 16 + nlen]) {
                        pkg_out[pcnt] = BootPackageModule { name, bytes: payload };
                        pcnt += 1;
                    }
                }
                _ => {}
            }
        }
        (fcnt, pcnt, total as u32)
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn rv32_rust_entry(hart_id: u32, dtb_phys: u32) -> ! {
        Riscv32Hal::set_boot_info(hart_id, dtb_phys as u64);
        // 切換至正式高半核 RV32_KERNEL_ROOT_PT（自動卸載臨時 Identity Map 與 PDE[64]）
        Riscv32Hal::early_init();
        Riscv32Hal::init_trap_handling();

        let kend = core::ptr::addr_of!(_kernel_virt_end) as usize;
        Riscv32Hal::debug_write_str("\n[KERNEL] Microkernel v0.1 booting on arch: riscv32 (proto=OpenSBI-FDT, bus=AutoProbe)\n");
        if kend > RV32_HEAP_VADDR {
            Riscv32Hal::debug_write_str("[PANIC] RV32 kernel image exceeds 0xC140_0000 heap base!\n");
            loop {
                Riscv32Hal::wait_for_interrupt();
            }
        }

        // SAFETY: 0xC140_0000..0xC1C0_0000 (PA 0x8140_0000..0x81C0_0000) 已於 Sv32 映射並自 Usable 切離
        unsafe {
            GLOBAL_HEAP_ALLOCATOR.init_primary(RV32_HEAP_VADDR as *mut u8, RV32_HEAP_BYTES);
        }

        let mut font_mods = [BootFontModule {
            role: BootFontRoleHint::UiSansRegular,
            bytes: &[],
        }; 4];
        let mut pkg_mods = [BootPackageModule {
            name: "",
            bytes: &[],
        }; kernel_core::shell_boot::MAX_BOOT_LBP_MODULES];
        let (font_cnt, pkg_cnt, bp_bytes) = load_rv32_bootpack(&mut font_mods, &mut pkg_mods);
        if font_cnt > 0 || pkg_cnt > 0 {
            Riscv32Hal::debug_write_str("[BOOTPACK] LBPK mounted @ 0xCC00_0000 (PA 0x8C00_0000) | bytes=");
            write_dec_u32(bp_bytes);
            Riscv32Hal::debug_write_str(" | fonts=");
            write_dec_u32(font_cnt as u32);
            Riscv32Hal::debug_write_str(" | pkgs=");
            write_dec_u32(pkg_cnt as u32);
            Riscv32Hal::debug_write_str("\n");
        }

        let regions = [
            PhysMemRegion {
                base: 0x8000_0000,
                len: 0x01C0_0000, // OpenSBI + Kernel + 8MiB Heap (0x8000_0000..0x81C0_0000)
                kind: PhysRegionKind::KernelAndModules,
            },
            PhysMemRegion {
                base: 0x81C0_0000,
                len: 0x0A40_0000, // 164 MiB 可用實體 RAM (0x81C0_0000..0x8C00_0000)
                kind: PhysRegionKind::Usable,
            },
            PhysMemRegion {
                base: 0x8C00_0000,
                len: 0x0200_0000, // 32 MiB 唯讀啟動包視窗 (0x8C00_0000..0x8E00_0000)
                kind: PhysRegionKind::KernelAndModules,
            },
            PhysMemRegion {
                base: 0x8E00_0000,
                len: 0x0200_0000, // 32 MiB 頂部保留保護 OpenSBI DTB (0x8E00_0000..0x9000_0000)
                kind: PhysRegionKind::Reserved,
            },
        ];
        let handoff = BootHandOff {
            protocol: BootProtocolKind::FdtDirect,
            io_bus_hint: BootIoBusHint::AutoProbe,
            phys_strategy: PhysAccessStrategy::ScopedFixmap { slots_per_cpu: 4 },
            memory_map: &regions,
            framebuffer: None,
            acpi_rsdp_phys: None,
            dtb_phys: Some(dtb_phys as u64),
            font_modules: &font_mods[..font_cnt],
            package_modules: &pkg_mods[..pkg_cnt],
        };
        kernel_core::kernel_main::<Riscv32Hal>(&handoff)
    }
}

#[cfg(all(target_arch = "s390x", target_os = "none"))]
mod s390x_boot {
    use super::GLOBAL_HEAP_ALLOCATOR;
    use core::arch::global_asm;
    use kernel_hal::arch::s390x::{
        init_and_enable_kernel_dat, sclp_detect_ram_bytes, sclp_init_console, S390xHal,
    };
    use kernel_hal::{
        carve_lowcore_reserved, ArchHal, BootFontModule, BootFontRoleHint, BootHandOff,
        BootIoBusHint, BootPackageModule, BootProtocolKind, PhysAccessStrategy, PhysMemRegion,
        PhysRegionKind,
    };

    const S390X_HEAP_SIZE: usize = 32 * 1024 * 1024; // 32 MiB 核心動態堆積（支援思源黑體 CJK 與多視窗快取）
    const S390X_BOOTPACK_PADDR: usize = 0x0C00_0000; // 192 MiB 處唯讀 LBPK 啟動包視窗
    const S390X_BOOTPACK_MAX_BYTES: usize = 0x0200_0000; // 32 MiB 上限 (0x0C00_0000..0x0E00_0000)

    #[inline]
    fn rd_u32_le(buf: &[u8], off: usize) -> u32 {
        u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
    }

    fn write_dec_u32(mut v: u32) {
        if v == 0 {
            S390xHal::debug_write_str("0");
            return;
        }
        let mut tmp = [0u8; 10];
        let mut n = 0usize;
        while v > 0 {
            tmp[n] = b'0' + (v % 10) as u8;
            v /= 10;
            n += 1;
        }
        let mut out = [0u8; 10];
        for i in 0..n {
            out[i] = tmp[n - 1 - i];
        }
        if let Ok(s) = core::str::from_utf8(&out[..n]) {
            S390xHal::debug_write_str(s);
        }
    }

    fn load_s390x_bootpack(
        ram_bytes: u64,
        font_out: &mut [BootFontModule; 4],
        pkg_out: &mut [BootPackageModule<'static>; kernel_core::shell_boot::MAX_BOOT_LBP_MODULES],
    ) -> (usize, usize, u32) {
        let bp_end = (S390X_BOOTPACK_PADDR + S390X_BOOTPACK_MAX_BYTES) as u64;
        if ram_bytes < bp_end {
            return (0, 0, 0);
        }
        // SAFETY: 0..ram_bytes 已於 s390x DAT 建立 1:1 映射；若存在 LBPK 將於下方自 PMM Usable 區切離
        let window: &'static [u8] = unsafe {
            let ptr: *const u8 = core::ptr::with_exposed_provenance(S390X_BOOTPACK_PADDR);
            core::slice::from_raw_parts(ptr, S390X_BOOTPACK_MAX_BYTES)
        };
        if &window[0..4] != b"LBPK" || rd_u32_le(window, 4) != 1 {
            return (0, 0, 0);
        }
        let count = rd_u32_le(window, 8) as usize;
        let total = rd_u32_le(window, 12) as usize;
        if count > 16 || total < 16 || total > window.len() {
            return (0, 0, 0);
        }
        let table_end = 16 + count * 80;
        if table_end > total {
            return (0, 0, 0);
        }
        let mut fcnt = 0usize;
        let mut pcnt = 0usize;
        for i in 0..count {
            let base = 16 + i * 80;
            let kind = rd_u32_le(window, base);
            let off = rd_u32_le(window, base + 4) as usize;
            let sz = rd_u32_le(window, base + 8) as usize;
            let nlen = (rd_u32_le(window, base + 12) as usize).min(64);
            let Some(end) = off.checked_add(sz) else {
                continue;
            };
            if off < table_end || end > total {
                continue;
            }
            let payload: &'static [u8] = &window[off..end];
            match kind {
                1 | 2 | 3 | 4 if fcnt < font_out.len() => {
                    let role = match kind {
                        1 => BootFontRoleHint::UiSansRegular,
                        2 => BootFontRoleHint::UiSansBold,
                        3 => BootFontRoleHint::MonoRegular,
                        _ => BootFontRoleHint::CjkSuperOtc,
                    };
                    font_out[fcnt] = BootFontModule { role, bytes: payload };
                    fcnt += 1;
                }
                10 if pcnt < pkg_out.len() => {
                    if let Ok(name) = core::str::from_utf8(&window[base + 16..base + 16 + nlen]) {
                        pkg_out[pcnt] = BootPackageModule { name, bytes: payload };
                        pcnt += 1;
                    }
                }
                _ => {}
            }
        }
        (fcnt, pcnt, total as u32)
    }

    global_asm!(
        ".section .text.boot, \"ax\"",
        ".balign 8",
        ".global _start",
        "_start:",
        // 設定 512 KiB 啟動堆疊（s390x ABI 預留 160-byte register save area）
        "larl %r15, _s390x_boot_stack_top",
        "aghi %r15, -160",
        "xgr  %r0, %r0",
        "stg  %r0, 0(%r15)",
        // 清零 .bss 段（4KB 對齊，8-byte 步進）
        "larl %r2, __bss_start",
        "larl %r3, __bss_end",
        "1:",
        "clgr %r2, %r3",
        "jhe  2f",
        "stg  %r0, 0(%r2)",
        "aghi %r2, 8",
        "j    1b",
        "2:",
        "brasl %r14, s390x_rust_entry",
        "3:",
        "j    3b",

        ".section .bss.boot, \"aw\", @nobits",
        ".balign 4096",
        "_s390x_boot_stack:",
        ".space 524288",
        "_s390x_boot_stack_top:",
    );

    unsafe extern "C" {
        static _kernel_phys_start: u8;
        static _kernel_phys_end: u8;
    }

    #[unsafe(no_mangle)]
    extern "C" fn s390x_rust_entry() -> ! {
        sclp_init_console();
        S390xHal::debug_write_str("\n[S390X-IPL] Liberate Microkernel z/Architecture ignition OK.\n");

        let ram_bytes = sclp_detect_ram_bytes().min(512 * 1024 * 1024);
        S390xHal::init_trap_handling();
        init_and_enable_kernel_dat(ram_bytes);
        S390xHal::debug_write_str("[S390X-DAT] Format-0 3-level 4 KiB DAT enabled.\n");

        let kern_start = core::ptr::addr_of!(_kernel_phys_start) as u64;
        let kern_end = ((core::ptr::addr_of!(_kernel_phys_end) as u64) + 0xFFF) & !0xFFF;
        let heap_base = (kern_end + 0xFFFFF) & !0xFFFFF; // 1 MiB 對齊
        let heap_end = heap_base + (S390X_HEAP_SIZE as u64);

        // SAFETY: heap_base..heap_end 位於 1:1 映射之可用實體 RAM，且早於核心分配前獨佔初始化
        unsafe {
            GLOBAL_HEAP_ALLOCATOR.init_primary(core::ptr::with_exposed_provenance_mut::<u8>(heap_base as usize), S390X_HEAP_SIZE);
        }

        // 切離 LowCore (0x0000..0x2000)、核心映像與堆積，保留其餘可用實體頁給 PMM
        let mut raw_regions = [PhysMemRegion {
            base: 0,
            len: 0,
            kind: PhysRegionKind::Reserved,
        }; 8];
        let mut raw_cnt = 0usize;

        // 0x0000 .. kern_start（含 LowCore 0x0000..0x2000，稍後由 carve_lowcore_reserved 精確切離）
        raw_regions[raw_cnt] = PhysMemRegion {
            base: 0,
            len: kern_start,
            kind: PhysRegionKind::Usable,
        };
        raw_cnt += 1;

        // 核心映像 + 8 MiB Heap 區間
        raw_regions[raw_cnt] = PhysMemRegion {
            base: kern_start,
            len: heap_end.saturating_sub(kern_start),
            kind: PhysRegionKind::KernelAndModules,
        };
        raw_cnt += 1;

        let mut font_mods = [BootFontModule {
            role: BootFontRoleHint::UiSansRegular,
            bytes: &[],
        }; 4];
        let mut pkg_mods = [BootPackageModule {
            name: "",
            bytes: &[],
        }; kernel_core::shell_boot::MAX_BOOT_LBP_MODULES];
        let (font_cnt, pkg_cnt, bp_bytes) =
            load_s390x_bootpack(ram_bytes, &mut font_mods, &mut pkg_mods);
        if font_cnt > 0 || pkg_cnt > 0 {
            S390xHal::debug_write_str("[BOOTPACK] LBPK mounted @ 0x0C00_0000 | bytes=");
            write_dec_u32(bp_bytes);
            S390xHal::debug_write_str(" | fonts=");
            write_dec_u32(font_cnt as u32);
            S390xHal::debug_write_str(" | pkgs=");
            write_dec_u32(pkg_cnt as u32);
            S390xHal::debug_write_str("\n");
        }

        // Heap 之後至 RAM 尾端（若 0x0C00_0000 掛載了 LBPK 啟動包則切離 32 MiB 唯讀視窗）
        let bp_base = S390X_BOOTPACK_PADDR as u64;
        let bp_win_end = (S390X_BOOTPACK_PADDR + S390X_BOOTPACK_MAX_BYTES) as u64;
        if bp_bytes > 0 && ram_bytes >= bp_win_end && bp_base > heap_end {
            raw_regions[raw_cnt] = PhysMemRegion {
                base: heap_end,
                len: bp_base - heap_end,
                kind: PhysRegionKind::Usable,
            };
            raw_cnt += 1;
            raw_regions[raw_cnt] = PhysMemRegion {
                base: bp_base,
                len: S390X_BOOTPACK_MAX_BYTES as u64,
                kind: PhysRegionKind::KernelAndModules,
            };
            raw_cnt += 1;
            if ram_bytes > bp_win_end {
                raw_regions[raw_cnt] = PhysMemRegion {
                    base: bp_win_end,
                    len: ram_bytes - bp_win_end,
                    kind: PhysRegionKind::Usable,
                };
                raw_cnt += 1;
            }
        } else if ram_bytes > heap_end {
            raw_regions[raw_cnt] = PhysMemRegion {
                base: heap_end,
                len: ram_bytes - heap_end,
                kind: PhysRegionKind::Usable,
            };
            raw_cnt += 1;
        }

        let mut carved = [PhysMemRegion {
            base: 0,
            len: 0,
            kind: PhysRegionKind::Reserved,
        }; 16];
        let carved_cnt = carve_lowcore_reserved(&raw_regions[..raw_cnt], 0x2000, &mut carved);

        let handoff = BootHandOff {
            protocol: BootProtocolKind::S390Ipl,
            io_bus_hint: BootIoBusHint::S390ChannelCcw,
            phys_strategy: PhysAccessStrategy::LinearHhdm { base_offset: 0 },
            memory_map: &carved[..carved_cnt],
            framebuffer: None,
            acpi_rsdp_phys: None,
            dtb_phys: None,
            font_modules: &font_mods[..font_cnt],
            package_modules: &pkg_mods[..pkg_cnt],
        };

        kernel_core::kernel_main::<S390xHal>(&handoff)
    }
}

#[cfg(all(target_arch = "hexagon", target_os = "none"))]
mod hexagon_boot {
    use super::GLOBAL_HEAP_ALLOCATOR;
    use core::arch::global_asm;
    use kernel_hal::arch::hexagon::HexagonHal;
    use kernel_hal::{
        ArchHal, BootFontModule, BootFontRoleHint, BootHandOff, BootIoBusHint,
        BootPackageModule, BootProtocolKind, PhysAccessStrategy, PhysMemRegion, PhysRegionKind,
    };

    const HEX_HEAP_VADDR: usize = 0xC180_0000;
    const HEX_HEAP_BYTES: usize = 32 * 1024 * 1024; // 32 MiB (PA 0x0180_0000..0x0380_0000)

    unsafe extern "C" {
        static _kernel_virt_end: u8;
    }

    global_asm!(
        ".section .text.boot, \"ax\"",
        ".balign 4",
        ".global _start",
        "_start:",
        "    r0 = #0",
        "    ssr = r0",
        "    imask = r0",
        "    r0 = #0x40",
        "    syscfg = r0",
        "    isync",
        "    r0 = ##0x10000000",
        // PL011 標準早期初始化：停用 -> 遮蔽/清中斷 -> 設除數與 8N1+FIFO -> 啟用 UARTEN|TXE|RXE
        "    r1 = #0",
        "    memw(r0 + #0x30) = r1",
        "    memw(r0 + #0x38) = r1",
        "    r1 = ##0x07FF",
        "    memw(r0 + #0x44) = r1",
        "    r1 = #1",
        "    memw(r0 + #0x24) = r1",
        "    r1 = #0",
        "    memw(r0 + #0x28) = r1",
        "    r1 = #0x70",
        "    memw(r0 + #0x2C) = r1",
        "    r1 = ##0x0301",
        "    memw(r0 + #0x30) = r1",
        "    r1 = #0x48",
        "    memw(r0 + #0) = r1",
        "    r2 = ##__bss_start_pa",
        "    r3 = ##__bss_end_pa",
        "    r4 = #0",
        "1:",
        "    p0 = cmp.gtu(r3, r2)",
        "    if (!p0) jump 2f",
        "    memw(r2 + #0) = r4",
        "    r2 = add(r2, #4)",
        "    jump 1b",
        "2:",
        // Wired TLB[0..15]: 16 x 16 MiB 高半核視窗 VA 0xC000_0000..0xCFFF_FFFF -> PA 0x0000_0000..0x0FFF_FFFF
        "    r0 = ##0xE7000040",
        "    r1 = ##0xC00C0000",
        "    r2 = #0",
        "    r3 = ##0x00002000",
        "    r4 = ##0x00001000",
        "3:",
        "    {{ tlbw(r1:0, r2) }}",
        "    r0 = add(r0, r3)",
        "    r1 = add(r1, r4)",
        "    r2 = add(r2, #1)",
        "    p0 = cmp.gtu(r2, #15)",
        "    if (!p0) jump 3b",
        // Wired TLB[16..19]: PL011, QTimer-AC, L2VIC, QTimer-View0 @ 0xFF70_0000..0xFF70_3FFF
        "    r0 = ##0x64020001",
        "    r1 = ##0xC00FF700",
        "    r2 = #16",
        "    {{ tlbw(r1:0, r2) }}",
        "    r0 = ##0x641F9201",
        "    r1 = ##0xC00FF701",
        "    r2 = #17",
        "    {{ tlbw(r1:0, r2) }}",
        "    r0 = ##0x641F9221",
        "    r1 = ##0xC00FF702",
        "    r2 = #18",
        "    {{ tlbw(r1:0, r2) }}",
        "    r0 = ##0x641F9243",
        "    r1 = ##0xC00FF703",
        "    r2 = #19",
        "    {{ tlbw(r1:0, r2) }}",
        // 清空 TLB[20..127] 並於 TLB[23] 暫掛 .text.boot 單頁 Identity Map (VA=PA=0x0010_0000)
        "    r0 = #0",
        "    r1 = #0",
        "    r2 = #20",
        "4:",
        "    {{ tlbw(r1:0, r2) }}",
        "    r2 = add(r2, #1)",
        "    p0 = cmp.gtu(r2, #127)",
        "    if (!p0) jump 4b",
        "    r0 = ##0xE7000201",
        "    r1 = ##0xC0000100",
        "    r2 = #23",
        "    {{ tlbw(r1:0, r2) }}",
        "    isync",
        "    r0 = #0x41",
        "    syscfg = r0",
        "    isync",
        "    r5 = ##_hex_high_half_entry",
        "    jumpr r5",

        ".section .text",
        ".balign 4",
        ".global _hex_high_half_entry",
        "_hex_high_half_entry:",
        "    r0 = #0",
        "    r1 = #0",
        "    r2 = #23",
        "    {{ tlbw(r1:0, r2) }}",
        "    isync",
        "    r0 = ##0xFF700000",
        "    r1 = #0x58",
        "    memw(r0 + #0) = r1",
        "    r29 = ##_hex_boot_stack_top",
        "    r29 = and(r29, #-16)",
        "    r30 = #0",
        "    call hexagon_rust_entry",
        "5:  jump 5b",

        ".section .bss.boot, \"aw\", @nobits",
        ".balign 16",
        "_hex_boot_stack:",
        "    .space 524288",
        "_hex_boot_stack_top:",
    );

    fn rd_u32_le(buf: &[u8], off: usize) -> u32 {
        u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
    }

    fn write_dec_u32(mut v: u32) {
        if v == 0 {
            HexagonHal::debug_write_str("0");
            return;
        }
        let mut tmp = [0u8; 10];
        let mut n = 0usize;
        while v > 0 {
            tmp[n] = b'0' + (v % 10) as u8;
            v /= 10;
            n += 1;
        }
        let mut out = [0u8; 10];
        for i in 0..n {
            out[i] = tmp[n - 1 - i];
        }
        if let Ok(s) = core::str::from_utf8(&out[..n]) {
            HexagonHal::debug_write_str(s);
        }
    }

    fn load_hexagon_bootpack(
        font_out: &mut [BootFontModule; 4],
        pkg_out: &mut [BootPackageModule<'static>; kernel_core::shell_boot::MAX_BOOT_LBP_MODULES],
    ) -> (usize, usize, u32) {
        let window: &'static [u8] = unsafe {
            let ptr: *const u8 =
                core::ptr::with_exposed_provenance(kernel_hal::arch::hexagon::BOOTPACK_VADDR);
            core::slice::from_raw_parts(ptr, kernel_hal::arch::hexagon::BOOTPACK_MAX_BYTES)
        };
        if &window[0..4] != b"LBPK" {
            return (0, 0, 0);
        }
        let ver = rd_u32_le(window, 4);
        let count = rd_u32_le(window, 8) as usize;
        let total = rd_u32_le(window, 12) as usize;
        if ver != 1 || total > window.len() || count > 64 || 16 + count * 80 > total {
            return (0, 0, 0);
        }
        let mut fcnt = 0usize;
        let mut pcnt = 0usize;
        for i in 0..count {
            let eoff = 16 + i * 80;
            let kind = rd_u32_le(window, eoff);
            let doff = rd_u32_le(window, eoff + 4) as usize;
            let dlen = rd_u32_le(window, eoff + 8) as usize;
            let nlen = (rd_u32_le(window, eoff + 12) as usize).min(64);
            if dlen == 0 || doff.saturating_add(dlen) > total {
                continue;
            }
            let payload = &window[doff..doff + dlen];
            let name = core::str::from_utf8(&window[eoff + 16..eoff + 16 + nlen]).unwrap_or("");
            match kind {
                1..=4 => {
                    if fcnt < font_out.len() {
                        let role = match kind {
                            1 => BootFontRoleHint::UiSansRegular,
                            2 => BootFontRoleHint::UiSansBold,
                            3 => BootFontRoleHint::MonoRegular,
                            _ => BootFontRoleHint::CjkSuperOtc,
                        };
                        font_out[fcnt] = BootFontModule {
                            role,
                            bytes: payload,
                        };
                        fcnt += 1;
                    }
                }
                10 => {
                    if pcnt < pkg_out.len() && !name.is_empty() {
                        pkg_out[pcnt] = BootPackageModule {
                            name,
                            bytes: payload,
                        };
                        pcnt += 1;
                    }
                }
                _ => {}
            }
        }
        (fcnt, pcnt, total as u32)
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn hexagon_rust_entry() -> ! {
        HexagonHal::early_init();
        HexagonHal::init_trap_handling();

        let kend = core::ptr::addr_of!(_kernel_virt_end) as usize;
        HexagonHal::debug_write_str(
            "\n[HEX-BOOT] Qualcomm Hexagon V68 High-Half Wired+SwTLB MMU online\n",
        );
        if kend > HEX_HEAP_VADDR {
            HexagonHal::debug_write_str("[PANIC] Hexagon kernel image exceeds 0xC180_0000 heap base!\n");
            loop {
                HexagonHal::wait_for_interrupt();
            }
        }

        unsafe {
            GLOBAL_HEAP_ALLOCATOR.init_primary(HEX_HEAP_VADDR as *mut u8, HEX_HEAP_BYTES);
        }

        let mut font_mods = [BootFontModule {
            role: BootFontRoleHint::UiSansRegular,
            bytes: &[],
        }; 4];
        let mut pkg_mods = [BootPackageModule {
            name: "",
            bytes: &[],
        }; kernel_core::shell_boot::MAX_BOOT_LBP_MODULES];
        let (font_cnt, pkg_cnt, bp_bytes) = load_hexagon_bootpack(&mut font_mods, &mut pkg_mods);
        if font_cnt > 0 || pkg_cnt > 0 {
            HexagonHal::debug_write_str("[BOOTPACK] LBPK mounted @ 0xCC00_0000 (PA 0x0C00_0000) | bytes=");
            write_dec_u32(bp_bytes);
            HexagonHal::debug_write_str(" | fonts=");
            write_dec_u32(font_cnt as u32);
            HexagonHal::debug_write_str(" | pkgs=");
            write_dec_u32(pkg_cnt as u32);
            HexagonHal::debug_write_str("\n");
        }

        let regions = [
            PhysMemRegion {
                base: 0x0000_0000,
                len: 0x0010_0000,
                kind: PhysRegionKind::LowCoreReserved,
            },
            PhysMemRegion {
                base: 0x0010_0000,
                len: 0x0370_0000, // Kernel + 32MiB Heap (0x0010_0000..0x0380_0000)
                kind: PhysRegionKind::KernelAndModules,
            },
            PhysMemRegion {
                base: 0x0380_0000,
                len: 0x0880_0000, // 136 MiB 可用實體 RAM (0x0380_0000..0x0C00_0000)
                kind: PhysRegionKind::Usable,
            },
            PhysMemRegion {
                base: 0x0C00_0000,
                len: 0x0200_0000, // 32 MiB 唯讀 LBPK 啟動包視窗 (0x0C00_0000..0x0E00_0000)
                kind: PhysRegionKind::KernelAndModules,
            },
            PhysMemRegion {
                base: 0x0E00_0000,
                len: 0x0200_0000, // 32 MiB 高位可用實體 RAM (0x0E00_0000..0x1000_0000)
                kind: PhysRegionKind::Usable,
            },
        ];

        let handoff = BootHandOff {
            protocol: BootProtocolKind::FdtDirect,
            io_bus_hint: BootIoBusHint::AutoProbe,
            phys_strategy: PhysAccessStrategy::ScopedFixmap { slots_per_cpu: 4 },
            memory_map: &regions,
            framebuffer: None,
            acpi_rsdp_phys: None,
            dtb_phys: None,
            font_modules: &font_mods[..font_cnt],
            package_modules: &pkg_mods[..pkg_cnt],
        };
        kernel_core::kernel_main::<HexagonHal>(&handoff)
    }
}
