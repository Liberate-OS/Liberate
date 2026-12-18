// kernel/boot-limine/src/main.rs
#![no_std]
#![no_main]

use core::alloc::{GlobalAlloc, Layout};
use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, Ordering};
use core::hint::black_box;
use core::panic::PanicInfo;
use kernel_hal::{
    ArchHal, BootFontModule, BootFontRoleHint, BootHandOff, BootIoBusHint, BootProtocolKind,
    FramebufferInfo,
    PhysAccessStrategy, PhysMemRegion, PhysRegionKind,
};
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

#[cfg(target_arch = "x86_64")]
type SelectedHal = kernel_hal::X86_64Hal;
#[cfg(target_arch = "aarch64")]
type SelectedHal = kernel_hal::Aarch64Hal;
#[cfg(target_arch = "riscv64")]
type SelectedHal = kernel_hal::Riscv64Hal;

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
        let Some(leaf_name) = extract_lbp_leaf_filename(path_bytes) else {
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
        // SAFETY: Limine 保證載入之 boot module 記憶體於整個核心生命週期有效且唯讀（且已標為 KernelAndModules）
        let slice: &'static [u8] = unsafe { core::slice::from_raw_parts(virt as *const u8, len) };
        if kernel_core::register_boot_lbp_module(leaf_name, slice) {
            staged += 1;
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

#[panic_handler]
fn rust_panic(info: &PanicInfo) -> ! {
    let mut w = HalDebugWriter;
    let _ = write!(w, "\n[PANIC] ");
    if let Some(loc) = info.location() {
        let _ = write!(w, "{}:{}: ", loc.file(), loc.line());
    }
    let _ = writeln!(w, "{}", info.message());
    SelectedHal::debug_write_str("[PANIC] Microkernel halted safely.\n");
    loop {
        SelectedHal::wait_for_interrupt();
    }
}
