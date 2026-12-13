// kernel/boot-limine/src/main.rs
#![no_std]
#![no_main]

use core::fmt::{self, Write};
use core::hint::black_box;
use core::panic::PanicInfo;
use kernel_hal::{
    ArchHal, BootHandOff, FramebufferInfo, PhysAccessStrategy, PhysMemRegion, PhysRegionKind,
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

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    SelectedHal::early_init();

    black_box(&_START_MARKER);
    black_box(&RAW_FIRMWARE_TYPE_REQ);
    black_box(&RAW_EFI_SYSTBL_REQ);
    black_box(&RAW_RSDP_REQ);
    black_box(&RAW_DTB_REQ);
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

    let fb_info = collect_framebuffer(hhdm_offset, memmap_fb_phys);

    let handoff = BootHandOff {
        phys_strategy: PhysAccessStrategy::LinearHhdm {
            base_offset: hhdm_offset,
        },
        memory_map: &regions[..region_count],
        framebuffer: fb_info,
        acpi_rsdp_phys: collect_acpi_rsdp_phys(hhdm_offset),
        dtb_phys: collect_dtb_phys(hhdm_offset),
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
