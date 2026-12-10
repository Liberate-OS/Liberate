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
use limine::request::{FramebufferRequest, HhdmRequest, MemmapRequest};
use limine::{BaseRevision, RequestsEndMarker, RequestsStartMarker};

#[used]
#[unsafe(link_section = ".requests_start_marker")]
static _START_MARKER: RequestsStartMarker = RequestsStartMarker::new();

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

fn collect_framebuffer(hhdm_offset: usize) -> Option<FramebufferInfo> {
    let fb_resp = FRAMEBUFFER_REQUEST.response()?;
    let fb = fb_resp.framebuffers().first().copied()?;

    if fb.bpp == 32 {
        let base = fb.address();
        let width = fb.width as usize;
        let height = (fb.height as usize).min(16);
        let pitch = fb.pitch as usize;

        for y in 0..height {
            for x in 0..width {
                // SAFETY: 寫入 Limine 映射之 32-bit Framebuffer 頂部狀態橫幅
                unsafe {
                    let pixel = base.add(y * pitch + x * 4).cast::<u32>();
                    pixel.write_volatile(0x00_00_E5_A3);
                }
            }
        }
    }

    let fb_virt = fb.address().addr();
    let fb_phys = if hhdm_offset != 0 && fb_virt >= hhdm_offset {
        (fb_virt - hhdm_offset) as u64
    } else {
        fb_virt as u64
    };

    Some(FramebufferInfo {
        phys_addr: fb_phys,
        width: fb.width as u32,
        height: fb.height as u32,
        pitch: fb.pitch as u32,
        bpp: fb.bpp,
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    unsafe {
        let uart = core::ptr::with_exposed_provenance_mut::<u32>(0x0900_0000);
        for &b in b"[BOOT] _start reached\n" {
            uart.write_volatile(b as u32);
        }
    }
    SelectedHal::early_init();

    black_box(&_START_MARKER);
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

    for entry in mm_resp.entries() {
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

    let fb_info = collect_framebuffer(hhdm_offset);

    let handoff = BootHandOff {
        phys_strategy: PhysAccessStrategy::LinearHhdm {
            base_offset: hhdm_offset,
        },
        memory_map: &regions[..region_count],
        framebuffer: fb_info,
        acpi_rsdp_phys: None,
        dtb_phys: None,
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
