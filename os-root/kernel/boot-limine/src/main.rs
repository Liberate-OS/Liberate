// kernel/boot-limine/src/main.rs
#![no_std]
#![no_main]

use core::fmt::{self, Write};
use core::hint::black_box;
use core::panic::PanicInfo;
use kernel_hal::{ArchHal, BootHandOff, PhysAccessStrategy};
use limine::request::{FramebufferRequest, HhdmRequest};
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

struct HalDebugWriter;

impl Write for HalDebugWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        SelectedHal::debug_write_str(s);
        Ok(())
    }
}

fn draw_boot_banner() -> bool {
    let Some(fb_resp) = FRAMEBUFFER_REQUEST.response() else { return false };
    let Some(fb) = fb_resp.framebuffers().first().copied() else { return false };

    if fb.bpp == 32 {
        let base = fb.address();
        let width = fb.width as usize;
        let height = (fb.height as usize).min(16);
        let pitch = fb.pitch as usize;

        for y in 0..height {
            for x in 0..width {
                unsafe {
                    let pixel = base.add(y * pitch + x * 4).cast::<u32>();
                    pixel.write_volatile(0x00_00_E5_A3);
                }
            }
        }
        return true;
    }
    false
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    // 1. 最優先初始化序列埠，確保任何早期診斷都能輸出
    SelectedHal::early_init();

    // 2. 防止 Fat LTO (lto = true) 將未直接引用嘅首尾標記優化刪除
    black_box(&_START_MARKER);
    black_box(&_END_MARKER);

    // 3. 兼容 Limine v10 ~ v12+（Base Revision 2..=6 均完整支援 HHDM 與 Framebuffer）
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

    let fb_ok = draw_boot_banner();

    let handoff = BootHandOff {
        phys_strategy: PhysAccessStrategy::LinearHhdm {
            base_offset: hhdm_offset,
        },
        acpi_rsdp_phys: None,
        dtb_phys: None,
        framebuffer_ready: fb_ok,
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
