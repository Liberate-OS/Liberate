//! Liberate User-Space 原生開發套件（`#![no_std]`）

#![no_std]

extern crate alloc;

pub mod heap;
pub mod net_service;
pub mod service;
pub mod syscall;
pub mod window;

pub use heap::{heap_capacity_bytes, heap_used_bytes, UserArenaAllocator};
pub use net_service::*;
pub use service::*;
pub use syscall::*;
pub use window::*;

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::vec::Vec;

    #[test]
    fn verify_step16b2_sdk_heap_canvas_and_mailbox_helpers() {
        let arena = UserArenaAllocator::new(0x00D0_0000, 4096);
        assert_eq!(arena.remaining_bytes(), 4096);

        let mut buf: Vec<u32> = Vec::with_capacity(64);
        for i in 0..64u32 {
            buf.push(i.wrapping_mul(3));
        }
        assert_eq!(buf.len(), 64);

        let label = format!("SDK-APP-{}", buf[10]);
        assert_eq!(label, "SDK-APP-30");

        let mut win = SandboxWindow::new_test_instance();
        win.fill_canvas(COLOR_VIOLET_BG);
        win.fill_rect(10, 20, 16, 8, COLOR_VIOLET_BRUSH);
        assert_eq!(win.pixel_at(15, 24), Some(COLOR_VIOLET_BRUSH));
        assert_eq!(win.pixel_at(0, 0), Some(COLOR_VIOLET_BG));

        mb_push_key_event(win.mailbox_bytes_mut(), 49, 0x02, true); // Ctrl+N
        let ev = win.pop_key().expect("key event");
        assert_eq!(ev.keycode, 49);
        assert_eq!(ev.modifiers, 0x02);

        win.write_clipboard(1, "Liberate SDK Clip");
        let (cseq, ctxt) = win.read_clipboard();
        assert_eq!(cseq, 1);
        assert_eq!(ctxt, "Liberate SDK Clip");

        win.present_frame();
        assert_eq!(win.frame_seq(), 1);
    }

    #[test]
    fn verify_step16b3_heap_reclaim_1000_cycles() {
        let arena = UserArenaAllocator::new(0x00D0_0000, 1024);
        let layout = core::alloc::Layout::from_size_align(64, 8).unwrap();
        for _ in 0..1000 {
            let p = arena.try_alloc(layout);
            assert!(!p.is_null(), "allocator must reclaim freed blocks without OOM");
            arena.try_dealloc(p, layout);
        }
        assert_eq!(arena.used_bytes(), 0);
    }
}
