//! Liberate User-Space 原生開發套件（`#![no_std]`）

#![no_std]

extern crate alloc;

pub mod heap;
pub mod gpu_service;
pub mod net_service;
pub mod service;
pub mod socket;
pub mod syscall;
pub mod window;

pub use heap::{heap_capacity_bytes, heap_used_bytes, UserArenaAllocator};
pub use gpu_service::*;
pub use net_service::*;
pub use service::*;
pub use socket::*;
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

    #[test]
    fn verify_step19b3_sdk_socket_addr_and_http_parser() {
        let addr = SocketAddrV4::parse("10.0.2.2:8080").expect("parse ipv4:port");
        assert_eq!(addr.ip, [10, 0, 2, 2]);
        assert_eq!(addr.port, 8080);
        let raw_sa = addr.encode_sockaddr_in();
        assert_eq!(SocketAddrV4::decode_sockaddr_in(&raw_sa), Some(addr));
        assert_eq!(SdkNetError::from_ret(-13), SdkNetError::PermissionDenied);

        let mut out = [0u8; 64];
        let raw_cl = b"HTTP/1.1 200 OK\r\nContent-Length: 19\r\n\r\nSTAGE19-SDK-LIVE-OK";
        let rep = parse_http_response_bytes(raw_cl, &mut out)
            .expect("valid http")
            .expect("complete");
        assert_eq!(rep.status_code, 200);
        assert_eq!(&out[..rep.body_len], b"STAGE19-SDK-LIVE-OK");

        let raw_ch =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n7;ext=1\r\nNETPULS\r\n5\r\nE-200\r\n0\r\n\r\n";
        let rep2 = parse_http_response_bytes(raw_ch, &mut out)
            .expect("valid chunked")
            .expect("complete chunked");
        assert!(rep2.chunked);
        assert_eq!(&out[..rep2.body_len], b"NETPULSE-200");
    }

    #[test]
    fn verify_step20b1_sdk_gpu_service_shm_split_zero_copy() {
        let mut rpc_buf = alloc::vec::Vec::new();
        let mut hw_buf = alloc::vec::Vec::new();
        let mut called = 0u32;
        let mut handler = |hdr_slice: &mut [u8]| -> i32 {
            called += 1;
            let mut h = GpuHwShmHeader::read_from_shm(hdr_slice).expect("valid hw hdr");
            h.ret_val = 0xDEAD_BEEF;
            assert!(h.write_to_shm(hdr_slice));
            GPU_RPC_OK
        };
        GpuServiceShmContext::with_test_buffers(&mut rpc_buf, &mut hw_buf, &mut handler, |ctx| {
            let (hdr_slice, ctrl_page, dispatch) = ctx.split_hw_mut();
            ctrl_page[0] = 0x5A;
            ctrl_page[4095] = 0xA5;
            let req = GpuHwShmHeader::new_request(GpuHwOp::NotifyQueue, 1, 0, 0);
            assert!(req.write_to_shm(hdr_slice));
            assert_eq!(dispatch(hdr_slice), GPU_RPC_OK);
            let rep = GpuHwShmHeader::read_from_shm(hdr_slice).unwrap();
            assert_eq!(rep.ret_val, 0xDEAD_BEEF);
        });
        assert_eq!(called, 1);
        assert_eq!(hw_buf[USER_GPU_HW_CTRL_PAGE_OFFSET], 0x5A);
        assert_eq!(hw_buf[USER_GPU_HW_CTRL_PAGE_OFFSET + 4095], 0xA5);
    }
}
