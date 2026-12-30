//! Liberate User-Space 原生開發套件（`#![no_std]`）

#![no_std]
#![cfg_attr(target_arch = "hexagon", feature(asm_experimental_arch))]

extern crate alloc;

pub mod fs;
pub mod heap;
pub mod input;
pub mod gpu_service;
pub mod kms_service;
pub mod net_service;
pub mod service;
pub mod socket;
pub mod syscall;
pub mod text;
pub mod window;

pub use heap::{heap_capacity_bytes, heap_used_bytes, UserArenaAllocator};
pub use input::{
    decode_key_stateless, DecodedKey, KeyDecoder, ShortcutAction, KEY_BACKSPACE, KEY_DELETE,
    KEY_DOWN, KEY_END, KEY_ENTER, KEY_ESC, KEY_HOME, KEY_LEFT, KEY_PAGEDOWN, KEY_PAGEUP,
    KEY_RIGHT, KEY_TAB, KEY_UP, MOD_ALT, MOD_CTRL, MOD_SHIFT,
};
pub use gpu_service::*;
pub use kms_service::*;
pub use net_service::*;
pub use service::*;
pub use socket::*;
pub use syscall::*;
pub use text::{
    draw_text, draw_text_clipped, draw_text_styled, measure_text, FontFamily, FontWeight,
    ScrollableTextView, TextPalette, TextStyle, TextViewport, CELL_H, CELL_W, GLYPH_H, GLYPH_W,
};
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

    #[test]
    fn verify_step21b_sdk_fs_multichunk_and_error_mapping() {
        use abi::ipc_proto::{
            MAILBOX_OFF_VFS_DATA, MAILBOX_OFF_VFS_DATA_LEN, MAILBOX_OFF_VFS_FLAGS,
            MAILBOX_OFF_VFS_MAGIC, MAILBOX_OFF_VFS_OFFSET, MAILBOX_OFF_VFS_OP,
            MAILBOX_OFF_VFS_PATH, MAILBOX_OFF_VFS_PATH_LEN, MAILBOX_OFF_VFS_STATUS,
            MAILBOX_OFF_VFS_TOTAL_SIZE, MAILBOX_VFS_DATA_CAP, USER_VFS_IPC_MAGIC,
            VFS_IPC_ERR_EACCES, VFS_IPC_ERR_ENOENT, VFS_IPC_KIND_DIR, VFS_IPC_KIND_FILE,
            VFS_IPC_OK, VFS_IPC_OP_LIST, VFS_IPC_OP_READ, VFS_IPC_OP_STAT, VFS_IPC_OP_WRITE,
            VFS_IPC_WRITE_FLAG_TRUNCATE_AT_END,
        };
        use alloc::collections::BTreeMap;
        use alloc::string::String;
        use crate::fs::{
            list_dir_with, read_to_string_with, stat_with, write_file_with, FsEntryKind, FsError,
            VfsIpcTransport,
        };

        struct MockVfsIpc {
            files: BTreeMap<String, Vec<u8>>,
        }
        impl VfsIpcTransport for MockVfsIpc {
            fn transact(&mut self, region: &mut [u8]) -> i64 {
                let rd = |off: usize| -> u32 {
                    let r = off - VFS_IPC_REGION_OFFSET;
                    u32::from_le_bytes([region[r], region[r + 1], region[r + 2], region[r + 3]])
                };
                let wr = |buf: &mut [u8], off: usize, v: u32| {
                    let r = off - VFS_IPC_REGION_OFFSET;
                    buf[r..r + 4].copy_from_slice(&v.to_le_bytes());
                };
                assert_eq!(rd(MAILBOX_OFF_VFS_MAGIC), USER_VFS_IPC_MAGIC);
                let op = rd(MAILBOX_OFF_VFS_OP);
                let flags = rd(MAILBOX_OFF_VFS_FLAGS);
                let offset = rd(MAILBOX_OFF_VFS_OFFSET) as usize;
                let plen = rd(MAILBOX_OFF_VFS_PATH_LEN) as usize;
                let dlen = rd(MAILBOX_OFF_VFS_DATA_LEN) as usize;
                let pbase = MAILBOX_OFF_VFS_PATH - VFS_IPC_REGION_OFFSET;
                let dbase = MAILBOX_OFF_VFS_DATA - VFS_IPC_REGION_OFFSET;
                let path = String::from(core::str::from_utf8(&region[pbase..pbase + plen]).unwrap());

                if !path.starts_with("/home") && !path.starts_with("/tmp") {
                    wr(region, MAILBOX_OFF_VFS_STATUS, VFS_IPC_ERR_EACCES as u32);
                    return VFS_IPC_ERR_EACCES as i64;
                }
                match op {
                    VFS_IPC_OP_WRITE => {
                        let chunk = region[dbase..dbase + dlen].to_vec();
                        let entry = self.files.entry(path).or_default();
                        if offset == 0 {
                            *entry = chunk;
                        } else {
                            if entry.len() < offset + dlen {
                                entry.resize(offset + dlen, 0);
                            }
                            entry[offset..offset + dlen].copy_from_slice(&chunk);
                            if (flags & VFS_IPC_WRITE_FLAG_TRUNCATE_AT_END) != 0 {
                                entry.truncate(offset + dlen);
                            }
                        }
                        wr(region, MAILBOX_OFF_VFS_STATUS, VFS_IPC_OK as u32);
                        wr(region, MAILBOX_OFF_VFS_DATA_LEN, dlen as u32);
                        wr(region, MAILBOX_OFF_VFS_TOTAL_SIZE, entry.len() as u32);
                        dlen as i64
                    }
                    VFS_IPC_OP_READ => {
                        let Some(data) = self.files.get(&path) else {
                            wr(region, MAILBOX_OFF_VFS_STATUS, VFS_IPC_ERR_ENOENT as u32);
                            return VFS_IPC_ERR_ENOENT as i64;
                        };
                        let slice = if offset >= data.len() {
                            &[][..]
                        } else {
                            &data[offset..(offset + MAILBOX_VFS_DATA_CAP).min(data.len())]
                        };
                        region[dbase..dbase + slice.len()].copy_from_slice(slice);
                        wr(region, MAILBOX_OFF_VFS_STATUS, VFS_IPC_OK as u32);
                        wr(region, MAILBOX_OFF_VFS_DATA_LEN, slice.len() as u32);
                        wr(region, MAILBOX_OFF_VFS_TOTAL_SIZE, data.len() as u32);
                        slice.len() as i64
                    }
                    VFS_IPC_OP_LIST => {
                        let mut listing = String::new();
                        let prefix = format!("{}/", path.trim_end_matches('/'));
                        for (k, v) in &self.files {
                            if let Some(name) = k.strip_prefix(&prefix) {
                                listing.push_str(&format!("F {} {}\n", v.len(), name));
                            }
                        }
                        let b = listing.as_bytes();
                        region[dbase..dbase + b.len()].copy_from_slice(b);
                        wr(region, MAILBOX_OFF_VFS_STATUS, VFS_IPC_OK as u32);
                        wr(region, MAILBOX_OFF_VFS_DATA_LEN, b.len() as u32);
                        wr(region, MAILBOX_OFF_VFS_FLAGS, VFS_IPC_KIND_DIR);
                        b.len() as i64
                    }
                    VFS_IPC_OP_STAT => {
                        if path == "/home" {
                            wr(region, MAILBOX_OFF_VFS_STATUS, VFS_IPC_OK as u32);
                            wr(region, MAILBOX_OFF_VFS_TOTAL_SIZE, 0);
                            wr(region, MAILBOX_OFF_VFS_FLAGS, VFS_IPC_KIND_DIR);
                            return 0;
                        }
                        let Some(data) = self.files.get(&path) else {
                            wr(region, MAILBOX_OFF_VFS_STATUS, VFS_IPC_ERR_ENOENT as u32);
                            return VFS_IPC_ERR_ENOENT as i64;
                        };
                        wr(region, MAILBOX_OFF_VFS_STATUS, VFS_IPC_OK as u32);
                        wr(region, MAILBOX_OFF_VFS_TOTAL_SIZE, data.len() as u32);
                        wr(region, MAILBOX_OFF_VFS_FLAGS, VFS_IPC_KIND_FILE);
                        data.len() as i64
                    }
                    _ => -22,
                }
            }
        }

        let mut mock = MockVfsIpc { files: BTreeMap::new() };
        // 測試跨越 3 個 2048B 區塊之 5000B 檔案寫入與完整讀回
        let mut big = String::new();
        for i in 0..500 {
            big.push_str(&format!("line {:04}\n", i));
        }
        assert!(big.len() > MAILBOX_VFS_DATA_CAP * 2);

        let written = write_file_with(&mut mock, "/home/journal.txt", big.as_bytes()).unwrap();
        assert_eq!(written, big.len());

        let meta = stat_with(&mut mock, "/home/journal.txt").unwrap();
        assert_eq!(meta.kind, FsEntryKind::File);
        assert_eq!(meta.size_bytes as usize, big.len());

        let back = read_to_string_with(&mut mock, "/home/journal.txt").unwrap();
        assert_eq!(back, big);

        let list = list_dir_with(&mut mock, "/home").unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name, "journal.txt");
        assert_eq!(list[0].kind, FsEntryKind::File);

        // 確認越權路徑映射為 PermissionDenied
        assert_eq!(read_to_string_with(&mut mock, "/sys/mdm.state"), Err(FsError::PermissionDenied));
    }

    #[test]
    fn verify_step21b_sdk_keyboard_decoder_and_scrollable_text_renderer() {
        let mut dec = KeyDecoder::new();
        // Shift + '1' -> '!'，CapsLock + 'a' -> 'A'
        assert_eq!(dec.feed(KeyPressEvent { keycode: 42, modifiers: 0, pressed: true }), None);
        assert_eq!(
            dec.feed(KeyPressEvent { keycode: 2, modifiers: 0, pressed: true }),
            Some(DecodedKey::Char('!'))
        );
        assert_eq!(dec.feed(KeyPressEvent { keycode: 42, modifiers: 0, pressed: false }), None);
        assert_eq!(dec.feed(KeyPressEvent { keycode: 58, modifiers: 0, pressed: true }), None);
        assert_eq!(
            dec.feed(KeyPressEvent { keycode: 30, modifiers: 0, pressed: true }),
            Some(DecodedKey::Char('A'))
        );
        // Ctrl+S / Ctrl+C / Ctrl+V / Backspace / ArrowDown
        assert_eq!(
            dec.feed(KeyPressEvent { keycode: 31, modifiers: MOD_CTRL, pressed: true }),
            Some(DecodedKey::Shortcut(ShortcutAction::Save))
        );
        assert_eq!(
            dec.feed(KeyPressEvent { keycode: 46, modifiers: MOD_CTRL, pressed: true }),
            Some(DecodedKey::Shortcut(ShortcutAction::Copy))
        );
        assert_eq!(
            dec.feed(KeyPressEvent { keycode: 47, modifiers: MOD_CTRL, pressed: true }),
            Some(DecodedKey::Shortcut(ShortcutAction::Paste))
        );
        assert_eq!(
            dec.feed(KeyPressEvent { keycode: KEY_BACKSPACE, modifiers: 0, pressed: true }),
            Some(DecodedKey::Backspace)
        );
        assert_eq!(
            dec.feed(KeyPressEvent { keycode: KEY_DOWN, modifiers: 0, pressed: true }),
            Some(DecodedKey::ArrowDown)
        );

        // 驗證可捲動文字視口、游標自動跟隨捲動與捲軸像素繪製
        let mut win = SandboxWindow::new_test_instance();
        let vp = TextViewport::new(96, 18, 220, 150);
        let pal = TextPalette::dark_violet();
        let mut view = ScrollableTextView::new();
        let mut doc = alloc::string::String::new();
        for i in 0..30 {
            if i > 0 {
                doc.push('\n');
            }
            doc.push_str(&format!("Note line #{:02} hello_world!", i + 1));
        }
        view.cursor_line = 25;
        view.cursor_col = 4;
        view.ensure_cursor_visible(&vp);
        assert!(view.scroll_y > 0, "viewport must scroll down to keep cursor_line=25 visible");

        let total = view.render(&mut win, &vp, &pal, &doc, true);
        assert_eq!(total, 30);
        // 驗證右側捲軸有繪出滑塊或軌道像素，且字元區有前景色像素
        let mut found_text_px = false;
        let mut found_cursor_px = false;
        for py in vp.y..vp.y + vp.height {
            for px in vp.text_origin_x()..vp.x + vp.width {
                if let Some(c) = win.pixel_at(px, py) {
                    if c == pal.text_fg {
                        found_text_px = true;
                    }
                    if c == pal.cursor_fg {
                        found_cursor_px = true;
                    }
                }
            }
        }
        assert!(found_text_px, "scrollable renderer must draw ASCII text glyphs");
        assert!(found_cursor_px, "scrollable renderer must draw active cursor");
    }


    #[test]
    fn verify_step22b_sdk_fs_mkdir_remove_rename_and_ctrl_path() {
        use crate::fs::{
            create_dir_with, read_to_string_with, remove_with, rename_with, write_file_with,
            FsError, VfsIpcTransport,
        };
        use alloc::collections::BTreeMap;
        use alloc::string::String;
        use alloc::vec::Vec;

        struct MockVfs22b {
            dirs: Vec<String>,
            files: BTreeMap<String, Vec<u8>>,
        }
        impl VfsIpcTransport for MockVfs22b {
            fn transact(&mut self, region: &mut [u8]) -> i64 {
                let rd = |off: usize| -> u32 {
                    let r = off - VFS_IPC_REGION_OFFSET;
                    u32::from_le_bytes([region[r], region[r + 1], region[r + 2], region[r + 3]])
                };
                let wr = |buf: &mut [u8], off: usize, v: u32| {
                    let r = off - VFS_IPC_REGION_OFFSET;
                    buf[r..r + 4].copy_from_slice(&v.to_le_bytes());
                };
                let op = rd(0x704);
                let plen = rd(0x714) as usize;
                let dlen = rd(0x718) as usize;
                let pbase = 0x720 - VFS_IPC_REGION_OFFSET;
                let dbase = crate::syscall::VFS_IPC_DATA_OFFSET - VFS_IPC_REGION_OFFSET;
                let path = String::from(core::str::from_utf8(&region[pbase..pbase + plen]).unwrap());
                if !path.starts_with("/home") && !path.starts_with("/tmp") {
                    wr(region, 0x708, (-13i32) as u32);
                    return -13;
                }
                match op {
                    2 => {
                        let Some(v) = self.files.get(&path) else {
                            wr(region, 0x708, (-2i32) as u32);
                            return -2;
                        };
                        region[dbase..dbase + v.len()].copy_from_slice(v);
                        wr(region, 0x708, 0);
                        wr(region, 0x718, v.len() as u32);
                        wr(region, 0x71C, v.len() as u32);
                        v.len() as i64
                    }
                    3 => {
                        self.files.insert(path, region[dbase..dbase + dlen].to_vec());
                        wr(region, 0x708, 0);
                        wr(region, 0x718, dlen as u32);
                        wr(region, 0x71C, dlen as u32);
                        dlen as i64
                    }
                    5 => {
                        if self.dirs.iter().any(|d| d == &path) {
                            wr(region, 0x708, (-17i32) as u32);
                            return -17;
                        }
                        self.dirs.push(path);
                        wr(region, 0x708, 0);
                        0
                    }
                    6 => {
                        if self.files.remove(&path).is_some() {
                            wr(region, 0x708, 0);
                            0
                        } else {
                            wr(region, 0x708, (-2i32) as u32);
                            -2
                        }
                    }
                    7 => {
                        let dst = String::from(core::str::from_utf8(&region[dbase..dbase + dlen]).unwrap());
                        if !dst.starts_with("/home") && !dst.starts_with("/tmp") {
                            wr(region, 0x708, (-13i32) as u32);
                            return -13;
                        }
                        let Some(data) = self.files.remove(&path) else {
                            wr(region, 0x708, (-2i32) as u32);
                            return -2;
                        };
                        self.files.insert(dst, data);
                        wr(region, 0x708, 0);
                        0
                    }
                    _ => -22,
                }
            }
        }

        let mut vfs = MockVfs22b {
            dirs: Vec::new(),
            files: BTreeMap::new(),
        };
        create_dir_with(&mut vfs, "/home/sub").unwrap();
        assert_eq!(create_dir_with(&mut vfs, "/home/sub"), Err(FsError::AlreadyExists));
        write_file_with(&mut vfs, "/home/sub/a.txt", b"hello").unwrap();
        rename_with(&mut vfs, "/home/sub/a.txt", "/home/sub/b.txt").unwrap();
        assert_eq!(read_to_string_with(&mut vfs, "/home/sub/b.txt").unwrap(), "hello");
        assert_eq!(rename_with(&mut vfs, "/home/sub/b.txt", "/sys/evil"), Err(FsError::PermissionDenied));
        remove_with(&mut vfs, "/home/sub/b.txt").unwrap();
        assert_eq!(read_to_string_with(&mut vfs, "/home/sub/b.txt"), Err(FsError::NotFound));

        let mut win = SandboxWindow::new_test_instance();
        assert_eq!(win.initial_open_path(), "");
        win.set_test_initial_open_path("/home/target.txt");
        assert_eq!(win.initial_open_path(), "/home/target.txt");
    }


    #[test]
    fn verify_step27a2c_sdk_fs_paginated_list_and_80k_streaming() {
        use abi::ipc_proto::{
            MAILBOX_OFF_VFS_DATA, MAILBOX_OFF_VFS_DATA_LEN, MAILBOX_OFF_VFS_FLAGS,
            MAILBOX_OFF_VFS_MAGIC, MAILBOX_OFF_VFS_OFFSET, MAILBOX_OFF_VFS_OP,
            MAILBOX_OFF_VFS_PATH, MAILBOX_OFF_VFS_PATH_LEN, MAILBOX_OFF_VFS_STATUS,
            MAILBOX_OFF_VFS_TOTAL_SIZE, MAILBOX_VFS_DATA_CAP, MAILBOX_VFS_PATH_CAP,
            USER_VFS_IPC_MAGIC,
            VFS_IPC_ERR_ENOENT, VFS_IPC_KIND_DIR, VFS_IPC_KIND_FILE, VFS_IPC_OK,
            VFS_IPC_OP_LIST, VFS_IPC_OP_READ, VFS_IPC_OP_WRITE,
            VFS_IPC_WRITE_FLAG_TRUNCATE_AT_END,
        };
        use alloc::collections::BTreeMap;
        use alloc::string::String;
        use crate::fs::{list_dir_with, read_bytes_with, write_file_with, VfsIpcTransport};

        struct PagedMockVfs {
            files: BTreeMap<String, Vec<u8>>,
            list_calls: usize,
        }
        impl VfsIpcTransport for PagedMockVfs {
            fn transact(&mut self, region: &mut [u8]) -> i64 {
                let rd = |off: usize| -> u32 {
                    let r = off - VFS_IPC_REGION_OFFSET;
                    u32::from_le_bytes([region[r], region[r + 1], region[r + 2], region[r + 3]])
                };
                let wr = |buf: &mut [u8], off: usize, v: u32| {
                    let r = off - VFS_IPC_REGION_OFFSET;
                    buf[r..r + 4].copy_from_slice(&v.to_le_bytes());
                };
                assert_eq!(rd(MAILBOX_OFF_VFS_MAGIC), USER_VFS_IPC_MAGIC);
                let op = rd(MAILBOX_OFF_VFS_OP);
                let flags = rd(MAILBOX_OFF_VFS_FLAGS);
                let offset = rd(MAILBOX_OFF_VFS_OFFSET) as usize;
                let plen = rd(MAILBOX_OFF_VFS_PATH_LEN) as usize;
                let dlen = rd(MAILBOX_OFF_VFS_DATA_LEN) as usize;
                let pbase = MAILBOX_OFF_VFS_PATH - VFS_IPC_REGION_OFFSET;
                let dbase = MAILBOX_OFF_VFS_DATA - VFS_IPC_REGION_OFFSET;
                let path = String::from(core::str::from_utf8(&region[pbase..pbase + plen]).unwrap());

                match op {
                    VFS_IPC_OP_WRITE => {
                        let chunk = region[dbase..dbase + dlen].to_vec();
                        let entry = self.files.entry(path).or_default();
                        if offset == 0 {
                            *entry = chunk;
                        } else {
                            if entry.len() < offset + dlen {
                                entry.resize(offset + dlen, 0);
                            }
                            entry[offset..offset + dlen].copy_from_slice(&chunk);
                            if (flags & VFS_IPC_WRITE_FLAG_TRUNCATE_AT_END) != 0 {
                                entry.truncate(offset + dlen);
                            }
                        }
                        wr(region, MAILBOX_OFF_VFS_STATUS, VFS_IPC_OK as u32);
                        wr(region, MAILBOX_OFF_VFS_DATA_LEN, dlen as u32);
                        wr(region, MAILBOX_OFF_VFS_TOTAL_SIZE, entry.len() as u32);
                        dlen as i64
                    }
                    VFS_IPC_OP_READ => {
                        let Some(data) = self.files.get(&path) else {
                            wr(region, MAILBOX_OFF_VFS_STATUS, VFS_IPC_ERR_ENOENT as u32);
                            return VFS_IPC_ERR_ENOENT as i64;
                        };
                        let slice = if offset >= data.len() {
                            &[][..]
                        } else {
                            &data[offset..(offset + MAILBOX_VFS_DATA_CAP).min(data.len())]
                        };
                        region[dbase..dbase + slice.len()].copy_from_slice(slice);
                        wr(region, MAILBOX_OFF_VFS_STATUS, VFS_IPC_OK as u32);
                        wr(region, MAILBOX_OFF_VFS_DATA_LEN, slice.len() as u32);
                        wr(region, MAILBOX_OFF_VFS_TOTAL_SIZE, data.len() as u32);
                        wr(region, MAILBOX_OFF_VFS_FLAGS, VFS_IPC_KIND_FILE);
                        slice.len() as i64
                    }
                    VFS_IPC_OP_LIST => {
                        self.list_calls += 1;
                        let prefix = format!("{}/", path.trim_end_matches('/'));
                        let matched: Vec<(&String, &Vec<u8>)> = self
                            .files
                            .iter()
                            .filter(|(k, _)| k.starts_with(&prefix))
                            .collect();
                        let total = matched.len() as u32;
                        let mut listing = String::new();
                        if offset < matched.len() {
                            for (k, v) in &matched[offset..] {
                                let name = k.strip_prefix(&prefix).unwrap();
                                let line = format!("F {} {}\n", v.len(), name);
                                if listing.len() + line.len() > MAILBOX_VFS_DATA_CAP {
                                    break;
                                }
                                listing.push_str(&line);
                            }
                        }
                        let b = listing.as_bytes();
                        region[dbase..dbase + b.len()].copy_from_slice(b);
                        wr(region, MAILBOX_OFF_VFS_STATUS, VFS_IPC_OK as u32);
                        wr(region, MAILBOX_OFF_VFS_DATA_LEN, b.len() as u32);
                        wr(region, MAILBOX_OFF_VFS_TOTAL_SIZE, total);
                        wr(region, MAILBOX_OFF_VFS_FLAGS, VFS_IPC_KIND_DIR);
                        b.len() as i64
                    }
                    _ => -22,
                }
            }
        }

        let mut mock = PagedMockVfs {
            files: BTreeMap::new(),
            list_calls: 0,
        };
        // 1) 超越舊 64 KiB 上限之 80 KiB 檔案 + >128B 長路徑讀寫
        let long_path = format!(
            "/home/documents/projects/liberate-stage27a2c-verification/{}-big80k.bin",
            "x".repeat(120)
        );
        assert!(long_path.len() > 160 && long_path.len() <= MAILBOX_VFS_PATH_CAP);
        let big_80k: Vec<u8> = (0..(80 * 1024)).map(|i| ((i * 19 + 7) & 0xFF) as u8).collect();
        assert_eq!(write_file_with(&mut mock, &long_path, &big_80k).unwrap(), big_80k.len());
        assert_eq!(read_bytes_with(&mut mock, &long_path).unwrap(), big_80k);

        // 2) 建立 90 個檔案（總清單 > 3 KiB > 單頁 MAILBOX_VFS_DATA_CAP）驗證自動分頁 list_dir_with
        for i in 0..90usize {
            let p = format!("/home/batch/very-long-batch-entry-file-number-{:03}.txt", i);
            mock.files.insert(p, alloc::vec![b'a'; 12]);
        }
        let entries = list_dir_with(&mut mock, "/home/batch").unwrap();
        assert_eq!(entries.len(), 90);
        assert!(mock.list_calls >= 2, "must paginate across multiple VFS IPC calls");
        assert_eq!(entries[0].name, "very-long-batch-entry-file-number-000.txt");
        assert_eq!(entries[89].name, "very-long-batch-entry-file-number-089.txt");
    }
}
