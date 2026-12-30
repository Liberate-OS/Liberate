// services/drv-virtio-input/src/lib.rs
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use abi::ipc_proto::{InputEventMsg, NavAction};
use services_virtio_core::{
    finish_driver_ok, negotiate_device, SplitVirtqueue16, VirtioError, VirtioTransport,
    PAYLOAD_OFFSET, QUEUE_SIZE_16, VIRTIO_DEV_INPUT, VRING_DESC_F_WRITE,
};

pub const EV_SYN: u16 = 0x00;
pub const EV_KEY: u16 = 0x01;
pub const EV_REL: u16 = 0x02;
pub const EV_ABS: u16 = 0x03;

pub const SYN_REPORT: u16 = 0x00;
pub const REL_X: u16 = 0x00;
pub const REL_Y: u16 = 0x01;
pub const REL_HWHEEL: u16 = 0x06;
pub const REL_WHEEL: u16 = 0x08;
pub const ABS_X: u16 = 0x00;
pub const ABS_Y: u16 = 0x01;

pub const BTN_LEFT: u16 = 0x110;
pub const BTN_RIGHT: u16 = 0x111;
pub const BTN_MIDDLE: u16 = 0x112;

pub const KEY_ESC: u16 = 1;
pub const KEY_ENTER: u16 = 28;
pub const KEY_LEFTSHIFT: u16 = 42;
pub const KEY_RIGHTSHIFT: u16 = 54;
pub const KEY_LEFTCTRL: u16 = 29;
pub const KEY_RIGHTCTRL: u16 = 97;
pub const KEY_LEFTALT: u16 = 56;
pub const KEY_RIGHTALT: u16 = 100;
pub const KEY_UP: u16 = 103;
pub const KEY_LEFT: u16 = 105;
pub const KEY_RIGHT: u16 = 106;
pub const KEY_DOWN: u16 = 108;
pub const KEY_LEFTMETA: u16 = 125;
pub const KEY_RIGHTMETA: u16 = 126;
pub const KEY_HOMEPAGE: u16 = 172;

pub const QEMU_TABLET_ABS_MAX: u32 = 32_767;

/// VirtIO Input 標準 8-Byte 事件封包
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VirtioInputEvent {
    pub event_type: u16,
    pub code: u16,
    pub value: u32,
}

impl VirtioInputEvent {
    pub fn from_le_bytes(b: &[u8; 8]) -> Self {
        Self {
            event_type: u16::from_le_bytes([b[0], b[1]]),
            code: u16::from_le_bytes([b[2], b[3]]),
            value: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
        }
    }

    pub fn to_le_bytes(self) -> [u8; 8] {
        let mut out = [0u8; 8];
        out[0..2].copy_from_slice(&self.event_type.to_le_bytes());
        out[2..4].copy_from_slice(&self.code.to_le_bytes());
        out[4..8].copy_from_slice(&self.value.to_le_bytes());
        out
    }
}

/// 跨架構 VirtIO 鍵盤／滑鼠／平板驅動服務狀態機
pub struct VirtioInputDriver {
    eventq: SplitVirtqueue16,
    page_iova: u64,
    screen_w: u32,
    screen_h: u32,
    abs_max_x: u32,
    abs_max_y: u32,
    cursor_x: i32,
    cursor_y: i32,
    modifiers: u8,
    mod_key_bits: u8,
    pending_move: bool,
}

impl VirtioInputDriver {
    pub fn new(screen_w: u32, screen_h: u32) -> Self {
        let w = screen_w.max(1);
        let h = screen_h.max(1);
        Self {
            eventq: SplitVirtqueue16::new(),
            page_iova: 0,
            screen_w: w,
            screen_h: h,
            abs_max_x: QEMU_TABLET_ABS_MAX,
            abs_max_y: QEMU_TABLET_ABS_MAX,
            cursor_x: (w / 2) as i32,
            cursor_y: (h / 2) as i32,
            modifiers: 0,
            mod_key_bits: 0,
            pending_move: false,
        }
    }

    pub const fn cursor_pos(&self) -> (i32, i32) {
        (self.cursor_x, self.cursor_y)
    }

    pub fn set_cursor_pos(&mut self, x: i32, y: i32) {
        self.cursor_x = x.clamp(0, (self.screen_w - 1) as i32);
        self.cursor_y = y.clamp(0, (self.screen_h - 1) as i32);
    }

    pub fn set_screen_bounds(&mut self, screen_w: u32, screen_h: u32) {
        self.screen_w = screen_w.max(1);
        self.screen_h = screen_h.max(1);
        self.cursor_x = self.cursor_x.clamp(0, (self.screen_w - 1) as i32);
        self.cursor_y = self.cursor_y.clamp(0, (self.screen_h - 1) as i32);
    }

    /// 初始化 VirtIO-Input 裝置並預先向 `eventq` (Queue 0) 投遞 16 個 8-Byte 事件接收緩衝區
    pub fn init_device<T: VirtioTransport>(
        &mut self,
        transport: &mut T,
        dma_page: &mut [u8; 4096],
        page_iova: u64,
    ) -> Result<(), VirtioError> {
        if (page_iova & 0xFFF) != 0 {
            return Err(VirtioError::UnalignedDmaPage);
        }
        negotiate_device(transport, VIRTIO_DEV_INPUT, 0)?;

        // 自動讀取裝置 VIRTIO_INPUT_CFG_ABS_INFO (select = 0x12) 校準平板絕對座標上限
        for (subsel, dst_max) in [(ABS_X as u8, &mut self.abs_max_x), (ABS_Y as u8, &mut self.abs_max_y)] {
            transport.write_config_u8(0, 0x12);
            transport.write_config_u8(1, subsel);
            if transport.read_config_u8(2) >= 8 {
                let b0 = transport.read_config_u8(12);
                let b1 = transport.read_config_u8(13);
                let b2 = transport.read_config_u8(14);
                let b3 = transport.read_config_u8(15);
                let hw_max = u32::from_le_bytes([b0, b1, b2, b3]);
                if hw_max >= 64 {
                    *dst_max = hw_max;
                }
            }
        }

        let max_q = transport.queue_max_size(0);
        if max_q == 0 {
            return Err(VirtioError::QueueUnavailable);
        }
        if max_q < QUEUE_SIZE_16 {
            return Err(VirtioError::QueueTooSmall {
                max: max_q,
                requested: QUEUE_SIZE_16,
            });
        }

        self.page_iova = page_iova;
        self.eventq.init_in_page(dma_page);

        for i in 0..QUEUE_SIZE_16 {
            let buf_iova = page_iova + (PAYLOAD_OFFSET as u64) + (i as u64) * 8;
            SplitVirtqueue16::write_desc(dma_page, i, buf_iova, 8, VRING_DESC_F_WRITE, 0)?;
            self.eventq.push_avail(dma_page, i)?;
        }

        transport.setup_queue(0, QUEUE_SIZE_16, page_iova)?;
        finish_driver_ok(transport);
        transport.notify_queue(0);
        Ok(())
    }

    /// 處理單一原生 VirtIO 輸入事件並轉換為 Liberate `InputEventMsg`（合併 `EV_SYN` 前之 X/Y 位移）
    pub fn process_raw_event(
        &mut self,
        ev: VirtioInputEvent,
        out: &mut [InputEventMsg],
        out_len: &mut usize,
    ) {
        let push_msg = |dst: &mut [InputEventMsg], len: &mut usize, msg: InputEventMsg| {
            if *len < dst.len() {
                dst[*len] = msg;
                *len += 1;
            }
        };

        match ev.event_type {
            EV_ABS => {
                if ev.code == ABS_X {
                    let max_x = self.abs_max_x.max(1) as u64;
                    let clamped = (ev.value as u64).min(max_x);
                    self.cursor_x =
                        ((clamped * (self.screen_w.saturating_sub(1) as u64)) / max_x) as i32;
                    self.pending_move = true;
                } else if ev.code == ABS_Y {
                    let max_y = self.abs_max_y.max(1) as u64;
                    let clamped = (ev.value as u64).min(max_y);
                    self.cursor_y =
                        ((clamped * (self.screen_h.saturating_sub(1) as u64)) / max_y) as i32;
                    self.pending_move = true;
                }
            }
            EV_REL => {
                let delta = ev.value as i32;
                if ev.code == REL_X && delta != 0 {
                    self.cursor_x = (self.cursor_x + delta).clamp(0, (self.screen_w - 1) as i32);
                    self.pending_move = true;
                } else if ev.code == REL_Y && delta != 0 {
                    self.cursor_y = (self.cursor_y + delta).clamp(0, (self.screen_h - 1) as i32);
                    self.pending_move = true;
                } else if (ev.code == REL_WHEEL || ev.code == REL_HWHEEL) && delta != 0 {
                    if self.pending_move {
                        self.pending_move = false;
                        push_msg(
                            out,
                            out_len,
                            InputEventMsg::PointerMove {
                                x: self.cursor_x,
                                y: self.cursor_y,
                            },
                        );
                    }
                    let d = delta.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
                    let (delta_x, delta_y) = if ev.code == REL_HWHEEL { (d, 0) } else { (0, d) };
                    push_msg(
                        out,
                        out_len,
                        InputEventMsg::PointerWheel {
                            delta_x,
                            delta_y,
                            x: self.cursor_x,
                            y: self.cursor_y,
                        },
                    );
                }
            }
            EV_SYN if ev.code == SYN_REPORT => {
                if self.pending_move {
                    self.pending_move = false;
                    push_msg(
                        out,
                        out_len,
                        InputEventMsg::PointerMove {
                            x: self.cursor_x,
                            y: self.cursor_y,
                        },
                    );
                }
            }
            EV_KEY => {
                let pressed = ev.value != 0;
                // 若點擊發生前尚有未同步之座標更新，先送出 PointerMove 確保點擊命中最新座標
                if matches!(ev.code, BTN_LEFT | BTN_RIGHT | BTN_MIDDLE) {
                    if self.pending_move {
                        self.pending_move = false;
                        push_msg(
                            out,
                            out_len,
                            InputEventMsg::PointerMove {
                                x: self.cursor_x,
                                y: self.cursor_y,
                            },
                        );
                    }
                    let btn_idx = match ev.code {
                        BTN_LEFT => 0,
                        BTN_RIGHT => 1,
                        _ => 2,
                    };
                    push_msg(
                        out,
                        out_len,
                        InputEventMsg::PointerButton {
                            button: btn_idx,
                            pressed,
                            x: self.cursor_x,
                            y: self.cursor_y,
                        },
                    );
                    return;
                }

                let mod_bit: u8 = match ev.code {
                    KEY_LEFTSHIFT => 1 << 0,
                    KEY_RIGHTSHIFT => 1 << 1,
                    KEY_LEFTCTRL => 1 << 2,
                    KEY_RIGHTCTRL => 1 << 3,
                    KEY_LEFTALT => 1 << 4,
                    KEY_RIGHTALT => 1 << 5,
                    _ => 0,
                };
                if mod_bit != 0 {
                    if pressed {
                        self.mod_key_bits |= mod_bit;
                    } else {
                        self.mod_key_bits &= !mod_bit;
                    }
                    self.modifiers = (if (self.mod_key_bits & 0x03) != 0 { 0x01 } else { 0 })
                        | (if (self.mod_key_bits & 0x0C) != 0 { 0x02 } else { 0 })
                        | (if (self.mod_key_bits & 0x30) != 0 { 0x04 } else { 0 });
                }

                // 忽略長按重複碼 (value == 2) 以免切換頁連跳，僅對單次按下/放開產生事件
                if ev.value <= 1 {
                    push_msg(
                        out,
                        out_len,
                        InputEventMsg::KeyInput {
                            keycode: ev.code,
                            modifiers: self.modifiers,
                            pressed,
                        },
                    );
                }

                if ev.value == 1 {
                    let nav = match ev.code {
                        KEY_LEFTMETA | KEY_RIGHTMETA => Some(NavAction::ToggleAllApps),
                        KEY_HOMEPAGE => Some(NavAction::Home),
                        KEY_ESC => Some(NavAction::Back),
                        KEY_ENTER => Some(NavAction::Confirm),
                        KEY_UP => Some(NavAction::Up),
                        KEY_DOWN => Some(NavAction::Down),
                        KEY_LEFT => Some(NavAction::Left),
                        KEY_RIGHT => Some(NavAction::Right),
                        _ => None,
                    };
                    if let Some(action) = nav {
                        push_msg(out, out_len, InputEventMsg::SemanticNav { action });
                    }
                }
            }
            _ => {}
        }
    }

    /// 自 `Used Ring` 收割已完成之輸入事件、即時補回緩衝區至 `Avail Ring`，並輸出 `InputEventMsg`
    pub fn poll_events<T: VirtioTransport>(
        &mut self,
        transport: &mut T,
        dma_page: &mut [u8; 4096],
        out_msgs: &mut [InputEventMsg],
    ) -> usize {
        let _ = transport.ack_interrupt();
        let mut msg_count = 0usize;
        let mut recycled = 0usize;

        while let Some((desc_id, _len)) = self.eventq.pop_used(dma_page) {
            if desc_id < QUEUE_SIZE_16 {
                let off = PAYLOAD_OFFSET + (desc_id as usize) * 8;
                let mut raw = [0u8; 8];
                raw.copy_from_slice(&dma_page[off..off + 8]);
                let ev = VirtioInputEvent::from_le_bytes(&raw);
                self.process_raw_event(ev, out_msgs, &mut msg_count);

                let _ = self.eventq.push_avail(dma_page, desc_id);
                recycled += 1;
            }
        }

        if recycled > 0 {
            transport.notify_queue(0);
        }
        msg_count
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use services_virtio_core::{STATUS_DRIVER_OK, USED_OFFSET, VIRTIO_F_VERSION_1};

    struct FakeInputTransport {
        status: u8,
        notifies: usize,
    }

    impl VirtioTransport for FakeInputTransport {
        fn device_id(&self) -> u32 { VIRTIO_DEV_INPUT }
        fn version(&self) -> u8 { 2 }
        fn read_status(&self) -> u8 { self.status }
        fn write_status(&mut self, s: u8) { self.status = s; }
        fn read_device_features(&mut self) -> u64 { VIRTIO_F_VERSION_1 }
        fn write_driver_features(&mut self, _f: u64) {}
        fn queue_max_size(&mut self, _q: u16) -> u16 { 32 }
        fn setup_queue(&mut self, _q: u16, _sz: u16, _iova: u64) -> Result<(), VirtioError> { Ok(()) }
        fn notify_queue(&mut self, _q: u16) { self.notifies += 1; }
        fn ack_interrupt(&mut self) -> u32 { 1 }
        fn read_config_u8(&self, _o: usize) -> u8 { 0 }
        fn write_config_u8(&mut self, _o: usize, _v: u8) {}
    }

    fn inject_device_events(dma: &mut [u8; 4096], start_used: u16, events: &[VirtioInputEvent]) {
        for (i, ev) in events.iter().enumerate() {
            let slot = ((start_used as usize) + i) % (QUEUE_SIZE_16 as usize);
            let desc_id = slot as u16;
            let buf_off = PAYLOAD_OFFSET + (desc_id as usize) * 8;
            dma[buf_off..buf_off + 8].copy_from_slice(&ev.to_le_bytes());

            let u_off = USED_OFFSET + 4 + slot * 8;
            dma[u_off..u_off + 4].copy_from_slice(&(desc_id as u32).to_le_bytes());
            dma[u_off + 4..u_off + 8].copy_from_slice(&8u32.to_le_bytes());
        }
        let new_used = start_used.wrapping_add(events.len() as u16);
        dma[USED_OFFSET + 2..USED_OFFSET + 4].copy_from_slice(&new_used.to_le_bytes());
    }

    #[test]
    fn verify_step13b1_tablet_abs_click_and_meta_key_to_shell_messages() {
        let mut tr = FakeInputTransport { status: 0, notifies: 0 };
        let mut dma = [0u8; 4096];
        let mut drv = VirtioInputDriver::new(1024, 768);

        drv.init_device(&mut tr, &mut dma, 0x0340_0000).unwrap();
        assert_ne!(tr.status & STATUS_DRIVER_OK, 0);
        assert_eq!(tr.notifies, 1);

        // 模擬 QEMU virtio-tablet 移至畫面左下角 Taskbar 啟動鍵 (x=24, y=746) 並按下左鍵，隨後按 Super 鍵
        let raw_x = ((24u64 * 32_767 + 511) / 1023) as u32;
        let raw_y = ((746u64 * 32_767 + 383) / 767) as u32;
        inject_device_events(
            &mut dma,
            0,
            &[
                VirtioInputEvent { event_type: EV_ABS, code: ABS_X, value: raw_x },
                VirtioInputEvent { event_type: EV_ABS, code: ABS_Y, value: raw_y },
                VirtioInputEvent { event_type: EV_SYN, code: SYN_REPORT, value: 0 },
                VirtioInputEvent { event_type: EV_KEY, code: BTN_LEFT, value: 1 },
                VirtioInputEvent { event_type: EV_SYN, code: SYN_REPORT, value: 0 },
                VirtioInputEvent { event_type: EV_KEY, code: KEY_LEFTMETA, value: 1 },
            ],
        );

        let mut msgs = [InputEventMsg::PointerMove { x: 0, y: 0 }; 8];
        let n = drv.poll_events(&mut tr, &mut dma, &mut msgs);
        assert_eq!(n, 4);
        assert_eq!(msgs[0], InputEventMsg::PointerMove { x: 24, y: 746 });
        assert_eq!(msgs[1], InputEventMsg::PointerButton { button: 0, pressed: true, x: 24, y: 746 });
        assert_eq!(msgs[2], InputEventMsg::KeyInput { keycode: KEY_LEFTMETA, modifiers: 0, pressed: true });
        assert_eq!(msgs[3], InputEventMsg::SemanticNav { action: NavAction::ToggleAllApps });
        assert_eq!(tr.notifies, 2);
    }

    #[test]
    fn verify_ctrl_c_and_dual_ctrl_modifier_tracking() {
        let mut drv = VirtioInputDriver::new(1024, 768);
        let mut out = [InputEventMsg::PointerMove { x: 0, y: 0 }; 8];
        let mut len = 0usize;

        drv.process_raw_event(VirtioInputEvent { event_type: EV_KEY, code: KEY_LEFTCTRL, value: 1 }, &mut out, &mut len);
        drv.process_raw_event(VirtioInputEvent { event_type: EV_KEY, code: 46, value: 1 }, &mut out, &mut len); // C
        drv.process_raw_event(VirtioInputEvent { event_type: EV_KEY, code: KEY_RIGHTCTRL, value: 1 }, &mut out, &mut len);
        drv.process_raw_event(VirtioInputEvent { event_type: EV_KEY, code: KEY_LEFTCTRL, value: 0 }, &mut out, &mut len);
        drv.process_raw_event(VirtioInputEvent { event_type: EV_KEY, code: 46, value: 1 }, &mut out, &mut len);
        drv.process_raw_event(VirtioInputEvent { event_type: EV_KEY, code: KEY_RIGHTCTRL, value: 0 }, &mut out, &mut len);
        drv.process_raw_event(VirtioInputEvent { event_type: EV_KEY, code: 46, value: 1 }, &mut out, &mut len);

        assert_eq!(out[1], InputEventMsg::KeyInput { keycode: 46, modifiers: 0x02, pressed: true });
        assert_eq!(out[4], InputEventMsg::KeyInput { keycode: 46, modifiers: 0x02, pressed: true });
        assert_eq!(out[6], InputEventMsg::KeyInput { keycode: 46, modifiers: 0x00, pressed: true });
    }

    #[test]
    fn verify_mouse_wheel_rel_events() {
        let mut drv = VirtioInputDriver::new(1024, 768);
        drv.set_cursor_pos(300, 240);
        let mut out = [InputEventMsg::PointerMove { x: 0, y: 0 }; 8];
        let mut len = 0usize;

        drv.process_raw_event(VirtioInputEvent { event_type: EV_REL, code: REL_WHEEL, value: 1 }, &mut out, &mut len);
        drv.process_raw_event(VirtioInputEvent { event_type: EV_REL, code: REL_WHEEL, value: (-2i32) as u32 }, &mut out, &mut len);
        drv.process_raw_event(VirtioInputEvent { event_type: EV_REL, code: REL_HWHEEL, value: 1 }, &mut out, &mut len);

        assert_eq!(len, 3);
        assert_eq!(out[0], InputEventMsg::PointerWheel { delta_x: 0, delta_y: 1, x: 300, y: 240 });
        assert_eq!(out[1], InputEventMsg::PointerWheel { delta_x: 0, delta_y: -2, x: 300, y: 240 });
        assert_eq!(out[2], InputEventMsg::PointerWheel { delta_x: 1, delta_y: 0, x: 300, y: 240 });
    }
}
