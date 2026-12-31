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
pub const ABS_Z: u16 = 0x02;
pub const ABS_RX: u16 = 0x03;
pub const ABS_RY: u16 = 0x04;
pub const ABS_RZ: u16 = 0x05;
pub const ABS_HAT0X: u16 = 0x10;
pub const ABS_HAT0Y: u16 = 0x11;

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

pub const VIRTIO_INPUT_CFG_ID_NAME: u8 = 0x01;
pub const VIRTIO_INPUT_CFG_ID_DEVIDS: u8 = 0x03;
pub const VIRTIO_INPUT_CFG_EV_BITS: u8 = 0x11;
pub const VIRTIO_INPUT_CFG_ABS_INFO: u8 = 0x12;

pub const BTN_SOUTH: u16 = 0x130;
pub const BTN_EAST: u16 = 0x131;
pub const BTN_C: u16 = 0x132;
pub const BTN_NORTH: u16 = 0x133;
pub const BTN_WEST: u16 = 0x134;
pub const BTN_TL: u16 = 0x136;
pub const BTN_TR: u16 = 0x137;
pub const BTN_TL2: u16 = 0x138;
pub const BTN_TR2: u16 = 0x139;
pub const BTN_SELECT: u16 = 0x13A;
pub const BTN_START: u16 = 0x13B;
pub const BTN_MODE: u16 = 0x13C;
pub const BTN_THUMBL: u16 = 0x13D;
pub const BTN_THUMBR: u16 = 0x13E;

pub const BTN_DPAD_UP: u16 = 0x220;
pub const BTN_DPAD_DOWN: u16 = 0x221;
pub const BTN_DPAD_LEFT: u16 = 0x222;
pub const BTN_DPAD_RIGHT: u16 = 0x223;

pub const RAW_GP_BTN_SOUTH: u16 = 1 << 0;
pub const RAW_GP_BTN_EAST: u16 = 1 << 1;
pub const RAW_GP_BTN_WEST: u16 = 1 << 2;
pub const RAW_GP_BTN_NORTH: u16 = 1 << 3;
pub const RAW_GP_BTN_LB: u16 = 1 << 4;
pub const RAW_GP_BTN_RB: u16 = 1 << 5;
pub const RAW_GP_BTN_SELECT: u16 = 1 << 6;
pub const RAW_GP_BTN_START: u16 = 1 << 7;
pub const RAW_GP_BTN_GUIDE: u16 = 1 << 8;
pub const RAW_GP_BTN_L3: u16 = 1 << 9;
pub const RAW_GP_BTN_R3: u16 = 1 << 10;

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum InputDeviceKind {
    PointerOrKeyboard = 0,
    Gamepad = 1,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AxisRange {
    pub min: i32,
    pub max: i32,
}

impl AxisRange {
    pub const fn signed_16bit() -> Self {
        Self { min: -32_768, max: 32_767 }
    }

    pub const fn trigger_8bit() -> Self {
        Self { min: 0, max: 255 }
    }

    pub fn normalize_signed_permille(self, raw: i32) -> i16 {
        let span = (self.max as i64) - (self.min as i64);
        if span <= 0 {
            return 0;
        }
        let clamped = (raw as i64).clamp(self.min as i64, self.max as i64);
        if self.min < 0 && self.max > 0 && (self.min as i64 + self.max as i64).abs() <= 1 {
            if clamped == 0 {
                0
            } else if clamped > 0 {
                ((clamped * 1000) / (self.max as i64)).clamp(-1000, 1000) as i16
            } else {
                ((clamped * 1000) / (-(self.min as i64))).clamp(-1000, 1000) as i16
            }
        } else {
            (((2 * clamped - (self.min as i64 + self.max as i64)) * 1000) / span)
                .clamp(-1000, 1000) as i16
        }
    }

    pub fn normalize_unsigned_permille(self, raw: i32) -> u16 {
        let span = (self.max as i64) - (self.min as i64);
        if span <= 0 {
            return 0;
        }
        let clamped = (raw as i64).clamp(self.min as i64, self.max as i64);
        (((clamped - (self.min as i64)) * 1000) / span).clamp(0, 1000) as u16
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RawGamepadState {
    pub name: [u8; 40],
    pub name_len: u8,
    pub vendor_id: u16,
    pub product_id: u16,
    pub lx_permille: i16,
    pub ly_permille: i16,
    pub rx_permille: i16,
    pub ry_permille: i16,
    pub lt_permille: u16,
    pub rt_permille: u16,
    pub hat_x: i8,
    pub hat_y: i8,
    pub raw_buttons: u16,
    pub has_ff_queue: bool,
    pub rumble_pulses: u32,
    pub event_seq: u32,
}

impl RawGamepadState {
    pub const fn empty() -> Self {
        Self {
            name: [0u8; 40],
            name_len: 0,
            vendor_id: 0,
            product_id: 0,
            lx_permille: 0,
            ly_permille: 0,
            rx_permille: 0,
            ry_permille: 0,
            lt_permille: 0,
            rt_permille: 0,
            hat_x: 0,
            hat_y: 0,
            raw_buttons: 0,
            has_ff_queue: false,
            rumble_pulses: 0,
            event_seq: 0,
        }
    }

    pub fn name_str(&self) -> &str {
        let len = (self.name_len as usize).min(self.name.len());
        core::str::from_utf8(&self.name[..len]).unwrap_or("VirtIO HID Gamepad")
    }
}

fn ascii_contains_ci(hay: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() || hay.len() < needle_lower.len() {
        return false;
    }
    let limit = hay.len() - needle_lower.len();
    let mut i = 0usize;
    while i <= limit {
        let mut ok = true;
        let mut j = 0usize;
        while j < needle_lower.len() {
            let c = hay[i + j].to_ascii_lowercase();
            if c != needle_lower[j] {
                ok = false;
                break;
            }
            j += 1;
        }
        if ok {
            return true;
        }
        i += 1;
    }
    false
}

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
    device_kind: InputDeviceKind,
    stick_x_range: AxisRange,
    stick_y_range: AxisRange,
    stick_rx_range: AxisRange,
    stick_ry_range: AxisRange,
    trig_lt_range: AxisRange,
    trig_rt_range: AxisRange,
    gamepad: RawGamepadState,
    dpad_btn_mask: u8,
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
            device_kind: InputDeviceKind::PointerOrKeyboard,
            stick_x_range: AxisRange::signed_16bit(),
            stick_y_range: AxisRange::signed_16bit(),
            stick_rx_range: AxisRange::signed_16bit(),
            stick_ry_range: AxisRange::signed_16bit(),
            trig_lt_range: AxisRange::trigger_8bit(),
            trig_rt_range: AxisRange::trigger_8bit(),
            gamepad: RawGamepadState::empty(),
            dpad_btn_mask: 0,
        }
    }

    pub const fn cursor_pos(&self) -> (i32, i32) {
        (self.cursor_x, self.cursor_y)
    }

    pub const fn device_kind(&self) -> InputDeviceKind {
        self.device_kind
    }

    pub const fn gamepad_state(&self) -> &RawGamepadState {
        &self.gamepad
    }

    pub fn trigger_rumble_pulse(&mut self, _duration_ms: u16) {
        if self.device_kind == InputDeviceKind::Gamepad {
            self.gamepad.rumble_pulses = self.gamepad.rumble_pulses.wrapping_add(1);
        }
    }

    fn read_abs_info<T: VirtioTransport>(transport: &mut T, axis: u8) -> Option<AxisRange> {
        transport.write_config_u8(0, VIRTIO_INPUT_CFG_ABS_INFO);
        transport.write_config_u8(1, axis);
        if transport.read_config_u8(2) >= 8 {
            let min = i32::from_le_bytes([
                transport.read_config_u8(8),
                transport.read_config_u8(9),
                transport.read_config_u8(10),
                transport.read_config_u8(11),
            ]);
            let max = i32::from_le_bytes([
                transport.read_config_u8(12),
                transport.read_config_u8(13),
                transport.read_config_u8(14),
                transport.read_config_u8(15),
            ]);
            if max > min {
                return Some(AxisRange { min, max });
            }
        }
        None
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

        // 1. 讀取 VIRTIO_INPUT_CFG_ID_NAME 與 CFG_ID_DEVIDS 取得真實裝置名稱及 VID/PID
        transport.write_config_u8(0, VIRTIO_INPUT_CFG_ID_NAME);
        transport.write_config_u8(1, 0);
        let raw_name_len = (transport.read_config_u8(2) as usize).min(self.gamepad.name.len());
        let mut clean_len = 0usize;
        for i in 0..raw_name_len {
            let ch = transport.read_config_u8(8 + i);
            if ch == 0 {
                break;
            }
            self.gamepad.name[clean_len] = ch;
            clean_len += 1;
        }
        self.gamepad.name_len = clean_len as u8;

        transport.write_config_u8(0, VIRTIO_INPUT_CFG_ID_DEVIDS);
        transport.write_config_u8(1, 0);
        if transport.read_config_u8(2) >= 8 {
            self.gamepad.vendor_id =
                u16::from_le_bytes([transport.read_config_u8(10), transport.read_config_u8(11)]);
            self.gamepad.product_id =
                u16::from_le_bytes([transport.read_config_u8(12), transport.read_config_u8(13)]);
        }

        // 2. 檢查 EV_KEY 位元圖是否具備 BTN_GAMEPAD (0x130..0x13F) 及搖桿專屬軸
        let mut is_gamepad = ascii_contains_ci(&self.gamepad.name[..clean_len], b"gamepad")
            || ascii_contains_ci(&self.gamepad.name[..clean_len], b"controller")
            || ascii_contains_ci(&self.gamepad.name[..clean_len], b"joystick");

        transport.write_config_u8(0, VIRTIO_INPUT_CFG_EV_BITS);
        transport.write_config_u8(1, EV_KEY as u8);
        let key_bits_len = transport.read_config_u8(2) as usize;
        if key_bits_len > 38 {
            let b38 = transport.read_config_u8(8 + 38);
            let b39 = if key_bits_len > 39 { transport.read_config_u8(8 + 39) } else { 0 };
            if b38 != 0 || b39 != 0 {
                is_gamepad = true;
            }
        }

        let rx_info = Self::read_abs_info(transport, ABS_RX as u8);
        let ry_info = Self::read_abs_info(transport, ABS_RY as u8);
        let hat_info = Self::read_abs_info(transport, ABS_HAT0X as u8);
        if rx_info.is_some() || ry_info.is_some() || hat_info.is_some() {
            is_gamepad = true;
        }

        let x_info = Self::read_abs_info(transport, ABS_X as u8);
        let y_info = Self::read_abs_info(transport, ABS_Y as u8);
        if let Some(xr) = x_info {
            if xr.min < 0 {
                is_gamepad = true;
            }
        }

        self.gamepad.has_ff_queue = transport.queue_max_size(1) > 0;
        transport.write_config_u8(0, 0);

        if is_gamepad {
            self.device_kind = InputDeviceKind::Gamepad;
            if self.gamepad.name_len == 0 {
                let fallback = b"VirtIO HID Gamepad";
                self.gamepad.name[..fallback.len()].copy_from_slice(fallback);
                self.gamepad.name_len = fallback.len() as u8;
            }
            if let Some(r) = x_info {
                self.stick_x_range = r;
            }
            if let Some(r) = y_info {
                self.stick_y_range = r;
            }
            if let Some(r) = rx_info {
                self.stick_rx_range = r;
            }
            if let Some(r) = ry_info {
                self.stick_ry_range = r;
            }
            if let Some(r) = Self::read_abs_info(transport, ABS_Z as u8) {
                self.trig_lt_range = r;
            }
            if let Some(r) = Self::read_abs_info(transport, ABS_RZ as u8) {
                self.trig_rt_range = r;
            }
            transport.write_config_u8(0, 0);
        } else {
            if let Some(xr) = x_info {
                if xr.max >= 64 {
                    self.abs_max_x = xr.max as u32;
                }
            }
            if let Some(yr) = y_info {
                if yr.max >= 64 {
                    self.abs_max_y = yr.max as u32;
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
                if matches!(ev.code, ABS_Z | ABS_RX | ABS_RY | ABS_RZ | ABS_HAT0X | ABS_HAT0Y) {
                    self.device_kind = InputDeviceKind::Gamepad;
                }
                if self.device_kind == InputDeviceKind::Gamepad {
                    let sval = ev.value as i32;
                    match ev.code {
                        ABS_X => self.gamepad.lx_permille = self.stick_x_range.normalize_signed_permille(sval),
                        ABS_Y => self.gamepad.ly_permille = self.stick_y_range.normalize_signed_permille(sval),
                        ABS_RX => self.gamepad.rx_permille = self.stick_rx_range.normalize_signed_permille(sval),
                        ABS_RY => self.gamepad.ry_permille = self.stick_ry_range.normalize_signed_permille(sval),
                        ABS_Z => {
                            let v = self.trig_lt_range.normalize_unsigned_permille(sval);
                            self.gamepad.lt_permille = v;
                        }
                        ABS_RZ => {
                            let v = self.trig_rt_range.normalize_unsigned_permille(sval);
                            self.gamepad.rt_permille = v;
                        }
                        ABS_HAT0X => self.gamepad.hat_x = sval.clamp(-1, 1) as i8,
                        ABS_HAT0Y => self.gamepad.hat_y = sval.clamp(-1, 1) as i8,
                        _ => {}
                    }
                    self.gamepad.event_seq = self.gamepad.event_seq.wrapping_add(1);
                } else if ev.code == ABS_X {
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
                if (BTN_SOUTH..=BTN_THUMBR).contains(&ev.code)
                    || (BTN_DPAD_UP..=BTN_DPAD_RIGHT).contains(&ev.code)
                {
                    self.device_kind = InputDeviceKind::Gamepad;
                    if self.gamepad.name_len == 0 {
                        let fallback = b"VirtIO HID Gamepad";
                        self.gamepad.name[..fallback.len()].copy_from_slice(fallback);
                        self.gamepad.name_len = fallback.len() as u8;
                    }
                    let gp_bit: u16 = match ev.code {
                        BTN_SOUTH => RAW_GP_BTN_SOUTH,
                        BTN_EAST => RAW_GP_BTN_EAST,
                        BTN_WEST => RAW_GP_BTN_WEST,
                        BTN_NORTH => RAW_GP_BTN_NORTH,
                        BTN_TL => RAW_GP_BTN_LB,
                        BTN_TR => RAW_GP_BTN_RB,
                        BTN_SELECT => RAW_GP_BTN_SELECT,
                        BTN_START => RAW_GP_BTN_START,
                        BTN_MODE => RAW_GP_BTN_GUIDE,
                        BTN_THUMBL => RAW_GP_BTN_L3,
                        BTN_THUMBR => RAW_GP_BTN_R3,
                        BTN_TL2 => {
                            self.gamepad.lt_permille = if pressed { 1000 } else { 0 };
                            0
                        }
                        BTN_TR2 => {
                            self.gamepad.rt_permille = if pressed { 1000 } else { 0 };
                            0
                        }
                        _ => 0,
                    };
                    if gp_bit != 0 {
                        if pressed {
                            self.gamepad.raw_buttons |= gp_bit;
                        } else {
                            self.gamepad.raw_buttons &= !gp_bit;
                        }
                    }
                    let dbit: u8 = match ev.code {
                        BTN_DPAD_UP => 1 << 0,
                        BTN_DPAD_DOWN => 1 << 1,
                        BTN_DPAD_LEFT => 1 << 2,
                        BTN_DPAD_RIGHT => 1 << 3,
                        _ => 0,
                    };
                    if dbit != 0 {
                        if pressed {
                            self.dpad_btn_mask |= dbit;
                        } else {
                            self.dpad_btn_mask &= !dbit;
                        }
                        self.gamepad.hat_y = if (self.dpad_btn_mask & 1) != 0 {
                            -1
                        } else if (self.dpad_btn_mask & 2) != 0 {
                            1
                        } else {
                            0
                        };
                        self.gamepad.hat_x = if (self.dpad_btn_mask & 4) != 0 {
                            -1
                        } else if (self.dpad_btn_mask & 8) != 0 {
                            1
                        } else {
                            0
                        };
                    }
                    self.gamepad.event_seq = self.gamepad.event_seq.wrapping_add(1);
                    return;
                }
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

    struct FakeGamepadTransport {
        status: u8,
        sel: u8,
        subsel: u8,
        notifies: usize,
    }

    impl VirtioTransport for FakeGamepadTransport {
        fn device_id(&self) -> u32 { VIRTIO_DEV_INPUT }
        fn version(&self) -> u8 { 2 }
        fn read_status(&self) -> u8 { self.status }
        fn write_status(&mut self, s: u8) { self.status = s; }
        fn read_device_features(&mut self) -> u64 { VIRTIO_F_VERSION_1 }
        fn write_driver_features(&mut self, _f: u64) {}
        fn queue_max_size(&mut self, q: u16) -> u16 { if q <= 1 { 16 } else { 0 } }
        fn setup_queue(&mut self, _q: u16, _sz: u16, _iova: u64) -> Result<(), VirtioError> { Ok(()) }
        fn notify_queue(&mut self, _q: u16) { self.notifies += 1; }
        fn ack_interrupt(&mut self) -> u32 { 1 }
        fn read_config_u8(&self, o: usize) -> u8 {
            match (self.sel, self.subsel) {
                (VIRTIO_INPUT_CFG_ID_NAME, 0) => {
                    let name = b"Liberate VirtIO Gamepad";
                    if o == 2 {
                        name.len() as u8
                    } else if (8..8 + name.len()).contains(&o) {
                        name[o - 8]
                    } else {
                        0
                    }
                }
                (VIRTIO_INPUT_CFG_ID_DEVIDS, 0) => {
                    let ids: [u8; 8] = [0x06, 0x00, 0xF4, 0x1A, 0x52, 0x10, 0x01, 0x00];
                    if o == 2 { 8 } else if (8..16).contains(&o) { ids[o - 8] } else { 0 }
                }
                (VIRTIO_INPUT_CFG_EV_BITS, 1) => {
                    if o == 2 { 40 } else if o == 8 + 38 { 0x1F } else { 0 }
                }
                (VIRTIO_INPUT_CFG_ABS_INFO, ax) if matches!(ax, 0 | 1 | 3 | 4) => {
                    let mut payload = [0u8; 8];
                    payload[0..4].copy_from_slice(&(-32_768i32).to_le_bytes());
                    payload[4..8].copy_from_slice(&32_767i32.to_le_bytes());
                    if o == 2 { 8 } else if (8..16).contains(&o) { payload[o - 8] } else { 0 }
                }
                _ => 0,
            }
        }
        fn write_config_u8(&mut self, o: usize, v: u8) {
            if o == 0 { self.sel = v; } else if o == 1 { self.subsel = v; }
        }
    }

    #[test]
    fn verify_x6a_gamepad_config_detection_axes_normalization_and_buttons() {
        let mut tr = FakeGamepadTransport { status: 0, sel: 0, subsel: 0, notifies: 0 };
        let mut dma = [0u8; 4096];
        let mut drv = VirtioInputDriver::new(1024, 768);
        drv.init_device(&mut tr, &mut dma, 0x0400_0000).unwrap();

        assert_eq!(drv.device_kind(), InputDeviceKind::Gamepad);
        assert_eq!(drv.gamepad_state().name_str(), "Liberate VirtIO Gamepad");
        assert_eq!(drv.gamepad_state().vendor_id, 0x1AF4);
        assert_eq!(drv.gamepad_state().product_id, 0x1052);
        assert!(drv.gamepad_state().has_ff_queue);

        let orig_cursor = drv.cursor_pos();
        inject_device_events(
            &mut dma,
            0,
            &[
                VirtioInputEvent { event_type: EV_ABS, code: ABS_X, value: 16_384 },
                VirtioInputEvent { event_type: EV_ABS, code: ABS_Y, value: (-32_768i32) as u32 },
                VirtioInputEvent { event_type: EV_ABS, code: ABS_Z, value: 255 },
                VirtioInputEvent { event_type: EV_KEY, code: BTN_SOUTH, value: 1 },
                VirtioInputEvent { event_type: EV_ABS, code: ABS_HAT0X, value: (-1i32) as u32 },
                VirtioInputEvent { event_type: EV_SYN, code: SYN_REPORT, value: 0 },
            ],
        );

        let mut msgs = [InputEventMsg::PointerMove { x: 0, y: 0 }; 8];
        let n = drv.poll_events(&mut tr, &mut dma, &mut msgs);
        // 手把搖桿 EV_ABS 絕不應被誤當成平板絕對游標事件
        assert_eq!(n, 0);
        assert_eq!(drv.cursor_pos(), orig_cursor);

        let gp = drv.gamepad_state();
        assert!((gp.lx_permille - 500).abs() <= 2);
        assert_eq!(gp.ly_permille, -1000);
        assert_eq!(gp.lt_permille, 1000);
        assert_eq!(gp.hat_x, -1);
        assert_ne!(gp.raw_buttons & RAW_GP_BTN_SOUTH, 0);
    }
}
