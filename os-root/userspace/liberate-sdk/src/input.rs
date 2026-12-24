//! Liberate User-Space 完整鍵盤 ASCII、方向鍵與快捷鍵解碼器（`#![no_std]`、零 `unsafe`）

#![forbid(unsafe_code)]

use crate::window::KeyPressEvent;

/// 修飾鍵位元遮罩（與 `drv-virtio-input` 及 `desktop-shell` 完全一致）
pub const MOD_SHIFT: u8 = 0x01;
pub const MOD_CTRL: u8 = 0x02;
pub const MOD_ALT: u8 = 0x04;

// Linux evdev 標準修飾與導覽鍵碼
pub const KEY_ESC: u16 = 1;
pub const KEY_BACKSPACE: u16 = 14;
pub const KEY_TAB: u16 = 15;
pub const KEY_ENTER: u16 = 28;
pub const KEY_LEFTCTRL: u16 = 29;
pub const KEY_LEFTSHIFT: u16 = 42;
pub const KEY_RIGHTSHIFT: u16 = 54;
pub const KEY_LEFTALT: u16 = 56;
pub const KEY_CAPSLOCK: u16 = 58;
pub const KEY_KPENTER: u16 = 96;
pub const KEY_RIGHTCTRL: u16 = 97;
pub const KEY_RIGHTALT: u16 = 100;
pub const KEY_HOME: u16 = 102;
pub const KEY_UP: u16 = 103;
pub const KEY_PAGEUP: u16 = 104;
pub const KEY_LEFT: u16 = 105;
pub const KEY_RIGHT: u16 = 106;
pub const KEY_END: u16 = 107;
pub const KEY_DOWN: u16 = 108;
pub const KEY_PAGEDOWN: u16 = 109;
pub const KEY_DELETE: u16 = 111;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ShortcutAction {
    Save,
    Copy,
    Paste,
    Cut,
    SelectAll,
    NewFile,
    OpenFile,
    Undo,
    Quit,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DecodedKey {
    Char(char),
    Enter,
    Backspace,
    Delete,
    Tab,
    Escape,
    ArrowUp,
    ArrowDown,
    ArrowLeft,
    ArrowRight,
    Home,
    End,
    PageUp,
    PageDown,
    Shortcut(ShortcutAction),
}

/// 具狀態之鍵盤解碼器：同時追蹤實體修飾鍵狀態並相容事件自帶 `modifiers` 位元遮罩
#[derive(Copy, Clone, Debug, Default)]
pub struct KeyDecoder {
    left_shift: bool,
    right_shift: bool,
    left_ctrl: bool,
    right_ctrl: bool,
    left_alt: bool,
    right_alt: bool,
    caps_lock: bool,
}

impl KeyDecoder {
    pub const fn new() -> Self {
        Self {
            left_shift: false,
            right_shift: false,
            left_ctrl: false,
            right_ctrl: false,
            left_alt: false,
            right_alt: false,
            caps_lock: false,
        }
    }

    pub const fn shift_held(&self) -> bool {
        self.left_shift || self.right_shift
    }

    pub const fn ctrl_held(&self) -> bool {
        self.left_ctrl || self.right_ctrl
    }

    pub const fn alt_held(&self) -> bool {
        self.left_alt || self.right_alt
    }

    pub const fn caps_lock(&self) -> bool {
        self.caps_lock
    }

    /// 餵入一筆信箱鍵盤事件，若產生可處理字元、導覽鍵或快捷鍵則回傳 `Some(DecodedKey)`
    pub fn feed(&mut self, ev: KeyPressEvent) -> Option<DecodedKey> {
        match ev.keycode {
            KEY_LEFTSHIFT => {
                self.left_shift = ev.pressed;
                return None;
            }
            KEY_RIGHTSHIFT => {
                self.right_shift = ev.pressed;
                return None;
            }
            KEY_LEFTCTRL => {
                self.left_ctrl = ev.pressed;
                return None;
            }
            KEY_RIGHTCTRL => {
                self.right_ctrl = ev.pressed;
                return None;
            }
            KEY_LEFTALT => {
                self.left_alt = ev.pressed;
                return None;
            }
            KEY_RIGHTALT => {
                self.right_alt = ev.pressed;
                return None;
            }
            KEY_CAPSLOCK => {
                if ev.pressed {
                    self.caps_lock = !self.caps_lock;
                }
                return None;
            }
            _ => {}
        }

        if !ev.pressed {
            return None;
        }

        let shift = self.shift_held() || ((ev.modifiers & MOD_SHIFT) != 0);
        let ctrl = self.ctrl_held() || ((ev.modifiers & MOD_CTRL) != 0);
        let alt = self.alt_held() || ((ev.modifiers & MOD_ALT) != 0);

        decode_pressed_keycode(ev.keycode, shift, ctrl, alt, self.caps_lock)
    }
}

/// 無狀態單次解碼（直接依據事件自帶 `modifiers` 位元遮罩）
pub const fn decode_key_stateless(ev: KeyPressEvent) -> Option<DecodedKey> {
    if !ev.pressed {
        return None;
    }
    let shift = (ev.modifiers & MOD_SHIFT) != 0;
    let ctrl = (ev.modifiers & MOD_CTRL) != 0;
    let alt = (ev.modifiers & MOD_ALT) != 0;
    decode_pressed_keycode(ev.keycode, shift, ctrl, alt, false)
}

const fn decode_pressed_keycode(
    keycode: u16,
    shift: bool,
    ctrl: bool,
    alt: bool,
    caps_lock: bool,
) -> Option<DecodedKey> {
    if ctrl && !alt {
        let act = match keycode {
            31 => Some(ShortcutAction::Save),      // Ctrl+S
            46 => Some(ShortcutAction::Copy),      // Ctrl+C
            47 => Some(ShortcutAction::Paste),     // Ctrl+V
            45 => Some(ShortcutAction::Cut),       // Ctrl+X
            30 => Some(ShortcutAction::SelectAll), // Ctrl+A
            49 => Some(ShortcutAction::NewFile),   // Ctrl+N
            24 => Some(ShortcutAction::OpenFile),  // Ctrl+O
            44 => Some(ShortcutAction::Undo),      // Ctrl+Z
            16 => Some(ShortcutAction::Quit),      // Ctrl+Q
            _ => None,
        };
        if let Some(a) = act {
            return Some(DecodedKey::Shortcut(a));
        }
    }

    match keycode {
        KEY_ENTER | KEY_KPENTER => return Some(DecodedKey::Enter),
        KEY_BACKSPACE => return Some(DecodedKey::Backspace),
        KEY_DELETE => return Some(DecodedKey::Delete),
        KEY_TAB => return Some(DecodedKey::Tab),
        KEY_ESC => return Some(DecodedKey::Escape),
        KEY_UP => return Some(DecodedKey::ArrowUp),
        KEY_DOWN => return Some(DecodedKey::ArrowDown),
        KEY_LEFT => return Some(DecodedKey::ArrowLeft),
        KEY_RIGHT => return Some(DecodedKey::ArrowRight),
        KEY_HOME => return Some(DecodedKey::Home),
        KEY_END => return Some(DecodedKey::End),
        KEY_PAGEUP => return Some(DecodedKey::PageUp),
        KEY_PAGEDOWN => return Some(DecodedKey::PageDown),
        _ => {}
    }

    if ctrl || alt {
        return None;
    }

    let upper = shift ^ caps_lock;
    let ch = match keycode {
        // 數字列與 Shift 符號
        2 => if shift { '!' } else { '1' },
        3 => if shift { '@' } else { '2' },
        4 => if shift { '#' } else { '3' },
        5 => if shift { '$' } else { '4' },
        6 => if shift { '%' } else { '5' },
        7 => if shift { '^' } else { '6' },
        8 => if shift { '&' } else { '7' },
        9 => if shift { '*' } else { '8' },
        10 => if shift { '(' } else { '9' },
        11 => if shift { ')' } else { '0' },
        12 => if shift { '_' } else { '-' },
        13 => if shift { '+' } else { '=' },

        // 第一排字母
        16 => if upper { 'Q' } else { 'q' },
        17 => if upper { 'W' } else { 'w' },
        18 => if upper { 'E' } else { 'e' },
        19 => if upper { 'R' } else { 'r' },
        20 => if upper { 'T' } else { 't' },
        21 => if upper { 'Y' } else { 'y' },
        22 => if upper { 'U' } else { 'u' },
        23 => if upper { 'I' } else { 'i' },
        24 => if upper { 'O' } else { 'o' },
        25 => if upper { 'P' } else { 'p' },
        26 => if shift { '{' } else { '[' },
        27 => if shift { '}' } else { ']' },

        // 第二排字母
        30 => if upper { 'A' } else { 'a' },
        31 => if upper { 'S' } else { 's' },
        32 => if upper { 'D' } else { 'd' },
        33 => if upper { 'F' } else { 'f' },
        34 => if upper { 'G' } else { 'g' },
        35 => if upper { 'H' } else { 'h' },
        36 => if upper { 'J' } else { 'j' },
        37 => if upper { 'K' } else { 'k' },
        38 => if upper { 'L' } else { 'l' },
        39 => if shift { ':' } else { ';' },
        40 => if shift { '"' } else { '\'' },
        41 => if shift { '~' } else { '`' },
        43 => if shift { '|' } else { '\\' },

        // 第三排字母
        44 => if upper { 'Z' } else { 'z' },
        45 => if upper { 'X' } else { 'x' },
        46 => if upper { 'C' } else { 'c' },
        47 => if upper { 'V' } else { 'v' },
        48 => if upper { 'B' } else { 'b' },
        49 => if upper { 'N' } else { 'n' },
        50 => if upper { 'M' } else { 'm' },
        51 => if shift { '<' } else { ',' },
        52 => if shift { '>' } else { '.' },
        53 => if shift { '?' } else { '/' },
        57 => ' ',

        // 數字鍵盤
        55 => '*',
        71 => '7',
        72 => '8',
        73 => '9',
        74 => '-',
        75 => '4',
        76 => '5',
        77 => '6',
        78 => '+',
        79 => '1',
        80 => '2',
        81 => '3',
        82 => '0',
        83 => '.',
        98 => '/',

        _ => return None,
    };

    Some(DecodedKey::Char(ch))
}
