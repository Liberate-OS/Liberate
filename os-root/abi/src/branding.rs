// abi/src/branding.rs
#![forbid(unsafe_code)]

pub const OS_NAME: &str = "Liberate";
pub const OS_VERSION: &str = "v0.1.27";
pub const KERNEL_NAME: &str = "LB Kernel";
pub const KERNEL_VERSION: &str = "v0.1.27";
pub const COPYRIGHT_OWNER: &str = "HKERX";
pub const COPYRIGHT_NOTICE_UTF8: &str = "© HKERX";
pub const COPYRIGHT_NOTICE_ASCII: &str = "(C) HKERX";
pub const BOOT_BANNER_ASCII: &str = "LIBERATE | LB KERNEL (C) HKERX - WC FB";

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RgbColor {
    pub r: u8,
    pub g: u8,
    pub b: u8,
}

impl RgbColor {
    #[inline]
    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b }
    }

    #[inline]
    pub const fn from_hex(hex: u32) -> Self {
        Self {
            r: ((hex >> 16) & 0xFF) as u8,
            g: ((hex >> 8) & 0xFF) as u8,
            b: (hex & 0xFF) as u8,
        }
    }

    #[inline]
    pub const fn to_array(self) -> [u8; 3] {
        [self.r, self.g, self.b]
    }

    /// 8-bit 整數線性插值（t = 0 回傳 self，t = 255 回傳 other）
    #[inline]
    pub const fn lerp(self, other: Self, t: u8) -> Self {
        let tt = t as u32;
        let inv = 255 - tt;
        Self {
            r: ((self.r as u32 * inv + other.r as u32 * tt + 127) / 255) as u8,
            g: ((self.g as u32 * inv + other.g as u32 * tt + 127) / 255) as u8,
            b: ((self.b as u32 * inv + other.b as u32 * tt + 127) / 255) as u8,
        }
    }
}

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RgbaColor {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

impl RgbaColor {
    #[inline]
    pub const fn rgba(r: u8, g: u8, b: u8, a: u8) -> Self {
        Self { r, g, b, a }
    }

    #[inline]
    pub const fn from_rgb(c: RgbColor, a: u8) -> Self {
        Self {
            r: c.r,
            g: c.g,
            b: c.b,
            a,
        }
    }

    /// 零除法 32-bit SWAR Alpha 疊色（單暫存器並行混算 R/B 通道，Pentium III P6 ALU 友善）
    #[inline]
    pub const fn blend_over(self, dst: RgbColor) -> RgbColor {
        if self.a == 255 {
            return RgbColor::rgb(self.r, self.g, self.b);
        }
        if self.a == 0 {
            return dst;
        }
        let a256 = (self.a as u32) + ((self.a as u32) >> 7); // 1..=256
        let inv256 = 256 - a256;
        let src_rb = ((self.r as u32) << 16) | (self.b as u32);
        let dst_rb = ((dst.r as u32) << 16) | (dst.b as u32);
        let rb = ((src_rb * a256 + dst_rb * inv256 + 0x0080_0080) >> 8) & 0x00FF_00FF;
        let g = ((self.g as u32) * a256 + (dst.g as u32) * inv256 + 128) >> 8;
        RgbColor {
            r: (rb >> 16) as u8,
            g: g as u8,
            b: (rb & 0xFF) as u8,
        }
    }
}

/// Liberate 官方品牌色票（© HKERX）
pub struct LiberatePalette;

impl LiberatePalette {
    /// 預設主色 #363559（深藍紫基底、頂部選單列、底部工作列）
    pub const PRIMARY: RgbColor = RgbColor::from_hex(0x363559);
    /// 預設副色 #FFDE59（焦點外框、作用中指示、品牌高亮）
    pub const SECONDARY: RgbColor = RgbColor::from_hex(0xFFDE59);
    /// 建議色：輔助紫 #634FA2
    pub const ACCENT_VIOLET: RgbColor = RgbColor::from_hex(0x634FA2);
    /// 建議色：淺薰衣草 #D9D2E9
    pub const SURFACE_MIST: RgbColor = RgbColor::from_hex(0xD9D2E9);
    /// 建議色：警示紅 #EF1C22（MDM 遙距鎖屏／緊急覆蓋層／通知徽章）
    pub const ALERT_CRIMSON: RgbColor = RgbColor::from_hex(0xEF1C22);
    /// 建議色：狀態森林綠 #274E13
    pub const STATUS_FOREST: RgbColor = RgbColor::from_hex(0x274E13);
    /// 建議色：暖陶土 #B18672
    pub const WARM_EARTH: RgbColor = RgbColor::from_hex(0xB18672);
    /// 建議色：柔金黃 #FFE599
    pub const SOFT_CREAM: RgbColor = RgbColor::from_hex(0xFFE599);

    pub const PURE_WHITE: RgbColor = RgbColor::from_hex(0xFFFFFF);
    pub const DEEP_CANVAS: RgbColor = RgbColor::from_hex(0x1E1D34);
}
