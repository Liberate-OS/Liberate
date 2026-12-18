//! 跨大小端架構零 `unsafe` 線路／磁碟／ELF 端序安全原語（對齊度皆為 1 Byte，無未對齊 UB 風險）

/// 執行檔或通訊協定資料端序（對應 ELF `EI_DATA`: 1 = LSB Little-Endian, 2 = MSB Big-Endian）
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DataEndian {
    Little = 1,
    Big = 2,
}

impl DataEndian {
    #[inline]
    pub const fn native() -> Self {
        if cfg!(target_endian = "big") {
            Self::Big
        } else {
            Self::Little
        }
    }

    #[inline]
    pub const fn from_elf_ei_data(ei_data: u8) -> Option<Self> {
        match ei_data {
            1 => Some(Self::Little),
            2 => Some(Self::Big),
            _ => None,
        }
    }

    #[inline]
    pub const fn to_elf_ei_data(self) -> u8 {
        self as u8
    }

    #[inline]
    pub const fn is_big_endian(self) -> bool {
        matches!(self, Self::Big)
    }

    #[inline]
    pub fn read_u16(self, buf: &[u8], off: usize) -> Option<u16> {
        let end = off.checked_add(2)?;
        let s = buf.get(off..end)?;
        let arr = [s[0], s[1]];
        Some(match self {
            Self::Little => u16::from_le_bytes(arr),
            Self::Big => u16::from_be_bytes(arr),
        })
    }

    #[inline]
    pub fn read_u32(self, buf: &[u8], off: usize) -> Option<u32> {
        let end = off.checked_add(4)?;
        let s = buf.get(off..end)?;
        let arr = [s[0], s[1], s[2], s[3]];
        Some(match self {
            Self::Little => u32::from_le_bytes(arr),
            Self::Big => u32::from_be_bytes(arr),
        })
    }

    #[inline]
    pub fn read_u64(self, buf: &[u8], off: usize) -> Option<u64> {
        let end = off.checked_add(8)?;
        let s = buf.get(off..end)?;
        let arr = [s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]];
        Some(match self {
            Self::Little => u64::from_le_bytes(arr),
            Self::Big => u64::from_be_bytes(arr),
        })
    }

    #[inline]
    pub fn write_u16(self, buf: &mut [u8], off: usize, val: u16) -> bool {
        let Some(end) = off.checked_add(2) else { return false; };
        let Some(dst) = buf.get_mut(off..end) else { return false; };
        let bytes = match self {
            Self::Little => val.to_le_bytes(),
            Self::Big => val.to_be_bytes(),
        };
        dst.copy_from_slice(&bytes);
        true
    }

    #[inline]
    pub fn write_u32(self, buf: &mut [u8], off: usize, val: u32) -> bool {
        let Some(end) = off.checked_add(4) else { return false; };
        let Some(dst) = buf.get_mut(off..end) else { return false; };
        let bytes = match self {
            Self::Little => val.to_le_bytes(),
            Self::Big => val.to_be_bytes(),
        };
        dst.copy_from_slice(&bytes);
        true
    }

    #[inline]
    pub fn write_u64(self, buf: &mut [u8], off: usize, val: u64) -> bool {
        let Some(end) = off.checked_add(8) else { return false; };
        let Some(dst) = buf.get_mut(off..end) else { return false; };
        let bytes = match self {
            Self::Little => val.to_le_bytes(),
            Self::Big => val.to_be_bytes(),
        };
        dst.copy_from_slice(&bytes);
        true
    }
}

macro_rules! define_wire_int {
    ($name:ident, $prim:ty, $n:expr, $to_fn:ident, $from_fn:ident) => {
        #[repr(transparent)]
        #[derive(Copy, Clone, Default, PartialEq, Eq)]
        pub struct $name([u8; $n]);

        impl $name {
            #[inline]
            pub const fn new(val: $prim) -> Self {
                Self(val.$to_fn())
            }

            #[inline]
            pub const fn from_bytes(bytes: [u8; $n]) -> Self {
                Self(bytes)
            }

            #[inline]
            pub const fn to_bytes(self) -> [u8; $n] {
                self.0
            }

            #[inline]
            pub const fn get(self) -> $prim {
                <$prim>::$from_fn(self.0)
            }

            #[inline]
            pub fn set(&mut self, val: $prim) {
                self.0 = val.$to_fn();
            }
        }

        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, "{}(0x{:x})", stringify!($name), self.get())
            }
        }

        impl From<$prim> for $name {
            #[inline]
            fn from(v: $prim) -> Self {
                Self::new(v)
            }
        }
    };
}

define_wire_int!(Le16, u16, 2, to_le_bytes, from_le_bytes);
define_wire_int!(Le32, u32, 4, to_le_bytes, from_le_bytes);
define_wire_int!(Le64, u64, 8, to_le_bytes, from_le_bytes);

define_wire_int!(Be16, u16, 2, to_be_bytes, from_be_bytes);
define_wire_int!(Be32, u32, 4, to_be_bytes, from_be_bytes);
define_wire_int!(Be64, u64, 8, to_be_bytes, from_be_bytes);

/// 共享視窗畫布 VMO (`USER_ABI_CANVAS_VADDR`) 標準線路像素轉換：
/// 統一將邏輯 `0xAARRGGBB` 編碼為 Little-Endian `u32`（記憶體位元組固定 `[B, G, R, A]`），
/// 確保大端原生行程（如 `s390x` / `ppc64`）與跨架構解譯器（`rv64_exec` / `x86_exec`）呈現一致色彩。
#[inline]
pub const fn canvas_argb_to_le_wire(argb: u32) -> u32 {
    argb.to_le()
}

#[inline]
pub const fn canvas_argb_from_le_wire(wire_u32: u32) -> u32 {
    u32::from_le(wire_u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_step17a3_endian_wire_primitives_alignment_and_slice_io() {
        assert_eq!(core::mem::align_of::<Le64>(), 1);
        assert_eq!(core::mem::align_of::<Be64>(), 1);
        assert_eq!(core::mem::size_of::<Le32>(), 4);
        assert_eq!(core::mem::size_of::<Be32>(), 4);

        let le = Le32::new(0x1234_5678);
        assert_eq!(le.to_bytes(), [0x78, 0x56, 0x34, 0x12]);
        assert_eq!(le.get(), 0x1234_5678);

        let be = Be32::new(0x1234_5678);
        assert_eq!(be.to_bytes(), [0x12, 0x34, 0x56, 0x78]);
        assert_eq!(be.get(), 0x1234_5678);

        let le64 = Le64::new(0x0102_0304_0506_0708);
        let be64 = Be64::new(0x0102_0304_0506_0708);
        assert_eq!(le64.to_bytes(), [8, 7, 6, 5, 4, 3, 2, 1]);
        assert_eq!(be64.to_bytes(), [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(le64.get(), be64.get());

        let mut scratch = [0u8; 16];
        assert!(DataEndian::Big.write_u16(&mut scratch, 0, 0xCAFE));
        assert!(DataEndian::Big.write_u32(&mut scratch, 2, 0x1122_3344));
        assert!(DataEndian::Big.write_u64(&mut scratch, 6, 0xAABB_CCDD_EEFF_0011));
        assert!(!DataEndian::Big.write_u32(&mut scratch, 14, 0));

        assert_eq!(DataEndian::Big.read_u16(&scratch, 0), Some(0xCAFE));
        assert_eq!(DataEndian::Big.read_u32(&scratch, 2), Some(0x1122_3344));
        assert_eq!(DataEndian::Big.read_u64(&scratch, 6), Some(0xAABB_CCDD_EEFF_0011));
        assert_eq!(DataEndian::Big.read_u64(&scratch, 12), None);

        assert_eq!(DataEndian::from_elf_ei_data(1), Some(DataEndian::Little));
        assert_eq!(DataEndian::from_elf_ei_data(2), Some(DataEndian::Big));
        assert_eq!(DataEndian::from_elf_ei_data(0), None);

        let px = 0xFF1A_1432u32;
        assert_eq!(canvas_argb_from_le_wire(canvas_argb_to_le_wire(px)), px);
        assert_eq!(canvas_argb_to_le_wire(px).to_ne_bytes(), [0x32, 0x14, 0x1A, 0xFF]);
    }
}
