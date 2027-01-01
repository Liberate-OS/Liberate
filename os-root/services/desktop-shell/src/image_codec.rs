// services/desktop-shell/src/image_codec.rs
// 100% 純安全 Rust（繼承 crate 頂層 `#![forbid(unsafe_code)]`）
// 支援 RFC 1950 Zlib / RFC 1951 DEFLATE、PNG（全色深、PLTE/tRNS、5 種濾鏡與 Adam7）、BMP 及 .cur/.ico DIB 解碼

use alloc::vec;
use alloc::vec::Vec;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ImageDecodeError {
    TooShort,
    InvalidSignature,
    CorruptHeader,
    DimensionLimitExceeded,
    UnsupportedColorFormat,
    DeflateCorrupt,
    TruncatedPayload,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedImage {
    pub width: u16,
    pub height: u16,
    /// 緊密排列之 `0xAARRGGBB` 像素陣列（可直接送入 `SceneBuilder::rgba_surface`）
    pub pixels: Vec<u32>,
}

const PNG_SIG: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

#[inline]
fn rd_u16_le(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

#[inline]
fn rd_u32_le(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn rd_i32_le(b: &[u8], off: usize) -> Option<i32> {
    let s = b.get(off..off + 4)?;
    Some(i32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn rd_u32_be(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
pub const fn pack_argb(a: u8, r: u8, g: u8, b: u8) -> u32 {
    ((a as u32) << 24) | ((r as u32) << 16) | ((g as u32) << 8) | (b as u32)
}

// =========================================================================
// RFC 1951 Canonical Huffman + DEFLATE + RFC 1950 Zlib 解壓器
// =========================================================================

const MAX_HUFF_BITS: usize = 15;

struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u32,
    bit_cnt: u8,
}

impl<'a> BitReader<'a> {
    const fn new(data: &'a [u8], start: usize) -> Self {
        Self {
            data,
            byte_pos: start,
            bit_buf: 0,
            bit_cnt: 0,
        }
    }

    fn ensure_bits(&mut self, need: u8) {
        while self.bit_cnt < need && self.byte_pos < self.data.len() {
            self.bit_buf |= (self.data[self.byte_pos] as u32) << self.bit_cnt;
            self.byte_pos += 1;
            self.bit_cnt += 8;
        }
    }

    fn read_bits(&mut self, count: u8) -> Result<u32, ImageDecodeError> {
        if count == 0 {
            return Ok(0);
        }
        self.ensure_bits(count);
        if self.bit_cnt < count {
            return Err(ImageDecodeError::DeflateCorrupt);
        }
        let mask = (1u32 << count) - 1;
        let val = self.bit_buf & mask;
        self.bit_buf >>= count;
        self.bit_cnt -= count;
        Ok(val)
    }

    fn align_to_byte(&mut self) {
        let drop_bits = self.bit_cnt & 7;
        self.bit_buf >>= drop_bits;
        self.bit_cnt -= drop_bits;
    }

    fn read_aligned_u16_le(&mut self) -> Result<u16, ImageDecodeError> {
        self.align_to_byte();
        let lo = self.read_bits(8)? as u16;
        let hi = self.read_bits(8)? as u16;
        Ok(lo | (hi << 8))
    }

    fn read_aligned_slice(&mut self, len: usize, out: &mut Vec<u8>) -> Result<(), ImageDecodeError> {
        self.align_to_byte();
        let mut rem = len;
        while self.bit_cnt >= 8 && rem > 0 {
            out.push((self.bit_buf & 0xFF) as u8);
            self.bit_buf >>= 8;
            self.bit_cnt -= 8;
            rem -= 1;
        }
        let end = self
            .byte_pos
            .checked_add(rem)
            .ok_or(ImageDecodeError::DeflateCorrupt)?;
        let slice = self
            .data
            .get(self.byte_pos..end)
            .ok_or(ImageDecodeError::TruncatedPayload)?;
        out.extend_from_slice(slice);
        self.byte_pos = end;
        Ok(())
    }
}

struct HuffDecoder {
    counts: [u16; MAX_HUFF_BITS + 1],
    symbols: [u16; 320],
    max_bits: u8,
}

impl HuffDecoder {
    fn from_lengths(lengths: &[u8]) -> Result<Self, ImageDecodeError> {
        if lengths.len() > 320 {
            return Err(ImageDecodeError::DeflateCorrupt);
        }
        let mut counts = [0u16; MAX_HUFF_BITS + 1];
        let mut max_bits = 0u8;
        for &l in lengths {
            if (l as usize) > MAX_HUFF_BITS {
                return Err(ImageDecodeError::DeflateCorrupt);
            }
            if l > 0 {
                counts[l as usize] += 1;
                if l > max_bits {
                    max_bits = l;
                }
            }
        }

        let mut offsets = [0u16; MAX_HUFF_BITS + 1];
        let mut sum = 0u16;
        let mut code = 0u32;
        for bits in 1..=MAX_HUFF_BITS {
            offsets[bits] = sum;
            sum += counts[bits];
            code = (code + counts[bits] as u32) << 1;
            if code > (1u32 << (bits + 1)) {
                return Err(ImageDecodeError::DeflateCorrupt);
            }
        }

        let mut symbols = [0u16; 320];
        for (sym, &l) in lengths.iter().enumerate() {
            if l > 0 {
                let slot = offsets[l as usize] as usize;
                offsets[l as usize] += 1;
                symbols[slot] = sym as u16;
            }
        }

        Ok(Self {
            counts,
            symbols,
            max_bits,
        })
    }

    fn fixed_lit_len() -> Result<Self, ImageDecodeError> {
        let mut lens = [0u8; 288];
        let mut i = 0usize;
        while i <= 143 {
            lens[i] = 8;
            i += 1;
        }
        while i <= 255 {
            lens[i] = 9;
            i += 1;
        }
        while i <= 279 {
            lens[i] = 7;
            i += 1;
        }
        while i <= 287 {
            lens[i] = 8;
            i += 1;
        }
        Self::from_lengths(&lens)
    }

    fn fixed_dist() -> Result<Self, ImageDecodeError> {
        let lens = [5u8; 32];
        Self::from_lengths(&lens)
    }

    fn decode(&self, br: &mut BitReader<'_>) -> Result<u16, ImageDecodeError> {
        if self.max_bits == 0 {
            return Err(ImageDecodeError::DeflateCorrupt);
        }
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0i32;
        for len in 1..=(self.max_bits as usize) {
            let bit = br.read_bits(1)? as i32;
            code |= bit;
            let count = self.counts[len] as i32;
            if code - count < first {
                let sym_idx = (index + (code - first)) as usize;
                return Ok(self.symbols[sym_idx]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(ImageDecodeError::DeflateCorrupt)
    }
}

pub fn inflate_zlib_bounded(zlib_data: &[u8], max_out: usize) -> Result<Vec<u8>, ImageDecodeError> {
    if zlib_data.len() < 6 {
        return Err(ImageDecodeError::TooShort);
    }
    let cmf = zlib_data[0];
    let flg = zlib_data[1];
    if (cmf & 0x0F) != 8 || ((cmf >> 4) > 7) {
        return Err(ImageDecodeError::DeflateCorrupt);
    }
    if (((cmf as u16) << 8) | (flg as u16)) % 31 != 0 {
        return Err(ImageDecodeError::DeflateCorrupt);
    }
    let start = if (flg & 0x20) != 0 { 6 } else { 2 };
    if zlib_data.len() <= start {
        return Err(ImageDecodeError::TooShort);
    }

    const LEN_BASE: [u16; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LEN_EXTRA: [u8; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_BASE: [u16; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
        2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DIST_EXTRA: [u8; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];
    const CL_ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];

    let mut br = BitReader::new(zlib_data, start);
    let mut out = Vec::with_capacity(max_out.min(32 * 1024));

    loop {
        let bfinal = br.read_bits(1)?;
        let btype = br.read_bits(2)?;

        match btype {
            0 => {
                let len = br.read_aligned_u16_le()?;
                let nlen = br.read_aligned_u16_le()?;
                if len != !nlen {
                    return Err(ImageDecodeError::DeflateCorrupt);
                }
                let copy_len = len as usize;
                if out.len().saturating_add(copy_len) > max_out {
                    return Err(ImageDecodeError::DimensionLimitExceeded);
                }
                br.read_aligned_slice(copy_len, &mut out)?;
            }
            1 | 2 => {
                let (lit_huff, dist_huff) = if btype == 1 {
                    (HuffDecoder::fixed_lit_len()?, HuffDecoder::fixed_dist()?)
                } else {
                    let hlit = (br.read_bits(5)? as usize) + 257;
                    let hdist = (br.read_bits(5)? as usize) + 1;
                    let hclen = (br.read_bits(4)? as usize) + 4;
                    if hlit > 286 || hdist > 32 {
                        return Err(ImageDecodeError::DeflateCorrupt);
                    }
                    let mut cl_lens = [0u8; 19];
                    for idx in 0..hclen {
                        cl_lens[CL_ORDER[idx]] = br.read_bits(3)? as u8;
                    }
                    let cl_huff = HuffDecoder::from_lengths(&cl_lens)?;

                    let total_codes = hlit + hdist;
                    let mut dyn_lens = [0u8; 320];
                    let mut pos = 0usize;
                    while pos < total_codes {
                        let sym = cl_huff.decode(&mut br)?;
                        match sym {
                            0..=15 => {
                                dyn_lens[pos] = sym as u8;
                                pos += 1;
                            }
                            16 => {
                                if pos == 0 {
                                    return Err(ImageDecodeError::DeflateCorrupt);
                                }
                                let prev = dyn_lens[pos - 1];
                                let rep = (br.read_bits(2)? as usize) + 3;
                                if pos + rep > total_codes {
                                    return Err(ImageDecodeError::DeflateCorrupt);
                                }
                                for _ in 0..rep {
                                    dyn_lens[pos] = prev;
                                    pos += 1;
                                }
                            }
                            17 => {
                                let rep = (br.read_bits(3)? as usize) + 3;
                                if pos + rep > total_codes {
                                    return Err(ImageDecodeError::DeflateCorrupt);
                                }
                                for _ in 0..rep {
                                    dyn_lens[pos] = 0;
                                    pos += 1;
                                }
                            }
                            18 => {
                                let rep = (br.read_bits(7)? as usize) + 11;
                                if pos + rep > total_codes {
                                    return Err(ImageDecodeError::DeflateCorrupt);
                                }
                                for _ in 0..rep {
                                    dyn_lens[pos] = 0;
                                    pos += 1;
                                }
                            }
                            _ => return Err(ImageDecodeError::DeflateCorrupt),
                        }
                    }
                    (
                        HuffDecoder::from_lengths(&dyn_lens[..hlit])?,
                        HuffDecoder::from_lengths(&dyn_lens[hlit..total_codes])?,
                    )
                };

                loop {
                    let sym = lit_huff.decode(&mut br)?;
                    if sym < 256 {
                        if out.len() >= max_out {
                            return Err(ImageDecodeError::DimensionLimitExceeded);
                        }
                        out.push(sym as u8);
                    } else if sym == 256 {
                        break;
                    } else {
                        let lidx = (sym as usize).saturating_sub(257);
                        if lidx >= LEN_BASE.len() {
                            return Err(ImageDecodeError::DeflateCorrupt);
                        }
                        let length =
                            (LEN_BASE[lidx] as usize) + (br.read_bits(LEN_EXTRA[lidx])? as usize);
                        let dsym = dist_huff.decode(&mut br)? as usize;
                        if dsym >= DIST_BASE.len() {
                            return Err(ImageDecodeError::DeflateCorrupt);
                        }
                        let distance =
                            (DIST_BASE[dsym] as usize) + (br.read_bits(DIST_EXTRA[dsym])? as usize);
                        if distance == 0 || distance > out.len() {
                            return Err(ImageDecodeError::DeflateCorrupt);
                        }
                        if out.len().saturating_add(length) > max_out {
                            return Err(ImageDecodeError::DimensionLimitExceeded);
                        }
                        let mut src_idx = out.len() - distance;
                        for _ in 0..length {
                            let b = out[src_idx];
                            out.push(b);
                            src_idx += 1;
                        }
                    }
                }
            }
            _ => return Err(ImageDecodeError::DeflateCorrupt),
        }

        if bfinal != 0 {
            break;
        }
    }

    Ok(out)
}

// =========================================================================
// PNG 解碼器（支援 1/2/4/8/16-bit、Gray/RGB/PLTE+tRNS/GA/RGBA、5 種濾鏡與 Adam7）
// =========================================================================

#[inline]
fn paeth_predictor(a: u8, b: u8, c: u8) -> u8 {
    let p = (a as i32) + (b as i32) - (c as i32);
    let pa = (p - (a as i32)).abs();
    let pb = (p - (b as i32)).abs();
    let pc = (p - (c as i32)).abs();
    if pa <= pb && pa <= pc {
        a
    } else if pb <= pc {
        b
    } else {
        c
    }
}

fn unfilter_png_pass(
    raw: &[u8],
    offset: &mut usize,
    pass_w: usize,
    pass_h: usize,
    bits_per_pixel: usize,
    bpp_stride: usize,
) -> Result<Vec<u8>, ImageDecodeError> {
    if pass_w == 0 || pass_h == 0 {
        return Ok(Vec::new());
    }
    let row_bytes = (pass_w * bits_per_pixel + 7) / 8;
    let mut recon = vec![0u8; row_bytes * pass_h];

    for y in 0..pass_h {
        let ftype = *raw.get(*offset).ok_or(ImageDecodeError::TruncatedPayload)?;
        *offset += 1;
        let src_row = raw
            .get(*offset..*offset + row_bytes)
            .ok_or(ImageDecodeError::TruncatedPayload)?;
        *offset += row_bytes;

        let row_off = y * row_bytes;
        let prev_off = y.saturating_sub(1) * row_bytes;

        for i in 0..row_bytes {
            let x = src_row[i];
            let a = if i >= bpp_stride {
                recon[row_off + i - bpp_stride]
            } else {
                0
            };
            let b = if y > 0 { recon[prev_off + i] } else { 0 };
            let c = if y > 0 && i >= bpp_stride {
                recon[prev_off + i - bpp_stride]
            } else {
                0
            };
            recon[row_off + i] = match ftype {
                0 => x,
                1 => x.wrapping_add(a),
                2 => x.wrapping_add(b),
                3 => x.wrapping_add((((a as u16) + (b as u16)) >> 1) as u8),
                4 => x.wrapping_add(paeth_predictor(a, b, c)),
                _ => return Err(ImageDecodeError::CorruptHeader),
            };
        }
    }
    Ok(recon)
}

#[inline]
fn read_subbyte_sample(row: &[u8], x: usize, bit_depth: u8) -> u8 {
    match bit_depth {
        1 => (row[x >> 3] >> (7 - (x & 7))) & 0x01,
        2 => (row[x >> 2] >> (6 - ((x & 3) << 1))) & 0x03,
        4 => (row[x >> 1] >> (4 - ((x & 1) << 2))) & 0x0F,
        _ => row[x],
    }
}

#[allow(clippy::too_many_arguments)]
fn expand_png_row_to_argb(
    row: &[u8],
    pass_w: usize,
    bit_depth: u8,
    color_type: u8,
    palette: &[[u8; 4]; 256],
    palette_len: usize,
    trns_gray: Option<u16>,
    trns_rgb: Option<(u16, u16, u16)>,
    dst_pixels: &mut [u32],
    dst_w: usize,
    x_init: usize,
    x_step: usize,
    dst_y: usize,
) -> Result<(), ImageDecodeError> {
    for px in 0..pass_w {
        let argb = match (color_type, bit_depth) {
            (6, 8) => {
                let o = px * 4;
                pack_argb(row[o + 3], row[o], row[o + 1], row[o + 2])
            }
            (6, 16) => {
                let o = px * 8;
                pack_argb(row[o + 6], row[o], row[o + 2], row[o + 4])
            }
            (2, 8) => {
                let o = px * 3;
                let (r, g, b) = (row[o], row[o + 1], row[o + 2]);
                let a = if trns_rgb == Some((r as u16, g as u16, b as u16)) {
                    0
                } else {
                    255
                };
                pack_argb(a, r, g, b)
            }
            (2, 16) => {
                let o = px * 6;
                let r16 = u16::from_be_bytes([row[o], row[o + 1]]);
                let g16 = u16::from_be_bytes([row[o + 2], row[o + 3]]);
                let b16 = u16::from_be_bytes([row[o + 4], row[o + 5]]);
                let a = if trns_rgb == Some((r16, g16, b16)) { 0 } else { 255 };
                pack_argb(a, row[o], row[o + 2], row[o + 4])
            }
            (3, 1 | 2 | 4 | 8) => {
                let idx = read_subbyte_sample(row, px, bit_depth) as usize;
                if idx >= palette_len {
                    return Err(ImageDecodeError::CorruptHeader);
                }
                let e = palette[idx];
                pack_argb(e[3], e[0], e[1], e[2])
            }
            (0, 1 | 2 | 4 | 8) => {
                let raw_v = read_subbyte_sample(row, px, bit_depth);
                let g = match bit_depth {
                    1 => raw_v * 255,
                    2 => raw_v * 85,
                    4 => raw_v * 17,
                    _ => raw_v,
                };
                let a = if trns_gray == Some(raw_v as u16) { 0 } else { 255 };
                pack_argb(a, g, g, g)
            }
            (0, 16) => {
                let o = px * 2;
                let g16 = u16::from_be_bytes([row[o], row[o + 1]]);
                let a = if trns_gray == Some(g16) { 0 } else { 255 };
                pack_argb(a, row[o], row[o], row[o])
            }
            (4, 8) => {
                let o = px * 2;
                pack_argb(row[o + 1], row[o], row[o], row[o])
            }
            (4, 16) => {
                let o = px * 4;
                pack_argb(row[o + 2], row[o], row[o], row[o])
            }
            _ => return Err(ImageDecodeError::UnsupportedColorFormat),
        };
        let dx = x_init + px * x_step;
        dst_pixels[dst_y * dst_w + dx] = argb;
    }
    Ok(())
}

pub fn decode_png_with_limit(
    data: &[u8],
    max_dim: u16,
    max_pixels: usize,
) -> Result<DecodedImage, ImageDecodeError> {
    if data.len() < 33 {
        return Err(ImageDecodeError::TooShort);
    }
    if data[..8] != PNG_SIG {
        return Err(ImageDecodeError::InvalidSignature);
    }

    let mut pos = 8usize;
    let mut width = 0u32;
    let mut height = 0u32;
    let mut bit_depth = 0u8;
    let mut color_type = 0u8;
    let mut interlace = 0u8;
    let mut saw_ihdr = false;
    let mut palette = [[0u8, 0, 0, 255]; 256];
    let mut palette_len = 0usize;
    let mut trns_gray: Option<u16> = None;
    let mut trns_rgb: Option<(u16, u16, u16)> = None;
    let mut idat = Vec::new();

    while pos + 12 <= data.len() {
        let clen = rd_u32_be(data, pos).ok_or(ImageDecodeError::TruncatedPayload)? as usize;
        let ctype = [data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]];
        let cstart = pos + 8;
        let cend = cstart
            .checked_add(clen)
            .ok_or(ImageDecodeError::TruncatedPayload)?;
        let next_pos = cend
            .checked_add(4)
            .ok_or(ImageDecodeError::TruncatedPayload)?;
        let cdata = data
            .get(cstart..cend)
            .ok_or(ImageDecodeError::TruncatedPayload)?;

        match &ctype {
            b"IHDR" => {
                if clen < 13 || saw_ihdr {
                    return Err(ImageDecodeError::CorruptHeader);
                }
                width = rd_u32_be(cdata, 0).ok_or(ImageDecodeError::CorruptHeader)?;
                height = rd_u32_be(cdata, 4).ok_or(ImageDecodeError::CorruptHeader)?;
                bit_depth = cdata[8];
                color_type = cdata[9];
                let comp = cdata[10];
                let filt = cdata[11];
                interlace = cdata[12];
                if width == 0
                    || height == 0
                    || width > (max_dim as u32)
                    || height > (max_dim as u32)
                    || (width as usize).saturating_mul(height as usize) > max_pixels
                {
                    return Err(ImageDecodeError::DimensionLimitExceeded);
                }
                if comp != 0 || filt != 0 || interlace > 1 {
                    return Err(ImageDecodeError::UnsupportedColorFormat);
                }
                saw_ihdr = true;
            }
            b"PLTE" => {
                if clen % 3 != 0 || clen / 3 > 256 {
                    return Err(ImageDecodeError::CorruptHeader);
                }
                palette_len = clen / 3;
                for i in 0..palette_len {
                    palette[i][0] = cdata[i * 3];
                    palette[i][1] = cdata[i * 3 + 1];
                    palette[i][2] = cdata[i * 3 + 2];
                }
            }
            b"tRNS" => match color_type {
                3 => {
                    for (i, &a) in cdata.iter().take(256).enumerate() {
                        palette[i][3] = a;
                    }
                }
                0 if clen >= 2 => {
                    trns_gray = Some(u16::from_be_bytes([cdata[0], cdata[1]]));
                }
                2 if clen >= 6 => {
                    trns_rgb = Some((
                        u16::from_be_bytes([cdata[0], cdata[1]]),
                        u16::from_be_bytes([cdata[2], cdata[3]]),
                        u16::from_be_bytes([cdata[4], cdata[5]]),
                    ));
                }
                _ => {}
            },
            b"IDAT" => {
                idat.extend_from_slice(cdata);
            }
            b"IEND" => break,
            _ => {}
        }
        pos = next_pos;
    }

    if !saw_ihdr || idat.is_empty() {
        return Err(ImageDecodeError::CorruptHeader);
    }

    let channels: usize = match color_type {
        0 | 3 => 1,
        4 => 2,
        2 => 3,
        6 => 4,
        _ => return Err(ImageDecodeError::UnsupportedColorFormat),
    };
    let valid_depth = matches!(
        (color_type, bit_depth),
        (0, 1 | 2 | 4 | 8 | 16)
            | (2, 8 | 16)
            | (3, 1 | 2 | 4 | 8)
            | (4, 8 | 16)
            | (6, 8 | 16)
    );
    if !valid_depth || (color_type == 3 && palette_len == 0) {
        return Err(ImageDecodeError::UnsupportedColorFormat);
    }

    let bits_per_pixel = channels * (bit_depth as usize);
    let bpp_stride = ((bits_per_pixel + 7) / 8).max(1);
    let w = width as usize;
    let h = height as usize;
    let max_raw = if interlace == 0 {
        ((w * bits_per_pixel + 7) / 8 + 1) * h + 64
    } else {
        ((w * bits_per_pixel + 7) / 8 + 8) * (h + 8) * 2
    };
    let raw = inflate_zlib_bounded(&idat, max_raw)?;

    let mut pixels = vec![0u32; w * h];
    let mut off = 0usize;

    if interlace == 0 {
        let recon = unfilter_png_pass(&raw, &mut off, w, h, bits_per_pixel, bpp_stride)?;
        let row_bytes = (w * bits_per_pixel + 7) / 8;
        for y in 0..h {
            expand_png_row_to_argb(
                &recon[y * row_bytes..(y + 1) * row_bytes],
                w,
                bit_depth,
                color_type,
                &palette,
                palette_len,
                trns_gray,
                trns_rgb,
                &mut pixels,
                w,
                0,
                1,
                y,
            )?;
        }
    } else {
        const X_ORIG: [usize; 7] = [0, 4, 0, 2, 0, 1, 0];
        const Y_ORIG: [usize; 7] = [0, 0, 4, 0, 2, 0, 1];
        const X_STEP: [usize; 7] = [8, 8, 4, 4, 2, 2, 1];
        const Y_STEP: [usize; 7] = [8, 8, 8, 4, 4, 2, 2];

        for p in 0..7 {
            if w <= X_ORIG[p] || h <= Y_ORIG[p] {
                continue;
            }
            let pw = (w - X_ORIG[p] + X_STEP[p] - 1) / X_STEP[p];
            let ph = (h - Y_ORIG[p] + Y_STEP[p] - 1) / Y_STEP[p];
            let recon = unfilter_png_pass(&raw, &mut off, pw, ph, bits_per_pixel, bpp_stride)?;
            let row_bytes = (pw * bits_per_pixel + 7) / 8;
            for py in 0..ph {
                expand_png_row_to_argb(
                    &recon[py * row_bytes..(py + 1) * row_bytes],
                    pw,
                    bit_depth,
                    color_type,
                    &palette,
                    palette_len,
                    trns_gray,
                    trns_rgb,
                    &mut pixels,
                    w,
                    X_ORIG[p],
                    X_STEP[p],
                    Y_ORIG[p] + py * Y_STEP[p],
                )?;
            }
        }
    }

    Ok(DecodedImage {
        width: width as u16,
        height: height as u16,
        pixels,
    })
}

// =========================================================================
// BMP 與 .cur / .ico 內嵌 DIB + 1-bpp AND 遮罩解碼器
// =========================================================================

pub fn decode_cur_ico_dib(
    dib: &[u8],
    max_dim: u16,
    max_pixels: usize,
) -> Result<DecodedImage, ImageDecodeError> {
    if dib.len() < 40 {
        return Err(ImageDecodeError::TooShort);
    }
    let hdr_size = rd_u32_le(dib, 0).ok_or(ImageDecodeError::CorruptHeader)? as usize;
    if hdr_size < 40 || dib.len() < hdr_size {
        return Err(ImageDecodeError::CorruptHeader);
    }
    let raw_w = rd_i32_le(dib, 4).ok_or(ImageDecodeError::CorruptHeader)?;
    let raw_h = rd_i32_le(dib, 8).ok_or(ImageDecodeError::CorruptHeader)?;
    let bpp = rd_u16_le(dib, 14).ok_or(ImageDecodeError::CorruptHeader)?;
    let comp = rd_u32_le(dib, 16).ok_or(ImageDecodeError::CorruptHeader)?;
    let clr_used = rd_u32_le(dib, 32).ok_or(ImageDecodeError::CorruptHeader)? as usize;

    if raw_w <= 0 || raw_h == 0 || (comp != 0 && comp != 3) {
        return Err(ImageDecodeError::UnsupportedColorFormat);
    }
    let top_down = raw_h < 0;
    let abs_h = (raw_h.unsigned_abs() as usize) / 2;
    let w = raw_w as usize;
    let h = abs_h.max(1);
    if w > (max_dim as usize) || h > (max_dim as usize) || w.saturating_mul(h) > max_pixels {
        return Err(ImageDecodeError::DimensionLimitExceeded);
    }

    let pal_entries = if bpp <= 8 {
        if clr_used > 0 {
            clr_used.min(1usize << bpp)
        } else {
            1usize << bpp
        }
    } else {
        0
    };
    let pal_off = hdr_size + if comp == 3 && bpp >= 16 { 12 } else { 0 };
    let xor_off = pal_off
        .checked_add(pal_entries * 4)
        .ok_or(ImageDecodeError::CorruptHeader)?;

    let mut pal = [[0u8; 3]; 256];
    for i in 0..pal_entries {
        let po = pal_off + i * 4;
        let ps = dib.get(po..po + 4).ok_or(ImageDecodeError::TruncatedPayload)?;
        pal[i] = [ps[2], ps[1], ps[0]];
    }

    let xor_stride = ((w * (bpp as usize) + 31) / 32) * 4;
    let xor_bytes = xor_stride
        .checked_mul(h)
        .ok_or(ImageDecodeError::CorruptHeader)?;
    let and_off = xor_off
        .checked_add(xor_bytes)
        .ok_or(ImageDecodeError::TruncatedPayload)?;
    let xor_data = dib
        .get(xor_off..and_off)
        .ok_or(ImageDecodeError::TruncatedPayload)?;
    let and_stride = ((w + 31) / 32) * 4;
    let and_data = dib.get(and_off..).unwrap_or(&[]);

    let mut pixels = vec![0u32; w * h];
    let mut any_nonzero_alpha = false;

    for y in 0..h {
        let src_y = if top_down { y } else { h - 1 - y };
        let row = &xor_data[src_y * xor_stride..(src_y + 1) * xor_stride];
        for x in 0..w {
            let (a, r, g, b) = match bpp {
                32 => {
                    let o = x * 4;
                    let al = row[o + 3];
                    if al != 0 {
                        any_nonzero_alpha = true;
                    }
                    (al, row[o + 2], row[o + 1], row[o])
                }
                24 => {
                    let o = x * 3;
                    (255, row[o + 2], row[o + 1], row[o])
                }
                8 => {
                    let c = pal[row[x] as usize];
                    (255, c[0], c[1], c[2])
                }
                4 => {
                    let idx = if (x & 1) == 0 {
                        (row[x >> 1] >> 4) & 0x0F
                    } else {
                        row[x >> 1] & 0x0F
                    } as usize;
                    let c = pal[idx];
                    (255, c[0], c[1], c[2])
                }
                1 => {
                    let idx = ((row[x >> 3] >> (7 - (x & 7))) & 1) as usize;
                    let c = pal[idx];
                    (255, c[0], c[1], c[2])
                }
                _ => return Err(ImageDecodeError::UnsupportedColorFormat),
            };
            pixels[y * w + x] = pack_argb(a, r, g, b);
        }
    }

    // 若非原生 8-bit Alpha 32-bpp，或 32-bpp Alpha 全為 0，套用 1-bpp AND 透明遮罩
    if bpp < 32 || !any_nonzero_alpha {
        for y in 0..h {
            let src_y = if top_down { y } else { h - 1 - y };
            let mask_row_start = src_y * and_stride;
            for x in 0..w {
                let transparent = if let Some(&mb) = and_data.get(mask_row_start + (x >> 3)) {
                    ((mb >> (7 - (x & 7))) & 1) != 0
                } else {
                    false
                };
                let rgb = pixels[y * w + x] & 0x00FF_FFFF;
                pixels[y * w + x] = if transparent { 0 } else { 0xFF00_0000 | rgb };
            }
        }
    }

    Ok(DecodedImage {
        width: w as u16,
        height: h as u16,
        pixels,
    })
}

pub fn decode_bmp_with_limit(
    data: &[u8],
    max_dim: u16,
    max_pixels: usize,
) -> Result<DecodedImage, ImageDecodeError> {
    if data.len() < 54 {
        return Err(ImageDecodeError::TooShort);
    }
    if &data[..2] != b"BM" {
        return Err(ImageDecodeError::InvalidSignature);
    }
    let pixel_off = rd_u32_le(data, 10).ok_or(ImageDecodeError::CorruptHeader)? as usize;
    let hdr_size = rd_u32_le(data, 14).ok_or(ImageDecodeError::CorruptHeader)? as usize;
    if hdr_size < 40 || pixel_off >= data.len() || 14 + hdr_size > data.len() {
        return Err(ImageDecodeError::CorruptHeader);
    }
    let raw_w = rd_i32_le(data, 18).ok_or(ImageDecodeError::CorruptHeader)?;
    let raw_h = rd_i32_le(data, 22).ok_or(ImageDecodeError::CorruptHeader)?;
    let bpp = rd_u16_le(data, 28).ok_or(ImageDecodeError::CorruptHeader)?;
    let comp = rd_u32_le(data, 30).ok_or(ImageDecodeError::CorruptHeader)?;
    let clr_used = rd_u32_le(data, 46).ok_or(ImageDecodeError::CorruptHeader)? as usize;

    if raw_w <= 0 || raw_h == 0 || (comp != 0 && comp != 3) {
        return Err(ImageDecodeError::UnsupportedColorFormat);
    }
    let top_down = raw_h < 0;
    let w = raw_w as usize;
    let h = raw_h.unsigned_abs() as usize;
    if w > (max_dim as usize) || h > (max_dim as usize) || w.saturating_mul(h) > max_pixels {
        return Err(ImageDecodeError::DimensionLimitExceeded);
    }

    let pal_entries = if bpp <= 8 {
        if clr_used > 0 {
            clr_used.min(1usize << bpp)
        } else {
            1usize << bpp
        }
    } else {
        0
    };
    let pal_off = 14 + hdr_size;
    let mut pal = [[0u8; 3]; 256];
    for i in 0..pal_entries {
        let po = pal_off + i * 4;
        let ps = data.get(po..po + 4).ok_or(ImageDecodeError::TruncatedPayload)?;
        pal[i] = [ps[2], ps[1], ps[0]];
    }

    let stride = ((w * (bpp as usize) + 31) / 32) * 4;
    let needed = stride
        .checked_mul(h)
        .ok_or(ImageDecodeError::CorruptHeader)?;
    let pix_bytes = data
        .get(pixel_off..pixel_off + needed)
        .ok_or(ImageDecodeError::TruncatedPayload)?;

    let mut pixels = vec![0u32; w * h];
    let mut any_alpha = false;
    for y in 0..h {
        let src_y = if top_down { y } else { h - 1 - y };
        let row = &pix_bytes[src_y * stride..(src_y + 1) * stride];
        for x in 0..w {
            let argb = match bpp {
                32 => {
                    let o = x * 4;
                    if row[o + 3] != 0 {
                        any_alpha = true;
                    }
                    pack_argb(row[o + 3], row[o + 2], row[o + 1], row[o])
                }
                24 => {
                    let o = x * 3;
                    pack_argb(255, row[o + 2], row[o + 1], row[o])
                }
                8 => {
                    let c = pal[row[x] as usize];
                    pack_argb(255, c[0], c[1], c[2])
                }
                4 => {
                    let idx = if (x & 1) == 0 {
                        (row[x >> 1] >> 4) & 0x0F
                    } else {
                        row[x >> 1] & 0x0F
                    } as usize;
                    let c = pal[idx];
                    pack_argb(255, c[0], c[1], c[2])
                }
                1 => {
                    let idx = ((row[x >> 3] >> (7 - (x & 7))) & 1) as usize;
                    let c = pal[idx];
                    pack_argb(255, c[0], c[1], c[2])
                }
                _ => return Err(ImageDecodeError::UnsupportedColorFormat),
            };
            pixels[y * w + x] = argb;
        }
    }
    if bpp == 32 && !any_alpha {
        for p in &mut pixels {
            *p |= 0xFF00_0000;
        }
    }

    Ok(DecodedImage {
        width: w as u16,
        height: h as u16,
        pixels,
    })
}

// =========================================================================
// 純安全 Rust 標準 PNG 編碼器（產生 100% 合規 PNG 供預設示範游標包與測試驗證）
// =========================================================================

fn crc32_png(chunk_type: &[u8; 4], payload: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in chunk_type.iter().chain(payload.iter()) {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn adler32(data: &[u8]) -> u32 {
    let mut a = 1u32;
    let mut b = 0u32;
    for &byte in data {
        a = (a + byte as u32) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

fn push_png_chunk(out: &mut Vec<u8>, ctype: &[u8; 4], payload: &[u8]) {
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(ctype);
    out.extend_from_slice(payload);
    out.extend_from_slice(&crc32_png(ctype, payload).to_be_bytes());
}

pub fn encode_png_rgba(width: u16, height: u16, argb_pixels: &[u32]) -> Vec<u8> {
    let w = width as usize;
    let h = height as usize;
    let mut raw = Vec::with_capacity((w * 4 + 1) * h);
    for y in 0..h {
        raw.push(0); // Filter: None
        for x in 0..w {
            let p = argb_pixels.get(y * w + x).copied().unwrap_or(0);
            raw.push(((p >> 16) & 0xFF) as u8);
            raw.push(((p >> 8) & 0xFF) as u8);
            raw.push((p & 0xFF) as u8);
            raw.push(((p >> 24) & 0xFF) as u8);
        }
    }

    let mut z = Vec::with_capacity(raw.len() + 32);
    z.push(0x78);
    z.push(0x01);
    let mut pos = 0usize;
    while pos < raw.len() || raw.is_empty() {
        let chunk_len = (raw.len() - pos).min(65535);
        let is_last = pos + chunk_len >= raw.len();
        z.push(if is_last { 0x01 } else { 0x00 });
        let l16 = chunk_len as u16;
        z.extend_from_slice(&l16.to_le_bytes());
        z.extend_from_slice(&(!l16).to_le_bytes());
        z.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len;
        if raw.is_empty() {
            break;
        }
    }
    z.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut png = Vec::with_capacity(z.len() + 64);
    png.extend_from_slice(&PNG_SIG);
    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&(width as u32).to_be_bytes());
    ihdr[4..8].copy_from_slice(&(height as u32).to_be_bytes());
    ihdr[8] = 8; // 8-bit
    ihdr[9] = 6; // RGBA
    push_png_chunk(&mut png, b"IHDR", &ihdr);
    push_png_chunk(&mut png, b"IDAT", &z);
    push_png_chunk(&mut png, b"IEND", &[]);
    png
}

// =========================================================================
// 批次 X12-B 擴充：JPEG (SOF0)、動態 GIF (LZW)、APNG、PPM、MJPEG AVI 與 LBV1 影片幀解碼
// =========================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedMediaFrame {
    pub width: u16,
    pub height: u16,
    pub pixels: Vec<u32>,
    pub duration_ms: u32,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MediaStreamKind {
    StaticPng,
    StaticJpeg,
    StaticBmp,
    StaticPpm,
    AnimatedGif,
    AnimatedPng,
    VideoMjpegAvi,
    VideoLbv,
}

impl MediaStreamKind {
    pub const fn badge(self) -> &'static str {
        match self {
            Self::StaticPng => "PNG",
            Self::StaticJpeg => "JPG",
            Self::StaticBmp => "BMP",
            Self::StaticPpm => "PPM",
            Self::AnimatedGif => "GIF",
            Self::AnimatedPng => "APNG",
            Self::VideoMjpegAvi => "AVI",
            Self::VideoLbv => "LBV",
        }
    }

    pub const fn is_motion(self) -> bool {
        matches!(
            self,
            Self::AnimatedGif | Self::AnimatedPng | Self::VideoMjpegAvi | Self::VideoLbv
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedMediaStream {
    pub kind: MediaStreamKind,
    pub frames: Vec<DecodedMediaFrame>,
}

#[inline]
fn rd_u16_be(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(u16::from_be_bytes([s[0], s[1]]))
}

/// 若原圖超出桌布紋理預算，採用 2D 盒式平均等比縮放至 `max_w x max_h` 內（保留清晰邊緣並節省堆記憶體）
pub fn downscale_image_if_needed(img: DecodedImage, max_w: u16, max_h: u16) -> DecodedImage {
    if img.width <= max_w && img.height <= max_h {
        return img;
    }
    let sw = img.width as u64;
    let sh = img.height as u64;
    let mw = (max_w.max(1)) as u64;
    let mh = (max_h.max(1)) as u64;
    let (dw, dh) = if sw * mh >= sh * mw {
        (mw, ((sh * mw + sw / 2) / sw).max(1))
    } else {
        (((sw * mh + sh / 2) / sh).max(1), mh)
    };
    let dw_u = dw as usize;
    let dh_u = dh as usize;
    let sw_u = img.width as usize;
    let sh_u = img.height as usize;

    let mut out = vec![0u32; dw_u * dh_u];
    for dy in 0..dh_u {
        let sy0 = (dy * sh_u) / dh_u;
        let sy1 = (((dy + 1) * sh_u) / dh_u).max(sy0 + 1).min(sh_u);
        for dx in 0..dw_u {
            let sx0 = (dx * sw_u) / dw_u;
            let sx1 = (((dx + 1) * sw_u) / dw_u).max(sx0 + 1).min(sw_u);
            let mut sum_a = 0u64;
            let mut sum_r = 0u64;
            let mut sum_g = 0u64;
            let mut sum_b = 0u64;
            let mut cnt = 0u64;
            for sy in sy0..sy1 {
                let row = sy * sw_u;
                for sx in sx0..sx1 {
                    let p = img.pixels[row + sx];
                    sum_a += ((p >> 24) & 0xFF) as u64;
                    sum_r += ((p >> 16) & 0xFF) as u64;
                    sum_g += ((p >> 8) & 0xFF) as u64;
                    sum_b += (p & 0xFF) as u64;
                    cnt += 1;
                }
            }
            let c = cnt.max(1);
            out[dy * dw_u + dx] = pack_argb(
                ((sum_a + c / 2) / c) as u8,
                ((sum_r + c / 2) / c) as u8,
                ((sum_g + c / 2) / c) as u8,
                ((sum_b + c / 2) / c) as u8,
            );
        }
    }
    DecodedImage {
        width: dw as u16,
        height: dh as u16,
        pixels: out,
    }
}

// =========================================================================
// 1. 純 Rust Baseline JPEG (SOF0) 解碼器
// =========================================================================

const JPEG_ZIGZAG: [usize; 64] = [
    0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27,
    20, 13, 6, 7, 14, 21, 28, 35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51, 58,
    59, 52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63,
];

/// 12-bit 定點 1D 逆餘弦基函數表：`round(alpha(u) * cos((2*x + 1) * u * pi / 16) * 4096)`
/// 其中 `alpha(0) = 1/sqrt(2)`, `alpha(u>0) = 1`
const IDCT_COS_Q12: [[i32; 8]; 8] = [
    // x = 0..7, u = 0..7
    [2896, 4017, 3784, 3406, 2896, 2276, 1567, 799],
    [2896, 3406, 1567, -799, -2896, -4017, -3784, -2276],
    [2896, 2276, -1567, -4017, -2896, 799, 3784, 3406],
    [2896, 799, -3784, -2276, 2896, 3406, -1567, -4017],
    [2896, -799, -3784, 2276, 2896, -3406, -1567, 4017],
    [2896, -2276, -1567, 4017, -2896, -799, 3784, -3406],
    [2896, -3406, 1567, 799, -2896, 4017, -3784, 2276],
    [2896, -4017, 3784, -3406, 2896, -2276, 1567, -799],
];

fn idct_8x8_block(coeff: &[i32; 64], out: &mut [u8; 64]) {
    let mut tmp = [0i32; 64];
    for row in 0..8 {
        let base = row * 8;
        for x in 0..8 {
            let mut sum = 0i64;
            for u in 0..8 {
                let c = coeff[base + u];
                if c != 0 {
                    sum += (c as i64) * (IDCT_COS_Q12[x][u] as i64);
                }
            }
            tmp[base + x] = ((sum + 2048) >> 12) as i32;
        }
    }
    for col in 0..8 {
        for y in 0..8 {
            let mut sum = 0i64;
            for v in 0..8 {
                let t = tmp[v * 8 + col];
                if t != 0 {
                    sum += (t as i64) * (IDCT_COS_Q12[y][v] as i64);
                }
            }
            // 2D 1/4 正規化：>> (12 + 2) = >> 14，並加上 128 級位移
            let val = (((sum + 8192) >> 14) as i32) + 128;
            out[y * 8 + col] = val.clamp(0, 255) as u8;
        }
    }
}

#[derive(Clone)]
struct JpegHuffTable {
    defined: bool,
    counts: [u8; 16],
    symbols: [u8; 256],
}

impl JpegHuffTable {
    const fn empty() -> Self {
        Self {
            defined: false,
            counts: [0; 16],
            symbols: [0; 256],
        }
    }
}

struct JpegBitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bit_buf: u32,
    bit_cnt: u8,
}

impl<'a> JpegBitReader<'a> {
    const fn new(data: &'a [u8], start: usize) -> Self {
        Self {
            data,
            pos: start,
            bit_buf: 0,
            bit_cnt: 0,
        }
    }

    fn clear_bits(&mut self) {
        self.bit_buf = 0;
        self.bit_cnt = 0;
    }

    fn fill_bits(&mut self, need: u8) -> Result<(), ImageDecodeError> {
        while self.bit_cnt < need {
            if self.pos >= self.data.len() {
                // 熵段尾端允許以 0 補齊最後位元
                self.bit_buf <<= 8;
                self.bit_cnt += 8;
                continue;
            }
            let b = self.data[self.pos];
            self.pos += 1;
            if b == 0xFF {
                if self.pos >= self.data.len() {
                    return Err(ImageDecodeError::TruncatedPayload);
                }
                let next = self.data[self.pos];
                if next == 0x00 {
                    self.pos += 1;
                    self.bit_buf = (self.bit_buf << 8) | 0xFF;
                    self.bit_cnt += 8;
                } else {
                    // 遇到標記位（如 RSTn / EOI），退回指針讓外部處理
                    self.pos -= 1;
                    self.bit_buf <<= 8;
                    self.bit_cnt += 8;
                }
            } else {
                self.bit_buf = (self.bit_buf << 8) | (b as u32);
                self.bit_cnt += 8;
            }
        }
        Ok(())
    }

    fn read_bits(&mut self, count: u8) -> Result<u32, ImageDecodeError> {
        if count == 0 {
            return Ok(0);
        }
        self.fill_bits(count)?;
        self.bit_cnt -= count;
        let mask = (1u32 << count) - 1;
        Ok((self.bit_buf >> self.bit_cnt) & mask)
    }

    fn decode_huff(&mut self, tbl: &JpegHuffTable) -> Result<u8, ImageDecodeError> {
        if !tbl.defined {
            return Err(ImageDecodeError::CorruptHeader);
        }
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0usize;
        for bits in 0..16usize {
            let bit = self.read_bits(1)? as i32;
            code = (code << 1) | bit;
            let cnt = tbl.counts[bits] as i32;
            if code - first < cnt {
                return Ok(tbl.symbols[index + (code - first) as usize]);
            }
            index += cnt as usize;
            first = (first + cnt) << 1;
        }
        Err(ImageDecodeError::DeflateCorrupt)
    }

    fn receive_extend(&mut self, nbits: u8) -> Result<i32, ImageDecodeError> {
        if nbits == 0 {
            return Ok(0);
        }
        let v = self.read_bits(nbits)? as i32;
        let thresh = 1i32 << (nbits - 1);
        if v < thresh {
            Ok(v - ((1i32 << nbits) - 1))
        } else {
            Ok(v)
        }
    }

    fn skip_restart_marker(&mut self) {
        self.clear_bits();
        while self.pos + 1 < self.data.len() {
            if self.data[self.pos] == 0xFF {
                let m = self.data[self.pos + 1];
                if m == 0xFF {
                    self.pos += 1;
                    continue;
                }
                if (0xD0..=0xD7).contains(&m) {
                    self.pos += 2;
                    break;
                }
            }
            break;
        }
    }
}

#[derive(Copy, Clone, Default)]
struct JpegCompInfo {
    id: u8,
    h_samp: u8,
    v_samp: u8,
    qt_idx: u8,
    dc_tbl: u8,
    ac_tbl: u8,
}

pub fn decode_jpeg_with_limit(
    data: &[u8],
    max_dim: u16,
    max_pixels: usize,
) -> Result<DecodedImage, ImageDecodeError> {
    if data.len() < 16 {
        return Err(ImageDecodeError::TooShort);
    }
    if data[0] != 0xFF || data[1] != 0xD8 {
        return Err(ImageDecodeError::InvalidSignature);
    }

    let mut qtables = [[16u16; 64]; 4];
    let mut dc_tables = [
        JpegHuffTable::empty(),
        JpegHuffTable::empty(),
        JpegHuffTable::empty(),
        JpegHuffTable::empty(),
    ];
    let mut ac_tables = [
        JpegHuffTable::empty(),
        JpegHuffTable::empty(),
        JpegHuffTable::empty(),
        JpegHuffTable::empty(),
    ];

    let mut width = 0u16;
    let mut height = 0u16;
    let mut num_comps = 0usize;
    let mut comps = [JpegCompInfo::default(); 3];
    let mut restart_interval = 0u16;
    let mut saw_sof0 = false;
    let mut scan_start = 0usize;
    let mut pos = 2usize;

    while pos + 2 <= data.len() {
        while pos < data.len() && data[pos] != 0xFF {
            pos += 1;
        }
        while pos < data.len() && data[pos] == 0xFF {
            pos += 1;
        }
        if pos >= data.len() {
            break;
        }
        let marker = data[pos];
        pos += 1;

        if marker == 0xD9 {
            break;
        }
        if marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
            continue;
        }
        let seg_len = rd_u16_be(data, pos).ok_or(ImageDecodeError::TruncatedPayload)? as usize;
        if seg_len < 2 || pos + seg_len > data.len() {
            return Err(ImageDecodeError::TruncatedPayload);
        }
        let seg = &data[pos + 2..pos + seg_len];
        pos += seg_len;

        match marker {
            0xDB => {
                // DQT
                let mut o = 0usize;
                while o < seg.len() {
                    let info = seg[o];
                    o += 1;
                    let prec = info >> 4;
                    let idx = (info & 0x0F) as usize;
                    if idx >= 4 {
                        return Err(ImageDecodeError::CorruptHeader);
                    }
                    if prec == 0 {
                        if o + 64 > seg.len() {
                            return Err(ImageDecodeError::TruncatedPayload);
                        }
                        for k in 0..64 {
                            qtables[idx][k] = seg[o + k] as u16;
                        }
                        o += 64;
                    } else if prec == 1 {
                        if o + 128 > seg.len() {
                            return Err(ImageDecodeError::TruncatedPayload);
                        }
                        for k in 0..64 {
                            qtables[idx][k] = u16::from_be_bytes([seg[o + k * 2], seg[o + k * 2 + 1]]);
                        }
                        o += 128;
                    } else {
                        return Err(ImageDecodeError::UnsupportedColorFormat);
                    }
                }
            }
            0xC4 => {
                // DHT
                let mut o = 0usize;
                while o < seg.len() {
                    if o + 17 > seg.len() {
                        return Err(ImageDecodeError::TruncatedPayload);
                    }
                    let info = seg[o];
                    o += 1;
                    let tc = info >> 4;
                    let th = (info & 0x0F) as usize;
                    if tc > 1 || th >= 4 {
                        return Err(ImageDecodeError::CorruptHeader);
                    }
                    let mut counts = [0u8; 16];
                    let mut total = 0usize;
                    for i in 0..16 {
                        counts[i] = seg[o + i];
                        total += counts[i] as usize;
                    }
                    o += 16;
                    if total > 256 || o + total > seg.len() {
                        return Err(ImageDecodeError::CorruptHeader);
                    }
                    let mut symbols = [0u8; 256];
                    symbols[..total].copy_from_slice(&seg[o..o + total]);
                    o += total;
                    let tbl = JpegHuffTable {
                        defined: true,
                        counts,
                        symbols,
                    };
                    if tc == 0 {
                        dc_tables[th] = tbl;
                    } else {
                        ac_tables[th] = tbl;
                    }
                }
            }
            0xC0 => {
                // SOF0 Baseline DCT
                if seg.len() < 6 {
                    return Err(ImageDecodeError::CorruptHeader);
                }
                let prec = seg[0];
                height = u16::from_be_bytes([seg[1], seg[2]]);
                width = u16::from_be_bytes([seg[3], seg[4]]);
                let nc = seg[5] as usize;
                if prec != 8 || (nc != 1 && nc != 3) || seg.len() < 6 + nc * 3 {
                    return Err(ImageDecodeError::UnsupportedColorFormat);
                }
                if width == 0
                    || height == 0
                    || width > max_dim
                    || height > max_dim
                    || (width as usize).saturating_mul(height as usize) > max_pixels
                {
                    return Err(ImageDecodeError::DimensionLimitExceeded);
                }
                num_comps = nc;
                for i in 0..nc {
                    let cid = seg[6 + i * 3];
                    let hv = seg[7 + i * 3];
                    let qt = seg[8 + i * 3];
                    let hs = hv >> 4;
                    let vs = hv & 0x0F;
                    if !(1..=2).contains(&hs) || !(1..=2).contains(&vs) || qt >= 4 {
                        return Err(ImageDecodeError::UnsupportedColorFormat);
                    }
                    comps[i] = JpegCompInfo {
                        id: cid,
                        h_samp: hs,
                        v_samp: vs,
                        qt_idx: qt,
                        dc_tbl: 0,
                        ac_tbl: 0,
                    };
                }
                saw_sof0 = true;
            }
            0xC2 => {
                return Err(ImageDecodeError::UnsupportedColorFormat);
            }
            0xDD => {
                if seg.len() >= 2 {
                    restart_interval = u16::from_be_bytes([seg[0], seg[1]]);
                }
            }
            0xDA => {
                // SOS
                if !saw_sof0 || seg.is_empty() {
                    return Err(ImageDecodeError::CorruptHeader);
                }
                let ns = seg[0] as usize;
                if ns != num_comps || seg.len() < 1 + ns * 2 + 3 {
                    return Err(ImageDecodeError::UnsupportedColorFormat);
                }
                for i in 0..ns {
                    let cs = seg[1 + i * 2];
                    let td_ta = seg[2 + i * 2];
                    let td = td_ta >> 4;
                    let ta = td_ta & 0x0F;
                    if td >= 4 || ta >= 4 {
                        return Err(ImageDecodeError::CorruptHeader);
                    }
                    if let Some(c) = comps[..num_comps].iter_mut().find(|c| c.id == cs) {
                        c.dc_tbl = td;
                        c.ac_tbl = ta;
                    }
                }
                scan_start = pos;
                break;
            }
            _ => {}
        }
    }

    if !saw_sof0 || scan_start == 0 {
        return Err(ImageDecodeError::CorruptHeader);
    }

    let max_h = comps[..num_comps]
        .iter()
        .map(|c| c.h_samp as usize)
        .max()
        .unwrap_or(1);
    let max_v = comps[..num_comps]
        .iter()
        .map(|c| c.v_samp as usize)
        .max()
        .unwrap_or(1);
    let mcu_w = max_h * 8;
    let mcu_h = max_v * 8;
    let mcus_x = ((width as usize) + mcu_w - 1) / mcu_w;
    let mcus_y = ((height as usize) + mcu_h - 1) / mcu_h;

    let mut br = JpegBitReader::new(data, scan_start);
    let mut dc_pred = [0i32; 3];
    let mut pixels = vec![0xFF00_0000u32; (width as usize) * (height as usize)];
    let mut mcu_count = 0usize;

    let mut y_buf = [0u8; 256];
    let mut cb_buf = [128u8; 256];
    let mut cr_buf = [128u8; 256];

    for my in 0..mcus_y {
        for mx in 0..mcus_x {
            if restart_interval > 0 && mcu_count > 0 && mcu_count % (restart_interval as usize) == 0
            {
                br.skip_restart_marker();
                dc_pred = [0; 3];
            }

            for ci in 0..num_comps {
                let comp = comps[ci];
                let hs = comp.h_samp as usize;
                let vs = comp.v_samp as usize;
                let qt = &qtables[comp.qt_idx as usize];
                let dc_t = &dc_tables[comp.dc_tbl as usize];
                let ac_t = &ac_tables[comp.ac_tbl as usize];

                for by in 0..vs {
                    for bx in 0..hs {
                        let mut coeff = [0i32; 64];
                        let dc_len = br.decode_huff(dc_t)?;
                        if dc_len > 15 {
                            return Err(ImageDecodeError::DeflateCorrupt);
                        }
                        let diff = br.receive_extend(dc_len)?;
                        dc_pred[ci] += diff;
                        coeff[0] = dc_pred[ci] * (qt[0] as i32);

                        let mut k = 1usize;
                        while k < 64 {
                            let rs = br.decode_huff(ac_t)?;
                            if rs == 0x00 {
                                break;
                            }
                            let run = (rs >> 4) as usize;
                            let size = rs & 0x0F;
                            if rs == 0xF0 {
                                k += 16;
                                continue;
                            }
                            k += run;
                            if k >= 64 {
                                break;
                            }
                            let ac_v = br.receive_extend(size)?;
                            coeff[JPEG_ZIGZAG[k]] = ac_v * (qt[k] as i32);
                            k += 1;
                        }

                        let mut blk = [0u8; 64];
                        idct_8x8_block(&coeff, &mut blk);

                        let dst = match ci {
                            0 => &mut y_buf,
                            1 => &mut cb_buf,
                            _ => &mut cr_buf,
                        };
                        let stride = hs * 8;
                        for py in 0..8 {
                            let dst_row = (by * 8 + py) * stride + bx * 8;
                            dst[dst_row..dst_row + 8].copy_from_slice(&blk[py * 8..py * 8 + 8]);
                        }
                    }
                }
            }

            let y_stride = (comps[0].h_samp as usize) * 8;
            let cb_hs = if num_comps == 3 {
                comps[1].h_samp as usize
            } else {
                1
            };
            let cb_vs = if num_comps == 3 {
                comps[1].v_samp as usize
            } else {
                1
            };
            let cr_hs = if num_comps == 3 {
                comps[2].h_samp as usize
            } else {
                1
            };
            let cr_vs = if num_comps == 3 {
                comps[2].v_samp as usize
            } else {
                1
            };

            for py in 0..mcu_h {
                let gy = my * mcu_h + py;
                if gy >= height as usize {
                    break;
                }
                let row_off = gy * (width as usize);
                for px in 0..mcu_w {
                    let gx = mx * mcu_w + px;
                    if gx >= width as usize {
                        break;
                    }
                    let yv = y_buf[py * y_stride + px] as i32;
                    if num_comps == 1 {
                        let g = yv as u8;
                        pixels[row_off + gx] = pack_argb(255, g, g, g);
                    } else {
                        let cbx = (px * cb_hs) / max_h;
                        let cby = (py * cb_vs) / max_v;
                        let crx = (px * cr_hs) / max_h;
                        let cry = (py * cr_vs) / max_v;
                        let cb = (cb_buf[cby * (cb_hs * 8) + cbx] as i32) - 128;
                        let cr = (cr_buf[cry * (cr_hs * 8) + crx] as i32) - 128;
                        // ITU-R BT.601 full-range YCbCr -> RGB (Q10 fixed-point)
                        let r = (yv + ((1436 * cr + 512) >> 10)).clamp(0, 255) as u8;
                        let g = (yv - ((352 * cb + 731 * cr + 512) >> 10)).clamp(0, 255) as u8;
                        let b = (yv + ((1815 * cb + 512) >> 10)).clamp(0, 255) as u8;
                        pixels[row_off + gx] = pack_argb(255, r, g, b);
                    }
                }
            }
            mcu_count += 1;
        }
    }

    Ok(DecodedImage {
        width,
        height,
        pixels,
    })
}

// =========================================================================
// 2. 純 Rust 動態 GIF (GIF87a / GIF89a + LZW) 解碼器
// =========================================================================

fn lzw_decode_gif(
    min_code_size: u8,
    compressed: &[u8],
    max_pixels: usize,
) -> Result<Vec<u8>, ImageDecodeError> {
    if !(2..=8).contains(&min_code_size) {
        return Err(ImageDecodeError::CorruptHeader);
    }
    let clear_code = 1u16 << min_code_size;
    let eoi_code = clear_code + 1;

    let mut prefix = [0u16; 4096];
    let mut suffix = [0u8; 4096];
    let mut stack = [0u8; 4096];

    let mut code_size = min_code_size + 1;
    let mut next_code = eoi_code + 1;
    let mut prev_code: Option<u16> = None;
    let mut first_char = 0u8;

    let mut out = Vec::with_capacity(max_pixels.min(64 * 1024));
    let mut bit_buf = 0u32;
    let mut bit_cnt = 0u8;
    let mut pos = 0usize;

    loop {
        while bit_cnt < code_size {
            if pos >= compressed.len() {
                return Ok(out);
            }
            bit_buf |= (compressed[pos] as u32) << bit_cnt;
            pos += 1;
            bit_cnt += 8;
        }
        let code = (bit_buf & ((1u32 << code_size) - 1)) as u16;
        bit_buf >>= code_size;
        bit_cnt -= code_size;

        if code == clear_code {
            code_size = min_code_size + 1;
            next_code = eoi_code + 1;
            prev_code = None;
            continue;
        }
        if code == eoi_code {
            break;
        }

        let mut sp = 0usize;
        let mut cur = code;
        if cur >= next_code {
            if cur > next_code || prev_code.is_none() {
                return Err(ImageDecodeError::DeflateCorrupt);
            }
            stack[sp] = first_char;
            sp += 1;
            cur = prev_code.unwrap();
        }
        while cur >= clear_code {
            if sp >= 4096 {
                return Err(ImageDecodeError::DeflateCorrupt);
            }
            stack[sp] = suffix[cur as usize];
            sp += 1;
            cur = prefix[cur as usize];
        }
        first_char = cur as u8;
        if sp >= 4096 {
            return Err(ImageDecodeError::DeflateCorrupt);
        }
        stack[sp] = first_char;
        sp += 1;

        while sp > 0 {
            sp -= 1;
            if out.len() < max_pixels {
                out.push(stack[sp]);
            }
        }

        if let Some(pc) = prev_code {
            if next_code < 4096 {
                prefix[next_code as usize] = pc;
                suffix[next_code as usize] = first_char;
                next_code += 1;
                if next_code == (1u16 << code_size) && code_size < 12 {
                    code_size += 1;
                }
            }
        }
        prev_code = Some(code);
    }
    Ok(out)
}

pub fn decode_gif_frames_with_limit(
    data: &[u8],
    max_dim: u16,
    max_out_w: u16,
    max_out_h: u16,
    max_frames: usize,
) -> Result<Vec<DecodedMediaFrame>, ImageDecodeError> {
    if data.len() < 14 {
        return Err(ImageDecodeError::TooShort);
    }
    if &data[0..6] != b"GIF87a" && &data[0..6] != b"GIF89a" {
        return Err(ImageDecodeError::InvalidSignature);
    }
    let width = rd_u16_le(data, 6).ok_or(ImageDecodeError::CorruptHeader)?;
    let height = rd_u16_le(data, 8).ok_or(ImageDecodeError::CorruptHeader)?;
    if width == 0 || height == 0 || width > max_dim || height > max_dim {
        return Err(ImageDecodeError::DimensionLimitExceeded);
    }
    let packed = data[10];
    let bg_idx = data[11] as usize;
    let mut pos = 13usize;

    let mut gct = [[0u8; 3]; 256];
    let mut has_gct = false;
    if (packed & 0x80) != 0 {
        let gct_sz = 1usize << ((packed & 0x07) + 1);
        if pos + gct_sz * 3 > data.len() {
            return Err(ImageDecodeError::TruncatedPayload);
        }
        for i in 0..gct_sz {
            gct[i] = [data[pos + i * 3], data[pos + i * 3 + 1], data[pos + i * 3 + 2]];
        }
        pos += gct_sz * 3;
        has_gct = true;
    }

    let bg_argb = if has_gct {
        pack_argb(255, gct[bg_idx][0], gct[bg_idx][1], gct[bg_idx][2])
    } else {
        0xFF00_0000
    };
    let mut canvas = vec![bg_argb; (width as usize) * (height as usize)];
    let mut frames = Vec::new();

    let mut gce_delay_ms = 100u32;
    let mut gce_trans_idx: Option<u8> = None;
    let mut gce_disposal = 0u8;

    while pos < data.len() && frames.len() < max_frames {
        let block = data[pos];
        pos += 1;
        match block {
            0x3B => break, // Trailer
            0x21 => {
                if pos >= data.len() {
                    break;
                }
                let label = data[pos];
                pos += 1;
                if label == 0xF9 && pos + 6 <= data.len() && data[pos] == 4 {
                    let flags = data[pos + 1];
                    gce_disposal = (flags >> 2) & 0x07;
                    let delay_cs = u16::from_le_bytes([data[pos + 2], data[pos + 3]]) as u32;
                    gce_delay_ms = if delay_cs == 0 {
                        100
                    } else {
                        (delay_cs * 10).clamp(20, 5000)
                    };
                    gce_trans_idx = if (flags & 0x01) != 0 {
                        Some(data[pos + 4])
                    } else {
                        None
                    };
                    pos += 6; // block_size(1) + 4 bytes + terminator(1)
                } else {
                    while pos < data.len() {
                        let sub_len = data[pos] as usize;
                        pos += 1;
                        if sub_len == 0 {
                            break;
                        }
                        pos = pos.saturating_add(sub_len).min(data.len());
                    }
                }
            }
            0x2C => {
                if pos + 9 > data.len() {
                    return Err(ImageDecodeError::TruncatedPayload);
                }
                let left = rd_u16_le(data, pos).unwrap_or(0) as usize;
                let top = rd_u16_le(data, pos + 2).unwrap_or(0) as usize;
                let fw = rd_u16_le(data, pos + 4).unwrap_or(0) as usize;
                let fh = rd_u16_le(data, pos + 6).unwrap_or(0) as usize;
                let ipack = data[pos + 8];
                pos += 9;

                let mut lct = gct;
                if (ipack & 0x80) != 0 {
                    let lct_sz = 1usize << ((ipack & 0x07) + 1);
                    if pos + lct_sz * 3 > data.len() {
                        return Err(ImageDecodeError::TruncatedPayload);
                    }
                    for i in 0..lct_sz {
                        lct[i] =
                            [data[pos + i * 3], data[pos + i * 3 + 1], data[pos + i * 3 + 2]];
                    }
                    pos += lct_sz * 3;
                }
                let interlaced = (ipack & 0x40) != 0;
                if pos >= data.len() {
                    break;
                }
                let min_code = data[pos];
                pos += 1;

                let mut comp_buf = Vec::new();
                while pos < data.len() {
                    let slen = data[pos] as usize;
                    pos += 1;
                    if slen == 0 {
                        break;
                    }
                    let end = pos.saturating_add(slen).min(data.len());
                    comp_buf.extend_from_slice(&data[pos..end]);
                    pos = end;
                }

                let prev_backup = if gce_disposal == 3 {
                    Some(canvas.clone())
                } else {
                    None
                };

                let indices = lzw_decode_gif(min_code, &comp_buf, fw.saturating_mul(fh))?;
                let cw = width as usize;
                let ch = height as usize;
                let mut src_row_idx = 0usize;

                let row_passes: &[(usize, usize)] = if interlaced {
                    &[(0, 8), (4, 8), (2, 4), (1, 2)]
                } else {
                    &[(0, 1)]
                };
                for &(y_start, y_step) in row_passes {
                    let mut ly = y_start;
                    while ly < fh {
                        let gy = top + ly;
                        if gy < ch {
                            for lx in 0..fw {
                                let gx = left + lx;
                                if gx < cw {
                                    if let Some(&ci) = indices.get(src_row_idx * fw + lx) {
                                        if gce_trans_idx != Some(ci) {
                                            let rgb = lct[ci as usize];
                                            canvas[gy * cw + gx] =
                                                pack_argb(255, rgb[0], rgb[1], rgb[2]);
                                        }
                                    }
                                }
                            }
                        }
                        src_row_idx += 1;
                        ly += y_step;
                    }
                }

                let scaled = downscale_image_if_needed(
                    DecodedImage {
                        width,
                        height,
                        pixels: canvas.clone(),
                    },
                    max_out_w,
                    max_out_h,
                );
                frames.push(DecodedMediaFrame {
                    width: scaled.width,
                    height: scaled.height,
                    pixels: scaled.pixels,
                    duration_ms: gce_delay_ms,
                });

                if gce_disposal == 2 {
                    for ly in 0..fh {
                        let gy = top + ly;
                        if gy < ch {
                            for lx in 0..fw {
                                let gx = left + lx;
                                if gx < cw {
                                    canvas[gy * cw + gx] = bg_argb;
                                }
                            }
                        }
                    }
                } else if let Some(pb) = prev_backup {
                    canvas = pb;
                }

                gce_delay_ms = 100;
                gce_trans_idx = None;
                gce_disposal = 0;
            }
            _ => break,
        }
    }

    if frames.is_empty() {
        return Err(ImageDecodeError::TruncatedPayload);
    }
    Ok(frames)
}

// =========================================================================
// 3. 純 Rust PPM (P6 Binary RGB) 解碼器
// =========================================================================

pub fn decode_ppm_with_limit(
    data: &[u8],
    max_dim: u16,
    max_pixels: usize,
) -> Result<DecodedImage, ImageDecodeError> {
    if data.len() < 11 || &data[0..2] != b"P6" {
        return Err(ImageDecodeError::InvalidSignature);
    }
    let mut pos = 2usize;
    let mut nums = [0usize; 3];
    for slot in &mut nums {
        while pos < data.len() {
            if data[pos] == b'#' {
                while pos < data.len() && data[pos] != b'\n' {
                    pos += 1;
                }
            } else if data[pos].is_ascii_whitespace() {
                pos += 1;
            } else {
                break;
            }
        }
        let start = pos;
        while pos < data.len() && data[pos].is_ascii_digit() {
            pos += 1;
        }
        if pos == start {
            return Err(ImageDecodeError::CorruptHeader);
        }
        let s = core::str::from_utf8(&data[start..pos]).map_err(|_| ImageDecodeError::CorruptHeader)?;
        *slot = s.parse::<usize>().map_err(|_| ImageDecodeError::CorruptHeader)?;
    }
    if pos < data.len() && data[pos].is_ascii_whitespace() {
        pos += 1;
    }
    let (w, h, maxv) = (nums[0], nums[1], nums[2]);
    if w == 0 || h == 0 || maxv != 255 {
        return Err(ImageDecodeError::UnsupportedColorFormat);
    }
    if w > max_dim as usize || h > max_dim as usize || w.saturating_mul(h) > max_pixels {
        return Err(ImageDecodeError::DimensionLimitExceeded);
    }
    let rgb = data
        .get(pos..pos + w * h * 3)
        .ok_or(ImageDecodeError::TruncatedPayload)?;
    let mut pixels = Vec::with_capacity(w * h);
    for i in 0..(w * h) {
        pixels.push(pack_argb(255, rgb[i * 3], rgb[i * 3 + 1], rgb[i * 3 + 2]));
    }
    Ok(DecodedImage {
        width: w as u16,
        height: h as u16,
        pixels,
    })
}

// =========================================================================
// 4. 純 Rust 動態 APNG / MJPEG AVI / Liberate Video (LBV1) 影片幀解碼器
// =========================================================================

fn rebuild_single_frame_png(ihdr_13: &[u8], plte: &[u8], trns: &[u8], idat: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + plte.len() + trns.len() + idat.len());
    out.extend_from_slice(&PNG_SIG);
    push_png_chunk(&mut out, b"IHDR", ihdr_13);
    if !plte.is_empty() {
        push_png_chunk(&mut out, b"PLTE", plte);
    }
    if !trns.is_empty() {
        push_png_chunk(&mut out, b"tRNS", trns);
    }
    push_png_chunk(&mut out, b"IDAT", idat);
    push_png_chunk(&mut out, b"IEND", &[]);
    out
}

pub fn decode_png_or_apng_frames(
    data: &[u8],
    max_dim: u16,
    max_out_w: u16,
    max_out_h: u16,
    max_frames: usize,
) -> Result<DecodedMediaStream, ImageDecodeError> {
    if data.len() < 33 || data[..8] != PNG_SIG {
        return Err(ImageDecodeError::InvalidSignature);
    }

    // 預掃描檢查是否存在 acTL (APNG)
    let mut pos = 8usize;
    let mut has_actl = false;
    let mut ihdr = [0u8; 13];
    let mut plte = Vec::new();
    let mut trns = Vec::new();

    #[derive(Clone)]
    struct ApngFrameRec {
        w: u32,
        h: u32,
        x_off: u32,
        y_off: u32,
        delay_ms: u32,
        dispose_op: u8,
        blend_op: u8,
        idat: Vec<u8>,
    }
    let mut recs: Vec<ApngFrameRec> = Vec::new();

    while pos + 12 <= data.len() {
        let clen = rd_u32_be(data, pos).ok_or(ImageDecodeError::TruncatedPayload)? as usize;
        let ctype = [data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]];
        let cstart = pos + 8;
        let cend = cstart
            .checked_add(clen)
            .ok_or(ImageDecodeError::TruncatedPayload)?;
        let cdata = data
            .get(cstart..cend)
            .ok_or(ImageDecodeError::TruncatedPayload)?;
        match &ctype {
            b"IHDR" if clen >= 13 => ihdr.copy_from_slice(&cdata[..13]),
            b"PLTE" => plte = cdata.to_vec(),
            b"tRNS" => trns = cdata.to_vec(),
            b"acTL" if clen >= 8 => {
                let nframes = rd_u32_be(cdata, 0).unwrap_or(0);
                if nframes > 1 {
                    has_actl = true;
                }
            }
            b"fcTL" if clen >= 26 && recs.len() < max_frames => {
                let fw = rd_u32_be(cdata, 4).unwrap_or(0);
                let fh = rd_u32_be(cdata, 8).unwrap_or(0);
                let xo = rd_u32_be(cdata, 12).unwrap_or(0);
                let yo = rd_u32_be(cdata, 16).unwrap_or(0);
                let dnum = rd_u16_be(cdata, 20).unwrap_or(10) as u32;
                let dden = rd_u16_be(cdata, 22).unwrap_or(100).max(1) as u32;
                let delay_ms = if dnum == 0 {
                    60
                } else {
                    ((dnum * 1000) / dden).clamp(20, 5000)
                };
                recs.push(ApngFrameRec {
                    w: fw,
                    h: fh,
                    x_off: xo,
                    y_off: yo,
                    delay_ms,
                    dispose_op: cdata[24],
                    blend_op: cdata[25],
                    idat: Vec::new(),
                });
            }
            b"IDAT" => {
                if let Some(last) = recs.last_mut() {
                    last.idat.extend_from_slice(cdata);
                }
            }
            b"fdAT" if clen > 4 => {
                if let Some(last) = recs.last_mut() {
                    last.idat.extend_from_slice(&cdata[4..]);
                }
            }
            b"IEND" => break,
            _ => {}
        }
        pos = cend.saturating_add(4);
    }

    if !has_actl || recs.len() <= 1 {
        let img = decode_png_with_limit(data, max_dim, (max_dim as usize) * (max_dim as usize))?;
        let scaled = downscale_image_if_needed(img, max_out_w, max_out_h);
        return Ok(DecodedMediaStream {
            kind: MediaStreamKind::StaticPng,
            frames: vec![DecodedMediaFrame {
                width: scaled.width,
                height: scaled.height,
                pixels: scaled.pixels,
                duration_ms: 1000,
            }],
        });
    }

    let cw = rd_u32_be(&ihdr, 0).unwrap_or(0) as usize;
    let ch = rd_u32_be(&ihdr, 4).unwrap_or(0) as usize;
    if cw == 0 || ch == 0 || cw > max_dim as usize || ch > max_dim as usize {
        return Err(ImageDecodeError::DimensionLimitExceeded);
    }
    let mut canvas = vec![0xFF00_0000u32; cw * ch];
    let mut out_frames = Vec::new();

    for rec in recs {
        if rec.idat.is_empty() || rec.w == 0 || rec.h == 0 {
            continue;
        }
        let mut sub_ihdr = ihdr;
        sub_ihdr[0..4].copy_from_slice(&rec.w.to_be_bytes());
        sub_ihdr[4..8].copy_from_slice(&rec.h.to_be_bytes());
        let sub_png = rebuild_single_frame_png(&sub_ihdr, &plte, &trns, &rec.idat);
        let Ok(sub_img) = decode_png_with_limit(&sub_png, max_dim, (max_dim as usize) * (max_dim as usize)) else {
            continue;
        };
        let backup = if rec.dispose_op == 2 {
            Some(canvas.clone())
        } else {
            None
        };
        let xo = rec.x_off as usize;
        let yo = rec.y_off as usize;
        for sy in 0..(sub_img.height as usize) {
            let gy = yo + sy;
            if gy >= ch {
                break;
            }
            for sx in 0..(sub_img.width as usize) {
                let gx = xo + sx;
                if gx >= cw {
                    break;
                }
                let sp = sub_img.pixels[sy * (sub_img.width as usize) + sx];
                if rec.blend_op == 0 {
                    canvas[gy * cw + gx] = sp;
                } else {
                    let sa = (sp >> 24) & 0xFF;
                    if sa == 255 {
                        canvas[gy * cw + gx] = sp;
                    } else if sa > 0 {
                        let dp = canvas[gy * cw + gx];
                        let ia = 255 - sa;
                        let r = (((sp >> 16) & 0xFF) * sa + ((dp >> 16) & 0xFF) * ia + 127) / 255;
                        let g = (((sp >> 8) & 0xFF) * sa + ((dp >> 8) & 0xFF) * ia + 127) / 255;
                        let b = ((sp & 0xFF) * sa + (dp & 0xFF) * ia + 127) / 255;
                        canvas[gy * cw + gx] = pack_argb(255, r as u8, g as u8, b as u8);
                    }
                }
            }
        }
        let scaled = downscale_image_if_needed(
            DecodedImage {
                width: cw as u16,
                height: ch as u16,
                pixels: canvas.clone(),
            },
            max_out_w,
            max_out_h,
        );
        out_frames.push(DecodedMediaFrame {
            width: scaled.width,
            height: scaled.height,
            pixels: scaled.pixels,
            duration_ms: rec.delay_ms,
        });
        if rec.dispose_op == 1 {
            for sy in 0..(sub_img.height as usize) {
                let gy = yo + sy;
                if gy < ch {
                    for sx in 0..(sub_img.width as usize) {
                        let gx = xo + sx;
                        if gx < cw {
                            canvas[gy * cw + gx] = 0xFF00_0000;
                        }
                    }
                }
            }
        } else if let Some(b) = backup {
            canvas = b;
        }
    }

    if out_frames.is_empty() {
        return Err(ImageDecodeError::TruncatedPayload);
    }
    Ok(DecodedMediaStream {
        kind: MediaStreamKind::AnimatedPng,
        frames: out_frames,
    })
}

/// 解析 Motion-JPEG AVI (`RIFF AVI `) 動態影片容器
pub fn decode_mjpeg_avi_frames(
    data: &[u8],
    max_dim: u16,
    max_out_w: u16,
    max_out_h: u16,
    max_frames: usize,
) -> Result<DecodedMediaStream, ImageDecodeError> {
    if data.len() < 32 || &data[0..4] != b"RIFF" || &data[8..12] != b"AVI " {
        return Err(ImageDecodeError::InvalidSignature);
    }
    let riff_end = (rd_u32_le(data, 4).unwrap_or(0) as usize)
        .saturating_add(8)
        .min(data.len());
    let mut frame_ms = 66u32; // default ~15fps
    let mut frames = Vec::new();

    let mut pos = 12usize;
    while pos + 8 <= riff_end && frames.len() < max_frames {
        let tag = [data[pos], data[pos + 1], data[pos + 2], data[pos + 3]];
        let sz = rd_u32_le(data, pos + 4).unwrap_or(0) as usize;
        let cstart = pos + 8;
        let Some(cend) = cstart.checked_add(sz) else {
            break;
        };
        if cend > riff_end {
            break;
        }
        let cdata = &data[cstart..cend];
        if &tag == b"LIST" && cdata.len() >= 4 {
            let ltype = &cdata[0..4];
            let mut lpos = 4usize;
            while lpos + 8 <= cdata.len() && frames.len() < max_frames {
                let stag = [
                    cdata[lpos],
                    cdata[lpos + 1],
                    cdata[lpos + 2],
                    cdata[lpos + 3],
                ];
                let ssz = rd_u32_le(cdata, lpos + 4).unwrap_or(0) as usize;
                let sstart = lpos + 8;
                let Some(send) = sstart.checked_add(ssz) else {
                    break;
                };
                if send > cdata.len() {
                    break;
                }
                let sdata = &cdata[sstart..send];
                if ltype == b"hdrl" && &stag == b"avih" && sdata.len() >= 4 {
                    let us_per_frame = rd_u32_le(sdata, 0).unwrap_or(66_666);
                    if us_per_frame > 0 {
                        frame_ms = (us_per_frame / 1000).clamp(16, 2000);
                    }
                } else if ltype == b"movi"
                    && sdata.len() >= 16
                    && (&stag[2..4] == b"dc" || &stag[2..4] == b"db")
                {
                    if sdata[0] == 0xFF && sdata[1] == 0xD8 {
                        if let Ok(img) = decode_jpeg_with_limit(
                            sdata,
                            max_dim,
                            (max_dim as usize) * (max_dim as usize),
                        ) {
                            let sc = downscale_image_if_needed(img, max_out_w, max_out_h);
                            frames.push(DecodedMediaFrame {
                                width: sc.width,
                                height: sc.height,
                                pixels: sc.pixels,
                                duration_ms: frame_ms,
                            });
                        }
                    } else if sdata.starts_with(&PNG_SIG) {
                        if let Ok(img) = decode_png_with_limit(
                            sdata,
                            max_dim,
                            (max_dim as usize) * (max_dim as usize),
                        ) {
                            let sc = downscale_image_if_needed(img, max_out_w, max_out_h);
                            frames.push(DecodedMediaFrame {
                                width: sc.width,
                                height: sc.height,
                                pixels: sc.pixels,
                                duration_ms: frame_ms,
                            });
                        }
                    }
                }
                lpos = send.saturating_add(ssz & 1);
            }
        }
        pos = cend.saturating_add(sz & 1);
    }

    if frames.is_empty() {
        return Err(ImageDecodeError::UnsupportedColorFormat);
    }
    Ok(DecodedMediaStream {
        kind: MediaStreamKind::VideoMjpegAvi,
        frames,
    })
}

/// 解析 Liberate 原生多幀影片背景容器 `LBV1` (`.lbv` / `.lvid`)
/// Header (16 bytes): `b"LBV1"` | width:u16 | height:u16 | frame_ms:u16 | frame_count:u16 | codec:u8 (0=RGB565, 1=PNG, 2=JPEG) | reserved[3]
/// Followed by `frame_count` records: `payload_len:u32 LE` + `payload[payload_len]`
pub fn decode_lbv_video_frames(
    data: &[u8],
    max_dim: u16,
    max_out_w: u16,
    max_out_h: u16,
    max_frames: usize,
) -> Result<DecodedMediaStream, ImageDecodeError> {
    if data.len() < 16 {
        return Err(ImageDecodeError::TooShort);
    }
    if &data[0..4] != b"LBV1" {
        return Err(ImageDecodeError::InvalidSignature);
    }
    let width = rd_u16_le(data, 4).ok_or(ImageDecodeError::CorruptHeader)?;
    let height = rd_u16_le(data, 6).ok_or(ImageDecodeError::CorruptHeader)?;
    let frame_ms = (rd_u16_le(data, 8).unwrap_or(66) as u32).clamp(16, 2000);
    let frame_count = (rd_u16_le(data, 10).unwrap_or(0) as usize).min(max_frames);
    let codec = data[12];
    if width == 0 || height == 0 || width > max_dim || height > max_dim || frame_count == 0 {
        return Err(ImageDecodeError::CorruptHeader);
    }

    let mut pos = 16usize;
    let mut frames = Vec::with_capacity(frame_count);
    for _ in 0..frame_count {
        let plen = rd_u32_le(data, pos).ok_or(ImageDecodeError::TruncatedPayload)? as usize;
        pos += 4;
        let payload = data
            .get(pos..pos + plen)
            .ok_or(ImageDecodeError::TruncatedPayload)?;
        pos += plen;

        let img = match codec {
            0 => {
                let npix = (width as usize) * (height as usize);
                if payload.len() < npix * 2 {
                    return Err(ImageDecodeError::TruncatedPayload);
                }
                let mut pixels = Vec::with_capacity(npix);
                for i in 0..npix {
                    let v = u16::from_le_bytes([payload[i * 2], payload[i * 2 + 1]]);
                    let r = (((v >> 11) & 0x1F) * 255 / 31) as u8;
                    let g = (((v >> 5) & 0x3F) * 255 / 63) as u8;
                    let b = ((v & 0x1F) * 255 / 31) as u8;
                    pixels.push(pack_argb(255, r, g, b));
                }
                DecodedImage {
                    width,
                    height,
                    pixels,
                }
            }
            1 => decode_png_with_limit(payload, max_dim, (max_dim as usize) * (max_dim as usize))?,
            2 => decode_jpeg_with_limit(payload, max_dim, (max_dim as usize) * (max_dim as usize))?,
            _ => return Err(ImageDecodeError::UnsupportedColorFormat),
        };
        let sc = downscale_image_if_needed(img, max_out_w, max_out_h);
        frames.push(DecodedMediaFrame {
            width: sc.width,
            height: sc.height,
            pixels: sc.pixels,
            duration_ms: frame_ms,
        });
    }

    if frames.is_empty() {
        return Err(ImageDecodeError::TruncatedPayload);
    }
    Ok(DecodedMediaStream {
        kind: MediaStreamKind::VideoLbv,
        frames,
    })
}

/// 產生標準 `LBV1` (RGB565) 多幀影片二進位流（供內建示範動態影片背景與跨模組測試）
pub fn encode_lbv_rgb565_video(
    width: u16,
    height: u16,
    frame_ms: u16,
    frames_argb: &[Vec<u32>],
) -> Vec<u8> {
    let npix = (width as usize) * (height as usize);
    let mut out = Vec::with_capacity(16 + frames_argb.len() * (4 + npix * 2));
    out.extend_from_slice(b"LBV1");
    out.extend_from_slice(&width.to_le_bytes());
    out.extend_from_slice(&height.to_le_bytes());
    out.extend_from_slice(&frame_ms.to_le_bytes());
    out.extend_from_slice(&(frames_argb.len() as u16).to_le_bytes());
    out.push(0); // codec 0: RGB565
    out.extend_from_slice(&[0u8; 3]);

    for fr in frames_argb {
        let plen = (npix * 2) as u32;
        out.extend_from_slice(&plen.to_le_bytes());
        for i in 0..npix {
            let p = fr.get(i).copied().unwrap_or(0xFF00_0000);
            let r5 = (((p >> 16) & 0xFF) >> 3) as u16;
            let g6 = (((p >> 8) & 0xFF) >> 2) as u16;
            let b5 = ((p & 0xFF) >> 3) as u16;
            let rgb565 = (r5 << 11) | (g6 << 5) | b5;
            out.extend_from_slice(&rgb565.to_le_bytes());
        }
    }
    out
}

/// 自動依檔頭魔數辨識並解碼任意支援之圖片或動態影片檔案
pub fn decode_media_auto(
    data: &[u8],
    max_src_dim: u16,
    max_out_w: u16,
    max_out_h: u16,
    max_frames: usize,
) -> Result<DecodedMediaStream, ImageDecodeError> {
    if data.len() < 8 {
        return Err(ImageDecodeError::TooShort);
    }
    if data.starts_with(&PNG_SIG) {
        return decode_png_or_apng_frames(data, max_src_dim, max_out_w, max_out_h, max_frames);
    }
    if data[0] == 0xFF && data[1] == 0xD8 {
        let img = decode_jpeg_with_limit(
            data,
            max_src_dim,
            (max_src_dim as usize) * (max_src_dim as usize),
        )?;
        let sc = downscale_image_if_needed(img, max_out_w, max_out_h);
        return Ok(DecodedMediaStream {
            kind: MediaStreamKind::StaticJpeg,
            frames: vec![DecodedMediaFrame {
                width: sc.width,
                height: sc.height,
                pixels: sc.pixels,
                duration_ms: 1000,
            }],
        });
    }
    if &data[0..6] == b"GIF87a" || &data[0..6] == b"GIF89a" {
        let frames =
            decode_gif_frames_with_limit(data, max_src_dim, max_out_w, max_out_h, max_frames)?;
        return Ok(DecodedMediaStream {
            kind: MediaStreamKind::AnimatedGif,
            frames,
        });
    }
    if &data[0..2] == b"BM" {
        let img = decode_bmp_with_limit(
            data,
            max_src_dim,
            (max_src_dim as usize) * (max_src_dim as usize),
        )?;
        let sc = downscale_image_if_needed(img, max_out_w, max_out_h);
        return Ok(DecodedMediaStream {
            kind: MediaStreamKind::StaticBmp,
            frames: vec![DecodedMediaFrame {
                width: sc.width,
                height: sc.height,
                pixels: sc.pixels,
                duration_ms: 1000,
            }],
        });
    }
    if &data[0..2] == b"P6" {
        let img = decode_ppm_with_limit(
            data,
            max_src_dim,
            (max_src_dim as usize) * (max_src_dim as usize),
        )?;
        let sc = downscale_image_if_needed(img, max_out_w, max_out_h);
        return Ok(DecodedMediaStream {
            kind: MediaStreamKind::StaticPpm,
            frames: vec![DecodedMediaFrame {
                width: sc.width,
                height: sc.height,
                pixels: sc.pixels,
                duration_ms: 1000,
            }],
        });
    }
    if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"AVI " {
        return decode_mjpeg_avi_frames(data, max_src_dim, max_out_w, max_out_h, max_frames);
    }
    if &data[0..4] == b"LBV1" {
        return decode_lbv_video_frames(data, max_src_dim, max_out_w, max_out_h, max_frames);
    }
    Err(ImageDecodeError::InvalidSignature)
}
