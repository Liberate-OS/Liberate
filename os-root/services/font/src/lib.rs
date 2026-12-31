// services/font/src/lib.rs
//! Liberate Dynamic OpenType/TrueType Font Engine (`services-font`)
//! 純 Rust `#![no_std]` + `#![deny(unsafe_op_in_unsafe_fn)]` 零堆積 TTF (`glyf`) / OTF (`CFF `) / TTC 解析、
//! 4x4 超取樣 8-bit 抗鋸齒光柵化與多字族／多字重 Fallback 快取框架。
#![cfg_attr(not(test), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]

pub const MAX_REGISTERED_FACES: usize = 12;
pub const MAX_OUTLINE_SEGMENTS: usize = 768;
pub const GLYPH_CACHE_SLOTS: usize = 1024;
pub const GLYPH_PIXEL_POOL_SIZE: usize = 786_432; // 768 KiB 8-bit AA alpha cache

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FontFamily {
    /// 介面比例字族（預設 Inter -> 思源黑體 Noto Sans CJK Fallback）
    UiSans = 0,
    /// 等寬終端機／程式碼字族（預設 JetBrains Mono -> 思源黑體 Noto Sans CJK Fallback）
    Mono = 1,
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FontWeight {
    Regular = 0,
    Bold = 1,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TextStyle {
    pub family: FontFamily,
    pub weight: FontWeight,
    pub size_px: u8,
    pub line_height: u8,
}

impl TextStyle {
    pub const UI_BODY: Self = Self {
        family: FontFamily::UiSans,
        weight: FontWeight::Regular,
        size_px: 14,
        line_height: 18,
    };

    pub const UI_BODY_BOLD: Self = Self {
        family: FontFamily::UiSans,
        weight: FontWeight::Bold,
        size_px: 14,
        line_height: 18,
    };

    pub const UI_HEADING: Self = Self {
        family: FontFamily::UiSans,
        weight: FontWeight::Bold,
        size_px: 21,
        line_height: 28,
    };

    pub const UI_TITLE: Self = Self {
        family: FontFamily::UiSans,
        weight: FontWeight::Bold,
        size_px: 30,
        line_height: 38,
    };

    pub const UI_DISPLAY_LG: Self = Self {
        family: FontFamily::UiSans,
        weight: FontWeight::Bold,
        size_px: 64,
        line_height: 76,
    };

    pub const UI_CLOCK_HERO: Self = Self {
        family: FontFamily::UiSans,
        weight: FontWeight::Bold,
        size_px: 88,
        line_height: 100,
    };

    pub const MONO_BODY: Self = Self {
        family: FontFamily::Mono,
        weight: FontWeight::Regular,
        size_px: 13,
        line_height: 18,
    };
}

#[derive(Copy, Clone, Debug)]
pub struct RasterizedGlyph {
    pub codepoint: u32,
    pub offset: u32,
    pub width: u8,
    pub height: u8,
    pub advance: u8,
    pub x_offset: i8,
}

// ============================================================================
// Big-Endian 安全二進位讀取輔助
// ============================================================================

#[inline]
fn rd_u8(b: &[u8], off: usize) -> Option<u8> {
    b.get(off).copied()
}

#[inline]
fn rd_i8(b: &[u8], off: usize) -> Option<i8> {
    b.get(off).map(|&v| v as i8)
}

#[inline]
fn rd_u16(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(u16::from_be_bytes([s[0], s[1]]))
}

#[inline]
fn rd_i16(b: &[u8], off: usize) -> Option<i16> {
    let s = b.get(off..off + 2)?;
    Some(i16::from_be_bytes([s[0], s[1]]))
}

#[inline]
fn rd_u32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn rd_off(b: &[u8], off: usize, off_size: u8) -> Option<usize> {
    match off_size {
        1 => Some(rd_u8(b, off)? as usize),
        2 => Some(rd_u16(b, off)? as usize),
        3 => {
            let s = b.get(off..off + 3)?;
            Some(((s[0] as usize) << 16) | ((s[1] as usize) << 8) | (s[2] as usize))
        }
        4 => Some(rd_u32(b, off)? as usize),
        _ => None,
    }
}

// ============================================================================
// SFNT (TTF / OTF / TTC) 字型面描述結構
// ============================================================================

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum OutlineFormat {
    TrueType {
        loca_off: usize,
        loca_len: usize,
        glyf_off: usize,
        glyf_len: usize,
        loca_is_32: bool,
    },
    Cff {
        cff_off: usize,
        cff_len: usize,
    },
}

#[derive(Copy, Clone)]
struct CffSubrIndex {
    index_off: usize,
    bias: i32,
}

impl CffSubrIndex {
    const EMPTY: Self = Self {
        index_off: 0,
        bias: 0,
    };
}

#[derive(Copy, Clone)]
pub struct OpenTypeFace<'a> {
    data: &'a [u8],
    pub family: FontFamily,
    pub weight: FontWeight,
    pub is_cjk_fallback: bool,
    units_per_em: u16,
    ascender: i16,
    descender: i16,
    num_glyphs: u16,
    num_h_metrics: u16,
    hmtx_off: usize,
    hmtx_len: usize,
    cmap_sub_off: usize,
    cmap_format: u16,
    outline: OutlineFormat,
    cff_charstrings_off: usize,
    cff_gsubrs: CffSubrIndex,
    cff_default_lsubrs: CffSubrIndex,
    cff_fd_array_off: usize,
    cff_fd_select_off: usize,
}

impl<'a> OpenTypeFace<'a> {
    /// 解析單一 `.ttf` / `.otf` 或 `.ttc` 指定 `collection_index` 之字型面
    pub fn parse(
        data: &'a [u8],
        collection_index: u32,
        family: FontFamily,
        weight: FontWeight,
        is_cjk_fallback: bool,
    ) -> Option<Self> {
        if data.len() < 16 {
            return None;
        }
        let face_dir_off = if data.get(0..4)? == b"ttcf" {
            let num_fonts = rd_u32(data, 8)?;
            if collection_index >= num_fonts {
                return None;
            }
            rd_u32(data, 12 + (collection_index as usize) * 4)? as usize
        } else {
            0usize
        };

        let sfnt_tag = data.get(face_dir_off..face_dir_off + 4)?;
        if sfnt_tag != [0, 1, 0, 0] && sfnt_tag != b"OTTO" && sfnt_tag != b"true" {
            return None;
        }
        let num_tables = rd_u16(data, face_dir_off + 4)? as usize;

        let mut head_s = (0usize, 0usize);
        let mut hhea_s = (0usize, 0usize);
        let mut hmtx_s = (0usize, 0usize);
        let mut maxp_s = (0usize, 0usize);
        let mut cmap_s = (0usize, 0usize);
        let mut loca_s = (0usize, 0usize);
        let mut glyf_s = (0usize, 0usize);
        let mut cff_s = (0usize, 0usize);
        let mut os2_s = (0usize, 0usize);

        let mut ti = 0usize;
        while ti < num_tables {
            let rec = face_dir_off + 12 + ti * 16;
            let tag = data.get(rec..rec + 4)?;
            let toff = rd_u32(data, rec + 8)? as usize;
            let tlen = rd_u32(data, rec + 12)? as usize;
            if toff.checked_add(tlen)? <= data.len() {
                if tag == b"head" {
                    head_s = (toff, tlen);
                } else if tag == b"hhea" {
                    hhea_s = (toff, tlen);
                } else if tag == b"hmtx" {
                    hmtx_s = (toff, tlen);
                } else if tag == b"maxp" {
                    maxp_s = (toff, tlen);
                } else if tag == b"cmap" {
                    cmap_s = (toff, tlen);
                } else if tag == b"loca" {
                    loca_s = (toff, tlen);
                } else if tag == b"glyf" {
                    glyf_s = (toff, tlen);
                } else if tag == b"CFF " {
                    cff_s = (toff, tlen);
                } else if tag == b"OS/2" {
                    os2_s = (toff, tlen);
                }
            }
            ti += 1;
        }

        if head_s.1 < 54 || hhea_s.1 < 36 || maxp_s.1 < 6 || cmap_s.1 < 4 || hmtx_s.1 < 4 {
            return None;
        }

        let units_per_em = rd_u16(data, head_s.0 + 18)?.max(64);
        let index_to_loc_fmt = rd_i16(data, head_s.0 + 50)?;
        let mut ascender = rd_i16(data, hhea_s.0 + 4)?;
        let mut descender = rd_i16(data, hhea_s.0 + 6)?;
        if os2_s.1 >= 72 {
            let typo_asc = rd_i16(data, os2_s.0 + 68)?;
            let typo_desc = rd_i16(data, os2_s.0 + 70)?;
            if typo_asc > 0 {
                ascender = typo_asc;
                descender = typo_desc;
            }
        }
        let num_h_metrics = rd_u16(data, hhea_s.0 + 34)?.max(1);
        let num_glyphs = rd_u16(data, maxp_s.0 + 4)?.max(1);

        let (cmap_sub_off, cmap_format) = find_best_cmap_subtable(data, cmap_s.0, cmap_s.1)?;

        let mut cff_charstrings_off = 0usize;
        let mut cff_gsubrs = CffSubrIndex::EMPTY;
        let mut cff_default_lsubrs = CffSubrIndex::EMPTY;
        let mut cff_fd_array_off = 0usize;
        let mut cff_fd_select_off = 0usize;

        let outline = if glyf_s.1 > 0 && loca_s.1 > 0 {
            OutlineFormat::TrueType {
                loca_off: loca_s.0,
                loca_len: loca_s.1,
                glyf_off: glyf_s.0,
                glyf_len: glyf_s.1,
                loca_is_32: index_to_loc_fmt != 0,
            }
        } else if cff_s.1 > 0 {
            let cff_slice = &data[cff_s.0..cff_s.0 + cff_s.1];
            let parsed = parse_cff_header_and_top_dict(cff_slice)?;
            cff_charstrings_off = parsed.charstrings_off;
            cff_gsubrs = parsed.gsubrs;
            cff_default_lsubrs = parsed.default_lsubrs;
            cff_fd_array_off = parsed.fd_array_off;
            cff_fd_select_off = parsed.fd_select_off;
            OutlineFormat::Cff {
                cff_off: cff_s.0,
                cff_len: cff_s.1,
            }
        } else {
            return None;
        };

        Some(Self {
            data,
            family,
            weight,
            is_cjk_fallback,
            units_per_em,
            ascender,
            descender,
            num_glyphs,
            num_h_metrics,
            hmtx_off: hmtx_s.0,
            hmtx_len: hmtx_s.1,
            cmap_sub_off,
            cmap_format,
            outline,
            cff_charstrings_off,
            cff_gsubrs,
            cff_default_lsubrs,
            cff_fd_array_off,
            cff_fd_select_off,
        })
    }

    /// 透過 `cmap` Format 12 或 Format 4 查詢 Unicode 字元對應之 Glyph ID
    pub fn glyph_index(&self, ch: char) -> Option<u16> {
        let cp = ch as u32;
        if self.cmap_format == 12 {
            let num_groups = rd_u32(self.data, self.cmap_sub_off + 12)? as usize;
            let groups_base = self.cmap_sub_off + 16;
            let mut lo = 0usize;
            let mut hi = num_groups;
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                let g_off = groups_base + mid * 12;
                let start_cp = rd_u32(self.data, g_off)?;
                let end_cp = rd_u32(self.data, g_off + 4)?;
                if cp < start_cp {
                    hi = mid;
                } else if cp > end_cp {
                    lo = mid + 1;
                } else {
                    let start_gid = rd_u32(self.data, g_off + 8)?;
                    let gid = start_gid.wrapping_add(cp - start_cp);
                    return if gid > 0 && gid < (self.num_glyphs as u32) {
                        Some(gid as u16)
                    } else {
                        None
                    };
                }
            }
            None
        } else if self.cmap_format == 4 && cp <= 0xFFFF {
            let cp16 = cp as u16;
            let seg_count_x2 = rd_u16(self.data, self.cmap_sub_off + 6)? as usize;
            let seg_count = seg_count_x2 / 2;
            let end_codes = self.cmap_sub_off + 14;
            let start_codes = end_codes + seg_count_x2 + 2;
            let id_deltas = start_codes + seg_count_x2;
            let id_range_offsets = id_deltas + seg_count_x2;

            let mut lo = 0usize;
            let mut hi = seg_count;
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                let end_c = rd_u16(self.data, end_codes + mid * 2)?;
                if cp16 > end_c {
                    lo = mid + 1;
                } else {
                    hi = mid;
                }
            }
            if lo >= seg_count {
                return None;
            }
            let start_c = rd_u16(self.data, start_codes + lo * 2)?;
            if cp16 < start_c {
                return None;
            }
            let delta = rd_i16(self.data, id_deltas + lo * 2)? as i32;
            let ro_pos = id_range_offsets + lo * 2;
            let ro = rd_u16(self.data, ro_pos)? as usize;
            let gid = if ro == 0 {
                ((cp16 as i32 + delta) & 0xFFFF) as u16
            } else {
                let g_addr = ro_pos + ro + ((cp16 - start_c) as usize) * 2;
                let raw_g = rd_u16(self.data, g_addr)?;
                if raw_g == 0 {
                    0
                } else {
                    ((raw_g as i32 + delta) & 0xFFFF) as u16
                }
            };
            if gid > 0 && gid < self.num_glyphs {
                Some(gid)
            } else {
                None
            }
        } else {
            None
        }
    }

    pub fn advance_units(&self, gid: u16) -> u16 {
        let idx = (gid.min(self.num_h_metrics - 1) as usize) * 4;
        if idx + 2 <= self.hmtx_len {
            rd_u16(self.data, self.hmtx_off + idx).unwrap_or(self.units_per_em / 2)
        } else {
            self.units_per_em / 2
        }
    }
}

fn find_best_cmap_subtable(data: &[u8], cmap_off: usize, cmap_len: usize) -> Option<(usize, u16)> {
    let num_sub = rd_u16(data, cmap_off + 2)? as usize;
    let mut best_f12: Option<usize> = None;
    let mut best_f4: Option<usize> = None;

    let mut i = 0usize;
    while i < num_sub {
        let rec = cmap_off + 4 + i * 8;
        if rec + 8 > cmap_off + cmap_len {
            break;
        }
        let pid = rd_u16(data, rec)?;
        let eid = rd_u16(data, rec + 2)?;
        let rel = rd_u32(data, rec + 4)? as usize;
        if rel + 6 <= cmap_len && (pid == 0 || (pid == 3 && (eid == 1 || eid == 10))) {
            let sub_off = cmap_off + rel;
            let fmt = rd_u16(data, sub_off)?;
            if fmt == 12 && best_f12.is_none() {
                best_f12 = Some(sub_off);
            } else if fmt == 4 && best_f4.is_none() {
                best_f4 = Some(sub_off);
            }
        }
        i += 1;
    }

    if let Some(off12) = best_f12 {
        Some((off12, 12))
    } else {
        best_f4.map(|off4| (off4, 4))
    }
}

// ============================================================================
// 統一輪廓線段緩衝區（以 Q8 固定點像素座標儲存扁平化直線段供超取樣掃描線填充）
// ============================================================================

#[derive(Copy, Clone)]
struct LineSegQ8 {
    x0: i32,
    y0: i32,
    x1: i32,
    y1: i32,
}

struct OutlineSink {
    segs: [LineSegQ8; MAX_OUTLINE_SEGMENTS],
    len: usize,
    start_x: i32,
    start_y: i32,
    cur_x: i32,
    cur_y: i32,
    open: bool,
    min_x: i32,
    max_x: i32,
    scale_q16: i64,
    baseline_y_q8: i32,
}

impl OutlineSink {
    fn new(scale_q16: i64, baseline_y_q8: i32) -> Self {
        Self {
            segs: [LineSegQ8 {
                x0: 0,
                y0: 0,
                x1: 0,
                y1: 0,
            }; MAX_OUTLINE_SEGMENTS],
            len: 0,
            start_x: 0,
            start_y: 0,
            cur_x: 0,
            cur_y: 0,
            open: false,
            min_x: i32::MAX,
            max_x: i32::MIN,
            scale_q16,
            baseline_y_q8,
        }
    }

    /// 將字型設計單位 (FUnits, Y 向上) 轉換為螢幕 Q8 像素座標 (1 px = 256, Y 向下)
    #[inline]
    fn map_pt(&self, fx_q4: i32, fy_q4: i32) -> (i32, i32) {
        // fx_q4 為 1/16 FUnit；((fx_q4 * scale_q16) >> 12) => Q8 像素
        let sx = (((fx_q4 as i64) * self.scale_q16) >> 12) as i32;
        let sy = self.baseline_y_q8 - ((((fy_q4 as i64) * self.scale_q16) >> 12) as i32);
        (sx, sy)
    }

    fn move_to_f(&mut self, fx_q4: i32, fy_q4: i32) {
        self.close_contour();
        let (x, y) = self.map_pt(fx_q4, fy_q4);
        self.start_x = x;
        self.start_y = y;
        self.cur_x = x;
        self.cur_y = y;
        self.open = true;
    }

    fn line_to_q8(&mut self, x: i32, y: i32) {
        if !self.open {
            self.start_x = x;
            self.start_y = y;
            self.cur_x = x;
            self.cur_y = y;
            self.open = true;
            return;
        }
        if (x != self.cur_x || y != self.cur_y) && self.len < MAX_OUTLINE_SEGMENTS {
            self.min_x = self.min_x.min(self.cur_x).min(x);
            self.max_x = self.max_x.max(self.cur_x).max(x);
            self.segs[self.len] = LineSegQ8 {
                x0: self.cur_x,
                y0: self.cur_y,
                x1: x,
                y1: y,
            };
            self.len += 1;
            self.cur_x = x;
            self.cur_y = y;
        }
    }

    fn line_to_f(&mut self, fx_q4: i32, fy_q4: i32) {
        let (x, y) = self.map_pt(fx_q4, fy_q4);
        self.line_to_q8(x, y);
    }

    /// 扁平化二次貝茲曲線（TrueType `glyf`）：4 段細分確保平滑弧線
    fn quad_to_f(&mut self, cx_q4: i32, cy_q4: i32, x1_q4: i32, y1_q4: i32) {
        let x0 = self.cur_x;
        let y0 = self.cur_y;
        let (cx, cy) = self.map_pt(cx_q4, cy_q4);
        let (x1, y1) = self.map_pt(x1_q4, y1_q4);

        let steps = 4i32;
        let mut s = 1i32;
        while s <= steps {
            let t = s;
            let inv = steps - t;
            let px = (inv * inv * x0 + 2 * inv * t * cx + t * t * x1) / (steps * steps);
            let py = (inv * inv * y0 + 2 * inv * t * cy + t * t * y1) / (steps * steps);
            self.line_to_q8(px, py);
            s += 1;
        }
    }

    /// 扁平化三次貝茲曲線（OpenType `CFF `）：5 段細分確保思源黑體撇捺平滑
    fn cubic_to_f(
        &mut self,
        c1x_q4: i32,
        c1y_q4: i32,
        c2x_q4: i32,
        c2y_q4: i32,
        x1_q4: i32,
        y1_q4: i32,
    ) {
        let x0 = self.cur_x as i64;
        let y0 = self.cur_y as i64;
        let (c1x, c1y) = self.map_pt(c1x_q4, c1y_q4);
        let (c2x, c2y) = self.map_pt(c2x_q4, c2y_q4);
        let (x1, y1) = self.map_pt(x1_q4, y1_q4);

        let steps = 5i64;
        let denom = steps * steps * steps;
        let mut s = 1i64;
        while s <= steps {
            let t = s;
            let u = steps - t;
            let px = (u * u * u * x0
                + 3 * u * u * t * (c1x as i64)
                + 3 * u * t * t * (c2x as i64)
                + t * t * t * (x1 as i64))
                / denom;
            let py = (u * u * u * y0
                + 3 * u * u * t * (c1y as i64)
                + 3 * u * t * t * (c2y as i64)
                + t * t * t * (y1 as i64))
                / denom;
            self.line_to_q8(px as i32, py as i32);
            s += 1;
        }
    }

    fn close_contour(&mut self) {
        if self.open {
            if self.cur_x != self.start_x || self.cur_y != self.start_y {
                self.line_to_q8(self.start_x, self.start_y);
            }
            self.open = false;
        }
    }
}

// ============================================================================
// TrueType (`glyf` + `loca`) 輪廓提取（支援 Simple + Composite Glyphs）
// ============================================================================

#[derive(Copy, Clone)]
struct Affine2D {
    xx_q14: i32,
    xy_q14: i32,
    yx_q14: i32,
    yy_q14: i32,
    dx: i32,
    dy: i32,
}

impl Affine2D {
    const IDENTITY: Self = Self {
        xx_q14: 16384,
        xy_q14: 0,
        yx_q14: 0,
        yy_q14: 16384,
        dx: 0,
        dy: 0,
    };

    #[inline]
    fn apply_q4(&self, x: i32, y: i32) -> (i32, i32) {
        let tx = (((x as i64) * (self.xx_q14 as i64) + (y as i64) * (self.yx_q14 as i64)) >> 14)
            as i32
            + self.dx;
        let ty = (((x as i64) * (self.xy_q14 as i64) + (y as i64) * (self.yy_q14 as i64)) >> 14)
            as i32
            + self.dy;
        (tx * 16, ty * 16)
    }

    fn compose(&self, child: Affine2D) -> Affine2D {
        let xx = (((self.xx_q14 as i64) * (child.xx_q14 as i64)
            + (self.yx_q14 as i64) * (child.xy_q14 as i64))
            >> 14) as i32;
        let xy = (((self.xy_q14 as i64) * (child.xx_q14 as i64)
            + (self.yy_q14 as i64) * (child.xy_q14 as i64))
            >> 14) as i32;
        let yx = (((self.xx_q14 as i64) * (child.yx_q14 as i64)
            + (self.yx_q14 as i64) * (child.yy_q14 as i64))
            >> 14) as i32;
        let yy = (((self.xy_q14 as i64) * (child.yx_q14 as i64)
            + (self.yy_q14 as i64) * (child.yy_q14 as i64))
            >> 14) as i32;
        let cdx = (((child.dx as i64) * (self.xx_q14 as i64)
            + (child.dy as i64) * (self.yx_q14 as i64))
            >> 14) as i32
            + self.dx;
        let cdy = (((child.dx as i64) * (self.xy_q14 as i64)
            + (child.dy as i64) * (self.yy_q14 as i64))
            >> 14) as i32
            + self.dy;
        Affine2D {
            xx_q14: xx,
            xy_q14: xy,
            yx_q14: yx,
            yy_q14: yy,
            dx: cdx,
            dy: cdy,
        }
    }
}

const MAX_TT_POINTS: usize = 384;

fn emit_truetype_glyph(
    face: &OpenTypeFace<'_>,
    gid: u16,
    xf: Affine2D,
    depth: u8,
    sink: &mut OutlineSink,
) -> Option<()> {
    if depth > 6 {
        return None;
    }
    let OutlineFormat::TrueType {
        loca_off,
        loca_len,
        glyf_off,
        glyf_len,
        loca_is_32,
    } = face.outline
    else {
        return None;
    };

    let g = gid as usize;
    let (g0, g1) = if loca_is_32 {
        if (g + 1) * 4 + 4 > loca_len {
            return None;
        }
        (
            rd_u32(face.data, loca_off + g * 4)? as usize,
            rd_u32(face.data, loca_off + (g + 1) * 4)? as usize,
        )
    } else {
        if (g + 1) * 2 + 2 > loca_len {
            return None;
        }
        (
            (rd_u16(face.data, loca_off + g * 2)? as usize) * 2,
            (rd_u16(face.data, loca_off + (g + 1) * 2)? as usize) * 2,
        )
    };

    if g0 >= g1 || g1 > glyf_len {
        return Some(()); // 空白字形（如空白鍵）
    }

    let base = glyf_off + g0;
    let num_contours = rd_i16(face.data, base)?;
    if num_contours == 0 {
        return Some(());
    }

    if num_contours > 0 {
        let c_count = (num_contours as usize).min(96);
        let end_pts_off = base + 10;
        let last_pt = rd_u16(face.data, end_pts_off + (c_count - 1) * 2)? as usize;
        let num_pts = last_pt + 1;
        if num_pts > MAX_TT_POINTS {
            return None;
        }

        let insn_len = rd_u16(face.data, end_pts_off + c_count * 2)? as usize;
        let mut p = end_pts_off + c_count * 2 + 2 + insn_len;

        let mut flags = [0u8; MAX_TT_POINTS];
        let mut xs = [0i32; MAX_TT_POINTS];
        let mut ys = [0i32; MAX_TT_POINTS];

        let mut i = 0usize;
        while i < num_pts {
            let fl = rd_u8(face.data, p)?;
            p += 1;
            flags[i] = fl;
            i += 1;
            if (fl & 0x08) != 0 {
                let mut rep = rd_u8(face.data, p)? as usize;
                p += 1;
                while rep > 0 && i < num_pts {
                    flags[i] = fl;
                    i += 1;
                    rep -= 1;
                }
            }
        }

        let mut cur_x = 0i32;
        i = 0;
        while i < num_pts {
            let fl = flags[i];
            if (fl & 0x02) != 0 {
                let dx = rd_u8(face.data, p)? as i32;
                p += 1;
                cur_x += if (fl & 0x10) != 0 { dx } else { -dx };
            } else if (fl & 0x10) == 0 {
                cur_x += rd_i16(face.data, p)? as i32;
                p += 2;
            }
            xs[i] = cur_x;
            i += 1;
        }

        let mut cur_y = 0i32;
        i = 0;
        while i < num_pts {
            let fl = flags[i];
            if (fl & 0x04) != 0 {
                let dy = rd_u8(face.data, p)? as i32;
                p += 1;
                cur_y += if (fl & 0x20) != 0 { dy } else { -dy };
            } else if (fl & 0x20) == 0 {
                cur_y += rd_i16(face.data, p)? as i32;
                p += 2;
            }
            ys[i] = cur_y;
            i += 1;
        }

        let mut c_start = 0usize;
        let mut ci = 0usize;
        while ci < c_count {
            let c_end = (rd_u16(face.data, end_pts_off + ci * 2)? as usize).min(num_pts - 1);
            if c_end >= c_start {
                let len_c = c_end - c_start + 1;
                let (x_first, y_first) = xf.apply_q4(xs[c_start], ys[c_start]);
                let first_on = (flags[c_start] & 1) != 0;
                let (x_last, y_last) = xf.apply_q4(xs[c_end], ys[c_end]);
                let last_on = (flags[c_end] & 1) != 0;

                let (sx, sy, mut idx_in_c) = if first_on {
                    (x_first, y_first, 1usize)
                } else if last_on {
                    (x_last, y_last, 0usize)
                } else {
                    ((x_first + x_last) / 2, (y_first + y_last) / 2, 0usize)
                };

                sink.move_to_f(sx, sy);
                let mut pending_ctrl: Option<(i32, i32)> = None;

                while idx_in_c < len_c {
                    let pt_i = c_start + idx_in_c;
                    let (px, py) = xf.apply_q4(xs[pt_i], ys[pt_i]);
                    let on = (flags[pt_i] & 1) != 0;

                    if let Some((cx, cy)) = pending_ctrl {
                        if on {
                            sink.quad_to_f(cx, cy, px, py);
                            pending_ctrl = None;
                        } else {
                            let mx = (cx + px) / 2;
                            let my = (cy + py) / 2;
                            sink.quad_to_f(cx, cy, mx, my);
                            pending_ctrl = Some((px, py));
                        }
                    } else if on {
                        sink.line_to_f(px, py);
                    } else {
                        pending_ctrl = Some((px, py));
                    }
                    idx_in_c += 1;
                }

                if let Some((cx, cy)) = pending_ctrl {
                    sink.quad_to_f(cx, cy, sx, sy);
                }
                sink.close_contour();
            }
            c_start = c_end + 1;
            ci += 1;
        }
        Some(())
    } else {
        // Composite glyph
        let mut p = base + 10;
        loop {
            let comp_flags = rd_u16(face.data, p)?;
            let sub_gid = rd_u16(face.data, p + 2)?;
            p += 4;

            let (arg1, arg2) = if (comp_flags & 0x0001) != 0 {
                let a1 = rd_i16(face.data, p)? as i32;
                let a2 = rd_i16(face.data, p + 2)? as i32;
                p += 4;
                (a1, a2)
            } else {
                let a1 = rd_i8(face.data, p)? as i32;
                let a2 = rd_i8(face.data, p + 1)? as i32;
                p += 2;
                (a1, a2)
            };

            let (dx, dy) = if (comp_flags & 0x0002) != 0 {
                (arg1, arg2)
            } else {
                (0, 0)
            };

            let mut sub_xf = Affine2D {
                dx,
                dy,
                ..Affine2D::IDENTITY
            };

            if (comp_flags & 0x0008) != 0 {
                let s = rd_i16(face.data, p)? as i32;
                p += 2;
                sub_xf.xx_q14 = s;
                sub_xf.yy_q14 = s;
            } else if (comp_flags & 0x0040) != 0 {
                sub_xf.xx_q14 = rd_i16(face.data, p)? as i32;
                sub_xf.yy_q14 = rd_i16(face.data, p + 2)? as i32;
                p += 4;
            } else if (comp_flags & 0x0080) != 0 {
                sub_xf.xx_q14 = rd_i16(face.data, p)? as i32;
                sub_xf.xy_q14 = rd_i16(face.data, p + 2)? as i32;
                sub_xf.yx_q14 = rd_i16(face.data, p + 4)? as i32;
                sub_xf.yy_q14 = rd_i16(face.data, p + 6)? as i32;
                p += 8;
            }

            let combined = xf.compose(sub_xf);
            let _ = emit_truetype_glyph(face, sub_gid, combined, depth + 1, sink);

            if (comp_flags & 0x0020) == 0 {
                break;
            }
        }
        Some(())
    }
}

// ============================================================================
// OpenType (`CFF ` / CID-keyed Type 2 CharStrings) 輪廓提取（支援思源黑體 .otf/.ttc）
// ============================================================================

struct CffHeaderParsed {
    charstrings_off: usize,
    gsubrs: CffSubrIndex,
    default_lsubrs: CffSubrIndex,
    fd_array_off: usize,
    fd_select_off: usize,
}

fn cff_index_count_and_next(cff: &[u8], idx_off: usize) -> Option<(usize, usize)> {
    let count = rd_u16(cff, idx_off)? as usize;
    if count == 0 {
        return Some((0, idx_off + 2));
    }
    let off_size = rd_u8(cff, idx_off + 2)?;
    if !(1..=4).contains(&off_size) {
        return None;
    }
    let last_off_pos = idx_off + 3 + count * (off_size as usize);
    let last_rel = rd_off(cff, last_off_pos, off_size)?;
    let data_base = last_off_pos + (off_size as usize) - 1;
    let next_pos = data_base.checked_add(last_rel)?;
    if next_pos > cff.len() {
        return None;
    }
    Some((count, next_pos))
}

fn cff_index_get<'a>(cff: &'a [u8], idx_off: usize, item: usize) -> Option<&'a [u8]> {
    if idx_off == 0 {
        return None;
    }
    let count = rd_u16(cff, idx_off)? as usize;
    if item >= count {
        return None;
    }
    let off_size = rd_u8(cff, idx_off + 2)?;
    if !(1..=4).contains(&off_size) {
        return None;
    }
    let offs_start = idx_off + 3;
    let o0 = rd_off(cff, offs_start + item * (off_size as usize), off_size)?;
    let o1 = rd_off(cff, offs_start + (item + 1) * (off_size as usize), off_size)?;
    if o0 > o1 || o0 == 0 {
        return None;
    }
    let data_base = offs_start + (count + 1) * (off_size as usize) - 1;
    let s = data_base.checked_add(o0)?;
    let e = data_base.checked_add(o1)?;
    cff.get(s..e)
}

fn cff_subr_bias(count: usize) -> i32 {
    if count < 1240 {
        107
    } else if count < 33900 {
        1131
    } else {
        32768
    }
}

fn make_subr_index(cff: &[u8], idx_off: usize) -> CffSubrIndex {
    if idx_off == 0 {
        return CffSubrIndex::EMPTY;
    }
    match cff_index_count_and_next(cff, idx_off) {
        Some((cnt, _)) => CffSubrIndex {
            index_off: idx_off,
            bias: cff_subr_bias(cnt),
        },
        None => CffSubrIndex::EMPTY,
    }
}

struct TopDictFields {
    charstrings_off: usize,
    private_size: usize,
    private_off: usize,
    fd_array_off: usize,
    fd_select_off: usize,
    subrs_rel_off: usize,
}

fn parse_cff_dict(dict: &[u8]) -> TopDictFields {
    let mut out = TopDictFields {
        charstrings_off: 0,
        private_size: 0,
        private_off: 0,
        fd_array_off: 0,
        fd_select_off: 0,
        subrs_rel_off: 0,
    };
    let mut args = [0i32; 16];
    let mut argc = 0usize;
    let mut p = 0usize;

    while p < dict.len() {
        let b0 = dict[p];
        p += 1;
        if b0 <= 21 {
            let op = if b0 == 12 {
                if p >= dict.len() {
                    break;
                }
                let b1 = dict[p];
                p += 1;
                0x0C00u16 | (b1 as u16)
            } else {
                b0 as u16
            };
            match op {
                17 if argc >= 1 => out.charstrings_off = args[argc - 1].max(0) as usize,
                18 if argc >= 2 => {
                    out.private_size = args[argc - 2].max(0) as usize;
                    out.private_off = args[argc - 1].max(0) as usize;
                }
                19 if argc >= 1 => out.subrs_rel_off = args[argc - 1].max(0) as usize,
                0x0C24 if argc >= 1 => out.fd_array_off = args[argc - 1].max(0) as usize,
                0x0C25 if argc >= 1 => out.fd_select_off = args[argc - 1].max(0) as usize,
                _ => {}
            }
            argc = 0;
        } else if b0 == 28 && p + 2 <= dict.len() {
            let v = i16::from_be_bytes([dict[p], dict[p + 1]]) as i32;
            p += 2;
            if argc < args.len() {
                args[argc] = v;
                argc += 1;
            }
        } else if b0 == 29 && p + 4 <= dict.len() {
            let v = i32::from_be_bytes([dict[p], dict[p + 1], dict[p + 2], dict[p + 3]]);
            p += 4;
            if argc < args.len() {
                args[argc] = v;
                argc += 1;
            }
        } else if b0 == 30 {
            // Skip BCD real operand
            while p < dict.len() {
                let nib = dict[p];
                p += 1;
                if (nib & 0xF0) == 0xF0 || (nib & 0x0F) == 0x0F {
                    break;
                }
            }
            if argc < args.len() {
                args[argc] = 0;
                argc += 1;
            }
        } else if (32..=246).contains(&b0) {
            if argc < args.len() {
                args[argc] = (b0 as i32) - 139;
                argc += 1;
            }
        } else if (247..=250).contains(&b0) && p < dict.len() {
            let b1 = dict[p] as i32;
            p += 1;
            if argc < args.len() {
                args[argc] = ((b0 as i32) - 247) * 256 + b1 + 108;
                argc += 1;
            }
        } else if (251..=254).contains(&b0) && p < dict.len() {
            let b1 = dict[p] as i32;
            p += 1;
            if argc < args.len() {
                args[argc] = -(((b0 as i32) - 251) * 256) - b1 - 108;
                argc += 1;
            }
        }
    }
    out
}

fn parse_local_subrs_from_private(cff: &[u8], priv_off: usize, priv_size: usize) -> CffSubrIndex {
    if priv_off == 0 || priv_size == 0 || priv_off.saturating_add(priv_size) > cff.len() {
        return CffSubrIndex::EMPTY;
    }
    let pf = parse_cff_dict(&cff[priv_off..priv_off + priv_size]);
    if pf.subrs_rel_off > 0 {
        make_subr_index(cff, priv_off.saturating_add(pf.subrs_rel_off))
    } else {
        CffSubrIndex::EMPTY
    }
}

fn parse_cff_header_and_top_dict(cff: &[u8]) -> Option<CffHeaderParsed> {
    if cff.len() < 16 || rd_u8(cff, 0)? != 1 {
        return None;
    }
    let hdr_size = rd_u8(cff, 2)? as usize;
    let (_, top_dict_idx) = cff_index_count_and_next(cff, hdr_size)?;
    let (_, str_idx) = cff_index_count_and_next(cff, top_dict_idx)?;
    let (_, gsubr_idx) = cff_index_count_and_next(cff, str_idx)?;

    let top_dict = cff_index_get(cff, top_dict_idx, 0)?;
    let tf = parse_cff_dict(top_dict);
    if tf.charstrings_off == 0 {
        return None;
    }

    let gsubrs = make_subr_index(cff, gsubr_idx);
    let default_lsubrs = parse_local_subrs_from_private(cff, tf.private_off, tf.private_size);

    Some(CffHeaderParsed {
        charstrings_off: tf.charstrings_off,
        gsubrs,
        default_lsubrs,
        fd_array_off: tf.fd_array_off,
        fd_select_off: tf.fd_select_off,
    })
}

fn resolve_cid_local_subrs(cff: &[u8], face: &OpenTypeFace<'_>, gid: u16) -> CffSubrIndex {
    if face.cff_fd_array_off == 0 || face.cff_fd_select_off == 0 {
        return face.cff_default_lsubrs;
    }
    let fds = face.cff_fd_select_off;
    let Some(fmt) = rd_u8(cff, fds) else {
        return face.cff_default_lsubrs;
    };
    let fd_idx: Option<usize> = if fmt == 0 {
        rd_u8(cff, fds + 1 + (gid as usize)).map(|v| v as usize)
    } else if fmt == 3 {
        let n_ranges = rd_u16(cff, fds + 1).unwrap_or(0) as usize;
        let mut lo = 0usize;
        let mut hi = n_ranges;
        let mut found = None;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let r_pos = fds + 3 + mid * 3;
            let first = rd_u16(cff, r_pos).unwrap_or(u16::MAX);
            let next_first = rd_u16(cff, r_pos + 3).unwrap_or(u16::MAX);
            if gid < first {
                hi = mid;
            } else if gid >= next_first {
                lo = mid + 1;
            } else {
                found = rd_u8(cff, r_pos + 2).map(|v| v as usize);
                break;
            }
        }
        found
    } else {
        None
    };

    let Some(fd_i) = fd_idx else {
        return face.cff_default_lsubrs;
    };
    let Some(fd_dict) = cff_index_get(cff, face.cff_fd_array_off, fd_i) else {
        return face.cff_default_lsubrs;
    };
    let fdf = parse_cff_dict(fd_dict);
    parse_local_subrs_from_private(cff, fdf.private_off, fdf.private_size)
}

struct Type2Vm<'a> {
    cff: &'a [u8],
    gsubrs: CffSubrIndex,
    lsubrs: CffSubrIndex,
    stack: [i32; 64],
    sp: usize,
    stem_hints: usize,
    cleared_width: bool,
    x_q4: i32,
    y_q4: i32,
    done: bool,
}

impl<'a> Type2Vm<'a> {
    fn push(&mut self, v_q4: i32) {
        if self.sp < self.stack.len() {
            self.stack[self.sp] = v_q4;
            self.sp += 1;
        }
    }

    fn pop(&mut self) -> i32 {
        if self.sp > 0 {
            self.sp -= 1;
            self.stack[self.sp]
        } else {
            0
        }
    }

    fn drop_leading_width(&mut self, odd_rem: usize) {
        if !self.cleared_width {
            if (self.sp % 2) == odd_rem && self.sp > 0 {
                let mut i = 0;
                while i + 1 < self.sp {
                    self.stack[i] = self.stack[i + 1];
                    i += 1;
                }
                self.sp -= 1;
            }
            self.cleared_width = true;
        }
    }

    fn exec(&mut self, code: &'a [u8], depth: u8, sink: &mut OutlineSink) {
        if depth > 12 || self.done {
            return;
        }
        let mut p = 0usize;
        while p < code.len() && !self.done {
            let b0 = code[p];
            p += 1;

            if (32..=246).contains(&b0) {
                self.push(((b0 as i32) - 139) * 16);
            } else if (247..=250).contains(&b0) {
                if p >= code.len() {
                    break;
                }
                let b1 = code[p] as i32;
                p += 1;
                self.push((((b0 as i32) - 247) * 256 + b1 + 108) * 16);
            } else if (251..=254).contains(&b0) {
                if p >= code.len() {
                    break;
                }
                let b1 = code[p] as i32;
                p += 1;
                self.push((-(((b0 as i32) - 251) * 256) - b1 - 108) * 16);
            } else if b0 == 28 {
                if p + 2 > code.len() {
                    break;
                }
                let v = i16::from_be_bytes([code[p], code[p + 1]]) as i32;
                p += 2;
                self.push(v * 16);
            } else if b0 == 255 {
                if p + 4 > code.len() {
                    break;
                }
                let raw_16_16 = i32::from_be_bytes([code[p], code[p + 1], code[p + 2], code[p + 3]]);
                p += 4;
                self.push(raw_16_16 >> 12);
            } else {
                match b0 {
                    // hstem / vstem / hstemhm / vstemhm
                    1 | 3 | 18 | 23 => {
                        self.drop_leading_width(1);
                        self.stem_hints += self.sp / 2;
                        self.sp = 0;
                    }
                    // hintmask / cntrmask
                    19 | 20 => {
                        self.drop_leading_width(1);
                        self.stem_hints += self.sp / 2;
                        self.sp = 0;
                        let mask_bytes = (self.stem_hints + 7) / 8;
                        p = (p + mask_bytes).min(code.len());
                    }
                    // vmoveto
                    4 => {
                        if !self.cleared_width {
                            if self.sp > 1 {
                                self.stack[0] = self.stack[1];
                                self.sp = 1;
                            }
                            self.cleared_width = true;
                        }
                        if self.sp >= 1 {
                            self.y_q4 += self.stack[0];
                            sink.move_to_f(self.x_q4, self.y_q4);
                        }
                        self.sp = 0;
                    }
                    // rmoveto
                    21 => {
                        if !self.cleared_width {
                            if self.sp > 2 {
                                self.stack[0] = self.stack[1];
                                self.stack[1] = self.stack[2];
                                self.sp = 2;
                            }
                            self.cleared_width = true;
                        }
                        if self.sp >= 2 {
                            self.x_q4 += self.stack[0];
                            self.y_q4 += self.stack[1];
                            sink.move_to_f(self.x_q4, self.y_q4);
                        }
                        self.sp = 0;
                    }
                    // hmoveto
                    22 => {
                        if !self.cleared_width {
                            if self.sp > 1 {
                                self.stack[0] = self.stack[1];
                                self.sp = 1;
                            }
                            self.cleared_width = true;
                        }
                        if self.sp >= 1 {
                            self.x_q4 += self.stack[0];
                            sink.move_to_f(self.x_q4, self.y_q4);
                        }
                        self.sp = 0;
                    }
                    // rlineto
                    5 => {
                        let mut i = 0;
                        while i + 1 < self.sp {
                            self.x_q4 += self.stack[i];
                            self.y_q4 += self.stack[i + 1];
                            sink.line_to_f(self.x_q4, self.y_q4);
                            i += 2;
                        }
                        self.sp = 0;
                    }
                    // hlineto / vlineto
                    6 | 7 => {
                        let mut horiz = b0 == 6;
                        let mut i = 0;
                        while i < self.sp {
                            if horiz {
                                self.x_q4 += self.stack[i];
                            } else {
                                self.y_q4 += self.stack[i];
                            }
                            sink.line_to_f(self.x_q4, self.y_q4);
                            horiz = !horiz;
                            i += 1;
                        }
                        self.sp = 0;
                    }
                    // rrcurveto
                    8 => {
                        let mut i = 0;
                        while i + 5 < self.sp {
                            let c1x = self.x_q4 + self.stack[i];
                            let c1y = self.y_q4 + self.stack[i + 1];
                            let c2x = c1x + self.stack[i + 2];
                            let c2y = c1y + self.stack[i + 3];
                            self.x_q4 = c2x + self.stack[i + 4];
                            self.y_q4 = c2y + self.stack[i + 5];
                            sink.cubic_to_f(c1x, c1y, c2x, c2y, self.x_q4, self.y_q4);
                            i += 6;
                        }
                        self.sp = 0;
                    }
                    // rcurveline
                    24 => {
                        let mut i = 0;
                        while i + 7 < self.sp {
                            let c1x = self.x_q4 + self.stack[i];
                            let c1y = self.y_q4 + self.stack[i + 1];
                            let c2x = c1x + self.stack[i + 2];
                            let c2y = c1y + self.stack[i + 3];
                            self.x_q4 = c2x + self.stack[i + 4];
                            self.y_q4 = c2y + self.stack[i + 5];
                            sink.cubic_to_f(c1x, c1y, c2x, c2y, self.x_q4, self.y_q4);
                            i += 6;
                        }
                        if i + 1 < self.sp {
                            self.x_q4 += self.stack[i];
                            self.y_q4 += self.stack[i + 1];
                            sink.line_to_f(self.x_q4, self.y_q4);
                        }
                        self.sp = 0;
                    }
                    // rlinecurve
                    25 => {
                        let mut i = 0;
                        while i + 7 < self.sp {
                            self.x_q4 += self.stack[i];
                            self.y_q4 += self.stack[i + 1];
                            sink.line_to_f(self.x_q4, self.y_q4);
                            i += 2;
                        }
                        if i + 5 < self.sp {
                            let c1x = self.x_q4 + self.stack[i];
                            let c1y = self.y_q4 + self.stack[i + 1];
                            let c2x = c1x + self.stack[i + 2];
                            let c2y = c1y + self.stack[i + 3];
                            self.x_q4 = c2x + self.stack[i + 4];
                            self.y_q4 = c2y + self.stack[i + 5];
                            sink.cubic_to_f(c1x, c1y, c2x, c2y, self.x_q4, self.y_q4);
                        }
                        self.sp = 0;
                    }
                    // vvcurveto
                    26 => {
                        let mut i = 0;
                        let mut dx1 = 0i32;
                        if (self.sp % 4) != 0 {
                            dx1 = self.stack[0];
                            i = 1;
                        }
                        while i + 3 < self.sp {
                            let c1x = self.x_q4 + dx1;
                            let c1y = self.y_q4 + self.stack[i];
                            let c2x = c1x + self.stack[i + 1];
                            let c2y = c1y + self.stack[i + 2];
                            self.x_q4 = c2x;
                            self.y_q4 = c2y + self.stack[i + 3];
                            sink.cubic_to_f(c1x, c1y, c2x, c2y, self.x_q4, self.y_q4);
                            dx1 = 0;
                            i += 4;
                        }
                        self.sp = 0;
                    }
                    // hhcurveto
                    27 => {
                        let mut i = 0;
                        let mut dy1 = 0i32;
                        if (self.sp % 4) != 0 {
                            dy1 = self.stack[0];
                            i = 1;
                        }
                        while i + 3 < self.sp {
                            let c1x = self.x_q4 + self.stack[i];
                            let c1y = self.y_q4 + dy1;
                            let c2x = c1x + self.stack[i + 1];
                            let c2y = c1y + self.stack[i + 2];
                            self.x_q4 = c2x + self.stack[i + 3];
                            self.y_q4 = c2y;
                            sink.cubic_to_f(c1x, c1y, c2x, c2y, self.x_q4, self.y_q4);
                            dy1 = 0;
                            i += 4;
                        }
                        self.sp = 0;
                    }
                    // vhcurveto / hvcurveto
                    30 | 31 => {
                        let mut vert_first = b0 == 30;
                        let mut i = 0;
                        while i + 3 < self.sp {
                            let last_extra = if i + 5 == self.sp { self.stack[i + 4] } else { 0 };
                            if vert_first {
                                let c1x = self.x_q4;
                                let c1y = self.y_q4 + self.stack[i];
                                let c2x = c1x + self.stack[i + 1];
                                let c2y = c1y + self.stack[i + 2];
                                self.x_q4 = c2x + self.stack[i + 3];
                                self.y_q4 = c2y + last_extra;
                                sink.cubic_to_f(c1x, c1y, c2x, c2y, self.x_q4, self.y_q4);
                            } else {
                                let c1x = self.x_q4 + self.stack[i];
                                let c1y = self.y_q4;
                                let c2x = c1x + self.stack[i + 1];
                                let c2y = c1y + self.stack[i + 2];
                                self.x_q4 = c2x + last_extra;
                                self.y_q4 = c2y + self.stack[i + 3];
                                sink.cubic_to_f(c1x, c1y, c2x, c2y, self.x_q4, self.y_q4);
                            }
                            vert_first = !vert_first;
                            i += if i + 5 == self.sp { 5 } else { 4 };
                        }
                        self.sp = 0;
                    }
                    // callsubr
                    10 => {
                        let raw_idx = self.pop() / 16;
                        let idx = raw_idx + self.lsubrs.bias;
                        if idx >= 0 {
                            if let Some(sub) =
                                cff_index_get(self.cff, self.lsubrs.index_off, idx as usize)
                            {
                                self.exec(sub, depth + 1, sink);
                            }
                        }
                    }
                    // callgsubr
                    29 => {
                        let raw_idx = self.pop() / 16;
                        let idx = raw_idx + self.gsubrs.bias;
                        if idx >= 0 {
                            if let Some(sub) =
                                cff_index_get(self.cff, self.gsubrs.index_off, idx as usize)
                            {
                                self.exec(sub, depth + 1, sink);
                            }
                        }
                    }
                    // return
                    11 => break,
                    // endchar
                    14 => {
                        sink.close_contour();
                        self.done = true;
                        break;
                    }
                    // flex / hflex / hflex1 / flex1
                    12 => {
                        if p >= code.len() {
                            break;
                        }
                        let op2 = code[p];
                        p += 1;
                        match op2 {
                            35 if self.sp >= 12 => {
                                let c1x = self.x_q4 + self.stack[0];
                                let c1y = self.y_q4 + self.stack[1];
                                let c2x = c1x + self.stack[2];
                                let c2y = c1y + self.stack[3];
                                let mx = c2x + self.stack[4];
                                let my = c2y + self.stack[5];
                                sink.cubic_to_f(c1x, c1y, c2x, c2y, mx, my);
                                let d1x = mx + self.stack[6];
                                let d1y = my + self.stack[7];
                                let d2x = d1x + self.stack[8];
                                let d2y = d1y + self.stack[9];
                                self.x_q4 = d2x + self.stack[10];
                                self.y_q4 = d2y + self.stack[11];
                                sink.cubic_to_f(d1x, d1y, d2x, d2y, self.x_q4, self.y_q4);
                            }
                            34 if self.sp >= 7 => {
                                let start_y = self.y_q4;
                                let c1x = self.x_q4 + self.stack[0];
                                let c1y = start_y;
                                let c2x = c1x + self.stack[1];
                                let c2y = c1y + self.stack[2];
                                let mx = c2x + self.stack[3];
                                let my = c2y;
                                sink.cubic_to_f(c1x, c1y, c2x, c2y, mx, my);
                                let d1x = mx + self.stack[4];
                                let d1y = my;
                                let d2x = d1x + self.stack[5];
                                let d2y = start_y;
                                self.x_q4 = d2x + self.stack[6];
                                self.y_q4 = start_y;
                                sink.cubic_to_f(d1x, d1y, d2x, d2y, self.x_q4, self.y_q4);
                            }
                            36 if self.sp >= 9 => {
                                let start_y = self.y_q4;
                                let c1x = self.x_q4 + self.stack[0];
                                let c1y = self.y_q4 + self.stack[1];
                                let c2x = c1x + self.stack[2];
                                let c2y = c1y + self.stack[3];
                                let mx = c2x + self.stack[4];
                                let my = c2y;
                                sink.cubic_to_f(c1x, c1y, c2x, c2y, mx, my);
                                let d1x = mx + self.stack[5];
                                let d1y = my;
                                let d2x = d1x + self.stack[6];
                                let d2y = d1y + self.stack[7];
                                self.x_q4 = d2x + self.stack[8];
                                self.y_q4 = start_y;
                                sink.cubic_to_f(d1x, d1y, d2x, d2y, self.x_q4, self.y_q4);
                            }
                            37 if self.sp >= 11 => {
                                let sx = self.x_q4;
                                let sy = self.y_q4;
                                let c1x = sx + self.stack[0];
                                let c1y = sy + self.stack[1];
                                let c2x = c1x + self.stack[2];
                                let c2y = c1y + self.stack[3];
                                let mx = c2x + self.stack[4];
                                let my = c2y + self.stack[5];
                                sink.cubic_to_f(c1x, c1y, c2x, c2y, mx, my);
                                let d1x = mx + self.stack[6];
                                let d1y = my + self.stack[7];
                                let d2x = d1x + self.stack[8];
                                let d2y = d1y + self.stack[9];
                                if (d2x - sx).abs() > (d2y - sy).abs() {
                                    self.x_q4 = d2x + self.stack[10];
                                    self.y_q4 = sy;
                                } else {
                                    self.x_q4 = sx;
                                    self.y_q4 = d2y + self.stack[10];
                                }
                                sink.cubic_to_f(d1x, d1y, d2x, d2y, self.x_q4, self.y_q4);
                            }
                            _ => {}
                        }
                        self.sp = 0;
                    }
                    _ => {
                        self.sp = 0;
                    }
                }
            }
        }
    }
}

fn emit_cff_glyph(face: &OpenTypeFace<'_>, gid: u16, sink: &mut OutlineSink) -> Option<()> {
    let OutlineFormat::Cff { cff_off, cff_len } = face.outline else {
        return None;
    };
    let cff = &face.data[cff_off..cff_off + cff_len];
    let cs = cff_index_get(cff, face.cff_charstrings_off, gid as usize)?;
    let lsubrs = resolve_cid_local_subrs(cff, face, gid);

    let mut vm = Type2Vm {
        cff,
        gsubrs: face.cff_gsubrs,
        lsubrs,
        stack: [0; 64],
        sp: 0,
        stem_hints: 0,
        cleared_width: false,
        x_q4: 0,
        y_q4: 0,
        done: false,
    };
    vm.exec(cs, 0, sink);
    sink.close_contour();
    Some(())
}

// ============================================================================
// 4x4 超取樣非零環繞 (Non-Zero Winding) 8-bit 抗鋸齒掃描線光柵器
// ============================================================================

const MAX_GLYPH_W: usize = 96;
const MAX_GLYPH_H: usize = 112;

fn rasterize_glyph_into(
    face: &OpenTypeFace<'_>,
    gid: u16,
    codepoint: u32,
    size_px: u8,
    line_height: u8,
    out_pixels: &mut [u8],
) -> RasterizedGlyph {
    let upem = face.units_per_em as i64;
    let px = (size_px.max(8) as i64) * 65_536;
    let scale_q16 = px / upem;

    let total_em_h = (face.ascender as i32 - face.descender as i32).max(face.units_per_em as i32);
    let asc_ratio_q8 = (((face.ascender as i64) * 256) / (total_em_h as i64)).clamp(150, 230);
    let baseline_y_q8 = (((line_height as i64) * asc_ratio_q8 * 256) / 256) as i32;

    let adv_u = face.advance_units(gid) as i64;
    let adv_px = (((adv_u * (size_px as i64)) + (upem / 2)) / upem).clamp(1, MAX_GLYPH_H as i64) as u8;

    let mut sink = OutlineSink::new(scale_q16, baseline_y_q8);
    match face.outline {
        OutlineFormat::TrueType { .. } => {
            let _ = emit_truetype_glyph(face, gid, Affine2D::IDENTITY, 0, &mut sink);
        }
        OutlineFormat::Cff { .. } => {
            let _ = emit_cff_glyph(face, gid, &mut sink);
        }
    }
    sink.close_contour();

    if sink.len == 0 || sink.min_x > sink.max_x {
        return RasterizedGlyph {
            codepoint,
            offset: 0,
            width: 0,
            height: 0,
            advance: adv_px,
            x_offset: 0,
        };
    }

    let x0_px = (sink.min_x >> 8) - 1;
    let x1_px = ((sink.max_x + 255) >> 8) + 1;
    let w = (x1_px - x0_px).clamp(1, MAX_GLYPH_W as i32) as usize;
    let h = (line_height as usize).clamp(1, MAX_GLYPH_H);
    let x_shift_q8 = x0_px * 256;

    let total_bytes = w * h;
    out_pixels[..total_bytes].fill(0);

    // 4x4 次像素超取樣（每列 4 條垂直取樣線、每像素 4 個水平取樣點 => 0..16 映射至 0..255）
    const SUB_Y: [i32; 4] = [32, 96, 160, 224];
    const SUB_X: [i32; 4] = [32, 96, 160, 224];

    let mut counts = [0u8; MAX_GLYPH_W];
    let mut xs_hit = [(0i32, 0i8); 96];

    let mut py = 0usize;
    while py < h {
        counts[..w].fill(0);
        let mut sy_i = 0usize;
        while sy_i < 4 {
            let scan_y = (py as i32) * 256 + SUB_Y[sy_i];
            let mut n_hits = 0usize;

            let mut si = 0usize;
            while si < sink.len {
                let seg = sink.segs[si];
                let (ay, by, ax, bx, dir) = if seg.y0 < seg.y1 {
                    (seg.y0, seg.y1, seg.x0, seg.x1, 1i8)
                } else {
                    (seg.y1, seg.y0, seg.x1, seg.x0, -1i8)
                };
                if scan_y >= ay && scan_y < by && n_hits < xs_hit.len() {
                    let dy = (by - ay) as i64;
                    let ix = ax as i64 + (((bx - ax) as i64) * ((scan_y - ay) as i64)) / dy;
                    xs_hit[n_hits] = ((ix as i32) - x_shift_q8, dir);
                    n_hits += 1;
                }
                si += 1;
            }

            if n_hits >= 2 {
                // Insertion sort intersections by x
                let mut a = 1usize;
                while a < n_hits {
                    let key = xs_hit[a];
                    let mut b = a;
                    while b > 0 && xs_hit[b - 1].0 > key.0 {
                        xs_hit[b] = xs_hit[b - 1];
                        b -= 1;
                    }
                    xs_hit[b] = key;
                    a += 1;
                }

                let mut winding = 0i32;
                let mut hi = 0usize;
                while hi + 1 < n_hits {
                    winding += xs_hit[hi].1 as i32;
                    if winding != 0 {
                        let span_l = xs_hit[hi].0;
                        let span_r = xs_hit[hi + 1].0;
                        if span_r > span_l {
                            let px_start = (span_l >> 8).max(0) as usize;
                            let px_end = (((span_r + 255) >> 8) as usize).min(w);
                            let mut px_i = px_start;
                            while px_i < px_end {
                                let base_x = (px_i as i32) * 256;
                                let mut sub_hit = 0u8;
                                let mut sx_i = 0usize;
                                while sx_i < 4 {
                                    let sample_x = base_x + SUB_X[sx_i];
                                    if sample_x >= span_l && sample_x < span_r {
                                        sub_hit += 1;
                                    }
                                    sx_i += 1;
                                }
                                counts[px_i] = counts[px_i].saturating_add(sub_hit);
                                px_i += 1;
                            }
                        }
                    }
                    hi += 1;
                }
            }
            sy_i += 1;
        }

        let row_off = py * w;
        let mut px_i = 0usize;
        while px_i < w {
            let c = counts[px_i].min(16) as u16;
            out_pixels[row_off + px_i] = ((c * 255 + 8) / 16) as u8;
            px_i += 1;
        }
        py += 1;
    }

    RasterizedGlyph {
        codepoint,
        offset: 0,
        width: w as u8,
        height: h as u8,
        advance: adv_px,
        x_offset: x0_px.clamp(-32, 32) as i8,
    }
}

// ============================================================================
// 系統級多字型註冊與固定容量字形圖集快取 (`FontSystem`)
// ============================================================================

#[derive(Copy, Clone)]
struct CacheSlot {
    valid: bool,
    key_hash: u64,
    glyph: RasterizedGlyph,
}

impl CacheSlot {
    const EMPTY: Self = Self {
        valid: false,
        key_hash: 0,
        glyph: RasterizedGlyph {
            codepoint: 0,
            offset: 0,
            width: 0,
            height: 0,
            advance: 0,
            x_offset: 0,
        },
    };
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CjkRegion {
    Hk = 0,
    Tc = 1,
    Sc = 2,
    Jp = 3,
    Kr = 4,
}

pub struct FontSystem<'a> {
    faces: [Option<OpenTypeFace<'a>>; MAX_REGISTERED_FACES],
    face_count: usize,
    active_cjk_region: u8,
    // 儲存 face_idx + 1（0 代表未註冊），確保整個結構體 100% 全零初始化並落入 .bss
    cjk_sans_by_region: [u8; 5],
    cjk_mono_by_region: [u8; 5],
    slots: [CacheSlot; GLYPH_CACHE_SLOTS],
    pixels: [u8; GLYPH_PIXEL_POOL_SIZE],
    pixel_cursor: usize,
}

impl<'a> FontSystem<'a> {
    pub const fn new() -> Self {
        Self {
            faces: [None; MAX_REGISTERED_FACES],
            face_count: 0,
            active_cjk_region: 0,
            cjk_sans_by_region: [0; 5],
            cjk_mono_by_region: [0; 5],
            slots: [CacheSlot::EMPTY; GLYPH_CACHE_SLOTS],
            pixels: [0u8; GLYPH_PIXEL_POOL_SIZE],
            pixel_cursor: 0,
        }
    }

    pub const fn registered_face_count(&self) -> usize {
        self.face_count
    }

    pub fn clear_cache(&mut self) {
        self.slots = [CacheSlot::EMPTY; GLYPH_CACHE_SLOTS];
        self.pixel_cursor = 0;
    }

    /// 動態註冊 `.ttf` / `.otf` 或 `.ttc` 指定 `collection_index` 字型面（供核心與 `.lba` 應用程式呼叫）
    pub fn register_font_bytes(
        &mut self,
        bytes: &'a [u8],
        collection_index: u32,
        family: FontFamily,
        weight: FontWeight,
        is_cjk_fallback: bool,
    ) -> Option<usize> {
        if self.face_count >= MAX_REGISTERED_FACES {
            return None;
        }
        let face = OpenTypeFace::parse(bytes, collection_index, family, weight, is_cjk_fallback)?;
        let idx = self.face_count;
        self.faces[idx] = Some(face);
        self.face_count += 1;
        if is_cjk_fallback {
            let slot_val = (idx + 1) as u8;
            let table = match family {
                FontFamily::UiSans => &mut self.cjk_sans_by_region,
                FontFamily::Mono => &mut self.cjk_mono_by_region,
            };
            let mut r = 0usize;
            while r < 5 {
                if table[r] == 0 {
                    table[r] = slot_val;
                }
                r += 1;
            }
        }
        self.clear_cache();
        Some(idx)
    }

    /// 一次過載入官方 `NotoSansCJK-Regular.ttc` SuperOTC 之 HK/SC/JP/KR 比例與等寬字面
    pub fn register_noto_cjk_super_otc(&mut self, ttc_bytes: &'a [u8]) -> usize {
        // NotoSansCJK-Regular.ttc 標準索引：
        // Sans: 0=JP, 1=KR, 2=SC, 3=TC, 4=HK
        // Mono: 5=JP, 6=KR, 7=SC, 8=TC, 9=HK
        let specs: [(u32, FontFamily, CjkRegion); 8] = [
            (4, FontFamily::UiSans, CjkRegion::Hk),
            (2, FontFamily::UiSans, CjkRegion::Sc),
            (0, FontFamily::UiSans, CjkRegion::Jp),
            (1, FontFamily::UiSans, CjkRegion::Kr),
            (9, FontFamily::Mono, CjkRegion::Hk),
            (7, FontFamily::Mono, CjkRegion::Sc),
            (5, FontFamily::Mono, CjkRegion::Jp),
            (6, FontFamily::Mono, CjkRegion::Kr),
        ];
        let mut loaded = 0usize;
        let mut si = 0usize;
        while si < specs.len() {
            let (cidx, fam, reg) = specs[si];
            if let Some(fidx) =
                self.register_font_bytes(ttc_bytes, cidx, fam, FontWeight::Regular, true)
            {
                let v = (fidx + 1) as u8;
                match fam {
                    FontFamily::UiSans => {
                        self.cjk_sans_by_region[reg as usize] = v;
                        if matches!(reg, CjkRegion::Hk) {
                            self.cjk_sans_by_region[CjkRegion::Tc as usize] = v;
                        }
                    }
                    FontFamily::Mono => {
                        self.cjk_mono_by_region[reg as usize] = v;
                        if matches!(reg, CjkRegion::Hk) {
                            self.cjk_mono_by_region[CjkRegion::Tc as usize] = v;
                        }
                    }
                }
                loaded += 1;
            }
            si += 1;
        }
        loaded
    }

    /// 切換當前系統語系對應之思源黑體地區標準字形（HK / TC / SC / JP / KR）
    pub fn set_cjk_region(&mut self, region: CjkRegion) {
        let r = region as u8;
        if self.active_cjk_region != r {
            self.active_cjk_region = r;
            self.clear_cache();
        }
    }

    fn select_face_and_gid(&self, style: TextStyle, ch: char) -> Option<(usize, u16)> {
        // 1. 精準匹配 family + weight（非 CJK 主字型優先，例如 Inter / JetBrains Mono）
        let mut i = 0usize;
        while i < self.face_count {
            if let Some(f) = &self.faces[i] {
                if !f.is_cjk_fallback && f.family == style.family && f.weight == style.weight {
                    if let Some(gid) = f.glyph_index(ch) {
                        return Some((i, gid));
                    }
                }
            }
            i += 1;
        }

        // 2. 同字族不同字重 Fallback（例如 Mono Bold 回退 Mono Regular）
        i = 0;
        while i < self.face_count {
            if let Some(f) = &self.faces[i] {
                if !f.is_cjk_fallback && f.family == style.family {
                    if let Some(gid) = f.glyph_index(ch) {
                        return Some((i, gid));
                    }
                }
            }
            i += 1;
        }

        // 3. 偏好地區與字族（UiSans vs Mono）之思源黑體 CJK Fallback
        let reg = (self.active_cjk_region as usize).min(4);
        let pref_plus1 = match style.family {
            FontFamily::Mono => {
                let m = self.cjk_mono_by_region[reg];
                if m != 0 { m } else { self.cjk_sans_by_region[reg] }
            }
            FontFamily::UiSans => self.cjk_sans_by_region[reg],
        };
        if pref_plus1 > 0 {
            let cjk_i = (pref_plus1 - 1) as usize;
            if let Some(Some(f)) = self.faces.get(cjk_i) {
                if let Some(gid) = f.glyph_index(ch) {
                    return Some((cjk_i, gid));
                }
            }
        }

        // 4. 任何已載入字型兜底
        i = 0;
        while i < self.face_count {
            if let Some(f) = &self.faces[i] {
                if let Some(gid) = f.glyph_index(ch) {
                    return Some((i, gid));
                }
            }
            i += 1;
        }
        None
    }

    #[inline]
    fn make_key(face_idx: usize, gid: u16, size_px: u8, line_h: u8) -> u64 {
        ((face_idx as u64) << 40)
            | ((size_px as u64) << 32)
            | ((line_h as u64) << 24)
            | (gid as u64)
    }

    #[inline]
    fn slot_index(key: u64) -> usize {
        let h = key.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        ((h >> 32) as usize ^ (h as usize)) & (GLYPH_CACHE_SLOTS - 1)
    }

    /// 查詢或即時光柵化指定字元，返回 `(RasterizedGlyph, 8-bit_alpha_slice)`
    pub fn resolve_or_rasterize(
        &mut self,
        style: TextStyle,
        ch: char,
    ) -> Option<(RasterizedGlyph, &[u8])> {
        if ch == ' ' {
            let sp_adv = ((style.size_px as u16 * 32) / 100).max(4) as u8;
            return Some((
                RasterizedGlyph {
                    codepoint: 32,
                    offset: 0,
                    width: 0,
                    height: 0,
                    advance: sp_adv,
                    x_offset: 0,
                },
                &[],
            ));
        }

        let (face_idx, gid) = self.select_face_and_gid(style, ch)?;
        let key = Self::make_key(face_idx, gid, style.size_px, style.line_height);
        let base_slot = Self::slot_index(key);

        // 4-way associative probe
        let mut probe = 0usize;
        while probe < 4 {
            let si = (base_slot + probe) & (GLYPH_CACHE_SLOTS - 1);
            let sc = self.slots[si];
            if sc.valid && sc.key_hash == key {
                let len = (sc.glyph.width as usize) * (sc.glyph.height as usize);
                let start = sc.glyph.offset as usize;
                return Some((sc.glyph, &self.pixels[start..start + len]));
            }
            probe += 1;
        }

        // 零堆疊緩衝直接光柵化至靜態字形池，安全支援 88px 巨型鎖屏時鐘而不佔用核心 stack
        let max_scratch = MAX_GLYPH_W * MAX_GLYPH_H;
        if self.pixel_cursor + max_scratch > GLYPH_PIXEL_POOL_SIZE {
            self.clear_cache();
        }
        let alloc_off = self.pixel_cursor;
        let mut g = {
            let face = self.faces[face_idx].as_ref()?;
            let dst = &mut self.pixels[alloc_off..alloc_off + max_scratch];
            rasterize_glyph_into(
                face,
                gid,
                ch as u32,
                style.size_px,
                style.line_height,
                dst,
            )
        };

        let need = (g.width as usize) * (g.height as usize);
        self.pixel_cursor += need;
        g.offset = alloc_off as u32;

        // 找空位或覆寫第 0 路
        let mut target_si = base_slot;
        probe = 0;
        while probe < 4 {
            let si = (base_slot + probe) & (GLYPH_CACHE_SLOTS - 1);
            if !self.slots[si].valid {
                target_si = si;
                break;
            }
            probe += 1;
        }

        self.slots[target_si] = CacheSlot {
            valid: true,
            key_hash: key,
            glyph: g,
        };
        Some((g, &self.pixels[alloc_off..alloc_off + need]))
    }

    pub fn measure_text(&mut self, style: TextStyle, text: &str) -> u32 {
        let fallback_adv = (style.size_px / 2).max(6) as u32;
        let mut total = 0u32;
        for ch in text.chars() {
            if let Some((g, _)) = self.resolve_or_rasterize(style, ch) {
                total = total.saturating_add(g.advance as u32);
            } else {
                total = total.saturating_add(fallback_adv);
            }
        }
        total
    }
}


// ============================================================================
// 全域 .bss 零堆積動態字型伺服器（供 services-compositor 與未來 .lba 服務安全呼叫）
// ============================================================================

mod global_srv {
    use super::*;
    use core::cell::UnsafeCell;
    use core::sync::atomic::{AtomicBool, Ordering};

    struct GlobalFontServer {
        lock: AtomicBool,
        system: UnsafeCell<FontSystem<'static>>,
    }

    // SAFETY: 透過 AtomicBool Acquire/Release 自旋鎖序列化存取
    unsafe impl Sync for GlobalFontServer {}

    static SERVER: GlobalFontServer = GlobalFontServer {
        lock: AtomicBool::new(false),
        system: UnsafeCell::new(FontSystem::new()),
    };

    pub fn with_font_system<R, F: FnOnce(&mut FontSystem<'static>) -> R>(f: F) -> R {
        while SERVER
            .lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        // SAFETY: 已取得自旋鎖獨佔權限，閉包結束後即釋放
        let res = unsafe { f(&mut *SERVER.system.get()) };
        SERVER.lock.store(false, Ordering::Release);
        res
    }
}

#[inline]
fn fallback_advance_for(style: TextStyle, ch: char) -> u8 {
    let base = style.size_px.max(10);
    if style.family == FontFamily::Mono {
        if ch as u32 > 0x02FF {
            base
        } else {
            ((base as u16 * 60) / 100).max(7) as u8
        }
    } else if ch == ' ' {
        ((base as u16 * 30) / 100).max(4) as u8
    } else if matches!(ch, 'i' | 'l' | 'I' | '1' | '.' | ',' | ':' | ';' | '\'' | '!' | '|') {
        ((base as u16 * 30) / 100).max(4) as u8
    } else if matches!(ch, 'M' | 'W' | 'm' | 'w' | '@' | '%') {
        ((base as u16 * 82) / 100).max(10) as u8
    } else if ch as u32 > 0x02FF {
        base
    } else {
        ((base as u16 * 56) / 100).max(7) as u8
    }
}

pub fn register_global_font_bytes(
    bytes: &'static [u8],
    collection_index: u32,
    family: FontFamily,
    weight: FontWeight,
    is_cjk_fallback: bool,
) -> Option<usize> {
    global_srv::with_font_system(|fs| {
        fs.register_font_bytes(bytes, collection_index, family, weight, is_cjk_fallback)
    })
}

pub fn register_global_noto_cjk_ttc(ttc_bytes: &'static [u8]) -> usize {
    global_srv::with_font_system(|fs| fs.register_noto_cjk_super_otc(ttc_bytes))
}

pub fn set_global_cjk_region(region: CjkRegion) {
    global_srv::with_font_system(|fs| fs.set_cjk_region(region));
}

pub fn global_registered_face_count() -> usize {
    global_srv::with_font_system(|fs| fs.registered_face_count())
}

pub fn measure_global_text(style: TextStyle, text: &str) -> u32 {
    global_srv::with_font_system(|fs| {
        if fs.registered_face_count() == 0 {
            let mut w = 0u32;
            for ch in text.chars() {
                w = w.saturating_add(fallback_advance_for(style, ch) as u32);
            }
            return w;
        }
        fs.measure_text(style, text)
    })
}

/// 單次取鎖完成整段文字於指定掃描線 `rel_y` 之 8-bit 覆蓋率混色輸出
#[allow(clippy::too_many_arguments)]
pub fn rasterize_global_text_scanline<F: FnMut(u32, u8)>(
    style: TextStyle,
    text: &str,
    tx: u32,
    rel_y: u32,
    sx: u32,
    sx_end: u32,
    mut plot_alpha: F,
) {
    if tx >= sx_end || rel_y >= (style.line_height as u32) {
        return;
    }
    global_srv::with_font_system(|fs| {
        let mut pen_x = tx as i32;
        if fs.registered_face_count() == 0 {
            // 無動態字型掛載時（如純邏輯單元測試），提供清晰幾何骨架像素以便離線渲染驗證
            let top = 3u32;
            let bot = (style.line_height as u32).saturating_sub(3);
            for ch in text.chars() {
                if pen_x >= sx_end as i32 {
                    break;
                }
                let adv = fallback_advance_for(style, ch);
                if ch != ' ' && rel_y >= top && rel_y < bot {
                    let gw = adv.saturating_sub(2).max(2) as u32;
                    let gx0 = (pen_x + 1).max(0) as u32;
                    let gx1 = gx0 + gw;
                    let ox0 = gx0.max(sx);
                    let ox1 = gx1.min(sx_end);
                    let mut px = ox0;
                    while px < ox1 {
                        let rel_x = px - gx0;
                        let border = rel_y == top
                            || rel_y + 1 == bot
                            || rel_x == 0
                            || rel_x + 1 == gw
                            || ((rel_x + rel_y + (ch as u32)) % 3 == 0);
                        if border {
                            plot_alpha(px, 220);
                        }
                        px += 1;
                    }
                }
                pen_x += adv as i32;
            }
            return;
        }

        for ch in text.chars() {
            if pen_x >= sx_end as i32 {
                break;
            }
            if let Some((g, pixels)) = fs.resolve_or_rasterize(style, ch) {
                if g.width > 0 && (rel_y as u8) < g.height {
                    let draw_x0 = (pen_x + (g.x_offset as i32)).max(0) as u32;
                    let draw_x1 = draw_x0 + (g.width as u32);
                    if draw_x1 > sx && draw_x0 < sx_end {
                        let ox0 = draw_x0.max(sx);
                        let ox1 = draw_x1.min(sx_end);
                        let row_base = (rel_y as usize) * (g.width as usize);
                        let mut px = ox0;
                        while px < ox1 {
                            let col = (px - draw_x0) as usize;
                            let cov = pixels[row_base + col];
                            if cov > 0 {
                                plot_alpha(px, cov);
                            }
                            px += 1;
                        }
                    }
                }
                pen_x += g.advance as i32;
            } else {
                pen_x += fallback_advance_for(style, ch) as i32;
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_real_inter_jetbrains_mono_and_noto_sans_cjk_rasterization() {
        let inter_reg = std::fs::read("../../build/fonts/Inter-Regular.ttf")
            .expect("Inter-Regular.ttf fetched");
        let inter_bold =
            std::fs::read("../../build/fonts/Inter-Bold.ttf").expect("Inter-Bold.ttf fetched");
        let jb_mono = std::fs::read("../../build/fonts/JetBrainsMono-Regular.ttf")
            .expect("JetBrainsMono-Regular.ttf fetched");
        let noto_cjk = std::fs::read("../../build/fonts/NotoSansCJK-Regular.ttc")
            .expect("NotoSansCJK-Regular.ttc fetched");

        // Box::new 避免在預設測試執行緒 Stack 上直接配置 768 KiB FontSystem
        let mut fs = Box::new(FontSystem::new());
        assert!(fs
            .register_font_bytes(&inter_reg, 0, FontFamily::UiSans, FontWeight::Regular, false)
            .is_some());
        assert!(fs
            .register_font_bytes(&inter_bold, 0, FontFamily::UiSans, FontWeight::Bold, false)
            .is_some());
        assert!(fs
            .register_font_bytes(&jb_mono, 0, FontFamily::Mono, FontWeight::Regular, false)
            .is_some());
        assert!(fs
            .register_font_bytes(&noto_cjk, 0, FontFamily::UiSans, FontWeight::Regular, true)
            .is_some());

        // 1. 驗證先前截圖中缺字的繁體漢字「主」、「暫」、「磁」、「碟」以及日文、韓文全部有非空抗鋸齒像素輸出！
        for ch in ['主', '目', '錄', '暫', '存', '磁', '碟', '檔', 'あ', 'ア', '한', '글', 'A', 'g'] {
            let (g, px) = fs
                .resolve_or_rasterize(TextStyle::UI_BODY, ch)
                .unwrap_or_else(|| panic!("Missing glyph for {ch}"));
            assert!(g.width > 0 && g.height > 0, "Empty bbox for {ch}");
            let ink_sum: u32 = px.iter().map(|&v| v as u32).sum();
            assert!(ink_sum > 200, "No rasterized ink for {ch} (sum={ink_sum})");
        }

        // 2. 驗證 JetBrains Mono 等寬特性：'i'、'M'、'W'、'0' advance 完全一致
        let adv_i = fs.resolve_or_rasterize(TextStyle::MONO_BODY, 'i').unwrap().0.advance;
        let adv_m = fs.resolve_or_rasterize(TextStyle::MONO_BODY, 'M').unwrap().0.advance;
        let adv_w = fs.resolve_or_rasterize(TextStyle::MONO_BODY, 'W').unwrap().0.advance;
        let adv_0 = fs.resolve_or_rasterize(TextStyle::MONO_BODY, '0').unwrap().0.advance;
        assert_eq!(adv_i, adv_m);
        assert_eq!(adv_m, adv_w);
        assert_eq!(adv_w, adv_0);

        // 3. 驗證 Inter 比例字特性：'M' 明顯寬於 'i'
        let ui_i = fs.resolve_or_rasterize(TextStyle::UI_BODY, 'i').unwrap().0.advance;
        let ui_m = fs.resolve_or_rasterize(TextStyle::UI_BODY, 'M').unwrap().0.advance;
        assert!(ui_m > ui_i);
    }
}
