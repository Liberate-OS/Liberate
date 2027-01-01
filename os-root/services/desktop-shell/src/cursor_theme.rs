// services/desktop-shell/src/cursor_theme.rs
// 開放第三方游標標準載入與實時動畫引擎（支援 .cur 靜態、.ani RIFF ACON 動態序列、PNG + 熱點描述檔）

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use abi::branding::{LiberatePalette, RgbaColor};

use crate::image_codec::{
    decode_cur_ico_dib, decode_png_with_limit, encode_png_rgba, pack_argb, DecodedImage,
};

pub const MAX_CURSOR_DIM: u16 = 128;
pub const MAX_CURSOR_PIXELS: usize = 128 * 128;
pub const MAX_VFS_CURSOR_ENTRIES: usize = 6;

/// 內建高精度 SDF 向量預設游標風格
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum VectorCursorStyle {
    /// 預設：深藍黑實心內核 + 純白抗鋸齒外框 + 柔和投影
    LiberateDark = 0,
    /// 純白高對比內核 + 深曜石外框 + 柔和投影
    PureLight = 1,
    /// 極光紫主題內核 + 亮白抗鋸齒外框 + 柔和投影
    AuroraViolet = 2,
}

impl VectorCursorStyle {
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::PureLight,
            2 => Self::AuroraViolet,
            _ => Self::LiberateDark,
        }
    }

    pub const fn icon_color_encoding(self) -> RgbaColor {
        match self {
            Self::LiberateDark => RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 255),
            Self::PureLight => RgbaColor::rgba(0xFE, 0xFE, 0xFE, 255),
            Self::AuroraViolet => RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, 255),
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CursorFormatKind {
    VectorSdf,
    CurStatic,
    AniAnimated,
    PngManifest,
}

impl CursorFormatKind {
    pub const fn badge(self) -> &'static str {
        match self {
            Self::VectorSdf => "SDF",
            Self::CurStatic => "CUR",
            Self::AniAnimated => "ANI",
            Self::PngManifest => "PNG+CFG",
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CursorLoadError {
    TooShort,
    InvalidHeader,
    NoValidFrames,
    ManifestMissingImage,
    ImageDecodeFailed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CursorFrame {
    pub width: u16,
    pub height: u16,
    pub hotspot_x: u16,
    pub hotspot_y: u16,
    pub pixels: Vec<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadedCursorPackage {
    pub name: String,
    pub source_path: String,
    pub format: CursorFormatKind,
    pub frames: Vec<CursorFrame>,
    /// `(frame_idx, duration_ms)` 播放序列
    pub sequence: Vec<(usize, u32)>,
}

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

impl LoadedCursorPackage {
    pub fn is_animated(&self) -> bool {
        self.sequence.len() > 1
    }

    pub fn frame_at_step(&self, step_idx: usize) -> Option<&CursorFrame> {
        if self.frames.is_empty() {
            return None;
        }
        if self.sequence.is_empty() {
            return self.frames.first();
        }
        let &(fidx, _) = self.sequence.get(step_idx % self.sequence.len())?;
        self.frames.get(fidx).or_else(|| self.frames.first())
    }

    /// 解析 `.cur`（或 `.ico`）二進位游標檔：自動挑選最佳解像度條目並解碼內嵌 PNG 或 DIB+AND 遮罩
    pub fn from_cur_bytes(
        name: &str,
        source_path: &str,
        data: &[u8],
    ) -> Result<Self, CursorLoadError> {
        if data.len() < 22 {
            return Err(CursorLoadError::TooShort);
        }
        let reserved = rd_u16_le(data, 0).ok_or(CursorLoadError::InvalidHeader)?;
        let ico_type = rd_u16_le(data, 2).ok_or(CursorLoadError::InvalidHeader)?;
        let count = rd_u16_le(data, 4).ok_or(CursorLoadError::InvalidHeader)? as usize;
        if reserved != 0 || (ico_type != 1 && ico_type != 2) || count == 0 || count > 64 {
            return Err(CursorLoadError::InvalidHeader);
        }

        let mut best_frame: Option<CursorFrame> = None;
        let mut best_score = 0u32;

        for i in 0..count {
            let eoff = 6 + i * 16;
            if eoff + 16 > data.len() {
                break;
            }
            let dir_w = if data[eoff] == 0 { 256u16 } else { data[eoff] as u16 };
            let dir_h = if data[eoff + 1] == 0 {
                256u16
            } else {
                data[eoff + 1] as u16
            };
            let raw_hx = rd_u16_le(data, eoff + 4).unwrap_or(0);
            let raw_hy = rd_u16_le(data, eoff + 6).unwrap_or(0);
            let bytes_in_res = rd_u32_le(data, eoff + 8).unwrap_or(0) as usize;
            let img_off = rd_u32_le(data, eoff + 12).unwrap_or(0) as usize;
            let Some(end_off) = img_off.checked_add(bytes_in_res) else {
                continue;
            };
            let Some(payload) = data.get(img_off..end_off) else {
                continue;
            };
            if payload.len() < 8 {
                continue;
            }

            let decoded: DecodedImage = if payload.starts_with(b"\x89PNG\r\n\x1a\n") {
                match decode_png_with_limit(payload, MAX_CURSOR_DIM, MAX_CURSOR_PIXELS) {
                    Ok(img) => img,
                    Err(_) => continue,
                }
            } else {
                match decode_cur_ico_dib(payload, MAX_CURSOR_DIM, MAX_CURSOR_PIXELS) {
                    Ok(img) => img,
                    Err(_) => continue,
                }
            };

            let (hx, hy) = if ico_type == 2 {
                let sx = if dir_w > 0 && dir_w != decoded.width {
                    ((raw_hx as u32 * decoded.width as u32) / dir_w as u32) as u16
                } else {
                    raw_hx
                };
                let sy = if dir_h > 0 && dir_h != decoded.height {
                    ((raw_hy as u32 * decoded.height as u32) / dir_h as u32) as u16
                } else {
                    raw_hy
                };
                (
                    sx.min(decoded.width.saturating_sub(1)),
                    sy.min(decoded.height.saturating_sub(1)),
                )
            } else {
                (0, 0)
            };

            let score = (decoded.width as u32) * (decoded.height as u32);
            if score >= best_score {
                best_score = score;
                best_frame = Some(CursorFrame {
                    width: decoded.width,
                    height: decoded.height,
                    hotspot_x: hx,
                    hotspot_y: hy,
                    pixels: decoded.pixels,
                });
            }
        }

        let frame = best_frame.ok_or(CursorLoadError::NoValidFrames)?;
        Ok(Self {
            name: String::from(name),
            source_path: String::from(source_path),
            format: CursorFormatKind::CurStatic,
            frames: vec![frame],
            sequence: vec![(0, 1000)],
        })
    }

    /// 解析 `.ani`（RIFF `ACON`）動態游標容器：支援 `anih`、`rate`、`seq `、`LIST INFO/INAM` 與 `LIST fram/icon`
    pub fn from_ani_bytes(
        fallback_name: &str,
        source_path: &str,
        data: &[u8],
    ) -> Result<Self, CursorLoadError> {
        if data.len() < 36 {
            return Err(CursorLoadError::TooShort);
        }
        if &data[0..4] != b"RIFF" || &data[8..12] != b"ACON" {
            return Err(CursorLoadError::InvalidHeader);
        }
        let riff_len = (rd_u32_le(data, 4).unwrap_or(0) as usize)
            .saturating_add(8)
            .min(data.len());

        let mut default_jiffies = 6u32; // 6/60s = 100ms
        let mut custom_title: Option<String> = None;
        let mut rates_jiffies: Vec<u32> = Vec::new();
        let mut seq_indices: Vec<usize> = Vec::new();
        let mut frames: Vec<CursorFrame> = Vec::new();

        let mut pos = 12usize;
        while pos + 8 <= riff_len {
            let tag = [data[pos], data[pos + 1], data[pos + 2], data[pos + 3]];
            let csize = rd_u32_le(data, pos + 4).unwrap_or(0) as usize;
            let cstart = pos + 8;
            let Some(cend) = cstart.checked_add(csize) else {
                break;
            };
            if cend > riff_len {
                break;
            }
            let cdata = &data[cstart..cend];

            match &tag {
                b"anih" if cdata.len() >= 36 => {
                    let jif = rd_u32_le(cdata, 28).unwrap_or(6);
                    if jif > 0 {
                        default_jiffies = jif;
                    }
                }
                b"rate" => {
                    for idx in 0..(cdata.len() / 4).min(256) {
                        if let Some(r) = rd_u32_le(cdata, idx * 4) {
                            rates_jiffies.push(r.max(1));
                        }
                    }
                }
                b"seq " => {
                    for idx in 0..(cdata.len() / 4).min(256) {
                        if let Some(s) = rd_u32_le(cdata, idx * 4) {
                            seq_indices.push(s as usize);
                        }
                    }
                }
                b"LIST" if cdata.len() >= 4 => {
                    let ltype = &cdata[0..4];
                    let mut lpos = 4usize;
                    while lpos + 8 <= cdata.len() {
                        let stag = [
                            cdata[lpos],
                            cdata[lpos + 1],
                            cdata[lpos + 2],
                            cdata[lpos + 3],
                        ];
                        let ssize = rd_u32_le(cdata, lpos + 4).unwrap_or(0) as usize;
                        let sstart = lpos + 8;
                        let Some(send) = sstart.checked_add(ssize) else {
                            break;
                        };
                        if send > cdata.len() {
                            break;
                        }
                        let sdata = &cdata[sstart..send];

                        if ltype == b"fram" && &stag == b"icon" && frames.len() < 64 {
                            if sdata.starts_with(b"\x89PNG\r\n\x1a\n") {
                                if let Ok(img) =
                                    decode_png_with_limit(sdata, MAX_CURSOR_DIM, MAX_CURSOR_PIXELS)
                                {
                                    frames.push(CursorFrame {
                                        width: img.width,
                                        height: img.height,
                                        hotspot_x: 0,
                                        hotspot_y: 0,
                                        pixels: img.pixels,
                                    });
                                }
                            } else if let Ok(mut pkg) =
                                Self::from_cur_bytes(fallback_name, source_path, sdata)
                            {
                                if let Some(fr) = pkg.frames.pop() {
                                    frames.push(fr);
                                }
                            }
                        } else if ltype == b"INFO" && &stag == b"INAM" {
                            if let Ok(raw_s) = core::str::from_utf8(sdata) {
                                let clean = raw_s.trim_matches(|c: char| c == '\0' || c.is_whitespace());
                                if !clean.is_empty() {
                                    custom_title = Some(String::from(clean));
                                }
                            }
                        }

                        let pad = ssize & 1;
                        lpos = send.saturating_add(pad);
                    }
                }
                _ => {}
            }

            let pad = csize & 1;
            pos = cend.saturating_add(pad);
        }

        if frames.is_empty() {
            return Err(CursorLoadError::NoValidFrames);
        }

        let jiffies_to_ms = |j: u32| -> u32 { ((j.max(1) * 1000 + 30) / 60).clamp(16, 5000) };
        let steps_len = if !seq_indices.is_empty() {
            seq_indices.len()
        } else {
            frames.len()
        };
        let mut sequence = Vec::with_capacity(steps_len);
        for step in 0..steps_len {
            let fidx = seq_indices
                .get(step)
                .copied()
                .unwrap_or(step)
                .min(frames.len() - 1);
            let jif = rates_jiffies.get(step).copied().unwrap_or(default_jiffies);
            sequence.push((fidx, jiffies_to_ms(jif)));
        }

        Ok(Self {
            name: custom_title.unwrap_or_else(|| String::from(fallback_name)),
            source_path: String::from(source_path),
            format: CursorFormatKind::AniAnimated,
            frames,
            sequence,
        })
    }

    /// 解析開放標準 `PNG + 熱點描述檔`（`.cursor` / `.curpkg`）：
    /// 支援 `name`、`hotspot_x`、`hotspot_y`、`frame_ms`、單圖 `image = x.png`、
    /// 橫向精靈圖條 `strip_frames = N` 及多幀序列 `frame = f0.png@100`
    pub fn from_png_manifest<F>(
        fallback_name: &str,
        manifest_path: &str,
        manifest_text: &str,
        mut load_png: F,
    ) -> Result<Self, CursorLoadError>
    where
        F: FnMut(&str) -> Option<Vec<u8>>,
    {
        let mut name = String::from(fallback_name);
        let mut hotspot_x = 0u16;
        let mut hotspot_y = 0u16;
        let mut default_frame_ms = 90u32;
        let mut strip_frames = 1usize;
        let mut single_image: Option<String> = None;
        let mut explicit_frames: Vec<(String, Option<u32>)> = Vec::new();

        for raw_line in manifest_text.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let Some((k_raw, v_raw)) = line.split_once('=').or_else(|| line.split_once(':')) else {
                continue;
            };
            let key = k_raw.trim();
            let val = v_raw.trim().trim_matches('"').trim_matches('\'');

            if key.eq_ignore_ascii_case("name") && !val.is_empty() {
                name = String::from(val);
            } else if key.eq_ignore_ascii_case("hotspot_x") {
                if let Ok(v) = val.parse::<u16>() {
                    hotspot_x = v;
                }
            } else if key.eq_ignore_ascii_case("hotspot_y") {
                if let Ok(v) = val.parse::<u16>() {
                    hotspot_y = v;
                }
            } else if key.eq_ignore_ascii_case("hotspot") {
                if let Some((xs, ys)) = val.split_once(',') {
                    if let (Ok(xv), Ok(yv)) = (xs.trim().parse::<u16>(), ys.trim().parse::<u16>()) {
                        hotspot_x = xv;
                        hotspot_y = yv;
                    }
                }
            } else if key.eq_ignore_ascii_case("frame_ms") || key.eq_ignore_ascii_case("fps_ms") {
                if let Ok(ms) = val.parse::<u32>() {
                    default_frame_ms = ms.clamp(16, 5000);
                }
            } else if key.eq_ignore_ascii_case("strip_frames")
                || key.eq_ignore_ascii_case("frames")
            {
                if let Ok(n) = val.parse::<usize>() {
                    strip_frames = n.clamp(1, 32);
                }
            } else if key.eq_ignore_ascii_case("image") || key.eq_ignore_ascii_case("png") {
                if !val.is_empty() {
                    single_image = Some(String::from(val));
                }
            } else if key.eq_ignore_ascii_case("frame") && !val.is_empty() {
                if let Some((f_name, ms_str)) = val.rsplit_once('@') {
                    let dur = ms_str.trim().parse::<u32>().ok().map(|m| m.clamp(16, 5000));
                    explicit_frames.push((String::from(f_name.trim()), dur));
                } else {
                    explicit_frames.push((String::from(val), None));
                }
            }
        }

        let mut frames = Vec::new();
        let mut sequence = Vec::new();

        if !explicit_frames.is_empty() {
            for (f_rel, custom_ms) in explicit_frames {
                let png_bytes =
                    load_png(f_rel.as_str()).ok_or(CursorLoadError::ManifestMissingImage)?;
                let img = decode_png_with_limit(&png_bytes, MAX_CURSOR_DIM, MAX_CURSOR_PIXELS)
                    .map_err(|_| CursorLoadError::ImageDecodeFailed)?;
                let idx = frames.len();
                frames.push(CursorFrame {
                    width: img.width,
                    height: img.height,
                    hotspot_x: hotspot_x.min(img.width.saturating_sub(1)),
                    hotspot_y: hotspot_y.min(img.height.saturating_sub(1)),
                    pixels: img.pixels,
                });
                sequence.push((idx, custom_ms.unwrap_or(default_frame_ms)));
            }
        } else {
            let img_rel = single_image.ok_or(CursorLoadError::ManifestMissingImage)?;
            let png_bytes =
                load_png(img_rel.as_str()).ok_or(CursorLoadError::ManifestMissingImage)?;
            let max_strip_w = (MAX_CURSOR_DIM as usize * strip_frames).min(2048) as u16;
            let img = decode_png_with_limit(
                &png_bytes,
                max_strip_w,
                MAX_CURSOR_PIXELS * strip_frames,
            )
            .map_err(|_| CursorLoadError::ImageDecodeFailed)?;

            let n_slices = if strip_frames > 1 && (img.width as usize) >= strip_frames * 8 {
                strip_frames
            } else {
                1
            };
            let slice_w = (img.width as usize) / n_slices;
            let slice_h = img.height as usize;
            if slice_w == 0 || slice_w > (MAX_CURSOR_DIM as usize) {
                return Err(CursorLoadError::ImageDecodeFailed);
            }

            for s in 0..n_slices {
                let mut sub = Vec::with_capacity(slice_w * slice_h);
                for y in 0..slice_h {
                    let row_start = y * (img.width as usize) + s * slice_w;
                    sub.extend_from_slice(&img.pixels[row_start..row_start + slice_w]);
                }
                frames.push(CursorFrame {
                    width: slice_w as u16,
                    height: slice_h as u16,
                    hotspot_x: hotspot_x.min((slice_w as u16).saturating_sub(1)),
                    hotspot_y: hotspot_y.min((slice_h as u16).saturating_sub(1)),
                    pixels: sub,
                });
                sequence.push((s, default_frame_ms));
            }
        }

        if frames.is_empty() {
            return Err(CursorLoadError::NoValidFrames);
        }

        Ok(Self {
            name,
            source_path: String::from(manifest_path),
            format: CursorFormatKind::PngManifest,
            frames,
            sequence,
        })
    }

    pub fn from_auto_bytes(
        name: &str,
        source_path: &str,
        data: &[u8],
    ) -> Result<Self, CursorLoadError> {
        if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"ACON" {
            Self::from_ani_bytes(name, source_path, data)
        } else if data.starts_with(b"\x89PNG\r\n\x1a\n") {
            let img = decode_png_with_limit(data, MAX_CURSOR_DIM, MAX_CURSOR_PIXELS)
                .map_err(|_| CursorLoadError::ImageDecodeFailed)?;
            Ok(Self {
                name: String::from(name),
                source_path: String::from(source_path),
                format: CursorFormatKind::PngManifest,
                frames: vec![CursorFrame {
                    width: img.width,
                    height: img.height,
                    hotspot_x: 0,
                    hotspot_y: 0,
                    pixels: img.pixels,
                }],
                sequence: vec![(0, 1000)],
            })
        } else {
            Self::from_cur_bytes(name, source_path, data)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VfsCursorCatalogEntry {
    pub name: String,
    pub path: String,
    pub format: CursorFormatKind,
}

impl VfsCursorCatalogEntry {
    pub fn classify_filename(name: &str) -> Option<CursorFormatKind> {
        let lower = name.as_bytes();
        if ends_with_ignore_case(lower, b".cur") {
            Some(CursorFormatKind::CurStatic)
        } else if ends_with_ignore_case(lower, b".ani") {
            Some(CursorFormatKind::AniAnimated)
        } else if ends_with_ignore_case(lower, b".cursor")
            || ends_with_ignore_case(lower, b".curpkg")
        {
            Some(CursorFormatKind::PngManifest)
        } else {
            None
        }
    }
}

fn ends_with_ignore_case(hay: &[u8], suffix: &[u8]) -> bool {
    if hay.len() < suffix.len() {
        return false;
    }
    let tail = &hay[hay.len() - suffix.len()..];
    tail.iter()
        .zip(suffix.iter())
        .all(|(&a, &b)| a.to_ascii_lowercase() == b.to_ascii_lowercase())
}

// =========================================================================
// 標準合規之內建示範二進位游標包產生器（真實 .cur / .ani RIFF ACON / PNG+Manifest）
// =========================================================================

pub fn build_reference_cur_bytes() -> Vec<u8> {
    let w = 24u16;
    let h = 24u16;
    let mut px = vec![0u32; (w as usize) * (h as usize)];
    // 精確十字準星游標（熱點置於中心 12,12）
    for i in 2..22usize {
        if !(10..=14).contains(&i) {
            px[12 * 24 + i] = pack_argb(255, 0x22, 0xD3, 0xEE);
            px[i * 24 + 12] = pack_argb(255, 0x22, 0xD3, 0xEE);
            px[11 * 24 + i] = pack_argb(210, 0x0E, 0x10, 0x24);
            px[13 * 24 + i] = pack_argb(210, 0x0E, 0x10, 0x24);
            px[i * 24 + 11] = pack_argb(210, 0x0E, 0x10, 0x24);
            px[i * 24 + 13] = pack_argb(210, 0x0E, 0x10, 0x24);
        }
    }
    px[12 * 24 + 12] = pack_argb(255, 0xFF, 0xFF, 0xFF);

    // 建立真實 32-bpp BITMAPINFOHEADER DIB + 1-bpp AND 遮罩之標準 .cur 二進位
    let xor_bytes = (w as usize) * (h as usize) * 4;
    let and_stride = (((w as usize) + 31) / 32) * 4;
    let and_bytes = and_stride * (h as usize);
    let dib_total = 40 + xor_bytes + and_bytes;

    let mut out = Vec::with_capacity(22 + dib_total);
    // ICONDIR (idReserved=0, idType=2 [.cur], idCount=1)
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    // ICONDIRENTRY (24x24, hotspot=(12, 12))
    out.push(w as u8);
    out.push(h as u8);
    out.push(0);
    out.push(0);
    out.extend_from_slice(&12u16.to_le_bytes());
    out.extend_from_slice(&12u16.to_le_bytes());
    out.extend_from_slice(&(dib_total as u32).to_le_bytes());
    out.extend_from_slice(&22u32.to_le_bytes());

    // BITMAPINFOHEADER (biHeight = h * 2 for XOR + AND)
    out.extend_from_slice(&40u32.to_le_bytes());
    out.extend_from_slice(&(w as i32).to_le_bytes());
    out.extend_from_slice(&((h as i32) * 2).to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&32u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(xor_bytes as u32).to_le_bytes());
    out.extend_from_slice(&[0u8; 16]);

    // Bottom-up BGRA XOR data
    for y in (0..(h as usize)).rev() {
        for x in 0..(w as usize) {
            let argb = px[y * (w as usize) + x];
            out.push((argb & 0xFF) as u8);
            out.push(((argb >> 8) & 0xFF) as u8);
            out.push(((argb >> 16) & 0xFF) as u8);
            out.push(((argb >> 24) & 0xFF) as u8);
        }
    }
    out.resize(out.len() + and_bytes, 0);
    out
}

fn wrap_png_as_cur_bytes(png: &[u8], w: u8, h: u8, hx: u16, hy: u16) -> Vec<u8> {
    let mut cur = Vec::with_capacity(22 + png.len());
    cur.extend_from_slice(&0u16.to_le_bytes());
    cur.extend_from_slice(&2u16.to_le_bytes());
    cur.extend_from_slice(&1u16.to_le_bytes());
    cur.push(w);
    cur.push(h);
    cur.push(0);
    cur.push(0);
    cur.extend_from_slice(&hx.to_le_bytes());
    cur.extend_from_slice(&hy.to_le_bytes());
    cur.extend_from_slice(&(png.len() as u32).to_le_bytes());
    cur.extend_from_slice(&22u32.to_le_bytes());
    cur.extend_from_slice(png);
    cur
}

pub fn build_reference_ani_bytes() -> Vec<u8> {
    // 3 個關鍵幀 + 4 步呼吸循環序列 (0 -> 1 -> 2 -> 1) 之真實 RIFF ACON 動態游標
    let radii = [4i32, 6, 8];
    let mut icon_blobs = Vec::new();

    for &rad in &radii {
        let mut px = vec![0u32; 24 * 24];
        // 左上角箭尖 (hotspot = 2, 2) + 右下呼吸極光光環
        for y in 2..14usize {
            for x in 2..=(2 + (y - 2) * 3 / 4).min(11) {
                let border = x == 2 || y == 13 || x == (2 + (y - 2) * 3 / 4).min(11);
                px[y * 24 + x] = if border {
                    pack_argb(255, 0xFF, 0xFF, 0xFF)
                } else {
                    pack_argb(255, 0x16, 0x12, 0x30)
                };
            }
        }
        let r2_in = (rad - 1) * (rad - 1);
        let r2_out = (rad + 1) * (rad + 1);
        for y in 0..24i32 {
            for x in 0..24i32 {
                let dx = x - 14;
                let dy = y - 14;
                let d2 = dx * dx + dy * dy;
                if d2 >= r2_in && d2 <= r2_out {
                    px[(y as usize) * 24 + (x as usize)] = pack_argb(235, 0xA8, 0x55, 0xF7);
                }
            }
        }
        let png = encode_png_rgba(24, 24, &px);
        icon_blobs.push(wrap_png_as_cur_bytes(&png, 24, 24, 2, 2));
    }

    let mut body = Vec::new();
    // LIST INFO -> INAM
    let title = b"Aurora Pulse ANI\0";
    let mut info_list = Vec::from(&b"INFO"[..]);
    info_list.extend_from_slice(b"INAM");
    info_list.extend_from_slice(&(title.len() as u32).to_le_bytes());
    info_list.extend_from_slice(title);
    if title.len() & 1 == 1 {
        info_list.push(0);
    }
    body.extend_from_slice(b"LIST");
    body.extend_from_slice(&(info_list.len() as u32).to_le_bytes());
    body.extend_from_slice(&info_list);

    // anih (36 bytes): nFrames=3, nSteps=4, iDisplayRate=5 jiffies (~83ms)
    let mut anih = [0u8; 36];
    anih[0..4].copy_from_slice(&36u32.to_le_bytes());
    anih[4..8].copy_from_slice(&3u32.to_le_bytes());
    anih[8..12].copy_from_slice(&4u32.to_le_bytes());
    anih[28..32].copy_from_slice(&5u32.to_le_bytes());
    anih[32..36].copy_from_slice(&3u32.to_le_bytes());
    body.extend_from_slice(b"anih");
    body.extend_from_slice(&36u32.to_le_bytes());
    body.extend_from_slice(&anih);

    // rate (4 steps: 5, 5, 8, 5 jiffies)
    body.extend_from_slice(b"rate");
    body.extend_from_slice(&16u32.to_le_bytes());
    for j in [5u32, 5, 8, 5] {
        body.extend_from_slice(&j.to_le_bytes());
    }

    // seq  (4 steps: 0, 1, 2, 1)
    body.extend_from_slice(b"seq ");
    body.extend_from_slice(&16u32.to_le_bytes());
    for s in [0u32, 1, 2, 1] {
        body.extend_from_slice(&s.to_le_bytes());
    }

    // LIST fram -> icon chunks
    let mut fram_list = Vec::from(&b"fram"[..]);
    for blob in &icon_blobs {
        fram_list.extend_from_slice(b"icon");
        fram_list.extend_from_slice(&(blob.len() as u32).to_le_bytes());
        fram_list.extend_from_slice(blob);
        if blob.len() & 1 == 1 {
            fram_list.push(0);
        }
    }
    body.extend_from_slice(b"LIST");
    body.extend_from_slice(&(fram_list.len() as u32).to_le_bytes());
    body.extend_from_slice(&fram_list);

    let mut riff = Vec::with_capacity(12 + body.len());
    riff.extend_from_slice(b"RIFF");
    riff.extend_from_slice(&((4 + body.len()) as u32).to_le_bytes());
    riff.extend_from_slice(b"ACON");
    riff.extend_from_slice(&body);
    riff
}

pub fn build_reference_png_manifest_bundle() -> (&'static str, Vec<u8>) {
    let manifest = "\
# Liberate OS Open Cursor Manifest v1
name = \"Crystal Mint (PNG+Hotspot)\"
image = \"crystal_mint.png\"
hotspot_x = 2
hotspot_y = 2
strip_frames = 2
frame_ms = 140
";
    // 48x24 橫向雙幀 PNG 精靈圖條（每幀 24x24）
    let mut px = vec![0u32; 48 * 24];
    for frame in 0..2usize {
        let ox = frame * 24;
        let core = if frame == 0 {
            pack_argb(255, 0x10, 0xB9, 0x81)
        } else {
            pack_argb(255, 0x34, 0xD3, 0x99)
        };
        for y in 2..18usize {
            let max_dx = ((y - 2) * 3 / 4).min(11);
            for dx in 0..=max_dx {
                let x = ox + 2 + dx;
                let border = dx == 0 || y == 17 || dx == max_dx;
                px[y * 48 + x] = if border {
                    pack_argb(255, 0xFF, 0xFF, 0xFF)
                } else {
                    core
                };
            }
        }
    }
    (manifest, encode_png_rgba(48, 24, &px))
}

#[derive(Clone, Debug)]
pub struct CursorThemeManager {
    pub vector_style: VectorCursorStyle,
    pub active_custom: Option<LoadedCursorPackage>,
    pub active_step_idx: usize,
    pub step_elapsed_ms: u32,
    pub vfs_catalog: Vec<VfsCursorCatalogEntry>,
    pub selected_vfs_idx: Option<usize>,
    pub pending_vfs_load_path: Option<String>,
    pub pending_vfs_rescan: bool,
    pub status_line1: String,
    pub status_line2: String,
}

impl Default for CursorThemeManager {
    fn default() -> Self {
        let mut mgr = Self {
            vector_style: VectorCursorStyle::LiberateDark,
            active_custom: None,
            active_step_idx: 0,
            step_elapsed_ms: 0,
            vfs_catalog: Vec::new(),
            selected_vfs_idx: None,
            pending_vfs_load_path: None,
            pending_vfs_rescan: false,
            status_line1: String::new(),
            status_line2: String::new(),
        };
        mgr.reset_default_catalog();
        mgr.rebuild_status_lines();
        mgr
    }
}

impl CursorThemeManager {
    pub fn reset_default_catalog(&mut self) {
        self.vfs_catalog.clear();
        self.vfs_catalog.push(VfsCursorCatalogEntry {
            name: String::from("Precision Crosshair (.cur)"),
            path: String::from("/sys/cursors/precision_cross.cur"),
            format: CursorFormatKind::CurStatic,
        });
        self.vfs_catalog.push(VfsCursorCatalogEntry {
            name: String::from("Aurora Pulse (.ani)"),
            path: String::from("/sys/cursors/aurora_pulse.ani"),
            format: CursorFormatKind::AniAnimated,
        });
        self.vfs_catalog.push(VfsCursorCatalogEntry {
            name: String::from("Crystal Mint (PNG+Hotspot)"),
            path: String::from("/sys/cursors/crystal_mint.cursor"),
            format: CursorFormatKind::PngManifest,
        });
    }

    pub fn is_animated(&self) -> bool {
        self.active_custom
            .as_ref()
            .map(|p| p.is_animated())
            .unwrap_or(false)
    }

    pub fn current_custom_frame(&self) -> Option<&CursorFrame> {
        self.active_custom
            .as_ref()
            .and_then(|p| p.frame_at_step(self.active_step_idx))
    }

    pub fn select_vector_style(&mut self, style: VectorCursorStyle) {
        self.vector_style = style;
        self.active_custom = None;
        self.selected_vfs_idx = None;
        self.active_step_idx = 0;
        self.step_elapsed_ms = 0;
        self.pending_vfs_load_path = None;
        self.rebuild_status_lines();
    }

    pub fn select_catalog_entry(&mut self, idx: usize) {
        let Some(entry) = self.vfs_catalog.get(idx).cloned() else {
            return;
        };
        self.selected_vfs_idx = Some(idx);
        // 若為 /sys/cursors 內建三款標準參考游標包，先行以真實二進位解碼器即時生效，同時排入 VFS 覆寫載入請求
        let builtin_loaded = match entry.path.as_str() {
            "/sys/cursors/precision_cross.cur" => LoadedCursorPackage::from_cur_bytes(
                "Precision Crosshair",
                entry.path.as_str(),
                &build_reference_cur_bytes(),
            )
            .ok(),
            "/sys/cursors/aurora_pulse.ani" => LoadedCursorPackage::from_ani_bytes(
                "Aurora Pulse",
                entry.path.as_str(),
                &build_reference_ani_bytes(),
            )
            .ok(),
            "/sys/cursors/crystal_mint.cursor" => {
                let (m_txt, png) = build_reference_png_manifest_bundle();
                LoadedCursorPackage::from_png_manifest(
                    "Crystal Mint",
                    entry.path.as_str(),
                    m_txt,
                    |rel| {
                        if rel == "crystal_mint.png" {
                            Some(png.clone())
                        } else {
                            None
                        }
                    },
                )
                .ok()
            }
            _ => None,
        };
        if let Some(pkg) = builtin_loaded {
            self.activate_package(pkg);
        }
        self.pending_vfs_load_path = Some(entry.path);
    }

    pub fn activate_package(&mut self, pkg: LoadedCursorPackage) {
        let matched_idx = self
            .vfs_catalog
            .iter()
            .position(|e| e.path == pkg.source_path);
        if let Some(idx) = matched_idx {
            self.selected_vfs_idx = Some(idx);
        }
        self.active_custom = Some(pkg);
        self.active_step_idx = 0;
        self.step_elapsed_ms = 0;
        self.rebuild_status_lines();
    }

    pub fn sync_discovered_vfs_paths(&mut self, discovered: &[VfsCursorCatalogEntry]) {
        let prev_path = self
            .active_custom
            .as_ref()
            .map(|p| p.source_path.clone());
        self.reset_default_catalog();
        for item in discovered {
            if self.vfs_catalog.len() >= MAX_VFS_CURSOR_ENTRIES {
                break;
            }
            if !self.vfs_catalog.iter().any(|e| e.path == item.path) {
                self.vfs_catalog.push(item.clone());
            }
        }
        if let Some(ref p) = prev_path {
            self.selected_vfs_idx = self.vfs_catalog.iter().position(|e| &e.path == p);
        }
        self.rebuild_status_lines();
    }

    pub fn step_ms(&mut self, dt_ms: u32) -> bool {
        let Some(ref pkg) = self.active_custom else {
            return false;
        };
        if pkg.sequence.len() <= 1 || dt_ms == 0 {
            return false;
        }
        self.step_elapsed_ms = self.step_elapsed_ms.saturating_add(dt_ms);
        let mut changed = false;
        let mut guard = 0u8;
        while guard < 8 {
            let cur_dur = pkg
                .sequence
                .get(self.active_step_idx % pkg.sequence.len())
                .map(|&(_, d)| d.max(16))
                .unwrap_or(100);
            if self.step_elapsed_ms < cur_dur {
                break;
            }
            self.step_elapsed_ms -= cur_dur;
            self.active_step_idx = (self.active_step_idx + 1) % pkg.sequence.len();
            changed = true;
            guard += 1;
        }
        changed
    }

    pub fn rebuild_status_lines(&mut self) {
        if let Some(ref pkg) = self.active_custom {
            let (fw, fh, hx, hy) = pkg
                .frame_at_step(self.active_step_idx)
                .map(|f| (f.width, f.height, f.hotspot_x, f.hotspot_y))
                .unwrap_or((0, 0, 0, 0));
            self.status_line1 = format!(
                "已啟用第三方游標：{}  [{}]",
                pkg.name,
                pkg.format.badge()
            );
            self.status_line2 = format!(
                "{}x{} px · 熱點 ({}, {}) · 幀數 {} / 序列 {} 步 · {}",
                fw,
                fh,
                hx,
                hy,
                pkg.frames.len(),
                pkg.sequence.len(),
                pkg.source_path
            );
        } else {
            let style_lbl = match self.vector_style {
                VectorCursorStyle::LiberateDark => "Liberate 深邃向量（白邊深藍黑芯）",
                VectorCursorStyle::PureLight => "純白高對比向量（黑邊亮白芯）",
                VectorCursorStyle::AuroraViolet => "極光紫霓虹向量（白邊紫芯）",
            };
            self.status_line1 = format!("高精度 SDF 抗鋸齒向量游標：{}", style_lbl);
            self.status_line2 = String::from(
                "1024-unit 多邊形 SDF 次像素渲染 · 支援 VFS 載入 .cur / .ani / PNG+熱點描述檔",
            );
        }
    }
}
