// services/desktop-shell/src/widget_compat.rs
// 階段 X13-B：五大平台跨系統小工具純 Rust 相容轉接器
// 支援 Windows 11 Widgets (Adaptive Cards JSON)、Windows .gadget、Android AppWidget XML、
// macOS Dashboard .wdgt 及 macOS / iPadOS / iOS WidgetKit，統一轉譯至 LiberateWidgetDef

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use services_compositor::UiIconKind;

use crate::widget_host::{
    parse_widget_icon, LiberateWidgetDef, WidgetNodeTpl, WidgetOrigin, WidgetSizeClass,
    WidgetTextTone, WidgetTint, MAX_WIDGET_NODES, SURFACE_ALL, SURFACE_DESKTOP,
    SURFACE_LOCK_SCREEN, SURFACE_START_MENU,
};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WidgetCompatError {
    EmptyBundle,
    InvalidUtf8,
    UnrecognizedFormat,
    MalformedManifest,
    NoRenderableContent,
}

#[inline]
fn ends_ci(s: &str, suffix: &str) -> bool {
    let sb = s.as_bytes();
    let suf = suffix.as_bytes();
    sb.len() >= suf.len() && sb[sb.len() - suf.len()..].eq_ignore_ascii_case(suf)
}

#[inline]
fn contains_ci(hay: &str, needle: &str) -> bool {
    let hb = hay.as_bytes();
    let nb = needle.as_bytes();
    if nb.is_empty() {
        return true;
    }
    if hb.len() < nb.len() {
        return false;
    }
    hb.windows(nb.len()).any(|w| w.eq_ignore_ascii_case(nb))
}

#[inline]
fn strip_bom(s: &str) -> &str {
    s.strip_prefix('\u{FEFF}').unwrap_or(s)
}

pub fn is_supported_widget_filename(name: &str) -> bool {
    ends_ci(name, ".lbw")
        || ends_ci(name, ".win11widget")
        || ends_ci(name, ".win11.json")
        || ends_ci(name, ".acard.json")
        || ends_ci(name, ".gadget")
        || ends_ci(name, ".gadget.xml")
        || ends_ci(name, ".appwidget.xml")
        || ends_ci(name, ".wdgt")
        || ends_ci(name, ".wdgt.plist")
        || ends_ci(name, ".widgetkit")
        || ends_ci(name, ".widgetkit.json")
        || ends_ci(name, ".widgetkit.plist")
}

fn stem_from_path(path: &str) -> &str {
    let base = path.trim_end_matches('/').rsplit('/').next().unwrap_or(path);
    for suf in [
        ".win11.json",
        ".acard.json",
        ".gadget.xml",
        ".appwidget.xml",
        ".wdgt.plist",
        ".widgetkit.json",
        ".widgetkit.plist",
        ".win11widget",
        ".appwidget",
        ".widgetkit",
        ".gadget",
        ".wdgt",
        ".lbw",
        ".json",
        ".plist",
        ".xml",
    ] {
        if ends_ci(base, suf) && base.len() > suf.len() {
            return &base[..base.len() - suf.len()];
        }
    }
    base
}

fn sanitize_id_part(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() || ch == '.' || ch == '_' || ch == '-' {
            out.push(ch);
        } else if ch.is_whitespace() {
            out.push('_');
        }
    }
    if out.is_empty() {
        String::from("widget")
    } else {
        out
    }
}

fn infer_icon_from_title_or_id(title: &str, id: &str) -> UiIconKind {
    let combined = format!("{} {}", title, id);
    if contains_ci(&combined, "net")
        || contains_ci(&combined, "wifi")
        || contains_ci(&combined, "wlan")
    {
        UiIconKind::WifiSignal
    } else if contains_ci(&combined, "sec")
        || contains_ci(&combined, "guard")
        || contains_ci(&combined, "shield")
        || contains_ci(&combined, "iommu")
    {
        UiIconKind::ShieldLock
    } else if contains_ci(&combined, "disk")
        || contains_ci(&combined, "drive")
        || contains_ci(&combined, "storage")
        || contains_ci(&combined, "cpu")
        || contains_ci(&combined, "hardware")
    {
        UiIconKind::HardDrive
    } else if contains_ci(&combined, "vol") || contains_ci(&combined, "audio") || contains_ci(&combined, "sound") {
        UiIconKind::VolumeWave
    } else if contains_ci(&combined, "clock")
        || contains_ci(&combined, "time")
        || contains_ci(&combined, "weather")
        || contains_ci(&combined, "world")
    {
        UiIconKind::GlobeBrowser
    } else if contains_ci(&combined, "term") || contains_ci(&combined, "shell") {
        UiIconKind::TerminalGlyph
    } else {
        UiIconKind::AppPackage
    }
}

/// 跨平台系統 API / 時間模板語法統一轉譯為 Liberate `WidgetLiveContext` 安全 `${...}` Token
fn normalize_cross_platform_tokens(raw: &str) -> String {
    let mut s = String::from(raw.trim());
    if s.is_empty() {
        return s;
    }

    // Windows 11 Adaptive Card `{{TIME(...)}}` / `{{DATE(...)}}` 函數轉譯
    while let Some(t_pos) = s.find("{{TIME(") {
        if let Some(end_rel) = s[t_pos..].find(")}}") {
            let end_pos = t_pos + end_rel + 3;
            s.replace_range(t_pos..end_pos, "${sys.clock_time}");
        } else {
            break;
        }
    }
    while let Some(d_pos) = s.find("{{DATE(") {
        if let Some(end_rel) = s[d_pos..].find(")}}") {
            let end_pos = d_pos + end_rel + 3;
            s.replace_range(d_pos..end_pos, "${sys.clock_date}");
        } else {
            break;
        }
    }

    // Windows Sidebar Gadget `System.*`、Adaptive Cards `${host.*}` 與 Dashboard / WidgetKit 常用系統鍵
    const TOKEN_MAP: &[(&str, &str)] = &[
        ("${System.Machine.CPU}", "${sys.arch}"),
        ("System.Machine.CPU.usage", "${sys.arch}"),
        ("System.Machine.processorArchitecture", "${sys.arch}"),
        ("System.Machine.CPU", "${sys.arch}"),
        ("System.Machine.firmware", "${sys.firmware}"),
        ("${System.Network.Wireless.ssid}", "${net.primary_status}"),
        ("System.Network.Wireless.ssid", "${net.primary_status}"),
        ("System.Network.Wireless.signalStrength", "${net.wifi_state}"),
        ("System.Network.Wireless", "${net.primary_status}"),
        ("${System.Time.currentTime}", "${sys.clock_time}"),
        ("System.Time.currentTimeZone", "${sys.clock_time}"),
        ("System.Time.now", "${sys.clock_time}"),
        ("${System.Sound.volume}", "${audio.volume_pct}"),
        ("System.Sound.volume", "${audio.volume_pct}"),
        ("System.Shell.Drive.volumeLabel", "${vfs.removable_summary}"),
        ("System.Shell.Drive", "${vfs.removable_summary}"),
        ("${host.arch}", "${sys.arch}"),
        ("${system.arch}", "${sys.arch}"),
        ("${host.firmware}", "${sys.firmware}"),
        ("${host.backend}", "${sys.render_backend}"),
        ("${host.clock}", "${sys.clock_time}"),
        ("${network.status}", "${net.primary_status}"),
        ("${audio.volume}", "${audio.volume_pct}"),
    ];
    for &(from, to) in TOKEN_MAP {
        if s.contains(from) {
            s = s.replace(from, to);
        }
    }
    s
}

/// 純整數正規化百分比（支援 `"75"`, `"75%"`, `"0.96"` 小數與 `value / max` 比例，或保留 `${...}` 動態綁定）
fn normalize_percentage_str(val_raw: &str, max_opt: Option<&str>) -> String {
    let norm = normalize_cross_platform_tokens(val_raw);
    if norm.contains("${") {
        return norm;
    }
    let clean = norm.trim().trim_end_matches('%').trim();
    if clean.is_empty() {
        return String::from("0");
    }

    // 處理 0.0 ..= 1.0 定點小數（例如 WidgetKit Gauge(value: 0.96) 或 Adaptive Card 0.75）
    if let Some((int_part, frac_part)) = clean.split_once('.') {
        let ip = int_part.trim().parse::<u32>().unwrap_or(0);
        let max_v = max_opt
            .and_then(|m| m.trim().parse::<u32>().ok())
            .unwrap_or(1);
        if ip <= 1 && max_v == 1 {
            let mut f_scaled = 0u32;
            let fb = frac_part.trim().as_bytes();
            if !fb.is_empty() && fb[0].is_ascii_digit() {
                f_scaled += ((fb[0] - b'0') as u32) * 10;
            }
            if fb.len() >= 2 && fb[1].is_ascii_digit() {
                f_scaled += (fb[1] - b'0') as u32;
            }
            if fb.len() >= 3 && fb[2] >= b'5' && fb[2] <= b'9' {
                f_scaled += 1;
            }
            let pct = (ip * 100 + f_scaled).min(100);
            return format!("{}", pct);
        }
        return format!("{}", ip.min(100));
    }

    let num = clean.parse::<u64>().unwrap_or(0);
    if let Some(m_str) = max_opt {
        if let Ok(m_num) = m_str.trim().parse::<u64>() {
            if m_num > 0 {
                let pct = ((num * 100 + m_num / 2) / m_num).min(100);
                return format!("{}", pct);
            }
        }
    }
    format!("{}", num.min(100))
}

// =========================================================================
// 輕量深度安全 XML / HTML / Apple Plist 掃描器（支援同名巢狀標籤與命名空間前綴）
// =========================================================================

fn decode_xml_entities(input: &str) -> String {
    if !input.contains('&') {
        return String::from(input);
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        if let Some(semi) = after.find(';') {
            let ent = &after[..semi];
            match ent {
                "amp" => out.push('&'),
                "lt" => out.push('<'),
                "gt" => out.push('>'),
                "quot" => out.push('"'),
                "apos" => out.push('\''),
                "nbsp" => out.push(' '),
                "deg" => out.push('°'),
                "middot" => out.push('·'),
                _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                    if let Ok(code) = u32::from_str_radix(&ent[2..], 16) {
                        if let Some(ch) = char::from_u32(code) {
                            out.push(ch);
                        }
                    }
                }
                _ if ent.starts_with('#') => {
                    if let Ok(code) = ent[1..].parse::<u32>() {
                        if let Some(ch) = char::from_u32(code) {
                            out.push(ch);
                        }
                    }
                }
                _ => {
                    out.push('&');
                    out.push_str(ent);
                    out.push(';');
                }
            }
            rest = &after[semi + 1..];
        } else {
            out.push_str(&rest[amp..]);
            rest = "";
            break;
        }
    }
    out.push_str(rest);
    out
}

fn collapse_ws(input: &str) -> String {
    let decoded = decode_xml_entities(input);
    let mut out = String::with_capacity(decoded.len());
    let mut prev_ws = false;
    for ch in decoded.chars() {
        if ch.is_whitespace() {
            if !prev_ws && !out.is_empty() {
                out.push(' ');
            }
            prev_ws = true;
        } else {
            out.push(ch);
            prev_ws = false;
        }
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out
}

fn strip_all_xml_tags(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let mut in_tag = false;
    for ch in src.chars() {
        if ch == '<' {
            in_tag = true;
            out.push(' ');
        } else if ch == '>' {
            in_tag = false;
        } else if !in_tag {
            out.push(ch);
        }
    }
    collapse_ws(&out)
}

#[derive(Clone, Debug)]
struct XmlElem<'a> {
    local_name: &'a str,
    attrs_raw: &'a str,
    inner_raw: &'a str,
}

#[inline]
fn split_local_tag_name(raw_name: &str) -> &str {
    raw_name.rsplit(':').next().unwrap_or(raw_name)
}

fn find_tag_close_gt(bytes: &[u8], mut i: usize) -> Option<usize> {
    let mut quote: u8 = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if quote != 0 {
            if b == quote {
                quote = 0;
            }
        } else if b == b'"' || b == b'\'' {
            quote = b;
        } else if b == b'>' {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// 深度計數式 XML / HTML 同層子元素迭代器（正確處理 `<LinearLayout>` 內嵌 `<LinearLayout>` 及 `<dict>` 內嵌 `<dict>`）
fn next_xml_element<'a>(src: &'a str, cursor: &mut usize) -> Option<XmlElem<'a>> {
    let bytes = src.as_bytes();
    while *cursor < bytes.len() {
        let rel_lt = src[*cursor..].find('<')?;
        let lt = *cursor + rel_lt;
        if lt + 1 >= bytes.len() {
            *cursor = bytes.len();
            return None;
        }

        // 跳過註解 <!-- ... -->
        if src[lt..].starts_with("<!--") {
            if let Some(end_c) = src[lt + 4..].find("-->") {
                *cursor = lt + 4 + end_c + 3;
                continue;
            } else {
                *cursor = bytes.len();
                return None;
            }
        }
        // 跳過 CDATA / DOCTYPE / XML 宣告 / 孤立閉合標籤
        if src[lt..].starts_with("<![CDATA[") {
            if let Some(end_cd) = src[lt + 9..].find("]]>") {
                *cursor = lt + 9 + end_cd + 3;
                continue;
            }
        }
        if bytes[lt + 1] == b'?' || bytes[lt + 1] == b'!' || bytes[lt + 1] == b'/' {
            let gt = find_tag_close_gt(bytes, lt + 1)?;
            *cursor = gt + 1;
            continue;
        }

        let gt = find_tag_close_gt(bytes, lt + 1)?;
        let header = src[lt + 1..gt].trim();
        if header.is_empty() {
            *cursor = gt + 1;
            continue;
        }
        let self_closing = header.ends_with('/');
        let header_clean = if self_closing {
            header[..header.len() - 1].trim_end()
        } else {
            header
        };

        let name_end = header_clean
            .find(|c: char| c.is_whitespace() || c == '/')
            .unwrap_or(header_clean.len());
        let full_name = &header_clean[..name_end];
        let local_name = split_local_tag_name(full_name);
        let attrs_raw = header_clean[name_end..].trim();

        // HTML void 標籤視同自閉合
        let is_html_void = local_name.eq_ignore_ascii_case("br")
            || local_name.eq_ignore_ascii_case("hr")
            || local_name.eq_ignore_ascii_case("img")
            || local_name.eq_ignore_ascii_case("meta")
            || local_name.eq_ignore_ascii_case("link")
            || local_name.eq_ignore_ascii_case("input");

        if self_closing || is_html_void {
            *cursor = gt + 1;
            return Some(XmlElem {
                local_name,
                attrs_raw,
                inner_raw: "",
            });
        }

        // 搜尋與此開標籤配對之閉合標籤（支援同名巢狀深度計數）
        let inner_start = gt + 1;
        let mut scan = inner_start;
        let mut depth = 1usize;
        while scan < bytes.len() {
            let Some(next_rel) = src[scan..].find('<') else {
                break;
            };
            let nlt = scan + next_rel;
            if src[nlt..].starts_with("<!--") {
                if let Some(ec) = src[nlt + 4..].find("-->") {
                    scan = nlt + 4 + ec + 3;
                    continue;
                } else {
                    break;
                }
            }
            if src[nlt..].starts_with("<![CDATA[") {
                if let Some(ecd) = src[nlt + 9..].find("]]>") {
                    scan = nlt + 9 + ecd + 3;
                    continue;
                } else {
                    break;
                }
            }
            let Some(ngt) = find_tag_close_gt(bytes, nlt + 1) else {
                break;
            };
            let nhdr = src[nlt + 1..ngt].trim();
            if let Some(close_rest) = nhdr.strip_prefix('/') {
                let cname = split_local_tag_name(close_rest.trim());
                if cname.eq_ignore_ascii_case(local_name) {
                    depth -= 1;
                    if depth == 0 {
                        *cursor = ngt + 1;
                        return Some(XmlElem {
                            local_name,
                            attrs_raw,
                            inner_raw: &src[inner_start..nlt],
                        });
                    }
                }
            } else if !nhdr.starts_with('!') && !nhdr.starts_with('?') && !nhdr.ends_with('/') {
                let nend = nhdr
                    .find(|c: char| c.is_whitespace() || c == '/')
                    .unwrap_or(nhdr.len());
                let nlocal = split_local_tag_name(&nhdr[..nend]);
                if nlocal.eq_ignore_ascii_case(local_name) {
                    depth += 1;
                }
            }
            scan = ngt + 1;
        }

        // 容錯：未閉合時取剩餘區段並推進至結尾
        *cursor = bytes.len();
        return Some(XmlElem {
            local_name,
            attrs_raw,
            inner_raw: &src[inner_start..],
        });
    }
    None
}

fn find_descendant_element<'a>(src: &'a str, target_local: &str, max_depth: u8) -> Option<XmlElem<'a>> {
    if max_depth == 0 {
        return None;
    }
    let mut cur = 0usize;
    while let Some(el) = next_xml_element(src, &mut cur) {
        if el.local_name.eq_ignore_ascii_case(target_local) {
            return Some(el);
        }
        if !el.inner_raw.is_empty() {
            if let Some(found) = find_descendant_element(el.inner_raw, target_local, max_depth - 1)
            {
                return Some(found);
            }
        }
    }
    None
}

fn xml_attr<'a>(attrs_raw: &'a str, want_local: &str) -> Option<String> {
    let bytes = attrs_raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let kstart = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' {
            i += 1;
        }
        let key_full = &attrs_raw[kstart..i];
        let key_local = split_local_tag_name(key_full);
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let q = bytes[i];
        let val_slice = if q == b'"' || q == b'\'' {
            i += 1;
            let vstart = i;
            while i < bytes.len() && bytes[i] != q {
                i += 1;
            }
            let s = &attrs_raw[vstart..i];
            if i < bytes.len() {
                i += 1;
            }
            s
        } else {
            let vstart = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            &attrs_raw[vstart..i]
        };

        if key_full.eq_ignore_ascii_case(want_local) || key_local.eq_ignore_ascii_case(want_local) {
            return Some(decode_xml_entities(val_slice.trim()));
        }
    }
    None
}

// Apple Info.plist `<dict>` 遞迴鍵值查詢（支援平面與 `NSExtension` 巢狀 dict）
fn plist_find_value_elem<'a>(src: &'a str, target_key: &str, depth: u8) -> Option<XmlElem<'a>> {
    if depth == 0 {
        return None;
    }
    let dict_body = if let Some(d) = find_descendant_element(src, "dict", 3) {
        d.inner_raw
    } else {
        src
    };
    let mut cur = 0usize;
    let mut pending_key: Option<String> = None;
    while let Some(el) = next_xml_element(dict_body, &mut cur) {
        if el.local_name.eq_ignore_ascii_case("key") {
            pending_key = Some(collapse_ws(el.inner_raw));
        } else if let Some(k) = pending_key.take() {
            if k.eq_ignore_ascii_case(target_key) {
                return Some(el);
            }
            if el.local_name.eq_ignore_ascii_case("dict") {
                if let Some(sub) = plist_find_value_elem(el.inner_raw, target_key, depth - 1) {
                    return Some(sub);
                }
            }
        }
    }
    None
}

fn plist_get_string(src: &str, key: &str) -> Option<String> {
    let el = plist_find_value_elem(src, key, 4)?;
    if el.local_name.eq_ignore_ascii_case("string") {
        let v = collapse_ws(el.inner_raw);
        if !v.is_empty() {
            return Some(v);
        }
    }
    None
}

fn plist_get_u32(src: &str, key: &str) -> Option<u32> {
    let el = plist_find_value_elem(src, key, 4)?;
    if el.local_name.eq_ignore_ascii_case("integer") || el.local_name.eq_ignore_ascii_case("real") {
        let s = collapse_ws(el.inner_raw);
        let int_part = s.split('.').next().unwrap_or(s.as_str());
        return int_part.parse::<u32>().ok();
    }
    None
}

fn plist_get_string_array(src: &str, key: &str) -> Vec<String> {
    let mut out = Vec::new();
    let Some(el) = plist_find_value_elem(src, key, 4) else {
        return out;
    };
    if el.local_name.eq_ignore_ascii_case("array") {
        let mut cur = 0usize;
        while let Some(item) = next_xml_element(el.inner_raw, &mut cur) {
            if item.local_name.eq_ignore_ascii_case("string") {
                let s = collapse_ws(item.inner_raw);
                if !s.is_empty() {
                    out.push(s);
                }
            }
        }
    }
    out
}

// =========================================================================
// 輕量深度上限 JSON 解析器（供 Windows 11 Adaptive Cards 與 WidgetKit JSON 使用）
// =========================================================================

const MAX_JSON_DEPTH: u8 = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
enum JsonVal {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(Vec<(String, JsonVal)>),
}

impl JsonVal {
    fn get(&self, key: &str) -> Option<&JsonVal> {
        let Self::Obj(entries) = self else {
            return None;
        };
        entries
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v)
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            Self::Num(n) => Some(n.as_str()),
            Self::Bool(b) => Some(if *b { "true" } else { "false" }),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            Self::Str(s) if s.eq_ignore_ascii_case("true") => Some(true),
            Self::Str(s) if s.eq_ignore_ascii_case("false") => Some(false),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[JsonVal]> {
        match self {
            Self::Arr(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    fn lookup_dotted_path(&self, path: &str) -> Option<&str> {
        let mut cur = self;
        for seg in path.split('.') {
            let clean = seg.trim();
            if clean.is_empty() || clean == "$root" || clean == "$data" {
                continue;
            }
            cur = cur.get(clean)?;
        }
        cur.as_str()
    }
}

fn skip_json_ws(b: &[u8], i: &mut usize) {
    while *i < b.len() {
        if b[*i].is_ascii_whitespace() {
            *i += 1;
        } else if *i + 1 < b.len() && b[*i] == b'/' && b[*i + 1] == b'/' {
            *i += 2;
            while *i < b.len() && b[*i] != b'\n' {
                *i += 1;
            }
        } else {
            break;
        }
    }
}

fn parse_json_string(src: &str, i: &mut usize) -> Option<String> {
    let b = src.as_bytes();
    skip_json_ws(b, i);
    if *i >= b.len() || b[*i] != b'"' {
        return None;
    }
    *i += 1;
    let mut out = String::new();
    while *i < b.len() {
        let c = b[*i];
        if c == b'"' {
            *i += 1;
            return Some(out);
        }
        if c == b'\\' {
            *i += 1;
            if *i >= b.len() {
                return None;
            }
            let esc = b[*i];
            *i += 1;
            match esc {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'/' => out.push('/'),
                b'n' => out.push(' '),
                b'r' | b't' => out.push(' '),
                b'u' => {
                    if *i + 4 <= b.len() {
                        if let Ok(hex_s) = core::str::from_utf8(&b[*i..*i + 4]) {
                            if let Ok(cp) = u32::from_str_radix(hex_s, 16) {
                                if let Some(ch) = char::from_u32(cp) {
                                    out.push(ch);
                                }
                            }
                        }
                        *i += 4;
                    }
                }
                other => out.push(other as char),
            }
        } else {
            let ch = src[*i..].chars().next()?;
            out.push(ch);
            *i += ch.len_utf8();
        }
    }
    None
}

fn parse_json_val(src: &str, i: &mut usize, depth: u8) -> Option<JsonVal> {
    if depth == 0 {
        return None;
    }
    let b = src.as_bytes();
    skip_json_ws(b, i);
    if *i >= b.len() {
        return None;
    }
    match b[*i] {
        b'"' => parse_json_string(src, i).map(JsonVal::Str),
        b'{' => {
            *i += 1;
            let mut entries = Vec::new();
            loop {
                skip_json_ws(b, i);
                if *i >= b.len() {
                    return None;
                }
                if b[*i] == b'}' {
                    *i += 1;
                    break;
                }
                let k = parse_json_string(src, i)?;
                skip_json_ws(b, i);
                if *i >= b.len() || b[*i] != b':' {
                    return None;
                }
                *i += 1;
                let v = parse_json_val(src, i, depth - 1)?;
                if entries.len() < 128 {
                    entries.push((k, v));
                }
                skip_json_ws(b, i);
                if *i < b.len() && b[*i] == b',' {
                    *i += 1;
                }
            }
            Some(JsonVal::Obj(entries))
        }
        b'[' => {
            *i += 1;
            let mut arr = Vec::new();
            loop {
                skip_json_ws(b, i);
                if *i >= b.len() {
                    return None;
                }
                if b[*i] == b']' {
                    *i += 1;
                    break;
                }
                let v = parse_json_val(src, i, depth - 1)?;
                if arr.len() < 128 {
                    arr.push(v);
                }
                skip_json_ws(b, i);
                if *i < b.len() && b[*i] == b',' {
                    *i += 1;
                }
            }
            Some(JsonVal::Arr(arr))
        }
        b't' if src[*i..].starts_with("true") => {
            *i += 4;
            Some(JsonVal::Bool(true))
        }
        b'f' if src[*i..].starts_with("false") => {
            *i += 5;
            Some(JsonVal::Bool(false))
        }
        b'n' if src[*i..].starts_with("null") => {
            *i += 4;
            Some(JsonVal::Null)
        }
        c if c == b'-' || c.is_ascii_digit() => {
            let start = *i;
            *i += 1;
            while *i < b.len()
                && (b[*i].is_ascii_digit()
                    || b[*i] == b'.'
                    || b[*i] == b'e'
                    || b[*i] == b'E'
                    || b[*i] == b'+'
                    || b[*i] == b'-')
            {
                *i += 1;
            }
            Some(JsonVal::Num(String::from(&src[start..*i])))
        }
        _ => None,
    }
}

fn parse_json_root(src: &str) -> Option<JsonVal> {
    let clean = strip_bom(src);
    let mut pos = 0usize;
    parse_json_val(clean, &mut pos, MAX_JSON_DEPTH)
}

// =========================================================================
// 1. Windows 11 Widgets 轉接器（AppxManifest WidgetProvider + Adaptive Cards JSON）
// =========================================================================

fn apply_adaptive_card_data_template(raw: &str, data_obj: Option<&JsonVal>) -> String {
    let pre = normalize_cross_platform_tokens(raw);
    let Some(data) = data_obj else {
        return pre;
    };
    if !pre.contains("${") {
        return pre;
    }
    let mut out = String::with_capacity(pre.len() + 16);
    let mut rest = pre.as_str();
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        if let Some(end) = after.find('}') {
            let expr = after[..end].trim();
            if let Some(mapped) = data.lookup_dotted_path(expr) {
                out.push_str(&normalize_cross_platform_tokens(mapped));
            } else {
                out.push_str(&rest[start..start + 2 + end + 1]);
            }
            rest = &after[end + 1..];
        } else {
            out.push_str(&rest[start..]);
            rest = "";
            break;
        }
    }
    out.push_str(rest);
    out
}

fn extract_first_acard_text(items: &[JsonVal], data_obj: Option<&JsonVal>) -> Option<String> {
    for item in items {
        let t = item.get("type").and_then(JsonVal::as_str).unwrap_or("");
        if t.eq_ignore_ascii_case("TextBlock") {
            if let Some(txt) = item.get("text").and_then(JsonVal::as_str) {
                let resolved = apply_adaptive_card_data_template(txt, data_obj);
                if !resolved.is_empty() {
                    return Some(resolved);
                }
            }
        } else if t.eq_ignore_ascii_case("Container") {
            if let Some(sub) = item.get("items").and_then(JsonVal::as_array) {
                if let Some(found) = extract_first_acard_text(sub, data_obj) {
                    return Some(found);
                }
            }
        }
    }
    None
}

fn collect_adaptive_card_body(
    items: &[JsonVal],
    data_obj: Option<&JsonVal>,
    promoted_title: &mut Option<String>,
    has_explicit_title: bool,
    total_body_len: usize,
    nodes: &mut Vec<WidgetNodeTpl>,
) {
    for item in items {
        if nodes.len() >= MAX_WIDGET_NODES {
            break;
        }
        let kind = item.get("type").and_then(JsonVal::as_str).unwrap_or("");
        if kind.eq_ignore_ascii_case("Container") {
            if let Some(sub) = item.get("items").and_then(JsonVal::as_array) {
                collect_adaptive_card_body(
                    sub,
                    data_obj,
                    promoted_title,
                    has_explicit_title,
                    total_body_len,
                    nodes,
                );
            }
        } else if kind.eq_ignore_ascii_case("TextBlock") {
            let Some(raw_txt) = item.get("text").and_then(JsonVal::as_str) else {
                continue;
            };
            let txt = apply_adaptive_card_data_template(raw_txt, data_obj);
            if txt.is_empty() {
                continue;
            }
            let sz = item.get("size").and_then(JsonVal::as_str).unwrap_or("");
            let weight = item.get("weight").and_then(JsonVal::as_str).unwrap_or("");
            let style = item.get("style").and_then(JsonVal::as_str).unwrap_or("");
            let is_heading = weight.eq_ignore_ascii_case("bolder")
                || style.eq_ignore_ascii_case("heading")
                || sz.eq_ignore_ascii_case("large")
                || sz.eq_ignore_ascii_case("extraLarge");

            if !has_explicit_title
                && promoted_title.is_none()
                && nodes.is_empty()
                && is_heading
                && total_body_len > 1
            {
                *promoted_title = Some(txt);
                continue;
            }

            let scale = if sz.eq_ignore_ascii_case("large") || sz.eq_ignore_ascii_case("extraLarge")
            {
                2
            } else {
                1
            };
            let subtle = item.get("isSubtle").and_then(JsonVal::as_bool).unwrap_or(false);
            let color = item.get("color").and_then(JsonVal::as_str).unwrap_or("");
            let tone = if subtle || color.eq_ignore_ascii_case("light") {
                WidgetTextTone::MutedMist
            } else if color.eq_ignore_ascii_case("accent") {
                WidgetTextTone::AccentSecondary
            } else if color.eq_ignore_ascii_case("good") || color.eq_ignore_ascii_case("warning") {
                WidgetTextTone::SoftCream
            } else {
                WidgetTextTone::PrimaryWhite
            };
            nodes.push(WidgetNodeTpl::Text {
                scale,
                tone,
                template: txt,
            });
        } else if kind.eq_ignore_ascii_case("ColumnSet") {
            let Some(cols) = item.get("columns").and_then(JsonVal::as_array) else {
                continue;
            };
            let mut col_texts = Vec::new();
            for c in cols {
                if let Some(c_items) = c.get("items").and_then(JsonVal::as_array) {
                    if let Some(t) = extract_first_acard_text(c_items, data_obj) {
                        col_texts.push(t);
                    }
                }
            }
            if col_texts.len() >= 2 {
                nodes.push(WidgetNodeTpl::ColumnPair {
                    left_tpl: col_texts[0].clone(),
                    right_tpl: col_texts[1].clone(),
                });
            } else if col_texts.len() == 1 {
                nodes.push(WidgetNodeTpl::Text {
                    scale: 1,
                    tone: WidgetTextTone::PrimaryWhite,
                    template: col_texts.remove(0),
                });
            }
        } else if kind.eq_ignore_ascii_case("FactSet") {
            if let Some(facts) = item.get("facts").and_then(JsonVal::as_array) {
                for f in facts {
                    if nodes.len() >= MAX_WIDGET_NODES {
                        break;
                    }
                    let k = f
                        .get("title")
                        .and_then(JsonVal::as_str)
                        .map(|s| apply_adaptive_card_data_template(s, data_obj))
                        .unwrap_or_default();
                    let v = f
                        .get("value")
                        .and_then(JsonVal::as_str)
                        .map(|s| apply_adaptive_card_data_template(s, data_obj))
                        .unwrap_or_default();
                    if !k.is_empty() || !v.is_empty() {
                        nodes.push(WidgetNodeTpl::FactRow {
                            label_tpl: k,
                            value_tpl: v,
                        });
                    }
                }
            }
        } else if kind.eq_ignore_ascii_case("ProgressBar")
            || kind.eq_ignore_ascii_case("Gauge")
            || kind.eq_ignore_ascii_case("ProgressRing")
        {
            let lbl = item
                .get("title")
                .or_else(|| item.get("label"))
                .and_then(JsonVal::as_str)
                .map(|s| apply_adaptive_card_data_template(s, data_obj))
                .unwrap_or_else(|| String::from("Status"));
            let val_raw = item
                .get("value")
                .and_then(JsonVal::as_str)
                .map(|s| apply_adaptive_card_data_template(s, data_obj))
                .unwrap_or_else(|| String::from("0"));
            let max_raw = item.get("max").and_then(JsonVal::as_str);
            let pct_tpl = normalize_percentage_str(&val_raw, max_raw);
            nodes.push(WidgetNodeTpl::ProgressBar {
                label_tpl: lbl,
                pct_tpl,
            });
        } else if kind.eq_ignore_ascii_case("Badge") {
            if let Some(t) = item
                .get("text")
                .or_else(|| item.get("value"))
                .and_then(JsonVal::as_str)
            {
                let resolved = apply_adaptive_card_data_template(t, data_obj);
                if !resolved.is_empty() {
                    nodes.push(WidgetNodeTpl::StatusPill { text_tpl: resolved });
                }
            }
        }
    }
}

pub fn parse_win11_widget_bundle(
    source_path: &str,
    files: &[(&str, &str)],
) -> Result<LiberateWidgetDef, WidgetCompatError> {
    let mut manifest_id: Option<String> = None;
    let mut manifest_title: Option<String> = None;
    let mut manifest_ver = String::from("1.0");
    let mut manifest_author = String::from("Windows 11 Widget Provider");
    let mut default_size = WidgetSizeClass::Medium;
    let mut tint = WidgetTint::Indigo;
    let mut card_json: Option<JsonVal> = None;
    let mut ext_data_json: Option<JsonVal> = None;

    for &(fname, content) in files {
        let trimmed = strip_bom(content).trim();
        if contains_ci(fname, "manifest") && trimmed.starts_with('<') {
            if let Some(id_el) = find_descendant_element(trimmed, "Identity", 6) {
                if let Some(v) = xml_attr(id_el.attrs_raw, "Version") {
                    manifest_ver = v;
                }
                if let Some(pub_s) = xml_attr(id_el.attrs_raw, "Publisher") {
                    manifest_author = pub_s;
                }
            }
            if let Some(def_el) = find_descendant_element(trimmed, "Definition", 16) {
                if let Some(did) = xml_attr(def_el.attrs_raw, "Id") {
                    manifest_id = Some(did);
                }
                if let Some(dname) = xml_attr(def_el.attrs_raw, "DisplayName") {
                    manifest_title = Some(dname);
                }
                if let Some(sz_el) = find_descendant_element(def_el.inner_raw, "Size", 6) {
                    if let Some(sname) = xml_attr(sz_el.attrs_raw, "Name") {
                        default_size = WidgetSizeClass::parse(&sname);
                    }
                }
            }
        } else if trimmed.starts_with('{') {
            if let Some(jv) = parse_json_root(trimmed) {
                if ends_ci(fname, "data.json") {
                    ext_data_json = Some(jv);
                } else if jv
                    .get("type")
                    .and_then(JsonVal::as_str)
                    .map(|t| t.eq_ignore_ascii_case("AdaptiveCard"))
                    .unwrap_or(false)
                    || jv.get("template").is_some()
                    || jv.get("card").is_some()
                {
                    card_json = Some(jv);
                } else if ext_data_json.is_none() {
                    ext_data_json = Some(jv);
                }
            }
        }
    }

    let root = card_json.ok_or(WidgetCompatError::MalformedManifest)?;
    if let Some(id_s) = root.get("id").and_then(JsonVal::as_str) {
        if manifest_id.is_none() && !id_s.is_empty() {
            manifest_id = Some(String::from(id_s));
        }
    }
    if let Some(t_s) = root
        .get("displayName")
        .or_else(|| root.get("title"))
        .and_then(JsonVal::as_str)
    {
        if manifest_title.is_none() && !t_s.is_empty() {
            manifest_title = Some(String::from(t_s));
        }
    }
    if let Some(v_s) = root.get("widgetVersion").and_then(JsonVal::as_str) {
        manifest_ver = String::from(v_s);
    }
    if let Some(sz_s) = root.get("defaultSize").and_then(JsonVal::as_str) {
        default_size = WidgetSizeClass::parse(sz_s);
    }
    if let Some(tn_s) = root
        .get("tint")
        .or_else(|| root.get("accentColor"))
        .and_then(JsonVal::as_str)
    {
        tint = WidgetTint::parse(tn_s);
    }

    let inline_data = root.get("$data").or_else(|| root.get("data"));
    let eff_data = inline_data.or(ext_data_json.as_ref());

    let card_obj = root
        .get("template")
        .or_else(|| root.get("card"))
        .unwrap_or(&root);
    let body = card_obj
        .get("body")
        .and_then(JsonVal::as_array)
        .ok_or(WidgetCompatError::NoRenderableContent)?;

    let has_explicit_title = manifest_title.is_some();
    let mut promoted_title: Option<String> = None;
    let mut nodes = Vec::new();
    collect_adaptive_card_body(
        body,
        eff_data,
        &mut promoted_title,
        has_explicit_title,
        body.len(),
        &mut nodes,
    );

    if nodes.is_empty() {
        if let Some(fb) = card_obj.get("fallbackText").and_then(JsonVal::as_str) {
            let resolved = apply_adaptive_card_data_template(fb, eff_data);
            if !resolved.is_empty() {
                nodes.push(WidgetNodeTpl::Text {
                    scale: 1,
                    tone: WidgetTextTone::PrimaryWhite,
                    template: resolved,
                });
            }
        }
    }
    if nodes.is_empty() {
        return Err(WidgetCompatError::NoRenderableContent);
    }

    let stem = stem_from_path(source_path);
    let id = manifest_id.unwrap_or_else(|| format!("win11.widget.{}", sanitize_id_part(stem)));
    let title_default = manifest_title
        .or(promoted_title)
        .unwrap_or_else(|| String::from(stem));
    let icon = root
        .get("icon")
        .and_then(JsonVal::as_str)
        .map(parse_widget_icon)
        .unwrap_or_else(|| infer_icon_from_title_or_id(&title_default, &id));

    Ok(LiberateWidgetDef {
        id,
        version: manifest_ver,
        author: manifest_author,
        source_path: String::from(source_path),
        origin: WidgetOrigin::Win11Widget,
        surfaces: SURFACE_ALL,
        default_size,
        icon,
        tint,
        title_default,
        title_zh_hk: root
            .get("title.zh_hk")
            .and_then(JsonVal::as_str)
            .map(String::from),
        title_zh_cn: root
            .get("title.zh_cn")
            .and_then(JsonVal::as_str)
            .map(String::from),
        title_ja_jp: None,
        title_ko_kr: None,
        lock_line1_tpl: None,
        lock_line2_tpl: None,
        nodes,
    })
}

// =========================================================================
// 共用安全 HTML 面板宣告式節點萃取器（供 Windows .gadget 與 macOS Dashboard .wdgt 共用）
// =========================================================================

fn parse_css_px_prop(style: &str, prop_name: &str) -> Option<u32> {
    for decl in style.split(';') {
        let Some((k, v)) = decl.split_once(':') else {
            continue;
        };
        if k.trim().eq_ignore_ascii_case(prop_name) {
            let digits: String = v.chars().filter(|c| c.is_ascii_digit()).collect();
            if let Ok(px) = digits.parse::<u32>() {
                if px > 0 {
                    return Some(px);
                }
            }
        }
    }
    None
}

fn size_class_from_pixel_dims(w: u32, h: u32) -> WidgetSizeClass {
    if w <= 220 && h <= 145 {
        WidgetSizeClass::Small
    } else if w > 310 && h > 180 {
        WidgetSizeClass::Large
    } else if w > 300 {
        WidgetSizeClass::Wide
    } else {
        WidgetSizeClass::Medium
    }
}

fn extract_html_widget_nodes(html: &str, nodes: &mut Vec<WidgetNodeTpl>) -> Option<(u32, u32)> {
    let mut dims: Option<(u32, u32)> = None;
    let body_src = if let Some(body_el) = find_descendant_element(html, "body", 4) {
        if let Some(st) = xml_attr(body_el.attrs_raw, "style") {
            if let (Some(w), Some(h)) = (
                parse_css_px_prop(&st, "width"),
                parse_css_px_prop(&st, "height"),
            ) {
                dims = Some((w, h));
            }
        }
        body_el.inner_raw
    } else {
        html
    };

    fn walk_html_block(block: &str, nodes: &mut Vec<WidgetNodeTpl>, depth: u8) {
        if depth == 0 || nodes.len() >= MAX_WIDGET_NODES {
            return;
        }
        let mut cur = 0usize;
        while let Some(el) = next_xml_element(block, &mut cur) {
            if nodes.len() >= MAX_WIDGET_NODES {
                break;
            }
            let tag = el.local_name;
            if tag.eq_ignore_ascii_case("head")
                || tag.eq_ignore_ascii_case("style")
                || tag.eq_ignore_ascii_case("script")
            {
                continue;
            }
            if tag.eq_ignore_ascii_case("hr") {
                nodes.push(WidgetNodeTpl::Divider);
                continue;
            }
            if tag.eq_ignore_ascii_case("meter") || tag.eq_ignore_ascii_case("progress") {
                let val = xml_attr(el.attrs_raw, "value").unwrap_or_else(|| String::from("0"));
                let max_s = xml_attr(el.attrs_raw, "max");
                let pct = normalize_percentage_str(&val, max_s.as_deref());
                let mut lbl = strip_all_xml_tags(el.inner_raw);
                if lbl.is_empty() {
                    lbl = xml_attr(el.attrs_raw, "title")
                        .or_else(|| xml_attr(el.attrs_raw, "aria-label"))
                        .unwrap_or_else(|| String::from("Level"));
                }
                nodes.push(WidgetNodeTpl::ProgressBar {
                    label_tpl: normalize_cross_platform_tokens(&lbl),
                    pct_tpl: pct,
                });
                continue;
            }
            if tag.eq_ignore_ascii_case("h1")
                || tag.eq_ignore_ascii_case("h2")
                || tag.eq_ignore_ascii_case("h3")
            {
                let txt = normalize_cross_platform_tokens(&strip_all_xml_tags(el.inner_raw));
                if !txt.is_empty() {
                    nodes.push(WidgetNodeTpl::Text {
                        scale: if tag.eq_ignore_ascii_case("h1") { 2 } else { 1 },
                        tone: WidgetTextTone::PrimaryWhite,
                        template: txt,
                    });
                }
                continue;
            }

            // 檢查是否為雙欄鍵值列：<div/tr/li> 內含兩個直屬 <span/td/strong>
            let mut child_cur = 0usize;
            let mut leaf_spans: Vec<String> = Vec::new();
            let mut has_complex_child = false;
            while let Some(ch_el) = next_xml_element(el.inner_raw, &mut child_cur) {
                let ct = ch_el.local_name;
                if ct.eq_ignore_ascii_case("span")
                    || ct.eq_ignore_ascii_case("td")
                    || ct.eq_ignore_ascii_case("th")
                    || ct.eq_ignore_ascii_case("strong")
                    || ct.eq_ignore_ascii_case("b")
                {
                    let t = normalize_cross_platform_tokens(&strip_all_xml_tags(ch_el.inner_raw));
                    if !t.is_empty() {
                        leaf_spans.push(t);
                    }
                } else {
                    has_complex_child = true;
                }
            }

            if !has_complex_child && leaf_spans.len() == 2 {
                nodes.push(WidgetNodeTpl::FactRow {
                    label_tpl: leaf_spans[0].clone(),
                    value_tpl: leaf_spans[1].clone(),
                });
                continue;
            }

            if has_complex_child
                && (tag.eq_ignore_ascii_case("div")
                    || tag.eq_ignore_ascii_case("section")
                    || tag.eq_ignore_ascii_case("main")
                    || tag.eq_ignore_ascii_case("table")
                    || tag.eq_ignore_ascii_case("tbody")
                    || tag.eq_ignore_ascii_case("ul"))
            {
                walk_html_block(el.inner_raw, nodes, depth - 1);
                continue;
            }

            let cls = xml_attr(el.attrs_raw, "class").unwrap_or_default();
            let txt = normalize_cross_platform_tokens(&strip_all_xml_tags(el.inner_raw));
            if txt.is_empty() {
                continue;
            }
            if contains_ci(&cls, "pill") || contains_ci(&cls, "badge") || contains_ci(&cls, "tag") {
                nodes.push(WidgetNodeTpl::StatusPill { text_tpl: txt });
            } else if let Some((k, v)) = txt.split_once(": ") {
                if !k.is_empty() && !v.is_empty() && k.len() <= 24 {
                    nodes.push(WidgetNodeTpl::FactRow {
                        label_tpl: String::from(k.trim()),
                        value_tpl: String::from(v.trim()),
                    });
                } else {
                    nodes.push(WidgetNodeTpl::Text {
                        scale: 1,
                        tone: WidgetTextTone::SoftCream,
                        template: txt,
                    });
                }
            } else {
                nodes.push(WidgetNodeTpl::Text {
                    scale: 1,
                    tone: if contains_ci(&cls, "muted") || contains_ci(&cls, "sub") {
                        WidgetTextTone::MutedMist
                    } else {
                        WidgetTextTone::SoftCream
                    },
                    template: txt,
                });
            }
        }
    }

    walk_html_block(body_src, nodes, 4);

    // 若純 JS 驅動之 .gadget / .wdgt 在 <body> 僅留空白 DOM 容器，自動掃描腳本中之安全系統 API 引用合成即時節點
    if nodes.is_empty() {
        if contains_ci(html, "System.Machine") {
            nodes.push(WidgetNodeTpl::ColumnPair {
                left_tpl: String::from("${sys.arch}"),
                right_tpl: String::from("${sys.firmware}"),
            });
        }
        if contains_ci(html, "System.Time") {
            nodes.push(WidgetNodeTpl::FactRow {
                label_tpl: String::from("Clock"),
                value_tpl: String::from("${sys.clock_time}"),
            });
        }
        if contains_ci(html, "System.Network") {
            nodes.push(WidgetNodeTpl::StatusPill {
                text_tpl: String::from("${net.primary_status}"),
            });
        }
        if contains_ci(html, "System.Sound") && nodes.len() < MAX_WIDGET_NODES {
            nodes.push(WidgetNodeTpl::ProgressBar {
                label_tpl: String::from("Audio"),
                pct_tpl: String::from("${audio.volume_pct}"),
            });
        }
    }

    dims
}

// =========================================================================
// 2. Windows Vista / 7 Sidebar `.gadget` 轉接器
// =========================================================================

pub fn parse_win_gadget_bundle(
    source_path: &str,
    files: &[(&str, &str)],
) -> Result<LiberateWidgetDef, WidgetCompatError> {
    let mut main_xml: Option<&str> = None;
    let mut zh_hk_xml: Option<&str> = None;
    let mut zh_cn_xml: Option<&str> = None;

    for &(fname, content) in files {
        let t = strip_bom(content).trim();
        if ends_ci(fname, "gadget.xml") || (ends_ci(fname, ".gadget") && contains_ci(t, "<gadget"))
        {
            if contains_ci(fname, "zh-hk") || contains_ci(fname, "zh-tw") {
                zh_hk_xml = Some(t);
            } else if contains_ci(fname, "zh-cn") {
                zh_cn_xml = Some(t);
            } else if main_xml.is_none() {
                main_xml = Some(t);
            }
        }
    }
    let gxml = main_xml
        .or(zh_hk_xml)
        .or(zh_cn_xml)
        .ok_or(WidgetCompatError::MalformedManifest)?;
    let gadget_el =
        find_descendant_element(gxml, "gadget", 2).ok_or(WidgetCompatError::MalformedManifest)?;

    let extract_gadget_name = |xml_src: &str| -> Option<String> {
        let gel = find_descendant_element(xml_src, "gadget", 2)?;
        let nel = find_descendant_element(gel.inner_raw, "name", 2)?;
        let s = collapse_ws(nel.inner_raw);
        if s.is_empty() { None } else { Some(s) }
    };

    let stem = stem_from_path(source_path);
    let title_default = extract_gadget_name(gxml).unwrap_or_else(|| String::from(stem));
    let title_zh_hk = zh_hk_xml.and_then(extract_gadget_name);
    let title_zh_cn = zh_cn_xml.and_then(extract_gadget_name);

    let ns = find_descendant_element(gadget_el.inner_raw, "namespace", 2)
        .map(|e| collapse_ws(e.inner_raw))
        .unwrap_or_else(|| String::from("sidebar"));
    let version = find_descendant_element(gadget_el.inner_raw, "version", 2)
        .map(|e| collapse_ws(e.inner_raw))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| String::from("1.0"));
    let author = find_descendant_element(gadget_el.inner_raw, "author", 2)
        .and_then(|e| xml_attr(e.attrs_raw, "name").or_else(|| Some(collapse_ws(e.inner_raw))))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| String::from("Windows Sidebar Gadget"));
    let desc = find_descendant_element(gadget_el.inner_raw, "description", 2)
        .map(|e| normalize_cross_platform_tokens(&collapse_ws(e.inner_raw)))
        .unwrap_or_default();
    let html_src_name = find_descendant_element(gadget_el.inner_raw, "base", 4)
        .and_then(|e| xml_attr(e.attrs_raw, "src"));

    let mut nodes = Vec::new();
    let mut default_size = WidgetSizeClass::Medium;

    // 尋找對應 HTML 面板檔案或單檔內嵌 <html>/<body>
    let mut matched_html: Option<&str> = None;
    if let Some(ref want_html) = html_src_name {
        for &(fname, content) in files {
            if ends_ci(fname, want_html.as_str()) {
                matched_html = Some(strip_bom(content));
                break;
            }
        }
    }
    if matched_html.is_none() {
        for &(fname, content) in files {
            if ends_ci(fname, ".html") || ends_ci(fname, ".htm") {
                matched_html = Some(strip_bom(content));
                break;
            }
        }
    }
    if let Some(hsrc) = matched_html {
        if let Some((w, h)) = extract_html_widget_nodes(hsrc, &mut nodes) {
            default_size = size_class_from_pixel_dims(w, h);
        }
    } else if contains_ci(gadget_el.inner_raw, "<body") || contains_ci(gadget_el.inner_raw, "<html")
    {
        if let Some((w, h)) = extract_html_widget_nodes(gadget_el.inner_raw, &mut nodes) {
            default_size = size_class_from_pixel_dims(w, h);
        }
    }

    if nodes.is_empty() && !desc.is_empty() {
        nodes.push(WidgetNodeTpl::Text {
            scale: 1,
            tone: WidgetTextTone::SoftCream,
            template: desc,
        });
    }
    if nodes.is_empty() {
        return Err(WidgetCompatError::NoRenderableContent);
    }

    let id = format!(
        "win.gadget.{}.{}",
        sanitize_id_part(&ns),
        sanitize_id_part(&title_default)
    );
    let icon = infer_icon_from_title_or_id(&title_default, &id);

    Ok(LiberateWidgetDef {
        id,
        version,
        author,
        source_path: String::from(source_path),
        origin: WidgetOrigin::WinGadget,
        surfaces: SURFACE_ALL,
        default_size,
        icon,
        tint: WidgetTint::Ocean,
        title_default,
        title_zh_hk,
        title_zh_cn,
        title_ja_jp: None,
        title_ko_kr: None,
        lock_line1_tpl: None,
        lock_line2_tpl: None,
        nodes,
    })
}

// =========================================================================
// 3. Android `AppWidget` XML 轉接器（appwidget-provider + strings.xml + RemoteViews）
// =========================================================================

fn parse_android_dp_or_sp(s: &str) -> Option<u32> {
    let digits: String = s.chars().filter(|c| c.is_ascii_digit()).collect();
    digits.parse::<u32>().ok()
}

fn resolve_android_str_ref(raw: &str, strings_table: &[(String, String)]) -> String {
    let trimmed = raw.trim();
    if let Some(key) = trimmed.strip_prefix("@string/") {
        if let Some((_, val)) = strings_table.iter().find(|(k, _)| k == key) {
            return normalize_cross_platform_tokens(val);
        }
    }
    normalize_cross_platform_tokens(trimmed)
}

fn walk_android_remote_views(
    xml: &str,
    strings_table: &[(String, String)],
    nodes: &mut Vec<WidgetNodeTpl>,
    depth: u8,
) {
    if depth == 0 || nodes.len() >= MAX_WIDGET_NODES {
        return;
    }
    let mut cur = 0usize;
    while let Some(el) = next_xml_element(xml, &mut cur) {
        if nodes.len() >= MAX_WIDGET_NODES {
            break;
        }
        let tag = el.local_name;
        if tag.eq_ignore_ascii_case("appwidget-provider") || tag.eq_ignore_ascii_case("resources") {
            continue;
        }
        if tag.eq_ignore_ascii_case("TextClock")
            || tag.eq_ignore_ascii_case("DigitalClock")
            || tag.eq_ignore_ascii_case("Chronometer")
        {
            nodes.push(WidgetNodeTpl::ColumnPair {
                left_tpl: String::from("${sys.clock_time}"),
                right_tpl: String::from("${sys.clock_date}"),
            });
            continue;
        }
        if tag.eq_ignore_ascii_case("ProgressBar") {
            let prog = xml_attr(el.attrs_raw, "progress").unwrap_or_else(|| String::from("0"));
            let max_s = xml_attr(el.attrs_raw, "max");
            let lbl_raw = xml_attr(el.attrs_raw, "contentDescription")
                .or_else(|| xml_attr(el.attrs_raw, "text"))
                .unwrap_or_else(|| String::from("Progress"));
            let lbl = resolve_android_str_ref(&lbl_raw, strings_table);
            let pct = normalize_percentage_str(
                &resolve_android_str_ref(&prog, strings_table),
                max_s.as_deref(),
            );
            nodes.push(WidgetNodeTpl::ProgressBar {
                label_tpl: lbl,
                pct_tpl: pct,
            });
            continue;
        }
        if tag.eq_ignore_ascii_case("Button") {
            if let Some(t) = xml_attr(el.attrs_raw, "text") {
                let resolved = resolve_android_str_ref(&t, strings_table);
                if !resolved.is_empty() {
                    nodes.push(WidgetNodeTpl::StatusPill { text_tpl: resolved });
                }
            }
            continue;
        }
        if tag.eq_ignore_ascii_case("TextView") {
            if let Some(t) = xml_attr(el.attrs_raw, "text") {
                let resolved = resolve_android_str_ref(&t, strings_table);
                if !resolved.is_empty() {
                    let sp = xml_attr(el.attrs_raw, "textSize")
                        .and_then(|s| parse_android_dp_or_sp(&s))
                        .unwrap_or(14);
                    nodes.push(WidgetNodeTpl::Text {
                        scale: if sp >= 20 { 2 } else { 1 },
                        tone: if sp <= 12 {
                            WidgetTextTone::MutedMist
                        } else {
                            WidgetTextTone::PrimaryWhite
                        },
                        template: resolved,
                    });
                }
            }
            continue;
        }

        // 水平 LinearLayout 若剛好包含兩個 TextView，直接轉譯為 FactRow 雙欄列
        let orient = xml_attr(el.attrs_raw, "orientation").unwrap_or_default();
        if tag.eq_ignore_ascii_case("LinearLayout") && orient.eq_ignore_ascii_case("horizontal") {
            let mut sub_cur = 0usize;
            let mut tv_texts = Vec::new();
            let mut only_tv = true;
            while let Some(sub) = next_xml_element(el.inner_raw, &mut sub_cur) {
                if sub.local_name.eq_ignore_ascii_case("TextView") {
                    if let Some(t) = xml_attr(sub.attrs_raw, "text") {
                        let r = resolve_android_str_ref(&t, strings_table);
                        if !r.is_empty() {
                            tv_texts.push(r);
                        }
                    }
                } else {
                    only_tv = false;
                }
            }
            if only_tv && tv_texts.len() == 2 {
                nodes.push(WidgetNodeTpl::FactRow {
                    label_tpl: tv_texts[0].clone(),
                    value_tpl: tv_texts[1].clone(),
                });
                continue;
            }
        }

        if !el.inner_raw.is_empty() {
            walk_android_remote_views(el.inner_raw, strings_table, nodes, depth - 1);
        }
    }
}

pub fn parse_android_appwidget_bundle(
    source_path: &str,
    files: &[(&str, &str)],
) -> Result<LiberateWidgetDef, WidgetCompatError> {
    let mut strings_table: Vec<(String, String)> = Vec::new();
    let mut provider_xml: Option<&str> = None;
    let mut layout_candidates: Vec<(&str, &str)> = Vec::new();

    for &(fname, content) in files {
        let t = strip_bom(content).trim();
        if !t.starts_with('<') {
            continue;
        }
        if contains_ci(t, "<resources") && contains_ci(t, "<string") {
            if let Some(res_el) = find_descendant_element(t, "resources", 2) {
                let mut cur = 0usize;
                while let Some(sel) = next_xml_element(res_el.inner_raw, &mut cur) {
                    if sel.local_name.eq_ignore_ascii_case("string") {
                        if let Some(k) = xml_attr(sel.attrs_raw, "name") {
                            strings_table.push((k, collapse_ws(sel.inner_raw)));
                        }
                    }
                }
            }
        }
        if contains_ci(t, "<appwidget-provider") {
            provider_xml = Some(t);
        }
        if contains_ci(t, "LinearLayout")
            || contains_ci(t, "RelativeLayout")
            || contains_ci(t, "FrameLayout")
            || contains_ci(t, "TextView")
            || contains_ci(t, "TextClock")
        {
            layout_candidates.push((fname, t));
        }
    }

    let stem = stem_from_path(source_path);
    let mut title_default = String::from(stem);
    let mut surfaces = SURFACE_ALL;
    let mut default_size = WidgetSizeClass::Medium;
    let mut want_layout_stem: Option<String> = None;

    if let Some(pxml) = provider_xml {
        if let Some(pel) = find_descendant_element(pxml, "appwidget-provider", 3) {
            if let Some(lbl) = xml_attr(pel.attrs_raw, "label")
                .or_else(|| xml_attr(pel.attrs_raw, "description"))
            {
                let r = resolve_android_str_ref(&lbl, &strings_table);
                if !r.is_empty() {
                    title_default = r;
                }
            }
            if let Some(cat) = xml_attr(pel.attrs_raw, "widgetCategory") {
                let has_home = contains_ci(&cat, "home_screen");
                let has_keyguard = contains_ci(&cat, "keyguard");
                surfaces = match (has_home, has_keyguard) {
                    (true, true) => SURFACE_ALL,
                    (false, true) => SURFACE_LOCK_SCREEN,
                    (true, false) => SURFACE_DESKTOP | SURFACE_START_MENU,
                    (false, false) => SURFACE_ALL,
                };
            }
            let min_w = xml_attr(pel.attrs_raw, "minWidth")
                .and_then(|s| parse_android_dp_or_sp(&s))
                .or_else(|| {
                    xml_attr(pel.attrs_raw, "targetCellWidth")
                        .and_then(|s| s.parse::<u32>().ok())
                        .map(|cells| cells * 70)
                })
                .unwrap_or(180);
            let min_h = xml_attr(pel.attrs_raw, "minHeight")
                .and_then(|s| parse_android_dp_or_sp(&s))
                .or_else(|| {
                    xml_attr(pel.attrs_raw, "targetCellHeight")
                        .and_then(|s| s.parse::<u32>().ok())
                        .map(|cells| cells * 70)
                })
                .unwrap_or(110);
            default_size = if min_w <= 130 && min_h <= 130 {
                WidgetSizeClass::Small
            } else if min_w > 240 && min_h > 160 {
                WidgetSizeClass::Large
            } else if min_w > 240 {
                WidgetSizeClass::Wide
            } else {
                WidgetSizeClass::Medium
            };

            if let Some(init_l) = xml_attr(pel.attrs_raw, "initialLayout") {
                let lstem = init_l.rsplit('/').next().unwrap_or(init_l.as_str());
                if !lstem.is_empty() {
                    want_layout_stem = Some(String::from(lstem));
                }
            }
        }
    } else if layout_candidates.is_empty() {
        return Err(WidgetCompatError::UnrecognizedFormat);
    }

    let mut chosen_layout: Option<&str> = None;
    if let Some(ref wstem) = want_layout_stem {
        let want_xml = format!("{}.xml", wstem);
        for &(fname, lxml) in &layout_candidates {
            if ends_ci(fname, &want_xml) {
                chosen_layout = Some(lxml);
                break;
            }
        }
    }
    if chosen_layout.is_none() {
        chosen_layout = layout_candidates.first().map(|&(_, l)| l);
    }

    let mut nodes = Vec::new();
    if let Some(lxml) = chosen_layout {
        walk_android_remote_views(lxml, &strings_table, &mut nodes, 5);
    }
    if nodes.is_empty() {
        if provider_xml.is_some() {
            nodes.push(WidgetNodeTpl::Text {
                scale: 1,
                tone: WidgetTextTone::SoftCream,
                template: title_default.clone(),
            });
        } else {
            return Err(WidgetCompatError::NoRenderableContent);
        }
    }

    let id = format!("android.appwidget.{}", sanitize_id_part(stem));
    let icon = infer_icon_from_title_or_id(&title_default, &id);

    Ok(LiberateWidgetDef {
        id,
        version: String::from("1.0"),
        author: String::from("Android AppWidget Provider"),
        source_path: String::from(source_path),
        origin: WidgetOrigin::AndroidAppWidget,
        surfaces,
        default_size,
        icon,
        tint: WidgetTint::Forest,
        title_default,
        title_zh_hk: None,
        title_zh_cn: None,
        title_ja_jp: None,
        title_ko_kr: None,
        lock_line1_tpl: None,
        lock_line2_tpl: None,
        nodes,
    })
}

// =========================================================================
// 4. macOS Dashboard `.wdgt` 轉接器（Info.plist + MainHTML）
// =========================================================================

pub fn parse_macos_dashboard_bundle(
    source_path: &str,
    files: &[(&str, &str)],
) -> Result<LiberateWidgetDef, WidgetCompatError> {
    let mut plist_src: Option<&str> = None;
    for &(fname, content) in files {
        let t = strip_bom(content).trim();
        if (ends_ci(fname, ".plist") || ends_ci(fname, ".wdgt")) && contains_ci(t, "<plist") {
            plist_src = Some(t);
            break;
        }
    }
    let plist = plist_src.ok_or(WidgetCompatError::MalformedManifest)?;

    let stem = stem_from_path(source_path);
    let id = plist_get_string(plist, "CFBundleIdentifier")
        .unwrap_or_else(|| format!("com.apple.dashboard.{}", sanitize_id_part(stem)));
    let title_default = plist_get_string(plist, "CFBundleDisplayName")
        .or_else(|| plist_get_string(plist, "CFBundleName"))
        .unwrap_or_else(|| String::from(stem));
    let version = plist_get_string(plist, "CFBundleShortVersionString")
        .or_else(|| plist_get_string(plist, "CFBundleVersion"))
        .unwrap_or_else(|| String::from("1.0"));
    let main_html_name = plist_get_string(plist, "MainHTML");
    let w = plist_get_u32(plist, "Width").unwrap_or(280);
    let h = plist_get_u32(plist, "Height").unwrap_or(150);
    let mut default_size = size_class_from_pixel_dims(w, h);

    let mut matched_html: Option<&str> = None;
    if let Some(ref want) = main_html_name {
        for &(fname, content) in files {
            if ends_ci(fname, want.as_str()) {
                matched_html = Some(strip_bom(content));
                break;
            }
        }
    }
    if matched_html.is_none() {
        for &(fname, content) in files {
            if ends_ci(fname, ".html") || ends_ci(fname, ".htm") {
                matched_html = Some(strip_bom(content));
                break;
            }
        }
    }

    let mut nodes = Vec::new();
    if let Some(hsrc) = matched_html {
        if let Some((bw, bh)) = extract_html_widget_nodes(hsrc, &mut nodes) {
            default_size = size_class_from_pixel_dims(bw, bh);
        }
    }
    if nodes.is_empty() {
        if let Some(summary) = plist_get_string(plist, "NSHumanReadableCopyright")
            .or_else(|| plist_get_string(plist, "CFBundleGetInfoString"))
        {
            nodes.push(WidgetNodeTpl::Text {
                scale: 1,
                tone: WidgetTextTone::SoftCream,
                template: normalize_cross_platform_tokens(&summary),
            });
        } else {
            nodes.push(WidgetNodeTpl::FactRow {
                label_tpl: String::from("Bundle"),
                value_tpl: id.clone(),
            });
        }
    }

    let icon = infer_icon_from_title_or_id(&title_default, &id);
    Ok(LiberateWidgetDef {
        id,
        version,
        author: String::from("macOS Dashboard .wdgt"),
        source_path: String::from(source_path),
        origin: WidgetOrigin::MacDashboard,
        surfaces: SURFACE_ALL,
        default_size,
        icon,
        tint: WidgetTint::Primary,
        title_default,
        title_zh_hk: None,
        title_zh_cn: None,
        title_ja_jp: None,
        title_ko_kr: None,
        lock_line1_tpl: None,
        lock_line2_tpl: None,
        nodes,
    })
}

// =========================================================================
// 5. macOS / iPadOS / iOS `WidgetKit` 轉接器（Info.plist + JSON / SwiftUI 宣告式語法）
// =========================================================================

fn map_widgetkit_families(families: &[String]) -> (u8, WidgetSizeClass) {
    if families.is_empty() {
        return (SURFACE_ALL, WidgetSizeClass::Medium);
    }
    let mut surfaces = 0u8;
    let mut chosen_size: Option<WidgetSizeClass> = None;

    for fam in families {
        if contains_ci(fam, "accessoryRectangular")
            || contains_ci(fam, "accessoryInline")
            || contains_ci(fam, "accessoryCircular")
        {
            surfaces |= SURFACE_LOCK_SCREEN;
            if chosen_size.is_none() {
                chosen_size = Some(WidgetSizeClass::LockCompact);
            }
        } else if contains_ci(fam, "systemSmall") {
            surfaces |= SURFACE_DESKTOP | SURFACE_START_MENU;
            if chosen_size.is_none() || chosen_size == Some(WidgetSizeClass::LockCompact) {
                chosen_size = Some(WidgetSizeClass::Small);
            }
        } else if contains_ci(fam, "systemMedium") {
            surfaces |= SURFACE_DESKTOP | SURFACE_START_MENU;
            chosen_size = Some(WidgetSizeClass::Medium);
        } else if contains_ci(fam, "systemLarge") || contains_ci(fam, "systemExtraLarge") {
            surfaces |= SURFACE_DESKTOP | SURFACE_START_MENU;
            if chosen_size != Some(WidgetSizeClass::Medium) {
                chosen_size = Some(WidgetSizeClass::Large);
            }
        }
    }

    let eff_surfaces = if surfaces == 0 { SURFACE_ALL } else { surfaces };
    (eff_surfaces, chosen_size.unwrap_or(WidgetSizeClass::Medium))
}

fn find_balanced_block(src: &str, open_idx: usize, open_ch: u8, close_ch: u8) -> Option<usize> {
    let b = src.as_bytes();
    if open_idx >= b.len() || b[open_idx] != open_ch {
        return None;
    }
    let mut depth = 0usize;
    let mut in_str = false;
    let mut i = open_idx;
    while i < b.len() {
        let c = b[i];
        if in_str {
            if c == b'\\' {
                i += 2;
                continue;
            }
            if c == b'"' {
                in_str = false;
            }
        } else if c == b'"' {
            in_str = true;
        } else if c == open_ch {
            depth += 1;
        } else if c == close_ch {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn extract_quoted_literals(segment: &str) -> Vec<String> {
    let mut out = Vec::new();
    let b = segment.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'"' {
            if let Some(s) = parse_json_string(segment, &mut i) {
                out.push(s);
                continue;
            }
        }
        i += 1;
    }
    out
}

fn extract_swift_call_first_str(src: &str, marker: &str) -> Option<String> {
    let pos = src.find(marker)?;
    let after = &src[pos + marker.len()..];
    let open_p = after.find('(')?;
    let close_p = find_balanced_block(after, open_p, b'(', b')')?;
    extract_quoted_literals(&after[open_p..=close_p]).into_iter().next()
}

fn parse_swiftui_widgetkit_views(src: &str, nodes: &mut Vec<WidgetNodeTpl>) {
    let bytes = src.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && nodes.len() < MAX_WIDGET_NODES {
        let rest = &src[i..];

        // 跳過單行註解
        if rest.starts_with("//") {
            if let Some(nl) = rest.find('\n') {
                i += nl + 1;
                continue;
            } else {
                break;
            }
        }

        if rest.starts_with("HStack") {
            let after_kw = i + "HStack".len();
            if let Some(rel_brace) = src[after_kw..].find('{') {
                let b_open = after_kw + rel_brace;
                if rel_brace < 40 {
                    if let Some(b_close) = find_balanced_block(src, b_open, b'{', b'}') {
                        let lits = extract_quoted_literals(&src[b_open..=b_close]);
                        if lits.len() >= 2 {
                            nodes.push(WidgetNodeTpl::ColumnPair {
                                left_tpl: normalize_cross_platform_tokens(&lits[0]),
                                right_tpl: normalize_cross_platform_tokens(&lits[1]),
                            });
                        } else if lits.len() == 1 {
                            nodes.push(WidgetNodeTpl::Text {
                                scale: 1,
                                tone: WidgetTextTone::PrimaryWhite,
                                template: normalize_cross_platform_tokens(&lits[0]),
                            });
                        }
                        i = b_close + 1;
                        continue;
                    }
                }
            }
        }

        if rest.starts_with("LabeledContent(") {
            let open_p = i + "LabeledContent".len();
            if let Some(close_p) = find_balanced_block(src, open_p, b'(', b')') {
                let lits = extract_quoted_literals(&src[open_p..=close_p]);
                if lits.len() >= 2 {
                    nodes.push(WidgetNodeTpl::FactRow {
                        label_tpl: normalize_cross_platform_tokens(&lits[0]),
                        value_tpl: normalize_cross_platform_tokens(&lits[1]),
                    });
                }
                i = close_p + 1;
                continue;
            }
        }

        if rest.starts_with("Gauge(") || rest.starts_with("ProgressView(") {
            let kw_len = if rest.starts_with("Gauge(") {
                "Gauge".len()
            } else {
                "ProgressView".len()
            };
            let open_p = i + kw_len;
            if let Some(close_p) = find_balanced_block(src, open_p, b'(', b')') {
                let args_str = &src[open_p + 1..close_p];
                let arg_lits = extract_quoted_literals(args_str);

                // 提取 value: <num or "${...}"> 與可選 total: <num>
                let mut val_s = String::from("0");
                let mut total_s: Option<String> = None;
                if let Some(vp) = args_str.find("value:") {
                    let va = args_str[vp + 6..].trim_start();
                    if va.starts_with('"') {
                        let mut qi = 0usize;
                        if let Some(qs) = parse_json_string(va, &mut qi) {
                            val_s = qs;
                        }
                    } else {
                        let tok: String = va
                            .chars()
                            .take_while(|c| c.is_ascii_digit() || *c == '.')
                            .collect();
                        if !tok.is_empty() {
                            val_s = tok;
                        }
                    }
                }
                if let Some(tp) = args_str.find("total:") {
                    let ta = args_str[tp + 6..].trim_start();
                    let tok: String = ta
                        .chars()
                        .take_while(|c| c.is_ascii_digit() || *c == '.')
                        .collect();
                    if !tok.is_empty() {
                        total_s = Some(tok);
                    }
                }

                let mut next_i = close_p + 1;
                let mut label_s = arg_lits.first().cloned().unwrap_or_default();
                let tail_trim = src[next_i..].trim_start();
                if tail_trim.starts_with('{') {
                    let b_open = src.len() - tail_trim.len();
                    if let Some(b_close) = find_balanced_block(src, b_open, b'{', b'}') {
                        let body_lits = extract_quoted_literals(&src[b_open..=b_close]);
                        if let Some(first_lbl) = body_lits.first() {
                            label_s = first_lbl.clone();
                        }
                        next_i = b_close + 1;
                    }
                }
                if label_s.is_empty() {
                    label_s = String::from("Gauge");
                }
                let pct = normalize_percentage_str(&val_s, total_s.as_deref());
                nodes.push(WidgetNodeTpl::ProgressBar {
                    label_tpl: normalize_cross_platform_tokens(&label_s),
                    pct_tpl: pct,
                });
                i = next_i;
                continue;
            }
        }

        if rest.starts_with("Divider()") {
            nodes.push(WidgetNodeTpl::Divider);
            i += "Divider()".len();
            continue;
        }

        if rest.starts_with("Text(") {
            let open_p = i + "Text".len();
            if let Some(close_p) = find_balanced_block(src, open_p, b'(', b')') {
                let lits = extract_quoted_literals(&src[open_p..=close_p]);
                if let Some(t) = lits.first() {
                    let mod_window_end = (close_p + 96).min(src.len());
                    let mut mw_end = mod_window_end;
                    while mw_end > close_p && !src.is_char_boundary(mw_end) {
                        mw_end -= 1;
                    }
                    let mods = &src[close_p + 1..mw_end];
                    let scale = if mods.contains(".title") || mods.contains(".headline") {
                        2
                    } else {
                        1
                    };
                    let tone = if mods.contains(".secondary") {
                        WidgetTextTone::MutedMist
                    } else {
                        WidgetTextTone::PrimaryWhite
                    };
                    nodes.push(WidgetNodeTpl::Text {
                        scale,
                        tone,
                        template: normalize_cross_platform_tokens(t),
                    });
                }
                i = close_p + 1;
                continue;
            }
        }

        let ch = rest.chars().next().unwrap_or(' ');
        i += ch.len_utf8();
    }
}

pub fn parse_apple_widgetkit_bundle(
    source_path: &str,
    files: &[(&str, &str)],
) -> Result<LiberateWidgetDef, WidgetCompatError> {
    let mut plist_src: Option<&str> = None;
    let mut json_root: Option<JsonVal> = None;
    let mut swift_src: Option<&str> = None;

    for &(fname, content) in files {
        let t = strip_bom(content).trim();
        if t.starts_with('<') && contains_ci(t, "<plist") {
            plist_src = Some(t);
        } else if t.starts_with('{') {
            if let Some(jv) = parse_json_root(t) {
                json_root = Some(jv);
            }
        } else if ends_ci(fname, ".widgetkit")
            || ends_ci(fname, ".swift")
            || contains_ci(t, "WidgetConfiguration")
            || contains_ci(t, "StaticConfiguration")
            || contains_ci(t, "supportedFamilies")
        {
            swift_src = Some(t);
        }
    }

    let stem = stem_from_path(source_path);
    let mut id = format!("apple.widgetkit.{}", sanitize_id_part(stem));
    let mut title_default = String::from(stem);
    let mut version = String::from("1.0");
    let mut families: Vec<String> = Vec::new();
    let mut tint = WidgetTint::Violet;
    let mut nodes = Vec::new();

    if let Some(pl) = plist_src {
        if let Some(bid) = plist_get_string(pl, "CFBundleIdentifier") {
            id = bid;
        }
        if let Some(dn) = plist_get_string(pl, "CFBundleDisplayName")
            .or_else(|| plist_get_string(pl, "CFBundleName"))
        {
            title_default = dn;
        }
        if let Some(ver) = plist_get_string(pl, "CFBundleShortVersionString") {
            version = ver;
        }
        families.extend(plist_get_string_array(pl, "WKSupportedFamilies"));
    }

    if let Some(ref jv) = json_root {
        if let Some(k) = jv.get("kind").or_else(|| jv.get("id")).and_then(JsonVal::as_str) {
            if !k.is_empty() {
                id = String::from(k);
            }
        }
        if let Some(dn) = jv
            .get("displayName")
            .or_else(|| jv.get("configurationDisplayName"))
            .or_else(|| jv.get("title"))
            .and_then(JsonVal::as_str)
        {
            if !dn.is_empty() {
                title_default = String::from(dn);
            }
        }
        if let Some(tn) = jv.get("tint").and_then(JsonVal::as_str) {
            tint = WidgetTint::parse(tn);
        }
        if let Some(farr) = jv.get("supportedFamilies").and_then(JsonVal::as_array) {
            for f in farr {
                if let Some(fs) = f.as_str() {
                    families.push(String::from(fs));
                }
            }
        }
        if let Some(varr) = jv
            .get("views")
            .or_else(|| jv.get("body"))
            .and_then(JsonVal::as_array)
        {
            let mut dummy_title = None;
            collect_adaptive_card_body(varr, jv.get("data"), &mut dummy_title, true, varr.len(), &mut nodes);
        }
    }

    if let Some(sw) = swift_src {
        if let Some(dn) = extract_swift_call_first_str(sw, ".configurationDisplayName") {
            title_default = dn;
        }
        if let Some(pos) = sw.find("let kind") {
            let line = sw[pos..].lines().next().unwrap_or("");
            if let Some(k) = extract_quoted_literals(line).into_iter().next() {
                if !k.is_empty() {
                    id = k;
                }
            }
        }
        if let Some(fpos) = sw.find(".supportedFamilies") {
            let after = &sw[fpos..];
            if let Some(op) = after.find('(') {
                if let Some(cp) = find_balanced_block(after, op, b'(', b')') {
                    let fam_blk = &after[op..=cp];
                    for cand in [
                        "systemSmall",
                        "systemMedium",
                        "systemLarge",
                        "systemExtraLarge",
                        "accessoryRectangular",
                        "accessoryInline",
                        "accessoryCircular",
                    ] {
                        if contains_ci(fam_blk, cand) {
                            families.push(String::from(cand));
                        }
                    }
                }
            }
        }
        parse_swiftui_widgetkit_views(sw, &mut nodes);
        if nodes.is_empty() {
            if let Some(desc) = extract_swift_call_first_str(sw, ".description") {
                nodes.push(WidgetNodeTpl::Text {
                    scale: 1,
                    tone: WidgetTextTone::SoftCream,
                    template: normalize_cross_platform_tokens(&desc),
                });
            }
        }
    }

    if nodes.is_empty() && plist_src.is_some() {
        nodes.push(WidgetNodeTpl::FactRow {
            label_tpl: String::from("WidgetKit"),
            value_tpl: id.clone(),
        });
    }
    if nodes.is_empty() {
        return Err(WidgetCompatError::NoRenderableContent);
    }

    let (surfaces, default_size) = map_widgetkit_families(&families);
    let icon = infer_icon_from_title_or_id(&title_default, &id);

    Ok(LiberateWidgetDef {
        id,
        version,
        author: String::from("Apple WidgetKit Extension"),
        source_path: String::from(source_path),
        origin: WidgetOrigin::AppleWidgetKit,
        surfaces,
        default_size,
        icon,
        tint,
        title_default,
        title_zh_hk: None,
        title_zh_cn: None,
        title_ja_jp: None,
        title_ko_kr: None,
        lock_line1_tpl: None,
        lock_line2_tpl: None,
        nodes,
    })
}

// =========================================================================
// 統一自動偵測與跨平台套件分派入口（支援單檔與多檔目錄套件包）
// =========================================================================

pub fn translate_widget_bundle(
    bundle_path: &str,
    raw_files: &[(&str, &[u8])],
) -> Result<LiberateWidgetDef, WidgetCompatError> {
    if raw_files.is_empty() {
        return Err(WidgetCompatError::EmptyBundle);
    }
    let mut utf8_files: Vec<(&str, &str)> = Vec::with_capacity(raw_files.len());
    for &(name, bytes) in raw_files {
        if let Ok(s) = core::str::from_utf8(bytes) {
            utf8_files.push((name, s));
        }
    }
    if utf8_files.is_empty() {
        return Err(WidgetCompatError::InvalidUtf8);
    }

    // 0) 原生 Liberate `.lbw` 套件優先直通
    for &(fname, txt) in &utf8_files {
        if ends_ci(fname, ".lbw") || contains_ci(txt, "format = \"lbw/1\"") {
            return LiberateWidgetDef::parse_lbw(bundle_path, txt)
                .map_err(|_| WidgetCompatError::MalformedManifest);
        }
    }

    // 1) 依據目錄副檔名或明確特徵標記自動分派至五大平台轉接器
    let p_trim = bundle_path.trim_end_matches('/');

    let looks_win11 = ends_ci(p_trim, ".win11widget")
        || ends_ci(p_trim, ".win11.json")
        || ends_ci(p_trim, ".acard.json")
        || utf8_files.iter().any(|&(f, t)| {
            contains_ci(t, "com.microsoft.windows.widgets")
                || contains_ci(t, "\"AdaptiveCard\"")
                || ends_ci(f, ".acard.json")
                || ends_ci(f, ".win11.json")
        });
    if looks_win11 {
        return parse_win11_widget_bundle(bundle_path, &utf8_files);
    }

    let looks_gadget = ends_ci(p_trim, ".gadget")
        || ends_ci(p_trim, ".gadget.xml")
        || utf8_files
            .iter()
            .any(|&(f, t)| ends_ci(f, "gadget.xml") || contains_ci(t, "<gadget>"));
    if looks_gadget {
        return parse_win_gadget_bundle(bundle_path, &utf8_files);
    }

    let looks_android = ends_ci(p_trim, ".appwidget")
        || ends_ci(p_trim, ".appwidget.xml")
        || utf8_files.iter().any(|&(_, t)| {
            contains_ci(t, "<appwidget-provider")
                || contains_ci(t, "schemas.android.com/apk/res/android")
        });
    if looks_android {
        return parse_android_appwidget_bundle(bundle_path, &utf8_files);
    }

    let looks_widgetkit = ends_ci(p_trim, ".widgetkit")
        || ends_ci(p_trim, ".widgetkit.json")
        || ends_ci(p_trim, ".widgetkit.plist")
        || utf8_files.iter().any(|&(f, t)| {
            ends_ci(f, ".widgetkit")
                || ends_ci(f, "widgetkit.json")
                || contains_ci(t, "com.apple.widgetkit-extension")
                || contains_ci(t, "WKSupportedFamilies")
                || contains_ci(t, "StaticConfiguration")
                || contains_ci(t, "supportedFamilies")
        });
    if looks_widgetkit {
        return parse_apple_widgetkit_bundle(bundle_path, &utf8_files);
    }

    let looks_dashboard = ends_ci(p_trim, ".wdgt")
        || ends_ci(p_trim, ".wdgt.plist")
        || utf8_files
            .iter()
            .any(|&(_, t)| contains_ci(t, "<plist") && contains_ci(t, "MainHTML"));
    if looks_dashboard {
        return parse_macos_dashboard_bundle(bundle_path, &utf8_files);
    }

    Err(WidgetCompatError::UnrecognizedFormat)
}
