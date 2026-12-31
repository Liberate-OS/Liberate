// kernel/core/src/print_scan.rs
// 100% 零 unsafe：繼承自 kernel/core 頂層 #![forbid(unsafe_code)]
// 實作階段 X8-A：mDNS / DNS-SD (UDP 224.0.0.251:5353) 自動探索、IPP/1.1 (Port 631) 二進位列印協定、
// Raw JetDirect (TCP 9100) PJL+PDF 傳輸、Mopria eSCL / AirScan HTTP XML 掃描協定、
// 內建 Save-as-PDF 佇列及可選協定級迴路模擬器 (ipp-sim0)。

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use crate::crypto::blake3_hash;
use crate::net_sup::{NetNicBackend, NetServiceSupervisor};
use crate::vmm::FrameAllocator;
use kernel_hal::ArchHal;
use services_desktop_shell::settings_hub::{
    PrintQueueProtoKind, PrintQueueSnapshot, MAX_PRINT_QUEUES,
};

pub const MDNS_MULTICAST_IPV4: [u8; 4] = [224, 0, 0, 251];
pub const MDNS_PORT: u16 = 5353;
pub const IPP_DEFAULT_PORT: u16 = 631;
pub const RAW_JETDIRECT_PORT: u16 = 9100;

pub const DNS_TYPE_A: u16 = 1;
pub const DNS_TYPE_PTR: u16 = 12;
pub const DNS_TYPE_TXT: u16 = 16;
pub const DNS_TYPE_SRV: u16 = 33;
pub const DNS_CLASS_IN: u16 = 1;

pub const IPP_VERSION_1_1: [u8; 2] = [0x01, 0x01];
pub const IPP_OP_PRINT_JOB: u16 = 0x0002;
pub const IPP_OP_GET_PRINTER_ATTRIBUTES: u16 = 0x000B;

pub const IPP_TAG_OPERATION_ATTRS: u8 = 0x01;
pub const IPP_TAG_JOB_ATTRS: u8 = 0x02;
pub const IPP_TAG_END_OF_ATTRS: u8 = 0x03;
pub const IPP_TAG_PRINTER_ATTRS: u8 = 0x04;
pub const IPP_TAG_INTEGER: u8 = 0x21;
pub const IPP_TAG_BOOLEAN: u8 = 0x22;
pub const IPP_TAG_ENUM: u8 = 0x23;
pub const IPP_TAG_TEXT_NO_LANG: u8 = 0x41;
pub const IPP_TAG_NAME_NO_LANG: u8 = 0x42;
pub const IPP_TAG_KEYWORD: u8 = 0x44;
pub const IPP_TAG_URI: u8 = 0x45;
pub const IPP_TAG_CHARSET: u8 = 0x47;
pub const IPP_TAG_NATURAL_LANG: u8 = 0x48;
pub const IPP_TAG_MIME_MEDIA_TYPE: u8 = 0x49;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DiscoveredServiceKind {
    IppPrinter,
    Raw9100Printer,
    EsclScanner,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveredMdnsEndpoint {
    pub kind: DiscoveredServiceKind,
    pub instance_name: String,
    pub host_target: String,
    pub ipv4: [u8; 4],
    pub port: u16,
    pub resource_path: String,
    pub duplex_supported: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IppResponseSummary {
    pub status_code: u16,
    pub request_id: u32,
    pub job_id: Option<u32>,
    pub printer_name: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EsclScannerCaps {
    pub make_and_model: String,
    pub min_dpi: u16,
    pub max_dpi: u16,
    pub supports_150_dpi: bool,
    pub supports_300_dpi: bool,
    pub supports_600_dpi: bool,
    pub supports_duplex: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrintJobReceipt {
    pub queue_name: String,
    pub protocol: PrintQueueProtoKind,
    pub job_id: u32,
    pub payload_bytes: usize,
    pub blake3_prefix: [u8; 4],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanJobReceipt {
    pub scanner_name: String,
    pub dpi: u16,
    pub grayscale: bool,
    pub document_bytes: usize,
    pub blake3_prefix: [u8; 4],
}

fn encode_dns_name(name: &str, out: &mut Vec<u8>) -> Result<(), &'static str> {
    let trimmed = name.trim_matches('.');
    if trimmed.is_empty() {
        out.push(0);
        return Ok(());
    }
    for label in trimmed.split('.') {
        let b = label.as_bytes();
        if b.is_empty() || b.len() > 63 {
            return Err("invalid DNS label length");
        }
        out.push(b.len() as u8);
        out.extend_from_slice(b);
    }
    out.push(0);
    Ok(())
}

/// 解碼 RFC 1035 / RFC 6762 DNS 名稱，附壓縮指標跳數上限保護（阻絕惡意 `0xC0` 死循環）
pub fn decode_dns_name(pkt: &[u8], start_off: usize) -> Result<(String, usize), &'static str> {
    if start_off >= pkt.len() {
        return Err("dns name offset out of bounds");
    }
    let mut out = String::new();
    let mut cur = start_off;
    let mut next_after_first_ptr: Option<usize> = None;
    let mut jumps = 0usize;
    let mut labels = 0usize;

    loop {
        if cur >= pkt.len() {
            return Err("dns name truncated");
        }
        let len_byte = pkt[cur];
        if len_byte == 0 {
            let consumed = next_after_first_ptr.unwrap_or(cur + 1);
            return Ok((out, consumed));
        }
        if (len_byte & 0xC0) == 0xC0 {
            if cur + 1 >= pkt.len() {
                return Err("dns pointer truncated");
            }
            jumps += 1;
            if jumps > 16 {
                return Err("dns compression pointer loop detected");
            }
            if next_after_first_ptr.is_none() {
                next_after_first_ptr = Some(cur + 2);
            }
            let ptr = (((len_byte & 0x3F) as usize) << 8) | (pkt[cur + 1] as usize);
            if ptr >= pkt.len() || ptr == cur {
                return Err("dns invalid compression pointer target");
            }
            cur = ptr;
            continue;
        }
        if (len_byte & 0xC0) != 0 {
            return Err("dns reserved label flags");
        }
        let llen = len_byte as usize;
        if cur + 1 + llen > pkt.len() {
            return Err("dns label exceeds packet");
        }
        labels += 1;
        if labels > 32 {
            return Err("dns too many labels");
        }
        if !out.is_empty() {
            out.push('.');
        }
        let slice = &pkt[cur + 1..cur + 1 + llen];
        if let Ok(s) = core::str::from_utf8(slice) {
            out.push_str(s);
        } else {
            return Err("dns non-utf8 label");
        }
        cur += 1 + llen;
    }
}

/// 構造標準 mDNS (UDP 224.0.0.251:5353) 多服務 PTR 查詢封包
pub fn encode_mdns_ptr_query(tx_id: u16, services: &[&str], dst: &mut [u8]) -> Result<usize, &'static str> {
    if services.is_empty() || services.len() > 8 {
        return Err("invalid mDNS service count");
    }
    let mut buf = Vec::with_capacity(128);
    buf.extend_from_slice(&tx_id.to_be_bytes());
    buf.extend_from_slice(&0x0000u16.to_be_bytes()); // standard query
    buf.extend_from_slice(&(services.len() as u16).to_be_bytes()); // QDCOUNT
    buf.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    buf.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    buf.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT

    for &svc in services {
        encode_dns_name(svc, &mut buf)?;
        buf.extend_from_slice(&DNS_TYPE_PTR.to_be_bytes());
        // Unicast-Response (QU = 0x8000 | IN = 0x0001) 讓單播與多播回覆皆可由 netd 接收
        buf.extend_from_slice(&(0x8000u16 | DNS_CLASS_IN).to_be_bytes());
    }
    if buf.len() > dst.len() {
        return Err("mDNS destination buffer too small");
    }
    dst[..buf.len()].copy_from_slice(&buf);
    Ok(buf.len())
}

/// 解析 mDNS DNS-SD 回應封包（PTR + SRV + TXT + A 記錄）並組裝區域網絡打印機與掃描器清單
pub fn parse_mdns_response(pkt: &[u8], fallback_peer_ip: [u8; 4]) -> Result<Vec<DiscoveredMdnsEndpoint>, &'static str> {
    if pkt.len() < 12 {
        return Err("mDNS packet shorter than 12B header");
    }
    let qd_count = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let an_count = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let ns_count = u16::from_be_bytes([pkt[8], pkt[9]]) as usize;
    let ar_count = u16::from_be_bytes([pkt[10], pkt[11]]) as usize;

    let mut off = 12usize;
    for _ in 0..qd_count {
        let (_, next_off) = decode_dns_name(pkt, off)?;
        if next_off + 4 > pkt.len() {
            return Err("mDNS question truncated");
        }
        off = next_off + 4;
    }

    struct PartialSvc {
        full_instance: String,
        kind: DiscoveredServiceKind,
        target_host: String,
        port: u16,
        rp: String,
        duplex: bool,
    }

    let mut svcs: Vec<PartialSvc> = Vec::new();
    let mut host_ips: Vec<(String, [u8; 4])> = Vec::new();
    let total_rr = an_count.saturating_add(ns_count).saturating_add(ar_count).min(32);

    let classify_service = |name: &str| -> Option<DiscoveredServiceKind> {
        if name.contains("_ipp._tcp") || name.contains("_ipps._tcp") {
            Some(DiscoveredServiceKind::IppPrinter)
        } else if name.contains("_pdl-datastream._tcp") {
            Some(DiscoveredServiceKind::Raw9100Printer)
        } else if name.contains("_uscan._tcp") || name.contains("_uscans._tcp") {
            Some(DiscoveredServiceKind::EsclScanner)
        } else {
            None
        }
    };

    let ensure_svc = |list: &mut Vec<PartialSvc>, inst: String, kind: DiscoveredServiceKind| -> usize {
        if let Some(pos) = list.iter().position(|s| s.full_instance == inst) {
            pos
        } else {
            let default_port = match kind {
                DiscoveredServiceKind::IppPrinter => IPP_DEFAULT_PORT,
                DiscoveredServiceKind::Raw9100Printer => RAW_JETDIRECT_PORT,
                DiscoveredServiceKind::EsclScanner => 8080,
            };
            let default_rp = match kind {
                DiscoveredServiceKind::IppPrinter => String::from("ipp/print"),
                DiscoveredServiceKind::Raw9100Printer => String::new(),
                DiscoveredServiceKind::EsclScanner => String::from("eSCL"),
            };
            list.push(PartialSvc {
                full_instance: inst,
                kind,
                target_host: String::new(),
                port: default_port,
                rp: default_rp,
                duplex: true,
            });
            list.len() - 1
        }
    };

    for _ in 0..total_rr {
        if off >= pkt.len() {
            break;
        }
        let (rr_name, after_name) = decode_dns_name(pkt, off)?;
        if after_name + 10 > pkt.len() {
            return Err("mDNS RR header truncated");
        }
        let rtype = u16::from_be_bytes([pkt[after_name], pkt[after_name + 1]]);
        let rdlen = u16::from_be_bytes([pkt[after_name + 8], pkt[after_name + 9]]) as usize;
        let rdata_off = after_name + 10;
        if rdata_off + rdlen > pkt.len() {
            return Err("mDNS RDATA truncated");
        }

        match rtype {
            DNS_TYPE_PTR => {
                if let Some(kind) = classify_service(&rr_name) {
                    let (inst_name, _) = decode_dns_name(pkt, rdata_off)?;
                    let _ = ensure_svc(&mut svcs, inst_name, kind);
                }
            }
            DNS_TYPE_SRV if rdlen >= 6 => {
                if let Some(kind) = classify_service(&rr_name) {
                    let port = u16::from_be_bytes([pkt[rdata_off + 4], pkt[rdata_off + 5]]);
                    let (target, _) = decode_dns_name(pkt, rdata_off + 6)?;
                    let idx = ensure_svc(&mut svcs, rr_name, kind);
                    svcs[idx].port = port;
                    svcs[idx].target_host = target;
                }
            }
            DNS_TYPE_TXT => {
                if let Some(kind) = classify_service(&rr_name) {
                    let idx = ensure_svc(&mut svcs, rr_name, kind);
                    let mut tcur = rdata_off;
                    let tend = rdata_off + rdlen;
                    while tcur < tend {
                        let kv_len = pkt[tcur] as usize;
                        tcur += 1;
                        if tcur + kv_len > tend {
                            break;
                        }
                        if let Ok(kv) = core::str::from_utf8(&pkt[tcur..tcur + kv_len]) {
                            if let Some(rp_val) = kv.strip_prefix("rp=") {
                                svcs[idx].rp = String::from(rp_val.trim_matches('/'));
                            } else if let Some(rs_val) = kv.strip_prefix("rs=") {
                                svcs[idx].rp = String::from(rs_val.trim_matches('/'));
                            } else if kv.eq_ignore_ascii_case("Duplex=F") {
                                svcs[idx].duplex = false;
                            }
                        }
                        tcur += kv_len;
                    }
                }
            }
            DNS_TYPE_A if rdlen == 4 => {
                let ip = [
                    pkt[rdata_off],
                    pkt[rdata_off + 1],
                    pkt[rdata_off + 2],
                    pkt[rdata_off + 3],
                ];
                host_ips.push((rr_name, ip));
            }
            _ => {}
        }

        off = rdata_off + rdlen;
    }

    let fallback_usable = fallback_peer_ip != [0; 4] && fallback_peer_ip[0] != 224;
    let mut out = Vec::new();
    for s in svcs {
        let resolved_ip = host_ips
            .iter()
            .find(|(h, _)| !s.target_host.is_empty() && h.eq_ignore_ascii_case(&s.target_host))
            .or_else(|| host_ips.first())
            .map(|(_, ip)| *ip)
            .or(if fallback_usable {
                Some(fallback_peer_ip)
            } else {
                None
            });
        let Some(ipv4) = resolved_ip else {
            continue;
        };
        let short_name = s
            .full_instance
            .split("._")
            .next()
            .unwrap_or(s.full_instance.as_str());
        out.push(DiscoveredMdnsEndpoint {
            kind: s.kind,
            instance_name: String::from(short_name),
            host_target: s.target_host,
            ipv4,
            port: s.port,
            resource_path: s.rp,
            duplex_supported: s.duplex,
        });
    }
    Ok(out)
}

fn push_ipp_attr(buf: &mut Vec<u8>, value_tag: u8, name: &str, value: &[u8]) {
    buf.push(value_tag);
    buf.extend_from_slice(&(name.len() as u16).to_be_bytes());
    buf.extend_from_slice(name.as_bytes());
    buf.extend_from_slice(&(value.len() as u16).to_be_bytes());
    buf.extend_from_slice(value);
}

/// 編碼 RFC 8011 IPP/1.1 `Get-Printer-Attributes (0x000B)` 請求
pub fn encode_ipp_get_printer_attributes(request_id: u32, printer_uri: &str) -> Vec<u8> {
    let mut buf = Vec::with_capacity(128);
    buf.extend_from_slice(&IPP_VERSION_1_1);
    buf.extend_from_slice(&IPP_OP_GET_PRINTER_ATTRIBUTES.to_be_bytes());
    buf.extend_from_slice(&request_id.to_be_bytes());
    buf.push(IPP_TAG_OPERATION_ATTRS);
    push_ipp_attr(&mut buf, IPP_TAG_CHARSET, "attributes-charset", b"utf-8");
    push_ipp_attr(&mut buf, IPP_TAG_NATURAL_LANG, "attributes-natural-language", b"en");
    push_ipp_attr(&mut buf, IPP_TAG_URI, "printer-uri", printer_uri.as_bytes());
    buf.push(IPP_TAG_END_OF_ATTRS);
    buf
}

/// 編碼 RFC 8011 IPP/1.1 `Print-Job (0x0002)` 請求（含雙面 `sides` 與灰階 `print-color-mode` 作業屬性）
pub fn encode_ipp_print_job(
    request_id: u32,
    printer_uri: &str,
    job_name: &str,
    duplex: bool,
    grayscale: bool,
    document_bytes: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(220 + document_bytes.len());
    buf.extend_from_slice(&IPP_VERSION_1_1);
    buf.extend_from_slice(&IPP_OP_PRINT_JOB.to_be_bytes());
    buf.extend_from_slice(&request_id.to_be_bytes());

    buf.push(IPP_TAG_OPERATION_ATTRS);
    push_ipp_attr(&mut buf, IPP_TAG_CHARSET, "attributes-charset", b"utf-8");
    push_ipp_attr(&mut buf, IPP_TAG_NATURAL_LANG, "attributes-natural-language", b"en");
    push_ipp_attr(&mut buf, IPP_TAG_URI, "printer-uri", printer_uri.as_bytes());
    push_ipp_attr(&mut buf, IPP_TAG_NAME_NO_LANG, "requesting-user-name", b"liberate");
    push_ipp_attr(&mut buf, IPP_TAG_NAME_NO_LANG, "job-name", job_name.as_bytes());
    push_ipp_attr(&mut buf, IPP_TAG_MIME_MEDIA_TYPE, "document-format", b"application/pdf");

    buf.push(IPP_TAG_JOB_ATTRS);
    let sides_kw: &[u8] = if duplex {
        b"two-sided-long-edge"
    } else {
        b"one-sided"
    };
    let color_kw: &[u8] = if grayscale { b"monochrome" } else { b"color" };
    push_ipp_attr(&mut buf, IPP_TAG_KEYWORD, "sides", sides_kw);
    push_ipp_attr(&mut buf, IPP_TAG_KEYWORD, "print-color-mode", color_kw);

    buf.push(IPP_TAG_END_OF_ATTRS);
    buf.extend_from_slice(document_bytes);
    buf
}

/// 解析二進位 IPP/1.1 回應封包（狀態碼、`request-id`、`job-id` 與 `printer-name`）
pub fn parse_ipp_response(body: &[u8]) -> Result<IppResponseSummary, &'static str> {
    if body.len() < 9 {
        return Err("IPP response shorter than 9 bytes");
    }
    if body[0] != 1 && body[0] != 2 {
        return Err("unsupported IPP major version");
    }
    let status_code = u16::from_be_bytes([body[2], body[3]]);
    let request_id = u32::from_be_bytes([body[4], body[5], body[6], body[7]]);

    let mut job_id: Option<u32> = None;
    let mut printer_name: Option<String> = None;
    let mut last_attr_name = String::new();
    let mut cur = 8usize;

    while cur < body.len() {
        let tag = body[cur];
        cur += 1;
        if tag == IPP_TAG_END_OF_ATTRS {
            break;
        }
        // Delimiter tags (0x01..=0x05) 只切換屬性群組，不帶 name/value 長度
        if tag <= 0x0F {
            continue;
        }
        if cur + 2 > body.len() {
            return Err("IPP attribute name-length truncated");
        }
        let nlen = u16::from_be_bytes([body[cur], body[cur + 1]]) as usize;
        cur += 2;
        if cur + nlen + 2 > body.len() {
            return Err("IPP attribute name truncated");
        }
        if nlen > 0 {
            if let Ok(s) = core::str::from_utf8(&body[cur..cur + nlen]) {
                last_attr_name.clear();
                last_attr_name.push_str(s);
            }
        }
        cur += nlen;
        let vlen = u16::from_be_bytes([body[cur], body[cur + 1]]) as usize;
        cur += 2;
        if cur + vlen > body.len() {
            return Err("IPP attribute value truncated");
        }
        let val = &body[cur..cur + vlen];
        if (tag == IPP_TAG_INTEGER || tag == IPP_TAG_ENUM)
            && vlen == 4
            && last_attr_name == "job-id"
        {
            job_id = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
        } else if (tag == IPP_TAG_NAME_NO_LANG || tag == IPP_TAG_TEXT_NO_LANG)
            && last_attr_name == "printer-name"
        {
            if let Ok(s) = core::str::from_utf8(val) {
                printer_name = Some(String::from(s));
            }
        }
        cur += vlen;
    }

    Ok(IppResponseSummary {
        status_code,
        request_id,
        job_id,
        printer_name,
    })
}

/// 生成合法單頁 PDF 1.4 測試頁（包含雙面與色彩模式元資料，供 Save-as-PDF、IPP 與 Raw 9100 共用）
pub fn build_test_page_pdf(title: &str, duplex: bool, grayscale: bool, job_seq: u32) -> Vec<u8> {
    let mode_str = match (duplex, grayscale) {
        (true, true) => "Duplex=TwoSided ColorMode=Monochrome",
        (true, false) => "Duplex=TwoSided ColorMode=RGB",
        (false, true) => "Duplex=OneSided ColorMode=Monochrome",
        (false, false) => "Duplex=OneSided ColorMode=RGB",
    };
    let stream = format!(
        "BT /F1 14 Tf 48 740 Td (Liberate OS Print Subsystem - Job #{}) Tj 0 -24 Td ({} | {}) Tj ET\n",
        job_seq, title, mode_str
    );
    let doc = format!(
        "%PDF-1.4\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n\
         2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n\
         3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R >> endobj\n\
         4 0 obj << /Length {} >>\nstream\n{}endstream\nendobj\n\
         trailer << /Root 1 0 R >>\n%%EOF\n",
        stream.len(),
        stream
    );
    doc.into_bytes()
}

/// 封裝 Raw TCP 9100 (HP JetDirect / AppSocket) `@PJL` 作業控制標頭與 PDF 資料流
pub fn encode_raw9100_pjl_job(job_name: &str, duplex: bool, grayscale: bool, pdf_bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(180 + pdf_bytes.len());
    out.extend_from_slice(b"\x1B%-12345X@PJL JOB NAME=\"");
    out.extend_from_slice(job_name.as_bytes());
    out.extend_from_slice(b"\"\r\n");
    if duplex {
        out.extend_from_slice(b"@PJL SET DUPLEX=ON\r\n@PJL SET BINDING=LONGEDGE\r\n");
    } else {
        out.extend_from_slice(b"@PJL SET DUPLEX=OFF\r\n");
    }
    if grayscale {
        out.extend_from_slice(b"@PJL SET RENDERMODE=GRAYSCALE\r\n");
    } else {
        out.extend_from_slice(b"@PJL SET RENDERMODE=COLOR\r\n");
    }
    out.extend_from_slice(b"@PJL ENTER LANGUAGE=PDF\r\n");
    out.extend_from_slice(pdf_bytes);
    out.extend_from_slice(b"\x1B%-12345X@PJL EOJ\r\n\x1B%-12345X");
    out
}

fn extract_xml_tag_value<'a>(xml: &'a str, local_tag: &str) -> Option<&'a str> {
    for prefix in ["pwg:", "scan:", ""] {
        let open = format!("<{}{}>", prefix, local_tag);
        let close = format!("</{}{}>", prefix, local_tag);
        if let Some(s) = xml.find(&open) {
            let vstart = s + open.len();
            if let Some(e) = xml[vstart..].find(&close) {
                return Some(xml[vstart..vstart + e].trim());
            }
        }
    }
    None
}

/// 解析 Mopria eSCL `/eSCL/ScannerCapabilities` XML 回應
pub fn parse_escl_scanner_capabilities(xml_bytes: &[u8]) -> Result<EsclScannerCaps, &'static str> {
    let xml = core::str::from_utf8(xml_bytes).map_err(|_| "eSCL XML non-UTF8")?;
    if !xml.contains("ScannerCapabilities") {
        return Err("missing ScannerCapabilities root element");
    }
    let make_and_model = extract_xml_tag_value(xml, "MakeAndModel")
        .unwrap_or("eSCL AirScan MFP")
        .into();

    let mut min_dpi = extract_xml_tag_value(xml, "MinResolution")
        .and_then(|v| v.parse::<u16>().ok())
        .unwrap_or(150);
    let mut max_dpi = extract_xml_tag_value(xml, "MaxResolution")
        .and_then(|v| v.parse::<u16>().ok())
        .unwrap_or(600);

    let mut has_150 = false;
    let mut has_300 = false;
    let mut has_600 = false;
    let mut search = xml;
    while let Some(pos) = search.find("XResolution>") {
        let after = &search[pos + "XResolution>".len()..];
        let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
        if let Ok(dpi) = digits.parse::<u16>() {
            min_dpi = min_dpi.min(dpi);
            max_dpi = max_dpi.max(dpi);
            match dpi {
                150 => has_150 = true,
                300 => has_300 = true,
                600 => has_600 = true,
                _ => {}
            }
        }
        search = after;
    }
    if !has_150 && !has_300 && !has_600 {
        has_150 = min_dpi <= 150 && max_dpi >= 150;
        has_300 = min_dpi <= 300 && max_dpi >= 300;
        has_600 = min_dpi <= 600 && max_dpi >= 600;
    }
    let supports_duplex = xml.contains("AdfDuplexInputCaps") || xml.contains("<scan:Duplex>true");

    Ok(EsclScannerCaps {
        make_and_model,
        min_dpi,
        max_dpi,
        supports_150_dpi: has_150,
        supports_300_dpi: has_300,
        supports_600_dpi: has_600,
        supports_duplex,
    })
}

/// 生成 Mopria eSCL `POST /eSCL/ScanJobs` 之標準 `<scan:ScanSettings>` XML
pub fn build_escl_scan_settings_xml(dpi: u16, grayscale: bool, duplex: bool) -> Vec<u8> {
    let color_mode = if grayscale { "Grayscale8" } else { "RGB24" };
    let duplex_str = if duplex { "true" } else { "false" };
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <scan:ScanSettings xmlns:pwg=\"http://www.pwg.org/schemas/2010/12/sm\" \
         xmlns:scan=\"http://schemas.hp.com/imaging/escl/2011/05/03\">\n\
           <pwg:Version>2.6</pwg:Version>\n\
           <scan:Intent>Document</scan:Intent>\n\
           <pwg:DocumentFormat>application/pdf</pwg:DocumentFormat>\n\
           <scan:ColorMode>{}</scan:ColorMode>\n\
           <scan:XResolution>{}</scan:XResolution>\n\
           <scan:YResolution>{}</scan:YResolution>\n\
           <scan:Duplex>{}</scan:Duplex>\n\
         </scan:ScanSettings>\n",
        color_mode, dpi, dpi, duplex_str
    )
    .into_bytes()
}

/// 內建二進位協定迴路伺服器 (`ipp-sim0`)，在無外部 CUPS/MFP 硬體時以同一套 IPP/Raw9100/eSCL 編解碼驗證全流程
struct LoopbackPrintScanServer {
    next_job_id: u32,
}

impl LoopbackPrintScanServer {
    const fn new() -> Self {
        Self { next_job_id: 100 }
    }

    fn handle_ipp_request(&mut self, req_ipp: &[u8]) -> Result<Vec<u8>, &'static str> {
        if req_ipp.len() < 9 || req_ipp[0] != 1 {
            return Err("ipp-sim0 invalid IPP header");
        }
        let op = u16::from_be_bytes([req_ipp[2], req_ipp[3]]);
        let req_id = u32::from_be_bytes([req_ipp[4], req_ipp[5], req_ipp[6], req_ipp[7]]);

        let mut resp = Vec::with_capacity(160);
        resp.extend_from_slice(&IPP_VERSION_1_1);
        resp.extend_from_slice(&0x0000u16.to_be_bytes()); // successful-ok
        resp.extend_from_slice(&req_id.to_be_bytes());
        resp.push(IPP_TAG_OPERATION_ATTRS);
        push_ipp_attr(&mut resp, IPP_TAG_CHARSET, "attributes-charset", b"utf-8");
        push_ipp_attr(&mut resp, IPP_TAG_NATURAL_LANG, "attributes-natural-language", b"en");

        if op == IPP_OP_PRINT_JOB {
            let jid = self.next_job_id;
            self.next_job_id = self.next_job_id.saturating_add(1);
            resp.push(IPP_TAG_JOB_ATTRS);
            push_ipp_attr(&mut resp, IPP_TAG_INTEGER, "job-id", &jid.to_be_bytes());
            push_ipp_attr(&mut resp, IPP_TAG_ENUM, "job-state", &9u32.to_be_bytes()); // completed
        } else {
            resp.push(IPP_TAG_PRINTER_ATTRS);
            push_ipp_attr(
                &mut resp,
                IPP_TAG_NAME_NO_LANG,
                "printer-name",
                b"Liberate LaserJet Sim (ipp-sim0)",
            );
        }
        resp.push(IPP_TAG_END_OF_ATTRS);
        Ok(resp)
    }

    fn capabilities_xml() -> &'static [u8] {
        b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
          <scan:ScannerCapabilities xmlns:pwg=\"http://www.pwg.org/schemas/2010/12/sm\" \
          xmlns:scan=\"http://schemas.hp.com/imaging/escl/2011/05/03\">\
          <pwg:MakeAndModel>Liberate AirScan MFP (ipp-sim0)</pwg:MakeAndModel>\
          <scan:Platen><scan:PlatenInputCaps>\
          <scan:MinResolution>150</scan:MinResolution><scan:MaxResolution>600</scan:MaxResolution>\
          <scan:DiscreteResolutions>\
          <scan:DiscreteResolution><scan:XResolution>150</scan:XResolution><scan:YResolution>150</scan:YResolution></scan:DiscreteResolution>\
          <scan:DiscreteResolution><scan:XResolution>300</scan:XResolution><scan:YResolution>300</scan:YResolution></scan:DiscreteResolution>\
          <scan:DiscreteResolution><scan:XResolution>600</scan:XResolution><scan:YResolution>600</scan:YResolution></scan:DiscreteResolution>\
          </scan:DiscreteResolutions></scan:PlatenInputCaps></scan:Platen>\
          <scan:Adf><scan:AdfDuplexInputCaps/></scan:Adf>\
          </scan:ScannerCapabilities>"
    }

    fn handle_escl_scan(&mut self, settings_xml: &[u8]) -> Result<Vec<u8>, &'static str> {
        let s = core::str::from_utf8(settings_xml).map_err(|_| "bad eSCL settings utf8")?;
        if !s.contains("ScanSettings") {
            return Err("missing ScanSettings");
        }
        let dpi = extract_xml_tag_value(s, "XResolution")
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(300);
        let gray = s.contains("Grayscale8");
        let jid = self.next_job_id;
        self.next_job_id = self.next_job_id.saturating_add(1);
        Ok(build_test_page_pdf(
            &format!("eSCL Scanned Document {} DPI", dpi),
            false,
            gray,
            jid,
        ))
    }
}

#[derive(Clone, Debug)]
pub struct PrintQueueEntry {
    pub name: String,
    pub uri_label: String,
    pub proto: PrintQueueProtoKind,
    pub ipv4: [u8; 4],
    pub port: u16,
    pub resource_path: String,
    pub is_sim: bool,
}

#[derive(Clone, Debug)]
pub struct EsclScannerEntry {
    pub name: String,
    pub ipv4: [u8; 4],
    pub port: u16,
    pub root_path: String,
    pub caps: EsclScannerCaps,
    pub is_sim: bool,
}

struct ParsedHttpReply {
    status_code: u16,
    location: Option<String>,
    body: Vec<u8>,
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn parse_http_headers_meta(hdr_bytes: &[u8]) -> (u16, Option<usize>, Option<String>) {
    let text = core::str::from_utf8(hdr_bytes).unwrap_or("");
    let mut lines = text.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let mut content_len: Option<usize> = None;
    let mut location: Option<String> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kt = k.trim();
            let vt = v.trim();
            if kt.eq_ignore_ascii_case("Content-Length") {
                content_len = vt.parse::<usize>().ok();
            } else if kt.eq_ignore_ascii_case("Location") {
                location = Some(String::from(vt));
            }
        }
    }
    (status_code, content_len, location)
}

fn send_tcp_http_request<H: ArchHal, A: FrameAllocator, B: NetNicBackend>(
    net_sup: &mut NetServiceSupervisor,
    dst_ip: [u8; 4],
    dst_port: u16,
    method: &str,
    path: &str,
    content_type: Option<&str>,
    body: &[u8],
    now_ms: u64,
    backend: &mut B,
    alloc: &mut A,
) -> Result<ParsedHttpReply, &'static str> {
    let conn = net_sup
        .tcp_connect::<H, A, B>(dst_ip, dst_port, now_ms, 64, 2, backend, alloc)
        .map_err(|_| "TCP connect to print/scan endpoint failed")?;

    let mut req = Vec::with_capacity(256 + body.len());
    let hdr = if let Some(ct) = content_type {
        format!(
            "{} {} HTTP/1.1\r\nHost: {}.{}.{}.{}:{}\r\nUser-Agent: LiberateOS-IPP-eSCL/1.0\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            method, path, dst_ip[0], dst_ip[1], dst_ip[2], dst_ip[3], dst_port, ct, body.len()
        )
    } else {
        format!(
            "{} {} HTTP/1.1\r\nHost: {}.{}.{}.{}:{}\r\nUser-Agent: LiberateOS-IPP-eSCL/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            method, path, dst_ip[0], dst_ip[1], dst_ip[2], dst_ip[3], dst_port
        )
    };
    req.extend_from_slice(hdr.as_bytes());
    req.extend_from_slice(body);

    if net_sup
        .tcp_send::<H, A, B>(conn, &req, 64, 2, backend, alloc)
        .is_err()
    {
        let _ = net_sup.tcp_close::<H, A, B>(conn, 16, 1, backend, alloc);
        return Err("TCP send HTTP request failed");
    }

    let mut raw = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1536];
    let mut hdr_end_pos: Option<usize> = None;
    let mut expected_body_len: Option<usize> = None;

    for _ in 0..16 {
        let Ok(out) = net_sup.tcp_recv::<H, A, B>(conn, &mut chunk, 64, backend, alloc) else {
            break;
        };
        if out.data_len > 0 {
            raw.extend_from_slice(&chunk[..out.data_len]);
            if hdr_end_pos.is_none() {
                if let Some(pos) = find_subslice(&raw, b"\r\n\r\n") {
                    let (_, clen, _) = parse_http_headers_meta(&raw[..pos]);
                    hdr_end_pos = Some(pos + 4);
                    expected_body_len = clen;
                }
            }
            if let (Some(hend), Some(clen)) = (hdr_end_pos, expected_body_len) {
                if raw.len() >= hend + clen {
                    break;
                }
            }
        }
        if out.eof || out.data_len == 0 {
            break;
        }
        if raw.len() >= 16_384 {
            break;
        }
    }

    let _ = net_sup.tcp_close::<H, A, B>(conn, 16, 1, backend, alloc);

    let Some(pos) = find_subslice(&raw, b"\r\n\r\n") else {
        return Err("malformed HTTP reply from print/scan endpoint");
    };
    let (status_code, clen, location) = parse_http_headers_meta(&raw[..pos]);
    let bstart = pos + 4;
    let bend = clen
        .map(|n| (bstart + n).min(raw.len()))
        .unwrap_or(raw.len());
    Ok(ParsedHttpReply {
        status_code,
        location,
        body: raw[bstart..bend].to_vec(),
    })
}

pub struct PrintScanShellExport {
    pub has_network_device: bool,
    pub sim_attached: bool,
    pub scanner_available: bool,
    pub default_idx: usize,
    pub duplex: bool,
    pub grayscale: bool,
    pub mdns_discovery: bool,
    pub scanner_dpi_idx: usize,
    pub banner_title: String,
    pub banner_sub: String,
    pub discover_badge: String,
    pub job_badge: String,
    pub scanner_badge: String,
    pub queues: Vec<PrintQueueSnapshot>,
}

pub struct PrintScanSubsystem {
    pub duplex: bool,
    pub grayscale: bool,
    pub mdns_discovery: bool,
    pub scanner_dpi_idx: usize,
    pub default_idx: usize,
    pub sim_attached: bool,
    queues: Vec<PrintQueueEntry>,
    scanner: Option<EsclScannerEntry>,
    sim_server: LoopbackPrintScanServer,
    next_req_id: u32,
    pub mdns_queries_sent: u32,
    pub jobs_completed: u32,
    pub scans_completed: u32,
    pub last_status_note: String,
    pub last_pdf_spool: Vec<u8>,
}

impl PrintScanSubsystem {
    pub fn new() -> Self {
        let mut s = Self {
            duplex: true,
            grayscale: false,
            mdns_discovery: true,
            scanner_dpi_idx: 1, // 300 DPI
            default_idx: 0,
            sim_attached: false,
            queues: Vec::new(),
            scanner: None,
            sim_server: LoopbackPrintScanServer::new(),
            next_req_id: 1,
            mdns_queries_sent: 0,
            jobs_completed: 0,
            scans_completed: 0,
            last_status_note: String::new(),
            last_pdf_spool: Vec::new(),
        };
        s.ensure_builtin_pdf_queue();
        s
    }

    fn ensure_builtin_pdf_queue(&mut self) {
        if !self
            .queues
            .iter()
            .any(|q| q.proto == PrintQueueProtoKind::BuiltInPdf)
        {
            self.queues.push(PrintQueueEntry {
                name: String::from("Save as PDF (Built-in Queue)"),
                uri_label: String::from("local://pdf-spool"),
                proto: PrintQueueProtoKind::BuiltInPdf,
                ipv4: [127, 0, 0, 1],
                port: 0,
                resource_path: String::new(),
                is_sim: false,
            });
        }
        if self.default_idx >= self.queues.len() {
            self.default_idx = 0;
        }
    }

    pub const fn active_dpi(&self) -> u16 {
        match self.scanner_dpi_idx {
            0 => 150,
            1 => 300,
            _ => 600,
        }
    }

    pub fn queues(&self) -> &[PrintQueueEntry] {
        &self.queues
    }

    pub fn scanner(&self) -> Option<&EsclScannerEntry> {
        self.scanner.as_ref()
    }

    pub fn select_queue(&mut self, idx: usize) {
        if !self.queues.is_empty() {
            self.default_idx = idx.min(self.queues.len() - 1);
        }
    }

    pub fn attach_virtual_sim(&mut self) {
        if self.sim_attached {
            return;
        }
        self.sim_attached = true;
        self.queues.retain(|q| !q.is_sim);
        let insert_idx = self.queues.len();
        self.queues.push(PrintQueueEntry {
            name: String::from("Liberate LaserJet Sim"),
            uri_label: String::from("ipp://ipp-sim0.local:631/ipp/print"),
            proto: PrintQueueProtoKind::IppEverywhere,
            ipv4: [127, 0, 0, 1],
            port: IPP_DEFAULT_PORT,
            resource_path: String::from("/ipp/print"),
            is_sim: true,
        });
        if self.queues.len() < MAX_PRINT_QUEUES {
            self.queues.push(PrintQueueEntry {
                name: String::from("JetDirect Raw9100 Sim"),
                uri_label: String::from("socket://ipp-sim0.local:9100"),
                proto: PrintQueueProtoKind::RawTcp9100,
                ipv4: [127, 0, 0, 1],
                port: RAW_JETDIRECT_PORT,
                resource_path: String::new(),
                is_sim: true,
            });
        }
        if let Ok(caps) = parse_escl_scanner_capabilities(LoopbackPrintScanServer::capabilities_xml()) {
            self.scanner = Some(EsclScannerEntry {
                name: caps.make_and_model.clone(),
                ipv4: [127, 0, 0, 1],
                port: 8080,
                root_path: String::from("/eSCL"),
                caps,
                is_sim: true,
            });
        }
        self.default_idx = insert_idx.min(self.queues.len().saturating_sub(1));
        self.last_status_note = String::from("已掛載 ipp-sim0 (IPP/1.1 + Raw 9100 + eSCL AirScan 2.6)");
    }

    pub fn detach_virtual_sim(&mut self) {
        self.sim_attached = false;
        self.queues.retain(|q| !q.is_sim);
        if self.scanner.as_ref().map(|s| s.is_sim).unwrap_or(false) {
            self.scanner = None;
        }
        self.ensure_builtin_pdf_queue();
        self.default_idx = 0;
        self.last_status_note = String::from("已卸載 ipp-sim0，恢復實機佇列狀態");
    }

    /// 透過 `NetServiceSupervisor` 發送真實 mDNS UDP 5353 多服務查詢，並探測 Host CUPS (`GW:631`) 及 eSCL `ScannerCapabilities`
    pub fn discover_via_net<H: ArchHal, A: FrameAllocator, B: NetNicBackend>(
        &mut self,
        net_sup: &mut NetServiceSupervisor,
        backend: &mut B,
        alloc: &mut A,
        now_ms: u64,
    ) -> usize {
        self.queues.retain(|q| q.proto == PrintQueueProtoKind::BuiltInPdf || q.is_sim);
        if self.scanner.as_ref().map(|s| !s.is_sim).unwrap_or(false) {
            self.scanner = None;
        }
        self.ensure_builtin_pdf_queue();

        if !net_sup.is_online() || !net_sup.nic_admin_enabled() {
            self.last_status_note = String::from("網卡或 netd 離線，僅保留本機 PDF 佇列");
            return 0;
        }

        let mut found_devices = 0usize;

        // 1. mDNS UDP 224.0.0.251:5353 DNS-SD 查詢 (_ipp._tcp, _pdl-datastream._tcp, _uscan._tcp)
        if self.mdns_discovery {
            let mut qbuf = [0u8; 256];
            let tx_id = (self.next_req_id & 0xFFFF) as u16;
            self.next_req_id = self.next_req_id.wrapping_add(1);
            if let Ok(qlen) = encode_mdns_ptr_query(
                tx_id,
                &[
                    "_ipp._tcp.local",
                    "_pdl-datastream._tcp.local",
                    "_uscan._tcp.local",
                ],
                &mut qbuf,
            ) {
                self.mdns_queries_sent = self.mdns_queries_sent.saturating_add(1);
                let mut rx_buf = [0u8; 1472];
                if let Ok((peer_ip, _port, rlen)) = net_sup.udp_exchange_raw::<H, A, B>(
                    MDNS_PORT,
                    MDNS_MULTICAST_IPV4,
                    MDNS_PORT,
                    &qbuf[..qlen],
                    &mut rx_buf,
                    now_ms,
                    24,
                    backend,
                    alloc,
                ) {
                    if let Ok(endpoints) = parse_mdns_response(&rx_buf[..rlen], peer_ip) {
                        for ep in endpoints {
                            match ep.kind {
                                DiscoveredServiceKind::IppPrinter => {
                                    if self.queues.len() < MAX_PRINT_QUEUES {
                                        let rp = if ep.resource_path.starts_with('/') {
                                            ep.resource_path.clone()
                                        } else {
                                            format!("/{}", ep.resource_path)
                                        };
                                        let uri = format!(
                                            "ipp://{}.{}.{}.{}:{}{}",
                                            ep.ipv4[0], ep.ipv4[1], ep.ipv4[2], ep.ipv4[3], ep.port, rp
                                        );
                                        self.queues.push(PrintQueueEntry {
                                            name: ep.instance_name,
                                            uri_label: uri,
                                            proto: PrintQueueProtoKind::IppEverywhere,
                                            ipv4: ep.ipv4,
                                            port: ep.port,
                                            resource_path: rp,
                                            is_sim: false,
                                        });
                                        found_devices += 1;
                                    }
                                }
                                DiscoveredServiceKind::Raw9100Printer => {
                                    if self.queues.len() < MAX_PRINT_QUEUES {
                                        let uri = format!(
                                            "socket://{}.{}.{}.{}:{}",
                                            ep.ipv4[0], ep.ipv4[1], ep.ipv4[2], ep.ipv4[3], ep.port
                                        );
                                        self.queues.push(PrintQueueEntry {
                                            name: ep.instance_name,
                                            uri_label: uri,
                                            proto: PrintQueueProtoKind::RawTcp9100,
                                            ipv4: ep.ipv4,
                                            port: ep.port,
                                            resource_path: String::new(),
                                            is_sim: false,
                                        });
                                        found_devices += 1;
                                    }
                                }
                                DiscoveredServiceKind::EsclScanner => {
                                    let root = if ep.resource_path.starts_with('/') {
                                        ep.resource_path
                                    } else {
                                        format!("/{}", ep.resource_path)
                                    };
                                    let cap_path = format!("{}/ScannerCapabilities", root);
                                    if let Ok(rep) = send_tcp_http_request::<H, A, B>(
                                        net_sup,
                                        ep.ipv4,
                                        ep.port,
                                        "GET",
                                        &cap_path,
                                        None,
                                        &[],
                                        now_ms,
                                        backend,
                                        alloc,
                                    ) {
                                        if rep.status_code == 200 {
                                            if let Ok(caps) = parse_escl_scanner_capabilities(&rep.body) {
                                                self.scanner = Some(EsclScannerEntry {
                                                    name: caps.make_and_model.clone(),
                                                    ipv4: ep.ipv4,
                                                    port: ep.port,
                                                    root_path: root,
                                                    caps,
                                                    is_sim: false,
                                                });
                                                found_devices += 1;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // 2. 若 mDNS 多播未回傳 IPP 佇列（例如 QEMU SLIRP），主動以 IPP Get-Printer-Attributes 探測網關 CUPS (:631)
        let has_lan_ipp = self
            .queues
            .iter()
            .any(|q| !q.is_sim && q.proto == PrintQueueProtoKind::IppEverywhere);
        if !has_lan_ipp && self.queues.len() < MAX_PRINT_QUEUES {
            let gw = net_sup.cached_status().gateway;
            if gw != [0; 4] {
                let uri = format!("ipp://{}.{}.{}.{}:631/ipp/print", gw[0], gw[1], gw[2], gw[3]);
                let req_id = self.next_req_id;
                self.next_req_id = self.next_req_id.wrapping_add(1);
                let ipp_probe = encode_ipp_get_printer_attributes(req_id, &uri);
                if let Ok(rep) = send_tcp_http_request::<H, A, B>(
                    net_sup,
                    gw,
                    IPP_DEFAULT_PORT,
                    "POST",
                    "/ipp/print",
                    Some("application/ipp"),
                    &ipp_probe,
                    now_ms,
                    backend,
                    alloc,
                ) {
                    if rep.status_code == 200 {
                        if let Ok(parsed) = parse_ipp_response(&rep.body) {
                            if parsed.status_code <= 0x00FF {
                                let pname = parsed
                                    .printer_name
                                    .unwrap_or_else(|| String::from("Host CUPS IPP"));
                                self.queues.push(PrintQueueEntry {
                                    name: pname,
                                    uri_label: uri,
                                    proto: PrintQueueProtoKind::IppEverywhere,
                                    ipv4: gw,
                                    port: IPP_DEFAULT_PORT,
                                    resource_path: String::from("/ipp/print"),
                                    is_sim: false,
                                });
                                found_devices += 1;
                            }
                        }
                    }
                }
            }
        }

        if let Some(pos) = self
            .queues
            .iter()
            .position(|q| q.proto != PrintQueueProtoKind::BuiltInPdf)
        {
            self.default_idx = pos;
        } else {
            self.default_idx = 0;
        }

        self.last_status_note = if found_devices > 0 {
            format!("mDNS / IPP 探索完成：發現 {} 台網絡列印／掃描設備", found_devices)
        } else {
            String::from("mDNS / IPP 探索完成：區域網絡無回應設備")
        };
        found_devices
    }

    /// 對當前選定佇列提交真實測試頁（Built-in PDF / IPP Port 631 / Raw TCP 9100）
    pub fn submit_test_page<H: ArchHal, A: FrameAllocator, B: NetNicBackend>(
        &mut self,
        net_sup: &mut NetServiceSupervisor,
        backend: &mut B,
        alloc: &mut A,
        now_ms: u64,
    ) -> Result<PrintJobReceipt, &'static str> {
        self.ensure_builtin_pdf_queue();
        let idx = self.default_idx.min(self.queues.len() - 1);
        let q = self.queues[idx].clone();
        let req_id = self.next_req_id;
        self.next_req_id = self.next_req_id.wrapping_add(1);

        let pdf = build_test_page_pdf(&q.name, self.duplex, self.grayscale, req_id);
        let digest = blake3_hash(&pdf);
        let fp = [digest[0], digest[1], digest[2], digest[3]];

        match q.proto {
            PrintQueueProtoKind::BuiltInPdf => {
                let len = pdf.len();
                self.last_pdf_spool = pdf;
                self.jobs_completed = self.jobs_completed.saturating_add(1);
                self.last_status_note = format!(
                    "PDF 佇列已輸出 {}B (BLAKE3 {:02X}{:02X}{:02X}{:02X})",
                    len, fp[0], fp[1], fp[2], fp[3]
                );
                Ok(PrintJobReceipt {
                    queue_name: q.name,
                    protocol: q.proto,
                    job_id: req_id,
                    payload_bytes: len,
                    blake3_prefix: fp,
                })
            }
            PrintQueueProtoKind::IppEverywhere => {
                let ipp_pkt = encode_ipp_print_job(
                    req_id,
                    &q.uri_label,
                    "Liberate-Test-Page",
                    self.duplex,
                    self.grayscale,
                    &pdf,
                );
                let resp_bytes = if q.is_sim {
                    self.sim_server.handle_ipp_request(&ipp_pkt)?
                } else {
                    let rep = send_tcp_http_request::<H, A, B>(
                        net_sup,
                        q.ipv4,
                        q.port,
                        "POST",
                        &q.resource_path,
                        Some("application/ipp"),
                        &ipp_pkt,
                        now_ms,
                        backend,
                        alloc,
                    )?;
                    if rep.status_code != 200 {
                        self.last_status_note = format!("IPP HTTP 錯誤狀態 {}", rep.status_code);
                        return Err("IPP HTTP status not 200");
                    }
                    rep.body
                };
                let parsed = parse_ipp_response(&resp_bytes)?;
                if parsed.status_code > 0x00FF {
                    self.last_status_note = format!("IPP 拒絕作業 (0x{:04X})", parsed.status_code);
                    return Err("IPP status rejected print job");
                }
                let jid = parsed.job_id.unwrap_or(req_id);
                self.jobs_completed = self.jobs_completed.saturating_add(1);
                self.last_status_note = format!(
                    "IPP Print-Job #{} 完成 ({}B · {})",
                    jid,
                    ipp_pkt.len(),
                    if self.duplex { "雙面" } else { "單面" }
                );
                Ok(PrintJobReceipt {
                    queue_name: q.name,
                    protocol: q.proto,
                    job_id: jid,
                    payload_bytes: ipp_pkt.len(),
                    blake3_prefix: fp,
                })
            }
            PrintQueueProtoKind::RawTcp9100 => {
                let pjl_pkt = encode_raw9100_pjl_job(
                    "Liberate-Test-Page",
                    self.duplex,
                    self.grayscale,
                    &pdf,
                );
                if !q.is_sim {
                    let conn = net_sup
                        .tcp_connect::<H, A, B>(q.ipv4, q.port, now_ms, 64, 2, backend, alloc)
                        .map_err(|_| "Raw TCP 9100 connect failed")?;
                    let send_res =
                        net_sup.tcp_send::<H, A, B>(conn, &pjl_pkt, 64, 2, backend, alloc);
                    let _ = net_sup.tcp_close::<H, A, B>(conn, 16, 1, backend, alloc);
                    send_res.map_err(|_| "Raw TCP 9100 send failed")?;
                }
                self.jobs_completed = self.jobs_completed.saturating_add(1);
                self.last_status_note = format!(
                    "Raw 9100 PJL+PDF 已送出 ({}B -> {}:{})",
                    pjl_pkt.len(),
                    q.ipv4[3],
                    q.port
                );
                Ok(PrintJobReceipt {
                    queue_name: q.name,
                    protocol: q.proto,
                    job_id: req_id,
                    payload_bytes: pjl_pkt.len(),
                    blake3_prefix: fp,
                })
            }
        }
    }

    /// 觸發 Mopria eSCL / AirScan HTTP 掃描 (`POST /eSCL/ScanJobs` -> `Location: .../NextDocument`)
    pub fn trigger_escl_scan<H: ArchHal, A: FrameAllocator, B: NetNicBackend>(
        &mut self,
        net_sup: &mut NetServiceSupervisor,
        backend: &mut B,
        alloc: &mut A,
        now_ms: u64,
    ) -> Result<ScanJobReceipt, &'static str> {
        let Some(sc) = self.scanner.clone() else {
            self.last_status_note = String::from("無可用 eSCL 掃描器（請先探索或掛載 ipp-sim0）");
            return Err("no eSCL scanner discovered");
        };
        let dpi = self.active_dpi();
        let settings_xml = build_escl_scan_settings_xml(
            dpi,
            self.grayscale,
            self.duplex && sc.caps.supports_duplex,
        );

        let doc_bytes = if sc.is_sim {
            self.sim_server.handle_escl_scan(&settings_xml)?
        } else {
            let jobs_path = format!("{}/ScanJobs", sc.root_path);
            let create_rep = send_tcp_http_request::<H, A, B>(
                net_sup,
                sc.ipv4,
                sc.port,
                "POST",
                &jobs_path,
                Some("text/xml"),
                &settings_xml,
                now_ms,
                backend,
                alloc,
            )?;
            if create_rep.status_code != 201 && create_rep.status_code != 200 {
                self.last_status_note = format!("eSCL ScanJobs HTTP {}", create_rep.status_code);
                return Err("eSCL POST ScanJobs failed");
            }
            if !create_rep.body.is_empty() && create_rep.location.is_none() {
                create_rep.body
            } else {
                let loc = create_rep
                    .location
                    .unwrap_or_else(|| format!("{}/ScanJobs/1/NextDocument", sc.root_path));
                let next_path = if let Some(idx) = loc.find("/eSCL/") {
                    &loc[idx..]
                } else if loc.starts_with('/') {
                    loc.as_str()
                } else {
                    "/eSCL/ScanJobs/1/NextDocument"
                };
                let full_next = if next_path.ends_with("/NextDocument") {
                    String::from(next_path)
                } else {
                    format!("{}/NextDocument", next_path.trim_end_matches('/'))
                };
                let doc_rep = send_tcp_http_request::<H, A, B>(
                    net_sup,
                    sc.ipv4,
                    sc.port,
                    "GET",
                    &full_next,
                    None,
                    &[],
                    now_ms,
                    backend,
                    alloc,
                )?;
                if doc_rep.status_code != 200 || doc_rep.body.is_empty() {
                    return Err("eSCL NextDocument retrieval failed");
                }
                doc_rep.body
            }
        };

        let digest = blake3_hash(&doc_bytes);
        let fp = [digest[0], digest[1], digest[2], digest[3]];
        let dlen = doc_bytes.len();
        self.last_pdf_spool = doc_bytes;
        self.scans_completed = self.scans_completed.saturating_add(1);
        self.last_status_note = format!(
            "eSCL {} DPI 掃描完成：{}B [BLAKE3 {:02X}{:02X}]",
            dpi, dlen, fp[0], fp[1]
        );
        Ok(ScanJobReceipt {
            scanner_name: sc.name,
            dpi,
            grayscale: self.grayscale,
            document_bytes: dlen,
            blake3_prefix: fp,
        })
    }

    pub fn export_shell_snapshot(&self) -> PrintScanShellExport {
        let has_network_device = self
            .queues
            .iter()
            .any(|q| q.proto != PrintQueueProtoKind::BuiltInPdf)
            || self.scanner.is_some();

        let banner_title = if has_network_device {
            let q = &self.queues[self.default_idx.min(self.queues.len() - 1)];
            if let Some(ref sc) = self.scanner {
                format!("{}  |  eSCL: {}", q.name, sc.name)
            } else {
                format!("{}  |  {}", q.name, q.uri_label)
            }
        } else {
            String::new()
        };

        let banner_sub = if !self.last_status_note.is_empty() {
            self.last_status_note.clone()
        } else if has_network_device {
            let q = &self.queues[self.default_idx.min(self.queues.len() - 1)];
            format!(
                "{}  |  Jobs:{}  Scans:{}  mDNS:{}",
                q.uri_label, self.jobs_completed, self.scans_completed, self.mdns_queries_sent
            )
        } else {
            String::new()
        };

        let mut queues = Vec::with_capacity(self.queues.len().min(MAX_PRINT_QUEUES));
        for q in self.queues.iter().take(MAX_PRINT_QUEUES) {
            queues.push(PrintQueueSnapshot {
                name: q.name.clone(),
                uri_label: q.uri_label.clone(),
                proto: q.proto,
                online: true,
            });
        }

        PrintScanShellExport {
            has_network_device,
            sim_attached: self.sim_attached,
            scanner_available: self.scanner.is_some(),
            default_idx: self.default_idx.min(queues.len().saturating_sub(1)),
            duplex: self.duplex,
            grayscale: self.grayscale,
            mdns_discovery: self.mdns_discovery,
            scanner_dpi_idx: self.scanner_dpi_idx,
            banner_title,
            banner_sub,
            discover_badge: format!("UDP:{}", self.mdns_queries_sent),
            job_badge: format!("Jobs:{}", self.jobs_completed),
            scanner_badge: if self.scanner.is_some() {
                format!("S:{}", self.scans_completed)
            } else {
                String::from("Offline")
            },
            queues,
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::net_sup::NicBackendInfo;
    use kernel_hal::{MockHal, PhysAddr};

    struct DummyAlloc(PhysAddr);
    impl FrameAllocator for DummyAlloc {
        fn alloc_frame_4k(&mut self) -> Option<PhysAddr> {
            let p = self.0;
            self.0 += 4096;
            Some(p)
        }
        fn free_frame_4k(&mut self, _p: PhysAddr) {}
    }

    struct OfflineNic;
    impl NetNicBackend for OfflineNic {
        fn query_info(&mut self) -> Result<NicBackendInfo, i32> {
            Err(-1)
        }
        fn tx_frame(&mut self, _frame: &[u8]) -> Result<(), i32> {
            Err(-1)
        }
        fn rx_poll_frame(&mut self, _dst: &mut [u8]) -> Result<Option<usize>, i32> {
            Ok(None)
        }
    }

    /// 測試輔助：組裝標準二進位 mDNS 回應封包（含 `0xC0` 名稱壓縮指標之 PTR + SRV + TXT + A 記錄）
    pub(crate) fn build_sample_mdns_ipp_escl_response(tx_id: u16) -> Vec<u8> {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&tx_id.to_be_bytes());
        pkt.extend_from_slice(&0x8400u16.to_be_bytes()); // Response + Authoritative
        pkt.extend_from_slice(&0u16.to_be_bytes()); // QDCOUNT = 0
        pkt.extend_from_slice(&2u16.to_be_bytes()); // ANCOUNT = 2 (IPP PTR + eSCL PTR)
        pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
        pkt.extend_from_slice(&5u16.to_be_bytes()); // ARCOUNT = 5 (2 SRV + 2 TXT + 1 A)

        let push_rr = |buf: &mut Vec<u8>, name: &str, rtype: u16, rdata: &[u8]| {
            encode_dns_name(name, buf).unwrap();
            buf.extend_from_slice(&rtype.to_be_bytes());
            buf.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
            buf.extend_from_slice(&120u32.to_be_bytes());
            buf.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            buf.extend_from_slice(rdata);
        };

        // Answer 1: _ipp._tcp.local PTR -> Office-LaserJet._ipp._tcp.local
        let mut ptr1 = Vec::new();
        encode_dns_name("Office-LaserJet._ipp._tcp.local", &mut ptr1).unwrap();
        push_rr(&mut pkt, "_ipp._tcp.local", DNS_TYPE_PTR, &ptr1);

        // Answer 2: _uscan._tcp.local PTR -> Office-AirScan._uscan._tcp.local
        let mut ptr2 = Vec::new();
        encode_dns_name("Office-AirScan._uscan._tcp.local", &mut ptr2).unwrap();
        push_rr(&mut pkt, "_uscan._tcp.local", DNS_TYPE_PTR, &ptr2);

        // Additional 1: SRV for Office-LaserJet._ipp._tcp.local -> mfp.local:631
        let mut srv1 = Vec::new();
        srv1.extend_from_slice(&0u16.to_be_bytes());
        srv1.extend_from_slice(&0u16.to_be_bytes());
        srv1.extend_from_slice(&631u16.to_be_bytes());
        encode_dns_name("mfp.local", &mut srv1).unwrap();
        push_rr(&mut pkt, "Office-LaserJet._ipp._tcp.local", DNS_TYPE_SRV, &srv1);

        // Additional 2: TXT for Office-LaserJet._ipp._tcp.local (rp=ipp/print)
        let txt1 = b"\x0Crp=ipp/print\x08Duplex=T";
        push_rr(&mut pkt, "Office-LaserJet._ipp._tcp.local", DNS_TYPE_TXT, txt1);

        // Additional 3: SRV for Office-AirScan._uscan._tcp.local -> mfp.local:8080
        let mut srv2 = Vec::new();
        srv2.extend_from_slice(&0u16.to_be_bytes());
        srv2.extend_from_slice(&0u16.to_be_bytes());
        srv2.extend_from_slice(&8080u16.to_be_bytes());
        encode_dns_name("mfp.local", &mut srv2).unwrap();
        push_rr(&mut pkt, "Office-AirScan._uscan._tcp.local", DNS_TYPE_SRV, &srv2);

        // Additional 4: TXT for Office-AirScan._uscan._tcp.local (rs=eSCL)
        let txt2 = b"\x07rs=eSCL";
        push_rr(&mut pkt, "Office-AirScan._uscan._tcp.local", DNS_TYPE_TXT, txt2);

        // Additional 5: A record for mfp.local -> 192.168.50.80
        push_rr(&mut pkt, "mfp.local", DNS_TYPE_A, &[192, 168, 50, 80]);

        pkt
    }

    #[test]
    fn verify_x8a_mdns_dns_sd_codec_and_pointer_loop_guard() {
        let mut qbuf = [0u8; 192];
        let qlen = encode_mdns_ptr_query(0x1234, &["_ipp._tcp.local", "_uscan._tcp.local"], &mut qbuf)
            .expect("encode_mdns_ptr_query");
        assert!(qlen > 24);
        assert_eq!(&qbuf[0..2], &[0x12, 0x34]);
        assert_eq!(u16::from_be_bytes([qbuf[4], qbuf[5]]), 2);

        // 解析完整 PTR + SRV + TXT + A 回應
        let resp = build_sample_mdns_ipp_escl_response(0x1234);
        let eps = parse_mdns_response(&resp, [224, 0, 0, 251]).expect("parse_mdns_response");
        assert_eq!(eps.len(), 2);
        assert_eq!(eps[0].kind, DiscoveredServiceKind::IppPrinter);
        assert_eq!(eps[0].instance_name, "Office-LaserJet");
        assert_eq!(eps[0].ipv4, [192, 168, 50, 80]);
        assert_eq!(eps[0].port, 631);
        assert_eq!(eps[0].resource_path, "ipp/print");

        assert_eq!(eps[1].kind, DiscoveredServiceKind::EsclScanner);
        assert_eq!(eps[1].instance_name, "Office-AirScan");
        assert_eq!(eps[1].ipv4, [192, 168, 50, 80]);
        assert_eq!(eps[1].port, 8080);
        assert_eq!(eps[1].resource_path, "eSCL");

        // 惡意自指壓縮指標 (offset 12 -> 0xC0 0x0C) 必被安全拒絕，絕不死循環
        let mut evil = [0u8; 16];
        evil[6..8].copy_from_slice(&1u16.to_be_bytes());
        evil[12] = 0xC0;
        evil[13] = 0x0C;
        assert!(decode_dns_name(&evil, 12).is_err());
    }

    #[test]
    fn verify_x8a_honest_pdf_default_ipp11_raw9100_and_escl_sim_pipeline() {
        let mut sub = PrintScanSubsystem::new();
        let mut sup = NetServiceSupervisor::new();
        let mut nic = OfflineNic;
        let mut alloc = DummyAlloc(0x3000_0000);

        // 1. 開機預設無假印表機，僅有誠實 Save as PDF 佇列且可輸出合法 %PDF-1.4
        let snap0 = sub.export_shell_snapshot();
        assert!(!snap0.has_network_device);
        assert!(!snap0.scanner_available);
        assert_eq!(snap0.queues.len(), 1);
        assert_eq!(snap0.queues[0].proto, PrintQueueProtoKind::BuiltInPdf);

        let pdf_rec = sub
            .submit_test_page::<MockHal, _, _>(&mut sup, &mut nic, &mut alloc, 100)
            .expect("built-in PDF print");
        assert_eq!(pdf_rec.protocol, PrintQueueProtoKind::BuiltInPdf);
        assert!(sub.last_pdf_spool.starts_with(b"%PDF-1.4\n"));

        // 2. 掛載 ipp-sim0：驗證真實二進位 IPP/1.1 Print-Job、Raw 9100 PJL+PDF 與 eSCL 600 DPI 掃描
        sub.attach_virtual_sim();
        sub.duplex = true;
        sub.grayscale = true;
        sub.scanner_dpi_idx = 2; // 600 DPI

        let ipp_rec = sub
            .submit_test_page::<MockHal, _, _>(&mut sup, &mut nic, &mut alloc, 200)
            .expect("IPP sim print");
        assert_eq!(ipp_rec.protocol, PrintQueueProtoKind::IppEverywhere);
        assert_eq!(ipp_rec.job_id, 100);

        sub.select_queue(2); // Raw 9100
        let raw_rec = sub
            .submit_test_page::<MockHal, _, _>(&mut sup, &mut nic, &mut alloc, 250)
            .expect("Raw 9100 sim print");
        assert_eq!(raw_rec.protocol, PrintQueueProtoKind::RawTcp9100);

        let scan_rec = sub
            .trigger_escl_scan::<MockHal, _, _>(&mut sup, &mut nic, &mut alloc, 300)
            .expect("eSCL 600 DPI scan");
        assert_eq!(scan_rec.dpi, 600);
        assert!(scan_rec.grayscale);
        assert!(scan_rec.document_bytes > 120);

        sub.detach_virtual_sim();
        assert!(!sub.export_shell_snapshot().has_network_device);
    }
}
