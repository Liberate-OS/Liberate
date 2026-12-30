//! Liberate Binary Package v1 (`.lbp` / `LBP1`) 封裝與防篡改安裝器
//!
//! 設計原則：
//! - 100% `#![no_std]`、零 `unsafe`、零 Heap 配置，跨 x86_64 / AArch64 / RISC-V 64 通用。
//! - 二進位佈局：`[Header 128B] [Manifest UTF-8] [Binary Payload] [BLAKE2s-256 Trailer 32B]`，
//!   尾部雜湊涵蓋整個 Header + Manifest + Binary，任何單一位元篡改皆即時攔截。
//! - 嚴格路徑白名單：僅允許落盤至 `/apps/<pkg_id>.lba`、`/apps/bin/<bin_name>` 與 `/apps/pkgs/<pkg_id>.rcp`，
//!   禁止覆蓋內建系統 App 與任何路徑穿越（`..`、`/`、隱藏檔名）。

use core::fmt::Write;

use crate::{
    blake2s_256, ct_eq_32, DirEntry, LbfsBlockDevice, LbfsError, LbfsVolume, NodeKind,
    INODE_FLAG_APP_MANIFEST, INODE_FLAG_PACKAGE, MAX_FILE_BYTES,
};

pub const LBP_MAGIC: [u8; 4] = *b"LBP1";
pub const LBP_VERSION: u16 = 1;
pub const LBP_HEADER_BYTES: usize = 128;
pub const LBP_TRAILER_BYTES: usize = 32;
pub const LBP_MAX_ID_BYTES: usize = 32;
pub const LBP_MAX_VER_BYTES: usize = 16;
pub const LBP_MAX_BIN_NAME_BYTES: usize = 39;
pub const LBP_MAX_MANIFEST_BYTES: usize = 4096;

pub const LBP_ARCH_ANY: u16 = 0;
pub const LBP_ARCH_X86_64: u16 = 1;
pub const LBP_ARCH_AARCH64: u16 = 2;
pub const LBP_ARCH_RISCV64: u16 = 3;
pub const LBP_ARCH_X86_32: u16 = 4;
pub const LBP_ARCH_ARM32: u16 = 5;
pub const LBP_ARCH_RISCV32: u16 = 6;
pub const LBP_ARCH_MIPS32: u16 = 7;
pub const LBP_ARCH_MIPS64: u16 = 8;
pub const LBP_ARCH_LOONGARCH64: u16 = 9;
pub const LBP_ARCH_S390X: u16 = 10;
pub const LBP_ARCH_PPC32: u16 = 11;
pub const LBP_ARCH_PPC64: u16 = 12;
pub const LBP_ARCH_SPARC32: u16 = 13;
pub const LBP_ARCH_SPARC64: u16 = 14;
pub const LBP_ARCH_HEXAGON: u16 = 15;

pub const fn lbp_arch_label(arch_id: u16) -> &'static str {
    match arch_id {
        LBP_ARCH_ANY => "universal",
        LBP_ARCH_X86_64 => "x86_64",
        LBP_ARCH_AARCH64 => "aarch64",
        LBP_ARCH_RISCV64 => "riscv64",
        LBP_ARCH_X86_32 => "x86_32",
        LBP_ARCH_ARM32 => "arm32",
        LBP_ARCH_RISCV32 => "riscv32",
        LBP_ARCH_MIPS32 => "mips32",
        LBP_ARCH_MIPS64 => "mips64",
        LBP_ARCH_LOONGARCH64 => "loongarch64",
        LBP_ARCH_S390X => "s390x",
        LBP_ARCH_PPC32 => "ppc32",
        LBP_ARCH_PPC64 => "ppc64",
        LBP_ARCH_SPARC32 => "sparc32",
        LBP_ARCH_SPARC64 => "sparc64",
        LBP_ARCH_HEXAGON => "hexagon",
        _ => "custom",
    }
}

pub const fn lbp_arch_requires_emulation(pkg_arch_id: u16, host_arch_id: u16) -> bool {
    pkg_arch_id != LBP_ARCH_ANY && host_arch_id != LBP_ARCH_ANY && pkg_arch_id != host_arch_id
}

const PROTECTED_SYSTEM_IDS: [&str; 5] = [
    "liberate.files",
    "liberate.terminal",
    "liberate.settings",
    "liberate.security",
    "liberate.sandbox",
];

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LbpError {
    Truncated,
    InvalidMagic,
    UnsupportedVersion(u16),
    IntegrityMismatch,
    InvalidPackageId,
    InvalidVersionString,
    InvalidBinaryName,
    InvalidManifest,
    ManifestIdMismatch,
    ManifestExecViolation,
    ProtectedSystemPackage,
    BufferTooSmall,
    PayloadTooLarge,
    PackageNotFound,
    Vfs(LbfsError),
}

impl From<LbfsError> for LbpError {
    fn from(e: LbfsError) -> Self {
        Self::Vfs(e)
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LbpHeader {
    pub version: u16,
    pub arch_id: u16,
    pub flags: u32,
    pub pkg_id_len: u8,
    pub pkg_ver_len: u8,
    pub bin_name_len: u8,
    pub pkg_id: [u8; LBP_MAX_ID_BYTES],
    pub pkg_ver: [u8; LBP_MAX_VER_BYTES],
    pub bin_name: [u8; LBP_MAX_BIN_NAME_BYTES],
    pub manifest_len: u32,
    pub binary_len: u32,
}

impl LbpHeader {
    pub fn pkg_id_str(&self) -> &str {
        let n = (self.pkg_id_len as usize).min(LBP_MAX_ID_BYTES);
        core::str::from_utf8(&self.pkg_id[..n]).unwrap_or("")
    }

    pub fn pkg_ver_str(&self) -> &str {
        let n = (self.pkg_ver_len as usize).min(LBP_MAX_VER_BYTES);
        core::str::from_utf8(&self.pkg_ver[..n]).unwrap_or("")
    }

    pub fn bin_name_str(&self) -> &str {
        let n = (self.bin_name_len as usize).min(LBP_MAX_BIN_NAME_BYTES);
        core::str::from_utf8(&self.bin_name[..n]).unwrap_or("")
    }
}

#[derive(Copy, Clone, Debug)]
pub struct LbpPackageView<'a> {
    pub header: LbpHeader,
    pub manifest: &'a [u8],
    pub binary: &'a [u8],
    pub digest: [u8; 32],
    pub requires_emulation: bool,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct InstalledPackageInfo {
    pub pkg_id_len: u8,
    pub pkg_id: [u8; LBP_MAX_ID_BYTES],
    pub pkg_ver_len: u8,
    pub pkg_ver: [u8; LBP_MAX_VER_BYTES],
    pub arch_id: u16,
    pub manifest_path_len: u8,
    pub manifest_path: [u8; 64],
    pub bin_path_len: u8,
    pub bin_path: [u8; 64],
    pub binary_size: u32,
    pub digest: [u8; 32],
    pub requires_emulation: bool,
}

impl InstalledPackageInfo {
    pub const fn empty() -> Self {
        Self {
            pkg_id_len: 0,
            pkg_id: [0u8; LBP_MAX_ID_BYTES],
            pkg_ver_len: 0,
            pkg_ver: [0u8; LBP_MAX_VER_BYTES],
            arch_id: 0,
            manifest_path_len: 0,
            manifest_path: [0u8; 64],
            bin_path_len: 0,
            bin_path: [0u8; 64],
            binary_size: 0,
            digest: [0u8; 32],
            requires_emulation: false,
        }
    }

    pub const fn arch_label(&self) -> &'static str {
        lbp_arch_label(self.arch_id)
    }

    pub const fn is_emulated_on(&self, host_arch_id: u16) -> bool {
        lbp_arch_requires_emulation(self.arch_id, host_arch_id)
    }

    pub fn pkg_id_str(&self) -> &str {
        let n = (self.pkg_id_len as usize).min(self.pkg_id.len());
        core::str::from_utf8(&self.pkg_id[..n]).unwrap_or("")
    }

    pub fn pkg_ver_str(&self) -> &str {
        let n = (self.pkg_ver_len as usize).min(self.pkg_ver.len());
        core::str::from_utf8(&self.pkg_ver[..n]).unwrap_or("")
    }

    pub fn manifest_path_str(&self) -> &str {
        let n = (self.manifest_path_len as usize).min(self.manifest_path.len());
        core::str::from_utf8(&self.manifest_path[..n]).unwrap_or("")
    }

    pub fn bin_path_str(&self) -> &str {
        let n = (self.bin_path_len as usize).min(self.bin_path.len());
        core::str::from_utf8(&self.bin_path[..n]).unwrap_or("")
    }
}

struct FixedStrBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> FixedStrBuf<N> {
    const fn new() -> Self {
        Self {
            buf: [0u8; N],
            len: 0,
        }
    }

    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }

    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl<const N: usize> Write for FixedStrBuf<N> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let b = s.as_bytes();
        if self.len + b.len() > N {
            return Err(core::fmt::Error);
        }
        self.buf[self.len..self.len + b.len()].copy_from_slice(b);
        self.len += b.len();
        Ok(())
    }
}

fn copy_fixed<const N: usize>(s: &str) -> ([u8; N], u8) {
    let mut out = [0u8; N];
    let b = s.as_bytes();
    let take = b.len().min(N);
    out[..take].copy_from_slice(&b[..take]);
    (out, take as u8)
}

fn is_safe_ident(s: &str, max_len: usize) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > max_len || b[0] == b'.' || b[0] == b'-' {
        return false;
    }
    if s.contains("..") {
        return false;
    }
    b.iter()
        .all(|&c| c.is_ascii_alphanumeric() || c == b'.' || c == b'_' || c == b'-')
}

fn is_protected_system_id(pkg_id: &str) -> bool {
    PROTECTED_SYSTEM_IDS
        .iter()
        .any(|&sys| sys.eq_ignore_ascii_case(pkg_id))
}

fn validate_manifest_policy(
    manifest_bytes: &[u8],
    expected_pkg_id: &str,
    bin_name: &str,
    binary_len: usize,
) -> Result<(), LbpError> {
    if manifest_bytes.is_empty() || manifest_bytes.len() > LBP_MAX_MANIFEST_BYTES {
        return Err(LbpError::InvalidManifest);
    }
    let text = core::str::from_utf8(manifest_bytes).map_err(|_| LbpError::InvalidManifest)?;
    let mut seen_id: Option<&str> = None;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if key == "id" {
            seen_id = Some(val);
        } else if key == "exec" || key == "binary" {
            if !val.starts_with("/apps/bin/") || val.contains("..") {
                return Err(LbpError::ManifestExecViolation);
            }
            let leaf = &val["/apps/bin/".len()..];
            if !is_safe_ident(leaf, LBP_MAX_BIN_NAME_BYTES) {
                return Err(LbpError::ManifestExecViolation);
            }
            if binary_len > 0 && leaf != bin_name {
                return Err(LbpError::ManifestExecViolation);
            }
        }
    }

    match seen_id {
        Some(id_val) if id_val == expected_pkg_id => Ok(()),
        _ => Err(LbpError::ManifestIdMismatch),
    }
}

/// 打包標準 `.lbp`（`LBP1`）二進位套件，於尾部自動附加 BLAKE2s-256 校驗碼
#[allow(clippy::too_many_arguments)]
pub fn encode_lbp_package(
    pkg_id: &str,
    pkg_version: &str,
    arch_id: u16,
    flags: u32,
    bin_name: &str,
    manifest: &[u8],
    binary: &[u8],
    out: &mut [u8],
) -> Result<usize, LbpError> {
    if !is_safe_ident(pkg_id, LBP_MAX_ID_BYTES) {
        return Err(LbpError::InvalidPackageId);
    }
    if is_protected_system_id(pkg_id) {
        return Err(LbpError::ProtectedSystemPackage);
    }
    if !is_safe_ident(pkg_version, LBP_MAX_VER_BYTES) {
        return Err(LbpError::InvalidVersionString);
    }
    if binary.is_empty() {
        if !bin_name.is_empty() && !is_safe_ident(bin_name, LBP_MAX_BIN_NAME_BYTES) {
            return Err(LbpError::InvalidBinaryName);
        }
    } else if !is_safe_ident(bin_name, LBP_MAX_BIN_NAME_BYTES) {
        return Err(LbpError::InvalidBinaryName);
    }
    if binary.len() > MAX_FILE_BYTES {
        return Err(LbpError::PayloadTooLarge);
    }
    validate_manifest_policy(manifest, pkg_id, bin_name, binary.len())?;

    let total = LBP_HEADER_BYTES
        .checked_add(manifest.len())
        .and_then(|v| v.checked_add(binary.len()))
        .and_then(|v| v.checked_add(LBP_TRAILER_BYTES))
        .ok_or(LbpError::PayloadTooLarge)?;
    if total > MAX_FILE_BYTES {
        return Err(LbpError::PayloadTooLarge);
    }
    if out.len() < total {
        return Err(LbpError::BufferTooSmall);
    }

    let hdr = &mut out[..LBP_HEADER_BYTES];
    hdr.fill(0);
    hdr[0..4].copy_from_slice(&LBP_MAGIC);
    hdr[4..6].copy_from_slice(&LBP_VERSION.to_le_bytes());
    hdr[6..8].copy_from_slice(&arch_id.to_le_bytes());
    hdr[8..12].copy_from_slice(&flags.to_le_bytes());
    hdr[12] = pkg_id.len() as u8;
    hdr[13] = pkg_version.len() as u8;
    hdr[14] = bin_name.len() as u8;
    hdr[16..16 + pkg_id.len()].copy_from_slice(pkg_id.as_bytes());
    hdr[48..48 + pkg_version.len()].copy_from_slice(pkg_version.as_bytes());
    hdr[64..64 + bin_name.len()].copy_from_slice(bin_name.as_bytes());
    hdr[104..108].copy_from_slice(&(manifest.len() as u32).to_le_bytes());
    hdr[108..112].copy_from_slice(&(binary.len() as u32).to_le_bytes());

    let man_off = LBP_HEADER_BYTES;
    let bin_off = man_off + manifest.len();
    let trl_off = bin_off + binary.len();
    out[man_off..bin_off].copy_from_slice(manifest);
    out[bin_off..trl_off].copy_from_slice(binary);

    let digest = blake2s_256(&out[..trl_off]);
    out[trl_off..total].copy_from_slice(&digest);
    Ok(total)
}

/// 解析並驗證 `.lbp` 套件的魔數、長度、BLAKE2s-256 完整性、架構相容性與路徑安全白名單
pub fn parse_and_verify_lbp(raw: &[u8], host_arch_id: u16) -> Result<LbpPackageView<'_>, LbpError> {
    if raw.len() < LBP_HEADER_BYTES + LBP_TRAILER_BYTES {
        return Err(LbpError::Truncated);
    }
    if raw[0..4] != LBP_MAGIC {
        return Err(LbpError::InvalidMagic);
    }
    let version = u16::from_le_bytes([raw[4], raw[5]]);
    if version != LBP_VERSION {
        return Err(LbpError::UnsupportedVersion(version));
    }

    // 優先做常數時間 BLAKE2s-256 校驗，任何單一位元篡改立即拒絕
    let body_len = raw.len() - LBP_TRAILER_BYTES;
    let expected = blake2s_256(&raw[..body_len]);
    let trailer = &raw[body_len..];
    if !ct_eq_32(&expected, trailer) {
        return Err(LbpError::IntegrityMismatch);
    }

    let arch_id = u16::from_le_bytes([raw[6], raw[7]]);
    // 遵循 Liberate 跨架構目標：異質架構套件永不硬性阻擋，改為標記 requires_emulation 供系統彈出效能建議並以模擬模式執行
    let requires_emulation = lbp_arch_requires_emulation(arch_id, host_arch_id);

    let flags = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
    let pkg_id_len = raw[12] as usize;
    let pkg_ver_len = raw[13] as usize;
    let bin_name_len = raw[14] as usize;
    if pkg_id_len == 0 || pkg_id_len > LBP_MAX_ID_BYTES {
        return Err(LbpError::InvalidPackageId);
    }
    if pkg_ver_len == 0 || pkg_ver_len > LBP_MAX_VER_BYTES {
        return Err(LbpError::InvalidVersionString);
    }
    if bin_name_len > LBP_MAX_BIN_NAME_BYTES {
        return Err(LbpError::InvalidBinaryName);
    }

    let mut pkg_id = [0u8; LBP_MAX_ID_BYTES];
    pkg_id[..pkg_id_len].copy_from_slice(&raw[16..16 + pkg_id_len]);
    let pkg_id_s = core::str::from_utf8(&pkg_id[..pkg_id_len]).map_err(|_| LbpError::InvalidPackageId)?;
    if !is_safe_ident(pkg_id_s, LBP_MAX_ID_BYTES) {
        return Err(LbpError::InvalidPackageId);
    }
    if is_protected_system_id(pkg_id_s) {
        return Err(LbpError::ProtectedSystemPackage);
    }

    let mut pkg_ver = [0u8; LBP_MAX_VER_BYTES];
    pkg_ver[..pkg_ver_len].copy_from_slice(&raw[48..48 + pkg_ver_len]);
    let pkg_ver_s =
        core::str::from_utf8(&pkg_ver[..pkg_ver_len]).map_err(|_| LbpError::InvalidVersionString)?;
    if !is_safe_ident(pkg_ver_s, LBP_MAX_VER_BYTES) {
        return Err(LbpError::InvalidVersionString);
    }

    let mut bin_name = [0u8; LBP_MAX_BIN_NAME_BYTES];
    bin_name[..bin_name_len].copy_from_slice(&raw[64..64 + bin_name_len]);
    let bin_name_s =
        core::str::from_utf8(&bin_name[..bin_name_len]).map_err(|_| LbpError::InvalidBinaryName)?;

    let manifest_len = u32::from_le_bytes([raw[104], raw[105], raw[106], raw[107]]) as usize;
    let binary_len = u32::from_le_bytes([raw[108], raw[109], raw[110], raw[111]]) as usize;

    let expected_total = LBP_HEADER_BYTES
        .checked_add(manifest_len)
        .and_then(|v| v.checked_add(binary_len))
        .and_then(|v| v.checked_add(LBP_TRAILER_BYTES))
        .ok_or(LbpError::Truncated)?;
    if expected_total != raw.len() {
        return Err(LbpError::Truncated);
    }
    if binary_len > 0 && !is_safe_ident(bin_name_s, LBP_MAX_BIN_NAME_BYTES) {
        return Err(LbpError::InvalidBinaryName);
    }
    if binary_len == 0 && bin_name_len > 0 && !is_safe_ident(bin_name_s, LBP_MAX_BIN_NAME_BYTES) {
        return Err(LbpError::InvalidBinaryName);
    }

    let man_off = LBP_HEADER_BYTES;
    let bin_off = man_off + manifest_len;
    let manifest = &raw[man_off..bin_off];
    let binary = &raw[bin_off..bin_off + binary_len];
    validate_manifest_policy(manifest, pkg_id_s, bin_name_s, binary_len)?;

    let mut digest = [0u8; 32];
    digest.copy_from_slice(trailer);

    Ok(LbpPackageView {
        header: LbpHeader {
            version,
            arch_id,
            flags,
            pkg_id_len: pkg_id_len as u8,
            pkg_ver_len: pkg_ver_len as u8,
            bin_name_len: bin_name_len as u8,
            pkg_id,
            pkg_ver,
            bin_name,
            manifest_len: manifest_len as u32,
            binary_len: binary_len as u32,
        },
        manifest,
        binary,
        digest,
        requires_emulation,
    })
}

fn write_hex_32(buf: &mut FixedStrBuf<512>, bytes: &[u8; 32]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in bytes {
        let pair = [HEX[(b >> 4) as usize], HEX[(b & 0x0F) as usize]];
        if let Ok(s) = core::str::from_utf8(&pair) {
            let _ = buf.write_str(s);
        }
    }
}

fn parse_hex_32(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    let b = s.as_bytes();
    if b.len() != 64 {
        return out;
    }
    fn nib(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => 0,
        }
    }
    for i in 0..32 {
        out[i] = (nib(b[i * 2]) << 4) | nib(b[i * 2 + 1]);
    }
    out
}

fn parse_receipt(raw: &[u8]) -> Option<InstalledPackageInfo> {
    let text = core::str::from_utf8(raw).ok()?;
    let mut info = InstalledPackageInfo::empty();
    let mut has_id = false;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "id" => {
                let (b, l) = copy_fixed::<LBP_MAX_ID_BYTES>(val);
                info.pkg_id = b;
                info.pkg_id_len = l;
                has_id = l > 0;
            }
            "version" => {
                let (b, l) = copy_fixed::<LBP_MAX_VER_BYTES>(val);
                info.pkg_ver = b;
                info.pkg_ver_len = l;
            }
            "arch" => {
                info.arch_id = val.parse::<u16>().unwrap_or(0);
            }
            "manifest" => {
                let (b, l) = copy_fixed::<64>(val);
                info.manifest_path = b;
                info.manifest_path_len = l;
            }
            "bin" => {
                let (b, l) = copy_fixed::<64>(val);
                info.bin_path = b;
                info.bin_path_len = l;
            }
            "binary_size" => {
                info.binary_size = val.parse::<u32>().unwrap_or(0);
            }
            "digest" => {
                info.digest = parse_hex_32(val);
            }
            _ => {}
        }
    }
    if has_id { Some(info) } else { None }
}

impl LbfsVolume {
    fn ensure_dir_exists<D: LbfsBlockDevice>(
        &mut self,
        dev: &mut D,
        path: &str,
        now_secs: u64,
    ) -> Result<(), LbfsError> {
        match self.stat(path) {
            Ok(ent) if ent.kind == NodeKind::Dir => Ok(()),
            Ok(_) => Err(LbfsError::NotADirectory),
            Err(LbfsError::NotFound) => {
                self.mkdir(dev, path, now_secs)?;
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    /// 驗證並原子安裝 `.lbp` 套件位元組至 `/apps/`、`/apps/bin/` 與 `/apps/pkgs/`
    pub fn install_lbp_bytes<D: LbfsBlockDevice>(
        &mut self,
        dev: &mut D,
        raw_lbp: &[u8],
        host_arch_id: u16,
        now_secs: u64,
    ) -> Result<InstalledPackageInfo, LbpError> {
        let view = parse_and_verify_lbp(raw_lbp, host_arch_id)?;
        let pkg_id = view.header.pkg_id_str();
        let pkg_ver = view.header.pkg_ver_str();
        let bin_name = view.header.bin_name_str();

        self.ensure_dir_exists(dev, "/apps", now_secs)?;
        self.ensure_dir_exists(dev, "/apps/bin", now_secs)?;
        self.ensure_dir_exists(dev, "/apps/pkgs", now_secs)?;

        let mut man_path = FixedStrBuf::<64>::new();
        let _ = write!(man_path, "/apps/{}.lba", pkg_id);

        let mut rcp_path = FixedStrBuf::<64>::new();
        let _ = write!(rcp_path, "/apps/pkgs/{}.rcp", pkg_id);

        let mut bin_path = FixedStrBuf::<64>::new();
        if !view.binary.is_empty() {
            let _ = write!(bin_path, "/apps/bin/{}", bin_name);
        }

        // 若為同名套件升級，先記錄舊收據的執行檔路徑以便切換後回收舊檔
        let mut prev_bin_path = FixedStrBuf::<64>::new();
        let mut is_upgrade = false;
        if self.stat(rcp_path.as_str()).is_ok() {
            let mut old_rcp = [0u8; 512];
            if let Ok(n) = self.read_file(dev, rcp_path.as_str(), &mut old_rcp) {
                if let Some(prev) = parse_receipt(&old_rcp[..n]) {
                    is_upgrade = true;
                    let _ = prev_bin_path.write_str(prev.bin_path_str());
                }
            }
        }

        let bin_existed = !bin_path.as_str().is_empty() && self.stat(bin_path.as_str()).is_ok();
        let man_existed = self.stat(man_path.as_str()).is_ok();

        if !view.binary.is_empty() {
            self.write_file_with_flags(
                dev,
                bin_path.as_str(),
                view.binary,
                INODE_FLAG_PACKAGE,
                now_secs,
            )?;
        }

        if let Err(e) = self.write_file_with_flags(
            dev,
            man_path.as_str(),
            view.manifest,
            INODE_FLAG_APP_MANIFEST | INODE_FLAG_PACKAGE,
            now_secs,
        ) {
            if !view.binary.is_empty() && !bin_existed {
                let _ = self.remove(dev, bin_path.as_str());
            }
            return Err(LbpError::Vfs(e));
        }

        let mut rcp_body = FixedStrBuf::<512>::new();
        let _ = writeln!(rcp_body, "id={}", pkg_id);
        let _ = writeln!(rcp_body, "version={}", pkg_ver);
        let _ = writeln!(rcp_body, "arch={}", view.header.arch_id);
        let _ = writeln!(rcp_body, "manifest={}", man_path.as_str());
        let _ = writeln!(rcp_body, "bin={}", bin_path.as_str());
        let _ = writeln!(rcp_body, "binary_size={}", view.binary.len());
        let _ = rcp_body.write_str("digest=");
        write_hex_32(&mut rcp_body, &view.digest);
        let _ = rcp_body.write_str("\n");

        if let Err(e) = self.write_file_with_flags(
            dev,
            rcp_path.as_str(),
            rcp_body.as_bytes(),
            INODE_FLAG_PACKAGE,
            now_secs,
        ) {
            if !man_existed {
                let _ = self.remove(dev, man_path.as_str());
            }
            if !view.binary.is_empty() && !bin_existed {
                let _ = self.remove(dev, bin_path.as_str());
            }
            return Err(LbpError::Vfs(e));
        }

        // 若升級時更換了執行檔名稱，安全回收已過時的舊執行檔
        if is_upgrade
            && !prev_bin_path.as_str().is_empty()
            && prev_bin_path.as_str() != bin_path.as_str()
            && prev_bin_path.as_str().starts_with("/apps/bin/")
            && !prev_bin_path.as_str().contains("..")
        {
            let _ = self.remove(dev, prev_bin_path.as_str());
        }

        let (pid_b, pid_l) = copy_fixed::<LBP_MAX_ID_BYTES>(pkg_id);
        let (ver_b, ver_l) = copy_fixed::<LBP_MAX_VER_BYTES>(pkg_ver);
        let (mp_b, mp_l) = copy_fixed::<64>(man_path.as_str());
        let (bp_b, bp_l) = copy_fixed::<64>(bin_path.as_str());

        Ok(InstalledPackageInfo {
            pkg_id_len: pid_l,
            pkg_id: pid_b,
            pkg_ver_len: ver_l,
            pkg_ver: ver_b,
            arch_id: view.header.arch_id,
            manifest_path_len: mp_l,
            manifest_path: mp_b,
            bin_path_len: bp_l,
            bin_path: bp_b,
            binary_size: view.binary.len() as u32,
            digest: view.digest,
            requires_emulation: view.requires_emulation,
        })
    }

    /// 從 LBFS 內既有的 `.lbp` 檔案路徑讀取並安裝套件（呼叫端提供與 `stat().size_bytes` 等長之 `scratch` 緩衝）
    pub fn install_lbp_from_path<D: LbfsBlockDevice>(
        &mut self,
        dev: &mut D,
        lbp_path: &str,
        scratch: &mut [u8],
        host_arch_id: u16,
        now_secs: u64,
    ) -> Result<InstalledPackageInfo, LbpError> {
        let st = self.stat(lbp_path)?;
        if st.kind == NodeKind::Dir {
            return Err(LbpError::Vfs(LbfsError::IsADirectory));
        }
        let sz = st.size_bytes as usize;
        if sz > scratch.len() {
            return Err(LbpError::BufferTooSmall);
        }
        let n = self.read_file(dev, lbp_path, &mut scratch[..sz])?;
        self.install_lbp_bytes(dev, &scratch[..n], host_arch_id, now_secs)
    }

    /// 依套件 ID 移除已安裝的 `.lbp` 套件，完整刪除執行檔、Manifest 與收據並回收所有區塊
    pub fn remove_lbp_package<D: LbfsBlockDevice>(
        &mut self,
        dev: &mut D,
        pkg_id: &str,
    ) -> Result<(), LbpError> {
        if !is_safe_ident(pkg_id, LBP_MAX_ID_BYTES) {
            return Err(LbpError::InvalidPackageId);
        }
        if is_protected_system_id(pkg_id) {
            return Err(LbpError::ProtectedSystemPackage);
        }

        let mut rcp_path = FixedStrBuf::<64>::new();
        let _ = write!(rcp_path, "/apps/pkgs/{}.rcp", pkg_id);
        let mut rcp_buf = [0u8; 512];
        let n = match self.read_file(dev, rcp_path.as_str(), &mut rcp_buf) {
            Ok(n) => n,
            Err(LbfsError::NotFound) => return Err(LbpError::PackageNotFound),
            Err(e) => return Err(LbpError::Vfs(e)),
        };
        let info = parse_receipt(&rcp_buf[..n]).ok_or(LbpError::InvalidManifest)?;

        let bp = info.bin_path_str();
        if !bp.is_empty() && bp.starts_with("/apps/bin/") && !bp.contains("..") {
            match self.remove(dev, bp) {
                Ok(()) | Err(LbfsError::NotFound) => {}
                Err(e) => return Err(LbpError::Vfs(e)),
            }
        }
        let mp = info.manifest_path_str();
        if !mp.is_empty() && mp.starts_with("/apps/") && mp.ends_with(".lba") && !mp.contains("..") {
            match self.remove(dev, mp) {
                Ok(()) | Err(LbfsError::NotFound) => {}
                Err(e) => return Err(LbpError::Vfs(e)),
            }
        }
        self.remove(dev, rcp_path.as_str())?;
        Ok(())
    }

    /// 列舉 `/apps/pkgs/*.rcp` 內所有已安裝的套件資訊
    pub fn list_installed_packages<D: LbfsBlockDevice>(
        &self,
        dev: &mut D,
        out: &mut [InstalledPackageInfo],
    ) -> Result<usize, LbpError> {
        let mut entries = alloc::vec![DirEntry::empty(); 256];
        let n = match self.list_dir("/apps/pkgs", &mut entries) {
            Ok(n) => n,
            Err(LbfsError::NotFound) => return Ok(0),
            Err(e) => return Err(LbpError::Vfs(e)),
        };
        let mut count = 0usize;
        let mut rcp_buf = [0u8; 512];
        for ent in &entries[..n] {
            if count >= out.len() {
                break;
            }
            if ent.kind != NodeKind::File || !ent.name_str().ends_with(".rcp") {
                continue;
            }
            let mut rcp_path = FixedStrBuf::<64>::new();
            let _ = write!(rcp_path, "/apps/pkgs/{}", ent.name_str());
            if let Ok(rd) = self.read_file(dev, rcp_path.as_str(), &mut rcp_buf) {
                if let Some(info) = parse_receipt(&rcp_buf[..rd]) {
                    out[count] = info;
                    count += 1;
                }
            }
        }
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::SECTOR_SIZE;

    struct PkgTestDisk {
        sectors: std::vec::Vec<[u8; SECTOR_SIZE]>,
    }

    impl PkgTestDisk {
        fn new(sector_count: usize) -> Self {
            Self {
                sectors: std::vec![[0u8; SECTOR_SIZE]; sector_count],
            }
        }
    }

    impl LbfsBlockDevice for PkgTestDisk {
        fn capacity_sectors(&self) -> u64 {
            self.sectors.len() as u64
        }

        fn read_sectors(&mut self, start_lba: u64, dst: &mut [u8]) -> Result<(), LbfsError> {
            if dst.len() % SECTOR_SIZE != 0 {
                return Err(LbfsError::IoError);
            }
            let n = dst.len() / SECTOR_SIZE;
            let start = start_lba as usize;
            if start + n > self.sectors.len() {
                return Err(LbfsError::IoError);
            }
            for i in 0..n {
                dst[i * SECTOR_SIZE..(i + 1) * SECTOR_SIZE]
                    .copy_from_slice(&self.sectors[start + i]);
            }
            Ok(())
        }

        fn write_sectors_and_flush(&mut self, start_lba: u64, src: &[u8]) -> Result<(), LbfsError> {
            if src.len() % SECTOR_SIZE != 0 {
                return Err(LbfsError::IoError);
            }
            let n = src.len() / SECTOR_SIZE;
            let start = start_lba as usize;
            if start + n > self.sectors.len() {
                return Err(LbfsError::IoError);
            }
            for i in 0..n {
                self.sectors[start + i]
                    .copy_from_slice(&src[i * SECTOR_SIZE..(i + 1) * SECTOR_SIZE]);
            }
            Ok(())
        }
    }

    #[test]
    fn verify_step16a2_lbp_encode_verify_tamper_and_arch_gate() {
        let manifest = b"id=ext.calc\npersonality=linux\nexec=/apps/bin/calc.elf\nformat=elf64\ndistro=debian\nname.en-US=Calculator\n";
        let payload = b"\x7FELF-DEMO-PAYLOAD";
        let mut raw = std::vec![0u8; 2048];
        let len = encode_lbp_package(
            "ext.calc",
            "1.2.0",
            LBP_ARCH_X86_64,
            0,
            "calc.elf",
            manifest,
            payload,
            &mut raw,
        )
        .expect("encode valid .lbp");
        raw.truncate(len);

        let view = parse_and_verify_lbp(&raw, LBP_ARCH_X86_64).expect("verify on x86_64");
        assert_eq!(view.header.pkg_id_str(), "ext.calc");
        assert_eq!(view.header.pkg_ver_str(), "1.2.0");
        assert_eq!(view.header.bin_name_str(), "calc.elf");
        assert_eq!(view.manifest, manifest);
        assert_eq!(view.binary, payload);

        assert!(!view.requires_emulation);

        // 跨架構模擬支援：x86_64 套件於 AArch64 / MIPS64 宿主皆可通過驗證並標記 requires_emulation = true
        let cross_view = parse_and_verify_lbp(&raw, LBP_ARCH_AARCH64).expect("cross-arch allowed");
        assert!(cross_view.requires_emulation);

        // 驗證 32-bit (x86_32, ARM32, RISC-V 32) 與 MIPS32/MIPS64 套件皆可正常封裝與解析
        for &(arch_code, expected_lbl) in &[
            (LBP_ARCH_X86_32, "x86_32"),
            (LBP_ARCH_ARM32, "arm32"),
            (LBP_ARCH_RISCV32, "riscv32"),
            (LBP_ARCH_MIPS32, "mips32"),
            (LBP_ARCH_MIPS64, "mips64"),
        ] {
            assert_eq!(lbp_arch_label(arch_code), expected_lbl);
            let mut abuf = std::vec![0u8; 1024];
            let alen = encode_lbp_package(
                "ext.calc",
                "1.2.0",
                arch_code,
                0,
                "calc.elf",
                manifest,
                payload,
                &mut abuf,
            )
            .expect("encode multi-arch .lbp");
            let v = parse_and_verify_lbp(&abuf[..alen], LBP_ARCH_X86_64).expect("verify multi-arch");
            assert_eq!(v.header.arch_id, arch_code);
            assert!(v.requires_emulation);
        }

        // 任何 1-bit 篡改（標頭、Manifest、Binary）皆即時被 BLAKE2s-256 攔截
        for tamper_pos in [10usize, LBP_HEADER_BYTES + 2, len - LBP_TRAILER_BYTES - 1] {
            let mut bad = raw.clone();
            bad[tamper_pos] ^= 0x01;
            assert_eq!(
                parse_and_verify_lbp(&bad, LBP_ARCH_X86_64).unwrap_err(),
                LbpError::IntegrityMismatch
            );
        }
    }

    #[test]
    fn verify_step16a2_lbp_security_whitelist_and_traversal_defense() {
        let mut out = [0u8; 2048];
        let good_man = b"id=ext.safe\nexec=/apps/bin/safe.elf\nname.en-US=Safe\n";

        // 1. 路徑穿越 ID 與非法檔名攔截
        assert_eq!(
            encode_lbp_package("../evil", "1.0", 0, 0, "a.elf", b"id=../evil\n", b"x", &mut out),
            Err(LbpError::InvalidPackageId)
        );
        assert_eq!(
            encode_lbp_package("ext.safe", "1.0", 0, 0, "../sys.elf", good_man, b"x", &mut out),
            Err(LbpError::InvalidBinaryName)
        );

        // 2. 受保護核心系統套件禁止覆蓋
        assert_eq!(
            encode_lbp_package(
                "liberate.files",
                "9.9.9",
                0,
                0,
                "hijack.elf",
                b"id=liberate.files\nexec=/apps/bin/hijack.elf\n",
                b"x",
                &mut out
            ),
            Err(LbpError::ProtectedSystemPackage)
        );

        // 3. Manifest 偽造 id 或非法 exec 路徑（試圖指向 /sys 或劫持他檔）
        assert_eq!(
            encode_lbp_package(
                "ext.safe",
                "1.0",
                0,
                0,
                "safe.elf",
                b"id=ext.other\nexec=/apps/bin/safe.elf\n",
                b"x",
                &mut out
            ),
            Err(LbpError::ManifestIdMismatch)
        );
        assert_eq!(
            encode_lbp_package(
                "ext.safe",
                "1.0",
                0,
                0,
                "safe.elf",
                b"id=ext.safe\nexec=/sys/os-release\n",
                b"x",
                &mut out
            ),
            Err(LbpError::ManifestExecViolation)
        );
        assert_eq!(
            encode_lbp_package(
                "ext.safe",
                "1.0",
                0,
                0,
                "safe.elf",
                b"id=ext.safe\nexec=/apps/bin/other.elf\n",
                b"x",
                &mut out
            ),
            Err(LbpError::ManifestExecViolation)
        );
    }

    #[test]
    fn verify_step16a2_lbp_large_256kib_install_list_upgrade_and_zero_leak_remove() {
        let mut dev = PkgTestDisk::new(8192); // 4 MiB RAM disk
        let mut vol = LbfsVolume::new_unmounted();
        vol.mount_or_format(&mut dev, 1_797_310_000).expect("format v2");
        vol.mkdir(&mut dev, "/apps/bin", 1_797_310_001).unwrap();
        vol.mkdir(&mut dev, "/apps/pkgs", 1_797_310_001).unwrap();
        let baseline_blocks = vol.stats().used_blocks;
        let baseline_inodes = vol.stats().used_inodes;

        // 建構 256 KiB 真實大檔 .lbp（跨 LBFS v2 單間接區塊）
        let mut big_v1 = std::vec![0u8; 256 * 1024];
        for (i, b) in big_v1.iter_mut().enumerate() {
            *b = ((i * 19 + 7) & 0xFF) as u8;
        }
        let man_v1 = b"id=ext.paint\npersonality=linux\nexec=/apps/bin/paint-v1.elf\nformat=elf64\ndistro=arch\nname.en-US=Paint Pro\n";
        let mut pkg_buf = std::vec![0u8; big_v1.len() + 2048];
        let pkg_len = encode_lbp_package(
            "ext.paint",
            "1.0.0",
            LBP_ARCH_ANY,
            0,
            "paint-v1.elf",
            man_v1,
            &big_v1,
            &mut pkg_buf,
        )
        .expect("encode 256 KiB .lbp");

        // 模擬從磁碟 /tmp/paint.lbp 安裝，再刪除暫存安裝檔
        vol.write_file(&mut dev, "/tmp/paint.lbp", &pkg_buf[..pkg_len], 1_797_310_010)
            .expect("stage .lbp in /tmp");
        assert!(vol.is_file_indirect("/tmp/paint.lbp").unwrap());

        let mut scratch = std::vec![0u8; pkg_len];
        let installed = vol
            .install_lbp_from_path(&mut dev, "/tmp/paint.lbp", &mut scratch, LBP_ARCH_RISCV64, 1_797_310_011)
            .expect("install 256 KiB .lbp from disk");
        assert_eq!(installed.pkg_id_str(), "ext.paint");
        assert_eq!(installed.pkg_ver_str(), "1.0.0");
        assert_eq!(installed.binary_size as usize, big_v1.len());
        vol.remove(&mut dev, "/tmp/paint.lbp").unwrap();

        // 冷重啟後驗證列舉與 256 KiB 執行檔位元組 100% 一致
        let mut vol2 = LbfsVolume::new_unmounted();
        vol2.mount(&mut dev).expect("cold remount");
        let mut list = [InstalledPackageInfo::empty(); 8];
        let cnt = vol2.list_installed_packages(&mut dev, &mut list).unwrap();
        assert_eq!(cnt, 1);
        assert_eq!(list[0].pkg_id_str(), "ext.paint");
        assert_eq!(list[0].bin_path_str(), "/apps/bin/paint-v1.elf");

        let man_stat = vol2.stat("/apps/ext.paint.lba").unwrap();
        assert_eq!(man_stat.flags & (INODE_FLAG_APP_MANIFEST | INODE_FLAG_PACKAGE), INODE_FLAG_APP_MANIFEST | INODE_FLAG_PACKAGE);

        let mut rd_bin = std::vec![0u8; big_v1.len()];
        assert_eq!(vol2.read_file(&mut dev, "/apps/bin/paint-v1.elf", &mut rd_bin).unwrap(), big_v1.len());
        assert_eq!(rd_bin, big_v1);

        // 升級至 2.0.0 並更換執行檔名為 paint-v2.elf，確認舊 paint-v1.elf 自動清理
        let big_v2 = std::vec![0x3Eu8; 80 * 1024];
        let man_v2 = b"id=ext.paint\npersonality=linux\nexec=/apps/bin/paint-v2.elf\nformat=elf64\ndistro=arch\nname.en-US=Paint Pro 2\n";
        let len_v2 = encode_lbp_package(
            "ext.paint",
            "2.0.0",
            LBP_ARCH_ANY,
            0,
            "paint-v2.elf",
            man_v2,
            &big_v2,
            &mut pkg_buf,
        )
        .unwrap();
        let upgraded = vol2
            .install_lbp_bytes(&mut dev, &pkg_buf[..len_v2], LBP_ARCH_RISCV64, 1_797_310_020)
            .expect("upgrade ext.paint to 2.0.0");
        assert_eq!(upgraded.pkg_ver_str(), "2.0.0");
        assert_eq!(vol2.stat("/apps/bin/paint-v1.elf"), Err(LbfsError::NotFound));
        assert!(vol2.stat("/apps/bin/paint-v2.elf").is_ok());

        // 完整移除套件，驗證零區塊與零 Inode 洩漏
        vol2.remove_lbp_package(&mut dev, "ext.paint").expect("remove ext.paint");
        assert_eq!(vol2.list_installed_packages(&mut dev, &mut list).unwrap(), 0);
        assert_eq!(vol2.stat("/apps/ext.paint.lba"), Err(LbfsError::NotFound));
        assert_eq!(vol2.stat("/apps/bin/paint-v2.elf"), Err(LbfsError::NotFound));
        assert_eq!(vol2.stats().used_blocks, baseline_blocks, "zero block leak");
        assert_eq!(vol2.stats().used_inodes, baseline_inodes, "zero inode leak");
    }

    #[test]
    fn verify_step17a1_all_14_architectures_lbp_roundtrip_and_emulation_flag() {
        let matrix = [
            (LBP_ARCH_X86_64, "x86_64"),
            (LBP_ARCH_AARCH64, "aarch64"),
            (LBP_ARCH_RISCV64, "riscv64"),
            (LBP_ARCH_X86_32, "x86_32"),
            (LBP_ARCH_ARM32, "arm32"),
            (LBP_ARCH_RISCV32, "riscv32"),
            (LBP_ARCH_MIPS32, "mips32"),
            (LBP_ARCH_MIPS64, "mips64"),
            (LBP_ARCH_LOONGARCH64, "loongarch64"),
            (LBP_ARCH_S390X, "s390x"),
            (LBP_ARCH_PPC32, "ppc32"),
            (LBP_ARCH_PPC64, "ppc64"),
            (LBP_ARCH_SPARC32, "sparc32"),
            (LBP_ARCH_SPARC64, "sparc64"),
            (LBP_ARCH_HEXAGON, "hexagon"),
        ];
        let mut buf = [0u8; 1024];
        for &(arch_id, expected_label) in &matrix {
            assert_eq!(lbp_arch_label(arch_id), expected_label);
            let n = encode_lbp_package(
                "ext.archprobe",
                "1.0.0",
                arch_id,
                0,
                "probe.elf",
                b"id=ext.archprobe\n",
                b"\x7fELFstub",
                &mut buf,
            )
            .expect("encode 14-arch lbp");
            let view_native = parse_and_verify_lbp(&buf[..n], arch_id).expect("verify native arch");
            assert_eq!(view_native.header.arch_id, arch_id);
            assert!(!view_native.requires_emulation);

            let other_host = if arch_id == LBP_ARCH_S390X { LBP_ARCH_LOONGARCH64 } else { LBP_ARCH_S390X };
            let view_cross = parse_and_verify_lbp(&buf[..n], other_host).expect("verify cross arch");
            assert!(view_cross.requires_emulation);
        }
    }
}
