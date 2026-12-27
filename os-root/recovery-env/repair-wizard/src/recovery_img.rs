// recovery-env/repair-wizard/src/recovery_img.rs
// 階段 26C-3：獨立簽章唯讀 recovery.img（LBREC001）解析、HMAC-BLAKE3 驗章與零損系統資產播種

use services_vfs_server::{
    blake3_hash, Blake3Hasher, LbfsBlockDevice, LbfsError, LbfsVolume, NodeKind,
};

pub const RECOVERY_IMG_MAGIC: [u8; 8] = *b"LBREC001";
pub const RECOVERY_IMG_VERSION: u32 = 1;
pub const RECOVERY_IMG_HEADER_BYTES: usize = 128;
pub const RECOVERY_IMG_ENTRY_BYTES: usize = 128;
pub const RECOVERY_IMG_MAX_ENTRIES: usize = 64;
pub const RECOVERY_IMG_MAX_PATH_BYTES: usize = 80;
pub const RECOVERY_IMG_MAX_TOTAL_BYTES: usize = 16 * 1024 * 1024;

pub const REC_FLAG_READONLY: u16 = 1 << 0;
pub const REC_FLAG_SIGNED: u16 = 1 << 1;

// 與 build-tools/pack-lbp.py ARCH_MAP 完全對齊
pub const REC_ARCH_ANY: u16 = 0;
pub const REC_ARCH_X86_64: u16 = 1;
pub const REC_ARCH_AARCH64: u16 = 2;
pub const REC_ARCH_RISCV64: u16 = 3;
pub const REC_ARCH_RISCV32: u16 = 6;
pub const REC_ARCH_LOONGARCH64: u16 = 9;
pub const REC_ARCH_S390X: u16 = 10;
pub const REC_ARCH_HEXAGON: u16 = 15;

/// Liberate Recovery 唯讀映像簽章驗證金鑰（對應 build-tools/pack-recovery-img.py）
pub const RECOVERY_SIGNING_KEY: [u8; 32] = [
    0x4C, 0x42, 0x52, 0x45, 0x43, 0x32, 0x36, 0x43,
    0x33, 0x53, 0x49, 0x47, 0x4E, 0x4B, 0x45, 0x59,
    0x91, 0xA4, 0x7E, 0x2B, 0x5C, 0xD8, 0x10, 0xF3,
    0x6A, 0x38, 0xC5, 0xE7, 0x09, 0x44, 0xB2, 0x8F,
];
const RECOVERY_SIG_DOMAIN: &[u8] = b"LIBERATE-RECOVERY-IMG-HMAC-BLAKE3-V1";

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RecoveryImageError {
    TooSmall,
    TooLarge,
    InvalidMagic,
    UnsupportedVersion,
    MissingReadOnlyOrSignedFlag,
    ArchMismatch { expected: u16, found: u16 },
    TooManyEntries,
    Truncated,
    InvalidEntryPath,
    EntryOutOfBounds,
    ContentHashMismatch,
    SignatureInvalid,
    EntryHashMismatch,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RecoveryImageSummary {
    pub version: u32,
    pub arch_id: u16,
    pub flags: u16,
    pub build_epoch: u64,
    pub entry_count: u32,
    pub total_bytes: usize,
    pub content_blake3: [u8; 32],
    pub label: [u8; 32],
}

impl RecoveryImageSummary {
    pub fn label_str(&self) -> &str {
        let end = self
            .label
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.label.len());
        core::str::from_utf8(&self.label[..end]).unwrap_or("")
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RecoveryEntryMeta {
    pub path_len: u8,
    pub inode_flags: u8,
    pub path: [u8; RECOVERY_IMG_MAX_PATH_BYTES],
    pub data_offset: u32,
    pub data_len: u32,
    pub entry_blake3: [u8; 32],
}

impl RecoveryEntryMeta {
    pub fn path_str(&self) -> &str {
        let n = (self.path_len as usize).min(RECOVERY_IMG_MAX_PATH_BYTES);
        core::str::from_utf8(&self.path[..n]).unwrap_or("")
    }
}

pub const fn rec_arch_name(arch_id: u16) -> &'static str {
    match arch_id {
        REC_ARCH_ANY => "any",
        REC_ARCH_X86_64 => "x86_64",
        REC_ARCH_AARCH64 => "aarch64",
        REC_ARCH_RISCV64 => "riscv64",
        REC_ARCH_RISCV32 => "riscv32",
        REC_ARCH_LOONGARCH64 => "loongarch64",
        REC_ARCH_S390X => "s390x",
        REC_ARCH_HEXAGON => "hexagon",
        _ => "unknown",
    }
}

pub const fn current_target_rec_arch_id() -> u16 {
    #[cfg(target_arch = "x86_64")]
    {
        REC_ARCH_X86_64
    }
    #[cfg(target_arch = "aarch64")]
    {
        REC_ARCH_AARCH64
    }
    #[cfg(target_arch = "riscv64")]
    {
        REC_ARCH_RISCV64
    }
    #[cfg(target_arch = "riscv32")]
    {
        REC_ARCH_RISCV32
    }
    #[cfg(target_arch = "loongarch64")]
    {
        REC_ARCH_LOONGARCH64
    }
    #[cfg(target_arch = "s390x")]
    {
        REC_ARCH_S390X
    }
    #[cfg(target_arch = "hexagon")]
    {
        REC_ARCH_HEXAGON
    }
    #[cfg(not(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64",
        target_arch = "riscv32",
        target_arch = "loongarch64",
        target_arch = "s390x",
        target_arch = "hexagon"
    )))]
    {
        REC_ARCH_ANY
    }
}

fn ct_eq_32(a: &[u8; 32], b: &[u8]) -> bool {
    if b.len() != 32 {
        return false;
    }
    let mut diff = 0u8;
    let mut i = 0usize;
    while i < 32 {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

/// 標準 HMAC-BLAKE3-256（block size = 64 bytes）
pub fn hmac_blake3_256(key: &[u8; 32], domain: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5Cu8; 64];
    let mut i = 0usize;
    while i < 32 {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
        i += 1;
    }
    let mut inner = Blake3Hasher::new();
    inner.update(&ipad);
    inner.update(domain);
    inner.update(msg);
    let inner_digest = inner.finalize();

    let mut outer = Blake3Hasher::new();
    outer.update(&opad);
    outer.update(&inner_digest);
    outer.finalize()
}

pub struct RecoveryImageView<'a> {
    raw: &'a [u8],
    summary: RecoveryImageSummary,
    entries_offset: usize,
    payload_offset: usize,
    payload_len: usize,
}

impl<'a> RecoveryImageView<'a> {
    /// 解析並強制驗算唯讀 `recovery.img`（`LBREC001`）之標頭、架構、BLAKE3 全文雜湊與 HMAC-BLAKE3 簽章
    pub fn parse_and_verify(
        raw: &'a [u8],
        expected_arch: Option<u16>,
    ) -> Result<Self, RecoveryImageError> {
        if raw.len() < RECOVERY_IMG_HEADER_BYTES {
            return Err(RecoveryImageError::TooSmall);
        }
        if raw.len() > RECOVERY_IMG_MAX_TOTAL_BYTES {
            return Err(RecoveryImageError::TooLarge);
        }
        if raw[0..8] != RECOVERY_IMG_MAGIC {
            return Err(RecoveryImageError::InvalidMagic);
        }
        let version = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
        if version != RECOVERY_IMG_VERSION {
            return Err(RecoveryImageError::UnsupportedVersion);
        }
        let arch_id = u16::from_le_bytes([raw[12], raw[13]]);
        let flags = u16::from_le_bytes([raw[14], raw[15]]);
        if (flags & (REC_FLAG_READONLY | REC_FLAG_SIGNED)) != (REC_FLAG_READONLY | REC_FLAG_SIGNED)
        {
            return Err(RecoveryImageError::MissingReadOnlyOrSignedFlag);
        }
        if let Some(exp) = expected_arch {
            if exp != REC_ARCH_ANY && arch_id != REC_ARCH_ANY && arch_id != exp {
                return Err(RecoveryImageError::ArchMismatch {
                    expected: exp,
                    found: arch_id,
                });
            }
        }
        let build_epoch = u64::from_le_bytes([
            raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
        ]);
        let entry_count = u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]);
        if (entry_count as usize) > RECOVERY_IMG_MAX_ENTRIES {
            return Err(RecoveryImageError::TooManyEntries);
        }
        let payload_len = u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]) as usize;
        let entries_bytes = (entry_count as usize)
            .checked_mul(RECOVERY_IMG_ENTRY_BYTES)
            .ok_or(RecoveryImageError::Truncated)?;
        let payload_offset = RECOVERY_IMG_HEADER_BYTES
            .checked_add(entries_bytes)
            .ok_or(RecoveryImageError::Truncated)?;
        let expected_total = payload_offset
            .checked_add(payload_len)
            .ok_or(RecoveryImageError::Truncated)?;
        if raw.len() != expected_total {
            return Err(RecoveryImageError::Truncated);
        }

        // 1) 驗算全映像 BLAKE3-256 內容雜湊（涵蓋標頭 [0..32] + label [96..128] + 索引表 + 載荷）
        let mut h = Blake3Hasher::new();
        h.update(&raw[0..32]);
        h.update(&raw[96..128]);
        h.update(&raw[RECOVERY_IMG_HEADER_BYTES..]);
        let computed_content = h.finalize();
        if !ct_eq_32(&computed_content, &raw[32..64]) {
            return Err(RecoveryImageError::ContentHashMismatch);
        }

        // 2) 驗算 HMAC-BLAKE3-256 唯讀發行簽章（涵蓋標頭 [0..64] + label [96..128]）
        let mut sig_msg = [0u8; 96];
        sig_msg[0..64].copy_from_slice(&raw[0..64]);
        sig_msg[64..96].copy_from_slice(&raw[96..128]);
        let expected_sig = hmac_blake3_256(&RECOVERY_SIGNING_KEY, RECOVERY_SIG_DOMAIN, &sig_msg);
        if !ct_eq_32(&expected_sig, &raw[64..96]) {
            return Err(RecoveryImageError::SignatureInvalid);
        }

        let mut content_blake3 = [0u8; 32];
        content_blake3.copy_from_slice(&raw[32..64]);
        let mut label = [0u8; 32];
        label.copy_from_slice(&raw[96..128]);

        let view = Self {
            raw,
            summary: RecoveryImageSummary {
                version,
                arch_id,
                flags,
                build_epoch,
                entry_count,
                total_bytes: raw.len(),
                content_blake3,
                label,
            },
            entries_offset: RECOVERY_IMG_HEADER_BYTES,
            payload_offset,
            payload_len,
        };

        // 3) 預檢每筆條目之路徑、邊界與獨立 BLAKE3 雜湊
        for idx in 0..(entry_count as usize) {
            let _ = view.entry_data_verified(idx)?;
        }
        Ok(view)
    }

    pub const fn summary(&self) -> RecoveryImageSummary {
        self.summary
    }

    pub const fn entry_count(&self) -> usize {
        self.summary.entry_count as usize
    }

    pub fn entry_meta(&self, idx: usize) -> Result<RecoveryEntryMeta, RecoveryImageError> {
        if idx >= self.entry_count() {
            return Err(RecoveryImageError::EntryOutOfBounds);
        }
        let off = self.entries_offset + idx * RECOVERY_IMG_ENTRY_BYTES;
        let eraw = &self.raw[off..off + RECOVERY_IMG_ENTRY_BYTES];
        let path_len = eraw[80];
        let inode_flags = eraw[81];
        if path_len == 0 || (path_len as usize) > RECOVERY_IMG_MAX_PATH_BYTES {
            return Err(RecoveryImageError::InvalidEntryPath);
        }
        let mut path = [0u8; RECOVERY_IMG_MAX_PATH_BYTES];
        path.copy_from_slice(&eraw[0..80]);
        let Ok(pstr) = core::str::from_utf8(&path[..path_len as usize]) else {
            return Err(RecoveryImageError::InvalidEntryPath);
        };
        if !pstr.starts_with('/') || pstr.contains("..") {
            return Err(RecoveryImageError::InvalidEntryPath);
        }
        let data_offset = u32::from_le_bytes([eraw[84], eraw[85], eraw[86], eraw[87]]);
        let data_len = u32::from_le_bytes([eraw[88], eraw[89], eraw[90], eraw[91]]);
        let end = (data_offset as usize)
            .checked_add(data_len as usize)
            .ok_or(RecoveryImageError::EntryOutOfBounds)?;
        if end > self.payload_len {
            return Err(RecoveryImageError::EntryOutOfBounds);
        }
        let mut entry_blake3 = [0u8; 32];
        entry_blake3.copy_from_slice(&eraw[96..128]);
        Ok(RecoveryEntryMeta {
            path_len,
            inode_flags,
            path,
            data_offset,
            data_len,
            entry_blake3,
        })
    }

    pub fn entry_data_verified(
        &self,
        idx: usize,
    ) -> Result<(RecoveryEntryMeta, &'a [u8]), RecoveryImageError> {
        let meta = self.entry_meta(idx)?;
        let start = self.payload_offset + (meta.data_offset as usize);
        let end = start + (meta.data_len as usize);
        let data = &self.raw[start..end];
        let actual = blake3_hash(data);
        if !ct_eq_32(&actual, &meta.entry_blake3) {
            return Err(RecoveryImageError::EntryHashMismatch);
        }
        Ok((meta, data))
    }

    /// 將唯讀 `recovery.img` 內全部經 BLAKE3 驗章之系統檔案與 `.lbp` 套件寫入目標 LBFS 卷（絕不覆蓋 `/Users`）
    pub fn seed_into_lbfs<D: LbfsBlockDevice>(
        &self,
        vol: &mut LbfsVolume,
        dev: &mut D,
        now_secs: u64,
    ) -> Result<usize, LbfsError> {
        let mut seeded = 0usize;
        for idx in 0..self.entry_count() {
            let Ok((meta, data)) = self.entry_data_verified(idx) else {
                return Err(LbfsError::CorruptMetadata);
            };
            let path = meta.path_str();
            if !(path.starts_with("/sys/") || path.starts_with("/apps/")) {
                continue;
            }
            // 逐層確保父目錄存在
            let pbytes = path.as_bytes();
            for (k, &b) in pbytes.iter().enumerate() {
                if b == b'/' && k > 0 {
                    let prefix = &path[..k];
                    if vol.stat(prefix).is_err() {
                        vol.mkdir(dev, prefix, now_secs)?;
                    }
                }
            }
            let need_write = match vol.stat(path) {
                Ok(st) if st.kind == NodeKind::File && (st.size_bytes as usize) == data.len() => {
                    match services_vfs_server::hash_lbfs_file_blake3(vol, dev, path) {
                        Ok((_, cur_hash)) => !ct_eq_32(&cur_hash, &meta.entry_blake3),
                        Err(_) => true,
                    }
                }
                _ => true,
            };
            if need_write {
                vol.write_file_with_flags(dev, path, data, meta.inode_flags, now_secs)?;
                seeded += 1;
            }
        }
        Ok(seeded)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use services_vfs_server::{INODE_FLAG_PACKAGE, INODE_FLAG_SYSTEM, SECTOR_SIZE};

    extern crate alloc;
    use alloc::vec;
    use alloc::vec::Vec;

    fn build_signed_img(
        arch_id: u16,
        label: &str,
        files: &[(&str, u8, &[u8])],
    ) -> Vec<u8> {
        let mut payload = Vec::new();
        let mut entries_raw = Vec::with_capacity(files.len() * RECOVERY_IMG_ENTRY_BYTES);
        for &(path, flags, data) in files {
            let off = payload.len() as u32;
            payload.extend_from_slice(data);
            let mut eraw = [0u8; RECOVERY_IMG_ENTRY_BYTES];
            let pb = path.as_bytes();
            eraw[..pb.len()].copy_from_slice(pb);
            eraw[80] = pb.len() as u8;
            eraw[81] = flags;
            eraw[84..88].copy_from_slice(&off.to_le_bytes());
            eraw[88..92].copy_from_slice(&(data.len() as u32).to_le_bytes());
            eraw[96..128].copy_from_slice(&blake3_hash(data));
            entries_raw.extend_from_slice(&eraw);
        }

        let mut hdr = [0u8; RECOVERY_IMG_HEADER_BYTES];
        hdr[0..8].copy_from_slice(&RECOVERY_IMG_MAGIC);
        hdr[8..12].copy_from_slice(&RECOVERY_IMG_VERSION.to_le_bytes());
        hdr[12..14].copy_from_slice(&arch_id.to_le_bytes());
        hdr[14..16].copy_from_slice(&(REC_FLAG_READONLY | REC_FLAG_SIGNED).to_le_bytes());
        hdr[16..24].copy_from_slice(&1_798_300_000u64.to_le_bytes());
        hdr[24..28].copy_from_slice(&(files.len() as u32).to_le_bytes());
        hdr[28..32].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        let lb = label.as_bytes();
        let take = lb.len().min(32);
        hdr[96..96 + take].copy_from_slice(&lb[..take]);

        let mut h = Blake3Hasher::new();
        h.update(&hdr[0..32]);
        h.update(&hdr[96..128]);
        h.update(&entries_raw);
        h.update(&payload);
        let content_b3 = h.finalize();
        hdr[32..64].copy_from_slice(&content_b3);

        let mut sig_msg = [0u8; 96];
        sig_msg[0..64].copy_from_slice(&hdr[0..64]);
        sig_msg[64..96].copy_from_slice(&hdr[96..128]);
        let sig = hmac_blake3_256(&RECOVERY_SIGNING_KEY, RECOVERY_SIG_DOMAIN, &sig_msg);
        hdr[64..96].copy_from_slice(&sig);

        let mut out = Vec::with_capacity(hdr.len() + entries_raw.len() + payload.len());
        out.extend_from_slice(&hdr);
        out.extend_from_slice(&entries_raw);
        out.extend_from_slice(&payload);
        out
    }

    struct MemDisk(Vec<u8>);
    impl LbfsBlockDevice for MemDisk {
        fn capacity_sectors(&self) -> u64 {
            (self.0.len() / SECTOR_SIZE) as u64
        }
        fn read_sectors(&mut self, start_lba: u64, dst: &mut [u8]) -> Result<(), LbfsError> {
            let o = (start_lba as usize) * SECTOR_SIZE;
            dst.copy_from_slice(&self.0[o..o + dst.len()]);
            Ok(())
        }
        fn write_sectors_and_flush(&mut self, start_lba: u64, src: &[u8]) -> Result<(), LbfsError> {
            let o = (start_lba as usize) * SECTOR_SIZE;
            self.0[o..o + src.len()].copy_from_slice(src);
            Ok(())
        }
    }

    #[test]
    fn verify_step26c3_signed_recovery_img_parse_tamper_and_lbfs_seed() {
        let img = build_signed_img(
            REC_ARCH_X86_64,
            "Liberate Recovery 0.1 x86_64",
            &[
                ("/sys/os-release", INODE_FLAG_SYSTEM, b"NAME=Liberate\nVERSION=0.1\nRECOVERY=IMG\n"),
                ("/sys/recovery-release", INODE_FLAG_SYSTEM, b"IMAGE=LBREC001\nARCH=x86_64\n"),
                ("/apps/pkgs/demo.lbp", INODE_FLAG_PACKAGE, b"LBP1_DEMO_PAYLOAD_0123456789ABCDEF"),
            ],
        );

        let view = RecoveryImageView::parse_and_verify(&img, Some(REC_ARCH_X86_64)).unwrap();
        assert_eq!(view.summary().label_str(), "Liberate Recovery 0.1 x86_64");
        assert_eq!(view.entry_count(), 3);

        // 錯誤架構必須拒絕
        assert_eq!(
            RecoveryImageView::parse_and_verify(&img, Some(REC_ARCH_AARCH64)).err(),
            Some(RecoveryImageError::ArchMismatch {
                expected: REC_ARCH_AARCH64,
                found: REC_ARCH_X86_64,
            })
        );

        // 竄改 1 bit 載荷必遭 ContentHashMismatch 拒絕
        let mut bad_payload = img.clone();
        let last = bad_payload.len() - 1;
        bad_payload[last] ^= 0x01;
        assert_eq!(
            RecoveryImageView::parse_and_verify(&bad_payload, Some(REC_ARCH_X86_64)).err(),
            Some(RecoveryImageError::ContentHashMismatch)
        );

        // 竄改 1 bit 簽章必遭 SignatureInvalid 拒絕
        let mut bad_sig = img.clone();
        bad_sig[70] ^= 0x80;
        assert_eq!(
            RecoveryImageView::parse_and_verify(&bad_sig, Some(REC_ARCH_X86_64)).err(),
            Some(RecoveryImageError::SignatureInvalid)
        );

        // 截斷必遭 Truncated 拒絕
        assert_eq!(
            RecoveryImageView::parse_and_verify(&img[..img.len() - 3], Some(REC_ARCH_X86_64)).err(),
            Some(RecoveryImageError::Truncated)
        );

        // 測試從唯讀 recovery.img 播種至全新 LBFS 並驗證冪等性（第二次 0 寫入）
        let mut disk = MemDisk(vec![0u8; 1024 * SECTOR_SIZE]);
        let mut vol = LbfsVolume::new_unmounted();
        vol.format_and_seed_default_tree(&mut disk, 1_798_300_000).unwrap();
        let seeded1 = view.seed_into_lbfs(&mut vol, &mut disk, 1_798_300_001).unwrap();
        assert_eq!(seeded1, 3);
        let seeded2 = view.seed_into_lbfs(&mut vol, &mut disk, 1_798_300_002).unwrap();
        assert_eq!(seeded2, 0);

        let mut buf = [0u8; 64];
        let n = vol.read_file(&mut disk, "/sys/recovery-release", &mut buf).unwrap();
        assert_eq!(&buf[..n], b"IMAGE=LBREC001\nARCH=x86_64\n");
    }

    #[test]
    fn verify_step26c3_all_7_arch_packed_recovery_images() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../build/recovery");
        if !root.is_dir() {
            return;
        }
        let cases = [
            ("x86_64", REC_ARCH_X86_64),
            ("aarch64", REC_ARCH_AARCH64),
            ("riscv64", REC_ARCH_RISCV64),
            ("riscv32", REC_ARCH_RISCV32),
            ("loongarch64", REC_ARCH_LOONGARCH64),
            ("s390x", REC_ARCH_S390X),
            ("hexagon", REC_ARCH_HEXAGON),
        ];
        let mut verified = 0usize;
        for (arch_name, arch_id) in cases {
            let img_path = root.join(arch_name).join("recovery.img");
            if !img_path.is_file() {
                continue;
            }
            let bytes = std::fs::read(&img_path).expect("read packed recovery.img");
            let view = RecoveryImageView::parse_and_verify(&bytes, Some(arch_id))
                .expect("Rust no_std verifier must accept Python-packed LBREC001 image");
            assert_eq!(view.summary().arch_id, arch_id);
            assert!(view.entry_count() >= 2);
            // 確認跨架構誤載會被即時拒絕
            let wrong_arch = if arch_id == REC_ARCH_X86_64 {
                REC_ARCH_AARCH64
            } else {
                REC_ARCH_X86_64
            };
            assert!(RecoveryImageView::parse_and_verify(&bytes, Some(wrong_arch)).is_err());
            verified += 1;
        }
        assert_eq!(verified, 7, "all 7 architecture recovery.img files must verify cleanly");
    }
}
