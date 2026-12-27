// kernel/core/src/cloud_sync.rs
// 階段 26C-2B：BLAKE3 雲端微創自癒引擎 × TLS 1.3 加密雲端備份同步（100% 零 unsafe、no_std + alloc）

extern crate alloc;

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use kernel_hal::ArchHal;
use services_net_stack::tls13::{
    chacha20_poly1305_open_in_place, chacha20_poly1305_seal_in_place, Tls13ClientConfig,
};
use services_vfs_server::{
    blake3_hash as vfs_blake3_hash, verify_volume_against_manifest, LbfsBlockDevice, LbfsError,
    LbfsVolume, NodeKind, SystemIntegrityManifest, SystemIntegrityScanReport, MAX_FILE_BYTES,
};

use crate::crypto::{blake3_hash, ct_eq_32, zeroize_bytes, Blake3Hasher};
use crate::mdm_backup::{BackupBundle, BackupError, SystemBackupSnapshot};
use crate::net_sup::{NetHttpMethod, NetNicBackend, NetServiceError, NetServiceSupervisor};
use crate::vmm::FrameAllocator;

pub const CLOUD_BACKUP_ENVELOPE_MAGIC: [u8; 8] = *b"LBCBK001";
pub const CLOUD_BACKUP_ENVELOPE_VERSION: u32 = 1;
pub const CLOUD_BACKUP_ENVELOPE_HEADER_LEN: usize = 68; // 8 magic + 4 ver + 16 principal + 8 epoch + 12 nonce + 4 ct_len + 16 tag
pub const CLOUD_BACKUP_MAX_ENVELOPE_BYTES: usize =
    CLOUD_BACKUP_ENVELOPE_HEADER_LEN + BackupBundle::MAX_SINGLE_BLOB_BYTES;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CloudSyncError {
    InvalidEnvelope,
    UnsupportedVersion,
    PrincipalMismatch,
    AuthenticationFailed,
    Backup(BackupError),
    Disk(LbfsError),
    Network(NetServiceError),
    HttpStatus(u16),
    IntegrityMismatch,
    IncompleteHeal,
    InvalidUrl,
}

impl From<BackupError> for CloudSyncError {
    fn from(e: BackupError) -> Self {
        Self::Backup(e)
    }
}

impl From<LbfsError> for CloudSyncError {
    fn from(e: LbfsError) -> Self {
        Self::Disk(e)
    }
}

impl From<NetServiceError> for CloudSyncError {
    fn from(e: NetServiceError) -> Self {
        Self::Network(e)
    }
}

fn derive_cloud_backup_aead_key(
    master_key: &[u8; 32],
    principal_id: &[u8; 16],
    backup_epoch: u64,
) -> [u8; 32] {
    let mut h = Blake3Hasher::new_derive_key("Liberate Cloud Backup AEAD Key v1");
    h.update(master_key);
    h.update(principal_id);
    h.update(&backup_epoch.to_le_bytes());
    h.finalize()
}

fn derive_cloud_backup_nonce(
    master_key: &[u8; 32],
    principal_id: &[u8; 16],
    backup_epoch: u64,
    bundle_digest: &[u8; 32],
) -> [u8; 12] {
    let mut h = Blake3Hasher::new_derive_key("Liberate Cloud Backup Nonce v1");
    h.update(master_key);
    h.update(principal_id);
    h.update(&backup_epoch.to_le_bytes());
    h.update(bundle_digest);
    let full = h.finalize();
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&full[..12]);
    nonce
}

// ============================================================================
// 1. 加密雲端備份信封（LBCBK001 — BLAKE3 KDF + ChaCha20-Poly1305 AEAD）
// ============================================================================

/// 將 `BackupBundle` 以使用者主金鑰與帳戶識別碼綁定加密為 `LBCBK001` 雲端密文信封
pub fn seal_cloud_backup_envelope(
    bundle: &BackupBundle,
    master_key: &[u8; 32],
    principal_id: &[u8; 16],
) -> Result<Vec<u8>, CloudSyncError> {
    let mut plain = vec![0u8; BackupBundle::MAX_SINGLE_BLOB_BYTES];
    let pt_len = bundle.encode_single_blob(&mut plain)?;

    let epoch = bundle.snapshot.created_epoch;
    let mut aead_key = derive_cloud_backup_aead_key(master_key, principal_id, epoch);
    let nonce = derive_cloud_backup_nonce(master_key, principal_id, epoch, &bundle.bundle_digest_b3);

    let mut out = vec![0u8; CLOUD_BACKUP_ENVELOPE_HEADER_LEN + pt_len];
    out[0..8].copy_from_slice(&CLOUD_BACKUP_ENVELOPE_MAGIC);
    out[8..12].copy_from_slice(&CLOUD_BACKUP_ENVELOPE_VERSION.to_le_bytes());
    out[12..28].copy_from_slice(principal_id);
    out[28..36].copy_from_slice(&epoch.to_le_bytes());
    out[36..48].copy_from_slice(&nonce);
    out[48..52].copy_from_slice(&(pt_len as u32).to_le_bytes());

    let mut aad = [0u8; 52];
    aad.copy_from_slice(&out[0..52]);

    out[CLOUD_BACKUP_ENVELOPE_HEADER_LEN..].copy_from_slice(&plain[..pt_len]);
    let tag = chacha20_poly1305_seal_in_place(
        &aead_key,
        &nonce,
        &aad,
        &mut out[CLOUD_BACKUP_ENVELOPE_HEADER_LEN..],
    );
    out[52..68].copy_from_slice(&tag);

    zeroize_bytes(&mut aead_key);
    zeroize_bytes(&mut plain);
    Ok(out)
}

/// 驗證並解密 `LBCBK001` 雲端密文信封，完成 BLAKE3 完整性核對與目標解析度圖示夾緊還原
pub fn open_cloud_backup_envelope(
    envelope: &[u8],
    master_key: &[u8; 32],
    expected_principal_id: &[u8; 16],
    target_display_width: u32,
    target_display_height: u32,
) -> Result<SystemBackupSnapshot, CloudSyncError> {
    if envelope.len() < CLOUD_BACKUP_ENVELOPE_HEADER_LEN + 64 {
        return Err(CloudSyncError::InvalidEnvelope);
    }
    if envelope[0..8] != CLOUD_BACKUP_ENVELOPE_MAGIC {
        return Err(CloudSyncError::InvalidEnvelope);
    }
    let ver = u32::from_le_bytes([envelope[8], envelope[9], envelope[10], envelope[11]]);
    if ver != CLOUD_BACKUP_ENVELOPE_VERSION {
        return Err(CloudSyncError::UnsupportedVersion);
    }
    if envelope[12..28] != expected_principal_id[..] {
        return Err(CloudSyncError::PrincipalMismatch);
    }
    let epoch = u64::from_le_bytes([
        envelope[28], envelope[29], envelope[30], envelope[31],
        envelope[32], envelope[33], envelope[34], envelope[35],
    ]);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&envelope[36..48]);
    let ct_len = u32::from_le_bytes([envelope[48], envelope[49], envelope[50], envelope[51]]) as usize;
    if ct_len == 0
        || ct_len > BackupBundle::MAX_SINGLE_BLOB_BYTES
        || envelope.len() != CLOUD_BACKUP_ENVELOPE_HEADER_LEN + ct_len
    {
        return Err(CloudSyncError::InvalidEnvelope);
    }
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&envelope[52..68]);

    let mut aead_key = derive_cloud_backup_aead_key(master_key, expected_principal_id, epoch);
    let mut buf = envelope[CLOUD_BACKUP_ENVELOPE_HEADER_LEN..].to_vec();
    let ok = chacha20_poly1305_open_in_place(&aead_key, &nonce, &envelope[0..52], &mut buf, &tag);
    zeroize_bytes(&mut aead_key);
    if !ok {
        zeroize_bytes(&mut buf);
        return Err(CloudSyncError::AuthenticationFailed);
    }

    let decoded = BackupBundle::decode_single_blob(&buf);
    zeroize_bytes(&mut buf);
    let bundle = decoded?;
    let restored = bundle.verify_and_restore(target_display_width, target_display_height)?;
    Ok(restored)
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CloudBackupUploadReport {
    pub http_status: u16,
    pub bytes_uploaded: usize,
    pub tls: bool,
    pub envelope_blake3: [u8; 32],
    pub rtt_ms: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloudBackupRestoreReport {
    pub http_status: u16,
    pub bytes_downloaded: usize,
    pub tls: bool,
    pub rtt_ms: u32,
    pub snapshot: SystemBackupSnapshot,
}

/// 透過 HTTP / TLS 1.3 HTTPS (`PUT`) 上傳端對端加密雲端備份封包（支援葉端憑證 SHA-256 釘選）
#[allow(clippy::too_many_arguments)]
pub fn upload_encrypted_cloud_backup<H: ArchHal, A: FrameAllocator, B: NetNicBackend>(
    net_sup: &mut NetServiceSupervisor,
    url: &str,
    tls_cfg: &Tls13ClientConfig,
    bundle: &BackupBundle,
    master_key: &[u8; 32],
    principal_id: &[u8; 16],
    now_ms: u64,
    polls_per_try: u32,
    max_retries: u16,
    backend: &mut B,
    alloc: &mut A,
) -> Result<CloudBackupUploadReport, CloudSyncError> {
    let envelope = seal_cloud_backup_envelope(bundle, master_key, principal_id)?;
    let env_digest = blake3_hash(&envelope);
    let resp = net_sup.http_request_streaming_with_tls::<H, A, B>(
        NetHttpMethod::Put,
        url,
        Some(&envelope),
        4096,
        tls_cfg,
        now_ms,
        polls_per_try,
        max_retries,
        backend,
        alloc,
    )?;
    if !matches!(resp.status_code, 200 | 201 | 204) {
        return Err(CloudSyncError::HttpStatus(resp.status_code));
    }
    Ok(CloudBackupUploadReport {
        http_status: resp.status_code,
        bytes_uploaded: envelope.len(),
        tls: resp.tls,
        envelope_blake3: env_digest,
        rtt_ms: resp.rtt_ms,
    })
}

/// 透過 HTTP / TLS 1.3 HTTPS (`GET`) 下載、驗證解密並還原加密雲端備份封包
#[allow(clippy::too_many_arguments)]
pub fn download_and_restore_cloud_backup<H: ArchHal, A: FrameAllocator, B: NetNicBackend>(
    net_sup: &mut NetServiceSupervisor,
    url: &str,
    tls_cfg: &Tls13ClientConfig,
    master_key: &[u8; 32],
    expected_principal_id: &[u8; 16],
    target_display_width: u32,
    target_display_height: u32,
    now_ms: u64,
    polls_per_try: u32,
    max_retries: u16,
    backend: &mut B,
    alloc: &mut A,
) -> Result<CloudBackupRestoreReport, CloudSyncError> {
    let resp = net_sup.http_get_streaming_with_tls::<H, A, B>(
        url,
        CLOUD_BACKUP_MAX_ENVELOPE_BYTES,
        tls_cfg,
        now_ms,
        polls_per_try,
        max_retries,
        backend,
        alloc,
    )?;
    if resp.status_code != 200 {
        return Err(CloudSyncError::HttpStatus(resp.status_code));
    }
    let snapshot = open_cloud_backup_envelope(
        &resp.body,
        master_key,
        expected_principal_id,
        target_display_width,
        target_display_height,
    )?;
    Ok(CloudBackupRestoreReport {
        http_status: resp.status_code,
        bytes_downloaded: resp.body.len(),
        tls: resp.tls,
        rtt_ms: resp.rtt_ms,
        snapshot,
    })
}

// ============================================================================
// 2. BLAKE3 雲端微創自癒（僅下載缺失或雜湊異常之系統檔，落盤前強制驗算 BLAKE3）
// ============================================================================

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MicroHealReport {
    pub checked_files: usize,
    pub initially_damaged: usize,
    pub healed_files: usize,
    pub downloaded_bytes: usize,
    pub verified_healthy_after: bool,
}

fn ensure_parent_dirs<D: LbfsBlockDevice>(
    vol: &mut LbfsVolume,
    dev: &mut D,
    full_path: &str,
    now_secs: u64,
) -> Result<(), LbfsError> {
    let bytes = full_path.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'/' && i > 0 {
            let prefix = &full_path[..i];
            if vol.stat(prefix).is_err() {
                vol.mkdir(dev, prefix, now_secs)?;
            }
        }
    }
    Ok(())
}

/// 依 `SystemIntegrityManifest` 執行 BLAKE3 差異掃描與微創修補（健康檔案 0 次請求，100% 保留 `/Users`）
pub fn micro_heal_system_files<D, F>(
    vol: &mut LbfsVolume,
    dev: &mut D,
    manifest: &SystemIntegrityManifest,
    base_url: &str,
    now_secs: u64,
    mut fetch_file: F,
) -> Result<MicroHealReport, CloudSyncError>
where
    D: LbfsBlockDevice,
    F: FnMut(&str) -> Result<Vec<u8>, CloudSyncError>,
{
    let base = base_url.trim().trim_end_matches('/');
    if base.is_empty() {
        return Err(CloudSyncError::InvalidUrl);
    }

    let mut pre_scan = SystemIntegrityScanReport::empty();
    verify_volume_against_manifest(vol, dev, manifest, &mut pre_scan)?;
    if pre_scan.is_all_healthy() {
        return Ok(MicroHealReport {
            checked_files: pre_scan.total_checked,
            initially_damaged: 0,
            healed_files: 0,
            downloaded_bytes: 0,
            verified_healthy_after: true,
        });
    }

    let mut healed_files = 0usize;
    let mut downloaded_bytes = 0usize;

    for dmg in pre_scan.damaged_items() {
        let entry = &manifest.entries[dmg.manifest_index as usize];
        let path = entry.path_str();
        let remote_url = if path.starts_with('/') {
            format!("{}{}", base, path)
        } else {
            format!("{}/{}", base, path)
        };

        let fetched = fetch_file(&remote_url)?;
        if fetched.len() != entry.size_bytes as usize {
            return Err(CloudSyncError::IntegrityMismatch);
        }
        let actual_b3 = vfs_blake3_hash(&fetched);
        if !ct_eq_32(&actual_b3, &entry.blake3) {
            return Err(CloudSyncError::IntegrityMismatch);
        }

        ensure_parent_dirs(vol, dev, path, now_secs)?;
        if let Ok(st) = vol.stat(path) {
            if st.kind == NodeKind::Dir {
                vol.remove(dev, path)?;
            }
        }
        vol.write_file_with_flags(dev, path, &fetched, entry.inode_flags, now_secs)?;
        healed_files += 1;
        downloaded_bytes += fetched.len();
    }

    let mut post_scan = SystemIntegrityScanReport::empty();
    verify_volume_against_manifest(vol, dev, manifest, &mut post_scan)?;
    if !post_scan.is_all_healthy() {
        return Err(CloudSyncError::IncompleteHeal);
    }

    Ok(MicroHealReport {
        checked_files: pre_scan.total_checked,
        initially_damaged: pre_scan.damaged_count,
        healed_files,
        downloaded_bytes,
        verified_healthy_after: true,
    })
}

/// 透過 `NetServiceSupervisor`（HTTP / TLS 1.3 HTTPS）執行真實遠端 BLAKE3 系統微創自癒
#[allow(clippy::too_many_arguments)]
pub fn micro_heal_system_files_over_net<
    H: ArchHal,
    A: FrameAllocator,
    B: NetNicBackend,
    D: LbfsBlockDevice,
>(
    vol: &mut LbfsVolume,
    dev: &mut D,
    manifest: &SystemIntegrityManifest,
    net_sup: &mut NetServiceSupervisor,
    base_url: &str,
    tls_cfg: &Tls13ClientConfig,
    now_secs: u64,
    now_ms: u64,
    polls_per_try: u32,
    max_retries: u16,
    backend: &mut B,
    alloc: &mut A,
) -> Result<MicroHealReport, CloudSyncError> {
    micro_heal_system_files(vol, dev, manifest, base_url, now_secs, |url| {
        let resp = net_sup.http_get_streaming_with_tls::<H, A, B>(
            url,
            MAX_FILE_BYTES,
            tls_cfg,
            now_ms,
            polls_per_try,
            max_retries,
            backend,
            alloc,
        )?;
        if resp.status_code != 200 {
            return Err(CloudSyncError::HttpStatus(resp.status_code));
        }
        Ok(resp.body)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mdm_backup::{
        DesktopIconSlot, DesktopLayoutState, PersonalizationState, SystemSettingsState, ThemeMode,
        WallpaperAsset, WallpaperFitMode,
    };
    use services_vfs_server::{
        build_and_save_system_manifest, load_system_manifest, INODE_FLAG_PACKAGE,
        INODE_FLAG_SYSTEM, SECTOR_SIZE,
    };

    struct VecTestDisk {
        data: Vec<u8>,
    }

    impl VecTestDisk {
        fn new(sectors: usize) -> Self {
            Self {
                data: vec![0u8; sectors * SECTOR_SIZE],
            }
        }
    }

    impl LbfsBlockDevice for VecTestDisk {
        fn capacity_sectors(&self) -> u64 {
            (self.data.len() / SECTOR_SIZE) as u64
        }

        fn read_sectors(&mut self, start_lba: u64, dst: &mut [u8]) -> Result<(), LbfsError> {
            let off = (start_lba as usize).checked_mul(SECTOR_SIZE).ok_or(LbfsError::IoError)?;
            if off + dst.len() > self.data.len() {
                return Err(LbfsError::IoError);
            }
            dst.copy_from_slice(&self.data[off..off + dst.len()]);
            Ok(())
        }

        fn write_sectors_and_flush(&mut self, start_lba: u64, src: &[u8]) -> Result<(), LbfsError> {
            let off = (start_lba as usize).checked_mul(SECTOR_SIZE).ok_or(LbfsError::IoError)?;
            if off + src.len() > self.data.len() {
                return Err(LbfsError::IoError);
            }
            self.data[off..off + src.len()].copy_from_slice(src);
            Ok(())
        }
    }

    #[test]
    fn verify_step26c2b_encrypted_cloud_backup_envelope_and_tamper_defense() {
        let mut settings = SystemSettingsState::new();
        settings.ui_scale_percent = 125;
        settings.auto_lock_seconds = 600;

        let mut pers = PersonalizationState::new();
        pers.theme = ThemeMode::Light;
        pers.show_seconds_on_clock = true;

        let mut layout = DesktopLayoutState::new(1920, 1080);
        layout
            .add_icon(DesktopIconSlot::from_label("Files", 0, 0, 1800, 1000).unwrap())
            .unwrap();
        layout
            .add_icon(DesktopIconSlot::from_label("NotePad", 1, 0, 120, 80).unwrap())
            .unwrap();

        let wp_bytes = b"LIBERATE_WALLPAPER_ASSET_V1_GRADIENT_AURORA_2026";
        let wallpaper = WallpaperAsset::new(WallpaperFitMode::Fill, wp_bytes);

        let snap = SystemBackupSnapshot {
            backup_id: 20261227,
            created_epoch: 1_798_300_000,
            settings,
            personalization: pers,
            desktop_layout: layout,
            wallpaper,
        };
        let bundle = BackupBundle::seal(snap);

        let key = [0x5Au8; 32];
        let principal = *b"USER-KENNY-00001";
        let env = seal_cloud_backup_envelope(&bundle, &key, &principal).unwrap();

        // 確認密文中不含明文桌布或圖示標籤
        assert!(!env.windows(wp_bytes.len()).any(|w| w == wp_bytes));
        assert!(!env.windows(7).any(|w| w == b"NotePad"));

        // 錯誤主金鑰必遭 AEAD 拒絕
        let wrong_key = [0xA5u8; 32];
        assert_eq!(
            open_cloud_backup_envelope(&env, &wrong_key, &principal, 1024, 768),
            Err(CloudSyncError::AuthenticationFailed)
        );

        // 跨帳戶調包必遭 PrincipalMismatch 拒絕
        let other_principal = *b"USER-TOMMY-00002";
        assert_eq!(
            open_cloud_backup_envelope(&env, &key, &other_principal, 1024, 768),
            Err(CloudSyncError::PrincipalMismatch)
        );

        // 竄改 1 bit 密文或 AAD 標頭必遭 AEAD 拒絕
        let mut tampered_ct = env.clone();
        let last = tampered_ct.len() - 1;
        tampered_ct[last] ^= 0x01;
        assert_eq!(
            open_cloud_backup_envelope(&tampered_ct, &key, &principal, 1024, 768),
            Err(CloudSyncError::AuthenticationFailed)
        );
        let mut tampered_aad = env.clone();
        tampered_aad[28] ^= 0x01;
        assert_eq!(
            open_cloud_backup_envelope(&tampered_aad, &key, &principal, 1024, 768),
            Err(CloudSyncError::AuthenticationFailed)
        );

        // 合法解密並跨解析度夾緊還原至 800x600
        let restored = open_cloud_backup_envelope(&env, &key, &principal, 800, 600).unwrap();
        assert_eq!(restored.backup_id, 20261227);
        assert_eq!(restored.settings.ui_scale_percent, 125);
        assert_eq!(restored.personalization.theme, ThemeMode::Light);
        assert_eq!(restored.wallpaper.bytes(), wp_bytes);
        assert_eq!(restored.desktop_layout.screen_width, 800);
        assert!(restored.desktop_layout.icons[0].x_px <= 768);
        assert!(restored.desktop_layout.icons[0].y_px <= 568);
        assert_eq!(restored.desktop_layout.icons[1].label_str(), "NotePad");
    }

    #[test]
    fn verify_step26c2b_blake3_micro_surgical_heal_and_bad_mirror_rejection() {
        let mut disk = VecTestDisk::new(2048);
        let mut vol = LbfsVolume::new_unmounted();
        vol.format_and_seed_default_tree(&mut disk, 1_798_300_000).unwrap();
        vol.mkdir(&mut disk, "/apps/pkgs", 1_798_300_001).unwrap();
        vol.mkdir(&mut disk, "/Users", 1_798_300_001).unwrap();
        vol.mkdir(&mut disk, "/Users/kenny", 1_798_300_001).unwrap();

        let pkg_a = vec![0x3Cu8; 10_000]; // 需跨區塊
        let pkg_b = vec![0x7Du8; 12_000];
        let orig_os_rel = b"NAME=Liberate\nVERSION=0.1\nCHANNEL=stable\n".to_vec();
        vol.write_file_with_flags(&mut disk, "/sys/os-release", &orig_os_rel, INODE_FLAG_SYSTEM, 1_798_300_002)
            .unwrap();
        vol.write_file_with_flags(&mut disk, "/apps/pkgs/a.lbp", &pkg_a, INODE_FLAG_PACKAGE, 1_798_300_002)
            .unwrap();
        vol.write_file_with_flags(&mut disk, "/apps/pkgs/b.lbp", &pkg_b, INODE_FLAG_PACKAGE, 1_798_300_002)
            .unwrap();
        vol.write_file(&mut disk, "/Users/kenny/private.txt", b"do-not-touch-user-data", 1_798_300_003)
            .unwrap();

        let mut mf = SystemIntegrityManifest::empty();
        build_and_save_system_manifest(&vol, &mut disk, 1_798_300_005, &mut mf).unwrap();

        // 刻意損毀 /apps/pkgs/a.lbp 並刪除 /sys/os-release（保留 /apps/pkgs/b.lbp 健康）
        let mut bad_a = pkg_a.clone();
        bad_a[4096] ^= 0xFF;
        vol.write_file_with_flags(&mut disk, "/apps/pkgs/a.lbp", &bad_a, INODE_FLAG_PACKAGE, 1_798_300_010)
            .unwrap();
        vol.remove(&mut disk, "/sys/os-release").unwrap();

        let mut loaded_mf = SystemIntegrityManifest::empty();
        assert!(load_system_manifest(&mut disk, &mut loaded_mf).unwrap());

        // 1) 模擬惡意鏡像回傳錯誤內容 -> 必須於落盤前以 IntegrityMismatch 拒絕
        let bad_res = micro_heal_system_files(
            &mut vol,
            &mut disk,
            &loaded_mf,
            "https://updates.liberate-os.com/sysroot",
            1_798_300_020,
            |_url| Ok(b"TAMPERED_PAYLOAD".to_vec()),
        );
        assert_eq!(bad_res, Err(CloudSyncError::IntegrityMismatch));
        assert!(vol.stat("/sys/os-release").is_err(), "tampered file must never be written");

        // 2) 正確雲端鏡像微創自癒：確認僅拉取 2 個受損檔，健康之 b.lbp 零下載
        let mut requested_urls: Vec<alloc::string::String> = Vec::new();
        let rep = micro_heal_system_files(
            &mut vol,
            &mut disk,
            &loaded_mf,
            "https://updates.liberate-os.com/sysroot/",
            1_798_300_030,
            |url| {
                requested_urls.push(alloc::string::String::from(url));
                if url.ends_with("/sys/os-release") {
                    Ok(orig_os_rel.clone())
                } else if url.ends_with("/apps/pkgs/a.lbp") {
                    Ok(pkg_a.clone())
                } else {
                    panic!("healthy file should never be fetched: {}", url);
                }
            },
        )
        .unwrap();

        assert_eq!(rep.initially_damaged, 2);
        assert_eq!(rep.healed_files, 2);
        assert_eq!(rep.downloaded_bytes, orig_os_rel.len() + pkg_a.len());
        assert!(rep.verified_healthy_after);
        assert_eq!(requested_urls.len(), 2);
        assert!(!requested_urls.iter().any(|u| u.ends_with("/b.lbp")));

        // 二次呼叫應為 0 請求快速通過
        let rep2 = micro_heal_system_files(
            &mut vol,
            &mut disk,
            &loaded_mf,
            "https://updates.liberate-os.com/sysroot",
            1_798_300_035,
            |url| panic!("already healthy, should not fetch {}", url),
        )
        .unwrap();
        assert_eq!(rep2.initially_damaged, 0);
        assert_eq!(rep2.healed_files, 0);
        assert_eq!(rep2.downloaded_bytes, 0);

        // /Users 個人檔案 100% 完好
        let mut ubuf = [0u8; 64];
        let un = vol.read_file(&mut disk, "/Users/kenny/private.txt", &mut ubuf).unwrap();
        assert_eq!(&ubuf[..un], b"do-not-touch-user-data");
    }
}
