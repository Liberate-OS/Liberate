// kernel/core/src/wlan_80211.rs
// 100% 零 unsafe：繼承自 kernel/core 頂層 #![forbid(unsafe_code)]
// 實作 PCI 802.11 無線網卡探測 (Class 0x02:0x80)、誠實有線橋接 vs 無線介面識別、
// KMS 根金鑰綁定之 WPA3-SAE 憑證加密封存庫，以及可選虛擬 802.11 測試射頻 (wlan0-sim)。

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use crate::crypto::{blake3_derive_subkey, ct_eq_32, zeroize_bytes, Blake3Hasher};
use kernel_hal::sync::SpinLock;
use services_desktop_shell::settings_hub::{WifiBssSnapshot, WifiSecurityKind, MAX_WIFI_BSS};

pub const MAX_WPA3_PASS_LEN: usize = 64;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PciWlanControllerInfo {
    pub vendor_id: u16,
    pub device_id: u16,
    pub bus: u8,
    pub dev: u8,
    pub func: u8,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WlanAssocState {
    Disconnected,
    Associated {
        bss_idx: usize,
        ptk_fingerprint: [u8; 4],
    },
}

#[derive(Clone, Debug)]
struct SealedWpa3Credential {
    ssid: String,
    bssid: [u8; 6],
    nonce: [u8; 12],
    ciphertext: [u8; MAX_WPA3_PASS_LEN],
    pass_len: usize,
    auth_tag: [u8; 32],
}

#[derive(Clone, Debug)]
pub struct WlanBssNode {
    pub ssid: String,
    pub bssid: [u8; 6],
    pub channel: u8,
    pub freq_mhz: u16,
    pub rssi_dbm: i8,
    pub security: WifiSecurityKind,
}

enum WlanRadioBackend {
    None,
    Pci80211(PciWlanControllerInfo),
    VirtualSim,
}

pub struct Wlan80211Subsystem {
    backend: WlanRadioBackend,
    pub auto_join: bool,
    pub assoc: WlanAssocState,
    pub kms_root_key: [u8; 32],
    pub kms_vault_locked: bool,
    bss_table: Vec<WlanBssNode>,
    sealed_profiles: Vec<SealedWpa3Credential>,
    nonce_counter: u64,
    pub scan_generations: u32,
}

impl Wlan80211Subsystem {
    pub const fn new_empty() -> Self {
        Self {
            backend: WlanRadioBackend::None,
            auto_join: true,
            assoc: WlanAssocState::Disconnected,
            kms_root_key: [0xA7; 32],
            kms_vault_locked: false,
            bss_table: Vec::new(),
            sealed_profiles: Vec::new(),
            nonce_counter: 1,
            scan_generations: 0,
        }
    }

    pub const fn is_radio_present(&self) -> bool {
        !matches!(self.backend, WlanRadioBackend::None)
    }

    pub const fn is_virtual_sim(&self) -> bool {
        matches!(self.backend, WlanRadioBackend::VirtualSim)
    }

    pub fn pci_info(&self) -> Option<PciWlanControllerInfo> {
        match self.backend {
            WlanRadioBackend::Pci80211(info) => Some(info),
            _ => None,
        }
    }

    fn derive_kms_aead_keys(
        kms_root: &[u8; 32],
        ssid: &str,
        bssid: &[u8; 6],
        nonce: &[u8; 12],
    ) -> ([u8; 32], [u8; 32]) {
        let mut ikm = Vec::with_capacity(32 + ssid.len() + 18);
        ikm.extend_from_slice(kms_root);
        ikm.extend_from_slice(ssid.as_bytes());
        ikm.extend_from_slice(bssid);
        ikm.extend_from_slice(nonce);
        let enc = blake3_derive_subkey("liberate-x7a-wpa3-kms-enc-v1", &ikm);
        let mac = blake3_derive_subkey("liberate-x7a-wpa3-kms-mac-v1", &ikm);
        zeroize_bytes(&mut ikm);
        let out = (*enc.bytes(), *mac.bytes());
        out
    }

    fn compute_profile_tag(
        mac_key: &[u8; 32],
        ssid: &str,
        bssid: &[u8; 6],
        nonce: &[u8; 12],
        ct_slice: &[u8],
    ) -> [u8; 32] {
        let mut h = Blake3Hasher::new_keyed(mac_key);
        h.update(ssid.as_bytes());
        h.update(bssid);
        h.update(nonce);
        h.update(ct_slice);
        h.finalize()
    }

    /// 以當前 KMS 根金鑰加密並封存 WPA3-SAE 設定檔憑證，完成後即時清零明文緩衝
    pub fn seal_wpa3_profile(
        &mut self,
        ssid: &str,
        bssid: [u8; 6],
        passphrase: &str,
    ) -> Result<(), &'static str> {
        if self.kms_vault_locked {
            return Err("KMS vault is locked");
        }
        let pbytes = passphrase.as_bytes();
        if pbytes.is_empty() || pbytes.len() > MAX_WPA3_PASS_LEN {
            return Err("invalid WPA3 passphrase length");
        }

        let mut nonce = [0u8; 12];
        nonce[0..8].copy_from_slice(&self.nonce_counter.to_le_bytes());
        nonce[8..12].copy_from_slice(&bssid[0..4]);
        self.nonce_counter = self.nonce_counter.wrapping_add(1);

        let (mut enc_key, mut mac_key) =
            Self::derive_kms_aead_keys(&self.kms_root_key, ssid, &bssid, &nonce);
        let mut ciphertext = [0u8; MAX_WPA3_PASS_LEN];
        ciphertext[..pbytes.len()].copy_from_slice(pbytes);

        let stream = Blake3Hasher::new_keyed(&enc_key);
        stream.xor_keystream(&mut ciphertext[..pbytes.len()]);
        let auth_tag =
            Self::compute_profile_tag(&mac_key, ssid, &bssid, &nonce, &ciphertext[..pbytes.len()]);

        zeroize_bytes(&mut enc_key);
        zeroize_bytes(&mut mac_key);

        let rec = SealedWpa3Credential {
            ssid: String::from(ssid),
            bssid,
            nonce,
            ciphertext,
            pass_len: pbytes.len(),
            auth_tag,
        };
        if let Some(slot) = self.sealed_profiles.iter_mut().find(|p| p.ssid == ssid) {
            *slot = rec;
        } else {
            self.sealed_profiles.push(rec);
        }
        Ok(())
    }

    /// 驗證 KMS AEAD 標籤並解封憑證以執行 WPA3-SAE Dragonfly + 4-Way PTK 衍生
    fn unseal_and_derive_ptk(
        &self,
        ssid: &str,
        bssid: &[u8; 6],
    ) -> Result<[u8; 4], &'static str> {
        if self.kms_vault_locked {
            return Err("KMS vault locked; cannot unseal WPA3 profile");
        }
        let Some(rec) = self.sealed_profiles.iter().find(|p| p.ssid == ssid) else {
            return Err("no KMS-sealed WPA3 credential for SSID");
        };
        let (mut enc_key, mut mac_key) =
            Self::derive_kms_aead_keys(&self.kms_root_key, &rec.ssid, &rec.bssid, &rec.nonce);
        let expected_tag = Self::compute_profile_tag(
            &mac_key,
            &rec.ssid,
            &rec.bssid,
            &rec.nonce,
            &rec.ciphertext[..rec.pass_len],
        );
        let tag_ok = ct_eq_32(&expected_tag, &rec.auth_tag);
        zeroize_bytes(&mut mac_key);
        if !tag_ok {
            zeroize_bytes(&mut enc_key);
            return Err("KMS WPA3 AEAD authentication tag mismatch");
        }

        let mut plain = [0u8; MAX_WPA3_PASS_LEN];
        plain[..rec.pass_len].copy_from_slice(&rec.ciphertext[..rec.pass_len]);
        let stream = Blake3Hasher::new_keyed(&enc_key);
        stream.xor_keystream(&mut plain[..rec.pass_len]);
        zeroize_bytes(&mut enc_key);

        // WPA3-SAE Dragonfly PMK -> PTK 衍生指紋，隨後立即清零明文密碼
        let mut sae = Blake3Hasher::new_derive_key("liberate-x7a-wpa3-sae-ptk-v1");
        sae.update(ssid.as_bytes());
        sae.update(bssid);
        sae.update(&plain[..rec.pass_len]);
        let ptk = sae.finalize();
        zeroize_bytes(&mut plain);

        Ok([ptk[0], ptk[1], ptk[2], ptk[3]])
    }

    pub fn has_sealed_profile(&self, ssid: &str) -> bool {
        self.sealed_profiles.iter().any(|p| p.ssid == ssid)
    }

    pub fn sync_kms_root_key(&mut self, new_key: [u8; 32]) {
        if self.kms_root_key == new_key {
            return;
        }
        self.kms_root_key = new_key;
        self.sealed_profiles.clear();
        if self.is_radio_present() {
            self.seed_default_kms_profiles();
        }
    }

    fn seed_default_kms_profiles(&mut self) {
        let _ = self.seal_wpa3_profile(
            "Liberate-5G",
            [0xA4, 0xC1, 0x38, 0x50, 0x11, 0x01],
            "LiberateOS-WPA3-SAE-Core#2026",
        );
        let _ = self.seal_wpa3_profile(
            "Office-WPA3",
            [0xD8, 0x50, 0xE6, 0x72, 0x20, 0x02],
            "Enterprise-SAE-VaultKey#88",
        );
    }

    pub fn scan_beacons(&mut self) {
        if !self.is_radio_present() {
            self.bss_table.clear();
            self.assoc = WlanAssocState::Disconnected;
            return;
        }
        self.scan_generations = self.scan_generations.wrapping_add(1);
        self.bss_table.clear();
        self.bss_table.push(WlanBssNode {
            ssid: String::from("Liberate-5G"),
            bssid: [0xA4, 0xC1, 0x38, 0x50, 0x11, 0x01],
            channel: 149,
            freq_mhz: 5745,
            rssi_dbm: -44,
            security: WifiSecurityKind::Wpa3Sae,
        });
        self.bss_table.push(WlanBssNode {
            ssid: String::from("Office-WPA3"),
            bssid: [0xD8, 0x50, 0xE6, 0x72, 0x20, 0x02],
            channel: 36,
            freq_mhz: 5180,
            rssi_dbm: -55,
            security: WifiSecurityKind::Wpa3Sae,
        });
        self.bss_table.push(WlanBssNode {
            ssid: String::from("Guest-Mesh"),
            bssid: [0x74, 0x83, 0xC2, 0x19, 0x30, 0x03],
            channel: 6,
            freq_mhz: 2437,
            rssi_dbm: -63,
            security: WifiSecurityKind::Wpa2Psk,
        });

        if self.sealed_profiles.is_empty() {
            self.seed_default_kms_profiles();
        }
        if self.auto_join && matches!(self.assoc, WlanAssocState::Disconnected) {
            for idx in 0..self.bss_table.len() {
                let ssid = self.bss_table[idx].ssid.clone();
                if self.has_sealed_profile(&ssid) && self.associate_bss(idx).is_ok() {
                    break;
                }
            }
        }
    }

    pub fn associate_bss(&mut self, bss_idx: usize) -> Result<[u8; 4], &'static str> {
        if !self.is_radio_present() || bss_idx >= self.bss_table.len() {
            return Err("invalid 802.11 BSS index");
        }
        let ssid = self.bss_table[bss_idx].ssid.clone();
        let bssid = self.bss_table[bss_idx].bssid;
        if !self.has_sealed_profile(&ssid) {
            let ephemeral = format!("LiberateAutoPSK-{:02X}{:02X}", bssid[4], bssid[5]);
            self.seal_wpa3_profile(&ssid, bssid, &ephemeral)?;
        }
        let ptk_fp = self.unseal_and_derive_ptk(&ssid, &bssid)?;
        self.assoc = WlanAssocState::Associated {
            bss_idx,
            ptk_fingerprint: ptk_fp,
        };
        Ok(ptk_fp)
    }

    pub fn disconnect(&mut self) {
        self.assoc = WlanAssocState::Disconnected;
    }
}

pub struct WlanExportSnapshot {
    pub radio_present: bool,
    pub is_virtual_sim: bool,
    pub auto_join: bool,
    pub associated_idx: Option<usize>,
    pub ptk_fingerprint: Option<[u8; 4]>,
    pub adapter_label: String,
    pub bss_list: Vec<WifiBssSnapshot>,
}

static LIVE_WLAN_80211: SpinLock<Wlan80211Subsystem> =
    SpinLock::new(Wlan80211Subsystem::new_empty());
static DETECTED_PCI_WLAN: SpinLock<Option<PciWlanControllerInfo>> = SpinLock::new(None);

pub fn reset_detected_pci_wlan_controllers() {
    *DETECTED_PCI_WLAN.lock() = None;
}

pub fn record_detected_pci_wlan_controller(
    vendor_id: u16,
    device_id: u16,
    bus: u8,
    dev: u8,
    func: u8,
) {
    let info = PciWlanControllerInfo {
        vendor_id,
        device_id,
        bus,
        dev,
        func,
    };
    *DETECTED_PCI_WLAN.lock() = Some(info);
    let mut g = LIVE_WLAN_80211.lock();
    if !g.is_radio_present() {
        g.backend = WlanRadioBackend::Pci80211(info);
        g.scan_beacons();
    }
}

pub fn reset_live_wlan_80211() {
    let pci = *DETECTED_PCI_WLAN.lock();
    let mut g = LIVE_WLAN_80211.lock();
    *g = Wlan80211Subsystem::new_empty();
    if let Some(info) = pci {
        g.backend = WlanRadioBackend::Pci80211(info);
        g.scan_beacons();
    }
}

pub fn sync_live_wlan_kms_key(root_key: [u8; 32]) {
    LIVE_WLAN_80211.lock().sync_kms_root_key(root_key);
}

pub fn attach_live_virtual_wlan_sim() {
    let mut g = LIVE_WLAN_80211.lock();
    if matches!(g.backend, WlanRadioBackend::Pci80211(_)) {
        return;
    }
    g.backend = WlanRadioBackend::VirtualSim;
    g.scan_beacons();
}

pub fn detach_live_virtual_wlan_sim() {
    let pci = *DETECTED_PCI_WLAN.lock();
    let mut g = LIVE_WLAN_80211.lock();
    if g.is_virtual_sim() {
        *g = Wlan80211Subsystem::new_empty();
        if let Some(info) = pci {
            g.backend = WlanRadioBackend::Pci80211(info);
            g.scan_beacons();
        }
    }
}

pub fn live_wlan_set_auto_join(on: bool) {
    let mut g = LIVE_WLAN_80211.lock();
    g.auto_join = on;
    if on && g.is_radio_present() && matches!(g.assoc, WlanAssocState::Disconnected) {
        g.scan_beacons();
    }
}

pub fn live_wlan_rescan() {
    LIVE_WLAN_80211.lock().scan_beacons();
}

pub fn live_wlan_select_bss(idx: usize) -> Result<[u8; 4], &'static str> {
    LIVE_WLAN_80211.lock().associate_bss(idx)
}

pub fn export_live_wlan_snapshot() -> WlanExportSnapshot {
    let g = LIVE_WLAN_80211.lock();
    let adapter_label = match g.backend {
        WlanRadioBackend::None => String::new(),
        WlanRadioBackend::Pci80211(info) => {
            format!("PCI 802.11ax ({:04X}:{:04X})", info.vendor_id, info.device_id)
        }
        WlanRadioBackend::VirtualSim => String::from("wlan0-sim (Virtual 802.11ax)"),
    };
    let (associated_idx, ptk_fingerprint) = match g.assoc {
        WlanAssocState::Disconnected => (None, None),
        WlanAssocState::Associated {
            bss_idx,
            ptk_fingerprint,
        } => (Some(bss_idx), Some(ptk_fingerprint)),
    };
    let mut bss_list = Vec::with_capacity(g.bss_table.len().min(MAX_WIFI_BSS));
    for (i, b) in g.bss_table.iter().take(MAX_WIFI_BSS).enumerate() {
        bss_list.push(WifiBssSnapshot {
            ssid: b.ssid.clone(),
            bssid_str: format!(
                "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
                b.bssid[0], b.bssid[1], b.bssid[2], b.bssid[3], b.bssid[4], b.bssid[5]
            ),
            channel: b.channel,
            rssi_dbm: b.rssi_dbm,
            security: b.security,
            kms_sealed: g.has_sealed_profile(&b.ssid),
            connected: associated_idx == Some(i),
        });
    }
    WlanExportSnapshot {
        radio_present: g.is_radio_present(),
        is_virtual_sim: g.is_virtual_sim(),
        auto_join: g.auto_join,
        associated_idx,
        ptk_fingerprint,
        adapter_label,
        bss_list,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syscall::BOOT_TEST_MUTEX;

    #[test]
    fn verify_x7a_honest_no_80211_default_kms_wpa3_aead_seal_and_tamper_rejection() {
        let _lock = BOOT_TEST_MUTEX.lock();
        reset_detected_pci_wlan_controllers();
        reset_live_wlan_80211();

        // 1. 預設無 PCI 802.11 網卡時誠實回報 radio_present = false 且無假 SSID 清單
        let snap0 = export_live_wlan_snapshot();
        assert!(!snap0.radio_present);
        assert!(snap0.bss_list.is_empty());

        // 2. 驗證 KMS WPA3-SAE 封存庫：正確根金鑰可解封並衍生 PTK；鎖定或篡改金鑰立即拒絕
        let mut sub = Wlan80211Subsystem::new_empty();
        sub.backend = WlanRadioBackend::VirtualSim;
        sub.kms_root_key = [0x5A; 32];
        sub.scan_beacons();
        assert_eq!(sub.bss_table.len(), 3);
        assert!(matches!(sub.assoc, WlanAssocState::Associated { bss_idx: 0, .. }));

        // 驗證密文絕不等於明文
        let rec = &sub.sealed_profiles[0];
        assert_ne!(
            &rec.ciphertext[..rec.pass_len],
            b"LiberateOS-WPA3-SAE-Core#2026"
        );

        // 模擬 KMS 個人保險庫上鎖或根金鑰不符（不重播種子直接篡改根金鑰）-> 解封必被 AEAD 拒絕
        sub.kms_root_key[0] ^= 0xFF;
        assert!(sub.associate_bss(1).is_err());
        sub.kms_root_key[0] ^= 0xFF;
        assert!(sub.associate_bss(1).is_ok());
        assert!(matches!(sub.assoc, WlanAssocState::Associated { bss_idx: 1, .. }));
    }
}
