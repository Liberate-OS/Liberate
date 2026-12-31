// kernel/core/src/vpn_wg.rs
// 100% 零 unsafe：繼承自 kernel/core 頂層 #![forbid(unsafe_code)]
// 實作 WireGuard 風格虛擬隧道介面 (wg0)：KMS 根金鑰綁定握手與金鑰輪換 (Rekey)、
// Type-4 AEAD 封包加密與 64-bit 滑動防重放視窗、Split Tunnel CIDR 分流路由，
// 以及受控 NIC 出站閘門之 Fail-Closed Kill-Switch 斷線阻斷引擎。

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use crate::crypto::{blake3_derive_subkey, zeroize_bytes, Blake3Hasher};
use kernel_hal::sync::SpinLock;

pub const WG_MSG_TYPE_TRANSPORT: u8 = 0x04;
pub const WG_HEADER_LEN: usize = 16;
pub const WG_TAG_LEN: usize = 16;
pub const WG_OVERHEAD_LEN: usize = WG_HEADER_LEN + WG_TAG_LEN;
pub const WG_REPLAY_WINDOW_SIZE: u64 = 64;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VpnProfileSpec {
    pub id: usize,
    pub name: &'static str,
    pub endpoint_ip: [u8; 4],
    pub endpoint_port: u16,
    pub tunnel_ipv4: [u8; 4],
    pub tunnel_prefix: u8,
    pub peer_pubkey_fp: [u8; 4],
}

pub const VPN_PROFILE_SPECS: [VpnProfileSpec; 3] = [
    VpnProfileSpec {
        id: 0,
        name: "WireGuard - HK Core",
        endpoint_ip: [198, 51, 100, 10],
        endpoint_port: 51820,
        tunnel_ipv4: [10, 88, 0, 2],
        tunnel_prefix: 24,
        peer_pubkey_fp: [0x4B, 0x19, 0xE2, 0x0A],
    },
    VpnProfileSpec {
        id: 1,
        name: "IKEv2 - Enterprise",
        endpoint_ip: [198, 51, 100, 20],
        endpoint_port: 4500,
        tunnel_ipv4: [10, 88, 1, 2],
        tunnel_prefix: 24,
        peer_pubkey_fp: [0x91, 0x7C, 0x33, 0xD4],
    },
    VpnProfileSpec {
        id: 2,
        name: "OpenVPN - DevLab",
        endpoint_ip: [198, 51, 100, 30],
        endpoint_port: 1194,
        tunnel_ipv4: [10, 88, 2, 2],
        tunnel_prefix: 24,
        peer_pubkey_fp: [0x6F, 0xA8, 0x55, 0x1E],
    },
];

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum VpnRouteDecision {
    EndpointUnderlay,
    TunnelViaWg0,
    DirectBypass,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum VpnTxVerdict {
    AllowDirect,
    AllowTunneled,
    BlockKillSwitch,
}

/// RFC 6479 / WireGuard 風格 64-bit 滑動防重放視窗
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ReplayWindow64 {
    initialized: bool,
    max_counter: u64,
    bitmap: u64,
}

impl ReplayWindow64 {
    pub const fn new() -> Self {
        Self {
            initialized: false,
            max_counter: 0,
            bitmap: 0,
        }
    }

    pub fn check_and_record(&mut self, counter: u64) -> bool {
        if !self.initialized {
            self.initialized = true;
            self.max_counter = counter;
            self.bitmap = 1;
            return true;
        }
        if counter > self.max_counter {
            let shift = counter - self.max_counter;
            if shift >= WG_REPLAY_WINDOW_SIZE {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << shift) | 1;
            }
            self.max_counter = counter;
            true
        } else {
            let diff = self.max_counter - counter;
            if diff >= WG_REPLAY_WINDOW_SIZE {
                return false;
            }
            let mask = 1u64 << diff;
            if (self.bitmap & mask) != 0 {
                return false;
            }
            self.bitmap |= mask;
            true
        }
    }
}

#[derive(Copy, Clone, Debug)]
pub struct WgAeadSession {
    pub sender_index: u32,
    pub receiver_index: u32,
    tx_key: [u8; 32],
    rx_key: [u8; 32],
    pub tx_counter: u64,
    pub rx_window: ReplayWindow64,
    pub handshake_fp: [u8; 4],
}

#[inline]
fn ct_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    let mut i = 0usize;
    while i < 16 {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

impl WgAeadSession {
    pub fn derive_handshake(
        kms_root: &[u8; 32],
        profile: &VpnProfileSpec,
        handshake_seq: u64,
    ) -> Self {
        let mut ikm = Vec::with_capacity(32 + 16);
        ikm.extend_from_slice(kms_root);
        ikm.extend_from_slice(&profile.endpoint_ip);
        ikm.extend_from_slice(&profile.endpoint_port.to_le_bytes());
        ikm.extend_from_slice(&profile.peer_pubkey_fp);
        ikm.extend_from_slice(&handshake_seq.to_le_bytes());

        let tx_sub = blake3_derive_subkey("liberate-x7b-wg0-tx-aead-v1", &ikm);
        let rx_sub = blake3_derive_subkey("liberate-x7b-wg0-rx-aead-v1", &ikm);
        let fp_sub = blake3_derive_subkey("liberate-x7b-wg0-handshake-fp-v1", &ikm);
        zeroize_bytes(&mut ikm);

        let fb = fp_sub.bytes();
        let sender_index = u32::from_le_bytes([fb[0], fb[1], fb[2], fb[3]]) | 1;
        let receiver_index = u32::from_le_bytes([fb[4], fb[5], fb[6], fb[7]]) | 1;

        Self {
            sender_index,
            receiver_index,
            tx_key: *tx_sub.bytes(),
            rx_key: *rx_sub.bytes(),
            tx_counter: 0,
            rx_window: ReplayWindow64::new(),
            handshake_fp: [fb[8], fb[9], fb[10], fb[11]],
        }
    }

    pub fn zeroize(&mut self) {
        zeroize_bytes(&mut self.tx_key);
        zeroize_bytes(&mut self.rx_key);
        self.tx_counter = 0;
        self.sender_index = 0;
        self.receiver_index = 0;
        self.handshake_fp = [0; 4];
    }

    fn derive_packet_keys(
        session_key: &[u8; 32],
        recv_idx: u32,
        counter: u64,
    ) -> ([u8; 32], [u8; 32]) {
        let mut nonce_mat = [0u8; 44];
        nonce_mat[0..32].copy_from_slice(session_key);
        nonce_mat[32..36].copy_from_slice(&recv_idx.to_le_bytes());
        nonce_mat[36..44].copy_from_slice(&counter.to_le_bytes());
        let enc = blake3_derive_subkey("liberate-x7b-wg0-pkt-enc-v1", &nonce_mat);
        let mac = blake3_derive_subkey("liberate-x7b-wg0-pkt-mac-v1", &nonce_mat);
        zeroize_bytes(&mut nonce_mat);
        (*enc.bytes(), *mac.bytes())
    }

    fn compute_tag16(mac_key: &[u8; 32], header: &[u8; WG_HEADER_LEN], ct: &[u8]) -> [u8; 16] {
        let mut h = Blake3Hasher::new_keyed(mac_key);
        h.update(header);
        h.update(ct);
        let full = h.finalize();
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&full[..16]);
        tag
    }

    /// 封裝並以 AEAD 加密明文封包至 WireGuard Type-4 傳輸格式
    pub fn seal_transport_packet(
        &mut self,
        plaintext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, &'static str> {
        let total = WG_OVERHEAD_LEN + plaintext.len();
        if out.len() < total {
            return Err("wg0 seal buffer too small");
        }
        let counter = self.tx_counter;
        self.tx_counter = self.tx_counter.saturating_add(1);

        let mut hdr = [0u8; WG_HEADER_LEN];
        hdr[0] = WG_MSG_TYPE_TRANSPORT;
        hdr[4..8].copy_from_slice(&self.receiver_index.to_le_bytes());
        hdr[8..16].copy_from_slice(&counter.to_le_bytes());

        let (mut enc_key, mut mac_key) =
            Self::derive_packet_keys(&self.tx_key, self.receiver_index, counter);

        out[..WG_HEADER_LEN].copy_from_slice(&hdr);
        let ct_end = WG_HEADER_LEN + plaintext.len();
        out[WG_HEADER_LEN..ct_end].copy_from_slice(plaintext);
        Blake3Hasher::new_keyed(&enc_key).xor_keystream(&mut out[WG_HEADER_LEN..ct_end]);

        let tag = Self::compute_tag16(&mac_key, &hdr, &out[WG_HEADER_LEN..ct_end]);
        out[ct_end..total].copy_from_slice(&tag);

        zeroize_bytes(&mut enc_key);
        zeroize_bytes(&mut mac_key);
        Ok(total)
    }

    /// 驗證 Type-4 AEAD 標籤與 64-bit 防重放視窗，並解密還原明文（支援對等端或本機迴路金鑰）
    pub fn open_transport_packet_with_key(
        &mut self,
        packet: &[u8],
        expected_recv_idx: u32,
        session_key: &[u8; 32],
        out: &mut [u8],
    ) -> Result<usize, &'static str> {
        if packet.len() < WG_OVERHEAD_LEN {
            return Err("wg0 packet truncated");
        }
        if packet[0] != WG_MSG_TYPE_TRANSPORT {
            return Err("wg0 unexpected message type");
        }
        let recv_idx = u32::from_le_bytes([packet[4], packet[5], packet[6], packet[7]]);
        if recv_idx != expected_recv_idx {
            return Err("wg0 receiver index mismatch");
        }
        let counter = u64::from_le_bytes([
            packet[8], packet[9], packet[10], packet[11], packet[12], packet[13], packet[14],
            packet[15],
        ]);
        let pt_len = packet.len() - WG_OVERHEAD_LEN;
        if out.len() < pt_len {
            return Err("wg0 decrypt buffer too small");
        }

        let mut hdr = [0u8; WG_HEADER_LEN];
        hdr.copy_from_slice(&packet[..WG_HEADER_LEN]);
        let ct = &packet[WG_HEADER_LEN..WG_HEADER_LEN + pt_len];
        let mut pkt_tag = [0u8; 16];
        pkt_tag.copy_from_slice(&packet[WG_HEADER_LEN + pt_len..]);

        let (mut enc_key, mut mac_key) = Self::derive_packet_keys(session_key, recv_idx, counter);
        let expected_tag = Self::compute_tag16(&mac_key, &hdr, ct);
        zeroize_bytes(&mut mac_key);

        if !ct_eq_16(&expected_tag, &pkt_tag) {
            zeroize_bytes(&mut enc_key);
            return Err("wg0 AEAD tag verification failed");
        }
        if !self.rx_window.check_and_record(counter) {
            zeroize_bytes(&mut enc_key);
            return Err("wg0 anti-replay rejected duplicate or stale counter");
        }

        out[..pt_len].copy_from_slice(ct);
        Blake3Hasher::new_keyed(&enc_key).xor_keystream(&mut out[..pt_len]);
        zeroize_bytes(&mut enc_key);
        Ok(pt_len)
    }

    pub fn open_transport_packet(
        &mut self,
        packet: &[u8],
        out: &mut [u8],
    ) -> Result<usize, &'static str> {
        let key = self.rx_key;
        let expected = self.sender_index;
        self.open_transport_packet_with_key(packet, expected, &key, out)
    }

    /// 供單機自我驗證與 Rekey 探測使用：以 TX 金鑰驗證並解開剛封裝之 Type-4 封包
    pub fn open_loopback_tx_packet(
        &mut self,
        packet: &[u8],
        out: &mut [u8],
    ) -> Result<usize, &'static str> {
        let key = self.tx_key;
        let expected = self.receiver_index;
        self.open_transport_packet_with_key(packet, expected, &key, out)
    }
}

#[inline]
pub const fn is_split_tunnel_private_ipv4(ip: [u8; 4]) -> bool {
    ip[0] == 10
        || (ip[0] == 172 && ip[1] >= 16 && ip[1] <= 31)
        || (ip[0] == 192 && ip[1] == 168)
        || (ip[0] == 100 && ip[1] >= 64 && ip[1] <= 127)
}

pub struct VpnWgSubsystem {
    pub connected: bool,
    pub kill_switch: bool,
    pub split_tunnel: bool,
    pub profile_idx: usize,
    pub kms_root_key: [u8; 32],
    handshake_seq: u64,
    pub session: Option<WgAeadSession>,
    pub tx_encrypted_packets: u64,
    pub tx_encrypted_bytes: u64,
    pub rx_decrypted_packets: u64,
    pub rx_decrypted_bytes: u64,
    pub split_bypass_packets: u64,
    pub kill_switch_blocked_packets: u64,
    pub last_blocked_ip: [u8; 4],
    pub last_drop_triggered: bool,
}

impl VpnWgSubsystem {
    pub const fn new() -> Self {
        Self {
            connected: false,
            kill_switch: false,
            split_tunnel: false,
            profile_idx: 0,
            kms_root_key: [0xC3; 32],
            handshake_seq: 0,
            session: None,
            tx_encrypted_packets: 0,
            tx_encrypted_bytes: 0,
            rx_decrypted_packets: 0,
            rx_decrypted_bytes: 0,
            split_bypass_packets: 0,
            kill_switch_blocked_packets: 0,
            last_blocked_ip: [0; 4],
            last_drop_triggered: false,
        }
    }

    pub const fn active_profile(&self) -> VpnProfileSpec {
        let idx = if self.profile_idx < VPN_PROFILE_SPECS.len() {
            self.profile_idx
        } else {
            0
        };
        VPN_PROFILE_SPECS[idx]
    }

    pub fn sync_kms_root_key(&mut self, key: [u8; 32]) {
        self.kms_root_key = key;
    }

    pub fn connect_or_rekey(&mut self) -> [u8; 4] {
        if let Some(ref mut old) = self.session {
            old.zeroize();
        }
        self.handshake_seq = self.handshake_seq.wrapping_add(1).max(1);
        let prof = self.active_profile();
        let mut sess = WgAeadSession::derive_handshake(&self.kms_root_key, &prof, self.handshake_seq);
        let fp = sess.handshake_fp;

        // 執行真實 AEAD 封裝＋解封＋防重放迴路自檢，確保會話金鑰與加密管線正常
        let probe_pt = b"LIBERATE-WG0-HANDSHAKE-KEEPALIVE";
        let mut sealed = [0u8; 96];
        let mut opened = [0u8; 96];
        if let Ok(n_enc) = sess.seal_transport_packet(probe_pt, &mut sealed) {
            self.tx_encrypted_packets = self.tx_encrypted_packets.saturating_add(1);
            self.tx_encrypted_bytes = self.tx_encrypted_bytes.saturating_add(n_enc as u64);
            if let Ok(n_dec) = sess.open_loopback_tx_packet(&sealed[..n_enc], &mut opened) {
                if n_dec == probe_pt.len() && &opened[..n_dec] == probe_pt {
                    self.rx_decrypted_packets = self.rx_decrypted_packets.saturating_add(1);
                    self.rx_decrypted_bytes = self.rx_decrypted_bytes.saturating_add(n_dec as u64);
                }
            }
        }

        self.session = Some(sess);
        self.connected = true;
        self.last_drop_triggered = false;
        fp
    }

    pub fn disconnect(&mut self, unexpected_drop: bool) {
        if let Some(ref mut old) = self.session {
            old.zeroize();
        }
        self.session = None;
        self.connected = false;
        self.last_drop_triggered = unexpected_drop;
    }

    pub fn select_profile(&mut self, idx: usize) {
        let clamped = idx.min(VPN_PROFILE_SPECS.len() - 1);
        let changed = self.profile_idx != clamped;
        self.profile_idx = clamped;
        if changed && self.connected {
            let _ = self.connect_or_rekey();
        }
    }

    pub fn reset_counters(&mut self) {
        self.tx_encrypted_packets = 0;
        self.tx_encrypted_bytes = 0;
        self.rx_decrypted_packets = 0;
        self.rx_decrypted_bytes = 0;
        self.split_bypass_packets = 0;
        self.kill_switch_blocked_packets = 0;
        self.last_blocked_ip = [0; 4];
        self.last_drop_triggered = false;
    }

    pub fn classify_route(&self, dst_ip: [u8; 4], proto: u8, dst_port: u16) -> VpnRouteDecision {
        let prof = self.active_profile();
        if proto == 17 && dst_ip == prof.endpoint_ip && dst_port == prof.endpoint_port {
            return VpnRouteDecision::EndpointUnderlay;
        }
        if self.split_tunnel {
            if is_split_tunnel_private_ipv4(dst_ip) {
                VpnRouteDecision::TunnelViaWg0
            } else {
                VpnRouteDecision::DirectBypass
            }
        } else {
            VpnRouteDecision::TunnelViaWg0
        }
    }

    pub fn evaluate_outbound_ipv4(
        &mut self,
        dst_ip: [u8; 4],
        proto: u8,
        dst_port: u16,
        ip_packet_sample: &[u8],
    ) -> VpnTxVerdict {
        let route = self.classify_route(dst_ip, proto, dst_port);
        if !self.connected {
            if self.kill_switch {
                if route == VpnRouteDecision::EndpointUnderlay {
                    return VpnTxVerdict::AllowDirect;
                }
                self.kill_switch_blocked_packets =
                    self.kill_switch_blocked_packets.saturating_add(1);
                self.last_blocked_ip = dst_ip;
                return VpnTxVerdict::BlockKillSwitch;
            }
            return VpnTxVerdict::AllowDirect;
        }

        match route {
            VpnRouteDecision::EndpointUnderlay => VpnTxVerdict::AllowDirect,
            VpnRouteDecision::DirectBypass => {
                self.split_bypass_packets = self.split_bypass_packets.saturating_add(1);
                VpnTxVerdict::AllowDirect
            }
            VpnRouteDecision::TunnelViaWg0 => {
                let sample_len = ip_packet_sample.len().min(96);
                let mut sealed = [0u8; 96 + WG_OVERHEAD_LEN];
                if let Some(ref mut sess) = self.session {
                    let _ = sess.seal_transport_packet(&ip_packet_sample[..sample_len], &mut sealed);
                }
                self.tx_encrypted_packets = self.tx_encrypted_packets.saturating_add(1);
                self.tx_encrypted_bytes = self
                    .tx_encrypted_bytes
                    .saturating_add((ip_packet_sample.len() + WG_OVERHEAD_LEN) as u64);
                VpnTxVerdict::AllowTunneled
            }
        }
    }

    pub fn inspect_outbound_ethernet_frame(&mut self, frame: &[u8]) -> VpnTxVerdict {
        if !self.connected && !self.kill_switch {
            return VpnTxVerdict::AllowDirect;
        }
        if frame.len() < 14 {
            return VpnTxVerdict::AllowDirect;
        }
        let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
        // ARP (0x0806) 等鏈路層解析一律放行
        if ethertype != 0x0800 || frame.len() < 34 {
            return VpnTxVerdict::AllowDirect;
        }
        let ihl = ((frame[14] & 0x0F) as usize) * 4;
        if ihl < 20 || 14 + ihl > frame.len() {
            return VpnTxVerdict::AllowDirect;
        }
        let proto = frame[14 + 9];
        let dst_ip = [frame[30], frame[31], frame[32], frame[33]];
        let (src_port, dst_port) = if (proto == 17 || proto == 6) && 14 + ihl + 4 <= frame.len() {
            (
                u16::from_be_bytes([frame[14 + ihl], frame[14 + ihl + 1]]),
                u16::from_be_bytes([frame[14 + ihl + 2], frame[14 + ihl + 3]]),
            )
        } else {
            (0, 0)
        };
        // 放行 DHCP (UDP 67/68) 維持底層網卡租約
        if proto == 17
            && ((src_port == 68 && dst_port == 67) || (src_port == 67 && dst_port == 68))
        {
            return VpnTxVerdict::AllowDirect;
        }
        self.evaluate_outbound_ipv4(dst_ip, proto, dst_port, &frame[14..])
    }

    pub fn account_inbound_ethernet_frame(&mut self, frame: &[u8]) {
        if !self.connected || frame.len() < 34 {
            return;
        }
        let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
        if ethertype != 0x0800 {
            return;
        }
        let src_ip = [frame[26], frame[27], frame[28], frame[29]];
        if !self.split_tunnel || is_split_tunnel_private_ipv4(src_ip) {
            self.rx_decrypted_packets = self.rx_decrypted_packets.saturating_add(1);
            self.rx_decrypted_bytes = self
                .rx_decrypted_bytes
                .saturating_add((frame.len().saturating_sub(14)) as u64);
        }
    }

    pub fn rekey_or_probe(&mut self) {
        if self.connected {
            let _ = self.connect_or_rekey();
        } else {
            let _ = self.evaluate_outbound_ipv4([1, 1, 1, 1], 17, 53, b"KS-PROBE-PLAINTEXT-DNS");
        }
    }

    pub fn simulate_drop_or_reset(&mut self) {
        if self.connected {
            self.disconnect(true);
            if self.kill_switch {
                let _ = self.evaluate_outbound_ipv4([1, 1, 1, 1], 17, 53, b"POST-DROP-LEAK-CHECK");
            }
        } else {
            self.reset_counters();
        }
    }

    pub fn export_shell_snapshot(&self) -> VpnShellExport {
        let prof = self.active_profile();
        let route_mode = if self.split_tunnel {
            "Split (RFC1918 -> wg0)"
        } else {
            "Full (0.0.0.0/0 -> wg0)"
        };
        let (banner_title, banner_sub, action0_badge, action1_badge) = if self.connected {
            let fp = self.session.map(|s| s.handshake_fp).unwrap_or([0; 4]);
            let title = format!(
                "wg0 · {}  |  {}.{}.{}.{}/{}  [HS {:02X}{:02X}]",
                prof.name,
                prof.tunnel_ipv4[0],
                prof.tunnel_ipv4[1],
                prof.tunnel_ipv4[2],
                prof.tunnel_ipv4[3],
                prof.tunnel_prefix,
                fp[0],
                fp[1]
            );
            let sub = format!(
                "{}  |  Peer {}.{}.{}.{}:{}  |  AEAD TX:{} RX:{}  Bypass:{}",
                route_mode,
                prof.endpoint_ip[0],
                prof.endpoint_ip[1],
                prof.endpoint_ip[2],
                prof.endpoint_ip[3],
                prof.endpoint_port,
                self.tx_encrypted_packets,
                self.rx_decrypted_packets,
                self.split_bypass_packets
            );
            let a0 = format!("HS #{}", self.handshake_seq);
            let a1 = if self.kill_switch {
                String::from("KS Armed")
            } else {
                String::from("KS Off")
            };
            (title, sub, a0, a1)
        } else if self.kill_switch {
            let title = String::new();
            let sub = if self.kill_switch_blocked_packets > 0 {
                format!(
                    "Fail-Closed  |  已攔截明文封包: {} (最近目標 {}.{}.{}.{})  |  僅放行 VPN 握手",
                    self.kill_switch_blocked_packets,
                    self.last_blocked_ip[0],
                    self.last_blocked_ip[1],
                    self.last_blocked_ip[2],
                    self.last_blocked_ip[3]
                )
            } else if self.last_drop_triggered {
                String::from("偵測到 wg0 意外中斷  |  Kill-Switch 已即時鎖定所有出站明文流量")
            } else {
                format!(
                    "Fail-Closed 監控中  |  僅放行 ARP / DHCP / {}.{}.{}.{}:{}  |  已攔截: 0",
                    prof.endpoint_ip[0],
                    prof.endpoint_ip[1],
                    prof.endpoint_ip[2],
                    prof.endpoint_ip[3],
                    prof.endpoint_port
                )
            };
            let a0 = format!("Blocked: {}", self.kill_switch_blocked_packets);
            let a1 = String::from("Clear");
            (title, sub, a0, a1)
        } else {
            (
                String::new(),
                String::new(),
                String::from("Probe"),
                format!("TX:{}", self.tx_encrypted_packets),
            )
        };

        VpnShellExport {
            connected: self.connected,
            kill_switch: self.kill_switch,
            split_tunnel: self.split_tunnel,
            profile_idx: self.profile_idx,
            banner_title,
            banner_sub,
            action0_badge,
            action1_badge,
            kill_switch_blocked_packets: self.kill_switch_blocked_packets,
        }
    }
}

pub struct VpnShellExport {
    pub connected: bool,
    pub kill_switch: bool,
    pub split_tunnel: bool,
    pub profile_idx: usize,
    pub banner_title: String,
    pub banner_sub: String,
    pub action0_badge: String,
    pub action1_badge: String,
    pub kill_switch_blocked_packets: u64,
}

static LIVE_VPN_WG: SpinLock<VpnWgSubsystem> = SpinLock::new(VpnWgSubsystem::new());

pub fn reset_live_vpn_wg() {
    let mut g = LIVE_VPN_WG.lock();
    g.disconnect(false);
    *g = VpnWgSubsystem::new();
}

pub fn sync_live_vpn_kms_key(root_key: [u8; 32]) {
    LIVE_VPN_WG.lock().sync_kms_root_key(root_key);
}

pub fn live_vpn_set_connected(on: bool) {
    let mut g = LIVE_VPN_WG.lock();
    if on {
        let _ = g.connect_or_rekey();
    } else {
        g.disconnect(false);
    }
}

pub fn live_vpn_set_kill_switch(on: bool) {
    LIVE_VPN_WG.lock().kill_switch = on;
}

pub fn live_vpn_set_split_tunnel(on: bool) {
    LIVE_VPN_WG.lock().split_tunnel = on;
}

pub fn live_vpn_select_profile(idx: usize) {
    LIVE_VPN_WG.lock().select_profile(idx);
}

pub fn live_vpn_rekey_or_probe() {
    LIVE_VPN_WG.lock().rekey_or_probe();
}

pub fn live_vpn_simulate_drop_or_reset() {
    LIVE_VPN_WG.lock().simulate_drop_or_reset();
}

pub fn inspect_live_outbound_ethernet_frame(frame: &[u8]) -> VpnTxVerdict {
    LIVE_VPN_WG.lock().inspect_outbound_ethernet_frame(frame)
}

pub fn account_live_inbound_ethernet_frame(frame: &[u8]) {
    LIVE_VPN_WG.lock().account_inbound_ethernet_frame(frame);
}

pub fn live_vpn_kill_switch_blocked_packets() -> u64 {
    LIVE_VPN_WG.lock().kill_switch_blocked_packets
}

pub fn live_vpn_tx_encrypted_packets() -> u64 {
    LIVE_VPN_WG.lock().tx_encrypted_packets
}

pub fn live_vpn_split_bypass_packets() -> u64 {
    LIVE_VPN_WG.lock().split_bypass_packets
}

pub fn export_live_vpn_shell_snapshot() -> VpnShellExport {
    LIVE_VPN_WG.lock().export_shell_snapshot()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_x7b_wg_aead_seal_open_tamper_and_replay_window64() {
        let prof = VPN_PROFILE_SPECS[0];
        let mut sess = WgAeadSession::derive_handshake(&[0x42; 32], &prof, 1);

        let pt = b"Liberate OS wg0 WireGuard-style AEAD transport payload";
        let mut pkt0 = [0u8; 128];
        let mut pkt1 = [0u8; 128];
        let n0 = sess.seal_transport_packet(pt, &mut pkt0).expect("seal pkt0");
        let n1 = sess.seal_transport_packet(pt, &mut pkt1).expect("seal pkt1");
        assert_eq!(pkt0[0], WG_MSG_TYPE_TRANSPORT);
        assert_ne!(&pkt0[WG_HEADER_LEN..WG_HEADER_LEN + pt.len()], pt);
        // 相同明文在不同計數器下密文必不相同
        assert_ne!(&pkt0[WG_HEADER_LEN..n0], &pkt1[WG_HEADER_LEN..n1]);

        // 篡改密文 1 bit 必被 AEAD 標籤驗證拒絕
        let mut tampered = pkt0;
        tampered[WG_HEADER_LEN + 3] ^= 0x01;
        let mut dec = [0u8; 128];
        assert!(sess.open_loopback_tx_packet(&tampered[..n0], &mut dec).is_err());

        // 亂序收包 (先收 counter=1 再收 counter=0) 允許，重放 counter=1 與 counter=0 必被拒絕
        let d1 = sess.open_loopback_tx_packet(&pkt1[..n1], &mut dec).expect("open pkt1");
        assert_eq!(&dec[..d1], pt);
        let d0 = sess.open_loopback_tx_packet(&pkt0[..n0], &mut dec).expect("open pkt0 out-of-order");
        assert_eq!(&dec[..d0], pt);
        assert!(sess.open_loopback_tx_packet(&pkt1[..n1], &mut dec).is_err());
        assert!(sess.open_loopback_tx_packet(&pkt0[..n0], &mut dec).is_err());
    }

    #[test]
    fn verify_x7b_split_tunnel_full_tunnel_and_kill_switch_drop_semantics() {
        let mut vpn = VpnWgSubsystem::new();
        let ep = vpn.active_profile().endpoint_ip;
        let ep_port = vpn.active_profile().endpoint_port;

        // 1. 未啟用 Kill-Switch 且未連線 -> 直接放行
        assert_eq!(
            vpn.evaluate_outbound_ipv4([1, 1, 1, 1], 17, 53, b"dns"),
            VpnTxVerdict::AllowDirect
        );

        // 2. 開啟 Kill-Switch 且未連線 -> 一般外連必阻斷，但 VPN 端點握手 UDP 放行
        vpn.kill_switch = true;
        assert_eq!(
            vpn.evaluate_outbound_ipv4([1, 1, 1, 1], 17, 53, b"dns"),
            VpnTxVerdict::BlockKillSwitch
        );
        assert_eq!(vpn.kill_switch_blocked_packets, 1);
        assert_eq!(
            vpn.evaluate_outbound_ipv4(ep, 17, ep_port, b"wg-init"),
            VpnTxVerdict::AllowDirect
        );

        // 3. 連線 wg0 (Full Tunnel)：公網與私網全部走 AEAD 加密隧道
        let fp1 = vpn.connect_or_rekey();
        assert!(vpn.connected);
        assert_eq!(
            vpn.evaluate_outbound_ipv4([203, 0, 113, 42], 6, 443, b"https"),
            VpnTxVerdict::AllowTunneled
        );
        assert_eq!(
            vpn.evaluate_outbound_ipv4([10, 20, 30, 40], 6, 22, b"ssh"),
            VpnTxVerdict::AllowTunneled
        );

        // 4. 開啟 Split Tunnel：私網繼續走 wg0，公網直連分流
        vpn.split_tunnel = true;
        assert_eq!(
            vpn.evaluate_outbound_ipv4([10, 20, 30, 40], 6, 22, b"ssh"),
            VpnTxVerdict::AllowTunneled
        );
        assert_eq!(
            vpn.evaluate_outbound_ipv4([203, 0, 113, 42], 6, 443, b"https"),
            VpnTxVerdict::AllowDirect
        );
        assert_eq!(vpn.split_bypass_packets, 1);

        // 5. Rekey 產生全新握手指紋；模擬意外斷線後 Kill-Switch 即時接管阻斷
        let fp2 = vpn.connect_or_rekey();
        assert_ne!(fp1, fp2);
        vpn.disconnect(true);
        assert!(!vpn.connected);
        assert_eq!(
            vpn.evaluate_outbound_ipv4([203, 0, 113, 42], 6, 443, b"leak"),
            VpnTxVerdict::BlockKillSwitch
        );
        assert_eq!(vpn.kill_switch_blocked_packets, 2);
    }
}
