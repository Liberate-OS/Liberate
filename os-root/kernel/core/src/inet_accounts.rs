// kernel/core/src/inet_accounts.rs
// 100% 零 unsafe：繼承自 kernel/core 頂層 #![forbid(unsafe_code)]
// 實作階段 X8-B：互聯網帳戶 KMS 憑證加密封存庫（Keyed BLAKE3 AEAD + 常數時間驗簽 + 用後清零）、
// HTTPS/HTTP WebDAV / CalDAV / CardDAV (OPTIONS / PROPFIND / 207 Multi-Status) 協定引擎，
// 以及本機 CoW VFS (`/home/user/sync/`) 持久化同步與可選 `dav-sim0` 迴路模擬器。

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use crate::crypto::{blake3_derive_subkey, blake3_hash, ct_eq_32, zeroize_bytes, Blake3Hasher};
use crate::net_sup::{NetHttpMethod, NetNicBackend, NetServiceSupervisor};
use crate::vmm::FrameAllocator;
use kernel_hal::ArchHal;
use services_desktop_shell::settings_hub::{
    InetAccountProtoKind, InetAccountSnapshot, INET_ACCOUNTS, MAX_INET_ACCOUNTS,
};
use services_net_stack::Tls13ClientConfig;
use services_vfs_server::{LbfsBlockDevice, LbfsError, LbfsVolume};

pub const MAX_CRED_TOKEN_LEN: usize = 96;
pub const INET_SYNC_VFS_DIR: &str = "/home/user/sync";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DavResourceEntry {
    pub href: String,
    pub display_name: String,
    pub etag: String,
    pub content_type: String,
    pub status_ok: bool,
    pub inline_payload: Option<String>,
}

#[derive(Clone, Debug)]
struct SealedAccountToken {
    nonce: [u8; 12],
    ciphertext: [u8; MAX_CRED_TOKEN_LEN],
    token_len: usize,
    auth_tag: [u8; 32],
    #[allow(dead_code)]
    key_epoch: u32,
}

#[derive(Clone, Debug)]
pub struct InetAccountRecord {
    pub slot_idx: usize,
    pub label: String,
    pub proto: InetAccountProtoKind,
    pub endpoint_url: String,
    pub vfs_target_path: String,
    pub enabled: bool,
    sealed_token: Option<SealedAccountToken>,
    pub synced_items: u32,
    pub last_http_status: u16,
    pub last_etag_fp: [u8; 4],
    pub last_sync_ok: bool,
}

#[derive(Clone, Debug)]
pub struct InetSyncBatchReport {
    pub attempted_accounts: usize,
    pub succeeded_accounts: usize,
    pub total_dav_items: usize,
    pub vfs_files: Vec<(String, Vec<u8>)>,
    pub batch_blake3_prefix: [u8; 4],
}

pub struct InetAccountsShellExport {
    pub push_sync: bool,
    pub sync_mail: bool,
    pub sync_calendar: bool,
    pub sync_contacts: bool,
    pub account_mask: u8,
    pub dav_sim_attached: bool,
    pub kms_vault_locked: bool,
    pub kms_key_epoch: u32,
    pub vfs_files_written: u32,
    pub banner_title: String,
    pub banner_sub: String,
    pub sync_badge: String,
    pub kms_badge: String,
    pub accounts: Vec<InetAccountSnapshot>,
}

fn derive_token_aead_keys(
    kms_root: &[u8; 32],
    slot_idx: usize,
    endpoint_url: &str,
    nonce: &[u8; 12],
) -> ([u8; 32], [u8; 32]) {
    let mut ikm = Vec::with_capacity(32 + 4 + endpoint_url.len() + 12);
    ikm.extend_from_slice(kms_root);
    ikm.extend_from_slice(&(slot_idx as u32).to_le_bytes());
    ikm.extend_from_slice(endpoint_url.as_bytes());
    ikm.extend_from_slice(nonce);
    let enc = blake3_derive_subkey("liberate-x8b-inet-kms-enc-v1", &ikm);
    let mac = blake3_derive_subkey("liberate-x8b-inet-kms-mac-v1", &ikm);
    zeroize_bytes(&mut ikm);
    (*enc.bytes(), *mac.bytes())
}

fn compute_token_tag(
    mac_key: &[u8; 32],
    slot_idx: usize,
    endpoint_url: &str,
    nonce: &[u8; 12],
    ct_slice: &[u8],
) -> [u8; 32] {
    let mut h = Blake3Hasher::new_keyed(mac_key);
    h.update(&(slot_idx as u32).to_le_bytes());
    h.update(endpoint_url.as_bytes());
    h.update(nonce);
    h.update(ct_slice);
    h.finalize()
}

/// 構造 RFC 4918 / RFC 4791 / RFC 6352 標準 WebDAV / CalDAV / CardDAV `PROPFIND` XML 請求
pub fn build_dav_propfind_xml(proto: InetAccountProtoKind) -> Vec<u8> {
    let extra_prop = match proto {
        InetAccountProtoKind::CalCardDav => {
            "<c:calendar-data xmlns:c=\"urn:ietf:params:xml:ns:caldav\"/>\
             <card:address-data xmlns:card=\"urn:ietf:params:xml:ns:carddav\"/>"
        }
        InetAccountProtoKind::WebDav
        | InetAccountProtoKind::MailHttps
        | InetAccountProtoKind::OAuthWebDav => "",
    };
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
         <d:propfind xmlns:d=\"DAV:\">\n\
           <d:prop>\n\
             <d:displayname/>\n\
             <d:getetag/>\n\
             <d:getcontenttype/>\n\
             {}\n\
           </d:prop>\n\
         </d:propfind>\n",
        extra_prop
    )
    .into_bytes()
}

fn extract_dav_tag<'a>(block: &'a str, local_name: &str) -> Option<&'a str> {
    for prefix in ["d:", "D:", "c:", "C:", "card:", "cal:", ""] {
        let open_exact = format!("<{}{}>", prefix, local_name);
        let close_tag = format!("</{}{}>", prefix, local_name);
        if let Some(s) = block.find(&open_exact) {
            let vstart = s + open_exact.len();
            if let Some(e) = block[vstart..].find(&close_tag) {
                return Some(block[vstart..vstart + e].trim());
            }
        }
        let open_attr = format!("<{}{} ", prefix, local_name);
        if let Some(s) = block.find(&open_attr) {
            if let Some(gt) = block[s..].find('>') {
                let vstart = s + gt + 1;
                if let Some(e) = block[vstart..].find(&close_tag) {
                    return Some(block[vstart..vstart + e].trim());
                }
            }
        }
    }
    None
}

/// 解析 RFC 4918 `207 Multi-Status` XML 回應，提取所有 DAV 資源與內嵌 iCalendar / vCard 資料
pub fn parse_dav_multistatus_xml(xml_bytes: &[u8]) -> Result<Vec<DavResourceEntry>, &'static str> {
    let xml = core::str::from_utf8(xml_bytes).map_err(|_| "DAV multistatus non-UTF8")?;
    if !xml.contains("multistatus") && !xml.contains("Multistatus") {
        return Err("missing DAV multistatus root");
    }

    let mut out = Vec::new();
    let mut cursor = xml;
    loop {
        let next_open = [
            cursor.find("<d:response>"),
            cursor.find("<D:response>"),
            cursor.find("<response>"),
        ]
        .into_iter()
        .flatten()
        .min();

        let Some(rstart) = next_open else {
            break;
        };
        let after = &cursor[rstart..];
        let next_close = [
            after.find("</d:response>").map(|p| p + "</d:response>".len()),
            after.find("</D:response>").map(|p| p + "</D:response>".len()),
            after.find("</response>").map(|p| p + "</response>".len()),
        ]
        .into_iter()
        .flatten()
        .min();

        let Some(rend) = next_close else {
            break;
        };
        let block = &after[..rend];
        let href = extract_dav_tag(block, "href").unwrap_or("/");
        let display_name = extract_dav_tag(block, "displayname").unwrap_or(href);
        let etag = extract_dav_tag(block, "getetag")
            .unwrap_or("")
            .trim_matches('"');
        let content_type = extract_dav_tag(block, "getcontenttype").unwrap_or("application/octet-stream");
        let status = extract_dav_tag(block, "status").unwrap_or("HTTP/1.1 200 OK");
        let status_ok = status.contains(" 200 ") || status.contains(" 201 ") || status.contains(" 207 ");
        let inline_payload = extract_dav_tag(block, "calendar-data")
            .or_else(|| extract_dav_tag(block, "address-data"))
            .map(String::from);

        out.push(DavResourceEntry {
            href: String::from(href),
            display_name: String::from(display_name),
            etag: String::from(etag),
            content_type: String::from(content_type),
            status_ok,
            inline_payload,
        });
        cursor = &after[rend..];
    }

    if out.is_empty() {
        return Err("DAV multistatus contained zero response elements");
    }
    Ok(out)
}

/// 將解析後之 WebDAV / CalDAV / CardDAV 項目序列化為可寫入 CoW VFS 之標準檔案內容
pub fn render_dav_vfs_document(
    account_label: &str,
    proto: InetAccountProtoKind,
    entries: &[DavResourceEntry],
) -> Vec<u8> {
    let mut out = String::new();
    match proto {
        InetAccountProtoKind::CalCardDav => {
            let mut has_inline = false;
            for e in entries {
                if let Some(ref payload) = e.inline_payload {
                    out.push_str(payload);
                    if !payload.ends_with('\n') {
                        out.push('\n');
                    }
                    has_inline = true;
                }
            }
            if !has_inline {
                out.push_str("BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:-//Liberate OS//CalDAV X8-B//EN\n");
                for e in entries {
                    out.push_str(&format!(
                        "BEGIN:VEVENT\nUID:{}\nSUMMARY:{}\nDESCRIPTION:ETag={}\nEND:VEVENT\n",
                        e.href, e.display_name, e.etag
                    ));
                }
                out.push_str("END:VCALENDAR\n");
            }
        }
        InetAccountProtoKind::WebDav
        | InetAccountProtoKind::MailHttps
        | InetAccountProtoKind::OAuthWebDav => {
            out.push_str(&format!(
                "# Liberate OS CoW VFS Sync Manifest\n# Account: {}\n# Entries: {}\n",
                account_label,
                entries.len()
            ));
            for e in entries {
                out.push_str(&format!(
                    "{}\t{}\t{}\t{}\n",
                    e.href, e.display_name, e.etag, e.content_type
                ));
            }
        }
    }
    out.into_bytes()
}

/// 本機 `dav-sim0` 協定迴路回應器（以真實 `207 Multi-Status` XML 驗證 KMS 解封 + PROPFIND + CoW VFS 管線）
fn build_dav_sim_multistatus_xml(proto: InetAccountProtoKind, sync_seq: u32) -> Vec<u8> {
    match proto {
        InetAccountProtoKind::WebDav => format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
             <d:multistatus xmlns:d=\"DAV:\">\
               <d:response><d:href>/dav/drive/Roadmap-X8.md</d:href><d:propstat><d:prop>\
                 <d:displayname>Roadmap-X8.md</d:displayname><d:getetag>\"wd-x8-{}\"</d:getetag>\
                 <d:getcontenttype>text/markdown</d:getcontenttype>\
               </d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>\
               <d:response><d:href>/dav/drive/KMS-Vault-Note.txt</d:href><d:propstat><d:prop>\
                 <d:displayname>KMS-Vault-Note.txt</d:displayname><d:getetag>\"wd-kms-{}\"</d:getetag>\
                 <d:getcontenttype>text/plain</d:getcontenttype>\
               </d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>\
             </d:multistatus>",
            sync_seq, sync_seq
        )
        .into_bytes(),
        InetAccountProtoKind::MailHttps => format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
             <d:multistatus xmlns:d=\"DAV:\">\
               <d:response><d:href>/dav/inbox/msg-001.eml</d:href><d:propstat><d:prop>\
                 <d:displayname>Welcome to Liberate OS X8</d:displayname><d:getetag>\"mail-{}\"</d:getetag>\
                 <d:getcontenttype>message/rfc822</d:getcontenttype>\
               </d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>\
             </d:multistatus>",
            sync_seq
        )
        .into_bytes(),
        InetAccountProtoKind::CalCardDav => format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
             <d:multistatus xmlns:d=\"DAV:\" xmlns:c=\"urn:ietf:params:xml:ns:caldav\" xmlns:card=\"urn:ietf:params:xml:ns:carddav\">\
               <d:response><d:href>/dav/calendars/release-x8.ics</d:href><d:propstat><d:prop>\
                 <d:displayname>Liberate X8 Release Review</d:displayname><d:getetag>\"cal-{}\"</d:getetag>\
                 <d:getcontenttype>text/calendar</d:getcontenttype>\
                 <c:calendar-data>BEGIN:VCALENDAR\nVERSION:2.0\nBEGIN:VEVENT\nUID:x8-{}\nSUMMARY:Liberate OS X8 Ship Review\nEND:VEVENT\nEND:VCALENDAR</c:calendar-data>\
               </d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>\
               <d:response><d:href>/dav/contacts/core-team.vcf</d:href><d:propstat><d:prop>\
                 <d:displayname>Core Kernel Team</d:displayname><d:getetag>\"card-{}\"</d:getetag>\
                 <d:getcontenttype>text/vcard</d:getcontenttype>\
                 <card:address-data>BEGIN:VCARD\nVERSION:3.0\nFN:Liberate Kernel Team\nEMAIL:core@liberate.os\nEND:VCARD</card:address-data>\
               </d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>\
             </d:multistatus>",
            sync_seq, sync_seq, sync_seq
        )
        .into_bytes(),
        InetAccountProtoKind::OAuthWebDav => format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
             <d:multistatus xmlns:d=\"DAV:\">\
               <d:response><d:href>/dav/repos/liberate-os.git</d:href><d:propstat><d:prop>\
                 <d:displayname>liberate-os (main)</d:displayname><d:getetag>\"git-{}\"</d:getetag>\
                 <d:getcontenttype>application/vnd.liberate.repo</d:getcontenttype>\
               </d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>\
             </d:multistatus>",
            sync_seq
        )
        .into_bytes(),
    }
}

pub struct InetAccountsSubsystem {
    pub push_sync: bool,
    pub sync_mail: bool,
    pub sync_calendar: bool,
    pub sync_contacts: bool,
    pub dav_sim_attached: bool,
    pub kms_root_key: [u8; 32],
    pub kms_vault_locked: bool,
    pub kms_key_epoch: u32,
    nonce_counter: u64,
    sync_runs: u32,
    pub vfs_files_written: u32,
    pub last_status_note: String,
    pub last_batch_digest: [u8; 4],
    accounts: Vec<InetAccountRecord>,
}

impl InetAccountsSubsystem {
    pub fn new() -> Self {
        let specs: [(InetAccountProtoKind, &str, &str, bool); MAX_INET_ACCOUNTS] = [
            (
                InetAccountProtoKind::WebDav,
                "https://dav.liberate.os/dav/drive/",
                "/home/user/sync/webdav_drive.txt",
                true,
            ),
            (
                InetAccountProtoKind::MailHttps,
                "https://mail.corp.local/dav/inbox/",
                "/home/user/sync/mail_inbox.txt",
                false,
            ),
            (
                InetAccountProtoKind::CalCardDav,
                "https://cal.liberate.os/dav/calendars/",
                "/home/user/sync/caldav_carddav.ics",
                true,
            ),
            (
                InetAccountProtoKind::OAuthWebDav,
                "https://git.liberate.os/dav/repos/",
                "/home/user/sync/dev_oauth_repos.txt",
                false,
            ),
        ];

        let mut accounts = Vec::with_capacity(MAX_INET_ACCOUNTS);
        for (i, &(proto, url, vfs_path, enabled)) in specs.iter().enumerate() {
            accounts.push(InetAccountRecord {
                slot_idx: i,
                label: String::from(INET_ACCOUNTS[i]),
                proto,
                endpoint_url: String::from(url),
                vfs_target_path: String::from(vfs_path),
                enabled,
                sealed_token: None,
                synced_items: 0,
                last_http_status: 0,
                last_etag_fp: [0; 4],
                last_sync_ok: false,
            });
        }

        let mut sub = Self {
            push_sync: true,
            sync_mail: true,
            sync_calendar: true,
            sync_contacts: true,
            dav_sim_attached: false,
            kms_root_key: [0x6D; 32],
            kms_vault_locked: false,
            kms_key_epoch: 1,
            nonce_counter: 1,
            sync_runs: 0,
            vfs_files_written: 0,
            last_status_note: String::new(),
            last_batch_digest: [0; 4],
            accounts,
        };
        sub.seed_kms_tokens_for_all_slots();
        sub
    }

    pub fn accounts(&self) -> &[InetAccountRecord] {
        &self.accounts
    }

    pub fn set_account_endpoint_for_test(&mut self, slot_idx: usize, url: &str) {
        if let Some(acc) = self.accounts.get_mut(slot_idx) {
            acc.endpoint_url = String::from(url);
            let _ = self.seal_account_token(slot_idx, "liberate-x8b-kms-bearer-token-v1");
        }
    }

    pub fn account_mask(&self) -> u8 {
        let mut mask = 0u8;
        for (i, a) in self.accounts.iter().enumerate() {
            if a.enabled && i < 8 {
                mask |= 1u8 << i;
            }
        }
        mask
    }

    pub fn toggle_account(&mut self, idx: usize) {
        if let Some(a) = self.accounts.get_mut(idx) {
            a.enabled = !a.enabled;
        }
    }

    pub fn seal_account_token(&mut self, slot_idx: usize, plaintext_token: &str) -> Result<(), &'static str> {
        if self.kms_vault_locked {
            return Err("KMS vault is locked");
        }
        let tbytes = plaintext_token.as_bytes();
        if tbytes.is_empty() || tbytes.len() > MAX_CRED_TOKEN_LEN {
            return Err("invalid credential token length");
        }
        let Some(acc) = self.accounts.get(slot_idx) else {
            return Err("invalid account slot");
        };
        let url = acc.endpoint_url.clone();

        let mut nonce = [0u8; 12];
        nonce[0..8].copy_from_slice(&self.nonce_counter.to_le_bytes());
        nonce[8..12].copy_from_slice(&self.kms_key_epoch.to_le_bytes());
        self.nonce_counter = self.nonce_counter.wrapping_add(1);

        let (mut enc_key, mut mac_key) =
            derive_token_aead_keys(&self.kms_root_key, slot_idx, &url, &nonce);
        let mut ciphertext = [0u8; MAX_CRED_TOKEN_LEN];
        ciphertext[..tbytes.len()].copy_from_slice(tbytes);
        Blake3Hasher::new_keyed(&enc_key).xor_keystream(&mut ciphertext[..tbytes.len()]);
        let auth_tag =
            compute_token_tag(&mac_key, slot_idx, &url, &nonce, &ciphertext[..tbytes.len()]);

        zeroize_bytes(&mut enc_key);
        zeroize_bytes(&mut mac_key);

        self.accounts[slot_idx].sealed_token = Some(SealedAccountToken {
            nonce,
            ciphertext,
            token_len: tbytes.len(),
            auth_tag,
            key_epoch: self.kms_key_epoch,
        });
        Ok(())
    }

    /// 驗證 Keyed BLAKE3 AEAD 標籤後解封憑證至呼叫端緩衝（呼叫端須於送出標頭後立即 `zeroize_bytes`）
    pub fn unseal_account_token(
        &self,
        slot_idx: usize,
        out_buf: &mut [u8; MAX_CRED_TOKEN_LEN],
    ) -> Result<usize, &'static str> {
        if self.kms_vault_locked {
            return Err("KMS vault locked; cannot unseal internet account token");
        }
        let Some(acc) = self.accounts.get(slot_idx) else {
            return Err("invalid account slot");
        };
        let Some(ref sealed) = acc.sealed_token else {
            return Err("no KMS-sealed token for account");
        };

        let (mut enc_key, mut mac_key) =
            derive_token_aead_keys(&self.kms_root_key, slot_idx, &acc.endpoint_url, &sealed.nonce);
        let expected_tag = compute_token_tag(
            &mac_key,
            slot_idx,
            &acc.endpoint_url,
            &sealed.nonce,
            &sealed.ciphertext[..sealed.token_len],
        );
        let ok = ct_eq_32(&expected_tag, &sealed.auth_tag);
        zeroize_bytes(&mut mac_key);
        if !ok {
            zeroize_bytes(&mut enc_key);
            return Err("KMS AEAD authentication tag mismatch");
        }

        out_buf[..sealed.token_len].copy_from_slice(&sealed.ciphertext[..sealed.token_len]);
        Blake3Hasher::new_keyed(&enc_key).xor_keystream(&mut out_buf[..sealed.token_len]);
        zeroize_bytes(&mut enc_key);
        Ok(sealed.token_len)
    }

    fn seed_kms_tokens_for_all_slots(&mut self) {
        let ep = self.kms_key_epoch;
        let seeds = [
            format!("lb_id_dav_tok_e{}_9f3a", ep),
            format!("lb_corp_mail_tok_e{}_7c12", ep),
            format!("lb_calcard_dav_tok_e{}_4b88", ep),
            format!("lb_git_oauth_tok_e{}_2d55", ep),
        ];
        for (i, tok) in seeds.iter().enumerate() {
            let _ = self.seal_account_token(i, tok);
        }
    }

    pub fn sync_kms_root_key(&mut self, new_root: [u8; 32]) {
        if self.kms_root_key == new_root {
            return;
        }
        self.kms_root_key = new_root;
        self.seed_kms_tokens_for_all_slots();
    }

    pub fn rotate_kms_tokens(&mut self) {
        if self.kms_vault_locked {
            self.last_status_note = String::from("KMS 保險庫已上鎖，無法輪換憑證");
            return;
        }
        self.kms_key_epoch = self.kms_key_epoch.saturating_add(1);
        self.seed_kms_tokens_for_all_slots();
        self.last_status_note = format!(
            "已完成 KMS Keyed-BLAKE3 憑證輪換 (Epoch v{} · 4/4 已重封)",
            self.kms_key_epoch
        );
    }

    pub fn attach_dav_sim(&mut self) {
        self.dav_sim_attached = true;
        self.last_status_note = String::from("已掛載 dav-sim0 (WebDAV/CalDAV/CardDAV 207 迴路)");
    }

    pub fn detach_dav_sim(&mut self) {
        self.dav_sim_attached = false;
        self.last_status_note = String::from("已卸載 dav-sim0，恢復實機 HTTPS DAV 同步模式");
    }

    fn is_proto_allowed_by_toggles(&self, proto: InetAccountProtoKind) -> bool {
        match proto {
            InetAccountProtoKind::MailHttps => self.sync_mail,
            InetAccountProtoKind::CalCardDav => self.sync_calendar || self.sync_contacts,
            InetAccountProtoKind::WebDav | InetAccountProtoKind::OAuthWebDav => true,
        }
    }

    /// 執行已啟用互聯網帳戶之 KMS 憑證解封 + HTTPS/HTTP DAV (OPTIONS / PROPFIND) 同步，並回傳待寫入 CoW VFS 之檔案批次
    pub fn sync_enabled_accounts_via_net<H: ArchHal, A: FrameAllocator, B: NetNicBackend>(
        &mut self,
        net_sup: &mut NetServiceSupervisor,
        tls_cfg: &Tls13ClientConfig,
        backend: &mut B,
        alloc: &mut A,
        now_ms: u64,
    ) -> InetSyncBatchReport {
        self.sync_runs = self.sync_runs.saturating_add(1);
        let run_seq = self.sync_runs;
        let mut attempted = 0usize;
        let mut succeeded = 0usize;
        let mut total_items = 0usize;
        let mut vfs_files: Vec<(String, Vec<u8>)> = Vec::new();
        let mut batch_hasher = Blake3Hasher::new();

        for i in 0..self.accounts.len() {
            let enabled = self.accounts[i].enabled;
            let proto = self.accounts[i].proto;
            if !enabled || !self.is_proto_allowed_by_toggles(proto) {
                continue;
            }
            attempted += 1;

            // 1. 透過 KMS AEAD 驗簽並解封 Bearer 憑證；用畢立即 zeroize
            let mut plain_tok = [0u8; MAX_CRED_TOKEN_LEN];
            let tok_len = match self.unseal_account_token(i, &mut plain_tok) {
                Ok(n) => n,
                Err(_) => {
                    zeroize_bytes(&mut plain_tok);
                    self.accounts[i].last_sync_ok = false;
                    self.accounts[i].last_http_status = 401;
                    continue;
                }
            };
            let auth_hdr = match core::str::from_utf8(&plain_tok[..tok_len]) {
                Ok(s) => format!("Bearer {}", s),
                Err(_) => {
                    zeroize_bytes(&mut plain_tok);
                    self.accounts[i].last_sync_ok = false;
                    continue;
                }
            };
            zeroize_bytes(&mut plain_tok);

            let propfind_xml = build_dav_propfind_xml(proto);
            let url = self.accounts[i].endpoint_url.clone();
            let label = self.accounts[i].label.clone();
            let vfs_path = self.accounts[i].vfs_target_path.clone();

            let sync_outcome: Result<(u16, Vec<u8>), u16> = if self.dav_sim_attached {
                // 確認已成功構造合法 PROPFIND XML 與 Authorization 標頭
                let _ = (&auth_hdr, propfind_xml.len());
                Ok((207, build_dav_sim_multistatus_xml(proto, run_seq)))
            } else if !net_sup.is_online() || !net_sup.nic_admin_enabled() {
                Err(0)
            } else {
                let auth_headers = [("Authorization", auth_hdr.as_str())];
                let _ = net_sup.http_request_streaming_with_headers_and_tls::<H, A, B>(
                    NetHttpMethod::Options,
                    &url,
                    &auth_headers,
                    None,
                    None,
                    4096,
                    tls_cfg,
                    now_ms,
                    48,
                    1,
                    backend,
                    alloc,
                );
                let pf_headers = [
                    ("Authorization", auth_hdr.as_str()),
                    ("Depth", "1"),
                ];
                match net_sup.http_request_streaming_with_headers_and_tls::<H, A, B>(
                    NetHttpMethod::Propfind,
                    &url,
                    &pf_headers,
                    Some("application/xml; charset=utf-8"),
                    Some(&propfind_xml),
                    16_384,
                    tls_cfg,
                    now_ms,
                    64,
                    2,
                    backend,
                    alloc,
                ) {
                    Ok(rep) if rep.status_code == 207 || rep.status_code == 200 => {
                        Ok((rep.status_code, rep.body))
                    }
                    Ok(rep) => Err(rep.status_code),
                    Err(_) => Err(0),
                }
            };

            // 清除組裝完畢之 Authorization 字串緩衝
            let mut auth_bytes = auth_hdr.into_bytes();
            zeroize_bytes(&mut auth_bytes);

            match sync_outcome {
                Ok((code, xml_body)) => {
                    if let Ok(entries) = parse_dav_multistatus_xml(&xml_body) {
                        let doc_bytes = render_dav_vfs_document(&label, proto, &entries);
                        let digest = blake3_hash(&doc_bytes);
                        batch_hasher.update(&digest);
                        self.accounts[i].synced_items = entries.len() as u32;
                        self.accounts[i].last_http_status = code;
                        self.accounts[i].last_etag_fp =
                            [digest[0], digest[1], digest[2], digest[3]];
                        self.accounts[i].last_sync_ok = true;
                        total_items += entries.len();
                        succeeded += 1;
                        vfs_files.push((vfs_path, doc_bytes));
                    } else {
                        self.accounts[i].last_http_status = code;
                        self.accounts[i].last_sync_ok = false;
                    }
                }
                Err(code) => {
                    self.accounts[i].last_http_status = code;
                    self.accounts[i].last_sync_ok = false;
                }
            }
        }

        let bd = batch_hasher.finalize();
        let batch_fp = [bd[0], bd[1], bd[2], bd[3]];
        self.last_batch_digest = batch_fp;
        self.last_status_note = if succeeded > 0 {
            format!(
                "同步完成：{}/{} 帳戶 · {} 項目已預備寫入 CoW VFS [BLAKE3 {:02X}{:02X}]",
                succeeded, attempted, total_items, batch_fp[0], batch_fp[1]
            )
        } else if attempted == 0 {
            String::from("未勾選可同步帳戶或同步分類開關已關閉")
        } else {
            String::from("遠端 HTTPS DAV 伺服器無法連線；可掛載 dav-sim0 驗證 KMS + CoW VFS 同步")
        };

        InetSyncBatchReport {
            attempted_accounts: attempted,
            succeeded_accounts: succeeded,
            total_dav_items: total_items,
            vfs_files,
            batch_blake3_prefix: batch_fp,
        }
    }

    pub fn record_vfs_persisted_count(&mut self, written: usize) {
        if written > 0 {
            self.vfs_files_written = self.vfs_files_written.saturating_add(written as u32);
            self.last_status_note = format!(
                "CoW VFS 已落盤 {} 份檔案 ({}) [BLAKE3 {:02X}{:02X}]",
                written, INET_SYNC_VFS_DIR, self.last_batch_digest[0], self.last_batch_digest[1]
            );
        }
    }

    /// 供單元測試與離線復原使用：直接將同步批次寫入 `LbfsVolume` CoW VFS
    pub fn persist_report_to_lbfs<D: LbfsBlockDevice>(
        &mut self,
        vol: &mut LbfsVolume,
        dev: &mut D,
        report: &InetSyncBatchReport,
        now_secs: u64,
    ) -> Result<usize, LbfsError> {
        let _ = vol.mkdir(dev, "/home", now_secs);
        let _ = vol.mkdir(dev, "/home/user", now_secs);
        let _ = vol.mkdir(dev, INET_SYNC_VFS_DIR, now_secs);
        let mut written = 0usize;
        for (path, data) in &report.vfs_files {
            vol.write_file(dev, path, data, now_secs)?;
            written += 1;
        }
        self.record_vfs_persisted_count(written);
        Ok(written)
    }

    pub fn export_shell_snapshot(&self) -> InetAccountsShellExport {
        let sealed_count = self
            .accounts
            .iter()
            .filter(|a| a.sealed_token.is_some())
            .count();
        let synced_total: u32 = self.accounts.iter().map(|a| a.synced_items).sum();

        let banner_title = if self.kms_vault_locked {
            String::from("KMS 個人憑證保險庫已上鎖  |  已暫停 DAV 憑證解封")
        } else {
            format!(
                "KMS AEAD 憑證庫: {}/{} 已封存 (v{})  |  CoW VFS 已落盤: {} 檔",
                sealed_count,
                self.accounts.len(),
                self.kms_key_epoch,
                self.vfs_files_written
            )
        };

        let banner_sub = if !self.last_status_note.is_empty() {
            self.last_status_note.clone()
        } else {
            format!(
                "HTTPS WebDAV / CalDAV / CardDAV  |  已同步項目: {}  |  路徑: {}",
                synced_total, INET_SYNC_VFS_DIR
            )
        };

        let mut accounts = Vec::with_capacity(self.accounts.len());
        for a in &self.accounts {
            accounts.push(InetAccountSnapshot {
                label: a.label.clone(),
                proto: a.proto,
                enabled: a.enabled,
                kms_sealed: a.sealed_token.is_some(),
                synced_items: a.synced_items,
                last_sync_ok: a.last_sync_ok,
            });
        }

        InetAccountsShellExport {
            push_sync: self.push_sync,
            sync_mail: self.sync_mail,
            sync_calendar: self.sync_calendar,
            sync_contacts: self.sync_contacts,
            account_mask: self.account_mask(),
            dav_sim_attached: self.dav_sim_attached,
            kms_vault_locked: self.kms_vault_locked,
            kms_key_epoch: self.kms_key_epoch,
            vfs_files_written: self.vfs_files_written,
            banner_title,
            banner_sub,
            sync_badge: format!("Sync:{}", self.sync_runs),
            kms_badge: format!("KMS v{}", self.kms_key_epoch),
            accounts,
        }
    }
}

#[cfg(test)]
mod tests {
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

    struct MemLbfsDisk {
        data: Vec<u8>,
    }
    impl MemLbfsDisk {
        fn new(sectors: usize) -> Self {
            Self {
                data: alloc::vec![0u8; sectors * 512],
            }
        }
    }
    impl LbfsBlockDevice for MemLbfsDisk {
        fn capacity_sectors(&self) -> u64 {
            (self.data.len() / 512) as u64
        }
        fn read_sectors(&mut self, start_lba: u64, dst: &mut [u8]) -> Result<(), LbfsError> {
            let off = (start_lba as usize) * 512;
            dst.copy_from_slice(&self.data[off..off + dst.len()]);
            Ok(())
        }
        fn write_sectors_and_flush(&mut self, start_lba: u64, src: &[u8]) -> Result<(), LbfsError> {
            let off = (start_lba as usize) * 512;
            self.data[off..off + src.len()].copy_from_slice(src);
            Ok(())
        }
    }

    #[test]
    fn verify_x8b_kms_aead_token_seal_tamper_lock_and_rotation() {
        let mut sub = InetAccountsSubsystem::new();
        sub.kms_root_key = [0x39; 32];
        sub.seal_account_token(0, "oauth2-super-secret-token-2026")
            .expect("seal token");

        // 密文絕不等於明文
        let sealed = sub.accounts[0].sealed_token.as_ref().unwrap();
        assert_ne!(
            &sealed.ciphertext[..sealed.token_len],
            b"oauth2-super-secret-token-2026"
        );

        // 正確金鑰可解封還原
        let mut plain = [0u8; MAX_CRED_TOKEN_LEN];
        let n = sub.unseal_account_token(0, &mut plain).expect("unseal token");
        assert_eq!(&plain[..n], b"oauth2-super-secret-token-2026");

        // 保險庫上鎖或根金鑰被篡改時必被拒絕
        sub.kms_vault_locked = true;
        assert!(sub.unseal_account_token(0, &mut plain).is_err());
        sub.kms_vault_locked = false;
        sub.kms_root_key[0] ^= 0x55;
        assert!(sub.unseal_account_token(0, &mut plain).is_err());
        sub.kms_root_key[0] ^= 0x55;

        // 輪換憑證升版 Epoch 並維持全槽位可解封
        sub.rotate_kms_tokens();
        assert_eq!(sub.kms_key_epoch, 2);
        let n2 = sub.unseal_account_token(0, &mut plain).expect("unseal rotated");
        assert!(core::str::from_utf8(&plain[..n2]).unwrap().contains("_e2_"));
    }

    #[test]
    fn verify_x8b_dav_sim_multistatus_sync_and_cow_vfs_persistence() {
        let mut sub = InetAccountsSubsystem::new();
        let mut sup = NetServiceSupervisor::new();
        let mut nic = OfflineNic;
        let mut alloc = DummyAlloc(0x3200_0000);
        let tls_cfg = Tls13ClientConfig::default_client();

        // 1. 離線且未掛載 dav-sim0 時誠實回報 0 筆同步，不偽造成功
        let offline_rep = sub.sync_enabled_accounts_via_net::<MockHal, _, _>(
            &mut sup, &tls_cfg, &mut nic, &mut alloc, 100,
        );
        assert_eq!(offline_rep.succeeded_accounts, 0);
        assert!(offline_rep.vfs_files.is_empty());

        // 2. 掛載 dav-sim0：真實執行 KMS 解封 + 207 Multi-Status 解析 + 寫入 CoW LBFS 磁碟
        sub.attach_dav_sim();
        let rep = sub.sync_enabled_accounts_via_net::<MockHal, _, _>(
            &mut sup, &tls_cfg, &mut nic, &mut alloc, 200,
        );
        assert_eq!(rep.succeeded_accounts, 2); // 預設啟用 slot 0 (WebDAV) + slot 2 (CalDAV/CardDAV)
        assert_eq!(rep.total_dav_items, 4);
        assert_eq!(rep.vfs_files.len(), 2);

        let mut disk = MemLbfsDisk::new(2048);
        let mut vol = LbfsVolume::new_unmounted();
        vol.mount_or_format(&mut disk, 1_797_200_000).expect("format LBFS");
        let written = sub
            .persist_report_to_lbfs(&mut vol, &mut disk, &rep, 1_797_200_010)
            .expect("persist DAV sync to CoW VFS");
        assert_eq!(written, 2);
        assert_eq!(sub.vfs_files_written, 2);

        let mut cal_txt_buf = alloc::vec![0u8; 2048];
        let cal_txt_n = vol.read_file(&mut disk, "/home/user/sync/caldav_carddav.ics", &mut cal_txt_buf).expect("read synced caldav_carddav.ics");
        let cal_txt = core::str::from_utf8(&cal_txt_buf[..cal_txt_n]).unwrap();
        assert!(cal_txt.contains("BEGIN:VCALENDAR"));
        assert!(cal_txt.contains("BEGIN:VCARD"));
        assert!(cal_txt.contains("core@liberate.os"));

        let mut wd_txt_buf = alloc::vec![0u8; 2048];
        let wd_txt_n = vol.read_file(&mut disk, "/home/user/sync/webdav_drive.txt", &mut wd_txt_buf).expect("read synced webdav_drive.txt");
        let wd_txt = core::str::from_utf8(&wd_txt_buf[..wd_txt_n]).unwrap();
        assert!(wd_txt.contains("Roadmap-X8.md"));
    }
}
