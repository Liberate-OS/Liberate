#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]
#![cfg_attr(target_arch = "hexagon", feature(asm_experimental_arch))]
#![deny(unsafe_code)]

//! Liberate User-Space Crypto & Key Management Daemon (`sys-kmsd`)
//!
//! - 100% `#![deny(unsafe_code)]` 獨立無頭 User-Space 金鑰管理守護行程（支援 6 大架構）。
//! - 透過 `KMS_SVC_CAP_TEE_EP` 與頁 1 `VMO_SECRET_LOCKED` 4 KiB 機密交換頁對接核心 `ArchHal::tee_invoke`，
//!   每次封裝／解封主金鑰後即刻於返回前覆寫清零交換頁，確保零明文金鑰殘留。
//! - 內建 `KmsRpcOp::DebugCrash` 故障注入（先抹除 RAM 個人層 DEK 與機密交換頁，再觸發 `0x00C0_00C6` 硬體 `#PF`）。

use core::cell::{Cell, RefCell};
use core::sync::atomic::{AtomicU32, Ordering};

use abi::TeeProviderId;
use liberate_sdk::{
    liberate_kms_service_main, KmsRpcHeader, KmsRpcOp, KmsServiceShmContext, KmsTeeOp,
    KmsTeeShmHeader, LiberateKmsService, KMS_RPC_ERR_BAD_PROTOCOL, KMS_RPC_OK,
};
use services_crypto_kms::{zeroize_bytes, KeySealerBackend, KmsEngine, KmsError};

/// 非零 `.data` 區段標記（確保產生標準三段式 W^X PT_LOAD：RX .text / R .rodata / RW .data+.bss）
static KMSD_PROTOCOL_COOKIE: AtomicU32 = AtomicU32::new(0x4B4D_5344); // "KMSD"

struct TeeChannel<'a, 'b> {
    hdr_shm: &'a mut [u8],
    secret_page: &'a mut [u8; 4096],
    dispatch: &'a mut (dyn FnMut(&mut [u8], &mut [u8; 4096]) -> i32 + 'b),
}

/// 透過 `KMS_SVC_CAP_TEE_EP` 與 `VMO_SECRET_LOCKED` 機密頁橋接底層安全晶片／飛地之 `KeySealerBackend`
struct ShmTeeKeySealer<'a, 'b> {
    ch: RefCell<TeeChannel<'a, 'b>>,
    seq: Cell<u32>,
}

impl<'a, 'b> ShmTeeKeySealer<'a, 'b> {
    fn new(
        hdr_shm: &'a mut [u8],
        secret_page: &'a mut [u8; 4096],
        dispatch: &'a mut (dyn FnMut(&mut [u8], &mut [u8; 4096]) -> i32 + 'b),
    ) -> Self {
        Self {
            ch: RefCell::new(TeeChannel {
                hdr_shm,
                secret_page,
                dispatch,
            }),
            seq: Cell::new(1),
        }
    }

    fn next_seq(&self) -> u32 {
        let s = self.seq.get();
        self.seq.set(s.wrapping_add(1).max(1));
        s
    }

    fn select_preferred_provider(&self) -> TeeProviderId {
        let candidates = [
            TeeProviderId::DiscreteTpm2,
            TeeProviderId::ArmTrustZoneSmc,
            TeeProviderId::RiscvSbiTee,
            TeeProviderId::CustomCryptoChip0,
        ];
        for p in candidates {
            if self.supports_provider(p) {
                return p;
            }
        }
        TeeProviderId::CustomCryptoChip0
    }

    fn fetch_boot_seeds(&self, provider: TeeProviderId) -> Result<([u8; 32], [u8; 32]), KmsError> {
        let mut ch = self.ch.borrow_mut();
        zeroize_bytes(&mut ch.secret_page[..64]);
        ch.secret_page[0..16].copy_from_slice(b"LB-BOOT-SEEDS-25");

        let mut req = KmsTeeShmHeader::new_request(KmsTeeOp::SealMasterKey, provider, self.next_seq());
        req.payload_len = 64;
        if !req.write_to_shm(ch.hdr_shm) {
            zeroize_bytes(&mut ch.secret_page[..64]);
            return Err(KmsError::BadProtocol);
        }
        let TeeChannel {
            hdr_shm,
            secret_page,
            dispatch,
        } = &mut *ch;
        let rc = (dispatch)(*hdr_shm, *secret_page);
        let rep = KmsTeeShmHeader::read_from_shm(*hdr_shm);
        if rc < 0 || !matches!(rep, Some(h) if h.status == KMS_RPC_OK) {
            zeroize_bytes(&mut secret_page[..64]);
            return Err(KmsError::UnsupportedTee);
        }
        let mut sys_seed = [0u8; 32];
        let mut per_seed = [0u8; 32];
        sys_seed.copy_from_slice(&secret_page[0..32]);
        per_seed.copy_from_slice(&secret_page[32..64]);
        // 讀取完畢即刻抹除機密共享頁
        zeroize_bytes(&mut secret_page[..64]);
        Ok((sys_seed, per_seed))
    }
}

impl KeySealerBackend for ShmTeeKeySealer<'_, '_> {
    fn supports_provider(&self, provider: TeeProviderId) -> bool {
        let mut ch = self.ch.borrow_mut();
        let req = KmsTeeShmHeader::new_request(KmsTeeOp::ProbeProvider, provider, self.next_seq());
        if !req.write_to_shm(ch.hdr_shm) {
            return false;
        }
        let TeeChannel {
            hdr_shm,
            secret_page,
            dispatch,
        } = &mut *ch;
        let rc = (dispatch)(*hdr_shm, *secret_page);
        if rc < 0 {
            return false;
        }
        matches!(
            KmsTeeShmHeader::read_from_shm(*hdr_shm),
            Some(rep) if rep.status == KMS_RPC_OK && rep.ret_val != 0
        )
    }

    fn derive_hw_kek(&self, provider: TeeProviderId, epoch: u32) -> Result<[u8; 32], KmsError> {
        let mut ch = self.ch.borrow_mut();
        zeroize_bytes(&mut ch.secret_page[..64]);
        ch.secret_page[0..4].copy_from_slice(&epoch.to_le_bytes());

        let mut req =
            KmsTeeShmHeader::new_request(KmsTeeOp::UnsealMasterKey, provider, self.next_seq());
        req.payload_len = 32;
        if !req.write_to_shm(ch.hdr_shm) {
            zeroize_bytes(&mut ch.secret_page[..64]);
            return Err(KmsError::BadProtocol);
        }
        let TeeChannel {
            hdr_shm,
            secret_page,
            dispatch,
        } = &mut *ch;
        let rc = (dispatch)(*hdr_shm, *secret_page);
        let Some(rep) = KmsTeeShmHeader::read_from_shm(*hdr_shm) else {
            zeroize_bytes(&mut secret_page[..64]);
            return Err(KmsError::BadProtocol);
        };
        if rc < 0 || rep.status != KMS_RPC_OK {
            zeroize_bytes(&mut secret_page[..64]);
            return Err(KmsError::UnsupportedTee);
        }
        let mut kek = [0u8; 32];
        kek.copy_from_slice(&secret_page[0..32]);
        // 即刻清零 VMO_SECRET_LOCKED 交換區
        zeroize_bytes(&mut secret_page[..64]);
        Ok(kek)
    }
}

pub struct KmsDaemon {
    engine: Option<KmsEngine>,
    boot_cookie: u32,
}

impl KmsDaemon {
    pub const fn new() -> Self {
        Self {
            engine: None,
            boot_cookie: 0,
        }
    }

    fn ensure_initialized(&mut self, sealer: &ShmTeeKeySealer<'_, '_>) -> Result<(), KmsError> {
        if self.engine.is_some() {
            return Ok(());
        }
        self.boot_cookie = KMSD_PROTOCOL_COOKIE.load(Ordering::Relaxed);
        let provider = sealer.select_preferred_provider();
        let (mut sys_seed, mut per_seed) = sealer.fetch_boot_seeds(provider)?;
        let eng_res = KmsEngine::new_initialized(sealer, provider, sys_seed, per_seed, b"");
        zeroize_bytes(&mut sys_seed);
        zeroize_bytes(&mut per_seed);
        self.engine = Some(eng_res?);
        Ok(())
    }
}

impl LiberateKmsService for KmsDaemon {
    fn handle_kms_rpc_turn(&mut self, shm: &mut KmsServiceShmContext<'_>) -> i32 {
        let Some(req) = KmsRpcHeader::read_from_shm(shm.rpc_bytes()) else {
            return KMS_RPC_ERR_BAD_PROTOCOL;
        };
        if KmsRpcOp::from_u16(req.op) == Some(KmsRpcOp::DebugCrash) {
            if let Some(ref mut eng) = self.engine {
                eng.lock_all_personal_vaults();
            }
            return shm.trigger_fault_injection();
        }

        let (rpc_shm, tee_hdr_shm, secret_page, tee_dispatch) = shm.split_all_mut();
        let sealer = ShmTeeKeySealer::new(tee_hdr_shm, secret_page, tee_dispatch);

        if let Err(e) = self.ensure_initialized(&sealer) {
            let mut resp = req;
            resp.status = e.to_rpc_status();
            resp.data_len = 0;
            let _ = resp.write_to_shm(rpc_shm);
            return resp.status;
        }

        let Some(ref mut eng) = self.engine else {
            return KMS_RPC_ERR_BAD_PROTOCOL;
        };
        if !eng.handle_rpc(&sealer, rpc_shm) {
            return KMS_RPC_ERR_BAD_PROTOCOL;
        }
        KmsRpcHeader::read_from_shm(rpc_shm)
            .map(|h| h.status)
            .unwrap_or(KMS_RPC_ERR_BAD_PROTOCOL)
    }
}

liberate_kms_service_main!(KmsDaemon, KmsDaemon::new());

#[cfg(test)]
mod tests {
    use super::*;
    use abi::ipc_proto::{
        tee_provider_from_u16, CipherSuiteId, KeyProtectionClass, KMS_RPC_ERR_UNSUPPORTED_TEE,
        KMS_RPC_ERR_VAULT_LOCKED, USER_KMS_RPC_HEADER_BYTES, USER_KMS_RPC_SHM_SIZE,
        USER_KMS_SECRET_SHM_SIZE,
    };
    use services_crypto_kms::{
        kdf_derive_32, AccountKeyBundle, EnvelopeFactorKind, ADMIN_PRINCIPAL_ID,
        SEALED_SLOT_WIRE_BYTES, encode_sealed_slot_wire,
    };

    fn mock_kernel_tee_mailbox(hdr_buf: &mut [u8], secret_page: &mut [u8; 4096]) -> i32 {
        let Some(mut hdr) = KmsTeeShmHeader::read_from_shm(hdr_buf) else {
            return KMS_RPC_ERR_BAD_PROTOCOL;
        };
        let Some(prov) = tee_provider_from_u16(hdr.provider_id) else {
            hdr.status = KMS_RPC_ERR_UNSUPPORTED_TEE;
            let _ = hdr.write_to_shm(hdr_buf);
            return hdr.status;
        };
        let supported = matches!(
            prov,
            TeeProviderId::DiscreteTpm2 | TeeProviderId::CustomCryptoChip0
        );
        match KmsTeeOp::from_u16(hdr.op) {
            Some(KmsTeeOp::ProbeProvider) => {
                hdr.status = KMS_RPC_OK;
                hdr.ret_val = supported as u64;
            }
            Some(KmsTeeOp::SealMasterKey) => {
                if !supported {
                    hdr.status = KMS_RPC_ERR_UNSUPPORTED_TEE;
                } else {
                    let s0 = kdf_derive_32(&[0xA5; 32], b"SYS-SEED", &hdr.provider_id.to_le_bytes());
                    let s1 = kdf_derive_32(&[0xA5; 32], b"PER-SEED", &hdr.provider_id.to_le_bytes());
                    secret_page[0..32].copy_from_slice(&s0);
                    secret_page[32..64].copy_from_slice(&s1);
                    hdr.status = KMS_RPC_OK;
                }
            }
            Some(KmsTeeOp::UnsealMasterKey) => {
                if !supported {
                    hdr.status = KMS_RPC_ERR_UNSUPPORTED_TEE;
                } else {
                    let mut info = [0u8; 6];
                    info[0..2].copy_from_slice(&hdr.provider_id.to_le_bytes());
                    info[2..6].copy_from_slice(&secret_page[0..4]);
                    let kek = kdf_derive_32(&[0xA5; 32], b"HW-KEK", &info);
                    secret_page[0..32].copy_from_slice(&kek);
                    hdr.status = KMS_RPC_OK;
                }
            }
            Some(KmsTeeOp::ZeroizeSecretPage) => {
                zeroize_bytes(secret_page);
                hdr.status = KMS_RPC_OK;
            }
            None => {
                hdr.status = KMS_RPC_ERR_BAD_PROTOCOL;
            }
        }
        let _ = hdr.write_to_shm(hdr_buf);
        hdr.status
    }

    #[test]
    fn verify_step25b2_kmsd_tee_boot_account_session_zeroize_and_fault_inject() {
        let mut daemon = KmsDaemon::new();
        let mut rpc_vec = vec![0u8; USER_KMS_RPC_SHM_SIZE];
        let mut sec_vec = vec![0u8; USER_KMS_SECRET_SHM_SIZE];
        let mut handler = mock_kernel_tee_mailbox;

        KmsServiceShmContext::with_test_buffers(
            &mut rpc_vec,
            &mut sec_vec,
            &mut handler,
            |ctx| {
                // 1) 首筆 GetStatus 自動探測並綁定 DiscreteTpm2，且確認機密頁零殘留
                let ping = KmsRpcHeader::new_request(KmsRpcOp::GetStatus, 1);
                assert!(ping.write_to_shm(ctx.rpc_bytes_mut()));
                assert_eq!(daemon.handle_kms_rpc_turn(ctx), KMS_RPC_OK);
                let st = KmsRpcHeader::read_from_shm(ctx.rpc_bytes()).unwrap();
                assert_eq!(st.tee_provider, TeeProviderId::DiscreteTpm2 as u16);
                assert_eq!(&ctx.secret_page_bytes()[..64], &[0u8; 64]);

                // 2) 建立帶密碼之 admin 帳戶信封並啟動會話
                let mut seal_acc = KmsRpcHeader::new_request(KmsRpcOp::SealAccountBundle, 2);
                seal_acc.principal_id = ADMIN_PRINCIPAL_ID;
                seal_acc.nonce = *b"ADM-N-250001";
                seal_acc.data_len = 132;
                assert!(seal_acc.write_to_shm(ctx.rpc_bytes_mut()));
                {
                    let dw = &mut ctx.rpc_bytes_mut()[USER_KMS_RPC_HEADER_BYTES..];
                    dw[..132].fill(0);
                    dw[0] = 10;
                    dw[4..14].copy_from_slice(b"Admin#2026");
                }
                assert_eq!(daemon.handle_kms_rpc_turn(ctx), KMS_RPC_OK);
                let rep_acc = KmsRpcHeader::read_from_shm(ctx.rpc_bytes()).unwrap();
                let bundle = AccountKeyBundle::decode_wire(
                    &ctx.rpc_bytes()[USER_KMS_RPC_HEADER_BYTES
                        ..USER_KMS_RPC_HEADER_BYTES + (rep_acc.data_len as usize)],
                )
                .expect("decode account bundle");

                // 3) 鎖屏抹除個人 DEK 後確認 PersonalSecret 拒絕存取
                let lock_req = KmsRpcHeader::new_request(KmsRpcOp::LockPersonalVault, 3);
                assert!(lock_req.write_to_shm(ctx.rpc_bytes_mut()));
                assert_eq!(daemon.handle_kms_rpc_turn(ctx), KMS_RPC_OK);

                let mut blocked_seal = KmsRpcHeader::new_request(KmsRpcOp::SealBlock, 4);
                blocked_seal.key_class = KeyProtectionClass::PersonalSecret as u8;
                blocked_seal.cipher_suite = CipherSuiteId::CUSTOM_SLOT_0.raw();
                blocked_seal.data_len = 16;
                assert!(blocked_seal.write_to_shm(ctx.rpc_bytes_mut()));
                assert_eq!(daemon.handle_kms_rpc_turn(ctx), KMS_RPC_ERR_VAULT_LOCKED);

                // 4) 以正確密碼透過 ActivateAccountSession 登入 admin，成功加解密
                let mut act = KmsRpcHeader::new_request(KmsRpcOp::ActivateAccountSession, 5);
                act.principal_id = ADMIN_PRINCIPAL_ID;
                act.data_len = (68 + SEALED_SLOT_WIRE_BYTES) as u32;
                assert!(act.write_to_shm(ctx.rpc_bytes_mut()));
                {
                    let dw = &mut ctx.rpc_bytes_mut()[USER_KMS_RPC_HEADER_BYTES..];
                    dw[..68].fill(0);
                    dw[0] = 10;
                    dw[4..14].copy_from_slice(b"Admin#2026");
                    assert!(encode_sealed_slot_wire(
                        bundle.slot(EnvelopeFactorKind::PrimaryAuth),
                        &mut dw[68..68 + SEALED_SLOT_WIRE_BYTES]
                    ));
                }
                assert_eq!(daemon.handle_kms_rpc_turn(ctx), KMS_RPC_OK);
                assert_eq!(&ctx.secret_page_bytes()[..64], &[0u8; 64]);

                // 5) 注入 DebugCrash 故障：驗證個人金鑰即刻抹除且觸發 fault_injected 旗標
                let crash = KmsRpcHeader::new_request(KmsRpcOp::DebugCrash, 6);
                assert!(crash.write_to_shm(ctx.rpc_bytes_mut()));
                let _ = daemon.handle_kms_rpc_turn(ctx);
                assert!(ctx.was_fault_injected());
                assert!(!daemon.engine.as_ref().unwrap().is_personal_unlocked());
            },
        );
    }
}
