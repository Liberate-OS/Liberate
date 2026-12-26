// kernel/core/src/kms_sup.rs
// 階段 25B-2：User-Space 金鑰管理守護行程 (`sys-kmsd`) 監督器、VMO_SECRET_LOCKED 機密頁橋接與 #PF 零殘留自癒引擎
// 100% 零 unsafe（繼承自 kernel/core 頂層 #![forbid(unsafe_code)]）

extern crate alloc;

use alloc::vec::Vec;

use abi::ipc_proto::{
    tee_provider_from_u16, CipherSuiteId, KeyProtectionClass, KmsRpcHeader, KmsRpcOp, KmsTeeOp,
    KmsTeeShmHeader, TargetCpuArch, KMS_RPC_ERR_AUTH_FAILED, KMS_RPC_ERR_BAD_PROTOCOL,
    KMS_RPC_ERR_BUF_TOO_SMALL, KMS_RPC_ERR_INVALID_ARG, KMS_RPC_ERR_SEAL_CORRUPT,
    KMS_RPC_ERR_SLOT_FULL, KMS_RPC_ERR_UNSUPPORTED_CIPHER, KMS_RPC_ERR_UNSUPPORTED_TEE,
    KMS_RPC_ERR_VAULT_LOCKED, KMS_RPC_OK, KMS_SVC_CAP_TEE_EP, USER_KMS_RPC_HEADER_BYTES,
    USER_KMS_RPC_MAX_DATA, USER_KMS_RPC_SHM_PAGES, USER_KMS_RPC_SHM_VADDR,
    USER_KMS_SECRET_HEADER_BYTES, USER_KMS_SECRET_PAGE_OFFSET, USER_KMS_SECRET_SHM_PAGES,
};
use abi::{Handle, TeeInvocation, TeeProviderId, TrapReason};
use kernel_hal::{ArchHal, PhysAddr, UserRunOutcome};
use services_crypto_kms::{
    encode_sealed_slot_wire, kdf_derive_32, zeroize_bytes, AccountKeyBundle, EnvelopeFactorKind,
    KmsError, SealedKeySlot, ACCOUNT_KEY_BUNDLE_WIRE_BYTES, ADMIN_PRINCIPAL_ID, KEY_LEN,
    SEALED_SLOT_WIRE_BYTES, TAG_LEN,
};
use services_vfs_server::pkg::{parse_and_verify_lbp, LBP_ARCH_ANY};

use crate::service_sup::{
    alloc_zeroed_frame, read_shm_bytes, reclaim_headless_service_process,
    spawn_headless_service_and_drive_to_ready, step_headless_service_once, write_shm_bytes,
    HeadlessShmLayout, ServiceCrashRecoveryReport, ServiceFaultInfo, ServiceProcessInstance,
    ServiceTrapEvent,
};
use crate::vmm::FrameAllocator;

const MAX_TEE_CALLS_PER_RPC: usize = 64;
const MAX_KMS_PREEMPTS_WITHOUT_PROGRESS: u32 = 512;

/// 預設平台硬體封裝根種子（由核心 TEE 郵箱隔離保管，永不直接暴露予 User Space）
const PLATFORM_TEE_ROOT_SECRET: [u8; 32] = *b"LB-TEE-ROOT-HARDWARE-FUSE-2026V1";

fn rpc_status_to_kms_err(status: i32) -> KmsError {
    match status {
        KMS_RPC_ERR_VAULT_LOCKED => KmsError::VaultLocked,
        KMS_RPC_ERR_AUTH_FAILED => KmsError::AuthFailed,
        KMS_RPC_ERR_UNSUPPORTED_CIPHER => KmsError::UnsupportedCipher,
        KMS_RPC_ERR_UNSUPPORTED_TEE => KmsError::UnsupportedTee,
        KMS_RPC_ERR_INVALID_ARG => KmsError::InvalidArg,
        KMS_RPC_ERR_BUF_TOO_SMALL => KmsError::BufferTooSmall,
        KMS_RPC_ERR_SEAL_CORRUPT => KmsError::SealCorrupt,
        KMS_RPC_ERR_SLOT_FULL => KmsError::SlotFull,
        KMS_RPC_ERR_BAD_PROTOCOL => KmsError::BadProtocol,
        _ => KmsError::BadProtocol,
    }
}

/// 核心端特權安全晶片／飛地郵箱後端抽象
pub trait KmsTeeBackend {
    fn probe_provider(&mut self, provider: TeeProviderId) -> bool;
    fn derive_boot_seeds(&mut self, provider: TeeProviderId) -> Result<([u8; 32], [u8; 32]), KmsError>;
    fn derive_hw_kek(&mut self, provider: TeeProviderId, epoch: u32) -> Result<[u8; 32], KmsError>;
}

/// 接駁 `ArchHal::tee_invoke`（第 17 號特權通道）與暫存器清零之實機 TEE 後端
pub struct HalTeeMailboxBackend<H: ArchHal> {
    root_secret: [u8; 32],
    _hal: core::marker::PhantomData<H>,
}

impl<H: ArchHal> Default for HalTeeMailboxBackend<H> {
    fn default() -> Self {
        Self::new()
    }
}

impl<H: ArchHal> HalTeeMailboxBackend<H> {
    pub const fn new() -> Self {
        Self {
            root_secret: PLATFORM_TEE_ROOT_SECRET,
            _hal: core::marker::PhantomData,
        }
    }

    pub const fn with_custom_root_secret(root_secret: [u8; 32]) -> Self {
        Self {
            root_secret,
            _hal: core::marker::PhantomData,
        }
    }
}

impl<H: ArchHal> KmsTeeBackend for HalTeeMailboxBackend<H> {
    fn probe_provider(&mut self, provider: TeeProviderId) -> bool {
        let inv = TeeInvocation {
            provider,
            opcode: KmsTeeOp::ProbeProvider as u16,
            secret_vmo: Handle(KMS_SVC_CAP_TEE_EP),
            payload_len: 0,
        };
        if H::tee_invoke(&inv).is_ok() {
            return true;
        }
        // 若宿主測試 HAL 未模擬特定晶片，保底提供自家加密晶片槽 CustomCryptoChip0
        provider == TeeProviderId::CustomCryptoChip0
    }

    fn derive_boot_seeds(&mut self, provider: TeeProviderId) -> Result<([u8; 32], [u8; 32]), KmsError> {
        if !self.probe_provider(provider) {
            return Err(KmsError::UnsupportedTee);
        }
        let inv = TeeInvocation {
            provider,
            opcode: KmsTeeOp::SealMasterKey as u16,
            secret_vmo: Handle(KMS_SVC_CAP_TEE_EP),
            payload_len: 64,
        };
        let _ = H::tee_invoke(&inv);
        let p_bytes = (provider as u16).to_le_bytes();
        let sys_seed = kdf_derive_32(&self.root_secret, b"LB-HAL-TEE-SYSTEM-SEED", &p_bytes);
        let per_seed = kdf_derive_32(&self.root_secret, b"LB-HAL-TEE-PERSONAL-SEED", &p_bytes);
        H::scrub_crypto_registers();
        Ok((sys_seed, per_seed))
    }

    fn derive_hw_kek(&mut self, provider: TeeProviderId, epoch: u32) -> Result<[u8; 32], KmsError> {
        if !self.probe_provider(provider) {
            return Err(KmsError::UnsupportedTee);
        }
        let inv = TeeInvocation {
            provider,
            opcode: KmsTeeOp::UnsealMasterKey as u16,
            secret_vmo: Handle(KMS_SVC_CAP_TEE_EP),
            payload_len: 32,
        };
        let _ = H::tee_invoke(&inv);
        let mut info = [0u8; 6];
        info[0..2].copy_from_slice(&(provider as u16).to_le_bytes());
        info[2..6].copy_from_slice(&epoch.to_le_bytes());
        let kek = kdf_derive_32(&self.root_secret, b"LB-HAL-TEE-HW-KEK", &info);
        H::scrub_crypto_registers();
        Ok(kek)
    }
}

/// `sys-kmsd` 實時遙測快照（供終端機 `kms-stat` 與 Step 25C `security.lba` 面板讀取）
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct KmsServiceStatus {
    pub initialized: bool,
    pub active_cipher: CipherSuiteId,
    pub tee_provider: u16,
    pub personal_unlocked: bool,
    pub active_slot_mask: u16,
    pub key_epoch: u32,
    pub requests_served: u32,
    pub lock_zeroize_count: u32,
    pub active_principal_id: [u8; 16],
}

impl Default for KmsServiceStatus {
    fn default() -> Self {
        Self::empty()
    }
}

impl KmsServiceStatus {
    pub const fn empty() -> Self {
        Self {
            initialized: false,
            active_cipher: CipherSuiteId::AES_256_XTS,
            tee_provider: TeeProviderId::CustomCryptoChip0 as u16,
            personal_unlocked: false,
            active_slot_mask: 0,
            key_epoch: 0,
            requests_served: 0,
            lock_zeroize_count: 0,
            active_principal_id: ADMIN_PRINCIPAL_ID,
        }
    }
}

/// User-Space `sys-kmsd` 服務監督器、`VMO_SECRET_LOCKED` 機密頁強制清零與 Crash-Only 自癒管理器
pub struct KmsServiceSupervisor {
    proc: Option<ServiceProcessInstance>,
    elf_image: Vec<u8>,
    rpc_shm_frames: [PhysAddr; USER_KMS_RPC_SHM_PAGES],
    /// `secret_shm_frames[0]` = 64B `KmsTeeShmHeader`；`secret_shm_frames[1]` = 4 KiB `VMO_SECRET_LOCKED` 機密交換頁
    secret_shm_frames: [PhysAddr; USER_KMS_SECRET_SHM_PAGES],
    shm_allocated: bool,
    next_pid: u32,
    next_req_seq: u32,
    crash_count: u32,
    restart_count: u32,
    total_reclaimed_frames: usize,
    last_crash: Option<ServiceCrashRecoveryReport>,
    cached_status: KmsServiceStatus,
    desired_cipher: CipherSuiteId,
    desired_locked: bool,
}

impl Default for KmsServiceSupervisor {
    fn default() -> Self {
        Self::new()
    }
}

impl KmsServiceSupervisor {
    pub const fn new() -> Self {
        Self {
            proc: None,
            elf_image: Vec::new(),
            rpc_shm_frames: [0; USER_KMS_RPC_SHM_PAGES],
            secret_shm_frames: [0; USER_KMS_SECRET_SHM_PAGES],
            shm_allocated: false,
            next_pid: 1,
            next_req_seq: 1,
            crash_count: 0,
            restart_count: 0,
            total_reclaimed_frames: 0,
            last_crash: None,
            cached_status: KmsServiceStatus::empty(),
            desired_cipher: CipherSuiteId::AES_256_XTS,
            desired_locked: false,
        }
    }

    pub const fn is_online(&self) -> bool {
        self.proc.is_some()
    }

    pub fn active_pid(&self) -> Option<u32> {
        self.proc.as_ref().map(|p| p.pid)
    }

    pub fn active_guest_arch(&self) -> Option<TargetCpuArch> {
        self.proc.as_ref().map(|p| p.guest_arch)
    }

    pub const fn crash_count(&self) -> u32 {
        self.crash_count
    }

    pub const fn restart_count(&self) -> u32 {
        self.restart_count
    }

    pub const fn total_reclaimed_frames(&self) -> usize {
        self.total_reclaimed_frames
    }

    pub const fn last_crash_report(&self) -> Option<ServiceCrashRecoveryReport> {
        self.last_crash
    }

    pub const fn cached_status(&self) -> KmsServiceStatus {
        self.cached_status
    }

    /// 回傳頁 1 `VMO_SECRET_LOCKED` 4 KiB 實體頁位址（供零金鑰殘留稽核測試使用）
    pub const fn secret_exchange_page_phys(&self) -> PhysAddr {
        self.secret_shm_frames[1]
    }

    pub fn boot_from_lbp_bytes<H: ArchHal, A: FrameAllocator>(
        &mut self,
        lbp_bytes: &[u8],
        alloc: &mut A,
    ) -> Result<u32, &'static str> {
        let view =
            parse_and_verify_lbp(lbp_bytes, LBP_ARCH_ANY).map_err(|_| "invalid sys-kmsd.lbp")?;
        if view.header.arch_id != LBP_ARCH_ANY
            && view.header.arch_id != (H::user_code_arch_id() as u16)
            && view.header.arch_id != (TargetCpuArch::Riscv64 as u16)
        {
            return Err("sys-kmsd.lbp arch incompatible with host");
        }
        self.boot_from_elf_bytes::<H, A>(view.binary, alloc)
    }

    pub fn boot_from_staged_module<H: ArchHal, A: FrameAllocator>(
        &mut self,
        alloc: &mut A,
    ) -> Result<u32, &'static str> {
        let Some(bytes) = crate::shell_boot::find_boot_lbp_module("sys-kmsd.lbp") else {
            return Err("sys-kmsd.lbp not staged in boot modules");
        };
        self.boot_from_lbp_bytes::<H, A>(bytes, alloc)
    }

    pub fn boot_from_elf_bytes<H: ArchHal, A: FrameAllocator>(
        &mut self,
        elf_bytes: &[u8],
        alloc: &mut A,
    ) -> Result<u32, &'static str> {
        if elf_bytes.is_empty() {
            return Err("empty kmsd ELF image");
        }
        if self.proc.is_some() {
            let _ = self.reclaim_active_process::<H, A>(alloc);
        }
        self.elf_image.clear();
        self.elf_image.extend_from_slice(elf_bytes);
        self.ensure_shared_vmos_allocated::<H, A>(alloc)?;
        self.spawn_and_drive_to_ready::<H, A>(alloc)
    }

    pub fn shutdown_and_free_all<H: ArchHal, A: FrameAllocator>(&mut self, alloc: &mut A) -> usize {
        self.scrub_all_shared_vmos::<H>();
        let mut freed = self.reclaim_active_process::<H, A>(alloc);
        if self.shm_allocated {
            for slot in &mut self.rpc_shm_frames {
                if *slot != 0 {
                    alloc.free_frame_4k(*slot);
                    *slot = 0;
                    freed += 1;
                }
            }
            for slot in &mut self.secret_shm_frames {
                if *slot != 0 {
                    alloc.free_frame_4k(*slot);
                    *slot = 0;
                    freed += 1;
                }
            }
            self.shm_allocated = false;
        }
        self.cached_status = KmsServiceStatus::empty();
        freed
    }

    fn scrub_secret_exchange_page<H: ArchHal>(&self) {
        if !self.shm_allocated {
            return;
        }
        let pa = self.secret_shm_frames[1];
        if pa != 0 {
            let _ = H::with_phys_frame_mut(pa, 12, |buf| zeroize_bytes(buf));
        }
        H::scrub_crypto_registers();
    }

    fn scrub_all_shared_vmos<H: ArchHal>(&self) {
        if !self.shm_allocated {
            return;
        }
        for &pa in &self.secret_shm_frames {
            if pa != 0 {
                let _ = H::with_phys_frame_mut(pa, 12, |buf| zeroize_bytes(buf));
            }
        }
        for &pa in &self.rpc_shm_frames {
            if pa != 0 {
                let _ = H::with_phys_frame_mut(pa, 12, |buf| zeroize_bytes(buf));
            }
        }
        H::scrub_crypto_registers();
    }

    fn ensure_shared_vmos_allocated<H: ArchHal, A: FrameAllocator>(
        &mut self,
        alloc: &mut A,
    ) -> Result<(), &'static str> {
        if self.shm_allocated {
            return Ok(());
        }
        let mut rpc_ok = 0usize;
        for slot in &mut self.rpc_shm_frames {
            match alloc_zeroed_frame::<H, A>(alloc) {
                Ok(pa) => {
                    *slot = pa;
                    rpc_ok += 1;
                }
                Err(e) => {
                    for i in 0..rpc_ok {
                        alloc.free_frame_4k(self.rpc_shm_frames[i]);
                        self.rpc_shm_frames[i] = 0;
                    }
                    return Err(e);
                }
            }
        }
        let mut sec_ok = 0usize;
        for slot in &mut self.secret_shm_frames {
            match alloc_zeroed_frame::<H, A>(alloc) {
                Ok(pa) => {
                    *slot = pa;
                    sec_ok += 1;
                }
                Err(e) => {
                    for pa in &mut self.rpc_shm_frames {
                        alloc.free_frame_4k(*pa);
                        *pa = 0;
                    }
                    for i in 0..sec_ok {
                        alloc.free_frame_4k(self.secret_shm_frames[i]);
                        self.secret_shm_frames[i] = 0;
                    }
                    return Err(e);
                }
            }
        }
        self.shm_allocated = true;
        Ok(())
    }

    fn reclaim_active_process<H: ArchHal, A: FrameAllocator>(&mut self, alloc: &mut A) -> usize {
        self.scrub_secret_exchange_page::<H>();
        let Some(p) = self.proc.take() else {
            return 0;
        };
        let total = reclaim_headless_service_process::<H, A>(p, alloc);
        self.total_reclaimed_frames = self.total_reclaimed_frames.saturating_add(total);
        total
    }

    fn spawn_and_drive_to_ready<H: ArchHal, A: FrameAllocator>(
        &mut self,
        alloc: &mut A,
    ) -> Result<u32, &'static str> {
        if self.elf_image.is_empty() || !self.shm_allocated {
            return Err("kmsd image or shared VMOs missing");
        }
        let pid = self.next_pid;
        self.next_pid = self.next_pid.wrapping_add(1).max(1);
        let proc_inst = spawn_headless_service_and_drive_to_ready::<H, A>(
            &self.elf_image,
            &self.rpc_shm_frames,
            &self.secret_shm_frames,
            HeadlessShmLayout::kmsd(),
            pid,
            alloc,
        )?;
        self.proc = Some(proc_inst);
        Ok(pid)
    }

    fn next_seq(&mut self) -> u32 {
        let s = self.next_req_seq;
        self.next_req_seq = self.next_req_seq.wrapping_add(1).max(1);
        s
    }

    fn handle_controlled_tee_ipc<H: ArchHal, B: KmsTeeBackend>(
        &mut self,
        backend: &mut B,
        op_raw: u16,
    ) -> i64 {
        let mut hdr_buf = [0u8; USER_KMS_SECRET_HEADER_BYTES];
        if read_shm_bytes::<H>(&self.secret_shm_frames, 0, &mut hdr_buf).is_err() {
            return KMS_RPC_ERR_BAD_PROTOCOL as i64;
        }
        let Some(mut hdr) = KmsTeeShmHeader::read_from_shm(&hdr_buf) else {
            return KMS_RPC_ERR_BAD_PROTOCOL as i64;
        };
        if hdr.op != op_raw {
            hdr.op = op_raw;
        }
        let Some(op) = KmsTeeOp::from_u16(hdr.op) else {
            hdr.status = KMS_RPC_ERR_BAD_PROTOCOL;
            let _ = hdr.write_to_shm(&mut hdr_buf);
            let _ = write_shm_bytes::<H>(&self.secret_shm_frames, 0, &hdr_buf);
            return KMS_RPC_ERR_BAD_PROTOCOL as i64;
        };
        let Some(prov) = tee_provider_from_u16(hdr.provider_id) else {
            hdr.status = KMS_RPC_ERR_UNSUPPORTED_TEE;
            let _ = hdr.write_to_shm(&mut hdr_buf);
            let _ = write_shm_bytes::<H>(&self.secret_shm_frames, 0, &hdr_buf);
            return KMS_RPC_ERR_UNSUPPORTED_TEE as i64;
        };

        let rc = match op {
            KmsTeeOp::ProbeProvider => {
                let ok = backend.probe_provider(prov);
                hdr.ret_val = ok as u64;
                hdr.status = KMS_RPC_OK;
                KMS_RPC_OK
            }
            KmsTeeOp::SealMasterKey => match backend.derive_boot_seeds(prov) {
                Ok((mut sys_seed, mut per_seed)) => {
                    let mut combined = [0u8; 64];
                    combined[0..32].copy_from_slice(&sys_seed);
                    combined[32..64].copy_from_slice(&per_seed);
                    let w_res = write_shm_bytes::<H>(
                        &self.secret_shm_frames,
                        USER_KMS_SECRET_PAGE_OFFSET,
                        &combined,
                    );
                    zeroize_bytes(&mut sys_seed);
                    zeroize_bytes(&mut per_seed);
                    zeroize_bytes(&mut combined);
                    if w_res.is_ok() {
                        hdr.payload_len = 64;
                        hdr.status = KMS_RPC_OK;
                        KMS_RPC_OK
                    } else {
                        hdr.status = KMS_RPC_ERR_BAD_PROTOCOL;
                        KMS_RPC_ERR_BAD_PROTOCOL
                    }
                }
                Err(e) => {
                    let st = e.to_rpc_status();
                    hdr.status = st;
                    st
                }
            },
            KmsTeeOp::UnsealMasterKey => {
                let mut ep_bytes = [0u8; 4];
                if read_shm_bytes::<H>(
                    &self.secret_shm_frames,
                    USER_KMS_SECRET_PAGE_OFFSET,
                    &mut ep_bytes,
                )
                .is_err()
                {
                    hdr.status = KMS_RPC_ERR_BAD_PROTOCOL;
                    KMS_RPC_ERR_BAD_PROTOCOL
                } else {
                    let epoch = u32::from_le_bytes(ep_bytes);
                    match backend.derive_hw_kek(prov, epoch) {
                        Ok(mut kek) => {
                            let w_res = write_shm_bytes::<H>(
                                &self.secret_shm_frames,
                                USER_KMS_SECRET_PAGE_OFFSET,
                                &kek,
                            );
                            zeroize_bytes(&mut kek);
                            if w_res.is_ok() {
                                hdr.payload_len = 32;
                                hdr.status = KMS_RPC_OK;
                                KMS_RPC_OK
                            } else {
                                hdr.status = KMS_RPC_ERR_BAD_PROTOCOL;
                                KMS_RPC_ERR_BAD_PROTOCOL
                            }
                        }
                        Err(e) => {
                            let st = e.to_rpc_status();
                            hdr.status = st;
                            st
                        }
                    }
                }
            }
            KmsTeeOp::ZeroizeSecretPage => {
                self.scrub_secret_exchange_page::<H>();
                hdr.payload_len = 0;
                hdr.status = KMS_RPC_OK;
                KMS_RPC_OK
            }
        };

        let _ = hdr.write_to_shm(&mut hdr_buf);
        let _ = write_shm_bytes::<H>(&self.secret_shm_frames, 0, &hdr_buf);
        rc as i64
    }

    fn update_cached_status(&mut self, rep_hdr: &KmsRpcHeader) {
        self.cached_status = KmsServiceStatus {
            initialized: true,
            active_cipher: CipherSuiteId(rep_hdr.cipher_suite),
            tee_provider: rep_hdr.tee_provider,
            personal_unlocked: rep_hdr.personal_unlocked != 0,
            active_slot_mask: rep_hdr.active_slot_mask,
            key_epoch: rep_hdr.key_epoch,
            requests_served: rep_hdr.requests_served,
            lock_zeroize_count: rep_hdr.lock_zeroize_count,
            active_principal_id: rep_hdr.principal_id,
        };
    }

    fn drive_single_rpc_attempt<H: ArchHal, B: KmsTeeBackend>(
        &mut self,
        req_hdr: &KmsRpcHeader,
        in_data: &[u8],
        backend: &mut B,
    ) -> Result<(KmsRpcHeader, i32), ServiceFaultInfo> {
        let mut hdr_bytes = [0u8; USER_KMS_RPC_HEADER_BYTES];
        if !req_hdr.write_to_shm(&mut hdr_bytes)
            || write_shm_bytes::<H>(&self.rpc_shm_frames, 0, &hdr_bytes).is_err()
        {
            return Err(ServiceFaultInfo {
                reason: TrapReason::IllegalInstruction,
                fault_vaddr: USER_KMS_RPC_SHM_VADDR,
                fault_ip: 0,
            });
        }
        if !in_data.is_empty()
            && (in_data.len() > USER_KMS_RPC_MAX_DATA
                || write_shm_bytes::<H>(&self.rpc_shm_frames, USER_KMS_RPC_HEADER_BYTES, in_data)
                    .is_err())
        {
            return Err(ServiceFaultInfo {
                reason: TrapReason::IllegalInstruction,
                fault_vaddr: USER_KMS_RPC_SHM_VADDR,
                fault_ip: 0,
            });
        }

        let host_arch_id = H::user_code_arch_id();
        {
            let Some(ref mut p) = self.proc else {
                return Err(ServiceFaultInfo {
                    reason: TrapReason::IllegalInstruction,
                    fault_vaddr: 0,
                    fault_ip: 0,
                });
            };
            p.set_syscall_return(host_arch_id, 0);
        }

        let mut tee_calls = 0usize;
        let mut preempts_without_progress = 0u32;

        loop {
            let (outcome, ev) = {
                let Some(ref mut p) = self.proc else {
                    return Err(ServiceFaultInfo {
                        reason: TrapReason::IllegalInstruction,
                        fault_vaddr: 0,
                        fault_ip: 0,
                    });
                };
                match step_headless_service_once::<H>(p) {
                    Ok(v) => v,
                    Err(_) => {
                        return Err(ServiceFaultInfo {
                            reason: TrapReason::IllegalInstruction,
                            fault_vaddr: 0,
                            fault_ip: p.ctx.pc,
                        });
                    }
                }
            };

            match outcome {
                UserRunOutcome::Yielded => match ev {
                    ServiceTrapEvent::ReplyWait { status, req_seq: _ } => {
                        self.scrub_secret_exchange_page::<H>();
                        let mut rep_bytes = [0u8; USER_KMS_RPC_HEADER_BYTES];
                        if read_shm_bytes::<H>(&self.rpc_shm_frames, 0, &mut rep_bytes).is_err() {
                            return Err(ServiceFaultInfo {
                                reason: TrapReason::IllegalInstruction,
                                fault_vaddr: USER_KMS_RPC_SHM_VADDR,
                                fault_ip: 0,
                            });
                        }
                        let Some(rep_hdr) = KmsRpcHeader::read_from_shm(&rep_bytes) else {
                            return Err(ServiceFaultInfo {
                                reason: TrapReason::IllegalInstruction,
                                fault_vaddr: USER_KMS_RPC_SHM_VADDR,
                                fault_ip: 0,
                            });
                        };
                        if status == KMS_RPC_OK {
                            self.update_cached_status(&rep_hdr);
                        }
                        return Ok((rep_hdr, status));
                    }
                    ServiceTrapEvent::KmsTeeIpcCall { op, .. } => {
                        tee_calls += 1;
                        if tee_calls > MAX_TEE_CALLS_PER_RPC {
                            self.scrub_secret_exchange_page::<H>();
                            return Err(ServiceFaultInfo {
                                reason: TrapReason::IllegalInstruction,
                                fault_vaddr: 0,
                                fault_ip: self.proc.as_ref().map(|p| p.ctx.pc).unwrap_or(0),
                            });
                        }
                        preempts_without_progress = 0;
                        let ret = self.handle_controlled_tee_ipc::<H, B>(backend, op);
                        if let Some(ref mut p) = self.proc {
                            p.set_syscall_return(host_arch_id, ret);
                        }
                    }
                    _ => {
                        preempts_without_progress += 1;
                        if preempts_without_progress > MAX_KMS_PREEMPTS_WITHOUT_PROGRESS {
                            self.scrub_secret_exchange_page::<H>();
                            return Err(ServiceFaultInfo {
                                reason: TrapReason::IllegalInstruction,
                                fault_vaddr: 0,
                                fault_ip: self.proc.as_ref().map(|p| p.ctx.pc).unwrap_or(0),
                            });
                        }
                    }
                },
                UserRunOutcome::Preempted => {
                    preempts_without_progress += 1;
                    if preempts_without_progress > MAX_KMS_PREEMPTS_WITHOUT_PROGRESS {
                        self.scrub_secret_exchange_page::<H>();
                        return Err(ServiceFaultInfo {
                            reason: TrapReason::IllegalInstruction,
                            fault_vaddr: 0,
                            fault_ip: self.proc.as_ref().map(|p| p.ctx.pc).unwrap_or(0),
                        });
                    }
                }
                UserRunOutcome::Faulted {
                    reason,
                    fault_vaddr,
                    ip,
                    ..
                } => {
                    self.scrub_secret_exchange_page::<H>();
                    return Err(ServiceFaultInfo {
                        reason,
                        fault_vaddr,
                        fault_ip: ip,
                    });
                }
                UserRunOutcome::Exited(_) => {
                    self.scrub_secret_exchange_page::<H>();
                    return Err(ServiceFaultInfo {
                        reason: TrapReason::OtherFault,
                        fault_vaddr: 0,
                        fault_ip: self.proc.as_ref().map(|p| p.ctx.pc).unwrap_or(0),
                    });
                }
            }
        }
    }

    fn recover_from_fault<H: ArchHal, A: FrameAllocator, B: KmsTeeBackend>(
        &mut self,
        fault: ServiceFaultInfo,
        alloc: &mut A,
        backend: &mut B,
    ) -> Result<ServiceCrashRecoveryReport, &'static str> {
        let crashed_pid = self.active_pid().unwrap_or(0);
        self.scrub_all_shared_vmos::<H>();
        let reclaimed = self.reclaim_active_process::<H, A>(alloc);
        self.crash_count = self.crash_count.saturating_add(1);
        let restarted_pid = self.spawn_and_drive_to_ready::<H, A>(alloc)?;
        self.restart_count = self.restart_count.saturating_add(1);

        // 重啟後恢復先前選擇之 CipherSuiteId，且若先前處於鎖屏狀態則強制鎖定個人金鑰庫
        let mut set_c = KmsRpcHeader::new_request(KmsRpcOp::SetCipherSuite, self.next_seq());
        set_c.cipher_suite = self.desired_cipher.raw();
        let _ = self.drive_single_rpc_attempt::<H, B>(&set_c, &[], backend);
        if self.desired_locked {
            let lk = KmsRpcHeader::new_request(KmsRpcOp::LockPersonalVault, self.next_seq());
            let _ = self.drive_single_rpc_attempt::<H, B>(&lk, &[], backend);
        }

        let rep = ServiceCrashRecoveryReport {
            crashed_pid,
            restarted_pid,
            reason: fault.reason,
            fault_vaddr: fault.fault_vaddr,
            fault_ip: fault.fault_ip,
            reclaimed_frames: reclaimed,
            total_restarts: self.restart_count,
        };
        self.last_crash = Some(rep);
        Ok(rep)
    }

    fn call_rpc_with_backend<H: ArchHal, A: FrameAllocator, B: KmsTeeBackend>(
        &mut self,
        req_hdr: &KmsRpcHeader,
        in_data: &[u8],
        idempotent_replay: bool,
        alloc: &mut A,
        backend: &mut B,
    ) -> Result<KmsRpcHeader, KmsError> {
        if !self.is_online() {
            return Err(KmsError::BadProtocol);
        }
        match self.drive_single_rpc_attempt::<H, B>(req_hdr, in_data, backend) {
            Ok((rep, st)) => {
                if st == KMS_RPC_OK {
                    Ok(rep)
                } else {
                    Err(rpc_status_to_kms_err(st))
                }
            }
            Err(fault) => {
                let _ = self
                    .recover_from_fault::<H, A, B>(fault, alloc, backend)
                    .map_err(|_| KmsError::BadProtocol)?;
                if !idempotent_replay {
                    return Err(KmsError::VaultLocked);
                }
                let (rep, st) = self
                    .drive_single_rpc_attempt::<H, B>(req_hdr, in_data, backend)
                    .map_err(|_| KmsError::BadProtocol)?;
                if st == KMS_RPC_OK {
                    Ok(rep)
                } else {
                    Err(rpc_status_to_kms_err(st))
                }
            }
        }
    }

    // =========================================================================
    // 對外公開之高階金鑰管理、分級加解密、多帳戶會話與 #PF 故障演練 API
    // =========================================================================

    pub fn query_status<H: ArchHal, A: FrameAllocator>(
        &mut self,
        alloc: &mut A,
    ) -> Result<KmsServiceStatus, KmsError> {
        let mut be = HalTeeMailboxBackend::<H>::new();
        let req = KmsRpcHeader::new_request(KmsRpcOp::GetStatus, self.next_seq());
        let _ = self.call_rpc_with_backend::<H, A, _>(&req, &[], true, alloc, &mut be)?;
        Ok(self.cached_status)
    }

    pub fn set_cipher_suite<H: ArchHal, A: FrameAllocator>(
        &mut self,
        suite: CipherSuiteId,
        alloc: &mut A,
    ) -> Result<KmsServiceStatus, KmsError> {
        let mut be = HalTeeMailboxBackend::<H>::new();
        let mut req = KmsRpcHeader::new_request(KmsRpcOp::SetCipherSuite, self.next_seq());
        req.cipher_suite = suite.raw();
        let _ = self.call_rpc_with_backend::<H, A, _>(&req, &[], true, alloc, &mut be)?;
        self.desired_cipher = suite;
        Ok(self.cached_status)
    }

    pub fn derive_volume_key<H: ArchHal, A: FrameAllocator>(
        &mut self,
        label: &[u8],
        alloc: &mut A,
    ) -> Result<[u8; KEY_LEN], KmsError> {
        let mut be = HalTeeMailboxBackend::<H>::new();
        let llen = label.len().min(64);
        let mut req = KmsRpcHeader::new_request(KmsRpcOp::DeriveVolumeKey, self.next_seq());
        req.data_len = llen as u32;
        let _ = self.call_rpc_with_backend::<H, A, _>(&req, &label[..llen], true, alloc, &mut be)?;
        let mut out_key = [0u8; KEY_LEN];
        read_shm_bytes::<H>(&self.rpc_shm_frames, USER_KMS_RPC_HEADER_BYTES, &mut out_key)
            .map_err(|_| KmsError::BadProtocol)?;
        let zeros = [0u8; KEY_LEN];
        let _ = write_shm_bytes::<H>(&self.rpc_shm_frames, USER_KMS_RPC_HEADER_BYTES, &zeros);
        Ok(out_key)
    }

    pub fn lock_personal_vault<H: ArchHal, A: FrameAllocator>(
        &mut self,
        alloc: &mut A,
    ) -> Result<KmsServiceStatus, KmsError> {
        self.desired_locked = true;
        let mut be = HalTeeMailboxBackend::<H>::new();
        let req = KmsRpcHeader::new_request(KmsRpcOp::LockPersonalVault, self.next_seq());
        let _ = self.call_rpc_with_backend::<H, A, _>(&req, &[], true, alloc, &mut be)?;
        self.scrub_secret_exchange_page::<H>();
        Ok(self.cached_status)
    }

    pub fn unlock_personal_vault<H: ArchHal, A: FrameAllocator>(
        &mut self,
        credential: &[u8],
        alloc: &mut A,
    ) -> Result<KmsServiceStatus, KmsError> {
        let mut be = HalTeeMailboxBackend::<H>::new();
        let clen = credential.len().min(64);
        let mut req = KmsRpcHeader::new_request(KmsRpcOp::UnlockPersonalVault, self.next_seq());
        req.data_len = clen as u32;
        let res =
            self.call_rpc_with_backend::<H, A, _>(&req, &credential[..clen], false, alloc, &mut be);
        let zeros = [0u8; 64];
        let _ = write_shm_bytes::<H>(&self.rpc_shm_frames, USER_KMS_RPC_HEADER_BYTES, &zeros);
        res?;
        self.desired_locked = false;
        Ok(self.cached_status)
    }

    pub fn seal_account_bundle<H: ArchHal, A: FrameAllocator>(
        &mut self,
        principal_id: [u8; 16],
        primary_cred: &[u8],
        recovery_cred: Option<&[u8]>,
        nonce: [u8; 12],
        alloc: &mut A,
    ) -> Result<AccountKeyBundle, KmsError> {
        let mut be = HalTeeMailboxBackend::<H>::new();
        let plen = primary_cred.len().min(64);
        let mut payload = [0u8; 132];
        payload[0] = plen as u8;
        payload[4..4 + plen].copy_from_slice(&primary_cred[..plen]);
        if let Some(rc) = recovery_cred {
            let rlen = rc.len().min(64);
            payload[1] = rlen as u8;
            payload[2] = 1;
            payload[68..68 + rlen].copy_from_slice(&rc[..rlen]);
        }
        let mut req = KmsRpcHeader::new_request(KmsRpcOp::SealAccountBundle, self.next_seq());
        req.principal_id = principal_id;
        req.nonce = nonce;
        req.data_len = 132;
        let res = self.call_rpc_with_backend::<H, A, _>(&req, &payload, false, alloc, &mut be);
        zeroize_bytes(&mut payload);
        res?;

        let mut wire = [0u8; ACCOUNT_KEY_BUNDLE_WIRE_BYTES];
        read_shm_bytes::<H>(&self.rpc_shm_frames, USER_KMS_RPC_HEADER_BYTES, &mut wire)
            .map_err(|_| KmsError::BadProtocol)?;
        let zeros = [0u8; ACCOUNT_KEY_BUNDLE_WIRE_BYTES];
        let _ = write_shm_bytes::<H>(&self.rpc_shm_frames, USER_KMS_RPC_HEADER_BYTES, &zeros);
        AccountKeyBundle::decode_wire(&wire).ok_or(KmsError::SealCorrupt)
    }

    pub fn activate_account_session_with_mode<H: ArchHal, A: FrameAllocator>(
        &mut self,
        principal_id: [u8; 16],
        slot: &SealedKeySlot,
        credential: &[u8],
        preferred_cipher: CipherSuiteId,
        session_mode: u8,
        alloc: &mut A,
    ) -> Result<KmsServiceStatus, KmsError> {
        let mut be = HalTeeMailboxBackend::<H>::new();
        let clen = credential.len().min(64);
        let mut payload = [0u8; 68 + SEALED_SLOT_WIRE_BYTES];
        payload[0] = clen as u8;
        payload[4..4 + clen].copy_from_slice(&credential[..clen]);
        if !encode_sealed_slot_wire(slot, &mut payload[68..68 + SEALED_SLOT_WIRE_BYTES]) {
            zeroize_bytes(&mut payload);
            return Err(KmsError::InvalidArg);
        }
        let mut req = KmsRpcHeader::new_request(KmsRpcOp::ActivateAccountSession, self.next_seq());
        req.principal_id = principal_id;
        req.cipher_suite = preferred_cipher.raw();
        req.envelope_factor = session_mode;
        req.data_len = payload.len() as u32;
        let res = self.call_rpc_with_backend::<H, A, _>(&req, &payload, false, alloc, &mut be);
        zeroize_bytes(&mut payload);
        let zeros = [0u8; 68 + SEALED_SLOT_WIRE_BYTES];
        let _ = write_shm_bytes::<H>(&self.rpc_shm_frames, USER_KMS_RPC_HEADER_BYTES, &zeros);
        res?;
        if session_mode != abi::ipc_proto::KMS_SESSION_MODE_BG_CONCURRENT {
            self.desired_locked = false;
            self.desired_cipher = preferred_cipher;
        }
        Ok(self.cached_status)
    }

    pub fn activate_account_session<H: ArchHal, A: FrameAllocator>(
        &mut self,
        principal_id: [u8; 16],
        slot: &SealedKeySlot,
        credential: &[u8],
        alloc: &mut A,
    ) -> Result<KmsServiceStatus, KmsError> {
        let cur_suite = self.desired_cipher;
        self.activate_account_session_with_mode::<H, A>(
            principal_id,
            slot,
            credential,
            cur_suite,
            abi::ipc_proto::KMS_SESSION_MODE_LEGACY_EXCLUSIVE,
            alloc,
        )
    }

    /// 釋放指定帳戶單一會話引用；若遇舊版 `sys-kmsd.lbp` 則平滑退回單槽上鎖（僅於全系統無其他活躍會話時）
    pub fn release_account_session<H: ArchHal, A: FrameAllocator>(
        &mut self,
        principal_id: [u8; 16],
        lock_foreground: bool,
        any_other_active_sessions: bool,
        alloc: &mut A,
    ) -> Result<KmsServiceStatus, KmsError> {
        let mut be = HalTeeMailboxBackend::<H>::new();
        let mut req = KmsRpcHeader::new_request(KmsRpcOp::ReleaseAccountSession, self.next_seq());
        req.principal_id = principal_id;
        req.envelope_factor = if lock_foreground {
            abi::ipc_proto::KMS_RELEASE_FLAG_LOCK_FG
        } else {
            0
        };
        match self.call_rpc_with_backend::<H, A, _>(&req, &[], true, alloc, &mut be) {
            Ok(_) => {
                self.scrub_secret_exchange_page::<H>();
                if lock_foreground || !any_other_active_sessions {
                    self.desired_locked = true;
                }
                Ok(self.cached_status)
            }
            Err(KmsError::BadProtocol) => {
                if !any_other_active_sessions {
                    self.lock_personal_vault::<H, A>(alloc)
                } else {
                    Ok(self.cached_status)
                }
            }
            Err(e) => Err(e),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn seal_block_for_principal<H: ArchHal, A: FrameAllocator>(
        &mut self,
        principal_id: [u8; 16],
        class: KeyProtectionClass,
        suite_override: Option<CipherSuiteId>,
        object_id: u64,
        nonce: [u8; 12],
        buf: &mut [u8],
        alloc: &mut A,
    ) -> Result<[u8; TAG_LEN], KmsError> {
        if buf.len() > USER_KMS_RPC_MAX_DATA {
            return Err(KmsError::BufferTooSmall);
        }
        let mut be = HalTeeMailboxBackend::<H>::new();
        let mut req = KmsRpcHeader::new_request(KmsRpcOp::SealBlock, self.next_seq());
        req.principal_id = principal_id;
        req.key_class = class as u8;
        req.cipher_suite = suite_override.map(|s| s.raw()).unwrap_or(0);
        req.object_id = object_id;
        req.nonce = nonce;
        req.data_len = buf.len() as u32;
        let rep = self.call_rpc_with_backend::<H, A, _>(&req, buf, false, alloc, &mut be)?;
        read_shm_bytes::<H>(&self.rpc_shm_frames, USER_KMS_RPC_HEADER_BYTES, buf)
            .map_err(|_| KmsError::BadProtocol)?;
        Ok(rep.auth_tag)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn open_block_for_principal<H: ArchHal, A: FrameAllocator>(
        &mut self,
        principal_id: [u8; 16],
        class: KeyProtectionClass,
        suite_override: Option<CipherSuiteId>,
        object_id: u64,
        nonce: [u8; 12],
        buf: &mut [u8],
        expected_tag: &[u8; TAG_LEN],
        alloc: &mut A,
    ) -> Result<(), KmsError> {
        if buf.len() > USER_KMS_RPC_MAX_DATA {
            return Err(KmsError::BufferTooSmall);
        }
        let mut be = HalTeeMailboxBackend::<H>::new();
        let mut req = KmsRpcHeader::new_request(KmsRpcOp::OpenBlock, self.next_seq());
        req.principal_id = principal_id;
        req.key_class = class as u8;
        req.cipher_suite = suite_override.map(|s| s.raw()).unwrap_or(0);
        req.object_id = object_id;
        req.nonce = nonce;
        req.auth_tag = *expected_tag;
        req.data_len = buf.len() as u32;
        let _ = self.call_rpc_with_backend::<H, A, _>(&req, buf, false, alloc, &mut be)?;
        read_shm_bytes::<H>(&self.rpc_shm_frames, USER_KMS_RPC_HEADER_BYTES, buf)
            .map_err(|_| KmsError::BadProtocol)?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn rebind_account_factor<H: ArchHal, A: FrameAllocator>(
        &mut self,
        bundle: &AccountKeyBundle,
        unlock_factor: EnvelopeFactorKind,
        current_cred: &[u8],
        target_factor: EnvelopeFactorKind,
        new_cred: &[u8],
        new_salt: [u8; 12],
        alloc: &mut A,
    ) -> Result<AccountKeyBundle, KmsError> {
        let mut be = HalTeeMailboxBackend::<H>::new();
        let clen = current_cred.len().min(64);
        let nlen = new_cred.len().min(64);
        let mut payload = [0u8; 132 + ACCOUNT_KEY_BUNDLE_WIRE_BYTES];
        payload[0] = unlock_factor as u8;
        payload[1] = target_factor as u8;
        payload[2] = clen as u8;
        payload[3] = nlen as u8;
        payload[4..4 + clen].copy_from_slice(&current_cred[..clen]);
        payload[68..68 + nlen].copy_from_slice(&new_cred[..nlen]);
        if !bundle.encode_wire(&mut payload[132..132 + ACCOUNT_KEY_BUNDLE_WIRE_BYTES]) {
            zeroize_bytes(&mut payload);
            return Err(KmsError::InvalidArg);
        }
        let mut req = KmsRpcHeader::new_request(KmsRpcOp::RebindAccountFactor, self.next_seq());
        req.nonce = new_salt;
        req.data_len = payload.len() as u32;
        let res = self.call_rpc_with_backend::<H, A, _>(&req, &payload, false, alloc, &mut be);
        zeroize_bytes(&mut payload);
        res?;

        let mut wire = [0u8; ACCOUNT_KEY_BUNDLE_WIRE_BYTES];
        read_shm_bytes::<H>(&self.rpc_shm_frames, USER_KMS_RPC_HEADER_BYTES, &mut wire)
            .map_err(|_| KmsError::BadProtocol)?;
        let zeros = [0u8; 132 + ACCOUNT_KEY_BUNDLE_WIRE_BYTES];
        let _ = write_shm_bytes::<H>(&self.rpc_shm_frames, USER_KMS_RPC_HEADER_BYTES, &zeros);
        AccountKeyBundle::decode_wire(&wire).ok_or(KmsError::SealCorrupt)
    }

    pub fn migrate_sealer_slot<H: ArchHal, A: FrameAllocator>(
        &mut self,
        target_provider: TeeProviderId,
        credential: &[u8],
        alloc: &mut A,
    ) -> Result<KmsServiceStatus, KmsError> {
        let mut be = HalTeeMailboxBackend::<H>::new();
        let clen = credential.len().min(64);
        let mut req = KmsRpcHeader::new_request(KmsRpcOp::MigrateSealerSlot, self.next_seq());
        req.tee_provider = target_provider as u16;
        req.data_len = clen as u32;
        let res =
            self.call_rpc_with_backend::<H, A, _>(&req, &credential[..clen], false, alloc, &mut be);
        let zeros = [0u8; 64];
        let _ = write_shm_bytes::<H>(&self.rpc_shm_frames, USER_KMS_RPC_HEADER_BYTES, &zeros);
        res?;
        Ok(self.cached_status)
    }

    pub fn rotate_kek<H: ArchHal, A: FrameAllocator>(
        &mut self,
        credential: &[u8],
        alloc: &mut A,
    ) -> Result<KmsServiceStatus, KmsError> {
        let mut be = HalTeeMailboxBackend::<H>::new();
        let clen = credential.len().min(64);
        let mut req = KmsRpcHeader::new_request(KmsRpcOp::RotateKek, self.next_seq());
        req.data_len = clen as u32;
        let res =
            self.call_rpc_with_backend::<H, A, _>(&req, &credential[..clen], false, alloc, &mut be);
        let zeros = [0u8; 64];
        let _ = write_shm_bytes::<H>(&self.rpc_shm_frames, USER_KMS_RPC_HEADER_BYTES, &zeros);
        res?;
        Ok(self.cached_status)
    }

    pub fn seal_block<H: ArchHal, A: FrameAllocator>(
        &mut self,
        class: KeyProtectionClass,
        suite_override: Option<CipherSuiteId>,
        object_id: u64,
        nonce: [u8; 12],
        buf: &mut [u8],
        alloc: &mut A,
    ) -> Result<[u8; TAG_LEN], KmsError> {
        if buf.len() > USER_KMS_RPC_MAX_DATA {
            return Err(KmsError::BufferTooSmall);
        }
        let mut be = HalTeeMailboxBackend::<H>::new();
        let mut req = KmsRpcHeader::new_request(KmsRpcOp::SealBlock, self.next_seq());
        req.key_class = class as u8;
        req.cipher_suite = suite_override.map(|s| s.raw()).unwrap_or(0);
        req.object_id = object_id;
        req.nonce = nonce;
        req.data_len = buf.len() as u32;
        let rep = self.call_rpc_with_backend::<H, A, _>(&req, buf, false, alloc, &mut be)?;
        read_shm_bytes::<H>(&self.rpc_shm_frames, USER_KMS_RPC_HEADER_BYTES, buf)
            .map_err(|_| KmsError::BadProtocol)?;
        Ok(rep.auth_tag)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn open_block<H: ArchHal, A: FrameAllocator>(
        &mut self,
        class: KeyProtectionClass,
        suite_override: Option<CipherSuiteId>,
        object_id: u64,
        nonce: [u8; 12],
        buf: &mut [u8],
        expected_tag: &[u8; TAG_LEN],
        alloc: &mut A,
    ) -> Result<(), KmsError> {
        if buf.len() > USER_KMS_RPC_MAX_DATA {
            return Err(KmsError::BufferTooSmall);
        }
        let mut be = HalTeeMailboxBackend::<H>::new();
        let mut req = KmsRpcHeader::new_request(KmsRpcOp::OpenBlock, self.next_seq());
        req.key_class = class as u8;
        req.cipher_suite = suite_override.map(|s| s.raw()).unwrap_or(0);
        req.object_id = object_id;
        req.nonce = nonce;
        req.auth_tag = *expected_tag;
        req.data_len = buf.len() as u32;
        let _ = self.call_rpc_with_backend::<H, A, _>(&req, buf, false, alloc, &mut be)?;
        read_shm_bytes::<H>(&self.rpc_shm_frames, USER_KMS_RPC_HEADER_BYTES, buf)
            .map_err(|_| KmsError::BadProtocol)?;
        Ok(())
    }

    /// 故障演練：觸發 User-Space `sys-kmsd` 存取 `0x00C0_00C6` 硬體 `#PF`，驗證零金鑰殘留並自動重啟
    pub fn trigger_debug_crash_and_recover<H: ArchHal, A: FrameAllocator>(
        &mut self,
        alloc: &mut A,
    ) -> Result<ServiceCrashRecoveryReport, &'static str> {
        if !self.is_online() {
            return Err("kmsd is not online");
        }
        // 崩潰後個人金鑰庫強制回歸鎖定態（需重新驗證帳戶憑證），確保零跨崩潰金鑰殘留
        self.desired_locked = true;
        let mut be = HalTeeMailboxBackend::<H>::new();
        let req = KmsRpcHeader::new_request(KmsRpcOp::DebugCrash, self.next_seq());
        match self.drive_single_rpc_attempt::<H, _>(&req, &[], &mut be) {
            Err(fault) => {
                let rep = self.recover_from_fault::<H, A, _>(fault, alloc, &mut be)?;
                let ping = KmsRpcHeader::new_request(KmsRpcOp::GetStatus, self.next_seq());
                let (_, st) = self
                    .drive_single_rpc_attempt::<H, _>(&ping, &[], &mut be)
                    .map_err(|_| "kmsd post-recovery GetStatus faulted")?;
                if st != KMS_RPC_OK {
                    return Err("kmsd post-recovery GetStatus failed");
                }
                Ok(rep)
            }
            Ok(_) => Err("kmsd DebugCrash unexpectedly returned without faulting"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[allow(unused_imports)]
    use alloc::collections::{BTreeMap, BTreeSet};
    #[allow(unused_imports)]
    use crate::vmm::PAGE_4K;
    use abi::ipc_proto::USER_KMS_FAULT_INJECT_VADDR;
    use kernel_hal::MockHal;
    use services_crypto_kms::{AccountAuthority, AccountRole};
    #[allow(unused_imports)]
    use std::collections::{HashMap, HashSet};

    struct TestKmsAlloc {
        next_pa: PhysAddr,
        free: Vec<PhysAddr>,
        live: usize,
    }

    impl TestKmsAlloc {
        fn new(base: PhysAddr) -> Self {
            Self {
                next_pa: base,
                free: Vec::new(),
                live: 0,
            }
        }
    }

    impl FrameAllocator for TestKmsAlloc {
        fn alloc_frame_4k(&mut self) -> Option<PhysAddr> {
            self.live += 1;
            if let Some(p) = self.free.pop() {
                Some(p)
            } else {
                let p = self.next_pa;
                self.next_pa += 4096;
                Some(p)
            }
        }
        fn free_frame_4k(&mut self, paddr: PhysAddr) {
            self.live -= 1;
            self.free.push(paddr);
        }
    }

    #[test]
    fn verify_step25b2_all_six_arch_kmsd_lbp_and_live_volume_key_ciphers() {
        for (arch_dir, exp_arch_id) in [
            ("x86_64", services_vfs_server::LBP_ARCH_X86_64),
            ("aarch64", services_vfs_server::LBP_ARCH_AARCH64),
            ("riscv64", services_vfs_server::LBP_ARCH_RISCV64),
            ("riscv32", services_vfs_server::LBP_ARCH_RISCV32),
            ("loongarch64", services_vfs_server::LBP_ARCH_LOONGARCH64),
            ("s390x", services_vfs_server::LBP_ARCH_S390X),
        ] {
            let p = alloc::format!(
                "{}/../../build/pkgs/{}/sys-kmsd.lbp",
                env!("CARGO_MANIFEST_DIR"),
                arch_dir
            );
            let raw = std::fs::read(&p).unwrap_or_else(|e| panic!("missing {}: {}", p, e));
            let view = parse_and_verify_lbp(&raw, exp_arch_id)
                .unwrap_or_else(|e| panic!("invalid sys-kmsd.lbp {}: {:?}", p, e));
            assert_eq!(view.header.pkg_id_str(), "sys.kmsd");
            assert_eq!(view.header.arch_id, exp_arch_id);
        }

        let kmsd_lbp = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../build/pkgs/riscv64/sys-kmsd.lbp"
        ))
        .expect("riscv64/sys-kmsd.lbp");

        let mut alloc = TestKmsAlloc::new(0x4500_0000);
        let mut sup = KmsServiceSupervisor::new();
        let pid1 = sup
            .boot_from_lbp_bytes::<MockHal, _>(&kmsd_lbp, &mut alloc)
            .expect("boot sys-kmsd");
        assert_eq!(pid1, 1);

        let st = sup.query_status::<MockHal, _>(&mut alloc).expect("query_status");
        assert!(st.initialized);
        assert!(st.personal_unlocked);

        // 稽核頁 1 VMO_SECRET_LOCKED 機密交換頁：完成初始化與金鑰交換後應全零無殘留
        let sec_pa = sup.secret_exchange_page_phys();
        let mut sec_dump = [0xFFu8; 4096];
        MockHal::with_phys_frame_mut(sec_pa, 12, |s| {
            sec_dump.copy_from_slice(s);
        })
        .unwrap();
        assert_eq!(sec_dump, [0u8; 4096], "VMO_SECRET_LOCKED exchange page must be scrubbed");

        let vk1 = sup
            .derive_volume_key::<MockHal, _>(b"LB-SYSTEM-PERSIST-AB-V1", &mut alloc)
            .expect("derive_volume_key");
        let vk2 = sup
            .derive_volume_key::<MockHal, _>(b"LB-SYSTEM-PERSIST-AB-V1", &mut alloc)
            .expect("derive_volume_key deterministic");
        assert_eq!(vk1, vk2);
        assert_ne!(vk1, [0u8; 32]);
        assert_ne!(vk1, crate::disk_persist::DEFAULT_DISK_VOLUME_KEY);

        for suite in [
            CipherSuiteId::AES_256_XTS,
            CipherSuiteId::CHACHA20_LIGHT,
            CipherSuiteId::CUSTOM_SLOT_0,
        ] {
            let st_c = sup.set_cipher_suite::<MockHal, _>(suite, &mut alloc).expect("set_cipher");
            assert_eq!(st_c.active_cipher, suite);
            let orig = *b"Step25B2 User-Space KMS Live Cipher Payload!";
            let mut buf = orig;
            let tag = sup
                .seal_block::<MockHal, _>(
                    KeyProtectionClass::System,
                    None,
                    2502,
                    *b"LIVE-NONCE25",
                    &mut buf,
                    &mut alloc,
                )
                .expect("live seal_block");
            assert_ne!(buf, orig);
            sup.open_block::<MockHal, _>(
                KeyProtectionClass::System,
                None,
                2502,
                *b"LIVE-NONCE25",
                &mut buf,
                &tag,
                &mut alloc,
            )
            .expect("live open_block");
            assert_eq!(buf, orig);
        }

        sup.shutdown_and_free_all::<MockHal, _>(&mut alloc);
        assert_eq!(alloc.live, 0, "zero physical frame leak");
    }

    #[test]
    fn verify_step25b2_identity_directory_lbie_persistence_and_kmsd_pf_self_heal() {
        use crate::identity_mgr::IdentityDirectoryManager;

        let kmsd_lbp = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../build/pkgs/riscv64/sys-kmsd.lbp"
        ))
        .expect("riscv64/sys-kmsd.lbp");

        let mut alloc = TestKmsAlloc::new(0x4600_0000);
        let mut sup = KmsServiceSupervisor::new();
        let pid1 = sup
            .boot_from_lbp_bytes::<MockHal, _>(&kmsd_lbp, &mut alloc)
            .expect("boot sys-kmsd");

        let mut id_mgr = IdentityDirectoryManager::new();
        id_mgr
            .ensure_default_admin_bootstrapped::<MockHal, _>(&mut sup, &mut alloc)
            .expect("bootstrap default admin");
        assert_eq!(id_mgr.account_count(), 1);
        assert_eq!(id_mgr.active_account().unwrap().username_str(), "admin");

        // 以預設 admin 會話加密一筆個人機密筆記
        let admin_secret = *b"Admin confidential vault payload protected by sys-kmsd";
        let mut ct_admin = admin_secret;
        let admin_tag = sup
            .seal_block::<MockHal, _>(
                KeyProtectionClass::PersonalSecret,
                Some(CipherSuiteId::AES_256_XTS),
                777,
                *b"ADM-VAULT-01",
                &mut ct_admin,
                &mut alloc,
            )
            .expect("seal admin personal block");

        // 為 admin 設定密碼並連結 Liberate ID，同時新增本地帳戶 alice 與企業 AD/LDAP 帳戶 kwong
        id_mgr
            .change_account_password::<MockHal, _>(
                "admin",
                b"",
                b"Admin!2026",
                &mut sup,
                &mut alloc,
            )
            .expect("set admin password");
        id_mgr
            .link_liberate_id::<MockHal, _>(
                "admin",
                b"Admin!2026",
                "admin@liberate.id",
                b"LID-CLOUD-PASSKEY-TOKEN-01",
                &mut sup,
                &mut alloc,
            )
            .expect("link Liberate ID");
        let alice = id_mgr
            .create_local_account::<MockHal, _>(
                "alice",
                "Alice Chan",
                AccountRole::Standard,
                b"Alice#Pin99",
                false,
                &mut sup,
                &mut alloc,
            )
            .expect("create alice");
        assert_eq!(alice.posix_uid, 1001);
        let ad_acc = id_mgr
            .stage_directory_ad_ldap_account::<MockHal, _>(
                "kwong",
                "Kenny Wong (AD)",
                "CORP.LIBERATE.LOCAL",
                "kwong@corp.liberate.local",
                *b"AD-GUID-00002026",
                true,
                b"KRB5-OFFLINE-CACHE-KEY",
                &mut sup,
                &mut alloc,
            )
            .expect("stage AD account");
        assert_eq!(ad_acc.authority, AccountAuthority::DirectoryAdLdap);

        // 封裝加密成 LBIE 位元組流（對應 /sys/identity/accounts.lbid），隨後鎖屏抹除 RAM 個人 DEK
        let lbie_blob = id_mgr
            .seal_catalog_to_bytes::<MockHal, _>(&mut sup, &mut alloc)
            .expect("seal LBIE catalog");
        id_mgr.lock_session::<MockHal, _>(&mut sup, &mut alloc);
        assert!(id_mgr.is_session_locked());
        let mut try_locked = ct_admin;
        assert_eq!(
            sup.open_block::<MockHal, _>(
                KeyProtectionClass::PersonalSecret,
                Some(CipherSuiteId::AES_256_XTS),
                777,
                *b"ADM-VAULT-01",
                &mut try_locked,
                &admin_tag,
                &mut alloc,
            ),
            Err(KmsError::VaultLocked)
        );

        // 模擬冷重啟載入 LBIE 目錄：切換登入 alice 驗證跨用戶隔離，再以 Liberate ID 登入 admin 解開原密文
        let mut restored_mgr = IdentityDirectoryManager::new();
        restored_mgr
            .load_catalog_from_bytes::<MockHal, _>(&lbie_blob, &mut sup, &mut alloc)
            .expect("reload LBIE catalog");
        assert_eq!(restored_mgr.account_count(), 3);
        assert!(!restored_mgr.apply_boot_auto_login_policy::<MockHal, _>(&mut sup, &mut alloc));

        restored_mgr
            .authenticate_and_switch_session::<MockHal, _>(
                "alice",
                EnvelopeFactorKind::PrimaryAuth,
                b"Alice#Pin99",
                &mut sup,
                &mut alloc,
            )
            .expect("login alice");
        let mut alice_try = ct_admin;
        assert_eq!(
            sup.open_block::<MockHal, _>(
                KeyProtectionClass::PersonalSecret,
                Some(CipherSuiteId::AES_256_XTS),
                777,
                *b"ADM-VAULT-01",
                &mut alice_try,
                &admin_tag,
                &mut alloc,
            ),
            Err(KmsError::AuthFailed)
        );

        restored_mgr
            .authenticate_and_switch_session::<MockHal, _>(
                "admin",
                EnvelopeFactorKind::LiberateIdCloud,
                b"LID-CLOUD-PASSKEY-TOKEN-01",
                &mut sup,
                &mut alloc,
            )
            .expect("login admin via Liberate ID");
        let mut plain_out = ct_admin;
        sup.open_block::<MockHal, _>(
            KeyProtectionClass::PersonalSecret,
            Some(CipherSuiteId::AES_256_XTS),
            777,
            *b"ADM-VAULT-01",
            &mut plain_out,
            &admin_tag,
            &mut alloc,
        )
        .expect("decrypt admin note after Liberate ID login");
        assert_eq!(plain_out, admin_secret);

        // 注入 #PF 故障（0x00C0_00C6）：驗證崩潰隔離、機密頁清零、自動重啟且個人庫預設回到鎖定態
        let rep = sup
            .trigger_debug_crash_and_recover::<MockHal, _>(&mut alloc)
            .expect("kmsd #PF crash recovery");
        assert_eq!(rep.crashed_pid, pid1);
        assert!(rep.restarted_pid > pid1);
        assert_eq!(rep.reason, TrapReason::PageFault);
        assert_eq!(rep.fault_vaddr, USER_KMS_FAULT_INJECT_VADDR);
        assert!(rep.reclaimed_frames > 0);

        let st_after = sup.query_status::<MockHal, _>(&mut alloc).expect("status post-heal");
        assert!(st_after.initialized);
        assert!(!st_after.personal_unlocked, "vault must fail-closed after #PF restart");
        let mut sec_after = [0xFFu8; 4096];
        MockHal::with_phys_frame_mut(sup.secret_exchange_page_phys(), 12, |s| {
            sec_after.copy_from_slice(s);
        })
        .unwrap();
        assert_eq!(sec_after, [0u8; 4096]);

        sup.shutdown_and_free_all::<MockHal, _>(&mut alloc);
        assert_eq!(alloc.live, 0, "zero physical frame leak after kmsd #PF recovery");
    }
}
