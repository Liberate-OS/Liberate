// kernel/core/src/cowfs.rs
// 100% 零 unsafe：繼承自 kernel/core 頂層 #![forbid(unsafe_code)]

use crate::crypto::{
    blake3_derive_subkey, blake3_merkle_pair, ct_eq_32, open_block_in_place, open_block_slice,
    rotate_kek, seal_block_in_place, unwrap_dek, wrap_dek, zeroize_bytes, Blake3Hasher,
    BlockAuthMeta, CryptoError, SecretKey32, WrappedDek,
};
use crate::vmm::{FrameAllocator, PAGE_4K};
use kernel_hal::sync::SpinLock;
use kernel_hal::{ArchHal, HalError, PhysAddr};

pub const COW_BLOCK_SIZE: usize = PAGE_4K as usize;
pub const MAX_BLOCKS_PER_STREAM: usize = 8; // 8 * 4KB = 32 KiB (3 層完整二元 Merkle 樹)
pub const MERKLE_TREE_DEPTH: usize = 3;
pub const MAX_STREAM_BYTES: usize = COW_BLOCK_SIZE * MAX_BLOCKS_PER_STREAM;
pub const MAX_COW_STREAMS: usize = 16;
pub const MAX_PHYS_BLOCKS: usize = 48;

/// 全域共用 CoW 物件儲存池（約 7.8 KiB .bss，配合 reset() 達成零大結構體堆疊配置）
pub static COW_STORE: SpinLock<CowObjectStore> = SpinLock::new(CowObjectStore::new());
pub static COW_TEST_MUTEX: SpinLock<()> = SpinLock::new(());

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CowFsError {
    KekNotInitialized,
    StreamTableFull,
    BlockTableFull,
    InvalidStreamId,
    StaleStreamId,
    InvalidBlock,
    SnapshotImmutable,
    OutOfBounds,
    OutOfMemory,
    MerkleRootMismatch,
    TamperDetected { paddr: PhysAddr, block_index: u32 },
    Crypto(CryptoError),
    Hal(HalError),
}

impl From<CryptoError> for CowFsError {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}

impl From<HalError> for CowFsError {
    fn from(e: HalError) -> Self {
        Self::Hal(e)
    }
}

/// 帶 32-bit 世代編號之 CoW 資料流控制碼（防止刪除重用後產生 ABA 懸空存取）
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CowStreamId {
    slot: u16,
    generation: u32,
}

impl CowStreamId {
    pub const EMPTY: Self = Self {
        slot: 0,
        generation: 0,
    };

    pub const fn from_parts(slot: u16, generation: u32) -> Self {
        Self { slot, generation }
    }

    pub const fn slot(self) -> usize {
        self.slot as usize
    }

    pub const fn generation(self) -> u32 {
        self.generation
    }
}

/// 單一 4KB 區塊之 BLAKE3 二元 Merkle 包含證明
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MerkleProof {
    pub block_index: u8,
    pub logical_len: u64,
    pub leaf_hash: [u8; 32],
    pub siblings: [[u8; 32]; MERKLE_TREE_DEPTH],
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CowStreamInfo {
    pub owner_inode: u64,
    pub stream_tag: u16,
    pub logical_len: usize,
    pub allocated_blocks: usize,
    pub merkle_root: [u8; 32],
    pub key_epoch: u32,
    pub read_only: bool,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct StreamIntegrityReport {
    pub verified_blocks: usize,
    pub shared_blocks: usize,
    pub merkle_root: [u8; 32],
}

#[derive(Copy, Clone)]
struct PhysBlockRecord {
    in_use: bool,
    ref_count: u16,
    origin_stream_id: u16,
    block_index: u32,
    paddr: PhysAddr,
    origin_object_id: u64,
    cow_gen: u64,
    meta: BlockAuthMeta,
}

impl PhysBlockRecord {
    const fn empty() -> Self {
        Self {
            in_use: false,
            ref_count: 0,
            origin_stream_id: 0,
            block_index: 0,
            paddr: 0,
            origin_object_id: 0,
            cow_gen: 0,
            meta: BlockAuthMeta::empty(),
        }
    }
}

#[derive(Copy, Clone)]
struct CowStreamNode {
    in_use: bool,
    erased: bool,
    read_only: bool,
    stream_tag: u16,
    generation: u32,
    owner_inode: u64,
    envelope_id: u64,
    logical_len: usize,
    wrapped_dek: WrappedDek,
    merkle_root: [u8; 32],
    blocks: [Option<u16>; MAX_BLOCKS_PER_STREAM],
}

impl CowStreamNode {
    const fn empty() -> Self {
        Self {
            in_use: false,
            erased: false,
            read_only: false,
            stream_tag: 0,
            generation: 1,
            owner_inode: 0,
            envelope_id: 0,
            logical_len: 0,
            wrapped_dek: WrappedDek::empty(),
            merkle_root: [0u8; 32],
            blocks: [None; MAX_BLOCKS_PER_STREAM],
        }
    }
}

fn finalize_stream_root(tree_root: &[u8; 32], logical_len: u64) -> [u8; 32] {
    let mut h = Blake3Hasher::new_derive_key("LIBERATE-OS-COW-STREAM-ROOT-V1");
    h.update(tree_root);
    h.update(&logical_len.to_le_bytes());
    h.finalize()
}

/// 以 256-Byte 分段視窗複製 4KB 實體密文頁（無嵌套鎖，相容 32-bit Per-CPU Fixmap 與 MockHal）
fn copy_phys_frame_4k<H: ArchHal>(src_paddr: PhysAddr, dst_paddr: PhysAddr) -> Result<(), CowFsError> {
    let mut chunk = [0u8; 256];
    for step in 0..(COW_BLOCK_SIZE / 256) {
        let off = step * 256;
        H::with_phys_frame_mut(src_paddr, 12, |sbuf| {
            chunk.copy_from_slice(&sbuf[off..off + 256]);
        })?;
        H::with_phys_frame_mut(dst_paddr, 12, |dbuf| {
            dbuf[off..off + 256].copy_from_slice(&chunk);
        })?;
    }
    zeroize_bytes(&mut chunk);
    Ok(())
}

/// 驗證單一區塊之 BLAKE3 Merkle 包含證明是否匹配資料流根雜湊
pub fn verify_merkle_proof(proof: &MerkleProof, expected_root: &[u8; 32]) -> bool {
    let mut idx = proof.block_index as usize;
    if idx >= MAX_BLOCKS_PER_STREAM {
        return false;
    }
    let mut cur = proof.leaf_hash;
    for level in 0..MERKLE_TREE_DEPTH {
        cur = if (idx & 1) == 0 {
            blake3_merkle_pair(&cur, &proof.siblings[level])
        } else {
            blake3_merkle_pair(&proof.siblings[level], &cur)
        };
        idx >>= 1;
    }
    let root = finalize_stream_root(&cur, proof.logical_len);
    ct_eq_32(&root, expected_root)
}

/// BLAKE3 + 信封加密 Copy-on-Write 區塊儲存引擎（供第 7C 步具名附屬資料流 VFS 直接掛載）
pub struct CowObjectStore {
    kek_initialized: bool,
    key_epoch: u32,
    active_kek: SecretKey32,
    next_envelope_id: u64,
    next_nonce_seq: u64,
    next_cow_gen: u64,
    streams: [CowStreamNode; MAX_COW_STREAMS],
    blocks: [PhysBlockRecord; MAX_PHYS_BLOCKS],
}

impl Default for CowObjectStore {
    fn default() -> Self {
        Self::new()
    }
}

impl CowObjectStore {
    pub const fn new() -> Self {
        Self {
            kek_initialized: false,
            key_epoch: 0,
            active_kek: SecretKey32::empty(),
            next_envelope_id: 1,
            next_nonce_seq: 1,
            next_cow_gen: 1,
            streams: [CowStreamNode::empty(); MAX_COW_STREAMS],
            blocks: [PhysBlockRecord::empty(); MAX_PHYS_BLOCKS],
        }
    }

    /// 原地清零重置所有狀態與主金鑰（0 Bytes 堆疊臨時結構體配置）
    pub fn reset(&mut self) {
        self.kek_initialized = false;
        self.key_epoch = 0;
        self.active_kek.zeroize();
        self.next_envelope_id = 1;
        self.next_nonce_seq = 1;
        self.next_cow_gen = 1;
        for s in &mut self.streams {
            s.wrapped_dek.crypto_erase();
            *s = CowStreamNode::empty();
        }
        for b in &mut self.blocks {
            *b = PhysBlockRecord::empty();
        }
    }

    /// 若儲存池仍持有未釋放之實體頁，將其清零並歸還配置器後再重置
    pub fn reset_and_reclaim<H: ArchHal, A: FrameAllocator>(&mut self, alloc: &mut A) {
        for b in &mut self.blocks {
            if b.in_use && b.paddr != 0 {
                let _ = H::with_phys_frame_mut(b.paddr, 12, |buf| zeroize_bytes(buf));
                alloc.free_frame_4k(b.paddr);
                b.in_use = false;
            }
        }
        self.reset();
    }

    pub fn init_volume_kek<H: ArchHal>(&mut self, master_seed: &[u8], epoch: u32) {
        self.active_kek = blake3_derive_subkey("LIBERATE-OS-COWFS-VOLUME-KEK-V1", master_seed);
        self.key_epoch = epoch.max(1);
        self.kek_initialized = true;
        H::scrub_crypto_registers();
    }

    pub const fn key_epoch(&self) -> u32 {
        self.key_epoch
    }

    pub fn active_physical_frames(&self) -> usize {
        self.blocks.iter().filter(|b| b.in_use).count()
    }

    pub fn shared_physical_frames(&self) -> usize {
        self.blocks
            .iter()
            .filter(|b| b.in_use && b.ref_count > 1)
            .count()
    }

    fn next_wrap_nonce(&mut self, envelope_id: u64) -> [u8; 12] {
        let seq = self.next_nonce_seq;
        self.next_nonce_seq = self.next_nonce_seq.wrapping_add(1);
        let mut nonce = [0u8; 12];
        nonce[0..8].copy_from_slice(&seq.to_le_bytes());
        nonce[8..12].copy_from_slice(&(envelope_id as u32).to_le_bytes());
        nonce
    }

    fn alloc_stream_slot(&mut self) -> Result<usize, CowFsError> {
        if let Some(idx) = self.streams.iter().position(|s| !s.in_use) {
            return Ok(idx);
        }
        // 次選回收已完成 Crypto-Erase 之墓碑槽位並遞增世代編號
        if let Some(idx) = self.streams.iter().position(|s| s.in_use && s.erased) {
            let next_gen = self.streams[idx].generation.wrapping_add(1).max(1);
            self.streams[idx] = CowStreamNode::empty();
            self.streams[idx].generation = next_gen;
            return Ok(idx);
        }
        Err(CowFsError::StreamTableFull)
    }

    fn alloc_block_slot(&self) -> Option<usize> {
        self.blocks.iter().position(|b| !b.in_use)
    }

    fn stream_node(&self, id: CowStreamId) -> Result<&CowStreamNode, CowFsError> {
        let node = self
            .streams
            .get(id.slot())
            .ok_or(CowFsError::InvalidStreamId)?;
        if !node.in_use {
            return Err(CowFsError::InvalidStreamId);
        }
        if node.generation != id.generation() {
            return Err(CowFsError::StaleStreamId);
        }
        if node.erased {
            return Err(CowFsError::Crypto(CryptoError::KeyErased));
        }
        Ok(node)
    }

    fn stream_leaves(&self, s_idx: usize) -> Result<[[u8; 32]; MAX_BLOCKS_PER_STREAM], CowFsError> {
        let mut leaves = [[0u8; 32]; MAX_BLOCKS_PER_STREAM];
        for (i, slot_opt) in self.streams[s_idx].blocks.iter().enumerate() {
            if let Some(slot) = *slot_opt {
                let rec = self
                    .blocks
                    .get(slot as usize)
                    .ok_or(CowFsError::InvalidBlock)?;
                if !rec.in_use {
                    return Err(CowFsError::InvalidBlock);
                }
                leaves[i] = rec.meta.plaintext_b3;
            }
        }
        Ok(leaves)
    }

    fn compute_stream_merkle_root(&self, s_idx: usize) -> Result<[u8; 32], CowFsError> {
        let l0 = self.stream_leaves(s_idx)?;
        let mut l1 = [[0u8; 32]; 4];
        for j in 0..4 {
            l1[j] = blake3_merkle_pair(&l0[2 * j], &l0[2 * j + 1]);
        }
        let mut l2 = [[0u8; 32]; 2];
        for j in 0..2 {
            l2[j] = blake3_merkle_pair(&l1[2 * j], &l1[2 * j + 1]);
        }
        let tree_root = blake3_merkle_pair(&l2[0], &l2[1]);
        Ok(finalize_stream_root(
            &tree_root,
            self.streams[s_idx].logical_len as u64,
        ))
    }

    fn release_block_ref<H: ArchHal, A: FrameAllocator>(
        &mut self,
        blk_slot: usize,
        alloc: &mut A,
    ) -> Result<bool, CowFsError> {
        let rec = self.blocks.get_mut(blk_slot).ok_or(CowFsError::InvalidBlock)?;
        if !rec.in_use || rec.ref_count == 0 {
            return Err(CowFsError::InvalidBlock);
        }
        rec.ref_count -= 1;
        if rec.ref_count == 0 {
            let paddr = rec.paddr;
            *rec = PhysBlockRecord::empty();
            H::with_phys_frame_mut(paddr, 12, |buf| zeroize_bytes(buf))?;
            alloc.free_frame_4k(paddr);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// 建立獨立信封加密之 CoW 資料流（每個主資料流、NTFS ADS 或 Resource Fork 均擁有獨立 DEK）
    pub fn create_stream<H: ArchHal>(
        &mut self,
        owner_inode: u64,
        stream_tag: u16,
        dek_entropy: &[u8],
    ) -> Result<CowStreamId, CowFsError> {
        if !self.kek_initialized {
            return Err(CowFsError::KekNotInitialized);
        }
        let slot = self.alloc_stream_slot()?;
        let envelope_id = self.next_envelope_id;
        self.next_envelope_id = self.next_envelope_id.wrapping_add(1);
        let nonce = self.next_wrap_nonce(envelope_id);

        let mut ikm_hasher = Blake3Hasher::new_derive_key("LIBERATE-OS-STREAM-DEK-SEED-V1");
        ikm_hasher.update(&owner_inode.to_le_bytes());
        ikm_hasher.update(&stream_tag.to_le_bytes());
        ikm_hasher.update(&envelope_id.to_le_bytes());
        ikm_hasher.update(dek_entropy);
        let dek = SecretKey32::from_bytes(ikm_hasher.finalize());

        let wrapped = wrap_dek::<H>(&self.active_kek, self.key_epoch, envelope_id, nonce, &dek);
        let stream_gen = self.streams[slot].generation;

        self.streams[slot] = CowStreamNode {
            in_use: true,
            erased: false,
            read_only: false,
            stream_tag,
            generation: stream_gen,
            owner_inode,
            envelope_id,
            logical_len: 0,
            wrapped_dek: wrapped,
            merkle_root: [0u8; 32],
            blocks: [None; MAX_BLOCKS_PER_STREAM],
        };
        self.streams[slot].merkle_root = self.compute_stream_merkle_root(slot)?;
        Ok(CowStreamId {
            slot: slot as u16,
            generation: stream_gen,
        })
    }

    /// Copy-on-Write 寫入：永遠配置新 4KB 實體頁寫入密文並更新 Merkle 根，絕不原地覆寫共享快照頁
    pub fn write_at<H: ArchHal, A: FrameAllocator>(
        &mut self,
        id: CowStreamId,
        offset: usize,
        data: &[u8],
        alloc: &mut A,
    ) -> Result<usize, CowFsError> {
        if !self.kek_initialized {
            return Err(CowFsError::KekNotInitialized);
        }
        let (owner_inode, envelope_id, wrapped_dek) = {
            let node = self.stream_node(id)?;
            if node.read_only {
                return Err(CowFsError::SnapshotImmutable);
            }
            (node.owner_inode, node.envelope_id, node.wrapped_dek)
        };
        let end = offset.checked_add(data.len()).ok_or(CowFsError::OutOfBounds)?;
        if end > MAX_STREAM_BYTES {
            return Err(CowFsError::OutOfBounds);
        }
        let dek = unwrap_dek::<H>(&self.active_kek, envelope_id, &wrapped_dek)?;
        if data.is_empty() {
            return Ok(0);
        }

        let s_idx = id.slot();
        let mut written = 0usize;

        while written < data.len() {
            let cur_off = offset + written;
            let blk_idx = cur_off / COW_BLOCK_SIZE;
            let blk_off = cur_off % COW_BLOCK_SIZE;
            let take = (COW_BLOCK_SIZE - blk_off).min(data.len() - written);
            let slice = &data[written..written + take];

            let old_slot_opt = self.streams[s_idx].blocks[blk_idx];
            let new_blk_slot = self.alloc_block_slot().ok_or(CowFsError::BlockTableFull)?;
            let new_paddr = alloc.alloc_frame_4k().ok_or(CowFsError::OutOfMemory)?;

            self.next_cow_gen = self.next_cow_gen.wrapping_add(1);
            let new_gen = self.next_cow_gen;

            let seal_res: Result<BlockAuthMeta, CowFsError> = match old_slot_opt {
                Some(old_slot) if take < COW_BLOCK_SIZE => {
                    let old_rec = self.blocks[old_slot as usize];
                    if let Err(e) = copy_phys_frame_4k::<H>(old_rec.paddr, new_paddr) {
                        alloc.free_frame_4k(new_paddr);
                        return Err(e);
                    }
                    let inner = H::with_phys_frame_mut(new_paddr, 12, |buf| {
                        open_block_in_place::<H>(
                            &dek,
                            old_rec.origin_object_id,
                            old_rec.origin_stream_id,
                            old_rec.block_index as u64,
                            old_rec.cow_gen,
                            &old_rec.meta,
                            buf,
                        )?;
                        buf[blk_off..blk_off + take].copy_from_slice(slice);
                        Ok::<BlockAuthMeta, CryptoError>(seal_block_in_place::<H>(
                            &dek,
                            owner_inode,
                            s_idx as u16,
                            blk_idx as u64,
                            new_gen,
                            buf,
                        ))
                    });
                    match inner {
                        Ok(Ok(meta)) => Ok(meta),
                        Ok(Err(_)) => Err(CowFsError::TamperDetected {
                            paddr: old_rec.paddr,
                            block_index: blk_idx as u32,
                        }),
                        Err(he) => Err(CowFsError::Hal(he)),
                    }
                }
                _ => H::with_phys_frame_mut(new_paddr, 12, |buf| {
                    if take < COW_BLOCK_SIZE {
                        buf.fill(0);
                    }
                    buf[blk_off..blk_off + take].copy_from_slice(slice);
                    seal_block_in_place::<H>(
                        &dek,
                        owner_inode,
                        s_idx as u16,
                        blk_idx as u64,
                        new_gen,
                        buf,
                    )
                })
                .map_err(CowFsError::Hal),
            };

            let new_meta = match seal_res {
                Ok(m) => m,
                Err(e) => {
                    let _ = H::with_phys_frame_mut(new_paddr, 12, |buf| zeroize_bytes(buf));
                    alloc.free_frame_4k(new_paddr);
                    return Err(e);
                }
            };

            self.blocks[new_blk_slot] = PhysBlockRecord {
                in_use: true,
                ref_count: 1,
                origin_stream_id: s_idx as u16,
                block_index: blk_idx as u32,
                paddr: new_paddr,
                origin_object_id: owner_inode,
                cow_gen: new_gen,
                meta: new_meta,
            };
            self.streams[s_idx].blocks[blk_idx] = Some(new_blk_slot as u16);

            if let Some(old_slot) = old_slot_opt {
                self.release_block_ref::<H, A>(old_slot as usize, alloc)?;
            }

            written += take;
        }

        if end > self.streams[s_idx].logical_len {
            self.streams[s_idx].logical_len = end;
        }
        self.streams[s_idx].merkle_root = self.compute_stream_merkle_root(s_idx)?;
        Ok(written)
    }

    /// 讀取並即時雙重驗證（資料流 Merkle 根 + 4KB 實體密文頁 AEAD 標籤 + 明文 BLAKE3 指紋）
    pub fn read_at<H: ArchHal>(
        &self,
        id: CowStreamId,
        offset: usize,
        dst: &mut [u8],
    ) -> Result<usize, CowFsError> {
        if !self.kek_initialized {
            return Err(CowFsError::KekNotInitialized);
        }
        let node = self.stream_node(id)?;
        let s_idx = id.slot();

        let computed_root = self.compute_stream_merkle_root(s_idx)?;
        if !ct_eq_32(&computed_root, &node.merkle_root) {
            return Err(CowFsError::MerkleRootMismatch);
        }

        let dek = unwrap_dek::<H>(&self.active_kek, node.envelope_id, &node.wrapped_dek)?;
        if offset >= node.logical_len || dst.is_empty() {
            return Ok(0);
        }

        let total = dst.len().min(node.logical_len - offset);
        let mut done = 0usize;

        while done < total {
            let cur_off = offset + done;
            let blk_idx = cur_off / COW_BLOCK_SIZE;
            let blk_off = cur_off % COW_BLOCK_SIZE;
            let take = (COW_BLOCK_SIZE - blk_off).min(total - done);
            let out_slice = &mut dst[done..done + take];

            match node.blocks[blk_idx] {
                None => out_slice.fill(0),
                Some(slot) => {
                    let rec = self
                        .blocks
                        .get(slot as usize)
                        .ok_or(CowFsError::InvalidBlock)?;
                    if !rec.in_use {
                        zeroize_bytes(&mut dst[..done + take]);
                        return Err(CowFsError::InvalidBlock);
                    }
                    let open_res = H::with_phys_frame_mut(rec.paddr, 12, |cipher_frame| {
                        open_block_slice::<H>(
                            &dek,
                            rec.origin_object_id,
                            rec.origin_stream_id,
                            rec.block_index as u64,
                            rec.cow_gen,
                            &rec.meta,
                            cipher_frame,
                            blk_off,
                            out_slice,
                        )
                    })?;
                    if open_res.is_err() {
                        zeroize_bytes(&mut dst[..done + take]);
                        return Err(CowFsError::TamperDetected {
                            paddr: rec.paddr,
                            block_index: blk_idx as u32,
                        });
                    }
                }
            }
            done += take;
        }

        Ok(done)
    }

    /// 零拷貝 CoW 快照／分支：重包獨立信封並共享全部底層 4KB 密文實體頁（0 新頁配置）
    pub fn snapshot_stream<H: ArchHal>(
        &mut self,
        src_id: CowStreamId,
        read_only: bool,
    ) -> Result<CowStreamId, CowFsError> {
        if !self.kek_initialized {
            return Err(CowFsError::KekNotInitialized);
        }
        let (owner_inode, stream_tag, src_env_id, src_wrapped, logical_len, merkle_root, blocks) = {
            let src = self.stream_node(src_id)?;
            (
                src.owner_inode,
                src.stream_tag,
                src.envelope_id,
                src.wrapped_dek,
                src.logical_len,
                src.merkle_root,
                src.blocks,
            )
        };

        let computed_root = self.compute_stream_merkle_root(src_id.slot())?;
        if !ct_eq_32(&computed_root, &merkle_root) {
            return Err(CowFsError::MerkleRootMismatch);
        }

        let dek = unwrap_dek::<H>(&self.active_kek, src_env_id, &src_wrapped)?;
        let dst_slot = self.alloc_stream_slot()?;
        let new_env_id = self.next_envelope_id;
        self.next_envelope_id = self.next_envelope_id.wrapping_add(1);
        let nonce = self.next_wrap_nonce(new_env_id);
        let new_wrapped = wrap_dek::<H>(&self.active_kek, self.key_epoch, new_env_id, nonce, &dek);

        for slot_opt in &blocks {
            if let Some(b_slot) = *slot_opt {
                let rec = self
                    .blocks
                    .get_mut(b_slot as usize)
                    .ok_or(CowFsError::InvalidBlock)?;
                if !rec.in_use {
                    return Err(CowFsError::InvalidBlock);
                }
                rec.ref_count = rec.ref_count.saturating_add(1);
            }
        }

        let stream_gen = self.streams[dst_slot].generation;
        self.streams[dst_slot] = CowStreamNode {
            in_use: true,
            erased: false,
            read_only,
            stream_tag,
            generation: stream_gen,
            owner_inode,
            envelope_id: new_env_id,
            logical_len,
            wrapped_dek: new_wrapped,
            merkle_root,
            blocks,
        };

        Ok(CowStreamId {
            slot: dst_slot as u16,
            generation: stream_gen,
        })
    }

    /// 生成指定 4KB 區塊之 3 層二元 BLAKE3 Merkle 包含證明
    pub fn prove_block(
        &self,
        id: CowStreamId,
        block_index: usize,
    ) -> Result<MerkleProof, CowFsError> {
        if block_index >= MAX_BLOCKS_PER_STREAM {
            return Err(CowFsError::OutOfBounds);
        }
        let node = self.stream_node(id)?;
        let s_idx = id.slot();
        let l0 = self.stream_leaves(s_idx)?;

        let mut l1 = [[0u8; 32]; 4];
        for j in 0..4 {
            l1[j] = blake3_merkle_pair(&l0[2 * j], &l0[2 * j + 1]);
        }
        let mut l2 = [[0u8; 32]; 2];
        for j in 0..2 {
            l2[j] = blake3_merkle_pair(&l1[2 * j], &l1[2 * j + 1]);
        }

        let idx0 = block_index;
        let idx1 = idx0 >> 1;
        let idx2 = idx1 >> 1;

        Ok(MerkleProof {
            block_index: block_index as u8,
            logical_len: node.logical_len as u64,
            leaf_hash: l0[idx0],
            siblings: [l0[idx0 ^ 1], l1[idx1 ^ 1], l2[idx2 ^ 1]],
        })
    }

    /// 深度巡檢（Deep Scrub）：逐頁掃描實體 RAM 密文 AEAD、明文 BLAKE3 與 Merkle 包含證明
    pub fn verify_deep_scrub<H: ArchHal>(
        &self,
        id: CowStreamId,
    ) -> Result<StreamIntegrityReport, CowFsError> {
        if !self.kek_initialized {
            return Err(CowFsError::KekNotInitialized);
        }
        let node = self.stream_node(id)?;
        let s_idx = id.slot();

        let computed_root = self.compute_stream_merkle_root(s_idx)?;
        if !ct_eq_32(&computed_root, &node.merkle_root) {
            return Err(CowFsError::MerkleRootMismatch);
        }

        let dek = unwrap_dek::<H>(&self.active_kek, node.envelope_id, &node.wrapped_dek)?;
        let mut verified_blocks = 0usize;
        let mut shared_blocks = 0usize;

        for (blk_idx, slot_opt) in node.blocks.iter().enumerate() {
            let proof = self.prove_block(id, blk_idx)?;
            if !verify_merkle_proof(&proof, &node.merkle_root) {
                return Err(CowFsError::MerkleRootMismatch);
            }
            if let Some(slot) = *slot_opt {
                let rec = self
                    .blocks
                    .get(slot as usize)
                    .ok_or(CowFsError::InvalidBlock)?;
                if !rec.in_use {
                    return Err(CowFsError::InvalidBlock);
                }
                let mut empty_dst = [];
                let res = H::with_phys_frame_mut(rec.paddr, 12, |cipher_frame| {
                    open_block_slice::<H>(
                        &dek,
                        rec.origin_object_id,
                        rec.origin_stream_id,
                        rec.block_index as u64,
                        rec.cow_gen,
                        &rec.meta,
                        cipher_frame,
                        0,
                        &mut empty_dst,
                    )
                })?;
                if res.is_err() {
                    return Err(CowFsError::TamperDetected {
                        paddr: rec.paddr,
                        block_index: blk_idx as u32,
                    });
                }
                verified_blocks += 1;
                if rec.ref_count > 1 {
                    shared_blocks += 1;
                }
            }
        }

        Ok(StreamIntegrityReport {
            verified_blocks,
            shared_blocks,
            merkle_root: node.merkle_root,
        })
    }

    /// O(1) 儲存池主金鑰輪換：僅重包各資料流之 80-Byte 信封，不重寫任何 4KB 密文實體頁
    pub fn rotate_volume_kek<H: ArchHal>(&mut self, new_master_seed: &[u8]) -> Result<u32, CowFsError> {
        if !self.kek_initialized {
            return Err(CowFsError::KekNotInitialized);
        }
        let new_kek = blake3_derive_subkey("LIBERATE-OS-COWFS-VOLUME-KEK-V1", new_master_seed);
        let new_epoch = self.key_epoch.wrapping_add(1).max(1);

        let mut updated_envelopes = [WrappedDek::empty(); MAX_COW_STREAMS];
        for i in 0..MAX_COW_STREAMS {
            if self.streams[i].in_use && !self.streams[i].erased {
                let env_id = self.streams[i].envelope_id;
                let nonce = self.next_wrap_nonce(env_id);
                let cur_env = self.streams[i].wrapped_dek;
                updated_envelopes[i] =
                    rotate_kek::<H>(&self.active_kek, &new_kek, new_epoch, env_id, nonce, &cur_env)?;
            }
        }

        for (s, &new_env) in self.streams.iter_mut().zip(updated_envelopes.iter()) {
            if s.in_use && !s.erased {
                s.wrapped_dek = new_env;
            }
        }

        self.active_kek = new_kek;
        self.key_epoch = new_epoch;
        H::scrub_crypto_registers();
        Ok(new_epoch)
    }

    /// 秒級密碼學銷毀（Crypto-Erase）：抹除信封 DEK，並清零釋放不再被任何快照共享之實體頁
    pub fn crypto_erase_stream<H: ArchHal, A: FrameAllocator>(
        &mut self,
        id: CowStreamId,
        alloc: &mut A,
    ) -> Result<usize, CowFsError> {
        let _ = self.stream_node(id)?;
        let s_idx = id.slot();
        let blocks = self.streams[s_idx].blocks;

        self.streams[s_idx].wrapped_dek.crypto_erase();
        zeroize_bytes(&mut self.streams[s_idx].merkle_root);
        self.streams[s_idx].blocks = [None; MAX_BLOCKS_PER_STREAM];
        self.streams[s_idx].logical_len = 0;
        self.streams[s_idx].erased = true;

        let mut freed_frames = 0usize;
        for slot_opt in blocks.iter().flatten() {
            if self.release_block_ref::<H, A>(*slot_opt as usize, alloc)? {
                freed_frames += 1;
            }
        }
        H::scrub_crypto_registers();
        Ok(freed_frames)
    }

    pub fn stream_info(&self, id: CowStreamId) -> Result<CowStreamInfo, CowFsError> {
        let node = self.stream_node(id)?;
        let allocated_blocks = node.blocks.iter().filter(|b| b.is_some()).count();
        Ok(CowStreamInfo {
            owner_inode: node.owner_inode,
            stream_tag: node.stream_tag,
            logical_len: node.logical_len,
            allocated_blocks,
            merkle_root: node.merkle_root,
            key_epoch: node.wrapped_dek.key_epoch,
            read_only: node.read_only,
        })
    }

    pub fn block_paddr(&self, id: CowStreamId, block_index: usize) -> Result<Option<PhysAddr>, CowFsError> {
        if block_index >= MAX_BLOCKS_PER_STREAM {
            return Err(CowFsError::OutOfBounds);
        }
        let node = self.stream_node(id)?;
        match node.blocks[block_index] {
            None => Ok(None),
            Some(slot) => {
                let rec = self
                    .blocks
                    .get(slot as usize)
                    .ok_or(CowFsError::InvalidBlock)?;
                if !rec.in_use {
                    return Err(CowFsError::InvalidBlock);
                }
                Ok(Some(rec.paddr))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kernel_hal::MockHal;

    /// 可回收實體頁之測試配置器（同步驗證 CoW 與 Crypto-Erase 零實體頁洩漏）
    struct RecyclingMockAlloc {
        next: PhysAddr,
        free_stack: [PhysAddr; 32],
        free_len: usize,
        live_allocated: usize,
    }

    impl RecyclingMockAlloc {
        fn new(base: PhysAddr) -> Self {
            Self {
                next: base,
                free_stack: [0; 32],
                free_len: 0,
                live_allocated: 0,
            }
        }
    }

    impl FrameAllocator for RecyclingMockAlloc {
        fn alloc_frame_4k(&mut self) -> Option<PhysAddr> {
            self.live_allocated += 1;
            if self.free_len > 0 {
                self.free_len -= 1;
                Some(self.free_stack[self.free_len])
            } else {
                let p = self.next;
                self.next += PAGE_4K;
                Some(p)
            }
        }

        fn free_frame_4k(&mut self, paddr: PhysAddr) {
            assert!(self.live_allocated > 0, "double or stray frame free");
            self.live_allocated -= 1;
            if self.free_len < self.free_stack.len() {
                self.free_stack[self.free_len] = paddr;
                self.free_len += 1;
            }
        }
    }

    #[test]
    fn verify_cowfs_merkle_proofs_zero_copy_snapshots_and_at_rest_encryption() {
        let _guard = COW_TEST_MUTEX.lock();
        let mut alloc = RecyclingMockAlloc::new(0x00D0_0000);
        let mut store = COW_STORE.lock();
        store.reset();
        store.init_volume_kek::<MockHal>(b"step7b-volume-master-seed-v1", 1);

        let s_main = store
            .create_stream::<MockHal>(1001, 0, b"inode-1001-primary-data")
            .unwrap();

        // 跨兩個 4KB 區塊寫入（偏移 3900 寫入 512 Bytes -> 覆蓋 Block 0 與 Block 1）
        let mut payload = [0u8; 512];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = (0xA0u8).wrapping_add((i & 0x3F) as u8);
        }
        payload[0..8].copy_from_slice(b"LIBERATE");

        assert_eq!(
            store.write_at::<MockHal, _>(s_main, 3900, &payload, &mut alloc).unwrap(),
            512
        );
        assert_eq!(alloc.live_allocated, 2);
        assert_eq!(store.active_physical_frames(), 2);

        // 1. 驗證實體 RAM 靜態加密（直接窺探 Block 0 實體頁絕不可出現明文 "LIBERATE"）
        let p0_orig = store.block_paddr(s_main, 0).unwrap().unwrap();
        let p1_orig = store.block_paddr(s_main, 1).unwrap().unwrap();
        let leaked_plaintext = MockHal::with_phys_frame_mut(p0_orig, 12, |raw_ram| {
            &raw_ram[3900..3908] == b"LIBERATE"
        })
        .unwrap();
        assert!(!leaked_plaintext, "plaintext leaked in physical RAM!");

        // 2. 驗證 BLAKE3 3 層二元 Merkle 包含證明
        let info_v1 = store.stream_info(s_main).unwrap();
        for blk_idx in 0..MAX_BLOCKS_PER_STREAM {
            let proof = store.prove_block(s_main, blk_idx).unwrap();
            assert!(verify_merkle_proof(&proof, &info_v1.merkle_root));
        }

        // 3. 建立唯讀零拷貝快照 snap_ro 與可寫 CoW 分支 clone_rw（0 新實體頁分配）
        let snap_ro = store.snapshot_stream::<MockHal>(s_main, true).unwrap();
        let clone_rw = store.snapshot_stream::<MockHal>(s_main, false).unwrap();
        assert_eq!(alloc.live_allocated, 2);
        assert_eq!(store.shared_physical_frames(), 2);
        assert_eq!(store.block_paddr(snap_ro, 0).unwrap(), Some(p0_orig));
        assert_eq!(store.block_paddr(clone_rw, 0).unwrap(), Some(p0_orig));

        // 唯讀快照嚴禁寫入
        assert_eq!(
            store.write_at::<MockHal, _>(snap_ro, 3900, b"NOPE", &mut alloc),
            Err(CowFsError::SnapshotImmutable)
        );

        // 4. 對 clone_rw 偏移 3900 執行部分區塊 CoW 覆寫 -> 僅 Block 0 分裂出新實體頁，Block 1 維持共享
        assert_eq!(
            store.write_at::<MockHal, _>(clone_rw, 3900, b"COW-FORK", &mut alloc).unwrap(),
            8
        );
        assert_eq!(alloc.live_allocated, 3);
        let p0_clone = store.block_paddr(clone_rw, 0).unwrap().unwrap();
        assert_ne!(p0_clone, p0_orig);
        assert_eq!(store.block_paddr(clone_rw, 1).unwrap(), Some(p1_orig));

        // 驗證快照仍讀回舊資料 "LIBERATE"，而 CoW 分支讀回新資料 "COW-FORK"
        let mut read_snap = [0u8; 512];
        let mut read_clone = [0u8; 512];
        assert_eq!(store.read_at::<MockHal>(snap_ro, 3900, &mut read_snap).unwrap(), 512);
        assert_eq!(store.read_at::<MockHal>(clone_rw, 3900, &mut read_clone).unwrap(), 512);
        assert_eq!(&read_snap[0..8], b"LIBERATE");
        assert_eq!(&read_clone[0..8], b"COW-FORK");
        assert_eq!(&read_snap[8..], &read_clone[8..]);

        // 5. O(1) 主金鑰輪換後所有快照與分支依然可解密且 Epoch 升級為 2
        assert_eq!(
            store.rotate_volume_kek::<MockHal>(b"step7b-volume-master-seed-v2").unwrap(),
            2
        );
        assert_eq!(store.stream_info(snap_ro).unwrap().key_epoch, 2);
        let scrub = store.verify_deep_scrub::<MockHal>(clone_rw).unwrap();
        assert_eq!(scrub.verified_blocks, 2);
        assert_eq!(scrub.shared_blocks, 1);

        store.reset_and_reclaim::<MockHal, _>(&mut alloc);
        assert_eq!(alloc.live_allocated, 0);
    }

    #[test]
    fn verify_cowfs_ram_bitflip_tamper_interception_and_crypto_erase_reclaim() {
        let _guard = COW_TEST_MUTEX.lock();
        let mut alloc = RecyclingMockAlloc::new(0x00D2_0000);
        let mut store = COW_STORE.lock();
        store.reset();
        store.init_volume_kek::<MockHal>(b"step7b-tamper-test-kek", 1);

        let s_orig = store
            .create_stream::<MockHal>(2002, 1, b"rsrc-fork-dek")
            .unwrap();
        store
            .write_at::<MockHal, _>(s_orig, 128, b"68K-RESOURCE-MAP-PAYLOAD", &mut alloc)
            .unwrap();

        let snap = store.snapshot_stream::<MockHal>(s_orig, true).unwrap();
        // s_orig 再執行一次 CoW 寫入以分離出獨立實體頁 p_orig_v2
        store
            .write_at::<MockHal, _>(s_orig, 128, b"UPDATED-RSRC-MAP-PAYLOAD", &mut alloc)
            .unwrap();
        assert_eq!(alloc.live_allocated, 2);

        let p_orig_v2 = store.block_paddr(s_orig, 0).unwrap().unwrap();
        let p_snap_v1 = store.block_paddr(snap, 0).unwrap().unwrap();
        assert_ne!(p_orig_v2, p_snap_v1);

        // 1. 直接竄改 s_orig 實體 RAM 密文頁之單一 bit -> 讀取與 Deep Scrub 均精準攔截
        MockHal::with_phys_frame_mut(p_orig_v2, 12, |ram| {
            ram[777] ^= 0x04;
        })
        .unwrap();

        let mut buf = [0u8; 24];
        assert_eq!(
            store.read_at::<MockHal>(s_orig, 128, &mut buf),
            Err(CowFsError::TamperDetected {
                paddr: p_orig_v2,
                block_index: 0,
            })
        );
        assert_eq!(
            store.verify_deep_scrub::<MockHal>(s_orig),
            Err(CowFsError::TamperDetected {
                paddr: p_orig_v2,
                block_index: 0,
            })
        );

        // 2. CoW 隔離保證：未被竄改之快照頁 p_snap_v1 完全不受影響
        assert_eq!(store.read_at::<MockHal>(snap, 128, &mut buf).unwrap(), 24);
        assert_eq!(&buf, b"68K-RESOURCE-MAP-PAYLOAD");

        // 3. 秒級密碼學銷毀 s_orig -> 釋放 p_orig_v2 並清零實體 RAM，快照 snap 依然可讀
        assert_eq!(
            store.crypto_erase_stream::<MockHal, _>(s_orig, &mut alloc).unwrap(),
            1
        );
        assert_eq!(alloc.live_allocated, 1);
        assert_eq!(
            store.read_at::<MockHal>(s_orig, 128, &mut buf),
            Err(CowFsError::Crypto(CryptoError::KeyErased))
        );
        let wiped = MockHal::with_phys_frame_mut(p_orig_v2, 12, |ram| {
            ram.iter().all(|&b| b == 0)
        })
        .unwrap();
        assert!(wiped, "freed physical frame was not zero-scrubbed");

        // 再銷毀最後一份快照 snap -> 所有實體頁全數歸零回收（0 洩漏）
        assert_eq!(
            store.crypto_erase_stream::<MockHal, _>(snap, &mut alloc).unwrap(),
            1
        );
        assert_eq!(alloc.live_allocated, 0);
        store.reset();
    }
}
