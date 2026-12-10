// kernel/core/src/crypto.rs
// 100% 零 unsafe：繼承自 kernel/core 頂層 #![forbid(unsafe_code)]

use kernel_hal::ArchHal;

pub const BLAKE3_OUT_LEN: usize = 32;
pub const BLAKE3_KEY_LEN: usize = 32;
pub const BLAKE3_BLOCK_LEN: usize = 64;
pub const BLAKE3_CHUNK_LEN: usize = 1024;
/// 支援單一物件最大 2^24 * 1 KiB = 16 GiB 之 Merkle 樹深度，同時保持極小堆疊佔用
const MAX_MERKLE_DEPTH: usize = 24;

const IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];

const CHUNK_START: u32 = 1 << 0;
const CHUNK_END: u32 = 1 << 1;
const PARENT: u32 = 1 << 2;
const ROOT: u32 = 1 << 3;
const KEYED_HASH: u32 = 1 << 4;
const DERIVE_KEY_CONTEXT: u32 = 1 << 5;
const DERIVE_KEY_MATERIAL: u32 = 1 << 6;

const MSG_PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CryptoError {
    AuthFailed,
    KeyErased,
    IntegrityMismatch,
}

/// 防編譯器死碼消除（DSE）之純安全記憶體清零
#[inline(never)]
pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        *b = core::hint::black_box(0);
    }
    core::hint::black_box(buf);
}

/// 常數時間 256-bit 認證標籤比對（防時序旁路攻擊）
#[inline(never)]
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    core::hint::black_box(diff) == 0
}

/// 離開作用域自動清零之 256-bit 機密金鑰容器（刻意不實作 Copy 防止隱式複製殘留）
pub struct SecretKey32([u8; 32]);

impl SecretKey32 {
    pub const fn empty() -> Self {
        Self([0u8; 32])
    }

    pub fn from_bytes(mut raw: [u8; 32]) -> Self {
        let key = Self(raw);
        zeroize_bytes(&mut raw);
        key
    }

    pub fn bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn zeroize(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

impl Drop for SecretKey32 {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

// ============================================================================
// 官方規範相容 BLAKE3 實作（Hash / Keyed-MAC / Derive-Key / XOF Keystream）
// ============================================================================

#[inline]
fn g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

fn round(state: &mut [u32; 16], m: &[u32; 16]) {
    g(state, 0, 4, 8, 12, m[0], m[1]);
    g(state, 1, 5, 9, 13, m[2], m[3]);
    g(state, 2, 6, 10, 14, m[4], m[5]);
    g(state, 3, 7, 11, 15, m[6], m[7]);
    g(state, 0, 5, 10, 15, m[8], m[9]);
    g(state, 1, 6, 11, 12, m[10], m[11]);
    g(state, 2, 7, 8, 13, m[12], m[13]);
    g(state, 3, 4, 9, 14, m[14], m[15]);
}

fn permute(m: &mut [u32; 16]) {
    let mut permuted = [0u32; 16];
    for i in 0..16 {
        permuted[i] = m[MSG_PERMUTATION[i]];
    }
    *m = permuted;
}

fn compress(
    cv: &[u32; 8],
    block_words: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 16] {
    let mut state = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        IV[0],
        IV[1],
        IV[2],
        IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];
    let mut block = *block_words;

    for _ in 0..6 {
        round(&mut state, &block);
        permute(&mut block);
    }
    round(&mut state, &block);

    for i in 0..8 {
        state[i] ^= state[i + 8];
        state[i + 8] ^= cv[i];
    }
    state
}

fn first_8_words(out: [u32; 16]) -> [u32; 8] {
    [out[0], out[1], out[2], out[3], out[4], out[5], out[6], out[7]]
}

fn words_from_le_bytes_32(bytes: &[u8; 32]) -> [u32; 8] {
    let mut words = [0u32; 8];
    for i in 0..8 {
        let off = i * 4;
        words[i] = u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
    }
    words
}

fn words_from_le_bytes_64(bytes: &[u8; 64]) -> [u32; 16] {
    let mut words = [0u32; 16];
    for i in 0..16 {
        let off = i * 4;
        words[i] = u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
    }
    words
}

#[derive(Copy, Clone)]
struct Output {
    input_cv: [u32; 8],
    block_words: [u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
}

impl Output {
    fn chaining_value(&self) -> [u32; 8] {
        first_8_words(compress(
            &self.input_cv,
            &self.block_words,
            self.counter,
            self.block_len,
            self.flags,
        ))
    }

    fn root_output_bytes(&self, out_slice: &mut [u8]) {
        let mut out_block_counter = 0u64;
        for out_block in out_slice.chunks_mut(BLAKE3_BLOCK_LEN) {
            let words = compress(
                &self.input_cv,
                &self.block_words,
                out_block_counter,
                self.block_len,
                self.flags | ROOT,
            );
            for (&word, out_word) in words.iter().zip(out_block.chunks_mut(4)) {
                let le = word.to_le_bytes();
                out_word.copy_from_slice(&le[..out_word.len()]);
            }
            out_block_counter = out_block_counter.wrapping_add(1);
        }
    }

    /// 以 64-Byte 視窗原地將 BLAKE3 XOF 金鑰流 XOR 至目標緩衝區（零 4KB 堆疊配置）
    fn xor_root_keystream(&self, target: &mut [u8]) {
        let mut out_block_counter = 0u64;
        let mut ks_block = [0u8; BLAKE3_BLOCK_LEN];
        for chunk in target.chunks_mut(BLAKE3_BLOCK_LEN) {
            let words = compress(
                &self.input_cv,
                &self.block_words,
                out_block_counter,
                self.block_len,
                self.flags | ROOT,
            );
            for (i, &w) in words.iter().enumerate() {
                let off = i * 4;
                ks_block[off..off + 4].copy_from_slice(&w.to_le_bytes());
            }
            for (dst, &k) in chunk.iter_mut().zip(ks_block.iter()) {
                *dst ^= k;
            }
            out_block_counter = out_block_counter.wrapping_add(1);
        }
        zeroize_bytes(&mut ks_block);
    }

    fn decrypt_verify_and_extract(
        &self,
        ciphertext: &[u8],
        slice_offset: usize,
        dst: &mut [u8],
    ) -> [u8; BLAKE3_OUT_LEN] {
        let mut plain_hasher = Blake3Hasher::new();
        let mut out_block_counter = 0u64;
        let mut ks_block = [0u8; BLAKE3_BLOCK_LEN];
        let mut plain_chunk = [0u8; BLAKE3_BLOCK_LEN];
        let slice_end = slice_offset.saturating_add(dst.len());
        let mut chunk_base = 0usize;

        for c_chunk in ciphertext.chunks(BLAKE3_BLOCK_LEN) {
            let words = compress(
                &self.input_cv,
                &self.block_words,
                out_block_counter,
                self.block_len,
                self.flags | ROOT,
            );
            for (i, &w) in words.iter().enumerate() {
                let off = i * 4;
                ks_block[off..off + 4].copy_from_slice(&w.to_le_bytes());
            }
            let clen = c_chunk.len();
            for i in 0..clen {
                plain_chunk[i] = c_chunk[i] ^ ks_block[i];
            }
            plain_hasher.update(&plain_chunk[..clen]);

            let chunk_end = chunk_base + clen;
            let copy_start = chunk_base.max(slice_offset);
            let copy_end = chunk_end.min(slice_end);
            if copy_start < copy_end {
                let dst_off = copy_start - slice_offset;
                let src_off = copy_start - chunk_base;
                let len = copy_end - copy_start;
                dst[dst_off..dst_off + len].copy_from_slice(&plain_chunk[src_off..src_off + len]);
            }

            chunk_base = chunk_end;
            out_block_counter = out_block_counter.wrapping_add(1);
        }

        zeroize_bytes(&mut ks_block);
        zeroize_bytes(&mut plain_chunk);
        plain_hasher.finalize()
    }
}

#[derive(Copy, Clone)]
struct ChunkState {
    cv: [u32; 8],
    chunk_counter: u64,
    block: [u8; BLAKE3_BLOCK_LEN],
    block_len: u8,
    blocks_compressed: u8,
    flags: u32,
}

impl ChunkState {
    fn new(key_words: [u32; 8], chunk_counter: u64, flags: u32) -> Self {
        Self {
            cv: key_words,
            chunk_counter,
            block: [0u8; BLAKE3_BLOCK_LEN],
            block_len: 0,
            blocks_compressed: 0,
            flags,
        }
    }

    fn len(&self) -> usize {
        BLAKE3_BLOCK_LEN * (self.blocks_compressed as usize) + (self.block_len as usize)
    }

    fn start_flag(&self) -> u32 {
        if self.blocks_compressed == 0 {
            CHUNK_START
        } else {
            0
        }
    }

    fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if self.block_len as usize == BLAKE3_BLOCK_LEN {
                let block_words = words_from_le_bytes_64(&self.block);
                self.cv = first_8_words(compress(
                    &self.cv,
                    &block_words,
                    self.chunk_counter,
                    BLAKE3_BLOCK_LEN as u32,
                    self.flags | self.start_flag(),
                ));
                self.blocks_compressed += 1;
                self.block = [0u8; BLAKE3_BLOCK_LEN];
                self.block_len = 0;
            }
            let want = BLAKE3_BLOCK_LEN - (self.block_len as usize);
            let take = want.min(input.len());
            let pos = self.block_len as usize;
            self.block[pos..pos + take].copy_from_slice(&input[..take]);
            self.block_len += take as u8;
            input = &input[take..];
        }
    }

    fn output(&self) -> Output {
        let block_words = words_from_le_bytes_64(&self.block);
        Output {
            input_cv: self.cv,
            block_words,
            counter: self.chunk_counter,
            block_len: self.block_len as u32,
            flags: self.flags | self.start_flag() | CHUNK_END,
        }
    }
}

fn parent_output(
    left_child_cv: [u32; 8],
    right_child_cv: [u32; 8],
    key_words: [u32; 8],
    flags: u32,
) -> Output {
    let mut block_words = [0u32; 16];
    block_words[..8].copy_from_slice(&left_child_cv);
    block_words[8..16].copy_from_slice(&right_child_cv);
    Output {
        input_cv: key_words,
        block_words,
        counter: 0,
        block_len: BLAKE3_BLOCK_LEN as u32,
        flags: PARENT | flags,
    }
}

pub struct Blake3Hasher {
    chunk_state: ChunkState,
    key_words: [u32; 8],
    cv_stack: [[u32; 8]; MAX_MERKLE_DEPTH],
    cv_stack_len: u8,
    flags: u32,
}

impl Blake3Hasher {
    fn new_internal(key_words: [u32; 8], flags: u32) -> Self {
        Self {
            chunk_state: ChunkState::new(key_words, 0, flags),
            key_words,
            cv_stack: [[0u32; 8]; MAX_MERKLE_DEPTH],
            cv_stack_len: 0,
            flags,
        }
    }

    pub fn new() -> Self {
        Self::new_internal(IV, 0)
    }

    pub fn new_keyed(key: &[u8; BLAKE3_KEY_LEN]) -> Self {
        Self::new_internal(words_from_le_bytes_32(key), KEYED_HASH)
    }

    pub fn new_derive_key(context: &str) -> Self {
        let mut ctx_hasher = Self::new_internal(IV, DERIVE_KEY_CONTEXT);
        ctx_hasher.update(context.as_bytes());
        let mut ctx_key = [0u8; BLAKE3_KEY_LEN];
        ctx_hasher.finalize_xof(&mut ctx_key);
        let words = words_from_le_bytes_32(&ctx_key);
        zeroize_bytes(&mut ctx_key);
        Self::new_internal(words, DERIVE_KEY_MATERIAL)
    }

    fn push_cv(&mut self, cv: [u32; 8]) {
        let idx = self.cv_stack_len as usize;
        if idx < MAX_MERKLE_DEPTH {
            self.cv_stack[idx] = cv;
            self.cv_stack_len += 1;
        }
    }

    fn pop_cv(&mut self) -> [u32; 8] {
        self.cv_stack_len -= 1;
        self.cv_stack[self.cv_stack_len as usize]
    }

    fn add_chunk_cv(&mut self, mut new_cv: [u32; 8], mut total_chunks: u64) {
        while (total_chunks & 1) == 0 && self.cv_stack_len > 0 {
            let left = self.pop_cv();
            new_cv = parent_output(left, new_cv, self.key_words, self.flags).chaining_value();
            total_chunks >>= 1;
        }
        self.push_cv(new_cv);
    }

    pub fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if self.chunk_state.len() == BLAKE3_CHUNK_LEN {
                let chunk_cv = self.chunk_state.output().chaining_value();
                let total_chunks = self.chunk_state.chunk_counter + 1;
                self.add_chunk_cv(chunk_cv, total_chunks);
                self.chunk_state = ChunkState::new(self.key_words, total_chunks, self.flags);
            }
            let want = BLAKE3_CHUNK_LEN - self.chunk_state.len();
            let take = want.min(input.len());
            self.chunk_state.update(&input[..take]);
            input = &input[take..];
        }
    }

    fn root_output(&self) -> Output {
        let mut output = self.chunk_state.output();
        let mut rem = self.cv_stack_len as usize;
        while rem > 0 {
            rem -= 1;
            output = parent_output(
                self.cv_stack[rem],
                output.chaining_value(),
                self.key_words,
                self.flags,
            );
        }
        output
    }

    pub fn finalize(&self) -> [u8; BLAKE3_OUT_LEN] {
        let mut out = [0u8; BLAKE3_OUT_LEN];
        self.finalize_xof(&mut out);
        out
    }

    pub fn finalize_xof(&self, out_slice: &mut [u8]) {
        self.root_output().root_output_bytes(out_slice);
    }

    pub fn xor_keystream(&self, target: &mut [u8]) {
        self.root_output().xor_root_keystream(target);
    }
}

impl Default for Blake3Hasher {
    fn default() -> Self {
        Self::new()
    }
}

pub fn blake3_hash(data: &[u8]) -> [u8; 32] {
    let mut h = Blake3Hasher::new();
    h.update(data);
    h.finalize()
}

pub fn blake3_merkle_pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Blake3Hasher::new_derive_key("LIBERATE-OS-COW-MERKLE-NODE-V1");
    h.update(left);
    h.update(right);
    h.finalize()
}

pub fn blake3_derive_subkey(context: &str, ikm: &[u8]) -> SecretKey32 {
    let mut h = Blake3Hasher::new_derive_key(context);
    h.update(ikm);
    SecretKey32::from_bytes(h.finalize())
}

// ============================================================================
// 信封加密（Envelope Encryption：KEK 包裝每流 DEK + 區塊 Encrypt-then-MAC AEAD）
// ============================================================================

/// 儲存於 Inode / 具名資料流標頭之包裝金鑰信封（80 Bytes）
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct WrappedDek {
    pub version: u8,
    pub active: bool,
    pub key_epoch: u32,
    pub wrap_nonce: [u8; 12],
    pub encrypted_dek: [u8; 32],
    pub wrap_tag: [u8; 32],
}

impl WrappedDek {
    pub const fn empty() -> Self {
        Self {
            version: 0,
            active: false,
            key_epoch: 0,
            wrap_nonce: [0u8; 12],
            encrypted_dek: [0u8; 32],
            wrap_tag: [0u8; 32],
        }
    }

    /// 秒級密碼學銷毀（Crypto-Erase）：無需覆寫底層 4KB CoW 區塊即可永久廢棄該資料流
    pub fn crypto_erase(&mut self) {
        self.version = 0;
        self.active = false;
        self.key_epoch = 0;
        zeroize_bytes(&mut self.wrap_nonce);
        zeroize_bytes(&mut self.encrypted_dek);
        zeroize_bytes(&mut self.wrap_tag);
    }
}

/// 每個 4KB CoW 密文區塊之雙重完整性憑證（明文 BLAKE3 指紋 + 密文 AEAD 認證標籤）
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BlockAuthMeta {
    pub plaintext_b3: [u8; 32],
    pub aead_tag: [u8; 32],
}

impl BlockAuthMeta {
    pub const fn empty() -> Self {
        Self {
            plaintext_b3: [0u8; 32],
            aead_tag: [0u8; 32],
        }
    }
}

fn derive_wrap_subkeys(
    kek: &SecretKey32,
    key_epoch: u32,
    object_id: u64,
    nonce: &[u8; 12],
    out_64: &mut [u8; 64],
) {
    let mut h = Blake3Hasher::new_keyed(kek.bytes());
    h.update(b"LIBERATE-OS-KEK-WRAP-SUBKEYS-V1");
    h.update(&key_epoch.to_le_bytes());
    h.update(&object_id.to_le_bytes());
    h.update(nonce);
    h.finalize_xof(out_64);
}

fn compute_wrap_tag(
    mac_key: &[u8; 32],
    key_epoch: u32,
    object_id: u64,
    nonce: &[u8; 12],
    encrypted_dek: &[u8; 32],
) -> [u8; 32] {
    let mut mac = Blake3Hasher::new_keyed(mac_key);
    mac.update(b"LIBERATE-OS-KEK-WRAP-MAC-V1");
    mac.update(&key_epoch.to_le_bytes());
    mac.update(&object_id.to_le_bytes());
    mac.update(nonce);
    mac.update(encrypted_dek);
    mac.finalize()
}

/// 使用主金鑰（KEK）將檔案／資料流專屬 DEK 封裝為可落盤之信封
pub fn wrap_dek<H: ArchHal>(
    kek: &SecretKey32,
    key_epoch: u32,
    object_id: u64,
    wrap_nonce: [u8; 12],
    dek: &SecretKey32,
) -> WrappedDek {
    let mut subkeys = [0u8; 64];
    derive_wrap_subkeys(kek, key_epoch, object_id, &wrap_nonce, &mut subkeys);

    let mut encrypted_dek = [0u8; 32];
    for i in 0..32 {
        encrypted_dek[i] = dek.bytes()[i] ^ subkeys[i];
    }

    let mut mac_key = [0u8; 32];
    mac_key.copy_from_slice(&subkeys[32..64]);
    let wrap_tag = compute_wrap_tag(&mac_key, key_epoch, object_id, &wrap_nonce, &encrypted_dek);

    zeroize_bytes(&mut subkeys);
    zeroize_bytes(&mut mac_key);
    H::scrub_crypto_registers();

    WrappedDek {
        version: 1,
        active: true,
        key_epoch,
        wrap_nonce,
        encrypted_dek,
        wrap_tag,
    }
}

/// 驗證信封認證標籤並解封還原 DEK（驗證失敗絕不洩露半位元組金鑰）
pub fn unwrap_dek<H: ArchHal>(
    kek: &SecretKey32,
    object_id: u64,
    env: &WrappedDek,
) -> Result<SecretKey32, CryptoError> {
    if !env.active || env.version != 1 {
        return Err(CryptoError::KeyErased);
    }

    let mut subkeys = [0u8; 64];
    derive_wrap_subkeys(kek, env.key_epoch, object_id, &env.wrap_nonce, &mut subkeys);

    let mut mac_key = [0u8; 32];
    mac_key.copy_from_slice(&subkeys[32..64]);
    let expected_tag = compute_wrap_tag(
        &mac_key,
        env.key_epoch,
        object_id,
        &env.wrap_nonce,
        &env.encrypted_dek,
    );

    if !ct_eq_32(&expected_tag, &env.wrap_tag) {
        zeroize_bytes(&mut subkeys);
        zeroize_bytes(&mut mac_key);
        H::scrub_crypto_registers();
        return Err(CryptoError::AuthFailed);
    }

    let mut raw_dek = [0u8; 32];
    for i in 0..32 {
        raw_dek[i] = env.encrypted_dek[i] ^ subkeys[i];
    }

    let out = SecretKey32::from_bytes(raw_dek);
    zeroize_bytes(&mut raw_dek);
    zeroize_bytes(&mut subkeys);
    zeroize_bytes(&mut mac_key);
    H::scrub_crypto_registers();
    Ok(out)
}

/// O(1) 主金鑰輪換：僅重新封裝 80-Byte 信封，無需重寫底層 4KB CoW 密文頁
pub fn rotate_kek<H: ArchHal>(
    old_kek: &SecretKey32,
    new_kek: &SecretKey32,
    new_epoch: u32,
    object_id: u64,
    new_nonce: [u8; 12],
    env: &WrappedDek,
) -> Result<WrappedDek, CryptoError> {
    let dek = unwrap_dek::<H>(old_kek, object_id, env)?;
    Ok(wrap_dek::<H>(new_kek, new_epoch, object_id, new_nonce, &dek))
}

fn derive_block_keys(
    dek: &SecretKey32,
    object_id: u64,
    stream_id: u16,
    block_index: u64,
    cow_gen: u64,
    enc_key: &mut [u8; 32],
    mac_key: &mut [u8; 32],
) {
    let mut sub = [0u8; 64];
    let mut h = Blake3Hasher::new_keyed(dek.bytes());
    h.update(b"LIBERATE-OS-COW-BLOCK-KEYS-V1");
    h.update(&object_id.to_le_bytes());
    h.update(&stream_id.to_le_bytes());
    h.update(&block_index.to_le_bytes());
    h.update(&cow_gen.to_le_bytes());
    h.finalize_xof(&mut sub);
    enc_key.copy_from_slice(&sub[0..32]);
    mac_key.copy_from_slice(&sub[32..64]);
    zeroize_bytes(&mut sub);
}

fn compute_block_aead_tag(
    mac_key: &[u8; 32],
    object_id: u64,
    stream_id: u16,
    block_index: u64,
    cow_gen: u64,
    ciphertext: &[u8],
) -> [u8; 32] {
    let mut mac = Blake3Hasher::new_keyed(mac_key);
    mac.update(b"LIBERATE-OS-COW-BLOCK-MAC-V1");
    mac.update(&object_id.to_le_bytes());
    mac.update(&stream_id.to_le_bytes());
    mac.update(&block_index.to_le_bytes());
    mac.update(&cow_gen.to_le_bytes());
    mac.update(&(ciphertext.len() as u64).to_le_bytes());
    mac.update(ciphertext);
    mac.finalize()
}

/// 原地加密 4KB CoW 區塊並回傳明文 BLAKE3 指紋與 Encrypt-then-MAC 標籤
pub fn seal_block_in_place<H: ArchHal>(
    dek: &SecretKey32,
    object_id: u64,
    stream_id: u16,
    block_index: u64,
    cow_gen: u64,
    buf: &mut [u8],
) -> BlockAuthMeta {
    let plaintext_b3 = blake3_hash(buf);

    let mut enc_key = [0u8; 32];
    let mut mac_key = [0u8; 32];
    derive_block_keys(
        dek,
        object_id,
        stream_id,
        block_index,
        cow_gen,
        &mut enc_key,
        &mut mac_key,
    );

    let mut stream = Blake3Hasher::new_keyed(&enc_key);
    stream.update(b"LIBERATE-OS-COW-XOF-STREAM-V1");
    stream.update(&object_id.to_le_bytes());
    stream.update(&stream_id.to_le_bytes());
    stream.update(&block_index.to_le_bytes());
    stream.update(&cow_gen.to_le_bytes());
    stream.xor_keystream(buf);

    let aead_tag = compute_block_aead_tag(&mac_key, object_id, stream_id, block_index, cow_gen, buf);

    zeroize_bytes(&mut enc_key);
    zeroize_bytes(&mut mac_key);
    H::scrub_crypto_registers();

    BlockAuthMeta {
        plaintext_b3,
        aead_tag,
    }
}

/// 先驗密文 AEAD 標籤、原地解密後再驗明文 BLAKE3 Merkle 指紋（雙重防竄改）
pub fn open_block_in_place<H: ArchHal>(
    dek: &SecretKey32,
    object_id: u64,
    stream_id: u16,
    block_index: u64,
    cow_gen: u64,
    meta: &BlockAuthMeta,
    buf: &mut [u8],
) -> Result<(), CryptoError> {
    let mut enc_key = [0u8; 32];
    let mut mac_key = [0u8; 32];
    derive_block_keys(
        dek,
        object_id,
        stream_id,
        block_index,
        cow_gen,
        &mut enc_key,
        &mut mac_key,
    );

    let expected_tag =
        compute_block_aead_tag(&mac_key, object_id, stream_id, block_index, cow_gen, buf);
    if !ct_eq_32(&expected_tag, &meta.aead_tag) {
        zeroize_bytes(&mut enc_key);
        zeroize_bytes(&mut mac_key);
        H::scrub_crypto_registers();
        return Err(CryptoError::AuthFailed);
    }

    let mut stream = Blake3Hasher::new_keyed(&enc_key);
    stream.update(b"LIBERATE-OS-COW-XOF-STREAM-V1");
    stream.update(&object_id.to_le_bytes());
    stream.update(&stream_id.to_le_bytes());
    stream.update(&block_index.to_le_bytes());
    stream.update(&cow_gen.to_le_bytes());
    stream.xor_keystream(buf);

    zeroize_bytes(&mut enc_key);
    zeroize_bytes(&mut mac_key);
    H::scrub_crypto_registers();

    let actual_b3 = blake3_hash(buf);
    if !ct_eq_32(&actual_b3, &meta.plaintext_b3) {
        zeroize_bytes(buf);
        return Err(CryptoError::IntegrityMismatch);
    }
    Ok(())
}

/// 在不修改底層 4KB 密文實體頁之前提下，驗證整頁 AEAD 標籤與整頁明文 BLAKE3 指紋，並擷取目標明文區間
#[allow(clippy::too_many_arguments)]
pub fn open_block_slice<H: ArchHal>(
    dek: &SecretKey32,
    object_id: u64,
    stream_id: u16,
    block_index: u64,
    cow_gen: u64,
    meta: &BlockAuthMeta,
    ciphertext_4k: &[u8],
    slice_offset: usize,
    dst: &mut [u8],
) -> Result<(), CryptoError> {
    let mut enc_key = [0u8; 32];
    let mut mac_key = [0u8; 32];
    derive_block_keys(
        dek,
        object_id,
        stream_id,
        block_index,
        cow_gen,
        &mut enc_key,
        &mut mac_key,
    );

    let expected_tag = compute_block_aead_tag(
        &mac_key,
        object_id,
        stream_id,
        block_index,
        cow_gen,
        ciphertext_4k,
    );
    if !ct_eq_32(&expected_tag, &meta.aead_tag) {
        zeroize_bytes(&mut enc_key);
        zeroize_bytes(&mut mac_key);
        H::scrub_crypto_registers();
        return Err(CryptoError::AuthFailed);
    }

    let mut stream = Blake3Hasher::new_keyed(&enc_key);
    stream.update(b"LIBERATE-OS-COW-XOF-STREAM-V1");
    stream.update(&object_id.to_le_bytes());
    stream.update(&stream_id.to_le_bytes());
    stream.update(&block_index.to_le_bytes());
    stream.update(&cow_gen.to_le_bytes());
    let actual_b3 = stream
        .root_output()
        .decrypt_verify_and_extract(ciphertext_4k, slice_offset, dst);

    zeroize_bytes(&mut enc_key);
    zeroize_bytes(&mut mac_key);
    H::scrub_crypto_registers();

    if !ct_eq_32(&actual_b3, &meta.plaintext_b3) {
        zeroize_bytes(dst);
        return Err(CryptoError::IntegrityMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use kernel_hal::MockHal;

    fn decode_hex_32(hex: &str) -> [u8; 32] {
        let bytes = hex.as_bytes();
        assert_eq!(bytes.len(), 64);
        let mut out = [0u8; 32];
        let val = |c: u8| -> u8 {
            match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => panic!("invalid hex char"),
            }
        };
        for i in 0..32 {
            out[i] = (val(bytes[i * 2]) << 4) | val(bytes[i * 2 + 1]);
        }
        out
    }

    #[test]
    fn verify_blake3_official_vectors_and_4k_multichunk_merkle() {
        // 1. 官方空字串標準測試向量
        assert_eq!(
            blake3_hash(b""),
            decode_hex_32("af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262")
        );

        // 2. 官方 "abc" 標準測試向量
        assert_eq!(
            blake3_hash(b"abc"),
            decode_hex_32("6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85")
        );

        // 3. 跨 4 個 1024-Byte Chunks 之 4096-Byte 完整頁分段串流 vs 單次 Merkle 雜湊一致性
        let mut page = [0u8; 4096];
        for (i, b) in page.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        let oneshot = blake3_hash(&page);

        let mut streaming = Blake3Hasher::new();
        for part in page.chunks(113) {
            streaming.update(part);
        }
        assert_eq!(oneshot, streaming.finalize());

        // 4. 領域分離驗證：標準 Hash / Keyed-MAC / KDF 互不碰撞
        let key = [0x42u8; 32];
        let keyed = Blake3Hasher::new_keyed(&key).finalize();
        let derived = blake3_derive_subkey("LIBERATE-TEST-CTX", &key);
        assert_ne!(blake3_hash(b""), keyed);
        assert_ne!(&keyed, derived.bytes());
    }

    #[test]
    fn verify_envelope_encryption_kek_rotation_tamper_and_crypto_erase() {
        let kek_v1 = blake3_derive_subkey("LIBERATE-ROOT-KEK-V1", b"hw-tee-seed-01");
        let kek_v2 = blake3_derive_subkey("LIBERATE-ROOT-KEK-V2", b"hw-tee-seed-02");
        let file_dek = blake3_derive_subkey("LIBERATE-FILE-DEK", b"inode-7-stream-rsrc");

        let obj_id = 0x0007_0001u64;
        let env_v1 = wrap_dek::<MockHal>(&kek_v1, 1, obj_id, [0x11; 12], &file_dek);

        // 加密 4096-Byte 區塊並確認密文與明文完全不同
        let mut orig = [0u8; 4096];
        for (i, b) in orig.iter_mut().enumerate() {
            *b = ((i * 7 + 13) & 0xFF) as u8;
        }
        let mut block = orig;
        let meta = seal_block_in_place::<MockHal>(&file_dek, obj_id, 1, 0, 1, &mut block);
        assert_ne!(block, orig);

        // O(1) KEK 輪換：不重寫 4KB 密文，僅重包信封；舊 KEK 立即失效，新 KEK 解封並還原明文
        let mut env_v2 =
            rotate_kek::<MockHal>(&kek_v1, &kek_v2, 2, obj_id, [0x22; 12], &env_v1).unwrap();
        assert_eq!(
            unwrap_dek::<MockHal>(&kek_v1, obj_id, &env_v2).err(),
            Some(CryptoError::AuthFailed)
        );

        let unwrapped = unwrap_dek::<MockHal>(&kek_v2, obj_id, &env_v2).unwrap();
        let mut decrypted = block;
        open_block_in_place::<MockHal>(&unwrapped, obj_id, 1, 0, 1, &meta, &mut decrypted)
            .expect("AEAD open failed");
        assert_eq!(decrypted, orig);

        // 竄改密文單一 bit 必觸發 AuthFailed 攔截
        let mut tampered = block;
        tampered[2049] ^= 0x01;
        assert_eq!(
            open_block_in_place::<MockHal>(&unwrapped, obj_id, 1, 0, 1, &meta, &mut tampered),
            Err(CryptoError::AuthFailed)
        );

        // 秒級密碼學銷毀（Crypto-Erase）後信封即刻不可解封
        env_v2.crypto_erase();
        assert_eq!(
            unwrap_dek::<MockHal>(&kek_v2, obj_id, &env_v2).err(),
            Some(CryptoError::KeyErased)
        );
    }
}
