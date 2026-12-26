#![no_std]
#![forbid(unsafe_code)]

//! Liberate User-Space 金鑰管理與信封加密引擎（Step 25A）
//!
//! 特性：
//! - 100% `#![no_std]`、`#![forbid(unsafe_code)]`、零 Heap 動態配置（全架構通用，含 32-bit `riscv32` 與大端序 `s390x`）。
//! - 三層解耦信封加密：
//!   1. **可插拔演算法槽位（`CipherSuiteRegistry`）**：內建 `0x0001`（FIPS-197 AES-256-XTS）、`0x0002`（RFC 8439 ChaCha20 輕量槽）、
//!      `0x8000`（Liberate 自家試驗槽）並支援執行期註冊 `0x8001..=0xFFFF` 自訂加密插件。
//!   2. **分級資料金鑰（`System` vs `PersonalSecret`）**：`System` DEK 開機常駐；`PersonalSecret` DEK 於鎖屏（F12 / MDM）時
//!      即時執行強制覆寫清零（模擬 `VMO_SECRET_LOCKED` 抹除），解鎖驗證憑證後方經由 `KeySealer` 重新解封。
//!   3. **多硬體金鑰封裝器（`MultiSlotKeySealer`）**：對應 TPM 2.0、ARM TrustZone、RISC-V SBI 與 `CustomCryptoChip0`
//!      自家晶片槽位，無需重新格式化磁碟即可熱遷移主金鑰封裝槽。

use abi::ipc_proto::{
    tee_provider_from_u16, CipherSuiteId, KeyProtectionClass, KmsRpcHeader, KmsRpcOp,
    KMS_RPC_ERR_AUTH_FAILED, KMS_RPC_ERR_BAD_PROTOCOL, KMS_RPC_ERR_BUF_TOO_SMALL,
    KMS_RPC_ERR_INVALID_ARG, KMS_RPC_ERR_SEAL_CORRUPT, KMS_RPC_ERR_SLOT_FULL,
    KMS_RPC_ERR_UNSUPPORTED_CIPHER, KMS_RPC_ERR_UNSUPPORTED_TEE, KMS_RPC_ERR_VAULT_LOCKED,
    KMS_RPC_OK, USER_KMS_RPC_HEADER_BYTES, USER_KMS_RPC_MAX_DATA,
};
pub mod identity;
pub use identity::*;

use abi::TeeProviderId;
use core::hint::black_box;
use core::sync::atomic::{compiler_fence, Ordering};

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 32;
pub const MAX_CUSTOM_PLUGINS: usize = 8;
pub const MAX_KEY_SLOTS: usize = 4;

/// 錯誤型別（對應 ABI `KMS_RPC_ERR_*`）
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum KmsError {
    BadProtocol,
    VaultLocked,
    AuthFailed,
    UnsupportedCipher,
    UnsupportedTee,
    InvalidArg,
    BufferTooSmall,
    SealCorrupt,
    SlotFull,
}

impl KmsError {
    pub const fn to_rpc_status(self) -> i32 {
        match self {
            Self::BadProtocol => KMS_RPC_ERR_BAD_PROTOCOL,
            Self::VaultLocked => KMS_RPC_ERR_VAULT_LOCKED,
            Self::AuthFailed => KMS_RPC_ERR_AUTH_FAILED,
            Self::UnsupportedCipher => KMS_RPC_ERR_UNSUPPORTED_CIPHER,
            Self::UnsupportedTee => KMS_RPC_ERR_UNSUPPORTED_TEE,
            Self::InvalidArg => KMS_RPC_ERR_INVALID_ARG,
            Self::BufferTooSmall => KMS_RPC_ERR_BUF_TOO_SMALL,
            Self::SealCorrupt => KMS_RPC_ERR_SEAL_CORRUPT,
            Self::SlotFull => KMS_RPC_ERR_SLOT_FULL,
        }
    }
}

/// 零 `unsafe` 防編譯器最佳化消除之敏感記憶體覆寫清零
pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        *b = black_box(0u8);
    }
    compiler_fence(Ordering::SeqCst);
}

/// 常數時間 32-Byte 雜湊／標籤比對（防計時側信道）
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    black_box(diff) == 0
}

/// 32-Byte 機密金鑰容器（離開作用域或鎖屏時強制清零）
#[derive(Clone)]
pub struct SecretKey32 {
    bytes: [u8; KEY_LEN],
    valid: bool,
}

impl SecretKey32 {
    pub const fn empty() -> Self {
        Self {
            bytes: [0u8; KEY_LEN],
            valid: false,
        }
    }

    pub const fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self { bytes, valid: true }
    }

    pub const fn is_valid(&self) -> bool {
        self.valid
    }

    pub fn as_bytes(&self) -> Option<&[u8; KEY_LEN]> {
        if self.valid {
            Some(&self.bytes)
        } else {
            None
        }
    }

    pub fn raw_bytes_for_zeroize_audit(&self) -> &[u8; KEY_LEN] {
        &self.bytes
    }

    pub fn zeroize(&mut self) {
        zeroize_bytes(&mut self.bytes);
        self.valid = false;
    }
}

impl Drop for SecretKey32 {
    fn drop(&mut self) {
        self.zeroize();
    }
}

// =============================================================================
// 1. 純 Rust 32-bit 友善之 BLAKE2s-256（RFC 7693）——KDF 與 AEAD 認證標籤核心
// =============================================================================

const BLAKE2S_IV: [u32; 8] = [
    0x6A09_E667, 0xBB67_AE85, 0x3C6E_F372, 0xA54F_F53A,
    0x510E_527F, 0x9B05_688C, 0x1F83_D9AB, 0x5BE0_CD19,
];

const BLAKE2S_SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

struct Blake2s256 {
    h: [u32; 8],
    t: u64,
    buf: [u8; 64],
    buflen: usize,
}

impl Blake2s256 {
    fn new_keyed(key: &[u8]) -> Self {
        let klen = key.len().min(32);
        let mut h = BLAKE2S_IV;
        h[0] ^= 0x0101_0000 ^ ((klen as u32) << 8) ^ 32u32;
        let mut st = Self {
            h,
            t: 0,
            buf: [0u8; 64],
            buflen: 0,
        };
        if klen > 0 {
            let mut block = [0u8; 64];
            block[..klen].copy_from_slice(&key[..klen]);
            st.update(&block);
            zeroize_bytes(&mut block);
        }
        st
    }

    fn compress(&mut self, block: &[u8; 64], last: bool) {
        let mut m = [0u32; 16];
        for i in 0..16 {
            let o = i * 4;
            m[i] = u32::from_le_bytes([block[o], block[o + 1], block[o + 2], block[o + 3]]);
        }
        let mut v = [0u32; 16];
        v[0..8].copy_from_slice(&self.h);
        v[8..16].copy_from_slice(&BLAKE2S_IV);
        v[12] ^= self.t as u32;
        v[13] ^= (self.t >> 32) as u32;
        if last {
            v[14] = !v[14];
        }
        #[inline]
        fn g(v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
            v[d] = (v[d] ^ v[a]).rotate_right(16);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(12);
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
            v[d] = (v[d] ^ v[a]).rotate_right(8);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(7);
        }
        for s in &BLAKE2S_SIGMA {
            g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }
        for i in 0..8 {
            self.h[i] ^= v[i] ^ v[i + 8];
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.buflen == 64 {
                self.t = self.t.wrapping_add(64);
                let blk = self.buf;
                self.compress(&blk, false);
                self.buflen = 0;
            }
            let take = (64 - self.buflen).min(data.len());
            self.buf[self.buflen..self.buflen + take].copy_from_slice(&data[..take]);
            self.buflen += take;
            data = &data[take..];
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        self.t = self.t.wrapping_add(self.buflen as u64);
        for b in &mut self.buf[self.buflen..64] {
            *b = 0;
        }
        let blk = self.buf;
        self.compress(&blk, true);
        let mut out = [0u8; 32];
        for i in 0..8 {
            out[i * 4..i * 4 + 4].copy_from_slice(&self.h[i].to_le_bytes());
        }
        zeroize_bytes(&mut self.buf);
        out
    }
}

pub fn kdf_derive_32(key: &[u8], domain: &[u8], info: &[u8]) -> [u8; 32] {
    let mut h = Blake2s256::new_keyed(key);
    h.update(domain);
    h.update(&[0xFF]);
    h.update(info);
    h.finalize()
}

// =============================================================================
// 2. 內建演算法槽 0x0001：FIPS-197 AES-256 + IEEE 1619 XTS 模式
// =============================================================================

const fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    let mut i = 0;
    while i < 8 {
        if (b & 1) != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1B;
        }
        b >>= 1;
        i += 1;
    }
    p
}

const fn gf_inv(a: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    // GF(2^8) 乘法群階為 255，故 a^254 = a^(-1)
    let mut res = 1u8;
    let mut base = a;
    let mut exp = 254u8;
    while exp > 0 {
        if (exp & 1) != 0 {
            res = gf_mul(res, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    res
}

const fn build_aes_sbox() -> [u8; 256] {
    let mut s = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        let inv = gf_inv(i as u8);
        s[i] = inv
            ^ inv.rotate_left(1)
            ^ inv.rotate_left(2)
            ^ inv.rotate_left(3)
            ^ inv.rotate_left(4)
            ^ 0x63;
        i += 1;
    }
    s
}

const fn build_aes_inv_sbox(sbox: &[u8; 256]) -> [u8; 256] {
    let mut inv = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        inv[sbox[i] as usize] = i as u8;
        i += 1;
    }
    inv
}

const AES_SBOX: [u8; 256] = build_aes_sbox();
const AES_INV_SBOX: [u8; 256] = build_aes_inv_sbox(&AES_SBOX);
const AES_RCON: [u8; 8] = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40];

struct Aes256 {
    rk: [u32; 60],
}

impl Drop for Aes256 {
    fn drop(&mut self) {
        for w in self.rk.iter_mut() {
            *w = black_box(0u32);
        }
        compiler_fence(Ordering::SeqCst);
    }
}

impl Aes256 {
    fn sub_word(w: u32) -> u32 {
        let b = w.to_be_bytes();
        u32::from_be_bytes([
            AES_SBOX[b[0] as usize],
            AES_SBOX[b[1] as usize],
            AES_SBOX[b[2] as usize],
            AES_SBOX[b[3] as usize],
        ])
    }

    fn new(key: &[u8; 32]) -> Self {
        let mut rk = [0u32; 60];
        for i in 0..8 {
            let o = i * 4;
            rk[i] = u32::from_be_bytes([key[o], key[o + 1], key[o + 2], key[o + 3]]);
        }
        for i in 8..60 {
            let mut temp = rk[i - 1];
            if i % 8 == 0 {
                temp = Self::sub_word(temp.rotate_left(8)) ^ ((AES_RCON[i / 8] as u32) << 24);
            } else if i % 8 == 4 {
                temp = Self::sub_word(temp);
            }
            rk[i] = rk[i - 8] ^ temp;
        }
        Self { rk }
    }

    fn add_round_key(&self, st: &mut [u8; 16], round: usize) {
        for col in 0..4 {
            let b = self.rk[round * 4 + col].to_be_bytes();
            let o = col * 4;
            st[o] ^= b[0];
            st[o + 1] ^= b[1];
            st[o + 2] ^= b[2];
            st[o + 3] ^= b[3];
        }
    }

    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        self.add_round_key(block, 0);
        for round in 1..=14 {
            // SubBytes
            for b in block.iter_mut() {
                *b = AES_SBOX[*b as usize];
            }
            // ShiftRows（欄主序：索引 = col*4 + row）
            let t = *block;
            block[1] = t[5];
            block[5] = t[9];
            block[9] = t[13];
            block[13] = t[1];

            block[2] = t[10];
            block[6] = t[14];
            block[10] = t[2];
            block[14] = t[6];

            block[3] = t[15];
            block[7] = t[3];
            block[11] = t[7];
            block[15] = t[11];

            if round < 14 {
                // MixColumns
                for col in 0..4 {
                    let o = col * 4;
                    let (a0, a1, a2, a3) = (block[o], block[o + 1], block[o + 2], block[o + 3]);
                    block[o] = gf_mul(a0, 2) ^ gf_mul(a1, 3) ^ a2 ^ a3;
                    block[o + 1] = a0 ^ gf_mul(a1, 2) ^ gf_mul(a2, 3) ^ a3;
                    block[o + 2] = a0 ^ a1 ^ gf_mul(a2, 2) ^ gf_mul(a3, 3);
                    block[o + 3] = gf_mul(a0, 3) ^ a1 ^ a2 ^ gf_mul(a3, 2);
                }
            }
            self.add_round_key(block, round);
        }
    }

    pub fn decrypt_block(&self, block: &mut [u8; 16]) {
        self.add_round_key(block, 14);
        for round in (0..14).rev() {
            // InvShiftRows
            let t = *block;
            block[1] = t[13];
            block[5] = t[1];
            block[9] = t[5];
            block[13] = t[9];

            block[2] = t[10];
            block[6] = t[14];
            block[10] = t[2];
            block[14] = t[6];

            block[3] = t[7];
            block[7] = t[11];
            block[11] = t[15];
            block[15] = t[3];

            // InvSubBytes
            for b in block.iter_mut() {
                *b = AES_INV_SBOX[*b as usize];
            }

            self.add_round_key(block, round);

            if round > 0 {
                // InvMixColumns
                for col in 0..4 {
                    let o = col * 4;
                    let (a0, a1, a2, a3) = (block[o], block[o + 1], block[o + 2], block[o + 3]);
                    block[o] = gf_mul(a0, 0x0e)
                        ^ gf_mul(a1, 0x0b)
                        ^ gf_mul(a2, 0x0d)
                        ^ gf_mul(a3, 0x09);
                    block[o + 1] = gf_mul(a0, 0x09)
                        ^ gf_mul(a1, 0x0e)
                        ^ gf_mul(a2, 0x0b)
                        ^ gf_mul(a3, 0x0d);
                    block[o + 2] = gf_mul(a0, 0x0d)
                        ^ gf_mul(a1, 0x09)
                        ^ gf_mul(a2, 0x0e)
                        ^ gf_mul(a3, 0x0b);
                    block[o + 3] = gf_mul(a0, 0x0b)
                        ^ gf_mul(a1, 0x0d)
                        ^ gf_mul(a2, 0x09)
                        ^ gf_mul(a3, 0x0e);
                }
            }
        }
    }
}

fn xts_gf128_mul_alpha(tweak: &mut [u8; 16]) {
    let mut carry = 0u8;
    for b in tweak.iter_mut() {
        let next_carry = (*b >> 7) & 1;
        *b = (*b << 1) | carry;
        carry = next_carry;
    }
    if carry != 0 {
        tweak[0] ^= 0x87;
    }
}

fn aes256_xts_transform(
    dek: &[u8; 32],
    object_id: u64,
    nonce: &[u8; 12],
    buf: &mut [u8],
    encrypt: bool,
) -> Result<(), KmsError> {
    if buf.is_empty() {
        return Ok(());
    }
    let mut k1_bytes = kdf_derive_32(dek, b"LB-XTS-K1", nonce);
    let mut k2_bytes = kdf_derive_32(dek, b"LB-XTS-K2", nonce);
    let aes_data = Aes256::new(&k1_bytes);
    let aes_tweak = Aes256::new(&k2_bytes);
    zeroize_bytes(&mut k1_bytes);
    zeroize_bytes(&mut k2_bytes);

    let mut tweak = [0u8; 16];
    tweak[0..8].copy_from_slice(&object_id.to_le_bytes());
    tweak[8..16].copy_from_slice(&nonce[0..8]);
    aes_tweak.encrypt_block(&mut tweak);

    let full_blocks = buf.len() / 16;
    let rem = buf.len() % 16;

    if full_blocks == 0 {
        // 少於 16 Bytes 之短標頭／中繼資料以單塊 AES 密鑰流保護
        let mut ks = tweak;
        aes_data.encrypt_block(&mut ks);
        for i in 0..rem {
            buf[i] ^= ks[i];
        }
        zeroize_bytes(&mut ks);
        return Ok(());
    }

    let main_blocks = if rem == 0 { full_blocks } else { full_blocks - 1 };
    for bidx in 0..main_blocks {
        let off = bidx * 16;
        let mut blk = [0u8; 16];
        for i in 0..16 {
            blk[i] = buf[off + i] ^ tweak[i];
        }
        if encrypt {
            aes_data.encrypt_block(&mut blk);
        } else {
            aes_data.decrypt_block(&mut blk);
        }
        for i in 0..16 {
            buf[off + i] = blk[i] ^ tweak[i];
        }
        xts_gf128_mul_alpha(&mut tweak);
    }

    if rem > 0 {
        // IEEE 1619 Ciphertext Stealing (CTS) 處理最後兩塊（16 + rem Bytes）
        let t_prev = tweak;
        let mut t_last = tweak;
        xts_gf128_mul_alpha(&mut t_last);
        let off_m = main_blocks * 16;
        let off_tail = off_m + 16;

        if encrypt {
            let mut blk = [0u8; 16];
            for i in 0..16 {
                blk[i] = buf[off_m + i] ^ t_prev[i];
            }
            aes_data.encrypt_block(&mut blk);
            let mut cc = [0u8; 16];
            for i in 0..16 {
                cc[i] = blk[i] ^ t_prev[i];
            }
            let mut pp = [0u8; 16];
            pp[..rem].copy_from_slice(&buf[off_tail..off_tail + rem]);
            pp[rem..].copy_from_slice(&cc[rem..]);
            for i in 0..16 {
                pp[i] ^= t_last[i];
            }
            aes_data.encrypt_block(&mut pp);
            for i in 0..16 {
                buf[off_m + i] = pp[i] ^ t_last[i];
            }
            buf[off_tail..off_tail + rem].copy_from_slice(&cc[..rem]);
        } else {
            let mut blk = [0u8; 16];
            for i in 0..16 {
                blk[i] = buf[off_m + i] ^ t_last[i];
            }
            aes_data.decrypt_block(&mut blk);
            let mut pp = [0u8; 16];
            for i in 0..16 {
                pp[i] = blk[i] ^ t_last[i];
            }
            let mut cc = [0u8; 16];
            cc[..rem].copy_from_slice(&buf[off_tail..off_tail + rem]);
            cc[rem..].copy_from_slice(&pp[rem..]);
            for i in 0..16 {
                cc[i] ^= t_prev[i];
            }
            aes_data.decrypt_block(&mut cc);
            for i in 0..16 {
                buf[off_m + i] = cc[i] ^ t_prev[i];
            }
            buf[off_tail..off_tail + rem].copy_from_slice(&pp[..rem]);
        }
    }

    zeroize_bytes(&mut tweak);
    Ok(())
}

// =============================================================================
// 3. 內建演算法槽 0x0002：RFC 8439 ChaCha20（適合無硬體加速輕量裝置）
// =============================================================================

#[inline]
fn chacha_qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

pub fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut init = [0u32; 16];
    init[0] = 0x6170_7865;
    init[1] = 0x3320_646e;
    init[2] = 0x7962_2d32;
    init[3] = 0x6b20_6574;
    for i in 0..8 {
        let o = i * 4;
        init[4 + i] = u32::from_le_bytes([key[o], key[o + 1], key[o + 2], key[o + 3]]);
    }
    init[12] = counter;
    for i in 0..3 {
        let o = i * 4;
        init[13 + i] = u32::from_le_bytes([nonce[o], nonce[o + 1], nonce[o + 2], nonce[o + 3]]);
    }

    let mut x = init;
    for _ in 0..10 {
        chacha_qr(&mut x, 0, 4, 8, 12);
        chacha_qr(&mut x, 1, 5, 9, 13);
        chacha_qr(&mut x, 2, 6, 10, 14);
        chacha_qr(&mut x, 3, 7, 11, 15);
        chacha_qr(&mut x, 0, 5, 10, 15);
        chacha_qr(&mut x, 1, 6, 11, 12);
        chacha_qr(&mut x, 2, 7, 8, 13);
        chacha_qr(&mut x, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let w = x[i].wrapping_add(init[i]).to_le_bytes();
        out[i * 4..i * 4 + 4].copy_from_slice(&w);
    }
    out
}

fn chacha20_light_transform(
    dek: &[u8; 32],
    object_id: u64,
    nonce: &[u8; 12],
    buf: &mut [u8],
    _encrypt: bool,
) -> Result<(), KmsError> {
    let mut subkey = kdf_derive_32(dek, b"LB-CHACHA20-KEY", &object_id.to_le_bytes());
    let mut counter = 1u32;
    let mut off = 0usize;
    while off < buf.len() {
        let mut ks = chacha20_block(&subkey, counter, nonce);
        let take = (buf.len() - off).min(64);
        for i in 0..take {
            buf[off + i] ^= ks[i];
        }
        zeroize_bytes(&mut ks);
        off += take;
        counter = counter.wrapping_add(1);
    }
    zeroize_bytes(&mut subkey);
    Ok(())
}

// =============================================================================
// 4. 內建自家預留試驗槽 0x8000（LB-ARX256-CUSTOM0）與 0x8001..=0xFFFF 插件註冊表
// =============================================================================

fn custom_slot0_arx_transform(
    dek: &[u8; 32],
    object_id: u64,
    nonce: &[u8; 12],
    buf: &mut [u8],
    _encrypt: bool,
) -> Result<(), KmsError> {
    let mut info = [0u8; 20];
    info[0..8].copy_from_slice(&object_id.to_le_bytes());
    info[8..20].copy_from_slice(nonce);
    let mut seed = kdf_derive_32(dek, b"LB-CUSTOM-0x8000-ARX", &info);
    let mut s = [0u32; 8];
    for i in 0..8 {
        s[i] = u32::from_le_bytes([seed[i * 4], seed[i * 4 + 1], seed[i * 4 + 2], seed[i * 4 + 3]]);
    }
    zeroize_bytes(&mut seed);

    let mut ctr = 0u32;
    let mut off = 0usize;
    while off < buf.len() {
        let mut st = s;
        st[0] = st[0].wrapping_add(ctr);
        st[7] ^= ctr.rotate_left(13);
        for r in 0..16u32 {
            for i in 0..4 {
                let a = i;
                let b = i + 4;
                st[a] = st[a].wrapping_add(st[b]).wrapping_add(0x9E37_79B9u32.wrapping_mul(r + 1));
                st[b] = (st[b] ^ st[a]).rotate_left(((r + i as u32) % 29) + 1);
            }
            st.rotate_left(1);
        }
        let mut block = [0u8; 32];
        for i in 0..8 {
            block[i * 4..i * 4 + 4].copy_from_slice(&st[i].to_le_bytes());
        }
        let take = (buf.len() - off).min(32);
        for i in 0..take {
            buf[off + i] ^= block[i];
        }
        zeroize_bytes(&mut block);
        off += take;
        ctr = ctr.wrapping_add(1);
    }
    Ok(())
}

/// 執行期可插拔之自家加密演算法函式簽名（0x8000..=0xFFFF）
pub type CustomCipherTransformFn =
    fn(dek: &[u8; 32], object_id: u64, nonce: &[u8; 12], buf: &mut [u8], encrypt: bool) -> Result<(), KmsError>;

#[derive(Copy, Clone)]
pub struct CustomCipherPlugin {
    pub suite_id: CipherSuiteId,
    pub name: &'static str,
    pub transform: CustomCipherTransformFn,
}

/// 可插拔演算法槽位註冊表（同時管理標準槽 0x0001 / 0x0002 與自家擴充槽 0x8000..=0xFFFF）
pub struct CipherSuiteRegistry {
    custom_slots: [Option<CustomCipherPlugin>; MAX_CUSTOM_PLUGINS],
}

impl CipherSuiteRegistry {
    pub const fn new_with_defaults() -> Self {
        let mut slots: [Option<CustomCipherPlugin>; MAX_CUSTOM_PLUGINS] = [None; MAX_CUSTOM_PLUGINS];
        slots[0] = Some(CustomCipherPlugin {
            suite_id: CipherSuiteId::CUSTOM_SLOT_0,
            name: "LB-ARX256-Custom0",
            transform: custom_slot0_arx_transform,
        });
        Self { custom_slots: slots }
    }

    pub fn register_custom_plugin(&mut self, plugin: CustomCipherPlugin) -> Result<(), KmsError> {
        if !plugin.suite_id.is_custom() {
            return Err(KmsError::InvalidArg);
        }
        for slot in self.custom_slots.iter_mut() {
            if let Some(existing) = slot {
                if existing.suite_id == plugin.suite_id {
                    *slot = Some(plugin);
                    return Ok(());
                }
            }
        }
        for slot in self.custom_slots.iter_mut() {
            if slot.is_none() {
                *slot = Some(plugin);
                return Ok(());
            }
        }
        Err(KmsError::SlotFull)
    }

    pub fn is_supported(&self, suite: CipherSuiteId) -> bool {
        if suite == CipherSuiteId::AES_256_XTS || suite == CipherSuiteId::CHACHA20_LIGHT {
            return true;
        }
        self.custom_slots
            .iter()
            .any(|s| matches!(s, Some(p) if p.suite_id == suite))
    }

    pub fn suite_name(&self, suite: CipherSuiteId) -> Option<&'static str> {
        if suite == CipherSuiteId::AES_256_XTS {
            return Some("AES-256-XTS");
        }
        if suite == CipherSuiteId::CHACHA20_LIGHT {
            return Some("ChaCha20-Light");
        }
        for p in self.custom_slots.iter().flatten() {
            if p.suite_id == suite {
                return Some(p.name);
            }
        }
        None
    }

    fn compute_mac(
        dek: &[u8; 32],
        suite: CipherSuiteId,
        key_class: KeyProtectionClass,
        key_epoch: u32,
        object_id: u64,
        nonce: &[u8; 12],
        ciphertext: &[u8],
    ) -> [u8; 32] {
        let mut mac_key = kdf_derive_32(dek, b"LB-KMS-AEAD-MAC", &key_epoch.to_le_bytes());
        let mut h = Blake2s256::new_keyed(&mac_key);
        h.update(&suite.raw().to_le_bytes());
        h.update(&[key_class as u8]);
        h.update(&key_epoch.to_le_bytes());
        h.update(&object_id.to_le_bytes());
        h.update(nonce);
        h.update(&(ciphertext.len() as u64).to_le_bytes());
        h.update(ciphertext);
        let tag = h.finalize();
        zeroize_bytes(&mut mac_key);
        tag
    }

    pub fn seal_in_place(
        &self,
        suite: CipherSuiteId,
        key_class: KeyProtectionClass,
        key_epoch: u32,
        dek: &[u8; 32],
        object_id: u64,
        nonce: &[u8; 12],
        buf: &mut [u8],
    ) -> Result<[u8; TAG_LEN], KmsError> {
        match suite {
            CipherSuiteId::AES_256_XTS => aes256_xts_transform(dek, object_id, nonce, buf, true)?,
            CipherSuiteId::CHACHA20_LIGHT => {
                chacha20_light_transform(dek, object_id, nonce, buf, true)?
            }
            other => {
                let mut found = None;
                for p in self.custom_slots.iter().flatten() {
                    if p.suite_id == other {
                        found = Some(p.transform);
                        break;
                    }
                }
                let f = found.ok_or(KmsError::UnsupportedCipher)?;
                f(dek, object_id, nonce, buf, true)?;
            }
        }
        Ok(Self::compute_mac(dek, suite, key_class, key_epoch, object_id, nonce, buf))
    }

    pub fn open_in_place(
        &self,
        suite: CipherSuiteId,
        key_class: KeyProtectionClass,
        key_epoch: u32,
        dek: &[u8; 32],
        object_id: u64,
        nonce: &[u8; 12],
        buf: &mut [u8],
        expected_tag: &[u8; TAG_LEN],
    ) -> Result<(), KmsError> {
        let calc = Self::compute_mac(dek, suite, key_class, key_epoch, object_id, nonce, buf);
        if !ct_eq_32(&calc, expected_tag) {
            return Err(KmsError::AuthFailed);
        }
        match suite {
            CipherSuiteId::AES_256_XTS => aes256_xts_transform(dek, object_id, nonce, buf, false),
            CipherSuiteId::CHACHA20_LIGHT => {
                chacha20_light_transform(dek, object_id, nonce, buf, false)
            }
            other => {
                let mut found = None;
                for p in self.custom_slots.iter().flatten() {
                    if p.suite_id == other {
                        found = Some(p.transform);
                        break;
                    }
                }
                let f = found.ok_or(KmsError::UnsupportedCipher)?;
                f(dek, object_id, nonce, buf, false)
            }
        }
    }
}

// =============================================================================
// 5. 多硬體金鑰封裝器（Hardware Key Sealer — 支援 TPM / TrustZone / SBI / 自家晶片）
// =============================================================================

/// 落盤之加密金鑰封裝槽（單一主金鑰可同時以多組硬體晶片封裝，熱遷移免重格硬碟）
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SealedKeySlot {
    pub active: bool,
    pub provider: TeeProviderId,
    pub key_epoch: u32,
    pub salt: [u8; 12],
    pub wrapped_key: [u8; 32],
    pub seal_tag: [u8; 32],
}

impl SealedKeySlot {
    pub const fn empty() -> Self {
        Self {
            active: false,
            provider: TeeProviderId::CustomCryptoChip0,
            key_epoch: 0,
            salt: [0u8; 12],
            wrapped_key: [0u8; 32],
            seal_tag: [0u8; 32],
        }
    }
}

/// 硬體安全晶片（或透過 `sys_tee_invoke` 轉發之安全飛地）抽象後端
pub trait KeySealerBackend {
    fn supports_provider(&self, provider: TeeProviderId) -> bool;
    fn derive_hw_kek(&self, provider: TeeProviderId, epoch: u32) -> Result<[u8; 32], KmsError>;
}

/// 跨 6 架構通用之軟體模擬 TEE / 安全協處理器後端（可由核心 `sys_tee_invoke` 接管）
#[derive(Copy, Clone)]
pub struct SimulatedTeeSealer {
    supported_mask: u16,
    device_root_secret: [u8; 32],
}

impl SimulatedTeeSealer {
    pub const fn new_all_slots(device_root_secret: [u8; 32]) -> Self {
        Self {
            supported_mask: 0b1111,
            device_root_secret,
        }
    }

    pub const fn with_supported_mask(mut self, mask: u16) -> Self {
        self.supported_mask = mask;
        self
    }

    pub const fn provider_bit(provider: TeeProviderId) -> u16 {
        match provider {
            TeeProviderId::DiscreteTpm2 => 1 << 0,
            TeeProviderId::ArmTrustZoneSmc => 1 << 1,
            TeeProviderId::RiscvSbiTee => 1 << 2,
            TeeProviderId::CustomCryptoChip0 => 1 << 3,
        }
    }

    pub const fn slot_index(provider: TeeProviderId) -> usize {
        match provider {
            TeeProviderId::DiscreteTpm2 => 0,
            TeeProviderId::ArmTrustZoneSmc => 1,
            TeeProviderId::RiscvSbiTee => 2,
            TeeProviderId::CustomCryptoChip0 => 3,
        }
    }
}

impl KeySealerBackend for SimulatedTeeSealer {
    fn supports_provider(&self, provider: TeeProviderId) -> bool {
        (self.supported_mask & Self::provider_bit(provider)) != 0
    }

    fn derive_hw_kek(&self, provider: TeeProviderId, epoch: u32) -> Result<[u8; 32], KmsError> {
        if !self.supports_provider(provider) {
            return Err(KmsError::UnsupportedTee);
        }
        let mut info = [0u8; 6];
        info[0..2].copy_from_slice(&(provider as u16).to_le_bytes());
        info[2..6].copy_from_slice(&epoch.to_le_bytes());
        Ok(kdf_derive_32(&self.device_root_secret, b"LB-TEE-HW-KEK", &info))
    }
}

fn combine_kek_with_credential(hw_kek: &[u8; 32], credential: &[u8], salt: &[u8; 12]) -> [u8; 32] {
    let mut h = Blake2s256::new_keyed(hw_kek);
    h.update(b"LB-SEAL-CRED-KDF");
    h.update(salt);
    h.update(credential);
    h.finalize()
}

pub fn seal_dek_into_slot<B: KeySealerBackend>(
    backend: &B,
    provider: TeeProviderId,
    key_epoch: u32,
    salt: [u8; 12],
    credential: &[u8],
    dek: &SecretKey32,
) -> Result<SealedKeySlot, KmsError> {
    let dek_bytes = dek.as_bytes().ok_or(KmsError::VaultLocked)?;
    let mut hw_kek = backend.derive_hw_kek(provider, key_epoch)?;
    let mut wrap_key = combine_kek_with_credential(&hw_kek, credential, &salt);
    let mut pad = kdf_derive_32(&wrap_key, b"LB-SEAL-PAD", &salt);
    let mut wrapped_key = [0u8; 32];
    for i in 0..32 {
        wrapped_key[i] = dek_bytes[i] ^ pad[i];
    }
    let mut mac = Blake2s256::new_keyed(&wrap_key);
    mac.update(&(provider as u16).to_le_bytes());
    mac.update(&key_epoch.to_le_bytes());
    mac.update(&salt);
    mac.update(&wrapped_key);
    let seal_tag = mac.finalize();

    zeroize_bytes(&mut hw_kek);
    zeroize_bytes(&mut wrap_key);
    zeroize_bytes(&mut pad);

    Ok(SealedKeySlot {
        active: true,
        provider,
        key_epoch,
        salt,
        wrapped_key,
        seal_tag,
    })
}

pub fn unseal_dek_from_slot<B: KeySealerBackend>(
    backend: &B,
    slot: &SealedKeySlot,
    credential: &[u8],
) -> Result<SecretKey32, KmsError> {
    if !slot.active {
        return Err(KmsError::SealCorrupt);
    }
    let mut hw_kek = backend.derive_hw_kek(slot.provider, slot.key_epoch)?;
    let mut wrap_key = combine_kek_with_credential(&hw_kek, credential, &slot.salt);
    let mut mac = Blake2s256::new_keyed(&wrap_key);
    mac.update(&(slot.provider as u16).to_le_bytes());
    mac.update(&slot.key_epoch.to_le_bytes());
    mac.update(&slot.salt);
    mac.update(&slot.wrapped_key);
    let expected_tag = mac.finalize();

    if !ct_eq_32(&expected_tag, &slot.seal_tag) {
        zeroize_bytes(&mut hw_kek);
        zeroize_bytes(&mut wrap_key);
        return Err(KmsError::AuthFailed);
    }

    let mut pad = kdf_derive_32(&wrap_key, b"LB-SEAL-PAD", &slot.salt);
    let mut dek = [0u8; 32];
    for i in 0..32 {
        dek[i] = slot.wrapped_key[i] ^ pad[i];
    }
    zeroize_bytes(&mut hw_kek);
    zeroize_bytes(&mut wrap_key);
    zeroize_bytes(&mut pad);

    let secret = SecretKey32::from_bytes(dek);
    zeroize_bytes(&mut dek);
    Ok(secret)
}

// =============================================================================
// 6. KmsEngine：分級 DEK（System / PersonalSecret）+ 鎖屏即抹除 + RPC 分發器
// =============================================================================

pub const MAX_CONCURRENT_VAULT_SLOTS: usize = 16;

/// 多用戶並行個人金鑰槽（按 `principal_id` 隔離 DEK、慣用加密演算法與活躍會話引用計數）
pub struct ConcurrentAccountVaultSlot {
    active: bool,
    principal_id: [u8; 16],
    session_refcount: u16,
    preferred_cipher: CipherSuiteId,
    dek: SecretKey32,
}

impl ConcurrentAccountVaultSlot {
    fn new_locked() -> Self {
        let mut dek = SecretKey32::from_bytes([0u8; KEY_LEN]);
        dek.zeroize();
        Self {
            active: false,
            principal_id: [0u8; 16],
            session_refcount: 0,
            preferred_cipher: CipherSuiteId::AES_256_XTS,
            dek,
        }
    }

    fn zeroize_slot(&mut self) -> bool {
        let was_valid = self.active || self.dek.is_valid();
        self.dek.zeroize();
        self.active = false;
        self.session_refcount = 0;
        self.principal_id = [0u8; 16];
        was_valid
    }
}

pub struct KmsEngine {
    registry: CipherSuiteRegistry,
    active_cipher: CipherSuiteId,
    active_provider: TeeProviderId,
    key_epoch: u32,
    active_principal_id: [u8; 16],
    foreground_locked: bool,
    system_dek: SecretKey32,
    vault_slots: [ConcurrentAccountVaultSlot; MAX_CONCURRENT_VAULT_SLOTS],
    system_slots: [SealedKeySlot; MAX_KEY_SLOTS],
    personal_slots: [SealedKeySlot; MAX_KEY_SLOTS],
    requests_served: u32,
    lock_zeroize_count: u32,
}

impl KmsEngine {
    pub fn new_initialized<B: KeySealerBackend>(
        backend: &B,
        initial_provider: TeeProviderId,
        system_dek_seed: [u8; 32],
        personal_dek_seed: [u8; 32],
        initial_personal_credential: &[u8],
    ) -> Result<Self, KmsError> {
        let system_dek = SecretKey32::from_bytes(system_dek_seed);
        let personal_dek = SecretKey32::from_bytes(personal_dek_seed);
        let idx = SimulatedTeeSealer::slot_index(initial_provider);
        let mut system_slots = [SealedKeySlot::empty(); MAX_KEY_SLOTS];
        let mut personal_slots = [SealedKeySlot::empty(); MAX_KEY_SLOTS];

        system_slots[idx] = seal_dek_into_slot(
            backend,
            initial_provider,
            1,
            *b"LB-SYS-SALT1",
            b"",
            &system_dek,
        )?;
        personal_slots[idx] = seal_dek_into_slot(
            backend,
            initial_provider,
            1,
            *b"LB-PER-SALT1",
            initial_personal_credential,
            &personal_dek,
        )?;

        let mut vault_slots: [ConcurrentAccountVaultSlot; MAX_CONCURRENT_VAULT_SLOTS] =
            core::array::from_fn(|_| ConcurrentAccountVaultSlot::new_locked());
        vault_slots[0] = ConcurrentAccountVaultSlot {
            active: true,
            principal_id: ADMIN_PRINCIPAL_ID,
            session_refcount: 1,
            preferred_cipher: CipherSuiteId::AES_256_XTS,
            dek: personal_dek,
        };

        Ok(Self {
            registry: CipherSuiteRegistry::new_with_defaults(),
            active_cipher: CipherSuiteId::AES_256_XTS,
            active_provider: initial_provider,
            key_epoch: 1,
            active_principal_id: ADMIN_PRINCIPAL_ID,
            foreground_locked: false,
            system_dek,
            vault_slots,
            system_slots,
            personal_slots,
            requests_served: 0,
            lock_zeroize_count: 0,
        })
    }

    pub fn registry_mut(&mut self) -> &mut CipherSuiteRegistry {
        &mut self.registry
    }

    pub const fn active_cipher(&self) -> CipherSuiteId {
        self.active_cipher
    }

    pub const fn active_provider(&self) -> TeeProviderId {
        self.active_provider
    }

    pub const fn key_epoch(&self) -> u32 {
        self.key_epoch
    }

    const fn const_pid_eq(a: &[u8; 16], b: &[u8; 16]) -> bool {
        let mut i = 0usize;
        while i < 16 {
            if a[i] != b[i] {
                return false;
            }
            i += 1;
        }
        true
    }

    fn find_vault_slot_index(&self, principal_id: &[u8; 16]) -> Option<usize> {
        self.vault_slots
            .iter()
            .position(|s| s.active && &s.principal_id == principal_id)
    }

    pub fn unlocked_vault_slot_count(&self) -> usize {
        self.vault_slots
            .iter()
            .filter(|s| s.active && s.dek.is_valid() && s.session_refcount > 0)
            .count()
    }

    pub fn is_principal_vault_unlocked(&self, principal_id: &[u8; 16]) -> bool {
        self.find_vault_slot_index(principal_id)
            .map(|i| self.vault_slots[i].dek.is_valid() && self.vault_slots[i].session_refcount > 0)
            .unwrap_or(false)
    }

    pub fn principal_session_refcount(&self, principal_id: &[u8; 16]) -> u16 {
        self.find_vault_slot_index(principal_id)
            .map(|i| self.vault_slots[i].session_refcount)
            .unwrap_or(0)
    }

    pub const fn is_personal_unlocked(&self) -> bool {
        if self.foreground_locked {
            return false;
        }
        let mut i = 0usize;
        while i < MAX_CONCURRENT_VAULT_SLOTS {
            if self.vault_slots[i].active
                && Self::const_pid_eq(&self.vault_slots[i].principal_id, &self.active_principal_id)
            {
                return self.vault_slots[i].dek.is_valid();
            }
            i += 1;
        }
        false
    }

    pub const fn lock_zeroize_count(&self) -> u32 {
        self.lock_zeroize_count
    }

    pub fn personal_dek_audit_bytes(&self) -> &[u8; KEY_LEN] {
        static ZERO_AUDIT_KEY: [u8; KEY_LEN] = [0u8; KEY_LEN];
        if self.foreground_locked {
            return &ZERO_AUDIT_KEY;
        }
        if let Some(idx) = self.find_vault_slot_index(&self.active_principal_id) {
            return self.vault_slots[idx].dek.raw_bytes_for_zeroize_audit();
        }
        &ZERO_AUDIT_KEY
    }

    pub fn principal_dek_audit_bytes(&self, principal_id: &[u8; 16]) -> &[u8; KEY_LEN] {
        static ZERO_AUDIT_KEY: [u8; KEY_LEN] = [0u8; KEY_LEN];
        if let Some(idx) = self.find_vault_slot_index(principal_id) {
            return self.vault_slots[idx].dek.raw_bytes_for_zeroize_audit();
        }
        &ZERO_AUDIT_KEY
    }

    pub fn active_slot_mask(&self) -> u16 {
        let mut mask = 0u16;
        for (i, s) in self.system_slots.iter().enumerate() {
            if s.active {
                mask |= 1u16 << i;
            }
        }
        mask
    }

    pub fn set_active_cipher(&mut self, suite: CipherSuiteId) -> Result<(), KmsError> {
        if !self.registry.is_supported(suite) {
            return Err(KmsError::UnsupportedCipher);
        }
        self.active_cipher = suite;
        let fg_pid = self.active_principal_id;
        if let Some(idx) = self.find_vault_slot_index(&fg_pid) {
            self.vault_slots[idx].preferred_cipher = suite;
        }
        Ok(())
    }

    pub fn set_principal_cipher(
        &mut self,
        principal_id: &[u8; 16],
        suite: CipherSuiteId,
    ) -> Result<(), KmsError> {
        if !self.registry.is_supported(suite) {
            return Err(KmsError::UnsupportedCipher);
        }
        if let Some(idx) = self.find_vault_slot_index(principal_id) {
            self.vault_slots[idx].preferred_cipher = suite;
        }
        if principal_id == &self.active_principal_id && !self.foreground_locked {
            self.active_cipher = suite;
        }
        Ok(())
    }

    /// 釋放指定帳戶之單一會話引用；當該帳戶活躍會話歸零時，立即覆寫清零其 RAM DEK（絕不影響其他並發用戶槽位）
    pub fn release_account_session_ex(&mut self, principal_id: [u8; 16], lock_foreground: bool) {
        let target = if principal_id == [0u8; 16] {
            self.active_principal_id
        } else {
            principal_id
        };
        if lock_foreground && target == self.active_principal_id {
            self.foreground_locked = true;
        }
        if let Some(idx) = self.find_vault_slot_index(&target) {
            if self.vault_slots[idx].session_refcount > 1 {
                self.vault_slots[idx].session_refcount -= 1;
            } else {
                if self.vault_slots[idx].zeroize_slot() {
                    self.lock_zeroize_count = self.lock_zeroize_count.saturating_add(1);
                }
                if target == self.active_principal_id {
                    self.foreground_locked = true;
                }
            }
        } else if target == self.active_principal_id {
            self.foreground_locked = true;
        }
    }

    pub fn release_account_session(&mut self, principal_id: [u8; 16]) {
        self.release_account_session_ex(principal_id, false);
    }

    /// 緊急全域上鎖（MDM 鎖機／服務崩潰前清理）：將全部並發個人金鑰槽一次清零
    pub fn lock_all_personal_vaults(&mut self) {
        let mut any = false;
        for slot in &mut self.vault_slots {
            if slot.zeroize_slot() {
                any = true;
            }
        }
        self.foreground_locked = true;
        if any {
            self.lock_zeroize_count = self.lock_zeroize_count.saturating_add(1);
        }
    }

    /// 鎖屏（F12 / 單機鎖定）：釋放當前前景帳戶會話（若無背景 Server 會話並存則即刻清零 DEK，其他用戶並發槽位保持在線）
    pub fn lock_personal_vault(&mut self) {
        self.foreground_locked = true;
        let fg = self.active_principal_id;
        if let Some(idx) = self.find_vault_slot_index(&fg) {
            if self.vault_slots[idx].session_refcount <= 1 {
                let _ = self.vault_slots[idx].zeroize_slot();
                self.lock_zeroize_count = self.lock_zeroize_count.saturating_add(1);
            } else {
                self.vault_slots[idx].session_refcount -= 1;
            }
        } else {
            self.lock_zeroize_count = self.lock_zeroize_count.saturating_add(1);
        }
    }

    fn upsert_unlocked_vault_slot(
        &mut self,
        principal_id: [u8; 16],
        unsealed: SecretKey32,
        default_cipher: CipherSuiteId,
        increment_ref: bool,
    ) -> Result<usize, KmsError> {
        let valid_cipher = if self.registry.is_supported(default_cipher) {
            default_cipher
        } else {
            CipherSuiteId::AES_256_XTS
        };
        if let Some(idx) = self.find_vault_slot_index(&principal_id) {
            self.vault_slots[idx].dek = unsealed;
            if increment_ref {
                self.vault_slots[idx].session_refcount =
                    self.vault_slots[idx].session_refcount.saturating_add(1).max(1);
            } else if self.vault_slots[idx].session_refcount == 0 {
                self.vault_slots[idx].session_refcount = 1;
            }
            return Ok(idx);
        }
        let free_idx = self
            .vault_slots
            .iter()
            .position(|s| !s.active)
            .ok_or(KmsError::SlotFull)?;
        self.vault_slots[free_idx] = ConcurrentAccountVaultSlot {
            active: true,
            principal_id,
            session_refcount: 1,
            preferred_cipher: valid_cipher,
            dek: unsealed,
        };
        Ok(free_idx)
    }

    /// 解鎖驗證：通過當前硬體 KeySealer 槽位驗證憑證並重新載入前景帳戶個人機密層 DEK
    pub fn unlock_personal_vault<B: KeySealerBackend>(
        &mut self,
        backend: &B,
        credential: &[u8],
    ) -> Result<(), KmsError> {
        let idx = SimulatedTeeSealer::slot_index(self.active_provider);
        let slot = &self.personal_slots[idx];
        let unsealed = unseal_dek_from_slot(backend, slot, credential)?;
        let fg = self.active_principal_id;
        let cur_cipher = self.active_cipher;
        let _ = self.upsert_unlocked_vault_slot(fg, unsealed, cur_cipher, true)?;
        self.foreground_locked = false;
        Ok(())
    }

    /// 免重格硬碟熱遷移金鑰封裝槽（例如由 TPM 2.0 遷移至 CustomCryptoChip0 自家晶片）
    pub fn migrate_sealer_slot<B: KeySealerBackend>(
        &mut self,
        backend: &B,
        target_provider: TeeProviderId,
        personal_credential: &[u8],
    ) -> Result<(), KmsError> {
        if !backend.supports_provider(target_provider) {
            return Err(KmsError::UnsupportedTee);
        }
        let fg_idx = self
            .find_vault_slot_index(&self.active_principal_id)
            .filter(|&i| !self.foreground_locked && self.vault_slots[i].dek.is_valid())
            .ok_or(KmsError::VaultLocked)?;
        let dst_idx = SimulatedTeeSealer::slot_index(target_provider);
        let mut sys_salt = *b"LB-SYS-SALT0";
        sys_salt[11] = b'0' + (dst_idx as u8);
        let mut per_salt = *b"LB-PER-SALT0";
        per_salt[11] = b'0' + (dst_idx as u8);

        self.system_slots[dst_idx] = seal_dek_into_slot(
            backend,
            target_provider,
            self.key_epoch,
            sys_salt,
            b"",
            &self.system_dek,
        )?;
        self.personal_slots[dst_idx] = seal_dek_into_slot(
            backend,
            target_provider,
            self.key_epoch,
            per_salt,
            personal_credential,
            &self.vault_slots[fg_idx].dek,
        )?;
        self.active_provider = target_provider;
        Ok(())
    }

    /// 輪換硬體 KEK 世代（重新封裝所有活躍槽位）
    pub fn rotate_kek<B: KeySealerBackend>(
        &mut self,
        backend: &B,
        personal_credential: &[u8],
    ) -> Result<u32, KmsError> {
        let fg_idx = self
            .find_vault_slot_index(&self.active_principal_id)
            .filter(|&i| !self.foreground_locked && self.vault_slots[i].dek.is_valid())
            .ok_or(KmsError::VaultLocked)?;
        let next_epoch = self.key_epoch.saturating_add(1);
        for idx in 0..MAX_KEY_SLOTS {
            if self.system_slots[idx].active {
                let p = self.system_slots[idx].provider;
                let s = self.system_slots[idx].salt;
                self.system_slots[idx] =
                    seal_dek_into_slot(backend, p, next_epoch, s, b"", &self.system_dek)?;
            }
            if self.personal_slots[idx].active {
                let p = self.personal_slots[idx].provider;
                let s = self.personal_slots[idx].salt;
                self.personal_slots[idx] = seal_dek_into_slot(
                    backend,
                    p,
                    next_epoch,
                    s,
                    personal_credential,
                    &self.vault_slots[fg_idx].dek,
                )?;
            }
        }
        self.key_epoch = next_epoch;
        Ok(next_epoch)
    }

    fn key_for_class(&self, class: KeyProtectionClass) -> Result<&[u8; 32], KmsError> {
        self.key_and_cipher_for(class, None).map(|(dek, _)| dek)
    }

    fn key_and_cipher_for(
        &self,
        class: KeyProtectionClass,
        principal_override: Option<&[u8; 16]>,
    ) -> Result<(&[u8; 32], CipherSuiteId), KmsError> {
        match class {
            KeyProtectionClass::System => Ok((
                self.system_dek.as_bytes().ok_or(KmsError::VaultLocked)?,
                self.active_cipher,
            )),
            KeyProtectionClass::PersonalSecret => {
                let target_pid = match principal_override {
                    Some(pid) if *pid != [0u8; 16] => *pid,
                    _ => {
                        if self.foreground_locked {
                            return Err(KmsError::VaultLocked);
                        }
                        self.active_principal_id
                    }
                };
                let idx = self
                    .find_vault_slot_index(&target_pid)
                    .ok_or(KmsError::VaultLocked)?;
                let slot = &self.vault_slots[idx];
                if slot.session_refcount == 0 {
                    return Err(KmsError::VaultLocked);
                }
                let dek = slot.dek.as_bytes().ok_or(KmsError::VaultLocked)?;
                Ok((dek, slot.preferred_cipher))
            }
        }
    }

    pub fn seal_block_for_principal(
        &self,
        principal_id: Option<&[u8; 16]>,
        class: KeyProtectionClass,
        suite_override: Option<CipherSuiteId>,
        object_id: u64,
        nonce: &[u8; 12],
        buf: &mut [u8],
    ) -> Result<[u8; TAG_LEN], KmsError> {
        let (dek, slot_cipher) = self.key_and_cipher_for(class, principal_id)?;
        let suite = suite_override.unwrap_or(slot_cipher);
        self.registry
            .seal_in_place(suite, class, self.key_epoch, dek, object_id, nonce, buf)
    }

    pub fn open_block_for_principal(
        &self,
        principal_id: Option<&[u8; 16]>,
        class: KeyProtectionClass,
        suite_override: Option<CipherSuiteId>,
        object_id: u64,
        nonce: &[u8; 12],
        buf: &mut [u8],
        expected_tag: &[u8; TAG_LEN],
    ) -> Result<(), KmsError> {
        let (dek, slot_cipher) = self.key_and_cipher_for(class, principal_id)?;
        let suite = suite_override.unwrap_or(slot_cipher);
        self.registry.open_in_place(
            suite,
            class,
            self.key_epoch,
            dek,
            object_id,
            nonce,
            buf,
            expected_tag,
        )
    }

    pub fn seal_block(
        &self,
        class: KeyProtectionClass,
        suite_override: Option<CipherSuiteId>,
        object_id: u64,
        nonce: &[u8; 12],
        buf: &mut [u8],
    ) -> Result<[u8; TAG_LEN], KmsError> {
        self.seal_block_for_principal(None, class, suite_override, object_id, nonce, buf)
    }

    pub fn open_block(
        &self,
        class: KeyProtectionClass,
        suite_override: Option<CipherSuiteId>,
        object_id: u64,
        nonce: &[u8; 12],
        buf: &mut [u8],
        expected_tag: &[u8; TAG_LEN],
    ) -> Result<(), KmsError> {
        self.open_block_for_principal(
            None,
            class,
            suite_override,
            object_id,
            nonce,
            buf,
            expected_tag,
        )
    }

    /// 派生磁碟卷金鑰（將於 Step 25B 取代核心靜態 `DEFAULT_DISK_VOLUME_KEY`）
    pub fn derive_volume_key(&self, label: &[u8]) -> Result<[u8; 32], KmsError> {
        let dek = self.key_for_class(KeyProtectionClass::System)?;
        Ok(kdf_derive_32(dek, b"LB-VOLUME-KEY-DERIVE", label))
    }

    pub const fn active_principal_id(&self) -> [u8; 16] {
        self.active_principal_id
    }

    /// 為新建立帳戶（Local / AD-LDAP / SSO）產生專屬個人 DEK 並封裝成多因子信封組
    pub fn provision_account_bundle<B: KeySealerBackend>(
        &self,
        backend: &B,
        principal_id: &[u8; 16],
        primary_credential: &[u8],
        recovery_credential: Option<&[u8]>,
        entropy_nonce: &[u8; 12],
    ) -> Result<AccountKeyBundle, KmsError> {
        let sys_bytes = self.key_for_class(KeyProtectionClass::System)?;
        let mut info = [0u8; 28];
        info[0..16].copy_from_slice(principal_id);
        info[16..28].copy_from_slice(entropy_nonce);
        let mut raw_dek = kdf_derive_32(sys_bytes, b"LB-ACCOUNT-PERSONAL-DEK", &info);
        let acc_dek = SecretKey32::from_bytes(raw_dek);
        zeroize_bytes(&mut raw_dek);

        let mut bundle = AccountKeyBundle::empty();
        let mut salt0 = *entropy_nonce;
        salt0[0] ^= 0xA1;
        *bundle.slot_mut(EnvelopeFactorKind::PrimaryAuth) = seal_dek_into_slot(
            backend,
            self.active_provider,
            self.key_epoch,
            salt0,
            primary_credential,
            &acc_dek,
        )?;

        if let Some(rec_cred) = recovery_credential {
            let mut salt2 = *entropy_nonce;
            salt2[0] ^= 0xC3;
            *bundle.slot_mut(EnvelopeFactorKind::RecoveryKey) = seal_dek_into_slot(
                backend,
                self.active_provider,
                self.key_epoch,
                salt2,
                rec_cred,
                &acc_dek,
            )?;
        }
        Ok(bundle)
    }

    /// 免重加密檔案之憑證重綁／附加（支援修改密碼、更新 AD 離線快取、或綁定 Liberate ID）
    #[allow(clippy::too_many_arguments)]
    pub fn rebind_account_factor<B: KeySealerBackend>(
        &self,
        backend: &B,
        bundle: &mut AccountKeyBundle,
        unlock_factor: EnvelopeFactorKind,
        current_credential: &[u8],
        target_factor: EnvelopeFactorKind,
        new_credential: &[u8],
        new_salt: [u8; 12],
    ) -> Result<(), KmsError> {
        let src_slot = bundle.slot(unlock_factor);
        let acc_dek = unseal_dek_from_slot(backend, src_slot, current_credential)?;
        let resealed = seal_dek_into_slot(
            backend,
            self.active_provider,
            self.key_epoch,
            new_salt,
            new_credential,
            &acc_dek,
        )?;
        *bundle.slot_mut(target_factor) = resealed;
        Ok(())
    }

    /// 多用戶並行會話解封：支援前景切換（保留其他並發會話金鑰槽）或背景 Server／TTY 並發登入
    pub fn activate_concurrent_account_session<B: KeySealerBackend>(
        &mut self,
        backend: &B,
        principal_id: [u8; 16],
        slot: &SealedKeySlot,
        credential: &[u8],
        preferred_cipher: CipherSuiteId,
        switch_foreground: bool,
    ) -> Result<(), KmsError> {
        let unsealed = unseal_dek_from_slot(backend, slot, credential)?;
        let slot_idx =
            self.upsert_unlocked_vault_slot(principal_id, unsealed, preferred_cipher, true)?;
        if self.registry.is_supported(preferred_cipher) {
            self.vault_slots[slot_idx].preferred_cipher = preferred_cipher;
        }
        if switch_foreground {
            self.active_principal_id = principal_id;
            self.foreground_locked = false;
            self.active_cipher = self.vault_slots[slot_idx].preferred_cipher;
        }
        Ok(())
    }

    /// 傳統單會話切換／重驗憑證（不重複累加已存在槽位的引用計數）
    pub fn activate_account_session<B: KeySealerBackend>(
        &mut self,
        backend: &B,
        principal_id: [u8; 16],
        slot: &SealedKeySlot,
        credential: &[u8],
    ) -> Result<(), KmsError> {
        let unsealed = unseal_dek_from_slot(backend, slot, credential)?;
        let prev_fg = self.active_principal_id;
        if prev_fg != principal_id {
            if let Some(old_idx) = self.find_vault_slot_index(&prev_fg) {
                if self.vault_slots[old_idx].session_refcount <= 1 {
                    let _ = self.vault_slots[old_idx].zeroize_slot();
                }
            }
        }
        let cur_cipher = self.active_cipher;
        let slot_idx =
            self.upsert_unlocked_vault_slot(principal_id, unsealed, cur_cipher, false)?;
        self.active_principal_id = principal_id;
        self.foreground_locked = false;
        self.active_cipher = self.vault_slots[slot_idx].preferred_cipher;
        Ok(())
    }

    /// 處理來自 `USER_KMS_RPC_SHM_VADDR` 共享視窗之單筆 RPC（供 Step 25B `sys-kmsd` 直接複用）
    pub fn handle_rpc<B: KeySealerBackend>(&mut self, backend: &B, rpc_shm: &mut [u8]) -> bool {
        let Some(req) = KmsRpcHeader::read_from_shm(rpc_shm) else {
            return false;
        };
        let Some(op) = KmsRpcOp::from_u16(req.op) else {
            let mut resp = req;
            resp.status = KMS_RPC_ERR_BAD_PROTOCOL;
            return resp.write_to_shm(rpc_shm);
        };

        self.requests_served = self.requests_served.saturating_add(1);
        let mut resp = req;
        resp.status = KMS_RPC_OK;

        let data_win = &mut rpc_shm[USER_KMS_RPC_HEADER_BYTES..];
        let in_len = (req.data_len as usize).min(USER_KMS_RPC_MAX_DATA).min(data_win.len());

        let op_res: Result<(), KmsError> = match op {
            KmsRpcOp::Ping | KmsRpcOp::GetStatus => {
                resp.data_len = 0;
                Ok(())
            }
            KmsRpcOp::SetCipherSuite => {
                if req.principal_id != [0u8; 16] {
                    self.set_principal_cipher(&req.principal_id, CipherSuiteId(req.cipher_suite))
                } else {
                    self.set_active_cipher(CipherSuiteId(req.cipher_suite))
                }
            }
            KmsRpcOp::SealBlock => match KeyProtectionClass::from_u8(req.key_class) {
                Some(cls) => {
                    let suite = if req.cipher_suite == 0 {
                        None
                    } else {
                        Some(CipherSuiteId(req.cipher_suite))
                    };
                    let pid_opt = if req.principal_id == [0u8; 16] {
                        None
                    } else {
                        Some(&req.principal_id)
                    };
                    match self.seal_block_for_principal(
                        pid_opt,
                        cls,
                        suite,
                        req.object_id,
                        &req.nonce,
                        &mut data_win[..in_len],
                    ) {
                        Ok(tag) => {
                            resp.auth_tag = tag;
                            resp.data_len = in_len as u32;
                            Ok(())
                        }
                        Err(e) => Err(e),
                    }
                }
                None => Err(KmsError::InvalidArg),
            },
            KmsRpcOp::OpenBlock => match KeyProtectionClass::from_u8(req.key_class) {
                Some(cls) => {
                    let suite = if req.cipher_suite == 0 {
                        None
                    } else {
                        Some(CipherSuiteId(req.cipher_suite))
                    };
                    let pid_opt = if req.principal_id == [0u8; 16] {
                        None
                    } else {
                        Some(&req.principal_id)
                    };
                    self.open_block_for_principal(
                        pid_opt,
                        cls,
                        suite,
                        req.object_id,
                        &req.nonce,
                        &mut data_win[..in_len],
                        &req.auth_tag,
                    )
                    .map(|()| {
                        resp.data_len = in_len as u32;
                    })
                }
                None => Err(KmsError::InvalidArg),
            },
            KmsRpcOp::LockPersonalVault => {
                self.lock_personal_vault();
                resp.data_len = 0;
                Ok(())
            }
            KmsRpcOp::UnlockPersonalVault => {
                let mut cred = [0u8; 64];
                let clen = in_len.min(64);
                cred[..clen].copy_from_slice(&data_win[..clen]);
                // 讀取完憑證即刻清零 SHM 內的明文憑證
                zeroize_bytes(&mut data_win[..in_len]);
                let r = self.unlock_personal_vault(backend, &cred[..clen]);
                zeroize_bytes(&mut cred);
                resp.data_len = 0;
                r
            }
            KmsRpcOp::MigrateSealerSlot => match tee_provider_from_u16(req.tee_provider) {
                Some(target) => {
                    let mut cred = [0u8; 64];
                    let clen = in_len.min(64);
                    cred[..clen].copy_from_slice(&data_win[..clen]);
                    zeroize_bytes(&mut data_win[..in_len]);
                    let r = self.migrate_sealer_slot(backend, target, &cred[..clen]);
                    zeroize_bytes(&mut cred);
                    resp.data_len = 0;
                    r
                }
                None => Err(KmsError::UnsupportedTee),
            },
            KmsRpcOp::RotateKek => {
                let mut cred = [0u8; 64];
                let clen = in_len.min(64);
                cred[..clen].copy_from_slice(&data_win[..clen]);
                zeroize_bytes(&mut data_win[..in_len]);
                let r = self.rotate_kek(backend, &cred[..clen]).map(|_| ());
                zeroize_bytes(&mut cred);
                resp.data_len = 0;
                r
            }
            KmsRpcOp::DeriveVolumeKey => {
                if data_win.len() < KEY_LEN {
                    Err(KmsError::BufferTooSmall)
                } else {
                    let mut lbl = [0u8; 64];
                    let llen = in_len.min(64);
                    lbl[..llen].copy_from_slice(&data_win[..llen]);
                    match self.derive_volume_key(&lbl[..llen]) {
                        Ok(vk) => {
                            data_win[..KEY_LEN].copy_from_slice(&vk);
                            resp.data_len = KEY_LEN as u32;
                            Ok(())
                        }
                        Err(e) => Err(e),
                    }
                }
            }
            KmsRpcOp::SealAccountBundle => {
                if in_len < 132 || data_win.len() < ACCOUNT_KEY_BUNDLE_WIRE_BYTES {
                    Err(KmsError::BufferTooSmall)
                } else {
                    let plen = (data_win[0] as usize).min(64);
                    let rlen = (data_win[1] as usize).min(64);
                    let has_rec = data_win[2] != 0;
                    let mut pcred = [0u8; 64];
                    let mut rcred = [0u8; 64];
                    pcred[..plen].copy_from_slice(&data_win[4..4 + plen]);
                    rcred[..rlen].copy_from_slice(&data_win[68..68 + rlen]);
                    zeroize_bytes(&mut data_win[..132]);
                    let rec_opt = if has_rec { Some(&rcred[..rlen]) } else { None };
                    let res = self.provision_account_bundle(
                        backend,
                        &req.principal_id,
                        &pcred[..plen],
                        rec_opt,
                        &req.nonce,
                    );
                    zeroize_bytes(&mut pcred);
                    zeroize_bytes(&mut rcred);
                    match res {
                        Ok(bundle) => {
                            let _ = bundle.encode_wire(&mut data_win[..ACCOUNT_KEY_BUNDLE_WIRE_BYTES]);
                            resp.data_len = ACCOUNT_KEY_BUNDLE_WIRE_BYTES as u32;
                            Ok(())
                        }
                        Err(e) => Err(e),
                    }
                }
            }
            KmsRpcOp::ActivateAccountSession => {
                if in_len < 68 + SEALED_SLOT_WIRE_BYTES {
                    Err(KmsError::BufferTooSmall)
                } else {
                    let clen = (data_win[0] as usize).min(64);
                    let mut cred = [0u8; 64];
                    cred[..clen].copy_from_slice(&data_win[4..4 + clen]);
                    let slot_opt =
                        decode_sealed_slot_wire(&data_win[68..68 + SEALED_SLOT_WIRE_BYTES]);
                    zeroize_bytes(&mut data_win[..68]);
                    let req_suite = if req.cipher_suite == 0 {
                        CipherSuiteId::AES_256_XTS
                    } else {
                        CipherSuiteId(req.cipher_suite)
                    };
                    let res = match slot_opt {
                        Some(slot) => match req.envelope_factor {
                            abi::ipc_proto::KMS_SESSION_MODE_FG_CONCURRENT => {
                                self.activate_concurrent_account_session(
                                    backend,
                                    req.principal_id,
                                    &slot,
                                    &cred[..clen],
                                    req_suite,
                                    true,
                                )
                            }
                            abi::ipc_proto::KMS_SESSION_MODE_BG_CONCURRENT => {
                                self.activate_concurrent_account_session(
                                    backend,
                                    req.principal_id,
                                    &slot,
                                    &cred[..clen],
                                    req_suite,
                                    false,
                                )
                            }
                            _ => self.activate_account_session(
                                backend,
                                req.principal_id,
                                &slot,
                                &cred[..clen],
                            ),
                        },
                        None => Err(KmsError::SealCorrupt),
                    };
                    zeroize_bytes(&mut cred);
                    resp.data_len = 0;
                    res
                }
            }
            KmsRpcOp::RebindAccountFactor => {
                if in_len < 132 + ACCOUNT_KEY_BUNDLE_WIRE_BYTES {
                    Err(KmsError::BufferTooSmall)
                } else {
                    let u_fac = EnvelopeFactorKind::from_u8(data_win[0]);
                    let t_fac = EnvelopeFactorKind::from_u8(data_win[1]);
                    let clen = (data_win[2] as usize).min(64);
                    let nlen = (data_win[3] as usize).min(64);
                    let mut ccred = [0u8; 64];
                    let mut ncred = [0u8; 64];
                    ccred[..clen].copy_from_slice(&data_win[4..4 + clen]);
                    ncred[..nlen].copy_from_slice(&data_win[68..68 + nlen]);
                    let bundle_opt = AccountKeyBundle::decode_wire(
                        &data_win[132..132 + ACCOUNT_KEY_BUNDLE_WIRE_BYTES],
                    );
                    zeroize_bytes(&mut data_win[..132]);
                    let res = match (u_fac, t_fac, bundle_opt) {
                        (Some(uf), Some(tf), Some(mut bundle)) => {
                            let r = self.rebind_account_factor(
                                backend,
                                &mut bundle,
                                uf,
                                &ccred[..clen],
                                tf,
                                &ncred[..nlen],
                                req.nonce,
                            );
                            if r.is_ok() {
                                let _ =
                                    bundle.encode_wire(&mut data_win[..ACCOUNT_KEY_BUNDLE_WIRE_BYTES]);
                                resp.data_len = ACCOUNT_KEY_BUNDLE_WIRE_BYTES as u32;
                            }
                            r
                        }
                        _ => Err(KmsError::InvalidArg),
                    };
                    zeroize_bytes(&mut ccred);
                    zeroize_bytes(&mut ncred);
                    res
                }
            }
            KmsRpcOp::ReleaseAccountSession => {
                let lock_fg = (req.envelope_factor & abi::ipc_proto::KMS_RELEASE_FLAG_LOCK_FG) != 0;
                self.release_account_session_ex(req.principal_id, lock_fg);
                resp.data_len = 0;
                Ok(())
            }
            KmsRpcOp::DebugCrash => Err(KmsError::BadProtocol),
        };

        if let Err(e) = op_res {
            resp.status = e.to_rpc_status();
            resp.data_len = 0;
        }
        resp.cipher_suite = self.active_cipher.raw();
        resp.tee_provider = self.active_provider as u16;
        resp.personal_unlocked = self.is_personal_unlocked() as u8;
        resp.active_slot_mask = self.active_slot_mask();
        resp.key_epoch = self.key_epoch;
        resp.requests_served = self.requests_served;
        resp.lock_zeroize_count = self.lock_zeroize_count;
        resp.principal_id = self.active_principal_id;
        resp.write_to_shm(rpc_shm)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::ipc_proto::USER_KMS_RPC_SHM_SIZE;

    #[test]
    fn verify_fips197_aes256_vector_and_xts_cts_roundtrip() {
        // FIPS-197 Appendix C.3 官方 AES-256 測試向量
        let key: [u8; 32] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
            0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let mut block: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
            0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        ];
        let expected_ct: [u8; 16] = [
            0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf,
            0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49, 0x60, 0x89,
        ];
        let aes = Aes256::new(&key);
        aes.encrypt_block(&mut block);
        assert_eq!(block, expected_ct);
        aes.decrypt_block(&mut block);
        assert_eq!(
            block,
            [
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
            ]
        );

        // 驗證非 16B 對齊長度（37 Bytes -> 觸發 IEEE 1619 CTS）加解密往返
        let orig = *b"Liberate-OS-AES-256-XTS-CTS-Test-1234";
        let mut buf = orig;
        let nonce = *b"XTS-NONCE-01";
        aes256_xts_transform(&key, 42, &nonce, &mut buf, true).unwrap();
        assert_ne!(buf, orig);
        aes256_xts_transform(&key, 42, &nonce, &mut buf, false).unwrap();
        assert_eq!(buf, orig);
    }

    #[test]
    fn verify_rfc8439_chacha20_block_vector() {
        // RFC 8439 Section 2.3.2 官方測試向量
        let key: [u8; 32] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
            0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let nonce: [u8; 12] = [
            0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00,
        ];
        let out = chacha20_block(&key, 1, &nonce);
        let first_word = u32::from_le_bytes([out[0], out[1], out[2], out[3]]);
        let second_word = u32::from_le_bytes([out[4], out[5], out[6], out[7]]);
        let last_word = u32::from_le_bytes([out[60], out[61], out[62], out[63]]);
        assert_eq!(first_word, 0xe4e7_f110);
        assert_eq!(second_word, 0x1559_3bd1);
        assert_eq!(last_word, 0x4e3c_50a2);
    }

    #[test]
    fn verify_step25a_pluggable_ciphers_custom_slot_and_tamper_detection() {
        fn user_custom_8001(
            dek: &[u8; 32],
            object_id: u64,
            nonce: &[u8; 12],
            buf: &mut [u8],
            _encrypt: bool,
        ) -> Result<(), KmsError> {
            let mask = kdf_derive_32(dek, b"USER-0x8001", &object_id.to_le_bytes());
            for (i, b) in buf.iter_mut().enumerate() {
                *b ^= mask[i % 32] ^ nonce[i % 12] ^ 0x5A;
            }
            Ok(())
        }

        let backend = SimulatedTeeSealer::new_all_slots([0x42; 32]);
        let mut kms = KmsEngine::new_initialized(
            &backend,
            TeeProviderId::DiscreteTpm2,
            [0x11; 32],
            [0x22; 32],
            b"secret-pin-25",
        )
        .expect("init kms");

        let custom_8001 = CipherSuiteId(0x8001);
        kms.registry_mut()
            .register_custom_plugin(CustomCipherPlugin {
                suite_id: custom_8001,
                name: "HKERX-Custom-0x8001",
                transform: user_custom_8001,
            })
            .expect("register custom 0x8001");

        let suites = [
            CipherSuiteId::AES_256_XTS,
            CipherSuiteId::CHACHA20_LIGHT,
            CipherSuiteId::CUSTOM_SLOT_0,
            custom_8001,
        ];
        let orig = *b"Liberate Multi-Standard & Custom Cipher Payload #25A";
        let nonce = *b"KMS-NONCE-25";

        for suite in suites {
            kms.set_active_cipher(suite).expect("switch suite");
            let mut buf = orig;
            let tag = kms
                .seal_block(KeyProtectionClass::System, None, 100, &nonce, &mut buf)
                .expect("seal");
            assert_ne!(buf, orig);

            // 竄改 1 bit 必須被 AEAD 標籤攔截
            buf[7] ^= 0x01;
            assert_eq!(
                kms.open_block(KeyProtectionClass::System, None, 100, &nonce, &mut buf, &tag),
                Err(KmsError::AuthFailed)
            );
            buf[7] ^= 0x01;

            kms.open_block(KeyProtectionClass::System, None, 100, &nonce, &mut buf, &tag)
                .expect("open");
            assert_eq!(buf, orig);
        }
    }

    #[test]
    fn verify_step25a_lockscreen_personal_dek_zeroize_and_hw_slot_migration_via_rpc() {
        let backend = SimulatedTeeSealer::new_all_slots([0x77; 32]);
        let mut kms = KmsEngine::new_initialized(
            &backend,
            TeeProviderId::DiscreteTpm2,
            [0x33; 32],
            [0x99; 32],
            b"my-unlock-pass",
        )
        .expect("init kms");

        let mut shm = [0u8; USER_KMS_RPC_SHM_SIZE];
        let payload = b"Top-Secret Personal Vault Note";

        // 1) 解鎖狀態下封裝個人機密資料
        let mut req = KmsRpcHeader::new_request(KmsRpcOp::SealBlock, 1);
        req.key_class = KeyProtectionClass::PersonalSecret as u8;
        req.cipher_suite = CipherSuiteId::CUSTOM_SLOT_0.raw();
        req.object_id = 7;
        req.nonce = *b"VAULT-N-0001";
        req.data_len = payload.len() as u32;
        assert!(req.write_to_shm(&mut shm));
        shm[USER_KMS_RPC_HEADER_BYTES..USER_KMS_RPC_HEADER_BYTES + payload.len()]
            .copy_from_slice(payload);
        assert!(kms.handle_rpc(&backend, &mut shm));
        let seal_resp = KmsRpcHeader::read_from_shm(&shm).unwrap();
        assert_eq!(seal_resp.status, KMS_RPC_OK);
        let mut saved_ct = [0u8; 30];
        saved_ct.copy_from_slice(
            &shm[USER_KMS_RPC_HEADER_BYTES..USER_KMS_RPC_HEADER_BYTES + payload.len()],
        );
        assert_ne!(&saved_ct, payload);

        // 2) 觸發鎖屏（F12 / MDM）：即時抹除 RAM 內 PersonalSecret DEK
        let lock_req = KmsRpcHeader::new_request(KmsRpcOp::LockPersonalVault, 2);
        assert!(lock_req.write_to_shm(&mut shm));
        assert!(kms.handle_rpc(&backend, &mut shm));
        let lock_resp = KmsRpcHeader::read_from_shm(&shm).unwrap();
        assert_eq!(lock_resp.status, KMS_RPC_OK);
        assert_eq!(lock_resp.personal_unlocked, 0);
        assert_eq!(lock_resp.lock_zeroize_count, 1);
        assert_eq!(kms.personal_dek_audit_bytes(), &[0u8; 32]);

        // 3) 鎖屏期間讀取個人機密卷必須被拒絕，但系統服務卷仍可照常運作
        let mut open_locked = KmsRpcHeader::new_request(KmsRpcOp::OpenBlock, 3);
        open_locked.key_class = KeyProtectionClass::PersonalSecret as u8;
        open_locked.cipher_suite = CipherSuiteId::CUSTOM_SLOT_0.raw();
        open_locked.object_id = 7;
        open_locked.nonce = *b"VAULT-N-0001";
        open_locked.data_len = payload.len() as u32;
        open_locked.auth_tag = seal_resp.auth_tag;
        assert!(open_locked.write_to_shm(&mut shm));
        shm[USER_KMS_RPC_HEADER_BYTES..USER_KMS_RPC_HEADER_BYTES + payload.len()]
            .copy_from_slice(&saved_ct);
        assert!(kms.handle_rpc(&backend, &mut shm));
        assert_eq!(
            KmsRpcHeader::read_from_shm(&shm).unwrap().status,
            KMS_RPC_ERR_VAULT_LOCKED
        );

        let mut sys_buf = *b"System-Service-KeepAlive-16B";
        let sys_tag = kms
            .seal_block(KeyProtectionClass::System, None, 1, b"SYS-NONCE-01", &mut sys_buf)
            .expect("system class still works while personal vault locked");
        kms.open_block(KeyProtectionClass::System, None, 1, b"SYS-NONCE-01", &mut sys_buf, &sys_tag)
            .expect("system open ok");

        // 4) 錯誤憑證解鎖必敗；正確憑證解鎖後即恢復解密且可熱遷移至自家加密晶片槽
        let mut bad_unlock = KmsRpcHeader::new_request(KmsRpcOp::UnlockPersonalVault, 4);
        bad_unlock.data_len = 9;
        assert!(bad_unlock.write_to_shm(&mut shm));
        shm[USER_KMS_RPC_HEADER_BYTES..USER_KMS_RPC_HEADER_BYTES + 9].copy_from_slice(b"wrong-pin");
        assert!(kms.handle_rpc(&backend, &mut shm));
        assert_eq!(
            KmsRpcHeader::read_from_shm(&shm).unwrap().status,
            KMS_RPC_ERR_AUTH_FAILED
        );
        // 驗證明文憑證已從 SHM 清除
        assert_eq!(&shm[USER_KMS_RPC_HEADER_BYTES..USER_KMS_RPC_HEADER_BYTES + 9], &[0u8; 9]);

        let mut ok_unlock = KmsRpcHeader::new_request(KmsRpcOp::UnlockPersonalVault, 5);
        ok_unlock.data_len = 14;
        assert!(ok_unlock.write_to_shm(&mut shm));
        shm[USER_KMS_RPC_HEADER_BYTES..USER_KMS_RPC_HEADER_BYTES + 14]
            .copy_from_slice(b"my-unlock-pass");
        assert!(kms.handle_rpc(&backend, &mut shm));
        let ok_resp = KmsRpcHeader::read_from_shm(&shm).unwrap();
        assert_eq!(ok_resp.status, KMS_RPC_OK);
        assert_eq!(ok_resp.personal_unlocked, 1);

        // 熱遷移至 CustomCryptoChip0 並輪換 KEK 世代
        let mut mig = KmsRpcHeader::new_request(KmsRpcOp::MigrateSealerSlot, 6);
        mig.tee_provider = TeeProviderId::CustomCryptoChip0 as u16;
        mig.data_len = 14;
        assert!(mig.write_to_shm(&mut shm));
        shm[USER_KMS_RPC_HEADER_BYTES..USER_KMS_RPC_HEADER_BYTES + 14]
            .copy_from_slice(b"my-unlock-pass");
        assert!(kms.handle_rpc(&backend, &mut shm));
        let mig_resp = KmsRpcHeader::read_from_shm(&shm).unwrap();
        assert_eq!(mig_resp.status, KMS_RPC_OK);
        assert_eq!(mig_resp.tee_provider, TeeProviderId::CustomCryptoChip0 as u16);
        assert_eq!(mig_resp.active_slot_mask, 0b1001); // TPM2 (bit0) + CustomCryptoChip0 (bit3)

        // 重新解開鎖屏前封裝之個人資料，內容 100% 還原
        let mut open_ok = KmsRpcHeader::new_request(KmsRpcOp::OpenBlock, 7);
        open_ok.key_class = KeyProtectionClass::PersonalSecret as u8;
        open_ok.cipher_suite = CipherSuiteId::CUSTOM_SLOT_0.raw();
        open_ok.object_id = 7;
        open_ok.nonce = *b"VAULT-N-0001";
        open_ok.data_len = payload.len() as u32;
        open_ok.auth_tag = seal_resp.auth_tag;
        assert!(open_ok.write_to_shm(&mut shm));
        shm[USER_KMS_RPC_HEADER_BYTES..USER_KMS_RPC_HEADER_BYTES + payload.len()]
            .copy_from_slice(&saved_ct);
        assert!(kms.handle_rpc(&backend, &mut shm));
        assert_eq!(KmsRpcHeader::read_from_shm(&shm).unwrap().status, KMS_RPC_OK);
        assert_eq!(
            &shm[USER_KMS_RPC_HEADER_BYTES..USER_KMS_RPC_HEADER_BYTES + payload.len()],
            payload
        );
    }

    #[test]
    fn verify_step25b1_admin_default_ad_ldap_liberate_id_and_unlimited_lbid_catalog() {
        let backend = SimulatedTeeSealer::new_all_slots([0x5C; 32]);
        let mut kms = KmsEngine::new_initialized(
            &backend,
            TeeProviderId::CustomCryptoChip0,
            [0x10; 32],
            [0x20; 32],
            b"",
        )
        .expect("init kms");

        // 1) 建立預設免密自動登入 admin 帳戶（UID 1000）
        let admin_bundle = kms
            .provision_account_bundle(
                &backend,
                &ADMIN_PRINCIPAL_ID,
                b"",
                Some(b"RECOVERY-ADMIN-2026"),
                b"ADM-ENTROPY1",
            )
            .expect("provision admin");
        let mut admin = UserAccountRecord::new_default_admin(admin_bundle);
        assert_eq!(admin.username_str(), "admin");
        assert_eq!(admin.posix_uid, 1000);
        assert!(admin.auto_login && !admin.password_required);

        // 開機自動登入解封 admin 會話並加密一筆個人檔案區塊
        kms.activate_account_session(
            &backend,
            admin.principal_id,
            admin.key_bundle.slot(EnvelopeFactorKind::PrimaryAuth),
            b"",
        )
        .expect("auto-login admin");
        let secret_note = *b"Admin private file encrypted before Liberate ID link";
        let mut ct_note = secret_note;
        let note_tag = kms
            .seal_block(
                KeyProtectionClass::PersonalSecret,
                Some(CipherSuiteId::AES_256_XTS),
                9001,
                b"NOTE-NONCE01",
                &mut ct_note,
            )
            .expect("seal admin note");

        // 2) 用戶為 admin 設定本地密碼，並同時連結雲端「Liberate ID」(admin@liberate.id)
        kms.rebind_account_factor(
            &backend,
            &mut admin.key_bundle,
            EnvelopeFactorKind::PrimaryAuth,
            b"",
            EnvelopeFactorKind::PrimaryAuth,
            b"Admin#Pass88",
            *b"NEW-PW-SALT1",
        )
        .expect("set admin password");
        admin.password_required = true;
        admin.auto_login = false;

        kms.rebind_account_factor(
            &backend,
            &mut admin.key_bundle,
            EnvelopeFactorKind::PrimaryAuth,
            b"Admin#Pass88",
            EnvelopeFactorKind::LiberateIdCloud,
            b"OAUTH-PASSKEY-VERIFIER-TOKEN",
            *b"LID-CLD-SALT",
        )
        .expect("bind Liberate ID factor");
        let lid_slot = *admin.key_bundle.slot(EnvelopeFactorKind::LiberateIdCloud);
        admin.link_liberate_id(
            LiberateIdLink::linked_new(
                "admin@liberate.id",
                *b"LID-UUID-0000001",
                LIBERATE_ID_SYNC_DEFAULT_ALL,
                1,
            ),
            lid_slot,
        );

        // 3) 建立第二個企業網域帳戶（Active Directory / LDAP）並透過 RPC 驗證跨帳戶隔離
        let ad_pid = *b"AD-OBJECT-GUID01";
        let ad_bundle = kms
            .provision_account_bundle(
                &backend,
                &ad_pid,
                b"CACHED-KRB5-VERIFIER",
                None,
                b"AD-ENTROPY01",
            )
            .expect("provision AD user");
        let ad_user = UserAccountRecord::new_directory_ad_ldap(
            ad_pid,
            DEFAULT_DOMAIN_UID_BASE + 1,
            "kwong",
            "Kenny Wong (Corp)",
            "/home/kwong",
            AccountRole::DomainAdmin,
            DirectoryBindingInfo::new(
                "CORP.LIBERATE.LOCAL",
                "kwong@corp.liberate.local",
                ad_pid,
                true,
            ),
            ad_bundle,
        );

        // 切換至 AD 網域用戶後，嘗試解密 admin 的個人密文必須失敗（跨用戶金鑰完全隔離）
        kms.activate_account_session(
            &backend,
            ad_user.principal_id,
            ad_user.key_bundle.slot(EnvelopeFactorKind::PrimaryAuth),
            b"CACHED-KRB5-VERIFIER",
        )
        .expect("login AD user offline");
        assert_eq!(kms.active_principal_id(), ad_pid);
        let mut wrong_user_try = ct_note;
        assert_eq!(
            kms.open_block(
                KeyProtectionClass::PersonalSecret,
                Some(CipherSuiteId::AES_256_XTS),
                9001,
                b"NOTE-NONCE01",
                &mut wrong_user_try,
                &note_tag
            ),
            Err(KmsError::AuthFailed)
        );

        // 4) 驗證 LBID 動態目錄序列化／反序列化，並以 Liberate ID 雲端因子解封 admin 舊檔案
        let catalog_in = [admin, ad_user];
        let mut wire = [0u8; LBID_CATALOG_HEADER_BYTES + 2 * ACCOUNT_RECORD_WIRE_BYTES];
        let written =
            encode_lbid_catalog(&catalog_in, 1001, ADMIN_PRINCIPAL_ID, &mut wire).expect("encode");
        assert_eq!(written, wire.len());
        let hdr = decode_lbid_catalog_header(&wire).expect("decode hdr");
        assert_eq!(hdr.account_count, 2);
        let dec_admin = decode_lbid_catalog_entry(&wire, 0).expect("entry 0");
        let dec_ad = decode_lbid_catalog_entry(&wire, 1).expect("entry 1");
        assert_eq!(dec_admin.liberate_id.handle_str(), "admin@liberate.id");
        assert_eq!(dec_ad.authority, AccountAuthority::DirectoryAdLdap);
        assert_eq!(dec_ad.directory.realm_str(), "CORP.LIBERATE.LOCAL");

        // 使用 Liberate ID 雲端槽登入 admin，確認免重加密直接解開原本之個人檔案
        kms.activate_account_session(
            &backend,
            dec_admin.principal_id,
            dec_admin.key_bundle.slot(EnvelopeFactorKind::LiberateIdCloud),
            b"OAUTH-PASSKEY-VERIFIER-TOKEN",
        )
        .expect("login admin via Liberate ID");
        let mut restored = ct_note;
        kms.open_block(
            KeyProtectionClass::PersonalSecret,
            Some(CipherSuiteId::AES_256_XTS),
            9001,
            b"NOTE-NONCE01",
            &mut restored,
            &note_tag,
        )
        .expect("decrypt original admin file after password change & Liberate ID link");
        assert_eq!(restored, secret_note);
    }


    #[test]
    fn verify_step25h_multi_slot_concurrent_vaults_refcount_and_selective_zeroize() {
        let backend = SimulatedTeeSealer::new_all_slots([0x5A; 32]);
        let mut kms = KmsEngine::new_initialized(
            &backend,
            TeeProviderId::DiscreteTpm2,
            [0x11; 32],
            [0x22; 32],
            b"admin-pw",
        )
        .expect("init kms");

        let kenny_pid = *b"LB-LOCAL-KENNY01";
        let tom_pid = *b"LB-LOCAL-TOM0002";
        let kenny_bundle = kms
            .provision_account_bundle(&backend, &kenny_pid, b"kenny-pw", None, b"KENNY-NONCE1")
            .expect("provision kenny");
        let tom_bundle = kms
            .provision_account_bundle(&backend, &tom_pid, b"tom-pw", None, b"TOM-NONCE-02")
            .expect("provision tom");

        // 1) Kenny 開啟前景桌面會話 + 背景 Server 會話 (refcount = 2)；Tom 同時開啟背景 Server 會話 (refcount = 1)
        kms.activate_concurrent_account_session(
            &backend,
            kenny_pid,
            kenny_bundle.slot(EnvelopeFactorKind::PrimaryAuth),
            b"kenny-pw",
            CipherSuiteId::CHACHA20_LIGHT,
            true,
        )
        .expect("kenny fg login");

        kms.activate_concurrent_account_session(
            &backend,
            tom_pid,
            tom_bundle.slot(EnvelopeFactorKind::PrimaryAuth),
            b"tom-pw",
            CipherSuiteId::AES_256_XTS,
            false,
        )
        .expect("tom bg server login");

        kms.activate_concurrent_account_session(
            &backend,
            kenny_pid,
            kenny_bundle.slot(EnvelopeFactorKind::PrimaryAuth),
            b"kenny-pw",
            CipherSuiteId::CHACHA20_LIGHT,
            false,
        )
        .expect("kenny bg server login");

        assert_eq!(kms.unlocked_vault_slot_count(), 3);
        assert_eq!(kms.principal_session_refcount(&kenny_pid), 2);
        assert_eq!(kms.principal_session_refcount(&tom_pid), 1);

        // 2) Kenny 與 Tom 金鑰槽完全獨立：Tom 無法解開 Kenny 封裝之個人機密區塊
        let mut kenny_data = *b"Kenny-Concurrent-Server-Payload!";
        let k_tag = kms
            .seal_block_for_principal(
                Some(&kenny_pid),
                KeyProtectionClass::PersonalSecret,
                None,
                101,
                b"K-SRV-NONCE1",
                &mut kenny_data,
            )
            .expect("seal kenny");
        assert_ne!(&kenny_data, b"Kenny-Concurrent-Server-Payload!");

        let mut wrong_open = kenny_data;
        assert!(kms
            .open_block_for_principal(
                Some(&tom_pid),
                KeyProtectionClass::PersonalSecret,
                None,
                101,
                b"K-SRV-NONCE1",
                &mut wrong_open,
                &k_tag,
            )
            .is_err());

        // 3) Kenny 鎖定／登出前景桌面會話 (refcount: 2 -> 1)：前景狀態上鎖，但背景 Server 會話仍持有槽位可解密
        let z0 = kms.lock_zeroize_count();
        kms.release_account_session_ex(kenny_pid, true);
        assert!(!kms.is_personal_unlocked());
        assert_eq!(kms.principal_session_refcount(&kenny_pid), 1);
        assert!(kms.is_principal_vault_unlocked(&kenny_pid));
        assert_eq!(kms.lock_zeroize_count(), z0);

        kms.open_block_for_principal(
            Some(&kenny_pid),
            KeyProtectionClass::PersonalSecret,
            None,
            101,
            b"K-SRV-NONCE1",
            &mut kenny_data,
            &k_tag,
        )
        .expect("kenny bg server still decrypts");
        assert_eq!(&kenny_data, b"Kenny-Concurrent-Server-Payload!");

        // 4) Kenny 結束最後一個背景 Server 會話 (refcount: 1 -> 0)：Kenny DEK 立即物理清零，Tom Server 會話完全不受影響！
        kms.release_account_session_ex(kenny_pid, false);
        assert_eq!(kms.principal_session_refcount(&kenny_pid), 0);
        assert!(!kms.is_principal_vault_unlocked(&kenny_pid));
        assert_eq!(kms.principal_dek_audit_bytes(&kenny_pid), &[0u8; 32]);
        assert_eq!(kms.lock_zeroize_count(), z0 + 1);

        assert!(kms.is_principal_vault_unlocked(&tom_pid));
        let mut tom_data = *b"Tom-Server-Job-Still-Alive-12345";
        let t_tag = kms
            .seal_block_for_principal(
                Some(&tom_pid),
                KeyProtectionClass::PersonalSecret,
                None,
                202,
                b"T-SRV-NONCE2",
                &mut tom_data,
            )
            .expect("tom still seals");
        kms.open_block_for_principal(
            Some(&tom_pid),
            KeyProtectionClass::PersonalSecret,
            None,
            202,
            b"T-SRV-NONCE2",
            &mut tom_data,
            &t_tag,
        )
        .expect("tom still opens");
        assert_eq!(&tom_data, b"Tom-Server-Job-Still-Alive-12345");
    }

}
