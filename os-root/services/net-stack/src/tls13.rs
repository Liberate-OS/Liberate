// services/net-stack/src/tls13.rs
// 階段 26C-1：純安全 no_std / 零堆分配 / 零 u128 軟件依賴之 RFC 8446 TLS 1.3 Client
// 支援 TLS_CHACHA20_POLY1305_SHA256 (0x1303) 與 TLS_AES_128_GCM_SHA256 (0x1301)、
// X25519 (RFC 7748)、HKDF-SHA256 (RFC 5869)、串流憑證摘要釘選與跨紀錄分片重組。

pub const HTTPS_DEFAULT_PORT: u16 = 443;
pub const TLS_RECORD_HEADER_LEN: usize = 5;
pub const TLS_AEAD_TAG_LEN: usize = 16;
pub const TLS_MAX_PLAINTEXT_LEN: usize = 16_384;
pub const TLS_MAX_CIPHERTEXT_LEN: usize = TLS_MAX_PLAINTEXT_LEN + 256;

pub const TLS_SUITE_AES_128_GCM_SHA256: u16 = 0x1301;
pub const TLS_SUITE_CHACHA20_POLY1305_SHA256: u16 = 0x1303;

const TLS_CONTENT_CHANGE_CIPHER_SPEC: u8 = 20;
const TLS_CONTENT_ALERT: u8 = 21;
const TLS_CONTENT_HANDSHAKE: u8 = 22;
const TLS_CONTENT_APPLICATION_DATA: u8 = 23;

const TLS_HS_CLIENT_HELLO: u8 = 1;
const TLS_HS_SERVER_HELLO: u8 = 2;
const TLS_HS_NEW_SESSION_TICKET: u8 = 4;
const TLS_HS_ENCRYPTED_EXTENSIONS: u8 = 8;
const TLS_HS_CERTIFICATE: u8 = 11;
const TLS_HS_CERTIFICATE_REQUEST: u8 = 13;
const TLS_HS_CERTIFICATE_VERIFY: u8 = 15;
const TLS_HS_FINISHED: u8 = 20;

const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TlsError<E> {
    Transport(E),
    UnexpectedEof,
    RecordOverflow,
    BadRecordHeader,
    BadServerHello,
    HelloRetryUnsupported,
    UnsupportedVersion,
    UnsupportedCipherSuite,
    InvalidKeyShare,
    BadRecordMac,
    UnexpectedMessage,
    HandshakeFailure,
    CertificateVerifyFailed,
    PeerAlert(u8),
    InvalidHostname,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TlsVerifyPolicy {
    /// 驗證完整 TLS 1.3 ECDHE-X25519 密鑰交換、Transcript 完整性與 ServerFinished MAC，不強制綁定特定根憑證
    WebPkiUnverified,
    /// 強制以常數時間核對伺服器葉端 X.509 DER 憑證之 SHA-256 指紋（供雲端備份與系統微創修補釘選）
    PinnedLeafSha256([u8; 32]),
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Tls13ClientConfig {
    pub verify_policy: TlsVerifyPolicy,
    pub allow_chacha20_poly1305: bool,
    pub allow_aes_128_gcm: bool,
}

impl Tls13ClientConfig {
    pub const fn default_client() -> Self {
        Self {
            verify_policy: TlsVerifyPolicy::WebPkiUnverified,
            allow_chacha20_poly1305: true,
            allow_aes_128_gcm: true,
        }
    }

    pub const fn pinned_sha256(fingerprint: [u8; 32]) -> Self {
        Self {
            verify_policy: TlsVerifyPolicy::PinnedLeafSha256(fingerprint),
            allow_chacha20_poly1305: true,
            allow_aes_128_gcm: true,
        }
    }
}

/// 抽象底層可靠位元組流（可同時對接 `sys-netd` 內建 `TcpClient`、`kernel-core` IPC TCP 池與宿主 `TcpStream`）
pub trait TlsTransport {
    type Error;
    fn tls_send_all(&mut self, data: &[u8]) -> Result<(), Self::Error>;
    fn tls_recv(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error>;
}

/// 外部傳入之固定大小 TLS 1.3 紀錄工作區（可放置於守護服務 `.bss` 或呼叫端 Heap，避免佔用執行緒 Stack）
pub struct Tls13Scratch {
    record_buf: [u8; TLS_MAX_CIPHERTEXT_LEN],
    tx_buf: [u8; 1536],
    app_offset: usize,
    app_end: usize,
}

impl Tls13Scratch {
    pub const fn new() -> Self {
        Self {
            record_buf: [0u8; TLS_MAX_CIPHERTEXT_LEN],
            tx_buf: [0u8; 1536],
            app_offset: 0,
            app_end: 0,
        }
    }

    pub fn reset(&mut self) {
        zeroize_slice(&mut self.tx_buf);
        self.app_offset = 0;
        self.app_end = 0;
    }
}

impl Default for Tls13Scratch {
    fn default() -> Self {
        Self::new()
    }
}

#[inline(never)]
pub fn zeroize_slice(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        *b = 0;
        core::hint::black_box(&*b);
    }
}

pub fn ct_eq_slice(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    let mut i = 0usize;
    while i < a.len() {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    core::hint::black_box(diff) == 0
}

// ============================================================================
// 1. SHA-256、HMAC-SHA256 與 RFC 5869 / RFC 8446 HKDF-SHA256
// ============================================================================

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

#[derive(Copy, Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256 {
    pub const fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn compress_block(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        let mut i = 0usize;
        while i < 16 {
            let o = i * 4;
            w[i] = u32::from_be_bytes([block[o], block[o + 1], block[o + 2], block[o + 3]]);
            i += 1;
        }
        while i < 64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
            i += 1;
        }

        let mut a = self.state[0];
        let mut b = self.state[1];
        let mut c = self.state[2];
        let mut d = self.state[3];
        let mut e = self.state[4];
        let mut f = self.state[5];
        let mut g = self.state[6];
        let mut h = self.state[7];

        let mut r = 0usize;
        while r < 64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[r])
                .wrapping_add(w[r]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
            r += 1;
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            if data.len() < need {
                self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
                self.buf_len += data.len();
                return;
            }
            self.buf[self.buf_len..64].copy_from_slice(&data[..need]);
            let blk = self.buf;
            self.compress_block(&blk);
            self.buf_len = 0;
            data = &data[need..];
        }
        while data.len() >= 64 {
            let mut blk = [0u8; 64];
            blk.copy_from_slice(&data[..64]);
            self.compress_block(&blk);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let blk = self.buf;
            self.compress_block(&blk);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let blk = self.buf;
        self.compress_block(&blk);

        let mut out = [0u8; 32];
        let mut i = 0usize;
        while i < 8 {
            out[i * 4..i * 4 + 4].copy_from_slice(&self.state[i].to_be_bytes());
            i += 1;
        }
        out
    }

    pub fn hash(data: &[u8]) -> [u8; 32] {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

pub fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let kh = Sha256::hash(key);
        k_block[..32].copy_from_slice(&kh);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    let mut i = 0usize;
    while i < 64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
        i += 1;
    }

    let mut inner = Sha256::new();
    inner.update(&ipad);
    for p in parts {
        inner.update(p);
    }
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_digest);
    zeroize_slice(&mut k_block);
    zeroize_slice(&mut ipad);
    zeroize_slice(&mut opad);
    outer.finalize()
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    hmac_sha256_parts(key, &[data])
}

pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let zero_salt = [0u8; 32];
    let eff_salt = if salt.is_empty() { &zero_salt[..] } else { salt };
    hmac_sha256(eff_salt, ikm)
}

pub fn hkdf_expand(prk: &[u8; 32], info: &[u8], out: &mut [u8]) {
    let mut prev = [0u8; 32];
    let mut prev_len = 0usize;
    let mut offset = 0usize;
    let mut counter = 1u8;
    while offset < out.len() {
        let ctr_slice = [counter];
        let block = hmac_sha256_parts(prk, &[&prev[..prev_len], info, &ctr_slice]);
        let take = (out.len() - offset).min(32);
        out[offset..offset + take].copy_from_slice(&block[..take]);
        prev = block;
        prev_len = 32;
        offset += take;
        counter = counter.wrapping_add(1);
    }
    zeroize_slice(&mut prev);
}

pub fn hkdf_expand_label(secret: &[u8; 32], label: &[u8], context: &[u8], out: &mut [u8]) {
    let mut hkdf_label = [0u8; 520];
    let out_len_u16 = out.len() as u16;
    hkdf_label[0..2].copy_from_slice(&out_len_u16.to_be_bytes());
    let full_label_len = 6 + label.len();
    hkdf_label[2] = full_label_len as u8;
    hkdf_label[3..9].copy_from_slice(b"tls13 ");
    hkdf_label[9..9 + label.len()].copy_from_slice(label);
    let ctx_pos = 9 + label.len();
    hkdf_label[ctx_pos] = context.len() as u8;
    hkdf_label[ctx_pos + 1..ctx_pos + 1 + context.len()].copy_from_slice(context);
    let total = ctx_pos + 1 + context.len();
    hkdf_expand(secret, &hkdf_label[..total], out);
}

pub fn derive_secret(secret: &[u8; 32], label: &[u8], transcript_hash: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    hkdf_expand_label(secret, label, transcript_hash, &mut out);
    out
}

// ============================================================================
// 2. X25519 (RFC 7748) — 16×16-bit i64 Montgomery Ladder（零 u128 依賴、常數時間）
// ============================================================================

type Fe25519 = [i64; 16];

fn car25519(o: &mut Fe25519) {
    let mut i = 0usize;
    while i < 16 {
        o[i] += 1i64 << 16;
        let c = o[i] >> 16;
        if i < 15 {
            o[i + 1] += c - 1;
        } else {
            o[0] += 38 * (c - 1);
        }
        o[i] -= c << 16;
        i += 1;
    }
}

fn sel25519(p: &mut Fe25519, q: &mut Fe25519, b: i64) {
    let c = !(b - 1);
    let mut i = 0usize;
    while i < 16 {
        let t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
        i += 1;
    }
}

fn unpack25519(n: &[u8; 32]) -> Fe25519 {
    let mut o = [0i64; 16];
    let mut i = 0usize;
    while i < 16 {
        o[i] = (n[2 * i] as i64) + ((n[2 * i + 1] as i64) << 8);
        i += 1;
    }
    o[15] &= 0x7fff;
    o
}

fn pack25519(n: &Fe25519) -> [u8; 32] {
    let mut t = *n;
    car25519(&mut t);
    car25519(&mut t);
    car25519(&mut t);
    let mut m = [0i64; 16];
    let mut pass = 0usize;
    while pass < 2 {
        m[0] = t[0] - 0xffed;
        let mut i = 1usize;
        while i < 15 {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
            i += 1;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        let b = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        sel25519(&mut t, &mut m, 1 - b);
        pass += 1;
    }
    let mut out = [0u8; 32];
    let mut i = 0usize;
    while i < 16 {
        out[2 * i] = (t[i] & 0xff) as u8;
        out[2 * i + 1] = ((t[i] >> 8) & 0xff) as u8;
        i += 1;
    }
    out
}

fn add25519(a: &Fe25519, b: &Fe25519) -> Fe25519 {
    let mut o = [0i64; 16];
    let mut i = 0usize;
    while i < 16 {
        o[i] = a[i] + b[i];
        i += 1;
    }
    o
}

fn sub25519(a: &Fe25519, b: &Fe25519) -> Fe25519 {
    let mut o = [0i64; 16];
    let mut i = 0usize;
    while i < 16 {
        o[i] = a[i] - b[i];
        i += 1;
    }
    o
}

fn mul25519(a: &Fe25519, b: &Fe25519) -> Fe25519 {
    let mut t = [0i64; 31];
    let mut i = 0usize;
    while i < 16 {
        let mut j = 0usize;
        while j < 16 {
            t[i + j] += a[i] * b[j];
            j += 1;
        }
        i += 1;
    }
    i = 0;
    while i < 15 {
        t[i] += 38 * t[i + 16];
        i += 1;
    }
    let mut o = [0i64; 16];
    o.copy_from_slice(&t[..16]);
    car25519(&mut o);
    car25519(&mut o);
    o
}

fn sqr25519(a: &Fe25519) -> Fe25519 {
    mul25519(a, a)
}

fn inv25519(inp: &Fe25519) -> Fe25519 {
    let mut c = *inp;
    let mut a = 253isize;
    while a >= 0 {
        c = sqr25519(&c);
        if a != 2 && a != 4 {
            c = mul25519(&c, inp);
        }
        a -= 1;
    }
    c
}

pub fn x25519_scalarmult(scalar: &[u8; 32], u_point: &[u8; 32]) -> [u8; 32] {
    const A24: Fe25519 = [0xDB41, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut z = *scalar;
    z[0] &= 248;
    z[31] = (z[31] & 127) | 64;

    let x = unpack25519(u_point);
    let mut a: Fe25519 = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut b: Fe25519 = x;
    let mut c: Fe25519 = [0; 16];
    let mut d: Fe25519 = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut p = 0i64;

    let mut i = 254isize;
    while i >= 0 {
        let ui = i as usize;
        let r = ((z[ui >> 3] >> (ui & 7)) & 1) as i64;
        sel25519(&mut a, &mut b, p ^ r);
        sel25519(&mut c, &mut d, p ^ r);
        p = r;

        let e = add25519(&a, &c);
        let a_sub = sub25519(&a, &c);
        let c_add = add25519(&b, &d);
        let b_sub = sub25519(&b, &d);

        let d_aa = sqr25519(&e);
        let f_bb = sqr25519(&a_sub);
        let cb = mul25519(&c_add, &a_sub);
        let da = mul25519(&b_sub, &e);

        let cb_plus_da = add25519(&cb, &da);
        let cb_minus_da = sub25519(&cb, &da);
        b = sqr25519(&cb_plus_da);
        let e_diff = sub25519(&d_aa, &f_bb);

        a = mul25519(&d_aa, &f_bb);
        let t_a24 = mul25519(&e_diff, &A24);
        let t_sum = add25519(&t_a24, &d_aa);
        c = mul25519(&e_diff, &t_sum);

        let sq_diff = sqr25519(&cb_minus_da);
        d = mul25519(&sq_diff, &x);
        i -= 1;
    }

    sel25519(&mut a, &mut b, p);
    sel25519(&mut c, &mut d, p);
    let c_inv = inv25519(&c);
    let res = mul25519(&a, &c_inv);
    zeroize_slice(&mut z);
    pack25519(&res)
}

pub fn x25519_public_from_private(private_key: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519_scalarmult(private_key, &base)
}

// ============================================================================
// 3. ChaCha20-Poly1305 AEAD (RFC 8439) — 5×26-bit u64 limbs
// ============================================================================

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
    let mut i = 0usize;
    while i < 8 {
        let o = i * 4;
        init[4 + i] = u32::from_le_bytes([key[o], key[o + 1], key[o + 2], key[o + 3]]);
        i += 1;
    }
    init[12] = counter;
    init[13] = u32::from_le_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]);
    init[14] = u32::from_le_bytes([nonce[4], nonce[5], nonce[6], nonce[7]]);
    init[15] = u32::from_le_bytes([nonce[8], nonce[9], nonce[10], nonce[11]]);

    let mut w = init;
    let mut r = 0usize;
    while r < 10 {
        chacha_qr(&mut w, 0, 4, 8, 12);
        chacha_qr(&mut w, 1, 5, 9, 13);
        chacha_qr(&mut w, 2, 6, 10, 14);
        chacha_qr(&mut w, 3, 7, 11, 15);
        chacha_qr(&mut w, 0, 5, 10, 15);
        chacha_qr(&mut w, 1, 6, 11, 12);
        chacha_qr(&mut w, 2, 7, 8, 13);
        chacha_qr(&mut w, 3, 4, 9, 14);
        r += 1;
    }

    let mut out = [0u8; 64];
    i = 0;
    while i < 16 {
        let v = w[i].wrapping_add(init[i]).to_le_bytes();
        out[i * 4..i * 4 + 4].copy_from_slice(&v);
        i += 1;
    }
    out
}

pub fn chacha20_xor_in_place(key: &[u8; 32], start_counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    let mut ctr = start_counter;
    let mut off = 0usize;
    while off < data.len() {
        let ks = chacha20_block(key, ctr, nonce);
        let take = (data.len() - off).min(64);
        let mut i = 0usize;
        while i < take {
            data[off + i] ^= ks[i];
            i += 1;
        }
        off += take;
        ctr = ctr.wrapping_add(1);
    }
}

struct Poly1305 {
    r: [u64; 5],
    s: [u32; 4],
    h: [u64; 5],
    buf: [u8; 16],
    buf_len: usize,
}

impl Poly1305 {
    fn new(key: &[u8; 32]) -> Self {
        let t0 = u32::from_le_bytes([key[0], key[1], key[2], key[3]]) as u64;
        let t1 = u32::from_le_bytes([key[3], key[4], key[5], key[6]]) as u64;
        let t2 = u32::from_le_bytes([key[6], key[7], key[8], key[9]]) as u64;
        let t3 = u32::from_le_bytes([key[9], key[10], key[11], key[12]]) as u64;
        let t4 = u32::from_le_bytes([key[12], key[13], key[14], key[15]]) as u64;

        let r0 = t0 & 0x3ff_ffff;
        let r1 = (t1 >> 2) & 0x3ff_ff03;
        let r2 = (t2 >> 4) & 0x3ff_c0ff;
        let r3 = (t3 >> 6) & 0x3f0_3fff;
        let r4 = (t4 >> 8) & 0x00f_ffff;

        let s0 = u32::from_le_bytes([key[16], key[17], key[18], key[19]]);
        let s1 = u32::from_le_bytes([key[20], key[21], key[22], key[23]]);
        let s2 = u32::from_le_bytes([key[24], key[25], key[26], key[27]]);
        let s3 = u32::from_le_bytes([key[28], key[29], key[30], key[31]]);

        Self {
            r: [r0, r1, r2, r3, r4],
            s: [s0, s1, s2, s3],
            h: [0; 5],
            buf: [0; 16],
            buf_len: 0,
        }
    }

    fn process_block(&mut self, m: &[u8; 16], hibit: u64) {
        let r0 = self.r[0];
        let r1 = self.r[1];
        let r2 = self.r[2];
        let r3 = self.r[3];
        let r4 = self.r[4];
        let s1 = r1 * 5;
        let s2 = r2 * 5;
        let s3 = r3 * 5;
        let s4 = r4 * 5;

        let m0 = (u32::from_le_bytes([m[0], m[1], m[2], m[3]]) as u64) & 0x3ff_ffff;
        let m1 = ((u32::from_le_bytes([m[3], m[4], m[5], m[6]]) as u64) >> 2) & 0x3ff_ffff;
        let m2 = ((u32::from_le_bytes([m[6], m[7], m[8], m[9]]) as u64) >> 4) & 0x3ff_ffff;
        let m3 = ((u32::from_le_bytes([m[9], m[10], m[11], m[12]]) as u64) >> 6) & 0x3ff_ffff;
        let m4 = ((u32::from_le_bytes([m[12], m[13], m[14], m[15]]) as u64) >> 8) | hibit;

        let mut h0 = self.h[0] + m0;
        let mut h1 = self.h[1] + m1;
        let mut h2 = self.h[2] + m2;
        let mut h3 = self.h[3] + m3;
        let mut h4 = self.h[4] + m4;

        let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        let mut d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        let mut d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        let mut d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        let mut d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

        let mut c = d0 >> 26;
        h0 = d0 & 0x3ff_ffff;
        d1 += c;
        c = d1 >> 26;
        h1 = d1 & 0x3ff_ffff;
        d2 += c;
        c = d2 >> 26;
        h2 = d2 & 0x3ff_ffff;
        d3 += c;
        c = d3 >> 26;
        h3 = d3 & 0x3ff_ffff;
        d4 += c;
        c = d4 >> 26;
        h4 = d4 & 0x3ff_ffff;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x3ff_ffff;
        h1 += c;

        self.h = [h0, h1, h2, h3, h4];
    }

    fn update(&mut self, mut data: &[u8]) {
        if self.buf_len > 0 {
            let need = 16 - self.buf_len;
            if data.len() < need {
                self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
                self.buf_len += data.len();
                return;
            }
            self.buf[self.buf_len..16].copy_from_slice(&data[..need]);
            let blk = self.buf;
            self.process_block(&blk, 1u64 << 24);
            self.buf_len = 0;
            data = &data[need..];
        }
        while data.len() >= 16 {
            let mut blk = [0u8; 16];
            blk.copy_from_slice(&data[..16]);
            self.process_block(&blk, 1u64 << 24);
            data = &data[16..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn update_pad16(&mut self, len: usize) {
        let rem = len & 15;
        if rem != 0 {
            let zeros = [0u8; 16];
            self.update(&zeros[..16 - rem]);
        }
    }

    fn finalize(mut self) -> [u8; 16] {
        if self.buf_len > 0 {
            let mut blk = [0u8; 16];
            blk[..self.buf_len].copy_from_slice(&self.buf[..self.buf_len]);
            blk[self.buf_len] = 1;
            self.process_block(&blk, 0);
        }

        let mut h0 = self.h[0];
        let mut h1 = self.h[1];
        let mut h2 = self.h[2];
        let mut h3 = self.h[3];
        let mut h4 = self.h[4];

        let mut c = h1 >> 26;
        h1 &= 0x3ff_ffff;
        h2 += c;
        c = h2 >> 26;
        h2 &= 0x3ff_ffff;
        h3 += c;
        c = h3 >> 26;
        h3 &= 0x3ff_ffff;
        h4 += c;
        c = h4 >> 26;
        h4 &= 0x3ff_ffff;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x3ff_ffff;
        h1 += c;

        let mut g0 = h0 + 5;
        c = g0 >> 26;
        g0 &= 0x3ff_ffff;
        let mut g1 = h1 + c;
        c = g1 >> 26;
        g1 &= 0x3ff_ffff;
        let mut g2 = h2 + c;
        c = g2 >> 26;
        g2 &= 0x3ff_ffff;
        let mut g3 = h3 + c;
        c = g3 >> 26;
        g3 &= 0x3ff_ffff;
        let g4 = (h4 + c).wrapping_sub(1u64 << 26);

        let mut mask = (g4 >> 63).wrapping_sub(1);
        g0 &= mask;
        g1 &= mask;
        g2 &= mask;
        g3 &= mask;
        let g4_masked = g4 & mask;
        mask = !mask;
        h0 = (h0 & mask) | g0;
        h1 = (h1 & mask) | g1;
        h2 = (h2 & mask) | g2;
        h3 = (h3 & mask) | g3;
        h4 = (h4 & mask) | g4_masked;

        let w0 = ((h0) | (h1 << 26)) & 0xffff_ffff;
        let w1 = ((h1 >> 6) | (h2 << 20)) & 0xffff_ffff;
        let w2 = ((h2 >> 12) | (h3 << 14)) & 0xffff_ffff;
        let w3 = ((h3 >> 18) | (h4 << 8)) & 0xffff_ffff;

        let mut f = w0 + (self.s[0] as u64);
        let o0 = (f as u32).to_le_bytes();
        f = w1 + (self.s[1] as u64) + (f >> 32);
        let o1 = (f as u32).to_le_bytes();
        f = w2 + (self.s[2] as u64) + (f >> 32);
        let o2 = (f as u32).to_le_bytes();
        f = w3 + (self.s[3] as u64) + (f >> 32);
        let o3 = (f as u32).to_le_bytes();

        let mut tag = [0u8; 16];
        tag[0..4].copy_from_slice(&o0);
        tag[4..8].copy_from_slice(&o1);
        tag[8..12].copy_from_slice(&o2);
        tag[12..16].copy_from_slice(&o3);
        tag
    }
}

fn chacha20_poly1305_tag(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let blk0 = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&blk0[..32]);
    let mut mac = Poly1305::new(&otk);
    zeroize_slice(&mut otk);
    mac.update(aad);
    mac.update_pad16(aad.len());
    mac.update(ciphertext);
    mac.update_pad16(ciphertext.len());
    mac.update(&(aad.len() as u64).to_le_bytes());
    mac.update(&(ciphertext.len() as u64).to_le_bytes());
    mac.finalize()
}

pub fn chacha20_poly1305_seal_in_place(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    data: &mut [u8],
) -> [u8; 16] {
    chacha20_xor_in_place(key, 1, nonce, data);
    chacha20_poly1305_tag(key, nonce, aad, data)
}

pub fn chacha20_poly1305_open_in_place(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &mut [u8],
    tag: &[u8; 16],
) -> bool {
    let expected = chacha20_poly1305_tag(key, nonce, aad, ciphertext);
    if !ct_eq_slice(&expected, tag) {
        return false;
    }
    chacha20_xor_in_place(key, 1, nonce, ciphertext);
    true
}

// ============================================================================
// 4. AES-128-GCM (RFC 5116 / NIST SP 800-38D — 0x1301 必備後備套件，純 u64 GHASH)
// ============================================================================

const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

#[derive(Copy, Clone)]
struct Aes128 {
    rk: [[u8; 16]; 11],
}

impl Aes128 {
    fn new(key: &[u8; 16]) -> Self {
        const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
        let mut w = [0u8; 176];
        w[..16].copy_from_slice(key);
        let mut i = 4usize;
        while i < 44 {
            let prev = i * 4 - 4;
            let mut t = [w[prev], w[prev + 1], w[prev + 2], w[prev + 3]];
            if i % 4 == 0 {
                t = [
                    AES_SBOX[t[1] as usize] ^ RCON[i / 4 - 1],
                    AES_SBOX[t[2] as usize],
                    AES_SBOX[t[3] as usize],
                    AES_SBOX[t[0] as usize],
                ];
            }
            let base = (i - 4) * 4;
            let dst = i * 4;
            w[dst] = w[base] ^ t[0];
            w[dst + 1] = w[base + 1] ^ t[1];
            w[dst + 2] = w[base + 2] ^ t[2];
            w[dst + 3] = w[base + 3] ^ t[3];
            i += 1;
        }
        let mut rk = [[0u8; 16]; 11];
        let mut r = 0usize;
        while r < 11 {
            rk[r].copy_from_slice(&w[r * 16..(r + 1) * 16]);
            r += 1;
        }
        zeroize_slice(&mut w);
        Self { rk }
    }

    #[inline]
    fn xtime(x: u8) -> u8 {
        let mask = 0u8.wrapping_sub(x >> 7);
        (x << 1) ^ (0x1b & mask)
    }

    fn encrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        let mut s = *block;
        let mut i = 0usize;
        while i < 16 {
            s[i] ^= self.rk[0][i];
            i += 1;
        }
        let mut round = 1usize;
        while round <= 10 {
            i = 0;
            while i < 16 {
                s[i] = AES_SBOX[s[i] as usize];
                i += 1;
            }
            s.swap(1, 5);
            s.swap(5, 9);
            s.swap(9, 13);
            s.swap(2, 10);
            s.swap(6, 14);
            s.swap(15, 11);
            s.swap(11, 7);
            s.swap(7, 3);

            if round < 10 {
                let mut c = 0usize;
                while c < 16 {
                    let a0 = s[c];
                    let a1 = s[c + 1];
                    let a2 = s[c + 2];
                    let a3 = s[c + 3];
                    let t = a0 ^ a1 ^ a2 ^ a3;
                    s[c] ^= t ^ Self::xtime(a0 ^ a1);
                    s[c + 1] ^= t ^ Self::xtime(a1 ^ a2);
                    s[c + 2] ^= t ^ Self::xtime(a2 ^ a3);
                    s[c + 3] ^= t ^ Self::xtime(a3 ^ a0);
                    c += 4;
                }
            }
            i = 0;
            while i < 16 {
                s[i] ^= self.rk[round][i];
                i += 1;
            }
            round += 1;
        }
        s
    }
}

fn ghash_mul(x: (u64, u64), h: (u64, u64)) -> (u64, u64) {
    let mut zh = 0u64;
    let mut zl = 0u64;
    let mut vh = h.0;
    let mut vl = h.1;
    let mut i = 0usize;
    while i < 128 {
        let bit = if i < 64 {
            (x.0 >> (63 - i)) & 1
        } else {
            (x.1 >> (127 - i)) & 1
        };
        let mask = 0u64.wrapping_sub(bit);
        zh ^= vh & mask;
        zl ^= vl & mask;

        let lsb = vl & 1;
        let rmask = 0u64.wrapping_sub(lsb);
        vl = (vl >> 1) | (vh << 63);
        vh = (vh >> 1) ^ (0xe100_0000_0000_0000u64 & rmask);
        i += 1;
    }
    (zh, zl)
}

fn ghash_feed(mut y: (u64, u64), h: (u64, u64), data: &[u8]) -> (u64, u64) {
    let mut off = 0usize;
    while off < data.len() {
        let mut blk = [0u8; 16];
        let take = (data.len() - off).min(16);
        blk[..take].copy_from_slice(&data[off..off + take]);
        let bh = u64::from_be_bytes([blk[0], blk[1], blk[2], blk[3], blk[4], blk[5], blk[6], blk[7]]);
        let bl = u64::from_be_bytes([blk[8], blk[9], blk[10], blk[11], blk[12], blk[13], blk[14], blk[15]]);
        y = ghash_mul((y.0 ^ bh, y.1 ^ bl), h);
        off += take;
    }
    y
}

fn aes128_gcm_ctr_xor(aes: &Aes128, nonce: &[u8; 12], start_ctr: u32, data: &mut [u8]) {
    let mut ctr = start_ctr;
    let mut cb = [0u8; 16];
    cb[..12].copy_from_slice(nonce);
    let mut off = 0usize;
    while off < data.len() {
        cb[12..16].copy_from_slice(&ctr.to_be_bytes());
        let ks = aes.encrypt_block(&cb);
        let take = (data.len() - off).min(16);
        let mut i = 0usize;
        while i < take {
            data[off + i] ^= ks[i];
            i += 1;
        }
        off += take;
        ctr = ctr.wrapping_add(1);
    }
}

fn aes128_gcm_tag(aes: &Aes128, nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let h_blk = aes.encrypt_block(&[0u8; 16]);
    let h = (
        u64::from_be_bytes([h_blk[0], h_blk[1], h_blk[2], h_blk[3], h_blk[4], h_blk[5], h_blk[6], h_blk[7]]),
        u64::from_be_bytes([h_blk[8], h_blk[9], h_blk[10], h_blk[11], h_blk[12], h_blk[13], h_blk[14], h_blk[15]]),
    );
    let mut y = (0u64, 0u64);
    y = ghash_feed(y, h, aad);
    y = ghash_feed(y, h, ciphertext);
    let len_blk_h = (aad.len() as u64).wrapping_mul(8);
    let len_blk_l = (ciphertext.len() as u64).wrapping_mul(8);
    y = ghash_mul((y.0 ^ len_blk_h, y.1 ^ len_blk_l), h);

    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    let s = aes.encrypt_block(&j0);
    let mut tag = [0u8; 16];
    tag[0..8].copy_from_slice(&y.0.to_be_bytes());
    tag[8..16].copy_from_slice(&y.1.to_be_bytes());
    let mut i = 0usize;
    while i < 16 {
        tag[i] ^= s[i];
        i += 1;
    }
    tag
}

pub fn aes128_gcm_seal_in_place(
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    data: &mut [u8],
) -> [u8; 16] {
    let aes = Aes128::new(key);
    aes128_gcm_ctr_xor(&aes, nonce, 2, data);
    aes128_gcm_tag(&aes, nonce, aad, data)
}

pub fn aes128_gcm_open_in_place(
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &mut [u8],
    tag: &[u8; 16],
) -> bool {
    let aes = Aes128::new(key);
    let expected = aes128_gcm_tag(&aes, nonce, aad, ciphertext);
    if !ct_eq_slice(&expected, tag) {
        return false;
    }
    aes128_gcm_ctr_xor(&aes, nonce, 2, ciphertext);
    true
}

// ============================================================================
// 5. TLS 1.3 記錄層密鑰狀態與串流握手客戶端
// ============================================================================

#[derive(Copy, Clone)]
struct TrafficCipher {
    suite: u16,
    key: [u8; 32],
    iv: [u8; 12],
    seq: u64,
}

impl TrafficCipher {
    fn from_traffic_secret(suite: u16, secret: &[u8; 32]) -> Self {
        let mut key = [0u8; 32];
        let key_len = if suite == TLS_SUITE_AES_128_GCM_SHA256 { 16 } else { 32 };
        hkdf_expand_label(secret, b"key", b"", &mut key[..key_len]);
        let mut iv = [0u8; 12];
        hkdf_expand_label(secret, b"iv", b"", &mut iv);
        Self {
            suite,
            key,
            iv,
            seq: 0,
        }
    }

    fn next_nonce(&mut self) -> [u8; 12] {
        let mut n = self.iv;
        let seq_be = self.seq.to_be_bytes();
        let mut i = 0usize;
        while i < 8 {
            n[4 + i] ^= seq_be[i];
            i += 1;
        }
        self.seq = self.seq.wrapping_add(1);
        n
    }

    fn seal_record(&mut self, inner_type: u8, plaintext: &[u8], out_record: &mut [u8]) -> Option<usize> {
        let inner_len = plaintext.len() + 1;
        let ct_len = inner_len + TLS_AEAD_TAG_LEN;
        if ct_len > TLS_MAX_CIPHERTEXT_LEN || out_record.len() < TLS_RECORD_HEADER_LEN + ct_len {
            return None;
        }
        let hdr = [
            TLS_CONTENT_APPLICATION_DATA,
            0x03,
            0x03,
            ((ct_len >> 8) & 0xff) as u8,
            (ct_len & 0xff) as u8,
        ];
        out_record[..5].copy_from_slice(&hdr);
        out_record[5..5 + plaintext.len()].copy_from_slice(plaintext);
        out_record[5 + plaintext.len()] = inner_type;

        let nonce = self.next_nonce();
        let tag = if self.suite == TLS_SUITE_AES_128_GCM_SHA256 {
            let mut k16 = [0u8; 16];
            k16.copy_from_slice(&self.key[..16]);
            let t = aes128_gcm_seal_in_place(&k16, &nonce, &hdr, &mut out_record[5..5 + inner_len]);
            zeroize_slice(&mut k16);
            t
        } else {
            chacha20_poly1305_seal_in_place(&self.key, &nonce, &hdr, &mut out_record[5..5 + inner_len])
        };
        out_record[5 + inner_len..5 + ct_len].copy_from_slice(&tag);
        Some(5 + ct_len)
    }

    fn open_record_in_place(&mut self, hdr: &[u8; 5], payload: &mut [u8]) -> Option<(u8, usize)> {
        if payload.len() < TLS_AEAD_TAG_LEN + 1 {
            return None;
        }
        let ct_end = payload.len() - TLS_AEAD_TAG_LEN;
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&payload[ct_end..]);
        let nonce = self.next_nonce();

        let ok = if self.suite == TLS_SUITE_AES_128_GCM_SHA256 {
            let mut k16 = [0u8; 16];
            k16.copy_from_slice(&self.key[..16]);
            let r = aes128_gcm_open_in_place(&k16, &nonce, hdr, &mut payload[..ct_end], &tag);
            zeroize_slice(&mut k16);
            r
        } else {
            chacha20_poly1305_open_in_place(&self.key, &nonce, hdr, &mut payload[..ct_end], &tag)
        };
        if !ok {
            return None;
        }
        let mut pos = ct_end;
        while pos > 0 && payload[pos - 1] == 0 {
            pos -= 1;
        }
        if pos == 0 {
            return None;
        }
        let inner_type = payload[pos - 1];
        Some((inner_type, pos - 1))
    }

    fn zeroize(&mut self) {
        zeroize_slice(&mut self.key);
        zeroize_slice(&mut self.iv);
        self.seq = 0;
    }
}

/// 由時間戳、連線熵與計數器透過 HKDF-SHA256 派生確定性高品質會話亂數（ClientRandom / SessionId / X25519 私鑰）
pub fn derive_tls_entropy_material(
    seed: &[u8; 32],
    now_ms: u64,
    host: &str,
) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let mut salt = [0u8; 16];
    salt[0..8].copy_from_slice(&now_ms.to_le_bytes());
    salt[8..16].copy_from_slice(&(host.len() as u64).to_le_bytes());
    let prk = hkdf_extract(&salt, seed);
    let host_hash = Sha256::hash(host.as_bytes());
    let mut client_random = [0u8; 32];
    let mut session_id = [0u8; 32];
    let mut eph_priv = [0u8; 32];
    hkdf_expand_label(&prk, b"liberate crand", &host_hash, &mut client_random);
    hkdf_expand_label(&prk, b"liberate sid", &host_hash, &mut session_id);
    hkdf_expand_label(&prk, b"liberate x25519", &host_hash, &mut eph_priv);
    (client_random, session_id, eph_priv)
}

fn is_ipv4_literal(host: &str) -> bool {
    crate::parse_ipv4(host).is_some()
}

fn build_client_hello(
    host: &str,
    cfg: &Tls13ClientConfig,
    client_random: &[u8; 32],
    session_id: &[u8; 32],
    client_pub: &[u8; 32],
    out: &mut [u8],
) -> Option<usize> {
    if host.is_empty() || host.len() > 253 || (!cfg.allow_chacha20_poly1305 && !cfg.allow_aes_128_gcm) {
        return None;
    }
    let send_sni = !is_ipv4_literal(host);

    // out[0..5] 為 TLS Record Header，out[5..9] 為 Handshake Header
    let mut p = 9usize;
    if out.len() < 512 {
        return None;
    }
    // legacy_version = 0x0303
    out[p] = 0x03;
    out[p + 1] = 0x03;
    p += 2;
    // random (32B)
    out[p..p + 32].copy_from_slice(client_random);
    p += 32;
    // legacy_session_id (32B)
    out[p] = 32;
    p += 1;
    out[p..p + 32].copy_from_slice(session_id);
    p += 32;

    // cipher_suites
    let suite_cnt = (cfg.allow_chacha20_poly1305 as usize) + (cfg.allow_aes_128_gcm as usize);
    let suite_bytes = (suite_cnt * 2) as u16;
    out[p..p + 2].copy_from_slice(&suite_bytes.to_be_bytes());
    p += 2;
    if cfg.allow_chacha20_poly1305 {
        out[p..p + 2].copy_from_slice(&TLS_SUITE_CHACHA20_POLY1305_SHA256.to_be_bytes());
        p += 2;
    }
    if cfg.allow_aes_128_gcm {
        out[p..p + 2].copy_from_slice(&TLS_SUITE_AES_128_GCM_SHA256.to_be_bytes());
        p += 2;
    }

    // legacy_compression_methods = [0x00]
    out[p] = 1;
    out[p + 1] = 0;
    p += 2;

    let ext_len_pos = p;
    p += 2;

    // Extension 0x0000: server_name (僅 DNS 主機名稱發送，IPv4 字面量不發送 SNI 以符合 RFC 6066)
    if send_sni {
        let hb = host.as_bytes();
        let name_len = hb.len() as u16;
        let list_len = name_len + 3;
        let ext_len = list_len + 2;
        if p + 4 + (ext_len as usize) > out.len() {
            return None;
        }
        out[p..p + 2].copy_from_slice(&0x0000u16.to_be_bytes());
        out[p + 2..p + 4].copy_from_slice(&ext_len.to_be_bytes());
        out[p + 4..p + 6].copy_from_slice(&list_len.to_be_bytes());
        out[p + 6] = 0x00; // host_name
        out[p + 7..p + 9].copy_from_slice(&name_len.to_be_bytes());
        out[p + 9..p + 9 + hb.len()].copy_from_slice(hb);
        p += 9 + hb.len();
    }

    // Extension 0x002b: supported_versions = [TLS 1.3 (0x0304)]
    out[p..p + 7].copy_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);
    p += 7;

    // Extension 0x000a: supported_groups = [x25519 (0x001d)]
    out[p..p + 8].copy_from_slice(&[0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d]);
    p += 8;

    // Extension 0x000d: signature_algorithms
    let sig_algs: [u8; 20] = [
        0x00, 0x0d, 0x00, 0x10, 0x00, 0x0e,
        0x04, 0x03, // ecdsa_secp256r1_sha256
        0x05, 0x03, // ecdsa_secp384r1_sha384
        0x08, 0x04, // rsa_pss_rsae_sha256
        0x08, 0x05, // rsa_pss_rsae_sha384
        0x08, 0x06, // rsa_pss_rsae_sha512
        0x08, 0x09, // rsa_pss_pss_sha256
        0x08, 0x07, // ed25519
    ];
    out[p..p + sig_algs.len()].copy_from_slice(&sig_algs);
    p += sig_algs.len();

    // Extension 0x002d: psk_key_exchange_modes = [psk_dhe_ke (0x01)]
    out[p..p + 6].copy_from_slice(&[0x00, 0x2d, 0x00, 0x02, 0x01, 0x01]);
    p += 6;

    // Extension 0x0033: key_share = x25519 (32B)
    out[p..p + 10].copy_from_slice(&[0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]);
    p += 10;
    out[p..p + 32].copy_from_slice(client_pub);
    p += 32;

    let ext_total = (p - (ext_len_pos + 2)) as u16;
    out[ext_len_pos..ext_len_pos + 2].copy_from_slice(&ext_total.to_be_bytes());

    let hs_body_len = p - 9;
    out[5] = TLS_HS_CLIENT_HELLO;
    out[6] = ((hs_body_len >> 16) & 0xff) as u8;
    out[7] = ((hs_body_len >> 8) & 0xff) as u8;
    out[8] = (hs_body_len & 0xff) as u8;

    let rec_len = (p - 5) as u16;
    out[0] = TLS_CONTENT_HANDSHAKE;
    out[1] = 0x03;
    out[2] = 0x01;
    out[3..5].copy_from_slice(&rec_len.to_be_bytes());
    Some(p)
}

fn parse_server_hello(
    hs_msg: &[u8],
    cfg: &Tls13ClientConfig,
    expected_sid: &[u8; 32],
) -> Result<(u16, [u8; 32]), TlsError<()>> {
    if hs_msg.len() < 4 + 38 || hs_msg[0] != TLS_HS_SERVER_HELLO {
        return Err(TlsError::BadServerHello);
    }
    let hs_len = ((hs_msg[1] as usize) << 16) | ((hs_msg[2] as usize) << 8) | (hs_msg[3] as usize);
    if 4 + hs_len != hs_msg.len() {
        return Err(TlsError::BadServerHello);
    }
    let body = &hs_msg[4..];
    if body[0] != 0x03 || body[1] != 0x03 {
        return Err(TlsError::UnsupportedVersion);
    }
    if ct_eq_slice(&body[2..34], &HELLO_RETRY_REQUEST_RANDOM) {
        return Err(TlsError::HelloRetryUnsupported);
    }
    let sid_len = body[34] as usize;
    if sid_len > 32 || 35 + sid_len + 5 > body.len() {
        return Err(TlsError::BadServerHello);
    }
    if sid_len != 0 && !ct_eq_slice(&body[35..35 + sid_len], expected_sid) {
        return Err(TlsError::BadServerHello);
    }
    let mut p = 35 + sid_len;
    let suite = u16::from_be_bytes([body[p], body[p + 1]]);
    let suite_allowed = (suite == TLS_SUITE_CHACHA20_POLY1305_SHA256 && cfg.allow_chacha20_poly1305)
        || (suite == TLS_SUITE_AES_128_GCM_SHA256 && cfg.allow_aes_128_gcm);
    if !suite_allowed {
        return Err(TlsError::UnsupportedCipherSuite);
    }
    if body[p + 2] != 0x00 {
        return Err(TlsError::BadServerHello);
    }
    p += 3;
    let ext_total = u16::from_be_bytes([body[p], body[p + 1]]) as usize;
    p += 2;
    if p + ext_total != body.len() {
        return Err(TlsError::BadServerHello);
    }

    let mut saw_tls13 = false;
    let mut server_pub: Option<[u8; 32]> = None;
    while p < body.len() {
        if p + 4 > body.len() {
            return Err(TlsError::BadServerHello);
        }
        let ext_type = u16::from_be_bytes([body[p], body[p + 1]]);
        let ext_len = u16::from_be_bytes([body[p + 2], body[p + 3]]) as usize;
        p += 4;
        if p + ext_len > body.len() {
            return Err(TlsError::BadServerHello);
        }
        let ed = &body[p..p + ext_len];
        match ext_type {
            0x002b => {
                if ed.len() != 2 || ed[0] != 0x03 || ed[1] != 0x04 {
                    return Err(TlsError::UnsupportedVersion);
                }
                saw_tls13 = true;
            }
            0x0033 => {
                if ed.len() != 36 {
                    return Err(TlsError::InvalidKeyShare);
                }
                let grp = u16::from_be_bytes([ed[0], ed[1]]);
                let klen = u16::from_be_bytes([ed[2], ed[3]]) as usize;
                if grp != 0x001d || klen != 32 {
                    return Err(TlsError::InvalidKeyShare);
                }
                let mut sp = [0u8; 32];
                sp.copy_from_slice(&ed[4..36]);
                server_pub = Some(sp);
            }
            _ => {}
        }
        p += ext_len;
    }
    if !saw_tls13 {
        return Err(TlsError::UnsupportedVersion);
    }
    match server_pub {
        Some(sp) => Ok((suite, sp)),
        None => Err(TlsError::InvalidKeyShare),
    }
}

/// 流式萃取 `Certificate (11)` 訊息中首張葉端 X.509 DER 憑證之 SHA-256 指紋（零大型緩衝佔用）
struct LeafCertStreamer {
    pos: usize,
    ctx_len: usize,
    hdr_stage_end: usize,
    cert_len_bytes: [u8; 3],
    leaf_len: usize,
    leaf_fed: usize,
    hasher: Sha256,
    done_digest: Option<[u8; 32]>,
}

impl LeafCertStreamer {
    const fn new() -> Self {
        Self {
            pos: 0,
            ctx_len: 0,
            hdr_stage_end: 0,
            cert_len_bytes: [0; 3],
            leaf_len: 0,
            leaf_fed: 0,
            hasher: Sha256::new(),
            done_digest: None,
        }
    }

    fn feed(&mut self, data: &[u8]) {
        if self.done_digest.is_some() {
            return;
        }
        let mut i = 0usize;
        while i < data.len() {
            let b = data[i];
            if self.pos == 0 {
                self.ctx_len = b as usize;
                self.hdr_stage_end = 1 + self.ctx_len + 3 + 3;
                self.pos += 1;
                i += 1;
                continue;
            }
            if self.pos < self.hdr_stage_end {
                let cert_len_start = 1 + self.ctx_len + 3;
                if self.pos >= cert_len_start {
                    self.cert_len_bytes[self.pos - cert_len_start] = b;
                    if self.pos + 1 == self.hdr_stage_end {
                        self.leaf_len = ((self.cert_len_bytes[0] as usize) << 16)
                            | ((self.cert_len_bytes[1] as usize) << 8)
                            | (self.cert_len_bytes[2] as usize);
                        if self.leaf_len == 0 {
                            self.done_digest = Some(self.hasher.finalize());
                            return;
                        }
                    }
                }
                self.pos += 1;
                i += 1;
                continue;
            }
            let rem_leaf = self.leaf_len.saturating_sub(self.leaf_fed);
            if rem_leaf > 0 {
                let avail = (data.len() - i).min(rem_leaf);
                self.hasher.update(&data[i..i + avail]);
                self.leaf_fed += avail;
                self.pos += avail;
                i += avail;
                if self.leaf_fed == self.leaf_len {
                    self.done_digest = Some(self.hasher.finalize());
                    return;
                }
            } else {
                break;
            }
        }
    }
}

fn read_exact_or_clean_eof<T: TlsTransport>(
    transport: &mut T,
    dst: &mut [u8],
) -> Result<bool, TlsError<T::Error>> {
    let mut filled = 0usize;
    while filled < dst.len() {
        let n = transport
            .tls_recv(&mut dst[filled..])
            .map_err(TlsError::Transport)?;
        if n == 0 {
            if filled == 0 {
                return Ok(false);
            }
            return Err(TlsError::UnexpectedEof);
        }
        filled += n;
    }
    Ok(true)
}

fn read_exact<T: TlsTransport>(transport: &mut T, dst: &mut [u8]) -> Result<(), TlsError<T::Error>> {
    if !read_exact_or_clean_eof(transport, dst)? {
        return Err(TlsError::UnexpectedEof);
    }
    Ok(())
}

pub struct Tls13Client {
    suite: u16,
    c_ap: TrafficCipher,
    s_ap: TrafficCipher,
    peer_leaf_cert_sha256: Option<[u8; 32]>,
    post_hs_skip_rem: usize,
    post_hs_hdr: [u8; 4],
    post_hs_hdr_have: usize,
    peer_closed: bool,
    received_any_app_data: bool,
}

impl Tls13Client {
    pub const fn cipher_suite(&self) -> u16 {
        self.suite
    }

    pub const fn peer_leaf_cert_sha256(&self) -> Option<[u8; 32]> {
        self.peer_leaf_cert_sha256
    }

    /// 執行完整 RFC 8446 TLS 1.3 客戶端握手並切換至 Application Traffic 加密通道
    pub fn connect<T: TlsTransport>(
        transport: &mut T,
        scratch: &mut Tls13Scratch,
        host: &str,
        cfg: &Tls13ClientConfig,
        entropy_seed: &[u8; 32],
        now_ms: u64,
    ) -> Result<Self, TlsError<T::Error>> {
        scratch.reset();
        let (client_random, session_id, mut eph_priv) =
            derive_tls_entropy_material(entropy_seed, now_ms, host);
        let client_pub = x25519_public_from_private(&eph_priv);

        let ch_total = build_client_hello(
            host,
            cfg,
            &client_random,
            &session_id,
            &client_pub,
            &mut scratch.tx_buf,
        )
        .ok_or(TlsError::InvalidHostname)?;

        let mut transcript = Sha256::new();
        transcript.update(&scratch.tx_buf[5..ch_total]);

        transport
            .tls_send_all(&scratch.tx_buf[..ch_total])
            .map_err(TlsError::Transport)?;

        // 讀取 ServerHello（支援略過前置 ChangeCipherSpec 及回報明文 Alert）
        let (suite, server_pub) = loop {
            let mut hdr = [0u8; 5];
            read_exact(transport, &mut hdr)?;
            let rtype = hdr[0];
            let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            if rlen == 0 || rlen > TLS_MAX_CIPHERTEXT_LEN {
                zeroize_slice(&mut eph_priv);
                return Err(TlsError::RecordOverflow);
            }
            read_exact(transport, &mut scratch.record_buf[..rlen])?;
            if rtype == TLS_CONTENT_CHANGE_CIPHER_SPEC {
                continue;
            }
            if rtype == TLS_CONTENT_ALERT {
                let code = if rlen >= 2 { scratch.record_buf[1] } else { 0 };
                zeroize_slice(&mut eph_priv);
                return Err(TlsError::PeerAlert(code));
            }
            if rtype != TLS_CONTENT_HANDSHAKE {
                zeroize_slice(&mut eph_priv);
                return Err(TlsError::UnexpectedMessage);
            }
            let sh_slice = &scratch.record_buf[..rlen];
            let parsed = parse_server_hello(sh_slice, cfg, &session_id).map_err(|e| match e {
                TlsError::BadServerHello => TlsError::BadServerHello,
                TlsError::HelloRetryUnsupported => TlsError::HelloRetryUnsupported,
                TlsError::UnsupportedVersion => TlsError::UnsupportedVersion,
                TlsError::UnsupportedCipherSuite => TlsError::UnsupportedCipherSuite,
                TlsError::InvalidKeyShare => TlsError::InvalidKeyShare,
                _ => TlsError::HandshakeFailure,
            });
            match parsed {
                Ok(v) => {
                    transcript.update(sh_slice);
                    break v;
                }
                Err(err) => {
                    zeroize_slice(&mut eph_priv);
                    return Err(err);
                }
            }
        };

        // X25519 共享密鑰與 RFC 8446 §7.4.2 全零低階點檢查
        let mut shared_secret = x25519_scalarmult(&eph_priv, &server_pub);
        zeroize_slice(&mut eph_priv);
        if ct_eq_slice(&shared_secret, &[0u8; 32]) {
            return Err(TlsError::InvalidKeyShare);
        }

        // TLS 1.3 Key Schedule: Early -> Handshake Secrets
        let zeros = [0u8; 32];
        let empty_hash = Sha256::hash(b"");
        let early_secret = hkdf_extract(&zeros, &zeros);
        let derived_early = derive_secret(&early_secret, b"derived", &empty_hash);
        let mut hs_secret = hkdf_extract(&derived_early, &shared_secret);
        zeroize_slice(&mut shared_secret);

        let hello_hash = transcript.finalize();
        let mut c_hs_traffic = derive_secret(&hs_secret, b"c hs traffic", &hello_hash);
        let mut s_hs_traffic = derive_secret(&hs_secret, b"s hs traffic", &hello_hash);

        let mut c_hs_cipher = TrafficCipher::from_traffic_secret(suite, &c_hs_traffic);
        let mut s_hs_cipher = TrafficCipher::from_traffic_secret(suite, &s_hs_traffic);

        // 串流解密並驗證 EncryptedExtensions -> [CertificateRequest] -> [Certificate] -> [CertificateVerify] -> Finished
        let mut saw_ee = false;
        let mut server_finished_ok = false;
        let mut hs_hdr = [0u8; 4];
        let mut hs_hdr_have = 0usize;
        let mut hs_type = 0u8;
        let mut hs_rem = 0usize;
        let mut pre_fin_hash = [0u8; 32];
        let mut fin_buf = [0u8; 32];
        let mut fin_pos = 0usize;
        let mut cert_streamer = LeafCertStreamer::new();

        while !server_finished_ok {
            let mut hdr = [0u8; 5];
            read_exact(transport, &mut hdr)?;
            let rtype = hdr[0];
            let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            if rlen == 0 || rlen > TLS_MAX_CIPHERTEXT_LEN {
                c_hs_cipher.zeroize();
                s_hs_cipher.zeroize();
                return Err(TlsError::RecordOverflow);
            }
            read_exact(transport, &mut scratch.record_buf[..rlen])?;
            if rtype == TLS_CONTENT_CHANGE_CIPHER_SPEC {
                continue;
            }
            if rtype == TLS_CONTENT_ALERT {
                let code = if rlen >= 2 { scratch.record_buf[1] } else { 0 };
                c_hs_cipher.zeroize();
                s_hs_cipher.zeroize();
                return Err(TlsError::PeerAlert(code));
            }
            if rtype != TLS_CONTENT_APPLICATION_DATA {
                c_hs_cipher.zeroize();
                s_hs_cipher.zeroize();
                return Err(TlsError::BadRecordHeader);
            }

            let Some((inner_type, pt_len)) =
                s_hs_cipher.open_record_in_place(&hdr, &mut scratch.record_buf[..rlen])
            else {
                c_hs_cipher.zeroize();
                s_hs_cipher.zeroize();
                return Err(TlsError::BadRecordMac);
            };

            if inner_type == TLS_CONTENT_ALERT {
                let code = if pt_len >= 2 { scratch.record_buf[1] } else { 0 };
                c_hs_cipher.zeroize();
                s_hs_cipher.zeroize();
                return Err(TlsError::PeerAlert(code));
            }
            if inner_type != TLS_CONTENT_HANDSHAKE {
                c_hs_cipher.zeroize();
                s_hs_cipher.zeroize();
                return Err(TlsError::UnexpectedMessage);
            }

            let mut off = 0usize;
            while off < pt_len {
                if server_finished_ok {
                    c_hs_cipher.zeroize();
                    s_hs_cipher.zeroize();
                    return Err(TlsError::UnexpectedMessage);
                }
                if hs_hdr_have < 4 {
                    let take = (4 - hs_hdr_have).min(pt_len - off);
                    hs_hdr[hs_hdr_have..hs_hdr_have + take]
                        .copy_from_slice(&scratch.record_buf[off..off + take]);
                    hs_hdr_have += take;
                    off += take;
                    if hs_hdr_have < 4 {
                        continue;
                    }
                    hs_type = hs_hdr[0];
                    hs_rem = ((hs_hdr[1] as usize) << 16)
                        | ((hs_hdr[2] as usize) << 8)
                        | (hs_hdr[3] as usize);

                    if !saw_ee {
                        if hs_type != TLS_HS_ENCRYPTED_EXTENSIONS {
                            c_hs_cipher.zeroize();
                            s_hs_cipher.zeroize();
                            return Err(TlsError::UnexpectedMessage);
                        }
                        saw_ee = true;
                    } else if !matches!(
                        hs_type,
                        TLS_HS_CERTIFICATE_REQUEST
                            | TLS_HS_CERTIFICATE
                            | TLS_HS_CERTIFICATE_VERIFY
                            | TLS_HS_FINISHED
                    ) {
                        c_hs_cipher.zeroize();
                        s_hs_cipher.zeroize();
                        return Err(TlsError::UnexpectedMessage);
                    }

                    if hs_type == TLS_HS_FINISHED {
                        if hs_rem != 32 {
                            c_hs_cipher.zeroize();
                            s_hs_cipher.zeroize();
                            return Err(TlsError::HandshakeFailure);
                        }
                        pre_fin_hash = transcript.finalize();
                        fin_pos = 0;
                    }
                    transcript.update(&hs_hdr);
                }

                if hs_rem > 0 && off < pt_len {
                    let take = hs_rem.min(pt_len - off);
                    let chunk = &scratch.record_buf[off..off + take];
                    transcript.update(chunk);
                    if hs_type == TLS_HS_CERTIFICATE {
                        cert_streamer.feed(chunk);
                    } else if hs_type == TLS_HS_FINISHED {
                        fin_buf[fin_pos..fin_pos + take].copy_from_slice(chunk);
                        fin_pos += take;
                    }
                    hs_rem -= take;
                    off += take;
                }

                if hs_hdr_have == 4 && hs_rem == 0 {
                    if hs_type == TLS_HS_FINISHED {
                        let mut s_fin_key = [0u8; 32];
                        hkdf_expand_label(&s_hs_traffic, b"finished", b"", &mut s_fin_key);
                        let expected_fin = hmac_sha256(&s_fin_key, &pre_fin_hash);
                        zeroize_slice(&mut s_fin_key);
                        if !ct_eq_slice(&fin_buf, &expected_fin) {
                            c_hs_cipher.zeroize();
                            s_hs_cipher.zeroize();
                            return Err(TlsError::HandshakeFailure);
                        }
                        server_finished_ok = true;
                    }
                    hs_hdr_have = 0;
                }
            }
        }

        // 若啟用憑證指紋釘選，於傳送 ClientFinished 前強制常數時間核對葉端憑證 SHA-256
        if let TlsVerifyPolicy::PinnedLeafSha256(ref pinned) = cfg.verify_policy {
            let Some(ref actual) = cert_streamer.done_digest else {
                c_hs_cipher.zeroize();
                s_hs_cipher.zeroize();
                return Err(TlsError::CertificateVerifyFailed);
            };
            if !ct_eq_slice(actual, pinned) {
                c_hs_cipher.zeroize();
                s_hs_cipher.zeroize();
                return Err(TlsError::CertificateVerifyFailed);
            }
        }

        // 派生 Application Traffic Secrets（依據 RFC 8446 §7.1 使用 ClientHello..server Finished 之雜湊）
        let post_s_fin_hash = transcript.finalize();
        let derived_hs = derive_secret(&hs_secret, b"derived", &empty_hash);
        zeroize_slice(&mut hs_secret);
        let mut master_secret = hkdf_extract(&derived_hs, &zeros);
        let mut c_ap_traffic = derive_secret(&master_secret, b"c ap traffic", &post_s_fin_hash);
        let mut s_ap_traffic = derive_secret(&master_secret, b"s ap traffic", &post_s_fin_hash);
        zeroize_slice(&mut master_secret);

        let c_ap = TrafficCipher::from_traffic_secret(suite, &c_ap_traffic);
        let s_ap = TrafficCipher::from_traffic_secret(suite, &s_ap_traffic);
        zeroize_slice(&mut c_ap_traffic);
        zeroize_slice(&mut s_ap_traffic);

        // 傳送加密 Client Finished（以 Client Handshake Key 封裝）
        let mut c_fin_key = [0u8; 32];
        hkdf_expand_label(&c_hs_traffic, b"finished", b"", &mut c_fin_key);
        let c_verify = hmac_sha256(&c_fin_key, &post_s_fin_hash);
        zeroize_slice(&mut c_fin_key);
        zeroize_slice(&mut c_hs_traffic);
        zeroize_slice(&mut s_hs_traffic);

        let mut c_fin_msg = [0u8; 36];
        c_fin_msg[0] = TLS_HS_FINISHED;
        c_fin_msg[3] = 32;
        c_fin_msg[4..36].copy_from_slice(&c_verify);

        let c_fin_rec_len = c_hs_cipher
            .seal_record(TLS_CONTENT_HANDSHAKE, &c_fin_msg, &mut scratch.tx_buf)
            .ok_or(TlsError::RecordOverflow)?;
        c_hs_cipher.zeroize();
        s_hs_cipher.zeroize();
        zeroize_slice(&mut c_fin_msg);

        transport
            .tls_send_all(&scratch.tx_buf[..c_fin_rec_len])
            .map_err(TlsError::Transport)?;

        Ok(Self {
            suite,
            c_ap,
            s_ap,
            peer_leaf_cert_sha256: cert_streamer.done_digest,
            post_hs_skip_rem: 0,
            post_hs_hdr: [0; 4],
            post_hs_hdr_have: 0,
            peer_closed: false,
            received_any_app_data: false,
        })
    }

    /// 將應用層資料（如 HTTP/1.1 請求或雲端備份封包）分塊加密傳送
    pub fn send_all<T: TlsTransport>(
        &mut self,
        transport: &mut T,
        scratch: &mut Tls13Scratch,
        mut data: &[u8],
    ) -> Result<(), TlsError<T::Error>> {
        while !data.is_empty() {
            let chunk_len = data.len().min(1024);
            let rec_len = self
                .c_ap
                .seal_record(
                    TLS_CONTENT_APPLICATION_DATA,
                    &data[..chunk_len],
                    &mut scratch.tx_buf,
                )
                .ok_or(TlsError::RecordOverflow)?;
            transport
                .tls_send_all(&scratch.tx_buf[..rec_len])
                .map_err(TlsError::Transport)?;
            data = &data[chunk_len..];
        }
        Ok(())
    }

    /// 讀取解密後之應用層資料（自動略過後握手 `NewSessionTicket` 並處理 `close_notify` EOF）
    pub fn recv<T: TlsTransport>(
        &mut self,
        transport: &mut T,
        scratch: &mut Tls13Scratch,
        out: &mut [u8],
    ) -> Result<usize, TlsError<T::Error>> {
        if out.is_empty() {
            return Ok(0);
        }
        if scratch.app_offset < scratch.app_end {
            let avail = (scratch.app_end - scratch.app_offset).min(out.len());
            out[..avail]
                .copy_from_slice(&scratch.record_buf[scratch.app_offset..scratch.app_offset + avail]);
            scratch.app_offset += avail;
            return Ok(avail);
        }
        if self.peer_closed {
            return Ok(0);
        }

        loop {
            let mut hdr = [0u8; 5];
            if !read_exact_or_clean_eof(transport, &mut hdr)? {
                if self.received_any_app_data && self.post_hs_hdr_have == 0 && self.post_hs_skip_rem == 0 {
                    self.peer_closed = true;
                    return Ok(0);
                }
                return Err(TlsError::UnexpectedEof);
            }
            let rtype = hdr[0];
            let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            if rlen == 0 || rlen > TLS_MAX_CIPHERTEXT_LEN {
                return Err(TlsError::RecordOverflow);
            }
            read_exact(transport, &mut scratch.record_buf[..rlen])?;
            if rtype == TLS_CONTENT_CHANGE_CIPHER_SPEC {
                continue;
            }
            if rtype == TLS_CONTENT_ALERT {
                let code = if rlen >= 2 { scratch.record_buf[1] } else { 0 };
                if code == 0 {
                    self.peer_closed = true;
                    return Ok(0);
                }
                return Err(TlsError::PeerAlert(code));
            }
            if rtype != TLS_CONTENT_APPLICATION_DATA {
                return Err(TlsError::BadRecordHeader);
            }

            let (inner_type, pt_len) = self
                .s_ap
                .open_record_in_place(&hdr, &mut scratch.record_buf[..rlen])
                .ok_or(TlsError::BadRecordMac)?;

            match inner_type {
                TLS_CONTENT_APPLICATION_DATA => {
                    if pt_len == 0 {
                        continue;
                    }
                    self.received_any_app_data = true;
                    let take = pt_len.min(out.len());
                    out[..take].copy_from_slice(&scratch.record_buf[..take]);
                    scratch.app_offset = take;
                    scratch.app_end = pt_len;
                    return Ok(take);
                }
                TLS_CONTENT_HANDSHAKE => {
                    // 支援跨紀錄分片之 NewSessionTicket (4) 後握手訊息略過
                    let mut off = 0usize;
                    while off < pt_len {
                        if self.post_hs_skip_rem > 0 {
                            let skip = self.post_hs_skip_rem.min(pt_len - off);
                            self.post_hs_skip_rem -= skip;
                            off += skip;
                            continue;
                        }
                        let take = (4 - self.post_hs_hdr_have).min(pt_len - off);
                        self.post_hs_hdr[self.post_hs_hdr_have..self.post_hs_hdr_have + take]
                            .copy_from_slice(&scratch.record_buf[off..off + take]);
                        self.post_hs_hdr_have += take;
                        off += take;
                        if self.post_hs_hdr_have == 4 {
                            if self.post_hs_hdr[0] != TLS_HS_NEW_SESSION_TICKET {
                                return Err(TlsError::UnexpectedMessage);
                            }
                            self.post_hs_skip_rem = ((self.post_hs_hdr[1] as usize) << 16)
                                | ((self.post_hs_hdr[2] as usize) << 8)
                                | (self.post_hs_hdr[3] as usize);
                            self.post_hs_hdr_have = 0;
                        }
                    }
                }
                TLS_CONTENT_ALERT => {
                    let code = if pt_len >= 2 { scratch.record_buf[1] } else { 0 };
                    if code == 0 {
                        self.peer_closed = true;
                        return Ok(0);
                    }
                    return Err(TlsError::PeerAlert(code));
                }
                _ => return Err(TlsError::UnexpectedMessage),
            }
        }
    }

    pub fn send_close_notify<T: TlsTransport>(
        &mut self,
        transport: &mut T,
        scratch: &mut Tls13Scratch,
    ) {
        if let Some(n) = self
            .c_ap
            .seal_record(TLS_CONTENT_ALERT, &[1, 0], &mut scratch.tx_buf)
        {
            let _ = transport.tls_send_all(&scratch.tx_buf[..n]);
        }
        self.zeroize();
    }

    pub fn zeroize(&mut self) {
        self.c_ap.zeroize();
        self.s_ap.zeroize();
    }
}

impl Drop for Tls13Client {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_to_vec(s: &str) -> std::vec::Vec<u8> {
        let clean: std::vec::Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        assert_eq!(clean.len() % 2, 0);
        let mut out = std::vec::Vec::with_capacity(clean.len() / 2);
        for chunk in clean.chunks(2) {
            let hi = (chunk[0] as char).to_digit(16).unwrap() as u8;
            let lo = (chunk[1] as char).to_digit(16).unwrap() as u8;
            out.push((hi << 4) | lo);
        }
        out
    }

    fn hex_32(s: &str) -> [u8; 32] {
        let v = hex_to_vec(s);
        assert_eq!(v.len(), 32);
        let mut a = [0u8; 32];
        a.copy_from_slice(&v);
        a
    }

    #[test]
    fn verify_sha256_and_hkdf_rfc5869_vectors() {
        assert_eq!(
            Sha256::hash(b""),
            hex_32("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        );
        assert_eq!(
            Sha256::hash(b"abc"),
            hex_32("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );

        let ikm = [0x0bu8; 22];
        let salt = hex_to_vec("000102030405060708090a0b0c");
        let info = hex_to_vec("f0f1f2f3f4f5f6f7f8f9");
        let prk = hkdf_extract(&salt, &ikm);
        assert_eq!(
            prk,
            hex_32("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
        );
        let mut okm = [0u8; 42];
        hkdf_expand(&prk, &info, &mut okm);
        assert_eq!(
            &okm[..],
            &hex_to_vec(
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
            )[..]
        );
    }

    #[test]
    fn verify_x25519_rfc7748_dh_vectors() {
        let alice_priv = hex_32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let alice_pub = x25519_public_from_private(&alice_priv);
        assert_eq!(
            alice_pub,
            hex_32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        );

        let bob_priv = hex_32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let bob_pub = x25519_public_from_private(&bob_priv);
        assert_eq!(
            bob_pub,
            hex_32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
        );

        let expected_shared =
            hex_32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        assert_eq!(x25519_scalarmult(&alice_priv, &bob_pub), expected_shared);
        assert_eq!(x25519_scalarmult(&bob_priv, &alice_pub), expected_shared);
    }

    #[test]
    fn verify_chacha20_poly1305_rfc8439_and_aes128_gcm_nist_vectors() {
        let mut key = [0u8; 32];
        for (i, b) in key.iter_mut().enumerate() {
            *b = 0x80 + (i as u8);
        }
        let nonce = [0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47];
        let aad = [0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7];
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let mut buf = pt.to_vec();
        let tag = chacha20_poly1305_seal_in_place(&key, &nonce, &aad, &mut buf);
        assert_eq!(&buf[..8], &hex_to_vec("d31a8d34648e60db")[..]);
        assert_eq!(&tag[..], &hex_to_vec("1ae10b594f09e26a7e902ecbd0600691")[..]);
        assert!(chacha20_poly1305_open_in_place(&key, &nonce, &aad, &mut buf, &tag));
        assert_eq!(&buf[..], &pt[..]);

        // NIST SP 800-38D Test Case 2 (AES-128-GCM)
        let gcm_key = [0u8; 16];
        let gcm_iv = [0u8; 12];
        let mut gcm_buf = [0u8; 16];
        let gcm_tag = aes128_gcm_seal_in_place(&gcm_key, &gcm_iv, &[], &mut gcm_buf);
        assert_eq!(&gcm_buf[..], &hex_to_vec("0388dace60b6a392f328c2b971b2fe78")[..]);
        assert_eq!(&gcm_tag[..], &hex_to_vec("ab6e47d42cec13bdf53a67b21257bddf")[..]);
        assert!(aes128_gcm_open_in_place(&gcm_key, &gcm_iv, &[], &mut gcm_buf, &gcm_tag));
        assert_eq!(gcm_buf, [0u8; 16]);
    }

    #[test]
    fn verify_live_loopback_tls13_handshake_and_pinning_with_openssl() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        use std::process::{Child, Command, Stdio};
        use std::time::Duration;

        if Command::new("openssl").arg("version").output().is_err() {
            return;
        }

        let pid = std::process::id();
        let tmp = std::env::temp_dir();
        let cert_pem = tmp.join(std::format!("liberate-tls13-{pid}.pem"));
        let key_pem = tmp.join(std::format!("liberate-tls13-{pid}.key"));
        let cert_der = tmp.join(std::format!("liberate-tls13-{pid}.der"));

        let gen_ok = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-sha256",
                "-days",
                "1",
                "-nodes",
                "-subj",
                "/CN=localhost",
                "-keyout",
            ])
            .arg(&key_pem)
            .arg("-out")
            .arg(&cert_pem)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        assert!(gen_ok, "openssl req -x509 failed");

        let der_ok = Command::new("openssl")
            .args(["x509", "-in"])
            .arg(&cert_pem)
            .args(["-outform", "DER", "-out"])
            .arg(&cert_der)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        assert!(der_ok, "openssl x509 DER conversion failed");

        let der_bytes = std::fs::read(&cert_der).expect("read cert.der");
        let expected_cert_fp = Sha256::hash(&der_bytes);

        let port = {
            let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
            l.local_addr().unwrap().port()
        };

        struct ServerGuard {
            child: Child,
            files: [std::path::PathBuf; 3],
        }
        impl Drop for ServerGuard {
            fn drop(&mut self) {
                let _ = self.child.kill();
                let _ = self.child.wait();
                for f in &self.files {
                    let _ = std::fs::remove_file(f);
                }
            }
        }

        let child = Command::new("openssl")
            .args(["s_server", "-accept", &std::format!("{port}"), "-cert"])
            .arg(&cert_pem)
            .arg("-key")
            .arg(&key_pem)
            .arg("-www")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn openssl s_server");
        let _guard = ServerGuard {
            child,
            files: [cert_pem, key_pem, cert_der],
        };

        struct StdTcpTransport(TcpStream);
        impl TlsTransport for StdTcpTransport {
            type Error = std::io::Error;
            fn tls_send_all(&mut self, data: &[u8]) -> Result<(), Self::Error> {
                self.0.write_all(data)
            }
            fn tls_recv(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
                self.0.read(buf)
            }
        }

        let connect_retry = || -> StdTcpTransport {
            for _ in 0..40 {
                if let Ok(s) = TcpStream::connect(("127.0.0.1", port)) {
                    s.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
                    s.set_write_timeout(Some(Duration::from_secs(4))).unwrap();
                    return StdTcpTransport(s);
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            panic!("could not connect to local openssl s_server on port {port}");
        };

        let mut scratch = std::boxed::Box::new(Tls13Scratch::new());

        // 1) 測試 ChaCha20-Poly1305 (0x1303) + 正確憑證指紋釘選 + HTTPS GET 回應解密
        {
            let mut tr = connect_retry();
            let cfg = Tls13ClientConfig {
                verify_policy: TlsVerifyPolicy::PinnedLeafSha256(expected_cert_fp),
                allow_chacha20_poly1305: true,
                allow_aes_128_gcm: false,
            };
            let mut tls = Tls13Client::connect(
                &mut tr,
                &mut scratch,
                "localhost",
                &cfg,
                &[0x42; 32],
                1_760_000_000,
            )
            .expect("TLS 1.3 ChaCha20-Poly1305 handshake must succeed");
            assert_eq!(tls.cipher_suite(), TLS_SUITE_CHACHA20_POLY1305_SHA256);
            assert_eq!(tls.peer_leaf_cert_sha256(), Some(expected_cert_fp));

            tls.send_all(
                &mut tr,
                &mut scratch,
                b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            )
            .expect("TLS 1.3 send HTTP GET");

            let mut resp = std::vec::Vec::new();
            let mut chunk = [0u8; 512];
            loop {
                let n = tls.recv(&mut tr, &mut scratch, &mut chunk).expect("TLS 1.3 recv");
                if n == 0 {
                    break;
                }
                resp.extend_from_slice(&chunk[..n]);
            }
            tls.send_close_notify(&mut tr, &mut scratch);
            let text = String::from_utf8_lossy(&resp);
            assert!(text.contains("200"), "unexpected HTTPS response: {text}");
            assert!(text.contains("TLSv1.3"), "expected TLSv1.3 negotiated: {text}");
        }

        // 2) 測試 AES-128-GCM (0x1301) 後備密碼套件握手與解密
        {
            let mut tr = connect_retry();
            let cfg = Tls13ClientConfig {
                verify_policy: TlsVerifyPolicy::PinnedLeafSha256(expected_cert_fp),
                allow_chacha20_poly1305: false,
                allow_aes_128_gcm: true,
            };
            let mut tls = Tls13Client::connect(
                &mut tr,
                &mut scratch,
                "localhost",
                &cfg,
                &[0x77; 32],
                1_760_000_123,
            )
            .expect("TLS 1.3 AES-128-GCM handshake must succeed");
            assert_eq!(tls.cipher_suite(), TLS_SUITE_AES_128_GCM_SHA256);
            tls.send_all(
                &mut tr,
                &mut scratch,
                b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
            let mut buf = [0u8; 512];
            let n = tls.recv(&mut tr, &mut scratch, &mut buf).unwrap();
            assert!(n > 0);
            tls.send_close_notify(&mut tr, &mut scratch);
        }

        // 3) 測試錯誤指紋釘選必須即時攔截拒絕
        {
            let mut tr = connect_retry();
            let bad_cfg = Tls13ClientConfig::pinned_sha256([0xAA; 32]);
            let res = Tls13Client::connect(
                &mut tr,
                &mut scratch,
                "localhost",
                &bad_cfg,
                &[0x99; 32],
                1_760_000_999,
            );
            assert!(matches!(res, Err(TlsError::CertificateVerifyFailed)));
        }
    }
}
