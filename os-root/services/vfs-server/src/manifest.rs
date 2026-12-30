// services/vfs-server/src/manifest.rs
// 階段 26C-2A：標準 BLAKE3-256（純 no_std、零 unsafe、零堆分配）與系統檔案完整性清單（LBA 112..127）

use crate::{
    ct_eq_32, LbfsBlockDevice, LbfsError, LbfsInode, LbfsVolume, NodeKind, BLOCK_SIZE,
    LBFS_DATA_START_LBA, ROOT_INODE_ID, SECTOR_SIZE,
};

pub const LBFS_SYS_MANIFEST_LBA: u64 = 112;
pub const LBFS_SYS_MANIFEST_SECTORS: u64 = 16; // LBA 112..127 (8 KiB)，嚴格低於 LBFS_DATA_START_LBA (128)
pub const MANIFEST_MAGIC: [u8; 8] = *b"LBMF0001";
pub const MANIFEST_VERSION: u32 = 1;
pub const MANIFEST_ENTRY_BYTES: usize = 128; // 每磁區剛好容納 4 筆，零跨磁區邊界
pub const MAX_MANIFEST_ENTRIES: usize = 60;  // 15 個資料磁區 × 4 筆 = 60 個系統檔
pub const MAX_MANIFEST_PATH_BYTES: usize = 88;

const _: () = assert!(LBFS_SYS_MANIFEST_LBA + LBFS_SYS_MANIFEST_SECTORS <= LBFS_DATA_START_LBA);
const _: () = assert!(SECTOR_SIZE / MANIFEST_ENTRY_BYTES == 4);

// ============================================================================
// 1. 標準 BLAKE3-256（與 kernel/core/src/crypto.rs 演算法完全一致）
// ============================================================================

const B3_IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];
const B3_MSG_PERM: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const B3_CHUNK_START: u32 = 1 << 0;
const B3_CHUNK_END: u32 = 1 << 1;
const B3_PARENT: u32 = 1 << 2;
const B3_ROOT: u32 = 1 << 3;
const B3_BLOCK_LEN: usize = 64;
const B3_CHUNK_LEN: usize = 1024;

#[inline]
fn b3_g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

fn b3_round(state: &mut [u32; 16], m: &[u32; 16]) {
    b3_g(state, 0, 4, 8, 12, m[0], m[1]);
    b3_g(state, 1, 5, 9, 13, m[2], m[3]);
    b3_g(state, 2, 6, 10, 14, m[4], m[5]);
    b3_g(state, 3, 7, 11, 15, m[6], m[7]);
    b3_g(state, 0, 5, 10, 15, m[8], m[9]);
    b3_g(state, 1, 6, 11, 12, m[10], m[11]);
    b3_g(state, 2, 7, 8, 13, m[12], m[13]);
    b3_g(state, 3, 4, 9, 14, m[14], m[15]);
}

fn b3_compress(
    cv: &[u32; 8],
    block_words: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 16] {
    let mut state = [
        cv[0], cv[1], cv[2], cv[3],
        cv[4], cv[5], cv[6], cv[7],
        B3_IV[0], B3_IV[1], B3_IV[2], B3_IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];
    let mut m = *block_words;
    let mut r = 0usize;
    while r < 7 {
        b3_round(&mut state, &m);
        if r < 6 {
            let mut next = [0u32; 16];
            let mut i = 0usize;
            while i < 16 {
                next[i] = m[B3_MSG_PERM[i]];
                i += 1;
            }
            m = next;
        }
        r += 1;
    }
    let mut i = 0usize;
    while i < 8 {
        state[i] ^= state[i + 8];
        state[i + 8] ^= cv[i];
        i += 1;
    }
    state
}

fn b3_first_8(out: [u32; 16]) -> [u32; 8] {
    [out[0], out[1], out[2], out[3], out[4], out[5], out[6], out[7]]
}

fn b3_words_from_le_bytes(block: &[u8; 64]) -> [u32; 16] {
    let mut w = [0u32; 16];
    let mut i = 0usize;
    while i < 16 {
        let o = i * 4;
        w[i] = u32::from_le_bytes([block[o], block[o + 1], block[o + 2], block[o + 3]]);
        i += 1;
    }
    w
}

#[derive(Copy, Clone)]
struct B3Output {
    input_cv: [u32; 8],
    block_words: [u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
}

impl B3Output {
    fn chaining_value(&self) -> [u32; 8] {
        b3_first_8(b3_compress(
            &self.input_cv,
            &self.block_words,
            self.counter,
            self.block_len,
            self.flags,
        ))
    }

    fn root_hash_32(&self) -> [u8; 32] {
        let words = b3_compress(
            &self.input_cv,
            &self.block_words,
            0,
            self.block_len,
            self.flags | B3_ROOT,
        );
        let mut out = [0u8; 32];
        let mut i = 0usize;
        while i < 8 {
            out[i * 4..i * 4 + 4].copy_from_slice(&words[i].to_le_bytes());
            i += 1;
        }
        out
    }
}

#[derive(Copy, Clone)]
struct B3ChunkState {
    cv: [u32; 8],
    chunk_counter: u64,
    buf: [u8; B3_BLOCK_LEN],
    buf_len: u8,
    blocks_compressed: u8,
    flags: u32,
}

impl B3ChunkState {
    const fn new(key_words: [u32; 8], chunk_counter: u64, flags: u32) -> Self {
        Self {
            cv: key_words,
            chunk_counter,
            buf: [0u8; B3_BLOCK_LEN],
            buf_len: 0,
            blocks_compressed: 0,
            flags,
        }
    }

    const fn len(&self) -> usize {
        B3_BLOCK_LEN * (self.blocks_compressed as usize) + (self.buf_len as usize)
    }

    const fn start_flag(&self) -> u32 {
        if self.blocks_compressed == 0 {
            B3_CHUNK_START
        } else {
            0
        }
    }

    fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if (self.buf_len as usize) == B3_BLOCK_LEN {
                let words = b3_words_from_le_bytes(&self.buf);
                self.cv = b3_first_8(b3_compress(
                    &self.cv,
                    &words,
                    self.chunk_counter,
                    B3_BLOCK_LEN as u32,
                    self.flags | self.start_flag(),
                ));
                self.blocks_compressed += 1;
                self.buf = [0u8; B3_BLOCK_LEN];
                self.buf_len = 0;
            }
            let want = B3_BLOCK_LEN - (self.buf_len as usize);
            let take = want.min(input.len());
            let pos = self.buf_len as usize;
            self.buf[pos..pos + take].copy_from_slice(&input[..take]);
            self.buf_len += take as u8;
            input = &input[take..];
        }
    }

    fn output(&self) -> B3Output {
        B3Output {
            input_cv: self.cv,
            block_words: b3_words_from_le_bytes(&self.buf),
            counter: self.chunk_counter,
            block_len: self.buf_len as u32,
            flags: self.flags | self.start_flag() | B3_CHUNK_END,
        }
    }
}

fn b3_parent_output(left: [u32; 8], right: [u32; 8], key_words: [u32; 8], flags: u32) -> B3Output {
    let mut words = [0u32; 16];
    let mut i = 0usize;
    while i < 8 {
        words[i] = left[i];
        words[8 + i] = right[i];
        i += 1;
    }
    B3Output {
        input_cv: key_words,
        block_words: words,
        counter: 0,
        block_len: B3_BLOCK_LEN as u32,
        flags: B3_PARENT | flags,
    }
}

#[derive(Copy, Clone)]
pub struct Blake3Hasher {
    chunk_state: B3ChunkState,
    key_words: [u32; 8],
    cv_stack: [[u32; 8]; 54],
    cv_stack_len: u8,
    flags: u32,
}

impl Blake3Hasher {
    pub const fn new() -> Self {
        Self {
            chunk_state: B3ChunkState::new(B3_IV, 0, 0),
            key_words: B3_IV,
            cv_stack: [[0u32; 8]; 54],
            cv_stack_len: 0,
            flags: 0,
        }
    }

    fn push_stack(&mut self, cv: [u32; 8]) {
        self.cv_stack[self.cv_stack_len as usize] = cv;
        self.cv_stack_len += 1;
    }

    fn pop_stack(&mut self) -> [u32; 8] {
        self.cv_stack_len -= 1;
        self.cv_stack[self.cv_stack_len as usize]
    }

    fn add_chunk_cv(&mut self, mut new_cv: [u32; 8], mut total_chunks: u64) {
        while (total_chunks & 1) == 0 {
            let left = self.pop_stack();
            new_cv = b3_parent_output(left, new_cv, self.key_words, self.flags).chaining_value();
            total_chunks >>= 1;
        }
        self.push_stack(new_cv);
    }

    pub fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if self.chunk_state.len() == B3_CHUNK_LEN {
                let chunk_cv = self.chunk_state.output().chaining_value();
                let total_chunks = self.chunk_state.chunk_counter + 1;
                self.add_chunk_cv(chunk_cv, total_chunks);
                self.chunk_state = B3ChunkState::new(self.key_words, total_chunks, self.flags);
            }
            let want = B3_CHUNK_LEN - self.chunk_state.len();
            let take = want.min(input.len());
            self.chunk_state.update(&input[..take]);
            input = &input[take..];
        }
    }

    pub fn finalize(&self) -> [u8; 32] {
        let mut output = self.chunk_state.output();
        let mut rem = self.cv_stack_len as usize;
        while rem > 0 {
            rem -= 1;
            output = b3_parent_output(
                self.cv_stack[rem],
                output.chaining_value(),
                self.key_words,
                self.flags,
            );
        }
        output.root_hash_32()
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

// ============================================================================
// 2. 系統檔案 BLAKE3 完整性清單結構與磁碟持久化（LBA 112..127）
// ============================================================================

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SystemManifestEntry {
    pub size_bytes: u32,
    pub path_len: u8,
    pub inode_flags: u8,
    pub path: [u8; MAX_MANIFEST_PATH_BYTES],
    pub blake3: [u8; 32],
}

impl SystemManifestEntry {
    pub const fn empty() -> Self {
        Self {
            size_bytes: 0,
            path_len: 0,
            inode_flags: 0,
            path: [0u8; MAX_MANIFEST_PATH_BYTES],
            blake3: [0u8; 32],
        }
    }

    pub fn path_str(&self) -> &str {
        let n = (self.path_len as usize).min(MAX_MANIFEST_PATH_BYTES);
        core::str::from_utf8(&self.path[..n]).unwrap_or("")
    }

    pub fn encode(&self, out: &mut [u8; MANIFEST_ENTRY_BYTES]) {
        out.fill(0);
        out[0..4].copy_from_slice(&self.size_bytes.to_le_bytes());
        out[4] = self.path_len;
        out[5] = self.inode_flags;
        out[8..96].copy_from_slice(&self.path);
        out[96..128].copy_from_slice(&self.blake3);
    }

    pub fn decode(raw: &[u8; MANIFEST_ENTRY_BYTES]) -> Result<Self, LbfsError> {
        let size_bytes = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let path_len = raw[4];
        let inode_flags = raw[5];
        if (path_len as usize) == 0 || (path_len as usize) > MAX_MANIFEST_PATH_BYTES {
            return Err(LbfsError::CorruptMetadata);
        }
        let mut path = [0u8; MAX_MANIFEST_PATH_BYTES];
        path.copy_from_slice(&raw[8..96]);
        if core::str::from_utf8(&path[..path_len as usize]).is_err() {
            return Err(LbfsError::CorruptMetadata);
        }
        let mut blake3 = [0u8; 32];
        blake3.copy_from_slice(&raw[96..128]);
        Ok(Self {
            size_bytes,
            path_len,
            inode_flags,
            path,
            blake3,
        })
    }
}

#[derive(Copy, Clone, Debug)]
pub struct SystemIntegrityManifest {
    pub timestamp_secs: u64,
    pub volume_generation: u64,
    pub entry_count: usize,
    pub manifest_blake3: [u8; 32],
    pub entries: [SystemManifestEntry; MAX_MANIFEST_ENTRIES],
}

impl SystemIntegrityManifest {
    pub const fn empty() -> Self {
        Self {
            timestamp_secs: 0,
            volume_generation: 0,
            entry_count: 0,
            manifest_blake3: [0u8; 32],
            entries: [SystemManifestEntry::empty(); MAX_MANIFEST_ENTRIES],
        }
    }

    pub fn clear(&mut self) {
        self.timestamp_secs = 0;
        self.volume_generation = 0;
        self.entry_count = 0;
        self.manifest_blake3 = [0u8; 32];
    }

    pub fn entries(&self) -> &[SystemManifestEntry] {
        &self.entries[..self.entry_count.min(MAX_MANIFEST_ENTRIES)]
    }

    pub fn push_entry(
        &mut self,
        path: &str,
        size_bytes: u32,
        inode_flags: u8,
        blake3: [u8; 32],
    ) -> bool {
        let pb = path.as_bytes();
        if self.entry_count >= MAX_MANIFEST_ENTRIES
            || pb.is_empty()
            || pb.len() > MAX_MANIFEST_PATH_BYTES
        {
            return false;
        }
        let mut e = SystemManifestEntry::empty();
        e.size_bytes = size_bytes;
        e.path_len = pb.len() as u8;
        e.inode_flags = inode_flags;
        e.path[..pb.len()].copy_from_slice(pb);
        e.blake3 = blake3;
        self.entries[self.entry_count] = e;
        self.entry_count += 1;
        true
    }

    pub fn compute_seal_hash(&self) -> [u8; 32] {
        let mut h = Blake3Hasher::new();
        let mut hdr_prefix = [0u8; 32];
        hdr_prefix[0..8].copy_from_slice(&MANIFEST_MAGIC);
        hdr_prefix[8..12].copy_from_slice(&MANIFEST_VERSION.to_le_bytes());
        hdr_prefix[12..20].copy_from_slice(&self.timestamp_secs.to_le_bytes());
        hdr_prefix[20..28].copy_from_slice(&self.volume_generation.to_le_bytes());
        hdr_prefix[28..30].copy_from_slice(&(self.entry_count as u16).to_le_bytes());
        h.update(&hdr_prefix);
        let mut wire = [0u8; MANIFEST_ENTRY_BYTES];
        for e in self.entries() {
            e.encode(&mut wire);
            h.update(&wire);
        }
        h.finalize()
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IntegrityIssueKind {
    Missing,
    NotAFile,
    SizeMismatch,
    HashMismatch,
    IoReadError,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DamagedSystemFile {
    pub manifest_index: u16,
    pub kind: IntegrityIssueKind,
    pub expected_size: u32,
    pub actual_size: u32,
}

impl DamagedSystemFile {
    pub const fn empty() -> Self {
        Self {
            manifest_index: 0,
            kind: IntegrityIssueKind::Missing,
            expected_size: 0,
            actual_size: 0,
        }
    }
}

#[derive(Copy, Clone, Debug)]
pub struct SystemIntegrityScanReport {
    pub total_checked: usize,
    pub healthy_count: usize,
    pub damaged_count: usize,
    pub damaged: [DamagedSystemFile; MAX_MANIFEST_ENTRIES],
}

impl SystemIntegrityScanReport {
    pub const fn empty() -> Self {
        Self {
            total_checked: 0,
            healthy_count: 0,
            damaged_count: 0,
            damaged: [DamagedSystemFile::empty(); MAX_MANIFEST_ENTRIES],
        }
    }

    pub const fn is_all_healthy(&self) -> bool {
        self.damaged_count == 0
    }

    pub fn damaged_items(&self) -> &[DamagedSystemFile] {
        &self.damaged[..self.damaged_count.min(MAX_MANIFEST_ENTRIES)]
    }
}

/// 由 Inode 表反推完整絕對路徑（例如 `/apps/pkgs/calc-pad.lbp`）
pub fn reconstruct_inode_path(
    inodes: &[LbfsInode],
    idx: usize,
    out: &mut [u8; MAX_MANIFEST_PATH_BYTES],
) -> Option<usize> {
    if idx >= inodes.len() || inodes[idx].kind == NodeKind::Free {
        return None;
    }
    if inodes[idx].id == ROOT_INODE_ID {
        out[0] = b'/';
        return Some(1);
    }
    let mut chain = [0usize; 64];
    let mut depth = 0usize;
    let mut cur = idx;
    while depth < 64 {
        let node = &inodes[cur];
        if node.kind == NodeKind::Free {
            return None;
        }
        if node.id == ROOT_INODE_ID {
            break;
        }
        chain[depth] = cur;
        depth += 1;
        let pid = node.parent_id;
        if pid == ROOT_INODE_ID {
            break;
        }
        let fast_idx = (pid as usize).wrapping_sub(1);
        let parent_idx = if fast_idx < inodes.len()
            && inodes[fast_idx].kind != NodeKind::Free
            && inodes[fast_idx].id == pid
        {
            Some(fast_idx)
        } else {
            inodes
                .iter()
                .position(|cand| cand.kind != NodeKind::Free && cand.id == pid)
        };
        cur = parent_idx?;
    }
    if depth == 0 {
        return None;
    }
    let mut pos = 0usize;
    let mut d = depth;
    while d > 0 {
        d -= 1;
        let name = inodes[chain[d]].name_str().as_bytes();
        if name.is_empty() || pos + 1 + name.len() > MAX_MANIFEST_PATH_BYTES {
            return None;
        }
        out[pos] = b'/';
        pos += 1;
        out[pos..pos + name.len()].copy_from_slice(name);
        pos += name.len();
    }
    Some(pos)
}

/// 串流計算磁碟檔案之標準 BLAKE3-256 摘要（僅佔 4 KiB 單塊堆疊緩衝）
pub fn hash_lbfs_file_blake3<D: LbfsBlockDevice>(
    vol: &LbfsVolume,
    dev: &mut D,
    path: &str,
) -> Result<(u32, [u8; 32]), LbfsError> {
    let st = vol.stat(path)?;
    if st.kind != NodeKind::File {
        return Err(LbfsError::IsADirectory);
    }
    let total = st.size_bytes as usize;
    let mut hasher = Blake3Hasher::new();
    let mut chunk = [0u8; BLOCK_SIZE];
    let mut off = 0usize;
    while off < total {
        let want = (total - off).min(BLOCK_SIZE);
        let n = vol.read_file_range(dev, path, off, &mut chunk[..want])?;
        if n == 0 {
            return Err(LbfsError::IoError);
        }
        hasher.update(&chunk[..n]);
        off += n;
    }
    Ok((st.size_bytes, hasher.finalize()))
}

/// 掃描卷內所有系統檔案（`/sys/**` 與 `/apps/**`），計算 BLAKE3 並落盤至 `LBA 112..127`
#[inline(never)]
pub fn build_and_save_system_manifest<D: LbfsBlockDevice>(
    vol: &LbfsVolume,
    dev: &mut D,
    now_secs: u64,
    manifest_out: &mut SystemIntegrityManifest,
) -> Result<usize, LbfsError> {
    if !vol.is_mounted() {
        return Err(LbfsError::NotMounted);
    }
    if dev.capacity_sectors() < LBFS_SYS_MANIFEST_LBA + LBFS_SYS_MANIFEST_SECTORS {
        return Err(LbfsError::DiskTooSmall);
    }
    manifest_out.clear();
    manifest_out.timestamp_secs = now_secs;
    manifest_out.volume_generation = vol.stats().generation;

    let inodes = vol.inodes_snapshot();
    let mut path_buf = [0u8; MAX_MANIFEST_PATH_BYTES];
    for i in 1..inodes.len() {
        if inodes[i].kind != NodeKind::File || !LbfsVolume::is_system_subtree_inode(inodes, i) {
            continue;
        }
        let Some(plen) = reconstruct_inode_path(inodes, i, &mut path_buf) else {
            continue;
        };
        let Ok(pstr) = core::str::from_utf8(&path_buf[..plen]) else {
            continue;
        };
        let (sz, digest) = hash_lbfs_file_blake3(vol, dev, pstr)?;
        let _ = manifest_out.push_entry(pstr, sz, inodes[i].flags, digest);
    }
    manifest_out.manifest_blake3 = manifest_out.compute_seal_hash();
    save_system_manifest(dev, manifest_out)?;
    Ok(manifest_out.entry_count)
}

/// 將既有 `SystemIntegrityManifest` 逐磁區落盤至 `LBA 112..127`（先寫資料磁區，最後寫標頭磁區）
pub fn save_system_manifest<D: LbfsBlockDevice>(
    dev: &mut D,
    manifest: &SystemIntegrityManifest,
) -> Result<(), LbfsError> {
    if dev.capacity_sectors() < LBFS_SYS_MANIFEST_LBA + LBFS_SYS_MANIFEST_SECTORS {
        return Err(LbfsError::DiskTooSmall);
    }
    let count = manifest.entry_count.min(MAX_MANIFEST_ENTRIES);
    let mut sec = [0u8; SECTOR_SIZE];
    for s in 0..15usize {
        sec.fill(0);
        for slot in 0..4usize {
            let idx = s * 4 + slot;
            if idx < count {
                let mut wire = [0u8; MANIFEST_ENTRY_BYTES];
                manifest.entries[idx].encode(&mut wire);
                sec[slot * MANIFEST_ENTRY_BYTES..(slot + 1) * MANIFEST_ENTRY_BYTES]
                    .copy_from_slice(&wire);
            }
        }
        dev.write_sectors_and_flush(LBFS_SYS_MANIFEST_LBA + 1 + (s as u64), &sec)?;
    }

    let seal = manifest.compute_seal_hash();
    sec.fill(0);
    sec[0..8].copy_from_slice(&MANIFEST_MAGIC);
    sec[8..12].copy_from_slice(&MANIFEST_VERSION.to_le_bytes());
    sec[12..20].copy_from_slice(&manifest.timestamp_secs.to_le_bytes());
    sec[20..28].copy_from_slice(&manifest.volume_generation.to_le_bytes());
    sec[28..30].copy_from_slice(&(count as u16).to_le_bytes());
    sec[32..64].copy_from_slice(&seal);
    dev.write_sectors_and_flush(LBFS_SYS_MANIFEST_LBA, &sec)
}

/// 清除磁碟上之系統完整性清單標頭（全新格式化時呼叫）
pub fn clear_system_manifest<D: LbfsBlockDevice>(dev: &mut D) -> Result<(), LbfsError> {
    if dev.capacity_sectors() <= LBFS_SYS_MANIFEST_LBA {
        return Ok(());
    }
    let zeros = [0u8; SECTOR_SIZE];
    dev.write_sectors_and_flush(LBFS_SYS_MANIFEST_LBA, &zeros)
}

/// 從 `LBA 112..127` 載入並以 BLAKE3 驗算系統檔案完整性清單；未建立時回傳 `Ok(false)`
pub fn load_system_manifest<D: LbfsBlockDevice>(
    dev: &mut D,
    out: &mut SystemIntegrityManifest,
) -> Result<bool, LbfsError> {
    out.clear();
    if dev.capacity_sectors() < LBFS_SYS_MANIFEST_LBA + LBFS_SYS_MANIFEST_SECTORS {
        return Ok(false);
    }
    let mut sec = [0u8; SECTOR_SIZE];
    dev.read_sectors(LBFS_SYS_MANIFEST_LBA, &mut sec)?;
    if sec[0..8] == [0u8; 8] {
        return Ok(false);
    }
    if sec[0..8] != MANIFEST_MAGIC {
        return Ok(false);
    }
    let ver = u32::from_le_bytes([sec[8], sec[9], sec[10], sec[11]]);
    if ver != MANIFEST_VERSION {
        return Err(LbfsError::CorruptMetadata);
    }
    let ts = u64::from_le_bytes([
        sec[12], sec[13], sec[14], sec[15], sec[16], sec[17], sec[18], sec[19],
    ]);
    let vol_gen = u64::from_le_bytes([
        sec[20], sec[21], sec[22], sec[23], sec[24], sec[25], sec[26], sec[27],
    ]);
    let count = u16::from_le_bytes([sec[28], sec[29]]) as usize;
    if count > MAX_MANIFEST_ENTRIES {
        return Err(LbfsError::CorruptMetadata);
    }
    let mut stored_seal = [0u8; 32];
    stored_seal.copy_from_slice(&sec[32..64]);

    out.timestamp_secs = ts;
    out.volume_generation = vol_gen;
    out.entry_count = count;

    for s in 0..15usize {
        if s * 4 >= count {
            break;
        }
        dev.read_sectors(LBFS_SYS_MANIFEST_LBA + 1 + (s as u64), &mut sec)?;
        for slot in 0..4usize {
            let idx = s * 4 + slot;
            if idx >= count {
                break;
            }
            let mut wire = [0u8; MANIFEST_ENTRY_BYTES];
            wire.copy_from_slice(
                &sec[slot * MANIFEST_ENTRY_BYTES..(slot + 1) * MANIFEST_ENTRY_BYTES],
            );
            out.entries[idx] = SystemManifestEntry::decode(&wire)?;
        }
    }

    let computed = out.compute_seal_hash();
    if !ct_eq_32(&computed, &stored_seal) {
        out.clear();
        return Err(LbfsError::CorruptMetadata);
    }
    out.manifest_blake3 = stored_seal;
    Ok(true)
}

/// 依 `SystemIntegrityManifest` 逐檔驗算卷內系統檔案之 BLAKE3，回傳缺失／篡改精準清單
pub fn verify_volume_against_manifest<D: LbfsBlockDevice>(
    vol: &LbfsVolume,
    dev: &mut D,
    manifest: &SystemIntegrityManifest,
    report: &mut SystemIntegrityScanReport,
) -> Result<(), LbfsError> {
    if !vol.is_mounted() {
        return Err(LbfsError::NotMounted);
    }
    *report = SystemIntegrityScanReport::empty();
    for (idx, entry) in manifest.entries().iter().enumerate() {
        report.total_checked += 1;
        let p = entry.path_str();
        match vol.stat(p) {
            Err(_) => {
                report.damaged[report.damaged_count] = DamagedSystemFile {
                    manifest_index: idx as u16,
                    kind: IntegrityIssueKind::Missing,
                    expected_size: entry.size_bytes,
                    actual_size: 0,
                };
                report.damaged_count += 1;
            }
            Ok(st) if st.kind != NodeKind::File => {
                report.damaged[report.damaged_count] = DamagedSystemFile {
                    manifest_index: idx as u16,
                    kind: IntegrityIssueKind::NotAFile,
                    expected_size: entry.size_bytes,
                    actual_size: st.size_bytes,
                };
                report.damaged_count += 1;
            }
            Ok(st) if st.size_bytes != entry.size_bytes => {
                report.damaged[report.damaged_count] = DamagedSystemFile {
                    manifest_index: idx as u16,
                    kind: IntegrityIssueKind::SizeMismatch,
                    expected_size: entry.size_bytes,
                    actual_size: st.size_bytes,
                };
                report.damaged_count += 1;
            }
            Ok(st) => match hash_lbfs_file_blake3(vol, dev, p) {
                Ok((_, digest)) if ct_eq_32(&digest, &entry.blake3) => {
                    report.healthy_count += 1;
                }
                Ok(_) => {
                    report.damaged[report.damaged_count] = DamagedSystemFile {
                        manifest_index: idx as u16,
                        kind: IntegrityIssueKind::HashMismatch,
                        expected_size: entry.size_bytes,
                        actual_size: st.size_bytes,
                    };
                    report.damaged_count += 1;
                }
                Err(_) => {
                    report.damaged[report.damaged_count] = DamagedSystemFile {
                        manifest_index: idx as u16,
                        kind: IntegrityIssueKind::IoReadError,
                        expected_size: entry.size_bytes,
                        actual_size: st.size_bytes,
                    };
                    report.damaged_count += 1;
                }
            },
        }
    }
    Ok(())
}
