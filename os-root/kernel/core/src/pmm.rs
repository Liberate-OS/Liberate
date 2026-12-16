// kernel/core/src/pmm.rs
use abi::{CapPtr, VmoFlags};
use kernel_hal::{ArchHal, HalError, PhysAddr, PhysMemRegion, PhysRegionKind};

pub const PAGE_SHIFT_4K: u8 = 12;
pub const PAGE_SIZE_4K: u64 = 1 << PAGE_SHIFT_4K; // 4096 Bytes
/// 單一 4KB 位圖頁可管理 4096 * 8 = 32,768 個 4KB 頁框（即 128 MiB 實體位址區間）
pub const CHUNK_FRAMES: usize = 32_768;
pub const CHUNK_SIZE_BYTES: u64 = (CHUNK_FRAMES as u64) * PAGE_SIZE_4K;
/// 最多追蹤 64 個稀疏 128MiB 分塊（覆蓋高達 8 GiB 任意分佈嘅實體 RAM，結構體僅佔 ~2KB）
pub const MAX_SPARSE_CHUNKS: usize = 64;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum PmmError {
    NoUsableMemory,
    OutOfMemory,
    InvalidRequest,
    InvalidAlignment,
    OutOfRange,
    DoubleFree,
    HalAccessFailed(HalError),
}

impl From<HalError> for PmmError {
    fn from(e: HalError) -> Self {
        Self::HalAccessFailed(e)
    }
}

/// 實體頁分配請求參數（支援多粒度對齊、機密頁鎖定及 32-bit 設備 DMA 位址上限）
#[derive(Copy, Clone, Debug)]
pub struct AllocRequest {
    pub frame_count: usize,
    pub align_shift: u8,
    pub flags: VmoFlags,
    pub max_paddr: Option<PhysAddr>,
}

impl AllocRequest {
    pub const fn page_4k(flags: VmoFlags) -> Self {
        Self {
            frame_count: 1,
            align_shift: 12,
            flags,
            max_paddr: None,
        }
    }

    /// Apple Silicon / iOS 相容層原生 16KB 頁對齊請求（連續 4 個 4KB 頁，對齊 16KB 邊界）
    pub const fn page_16k(flags: VmoFlags) -> Self {
        Self {
            frame_count: 4,
            align_shift: 14,
            flags,
            max_paddr: None,
        }
    }

    /// 驅動程式連續 DMA 緩衝區請求（可選限制於 4GiB 以下以兼容舊款 32-bit DMA 控制器）
    pub const fn dma_contiguous(frame_count: usize, align_shift: u8, below_4g: bool) -> Self {
        Self {
            frame_count,
            align_shift,
            flags: VmoFlags::DMA_CONTIGUOUS,
            max_paddr: if below_4g { Some(0x1_0000_0000) } else { None },
        }
    }
}

#[derive(Copy, Clone, Debug)]
pub struct PmmStats {
    pub parsed_regions: usize,
    pub active_chunks: usize,
    pub total_usable_frames: u64,
    pub free_frames: u64,
    pub reclaimable_bytes: u64,
    pub kernel_and_modules_bytes: u64,
    pub metadata_frames: u64,
    pub secret_locked_frames: u64,
}

#[derive(Copy, Clone, Debug)]
pub struct SelfTestReport {
    pub frame_4k: PhysAddr,
    pub frame_16k: PhysAddr,
    pub dma_64k: PhysAddr,
    pub secret_4k: PhysAddr,
}

#[derive(Copy, Clone, Debug)]
struct SparseChunk {
    base_paddr: PhysAddr,
    alloc_bitmap_paddr: PhysAddr,
    secret_bitmap_paddr: PhysAddr,
    free_frames: u32,
    secret_frames: u32,
}

impl SparseChunk {
    const fn empty() -> Self {
        Self {
            base_paddr: 0,
            alloc_bitmap_paddr: 0,
            secret_bitmap_paddr: 0,
            free_frames: 0,
            secret_frames: 0,
        }
    }
}

pub struct Pmm {
    chunks: [SparseChunk; MAX_SPARSE_CHUNKS],
    chunk_count: usize,
    stats: PmmStats,
}

/// 將 Usable 區段對齊至 4KB 邊界，並永久保留實體 0x0 號頁作 Null/BIOS 防護頁
fn sanitize_usable_range(r: &PhysMemRegion) -> Option<(PhysAddr, PhysAddr)> {
    if r.kind != PhysRegionKind::Usable || r.len < PAGE_SIZE_4K {
        return None;
    }
    let mask = PAGE_SIZE_4K - 1;
    let mut start = r.base.checked_add(mask)? & !mask;
    if start == 0 {
        start = PAGE_SIZE_4K;
    }
    let end = r.base.saturating_add(r.len) & !mask;
    if end > start { Some((start, end)) } else { None }
}

/// 引導期偷取位圖實體頁嘅游標器
struct FrameStealer<'a> {
    regions: &'a [PhysMemRegion],
    region_idx: usize,
    cursor_paddr: PhysAddr,
}

impl<'a> FrameStealer<'a> {
    fn new(regions: &'a [PhysMemRegion]) -> Self {
        Self {
            regions,
            region_idx: 0,
            cursor_paddr: 0,
        }
    }

    fn steal_next_in_chunks(&mut self, chunk_bases: &[PhysAddr]) -> Option<PhysAddr> {
        while self.region_idx < self.regions.len() {
            if let Some((start, end)) = sanitize_usable_range(&self.regions[self.region_idx]) {
                let addr = self.cursor_paddr.max(start);
                if addr + PAGE_SIZE_4K <= end {
                    self.cursor_paddr = addr + PAGE_SIZE_4K;
                    let c_base = addr & !(CHUNK_SIZE_BYTES - 1);
                    if chunk_bases.contains(&c_base) {
                        return Some(addr);
                    }
                    continue;
                }
            }
            self.region_idx += 1;
            self.cursor_paddr = 0;
        }
        None
    }
}

#[inline]
fn bit_is_set(bm: &[u8], idx: usize) -> bool {
    (bm[idx >> 3] & (1u8 << (idx & 7))) != 0
}

#[inline]
fn set_bit(bm: &mut [u8], idx: usize) {
    bm[idx >> 3] |= 1u8 << (idx & 7);
}

#[inline]
fn clear_bit(bm: &mut [u8], idx: usize) {
    bm[idx >> 3] &= !(1u8 << (idx & 7));
}

impl Pmm {
    /// 從引導層記憶體地圖建立零 unsafe 稀疏分塊分配器
    pub fn init<H: ArchHal>(regions: &[PhysMemRegion]) -> Result<Self, PmmError> {
        let mut reclaimable_bytes = 0u64;
        let mut kernel_and_modules_bytes = 0u64;
        let mut chunk_bases = [0u64; MAX_SPARSE_CHUNKS];
        let mut chunk_count = 0usize;

        for r in regions {
            match r.kind {
                PhysRegionKind::BootloaderReclaimable | PhysRegionKind::AcpiReclaimable => {
                    reclaimable_bytes = reclaimable_bytes.saturating_add(r.len);
                }
                PhysRegionKind::KernelAndModules => {
                    kernel_and_modules_bytes = kernel_and_modules_bytes.saturating_add(r.len);
                }
                PhysRegionKind::Usable => {
                    if let Some((start, end)) = sanitize_usable_range(r) {
                        let mut c_base = start & !(CHUNK_SIZE_BYTES - 1);
                        while c_base < end {
                            if !chunk_bases[..chunk_count].contains(&c_base)
                                && chunk_count < MAX_SPARSE_CHUNKS
                            {
                                // 保持按實體位址由低至高排序，優先滿足低位址 DMA
                                let mut pos = chunk_count;
                                while pos > 0 && chunk_bases[pos - 1] > c_base {
                                    chunk_bases[pos] = chunk_bases[pos - 1];
                                    pos -= 1;
                                }
                                chunk_bases[pos] = c_base;
                                chunk_count += 1;
                            }
                            c_base = c_base.saturating_add(CHUNK_SIZE_BYTES);
                        }
                    }
                }
                _ => {}
            }
        }

        if chunk_count == 0 {
            return Err(PmmError::NoUsableMemory);
        }

        // 1. 為每個活躍 128MiB 分塊偷取 2 個 4KB 頁（分配位圖 + VMO_SECRET_LOCKED 追蹤位圖）
        let mut stealer = FrameStealer::new(regions);
        let mut chunks = [SparseChunk::empty(); MAX_SPARSE_CHUNKS];

        for i in 0..chunk_count {
            let alloc_bm = stealer
                .steal_next_in_chunks(&chunk_bases[..chunk_count])
                .ok_or(PmmError::OutOfMemory)?;
            let secret_bm = stealer
                .steal_next_in_chunks(&chunk_bases[..chunk_count])
                .ok_or(PmmError::OutOfMemory)?;

            // 預設將全部分塊位元填滿 1（視為保留/不可分配），確保 MMIO 空洞與核心區 100% 安全
            H::with_phys_frame_mut(alloc_bm, PAGE_SHIFT_4K, |buf| buf.fill(0xFF))?;
            H::with_phys_frame_mut(secret_bm, PAGE_SHIFT_4K, |buf| buf.fill(0x00))?;

            chunks[i] = SparseChunk {
                base_paddr: chunk_bases[i],
                alloc_bitmap_paddr: alloc_bm,
                secret_bitmap_paddr: secret_bm,
                free_frames: 0,
                secret_frames: 0,
            };
        }

        // 2. 將真正屬於 Usable 嘅頁框位元清為 0（空閒）
        let mut total_usable_frames = 0u64;
        for c in &mut chunks[..chunk_count] {
            let c_start = c.base_paddr;
            let c_end = c_start + CHUNK_SIZE_BYTES;
            let mut freed_in_chunk = 0u32;

            H::with_phys_frame_mut(c.alloc_bitmap_paddr, PAGE_SHIFT_4K, |bm| {
                for r in regions {
                    if let Some((r_start, r_end)) = sanitize_usable_range(r) {
                        let seg_start = r_start.max(c_start);
                        let seg_end = r_end.min(c_end);
                        if seg_end > seg_start {
                            let first_idx = ((seg_start - c_start) >> PAGE_SHIFT_4K) as usize;
                            let last_idx = ((seg_end - c_start) >> PAGE_SHIFT_4K) as usize;
                            for idx in first_idx..last_idx {
                                if bit_is_set(bm, idx) {
                                    clear_bit(bm, idx);
                                    freed_in_chunk += 1;
                                }
                            }
                        }
                    }
                }
            })?;

            c.free_frames = freed_in_chunk;
            total_usable_frames += freed_in_chunk as u64;
        }

        // 3. 將剛才偷取用嚟存放位圖自身嘅實體頁重新標記為已佔用（1）
        let mut metadata_frames = 0u64;
        for i in 0..chunk_count {
            let abm = chunks[i].alloc_bitmap_paddr;
            let sbm = chunks[i].secret_bitmap_paddr;
            for meta_paddr in [abm, sbm] {
                Self::mark_stolen_frame_used::<H>(&mut chunks[..chunk_count], meta_paddr)?;
                metadata_frames += 1;
            }
        }

        let free_frames = total_usable_frames.saturating_sub(metadata_frames);

        Ok(Self {
            chunks,
            chunk_count,
            stats: PmmStats {
                parsed_regions: regions.len(),
                active_chunks: chunk_count,
                total_usable_frames,
                free_frames,
                reclaimable_bytes,
                kernel_and_modules_bytes,
                metadata_frames,
                secret_locked_frames: 0,
            },
        })
    }

    fn mark_stolen_frame_used<H: ArchHal>(
        chunks: &mut [SparseChunk],
        paddr: PhysAddr,
    ) -> Result<(), PmmError> {
        let c_base = paddr & !(CHUNK_SIZE_BYTES - 1);
        for c in chunks.iter_mut() {
            if c.base_paddr == c_base {
                let idx = ((paddr - c_base) >> PAGE_SHIFT_4K) as usize;
                let was_free = H::with_phys_frame_mut(c.alloc_bitmap_paddr, PAGE_SHIFT_4K, |bm| {
                    if !bit_is_set(bm, idx) {
                        set_bit(bm, idx);
                        true
                    } else {
                        false
                    }
                })?;
                if was_free {
                    c.free_frames = c.free_frames.saturating_sub(1);
                }
                return Ok(());
            }
        }
        Err(PmmError::OutOfRange)
    }

    pub fn stats(&self) -> PmmStats {
        self.stats
    }

    /// 分配單頁或連續對齊實體頁；若帶有 VMO_SECRET_LOCKED 則自動清零並登記機密追蹤位圖
    pub fn alloc_frames<H: ArchHal>(&mut self, req: AllocRequest) -> Result<PhysAddr, PmmError> {
        if req.frame_count == 0 || req.frame_count > CHUNK_FRAMES {
            return Err(PmmError::InvalidRequest);
        }
        // 2^12 (4KB) 至 2^27 (128MiB) 均與分塊起點天然對齊
        if !(PAGE_SHIFT_4K..=27).contains(&req.align_shift) {
            return Err(PmmError::InvalidAlignment);
        }

        let align_step = 1usize << (req.align_shift - PAGE_SHIFT_4K);

        for c in &mut self.chunks[..self.chunk_count] {
            if (c.free_frames as usize) < req.frame_count {
                continue;
            }
            if let Some(limit) = req.max_paddr {
                if c.base_paddr >= limit {
                    continue;
                }
            }

            let max_end_idx = match req.max_paddr {
                Some(limit) => {
                    let bytes_in_chunk = limit.saturating_sub(c.base_paddr).min(CHUNK_SIZE_BYTES);
                    (bytes_in_chunk >> PAGE_SHIFT_4K) as usize
                }
                None => CHUNK_FRAMES,
            };
            if max_end_idx < req.frame_count {
                continue;
            }

            let found_idx = H::with_phys_frame_mut(c.alloc_bitmap_paddr, PAGE_SHIFT_4K, |bm| {
                let mut candidate = 0usize;
                while candidate + req.frame_count <= max_end_idx {
                    // 64 頁（256KB）全滿快速跳躍，兼容任意 2^n 對齊步長
                    if (candidate & 63) == 0 {
                        let byte_off = candidate >> 3;
                        if let Some(word_bytes) = bm.get(byte_off..byte_off + 8) {
                            if let Ok(arr) = <[u8; 8]>::try_from(word_bytes) {
                                if u64::from_le_bytes(arr) == u64::MAX {
                                    candidate =
                                        (candidate + 64 + align_step - 1) & !(align_step - 1);
                                    continue;
                                }
                            }
                        }
                    }

                    let mut conflict_offset = None;
                    for offset in 0..req.frame_count {
                        if bit_is_set(bm, candidate + offset) {
                            conflict_offset = Some(offset);
                            break;
                        }
                    }

                    match conflict_offset {
                        Some(off) => {
                            let next = candidate + off + 1;
                            candidate = (next + align_step - 1) & !(align_step - 1);
                        }
                        None => {
                            for offset in 0..req.frame_count {
                                set_bit(bm, candidate + offset);
                            }
                            return Some(candidate);
                        }
                    }
                }
                None
            })?;

            if let Some(start_idx) = found_idx {
                c.free_frames -= req.frame_count as u32;
                self.stats.free_frames -= req.frame_count as u64;
                let alloc_paddr = c.base_paddr + ((start_idx as u64) << PAGE_SHIFT_4K);

                // 機密頁處理：分開獨立閉包更新 secret_bitmap 並預先清零，絕不嵌套 Fixmap
                if req.flags.contains(VmoFlags::SECRET_LOCKED) {
                    H::with_phys_frame_mut(c.secret_bitmap_paddr, PAGE_SHIFT_4K, |sbm| {
                        for offset in 0..req.frame_count {
                            set_bit(sbm, start_idx + offset);
                        }
                    })?;
                    c.secret_frames += req.frame_count as u32;
                    self.stats.secret_locked_frames += req.frame_count as u64;

                    for f in 0..req.frame_count {
                        let fp = alloc_paddr + (f as u64) * PAGE_SIZE_4K;
                        H::unmap_and_zeroize_secret(
                            CapPtr::from_addr_no_provenance(0),
                            fp,
                            PAGE_SHIFT_4K,
                        )?;
                    }
                }

                return Ok(alloc_paddr);
            }
        }

        Err(PmmError::OutOfMemory)
    }

    /// 釋放實體頁區間；自動偵測並以 volatile 強制清零所有 VMO_SECRET_LOCKED 機密頁，回傳已清零機密頁數
    pub fn free_frames<H: ArchHal>(
        &mut self,
        paddr: PhysAddr,
        frame_count: usize,
    ) -> Result<usize, PmmError> {
        if frame_count == 0 || frame_count > CHUNK_FRAMES {
            return Err(PmmError::InvalidRequest);
        }
        if (paddr & (PAGE_SIZE_4K - 1)) != 0 {
            return Err(PmmError::InvalidAlignment);
        }

        let c_base = paddr & !(CHUNK_SIZE_BYTES - 1);
        let chunk_pos = self.chunks[..self.chunk_count]
            .iter()
            .position(|c| c.base_paddr == c_base)
            .ok_or(PmmError::OutOfRange)?;

        let start_idx = ((paddr - c_base) >> PAGE_SHIFT_4K) as usize;
        if start_idx + frame_count > CHUNK_FRAMES {
            return Err(PmmError::OutOfRange);
        }

        let alloc_bm_paddr = self.chunks[chunk_pos].alloc_bitmap_paddr;
        let secret_bm_paddr = self.chunks[chunk_pos].secret_bitmap_paddr;

        // 步驟 A：先驗證所有頁框確實處於已分配狀態，攔截 Double Free
        let all_allocated = H::with_phys_frame_mut(alloc_bm_paddr, PAGE_SHIFT_4K, |bm| {
            (0..frame_count).all(|off| bit_is_set(bm, start_idx + off))
        })?;
        if !all_allocated {
            return Err(PmmError::DoubleFree);
        }

        // 步驟 B：在解鎖分配位元之前，優先將所有機密頁以 volatile 方式徹底清零
        let mut scrubbed_secrets = 0usize;
        if self.chunks[chunk_pos].secret_frames > 0 {
            let mut processed = 0usize;
            while processed < frame_count {
                let batch = (frame_count - processed).min(64);
                let secret_mask = H::with_phys_frame_mut(secret_bm_paddr, PAGE_SHIFT_4K, |sbm| {
                    let mut mask = 0u64;
                    for b in 0..batch {
                        let idx = start_idx + processed + b;
                        if bit_is_set(sbm, idx) {
                            clear_bit(sbm, idx);
                            mask |= 1u64 << b;
                        }
                    }
                    mask
                })?;

                if secret_mask != 0 {
                    for b in 0..batch {
                        if (secret_mask & (1u64 << b)) != 0 {
                            let fp = paddr + ((processed + b) as u64) * PAGE_SIZE_4K;
                            H::unmap_and_zeroize_secret(
                                CapPtr::from_addr_no_provenance(0),
                                fp,
                                PAGE_SHIFT_4K,
                            )?;
                            scrubbed_secrets += 1;
                        }
                    }
                }
                processed += batch;
            }

            self.chunks[chunk_pos].secret_frames -= scrubbed_secrets as u32;
            self.stats.secret_locked_frames -= scrubbed_secrets as u64;
        }

        // 步驟 C：機密資料已從實體 RAM 抹除，安全將分配位元歸零釋放
        H::with_phys_frame_mut(alloc_bm_paddr, PAGE_SHIFT_4K, |bm| {
            for off in 0..frame_count {
                clear_bit(bm, start_idx + off);
            }
        })?;

        self.chunks[chunk_pos].free_frames += frame_count as u32;
        self.stats.free_frames += frame_count as u64;
        Ok(scrubbed_secrets)
    }

    /// 開機即時自檢：驗證 4KB、16KB (Apple 對齊)、64KB 連續 DMA、機密金鑰頁自動抹除與零洩漏回收
    pub fn run_boot_self_test<H: ArchHal>(&mut self) -> Result<SelfTestReport, PmmError> {
        let initial_free = self.stats.free_frames;

        // 1. 標準 4KB 頁分配
        let frame_4k = self.alloc_frames::<H>(AllocRequest::page_4k(VmoFlags::ANONYMOUS))?;
        if (frame_4k & 0xFFF) != 0 {
            return Err(PmmError::InvalidAlignment);
        }

        // 2. Apple Silicon / iOS 16KB 嚴格對齊分配（連續 4 頁）
        let frame_16k = self.alloc_frames::<H>(AllocRequest::page_16k(VmoFlags::ANONYMOUS))?;
        if (frame_16k & 0x3FFF) != 0 {
            return Err(PmmError::InvalidAlignment);
        }

        // 3. 64KB 連續 DMA 緩衝區（優先測試 < 4GiB 32-bit DMA 約束，純高位址平台自動回退 64-bit DMA）
        let dma_64k = match self.alloc_frames::<H>(AllocRequest::dma_contiguous(16, 16, true)) {
            Ok(addr) => addr,
            Err(PmmError::OutOfMemory) => {
                self.alloc_frames::<H>(AllocRequest::dma_contiguous(16, 16, false))?
            }
            Err(e) => return Err(e),
        };
        if (dma_64k & 0xFFFF) != 0 {
            return Err(PmmError::InvalidAlignment);
        }

        // 4. VMO_SECRET_LOCKED 機密金鑰頁寫入與自動清零驗證
        let secret_4k = self.alloc_frames::<H>(AllocRequest::page_4k(VmoFlags::SECRET_LOCKED))?;
        let starts_clean = H::with_phys_frame_mut(secret_4k, PAGE_SHIFT_4K, |buf| {
            let clean = buf.iter().all(|&b| b == 0);
            // 模擬寫入 256-bit 磁碟主加密金鑰材料
            buf.fill(0xA5);
            clean
        })?;
        if !starts_clean {
            return Err(PmmError::InvalidRequest);
        }

        // 釋放機密頁（無需傳入 SECRET 旗標，PMM 必須自動由 secret_bitmap 識別並 volatile 清零）
        let scrubbed = self.free_frames::<H>(secret_4k, 1)?;
        if scrubbed != 1 {
            return Err(PmmError::InvalidRequest);
        }

        let zeroized_after_free = H::with_phys_frame_mut(secret_4k, PAGE_SHIFT_4K, |buf| {
            buf.iter().all(|&b| b == 0)
        })?;
        if !zeroized_after_free {
            return Err(PmmError::InvalidRequest);
        }

        // 5. 回收其餘測試頁並檢查頁框計數零誤差
        self.free_frames::<H>(dma_64k, 16)?;
        self.free_frames::<H>(frame_16k, 4)?;
        self.free_frames::<H>(frame_4k, 1)?;

        if self.stats.free_frames != initial_free || self.stats.secret_locked_frames != 0 {
            return Err(PmmError::InvalidRequest);
        }

        Ok(SelfTestReport {
            frame_4k,
            frame_16k,
            dma_64k,
            secret_4k,
        })
    }
}


/// 系統開機自檢後常駐之全域實體頁配置器（供桌面執行期動態建立與回收 User-Space 行程頁表與共享 VMO）
pub static GLOBAL_PMM: kernel_hal::sync::SpinLock<Option<Pmm>> =
    kernel_hal::sync::SpinLock::new(None);

pub fn install_global_pmm(pmm: Pmm) {
    *GLOBAL_PMM.lock() = Some(pmm);
}

pub fn has_global_pmm() -> bool {
    GLOBAL_PMM.lock().is_some()
}

pub struct GlobalPmmFrameAlloc<H: ArchHal> {
    _hal: core::marker::PhantomData<H>,
}

impl<H: ArchHal> GlobalPmmFrameAlloc<H> {
    pub const fn new() -> Self {
        Self {
            _hal: core::marker::PhantomData,
        }
    }
}

impl<H: ArchHal> crate::vmm::FrameAllocator for GlobalPmmFrameAlloc<H> {
    fn alloc_frame_4k(&mut self) -> Option<PhysAddr> {
        let mut guard = GLOBAL_PMM.lock();
        let pmm = guard.as_mut()?;
        pmm.alloc_frames::<H>(AllocRequest::page_4k(VmoFlags::ANONYMOUS))
            .ok()
    }

    fn free_frame_4k(&mut self, paddr: PhysAddr) {
        if let Some(pmm) = GLOBAL_PMM.lock().as_mut() {
            let _ = pmm.free_frames::<H>(paddr, 1);
        }
    }
}
