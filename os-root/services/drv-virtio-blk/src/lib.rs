// services/drv-virtio-blk/src/lib.rs
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::hint::black_box;
use services_virtio_core::{
    finish_driver_ok, negotiate_device, SplitVirtqueue16, VirtioError, VirtioTransport,
    PAYLOAD_OFFSET, QUEUE_SIZE_16, VIRTIO_DEV_BLK, VRING_DESC_F_NEXT, VRING_DESC_F_WRITE,
};

pub const SECTOR_SIZE: usize = 512;

/// 單一 4KB DMA 頁內之 VirtIO-Blk 請求緩衝區佈局（位於 PAYLOAD_OFFSET 0x900 之後）
pub const BLK_REQ_HDR_OFFSET: usize = PAYLOAD_OFFSET; // 0x900..0x910 (16B)
pub const BLK_REQ_STATUS_OFFSET: usize = PAYLOAD_OFFSET + 16; // 0x910 (1B)
pub const BLK_SECTOR_DATA_OFFSET: usize = 0xA00; // 0xA00..0xC00 (512B, 512B 對齊)

/// VirtIO-Blk 裝置 Feature 位元
pub const VIRTIO_BLK_F_RO: u64 = 1 << 5;
pub const VIRTIO_BLK_F_FLUSH: u64 = 1 << 9;

/// VirtIO-Blk 請求類型
pub const VIRTIO_BLK_T_IN: u32 = 0;
pub const VIRTIO_BLK_T_OUT: u32 = 1;
pub const VIRTIO_BLK_T_FLUSH: u32 = 4;

/// VirtIO-Blk 裝置狀態回傳碼
pub const VIRTIO_BLK_S_OK: u8 = 0;
pub const VIRTIO_BLK_S_IOERR: u8 = 1;
pub const VIRTIO_BLK_S_UNSUPP: u8 = 2;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BlkError {
    Transport(VirtioError),
    NotInitialized,
    Busy,
    ReadOnly,
    OutOfRange { lba: u64, capacity_sectors: u64 },
    UnalignedBuffer,
    IoError,
    Unsupported,
    UnexpectedStatus(u8),
    Timeout,
}

impl From<VirtioError> for BlkError {
    fn from(e: VirtioError) -> Self {
        Self::Transport(e)
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PollStatus {
    Pending,
    Ready,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum PendingOp {
    Read,
    Write,
    Flush,
}

/// 跨架構純安全 VirtIO-Blk 磁碟驅動狀態機（單一 4KB IOMMU 白名單 DMA 頁）
pub struct VirtioBlkDriver {
    reqq: SplitVirtqueue16,
    page_iova: u64,
    capacity_sectors: u64,
    read_only: bool,
    supports_flush: bool,
    initialized: bool,
    pending: Option<PendingOp>,
}

impl Default for VirtioBlkDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl VirtioBlkDriver {
    pub const fn new() -> Self {
        Self {
            reqq: SplitVirtqueue16::new(),
            page_iova: 0,
            capacity_sectors: 0,
            read_only: false,
            supports_flush: false,
            initialized: false,
            pending: None,
        }
    }

    pub const fn capacity_sectors(&self) -> u64 {
        self.capacity_sectors
    }

    pub const fn capacity_bytes(&self) -> u64 {
        self.capacity_sectors.saturating_mul(SECTOR_SIZE as u64)
    }

    pub const fn is_read_only(&self) -> bool {
        self.read_only
    }

    pub const fn supports_flush(&self) -> bool {
        self.supports_flush
    }

    pub const fn is_initialized(&self) -> bool {
        self.initialized
    }

    pub const fn is_busy(&self) -> bool {
        self.pending.is_some()
    }

    /// 協商 VirtIO-Blk 裝置、讀取磁碟容量（512B 扇區數）並初始化 `requestq` (Queue 0)
    pub fn init_device<T: VirtioTransport>(
        &mut self,
        transport: &mut T,
        dma_page: &mut [u8; 4096],
        page_iova: u64,
    ) -> Result<u64, BlkError> {
        if (page_iova & 0xFFF) != 0 {
            return Err(BlkError::Transport(VirtioError::UnalignedDmaPage));
        }

        let accepted = negotiate_device(
            transport,
            VIRTIO_DEV_BLK,
            VIRTIO_BLK_F_RO | VIRTIO_BLK_F_FLUSH,
        )?;
        self.read_only = (accepted & VIRTIO_BLK_F_RO) != 0;
        self.supports_flush = (accepted & VIRTIO_BLK_F_FLUSH) != 0;

        let max_q = transport.queue_max_size(0);
        if max_q == 0 {
            return Err(BlkError::Transport(VirtioError::QueueUnavailable));
        }
        if max_q < QUEUE_SIZE_16 {
            return Err(BlkError::Transport(VirtioError::QueueTooSmall {
                max: max_q,
                requested: QUEUE_SIZE_16,
            }));
        }

        // 自 VirtIO-Blk Device Config Space offset 0..8 讀取 64-bit 扇區總數
        let mut cap_raw = [0u8; 8];
        for (i, b) in cap_raw.iter_mut().enumerate() {
            *b = transport.read_config_u8(i);
        }
        self.capacity_sectors = u64::from_le_bytes(cap_raw);

        self.page_iova = page_iova;
        self.reqq.init_in_page(dma_page);
        transport.setup_queue(0, QUEUE_SIZE_16, page_iova)?;
        finish_driver_ok(transport);

        self.initialized = true;
        self.pending = None;
        Ok(self.capacity_sectors)
    }

    fn write_req_header(dma_page: &mut [u8; 4096], req_type: u32, sector: u64) {
        dma_page[BLK_REQ_HDR_OFFSET..BLK_REQ_HDR_OFFSET + 4]
            .copy_from_slice(&req_type.to_le_bytes());
        dma_page[BLK_REQ_HDR_OFFSET + 4..BLK_REQ_HDR_OFFSET + 8].fill(0);
        dma_page[BLK_REQ_HDR_OFFSET + 8..BLK_REQ_HDR_OFFSET + 16]
            .copy_from_slice(&sector.to_le_bytes());
        dma_page[BLK_REQ_STATUS_OFFSET] = 0xFF; // 寫入哨兵值，確認裝置確實回填狀態
    }

    fn validate_lba(&self, lba: u64) -> Result<(), BlkError> {
        if !self.initialized {
            return Err(BlkError::NotInitialized);
        }
        if self.pending.is_some() {
            return Err(BlkError::Busy);
        }
        if lba >= self.capacity_sectors {
            return Err(BlkError::OutOfRange {
                lba,
                capacity_sectors: self.capacity_sectors,
            });
        }
        Ok(())
    }

    /// 投遞非阻塞單扇區讀取請求（3-Descriptor 鏈：Header -> Data[WRITE] -> Status[WRITE]）
    pub fn submit_read_sector<T: VirtioTransport>(
        &mut self,
        transport: &mut T,
        dma_page: &mut [u8; 4096],
        lba: u64,
    ) -> Result<(), BlkError> {
        self.validate_lba(lba)?;
        Self::write_req_header(dma_page, VIRTIO_BLK_T_IN, lba);

        let hdr_iova = self.page_iova + (BLK_REQ_HDR_OFFSET as u64);
        let data_iova = self.page_iova + (BLK_SECTOR_DATA_OFFSET as u64);
        let st_iova = self.page_iova + (BLK_REQ_STATUS_OFFSET as u64);

        SplitVirtqueue16::write_desc(dma_page, 0, hdr_iova, 16, VRING_DESC_F_NEXT, 1)?;
        SplitVirtqueue16::write_desc(
            dma_page,
            1,
            data_iova,
            SECTOR_SIZE as u32,
            VRING_DESC_F_NEXT | VRING_DESC_F_WRITE,
            2,
        )?;
        SplitVirtqueue16::write_desc(dma_page, 2, st_iova, 1, VRING_DESC_F_WRITE, 0)?;

        self.reqq.push_avail(dma_page, 0)?;
        self.pending = Some(PendingOp::Read);
        transport.notify_queue(0);
        Ok(())
    }

    /// 投遞非阻塞單扇區寫入請求（3-Descriptor 鏈：Header -> Data[READ] -> Status[WRITE]）
    pub fn submit_write_sector<T: VirtioTransport>(
        &mut self,
        transport: &mut T,
        dma_page: &mut [u8; 4096],
        lba: u64,
        data: &[u8; SECTOR_SIZE],
    ) -> Result<(), BlkError> {
        self.validate_lba(lba)?;
        if self.read_only {
            return Err(BlkError::ReadOnly);
        }
        Self::write_req_header(dma_page, VIRTIO_BLK_T_OUT, lba);
        dma_page[BLK_SECTOR_DATA_OFFSET..BLK_SECTOR_DATA_OFFSET + SECTOR_SIZE]
            .copy_from_slice(data);

        let hdr_iova = self.page_iova + (BLK_REQ_HDR_OFFSET as u64);
        let data_iova = self.page_iova + (BLK_SECTOR_DATA_OFFSET as u64);
        let st_iova = self.page_iova + (BLK_REQ_STATUS_OFFSET as u64);

        SplitVirtqueue16::write_desc(dma_page, 0, hdr_iova, 16, VRING_DESC_F_NEXT, 1)?;
        SplitVirtqueue16::write_desc(
            dma_page,
            1,
            data_iova,
            SECTOR_SIZE as u32,
            VRING_DESC_F_NEXT,
            2,
        )?;
        SplitVirtqueue16::write_desc(dma_page, 2, st_iova, 1, VRING_DESC_F_WRITE, 0)?;

        self.reqq.push_avail(dma_page, 0)?;
        self.pending = Some(PendingOp::Write);
        transport.notify_queue(0);
        Ok(())
    }

    /// 投遞非阻塞磁碟快取落盤請求（2-Descriptor 鏈：Header -> Status[WRITE]）
    pub fn submit_flush<T: VirtioTransport>(
        &mut self,
        transport: &mut T,
        dma_page: &mut [u8; 4096],
    ) -> Result<(), BlkError> {
        if !self.initialized {
            return Err(BlkError::NotInitialized);
        }
        if self.pending.is_some() {
            return Err(BlkError::Busy);
        }
        if !self.supports_flush {
            return Ok(());
        }
        Self::write_req_header(dma_page, VIRTIO_BLK_T_FLUSH, 0);

        let hdr_iova = self.page_iova + (BLK_REQ_HDR_OFFSET as u64);
        let st_iova = self.page_iova + (BLK_REQ_STATUS_OFFSET as u64);

        SplitVirtqueue16::write_desc(dma_page, 0, hdr_iova, 16, VRING_DESC_F_NEXT, 1)?;
        SplitVirtqueue16::write_desc(dma_page, 1, st_iova, 1, VRING_DESC_F_WRITE, 0)?;

        self.reqq.push_avail(dma_page, 0)?;
        self.pending = Some(PendingOp::Flush);
        transport.notify_queue(0);
        Ok(())
    }

    /// 輪詢請求完成狀態；讀取完成時將 512B 扇區資料安全拷貝至 `read_dst`
    pub fn poll_completion<T: VirtioTransport>(
        &mut self,
        transport: &mut T,
        dma_page: &[u8; 4096],
        read_dst: Option<&mut [u8; SECTOR_SIZE]>,
    ) -> Result<PollStatus, BlkError> {
        let Some(op) = self.pending else {
            return Ok(PollStatus::Ready);
        };
        if self.reqq.pop_used(dma_page).is_none() {
            return Ok(PollStatus::Pending);
        }
        let _ = transport.ack_interrupt();
        self.pending = None;

        let page = black_box(dma_page);
        let st = page[BLK_REQ_STATUS_OFFSET];
        match st {
            VIRTIO_BLK_S_OK => {
                if op == PendingOp::Read {
                    if let Some(dst) = read_dst {
                        dst.copy_from_slice(
                            &page[BLK_SECTOR_DATA_OFFSET..BLK_SECTOR_DATA_OFFSET + SECTOR_SIZE],
                        );
                    }
                }
                Ok(PollStatus::Ready)
            }
            VIRTIO_BLK_S_IOERR => Err(BlkError::IoError),
            VIRTIO_BLK_S_UNSUPP => Err(BlkError::Unsupported),
            other => Err(BlkError::UnexpectedStatus(other)),
        }
    }

    /// 同步讀取單一 512B 扇區
    pub fn read_sector_sync<T: VirtioTransport>(
        &mut self,
        transport: &mut T,
        dma_page: &mut [u8; 4096],
        lba: u64,
        out: &mut [u8; SECTOR_SIZE],
        max_polls: u32,
    ) -> Result<(), BlkError> {
        self.submit_read_sector(transport, dma_page, lba)?;
        for _ in 0..max_polls {
            if self.poll_completion(transport, dma_page, Some(out))? == PollStatus::Ready {
                return Ok(());
            }
            core::hint::spin_loop();
        }
        self.pending = None;
        Err(BlkError::Timeout)
    }

    /// 同步寫入單一 512B 扇區
    pub fn write_sector_sync<T: VirtioTransport>(
        &mut self,
        transport: &mut T,
        dma_page: &mut [u8; 4096],
        lba: u64,
        data: &[u8; SECTOR_SIZE],
        max_polls: u32,
    ) -> Result<(), BlkError> {
        self.submit_write_sector(transport, dma_page, lba, data)?;
        for _ in 0..max_polls {
            if self.poll_completion(transport, dma_page, None)? == PollStatus::Ready {
                return Ok(());
            }
            core::hint::spin_loop();
        }
        self.pending = None;
        Err(BlkError::Timeout)
    }

    /// 同步刷寫磁碟寫入快取至永久儲存體（若裝置未宣告 FLUSH 能力則直接成功返回）
    pub fn flush_sync<T: VirtioTransport>(
        &mut self,
        transport: &mut T,
        dma_page: &mut [u8; 4096],
        max_polls: u32,
    ) -> Result<(), BlkError> {
        if !self.initialized {
            return Err(BlkError::NotInitialized);
        }
        if !self.supports_flush {
            return Ok(());
        }
        self.submit_flush(transport, dma_page)?;
        for _ in 0..max_polls {
            if self.poll_completion(transport, dma_page, None)? == PollStatus::Ready {
                return Ok(());
            }
            core::hint::spin_loop();
        }
        self.pending = None;
        Err(BlkError::Timeout)
    }

    /// 同步連續讀取多個 512B 扇區（`dst.len()` 必須為 512 整倍數）
    pub fn read_sectors_sync<T: VirtioTransport>(
        &mut self,
        transport: &mut T,
        dma_page: &mut [u8; 4096],
        start_lba: u64,
        dst: &mut [u8],
        max_polls_per_sector: u32,
    ) -> Result<(), BlkError> {
        if (dst.len() % SECTOR_SIZE) != 0 {
            return Err(BlkError::UnalignedBuffer);
        }
        let mut sec = [0u8; SECTOR_SIZE];
        for (i, chunk) in dst.chunks_exact_mut(SECTOR_SIZE).enumerate() {
            self.read_sector_sync(
                transport,
                dma_page,
                start_lba + (i as u64),
                &mut sec,
                max_polls_per_sector,
            )?;
            chunk.copy_from_slice(&sec);
        }
        Ok(())
    }

    /// 同步連續寫入多個 512B 扇區（`src.len()` 必須為 512 整倍數）
    pub fn write_sectors_sync<T: VirtioTransport>(
        &mut self,
        transport: &mut T,
        dma_page: &mut [u8; 4096],
        start_lba: u64,
        src: &[u8],
        max_polls_per_sector: u32,
    ) -> Result<(), BlkError> {
        if (src.len() % SECTOR_SIZE) != 0 {
            return Err(BlkError::UnalignedBuffer);
        }
        let mut sec = [0u8; SECTOR_SIZE];
        for (i, chunk) in src.chunks_exact(SECTOR_SIZE).enumerate() {
            sec.copy_from_slice(chunk);
            self.write_sector_sync(
                transport,
                dma_page,
                start_lba + (i as u64),
                &sec,
                max_polls_per_sector,
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use services_virtio_core::{
        AVAIL_OFFSET, DESC_OFFSET, STATUS_DRIVER_OK, USED_OFFSET, VIRTIO_F_VERSION_1,
    };

    struct FakeBlkTransport {
        status: u8,
        features: u64,
        capacity: u64,
        notifies: usize,
        flushes: usize,
    }

    impl FakeBlkTransport {
        fn new(capacity: u64, read_only: bool) -> Self {
            let mut features = VIRTIO_F_VERSION_1 | VIRTIO_BLK_F_FLUSH;
            if read_only {
                features |= VIRTIO_BLK_F_RO;
            }
            Self {
                status: 0,
                features,
                capacity,
                notifies: 0,
                flushes: 0,
            }
        }
    }

    impl VirtioTransport for FakeBlkTransport {
        fn device_id(&self) -> u32 { VIRTIO_DEV_BLK }
        fn version(&self) -> u8 { 2 }
        fn read_status(&self) -> u8 { self.status }
        fn write_status(&mut self, s: u8) { self.status = s; }
        fn read_device_features(&mut self) -> u64 { self.features }
        fn write_driver_features(&mut self, _f: u64) {}
        fn queue_max_size(&mut self, _q: u16) -> u16 { 32 }
        fn setup_queue(&mut self, _q: u16, _sz: u16, _iova: u64) -> Result<(), VirtioError> { Ok(()) }
        fn notify_queue(&mut self, _q: u16) { self.notifies += 1; }
        fn ack_interrupt(&mut self) -> u32 { 1 }
        fn read_config_u8(&self, offset: usize) -> u8 {
            if offset < 8 {
                self.capacity.to_le_bytes()[offset]
            } else {
                0
            }
        }
        fn write_config_u8(&mut self, _offset: usize, _val: u8) {}
    }

    /// 模擬 VirtIO-Blk 硬體處理單一 Avail Ring 請求鏈並更新 Used Ring
    fn emulate_blk_device_step(
        dma: &mut [u8; 4096],
        page_iova: u64,
        disk: &mut [[u8; SECTOR_SIZE]],
        tr: &mut FakeBlkTransport,
        force_status: Option<u8>,
    ) {
        let avail_idx = u16::from_le_bytes([dma[AVAIL_OFFSET + 2], dma[AVAIL_OFFSET + 3]]);
        let used_idx = u16::from_le_bytes([dma[USED_OFFSET + 2], dma[USED_OFFSET + 3]]);
        assert_ne!(avail_idx, used_idx, "expected a pending request in Avail Ring");

        let aslot = (used_idx % QUEUE_SIZE_16) as usize;
        let head = u16::from_le_bytes([
            dma[AVAIL_OFFSET + 4 + aslot * 2],
            dma[AVAIL_OFFSET + 4 + aslot * 2 + 1],
        ]);
        assert_eq!(head, 0);

        let read_desc = |buf: &[u8; 4096], idx: u16| -> (u64, u32, u16, u16) {
            let b = DESC_OFFSET + (idx as usize) * 16;
            let addr = u64::from_le_bytes(buf[b..b + 8].try_into().unwrap());
            let len = u32::from_le_bytes(buf[b + 8..b + 12].try_into().unwrap());
            let flags = u16::from_le_bytes(buf[b + 12..b + 14].try_into().unwrap());
            let next = u16::from_le_bytes(buf[b + 14..b + 16].try_into().unwrap());
            (addr, len, flags, next)
        };

        let (h_addr, h_len, h_flags, h_next) = read_desc(dma, 0);
        assert_eq!(h_addr, page_iova + BLK_REQ_HDR_OFFSET as u64);
        assert_eq!(h_len, 16);
        assert_eq!(h_flags, VRING_DESC_F_NEXT);
        assert_eq!(h_next, 1);

        let req_type = u32::from_le_bytes(
            dma[BLK_REQ_HDR_OFFSET..BLK_REQ_HDR_OFFSET + 4].try_into().unwrap(),
        );
        let lba = u64::from_le_bytes(
            dma[BLK_REQ_HDR_OFFSET + 8..BLK_REQ_HDR_OFFSET + 16].try_into().unwrap(),
        ) as usize;

        let mut written_bytes = 1u32;
        let status = if let Some(s) = force_status {
            s
        } else {
            match req_type {
                VIRTIO_BLK_T_OUT => {
                    let (d_addr, d_len, d_flags, d_next) = read_desc(dma, 1);
                    assert_eq!(d_addr, page_iova + BLK_SECTOR_DATA_OFFSET as u64);
                    assert_eq!(d_len, SECTOR_SIZE as u32);
                    assert_eq!(d_flags, VRING_DESC_F_NEXT);
                    assert_eq!(d_next, 2);
                    disk[lba].copy_from_slice(
                        &dma[BLK_SECTOR_DATA_OFFSET..BLK_SECTOR_DATA_OFFSET + SECTOR_SIZE],
                    );
                    VIRTIO_BLK_S_OK
                }
                VIRTIO_BLK_T_IN => {
                    let (d_addr, d_len, d_flags, d_next) = read_desc(dma, 1);
                    assert_eq!(d_addr, page_iova + BLK_SECTOR_DATA_OFFSET as u64);
                    assert_eq!(d_len, SECTOR_SIZE as u32);
                    assert_eq!(d_flags, VRING_DESC_F_NEXT | VRING_DESC_F_WRITE);
                    assert_eq!(d_next, 2);
                    dma[BLK_SECTOR_DATA_OFFSET..BLK_SECTOR_DATA_OFFSET + SECTOR_SIZE]
                        .copy_from_slice(&disk[lba]);
                    written_bytes = (SECTOR_SIZE as u32) + 1;
                    VIRTIO_BLK_S_OK
                }
                VIRTIO_BLK_T_FLUSH => {
                    let (s_addr, s_len, s_flags, _) = read_desc(dma, 1);
                    assert_eq!(s_addr, page_iova + BLK_REQ_STATUS_OFFSET as u64);
                    assert_eq!(s_len, 1);
                    assert_eq!(s_flags, VRING_DESC_F_WRITE);
                    tr.flushes += 1;
                    VIRTIO_BLK_S_OK
                }
                _ => VIRTIO_BLK_S_UNSUPP,
            }
        };

        dma[BLK_REQ_STATUS_OFFSET] = status;

        let uslot = (used_idx % QUEUE_SIZE_16) as usize;
        let u_off = USED_OFFSET + 4 + uslot * 8;
        dma[u_off..u_off + 4].copy_from_slice(&(head as u32).to_le_bytes());
        dma[u_off + 4..u_off + 8].copy_from_slice(&written_bytes.to_le_bytes());
        let next_used = used_idx.wrapping_add(1);
        dma[USED_OFFSET + 2..USED_OFFSET + 4].copy_from_slice(&next_used.to_le_bytes());
    }

    #[test]
    fn verify_step13c1_virtio_blk_3desc_write_flush_read_and_error_guards() {
        let page_iova: u64 = 0x0380_0000;
        let mut tr = FakeBlkTransport::new(64, false);
        let mut dma = [0u8; 4096];
        let mut disk = [[0u8; SECTOR_SIZE]; 64];
        let mut drv = VirtioBlkDriver::new();

        let cap = drv.init_device(&mut tr, &mut dma, page_iova).unwrap();
        assert_eq!(cap, 64);
        assert_eq!(drv.capacity_bytes(), 64 * 512);
        assert!(drv.supports_flush());
        assert!(!drv.is_read_only());
        assert_ne!(tr.read_status() & STATUS_DRIVER_OK, 0);

        // 1. 寫入扇區 LBA 7 並驗證硬體收到完整 512B 內容
        let mut payload = [0u8; SECTOR_SIZE];
        payload[..16].copy_from_slice(b"LIBERATE-COW-VFS");
        payload[511] = 0xA5;

        drv.submit_write_sector(&mut tr, &mut dma, 7, &payload).unwrap();
        assert!(drv.is_busy());
        assert_eq!(drv.poll_completion(&mut tr, &dma, None).unwrap(), PollStatus::Pending);
        emulate_blk_device_step(&mut dma, page_iova, &mut disk, &mut tr, None);
        assert_eq!(drv.poll_completion(&mut tr, &dma, None).unwrap(), PollStatus::Ready);
        assert!(!drv.is_busy());

        // 2. 執行 FLUSH 落盤（2-Descriptor 鏈）
        drv.submit_flush(&mut tr, &mut dma).unwrap();
        emulate_blk_device_step(&mut dma, page_iova, &mut disk, &mut tr, None);
        assert_eq!(drv.poll_completion(&mut tr, &dma, None).unwrap(), PollStatus::Ready);
        assert_eq!(tr.flushes, 1);

        // 3. 讀回扇區 LBA 7 並核對 512B 完全一致
        let mut read_back = [0u8; SECTOR_SIZE];
        drv.submit_read_sector(&mut tr, &mut dma, 7).unwrap();
        emulate_blk_device_step(&mut dma, page_iova, &mut disk, &mut tr, None);
        assert_eq!(
            drv.poll_completion(&mut tr, &dma, Some(&mut read_back)).unwrap(),
            PollStatus::Ready
        );
        assert_eq!(read_back, payload);

        // 4. 越界 LBA、IOERR 與超時保護
        assert_eq!(
            drv.submit_read_sector(&mut tr, &mut dma, 64),
            Err(BlkError::OutOfRange { lba: 64, capacity_sectors: 64 })
        );

        drv.submit_read_sector(&mut tr, &mut dma, 1).unwrap();
        emulate_blk_device_step(&mut dma, page_iova, &mut disk, &mut tr, Some(VIRTIO_BLK_S_IOERR));
        assert_eq!(drv.poll_completion(&mut tr, &dma, None), Err(BlkError::IoError));

        assert_eq!(
            drv.read_sector_sync(&mut tr, &mut dma, 0, &mut read_back, 4),
            Err(BlkError::Timeout)
        );

        // 5. 唯讀磁碟禁止寫入
        let mut ro_tr = FakeBlkTransport::new(16, true);
        let mut ro_drv = VirtioBlkDriver::new();
        ro_drv.init_device(&mut ro_tr, &mut dma, page_iova).unwrap();
        assert!(ro_drv.is_read_only());
        assert_eq!(
            ro_drv.submit_write_sector(&mut ro_tr, &mut dma, 0, &payload),
            Err(BlkError::ReadOnly)
        );
    }
}
