// services/virtio-core/src/lib.rs
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::hint::black_box;
use core::sync::atomic::{fence, Ordering};

pub const VIRTIO_MMIO_MAGIC: u32 = 0x7472_6976; // "virt"
pub const VIRTIO_DEV_NET: u32 = 1;
pub const VIRTIO_DEV_BLK: u32 = 2;
pub const VIRTIO_DEV_GPU: u32 = 16;
pub const VIRTIO_DEV_INPUT: u32 = 18;
pub const VIRTIO_DEV_SND: u32 = 25;
pub const VIRTIO_DEV_BT: u32 = 40;

pub const STATUS_ACKNOWLEDGE: u8 = 1;
pub const STATUS_DRIVER: u8 = 2;
pub const STATUS_DRIVER_OK: u8 = 4;
pub const STATUS_FEATURES_OK: u8 = 8;
pub const STATUS_FAILED: u8 = 128;

pub const VIRTIO_F_VERSION_1: u64 = 1 << 32;

pub const VRING_DESC_F_NEXT: u16 = 1;
pub const VRING_DESC_F_WRITE: u16 = 2;

/// 單一 4KB DMA 頁內之 Virtqueue 佈局常數（同時兼容 VirtIO v1 連續 PFN 與 v2/PCI 三段式位址）
pub const QUEUE_SIZE_16: u16 = 16;
pub const DESC_OFFSET: usize = 0x000;    // 16 * 16B = 256B (0x000..0x100)
pub const AVAIL_OFFSET: usize = 0x100;   // 6 + 2 * 16 = 38B (0x100..0x126)
pub const USED_OFFSET: usize = 0x800;    // 2048B 對齊，6 + 8 * 16 = 134B (0x800..0x886)
pub const QUEUE_ALIGN_V1: u32 = 0x800;
pub const PAYLOAD_OFFSET: usize = 0x900; // 裝置專屬小封包緩衝區起點 (0x900..0x1000)

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum VirtioError {
    DeviceMismatch { expected: u32, found: u32 },
    UnsupportedVersion(u8),
    FeaturesRejected,
    QueueUnavailable,
    QueueTooSmall { max: u16, requested: u16 },
    UnalignedDmaPage,
    InvalidDescriptorIndex,
}

/// 跨架構 VirtIO 傳輸抽象（隔離 x86_64 VirtIO-PCI Modern 與 ARM64/RV64 VirtIO-MMIO v1/v2 差異）
pub trait VirtioTransport {
    fn device_id(&self) -> u32;
    fn version(&self) -> u8;
    fn read_status(&self) -> u8;
    fn write_status(&mut self, status: u8);
    fn read_device_features(&mut self) -> u64;
    fn write_driver_features(&mut self, features: u64);
    fn queue_max_size(&mut self, queue_idx: u16) -> u16;
    fn setup_queue(&mut self, queue_idx: u16, size: u16, page_iova: u64) -> Result<(), VirtioError>;
    fn notify_queue(&mut self, queue_idx: u16);
    fn ack_interrupt(&mut self) -> u32;
    fn read_config_u8(&self, offset: usize) -> u8;
    fn write_config_u8(&mut self, offset: usize, val: u8);
}

/// 執行標準 VirtIO 裝置重置與 Feature 協商（佇列就緒後再呼叫 `finish_driver_ok`）
pub fn negotiate_device<T: VirtioTransport>(
    transport: &mut T,
    expected_dev_id: u32,
    wanted_features: u64,
) -> Result<u64, VirtioError> {
    let found = transport.device_id();
    if found != expected_dev_id {
        return Err(VirtioError::DeviceMismatch {
            expected: expected_dev_id,
            found,
        });
    }
    let ver = transport.version();
    if ver != 1 && ver != 2 {
        return Err(VirtioError::UnsupportedVersion(ver));
    }

    transport.write_status(0);
    let mut status = STATUS_ACKNOWLEDGE | STATUS_DRIVER;
    transport.write_status(status);

    let dev_features = transport.read_device_features();
    let accepted = dev_features & (wanted_features | VIRTIO_F_VERSION_1);
    transport.write_driver_features(accepted);

    if ver >= 2 {
        status |= STATUS_FEATURES_OK;
        transport.write_status(status);
        if (transport.read_status() & STATUS_FEATURES_OK) == 0 {
            transport.write_status(status | STATUS_FAILED);
            return Err(VirtioError::FeaturesRejected);
        }
    }
    Ok(accepted)
}

#[inline]
pub fn finish_driver_ok<T: VirtioTransport>(transport: &mut T) {
    let cur = transport.read_status();
    transport.write_status(cur | STATUS_DRIVER_OK);
}

#[inline]
fn wr_u16_le(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

#[inline]
fn wr_u32_le(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

#[inline]
fn wr_u64_le(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

#[inline]
fn rd_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

#[inline]
fn rd_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

/// 16 槽位純安全 Split Virtqueue（直接操作已映射之 4KB DMA 頁切片，零 unsafe 轉型）
#[derive(Copy, Clone, Debug)]
pub struct SplitVirtqueue16 {
    avail_idx: u16,
    last_used_idx: u16,
}

impl Default for SplitVirtqueue16 {
    fn default() -> Self {
        Self::new()
    }
}

impl SplitVirtqueue16 {
    pub const fn new() -> Self {
        Self {
            avail_idx: 0,
            last_used_idx: 0,
        }
    }

    pub fn init_in_page(&mut self, dma_page: &mut [u8; 4096]) {
        dma_page.fill(0);
        self.avail_idx = 0;
        self.last_used_idx = 0;
        fence(Ordering::SeqCst);
    }

    pub fn write_desc(
        dma_page: &mut [u8; 4096],
        desc_idx: u16,
        buf_iova: u64,
        len: u32,
        flags: u16,
        next: u16,
    ) -> Result<(), VirtioError> {
        if desc_idx >= QUEUE_SIZE_16 {
            return Err(VirtioError::InvalidDescriptorIndex);
        }
        let base = DESC_OFFSET + (desc_idx as usize) * 16;
        wr_u64_le(dma_page, base, buf_iova);
        wr_u32_le(dma_page, base + 8, len);
        wr_u16_le(dma_page, base + 12, flags);
        wr_u16_le(dma_page, base + 14, next);
        Ok(())
    }

    pub fn push_avail(
        &mut self,
        dma_page: &mut [u8; 4096],
        desc_head: u16,
    ) -> Result<(), VirtioError> {
        if desc_head >= QUEUE_SIZE_16 {
            return Err(VirtioError::InvalidDescriptorIndex);
        }
        let slot = (self.avail_idx % QUEUE_SIZE_16) as usize;
        wr_u16_le(dma_page, AVAIL_OFFSET + 4 + slot * 2, desc_head);
        fence(Ordering::Release);
        self.avail_idx = self.avail_idx.wrapping_add(1);
        wr_u16_le(dma_page, AVAIL_OFFSET + 2, self.avail_idx);
        black_box(&*dma_page);
        fence(Ordering::SeqCst);
        Ok(())
    }

    pub fn pop_used(&mut self, dma_page: &[u8; 4096]) -> Option<(u16, u32)> {
        fence(Ordering::Acquire);
        let page = black_box(dma_page);
        let dev_used_idx = rd_u16_le(page, USED_OFFSET + 2);
        if self.last_used_idx == dev_used_idx {
            return None;
        }
        let slot = (self.last_used_idx % QUEUE_SIZE_16) as usize;
        let elem_off = USED_OFFSET + 4 + slot * 8;
        let desc_id = rd_u32_le(page, elem_off) as u16;
        let written_len = rd_u32_le(page, elem_off + 4);
        self.last_used_idx = self.last_used_idx.wrapping_add(1);
        Some((desc_id, written_len))
    }

    pub const fn avail_idx(&self) -> u16 {
        self.avail_idx
    }

    pub const fn last_used_idx(&self) -> u16 {
        self.last_used_idx
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockTransport {
        dev_id: u32,
        ver: u8,
        status: u8,
        features_sel: u64,
        queue_iova: u64,
        notifies: usize,
    }

    impl VirtioTransport for MockTransport {
        fn device_id(&self) -> u32 { self.dev_id }
        fn version(&self) -> u8 { self.ver }
        fn read_status(&self) -> u8 { self.status }
        fn write_status(&mut self, status: u8) { self.status = status; }
        fn read_device_features(&mut self) -> u64 { VIRTIO_F_VERSION_1 | 0x05 }
        fn write_driver_features(&mut self, features: u64) { self.features_sel = features; }
        fn queue_max_size(&mut self, _queue_idx: u16) -> u16 { 64 }
        fn setup_queue(&mut self, _q: u16, size: u16, page_iova: u64) -> Result<(), VirtioError> {
            if (page_iova & 0xFFF) != 0 { return Err(VirtioError::UnalignedDmaPage); }
            if size > 64 { return Err(VirtioError::QueueTooSmall { max: 64, requested: size }); }
            self.queue_iova = page_iova;
            Ok(())
        }
        fn notify_queue(&mut self, _queue_idx: u16) { self.notifies += 1; }
        fn ack_interrupt(&mut self) -> u32 { 1 }
        fn read_config_u8(&self, _offset: usize) -> u8 { 0 }
        fn write_config_u8(&mut self, _offset: usize, _val: u8) {}
    }

    #[test]
    fn verify_step13b1_virtio_negotiation_and_split_virtqueue_ring_wrap() {
        let mut tr = MockTransport {
            dev_id: VIRTIO_DEV_INPUT,
            ver: 2,
            status: 0,
            features_sel: 0,
            queue_iova: 0,
            notifies: 0,
        };
        let feat = negotiate_device(&mut tr, VIRTIO_DEV_INPUT, 0x01).unwrap();
        assert_eq!(feat, VIRTIO_F_VERSION_1 | 0x01);
        assert_ne!(tr.read_status() & STATUS_FEATURES_OK, 0);

        let mut dma = [0u8; 4096];
        let mut vq = SplitVirtqueue16::new();
        vq.init_in_page(&mut dma);

        // 連續推入與彈出 20 次以驗證 16 槽位環形索引折返 (Wrap-Around)
        for cycle in 0..20u16 {
            let d = cycle % QUEUE_SIZE_16;
            SplitVirtqueue16::write_desc(&mut dma, d, 0x4000_0900, 8, VRING_DESC_F_WRITE, 0).unwrap();
            vq.push_avail(&mut dma, d).unwrap();

            // 模擬硬體寫入 Used Ring
            let uslot = (cycle % QUEUE_SIZE_16) as usize;
            wr_u32_le(&mut dma, USED_OFFSET + 4 + uslot * 8, d as u32);
            wr_u32_le(&mut dma, USED_OFFSET + 4 + uslot * 8 + 4, 8);
            wr_u16_le(&mut dma, USED_OFFSET + 2, cycle.wrapping_add(1));

            assert_eq!(vq.pop_used(&dma), Some((d, 8)));
        }
        assert_eq!(vq.pop_used(&dma), None);
    }
}
