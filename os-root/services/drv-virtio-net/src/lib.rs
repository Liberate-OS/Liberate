// services/drv-virtio-net/src/lib.rs
// 階段 18B-1：跨架構純安全 VirtIO-Net 網卡驅動（PCI Modern / MMIO / s390x CCW 通用，零 unsafe）
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::hint::spin_loop;
use services_virtio_core::{
    finish_driver_ok, negotiate_device, SplitVirtqueue16, VirtioError, VirtioTransport,
    PAYLOAD_OFFSET, QUEUE_SIZE_16, VIRTIO_DEV_NET, VIRTIO_F_VERSION_1, VRING_DESC_F_WRITE,
};

/// VirtIO-Net 裝置 Feature 位元（VirtIO 1.2 §5.1.3）
pub const VIRTIO_NET_F_MAC: u64 = 1 << 5;
pub const VIRTIO_NET_F_STATUS: u64 = 1 << 16;

/// VirtIO-Net Config Space `status` 位元
pub const VIRTIO_NET_S_LINK_UP: u16 = 1;

/// VirtIO-Net 雙佇列編號（未協商多佇列時固定 0=RX, 1=TX）
pub const VIRTIO_NET_RXQ: u16 = 0;
pub const VIRTIO_NET_TXQ: u16 = 1;

/// 現代 VirtIO 1.0+ `virtio_net_hdr` 長度（含 `num_buffers: u16`）與 Legacy 長度
pub const VIRTIO_NET_HDR_V1_BYTES: usize = 12;
pub const VIRTIO_NET_HDR_LEGACY_BYTES: usize = 10;

/// 標準乙太網路訊框範圍（不含 FCS；單一 TX Ring 頁 0x900..0x1000 共有 1792 B 空間）
pub const NET_MIN_FRAME_BYTES: usize = 14;
pub const NET_MAX_FRAME_BYTES: usize = 1518;

/// RX 資料頁配置：4 張 4 KiB 實體頁 × 每頁 2 格 (2048 B) = 8 格預掛 RX 緩衝
pub const NET_RX_BUF_PAGES: usize = 4;
pub const NET_RX_SLOT_SIZE: usize = 2048;
pub const NET_RX_SLOTS: usize = NET_RX_BUF_PAGES * 2;

/// 若裝置未提供 `VIRTIO_NET_F_MAC`，使用確定性本地管理單播 MAC
pub const DEFAULT_FALLBACK_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x4C, 0x42, 0x01];

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum NetError {
    Transport(VirtioError),
    NotInitialized,
    FrameTooShort,
    FrameTooLarge,
    BufferTooSmall,
    InvalidSlot,
    CorruptHeader,
    Timeout,
}

impl From<VirtioError> for NetError {
    fn from(e: VirtioError) -> Self {
        Self::Transport(e)
    }
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct NetDriverStats {
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub rx_dropped: u64,
}

/// 由 `poll_rx_used` 回傳之就緒接收槽位描述，供呼叫端單頁讀取資料後再重掛
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RxReadySlot {
    pub slot_idx: u16,
    pub buf_page_idx: usize,
    pub page_offset: usize,
    pub hdr_len: usize,
    pub frame_len: usize,
}

/// 跨架構純安全 VirtIO-Net 雙佇列狀態機（單頁分步 DMA 介面，相容 64-bit HHDM / 32-bit Fixmap / MockHal）
pub struct VirtioNetDriver {
    rxq: SplitVirtqueue16,
    txq: SplitVirtqueue16,
    rx_ring_iova: u64,
    tx_ring_iova: u64,
    rx_buf_iovas: [u64; NET_RX_BUF_PAGES],
    mac: [u8; 6],
    hdr_len: usize,
    has_status_feature: bool,
    link_up: bool,
    initialized: bool,
    stats: NetDriverStats,
}

impl Default for VirtioNetDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl VirtioNetDriver {
    pub const fn new() -> Self {
        Self {
            rxq: SplitVirtqueue16::new(),
            txq: SplitVirtqueue16::new(),
            rx_ring_iova: 0,
            tx_ring_iova: 0,
            rx_buf_iovas: [0; NET_RX_BUF_PAGES],
            mac: DEFAULT_FALLBACK_MAC,
            hdr_len: VIRTIO_NET_HDR_V1_BYTES,
            has_status_feature: false,
            link_up: true,
            initialized: false,
            stats: NetDriverStats {
                tx_packets: 0,
                tx_bytes: 0,
                rx_packets: 0,
                rx_bytes: 0,
                rx_dropped: 0,
            },
        }
    }

    pub const fn is_initialized(&self) -> bool {
        self.initialized
    }

    pub const fn mac_addr(&self) -> [u8; 6] {
        self.mac
    }

    pub const fn link_up(&self) -> bool {
        self.link_up
    }

    pub const fn hdr_len(&self) -> usize {
        self.hdr_len
    }

    pub const fn stats(&self) -> NetDriverStats {
        self.stats
    }

    #[inline]
    fn slot_iova(&self, slot_idx: u16) -> u64 {
        let s = slot_idx as usize;
        let page_idx = s / 2;
        let page_off = (s % 2) * NET_RX_SLOT_SIZE;
        self.rx_buf_iovas[page_idx] + (page_off as u64)
    }

    /// 步驟 1：協商裝置 Feature、讀取 MAC／連線狀態並設定 RX/TX 佇列實體基底位址
    pub fn begin_init<T: VirtioTransport>(
        &mut self,
        transport: &mut T,
        rx_ring_iova: u64,
        tx_ring_iova: u64,
        rx_buf_iovas: [u64; NET_RX_BUF_PAGES],
    ) -> Result<[u8; 6], NetError> {
        if (rx_ring_iova & 0xFFF) != 0 || (tx_ring_iova & 0xFFF) != 0 {
            return Err(NetError::Transport(VirtioError::UnalignedDmaPage));
        }
        for &pa in &rx_buf_iovas {
            if (pa & 0xFFF) != 0 {
                return Err(NetError::Transport(VirtioError::UnalignedDmaPage));
            }
        }

        let wanted = VIRTIO_NET_F_MAC | VIRTIO_NET_F_STATUS;
        let accepted = negotiate_device(transport, VIRTIO_DEV_NET, wanted)?;

        self.hdr_len = if (accepted & VIRTIO_F_VERSION_1) != 0 {
            VIRTIO_NET_HDR_V1_BYTES
        } else {
            VIRTIO_NET_HDR_LEGACY_BYTES
        };

        if (accepted & VIRTIO_NET_F_MAC) != 0 {
            let mut m = [0u8; 6];
            for (i, b) in m.iter_mut().enumerate() {
                *b = transport.read_config_u8(i);
            }
            self.mac = m;
        } else {
            self.mac = DEFAULT_FALLBACK_MAC;
        }

        self.has_status_feature = (accepted & VIRTIO_NET_F_STATUS) != 0;
        self.link_up = if self.has_status_feature {
            let lo = transport.read_config_u8(6);
            let hi = transport.read_config_u8(7);
            (u16::from_le_bytes([lo, hi]) & VIRTIO_NET_S_LINK_UP) != 0
        } else {
            true
        };

        let rx_max = transport.queue_max_size(VIRTIO_NET_RXQ);
        if rx_max < QUEUE_SIZE_16 {
            return Err(NetError::Transport(VirtioError::QueueTooSmall {
                max: rx_max,
                requested: QUEUE_SIZE_16,
            }));
        }
        let tx_max = transport.queue_max_size(VIRTIO_NET_TXQ);
        if tx_max < QUEUE_SIZE_16 {
            return Err(NetError::Transport(VirtioError::QueueTooSmall {
                max: tx_max,
                requested: QUEUE_SIZE_16,
            }));
        }

        self.rx_ring_iova = rx_ring_iova;
        self.tx_ring_iova = tx_ring_iova;
        self.rx_buf_iovas = rx_buf_iovas;
        self.initialized = false;
        self.stats = NetDriverStats::default();

        transport.setup_queue(VIRTIO_NET_RXQ, QUEUE_SIZE_16, rx_ring_iova)?;
        transport.setup_queue(VIRTIO_NET_TXQ, QUEUE_SIZE_16, tx_ring_iova)?;
        Ok(self.mac)
    }

    /// 步驟 2：初始化 RX Ring 並預先掛載 8 格 2048 B 接收緩衝區描述符
    pub fn init_rx_ring(&mut self, rx_ring_page: &mut [u8; 4096]) -> Result<(), NetError> {
        self.rxq.init_in_page(rx_ring_page);
        for slot in 0..(NET_RX_SLOTS as u16) {
            let buf_iova = self.slot_iova(slot);
            SplitVirtqueue16::write_desc(
                rx_ring_page,
                slot,
                buf_iova,
                NET_RX_SLOT_SIZE as u32,
                VRING_DESC_F_WRITE,
                0,
            )?;
            self.rxq.push_avail(rx_ring_page, slot)?;
        }
        Ok(())
    }

    /// 步驟 3：初始化 TX Ring
    pub fn init_tx_ring(&mut self, tx_ring_page: &mut [u8; 4096]) {
        self.txq.init_in_page(tx_ring_page);
    }

    /// 步驟 4：宣佈 `STATUS_DRIVER_OK` 並通知網卡開始使用預掛之 RX 緩衝
    pub fn finish_init<T: VirtioTransport>(&mut self, transport: &mut T) {
        finish_driver_ok(transport);
        transport.notify_queue(VIRTIO_NET_RXQ);
        self.initialized = true;
    }

    /// 重新讀取裝置連線狀態（若協商了 `VIRTIO_NET_F_STATUS`）
    pub fn refresh_link_status<T: VirtioTransport>(&mut self, transport: &T) -> bool {
        if self.has_status_feature {
            let lo = transport.read_config_u8(6);
            let hi = transport.read_config_u8(7);
            self.link_up = (u16::from_le_bytes([lo, hi]) & VIRTIO_NET_S_LINK_UP) != 0;
        }
        self.link_up
    }

    /// 同步發送單一原始乙太網路訊框（僅存取 `tx_ring_page` 單一實體頁）
    pub fn send_frame_sync<T: VirtioTransport>(
        &mut self,
        transport: &mut T,
        tx_ring_page: &mut [u8; 4096],
        frame: &[u8],
        poll_limit: u32,
    ) -> Result<(), NetError> {
        if !self.initialized {
            return Err(NetError::NotInitialized);
        }
        if frame.len() < NET_MIN_FRAME_BYTES {
            return Err(NetError::FrameTooShort);
        }
        if frame.len() > NET_MAX_FRAME_BYTES {
            return Err(NetError::FrameTooLarge);
        }
        let total_len = self.hdr_len + frame.len();
        if PAYLOAD_OFFSET + total_len > 4096 {
            return Err(NetError::FrameTooLarge);
        }

        // 清零 virtio_net_hdr（無 offload、無 GSO）並寫入乙太網路訊框
        tx_ring_page[PAYLOAD_OFFSET..PAYLOAD_OFFSET + self.hdr_len].fill(0);
        tx_ring_page[PAYLOAD_OFFSET + self.hdr_len..PAYLOAD_OFFSET + total_len]
            .copy_from_slice(frame);

        let payload_iova = self.tx_ring_iova + (PAYLOAD_OFFSET as u64);
        SplitVirtqueue16::write_desc(tx_ring_page, 0, payload_iova, total_len as u32, 0, 0)?;
        self.txq.push_avail(tx_ring_page, 0)?;
        transport.notify_queue(VIRTIO_NET_TXQ);

        for _ in 0..poll_limit {
            if self.txq.pop_used(tx_ring_page).is_some() {
                let _ = transport.ack_interrupt();
                self.stats.tx_packets = self.stats.tx_packets.saturating_add(1);
                self.stats.tx_bytes = self.stats.tx_bytes.saturating_add(frame.len() as u64);
                return Ok(());
            }
            spin_loop();
        }
        Err(NetError::Timeout)
    }

    /// 非阻塞查詢 RX Used Ring：若有已收妥之封包，回傳所在槽位資訊供單頁拷貝
    pub fn poll_rx_used(&mut self, rx_ring_page: &[u8; 4096]) -> Option<RxReadySlot> {
        if !self.initialized {
            return None;
        }
        let (desc_id, written_len) = self.rxq.pop_used(rx_ring_page)?;
        let slot = desc_id as usize;
        if slot >= NET_RX_SLOTS {
            self.stats.rx_dropped = self.stats.rx_dropped.saturating_add(1);
            return None;
        }
        let wlen = (written_len as usize).min(NET_RX_SLOT_SIZE);
        let frame_len = wlen.saturating_sub(self.hdr_len);
        Some(RxReadySlot {
            slot_idx: desc_id,
            buf_page_idx: slot / 2,
            page_offset: (slot % 2) * NET_RX_SLOT_SIZE,
            hdr_len: self.hdr_len,
            frame_len,
        })
    }

    /// 由對應之單一 RX 資料頁抽出純乙太網路訊框（略過 `virtio_net_hdr`）
    pub fn extract_rx_payload(
        &mut self,
        rx_buf_page: &[u8; 4096],
        ready: RxReadySlot,
        dst: &mut [u8],
    ) -> Result<usize, NetError> {
        if ready.frame_len < NET_MIN_FRAME_BYTES {
            self.stats.rx_dropped = self.stats.rx_dropped.saturating_add(1);
            return Err(NetError::CorruptHeader);
        }
        if ready.frame_len > dst.len() {
            self.stats.rx_dropped = self.stats.rx_dropped.saturating_add(1);
            return Err(NetError::BufferTooSmall);
        }
        let start = ready.page_offset + ready.hdr_len;
        let end = start + ready.frame_len;
        if end > 4096 {
            self.stats.rx_dropped = self.stats.rx_dropped.saturating_add(1);
            return Err(NetError::CorruptHeader);
        }
        dst[..ready.frame_len].copy_from_slice(&rx_buf_page[start..end]);
        self.stats.rx_packets = self.stats.rx_packets.saturating_add(1);
        self.stats.rx_bytes = self.stats.rx_bytes.saturating_add(ready.frame_len as u64);
        Ok(ready.frame_len)
    }

    /// 讀取完成後將 RX 槽位重新掛回 Avail Ring 並通知網卡
    pub fn repost_rx_slot<T: VirtioTransport>(
        &mut self,
        transport: &mut T,
        rx_ring_page: &mut [u8; 4096],
        slot_idx: u16,
    ) -> Result<(), NetError> {
        if (slot_idx as usize) >= NET_RX_SLOTS {
            return Err(NetError::InvalidSlot);
        }
        let buf_iova = self.slot_iova(slot_idx);
        SplitVirtqueue16::write_desc(
            rx_ring_page,
            slot_idx,
            buf_iova,
            NET_RX_SLOT_SIZE as u32,
            VRING_DESC_F_WRITE,
            0,
        )?;
        self.rxq.push_avail(rx_ring_page, slot_idx)?;
        let _ = transport.ack_interrupt();
        transport.notify_queue(VIRTIO_NET_RXQ);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use services_virtio_core::{AVAIL_OFFSET, DESC_OFFSET, STATUS_DRIVER_OK, USED_OFFSET};

    struct PureMockNetTransport {
        status: u8,
        dev_features: u64,
        drv_features: u64,
        mac: [u8; 6],
        link_status: u16,
        queues: [(u16, u64); 2],
        notified: [u32; 2],
    }

    impl PureMockNetTransport {
        fn new(mac: [u8; 6]) -> Self {
            Self {
                status: 0,
                dev_features: VIRTIO_F_VERSION_1 | VIRTIO_NET_F_MAC | VIRTIO_NET_F_STATUS,
                drv_features: 0,
                mac,
                link_status: VIRTIO_NET_S_LINK_UP,
                queues: [(0, 0); 2],
                notified: [0; 2],
            }
        }
    }

    impl VirtioTransport for PureMockNetTransport {
        fn device_id(&self) -> u32 {
            VIRTIO_DEV_NET
        }
        fn version(&self) -> u8 {
            2
        }
        fn read_status(&self) -> u8 {
            self.status
        }
        fn write_status(&mut self, status: u8) {
            self.status = status;
        }
        fn read_device_features(&mut self) -> u64 {
            self.dev_features
        }
        fn write_driver_features(&mut self, features: u64) {
            self.drv_features = features;
        }
        fn queue_max_size(&mut self, queue_idx: u16) -> u16 {
            if queue_idx < 2 { 16 } else { 0 }
        }
        fn setup_queue(&mut self, queue_idx: u16, size: u16, page_iova: u64) -> Result<(), VirtioError> {
            if queue_idx >= 2 {
                return Err(VirtioError::InvalidDescriptorIndex);
            }
            self.queues[queue_idx as usize] = (size, page_iova);
            Ok(())
        }
        fn notify_queue(&mut self, queue_idx: u16) {
            if (queue_idx as usize) < 2 {
                self.notified[queue_idx as usize] += 1;
            }
        }
        fn ack_interrupt(&mut self) -> u32 {
            1
        }
        fn read_config_u8(&self, offset: usize) -> u8 {
            if offset < 6 {
                self.mac[offset]
            } else if offset == 6 {
                (self.link_status & 0xFF) as u8
            } else if offset == 7 {
                (self.link_status >> 8) as u8
            } else {
                0
            }
        }
        fn write_config_u8(&mut self, _offset: usize, _val: u8) {}
    }

    fn push_mock_used(ring_page: &mut [u8; 4096], used_seq: u16, desc_id: u32, written_len: u32) {
        let slot = (used_seq % QUEUE_SIZE_16) as usize;
        let elem_off = USED_OFFSET + 4 + slot * 8;
        ring_page[elem_off..elem_off + 4].copy_from_slice(&desc_id.to_le_bytes());
        ring_page[elem_off + 4..elem_off + 8].copy_from_slice(&written_len.to_le_bytes());
        let next_idx = used_seq.wrapping_add(1);
        ring_page[USED_OFFSET + 2..USED_OFFSET + 4].copy_from_slice(&next_idx.to_le_bytes());
    }

    #[test]
    fn verify_step18b1_virtio_net_init_mac_rx_prepost_and_tx_encoding() {
        let mut tr = PureMockNetTransport::new([0x52, 0x54, 0x00, 0xAA, 0xBB, 0xCC]);
        let mut drv = VirtioNetDriver::new();
        let mut rx_ring = [0u8; 4096];
        let mut tx_ring = [0u8; 4096];
        let rx_buf_iovas = [0x2000_0000, 0x2000_1000, 0x2000_2000, 0x2000_3000];

        let mac = drv
            .begin_init(&mut tr, 0x1000_0000, 0x1000_1000, rx_buf_iovas)
            .expect("begin_init");
        assert_eq!(mac, [0x52, 0x54, 0x00, 0xAA, 0xBB, 0xCC]);
        assert_eq!(drv.hdr_len(), VIRTIO_NET_HDR_V1_BYTES);
        assert!(drv.link_up());

        drv.init_rx_ring(&mut rx_ring).expect("init_rx_ring");
        drv.init_tx_ring(&mut tx_ring);
        drv.finish_init(&mut tr);

        assert!(drv.is_initialized());
        assert_ne!(tr.read_status() & STATUS_DRIVER_OK, 0);
        assert_eq!(tr.notified[VIRTIO_NET_RXQ as usize], 1);

        // 驗證 8 格 RX 預掛描述符與 avail_idx == 8
        let avail_idx = u16::from_le_bytes([rx_ring[AVAIL_OFFSET + 2], rx_ring[AVAIL_OFFSET + 3]]);
        assert_eq!(avail_idx, NET_RX_SLOTS as u16);
        let desc7_addr = u64::from_le_bytes(rx_ring[DESC_OFFSET + 7 * 16..DESC_OFFSET + 7 * 16 + 8].try_into().unwrap());
        assert_eq!(desc7_addr, 0x2000_3000 + NET_RX_SLOT_SIZE as u64);

        // 預先標記 TX slot 0 已完成以驗證 send_frame_sync 編碼與計數
        let mut frame = [0u8; 42];
        frame[0..6].copy_from_slice(&[0xFF; 6]);
        frame[6..12].copy_from_slice(&mac);
        frame[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
        push_mock_used(&mut tx_ring, 0, 0, 0);

        drv.send_frame_sync(&mut tr, &mut tx_ring, &frame, 16)
            .expect("send_frame_sync");
        assert_eq!(tr.notified[VIRTIO_NET_TXQ as usize], 1);
        assert_eq!(&tx_ring[PAYLOAD_OFFSET..PAYLOAD_OFFSET + 12], &[0u8; 12]);
        assert_eq!(&tx_ring[PAYLOAD_OFFSET + 12..PAYLOAD_OFFSET + 12 + 42], &frame);
        assert_eq!(drv.stats().tx_packets, 1);
        assert_eq!(drv.stats().tx_bytes, 42);
    }

    #[test]
    fn verify_step18b1_virtio_net_rx_poll_extract_and_repost_cycle() {
        let mut tr = PureMockNetTransport::new([0x52, 0x54, 0x00, 0x11, 0x22, 0x33]);
        let mut drv = VirtioNetDriver::new();
        let mut rx_ring = [0u8; 4096];
        let mut tx_ring = [0u8; 4096];
        let mut rx_bufs = [[0u8; 4096]; NET_RX_BUF_PAGES];
        let rx_buf_iovas = [0x3000_0000, 0x3000_1000, 0x3000_2000, 0x3000_3000];

        drv.begin_init(&mut tr, 0x1000_0000, 0x1000_1000, rx_buf_iovas)
            .unwrap();
        drv.init_rx_ring(&mut rx_ring).unwrap();
        drv.init_tx_ring(&mut tx_ring);
        drv.finish_init(&mut tr);

        // 模擬網卡將一個 60B 乙太網路封包寫入 slot 3（rx_bufs[1] 偏移 2048）
        let mut incoming = [0u8; 60];
        incoming[0..6].copy_from_slice(&drv.mac_addr());
        incoming[6..12].copy_from_slice(&[0x52, 0x55, 0x0A, 0x00, 0x02, 0x02]);
        incoming[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        incoming[14..60].fill(0x5A);

        let slot = 3usize;
        let off = (slot % 2) * NET_RX_SLOT_SIZE;
        rx_bufs[slot / 2][off..off + 12].fill(0);
        rx_bufs[slot / 2][off + 12..off + 12 + 60].copy_from_slice(&incoming);
        push_mock_used(&mut rx_ring, 0, slot as u32, (12 + 60) as u32);

        let ready = drv.poll_rx_used(&rx_ring).expect("rx slot ready");
        assert_eq!(ready.slot_idx, 3);
        assert_eq!(ready.buf_page_idx, 1);
        assert_eq!(ready.page_offset, NET_RX_SLOT_SIZE);
        assert_eq!(ready.frame_len, 60);

        let mut out = [0u8; 1518];
        let n = drv
            .extract_rx_payload(&rx_bufs[ready.buf_page_idx], ready, &mut out)
            .expect("extract_rx_payload");
        assert_eq!(n, 60);
        assert_eq!(&out[..n], &incoming);
        assert_eq!(drv.stats().rx_packets, 1);
        assert_eq!(drv.stats().rx_bytes, 60);

        drv.repost_rx_slot(&mut tr, &mut rx_ring, ready.slot_idx)
            .expect("repost_rx_slot");
        let avail_idx = u16::from_le_bytes([rx_ring[AVAIL_OFFSET + 2], rx_ring[AVAIL_OFFSET + 3]]);
        assert_eq!(avail_idx, (NET_RX_SLOTS + 1) as u16);
        assert_eq!(tr.notified[VIRTIO_NET_RXQ as usize], 2);
    }

    #[test]
    fn verify_step18b1_virtio_net_rejects_invalid_frame_lengths() {
        let mut tr = PureMockNetTransport::new([0x52, 0x54, 0x00, 0x01, 0x02, 0x03]);
        let mut drv = VirtioNetDriver::new();
        let mut rx_ring = [0u8; 4096];
        let mut tx_ring = [0u8; 4096];
        drv.begin_init(&mut tr, 0x1000_0000, 0x1000_1000, [0x2000_0000, 0x2000_1000, 0x2000_2000, 0x2000_3000]).unwrap();
        drv.init_rx_ring(&mut rx_ring).unwrap();
        drv.init_tx_ring(&mut tx_ring);
        drv.finish_init(&mut tr);

        assert_eq!(
            drv.send_frame_sync(&mut tr, &mut tx_ring, &[0u8; 13], 8),
            Err(NetError::FrameTooShort)
        );
        assert_eq!(
            drv.send_frame_sync(&mut tr, &mut tx_ring, &[0u8; 1519], 8),
            Err(NetError::FrameTooLarge)
        );
    }
}
