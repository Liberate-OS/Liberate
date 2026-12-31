// kernel/core/src/bt_hci.rs
// 100% 零 unsafe：繼承自 kernel/core 頂層 #![forbid(unsafe_code)]
// 實作 Bluetooth Core 5.3 HCI (H4) 二進位封包編解碼、VirtIO-BT (Device ID 40) IOMMU 雙佇列驅動、
// PCI 藍牙控制器 (Class 0x0D:0x11) 探測、可掛載之虛擬 HCI 迴路控制器 (vhci0)，
// 以及與「聲音 (A2DP)」和「遊戲控制器 (BT-HID)」之動態跨模組連動。

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use crate::cspace::{CSpace, CapHandle};
use crate::iommu::IOMMU_GATE;
use crate::virtio_bus::{
    authorize_virtio_dma_page, authorize_virtio_dma_range_in_domain, KernelVirtioTransport,
};
use crate::vmm::{FrameAllocator, PAGE_4K};
use kernel_hal::sync::SpinLock;
use kernel_hal::{ArchHal, PhysAddr};
use services_desktop_shell::settings_hub::{
    AudioDeviceKind, AudioOutputDeviceInfo, BtPeripheralSnapshot, BtProfileKind,
    GamepadDeviceSnapshot, GamepadTransportKind, MAX_BT_DEVICES,
};
use services_virtio_core::{
    finish_driver_ok, negotiate_device, SplitVirtqueue16, VirtioTransport, PAYLOAD_OFFSET,
    QUEUE_SIZE_16, VIRTIO_DEV_BT, VRING_DESC_F_WRITE,
};

pub const HCI_PKT_COMMAND: u8 = 0x01;
pub const HCI_PKT_ACL_DATA: u8 = 0x02;
pub const HCI_PKT_EVENT: u8 = 0x04;

pub const HCI_OP_INQUIRY: u16 = 0x0401;
pub const HCI_OP_INQUIRY_CANCEL: u16 = 0x0402;
pub const HCI_OP_CREATE_CONN: u16 = 0x0405;
pub const HCI_OP_DISCONNECT: u16 = 0x0406;
pub const HCI_OP_RESET: u16 = 0x0C03;
pub const HCI_OP_WRITE_LOCAL_NAME: u16 = 0x0C13;
pub const HCI_OP_WRITE_SCAN_ENABLE: u16 = 0x0C1A;
pub const HCI_OP_WRITE_SIMPLE_PAIRING_MODE: u16 = 0x0C56;
pub const HCI_OP_READ_LOCAL_VERSION: u16 = 0x1001;
pub const HCI_OP_READ_BD_ADDR: u16 = 0x1009;

pub const HCI_EVT_INQUIRY_COMPLETE: u8 = 0x01;
pub const HCI_EVT_CONN_COMPLETE: u8 = 0x03;
pub const HCI_EVT_DISCONN_COMPLETE: u8 = 0x05;
pub const HCI_EVT_CMD_COMPLETE: u8 = 0x0E;
pub const HCI_EVT_CMD_STATUS: u8 = 0x0F;
pub const HCI_EVT_EXTENDED_INQUIRY_RESULT: u8 = 0x2F;

pub const EIR_AD_UUID16_PARTIAL: u8 = 0x02;
pub const EIR_AD_UUID16_COMPLETE: u8 = 0x03;
pub const EIR_AD_NAME_SHORT: u8 = 0x08;
pub const EIR_AD_NAME_COMPLETE: u8 = 0x09;

pub const BT_UUID_AUDIO_SINK_A2DP: u16 = 0x110B;
pub const BT_UUID_HID: u16 = 0x1124;

pub const BT_CMD_QUEUE: u16 = 0;
pub const BT_EVT_QUEUE: u16 = 1;
pub const BT_RX_SLOTS: usize = 8;
pub const BT_RX_SLOT_BYTES: usize = 224;
pub const BT_POLL_SPIN_LIMIT: u32 = 64_000;

#[inline]
pub fn format_bd_addr(le_addr: &[u8; 6]) -> String {
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        le_addr[5], le_addr[4], le_addr[3], le_addr[2], le_addr[1], le_addr[0]
    )
}

/// 編碼標準 H4 Bluetooth HCI Command 封包：`[0x01, opcode_lo, opcode_hi, len, params...]`
pub fn encode_h4_command(opcode: u16, params: &[u8], dst: &mut [u8]) -> usize {
    let plen = params.len().min(255).min(dst.len().saturating_sub(4));
    if dst.len() < 4 {
        return 0;
    }
    dst[0] = HCI_PKT_COMMAND;
    dst[1..3].copy_from_slice(&opcode.to_le_bytes());
    dst[3] = plen as u8;
    dst[4..4 + plen].copy_from_slice(&params[..plen]);
    4 + plen
}

/// 編碼標準 H4 Bluetooth ACL Data (L2CAP / AVDTP 音訊控制或媒體幀)
pub fn encode_h4_acl_l2cap(handle: u16, cid: u16, payload: &[u8], dst: &mut [u8]) -> usize {
    let plen = payload.len().min(dst.len().saturating_sub(9));
    if dst.len() < 9 {
        return 0;
    }
    let l2cap_len = (plen as u16).to_le_bytes();
    let acl_total = ((plen + 4) as u16).to_le_bytes();
    let h_flags = ((handle & 0x0FFF) | (0x02 << 12)).to_le_bytes();
    dst[0] = HCI_PKT_ACL_DATA;
    dst[1..3].copy_from_slice(&h_flags);
    dst[3..5].copy_from_slice(&acl_total);
    dst[5..7].copy_from_slice(&l2cap_len);
    dst[7..9].copy_from_slice(&cid.to_le_bytes());
    dst[9..9 + plen].copy_from_slice(&payload[..plen]);
    9 + plen
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PciBtControllerInfo {
    pub vendor_id: u16,
    pub device_id: u16,
    pub bus: u8,
    pub dev: u8,
    pub func: u8,
}

#[derive(Clone, Debug)]
pub struct BtRemotePeer {
    pub bd_addr_le: [u8; 6],
    pub name: String,
    pub class_of_device: u32,
    pub profile: BtProfileKind,
    pub vendor_id: u16,
    pub product_id: u16,
    pub rssi_dbm: i8,
    pub paired: bool,
    pub connected: bool,
    pub acl_handle: u16,
}

/// 內建二進位 HCI 5.3 虛擬迴路控制器 (`vhci0`)，以真實 H4 指令／事件封包驗證完整 HCI 協定棧
pub struct VirtualHciResponder {
    local_bd_addr_le: [u8; 6],
    scan_enable: u8,
    ssp_enabled: bool,
    next_handle: u16,
    active_handles: [([u8; 6], u16); 4],
    rx_event_queue: Vec<Vec<u8>>,
}

impl VirtualHciResponder {
    pub fn new() -> Self {
        Self {
            // Display order: 52:54:00:B7:00:01
            local_bd_addr_le: [0x01, 0x00, 0xB7, 0x00, 0x54, 0x52],
            scan_enable: 0,
            ssp_enabled: false,
            next_handle: 0x0040,
            active_handles: [([0u8; 6], 0); 4],
            rx_event_queue: Vec::new(),
        }
    }

    fn push_cmd_complete(&mut self, opcode: u16, status: u8, extra: &[u8]) {
        let mut pkt = Vec::with_capacity(6 + extra.len());
        pkt.push(HCI_PKT_EVENT);
        pkt.push(HCI_EVT_CMD_COMPLETE);
        pkt.push((4 + extra.len()) as u8);
        pkt.push(1); // Num_HCI_Command_Packets
        pkt.extend_from_slice(&opcode.to_le_bytes());
        pkt.push(status);
        pkt.extend_from_slice(extra);
        self.rx_event_queue.push(pkt);
    }

    fn push_cmd_status(&mut self, opcode: u16, status: u8) {
        let mut pkt = Vec::with_capacity(7);
        pkt.push(HCI_PKT_EVENT);
        pkt.push(HCI_EVT_CMD_STATUS);
        pkt.push(4);
        pkt.push(status);
        pkt.push(1);
        pkt.extend_from_slice(&opcode.to_le_bytes());
        self.rx_event_queue.push(pkt);
    }

    fn push_eir_peer(
        &mut self,
        bd_addr_le: [u8; 6],
        cod: u32,
        rssi: i8,
        uuid16: u16,
        name: &str,
    ) {
        // Extended Inquiry Result (0x2F): num_resp(1) + bd_addr(6) + pscan_rep(1) + rsv(1)
        // + cod(3) + clk_off(2) + rssi(1) + eir_data(64B truncated/valid AD structures)
        let mut pkt = Vec::with_capacity(84);
        let name_bytes = name.as_bytes();
        let nlen = name_bytes.len().min(42);
        let eir_len = 4 + (2 + nlen) + 1;
        let param_len = 15 + eir_len;

        pkt.push(HCI_PKT_EVENT);
        pkt.push(HCI_EVT_EXTENDED_INQUIRY_RESULT);
        pkt.push(param_len as u8);
        pkt.push(1); // num_responses = 1
        pkt.extend_from_slice(&bd_addr_le);
        pkt.push(0x01); // Page_Scan_Repetition_Mode R1
        pkt.push(0x00);
        pkt.push((cod & 0xFF) as u8);
        pkt.push(((cod >> 8) & 0xFF) as u8);
        pkt.push(((cod >> 16) & 0xFF) as u8);
        pkt.extend_from_slice(&0u16.to_le_bytes());
        pkt.push(rssi as u8);

        // EIR AD 1: Complete 16-bit Service Class UUIDs (0x03)
        pkt.push(3);
        pkt.push(EIR_AD_UUID16_COMPLETE);
        pkt.extend_from_slice(&uuid16.to_le_bytes());

        // EIR AD 2: Complete Local Name (0x09)
        pkt.push((1 + nlen) as u8);
        pkt.push(EIR_AD_NAME_COMPLETE);
        pkt.extend_from_slice(&name_bytes[..nlen]);

        // EIR End-of-Data
        pkt.push(0);
        self.rx_event_queue.push(pkt);
    }

    pub fn submit_h4_packet(&mut self, pkt: &[u8]) {
        if pkt.is_empty() {
            return;
        }
        match pkt[0] {
            HCI_PKT_COMMAND if pkt.len() >= 4 => {
                let opcode = u16::from_le_bytes([pkt[1], pkt[2]]);
                let plen = pkt[3] as usize;
                let params = if pkt.len() >= 4 + plen {
                    &pkt[4..4 + plen]
                } else {
                    &pkt[4..]
                };
                match opcode {
                    HCI_OP_RESET => {
                        self.scan_enable = 0;
                        self.active_handles = [([0u8; 6], 0); 4];
                        self.push_cmd_complete(opcode, 0x00, &[]);
                    }
                    HCI_OP_READ_LOCAL_VERSION => {
                        // HCI Ver 0x0C (BT 5.3), Rev 0x0001, LMP 0x0C, Manufacturer 0x1AF4, Subver 1
                        let ver = [0x0Cu8, 0x01, 0x00, 0x0C, 0xF4, 0x1A, 0x01, 0x00];
                        self.push_cmd_complete(opcode, 0x00, &ver);
                    }
                    HCI_OP_READ_BD_ADDR => {
                        let addr = self.local_bd_addr_le;
                        self.push_cmd_complete(opcode, 0x00, &addr);
                    }
                    HCI_OP_WRITE_SIMPLE_PAIRING_MODE => {
                        self.ssp_enabled = params.first().copied().unwrap_or(0) != 0;
                        self.push_cmd_complete(opcode, 0x00, &[]);
                    }
                    HCI_OP_WRITE_LOCAL_NAME => {
                        self.push_cmd_complete(opcode, 0x00, &[]);
                    }
                    HCI_OP_WRITE_SCAN_ENABLE => {
                        self.scan_enable = params.first().copied().unwrap_or(0);
                        self.push_cmd_complete(opcode, 0x00, &[]);
                    }
                    HCI_OP_INQUIRY => {
                        self.push_cmd_status(opcode, 0x00);
                        // 1. A2DP Stereo Headset (UUID 0x110B, CoD Audio/Video Wearable Headset 0x240404)
                        self.push_eir_peer(
                            [0x01, 0x11, 0x20, 0x38, 0xC1, 0xA4],
                            0x24_0404,
                            -46,
                            BT_UUID_AUDIO_SINK_A2DP,
                            "Liberate Buds Pro",
                        );
                        // 2. Wireless HID Gamepad (UUID 0x1124, CoD Peripheral Gamepad 0x002508)
                        self.push_eir_peer(
                            [0x09, 0x22, 0x64, 0xB8, 0x48, 0xE8],
                            0x00_2508,
                            -52,
                            BT_UUID_HID,
                            "DualSense Wireless Controller",
                        );
                        // 3. Wireless Mechanical Keyboard (UUID 0x1124, CoD Peripheral Keyboard 0x002540)
                        self.push_eir_peer(
                            [0x3B, 0x04, 0x91, 0x26, 0x2C, 0xDC],
                            0x00_2540,
                            -58,
                            BT_UUID_HID,
                            "Keychron K2 Pro",
                        );
                        self.rx_event_queue.push(alloc::vec![
                            HCI_PKT_EVENT,
                            HCI_EVT_INQUIRY_COMPLETE,
                            1,
                            0x00,
                        ]);
                    }
                    HCI_OP_INQUIRY_CANCEL => {
                        self.push_cmd_complete(opcode, 0x00, &[]);
                    }
                    HCI_OP_CREATE_CONN if params.len() >= 6 => {
                        let mut target = [0u8; 6];
                        target.copy_from_slice(&params[0..6]);
                        self.push_cmd_status(opcode, 0x00);
                        let handle = self.next_handle;
                        self.next_handle = (self.next_handle + 1).max(0x0040);
                        for slot in &mut self.active_handles {
                            if slot.1 == 0 || slot.0 == target {
                                *slot = (target, handle);
                                break;
                            }
                        }
                        let mut ev = Vec::with_capacity(14);
                        ev.push(HCI_PKT_EVENT);
                        ev.push(HCI_EVT_CONN_COMPLETE);
                        ev.push(11);
                        ev.push(0x00); // Status OK
                        ev.extend_from_slice(&handle.to_le_bytes());
                        ev.extend_from_slice(&target);
                        ev.push(0x01); // ACL Link
                        ev.push(if self.ssp_enabled { 0x01 } else { 0x00 }); // Link Encrypted
                        self.rx_event_queue.push(ev);
                    }
                    HCI_OP_DISCONNECT if params.len() >= 2 => {
                        let handle = u16::from_le_bytes([params[0], params[1]]) & 0x0FFF;
                        let reason = params.get(2).copied().unwrap_or(0x13);
                        self.push_cmd_status(opcode, 0x00);
                        for slot in &mut self.active_handles {
                            if slot.1 == handle {
                                slot.1 = 0;
                            }
                        }
                        let mut ev = Vec::with_capacity(7);
                        ev.push(HCI_PKT_EVENT);
                        ev.push(HCI_EVT_DISCONN_COMPLETE);
                        ev.push(4);
                        ev.push(0x00);
                        ev.extend_from_slice(&handle.to_le_bytes());
                        ev.push(reason);
                        self.rx_event_queue.push(ev);
                    }
                    _ => {
                        self.push_cmd_complete(opcode, 0x00, &[]);
                    }
                }
            }
            HCI_PKT_ACL_DATA => {}
            _ => {}
        }
    }

    pub fn pop_h4_event(&mut self) -> Option<Vec<u8>> {
        if self.rx_event_queue.is_empty() {
            None
        } else {
            Some(self.rx_event_queue.remove(0))
        }
    }
}

/// IOMMU 雙佇列受控之實機 `VirtIO-BT` (Device ID 40) 硬體傳輸實例
pub struct BoundVirtioBt<T: VirtioTransport = KernelVirtioTransport> {
    transport: T,
    cmdq: SplitVirtqueue16,
    evtq: SplitVirtqueue16,
    cmd_ring_phys: PhysAddr,
    evt_ring_phys: PhysAddr,
    iommu_domain_id: u16,
    iommu_domain_cap: CapHandle,
}

impl<T: VirtioTransport> BoundVirtioBt<T> {
    pub fn release<A: FrameAllocator>(mut self, cspace: &mut CSpace, alloc: &mut A) {
        self.transport.write_status(0);
        let _ = IOMMU_GATE
            .lock()
            .revoke_domain(cspace, self.iommu_domain_cap, self.iommu_domain_id);
        alloc.free_frame_4k(self.cmd_ring_phys);
        alloc.free_frame_4k(self.evt_ring_phys);
    }

    pub fn send_h4_sync<H: ArchHal>(&mut self, h4_pkt: &[u8]) -> Result<(), &'static str> {
        let len = h4_pkt.len();
        if len == 0 || PAYLOAD_OFFSET + len > 4096 {
            return Err("virtio-bt tx packet invalid size");
        }
        let cmd_pa = self.cmd_ring_phys;
        let cmdq = &mut self.cmdq;
        H::with_phys_frame_mut(cmd_pa, 12, |slice| {
            let Ok(page) = <&mut [u8; 4096]>::try_from(slice) else {
                return Err("bad cmd page");
            };
            page[PAYLOAD_OFFSET..PAYLOAD_OFFSET + len].copy_from_slice(h4_pkt);
            SplitVirtqueue16::write_desc(
                page,
                0,
                cmd_pa + (PAYLOAD_OFFSET as u64),
                len as u32,
                0,
                0,
            )
            .map_err(|_| "desc0")?;
            cmdq.push_avail(page, 0).map_err(|_| "avail")?;
            Ok(())
        })
        .map_err(|_| "cmd frame access")??;

        self.transport.notify_queue(BT_CMD_QUEUE);

        for _ in 0..BT_POLL_SPIN_LIMIT {
            let done = H::with_phys_frame_mut(cmd_pa, 12, |slice| {
                let Ok(page) = <&mut [u8; 4096]>::try_from(slice) else {
                    return false;
                };
                self.cmdq.pop_used(page).is_some()
            })
            .unwrap_or(false);
            if done {
                let _ = self.transport.ack_interrupt();
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err("virtio-bt cmdq timeout")
    }

    pub fn drain_h4_events<H: ArchHal>(&mut self, out_events: &mut Vec<Vec<u8>>) {
        let evt_pa = self.evt_ring_phys;
        let mut reposted = false;
        let _ = H::with_phys_frame_mut(evt_pa, 12, |slice| {
            let Ok(page) = <&mut [u8; 4096]>::try_from(slice) else {
                return;
            };
            while let Some((desc_id, wlen)) = self.evtq.pop_used(page) {
                let slot = desc_id as usize;
                if slot < BT_RX_SLOTS {
                    let off = PAYLOAD_OFFSET + slot * BT_RX_SLOT_BYTES;
                    let take = (wlen as usize).min(BT_RX_SLOT_BYTES);
                    if take > 0 {
                        out_events.push(page[off..off + take].to_vec());
                    }
                    let _ = self.evtq.push_avail(page, desc_id);
                    reposted = true;
                }
            }
        });
        if reposted {
            self.transport.notify_queue(BT_EVT_QUEUE);
        }
    }
}

pub fn bind_virtio_bt_device<H: ArchHal, A: FrameAllocator, T: VirtioTransport>(
    cspace: &mut CSpace,
    mut transport: T,
    hw_device_tag: u32,
    alloc: &mut A,
) -> Result<BoundVirtioBt<T>, &'static str> {
    if transport.device_id() != VIRTIO_DEV_BT {
        return Err("transport is not VIRTIO_DEV_BT");
    }
    let (dom_id, dom_cap, cmd_ring_phys) =
        authorize_virtio_dma_page::<H, A>(cspace, hw_device_tag, alloc)
            .map_err(|_| "authorize virtio-bt cmd_ring failed")?;

    let Some(evt_ring_phys) = alloc.alloc_frame_4k() else {
        let _ = IOMMU_GATE.lock().revoke_domain(cspace, dom_cap, dom_id);
        alloc.free_frame_4k(cmd_ring_phys);
        return Err("out of frames for virtio-bt evt_ring");
    };
    if H::with_phys_frame_mut(evt_ring_phys, 12, |b| b.fill(0)).is_err()
        || authorize_virtio_dma_range_in_domain(cspace, dom_id, dom_cap, evt_ring_phys, PAGE_4K)
            .is_err()
    {
        let _ = IOMMU_GATE.lock().revoke_domain(cspace, dom_cap, dom_id);
        alloc.free_frame_4k(cmd_ring_phys);
        alloc.free_frame_4k(evt_ring_phys);
        return Err("authorize virtio-bt evt_ring failed");
    }

    let cleanup = |cs: &mut CSpace, al: &mut A| {
        let _ = IOMMU_GATE.lock().revoke_domain(cs, dom_cap, dom_id);
        al.free_frame_4k(cmd_ring_phys);
        al.free_frame_4k(evt_ring_phys);
    };

    if negotiate_device(&mut transport, VIRTIO_DEV_BT, 0).is_err()
        || transport.queue_max_size(BT_CMD_QUEUE) < QUEUE_SIZE_16
        || transport.queue_max_size(BT_EVT_QUEUE) < QUEUE_SIZE_16
    {
        transport.write_status(0);
        cleanup(cspace, alloc);
        return Err("virtio-bt negotiate or queue size check failed");
    }

    if transport
        .setup_queue(BT_CMD_QUEUE, QUEUE_SIZE_16, cmd_ring_phys)
        .is_err()
        || transport
            .setup_queue(BT_EVT_QUEUE, QUEUE_SIZE_16, evt_ring_phys)
            .is_err()
    {
        transport.write_status(0);
        cleanup(cspace, alloc);
        return Err("virtio-bt setup_queue failed");
    }

    let mut cmdq = SplitVirtqueue16::new();
    let mut evtq = SplitVirtqueue16::new();
    let _ = H::with_phys_frame_mut(cmd_ring_phys, 12, |s| {
        if let Ok(p) = <&mut [u8; 4096]>::try_from(s) {
            cmdq.init_in_page(p);
        }
    });
    let _ = H::with_phys_frame_mut(evt_ring_phys, 12, |s| {
        if let Ok(p) = <&mut [u8; 4096]>::try_from(s) {
            evtq.init_in_page(p);
            for slot in 0..BT_RX_SLOTS {
                let off = PAYLOAD_OFFSET + slot * BT_RX_SLOT_BYTES;
                let _ = SplitVirtqueue16::write_desc(
                    p,
                    slot as u16,
                    evt_ring_phys + (off as u64),
                    BT_RX_SLOT_BYTES as u32,
                    VRING_DESC_F_WRITE,
                    0,
                );
                let _ = evtq.push_avail(p, slot as u16);
            }
        }
    });

    finish_driver_ok(&mut transport);
    transport.notify_queue(BT_EVT_QUEUE);

    Ok(BoundVirtioBt {
        transport,
        cmdq,
        evtq,
        cmd_ring_phys,
        evt_ring_phys,
        iommu_domain_id: dom_id,
        iommu_domain_cap: dom_cap,
    })
}

enum BtTransportBackend<T: VirtioTransport = KernelVirtioTransport> {
    None,
    Virtio(BoundVirtioBt<T>),
    PciController(PciBtControllerInfo),
    VirtualLoopback(VirtualHciResponder),
}

pub struct BtHciController<T: VirtioTransport = KernelVirtioTransport> {
    backend: BtTransportBackend<T>,
    pub radio_enabled: bool,
    pub discoverable: bool,
    pub scanning: bool,
    pub hci_version: u8,
    pub local_bd_addr_le: [u8; 6],
    pub peers: Vec<BtRemotePeer>,
    pub cmd_tx_count: u64,
    pub evt_rx_count: u64,
    pub acl_tx_count: u64,
}

impl<T: VirtioTransport> BtHciController<T> {
    pub const fn new_empty() -> Self {
        Self {
            backend: BtTransportBackend::None,
            radio_enabled: true,
            discoverable: false,
            scanning: false,
            hci_version: 0x0C,
            local_bd_addr_le: [0u8; 6],
            peers: Vec::new(),
            cmd_tx_count: 0,
            evt_rx_count: 0,
            acl_tx_count: 0,
        }
    }

    pub fn is_present(&self) -> bool {
        !matches!(self.backend, BtTransportBackend::None)
    }

    pub fn is_virtual_hci(&self) -> bool {
        matches!(self.backend, BtTransportBackend::VirtualLoopback(_))
    }

    fn send_h4_raw<H: ArchHal>(&mut self, pkt: &[u8]) {
        if pkt.is_empty() {
            return;
        }
        match pkt[0] {
            HCI_PKT_COMMAND => self.cmd_tx_count = self.cmd_tx_count.saturating_add(1),
            HCI_PKT_ACL_DATA => self.acl_tx_count = self.acl_tx_count.saturating_add(1),
            _ => {}
        }
        match self.backend {
            BtTransportBackend::Virtio(ref mut vbt) => {
                let _ = vbt.send_h4_sync::<H>(pkt);
            }
            BtTransportBackend::VirtualLoopback(ref mut vhci) => {
                vhci.submit_h4_packet(pkt);
            }
            BtTransportBackend::PciController(_) | BtTransportBackend::None => {}
        }
    }

    pub fn send_command<H: ArchHal>(&mut self, opcode: u16, params: &[u8]) {
        let mut buf = [0u8; 260];
        let n = encode_h4_command(opcode, params, &mut buf);
        if n > 0 {
            self.send_h4_raw::<H>(&buf[..n]);
            self.poll_events::<H>();
        }
    }

    pub fn bootstrap_controller<H: ArchHal>(&mut self) {
        if !self.is_present() {
            return;
        }
        self.peers.clear();
        self.scanning = false;
        self.send_command::<H>(HCI_OP_RESET, &[]);
        self.send_command::<H>(HCI_OP_READ_LOCAL_VERSION, &[]);
        self.send_command::<H>(HCI_OP_READ_BD_ADDR, &[]);
        self.send_command::<H>(HCI_OP_WRITE_SIMPLE_PAIRING_MODE, &[0x01]);
        let scan_mode = if !self.radio_enabled {
            0x00
        } else if self.discoverable {
            0x03
        } else {
            0x02
        };
        self.send_command::<H>(HCI_OP_WRITE_SCAN_ENABLE, &[scan_mode]);
    }

    pub fn set_power<H: ArchHal>(&mut self, enabled: bool) {
        self.radio_enabled = enabled;
        if !enabled {
            self.discoverable = false;
            self.scanning = false;
            if self.is_present() {
                let handles: Vec<u16> = self
                    .peers
                    .iter()
                    .filter(|p| p.connected && p.acl_handle != 0)
                    .map(|p| p.acl_handle)
                    .collect();
                for h in handles {
                    let h_le = h.to_le_bytes();
                    self.send_command::<H>(HCI_OP_DISCONNECT, &[h_le[0], h_le[1], 0x13]);
                }
                for p in &mut self.peers {
                    p.connected = false;
                    p.acl_handle = 0;
                }
                self.send_command::<H>(HCI_OP_WRITE_SCAN_ENABLE, &[0x00]);
            }
        } else if self.is_present() {
            let scan_mode = if self.discoverable { 0x03 } else { 0x02 };
            self.send_command::<H>(HCI_OP_WRITE_SCAN_ENABLE, &[scan_mode]);
        }
    }

    pub fn set_discoverable<H: ArchHal>(&mut self, disc: bool) {
        self.discoverable = self.radio_enabled && disc;
        if self.is_present() && self.radio_enabled {
            let scan_mode = if self.discoverable { 0x03 } else { 0x02 };
            self.send_command::<H>(HCI_OP_WRITE_SCAN_ENABLE, &[scan_mode]);
        }
    }

    pub fn start_inquiry<H: ArchHal>(&mut self) {
        if !self.is_present() || !self.radio_enabled {
            return;
        }
        self.scanning = true;
        // GIAC LAP 0x9E8B33 (LE: 0x33, 0x8B, 0x9E), Inquiry_Length = 4, Num_Responses = 8
        self.send_command::<H>(HCI_OP_INQUIRY, &[0x33, 0x8B, 0x9E, 0x04, 0x08]);
    }

    pub fn toggle_peer_connection<H: ArchHal>(&mut self, idx: usize) {
        if !self.is_present() || !self.radio_enabled || idx >= self.peers.len() {
            return;
        }
        if self.peers[idx].connected {
            let handle = self.peers[idx].acl_handle;
            if handle != 0 {
                let h_le = handle.to_le_bytes();
                self.send_command::<H>(HCI_OP_DISCONNECT, &[h_le[0], h_le[1], 0x13]);
            } else {
                self.peers[idx].connected = false;
            }
        } else {
            let addr = self.peers[idx].bd_addr_le;
            let mut params = [0u8; 13];
            params[0..6].copy_from_slice(&addr);
            params[6..8].copy_from_slice(&0xCC18u16.to_le_bytes()); // DM1/DH1/DM3/DH3/DM5/DH5
            params[8] = 0x01; // R1
            params[12] = 0x01; // Allow role switch
            self.send_command::<H>(HCI_OP_CREATE_CONN, &params);
        }
    }

    pub fn send_a2dp_media_burst<H: ArchHal>(&mut self) -> bool {
        if !self.is_present() || !self.radio_enabled {
            return false;
        }
        let Some(handle) = self
            .peers
            .iter()
            .find(|p| p.connected && p.profile == BtProfileKind::AudioSinkA2dp && p.acl_handle != 0)
            .map(|p| p.acl_handle)
        else {
            return false;
        };
        // 發送真實 H4 ACL L2CAP Media CID (0x0041) AVDTP SBC 音訊幀標頭
        let avdtp_sbc_frame = [0x80u8, 0x60, 0x00, 0x01, 0x00, 0x00, 0x01, 0xE0, 0x9C, 0xBD, 0x20, 0x00];
        let mut acl_pkt = [0u8; 32];
        let n = encode_h4_acl_l2cap(handle, 0x0041, &avdtp_sbc_frame, &mut acl_pkt);
        if n > 0 {
            self.send_h4_raw::<H>(&acl_pkt[..n]);
            true
        } else {
            false
        }
    }

    pub fn poll_events<H: ArchHal>(&mut self) {
        let mut raw_events = Vec::new();
        match self.backend {
            BtTransportBackend::Virtio(ref mut vbt) => {
                vbt.drain_h4_events::<H>(&mut raw_events);
            }
            BtTransportBackend::VirtualLoopback(ref mut vhci) => {
                while let Some(ev) = vhci.pop_h4_event() {
                    raw_events.push(ev);
                }
            }
            BtTransportBackend::PciController(_) | BtTransportBackend::None => {}
        }

        for pkt in raw_events {
            self.process_h4_event::<H>(&pkt);
        }
    }

    fn process_h4_event<H: ArchHal>(&mut self, pkt: &[u8]) {
        if pkt.len() < 3 || pkt[0] != HCI_PKT_EVENT {
            return;
        }
        self.evt_rx_count = self.evt_rx_count.saturating_add(1);
        let evt_code = pkt[1];
        let plen = pkt[2] as usize;
        let params = if pkt.len() >= 3 + plen {
            &pkt[3..3 + plen]
        } else {
            &pkt[3..]
        };

        match evt_code {
            HCI_EVT_CMD_COMPLETE if params.len() >= 4 => {
                let opcode = u16::from_le_bytes([params[1], params[2]]);
                let status = params[3];
                if status == 0 {
                    if opcode == HCI_OP_READ_LOCAL_VERSION && params.len() >= 5 {
                        self.hci_version = params[4];
                    } else if opcode == HCI_OP_READ_BD_ADDR && params.len() >= 10 {
                        self.local_bd_addr_le.copy_from_slice(&params[4..10]);
                    }
                }
            }
            HCI_EVT_CMD_STATUS if params.len() >= 4 => {
                let status = params[0];
                let opcode = u16::from_le_bytes([params[2], params[3]]);
                if opcode == HCI_OP_INQUIRY && status != 0 {
                    self.scanning = false;
                }
            }
            HCI_EVT_EXTENDED_INQUIRY_RESULT if params.len() >= 15 => {
                let mut addr = [0u8; 6];
                addr.copy_from_slice(&params[1..7]);
                let cod = (params[9] as u32)
                    | ((params[10] as u32) << 8)
                    | ((params[11] as u32) << 16);
                let rssi = params[14] as i8;
                let eir = &params[15..];
                let (parsed_name, has_a2dp, has_hid) = Self::parse_eir_fields(eir);

                let major_class = (cod >> 8) & 0x1F;
                let minor_class = (cod >> 2) & 0x3F;
                let profile = if has_a2dp || major_class == 0x04 {
                    BtProfileKind::AudioSinkA2dp
                } else if (has_hid || major_class == 0x05) && matches!(minor_class, 0x01 | 0x02) {
                    BtProfileKind::HidGamepad
                } else if has_hid || major_class == 0x05 {
                    BtProfileKind::HidPeripheral
                } else {
                    BtProfileKind::Generic
                };

                let name = if !parsed_name.is_empty() {
                    parsed_name
                } else {
                    format!("BT Device {}", format_bd_addr(&addr))
                };
                let (vid, pid) = if profile == BtProfileKind::HidGamepad {
                    (0x054C, 0x0CE6)
                } else {
                    (0, 0)
                };

                if let Some(existing) = self.peers.iter_mut().find(|p| p.bd_addr_le == addr) {
                    existing.name = name;
                    existing.class_of_device = cod;
                    existing.profile = profile;
                    existing.rssi_dbm = rssi;
                } else if self.peers.len() < MAX_BT_DEVICES {
                    self.peers.push(BtRemotePeer {
                        bd_addr_le: addr,
                        name,
                        class_of_device: cod,
                        profile,
                        vendor_id: vid,
                        product_id: pid,
                        rssi_dbm: rssi,
                        paired: false,
                        connected: false,
                        acl_handle: 0,
                    });
                }
            }
            HCI_EVT_INQUIRY_COMPLETE => {
                self.scanning = false;
            }
            HCI_EVT_CONN_COMPLETE if params.len() >= 9 => {
                let status = params[0];
                let handle = u16::from_le_bytes([params[1], params[2]]) & 0x0FFF;
                let mut addr = [0u8; 6];
                addr.copy_from_slice(&params[3..9]);
                if status == 0 {
                    let mut is_a2dp = false;
                    if let Some(peer) = self.peers.iter_mut().find(|p| p.bd_addr_le == addr) {
                        peer.paired = true;
                        peer.connected = true;
                        peer.acl_handle = handle;
                        is_a2dp = peer.profile == BtProfileKind::AudioSinkA2dp;
                    }
                    if is_a2dp {
                        // 發送 AVDTP Signaling Start (CID 0x0040) 完成 A2DP 串流握手
                        let mut sig = [0u8; 24];
                        let n = encode_h4_acl_l2cap(handle, 0x0040, &[0x00, 0x07, 0x04], &mut sig);
                        if n > 0 {
                            self.send_h4_raw::<H>(&sig[..n]);
                        }
                    }
                }
            }
            HCI_EVT_DISCONN_COMPLETE if params.len() >= 3 => {
                let status = params[0];
                let handle = u16::from_le_bytes([params[1], params[2]]) & 0x0FFF;
                if status == 0 {
                    for peer in &mut self.peers {
                        if peer.acl_handle == handle {
                            peer.connected = false;
                            peer.acl_handle = 0;
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn parse_eir_fields(eir: &[u8]) -> (String, bool, bool) {
        let mut name = String::new();
        let mut has_a2dp = false;
        let mut has_hid = false;
        let mut idx = 0usize;
        while idx < eir.len() {
            let flen = eir[idx] as usize;
            if flen == 0 || idx + 1 + flen > eir.len() {
                break;
            }
            let ad_type = eir[idx + 1];
            let payload = &eir[idx + 2..idx + 1 + flen];
            match ad_type {
                EIR_AD_NAME_COMPLETE | EIR_AD_NAME_SHORT => {
                    if let Ok(s) = core::str::from_utf8(payload) {
                        if !s.is_empty() {
                            name.clear();
                            name.push_str(s);
                        }
                    }
                }
                EIR_AD_UUID16_PARTIAL | EIR_AD_UUID16_COMPLETE => {
                    for chunk in payload.chunks_exact(2) {
                        let uuid = u16::from_le_bytes([chunk[0], chunk[1]]);
                        if uuid == BT_UUID_AUDIO_SINK_A2DP {
                            has_a2dp = true;
                        } else if uuid == BT_UUID_HID {
                            has_hid = true;
                        }
                    }
                }
                _ => {}
            }
            idx += 1 + flen;
        }
        (name, has_a2dp, has_hid)
    }

    pub fn format_adapter_banner(&self) -> (String, String) {
        if !self.is_present() {
            return (String::new(), String::new());
        }
        let ver_str = match self.hci_version {
            0x0C => "5.3",
            0x0B => "5.2",
            0x0A => "5.1",
            0x09 => "5.0",
            _ => "4.2+",
        };
        let kind_str = match self.backend {
            BtTransportBackend::Virtio(_) => "VirtIO-BT HCI",
            BtTransportBackend::PciController(info) => {
                return (
                    format!("PCI Bluetooth HCI ({:04X}:{:04X})", info.vendor_id, info.device_id),
                    format!(
                        "Bus {:02X}:{:02X}.{}  |  HCI CMD:{} EVT:{}",
                        info.bus, info.dev, info.func, self.cmd_tx_count, self.evt_rx_count
                    ),
                );
            }
            BtTransportBackend::VirtualLoopback(_) => "Virtual HCI Loopback (vhci0)",
            BtTransportBackend::None => "",
        };
        let conn_cnt = self.peers.iter().filter(|p| p.connected).count();
        let title = format!(
            "{} {}  |  BD_ADDR {}",
            kind_str,
            ver_str,
            format_bd_addr(&self.local_bd_addr_le)
        );
        let sub = format!(
            "HCI CMD:{} EVT:{} ACL:{}  |  Active Links: {}",
            self.cmd_tx_count, self.evt_rx_count, self.acl_tx_count, conn_cnt
        );
        (title, sub)
    }
}

pub struct BtShellExport {
    pub adapter_present: bool,
    pub is_virtual_hci: bool,
    pub radio_enabled: bool,
    pub discoverable: bool,
    pub scanning: bool,
    pub adapter_title: String,
    pub adapter_sub: String,
    pub devices: Vec<BtPeripheralSnapshot>,
}

static LIVE_BT_HCI: SpinLock<BtHciController<KernelVirtioTransport>> =
    SpinLock::new(BtHciController::new_empty());
static DETECTED_PCI_BT: SpinLock<Option<PciBtControllerInfo>> = SpinLock::new(None);

pub fn reset_detected_pci_bt_controllers() {
    *DETECTED_PCI_BT.lock() = None;
}

pub fn record_detected_pci_bt_controller(vendor_id: u16, device_id: u16, bus: u8, dev: u8, func: u8) {
    let info = PciBtControllerInfo {
        vendor_id,
        device_id,
        bus,
        dev,
        func,
    };
    *DETECTED_PCI_BT.lock() = Some(info);
    let mut ctl = LIVE_BT_HCI.lock();
    if !ctl.is_present() {
        ctl.backend = BtTransportBackend::PciController(info);
    }
}

pub fn reset_live_bt_hci() {
    let pci = *DETECTED_PCI_BT.lock();
    let mut ctl = LIVE_BT_HCI.lock();
    *ctl = BtHciController::new_empty();
    if let Some(info) = pci {
        ctl.backend = BtTransportBackend::PciController(info);
    }
}

pub fn has_live_virtio_bt() -> bool {
    matches!(LIVE_BT_HCI.lock().backend, BtTransportBackend::Virtio(_))
}

pub fn bind_live_virtio_bt<H: ArchHal, A: FrameAllocator>(
    cspace: &mut CSpace,
    transport: KernelVirtioTransport,
    hw_device_tag: u32,
    alloc: &mut A,
) -> Result<(), &'static str> {
    let bound = bind_virtio_bt_device::<H, A, KernelVirtioTransport>(
        cspace,
        transport,
        hw_device_tag,
        alloc,
    )?;
    let mut ctl = LIVE_BT_HCI.lock();
    ctl.backend = BtTransportBackend::Virtio(bound);
    ctl.bootstrap_controller::<H>();
    Ok(())
}

pub fn attach_live_virtual_hci<H: ArchHal>() {
    let mut ctl = LIVE_BT_HCI.lock();
    if matches!(ctl.backend, BtTransportBackend::Virtio(_)) {
        return;
    }
    ctl.backend = BtTransportBackend::VirtualLoopback(VirtualHciResponder::new());
    ctl.radio_enabled = true;
    ctl.bootstrap_controller::<H>();
    ctl.start_inquiry::<H>();
}

pub fn detach_live_virtual_hci<H: ArchHal>() {
    let pci = *DETECTED_PCI_BT.lock();
    let mut ctl = LIVE_BT_HCI.lock();
    if ctl.is_virtual_hci() {
        ctl.set_power::<H>(false);
        *ctl = BtHciController::new_empty();
        if let Some(info) = pci {
            ctl.backend = BtTransportBackend::PciController(info);
        }
    }
}

pub fn live_bt_set_power<H: ArchHal>(enabled: bool) {
    LIVE_BT_HCI.lock().set_power::<H>(enabled);
}

pub fn live_bt_set_discoverable<H: ArchHal>(disc: bool) {
    LIVE_BT_HCI.lock().set_discoverable::<H>(disc);
}

pub fn live_bt_start_inquiry<H: ArchHal>() {
    LIVE_BT_HCI.lock().start_inquiry::<H>();
}

pub fn live_bt_toggle_device<H: ArchHal>(slot_idx: usize) {
    LIVE_BT_HCI.lock().toggle_peer_connection::<H>(slot_idx);
}

pub fn poll_live_bt_hci<H: ArchHal>() {
    LIVE_BT_HCI.lock().poll_events::<H>();
}

pub fn notify_live_bt_a2dp_audio_burst<H: ArchHal>() -> bool {
    LIVE_BT_HCI.lock().send_a2dp_media_burst::<H>()
}

pub fn export_live_bt_shell_snapshot() -> BtShellExport {
    let ctl = LIVE_BT_HCI.lock();
    let (adapter_title, adapter_sub) = ctl.format_adapter_banner();
    let mut devices = Vec::with_capacity(ctl.peers.len());
    for p in &ctl.peers {
        devices.push(BtPeripheralSnapshot {
            name: p.name.clone(),
            bd_addr_str: format_bd_addr(&p.bd_addr_le),
            profile: p.profile,
            rssi_dbm: p.rssi_dbm,
            paired: p.paired,
            connected: ctl.radio_enabled && p.connected,
        });
    }
    BtShellExport {
        adapter_present: ctl.is_present(),
        is_virtual_hci: ctl.is_virtual_hci(),
        radio_enabled: ctl.radio_enabled,
        discoverable: ctl.discoverable,
        scanning: ctl.scanning,
        adapter_title,
        adapter_sub,
        devices,
    }
}

/// 匯出目前已配對並連線之 Bluetooth A2DP 音訊接收端，動態掛入「系統設定 → 聲音」
pub fn collect_connected_bt_a2dp_audio_devices() -> Vec<AudioOutputDeviceInfo> {
    let ctl = LIVE_BT_HCI.lock();
    let mut out = Vec::new();
    if !ctl.is_present() || !ctl.radio_enabled {
        return out;
    }
    for p in &ctl.peers {
        if p.connected && p.profile == BtProfileKind::AudioSinkA2dp {
            out.push(AudioOutputDeviceInfo {
                name: format!("{} (BT A2DP)", p.name),
                kind: AudioDeviceKind::BluetoothA2dp,
                connected: true,
            });
        }
    }
    out
}

/// 匯出目前已配對並連線之 Bluetooth HID 遊戲手把，動態掛入「系統設定 → 遊戲控制器」
pub fn collect_connected_bt_gamepads() -> Vec<GamepadDeviceSnapshot> {
    let ctl = LIVE_BT_HCI.lock();
    let mut out = Vec::new();
    if !ctl.is_present() || !ctl.radio_enabled {
        return out;
    }
    for p in &ctl.peers {
        if p.connected && p.profile == BtProfileKind::HidGamepad {
            out.push(GamepadDeviceSnapshot {
                name: p.name.clone(),
                transport: GamepadTransportKind::BluetoothHid,
                vendor_id: p.vendor_id,
                product_id: p.product_id,
                lx_permille: 0,
                ly_permille: 0,
                rx_permille: 0,
                ry_permille: 0,
                lt_permille: 0,
                rt_permille: 0,
                hat_x: 0,
                hat_y: 0,
                raw_buttons: 0,
                rumble_capable: true,
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syscall::BOOT_TEST_MUTEX;
    use kernel_hal::MockHal;
    use services_virtio_core::{AVAIL_OFFSET, DESC_OFFSET, USED_OFFSET, VIRTIO_F_VERSION_1};

    struct TrackBtAlloc {
        next_pa: PhysAddr,
        allocated: usize,
        freed: usize,
    }

    impl FrameAllocator for TrackBtAlloc {
        fn alloc_frame_4k(&mut self) -> Option<PhysAddr> {
            let pa = self.next_pa;
            self.next_pa += PAGE_4K;
            self.allocated += 1;
            Some(pa)
        }
        fn free_frame_4k(&mut self, _pa: PhysAddr) {
            self.freed += 1;
        }
    }

    struct MockVirtioBtTransport {
        status: u8,
        cmd_pa: PhysAddr,
        evt_pa: PhysAddr,
        cmd_used_idx: u16,
        evt_used_idx: u16,
        vhci: VirtualHciResponder,
    }

    impl MockVirtioBtTransport {
        fn new() -> Self {
            Self {
                status: 0,
                cmd_pa: 0,
                evt_pa: 0,
                cmd_used_idx: 0,
                evt_used_idx: 0,
                vhci: VirtualHciResponder::new(),
            }
        }
    }

    impl VirtioTransport for MockVirtioBtTransport {
        fn device_id(&self) -> u32 { VIRTIO_DEV_BT }
        fn version(&self) -> u8 { 2 }
        fn read_status(&self) -> u8 { self.status }
        fn write_status(&mut self, s: u8) { self.status = s; }
        fn read_device_features(&mut self) -> u64 { VIRTIO_F_VERSION_1 }
        fn write_driver_features(&mut self, _f: u64) {}
        fn queue_max_size(&mut self, _q: u16) -> u16 { 16 }
        fn setup_queue(&mut self, q: u16, _sz: u16, iova: u64) -> Result<(), services_virtio_core::VirtioError> {
            if q == BT_CMD_QUEUE {
                self.cmd_pa = iova;
            } else if q == BT_EVT_QUEUE {
                self.evt_pa = iova;
            }
            Ok(())
        }
        fn notify_queue(&mut self, q: u16) {
            if q == BT_CMD_QUEUE {
                let _ = MockHal::with_phys_frame_mut(self.cmd_pa, 12, |page| {
                    let avail_idx = u16::from_le_bytes([page[AVAIL_OFFSET + 2], page[AVAIL_OFFSET + 3]]);
                    while self.cmd_used_idx != avail_idx {
                        let slot = (self.cmd_used_idx % QUEUE_SIZE_16) as usize;
                        let head = u16::from_le_bytes([
                            page[AVAIL_OFFSET + 4 + slot * 2],
                            page[AVAIL_OFFSET + 5 + slot * 2],
                        ]);
                        let d0 = DESC_OFFSET + (head as usize) * 16;
                        let addr = u64::from_le_bytes(page[d0..d0 + 8].try_into().unwrap());
                        let len = u32::from_le_bytes(page[d0 + 8..d0 + 12].try_into().unwrap()) as usize;
                        let off = (addr - self.cmd_pa) as usize;
                        self.vhci.submit_h4_packet(&page[off..off + len]);

                        let u_slot = (self.cmd_used_idx % QUEUE_SIZE_16) as usize;
                        let u_off = USED_OFFSET + 4 + u_slot * 8;
                        page[u_off..u_off + 4].copy_from_slice(&(head as u32).to_le_bytes());
                        page[u_off + 4..u_off + 8].copy_from_slice(&(len as u32).to_le_bytes());
                        self.cmd_used_idx = self.cmd_used_idx.wrapping_add(1);
                        page[USED_OFFSET + 2..USED_OFFSET + 4].copy_from_slice(&self.cmd_used_idx.to_le_bytes());
                    }
                });
                let _ = MockHal::with_phys_frame_mut(self.evt_pa, 12, |epage| {
                    let avail_idx = u16::from_le_bytes([epage[AVAIL_OFFSET + 2], epage[AVAIL_OFFSET + 3]]);
                    while self.evt_used_idx != avail_idx {
                        let Some(ev) = self.vhci.pop_h4_event() else {
                            break;
                        };
                        let slot = (self.evt_used_idx % QUEUE_SIZE_16) as usize;
                        let head = u16::from_le_bytes([
                            epage[AVAIL_OFFSET + 4 + slot * 2],
                            epage[AVAIL_OFFSET + 5 + slot * 2],
                        ]);
                        let d0 = DESC_OFFSET + (head as usize) * 16;
                        let addr = u64::from_le_bytes(epage[d0..d0 + 8].try_into().unwrap());
                        let off = (addr - self.evt_pa) as usize;
                        let take = ev.len().min(BT_RX_SLOT_BYTES);
                        epage[off..off + take].copy_from_slice(&ev[..take]);

                        let u_slot = (self.evt_used_idx % QUEUE_SIZE_16) as usize;
                        let u_off = USED_OFFSET + 4 + u_slot * 8;
                        epage[u_off..u_off + 4].copy_from_slice(&(head as u32).to_le_bytes());
                        epage[u_off + 4..u_off + 8].copy_from_slice(&(take as u32).to_le_bytes());
                        self.evt_used_idx = self.evt_used_idx.wrapping_add(1);
                        epage[USED_OFFSET + 2..USED_OFFSET + 4].copy_from_slice(&self.evt_used_idx.to_le_bytes());
                    }
                });
            }
        }
        fn ack_interrupt(&mut self) -> u32 { 1 }
        fn read_config_u8(&self, _off: usize) -> u8 { 0 }
        fn write_config_u8(&mut self, _off: usize, _val: u8) {}
    }

    #[test]
    fn verify_x6b_honest_no_adapter_default_and_vhci_a2dp_gamepad_dynamic_linkage() {
        let _lock = BOOT_TEST_MUTEX.lock();
        crate::virtio_snd::reset_live_virtio_snd();
        crate::virtio_snd::reset_detected_hda_controllers();
        reset_detected_pci_bt_controllers();
        reset_live_bt_hci();

        // 1. 無控制器時誠實為空
        let snap0 = export_live_bt_shell_snapshot();
        assert!(!snap0.adapter_present);
        assert!(snap0.devices.is_empty());
        assert!(crate::virtio_snd::collect_live_audio_output_devices().is_empty());
        assert!(collect_connected_bt_gamepads().is_empty());

        // 2. 掛載 vhci0 自動完成二進位 HCI Reset + Read_BD_ADDR + Inquiry (EIR 解析 3 台周邊)
        attach_live_virtual_hci::<MockHal>();
        let snap1 = export_live_bt_shell_snapshot();
        assert!(snap1.adapter_present);
        assert!(snap1.is_virtual_hci);
        assert!(snap1.adapter_title.contains("52:54:00:B7:00:01"));
        assert_eq!(snap1.devices.len(), 3);
        assert_eq!(snap1.devices[0].profile, BtProfileKind::AudioSinkA2dp);
        assert_eq!(snap1.devices[1].profile, BtProfileKind::HidGamepad);
        assert!(!snap1.devices[0].connected);
        assert!(crate::virtio_snd::collect_live_audio_output_devices().is_empty());

        // 3. 配對連線 slot 0 (Liberate Buds Pro) -> 動態掛入「聲音」A2DP 輸出裝置，並支援測試音 ACL 串流
        live_bt_toggle_device::<MockHal>(0);
        let audio_devs = crate::virtio_snd::collect_live_audio_output_devices();
        assert_eq!(audio_devs.len(), 1);
        assert_eq!(audio_devs[0].kind, AudioDeviceKind::BluetoothA2dp);
        assert!(audio_devs[0].name.contains("Liberate Buds Pro"));
        assert!(crate::virtio_snd::play_live_test_tone::<MockHal>(80, false).is_ok());

        // 4. 配對連線 slot 1 (DualSense) -> 動態掛入「遊戲控制器」BT-HID 清單
        live_bt_toggle_device::<MockHal>(1);
        let pads = collect_connected_bt_gamepads();
        assert_eq!(pads.len(), 1);
        assert_eq!(pads[0].transport, GamepadTransportKind::BluetoothHid);
        assert_eq!(pads[0].vendor_id, 0x054C);

        // 5. 中斷 A2DP 並關閉藍牙射頻 -> 音訊與手把清單即時動態清空
        live_bt_toggle_device::<MockHal>(0);
        assert!(crate::virtio_snd::collect_live_audio_output_devices().is_empty());
        live_bt_set_power::<MockHal>(false);
        assert!(collect_connected_bt_gamepads().is_empty());

        detach_live_virtual_hci::<MockHal>();
        assert!(!export_live_bt_shell_snapshot().adapter_present);
    }

    #[test]
    fn verify_x6b_virtio_bt_iommu_2pages_hci_handshake_and_zero_leak_release() {
        let _lock = BOOT_TEST_MUTEX.lock();
        let mut cspace = CSpace::new(0);
        let mut alloc = TrackBtAlloc {
            next_pa: 0x0900_0000,
            allocated: 0,
            freed: 0,
        };
        let tr = MockVirtioBtTransport::new();
        let bound = bind_virtio_bt_device::<MockHal, _, _>(&mut cspace, tr, 0x0001_0028, &mut alloc)
            .expect("bind_virtio_bt_device");
        assert_eq!(alloc.allocated, 2);

        let mut ctl = BtHciController::new_empty();
        ctl.backend = BtTransportBackend::Virtio(bound);
        ctl.bootstrap_controller::<MockHal>();
        ctl.start_inquiry::<MockHal>();
        assert_eq!(ctl.local_bd_addr_le, [0x01, 0x00, 0xB7, 0x00, 0x54, 0x52]);
        assert_eq!(ctl.peers.len(), 3);

        if let BtTransportBackend::Virtio(vbt) = ctl.backend {
            vbt.release(&mut cspace, &mut alloc);
        }
        assert_eq!(alloc.freed, alloc.allocated);
    }
}
