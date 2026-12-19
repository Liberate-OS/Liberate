// kernel/hal/src/ccw_bus.rs
// IBM Z (s390x) Channel I/O 子系統抽象與 VirtIO 1.2 §4.3 (Virtio Over Channel I/O) 通道原語

use abi::endian::{Be16, Be32, Be64, Le32};

/// IBM Z Channel I/O VirtIO 控制單元型號（QEMU `s390-ccw-virtio` 標準 SenseID CU Type）
pub const CCW_CU_TYPE_VIRTIO: u16 = 0x3832;

/// VirtIO-CCW 標準 CCW-1 指令碼（VirtIO 1.2 §4.3.2）
pub const CCW_CMD_SENSE_ID: u8 = 0xE4;
pub const CCW_CMD_WRITE_FEAT: u8 = 0x11;
pub const CCW_CMD_READ_FEAT: u8 = 0x12;
pub const CCW_CMD_SET_VQ: u8 = 0x13;
pub const CCW_CMD_WRITE_CONF: u8 = 0x21;
pub const CCW_CMD_READ_CONF: u8 = 0x22;
pub const CCW_CMD_WRITE_STATUS: u8 = 0x31;
pub const CCW_CMD_READ_VQ_CONF: u8 = 0x32;
pub const CCW_CMD_VDEV_RESET: u8 = 0x33;
pub const CCW_CMD_SET_IND: u8 = 0x43;
pub const CCW_CMD_SET_CONF_IND: u8 = 0x53;
pub const CCW_CMD_READ_STATUS: u8 = 0x72;
pub const CCW_CMD_SET_VIRTIO_REV: u8 = 0x83;

/// s390x Subchannel ID（CSS 0 格式：`0x0001_0000 | subchannel_number`）
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CcwSubchannelId(pub u32);

impl CcwSubchannelId {
    #[inline]
    pub const fn new_css0(subchannel_num: u16) -> Self {
        Self(0x0001_0000 | (subchannel_num as u32))
    }

    #[inline]
    pub const fn subchannel_number(self) -> u16 {
        (self.0 & 0xFFFF) as u16
    }

    #[inline]
    pub const fn raw(self) -> u32 {
        self.0
    }
}

/// Format-1 Channel Command Word (8 Bytes, Big-Endian)
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Ccw1 {
    pub cmd_code: u8,
    pub flags: u8,
    pub count: Be16,
    pub cda: Be32,
}

const _: () = assert!(core::mem::size_of::<Ccw1>() == 8);

/// `CCW_CMD_SENSE_ID` (0xE4) 回傳之 7-Byte 裝置識別資料（Big-Endian）
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CcwSenseId {
    pub reserved_ff: u8,
    pub cu_type: Be16,
    pub cu_model: u8,
    pub dev_type: Be16,
    pub dev_model: u8,
}

const _: () = assert!(core::mem::size_of::<CcwSenseId>() == 7);

impl CcwSenseId {
    #[inline]
    pub const fn is_virtio(&self) -> bool {
        self.reserved_ff == 0xFF && self.cu_type.get() == CCW_CU_TYPE_VIRTIO
    }

    #[inline]
    pub const fn virtio_device_id(&self) -> u32 {
        self.cu_model as u32
    }
}

/// `CCW_CMD_SET_VIRTIO_REV` (0x83) 協商結構（Big-Endian）
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CcwVirtioRev {
    pub revision: Be16,
    pub length: Be16,
}

const _: () = assert!(core::mem::size_of::<CcwVirtioRev>() == 4);

/// `CCW_CMD_READ_VQ_CONF` (0x32) 查詢與回傳結構（Big-Endian）
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CcwVqConfigBlock {
    pub index: Be16,
    pub max_num: Be16,
}

/// `CCW_CMD_SET_VQ` (0x13) VirtIO-CCW Rev 1 Split Virtqueue 設定結構（Big-Endian 位址欄位）
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CcwVqInfoBlockRev1 {
    pub desc: Be64,
    pub res0: Be32,
    pub index: Be16,
    pub num: Be16,
    pub avail: Be64,
    pub used: Be64,
}

const _: () = assert!(core::mem::size_of::<CcwVqInfoBlockRev1>() == 32);

/// `CCW_CMD_READ_FEAT` / `CCW_CMD_WRITE_FEAT` 交換結構（VirtIO 規範要求 features 為 Little-Endian）
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CcwFeatureBlock {
    pub features: Le32,
    pub index: u8,
    pub _pad: [u8; 3],
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CcwDeviceInfo {
    pub schid: CcwSubchannelId,
    pub devno: u16,
    pub cu_type: u16,
    pub virtio_dev_id: u32,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CcwError {
    UnsupportedArchitecture,
    NotOperational,
    Busy,
    CommandRejected,
    InvalidPayload,
}

/// 單筆 CCW 傳輸方向
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CcwTransferDir {
    NoData,
    ReadFromDevice,
    WriteToDevice,
}

#[cfg(not(target_os = "none"))]
mod host_mock {
    use super::*;
    use crate::sync::SpinLock;

    const MAX_MOCK_CCW_DEVS: usize = 4;
    const MAX_MOCK_QUEUES: usize = 4;

    #[derive(Copy, Clone)]
    struct MockCcwVirtioDev {
        active: bool,
        schid: CcwSubchannelId,
        devno: u16,
        virtio_dev_id: u32,
        revision: u32,
        status: u8,
        device_features: u64,
        driver_features: u64,
        queue_max: [u16; MAX_MOCK_QUEUES],
        queue_num: [u16; MAX_MOCK_QUEUES],
        queue_desc: [u64; MAX_MOCK_QUEUES],
        queue_avail: [u64; MAX_MOCK_QUEUES],
        queue_used: [u64; MAX_MOCK_QUEUES],
        notify_count: u32,
        last_notify_vq: u16,
        config_space: [u8; 64],
    }

    impl MockCcwVirtioDev {
        const fn empty() -> Self {
            Self {
                active: false,
                schid: CcwSubchannelId(0),
                devno: 0,
                virtio_dev_id: 0,
                revision: 0,
                status: 0,
                device_features: 0,
                driver_features: 0,
                queue_max: [16; MAX_MOCK_QUEUES],
                queue_num: [0; MAX_MOCK_QUEUES],
                queue_desc: [0; MAX_MOCK_QUEUES],
                queue_avail: [0; MAX_MOCK_QUEUES],
                queue_used: [0; MAX_MOCK_QUEUES],
                notify_count: 0,
                last_notify_vq: 0,
                config_space: [0; 64],
            }
        }
    }

    struct MockCcwState {
        devs: [MockCcwVirtioDev; MAX_MOCK_CCW_DEVS],
    }

    impl MockCcwState {
        const fn new() -> Self {
            Self {
                devs: [MockCcwVirtioDev::empty(); MAX_MOCK_CCW_DEVS],
            }
        }
    }

    static HOST_MOCK_CCW: SpinLock<MockCcwState> = SpinLock::new(MockCcwState::new());

    pub fn reset() {
        *HOST_MOCK_CCW.lock() = MockCcwState::new();
    }

    pub fn seed_virtio_dev(
        slot: usize,
        subch_num: u16,
        devno: u16,
        virtio_dev_id: u32,
        device_features: u64,
        config_bytes: &[u8],
    ) {
        if slot >= MAX_MOCK_CCW_DEVS {
            return;
        }
        let mut st = HOST_MOCK_CCW.lock();
        let mut d = MockCcwVirtioDev::empty();
        d.active = true;
        d.schid = CcwSubchannelId::new_css0(subch_num);
        d.devno = devno;
        d.virtio_dev_id = virtio_dev_id;
        d.device_features = device_features;
        let n = config_bytes.len().min(d.config_space.len());
        d.config_space[..n].copy_from_slice(&config_bytes[..n]);
        st.devs[slot] = d;
    }

    pub fn inspect_notify_count(schid: CcwSubchannelId) -> (u32, u64, u8, u32) {
        let st = HOST_MOCK_CCW.lock();
        for d in &st.devs {
            if d.active && d.schid == schid {
                return (d.notify_count, d.queue_desc[0], d.status, d.revision);
            }
        }
        (0, 0, 0, 0)
    }

    pub fn enumerate(out: &mut [CcwDeviceInfo]) -> usize {
        let st = HOST_MOCK_CCW.lock();
        let mut n = 0usize;
        for d in &st.devs {
            if d.active && n < out.len() {
                out[n] = CcwDeviceInfo {
                    schid: d.schid,
                    devno: d.devno,
                    cu_type: CCW_CU_TYPE_VIRTIO,
                    virtio_dev_id: d.virtio_dev_id,
                };
                n += 1;
            }
        }
        n
    }

    pub fn exec_ccw(
        schid: CcwSubchannelId,
        cmd_code: u8,
        _dir: CcwTransferDir,
        payload: &mut [u8],
    ) -> Result<usize, CcwError> {
        let mut st = HOST_MOCK_CCW.lock();
        let Some(dev) = st.devs.iter_mut().find(|d| d.active && d.schid == schid) else {
            return Err(CcwError::NotOperational);
        };
        match cmd_code {
            CCW_CMD_SENSE_ID => {
                if payload.len() < 7 {
                    return Err(CcwError::InvalidPayload);
                }
                payload[0] = 0xFF;
                payload[1..3].copy_from_slice(&CCW_CU_TYPE_VIRTIO.to_be_bytes());
                payload[3] = dev.virtio_dev_id as u8;
                payload[4..6].copy_from_slice(&0u16.to_be_bytes());
                payload[6] = 0;
                Ok(7)
            }
            CCW_CMD_VDEV_RESET => {
                dev.status = 0;
                dev.driver_features = 0;
                Ok(0)
            }
            CCW_CMD_SET_VIRTIO_REV => {
                if payload.len() < 4 {
                    return Err(CcwError::InvalidPayload);
                }
                let rev = u16::from_be_bytes([payload[0], payload[1]]) as u32;
                if rev > 1 {
                    return Err(CcwError::CommandRejected);
                }
                dev.revision = rev;
                Ok(4)
            }
            CCW_CMD_WRITE_STATUS => {
                if payload.is_empty() {
                    return Err(CcwError::InvalidPayload);
                }
                dev.status = payload[0];
                Ok(1)
            }
            CCW_CMD_READ_STATUS => {
                if payload.is_empty() {
                    return Err(CcwError::InvalidPayload);
                }
                payload[0] = dev.status;
                Ok(1)
            }
            CCW_CMD_READ_FEAT => {
                if payload.len() < 8 {
                    return Err(CcwError::InvalidPayload);
                }
                let idx = payload[4];
                let word = match idx {
                    0 => (dev.device_features & 0xFFFF_FFFF) as u32,
                    1 => (dev.device_features >> 32) as u32,
                    _ => 0,
                };
                payload[0..4].copy_from_slice(&word.to_le_bytes());
                Ok(8)
            }
            CCW_CMD_WRITE_FEAT => {
                if payload.len() < 8 {
                    return Err(CcwError::InvalidPayload);
                }
                let word = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]) as u64;
                let idx = payload[4];
                if idx == 0 {
                    dev.driver_features = (dev.driver_features & !0xFFFF_FFFF) | word;
                } else if idx == 1 {
                    dev.driver_features = (dev.driver_features & 0xFFFF_FFFF) | (word << 32);
                }
                Ok(8)
            }
            CCW_CMD_READ_VQ_CONF => {
                if payload.len() < 4 {
                    return Err(CcwError::InvalidPayload);
                }
                let q = u16::from_be_bytes([payload[0], payload[1]]) as usize;
                let max_num = if q < MAX_MOCK_QUEUES { dev.queue_max[q] } else { 0 };
                payload[2..4].copy_from_slice(&max_num.to_be_bytes());
                Ok(4)
            }
            CCW_CMD_SET_VQ => {
                if payload.len() < 32 {
                    return Err(CcwError::InvalidPayload);
                }
                let desc = u64::from_be_bytes(payload[0..8].try_into().unwrap());
                let q = u16::from_be_bytes([payload[12], payload[13]]) as usize;
                let num = u16::from_be_bytes([payload[14], payload[15]]);
                let avail = u64::from_be_bytes(payload[16..24].try_into().unwrap());
                let used = u64::from_be_bytes(payload[24..32].try_into().unwrap());
                if q >= MAX_MOCK_QUEUES {
                    return Err(CcwError::CommandRejected);
                }
                dev.queue_desc[q] = desc;
                dev.queue_num[q] = num;
                dev.queue_avail[q] = avail;
                dev.queue_used[q] = used;
                Ok(32)
            }
            CCW_CMD_READ_CONF => {
                let n = payload.len().min(dev.config_space.len());
                payload[..n].copy_from_slice(&dev.config_space[..n]);
                Ok(n)
            }
            CCW_CMD_WRITE_CONF => {
                let n = payload.len().min(dev.config_space.len());
                dev.config_space[..n].copy_from_slice(&payload[..n]);
                Ok(n)
            }
            _ => Err(CcwError::CommandRejected),
        }
    }

    pub fn notify_diag500(schid: CcwSubchannelId, vq_idx: u16, cookie: u64) -> u64 {
        let mut st = HOST_MOCK_CCW.lock();
        if let Some(dev) = st.devs.iter_mut().find(|d| d.active && d.schid == schid) {
            dev.notify_count = dev.notify_count.saturating_add(1);
            dev.last_notify_vq = vq_idx;
            return cookie.wrapping_add(1);
        }
        0
    }
}

#[cfg(not(target_os = "none"))]
pub fn host_mock_ccw_reset() {
    host_mock::reset();
}

#[cfg(not(target_os = "none"))]
pub fn host_mock_ccw_seed_virtio(
    slot: usize,
    subch_num: u16,
    devno: u16,
    virtio_dev_id: u32,
    device_features: u64,
    config_bytes: &[u8],
) {
    host_mock::seed_virtio_dev(slot, subch_num, devno, virtio_dev_id, device_features, config_bytes);
}

#[cfg(not(target_os = "none"))]
pub fn host_mock_ccw_inspect(schid: CcwSubchannelId) -> (u32, u64, u8, u32) {
    host_mock::inspect_notify_count(schid)
}

/// 掃描 IBM Z CSS 0 子通道，回報所有 SenseID CU Type == `0x3832` 之 VirtIO-CCW 裝置
pub fn enumerate_virtio_ccw_devices(out: &mut [CcwDeviceInfo]) -> usize {
    #[cfg(not(target_os = "none"))]
    {
        host_mock::enumerate(out)
    }
    #[cfg(all(target_arch = "s390x", target_os = "none"))]
    {
        crate::arch::s390x::s390x_ccw_enumerate(out)
    }
    #[cfg(all(not(target_arch = "s390x"), target_os = "none"))]
    {
        let _ = out;
        0
    }
}

/// 於指定 s390x Subchannel 同步執行單條 Format-1 CCW 指令（17D 實機將串接 SSCH + TSCH）
pub fn ccw_exec_sync(
    schid: CcwSubchannelId,
    cmd_code: u8,
    dir: CcwTransferDir,
    payload: &mut [u8],
) -> Result<usize, CcwError> {
    #[cfg(not(target_os = "none"))]
    {
        host_mock::exec_ccw(schid, cmd_code, dir, payload)
    }
    #[cfg(all(target_arch = "s390x", target_os = "none"))]
    {
        crate::arch::s390x::s390x_ccw_exec_sync(schid, cmd_code, dir, payload)
    }
    #[cfg(all(not(target_arch = "s390x"), target_os = "none"))]
    {
        let _ = (schid, cmd_code, dir, payload);
        Err(CcwError::UnsupportedArchitecture)
    }
}

/// 透過 IBM Z Hypercall `DIAG 0x500` (subcode 3 = `KVM_S390_VIRTIO_CCW_NOTIFY`) 通知 VirtIO 佇列
pub fn ccw_virtio_notify(schid: CcwSubchannelId, vq_idx: u16, cookie: u64) -> u64 {
    #[cfg(not(target_os = "none"))]
    {
        host_mock::notify_diag500(schid, vq_idx, cookie)
    }
    #[cfg(all(target_arch = "s390x", target_os = "none"))]
    {
        crate::arch::s390x::s390x_ccw_virtio_notify(schid, vq_idx, cookie)
    }
    #[cfg(all(not(target_arch = "s390x"), target_os = "none"))]
    {
        let _ = (schid, vq_idx, cookie);
        0
    }
}
