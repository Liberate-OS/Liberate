// kernel/core/src/virtio_bus.rs
// 100% 零 unsafe：繼承自 kernel/core 頂層 #![forbid(unsafe_code)]

use crate::cspace::{CSpace, CapHandle, CapRights};
use crate::fb::FRAMEBUFFER_MGR;
use kernel_hal::sync::SpinLock;
use crate::iommu::{DmaPerms, IommuError, IOMMU_GATE};
use crate::syscall::{BOOT_TEST_MUTEX, KERNEL_RUNTIME};
use crate::vmm::{FrameAllocator, PAGE_4K};
use kernel_hal::virtio_mmio_pio::{
    map_mmio_page_slot, mmio_read_u16, mmio_read_u32, mmio_read_u8, mmio_write_u16,
    mmio_write_u32, mmio_write_u8, pci_cfg_read16, pci_cfg_read32, pci_cfg_read8, pci_cfg_write32,
};
use kernel_hal::{ArchHal, BootHandOff, PhysAddr};
use abi::ipc_proto::InputEventMsg;
use services_drv_virtio_blk::{BlkError, VirtioBlkDriver};
use services_drv_virtio_input::VirtioInputDriver;
use services_virtio_core::{
    VirtioError, VirtioTransport, AVAIL_OFFSET, DESC_OFFSET, QUEUE_ALIGN_V1, USED_OFFSET,
    VIRTIO_DEV_BLK, VIRTIO_DEV_GPU, VIRTIO_DEV_INPUT, VIRTIO_MMIO_MAGIC,
};

pub const MAX_DISCOVERED_VIRTIO: usize = 8;

const PCI_VENDOR_VIRTIO: u16 = 0x1AF4;
const PCI_CAP_ID_VNDR: u8 = 0x09;
const VIRTIO_PCI_CAP_COMMON_CFG: u8 = 1;
const VIRTIO_PCI_CAP_NOTIFY_CFG: u8 = 2;
const VIRTIO_PCI_CAP_ISR_CFG: u8 = 3;
const VIRTIO_PCI_CAP_DEVICE_CFG: u8 = 4;

const FDT_MAGIC: u32 = 0xD00D_FEED;
const FDT_BEGIN_NODE: u32 = 1;
const FDT_END_NODE: u32 = 2;
const FDT_PROP: u32 = 3;
const FDT_NOP: u32 = 4;
const FDT_END: u32 = 9;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MappedRegRegion {
    pub slot: usize,
    pub base_off: usize,
    pub len: usize,
}

impl MappedRegRegion {
    #[inline]
    fn resolve(&self, rel: usize, width: usize) -> Option<(usize, usize)> {
        if rel.checked_add(width)? > self.len {
            return None;
        }
        let total = self.base_off.checked_add(rel)?;
        Some((self.slot + (total / 4096), total & 0xFFF))
    }

    #[inline]
    fn read_u8(&self, rel: usize) -> u8 {
        self.resolve(rel, 1).map(|(s, o)| mmio_read_u8(s, o)).unwrap_or(0)
    }

    #[inline]
    fn write_u8(&self, rel: usize, val: u8) {
        if let Some((s, o)) = self.resolve(rel, 1) {
            mmio_write_u8(s, o, val);
        }
    }

    #[inline]
    fn read_u16(&self, rel: usize) -> u16 {
        self.resolve(rel, 2).map(|(s, o)| mmio_read_u16(s, o)).unwrap_or(0)
    }

    #[inline]
    fn write_u16(&self, rel: usize, val: u16) {
        if let Some((s, o)) = self.resolve(rel, 2) {
            mmio_write_u16(s, o, val);
        }
    }

    #[inline]
    fn read_u32(&self, rel: usize) -> u32 {
        self.resolve(rel, 4).map(|(s, o)| mmio_read_u32(s, o)).unwrap_or(0)
    }

    #[inline]
    fn write_u32(&self, rel: usize, val: u32) {
        if let Some((s, o)) = self.resolve(rel, 4) {
            mmio_write_u32(s, o, val);
        }
    }
}

/// VirtIO-MMIO (v1 Legacy & v2 Modern) 硬體傳輸層（ARM64 / RISC-V `-M virt`）
#[derive(Copy, Clone, Debug)]
pub struct MmioVirtioTransport {
    regs: MappedRegRegion,
    dev_id: u32,
    ver: u8,
    hw_device_tag: u32,
}

impl MmioVirtioTransport {
    pub const fn hw_device_tag(&self) -> u32 {
        self.hw_device_tag
    }
}

impl VirtioTransport for MmioVirtioTransport {
    fn device_id(&self) -> u32 {
        self.dev_id
    }

    fn version(&self) -> u8 {
        self.ver
    }

    fn read_status(&self) -> u8 {
        (self.regs.read_u32(0x070) & 0xFF) as u8
    }

    fn write_status(&mut self, status: u8) {
        self.regs.write_u32(0x070, status as u32);
    }

    fn read_device_features(&mut self) -> u64 {
        self.regs.write_u32(0x014, 0);
        let lo = self.regs.read_u32(0x010) as u64;
        self.regs.write_u32(0x014, 1);
        let hi = self.regs.read_u32(0x010) as u64;
        (hi << 32) | lo
    }

    fn write_driver_features(&mut self, features: u64) {
        self.regs.write_u32(0x024, 0);
        self.regs.write_u32(0x020, (features & 0xFFFF_FFFF) as u32);
        if self.ver >= 2 {
            self.regs.write_u32(0x024, 1);
            self.regs.write_u32(0x020, (features >> 32) as u32);
        }
    }

    fn queue_max_size(&mut self, queue_idx: u16) -> u16 {
        self.regs.write_u32(0x030, queue_idx as u32);
        (self.regs.read_u32(0x034) & 0xFFFF) as u16
    }

    fn setup_queue(&mut self, queue_idx: u16, size: u16, page_iova: u64) -> Result<(), VirtioError> {
        if (page_iova & 0xFFF) != 0 {
            return Err(VirtioError::UnalignedDmaPage);
        }
        self.regs.write_u32(0x030, queue_idx as u32);
        let max_sz = (self.regs.read_u32(0x034) & 0xFFFF) as u16;
        if max_sz == 0 {
            return Err(VirtioError::QueueUnavailable);
        }
        if size > max_sz {
            return Err(VirtioError::QueueTooSmall {
                max: max_sz,
                requested: size,
            });
        }

        if self.ver == 1 {
            self.regs.write_u32(0x028, 4096); // GuestPageSize
            self.regs.write_u32(0x038, size as u32);
            self.regs.write_u32(0x03C, QUEUE_ALIGN_V1);
            self.regs.write_u32(0x040, (page_iova >> 12) as u32);
        } else {
            let desc = page_iova + (DESC_OFFSET as u64);
            let avail = page_iova + (AVAIL_OFFSET as u64);
            let used = page_iova + (USED_OFFSET as u64);
            self.regs.write_u32(0x038, size as u32);
            self.regs.write_u32(0x080, desc as u32);
            self.regs.write_u32(0x084, (desc >> 32) as u32);
            self.regs.write_u32(0x090, avail as u32);
            self.regs.write_u32(0x094, (avail >> 32) as u32);
            self.regs.write_u32(0x0A0, used as u32);
            self.regs.write_u32(0x0A4, (used >> 32) as u32);
            self.regs.write_u32(0x044, 1); // QueueReady
        }
        Ok(())
    }

    fn notify_queue(&mut self, queue_idx: u16) {
        self.regs.write_u32(0x050, queue_idx as u32);
    }

    fn ack_interrupt(&mut self) -> u32 {
        let st = self.regs.read_u32(0x060);
        if st != 0 {
            self.regs.write_u32(0x064, st);
        }
        st
    }

    fn read_config_u8(&self, offset: usize) -> u8 {
        self.regs.read_u8(0x100 + offset)
    }

    fn write_config_u8(&mut self, offset: usize, val: u8) {
        self.regs.write_u8(0x100 + offset, val);
    }
}

/// VirtIO-PCI Modern 硬體傳輸層（x86_64 `-M q35` UEFI GOP & Legacy BIOS）
#[derive(Copy, Clone, Debug)]
pub struct PciModernVirtioTransport {
    common: MappedRegRegion,
    notify: MappedRegRegion,
    isr: MappedRegRegion,
    device_cfg: Option<MappedRegRegion>,
    notify_multiplier: u32,
    dev_id: u32,
    hw_device_tag: u32,
    cached_q0_notify_off: u16,
}

impl PciModernVirtioTransport {
    pub const fn hw_device_tag(&self) -> u32 {
        self.hw_device_tag
    }
}

impl VirtioTransport for PciModernVirtioTransport {
    fn device_id(&self) -> u32 {
        self.dev_id
    }

    fn version(&self) -> u8 {
        2
    }

    fn read_status(&self) -> u8 {
        self.common.read_u8(0x14)
    }

    fn write_status(&mut self, status: u8) {
        self.common.write_u8(0x14, status);
    }

    fn read_device_features(&mut self) -> u64 {
        self.common.write_u32(0x00, 0);
        let lo = self.common.read_u32(0x04) as u64;
        self.common.write_u32(0x00, 1);
        let hi = self.common.read_u32(0x04) as u64;
        (hi << 32) | lo
    }

    fn write_driver_features(&mut self, features: u64) {
        self.common.write_u32(0x08, 0);
        self.common.write_u32(0x0C, (features & 0xFFFF_FFFF) as u32);
        self.common.write_u32(0x08, 1);
        self.common.write_u32(0x0C, (features >> 32) as u32);
    }

    fn queue_max_size(&mut self, queue_idx: u16) -> u16 {
        self.common.write_u16(0x16, queue_idx);
        self.common.read_u16(0x18)
    }

    fn setup_queue(&mut self, queue_idx: u16, size: u16, page_iova: u64) -> Result<(), VirtioError> {
        if (page_iova & 0xFFF) != 0 {
            return Err(VirtioError::UnalignedDmaPage);
        }
        self.common.write_u16(0x16, queue_idx);
        let max_sz = self.common.read_u16(0x18);
        if max_sz == 0 {
            return Err(VirtioError::QueueUnavailable);
        }
        if size > max_sz {
            return Err(VirtioError::QueueTooSmall {
                max: max_sz,
                requested: size,
            });
        }
        let desc = page_iova + (DESC_OFFSET as u64);
        let avail = page_iova + (AVAIL_OFFSET as u64);
        let used = page_iova + (USED_OFFSET as u64);

        self.common.write_u16(0x18, size);
        self.common.write_u32(0x20, desc as u32);
        self.common.write_u32(0x24, (desc >> 32) as u32);
        self.common.write_u32(0x28, avail as u32);
        self.common.write_u32(0x2C, (avail >> 32) as u32);
        self.common.write_u32(0x30, used as u32);
        self.common.write_u32(0x34, (used >> 32) as u32);
        if queue_idx == 0 {
            self.cached_q0_notify_off = self.common.read_u16(0x1E);
        }
        self.common.write_u16(0x1C, 1); // queue_enable = 1
        Ok(())
    }

    fn notify_queue(&mut self, queue_idx: u16) {
        let q_off = if queue_idx == 0 {
            self.cached_q0_notify_off
        } else {
            self.common.write_u16(0x16, queue_idx);
            self.common.read_u16(0x1E)
        };
        let byte_off = (q_off as usize).saturating_mul(self.notify_multiplier as usize);
        self.notify.write_u16(byte_off, queue_idx);
    }

    fn ack_interrupt(&mut self) -> u32 {
        self.isr.read_u8(0) as u32
    }

    fn read_config_u8(&self, offset: usize) -> u8 {
        self.device_cfg.map(|c| c.read_u8(offset)).unwrap_or(0)
    }

    fn write_config_u8(&mut self, offset: usize, val: u8) {
        if let Some(c) = self.device_cfg {
            c.write_u8(offset, val);
        }
    }
}

/// 統一硬體傳輸枚舉（令驅動服務無需關心底層係 PCI Modern 定 MMIO v1/v2）
#[derive(Copy, Clone, Debug)]
pub enum KernelVirtioTransport {
    Mmio(MmioVirtioTransport),
    PciModern(PciModernVirtioTransport),
}

impl KernelVirtioTransport {
    pub const fn hw_device_tag(&self) -> u32 {
        match self {
            Self::Mmio(m) => m.hw_device_tag(),
            Self::PciModern(p) => p.hw_device_tag(),
        }
    }
}

impl VirtioTransport for KernelVirtioTransport {
    fn device_id(&self) -> u32 {
        match self { Self::Mmio(t) => t.device_id(), Self::PciModern(t) => t.device_id() }
    }
    fn version(&self) -> u8 {
        match self { Self::Mmio(t) => t.version(), Self::PciModern(t) => t.version() }
    }
    fn read_status(&self) -> u8 {
        match self { Self::Mmio(t) => t.read_status(), Self::PciModern(t) => t.read_status() }
    }
    fn write_status(&mut self, s: u8) {
        match self { Self::Mmio(t) => t.write_status(s), Self::PciModern(t) => t.write_status(s) }
    }
    fn read_device_features(&mut self) -> u64 {
        match self { Self::Mmio(t) => t.read_device_features(), Self::PciModern(t) => t.read_device_features() }
    }
    fn write_driver_features(&mut self, f: u64) {
        match self { Self::Mmio(t) => t.write_driver_features(f), Self::PciModern(t) => t.write_driver_features(f) }
    }
    fn queue_max_size(&mut self, q: u16) -> u16 {
        match self { Self::Mmio(t) => t.queue_max_size(q), Self::PciModern(t) => t.queue_max_size(q) }
    }
    fn setup_queue(&mut self, q: u16, sz: u16, iova: u64) -> Result<(), VirtioError> {
        match self { Self::Mmio(t) => t.setup_queue(q, sz, iova), Self::PciModern(t) => t.setup_queue(q, sz, iova) }
    }
    fn notify_queue(&mut self, q: u16) {
        match self { Self::Mmio(t) => t.notify_queue(q), Self::PciModern(t) => t.notify_queue(q) }
    }
    fn ack_interrupt(&mut self) -> u32 {
        match self { Self::Mmio(t) => t.ack_interrupt(), Self::PciModern(t) => t.ack_interrupt() }
    }
    fn read_config_u8(&self, o: usize) -> u8 {
        match self { Self::Mmio(t) => t.read_config_u8(o), Self::PciModern(t) => t.read_config_u8(o) }
    }
    fn write_config_u8(&mut self, o: usize, v: u8) {
        match self { Self::Mmio(t) => t.write_config_u8(o, v), Self::PciModern(t) => t.write_config_u8(o, v) }
    }
}

fn map_mmio_range<H: ArchHal, A: FrameAllocator>(
    phys_base: PhysAddr,
    byte_len: usize,
    alloc: &mut A,
) -> Option<MappedRegRegion> {
    if phys_base == 0 || byte_len == 0 {
        return None;
    }
    let start_page = phys_base & !0xFFF;
    let base_off = (phys_base & 0xFFF) as usize;
    let total_bytes = base_off.checked_add(byte_len)?;
    let num_pages = (total_bytes + 4095) / 4096;

    let mut first_slot = 0usize;
    for p in 0..num_pages {
        let page_pa = start_page + (p as u64) * PAGE_4K;
        let slot = map_mmio_page_slot::<H, _>(page_pa, || alloc.alloc_frame_4k()).ok()?;
        if p == 0 {
            first_slot = slot;
        } else if slot != first_slot + p {
            // 若跨頁但槽位不連續，退回單頁邊界安全長度
            return Some(MappedRegRegion {
                slot: first_slot,
                base_off,
                len: 4096 - base_off,
            });
        }
    }
    Some(MappedRegRegion {
        slot: first_slot,
        base_off,
        len: byte_len,
    })
}

fn read_pci_bar_phys(bus: u8, dev: u8, func: u8, bar_idx: u8) -> Option<PhysAddr> {
    if bar_idx >= 6 {
        return None;
    }
    let off = 0x10 + bar_idx * 4;
    let lo = pci_cfg_read32(bus, dev, func, off);
    if lo == 0 || lo == 0xFFFF_FFFF || (lo & 1) != 0 {
        return None; // 未分配或為 I/O Port BAR
    }
    let mem_type = (lo >> 1) & 0x3;
    let base_lo = (lo & 0xFFFF_FFF0) as u64;
    if mem_type == 0x2 && bar_idx < 5 {
        let hi = pci_cfg_read32(bus, dev, func, off + 4) as u64;
        let full = (hi << 32) | base_lo;
        if full == 0 { None } else { Some(full) }
    } else if base_lo == 0 {
        None
    } else {
        Some(base_lo)
    }
}

fn decode_virtio_pci_device_id(bus: u8, dev: u8, func: u8, pci_dev_id: u16) -> Option<u32> {
    if (0x1040..=0x107F).contains(&pci_dev_id) {
        Some((pci_dev_id - 0x1040) as u32)
    } else if (0x1000..=0x103F).contains(&pci_dev_id) {
        let subsys = pci_cfg_read16(bus, dev, func, 0x2E);
        if subsys != 0 { Some(subsys as u32) } else { None }
    } else {
        None
    }
}

fn probe_pci_bus0<H: ArchHal, A: FrameAllocator>(
    out: &mut [Option<KernelVirtioTransport>; MAX_DISCOVERED_VIRTIO],
    found_len: &mut usize,
    pci_funcs_seen: &mut usize,
    alloc: &mut A,
) {
    for dev in 0..32u8 {
        for func in 0..8u8 {
            let id_reg = pci_cfg_read32(0, dev, func, 0x00);
            let vendor = (id_reg & 0xFFFF) as u16;
            if vendor == 0xFFFF || vendor == 0 {
                if func == 0 {
                    break;
                }
                continue;
            }
            *pci_funcs_seen += 1;

            let pci_dev_id = (id_reg >> 16) as u16;
            if vendor == PCI_VENDOR_VIRTIO {
                if let Some(vdev_id) = decode_virtio_pci_device_id(0, dev, func, pci_dev_id) {
                    if let Some(tr) = parse_virtio_pci_caps::<H, A>(0, dev, func, vdev_id, alloc) {
                        if *found_len < MAX_DISCOVERED_VIRTIO {
                            out[*found_len] = Some(KernelVirtioTransport::PciModern(tr));
                            *found_len += 1;
                        }
                    }
                }
            }

            if func == 0 {
                let hdr_type = pci_cfg_read8(0, dev, 0, 0x0E);
                if (hdr_type & 0x80) == 0 {
                    break;
                }
            }
        }
    }
}

#[derive(Copy, Clone)]
struct RawPciCapLoc {
    bar: u8,
    offset: u32,
    length: u32,
    multiplier: u32,
}

fn parse_virtio_pci_caps<H: ArchHal, A: FrameAllocator>(
    bus: u8,
    dev: u8,
    func: u8,
    virtio_dev_id: u32,
    alloc: &mut A,
) -> Option<PciModernVirtioTransport> {
    let status = pci_cfg_read16(bus, dev, func, 0x06);
    if (status & 0x0010) == 0 {
        return None;
    }

    // 啟用 PCI Memory Space (bit 1) 與 Bus Master DMA (bit 2)
    let cmd_stat = pci_cfg_read32(bus, dev, func, 0x04);
    if (cmd_stat & 0x06) != 0x06 {
        pci_cfg_write32(bus, dev, func, 0x04, cmd_stat | 0x06);
    }

    let mut common_cap: Option<RawPciCapLoc> = None;
    let mut notify_cap: Option<RawPciCapLoc> = None;
    let mut isr_cap: Option<RawPciCapLoc> = None;
    let mut dev_cap: Option<RawPciCapLoc> = None;

    let mut ptr = pci_cfg_read8(bus, dev, func, 0x34) & 0xFC;
    let mut hops = 0usize;
    while ptr >= 0x40 && hops < 32 {
        hops += 1;
        let cap_id = pci_cfg_read8(bus, dev, func, ptr);
        let next = pci_cfg_read8(bus, dev, func, ptr.wrapping_add(1)) & 0xFC;
        let cap_len = pci_cfg_read8(bus, dev, func, ptr.wrapping_add(2));

        if cap_id == PCI_CAP_ID_VNDR && cap_len >= 16 && (ptr as usize) + 16 <= 256 {
            let cfg_type = pci_cfg_read8(bus, dev, func, ptr + 3);
            let bar = pci_cfg_read8(bus, dev, func, ptr + 4);
            let offset = pci_cfg_read32(bus, dev, func, ptr + 8);
            let length = pci_cfg_read32(bus, dev, func, ptr + 12);
            let mult = if cfg_type == VIRTIO_PCI_CAP_NOTIFY_CFG
                && cap_len >= 20
                && (ptr as usize) + 20 <= 256
            {
                pci_cfg_read32(bus, dev, func, ptr + 16)
            } else {
                0
            };

            if read_pci_bar_phys(bus, dev, func, bar).is_none() {
                ptr = next;
                continue;
            }
            let loc = RawPciCapLoc {
                bar,
                offset,
                length,
                multiplier: mult,
            };
            match cfg_type {
                VIRTIO_PCI_CAP_COMMON_CFG if common_cap.is_none() => common_cap = Some(loc),
                VIRTIO_PCI_CAP_NOTIFY_CFG if notify_cap.is_none() => notify_cap = Some(loc),
                VIRTIO_PCI_CAP_ISR_CFG if isr_cap.is_none() => isr_cap = Some(loc),
                VIRTIO_PCI_CAP_DEVICE_CFG if dev_cap.is_none() => dev_cap = Some(loc),
                _ => {}
            }
        }
        ptr = next;
    }

    let c = common_cap?;
    let n = notify_cap?;
    let i = isr_cap?;

    let map_cap = |cap: RawPciCapLoc, min_len: usize, a: &mut A| -> Option<MappedRegRegion> {
        let bar_pa = read_pci_bar_phys(bus, dev, func, cap.bar)?;
        let len = (cap.length as usize).max(min_len).min(4096);
        map_mmio_range::<H, A>(bar_pa + (cap.offset as u64), len, a)
    };

    let common = map_cap(c, 56, alloc)?;
    let notify = map_cap(n, 64, alloc)?;
    let isr = map_cap(i, 4, alloc)?;
    let device_cfg = dev_cap.and_then(|d| map_cap(d, 16, alloc));
    let hw_device_tag =
        0x0001_0000 | ((bus as u32) << 8) | ((dev as u32) << 3) | (func as u32);

    Some(PciModernVirtioTransport {
        common,
        notify,
        isr,
        device_cfg,
        notify_multiplier: n.multiplier,
        dev_id: virtio_dev_id,
        hw_device_tag,
        cached_q0_notify_off: 0,
    })
}

fn probe_mmio_slot<H: ArchHal, A: FrameAllocator>(
    mmio_phys: PhysAddr,
    out: &mut [Option<KernelVirtioTransport>; MAX_DISCOVERED_VIRTIO],
    found_len: &mut usize,
    valid_magic_slots: &mut usize,
    alloc: &mut A,
) {
    let Some(regs) = map_mmio_range::<H, A>(mmio_phys, 0x200, alloc) else {
        return;
    };
    if regs.read_u32(0x000) != VIRTIO_MMIO_MAGIC {
        return;
    }
    *valid_magic_slots += 1;
    let ver = (regs.read_u32(0x004) & 0xFF) as u8;
    let dev_id = regs.read_u32(0x008);
    if dev_id == 0 || (ver != 1 && ver != 2) {
        return;
    }
    if *found_len < MAX_DISCOVERED_VIRTIO {
        let hw_device_tag = 0x0002_0000 | (((mmio_phys >> 9) as u32) & 0xFFFF);
        out[*found_len] = Some(KernelVirtioTransport::Mmio(MmioVirtioTransport {
            regs,
            dev_id,
            ver,
            hw_device_tag,
        }));
        *found_len += 1;
    }
}

fn read_phys_bytes<H: ArchHal>(mut pa: PhysAddr, mut dst: &mut [u8]) -> Option<()> {
    while !dst.is_empty() {
        let page = pa & !(PAGE_4K - 1);
        let off = (pa - page) as usize;
        let take = ((PAGE_4K as usize) - off).min(dst.len());
        H::with_phys_frame_mut(page, 12, |f| {
            dst[..take].copy_from_slice(&f[off..off + take]);
        })
        .ok()?;
        pa = pa.checked_add(take as u64)?;
        dst = &mut dst[take..];
    }
    Some(())
}

/// 掃描 FDT / DeviceTree 內所有 `compatible = "virtio,mmio"` 節點（支援 RISC-V 與 FDT ARM64）
fn scan_fdt_virtio_mmio<H: ArchHal>(dtb_phys: PhysAddr, addrs: &mut [PhysAddr; 32]) -> usize {
    if dtb_phys == 0 {
        return 0;
    }
    let mut hdr = [0u8; 40];
    if read_phys_bytes::<H>(dtb_phys, &mut hdr).is_none() {
        return 0;
    }
    let magic = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    let totalsize = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
    let off_struct = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
    let off_strings = u32::from_be_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]) as usize;
    let size_strings = u32::from_be_bytes([hdr[32], hdr[33], hdr[34], hdr[35]]) as usize;
    let size_struct = u32::from_be_bytes([hdr[36], hdr[37], hdr[38], hdr[39]]) as usize;

    if magic != FDT_MAGIC
        || !(40..=2 * 1024 * 1024).contains(&totalsize)
        || off_struct.saturating_add(size_struct) > totalsize
        || off_strings.saturating_add(size_strings) > totalsize
    {
        return 0;
    }

    let struct_end = off_struct + size_struct;
    let mut cursor = off_struct;
    let mut depth = 0usize;
    let mut ac_stack = [2u32; 16];
    let mut sc_stack = [2u32; 16];
    let mut is_virtio = [false; 16];
    let mut reg_base = [0u64; 16];
    let mut found = 0usize;
    let mut buf = [0u8; 64];
    let mut nbuf = [0u8; 32];

    for _ in 0..8192 {
        if cursor + 4 > struct_end {
            break;
        }
        if read_phys_bytes::<H>(dtb_phys + cursor as u64, &mut buf[..4]).is_none() {
            break;
        }
        let tok = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
        cursor += 4;
        match tok {
            FDT_BEGIN_NODE => {
                if depth >= 16 {
                    break;
                }
                let mut nul_off = None;
                let mut scan = 0usize;
                while cursor + scan < struct_end && scan < 128 {
                    let take = 32.min(struct_end - (cursor + scan));
                    if read_phys_bytes::<H>(dtb_phys + (cursor + scan) as u64, &mut buf[..take]).is_none() {
                        break;
                    }
                    if let Some(p) = buf[..take].iter().position(|&b| b == 0) {
                        nul_off = Some(scan + p + 1);
                        break;
                    }
                    scan += take;
                }
                let Some(adv) = nul_off else { break };
                cursor = (cursor + adv + 3) & !3;
                ac_stack[depth] = if depth > 0 { ac_stack[depth - 1] } else { 2 };
                sc_stack[depth] = if depth > 0 { sc_stack[depth - 1] } else { 2 };
                is_virtio[depth] = false;
                reg_base[depth] = 0;
                depth += 1;
            }
            FDT_END_NODE => {
                if depth == 0 {
                    break;
                }
                depth -= 1;
                if is_virtio[depth] && reg_base[depth] != 0 && found < 32 {
                    addrs[found] = reg_base[depth];
                    found += 1;
                }
            }
            FDT_PROP => {
                if depth == 0 || cursor + 8 > struct_end {
                    break;
                }
                if read_phys_bytes::<H>(dtb_phys + cursor as u64, &mut buf[..8]).is_none() {
                    break;
                }
                let plen = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
                let noff = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]) as usize;
                cursor += 8;
                let padded = (plen + 3) & !3;
                if cursor + padded > struct_end || noff >= size_strings {
                    break;
                }
                let ntake = 24.min(size_strings - noff);
                if read_phys_bytes::<H>(dtb_phys + (off_strings + noff) as u64, &mut nbuf[..ntake]).is_none() {
                    break;
                }
                let nlen = nbuf[..ntake].iter().position(|&b| b == 0).unwrap_or(ntake);
                let pname = &nbuf[..nlen];
                let d = depth - 1;
                let vpa = dtb_phys + cursor as u64;

                if pname == b"#address-cells" && plen == 4 {
                    if read_phys_bytes::<H>(vpa, &mut buf[..4]).is_some() {
                        ac_stack[d] = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]).clamp(1, 2);
                    }
                } else if pname == b"#size-cells" && plen == 4 {
                    if read_phys_bytes::<H>(vpa, &mut buf[..4]).is_some() {
                        sc_stack[d] = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]).clamp(1, 2);
                    }
                } else if pname == b"compatible" && plen > 0 {
                    let take = plen.min(64);
                    if read_phys_bytes::<H>(vpa, &mut buf[..take]).is_some()
                        && buf[..take].split(|&b| b == 0).any(|s| s == b"virtio,mmio")
                    {
                        is_virtio[d] = true;
                    }
                } else if pname == b"reg" && plen >= 8 {
                    let pac = if d > 0 { ac_stack[d - 1] } else { 2 } as usize;
                    if plen >= pac * 4 && read_phys_bytes::<H>(vpa, &mut buf[..pac * 4]).is_some() {
                        reg_base[d] = if pac == 2 {
                            u64::from_be_bytes([buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7]])
                        } else {
                            u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as u64
                        };
                    }
                }
                cursor += padded;
            }
            FDT_NOP => {}
            FDT_END => break,
            _ => break,
        }
    }
    found
}

fn is_qemu_acpi_oem<H: ArchHal>(rsdp_phys: Option<PhysAddr>) -> bool {
    let Some(pa) = rsdp_phys else { return false };
    if pa == 0 {
        return false;
    }
    let mut rsdp = [0u8; 20];
    if read_phys_bytes::<H>(pa, &mut rsdp).is_none() || &rsdp[0..8] != b"RSD PTR " {
        return false;
    }
    let oem = &rsdp[9..15];
    oem == b"BOCHS " || oem == b"QEMU  "
}

#[derive(Copy, Clone, Debug)]
pub struct VirtioBusDiscovery {
    pub pci_functions_seen: usize,
    pub mmio_magic_slots: usize,
    pub active_count: usize,
    pub transports: [Option<KernelVirtioTransport>; MAX_DISCOVERED_VIRTIO],
}

/// 跨架構探測所有可用之 VirtIO-PCI Modern 與 VirtIO-MMIO 裝置
#[inline(never)]
pub fn discover_virtio_transports<H: ArchHal, A: FrameAllocator>(
    handoff: &BootHandOff<'_>,
    alloc: &mut A,
) -> VirtioBusDiscovery {
    let mut transports = [None; MAX_DISCOVERED_VIRTIO];
    let mut active_count = 0usize;
    let mut pci_functions_seen = 0usize;
    let mut mmio_magic_slots = 0usize;

    // 1. x86_64 (或宿主單元測試)：掃描 PCI Bus 0 VirtIO-PCI Modern 能力
    if H::user_code_arch_id() == 1 || cfg!(test) {
        probe_pci_bus0::<H, A>(&mut transports, &mut active_count, &mut pci_functions_seen, alloc);
    }

    // 2. DeviceTree FDT `virtio,mmio` 探測（RISC-V `virt` 及 FDT ARM64）
    if let Some(dtb_pa) = handoff.dtb_phys {
        let mut addrs = [0u64; 32];
        let n = scan_fdt_virtio_mmio::<H>(dtb_pa, &mut addrs);
        for &pa in &addrs[..n] {
            probe_mmio_slot::<H, A>(
                pa,
                &mut transports,
                &mut active_count,
                &mut mmio_magic_slots,
                alloc,
            );
        }
    } else if H::user_code_arch_id() == 2 && is_qemu_acpi_oem::<H>(handoff.acpi_rsdp_phys) {
        // 3. QEMU AArch64 `-M virt` UEFI ACPI 模式：探測標準 0x0a00_0000..0x0a00_4000 (32 個 0x200 槽位)
        for slot in 0..32u64 {
            probe_mmio_slot::<H, A>(
                0x0A00_0000 + slot * 0x200,
                &mut transports,
                &mut active_count,
                &mut mmio_magic_slots,
                alloc,
            );
        }
    }

    VirtioBusDiscovery {
        pci_functions_seen,
        mmio_magic_slots,
        active_count,
        transports,
    }
}

/// 向 `IOMMU_GATE` 申請裝置專屬 `CapObject::DmaDomain` 並僅授權單一 4KB Virtqueue 實體頁進行雙向 DMA
pub fn authorize_virtio_dma_page<H: ArchHal, A: FrameAllocator>(
    cspace: &mut CSpace,
    hw_device_tag: u32,
    alloc: &mut A,
) -> Result<(u16, CapHandle, PhysAddr), IommuError> {
    let dma_phys = alloc.alloc_frame_4k().ok_or(IommuError::DefaultDenyBlocked)?;
    H::with_phys_frame_mut(dma_phys, 12, |b| b.fill(0))?;

    let rights = CapRights::READ
        .union(CapRights::WRITE)
        .union(CapRights::DERIVE)
        .union(CapRights::REVOKE);

    let mut gate = IOMMU_GATE.lock();
    let (dom_id, dom_cap) = match gate.create_domain_for_device(cspace, hw_device_tag, rights) {
        Ok(v) => v,
        Err(e) => {
            alloc.free_frame_4k(dma_phys);
            return Err(e);
        }
    };

    if let Err(e) = gate.grant_dma_mapping(
        cspace,
        dom_cap,
        dma_phys,
        dma_phys,
        PAGE_4K,
        DmaPerms::READ_WRITE,
    ) {
        let _ = gate.revoke_domain(cspace, dom_cap, dom_id);
        alloc.free_frame_4k(dma_phys);
        return Err(e);
    }

    Ok((dom_id, dom_cap, dma_phys))
}

/// 在既有 VirtIO IOMMU Domain 內追加授權一段連續實體頁區間（供 VirtIO-GPU Backing Framebuffer 使用）
pub(crate) fn authorize_virtio_dma_range_in_domain(
    cspace: &mut CSpace,
    _dom_id: u16,
    dom_cap: CapHandle,
    phys_base: PhysAddr,
    byte_len: u64,
) -> Result<(), &'static str> {
    if byte_len == 0 {
        return Err("empty DMA range");
    }
    IOMMU_GATE
        .lock()
        .grant_dma_mapping(
        cspace,
        dom_cap,
        phys_base,
        phys_base,
        byte_len,
        DmaPerms::READ_WRITE,
    )
        .map_err(|_| "IOMMU_GATE range authorization failed")?;
    Ok(())
}




/// 已通過 IOMMU DMA 白名單授權並完成 Virtqueue 握手之實機 VirtIO 輸入裝置實例
pub struct BoundVirtioInput {
    pub transport: KernelVirtioTransport,
    pub driver: VirtioInputDriver,
    pub dma_phys: PhysAddr,
    pub iommu_domain_id: u16,
    pub iommu_domain_cap: CapHandle,
}

/// 為單一 `VIRTIO_DEV_INPUT` 傳輸層配置 IOMMU 受控 4KB DMA 頁並啟動 `VirtioInputDriver`
pub fn bind_virtio_input_device<H: ArchHal, A: FrameAllocator>(
    cspace: &mut CSpace,
    mut transport: KernelVirtioTransport,
    screen_w: u32,
    screen_h: u32,
    alloc: &mut A,
) -> Result<BoundVirtioInput, &'static str> {
    if transport.device_id() != VIRTIO_DEV_INPUT {
        return Err("transport is not VIRTIO_DEV_INPUT");
    }
    let (dom_id, dom_cap, dma_phys) =
        authorize_virtio_dma_page::<H, A>(cspace, transport.hw_device_tag(), alloc)
            .map_err(|_| "authorize_virtio_dma_page for input failed")?;

    let mut driver = VirtioInputDriver::new(screen_w, screen_h);
    let init_res = H::with_phys_frame_mut(dma_phys, 12, |slice| {
        let Ok(page_arr) = <&mut [u8; 4096]>::try_from(slice) else {
            return Err("invalid 4K frame slice length");
        };
        driver
            .init_device(&mut transport, page_arr, dma_phys)
            .map_err(|_| "VirtioInputDriver::init_device failed")
    });

    match init_res {
        Ok(Ok(())) => Ok(BoundVirtioInput {
            transport,
            driver,
            dma_phys,
            iommu_domain_id: dom_id,
            iommu_domain_cap: dom_cap,
        }),
        _ => {
            let _ = IOMMU_GATE.lock().revoke_domain(cspace, dom_cap, dom_id);
            alloc.free_frame_4k(dma_phys);
            Err("failed to initialize BoundVirtioInput")
        }
    }
}

/// 輪詢單一已綁定之 VirtIO 輸入裝置並收割最新 `InputEventMsg`
pub fn poll_bound_virtio_input<H: ArchHal>(
    bound: &mut BoundVirtioInput,
    out_msgs: &mut [InputEventMsg],
) -> usize {
    H::with_phys_frame_mut(bound.dma_phys, 12, |slice| {
        if let Ok(page_arr) = <&mut [u8; 4096]>::try_from(slice) {
            bound
                .driver
                .poll_events(&mut bound.transport, page_arr, out_msgs)
        } else {
            0
        }
    })
    .unwrap_or(0)
}

/// 重置裝置、撤銷 IOMMU DMA Domain 並回收 4KB 實體頁
pub fn release_bound_virtio_input<A: FrameAllocator>(
    cspace: &mut CSpace,
    mut bound: BoundVirtioInput,
    alloc: &mut A,
) {
    bound.transport.write_status(0);
    let _ = IOMMU_GATE
        .lock()
        .revoke_domain(cspace, bound.iommu_domain_cap, bound.iommu_domain_id);
    alloc.free_frame_4k(bound.dma_phys);
}


/// 已通過 IOMMU 單頁 DMA 白名單授權並完成容量探測之實機 VirtIO-Blk 磁碟實例
pub struct BoundVirtioBlk {
    pub transport: KernelVirtioTransport,
    pub driver: VirtioBlkDriver,
    pub dma_phys: PhysAddr,
    pub iommu_domain_id: u16,
    pub iommu_domain_cap: CapHandle,
}

pub const BLK_SYNC_POLL_LIMIT: u32 = 2_000_000;

/// 為單一 `VIRTIO_DEV_BLK` 傳輸層配置 IOMMU 受控 4KB DMA 頁並初始化 `VirtioBlkDriver`
pub fn bind_virtio_blk_device<H: ArchHal, A: FrameAllocator>(
    cspace: &mut CSpace,
    mut transport: KernelVirtioTransport,
    alloc: &mut A,
) -> Result<BoundVirtioBlk, &'static str> {
    if transport.device_id() != VIRTIO_DEV_BLK {
        return Err("transport is not VIRTIO_DEV_BLK");
    }
    let (dom_id, dom_cap, dma_phys) =
        authorize_virtio_dma_page::<H, A>(cspace, transport.hw_device_tag(), alloc)
            .map_err(|_| "authorize_virtio_dma_page for blk failed")?;

    let mut driver = VirtioBlkDriver::new();
    let init_res = H::with_phys_frame_mut(dma_phys, 12, |slice| {
        let Ok(page_arr) = <&mut [u8; 4096]>::try_from(slice) else {
            return Err("invalid 4K frame slice length");
        };
        driver
            .init_device(&mut transport, page_arr, dma_phys)
            .map_err(|_| "VirtioBlkDriver::init_device failed")
    });

    match init_res {
        Ok(Ok(_sectors)) => Ok(BoundVirtioBlk {
            transport,
            driver,
            dma_phys,
            iommu_domain_id: dom_id,
            iommu_domain_cap: dom_cap,
        }),
        _ => {
            let _ = IOMMU_GATE.lock().revoke_domain(cspace, dom_cap, dom_id);
            alloc.free_frame_4k(dma_phys);
            Err("failed to initialize BoundVirtioBlk")
        }
    }
}

pub fn release_bound_virtio_blk<A: FrameAllocator>(
    cspace: &mut CSpace,
    mut bound: BoundVirtioBlk,
    alloc: &mut A,
) {
    bound.transport.write_status(0);
    let _ = IOMMU_GATE
        .lock()
        .revoke_domain(cspace, bound.iommu_domain_cap, bound.iommu_domain_id);
    alloc.free_frame_4k(bound.dma_phys);
}

static LIVE_VIRTIO_BLK: SpinLock<Option<BoundVirtioBlk>> = SpinLock::new(None);

pub fn live_blk_capacity_sectors() -> u64 {
    let guard = LIVE_VIRTIO_BLK.lock();
    guard.as_ref().map(|b| b.driver.capacity_sectors()).unwrap_or(0)
}

#[inline(never)]
pub fn live_blk_read_sectors<H: ArchHal>(start_lba: u64, dst: &mut [u8]) -> Result<(), BlkError> {
    let mut guard = LIVE_VIRTIO_BLK.lock();
    let Some(bound) = guard.as_mut() else {
        return Err(BlkError::NotInitialized);
    };
    let dma_pa = bound.dma_phys;
    let driver = &mut bound.driver;
    let transport = &mut bound.transport;
    H::with_phys_frame_mut(dma_pa, 12, |slice| {
        let Ok(page_arr) = <&mut [u8; 4096]>::try_from(slice) else {
            return Err(BlkError::IoError);
        };
        driver.read_sectors_sync(transport, page_arr, start_lba, dst, BLK_SYNC_POLL_LIMIT)
    })
    .map_err(|_| BlkError::IoError)?
}

#[inline(never)]
pub fn live_blk_write_sectors_and_flush<H: ArchHal>(
    start_lba: u64,
    src: &[u8],
) -> Result<(), BlkError> {
    let mut guard = LIVE_VIRTIO_BLK.lock();
    let Some(bound) = guard.as_mut() else {
        return Err(BlkError::NotInitialized);
    };
    let dma_pa = bound.dma_phys;
    let driver = &mut bound.driver;
    let transport = &mut bound.transport;
    H::with_phys_frame_mut(dma_pa, 12, |slice| {
        let Ok(page_arr) = <&mut [u8; 4096]>::try_from(slice) else {
            return Err(BlkError::IoError);
        };
        driver.write_sectors_sync(transport, page_arr, start_lba, src, BLK_SYNC_POLL_LIMIT)?;
        driver.flush_sync(transport, page_arr, BLK_SYNC_POLL_LIMIT)
    })
    .map_err(|_| BlkError::IoError)?
}

pub const MAX_LIVE_INPUT_DEVICES: usize = 4;

struct LiveInputPool {
    count: usize,
    devices: [Option<BoundVirtioInput>; MAX_LIVE_INPUT_DEVICES],
}

impl LiveInputPool {
    const fn new() -> Self {
        Self {
            count: 0,
            devices: [None, None, None, None],
        }
    }
}

static LIVE_VIRTIO_INPUTS: SpinLock<LiveInputPool> = SpinLock::new(LiveInputPool::new());

pub fn live_bound_input_count() -> usize {
    LIVE_VIRTIO_INPUTS.lock().count
}

/// 同步當前游標基準並輪詢所有已綁定之 VirtIO 鍵盤／滑鼠／平板裝置
#[inline(never)]
pub fn poll_all_live_virtio_inputs<H: ArchHal>(
    current_cursor: (i32, i32),
    out_msgs: &mut [InputEventMsg],
) -> usize {
    let mut pool = LIVE_VIRTIO_INPUTS.lock();
    let count = pool.count;
    let mut total = 0usize;
    let mut cursor = current_cursor;

    for slot in &mut pool.devices[..count] {
        if total >= out_msgs.len() {
            break;
        }
        if let Some(bound) = slot {
            bound.driver.set_cursor_pos(cursor.0, cursor.1);
            let n = poll_bound_virtio_input::<H>(bound, &mut out_msgs[total..]);
            if n > 0 {
                cursor = bound.driver.cursor_pos();
                total += n;
            }
        }
    }
    total
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Step13b2VirtioBusReport {
    pub bound_input_devs: usize,
    pub bound_blk_devs: usize,
    pub blk_capacity_sectors: u64,
    pub bound_gpu_devs: usize,
    pub gpu_dimensions: (u32, u32),
    pub gpu_bind_err: &'static str,
    pub pci_functions_seen: usize,
    pub mmio_magic_slots: usize,
    pub active_virtio_devs: usize,
    pub iommu_dma_authorized: bool,
    pub out_of_bounds_dma_blocked: bool,
}

/// 第 13B-2 步開機實機自檢：探測真實 PCI/MMIO 匯流排，並驗證 VirtIO 4KB DMA 頁於 `IommuDmaGate` 之精準白名單授權與回收
#[inline(never)]
pub fn run_step13b2_virtio_bus_boot_test<H: ArchHal, A: FrameAllocator>(
    handoff: &BootHandOff<'_>,
    alloc: &mut A,
) -> Result<Step13b2VirtioBusReport, &'static str> {
    let mut disc = discover_virtio_transports::<H, A>(handoff, alloc);

    let _b = BOOT_TEST_MUTEX.lock();
    let mut rt = KERNEL_RUNTIME.lock();

    let test_tag: u32 = 0x0001_F012;
    let (dom_id, dom_cap, dma_pa) =
        authorize_virtio_dma_page::<H, A>(&mut rt.cspaces[0], test_tag, alloc)
            .map_err(|_| "authorize_virtio_dma_page failed")?;

    let (auth_ok, oob_blocked) = {
        let mut gate = IOMMU_GATE.lock();
        // 1. 驗證 `VirtioInputDriver` 8-Byte 事件緩衝區 (offset 0x900) 雙向 DMA 獲准
        let ok_in = gate.check_dma_access(test_tag, dma_pa + 0x900, 8, true) == Ok(dma_pa + 0x900);
        // 2. 驗證緊鄰下一頁 (dma_pa + 4096) 之越界 DMA 必被 Default-Deny 閘門攔截
        let blk_oob = matches!(
            gate.check_dma_access(test_tag, dma_pa + PAGE_4K, 8, false),
            Err(IommuError::DefaultDenyBlocked)
        );
        let _ = gate.revoke_domain(&mut rt.cspaces[0], dom_cap, dom_id);
        (ok_in, blk_oob)
    };

    alloc.free_frame_4k(dma_pa);
    if !auth_ok || !oob_blocked {
        return Err("IOMMU VirtIO DMA page whitelist or out-of-bounds check failed");
    }

    let (scr_w, scr_h) = {
        let fbm = FRAMEBUFFER_MGR.lock();
        if fbm.is_mapped() {
            (fbm.info().width, fbm.info().height)
        } else {
            (1024, 768)
        }
    };

    let mut bound_input_devs = 0usize;
    let mut bound_blk_devs = 0usize;
    let mut blk_capacity_sectors = 0u64;
    let mut bound_gpu_devs = 0usize;
    let mut gpu_dimensions = (0u32, 0u32);
    let mut gpu_bind_err: &'static str = "none";
    let mut eff_scr_w = scr_w;
    let mut eff_scr_h = scr_h;
    crate::virtio_gpu::reset_live_virtio_gpu();

    // 先探測並綁定 VIRTIO_DEV_GPU，讓無 UEFI GOP 平台亦能取得真實顯示解析度供滑鼠座標對齊
    for slot in &mut disc.transports[..disc.active_count] {
        if bound_gpu_devs == 0 {
            let is_gpu = slot
                .as_ref()
                .map(|t| t.device_id() == VIRTIO_DEV_GPU)
                .unwrap_or(false);
            if is_gpu {
                if let Some(tr) = slot.take() {
                    match crate::virtio_gpu::bind_live_virtio_gpu::<H, A>(
                        &mut rt.cspaces[0],
                        tr,
                        eff_scr_w,
                        eff_scr_h,
                        alloc,
                    ) {
                        Ok((gw, gh)) => {
                            bound_gpu_devs = 1;
                            gpu_dimensions = (gw, gh);
                            gpu_bind_err = "ok";
                            if eff_scr_w < 64 || eff_scr_h < 64 {
                                eff_scr_w = gw;
                                eff_scr_h = gh;
                            }
                        }
                        Err(e) => {
                            gpu_bind_err = e;
                        }
                    }
                }
            }
        }
    }

    {
        let mut pool = LIVE_VIRTIO_INPUTS.lock();
        let mut blk_slot = LIVE_VIRTIO_BLK.lock();
        pool.count = 0;
        pool.devices = [None, None, None, None];
        *blk_slot = None;

        for slot in &mut disc.transports[..disc.active_count] {
            if let Some(tr) = slot.take() {
                if tr.device_id() == VIRTIO_DEV_INPUT && pool.count < MAX_LIVE_INPUT_DEVICES {
                    if let Ok(b) = bind_virtio_input_device::<H, A>(
                        &mut rt.cspaces[0],
                        tr,
                        eff_scr_w,
                        eff_scr_h,
                        alloc,
                    ) {
                        let idx = pool.count;
                        pool.devices[idx] = Some(b);
                        pool.count = idx + 1;
                        bound_input_devs += 1;
                    }
                } else if tr.device_id() == VIRTIO_DEV_BLK && blk_slot.is_none() {
                    if let Ok(b) = bind_virtio_blk_device::<H, A>(&mut rt.cspaces[0], tr, alloc) {
                        blk_capacity_sectors = b.driver.capacity_sectors();
                        *blk_slot = Some(b);
                        bound_blk_devs = 1;
                    }
                }
            }
        }
    }

    Ok(Step13b2VirtioBusReport {
        bound_input_devs,
        bound_blk_devs,
        blk_capacity_sectors,
        bound_gpu_devs,
        gpu_dimensions,
        gpu_bind_err,
        pci_functions_seen: disc.pci_functions_seen,
        mmio_magic_slots: disc.mmio_magic_slots,
        active_virtio_devs: disc.active_count,
        iommu_dma_authorized: auth_ok,
        out_of_bounds_dma_blocked: oob_blocked,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use kernel_hal::virtio_mmio_pio::{
        host_mock_reset_and_seed_pci, host_mock_write_mmio_u32_at_phys,
    };
    use kernel_hal::{MockHal, PhysAccessStrategy};
    use services_virtio_core::STATUS_DRIVER_OK;

    struct BumpAlloc(PhysAddr);
    impl FrameAllocator for BumpAlloc {
        fn alloc_frame_4k(&mut self) -> Option<PhysAddr> {
            let p = self.0;
            self.0 += PAGE_4K;
            let _ = MockHal::with_phys_frame_mut(p, 12, |b| b.fill(0));
            Some(p)
        }
        fn free_frame_4k(&mut self, _paddr: PhysAddr) {}
    }

    #[test]
    fn verify_step13b2_pci_modern_cap_discovery_iommu_dma_and_input_driver_bind() {
        // 構造模擬 PCI Slot 2: Vendor=0x1AF4, Device=0x1052 (VirtIO-Input Modern), BAR4=0xFEBC_0000 (64-bit)
        let mut cfg = [0u8; 256];
        cfg[0..2].copy_from_slice(&PCI_VENDOR_VIRTIO.to_le_bytes());
        cfg[2..4].copy_from_slice(&0x1052u16.to_le_bytes());
        cfg[6..8].copy_from_slice(&0x0010u16.to_le_bytes()); // Capabilities List bit
        // BAR4 (offset 0x20) = 64-bit Memory BAR @ 0x0000_0000_FEBC_0000
        cfg[0x20..0x24].copy_from_slice(&(0xFEBC_0004u32).to_le_bytes());
        cfg[0x24..0x28].copy_from_slice(&0u32.to_le_bytes());
        cfg[0x34] = 0x40;

        // Cap 1 @ 0x40: COMMON_CFG (type=1, bar=4, off=0x0000, len=0x1000) -> next 0x50
        cfg[0x40..0x44].copy_from_slice(&[0x09, 0x50, 16, VIRTIO_PCI_CAP_COMMON_CFG]);
        cfg[0x44] = 4;
        cfg[0x48..0x4C].copy_from_slice(&0x0000u32.to_le_bytes());
        cfg[0x4C..0x50].copy_from_slice(&0x1000u32.to_le_bytes());

        // Cap 2 @ 0x50: NOTIFY_CFG (type=2, bar=4, off=0x3000, len=0x1000, mult=4) -> next 0x64
        cfg[0x50..0x54].copy_from_slice(&[0x09, 0x64, 20, VIRTIO_PCI_CAP_NOTIFY_CFG]);
        cfg[0x54] = 4;
        cfg[0x58..0x5C].copy_from_slice(&0x3000u32.to_le_bytes());
        cfg[0x5C..0x60].copy_from_slice(&0x1000u32.to_le_bytes());
        cfg[0x60..0x64].copy_from_slice(&4u32.to_le_bytes());

        // Cap 3 @ 0x64: ISR_CFG (type=3, bar=4, off=0x1000, len=0x1000) -> next 0x00
        cfg[0x64..0x68].copy_from_slice(&[0x09, 0x00, 16, VIRTIO_PCI_CAP_ISR_CFG]);
        cfg[0x68] = 4;
        cfg[0x6C..0x70].copy_from_slice(&0x1000u32.to_le_bytes());
        cfg[0x70..0x74].copy_from_slice(&0x1000u32.to_le_bytes());

        host_mock_reset_and_seed_pci(2, &cfg);
        // CommonCfg @ 0xFEBC_0000: queue_size (offset 0x18) = 32, VIRTIO_F_VERSION_1 (feature hi @ 0x04 = 1)
        host_mock_write_mmio_u32_at_phys(0xFEBC_0004, 1);
        host_mock_write_mmio_u32_at_phys(0xFEBC_0018, 32);

        let mut alloc = BumpAlloc(0x01C0_0000);
        let handoff = BootHandOff {
            phys_strategy: PhysAccessStrategy::LinearHhdm { base_offset: 0 },
            memory_map: &[],
            framebuffer: None,
            acpi_rsdp_phys: None,
            dtb_phys: None,
            font_modules: &[],
        };

        let mut disc = discover_virtio_transports::<MockHal, _>(&handoff, &mut alloc);
        assert_eq!(disc.pci_functions_seen, 1);
        assert_eq!(disc.active_count, 1);

        let transport = disc.transports[0].take().unwrap();
        assert_eq!(transport.device_id(), VIRTIO_DEV_INPUT);

        // 透過 IOMMU_GATE 授權真實 4KB DMA 頁並綁定 VirtioInputDriver
        let _b = BOOT_TEST_MUTEX.lock();
        let mut rt = KERNEL_RUNTIME.lock();
        rt.reset();
        IOMMU_GATE.lock().reset();

        let mut bound = bind_virtio_input_device::<MockHal, _>(
            &mut rt.cspaces[0],
            transport,
            1024,
            768,
            &mut alloc,
        )
        .unwrap();
        assert_ne!(bound.transport.read_status() & STATUS_DRIVER_OK, 0);
        let mut msgs = [InputEventMsg::PointerMove { x: 0, y: 0 }; 4];
        assert_eq!(poll_bound_virtio_input::<MockHal>(&mut bound, &mut msgs), 0);
        release_bound_virtio_input(&mut rt.cspaces[0], bound, &mut alloc);
    }
}
