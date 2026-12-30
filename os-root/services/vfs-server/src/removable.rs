// services/vfs-server/src/removable.rs
//! 階段 X3-D 批 D1：原生軟碟（FDC 82077AA / FAT12）、SD 卡（SDHCI / FAT32）、
//! 光碟（ATAPI / ISO 9660 + Joliet）驅動與 `/Volumes` 動態掛載管理（100% 零 `unsafe`）。

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

pub const FLOPPY_SECTOR_BYTES: usize = 512;
pub const SD_SECTOR_BYTES: usize = 512;
pub const OPTICAL_BLOCK_BYTES: usize = 2048;
pub const FLOPPY_144MB_SECTORS: usize = 2880; // 80 * 2 * 18 * 512 = 1,474,560 bytes

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RemovableSlot {
    FloppyA = 0,
    FloppyB = 1,
    SdCard0 = 2,
    Optical0 = 3,
}

impl RemovableSlot {
    pub const ALL: [Self; 4] = [
        Self::FloppyA,
        Self::FloppyB,
        Self::SdCard0,
        Self::Optical0,
    ];

    #[inline]
    pub const fn index(self) -> usize {
        self as usize
    }

    #[inline]
    pub const fn mount_name(self) -> &'static str {
        match self {
            Self::FloppyA => "FloppyA",
            Self::FloppyB => "FloppyB",
            Self::SdCard0 => "SD0",
            Self::Optical0 => "Optical0",
        }
    }

    #[inline]
    pub const fn mount_path(self) -> &'static str {
        match self {
            Self::FloppyA => "/Volumes/FloppyA",
            Self::FloppyB => "/Volumes/FloppyB",
            Self::SdCard0 => "/Volumes/SD0",
            Self::Optical0 => "/Volumes/Optical0",
        }
    }

    /// Win32 轉譯層固定磁碟機代號（軟碟強制識別為 `A:` 與 `B:`，光碟 `D:`，SD 卡 `E:`）
    #[inline]
    pub const fn win32_drive_letter(self) -> char {
        match self {
            Self::FloppyA => 'A',
            Self::FloppyB => 'B',
            Self::Optical0 => 'D',
            Self::SdCard0 => 'E',
        }
    }

    #[inline]
    pub const fn from_win32_drive_letter(ch: char) -> Option<Self> {
        match ch.to_ascii_uppercase() {
            'A' => Some(Self::FloppyA),
            'B' => Some(Self::FloppyB),
            'D' => Some(Self::Optical0),
            'E' => Some(Self::SdCard0),
            _ => None,
        }
    }

    #[inline]
    pub const fn from_mount_name(name: &str) -> Option<Self> {
        if eq_ignore_ascii(name, "FloppyA") {
            Some(Self::FloppyA)
        } else if eq_ignore_ascii(name, "FloppyB") {
            Some(Self::FloppyB)
        } else if eq_ignore_ascii(name, "SD0") {
            Some(Self::SdCard0)
        } else if eq_ignore_ascii(name, "Optical0") {
            Some(Self::Optical0)
        } else {
            None
        }
    }

    #[inline]
    pub const fn media_kind(self) -> RemovableMediaKind {
        match self {
            Self::FloppyA | Self::FloppyB => RemovableMediaKind::FloppyDisk,
            Self::SdCard0 => RemovableMediaKind::SdMmcCard,
            Self::Optical0 => RemovableMediaKind::OpticalDisc,
        }
    }
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RemovableMediaKind {
    FloppyDisk = 0,
    SdMmcCard = 1,
    OpticalDisc = 2,
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RemovableFsKind {
    Fat12 = 0,
    Fat32 = 1,
    Iso9660 = 2,
    Iso9660Joliet = 3,
}

impl RemovableFsKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Fat12 => "FAT12",
            Self::Fat32 => "FAT32",
            Self::Iso9660 => "ISO 9660",
            Self::Iso9660Joliet => "ISO 9660 (Joliet)",
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RemovableError {
    NoMedia,
    BusyLocked,
    WriteProtected,
    ReadOnlyFilesystem,
    OutOfBounds,
    InvalidPath,
    NotFound,
    AlreadyExists,
    NotADirectory,
    IsADirectory,
    DirectoryNotEmpty,
    NoSpace,
    UnsupportedFormat,
    CorruptFilesystem,
    ControllerFault,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemovableEntry {
    pub name: String,
    pub is_dir: bool,
    pub size_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountedVolumeInfo {
    pub slot: RemovableSlot,
    pub fs_kind: RemovableFsKind,
    pub label: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub read_only: bool,
    pub tray_locked: bool,
}

#[inline]
const fn eq_ignore_ascii(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut i = 0usize;
    while i < ab.len() {
        if !ab[i].eq_ignore_ascii_case(&bb[i]) {
            return false;
        }
        i += 1;
    }
    true
}

// ============================================================================
// 1. Intel 82077AA 軟碟控制器（FDC）雙槽驅動狀態機（A: = Drive 0, B: = Drive 1）
// ============================================================================

pub const FDC_PORT_DOR: u16 = 0x3F2;
pub const FDC_PORT_MSR: u16 = 0x3F4;
pub const FDC_PORT_FIFO: u16 = 0x3F5;
pub const FDC_PORT_DIR: u16 = 0x3F7;
pub const FDC_PORT_CCR: u16 = 0x3F7;

pub const FDC_CMD_SPECIFY: u8 = 0x03;
pub const FDC_CMD_SENSE_DRIVE_STATUS: u8 = 0x04;
pub const FDC_CMD_WRITE_DATA: u8 = 0xC5;
pub const FDC_CMD_READ_DATA: u8 = 0xE6;
pub const FDC_CMD_RECALIBRATE: u8 = 0x07;
pub const FDC_CMD_SENSE_INTERRUPT: u8 = 0x08;
pub const FDC_CMD_SEEK: u8 = 0x0F;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FloppyGeometry {
    pub cylinders: u8,
    pub heads: u8,
    pub sectors_per_track: u8,
}

impl FloppyGeometry {
    pub const DD_720KB: Self = Self { cylinders: 80, heads: 2, sectors_per_track: 9 };
    pub const HD_144MB: Self = Self { cylinders: 80, heads: 2, sectors_per_track: 18 };
    pub const ED_288MB: Self = Self { cylinders: 80, heads: 2, sectors_per_track: 36 };

    pub const fn for_total_sectors(sectors: usize) -> Option<Self> {
        match sectors {
            1440 => Some(Self::DD_720KB),
            2880 => Some(Self::HD_144MB),
            5760 => Some(Self::ED_288MB),
            _ => None,
        }
    }

    pub const fn total_sectors(self) -> u32 {
        (self.cylinders as u32) * (self.heads as u32) * (self.sectors_per_track as u32)
    }

    /// LBA 轉標準軟碟 `(cylinder, head, sector_1_based)`
    pub const fn lba_to_chs(self, lba: u32) -> Option<(u8, u8, u8)> {
        if lba >= self.total_sectors() {
            return None;
        }
        let spt = self.sectors_per_track as u32;
        let heads = self.heads as u32;
        let sector = ((lba % spt) + 1) as u8;
        let temp = lba / spt;
        let head = (temp % heads) as u8;
        let cyl = (temp / heads) as u8;
        Some((cyl, head, sector))
    }
}

#[derive(Clone, Debug)]
struct FloppyDriveUnit {
    present: bool,
    write_protected: bool,
    motor_on: bool,
    current_cylinder: u8,
    media_changed: bool,
    geometry: FloppyGeometry,
    media: Vec<u8>,
}

impl FloppyDriveUnit {
    const fn empty() -> Self {
        Self {
            present: false,
            write_protected: false,
            motor_on: false,
            current_cylinder: 0,
            media_changed: false,
            geometry: FloppyGeometry::HD_144MB,
            media: Vec::new(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Fdc82077Driver {
    dor_reg: u8,
    ccr_rate: u8,
    drives: [FloppyDriveUnit; 2],
    last_fifo_cmd: [u8; 9],
    last_fifo_len: usize,
}

impl Default for Fdc82077Driver {
    fn default() -> Self {
        Self::new()
    }
}

impl Fdc82077Driver {
    pub const fn new() -> Self {
        Self {
            dor_reg: 0x0C, //IRQ/DMA enable + Reset deasserted
            ccr_rate: 0x00, // 500 kbps (1.44MB HD)
            drives: [FloppyDriveUnit::empty(), FloppyDriveUnit::empty()],
            last_fifo_cmd: [0; 9],
            last_fifo_len: 0,
        }
    }

    pub fn insert_disk(
        &mut self,
        drive_idx: usize,
        image: Vec<u8>,
        write_protected: bool,
    ) -> Result<FloppyGeometry, RemovableError> {
        if drive_idx >= 2 || image.len() % FLOPPY_SECTOR_BYTES != 0 {
            return Err(RemovableError::UnsupportedFormat);
        }
        let sectors = image.len() / FLOPPY_SECTOR_BYTES;
        let geom = FloppyGeometry::for_total_sectors(sectors).unwrap_or(FloppyGeometry {
            cylinders: 80,
            heads: 2,
            sectors_per_track: 18,
        });
        let unit = &mut self.drives[drive_idx];
        unit.present = true;
        unit.write_protected = write_protected;
        unit.current_cylinder = 0;
        unit.media_changed = true;
        unit.geometry = geom;
        unit.media = image;
        self.ccr_rate = if geom == FloppyGeometry::DD_720KB { 0x02 } else { 0x00 };
        Ok(geom)
    }

    pub fn eject_disk(&mut self, drive_idx: usize) -> Option<Vec<u8>> {
        if drive_idx >= 2 || !self.drives[drive_idx].present {
            return None;
        }
        self.set_motor(drive_idx, false);
        let unit = &mut self.drives[drive_idx];
        unit.present = false;
        unit.media_changed = true;
        Some(core::mem::take(&mut unit.media))
    }

    pub fn is_present(&self, drive_idx: usize) -> bool {
        drive_idx < 2 && self.drives[drive_idx].present
    }

    pub fn is_motor_on(&self, drive_idx: usize) -> bool {
        drive_idx < 2 && self.drives[drive_idx].motor_on
    }

    pub fn dor_register(&self) -> u8 {
        self.dor_reg
    }

    pub fn last_command_packet(&self) -> &[u8] {
        &self.last_fifo_cmd[..self.last_fifo_len]
    }

    pub fn set_motor(&mut self, drive_idx: usize, on: bool) {
        if drive_idx >= 2 {
            return;
        }
        self.drives[drive_idx].motor_on = on;
        let motor_bit = 1u8 << (4 + drive_idx);
        self.dor_reg = (self.dor_reg & !0x03) | (drive_idx as u8 & 0x01);
        if on {
            self.dor_reg |= motor_bit;
        } else {
            self.dor_reg &= !motor_bit;
        }
    }

    pub fn build_rw_fifo_packet(
        write: bool,
        drive_idx: u8,
        cyl: u8,
        head: u8,
        sector: u8,
        spt: u8,
    ) -> [u8; 9] {
        [
            if write { FDC_CMD_WRITE_DATA } else { FDC_CMD_READ_DATA },
            ((head & 1) << 2) | (drive_idx & 0x03),
            cyl,
            head,
            sector,
            0x02, // N = 2 (512 bytes/sector)
            spt,
            0x1B, // GPL 3.5"
            0xFF, // DTL
        ]
    }

    pub fn read_sector(&mut self, drive_idx: usize, lba: u32, dst: &mut [u8; 512]) -> Result<(), RemovableError> {
        if drive_idx >= 2 || !self.drives[drive_idx].present {
            return Err(RemovableError::NoMedia);
        }
        self.set_motor(drive_idx, true);
        let geom = self.drives[drive_idx].geometry;
        if let Some((c, h, s)) = geom.lba_to_chs(lba) {
            self.drives[drive_idx].current_cylinder = c;
            self.drives[drive_idx].media_changed = false;
            self.last_fifo_cmd = Self::build_rw_fifo_packet(
                false,
                drive_idx as u8,
                c,
                h,
                s,
                geom.sectors_per_track,
            );
            self.last_fifo_len = 9;
        }
        let off = (lba as usize).saturating_mul(FLOPPY_SECTOR_BYTES);
        let slice = self.drives[drive_idx]
            .media
            .get(off..off + FLOPPY_SECTOR_BYTES)
            .ok_or(RemovableError::OutOfBounds)?;
        dst.copy_from_slice(slice);
        Ok(())
    }

    pub fn write_sector(&mut self, drive_idx: usize, lba: u32, src: &[u8; 512]) -> Result<(), RemovableError> {
        if drive_idx >= 2 || !self.drives[drive_idx].present {
            return Err(RemovableError::NoMedia);
        }
        if self.drives[drive_idx].write_protected {
            return Err(RemovableError::WriteProtected);
        }
        self.set_motor(drive_idx, true);
        let geom = self.drives[drive_idx].geometry;
        if let Some((c, h, s)) = geom.lba_to_chs(lba) {
            self.drives[drive_idx].current_cylinder = c;
            self.drives[drive_idx].media_changed = false;
            self.last_fifo_cmd = Self::build_rw_fifo_packet(
                true,
                drive_idx as u8,
                c,
                h,
                s,
                geom.sectors_per_track,
            );
            self.last_fifo_len = 9;
        }
        let off = (lba as usize).saturating_mul(FLOPPY_SECTOR_BYTES);
        let slice = self.drives[drive_idx]
            .media
            .get_mut(off..off + FLOPPY_SECTOR_BYTES)
            .ok_or(RemovableError::OutOfBounds)?;
        slice.copy_from_slice(src);
        Ok(())
    }
}

// ============================================================================
// 2. SDHCI / MMC 記憶卡控制器驅動狀態機
// ============================================================================

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SdCardBusState {
    Empty = 0,
    Idle = 1,
    Ready = 2,
    Standby = 3,
    Transfer = 4,
}

#[derive(Clone, Debug)]
pub struct SdhciMmcDriver {
    state: SdCardBusState,
    high_capacity_sdhc: bool,
    rca: u16,
    write_protect_pin: bool,
    last_cmd_index: u8,
    insert_generation: u32,
    media: Vec<u8>,
}

impl Default for SdhciMmcDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl SdhciMmcDriver {
    pub const fn new() -> Self {
        Self {
            state: SdCardBusState::Empty,
            high_capacity_sdhc: false,
            rca: 0,
            write_protect_pin: false,
            last_cmd_index: 0,
            insert_generation: 0,
            media: Vec::new(),
        }
    }

    pub fn insert_and_init_card(&mut self, image: Vec<u8>, write_protect_pin: bool) -> Result<(), RemovableError> {
        if image.is_empty() || image.len() % SD_SECTOR_BYTES != 0 {
            return Err(RemovableError::UnsupportedFormat);
        }
        // CMD0 -> CMD8 -> ACMD41 -> CMD2 -> CMD3 -> CMD7 標準初始化序列
        self.state = SdCardBusState::Idle;
        self.last_cmd_index = 0; // CMD0 GO_IDLE_STATE
        self.last_cmd_index = 8; // CMD8 SEND_IF_COND (2.7-3.6V, 0x1AA)
        self.high_capacity_sdhc = image.len() >= 4 * 1024 * 1024;
        self.last_cmd_index = 41; // ACMD41 SD_SEND_OP_COND
        self.state = SdCardBusState::Ready;
        self.last_cmd_index = 2; // CMD2 ALL_SEND_CID
        self.rca = 0x4567;
        self.last_cmd_index = 3; // CMD3 SEND_RELATIVE_ADDR
        self.state = SdCardBusState::Standby;
        self.last_cmd_index = 7; // CMD7 SELECT_CARD
        self.state = SdCardBusState::Transfer;
        self.write_protect_pin = write_protect_pin;
        self.insert_generation = self.insert_generation.wrapping_add(1);
        self.media = image;
        Ok(())
    }

    pub fn remove_card(&mut self) -> Option<Vec<u8>> {
        if self.state == SdCardBusState::Empty {
            return None;
        }
        self.state = SdCardBusState::Empty;
        self.rca = 0;
        Some(core::mem::take(&mut self.media))
    }

    pub const fn bus_state(&self) -> SdCardBusState {
        self.state
    }

    pub const fn is_sdhc(&self) -> bool {
        self.high_capacity_sdhc
    }

    pub const fn last_cmd(&self) -> u8 {
        self.last_cmd_index
    }

    pub fn capacity_sectors(&self) -> u64 {
        (self.media.len() / SD_SECTOR_BYTES) as u64
    }

    pub fn read_sector(&mut self, lba: u32, dst: &mut [u8; 512]) -> Result<(), RemovableError> {
        if self.state != SdCardBusState::Transfer {
            return Err(RemovableError::NoMedia);
        }
        self.last_cmd_index = 17; // CMD17 READ_SINGLE_BLOCK
        let off = (lba as usize).saturating_mul(SD_SECTOR_BYTES);
        let slice = self
            .media
            .get(off..off + SD_SECTOR_BYTES)
            .ok_or(RemovableError::OutOfBounds)?;
        dst.copy_from_slice(slice);
        Ok(())
    }

    pub fn write_sector(&mut self, lba: u32, src: &[u8; 512]) -> Result<(), RemovableError> {
        if self.state != SdCardBusState::Transfer {
            return Err(RemovableError::NoMedia);
        }
        if self.write_protect_pin {
            return Err(RemovableError::WriteProtected);
        }
        self.last_cmd_index = 24; // CMD24 WRITE_BLOCK
        let off = (lba as usize).saturating_mul(SD_SECTOR_BYTES);
        let slice = self
            .media
            .get_mut(off..off + SD_SECTOR_BYTES)
            .ok_or(RemovableError::OutOfBounds)?;
        slice.copy_from_slice(src);
        Ok(())
    }
}

// ============================================================================
// 3. ATAPI / SCSI Packet 光碟機驅動（READ(12) + START STOP UNIT 退片指令）
// ============================================================================

pub const ATAPI_OP_TEST_UNIT_READY: u8 = 0x00;
pub const ATAPI_OP_INQUIRY: u8 = 0x12;
pub const ATAPI_OP_START_STOP_UNIT: u8 = 0x1B;
pub const ATAPI_OP_PREVENT_ALLOW_REMOVAL: u8 = 0x1E;
pub const ATAPI_OP_READ_CAPACITY_10: u8 = 0x25;
pub const ATAPI_OP_READ_12: u8 = 0xA8;

#[derive(Clone, Debug)]
pub struct AtapiOpticalDriver {
    disc_present: bool,
    tray_open: bool,
    removal_locked: bool,
    last_cdb: [u8; 12],
    disc_image: Vec<u8>,
}

impl Default for AtapiOpticalDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl AtapiOpticalDriver {
    pub const fn new() -> Self {
        Self {
            disc_present: false,
            tray_open: false,
            removal_locked: false,
            last_cdb: [0; 12],
            disc_image: Vec::new(),
        }
    }

    pub fn load_disc(&mut self, image: Vec<u8>) -> Result<(), RemovableError> {
        if image.is_empty() || image.len() % OPTICAL_BLOCK_BYTES != 0 {
            return Err(RemovableError::UnsupportedFormat);
        }
        self.disc_present = true;
        self.tray_open = false;
        self.disc_image = image;
        Ok(())
    }

    pub const fn is_disc_present(&self) -> bool {
        self.disc_present
    }

    pub const fn is_tray_open(&self) -> bool {
        self.tray_open
    }

    pub const fn is_removal_locked(&self) -> bool {
        self.removal_locked
    }

    pub const fn last_cdb(&self) -> &[u8; 12] {
        &self.last_cdb
    }

    pub fn capacity_blocks_2048(&self) -> u32 {
        (self.disc_image.len() / OPTICAL_BLOCK_BYTES) as u32
    }

    pub fn set_removal_lock(&mut self, locked: bool) {
        self.removal_locked = locked;
        let mut cdb = [0u8; 12];
        cdb[0] = ATAPI_OP_PREVENT_ALLOW_REMOVAL;
        cdb[4] = if locked { 0x01 } else { 0x00 };
        self.last_cdb = cdb;
    }

    /// 發送 ATAPI `START STOP UNIT (0x1B, LoEj=1, Start=0)` 硬件退片指令
    pub fn eject_tray(&mut self) -> Result<Vec<u8>, RemovableError> {
        if self.removal_locked {
            return Err(RemovableError::BusyLocked);
        }
        let mut cdb = [0u8; 12];
        cdb[0] = ATAPI_OP_START_STOP_UNIT;
        cdb[4] = 0x02; // LoEj = 1, Start = 0 (Eject disc)
        self.last_cdb = cdb;
        self.tray_open = true;
        self.disc_present = false;
        Ok(core::mem::take(&mut self.disc_image))
    }

    pub fn read_block_2048(&mut self, lba_2048: u32, dst: &mut [u8; 2048]) -> Result<(), RemovableError> {
        if !self.disc_present {
            return Err(RemovableError::NoMedia);
        }
        let mut cdb = [0u8; 12];
        cdb[0] = ATAPI_OP_READ_12;
        cdb[2..6].copy_from_slice(&lba_2048.to_be_bytes());
        cdb[6..10].copy_from_slice(&1u32.to_be_bytes());
        self.last_cdb = cdb;

        let off = (lba_2048 as usize).saturating_mul(OPTICAL_BLOCK_BYTES);
        let slice = self
            .disc_image
            .get(off..off + OPTICAL_BLOCK_BYTES)
            .ok_or(RemovableError::OutOfBounds)?;
        dst.copy_from_slice(slice);
        Ok(())
    }

    pub fn read_sector_512(&mut self, lba_512: u32, dst: &mut [u8; 512]) -> Result<(), RemovableError> {
        let mut blk = [0u8; 2048];
        self.read_block_2048(lba_512 / 4, &mut blk)?;
        let sub = ((lba_512 % 4) as usize) * 512;
        dst.copy_from_slice(&blk[sub..sub + 512]);
        Ok(())
    }
}

// ============================================================================
// 4. FAT12 / FAT32 共用目錄與 VFAT 長檔名（UCS-2 LFN）工具
// ============================================================================

#[derive(Clone, Debug)]
struct FatDirRecord {
    name: String,
    short_raw: [u8; 11],
    is_dir: bool,
    first_cluster: u32,
    size_bytes: u32,
    entry_index: usize,
    lfn_start_index: usize,
}

fn split_rel_path(path: &str) -> Result<Vec<&str>, RemovableError> {
    let mut out = Vec::new();
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(RemovableError::InvalidPath);
        }
        out.push(seg);
    }
    Ok(out)
}

fn lfn_checksum(short11: &[u8; 11]) -> u8 {
    let mut sum = 0u8;
    for &b in short11 {
        sum = ((sum & 1) << 7).wrapping_add(sum >> 1).wrapping_add(b);
    }
    sum
}

fn decode_short_83(raw: &[u8; 11], nt_case: u8) -> String {
    let mut first = raw[0];
    if first == 0x05 {
        first = 0xE5;
    }
    let mut base_bytes = [0u8; 8];
    base_bytes[0] = first;
    base_bytes[1..8].copy_from_slice(&raw[1..8]);

    let mut base_len = 8usize;
    while base_len > 0 && base_bytes[base_len - 1] == b' ' {
        base_len -= 1;
    }
    let mut ext_len = 3usize;
    while ext_len > 0 && raw[8 + ext_len - 1] == b' ' {
        ext_len -= 1;
    }

    let base_lower = (nt_case & 0x08) != 0;
    let ext_lower = (nt_case & 0x10) != 0;
    let mut out = String::with_capacity(base_len + ext_len + 1);
    for &b in &base_bytes[..base_len] {
        let ch = if base_lower { (b as char).to_ascii_lowercase() } else { b as char };
        out.push(ch);
    }
    if ext_len > 0 {
        out.push('.');
        for &b in &raw[8..8 + ext_len] {
            let ch = if ext_lower { (b as char).to_ascii_lowercase() } else { b as char };
            out.push(ch);
        }
    }
    out
}

fn extract_lfn_utf16_slot(rec: &[u8; 32], out: &mut [u16; 13]) -> usize {
    const OFFSETS: [usize; 13] = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
    let mut count = 0usize;
    for &off in &OFFSETS {
        let u = u16::from_le_bytes([rec[off], rec[off + 1]]);
        if u == 0x0000 || u == 0xFFFF {
            break;
        }
        out[count] = u;
        count += 1;
    }
    count
}

fn parse_fat_dir_bytes(dir_bytes: &[u8]) -> Vec<FatDirRecord> {
    let mut out = Vec::new();
    let mut lfn_parts: Vec<(u8, [u16; 13], usize)> = Vec::new();
    let mut lfn_start: Option<usize> = None;

    let total_entries = dir_bytes.len() / 32;
    for idx in 0..total_entries {
        let off = idx * 32;
        let Some(slice) = dir_bytes.get(off..off + 32) else {
            break;
        };
        let mut rec = [0u8; 32];
        rec.copy_from_slice(slice);

        if rec[0] == 0x00 {
            break;
        }
        if rec[0] == 0xE5 {
            lfn_parts.clear();
            lfn_start = None;
            continue;
        }
        let attr = rec[11];
        if attr == 0x0F {
            if (rec[0] & 0x40) != 0 || lfn_start.is_none() {
                lfn_parts.clear();
                lfn_start = Some(idx);
            }
            let mut units = [0u16; 13];
            let len = extract_lfn_utf16_slot(&rec, &mut units);
            lfn_parts.push((rec[0] & 0x1F, units, len));
            continue;
        }
        if (attr & 0x08) != 0 {
            lfn_parts.clear();
            lfn_start = None;
            continue;
        }

        let mut short_raw = [0u8; 11];
        short_raw.copy_from_slice(&rec[0..11]);
        let short_name = decode_short_83(&short_raw, rec[12]);

        let name = if !lfn_parts.is_empty() {
            lfn_parts.sort_by_key(|p| p.0);
            let mut u16_all = Vec::with_capacity(lfn_parts.len() * 13);
            for &(_, units, ulen) in &lfn_parts {
                u16_all.extend_from_slice(&units[..ulen]);
            }
            let mut s = String::new();
            for ch_res in core::char::decode_utf16(u16_all.into_iter()) {
                s.push(ch_res.unwrap_or('\u{FFFD}'));
            }
            if s.is_empty() { short_name } else { s }
        } else {
            short_name
        };

        let start_idx = lfn_start.unwrap_or(idx);
        lfn_parts.clear();
        lfn_start = None;

        if name == "." || name == ".." || name.is_empty() {
            continue;
        }

        let hi = u16::from_le_bytes([rec[20], rec[21]]) as u32;
        let lo = u16::from_le_bytes([rec[26], rec[27]]) as u32;
        let first_cluster = (hi << 16) | lo;
        let size_bytes = u32::from_le_bytes([rec[28], rec[29], rec[30], rec[31]]);
        out.push(FatDirRecord {
            name,
            short_raw,
            is_dir: (attr & 0x10) != 0,
            first_cluster,
            size_bytes,
            entry_index: idx,
            lfn_start_index: start_idx,
        });
    }
    out
}

fn make_short_83_and_needs_lfn(name: &str, existing: &[FatDirRecord]) -> ([u8; 11], bool) {
    let trimmed = name.trim();
    let is_pure_ascii = trimmed.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'$' | b'~')
    });
    let dot_count = trimmed.bytes().filter(|&b| b == b'.').count();
    if is_pure_ascii && dot_count <= 1 && !trimmed.starts_with('.') {
        let (base, ext) = match trimmed.split_once('.') {
            Some((b, e)) => (b, e),
            None => (trimmed, ""),
        };
        if !base.is_empty() && base.len() <= 8 && ext.len() <= 3 {
            let mut raw = [b' '; 11];
            for (i, b) in base.bytes().enumerate() {
                raw[i] = b.to_ascii_uppercase();
            }
            for (i, b) in ext.bytes().enumerate() {
                raw[8 + i] = b.to_ascii_uppercase();
            }
            let exact_upper = trimmed.bytes().all(|b| !b.is_ascii_lowercase());
            if !existing.iter().any(|e| &e.short_raw == &raw) {
                return (raw, !exact_upper);
            }
        }
    }

    // 生成無碰撞 `XXXXXX~N.EXT` 短檔名並啟用 VFAT LFN
    let (base_part, ext_part) = match trimmed.rsplit_once('.') {
        Some((b, e)) if !b.is_empty() => (b, e),
        _ => (trimmed, ""),
    };
    let mut clean_base = Vec::with_capacity(6);
    for ch in base_part.chars() {
        if clean_base.len() >= 6 {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            clean_base.push((ch as u8).to_ascii_uppercase());
        } else if ch != ' ' && ch != '.' {
            clean_base.push(b'_');
        }
    }
    if clean_base.is_empty() {
        clean_base.extend_from_slice(b"LIBFIL");
    }
    let mut clean_ext = [b' '; 3];
    let mut ei = 0usize;
    for ch in ext_part.chars() {
        if ei >= 3 {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            clean_ext[ei] = (ch as u8).to_ascii_uppercase();
            ei += 1;
        }
    }

    for seq in 1u8..=99 {
        let mut raw = [b' '; 11];
        raw[8..11].copy_from_slice(&clean_ext);
        if seq < 10 {
            let blen = clean_base.len().min(6);
            raw[..blen].copy_from_slice(&clean_base[..blen]);
            raw[blen] = b'~';
            raw[blen + 1] = b'0' + seq;
        } else {
            let blen = clean_base.len().min(5);
            raw[..blen].copy_from_slice(&clean_base[..blen]);
            raw[blen] = b'~';
            raw[blen + 1] = b'0' + (seq / 10);
            raw[blen + 2] = b'0' + (seq % 10);
        }
        if !existing.iter().any(|e| &e.short_raw == &raw) {
            return (raw, true);
        }
    }
    (*b"LIBERATEBIN", true)
}

fn build_fat_dirent_records(
    name: &str,
    is_dir: bool,
    first_cluster: u32,
    size_bytes: u32,
    is_fat32: bool,
    existing: &[FatDirRecord],
) -> Vec<[u8; 32]> {
    let (short11, needs_lfn) = make_short_83_and_needs_lfn(name, existing);
    let mut recs = Vec::new();

    if needs_lfn {
        let mut utf16: Vec<u16> = name.encode_utf16().collect();
        if utf16.len() > 255 {
            utf16.truncate(255);
        }
        let chunks = (utf16.len() + 12) / 13;
        let csum = lfn_checksum(&short11);
        const OFFSETS: [usize; 13] = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
        for rev_i in (0..chunks).rev() {
            let mut lrec = [0xFFu8; 32];
            let mut ord = (rev_i + 1) as u8;
            if rev_i + 1 == chunks {
                ord |= 0x40;
            }
            lrec[0] = ord;
            lrec[11] = 0x0F;
            lrec[12] = 0x00;
            lrec[13] = csum;
            lrec[26] = 0x00;
            lrec[27] = 0x00;

            let base_u = rev_i * 13;
            for k in 0..13 {
                let val = if base_u + k < utf16.len() {
                    utf16[base_u + k]
                } else if base_u + k == utf16.len() {
                    0x0000
                } else {
                    0xFFFF
                };
                let b = val.to_le_bytes();
                lrec[OFFSETS[k]] = b[0];
                lrec[OFFSETS[k] + 1] = b[1];
            }
            recs.push(lrec);
        }
    }

    let mut srec = [0u8; 32];
    srec[0..11].copy_from_slice(&short11);
    srec[11] = if is_dir { 0x10 } else { 0x20 };
    if is_fat32 {
        let hi = ((first_cluster >> 16) as u16).to_le_bytes();
        srec[20] = hi[0];
        srec[21] = hi[1];
    }
    let lo = ((first_cluster & 0xFFFF) as u16).to_le_bytes();
    srec[26] = lo[0];
    srec[27] = lo[1];
    let sz = if is_dir { 0u32 } else { size_bytes };
    srec[28..32].copy_from_slice(&sz.to_le_bytes());
    recs.push(srec);
    recs
}

fn find_free_dirent_run(dir_bytes: &[u8], needed_slots: usize) -> Option<usize> {
    let total = dir_bytes.len() / 32;
    let mut run_start = 0usize;
    let mut run_len = 0usize;
    for idx in 0..total {
        let b0 = dir_bytes[idx * 32];
        if b0 == 0x00 {
            if run_len == 0 {
                run_start = idx;
            }
            if total - run_start >= needed_slots {
                return Some(run_start);
            }
            return None;
        } else if b0 == 0xE5 {
            if run_len == 0 {
                run_start = idx;
            }
            run_len += 1;
            if run_len >= needed_slots {
                return Some(run_start);
            }
        } else {
            run_len = 0;
        }
    }
    None
}

fn match_record_name<'a>(records: &'a [FatDirRecord], target: &str) -> Option<&'a FatDirRecord> {
    records.iter().find(|r| r.name.eq_ignore_ascii_case(target) || r.name == target)
}

// ============================================================================
// 5. FAT12 軟碟檔案系統（支援 720KB / 1.44MB / 2.88MB 讀寫與格式化）
// ============================================================================

#[derive(Clone, Debug)]
pub struct Fat12Volume {
    image: Vec<u8>,
    write_protected: bool,
    dirty: bool,
    sec_per_clus: u32,
    rsvd_sec: u32,
    num_fats: u32,
    root_entries: u32,
    fat_secs: u32,
    first_root_sec: u32,
    pub root_dir_secs: u32,
    first_data_sec: u32,
    max_cluster: u32,
    label: String,
}

impl Fat12Volume {
    /// 建立並格式化標準 FAT12 軟碟映像（預設 2,880 扇區 = 1.44 MiB）
    pub fn format_image(total_sectors: usize, volume_label: &str) -> Vec<u8> {
        let sectors = total_sectors.max(64);
        let mut img = vec![0u8; sectors * 512];
        let root_entries: u16 = if sectors >= 2880 { 224 } else { 112 };
        let root_secs = ((root_entries as usize * 32) + 511) / 512;
        let data_est = sectors.saturating_sub(1 + root_secs);
        let fat_bytes = ((data_est + 2) * 3 + 1) / 2;
        let fat_secs = ((fat_bytes + 511) / 512).max(1) as u16;

        img[0..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
        img[3..11].copy_from_slice(b"LIBERATE");
        img[11..13].copy_from_slice(&512u16.to_le_bytes());
        img[13] = 1; // 1 sector per cluster
        img[14..16].copy_from_slice(&1u16.to_le_bytes()); // 1 reserved sector
        img[16] = 2; // 2 FAT copies
        img[17..19].copy_from_slice(&root_entries.to_le_bytes());
        if sectors <= 0xFFFF {
            img[19..21].copy_from_slice(&(sectors as u16).to_le_bytes());
        } else {
            img[32..36].copy_from_slice(&(sectors as u32).to_le_bytes());
        }
        img[21] = 0xF0; // Removable 3.5" media descriptor
        img[22..24].copy_from_slice(&fat_secs.to_le_bytes());
        img[24..26].copy_from_slice(&18u16.to_le_bytes());
        img[26..28].copy_from_slice(&2u16.to_le_bytes());
        img[38] = 0x29;
        img[39..43].copy_from_slice(&0x2026_1230u32.to_le_bytes());
        let mut lbl = [b' '; 11];
        for (i, b) in volume_label.bytes().take(11).enumerate() {
            lbl[i] = b.to_ascii_uppercase();
        }
        img[43..54].copy_from_slice(&lbl);
        img[54..62].copy_from_slice(b"FAT12   ");
        img[510] = 0x55;
        img[511] = 0xAA;

        // 初始化雙份 FAT 表頭 (Cluster 0 & 1 = F0 FF FF)
        for f in 0..2usize {
            let base = (1 + f * (fat_secs as usize)) * 512;
            img[base] = 0xF0;
            img[base + 1] = 0xFF;
            img[base + 2] = 0xFF;
        }
        img
    }

    pub fn mount(image: Vec<u8>, write_protected: bool) -> Result<Self, RemovableError> {
        if image.len() < 4096 || image.len() % 512 != 0 {
            return Err(RemovableError::UnsupportedFormat);
        }
        if image[510] != 0x55 || image[511] != 0xAA {
            return Err(RemovableError::UnsupportedFormat);
        }
        let bps = u16::from_le_bytes([image[11], image[12]]);
        let spc = image[13] as u32;
        let rsvd = u16::from_le_bytes([image[14], image[15]]) as u32;
        let nfats = image[16] as u32;
        let rent = u16::from_le_bytes([image[17], image[18]]) as u32;
        let tot16 = u16::from_le_bytes([image[19], image[20]]) as u32;
        let fsz16 = u16::from_le_bytes([image[22], image[23]]) as u32;
        let tot32 = u32::from_le_bytes([image[32], image[33], image[34], image[35]]);
        let total_secs = if tot16 != 0 { tot16 } else { tot32 };

        if bps != 512 || spc == 0 || !spc.is_power_of_two() || rsvd == 0 || nfats == 0 || rent == 0 || fsz16 == 0 {
            return Err(RemovableError::UnsupportedFormat);
        }
        if (total_secs as usize) * 512 > image.len() {
            return Err(RemovableError::CorruptFilesystem);
        }
        let root_dir_secs = ((rent * 32) + 511) / 512;
        let first_root_sec = rsvd + nfats * fsz16;
        let first_data_sec = first_root_sec + root_dir_secs;
        if first_data_sec >= total_secs {
            return Err(RemovableError::CorruptFilesystem);
        }
        let cluster_count = (total_secs - first_data_sec) / spc;
        if cluster_count == 0 || cluster_count >= 4085 {
            return Err(RemovableError::UnsupportedFormat);
        }

        let raw_lbl = core::str::from_utf8(&image[43..54]).unwrap_or("").trim();
        let label = if raw_lbl.is_empty() || raw_lbl == "NO NAME" {
            String::from("FLOPPY")
        } else {
            String::from(raw_lbl)
        };

        Ok(Self {
            image,
            write_protected,
            dirty: false,
            sec_per_clus: spc,
            rsvd_sec: rsvd,
            num_fats: nfats,
            root_entries: rent,
            fat_secs: fsz16,
            first_root_sec,
            root_dir_secs,
            first_data_sec,
            max_cluster: cluster_count + 1,
            label,
        })
    }

    pub fn label(&self) -> &str {
        &self.label
    }

    pub const fn is_dirty(&self) -> bool {
        self.dirty
    }

    pub fn clear_dirty(&mut self) {
        self.dirty = false;
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.image
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.image
    }

    pub fn total_and_free_bytes(&self) -> (u64, u64) {
        let clus_bytes = (self.sec_per_clus as u64) * 512;
        let total = ((self.max_cluster - 1) as u64) * clus_bytes;
        let mut free_c = 0u64;
        for cl in 2..=self.max_cluster {
            if self.read_fat(cl) == 0 {
                free_c += 1;
            }
        }
        (total, free_c * clus_bytes)
    }

    fn cluster_byte_offset(&self, cl: u32) -> usize {
        let sec = self.first_data_sec + (cl - 2) * self.sec_per_clus;
        (sec as usize) * 512
    }

    fn cluster_size_bytes(&self) -> usize {
        (self.sec_per_clus as usize) * 512
    }

    fn read_fat(&self, cl: u32) -> u16 {
        let fat_base = (self.rsvd_sec as usize) * 512;
        let off = fat_base + ((cl + cl / 2) as usize);
        if off + 1 >= self.image.len() {
            return 0x0FFF;
        }
        let w = u16::from_le_bytes([self.image[off], self.image[off + 1]]);
        if (cl & 1) != 0 { w >> 4 } else { w & 0x0FFF }
    }

    fn write_fat(&mut self, cl: u32, val: u16) {
        let v12 = val & 0x0FFF;
        for f in 0..self.num_fats {
            let fat_base = ((self.rsvd_sec + f * self.fat_secs) as usize) * 512;
            let off = fat_base + ((cl + cl / 2) as usize);
            if off + 1 < self.image.len() {
                let old = u16::from_le_bytes([self.image[off], self.image[off + 1]]);
                let next = if (cl & 1) != 0 {
                    (old & 0x000F) | (v12 << 4)
                } else {
                    (old & 0xF000) | v12
                };
                let b = next.to_le_bytes();
                self.image[off] = b[0];
                self.image[off + 1] = b[1];
            }
        }
        self.dirty = true;
    }

    fn alloc_cluster(&mut self) -> Result<u32, RemovableError> {
        let csz = self.cluster_size_bytes();
        for cl in 2..=self.max_cluster {
            if self.read_fat(cl) == 0 {
                self.write_fat(cl, 0x0FFF);
                let boff = self.cluster_byte_offset(cl);
                if let Some(s) = self.image.get_mut(boff..boff + csz) {
                    s.fill(0);
                }
                return Ok(cl);
            }
        }
        Err(RemovableError::NoSpace)
    }

    fn free_chain(&mut self, start: u32) {
        let mut cur = start;
        let mut guard = 0u32;
        while cur >= 2 && cur <= self.max_cluster && guard <= self.max_cluster {
            let nxt = self.read_fat(cur) as u32;
            self.write_fat(cur, 0x000);
            if nxt >= 0x0FF8 || nxt < 2 {
                break;
            }
            cur = nxt;
            guard += 1;
        }
    }

    fn collect_chain(&self, start: u32) -> Result<Vec<u32>, RemovableError> {
        let mut out = Vec::new();
        if start < 2 {
            return Ok(out);
        }
        let mut cur = start;
        while cur >= 2 && cur <= self.max_cluster {
            if out.len() > self.max_cluster as usize {
                return Err(RemovableError::CorruptFilesystem);
            }
            out.push(cur);
            let nxt = self.read_fat(cur);
            if nxt >= 0x0FF8 {
                break;
            }
            if nxt < 2 || nxt == 0x0FF7 {
                return Err(RemovableError::CorruptFilesystem);
            }
            cur = nxt as u32;
        }
        Ok(out)
    }

    fn read_dir_container(&self, dir_cluster: Option<u32>) -> Result<Vec<u8>, RemovableError> {
        match dir_cluster {
            None => {
                let off = (self.first_root_sec as usize) * 512;
                let len = (self.root_entries as usize) * 32;
                Ok(self.image.get(off..off + len).ok_or(RemovableError::CorruptFilesystem)?.to_vec())
            }
            Some(cl) => {
                let chain = self.collect_chain(cl)?;
                let csz = self.cluster_size_bytes();
                let mut buf = Vec::with_capacity(chain.len() * csz);
                for c in chain {
                    let off = self.cluster_byte_offset(c);
                    buf.extend_from_slice(
                        self.image.get(off..off + csz).ok_or(RemovableError::CorruptFilesystem)?,
                    );
                }
                Ok(buf)
            }
        }
    }

    fn write_dir_slot(&mut self, dir_cluster: Option<u32>, entry_idx: usize, rec: &[u8; 32]) -> Result<(), RemovableError> {
        match dir_cluster {
            None => {
                if entry_idx >= self.root_entries as usize {
                    return Err(RemovableError::NoSpace);
                }
                let off = (self.first_root_sec as usize) * 512 + entry_idx * 32;
                self.image[off..off + 32].copy_from_slice(rec);
                self.dirty = true;
                Ok(())
            }
            Some(cl) => {
                let csz = self.cluster_size_bytes();
                let entries_per_clus = csz / 32;
                let target_clus_ord = entry_idx / entries_per_clus;
                let slot_in_clus = entry_idx % entries_per_clus;
                let mut chain = self.collect_chain(cl)?;
                while chain.len() <= target_clus_ord {
                    let new_c = self.alloc_cluster()?;
                    if let Some(&last_c) = chain.last() {
                        self.write_fat(last_c, new_c as u16);
                    }
                    chain.push(new_c);
                }
                let off = self.cluster_byte_offset(chain[target_clus_ord]) + slot_in_clus * 32;
                self.image[off..off + 32].copy_from_slice(rec);
                self.dirty = true;
                Ok(())
            }
        }
    }

    fn resolve_parent_and_leaf<'a>(
        &self,
        rel_path: &'a str,
    ) -> Result<(Option<u32>, &'a str), RemovableError> {
        let segs = split_rel_path(rel_path)?;
        let Some((&leaf, parents)) = segs.split_last() else {
            return Err(RemovableError::InvalidPath);
        };
        let mut cur_dir: Option<u32> = None;
        for &p in parents {
            let bytes = self.read_dir_container(cur_dir)?;
            let recs = parse_fat_dir_bytes(&bytes);
            let hit = match_record_name(&recs, p).ok_or(RemovableError::NotFound)?;
            if !hit.is_dir {
                return Err(RemovableError::NotADirectory);
            }
            cur_dir = Some(hit.first_cluster);
        }
        Ok((cur_dir, leaf))
    }

    pub fn stat(&self, rel_path: &str) -> Result<RemovableEntry, RemovableError> {
        let segs = split_rel_path(rel_path)?;
        if segs.is_empty() {
            return Ok(RemovableEntry { name: String::from("/"), is_dir: true, size_bytes: 0 });
        }
        let (parent, leaf) = self.resolve_parent_and_leaf(rel_path)?;
        let bytes = self.read_dir_container(parent)?;
        let recs = parse_fat_dir_bytes(&bytes);
        let hit = match_record_name(&recs, leaf).ok_or(RemovableError::NotFound)?;
        Ok(RemovableEntry {
            name: hit.name.clone(),
            is_dir: hit.is_dir,
            size_bytes: hit.size_bytes as u64,
        })
    }

    pub fn list_dir(&self, rel_path: &str) -> Result<Vec<RemovableEntry>, RemovableError> {
        let segs = split_rel_path(rel_path)?;
        let mut cur_dir: Option<u32> = None;
        for &p in &segs {
            let bytes = self.read_dir_container(cur_dir)?;
            let recs = parse_fat_dir_bytes(&bytes);
            let hit = match_record_name(&recs, p).ok_or(RemovableError::NotFound)?;
            if !hit.is_dir {
                return Err(RemovableError::NotADirectory);
            }
            cur_dir = Some(hit.first_cluster);
        }
        let bytes = self.read_dir_container(cur_dir)?;
        Ok(parse_fat_dir_bytes(&bytes)
            .into_iter()
            .map(|r| RemovableEntry {
                name: r.name,
                is_dir: r.is_dir,
                size_bytes: r.size_bytes as u64,
            })
            .collect())
    }

    pub fn read_file(&self, rel_path: &str) -> Result<Vec<u8>, RemovableError> {
        let (parent, leaf) = self.resolve_parent_and_leaf(rel_path)?;
        let bytes = self.read_dir_container(parent)?;
        let recs = parse_fat_dir_bytes(&bytes);
        let hit = match_record_name(&recs, leaf).ok_or(RemovableError::NotFound)?;
        if hit.is_dir {
            return Err(RemovableError::IsADirectory);
        }
        if hit.size_bytes == 0 || hit.first_cluster < 2 {
            return Ok(Vec::new());
        }
        let chain = self.collect_chain(hit.first_cluster)?;
        let csz = self.cluster_size_bytes();
        let target = hit.size_bytes as usize;
        let mut out = Vec::with_capacity(target);
        for c in chain {
            if out.len() >= target {
                break;
            }
            let off = self.cluster_byte_offset(c);
            let take = (target - out.len()).min(csz);
            out.extend_from_slice(
                self.image.get(off..off + take).ok_or(RemovableError::CorruptFilesystem)?,
            );
        }
        Ok(out)
    }

    pub fn write_file(&mut self, rel_path: &str, data: &[u8]) -> Result<(), RemovableError> {
        if self.write_protected {
            return Err(RemovableError::WriteProtected);
        }
        let (parent, leaf) = self.resolve_parent_and_leaf(rel_path)?;
        let dir_bytes = self.read_dir_container(parent)?;
        let recs = parse_fat_dir_bytes(&dir_bytes);

        if let Some(existing) = match_record_name(&recs, leaf).cloned() {
            if existing.is_dir {
                return Err(RemovableError::IsADirectory);
            }
            if existing.first_cluster >= 2 {
                self.free_chain(existing.first_cluster);
            }
            let first_cl = self.write_data_chain(data)?;
            let mut updated = [0u8; 32];
            let base = existing.entry_index * 32;
            updated.copy_from_slice(&dir_bytes[base..base + 32]);
            let lo = (first_cl as u16).to_le_bytes();
            updated[26] = lo[0];
            updated[27] = lo[1];
            updated[28..32].copy_from_slice(&(data.len() as u32).to_le_bytes());
            return self.write_dir_slot(parent, existing.entry_index, &updated);
        }

        let first_cl = self.write_data_chain(data)?;
        let dirents = build_fat_dirent_records(leaf, false, first_cl, data.len() as u32, false, &recs);
        let start_slot = match find_free_dirent_run(&dir_bytes, dirents.len()) {
            Some(s) => s,
            None if parent.is_some() => dir_bytes.len() / 32,
            None => {
                if first_cl >= 2 {
                    self.free_chain(first_cl);
                }
                return Err(RemovableError::NoSpace);
            }
        };
        for (i, drec) in dirents.iter().enumerate() {
            self.write_dir_slot(parent, start_slot + i, drec)?;
        }
        Ok(())
    }

    fn write_data_chain(&mut self, data: &[u8]) -> Result<u32, RemovableError> {
        if data.is_empty() {
            return Ok(0);
        }
        let csz = self.cluster_size_bytes();
        let needed = (data.len() + csz - 1) / csz;
        let mut chain = Vec::with_capacity(needed);
        for _ in 0..needed {
            match self.alloc_cluster() {
                Ok(c) => {
                    if let Some(&prev) = chain.last() {
                        self.write_fat(prev, c as u16);
                    }
                    chain.push(c);
                }
                Err(e) => {
                    if let Some(&first) = chain.first() {
                        self.free_chain(first);
                    }
                    return Err(e);
                }
            }
        }
        for (i, &c) in chain.iter().enumerate() {
            let src_off = i * csz;
            let take = (data.len() - src_off).min(csz);
            let dst_off = self.cluster_byte_offset(c);
            self.image[dst_off..dst_off + take].copy_from_slice(&data[src_off..src_off + take]);
        }
        self.dirty = true;
        Ok(chain[0])
    }

    pub fn mkdir(&mut self, rel_path: &str) -> Result<(), RemovableError> {
        if self.write_protected {
            return Err(RemovableError::WriteProtected);
        }
        let (parent, leaf) = self.resolve_parent_and_leaf(rel_path)?;
        let dir_bytes = self.read_dir_container(parent)?;
        let recs = parse_fat_dir_bytes(&dir_bytes);
        if match_record_name(&recs, leaf).is_some() {
            return Err(RemovableError::AlreadyExists);
        }

        let new_cl = self.alloc_cluster()?;
        let dirents = build_fat_dirent_records(leaf, true, new_cl, 0, false, &recs);
        let start_slot = match find_free_dirent_run(&dir_bytes, dirents.len()) {
            Some(s) => s,
            None if parent.is_some() => dir_bytes.len() / 32,
            None => {
                self.free_chain(new_cl);
                return Err(RemovableError::NoSpace);
            }
        };

        // 寫入 `.` 與 `..` 標準子目錄項
        let mut dot = [0u8; 32];
        dot[0..11].copy_from_slice(b".          ");
        dot[11] = 0x10;
        dot[26..28].copy_from_slice(&(new_cl as u16).to_le_bytes());
        let mut dotdot = [0u8; 32];
        dotdot[0..11].copy_from_slice(b"..         ");
        dotdot[11] = 0x10;
        let p_cl = parent.unwrap_or(0) as u16;
        dotdot[26..28].copy_from_slice(&p_cl.to_le_bytes());
        let boff = self.cluster_byte_offset(new_cl);
        self.image[boff..boff + 32].copy_from_slice(&dot);
        self.image[boff + 32..boff + 64].copy_from_slice(&dotdot);

        for (i, drec) in dirents.iter().enumerate() {
            self.write_dir_slot(parent, start_slot + i, drec)?;
        }
        Ok(())
    }

    pub fn remove(&mut self, rel_path: &str) -> Result<(), RemovableError> {
        if self.write_protected {
            return Err(RemovableError::WriteProtected);
        }
        let (parent, leaf) = self.resolve_parent_and_leaf(rel_path)?;
        let dir_bytes = self.read_dir_container(parent)?;
        let recs = parse_fat_dir_bytes(&dir_bytes);
        let hit = match_record_name(&recs, leaf).cloned().ok_or(RemovableError::NotFound)?;
        if hit.is_dir {
            let sub_bytes = self.read_dir_container(Some(hit.first_cluster))?;
            if !parse_fat_dir_bytes(&sub_bytes).is_empty() {
                return Err(RemovableError::DirectoryNotEmpty);
            }
        }
        if hit.first_cluster >= 2 {
            self.free_chain(hit.first_cluster);
        }
        for slot in hit.lfn_start_index..=hit.entry_index {
            let mut del = [0u8; 32];
            del.copy_from_slice(&dir_bytes[slot * 32..(slot + 1) * 32]);
            del[0] = 0xE5;
            self.write_dir_slot(parent, slot, &del)?;
        }
        Ok(())
    }
}

// ============================================================================
// 6. FAT32 SD / SDHC 記憶卡檔案系統（支援 28-bit 叢集鏈與 VFAT LFN 讀寫）
// ============================================================================

#[derive(Clone, Debug)]
pub struct Fat32Volume {
    image: Vec<u8>,
    write_protected: bool,
    dirty: bool,
    sec_per_clus: u32,
    rsvd_sec: u32,
    num_fats: u32,
    fat_secs: u32,
    root_cluster: u32,
    first_data_sec: u32,
    max_cluster: u32,
    label: String,
}

impl Fat32Volume {
    pub fn format_image(total_sectors: usize, sec_per_clus: u8, volume_label: &str) -> Vec<u8> {
        let spc = (sec_per_clus.max(1)) as usize;
        let sectors = total_sectors.max(256);
        let mut img = vec![0u8; sectors * 512];
        let rsvd: u16 = 32;
        let nfats: u8 = 2;
        let clusters_est = sectors.saturating_sub(rsvd as usize) / spc;
        let fat_secs = (((clusters_est + 2) * 4 + 511) / 512).max(1) as u32;

        img[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
        img[3..11].copy_from_slice(b"LIBERATE");
        img[11..13].copy_from_slice(&512u16.to_le_bytes());
        img[13] = spc as u8;
        img[14..16].copy_from_slice(&rsvd.to_le_bytes());
        img[16] = nfats;
        img[17..19].copy_from_slice(&0u16.to_le_bytes()); // root_ent_cnt = 0 for FAT32
        img[19..21].copy_from_slice(&0u16.to_le_bytes());
        img[21] = 0xF8;
        img[22..24].copy_from_slice(&0u16.to_le_bytes()); // fat_sz_16 = 0 for FAT32
        img[24..26].copy_from_slice(&63u16.to_le_bytes());
        img[26..28].copy_from_slice(&255u16.to_le_bytes());
        img[32..36].copy_from_slice(&(sectors as u32).to_le_bytes());
        img[36..40].copy_from_slice(&fat_secs.to_le_bytes());
        img[44..48].copy_from_slice(&2u32.to_le_bytes()); // root_cluster = 2
        img[48..50].copy_from_slice(&1u16.to_le_bytes()); // FSInfo sector = 1
        img[50..52].copy_from_slice(&6u16.to_le_bytes());
        img[66] = 0x29;
        img[67..71].copy_from_slice(&0x2026_1230u32.to_le_bytes());
        let mut lbl = [b' '; 11];
        for (i, b) in volume_label.bytes().take(11).enumerate() {
            lbl[i] = b.to_ascii_uppercase();
        }
        img[71..82].copy_from_slice(&lbl);
        img[82..90].copy_from_slice(b"FAT32   ");
        img[510] = 0x55;
        img[511] = 0xAA;

        // FSInfo sector (LBA 1)
        img[512..516].copy_from_slice(&0x4161_5252u32.to_le_bytes());
        img[512 + 484..512 + 488].copy_from_slice(&0x6141_7272u32.to_le_bytes());
        img[512 + 510] = 0x55;
        img[512 + 511] = 0xAA;

        // FAT0 & FAT1: cluster 0, 1, and root cluster 2 = EOC
        for f in 0..2usize {
            let base = (rsvd as usize + f * (fat_secs as usize)) * 512;
            img[base..base + 4].copy_from_slice(&0x0FFF_FFF8u32.to_le_bytes());
            img[base + 4..base + 8].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());
            img[base + 8..base + 12].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());
        }
        img
    }

    pub fn mount(image: Vec<u8>, write_protected: bool) -> Result<Self, RemovableError> {
        if image.len() < 32 * 512 || image.len() % 512 != 0 {
            return Err(RemovableError::UnsupportedFormat);
        }
        if image[510] != 0x55 || image[511] != 0xAA {
            return Err(RemovableError::UnsupportedFormat);
        }
        let bps = u16::from_le_bytes([image[11], image[12]]);
        let spc = image[13] as u32;
        let rsvd = u16::from_le_bytes([image[14], image[15]]) as u32;
        let nfats = image[16] as u32;
        let rent = u16::from_le_bytes([image[17], image[18]]);
        let fsz16 = u16::from_le_bytes([image[22], image[23]]);
        let tot16 = u16::from_le_bytes([image[19], image[20]]) as u32;
        let tot32 = u32::from_le_bytes([image[32], image[33], image[34], image[35]]);
        let fsz32 = u32::from_le_bytes([image[36], image[37], image[38], image[39]]);
        let root_clus = u32::from_le_bytes([image[44], image[45], image[46], image[47]]);
        let total_secs = if tot16 != 0 { tot16 } else { tot32 };

        if bps != 512 || spc == 0 || !spc.is_power_of_two() || rsvd == 0 || nfats == 0 || rent != 0 || fsz16 != 0 || fsz32 == 0 || root_clus < 2 {
            return Err(RemovableError::UnsupportedFormat);
        }
        if (total_secs as usize) * 512 > image.len() {
            return Err(RemovableError::CorruptFilesystem);
        }
        let first_data_sec = rsvd + nfats * fsz32;
        if first_data_sec >= total_secs {
            return Err(RemovableError::CorruptFilesystem);
        }
        let cluster_count = (total_secs - first_data_sec) / spc;
        if cluster_count < 2 {
            return Err(RemovableError::UnsupportedFormat);
        }

        let raw_lbl = core::str::from_utf8(&image[71..82]).unwrap_or("").trim();
        let label = if raw_lbl.is_empty() || raw_lbl == "NO NAME" {
            String::from("SD_CARD")
        } else {
            String::from(raw_lbl)
        };

        Ok(Self {
            image,
            write_protected,
            dirty: false,
            sec_per_clus: spc,
            rsvd_sec: rsvd,
            num_fats: nfats,
            fat_secs: fsz32,
            root_cluster: root_clus,
            first_data_sec,
            max_cluster: cluster_count + 1,
            label,
        })
    }

    pub fn label(&self) -> &str {
        &self.label
    }

    pub const fn is_dirty(&self) -> bool {
        self.dirty
    }

    pub fn clear_dirty(&mut self) {
        self.dirty = false;
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.image
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.image
    }

    pub fn total_and_free_bytes(&self) -> (u64, u64) {
        let clus_bytes = (self.sec_per_clus as u64) * 512;
        let total = ((self.max_cluster - 1) as u64) * clus_bytes;
        let mut free_c = 0u64;
        for cl in 2..=self.max_cluster {
            if self.read_fat(cl) == 0 {
                free_c += 1;
            }
        }
        (total, free_c * clus_bytes)
    }

    fn cluster_byte_offset(&self, cl: u32) -> usize {
        let sec = self.first_data_sec + (cl - 2) * self.sec_per_clus;
        (sec as usize) * 512
    }

    fn cluster_size_bytes(&self) -> usize {
        (self.sec_per_clus as usize) * 512
    }

    fn read_fat(&self, cl: u32) -> u32 {
        let off = (self.rsvd_sec as usize) * 512 + (cl as usize) * 4;
        if off + 4 > self.image.len() {
            return 0x0FFF_FFFF;
        }
        u32::from_le_bytes([
            self.image[off],
            self.image[off + 1],
            self.image[off + 2],
            self.image[off + 3],
        ]) & 0x0FFF_FFFF
    }

    fn write_fat(&mut self, cl: u32, val: u32) {
        let v28 = val & 0x0FFF_FFFF;
        for f in 0..self.num_fats {
            let off = ((self.rsvd_sec + f * self.fat_secs) as usize) * 512 + (cl as usize) * 4;
            if off + 4 <= self.image.len() {
                let old = u32::from_le_bytes([
                    self.image[off],
                    self.image[off + 1],
                    self.image[off + 2],
                    self.image[off + 3],
                ]);
                let next = (old & 0xF000_0000) | v28;
                self.image[off..off + 4].copy_from_slice(&next.to_le_bytes());
            }
        }
        self.dirty = true;
    }

    fn alloc_cluster(&mut self) -> Result<u32, RemovableError> {
        let csz = self.cluster_size_bytes();
        for cl in 2..=self.max_cluster {
            if self.read_fat(cl) == 0 {
                self.write_fat(cl, 0x0FFF_FFFF);
                let boff = self.cluster_byte_offset(cl);
                if let Some(s) = self.image.get_mut(boff..boff + csz) {
                    s.fill(0);
                }
                return Ok(cl);
            }
        }
        Err(RemovableError::NoSpace)
    }

    fn free_chain(&mut self, start: u32) {
        let mut cur = start;
        let mut guard = 0u32;
        while cur >= 2 && cur <= self.max_cluster && guard <= self.max_cluster {
            let nxt = self.read_fat(cur);
            self.write_fat(cur, 0);
            if nxt >= 0x0FFF_FFF8 || nxt < 2 {
                break;
            }
            cur = nxt;
            guard += 1;
        }
    }

    fn collect_chain(&self, start: u32) -> Result<Vec<u32>, RemovableError> {
        let mut out = Vec::new();
        if start < 2 {
            return Ok(out);
        }
        let mut cur = start;
        while cur >= 2 && cur <= self.max_cluster {
            if out.len() > self.max_cluster as usize {
                return Err(RemovableError::CorruptFilesystem);
            }
            out.push(cur);
            let nxt = self.read_fat(cur);
            if nxt >= 0x0FFF_FFF8 {
                break;
            }
            if nxt < 2 || nxt == 0x0FFF_FFF7 {
                return Err(RemovableError::CorruptFilesystem);
            }
            cur = nxt;
        }
        Ok(out)
    }

    fn read_dir_cluster(&self, dir_cl: u32) -> Result<Vec<u8>, RemovableError> {
        let chain = self.collect_chain(dir_cl)?;
        let csz = self.cluster_size_bytes();
        let mut buf = Vec::with_capacity(chain.len() * csz);
        for c in chain {
            let off = self.cluster_byte_offset(c);
            buf.extend_from_slice(
                self.image.get(off..off + csz).ok_or(RemovableError::CorruptFilesystem)?,
            );
        }
        Ok(buf)
    }

    fn write_dir_slot(&mut self, dir_cl: u32, entry_idx: usize, rec: &[u8; 32]) -> Result<(), RemovableError> {
        let csz = self.cluster_size_bytes();
        let entries_per_clus = csz / 32;
        let target_ord = entry_idx / entries_per_clus;
        let slot_in_clus = entry_idx % entries_per_clus;
        let mut chain = self.collect_chain(dir_cl)?;
        while chain.len() <= target_ord {
            let new_c = self.alloc_cluster()?;
            if let Some(&last_c) = chain.last() {
                self.write_fat(last_c, new_c);
            }
            chain.push(new_c);
        }
        let off = self.cluster_byte_offset(chain[target_ord]) + slot_in_clus * 32;
        self.image[off..off + 32].copy_from_slice(rec);
        self.dirty = true;
        Ok(())
    }

    fn resolve_parent_and_leaf<'a>(&self, rel_path: &'a str) -> Result<(u32, &'a str), RemovableError> {
        let segs = split_rel_path(rel_path)?;
        let Some((&leaf, parents)) = segs.split_last() else {
            return Err(RemovableError::InvalidPath);
        };
        let mut cur_cl = self.root_cluster;
        for &p in parents {
            let bytes = self.read_dir_cluster(cur_cl)?;
            let recs = parse_fat_dir_bytes(&bytes);
            let hit = match_record_name(&recs, p).ok_or(RemovableError::NotFound)?;
            if !hit.is_dir {
                return Err(RemovableError::NotADirectory);
            }
            cur_cl = hit.first_cluster;
        }
        Ok((cur_cl, leaf))
    }

    pub fn stat(&self, rel_path: &str) -> Result<RemovableEntry, RemovableError> {
        let segs = split_rel_path(rel_path)?;
        if segs.is_empty() {
            return Ok(RemovableEntry { name: String::from("/"), is_dir: true, size_bytes: 0 });
        }
        let (parent, leaf) = self.resolve_parent_and_leaf(rel_path)?;
        let bytes = self.read_dir_cluster(parent)?;
        let recs = parse_fat_dir_bytes(&bytes);
        let hit = match_record_name(&recs, leaf).ok_or(RemovableError::NotFound)?;
        Ok(RemovableEntry {
            name: hit.name.clone(),
            is_dir: hit.is_dir,
            size_bytes: hit.size_bytes as u64,
        })
    }

    pub fn list_dir(&self, rel_path: &str) -> Result<Vec<RemovableEntry>, RemovableError> {
        let segs = split_rel_path(rel_path)?;
        let mut cur_cl = self.root_cluster;
        for &p in &segs {
            let bytes = self.read_dir_cluster(cur_cl)?;
            let recs = parse_fat_dir_bytes(&bytes);
            let hit = match_record_name(&recs, p).ok_or(RemovableError::NotFound)?;
            if !hit.is_dir {
                return Err(RemovableError::NotADirectory);
            }
            cur_cl = hit.first_cluster;
        }
        let bytes = self.read_dir_cluster(cur_cl)?;
        Ok(parse_fat_dir_bytes(&bytes)
            .into_iter()
            .map(|r| RemovableEntry {
                name: r.name,
                is_dir: r.is_dir,
                size_bytes: r.size_bytes as u64,
            })
            .collect())
    }

    pub fn read_file(&self, rel_path: &str) -> Result<Vec<u8>, RemovableError> {
        let (parent, leaf) = self.resolve_parent_and_leaf(rel_path)?;
        let bytes = self.read_dir_cluster(parent)?;
        let recs = parse_fat_dir_bytes(&bytes);
        let hit = match_record_name(&recs, leaf).ok_or(RemovableError::NotFound)?;
        if hit.is_dir {
            return Err(RemovableError::IsADirectory);
        }
        if hit.size_bytes == 0 || hit.first_cluster < 2 {
            return Ok(Vec::new());
        }
        let chain = self.collect_chain(hit.first_cluster)?;
        let csz = self.cluster_size_bytes();
        let target = hit.size_bytes as usize;
        let mut out = Vec::with_capacity(target);
        for c in chain {
            if out.len() >= target {
                break;
            }
            let off = self.cluster_byte_offset(c);
            let take = (target - out.len()).min(csz);
            out.extend_from_slice(
                self.image.get(off..off + take).ok_or(RemovableError::CorruptFilesystem)?,
            );
        }
        Ok(out)
    }

    fn write_data_chain(&mut self, data: &[u8]) -> Result<u32, RemovableError> {
        if data.is_empty() {
            return Ok(0);
        }
        let csz = self.cluster_size_bytes();
        let needed = (data.len() + csz - 1) / csz;
        let mut chain = Vec::with_capacity(needed);
        for _ in 0..needed {
            match self.alloc_cluster() {
                Ok(c) => {
                    if let Some(&prev) = chain.last() {
                        self.write_fat(prev, c);
                    }
                    chain.push(c);
                }
                Err(e) => {
                    if let Some(&first) = chain.first() {
                        self.free_chain(first);
                    }
                    return Err(e);
                }
            }
        }
        for (i, &c) in chain.iter().enumerate() {
            let src_off = i * csz;
            let take = (data.len() - src_off).min(csz);
            let dst_off = self.cluster_byte_offset(c);
            self.image[dst_off..dst_off + take].copy_from_slice(&data[src_off..src_off + take]);
        }
        self.dirty = true;
        Ok(chain[0])
    }

    pub fn write_file(&mut self, rel_path: &str, data: &[u8]) -> Result<(), RemovableError> {
        if self.write_protected {
            return Err(RemovableError::WriteProtected);
        }
        let (parent, leaf) = self.resolve_parent_and_leaf(rel_path)?;
        let dir_bytes = self.read_dir_cluster(parent)?;
        let recs = parse_fat_dir_bytes(&dir_bytes);

        if let Some(existing) = match_record_name(&recs, leaf).cloned() {
            if existing.is_dir {
                return Err(RemovableError::IsADirectory);
            }
            if existing.first_cluster >= 2 {
                self.free_chain(existing.first_cluster);
            }
            let first_cl = self.write_data_chain(data)?;
            let mut updated = [0u8; 32];
            let base = existing.entry_index * 32;
            updated.copy_from_slice(&dir_bytes[base..base + 32]);
            let hi = ((first_cl >> 16) as u16).to_le_bytes();
            let lo = ((first_cl & 0xFFFF) as u16).to_le_bytes();
            updated[20] = hi[0];
            updated[21] = hi[1];
            updated[26] = lo[0];
            updated[27] = lo[1];
            updated[28..32].copy_from_slice(&(data.len() as u32).to_le_bytes());
            return self.write_dir_slot(parent, existing.entry_index, &updated);
        }

        let first_cl = self.write_data_chain(data)?;
        let dirents = build_fat_dirent_records(leaf, false, first_cl, data.len() as u32, true, &recs);
        let start_slot = find_free_dirent_run(&dir_bytes, dirents.len()).unwrap_or(dir_bytes.len() / 32);
        for (i, drec) in dirents.iter().enumerate() {
            self.write_dir_slot(parent, start_slot + i, drec)?;
        }
        Ok(())
    }

    pub fn mkdir(&mut self, rel_path: &str) -> Result<(), RemovableError> {
        if self.write_protected {
            return Err(RemovableError::WriteProtected);
        }
        let (parent, leaf) = self.resolve_parent_and_leaf(rel_path)?;
        let dir_bytes = self.read_dir_cluster(parent)?;
        let recs = parse_fat_dir_bytes(&dir_bytes);
        if match_record_name(&recs, leaf).is_some() {
            return Err(RemovableError::AlreadyExists);
        }

        let new_cl = self.alloc_cluster()?;
        let dirents = build_fat_dirent_records(leaf, true, new_cl, 0, true, &recs);
        let start_slot = find_free_dirent_run(&dir_bytes, dirents.len()).unwrap_or(dir_bytes.len() / 32);

        let mut dot = [0u8; 32];
        dot[0..11].copy_from_slice(b".          ");
        dot[11] = 0x10;
        dot[20..22].copy_from_slice(&((new_cl >> 16) as u16).to_le_bytes());
        dot[26..28].copy_from_slice(&((new_cl & 0xFFFF) as u16).to_le_bytes());
        let mut dotdot = [0u8; 32];
        dotdot[0..11].copy_from_slice(b"..         ");
        dotdot[11] = 0x10;
        let p_cl = if parent == self.root_cluster { 0 } else { parent };
        dotdot[20..22].copy_from_slice(&((p_cl >> 16) as u16).to_le_bytes());
        dotdot[26..28].copy_from_slice(&((p_cl & 0xFFFF) as u16).to_le_bytes());
        let boff = self.cluster_byte_offset(new_cl);
        self.image[boff..boff + 32].copy_from_slice(&dot);
        self.image[boff + 32..boff + 64].copy_from_slice(&dotdot);

        for (i, drec) in dirents.iter().enumerate() {
            self.write_dir_slot(parent, start_slot + i, drec)?;
        }
        Ok(())
    }

    pub fn remove(&mut self, rel_path: &str) -> Result<(), RemovableError> {
        if self.write_protected {
            return Err(RemovableError::WriteProtected);
        }
        let (parent, leaf) = self.resolve_parent_and_leaf(rel_path)?;
        let dir_bytes = self.read_dir_cluster(parent)?;
        let recs = parse_fat_dir_bytes(&dir_bytes);
        let hit = match_record_name(&recs, leaf).cloned().ok_or(RemovableError::NotFound)?;
        if hit.is_dir {
            let sub_bytes = self.read_dir_cluster(hit.first_cluster)?;
            if !parse_fat_dir_bytes(&sub_bytes).is_empty() {
                return Err(RemovableError::DirectoryNotEmpty);
            }
        }
        if hit.first_cluster >= 2 {
            self.free_chain(hit.first_cluster);
        }
        for slot in hit.lfn_start_index..=hit.entry_index {
            let mut del = [0u8; 32];
            del.copy_from_slice(&dir_bytes[slot * 32..(slot + 1) * 32]);
            del[0] = 0xE5;
            self.write_dir_slot(parent, slot, &del)?;
        }
        Ok(())
    }
}

// ============================================================================
// 7. ISO 9660 + Joliet（UCS-2BE 長檔名）唯讀光碟檔案系統
// ============================================================================

#[derive(Copy, Clone, Debug)]
struct IsoExtent {
    lba_2048: u32,
    size_bytes: u32,
    is_dir: bool,
}

#[derive(Clone, Debug)]
pub struct Iso9660Volume {
    image: Vec<u8>,
    root: IsoExtent,
    joliet: bool,
    label: String,
}

fn strip_iso_version_suffix(mut s: String) -> String {
    if let Some((prefix, ver)) = s.rsplit_once(';') {
        if !ver.is_empty() && ver.bytes().all(|b| b.is_ascii_digit()) {
            s.truncate(prefix.len());
        }
    }
    if s.ends_with('.') {
        s.pop();
    }
    s
}

fn decode_ucs2_be(raw: &[u8]) -> String {
    let pairs = raw.len() / 2;
    let iter = (0..pairs).map(|i| u16::from_be_bytes([raw[i * 2], raw[i * 2 + 1]]));
    let mut out = String::with_capacity(pairs);
    for r in core::char::decode_utf16(iter) {
        let ch = r.unwrap_or('\u{FFFD}');
        if ch == '\0' {
            break;
        }
        out.push(ch);
    }
    out
}

impl Iso9660Volume {
    pub fn mount(image: Vec<u8>) -> Result<Self, RemovableError> {
        if image.len() < 17 * OPTICAL_BLOCK_BYTES || image.len() % OPTICAL_BLOCK_BYTES != 0 {
            return Err(RemovableError::UnsupportedFormat);
        }
        let mut pvd_root: Option<(IsoExtent, String)> = None;
        let mut joliet_root: Option<(IsoExtent, String)> = None;

        for lba in 16..48usize {
            let off = lba * OPTICAL_BLOCK_BYTES;
            let Some(sec) = image.get(off..off + OPTICAL_BLOCK_BYTES) else {
                break;
            };
            if &sec[1..6] != b"CD001" {
                if lba == 16 {
                    return Err(RemovableError::UnsupportedFormat);
                }
                break;
            }
            match sec[0] {
                0xFF => break,
                0x01 => {
                    let ext = Self::parse_root_record(&sec[156..190])?;
                    let lbl = core::str::from_utf8(&sec[40..72]).unwrap_or("").trim();
                    let label = if lbl.is_empty() { String::from("OPTICAL_DISC") } else { String::from(lbl) };
                    pvd_root = Some((ext, label));
                }
                0x02 => {
                    let esc = &sec[88..91];
                    let is_joliet = esc == [0x25, 0x2F, 0x40]
                        || esc == [0x25, 0x2F, 0x43]
                        || esc == [0x25, 0x2F, 0x45];
                    if is_joliet {
                        let ext = Self::parse_root_record(&sec[156..190])?;
                        let lbl = String::from(decode_ucs2_be(&sec[40..72]).trim());
                        let label = if lbl.is_empty() { String::from("OPTICAL_DISC") } else { lbl };
                        joliet_root = Some((ext, label));
                    }
                }
                _ => {}
            }
        }

        if let Some((root, label)) = joliet_root {
            Ok(Self { image, root, joliet: true, label })
        } else if let Some((root, label)) = pvd_root {
            Ok(Self { image, root, joliet: false, label })
        } else {
            Err(RemovableError::UnsupportedFormat)
        }
    }

    fn parse_root_record(rec: &[u8]) -> Result<IsoExtent, RemovableError> {
        if rec.len() < 34 || rec[0] < 34 {
            return Err(RemovableError::CorruptFilesystem);
        }
        let ext_attr = rec[1] as u32;
        let lba = u32::from_le_bytes([rec[2], rec[3], rec[4], rec[5]]).saturating_add(ext_attr);
        let sz = u32::from_le_bytes([rec[10], rec[11], rec[12], rec[13]]);
        Ok(IsoExtent { lba_2048: lba, size_bytes: sz, is_dir: true })
    }

    pub const fn is_joliet(&self) -> bool {
        self.joliet
    }

    pub fn label(&self) -> &str {
        &self.label
    }

    pub fn total_bytes(&self) -> u64 {
        self.image.len() as u64
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.image
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.image
    }

    fn scan_dir_extent(&self, dir: IsoExtent) -> Result<Vec<(String, IsoExtent)>, RemovableError> {
        if !dir.is_dir {
            return Err(RemovableError::NotADirectory);
        }
        let start = (dir.lba_2048 as usize).saturating_mul(OPTICAL_BLOCK_BYTES);
        let end = start.saturating_add(dir.size_bytes as usize);
        let bytes = self.image.get(start..end).ok_or(RemovableError::CorruptFilesystem)?;

        let mut out = Vec::new();
        let mut pos = 0usize;
        while pos < bytes.len() {
            let rec_len = bytes[pos] as usize;
            if rec_len == 0 {
                let next_blk = ((pos / OPTICAL_BLOCK_BYTES) + 1) * OPTICAL_BLOCK_BYTES;
                pos = next_blk;
                continue;
            }
            if rec_len < 34 || pos + rec_len > bytes.len() {
                return Err(RemovableError::CorruptFilesystem);
            }
            let rec = &bytes[pos..pos + rec_len];
            pos += rec_len;

            let name_len = rec[32] as usize;
            if 33 + name_len > rec_len || name_len == 0 {
                continue;
            }
            let name_raw = &rec[33..33 + name_len];
            if name_len == 1 && (name_raw[0] == 0x00 || name_raw[0] == 0x01) {
                continue;
            }
            let raw_str = if self.joliet {
                decode_ucs2_be(name_raw)
            } else {
                String::from(core::str::from_utf8(name_raw).unwrap_or(""))
            };
            let clean_name = strip_iso_version_suffix(raw_str);
            if clean_name.is_empty() {
                continue;
            }
            let ext_attr = rec[1] as u32;
            let child_lba = u32::from_le_bytes([rec[2], rec[3], rec[4], rec[5]]).saturating_add(ext_attr);
            let child_sz = u32::from_le_bytes([rec[10], rec[11], rec[12], rec[13]]);
            let is_dir = (rec[25] & 0x02) != 0;
            out.push((
                clean_name,
                IsoExtent {
                    lba_2048: child_lba,
                    size_bytes: child_sz,
                    is_dir,
                },
            ));
        }
        Ok(out)
    }

    fn resolve_extent(&self, rel_path: &str) -> Result<(String, IsoExtent), RemovableError> {
        let segs = split_rel_path(rel_path)?;
        if segs.is_empty() {
            return Ok((String::from("/"), self.root));
        }
        let mut cur = self.root;
        let mut cur_name = String::from("/");
        for (i, &seg) in segs.iter().enumerate() {
            if !cur.is_dir {
                return Err(RemovableError::NotADirectory);
            }
            let children = self.scan_dir_extent(cur)?;
            let found = children
                .into_iter()
                .find(|(nm, _)| nm.eq_ignore_ascii_case(seg) || nm == seg)
                .ok_or(RemovableError::NotFound)?;
            if i + 1 < segs.len() && !found.1.is_dir {
                return Err(RemovableError::NotADirectory);
            }
            cur_name = found.0;
            cur = found.1;
        }
        Ok((cur_name, cur))
    }

    pub fn stat(&self, rel_path: &str) -> Result<RemovableEntry, RemovableError> {
        let (name, ext) = self.resolve_extent(rel_path)?;
        Ok(RemovableEntry {
            name,
            is_dir: ext.is_dir,
            size_bytes: ext.size_bytes as u64,
        })
    }

    pub fn list_dir(&self, rel_path: &str) -> Result<Vec<RemovableEntry>, RemovableError> {
        let (_, ext) = self.resolve_extent(rel_path)?;
        let children = self.scan_dir_extent(ext)?;
        Ok(children
            .into_iter()
            .map(|(name, e)| RemovableEntry {
                name,
                is_dir: e.is_dir,
                size_bytes: e.size_bytes as u64,
            })
            .collect())
    }

    pub fn read_file(&self, rel_path: &str) -> Result<Vec<u8>, RemovableError> {
        let (_, ext) = self.resolve_extent(rel_path)?;
        if ext.is_dir {
            return Err(RemovableError::IsADirectory);
        }
        let start = (ext.lba_2048 as usize).saturating_mul(OPTICAL_BLOCK_BYTES);
        let end = start.saturating_add(ext.size_bytes as usize);
        Ok(self.image.get(start..end).ok_or(RemovableError::CorruptFilesystem)?.to_vec())
    }

    /// 建立含 Primary Volume Descriptor + Joliet UCS-2 Supplementary Volume Descriptor 之標準光碟映像
    pub fn build_joliet_disc_image(volume_label: &str, files: &[(&str, &[u8])]) -> Vec<u8> {
        fn encode_iso_dirent(lba: u32, size: u32, is_dir: bool, id_bytes: &[u8]) -> Vec<u8> {
            let base_len = 33 + id_bytes.len();
            let rec_len = (base_len + (base_len & 1)) as u8;
            let mut rec = vec![0u8; rec_len as usize];
            rec[0] = rec_len;
            rec[2..6].copy_from_slice(&lba.to_le_bytes());
            rec[6..10].copy_from_slice(&lba.to_be_bytes());
            rec[10..14].copy_from_slice(&size.to_le_bytes());
            rec[14..18].copy_from_slice(&size.to_be_bytes());
            rec[25] = if is_dir { 0x02 } else { 0x00 };
            rec[28..30].copy_from_slice(&1u16.to_le_bytes());
            rec[30..32].copy_from_slice(&1u16.to_be_bytes());
            rec[32] = id_bytes.len() as u8;
            rec[33..33 + id_bytes.len()].copy_from_slice(id_bytes);
            rec
        }

        // LBA 16 = PVD, LBA 17 = Joliet SVD, LBA 18 = Terminator, LBA 19 = PVD Root, LBA 20 = Joliet Root, LBA 21+ = Data
        let mut next_lba = 21u32;
        let mut placements: Vec<(String, u32, u32, &[u8])> = Vec::with_capacity(files.len());
        for &(name, payload) in files {
            let lba = next_lba;
            let blks = ((payload.len() + 2047) / 2048).max(1) as u32;
            next_lba += blks;
            placements.push((String::from(name), lba, payload.len() as u32, payload));
        }

        let total_blks = (next_lba as usize).max(24);
        let mut img = vec![0u8; total_blks * 2048];

        // Build PVD Root (LBA 19)
        let mut pvd_dir = Vec::new();
        pvd_dir.extend_from_slice(&encode_iso_dirent(19, 2048, true, &[0x00]));
        pvd_dir.extend_from_slice(&encode_iso_dirent(19, 2048, true, &[0x01]));
        for (idx, (nm, lba, sz, _)) in placements.iter().enumerate() {
            let ascii_nm = if nm.is_ascii() {
                format!("{};1", nm.to_ascii_uppercase())
            } else {
                format!("FILE{:02}.DAT;1", idx + 1)
            };
            pvd_dir.extend_from_slice(&encode_iso_dirent(*lba, *sz, false, ascii_nm.as_bytes()));
        }
        img[19 * 2048..19 * 2048 + pvd_dir.len()].copy_from_slice(&pvd_dir);

        // Build Joliet UCS-2BE Root (LBA 20)
        let mut jol_dir = Vec::new();
        jol_dir.extend_from_slice(&encode_iso_dirent(20, 2048, true, &[0x00]));
        jol_dir.extend_from_slice(&encode_iso_dirent(20, 2048, true, &[0x01]));
        for (nm, lba, sz, _) in &placements {
            let full = format!("{};1", nm);
            let mut ucs2 = Vec::with_capacity(full.len() * 2);
            for u in full.encode_utf16() {
                ucs2.extend_from_slice(&u.to_be_bytes());
            }
            jol_dir.extend_from_slice(&encode_iso_dirent(*lba, *sz, false, &ucs2));
        }
        img[20 * 2048..20 * 2048 + jol_dir.len()].copy_from_slice(&jol_dir);

        // Write file extents
        for (_, lba, _, payload) in &placements {
            let off = (*lba as usize) * 2048;
            img[off..off + payload.len()].copy_from_slice(payload);
        }

        // Write PVD (LBA 16)
        let pvd = &mut img[16 * 2048..17 * 2048];
        pvd[0] = 0x01;
        pvd[1..6].copy_from_slice(b"CD001");
        pvd[6] = 0x01;
        let mut plbl = [b' '; 32];
        for (i, b) in volume_label.bytes().filter(|b| b.is_ascii()).take(32).enumerate() {
            plbl[i] = b.to_ascii_uppercase();
        }
        pvd[40..72].copy_from_slice(&plbl);
        let root19 = encode_iso_dirent(19, 2048, true, &[0x00]);
        pvd[156..156 + root19.len()].copy_from_slice(&root19);

        // Write Joliet SVD (LBA 17)
        let svd = &mut img[17 * 2048..18 * 2048];
        svd[0] = 0x02;
        svd[1..6].copy_from_slice(b"CD001");
        svd[6] = 0x01;
        let mut jlbl = [0u8; 32];
        for i in 0..16 {
            jlbl[i * 2 + 1] = b' ';
        }
        for (i, u) in volume_label.encode_utf16().take(16).enumerate() {
            let be = u.to_be_bytes();
            jlbl[i * 2] = be[0];
            jlbl[i * 2 + 1] = be[1];
        }
        svd[40..72].copy_from_slice(&jlbl);
        svd[88..91].copy_from_slice(&[0x25, 0x2F, 0x45]); // Joliet Level 3 UCS-2 escape
        let root20 = encode_iso_dirent(20, 2048, true, &[0x00]);
        svd[156..156 + root20.len()].copy_from_slice(&root20);

        // Write Terminator (LBA 18)
        let term = &mut img[18 * 2048..19 * 2048];
        term[0] = 0xFF;
        term[1..6].copy_from_slice(b"CD001");
        term[6] = 0x01;

        img
    }
}

// ============================================================================
// 8. `/Volumes` 動態掛載管理器與 Win32 `A:` / `B:` 路徑轉譯器
// ============================================================================

#[derive(Clone, Debug)]
enum MountedFs {
    Fat12(Fat12Volume),
    Fat32(Fat32Volume),
    Iso9660(Iso9660Volume),
}

pub struct RemovableVolumeManager {
    pub fdc: Fdc82077Driver,
    pub sdhci: SdhciMmcDriver,
    pub atapi: AtapiOpticalDriver,
    slots: [Option<MountedFs>; 4],
    write_protected: [bool; 4],
    tray_locked: [bool; 4],
}

impl Default for RemovableVolumeManager {
    fn default() -> Self {
        Self::new()
    }
}

impl RemovableVolumeManager {
    pub const fn new() -> Self {
        Self {
            fdc: Fdc82077Driver::new(),
            sdhci: SdhciMmcDriver::new(),
            atapi: AtapiOpticalDriver::new(),
            slots: [None, None, None, None],
            write_protected: [false; 4],
            tray_locked: [false; 4],
        }
    }

    /// 將 Win32 路徑（如 `A:\AUTOEXEC.BAT`、`B:/DATA/NOTE.TXT`、`\\.\A:`）轉為規範 VFS 路徑
    pub fn translate_win32_removable_path(raw: &str) -> Option<String> {
        let trimmed = raw.trim();
        let after_dev = if let Some(rest) = trimmed.strip_prefix(r"\\.\").or_else(|| trimmed.strip_prefix("//./")) {
            rest
        } else if let Some(rest) = trimmed.strip_prefix(r"\??\") {
            rest
        } else {
            trimmed
        };
        let bytes = after_dev.as_bytes();
        if bytes.len() < 2 || bytes[1] != b':' {
            return None;
        }
        let letter = bytes[0] as char;
        let slot = RemovableSlot::from_win32_drive_letter(letter)?;
        let tail = &after_dev[2..];
        if tail.bytes().any(|b| b < 0x20 || b == 0x7F) {
            return None;
        }
        let mut out = String::from(slot.mount_path());
        for seg in tail.split(|c| c == '\\' || c == '/') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                return None;
            }
            out.push('/');
            out.push_str(seg);
        }
        Some(out)
    }

    /// 解析 `/Volumes` 或 `/Volumes/<Slot>/<rel_path>`
    pub fn split_volumes_path(vfs_path: &str) -> Option<(Option<RemovableSlot>, &str)> {
        let p = vfs_path.trim();
        if p == "/Volumes" || p == "/Volumes/" {
            return Some((None, ""));
        }
        let rest = p.strip_prefix("/Volumes/")?;
        let (slot_str, rel) = match rest.split_once('/') {
            Some((s, r)) => (s, r),
            None => (rest, ""),
        };
        let slot = RemovableSlot::from_mount_name(slot_str)?;
        Some((Some(slot), rel))
    }

    pub fn is_mounted(&self, slot: RemovableSlot) -> bool {
        self.slots[slot.index()].is_some()
    }

    /// 回傳目前掛載狀態對應之 Win32 `GetLogicalDrives()` 位元遮罩（Bit 0=`A:`, Bit 1=`B:`, Bit 2=`C:` 固定為 1）
    pub fn win32_logical_drives_mask(&self) -> u32 {
        let mut mask = 1u32 << 2; // C: 系統磁碟固定存在
        for slot in RemovableSlot::ALL {
            if self.is_mounted(slot) {
                let bit = (slot.win32_drive_letter() as u8) - b'A';
                mask |= 1u32 << bit;
            }
        }
        mask
    }

    pub fn insert_and_mount(
        &mut self,
        slot: RemovableSlot,
        image: Vec<u8>,
        write_protected: bool,
    ) -> Result<MountedVolumeInfo, RemovableError> {
        let idx = slot.index();
        match slot {
            RemovableSlot::FloppyA => {
                self.fdc.insert_disk(0, image.clone(), write_protected)?;
            }
            RemovableSlot::FloppyB => {
                self.fdc.insert_disk(1, image.clone(), write_protected)?;
            }
            RemovableSlot::SdCard0 => {
                self.sdhci.insert_and_init_card(image.clone(), write_protected)?;
            }
            RemovableSlot::Optical0 => {
                self.atapi.load_disc(image.clone())?;
            }
        }

        let mounted = if slot == RemovableSlot::Optical0 || Self::looks_like_iso9660(&image) {
            MountedFs::Iso9660(Iso9660Volume::mount(image)?)
        } else if let Ok(f12) = Fat12Volume::mount(image.clone(), write_protected) {
            MountedFs::Fat12(f12)
        } else {
            MountedFs::Fat32(Fat32Volume::mount(image, write_protected)?)
        };

        let ro = write_protected || matches!(mounted, MountedFs::Iso9660(_));
        self.write_protected[idx] = ro;
        self.tray_locked[idx] = false;
        self.slots[idx] = Some(mounted);
        self.volume_info(slot).ok_or(RemovableError::NoMedia)
    }

    fn looks_like_iso9660(image: &[u8]) -> bool {
        let off = 16 * OPTICAL_BLOCK_BYTES;
        image.len() >= off + 6 && &image[off + 1..off + 6] == b"CD001"
    }

    pub fn set_tray_locked(&mut self, slot: RemovableSlot, locked: bool) {
        self.tray_locked[slot.index()] = locked;
        if slot == RemovableSlot::Optical0 {
            self.atapi.set_removal_lock(locked);
        }
    }

    pub fn volume_info(&self, slot: RemovableSlot) -> Option<MountedVolumeInfo> {
        let idx = slot.index();
        let fs = self.slots[idx].as_ref()?;
        let (fs_kind, label, total_bytes, free_bytes, read_only) = match fs {
            MountedFs::Fat12(v) => {
                let (t, f) = v.total_and_free_bytes();
                (RemovableFsKind::Fat12, String::from(v.label()), t, f, self.write_protected[idx])
            }
            MountedFs::Fat32(v) => {
                let (t, f) = v.total_and_free_bytes();
                (RemovableFsKind::Fat32, String::from(v.label()), t, f, self.write_protected[idx])
            }
            MountedFs::Iso9660(v) => (
                if v.is_joliet() { RemovableFsKind::Iso9660Joliet } else { RemovableFsKind::Iso9660 },
                String::from(v.label()),
                v.total_bytes(),
                0,
                true,
            ),
        };
        Some(MountedVolumeInfo {
            slot,
            fs_kind,
            label,
            total_bytes,
            free_bytes,
            read_only,
            tray_locked: self.tray_locked[idx],
        })
    }

    pub fn mounted_volumes(&self) -> Vec<MountedVolumeInfo> {
        let mut out = Vec::new();
        for slot in RemovableSlot::ALL {
            if let Some(info) = self.volume_info(slot) {
                out.push(info);
            }
        }
        out
    }

    /// 同步髒扇區至底層驅動並安全退出媒體（光碟自動發送 ATAPI `START STOP UNIT` 退片指令）
    pub fn sync_and_eject(&mut self, slot: RemovableSlot) -> Result<Vec<u8>, RemovableError> {
        let idx = slot.index();
        if self.tray_locked[idx] {
            return Err(RemovableError::BusyLocked);
        }
        let fs = self.slots[idx].take().ok_or(RemovableError::NoMedia)?;
        let final_bytes = match fs {
            MountedFs::Fat12(mut v) => {
                if v.is_dirty() {
                    self.flush_512_image_to_driver(slot, v.as_bytes())?;
                    v.clear_dirty();
                }
                v.into_bytes()
            }
            MountedFs::Fat32(mut v) => {
                if v.is_dirty() {
                    self.flush_512_image_to_driver(slot, v.as_bytes())?;
                    v.clear_dirty();
                }
                v.into_bytes()
            }
            MountedFs::Iso9660(v) => v.into_bytes(),
        };

        match slot {
            RemovableSlot::FloppyA => {
                let _ = self.fdc.eject_disk(0);
            }
            RemovableSlot::FloppyB => {
                let _ = self.fdc.eject_disk(1);
            }
            RemovableSlot::SdCard0 => {
                let _ = self.sdhci.remove_card();
            }
            RemovableSlot::Optical0 => {
                let _ = self.atapi.eject_tray()?;
            }
        }
        self.write_protected[idx] = false;
        Ok(final_bytes)
    }

    fn flush_512_image_to_driver(&mut self, slot: RemovableSlot, bytes: &[u8]) -> Result<(), RemovableError> {
        let sectors = bytes.len() / 512;
        let mut sec_buf = [0u8; 512];
        for lba in 0..sectors {
            sec_buf.copy_from_slice(&bytes[lba * 512..(lba + 1) * 512]);
            match slot {
                RemovableSlot::FloppyA => self.fdc.write_sector(0, lba as u32, &sec_buf)?,
                RemovableSlot::FloppyB => self.fdc.write_sector(1, lba as u32, &sec_buf)?,
                RemovableSlot::SdCard0 => self.sdhci.write_sector(lba as u32, &sec_buf)?,
                RemovableSlot::Optical0 => return Err(RemovableError::ReadOnlyFilesystem),
            }
        }
        Ok(())
    }

    pub fn stat_path(&self, vfs_path: &str) -> Result<RemovableEntry, RemovableError> {
        let (slot_opt, rel) = Self::split_volumes_path(vfs_path).ok_or(RemovableError::InvalidPath)?;
        let Some(slot) = slot_opt else {
            return Ok(RemovableEntry { name: String::from("Volumes"), is_dir: true, size_bytes: 0 });
        };
        let fs = self.slots[slot.index()].as_ref().ok_or(RemovableError::NoMedia)?;
        if rel.is_empty() {
            return Ok(RemovableEntry {
                name: String::from(slot.mount_name()),
                is_dir: true,
                size_bytes: 0,
            });
        }
        match fs {
            MountedFs::Fat12(v) => v.stat(rel),
            MountedFs::Fat32(v) => v.stat(rel),
            MountedFs::Iso9660(v) => v.stat(rel),
        }
    }

    pub fn list_dir_path(&self, vfs_path: &str) -> Result<Vec<RemovableEntry>, RemovableError> {
        let (slot_opt, rel) = Self::split_volumes_path(vfs_path).ok_or(RemovableError::InvalidPath)?;
        let Some(slot) = slot_opt else {
            let mut roots = Vec::new();
            for s in RemovableSlot::ALL {
                if self.is_mounted(s) {
                    roots.push(RemovableEntry {
                        name: String::from(s.mount_name()),
                        is_dir: true,
                        size_bytes: 0,
                    });
                }
            }
            return Ok(roots);
        };
        let fs = self.slots[slot.index()].as_ref().ok_or(RemovableError::NoMedia)?;
        match fs {
            MountedFs::Fat12(v) => v.list_dir(rel),
            MountedFs::Fat32(v) => v.list_dir(rel),
            MountedFs::Iso9660(v) => v.list_dir(rel),
        }
    }

    pub fn read_file_path(&self, vfs_path: &str) -> Result<Vec<u8>, RemovableError> {
        let (slot_opt, rel) = Self::split_volumes_path(vfs_path).ok_or(RemovableError::InvalidPath)?;
        let slot = slot_opt.ok_or(RemovableError::IsADirectory)?;
        let fs = self.slots[slot.index()].as_ref().ok_or(RemovableError::NoMedia)?;
        match fs {
            MountedFs::Fat12(v) => v.read_file(rel),
            MountedFs::Fat32(v) => v.read_file(rel),
            MountedFs::Iso9660(v) => v.read_file(rel),
        }
    }

    pub fn write_file_path(&mut self, vfs_path: &str, data: &[u8]) -> Result<(), RemovableError> {
        let (slot_opt, rel) = Self::split_volumes_path(vfs_path).ok_or(RemovableError::InvalidPath)?;
        let slot = slot_opt.ok_or(RemovableError::IsADirectory)?;
        let fs = self.slots[slot.index()].as_mut().ok_or(RemovableError::NoMedia)?;
        match fs {
            MountedFs::Fat12(v) => v.write_file(rel, data),
            MountedFs::Fat32(v) => v.write_file(rel, data),
            MountedFs::Iso9660(_) => Err(RemovableError::ReadOnlyFilesystem),
        }
    }

    pub fn mkdir_path(&mut self, vfs_path: &str) -> Result<(), RemovableError> {
        let (slot_opt, rel) = Self::split_volumes_path(vfs_path).ok_or(RemovableError::InvalidPath)?;
        let slot = slot_opt.ok_or(RemovableError::AlreadyExists)?;
        let fs = self.slots[slot.index()].as_mut().ok_or(RemovableError::NoMedia)?;
        match fs {
            MountedFs::Fat12(v) => v.mkdir(rel),
            MountedFs::Fat32(v) => v.mkdir(rel),
            MountedFs::Iso9660(_) => Err(RemovableError::ReadOnlyFilesystem),
        }
    }

    pub fn remove_path(&mut self, vfs_path: &str) -> Result<(), RemovableError> {
        let (slot_opt, rel) = Self::split_volumes_path(vfs_path).ok_or(RemovableError::InvalidPath)?;
        let slot = slot_opt.ok_or(RemovableError::InvalidPath)?;
        let fs = self.slots[slot.index()].as_mut().ok_or(RemovableError::NoMedia)?;
        match fs {
            MountedFs::Fat12(v) => v.remove(rel),
            MountedFs::Fat32(v) => v.remove(rel),
            MountedFs::Iso9660(_) => Err(RemovableError::ReadOnlyFilesystem),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_x3d1_fdc_fat12_dual_floppy_a_and_b() {
        let mut mgr = RemovableVolumeManager::new();

        // 1. 掛載 1.44MB FAT12 軟碟 A: 與防寫軟碟 B:
        let img_a = Fat12Volume::format_image(FLOPPY_144MB_SECTORS, "DISK_A");
        let img_b = Fat12Volume::format_image(FLOPPY_144MB_SECTORS, "DISK_B");
        let info_a = mgr.insert_and_mount(RemovableSlot::FloppyA, img_a, false).unwrap();
        let info_b = mgr.insert_and_mount(RemovableSlot::FloppyB, img_b, true).unwrap();
        assert_eq!(info_a.fs_kind, RemovableFsKind::Fat12);
        assert_eq!(info_a.label, "DISK_A");
        assert!(!info_a.read_only);
        assert!(info_b.read_only);

        // Win32 邏輯磁碟機位元遮罩：A(bit0) | B(bit1) | C(bit2) = 0b111
        assert_eq!(mgr.win32_logical_drives_mask() & 0b111, 0b111);
        assert_eq!(
            RemovableVolumeManager::translate_win32_removable_path(r"A:\DOS\AUTOEXEC.BAT").as_deref(),
            Some("/Volumes/FloppyA/DOS/AUTOEXEC.BAT")
        );
        assert_eq!(
            RemovableVolumeManager::translate_win32_removable_path(r"\\.\B:").as_deref(),
            Some("/Volumes/FloppyB")
        );
        assert_eq!(
            RemovableVolumeManager::translate_win32_removable_path(r"A:\..\sys\secret"),
            None
        );

        // 2. A: 建立目錄、8.3 檔案與 VFAT 中文長檔名讀寫覆寫刪除
        mgr.mkdir_path("/Volumes/FloppyA/DOS").unwrap();
        mgr.write_file_path("/Volumes/FloppyA/DOS/AUTOEXEC.BAT", b"@ECHO OFF\r\n").unwrap();
        mgr.write_file_path("/Volumes/FloppyA/香港軟碟說明.txt", "Liberate 軟碟測試".as_bytes()).unwrap();
        assert_eq!(
            mgr.read_file_path("/Volumes/FloppyA/DOS/AUTOEXEC.BAT").unwrap(),
            b"@ECHO OFF\r\n"
        );
        assert_eq!(
            mgr.read_file_path("/Volumes/FloppyA/香港軟碟說明.txt").unwrap(),
            "Liberate 軟碟測試".as_bytes()
        );

        // 防寫軟碟 B: 拒絕寫入
        assert_eq!(
            mgr.write_file_path("/Volumes/FloppyB/TEST.TXT", b"NO"),
            Err(RemovableError::WriteProtected)
        );

        // 3. 安全同步退片後重新掛載，確認資料已落入軟碟映像且馬達關閉
        let ejected_a = mgr.sync_and_eject(RemovableSlot::FloppyA).unwrap();
        assert!(!mgr.fdc.is_motor_on(0));
        let remounted = Fat12Volume::mount(ejected_a, true).unwrap();
        assert_eq!(remounted.read_file("香港軟碟說明.txt").unwrap(), "Liberate 軟碟測試".as_bytes());
    }

    #[test]
    fn verify_x3d1_sdhci_fat32_and_atapi_iso9660_joliet_eject() {
        let mut mgr = RemovableVolumeManager::new();

        // 1. SDHC 記憶卡 FAT32 多叢集大檔與 Unicode 長檔名讀寫
        let sd_img = Fat32Volume::format_image(8192, 2, "LIB_SDHC"); // 4 MiB SDHC
        let sd_info = mgr.insert_and_mount(RemovableSlot::SdCard0, sd_img, false).unwrap();
        assert_eq!(sd_info.fs_kind, RemovableFsKind::Fat32);
        assert_eq!(mgr.sdhci.bus_state(), SdCardBusState::Transfer);
        assert!(mgr.sdhci.is_sdhc());

        mgr.mkdir_path("/Volumes/SD0/DCIM").unwrap();
        let big_payload = vec![0x5Au8; 3500]; // 跨多個 1KiB cluster
        mgr.write_file_path("/Volumes/SD0/DCIM/相片_0001.RAW", &big_payload).unwrap();
        assert_eq!(mgr.read_file_path("/Volumes/SD0/DCIM/相片_0001.RAW").unwrap(), big_payload);
        mgr.remove_path("/Volumes/SD0/DCIM/相片_0001.RAW").unwrap();
        assert_eq!(
            mgr.read_file_path("/Volumes/SD0/DCIM/相片_0001.RAW"),
            Err(RemovableError::NotFound)
        );

        // 2. ATAPI 光碟 ISO 9660 + Joliet 雙描述子掛載、中文檔名讀取、唯讀保護與退片鎖定
        let iso_img = Iso9660Volume::build_joliet_disc_image(
            "LIBERATE_DVD",
            &[
                ("README.TXT", b"Liberate Optical Disc\n"),
                ("安裝指南.md", "# Liberate OS 光碟安裝指南".as_bytes()),
            ],
        );
        let cd_info = mgr.insert_and_mount(RemovableSlot::Optical0, iso_img, true).unwrap();
        assert_eq!(cd_info.fs_kind, RemovableFsKind::Iso9660Joliet);
        assert!(cd_info.read_only);
        assert_eq!(
            mgr.read_file_path("/Volumes/Optical0/安裝指南.md").unwrap(),
            "# Liberate OS 光碟安裝指南".as_bytes()
        );
        assert_eq!(
            mgr.write_file_path("/Volumes/Optical0/NEW.TXT", b"X"),
            Err(RemovableError::ReadOnlyFilesystem)
        );

        // 鎖定托盤時禁止退片；解鎖後發送 START STOP UNIT (0x1B, LoEj=0x02) 成功退片
        mgr.set_tray_locked(RemovableSlot::Optical0, true);
        assert_eq!(mgr.sync_and_eject(RemovableSlot::Optical0), Err(RemovableError::BusyLocked));
        mgr.set_tray_locked(RemovableSlot::Optical0, false);
        let _ = mgr.sync_and_eject(RemovableSlot::Optical0).unwrap();
        assert!(mgr.atapi.is_tray_open());
        assert_eq!(mgr.atapi.last_cdb()[0], ATAPI_OP_START_STOP_UNIT);
        assert_eq!(mgr.atapi.last_cdb()[4], 0x02);
    }
}
