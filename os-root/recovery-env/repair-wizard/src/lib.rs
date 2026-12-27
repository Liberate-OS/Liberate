// recovery-env/repair-wizard/src/lib.rs
// Liberate 安裝及修復工具 — 原生 ui-kit 流光玻璃介面、局部髒矩形游標／懸停更新與磁碟安裝修復引擎

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod recovery_img;
pub use recovery_img::{
    current_target_rec_arch_id, rec_arch_name, RecoveryEntryMeta, RecoveryImageError,
    RecoveryImageSummary, RecoveryImageView, RECOVERY_IMG_MAGIC, REC_ARCH_AARCH64,
    REC_ARCH_ANY, REC_ARCH_HEXAGON, REC_ARCH_LOONGARCH64, REC_ARCH_RISCV32,
    REC_ARCH_RISCV64, REC_ARCH_S390X, REC_ARCH_X86_64,
};

use core::fmt::Write;

use abi::branding::{LiberatePalette, RgbaColor};
use recovery_help_browser::{
    default_recovery_vfx, HelpBrowserAction, HelpBrowserState, HelpTopicId,
};
use services_compositor::{
    measure_styled_text_width, DirtyRegionSet, Rect, SceneBuilder, UiIconKind,
};
use abi::ipc_proto::VisualEffectsConfig;
use services_font::{FontFamily, FontWeight, TextStyle};
use services_i18n::{LocaleId, ALL_LOCALES};
use services_ui_kit::{
    draw_glass_surface, GlassSurfaceKind, GlassTheme, UiHitMap, UiMotionBank, WidgetSlotId,
    MAX_UI_SLOTS,
};
use services_vfs_server::{
    LbfsBlockDevice, LbfsError, LbfsVolume, BLOCK_SECTORS, INODE_FLAG_SYSTEM, LBFS_DATA_START_LBA,
    SECTOR_SIZE,
};

pub const KEY_ESC: u16 = 1;
pub const KEY_ENTER: u16 = 28;
pub const KEY_F8: u16 = 66;
pub const KEY_UP: u16 = 103;
pub const KEY_DOWN: u16 = 108;

const CURSOR_ICON_SIZE: u16 = 18;
const CURSOR_DIRTY_BOX: u32 = 30;

const PART_PRIMARY_LBA: u64 = 0;
const PART_BACKUP_LBA: u64 = 1;
const PART_TABLE_MAGIC: [u8; 8] = *b"LBPTv001";
const PART_STATE_START_LBA: u64 = 16;
const PART_STATE_SECTORS: u64 = 48;
const PART_MAIN_START_LBA: u64 = 64;

pub const SNAPSHOT_ANCHOR_LBA: u64 = 32;
const SNAPSHOT_MAGIC: [u8; 8] = *b"LBSNAP01";
pub const MAX_SNAPSHOT_PAYLOAD_BYTES: usize = 256;

const SLOT_TOP_SYS: u8 = 1;
const SLOT_TOP_HELP: u8 = 2;
const SLOT_TOP_LANG: u8 = 3;
const SLOT_FOOTER_LEFT: u8 = 4;
const SLOT_FOOTER_RIGHT: u8 = 5;
const SLOT_HOME_TOOL_BASE: u8 = 6; // 6..11
const SLOT_INSTALL_OPT1: u8 = 12;
const SLOT_INSTALL_OPT2: u8 = 13;
const SLOT_DISK_ROW_BASE: u8 = 14; // 14..17
const SLOT_DISK_CHECK: u8 = 17;
const SLOT_DISK_ERASE: u8 = 18;
const SLOT_DISK_CANCEL: u8 = 19;
const SLOT_SYSMENU_BASE: u8 = 20; // 20..24
const SLOT_LANGMENU_BASE: u8 = 25; // 25..30
const SLOT_STATIC_PANEL: u8 = 35;

#[derive(Copy, Clone)]
struct FixedBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> FixedBuf<N> {
    const fn new() -> Self {
        Self {
            buf: [0u8; N],
            len: 0,
        }
    }

    fn clear(&mut self) {
        self.len = 0;
    }

    fn set_str(&mut self, s: &str) {
        self.len = 0;
        let _ = self.write_str(s);
    }

    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

impl<const N: usize> Write for FixedBuf<N> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let bytes = s.as_bytes();
        let avail = N.saturating_sub(self.len);
        let mut take = bytes.len().min(avail);
        while take > 0 && !s.is_char_boundary(take) {
            take -= 1;
        }
        self.buf[self.len..self.len + take].copy_from_slice(&bytes[..take]);
        self.len += take;
        Ok(())
    }
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RecoveryEntryReason {
    ManualF8 = 0,
    TerminalRequest = 1,
    ConsecutiveBootFailures = 2,
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum UtilityToolId {
    DataRestore = 0,
    AutoRepair = 1,
    InstallLiberate = 2,
    DiskUtility = 3,
    BrowseHelp = 4,
}

pub const ALL_UTILITY_TOOLS: [UtilityToolId; 5] = [
    UtilityToolId::DataRestore,
    UtilityToolId::AutoRepair,
    UtilityToolId::InstallLiberate,
    UtilityToolId::DiskUtility,
    UtilityToolId::BrowseHelp,
];

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WizardPage {
    Home,
    DataRestore,
    AutoRepair,
    InstallLiberate,
    DiskUtility,
    AboutModal,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum InstallStrategy {
    PreservePersonalFiles,
    EraseEntireDisk,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WizardCommand {
    None,
    Redraw,
    ExecuteDataRestore,
    ExecuteAutoRepair,
    ExecuteInstall(InstallStrategy),
    ExecuteDiskCheckAndRepair,
    ExecuteDiskEraseAndFormat,
    RequestHttpHelpFetch,
    ContinueToDesktop,
    RebootSystem,
    ShutdownSystem,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum HitTarget {
    TopSysMenu,
    TopHelpBtn,
    TopLangMenu,
    SysMenuItem(u8),
    LangMenuItem(LocaleId),
    HomeToolRow(usize),
    InstallOptPreserve,
    InstallOptErase,
    DiskTreeRow(u8),
    DiskCheckBtn,
    DiskEraseBtn,
    DiskCancelEraseBtn,
    FooterLeft,
    FooterRight,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DiskProbeSummary {
    pub attached: bool,
    pub total_sectors: u64,
    pub primary_pt_valid: bool,
    pub backup_pt_valid: bool,
    pub filesystem_valid: bool,
    pub snapshot_available: bool,
    pub snapshot_timestamp_secs: u64,
    pub total_blocks: u32,
    pub used_blocks: u32,
    pub user_files_present: bool,
}

impl DiskProbeSummary {
    pub const fn empty() -> Self {
        Self {
            attached: false,
            total_sectors: 0,
            primary_pt_valid: false,
            backup_pt_valid: false,
            filesystem_valid: false,
            snapshot_available: false,
            snapshot_timestamp_secs: 0,
            total_blocks: 0,
            used_blocks: 0,
            user_files_present: false,
        }
    }

    #[inline]
    pub const fn is_blank_or_unformatted(&self) -> bool {
        self.attached && !self.filesystem_valid
    }

    #[inline]
    pub const fn has_any_partition_table(&self) -> bool {
        self.primary_pt_valid || self.backup_pt_valid
    }
}

// ============================================================================
// 底層分割表、還原點與安裝／修復引擎
// ============================================================================

fn compute_checksum64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xCBF2_9CE4_8422_2325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01B3);
    }
    h
}

fn encode_partition_sector(total_sectors: u64) -> [u8; SECTOR_SIZE] {
    let mut sec = [0u8; SECTOR_SIZE];
    sec[0..8].copy_from_slice(&PART_TABLE_MAGIC);
    sec[8..12].copy_from_slice(&1u32.to_le_bytes());
    sec[12..20].copy_from_slice(&total_sectors.to_le_bytes());
    sec[20..24].copy_from_slice(&2u32.to_le_bytes());

    sec[24..32].copy_from_slice(&PART_STATE_START_LBA.to_le_bytes());
    sec[32..40].copy_from_slice(&PART_STATE_SECTORS.to_le_bytes());

    let main_sectors = total_sectors.saturating_sub(PART_MAIN_START_LBA);
    sec[40..48].copy_from_slice(&PART_MAIN_START_LBA.to_le_bytes());
    sec[48..56].copy_from_slice(&main_sectors.to_le_bytes());

    let csum = compute_checksum64(&sec[0..56]);
    sec[56..64].copy_from_slice(&csum.to_le_bytes());
    sec
}

fn verify_partition_sector(sec: &[u8; SECTOR_SIZE], expected_total: u64) -> bool {
    if sec[0..8] != PART_TABLE_MAGIC {
        return false;
    }
    let ver = u32::from_le_bytes([sec[8], sec[9], sec[10], sec[11]]);
    if ver != 1 {
        return false;
    }
    let stored_total = u64::from_le_bytes([
        sec[12], sec[13], sec[14], sec[15], sec[16], sec[17], sec[18], sec[19],
    ]);
    if stored_total != expected_total {
        return false;
    }
    let stored_csum = u64::from_le_bytes([
        sec[56], sec[57], sec[58], sec[59], sec[60], sec[61], sec[62], sec[63],
    ]);
    compute_checksum64(&sec[0..56]) == stored_csum
}

pub fn write_dual_partition_table<D: LbfsBlockDevice>(dev: &mut D) -> Result<(), LbfsError> {
    let cap = dev.capacity_sectors();
    if cap < LBFS_DATA_START_LBA + (BLOCK_SECTORS as u64) * 8 {
        return Err(LbfsError::DiskTooSmall);
    }
    let sec = encode_partition_sector(cap);
    dev.write_sectors_and_flush(PART_PRIMARY_LBA, &sec)?;
    dev.write_sectors_and_flush(PART_BACKUP_LBA, &sec)?;
    Ok(())
}

pub fn save_recovery_snapshot_anchor<D: LbfsBlockDevice>(
    dev: &mut D,
    timestamp_secs: u64,
    payload: &[u8],
) -> Result<(), LbfsError> {
    if dev.capacity_sectors() <= SNAPSHOT_ANCHOR_LBA {
        return Err(LbfsError::DiskTooSmall);
    }
    let mut sec = [0u8; SECTOR_SIZE];
    let take = payload.len().min(MAX_SNAPSHOT_PAYLOAD_BYTES);
    sec[0..8].copy_from_slice(&SNAPSHOT_MAGIC);
    sec[8..16].copy_from_slice(&timestamp_secs.to_le_bytes());
    sec[16..24].copy_from_slice(&(take as u64).to_le_bytes());
    sec[24..24 + take].copy_from_slice(&payload[..take]);
    let csum = compute_checksum64(&sec[0..280]);
    sec[280..288].copy_from_slice(&csum.to_le_bytes());
    dev.write_sectors_and_flush(SNAPSHOT_ANCHOR_LBA, &sec)
}

pub fn load_recovery_snapshot_anchor<D: LbfsBlockDevice>(
    dev: &mut D,
    out_payload: &mut [u8; MAX_SNAPSHOT_PAYLOAD_BYTES],
) -> Result<Option<(u64, usize)>, LbfsError> {
    if dev.capacity_sectors() <= SNAPSHOT_ANCHOR_LBA {
        return Ok(None);
    }
    let mut sec = [0u8; SECTOR_SIZE];
    dev.read_sectors(SNAPSHOT_ANCHOR_LBA, &mut sec)?;
    if sec[0..8] != SNAPSHOT_MAGIC {
        return Ok(None);
    }
    let csum = u64::from_le_bytes([
        sec[280], sec[281], sec[282], sec[283], sec[284], sec[285], sec[286], sec[287],
    ]);
    if compute_checksum64(&sec[0..280]) != csum {
        return Ok(None);
    }
    let ts = u64::from_le_bytes([
        sec[8], sec[9], sec[10], sec[11], sec[12], sec[13], sec[14], sec[15],
    ]);
    let len = (u64::from_le_bytes([
        sec[16], sec[17], sec[18], sec[19], sec[20], sec[21], sec[22], sec[23],
    ]) as usize)
        .min(MAX_SNAPSHOT_PAYLOAD_BYTES);
    out_payload[..len].copy_from_slice(&sec[24..24 + len]);
    Ok(Some((ts, len)))
}

pub fn probe_disk_status<D: LbfsBlockDevice>(
    dev: &mut D,
    scratch_vol: &mut LbfsVolume,
) -> DiskProbeSummary {
    let cap = dev.capacity_sectors();
    if cap == 0 {
        return DiskProbeSummary::empty();
    }
    let mut sec0 = [0u8; SECTOR_SIZE];
    let mut sec1 = [0u8; SECTOR_SIZE];
    let p0 = dev.read_sectors(PART_PRIMARY_LBA, &mut sec0).is_ok()
        && verify_partition_sector(&sec0, cap);
    let p1 = dev.read_sectors(PART_BACKUP_LBA, &mut sec1).is_ok()
        && verify_partition_sector(&sec1, cap);

    let mut snap_buf = [0u8; MAX_SNAPSHOT_PAYLOAD_BYTES];
    let (snap_ok, snap_ts) = match load_recovery_snapshot_anchor(dev, &mut snap_buf) {
        Ok(Some((ts, _))) => (true, ts),
        _ => (false, 0),
    };

    match scratch_vol.mount(dev) {
        Ok(stats) => {
            let mut entries = [services_vfs_server::DirEntry::empty(); 8];
            let has_users = scratch_vol
                .list_dir("/Users", &mut entries)
                .map(|n| n > 0)
                .unwrap_or(false)
                || scratch_vol
                    .list_dir("/home", &mut entries)
                    .map(|n| n > 0)
                    .unwrap_or(false);
            DiskProbeSummary {
                attached: true,
                total_sectors: cap,
                primary_pt_valid: p0,
                backup_pt_valid: p1,
                filesystem_valid: true,
                snapshot_available: snap_ok,
                snapshot_timestamp_secs: snap_ts,
                total_blocks: stats.total_blocks,
                used_blocks: stats.used_blocks,
                user_files_present: has_users,
            }
        }
        Err(_) => DiskProbeSummary {
            attached: true,
            total_sectors: cap,
            primary_pt_valid: p0,
            backup_pt_valid: p1,
            filesystem_valid: false,
            snapshot_available: snap_ok,
            snapshot_timestamp_secs: snap_ts,
            total_blocks: 0,
            used_blocks: 0,
            user_files_present: false,
        },
    }
}

fn ensure_standard_directories<D: LbfsBlockDevice>(
    vol: &mut LbfsVolume,
    dev: &mut D,
    now_secs: u64,
) -> Result<usize, LbfsError> {
    let mut created = 0usize;
    for dir in ["/sys", "/apps", "/Users", "/Users/Shared", "/home", "/tmp"] {
        if vol.stat(dir).is_err() {
            vol.mkdir(dev, dir, now_secs)?;
            created += 1;
        }
    }
    Ok(created)
}

pub fn perform_install_liberate<D, F>(
    dev: &mut D,
    vol: &mut LbfsVolume,
    strategy: InstallStrategy,
    now_secs: u64,
    mut seed_system_assets: F,
) -> Result<usize, LbfsError>
where
    D: LbfsBlockDevice,
    F: FnMut(&mut LbfsVolume, &mut D, u64) -> Result<usize, LbfsError>,
{
    let can_preserve = strategy == InstallStrategy::PreservePersonalFiles && vol.mount(dev).is_ok();
    write_dual_partition_table(dev)?;

    if !can_preserve {
        vol.format_and_seed_default_tree(dev, now_secs)?;
    }

    let mut touched = ensure_standard_directories(vol, dev, now_secs)?;
    vol.write_file_with_flags(
        dev,
        "/sys/os-release",
        b"NAME=\"Liberate\"\nVERSION=\"0.1\"\nSTATUS=\"INSTALLED\"\n",
        INODE_FLAG_SYSTEM,
        now_secs,
    )?;
    touched += 1;
    touched += seed_system_assets(vol, dev, now_secs)?;
    Ok(touched)
}

pub fn perform_auto_system_repair<D, F>(
    dev: &mut D,
    vol: &mut LbfsVolume,
    now_secs: u64,
    mut repair_system_assets: F,
) -> Result<usize, LbfsError>
where
    D: LbfsBlockDevice,
    F: FnMut(&mut LbfsVolume, &mut D, u64) -> Result<usize, LbfsError>,
{
    let cap = dev.capacity_sectors();
    if cap < LBFS_DATA_START_LBA + (BLOCK_SECTORS as u64) * 8 {
        return Err(LbfsError::DiskTooSmall);
    }

    let mut repaired = 0usize;
    let mut s0 = [0u8; SECTOR_SIZE];
    let mut s1 = [0u8; SECTOR_SIZE];
    let ok0 = dev.read_sectors(PART_PRIMARY_LBA, &mut s0).is_ok() && verify_partition_sector(&s0, cap);
    let ok1 = dev.read_sectors(PART_BACKUP_LBA, &mut s1).is_ok() && verify_partition_sector(&s1, cap);
    if !ok0 || !ok1 {
        write_dual_partition_table(dev)?;
        repaired += 1;
    }

    vol.mount(dev)?;
    repaired += ensure_standard_directories(vol, dev, now_secs)?;
    if vol.stat("/sys/os-release").is_err() {
        vol.write_file_with_flags(
            dev,
            "/sys/os-release",
            b"NAME=\"Liberate\"\nVERSION=\"0.1\"\nSTATUS=\"REPAIRED\"\n",
            INODE_FLAG_SYSTEM,
            now_secs,
        )?;
        repaired += 1;
    }
    repaired += repair_system_assets(vol, dev, now_secs)?;
    Ok(repaired)
}

pub fn perform_disk_check_and_repair<D: LbfsBlockDevice>(
    dev: &mut D,
    vol: &mut LbfsVolume,
    now_secs: u64,
) -> Result<usize, LbfsError> {
    perform_auto_system_repair(dev, vol, now_secs, |_v, _d, _t| Ok(0))
}

pub fn perform_disk_erase_and_format<D: LbfsBlockDevice>(
    dev: &mut D,
    vol: &mut LbfsVolume,
    now_secs: u64,
) -> Result<(), LbfsError> {
    write_dual_partition_table(dev)?;
    vol.format_and_seed_default_tree(dev, now_secs)?;
    let _ = ensure_standard_directories(vol, dev, now_secs)?;
    Ok(())
}

// ============================================================================
// 原生 ui-kit 狀態機與流光玻璃渲染器（支援局部髒矩形更新）
// ============================================================================

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum NoticeKind {
    None,
    AutoEnteredAfterBootFailures,
    RestoreCompleted,
    RepairCompleted(u16),
    InstallCompletedBlankAutoFormatted,
    InstallCompletedPreserved,
    InstallCompletedCleanErase,
    DiskCheckHealthy,
    DiskCheckRepaired(u16),
    DiskFormatCompleted,
    DiskErrorNoDrive,
    DiskErrorCorruptNeedInstall,
}

struct UiCopy {
    app_title: &'static str,
    subtitle_choose: &'static str,
    menu_about: &'static str,
    menu_continue_os: &'static str,
    menu_restart: &'static str,
    menu_shutdown: &'static str,
    btn_continue: &'static str,
    btn_back: &'static str,
    btn_close: &'static str,

    tool_restore_title: &'static str,
    tool_restore_desc: &'static str,
    tool_repair_title: &'static str,
    tool_repair_desc: &'static str,
    tool_install_title: &'static str,
    tool_install_desc: &'static str,
    tool_disk_title: &'static str,
    tool_disk_desc: &'static str,
    tool_help_title: &'static str,
    tool_help_desc: &'static str,

    restore_heading: &'static str,
    restore_body_1: &'static str,
    restore_body_2: &'static str,
    restore_has_point: &'static str,
    restore_default_point: &'static str,
    btn_start_restore: &'static str,

    repair_heading: &'static str,
    repair_body_1: &'static str,
    repair_body_2: &'static str,
    btn_start_repair: &'static str,

    install_heading: &'static str,
    install_blank_note_1: &'static str,
    install_blank_note_2: &'static str,
    install_opt_preserve_title: &'static str,
    install_opt_preserve_desc: &'static str,
    install_opt_erase_title: &'static str,
    install_opt_erase_desc: &'static str,
    btn_start_install: &'static str,

    disk_heading: &'static str,
    disk_drive_name: &'static str,
    disk_part_state: &'static str,
    disk_part_main: &'static str,
    disk_unallocated: &'static str,
    btn_disk_check: &'static str,
    btn_disk_erase: &'static str,
    btn_disk_confirm_erase: &'static str,
    btn_cancel: &'static str,

    about_line_1: &'static str,
    about_line_2: &'static str,
}

const fn copy_for_locale(locale: LocaleId) -> UiCopy {
    match locale {
        LocaleId::ZhHk => UiCopy {
            app_title: "Liberate 安裝及修復工具",
            subtitle_choose: "請選擇您要執行的安裝或系統維護項目",
            menu_about: "關於安裝及修復工具",
            menu_continue_os: "結束並啟動 Liberate",
            menu_restart: "重新啟動",
            menu_shutdown: "關機",
            btn_continue: "繼續",
            btn_back: "返回",
            btn_close: "關閉",

            tool_restore_title: "資料還原",
            tool_restore_desc: "將系統設定恢復至上一次正常運作的狀態，個人檔案會完整保留",
            tool_repair_title: "自動系統修復",
            tool_repair_desc: "自動檢查啟動磁碟並修復損壞或遺失的系統檔案",
            tool_install_title: "安裝 Liberate",
            tool_install_desc: "安裝於全新空白硬碟（自動完成分割與格式化）或重新安裝系統",
            tool_disk_title: "磁碟工具程式",
            tool_disk_desc: "檢視硬碟容量、檢查與修復磁碟狀態，或手動分割與格式化",
            tool_help_title: "通過瀏覽器查閱說明",
            tool_help_desc: "開啟說明瀏覽器閱讀操作指南，或連線瀏覽支援網頁",

            restore_heading: "將系統還原至正常狀態",
            restore_body_1: "此功能會恢復系統設定、桌面排列與啟動狀態。",
            restore_body_2: "您的個人文件、帳戶與資料夾會完整保留，不會被刪除。",
            restore_has_point: "已找到上一次正常啟動的系統還原紀錄",
            restore_default_point: "將恢復為標準穩定系統設定（保留所有個人檔案）",
            btn_start_restore: "開始還原",

            repair_heading: "自動檢查並修復系統",
            repair_body_1: "系統會自動檢查磁碟分割區、核心目錄及內建應用程式是否完整。",
            repair_body_2: "只針對損壞或缺失的系統檔案進行修復，無須重新安裝整個系統。",
            btn_start_repair: "開始檢查並修復",

            install_heading: "安裝 Liberate 至目標硬碟",
            install_blank_note_1: "您無須先開啟磁碟工具手動格式化空白硬碟。",
            install_blank_note_2: "按下「開始安裝」後，安裝程式會自動完成磁碟分割與格式化並安裝系統。",
            install_opt_preserve_title: "保留個人資料並重新安裝系統（建議）",
            install_opt_preserve_desc: "完整保留您的個人檔案與帳戶，只重新安裝系統檔案",
            install_opt_erase_title: "抹除整隻磁碟並全新安裝",
            install_opt_erase_desc: "清空此硬碟上的所有資料，重新分割並安裝全新系統",
            btn_start_install: "開始安裝",

            disk_heading: "磁碟與分割區管理",
            disk_drive_name: "內建硬碟",
            disk_part_state: "系統啟動與設定區",
            disk_part_main: "Liberate 主磁碟區",
            disk_unallocated: "尚未分割的空白空間",
            btn_disk_check: "檢查並修復磁碟",
            btn_disk_erase: "抹除並重新分割",
            btn_disk_confirm_erase: "確定抹除所有資料",
            btn_cancel: "取消",

            about_line_1: "Liberate 安裝及修復工具（版本 0.1）",
            about_line_2: "提供系統安裝、自動分割格式化、資料還原、自動修復與說明瀏覽功能。",
        },
        LocaleId::ZhCn => UiCopy {
            app_title: "Liberate 安装及修复工具",
            subtitle_choose: "请选择您要执行的安装或系统维护项目",
            menu_about: "关于安装及修复工具",
            menu_continue_os: "退出并启动 Liberate",
            menu_restart: "重新启动",
            menu_shutdown: "关机",
            btn_continue: "继续",
            btn_back: "返回",
            btn_close: "关闭",

            tool_restore_title: "数据还原",
            tool_restore_desc: "将系统设置恢复至上一次正常工作的状态，个人文件完整保留",
            tool_repair_title: "自动系统修复",
            tool_repair_desc: "自动检查启动磁盘并修复损坏或缺失的系统文件",
            tool_install_title: "安装 Liberate",
            tool_install_desc: "安装于全新空白硬盘（自动完成分区与格式化）或重新安装系统",
            tool_disk_title: "磁盘工具",
            tool_disk_desc: "查看硬盘容量、检查与修复磁盘状态，或手动分区与格式化",
            tool_help_title: "通过浏览器查阅说明",
            tool_help_desc: "打开说明浏览器阅读操作指南，或联网浏览支持网页",

            restore_heading: "将系统还原至正常状态",
            restore_body_1: "此功能会恢复系统设置、桌面排列与启动状态。",
            restore_body_2: "您的个人文件、账户与文件夹会完整保留，不会被删除。",
            restore_has_point: "已找到上一次正常启动的系统还原记录",
            restore_default_point: "将恢复为标准稳定系统设置（保留所有个人文件）",
            btn_start_restore: "开始还原",

            repair_heading: "自动检查并修复系统",
            repair_body_1: "系统会自动检查磁盘分区、核心目录及内置应用程序是否完整。",
            repair_body_2: "仅针对损坏或缺失的系统文件进行修复，无须重新安装整个系统。",
            btn_start_repair: "开始检查并修复",

            install_heading: "安装 Liberate 至目标硬盘",
            install_blank_note_1: "您无须先开启磁盘工具手动格式化空白硬盘。",
            install_blank_note_2: "点击“开始安装”后，安装程序会自动完成磁盘分区与格式化并安装系统。",
            install_opt_preserve_title: "保留个人数据并重新安装系统（推荐）",
            install_opt_preserve_desc: "完整保留您的个人文件与账户，仅重新安装系统文件",
            install_opt_erase_title: "抹掉整块磁盘并全新安装",
            install_opt_erase_desc: "清空此硬盘上的所有数据，重新分区并安装全新系统",
            btn_start_install: "开始安装",

            disk_heading: "磁盘与分区管理",
            disk_drive_name: "内置硬盘",
            disk_part_state: "系统启动与设置区",
            disk_part_main: "Liberate 主磁盘区",
            disk_unallocated: "尚未分区的空白空间",
            btn_disk_check: "检查并修复磁盘",
            btn_disk_erase: "抹掉并重新分区",
            btn_disk_confirm_erase: "确定抹掉所有数据",
            btn_cancel: "取消",

            about_line_1: "Liberate 安装及修复工具（版本 0.1）",
            about_line_2: "提供系统安装、自动分区格式化、数据还原、自动修复与说明浏览功能。",
        },
        LocaleId::JaJp => UiCopy {
            app_title: "Liberate インストールと修復",
            subtitle_choose: "実行するインストールまたは修復メニューを選択してください",
            menu_about: "このツールについて",
            menu_continue_os: "終了して Liberate を起動",
            menu_restart: "再起動",
            menu_shutdown: "システム終了",
            btn_continue: "続ける",
            btn_back: "戻る",
            btn_close: "閉じる",

            tool_restore_title: "データの復元",
            tool_restore_desc: "個人ファイルを保持したまま、システム設定を前回の正常な状態に戻します",
            tool_repair_title: "自動システム修復",
            tool_repair_desc: "起動ディスクを検査し、破損または不足しているシステムファイルを修復します",
            tool_install_title: "Liberate をインストール",
            tool_install_desc: "新品ディスクへの自動分割・フォーマット導入、または再インストール",
            tool_disk_title: "ディスクユーティリティ",
            tool_disk_desc: "容量の確認、ディスクの検査・修復、手動での分割と初期化を行います",
            tool_help_title: "ブラウザで説明を表示",
            tool_help_desc: "操作ガイドの閲覧やネットワーク経由でのサポートページ表示",

            restore_heading: "システムを正常な状態へ復元",
            restore_body_1: "システム設定と起動状態を前回の正常な記録に戻します。",
            restore_body_2: "個人の書類やアカウントデータは削除されずそのまま保持されます。",
            restore_has_point: "前回正常起動時の復元ポイントが見つかりました",
            restore_default_point: "標準の安定した設定へ復元します（個人ファイルは保持）",
            btn_start_restore: "復元を開始",

            repair_heading: "システムの自動検査と修復",
            repair_body_1: "ディスク構成、システムフォルダ、標準アプリの状態を自動的に確認します。",
            repair_body_2: "問題のあるシステムファイルのみを修復します。",
            btn_start_repair: "検査と修復を開始",

            install_heading: "Liberate のインストール",
            install_blank_note_1: "事前にディスクユーティリティを開いて空のディスクを手動でフォーマットする必要はありません。",
            install_blank_note_2: "「インストール開始」を押すと、分割とフォーマットが自動的に行われます。",
            install_opt_preserve_title: "個人データを残して再インストール（推奨）",
            install_opt_preserve_desc: "個人ファイルとアカウントを保持し、システムのみ再導入します",
            install_opt_erase_title: "ディスク全体を消去して新規インストール",
            install_opt_erase_desc: "ディスク内の全データを消去し、最初からインストールします",
            btn_start_install: "インストール開始",

            disk_heading: "ディスクとパーティションの管理",
            disk_drive_name: "内蔵ディスク",
            disk_part_state: "システム起動・設定領域",
            disk_part_main: "Liberate メイン領域",
            disk_unallocated: "未割り当ての空き領域",
            btn_disk_check: "ディスクを検査・修復",
            btn_disk_erase: "消去して再分割",
            btn_disk_confirm_erase: "全データの消去を確定",
            btn_cancel: "キャンセル",

            about_line_1: "Liberate インストールと修復ツール (0.1)",
            about_line_2: "自動フォーマット導入、データ復元、システム修復およびヘルプ機能を提供します。",
        },
        LocaleId::KoKr => UiCopy {
            app_title: "Liberate 설치 및 복구 도구",
            subtitle_choose: "실행할 설치 또는 시스템 유지보수 항목을 선택하십시오",
            menu_about: "설치 및 복구 도구 정보",
            menu_continue_os: "종료 후 Liberate 시작",
            menu_restart: "다시 시작",
            menu_shutdown: "시스템 종료",
            btn_continue: "계속",
            btn_back: "뒤로",
            btn_close: "닫기",

            tool_restore_title: "데이터 복원",
            tool_restore_desc: "개인 파일을 유지하면서 시스템 설정을 이전 정상 상태로 되돌립니다",
            tool_repair_title: "자동 시스템 복구",
            tool_repair_desc: "시동 디스크를 검사하고 손상되거나 누락된 시스템 파일을 복구합니다",
            tool_install_title: "Liberate 설치",
            tool_install_desc: "새 빈 디스크에 자동 분할·포맷 설치 또는 기존 시스템 재설치",
            tool_disk_title: "디스크 유틸리티",
            tool_disk_desc: "디스크 용량 확인, 디스크 검사 및 복구, 수동 분할 및 포맷",
            tool_help_title: "브라우저로 설명 보기",
            tool_help_desc: "사용 설명서를 읽거나 네트워크로 지원 웹 페이지를 엽니다",

            restore_heading: "시스템을 정상 상태로 복원",
            restore_body_1: "시스템 설정과 시작 상태를 이전 정상 기록으로 복원합니다.",
            restore_body_2: "개인 문서와 사용자 계정은 삭제되지 않고 그대로 유지됩니다.",
            restore_has_point: "이전 정상 부팅 복원 기록을 찾았습니다",
            restore_default_point: "표준 안정 설정으로 복원합니다 (개인 파일 유지)",
            btn_start_restore: "복원 시작",

            repair_heading: "자동 시스템 검사 및 복구",
            repair_body_1: "디스크 구조와 핵심 시스템 파일을 자동으로 확인합니다.",
            repair_body_2: "손상되거나 누락된 시스템 항목만 복구합니다.",
            btn_start_repair: "검사 및 복구 시작",

            install_heading: "Liberate 설치",
            install_blank_note_1: "디스크 유틸리티를 먼저 열어 새 디스크를 수동으로 포맷할 필요가 없습니다.",
            install_blank_note_2: "'설치 시작'을 누르면 분할과 포맷이 자동으로 완료됩니다.",
            install_opt_preserve_title: "개인 데이터를 유지하고 다시 설치 (권장)",
            install_opt_preserve_desc: "개인 파일과 계정을 유지한 채 시스템 파일만 다시 설치합니다",
            install_opt_erase_title: "전체 디스크 지우기 및 새로 설치",
            install_opt_erase_desc: "디스크의 모든 데이터를 지우고 처음부터 새로 설치합니다",
            btn_start_install: "설치 시작",

            disk_heading: "디스크 및 파티션 관리",
            disk_drive_name: "내장 디스크",
            disk_part_state: "시스템 시작 및 설정 영역",
            disk_part_main: "Liberate 기본 영역",
            disk_unallocated: "분할되지 않은 빈 공간",
            btn_disk_check: "디스크 검사 및 복구",
            btn_disk_erase: "지우기 및 다시 분할",
            btn_disk_confirm_erase: "모든 데이터 지우기 확인",
            btn_cancel: "취소",

            about_line_1: "Liberate 설치 및 복구 도구 (버전 0.1)",
            about_line_2: "자동 포맷 설치, 데이터 복원, 자동 복구 및 도움말 브라우저를 제공합니다.",
        },
        LocaleId::EnUs => UiCopy {
            app_title: "Liberate Setup & Repair",
            subtitle_choose: "Choose an installation or maintenance tool below",
            menu_about: "About Setup & Repair",
            menu_continue_os: "Exit & Start Liberate",
            menu_restart: "Restart",
            menu_shutdown: "Shut Down",
            btn_continue: "Continue",
            btn_back: "Back",
            btn_close: "Close",

            tool_restore_title: "Data Restore",
            tool_restore_desc: "Restore system settings to the last working state while keeping personal files",
            tool_repair_title: "Automatic System Repair",
            tool_repair_desc: "Scan the startup drive and repair damaged or missing system files",
            tool_install_title: "Install Liberate",
            tool_install_desc: "Install on a blank drive (auto-partitions & formats) or reinstall system",
            tool_disk_title: "Disk Utility",
            tool_disk_desc: "Inspect drive capacity, check & repair disk health, or format manually",
            tool_help_title: "Browse Help",
            tool_help_desc: "Read setup and troubleshooting guides or browse online support pages",

            restore_heading: "Restore System Settings",
            restore_body_1: "Restores your system configuration, desktop layout, and startup state.",
            restore_body_2: "Your personal documents and user folders are kept intact.",
            restore_has_point: "Found a saved restore point from your last normal startup",
            restore_default_point: "Will restore clean default settings while keeping personal files",
            btn_start_restore: "Restore Now",

            repair_heading: "Automatic System Check & Repair",
            repair_body_1: "Checks partition structure, core folders, and built-in system apps.",
            repair_body_2: "Repairs only damaged or missing system files without wiping your drive.",
            btn_start_repair: "Check & Repair",

            install_heading: "Install Liberate",
            install_blank_note_1: "You do not need to open Disk Utility first to format a blank drive manually.",
            install_blank_note_2: "Click Install Now to automatically partition, format, and set up this drive.",
            install_opt_preserve_title: "Keep personal files and reinstall system (Recommended)",
            install_opt_preserve_desc: "Preserves your personal folders and accounts while refreshing system files",
            install_opt_erase_title: "Erase entire drive and perform a clean install",
            install_opt_erase_desc: "Removes all data on this drive and installs a fresh copy of Liberate",
            btn_start_install: "Install Now",

            disk_heading: "Disk & Partition Management",
            disk_drive_name: "Internal Drive",
            disk_part_state: "System Startup & Settings",
            disk_part_main: "Liberate Main Volume",
            disk_unallocated: "Unpartitioned Free Space",
            btn_disk_check: "Check & Repair Disk",
            btn_disk_erase: "Erase & Repartition",
            btn_disk_confirm_erase: "Confirm Erase All Data",
            btn_cancel: "Cancel",

            about_line_1: "Liberate Setup & Repair Tools (Version 0.1)",
            about_line_2: "Provides guided installation, automatic drive setup, restore, repair, and help.",
        },
    }
}

const fn locale_display_name(locale: LocaleId) -> &'static str {
    match locale {
        LocaleId::ZhHk => "繁體中文",
        LocaleId::ZhCn => "简体中文",
        LocaleId::JaJp => "日本語",
        LocaleId::KoKr => "한국어",
        LocaleId::EnUs => "English",
    }
}

pub struct RepairWizardState {
    screen_w: u32,
    screen_h: u32,
    locale: LocaleId,
    entry_reason: RecoveryEntryReason,
    vfx: VisualEffectsConfig,
    motion: UiMotionBank,
    hit_map: UiHitMap<HitTarget>,
    slot_rects: [Rect; MAX_UI_SLOTS],
    hovered_slot: Option<WidgetSlotId>,
    page: WizardPage,
    selected_tool_idx: usize,
    install_strategy: InstallStrategy,
    disk_selected_row: u8,
    confirming_disk_erase: bool,
    sys_menu_open: bool,
    lang_menu_open: bool,
    cursor_x: i32,
    cursor_y: i32,
    last_drawn_cursor: (i32, i32),
    last_drawn_help_rect: Option<Rect>,
    disk: DiskProbeSummary,
    notice: NoticeKind,
    pub help_browser: HelpBrowserState,

    disk_title_line: FixedBuf<96>,
    disk_badge_line: FixedBuf<96>,
    disk_usage_line: FixedBuf<96>,
    part1_info_line: FixedBuf<96>,
    part2_info_line: FixedBuf<96>,
    notice_title_line: FixedBuf<96>,
    notice_detail_line: FixedBuf<160>,
}

impl RepairWizardState {
    pub fn new(screen_w: u32, screen_h: u32, locale: LocaleId, reason: RecoveryEntryReason) -> Self {
        let notice = if reason == RecoveryEntryReason::ConsecutiveBootFailures {
            NoticeKind::AutoEnteredAfterBootFailures
        } else {
            NoticeKind::None
        };
        let sw = screen_w.max(640);
        let sh = screen_h.max(480);
        let cx = (sw / 2) as i32;
        let cy = (sh / 2) as i32;
        let mut st = Self {
            screen_w: sw,
            screen_h: sh,
            locale,
            entry_reason: reason,
            vfx: default_recovery_vfx(),
            motion: UiMotionBank::new(),
            hit_map: UiHitMap::new(),
            slot_rects: [Rect::new(0, 0, 0, 0); MAX_UI_SLOTS],
            hovered_slot: None,
            page: WizardPage::Home,
            selected_tool_idx: if reason == RecoveryEntryReason::ConsecutiveBootFailures {
                1
            } else {
                2
            },
            install_strategy: InstallStrategy::PreservePersonalFiles,
            disk_selected_row: 0,
            confirming_disk_erase: false,
            sys_menu_open: false,
            lang_menu_open: false,
            cursor_x: cx,
            cursor_y: cy,
            last_drawn_cursor: (cx, cy),
            last_drawn_help_rect: None,
            disk: DiskProbeSummary::empty(),
            notice,
            help_browser: HelpBrowserState::new(),
            disk_title_line: FixedBuf::new(),
            disk_badge_line: FixedBuf::new(),
            disk_usage_line: FixedBuf::new(),
            part1_info_line: FixedBuf::new(),
            part2_info_line: FixedBuf::new(),
            notice_title_line: FixedBuf::new(),
            notice_detail_line: FixedBuf::new(),
        };
        st.refresh_formatted_strings();
        st.rebuild_hit_map();
        st
    }

    #[inline]
    pub const fn entry_reason(&self) -> RecoveryEntryReason {
        self.entry_reason
    }

    #[inline]
    pub const fn locale(&self) -> LocaleId {
        self.locale
    }

    #[inline]
    pub const fn page(&self) -> WizardPage {
        self.page
    }

    #[inline]
    pub const fn cursor_pos(&self) -> (i32, i32) {
        (self.cursor_x, self.cursor_y)
    }

    #[inline]
    pub const fn disk_summary(&self) -> DiskProbeSummary {
        self.disk
    }

    pub fn set_visual_effects(&mut self, mut vfx: VisualEffectsConfig) {
        // 保持流光玻璃半透明質感，同時略過大型視窗多重模糊陰影以提升軟件模擬幀率
        vfx.ambient_shadows = false;
        self.vfx = vfx;
        self.help_browser.set_visual_effects(vfx);
    }

    pub fn set_locale(&mut self, locale: LocaleId) {
        self.locale = locale;
        self.refresh_formatted_strings();
        self.rebuild_hit_map();
    }

    pub fn set_screen_bounds(&mut self, w: u32, h: u32) {
        let nw = w.max(640);
        let nh = h.max(480);
        if nw != self.screen_w || nh != self.screen_h {
            self.screen_w = nw;
            self.screen_h = nh;
            self.cursor_x = self.cursor_x.clamp(0, (self.screen_w - 1) as i32);
            self.cursor_y = self.cursor_y.clamp(0, (self.screen_h - 1) as i32);
            self.help_browser.clamp_geometry(self.screen_w, self.screen_h);
            self.rebuild_hit_map();
        }
    }

    pub fn main_window_rect(&self) -> Rect {
        let ww = 740u32.min(self.screen_w.saturating_sub(24));
        let wh = 510u32.min(self.screen_h.saturating_sub(52));
        let wx = self.screen_w.saturating_sub(ww) / 2;
        let wy = 32 + self.screen_h.saturating_sub(32).saturating_sub(wh) / 2;
        Rect::new(wx, wy, ww, wh)
    }

    #[inline]
    pub fn main_window_dirty_rect(&self) -> Rect {
        let r = self.main_window_rect();
        Rect::new(
            r.x.saturating_sub(4),
            r.y.saturating_sub(4),
            (r.w + 8).min(self.screen_w),
            (r.h + 8).min(self.screen_h),
        )
    }

    #[inline]
    pub fn cursor_dirty_rect_at(&self, pos: (i32, i32)) -> Rect {
        let x = pos.0.max(0) as u32;
        let y = pos.1.max(0) as u32;
        Rect::new(
            x.saturating_sub(2),
            y.saturating_sub(2),
            CURSOR_DIRTY_BOX,
            CURSOR_DIRTY_BOX,
        )
    }

    #[inline]
    pub fn has_pending_visual_delta(&self) -> bool {
        let cur_help = if self.help_browser.is_visible() {
            Some(self.help_browser.window_rect())
        } else {
            None
        };
        (self.cursor_x, self.cursor_y) != self.last_drawn_cursor
            || cur_help != self.last_drawn_help_rect
    }

    /// 將合併後之游標位移與說明視窗拖曳範圍寫入 `DirtyRegionSet`（每幀最多產生 2~4 個小矩形）
    pub fn commit_frame_dirty(&mut self, dirty: &mut DirtyRegionSet) {
        let cur_help = if self.help_browser.is_visible() {
            Some(self.help_browser.window_rect())
        } else {
            None
        };
        if cur_help != self.last_drawn_help_rect {
            if let Some(prev_r) = self.last_drawn_help_rect {
                dirty.mark_dirty(prev_r);
            }
            if let Some(now_r) = cur_help {
                dirty.mark_dirty(now_r);
            }
            self.last_drawn_help_rect = cur_help;
        }

        let now_cur = (self.cursor_x, self.cursor_y);
        if now_cur != self.last_drawn_cursor {
            dirty.mark_dirty(self.cursor_dirty_rect_at(self.last_drawn_cursor));
            dirty.mark_dirty(self.cursor_dirty_rect_at(now_cur));
            self.last_drawn_cursor = now_cur;
        }
    }

    fn register_hit(&mut self, slot: u8, rect: Rect, target: HitTarget) {
        let sid = WidgetSlotId(slot);
        if sid.index() < MAX_UI_SLOTS {
            self.slot_rects[sid.index()] = rect;
        }
        self.hit_map.push(sid, rect, target, true);
    }

    fn rebuild_hit_map(&mut self) {
        self.hit_map = UiHitMap::new();
        self.slot_rects = [Rect::new(0, 0, 0, 0); MAX_UI_SLOTS];

        let sw = self.screen_w;
        self.register_hit(SLOT_TOP_SYS, Rect::new(8, 3, 250, 24), HitTarget::TopSysMenu);
        self.register_hit(
            SLOT_TOP_HELP,
            Rect::new(sw.saturating_sub(256), 3, 104, 24),
            HitTarget::TopHelpBtn,
        );
        self.register_hit(
            SLOT_TOP_LANG,
            Rect::new(sw.saturating_sub(144), 3, 134, 24),
            HitTarget::TopLangMenu,
        );

        if self.sys_menu_open {
            for idx in 0..4u8 {
                self.register_hit(
                    SLOT_SYSMENU_BASE + idx,
                    Rect::new(14, 38 + (idx as u32) * 32, 222, 28),
                    HitTarget::SysMenuItem(idx),
                );
            }
            return;
        }

        if self.lang_menu_open {
            let lx = sw.saturating_sub(160);
            for (idx, &loc) in ALL_LOCALES.iter().enumerate() {
                self.register_hit(
                    SLOT_LANGMENU_BASE + (idx as u8),
                    Rect::new(lx + 6, 36 + (idx as u32) * 30, 138, 26),
                    HitTarget::LangMenuItem(loc),
                );
            }
            return;
        }

        let wb = self.main_window_rect();
        let fy = wb.y + wb.h - 52;
        let back_rect = Rect::new(wb.x + 24, fy, 124, 36);
        let right_rect = Rect::new(wb.x + wb.w - 184, fy, 160, 36);

        match self.page {
            WizardPage::Home => {
                let list_y = wb.y + 94;
                for idx in 0..5usize {
                    self.register_hit(
                        SLOT_HOME_TOOL_BASE + (idx as u8),
                        Rect::new(wb.x + 24, list_y + (idx as u32) * 60, wb.w - 48, 54),
                        HitTarget::HomeToolRow(idx),
                    );
                }
                self.register_hit(SLOT_FOOTER_LEFT, back_rect, HitTarget::FooterLeft);
                self.register_hit(SLOT_FOOTER_RIGHT, right_rect, HitTarget::FooterRight);
            }
            WizardPage::AboutModal | WizardPage::DataRestore | WizardPage::AutoRepair => {
                self.register_hit(SLOT_FOOTER_LEFT, back_rect, HitTarget::FooterLeft);
                self.register_hit(SLOT_FOOTER_RIGHT, right_rect, HitTarget::FooterRight);
            }
            WizardPage::InstallLiberate => {
                if !self.disk.is_blank_or_unformatted() && self.disk.attached {
                    self.register_hit(
                        SLOT_INSTALL_OPT1,
                        Rect::new(wb.x + 28, wb.y + 206, wb.w - 56, 58),
                        HitTarget::InstallOptPreserve,
                    );
                    self.register_hit(
                        SLOT_INSTALL_OPT2,
                        Rect::new(wb.x + 28, wb.y + 272, wb.w - 56, 58),
                        HitTarget::InstallOptErase,
                    );
                }
                self.register_hit(SLOT_FOOTER_LEFT, back_rect, HitTarget::FooterLeft);
                self.register_hit(SLOT_FOOTER_RIGHT, right_rect, HitTarget::FooterRight);
            }
            WizardPage::DiskUtility => {
                let left_x = wb.x + 24;
                let body_y = wb.y + 94;
                let row_cnt: u8 = if !self.disk.attached {
                    1
                } else if self.disk.is_blank_or_unformatted() {
                    2
                } else {
                    3
                };
                for row in 0..row_cnt {
                    self.register_hit(
                        SLOT_DISK_ROW_BASE + row,
                        Rect::new(left_x + 8, body_y + 12 + (row as u32) * 42, 210, 34),
                        HitTarget::DiskTreeRow(row),
                    );
                }
                let act_y = wb.y + 306;
                self.register_hit(
                    SLOT_DISK_CHECK,
                    Rect::new(wb.x + 272, act_y, 188, 36),
                    HitTarget::DiskCheckBtn,
                );
                self.register_hit(
                    SLOT_DISK_ERASE,
                    Rect::new(wb.x + 472, act_y, 216, 36),
                    HitTarget::DiskEraseBtn,
                );
                if self.confirming_disk_erase {
                    self.register_hit(
                        SLOT_DISK_CANCEL,
                        Rect::new(wb.x + 272, act_y + 46, 124, 30),
                        HitTarget::DiskCancelEraseBtn,
                    );
                }
                self.register_hit(SLOT_FOOTER_LEFT, back_rect, HitTarget::FooterLeft);
            }
        }
    }

    pub fn update_disk_probe(&mut self, summary: DiskProbeSummary) {
        self.disk = summary;
        if summary.is_blank_or_unformatted() {
            self.install_strategy = InstallStrategy::EraseEntireDisk;
        } else {
            self.install_strategy = InstallStrategy::PreservePersonalFiles;
        }
        self.refresh_formatted_strings();
        self.rebuild_hit_map();
    }

    pub fn notify_restore_completed(&mut self) {
        self.notice = NoticeKind::RestoreCompleted;
        self.refresh_formatted_strings();
    }

    pub fn notify_repair_completed(&mut self, fixed_count: usize) {
        self.notice = NoticeKind::RepairCompleted(fixed_count.min(999) as u16);
        self.refresh_formatted_strings();
    }

    pub fn notify_install_completed(&mut self, was_blank: bool, strategy: InstallStrategy) {
        self.notice = if was_blank {
            NoticeKind::InstallCompletedBlankAutoFormatted
        } else if strategy == InstallStrategy::PreservePersonalFiles {
            NoticeKind::InstallCompletedPreserved
        } else {
            NoticeKind::InstallCompletedCleanErase
        };
        self.refresh_formatted_strings();
    }

    pub fn notify_disk_check_completed(&mut self, fixed_count: usize) {
        self.notice = if fixed_count == 0 {
            NoticeKind::DiskCheckHealthy
        } else {
            NoticeKind::DiskCheckRepaired(fixed_count.min(999) as u16)
        };
        self.refresh_formatted_strings();
    }

    pub fn notify_disk_format_completed(&mut self) {
        self.confirming_disk_erase = false;
        self.notice = NoticeKind::DiskFormatCompleted;
        self.refresh_formatted_strings();
        self.rebuild_hit_map();
    }

    pub fn notify_disk_error(&mut self, err: LbfsError) {
        self.notice = match err {
            LbfsError::DiskTooSmall | LbfsError::IoError => NoticeKind::DiskErrorNoDrive,
            _ => NoticeKind::DiskErrorCorruptNeedInstall,
        };
        self.refresh_formatted_strings();
    }

    fn write_human_bytes<const N: usize>(out: &mut FixedBuf<N>, bytes: u64) {
        if bytes >= 1024 * 1024 {
            let tenths_mb = (bytes * 10) / (1024 * 1024);
            let _ = write!(out, "{}.{} MB", tenths_mb / 10, tenths_mb % 10);
        } else {
            let kb = (bytes + 1023) / 1024;
            let _ = write!(out, "{} KB", kb);
        }
    }

    fn refresh_formatted_strings(&mut self) {
        let cp = copy_for_locale(self.locale);
        self.disk_title_line.clear();
        self.disk_badge_line.clear();
        self.disk_usage_line.clear();
        self.part1_info_line.clear();
        self.part2_info_line.clear();
        self.notice_title_line.clear();
        self.notice_detail_line.clear();

        if !self.disk.attached {
            match self.locale {
                LocaleId::ZhHk => {
                    self.disk_title_line.set_str("未偵測到硬碟");
                    self.disk_badge_line.set_str("請檢查硬碟連接狀態");
                    self.disk_usage_line.set_str("可用空間: 0 KB");
                }
                LocaleId::ZhCn => {
                    self.disk_title_line.set_str("未检测到硬盘");
                    self.disk_badge_line.set_str("请检查硬盘连接状态");
                    self.disk_usage_line.set_str("可用空间: 0 KB");
                }
                LocaleId::JaJp => {
                    self.disk_title_line.set_str("ディスクが検出されません");
                    self.disk_badge_line.set_str("接続を確認してください");
                    self.disk_usage_line.set_str("空き容量: 0 KB");
                }
                LocaleId::KoKr => {
                    self.disk_title_line.set_str("디스크가 감지되지 않음");
                    self.disk_badge_line.set_str("디스크 연결 상태를 확인하십시오");
                    self.disk_usage_line.set_str("사용 가능: 0 KB");
                }
                LocaleId::EnUs => {
                    self.disk_title_line.set_str("No Drive Detected");
                    self.disk_badge_line.set_str("Check storage connection");
                    self.disk_usage_line.set_str("Available: 0 KB");
                }
            }
        } else {
            let total_bytes = self.disk.total_sectors * (SECTOR_SIZE as u64);
            let _ = write!(self.disk_title_line, "{} · ", cp.disk_drive_name);
            Self::write_human_bytes(&mut self.disk_title_line, total_bytes);

            if self.disk.is_blank_or_unformatted() {
                match self.locale {
                    LocaleId::ZhHk => {
                        self.disk_badge_line.set_str("全新空白硬碟（安裝時將自動完成分割與格式化）");
                        self.disk_usage_line.set_str("尚未格式化 · 整隻硬碟可供安裝使用");
                    }
                    LocaleId::ZhCn => {
                        self.disk_badge_line.set_str("全新空白硬盘（安装时将自动完成分区与格式化）");
                        self.disk_usage_line.set_str("尚未格式化 · 整块硬盘可供安装使用");
                    }
                    LocaleId::JaJp => {
                        self.disk_badge_line.set_str("未初期化のディスク（インストール時に自動で分割・初期化）");
                        self.disk_usage_line.set_str("未フォーマット · 全領域を使用可能");
                    }
                    LocaleId::KoKr => {
                        self.disk_badge_line.set_str("새 빈 디스크 (설치 시 자동으로 분할 및 포맷됨)");
                        self.disk_usage_line.set_str("미포맷 상태 · 전체 공간 사용 가능");
                    }
                    LocaleId::EnUs => {
                        self.disk_badge_line.set_str("Blank Drive (Will partition & format automatically)");
                        self.disk_usage_line.set_str("Unformatted · Full capacity available");
                    }
                }
                let _ = write!(self.part1_info_line, "{} · ", cp.disk_unallocated);
                Self::write_human_bytes(&mut self.part1_info_line, total_bytes);
            } else {
                let used_bytes = (self.disk.used_blocks as u64) * 4096;
                let total_vol_bytes = (self.disk.total_blocks as u64) * 4096;
                let free_bytes = total_vol_bytes.saturating_sub(used_bytes);

                match self.locale {
                    LocaleId::ZhHk => {
                        self.disk_badge_line.set_str("已安裝 Liberate 系統");
                        let _ = write!(self.disk_usage_line, "已使用 ");
                        Self::write_human_bytes(&mut self.disk_usage_line, used_bytes);
                        let _ = write!(self.disk_usage_line, " · 可用 ");
                        Self::write_human_bytes(&mut self.disk_usage_line, free_bytes);
                    }
                    LocaleId::ZhCn => {
                        self.disk_badge_line.set_str("已安装 Liberate 系统");
                        let _ = write!(self.disk_usage_line, "已使用 ");
                        Self::write_human_bytes(&mut self.disk_usage_line, used_bytes);
                        let _ = write!(self.disk_usage_line, " · 可用 ");
                        Self::write_human_bytes(&mut self.disk_usage_line, free_bytes);
                    }
                    LocaleId::JaJp => {
                        self.disk_badge_line.set_str("Liberate インストール済み");
                        let _ = write!(self.disk_usage_line, "使用中 ");
                        Self::write_human_bytes(&mut self.disk_usage_line, used_bytes);
                        let _ = write!(self.disk_usage_line, " · 空き ");
                        Self::write_human_bytes(&mut self.disk_usage_line, free_bytes);
                    }
                    LocaleId::KoKr => {
                        self.disk_badge_line.set_str("Liberate 설치됨");
                        let _ = write!(self.disk_usage_line, "사용 중 ");
                        Self::write_human_bytes(&mut self.disk_usage_line, used_bytes);
                        let _ = write!(self.disk_usage_line, " · 여유 ");
                        Self::write_human_bytes(&mut self.disk_usage_line, free_bytes);
                    }
                    LocaleId::EnUs => {
                        self.disk_badge_line.set_str("Liberate System Installed");
                        let _ = write!(self.disk_usage_line, "Used ");
                        Self::write_human_bytes(&mut self.disk_usage_line, used_bytes);
                        let _ = write!(self.disk_usage_line, " · Free ");
                        Self::write_human_bytes(&mut self.disk_usage_line, free_bytes);
                    }
                }

                let _ = write!(self.part1_info_line, "{} · 24 KB", cp.disk_part_state);
                let _ = write!(self.part2_info_line, "{} · ", cp.disk_part_main);
                Self::write_human_bytes(
                    &mut self.part2_info_line,
                    total_bytes.saturating_sub(PART_MAIN_START_LBA * 512),
                );
            }
        }

        match (self.locale, self.notice) {
            (_, NoticeKind::None) => {}
            (LocaleId::ZhHk, NoticeKind::AutoEnteredAfterBootFailures) => {
                self.notice_title_line.set_str("已自動開啟修復工具");
                self.notice_detail_line
                    .set_str("電腦連續 3 次未能正常完成啟動，建議先執行「自動系統修復」或「資料還原」。");
            }
            (LocaleId::ZhHk, NoticeKind::RestoreCompleted) => {
                self.notice_title_line.set_str("資料還原已完成");
                self.notice_detail_line
                    .set_str("系統設定已恢復至正常狀態，個人檔案均完整保留。可從左上選單啟動 Liberate。");
            }
            (LocaleId::ZhHk, NoticeKind::RepairCompleted(n)) => {
                self.notice_title_line.set_str("自動系統修復已完成");
                let _ = write!(
                    self.notice_detail_line,
                    "已完成全盤檢查並修復 {} 個系統項目，個人檔案不受影響。",
                    n
                );
            }
            (LocaleId::ZhHk, NoticeKind::InstallCompletedBlankAutoFormatted) => {
                self.notice_title_line.set_str("Liberate 安裝完成");
                self.notice_detail_line
                    .set_str("已自動為空白硬碟完成分割與格式化並安裝系統，重新啟動後即可開始使用。");
            }
            (LocaleId::ZhHk, NoticeKind::InstallCompletedPreserved) => {
                self.notice_title_line.set_str("重新安裝已完成");
                self.notice_detail_line
                    .set_str("系統檔案已重新安裝，您的個人資料夾與帳戶設定已完整保留。");
            }
            (LocaleId::ZhHk, NoticeKind::InstallCompletedCleanErase) => {
                self.notice_title_line.set_str("全新安裝已完成");
                self.notice_detail_line
                    .set_str("已完成磁碟抹除、重新分割與系統安裝，重新啟動後即可開始使用。");
            }
            (LocaleId::ZhHk, NoticeKind::DiskCheckHealthy) => {
                self.notice_title_line.set_str("磁碟狀態正常");
                self.notice_detail_line.set_str("未發現任何分割區或檔案結構錯誤。");
            }
            (LocaleId::ZhHk, NoticeKind::DiskCheckRepaired(n)) => {
                self.notice_title_line.set_str("磁碟檢查並修復完成");
                let _ = write!(self.notice_detail_line, "已自動修正 {} 項磁碟結構問題。", n);
            }
            (LocaleId::ZhHk, NoticeKind::DiskFormatCompleted) => {
                self.notice_title_line.set_str("磁碟分割及格式化完成");
                self.notice_detail_line.set_str("硬碟已準備就緒，現在可返回執行「安裝 Liberate」。");
            }
            (LocaleId::ZhHk, NoticeKind::DiskErrorNoDrive) => {
                self.notice_title_line.set_str("找不到可用的硬碟");
                self.notice_detail_line.set_str("請確認電腦已接上儲存裝置後再試。");
            }
            (LocaleId::ZhHk, NoticeKind::DiskErrorCorruptNeedInstall) => {
                self.notice_title_line.set_str("此硬碟尚未安裝系統或結構受損");
                self.notice_detail_line.set_str("請前往「安裝 Liberate」以自動完成分割格式化並安裝系統。");
            }
            (_, NoticeKind::AutoEnteredAfterBootFailures) => {
                self.notice_title_line.set_str("Automatic Repair Mode");
                self.notice_detail_line
                    .set_str("Started automatically after 3 failed startups. Try Automatic System Repair.");
            }
            (_, NoticeKind::RestoreCompleted) => {
                self.notice_title_line.set_str("Restore Complete");
                self.notice_detail_line
                    .set_str("System settings restored and personal files preserved.");
            }
            (_, NoticeKind::RepairCompleted(_)) => {
                self.notice_title_line.set_str("System Repair Complete");
                self.notice_detail_line
                    .set_str("System files checked and repaired. Personal files remain intact.");
            }
            (_, NoticeKind::InstallCompletedBlankAutoFormatted)
            | (_, NoticeKind::InstallCompletedPreserved)
            | (_, NoticeKind::InstallCompletedCleanErase) => {
                self.notice_title_line.set_str("Installation Complete");
                self.notice_detail_line
                    .set_str("Liberate has been installed successfully. Restart to begin.");
            }
            (_, NoticeKind::DiskCheckHealthy) | (_, NoticeKind::DiskCheckRepaired(_)) => {
                self.notice_title_line.set_str("Disk Check Complete");
                self.notice_detail_line.set_str("Drive structure verified and ready.");
            }
            (_, NoticeKind::DiskFormatCompleted) => {
                self.notice_title_line.set_str("Erase & Partition Complete");
                self.notice_detail_line.set_str("Drive formatted and ready for installation.");
            }
            (_, NoticeKind::DiskErrorNoDrive) => {
                self.notice_title_line.set_str("No Drive Available");
                self.notice_detail_line.set_str("Check storage connection and try again.");
            }
            (_, NoticeKind::DiskErrorCorruptNeedInstall) => {
                self.notice_title_line.set_str("Drive Needs Installation");
                self.notice_detail_line.set_str("Open Install Liberate to set up this drive automatically.");
            }
        }
    }

    fn activate_selected_tool(&mut self, dirty: &mut DirtyRegionSet) -> WizardCommand {
        self.confirming_disk_erase = false;
        if self.notice != NoticeKind::AutoEnteredAfterBootFailures {
            self.notice = NoticeKind::None;
            self.refresh_formatted_strings();
        }
        match ALL_UTILITY_TOOLS[self.selected_tool_idx.min(4)] {
            UtilityToolId::DataRestore => {
                self.page = WizardPage::DataRestore;
                self.rebuild_hit_map();
                dirty.mark_dirty(self.main_window_dirty_rect());
                WizardCommand::Redraw
            }
            UtilityToolId::AutoRepair => {
                self.page = WizardPage::AutoRepair;
                self.rebuild_hit_map();
                dirty.mark_dirty(self.main_window_dirty_rect());
                WizardCommand::Redraw
            }
            UtilityToolId::InstallLiberate => {
                self.page = WizardPage::InstallLiberate;
                self.rebuild_hit_map();
                dirty.mark_dirty(self.main_window_dirty_rect());
                WizardCommand::Redraw
            }
            UtilityToolId::DiskUtility => {
                self.page = WizardPage::DiskUtility;
                self.rebuild_hit_map();
                dirty.mark_dirty(self.main_window_dirty_rect());
                WizardCommand::Redraw
            }
            UtilityToolId::BrowseHelp => {
                self.help_browser.show(self.screen_w, self.screen_h);
                dirty.mark_dirty(self.help_browser.window_rect());
                WizardCommand::Redraw
            }
        }
    }

    /// 局部髒矩形滑鼠移動處理：只標記改變懸停狀態之單一按鈕／卡片（游標與拖曳由 commit_frame_dirty 合併）
    pub fn handle_pointer_move_dirty(&mut self, px: i32, py: i32, dirty: &mut DirtyRegionSet) {
        self.cursor_x = px.clamp(0, (self.screen_w - 1) as i32);
        self.cursor_y = py.clamp(0, (self.screen_h - 1) as i32);

        if self.help_browser.is_dragging() {
            let _ = self.help_browser.handle_pointer_move(
                self.cursor_x,
                self.cursor_y,
                self.screen_w,
                self.screen_h,
            );
            return;
        }

        let over_browser = !self.sys_menu_open
            && !self.lang_menu_open
            && self.help_browser.contains_point(self.cursor_x, self.cursor_y);

        let next_hover = if over_browser {
            None
        } else {
            self.hit_map
                .hit_test(self.cursor_x, self.cursor_y)
                .map(|h| h.slot)
        };

        if next_hover != self.hovered_slot {
            if let Some(old_s) = self.hovered_slot {
                if old_s.index() < MAX_UI_SLOTS {
                    dirty.mark_dirty(self.slot_rects[old_s.index()]);
                }
            }
            if let Some(new_s) = next_hover {
                if new_s.index() < MAX_UI_SLOTS {
                    dirty.mark_dirty(self.slot_rects[new_s.index()]);
                }
            }
            self.hovered_slot = next_hover;
        }
    }

    pub fn handle_pointer_move(&mut self, px: i32, py: i32) -> bool {
        let mut scratch = DirtyRegionSet::new(self.screen_w, self.screen_h);
        self.handle_pointer_move_dirty(px, py, &mut scratch);
        true
    }

    #[inline]
    pub fn handle_pointer_up(&mut self) {
        self.help_browser.handle_pointer_up();
    }

    pub fn handle_pointer_down_dirty(
        &mut self,
        px: i32,
        py: i32,
        dirty: &mut DirtyRegionSet,
    ) -> WizardCommand {
        self.handle_pointer_move_dirty(px, py, dirty);

        let top_dropdown_dirty = Rect::new(0, 0, self.screen_w, 210);

        if self.sys_menu_open {
            if let Some(hit) = self.hit_map.hit_test(px, py) {
                if let HitTarget::SysMenuItem(idx) = hit.action {
                    self.sys_menu_open = false;
                    self.rebuild_hit_map();
                    dirty.mark_dirty(top_dropdown_dirty);
                    return match idx {
                        0 => {
                            self.page = WizardPage::AboutModal;
                            self.rebuild_hit_map();
                            dirty.mark_dirty(self.main_window_dirty_rect());
                            WizardCommand::Redraw
                        }
                        1 => WizardCommand::ContinueToDesktop,
                        2 => WizardCommand::RebootSystem,
                        _ => WizardCommand::ShutdownSystem,
                    };
                }
            }
            self.sys_menu_open = false;
            self.rebuild_hit_map();
            dirty.mark_dirty(top_dropdown_dirty);
            return WizardCommand::Redraw;
        }

        if self.lang_menu_open {
            if let Some(hit) = self.hit_map.hit_test(px, py) {
                if let HitTarget::LangMenuItem(loc) = hit.action {
                    self.lang_menu_open = false;
                    self.set_locale(loc);
                    dirty.mark_full();
                    return WizardCommand::Redraw;
                }
            }
            self.lang_menu_open = false;
            self.rebuild_hit_map();
            dirty.mark_dirty(top_dropdown_dirty);
            return WizardCommand::Redraw;
        }

        if let Some(hit) = self.hit_map.hit_test(px, py) {
            match hit.action {
                HitTarget::TopSysMenu => {
                    self.sys_menu_open = true;
                    self.lang_menu_open = false;
                    self.rebuild_hit_map();
                    dirty.mark_dirty(top_dropdown_dirty);
                    return WizardCommand::Redraw;
                }
                HitTarget::TopHelpBtn => {
                    self.help_browser.show(self.screen_w, self.screen_h);
                    self.help_browser.open_topic(HelpTopicId::Overview);
                    dirty.mark_dirty(self.help_browser.window_rect());
                    return WizardCommand::Redraw;
                }
                HitTarget::TopLangMenu => {
                    self.lang_menu_open = true;
                    self.sys_menu_open = false;
                    self.rebuild_hit_map();
                    dirty.mark_dirty(top_dropdown_dirty);
                    return WizardCommand::Redraw;
                }
                _ => {}
            }
        }

        // 說明瀏覽器浮動視窗優先攔截
        if self.help_browser.contains_point(px, py) {
            let prev_rect = self.help_browser.window_rect();
            let act = self.help_browser.handle_pointer_down(
                px,
                py,
                self.screen_w,
                self.screen_h,
                self.locale,
            );
            dirty.mark_dirty(prev_rect);
            if self.help_browser.is_visible() {
                dirty.mark_dirty(self.help_browser.window_rect());
            }
            return match act {
                HelpBrowserAction::RequestHttpGet => WizardCommand::RequestHttpHelpFetch,
                HelpBrowserAction::None => WizardCommand::None,
                HelpBrowserAction::Redraw | HelpBrowserAction::Closed => WizardCommand::Redraw,
            };
        }

        let Some(hit) = self.hit_map.hit_test(px, py) else {
            return WizardCommand::None;
        };

        match hit.action {
            HitTarget::HomeToolRow(idx) => {
                if self.selected_tool_idx == idx {
                    return self.activate_selected_tool(dirty);
                }
                let old_slot = (SLOT_HOME_TOOL_BASE as usize) + self.selected_tool_idx;
                let new_slot = (SLOT_HOME_TOOL_BASE as usize) + idx;
                if old_slot < MAX_UI_SLOTS {
                    dirty.mark_dirty(self.slot_rects[old_slot]);
                }
                if new_slot < MAX_UI_SLOTS {
                    dirty.mark_dirty(self.slot_rects[new_slot]);
                }
                self.selected_tool_idx = idx;
                WizardCommand::Redraw
            }
            HitTarget::InstallOptPreserve => {
                self.install_strategy = InstallStrategy::PreservePersonalFiles;
                dirty.mark_dirty(self.main_window_dirty_rect());
                WizardCommand::Redraw
            }
            HitTarget::InstallOptErase => {
                self.install_strategy = InstallStrategy::EraseEntireDisk;
                dirty.mark_dirty(self.main_window_dirty_rect());
                WizardCommand::Redraw
            }
            HitTarget::DiskTreeRow(row) => {
                self.disk_selected_row = row;
                dirty.mark_dirty(self.main_window_dirty_rect());
                WizardCommand::Redraw
            }
            HitTarget::DiskCheckBtn => {
                self.confirming_disk_erase = false;
                self.rebuild_hit_map();
                dirty.mark_dirty(self.main_window_dirty_rect());
                WizardCommand::ExecuteDiskCheckAndRepair
            }
            HitTarget::DiskEraseBtn => {
                if !self.confirming_disk_erase {
                    self.confirming_disk_erase = true;
                    self.rebuild_hit_map();
                    dirty.mark_dirty(self.main_window_dirty_rect());
                    WizardCommand::Redraw
                } else {
                    self.confirming_disk_erase = false;
                    self.rebuild_hit_map();
                    dirty.mark_dirty(self.main_window_dirty_rect());
                    WizardCommand::ExecuteDiskEraseAndFormat
                }
            }
            HitTarget::DiskCancelEraseBtn => {
                self.confirming_disk_erase = false;
                self.rebuild_hit_map();
                dirty.mark_dirty(self.main_window_dirty_rect());
                WizardCommand::Redraw
            }
            HitTarget::FooterLeft => match self.page {
                WizardPage::Home => WizardCommand::RebootSystem,
                _ => {
                    self.confirming_disk_erase = false;
                    self.page = WizardPage::Home;
                    self.rebuild_hit_map();
                    dirty.mark_dirty(self.main_window_dirty_rect());
                    WizardCommand::Redraw
                }
            },
            HitTarget::FooterRight => match self.page {
                WizardPage::Home => self.activate_selected_tool(dirty),
                WizardPage::AboutModal => {
                    self.page = WizardPage::Home;
                    self.rebuild_hit_map();
                    dirty.mark_dirty(self.main_window_dirty_rect());
                    WizardCommand::Redraw
                }
                WizardPage::DataRestore => {
                    dirty.mark_dirty(self.main_window_dirty_rect());
                    WizardCommand::ExecuteDataRestore
                }
                WizardPage::AutoRepair => {
                    dirty.mark_dirty(self.main_window_dirty_rect());
                    WizardCommand::ExecuteAutoRepair
                }
                WizardPage::InstallLiberate => {
                    let strat = if self.disk.is_blank_or_unformatted() {
                        InstallStrategy::EraseEntireDisk
                    } else {
                        self.install_strategy
                    };
                    dirty.mark_dirty(self.main_window_dirty_rect());
                    WizardCommand::ExecuteInstall(strat)
                }
                WizardPage::DiskUtility => WizardCommand::None,
            },
            _ => WizardCommand::None,
        }
    }

    pub fn handle_pointer_down(&mut self, px: i32, py: i32) -> WizardCommand {
        let mut scratch = DirtyRegionSet::new(self.screen_w, self.screen_h);
        self.handle_pointer_down_dirty(px, py, &mut scratch)
    }

    pub fn handle_key_press_dirty(
        &mut self,
        key_code: u16,
        ascii: Option<u8>,
        dirty: &mut DirtyRegionSet,
    ) -> WizardCommand {
        if self.sys_menu_open || self.lang_menu_open {
            if key_code == KEY_ESC {
                self.sys_menu_open = false;
                self.lang_menu_open = false;
                self.rebuild_hit_map();
                dirty.mark_dirty(Rect::new(0, 0, self.screen_w, 210));
                return WizardCommand::Redraw;
            }
        }

        if self.help_browser.is_visible() {
            let prev_rect = self.help_browser.window_rect();
            let act = self.help_browser.handle_key(key_code, ascii, self.locale);
            if act != HelpBrowserAction::None {
                dirty.mark_dirty(prev_rect);
                if self.help_browser.is_visible() {
                    dirty.mark_dirty(self.help_browser.window_rect());
                }
            }
            return match act {
                HelpBrowserAction::RequestHttpGet => WizardCommand::RequestHttpHelpFetch,
                HelpBrowserAction::None => WizardCommand::None,
                HelpBrowserAction::Redraw | HelpBrowserAction::Closed => WizardCommand::Redraw,
            };
        }

        match self.page {
            WizardPage::Home => match key_code {
                KEY_UP => {
                    let old_idx = self.selected_tool_idx;
                    self.selected_tool_idx = if old_idx > 0 { old_idx - 1 } else { 4 };
                    dirty.mark_dirty(self.slot_rects[(SLOT_HOME_TOOL_BASE as usize) + old_idx]);
                    dirty.mark_dirty(
                        self.slot_rects[(SLOT_HOME_TOOL_BASE as usize) + self.selected_tool_idx],
                    );
                    WizardCommand::Redraw
                }
                KEY_DOWN => {
                    let old_idx = self.selected_tool_idx;
                    self.selected_tool_idx = (old_idx + 1) % 5;
                    dirty.mark_dirty(self.slot_rects[(SLOT_HOME_TOOL_BASE as usize) + old_idx]);
                    dirty.mark_dirty(
                        self.slot_rects[(SLOT_HOME_TOOL_BASE as usize) + self.selected_tool_idx],
                    );
                    WizardCommand::Redraw
                }
                KEY_ENTER => self.activate_selected_tool(dirty),
                _ => WizardCommand::None,
            },
            WizardPage::InstallLiberate => match key_code {
                KEY_ESC => {
                    self.page = WizardPage::Home;
                    self.rebuild_hit_map();
                    dirty.mark_dirty(self.main_window_dirty_rect());
                    WizardCommand::Redraw
                }
                KEY_UP | KEY_DOWN if !self.disk.is_blank_or_unformatted() => {
                    self.install_strategy = match self.install_strategy {
                        InstallStrategy::PreservePersonalFiles => InstallStrategy::EraseEntireDisk,
                        InstallStrategy::EraseEntireDisk => InstallStrategy::PreservePersonalFiles,
                    };
                    dirty.mark_dirty(self.main_window_dirty_rect());
                    WizardCommand::Redraw
                }
                KEY_ENTER => {
                    let strat = if self.disk.is_blank_or_unformatted() {
                        InstallStrategy::EraseEntireDisk
                    } else {
                        self.install_strategy
                    };
                    dirty.mark_dirty(self.main_window_dirty_rect());
                    WizardCommand::ExecuteInstall(strat)
                }
                _ => WizardCommand::None,
            },
            WizardPage::DataRestore => match key_code {
                KEY_ESC => {
                    self.page = WizardPage::Home;
                    self.rebuild_hit_map();
                    dirty.mark_dirty(self.main_window_dirty_rect());
                    WizardCommand::Redraw
                }
                KEY_ENTER => {
                    dirty.mark_dirty(self.main_window_dirty_rect());
                    WizardCommand::ExecuteDataRestore
                }
                _ => WizardCommand::None,
            },
            WizardPage::AutoRepair => match key_code {
                KEY_ESC => {
                    self.page = WizardPage::Home;
                    self.rebuild_hit_map();
                    dirty.mark_dirty(self.main_window_dirty_rect());
                    WizardCommand::Redraw
                }
                KEY_ENTER => {
                    dirty.mark_dirty(self.main_window_dirty_rect());
                    WizardCommand::ExecuteAutoRepair
                }
                _ => WizardCommand::None,
            },
            WizardPage::DiskUtility | WizardPage::AboutModal => {
                if key_code == KEY_ESC {
                    self.confirming_disk_erase = false;
                    self.page = WizardPage::Home;
                    self.rebuild_hit_map();
                    dirty.mark_dirty(self.main_window_dirty_rect());
                    WizardCommand::Redraw
                } else {
                    WizardCommand::None
                }
            }
        }
    }

    pub fn handle_key_press(&mut self, key_code: u16, ascii: Option<u8>) -> WizardCommand {
        let mut scratch = DirtyRegionSet::new(self.screen_w, self.screen_h);
        self.handle_key_press_dirty(key_code, ascii, &mut scratch)
    }

    fn draw_ui_glass(
        &self,
        scene: &mut SceneBuilder<'_>,
        slot: u8,
        rect: Rect,
        radius: u16,
        kind: GlassSurfaceKind,
        theme: GlassTheme,
    ) {
        let sid = WidgetSlotId(slot);
        let hover = if self.hovered_slot == Some(sid) { 1000 } else { 0 };
        draw_glass_surface(
            scene,
            rect,
            radius,
            kind,
            hover,
            self.motion.jelly_for(sid, rect, self.vfx),
            theme,
        );
    }

    /// 使用 Liberate OS 原生 `services-ui-kit` 與預烘焙極光桌布繪製完整畫面
    #[inline(never)]
    pub fn render_scene<'a>(&'a self, scene: &mut SceneBuilder<'a>) {
        let sw = self.screen_w;
        let sh = self.screen_h;
        let cp = copy_for_locale(self.locale);
        let theme = GlassTheme::new(self.vfx, 255);

        // 1. 對齊主桌面預烘焙極光背景 (dim_alpha = 112 命中 WallpaperCache，零額外運算)
        scene.aurora_backdrop(Rect::new(0, 0, sw, sh), 112);

        // 2. 頂部 Liberate 常駐選單列
        scene.alpha_rect(
            Rect::new(0, 0, sw, 30),
            RgbaColor::from_rgb(LiberatePalette::PRIMARY, 228),
        );
        scene.alpha_rect(
            Rect::new(0, 29, sw, 1),
            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 52),
        );

        let sys_pill = Rect::new(8, 3, 250, 24);
        if self.sys_menu_open || self.hovered_slot == Some(WidgetSlotId(SLOT_TOP_SYS)) {
            self.draw_ui_glass(
                scene,
                SLOT_TOP_SYS,
                sys_pill,
                6,
                if self.sys_menu_open {
                    GlassSurfaceKind::CardSelected
                } else {
                    GlassSurfaceKind::HeaderPill
                },
                theme,
            );
        }
        scene.liberate_logo(
            Rect::new(16, 6, 22, 18),
            RgbaColor::from_rgb(LiberatePalette::SECONDARY, 0xFF),
        );
        scene.text_styled(
            46,
            5,
            TextStyle::UI_BODY_BOLD,
            cp.app_title,
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 0xFF),
        );

        // 右上角：說明指南膠囊 + 語言選單膠囊
        let help_rect = Rect::new(sw.saturating_sub(256), 3, 104, 24);
        self.draw_ui_glass(scene, SLOT_TOP_HELP, help_rect, 6, GlassSurfaceKind::HeaderPill, theme);
        scene.icon(
            help_rect.x + 10,
            6,
            14,
            UiIconKind::GlobeBrowser,
            RgbaColor::from_rgb(LiberatePalette::SECONDARY, 0xFF),
        );
        let help_short = match self.locale {
            LocaleId::ZhHk | LocaleId::ZhCn => "說明指南",
            LocaleId::JaJp => "ヘルプ",
            LocaleId::KoKr => "도움말",
            LocaleId::EnUs => "Help",
        };
        scene.text_styled(
            help_rect.x + 28,
            5,
            TextStyle::UI_BODY,
            help_short,
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 0xFF),
        );

        let lang_rect = Rect::new(sw.saturating_sub(144), 3, 134, 24);
        self.draw_ui_glass(
            scene,
            SLOT_TOP_LANG,
            lang_rect,
            6,
            if self.lang_menu_open {
                GlassSurfaceKind::CardSelected
            } else {
                GlassSurfaceKind::HeaderPill
            },
            theme,
        );
        scene.icon(
            lang_rect.x + 10,
            6,
            14,
            UiIconKind::PaletteSpark,
            RgbaColor::from_rgb(LiberatePalette::SECONDARY, 0xFF),
        );
        scene.text_styled(
            lang_rect.x + 30,
            5,
            TextStyle::UI_BODY_BOLD,
            locale_display_name(self.locale),
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 0xFF),
        );

        // 3. 中央 Liberate 流光玻璃主視窗
        let wb = self.main_window_rect();
        self.draw_ui_glass(
            scene,
            SLOT_STATIC_PANEL,
            wb,
            16,
            GlassSurfaceKind::InspectorDrawer,
            theme,
        );

        // 視窗頂部品牌橫幅卡
        let hdr_rect = Rect::new(wb.x + 16, wb.y + 12, wb.w - 32, 68);
        self.draw_ui_glass(
            scene,
            SLOT_STATIC_PANEL,
            hdr_rect,
            12,
            GlassSurfaceKind::FloatingSidebar,
            theme,
        );
        let badge_rect = Rect::new(wb.x + 28, wb.y + 24, 44, 44);
        self.draw_ui_glass(
            scene,
            SLOT_STATIC_PANEL,
            badge_rect,
            11,
            GlassSurfaceKind::AccentPill,
            theme,
        );
        scene.liberate_logo(
            Rect::new(badge_rect.x + 9, badge_rect.y + 12, 26, 20),
            RgbaColor::from_rgb(LiberatePalette::SECONDARY, 0xFF),
        );

        let hdr_style = TextStyle {
            family: FontFamily::UiSans,
            weight: FontWeight::Bold,
            size_px: 22,
            line_height: 28,
        };
        scene.text_styled(
            wb.x + 86,
            wb.y + 19,
            hdr_style,
            cp.app_title,
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 0xFF),
        );
        scene.text_styled(
            wb.x + 86,
            wb.y + 49,
            TextStyle::UI_BODY,
            cp.subtitle_choose,
            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 230),
        );

        match self.page {
            WizardPage::Home => self.render_home_page(scene, wb, &cp, theme),
            WizardPage::DataRestore => self.render_restore_page(scene, wb, &cp, theme),
            WizardPage::AutoRepair => self.render_repair_page(scene, wb, &cp, theme),
            WizardPage::InstallLiberate => self.render_install_page(scene, wb, &cp, theme),
            WizardPage::DiskUtility => self.render_disk_utility_page(scene, wb, &cp, theme),
            WizardPage::AboutModal => self.render_about_page(scene, wb, &cp, theme),
        }

        // 狀態／完成通知流光橫幅
        if self.notice != NoticeKind::None && !self.notice_title_line.as_str().is_empty() {
            let is_err = matches!(
                self.notice,
                NoticeKind::DiskErrorNoDrive | NoticeKind::DiskErrorCorruptNeedInstall
            );
            let by = if self.page == WizardPage::Home {
                wb.y + wb.h - 102
            } else {
                wb.y + 368
            };
            let brect = Rect::new(wb.x + 24, by, wb.w - 48, 44);
            self.draw_ui_glass(
                scene,
                SLOT_STATIC_PANEL,
                brect,
                10,
                if is_err {
                    GlassSurfaceKind::DangerPill
                } else {
                    GlassSurfaceKind::CardSelected
                },
                theme,
            );
            scene.icon(
                wb.x + 36,
                by + 14,
                16,
                UiIconKind::ShieldLock,
                RgbaColor::from_rgb(
                    if is_err {
                        LiberatePalette::ALERT_CRIMSON
                    } else {
                        LiberatePalette::SECONDARY
                    },
                    0xFF,
                ),
            );
            scene.text_styled(
                wb.x + 60,
                by + 5,
                TextStyle::UI_BODY_BOLD,
                self.notice_title_line.as_str(),
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 0xFF),
            );
            scene.text_styled(
                wb.x + 60,
                by + 23,
                TextStyle::UI_BODY,
                self.notice_detail_line.as_str(),
                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 240),
            );
        }

        // 4. 並排說明瀏覽器浮動視窗
        self.help_browser.render_window(scene, self.locale);

        // 5. 頂部流光下拉選單
        if self.sys_menu_open {
            let mrect = Rect::new(8, 32, 234, 138);
            self.draw_ui_glass(
                scene,
                SLOT_STATIC_PANEL,
                mrect,
                11,
                GlassSurfaceKind::InspectorDrawer,
                theme,
            );
            let items = [cp.menu_about, cp.menu_continue_os, cp.menu_restart, cp.menu_shutdown];
            for (idx, label) in items.iter().enumerate() {
                let slot = SLOT_SYSMENU_BASE + (idx as u8);
                let irec = Rect::new(14, 38 + (idx as u32) * 32, 222, 28);
                if self.hovered_slot == Some(WidgetSlotId(slot)) {
                    self.draw_ui_glass(scene, slot, irec, 7, GlassSurfaceKind::CardSelected, theme);
                }
                scene.text_styled(
                    24,
                    irec.y + 4,
                    TextStyle::UI_BODY,
                    label,
                    RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 0xFF),
                );
            }
        }

        if self.lang_menu_open {
            let lx = sw.saturating_sub(160);
            let mrect = Rect::new(lx, 32, 150, 158);
            self.draw_ui_glass(
                scene,
                SLOT_STATIC_PANEL,
                mrect,
                11,
                GlassSurfaceKind::InspectorDrawer,
                theme,
            );
            for (idx, &loc) in ALL_LOCALES.iter().enumerate() {
                let slot = SLOT_LANGMENU_BASE + (idx as u8);
                let active = loc == self.locale;
                let irec = Rect::new(lx + 6, 36 + (idx as u32) * 30, 138, 26);
                if active || self.hovered_slot == Some(WidgetSlotId(slot)) {
                    self.draw_ui_glass(
                        scene,
                        slot,
                        irec,
                        6,
                        if active {
                            GlassSurfaceKind::CardSelected
                        } else {
                            GlassSurfaceKind::HeaderPill
                        },
                        theme,
                    );
                }
                scene.text_styled(
                    lx + 18,
                    irec.y + 3,
                    if active { TextStyle::UI_BODY_BOLD } else { TextStyle::UI_BODY },
                    locale_display_name(loc),
                    RgbaColor::from_rgb(
                        if active {
                            LiberatePalette::SECONDARY
                        } else {
                            LiberatePalette::PURE_WHITE
                        },
                        0xFF,
                    ),
                );
            }
        }

        // 6. 原生抗鋸齒深色白邊游標
        let cx = self.cursor_x.max(0) as u32;
        let cy = self.cursor_y.max(0) as u32;
        scene.icon(
            cx,
            cy,
            CURSOR_ICON_SIZE,
            UiIconKind::PointerCursor,
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 0xFF),
        );
    }

    fn render_home_page<'a>(
        &'a self,
        scene: &mut SceneBuilder<'a>,
        wb: Rect,
        cp: &UiCopy,
        theme: GlassTheme,
    ) {
        let tools: [(&'static str, &'static str, UiIconKind); 5] = [
            (cp.tool_restore_title, cp.tool_restore_desc, UiIconKind::HomeGlyph),
            (cp.tool_repair_title, cp.tool_repair_desc, UiIconKind::ShieldLock),
            (cp.tool_install_title, cp.tool_install_desc, UiIconKind::AppPackage),
            (cp.tool_disk_title, cp.tool_disk_desc, UiIconKind::HardDrive),
            (cp.tool_help_title, cp.tool_help_desc, UiIconKind::GlobeBrowser),
        ];

        let list_y = wb.y + 94;
        for (idx, &(title, desc, icon_kind)) in tools.iter().enumerate() {
            let slot = SLOT_HOME_TOOL_BASE + (idx as u8);
            let ry = list_y + (idx as u32) * 60;
            let selected = self.selected_tool_idx == idx;
            let card_rect = Rect::new(wb.x + 24, ry, wb.w - 48, 54);

            self.draw_ui_glass(
                scene,
                slot,
                card_rect,
                11,
                if selected {
                    GlassSurfaceKind::CardSelected
                } else {
                    GlassSurfaceKind::Card
                },
                theme,
            );

            let icon_pill = Rect::new(wb.x + 38, ry + 9, 36, 36);
            self.draw_ui_glass(
                scene,
                SLOT_STATIC_PANEL,
                icon_pill,
                9,
                if selected {
                    GlassSurfaceKind::AccentPill
                } else {
                    GlassSurfaceKind::HeaderPill
                },
                theme,
            );
            scene.icon(
                icon_pill.x + 9,
                icon_pill.y + 9,
                18,
                icon_kind,
                RgbaColor::from_rgb(
                    if selected {
                        LiberatePalette::SECONDARY
                    } else {
                        LiberatePalette::SURFACE_MIST
                    },
                    0xFF,
                ),
            );

            scene.text_styled(
                wb.x + 88,
                ry + 7,
                TextStyle::UI_BODY_BOLD,
                title,
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 0xFF),
            );
            scene.text_styled(
                wb.x + 88,
                ry + 28,
                TextStyle::UI_BODY,
                desc,
                RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 224),
            );

            scene.icon(
                wb.x + wb.w - 48,
                ry + 20,
                14,
                UiIconKind::ChevronRight,
                RgbaColor::from_rgb(
                    if selected {
                        LiberatePalette::SECONDARY
                    } else {
                        LiberatePalette::SURFACE_MIST
                    },
                    if selected { 0xFF } else { 130 },
                ),
            );
        }

        self.render_footer_buttons(scene, wb, cp.menu_restart, cp.btn_continue, false, theme);
    }

    fn render_restore_page<'a>(
        &'a self,
        scene: &mut SceneBuilder<'a>,
        wb: Rect,
        cp: &UiCopy,
        theme: GlassTheme,
    ) {
        let x = wb.x + 28;
        let mut y = wb.y + 100;
        scene.text_styled(
            x,
            y,
            TextStyle::UI_HEADING,
            cp.restore_heading,
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 0xFF),
        );
        y += 38;
        scene.text_styled(
            x,
            y,
            TextStyle::UI_BODY,
            cp.restore_body_1,
            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 236),
        );
        y += 24;
        scene.text_styled(
            x,
            y,
            TextStyle::UI_BODY,
            cp.restore_body_2,
            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 236),
        );
        y += 34;

        let card = Rect::new(x, y, wb.w - 56, 88);
        self.draw_ui_glass(scene, SLOT_STATIC_PANEL, card, 12, GlassSurfaceKind::CardSelected, theme);
        scene.icon(
            x + 18,
            y + 20,
            20,
            UiIconKind::HardDrive,
            RgbaColor::from_rgb(LiberatePalette::SECONDARY, 0xFF),
        );
        scene.text_styled(
            x + 48,
            y + 16,
            TextStyle::UI_BODY_BOLD,
            self.disk_title_line.as_str(),
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 0xFF),
        );
        let point_txt = if self.disk.snapshot_available {
            cp.restore_has_point
        } else {
            cp.restore_default_point
        };
        scene.text_styled(
            x + 48,
            y + 46,
            TextStyle::UI_BODY,
            point_txt,
            RgbaColor::from_rgb(LiberatePalette::SECONDARY, 0xFF),
        );

        self.render_footer_buttons(scene, wb, cp.btn_back, cp.btn_start_restore, true, theme);
    }

    fn render_repair_page<'a>(
        &'a self,
        scene: &mut SceneBuilder<'a>,
        wb: Rect,
        cp: &UiCopy,
        theme: GlassTheme,
    ) {
        let x = wb.x + 28;
        let mut y = wb.y + 100;
        scene.text_styled(
            x,
            y,
            TextStyle::UI_HEADING,
            cp.repair_heading,
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 0xFF),
        );
        y += 38;
        scene.text_styled(
            x,
            y,
            TextStyle::UI_BODY,
            cp.repair_body_1,
            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 236),
        );
        y += 24;
        scene.text_styled(
            x,
            y,
            TextStyle::UI_BODY,
            cp.repair_body_2,
            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 236),
        );
        y += 32;

        let card = Rect::new(x, y, wb.w - 56, 94);
        self.draw_ui_glass(scene, SLOT_STATIC_PANEL, card, 12, GlassSurfaceKind::CardSelected, theme);
        scene.icon(
            x + 18,
            y + 20,
            20,
            UiIconKind::ShieldLock,
            RgbaColor::from_rgb(LiberatePalette::SECONDARY, 0xFF),
        );
        scene.text_styled(
            x + 48,
            y + 15,
            TextStyle::UI_BODY_BOLD,
            self.disk_title_line.as_str(),
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 0xFF),
        );
        scene.text_styled(
            x + 48,
            y + 41,
            TextStyle::UI_BODY,
            self.disk_badge_line.as_str(),
            RgbaColor::from_rgb(LiberatePalette::SECONDARY, 0xFF),
        );
        scene.text_styled(
            x + 48,
            y + 64,
            TextStyle::UI_BODY,
            self.disk_usage_line.as_str(),
            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 225),
        );

        self.render_footer_buttons(scene, wb, cp.btn_back, cp.btn_start_repair, true, theme);
    }

    fn render_install_page<'a>(
        &'a self,
        scene: &mut SceneBuilder<'a>,
        wb: Rect,
        cp: &UiCopy,
        theme: GlassTheme,
    ) {
        let x = wb.x + 28;
        let y = wb.y + 94;
        scene.text_styled(
            x,
            y,
            TextStyle::UI_HEADING,
            cp.install_heading,
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 0xFF),
        );

        let dcard = Rect::new(x, y + 32, wb.w - 56, 68);
        self.draw_ui_glass(scene, SLOT_STATIC_PANEL, dcard, 12, GlassSurfaceKind::CardSelected, theme);
        scene.icon(
            x + 18,
            y + 48,
            22,
            UiIconKind::HardDrive,
            RgbaColor::from_rgb(LiberatePalette::SECONDARY, 0xFF),
        );
        scene.text_styled(
            x + 50,
            y + 42,
            TextStyle::UI_BODY_BOLD,
            self.disk_title_line.as_str(),
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 0xFF),
        );
        scene.text_styled(
            x + 50,
            y + 66,
            TextStyle::UI_BODY,
            self.disk_badge_line.as_str(),
            RgbaColor::from_rgb(LiberatePalette::SECONDARY, 0xFF),
        );

        if self.disk.is_blank_or_unformatted() {
            let info_box = Rect::new(x, y + 112, wb.w - 56, 80);
            self.draw_ui_glass(
                scene,
                SLOT_STATIC_PANEL,
                info_box,
                12,
                GlassSurfaceKind::FloatingSidebar,
                theme,
            );
            scene.text_styled(
                x + 18,
                y + 126,
                TextStyle::UI_BODY_BOLD,
                cp.install_blank_note_1,
                RgbaColor::from_rgb(LiberatePalette::SECONDARY, 0xFF),
            );
            scene.text_styled(
                x + 18,
                y + 154,
                TextStyle::UI_BODY,
                cp.install_blank_note_2,
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 238),
            );
        } else if self.disk.attached {
            let opts = [
                (
                    SLOT_INSTALL_OPT1,
                    self.install_strategy == InstallStrategy::PreservePersonalFiles,
                    cp.install_opt_preserve_title,
                    cp.install_opt_preserve_desc,
                    wb.y + 206,
                ),
                (
                    SLOT_INSTALL_OPT2,
                    self.install_strategy == InstallStrategy::EraseEntireDisk,
                    cp.install_opt_erase_title,
                    cp.install_opt_erase_desc,
                    wb.y + 272,
                ),
            ];
            for (slot, sel, otitle, odesc, oy) in opts {
                let orect = Rect::new(x, oy, wb.w - 56, 58);
                self.draw_ui_glass(
                    scene,
                    slot,
                    orect,
                    11,
                    if sel {
                        GlassSurfaceKind::CardSelected
                    } else {
                        GlassSurfaceKind::Card
                    },
                    theme,
                );
                scene.text_styled(
                    x + 18,
                    oy + 9,
                    TextStyle::UI_BODY_BOLD,
                    otitle,
                    RgbaColor::from_rgb(
                        if sel {
                            LiberatePalette::SECONDARY
                        } else {
                            LiberatePalette::PURE_WHITE
                        },
                        0xFF,
                    ),
                );
                scene.text_styled(
                    x + 18,
                    oy + 31,
                    TextStyle::UI_BODY,
                    odesc,
                    RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 226),
                );
            }
        }

        self.render_footer_buttons(scene, wb, cp.btn_back, cp.btn_start_install, true, theme);
    }

    fn render_disk_utility_page<'a>(
        &'a self,
        scene: &mut SceneBuilder<'a>,
        wb: Rect,
        cp: &UiCopy,
        theme: GlassTheme,
    ) {
        let left_x = wb.x + 24;
        let body_y = wb.y + 92;
        let pane_h = 266u32;

        self.draw_ui_glass(
            scene,
            SLOT_STATIC_PANEL,
            Rect::new(left_x, body_y, 226, pane_h),
            12,
            GlassSurfaceKind::FloatingSidebar,
            theme,
        );

        let rows: [&str; 3] = if !self.disk.attached {
            [self.disk_title_line.as_str(), "", ""]
        } else if self.disk.is_blank_or_unformatted() {
            [cp.disk_drive_name, cp.disk_unallocated, ""]
        } else {
            [cp.disk_drive_name, cp.disk_part_state, cp.disk_part_main]
        };

        for (idx, &rlabel) in rows.iter().enumerate() {
            if rlabel.is_empty() {
                continue;
            }
            let slot = SLOT_DISK_ROW_BASE + (idx as u8);
            let ry = body_y + 12 + (idx as u32) * 42;
            let sel = self.disk_selected_row == (idx as u8);
            let rrect = Rect::new(left_x + 8, ry, 210, 34);
            if sel || self.hovered_slot == Some(WidgetSlotId(slot)) {
                self.draw_ui_glass(
                    scene,
                    slot,
                    rrect,
                    8,
                    if sel {
                        GlassSurfaceKind::CardSelected
                    } else {
                        GlassSurfaceKind::HeaderPill
                    },
                    theme,
                );
            }
            let indent = if idx == 0 { 14 } else { 26 };
            scene.icon(
                left_x + indent,
                ry + 9,
                15,
                UiIconKind::HardDrive,
                RgbaColor::from_rgb(
                    if sel {
                        LiberatePalette::SECONDARY
                    } else {
                        LiberatePalette::SURFACE_MIST
                    },
                    0xFF,
                ),
            );
            scene.text_styled(
                left_x + indent + 22,
                ry + 8,
                if idx == 0 || sel {
                    TextStyle::UI_BODY_BOLD
                } else {
                    TextStyle::UI_BODY
                },
                rlabel,
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 0xFF),
            );
        }

        let rx = wb.x + 264;
        let rw = wb.w.saturating_sub(288);
        self.draw_ui_glass(
            scene,
            SLOT_STATIC_PANEL,
            Rect::new(rx, body_y, rw, 200),
            12,
            GlassSurfaceKind::Card,
            theme,
        );

        let ix = rx + 18;
        let iw = rw.saturating_sub(36);
        scene.text_styled(
            ix,
            body_y + 14,
            TextStyle::UI_HEADING,
            cp.disk_heading,
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 0xFF),
        );
        scene.text_styled(
            ix,
            body_y + 46,
            TextStyle::UI_BODY_BOLD,
            self.disk_title_line.as_str(),
            RgbaColor::from_rgb(LiberatePalette::SECONDARY, 0xFF),
        );
        scene.text_styled(
            ix,
            body_y + 70,
            TextStyle::UI_BODY,
            self.disk_usage_line.as_str(),
            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 232),
        );

        let bar_rect = Rect::new(ix, body_y + 98, iw, 16);
        self.draw_ui_glass(
            scene,
            SLOT_STATIC_PANEL,
            bar_rect,
            8,
            GlassSurfaceKind::SegmentedTrack,
            theme,
        );
        if self.disk.attached && self.disk.total_blocks > 0 {
            let fill_w = ((iw as u64) * (self.disk.used_blocks as u64)
                / (self.disk.total_blocks as u64))
                .clamp(14, iw as u64) as u32;
            scene.rounded_rect(
                Rect::new(ix, body_y + 98, fill_w, 16),
                8,
                RgbaColor::from_rgb(LiberatePalette::ACCENT_VIOLET, 245),
            );
        }

        if !self.part1_info_line.as_str().is_empty() {
            scene.text_styled(
                ix,
                body_y + 126,
                TextStyle::UI_BODY,
                self.part1_info_line.as_str(),
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 236),
            );
        }
        if !self.part2_info_line.as_str().is_empty() {
            scene.text_styled(
                ix,
                body_y + 150,
                TextStyle::UI_BODY,
                self.part2_info_line.as_str(),
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 236),
            );
        }

        let act_y = wb.y + 306;
        let check_rect = Rect::new(wb.x + 272, act_y, 188, 36);
        self.draw_ui_glass(
            scene,
            SLOT_DISK_CHECK,
            check_rect,
            9,
            GlassSurfaceKind::AccentPill,
            theme,
        );
        let cw = measure_styled_text_width(cp.btn_disk_check, TextStyle::UI_BODY_BOLD);
        scene.text_styled(
            check_rect.x + (188u32.saturating_sub(cw)) / 2,
            act_y + 9,
            TextStyle::UI_BODY_BOLD,
            cp.btn_disk_check,
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 0xFF),
        );

        let erase_lbl = if self.confirming_disk_erase {
            cp.btn_disk_confirm_erase
        } else {
            cp.btn_disk_erase
        };
        let erase_rect = Rect::new(wb.x + 472, act_y, 216, 36);
        self.draw_ui_glass(
            scene,
            SLOT_DISK_ERASE,
            erase_rect,
            9,
            if self.confirming_disk_erase {
                GlassSurfaceKind::DangerPill
            } else {
                GlassSurfaceKind::HeaderPill
            },
            theme,
        );
        let ew = measure_styled_text_width(erase_lbl, TextStyle::UI_BODY_BOLD);
        scene.text_styled(
            erase_rect.x + (216u32.saturating_sub(ew)) / 2,
            act_y + 9,
            TextStyle::UI_BODY_BOLD,
            erase_lbl,
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 0xFF),
        );

        if self.confirming_disk_erase {
            let cancel_rect = Rect::new(wb.x + 272, act_y + 46, 124, 30);
            self.draw_ui_glass(
                scene,
                SLOT_DISK_CANCEL,
                cancel_rect,
                8,
                GlassSurfaceKind::HeaderPill,
                theme,
            );
            let can_w = measure_styled_text_width(cp.btn_cancel, TextStyle::UI_BODY);
            scene.text_styled(
                cancel_rect.x + (124u32.saturating_sub(can_w)) / 2,
                act_y + 52,
                TextStyle::UI_BODY,
                cp.btn_cancel,
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 0xFF),
            );
        }

        self.render_footer_buttons(scene, wb, cp.btn_back, "", true, theme);
    }

    fn render_about_page<'a>(
        &'a self,
        scene: &mut SceneBuilder<'a>,
        wb: Rect,
        cp: &UiCopy,
        theme: GlassTheme,
    ) {
        let card = Rect::new(wb.x + 32, wb.y + 110, wb.w - 64, 196);
        self.draw_ui_glass(scene, SLOT_STATIC_PANEL, card, 14, GlassSurfaceKind::Card, theme);
        let x = card.x + 28;
        let y = card.y + 26;
        scene.liberate_lockup(
            Rect::new(x, y, 220, 48),
            RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 0xFF),
        );
        scene.text_styled(
            x,
            y + 72,
            TextStyle::UI_BODY_BOLD,
            cp.about_line_1,
            RgbaColor::from_rgb(LiberatePalette::SECONDARY, 0xFF),
        );
        scene.text_styled(
            x,
            y + 102,
            TextStyle::UI_BODY,
            cp.about_line_2,
            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 236),
        );
        self.render_footer_buttons(scene, wb, cp.btn_back, cp.btn_close, true, theme);
    }

    fn render_footer_buttons<'a>(
        &'a self,
        scene: &mut SceneBuilder<'a>,
        wb: Rect,
        left_label: &'a str,
        right_label: &'a str,
        show_back_chevron: bool,
        theme: GlassTheme,
    ) {
        let fy = wb.y + wb.h - 52;
        scene.alpha_rect(
            Rect::new(wb.x + 18, fy - 12, wb.w - 36, 1),
            RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 42),
        );

        if !left_label.is_empty() {
            let lrect = Rect::new(wb.x + 24, fy, 124, 36);
            self.draw_ui_glass(
                scene,
                SLOT_FOOTER_LEFT,
                lrect,
                9,
                GlassSurfaceKind::HeaderPill,
                theme,
            );
            let lw = measure_styled_text_width(left_label, TextStyle::UI_BODY_BOLD);
            if show_back_chevron {
                scene.icon(
                    lrect.x + 14,
                    fy + 11,
                    14,
                    UiIconKind::BackChevron,
                    RgbaColor::from_rgb(LiberatePalette::SURFACE_MIST, 0xFF),
                );
                scene.text_styled(
                    lrect.x + 30 + (80u32.saturating_sub(lw)) / 2,
                    fy + 9,
                    TextStyle::UI_BODY_BOLD,
                    left_label,
                    RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 0xFF),
                );
            } else {
                scene.text_styled(
                    lrect.x + (124u32.saturating_sub(lw)) / 2,
                    fy + 9,
                    TextStyle::UI_BODY_BOLD,
                    left_label,
                    RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 0xFF),
                );
            }
        }

        if !right_label.is_empty() {
            let rrect = Rect::new(wb.x + wb.w - 184, fy, 160, 36);
            self.draw_ui_glass(
                scene,
                SLOT_FOOTER_RIGHT,
                rrect,
                9,
                GlassSurfaceKind::AccentPill,
                theme,
            );
            if self.hovered_slot == Some(WidgetSlotId(SLOT_FOOTER_RIGHT)) {
                scene.rounded_border(
                    rrect,
                    9,
                    1,
                    RgbaColor::from_rgb(LiberatePalette::SECONDARY, 210),
                );
            }
            let rw = measure_styled_text_width(right_label, TextStyle::UI_BODY_BOLD);
            scene.text_styled(
                rrect.x + (160u32.saturating_sub(rw)) / 2,
                fy + 9,
                TextStyle::UI_BODY_BOLD,
                right_label,
                RgbaColor::from_rgb(LiberatePalette::PURE_WHITE, 0xFF),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;
    use std::vec::Vec;

    struct HeapTestDisk {
        sectors: Vec<[u8; SECTOR_SIZE]>,
    }

    impl HeapTestDisk {
        fn new_blank(num_sectors: usize) -> Self {
            Self {
                sectors: vec![[0u8; SECTOR_SIZE]; num_sectors],
            }
        }
    }

    impl LbfsBlockDevice for HeapTestDisk {
        fn capacity_sectors(&self) -> u64 {
            self.sectors.len() as u64
        }

        fn read_sectors(&mut self, start_lba: u64, dst: &mut [u8]) -> Result<(), LbfsError> {
            if dst.len() % SECTOR_SIZE != 0 {
                return Err(LbfsError::IoError);
            }
            let count = dst.len() / SECTOR_SIZE;
            let s = start_lba as usize;
            if s.saturating_add(count) > self.sectors.len() {
                return Err(LbfsError::IoError);
            }
            for i in 0..count {
                dst[i * SECTOR_SIZE..(i + 1) * SECTOR_SIZE].copy_from_slice(&self.sectors[s + i]);
            }
            Ok(())
        }

        fn write_sectors_and_flush(&mut self, start_lba: u64, src: &[u8]) -> Result<(), LbfsError> {
            if src.len() % SECTOR_SIZE != 0 {
                return Err(LbfsError::IoError);
            }
            let count = src.len() / SECTOR_SIZE;
            let s = start_lba as usize;
            if s.saturating_add(count) > self.sectors.len() {
                return Err(LbfsError::IoError);
            }
            for i in 0..count {
                self.sectors[s + i].copy_from_slice(&src[i * SECTOR_SIZE..(i + 1) * SECTOR_SIZE]);
            }
            Ok(())
        }
    }

    #[test]
    fn verify_blank_unformatted_disk_auto_partitions_and_installs_cleanly() {
        let mut disk = HeapTestDisk::new_blank(512);
        let mut vol = LbfsVolume::new_unmounted();

        let before = probe_disk_status(&mut disk, &mut vol);
        assert!(before.attached);
        assert!(before.is_blank_or_unformatted());
        assert!(!before.has_any_partition_table());

        let touched = perform_install_liberate(
            &mut disk,
            &mut vol,
            InstallStrategy::EraseEntireDisk,
            1_700_000_000,
            |v, d, now| {
                v.write_file(d, "/apps/welcome.lba", b"name=Welcome\n", now)?;
                Ok(1)
            },
        )
        .expect("install on blank disk must auto-partition and format");
        assert!(touched >= 2);

        let after = probe_disk_status(&mut disk, &mut vol);
        assert!(after.primary_pt_valid);
        assert!(after.backup_pt_valid);
        assert!(after.filesystem_valid);
        assert!(vol.stat("/Users").is_ok());
        assert!(vol.stat("/sys/os-release").is_ok());
        assert!(vol.stat("/apps/welcome.lba").is_ok());
    }

    #[test]
    fn verify_reinstall_preserves_personal_files_and_auto_repair_heals_missing_sys() {
        let mut disk = HeapTestDisk::new_blank(512);
        let mut vol = LbfsVolume::new_unmounted();

        perform_install_liberate(
            &mut disk,
            &mut vol,
            InstallStrategy::EraseEntireDisk,
            100,
            |_v, _d, _t| Ok(0),
        )
        .unwrap();

        vol.mkdir(&mut disk, "/Users/kenny", 110).unwrap();
        vol.write_file(&mut disk, "/Users/kenny/memo.txt", b"Important personal note", 120)
            .unwrap();

        vol.remove(&mut disk, "/sys/os-release").unwrap();
        disk.write_sectors_and_flush(0, &[0u8; SECTOR_SIZE]).unwrap();

        let fixed = perform_auto_system_repair(&mut disk, &mut vol, 200, |v, d, now| {
            v.write_file(d, "/apps/core.lba", b"core-app", now)?;
            Ok(1)
        })
        .unwrap();
        assert!(fixed >= 2);

        perform_install_liberate(
            &mut disk,
            &mut vol,
            InstallStrategy::PreservePersonalFiles,
            300,
            |_v, _d, _t| Ok(0),
        )
        .unwrap();

        let mut buf = [0u8; 64];
        let n = vol
            .read_file(&mut disk, "/Users/kenny/memo.txt", &mut buf)
            .expect("personal file must survive non-destructive reinstall");
        assert_eq!(&buf[..n], b"Important personal note");
        assert!(vol.stat("/sys/os-release").is_ok());
    }

    #[test]
    fn verify_snapshot_anchor_roundtrip_partial_dirty_and_ui_kit_copy() {
        let mut disk = HeapTestDisk::new_blank(256);
        save_recovery_snapshot_anchor(&mut disk, 123_456, b"clean-desktop-settings").unwrap();
        let mut out = [0u8; MAX_SNAPSHOT_PAYLOAD_BYTES];
        let (ts, len) = load_recovery_snapshot_anchor(&mut disk, &mut out)
            .unwrap()
            .expect("snapshot must exist");
        assert_eq!(ts, 123_456);
        assert_eq!(&out[..len], b"clean-desktop-settings");

        let mut wiz = RepairWizardState::new(
            1024,
            768,
            LocaleId::ZhHk,
            RecoveryEntryReason::ConsecutiveBootFailures,
        );
        let mut vol = LbfsVolume::new_unmounted();
        wiz.update_disk_probe(probe_disk_status(&mut disk, &mut vol));

        // 驗證空白處連續滑鼠移動僅合併為局部游標髒矩形，不觸發全螢幕重繪
        let mut dirty = DirtyRegionSet::new(1024, 768);
        for step in 0..20 {
            wiz.handle_pointer_move_dirty(20 + step * 3, 60 + step * 2, &mut dirty);
        }
        assert!(dirty.is_empty());
        assert!(wiz.has_pending_visual_delta());
        wiz.commit_frame_dirty(&mut dirty);
        assert!(!dirty.is_empty());
        assert!(!wiz.has_pending_visual_delta());

        for &loc in &ALL_LOCALES {
            wiz.set_locale(loc);
            let cp = copy_for_locale(loc);
            for s in [
                cp.app_title,
                cp.subtitle_choose,
                cp.tool_restore_title,
                cp.tool_restore_desc,
                cp.tool_repair_title,
                cp.tool_repair_desc,
                cp.tool_install_title,
                cp.tool_install_desc,
                cp.tool_disk_title,
                cp.tool_disk_desc,
                cp.tool_help_title,
                cp.tool_help_desc,
                cp.install_blank_note_1,
                cp.install_blank_note_2,
            ] {
                assert!(!s.contains("macOS"));
                assert!(!s.contains("Tier"));
                assert!(!s.contains("BLAKE3"));
                assert!(!s.contains("Superblock"));
            }

            for page in [
                WizardPage::Home,
                WizardPage::DataRestore,
                WizardPage::AutoRepair,
                WizardPage::InstallLiberate,
                WizardPage::DiskUtility,
                WizardPage::AboutModal,
            ] {
                wiz.page = page;
                wiz.rebuild_hit_map();
                let mut scene = SceneBuilder::with_capacity(LiberatePalette::DEEP_CANVAS, 180);
                wiz.render_scene(&mut scene);
                assert!(scene.command_count() > 20);
            }
        }
    }
}
