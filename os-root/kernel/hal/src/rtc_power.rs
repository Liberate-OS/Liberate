// kernel/hal/src/rtc_power.rs
// 跨架構硬體實時時鐘（RTC）與電源控制 HAL：
// - x86_64:  CMOS MC146818 (0x70/0x71) + ACPI/Bochs 關機 + 0xCF9/8042 重啟
// - aarch64: 經 KERNEL_VIRTIO_MMIO_WINDOW_BASE 映射 QEMU virt PL031 RTC (0x0901_0000) + PSCI HVC
// - riscv64: 經 KERNEL_VIRTIO_MMIO_WINDOW_BASE 映射 Goldfish RTC (0x0010_1000) + OpenSBI SRST / SiFive Test

#[cfg(all(any(target_arch = "aarch64", target_arch = "riscv64"), target_os = "none"))]
use core::sync::atomic::AtomicUsize;
use core::sync::atomic::{AtomicU8, Ordering};

/// 預設香港時間時區偏移（UTC+8 = +480 分鐘）
pub const DEFAULT_TZ_OFFSET_MINUTES: i16 = 480;

static MOCK_POWER_ACTION: AtomicU8 = AtomicU8::new(0);

#[cfg(all(any(target_arch = "aarch64", target_arch = "riscv64"), target_os = "none"))]
static RTC_MMIO_SLOT: AtomicUsize = AtomicUsize::new(usize::MAX);

#[cfg(all(target_arch = "riscv64", target_os = "none"))]
static POWER_MMIO_SLOT: AtomicUsize = AtomicUsize::new(usize::MAX);

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SystemPowerAction {
    None = 0,
    Reboot = 1,
    Shutdown = 2,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct WallClockDateTime {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    /// 0 = 星期日 .. 6 = 星期六
    pub weekday: u8,
}

/// 保留向下相容介面（ARM64/RISC-V 已全面改用高半核獨立 Device MMIO 頁表映射）
#[inline]
pub fn set_rtc_hhdm_offset(_hhdm_offset: u64) {}

/// 為需要 MMIO 存取之架構（AArch64 PL031、RISC-V Goldfish RTC 與 SiFive Test）映射 4KB Device 頁
/// 必須於 PMM 初始化完成後呼叫；x86_64 使用 CMOS I/O 埠，無需佔用 MMIO 槽位。
pub fn init_hardware_rtc_mmio<H, F>(_alloc_pt_frame: F) -> bool
where
    H: crate::ArchHal,
    F: FnMut() -> Option<crate::PhysAddr>,
{
    #[cfg(all(target_arch = "aarch64", target_os = "none"))]
    {
        let mut alloc = _alloc_pt_frame;
        if let Ok(slot) =
            crate::virtio_mmio_pio::map_mmio_page_slot::<H, _>(0x0901_0000, &mut alloc)
        {
            RTC_MMIO_SLOT.store(slot, Ordering::Release);
            return true;
        }
        return false;
    }

    #[cfg(all(target_arch = "riscv64", target_os = "none"))]
    {
        let mut alloc = _alloc_pt_frame;
        let rtc_ok = if let Ok(slot) =
            crate::virtio_mmio_pio::map_mmio_page_slot::<H, _>(0x0010_1000, &mut alloc)
        {
            RTC_MMIO_SLOT.store(slot, Ordering::Release);
            true
        } else {
            false
        };
        if let Ok(pslot) =
            crate::virtio_mmio_pio::map_mmio_page_slot::<H, _>(0x0010_0000, &mut alloc)
        {
            POWER_MMIO_SLOT.store(pslot, Ordering::Release);
        }
        return rtc_ok;
    }

    #[cfg(not(all(
        any(target_arch = "aarch64", target_arch = "riscv64"),
        target_os = "none"
    )))]
    {
        true
    }
}

/// 讀取宿主單元測試中最近一次觸發之電源動作（裸機不呼叫）
#[inline]
pub fn last_mock_power_action() -> SystemPowerAction {
    match MOCK_POWER_ACTION.load(Ordering::Acquire) {
        1 => SystemPowerAction::Reboot,
        2 => SystemPowerAction::Shutdown,
        _ => SystemPowerAction::None,
    }
}

#[inline]
pub fn clear_mock_power_action() {
    MOCK_POWER_ACTION.store(0, Ordering::Release);
}

/// 純整數 Hinnant 曆法：將公曆 UTC 時間轉換為 UNIX 秒數（1970-01-01 起算）
#[inline]
pub const fn datetime_to_unix_secs(
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
) -> u64 {
    let y_adj = (year as i64) - if month <= 2 { 1 } else { 0 };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = (y_adj - era * 400) as u64;
    let m_adj = if month > 2 { month - 3 } else { month + 9 } as u64;
    let doy = (153 * m_adj + 2) / 5 + (day as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    if days < 0 {
        return 0;
    }
    (days as u64) * 86_400 + (hour as u64) * 3_600 + (minute as u64) * 60 + (second as u64)
}

/// 純整數 Hinnant 曆法：將 UNIX 秒數加上時區偏移（分鐘）轉為本地年月日時分秒與星期
#[inline]
pub const fn unix_secs_to_datetime(unix_secs: u64, tz_offset_minutes: i16) -> WallClockDateTime {
    let shifted = (unix_secs as i64) + (tz_offset_minutes as i64) * 60;
    let clamped = if shifted < 0 { 0u64 } else { shifted as u64 };
    let sod = clamped % 86_400;
    let days_since_epoch = clamped / 86_400;
    let z = (days_since_epoch as i64) + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = (y + if m <= 2 { 1 } else { 0 }) as u16;
    let weekday = ((days_since_epoch + 4) % 7) as u8;

    WallClockDateTime {
        year,
        month: m as u8,
        day: d as u8,
        hour: (sod / 3_600) as u8,
        minute: ((sod % 3_600) / 60) as u8,
        second: (sod % 60) as u8,
        weekday,
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod arch_rtc_power {
    use super::{datetime_to_unix_secs, SystemPowerAction};
    use core::arch::asm;

    #[inline]
    unsafe fn inb(port: u16) -> u8 {
        let val: u8;
        unsafe {
            asm!("in al, dx", in("dx") port, out("al") val, options(nomem, nostack, preserves_flags));
        }
        val
    }

    #[inline]
    unsafe fn outb(port: u16, val: u8) {
        unsafe {
            asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack, preserves_flags));
        }
    }

    #[inline]
    unsafe fn outw(port: u16, val: u16) {
        unsafe {
            asm!("out dx, ax", in("dx") port, in("ax") val, options(nomem, nostack, preserves_flags));
        }
    }

    #[inline]
    fn cmos_read(reg: u8) -> u8 {
        unsafe {
            outb(0x70, reg & 0x7F);
            inb(0x71)
        }
    }

    #[inline]
    fn wait_uip_clear() {
        for _ in 0..100_000u32 {
            if (cmos_read(0x0A) & 0x80) == 0 {
                break;
            }
            core::hint::spin_loop();
        }
    }

    #[inline]
    const fn bcd_to_bin(v: u8) -> u8 {
        (v & 0x0F) + ((v >> 4) * 10)
    }

    pub fn read_rtc_unix_secs() -> Option<u64> {
        let mut last = [0u8; 7];
        let mut cur = [0u8; 7];
        for attempt in 0..8u8 {
            wait_uip_clear();
            cur[0] = cmos_read(0x00);
            cur[1] = cmos_read(0x02);
            cur[2] = cmos_read(0x04);
            cur[3] = cmos_read(0x07);
            cur[4] = cmos_read(0x08);
            cur[5] = cmos_read(0x09);
            cur[6] = cmos_read(0x32);
            if attempt > 0 && cur == last {
                break;
            }
            last = cur;
        }

        let reg_b = cmos_read(0x0B);
        let is_binary = (reg_b & 0x04) != 0;
        let is_24h = (reg_b & 0x02) != 0;

        let mut sec = cur[0];
        let mut min = cur[1];
        let pm_flag = (cur[2] & 0x80) != 0;
        let mut hour = cur[2] & 0x7F;
        let mut day = cur[3];
        let mut month = cur[4];
        let mut year = cur[5];
        let mut century = cur[6];

        if !is_binary {
            sec = bcd_to_bin(sec);
            min = bcd_to_bin(min);
            hour = bcd_to_bin(hour);
            day = bcd_to_bin(day);
            month = bcd_to_bin(month);
            year = bcd_to_bin(year);
            if century != 0 {
                century = bcd_to_bin(century);
            }
        }

        if !is_24h {
            hour %= 12;
            if pm_flag {
                hour += 12;
            }
        }

        let full_year: u16 = if (19..=21).contains(&century) {
            (century as u16) * 100 + (year as u16)
        } else {
            2000u16 + (year as u16)
        };

        if full_year < 1970
            || !(1..=12).contains(&month)
            || !(1..=31).contains(&day)
            || hour >= 24
            || min >= 60
            || sec >= 60
        {
            return None;
        }
        Some(datetime_to_unix_secs(full_year, month, day, hour, min, sec))
    }

    pub fn execute_power_action(action: SystemPowerAction) {
        match action {
            SystemPowerAction::Shutdown => unsafe {
                outw(0x0604, 0x2000);
                outw(0xB004, 0x2000);
                outw(0x4004, 0x3400);
                loop {
                    asm!("cli; hlt", options(nomem, nostack));
                }
            },
            SystemPowerAction::Reboot => unsafe {
                outb(0x0CF9, 0x06);
                outb(0x0064, 0xFE);
                loop {
                    asm!("cli; hlt", options(nomem, nostack));
                }
            },
            SystemPowerAction::None => {}
        }
    }
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
mod arch_rtc_power {
    use super::{SystemPowerAction, RTC_MMIO_SLOT};
    use core::arch::asm;
    use core::sync::atomic::Ordering;

    const PSCI_SYSTEM_OFF: u64 = 0x8400_0008;
    const PSCI_SYSTEM_RESET: u64 = 0x8400_0009;

    pub fn read_rtc_unix_secs() -> Option<u64> {
        let slot = RTC_MMIO_SLOT.load(Ordering::Acquire);
        if slot == usize::MAX {
            return None;
        }
        let secs = crate::virtio_mmio_pio::mmio_read_u32(slot, 0x00) as u64;
        if secs >= 946_684_800 {
            Some(secs)
        } else {
            None
        }
    }

    pub fn execute_power_action(action: SystemPowerAction) {
        let fid = match action {
            SystemPowerAction::Shutdown => PSCI_SYSTEM_OFF,
            SystemPowerAction::Reboot => PSCI_SYSTEM_RESET,
            SystemPowerAction::None => return,
        };
        unsafe {
            asm!("hvc #0", inout("x0") fid => _, options(nomem, nostack));
            loop {
                asm!("wfi", options(nomem, nostack));
            }
        }
    }
}

#[cfg(all(target_arch = "riscv64", target_os = "none"))]
mod arch_rtc_power {
    use super::{SystemPowerAction, POWER_MMIO_SLOT, RTC_MMIO_SLOT};
    use core::arch::asm;
    use core::sync::atomic::Ordering;

    const SBI_EXT_SRST: usize = 0x5352_5354;

    pub fn read_rtc_unix_secs() -> Option<u64> {
        let slot = RTC_MMIO_SLOT.load(Ordering::Acquire);
        if slot == usize::MAX {
            return None;
        }
        // Goldfish RTC 規範：先讀 TIME_LOW (0x00) 鎖存 64-bit 奈秒，再讀 TIME_HIGH (0x04)
        let lo = crate::virtio_mmio_pio::mmio_read_u32(slot, 0x00) as u64;
        let hi = crate::virtio_mmio_pio::mmio_read_u32(slot, 0x04) as u64;
        let ns = (hi << 32) | lo;
        let secs = ns / 1_000_000_000;
        if secs >= 946_684_800 {
            Some(secs)
        } else {
            None
        }
    }

    pub fn execute_power_action(action: SystemPowerAction) {
        let (sbi_reset_type, sifive_code) = match action {
            SystemPowerAction::Shutdown => (0usize, 0x5555u32),
            SystemPowerAction::Reboot => (1usize, 0x7777u32),
            SystemPowerAction::None => return,
        };
        unsafe {
            asm!(
                "ecall",
                inout("a0") sbi_reset_type => _,
                in("a1") 0usize,
                in("a6") 0usize,
                in("a7") SBI_EXT_SRST,
                options(nomem, nostack)
            );
        }
        // 若 OpenSBI 未實作 SRST，安全透過已映射之 SiFive Test Finisher MMIO 槽位執行電源操作
        let pslot = POWER_MMIO_SLOT.load(Ordering::Acquire);
        if pslot != usize::MAX {
            crate::virtio_mmio_pio::mmio_write_u32(pslot, 0x00, sifive_code);
        }
        unsafe {
            loop {
                asm!("wfi", options(nomem, nostack));
            }
        }
    }
}

#[cfg(all(
    target_os = "none",
    not(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    ))
))]
mod arch_rtc_power {
    use super::SystemPowerAction;

    pub fn read_rtc_unix_secs() -> Option<u64> {
        None
    }

    pub fn execute_power_action(_action: SystemPowerAction) {
        loop {
            core::hint::spin_loop();
        }
    }
}

#[cfg(not(target_os = "none"))]
mod arch_rtc_power {
    use super::{datetime_to_unix_secs, SystemPowerAction, MOCK_POWER_ACTION};
    use core::sync::atomic::Ordering;

    pub fn read_rtc_unix_secs() -> Option<u64> {
        Some(datetime_to_unix_secs(2026, 12, 13, 7, 13, 0))
    }

    pub fn execute_power_action(action: SystemPowerAction) {
        MOCK_POWER_ACTION.store(action as u8, Ordering::Release);
    }
}

/// 讀取目前平台真實硬體 RTC 之 UTC UNIX 秒數
#[inline]
pub fn read_hardware_rtc_unix_secs() -> Option<u64> {
    arch_rtc_power::read_rtc_unix_secs()
}

/// 執行跨架構系統關機或重新啟動（宿主單元測試僅記錄動作而不終止測試程序）
#[inline]
pub fn system_power_action(action: SystemPowerAction) {
    arch_rtc_power::execute_power_action(action);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_hinnant_calendar_and_utc8_conversion() {
        assert_eq!(datetime_to_unix_secs(1970, 1, 1, 0, 0, 0), 0);
        let ts = datetime_to_unix_secs(2026, 12, 13, 7, 13, 45);
        let hk = unix_secs_to_datetime(ts, DEFAULT_TZ_OFFSET_MINUTES);
        assert_eq!(
            (hk.year, hk.month, hk.day, hk.hour, hk.minute, hk.second, hk.weekday),
            (2026, 12, 13, 15, 13, 45, 0)
        );
        let leap = datetime_to_unix_secs(2024, 2, 29, 16, 0, 0);
        let hk_next = unix_secs_to_datetime(leap, 480);
        assert_eq!((hk_next.year, hk_next.month, hk_next.day, hk_next.hour), (2024, 3, 1, 0));
    }

    #[test]
    fn verify_mock_rtc_and_power_action() {
        assert!(read_hardware_rtc_unix_secs().unwrap() > 1_700_000_000);
        clear_mock_power_action();
        system_power_action(SystemPowerAction::Reboot);
        assert_eq!(last_mock_power_action(), SystemPowerAction::Reboot);
        system_power_action(SystemPowerAction::Shutdown);
        assert_eq!(last_mock_power_action(), SystemPowerAction::Shutdown);
        clear_mock_power_action();
    }
}
