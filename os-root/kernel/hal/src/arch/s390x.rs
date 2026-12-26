// kernel/hal/src/arch/s390x.rs
// IBM Z (s390x, 64-bit Big-Endian) 硬體抽象層：
// - SCLP (SERVC 0xB220) VT220 ASCII 主控台與 Read SCP Info 實體記憶體探測
// - LowCore (0x0000..0x2000) 128-bit PSW 中斷向量（Program Check / External Clock Comparator / SVC）
// - 3 級 Big-Endian DAT 頁表（Region-3 / Segment / Page）與 IPTE TLB 刷新
// - STCK 單調微秒時鐘、SCKC 硬體搶佔計時器與 Disabled Wait / DIAG 0x308 電源管理

use crate::{
    ArchHal, ArchMmuMode, BootHandOff, FramebufferInfo, HalError, IommuStatus, PhysAccessStrategy,
    PhysAddr, TimerMmioSpec, UserContext, UserRunOutcome, UserSyscallAction,
};
use abi::{
    PageGranularityMask, TeeInvocation, ThreadArchConfig, FaultAccessKind, TrapEvent, TrapReason,
};
use core::arch::global_asm;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicU64, Ordering};

pub struct S390xHal;

// ============================================================================
// 1. SCLP (Service Call, 0xB220) VT220 ASCII Console & Read SCP Info
// ============================================================================
const SCLP_CMDW_READ_SCP_INFO: u32 = 0x0002_0001;
const SCLP_CMDW_READ_SCP_INFO_FORCED: u32 = 0x0012_0001;
const SCLP_CMDW_WRITE_EVENT_DATA: u32 = 0x0076_0005;
const SCLP_CMDW_WRITE_EVENT_MASK: u32 = 0x0078_0005;
const SCLP_EVENT_ASCII_CONSOLE_DATA: u8 = 0x1A;
const SCLP_EVENT_MASK_MSG_ASCII: u32 = 0x0000_0040; // 1 << (32 - 0x1A)
const SCLP_EVENT_MASK_MSG: u32 = 0x4000_0000;

#[repr(C, align(4096))]
struct SccbPage {
    bytes: [u8; 4096],
}

static mut SCLP_SCCB: SccbPage = SccbPage { bytes: [0; 4096] };
static SCLP_LOCK: AtomicBool = AtomicBool::new(false);
static SCLP_INITIALIZED: AtomicBool = AtomicBool::new(false);

#[inline(always)]
unsafe fn sclp_servc(cmd: u32, sccb_pa: u32) -> u32 {
    let cc: u32;
    // SAFETY: Supervisor 態執行 SCLP 服務呼叫；SCCB 位於 4KB 對齊低 2GiB 實體記憶體
    unsafe {
        core::arch::asm!(
            ".insn rre, 0xb2200000, {cmd}, {sccb}",
            "ipm   {cc}",
            "srl   {cc}, 28",
            cmd = in(reg) (cmd as u64),
            sccb = in(reg_addr) (sccb_pa as u64),
            cc = lateout(reg) cc,
            options(nostack)
        );
    }
    cc
}

#[inline]
fn sclp_lock_acquire() {
    while SCLP_LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
}

#[inline]
fn sclp_lock_release() {
    SCLP_LOCK.store(false, Ordering::Release);
}

#[inline]
fn wr_be16(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_be_bytes());
}

#[inline]
fn wr_be32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_be_bytes());
}

#[inline]
fn rd_be16(buf: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([buf[off], buf[off + 1]])
}

#[inline]
fn rd_be32(buf: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn rd_be64(buf: &[u8], off: usize) -> u64 {
    u64::from_be_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

/// 初始化 SCLP Event Mask，啟用 VT220 ASCII Console (`0x1A`)
pub fn sclp_init_console() {
    if SCLP_INITIALIZED.load(Ordering::Acquire) {
        return;
    }
    sclp_lock_acquire();
    if !SCLP_INITIALIZED.load(Ordering::Relaxed) {
        // SAFETY: 持有 SCLP_LOCK 且 SCLP_SCCB 位於靜態低 2GiB 實體記憶體
        unsafe {
            let buf = &mut (*core::ptr::addr_of_mut!(SCLP_SCCB)).bytes;
            buf[..64].fill(0);
            // WriteEventMask SCCB (28 bytes): header(8) + res(2) + mask_len(2) + 4 masks(16)
            wr_be16(buf, 0, 28);
            wr_be16(buf, 10, 4);
            let mask = SCLP_EVENT_MASK_MSG_ASCII | SCLP_EVENT_MASK_MSG;
            wr_be32(buf, 12, mask); // cp_receive_mask
            wr_be32(buf, 16, mask); // cp_send_mask
            let pa = buf.as_ptr() as usize as u32;
            let _ = sclp_servc(SCLP_CMDW_WRITE_EVENT_MASK, pa);
        }
        SCLP_INITIALIZED.store(true, Ordering::Release);
    }
    sclp_lock_release();
}

/// 透過 SCLP Read SCP Info 探測機器實體 RAM 總大小（位元組）；失敗回傳 256 MiB 預設值
pub fn sclp_detect_ram_bytes() -> u64 {
    sclp_lock_acquire();
    let mut detected = 256u64 * 1024 * 1024;
    // SAFETY: 持有 SCLP_LOCK 且 SCLP_SCCB 為 4KB 對齊靜態緩衝區
    unsafe {
        let buf = &mut (*core::ptr::addr_of_mut!(SCLP_SCCB)).bytes;
        for &cmd in &[SCLP_CMDW_READ_SCP_INFO_FORCED, SCLP_CMDW_READ_SCP_INFO] {
            buf.fill(0);
            wr_be16(buf, 0, 4096);
            let pa = buf.as_ptr() as usize as u32;
            let cc = sclp_servc(cmd, pa);
            let resp = rd_be16(buf, 6);
            if cc == 0 && (resp == 0x0010 || resp == 0x0020) {
                // ReadInfo: rnmax @ offset 8 (u16), rnsize @ offset 10 (u8, in MiB; 0 => rnsize2 @ offset 100 u32),
                // rnmax2 @ offset 104 (u64)
                let rnmax16 = rd_be16(buf, 8) as u64;
                let rnsize8 = buf[10] as u64;
                let rnmax = if rnmax16 != 0 {
                    rnmax16
                } else {
                    rd_be64(buf, 104)
                };
                let rnsize_mib = if rnsize8 != 0 {
                    rnsize8
                } else {
                    rd_be32(buf, 100) as u64
                };
                let total = rnmax.saturating_mul(rnsize_mib).saturating_mul(1024 * 1024);
                if total >= 64 * 1024 * 1024 {
                    detected = total;
                    break;
                }
            }
        }
    }
    sclp_lock_release();
    detected
}

fn sclp_write_ascii_chunk(chunk: &[u8]) {
    if chunk.is_empty() {
        return;
    }
    if !SCLP_INITIALIZED.load(Ordering::Acquire) {
        sclp_init_console();
    }
    sclp_lock_acquire();
    // SAFETY: 持有 SCLP_LOCK 且 chunk.len() <= 3840
    unsafe {
        let buf = &mut (*core::ptr::addr_of_mut!(SCLP_SCCB)).bytes;
        let ev_len = (6 + chunk.len()) as u16;
        let sccb_len = (8 + ev_len as usize) as u16;
        buf[..14].fill(0);
        wr_be16(buf, 0, sccb_len);
        wr_be16(buf, 8, ev_len);
        buf[10] = SCLP_EVENT_ASCII_CONSOLE_DATA;
        buf[14..14 + chunk.len()].copy_from_slice(chunk);
        let pa = buf.as_ptr() as usize as u32;
        for _ in 0..8 {
            let cc = sclp_servc(SCLP_CMDW_WRITE_EVENT_DATA, pa);
            if cc != 2 {
                break;
            }
        }
    }
    sclp_lock_release();
}

// ============================================================================
// 2. TOD Clock (STCK) & Clock Comparator Timer (SCKC + External 0x1004)
// ============================================================================
/// 讀取 64-bit IBM Z TOD 時鐘（位元 51 / bit 12 = 1us，即 4096 ticks/us）
#[inline(always)]
pub fn stck_raw() -> u64 {
    let mut tod: u64 = 0;
    // SAFETY: STCK 為非特權只讀時鐘指令，寫入本地 8-byte 變數
    unsafe {
        core::arch::asm!(
            "stck 0({p})",
            p = in(reg_addr) (&mut tod as *mut u64),
            options(nostack, preserves_flags)
        );
    }
    tod
}

/// 回傳單調微秒數（自 1900-01-01 起算）
#[inline(always)]
pub fn tod_micros() -> u64 {
    stck_raw() >> 12
}

#[inline(always)]
unsafe fn set_clock_comparator(cmp_tod: u64) {
    // SAFETY: Supervisor 態設定 Clock Comparator (SCKC)
    unsafe {
        core::arch::asm!(
            "sckc 0({p})",
            p = in(reg_addr) (&cmp_tod as *const u64),
            options(nostack, preserves_flags)
        );
    }
}

static TIMER_INTERVAL_TOD: AtomicU64 = AtomicU64::new(0);
static TIMER_ACTIVE: AtomicBool = AtomicBool::new(false);
static TIMER_IRQ_COUNT: AtomicU64 = AtomicU64::new(0);
static LAST_EXT_CODE: AtomicU32 = AtomicU32::new(0);
// 按 user_pt_root 追蹤連續搶佔次數（僅於 run_user_context 存取，避免 IRQ 鎖競爭）
static S390X_PREEMPT_STREAKS: crate::sync::SpinLock<[(u64, u32); 16]> =
    crate::sync::SpinLock::new([(0, 0); 16]);

// ============================================================================
// 3. 3 級 Big-Endian DAT 核心根頁表 (Region-3 -> Segment -> Page)
// ============================================================================
#[repr(C, align(4096))]
struct AlignedTable4K([u64; 512]);

// 根 Region-3 表（512 entries = 1 TiB，RTX=0 指向 0..512MiB RAM Segment Table）
static mut S390X_KERNEL_R3_TABLE: AlignedTable4K = AlignedTable4K([0x24; 512]);
// RTX=0 Segment Table（512 entries = 512 MiB，指向 2048-byte 對齊之 Format-0 4 KiB 頁表，無 EDAT-1 依賴）
static mut S390X_KERNEL_SEG0_TABLE: AlignedTable4K = AlignedTable4K([0x20; 512]);

#[repr(C, align(4096))]
struct PageTablePool([[u64; 256]; 512]);

// 置於 .bss（全零初始化不佔映像體積）；每組 [u64; 256] 為 2048 bytes，嚴格符合 IBM Z PTO 2KB 對齊
static mut S390X_KERNEL_PTS: PageTablePool = PageTablePool([[0; 256]; 512]);

static KERNEL_DAT_ROOT_PA: AtomicU64 = AtomicU64::new(0);
static KERNEL_DAT_ACTIVE: AtomicBool = AtomicBool::new(false);

/// 建立跨 s390x 全系列 CPU 通用之 3 級 Big-Endian Format-0 DAT (4 KiB Page) 並啟用 `CR1` + `PSW.DAT=1`
pub fn init_and_enable_kernel_dat(ram_bytes: u64) {
    let r3_pa = core::ptr::addr_of_mut!(S390X_KERNEL_R3_TABLE) as u64;
    let seg0_pa = core::ptr::addr_of_mut!(S390X_KERNEL_SEG0_TABLE) as u64;
    let map_mib = ((ram_bytes >> 20) as usize).clamp(64, 512);

    // SAFETY: 早期單核啟動，獨佔初始化靜態核心 DAT 頁表（Region-3 -> Segment -> 4 KiB Page Table）
    unsafe {
        let r3 = &mut (*core::ptr::addr_of_mut!(S390X_KERNEL_R3_TABLE)).0;
        let seg0 = &mut (*core::ptr::addr_of_mut!(S390X_KERNEL_SEG0_TABLE)).0;
        let pts = &mut (*core::ptr::addr_of_mut!(S390X_KERNEL_PTS)).0;

        for e in r3.iter_mut() {
            *e = 0x24u64.to_be(); // I=1 (0x20) | TT=0b01 (0x04)
        }
        for e in seg0.iter_mut() {
            *e = 0x20u64.to_be(); // I=1 (0x20)
        }
        // RTX[0] -> Segment Table 0 (I=0, TT=0b01, TL=0b00)
        r3[0] = ((seg0_pa & !0xFFF) | 0x04).to_be();

        // Format-0 Segment Table Entry -> 256-entry 4 KiB Page Table（100% 通用，不依賴 EDAT-1）
        for seg_idx in 0..map_mib {
            let pt = &mut pts[seg_idx];
            let seg_base = (seg_idx as u64) << 20;
            for pg_idx in 0..256 {
                let pa = seg_base | ((pg_idx as u64) << 12);
                // IBM Z Page Table Entry: PFRA[63:12] | I=0 (valid) | P=0 (RW)
                pt[pg_idx] = pa.to_be();
            }
            let pt_pa = pt.as_ptr() as u64;
            // Format-0 Segment Entry: PTO[63:11] | FC=0 | P=0 | I=0 | TT=0b00
            seg0[seg_idx] = (pt_pa & !0x7FF).to_be();
        }

        // 裝載 CR1 = Primary ASCE (Region-3 Origin | DT=0b01 (0x04) | TL=0b00)
        let asce: u64 = (r3_pa & !0xFFF) | 0x04;
        let mut sys_mask_tmp: u8 = 0;
        core::arch::asm!(
            "lctlg %c1, %c1, 0({a})",
            "ptlb",
            "stosm 0({tmp}), 0x04",
            a = in(reg_addr) (&asce as *const u64),
            tmp = in(reg_addr) (&mut sys_mask_tmp as *mut u8),
            options(nostack, preserves_flags)
        );
    }

    KERNEL_DAT_ROOT_PA.store(r3_pa, Ordering::Release);
    KERNEL_DAT_ACTIVE.store(true, Ordering::Release);
}

// ============================================================================
// 4. LowCore (0x0000..0x2000) 中斷入口與堆疊
// ============================================================================
#[repr(C, align(16))]
struct TrapStack([u8; 16384]);

#[unsafe(no_mangle)]
static mut _s390x_pgm_trap_stack: TrapStack = TrapStack([0; 16384]);
#[unsafe(no_mangle)]
static mut _s390x_ext_trap_stack: TrapStack = TrapStack([0; 16384]);
#[unsafe(no_mangle)]
static mut _s390x_svc_trap_stack: TrapStack = TrapStack([0; 16384]);
#[unsafe(no_mangle)]
static mut _s390x_io_trap_stack: TrapStack = TrapStack([0; 16384]);
static IO_IRQ_COUNT: AtomicU64 = AtomicU64::new(0);
static LAST_IO_SID: AtomicU32 = AtomicU32::new(0);
static LAST_IO_INTPARM: AtomicU32 = AtomicU32::new(0);

// LowCore 0x200..0x3DF 規劃（全於已切離之 0x0000..0x2000 內）：
//   0x200..0x27F : PGM saved GPRs[0..16]
//   0x280..0x2FF : EXT saved GPRs[0..16]
//   0x300..0x37F : SVC / User Entry GPRs[0..16]
//   0x380..0x38F : User Entry 128-bit PSW
//   0x390..0x397 : User ASCE (CR1)
//   0x3A0..0x3A7 : Saved Kernel CR1
//   0x3A8..0x3AF : Saved Kernel SP (%r15)
//   0x3B0..0x3BF : Saved Kernel Return 128-bit PSW
//   0x3C0        : STNSM scratch byte
static S390X_USER_ACTIVE: AtomicBool = AtomicBool::new(false);
static S390X_ACTIVE_CTX: AtomicPtr<UserContext> = AtomicPtr::new(core::ptr::null_mut());
static S390X_ACTIVE_USER_PT: AtomicU64 = AtomicU64::new(0);
static S390X_USER_OUTCOME: crate::sync::SpinLock<UserRunOutcome> =
    crate::sync::SpinLock::new(UserRunOutcome::Yielded);

global_asm!(
    ".section .text",
    ".balign 8",
    ".global _s390x_pgm_trap_entry",
    "_s390x_pgm_trap_entry:",
    "stmg %r0, %r15, 0x200(%r0)",
    "larl %r15, _s390x_pgm_trap_stack",
    "aghi %r15, 16384 - 160",
    "xgr  %r0, %r0",
    "stg  %r0, 0(%r15)",
    "brasl %r14, s390x_pgm_trap_rust",
    "lmg  %r0, %r15, 0x200(%r0)",
    "lpswe 0x150(%r0)",

    ".balign 8",
    ".global _s390x_ext_trap_entry",
    "_s390x_ext_trap_entry:",
    "stmg %r0, %r15, 0x280(%r0)",
    "larl %r15, _s390x_ext_trap_stack",
    "aghi %r15, 16384 - 160",
    "xgr  %r0, %r0",
    "stg  %r0, 0(%r15)",
    "brasl %r14, s390x_ext_trap_rust",
    "lmg  %r0, %r15, 0x280(%r0)",
    "lpswe 0x130(%r0)",

    ".balign 8",
    ".global _s390x_svc_trap_entry",
    "_s390x_svc_trap_entry:",
    "stmg %r0, %r15, 0x300(%r0)",
    "larl %r15, _s390x_svc_trap_stack",
    "aghi %r15, 16384 - 160",
    "xgr  %r0, %r0",
    "stg  %r0, 0(%r15)",
    "brasl %r14, s390x_svc_trap_rust",
    "lmg  %r0, %r15, 0x300(%r0)",
    "lpswe 0x140(%r0)",

    ".balign 8",
    ".global s390x_enter_user_asm",
    "s390x_enter_user_asm:",
    "aghi  %r15, -160",
    "stmg  %r6, %r14, 0(%r15)",
    "stg   %r15, 0x3A8(%r0)",
    "stctg %c1, %c1, 0x3A0(%r0)",
    "larl  %r1, 2f",
    "stg   %r1, 0x3B8(%r0)",
    "stnsm 0x3C0(%r0), 0xFB",
    "lctlg %c1, %c1, 0x390(%r0)",
    "ptlb",
    "lmg   %r0, %r15, 0x300(%r0)",
    "lpswe 0x380(%r0)",
    "2:",
    "lg    %r15, 0x3A8(%r0)",
    "lmg   %r6, %r14, 0(%r15)",
    "aghi  %r15, 160",
    "br    %r14",

    ".balign 8",
    ".global s390x_return_to_kernel_asm",
    "s390x_return_to_kernel_asm:",
    "lctlg %c1, %c1, 0x3A0(%r0)",
    "ptlb",
    "lpswe 0x3B0(%r0)",

    ".balign 8",
    ".global _s390x_io_trap_entry",
    "_s390x_io_trap_entry:",
    "stmg %r0, %r15, 0x400(%r0)",
    "larl %r15, _s390x_io_trap_stack",
    "aghi %r15, 16384 - 160",
    "xgr  %r0, %r0",
    "stg  %r0, 0(%r15)",
    "brasl %r14, s390x_io_trap_rust",
    "lmg  %r0, %r15, 0x400(%r0)",
    "lpswe 0x170(%r0)",
);

unsafe extern "C" {
    fn _s390x_pgm_trap_entry();
    fn _s390x_ext_trap_entry();
    fn _s390x_svc_trap_entry();
    fn _s390x_io_trap_entry();
    fn s390x_enter_user_asm();
    fn s390x_return_to_kernel_asm() -> !;
}

/// 以 Real Mode 軟體走訪 s390x Big-Endian Format-0 3 級頁表，將使用者 VA 轉為 PA
/// 讀取指定 4 KiB 實體頁之硬體 Storage Key (ISKE 0xB229)
#[inline]
unsafe fn s390x_get_page_storage_key(paddr: PhysAddr) -> u8 {
    let aligned_pa = paddr & !0xFFF;
    let mut k: u64 = 0;
    // SAFETY: Supervisor 態執行 ISKE (0xB229) 讀取 Storage Key
    unsafe {
        core::arch::asm!(
            ".insn rre, 0xb2290000, {k}, {pa}",
            k = inout(reg) k,
            pa = in(reg_addr) aligned_pa,
            options(nostack, preserves_flags)
        );
    }
    (k & 0xFF) as u8
}

/// 進入 Problem State 前將 user_pt_root 內 Storage Key 為 Supervisor-only (ACC=0, F=1 -> 0x08)
/// 之有效葉節點暫時設為 Format-0 I=1 (0x400)，確保 QEMU TCG 同樣以硬體 DAT 例外攔截越權存取；
/// 返回後立即還原原始 PTE，維持 vmm.rs PageTableWalker 與真實 IBM Z 硬體語意一致。
unsafe fn s390x_mask_supervisor_leaves(
    user_pt_root: u64,
    masked: &mut [(u64, u64); 64],
) -> usize {
    let mut n = 0usize;
    // SAFETY: user_pt_root 為 4 KiB 對齊之 Big-Endian Format-0 3 級頁表，且處於 1:1 映射 RAM
    unsafe {
        for rtx in 0..512u64 {
            let r3e = u64::from_be(core::ptr::read_volatile((user_pt_root + rtx * 8) as *const u64));
            if (r3e & 0x20) != 0 {
                continue;
            }
            let seg_tbl = r3e & !0xFFF;
            for sx in 0..512u64 {
                let ste = u64::from_be(core::ptr::read_volatile((seg_tbl + sx * 8) as *const u64));
                if (ste & 0x20) != 0 || (ste & 0x400) != 0 {
                    continue;
                }
                let pt_tbl = ste & !0x7FF;
                for px in 0..256u64 {
                    let pte_addr = pt_tbl + px * 8;
                    let pte = u64::from_be(core::ptr::read_volatile(pte_addr as *const u64));
                    if (pte & 0x400) != 0 {
                        continue;
                    }
                    let pa = pte & !0xFFF;
                    let skey = s390x_get_page_storage_key(pa);
                    if (skey & 0xF8) == 0x08 && n < masked.len() {
                        masked[n] = (pte_addr, pte);
                        n += 1;
                        core::ptr::write_volatile(pte_addr as *mut u64, (pte | 0x400).to_be());
                    }
                }
            }
        }
    }
    n
}

unsafe fn s390x_sw_walk_user_va(pt_root: u64, va: u64) -> Option<u64> {
    if pt_root == 0 {
        return None;
    }
    let rtx = ((va >> 31) & 0x1FF) as usize;
    let sx = ((va >> 20) & 0x1FF) as usize;
    let px = ((va >> 12) & 0xFF) as usize;
    // SAFETY: DAT=0 Real Mode，直接讀取核心 1:1 實體頁表項
    unsafe {
        let r3e = u64::from_be(core::ptr::read_volatile((pt_root + (rtx as u64) * 8) as *const u64));
        if (r3e & 0x20) != 0 {
            return None;
        }
        let seg_tbl = r3e & !0xFFF;
        let ste = u64::from_be(core::ptr::read_volatile((seg_tbl + (sx as u64) * 8) as *const u64));
        if (ste & 0x20) != 0 {
            return None;
        }
        if (ste & 0x400) != 0 {
            return Some((ste & !0xF_FFFF) | (va & 0xF_FFFF));
        }
        let pt_tbl = ste & !0x7FF;
        let pte = u64::from_be(core::ptr::read_volatile((pt_tbl + (px as u64) * 8) as *const u64));
        if (pte & 0x400) != 0 {
            return None;
        }
        Some((pte & !0xFFF) | (va & 0xFFF))
    }
}

/// 從使用者指令頁讀取 RX / RXY 指令並計算精確 byte-exact 斷頁位址（對照 TEA 頁框校驗）
unsafe fn s390x_decode_exact_fault_va(
    pt_root: u64,
    fault_pc: u64,
    gpr_base: usize,
    tea: u64,
) -> (u64, FaultAccessKind) {
    let tea_page = tea & !0xFFF;
    let mut insn = [0u8; 6];
    let mut ok = true;
    for i in 0..6u64 {
        // SAFETY: 經軟體頁表轉譯確認為合法使用者實體頁
        if let Some(pa) = unsafe { s390x_sw_walk_user_va(pt_root, fault_pc.wrapping_add(i)) } {
            insn[i as usize] = unsafe { core::ptr::read_volatile(pa as *const u8) };
        } else {
            ok = false;
            break;
        }
    }
    if !ok {
        return (tea_page, FaultAccessKind::Read);
    }
    let op = insn[0];
    let x2 = (insn[1] & 0x0F) as usize;
    let b2 = (insn[2] >> 4) as usize;
    let dl = (((insn[2] & 0x0F) as u64) << 8) | (insn[3] as u64);
    let reg_val = |r: usize| -> u64 {
        if r == 0 {
            0
        } else {
            // SAFETY: gpr_base 指向 LowCore 保存之 16 個 GPR
            unsafe { core::ptr::read_volatile((gpr_base + r * 8) as *const u64) }
        }
    };
    let (ea, access) = match op {
        // RX: STC (0x42), ST (0x50), IC (0x43), L (0x58)
        0x42 | 0x50 => (reg_val(b2).wrapping_add(reg_val(x2)).wrapping_add(dl), FaultAccessKind::Write),
        0x43 | 0x58 => (reg_val(b2).wrapping_add(reg_val(x2)).wrapping_add(dl), FaultAccessKind::Read),
        // RXY: LG (0xE3..0x04), STG (0xE3..0x24), STCY (0xE3..0x72), ICY (0xE3..0x73), LLGC (0xE3..0x90), LLC (0xE3..0x94)
        0xE3 => {
            let dh = (insn[4] as i8) as i64;
            let disp = ((dh << 12) | (dl as i64)) as u64;
            let acc = match insn[5] {
                0x24 | 0x2F | 0x50 | 0x72 => FaultAccessKind::Write,
                _ => FaultAccessKind::Read,
            };
            (reg_val(b2).wrapping_add(reg_val(x2)).wrapping_add(disp), acc)
        }
        _ => return (tea_page, FaultAccessKind::Execute),
    };
    if (ea & !0xFFF) == tea_page {
        (ea, access)
    } else {
        (tea_page, access)
    }
}

#[inline]
unsafe fn s390x_save_gprs_and_exit_user(gpr_base: usize, pc: u64, outcome: UserRunOutcome) -> ! {
    let ctx_ptr = S390X_ACTIVE_CTX.load(Ordering::Acquire);
    if !ctx_ptr.is_null() {
        // SAFETY: 處於單核 run_user_context 同步呼叫期間，指標有效且獨佔
        unsafe {
            let ctx = &mut *ctx_ptr;
            for i in 0..16 {
                ctx.gpr[i] = core::ptr::read_volatile((gpr_base + i * 8) as *const u64);
            }
            ctx.pc = pc;
            ctx.sp = ctx.gpr[15];
        }
    }
    *S390X_USER_OUTCOME.lock() = outcome;
    S390X_USER_ACTIVE.store(false, Ordering::Release);
    // SAFETY: 透過 LowCore 0x3A0..0x3BF 切回核心 CR1 與 DAT=1
    unsafe { s390x_return_to_kernel_asm() }
}

#[unsafe(no_mangle)]
extern "C" fn s390x_svc_trap_rust() {
    // SAFETY: LowCore 0x300..0x37F 保存 User GPRs，0x148 保存 SVC Old PSW Next-PC
    unsafe {
        let old_psw_hi = core::ptr::read_volatile(0x0140 as *const u64);
        let next_pc = core::ptr::read_volatile(0x0148 as *const u64);
        let from_user = (old_psw_hi & 0x0001_0000_0000_0000) != 0;
        if !from_user || !S390X_USER_ACTIVE.load(Ordering::Acquire) {
            <S390xHal as ArchHal>::debug_write_str("\n[S390X-SVC] Unexpected kernel SVC!\n");
            loop {
                core::hint::spin_loop();
            }
        }
        let nr = core::ptr::read_volatile(0x0308 as *const u64); // %r1
        let args = [
            core::ptr::read_volatile(0x0310 as *const u64), // %r2
            core::ptr::read_volatile(0x0318 as *const u64), // %r3
            core::ptr::read_volatile(0x0320 as *const u64), // %r4
            core::ptr::read_volatile(0x0328 as *const u64), // %r5
            core::ptr::read_volatile(0x0330 as *const u64), // %r6
            core::ptr::read_volatile(0x0338 as *const u64), // %r7
        ];
        match crate::dispatch_user_syscall(nr, args) {
            UserSyscallAction::Resume(ret) => {
                core::ptr::write_volatile(0x0310 as *mut u64, ret as u64);
            }
            UserSyscallAction::Yielded(ret) => {
                core::ptr::write_volatile(0x0310 as *mut u64, ret as u64);
                s390x_save_gprs_and_exit_user(0x0300, next_pc, UserRunOutcome::Yielded);
            }
            UserSyscallAction::Exit(code) => {
                core::ptr::write_volatile(0x0310 as *mut u64, code as u64);
                s390x_save_gprs_and_exit_user(0x0300, next_pc, UserRunOutcome::Exited(code));
            }
        }
    }
}

#[unsafe(no_mangle)]
extern "C" fn s390x_pgm_trap_rust() {
    // SAFETY: 處於 Program Check Real Mode 中斷上下文，安全讀取 LowCore 0x8C/0x8E/0xA8/0x150
    unsafe {
        let ilc = core::ptr::read_volatile(0x008C as *const u16) as u64;
        let pic = core::ptr::read_volatile(0x008E as *const u16);
        let tea = core::ptr::read_volatile(0x00A8 as *const u64);
        let old_psw_hi = core::ptr::read_volatile(0x0150 as *const u64);
        let old_psw_addr = core::ptr::read_volatile(0x0158 as *const u64);
        let from_user = (old_psw_hi & 0x0001_0000_0000_0000) != 0;

        if from_user && S390X_USER_ACTIVE.load(Ordering::Acquire) {
            let pt_root = S390X_ACTIVE_USER_PT.load(Ordering::Acquire);
            let is_dat_fault = matches!(pic, 0x0004 | 0x0010 | 0x0011 | 0x0039 | 0x003A | 0x003B);
            let fault_pc = if is_dat_fault {
                let cand_sub = old_psw_addr.saturating_sub(ilc);
                let try_cand = if pic == 0x0004 { cand_sub } else { old_psw_addr };
                let alt_cand = if pic == 0x0004 { old_psw_addr } else { cand_sub };
                let is_mem_op = |va: u64| -> bool {
                    if let Some(pa) = s390x_sw_walk_user_va(pt_root, va) {
                        let b = core::ptr::read_volatile(pa as *const u8);
                        matches!(b, 0xE3 | 0x42 | 0x43 | 0x50 | 0x58)
                    } else {
                        false
                    }
                };
                if is_mem_op(try_cand) {
                    try_cand
                } else if is_mem_op(alt_cand) {
                    alt_cand
                } else {
                    try_cand
                }
            } else {
                old_psw_addr.saturating_sub(ilc)
            };

            let (reason, access, fault_vaddr) = if is_dat_fault {
                let (ea, acc) = s390x_decode_exact_fault_va(pt_root, fault_pc, 0x0200, tea);
                (TrapReason::PageFault, acc, ea)
            } else if pic == 0x0001 {
                (TrapReason::IllegalInstruction, FaultAccessKind::Execute, fault_pc)
            } else {
                (TrapReason::GeneralProtection, FaultAccessKind::Read, tea & !0xFFF)
            };

            s390x_save_gprs_and_exit_user(
                0x0200,
                fault_pc,
                UserRunOutcome::Faulted {
                    reason,
                    access,
                    fault_vaddr,
                    ip: fault_pc,
                },
            );
        }

        if pic == 0x0001 {
            // Operation Exception (0x0001)：作為硬體斷點自檢，Old PSW 已推進 ilc bytes
            let mut ev = TrapEvent {
                reason: TrapReason::Breakpoint,
                access: FaultAccessKind::Execute,
                arch_code: pic as u64,
                instruction_ptr: old_psw_addr.saturating_sub(ilc),
                fault_vaddr: tea,
                instruction_len: ilc as u8,
            };
            if crate::dispatch_core_trap(&mut ev) {
                core::ptr::write_volatile(0x0158 as *mut u64, ev.instruction_ptr);
                return;
            }
        }
        // 未處理 Program Check：印出完整十六進位診斷並進入安全停機
        fn write_hex(v: u64, digits: usize) {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            let mut buf = [0u8; 16];
            for i in 0..digits {
                let shift = (digits - 1 - i) * 4;
                buf[i] = HEX[((v >> shift) & 0xF) as usize];
            }
            if let Ok(st) = core::str::from_utf8(&buf[..digits]) {
                <S390xHal as ArchHal>::debug_write_str(st);
            }
        }
        <S390xHal as ArchHal>::debug_write_str("\n[S390X-PGM] pic=0x");
        write_hex(pic as u64, 4);
        <S390xHal as ArchHal>::debug_write_str(" ilc=0x");
        write_hex(ilc, 2);
        <S390xHal as ArchHal>::debug_write_str(" psw=0x");
        write_hex(old_psw_addr, 16);
        <S390xHal as ArchHal>::debug_write_str(" tea=0x");
        write_hex(tea, 16);
        <S390xHal as ArchHal>::debug_write_str("\n");
        loop {
            core::hint::spin_loop();
        }
    }
}

#[unsafe(no_mangle)]
extern "C" fn s390x_ext_trap_rust() {
    // SAFETY: 處於 External Interrupt Real Mode 中斷上下文，安全讀取 LowCore 0x86 與 0x130
    unsafe {
        let code = core::ptr::read_volatile(0x0086 as *const u16) as u32;
        LAST_EXT_CODE.store(code, Ordering::Relaxed);
        // 清除 External Old PSW 嘅 Wait 位元 (IBM bit 14 = 0x0002_0000_0000_0000)，確保喚醒 wait_for_interrupt()
        let old_psw_hi = core::ptr::read_volatile(0x0130 as *const u64);
        core::ptr::write_volatile(0x0130 as *mut u64, old_psw_hi & !0x0002_0000_0000_0000);

        if code == 0x1004 {
            // Clock Comparator External Interruption
            let interval = TIMER_INTERVAL_TOD.load(Ordering::Relaxed);
            let timer_on = TIMER_ACTIVE.load(Ordering::Acquire) && interval > 0;
            let from_user = (old_psw_hi & 0x0001_0000_0000_0000) != 0;
            if from_user && S390X_USER_ACTIVE.load(Ordering::Acquire) {
                set_clock_comparator(u64::MAX);
            } else if timer_on {
                set_clock_comparator(stck_raw().wrapping_add(interval));
                TIMER_IRQ_COUNT.fetch_add(1, Ordering::Relaxed);
                crate::dispatch_timer_irq();
            } else {
                set_clock_comparator(u64::MAX);
            }
            if from_user && S390X_USER_ACTIVE.load(Ordering::Acquire) {
                let ext_old_pc = core::ptr::read_volatile(0x0138 as *const u64);
                // _s390x_ext_trap_entry 保存 User GPRs 於 LowCore 0x0280
                s390x_save_gprs_and_exit_user(0x0280, ext_old_pc, UserRunOutcome::Preempted);
            }
        }
    }
}

/// 寫入 128-bit Extended-Mode PSW 到指定 LowCore 偏移（Supervisor, 64-bit EA+BA, DAT=0 Real Mode）
#[inline]
unsafe fn write_lowcore_new_psw(offset: usize, handler_addr: u64) {
    // 64-bit Supervisor, DAT=0, Interrupts masked: EA (bit 31) | BA (bit 32) = 0x0000_0001_8000_0000
    let psw_hi: u64 = 0x0000_0001_8000_0000;
    // SAFETY: 寫入 LowCore New PSW 槽位
    unsafe {
        core::ptr::write_volatile(offset as *mut u64, psw_hi);
        core::ptr::write_volatile((offset + 8) as *mut u64, handler_addr);
    }
}

/// 透過 Disabled Wait PSW 安全關機（QEMU `-no-reboot` 下即乾淨結束）
pub fn s390x_disabled_wait_shutdown() -> ! {
    // Wait (IBM bit 14 = 0x0002_0000_0000_0000) | EA+BA (0x0000_0001_8000_0000), all IRQ masked
    let psw: [u64; 2] = [0x0002_0001_8000_0000, 0];
    // SAFETY: 觸發 z/Architecture Disabled Wait 關機
    unsafe {
        core::arch::asm!(
            "lpswe 0({p})",
            p = in(reg_addr) psw.as_ptr(),
            options(noreturn, nostack)
        );
    }
}

/// 透過 `DIAG 0x308` (subcode 3 = Load Clear) 重新啟動
pub fn s390x_diag308_reboot() -> ! {
    // SAFETY: Supervisor 態執行 DIAG 0x308 subcode 3 重啟
    unsafe {
        core::arch::asm!(
            "lghi %r2, 0",
            "lghi %r3, 3",
            "diag %r2, %r3, 0x308",
            options(nostack)
        );
    }
    s390x_disabled_wait_shutdown()
}

// ============================================================================
#[unsafe(no_mangle)]
extern "C" fn s390x_io_trap_rust() {
    // SAFETY: 處於 I/O Interruption Real Mode 中斷上下文，安全讀取 LowCore 0xB8/0xBC 與清除 0x170 Wait 位元
    unsafe {
        let sid = core::ptr::read_volatile(0x00B8 as *const u32);
        let intparm = core::ptr::read_volatile(0x00BC as *const u32);
        LAST_IO_SID.store(sid, Ordering::Relaxed);
        LAST_IO_INTPARM.store(intparm, Ordering::Relaxed);
        IO_IRQ_COUNT.fetch_add(1, Ordering::Relaxed);
        let old_psw_hi = core::ptr::read_volatile(0x0170 as *const u64);
        core::ptr::write_volatile(0x0170 as *mut u64, old_psw_hi & !0x0002_0000_0000_0000);
    }
}

// ============================================================================
// 4B. IBM Z Channel I/O 原語 (STSCH / MSCH / SSCH / TSCH / DIAG 0x500)
// ============================================================================
const CCW_FLAG_SLI: u8 = 0x20;
const CCW_ISC_VIRTIO: u8 = 3;
const CCW_MAX_SCAN_SCH: u16 = 0x0400;

#[repr(C, align(4096))]
struct CcwDmaArea {
    schib: [u8; 64],
    orb: [u8; 32],
    irb: [u8; 64],
    ccw: [u8; 16],
    data: [u8; 1024],
}

impl CcwDmaArea {
    const fn zeroed() -> Self {
        Self {
            schib: [0; 64],
            orb: [0; 32],
            irb: [0; 64],
            ccw: [0; 16],
            data: [0; 1024],
        }
    }
}

static CCW_LOCK: crate::sync::SpinLock<()> = crate::sync::SpinLock::new(());
static CCW_ERR_LOGGED: AtomicU32 = AtomicU32::new(0);
static mut S390X_CCW_DMA: CcwDmaArea = CcwDmaArea::zeroed();

#[inline]
unsafe fn s390x_stsch(sid: u32, schib_ptr: *mut u8) -> u8 {
    let cc: u64;
    // SAFETY: Supervisor 態執行 STSCH (0xB234)，%r1 = SID，S-format 指標對齊 4 bytes
    unsafe {
        core::arch::asm!(
            ".insn s, 0xb2340000, 0({addr})",
            "ipm {cc}",
            "srl {cc}, 28",
            in("r1") sid as u64,
            addr = in(reg_addr) schib_ptr,
            cc = out(reg) cc,
            options(nostack)
        );
    }
    (cc & 3) as u8
}

#[inline]
unsafe fn s390x_msch(sid: u32, schib_ptr: *const u8) -> u8 {
    let cc: u64;
    // SAFETY: Supervisor 態執行 MSCH (0xB232)，%r1 = SID
    unsafe {
        core::arch::asm!(
            ".insn s, 0xb2320000, 0({addr})",
            "ipm {cc}",
            "srl {cc}, 28",
            in("r1") sid as u64,
            addr = in(reg_addr) schib_ptr,
            cc = out(reg) cc,
            options(nostack)
        );
    }
    (cc & 3) as u8
}

#[inline]
unsafe fn s390x_ssch(sid: u32, orb_ptr: *const u8) -> u8 {
    let cc: u64;
    // SAFETY: Supervisor 態執行 SSCH (0xB233)，%r1 = SID
    unsafe {
        core::arch::asm!(
            ".insn s, 0xb2330000, 0({addr})",
            "ipm {cc}",
            "srl {cc}, 28",
            in("r1") sid as u64,
            addr = in(reg_addr) orb_ptr,
            cc = out(reg) cc,
            options(nostack)
        );
    }
    (cc & 3) as u8
}

#[inline]
unsafe fn s390x_tsch(sid: u32, irb_ptr: *mut u8) -> u8 {
    let cc: u64;
    // SAFETY: Supervisor 態執行 TSCH (0xB235)，%r1 = SID
    unsafe {
        core::arch::asm!(
            ".insn s, 0xb2350000, 0({addr})",
            "ipm {cc}",
            "srl {cc}, 28",
            in("r1") sid as u64,
            addr = in(reg_addr) irb_ptr,
            cc = out(reg) cc,
            options(nostack)
        );
    }
    (cc & 3) as u8
}

fn ccw_write_hex(v: u64, digits: usize) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut buf = [0u8; 16];
    for i in 0..digits {
        buf[i] = HEX[((v >> ((digits - 1 - i) * 4)) & 0xF) as usize];
    }
    if let Ok(st) = core::str::from_utf8(&buf[..digits]) {
        <S390xHal as ArchHal>::debug_write_str(st);
    }
}

/// 在已取得 CCW_LOCK 下，使用 S390X_CCW_DMA 同步執行單條 Format-1 CCW
unsafe fn s390x_ccw_exec_locked(
    dma: &mut CcwDmaArea,
    sid: u32,
    cmd_code: u8,
    dir: crate::ccw_bus::CcwTransferDir,
    payload: &mut [u8],
) -> Result<usize, crate::ccw_bus::CcwError> {
    use crate::ccw_bus::{CcwError, CcwTransferDir};

    if payload.len() > dma.data.len() {
        return Err(CcwError::InvalidPayload);
    }

    // 讀取最新 SCHIB 取得 PAM（確保 ORB.LPM 與實際通道路徑相符）
    dma.schib.fill(0);
    // SAFETY: dma.schib 位於 1:1 映射 RAM 且對齊 >= 4 bytes
    if unsafe { s390x_stsch(sid, dma.schib.as_mut_ptr()) } == 3 {
        return Err(CcwError::NotOperational);
    }
    let pam = dma.schib[0x0F];
    let lpm = if pam != 0 { pam } else { 0x80 };

    let len = payload.len();
    let (count, cda): (u16, u32) = match dir {
        CcwTransferDir::NoData => (0, 0),
        CcwTransferDir::WriteToDevice => {
            dma.data[..len].copy_from_slice(payload);
            (len as u16, dma.data.as_ptr() as u64 as u32)
        }
        CcwTransferDir::ReadFromDevice => {
            // 保留雙向 CCW 輸入欄位（如 READ_FEAT 之 blk[4]=index、READ_VQ_CONF 之 queue_idx）
            dma.data[..len].copy_from_slice(payload);
            (len as u16, dma.data.as_ptr() as u64 as u32)
        }
    };

    // 組裝 Format-1 CCW (8 bytes, Big-Endian)
    dma.ccw.fill(0);
    dma.ccw[0] = cmd_code;
    dma.ccw[1] = CCW_FLAG_SLI;
    dma.ccw[2..4].copy_from_slice(&count.to_be_bytes());
    dma.ccw[4..8].copy_from_slice(&cda.to_be_bytes());

    // 組裝 ORB (32 bytes, Big-Endian, F=1 Format-1 CCW)
    dma.orb.fill(0);
    dma.orb[0..4].copy_from_slice(&sid.to_be_bytes());
    dma.orb[5] = 0x80; // F=1 (Format-1 8-byte CCW)
    dma.orb[6] = lpm;
    dma.orb[8..12].copy_from_slice(&(dma.ccw.as_ptr() as u64 as u32).to_be_bytes());

    // 發送 SSCH；若回報 CC=1（殘留 status pending），先以 TSCH 清空後重試一次
    // SAFETY: dma.orb 與 dma.irb 皆對齊 >= 4 bytes
    let mut ssch_cc = unsafe { s390x_ssch(sid, dma.orb.as_ptr()) };
    if ssch_cc == 1 {
        let _ = unsafe { s390x_tsch(sid, dma.irb.as_mut_ptr()) };
        ssch_cc = unsafe { s390x_ssch(sid, dma.orb.as_ptr()) };
    }
    match ssch_cc {
        0 => {}
        2 => return Err(CcwError::Busy),
        3 => return Err(CcwError::NotOperational),
        _ => return Err(CcwError::CommandRejected),
    }

    // 輪詢 TSCH 等待通道完成（QEMU s390-ccw-virtio 同步完成，首輪即回傳 CC=0）
    for _ in 0..100_000u32 {
        dma.irb.fill(0);
        // SAFETY: dma.irb 對齊 >= 4 bytes
        let tsch_cc = unsafe { s390x_tsch(sid, dma.irb.as_mut_ptr()) };
        match tsch_cc {
            3 => return Err(CcwError::NotOperational),
            0 => {
                let stctl = dma.irb[3] & 0x1F;
                let dstat = dma.irb[8];
                let cstat = dma.irb[9];
                let resid = u16::from_be_bytes([dma.irb[10], dma.irb[11]]) as usize;

                if (dstat & 0x02) != 0 || cstat != 0 {
                    if CCW_ERR_LOGGED.fetch_add(1, Ordering::Relaxed) < 10 {
                        let ecw0 = u32::from_be_bytes([dma.irb[32], dma.irb[33], dma.irb[34], dma.irb[35]]);
                        let scsw0 = u32::from_be_bytes([dma.irb[0], dma.irb[1], dma.irb[2], dma.irb[3]]);
                        <S390xHal as ArchHal>::debug_write_str("[CCW-ERR] sid=0x");
                        ccw_write_hex((sid & 0xFFFF) as u64, 4);
                        <S390xHal as ArchHal>::debug_write_str(" cmd=0x");
                        ccw_write_hex(cmd_code as u64, 2);
                        <S390xHal as ArchHal>::debug_write_str(" dstat=0x");
                        ccw_write_hex(dstat as u64, 2);
                        <S390xHal as ArchHal>::debug_write_str(" cstat=0x");
                        ccw_write_hex(cstat as u64, 2);
                        <S390xHal as ArchHal>::debug_write_str(" resid=0x");
                        ccw_write_hex(resid as u64, 4);
                        <S390xHal as ArchHal>::debug_write_str(" scsw=0x");
                        ccw_write_hex(scsw0 as u64, 8);
                        <S390xHal as ArchHal>::debug_write_str(" ecw0=0x");
                        ccw_write_hex(ecw0 as u64, 8);
                        if (dstat & 0x02) != 0 && cmd_code != 0x04 {
                            // 非遞迴發送 Basic Sense (0x04) 至 dma.data[512..544] 讀出精準錯誤原因
                            dma.data[512..544].fill(0);
                            let s_cda = (dma.data.as_ptr() as u64 as u32).wrapping_add(512);
                            dma.ccw.fill(0);
                            dma.ccw[0] = 0x04;
                            dma.ccw[1] = CCW_FLAG_SLI;
                            dma.ccw[2..4].copy_from_slice(&32u16.to_be_bytes());
                            dma.ccw[4..8].copy_from_slice(&s_cda.to_be_bytes());
                            // SAFETY: dma.orb/dma.ccw/dma.irb 皆位於 CCW_LOCK 獨佔之 4K 對齊區
                            if unsafe { s390x_ssch(sid, dma.orb.as_ptr()) } == 0 {
                                for _ in 0..10_000u32 {
                                    dma.irb.fill(0);
                                    if unsafe { s390x_tsch(sid, dma.irb.as_mut_ptr()) } == 0 {
                                        break;
                                    }
                                    core::hint::spin_loop();
                                }
                                let sns0 = u32::from_be_bytes([
                                    dma.data[512], dma.data[513], dma.data[514], dma.data[515],
                                ]);
                                <S390xHal as ArchHal>::debug_write_str(" sense=0x");
                                ccw_write_hex(sns0 as u64, 8);
                            }
                        }
                        <S390xHal as ArchHal>::debug_write_str("\n");
                    }
                    return Err(CcwError::CommandRejected);
                }
                if (dstat & 0x04) != 0 || (dstat & 0x08) != 0 || (stctl & 0x04) != 0 {
                    let transferred = len.saturating_sub(resid);
                    if matches!(dir, CcwTransferDir::ReadFromDevice) {
                        payload[..transferred].copy_from_slice(&dma.data[..transferred]);
                    }
                    return Ok(transferred);
                }
            }
            _ => core::hint::spin_loop(),
        }
    }
    Err(CcwError::Busy)
}

/// 掃描 IBM Z CSS 0 子通道，啟用並以 SenseID (0xE4) 辨識所有 `cu_type == 0x3832` VirtIO-CCW 裝置
pub fn s390x_ccw_enumerate(out: &mut [crate::ccw_bus::CcwDeviceInfo]) -> usize {
    use crate::ccw_bus::{
        CcwDeviceInfo, CcwSubchannelId, CcwTransferDir, CCW_CMD_SENSE_ID, CCW_CU_TYPE_VIRTIO,
    };
    let _g = CCW_LOCK.lock();
    let mut found = 0usize;
    let mut valid_sch = 0usize;

    // SAFETY: 已取得 CCW_LOCK，獨佔靜態 4 KiB 對齊 DMA 區域
    unsafe {
        let dma = &mut *core::ptr::addr_of_mut!(S390X_CCW_DMA);
        for sch_num in 0..CCW_MAX_SCAN_SCH {
            if found >= out.len() {
                break;
            }
            let schid = CcwSubchannelId::new_css0(sch_num);
            let sid = schid.raw();
            dma.schib.fill(0);
            if s390x_stsch(sid, dma.schib.as_mut_ptr()) != 0 {
                continue;
            }
            // PMCW.DNV (Device Number Valid) 位於 byte 5 bit 0 (0x01)
            if (dma.schib[5] & 0x01) == 0 {
                continue;
            }
            valid_sch += 1;
            let devno = u16::from_be_bytes([dma.schib[6], dma.schib[7]]);

            // 設定 intparm、ISC=3、ENA=1 (byte 5 bit 7 = 0x80) 並執行 MSCH 啟用子通道
            dma.schib[0..4].copy_from_slice(&sid.to_be_bytes());
            dma.schib[4] = (dma.schib[4] & !0x38) | (CCW_ISC_VIRTIO << 3);
            dma.schib[5] |= 0x80;
            let msch_cc = s390x_msch(sid, dma.schib.as_ptr());
            if msch_cc == 1 {
                let _ = s390x_tsch(sid, dma.irb.as_mut_ptr());
                let _ = s390x_msch(sid, dma.schib.as_ptr());
            } else if msch_cc != 0 {
                <S390xHal as ArchHal>::debug_write_str("[CCW-MSCH-ERR] sch=0x");
                ccw_write_hex(sch_num as u64, 4);
                <S390xHal as ArchHal>::debug_write_str(" cc=");
                ccw_write_hex(msch_cc as u64, 1);
                <S390xHal as ArchHal>::debug_write_str("\n");
                continue;
            }

            // 發送 SenseID (0xE4) 讀取 7-Byte Big-Endian 裝置識別
            let mut sense = [0u8; 7];
            if let Ok(n) = s390x_ccw_exec_locked(
                dma,
                sid,
                CCW_CMD_SENSE_ID,
                CcwTransferDir::ReadFromDevice,
                &mut sense,
            ) {
                if n >= 7 && sense[0] == 0xFF {
                    let cu_type = u16::from_be_bytes([sense[1], sense[2]]);
                    let cu_model = sense[3];
                    <S390xHal as ArchHal>::debug_write_str("[CCW-PROBE] sch=0x");
                    ccw_write_hex(sch_num as u64, 4);
                    <S390xHal as ArchHal>::debug_write_str(" devno=0x");
                    ccw_write_hex(devno as u64, 4);
                    <S390xHal as ArchHal>::debug_write_str(" cu=0x");
                    ccw_write_hex(cu_type as u64, 4);
                    <S390xHal as ArchHal>::debug_write_str(" model=0x");
                    ccw_write_hex(cu_model as u64, 2);
                    <S390xHal as ArchHal>::debug_write_str("\n");
                    if cu_type == CCW_CU_TYPE_VIRTIO {
                        out[found] = CcwDeviceInfo {
                            schid,
                            devno,
                            cu_type,
                            virtio_dev_id: cu_model as u32,
                        };
                        found += 1;
                    }
                }
            }
        }
    }

    <S390xHal as ArchHal>::debug_write_str("[CCW-SCAN] valid_subch=0x");
    ccw_write_hex(valid_sch as u64, 2);
    <S390xHal as ArchHal>::debug_write_str(" virtio_found=0x");
    ccw_write_hex(found as u64, 2);
    <S390xHal as ArchHal>::debug_write_str("\n");
    found
}

/// 同步執行單條 Format-1 CCW 指令（供 CcwVirtioTransport 呼叫）
pub fn s390x_ccw_exec_sync(
    schid: crate::ccw_bus::CcwSubchannelId,
    cmd_code: u8,
    dir: crate::ccw_bus::CcwTransferDir,
    payload: &mut [u8],
) -> Result<usize, crate::ccw_bus::CcwError> {
    let _g = CCW_LOCK.lock();
    // SAFETY: 已取得 CCW_LOCK，獨佔靜態 S390X_CCW_DMA
    unsafe {
        let dma = &mut *core::ptr::addr_of_mut!(S390X_CCW_DMA);
        s390x_ccw_exec_locked(dma, schid.raw(), cmd_code, dir, payload)
    }
}

/// 透過 IBM Z Hypercall `DIAG 0x500` (subcode 3 = `KVM_S390_VIRTIO_CCW_NOTIFY`) 通知 Virtqueue
pub fn s390x_ccw_virtio_notify(
    schid: crate::ccw_bus::CcwSubchannelId,
    vq_idx: u16,
    cookie: u64,
) -> u64 {
    let sid_raw = schid.raw();
    let mut ret: u64 = sid_raw as u64;
    // SAFETY: Supervisor 態執行 KVM/QEMU 標準 VirtIO-CCW Notify Hypercall (DIAG 0x500, subcode 3)
    unsafe {
        core::arch::asm!(
            "diag %r2, %r4, 0x500",
            in("r1") 3u64,
            inout("r2") ret,
            in("r3") vq_idx as u64,
            in("r4") cookie,
            options(nostack)
        );
    }
    ret
}

// 5. ArchHal 實作
// ============================================================================
impl ArchHal for S390xHal {
    fn arch_name() -> &'static str {
        "s390x"
    }

    fn early_init() {
        sclp_init_console();
    }

    fn debug_write_str(s: &str) {
        crate::kernel_log::record_str(s);
        let bytes = s.as_bytes();
        let mut off = 0usize;
        while off < bytes.len() {
            let end = (off + 512).min(bytes.len());
            sclp_write_ascii_chunk(&bytes[off..end]);
            off = end;
        }
    }

    fn init_fb_console(fb: Option<FramebufferInfo>, hhdm_offset: usize) {
        crate::fb_console::init(fb, hhdm_offset);
    }

    fn init_trap_handling() {
        // SAFETY: 在 Supervisor 態將 Program Check (0x1D0) 與 External (0x1B0) 向量寫入 LowCore
        unsafe {
            write_lowcore_new_psw(0x01D0, _s390x_pgm_trap_entry as *const () as usize as u64);
            write_lowcore_new_psw(0x01B0, _s390x_ext_trap_entry as *const () as usize as u64);
            write_lowcore_new_psw(0x01C0, _s390x_svc_trap_entry as *const () as usize as u64);
            write_lowcore_new_psw(0x01F0, _s390x_io_trap_entry as *const () as usize as u64);
            // 開啟 CR6 IBM bits 32..39 (0xFF00_0000) 以允許 ISC 0..7 I/O 中斷
            let mut cr6: u64 = 0;
            core::arch::asm!(
                "stctg %c6, %c6, 0({p})",
                p = in(reg_addr) (&mut cr6 as *mut u64),
                options(nostack, preserves_flags)
            );
            cr6 |= 0xFF00_0000;
            core::arch::asm!(
                "lctlg %c6, %c6, 0({p})",
                p = in(reg_addr) (&cr6 as *const u64),
                options(nostack, preserves_flags)
            );
        }
    }

    fn trigger_test_breakpoint() {
        // SAFETY: 0x0001 為 z/Architecture 標準 2-byte Operation Exception，由 Program Check 向量捕捉並推進 2 bytes
        unsafe {
            core::arch::asm!(".short 0x0001", options(nomem, nostack));
        }
    }

    fn advance_ip_past_trap(event: &mut TrapEvent) {
        event.instruction_ptr = event.instruction_ptr.wrapping_add(event.instruction_len.max(2) as u64);
    }

    fn init_phys_access(strategy: PhysAccessStrategy) -> Result<(), HalError> {
        crate::phys_window::init(strategy)
    }

    fn with_phys_frame_mut<R, F>(paddr: PhysAddr, page_shift: u8, f: F) -> Result<R, HalError>
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        crate::phys_window::with_frame_mut(paddr, page_shift, f)
    }

    fn iommu_lockdown_early(_handoff: &BootHandOff<'_>) -> Result<IommuStatus, HalError> {
        Ok(IommuStatus::DeferredToBusScan)
    }

    fn supported_page_granularities() -> PageGranularityMask {
        PageGranularityMask::PAGE_4K
    }

    fn map_secret_page(_vaddr: abi::CapPtr, _paddr: PhysAddr, _page_shift: u8) -> Result<(), HalError> {
        Ok(())
    }

    fn unmap_and_zeroize_secret(
        _vaddr: abi::CapPtr,
        paddr: PhysAddr,
        page_shift: u8,
    ) -> Result<(), HalError> {
        Self::with_phys_frame_mut(paddr, page_shift, |buf| {
            for b in buf.iter_mut() {
                // SAFETY: 逐位元組 volatile 抹除機密頁
                unsafe { core::ptr::write_volatile(b as *mut u8, 0) };
            }
        })
    }

    fn sync_icache_range(_start: abi::CapPtr, _len: usize) {
        // IBM Z 具備硬體 I/D 快取一致性，只需序列化指令管線
        // SAFETY: bcr 14, 0 為標準快速序列化屏障
        unsafe {
            core::arch::asm!("bcr 14, 0", options(nomem, nostack, preserves_flags));
        }
    }

    fn apply_thread_arch_config(_cfg: &ThreadArchConfig) -> Result<bool, HalError> {
        Ok(true)
    }

    fn scrub_crypto_registers() {
        // SAFETY: 清零暫存 Scratch 暫存器
        unsafe {
            let mut z0: u64;
            let mut z1: u64;
            core::arch::asm!(
                "xgr {a}, {a}",
                "xgr {b}, {b}",
                a = out(reg) z0,
                b = out(reg) z1,
                options(nomem, nostack)
            );
            let _ = (z0, z1);
        }
    }

    fn tee_invoke(req: &TeeInvocation) -> Result<u64, HalError> {
        match req.provider {
            abi::TeeProviderId::CustomCryptoChip0 => Ok(0),
            _ => Err(HalError::UnsupportedFeature),
        }
    }

    fn current_kernel_pt_root() -> PhysAddr {
        KERNEL_DAT_ROOT_PA.load(Ordering::Acquire)
    }

    fn mmu_mode() -> ArchMmuMode {
        ArchMmuMode::S390xDat { levels: 3 }
    }

    fn tlb_flush_page(_vaddr: u64) {
        // SAFETY: PTLB (0xB20D) 刷新當前 CPU TLB
        unsafe {
            core::arch::asm!("ptlb", options(nomem, nostack, preserves_flags));
        }
    }

    fn probe_alias_u64(vaddr_write: u64, vaddr_read: u64, pattern: u64) -> u64 {
        // SAFETY: 僅於 VMM 自檢已為兩別名 VA 映射有效實體頁後呼叫
        unsafe {
            core::ptr::write_volatile(vaddr_write as *mut u64, pattern);
            core::arch::asm!("bcr 14, 0", options(nomem, nostack, preserves_flags));
            core::ptr::read_volatile(vaddr_read as *const u64)
        }
    }

    fn timer_mmio_spec() -> TimerMmioSpec {
        TimerMmioSpec {
            phys_addrs: [0; 4],
            count: 0,
        }
    }

    fn timer_backend_name() -> &'static str {
        "S390X-SCKC"
    }

    fn register_timer_hook(hook: fn()) {
        crate::register_global_timer_hook(hook);
    }

    fn timer_init(_mmio_vaddrs: &[u64], hz: u32) -> Result<(), HalError> {
        let hz_clamped = (hz as u64).max(1);
        // TOD 時鐘頻率 = 4,096,000,000 Hz (4096 ticks / us)
        let interval_tod = 4_096_000_000u64 / hz_clamped;
        TIMER_INTERVAL_TOD.store(interval_tod, Ordering::Release);
        TIMER_ACTIVE.store(true, Ordering::Release);
        // SAFETY: 開啟 CR0 bit 52 (Clock Comparator Subclass Mask = 0x0800) 並裝載 SCKC
        unsafe {
            let mut cr0: u64 = 0;
            core::arch::asm!(
                "stctg %c0, %c0, 0({p})",
                p = in(reg_addr) (&mut cr0 as *mut u64),
                options(nostack, preserves_flags)
            );
            cr0 |= 1u64 << 11; // IBM bit 52 = Clock-Comparator mask
            core::arch::asm!(
                "lctlg %c0, %c0, 0({p})",
                p = in(reg_addr) (&cr0 as *const u64),
                options(nostack, preserves_flags)
            );
            set_clock_comparator(stck_raw().wrapping_add(interval_tod));
        }
        Ok(())
    }

    fn timer_stop() {
        TIMER_ACTIVE.store(false, Ordering::Release);
        // SAFETY: 關閉 Clock Comparator 觸發
        unsafe {
            set_clock_comparator(u64::MAX);
        }
    }

    fn enable_irq() {
        let mut tmp: u8 = 0;
        // SAFETY: STOSM 0x01 啟用 PSW External Interrupt Mask (IBM bit 7)
        unsafe {
            core::arch::asm!(
                "stosm 0({p}), 0x01",
                p = in(reg_addr) (&mut tmp as *mut u8),
                options(nostack, preserves_flags)
            );
        }
    }

    fn disable_irq() {
        let mut tmp: u8 = 0;
        // SAFETY: STNSM 0xFE 遮罩 PSW External Interrupt Mask (IBM bit 7)
        unsafe {
            core::arch::asm!(
                "stnsm 0({p}), 0xFE",
                p = in(reg_addr) (&mut tmp as *mut u8),
                options(nostack, preserves_flags)
            );
        }
    }

    fn monotonic_ticks() -> u64 {
        tod_micros()
    }

    fn monotonic_freq_hz() -> u64 {
        1_000_000
    }

    fn last_timer_irq_id() -> u32 {
        LAST_EXT_CODE.load(Ordering::Relaxed)
    }

    fn user_code_arch_id() -> u8 {
        10 // TargetCpuArch::S390x
    }

    fn clone_kernel_upper_half_needed() -> bool {
        false
    }

    fn set_page_storage_key(paddr: PhysAddr, key: u8) {
        let aligned_pa = paddr & !0xFFF;
        let k = key as u64;
        // SAFETY: Supervisor 態執行 SSKE (0xB22B) 設定 4 KiB 實體頁硬體 Storage Key
        unsafe {
            core::arch::asm!(
                ".insn rre, 0xb22b0000, {k}, {pa}",
                k = in(reg) k,
                pa = in(reg_addr) aligned_pa,
                options(nostack, preserves_flags)
            );
        }
    }

    fn register_syscall_hook(hook: fn(u64, [u64; 6]) -> UserSyscallAction) {
        crate::register_global_syscall_hook(hook);
    }

    fn run_user_context(
        ctx: &mut UserContext,
        user_pt_root: PhysAddr,
    ) -> Result<UserRunOutcome, HalError> {
        if (user_pt_root & 0xFFF) != 0 {
            return Err(HalError::InvalidAlignment);
        }
        // User Problem-State PSW: DAT=1 (0x04) | Key=8 (0x80) | P=1 (0x01) | EA+BA 64-bit
        // DAT=1 (0x04) | External=1 (0x01) | Key=8 (0x80) | Problem-State P=1 (0x01) | EA+BA 64-bit
        const USER_PSW_HI: u64 = 0x0581_0001_8000_0000;
        // Kernel Return PSW: DAT=1 (0x04) | Key=0 | Sup (P=0) | EA+BA 64-bit
        const KERNEL_RET_PSW_HI: u64 = 0x0400_0001_8000_0000;
        let user_asce = (user_pt_root & !0xFFF) | 0x04;

        if ctx.gpr[15] == 0 || (ctx.sp != 0 && ctx.gpr[15] != ctx.sp) {
            ctx.gpr[15] = ctx.sp;
        }

        // 若 TIMER-INIT 之後已呼叫 timer_stop()，進入 Problem State 前補裝 16ms 單次 SCKC 搶佔時限
        // 無論排程器 TIMER_ACTIVE 是否開啟，進入 Problem-State 前一律重裝 SCKC，避免殘留過期鬧鐘誤爆：
        // 正常／新啟動行程使用 100 ms；確認 HANG（連續搶佔 >= 3）自動退避至 4 ms 保持桌面流暢
        let preempt_streak = {
            let mut tbl = S390X_PREEMPT_STREAKS.lock();
            if ctx.pc == 0x406000 {
                for slot in tbl.iter_mut() {
                    if slot.0 == user_pt_root {
                        *slot = (0, 0);
                    }
                }
                0
            } else {
                tbl.iter()
                    .find(|s| s.0 == user_pt_root)
                    .map(|s| s.1)
                    .unwrap_or(0)
            }
        };
        let slice_tod: u64 = if preempt_streak >= 3 {
            16_384_000 // 4 ms @ 4.096 GHz TOD
        } else {
            409_600_000 // 100 ms @ 4.096 GHz TOD
        };
        let slice_armed = true;
        if slice_armed {
            // SAFETY: 開啟 CR0 bit 52 (Clock Comparator Subclass Mask) 並裝載單次 SCKC 時限
            unsafe {
                let mut cr0: u64 = 0;
                core::arch::asm!(
                    "stctg %c0, %c0, 0({p})",
                    p = in(reg_addr) (&mut cr0 as *mut u64),
                    options(nostack, preserves_flags)
                );
                cr0 |= 1u64 << 11;
                core::arch::asm!(
                    "lctlg %c0, %c0, 0({p})",
                    p = in(reg_addr) (&cr0 as *const u64),
                    options(nostack, preserves_flags)
                );
                // 單次 SCKC 時限延後至頁表遮罩完成、真正 LPSWE 進入 Problem State 前先上膛
            }
        }

        S390X_ACTIVE_CTX.store(ctx as *mut UserContext, Ordering::Release);
        S390X_ACTIVE_USER_PT.store(user_pt_root, Ordering::Release);
        *S390X_USER_OUTCOME.lock() = UserRunOutcome::Yielded;
        S390X_USER_ACTIVE.store(true, Ordering::Release);

        // SAFETY: 暫時屏蔽 Supervisor-only 葉節點並透過 LPSWE 雙向切換 Problem State / Supervisor
        unsafe {
            let mut masked = [(0u64, 0u64); 64];
            let masked_len = s390x_mask_supervisor_leaves(user_pt_root, &mut masked);
            for i in 0..16 {
                core::ptr::write_volatile((0x0300 + i * 8) as *mut u64, ctx.gpr[i]);
            }
            core::ptr::write_volatile(0x0380 as *mut u64, USER_PSW_HI);
            core::ptr::write_volatile(0x0388 as *mut u64, ctx.pc);
            core::ptr::write_volatile(0x0390 as *mut u64, user_asce);
            core::ptr::write_volatile(0x03B0 as *mut u64, KERNEL_RET_PSW_HI);
            if slice_armed {
                set_clock_comparator(stck_raw().wrapping_add(slice_tod));
            }
            s390x_enter_user_asm();
            for &(pte_addr, orig_pte) in &masked[..masked_len] {
                core::ptr::write_volatile(pte_addr as *mut u64, orig_pte.to_be());
            }
            if masked_len > 0 {
                core::arch::asm!("ptlb", options(nomem, nostack, preserves_flags));
            }
        }

        S390X_USER_ACTIVE.store(false, Ordering::Release);
        S390X_ACTIVE_CTX.store(core::ptr::null_mut(), Ordering::Release);
        if slice_armed {
            // SAFETY: 返回核心態後恢復排程週期或解除單次 SCKC 鬧鐘
            unsafe {
                let iv = TIMER_INTERVAL_TOD.load(Ordering::Relaxed);
                if TIMER_ACTIVE.load(Ordering::Acquire) && iv > 0 {
                    set_clock_comparator(stck_raw().wrapping_add(iv));
                } else {
                    set_clock_comparator(u64::MAX);
                }
            }
        }
        let outcome = *S390X_USER_OUTCOME.lock();
        {
            let mut tbl = S390X_PREEMPT_STREAKS.lock();
            match outcome {
                UserRunOutcome::Preempted => {
                    if let Some(slot) = tbl.iter_mut().find(|s| s.0 == user_pt_root) {
                        slot.1 = slot.1.saturating_add(1);
                    } else if let Some(slot) = tbl.iter_mut().find(|s| s.0 == 0) {
                        *slot = (user_pt_root, 1);
                    }
                }
                _ => {
                    for slot in tbl.iter_mut() {
                        if slot.0 == user_pt_root {
                            *slot = (0, 0);
                        }
                    }
                }
            }
        }
        Ok(outcome)
    }

    fn wait_for_interrupt() {
        let dat_on = KERNEL_DAT_ACTIVE.load(Ordering::Relaxed);
        let psw_hi: u64 = if dat_on {
            // DAT(0x04) | Wait(0x02) | External(0x01) + 64-bit EA/BA
            0x0502_0001_8000_0000
        } else {
            0x0102_0001_8000_0000
        };
        // SAFETY: 進入啟用中斷之 Wait PSW，由 Clock Comparator External ISR 清除 Wait 位元並喚醒至標籤 1
        unsafe {
            let mut psw = [psw_hi, 0u64];
            core::arch::asm!(
                "larl  {tmp}, 1f",
                "stg   {tmp}, 8({p})",
                "lpswe 0({p})",
                "1:",
                p = in(reg_addr) psw.as_mut_ptr(),
                tmp = out(reg_addr) _,
                options(nostack)
            );
        }
    }
}
