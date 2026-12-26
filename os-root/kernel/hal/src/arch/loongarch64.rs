// kernel/hal/src/arch/loongarch64.rs
// LoongArch64 (LA64) 完整微核心硬體抽象層：
// - DMW Strong-ordered UnCached (SUC) 16550A UART0 (0x1FE0_01E0) 與早期 Framebuffer 主控台
// - 動態偵測 PWCL/PWCH 3/4 級分頁並安裝含空目錄防護之自有 TLBRENTRY
// - 統一 EENTRY 異常/系統呼叫/計時器中斷向量 + TCFG 100Hz/4ms 硬體搶佔
// - PGDL/PGDH 雙根頁表隔離 + ertn PLV3 使用者態執行與雙 TLS ($tp / $r21)

use crate::{
    ArchHal, ArchMmuMode, BootHandOff, FramebufferInfo, HalError, IommuStatus, PhysAccessStrategy,
    PhysAddr, UserContext, UserRunOutcome, UserSyscallAction,
};
use abi::{CapPtr, PageGranularityMask, TeeInvocation, ThreadArchConfig, TrapEvent};
use core::sync::atomic::Ordering;

pub struct LoongArch64Hal;

#[cfg(all(target_arch = "loongarch64", target_os = "none"))]
mod hw {
    use super::*;
    use crate::sync::SpinLock;
    use abi::{FaultAccessKind, TrapReason};
    use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize};

    const CSR_CRMD: u32 = 0x00;
    const CSR_PRMD: u32 = 0x01;
    const CSR_ECFG: u32 = 0x04;
    const CSR_ESTAT: u32 = 0x05;
    const CSR_ERA: u32 = 0x06;
    const CSR_BADV: u32 = 0x07;
    const CSR_EENTRY: u32 = 0x0C;
    const CSR_ASID: u32 = 0x18;
    const CSR_PGDL: u32 = 0x19;
    const CSR_PGDH: u32 = 0x1A;
    const CSR_PWCL: u32 = 0x1C;
    const CSR_PWCH: u32 = 0x1D;
    const CSR_SAVE0: u32 = 0x30;
    const CSR_TCFG: u32 = 0x41;
    const CSR_TVAL: u32 = 0x42;
    const CSR_TICLR: u32 = 0x44;
    const CSR_TLBRENTRY: u32 = 0x88;
    const CSR_DMW0: u32 = 0x180;
    const CSR_DMW1: u32 = 0x181;
    const CSR_DMW2: u32 = 0x182;
    const CSR_DMW3: u32 = 0x183;

    /// QEMU LoongArch64 `virt` NS16550A UART0 實體位址（透過 SUC DMW 視窗存取）
    const QEMU_LA64_UART0_PHYS: u64 = 0x1FE0_01E0;
    const USER_TRAP_STACK_SIZE: usize = 32 * 1024;

    #[repr(C, align(16))]
    struct UserTrapStack([u8; USER_TRAP_STACK_SIZE]);
    static mut LA64_USER_TRAP_STACK: UserTrapStack = UserTrapStack([0u8; USER_TRAP_STACK_SIZE]);

    static LA64_SUC_DMW_BASE: AtomicU64 = AtomicU64::new(0x8000_0000_0000_0000);
    static LA64_TIMER_FREQ_HZ: AtomicU64 = AtomicU64::new(100_000_000);
    static LA64_TIMER_INTERVAL: AtomicU64 = AtomicU64::new(0);
    static LA64_SAVED_KERNEL_SP: AtomicU64 = AtomicU64::new(0);
    static LA64_SAVED_KERNEL_PGDL: AtomicU64 = AtomicU64::new(0);
    static LA64_TRAP_INIT_DONE: AtomicBool = AtomicBool::new(false);
    static LA64_LAST_ECODE: AtomicUsize = AtomicUsize::new(0);

    static LA64_ACTIVE_USER_CTX: SpinLock<UserContext> = SpinLock::new(UserContext::empty());
    static LA64_USER_OUTCOME: SpinLock<UserRunOutcome> = SpinLock::new(UserRunOutcome::Yielded);

    #[repr(C)]
    struct TrapFrame {
        regs: [u64; 32], // regs[3] = pre-trap $sp
        era: u64,
        prmd: u64,
        estat: u64,
        badv: u64,
    }

    #[inline(always)]
    unsafe fn csrrd(csr: u32) -> u64 {
        let val: u64;
        match csr {
            CSR_CRMD => unsafe { core::arch::asm!("csrrd {}, 0x00", out(reg) val, options(nomem, nostack)) },
            CSR_PRMD => unsafe { core::arch::asm!("csrrd {}, 0x01", out(reg) val, options(nomem, nostack)) },
            CSR_ECFG => unsafe { core::arch::asm!("csrrd {}, 0x04", out(reg) val, options(nomem, nostack)) },
            CSR_ESTAT => unsafe { core::arch::asm!("csrrd {}, 0x05", out(reg) val, options(nomem, nostack)) },
            CSR_ERA => unsafe { core::arch::asm!("csrrd {}, 0x06", out(reg) val, options(nomem, nostack)) },
            CSR_BADV => unsafe { core::arch::asm!("csrrd {}, 0x07", out(reg) val, options(nomem, nostack)) },
            CSR_ASID => unsafe { core::arch::asm!("csrrd {}, 0x18", out(reg) val, options(nomem, nostack)) },
            CSR_PGDL => unsafe { core::arch::asm!("csrrd {}, 0x19", out(reg) val, options(nomem, nostack)) },
            CSR_PGDH => unsafe { core::arch::asm!("csrrd {}, 0x1A", out(reg) val, options(nomem, nostack)) },
            CSR_PWCL => unsafe { core::arch::asm!("csrrd {}, 0x1C", out(reg) val, options(nomem, nostack)) },
            CSR_PWCH => unsafe { core::arch::asm!("csrrd {}, 0x1D", out(reg) val, options(nomem, nostack)) },
            CSR_TCFG => unsafe { core::arch::asm!("csrrd {}, 0x41", out(reg) val, options(nomem, nostack)) },
            CSR_TVAL => unsafe { core::arch::asm!("csrrd {}, 0x42", out(reg) val, options(nomem, nostack)) },
            CSR_TLBRENTRY => unsafe { core::arch::asm!("csrrd {}, 0x88", out(reg) val, options(nomem, nostack)) },
            CSR_DMW0 => unsafe { core::arch::asm!("csrrd {}, 0x180", out(reg) val, options(nomem, nostack)) },
            CSR_DMW1 => unsafe { core::arch::asm!("csrrd {}, 0x181", out(reg) val, options(nomem, nostack)) },
            CSR_DMW2 => unsafe { core::arch::asm!("csrrd {}, 0x182", out(reg) val, options(nomem, nostack)) },
            CSR_DMW3 => unsafe { core::arch::asm!("csrrd {}, 0x183", out(reg) val, options(nomem, nostack)) },
            _ => val = 0,
        }
        val
    }

    #[inline(always)]
    unsafe fn csrwr(csr: u32, val: u64) {
        match csr {
            CSR_CRMD => unsafe { core::arch::asm!("csrwr {}, 0x00", inout(reg) val => _, options(nostack)) },
            CSR_ECFG => unsafe { core::arch::asm!("csrwr {}, 0x04", inout(reg) val => _, options(nostack)) },
            CSR_EENTRY => unsafe { core::arch::asm!("csrwr {}, 0x0C", inout(reg) val => _, options(nostack)) },
            CSR_PGDL => unsafe { core::arch::asm!("csrwr {}, 0x19", inout(reg) val => _, options(nostack)) },
            CSR_PGDH => unsafe { core::arch::asm!("csrwr {}, 0x1A", inout(reg) val => _, options(nostack)) },
            CSR_SAVE0 => unsafe { core::arch::asm!("csrwr {}, 0x30", inout(reg) val => _, options(nostack)) },
            CSR_TCFG => unsafe { core::arch::asm!("csrwr {}, 0x41", inout(reg) val => _, options(nostack)) },
            CSR_TICLR => unsafe { core::arch::asm!("csrwr {}, 0x44", inout(reg) val => _, options(nostack)) },
            CSR_TLBRENTRY => unsafe { core::arch::asm!("csrwr {}, 0x88", inout(reg) val => _, options(nostack)) },
            CSR_DMW0 => unsafe { core::arch::asm!("csrwr {}, 0x180", inout(reg) val => _, options(nostack)) },
            CSR_DMW2 => unsafe { core::arch::asm!("csrwr {}, 0x182", inout(reg) val => _, options(nostack)) },
            CSR_DMW3 => unsafe { core::arch::asm!("csrwr {}, 0x183", inout(reg) val => _, options(nostack)) },
            _ => {}
        }
    }

    pub fn detect_timer_freq_hz() -> u64 {
        let (ccfreq, cfg5): (u64, u64);
        // SAFETY: cpucfg 唯讀查詢 LoongArch64 穩定計時器基底頻率與倍頻/分頻係數
        unsafe {
            core::arch::asm!(
                "cpucfg {f}, {c4}",
                "cpucfg {m}, {c5}",
                c4 = in(reg) 4u64,
                c5 = in(reg) 5u64,
                f = out(reg) ccfreq,
                m = out(reg) cfg5,
                options(nomem, nostack)
            );
        }
        let base = ccfreq & 0xFFFF_FFFF;
        let mul = cfg5 & 0xFFFF;
        let div = (cfg5 >> 16) & 0xFFFF;
        if base != 0 && mul != 0 && div != 0 {
            let hz = (base.saturating_mul(mul)) / div;
            if hz >= 1_000_000 {
                return hz;
            }
        }
        100_000_000
    }

    pub fn suc_dmw_base() -> u64 {
        LA64_SUC_DMW_BASE.load(Ordering::Acquire)
    }

    pub fn early_init() {
        let hz = detect_timer_freq_hz();
        LA64_TIMER_FREQ_HZ.store(hz, Ordering::Release);

        // 尋找既有之 PLV0 Strong-ordered UnCached (MAT=0) DMW，若無則寫入空閒之 DMW2/DMW3 (0x8000_... | PLV0)
        unsafe {
            let dmws = [
                csrrd(CSR_DMW0),
                csrrd(CSR_DMW1),
                csrrd(CSR_DMW2),
                csrrd(CSR_DMW3),
            ];
            for &d in &dmws {
                let plv0 = (d & 1) != 0;
                let mat = (d >> 4) & 0x3;
                let seg = d & 0xF000_0000_0000_0000;
                if plv0 && mat == 0 && seg != 0 {
                    LA64_SUC_DMW_BASE.store(seg, Ordering::Release);
                    return;
                }
            }
            // 未找到既定 SUC 窗口：於未佔用段 0x8000_0000_0000_0000 建立 PLV0 SUC 窗口
            let suc_win = 0x8000_0000_0000_0000u64 | 0x1;
            if dmws[2] == 0 {
                csrwr(CSR_DMW2, suc_win);
            } else {
                csrwr(CSR_DMW3, suc_win);
            }
            core::arch::asm!("dbar 0", options(nostack));
            LA64_SUC_DMW_BASE.store(0x8000_0000_0000_0000, Ordering::Release);
        }
    }

    #[inline]
    pub fn uart_putc(b: u8) {
        let base = (LA64_SUC_DMW_BASE.load(Ordering::Acquire) | QEMU_LA64_UART0_PHYS) as usize;
        let lsr = core::ptr::with_exposed_provenance::<u8>(base + 5);
        let thr = core::ptr::with_exposed_provenance_mut::<u8>(base);
        // SAFETY: 透過 PLV0 SUC 直接映射窗口存取 QEMU virt NS16550A 序列埠暫存器
        unsafe {
            for _ in 0..65_536 {
                if (core::ptr::read_volatile(lsr) & 0x20) != 0 {
                    break;
                }
            }
            core::ptr::write_volatile(thr, b);
        }
    }

    pub fn debug_write_str(s: &str) {
        for b in s.bytes() {
            if b == b'\n' {
                uart_putc(b'\r');
            }
            uart_putc(b);
        }
        crate::fb_console::write_str(s);
    }

    pub fn paging_levels() -> u8 {
        let pwch = unsafe { csrrd(CSR_PWCH) };
        let dir3_width = (pwch >> 6) & 0x3F;
        if dir3_width != 0 { 4 } else { 3 }
    }

    pub fn kernel_pt_root() -> PhysAddr {
        unsafe { csrrd(CSR_PGDH) & 0x0000_FFFF_FFFF_F000 }
    }

    /// 透過目前 PGDH 頁表查找高半核 `.text` 符號之實體位址（用於設定 4KB 對齊實體位址之 `CSR_TLBRENTRY`）
    fn resolve_kernel_text_phys(vaddr: u64) -> Option<PhysAddr> {
        let levels = paging_levels();
        let shifts: &[u32] = if levels == 4 { &[39, 30, 21, 12] } else { &[30, 21, 12] };
        let mut table_pa = kernel_pt_root();
        if table_pa == 0 {
            return None;
        }
        for (i, &sh) in shifts.iter().enumerate() {
            let idx = ((vaddr >> sh) & 0x1FF) as usize;
            let entry = crate::phys_window::with_frame_mut(table_pa, 12, |buf| {
                let off = idx * 8;
                u64::from_le_bytes([
                    buf[off], buf[off + 1], buf[off + 2], buf[off + 3],
                    buf[off + 4], buf[off + 5], buf[off + 6], buf[off + 7],
                ])
            })
            .ok()?;
            if i + 1 < shifts.len() {
                if (entry & (1u64 << 6)) != 0 {
                    // 遇到大頁 (Huge Page)：以對齊基底加上低位偏移合成實體位址
                    let mask = (1u64 << sh) - 1;
                    let base = entry & 0x0000_FFFF_FFFF_F000 & !mask;
                    return Some(base | (vaddr & mask));
                }
                let next = entry & 0x0000_FFFF_FFFF_F000;
                if next == 0 {
                    return None;
                }
                table_pa = next;
            } else {
                if (entry & 1) == 0 {
                    return None;
                }
                return Some((entry & 0x0000_FFFF_FFFF_F000) | (vaddr & 0xFFF));
            }
        }
        None
    }

    core::arch::global_asm!(
        // 4-level 4KB TLB 軟重填處理器（實體位址執行；遇空目錄時寫入無效 PTE 觸發正常 Page Fault）
        ".section .text",
        ".balign 4096",
        ".global loongarch64_tlb_refill_4l",
        "loongarch64_tlb_refill_4l:",
        "    csrwr $t0, 0x8b",
        "    csrrd $t0, 0x1b",
        "    beqz  $t0, 1f",
        "    lddir $t0, $t0, 3",
        "    beqz  $t0, 1f",
        "    lddir $t0, $t0, 2",
        "    beqz  $t0, 1f",
        "    lddir $t0, $t0, 1",
        "    beqz  $t0, 1f",
        "    ldpte $t0, 0",
        "    ldpte $t0, 1",
        "    tlbfill",
        "    csrrd $t0, 0x8b",
        "    ertn",
        "1:",
        "    csrwr $zero, 0x8c",
        "    csrwr $zero, 0x8d",
        "    tlbfill",
        "    csrrd $t0, 0x8b",
        "    ertn",

        // 3-level 4KB TLB 軟重填處理器
        ".balign 4096",
        ".global loongarch64_tlb_refill_3l",
        "loongarch64_tlb_refill_3l:",
        "    csrwr $t0, 0x8b",
        "    csrrd $t0, 0x1b",
        "    beqz  $t0, 2f",
        "    lddir $t0, $t0, 2",
        "    beqz  $t0, 2f",
        "    lddir $t0, $t0, 1",
        "    beqz  $t0, 2f",
        "    ldpte $t0, 0",
        "    ldpte $t0, 1",
        "    tlbfill",
        "    csrrd $t0, 0x8b",
        "    ertn",
        "2:",
        "    csrwr $zero, 0x8c",
        "    csrwr $zero, 0x8d",
        "    tlbfill",
        "    csrrd $t0, 0x8b",
        "    ertn",

        // 統一一般異常 / 系統呼叫 / 中斷入口 (EENTRY, 4KB 對齊虛擬位址, ECFG.VS=0)
        ".balign 4096",
        ".global loongarch64_eentry",
        "loongarch64_eentry:",
        "    csrwr $sp, 0x30",
        "    bnez  $sp, 3f",
        "    csrrd $sp, 0x30",
        "3:",
        "    addi.d $sp, $sp, -288",
        "    st.d $r1,  $sp, 8",
        "    st.d $r2,  $sp, 16",
        "    st.d $r4,  $sp, 32",
        "    st.d $r5,  $sp, 40",
        "    st.d $r6,  $sp, 48",
        "    st.d $r7,  $sp, 56",
        "    st.d $r8,  $sp, 64",
        "    st.d $r9,  $sp, 72",
        "    st.d $r10, $sp, 80",
        "    st.d $r11, $sp, 88",
        "    st.d $r12, $sp, 96",
        "    st.d $r13, $sp, 104",
        "    st.d $r14, $sp, 112",
        "    st.d $r15, $sp, 120",
        "    st.d $r16, $sp, 128",
        "    st.d $r17, $sp, 136",
        "    st.d $r18, $sp, 144",
        "    st.d $r19, $sp, 152",
        "    st.d $r20, $sp, 160",
        "    st.d $r21, $sp, 168",
        "    st.d $r22, $sp, 176",
        "    st.d $r23, $sp, 184",
        "    st.d $r24, $sp, 192",
        "    st.d $r25, $sp, 200",
        "    st.d $r26, $sp, 208",
        "    st.d $r27, $sp, 216",
        "    st.d $r28, $sp, 224",
        "    st.d $r29, $sp, 232",
        "    st.d $r30, $sp, 240",
        "    st.d $r31, $sp, 248",
        "    csrrd $t0, 0x30",
        "    st.d  $t0, $sp, 24",
        "    csrwr $zero, 0x30",
        "    csrrd $t0, 0x06",
        "    st.d  $t0, $sp, 256",
        "    csrrd $t0, 0x01",
        "    st.d  $t0, $sp, 264",
        "    csrrd $t0, 0x05",
        "    st.d  $t0, $sp, 272",
        "    csrrd $t0, 0x07",
        "    st.d  $t0, $sp, 280",
        "    move  $a0, $sp",
        "    bl    loongarch64_trap_rust",
        "    ld.d  $t0, $sp, 256",
        "    csrwr $t0, 0x06",
        "    ld.d  $t0, $sp, 264",
        "    andi  $t1, $t0, 3",
        "    csrwr $t0, 0x01",
        "    beqz  $t1, 4f",
        "    addi.d $t0, $sp, 288",
        "    csrwr $t0, 0x30",
        "4:",
        "    ld.d $r1,  $sp, 8",
        "    ld.d $r2,  $sp, 16",
        "    ld.d $r4,  $sp, 32",
        "    ld.d $r5,  $sp, 40",
        "    ld.d $r6,  $sp, 48",
        "    ld.d $r7,  $sp, 56",
        "    ld.d $r8,  $sp, 64",
        "    ld.d $r9,  $sp, 72",
        "    ld.d $r10, $sp, 80",
        "    ld.d $r11, $sp, 88",
        "    ld.d $r12, $sp, 96",
        "    ld.d $r13, $sp, 104",
        "    ld.d $r14, $sp, 112",
        "    ld.d $r15, $sp, 120",
        "    ld.d $r16, $sp, 128",
        "    ld.d $r17, $sp, 136",
        "    ld.d $r18, $sp, 144",
        "    ld.d $r19, $sp, 152",
        "    ld.d $r20, $sp, 160",
        "    ld.d $r21, $sp, 168",
        "    ld.d $r22, $sp, 176",
        "    ld.d $r23, $sp, 184",
        "    ld.d $r24, $sp, 192",
        "    ld.d $r25, $sp, 200",
        "    ld.d $r26, $sp, 208",
        "    ld.d $r27, $sp, 216",
        "    ld.d $r28, $sp, 224",
        "    ld.d $r29, $sp, 232",
        "    ld.d $r30, $sp, 240",
        "    ld.d $r31, $sp, 248",
        "    ld.d $r3,  $sp, 24",
        "    ertn",

        // 切換 PGDL 並降權進入 PLV3 使用者態
        ".balign 4",
        ".global loongarch64_enter_user_ctx",
        "loongarch64_enter_user_ctx:",
        "    addi.d $sp, $sp, -112",
        "    st.d $ra,  $sp, 0",
        "    st.d $tp,  $sp, 8",
        "    st.d $r21, $sp, 16",
        "    st.d $fp,  $sp, 24",
        "    st.d $s0,  $sp, 32",
        "    st.d $s1,  $sp, 40",
        "    st.d $s2,  $sp, 48",
        "    st.d $s3,  $sp, 56",
        "    st.d $s4,  $sp, 64",
        "    st.d $s5,  $sp, 72",
        "    st.d $s6,  $sp, 80",
        "    st.d $s7,  $sp, 88",
        "    st.d $s8,  $sp, 96",
        "    st.d $sp,  $a1, 0",
        "    move $t0,  $a2",
        "    csrwr $t0, 0x30",
        "    move $t0,  $a3",
        "    csrwr $t0, 0x19",
        "    invtlb 0x0, $zero, $zero",
        "    dbar 0",
        "    ld.d $t0,  $a0, 0",
        "    csrwr $t0, 0x06",
        "    move $t0,  $a4",
        "    csrwr $t0, 0x01",
        "    ld.d $r1,  $a0, 32",
        "    ld.d $r2,  $a0, 40",
        "    ld.d $r3,  $a0, 8",
        "    ld.d $r5,  $a0, 64",
        "    ld.d $r6,  $a0, 72",
        "    ld.d $r7,  $a0, 80",
        "    ld.d $r8,  $a0, 88",
        "    ld.d $r9,  $a0, 96",
        "    ld.d $r10, $a0, 104",
        "    ld.d $r11, $a0, 112",
        "    ld.d $r12, $a0, 120",
        "    ld.d $r13, $a0, 128",
        "    ld.d $r14, $a0, 136",
        "    ld.d $r15, $a0, 144",
        "    ld.d $r16, $a0, 152",
        "    ld.d $r17, $a0, 160",
        "    ld.d $r18, $a0, 168",
        "    ld.d $r19, $a0, 176",
        "    ld.d $r20, $a0, 184",
        "    ld.d $r21, $a0, 192",
        "    ld.d $r22, $a0, 200",
        "    ld.d $r23, $a0, 208",
        "    ld.d $r24, $a0, 216",
        "    ld.d $r25, $a0, 224",
        "    ld.d $r26, $a0, 232",
        "    ld.d $r27, $a0, 240",
        "    ld.d $r28, $a0, 248",
        "    ld.d $r29, $a0, 256",
        "    ld.d $r30, $a0, 264",
        "    ld.d $r31, $a0, 272",
        "    ld.d $r4,  $a0, 56",
        "    ertn",

        // 由使用者態退回核心 run_user_context
        ".balign 4",
        ".global loongarch64_exit_user",
        "loongarch64_exit_user:",
        "    csrwr $zero, 0x30",
        "    move $t0, $a1",
        "    csrwr $t0, 0x19",
        "    invtlb 0x0, $zero, $zero",
        "    dbar 0",
        "    move $sp, $a0",
        "    ld.d $ra,  $sp, 0",
        "    ld.d $tp,  $sp, 8",
        "    ld.d $r21, $sp, 16",
        "    ld.d $fp,  $sp, 24",
        "    ld.d $s0,  $sp, 32",
        "    ld.d $s1,  $sp, 40",
        "    ld.d $s2,  $sp, 48",
        "    ld.d $s3,  $sp, 56",
        "    ld.d $s4,  $sp, 64",
        "    ld.d $s5,  $sp, 72",
        "    ld.d $s6,  $sp, 80",
        "    ld.d $s7,  $sp, 88",
        "    ld.d $s8,  $sp, 96",
        "    addi.d $sp, $sp, 112",
        "    jirl $zero, $ra, 0",
    );

    unsafe extern "C" {
        static loongarch64_tlb_refill_4l: u8;
        static loongarch64_tlb_refill_3l: u8;
        static loongarch64_eentry: u8;
        fn loongarch64_enter_user_ctx(
            ctx_ptr: *const UserContext,
            saved_sp_slot: *mut u64,
            trap_stack_top: u64,
            user_pgdl: u64,
            target_prmd: u64,
        );
        fn loongarch64_exit_user(saved_sp: u64, kernel_pgdl: u64) -> !;
    }

    fn save_frame_to_active_ctx(frame: &TrapFrame, next_era: u64) {
        let mut ctx = LA64_ACTIVE_USER_CTX.lock();
        ctx.pc = next_era;
        ctx.sp = frame.regs[3];
        ctx.flags = frame.prmd;
        ctx.gpr = frame.regs;
    }

    fn user_abort_or_exit(outcome: UserRunOutcome) -> ! {
        *LA64_USER_OUTCOME.lock() = outcome;
        let saved_sp = LA64_SAVED_KERNEL_SP.load(Ordering::Acquire);
        let k_pgdl = LA64_SAVED_KERNEL_PGDL.load(Ordering::Acquire);
        unsafe { loongarch64_exit_user(saved_sp, k_pgdl) }
    }

    #[unsafe(no_mangle)]
    extern "C" fn loongarch64_trap_rust(frame: &mut TrapFrame) {
        let ecode = ((frame.estat >> 16) & 0x3F) as u32;
        let from_user = (frame.prmd & 0x3) == 3;
        LA64_LAST_ECODE.store(ecode as usize, Ordering::Relaxed);

        // 1. 硬體中斷 (Ecode == 0)：檢查 Timer Interrupt (IS[11])
        if ecode == 0 {
            if (frame.estat & (1u64 << 11)) != 0 {
                unsafe {
                    csrwr(CSR_TICLR, 1);
                }
                if from_user && crate::USER_PREEMPT_ACTIVE.load(Ordering::Acquire) {
                    // 4ms 時間片強制搶佔：停錶並保存完整使用者上下文（ERA 保持被中斷原指令）
                    unsafe {
                        csrwr(CSR_TCFG, 0);
                    }
                    save_frame_to_active_ctx(frame, frame.era);
                    user_abort_or_exit(UserRunOutcome::Preempted);
                }
                crate::dispatch_timer_irq();
            }
            return;
        }

        // 2. 硬體斷點 (Ecode == 0x0C: BRK)
        if ecode == 0x0C && !from_user {
            frame.era = frame.era.wrapping_add(4);
            return;
        }

        // 3. 使用者態系統呼叫 (Ecode == 0x0B: SYS)
        if ecode == 0x0B && from_user {
            let nr = frame.regs[11]; // $a7
            let args = [
                frame.regs[4], // $a0
                frame.regs[5], // $a1
                frame.regs[6], // $a2
                frame.regs[7], // $a3
                frame.regs[8], // $a4
                frame.regs[9], // $a5
            ];
            let next_pc = frame.era.wrapping_add(4);
            match crate::dispatch_user_syscall(nr, args) {
                UserSyscallAction::Resume(ret) => {
                    frame.regs[4] = ret as u64;
                    frame.era = next_pc;
                    return;
                }
                UserSyscallAction::Yielded(ret) => {
                    frame.regs[4] = ret as u64;
                    save_frame_to_active_ctx(frame, next_pc);
                    user_abort_or_exit(UserRunOutcome::Yielded);
                }
                UserSyscallAction::Exit(code) => {
                    frame.regs[4] = code as u64;
                    save_frame_to_active_ctx(frame, next_pc);
                    user_abort_or_exit(UserRunOutcome::Exited(code));
                }
            }
        }

        // 4. 使用者態頁錯誤與保護異常（保存原 ERA 供 Pager 補頁後原指令重入）
        if from_user {
            let (reason, access) = match ecode {
                0x01 | 0x05 => (TrapReason::PageFault, FaultAccessKind::Read),
                0x02 | 0x04 => (TrapReason::PageFault, FaultAccessKind::Write),
                0x03 | 0x06 => (TrapReason::PageFault, FaultAccessKind::Execute),
                0x07 | 0x08 | 0x09 => (TrapReason::PageFault, FaultAccessKind::Read),
                0x0D | 0x0E => (TrapReason::IllegalInstruction, FaultAccessKind::Execute),
                _ => (TrapReason::GeneralProtection, FaultAccessKind::Read),
            };
            save_frame_to_active_ctx(frame, frame.era);
            user_abort_or_exit(UserRunOutcome::Faulted {
                reason,
                access,
                fault_vaddr: frame.badv,
                ip: frame.era,
            });
        }

        // 5. 核心態致命異常（印出診斷並停機）
        debug_write_str("\n[LA64-FATAL-TRAP] Kernel exception! Halting safely.\n");
        loop {
            unsafe {
                core::arch::asm!("idle 0", options(nomem, nostack));
            }
        }
    }

    pub fn init_trap_handling() {
        if LA64_TRAP_INIT_DONE.swap(true, Ordering::AcqRel) {
            return;
        }
        let eentry_va = core::ptr::addr_of!(loongarch64_eentry) as usize as u64;
        let tlb_va = if paging_levels() == 4 {
            core::ptr::addr_of!(loongarch64_tlb_refill_4l) as usize as u64
        } else {
            core::ptr::addr_of!(loongarch64_tlb_refill_3l) as usize as u64
        };
        unsafe {
            // 關閉全域中斷、清零 SAVE0 與 Limine 殘留之低半部 DMW0 (避免 PLV0 繞過 PGDL)
            let crmd = csrrd(CSR_CRMD) & !(1u64 << 2);
            csrwr(CSR_CRMD, crmd);
            csrwr(CSR_SAVE0, 0);
            csrwr(CSR_DMW0, 0);
            // 設定 ECFG: VS=0 (統一向量入口), LIE 清除
            csrwr(CSR_ECFG, 0);
            csrwr(CSR_EENTRY, eentry_va);

            // 若可解析核心 .text 實體位址，接管 TLBRENTRY 為核心自有空目錄安全重填處理器
            if let Some(tlb_pa) = resolve_kernel_text_phys(tlb_va) {
                if (tlb_pa & 0xFFF) == 0 {
                    csrwr(CSR_TLBRENTRY, tlb_pa);
                }
            }
            core::arch::asm!("invtlb 0x0, $zero, $zero", "dbar 0", "ibar 0", options(nostack));
        }
    }

    pub fn timer_init(hz: u32) -> Result<(), HalError> {
        let freq = LA64_TIMER_FREQ_HZ.load(Ordering::Acquire).max(1_000_000);
        let ticks = (freq / (hz.max(1) as u64)) & !0x3u64;
        let ticks = ticks.max(4096);
        LA64_TIMER_INTERVAL.store(ticks, Ordering::Release);
        unsafe {
            csrwr(CSR_TICLR, 1);
            // TCFG: InitVal[N-1:2] | Periodic(bit 1) | En(bit 0)
            csrwr(CSR_TCFG, ticks | 0b11);
            // 開啟 ECFG.LIE[11] (Timer Interrupt)
            let ecfg = (csrrd(CSR_ECFG) & !(0x7u64 << 16)) | (1u64 << 11);
            csrwr(CSR_ECFG, ecfg);
        }
        Ok(())
    }

    pub fn timer_stop() {
        unsafe {
            csrwr(CSR_TCFG, 0);
            csrwr(CSR_TICLR, 1);
            let ecfg = csrrd(CSR_ECFG) & !(1u64 << 11);
            csrwr(CSR_ECFG, ecfg);
        }
    }

    pub fn arm_user_quantum() {
        let freq = LA64_TIMER_FREQ_HZ.load(Ordering::Acquire).max(1_000_000);
        let ticks = ((freq / 250) & !0x3u64).max(4096); // 4ms 單次時間片
        unsafe {
            csrwr(CSR_TICLR, 1);
            // One-shot: Periodic=0, En=1
            csrwr(CSR_TCFG, ticks | 0b01);
            let ecfg = (csrrd(CSR_ECFG) & !(0x7u64 << 16)) | (1u64 << 11);
            csrwr(CSR_ECFG, ecfg);
        }
    }

    pub fn enable_irq() {
        unsafe {
            let crmd = csrrd(CSR_CRMD) | (1u64 << 2);
            csrwr(CSR_CRMD, crmd);
        }
    }

    pub fn disable_irq() {
        unsafe {
            let crmd = csrrd(CSR_CRMD) & !(1u64 << 2);
            csrwr(CSR_CRMD, crmd);
        }
    }

    pub fn monotonic_ticks() -> u64 {
        let cnt: u64;
        unsafe {
            core::arch::asm!("rdtime.d {}, $zero", out(reg) cnt, options(nomem, nostack));
        }
        cnt
    }

    pub fn monotonic_freq_hz() -> u64 {
        LA64_TIMER_FREQ_HZ.load(Ordering::Acquire)
    }

    pub fn timer_debug_snapshot() -> [u64; 6] {
        unsafe {
            [
                csrrd(CSR_TCFG),
                csrrd(CSR_TVAL),
                csrrd(CSR_ECFG),
                csrrd(CSR_ESTAT),
                csrrd(CSR_CRMD),
                LA64_LAST_ECODE.load(Ordering::Relaxed) as u64,
            ]
        }
    }

    pub fn run_user_ctx(ctx: &mut UserContext, user_pt_root: PhysAddr) -> UserRunOutcome {
        let mut snap = *ctx;
        snap.gpr[3] = snap.sp;
        *LA64_ACTIVE_USER_CTX.lock() = snap;
        unsafe {
            let k_pgdl = csrrd(CSR_PGDL);
            LA64_SAVED_KERNEL_PGDL.store(k_pgdl, Ordering::Release);
            let trap_top =
                core::ptr::addr_of!(LA64_USER_TRAP_STACK.0) as u64 + USER_TRAP_STACK_SIZE as u64;
            let preempt_on = crate::USER_PREEMPT_ACTIVE.load(Ordering::Acquire);
            // PRMD: PPLV=3 (PLV3 User), PIE = bit 2 (enable timer IRQ in PLV3 if preempt_on)
            let target_prmd: u64 = 3 | if preempt_on { 1 << 2 } else { 0 };
            if preempt_on {
                arm_user_quantum();
            } else {
                timer_stop();
            }
            loongarch64_enter_user_ctx(
                &raw const snap,
                LA64_SAVED_KERNEL_SP.as_ptr(),
                trap_top,
                user_pt_root & 0x0000_FFFF_FFFF_F000,
                target_prmd,
            );
            if preempt_on {
                timer_stop();
            }
        }
        let updated = *LA64_ACTIVE_USER_CTX.lock();
        *ctx = updated;
        *LA64_USER_OUTCOME.lock()
    }
}

impl LoongArch64Hal {
    /// 取得已初始化之 PLV0 Strong-ordered UnCached (SUC) 直接映射視窗基底（供 ACPI GED 電源暫存器使用）
    pub fn suc_dmw_base() -> u64 {
        #[cfg(all(target_arch = "loongarch64", target_os = "none"))]
        {
            hw::suc_dmw_base()
        }
        #[cfg(not(all(target_arch = "loongarch64", target_os = "none")))]
        {
            0x8000_0000_0000_0000
        }
    }
}

impl ArchHal for LoongArch64Hal {
    fn arch_name() -> &'static str {
        "loongarch64"
    }

    fn early_init() {
        #[cfg(all(target_arch = "loongarch64", target_os = "none"))]
        hw::early_init();
    }

    fn debug_write_str(s: &str) {
        #[cfg(all(target_arch = "loongarch64", target_os = "none"))]
        hw::debug_write_str(s);
        #[cfg(not(all(target_arch = "loongarch64", target_os = "none")))]
        let _ = s;
    }

    fn init_fb_console(fb: Option<FramebufferInfo>, hhdm_offset: usize) {
        crate::fb_console::init(fb, hhdm_offset);
    }

    fn init_trap_handling() {
        #[cfg(all(target_arch = "loongarch64", target_os = "none"))]
        hw::init_trap_handling();
    }

    fn trigger_test_breakpoint() {
        #[cfg(all(target_arch = "loongarch64", target_os = "none"))]
        // SAFETY: init_trap_handling 已接管 EENTRY，BRK 0 處理後會自動將 ERA 推進 +4
        unsafe {
            core::arch::asm!("break 0", options(nomem, nostack));
        }
    }

    fn advance_ip_past_trap(event: &mut TrapEvent) {
        event.instruction_ptr = event.instruction_ptr.wrapping_add(4);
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
        PageGranularityMask::PAGE_4K | PageGranularityMask::PAGE_16K
    }

    fn map_secret_page(_vaddr: CapPtr, _paddr: PhysAddr, _page_shift: u8) -> Result<(), HalError> {
        Ok(())
    }

    fn unmap_and_zeroize_secret(
        _vaddr: CapPtr,
        paddr: PhysAddr,
        page_shift: u8,
    ) -> Result<(), HalError> {
        crate::phys_window::zeroize_frame_volatile::<Self>(paddr, page_shift)
    }

    fn sync_icache_range(_start: CapPtr, _len: usize) {
        #[cfg(all(target_arch = "loongarch64", target_os = "none"))]
        unsafe {
            core::arch::asm!("dbar 0", "ibar 0", options(nostack));
        }
    }

    fn sync_icache_all() {
        #[cfg(all(target_arch = "loongarch64", target_os = "none"))]
        unsafe {
            core::arch::asm!("dbar 0", "ibar 0", options(nostack));
        }
    }

    fn sync_user_code_frame(_paddr: PhysAddr) {
        Self::sync_icache_all();
    }

    fn apply_thread_arch_config(_cfg: &ThreadArchConfig) -> Result<bool, HalError> {
        Ok(true)
    }

    fn scrub_crypto_registers() {}

    fn tee_invoke(req: &TeeInvocation) -> Result<u64, HalError> {
        match req.provider {
            abi::TeeProviderId::CustomCryptoChip0 => Ok(0),
            _ => Err(HalError::UnsupportedFeature),
        }
    }

    fn current_kernel_pt_root() -> PhysAddr {
        #[cfg(all(target_arch = "loongarch64", target_os = "none"))]
        {
            hw::kernel_pt_root()
        }
        #[cfg(not(all(target_arch = "loongarch64", target_os = "none")))]
        {
            0
        }
    }

    fn mmu_mode() -> ArchMmuMode {
        #[cfg(all(target_arch = "loongarch64", target_os = "none"))]
        {
            ArchMmuMode::LoongArch64 {
                levels: hw::paging_levels(),
            }
        }
        #[cfg(not(all(target_arch = "loongarch64", target_os = "none")))]
        {
            ArchMmuMode::LoongArch64 { levels: 4 }
        }
    }

    fn tlb_flush_page(vaddr: u64) {
        Self::flush_tlb_vaddr(vaddr);
    }

    fn probe_alias_u64(vaddr_write: u64, vaddr_read: u64, pattern: u64) -> u64 {
        #[cfg(all(target_arch = "loongarch64", target_os = "none"))]
        unsafe {
            let wptr = core::ptr::with_exposed_provenance_mut::<u64>(vaddr_write as usize);
            let rptr = core::ptr::with_exposed_provenance::<u64>(vaddr_read as usize);
            core::ptr::write_volatile(wptr, pattern);
            core::arch::asm!("dbar 0", options(nostack));
            core::ptr::read_volatile(rptr)
        }
        #[cfg(not(all(target_arch = "loongarch64", target_os = "none")))]
        {
            let _ = (vaddr_write, vaddr_read);
            pattern
        }
    }

    fn timer_backend_name() -> &'static str {
        "LoongArch-TCFG"
    }

    fn register_timer_hook(hook: fn()) {
        crate::register_global_timer_hook(hook);
    }

    fn timer_init(_mmio_vaddrs: &[u64], hz: u32) -> Result<(), HalError> {
        #[cfg(all(target_arch = "loongarch64", target_os = "none"))]
        {
            hw::timer_init(hz)
        }
        #[cfg(not(all(target_arch = "loongarch64", target_os = "none")))]
        {
            let _ = hz;
            Err(HalError::UnsupportedFeature)
        }
    }

    fn timer_stop() {
        #[cfg(all(target_arch = "loongarch64", target_os = "none"))]
        hw::timer_stop();
    }

    fn enable_irq() {
        #[cfg(all(target_arch = "loongarch64", target_os = "none"))]
        hw::enable_irq();
    }

    fn disable_irq() {
        #[cfg(all(target_arch = "loongarch64", target_os = "none"))]
        hw::disable_irq();
    }

    fn set_user_preempt_enabled(enabled: bool) {
        crate::USER_PREEMPT_ACTIVE.store(enabled, Ordering::Release);
    }

    fn monotonic_ticks() -> u64 {
        #[cfg(all(target_arch = "loongarch64", target_os = "none"))]
        {
            hw::monotonic_ticks()
        }
        #[cfg(not(all(target_arch = "loongarch64", target_os = "none")))]
        {
            0
        }
    }

    fn monotonic_freq_hz() -> u64 {
        #[cfg(all(target_arch = "loongarch64", target_os = "none"))]
        {
            hw::monotonic_freq_hz()
        }
        #[cfg(not(all(target_arch = "loongarch64", target_os = "none")))]
        {
            0
        }
    }

    fn timer_debug_snapshot() -> [u64; 6] {
        #[cfg(all(target_arch = "loongarch64", target_os = "none"))]
        {
            hw::timer_debug_snapshot()
        }
        #[cfg(not(all(target_arch = "loongarch64", target_os = "none")))]
        {
            [0; 6]
        }
    }

    fn user_code_arch_id() -> u8 {
        9
    }

    fn clone_kernel_upper_half_needed() -> bool {
        // LoongArch64 具獨立低半部 PGDL (User) 與高半部 PGDH (Kernel)，無需複製高半部項目
        false
    }

    fn register_syscall_hook(hook: fn(u64, [u64; 6]) -> UserSyscallAction) {
        crate::register_global_syscall_hook(hook);
    }

    fn run_user_context(
        ctx: &mut UserContext,
        user_pt_root: PhysAddr,
    ) -> Result<UserRunOutcome, HalError> {
        #[cfg(all(target_arch = "loongarch64", target_os = "none"))]
        {
            Ok(hw::run_user_ctx(ctx, user_pt_root))
        }
        #[cfg(not(all(target_arch = "loongarch64", target_os = "none")))]
        {
            let _ = (ctx, user_pt_root);
            Err(HalError::UnsupportedFeature)
        }
    }

    fn wait_for_interrupt() {
        #[cfg(all(target_arch = "loongarch64", target_os = "none"))]
        unsafe {
            core::arch::asm!("idle 0", options(nomem, nostack));
        }
    }
}
