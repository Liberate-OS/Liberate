//! 階段 16C-2：真實跨架構 RV64IMAC 執行引擎（I + M + A + C 壓縮指令，100% `#![forbid(unsafe_code)]`）
//!
//! 讓 x86_64 與 AArch64 主機直接載入並執行真實 `rustc --target riscv64imac-unknown-none-elf`
//! 編譯產出之多段 W^X ELF64（例如 `build/pkgs/riscv64/calc-pad.lbp`），同時強制套用孤立頁表
//! USER/W^X 權限隔離、指令預算搶佔防卡死，以及雙模 ECALL（Liberate Native + Linux asm-generic）。

extern crate alloc;

use abi::ipc_proto::{
    USER_ABI_CANVAS_VADDR, USER_ABI_HEAP_SIZE, USER_ABI_HEAP_VADDR, USER_ABI_INSPECT_CANVAS_BASE,
    USER_ABI_INSPECT_HEAP_BASE, USER_ABI_INSPECT_HEAP_SIZE, USER_ABI_INSPECT_MAILBOX_BASE,
    USER_ABI_INSPECT_STACK_TOP, USER_ABI_MAILBOX_VADDR,
};
use abi::{FaultAccessKind, TrapReason};
use crate::syscall::SyscallId;
use kernel_hal::{ArchHal, PhysAddr, UserRunOutcome};

use crate::linux_abi::{
    dispatch_linux_syscall_with_net, DenyNetBackend, LinuxPersonalityState,
    LinuxSyscallOutcome, SandboxNetBackend, SandboxVfsBackend,
    SyscallAbiMode, UserMemAccess, LINUX_EFAULT,
};
use crate::vmm::{MapPerms, PageTableWalker};

const PAGE_4K: u64 = 4096;
/// 首幀啟動與正常互動之單片指令上限；一旦連續未 Yield 即自動指數降頻防卡死
pub const RV64_SLICE_INSN_BUDGET: u32 = 1_500_000;
const SW_TLB_SLOTS: usize = 32;

/// 依行程是否處於連續搶佔（#HANG 無回應）動態縮減 Ring-0 同步解譯預算
#[inline]
pub const fn rv64_adaptive_insn_budget(last_frame_seq: u32, consecutive_preempts: u32) -> u32 {
    match consecutive_preempts {
        0 => if last_frame_seq == 0 { 1_500_000 } else { 1_200_000 },
        1 => 32_768,
        2..=4 => 8_192,
        _ => 2_048,
    }
}

#[derive(Copy, Clone, Debug)]
struct SwTlbEntry {
    vpn: u64,
    frame_pa: PhysAddr,
    perms: MapPerms,
    valid: bool,
}

impl SwTlbEntry {
    const fn empty() -> Self {
        Self {
            vpn: 0,
            frame_pa: 0,
            perms: MapPerms::READ,
            valid: false,
        }
    }
}

/// 單一跨架構 RISC-V 64 行程之完整 CPU 狀態（獨立於宿主暫存器排佈）
#[derive(Clone, Debug)]
pub struct Rv64CpuState {
    pub x: [u64; 32],
    pub pc: u64,
    pub stack_top: u64,
    pub reservation: Option<u64>,
    pub total_insns: u64,
}

impl Rv64CpuState {
    pub fn new(entry_pc: u64, initial_sp: u64, stack_top: u64) -> Self {
        let mut x = [0u64; 32];
        x[2] = initial_sp;
        Self {
            x,
            pc: entry_pc,
            stack_top,
            reservation: None,
            total_insns: 0,
        }
    }
}

/// 跨頁查詢與權限檢核介面（委派至 `SandboxWindowProcess` 之孤立頁表與 VMAR）
pub trait Rv64AddrSpace {
    fn lookup_perms(&self, vaddr: u64) -> Option<MapPerms>;
    fn pt_root(&self) -> PhysAddr;
}

struct SwTlb<'a, H: ArchHal, S: Rv64AddrSpace> {
    space: &'a S,
    entries: [SwTlbEntry; SW_TLB_SLOTS],
    icache_vpn: u64,
    icache_valid: bool,
    icache_page: [u8; 4096],
    _hal: core::marker::PhantomData<H>,
}

impl<'a, H: ArchHal, S: Rv64AddrSpace> SwTlb<'a, H, S> {
    fn new(space: &'a S) -> Self {
        Self {
            space,
            entries: [SwTlbEntry::empty(); SW_TLB_SLOTS],
            icache_vpn: 0,
            icache_valid: false,
            icache_page: [0u8; 4096],
            _hal: core::marker::PhantomData,
        }
    }

    #[inline]
    fn flush(&mut self) {
        self.entries = [SwTlbEntry::empty(); SW_TLB_SLOTS];
        self.icache_valid = false;
    }

    #[inline]
    fn translate(&mut self, vaddr: u64, req: MapPerms) -> Result<(PhysAddr, usize), u64> {
        let vpn = vaddr >> 12;
        let idx = (vpn as usize) & (SW_TLB_SLOTS - 1);
        let entry = &mut self.entries[idx];
        if !entry.valid || entry.vpn != vpn {
            let perms = match self.space.lookup_perms(vaddr) {
                Some(p) => p,
                None => PageTableWalker::lookup_dynamic_user_perms::<H>(
                    self.space.pt_root(),
                    H::mmu_mode(),
                    vaddr,
                )
                .ok_or(vaddr)?,
            };
            let tr = PageTableWalker::translate::<H>(self.space.pt_root(), H::mmu_mode(), vaddr)
                .map_err(|_| vaddr)?;
            *entry = SwTlbEntry {
                vpn,
                frame_pa: tr.paddr & !(PAGE_4K - 1),
                perms,
                valid: true,
            };
        }
        if !entry.perms.contains(MapPerms::USER) || !entry.perms.contains(req) {
            return Err(vaddr);
        }
        Ok((entry.frame_pa, (vaddr & (PAGE_4K - 1)) as usize))
    }

    #[inline]
    fn fetch_u16(&mut self, pc: u64) -> Result<u16, u64> {
        if (pc & 1) != 0 {
            return Err(pc);
        }
        let vpn = pc >> 12;
        if !self.icache_valid || self.icache_vpn != vpn {
            let (pa, _) = self.translate(pc, MapPerms::EXEC)?;
            H::with_phys_frame_mut(pa, 12, |buf| {
                self.icache_page.copy_from_slice(buf);
            })
            .map_err(|_| pc)?;
            self.icache_vpn = vpn;
            self.icache_valid = true;
        }
        let off = (pc & (PAGE_4K - 1)) as usize;
        Ok(u16::from_le_bytes([
            self.icache_page[off],
            self.icache_page[off + 1],
        ]))
    }

    #[inline]
    fn read_bytes(&mut self, vaddr: u64, dst: &mut [u8]) -> Result<(), u64> {
        let mut done = 0usize;
        while done < dst.len() {
            let cur = vaddr.wrapping_add(done as u64);
            let (pa, off) = self.translate(cur, MapPerms::READ)?;
            let chunk = (dst.len() - done).min((PAGE_4K as usize) - off);
            H::with_phys_frame_mut(pa, 12, |buf| {
                dst[done..done + chunk].copy_from_slice(&buf[off..off + chunk]);
            })
            .map_err(|_| cur)?;
            done += chunk;
        }
        Ok(())
    }

    #[inline]
    fn write_bytes(&mut self, vaddr: u64, src: &[u8]) -> Result<(), u64> {
        let mut done = 0usize;
        while done < src.len() {
            let cur = vaddr.wrapping_add(done as u64);
            let (pa, off) = self.translate(cur, MapPerms::WRITE)?;
            let chunk = (src.len() - done).min((PAGE_4K as usize) - off);
            H::with_phys_frame_mut(pa, 12, |buf| {
                buf[off..off + chunk].copy_from_slice(&src[done..done + chunk]);
            })
            .map_err(|_| cur)?;
            done += chunk;
        }
        Ok(())
    }

    #[inline]
    fn load_u8(&mut self, va: u64) -> Result<u8, u64> {
        let mut b = [0u8; 1];
        self.read_bytes(va, &mut b)?;
        Ok(b[0])
    }
    #[inline]
    fn load_u16(&mut self, va: u64) -> Result<u16, u64> {
        let mut b = [0u8; 2];
        self.read_bytes(va, &mut b)?;
        Ok(u16::from_le_bytes(b))
    }
    #[inline]
    fn load_u32(&mut self, va: u64) -> Result<u32, u64> {
        let mut b = [0u8; 4];
        self.read_bytes(va, &mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    #[inline]
    fn load_u64(&mut self, va: u64) -> Result<u64, u64> {
        let mut b = [0u8; 8];
        self.read_bytes(va, &mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    #[inline]
    fn store_u8(&mut self, va: u64, v: u8) -> Result<(), u64> {
        self.write_bytes(va, &[v])
    }
    #[inline]
    fn store_u16(&mut self, va: u64, v: u16) -> Result<(), u64> {
        self.write_bytes(va, &v.to_le_bytes())
    }
    #[inline]
    fn store_u32(&mut self, va: u64, v: u32) -> Result<(), u64> {
        self.write_bytes(va, &v.to_le_bytes())
    }
    #[inline]
    fn store_u64(&mut self, va: u64, v: u64) -> Result<(), u64> {
        self.write_bytes(va, &v.to_le_bytes())
    }
}

struct Rv64LinuxMemView<'a, H: ArchHal, S: Rv64AddrSpace> {
    space: &'a S,
    _hal: core::marker::PhantomData<H>,
}

impl<H: ArchHal, S: Rv64AddrSpace> UserMemAccess for Rv64LinuxMemView<'_, H, S> {
    fn read_user_bytes(&self, vaddr: u64, dst: &mut [u8]) -> Result<(), i64> {
        let mode = H::mmu_mode();
        let mut done = 0usize;
        while done < dst.len() {
            let cur = vaddr.checked_add(done as u64).ok_or(LINUX_EFAULT)?;
            let perms = match self.space.lookup_perms(cur) {
                Some(p) => p,
                None => PageTableWalker::lookup_dynamic_user_perms::<H>(
                    self.space.pt_root(),
                    mode,
                    cur,
                )
                .ok_or(LINUX_EFAULT)?,
            };
            if !perms.contains(MapPerms::USER) || !perms.contains(MapPerms::READ) {
                return Err(LINUX_EFAULT);
            }
            let tr = PageTableWalker::translate::<H>(self.space.pt_root(), mode, cur)
                .map_err(|_| LINUX_EFAULT)?;
            let pa = tr.paddr & !(PAGE_4K - 1);
            let off = (tr.paddr & (PAGE_4K - 1)) as usize;
            let chunk = (dst.len() - done).min((PAGE_4K as usize) - off);
            H::with_phys_frame_mut(pa, 12, |buf| {
                dst[done..done + chunk].copy_from_slice(&buf[off..off + chunk]);
            })
            .map_err(|_| LINUX_EFAULT)?;
            done += chunk;
        }
        Ok(())
    }

    fn write_user_bytes(&self, vaddr: u64, src: &[u8]) -> Result<(), i64> {
        let mode = H::mmu_mode();
        let mut done = 0usize;
        while done < src.len() {
            let cur = vaddr.checked_add(done as u64).ok_or(LINUX_EFAULT)?;
            let perms = match self.space.lookup_perms(cur) {
                Some(p) => p,
                None => PageTableWalker::lookup_dynamic_user_perms::<H>(
                    self.space.pt_root(),
                    mode,
                    cur,
                )
                .ok_or(LINUX_EFAULT)?,
            };
            if !perms.contains(MapPerms::USER) || !perms.contains(MapPerms::WRITE) {
                return Err(LINUX_EFAULT);
            }
            let tr = PageTableWalker::translate::<H>(self.space.pt_root(), mode, cur)
                .map_err(|_| LINUX_EFAULT)?;
            let pa = tr.paddr & !(PAGE_4K - 1);
            let off = (tr.paddr & (PAGE_4K - 1)) as usize;
            let chunk = (src.len() - done).min((PAGE_4K as usize) - off);
            H::with_phys_frame_mut(pa, 12, |buf| {
                buf[off..off + chunk].copy_from_slice(&src[done..done + chunk]);
            })
            .map_err(|_| LINUX_EFAULT)?;
            done += chunk;
        }
        Ok(())
    }
}

#[inline]
const fn sext(val: u64, bits: u32) -> i64 {
    let sh = 64 - bits;
    ((val << sh) as i64) >> sh
}

/// 標準 RV64C 16-bit 壓縮指令展開為等價之 32-bit RV64I 指令編碼
#[inline]
pub fn decompress_rvc64(c: u16) -> Option<u32> {
    if c == 0 {
        return None;
    }
    let ci = c as u32;
    let op = ci & 0x3;
    let funct3 = (ci >> 13) & 0x7;
    let rd_full = (ci >> 7) & 0x1F;
    let rs2_full = (ci >> 2) & 0x1F;
    let rd_p = ((ci >> 2) & 0x7) + 8;
    let rs1_p = ((ci >> 7) & 0x7) + 8;

    let enc_i = |imm: i32, rs1: u32, f3: u32, rd: u32, opc: u32| -> u32 {
        (((imm as u32) & 0xFFF) << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | opc
    };
    let enc_s = |imm: i32, rs2: u32, rs1: u32, f3: u32, opc: u32| -> u32 {
        let u = imm as u32;
        (((u >> 5) & 0x7F) << 25)
            | (rs2 << 20)
            | (rs1 << 15)
            | (f3 << 12)
            | ((u & 0x1F) << 7)
            | opc
    };
    let enc_r = |f7: u32, rs2: u32, rs1: u32, f3: u32, rd: u32, opc: u32| -> u32 {
        (f7 << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | opc
    };
    let enc_b = |imm: i32, rs2: u32, rs1: u32, f3: u32| -> u32 {
        let u = imm as u32;
        (((u >> 12) & 1) << 31)
            | (((u >> 5) & 0x3F) << 25)
            | (rs2 << 20)
            | (rs1 << 15)
            | (f3 << 12)
            | (((u >> 1) & 0xF) << 8)
            | (((u >> 11) & 1) << 7)
            | 0x63
    };
    let enc_j = |imm: i32, rd: u32| -> u32 {
        let u = imm as u32;
        (((u >> 20) & 1) << 31)
            | (((u >> 1) & 0x3FF) << 21)
            | (((u >> 11) & 1) << 20)
            | (((u >> 12) & 0xFF) << 12)
            | (rd << 7)
            | 0x6F
    };

    match op {
        // Quadrant 0
        0 => match funct3 {
            // C.ADDI4SPN
            0 => {
                let imm = ((ci >> 7) & 0x30)
                    | ((ci >> 1) & 0x3C0)
                    | ((ci >> 4) & 0x04)
                    | ((ci >> 2) & 0x08);
                if imm == 0 {
                    None
                } else {
                    Some(enc_i(imm as i32, 2, 0, rd_p, 0x13))
                }
            }
            // C.LW
            2 => {
                let imm = ((ci >> 7) & 0x38) | ((ci >> 4) & 0x04) | ((ci << 1) & 0x40);
                Some(enc_i(imm as i32, rs1_p, 2, rd_p, 0x03))
            }
            // C.LD (RV64)
            3 => {
                let imm = ((ci >> 7) & 0x38) | ((ci << 1) & 0xC0);
                Some(enc_i(imm as i32, rs1_p, 3, rd_p, 0x03))
            }
            // C.SW
            6 => {
                let imm = ((ci >> 7) & 0x38) | ((ci >> 4) & 0x04) | ((ci << 1) & 0x40);
                Some(enc_s(imm as i32, rd_p, rs1_p, 2, 0x23))
            }
            // C.SD (RV64)
            7 => {
                let imm = ((ci >> 7) & 0x38) | ((ci << 1) & 0xC0);
                Some(enc_s(imm as i32, rd_p, rs1_p, 3, 0x23))
            }
            _ => None,
        },
        // Quadrant 1
        1 => match funct3 {
            // C.NOP / C.ADDI
            0 => {
                let imm = sext((((ci >> 7) & 0x20) | ((ci >> 2) & 0x1F)) as u64, 6) as i32;
                Some(enc_i(imm, rd_full, 0, rd_full, 0x13))
            }
            // C.ADDIW (RV64)
            1 => {
                if rd_full == 0 {
                    return None;
                }
                let imm = sext((((ci >> 7) & 0x20) | ((ci >> 2) & 0x1F)) as u64, 6) as i32;
                Some(enc_i(imm, rd_full, 0, rd_full, 0x1B))
            }
            // C.LI
            2 => {
                let imm = sext((((ci >> 7) & 0x20) | ((ci >> 2) & 0x1F)) as u64, 6) as i32;
                Some(enc_i(imm, 0, 0, rd_full, 0x13))
            }
            // C.ADDI16SP / C.LUI
            3 => {
                if rd_full == 2 {
                    let raw = ((ci >> 3) & 0x200)
                        | ((ci >> 2) & 0x10)
                        | ((ci << 1) & 0x40)
                        | ((ci << 4) & 0x180)
                        | ((ci << 3) & 0x20);
                    if raw == 0 {
                        return None;
                    }
                    let imm = sext(raw as u64, 10) as i32;
                    Some(enc_i(imm, 2, 0, 2, 0x13))
                } else {
                    let raw = ((ci & 0x1000) << 5) | ((ci & 0x007C) << 10);
                    if raw == 0 {
                        return None;
                    }
                    let imm = sext(raw as u64, 18) as u32;
                    Some((imm & 0xFFFF_F000) | (rd_full << 7) | 0x37)
                }
            }
            // C.SRLI / C.SRAI / C.ANDI / C.SUB..C.ADDW
            4 => {
                let sub = (ci >> 10) & 0x3;
                let shamt = ((ci >> 7) & 0x20) | ((ci >> 2) & 0x1F);
                match sub {
                    0 => Some(enc_i(shamt as i32, rs1_p, 5, rs1_p, 0x13)), // SRLI
                    1 => Some(enc_i((0x400 | shamt) as i32, rs1_p, 5, rs1_p, 0x13)), // SRAI
                    2 => {
                        let imm = sext(shamt as u64, 6) as i32;
                        Some(enc_i(imm, rs1_p, 7, rs1_p, 0x13)) // ANDI
                    }
                    3 => {
                        let bit12 = (ci >> 12) & 1;
                        let op2 = (ci >> 5) & 0x3;
                        match (bit12, op2) {
                            (0, 0) => Some(enc_r(0x20, rd_p, rs1_p, 0, rs1_p, 0x33)), // SUB
                            (0, 1) => Some(enc_r(0x00, rd_p, rs1_p, 4, rs1_p, 0x33)), // XOR
                            (0, 2) => Some(enc_r(0x00, rd_p, rs1_p, 6, rs1_p, 0x33)), // OR
                            (0, 3) => Some(enc_r(0x00, rd_p, rs1_p, 7, rs1_p, 0x33)), // AND
                            (1, 0) => Some(enc_r(0x20, rd_p, rs1_p, 0, rs1_p, 0x3B)), // SUBW
                            (1, 1) => Some(enc_r(0x00, rd_p, rs1_p, 0, rs1_p, 0x3B)), // ADDW
                            _ => None,
                        }
                    }
                    _ => None,
                }
            }
            // C.J
            5 => {
                let raw = ((ci >> 1) & 0x800)
                    | ((ci >> 7) & 0x10)
                    | ((ci >> 1) & 0x300)
                    | ((ci << 2) & 0x400)
                    | ((ci >> 1) & 0x40)
                    | ((ci << 1) & 0x80)
                    | ((ci >> 2) & 0x0E)
                    | ((ci << 3) & 0x20);
                let imm = sext(raw as u64, 12) as i32;
                Some(enc_j(imm, 0))
            }
            // C.BEQZ / C.BNEZ
            6 | 7 => {
                let raw = ((ci >> 4) & 0x100)
                    | ((ci >> 7) & 0x18)
                    | ((ci << 1) & 0xC0)
                    | ((ci >> 2) & 0x06)
                    | ((ci << 3) & 0x20);
                let imm = sext(raw as u64, 9) as i32;
                let f3 = if funct3 == 6 { 0 } else { 1 };
                Some(enc_b(imm, 0, rs1_p, f3))
            }
            _ => None,
        },
        // Quadrant 2
        2 => match funct3 {
            // C.SLLI
            0 => {
                let shamt = ((ci >> 7) & 0x20) | ((ci >> 2) & 0x1F);
                Some(enc_i(shamt as i32, rd_full, 1, rd_full, 0x13))
            }
            // C.LWSP
            2 => {
                if rd_full == 0 {
                    return None;
                }
                let imm = ((ci >> 7) & 0x20) | ((ci >> 2) & 0x1C) | ((ci << 4) & 0xC0);
                Some(enc_i(imm as i32, 2, 2, rd_full, 0x03))
            }
            // C.LDSP
            3 => {
                if rd_full == 0 {
                    return None;
                }
                let imm = ((ci >> 7) & 0x20) | ((ci >> 2) & 0x18) | ((ci << 4) & 0x1C0);
                Some(enc_i(imm as i32, 2, 3, rd_full, 0x03))
            }
            // C.JR / C.MV / C.EBREAK / C.JALR / C.ADD
            4 => {
                let bit12 = (ci >> 12) & 1;
                match (bit12, rd_full, rs2_full) {
                    (0, rs1, 0) if rs1 != 0 => Some(enc_i(0, rs1, 0, 0, 0x67)), // JR
                    (0, rd, rs2) if rs2 != 0 => Some(enc_r(0, rs2, 0, 0, rd, 0x33)), // MV
                    (1, 0, 0) => Some(0x0010_0073), // EBREAK
                    (1, rs1, 0) => Some(enc_i(0, rs1, 0, 1, 0x67)), // JALR
                    (1, rd, rs2) => Some(enc_r(0, rs2, rd, 0, rd, 0x33)), // ADD
                    _ => None,
                }
            }
            // C.SWSP
            6 => {
                let imm = ((ci >> 7) & 0x3C) | ((ci >> 1) & 0xC0);
                Some(enc_s(imm as i32, rs2_full, 2, 2, 0x23))
            }
            // C.SDSP
            7 => {
                let imm = ((ci >> 7) & 0x38) | ((ci >> 1) & 0x1C0);
                Some(enc_s(imm as i32, rs2_full, 2, 3, 0x23))
            }
            _ => None,
        },
        _ => None,
    }
}

/// 執行一個跨架構 RV64IMAC 時間片，直至 Yield / Exit / Preempted / PageFault / IllegalInstruction
/// 執行純原生 Liberate ABI 之跨架構 RV64IMAC 無頭系統服務時間片（免全域靜態鎖，支援多執行緒並行測試）
pub fn step_rv64_service_slice<H: ArchHal, S: Rv64AddrSpace>(
    cpu: &mut Rv64CpuState,
    space: &S,
    insn_budget: u32,
    trap_ev: &mut crate::service_sup::ServiceTrapEvent,
) -> UserRunOutcome {
    *trap_ev = crate::service_sup::ServiceTrapEvent::None;
    step_rv64_slice_inner::<H, S, crate::linux_abi::NoopVfsBackend, DenyNetBackend>(
        cpu,
        space,
        SyscallAbiMode::LiberateNative,
        None,
        0,
        None,
        Some(trap_ev),
        insn_budget,
        None,
        None,
    )
}

pub fn step_rv64_slice<H: ArchHal, S: Rv64AddrSpace, V: SandboxVfsBackend>(
    cpu: &mut Rv64CpuState,
    space: &S,
    abi_mode: SyscallAbiMode,
    linux_ctx: &mut LinuxPersonalityState,
    host_tick: u32,
    vfs: &mut V,
    insn_budget: u32,
) -> UserRunOutcome {
    static EMPTY_DENY_CSPACE: crate::cspace::CSpace = crate::cspace::CSpace::new(0);
    let mut deny_net = DenyNetBackend;
    step_rv64_slice_with_net::<H, S, V, DenyNetBackend>(
        cpu,
        space,
        abi_mode,
        linux_ctx,
        &EMPTY_DENY_CSPACE,
        host_tick,
        vfs,
        &mut deny_net,
        insn_budget,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn step_rv64_slice_with_net<
    H: ArchHal,
    S: Rv64AddrSpace,
    V: SandboxVfsBackend,
    N: SandboxNetBackend,
>(
    cpu: &mut Rv64CpuState,
    space: &S,
    abi_mode: SyscallAbiMode,
    linux_ctx: &mut LinuxPersonalityState,
    cspace: &crate::cspace::CSpace,
    host_tick: u32,
    vfs: &mut V,
    net: &mut N,
    insn_budget: u32,
) -> UserRunOutcome {
    step_rv64_slice_inner::<H, S, V, N>(
        cpu,
        space,
        abi_mode,
        Some(linux_ctx),
        host_tick,
        Some(vfs),
        None,
        insn_budget,
        Some(cspace),
        Some(net),
    )
}

#[allow(clippy::too_many_arguments)]
fn step_rv64_slice_inner<
    H: ArchHal,
    S: Rv64AddrSpace,
    V: SandboxVfsBackend,
    N: SandboxNetBackend,
>(
    cpu: &mut Rv64CpuState,
    space: &S,
    abi_mode: SyscallAbiMode,
    mut linux_ctx: Option<&mut LinuxPersonalityState>,
    host_tick: u32,
    mut vfs: Option<&mut V>,
    mut service_trap: Option<&mut crate::service_sup::ServiceTrapEvent>,
    insn_budget: u32,
    cspace: Option<&crate::cspace::CSpace>,
    mut net: Option<&mut N>,
) -> UserRunOutcome {
    let mut tlb = SwTlb::<H, S>::new(space);
    let mut executed = 0u32;
    let mut spin_hints = 0u32;

    while executed < insn_budget {
        cpu.x[0] = 0;
        let pc = cpu.pc;

        let lo16 = match tlb.fetch_u16(pc) {
            Ok(v) => v,
            Err(fv) => {
                return UserRunOutcome::Faulted {
                    reason: TrapReason::PageFault,
                    access: FaultAccessKind::Execute,
                    fault_vaddr: fv,
                    ip: pc,
                };
            }
        };

        let (insn, insn_len) = if (lo16 & 0x3) != 0x3 {
            match decompress_rvc64(lo16) {
                Some(exp) => (exp, 2u64),
                None => {
                    return UserRunOutcome::Faulted {
                        reason: TrapReason::IllegalInstruction,
                        access: FaultAccessKind::Execute,
                        fault_vaddr: pc,
                        ip: pc,
                    };
                }
            }
        } else {
            let hi16 = match tlb.fetch_u16(pc.wrapping_add(2)) {
                Ok(v) => v,
                Err(fv) => {
                    return UserRunOutcome::Faulted {
                        reason: TrapReason::PageFault,
                        access: FaultAccessKind::Execute,
                        fault_vaddr: fv,
                        ip: pc,
                    };
                }
            };
            (((hi16 as u32) << 16) | (lo16 as u32), 4u64)
        };

        let mut next_pc = pc.wrapping_add(insn_len);
        let opcode = insn & 0x7F;
        let rd = ((insn >> 7) & 0x1F) as usize;
        let funct3 = (insn >> 12) & 0x7;
        let rs1 = ((insn >> 15) & 0x1F) as usize;
        let rs2 = ((insn >> 20) & 0x1F) as usize;
        let funct7 = (insn >> 25) & 0x7F;

        executed += 1;
        cpu.total_insns = cpu.total_insns.wrapping_add(1);

        match opcode {
            // LUI
            0x37 => {
                let imm = ((insn & 0xFFFF_F000) as i32) as i64 as u64;
                if rd != 0 {
                    cpu.x[rd] = imm;
                }
            }
            // AUIPC
            0x17 => {
                let imm = ((insn & 0xFFFF_F000) as i32) as i64 as u64;
                if rd != 0 {
                    cpu.x[rd] = pc.wrapping_add(imm);
                }
            }
            // JAL
            0x6F => {
                let imm = ((((insn as i32) >> 31) << 20)
                    | ((insn & 0x000F_F000) as i32)
                    | ((((insn >> 20) & 1) as i32) << 11)
                    | ((((insn >> 21) & 0x3FF) as i32) << 1)) as i64 as u64;
                if rd != 0 {
                    cpu.x[rd] = next_pc;
                }
                next_pc = pc.wrapping_add(imm);
            }
            // JALR
            0x67 => {
                let imm = ((insn as i32) >> 20) as i64 as u64;
                let target = cpu.x[rs1].wrapping_add(imm) & !1u64;
                if rd != 0 {
                    cpu.x[rd] = next_pc;
                }
                next_pc = target;
            }
            // BRANCH
            0x63 => {
                let imm = ((((insn as i32) >> 31) << 12)
                    | (((insn & 0x80) as i32) << 4)
                    | ((((insn >> 25) & 0x3F) as i32) << 5)
                    | ((((insn >> 8) & 0x0F) as i32) << 1)) as i64 as u64;
                let a = cpu.x[rs1];
                let b = cpu.x[rs2];
                let take = match funct3 {
                    0 => a == b,
                    1 => a != b,
                    4 => (a as i64) < (b as i64),
                    5 => (a as i64) >= (b as i64),
                    6 => a < b,
                    7 => a >= b,
                    _ => {
                        return UserRunOutcome::Faulted {
                            reason: TrapReason::IllegalInstruction,
                            access: FaultAccessKind::Execute,
                            fault_vaddr: pc,
                            ip: pc,
                        };
                    }
                };
                if take {
                    next_pc = pc.wrapping_add(imm);
                }
            }
            // LOAD
            0x03 => {
                let imm = ((insn as i32) >> 20) as i64 as u64;
                let addr = cpu.x[rs1].wrapping_add(imm);
                let val_res = match funct3 {
                    0 => tlb.load_u8(addr).map(|v| (v as i8) as i64 as u64),
                    1 => tlb.load_u16(addr).map(|v| (v as i16) as i64 as u64),
                    2 => tlb.load_u32(addr).map(|v| (v as i32) as i64 as u64),
                    3 => tlb.load_u64(addr),
                    4 => tlb.load_u8(addr).map(|v| v as u64),
                    5 => tlb.load_u16(addr).map(|v| v as u64),
                    6 => tlb.load_u32(addr).map(|v| v as u64),
                    _ => {
                        return UserRunOutcome::Faulted {
                            reason: TrapReason::IllegalInstruction,
                            access: FaultAccessKind::Execute,
                            fault_vaddr: pc,
                            ip: pc,
                        };
                    }
                };
                match val_res {
                    Ok(v) => {
                        if rd != 0 {
                            cpu.x[rd] = v;
                        }
                    }
                    Err(fv) => {
                        return UserRunOutcome::Faulted {
                            reason: TrapReason::PageFault,
                            access: FaultAccessKind::Read,
                            fault_vaddr: fv,
                            ip: pc,
                        };
                    }
                }
            }
            // STORE
            0x23 => {
                let imm = ((((insn as i32) >> 25) << 5) | (((insn >> 7) & 0x1F) as i32)) as i64 as u64;
                let addr = cpu.x[rs1].wrapping_add(imm);
                let v = cpu.x[rs2];
                let st_res = match funct3 {
                    0 => tlb.store_u8(addr, v as u8),
                    1 => tlb.store_u16(addr, v as u16),
                    2 => tlb.store_u32(addr, v as u32),
                    3 => tlb.store_u64(addr, v),
                    _ => {
                        return UserRunOutcome::Faulted {
                            reason: TrapReason::IllegalInstruction,
                            access: FaultAccessKind::Execute,
                            fault_vaddr: pc,
                            ip: pc,
                        };
                    }
                };
                if let Err(fv) = st_res {
                    return UserRunOutcome::Faulted {
                        reason: TrapReason::PageFault,
                        access: FaultAccessKind::Write,
                        fault_vaddr: fv,
                        ip: pc,
                    };
                }
            }
            // OP-IMM (64-bit)
            0x13 => {
                let imm = ((insn as i32) >> 20) as i64 as u64;
                let a = cpu.x[rs1];
                let sh = ((insn >> 20) & 0x3F) as u32;
                let res = match funct3 {
                    0 => a.wrapping_add(imm),
                    1 => a << sh,
                    2 => if (a as i64) < (imm as i64) { 1 } else { 0 },
                    3 => if a < imm { 1 } else { 0 },
                    4 => a ^ imm,
                    5 => {
                        if (insn & 0x4000_0000) != 0 {
                            ((a as i64) >> sh) as u64
                        } else {
                            a >> sh
                        }
                    }
                    6 => a | imm,
                    7 => a & imm,
                    _ => unreachable!(),
                };
                if rd != 0 {
                    cpu.x[rd] = res;
                }
            }
            // OP-IMM-32
            0x1B => {
                let imm = ((insn as i32) >> 20) as i32;
                let a = cpu.x[rs1] as u32;
                let sh = (insn >> 20) & 0x1F;
                let res32 = match funct3 {
                    0 => a.wrapping_add(imm as u32),
                    1 => a << sh,
                    5 => {
                        if (insn & 0x4000_0000) != 0 {
                            ((a as i32) >> sh) as u32
                        } else {
                            a >> sh
                        }
                    }
                    _ => {
                        return UserRunOutcome::Faulted {
                            reason: TrapReason::IllegalInstruction,
                            access: FaultAccessKind::Execute,
                            fault_vaddr: pc,
                            ip: pc,
                        };
                    }
                };
                if rd != 0 {
                    cpu.x[rd] = (res32 as i32) as i64 as u64;
                }
            }
            // OP (RV64I + RV64M)
            0x33 => {
                let a = cpu.x[rs1];
                let b = cpu.x[rs2];
                let res = if funct7 == 0x01 {
                    match funct3 {
                        0 => a.wrapping_mul(b),
                        1 => ((((a as i64) as i128).wrapping_mul((b as i64) as i128)) >> 64) as u64,
                        2 => ((((a as i64) as i128).wrapping_mul(b as u128 as i128)) >> 64) as u64,
                        3 => (((a as u128).wrapping_mul(b as u128)) >> 64) as u64,
                        4 => {
                            let (sa, sb) = (a as i64, b as i64);
                            if sb == 0 {
                                u64::MAX
                            } else if sa == i64::MIN && sb == -1 {
                                sa as u64
                            } else {
                                (sa / sb) as u64
                            }
                        }
                        5 => if b == 0 { u64::MAX } else { a / b },
                        6 => {
                            let (sa, sb) = (a as i64, b as i64);
                            if sb == 0 {
                                a
                            } else if sa == i64::MIN && sb == -1 {
                                0
                            } else {
                                (sa % sb) as u64
                            }
                        }
                        7 => if b == 0 { a } else { a % b },
                        _ => unreachable!(),
                    }
                } else {
                    match (funct7, funct3) {
                        (0x00, 0) => a.wrapping_add(b),
                        (0x20, 0) => a.wrapping_sub(b),
                        (0x00, 1) => a << (b & 0x3F),
                        (0x00, 2) => if (a as i64) < (b as i64) { 1 } else { 0 },
                        (0x00, 3) => if a < b { 1 } else { 0 },
                        (0x00, 4) => a ^ b,
                        (0x00, 5) => a >> (b & 0x3F),
                        (0x20, 5) => ((a as i64) >> (b & 0x3F)) as u64,
                        (0x00, 6) => a | b,
                        (0x00, 7) => a & b,
                        _ => {
                            return UserRunOutcome::Faulted {
                                reason: TrapReason::IllegalInstruction,
                                access: FaultAccessKind::Execute,
                                fault_vaddr: pc,
                                ip: pc,
                            };
                        }
                    }
                };
                if rd != 0 {
                    cpu.x[rd] = res;
                }
            }
            // OP-32 (RV64I + RV64M)
            0x3B => {
                let a = cpu.x[rs1] as u32;
                let b = cpu.x[rs2] as u32;
                let res32 = if funct7 == 0x01 {
                    match funct3 {
                        0 => a.wrapping_mul(b),
                        4 => {
                            let (sa, sb) = (a as i32, b as i32);
                            if sb == 0 {
                                u32::MAX
                            } else if sa == i32::MIN && sb == -1 {
                                sa as u32
                            } else {
                                (sa / sb) as u32
                            }
                        }
                        5 => if b == 0 { u32::MAX } else { a / b },
                        6 => {
                            let (sa, sb) = (a as i32, b as i32);
                            if sb == 0 {
                                a
                            } else if sa == i32::MIN && sb == -1 {
                                0
                            } else {
                                (sa % sb) as u32
                            }
                        }
                        7 => if b == 0 { a } else { a % b },
                        _ => {
                            return UserRunOutcome::Faulted {
                                reason: TrapReason::IllegalInstruction,
                                access: FaultAccessKind::Execute,
                                fault_vaddr: pc,
                                ip: pc,
                            };
                        }
                    }
                } else {
                    match (funct7, funct3) {
                        (0x00, 0) => a.wrapping_add(b),
                        (0x20, 0) => a.wrapping_sub(b),
                        (0x00, 1) => a << (b & 0x1F),
                        (0x00, 5) => a >> (b & 0x1F),
                        (0x20, 5) => ((a as i32) >> (b & 0x1F)) as u32,
                        _ => {
                            return UserRunOutcome::Faulted {
                                reason: TrapReason::IllegalInstruction,
                                access: FaultAccessKind::Execute,
                                fault_vaddr: pc,
                                ip: pc,
                            };
                        }
                    }
                };
                if rd != 0 {
                    cpu.x[rd] = (res32 as i32) as i64 as u64;
                }
            }
            // AMO (RV64A 原子指令，單執行緒時間片語意保證完整 LR/SC 與 AMO 原子性)
            0x2F => {
                let addr = cpu.x[rs1];
                let amo_op = funct7 >> 2;
                let rhs = cpu.x[rs2];
                match funct3 {
                    // 32-bit .W
                    2 => {
                        if amo_op == 0x02 {
                            // LR.W
                            match tlb.load_u32(addr) {
                                Ok(v) => {
                                    cpu.reservation = Some(addr);
                                    if rd != 0 {
                                        cpu.x[rd] = (v as i32) as i64 as u64;
                                    }
                                }
                                Err(fv) => {
                                    return UserRunOutcome::Faulted {
                                        reason: TrapReason::PageFault,
                                        access: FaultAccessKind::Read,
                                        fault_vaddr: fv,
                                        ip: pc,
                                    };
                                }
                            }
                        } else if amo_op == 0x03 {
                            // SC.W
                            let ok = cpu.reservation == Some(addr);
                            cpu.reservation = None;
                            if ok {
                                if let Err(fv) = tlb.store_u32(addr, rhs as u32) {
                                    return UserRunOutcome::Faulted {
                                        reason: TrapReason::PageFault,
                                        access: FaultAccessKind::Write,
                                        fault_vaddr: fv,
                                        ip: pc,
                                    };
                                }
                            }
                            if rd != 0 {
                                cpu.x[rd] = if ok { 0 } else { 1 };
                            }
                        } else {
                            let old = match tlb.load_u32(addr) {
                                Ok(v) => v,
                                Err(fv) => {
                                    return UserRunOutcome::Faulted {
                                        reason: TrapReason::PageFault,
                                        access: FaultAccessKind::Read,
                                        fault_vaddr: fv,
                                        ip: pc,
                                    };
                                }
                            };
                            let rv = rhs as u32;
                            let new_v = match amo_op {
                                0x01 => rv,
                                0x00 => old.wrapping_add(rv),
                                0x04 => old ^ rv,
                                0x0C => old & rv,
                                0x08 => old | rv,
                                0x10 => if (old as i32) < (rv as i32) { old } else { rv },
                                0x14 => if (old as i32) > (rv as i32) { old } else { rv },
                                0x18 => old.min(rv),
                                0x1C => old.max(rv),
                                _ => {
                                    return UserRunOutcome::Faulted {
                                        reason: TrapReason::IllegalInstruction,
                                        access: FaultAccessKind::Execute,
                                        fault_vaddr: pc,
                                        ip: pc,
                                    };
                                }
                            };
                            if let Err(fv) = tlb.store_u32(addr, new_v) {
                                return UserRunOutcome::Faulted {
                                    reason: TrapReason::PageFault,
                                    access: FaultAccessKind::Write,
                                    fault_vaddr: fv,
                                    ip: pc,
                                };
                            }
                            if rd != 0 {
                                cpu.x[rd] = (old as i32) as i64 as u64;
                            }
                        }
                    }
                    // 64-bit .D
                    3 => {
                        if amo_op == 0x02 {
                            match tlb.load_u64(addr) {
                                Ok(v) => {
                                    cpu.reservation = Some(addr);
                                    if rd != 0 {
                                        cpu.x[rd] = v;
                                    }
                                }
                                Err(fv) => {
                                    return UserRunOutcome::Faulted {
                                        reason: TrapReason::PageFault,
                                        access: FaultAccessKind::Read,
                                        fault_vaddr: fv,
                                        ip: pc,
                                    };
                                }
                            }
                        } else if amo_op == 0x03 {
                            let ok = cpu.reservation == Some(addr);
                            cpu.reservation = None;
                            if ok {
                                if let Err(fv) = tlb.store_u64(addr, rhs) {
                                    return UserRunOutcome::Faulted {
                                        reason: TrapReason::PageFault,
                                        access: FaultAccessKind::Write,
                                        fault_vaddr: fv,
                                        ip: pc,
                                    };
                                }
                            }
                            if rd != 0 {
                                cpu.x[rd] = if ok { 0 } else { 1 };
                            }
                        } else {
                            let old = match tlb.load_u64(addr) {
                                Ok(v) => v,
                                Err(fv) => {
                                    return UserRunOutcome::Faulted {
                                        reason: TrapReason::PageFault,
                                        access: FaultAccessKind::Read,
                                        fault_vaddr: fv,
                                        ip: pc,
                                    };
                                }
                            };
                            let new_v = match amo_op {
                                0x01 => rhs,
                                0x00 => old.wrapping_add(rhs),
                                0x04 => old ^ rhs,
                                0x0C => old & rhs,
                                0x08 => old | rhs,
                                0x10 => if (old as i64) < (rhs as i64) { old } else { rhs },
                                0x14 => if (old as i64) > (rhs as i64) { old } else { rhs },
                                0x18 => old.min(rhs),
                                0x1C => old.max(rhs),
                                _ => {
                                    return UserRunOutcome::Faulted {
                                        reason: TrapReason::IllegalInstruction,
                                        access: FaultAccessKind::Execute,
                                        fault_vaddr: pc,
                                        ip: pc,
                                    };
                                }
                            };
                            if let Err(fv) = tlb.store_u64(addr, new_v) {
                                return UserRunOutcome::Faulted {
                                    reason: TrapReason::PageFault,
                                    access: FaultAccessKind::Write,
                                    fault_vaddr: fv,
                                    ip: pc,
                                };
                            }
                            if rd != 0 {
                                cpu.x[rd] = old;
                            }
                        }
                    }
                    _ => {
                        return UserRunOutcome::Faulted {
                            reason: TrapReason::IllegalInstruction,
                            access: FaultAccessKind::Execute,
                            fault_vaddr: pc,
                            ip: pc,
                        };
                    }
                }
            }
            // MISC-MEM (FENCE / PAUSE / FENCE.I)
            0x0F => {
                if funct3 == 1 {
                    // 僅 FENCE.I 需要刷新 4 KiB 指令頁快取
                    tlb.icache_valid = false;
                } else if insn == 0x0100_000F {
                    // PAUSE (core::hint::spin_loop)：累計 64 次即主動讓出時間片防 Ring-0 阻塞
                    spin_hints += 1;
                    if spin_hints >= 64 {
                        cpu.pc = next_pc;
                        cpu.x[0] = 0;
                        return UserRunOutcome::Preempted;
                    }
                }
            }
            // SYSTEM (ECALL / EBREAK)
            0x73 => {
                if insn == 0x0000_0073 {
                    // ECALL: a7=x17, args=x10..x15, ret=x10
                    let nr = cpu.x[17];
                    let args = [
                        cpu.x[10], cpu.x[11], cpu.x[12], cpu.x[13], cpu.x[14], cpu.x[15],
                    ];
                    cpu.pc = next_pc;

                    let use_linux = match abi_mode {
                        SyscallAbiMode::LiberateNative => service_trap.is_none() && nr >= 17,
                        SyscallAbiMode::StrictLinuxPosix => true,
                        SyscallAbiMode::HybridLinux => nr >= 17,
                    };

                    if use_linux {
                        let (Some(lctx), Some(vfs_be)) = (linux_ctx.as_deref_mut(), vfs.as_deref_mut()) else {
                            return UserRunOutcome::Faulted {
                                reason: TrapReason::IllegalInstruction,
                                access: FaultAccessKind::Execute,
                                fault_vaddr: pc,
                                ip: pc,
                            };
                        };
                        let mem_view = Rv64LinuxMemView::<H, S> {
                            space,
                            _hal: core::marker::PhantomData,
                        };
                        static EMPTY_DENY_CSPACE: crate::cspace::CSpace = crate::cspace::CSpace::new(0);
                        let eff_cs = cspace.unwrap_or(&EMPTY_DENY_CSPACE);
                        let outcome = match net.as_deref_mut() {
                            Some(net_be) => dispatch_linux_syscall_with_net(
                                lctx, eff_cs, 3, nr, args, host_tick, &mem_view, vfs_be, net_be,
                            ),
                            None => {
                                let mut deny = DenyNetBackend;
                                dispatch_linux_syscall_with_net(
                                    lctx, eff_cs, 3, nr, args, host_tick, &mem_view, vfs_be, &mut deny,
                                )
                            }
                        };
                        if lctx.take_vm_tlb_dirty() {
                            tlb.flush();
                        }
                        match outcome {
                            LinuxSyscallOutcome::Continue(ret) => {
                                cpu.x[10] = ret as u64;
                                continue;
                            }
                            LinuxSyscallOutcome::Yielded(ret) => {
                                cpu.x[10] = ret as u64;
                                return UserRunOutcome::Yielded;
                            }
                            LinuxSyscallOutcome::Exited(code) => {
                                return UserRunOutcome::Exited(code);
                            }
                        }
                    } else {
                        if let Some(ev_slot) = service_trap.as_deref_mut() {
                            match crate::service_sup::eval_service_syscall(nr, args, ev_slot) {
                                kernel_hal::UserSyscallAction::Resume(ret) => {
                                    cpu.x[10] = ret as u64;
                                    continue;
                                }
                                kernel_hal::UserSyscallAction::Yielded(ret) => {
                                    cpu.x[10] = ret as u64;
                                    return UserRunOutcome::Yielded;
                                }
                                kernel_hal::UserSyscallAction::Exit(code) => {
                                    return UserRunOutcome::Exited(code);
                                }
                            }
                        }
                        match SyscallId::from_raw(nr) {
                            Some(SyscallId::Yield) => {
                                cpu.x[10] = 0;
                                return UserRunOutcome::Yielded;
                            }
                            Some(SyscallId::ThreadExit) => {
                                return UserRunOutcome::Exited(args[0] as i64);
                            }
                            Some(SyscallId::CapInspect) => {
                                let val = match args[0] {
                                    USER_ABI_INSPECT_HEAP_BASE => USER_ABI_HEAP_VADDR,
                                    USER_ABI_INSPECT_HEAP_SIZE => USER_ABI_HEAP_SIZE,
                                    USER_ABI_INSPECT_STACK_TOP => cpu.stack_top,
                                    USER_ABI_INSPECT_MAILBOX_BASE => USER_ABI_MAILBOX_VADDR,
                                    USER_ABI_INSPECT_CANVAS_BASE => USER_ABI_CANVAS_VADDR,
                                    abi::ipc_proto::USER_ABI_INSPECT_CTRL_BASE => abi::ipc_proto::USER_ABI_CTRL_VADDR,
                                    _ => 0,
                                };
                                cpu.x[10] = val;
                                continue;
                            }
                            Some(SyscallId::IpcCall)
                                if args[0] == abi::ipc_proto::USER_IPC_ENDPOINT_VFS =>
                            {
                                let ret = match (cspace, vfs.as_deref_mut()) {
                                    (Some(cs), Some(vfs_ref)) => match PageTableWalker::translate::<H>(
                                        space.pt_root(),
                                        H::mmu_mode(),
                                        USER_ABI_MAILBOX_VADDR,
                                    ) {
                                        Ok(tr) => crate::sandbox_win::dispatch_vfs_ipc_on_mailbox::<H, V>(
                                            tr.paddr,
                                            cs,
                                            vfs_ref,
                                        ),
                                        Err(_) => abi::ipc_proto::VFS_IPC_ERR_EIO as i64,
                                    },
                                    _ => abi::ipc_proto::VFS_IPC_ERR_EACCES as i64,
                                };
                                cpu.x[10] = ret as u64;
                                continue;
                            }
                            Some(SyscallId::IpcCall)
                                if args[0] == abi::ipc_proto::USER_IPC_ENDPOINT_FONT =>
                            {
                                let ret = match PageTableWalker::translate::<H>(
                                    space.pt_root(),
                                    H::mmu_mode(),
                                    USER_ABI_MAILBOX_VADDR,
                                ) {
                                    Ok(tr) => crate::sandbox_win::dispatch_font_ipc_with_lookup::<H, _>(
                                        tr.paddr,
                                        |pg| {
                                            let va = USER_ABI_CANVAS_VADDR + (pg as u64) * 4096;
                                            PageTableWalker::translate::<H>(
                                                space.pt_root(),
                                                H::mmu_mode(),
                                                va,
                                            )
                                            .ok()
                                            .map(|t| t.paddr)
                                        },
                                    ),
                                    Err(_) => abi::ipc_proto::VFS_IPC_ERR_EIO as i64,
                                };
                                cpu.x[10] = ret as u64;
                                continue;
                            }
                            Some(SyscallId::DebugPing) => {
                                cpu.x[10] = args[1].wrapping_add(0x15B);
                                continue;
                            }
                            _ => {
                                cpu.x[10] = 0;
                                continue;
                            }
                        }
                    }
                } else if insn == 0x0010_0073 {
                    cpu.pc = next_pc;
                    return UserRunOutcome::Faulted {
                        reason: TrapReason::Breakpoint,
                        access: FaultAccessKind::Execute,
                        fault_vaddr: pc,
                        ip: pc,
                    };
                } else {
                    return UserRunOutcome::Faulted {
                        reason: TrapReason::IllegalInstruction,
                        access: FaultAccessKind::Execute,
                        fault_vaddr: pc,
                        ip: pc,
                    };
                }
            }
            _ => {
                return UserRunOutcome::Faulted {
                    reason: TrapReason::IllegalInstruction,
                    access: FaultAccessKind::Execute,
                    fault_vaddr: pc,
                    ip: pc,
                };
            }
        }

        if next_pc == pc {
            // 原地跳轉死迴圈 (c.j 0 / j .)：單執行緒下不可能自行脫離，立即搶佔返回桌面
            cpu.x[0] = 0;
            return UserRunOutcome::Preempted;
        }
        cpu.pc = next_pc;
    }

    cpu.x[0] = 0;
    UserRunOutcome::Preempted
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_step16c2_rvc64_decompression_core_opcodes() {
        // c.nop (0x0001) -> addi x0, x0, 0 (0x0000_0013)
        assert_eq!(decompress_rvc64(0x0001), Some(0x0000_0013));
        // c.li a0, 7 (rd=10, imm=7 -> 0x451D) -> addi x10, x0, 7
        let c_li = (2u16 << 13) | (10u16 << 7) | (7u16 << 2) | 1;
        assert_eq!(decompress_rvc64(c_li), Some((7u32 << 20) | (10u32 << 7) | 0x13));
        // c.ebreak (0x9002) -> ebreak (0x0010_0073)
        assert_eq!(decompress_rvc64(0x9002), Some(0x0010_0073));
        // c.jr ra (0x8082) -> jalr x0, 0(x1)
        assert_eq!(decompress_rvc64(0x8082), Some((1u32 << 15) | 0x67));
        // 0x0000 must be illegal
        assert_eq!(decompress_rvc64(0x0000), None);
    }
}
