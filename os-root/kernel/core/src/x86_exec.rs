//! 階段 16C-3：跨架構 x86 (32-bit Compat32) 與 x86_64 (64-bit Long64) 執行引擎（100% `#![forbid(unsafe_code)]`）
//!
//! 讓 AArch64 與 RISC-V 64 主機無需回退畫布，直接載入並執行真實 PE32 (`stdcall`)、PE32+ (Microsoft x64)
//! 以及跨架構 x86_64 Linux ELF64 機器碼，完整對接孤立頁表 W^X 權限與 Win32 IAT 安全跳板。

use abi::ipc_proto::{
    USER_ABI_CANVAS_VADDR, USER_ABI_HEAP_SIZE, USER_ABI_HEAP_VADDR, USER_ABI_INSPECT_CANVAS_BASE,
    USER_ABI_INSPECT_HEAP_BASE, USER_ABI_INSPECT_HEAP_SIZE, USER_ABI_INSPECT_MAILBOX_BASE,
    USER_ABI_INSPECT_STACK_TOP, USER_ABI_MAILBOX_VADDR,
};
use abi::{FaultAccessKind, TrapReason};
use kernel_hal::{ArchHal, PhysAddr, UserContext, UserRunOutcome};

use crate::linux_abi::{
    dispatch_linux_syscall_with_net, DenyNetBackend, LinuxPersonalityState,
    LinuxSyscallOutcome, SandboxNetBackend, SandboxVfsBackend,
    SyscallAbiMode, UserMemAccess, LINUX_EFAULT,
};
use crate::rv64_exec::Rv64AddrSpace;
use crate::syscall::SyscallId;
use crate::vmm::{MapPerms, PageTableWalker};

const PAGE_4K: u64 = 4096;
const SW_TLB_SLOTS: usize = 32;

const CF_BIT: u64 = 1 << 0;
const PF_BIT: u64 = 1 << 2;
const ZF_BIT: u64 = 1 << 6;
const SF_BIT: u64 = 1 << 7;
const DF_BIT: u64 = 1 << 10;
const OF_BIT: u64 = 1 << 11;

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

/// 跨架構 x86 / x86_64 行程之完整 CPU 狀態（暫存器編號遵循硬體編碼：0=RAX,1=RCX,2=RDX,3=RBX,4=RSP,5=RBP,6=RSI,7=RDI,8..15=R8..R15）
#[derive(Clone, Debug)]
pub struct X86CpuState {
    pub regs: [u64; 16],
    pub rip: u64,
    pub rflags: u64,
    pub compat32: bool,
    pub stack_top: u64,
    pub total_insns: u64,
}

impl X86CpuState {
    pub fn new(entry_pc: u64, initial_sp: u64, compat32: bool) -> Self {
        let mut regs = [0u64; 16];
        regs[4] = if compat32 { initial_sp & 0xFFFF_FFFF } else { initial_sp };
        Self {
            regs,
            rip: if compat32 { entry_pc & 0xFFFF_FFFF } else { entry_pc },
            rflags: 0x2,
            compat32,
            stack_top: regs[4],
            total_insns: 0,
        }
    }

    pub fn sync_to_user_ctx(&self, ctx: &mut UserContext) {
        ctx.pc = if self.compat32 { self.rip & 0xFFFF_FFFF } else { self.rip };
        ctx.sp = if self.compat32 { self.regs[4] & 0xFFFF_FFFF } else { self.regs[4] };
        ctx.flags = self.rflags & 0x003F_FFFF;
        ctx.set_compat32(self.compat32);
        ctx.gpr[0] = self.regs[0]; // RAX
        ctx.gpr[1] = self.regs[3]; // RBX
        ctx.gpr[2] = self.regs[1]; // RCX
        ctx.gpr[3] = self.regs[2]; // RDX
        ctx.gpr[4] = self.regs[6]; // RSI
        ctx.gpr[5] = self.regs[7]; // RDI
        ctx.gpr[6] = self.regs[5]; // RBP
        for i in 0..8 {
            ctx.gpr[7 + i] = self.regs[8 + i];
        }
    }

    pub fn sync_from_user_ctx(&mut self, ctx: &UserContext) {
        self.compat32 = ctx.is_compat32();
        self.rip = if self.compat32 { ctx.pc & 0xFFFF_FFFF } else { ctx.pc };
        self.regs[4] = if self.compat32 { ctx.sp & 0xFFFF_FFFF } else { ctx.sp };
        self.rflags = (ctx.flags & 0x003F_FFFF) | 0x2;
        self.regs[0] = ctx.gpr[0]; // RAX
        self.regs[3] = ctx.gpr[1]; // RBX
        self.regs[1] = ctx.gpr[2]; // RCX
        self.regs[2] = ctx.gpr[3]; // RDX
        self.regs[6] = ctx.gpr[4]; // RSI
        self.regs[7] = ctx.gpr[5]; // RDI
        self.regs[5] = ctx.gpr[6]; // RBP
        for i in 0..8 {
            self.regs[8 + i] = ctx.gpr[7 + i];
        }
    }

    #[inline]
    fn read_gpr(&self, reg: usize, size: usize, has_rex: bool) -> u64 {
        match size {
            1 => {
                if !has_rex && (4..8).contains(&reg) {
                    (self.regs[reg - 4] >> 8) & 0xFF
                } else {
                    self.regs[reg] & 0xFF
                }
            }
            2 => self.regs[reg] & 0xFFFF,
            4 => self.regs[reg] & 0xFFFF_FFFF,
            _ => self.regs[reg],
        }
    }

    #[inline]
    fn write_gpr(&mut self, reg: usize, val: u64, size: usize, has_rex: bool) {
        match size {
            1 => {
                if !has_rex && (4..8).contains(&reg) {
                    let r = reg - 4;
                    self.regs[r] = (self.regs[r] & !0xFF00) | ((val & 0xFF) << 8);
                } else {
                    self.regs[reg] = (self.regs[reg] & !0xFF) | (val & 0xFF);
                }
            }
            2 => {
                self.regs[reg] = (self.regs[reg] & !0xFFFF) | (val & 0xFFFF);
            }
            4 => {
                self.regs[reg] = val & 0xFFFF_FFFF;
            }
            _ => {
                self.regs[reg] = val;
            }
        }
    }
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
    fn fetch_u8(&mut self, pc: &mut u64, compat32: bool) -> Result<u8, u64> {
        let addr = if compat32 { *pc & 0xFFFF_FFFF } else { *pc };
        let vpn = addr >> 12;
        if !self.icache_valid || self.icache_vpn != vpn {
            let (pa, _) = self.translate(addr, MapPerms::EXEC)?;
            H::with_phys_frame_mut(pa, 12, |buf| {
                self.icache_page.copy_from_slice(buf);
            })
            .map_err(|_| addr)?;
            self.icache_vpn = vpn;
            self.icache_valid = true;
        }
        let b = self.icache_page[(addr & (PAGE_4K - 1)) as usize];
        *pc = if compat32 {
            addr.wrapping_add(1) & 0xFFFF_FFFF
        } else {
            addr.wrapping_add(1)
        };
        Ok(b)
    }

    fn fetch_u16(&mut self, pc: &mut u64, compat32: bool) -> Result<u16, u64> {
        let b0 = self.fetch_u8(pc, compat32)?;
        let b1 = self.fetch_u8(pc, compat32)?;
        Ok(u16::from_le_bytes([b0, b1]))
    }

    fn fetch_u32(&mut self, pc: &mut u64, compat32: bool) -> Result<u32, u64> {
        let b0 = self.fetch_u8(pc, compat32)?;
        let b1 = self.fetch_u8(pc, compat32)?;
        let b2 = self.fetch_u8(pc, compat32)?;
        let b3 = self.fetch_u8(pc, compat32)?;
        Ok(u32::from_le_bytes([b0, b1, b2, b3]))
    }

    fn fetch_u64(&mut self, pc: &mut u64, compat32: bool) -> Result<u64, u64> {
        let lo = self.fetch_u32(pc, compat32)? as u64;
        let hi = self.fetch_u32(pc, compat32)? as u64;
        Ok(lo | (hi << 32))
    }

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

    fn load_sized(&mut self, vaddr: u64, size: usize) -> Result<u64, u64> {
        match size {
            1 => {
                let mut b = [0u8; 1];
                self.read_bytes(vaddr, &mut b)?;
                Ok(b[0] as u64)
            }
            2 => {
                let mut b = [0u8; 2];
                self.read_bytes(vaddr, &mut b)?;
                Ok(u16::from_le_bytes(b) as u64)
            }
            4 => {
                let mut b = [0u8; 4];
                self.read_bytes(vaddr, &mut b)?;
                Ok(u32::from_le_bytes(b) as u64)
            }
            _ => {
                let mut b = [0u8; 8];
                self.read_bytes(vaddr, &mut b)?;
                Ok(u64::from_le_bytes(b))
            }
        }
    }

    fn store_sized(&mut self, vaddr: u64, val: u64, size: usize) -> Result<(), u64> {
        match size {
            1 => self.write_bytes(vaddr, &[val as u8]),
            2 => self.write_bytes(vaddr, &(val as u16).to_le_bytes()),
            4 => self.write_bytes(vaddr, &(val as u32).to_le_bytes()),
            _ => self.write_bytes(vaddr, &val.to_le_bytes()),
        }
    }
}

struct X86LinuxMemView<'a, H: ArchHal, S: Rv64AddrSpace> {
    space: &'a S,
    _hal: core::marker::PhantomData<H>,
}

impl<H: ArchHal, S: Rv64AddrSpace> UserMemAccess for X86LinuxMemView<'_, H, S> {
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

#[derive(Copy, Clone)]
enum RmOperand {
    Reg(usize),
    MemAbs(u64),
    MemRipRel(i32, bool),
}

impl RmOperand {
    #[inline]
    fn resolve_addr(self, insn_end_pc: u64) -> Option<u64> {
        match self {
            Self::Reg(_) => None,
            Self::MemAbs(a) => Some(a),
            Self::MemRipRel(disp, addr32) => {
                let a = insn_end_pc.wrapping_add((disp as i64) as u64);
                Some(if addr32 { a & 0xFFFF_FFFF } else { a })
            }
        }
    }
}

fn decode_modrm<H: ArchHal, S: Rv64AddrSpace>(
    cpu: &X86CpuState,
    tlb: &mut SwTlb<'_, H, S>,
    cur_pc: &mut u64,
    addr32: bool,
    rex: u8,
) -> Result<(usize, RmOperand), u64> {
    let modrm = tlb.fetch_u8(cur_pc, cpu.compat32)?;
    let mod_bits = (modrm >> 6) & 3;
    let reg_idx = (((modrm >> 3) & 7) as usize) | (if (rex & 0x04) != 0 { 8 } else { 0 });
    let rm_low = (modrm & 7) as usize;
    let rm_reg = rm_low | (if (rex & 0x01) != 0 { 8 } else { 0 });

    if mod_bits == 3 {
        return Ok((reg_idx, RmOperand::Reg(rm_reg)));
    }

    if rm_low == 4 {
        let sib = tlb.fetch_u8(cur_pc, cpu.compat32)?;
        let scale = 1u64 << ((sib >> 6) & 3);
        let idx_low = ((sib >> 3) & 7) as usize;
        let idx_reg = idx_low | (if (rex & 0x02) != 0 { 8 } else { 0 });
        let base_low = (sib & 7) as usize;
        let base_reg = base_low | (if (rex & 0x01) != 0 { 8 } else { 0 });

        let index_val = if idx_low == 4 && (rex & 0x02) == 0 {
            0
        } else {
            cpu.regs[idx_reg].wrapping_mul(scale)
        };
        let (base_val, disp): (u64, i64) = if mod_bits == 0 && base_low == 5 {
            (0, (tlb.fetch_u32(cur_pc, cpu.compat32)? as i32) as i64)
        } else if mod_bits == 0 {
            (cpu.regs[base_reg], 0)
        } else if mod_bits == 1 {
            (cpu.regs[base_reg], (tlb.fetch_u8(cur_pc, cpu.compat32)? as i8) as i64)
        } else {
            (cpu.regs[base_reg], (tlb.fetch_u32(cur_pc, cpu.compat32)? as i32) as i64)
        };
        let raw = base_val.wrapping_add(index_val).wrapping_add(disp as u64);
        let addr = if cpu.compat32 || addr32 { raw & 0xFFFF_FFFF } else { raw };
        return Ok((reg_idx, RmOperand::MemAbs(addr)));
    }

    if mod_bits == 0 && rm_low == 5 {
        let disp32 = tlb.fetch_u32(cur_pc, cpu.compat32)? as i32;
        if cpu.compat32 {
            return Ok((reg_idx, RmOperand::MemAbs((disp32 as u32) as u64)));
        } else {
            return Ok((reg_idx, RmOperand::MemRipRel(disp32, addr32)));
        }
    }

    let base_val = cpu.regs[rm_reg];
    let disp: i64 = match mod_bits {
        0 => 0,
        1 => (tlb.fetch_u8(cur_pc, cpu.compat32)? as i8) as i64,
        _ => (tlb.fetch_u32(cur_pc, cpu.compat32)? as i32) as i64,
    };
    let raw = base_val.wrapping_add(disp as u64);
    let addr = if cpu.compat32 || addr32 { raw & 0xFFFF_FFFF } else { raw };
    Ok((reg_idx, RmOperand::MemAbs(addr)))
}

#[inline]
fn size_mask(size: usize) -> u64 {
    match size {
        1 => 0xFF,
        2 => 0xFFFF,
        4 => 0xFFFF_FFFF,
        _ => u64::MAX,
    }
}

#[inline]
fn sign_extend_sized(val: u64, size: usize) -> i64 {
    match size {
        1 => (val as u8 as i8) as i64,
        2 => (val as u16 as i16) as i64,
        4 => (val as u32 as i32) as i64,
        _ => val as i64,
    }
}

fn update_zs_pf(rflags: &mut u64, res: u64, size: usize) {
    let mask = size_mask(size);
    let r = res & mask;
    let sign_bit = 1u64 << (size * 8 - 1);
    *rflags &= !(ZF_BIT | SF_BIT | PF_BIT);
    if r == 0 {
        *rflags |= ZF_BIT;
    }
    if (r & sign_bit) != 0 {
        *rflags |= SF_BIT;
    }
    if (r as u8).count_ones() % 2 == 0 {
        *rflags |= PF_BIT;
    }
}

fn eval_alu(rflags: &mut u64, op: u8, a_raw: u64, b_raw: u64, size: usize) -> u64 {
    let mask = size_mask(size);
    let sign_bit = 1u64 << (size * 8 - 1);
    let a = a_raw & mask;
    let b = b_raw & mask;
    let cf_in = if (*rflags & CF_BIT) != 0 { 1u64 } else { 0u64 };

    let (res, cf, of) = match op & 7 {
        // ADD
        0 => {
            let r = a.wrapping_add(b) & mask;
            let c = r < a;
            let o = ((!(a ^ b) & (a ^ r)) & sign_bit) != 0;
            (r, c, o)
        }
        // OR
        1 => (a | b, false, false),
        // ADC
        2 => {
            let sum1 = a.wrapping_add(b) & mask;
            let c1 = sum1 < a;
            let r = sum1.wrapping_add(cf_in) & mask;
            let c2 = r < sum1;
            let o = ((!(a ^ b) & (a ^ r)) & sign_bit) != 0;
            (r, c1 || c2, o)
        }
        // SBB
        3 => {
            let sub1 = a.wrapping_sub(b) & mask;
            let c1 = a < b;
            let c2 = sub1 < cf_in;
            let r = sub1.wrapping_sub(cf_in) & mask;
            let o = (((a ^ b) & (a ^ r)) & sign_bit) != 0;
            (r, c1 || c2, o)
        }
        // AND
        4 => (a & b, false, false),
        // SUB / CMP
        5 | 7 => {
            let r = a.wrapping_sub(b) & mask;
            let c = a < b;
            let o = (((a ^ b) & (a ^ r)) & sign_bit) != 0;
            (r, c, o)
        }
        // XOR
        _ => (a ^ b, false, false),
    };

    update_zs_pf(rflags, res, size);
    *rflags &= !(CF_BIT | OF_BIT);
    if cf {
        *rflags |= CF_BIT;
    }
    if of {
        *rflags |= OF_BIT;
    }
    res
}

#[inline]
fn check_cc(rflags: u64, cc: u8) -> bool {
    let cf = (rflags & CF_BIT) != 0;
    let pf = (rflags & PF_BIT) != 0;
    let zf = (rflags & ZF_BIT) != 0;
    let sf = (rflags & SF_BIT) != 0;
    let of = (rflags & OF_BIT) != 0;
    match cc & 0xF {
        0x0 => of,
        0x1 => !of,
        0x2 => cf,
        0x3 => !cf,
        0x4 => zf,
        0x5 => !zf,
        0x6 => cf || zf,
        0x7 => !cf && !zf,
        0x8 => sf,
        0x9 => !sf,
        0xA => pf,
        0xB => !pf,
        0xC => sf != of,
        0xD => sf == of,
        0xE => zf || (sf != of),
        _ => !zf && (sf == of),
    }
}

fn push_stack<H: ArchHal, S: Rv64AddrSpace>(
    cpu: &mut X86CpuState,
    tlb: &mut SwTlb<'_, H, S>,
    val: u64,
    bytes: usize,
) -> Result<(), u64> {
    if cpu.compat32 {
        let new_esp = (cpu.regs[4] as u32).wrapping_sub(bytes as u32) as u64;
        tlb.store_sized(new_esp, val, bytes)?;
        cpu.regs[4] = new_esp;
    } else {
        let new_rsp = cpu.regs[4].wrapping_sub(bytes as u64);
        tlb.store_sized(new_rsp, val, bytes)?;
        cpu.regs[4] = new_rsp;
    }
    Ok(())
}

fn pop_stack<H: ArchHal, S: Rv64AddrSpace>(
    cpu: &mut X86CpuState,
    tlb: &mut SwTlb<'_, H, S>,
    bytes: usize,
) -> Result<u64, u64> {
    let sp = if cpu.compat32 {
        cpu.regs[4] & 0xFFFF_FFFF
    } else {
        cpu.regs[4]
    };
    let v = tlb.load_sized(sp, bytes)?;
    cpu.regs[4] = if cpu.compat32 {
        sp.wrapping_add(bytes as u64) & 0xFFFF_FFFF
    } else {
        sp.wrapping_add(bytes as u64)
    };
    Ok(v)
}

/// 執行一個跨架構 x86 (32-bit) / x86_64 (64-bit) 時間片
pub fn step_x86_slice<H: ArchHal, S: Rv64AddrSpace, V: SandboxVfsBackend>(
    cpu: &mut X86CpuState,
    space: &S,
    abi_mode: SyscallAbiMode,
    linux_ctx: &mut LinuxPersonalityState,
    host_tick: u32,
    vfs: &mut V,
    insn_budget: u32,
) -> UserRunOutcome {
    static EMPTY_DENY_CSPACE: crate::cspace::CSpace = crate::cspace::CSpace::new(0);
    let mut deny_net = DenyNetBackend;
    step_x86_slice_with_net::<H, S, V, DenyNetBackend>(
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
pub fn step_x86_slice_with_net<
    H: ArchHal,
    S: Rv64AddrSpace,
    V: SandboxVfsBackend,
    N: SandboxNetBackend,
>(
    cpu: &mut X86CpuState,
    space: &S,
    abi_mode: SyscallAbiMode,
    linux_ctx: &mut LinuxPersonalityState,
    cspace: &crate::cspace::CSpace,
    host_tick: u32,
    vfs: &mut V,
    net: &mut N,
    insn_budget: u32,
) -> UserRunOutcome {
    let mut tlb = SwTlb::<H, S>::new(space);
    let mut executed = 0u32;
    let mut spin_hints = 0u32;

    macro_rules! fetch_or_fault {
        ($expr:expr, $ip:expr) => {
            match $expr {
                Ok(v) => v,
                Err(fv) => {
                    return UserRunOutcome::Faulted {
                        reason: TrapReason::PageFault,
                        access: FaultAccessKind::Execute,
                        fault_vaddr: fv,
                        ip: $ip,
                    };
                }
            }
        };
    }
    macro_rules! read_or_fault {
        ($expr:expr, $ip:expr) => {
            match $expr {
                Ok(v) => v,
                Err(fv) => {
                    return UserRunOutcome::Faulted {
                        reason: TrapReason::PageFault,
                        access: FaultAccessKind::Read,
                        fault_vaddr: fv,
                        ip: $ip,
                    };
                }
            }
        };
    }
    macro_rules! write_or_fault {
        ($expr:expr, $ip:expr) => {
            match $expr {
                Ok(v) => v,
                Err(fv) => {
                    return UserRunOutcome::Faulted {
                        reason: TrapReason::PageFault,
                        access: FaultAccessKind::Write,
                        fault_vaddr: fv,
                        ip: $ip,
                    };
                }
            }
        };
    }

    while executed < insn_budget {
        let insn_ip = if cpu.compat32 {
            cpu.rip & 0xFFFF_FFFF
        } else {
            cpu.rip
        };
        let mut cur_pc = insn_ip;

        let mut p_66 = false;
        let mut p_67 = false;
        let mut p_rep = false;
        let mut has_rex = false;
        let mut rex = 0u8;

        let opcode = loop {
            let b = fetch_or_fault!(tlb.fetch_u8(&mut cur_pc, cpu.compat32), insn_ip);
            match b {
                0x66 if !has_rex => p_66 = true,
                0x67 if !has_rex => p_67 = true,
                0xF0 | 0xF2 | 0x26 | 0x2E | 0x36 | 0x3E | 0x64 | 0x65 if !has_rex => {}
                0xF3 if !has_rex => p_rep = true,
                0x40..=0x4F if !cpu.compat32 && !has_rex => {
                    has_rex = true;
                    rex = b;
                }
                _ => break b,
            }
        };

        let rex_w = !cpu.compat32 && (rex & 0x08) != 0;
        let rex_b = if !cpu.compat32 && (rex & 0x01) != 0 { 8usize } else { 0usize };
        let op_size: usize = if rex_w {
            8
        } else if p_66 {
            2
        } else {
            4
        };
        let stack_size: usize = if cpu.compat32 {
            if p_66 { 2 } else { 4 }
        } else if p_66 {
            2
        } else {
            8
        };

        executed += 1;
        cpu.total_insns = cpu.total_insns.wrapping_add(1);

        let read_rm = |cpu_ref: &X86CpuState,
                       tlb_ref: &mut SwTlb<'_, H, S>,
                       rm: RmOperand,
                       end_pc: u64,
                       sz: usize|
         -> Result<u64, u64> {
            match rm {
                RmOperand::Reg(r) => Ok(cpu_ref.read_gpr(r, sz, has_rex)),
                _ => tlb_ref.load_sized(rm.resolve_addr(end_pc).unwrap(), sz),
            }
        };

        let write_rm = |cpu_ref: &mut X86CpuState,
                        tlb_ref: &mut SwTlb<'_, H, S>,
                        rm: RmOperand,
                        end_pc: u64,
                        val: u64,
                        sz: usize|
         -> Result<(), u64> {
            match rm {
                RmOperand::Reg(r) => {
                    cpu_ref.write_gpr(r, val, sz, has_rex);
                    Ok(())
                }
                _ => tlb_ref.store_sized(rm.resolve_addr(end_pc).unwrap(), val, sz),
            }
        };

        match opcode {
            // NOP / PAUSE / XCHG rAX, r8
            0x90 => {
                if p_rep {
                    spin_hints += 1;
                    if spin_hints >= 64 {
                        cpu.rip = cur_pc;
                        return UserRunOutcome::Preempted;
                    }
                } else if rex_b != 0 {
                    let a = cpu.read_gpr(0, op_size, has_rex);
                    let b = cpu.read_gpr(8, op_size, has_rex);
                    cpu.write_gpr(0, b, op_size, has_rex);
                    cpu.write_gpr(8, a, op_size, has_rex);
                }
            }
            // XCHG rAX, reg
            0x91..=0x97 => {
                let r = ((opcode - 0x90) as usize) | rex_b;
                let a = cpu.read_gpr(0, op_size, has_rex);
                let b = cpu.read_gpr(r, op_size, has_rex);
                cpu.write_gpr(0, b, op_size, has_rex);
                cpu.write_gpr(r, a, op_size, has_rex);
            }
            // CDQ / CQO
            0x99 => {
                let a = sign_extend_sized(cpu.read_gpr(0, op_size, has_rex), op_size);
                let fill = if a < 0 { u64::MAX } else { 0 };
                cpu.write_gpr(2, fill, op_size, has_rex);
            }
            // Compat32 INC / DEC reg
            0x40..=0x4F if cpu.compat32 => {
                let r = (opcode & 7) as usize;
                let is_dec = (opcode & 8) != 0;
                let saved_cf = cpu.rflags & CF_BIT;
                let old = cpu.read_gpr(r, op_size, false);
                let res = eval_alu(&mut cpu.rflags, if is_dec { 5 } else { 0 }, old, 1, op_size);
                cpu.rflags = (cpu.rflags & !CF_BIT) | saved_cf;
                cpu.write_gpr(r, res, op_size, false);
            }
            // PUSH reg
            0x50..=0x57 => {
                let r = ((opcode - 0x50) as usize) | rex_b;
                let v = cpu.read_gpr(r, stack_size, has_rex);
                write_or_fault!(push_stack(cpu, &mut tlb, v, stack_size), insn_ip);
            }
            // POP reg
            0x58..=0x5F => {
                let r = ((opcode - 0x58) as usize) | rex_b;
                let v = read_or_fault!(pop_stack(cpu, &mut tlb, stack_size), insn_ip);
                cpu.write_gpr(r, v, stack_size, has_rex);
            }
            // PUSH imm32 / imm8
            0x68 | 0x6A => {
                let imm: i64 = if opcode == 0x6A {
                    (fetch_or_fault!(tlb.fetch_u8(&mut cur_pc, cpu.compat32), insn_ip) as i8) as i64
                } else if p_66 {
                    (fetch_or_fault!(tlb.fetch_u16(&mut cur_pc, cpu.compat32), insn_ip) as i16) as i64
                } else {
                    (fetch_or_fault!(tlb.fetch_u32(&mut cur_pc, cpu.compat32), insn_ip) as i32) as i64
                };
                write_or_fault!(push_stack(cpu, &mut tlb, imm as u64, stack_size), insn_ip);
            }
            // MOVSXD r64, r/m32 (64-bit)
            0x63 if !cpu.compat32 => {
                let (reg, rm) = fetch_or_fault!(decode_modrm(cpu, &mut tlb, &mut cur_pc, p_67, rex), insn_ip);
                let v32 = read_or_fault!(read_rm(cpu, &mut tlb, rm, cur_pc, 4), insn_ip) as u32 as i32;
                cpu.write_gpr(reg, (v32 as i64) as u64, op_size, has_rex);
            }
            // Standard ALU opcodes 0x00..=0x3D (ADD, OR, ADC, SBB, AND, SUB, XOR, CMP)
            0x00..=0x3D if (opcode & 7) <= 5 => {
                let alu_op = (opcode >> 3) & 7;
                let sub = opcode & 7;
                match sub {
                    0 | 1 => {
                        let sz = if sub == 0 { 1 } else { op_size };
                        let (reg, rm) = fetch_or_fault!(decode_modrm(cpu, &mut tlb, &mut cur_pc, p_67, rex), insn_ip);
                        let lhs = read_or_fault!(read_rm(cpu, &mut tlb, rm, cur_pc, sz), insn_ip);
                        let rhs = cpu.read_gpr(reg, sz, has_rex);
                        let res = eval_alu(&mut cpu.rflags, alu_op, lhs, rhs, sz);
                        if alu_op != 7 {
                            write_or_fault!(write_rm(cpu, &mut tlb, rm, cur_pc, res, sz), insn_ip);
                        }
                    }
                    2 | 3 => {
                        let sz = if sub == 2 { 1 } else { op_size };
                        let (reg, rm) = fetch_or_fault!(decode_modrm(cpu, &mut tlb, &mut cur_pc, p_67, rex), insn_ip);
                        let lhs = cpu.read_gpr(reg, sz, has_rex);
                        let rhs = read_or_fault!(read_rm(cpu, &mut tlb, rm, cur_pc, sz), insn_ip);
                        let res = eval_alu(&mut cpu.rflags, alu_op, lhs, rhs, sz);
                        if alu_op != 7 {
                            cpu.write_gpr(reg, res, sz, has_rex);
                        }
                    }
                    4 => {
                        let imm = fetch_or_fault!(tlb.fetch_u8(&mut cur_pc, cpu.compat32), insn_ip) as u64;
                        let lhs = cpu.read_gpr(0, 1, has_rex);
                        let res = eval_alu(&mut cpu.rflags, alu_op, lhs, imm, 1);
                        if alu_op != 7 {
                            cpu.write_gpr(0, res, 1, has_rex);
                        }
                    }
                    _ => {
                        let imm: i64 = if op_size == 2 {
                            (fetch_or_fault!(tlb.fetch_u16(&mut cur_pc, cpu.compat32), insn_ip) as i16) as i64
                        } else {
                            (fetch_or_fault!(tlb.fetch_u32(&mut cur_pc, cpu.compat32), insn_ip) as i32) as i64
                        };
                        let lhs = cpu.read_gpr(0, op_size, has_rex);
                        let res = eval_alu(&mut cpu.rflags, alu_op, lhs, imm as u64, op_size);
                        if alu_op != 7 {
                            cpu.write_gpr(0, res, op_size, has_rex);
                        }
                    }
                }
            }
            // Immediate ALU group 1 (0x80, 0x81, 0x83)
            0x80 | 0x81 | 0x83 => {
                let sz = if opcode == 0x80 { 1 } else { op_size };
                let (alu_idx, rm) = fetch_or_fault!(decode_modrm(cpu, &mut tlb, &mut cur_pc, p_67, rex), insn_ip);
                let imm: u64 = if opcode == 0x80 {
                    fetch_or_fault!(tlb.fetch_u8(&mut cur_pc, cpu.compat32), insn_ip) as u64
                } else if opcode == 0x83 {
                    ((fetch_or_fault!(tlb.fetch_u8(&mut cur_pc, cpu.compat32), insn_ip) as i8) as i64) as u64
                } else if sz == 2 {
                    ((fetch_or_fault!(tlb.fetch_u16(&mut cur_pc, cpu.compat32), insn_ip) as i16) as i64) as u64
                } else {
                    ((fetch_or_fault!(tlb.fetch_u32(&mut cur_pc, cpu.compat32), insn_ip) as i32) as i64) as u64
                };
                let lhs = read_or_fault!(read_rm(cpu, &mut tlb, rm, cur_pc, sz), insn_ip);
                let res = eval_alu(&mut cpu.rflags, alu_idx as u8, lhs, imm, sz);
                if (alu_idx & 7) != 7 {
                    write_or_fault!(write_rm(cpu, &mut tlb, rm, cur_pc, res, sz), insn_ip);
                }
            }
            // TEST r/m, r & AL/rAX, imm
            0x84 | 0x85 => {
                let sz = if opcode == 0x84 { 1 } else { op_size };
                let (reg, rm) = fetch_or_fault!(decode_modrm(cpu, &mut tlb, &mut cur_pc, p_67, rex), insn_ip);
                let lhs = read_or_fault!(read_rm(cpu, &mut tlb, rm, cur_pc, sz), insn_ip);
                let rhs = cpu.read_gpr(reg, sz, has_rex);
                let _ = eval_alu(&mut cpu.rflags, 4, lhs, rhs, sz);
            }
            0xA8 | 0xA9 => {
                let sz = if opcode == 0xA8 { 1 } else { op_size };
                let imm: u64 = if sz == 1 {
                    fetch_or_fault!(tlb.fetch_u8(&mut cur_pc, cpu.compat32), insn_ip) as u64
                } else if sz == 2 {
                    fetch_or_fault!(tlb.fetch_u16(&mut cur_pc, cpu.compat32), insn_ip) as u64
                } else {
                    ((fetch_or_fault!(tlb.fetch_u32(&mut cur_pc, cpu.compat32), insn_ip) as i32) as i64) as u64
                };
                let lhs = cpu.read_gpr(0, sz, has_rex);
                let _ = eval_alu(&mut cpu.rflags, 4, lhs, imm, sz);
            }
            // XCHG r/m, r
            0x86 | 0x87 => {
                let sz = if opcode == 0x86 { 1 } else { op_size };
                let (reg, rm) = fetch_or_fault!(decode_modrm(cpu, &mut tlb, &mut cur_pc, p_67, rex), insn_ip);
                let a = read_or_fault!(read_rm(cpu, &mut tlb, rm, cur_pc, sz), insn_ip);
                let b = cpu.read_gpr(reg, sz, has_rex);
                write_or_fault!(write_rm(cpu, &mut tlb, rm, cur_pc, b, sz), insn_ip);
                cpu.write_gpr(reg, a, sz, has_rex);
            }
            // MOV r/m, r & MOV r, r/m
            0x88..=0x8B => {
                let sz = if (opcode & 1) == 0 { 1 } else { op_size };
                let (reg, rm) = fetch_or_fault!(decode_modrm(cpu, &mut tlb, &mut cur_pc, p_67, rex), insn_ip);
                if (opcode & 2) == 0 {
                    let v = cpu.read_gpr(reg, sz, has_rex);
                    write_or_fault!(write_rm(cpu, &mut tlb, rm, cur_pc, v, sz), insn_ip);
                } else {
                    let v = read_or_fault!(read_rm(cpu, &mut tlb, rm, cur_pc, sz), insn_ip);
                    cpu.write_gpr(reg, v, sz, has_rex);
                }
            }
            // LEA r, m
            0x8D => {
                let (reg, rm) = fetch_or_fault!(decode_modrm(cpu, &mut tlb, &mut cur_pc, p_67, rex), insn_ip);
                let Some(ea) = rm.resolve_addr(cur_pc) else {
                    return UserRunOutcome::Faulted {
                        reason: TrapReason::IllegalInstruction,
                        access: FaultAccessKind::Execute,
                        fault_vaddr: insn_ip,
                        ip: insn_ip,
                    };
                };
                cpu.write_gpr(reg, ea, op_size, has_rex);
            }
            // POP r/m
            0x8F => {
                let (_, rm) = fetch_or_fault!(decode_modrm(cpu, &mut tlb, &mut cur_pc, p_67, rex), insn_ip);
                let v = read_or_fault!(pop_stack(cpu, &mut tlb, stack_size), insn_ip);
                write_or_fault!(write_rm(cpu, &mut tlb, rm, cur_pc, v, stack_size), insn_ip);
            }
            // MOV r8, imm8
            0xB0..=0xB7 => {
                let r = ((opcode - 0xB0) as usize) | rex_b;
                let imm = fetch_or_fault!(tlb.fetch_u8(&mut cur_pc, cpu.compat32), insn_ip) as u64;
                cpu.write_gpr(r, imm, 1, has_rex);
            }
            // MOV r16/32/64, imm16/32/64
            0xB8..=0xBF => {
                let r = ((opcode - 0xB8) as usize) | rex_b;
                let imm = match op_size {
                    2 => fetch_or_fault!(tlb.fetch_u16(&mut cur_pc, cpu.compat32), insn_ip) as u64,
                    4 => fetch_or_fault!(tlb.fetch_u32(&mut cur_pc, cpu.compat32), insn_ip) as u64,
                    _ => fetch_or_fault!(tlb.fetch_u64(&mut cur_pc, cpu.compat32), insn_ip),
                };
                cpu.write_gpr(r, imm, op_size, has_rex);
            }
            // MOV r/m, imm
            0xC6 | 0xC7 => {
                let sz = if opcode == 0xC6 { 1 } else { op_size };
                let (_, rm) = fetch_or_fault!(decode_modrm(cpu, &mut tlb, &mut cur_pc, p_67, rex), insn_ip);
                let imm: u64 = match sz {
                    1 => fetch_or_fault!(tlb.fetch_u8(&mut cur_pc, cpu.compat32), insn_ip) as u64,
                    2 => fetch_or_fault!(tlb.fetch_u16(&mut cur_pc, cpu.compat32), insn_ip) as u64,
                    _ => ((fetch_or_fault!(tlb.fetch_u32(&mut cur_pc, cpu.compat32), insn_ip) as i32) as i64) as u64,
                };
                write_or_fault!(write_rm(cpu, &mut tlb, rm, cur_pc, imm, sz), insn_ip);
            }
            // Shift group 2 (0xC0, 0xC1, 0xD0..=0xD3)
            0xC0 | 0xC1 | 0xD0..=0xD3 => {
                let sz = if (opcode & 1) == 0 { 1 } else { op_size };
                let (sh_op, rm) = fetch_or_fault!(decode_modrm(cpu, &mut tlb, &mut cur_pc, p_67, rex), insn_ip);
                let count_raw = match opcode {
                    0xC0 | 0xC1 => fetch_or_fault!(tlb.fetch_u8(&mut cur_pc, cpu.compat32), insn_ip),
                    0xD0 | 0xD1 => 1,
                    _ => cpu.regs[1] as u8,
                };
                let count = (count_raw & (if sz == 8 { 63 } else { 31 })) as u32;
                if count > 0 {
                    let mask = size_mask(sz);
                    let bits = (sz * 8) as u32;
                    let v = read_or_fault!(read_rm(cpu, &mut tlb, rm, cur_pc, sz), insn_ip) & mask;
                    let res = match sh_op & 7 {
                        0 => ((v << count) | (v >> (bits - count))) & mask, // ROL
                        1 => ((v >> count) | (v << (bits - count))) & mask, // ROR
                        4 | 6 => (v << count) & mask,                       // SHL
                        5 => v >> count,                                    // SHR
                        7 => ((sign_extend_sized(v, sz) >> count) as u64) & mask, // SAR
                        _ => v,
                    };
                    if (sh_op & 7) >= 4 {
                        update_zs_pf(&mut cpu.rflags, res, sz);
                    }
                    write_or_fault!(write_rm(cpu, &mut tlb, rm, cur_pc, res, sz), insn_ip);
                }
            }
            // Unary / MUL / DIV group 3 (0xF6, 0xF7)
            0xF6 | 0xF7 => {
                let sz = if opcode == 0xF6 { 1 } else { op_size };
                let (sub_op, rm) = fetch_or_fault!(decode_modrm(cpu, &mut tlb, &mut cur_pc, p_67, rex), insn_ip);
                match sub_op & 7 {
                    0 | 1 => {
                        let imm: u64 = match sz {
                            1 => fetch_or_fault!(tlb.fetch_u8(&mut cur_pc, cpu.compat32), insn_ip) as u64,
                            2 => fetch_or_fault!(tlb.fetch_u16(&mut cur_pc, cpu.compat32), insn_ip) as u64,
                            _ => ((fetch_or_fault!(tlb.fetch_u32(&mut cur_pc, cpu.compat32), insn_ip) as i32) as i64) as u64,
                        };
                        let lhs = read_or_fault!(read_rm(cpu, &mut tlb, rm, cur_pc, sz), insn_ip);
                        let _ = eval_alu(&mut cpu.rflags, 4, lhs, imm, sz);
                    }
                    2 => {
                        let v = read_or_fault!(read_rm(cpu, &mut tlb, rm, cur_pc, sz), insn_ip);
                        write_or_fault!(write_rm(cpu, &mut tlb, rm, cur_pc, (!v) & size_mask(sz), sz), insn_ip);
                    }
                    3 => {
                        let v = read_or_fault!(read_rm(cpu, &mut tlb, rm, cur_pc, sz), insn_ip);
                        let res = eval_alu(&mut cpu.rflags, 5, 0, v, sz);
                        write_or_fault!(write_rm(cpu, &mut tlb, rm, cur_pc, res, sz), insn_ip);
                    }
                    4 => {
                        let rhs = read_or_fault!(read_rm(cpu, &mut tlb, rm, cur_pc, sz), insn_ip) as u128;
                        let lhs = cpu.read_gpr(0, sz, has_rex) as u128;
                        let prod = lhs.wrapping_mul(rhs);
                        if sz == 1 {
                            cpu.write_gpr(0, prod as u64, 2, has_rex);
                        } else {
                            let bits = sz * 8;
                            cpu.write_gpr(0, prod as u64, sz, has_rex);
                            cpu.write_gpr(2, (prod >> bits) as u64, sz, has_rex);
                        }
                    }
                    5 => {
                        let rhs = sign_extend_sized(read_or_fault!(read_rm(cpu, &mut tlb, rm, cur_pc, sz), insn_ip), sz) as i128;
                        let lhs = sign_extend_sized(cpu.read_gpr(0, sz, has_rex), sz) as i128;
                        let prod = lhs.wrapping_mul(rhs);
                        if sz == 1 {
                            cpu.write_gpr(0, prod as u64, 2, has_rex);
                        } else {
                            let bits = sz * 8;
                            cpu.write_gpr(0, prod as u64, sz, has_rex);
                            cpu.write_gpr(2, (prod >> bits) as u64, sz, has_rex);
                        }
                    }
                    6 => {
                        let div = read_or_fault!(read_rm(cpu, &mut tlb, rm, cur_pc, sz), insn_ip) as u128;
                        if div == 0 {
                            return UserRunOutcome::Faulted {
                                reason: TrapReason::IllegalInstruction,
                                access: FaultAccessKind::Execute,
                                fault_vaddr: insn_ip,
                                ip: insn_ip,
                            };
                        }
                        if sz == 1 {
                            let num = cpu.read_gpr(0, 2, has_rex) as u128;
                            let q = (num / div) as u64;
                            let r = (num % div) as u64;
                            cpu.write_gpr(0, (q & 0xFF) | ((r & 0xFF) << 8), 2, has_rex);
                        } else {
                            let bits = sz * 8;
                            let num = (cpu.read_gpr(0, sz, has_rex) as u128)
                                | ((cpu.read_gpr(2, sz, has_rex) as u128) << bits);
                            cpu.write_gpr(0, (num / div) as u64, sz, has_rex);
                            cpu.write_gpr(2, (num % div) as u64, sz, has_rex);
                        }
                    }
                    _ => {
                        let div = sign_extend_sized(read_or_fault!(read_rm(cpu, &mut tlb, rm, cur_pc, sz), insn_ip), sz) as i128;
                        if div == 0 {
                            return UserRunOutcome::Faulted {
                                reason: TrapReason::IllegalInstruction,
                                access: FaultAccessKind::Execute,
                                fault_vaddr: insn_ip,
                                ip: insn_ip,
                            };
                        }
                        if sz == 1 {
                            let num = (cpu.read_gpr(0, 2, has_rex) as u16 as i16) as i128;
                            let q = (num / div) as u64;
                            let r = (num % div) as u64;
                            cpu.write_gpr(0, (q & 0xFF) | ((r & 0xFF) << 8), 2, has_rex);
                        } else {
                            let bits = sz * 8;
                            let lo = cpu.read_gpr(0, sz, has_rex) as u128;
                            let hi = sign_extend_sized(cpu.read_gpr(2, sz, has_rex), sz) as i128;
                            let num = (hi << bits) | (lo as i128);
                            cpu.write_gpr(0, (num / div) as u64, sz, has_rex);
                            cpu.write_gpr(2, (num % div) as u64, sz, has_rex);
                        }
                    }
                }
            }
            // IMUL r, r/m, imm32/imm8
            0x69 | 0x6B => {
                let (reg, rm) = fetch_or_fault!(decode_modrm(cpu, &mut tlb, &mut cur_pc, p_67, rex), insn_ip);
                let imm: i64 = if opcode == 0x6B {
                    (fetch_or_fault!(tlb.fetch_u8(&mut cur_pc, cpu.compat32), insn_ip) as i8) as i64
                } else if op_size == 2 {
                    (fetch_or_fault!(tlb.fetch_u16(&mut cur_pc, cpu.compat32), insn_ip) as i16) as i64
                } else {
                    (fetch_or_fault!(tlb.fetch_u32(&mut cur_pc, cpu.compat32), insn_ip) as i32) as i64
                };
                let lhs = sign_extend_sized(read_or_fault!(read_rm(cpu, &mut tlb, rm, cur_pc, op_size), insn_ip), op_size);
                cpu.write_gpr(reg, lhs.wrapping_mul(imm) as u64, op_size, has_rex);
            }
            // String STOSB / STOSD / STOSQ & MOVSB / MOVSD / MOVSQ (with REP)
            0xAA | 0xAB | 0xA4 | 0xA5 => {
                let elem_sz = if (opcode & 1) == 0 { 1 } else { op_size };
                let addr_mask = if cpu.compat32 || p_67 { 0xFFFF_FFFFu64 } else { u64::MAX };
                let step: i64 = if (cpu.rflags & DF_BIT) != 0 {
                    -(elem_sz as i64)
                } else {
                    elem_sz as i64
                };
                let mut reps = if p_rep {
                    cpu.regs[1] & addr_mask
                } else {
                    1
                };
                let mut batch = 0u32;
                while reps > 0 {
                    let rdi = cpu.regs[7] & addr_mask;
                    if opcode == 0xAA || opcode == 0xAB {
                        let v = cpu.read_gpr(0, elem_sz, has_rex);
                        write_or_fault!(tlb.store_sized(rdi, v, elem_sz), insn_ip);
                    } else {
                        let rsi = cpu.regs[6] & addr_mask;
                        let v = read_or_fault!(tlb.load_sized(rsi, elem_sz), insn_ip);
                        write_or_fault!(tlb.store_sized(rdi, v, elem_sz), insn_ip);
                        cpu.regs[6] = rsi.wrapping_add(step as u64) & addr_mask;
                    }
                    cpu.regs[7] = rdi.wrapping_add(step as u64) & addr_mask;
                    reps -= 1;
                    if p_rep {
                        cpu.regs[1] = reps;
                    }
                    batch += 1;
                    if p_rep && batch >= 4096 && reps > 0 {
                        // 分段執行超大 REP 以維持時間片預算準確度
                        cur_pc = insn_ip;
                        break;
                    }
                }
            }
            // LEAVE
            0xC9 => {
                cpu.regs[4] = if cpu.compat32 {
                    cpu.regs[5] & 0xFFFF_FFFF
                } else {
                    cpu.regs[5]
                };
                let bp = read_or_fault!(pop_stack(cpu, &mut tlb, stack_size), insn_ip);
                cpu.write_gpr(5, bp, stack_size, has_rex);
            }
            // RET / RET imm16
            0xC3 | 0xC2 => {
                let pop_extra = if opcode == 0xC2 {
                    fetch_or_fault!(tlb.fetch_u16(&mut cur_pc, cpu.compat32), insn_ip) as u64
                } else {
                    0
                };
                let target = read_or_fault!(pop_stack(cpu, &mut tlb, stack_size), insn_ip);
                if pop_extra != 0 {
                    cpu.regs[4] = if cpu.compat32 {
                        cpu.regs[4].wrapping_add(pop_extra) & 0xFFFF_FFFF
                    } else {
                        cpu.regs[4].wrapping_add(pop_extra)
                    };
                }
                cur_pc = if cpu.compat32 { target & 0xFFFF_FFFF } else { target };
            }
            // CALL rel32
            0xE8 => {
                let rel = (fetch_or_fault!(tlb.fetch_u32(&mut cur_pc, cpu.compat32), insn_ip) as i32) as i64;
                write_or_fault!(push_stack(cpu, &mut tlb, cur_pc, stack_size), insn_ip);
                cur_pc = cur_pc.wrapping_add(rel as u64);
                if cpu.compat32 {
                    cur_pc &= 0xFFFF_FFFF;
                }
            }
            // JMP rel32 / JMP rel8
            0xE9 | 0xEB => {
                let rel: i64 = if opcode == 0xEB {
                    (fetch_or_fault!(tlb.fetch_u8(&mut cur_pc, cpu.compat32), insn_ip) as i8) as i64
                } else {
                    (fetch_or_fault!(tlb.fetch_u32(&mut cur_pc, cpu.compat32), insn_ip) as i32) as i64
                };
                cur_pc = cur_pc.wrapping_add(rel as u64);
                if cpu.compat32 {
                    cur_pc &= 0xFFFF_FFFF;
                }
            }
            // Jcc rel8
            0x70..=0x7F => {
                let rel = (fetch_or_fault!(tlb.fetch_u8(&mut cur_pc, cpu.compat32), insn_ip) as i8) as i64;
                if check_cc(cpu.rflags, opcode - 0x70) {
                    cur_pc = cur_pc.wrapping_add(rel as u64);
                    if cpu.compat32 {
                        cur_pc &= 0xFFFF_FFFF;
                    }
                }
            }
            // Group 4/5 (0xFE, 0xFF: INC, DEC, CALL r/m, JMP r/m, PUSH r/m)
            0xFE | 0xFF => {
                let (sub_op, rm) = fetch_or_fault!(decode_modrm(cpu, &mut tlb, &mut cur_pc, p_67, rex), insn_ip);
                match (opcode, sub_op & 7) {
                    (_, 0) | (_, 1) => {
                        let sz = if opcode == 0xFE { 1 } else { op_size };
                        let saved_cf = cpu.rflags & CF_BIT;
                        let old = read_or_fault!(read_rm(cpu, &mut tlb, rm, cur_pc, sz), insn_ip);
                        let res = eval_alu(
                            &mut cpu.rflags,
                            if (sub_op & 7) == 1 { 5 } else { 0 },
                            old,
                            1,
                            sz,
                        );
                        cpu.rflags = (cpu.rflags & !CF_BIT) | saved_cf;
                        write_or_fault!(write_rm(cpu, &mut tlb, rm, cur_pc, res, sz), insn_ip);
                    }
                    (0xFF, 2) => {
                        // CALL r/m (Long64 預設 64-bit 運算元，無需 REX.W)
                        let br_sz = if cpu.compat32 { 4 } else { 8 };
                        let target = read_or_fault!(read_rm(cpu, &mut tlb, rm, cur_pc, br_sz), insn_ip);
                        write_or_fault!(push_stack(cpu, &mut tlb, cur_pc, br_sz), insn_ip);
                        cur_pc = if cpu.compat32 { target & 0xFFFF_FFFF } else { target };
                    }
                    (0xFF, 4) => {
                        // JMP r/m
                        let br_sz = if cpu.compat32 { 4 } else { 8 };
                        let target = read_or_fault!(read_rm(cpu, &mut tlb, rm, cur_pc, br_sz), insn_ip);
                        cur_pc = if cpu.compat32 { target & 0xFFFF_FFFF } else { target };
                    }
                    (0xFF, 6) => {
                        let v = read_or_fault!(read_rm(cpu, &mut tlb, rm, cur_pc, stack_size), insn_ip);
                        write_or_fault!(push_stack(cpu, &mut tlb, v, stack_size), insn_ip);
                    }
                    _ => {
                        return UserRunOutcome::Faulted {
                            reason: TrapReason::IllegalInstruction,
                            access: FaultAccessKind::Execute,
                            fault_vaddr: insn_ip,
                            ip: insn_ip,
                        };
                    }
                }
            }
            // INT3 (0xCC)
            0xCC => {
                cpu.rip = cur_pc;
                return UserRunOutcome::Faulted {
                    reason: TrapReason::Breakpoint,
                    access: FaultAccessKind::Execute,
                    fault_vaddr: insn_ip,
                    ip: insn_ip,
                };
            }
            // INT imm8 (0xCD)：支援 Liberate x86_64 原生 int 0x80 與受控 Socket ABI (nr >= 17)
            0xCD => {
                let vec_no = fetch_or_fault!(tlb.fetch_u8(&mut cur_pc, cpu.compat32), insn_ip);
                cpu.rip = cur_pc;
                if vec_no != 0x80 {
                    return UserRunOutcome::Faulted {
                        reason: TrapReason::IllegalInstruction,
                        access: FaultAccessKind::Execute,
                        fault_vaddr: insn_ip,
                        ip: insn_ip,
                    };
                }
                if cpu.compat32 {
                    let nr = cpu.regs[0] & 0xFFFF_FFFF;
                    let args = [
                        cpu.regs[3] & 0xFFFF_FFFF,
                        cpu.regs[1] & 0xFFFF_FFFF,
                        cpu.regs[2] & 0xFFFF_FFFF,
                        cpu.regs[6] & 0xFFFF_FFFF,
                        cpu.regs[7] & 0xFFFF_FFFF,
                        cpu.regs[5] & 0xFFFF_FFFF,
                    ];
                    let mem_view = X86LinuxMemView::<H, S> {
                        space,
                        _hal: core::marker::PhantomData,
                    };
                    let outcome = dispatch_linux_syscall_with_net(
                        linux_ctx, cspace, 4, nr, args, host_tick, &mem_view, vfs, net,
                    );
                    if linux_ctx.take_vm_tlb_dirty() {
                        tlb.flush();
                    }
                    match outcome {
                        LinuxSyscallOutcome::Continue(ret) => {
                            cpu.regs[0] = (ret as u32) as u64;
                            continue;
                        }
                        LinuxSyscallOutcome::Yielded(ret) => {
                            cpu.regs[0] = (ret as u32) as u64;
                            return UserRunOutcome::Yielded;
                        }
                        LinuxSyscallOutcome::Exited(code) => {
                            return UserRunOutcome::Exited(code);
                        }
                    }
                } else {
                    let nr = cpu.regs[0];
                    let args = [
                        cpu.regs[7],
                        cpu.regs[6],
                        cpu.regs[2],
                        cpu.regs[10],
                        cpu.regs[8],
                        cpu.regs[9],
                    ];
                    let use_linux = match abi_mode {
                        SyscallAbiMode::LiberateNative => nr >= 17,
                        SyscallAbiMode::StrictLinuxPosix => true,
                        SyscallAbiMode::HybridLinux => {
                            nr >= 17 || matches!(nr, 0 | 1 | 2 | 3 | 5 | 8 | 9 | 10 | 11 | 12 | 16)
                        }
                    };
                    if use_linux {
                        let mem_view = X86LinuxMemView::<H, S> {
                            space,
                            _hal: core::marker::PhantomData,
                        };
                        let outcome = dispatch_linux_syscall_with_net(
                            linux_ctx, cspace, 1, nr, args, host_tick, &mem_view, vfs, net,
                        );
                        if linux_ctx.take_vm_tlb_dirty() {
                            tlb.flush();
                        }
                        match outcome {
                            LinuxSyscallOutcome::Continue(ret) => {
                                cpu.regs[0] = ret as u64;
                                continue;
                            }
                            LinuxSyscallOutcome::Yielded(ret) => {
                                cpu.regs[0] = ret as u64;
                                return UserRunOutcome::Yielded;
                            }
                            LinuxSyscallOutcome::Exited(code) => {
                                return UserRunOutcome::Exited(code);
                            }
                        }
                    } else {
                        match SyscallId::from_raw(nr) {
                            Some(SyscallId::Yield) => {
                                cpu.regs[0] = 0;
                                return UserRunOutcome::Yielded;
                            }
                            Some(SyscallId::ThreadExit) => {
                                return UserRunOutcome::Exited(args[0] as i64);
                            }
                            Some(SyscallId::CapInspect) => {
                                cpu.regs[0] = match args[0] {
                                    USER_ABI_INSPECT_HEAP_BASE => USER_ABI_HEAP_VADDR,
                                    USER_ABI_INSPECT_HEAP_SIZE => USER_ABI_HEAP_SIZE,
                                    USER_ABI_INSPECT_STACK_TOP => cpu.stack_top,
                                    USER_ABI_INSPECT_MAILBOX_BASE => USER_ABI_MAILBOX_VADDR,
                                    USER_ABI_INSPECT_CANVAS_BASE => USER_ABI_CANVAS_VADDR,
                                    _ => 0,
                                };
                                continue;
                            }
                            Some(SyscallId::DebugPing) => {
                                cpu.regs[0] = args[1].wrapping_add(0x15B);
                                continue;
                            }
                            _ => {
                                cpu.regs[0] = 0;
                                continue;
                            }
                        }
                    }
                }
            }
            // Two-byte 0x0F opcodes
            0x0F => {
                let op2 = fetch_or_fault!(tlb.fetch_u8(&mut cur_pc, cpu.compat32), insn_ip);
                match op2 {
                    // SYSCALL (0F 05): rax=nr, args=[rdi, rsi, rdx, r10, r8, r9]
                    0x05 => {
                        let nr = cpu.regs[0];
                        let args = [
                            cpu.regs[7],
                            cpu.regs[6],
                            cpu.regs[2],
                            cpu.regs[10],
                            cpu.regs[8],
                            cpu.regs[9],
                        ];
                        cpu.rip = cur_pc;
                        let use_linux = match abi_mode {
                            SyscallAbiMode::LiberateNative => nr >= 17,
                            SyscallAbiMode::StrictLinuxPosix => true,
                            SyscallAbiMode::HybridLinux => {
                                nr >= 17
                                    || matches!(nr, 0 | 1 | 2 | 3 | 5 | 8 | 9 | 10 | 11 | 12 | 16)
                            }
                        };
                        if use_linux {
                            let mem_view = X86LinuxMemView::<H, S> {
                                space,
                                _hal: core::marker::PhantomData,
                            };
                            let outcome = dispatch_linux_syscall_with_net(
                                linux_ctx, cspace, 1, nr, args, host_tick, &mem_view, vfs, net,
                            );
                            if linux_ctx.take_vm_tlb_dirty() {
                                tlb.flush();
                            }
                            match outcome {
                                LinuxSyscallOutcome::Continue(ret) => {
                                    cpu.regs[0] = ret as u64;
                                    continue;
                                }
                                LinuxSyscallOutcome::Yielded(ret) => {
                                    cpu.regs[0] = ret as u64;
                                    return UserRunOutcome::Yielded;
                                }
                                LinuxSyscallOutcome::Exited(code) => {
                                    return UserRunOutcome::Exited(code);
                                }
                            }
                        } else {
                            match SyscallId::from_raw(nr) {
                                Some(SyscallId::Yield) => {
                                    cpu.regs[0] = 0;
                                    return UserRunOutcome::Yielded;
                                }
                                Some(SyscallId::ThreadExit) => {
                                    return UserRunOutcome::Exited(args[0] as i64);
                                }
                                Some(SyscallId::CapInspect) => {
                                    cpu.regs[0] = match args[0] {
                                        USER_ABI_INSPECT_HEAP_BASE => USER_ABI_HEAP_VADDR,
                                        USER_ABI_INSPECT_HEAP_SIZE => USER_ABI_HEAP_SIZE,
                                        USER_ABI_INSPECT_STACK_TOP => cpu.stack_top,
                                        USER_ABI_INSPECT_MAILBOX_BASE => USER_ABI_MAILBOX_VADDR,
                                        USER_ABI_INSPECT_CANVAS_BASE => USER_ABI_CANVAS_VADDR,
                                        _ => 0,
                                    };
                                    continue;
                                }
                                Some(SyscallId::DebugPing) => {
                                    cpu.regs[0] = args[1].wrapping_add(0x15B);
                                    continue;
                                }
                                _ => {
                                    cpu.regs[0] = 0;
                                    continue;
                                }
                            }
                        }
                    }
                    // Multi-byte NOP (0F 1F /0)
                    0x1F => {
                        let _ = fetch_or_fault!(decode_modrm(cpu, &mut tlb, &mut cur_pc, p_67, rex), insn_ip);
                    }
                    // CMOVcc
                    0x40..=0x4F => {
                        let (reg, rm) = fetch_or_fault!(decode_modrm(cpu, &mut tlb, &mut cur_pc, p_67, rex), insn_ip);
                        let v = read_or_fault!(read_rm(cpu, &mut tlb, rm, cur_pc, op_size), insn_ip);
                        if check_cc(cpu.rflags, op2 - 0x40) {
                            cpu.write_gpr(reg, v, op_size, has_rex);
                        } else if op_size == 4 && !cpu.compat32 {
                            let cur_v = cpu.read_gpr(reg, 4, has_rex);
                            cpu.write_gpr(reg, cur_v, 4, has_rex);
                        }
                    }
                    // Jcc rel32
                    0x80..=0x8F => {
                        let rel = (fetch_or_fault!(tlb.fetch_u32(&mut cur_pc, cpu.compat32), insn_ip) as i32) as i64;
                        if check_cc(cpu.rflags, op2 - 0x80) {
                            cur_pc = cur_pc.wrapping_add(rel as u64);
                            if cpu.compat32 {
                                cur_pc &= 0xFFFF_FFFF;
                            }
                        }
                    }
                    // SETcc r/m8
                    0x90..=0x9F => {
                        let (_, rm) = fetch_or_fault!(decode_modrm(cpu, &mut tlb, &mut cur_pc, p_67, rex), insn_ip);
                        let v = if check_cc(cpu.rflags, op2 - 0x90) { 1u64 } else { 0u64 };
                        write_or_fault!(write_rm(cpu, &mut tlb, rm, cur_pc, v, 1), insn_ip);
                    }
                    // IMUL r, r/m
                    0xAF => {
                        let (reg, rm) = fetch_or_fault!(decode_modrm(cpu, &mut tlb, &mut cur_pc, p_67, rex), insn_ip);
                        let a = sign_extend_sized(cpu.read_gpr(reg, op_size, has_rex), op_size);
                        let b = sign_extend_sized(read_or_fault!(read_rm(cpu, &mut tlb, rm, cur_pc, op_size), insn_ip), op_size);
                        cpu.write_gpr(reg, a.wrapping_mul(b) as u64, op_size, has_rex);
                    }
                    // MOVZX (0F B6 / 0F B7) & MOVSX (0F BE / 0F BF)
                    0xB6 | 0xB7 | 0xBE | 0xBF => {
                        let src_sz = if (op2 & 1) == 0 { 1 } else { 2 };
                        let (reg, rm) = fetch_or_fault!(decode_modrm(cpu, &mut tlb, &mut cur_pc, p_67, rex), insn_ip);
                        let raw = read_or_fault!(read_rm(cpu, &mut tlb, rm, cur_pc, src_sz), insn_ip);
                        let ext = if op2 >= 0xBE {
                            sign_extend_sized(raw, src_sz) as u64
                        } else {
                            raw
                        };
                        cpu.write_gpr(reg, ext, op_size, has_rex);
                    }
                    _ => {
                        return UserRunOutcome::Faulted {
                            reason: TrapReason::IllegalInstruction,
                            access: FaultAccessKind::Execute,
                            fault_vaddr: insn_ip,
                            ip: insn_ip,
                        };
                    }
                }
            }
            _ => {
                return UserRunOutcome::Faulted {
                    reason: TrapReason::IllegalInstruction,
                    access: FaultAccessKind::Execute,
                    fault_vaddr: insn_ip,
                    ip: insn_ip,
                };
            }
        }

        if cur_pc == insn_ip {
            // 原地死迴圈 (jmp $) 立即搶佔防阻塞桌面
            return UserRunOutcome::Preempted;
        }
        cpu.rip = cur_pc;
    }

    UserRunOutcome::Preempted
}
