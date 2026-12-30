//! 階段 16C-1：多架構 Linux Syscall 人格層翻譯與 Per-Process Capability FD 表（`#![forbid(unsafe_code)]`）

extern crate alloc;

use abi::ipc_proto::{
    LinuxDistroFlavor, USER_ABI_HEAP_SIZE, USER_ABI_HEAP_VADDR, USER_WIN_CANVAS_HEIGHT,
    USER_WIN_CANVAS_WIDTH,
};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::cspace::{CSpace, CapHandle, CapRights, NetProtoMask};
use crate::net_sup::{
    NetServiceError, NetTcpConn, NetTcpConnectOutcome, NetTcpPollStatus, NetTcpRecvOutcome,
};

pub const LINUX_EPERM: i64 = -1;
pub const LINUX_ENOENT: i64 = -2;
pub const LINUX_EBADF: i64 = -9;
pub const LINUX_ENOMEM: i64 = -12;
pub const LINUX_EACCES: i64 = -13;
pub const LINUX_EFAULT: i64 = -14;
pub const LINUX_EINVAL: i64 = -22;
pub const LINUX_EMFILE: i64 = -24;
pub const LINUX_ENAMETOOLONG: i64 = -36;
pub const LINUX_ENOSYS: i64 = -38;
pub const LINUX_EINTR: i64 = -4;
pub const LINUX_EIO: i64 = -5;
pub const LINUX_EAGAIN: i64 = -11;
pub const LINUX_EWOULDBLOCK: i64 = -11;
pub const LINUX_ESPIPE: i64 = -29;
pub const LINUX_EPIPE: i64 = -32;
pub const LINUX_ENOTSOCK: i64 = -88;
pub const LINUX_EDESTADDRREQ: i64 = -89;
pub const LINUX_EMSGSIZE: i64 = -90;
pub const LINUX_EPROTONOSUPPORT: i64 = -93;
pub const LINUX_EOPNOTSUPP: i64 = -95;
pub const LINUX_EAFNOSUPPORT: i64 = -97;
pub const LINUX_ENETDOWN: i64 = -100;
pub const LINUX_ENETUNREACH: i64 = -101;
pub const LINUX_ECONNRESET: i64 = -104;
pub const LINUX_ENOBUFS: i64 = -105;
pub const LINUX_EISCONN: i64 = -106;
pub const LINUX_ENOTCONN: i64 = -107;
pub const LINUX_ETIMEDOUT: i64 = -110;
pub const LINUX_ECONNREFUSED: i64 = -111;
pub const LINUX_EHOSTUNREACH: i64 = -113;
pub const LINUX_EALREADY: i64 = -114;
pub const LINUX_EINPROGRESS: i64 = -115;
pub const LINUX_EEXIST: i64 = -17;

pub const PROT_NONE: u64 = 0x0;
pub const PROT_READ: u64 = 0x1;
pub const PROT_WRITE: u64 = 0x2;
pub const PROT_EXEC: u64 = 0x4;

pub const MAP_SHARED: u64 = 0x01;
pub const MAP_PRIVATE: u64 = 0x02;
pub const MAP_FIXED: u64 = 0x10;
pub const MAP_ANONYMOUS: u64 = 0x20;
pub const MAP_FIXED_NOREPLACE: u64 = 0x10_0000;

/// 低區 ELF 沙盒之動態 `brk` 上限（保留 `0x00FF_0000` Win32 Thunk 區間）與動態 `mmap` 起點
pub const DYN_LOW_BRK_MAX_VADDR: u64 = 0x0000_0000_00FE_0000;
pub const DYN_DEFAULT_MMAP_BASE: u64 = 0x0000_0000_0200_0000;

pub const O_NONBLOCK: u64 = 0o4000;
pub const O_CLOEXEC: u64 = 0o2000000;

pub const AF_INET: u64 = 2;
pub const SOCK_STREAM: u64 = 1;
pub const SOCK_DGRAM: u64 = 2;
pub const SOCK_TYPE_MASK: u64 = 0xF;
pub const SOCK_NONBLOCK: u64 = 0o4000;
pub const SOCK_CLOEXEC: u64 = 0o2000000;

pub const IPPROTO_IP: u64 = 0;
pub const IPPROTO_TCP: u64 = 6;
pub const IPPROTO_UDP: u64 = 17;

pub const SOL_SOCKET: u64 = 1;
pub const SO_REUSEADDR: u64 = 2;
pub const SO_TYPE: u64 = 3;
pub const SO_ERROR: u64 = 4;
pub const SO_SNDBUF: u64 = 7;
pub const SO_RCVBUF: u64 = 8;
pub const SO_KEEPALIVE: u64 = 9;
pub const TCP_NODELAY: u64 = 1;

pub const MSG_DONTWAIT: u64 = 0x40;
pub const MSG_NOSIGNAL: u64 = 0x4000;

pub const F_DUPFD: u64 = 0;
pub const F_GETFD: u64 = 1;
pub const F_SETFD: u64 = 2;
pub const F_GETFL: u64 = 3;
pub const F_SETFL: u64 = 4;
pub const F_DUPFD_CLOEXEC: u64 = 1030;
pub const FD_CLOEXEC: u64 = 1;
pub const FIONBIO: u64 = 0x5421;

pub const POLLIN: u16 = 0x0001;
pub const POLLOUT: u16 = 0x0004;
pub const POLLERR: u16 = 0x0008;
pub const POLLHUP: u16 = 0x0010;
pub const POLLNVAL: u16 = 0x0020;
pub const POLLRDHUP: u16 = 0x2000;

pub const AT_FDCWD: i64 = -100;
pub const O_ACCMODE: u64 = 0x3;
pub const O_RDONLY: u64 = 0x0;
pub const O_WRONLY: u64 = 0x1;
pub const O_RDWR: u64 = 0x2;
pub const O_CREAT: u64 = 0x40;
pub const O_TRUNC: u64 = 0x200;
pub const O_APPEND: u64 = 0x400;

pub const SEEK_SET: u64 = 0;
pub const SEEK_CUR: u64 = 1;
pub const SEEK_END: u64 = 2;

pub const MAX_PROCESS_FDS: usize = 1024;
pub const MAX_LINUX_PATH_LEN: usize = 1024;
pub const MAX_LINUX_FILE_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_CONSOLE_RING_BYTES: usize = 65_536;

/// 沙盒行程系統呼叫分流模式（確保既有的 Liberate 原生程式與真實 Linux ABI 程式零衝突）
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SyscallAbiMode {
    /// 純 Liberate 原生 ABI（`Yield=0, ThreadExit=2, CapInspect=6, DebugPing=16`）
    LiberateNative,
    /// 混合 Linux 視窗模式：x86_64 `syscall (0F 05)` 走 Linux ABI、`int 0x80` 保留原生；
    /// AArch64/RISC-V `nr >= 17` 走 `asm-generic` Linux ABI、`nr <= 16` 保留原生
    HybridLinux,
    /// 嚴格純 Linux POSIX ABI（所有系統呼叫一律交由 Linux 人格層翻譯）
    StrictLinuxPosix,
}

/// 跨三架構統一之標準化 Linux 系統呼叫操作
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LinuxSyscallOp {
    Read,
    Write,
    Open,
    Close,
    CloseRange,
    Fstat,
    Lseek,
    Brk,
    Mmap,
    Munmap,
    Mprotect,
    Writev,
    Fcntl,
    Ioctl,
    Poll,
    Ppoll,
    Socket,
    Connect,
    SendTo,
    RecvFrom,
    Shutdown,
    Bind,
    Listen,
    GetSockName,
    GetPeerName,
    SetSockOpt,
    GetSockOpt,
    SocketCall,
    SchedYield,
    GetPid,
    GetUid,
    GetEuid,
    GetGid,
    GetEgid,
    Uname,
    GetCwd,
    ClockGetTime,
    OpenAt,
    NewFstatAt,
    GetRandom,
    SetTidAddress,
    ArchPrctl,
    Exit,
    ExitGroup,
    Unknown(u64),
}

/// 依處理器架構解碼 Linux 系統呼叫號（1=x86_64, 2=aarch64, 3=riscv64, 4=x86_32, 6=riscv32, 9=loongarch64, 10=s390x）
pub const fn decode_linux_syscall(arch_id: u8, nr: u64) -> LinuxSyscallOp {
    match arch_id {
        // x86_64 Linux ABI (arch/x86/entry/syscalls/syscall_64.tbl)
        1 => match nr {
            0 => LinuxSyscallOp::Read,
            1 => LinuxSyscallOp::Write,
            2 => LinuxSyscallOp::Open,
            3 => LinuxSyscallOp::Close,
            5 => LinuxSyscallOp::Fstat,
            7 => LinuxSyscallOp::Poll,
            8 => LinuxSyscallOp::Lseek,
            9 => LinuxSyscallOp::Mmap,
            10 => LinuxSyscallOp::Mprotect,
            11 => LinuxSyscallOp::Munmap,
            12 => LinuxSyscallOp::Brk,
            16 => LinuxSyscallOp::Ioctl,
            20 => LinuxSyscallOp::Writev,
            24 => LinuxSyscallOp::SchedYield,
            39 => LinuxSyscallOp::GetPid,
            41 => LinuxSyscallOp::Socket,
            42 => LinuxSyscallOp::Connect,
            44 => LinuxSyscallOp::SendTo,
            45 => LinuxSyscallOp::RecvFrom,
            48 => LinuxSyscallOp::Shutdown,
            49 => LinuxSyscallOp::Bind,
            50 => LinuxSyscallOp::Listen,
            51 => LinuxSyscallOp::GetSockName,
            52 => LinuxSyscallOp::GetPeerName,
            54 => LinuxSyscallOp::SetSockOpt,
            55 => LinuxSyscallOp::GetSockOpt,
            60 => LinuxSyscallOp::Exit,
            63 => LinuxSyscallOp::Uname,
            72 => LinuxSyscallOp::Fcntl,
            79 => LinuxSyscallOp::GetCwd,
            102 => LinuxSyscallOp::GetUid,
            104 => LinuxSyscallOp::GetGid,
            107 => LinuxSyscallOp::GetEuid,
            108 => LinuxSyscallOp::GetEgid,
            158 => LinuxSyscallOp::ArchPrctl,
            218 => LinuxSyscallOp::SetTidAddress,
            228 => LinuxSyscallOp::ClockGetTime,
            231 => LinuxSyscallOp::ExitGroup,
            257 => LinuxSyscallOp::OpenAt,
            262 => LinuxSyscallOp::NewFstatAt,
            271 => LinuxSyscallOp::Ppoll,
            318 => LinuxSyscallOp::GetRandom,
            436 => LinuxSyscallOp::CloseRange,
            _ => LinuxSyscallOp::Unknown(nr),
        },
        // AArch64 (2)、RISC-V 64 (3)、RISC-V 32 (6)、LoongArch64 (9)、s390x (10) 與 Hexagon (15)
        2 | 3 | 6 | 9 | 10 | 15 => match nr {
            17 => LinuxSyscallOp::GetCwd,
            25 => LinuxSyscallOp::Fcntl,
            29 => LinuxSyscallOp::Ioctl,
            55 if arch_id == 10 => LinuxSyscallOp::Fcntl,
            56 => LinuxSyscallOp::OpenAt,
            57 => LinuxSyscallOp::Close,
            62 => LinuxSyscallOp::Lseek,
            63 => LinuxSyscallOp::Read,
            64 => LinuxSyscallOp::Write,
            66 => LinuxSyscallOp::Writev,
            73 => LinuxSyscallOp::Ppoll,
            79 => LinuxSyscallOp::NewFstatAt,
            80 => LinuxSyscallOp::Fstat,
            93 => LinuxSyscallOp::Exit,
            94 => LinuxSyscallOp::ExitGroup,
            96 => LinuxSyscallOp::SetTidAddress,
            102 if arch_id == 10 => LinuxSyscallOp::SocketCall,
            113 | 403 => LinuxSyscallOp::ClockGetTime,
            124 => LinuxSyscallOp::SchedYield,
            160 => LinuxSyscallOp::Uname,
            168 if arch_id == 10 => LinuxSyscallOp::Poll,
            172 => LinuxSyscallOp::GetPid,
            174 => LinuxSyscallOp::GetUid,
            175 => LinuxSyscallOp::GetEuid,
            176 => LinuxSyscallOp::GetGid,
            177 => LinuxSyscallOp::GetEgid,
            198 => LinuxSyscallOp::Socket,
            200 => LinuxSyscallOp::Bind,
            201 => LinuxSyscallOp::Listen,
            203 => LinuxSyscallOp::Connect,
            204 => LinuxSyscallOp::GetSockName,
            205 => LinuxSyscallOp::GetPeerName,
            206 => LinuxSyscallOp::SendTo,
            207 => LinuxSyscallOp::RecvFrom,
            208 => LinuxSyscallOp::SetSockOpt,
            209 => LinuxSyscallOp::GetSockOpt,
            210 => LinuxSyscallOp::Shutdown,
            91 if arch_id == 10 => LinuxSyscallOp::Munmap,
            125 if arch_id == 10 => LinuxSyscallOp::Mprotect,
            214 => LinuxSyscallOp::Brk,
            215 => LinuxSyscallOp::Munmap,
            222 => LinuxSyscallOp::Mmap,
            226 => LinuxSyscallOp::Mprotect,
            278 => LinuxSyscallOp::GetRandom,
            359 if arch_id == 10 => LinuxSyscallOp::Socket,
            361 if arch_id == 10 => LinuxSyscallOp::Bind,
            362 if arch_id == 10 => LinuxSyscallOp::Connect,
            363 if arch_id == 10 => LinuxSyscallOp::Listen,
            365 if arch_id == 10 => LinuxSyscallOp::GetSockOpt,
            366 if arch_id == 10 => LinuxSyscallOp::SetSockOpt,
            367 if arch_id == 10 => LinuxSyscallOp::GetSockName,
            368 if arch_id == 10 => LinuxSyscallOp::GetPeerName,
            369 if arch_id == 10 => LinuxSyscallOp::SendTo,
            371 if arch_id == 10 => LinuxSyscallOp::RecvFrom,
            373 if arch_id == 10 => LinuxSyscallOp::Shutdown,
            414 => LinuxSyscallOp::Ppoll,
            436 => LinuxSyscallOp::CloseRange,
            _ => LinuxSyscallOp::Unknown(nr),
        },
        // 32-bit x86 (4) 傳統 socketcall 與直連 socket ABI
        4 => match nr {
            1 => LinuxSyscallOp::Exit,
            3 => LinuxSyscallOp::Read,
            4 => LinuxSyscallOp::Write,
            6 => LinuxSyscallOp::Close,
            45 => LinuxSyscallOp::Brk,
            54 => LinuxSyscallOp::Ioctl,
            91 => LinuxSyscallOp::Munmap,
            125 => LinuxSyscallOp::Mprotect,
            192 => LinuxSyscallOp::Mmap,
            55 => LinuxSyscallOp::Fcntl,
            102 => LinuxSyscallOp::SocketCall,
            146 => LinuxSyscallOp::Writev,
            168 => LinuxSyscallOp::Poll,
            252 => LinuxSyscallOp::ExitGroup,
            359 => LinuxSyscallOp::Socket,
            362 => LinuxSyscallOp::Connect,
            369 => LinuxSyscallOp::SendTo,
            371 => LinuxSyscallOp::RecvFrom,
            373 => LinuxSyscallOp::Shutdown,
            436 => LinuxSyscallOp::CloseRange,
            _ => LinuxSyscallOp::Unknown(nr),
        },
        _ => LinuxSyscallOp::Unknown(nr),
    }
}

/// 跨頁安全 User-Space 記憶體存取抽象（強制驗證 USER 與 WRITE 頁權限）
pub trait UserMemAccess {
    fn read_user_bytes(&self, vaddr: u64, dst: &mut [u8]) -> Result<(), i64>;
    fn write_user_bytes(&self, vaddr: u64, src: &[u8]) -> Result<(), i64>;

    fn read_user_cstr(&self, vaddr: u64, max_len: usize) -> Result<String, i64> {
        if vaddr == 0 {
            return Err(LINUX_EFAULT);
        }
        let mut out = Vec::new();
        let mut byte = [0u8; 1];
        for i in 0..max_len {
            self.read_user_bytes(vaddr.wrapping_add(i as u64), &mut byte)?;
            if byte[0] == 0 {
                return core::str::from_utf8(&out)
                    .map(String::from)
                    .map_err(|_| LINUX_EINVAL);
            }
            out.push(byte[0]);
        }
        Err(LINUX_ENAMETOOLONG)
    }
}

/// 受 Capability 約束之 VFS 後端抽象（與 LBFS v2 實體磁碟對接）
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SandboxDirEntry {
    pub is_dir: bool,
    pub size_bytes: u64,
    pub name: [u8; 255],
    pub name_len: usize,
}

impl SandboxDirEntry {
    pub fn from_name(is_dir: bool, size_bytes: u64, name_str: &str) -> Self {
        let mut name = [0u8; 255];
        let b = name_str.as_bytes();
        let n = b.len().min(name.len());
        name[..n].copy_from_slice(&b[..n]);
        Self {
            is_dir,
            size_bytes,
            name,
            name_len: n,
        }
    }

    pub fn name_str(&self) -> &str {
        core::str::from_utf8(&self.name[..self.name_len]).unwrap_or("")
    }
}

pub trait SandboxVfsBackend {
    fn vfs_read_file(&mut self, canonical_path: &str) -> Result<Vec<u8>, i64>;
    fn vfs_write_file(&mut self, canonical_path: &str, data: &[u8]) -> Result<(), i64>;
    fn vfs_stat_size(&mut self, canonical_path: &str) -> Result<u64, i64>;

    /// 階段 27A-2c：分塊串流讀取指定區間，回傳 `(實讀位元組數, 檔案總長度)`
    fn vfs_read_file_range(
        &mut self,
        canonical_path: &str,
        offset: usize,
        out: &mut [u8],
    ) -> Result<(usize, u64), i64> {
        let bytes = self.vfs_read_file(canonical_path)?;
        let total = bytes.len();
        if offset >= total || out.is_empty() {
            return Ok((0, total as u64));
        }
        let n = (total - offset).min(out.len());
        out[..n].copy_from_slice(&bytes[offset..offset + n]);
        Ok((n, total as u64))
    }

    /// 階段 27A-2c：分塊串流寫入指定區間，回傳寫入後檔案總長度
    fn vfs_write_file_range(
        &mut self,
        canonical_path: &str,
        offset: usize,
        data: &[u8],
        truncate_at_end: bool,
    ) -> Result<u64, i64> {
        let end_off = offset.checked_add(data.len()).ok_or(LINUX_EINVAL)?;
        if offset == 0 && truncate_at_end {
            self.vfs_write_file(canonical_path, data)?;
            return Ok(data.len() as u64);
        }
        let mut existing = self.vfs_read_file(canonical_path).unwrap_or_default();
        if existing.len() < end_off {
            existing.resize(end_off, 0);
        }
        existing[offset..end_off].copy_from_slice(data);
        if truncate_at_end {
            existing.truncate(end_off);
        }
        self.vfs_write_file(canonical_path, &existing)?;
        Ok(existing.len() as u64)
    }

    fn vfs_list_dir(&mut self, _canonical_path: &str) -> Result<Vec<SandboxDirEntry>, i64> {
        Err(LINUX_ENOSYS)
    }

    fn vfs_stat_meta(&mut self, canonical_path: &str) -> Result<(bool, u64), i64> {
        self.vfs_stat_size(canonical_path).map(|sz| (false, sz))
    }

    fn vfs_mkdir(&mut self, _canonical_path: &str) -> Result<(), i64> {
        Err(LINUX_ENOSYS)
    }

    fn vfs_remove(&mut self, _canonical_path: &str) -> Result<(), i64> {
        Err(LINUX_ENOSYS)
    }

    fn vfs_rename(&mut self, old_canonical: &str, new_canonical: &str) -> Result<(), i64> {
        if old_canonical == new_canonical {
            return Ok(());
        }
        let (is_dir, _) = self.vfs_stat_meta(old_canonical)?;
        if is_dir {
            return Err(LINUX_EINVAL);
        }
        let bytes = self.vfs_read_file(old_canonical)?;
        self.vfs_write_file(new_canonical, &bytes)?;
        self.vfs_remove(old_canonical)?;
        Ok(())
    }
}

/// 無磁碟時之空後端（供純記憶體測試或唯讀階段回退）
pub struct NoopVfsBackend;

impl SandboxVfsBackend for NoopVfsBackend {
    fn vfs_read_file(&mut self, _canonical_path: &str) -> Result<Vec<u8>, i64> {
        Err(LINUX_ENOENT)
    }
    fn vfs_write_file(&mut self, _canonical_path: &str, _data: &[u8]) -> Result<(), i64> {
        Err(LINUX_EACCES)
    }
    fn vfs_stat_size(&mut self, _canonical_path: &str) -> Result<u64, i64> {
        Err(LINUX_ENOENT)
    }
}

/// 沙盒網路後端抽象（將 `linux_abi` 與底層 `ArchHal` / `FrameAllocator` 解耦，預設 Default-Deny）
pub trait SandboxNetBackend {
    fn net_tcp_connect(
        &mut self,
        owner_pid: u32,
        dst_ip: [u8; 4],
        dst_port: u16,
        nonblocking: bool,
    ) -> Result<NetTcpConnectOutcome, NetServiceError>;

    fn net_tcp_send(
        &mut self,
        owner_pid: u32,
        conn: NetTcpConn,
        data: &[u8],
        nonblocking: bool,
    ) -> Result<usize, NetServiceError>;

    fn net_tcp_recv(
        &mut self,
        owner_pid: u32,
        conn: NetTcpConn,
        out_buf: &mut [u8],
        nonblocking: bool,
    ) -> Result<NetTcpRecvOutcome, NetServiceError>;

    fn net_tcp_poll(
        &mut self,
        owner_pid: u32,
        conn: NetTcpConn,
    ) -> Result<NetTcpPollStatus, NetServiceError>;

    fn net_tcp_close(
        &mut self,
        owner_pid: u32,
        conn: NetTcpConn,
        nonblocking: bool,
    ) -> Result<(), NetServiceError>;

    fn net_udp_exchange(
        &mut self,
        owner_pid: u32,
        src_port: u16,
        dst_ip: [u8; 4],
        dst_port: u16,
        payload: &[u8],
        out_buf: &mut [u8],
    ) -> Result<([u8; 4], u16, usize), NetServiceError>;

    fn net_close_owner(&mut self, owner_pid: u32);

    /// 階段 27A-3b-2：按需配置並清零單一 4 KiB 實體頁框，寫入行程獨立頁表 `pt_root`
    fn vm_map_zeroed_page(
        &mut self,
        _pt_root: kernel_hal::PhysAddr,
        _vaddr: u64,
        _perms: crate::vmm::MapPerms,
    ) -> Result<kernel_hal::PhysAddr, i64> {
        Err(LINUX_ENOMEM)
    }

    /// 階段 27A-3b-2：更新已配置動態頁之硬體 PTE 權限（`PROT_NONE` 時卸載葉項但保留頁框）
    fn vm_protect_page(
        &mut self,
        _pt_root: kernel_hal::PhysAddr,
        _vaddr: u64,
        _paddr: kernel_hal::PhysAddr,
        _perms: crate::vmm::MapPerms,
    ) -> Result<(), i64> {
        Err(LINUX_ENOMEM)
    }

    /// 階段 27A-3b-2：自 `pt_root` 卸載動態頁、清零實體框並歸還至 PMM
    fn vm_unmap_and_free_page(
        &mut self,
        _pt_root: kernel_hal::PhysAddr,
        _vaddr: u64,
        _paddr: kernel_hal::PhysAddr,
    ) -> Result<(), i64> {
        Ok(())
    }

    /// 回傳宿主機當前 MMU 模式之最大使用者 VMAR 位址上限
    fn vm_arch_vmar_limit(&self) -> u64 {
        0x0000_003F_FFFF_F000
    }
}

pub fn vm_helper_map_zeroed_page<H: kernel_hal::ArchHal, A: crate::vmm::FrameAllocator>(
    alloc: &mut A,
    pt_root: kernel_hal::PhysAddr,
    vaddr: u64,
    perms: crate::vmm::MapPerms,
) -> Result<kernel_hal::PhysAddr, i64> {
    if pt_root == 0 {
        return Err(LINUX_ENOMEM);
    }
    let pa = alloc.alloc_frame_4k().ok_or(LINUX_ENOMEM)?;
    if H::with_phys_frame_mut(pa, 12, |b| b.fill(0)).is_err() {
        alloc.free_frame_4k(pa);
        return Err(LINUX_ENOMEM);
    }
    let has_access = perms.contains(crate::vmm::MapPerms::READ)
        || perms.contains(crate::vmm::MapPerms::WRITE)
        || perms.contains(crate::vmm::MapPerms::EXEC);
    if has_access && perms.contains(crate::vmm::MapPerms::USER) {
        if crate::vmm::PageTableWalker::map_4k::<H, A>(
            pt_root,
            H::mmu_mode(),
            vaddr,
            pa,
            perms,
            alloc,
        )
        .is_err()
        {
            alloc.free_frame_4k(pa);
            return Err(LINUX_ENOMEM);
        }
    }
    Ok(pa)
}

pub fn vm_helper_protect_page<H: kernel_hal::ArchHal, A: crate::vmm::FrameAllocator>(
    alloc: &mut A,
    pt_root: kernel_hal::PhysAddr,
    vaddr: u64,
    paddr: kernel_hal::PhysAddr,
    perms: crate::vmm::MapPerms,
) -> Result<(), i64> {
    if pt_root == 0 || paddr == 0 {
        return Err(LINUX_EINVAL);
    }
    let has_access = perms.contains(crate::vmm::MapPerms::READ)
        || perms.contains(crate::vmm::MapPerms::WRITE)
        || perms.contains(crate::vmm::MapPerms::EXEC);
    if !has_access || !perms.contains(crate::vmm::MapPerms::USER) {
        let _ = crate::vmm::PageTableWalker::unmap_4k::<H>(pt_root, H::mmu_mode(), vaddr);
        Ok(())
    } else {
        crate::vmm::PageTableWalker::map_4k::<H, A>(
            pt_root,
            H::mmu_mode(),
            vaddr,
            paddr,
            perms,
            alloc,
        )
        .map_err(|_| LINUX_ENOMEM)
    }
}

pub fn vm_helper_unmap_and_free_page<H: kernel_hal::ArchHal, A: crate::vmm::FrameAllocator>(
    alloc: &mut A,
    pt_root: kernel_hal::PhysAddr,
    vaddr: u64,
    paddr: kernel_hal::PhysAddr,
) -> Result<(), i64> {
    if pt_root != 0 {
        let _ = crate::vmm::PageTableWalker::unmap_4k::<H>(pt_root, H::mmu_mode(), vaddr);
    }
    if paddr != 0 {
        let _ = H::with_phys_frame_mut(paddr, 12, |b| b.fill(0));
        alloc.free_frame_4k(paddr);
    }
    Ok(())
}

/// 無網路權限但支援真實 4K 頁框配置／映射／回收之沙盒後端（供純本地執行與測試使用）
pub struct VmOnlyNetBackend<'a, H: kernel_hal::ArchHal, A: crate::vmm::FrameAllocator> {
    pub alloc: &'a mut A,
    _hal: core::marker::PhantomData<H>,
}

impl<'a, H: kernel_hal::ArchHal, A: crate::vmm::FrameAllocator> VmOnlyNetBackend<'a, H, A> {
    pub fn new(alloc: &'a mut A) -> Self {
        Self {
            alloc,
            _hal: core::marker::PhantomData,
        }
    }
}

impl<H: kernel_hal::ArchHal, A: crate::vmm::FrameAllocator> SandboxNetBackend
    for VmOnlyNetBackend<'_, H, A>
{
    fn net_tcp_connect(
        &mut self,
        _owner_pid: u32,
        _dst_ip: [u8; 4],
        _dst_port: u16,
        _nonblocking: bool,
    ) -> Result<NetTcpConnectOutcome, NetServiceError> {
        Err(NetServiceError::PermissionDenied)
    }

    fn net_tcp_send(
        &mut self,
        _owner_pid: u32,
        _conn: NetTcpConn,
        _data: &[u8],
        _nonblocking: bool,
    ) -> Result<usize, NetServiceError> {
        Err(NetServiceError::PermissionDenied)
    }

    fn net_tcp_recv(
        &mut self,
        _owner_pid: u32,
        _conn: NetTcpConn,
        _out_buf: &mut [u8],
        _nonblocking: bool,
    ) -> Result<NetTcpRecvOutcome, NetServiceError> {
        Err(NetServiceError::PermissionDenied)
    }

    fn net_tcp_poll(
        &mut self,
        _owner_pid: u32,
        _conn: NetTcpConn,
    ) -> Result<NetTcpPollStatus, NetServiceError> {
        Err(NetServiceError::PermissionDenied)
    }

    fn net_tcp_close(
        &mut self,
        _owner_pid: u32,
        _conn: NetTcpConn,
        _nonblocking: bool,
    ) -> Result<(), NetServiceError> {
        Err(NetServiceError::PermissionDenied)
    }

    fn net_udp_exchange(
        &mut self,
        _owner_pid: u32,
        _src_port: u16,
        _dst_ip: [u8; 4],
        _dst_port: u16,
        _payload: &[u8],
        _out_buf: &mut [u8],
    ) -> Result<([u8; 4], u16, usize), NetServiceError> {
        Err(NetServiceError::PermissionDenied)
    }

    fn net_close_owner(&mut self, _owner_pid: u32) {}

    fn vm_map_zeroed_page(
        &mut self,
        pt_root: kernel_hal::PhysAddr,
        vaddr: u64,
        perms: crate::vmm::MapPerms,
    ) -> Result<kernel_hal::PhysAddr, i64> {
        vm_helper_map_zeroed_page::<H, A>(self.alloc, pt_root, vaddr, perms)
    }

    fn vm_protect_page(
        &mut self,
        pt_root: kernel_hal::PhysAddr,
        vaddr: u64,
        paddr: kernel_hal::PhysAddr,
        perms: crate::vmm::MapPerms,
    ) -> Result<(), i64> {
        vm_helper_protect_page::<H, A>(self.alloc, pt_root, vaddr, paddr, perms)
    }

    fn vm_unmap_and_free_page(
        &mut self,
        pt_root: kernel_hal::PhysAddr,
        vaddr: u64,
        paddr: kernel_hal::PhysAddr,
    ) -> Result<(), i64> {
        vm_helper_unmap_and_free_page::<H, A>(self.alloc, pt_root, vaddr, paddr)
    }

    fn vm_arch_vmar_limit(&self) -> u64 {
        crate::usermode::user_space_limit_for_mode(H::mmu_mode())
    }
}

pub struct DenyNetBackend;

impl SandboxNetBackend for DenyNetBackend {
    fn net_tcp_connect(
        &mut self,
        _owner_pid: u32,
        _dst_ip: [u8; 4],
        _dst_port: u16,
        _nonblocking: bool,
    ) -> Result<NetTcpConnectOutcome, NetServiceError> {
        Err(NetServiceError::PermissionDenied)
    }

    fn net_tcp_send(
        &mut self,
        _owner_pid: u32,
        _conn: NetTcpConn,
        _data: &[u8],
        _nonblocking: bool,
    ) -> Result<usize, NetServiceError> {
        Err(NetServiceError::PermissionDenied)
    }

    fn net_tcp_recv(
        &mut self,
        _owner_pid: u32,
        _conn: NetTcpConn,
        _out_buf: &mut [u8],
        _nonblocking: bool,
    ) -> Result<NetTcpRecvOutcome, NetServiceError> {
        Err(NetServiceError::PermissionDenied)
    }

    fn net_tcp_poll(
        &mut self,
        _owner_pid: u32,
        _conn: NetTcpConn,
    ) -> Result<NetTcpPollStatus, NetServiceError> {
        Err(NetServiceError::PermissionDenied)
    }

    fn net_tcp_close(
        &mut self,
        _owner_pid: u32,
        _conn: NetTcpConn,
        _nonblocking: bool,
    ) -> Result<(), NetServiceError> {
        Err(NetServiceError::PermissionDenied)
    }

    fn net_udp_exchange(
        &mut self,
        _owner_pid: u32,
        _src_port: u16,
        _dst_ip: [u8; 4],
        _dst_port: u16,
        _payload: &[u8],
        _out_buf: &mut [u8],
    ) -> Result<([u8; 4], u16, usize), NetServiceError> {
        Err(NetServiceError::PermissionDenied)
    }

    fn net_close_owner(&mut self, _owner_pid: u32) {}
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LinuxSocketProto {
    TcpStream,
    UdpDatagram,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LinuxTcpPhase {
    Unconnected,
    Connecting(NetTcpConn),
    Connected(NetTcpConn),
    Closed,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PathAccessClass {
    WritableSandbox,
    VirtualReadOnly,
}

/// 嚴格規範路徑並套用 Capability 目錄沙盒：
/// - 僅允許讀寫 `/home`、`/home/...`、`/tmp`、`/tmp/...`
/// - 僅允許唯讀虛擬系統資訊 `/etc/os-release`、`/etc/hostname`
/// - 嚴禁透過 `..` 穿越至 `/sys`、`/apps/bin`、`/apps/pkgs` 等特權區
pub fn resolve_confined_path(cwd: &str, raw_path: &str) -> Result<(String, PathAccessClass), i64> {
    if raw_path.is_empty() || raw_path.len() > MAX_LINUX_PATH_LEN || raw_path.contains('\0') {
        return Err(LINUX_EINVAL);
    }

    let mut stack: Vec<&str> = Vec::new();
    if !raw_path.starts_with('/') {
        for seg in cwd.split('/') {
            if !seg.is_empty() && seg != "." {
                if seg == ".." {
                    stack.pop();
                } else {
                    stack.push(seg);
                }
            }
        }
    }

    for seg in raw_path.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            stack.pop();
        } else {
            stack.push(seg);
        }
    }

    let canonical = if stack.is_empty() {
        String::from("/")
    } else {
        let mut s = String::new();
        for seg in &stack {
            s.push('/');
            s.push_str(seg);
        }
        s
    };

    if canonical == "/home"
        || canonical.starts_with("/home/")
        || canonical == "/tmp"
        || canonical.starts_with("/tmp/")
    {
        return Ok((canonical, PathAccessClass::WritableSandbox));
    }

    if canonical == "/etc/os-release" || canonical == "/etc/hostname" {
        return Ok((canonical, PathAccessClass::VirtualReadOnly));
    }

    Err(LINUX_EACCES)
}

pub fn synthesize_virtual_etc_file(distro: LinuxDistroFlavor, canonical_path: &str) -> Option<Vec<u8>> {
    let (id, pretty, hostname) = match distro {
        LinuxDistroFlavor::Debian => ("debian", "Debian GNU/Linux 13 (Liberate)", "liberate-debian"),
        LinuxDistroFlavor::Ubuntu => ("ubuntu", "Ubuntu 26.04 LTS (Liberate)", "liberate-ubuntu"),
        LinuxDistroFlavor::Arch => ("arch", "Arch Linux (Liberate)", "liberate-arch"),
        LinuxDistroFlavor::Fedora => ("fedora", "Fedora Linux 43 (Liberate)", "liberate-fedora"),
        LinuxDistroFlavor::Gentoo => ("gentoo", "Gentoo Linux (Liberate)", "liberate-gentoo"),
        LinuxDistroFlavor::Generic | LinuxDistroFlavor::Custom(_) => {
            ("liberate", "Liberate Linux ABI 1.0", "liberate-linux")
        }
    };
    match canonical_path {
        "/etc/os-release" => Some(
            format!(
                "NAME=\"{}\"\nID={}\nPRETTY_NAME=\"{}\"\nLIBERATE_ABI=16C\n",
                pretty, id, pretty
            )
            .into_bytes(),
        ),
        "/etc/hostname" => Some(format!("{}\n", hostname).into_bytes()),
        _ => None,
    }
}

#[derive(Clone, Debug)]
enum FdKind {
    Stdin,
    Stdout,
    Stderr,
    VirtualFile {
        content: Vec<u8>,
        offset: usize,
    },
    RegularFile {
        path: String,
        readable: bool,
        writable: bool,
        append: bool,
        dirty: bool,
        offset: usize,
        data: Vec<u8>,
    },
    NetSocket {
        proto: LinuxSocketProto,
        nonblocking: bool,
        cloexec: bool,
        bound_cap: CapHandle,
        local_port: u16,
        peer_addr: Option<([u8; 4], u16)>,
        tcp_phase: LinuxTcpPhase,
        pending_error: i32,
        udp_rx_queue: Vec<([u8; 4], u16, Vec<u8>)>,
    },
}

/// 階段 27A-3b-2：單一按需配置之 4 KiB 動態虛擬頁追蹤項（涵蓋動態 `brk` 與 `mmap`）
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DynMappedPage {
    pub paddr: kernel_hal::PhysAddr,
    pub perms: crate::vmm::MapPerms,
    pub from_brk: bool,
}

/// 單一外部行程之 Linux 人格狀態（獨立 FD 表、動態 `brk`/`mmap`、stdout 緩衝與統計）
pub struct LinuxPersonalityState {
    pub pid: u32,
    pub distro: LinuxDistroFlavor,
    pub cwd: String,
    pub pt_root: kernel_hal::PhysAddr,
    pub brk_current: u64,
    pub brk_min: u64,
    pub brk_prealloc_end: u64,
    pub brk_max: u64,
    pub mmap_min_base: u64,
    pub mmap_cursor: u64,
    pub mmap_limit: u64,
    pub dyn_pages: alloc::collections::BTreeMap<u64, DynMappedPage>,
    pub vm_tlb_dirty: bool,
    pub fs_base_tls: u64,
    pub clear_child_tid: u64,
    pub syscalls_handled: u32,
    pub vfs_writes_committed: u32,
    pub stdout_buf: Vec<u8>,
    pub console_dirty: bool,
    pub rng_state: u64,
    fds: Vec<Option<FdKind>>,
}

impl LinuxPersonalityState {
    pub fn new(pid: u32, distro: LinuxDistroFlavor) -> Self {
        let mut fds = alloc::vec![None; 16];
        fds[0] = Some(FdKind::Stdin);
        fds[1] = Some(FdKind::Stdout);
        fds[2] = Some(FdKind::Stderr);
        let prealloc_end = USER_ABI_HEAP_VADDR + USER_ABI_HEAP_SIZE;
        Self {
            pid,
            distro,
            cwd: String::from("/home"),
            pt_root: 0,
            brk_current: USER_ABI_HEAP_VADDR,
            brk_min: USER_ABI_HEAP_VADDR,
            brk_prealloc_end: prealloc_end,
            brk_max: DYN_LOW_BRK_MAX_VADDR,
            mmap_min_base: DYN_DEFAULT_MMAP_BASE,
            mmap_cursor: DYN_DEFAULT_MMAP_BASE,
            mmap_limit: 0x0000_003F_FFFF_F000,
            dyn_pages: alloc::collections::BTreeMap::new(),
            vm_tlb_dirty: false,
            fs_base_tls: 0,
            clear_child_tid: 0,
            syscalls_handled: 0,
            vfs_writes_committed: 0,
            stdout_buf: Vec::new(),
            console_dirty: false,
            rng_state: 0x16C0_CAFE_BABE_0001u64 ^ ((pid as u64) << 16),
            fds,
        }
    }

    /// 綁定獨立頁表與動態 `brk`/`mmap` 虛擬位址區間（自動避開高區大型 ELF `PT_LOAD`）
    pub fn bind_vm_space(
        &mut self,
        pt_root: kernel_hal::PhysAddr,
        high_elf_end: u64,
        vmar_limit: u64,
    ) {
        self.pt_root = pt_root;
        let eff_limit = vmar_limit.max(DYN_DEFAULT_MMAP_BASE + 0x0100_0000);
        if high_elf_end <= abi::ipc_proto::USER_ABI_ELF_MAX_VADDR {
            self.brk_min = USER_ABI_HEAP_VADDR;
            self.brk_current = USER_ABI_HEAP_VADDR;
            self.brk_prealloc_end = USER_ABI_HEAP_VADDR + USER_ABI_HEAP_SIZE;
            self.brk_max = DYN_LOW_BRK_MAX_VADDR;
            self.mmap_min_base = DYN_DEFAULT_MMAP_BASE;
        } else {
            let dyn_brk_base = (high_elf_end.saturating_add(crate::vmm::PAGE_4K).max(0x0100_0000)
                + 0xFFFF)
                & !0xFFFF;
            self.brk_min = dyn_brk_base;
            self.brk_current = dyn_brk_base;
            self.brk_prealloc_end = dyn_brk_base;
            self.brk_max = dyn_brk_base
                .saturating_add(0x0400_0000)
                .min(eff_limit / 2)
                .max(dyn_brk_base);
            self.mmap_min_base = ((self.brk_max.saturating_add(0x0010_0000) + 0x000F_FFFF)
                & !0x000F_FFFF)
                .max(DYN_DEFAULT_MMAP_BASE);
        }
        self.mmap_cursor = self.mmap_min_base;
        self.mmap_limit = eff_limit;
    }

    #[inline]
    pub fn lookup_dyn_perms(&self, vaddr: u64) -> Option<crate::vmm::MapPerms> {
        let page_va = vaddr & !(crate::vmm::PAGE_4K - 1);
        let dp = self.dyn_pages.get(&page_va)?;
        if dp.perms.contains(crate::vmm::MapPerms::USER) {
            Some(dp.perms)
        } else {
            None
        }
    }

    #[inline]
    pub fn take_vm_tlb_dirty(&mut self) -> bool {
        let d = self.vm_tlb_dirty;
        self.vm_tlb_dirty = false;
        d
    }

    fn find_free_mmap_range(&mut self, aligned_len: u64, eff_limit: u64) -> Option<u64> {
        let page_sz = crate::vmm::PAGE_4K;
        for start_from in [self.mmap_cursor.max(self.mmap_min_base), self.mmap_min_base] {
            let mut cand = start_from & !(page_sz - 1);
            while let Some(cand_end) = cand.checked_add(aligned_len) {
                if cand_end > eff_limit {
                    break;
                }
                if let Some((&last_occ_va, _)) = self.dyn_pages.range(cand..cand_end).next_back() {
                    cand = last_occ_va.checked_add(page_sz)?;
                } else {
                    self.mmap_cursor = cand_end;
                    return Some(cand);
                }
            }
        }
        None
    }

    pub fn stdout_str(&self) -> &str {
        core::str::from_utf8(&self.stdout_buf).unwrap_or("")
    }

    pub fn take_console_dirty(&mut self) -> bool {
        let d = self.console_dirty;
        self.console_dirty = false;
        d
    }

    fn append_console(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        self.stdout_buf.extend_from_slice(bytes);
        if self.stdout_buf.len() > MAX_CONSOLE_RING_BYTES {
            let excess = self.stdout_buf.len() - MAX_CONSOLE_RING_BYTES;
            self.stdout_buf.drain(0..excess);
        }
        self.console_dirty = true;
    }

    fn alloc_fd_slot(&mut self) -> Option<usize> {
        if let Some(i) = (3..self.fds.len()).find(|&i| self.fds[i].is_none()) {
            return Some(i);
        }
        if self.fds.len() >= MAX_PROCESS_FDS {
            return None;
        }
        let idx = self.fds.len();
        self.fds.push(None);
        Some(idx)
    }

    fn next_prng_byte(&mut self) -> u8 {
        let mut x = self.rng_state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng_state = x;
        (x & 0xFF) as u8
    }

    pub fn close_all_sockets<N: SandboxNetBackend>(&mut self, net: &mut N) {
        let mut had_sock = false;
        for slot in &mut self.fds {
            if matches!(slot, Some(FdKind::NetSocket { .. })) {
                *slot = None;
                had_sock = true;
            }
        }
        if had_sock {
            net.net_close_owner(self.pid);
        }
    }

    pub fn active_socket_fds(&self) -> usize {
        self.fds
            .iter()
            .filter(|s| matches!(s, Some(FdKind::NetSocket { .. })))
            .count()
    }

    pub fn flush_all_dirty_fds<V: SandboxVfsBackend>(&mut self, vfs: &mut V) {
        for slot in &mut self.fds {
            if let Some(FdKind::RegularFile {
                path,
                dirty,
                data,
                ..
            }) = slot
            {
                if *dirty && vfs.vfs_write_file(path, data).is_ok() {
                    *dirty = false;
                    self.vfs_writes_committed = self.vfs_writes_committed.saturating_add(1);
                }
            }
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LinuxSyscallOutcome {
    /// 寫回系統呼叫回傳值並繼續執行使用者態指令
    Continue(i64),
    /// 主動讓出時間片（如 `sched_yield`）
    Yielded(i64),
    /// 行程結束（`exit` / `exit_group`）
    Exited(i64),
}

fn build_linux_stat_bytes(size_bytes: u64, is_dir: bool) -> [u8; 144] {
    let mut st = [0u8; 144];
    let mode: u32 = if is_dir { 0o040755 } else { 0o100644 };
    st[16..20].copy_from_slice(&1u32.to_le_bytes());
    st[24..28].copy_from_slice(&mode.to_le_bytes());
    st[28..32].copy_from_slice(&1000u32.to_le_bytes());
    st[32..36].copy_from_slice(&1000u32.to_le_bytes());
    st[48..56].copy_from_slice(&size_bytes.to_le_bytes());
    st[56..64].copy_from_slice(&4096u64.to_le_bytes());
    st
}

fn write_uts_field(dst: &mut [u8], field_idx: usize, text: &str) {
    let start = field_idx * 65;
    let b = text.as_bytes();
    let n = b.len().min(64);
    dst[start..start + n].copy_from_slice(&b[..n]);
}

/// 執行單次多架構 Linux 系統呼叫翻譯與受控 VFS/FD 操作
pub fn dispatch_linux_syscall<M: UserMemAccess, V: SandboxVfsBackend>(
    state: &mut LinuxPersonalityState,
    arch_id: u8,
    nr: u64,
    args: [u64; 6],
    host_tick: u32,
    mem: &M,
    vfs: &mut V,
) -> LinuxSyscallOutcome {
    static EMPTY_DENY_CSPACE: CSpace = CSpace::new(0);
    let mut deny_net = DenyNetBackend;
    dispatch_linux_syscall_with_net(
        state,
        &EMPTY_DENY_CSPACE,
        arch_id,
        nr,
        args,
        host_tick,
        mem,
        vfs,
        &mut deny_net,
    )
}

pub fn dispatch_linux_syscall_with_net<
    M: UserMemAccess,
    V: SandboxVfsBackend,
    N: SandboxNetBackend,
>(
    state: &mut LinuxPersonalityState,
    cspace: &CSpace,
    arch_id: u8,
    nr: u64,
    args: [u64; 6],
    host_tick: u32,
    mem: &M,
    vfs: &mut V,
    net: &mut N,
) -> LinuxSyscallOutcome {
    state.syscalls_handled = state.syscalls_handled.saturating_add(1);
    let op = decode_linux_syscall(arch_id, nr);

    match op {
        LinuxSyscallOp::Exit | LinuxSyscallOp::ExitGroup => {
            state.flush_all_dirty_fds(vfs);
            state.close_all_sockets(net);
            LinuxSyscallOutcome::Exited(args[0] as i64)
        }
        LinuxSyscallOp::SchedYield => LinuxSyscallOutcome::Yielded(0),
        LinuxSyscallOp::GetPid => LinuxSyscallOutcome::Continue(state.pid as i64),
        LinuxSyscallOp::GetUid
        | LinuxSyscallOp::GetEuid
        | LinuxSyscallOp::GetGid
        | LinuxSyscallOp::GetEgid => LinuxSyscallOutcome::Continue(1000),
        LinuxSyscallOp::SetTidAddress => {
            state.clear_child_tid = args[0];
            LinuxSyscallOutcome::Continue(state.pid as i64)
        }
        LinuxSyscallOp::ArchPrctl => match args[0] {
            0x1002 => {
                state.fs_base_tls = args[1];
                LinuxSyscallOutcome::Continue(0)
            }
            0x1003 => match mem.write_user_bytes(args[1], &state.fs_base_tls.to_le_bytes()) {
                Ok(()) => LinuxSyscallOutcome::Continue(0),
                Err(e) => LinuxSyscallOutcome::Continue(e),
            },
            _ => LinuxSyscallOutcome::Continue(LINUX_EINVAL),
        },
        LinuxSyscallOp::Brk => {
            let page_sz = crate::vmm::PAGE_4K;
            let req = args[0];
            if req == 0 || req < state.brk_min || req > state.brk_max {
                return LinuxSyscallOutcome::Continue(state.brk_current as i64);
            }
            let align_up = |v: u64| -> Option<u64> {
                if v == 0 {
                    Some(0)
                } else {
                    v.checked_add(page_sz - 1).map(|x| x & !(page_sz - 1))
                }
            };
            let (Some(old_end_raw), Some(new_end_raw)) =
                (align_up(state.brk_current), align_up(req))
            else {
                return LinuxSyscallOutcome::Continue(state.brk_current as i64);
            };
            let old_mapped_end = old_end_raw.max(state.brk_prealloc_end);
            let new_mapped_end = new_end_raw.max(state.brk_prealloc_end);
            let rw_perms = crate::vmm::MapPerms::USER
                .union(crate::vmm::MapPerms::READ)
                .union(crate::vmm::MapPerms::WRITE);

            if new_mapped_end > old_mapped_end {
                let mut newly_mapped: Vec<(u64, kernel_hal::PhysAddr)> = Vec::new();
                let mut page_va = old_mapped_end;
                while page_va < new_mapped_end {
                    if state.dyn_pages.contains_key(&page_va) {
                        for (rva, rpa) in newly_mapped {
                            let _ = net.vm_unmap_and_free_page(state.pt_root, rva, rpa);
                        }
                        return LinuxSyscallOutcome::Continue(state.brk_current as i64);
                    }
                    let pa = if state.pt_root != 0 {
                        match net.vm_map_zeroed_page(state.pt_root, page_va, rw_perms) {
                            Ok(p) => p,
                            Err(_) => {
                                for (rva, rpa) in newly_mapped {
                                    let _ = net.vm_unmap_and_free_page(state.pt_root, rva, rpa);
                                }
                                return LinuxSyscallOutcome::Continue(state.brk_current as i64);
                            }
                        }
                    } else {
                        0
                    };
                    newly_mapped.push((page_va, pa));
                    page_va += page_sz;
                }
                for (mva, mpa) in newly_mapped {
                    state.dyn_pages.insert(
                        mva,
                        DynMappedPage {
                            paddr: mpa,
                            perms: rw_perms,
                            from_brk: true,
                        },
                    );
                }
                state.vm_tlb_dirty = true;
            } else if new_mapped_end < old_mapped_end {
                let mut page_va = new_mapped_end;
                while page_va < old_mapped_end {
                    if let Some(dp) = state.dyn_pages.remove(&page_va) {
                        let _ = net.vm_unmap_and_free_page(state.pt_root, page_va, dp.paddr);
                        state.vm_tlb_dirty = true;
                    }
                    page_va += page_sz;
                }
            }
            state.brk_current = req;
            LinuxSyscallOutcome::Continue(state.brk_current as i64)
        }
        LinuxSyscallOp::Mmap => {
            let page_sz = crate::vmm::PAGE_4K;
            let addr_hint = args[0];
            let len = args[1];
            let prot = args[2];
            let flags = args[3];
            if len == 0 {
                return LinuxSyscallOutcome::Continue(LINUX_EINVAL);
            }
            let Some(aligned_len) = len.checked_add(page_sz - 1).map(|v| v & !(page_sz - 1)) else {
                return LinuxSyscallOutcome::Continue(LINUX_ENOMEM);
            };
            let share_mode = flags & (MAP_SHARED | MAP_PRIVATE);
            if share_mode == 0 || share_mode == (MAP_SHARED | MAP_PRIVATE) {
                return LinuxSyscallOutcome::Continue(LINUX_EINVAL);
            }
            if (prot & !(PROT_READ | PROT_WRITE | PROT_EXEC)) != 0 {
                return LinuxSyscallOutcome::Continue(LINUX_EINVAL);
            }
            let want_r = (prot & PROT_READ) != 0;
            let want_w = (prot & PROT_WRITE) != 0;
            let want_x = (prot & PROT_EXEC) != 0;
            // 嚴格 W^X 政策：拒絕同時要求可寫與可執行之匿名／檔案映射
            if want_w && want_x {
                return LinuxSyscallOutcome::Continue(LINUX_EACCES);
            }
            let final_perms = if !want_r && !want_w && !want_x {
                crate::vmm::MapPerms::NONE
            } else {
                let mut p = crate::vmm::MapPerms::USER.union(crate::vmm::MapPerms::READ);
                if want_w {
                    p = p.union(crate::vmm::MapPerms::WRITE);
                }
                if want_x {
                    p = p.union(crate::vmm::MapPerms::EXEC);
                }
                p
            };

            let is_anon = (flags & MAP_ANONYMOUS) != 0;
            let mut file_preload: Vec<u8> = Vec::new();
            if !is_anon {
                if (flags & MAP_SHARED) != 0 && want_w {
                    return LinuxSyscallOutcome::Continue(LINUX_EOPNOTSUPP);
                }
                let fd_i32 = args[4] as i32;
                if fd_i32 < 0 {
                    return LinuxSyscallOutcome::Continue(LINUX_EBADF);
                }
                let byte_off_opt = if matches!(arch_id, 4 | 6 | 15) {
                    args[5].checked_mul(page_sz)
                } else {
                    Some(args[5])
                };
                let Some(file_off) = byte_off_opt else {
                    return LinuxSyscallOutcome::Continue(LINUX_EINVAL);
                };
                if (file_off & (page_sz - 1)) != 0 {
                    return LinuxSyscallOutcome::Continue(LINUX_EINVAL);
                }
                let src_bytes: &[u8] = match state.fds.get(fd_i32 as usize).and_then(|s| s.as_ref())
                {
                    Some(FdKind::VirtualFile { content, .. }) => content.as_slice(),
                    Some(FdKind::RegularFile { readable, data, .. }) => {
                        if !*readable {
                            return LinuxSyscallOutcome::Continue(LINUX_EACCES);
                        }
                        data.as_slice()
                    }
                    _ => return LinuxSyscallOutcome::Continue(LINUX_EBADF),
                };
                if let (Ok(off_u), Ok(req_u)) = (usize::try_from(file_off), usize::try_from(len)) {
                    if off_u < src_bytes.len() {
                        let copy_n = req_u.min(src_bytes.len() - off_u);
                        file_preload.extend_from_slice(&src_bytes[off_u..off_u + copy_n]);
                    }
                }
            }

            let arch_cap = if matches!(arch_id, 4 | 6 | 15) {
                0x0000_0000_BFFF_F000
            } else {
                u64::MAX
            };
            let eff_limit = state
                .mmap_limit
                .min(net.vm_arch_vmar_limit())
                .min(arch_cap);
            if aligned_len > eff_limit {
                return LinuxSyscallOutcome::Continue(LINUX_ENOMEM);
            }
            let Ok(page_count) = usize::try_from(aligned_len / page_sz) else {
                return LinuxSyscallOutcome::Continue(LINUX_ENOMEM);
            };

            let is_fixed = (flags & (MAP_FIXED | MAP_FIXED_NOREPLACE)) != 0;
            let noreplace = (flags & MAP_FIXED_NOREPLACE) != 0;
            let target_va = if is_fixed {
                if (addr_hint & (page_sz - 1)) != 0 {
                    return LinuxSyscallOutcome::Continue(LINUX_EINVAL);
                }
                let Some(end_va) = addr_hint.checked_add(aligned_len) else {
                    return LinuxSyscallOutcome::Continue(LINUX_ENOMEM);
                };
                if addr_hint < state.mmap_min_base || end_va > eff_limit {
                    return LinuxSyscallOutcome::Continue(LINUX_ENOMEM);
                }
                if state
                    .dyn_pages
                    .range(addr_hint..end_va)
                    .any(|(_, dp)| dp.from_brk || noreplace)
                {
                    let err = if noreplace
                        && state
                            .dyn_pages
                            .range(addr_hint..end_va)
                            .any(|(_, dp)| !dp.from_brk)
                    {
                        LINUX_EEXIST
                    } else {
                        LINUX_ENOMEM
                    };
                    return LinuxSyscallOutcome::Continue(err);
                }
                addr_hint
            } else {
                let hint_aligned = addr_hint & !(page_sz - 1);
                let hint_ok = hint_aligned >= state.mmap_min_base
                    && hint_aligned
                        .checked_add(aligned_len)
                        .map(|end_va| {
                            end_va <= eff_limit
                                && state.dyn_pages.range(hint_aligned..end_va).next().is_none()
                        })
                        .unwrap_or(false);
                if hint_ok {
                    hint_aligned
                } else {
                    let Some(found) = state.find_free_mmap_range(aligned_len, eff_limit) else {
                        return LinuxSyscallOutcome::Continue(LINUX_ENOMEM);
                    };
                    found
                }
            };

            if is_fixed && !noreplace {
                let end_va = target_va + aligned_len;
                let mut pva = target_va;
                while pva < end_va {
                    if let Some(old_dp) = state.dyn_pages.remove(&pva) {
                        let _ = net.vm_unmap_and_free_page(state.pt_root, pva, old_dp.paddr);
                    }
                    pva += page_sz;
                }
            }

            let rw_perms = crate::vmm::MapPerms::USER
                .union(crate::vmm::MapPerms::READ)
                .union(crate::vmm::MapPerms::WRITE);
            let setup_perms = if !file_preload.is_empty() {
                rw_perms
            } else {
                final_perms
            };

            let mut allocated_pages: Vec<(u64, kernel_hal::PhysAddr)> =
                Vec::with_capacity(page_count);
            for i in 0..page_count {
                let pva = target_va + (i as u64) * page_sz;
                let pa = if state.pt_root != 0 {
                    match net.vm_map_zeroed_page(state.pt_root, pva, setup_perms) {
                        Ok(p) => p,
                        Err(e) => {
                            for (rva, rpa) in allocated_pages {
                                let _ = net.vm_unmap_and_free_page(state.pt_root, rva, rpa);
                            }
                            return LinuxSyscallOutcome::Continue(e);
                        }
                    }
                } else {
                    0
                };
                allocated_pages.push((pva, pa));
            }

            for &(pva, pa) in &allocated_pages {
                state.dyn_pages.insert(
                    pva,
                    DynMappedPage {
                        paddr: pa,
                        perms: setup_perms,
                        from_brk: false,
                    },
                );
            }

            if !file_preload.is_empty() {
                if let Err(e) = mem.write_user_bytes(target_va, &file_preload) {
                    for (rva, rpa) in allocated_pages {
                        state.dyn_pages.remove(&rva);
                        let _ = net.vm_unmap_and_free_page(state.pt_root, rva, rpa);
                    }
                    return LinuxSyscallOutcome::Continue(e);
                }
                if final_perms != setup_perms {
                    for &(pva, pa) in &allocated_pages {
                        if state.pt_root != 0 {
                            if let Err(e) =
                                net.vm_protect_page(state.pt_root, pva, pa, final_perms)
                            {
                                for &(kva, kpa) in &allocated_pages {
                                    state.dyn_pages.remove(&kva);
                                    let _ = net.vm_unmap_and_free_page(state.pt_root, kva, kpa);
                                }
                                return LinuxSyscallOutcome::Continue(e);
                            }
                        }
                        if let Some(dp) = state.dyn_pages.get_mut(&pva) {
                            dp.perms = final_perms;
                        }
                    }
                }
            }

            state.vm_tlb_dirty = true;
            LinuxSyscallOutcome::Continue(target_va as i64)
        }
        LinuxSyscallOp::Munmap => {
            let page_sz = crate::vmm::PAGE_4K;
            let addr = args[0];
            let len = args[1];
            if (addr & (page_sz - 1)) != 0 || len == 0 {
                return LinuxSyscallOutcome::Continue(LINUX_EINVAL);
            }
            let Some(aligned_len) = len.checked_add(page_sz - 1).map(|v| v & !(page_sz - 1)) else {
                return LinuxSyscallOutcome::Continue(LINUX_EINVAL);
            };
            let Some(end_va) = addr.checked_add(aligned_len) else {
                return LinuxSyscallOutcome::Continue(LINUX_EINVAL);
            };
            let eff_limit = state.mmap_limit.min(net.vm_arch_vmar_limit());
            if end_va > eff_limit {
                return LinuxSyscallOutcome::Continue(LINUX_EINVAL);
            }
            let mut unmapped_any = false;
            let mut pva = addr;
            while pva < end_va {
                let can_unmap = state
                    .dyn_pages
                    .get(&pva)
                    .map(|dp| !dp.from_brk)
                    .unwrap_or(false);
                if can_unmap {
                    if let Some(dp) = state.dyn_pages.remove(&pva) {
                        let _ = net.vm_unmap_and_free_page(state.pt_root, pva, dp.paddr);
                        unmapped_any = true;
                    }
                }
                pva += page_sz;
            }
            if unmapped_any {
                state.vm_tlb_dirty = true;
                if addr >= state.mmap_min_base && addr < state.mmap_cursor {
                    state.mmap_cursor = addr;
                }
            }
            LinuxSyscallOutcome::Continue(0)
        }
        LinuxSyscallOp::Mprotect => {
            let page_sz = crate::vmm::PAGE_4K;
            let addr = args[0];
            let len = args[1];
            let prot = args[2];
            if (addr & (page_sz - 1)) != 0 {
                return LinuxSyscallOutcome::Continue(LINUX_EINVAL);
            }
            if (prot & !(PROT_READ | PROT_WRITE | PROT_EXEC)) != 0 {
                return LinuxSyscallOutcome::Continue(LINUX_EINVAL);
            }
            let want_r = (prot & PROT_READ) != 0;
            let want_w = (prot & PROT_WRITE) != 0;
            let want_x = (prot & PROT_EXEC) != 0;
            if want_w && want_x {
                return LinuxSyscallOutcome::Continue(LINUX_EACCES);
            }
            if len == 0 {
                return LinuxSyscallOutcome::Continue(0);
            }
            let Some(aligned_len) = len.checked_add(page_sz - 1).map(|v| v & !(page_sz - 1)) else {
                return LinuxSyscallOutcome::Continue(LINUX_ENOMEM);
            };
            let Some(end_va) = addr.checked_add(aligned_len) else {
                return LinuxSyscallOutcome::Continue(LINUX_ENOMEM);
            };
            let mut pva = addr;
            while pva < end_va {
                if !state.dyn_pages.contains_key(&pva) {
                    return LinuxSyscallOutcome::Continue(LINUX_ENOMEM);
                }
                pva += page_sz;
            }
            let new_perms = if !want_r && !want_w && !want_x {
                crate::vmm::MapPerms::NONE
            } else {
                let mut p = crate::vmm::MapPerms::USER.union(crate::vmm::MapPerms::READ);
                if want_w {
                    p = p.union(crate::vmm::MapPerms::WRITE);
                }
                if want_x {
                    p = p.union(crate::vmm::MapPerms::EXEC);
                }
                p
            };
            let mut pva = addr;
            while pva < end_va {
                let paddr = state.dyn_pages.get(&pva).unwrap().paddr;
                if state.pt_root != 0 {
                    if let Err(e) = net.vm_protect_page(state.pt_root, pva, paddr, new_perms) {
                        return LinuxSyscallOutcome::Continue(e);
                    }
                }
                if let Some(dp) = state.dyn_pages.get_mut(&pva) {
                    dp.perms = new_perms;
                }
                pva += page_sz;
            }
            state.vm_tlb_dirty = true;
            LinuxSyscallOutcome::Continue(0)
        }
        LinuxSyscallOp::GetCwd => {
            let buf_va = args[0];
            let buf_len = args[1] as usize;
            let cwd_b = state.cwd.as_bytes();
            if buf_len < cwd_b.len() + 1 {
                return LinuxSyscallOutcome::Continue(LINUX_EINVAL);
            }
            let mut tmp = Vec::with_capacity(cwd_b.len() + 1);
            tmp.extend_from_slice(cwd_b);
            tmp.push(0);
            match mem.write_user_bytes(buf_va, &tmp) {
                Ok(()) => LinuxSyscallOutcome::Continue(tmp.len() as i64),
                Err(e) => LinuxSyscallOutcome::Continue(e),
            }
        }
        LinuxSyscallOp::Uname => {
            let mut uts = [0u8; 390];
            let machine = match arch_id {
                1 => "x86_64",
                2 => "aarch64",
                3 => "riscv64",
            9 => "loongarch64",
            10 => "s390x",
            6 => "riscv32",
        15 => "hexagon",
                _ => "unknown",
            };
            let node = match state.distro {
                LinuxDistroFlavor::Debian => "liberate-debian",
                LinuxDistroFlavor::Ubuntu => "liberate-ubuntu",
                LinuxDistroFlavor::Arch => "liberate-arch",
                LinuxDistroFlavor::Fedora => "liberate-fedora",
                LinuxDistroFlavor::Gentoo => "liberate-gentoo",
                LinuxDistroFlavor::Generic | LinuxDistroFlavor::Custom(_) => "liberate-linux",
            };
            write_uts_field(&mut uts, 0, "Linux");
            write_uts_field(&mut uts, 1, node);
            write_uts_field(&mut uts, 2, "6.12.0-liberate");
            write_uts_field(&mut uts, 3, "#1 SMP PREEMPT Liberate 16C");
            write_uts_field(&mut uts, 4, machine);
            write_uts_field(&mut uts, 5, "localdomain");
            match mem.write_user_bytes(args[0], &uts) {
                Ok(()) => LinuxSyscallOutcome::Continue(0),
                Err(e) => LinuxSyscallOutcome::Continue(e),
            }
        }
        LinuxSyscallOp::ClockGetTime => {
            let secs: i64 = 1_797_200_000i64 + ((host_tick as i64) / 60);
            let nsecs: i64 = ((host_tick as i64) % 60) * 16_666_666;
            let mut ts = [0u8; 16];
            ts[0..8].copy_from_slice(&secs.to_le_bytes());
            ts[8..16].copy_from_slice(&nsecs.to_le_bytes());
            match mem.write_user_bytes(args[1], &ts) {
                Ok(()) => LinuxSyscallOutcome::Continue(0),
                Err(e) => LinuxSyscallOutcome::Continue(e),
            }
        }
        LinuxSyscallOp::GetRandom => {
            let va = args[0];
            let len = (args[1] as usize).min(256);
            let mut buf = alloc::vec![0u8; len];
            for b in &mut buf {
                *b = state.next_prng_byte();
            }
            match mem.write_user_bytes(va, &buf) {
                Ok(()) => LinuxSyscallOutcome::Continue(len as i64),
                Err(e) => LinuxSyscallOutcome::Continue(e),
            }
        }
        LinuxSyscallOp::Open => handle_openat(state, AT_FDCWD, args[0], args[1], mem, vfs),
        LinuxSyscallOp::OpenAt => handle_openat(state, args[0] as i64, args[1], args[2], mem, vfs),
        LinuxSyscallOp::Close => {
            let fd = args[0] as usize;
            if fd >= state.fds.len() || state.fds[fd].is_none() {
                return LinuxSyscallOutcome::Continue(LINUX_EBADF);
            }
            if fd < 3 {
                return LinuxSyscallOutcome::Continue(0);
            }
            match state.fds[fd].take() {
                Some(FdKind::RegularFile {
                    path,
                    dirty,
                    data,
                    ..
                }) => {
                    if dirty {
                        if let Err(e) = vfs.vfs_write_file(&path, &data) {
                            return LinuxSyscallOutcome::Continue(e);
                        }
                        state.vfs_writes_committed = state.vfs_writes_committed.saturating_add(1);
                    }
                }
                Some(FdKind::NetSocket {
                    tcp_phase,
                    nonblocking,
                    ..
                }) => {
                    if let LinuxTcpPhase::Connecting(conn) | LinuxTcpPhase::Connected(conn) =
                        tcp_phase
                    {
                        let _ = net.net_tcp_close(state.pid, conn, nonblocking);
                    }
                }
                _ => {}
            }
            LinuxSyscallOutcome::Continue(0)
        }
        LinuxSyscallOp::CloseRange => {
            let first = args[0];
            let last = args[1];
            let flags = args[2];
            if flags != 0 || first > last {
                LinuxSyscallOutcome::Continue(LINUX_EINVAL)
            } else {
                let hi = last.min(64);
                if first <= hi {
                    for fd in first..=hi {
                        let _ = dispatch_linux_syscall_with_net(
                            state,
                            cspace,
                            3,
                            57,
                            [fd, 0, 0, 0, 0, 0],
                            host_tick,
                            mem,
                            vfs,
                            net,
                        );
                    }
                }
                LinuxSyscallOutcome::Continue(0)
            }
        }
        LinuxSyscallOp::Read => {
            let fd = args[0] as usize;
            let buf_va = args[1];
            let count = (args[2] as usize).min(4096);
            if fd >= state.fds.len() || state.fds[fd].is_none() {
                return LinuxSyscallOutcome::Continue(LINUX_EBADF);
            }
            if matches!(state.fds[fd], Some(FdKind::NetSocket { .. })) {
                let rc = handle_socket_recvfrom(
                    state, cspace, arch_id, fd, buf_va, count, 0, 0, 0, mem, net,
                );
                return LinuxSyscallOutcome::Continue(rc);
            }
            match state.fds[fd].as_mut().unwrap() {
                FdKind::Stdin => LinuxSyscallOutcome::Continue(0),
                FdKind::Stdout | FdKind::Stderr | FdKind::NetSocket { .. } => {
                    LinuxSyscallOutcome::Continue(LINUX_EBADF)
                }
                FdKind::VirtualFile { content, offset } => {
                    if *offset >= content.len() || count == 0 {
                        return LinuxSyscallOutcome::Continue(0);
                    }
                    let take = count.min(content.len() - *offset);
                    match mem.write_user_bytes(buf_va, &content[*offset..*offset + take]) {
                        Ok(()) => {
                            *offset += take;
                            LinuxSyscallOutcome::Continue(take as i64)
                        }
                        Err(e) => LinuxSyscallOutcome::Continue(e),
                    }
                }
                FdKind::RegularFile {
                    readable,
                    offset,
                    data,
                    ..
                } => {
                    if !*readable {
                        return LinuxSyscallOutcome::Continue(LINUX_EBADF);
                    }
                    if *offset >= data.len() || count == 0 {
                        return LinuxSyscallOutcome::Continue(0);
                    }
                    let take = count.min(data.len() - *offset);
                    match mem.write_user_bytes(buf_va, &data[*offset..*offset + take]) {
                        Ok(()) => {
                            *offset += take;
                            LinuxSyscallOutcome::Continue(take as i64)
                        }
                        Err(e) => LinuxSyscallOutcome::Continue(e),
                    }
                }
            }
        }
        LinuxSyscallOp::Write => {
            let ret = handle_write_fd(
                state,
                cspace,
                args[0] as usize,
                args[1],
                args[2] as usize,
                mem,
                vfs,
                net,
            );
            LinuxSyscallOutcome::Continue(ret)
        }
        LinuxSyscallOp::Writev => {
            let fd = args[0] as usize;
            let iov_va = args[1];
            let iovcnt = (args[2] as usize).min(16);
            let word = if arch_is_32bit(arch_id) { 4u64 } else { 8u64 };
            let stride = word * 2;
            let mut total = 0i64;
            for i in 0..iovcnt {
                let entry_va = iov_va.wrapping_add((i as u64) * stride);
                let base = match read_arch_ulong(mem, arch_id, entry_va) {
                    Ok(v) => v,
                    Err(e) => return LinuxSyscallOutcome::Continue(if total > 0 { total } else { e }),
                };
                let len = match read_arch_ulong(mem, arch_id, entry_va.wrapping_add(word)) {
                    Ok(v) => v as usize,
                    Err(e) => return LinuxSyscallOutcome::Continue(if total > 0 { total } else { e }),
                };
                if len == 0 {
                    continue;
                }
                let r = handle_write_fd(state, cspace, fd, base, len, mem, vfs, net);
                if r < 0 {
                    return LinuxSyscallOutcome::Continue(if total > 0 { total } else { r });
                }
                total += r;
            }
            LinuxSyscallOutcome::Continue(total)
        }
        LinuxSyscallOp::Lseek => {
            let fd = args[0] as usize;
            let delta = args[1] as i64;
            let whence = args[2];
            let Some(slot) = state.fds.get_mut(fd).and_then(|s| s.as_mut()) else {
                return LinuxSyscallOutcome::Continue(LINUX_EBADF);
            };
            let (cur_off, len) = match slot {
                FdKind::VirtualFile { content, offset } => (offset, content.len()),
                FdKind::RegularFile { offset, data, .. } => (offset, data.len()),
                FdKind::NetSocket { .. } => return LinuxSyscallOutcome::Continue(LINUX_ESPIPE),
                _ => return LinuxSyscallOutcome::Continue(LINUX_EINVAL),
            };
            let target = match whence {
                SEEK_SET => delta,
                SEEK_CUR => (*cur_off as i64).saturating_add(delta),
                SEEK_END => (len as i64).saturating_add(delta),
                _ => return LinuxSyscallOutcome::Continue(LINUX_EINVAL),
            };
            if target < 0 {
                return LinuxSyscallOutcome::Continue(LINUX_EINVAL);
            }
            *cur_off = target as usize;
            LinuxSyscallOutcome::Continue(target)
        }
        LinuxSyscallOp::Fstat => {
            let fd = args[0] as usize;
            let stat_va = args[1];
            let Some(slot) = state.fds.get(fd).and_then(|s| s.as_ref()) else {
                return LinuxSyscallOutcome::Continue(LINUX_EBADF);
            };
            let sz = match slot {
                FdKind::VirtualFile { content, .. } => content.len() as u64,
                FdKind::RegularFile { data, .. } => data.len() as u64,
                _ => 0,
            };
            let st = build_linux_stat_bytes(sz, false);
            match mem.write_user_bytes(stat_va, &st) {
                Ok(()) => LinuxSyscallOutcome::Continue(0),
                Err(e) => LinuxSyscallOutcome::Continue(e),
            }
        }
        LinuxSyscallOp::NewFstatAt => {
            let dirfd = args[0] as i64;
            if dirfd != AT_FDCWD {
                return LinuxSyscallOutcome::Continue(LINUX_EBADF);
            }
            let raw_path = match mem.read_user_cstr(args[1], MAX_LINUX_PATH_LEN) {
                Ok(p) => p,
                Err(e) => return LinuxSyscallOutcome::Continue(e),
            };
            let (canon, access) = match resolve_confined_path(&state.cwd, &raw_path) {
                Ok(v) => v,
                Err(e) => return LinuxSyscallOutcome::Continue(e),
            };
            let sz = match access {
                PathAccessClass::VirtualReadOnly => {
                    match synthesize_virtual_etc_file(state.distro, &canon) {
                        Some(v) => v.len() as u64,
                        None => return LinuxSyscallOutcome::Continue(LINUX_ENOENT),
                    }
                }
                PathAccessClass::WritableSandbox => match vfs.vfs_stat_size(&canon) {
                    Ok(s) => s,
                    Err(e) => return LinuxSyscallOutcome::Continue(e),
                },
            };
            let st = build_linux_stat_bytes(sz, false);
            match mem.write_user_bytes(args[2], &st) {
                Ok(()) => LinuxSyscallOutcome::Continue(0),
                Err(e) => LinuxSyscallOutcome::Continue(e),
            }
        }
        LinuxSyscallOp::Fcntl => LinuxSyscallOutcome::Continue(handle_fcntl(
            state,
            args[0] as usize,
            args[1],
            args[2],
        )),
        LinuxSyscallOp::Ioctl => LinuxSyscallOutcome::Continue(handle_ioctl(
            state,
            arch_id,
            args[0] as usize,
            args[1],
            args[2],
            mem,
        )),
        LinuxSyscallOp::Poll | LinuxSyscallOp::Ppoll => LinuxSyscallOutcome::Continue(
            handle_poll_fds(state, arch_id, args[0], args[1] as usize, mem, net),
        ),
        LinuxSyscallOp::Socket => LinuxSyscallOutcome::Continue(handle_socket_create(
            state, cspace, args[0], args[1], args[2],
        )),
        LinuxSyscallOp::Connect => LinuxSyscallOutcome::Continue(handle_socket_connect(
            state,
            cspace,
            arch_id,
            args[0] as usize,
            args[1],
            args[2] as usize,
            mem,
            net,
        )),
        LinuxSyscallOp::SendTo => LinuxSyscallOutcome::Continue(handle_socket_sendto(
            state,
            cspace,
            arch_id,
            args[0] as usize,
            args[1],
            args[2] as usize,
            args[3],
            args[4],
            args[5] as usize,
            mem,
            net,
        )),
        LinuxSyscallOp::RecvFrom => LinuxSyscallOutcome::Continue(handle_socket_recvfrom(
            state,
            cspace,
            arch_id,
            args[0] as usize,
            args[1],
            args[2] as usize,
            args[3],
            args[4],
            args[5],
            mem,
            net,
        )),
        LinuxSyscallOp::Shutdown => LinuxSyscallOutcome::Continue(handle_socket_shutdown(
            state,
            args[0] as usize,
            args[1],
            net,
        )),
        LinuxSyscallOp::Bind => LinuxSyscallOutcome::Continue(handle_socket_bind(
            state,
            arch_id,
            args[0] as usize,
            args[1],
            args[2] as usize,
            mem,
        )),
        LinuxSyscallOp::Listen => {
            let fd = args[0] as usize;
            let rc = match state.fds.get(fd).and_then(|s| s.as_ref()) {
                Some(FdKind::NetSocket { .. }) => LINUX_EACCES,
                Some(_) => LINUX_ENOTSOCK,
                None => LINUX_EBADF,
            };
            LinuxSyscallOutcome::Continue(rc)
        }
        LinuxSyscallOp::GetSockName => LinuxSyscallOutcome::Continue(handle_getsockname(
            state,
            arch_id,
            args[0] as usize,
            args[1],
            args[2],
            false,
            mem,
        )),
        LinuxSyscallOp::GetPeerName => LinuxSyscallOutcome::Continue(handle_getsockname(
            state,
            arch_id,
            args[0] as usize,
            args[1],
            args[2],
            true,
            mem,
        )),
        LinuxSyscallOp::SetSockOpt => LinuxSyscallOutcome::Continue(handle_setsockopt(
            state,
            args[0] as usize,
            args[1],
            args[2],
        )),
        LinuxSyscallOp::GetSockOpt => LinuxSyscallOutcome::Continue(handle_getsockopt(
            state,
            arch_id,
            args[0] as usize,
            args[1],
            args[2],
            args[3],
            args[4],
            mem,
        )),
        LinuxSyscallOp::SocketCall => LinuxSyscallOutcome::Continue(handle_socketcall(
            state, cspace, arch_id, args[0], args[1], mem, net,
        )),
        LinuxSyscallOp::Unknown(_) => LinuxSyscallOutcome::Continue(LINUX_ENOSYS),
    }
}

fn handle_openat<M: UserMemAccess, V: SandboxVfsBackend>(
    state: &mut LinuxPersonalityState,
    dirfd: i64,
    path_va: u64,
    flags: u64,
    mem: &M,
    vfs: &mut V,
) -> LinuxSyscallOutcome {
    if dirfd != AT_FDCWD {
        return LinuxSyscallOutcome::Continue(LINUX_EBADF);
    }
    let raw_path = match mem.read_user_cstr(path_va, MAX_LINUX_PATH_LEN) {
        Ok(p) => p,
        Err(e) => return LinuxSyscallOutcome::Continue(e),
    };
    let (canon, access) = match resolve_confined_path(&state.cwd, &raw_path) {
        Ok(v) => v,
        Err(e) => return LinuxSyscallOutcome::Continue(e),
    };
    let Some(fd_slot) = state.alloc_fd_slot() else {
        return LinuxSyscallOutcome::Continue(LINUX_EMFILE);
    };

    let acc = flags & O_ACCMODE;
    let wants_write = acc == O_WRONLY || acc == O_RDWR;
    let wants_read = acc == O_RDONLY || acc == O_RDWR;
    let create = (flags & O_CREAT) != 0;
    let trunc = (flags & O_TRUNC) != 0;
    let append = (flags & O_APPEND) != 0;

    match access {
        PathAccessClass::VirtualReadOnly => {
            if wants_write || create || trunc {
                return LinuxSyscallOutcome::Continue(LINUX_EACCES);
            }
            let Some(content) = synthesize_virtual_etc_file(state.distro, &canon) else {
                return LinuxSyscallOutcome::Continue(LINUX_ENOENT);
            };
            state.fds[fd_slot] = Some(FdKind::VirtualFile { content, offset: 0 });
            LinuxSyscallOutcome::Continue(fd_slot as i64)
        }
        PathAccessClass::WritableSandbox => {
            let existing = vfs.vfs_read_file(&canon);
            let (data, dirty) = match existing {
                Ok(bytes) => {
                    if trunc && wants_write {
                        (Vec::new(), true)
                    } else {
                        (bytes, false)
                    }
                }
                Err(LINUX_ENOENT) if create => (Vec::new(), true),
                Err(e) => return LinuxSyscallOutcome::Continue(e),
            };
            let offset = if append { data.len() } else { 0 };
            state.fds[fd_slot] = Some(FdKind::RegularFile {
                path: canon,
                readable: wants_read,
                writable: wants_write,
                append,
                dirty,
                offset,
                data,
            });
            LinuxSyscallOutcome::Continue(fd_slot as i64)
        }
    }
}

fn handle_write_fd<M: UserMemAccess, V: SandboxVfsBackend, N: SandboxNetBackend>(
    state: &mut LinuxPersonalityState,
    cspace: &CSpace,
    fd: usize,
    buf_va: u64,
    count: usize,
    mem: &M,
    vfs: &mut V,
    net: &mut N,
) -> i64 {
    if fd >= state.fds.len() || state.fds[fd].is_none() {
        return LINUX_EBADF;
    }
    if matches!(state.fds[fd], Some(FdKind::NetSocket { .. })) {
        return handle_socket_sendto(state, cspace, 1, fd, buf_va, count, 0, 0, 0, mem, net);
    }
    let clamped = count.min(4096);
    let mut kbuf = alloc::vec![0u8; clamped];
    if clamped > 0 {
        if let Err(e) = mem.read_user_bytes(buf_va, &mut kbuf) {
            return e;
        }
    }
    match state.fds[fd].as_mut().unwrap() {
        FdKind::Stdout | FdKind::Stderr => {
            state.append_console(&kbuf);
            clamped as i64
        }
        FdKind::Stdin | FdKind::VirtualFile { .. } | FdKind::NetSocket { .. } => LINUX_EBADF,
        FdKind::RegularFile {
            path,
            writable,
            append,
            dirty,
            offset,
            data,
            ..
        } => {
            if !*writable {
                return LINUX_EBADF;
            }
            if *append {
                *offset = data.len();
            }
            let end = offset.saturating_add(clamped);
            if end > MAX_LINUX_FILE_BYTES {
                return LINUX_ENOMEM;
            }
            if end > data.len() {
                data.resize(end, 0);
            }
            data[*offset..end].copy_from_slice(&kbuf);
            *offset = end;
            *dirty = true;
            if let Err(e) = vfs.vfs_write_file(path, data) {
                return e;
            }
            *dirty = false;
            state.vfs_writes_committed = state.vfs_writes_committed.saturating_add(1);
            clamped as i64
        }
    }
}

#[inline]
const fn arch_is_big_endian(arch_id: u8) -> bool {
    matches!(arch_id, 10 | 11 | 12 | 13 | 14)
}

#[inline]
const fn arch_is_32bit(arch_id: u8) -> bool {
    matches!(arch_id, 4 | 5 | 6 | 7 | 11 | 13 | 15)
}

#[inline]
fn decode_arch_u16(arch_id: u8, b: [u8; 2]) -> u16 {
    if arch_is_big_endian(arch_id) {
        u16::from_be_bytes(b)
    } else {
        u16::from_le_bytes(b)
    }
}

#[inline]
fn encode_arch_u16(arch_id: u8, v: u16) -> [u8; 2] {
    if arch_is_big_endian(arch_id) {
        v.to_be_bytes()
    } else {
        v.to_le_bytes()
    }
}

#[inline]
fn decode_arch_u32(arch_id: u8, b: [u8; 4]) -> u32 {
    if arch_is_big_endian(arch_id) {
        u32::from_be_bytes(b)
    } else {
        u32::from_le_bytes(b)
    }
}

#[inline]
fn encode_arch_u32(arch_id: u8, v: u32) -> [u8; 4] {
    if arch_is_big_endian(arch_id) {
        v.to_be_bytes()
    } else {
        v.to_le_bytes()
    }
}

fn read_arch_ulong<M: UserMemAccess>(mem: &M, arch_id: u8, va: u64) -> Result<u64, i64> {
    if arch_is_32bit(arch_id) {
        let mut b = [0u8; 4];
        mem.read_user_bytes(va, &mut b)?;
        Ok(decode_arch_u32(arch_id, b) as u64)
    } else {
        let mut b = [0u8; 8];
        mem.read_user_bytes(va, &mut b)?;
        let v = if arch_is_big_endian(arch_id) {
            u64::from_be_bytes(b)
        } else {
            u64::from_le_bytes(b)
        };
        Ok(v)
    }
}

pub fn map_net_err_to_linux(err: NetServiceError) -> i64 {
    match err {
        NetServiceError::NotRunning | NetServiceError::NoNic | NetServiceError::LinkDown => {
            LINUX_ENETDOWN
        }
        NetServiceError::Timeout => LINUX_ETIMEDOUT,
        NetServiceError::InvalidArg => LINUX_EINVAL,
        NetServiceError::TxFailed | NetServiceError::BadProtocol | NetServiceError::ServiceFault(_) => {
            LINUX_EIO
        }
        NetServiceError::BufferTooSmall => LINUX_EMSGSIZE,
        NetServiceError::ArpUnresolved | NetServiceError::DnsFailed => LINUX_EHOSTUNREACH,
        NetServiceError::DhcpNak => LINUX_ENETUNREACH,
        NetServiceError::ConnectionRefused => LINUX_ECONNREFUSED,
        NetServiceError::ConnectionReset => LINUX_ECONNRESET,
        NetServiceError::InvalidState => LINUX_ENOTCONN,
        NetServiceError::HttpBadResponse => LINUX_EIO,
        NetServiceError::WouldBlock => LINUX_EAGAIN,
        NetServiceError::InProgress => LINUX_EINPROGRESS,
        NetServiceError::NoFreeSocket => LINUX_ENOBUFS,
        NetServiceError::PermissionDenied => LINUX_EACCES,
        NetServiceError::AlreadyConnected => LINUX_EISCONN,
        NetServiceError::TlsFailed | NetServiceError::TlsCertVerifyFailed => LINUX_EIO,
    }
}

fn read_sockaddr_in<M: UserMemAccess>(
    mem: &M,
    arch_id: u8,
    addr_va: u64,
    addr_len: usize,
) -> Result<([u8; 4], u16), i64> {
    if addr_va == 0 {
        return Err(LINUX_EFAULT);
    }
    if addr_len < 16 {
        return Err(LINUX_EINVAL);
    }
    let mut raw = [0u8; 16];
    mem.read_user_bytes(addr_va, &mut raw)?;
    let family = decode_arch_u16(arch_id, [raw[0], raw[1]]) as u64;
    if family != AF_INET {
        return Err(LINUX_EAFNOSUPPORT);
    }
    let port = u16::from_be_bytes([raw[2], raw[3]]);
    let ip = [raw[4], raw[5], raw[6], raw[7]];
    Ok((ip, port))
}

fn write_sockaddr_in<M: UserMemAccess>(
    mem: &M,
    arch_id: u8,
    addr_va: u64,
    addrlen_va: u64,
    ip: [u8; 4],
    port: u16,
) -> Result<(), i64> {
    if addr_va == 0 {
        return Ok(());
    }
    if addrlen_va == 0 {
        return Err(LINUX_EFAULT);
    }
    let mut len_buf = [0u8; 4];
    mem.read_user_bytes(addrlen_va, &mut len_buf)?;
    let max_len = decode_arch_u32(arch_id, len_buf) as usize;
    let mut raw = [0u8; 16];
    raw[0..2].copy_from_slice(&encode_arch_u16(arch_id, AF_INET as u16));
    raw[2..4].copy_from_slice(&port.to_be_bytes());
    raw[4..8].copy_from_slice(&ip);
    let copy_n = max_len.min(16);
    if copy_n > 0 {
        mem.write_user_bytes(addr_va, &raw[..copy_n])?;
    }
    mem.write_user_bytes(addrlen_va, &encode_arch_u32(arch_id, 16))?;
    Ok(())
}

fn verify_socket_endpoint_cap(
    cspace: &CSpace,
    bound_cap: CapHandle,
    required_rights: CapRights,
    proto: LinuxSocketProto,
    dst_ip: [u8; 4],
    dst_port: u16,
) -> Result<CapHandle, i64> {
    match proto {
        LinuxSocketProto::TcpStream => {
            if cspace
                .check_net_endpoint(bound_cap, required_rights, NetProtoMask::TCP_CONNECT, dst_ip, dst_port)
                .is_ok()
            {
                return Ok(bound_cap);
            }
            cspace
                .find_net_endpoint_cap(required_rights, NetProtoMask::TCP_CONNECT, dst_ip, dst_port)
                .map(|(h, _)| h)
                .map_err(|_| LINUX_EACCES)
        }
        LinuxSocketProto::UdpDatagram => {
            if cspace
                .check_net_endpoint(bound_cap, required_rights, NetProtoMask::UDP, dst_ip, dst_port)
                .is_ok()
            {
                return Ok(bound_cap);
            }
            if dst_port == 53
                && cspace
                    .check_net_endpoint(bound_cap, required_rights, NetProtoMask::DNS, dst_ip, dst_port)
                    .is_ok()
            {
                return Ok(bound_cap);
            }
            if let Ok((h, _)) =
                cspace.find_net_endpoint_cap(required_rights, NetProtoMask::UDP, dst_ip, dst_port)
            {
                return Ok(h);
            }
            if dst_port == 53 {
                if let Ok((h, _)) =
                    cspace.find_net_endpoint_cap(required_rights, NetProtoMask::DNS, dst_ip, dst_port)
                {
                    return Ok(h);
                }
            }
            Err(LINUX_EACCES)
        }
    }
}

fn handle_socket_create(
    state: &mut LinuxPersonalityState,
    cspace: &CSpace,
    domain: u64,
    type_and_flags: u64,
    protocol: u64,
) -> i64 {
    if domain != AF_INET {
        return LINUX_EAFNOSUPPORT;
    }
    let known_flags = SOCK_TYPE_MASK | SOCK_NONBLOCK | SOCK_CLOEXEC;
    if (type_and_flags & !known_flags) != 0 {
        return LINUX_EINVAL;
    }
    let sock_type = type_and_flags & SOCK_TYPE_MASK;
    let rw = CapRights::SEND.union(CapRights::RECV);
    let (proto, bound_cap) = match sock_type {
        SOCK_STREAM => {
            if protocol != 0 && protocol != IPPROTO_TCP {
                return LINUX_EPROTONOSUPPORT;
            }
            let Ok((cap_h, _)) = cspace.find_net_proto_cap(rw, NetProtoMask::TCP_CONNECT) else {
                return LINUX_EACCES;
            };
            (LinuxSocketProto::TcpStream, cap_h)
        }
        SOCK_DGRAM => {
            if protocol != 0 && protocol != IPPROTO_UDP {
                return LINUX_EPROTONOSUPPORT;
            }
            let cap_res = cspace
                .find_net_proto_cap(rw, NetProtoMask::UDP)
                .or_else(|_| cspace.find_net_proto_cap(rw, NetProtoMask::DNS));
            let Ok((cap_h, _)) = cap_res else {
                return LINUX_EACCES;
            };
            (LinuxSocketProto::UdpDatagram, cap_h)
        }
        _ => return LINUX_EOPNOTSUPP,
    };

    let Some(slot) = state.alloc_fd_slot() else {
        return LINUX_EMFILE;
    };
    state.fds[slot] = Some(FdKind::NetSocket {
        proto,
        nonblocking: (type_and_flags & SOCK_NONBLOCK) != 0,
        cloexec: (type_and_flags & SOCK_CLOEXEC) != 0,
        bound_cap,
        local_port: 0,
        peer_addr: None,
        tcp_phase: LinuxTcpPhase::Unconnected,
        pending_error: 0,
        udp_rx_queue: Vec::new(),
    });
    slot as i64
}

fn handle_socket_bind<M: UserMemAccess>(
    state: &mut LinuxPersonalityState,
    arch_id: u8,
    fd: usize,
    addr_va: u64,
    addr_len: usize,
    mem: &M,
) -> i64 {
    let (_ip, port) = match read_sockaddr_in(mem, arch_id, addr_va, addr_len) {
        Ok(v) => v,
        Err(e) => return e,
    };
    match state.fds.get_mut(fd).and_then(|s| s.as_mut()) {
        Some(FdKind::NetSocket { local_port, .. }) => {
            *local_port = port;
            0
        }
        Some(_) => LINUX_ENOTSOCK,
        None => LINUX_EBADF,
    }
}

fn handle_socket_connect<M: UserMemAccess, N: SandboxNetBackend>(
    state: &mut LinuxPersonalityState,
    cspace: &CSpace,
    arch_id: u8,
    fd: usize,
    addr_va: u64,
    addr_len: usize,
    mem: &M,
    net: &mut N,
) -> i64 {
    let (dst_ip, dst_port) = match read_sockaddr_in(mem, arch_id, addr_va, addr_len) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if dst_port == 0 {
        return LINUX_EINVAL;
    }

    let (proto, nonblocking, bound_cap, tcp_phase) = match state.fds.get(fd).and_then(|s| s.as_ref())
    {
        Some(FdKind::NetSocket {
            proto,
            nonblocking,
            bound_cap,
            tcp_phase,
            ..
        }) => (*proto, *nonblocking, *bound_cap, *tcp_phase),
        Some(_) => return LINUX_ENOTSOCK,
        None => return LINUX_EBADF,
    };

    let rw = CapRights::SEND.union(CapRights::RECV);
    let verified_cap = match verify_socket_endpoint_cap(cspace, bound_cap, rw, proto, dst_ip, dst_port)
    {
        Ok(c) => c,
        Err(e) => return e,
    };

    if proto == LinuxSocketProto::UdpDatagram {
        if let Some(FdKind::NetSocket {
            bound_cap: bc,
            peer_addr,
            ..
        }) = state.fds[fd].as_mut()
        {
            *bc = verified_cap;
            *peer_addr = Some((dst_ip, dst_port));
        }
        return 0;
    }

    match tcp_phase {
        LinuxTcpPhase::Connected(_) => LINUX_EISCONN,
        LinuxTcpPhase::Connecting(conn) => match net.net_tcp_poll(state.pid, conn) {
            Ok(st) if st.connected => {
                if let Some(FdKind::NetSocket {
                    tcp_phase: ph, ..
                }) = state.fds[fd].as_mut()
                {
                    *ph = LinuxTcpPhase::Connected(conn);
                }
                LINUX_EISCONN
            }
            Ok(_) => LINUX_EALREADY,
            Err(e) => {
                let lerr = map_net_err_to_linux(e);
                if let Some(FdKind::NetSocket {
                    tcp_phase: ph,
                    pending_error,
                    ..
                }) = state.fds[fd].as_mut()
                {
                    *ph = LinuxTcpPhase::Closed;
                    *pending_error = (-lerr) as i32;
                }
                lerr
            }
        },
        LinuxTcpPhase::Unconnected | LinuxTcpPhase::Closed => {
            match net.net_tcp_connect(state.pid, dst_ip, dst_port, nonblocking) {
                Ok(out) => {
                    if let Some(FdKind::NetSocket {
                        bound_cap: bc,
                        local_port,
                        peer_addr,
                        tcp_phase: ph,
                        pending_error,
                        ..
                    }) = state.fds[fd].as_mut()
                    {
                        *bc = verified_cap;
                        *local_port = out.conn.local_port;
                        *peer_addr = Some((dst_ip, dst_port));
                        *pending_error = 0;
                        *ph = if out.connected {
                            LinuxTcpPhase::Connected(out.conn)
                        } else {
                            LinuxTcpPhase::Connecting(out.conn)
                        };
                    }
                    if out.connected {
                        0
                    } else {
                        LINUX_EINPROGRESS
                    }
                }
                Err(e) => map_net_err_to_linux(e),
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_socket_sendto<M: UserMemAccess, N: SandboxNetBackend>(
    state: &mut LinuxPersonalityState,
    cspace: &CSpace,
    arch_id: u8,
    fd: usize,
    buf_va: u64,
    count: usize,
    msg_flags: u64,
    dst_addr_va: u64,
    dst_addr_len: usize,
    mem: &M,
    net: &mut N,
) -> i64 {
    let (proto, sock_nonblock, bound_cap, local_port, peer_addr, mut tcp_phase, prev_err) =
        match state.fds.get_mut(fd).and_then(|s| s.as_mut()) {
            Some(FdKind::NetSocket {
                proto,
                nonblocking,
                bound_cap,
                local_port,
                peer_addr,
                tcp_phase,
                pending_error,
                ..
            }) => {
                let pe = *pending_error;
                *pending_error = 0;
                (
                    *proto,
                    *nonblocking,
                    *bound_cap,
                    *local_port,
                    *peer_addr,
                    *tcp_phase,
                    pe,
                )
            }
            Some(_) => return LINUX_ENOTSOCK,
            None => return LINUX_EBADF,
        };

    if prev_err != 0 {
        return -(prev_err as i64);
    }

    let clamped = count.min(4096);
    let mut kbuf = alloc::vec![0u8; clamped];
    if clamped > 0 {
        if let Err(e) = mem.read_user_bytes(buf_va, &mut kbuf) {
            return e;
        }
    }

    if proto == LinuxSocketProto::UdpDatagram {
        let target = if dst_addr_va != 0 {
            match read_sockaddr_in(mem, arch_id, dst_addr_va, dst_addr_len) {
                Ok(t) => t,
                Err(e) => return e,
            }
        } else if let Some(t) = peer_addr {
            t
        } else {
            return LINUX_EDESTADDRREQ;
        };
        if target.1 == 0 {
            return LINUX_EINVAL;
        }
        let verified_cap = match verify_socket_endpoint_cap(
            cspace,
            bound_cap,
            CapRights::SEND,
            LinuxSocketProto::UdpDatagram,
            target.0,
            target.1,
        ) {
            Ok(c) => c,
            Err(e) => return e,
        };
        let mut rx_tmp = alloc::vec![0u8; 1536];
        match net.net_udp_exchange(
            state.pid,
            local_port,
            target.0,
            target.1,
            &kbuf,
            &mut rx_tmp,
        ) {
            Ok((src_ip, src_port, rx_len)) => {
                if let Some(FdKind::NetSocket {
                    bound_cap: bc,
                    udp_rx_queue,
                    ..
                }) = state.fds[fd].as_mut()
                {
                    *bc = verified_cap;
                    if rx_len > 0 && udp_rx_queue.len() < 8 {
                        rx_tmp.truncate(rx_len);
                        udp_rx_queue.push((src_ip, src_port, rx_tmp));
                    }
                }
                clamped as i64
            }
            Err(NetServiceError::Timeout) => clamped as i64,
            Err(e) => map_net_err_to_linux(e),
        }
    } else {
        // TCP stream：每次傳送皆重新確認 CSpace 句柄未被撤銷
        let Some((dst_ip, dst_port)) = peer_addr else {
            return LINUX_ENOTCONN;
        };
        if verify_socket_endpoint_cap(
            cspace,
            bound_cap,
            CapRights::SEND,
            LinuxSocketProto::TcpStream,
            dst_ip,
            dst_port,
        )
        .is_err()
        {
            return LINUX_EACCES;
        }

        if let LinuxTcpPhase::Connecting(conn) = tcp_phase {
            match net.net_tcp_poll(state.pid, conn) {
                Ok(st) if st.connected => {
                    tcp_phase = LinuxTcpPhase::Connected(conn);
                    if let Some(FdKind::NetSocket { tcp_phase: ph, .. }) = state.fds[fd].as_mut() {
                        *ph = tcp_phase;
                    }
                }
                Ok(_) => return LINUX_EAGAIN,
                Err(e) => {
                    if let Some(FdKind::NetSocket { tcp_phase: ph, .. }) = state.fds[fd].as_mut() {
                        *ph = LinuxTcpPhase::Closed;
                    }
                    return map_net_err_to_linux(e);
                }
            }
        }

        let conn = match tcp_phase {
            LinuxTcpPhase::Connected(c) => c,
            LinuxTcpPhase::Unconnected => return LINUX_ENOTCONN,
            LinuxTcpPhase::Closed => return LINUX_EPIPE,
            LinuxTcpPhase::Connecting(_) => return LINUX_EAGAIN,
        };
        if clamped == 0 {
            return 0;
        }
        let nonblock = sock_nonblock || ((msg_flags & MSG_DONTWAIT) != 0);
        match net.net_tcp_send(state.pid, conn, &kbuf, nonblock) {
            Ok(sent) => sent as i64,
            Err(e) => {
                if e == NetServiceError::ConnectionReset {
                    if let Some(FdKind::NetSocket { tcp_phase: ph, .. }) = state.fds[fd].as_mut() {
                        *ph = LinuxTcpPhase::Closed;
                    }
                }
                map_net_err_to_linux(e)
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_socket_recvfrom<M: UserMemAccess, N: SandboxNetBackend>(
    state: &mut LinuxPersonalityState,
    cspace: &CSpace,
    arch_id: u8,
    fd: usize,
    buf_va: u64,
    count: usize,
    msg_flags: u64,
    src_addr_va: u64,
    src_addrlen_va: u64,
    mem: &M,
    net: &mut N,
) -> i64 {
    let (proto, sock_nonblock, bound_cap, peer_addr, mut tcp_phase, prev_err) =
        match state.fds.get_mut(fd).and_then(|s| s.as_mut()) {
            Some(FdKind::NetSocket {
                proto,
                nonblocking,
                bound_cap,
                peer_addr,
                tcp_phase,
                pending_error,
                ..
            }) => {
                let pe = *pending_error;
                *pending_error = 0;
                (
                    *proto,
                    *nonblocking,
                    *bound_cap,
                    *peer_addr,
                    *tcp_phase,
                    pe,
                )
            }
            Some(_) => return LINUX_ENOTSOCK,
            None => return LINUX_EBADF,
        };

    if prev_err != 0 {
        return -(prev_err as i64);
    }

    let clamped = count.min(4096);
    if proto == LinuxSocketProto::UdpDatagram {
        let cap_ok = cspace
            .check_net_proto(bound_cap, CapRights::RECV, NetProtoMask::UDP)
            .or_else(|_| cspace.check_net_proto(bound_cap, CapRights::RECV, NetProtoMask::DNS))
            .is_ok();
        if !cap_ok {
            return LINUX_EACCES;
        }
        let popped = match state.fds[fd].as_mut() {
            Some(FdKind::NetSocket { udp_rx_queue, .. }) if !udp_rx_queue.is_empty() => {
                Some(udp_rx_queue.remove(0))
            }
            _ => None,
        };
        let Some((src_ip, src_port, pkt)) = popped else {
            return LINUX_EAGAIN;
        };
        let copy_n = clamped.min(pkt.len());
        if copy_n > 0 {
            if let Err(e) = mem.write_user_bytes(buf_va, &pkt[..copy_n]) {
                return e;
            }
        }
        if src_addr_va != 0 {
            if let Err(e) = write_sockaddr_in(mem, arch_id, src_addr_va, src_addrlen_va, src_ip, src_port) {
                return e;
            }
        }
        copy_n as i64
    } else {
        let Some((dst_ip, dst_port)) = peer_addr else {
            return LINUX_ENOTCONN;
        };
        if verify_socket_endpoint_cap(
            cspace,
            bound_cap,
            CapRights::RECV,
            LinuxSocketProto::TcpStream,
            dst_ip,
            dst_port,
        )
        .is_err()
        {
            return LINUX_EACCES;
        }
        if clamped == 0 {
            return 0;
        }

        if let LinuxTcpPhase::Connecting(conn) = tcp_phase {
            match net.net_tcp_poll(state.pid, conn) {
                Ok(st) if st.connected => {
                    tcp_phase = LinuxTcpPhase::Connected(conn);
                    if let Some(FdKind::NetSocket { tcp_phase: ph, .. }) = state.fds[fd].as_mut() {
                        *ph = tcp_phase;
                    }
                }
                Ok(_) => return LINUX_EAGAIN,
                Err(e) => {
                    if let Some(FdKind::NetSocket { tcp_phase: ph, .. }) = state.fds[fd].as_mut() {
                        *ph = LinuxTcpPhase::Closed;
                    }
                    return map_net_err_to_linux(e);
                }
            }
        }

        let conn = match tcp_phase {
            LinuxTcpPhase::Connected(c) => c,
            LinuxTcpPhase::Unconnected => return LINUX_ENOTCONN,
            LinuxTcpPhase::Closed => return 0,
            LinuxTcpPhase::Connecting(_) => return LINUX_EAGAIN,
        };

        let nonblock = sock_nonblock || ((msg_flags & MSG_DONTWAIT) != 0);
        let mut kbuf = alloc::vec![0u8; clamped];
        match net.net_tcp_recv(state.pid, conn, &mut kbuf, nonblock) {
            Ok(out) => {
                if out.data_len > 0 {
                    if let Err(e) = mem.write_user_bytes(buf_va, &kbuf[..out.data_len]) {
                        return e;
                    }
                }
                if src_addr_va != 0 {
                    if let Err(e) =
                        write_sockaddr_in(mem, arch_id, src_addr_va, src_addrlen_va, dst_ip, dst_port)
                    {
                        return e;
                    }
                }
                out.data_len as i64
            }
            Err(e) => {
                if e == NetServiceError::ConnectionReset {
                    if let Some(FdKind::NetSocket { tcp_phase: ph, .. }) = state.fds[fd].as_mut() {
                        *ph = LinuxTcpPhase::Closed;
                    }
                }
                map_net_err_to_linux(e)
            }
        }
    }
}

fn handle_socket_shutdown<N: SandboxNetBackend>(
    state: &mut LinuxPersonalityState,
    fd: usize,
    how: u64,
    net: &mut N,
) -> i64 {
    if how > 2 {
        return LINUX_EINVAL;
    }
    match state.fds.get_mut(fd).and_then(|s| s.as_mut()) {
        Some(FdKind::NetSocket {
            tcp_phase,
            nonblocking,
            ..
        }) => {
            if let LinuxTcpPhase::Connecting(conn) | LinuxTcpPhase::Connected(conn) = *tcp_phase {
                let _ = net.net_tcp_close(state.pid, conn, *nonblocking);
                *tcp_phase = LinuxTcpPhase::Closed;
            }
            0
        }
        Some(_) => LINUX_ENOTSOCK,
        None => LINUX_EBADF,
    }
}

fn handle_getsockname<M: UserMemAccess>(
    state: &LinuxPersonalityState,
    arch_id: u8,
    fd: usize,
    addr_va: u64,
    addrlen_va: u64,
    want_peer: bool,
    mem: &M,
) -> i64 {
    match state.fds.get(fd).and_then(|s| s.as_ref()) {
        Some(FdKind::NetSocket {
            local_port,
            peer_addr,
            ..
        }) => {
            let (ip, port) = if want_peer {
                match peer_addr {
                    Some(p) => *p,
                    None => return LINUX_ENOTCONN,
                }
            } else {
                ([0, 0, 0, 0], *local_port)
            };
            match write_sockaddr_in(mem, arch_id, addr_va, addrlen_va, ip, port) {
                Ok(()) => 0,
                Err(e) => e,
            }
        }
        Some(_) => LINUX_ENOTSOCK,
        None => LINUX_EBADF,
    }
}

fn handle_setsockopt(
    state: &LinuxPersonalityState,
    fd: usize,
    level: u64,
    optname: u64,
) -> i64 {
    match state.fds.get(fd).and_then(|s| s.as_ref()) {
        Some(FdKind::NetSocket { .. }) => match (level, optname) {
            (SOL_SOCKET, SO_REUSEADDR | SO_KEEPALIVE | SO_SNDBUF | SO_RCVBUF)
            | (IPPROTO_TCP, TCP_NODELAY) => 0,
            _ => 0,
        },
        Some(_) => LINUX_ENOTSOCK,
        None => LINUX_EBADF,
    }
}

fn handle_getsockopt<M: UserMemAccess>(
    state: &mut LinuxPersonalityState,
    arch_id: u8,
    fd: usize,
    level: u64,
    optname: u64,
    optval_va: u64,
    optlen_va: u64,
    mem: &M,
) -> i64 {
    let val_u32 = match state.fds.get_mut(fd).and_then(|s| s.as_mut()) {
        Some(FdKind::NetSocket {
            proto,
            pending_error,
            ..
        }) => match (level, optname) {
            (SOL_SOCKET, SO_ERROR) => {
                let e = *pending_error;
                *pending_error = 0;
                e as u32
            }
            (SOL_SOCKET, SO_TYPE) => match proto {
                LinuxSocketProto::TcpStream => SOCK_STREAM as u32,
                LinuxSocketProto::UdpDatagram => SOCK_DGRAM as u32,
            },
            (SOL_SOCKET, SO_RCVBUF | SO_SNDBUF) => 8192,
            _ => 0,
        },
        Some(_) => return LINUX_ENOTSOCK,
        None => return LINUX_EBADF,
    };

    if optval_va == 0 || optlen_va == 0 {
        return LINUX_EFAULT;
    }
    let mut len_buf = [0u8; 4];
    if let Err(e) = mem.read_user_bytes(optlen_va, &mut len_buf) {
        return e;
    }
    let avail = decode_arch_u32(arch_id, len_buf) as usize;
    if avail < 4 {
        return LINUX_EINVAL;
    }
    if let Err(e) = mem.write_user_bytes(optval_va, &encode_arch_u32(arch_id, val_u32)) {
        return e;
    }
    if let Err(e) = mem.write_user_bytes(optlen_va, &encode_arch_u32(arch_id, 4)) {
        return e;
    }
    0
}

fn handle_fcntl(
    state: &mut LinuxPersonalityState,
    fd: usize,
    cmd: u64,
    arg: u64,
) -> i64 {
    let Some(slot) = state.fds.get_mut(fd).and_then(|s| s.as_mut()) else {
        return LINUX_EBADF;
    };
    match cmd {
        F_GETFD => match slot {
            FdKind::NetSocket { cloexec, .. } => {
                if *cloexec {
                    FD_CLOEXEC as i64
                } else {
                    0
                }
            }
            _ => 0,
        },
        F_SETFD => {
            if let FdKind::NetSocket { cloexec, .. } = slot {
                *cloexec = (arg & FD_CLOEXEC) != 0;
            }
            0
        }
        F_GETFL => match slot {
            FdKind::NetSocket { nonblocking, .. } => {
                (O_RDWR | if *nonblocking { O_NONBLOCK } else { 0 }) as i64
            }
            FdKind::RegularFile {
                readable,
                writable,
                append,
                ..
            } => {
                let acc = match (*readable, *writable) {
                    (true, true) => O_RDWR,
                    (false, true) => O_WRONLY,
                    _ => O_RDONLY,
                };
                (acc | if *append { O_APPEND } else { 0 }) as i64
            }
            FdKind::Stdin | FdKind::VirtualFile { .. } => O_RDONLY as i64,
            FdKind::Stdout | FdKind::Stderr => O_WRONLY as i64,
        },
        F_SETFL => {
            if let FdKind::NetSocket { nonblocking, .. } = slot {
                *nonblocking = (arg & O_NONBLOCK) != 0;
            }
            0
        }
        F_DUPFD | F_DUPFD_CLOEXEC => {
            let min_fd = arg as usize;
            let cloned = match slot {
                FdKind::Stdin => FdKind::Stdin,
                FdKind::Stdout => FdKind::Stdout,
                FdKind::Stderr => FdKind::Stderr,
                FdKind::VirtualFile { content, offset } => FdKind::VirtualFile {
                    content: content.clone(),
                    offset: *offset,
                },
                FdKind::RegularFile { .. } | FdKind::NetSocket { .. } => {
                    return LINUX_EOPNOTSUPP;
                }
            };
            if min_fd >= MAX_PROCESS_FDS {
                return LINUX_EINVAL;
            }
            let dst = if let Some(i) = (min_fd..state.fds.len()).find(|&i| state.fds[i].is_none()) {
                i
            } else {
                let target = min_fd.max(state.fds.len());
                if target >= MAX_PROCESS_FDS {
                    return LINUX_EMFILE;
                }
                state.fds.resize_with(target + 1, || None);
                target
            };
            state.fds[dst] = Some(cloned);
            dst as i64
        }
        _ => LINUX_EINVAL,
    }
}

fn handle_ioctl<M: UserMemAccess>(
    state: &mut LinuxPersonalityState,
    arch_id: u8,
    fd: usize,
    req: u64,
    arg_va: u64,
    mem: &M,
) -> i64 {
    let Some(slot) = state.fds.get_mut(fd).and_then(|s| s.as_mut()) else {
        return LINUX_EBADF;
    };
    if req == FIONBIO {
        let mut raw = [0u8; 4];
        if let Err(e) = mem.read_user_bytes(arg_va, &mut raw) {
            return e;
        }
        let val = decode_arch_u32(arch_id, raw);
        if let FdKind::NetSocket { nonblocking, .. } = slot {
            *nonblocking = val != 0;
            return 0;
        }
        return LINUX_ENOTSOCK;
    }
    LINUX_EINVAL
}

fn handle_poll_fds<M: UserMemAccess, N: SandboxNetBackend>(
    state: &mut LinuxPersonalityState,
    arch_id: u8,
    fds_va: u64,
    nfds: usize,
    mem: &M,
    net: &mut N,
) -> i64 {
    if nfds > 32 {
        return LINUX_EINVAL;
    }
    let mut ready_count = 0i64;
    for i in 0..nfds {
        let entry_va = fds_va.wrapping_add((i * 8) as u64);
        let mut raw = [0u8; 8];
        if let Err(e) = mem.read_user_bytes(entry_va, &mut raw) {
            return e;
        }
        let fd_i32 = decode_arch_u32(arch_id, [raw[0], raw[1], raw[2], raw[3]]) as i32;
        let events = decode_arch_u16(arch_id, [raw[4], raw[5]]);
        let mut revents = 0u16;

        if fd_i32 >= 0 {
            let fd = fd_i32 as usize;
            match state.fds.get_mut(fd).and_then(|s| s.as_mut()) {
                None => {
                    revents = POLLNVAL;
                }
                Some(FdKind::Stdin) => {}
                Some(FdKind::Stdout | FdKind::Stderr) => {
                    revents = events & POLLOUT;
                }
                Some(FdKind::VirtualFile { .. } | FdKind::RegularFile { .. }) => {
                    revents = events & (POLLIN | POLLOUT);
                }
                Some(FdKind::NetSocket {
                    proto,
                    tcp_phase,
                    pending_error,
                    udp_rx_queue,
                    ..
                }) => {
                    if *proto == LinuxSocketProto::UdpDatagram {
                        if !udp_rx_queue.is_empty() {
                            revents |= events & POLLIN;
                        }
                        revents |= events & POLLOUT;
                    } else {
                        match *tcp_phase {
                            LinuxTcpPhase::Unconnected => {}
                            LinuxTcpPhase::Closed => {
                                revents |= POLLHUP | (events & (POLLIN | POLLRDHUP));
                                if *pending_error != 0 {
                                    revents |= POLLERR;
                                }
                            }
                            LinuxTcpPhase::Connecting(conn) | LinuxTcpPhase::Connected(conn) => {
                                match net.net_tcp_poll(state.pid, conn) {
                                    Ok(st) => {
                                        if st.connected {
                                            *tcp_phase = LinuxTcpPhase::Connected(conn);
                                        }
                                        if st.readable || st.eof {
                                            revents |= events & POLLIN;
                                        }
                                        if st.writable {
                                            revents |= events & POLLOUT;
                                        }
                                        if st.eof {
                                            revents |= events & POLLRDHUP;
                                        }
                                        if st.closed {
                                            *tcp_phase = LinuxTcpPhase::Closed;
                                            revents |= POLLHUP;
                                        }
                                    }
                                    Err(e) => {
                                        let lerr = map_net_err_to_linux(e);
                                        *pending_error = (-lerr) as i32;
                                        *tcp_phase = LinuxTcpPhase::Closed;
                                        revents |= POLLERR | POLLHUP | (events & (POLLIN | POLLOUT));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        if let Err(e) = mem.write_user_bytes(entry_va.wrapping_add(6), &encode_arch_u16(arch_id, revents)) {
            return e;
        }
        if revents != 0 {
            ready_count += 1;
        }
    }
    ready_count
}

/// Linux `sys_socketcall(int call, unsigned long *args)` 多工入口（支援 Big-Endian s390x 與 32-bit x86）
fn handle_socketcall<M: UserMemAccess, N: SandboxNetBackend>(
    state: &mut LinuxPersonalityState,
    cspace: &CSpace,
    arch_id: u8,
    call: u64,
    argv_va: u64,
    mem: &M,
    net: &mut N,
) -> i64 {
    let needed = match call {
        1 | 2 | 3 | 6 | 7 => 3usize, // SOCKET, BIND, CONNECT, GETSOCKNAME, GETPEERNAME
        4 | 13 => 2usize,            // LISTEN, SHUTDOWN
        9 | 10 => 4usize,            // SEND, RECV
        14 | 15 => 5usize,           // SETSOCKOPT, GETSOCKOPT
        11 | 12 => 6usize,           // SENDTO, RECVFROM
        _ => return LINUX_EINVAL,
    };
    let word = if arch_is_32bit(arch_id) { 4u64 } else { 8u64 };
    let mut a = [0u64; 6];
    for (i, slot) in a.iter_mut().take(needed).enumerate() {
        match read_arch_ulong(mem, arch_id, argv_va.wrapping_add((i as u64) * word)) {
            Ok(v) => *slot = v,
            Err(e) => return e,
        }
    }
    match call {
        1 => handle_socket_create(state, cspace, a[0], a[1], a[2]),
        2 => handle_socket_bind(state, arch_id, a[0] as usize, a[1], a[2] as usize, mem),
        3 => handle_socket_connect(state, cspace, arch_id, a[0] as usize, a[1], a[2] as usize, mem, net),
        4 => match state.fds.get(a[0] as usize).and_then(|s| s.as_ref()) {
            Some(FdKind::NetSocket { .. }) => LINUX_EACCES,
            Some(_) => LINUX_ENOTSOCK,
            None => LINUX_EBADF,
        },
        6 => handle_getsockname(state, arch_id, a[0] as usize, a[1], a[2], false, mem),
        7 => handle_getsockname(state, arch_id, a[0] as usize, a[1], a[2], true, mem),
        9 => handle_socket_sendto(state, cspace, arch_id, a[0] as usize, a[1], a[2] as usize, a[3], 0, 0, mem, net),
        10 => handle_socket_recvfrom(state, cspace, arch_id, a[0] as usize, a[1], a[2] as usize, a[3], 0, 0, mem, net),
        11 => handle_socket_sendto(state, cspace, arch_id, a[0] as usize, a[1], a[2] as usize, a[3], a[4], a[5] as usize, mem, net),
        12 => handle_socket_recvfrom(state, cspace, arch_id, a[0] as usize, a[1], a[2] as usize, a[3], a[4], a[5], mem, net),
        13 => handle_socket_shutdown(state, a[0] as usize, a[1], net),
        14 => handle_setsockopt(state, a[0] as usize, a[1], a[2]),
        15 => handle_getsockopt(state, arch_id, a[0] as usize, a[1], a[2], a[3], a[4], mem),
        _ => LINUX_EINVAL,
    }
}

// =============================================================================
// Linux 行程 stdout/stderr 視窗畫布渲染器（純 5x7 點陣）
// =============================================================================
const fn console_glyph_5x7(ch: u8) -> [u8; 7] {
    match ch.to_ascii_uppercase() {
        b'0' => [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E],
        b'1' => [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
        b'2' => [0x0E, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1F],
        b'3' => [0x1F, 0x02, 0x04, 0x06, 0x01, 0x11, 0x0E],
        b'4' => [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
        b'5' => [0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E],
        b'6' => [0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E],
        b'7' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        b'8' => [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
        b'9' => [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C],
        b'A' => [0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        b'B' => [0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E],
        b'C' => [0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E],
        b'D' => [0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C],
        b'E' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F],
        b'F' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10],
        b'G' => [0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F],
        b'H' => [0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        b'I' => [0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        b'J' => [0x01, 0x01, 0x01, 0x01, 0x11, 0x11, 0x0E],
        b'K' => [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
        b'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F],
        b'M' => [0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11],
        b'N' => [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
        b'O' => [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        b'P' => [0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10],
        b'Q' => [0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D],
        b'R' => [0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11],
        b'S' => [0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E],
        b'T' => [0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        b'U' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        b'V' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04],
        b'W' => [0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11],
        b'X' => [0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11],
        b'Y' => [0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04],
        b'Z' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F],
        b':' => [0x00, 0x04, 0x04, 0x00, 0x04, 0x04, 0x00],
        b'.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C],
        b'-' => [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00],
        b'/' => [0x01, 0x02, 0x02, 0x04, 0x08, 0x08, 0x10],
        b'=' => [0x00, 0x00, 0x1F, 0x00, 0x1F, 0x00, 0x00],
        b'[' => [0x0E, 0x08, 0x08, 0x08, 0x08, 0x08, 0x0E],
        b']' => [0x0E, 0x02, 0x02, 0x02, 0x02, 0x02, 0x0E],
        b'_' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1F],
        b'!' => [0x04, 0x04, 0x04, 0x04, 0x04, 0x00, 0x04],
        _ => [0; 7],
    }
}

fn draw_console_line(canvas: &mut [u32], x: u32, y: u32, text: &str, color: u32) {
    let w = USER_WIN_CANVAS_WIDTH as usize;
    let h = USER_WIN_CANVAS_HEIGHT as usize;
    let mut cx = x;
    for b in text.bytes() {
        if cx + 6 > USER_WIN_CANVAS_WIDTH {
            break;
        }
        if b != b' ' {
            let g = console_glyph_5x7(b);
            for (ry, &bits) in g.iter().enumerate() {
                let py = (y as usize) + ry;
                if py >= h {
                    break;
                }
                for rx in 0..5usize {
                    if (bits & (1 << (4 - rx))) != 0 {
                        let px = (cx as usize) + rx;
                        if px < w {
                            canvas[py * w + px] = color;
                        }
                    }
                }
            }
        }
        cx += 6;
    }
}

/// 將 Linux 行程的 `stdout`/`stderr` 緩衝直接繪製到 320x200 沙盒視窗畫布
pub fn render_linux_console_to_canvas(state: &LinuxPersonalityState, canvas: &mut [u32]) {
    let bg = 0xFF0F_172Au32;
    let bar = 0xFF1E_293Bu32;
    let accent = 0xFF38_BDF8u32;
    let fg = 0xFFE2_E8F0u32;

    canvas.fill(bg);
    let w = USER_WIN_CANVAS_WIDTH as usize;
    for y in 0..16usize {
        for x in 0..w {
            canvas[y * w + x] = if y < 2 { accent } else { bar };
        }
    }
    let header = format!(
        "LINUX ABI [PID {}] SYSCALLS {}",
        state.pid, state.syscalls_handled
    );
    draw_console_line(canvas, 6, 5, &header, accent);

    let text = state.stdout_str();
    let lines: Vec<&str> = text.lines().collect();
    let start = lines.len().saturating_sub(17);
    for (idx, line) in lines[start..].iter().enumerate() {
        let ly = 22 + (idx as u32) * 10;
        if ly + 8 > USER_WIN_CANVAS_HEIGHT {
            break;
        }
        draw_console_line(canvas, 6, ly, line, fg);
    }
}


// =============================================================================
// 階段 16C-3：三架構真實 Linux ABI 實機探針機器碼產生器（零 unsafe）
// 流程：openat("/etc/os-release") -> read -> write(stdout) -> close
//       openat("/home/linux-probe.txt", O_RDWR|O_CREAT|O_TRUNC) -> write -> close
//       write(stdout, banner) -> loop { sched_yield() }
// =============================================================================
pub fn emit_linux_probe_code_bytes(arch_id: u8, code_base: u64) -> Vec<u8> {
    const STR_OS_REL: &[u8] = b"/etc/os-release\0";
    const STR_OUT_PATH: &[u8] = b"/home/linux-probe.txt\0";
    const STR_FILE_DATA: &[u8] = b"LINUX ABI 16C VERIFIED ON LIBERATE OS\n";
    const STR_BANNER: &[u8] = b"=== LIBERATE 16C LINUX ABI LIVE ===\nSAVED /home/linux-probe.txt\n--- /etc/os-release ---\n";
    const OFF_OS_REL: u64 = 0x300;
    const OFF_OUT_PATH: u64 = 0x320;
    const OFF_FILE_DATA: u64 = 0x350;
    const OFF_BANNER: u64 = 0x380;
    const BUF_VA: u64 = USER_ABI_HEAP_VADDR + 0x100;

    let va_os = code_base + OFF_OS_REL;
    let va_out = code_base + OFF_OUT_PATH;
    let va_data = code_base + OFF_FILE_DATA;
    let va_ban = code_base + OFF_BANNER;

    let mut img = alloc::vec![0u8; 0x480];
    img[OFF_OS_REL as usize..OFF_OS_REL as usize + STR_OS_REL.len()].copy_from_slice(STR_OS_REL);
    img[OFF_OUT_PATH as usize..OFF_OUT_PATH as usize + STR_OUT_PATH.len()].copy_from_slice(STR_OUT_PATH);
    img[OFF_FILE_DATA as usize..OFF_FILE_DATA as usize + STR_FILE_DATA.len()].copy_from_slice(STR_FILE_DATA);
    img[OFF_BANNER as usize..OFF_BANNER as usize + STR_BANNER.len()].copy_from_slice(STR_BANNER);

    let mut c: Vec<u8> = Vec::with_capacity(512);
    match arch_id {
        // x86_64: 原生 `syscall` (0x0F 0x05)
        1 => {
            let mov_rax = |b: &mut Vec<u8>, v: u64| { b.extend_from_slice(&[0x48, 0xB8]); b.extend_from_slice(&v.to_le_bytes()); };
            let mov_rdi = |b: &mut Vec<u8>, v: u64| { b.extend_from_slice(&[0x48, 0xBF]); b.extend_from_slice(&v.to_le_bytes()); };
            let mov_rsi = |b: &mut Vec<u8>, v: u64| { b.extend_from_slice(&[0x48, 0xBE]); b.extend_from_slice(&v.to_le_bytes()); };
            let mov_rdx = |b: &mut Vec<u8>, v: u64| { b.extend_from_slice(&[0x48, 0xBA]); b.extend_from_slice(&v.to_le_bytes()); };
            let mov_r10 = |b: &mut Vec<u8>, v: u64| { b.extend_from_slice(&[0x49, 0xBA]); b.extend_from_slice(&v.to_le_bytes()); };

            // 1. write(1, STR_BANNER, len)
            mov_rax(&mut c, 1); mov_rdi(&mut c, 1); mov_rsi(&mut c, va_ban); mov_rdx(&mut c, STR_BANNER.len() as u64);
            c.extend_from_slice(&[0x0F, 0x05]);

            // 2. fd = openat(AT_FDCWD, "/etc/os-release", O_RDONLY, 0) -> r12 = fd
            mov_rax(&mut c, 257); mov_rdi(&mut c, AT_FDCWD as u64); mov_rsi(&mut c, va_os); mov_rdx(&mut c, O_RDONLY); mov_r10(&mut c, 0);
            c.extend_from_slice(&[0x0F, 0x05]);
            c.extend_from_slice(&[0x49, 0x89, 0xC4]); // mov r12, rax

            // 3. n = read(r12, BUF_VA, 192) -> r13 = n
            mov_rax(&mut c, 0);
            c.extend_from_slice(&[0x4C, 0x89, 0xE7]); // mov rdi, r12
            mov_rsi(&mut c, BUF_VA); mov_rdx(&mut c, 192);
            c.extend_from_slice(&[0x0F, 0x05]);
            c.extend_from_slice(&[0x49, 0x89, 0xC5]); // mov r13, rax

            // 4. write(1, BUF_VA, r13)
            mov_rax(&mut c, 1); mov_rdi(&mut c, 1); mov_rsi(&mut c, BUF_VA);
            c.extend_from_slice(&[0x4C, 0x89, 0xEA]); // mov rdx, r13
            c.extend_from_slice(&[0x0F, 0x05]);

            // 5. close(r12)
            mov_rax(&mut c, 3); c.extend_from_slice(&[0x4C, 0x89, 0xE7]);
            c.extend_from_slice(&[0x0F, 0x05]);

            // 6. fd2 = openat(AT_FDCWD, "/home/linux-probe.txt", O_RDWR|O_CREAT|O_TRUNC, 0644) -> r12 = fd2
            mov_rax(&mut c, 257); mov_rdi(&mut c, AT_FDCWD as u64); mov_rsi(&mut c, va_out);
            mov_rdx(&mut c, O_RDWR | O_CREAT | O_TRUNC); mov_r10(&mut c, 0o644);
            c.extend_from_slice(&[0x0F, 0x05]);
            c.extend_from_slice(&[0x49, 0x89, 0xC4]); // mov r12, rax

            // 7. write(r12, STR_FILE_DATA, len)
            mov_rax(&mut c, 1); c.extend_from_slice(&[0x4C, 0x89, 0xE7]);
            mov_rsi(&mut c, va_data); mov_rdx(&mut c, STR_FILE_DATA.len() as u64);
            c.extend_from_slice(&[0x0F, 0x05]);

            // 8. close(r12)
            mov_rax(&mut c, 3); c.extend_from_slice(&[0x4C, 0x89, 0xE7]);
            c.extend_from_slice(&[0x0F, 0x05]);

            // 9. loop: sched_yield (nr=24)
            let loop_pos = c.len();
            mov_rax(&mut c, 24);
            c.extend_from_slice(&[0x0F, 0x05]);
            let rel = (loop_pos as isize) - ((c.len() + 2) as isize);
            c.extend_from_slice(&[0xEB, rel as i8 as u8]);
        }
        // AArch64: `svc #0` + asm-generic Linux syscalls (openat=56, close=57, read=63, write=64, sched_yield=124)
        2 => {
            let emit = |b: &mut Vec<u8>, insn: u32| b.extend_from_slice(&insn.to_le_bytes());
            let mov_imm = |b: &mut Vec<u8>, rd: u32, v: u64| {
                emit(b, 0xD280_0000 | (((v & 0xFFFF) as u32) << 5) | rd); // movz
                if (v >> 16) != 0 {
                    emit(b, 0xF2A0_0000 | ((((v >> 16) & 0xFFFF) as u32) << 5) | rd); // movk lsl #16
                }
                if (v >> 32) != 0 {
                    emit(b, 0xF2C0_0000 | ((((v >> 32) & 0xFFFF) as u32) << 5) | rd); // movk lsl #32
                }
            };
            let mov_reg = |b: &mut Vec<u8>, rd: u32, rm: u32| {
                emit(b, 0xAA00_03E0 | (rm << 16) | rd); // orr rd, xzr, rm
            };
            let svc0 = |b: &mut Vec<u8>| emit(b, 0xD400_0001);

            // 1. write(1, va_ban, len)
            mov_imm(&mut c, 8, 64); mov_imm(&mut c, 0, 1); mov_imm(&mut c, 1, va_ban); mov_imm(&mut c, 2, STR_BANNER.len() as u64); svc0(&mut c);
            // 2. openat(-100, va_os, O_RDONLY, 0) -> x19
            mov_imm(&mut c, 8, 56); emit(&mut c, 0x9280_0C60); // movn x0, #99 => -100
            mov_imm(&mut c, 1, va_os); mov_imm(&mut c, 2, O_RDONLY); mov_imm(&mut c, 3, 0); svc0(&mut c);
            mov_reg(&mut c, 19, 0);
            // 3. read(x19, BUF_VA, 192) -> x20
            mov_imm(&mut c, 8, 63); mov_reg(&mut c, 0, 19); mov_imm(&mut c, 1, BUF_VA); mov_imm(&mut c, 2, 192); svc0(&mut c);
            mov_reg(&mut c, 20, 0);
            // 4. write(1, BUF_VA, x20)
            mov_imm(&mut c, 8, 64); mov_imm(&mut c, 0, 1); mov_imm(&mut c, 1, BUF_VA); mov_reg(&mut c, 2, 20); svc0(&mut c);
            // 5. close(x19)
            mov_imm(&mut c, 8, 57); mov_reg(&mut c, 0, 19); svc0(&mut c);
            // 6. openat(-100, va_out, O_RDWR|O_CREAT|O_TRUNC, 0644) -> x19
            mov_imm(&mut c, 8, 56); emit(&mut c, 0x9280_0C60);
            mov_imm(&mut c, 1, va_out); mov_imm(&mut c, 2, O_RDWR | O_CREAT | O_TRUNC); mov_imm(&mut c, 3, 0o644); svc0(&mut c);
            mov_reg(&mut c, 19, 0);
            // 7. write(x19, va_data, len)
            mov_imm(&mut c, 8, 64); mov_reg(&mut c, 0, 19); mov_imm(&mut c, 1, va_data); mov_imm(&mut c, 2, STR_FILE_DATA.len() as u64); svc0(&mut c);
            // 8. close(x19)
            mov_imm(&mut c, 8, 57); mov_reg(&mut c, 0, 19); svc0(&mut c);
            // 9. loop: sched_yield (124)
            let loop_off = c.len();
            mov_imm(&mut c, 8, 124); svc0(&mut c);
            let delta_insns = (((loop_off as isize) - (c.len() as isize)) / 4) as i32;
            emit(&mut c, 0x1400_0000 | ((delta_insns as u32) & 0x03FF_FFFF));
        }
        // IBM Z (s390x): `svc 0` (0x0A 0x00), %r1=nr, %r2..%r5=args, asm-generic Linux syscalls (>= 17)
        10 => {
            let lghi = |b: &mut Vec<u8>, r: u8, imm: i16| {
                let ib = (imm as u16).to_be_bytes();
                b.extend_from_slice(&[0xA7, ((r & 0xF) << 4) | 0x09, ib[0], ib[1]]);
            };
            let li_u64 = |b: &mut Vec<u8>, r: u8, val: u64| {
                let lo = (val & 0xFFFF_FFFF) as u32;
                let hi = (val >> 32) as u32;
                if hi == 0 && lo <= 0x7FFF {
                    lghi(b, r, lo as i16);
                } else {
                    lghi(b, r, 0);
                    let lb = lo.to_be_bytes();
                    b.extend_from_slice(&[0xC0, ((r & 0xF) << 4) | 0x09, lb[0], lb[1], lb[2], lb[3]]); // IILF
                    if hi != 0 {
                        let hb = hi.to_be_bytes();
                        b.extend_from_slice(&[0xC0, ((r & 0xF) << 4) | 0x08, hb[0], hb[1], hb[2], hb[3]]); // IIHF
                    }
                }
            };
            let lgr = |b: &mut Vec<u8>, r1: u8, r2: u8| {
                b.extend_from_slice(&[0xB9, 0x04, 0x00, ((r1 & 0xF) << 4) | (r2 & 0xF)]);
            };
            let svc0 = |b: &mut Vec<u8>| b.extend_from_slice(&[0x0A, 0x00]);

            // 1. write(1, va_ban, len)
            li_u64(&mut c, 1, 64); li_u64(&mut c, 2, 1); li_u64(&mut c, 3, va_ban); li_u64(&mut c, 4, STR_BANNER.len() as u64); svc0(&mut c);
            // 2. openat(-100, va_os, O_RDONLY, 0) -> %r8 = fd
            li_u64(&mut c, 1, 56); lghi(&mut c, 2, -100); li_u64(&mut c, 3, va_os); li_u64(&mut c, 4, O_RDONLY); li_u64(&mut c, 5, 0); svc0(&mut c);
            lgr(&mut c, 8, 2);
            // 3. read(%r8, BUF_VA, 192) -> %r9 = n
            li_u64(&mut c, 1, 63); lgr(&mut c, 2, 8); li_u64(&mut c, 3, BUF_VA); li_u64(&mut c, 4, 192); svc0(&mut c);
            lgr(&mut c, 9, 2);
            // 4. write(1, BUF_VA, %r9)
            li_u64(&mut c, 1, 64); li_u64(&mut c, 2, 1); li_u64(&mut c, 3, BUF_VA); lgr(&mut c, 4, 9); svc0(&mut c);
            // 5. close(%r8)
            li_u64(&mut c, 1, 57); lgr(&mut c, 2, 8); svc0(&mut c);
            // 6. openat(-100, va_out, O_RDWR|O_CREAT|O_TRUNC, 0644) -> %r8 = fd2
            li_u64(&mut c, 1, 56); lghi(&mut c, 2, -100); li_u64(&mut c, 3, va_out);
            li_u64(&mut c, 4, O_RDWR | O_CREAT | O_TRUNC); li_u64(&mut c, 5, 0o644); svc0(&mut c);
            lgr(&mut c, 8, 2);
            // 7. write(%r8, va_data, len)
            li_u64(&mut c, 1, 64); lgr(&mut c, 2, 8); li_u64(&mut c, 3, va_data); li_u64(&mut c, 4, STR_FILE_DATA.len() as u64); svc0(&mut c);
            // 8. close(%r8)
            li_u64(&mut c, 1, 57); lgr(&mut c, 2, 8); svc0(&mut c);
            // 9. loop: sched_yield (124)
            let loop_off = c.len();
            li_u64(&mut c, 1, 124); svc0(&mut c);
            let rel_hw = ((loop_off as isize) - (c.len() as isize)) / 2;
            let rb = (rel_hw as i16).to_be_bytes();
            c.extend_from_slice(&[0xA7, 0xF4, rb[0], rb[1]]); // BRC 15, rel_hw
        }
        // RISC-V 64: `ecall` (0x00000073) + asm-generic Linux syscalls
        _ => {
            let emit = |b: &mut Vec<u8>, insn: u32| b.extend_from_slice(&insn.to_le_bytes());
            let addi = |b: &mut Vec<u8>, rd: u32, rs1: u32, imm: i32| {
                emit(b, (((imm as u32) & 0xFFF) << 20) | (rs1 << 15) | (rd << 7) | 0x13);
            };
            let lui = |b: &mut Vec<u8>, rd: u32, imm20: u32| {
                emit(b, (imm20 & 0xFFFF_F000) | (rd << 7) | 0x37);
            };
            let li32 = |b: &mut Vec<u8>, rd: u32, val: u32| {
                let lo = (val as i32) << 20 >> 20;
                let hi = val.wrapping_sub(lo as u32);
                if hi != 0 {
                    lui(b, rd, hi);
                    if lo != 0 { addi(b, rd, rd, lo); }
                } else {
                    addi(b, rd, 0, lo);
                }
            };
            let ecall = |b: &mut Vec<u8>| emit(b, 0x0000_0073);

            // 1. write(1, va_ban, len)
            li32(&mut c, 17, 64); li32(&mut c, 10, 1); li32(&mut c, 11, va_ban as u32); li32(&mut c, 12, STR_BANNER.len() as u32); ecall(&mut c);
            // 2. openat(-100, va_os, O_RDONLY, 0) -> s2 (x18)
            li32(&mut c, 17, 56); addi(&mut c, 10, 0, -100); li32(&mut c, 11, va_os as u32); li32(&mut c, 12, O_RDONLY as u32); li32(&mut c, 13, 0); ecall(&mut c);
            addi(&mut c, 18, 10, 0);
            // 3. read(s2, BUF_VA, 192) -> s3 (x19)
            li32(&mut c, 17, 63); addi(&mut c, 10, 18, 0); li32(&mut c, 11, BUF_VA as u32); li32(&mut c, 12, 192); ecall(&mut c);
            addi(&mut c, 19, 10, 0);
            // 4. write(1, BUF_VA, s3)
            li32(&mut c, 17, 64); li32(&mut c, 10, 1); li32(&mut c, 11, BUF_VA as u32); addi(&mut c, 12, 19, 0); ecall(&mut c);
            // 5. close(s2)
            li32(&mut c, 17, 57); addi(&mut c, 10, 18, 0); ecall(&mut c);
            // 6. openat(-100, va_out, O_RDWR|O_CREAT|O_TRUNC, 0644) -> s2
            li32(&mut c, 17, 56); addi(&mut c, 10, 0, -100); li32(&mut c, 11, va_out as u32);
            li32(&mut c, 12, (O_RDWR | O_CREAT | O_TRUNC) as u32); li32(&mut c, 13, 0o644); ecall(&mut c);
            addi(&mut c, 18, 10, 0);
            // 7. write(s2, va_data, len)
            li32(&mut c, 17, 64); addi(&mut c, 10, 18, 0); li32(&mut c, 11, va_data as u32); li32(&mut c, 12, STR_FILE_DATA.len() as u32); ecall(&mut c);
            // 8. close(s2)
            li32(&mut c, 17, 57); addi(&mut c, 10, 18, 0); ecall(&mut c);
            // 9. loop: sched_yield (124)
            let loop_off = c.len();
            li32(&mut c, 17, 124); ecall(&mut c);
            let delta = ((loop_off as isize) - (c.len() as isize)) as i32;
            let u = delta as u32;
            let jal = (((u >> 20) & 1) << 31)
                | (((u >> 1) & 0x3FF) << 21)
                | (((u >> 11) & 1) << 20)
                | (((u >> 12) & 0xFF) << 12)
                | 0x6F;
            emit(&mut c, jal);
        }
    }

    assert!(c.len() <= OFF_OS_REL as usize);
    img[..c.len()].copy_from_slice(&c);
    img
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeMap;

    struct MockUserMem {
        base: u64,
        data: core::cell::RefCell<Vec<u8>>,
        ro_limit: u64,
    }

    impl MockUserMem {
        fn new(base: u64, size: usize, ro_prefix: usize) -> Self {
            Self {
                base,
                data: core::cell::RefCell::new(alloc::vec![0u8; size]),
                ro_limit: base + (ro_prefix as u64),
            }
        }
        fn put(&self, vaddr: u64, bytes: &[u8]) {
            let off = (vaddr - self.base) as usize;
            self.data.borrow_mut()[off..off + bytes.len()].copy_from_slice(bytes);
        }
        fn get(&self, vaddr: u64, len: usize) -> Vec<u8> {
            let off = (vaddr - self.base) as usize;
            self.data.borrow()[off..off + len].to_vec()
        }
    }

    impl UserMemAccess for MockUserMem {
        fn read_user_bytes(&self, vaddr: u64, dst: &mut [u8]) -> Result<(), i64> {
            let d = self.data.borrow();
            if vaddr < self.base {
                return Err(LINUX_EFAULT);
            }
            let off = (vaddr - self.base) as usize;
            if off.checked_add(dst.len()).map_or(true, |e| e > d.len()) {
                return Err(LINUX_EFAULT);
            }
            dst.copy_from_slice(&d[off..off + dst.len()]);
            Ok(())
        }

        fn write_user_bytes(&self, vaddr: u64, src: &[u8]) -> Result<(), i64> {
            if vaddr < self.ro_limit {
                return Err(LINUX_EFAULT);
            }
            let mut d = self.data.borrow_mut();
            let off = (vaddr - self.base) as usize;
            if off.checked_add(src.len()).map_or(true, |e| e > d.len()) {
                return Err(LINUX_EFAULT);
            }
            d[off..off + src.len()].copy_from_slice(src);
            Ok(())
        }
    }

    struct MemVfs {
        files: BTreeMap<String, Vec<u8>>,
    }

    impl SandboxVfsBackend for MemVfs {
        fn vfs_read_file(&mut self, canonical_path: &str) -> Result<Vec<u8>, i64> {
            self.files
                .get(canonical_path)
                .cloned()
                .ok_or(LINUX_ENOENT)
        }
        fn vfs_write_file(&mut self, canonical_path: &str, data: &[u8]) -> Result<(), i64> {
            self.files.insert(String::from(canonical_path), data.to_vec());
            Ok(())
        }
        fn vfs_stat_size(&mut self, canonical_path: &str) -> Result<u64, i64> {
            self.files
                .get(canonical_path)
                .map(|v| v.len() as u64)
                .ok_or(LINUX_ENOENT)
        }
    }

    #[test]
    fn verify_step16c1_multiarch_linux_syscall_table_and_path_confinement() {
        assert_eq!(decode_linux_syscall(1, 0), LinuxSyscallOp::Read);
        assert_eq!(decode_linux_syscall(2, 63), LinuxSyscallOp::Read);
        assert_eq!(decode_linux_syscall(3, 63), LinuxSyscallOp::Read);

        assert_eq!(decode_linux_syscall(1, 1), LinuxSyscallOp::Write);
        assert_eq!(decode_linux_syscall(2, 64), LinuxSyscallOp::Write);
        assert_eq!(decode_linux_syscall(3, 64), LinuxSyscallOp::Write);

        assert_eq!(decode_linux_syscall(1, 257), LinuxSyscallOp::OpenAt);
        assert_eq!(decode_linux_syscall(2, 56), LinuxSyscallOp::OpenAt);
        assert_eq!(decode_linux_syscall(3, 56), LinuxSyscallOp::OpenAt);

        assert_eq!(decode_linux_syscall(1, 231), LinuxSyscallOp::ExitGroup);
        assert_eq!(decode_linux_syscall(2, 94), LinuxSyscallOp::ExitGroup);
        assert_eq!(decode_linux_syscall(3, 94), LinuxSyscallOp::ExitGroup);

        assert_eq!(
            resolve_confined_path("/home", "notes.txt"),
            Ok((String::from("/home/notes.txt"), PathAccessClass::WritableSandbox))
        );
        assert_eq!(
            resolve_confined_path("/home", "/tmp/./cache.dat"),
            Ok((String::from("/tmp/cache.dat"), PathAccessClass::WritableSandbox))
        );
        assert_eq!(
            resolve_confined_path("/home", "/etc/os-release"),
            Ok((String::from("/etc/os-release"), PathAccessClass::VirtualReadOnly))
        );
        assert_eq!(resolve_confined_path("/home", "/sys/config"), Err(LINUX_EACCES));
        assert_eq!(resolve_confined_path("/home", "../apps/bin/calc-pad.elf"), Err(LINUX_EACCES));
        assert_eq!(resolve_confined_path("/home", "/home/../../etc/shadow"), Err(LINUX_EACCES));
    }

    #[test]
    fn verify_step16c1_fd_table_vfs_io_brk_uname_and_efault_across_three_arches() {
        for (arch_id, nr_openat, nr_write, nr_read, nr_close, nr_brk, nr_uname, nr_exit_grp) in [
            (1u8, 257u64, 1u64, 0u64, 3u64, 12u64, 63u64, 231u64),
            (2u8, 56u64, 64u64, 63u64, 57u64, 214u64, 160u64, 94u64),
            (3u8, 56u64, 64u64, 63u64, 57u64, 214u64, 160u64, 94u64),
        ] {
            let mem = MockUserMem::new(0x00D0_0000, 4096, 256);
            let mut vfs = MemVfs { files: BTreeMap::new() };
            let mut st = LinuxPersonalityState::new(7, LinuxDistroFlavor::Arch);

            mem.put(0x00D0_0100, b"/home/hello.txt\0");
            let fd = match dispatch_linux_syscall(
                &mut st,
                arch_id,
                nr_openat,
                [AT_FDCWD as u64, 0x00D0_0100, O_RDWR | O_CREAT | O_TRUNC, 0o644, 0, 0],
                120,
                &mem,
                &mut vfs,
            ) {
                LinuxSyscallOutcome::Continue(v) => v,
                other => panic!("unexpected openat outcome: {:?}", other),
            };
            assert_eq!(fd, 3);

            mem.put(0x00D0_0140, b"Hello Linux ABI!");
            let wr = dispatch_linux_syscall(
                &mut st,
                arch_id,
                nr_write,
                [fd as u64, 0x00D0_0140, 16, 0, 0, 0],
                120,
                &mem,
                &mut vfs,
            );
            assert_eq!(wr, LinuxSyscallOutcome::Continue(16));
            assert_eq!(vfs.files.get("/home/hello.txt").unwrap(), b"Hello Linux ABI!");

            assert_eq!(
                dispatch_linux_syscall(&mut st, arch_id, nr_close, [3, 0, 0, 0, 0, 0], 120, &mem, &mut vfs),
                LinuxSyscallOutcome::Continue(0)
            );
            let fd2 = match dispatch_linux_syscall(
                &mut st,
                arch_id,
                nr_openat,
                [AT_FDCWD as u64, 0x00D0_0100, O_RDONLY, 0, 0, 0],
                120,
                &mem,
                &mut vfs,
            ) {
                LinuxSyscallOutcome::Continue(v) => v,
                _ => panic!("reopen failed"),
            };
            assert_eq!(fd2, 3);
            assert_eq!(
                dispatch_linux_syscall(&mut st, arch_id, nr_read, [3, 0x00D0_0200, 16, 0, 0, 0], 120, &mem, &mut vfs),
                LinuxSyscallOutcome::Continue(16)
            );
            assert_eq!(&mem.get(0x00D0_0200, 16), b"Hello Linux ABI!");

            let nr_lseek = if arch_id == 1 { 8 } else { 62 };
            assert_eq!(
                dispatch_linux_syscall(&mut st, arch_id, nr_lseek, [3, 0, SEEK_SET, 0, 0, 0], 120, &mem, &mut vfs),
                LinuxSyscallOutcome::Continue(0)
            );
            assert_eq!(
                dispatch_linux_syscall(&mut st, arch_id, nr_read, [3, 0x00D0_0010, 4, 0, 0, 0], 120, &mem, &mut vfs),
                LinuxSyscallOutcome::Continue(LINUX_EFAULT)
            );

            mem.put(0x00D0_0180, b"/etc/os-release\0");
            assert_eq!(
                dispatch_linux_syscall(
                    &mut st,
                    arch_id,
                    nr_openat,
                    [AT_FDCWD as u64, 0x00D0_0180, O_WRONLY, 0, 0, 0],
                    120,
                    &mem,
                    &mut vfs,
                ),
                LinuxSyscallOutcome::Continue(LINUX_EACCES)
            );
            let fd_os = match dispatch_linux_syscall(
                &mut st,
                arch_id,
                nr_openat,
                [AT_FDCWD as u64, 0x00D0_0180, O_RDONLY, 0, 0, 0],
                120,
                &mem,
                &mut vfs,
            ) {
                LinuxSyscallOutcome::Continue(v) => v,
                _ => panic!("open /etc/os-release failed"),
            };
            let n_os = match dispatch_linux_syscall(
                &mut st,
                arch_id,
                nr_read,
                [fd_os as u64, 0x00D0_0300, 128, 0, 0, 0],
                120,
                &mem,
                &mut vfs,
            ) {
                LinuxSyscallOutcome::Continue(v) => v as usize,
                _ => 0,
            };
            let os_bytes = mem.get(0x00D0_0300, n_os);
            let os_txt = core::str::from_utf8(&os_bytes).unwrap();
            assert!(os_txt.contains("ID=arch"));

            assert_eq!(
                dispatch_linux_syscall(&mut st, arch_id, nr_write, [1, 0x00D0_0140, 16, 0, 0, 0], 120, &mem, &mut vfs),
                LinuxSyscallOutcome::Continue(16)
            );
            assert_eq!(st.stdout_str(), "Hello Linux ABI!");
            assert_eq!(
                dispatch_linux_syscall(&mut st, arch_id, nr_brk, [USER_ABI_HEAP_VADDR + 4096, 0, 0, 0, 0, 0], 120, &mem, &mut vfs),
                LinuxSyscallOutcome::Continue((USER_ABI_HEAP_VADDR + 4096) as i64)
            );
            assert_eq!(
                dispatch_linux_syscall(&mut st, arch_id, nr_uname, [0x00D0_0500, 0, 0, 0, 0, 0], 120, &mem, &mut vfs),
                LinuxSyscallOutcome::Continue(0)
            );
            let uts = mem.get(0x00D0_0500, 390);
            assert_eq!(&uts[0..5], b"Linux");
            assert_eq!(
                dispatch_linux_syscall(&mut st, arch_id, nr_exit_grp, [42, 0, 0, 0, 0, 0], 120, &mem, &mut vfs),
                LinuxSyscallOutcome::Exited(42)
            );
        }
    }

    #[test]
    fn verify_step19a3_six_arch_socket_syscall_decode_and_default_deny() {
        assert_eq!(decode_linux_syscall(1, 41), LinuxSyscallOp::Socket);
        assert_eq!(decode_linux_syscall(1, 42), LinuxSyscallOp::Connect);
        assert_eq!(decode_linux_syscall(1, 44), LinuxSyscallOp::SendTo);
        assert_eq!(decode_linux_syscall(1, 45), LinuxSyscallOp::RecvFrom);
        assert_eq!(decode_linux_syscall(1, 72), LinuxSyscallOp::Fcntl);
        assert_eq!(decode_linux_syscall(1, 7), LinuxSyscallOp::Poll);

        for arch_id in [2u8, 3, 6, 9] {
            assert_eq!(decode_linux_syscall(arch_id, 198), LinuxSyscallOp::Socket);
            assert_eq!(decode_linux_syscall(arch_id, 203), LinuxSyscallOp::Connect);
            assert_eq!(decode_linux_syscall(arch_id, 206), LinuxSyscallOp::SendTo);
            assert_eq!(decode_linux_syscall(arch_id, 207), LinuxSyscallOp::RecvFrom);
            assert_eq!(decode_linux_syscall(arch_id, 25), LinuxSyscallOp::Fcntl);
            assert_eq!(decode_linux_syscall(arch_id, 73), LinuxSyscallOp::Ppoll);
        }

        assert_eq!(decode_linux_syscall(10, 102), LinuxSyscallOp::SocketCall);
        assert_eq!(decode_linux_syscall(10, 359), LinuxSyscallOp::Socket);
        assert_eq!(decode_linux_syscall(10, 362), LinuxSyscallOp::Connect);
        assert_eq!(decode_linux_syscall(10, 369), LinuxSyscallOp::SendTo);
        assert_eq!(decode_linux_syscall(10, 371), LinuxSyscallOp::RecvFrom);
        assert_eq!(decode_linux_syscall(10, 55), LinuxSyscallOp::Fcntl);
        assert_eq!(decode_linux_syscall(10, 168), LinuxSyscallOp::Poll);

        // 未授權之預設 dispatch_linux_syscall 必須 Default-Deny 回傳 LINUX_EACCES (-13)
        struct ZeroMem;
        impl UserMemAccess for ZeroMem {
            fn read_user_bytes(&self, _va: u64, dst: &mut [u8]) -> Result<(), i64> {
                dst.fill(0);
                Ok(())
            }
            fn write_user_bytes(&self, _va: u64, _src: &[u8]) -> Result<(), i64> {
                Ok(())
            }
        }
        let mut st = LinuxPersonalityState::new(99, abi::ipc_proto::LinuxDistroFlavor::Ubuntu);
        let mut vfs = NoopVfsBackend;
        assert_eq!(
            dispatch_linux_syscall(&mut st, 1, 41, [AF_INET, SOCK_STREAM, 0, 0, 0, 0], 1, &ZeroMem, &mut vfs),
            LinuxSyscallOutcome::Continue(LINUX_EACCES)
        );
    }

    #[test]
    fn verify_step27a3b2_seven_arch_mmap_munmap_mprotect_decode_and_wx() {
        let table: &[(u8, u64, u64, u64, u64)] = &[
            // (arch_id, nr_brk, nr_mmap, nr_munmap, nr_mprotect)
            (1, 12, 9, 11, 10),         // x86_64
            (2, 214, 222, 215, 226),    // aarch64
            (3, 214, 222, 215, 226),    // riscv64
            (4, 45, 192, 91, 125),      // x86_32
            (6, 214, 222, 215, 226),    // riscv32
            (9, 214, 222, 215, 226),    // loongarch64
            (10, 214, 222, 91, 125),    // s390x (native munmap=91/mprotect=125 + generic 215/226)
            (15, 214, 222, 215, 226),   // hexagon
        ];
        for &(arch_id, nr_brk, nr_mmap, nr_munmap, nr_mprotect) in table {
            assert_eq!(decode_linux_syscall(arch_id, nr_brk), LinuxSyscallOp::Brk);
            assert_eq!(decode_linux_syscall(arch_id, nr_mmap), LinuxSyscallOp::Mmap);
            assert_eq!(decode_linux_syscall(arch_id, nr_munmap), LinuxSyscallOp::Munmap);
            assert_eq!(decode_linux_syscall(arch_id, nr_mprotect), LinuxSyscallOp::Mprotect);

            let mem = MockUserMem::new(DYN_DEFAULT_MMAP_BASE, 4096, 16);
            let mut vfs = MemVfs { files: BTreeMap::new() };
            let mut st = LinuxPersonalityState::new(99, LinuxDistroFlavor::Debian);

            // W^X 攔截：同時要求 PROT_WRITE | PROT_EXEC 必須遭拒絕 (LINUX_EACCES)
            assert_eq!(
                dispatch_linux_syscall(
                    &mut st,
                    arch_id,
                    nr_mmap,
                    [0, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, (-1i32 as u32) as u64, 0],
                    1,
                    &mem,
                    &mut vfs,
                ),
                LinuxSyscallOutcome::Continue(LINUX_EACCES)
            );

            // 匿名 RW mmap -> mprotect RX -> partial munmap
            let va = match dispatch_linux_syscall(
                &mut st,
                arch_id,
                nr_mmap,
                [0, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, u64::MAX, 0],
                1,
                &mem,
                &mut vfs,
            ) {
                LinuxSyscallOutcome::Continue(v) if v > 0 => v as u64,
                other => panic!("mmap failed on arch {}: {:?}", arch_id, other),
            };
            assert_eq!(va, DYN_DEFAULT_MMAP_BASE);
            assert_eq!(st.dyn_pages.len(), 2);

            assert_eq!(
                dispatch_linux_syscall(
                    &mut st,
                    arch_id,
                    nr_mprotect,
                    [va, 4096, PROT_WRITE | PROT_EXEC, 0, 0, 0],
                    1,
                    &mem,
                    &mut vfs,
                ),
                LinuxSyscallOutcome::Continue(LINUX_EACCES)
            );
            assert_eq!(
                dispatch_linux_syscall(
                    &mut st,
                    arch_id,
                    nr_mprotect,
                    [va, 4096, PROT_READ | PROT_EXEC, 0, 0, 0],
                    1,
                    &mem,
                    &mut vfs,
                ),
                LinuxSyscallOutcome::Continue(0)
            );
            assert!(st.lookup_dyn_perms(va).unwrap().contains(crate::vmm::MapPerms::EXEC));
            assert!(!st.lookup_dyn_perms(va).unwrap().contains(crate::vmm::MapPerms::WRITE));

            assert_eq!(
                dispatch_linux_syscall(
                    &mut st,
                    arch_id,
                    nr_munmap,
                    [va, 4096, 0, 0, 0, 0],
                    1,
                    &mem,
                    &mut vfs,
                ),
                LinuxSyscallOutcome::Continue(0)
            );
            assert!(st.lookup_dyn_perms(va).is_none());
            assert!(st.lookup_dyn_perms(va + 4096).is_some());
        }
    }

    #[test]
    fn verify_step27a4_limits_and_stress_matrix() {
        use abi::ipc_proto::{USER_NET_MAX_TCP_SOCKETS, USER_NET_RPC_MAX_NAME};
        assert!(USER_NET_MAX_TCP_SOCKETS >= 64);
        assert!(USER_NET_RPC_MAX_NAME >= 255);
        assert!(crate::win32_abi::MAX_WIN32_THUNKS >= 512);
        assert!(crate::jit_codegen::MAX_JIT_CODE_PAGES >= 32);
        assert!(crate::virtio_gpu::MAX_GPU_BACKING_PAGES >= 8192);
        assert!(crate::fb::MAX_FB_MAPPED_PAGES >= 16_384);

        let mut st = LinuxPersonalityState::new(77, LinuxDistroFlavor::Ubuntu);
        let mem = MockUserMem::new(0x00D0_0000, 4096, 16);
        let mut vfs = MemVfs { files: BTreeMap::new() };
        // 驗證高位 fd 經 fcntl(F_DUPFD) 動態擴張至 1024 上限，且越界正確攔截
        let nr_fcntl = 72u64;
        for target_fd in [128u64, 256u64, 512u64] {
            assert_eq!(
                dispatch_linux_syscall(&mut st, 1, nr_fcntl, [1, F_DUPFD, target_fd, 0, 0, 0], 1, &mem, &mut vfs),
                LinuxSyscallOutcome::Continue(target_fd as i64)
            );
        }
        assert_eq!(
            dispatch_linux_syscall(&mut st, 1, nr_fcntl, [1, F_DUPFD, MAX_PROCESS_FDS as u64, 0, 0, 0], 1, &mem, &mut vfs),
            LinuxSyscallOutcome::Continue(LINUX_EINVAL)
        );
        let big_msg = alloc::vec![b'A'; 4096];
        let mem_big = MockUserMem::new(0x00D0_0000, big_msg.len(), 16);
        mem_big.put(0x00D0_0000, &big_msg);
        assert_eq!(
            dispatch_linux_syscall(&mut st, 1, 1, [512, 0x00D0_0000, 4096, 0, 0, 0], 2, &mem_big, &mut vfs),
            LinuxSyscallOutcome::Continue(4096)
        );
        assert_eq!(st.stdout_buf.len(), 4096);
    }
}
