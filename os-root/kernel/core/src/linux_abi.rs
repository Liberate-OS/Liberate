//! 階段 16C-1：多架構 Linux Syscall 人格層翻譯與 Per-Process Capability FD 表（`#![forbid(unsafe_code)]`）

extern crate alloc;

use abi::ipc_proto::{
    LinuxDistroFlavor, USER_ABI_HEAP_SIZE, USER_ABI_HEAP_VADDR, USER_WIN_CANVAS_HEIGHT,
    USER_WIN_CANVAS_WIDTH,
};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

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

pub const MAX_PROCESS_FDS: usize = 16;
pub const MAX_LINUX_PATH_LEN: usize = 128;
pub const MAX_LINUX_FILE_BYTES: usize = 64 * 1024;
pub const MAX_CONSOLE_RING_BYTES: usize = 2048;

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
    Fstat,
    Lseek,
    Brk,
    Writev,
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

/// 依處理器架構解碼 Linux 系統呼叫號（arch_id: 1=x86_64, 2=aarch64, 3=riscv64）
pub const fn decode_linux_syscall(arch_id: u8, nr: u64) -> LinuxSyscallOp {
    match arch_id {
        // x86_64 Linux ABI (arch/x86/entry/syscalls/syscall_64.tbl)
        1 => match nr {
            0 => LinuxSyscallOp::Read,
            1 => LinuxSyscallOp::Write,
            2 => LinuxSyscallOp::Open,
            3 => LinuxSyscallOp::Close,
            5 => LinuxSyscallOp::Fstat,
            8 => LinuxSyscallOp::Lseek,
            12 => LinuxSyscallOp::Brk,
            20 => LinuxSyscallOp::Writev,
            24 => LinuxSyscallOp::SchedYield,
            39 => LinuxSyscallOp::GetPid,
            60 => LinuxSyscallOp::Exit,
            63 => LinuxSyscallOp::Uname,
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
            318 => LinuxSyscallOp::GetRandom,
            _ => LinuxSyscallOp::Unknown(nr),
        },
        // AArch64 (2)、RISC-V 64 (3) 與 LoongArch64 (9) 共用 Linux asm-generic/unistd.h
        2 | 3 | 6 | 9 | 10 => match nr {
            17 => LinuxSyscallOp::GetCwd,
            56 => LinuxSyscallOp::OpenAt,
            57 => LinuxSyscallOp::Close,
            62 => LinuxSyscallOp::Lseek,
            63 => LinuxSyscallOp::Read,
            64 => LinuxSyscallOp::Write,
            66 => LinuxSyscallOp::Writev,
            79 => LinuxSyscallOp::NewFstatAt,
            80 => LinuxSyscallOp::Fstat,
            93 => LinuxSyscallOp::Exit,
            94 => LinuxSyscallOp::ExitGroup,
            96 => LinuxSyscallOp::SetTidAddress,
            113 => LinuxSyscallOp::ClockGetTime,
            124 => LinuxSyscallOp::SchedYield,
            160 => LinuxSyscallOp::Uname,
            172 => LinuxSyscallOp::GetPid,
            174 => LinuxSyscallOp::GetUid,
            175 => LinuxSyscallOp::GetEuid,
            176 => LinuxSyscallOp::GetGid,
            177 => LinuxSyscallOp::GetEgid,
            214 => LinuxSyscallOp::Brk,
            278 => LinuxSyscallOp::GetRandom,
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
pub trait SandboxVfsBackend {
    fn vfs_read_file(&mut self, canonical_path: &str) -> Result<Vec<u8>, i64>;
    fn vfs_write_file(&mut self, canonical_path: &str, data: &[u8]) -> Result<(), i64>;
    fn vfs_stat_size(&mut self, canonical_path: &str) -> Result<u64, i64>;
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
}

/// 單一外部行程之 Linux 人格狀態（獨立 FD 表、Heap `brk`、stdout 緩衝與統計）
pub struct LinuxPersonalityState {
    pub pid: u32,
    pub distro: LinuxDistroFlavor,
    pub cwd: String,
    pub brk_current: u64,
    pub brk_min: u64,
    pub brk_max: u64,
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
        let mut fds = alloc::vec![None; MAX_PROCESS_FDS];
        fds[0] = Some(FdKind::Stdin);
        fds[1] = Some(FdKind::Stdout);
        fds[2] = Some(FdKind::Stderr);
        Self {
            pid,
            distro,
            cwd: String::from("/home"),
            brk_current: USER_ABI_HEAP_VADDR,
            brk_min: USER_ABI_HEAP_VADDR,
            brk_max: USER_ABI_HEAP_VADDR + USER_ABI_HEAP_SIZE,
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

    fn alloc_fd_slot(&self) -> Option<usize> {
        (3..self.fds.len()).find(|&i| self.fds[i].is_none())
    }

    fn next_prng_byte(&mut self) -> u8 {
        let mut x = self.rng_state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng_state = x;
        (x & 0xFF) as u8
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
    state.syscalls_handled = state.syscalls_handled.saturating_add(1);
    let op = decode_linux_syscall(arch_id, nr);

    match op {
        LinuxSyscallOp::Exit | LinuxSyscallOp::ExitGroup => {
            state.flush_all_dirty_fds(vfs);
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
            let req = args[0];
            if req == 0 {
                return LinuxSyscallOutcome::Continue(state.brk_current as i64);
            }
            if req >= state.brk_min && req <= state.brk_max {
                state.brk_current = req;
            }
            LinuxSyscallOutcome::Continue(state.brk_current as i64)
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
            if let Some(FdKind::RegularFile {
                path,
                dirty,
                data,
                ..
            }) = state.fds[fd].take()
            {
                if dirty {
                    if let Err(e) = vfs.vfs_write_file(&path, &data) {
                        return LinuxSyscallOutcome::Continue(e);
                    }
                    state.vfs_writes_committed = state.vfs_writes_committed.saturating_add(1);
                }
            }
            LinuxSyscallOutcome::Continue(0)
        }
        LinuxSyscallOp::Read => {
            let fd = args[0] as usize;
            let buf_va = args[1];
            let count = (args[2] as usize).min(4096);
            if fd >= state.fds.len() {
                return LinuxSyscallOutcome::Continue(LINUX_EBADF);
            }
            let Some(slot) = state.fds[fd].as_mut() else {
                return LinuxSyscallOutcome::Continue(LINUX_EBADF);
            };
            match slot {
                FdKind::Stdin => LinuxSyscallOutcome::Continue(0),
                FdKind::Stdout | FdKind::Stderr => LinuxSyscallOutcome::Continue(LINUX_EBADF),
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
            let ret = handle_write_fd(state, args[0] as usize, args[1], args[2] as usize, mem, vfs);
            LinuxSyscallOutcome::Continue(ret)
        }
        LinuxSyscallOp::Writev => {
            let fd = args[0] as usize;
            let iov_va = args[1];
            let iovcnt = (args[2] as usize).min(16);
            let mut total = 0i64;
            for i in 0..iovcnt {
                let mut entry = [0u8; 16];
                if let Err(e) = mem.read_user_bytes(iov_va.wrapping_add((i * 16) as u64), &mut entry) {
                    return LinuxSyscallOutcome::Continue(if total > 0 { total } else { e });
                }
                let base = u64::from_le_bytes(entry[0..8].try_into().unwrap());
                let len = u64::from_le_bytes(entry[8..16].try_into().unwrap()) as usize;
                if len == 0 {
                    continue;
                }
                let r = handle_write_fd(state, fd, base, len, mem, vfs);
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

fn handle_write_fd<M: UserMemAccess, V: SandboxVfsBackend>(
    state: &mut LinuxPersonalityState,
    fd: usize,
    buf_va: u64,
    count: usize,
    mem: &M,
    vfs: &mut V,
) -> i64 {
    if fd >= state.fds.len() || state.fds[fd].is_none() {
        return LINUX_EBADF;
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
        FdKind::Stdin | FdKind::VirtualFile { .. } => LINUX_EBADF,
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
}

