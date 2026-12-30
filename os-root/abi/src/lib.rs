// abi/src/lib.rs
#![cfg_attr(not(test), no_std)]

pub mod branding;
#[forbid(unsafe_code)]
pub mod endian;
pub mod ipc_proto;
pub mod quota;
pub use quota::DynamicQuotaBudget;

use bitflags::bitflags;

/// 64-bit 不透明資源權限句柄（索引核心 Capability Table，絕不暴露記憶體指標）
#[repr(transparent)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Handle(pub u64);

/// 兼容未來 128-bit CHERI / RV128 架構嘅 Strict Provenance 指標封裝
#[repr(transparent)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct CapPtr(pub *mut u8);

impl CapPtr {
    #[inline]
    pub fn from_addr_no_provenance(addr: usize) -> Self {
        Self(core::ptr::without_provenance_mut(addr))
    }

    #[inline]
    pub fn addr(self) -> usize {
        self.0.addr()
    }
}

/// 微核心 v0.1 完整 17 個正交 Syscall 編號
#[repr(u16)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum SyscallId {
    HandleClose       = 1,
    HandleDerive      = 2,
    VmoCreate         = 3,
    VmarAllocate      = 4,
    VmarMap           = 5,
    MemSyncCache      = 6,  // 跨核 I-Cache/D-Cache 同步（服務跨架構 IR JIT）
    ProcessCreate     = 7,
    ThreadCreate      = 8,
    ThreadConfigure   = 9,  // 切換硬體 TSO 記憶體序與雙 TLS 段暫存器
    RestrictedEnter   = 10, // 外來 OS 人格層同行程極速跳板與異常彈回
    ThreadExit        = 11,
    ChannelCreate     = 12,
    IpcCall           = 13, // L4 式暫存器同步 IPC + 直接時間片捐贈
    WaitMultiple      = 14, // 同時等待多句柄與多 Futex（原生滿足 Win32/POSIX/Darwin）
    IrqBind           = 15,
    VcpuRun           = 16, // 輕量 Hypervisor 接口（支撐 WSM 式微虛擬機過渡）
    TeeInvoke         = 17, // 特權安全晶片通道（TPM / TrustZone / 自家加密晶片）
}

bitflags! {
    /// 虛擬記憶體物件（VMO）建立屬性
    #[repr(transparent)]
    #[derive(Copy, Clone, Debug, Eq, PartialEq)]
    pub struct VmoFlags: u32 {
        const ANONYMOUS      = 1 << 0;
        const MMIO_DEVICE    = 1 << 1;
        const DMA_CONTIGUOUS = 1 << 2;
        /// 機密金鑰專用頁：鎖死實體 RAM 禁 Swap、禁 Crash Dump、啟用硬體 SME/MKTME 並釋放時強制清零
        const SECRET_LOCKED  = 1 << 3;
    }

    /// 虛擬分頁對齊粒度支援位元遮罩
    #[repr(transparent)]
    #[derive(Copy, Clone, Debug, Eq, PartialEq)]
    pub struct PageGranularityMask: u8 {
        const PAGE_4K  = 1 << 0; // x86_64 / Windows / 傳統 Linux
        const PAGE_16K = 1 << 1; // 現代 iOS / Apple Silicon macOS
        const PAGE_64K = 1 << 2; // 高吞吐伺服器 / 特定嵌入式架構
    }
}

/// 執行緒跨架構與外來 OS 相容配置
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct ThreadArchConfig {
    pub request_hardware_tso: bool, // true = 請求開啟硬體 TSO 強記憶體序（加速模擬 x86）
    pub page_align_shift: u8,       // 12 = 4KB, 14 = 16KB, 16 = 64KB
    pub tagged_ptr_top_bits: u8,    // 高位元忽略位數（支援 iOS/Android ARM64 TBI/MTE）
    pub host_runtime_tls: CapPtr,   // 人格層或 JIT 轉譯器自身嘅 TLS 基底
    pub guest_app_tls: CapPtr,      // 外來應用程式（如 Win64 GS / Linux FS）嘅 TLS 基底
}

/// 硬體加密晶片與安全飛地類型（0x8000..=0xFFFF 預留俾未來自家加密晶片）
#[repr(u16)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum TeeProviderId {
    DiscreteTpm2      = 0x0001,
    ArmTrustZoneSmc   = 0x0002,
    RiscvSbiTee       = 0x0003,
    CustomCryptoChip0 = 0x8000, // 自家第一代加密晶片預留槽位
}

/// sys_tee_invoke 傳遞結構（全程只經 VMO_SECRET_LOCKED 緩衝區交換金鑰封裝資料）
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct TeeInvocation {
    pub provider: TeeProviderId,
    pub opcode: u16,
    pub secret_vmo: Handle,
    pub payload_len: u32,
}

/// 記憶體違規或模擬硬體存取方向（精準支援 6502/68000 MMIO 讀寫與 JIT 自修改代碼偵測）
#[repr(u8)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum FaultAccessKind {
    Unknown = 0,
    Read    = 1,
    Write   = 2,
    Execute = 3,
}

/// 跨架構統一異常原因（供微核心分發或經 sys_restricted_enter 彈回外來 OS 人格層）
#[repr(u8)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum TrapReason {
    Breakpoint          = 1,
    IllegalInstruction  = 2,
    DivideByZero        = 3,
    PageFault           = 4,
    GeneralProtection   = 5, // x86 Ring 3 執行 INT 21h/10h 或 IN/OUT 時統一彈回人格層
    MisalignedAccess    = 6, // 支援 8086 / 68000 / 6502 未對齊記憶體存取模擬
    GuestSyscall        = 7,
    ExternalInterrupt   = 8,
    OtherFault          = 9,
}

/// 異常快照（保留未對齊 4KB 嘅精確單 Byte 虛擬位址 fault_vaddr）
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct TrapEvent {
    pub reason: TrapReason,
    pub access: FaultAccessKind,
    pub arch_code: u64,
    pub instruction_ptr: u64,
    pub fault_vaddr: u64,
    pub instruction_len: u8,
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BootFirmwareKind {
    Unknown = 0,
    X86LegacyBios = 1,
    Uefi32 = 2,
    Uefi64 = 3,
    Sbi = 4,
}

impl BootFirmwareKind {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Unknown => "Unknown",
            Self::X86LegacyBios => "LegacyBIOS-VBE",
            Self::Uefi32 => "UEFI32-GOP",
            Self::Uefi64 => "UEFI64-GOP",
            Self::Sbi => "RISCV-SBI",
        }
    }
}

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BootFramebufferInfo {
    pub present: bool,
    pub is_hhdm_vaddr: bool,
    pub bpp: u16,
    pub width: u32,
    pub height: u32,
    pub pitch: u32,
    pub addr: u64,
    pub size_bytes: u64,
    pub red_mask_size: u8,
    pub red_mask_shift: u8,
    pub green_mask_size: u8,
    pub green_mask_shift: u8,
    pub blue_mask_size: u8,
    pub blue_mask_shift: u8,
    pub memory_model: u8,
    pub _pad: u8,
}

impl BootFramebufferInfo {
    pub const fn empty() -> Self {
        Self {
            present: false,
            is_hhdm_vaddr: false,
            bpp: 0,
            width: 0,
            height: 0,
            pitch: 0,
            addr: 0,
            size_bytes: 0,
            red_mask_size: 8,
            red_mask_shift: 16,
            green_mask_size: 8,
            green_mask_shift: 8,
            blue_mask_size: 8,
            blue_mask_shift: 0,
            memory_model: 1,
            _pad: 0,
        }
    }
}
