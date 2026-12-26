// kernel/hal/src/arch/mod.rs
// 多架構硬體抽象層統一入口（後續新增 CPU 架構一律於此目錄獨立成檔）

#[cfg(target_arch = "x86_64")]
pub mod x86_64;
#[cfg(target_arch = "x86_64")]
pub use x86_64::X86_64Hal;

#[cfg(target_arch = "aarch64")]
pub mod aarch64;
#[cfg(target_arch = "aarch64")]
pub use aarch64::Aarch64Hal;

#[cfg(target_arch = "riscv64")]
pub mod riscv64;
#[cfg(target_arch = "riscv64")]
pub use riscv64::Riscv64Hal;

pub mod loongarch64;
pub use loongarch64::LoongArch64Hal;

#[cfg(target_arch = "riscv32")]
pub mod riscv32;
#[cfg(target_arch = "riscv32")]
pub use riscv32::Riscv32Hal;

#[cfg(target_arch = "s390x")]
pub mod s390x;
#[cfg(target_arch = "s390x")]
pub use s390x::S390xHal;

#[cfg(target_arch = "hexagon")]
pub mod hexagon;
#[cfg(target_arch = "hexagon")]
pub use hexagon::HexagonHal;
