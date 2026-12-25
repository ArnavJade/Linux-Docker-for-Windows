//! Native x86-64 Linux guest execution on Windows: guest memory, ELF loading,
//! syscall rewriting, SysV<->Win64 trampolines and the VEH (design doc §2).
pub mod a64;
pub mod backend;
pub mod cpu;
pub mod elf;
pub mod functions;
mod judge;
pub mod mem;
pub mod plan;
pub mod prepared;
pub mod rewrite;
pub mod section;
pub mod userland;
pub mod vdso;

pub use backend::{CpuBackend, CpuStopReason, GuestRegs, NativeRewriterBackend};
pub use cpu::ThreadCtx;
pub use mem::GuestMemory;
