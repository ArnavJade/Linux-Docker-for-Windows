//! Frozen execution-backend contract (design doc §1). The native rewriter backend
//! is the only implementation today; a DBT / arm64 backend must fit the same trait.
use crate::cpu::{self, STOP_ASYNC, STOP_FAULT, STOP_SYSCALL, ThreadCtx};
use crate::mem::GuestMemory;

/// Guest general-purpose state. Field order is relied on by the asm in cpu.rs
/// (offsets are computed with offset_of!, so reordering is safe but pointless).
#[repr(C)]
#[derive(Clone, Debug, Default)]
pub struct GuestRegs {
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rbp: u64,
    pub rsp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rip: u64,
    pub rflags: u64,
    pub fs_base: u64,
    pub gs_base: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CpuStopReason {
    Syscall {
        nr: u64,
        args: [u64; 6],
    },
    /// Windows exception code + faulting address + access kind (0 read, 1 write, 8 exec).
    Fault {
        code: u32,
        addr: u64,
        access: u64,
        rip: u64,
    },
    /// Stopped by `cpu::interrupt` between guest instructions (all state in ctx).
    Interrupted,
}

pub trait CpuBackend: Send + Sync {
    /// Prepare freshly written executable guest memory [addr, addr+len) (must be writable now).
    /// `known`: where functions are there for certain, as offsets (functions.rs).
    fn on_exec_mapping(
        &self,
        mem: &GuestMemory,
        addr: u64,
        len: u64,
        known: &[(u32, u32)],
    ) -> Result<(), String>;
    /// Guest unmapped or overwrote code (no-op for the native rewriter).
    fn on_code_invalidate(&self, addr: u64, len: u64);
    /// Run guest code on the calling OS thread until a syscall or fault.
    fn run_thread(&self, ctx: &mut ThreadCtx) -> CpuStopReason;
}

pub struct NativeRewriterBackend;

impl CpuBackend for NativeRewriterBackend {
    fn on_exec_mapping(
        &self,
        mem: &GuestMemory,
        addr: u64,
        len: u64,
        known: &[(u32, u32)],
    ) -> Result<(), String> {
        crate::rewrite::rewrite_region(mem, addr, len, known).map(|_| ())
    }

    fn on_code_invalidate(&self, _addr: u64, _len: u64) {}

    fn run_thread(&self, ctx: &mut ThreadCtx) -> CpuStopReason {
        match cpu::run(ctx) {
            STOP_SYSCALL => {
                let r = &ctx.regs;
                CpuStopReason::Syscall {
                    nr: r.rax,
                    args: [r.rdi, r.rsi, r.rdx, r.r10, r.r8, r.r9],
                }
            }
            STOP_FAULT => CpuStopReason::Fault {
                code: ctx.fault_code as u32,
                addr: ctx.fault_addr,
                access: ctx.fault_access,
                rip: ctx.regs.rip,
            },
            STOP_ASYNC => CpuStopReason::Interrupted,
            s => unreachable!("bad stop code {s}"),
        }
    }
}
