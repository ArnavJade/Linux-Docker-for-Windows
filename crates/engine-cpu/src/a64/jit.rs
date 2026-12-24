//! A baseline JIT for the blocks that run often: A64 to x86-64, one instruction at a time.
//! The guest's registers stay in `Regs` (r15 points to it), except the few of `PINNED`, which
//! are in host registers while compiled code runs. What it has no code for calls the
//! interpreter's `exec`. `WINLINUX_NO_JIT=1` turns it off. Each thread has its own code. A
//! block's code is unlinked when the block is dropped; its room is used again only when the
//! buffer is full and all of it goes.
//!
//! Compiled code keeps: r15 = `Regs`, r14 = the thread's kick flag, r13 = the `CHANGES` it was
//! made under. It leaves with a status in eax and `Regs::pc` set. A jump that goes backward or
//! through a register looks at the flag and at `CHANGES` first, so no loop runs past them.
mod int;
mod scalar;
mod vector;

use super::decode::{Insn, Op, mode, ones};
use super::{CHANGES, Regs, exec, mem};
use crate::backend::CpuStopReason;
use std::collections::HashMap;
use std::mem::offset_of;
use std::sync::atomic::AtomicBool;
use windows_sys::Win32::System::Memory::*;

#[cfg(test)]
thread_local! {
    /// Instructions that were compiled to a call of `exec`.
    pub(super) static HELPED: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// Runs of a block before it is compiled.
pub const HOT: u32 = 50;
const SIZE: usize = 32 << 20;
const CHUNK: usize = 1 << 16;
/// Slots of the table that jumps through a register look in: (guest pc, host address).
const TABLE: usize = 1 << 14;

// exit statuses of compiled code; `helper` returns them too, or 0: next instruction
const RESUME: u64 = 1;
const SVC: u64 = 2;
const FAULT: u64 = 3;

// host registers
const RAX: u8 = 0;
const RCX: u8 = 1;
const RDX: u8 = 2;
const RBX: u8 = 3;
const RBP: u8 = 5;
const RSI: u8 = 6;
const RDI: u8 = 7;
const R8: u8 = 8;
const R9: u8 = 9;
const R10: u8 = 10;
const R11: u8 = 11;
const R12: u8 = 12;
const R15: u8 = 15;

/// (guest register, host register): the ones that compiled C and CPython's loop use most. The
/// same in every block, so that a link needs to move nothing.
const PINNED: [(u8, u8); 7] = [
    (0, RBX),
    (1, RBP),
    (2, RSI),
    (3, R11),
    (19, R12),
    (20, R10),
    (31, RDI), // sp
];

// x86 condition codes
const CARRY: u8 = 2;
const NO_CARRY: u8 = 3;
const ZERO: u8 = 4;
const NOT_ZERO: u8 = 5;

/// What the ARM condition is after an x86 `cmp` or `sub` (not for AL and NV).
const AFTER_SUB: [u8; 14] = [4, 5, 3, 2, 8, 9, 0, 1, 7, 6, 0xD, 0xC, 0xF, 0xE];

// the one-byte opcode `op r/m, reg` of an ALU operation is 8 * n + 1
const ADD: u8 = 0;
const OR: u8 = 1;
const AND: u8 = 4;
const SUB: u8 = 5;
const XOR: u8 = 6;
const CMP: u8 = 7;
// shift and rotate extensions
const ROR: u8 = 1;
const SHL: u8 = 4;
const SHR: u8 = 5;
const SAR: u8 = 7;

fn x(n: u8) -> i32 {
    (offset_of!(Regs, x) + 8 * (n & 63) as usize) as i32
}
fn v(n: u8) -> i32 {
    (offset_of!(Regs, v) + 16 * (n & 31) as usize) as i32
}
const PC: i32 = offset_of!(Regs, pc) as i32;
const NZCV: i32 = offset_of!(Regs, nzcv) as i32;
const TPIDR: i32 = offset_of!(Regs, tpidr) as i32;
const FAULTED: i32 = offset_of!(Regs, jit_fault) as i32;

/// The host register of the guest register at `[r15 + disp]`.
fn pinned(disp: i32) -> Option<u8> {
    PINNED.iter().find(|p| x(p.0) == disp).map(|p| p.1)
}

/// The forms of x86-64 that are used here. `[base + disp]` never has rsp or r12 as base.
struct Asm {
    code: Vec<u8>,
    /// Address of `code[0]`.
    at: u64,
}

impl Asm {
    fn put(&mut self, b: &[u8]) {
        self.code.extend_from_slice(b);
    }
    fn imm32(&mut self, v: u32) {
        self.put(&v.to_le_bytes());
    }
    fn rex(&mut self, w: bool, reg: u8, base: u8) {
        let r = 0x40 | (w as u8) << 3 | (reg >> 3) << 2 | base >> 3;
        if r != 0x40 {
            self.code.push(r);
        }
    }
    /// An instruction with the operands `reg` (or an opcode extension) and `[base + disp]`,
    /// or the host register that holds what is there.
    fn mem(&mut self, w: bool, op: &[u8], reg: u8, base: u8, disp: i32) {
        if base == R15
            && let Some(host) = pinned(disp)
        {
            // without a REX prefix, byte registers 4 to 7 would be ah to bh
            if matches!(op, [0x0F, 0xB6 | 0xBE]) && !w && reg < 8 && (4..8).contains(&host) {
                self.code.push(0x40);
            }
            return self.reg(w, op, reg, host);
        }
        self.in_memory(w, op, reg, base, disp);
    }
    fn in_memory(&mut self, w: bool, op: &[u8], reg: u8, base: u8, disp: i32) {
        self.rex(w, reg, base);
        self.put(op);
        let short = i8::try_from(disp).is_ok();
        let m = if disp == 0 && base & 7 != 5 {
            0
        } else if short {
            1
        } else {
            2
        };
        self.code.push(m << 6 | (reg & 7) << 3 | base & 7);
        match m {
            1 => self.code.push(disp as u8),
            2 => self.imm32(disp as u32),
            _ => {}
        }
    }
    /// The same with two registers.
    fn reg(&mut self, w: bool, op: &[u8], reg: u8, rm: u8) {
        self.rex(w, reg, rm);
        self.put(op);
        self.code.push(0xC0 | (reg & 7) << 3 | rm & 7);
    }

    /// The pinned registers to `Regs`.
    fn spill(&mut self) {
        for (guest, host) in PINNED {
            self.in_memory(true, &[0x89], host, R15, x(guest));
        }
    }
    /// And back; leaves eax and the flags.
    fn reload(&mut self) {
        for (guest, host) in PINNED {
            self.in_memory(true, &[0x8B], host, R15, x(guest));
        }
    }

    /// Guest state into a host register; 32 bits zero the upper half.
    fn load(&mut self, w: bool, reg: u8, off: i32) {
        self.mem(w, &[0x8B], reg, R15, off);
    }
    fn store(&mut self, w: bool, off: i32, reg: u8) {
        self.mem(w, &[0x89], reg, R15, off);
    }
    fn mov(&mut self, w: bool, to: u8, from: u8) {
        self.reg(w, &[0x89], from, to);
    }
    fn imm(&mut self, reg: u8, v: u64) {
        if v <= u32::MAX as u64 {
            self.rex(false, 0, reg);
            self.code.push(0xB8 + (reg & 7));
            self.imm32(v as u32);
        } else if i32::try_from(v as i64).is_ok() {
            self.reg(true, &[0xC7], 0, reg);
            self.imm32(v as u32);
        } else {
            self.rex(true, 0, reg);
            self.code.push(0xB8 + (reg & 7));
            self.put(&v.to_le_bytes());
        }
    }
    fn alu(&mut self, w: bool, op: u8, to: u8, from: u8) {
        self.reg(w, &[op * 8 + 1], from, to);
    }
    /// `v` is sign-extended to 64 bits with `w`.
    fn alu_imm(&mut self, w: bool, op: u8, to: u8, v: i32) {
        if let Ok(b) = i8::try_from(v) {
            self.reg(w, &[0x83], op, to);
            self.code.push(b as u8);
        } else {
            self.reg(w, &[0x81], op, to);
            self.imm32(v as u32);
        }
    }
    /// `to = to op value`, through rcx if the value is no immediate of the instruction.
    fn alu_value(&mut self, w: bool, op: u8, to: u8, value: u64) {
        match i32::try_from(if w { value as i64 } else { value as i32 as i64 }) {
            Ok(v) => self.alu_imm(w, op, to, v),
            Err(_) => {
                self.imm(RCX, value);
                self.alu(w, op, to, RCX);
            }
        }
    }
    fn shift(&mut self, w: bool, ext: u8, reg: u8, n: u32) {
        if n != 0 {
            self.reg(w, &[0xC1], ext, reg);
            self.code.push(n as u8);
        }
    }
    /// A jump with a 32-bit displacement to be set; returns where that is.
    fn jcc(&mut self, cc: u8) -> usize {
        self.put(&[0x0F, 0x80 | cc]);
        self.imm32(0);
        self.code.len() - 4
    }
    fn jmp(&mut self) -> usize {
        self.put(&[0xE9]);
        self.imm32(0);
        self.code.len() - 4
    }
    /// Sets the displacement at `pos` so that it jumps to here.
    fn land(&mut self, pos: usize) {
        let d = (self.code.len() - pos - 4) as u32;
        self.code[pos..pos + 4].copy_from_slice(&d.to_le_bytes());
    }
    /// Sets the displacement at `pos` so that it jumps to the address `to`.
    fn bind(&mut self, pos: usize, to: u64) {
        let d = to.wrapping_sub(self.at + pos as u64 + 4) as u32;
        self.code[pos..pos + 4].copy_from_slice(&d.to_le_bytes());
    }
    fn jmp_to(&mut self, to: u64) {
        let p = self.jmp();
        self.bind(p, to);
    }
}

/// Code behind the block's own, for what is not its straight way.
enum Stub {
    /// Leave for the dispatcher, which goes on at this guest address.
    Go(u64),
    /// The access of the instruction at this guest address faulted.
    Fault(u64),
}

struct Block<'a> {
    a: Asm,
    stubs: Vec<(usize, Stub)>,
    /// Jumps (position of the displacement) to other blocks, by their guest addresses.
    links: Vec<(usize, u64)>,
    /// Jumps of the current instruction to where `exec` does all of it instead: what the
    /// compiled form cannot do exactly. Nothing may be written before them.
    slow: Vec<usize>,
    /// And those of the instructions before: with their instruction, and where to go on.
    slow_paths: Vec<(Vec<usize>, &'a Insn, u64, usize)>,
    jit: &'a Jit,
    start: u64,
}

struct Compiled {
    /// Its part of the buffer.
    at: std::ops::Range<usize>,
    /// The guest addresses it has jumps to.
    to: Vec<u64>,
}

pub struct Jit {
    base: *mut u8,
    used: usize,
    committed: usize,
    /// What `clear` keeps: the entry and exit code at the start of the buffer.
    fixed: usize,
    exit: u64,
    go: u64,
    table: Box<[[u64; 2]; TABLE]>,
    /// SSE4.2 and what it includes: without, those forms go to `exec`.
    sse4: bool,
    /// Guest address of a block to its code.
    code: HashMap<u64, Compiled>,
    /// Guest address to the jumps in the buffer that go there: (where the displacement is,
    /// the stub they go to while there is no code).
    links: HashMap<u64, Vec<(usize, u64)>>,
}

impl Drop for Jit {
    fn drop(&mut self) {
        // SAFETY: our own reservation, and no code of it runs.
        unsafe { VirtualFree(self.base.cast(), 0, MEM_RELEASE) };
    }
}

/// An instruction that the compiled code has no own form for.
unsafe extern "win64" fn helper(r: *mut Regs, i: *const Insn, pc: u64) -> u64 {
    // SAFETY: the running thread's registers, and an instruction of a block that lives as
    // long as the code that names it.
    let (r, i) = unsafe { (&mut *r, &*i) };
    match exec::exec(r, i, pc) {
        Ok(exec::Step::Next) => 0,
        Ok(exec::Step::End) => {
            r.pc = pc + 4;
            RESUME
        }
        // branches are compiled; `exec` has set pc
        Ok(exec::Step::Jump | exec::Step::Skip) => RESUME,
        Ok(exec::Step::Svc) => {
            r.pc = pc + 4;
            r.orig_x0 = r.x[0];
            SVC
        }
        Err(f) => {
            r.pc = pc;
            r.jit_fault = [f.addr, (f.code as u64) << 32 | (f.access + 1)];
            FAULT
        }
    }
}

impl Jit {
    /// None: no memory for it, so everything stays interpreted.
    pub fn new() -> Option<Jit> {
        // SAFETY: a new reservation, checked.
        let base = unsafe { VirtualAlloc(std::ptr::null(), SIZE, MEM_RESERVE, PAGE_NOACCESS) };
        if base.is_null() {
            return None;
        }
        let mut jit = Jit {
            base: base.cast(),
            used: 0,
            committed: 0,
            fixed: 0,
            exit: 0,
            go: 0,
            table: vec![[0; 2]; TABLE].into_boxed_slice().try_into().unwrap(),
            code: HashMap::new(),
            links: HashMap::new(),
            sse4: std::arch::is_x86_feature_detected!("sse4.2"),
        };
        let mut a = Asm {
            code: Vec::new(),
            at: base as u64,
        };
        // enter(rcx = regs, rdx = kick, r8 = changes, r9 = code); rsp is 16-aligned inside
        a.put(&[0x53, 0x55, 0x56, 0x57]); // push rbx, rbp, rsi, rdi
        a.put(&[0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57]); // push r12, r13, r14, r15
        a.put(&[0x48, 0x83, 0xEC, 0x28]); // sub rsp, 40
        a.mov(true, R15, RCX);
        a.mov(true, 14, RDX);
        a.mov(true, 13, R8);
        a.reload();
        a.put(&[0x41, 0xFF, 0xE1]); // jmp r9
        jit.exit = a.at + a.code.len() as u64;
        a.spill();
        a.put(&[0x48, 0x83, 0xC4, 0x28]); // add rsp, 40
        a.put(&[0x41, 0x5F, 0x41, 0x5E, 0x41, 0x5D, 0x41, 0x5C]); // pop r15, r14, r13, r12
        a.put(&[0x5F, 0x5E, 0x5D, 0x5B, 0xC3]); // pop rdi, rsi, rbp, rbx; ret
        jit.go = a.at + a.code.len() as u64;
        a.store(true, PC, RAX);
        a.imm(RAX, RESUME);
        a.jmp_to(jit.exit);
        jit.write(&a.code)?;
        jit.fixed = jit.used;
        jit.table.fill([0, jit.go]);
        Some(jit)
    }

    pub fn clear(&mut self) {
        self.used = self.fixed;
        self.code.clear();
        self.links.clear();
        self.table.fill([0, self.go]);
    }

    fn protect(&self, from: usize, len: usize, how: u32) {
        let (lo, hi) = (from & !0xfff, (from + len).next_multiple_of(0x1000));
        let mut old = 0;
        // SAFETY: committed pages of our buffer; no code of it runs on this thread now.
        unsafe { VirtualProtect(self.base.add(lo).cast(), hi - lo, how, &mut old) };
    }

    /// Appends code. It is only writable while it is written.
    fn write(&mut self, code: &[u8]) -> Option<u64> {
        let end = self.used + code.len();
        if end > SIZE {
            return None;
        }
        if end > self.committed {
            let to = end.next_multiple_of(CHUNK);
            // SAFETY: a part of our reservation.
            let p = unsafe {
                VirtualAlloc(
                    self.base.add(self.committed).cast(),
                    to - self.committed,
                    MEM_COMMIT,
                    PAGE_EXECUTE_READ,
                )
            };
            if p.is_null() {
                return None;
            }
            self.committed = to;
        }
        self.protect(self.used, code.len(), PAGE_READWRITE);
        // SAFETY: inside the committed part, writable now.
        unsafe {
            std::ptr::copy_nonoverlapping(code.as_ptr(), self.base.add(self.used), code.len())
        };
        self.protect(self.used, code.len(), PAGE_EXECUTE_READ);
        let at = self.base as u64 + self.used as u64;
        self.used = end;
        Some(at)
    }

    /// The block at `pc` is gone: nothing leads into its code any more.
    pub fn forget(&mut self, pc: u64) {
        let Some(gone) = self.code.remove(&pc) else {
            return;
        };
        let entry = &mut self.table[(pc >> 2) as usize % TABLE];
        if entry[0] == pc {
            *entry = [0, self.go];
        }
        for to in gone.to {
            if let Some(sites) = self.links.get_mut(&to) {
                sites.retain(|(site, _)| !gone.at.contains(site));
            }
        }
        for &(site, stub) in self.links.get(&pc).into_iter().flatten() {
            self.patch(site, stub);
        }
    }

    /// The displacement at `site` now jumps to `to`.
    fn patch(&self, site: usize, to: u64) {
        let d = to.wrapping_sub(self.base as u64 + site as u64 + 4) as u32;
        self.protect(site, 4, PAGE_READWRITE);
        // SAFETY: four bytes of code written before, writable now.
        unsafe { (self.base.add(site) as *mut u32).write_unaligned(d) };
        self.protect(site, 4, PAGE_EXECUTE_READ);
    }

    /// Code of the block that starts at `pc`; `insns` must stay where they are as long as it
    /// is used. None: the buffer is full.
    pub fn compile(&mut self, insns: &[Insn], pc: u64) -> Option<u64> {
        let start = self.base as u64 + self.used as u64;
        let mut b = Block {
            a: Asm {
                code: Vec::with_capacity(insns.len() * 48),
                at: start,
            },
            stubs: Vec::new(),
            links: Vec::new(),
            slow: Vec::new(),
            slow_paths: Vec::new(),
            jit: self,
            start: pc,
        };
        b.block(insns, pc);
        b.slow_paths();
        let Block {
            mut a,
            stubs,
            links,
            ..
        } = b;
        for (pos, stub) in stubs {
            a.land(pos);
            match stub {
                Stub::Go(to) => {
                    a.imm(RAX, to);
                    a.jmp_to(self.go);
                }
                Stub::Fault(at) => {
                    a.imm(RAX, at);
                    a.store(true, PC, RAX);
                    a.store(true, FAULTED, R8);
                    a.store(true, FAULTED + 8, R9);
                    a.imm(RAX, FAULT);
                    a.jmp_to(self.exit);
                }
            }
        }
        // a jump to another block has a stub of its own, for while that has no code
        let mut sites = Vec::with_capacity(links.len());
        for &(pos, to) in &links {
            a.land(pos);
            let stub = a.at + a.code.len() as u64;
            a.imm(RAX, to);
            a.jmp_to(self.go);
            if let Some(code) = self.code.get(&to) {
                a.bind(pos, self.base as u64 + code.at.start as u64);
            }
            sites.push((pos, to, stub));
        }
        let offset = self.used;
        self.write(&a.code)?;
        for &(pos, to, stub) in &sites {
            self.links.entry(to).or_default().push((offset + pos, stub));
        }
        let to = links.into_iter().map(|l| l.1).collect();
        let at = offset..self.used;
        self.code.insert(pc, Compiled { at, to });
        for &(site, _) in self.links.get(&pc).into_iter().flatten() {
            self.patch(site, start);
        }
        Some(start)
    }

    /// Runs compiled code from the block at `pc` until it leaves; `None`: go on at `r.pc`.
    pub fn run(
        &mut self,
        r: &mut Regs,
        kick: &AtomicBool,
        changes: u64,
        pc: u64,
        code: u64,
    ) -> Option<CpuStopReason> {
        self.table[(pc >> 2) as usize % TABLE] = [pc, code];
        // SAFETY: the start of the buffer is the entry code made in `new`, and `code` is a
        // block of this buffer compiled from the current decoded blocks.
        let status = unsafe {
            let enter: unsafe extern "win64" fn(*mut Regs, *const AtomicBool, u64, u64) -> u64 =
                std::mem::transmute(self.base);
            enter(r, kick, changes, code)
        };
        match status {
            RESUME => None,
            SVC => {
                let mut args = [0; 6];
                args.copy_from_slice(&r.x[..6]);
                Some(CpuStopReason::Syscall { nr: r.x[8], args })
            }
            _ => {
                let [addr, kind] = r.jit_fault;
                let f = mem::fault(addr, kind);
                Some(super::faulted(f, r.pc))
            }
        }
    }
}

impl<'a> Block<'a> {
    fn block(&mut self, insns: &'a [Insn], mut pc: u64) {
        let mut k = 0;
        while k < insns.len() {
            let i = &insns[k];
            if matches!(i.op, Op::SubsImmB | Op::SubsRegB) {
                self.compare_and_branch(i, pc);
                (k, pc) = (k + 2, pc + 8);
                continue;
            }
            if !self.insn(i, pc) {
                self.call_exec(i, pc);
                #[cfg(test)]
                HELPED.set(HELPED.get() + 1);
            } else if !self.slow.is_empty() {
                let (jumps, back) = (std::mem::take(&mut self.slow), self.a.code.len());
                self.slow_paths.push((jumps, i, pc, back));
            }
            (k, pc) = (k + 1, pc + 4);
        }
        if !matches!(
            insns.last().map(|i| i.op),
            Some(Op::B | Op::Bl | Op::Br | Op::Blr)
        ) {
            // it goes on behind the block
            self.link(pc.wrapping_sub(4), pc);
        }
    }

    fn call_exec(&mut self, i: &Insn, pc: u64) {
        let a = &mut self.a;
        a.spill();
        a.mov(true, RCX, R15);
        a.imm(RDX, i as *const Insn as u64);
        a.imm(R8, pc);
        a.imm(RAX, helper as *const () as u64);
        a.put(&[0xFF, 0xD0]); // call rax
        a.reload();
        a.put(&[0x85, 0xC0]); // test eax, eax
        let p = a.jcc(NOT_ZERO);
        a.bind(p, self.jit.exit);
    }

    fn slow_paths(&mut self) {
        for (jumps, i, pc, back) in std::mem::take(&mut self.slow_paths) {
            for pos in jumps {
                self.a.land(pos);
            }
            self.call_exec(i, pc);
            self.a.jmp_to(self.a.at + back as u64);
        }
    }

    /// Leaves the fast form for `exec` if the x86 condition holds.
    fn slow_if(&mut self, cc: u8) {
        let p = self.a.jcc(cc);
        self.slow.push(p);
    }

    /// Leaves for `to` if the flag says so or code has changed.
    fn check(&mut self, to: u64) {
        let a = &mut self.a;
        a.put(&[0x41, 0x80, 0x3E, 0x00]); // cmp byte ptr [r14], 0
        let p = a.jcc(NOT_ZERO);
        self.stubs.push((p, Stub::Go(to)));
        a.imm(RAX, &CHANGES as *const _ as u64);
        a.put(&[0x4C, 0x39, 0x28]); // cmp [rax], r13
        let p = a.jcc(NOT_ZERO);
        self.stubs.push((p, Stub::Go(to)));
    }

    /// A jump from the instruction at `from` to the guest address `to`.
    fn link(&mut self, from: u64, to: u64) {
        if to <= from {
            self.check(to);
        }
        if to == self.start {
            let at = self.a.at;
            self.a.jmp_to(at);
        } else {
            let p = self.a.jmp();
            self.links.push((p, to));
        }
    }

    /// A jump to the address in rax.
    fn indirect(&mut self) {
        let a = &mut self.a;
        let go = self.jit.go;
        a.put(&[0x41, 0x80, 0x3E, 0x00]); // cmp byte ptr [r14], 0
        let p = a.jcc(NOT_ZERO);
        a.bind(p, go);
        a.imm(RDX, &CHANGES as *const _ as u64);
        a.put(&[0x4C, 0x39, 0x2A]); // cmp [rdx], r13
        let p = a.jcc(NOT_ZERO);
        a.bind(p, go);
        a.mov(false, RCX, RAX);
        a.shift(false, SHR, RCX, 2);
        a.alu_imm(false, AND, RCX, TABLE as i32 - 1);
        a.shift(false, SHL, RCX, 4);
        a.imm(RDX, self.jit.table.as_ptr() as u64);
        a.alu(true, ADD, RDX, RCX);
        a.mem(true, &[0x39], RAX, RDX, 0); // cmp [rdx], rax
        let p = a.jcc(NOT_ZERO);
        a.bind(p, go);
        a.mem(false, &[0xFF], 4, RDX, 8); // jmp [rdx + 8]
    }

    /// A jump (position of its displacement) that is taken if `cond` does not hold, from the
    /// guest's flags; None for the conditions that always hold.
    fn unless(&mut self, cond: u8) -> Option<usize> {
        if cond >= 14 {
            return None;
        }
        let a = &mut self.a;
        a.load(false, RCX, NZCV);
        a.imm(RAX, exec::CONDITIONS[cond as usize] as u64);
        a.put(&[0x0F, 0xA3, 0xC8]); // bt eax, ecx
        Some(a.jcc(NO_CARRY))
    }

    /// NZCV from the x86 flags of an `add`, a `sub` (then `sub` is true: the carry is the
    /// other way round) or a logic operation. Uses rax only.
    fn set_flags(&mut self, sub: bool) {
        let a = &mut self.a;
        if sub {
            a.put(&[0xF5]); // cmc
        }
        a.put(&[0x9F, 0x0F, 0x90, 0xC0]); // lahf; seto al
        // SF, ZF (bits 15, 14), CF (8) and OF (0), multiplied into bits 31..28
        a.alu_imm(false, AND, RAX, 0xC101);
        a.reg(false, &[0x69], RAX, RAX); // imul eax, eax, imm32
        a.imm32(0x1021_0000);
        a.shift(false, SHR, RAX, 28);
        a.store(false, NZCV, RAX);
    }

    /// The second operand of a shifted-register instruction, into rcx.
    fn shifted(&mut self, i: &Insn) {
        let a = &mut self.a;
        a.load(i.sf, RCX, x(i.rm));
        let ext = [SHL, SHR, SAR, ROR][(i.x & 3) as usize];
        a.shift(i.sf, ext, RCX, i.imm as u32);
        if i.x & 4 != 0 {
            a.reg(i.sf, &[0xF7], 2, RCX); // not
        }
    }

    /// `x(rm)` as the extend option says, into the host register `to`.
    fn extended(&mut self, to: u8, rm: u8, option: u8) {
        let (w, op): (bool, &[u8]) = match option & 7 {
            0 => (false, &[0x0F, 0xB6]), // movzx r32, byte
            1 => (false, &[0x0F, 0xB7]), // movzx r32, word
            2 => (false, &[0x8B]),
            4 => (true, &[0x0F, 0xBE]), // movsx r64, byte
            5 => (true, &[0x0F, 0xBF]), // movsx r64, word
            6 => (true, &[0x63]),       // movsxd
            _ => (true, &[0x8B]),
        };
        self.a.mem(w, op, to, R15, x(rm));
    }

    /// SUBS and the B.cond behind it: the x86 flags decide, before they become NZCV.
    fn compare_and_branch(&mut self, i: &Insn, pc: u64) {
        if i.op == Op::SubsRegB {
            self.shifted(i);
        }
        self.a.load(i.sf, RDX, x(i.rn));
        if i.op == Op::SubsRegB {
            self.a.alu(i.sf, SUB, RDX, RCX);
        } else {
            self.a.alu_value(i.sf, SUB, RDX, i.imm & 0xffff_ffff);
        }
        self.a.store(true, x(i.rd), RDX); // no flags change
        let cond = i.size & 15;
        if cond < 14 {
            self.a.put(&[0x0F, 0x90 | AFTER_SUB[cond as usize], 0xC2]); // setcc dl
        }
        self.set_flags(true);
        let skip = (cond < 14).then(|| {
            self.a.put(&[0x84, 0xD2]); // test dl, dl
            self.a.jcc(ZERO)
        });
        let offset = (i.imm as i64 >> 32) as u64;
        self.link(pc + 4, pc.wrapping_add(4).wrapping_add(offset));
        if let Some(p) = skip {
            self.a.land(p);
        }
    }

    /// The mark behind an instruction that may fault (mem.rs): the VEH goes to the stub.
    fn marked(&mut self, pc: u64) {
        self.a.put(&mem::JIT_MARK);
        self.a.imm32(0);
        self.stubs.push((self.a.code.len() - 4, Stub::Fault(pc)));
    }

    /// The address of a load or store, into rax.
    fn address(&mut self, i: &Insn) {
        self.a.load(true, RAX, x(i.rn));
        match i.x & mode::MASK {
            mode::OFFSET | mode::PRE => {
                if i.imm != 0 {
                    self.a.alu_value(true, ADD, RAX, i.imm);
                }
            }
            mode::POST => {}
            _ => {
                self.extended(RCX, i.rm, i.x >> mode::EXT);
                self.a.shift(true, SHL, RCX, i.imm as u32);
                self.a.alu(true, ADD, RAX, RCX);
            }
        }
    }

    /// The base register after the access; rax still has the address.
    fn write_back(&mut self, i: &Insn) {
        match i.x & mode::MASK {
            mode::PRE => self.a.store(true, x(i.rn), RAX),
            mode::POST => {
                self.a.alu_value(true, ADD, RAX, i.imm);
                self.a.store(true, x(i.rn), RAX);
            }
            _ => {}
        }
    }

    /// `bytes` from [rax + disp] into the host register `to`, sign-extended if `signed` (to
    /// 64 bits with `wide`, else to 32).
    fn read(&mut self, pc: u64, to: u8, disp: i32, bytes: u8, signed: bool, wide: bool) {
        let (w, op): (bool, &[u8]) = match (bytes, signed) {
            (1, false) => (false, &[0x0F, 0xB6]),
            (2, false) => (false, &[0x0F, 0xB7]),
            (4, false) => (false, &[0x8B]),
            (1, true) => (wide, &[0x0F, 0xBE]),
            (2, true) => (wide, &[0x0F, 0xBF]),
            (4, true) if wide => (true, &[0x63]),
            (4, true) => (false, &[0x8B]),
            _ => (true, &[0x8B]),
        };
        self.a.mem(w, op, to, RAX, disp);
        self.marked(pc);
    }

    /// `bytes` of the host register `from` (rcx or rdx) to [rax + disp].
    fn write(&mut self, pc: u64, from: u8, disp: i32, bytes: u8) {
        if bytes == 2 {
            self.a.put(&[0x66]);
        }
        let op: &[u8] = if bytes == 1 { &[0x88] } else { &[0x89] };
        self.a.mem(bytes == 8, op, from, RAX, disp);
        self.marked(pc);
    }

    /// Both halves of a vector register from [rax + disp] into `lo` and `hi`.
    fn read_v(&mut self, pc: u64, lo: u8, hi: u8, disp: i32, bytes: u8) {
        if bytes == 16 {
            self.read(pc, lo, disp, 8, false, true);
            self.read(pc, hi, disp + 8, 8, false, true);
        } else {
            self.read(pc, lo, disp, bytes, false, false);
        }
    }

    fn set_v(&mut self, r: u8, lo: u8, hi: u8, bytes: u8) {
        self.a.store(true, v(r), lo);
        if bytes == 16 {
            self.a.store(true, v(r) + 8, hi);
        } else {
            self.a.mem(true, &[0xC7], 0, R15, v(r) + 8); // mov qword, 0
            self.a.imm32(0);
        }
    }

    fn write_v(&mut self, pc: u64, r: u8, disp: i32, bytes: u8) {
        self.a.load(true, RDX, v(r));
        if bytes == 16 {
            self.write(pc, RDX, disp, 8);
            self.a.load(true, RDX, v(r) + 8);
            self.write(pc, RDX, disp + 8, 8);
        } else {
            self.write(pc, RDX, disp, bytes);
        }
    }

    /// Compiles one instruction; false: `exec` has to do it.
    fn insn(&mut self, i: &Insn, pc: u64) -> bool {
        let sf = i.sf;
        let signed = i.x & mode::SIGNED != 0;
        match i.op {
            Op::Nop => {}
            Op::Fence => self.a.put(&[0x0F, 0xAE, 0xF0]), // mfence
            Op::Mrs if i.imm as u16 == super::TPIDR => {
                self.a.load(true, RAX, TPIDR);
                self.a.store(true, x(i.rd), RAX);
            }
            Op::B => self.link(pc, pc.wrapping_add(i.imm)),
            Op::Bl => {
                self.a.imm(RAX, pc + 4);
                self.a.store(true, x(30), RAX);
                self.link(pc, pc.wrapping_add(i.imm));
            }
            Op::Br | Op::Blr => {
                self.a.load(true, RAX, x(i.rn));
                if i.op == Op::Blr {
                    self.a.imm(RCX, pc + 4);
                    self.a.store(true, x(30), RCX);
                }
                self.indirect();
            }
            Op::Bcond => {
                let skip = self.unless(i.x);
                self.link(pc, pc.wrapping_add(i.imm));
                if let Some(p) = skip {
                    self.a.land(p);
                }
            }
            Op::Cbz | Op::Cbnz => {
                self.a.mem(sf, &[0x83], CMP, R15, x(i.rn));
                self.a.put(&[0]);
                let skip = self.a.jcc(if i.op == Op::Cbz { NOT_ZERO } else { ZERO });
                self.link(pc, pc.wrapping_add(i.imm));
                self.a.land(skip);
            }
            Op::Tbz | Op::Tbnz => {
                self.a.mem(true, &[0x0F, 0xBA], 4, R15, x(i.rn)); // bt qword, imm8
                self.a.put(&[i.x]);
                let skip = self.a.jcc(if i.op == Op::Tbz { CARRY } else { NO_CARRY });
                self.link(pc, pc.wrapping_add(i.imm));
                self.a.land(skip);
            }
            Op::MovImm | Op::Adr | Op::Adrp => {
                let value = match i.op {
                    Op::MovImm => i.imm,
                    Op::Adr => pc.wrapping_add(i.imm),
                    _ => (pc & !0xfff).wrapping_add(i.imm),
                };
                self.a.imm(RAX, value);
                self.a.store(true, x(i.rd), RAX);
            }
            Op::MovK => {
                self.a.load(true, RAX, x(i.rd));
                self.a.imm(RCX, !(0xffff_u64 << i.x));
                self.a.alu(true, AND, RAX, RCX);
                self.a.imm(RCX, i.imm);
                self.a.alu(true, OR, RAX, RCX);
                if !sf {
                    self.a.mov(false, RAX, RAX);
                }
                self.a.store(true, x(i.rd), RAX);
            }
            Op::MovReg => {
                self.a.load(sf, RAX, x(i.rm));
                self.a.store(true, x(i.rd), RAX);
            }
            Op::AddImm
            | Op::SubImm
            | Op::AndImm
            | Op::OrrImm
            | Op::EorImm
            | Op::AddsImm
            | Op::SubsImm
            | Op::AndsImm => {
                let op = match i.op {
                    Op::AddImm | Op::AddsImm => ADD,
                    Op::SubImm | Op::SubsImm => SUB,
                    Op::AndImm | Op::AndsImm => AND,
                    Op::OrrImm => OR,
                    _ => XOR,
                };
                self.a.load(sf, RDX, x(i.rn));
                self.a.alu_value(sf, op, RDX, i.imm);
                self.a.store(true, x(i.rd), RDX);
                if matches!(i.op, Op::AddsImm | Op::SubsImm | Op::AndsImm) {
                    self.set_flags(i.op == Op::SubsImm);
                }
            }
            Op::AddReg
            | Op::SubReg
            | Op::AndReg
            | Op::OrrReg
            | Op::EorReg
            | Op::AddsReg
            | Op::SubsReg
            | Op::AndsReg
            | Op::AddExt
            | Op::SubExt
            | Op::AddsExt
            | Op::SubsExt => {
                let op = match i.op {
                    Op::AddReg | Op::AddsReg | Op::AddExt | Op::AddsExt => ADD,
                    Op::SubReg | Op::SubsReg | Op::SubExt | Op::SubsExt => SUB,
                    Op::AndReg | Op::AndsReg => AND,
                    Op::OrrReg => OR,
                    _ => XOR,
                };
                if matches!(i.op, Op::AddExt | Op::SubExt | Op::AddsExt | Op::SubsExt) {
                    self.extended(RCX, i.rm, i.x);
                    self.a.shift(true, SHL, RCX, i.imm as u32);
                } else {
                    self.shifted(i);
                }
                self.a.load(sf, RDX, x(i.rn));
                self.a.alu(sf, op, RDX, RCX);
                self.a.store(true, x(i.rd), RDX);
                if matches!(
                    i.op,
                    Op::AddsReg | Op::SubsReg | Op::AndsReg | Op::AddsExt | Op::SubsExt
                ) {
                    self.set_flags(op == SUB);
                }
            }
            Op::Sbfm | Op::Ubfm | Op::Bfm => {
                let (width, from, to) = (i.size as u32, i.x as u32, i.ra as u32);
                let a = &mut self.a;
                a.load(true, RAX, x(i.rn));
                // the field to the top, then down with or without its sign
                a.shift(true, SHL, RAX, 64 - from - width);
                let down = if i.op == Op::Sbfm { SAR } else { SHR };
                a.shift(true, down, RAX, 64 - width);
                a.shift(true, SHL, RAX, to);
                if i.op == Op::Bfm {
                    a.load(true, RDX, x(i.rd));
                    a.imm(RCX, !(ones(width) << to));
                    a.alu(true, AND, RDX, RCX);
                    a.alu(true, OR, RAX, RDX);
                }
                if !sf {
                    a.mov(false, RAX, RAX);
                }
                a.store(true, x(i.rd), RAX);
            }
            Op::Extr => {
                self.a.load(sf, RAX, x(i.rm));
                self.a.load(sf, RDX, x(i.rn));
                if i.x != 0 {
                    self.a.reg(sf, &[0x0F, 0xAC], RDX, RAX); // shrd rax, rdx, imm8
                    self.a.put(&[i.x]);
                }
                self.a.store(true, x(i.rd), RAX);
            }
            Op::Madd | Op::Msub => {
                self.a.load(sf, RAX, x(i.rn));
                self.a.mem(sf, &[0x0F, 0xAF], RAX, R15, x(i.rm)); // imul
                self.a.load(sf, RDX, x(i.ra));
                let op = if i.op == Op::Madd { ADD } else { SUB };
                self.a.alu(sf, op, RDX, RAX);
                self.a.store(true, x(i.rd), RDX);
            }
            Op::Smaddl | Op::Smsubl | Op::Umaddl | Op::Umsubl => {
                if matches!(i.op, Op::Smaddl | Op::Smsubl) {
                    self.extended(RAX, i.rn, 6);
                    self.extended(RCX, i.rm, 6);
                } else {
                    self.extended(RAX, i.rn, 2);
                    self.extended(RCX, i.rm, 2);
                }
                self.a.reg(true, &[0x0F, 0xAF], RAX, RCX);
                self.a.load(true, RDX, x(i.ra));
                let op = if matches!(i.op, Op::Smaddl | Op::Umaddl) {
                    ADD
                } else {
                    SUB
                };
                self.a.alu(true, op, RDX, RAX);
                self.a.store(true, x(i.rd), RDX);
            }
            Op::Smulh | Op::Umulh => {
                self.a.load(true, RAX, x(i.rn));
                let ext = if i.op == Op::Umulh { 4 } else { 5 }; // mul, imul into rdx:rax
                self.a.mem(true, &[0xF7], ext, R15, x(i.rm));
                self.a.store(true, x(i.rd), RDX);
            }
            Op::Lslv | Op::Lsrv | Op::Asrv | Op::Rorv => {
                self.a.load(sf, RAX, x(i.rn));
                self.a.load(false, RCX, x(i.rm));
                let ext = match i.op {
                    Op::Lslv => SHL,
                    Op::Lsrv => SHR,
                    Op::Asrv => SAR,
                    _ => ROR,
                };
                self.a.reg(sf, &[0xD3], ext, RAX); // by cl, which x86 masks as ARM does
                self.a.store(true, x(i.rd), RAX);
            }
            Op::Ccmp => {
                let other = self.unless(i.x);
                self.a.load(sf, RDX, x(i.rn));
                if i.rd != 0 {
                    self.a.imm(RCX, i.imm);
                } else {
                    self.a.load(sf, RCX, x(i.rm));
                }
                let sub = i.ra != 0;
                self.a.alu(sf, if sub { SUB } else { ADD }, RDX, RCX);
                self.set_flags(sub);
                if let Some(p) = other {
                    let end = self.a.jmp();
                    self.a.land(p);
                    self.a.mem(false, &[0xC7], 0, R15, NZCV); // mov dword, imm32
                    self.a.imm32(i.size as u32);
                    self.a.land(end);
                }
            }
            Op::Csel | Op::Csinc | Op::Csinv | Op::Csneg => {
                let other = self.unless(i.x);
                self.a.load(sf, RDX, x(i.rn));
                if let Some(p) = other {
                    let end = self.a.jmp();
                    self.a.land(p);
                    self.a.load(sf, RDX, x(i.rm));
                    match i.op {
                        Op::Csinc => self.a.alu_imm(sf, ADD, RDX, 1),
                        Op::Csinv => self.a.reg(sf, &[0xF7], 2, RDX), // not
                        Op::Csneg => self.a.reg(sf, &[0xF7], 3, RDX), // neg
                        _ => {}
                    }
                    self.a.land(end);
                }
                self.a.store(true, x(i.rd), RDX);
            }
            Op::LdrX | Op::LdrW | Op::LdrB | Op::StrX | Op::StrW | Op::StrB => {
                let bytes = match i.op {
                    Op::LdrX | Op::StrX => 8,
                    Op::LdrW | Op::StrW => 4,
                    _ => 1,
                };
                // the offset is at most 4095 * 8
                self.a.load(true, RAX, x(i.rn));
                if matches!(i.op, Op::LdrX | Op::LdrW | Op::LdrB) {
                    self.read(pc, RDX, i.imm as i32, bytes, false, true);
                    self.a.store(true, x(i.rd), RDX);
                } else {
                    self.a.load(true, RDX, x(i.rd));
                    self.write(pc, RDX, i.imm as i32, bytes);
                }
            }
            Op::Load => {
                self.address(i);
                self.read(pc, RDX, 0, i.size, signed, sf);
                self.write_back(i);
                self.a.store(true, x(i.rd), RDX);
            }
            Op::Store => {
                self.address(i);
                self.a.load(true, RDX, x(i.rd));
                self.write(pc, RDX, 0, i.size);
                self.write_back(i);
            }
            Op::LdpX | Op::Ldp => {
                // LdpX is the form with offset and 8 bytes of `Ldp`
                self.address(i);
                self.read(pc, RDX, 0, i.size, signed, sf);
                self.read(pc, RCX, i.size as i32, i.size, signed, sf);
                self.write_back(i);
                self.a.store(true, x(i.rd), RDX);
                self.a.store(true, x(i.ra), RCX);
            }
            Op::StpX | Op::Stp => {
                self.address(i);
                self.a.load(true, RDX, x(i.rd));
                self.write(pc, RDX, 0, i.size);
                self.a.load(true, RDX, x(i.ra));
                self.write(pc, RDX, i.size as i32, i.size);
                self.write_back(i);
            }
            Op::LoadV => {
                self.address(i);
                self.read_v(pc, RDX, RCX, 0, i.size);
                self.write_back(i);
                self.set_v(i.rd, RDX, RCX, i.size);
            }
            Op::StoreV => {
                self.address(i);
                self.write_v(pc, i.rd, 0, i.size);
                self.write_back(i);
            }
            Op::LdpV => {
                self.address(i);
                self.read_v(pc, RDX, RCX, 0, i.size);
                self.read_v(pc, R8, R9, i.size as i32, i.size);
                self.write_back(i);
                self.set_v(i.rd, RDX, RCX, i.size);
                self.set_v(i.ra, R8, R9, i.size);
            }
            Op::StpV => {
                self.address(i);
                self.write_v(pc, i.rd, 0, i.size);
                self.write_v(pc, i.ra, i.size as i32, i.size);
                self.write_back(i);
            }
            Op::LoadLit => {
                self.a.imm(RAX, pc.wrapping_add(i.imm));
                self.read(pc, RDX, 0, i.size, signed, sf);
                self.a.store(true, x(i.rd), RDX);
            }
            Op::Fp => return self.fp(i),
            Op::Simd => return self.vector(i),
            Op::SimdMulti => return self.vector_multi(i, pc),
            Op::SimdSingle => return self.vector_single(i, pc),
            _ => return self.integer(i, pc),
        }
        true
    }
}
