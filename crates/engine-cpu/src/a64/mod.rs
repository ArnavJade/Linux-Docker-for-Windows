//! linux/arm64 guests: an AArch64 (A64, little endian, EL0) interpreter, and for the blocks
//! that run often a compiler to x86-64 (jit.rs). Guest and host share one address space.
//! Blocks of instructions are decoded once per thread. When code changes (`invalidate`: IC
//! IVAU, munmap, new executable memory) each thread throws away those of the range.
mod crypto;
pub mod decode;
mod exec;
mod fp;
mod jit;
mod mem;
mod simd;
#[cfg(test)]
mod tests;

use crate::backend::{CpuBackend, CpuStopReason};
use crate::cpu::{Kick, ThreadCtx};
use crate::mem::GuestMemory;
use decode::{Insn, Op, SP};
use std::arch::asm;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::hash::{BuildHasherDefault, Hasher};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use windows_sys::Win32::System::Memory::*;
use windows_sys::Win32::System::ProcessStatus::{
    K32QueryWorkingSetEx, PSAPI_WORKING_SET_EX_INFORMATION,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

pub(crate) use mem::fixup;

/// AT_HWCAP: FP, ASIMD, AES, PMULL, SHA1, SHA2, CRC32, LSE atomics, the ID registers and
/// the dot products. Nothing that is not here.
pub const HWCAP: u64 = 1 | 1 << 1 | 0xf << 3 | 1 << 7 | 1 << 8 | 1 << 11 | 1 << 20;

/// The guest's registers.
#[derive(Clone)]
pub struct Regs {
    /// x0..x30, SP, the zero register and the sink for writes to it (decode.rs).
    pub x: [u64; 64],
    pub v: [u128; 32],
    pub pc: u64,
    /// Bits 3..0.
    pub nzcv: u32,
    pub fpcr: u32,
    pub fpsr: u32,
    pub tpidr: u64,
    /// The exclusive monitor: address, bytes (0 = open), value loaded.
    excl_addr: u64,
    excl_len: u32,
    excl_val: u128,
    /// x0 as the last SVC had it (a restarted call needs it back).
    pub orig_x0: u64,
    /// The `rt_sigreturn` trampoline for handlers without SA_RESTORER.
    pub vdso: u64,
    /// Compiled code leaves the address and kind of a fault here.
    jit_fault: [u64; 2],
}

impl Default for Regs {
    fn default() -> Self {
        Regs {
            x: [0; 64],
            v: [0; 32],
            pc: 0,
            nzcv: 0,
            fpcr: 0,
            fpsr: 0,
            tpidr: 0,
            excl_addr: 0,
            excl_len: 0,
            excl_val: 0,
            orig_x0: 0,
            vdso: 0,
            jit_fault: [0; 2],
        }
    }
}

/// Words of `Regs::save`.
pub const SAVED: usize = 32 + 7 + 64;

impl Regs {
    /// The registers a program starts with.
    pub fn at(pc: u64, sp: u64, vdso: u64) -> Regs {
        let mut r = Regs {
            pc,
            vdso,
            ..Default::default()
        };
        r.set_sp(sp);
        r
    }

    pub fn sp(&self) -> u64 {
        self.x[SP as usize]
    }

    pub fn set_sp(&mut self, v: u64) {
        self.x[SP as usize] = v;
    }

    /// A new thread or a forked child: the call returns 0 there, on its own stack (0 =
    /// this one) and with its own TLS.
    pub fn for_child(&self, stack: u64, tls: Option<u64>) -> Regs {
        let mut r = self.clone();
        r.x[0] = 0;
        if stack != 0 {
            r.set_sp(stack);
        }
        r.tpidr = tls.unwrap_or(r.tpidr);
        r.excl_len = 0;
        r
    }

    /// For a fork snapshot.
    pub fn save(&self) -> [u64; SAVED] {
        let mut out = [0; SAVED];
        out[..32].copy_from_slice(&self.x[..32]);
        out[32..39].copy_from_slice(&[
            self.pc,
            self.nzcv as u64,
            self.fpcr as u64,
            self.fpsr as u64,
            self.tpidr,
            self.orig_x0,
            self.vdso,
        ]);
        for (k, v) in self.v.iter().enumerate() {
            out[39 + 2 * k] = *v as u64;
            out[40 + 2 * k] = (*v >> 64) as u64;
        }
        out
    }

    pub fn restore(s: &[u64; SAVED]) -> Regs {
        let mut r = Regs::default();
        r.x[..32].copy_from_slice(&s[..32]);
        r.pc = s[32];
        (r.nzcv, r.fpcr, r.fpsr) = (s[33] as u32, s[34] as u32, s[35] as u32);
        (r.tpidr, r.orig_x0, r.vdso) = (s[36], s[37], s[38]);
        for k in 0..32 {
            r.v[k] = s[39 + 2 * k] as u128 | (s[40 + 2 * k] as u128) << 64;
        }
        r
    }

    fn read_sys(&self, reg: u16) -> Option<u64> {
        const fn id(op0: u16, op1: u16, crn: u16, crm: u16, op2: u16) -> u16 {
            op0 << 14 | op1 << 11 | crn << 7 | crm << 3 | op2
        }
        const ISAR0: u16 = id(3, 0, 0, 6, 0);
        const PFR0: u16 = id(3, 0, 0, 4, 0);
        const ID_FIRST: u16 = id(3, 0, 0, 1, 0);
        const ID_LAST: u16 = id(3, 0, 0, 7, 7);
        Some(match reg {
            NZCV => (self.nzcv as u64) << 28,
            FPCR => self.fpcr as u64,
            FPSR => (self.fpsr | fp::flags_of(mxcsr_get())) as u64,
            TPIDR => self.tpidr,
            r if r == id(3, 3, 13, 0, 3) => 0, // TPIDRRO_EL0
            r if r == id(3, 3, 14, 0, 0) => 1_000_000_000, // CNTFRQ_EL0: nanoseconds
            r if r == id(3, 3, 14, 0, 2) => monotonic_ns(), // CNTVCT_EL0
            r if r == id(3, 3, 0, 0, 7) => 4,  // DCZID_EL0: 64-byte blocks
            // CTR_EL0: 64-byte lines; IC IVAU is needed after writing code
            r if r == id(3, 3, 0, 0, 1) => 0x8444_c004,
            // the ID registers as Linux shows them to programs (HWCAP_CPUID)
            r if r == id(3, 0, 0, 0, 0) => 0x410f_d034, // MIDR_EL1: a Cortex-A53
            r if r == id(3, 0, 0, 0, 5) => 0x8000_0000, // MPIDR_EL1
            r if r == id(3, 0, 0, 0, 6) => 0,
            // dot product, atomics, CRC32, SHA-256, SHA-1, AES with PMULL
            ISAR0 => 1 << 44 | 2 << 20 | 1 << 16 | 1 << 12 | 1 << 8 | 2 << 4,
            PFR0 => 0x11, // EL0 and EL1 in AArch64, FP and AdvSIMD
            ID_FIRST..=ID_LAST => 0,
            _ => return None,
        })
    }

    fn write_sys(&mut self, reg: u16, v: u64) -> bool {
        match reg {
            NZCV => self.nzcv = (v >> 28) as u32 & 15,
            FPCR => {
                self.fpsr |= fp::flags_of(mxcsr_get());
                self.fpcr = v as u32 & 0x07c0_0000;
                mxcsr_set(fp::mxcsr(self.fpcr));
            }
            FPSR => {
                self.fpsr = v as u32 & (fp::QC | 0x9f);
                mxcsr_set(fp::mxcsr(self.fpcr));
            }
            TPIDR => self.tpidr = v,
            _ => return false,
        }
        true
    }
}

// op0 3, op1 3: EL0 registers
const NZCV: u16 = 0xda10;
const FPCR: u16 = 0xda20;
const FPSR: u16 = 0xda21;
const TPIDR: u16 = 0xde82;

fn monotonic_ns() -> u64 {
    static FROM: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    FROM.get_or_init(std::time::Instant::now)
        .elapsed()
        .as_nanos() as u64
}

fn mxcsr_get() -> u32 {
    let mut v = 0u32;
    // SAFETY: stores MXCSR into the local.
    unsafe { asm!("stmxcsr [{}]", in(reg) &mut v, options(nostack)) };
    v
}

fn mxcsr_set(v: u32) {
    // SAFETY: loads a value with all exceptions masked.
    unsafe { asm!("ldmxcsr [{}]", in(reg) &v, options(nostack, readonly)) };
}

/// One guest thread: its registers and what other threads may touch.
#[derive(Default)]
pub struct State {
    pub regs: Regs,
    kick: AtomicBool,
    running: AtomicBool,
}

impl State {
    pub fn new(regs: Regs) -> Box<State> {
        Box::new(State {
            regs,
            ..Default::default()
        })
    }

    /// `cpu::interrupt` for a thread of ours: it stops before its next block.
    pub(crate) fn interrupt(&self) -> Kick {
        self.kick.store(true, Ordering::SeqCst);
        if self.running.load(Ordering::SeqCst) {
            Kick::Armed
        } else {
            Kick::InHost
        }
    }
}

// How no thread runs stale code. A guest that has changed code does IC IVAU and DSB; another
// thread may go on with the old code until it synchronizes its context (ISB, or a system call
// or signal). `invalidate` has logged the range and moved CHANGES by the time the IC IVAU is
// done. A thread reads CHANGES before every block it enters from the dispatcher, and compiled
// code before every backward or indirect jump; ISB always leaves for the dispatcher. So after
// its ISB a thread sees the number and drops its blocks of the range before it looks one up.
//
// Against decoding at the same time: a page is in DECODED, under the lock, before a thread
// reads it, and leaves it only when a range covering all of it is logged, which every thread
// applies to all of its blocks, also those decoded in between. So a change either finds the
// page there and is logged, or comes before the thread's registration, and then it reads the
// new bytes. A thread that still takes such a page for registered has the log entry ahead of
// it, which drops what it decodes meanwhile and makes it register again.

/// The number of the latest invalidation.
static CHANGES: AtomicU64 = AtomicU64::new(0);
static DECODED: Mutex<Decoded> = Mutex::new(Decoded {
    pages: BTreeSet::new(),
    log: VecDeque::new(),
});
/// Ranges kept; a thread that is further behind drops everything.
const LOG: usize = 1 << 14;

struct Decoded {
    /// The pages (address >> 12) that some thread has decoded from.
    pages: BTreeSet<u64>,
    /// Ranges [from, to) of the latest invalidations, number CHANGES last.
    log: VecDeque<(u64, u64)>,
}

/// The pages that [from, to) covers as a whole.
fn whole_pages(from: u64, to: u64) -> std::ops::Range<u64> {
    let first = from.div_ceil(1 << 12);
    first..(to >> 12).max(first)
}

/// [addr, addr+len) was unmapped, newly made executable, or written and `IC IVAU`ed. Most
/// such ranges never held code that was decoded, and then nothing happens.
pub fn invalidate(addr: u64, len: u64) {
    let end = addr.saturating_add(len);
    let mut decoded = DECODED.lock().unwrap();
    let touched = addr >> 12..end.div_ceil(1 << 12);
    if decoded.pages.range(touched).next().is_none() {
        return;
    }
    let gone: Vec<u64> = decoded
        .pages
        .range(whole_pages(addr, end))
        .copied()
        .collect();
    for page in gone {
        decoded.pages.remove(&page);
    }
    if decoded.log.len() == LOG {
        decoded.log.pop_front();
    }
    decoded.log.push_back((addr, end));
    CHANGES.fetch_add(1, Ordering::SeqCst);
}

/// The same for a change of mappings, which is of whole pages.
fn invalidate_pages(addr: u64, len: u64) {
    let from = addr & !0xfff;
    let to = addr.saturating_add(len).saturating_add(0xfff) & !0xfff;
    invalidate(from, to - from);
}

static ACTIVE: AtomicBool = AtomicBool::new(false);

/// This process runs an arm64 program (one Linux process per host process, and it can
/// only exec programs of its own architecture).
pub fn activate() {
    ACTIVE.store(true, Ordering::SeqCst);
}

pub fn active() -> bool {
    ACTIVE.load(Ordering::Relaxed)
}

/// Slots of the direct-mapped table in front of the block map.
const FAST: usize = 1 << 14;
const BLOCK_MAX: usize = 64;

/// A block address needs no SipHash.
#[derive(Default)]
struct PcHash(u64);

impl Hasher for PcHash {
    fn write(&mut self, _: &[u8]) {
        unreachable!("only u64 keys");
    }
    fn write_u64(&mut self, pc: u64) {
        self.0 = pc.wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(32);
    }
    fn finish(&self) -> u64 {
        self.0
    }
}

struct Cache {
    changes: u64,
    fast: Vec<(u64, u32)>,
    map: HashMap<u64, u32, BuildHasherDefault<PcHash>>,
    blocks: Vec<Block>,
    /// Slots of `blocks` that were dropped.
    free: Vec<u32>,
    /// The blocks with instructions on a page.
    on_page: BTreeMap<u64, Vec<u32>>,
    /// Pages found executable, in DECODED since then.
    pages: BTreeSet<u64>,
    jit: Option<jit::Jit>,
}

#[derive(Default)]
struct Block {
    pc: u64,
    insns: Box<[Insn]>,
    /// Interpreted runs, counted up to `jit::HOT`.
    runs: u32,
    /// Its compiled code, or 0.
    code: u64,
}

impl Cache {
    fn new(compile: bool) -> Cache {
        Cache {
            changes: 0,
            fast: vec![(!0, 0); FAST],
            map: HashMap::default(),
            blocks: Vec::new(),
            free: Vec::new(),
            on_page: BTreeMap::new(),
            pages: BTreeSet::new(),
            jit: compile.then(jit::Jit::new).flatten(),
        }
    }

    fn clear(&mut self) {
        self.fast.fill((!0, 0));
        self.map.clear();
        self.blocks.clear();
        self.free.clear();
        self.on_page.clear();
        self.pages.clear();
        if let Some(jit) = &mut self.jit {
            jit.clear();
        }
    }

    /// Applies the invalidations since the last time. Only the dispatcher calls it, when no
    /// compiled code of this thread is running.
    fn catch_up(&mut self) {
        let ranges: Option<Vec<(u64, u64)>> = {
            let decoded = DECODED.lock().unwrap();
            let now = CHANGES.load(Ordering::SeqCst);
            let missed = (now - self.changes) as usize;
            self.changes = now;
            let log = &decoded.log;
            (missed <= log.len()).then(|| log.range(log.len() - missed..).copied().collect())
        };
        match ranges {
            Some(ranges) => ranges.iter().for_each(|&(from, to)| self.forget(from, to)),
            None => self.clear(),
        }
    }

    /// Drops what was decoded from [from, to).
    fn forget(&mut self, from: u64, to: u64) {
        if from >= to {
            return;
        }
        let mut gone: Vec<u32> = self
            .on_page
            .range(from >> 12..=(to - 1) >> 12)
            .flat_map(|(_, blocks)| blocks)
            .copied()
            .filter(|&i| {
                let b = &self.blocks[i as usize];
                b.pc < to && b.pc + 4 * b.insns.len() as u64 > from
            })
            .collect();
        gone.sort_unstable();
        gone.dedup();
        for i in gone {
            self.drop_block(i);
        }
        let pages: Vec<u64> = self.pages.range(whole_pages(from, to)).copied().collect();
        for page in pages {
            self.pages.remove(&page);
        }
    }

    fn drop_block(&mut self, i: u32) {
        let block = std::mem::take(&mut self.blocks[i as usize]);
        let pc = block.pc;
        for page in pc >> 12..=(pc + 4 * block.insns.len() as u64 - 1) >> 12 {
            if let Some(blocks) = self.on_page.get_mut(&page) {
                blocks.retain(|&k| k != i);
                if blocks.is_empty() {
                    self.on_page.remove(&page);
                }
            }
        }
        self.map.remove(&pc);
        let slot = (pc >> 2) as usize % FAST;
        if self.fast[slot].0 == pc {
            self.fast[slot] = (!0, 0);
        }
        // its instructions go with it: nothing enters its code after this
        if let Some(jit) = &mut self.jit {
            jit.forget(pc);
        }
        self.free.push(i);
    }

    /// May code be run at `addr`? Its page is registered before it is read.
    fn code_page(&mut self, addr: u64) -> bool {
        let page = addr >> 12;
        if self.pages.contains(&page) {
            return true;
        }
        DECODED.lock().unwrap().pages.insert(page);
        let ok = executable(addr);
        if ok {
            self.pages.insert(page);
        }
        ok
    }

    #[inline]
    fn find(&mut self, pc: u64) -> Result<u32, mem::Fault> {
        let slot = (pc >> 2) as usize % FAST;
        if self.fast[slot].0 == pc {
            return Ok(self.fast[slot].1);
        }
        let i = match self.map.get(&pc) {
            Some(&i) => i,
            None => self.decode(pc)?,
        };
        self.fast[slot] = (pc, i);
        Ok(i)
    }

    fn decode(&mut self, pc: u64) -> Result<u32, mem::Fault> {
        let fetch_fault = |addr, code| mem::Fault {
            code,
            addr,
            access: 8,
        };
        if pc & 3 != 0 {
            return Err(fetch_fault(pc, exec::MISALIGNED));
        }
        let mut block = Vec::new();
        let mut at = pc;
        while block.len() < BLOCK_MAX {
            // a block must not run on into memory that may not be executed
            if (at == pc || at & 0xfff == 0) && !self.code_page(at) {
                if at == pc {
                    return Err(fetch_fault(pc, 0xC000_0005));
                }
                break;
            }
            let word = match mem::load32(at) {
                Ok(w) => w as u32,
                Err(f) if at == pc => return Err(fetch_fault(pc, f.code)),
                Err(_) => break,
            };
            let insn = decode::decode(word);
            at += 4;
            // a conditional branch does not end the block: a taken one just leaves it
            // (the B.cond keeps its slot and is stepped over)
            if let Some(last) = block.last_mut()
                && let Some(both) = decode::fuse(last, &insn)
            {
                *last = both;
            }
            block.push(insn);
            if matches!(
                insn.op,
                Op::B
                    | Op::Bl
                    | Op::Br
                    | Op::Blr
                    | Op::Svc
                    | Op::Brk
                    | Op::Undef
                    | Op::EndBlock
                    | Op::IcIvau
            ) {
                break;
            }
        }
        let block = Block {
            pc,
            insns: block.into(),
            runs: 0,
            code: 0,
        };
        let i = match self.free.pop() {
            Some(i) => {
                self.blocks[i as usize] = block;
                i
            }
            None => {
                self.blocks.push(block);
                self.blocks.len() as u32 - 1
            }
        };
        for page in pc >> 12..=(at - 1) >> 12 {
            self.on_page.entry(page).or_default().push(i);
        }
        self.map.insert(pc, i);
        Ok(i)
    }
}

const EXECUTABLE: u32 =
    PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;

/// May the page at `addr` be executed? VirtualQuery also measures how far its answer
/// holds, page by page: most of a millisecond inside a large program. The working set
/// answers for one page, which has to be in it.
fn executable(addr: u64) -> bool {
    if mem::load8(addr).is_err() {
        return false;
    }
    // SAFETY: both calls only fill the local they get.
    unsafe {
        let mut w: PSAPI_WORKING_SET_EX_INFORMATION = std::mem::zeroed();
        w.VirtualAddress = addr as _;
        let size = size_of_val(&w) as u32;
        let asked = K32QueryWorkingSetEx(GetCurrentProcess(), (&raw mut w).cast(), size);
        let flags = w.VirtualAttributes.Flags as u64;
        // bit 0: the page is there; bits 4..15: its protection
        if asked != 0 && flags & 1 != 0 {
            return (flags >> 4) as u32 & 0x7ff & EXECUTABLE != 0;
        }
        // trimmed again, or a kind the working set does not list
        let mut m: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
        VirtualQuery(addr as _, &mut m, size_of_val(&m)) != 0
            && m.State == MEM_COMMIT
            && m.Protect & EXECUTABLE != 0
    }
}

thread_local! {
    static CACHE: RefCell<Cache> =
        RefCell::new(Cache::new(std::env::var_os("WINLINUX_NO_JIT").is_none()));
}

fn faulted(f: mem::Fault, pc: u64) -> CpuStopReason {
    CpuStopReason::Fault {
        code: f.code,
        addr: f.addr,
        access: f.access,
        rip: pc,
    }
}

fn blocks(s: &mut State, cache: &mut Cache) -> CpuStopReason {
    loop {
        if s.kick.load(Ordering::SeqCst) {
            s.kick.store(false, Ordering::SeqCst);
            return CpuStopReason::Interrupted;
        }
        if CHANGES.load(Ordering::Acquire) != cache.changes {
            cache.catch_up();
        }
        let r = &mut s.regs;
        let at = r.pc;
        let i = match cache.find(at) {
            Ok(i) => i,
            Err(f) => return faulted(f, at),
        };
        let block = &mut cache.blocks[i as usize];
        if let Some(jit) = &mut cache.jit {
            if block.code == 0 && block.runs < jit::HOT {
                block.runs += 1;
            } else if block.code == 0 {
                match jit.compile(&block.insns, at) {
                    Some(code) => block.code = code,
                    None => {
                        cache.clear(); // the buffer is full: start over
                        continue;
                    }
                }
            }
            if block.code != 0 {
                match jit.run(r, &s.kick, cache.changes, at, block.code) {
                    Some(stop) => return stop,
                    None => continue,
                }
            }
        }
        if let Some(stop) = one_block(r, &block.insns, at) {
            return stop;
        }
    }
}

/// Runs the instructions from `at` and leaves `pc` at what comes next; a function of its own
/// so that the loop has the host's registers to itself.
#[inline(never)]
fn one_block(r: &mut Regs, block: &[Insn], mut at: u64) -> Option<CpuStopReason> {
    // a slot per guest word
    let mut insns = block.iter();
    while let Some(insn) = insns.next() {
        match exec::exec(r, insn, at) {
            Ok(exec::Step::Next) => at += 4,
            Ok(exec::Step::Skip) => {
                insns.next();
                at += 8;
            }
            Ok(exec::Step::Jump) => return None,
            Ok(exec::Step::End) => {
                at += 4;
                break;
            }
            Ok(exec::Step::Svc) => {
                r.pc = at + 4;
                r.orig_x0 = r.x[0];
                let mut args = [0; 6];
                args.copy_from_slice(&r.x[..6]);
                return Some(CpuStopReason::Syscall { nr: r.x[8], args });
            }
            Err(f) => {
                r.pc = at;

                return Some(faulted(f, at));
            }
        }
    }
    r.pc = at;
    None
}

/// Runs the thread until a system call, a fault or `interrupt`.
pub fn run(s: &mut State) -> CpuStopReason {
    crate::cpu::install_handler();
    let host = mxcsr_get();
    mxcsr_set(fp::mxcsr(s.regs.fpcr));
    s.running.store(true, Ordering::SeqCst);
    let stop = CACHE.with_borrow_mut(|cache| blocks(s, cache));
    s.running.store(false, Ordering::SeqCst);
    s.regs.fpsr |= fp::flags_of(mxcsr_get());
    mxcsr_set(host);
    stop
}

pub struct Arm64Backend;

impl CpuBackend for Arm64Backend {
    fn on_exec_mapping(
        &self,
        _mem: &GuestMemory,
        addr: u64,
        len: u64,
        _known: &[(u32, u32)],
    ) -> Result<(), String> {
        invalidate_pages(addr, len);
        Ok(())
    }

    fn on_code_invalidate(&self, addr: u64, len: u64) {
        invalidate_pages(addr, len);
    }

    fn run_thread(&self, ctx: &mut ThreadCtx) -> CpuStopReason {
        let s = ctx.a64.as_mut().expect("an arm64 thread");
        let stop = run(s);
        // what the syscall layer reads of any thread
        (ctx.regs.rsp, ctx.regs.rip) = (s.regs.sp(), s.regs.pc);
        stop
    }
}
