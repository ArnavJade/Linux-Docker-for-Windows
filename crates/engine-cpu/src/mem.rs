//! Guest virtual memory: Linux 4 KiB mmap/munmap/mprotect semantics on Windows.
//!
//! Guest and host share one address space. Guest mappings live inside Windows
//! *reservations*: one large arena (non-fixed mmaps, PIE images, stacks) plus
//! 64 KiB-granular reservations made on demand for MAP_FIXED / ET_EXEC addresses
//! outside it. Inside a reservation Windows commits, decommits and protects at
//! 4 KiB granularity, which gives Linux semantics for private mappings.
//! MAP_SHARED memory is a section view (`section.rs`), at any 4 KiB address: the pages
//! under it are cut out of their reservation (`cuts`) and given back when it goes. Without
//! an address it goes to its own window (SHARED_BASE), so the arena stays in one piece;
//! a fork child maps the same sections at the same addresses (see `frozen`).
//! Private mappings of large files of an image also show the file (`map_image`), until
//! somebody wants to write there (`own`): `views` can lie under parts of a private VMA.
use crate::section::{self, Object, View};
use engine_abi::errno::*;
use engine_abi::flags::*;
use std::any::Any;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use windows_sys::Win32::System::Memory::*;

mod advise;
mod jit;
mod remap;

pub const PAGE: u64 = 0x1000;
/// RLIMIT_AS / RLIMIT_DATA soft limits (rlimit.rs keeps them current; one guest process
/// per OS process). shortcut: totals are summed over the VMA map, only while a limit
/// is finite; upgrade to a running counter if limited processes get many VMAs.
pub static AS_LIMIT: AtomicU64 = AtomicU64::new(u64::MAX);
pub static DATA_LIMIT: AtomicU64 = AtomicU64::new(u64::MAX);
const GRAN: u64 = 0x10000;
/// A MAP_FIXED mapping from this size on need not be free on the host: see `ensure_most`.
const VAST: u64 = 1 << 40;
/// The same for the address range of a heap: see `ensure_free`.
const LARGE: u64 = 1 << 28;
// As on Linux: programs near 0x5555_5555_4000, all else as high as possible. AddressSanitizer and
// ThreadSanitizer (also `go build -race`) end or map over us if it is not so: the first takes 0x5000..
// or, before 2023, 0x6000.. for its heap, the second wants us in 0x5500..0x5680 and from 0x7a00 on.
// Windows puts its own things below 3 TiB and from 0x7df0_0000_0000 on.
const ARENA_BASE: u64 = 0x7a00_0000_0000;
/// Not 0x5555_5555_4000, where Wine's own loader may be.
const PROGRAMS: std::ops::Range<u64> = 0x5600_0000_0000..0x5601_0000_0000;
/// Largest heap (brk) growth; `map_near` keeps stubs out of this window.
pub const BRK_MAX: u64 = 1 << 30;
// 3 TiB of address space, reserved only (no cost until committed).
const ARENA_SIZE: u64 = 0x0300_0000_0000;
/// Mappings that do not fit into the arena go here; reserved when first asked for. MariaDB 11 takes
/// 8 TiB (innodb_buffer_pool_size_max), Scylla 32 TiB to cut 16 aligned ones out of them.
const HUGE: std::ops::Range<u64> = 0x1000_0000_0000..0x4000_0000_0000;
/// Not from 0x4000_0000_0000 on, where SQL Server puts a page of its own; not at 0x55.., where Wine is.
const SHARED_BASE: u64 = 0x4100_0000_0000;
const SHARED_SIZE: u64 = 0x0f00_0000_0000; // LMDB users map up to TiBs

pub fn page_down(x: u64) -> u64 {
    x & !(PAGE - 1)
}
pub fn page_up(x: u64) -> u64 {
    x.wrapping_add(PAGE - 1) & !(PAGE - 1)
}

/// `Vma::flags`.
pub const LOCKED: u32 = 1; // mlock
pub const SEALED: u32 = 2; // mseal
pub const WIPEONFORK: u32 = 4;
pub const DONTFORK: u32 = 8;
/// MADV_GUARD_INSTALL: not accessible, whatever `prot` says.
pub const GUARD: u32 = 16;
/// With GUARD: pages of a private file mapping behind the last one of its file, SIGBUS.
/// shortcut: /proc/PID/maps shows them as a mapping of their own.
pub const BEYOND: u32 = 64;
/// MAP_GROWSDOWN
pub const GROWSDOWN: u32 = 32;
/// Code of a file that is as in the file until it runs, see `patch_late`.
pub const LATER: u32 = 128;
/// Linux's stack_guard_gap, kept free below a mapping that grows down.
const GUARD_GAP: u64 = 256 * PAGE;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Vma {
    pub end: u64,
    pub prot: u32,
    pub name: String,
    /// Backed by a section view (MAP_SHARED), not private committed pages.
    pub shared: bool,
    /// File behind a private file mapping (MADV_DONTNEED re-reads it).
    pub backing: Option<Backing>,
    pub flags: u32,
    /// Id of the SysV segment (shmat), 0 = none.
    pub shm: i32,
    pub file: FileId,
}

/// The file that a mapping is of, for /proc/PID/maps; all 0 = none.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FileId {
    pub dev: u64,
    pub ino: u64,
    /// Of the first page.
    pub offset: u64,
}

impl FileId {
    fn skip(&mut self, bytes: u64) {
        if self.ino != 0 {
            self.offset += bytes;
        }
    }
}

impl Vma {
    /// The protection of its pages.
    fn page_prot(&self) -> u32 {
        if self.flags & GUARD != 0 {
            PROT_NONE
        } else {
            self.host_prot(self.prot)
        }
    }

    /// What pages with `prot` get: one that waits for its first run must fault then.
    fn host_prot(&self, prot: u32) -> u32 {
        match self.flags & LATER != 0 && prot & PROT_EXEC != 0 {
            true => prot & !PROT_EXEC | PROT_READ,
            false => prot,
        }
    }
}

/// Where a new mapping goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum At {
    Any,
    /// There if it is free, else anywhere.
    Hint(u64),
    /// MAP_32BIT
    /// Below 2 GiB, there if it is free (MAP_32BIT).
    Low(u64),
    /// MAP_FIXED
    Fixed(u64),
    /// MAP_FIXED_NOREPLACE
    NoReplace(u64),
}

/// An opaque file owner (engine-syscalls' open file) and the file offset of the
/// VMA start; `carve` keeps the offset right for split pieces.
#[derive(Clone)]
pub struct Backing {
    pub file: Arc<dyn Any + Send + Sync>,
    pub offset: u64,
}

impl PartialEq for Backing {
    fn eq(&self, o: &Self) -> bool {
        Arc::ptr_eq(&self.file, &o.file) && self.offset == o.offset
    }
}
impl Eq for Backing {}
impl std::fmt::Debug for Backing {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "Backing(+{:#x})", self.offset)
    }
}

pub fn win_prot(prot: u32) -> u32 {
    let (r, w, x) = (
        prot & PROT_READ != 0,
        prot & PROT_WRITE != 0,
        prot & PROT_EXEC != 0,
    );
    match (r || w || x, w, x) {
        (false, _, _) => PAGE_NOACCESS,
        (_, true, true) => PAGE_EXECUTE_READWRITE,
        (_, false, true) => PAGE_EXECUTE_READ,
        (_, true, false) => PAGE_READWRITE,
        (_, false, false) => PAGE_READONLY,
    }
}

/// Ranges `reserve_early` took for the GuestMemory made next.
static EARLY: Mutex<BTreeMap<u64, u64>> = Mutex::new(BTreeMap::new());

fn reserve(lo: u64, hi: u64) -> bool {
    section::reserve(lo, hi - lo).is_some()
}

/// Forked child, as early as possible: takes the parent's ranges outside the arena.
/// false = the host already has something of its own there (it places it at random).
pub fn reserve_early(ranges: &[(u64, u64)]) -> bool {
    let mut e = EARLY.lock().unwrap();
    ranges.iter().all(|&(lo, hi)| {
        let ok = reserve(lo, hi);
        if ok {
            e.insert(lo, hi);
        }
        ok
    })
}

struct Inner {
    vmas: BTreeMap<u64, Vma>,
    /// On-demand reservations outside the arena: start -> end (64 KiB aligned).
    extra: BTreeMap<u64, u64>,
    arena: (u64, u64),
    brk_base: u64,
    brk_cur: u64,
    /// Section views by base address: all of the shared VMAs, and parts of private ones
    /// that show an `Object::image`.
    views: BTreeMap<u64, View>,
    /// Addresses inside a reservation where one Windows allocation ends and the next
    /// starts: no VirtualAlloc or VirtualFree call may span them.
    cuts: BTreeSet<u64>,
    /// mlockall(MCL_FUTURE)
    lock_new: bool,
    /// `map_near` keeps away from what is near, see `keep_out`.
    keep_out: bool,
    /// Where `map_near` puts the next stubs, 0 = near the code; see `stubs_away`.
    away: u64,
    /// See `patch_late`.
    late: bool,
    /// Pages of code that the program writes itself: how often they changed (`jit.rs`).
    flips: BTreeMap<u64, u16>,
    /// Parts of large accessible private mappings that nobody has touched yet: start -> end.
    /// They are only reserved, since Windows counts committed memory whether used or not.
    untouched: BTreeMap<u64, u64>,
}

/// Private memory from this size on is committed when it is touched, `TOUCH` at a time.
/// Not less: Windows writes the record of a fault below the stack pointer, so no stack may
/// be such memory, nor Go's 64 MiB arenas, in which its small stacks are.
const LAZY: u64 = 128 << 20;
const TOUCH: u64 = 4 << 20;
/// What a jump with 32 bits reaches from anywhere in it.
const WINDOW: u64 = 1 << 31;
/// There was no memory for a page that was touched: the container is at its limit, or
/// Windows has no more. Linux's OOM killer would end the process, and so does `Process`.
pub static STARVED: AtomicBool = AtomicBool::new(false);

/// What fork has to know of the map.
pub struct Frozen {
    /// Base and current end of the heap.
    pub brk: (u64, u64),
    pub arena: u64,
    pub views: Vec<(u64, View)>,
    pub vmas: Vec<(u64, Vma)>,
    /// Accessible, but only reserved: such pages read as zeros and must not be read here.
    pub untouched: Vec<std::ops::Range<u64>>,
}

pub struct GuestMemory {
    inner: Mutex<Inner>,
}

impl Drop for GuestMemory {
    fn drop(&mut self) {
        let m = self.inner.get_mut().unwrap();
        let views = std::mem::take(&mut m.views);
        for (&base, v) in &views {
            v.clone().unmap(base);
            // SAFETY: the placeholder that the view leaves; no guest code runs any more.
            unsafe { VirtualFree(base as _, 0, MEM_RELEASE) };
        }
        let ours = |a: &u64| {
            (m.arena.0..m.arena.1).contains(a)
                || (m.extra.range(..=*a).next_back()).is_some_and(|(_, e)| e > a)
        };
        let starts = m.cuts.iter().chain([&m.arena.0]).chain(m.extra.keys());
        for base in starts.filter(|a| ours(a) && !views.contains_key(a)) {
            // SAFETY: releases an allocation of this GuestMemory; no guest code runs any more.
            unsafe { VirtualFree(*base as _, 0, MEM_RELEASE) };
        }
    }
}

impl Inner {
    /// Would adding `len` bytes (`data`: private writable) cross RLIMIT_AS / RLIMIT_DATA?
    fn over_limit(&self, len: u64, data: bool) -> bool {
        let (a, d) = (
            AS_LIMIT.load(Ordering::Relaxed),
            DATA_LIMIT.load(Ordering::Relaxed),
        );
        let sum = |f: &dyn Fn(&Vma) -> bool| {
            self.vmas
                .iter()
                .filter(|(_, v)| f(v))
                .map(|(&s, v)| v.end - s)
                .sum::<u64>()
        };
        (a != u64::MAX && sum(&|_| true).saturating_add(len) > a)
            || (data
                && d != u64::MAX
                && sum(&|v| !v.shared && v.prot & PROT_WRITE != 0 && v.name != "[stack]")
                    .saturating_add(len)
                    > d)
    }

    /// Splits VMAs so that `lo` and `hi` are boundaries.
    fn carve(&mut self, lo: u64, hi: u64) {
        for at in [lo, hi] {
            let hit = self
                .vmas
                .range(..at)
                .next_back()
                .map(|(&s, v)| (s, v.clone()));
            if let Some((s, v)) = hit
                && v.end > at
            {
                self.vmas.insert(
                    s,
                    Vma {
                        end: at,
                        ..v.clone()
                    },
                );
                let mut v = v;
                if let Some(b) = &mut v.backing {
                    b.offset += at - s;
                }
                v.file.skip(at - s);
                self.vmas.insert(at, v);
            }
        }
    }

    fn overlaps(&self, lo: u64, hi: u64) -> bool {
        self.vmas
            .range(..hi)
            .next_back()
            .is_some_and(|(_, v)| v.end > lo)
    }

    /// Calls `f(chunk_lo, chunk_hi)` for each part of [lo,hi) within one reservation; what is not
    /// reserved (`ensure_most`) is left out.
    fn chunks(
        &self,
        lo: u64,
        hi: u64,
        mut f: impl FnMut(u64, u64) -> Result<(), i32>,
    ) -> Result<(), i32> {
        let mut cur = lo;
        while cur < hi {
            let (rlo, rhi) = if cur >= self.arena.0 && cur < self.arena.1 {
                self.arena
            } else {
                match self.extra.range(..=cur).next_back() {
                    Some((&s, &e)) if e > cur => (s, e),
                    _ => {
                        let next = self.extra.range(cur..).next().map_or(hi, |(&s, _)| s);
                        cur = match cur < self.arena.0 {
                            true => next.min(self.arena.0),
                            false => next,
                        };
                        continue;
                    }
                }
            };
            let cut = self.cuts.range(cur + 1..).next().copied();
            let end = hi.min(rhi).min(cut.unwrap_or(hi));
            f(cur.max(rlo), end)?;
            cur = end;
        }
        Ok(())
    }

    /// Reserves any 64 KiB granules of [lo,hi) not yet reserved.
    fn ensure_reserved(&mut self, lo: u64, hi: u64) -> Result<(), i32> {
        let (mut at, b) = (lo & !(GRAN - 1), (hi + GRAN - 1) & !(GRAN - 1));
        // One call for each gap between what is ours (HotSpot asks for gigabytes).
        while at < b {
            if at >= self.arena.0 && at < self.arena.1 {
                at = self.arena.1;
                continue;
            }
            if let Some((_, &e)) = self.extra.range(..=at).next_back()
                && e > at
            {
                at = e;
                continue;
            }
            let mut end = self.extra.range(at..b).next().map_or(b, |(&s, _)| s);
            if at < self.arena.0 {
                end = end.min(self.arena.0);
            }
            if !reserve(at, end) {
                return Err(ENOMEM);
            }
            self.extra.insert(at, end);
            at = end;
        }
        Ok(())
    }

    /// The shadow memory of a sanitizer: terabytes at a fixed place, also where Windows has
    /// something. It is never touched there, as the memory that it would describe is not ours. So
    /// what cannot be had stays unreserved; `commit` reserves the pages that are used after all.
    /// shortcut: a program that does touch such a place meets the host's memory.
    fn ensure_most(&mut self, lo: u64, hi: u64) {
        if self.ensure_reserved(lo, hi).is_ok() {
            return;
        }
        let mut at = lo.max(4 * VAST); // Windows needs room for more below
        while at < hi {
            let end = (at + 1).next_multiple_of(VAST).min(hi);
            let _ = self.ensure_reserved(at, end);
            at = end;
        }
    }

    fn find_free_top_down(&self, len: u64) -> Option<u64> {
        let mut top = self.arena.1;
        for (&s, v) in self.vmas.range(self.arena.0..self.arena.1).rev() {
            if top >= v.end && top - v.end >= len {
                return Some(top - len);
            }
            let gap = if v.flags & GROWSDOWN != 0 {
                GUARD_GAP
            } else {
                0
            };
            top = top.min(s.saturating_sub(gap));
        }
        (top - self.arena.0 >= len).then(|| top - len)
    }

    /// [lo, hi) is not `untouched` any more.
    fn forget(&mut self, lo: u64, hi: u64) {
        let first = self
            .untouched
            .range(..lo)
            .next_back()
            .map_or(lo, |(&a, _)| a);
        let parts = self.untouched.range(first..hi).map(|(&a, &b)| (a, b));
        for (a, b) in parts.filter(|p| p.1 > lo).collect::<Vec<_>>() {
            self.untouched.remove(&a);
            if a < lo {
                self.untouched.insert(a, lo);
            }
            if b > hi {
                self.untouched.insert(hi, b);
            }
        }
    }

    /// The untouched parts of [lo, hi).
    fn untouched_in(&self, lo: u64, hi: u64) -> Vec<(u64, u64)> {
        let first = self
            .untouched
            .range(..lo)
            .next_back()
            .map_or(lo, |(&a, _)| a);
        (self.untouched.range(first..hi))
            .map(|(&a, &b)| (a.max(lo), b.min(hi)))
            .filter(|(a, b)| a < b)
            .collect()
    }

    /// Somebody touches [lo, hi): commits what is only reserved there, and a bit more.
    fn touch(&mut self, lo: u64, hi: u64) -> Result<(), i32> {
        if self.untouched.is_empty() || self.untouched_in(lo, hi).is_empty() {
            return Ok(());
        }
        let (lo, hi) = (lo & !(TOUCH - 1), hi.next_multiple_of(TOUCH));
        for (a, b) in self.untouched_in(lo, hi) {
            for (_, a, b, v) in self.pieces(a, b) {
                self.commit(a, b, v.prot)
                    .inspect_err(|_| STARVED.store(true, Ordering::Relaxed))?;
            }
        }
        Ok(())
    }

    /// `commit` for a mapping of the guest: of a large one only what is committed already.
    fn commit_lazily(&mut self, lo: u64, hi: u64, prot: u32) -> Result<(), i32> {
        // executable memory that is not writable is searched for system calls at once (`arm`)
        let search = prot & (PROT_EXEC | PROT_WRITE) == PROT_EXEC;
        if hi - lo < LAZY || search || !self.view_parts(lo, hi).is_empty() {
            return self.commit(lo, hi, prot);
        }
        let mut cur = lo;
        self.forget(lo, hi);
        let mut there = Vec::new();
        self.chunks(lo, hi, |a, b| {
            let mut cur = a;
            while cur < b {
                let (state, end) = region(cur);
                if state == MEM_COMMIT {
                    there.push((cur, end.min(b)));
                }
                cur = end;
            }
            Ok(())
        })?;
        for (a, b) in there {
            self.commit(a, b, prot)?;
            if cur < a {
                self.untouched.insert(cur, a);
            }
            cur = b;
        }
        if cur < hi {
            self.untouched.insert(cur, hi);
        }
        Ok(())
    }

    /// Pages for writing and running are not executable until they run (`jit.rs`).
    fn commit(&mut self, lo: u64, hi: u64, prot: u32) -> Result<(), i32> {
        self.ensure_reserved(lo, hi)?;
        self.forget(lo, hi);
        let host = match win_prot(prot) {
            PAGE_EXECUTE_READWRITE => PAGE_READWRITE,
            p => p,
        };
        self.chunks(lo, hi, |a, b| {
            if self.view_at(a).is_some() {
                // only to read and run: who wants to write has called `own`
                return match prot & PROT_WRITE {
                    0 => self.protect_views(a, b, prot),
                    _ => Ok(()),
                };
            }
            // SAFETY: [a,b) lies inside one of our reservations.
            let p = unsafe { VirtualAlloc(a as _, (b - a) as usize, MEM_COMMIT, host) };
            if p.is_null() { Err(ENOMEM) } else { Ok(()) }
        })
    }

    fn decommit(&mut self, lo: u64, hi: u64) -> Result<(), i32> {
        self.forget(lo, hi);
        self.chunks(lo, hi, |a, b| {
            // SAFETY: decommitting pages of our own reservation; uncommitted pages are ignored.
            unsafe { VirtualFree(a as _, (b - a) as usize, MEM_DECOMMIT) };
            Ok(())
        })
    }

    fn unmap(&mut self, lo: u64, hi: u64) -> Result<(), i32> {
        if !self.overlaps(lo, hi) {
            return Ok(());
        }
        self.carve(lo, hi);
        crate::cpu::take_ud2_sites(lo, hi);
        for page in self
            .flips
            .range(lo..hi)
            .map(|(&p, _)| p)
            .collect::<Vec<_>>()
        {
            self.flips.remove(&page);
        }
        self.split_view(lo);
        self.split_view(hi);
        let views: Vec<u64> = self.views.range(lo..hi).map(|(&b, _)| b).collect();
        for b in views {
            let mut v = self.views.remove(&b).unwrap();
            v.unmap(b);
            section::plain(b, b + v.size);
        }
        let keys: Vec<u64> = self.vmas.range(lo..hi).map(|(&k, _)| k).collect();
        for k in keys {
            let v = self.vmas.remove(&k).unwrap();
            if v.name == crate::cpu::STUB_VMA {
                crate::cpu::unregister_stub_range(k, v.end);
            }
            if !v.shared {
                self.decommit(k, v.end)?;
            }
        }
        Ok(())
    }

    fn sealed(&self, lo: u64, hi: u64) -> Result<(), i32> {
        let any = self.pieces(lo, hi).iter().any(|p| p.3.flags & SEALED != 0);
        if any { Err(EPERM) } else { Ok(()) }
    }

    /// Chooses the address for a new mapping of `len` bytes; what was at a fixed one is
    /// unmapped. The range is reserved.
    fn place(&mut self, at: At, len: u64, shared: bool) -> Result<u64, i32> {
        let start = match at {
            At::Fixed(a) | At::NoReplace(a) => {
                if a & (PAGE - 1) != 0 || a.checked_add(len).is_none_or(|e| e > (1 << 47)) {
                    return Err(EINVAL);
                }
                if self.overlaps(a, a + len) {
                    if at == At::NoReplace(a) {
                        return Err(EEXIST);
                    }
                    self.sealed(a, a + len)?;
                    self.unmap(a, a + len)?;
                }
                a
            }
            At::Low(a)
                if a.saturating_add(len) <= 0x8000_0000 && self.hint_free(page_down(a), len) =>
            {
                page_down(a)
            }
            At::Low(_) => {
                let mut a = 0x4000_0000;
                while a + len <= 0x8000_0000 {
                    if !self.overlaps(a, a + len) && self.ensure_reserved(a, a + len).is_ok() {
                        return Ok(a);
                    }
                    a += GRAN;
                }
                return Err(ENOMEM);
            }
            // Taken wherever it is free: a program that unmaps a range it hinted counts
            // on mappings without a hint staying out of it.
            At::Hint(a) if self.hint_free(page_down(a), len) => page_down(a),
            // Without the window (the host has something there) the arena will do.
            At::Any | At::Hint(_) => (shared && self.window())
                .then(|| self.find_free_shared(len))
                .flatten()
                .or_else(|| self.find_free_top_down(len))
                .or_else(|| self.find_free_huge(len))
                .ok_or(ENOMEM)?,
        };
        match at {
            At::Fixed(_) if !shared && len >= VAST => self.ensure_most(start, start + len),
            At::Fixed(_) if !shared && len >= LARGE => self.ensure_free(start, start + len),
            _ => self.ensure_reserved(start, start + len)?,
        }
        Ok(start)
    }

    /// The heap of a restored Java (CRaC) has to go where it was, and somewhere in those gigabytes
    /// Windows may have a few pages of its own. Reserves what is free; the rest cannot be used
    /// (`commit` fails there).
    fn ensure_free(&mut self, lo: u64, hi: u64) {
        if self.ensure_reserved(lo, hi).is_ok() {
            return;
        }
        let mut at = lo & !(GRAN - 1);
        while at < hi {
            let (state, end) = region(at);
            let end = (end & !(GRAN - 1)).min((hi + GRAN - 1) & !(GRAN - 1));
            if state == MEM_FREE && end > at {
                let _ = self.ensure_reserved(at, end);
            }
            at = end.max(at + GRAN);
        }
    }

    /// Nothing is at [a, a + len), ours or the host's; the range is then reserved.
    /// shortcut: a reservation outside the arena is never given back, so no more are made
    /// for hints after 256 (V8 hints at random); release the empty ones if that matters.
    fn hint_free(&mut self, a: u64, len: u64) -> bool {
        let Some(e) = a.checked_add(len).filter(|&e| a >= GRAN && e <= 1 << 47) else {
            return false;
        };
        let ours = a >= self.arena.0 && e <= self.arena.1;
        !self.overlaps(a, e)
            && (ours || self.extra.len() < 256)
            && self.ensure_reserved(a, e).is_ok()
    }

    fn window(&mut self) -> bool {
        self.ensure_reserved(SHARED_BASE, SHARED_BASE + SHARED_SIZE)
            .is_ok()
    }

    /// Makes unused, reserved [lo, hi) one placeholder.
    fn punch(&mut self, lo: u64, hi: u64) -> Result<(), i32> {
        let mut parts = 0;
        self.chunks(lo, hi, |a, b| {
            parts += 1;
            section::split(a, b).then_some(()).ok_or(ENOMEM)
        })?;
        if parts > 1 && !section::join(lo, hi) {
            return Err(ENOMEM);
        }
        let inner: Vec<u64> = self.cuts.range(lo..=hi).copied().collect();
        for c in inner {
            self.cuts.remove(&c);
        }
        self.cuts.extend([lo, hi]);
        Ok(())
    }

    /// Shows `obj` from `offset` on in unused, reserved [lo, hi).
    fn show(
        &mut self,
        lo: u64,
        hi: u64,
        prot: u32,
        obj: &Arc<Object>,
        offset: u64,
    ) -> Result<(), i32> {
        self.punch(lo, hi)?;
        let mut v = View {
            size: hi - lo,
            offset,
            obj: obj.clone(),
            mapped: 0,
        };
        let r = v.map(lo);
        self.views.insert(lo, v);
        r.and_then(|_| self.protect_views(lo, hi, prot))
            .inspect_err(|_| {
                let mut v = self.views.remove(&lo).unwrap();
                v.unmap(lo);
                section::plain(lo, hi);
            })
    }

    /// The parts of [lo, hi) with a view behind them: (from, to, base of the view).
    fn view_parts(&self, lo: u64, hi: u64) -> Vec<(u64, u64, u64)> {
        let first = self.views.range(..=lo).next_back().map_or(lo, |(&b, _)| b);
        self.views
            .range(first..hi)
            .map(|(&b, v)| (b.max(lo), (b + v.mapped).min(hi), b))
            .filter(|(a, b, _)| a < b)
            .collect()
    }

    fn view_at(&self, addr: u64) -> Option<(u64, &View)> {
        let (&b, v) = self.views.range(..=addr).next_back()?;
        (addr - b < v.size).then_some((b, v))
    }

    /// Fails with EACCES if a view in [lo, hi) can never have `prot`. A writable file gets
    /// the right to be executed here, when it is first asked for.
    /// shortcut: not a read-only one, whose code would run without being rewritten.
    fn allow(&mut self, lo: u64, hi: u64, prot: u32) -> Result<(), i32> {
        let first = self.view_at(lo).ok_or(EACCES)?.0;
        let views: Vec<u64> = self.views.range(first..hi).map(|(&b, _)| b).collect();
        for b in views {
            let v = self.views.get_mut(&b).unwrap();
            if v.obj.write && v.obj.ino != 0 && !v.obj.exec && prot & PROT_EXEC != 0 {
                v.obj = v.obj.with_exec().ok_or(EACCES)?;
                self.remap_view(b);
            } else if !v.obj.allows(prot) {
                return Err(EACCES);
            }
        }
        Ok(())
    }

    fn protect_views(&self, lo: u64, hi: u64, prot: u32) -> Result<(), i32> {
        for (a, b, _) in self.view_parts(lo, hi) {
            let mut old = 0;
            // SAFETY: pages of one of our section views.
            if unsafe { VirtualProtect(a as _, (b - a) as usize, win_prot(prot), &mut old) } == 0 {
                return Err(EACCES);
            }
        }
        Ok(())
    }

    /// Maps the view at `base` again, after its file or its bounds changed.
    fn remap_view(&mut self, base: u64) {
        let v = self.views.get_mut(&base).unwrap();
        v.unmap(base);
        // On an error nothing is mapped; `fault_in` tries again.
        let _ = v.map(base);
        let end = base + v.size;
        for (_, a, b, v) in self.pieces(base, end) {
            let _ = self.protect_views(a, b, v.page_prot());
        }
    }

    /// Makes `at` a border between two views.
    fn split_view(&mut self, at: u64) {
        let Some((base, _)) = self.view_at(at).filter(|v| v.0 < at) else {
            return;
        };
        let v = self.views.get_mut(&base).unwrap();
        v.unmap(base);
        section::split(base, at);
        let upper = View {
            size: base + v.size - at,
            offset: v.offset + (at - base),
            ..v.clone()
        };
        v.size = at - base;
        self.views.insert(at, upper);
        self.cuts.insert(at);
        self.remap_view(base);
        self.remap_view(at);
    }

    /// See `GuestMemory::map_at`.
    fn map_at(&mut self, at: At, len: u64, prot: u32, name: &str) -> Result<u64, i32> {
        let len = page_up(len);
        if len == 0 || len > (1 << 46) {
            return Err(if len == 0 { EINVAL } else { ENOMEM });
        }
        // shortcut: a MAP_FIXED replace is not counted (it only shrinks or keeps the total).
        if !matches!(at, At::Fixed(a) if self.overlaps(a, a.saturating_add(len)))
            && self.over_limit(len, prot & PROT_WRITE != 0)
        {
            return Err(ENOMEM);
        }
        let start = self.place(at, len, false)?;
        if prot != PROT_NONE {
            self.commit_lazily(start, start + len, prot)?;
        }
        self.insert(
            start,
            Vma {
                end: start + len,
                prot,
                name: name.to_string(),
                ..Default::default()
            },
        );
        Ok(start)
    }

    /// Private [lo, hi) will be written to: what it shows of an image becomes memory of our own.
    fn own(&mut self, lo: u64, hi: u64) -> Result<(), i32> {
        if self.view_parts(lo, hi).is_empty() {
            return Ok(());
        }
        self.split_view(lo);
        self.split_view(hi);
        let views: Vec<u64> = self.views.range(lo..hi).map(|(&b, _)| b).collect();
        for a in views {
            let b = a + self.views[&a].size;
            self.protect_views(a, b, PROT_READ)?;
            // SAFETY: a mapped view, readable now, and the lock keeps it.
            let bytes = unsafe { std::slice::from_raw_parts(a as *const u8, (b - a) as usize) };
            let bytes = bytes.to_vec();
            let mut v = self.views.remove(&a).unwrap();
            v.unmap(a);
            section::plain(a, b);
            if let Err(e) = self.commit(a, b, PROT_READ | PROT_WRITE) {
                let _ = self.show(a, b, PROT_READ, &v.obj, v.offset);
                return Err(e);
            }
            // SAFETY: just committed for writing, under the lock.
            unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), a as *mut u8, bytes.len()) };
            for (_, a, b, v) in self.pieces(a, b) {
                match v.page_prot() {
                    PROT_NONE => self.noaccess(a, b)?,
                    p => self.commit(a, b, p)?,
                }
            }
        }
        Ok(())
    }

    fn find_free_shared(&self, len: u64) -> Option<u64> {
        self.find_free_in(SHARED_BASE..SHARED_BASE + SHARED_SIZE, len)
    }

    fn find_free_huge(&self, len: u64) -> Option<u64> {
        self.find_free_in(HUGE, len)
    }

    /// The lowest free place.
    fn find_free_in(&self, r: std::ops::Range<u64>, len: u64) -> Option<u64> {
        let mut cur = r.start;
        for (&s, v) in self.vmas.range(r.clone()) {
            if s >= cur + len {
                break;
            }
            cur = (v.end + GRAN - 1) & !(GRAN - 1);
        }
        (cur + len <= r.end).then_some(cur)
    }

    fn insert(&mut self, start: u64, mut v: Vma) {
        if self.lock_new && v.name != crate::cpu::STUB_VMA {
            v.flags |= LOCKED;
        }
        self.vmas.insert(start, v);
    }
}

impl GuestMemory {
    pub fn new() -> Result<GuestMemory, String> {
        let a = section::reserve(ARENA_BASE, ARENA_SIZE)
            .or_else(|| section::reserve(0, ARENA_SIZE))
            .ok_or("cannot reserve guest arena")?;
        Ok(GuestMemory {
            inner: Mutex::new(Inner {
                vmas: BTreeMap::new(),
                extra: std::mem::take(&mut *EARLY.lock().unwrap()),
                arena: (a, a + ARENA_SIZE),
                brk_base: 0,
                brk_cur: 0,
                views: BTreeMap::new(),
                cuts: BTreeSet::new(),
                lock_new: false,
                keep_out: false,
                away: 0,
                late: false,
                flips: BTreeMap::new(),
                untouched: BTreeMap::new(),
            }),
        })
    }

    /// Reserved ranges outside the arena and the window, neighbours merged.
    pub fn outside(&self) -> Vec<(u64, u64)> {
        let mut v: Vec<(u64, u64)> = Vec::new();
        let m = self.inner.lock().unwrap();
        let in_window = |a: u64| (SHARED_BASE..SHARED_BASE + SHARED_SIZE).contains(&a);
        for (&s, &e) in m.extra.iter().filter(|(s, _)| !in_window(**s)) {
            match v.last_mut() {
                Some(l) if l.1 == s => l.1 = e,
                _ => v.push((s, e)),
            }
        }
        v
    }

    /// mmap(MAP_SHARED): shows `len` bytes of `obj` from byte `offset` (page multiple) on.
    pub fn map_shared(
        &self,
        at: At,
        len: u64,
        prot: u32,
        obj: &Arc<Object>,
        offset: u64,
        name: &str,
    ) -> Result<u64, i32> {
        let len = page_up(len);
        if len == 0 || len > (1 << 46) {
            return Err(ENOMEM);
        }
        if !obj.allows(prot) {
            return Err(EACCES);
        }
        let mut m = self.inner.lock().unwrap();
        if m.over_limit(len, false) {
            return Err(ENOMEM);
        }
        let start = m.place(at, len, true)?;
        m.show(start, start + len, prot, obj, offset)?;
        m.insert(
            start,
            Vma {
                end: start + len,
                prot,
                name: name.to_string(),
                shared: true,
                ..Default::default()
            },
        );
        Ok(start)
    }

    /// Private memory for writing, as from `map_at`, but `shown` (ascending parts of it, from
    /// its start on) shows the file `obj` from `offset` on.
    pub fn map_image(
        &self,
        at: At,
        len: u64,
        name: &str,
        obj: &Arc<Object>,
        offset: u64,
        shown: &[(u64, u64)],
    ) -> Result<u64, i32> {
        let mut m = self.inner.lock().unwrap();
        let start = m.map_at(at, len, PROT_NONE, name)?;
        let rw = PROT_READ | PROT_WRITE;
        let mut cur = start;
        let mut show = || {
            for &(a, b) in shown {
                m.show(start + a, start + b, PROT_READ, obj, offset + a)?;
                m.commit(cur, start + a, rw)?;
                cur = start + b;
            }
            m.commit(cur, start + page_up(len), rw)?;
            m.vmas.get_mut(&start).ok_or(ENOMEM)?.prot = rw;
            Ok(start)
        };
        let r = show();
        r.inspect_err(|_| {
            let _ = m.unmap(start, start + page_up(len));
        })
    }

    /// A fault at `addr` (`need`: PROT_* bits, one of which allows the access) in a shared
    /// mapping: Some(true) = the page is usable now (its file has grown, or its view was
    /// away for a moment), Some(false) = past the end of the file (SIGBUS), None for any
    /// other fault. Also in private code that the instruction at `rip` runs or changes.
    /// The same for private memory that was `untouched`.
    /// shortcut: only guest instructions get here; a syscall buffer in such a page of a
    /// shared mapping is EFAULT until the guest has touched it.
    pub fn fault_in(&self, addr: u64, need: u32, rip: u64) -> Option<bool> {
        let mut m = self.inner.lock().unwrap();
        let (_, v) = m.vmas.range(..=addr).next_back()?;
        if v.end > addr && v.flags & LATER != 0 && need == PROT_EXEC {
            return Some(false);
        }
        if !v.shared {
            if v.end > addr && v.flags & BEYOND != 0 && v.prot & need != 0 {
                return Some(false);
            }
            let may = v.end > addr && v.page_prot() & need != 0;
            if may && m.touch(addr, addr + 1).is_err() {
                return None;
            }
            // just touched, or `own` had it away for a moment
            let there = may && allows(addr, need);
            return (there || m.turn(addr, need, rip)).then_some(true);
        }
        let prot = v.page_prot();
        if addr >= v.end || !v.shared || prot & need == 0 {
            return None;
        }
        let page = page_down(addr);
        let (base, view) = m.view_at(addr)?;
        if view.offset + (page - base) >= view.obj.len() {
            return Some(false);
        }
        if page - base >= view.mapped || !readable(page) && prot & PROT_READ != 0 {
            m.remap_view(base);
        }
        let there = m.view_at(addr).is_some_and(|(b, v)| page - b < v.mapped);
        Some(there && m.protect_views(page, page + PAGE, prot).is_ok())
    }

    /// Runs `f` while no view of the file `ino` is mapped: Windows does not shorten a file
    /// that has one. Other threads that touch the pages wait in `fault_in`.
    pub fn without_views<R>(&self, ino: u64, f: impl FnOnce() -> R) -> R {
        let mut m = self.inner.lock().unwrap();
        let mine: Vec<u64> = m
            .views
            .iter()
            .filter(|(_, v)| v.obj.ino == ino)
            .map(|(&b, _)| b)
            .collect();
        for b in &mine {
            m.views.get_mut(b).unwrap().unmap(*b);
        }
        let r = f();
        for b in mine {
            m.remap_view(b);
        }
        r
    }

    /// Fork child: shows what the parent has at `base` (the VMAs follow with `restore_vma`).
    pub fn restore_view(&self, base: u64, v: &View) -> Result<(), i32> {
        let mut m = self.inner.lock().unwrap();
        if (SHARED_BASE..SHARED_BASE + SHARED_SIZE).contains(&base) {
            m.window();
        }
        m.ensure_reserved(base, base + v.size)?;
        m.show(base, base + v.size, PROT_NONE, &v.obj, v.offset)
    }

    /// Fork child: a shared VMA over the views made before.
    pub fn restore_vma(&self, start: u64, v: Vma) -> Result<(), i32> {
        let mut m = self.inner.lock().unwrap();
        m.protect_views(start, v.end, v.page_prot())?;
        m.vmas.insert(start, v);
        Ok(())
    }

    /// fork: runs `f` on the map while it is frozen, so another thread's munmap/mprotect cannot pull pages from under the copy.
    /// `f` must not call back into this GuestMemory (the lock is not reentrant).
    pub fn frozen<R>(&self, f: impl FnOnce(Frozen) -> R) -> R {
        let m = self.inner.lock().unwrap();
        f(Frozen {
            brk: (m.brk_base, m.brk_cur),
            arena: m.arena.0,
            views: m.views.iter().map(|(&b, v)| (b, v.clone())).collect(),
            vmas: m.vmas.iter().map(|(&s, v)| (s, v.clone())).collect(),
            untouched: m.untouched.iter().map(|(&a, &b)| a..b).collect(),
        })
    }

    pub fn arena(&self) -> (u64, u64) {
        self.inner.lock().unwrap().arena
    }

    /// `map_at` for a hint, or an exact address when `fixed` or `noreplace`.
    pub fn map(
        &self,
        addr: u64,
        len: u64,
        prot: u32,
        fixed: bool,
        noreplace: bool,
        name: &str,
    ) -> Result<u64, i32> {
        let at = match (fixed, noreplace) {
            (_, true) => At::NoReplace(addr),
            (true, _) => At::Fixed(addr),
            _ => At::Hint(addr),
        };
        self.map_at(at, len, prot, name)
    }

    /// mmap for anonymous private memory. Returns zeroed pages.
    pub fn map_at(&self, at: At, len: u64, prot: u32, name: &str) -> Result<u64, i32> {
        self.inner.lock().unwrap().map_at(at, len, prot, name)
    }

    /// The mapping at `start` was made with MAP_GROWSDOWN.
    pub fn grows_down(&self, start: u64) {
        if let Some(v) = self.inner.lock().unwrap().vmas.get_mut(&start) {
            v.flags |= GROWSDOWN;
        }
    }

    /// A fault at `addr` below a MAP_GROWSDOWN mapping: it grows down to there, unless an
    /// accessible mapping is closer than `GUARD_GAP` or it would pass `limit` (RLIMIT_STACK).
    /// shortcut: only guest instructions grow it; a system call buffer there is EFAULT.
    pub fn grow_down(&self, addr: u64, limit: u64) -> bool {
        let page = page_down(addr);
        let mut m = self.inner.lock().unwrap();
        if page == 0 || m.overlaps(page, page + PAGE) {
            return false;
        }
        let Some((&start, v)) = m.vmas.range(addr..).next() else {
            return false;
        };
        let v = v.clone();
        if v.flags & GROWSDOWN == 0 || v.prot == PROT_NONE {
            return false;
        }
        // a mapping that grew in steps may be several VMAs after mprotect
        let mut end = v.end;
        while let Some(u) = m.vmas.get(&end).filter(|u| u.flags & GROWSDOWN != 0) {
            end = u.end;
        }
        let near = m.vmas.range(..page).next_back().is_some_and(|(_, p)| {
            p.flags & GROWSDOWN == 0 && p.page_prot() != PROT_NONE && page < p.end + GUARD_GAP
        });
        if near
            || end - page > limit
            || m.over_limit(start - page, v.prot & PROT_WRITE != 0)
            || m.ensure_reserved(page, start).is_err()
            || m.commit(page, start, v.prot).is_err()
        {
            return false;
        }
        let up = m.vmas.remove(&start).unwrap();
        m.insert(page, up);
        true
    }

    /// Where a program of `len` bytes can go, with room for its heap behind it.
    pub fn place_program(&self, len: u64) -> Result<u64, i32> {
        let mut m = self.inner.lock().unwrap();
        let (mut cur, end) = match m.ensure_reserved(PROGRAMS.start, PROGRAMS.end) {
            Ok(()) => (PROGRAMS.start, PROGRAMS.end),
            Err(_) => m.arena, // the host has something there
        };
        for (&s, v) in m.vmas.range(cur..end) {
            if s >= cur + len {
                break;
            }
            cur = cur.max(v.end);
        }
        (cur + len <= end).then_some(cur).ok_or(ENOMEM)
    }

    /// Maps `len` bytes as close as possible to [lo, hi) (within ~1 GiB), e.g. for
    /// syscall stubs that must be reachable with a rel32 jump.
    ///
    /// After `keep_out` at the top of the 2 GiB window that `lo` is in, if there is room.
    pub fn map_near(&self, lo: u64, hi: u64, len: u64, prot: u32, name: &str) -> Result<u64, i32> {
        let len = page_up(len);
        let up = (hi + GRAN - 1) & !(GRAN - 1);
        let down = lo.saturating_sub(len) & !(GRAN - 1);
        // Keep out of the heap's growth window (brk allows base + 1 GiB): stubs placed
        // right above the break made brk growth fail (F48).
        let heap = self.brk_state().0;
        let in_heap = |c: u64| heap != 0 && c < heap + BRK_MAX && c + len > heap;
        if self.inner.lock().unwrap().keep_out {
            let top = (lo | (WINDOW - 1)) + 1;
            let mut at = top.saturating_sub(len) & !(GRAN - 1);
            while at >= up {
                if let Ok(a) = self.map(at, len, prot, false, true, name) {
                    return Ok(a);
                }
                at -= GRAN;
            }
        }
        let mut away = self.inner.lock().unwrap().away;
        while away != 0 && away + len < lo + WINDOW - GRAN {
            let got = self.map(away, len, prot, false, true, name);
            away = (away + len).next_multiple_of(GRAN);
            if let Ok(a) = got {
                self.inner.lock().unwrap().away = away;
                return Ok(a);
            }
        }
        for i in 0..(1u64 << 14) {
            for cand in [up.wrapping_add(i * GRAN), down.wrapping_sub(i * GRAN)] {
                if cand == 0 || cand.saturating_add(len) >= (1 << 47) || in_heap(cand) {
                    continue;
                }
                if let Ok(a) = self.map(cand, len, prot, false, true, name) {
                    return Ok(a);
                }
            }
        }
        Err(ENOMEM)
    }

    pub fn unmap(&self, addr: u64, len: u64) -> Result<(), i32> {
        if addr & (PAGE - 1) != 0 || len == 0 {
            return Err(EINVAL);
        }
        let hi = addr.checked_add(page_up(len)).filter(|e| *e <= 1 << 47);
        let hi = hi.ok_or(EINVAL)?;
        let mut m = self.inner.lock().unwrap();
        m.sealed(addr, hi)?;
        m.unmap(addr, hi)
    }

    /// exec: unmaps everything, sealed or not.
    pub fn clear(&self) {
        let mut m = self.inner.lock().unwrap();
        (m.lock_new, m.keep_out, m.late) = (false, false, false);
        (m.brk_base, m.brk_cur, m.away) = (0, 0, 0); // `map_near` keeps away from the heap
        let _ = m.unmap(0, 1 << 47);
    }

    /// mprotect: changes one VMA after the other, up to the first hole (ENOMEM) or the
    /// first mapping that does not allow `prot` (EACCES), as Linux does.
    pub fn protect(&self, addr: u64, len: u64, prot: u32) -> Result<(), i32> {
        if addr & (PAGE - 1) != 0 {
            return Err(EINVAL);
        }
        let hi = addr.checked_add(page_up(len)).ok_or(ENOMEM)?;
        Self::protect_in(&mut self.inner.lock().unwrap(), addr, hi, prot)
    }

    fn protect_in(m: &mut Inner, addr: u64, hi: u64, prot: u32) -> Result<(), i32> {
        m.sealed(addr, hi)?;
        let mut cur = addr;
        while cur < hi {
            let v = m.vmas.range(..=cur).next_back();
            let end = v.map(|(_, v)| v.end).filter(|e| *e > cur).ok_or(ENOMEM)?;
            let end = end.min(hi);
            m.carve(cur, end);
            let v = m.vmas[&cur].clone();
            // Windows state first, then the VMA (D-G9).
            if v.shared {
                m.allow(cur, end, prot)?;
                m.protect_views(cur, end, prot)?;
            } else if v.flags & GUARD != 0 {
                // stays out of reach until MADV_GUARD_REMOVE
            } else if prot == PROT_NONE {
                m.noaccess(cur, end)?;
            } else {
                if prot & PROT_WRITE != 0 {
                    m.own(cur, end)?;
                }
                let own = v.name.is_empty() && v.prot & PROT_READ != 0;
                if own && prot & PROT_WRITE != 0 {
                    Inner::unpatch(cur, end);
                }
                m.commit_lazily(cur, end, v.host_prot(prot))?;
                if own && prot & (PROT_EXEC | PROT_WRITE) == PROT_EXEC {
                    m.arm(cur, end);
                }
            }
            m.vmas.get_mut(&cur).unwrap().prot = prot;
            if prot & PROT_EXEC != 0 && v.name == crate::cpu::STUB_VMA {
                crate::cpu::register_stub_range(cur, end);
            }
            cur = end;
        }
        Ok(())
    }

    /// Where the program for Windows starts that was copied into the anonymous memory of `addr`.
    pub fn windows_program(&self, addr: u64) -> Option<u64> {
        let m = self.inner.lock().unwrap();
        let (&s, v) = m.vmas.range(..=addr).next_back()?;
        let anon = addr < v.end && !v.shared && v.name.is_empty();
        anon.then(|| m.anon_program(s, is_windows_program))?
    }

    /// The program divides up its memory by itself (a kernel of Windows as a library, in SQL
    /// Server): it maps with MAP_FIXED where it knows of nothing, also over our stubs behind a
    /// DLL. It gives each of its processes 2 GiB, which it fills from the bottom.
    pub fn keep_out(&self) {
        self.inner.lock().unwrap().keep_out = true;
    }

    /// The program puts files at places that it knows from before, one after the other (CRaC
    /// restores a process): where nothing is yet something will be. Stubs go behind the arena.
    pub fn stubs_away(&self) {
        let mut m = self.inner.lock().unwrap();
        if m.away == 0 {
            m.away = m.arena.1;
        }
    }

    /// The program may read code instead of running it: Valgrind maps programs and libraries
    /// itself and translates what it finds there, which must not be our changes. Or it moves the
    /// code before it runs (CRaC), and our jumps are relative. So files that are mapped from now on
    /// are changed when they first run.
    pub fn patch_late(&self) {
        self.inner.lock().unwrap().late = true;
    }

    pub fn patches_late(&self) -> bool {
        self.inner.lock().unwrap().late
    }

    /// [lo, hi) waits for its first run, or no longer. To be said before it gets PROT_EXEC.
    pub fn set_later(&self, lo: u64, hi: u64, on: bool) {
        Self::set_later_in(&mut self.inner.lock().unwrap(), lo, hi, on);
    }

    fn set_later_in(m: &mut Inner, lo: u64, hi: u64, on: bool) {
        m.carve(lo, hi);
        for (_, v) in m.vmas.range_mut(lo..hi) {
            v.flags = v.flags & !LATER | if on { LATER } else { 0 };
        }
    }

    /// [lo, hi) has its changes and gets `prot`. At one blow: a thread that comes to the same code
    /// in between would find neither the flag nor PROT_EXEC, and die.
    pub fn run_now(&self, lo: u64, hi: u64, prot: u32) -> Result<(), i32> {
        let mut m = self.inner.lock().unwrap();
        Self::set_later_in(&mut m, lo, hi, false);
        Self::protect_in(&mut m, lo, hi, prot)
    }

    /// The highest 64 KiB in `r` that Windows does not use: those taken before if there are any,
    /// so that the answer stays the same, also in a child.
    pub fn granule_in(&self, r: std::ops::Range<u64>) -> Option<u64> {
        let mut m = self.inner.lock().unwrap();
        if let Some((_, &end)) = m.extra.range(r.clone()).next_back() {
            return Some(end.min(r.end) - GRAN);
        }
        let mut at = r.end;
        while at > r.start {
            at -= GRAN;
            if m.ensure_reserved(at, at + GRAN).is_ok() {
                return Some(at);
            }
        }
        None
    }

    /// Parts of [addr, addr+len) that mprotect(PROT_EXEC) must scan for syscalls
    /// (D-G4): private pieces that are not executable yet and hold loaded code, i.e.
    /// file or ELF-image mappings, or anonymous memory whose region starts with an ELF
    /// or Windows header (UPX-style unpackers, read()-into-memory loaders, SQL Server's DLLs). JIT memory, stacks,
    /// the heap and shared views are never scanned, and executable pieces are left
    /// alone so no thread loses X under its feet (D-G5).
    pub fn exec_sweep_ranges(&self, addr: u64, len: u64) -> Vec<(u64, u64)> {
        let m = self.inner.lock().unwrap();
        let mut out: Vec<(u64, u64)> = Vec::new();
        for (s, a, b, v) in m.pieces(addr, addr.saturating_add(len)) {
            if v.shared || v.prot & PROT_EXEC != 0 {
                continue;
            }
            let file = v.backing.is_some() || v.name.starts_with('/');
            if !file && !(v.name.is_empty() && m.anon_program(s, is_program).is_some()) {
                continue;
            }
            match out.last_mut() {
                Some(r) if r.1 == a => r.1 = b,
                _ => out.push((a, b)),
            }
        }
        out
    }

    /// True if every byte of [addr, addr+len) is mapped with at least `prot`.
    pub fn check(&self, addr: u64, len: u64, prot: u32) -> bool {
        let Some(hi) = addr.checked_add(len) else {
            return false;
        };
        if len == 0 {
            return true;
        }
        let mut m = self.inner.lock().unwrap();
        let mut cur = addr;
        while cur < hi {
            match m.vmas.range(..=cur).next_back() {
                Some((_, v))
                    if v.end > cur
                        && v.page_prot() & prot == prot
                        && v.page_prot() != PROT_NONE =>
                {
                    let end = v.end;
                    if prot & PROT_WRITE != 0 && v.prot & PROT_EXEC != 0 && !v.shared {
                        m.writable(cur, end.min(hi));
                    }
                    cur = end;
                }
                _ => return false,
            }
        }
        m.touch(addr, hi).is_ok()
    }

    /// What `addr` shows if it is MAP_SHARED memory, and the offset in it: the same for the
    /// same place in every process.
    pub fn shared_at(&self, addr: u64) -> Option<(Arc<Object>, u64)> {
        let m = self.inner.lock().unwrap();
        let (base, v) = m.view_at(addr).filter(|(_, v)| !v.obj.image)?;
        Some((v.obj.clone(), v.offset + (addr - base)))
    }

    /// remap_file_pages(2): shared file memory at `addr` shows its file from `offset` on.
    pub fn show_other(&self, addr: u64, len: u64, offset: u64) -> Result<(), i32> {
        let (start, v) = self.vma_at(addr).ok_or(EINVAL)?;
        let obj = {
            let m = self.inner.lock().unwrap();
            let view = m.view_at(addr).filter(|(_, w)| !w.obj.image);
            view.ok_or(EINVAL)?.1.obj.clone()
        };
        let end = addr.checked_add(len).ok_or(EINVAL)?;
        if len == 0 || !v.shared || v.shm != 0 || start > addr || end > v.end {
            return Err(EINVAL); // shortcut: Linux takes neighbours of the same file, too
        }
        self.map_shared(At::Fixed(addr), len, v.prot, &obj, offset, &v.name)?;
        self.set_file(addr, end, FileId { offset, ..v.file });
        Ok(())
    }

    pub fn vma_at(&self, addr: u64) -> Option<(u64, Vma)> {
        let m = self.inner.lock().unwrap();
        m.vmas
            .range(..=addr)
            .next_back()
            .filter(|(_, v)| v.end > addr)
            .map(|(&s, v)| (s, v.clone()))
    }

    pub fn vmas(&self) -> Vec<(u64, Vma)> {
        self.inner
            .lock()
            .unwrap()
            .vmas
            .iter()
            .map(|(&s, v)| (s, v.clone()))
            .collect()
    }

    /// Is file `ino` mapped shared through a descriptor that may write (F_SEAL_WRITE)?
    pub fn writable_view_of(&self, ino: u64) -> bool {
        let m = self.inner.lock().unwrap();
        m.views.values().any(|v| v.obj.ino == ino && v.obj.write)
    }

    /// (brk base, current break) for fork snapshots.
    pub fn brk_state(&self) -> (u64, u64) {
        let m = self.inner.lock().unwrap();
        (m.brk_base, m.brk_cur)
    }

    pub fn set_brk_state(&self, base: u64, cur: u64) {
        let mut m = self.inner.lock().unwrap();
        (m.brk_base, m.brk_cur) = (base, cur);
    }

    pub fn set_brk_base(&self, base: u64) {
        let mut m = self.inner.lock().unwrap();
        (m.brk_base, m.brk_cur) = (base, base);
    }

    /// brk(2): returns the new (or unchanged, on failure) break.
    pub fn brk(&self, new: u64) -> u64 {
        let (base, cur) = {
            let m = self.inner.lock().unwrap();
            (m.brk_base, m.brk_cur)
        };
        if new < base || new > base + BRK_MAX {
            return cur;
        }
        let (old_top, new_top) = (page_up(cur), page_up(new));
        let ok = if new_top > old_top {
            self.map(
                old_top,
                new_top - old_top,
                PROT_READ | PROT_WRITE,
                false,
                true,
                "[heap]",
            )
            .is_ok()
        } else {
            new_top == old_top || self.unmap(new_top, old_top - new_top).is_ok()
        };
        let mut m = self.inner.lock().unwrap();
        if ok {
            m.brk_cur = new;
        }
        m.brk_cur
    }

    /// The mapping at `start`, or its part up to `end`, is of this file.
    pub fn set_file(&self, start: u64, end: u64, file: FileId) {
        let mut m = self.inner.lock().unwrap();
        m.carve(start, end);
        if let Some(v) = m.vmas.get_mut(&start) {
            v.file = file;
        }
    }

    /// Records the file behind the private file mapping that starts at `start`.
    pub fn set_backing(&self, start: u64, backing: Backing) {
        if let Some(v) = self.inner.lock().unwrap().vmas.get_mut(&start) {
            v.backing = Some(backing);
        }
    }

    /// [lo, hi) of a private file mapping is `BEYOND` its file, or (`!on`) no longer: it is
    /// then empty memory for writing.
    pub fn beyond(&self, lo: u64, hi: u64, on: bool) -> Result<(), i32> {
        let mut m = self.inner.lock().unwrap();
        m.carve(lo, hi);
        let v = m.vmas.get_mut(&lo).ok_or(ENOMEM)?;
        if on {
            v.flags |= GUARD | BEYOND;
            return m.decommit(lo, hi);
        }
        v.flags &= !(GUARD | BEYOND);
        v.prot = PROT_READ | PROT_WRITE;
        m.commit(lo, hi, PROT_READ | PROT_WRITE)
    }

    /// True if every byte of [addr, addr+len) is inside some VMA (any protection).
    pub fn check_mapped(&self, addr: u64, len: u64) -> bool {
        self.inner.lock().unwrap().covered(addr, addr + len)
    }
}

/// Do the host's rights for the page of `addr` allow one of `need`?
fn allows(addr: u64, need: u32) -> bool {
    let has = jit::host_prot(page_down(addr));
    let writes = PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
    need & PROT_READ != 0 && has & (PAGE_NOACCESS | PAGE_GUARD) == 0 && has != 0
        || need & PROT_WRITE != 0 && has & writes != 0
        || need & PROT_EXEC != 0 && has & 0xf0 != 0
}

/// Does this page start a program for Windows?
fn is_windows_program(page: &[u8]) -> bool {
    let pe = || {
        let at = u32::from_le_bytes(page[0x3C..0x40].try_into().unwrap()) as usize;
        page.get(at..).is_some_and(|b| b.starts_with(b"PE\0\0"))
    };
    page.starts_with(b"MZ") && pe()
}

fn is_program(page: &[u8]) -> bool {
    page.starts_with(b"\x7fELF") || is_windows_program(page)
}

/// Can the host read this page?
fn readable(page: u64) -> bool {
    let mut byte = 0u8;
    // SAFETY: one byte into a local; a fault makes it say no.
    unsafe { crate::cpu::copy_guest(&mut byte, page as *const u8, 1) }
}

/// State of the page at `addr` and where the run of pages like it ends.
fn region(addr: u64) -> (u32, u64) {
    // SAFETY: plain integers; the call fills them in for an address of ours.
    let mbi = unsafe {
        let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
        VirtualQuery(addr as _, &mut mbi, size_of::<MEMORY_BASIC_INFORMATION>());
        mbi
    };
    let end = mbi.BaseAddress as u64 + mbi.RegionSize as u64;
    (mbi.State, end.max(addr + PAGE))
}

impl Inner {
    /// Makes the committed pages of private [lo, hi) PAGE_NOACCESS (reserved ones stay).
    fn noaccess(&mut self, lo: u64, hi: u64) -> Result<(), i32> {
        self.forget(lo, hi);
        self.chunks(lo, hi, |a, b| {
            let mut cur = a;
            while cur < b {
                let (state, end) = region(cur);
                let end = end.min(b);
                if state == MEM_COMMIT {
                    let mut old = 0;
                    // SAFETY: committed pages of our reservation.
                    unsafe {
                        VirtualProtect(cur as _, (end - cur) as usize, PAGE_NOACCESS, &mut old)
                    };
                }
                cur = end;
            }
            Ok(())
        })
    }

    /// Where the header of a program is in the run of adjacent anonymous private VMAs that ends
    /// with the one at `s`: at the start of any of them (the last 256), not just of the lowest,
    /// as unrelated later mmaps land right below (top-down allocation).
    fn anon_program(&self, s: u64, program: fn(&[u8]) -> bool) -> Option<u64> {
        let mut start = s;
        for _ in 0..256 {
            let v = &self.vmas[&start];
            // SAFETY: a private VMA that is not PROT_NONE nor untouched is committed and
            // host-readable, a whole page at least.
            if v.page_prot() != PROT_NONE
                && self.untouched_in(start, start + PAGE).is_empty()
                && program(unsafe { std::slice::from_raw_parts(start as *const u8, PAGE as usize) })
            {
                return Some(start);
            }
            match self.vmas.range(..start).next_back() {
                Some((&p, v)) if v.end == start && !v.shared && v.name.is_empty() => start = p,
                _ => break,
            }
        }
        None
    }

    /// VMAs overlapping [lo, hi) as (vma start, piece lo, piece hi, vma), clipped.
    fn pieces(&self, lo: u64, hi: u64) -> Vec<(u64, u64, u64, Vma)> {
        let first = self
            .vmas
            .range(..lo)
            .next_back()
            .filter(|(_, v)| v.end > lo)
            .map_or(lo, |(&s, _)| s);
        self.vmas
            .range(first..hi)
            .map(|(&s, v)| (s, s.max(lo), v.end.min(hi), v.clone()))
            .collect()
    }

    fn covered(&self, lo: u64, hi: u64) -> bool {
        let mut cur = lo;
        while cur < hi {
            match self.vmas.range(..=cur).next_back() {
                Some((_, v)) if v.end > cur => cur = v.end,
                _ => return false,
            }
        }
        true
    }
}
