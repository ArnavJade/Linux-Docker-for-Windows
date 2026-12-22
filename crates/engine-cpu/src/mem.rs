//! Guest virtual memory: Linux 4 KiB mmap/munmap/mprotect semantics on Windows.
//!
//! Guest and host share one address space. Guest mappings live inside Windows
//! *reservations*: one large arena (non-fixed mmaps, PIE images, stacks) plus
//! 64 KiB-granular reservations made on demand for MAP_FIXED / ET_EXEC addresses
//! outside it. Inside a reservation Windows commits, decommits and protects at
//! 4 KiB granularity, which gives Linux semantics for private mappings.
//! MAP_SHARED memory is a Windows section view. Views need 64 KiB-aligned bases,
//! so they live in their own address window (SHARED_BASE) instead of the arena;
//! a fork child maps the same section at the same base (see `views`).
//! shortcut: no placeholders, so MAP_FIXED shared mappings and growing mremap of
//! shared memory are unsupported; upgrade to VirtualAlloc2 placeholders if needed.
use engine_abi::errno::*;
use engine_abi::flags::*;
use std::any::Any;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::Memory::*;
use windows_sys::Win32::System::ProcessStatus::K32GetMappedFileNameW;

pub const PAGE: u64 = 0x1000;
/// RLIMIT_AS / RLIMIT_DATA soft limits (rlimit.rs keeps them current; one guest process
/// per OS process). shortcut: totals are summed over the VMA map, only while a limit
/// is finite; upgrade to a running counter if limited processes get many VMAs.
pub static AS_LIMIT: AtomicU64 = AtomicU64::new(u64::MAX);
pub static DATA_LIMIT: AtomicU64 = AtomicU64::new(u64::MAX);
const GRAN: u64 = 0x10000;
const ARENA_BASE: u64 = 0x1000_0000_0000;
/// Largest heap (brk) growth; `map_near` keeps stubs out of this window.
pub const BRK_MAX: u64 = 1 << 30;
// 16 TiB of address space, reserved only (no cost until committed): MariaDB 11
// reserves innodb_buffer_pool_size_max = 8 TiB up front (PROT_NONE, NORESERVE).
const ARENA_SIZE: u64 = 0x1000_0000_0000;
const SHARED_BASE: u64 = 0x3000_0000_0000;
const SHARED_SIZE: u64 = 0x1000_0000_0000; // LMDB users map up to TiBs

pub fn page_down(x: u64) -> u64 {
    x & !(PAGE - 1)
}
pub fn page_up(x: u64) -> u64 {
    x.wrapping_add(PAGE - 1) & !(PAGE - 1)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vma {
    pub end: u64,
    pub prot: u32,
    pub name: String,
    /// Backed by a section view (MAP_SHARED), not private committed pages.
    pub shared: bool,
    /// File behind a private file mapping (MADV_DONTNEED re-reads it).
    pub backing: Option<Backing>,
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

/// A mapped section view: `section` is owned (closed when the view goes away).
#[derive(Clone, Copy, Debug)]
pub struct View {
    /// Bytes mapped (not page-rounded: file sections can end mid-page).
    pub size: u64,
    /// Offset of the view in the section (64 KiB multiple).
    pub offset: u64,
    pub section: usize,
    /// FILE_MAP_* access the view was mapped with.
    pub access: u32,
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
    // SAFETY: reserving address space at a fixed address; fails cleanly if taken.
    !unsafe { VirtualAlloc(lo as _, (hi - lo) as usize, MEM_RESERVE, PAGE_NOACCESS) }.is_null()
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
    /// Section views by base address.
    views: BTreeMap<u64, View>,
}

pub struct GuestMemory {
    inner: Mutex<Inner>,
}

impl Drop for GuestMemory {
    fn drop(&mut self) {
        let m = self.inner.get_mut().unwrap();
        for (&base, v) in &m.views {
            // SAFETY: our own views/handles; no guest code runs any more.
            unsafe {
                UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS { Value: base as _ });
                windows_sys::Win32::Foundation::CloseHandle(v.section as _);
            }
        }
        for &base in std::iter::once(&m.arena.0).chain(m.extra.keys()) {
            // SAFETY: releasing reservations this GuestMemory made; no guest code runs any more.
            unsafe { VirtualFree(base as _, 0, MEM_RELEASE) };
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

    /// Calls `f(chunk_lo, chunk_hi)` for each part of [lo,hi) within one reservation.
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
                let (&s, &e) = self
                    .extra
                    .range(..=cur)
                    .next_back()
                    .filter(|(_, e)| **e > cur)
                    .ok_or(ENOMEM)?;
                (s, e)
            };
            let end = hi.min(rhi);
            f(cur.max(rlo), end)?;
            cur = end;
        }
        Ok(())
    }

    /// Reserves any 64 KiB granules of [lo,hi) not yet reserved.
    fn ensure_reserved(&mut self, lo: u64, hi: u64) -> Result<(), i32> {
        let (a, b) = (lo & !(GRAN - 1), (hi + GRAN - 1) & !(GRAN - 1));
        if (b <= self.arena.0 || a >= self.arena.1)
            && (self.extra.range(..b).next_back()).is_none_or(|(_, e)| *e <= a)
        {
            // nothing of it is ours yet: one call (HotSpot asks for gigabytes)
            return if reserve(a, b) {
                self.extra.insert(a, b);
                Ok(())
            } else {
                Err(ENOMEM)
            };
        }
        let mut g = lo & !(GRAN - 1);
        while g < hi {
            let inside = (g >= self.arena.0 && g < self.arena.1)
                || self
                    .extra
                    .range(..=g)
                    .next_back()
                    .is_some_and(|(_, e)| *e > g);
            if !inside {
                if !reserve(g, g + GRAN) {
                    return Err(ENOMEM);
                }
                self.extra.insert(g, g + GRAN);
            }
            g += GRAN;
        }
        Ok(())
    }

    fn find_free_top_down(&self, len: u64) -> Option<u64> {
        let mut top = self.arena.1;
        for (&s, v) in self.vmas.range(self.arena.0..self.arena.1).rev() {
            if top >= v.end && top - v.end >= len {
                return Some(top - len);
            }
            top = top.min(s);
        }
        (top - self.arena.0 >= len).then(|| top - len)
    }

    fn commit(&self, lo: u64, hi: u64, prot: u32) -> Result<(), i32> {
        self.chunks(lo, hi, |a, b| {
            // SAFETY: [a,b) lies inside one of our reservations.
            let p = unsafe { VirtualAlloc(a as _, (b - a) as usize, MEM_COMMIT, win_prot(prot)) };
            if p.is_null() { Err(ENOMEM) } else { Ok(()) }
        })
    }

    fn decommit(&self, lo: u64, hi: u64) -> Result<(), i32> {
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
        let keys: Vec<u64> = self.vmas.range(lo..hi).map(|(&k, _)| k).collect();
        let mut shared = false;
        for k in keys {
            let v = self.vmas.remove(&k).unwrap();
            if v.name == crate::cpu::STUB_VMA {
                crate::cpu::unregister_stub_range(k, v.end);
            }
            if v.shared {
                shared = true;
                let mut old = 0;
                // SAFETY: pages of one of our views; the view itself stays until unused.
                unsafe { VirtualProtect(k as _, (v.end - k) as usize, PAGE_NOACCESS, &mut old) };
            } else {
                self.decommit(k, v.end)?;
            }
        }
        if shared {
            self.drop_unused_views();
        }
        Ok(())
    }

    /// Unmaps views no VMA refers to any more.
    fn drop_unused_views(&mut self) {
        let dead: Vec<u64> = self
            .views
            .iter()
            .filter(|(b, v)| !self.overlaps(**b, **b + v.size))
            .map(|(b, _)| *b)
            .collect();
        for b in dead {
            let v = self.views.remove(&b).unwrap();
            // SAFETY: our own view and section handle, no VMA uses them.
            unsafe {
                UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS { Value: b as _ });
                windows_sys::Win32::Foundation::CloseHandle(v.section as _);
            }
        }
    }

    fn find_free_shared(&self, size: u64) -> Option<u64> {
        let mut cur = SHARED_BASE;
        for (&b, v) in &self.views {
            if b >= cur + size {
                break;
            }
            cur = cur.max((b + v.size + GRAN - 1) & !(GRAN - 1));
        }
        (cur + size <= SHARED_BASE + SHARED_SIZE).then_some(cur)
    }
}

impl GuestMemory {
    pub fn new() -> Result<GuestMemory, String> {
        // SAFETY: plain address-space reservation.
        let mut p = unsafe {
            VirtualAlloc(
                ARENA_BASE as _,
                ARENA_SIZE as usize,
                MEM_RESERVE,
                PAGE_NOACCESS,
            )
        };
        if p.is_null() {
            // SAFETY: as above, OS-chosen base.
            p = unsafe {
                VirtualAlloc(
                    std::ptr::null(),
                    ARENA_SIZE as usize,
                    MEM_RESERVE,
                    PAGE_NOACCESS,
                )
            };
        }
        if p.is_null() {
            return Err("cannot reserve guest arena".into());
        }
        let a = p as u64;
        Ok(GuestMemory {
            inner: Mutex::new(Inner {
                vmas: BTreeMap::new(),
                extra: std::mem::take(&mut *EARLY.lock().unwrap()),
                arena: (a, a + ARENA_SIZE),
                brk_base: 0,
                brk_cur: 0,
                views: BTreeMap::new(),
            }),
        })
    }

    /// Reserved ranges outside the arena, neighbours merged.
    pub fn outside(&self) -> Vec<(u64, u64)> {
        let mut v: Vec<(u64, u64)> = Vec::new();
        for (&s, &e) in &self.inner.lock().unwrap().extra {
            match v.last_mut() {
                Some(l) if l.1 == s => l.1 = e,
                _ => v.push((s, e)),
            }
        }
        v
    }

    /// mmap(MAP_SHARED): maps `len` bytes of `section` from byte `offset` (page
    /// multiple). Takes ownership of `section` (closed on failure too). `access` is
    /// the FILE_MAP_* access the section allows; `prot` is applied on top.
    pub fn map_shared(
        &self,
        section: usize,
        offset: u64,
        len: u64,
        prot: u32,
        access: u32,
        name: &str,
    ) -> Result<u64, i32> {
        let close = || {
            // SAFETY: the caller handed us this handle.
            unsafe { windows_sys::Win32::Foundation::CloseHandle(section as _) };
        };
        let delta = offset % GRAN;
        // exact bytes: a file section may end mid-page, and a view may not exceed it
        let size = delta + len;
        let mut m = self.inner.lock().unwrap();
        if m.over_limit(page_up(len), false) {
            close();
            return Err(ENOMEM);
        }
        let Some(base) = m.find_free_shared((size + GRAN - 1) & !(GRAN - 1)) else {
            close();
            return Err(ENOMEM);
        };
        let view = View {
            size,
            offset: offset - delta,
            section,
            access,
        };
        if let Err(e) = map_view(base, &view) {
            close();
            return Err(e);
        }
        let start = base + delta;
        let end = start + page_up(len);
        // Protect before recording: a refused prot (PROT_EXEC on a non-exec section)
        // must not leave a VMA behind that the next fork cannot rebuild.
        if let Err(e) = set_prot(base, start - base, PROT_NONE)
            .and_then(|_| set_prot(start, end - start, prot))
            .and_then(|_| set_prot(end, page_up(base + size).saturating_sub(end), PROT_NONE))
        {
            // SAFETY: unmapping the view we just mapped; nothing else refers to it yet.
            unsafe { UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS { Value: base as _ }) };
            close();
            return Err(e);
        }
        m.views.insert(base, view);
        m.vmas.insert(
            start,
            Vma {
                end,
                prot,
                name: name.to_string(),
                shared: true,
                backing: None,
            },
        );
        Ok(start)
    }

    /// A fault at `addr` in a mapping that reaches beyond its file's end: Some(true) if the
    /// file has grown over it since (the page is usable now), Some(false) if it is still
    /// past EOF (SIGBUS), None for any other fault.
    /// shortcut: only guest instructions get here; a syscall buffer in such a page is
    /// EFAULT until the guest has touched it.
    pub fn grow_to(&self, addr: u64, write: bool) -> Option<bool> {
        let m = self.inner.lock().unwrap();
        let (_, v) = m.vmas.range(..=addr).next_back()?;
        let need = if write {
            PROT_WRITE
        } else {
            PROT_READ | PROT_WRITE | PROT_EXEC
        };
        if addr >= v.end || !v.shared || v.prot & need == 0 {
            return None;
        }
        let (&base, view) = m.views.range(..=addr).next_back()?;
        let mut len = mapped_file_len(base)? as i64;
        if view.offset + (addr - base) >= page_up(len as u64) {
            return Some(false);
        }
        let (mut byte, mut n) = (0u8, 0);
        // SAFETY: our own section handle (the lock keeps the view); ReadProcessMemory
        // probes the page without faulting.
        Some(unsafe {
            NtExtendSection(view.section, &mut len);
            ReadProcessMemory(-1isize as _, addr as _, (&raw mut byte).cast(), 1, &mut n) != 0
        })
    }

    /// Section views (base, view) for fork snapshots.
    pub fn views(&self) -> Vec<(u64, View)> {
        self.inner
            .lock()
            .unwrap()
            .views
            .iter()
            .map(|(&b, v)| (b, *v))
            .collect()
    }

    /// Fork child: maps a parent's view at the same base (the VMAs follow with
    /// `restore_shared_vma`). Takes ownership of `view.section`.
    pub fn restore_view(&self, base: u64, view: View) -> Result<(), i32> {
        map_view(base, &view)?;
        set_prot(base, page_up(view.size), PROT_NONE)?;
        self.inner.lock().unwrap().views.insert(base, view);
        Ok(())
    }

    pub fn restore_shared_vma(
        &self,
        start: u64,
        end: u64,
        prot: u32,
        name: &str,
    ) -> Result<(), i32> {
        set_prot(start, end - start, prot)?;
        self.inner.lock().unwrap().vmas.insert(
            start,
            Vma {
                end,
                prot,
                name: name.to_string(),
                shared: true,
                backing: None,
            },
        );
        Ok(())
    }

    /// fork: runs `f` on (brk base/cur, arena base, views, VMAs) with the map frozen,
    /// so another thread's munmap/mprotect cannot pull pages from under the copy.
    /// `f` must not call back into this GuestMemory (the lock is not reentrant).
    pub fn frozen<R>(
        &self,
        f: impl FnOnce((u64, u64), u64, Vec<(u64, View)>, Vec<(u64, Vma)>) -> R,
    ) -> R {
        let m = self.inner.lock().unwrap();
        let views = m.views.iter().map(|(&b, v)| (b, *v)).collect();
        let vmas = m.vmas.iter().map(|(&s, v)| (s, v.clone())).collect();
        f((m.brk_base, m.brk_cur), m.arena.0, views, vmas)
    }

    pub fn arena(&self) -> (u64, u64) {
        self.inner.lock().unwrap().arena
    }

    /// mmap for anonymous private memory. Returns zeroed pages.
    /// `addr`: hint, or exact address when `fixed`. `noreplace` = MAP_FIXED_NOREPLACE.
    pub fn map(
        &self,
        addr: u64,
        len: u64,
        prot: u32,
        fixed: bool,
        noreplace: bool,
        name: &str,
    ) -> Result<u64, i32> {
        let len = page_up(len);
        if len == 0 || len > (1 << 46) {
            return Err(if len == 0 { EINVAL } else { ENOMEM });
        }
        let mut m = self.inner.lock().unwrap();
        // shortcut: a MAP_FIXED replace is not counted (it only shrinks or keeps the total).
        if !(fixed && m.overlaps(addr, addr.saturating_add(len)))
            && m.over_limit(len, prot & PROT_WRITE != 0)
        {
            return Err(ENOMEM);
        }
        let start = if fixed || noreplace {
            if addr & (PAGE - 1) != 0 || addr.checked_add(len).is_none_or(|e| e > (1 << 47)) {
                return Err(EINVAL);
            }
            if m.overlaps(addr, addr + len) {
                if noreplace {
                    return Err(EEXIST);
                }
                m.unmap(addr, addr + len)?;
            }
            addr
        } else if addr != 0
            && page_down(addr) >= m.arena.0
            && page_down(addr) + len <= m.arena.1
            && !m.overlaps(page_down(addr), page_down(addr) + len)
        {
            page_down(addr)
        } else {
            m.find_free_top_down(len).ok_or(ENOMEM)?
        };
        m.ensure_reserved(start, start + len)?;
        if prot != PROT_NONE {
            m.commit(start, start + len, prot)?;
        }
        m.vmas.insert(
            start,
            Vma {
                end: start + len,
                prot,
                name: name.to_string(),
                shared: false,
                backing: None,
            },
        );
        Ok(start)
    }

    /// Finds a free arena range of `len` bytes (bottom-up from `from`), without mapping it.
    pub fn find_free_bottom_up(&self, len: u64) -> Result<u64, i32> {
        let m = self.inner.lock().unwrap();
        let mut cur = m.arena.0;
        for (&s, v) in m.vmas.range(m.arena.0..m.arena.1) {
            if s >= cur + len {
                break;
            }
            cur = cur.max(v.end);
        }
        if cur + len <= m.arena.1 {
            Ok(cur)
        } else {
            Err(ENOMEM)
        }
    }

    /// Maps `len` bytes as close as possible to [lo, hi) (within ~1 GiB), e.g. for
    /// syscall stubs that must be reachable with a rel32 jump.
    pub fn map_near(&self, lo: u64, hi: u64, len: u64, prot: u32, name: &str) -> Result<u64, i32> {
        let len = page_up(len);
        let up = (hi + GRAN - 1) & !(GRAN - 1);
        let down = lo.saturating_sub(len) & !(GRAN - 1);
        // Keep out of the heap's growth window (brk allows base + 1 GiB): stubs placed
        // right above the break made brk growth fail (F48).
        let heap = self.brk_state().0;
        let in_heap = |c: u64| heap != 0 && c < heap + BRK_MAX && c + len > heap;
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
        self.inner.lock().unwrap().unmap(addr, addr + page_up(len))
    }

    pub fn protect(&self, addr: u64, len: u64, prot: u32) -> Result<(), i32> {
        if addr & (PAGE - 1) != 0 {
            return Err(EINVAL);
        }
        let (lo, hi) = (addr, addr + page_up(len));
        let mut m = self.inner.lock().unwrap();
        if !m.covered(lo, hi) {
            return Err(ENOMEM);
        }
        m.carve(lo, hi);
        // Windows state first, then the VMA, one VMA at a time (D-G9): on an error the
        // VMAs already done are changed, as with Linux's partial mprotect.
        let todo: Vec<(u64, u64, bool)> = m
            .vmas
            .range(lo..hi)
            .map(|(&s, v)| (s, v.end, v.shared))
            .collect();
        for (s, e, shared) in todo {
            if shared {
                set_prot(s, e - s, prot).map_err(|_| EACCES)?;
            } else if prot == PROT_NONE {
                m.noaccess(s, e)?;
            } else {
                m.commit(s, e, prot)?;
            }
            let v = m.vmas.get_mut(&s).unwrap();
            v.prot = prot;
            if prot & PROT_EXEC != 0 && v.name == crate::cpu::STUB_VMA {
                crate::cpu::register_stub_range(s, e);
            }
        }
        Ok(())
    }

    /// Parts of [addr, addr+len) that mprotect(PROT_EXEC) must scan for syscalls
    /// (D-G4): private pieces that are not executable yet and hold loaded code, i.e.
    /// file or ELF-image mappings, or anonymous memory whose region starts with an ELF
    /// header (UPX-style unpackers, read()-into-memory loaders). JIT memory, stacks,
    /// the heap and shared views are never scanned, and executable pieces are left
    /// alone so no thread loses X under its feet (D-G5).
    pub fn exec_sweep_ranges(&self, addr: u64, len: u64) -> Vec<(u64, u64)> {
        let m = self.inner.lock().unwrap();
        let mut out: Vec<(u64, u64)> = Vec::new();
        for (s, a, b, v) in m.pieces(addr, addr.saturating_add(len)) {
            if v.shared || v.prot & PROT_EXEC != 0 {
                continue;
            }
            let file = v.backing.is_some() || v.name.starts_with('/') || v.name == "[image]";
            if !file && !(v.name.is_empty() && m.anon_region_is_elf(s)) {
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
        let m = self.inner.lock().unwrap();
        let mut cur = addr;
        while cur < hi {
            match m.vmas.range(..=cur).next_back() {
                Some((_, v)) if v.end > cur && v.prot & prot == prot && v.prot != PROT_NONE => {
                    cur = v.end
                }
                _ => return false,
            }
        }
        true
    }

    /// Offset of `addr` in its section, if it is MAP_SHARED memory. The same place has the
    /// same offset in every process.
    pub fn shared_offset(&self, addr: u64) -> Option<u64> {
        let m = self.inner.lock().unwrap();
        let (base, v) = m.views.range(..=addr).next_back()?;
        (addr - base < v.size).then_some(v.offset + (addr - base))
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

    /// mremap without MREMAP_MAYMOVE support for moving (in-place grow/shrink only),
    /// or with MAYMOVE by copy.
    pub fn remap(&self, old: u64, old_len: u64, new_len: u64, may_move: bool) -> Result<u64, i32> {
        if old & (PAGE - 1) != 0 || new_len == 0 {
            return Err(EINVAL);
        }
        let (old_len, new_len) = (page_up(old_len), page_up(new_len));
        let (_, v) = self.vma_at(old).ok_or(EFAULT)?;
        if !self.check_mapped(old, old_len) {
            return Err(EFAULT);
        }
        if v.shared && new_len > old_len {
            return Err(ENOMEM); // see module shortcut
        }
        if new_len <= old_len {
            if new_len < old_len {
                self.unmap(old + new_len, old_len - new_len)?;
            }
            return Ok(old);
        }
        let grow = new_len - old_len;
        if self
            .map(old + old_len, grow, v.prot, false, true, &v.name)
            .is_ok()
        {
            return Ok(old);
        }
        if !may_move {
            return Err(ENOMEM);
        }
        let new = self.map(0, new_len, PROT_READ | PROT_WRITE, false, false, &v.name)?;
        // SAFETY: both ranges are mapped (checked above / just mapped), and do not overlap.
        unsafe {
            std::ptr::copy_nonoverlapping(old as *const u8, new as *mut u8, old_len as usize)
        };
        if v.prot != PROT_READ | PROT_WRITE {
            self.protect(new, new_len, v.prot)?;
        }
        self.unmap(old, old_len)?;
        Ok(new)
    }

    /// Records the file behind the private file mapping that starts at `start`.
    pub fn set_backing(&self, start: u64, backing: Backing) {
        if let Some(v) = self.inner.lock().unwrap().vmas.get_mut(&start) {
            v.backing = Some(backing);
        }
    }

    /// madvise(MADV_DONTNEED / MADV_FREE) of private memory in [lo, hi) (page
    /// aligned): anonymous pages read back as zero and their physical memory goes back
    /// to Windows (decommit + recommit, nothing is touched). Private file pages are
    /// re-read through `refill(dst, backing, file_offset)`; with `anon_only` (MADV_FREE)
    /// they are skipped. Shared pages keep their contents. Err(ENOMEM) if part of the
    /// range is unmapped; the mapped parts are still processed, as on Linux.
    pub fn discard(
        &self,
        lo: u64,
        hi: u64,
        anon_only: bool,
        refill: &mut dyn FnMut(&mut [u8], &Backing, u64),
    ) -> Result<(), i32> {
        let m = self.inner.lock().unwrap();
        for (s, a, b, v) in m.pieces(lo, hi) {
            // Code of file/ELF mappings was rewritten in place: re-reading it would bring
            // back raw syscalls, so it (and files whose backing is unknown) keeps its bytes.
            // shortcut: no backing after fork/mremap => contents kept, not re-read.
            let file_like = v.backing.is_some() || v.name.starts_with('/') || v.name == "[image]";
            let refile = v.backing.as_ref().filter(|_| v.prot & PROT_EXEC == 0);
            if v.shared || (file_like && (anon_only || refile.is_none())) {
                continue;
            }
            m.decommit(a, b)?;
            if v.prot == PROT_NONE {
                continue; // a later mprotect commits fresh zero pages
            }
            let Some(bk) = refile else {
                m.commit(a, b, v.prot)?;
                continue;
            };
            m.commit(a, b, PROT_READ | PROT_WRITE)?;
            // SAFETY: [a, b) was just committed RW, and the lock keeps it mapped.
            let dst = unsafe { std::slice::from_raw_parts_mut(a as *mut u8, (b - a) as usize) };
            refill(dst, bk, bk.offset + (a - s));
            if v.prot != PROT_READ | PROT_WRITE {
                m.commit(a, b, v.prot)?;
            }
        }
        if m.covered(lo, hi) {
            Ok(())
        } else {
            Err(ENOMEM)
        }
    }

    /// msync: flushes the shared views in [lo, hi) to their files (FlushViewOfFile
    /// hands dirty pages to the file system). Err(ENOMEM) if part of the range is
    /// unmapped; the mapped parts are still flushed, as on Linux.
    /// shortcut: MS_SYNC does not FlushFileBuffers (no file handle in View); data
    /// reaches the OS cache, not the disk, until a guest fsync. Store the file handle
    /// when a durable mmapped DB needs it.
    pub fn sync(&self, lo: u64, hi: u64) -> Result<(), i32> {
        let m = self.inner.lock().unwrap();
        for (_, a, b, v) in m.pieces(lo, hi) {
            if v.shared {
                // SAFETY: [a, b) lies in one of our mapped views (the lock keeps it).
                // Fails harmlessly for pagefile-backed sections.
                unsafe { FlushViewOfFile(a as _, (b - a) as usize) };
            }
        }
        if m.covered(lo, hi) {
            Ok(())
        } else {
            Err(ENOMEM)
        }
    }

    /// mincore: one byte per page of [lo, hi), 1 if committed (resident as far as the
    /// guest can tell), 0 if only reserved. Err(ENOMEM) if part of it is unmapped.
    pub fn residency(&self, lo: u64, hi: u64) -> Result<Vec<u8>, i32> {
        let m = self.inner.lock().unwrap();
        if !m.covered(lo, hi) {
            return Err(ENOMEM);
        }
        let mut out = Vec::with_capacity(((hi - lo) / PAGE) as usize);
        let mut cur = lo;
        while cur < hi {
            let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
            // SAFETY: querying our own address range into a local struct.
            unsafe { VirtualQuery(cur as _, &mut mbi, size_of::<MEMORY_BASIC_INFORMATION>()) };
            let end = (mbi.BaseAddress as u64 + mbi.RegionSize as u64).clamp(cur + PAGE, hi);
            let r = (mbi.State == MEM_COMMIT) as u8;
            out.resize(out.len() + ((end - cur) / PAGE) as usize, r);
            cur = end;
        }
        Ok(out)
    }

    /// True if every byte of [addr, addr+len) is inside some VMA (any protection).
    pub fn check_mapped(&self, addr: u64, len: u64) -> bool {
        self.inner.lock().unwrap().covered(addr, addr + len)
    }
}

fn map_view(base: u64, v: &View) -> Result<(), i32> {
    // SAFETY: mapping a section we own at a free 64 KiB-aligned address of our window.
    let p = unsafe {
        MapViewOfFileEx(
            v.section as _,
            v.access,
            (v.offset >> 32) as u32,
            v.offset as u32,
            v.size as usize,
            base as _,
        )
    };
    if p.Value as u64 == base {
        return Ok(());
    }
    // A file section smaller than the view (LMDB, bolt map far beyond EOF, then grow the
    // file): Windows maps it as an extendable view, for sections opened for writing.
    let (mut at, mut offset, mut size) = (base as usize, v.offset as i64, v.size as usize);
    // SAFETY: maps our section at the free address `base`; out-pointers are locals.
    let st = unsafe {
        NtMapViewOfSection(
            v.section,
            -1,
            &mut at,
            0,
            0,
            &mut offset,
            &mut size,
            2, // ViewUnmap: not inherited
            MEM_RESERVE,
            PAGE_READWRITE,
        )
    };
    if st < 0 { Err(ENOMEM) } else { Ok(()) }
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtMapViewOfSection(
        section: usize,
        process: isize,
        base: *mut usize,
        zero_bits: usize,
        commit: usize,
        offset: *mut i64,
        size: *mut usize,
        inherit: u32,
        kind: u32,
        protect: u32,
    ) -> i32;
    fn NtExtendSection(section: usize, size: *mut i64) -> i32;
}

/// Current length of the file mapped at `base`.
fn mapped_file_len(base: u64) -> Option<u64> {
    let mut b = [0u16; 1024];
    // SAFETY: the buffer and its length match.
    let n = unsafe { K32GetMappedFileNameW(-1isize as _, base as _, b.as_mut_ptr(), 1024) };
    let name = String::from_utf16(&b[..n as usize])
        .ok()
        .filter(|n| !n.is_empty())?;
    std::fs::metadata(format!(r"\\?\GLOBALROOT{name}"))
        .ok()
        .map(|m| m.len())
}

fn set_prot(at: u64, len: u64, prot: u32) -> Result<(), i32> {
    if len == 0 {
        return Ok(());
    }
    let mut old = 0;
    // SAFETY: pages of one of our section views.
    if unsafe { VirtualProtect(at as _, len as usize, win_prot(prot), &mut old) } == 0 {
        return Err(EACCES);
    }
    Ok(())
}

impl Inner {
    /// Makes the committed pages of private [lo, hi) PAGE_NOACCESS (reserved ones stay).
    fn noaccess(&self, lo: u64, hi: u64) -> Result<(), i32> {
        self.chunks(lo, hi, |a, b| {
            let mut cur = a;
            while cur < b {
                let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
                // SAFETY: querying our own address range into a local struct.
                unsafe { VirtualQuery(cur as _, &mut mbi, size_of::<MEMORY_BASIC_INFORMATION>()) };
                let end = (mbi.BaseAddress as u64 + mbi.RegionSize as u64).min(b);
                if mbi.State == MEM_COMMIT {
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

    /// True if a VMA in the run of adjacent anonymous private VMAs ending with the one
    /// at `s` starts with an ELF header (walks back at most 256 VMAs). Any VMA, not just
    /// the lowest: unrelated later mmaps land right below (top-down allocation).
    fn anon_region_is_elf(&self, s: u64) -> bool {
        let mut start = s;
        for _ in 0..256 {
            let v = &self.vmas[&start];
            // SAFETY: a private VMA that is not PROT_NONE is committed and host-readable.
            if v.prot != PROT_NONE && unsafe { (start as *const [u8; 4]).read() } == *b"\x7fELF" {
                return true;
            }
            match self.vmas.range(..start).next_back() {
                Some((&p, v)) if v.end == start && !v.shared && v.name.is_empty() => start = p,
                _ => break,
            }
        }
        false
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
