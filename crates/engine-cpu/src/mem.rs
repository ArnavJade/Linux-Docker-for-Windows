//! Guest virtual memory: Linux 4 KiB mmap/munmap/mprotect semantics on Windows.
//!
//! Guest and host share one address space. Guest mappings live inside Windows
//! *reservations*: one large arena (non-fixed mmaps, PIE images, stacks) plus
//! 64 KiB-granular reservations made on demand for MAP_FIXED / ET_EXEC addresses
//! outside it. Inside a reservation Windows commits, decommits and protects at
//! 4 KiB granularity, which gives Linux semantics for private mappings.
//! shortcut: no placeholders yet, so MAP_SHARED / section views are unsupported;
//! upgrade to VirtualAlloc2 placeholders in S2-01 (design doc §2.2).
use engine_abi::errno::*;
use engine_abi::flags::*;
use std::collections::BTreeMap;
use std::sync::Mutex;
use windows_sys::Win32::System::Memory::*;

pub const PAGE: u64 = 0x1000;
const GRAN: u64 = 0x10000;
const ARENA_BASE: u64 = 0x1000_0000_0000;
const ARENA_SIZE: u64 = 0x100_0000_0000; // 1 TiB of address space, reserved only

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

struct Inner {
    vmas: BTreeMap<u64, Vma>,
    /// On-demand reservations outside the arena: start -> end (64 KiB aligned).
    extra: BTreeMap<u64, u64>,
    arena: (u64, u64),
    brk_base: u64,
    brk_cur: u64,
}

pub struct GuestMemory {
    inner: Mutex<Inner>,
}

impl Drop for GuestMemory {
    fn drop(&mut self) {
        let m = self.inner.get_mut().unwrap();
        for &base in std::iter::once(&m.arena.0).chain(m.extra.keys()) {
            // SAFETY: releasing reservations this GuestMemory made; no guest code runs any more.
            unsafe { VirtualFree(base as _, 0, MEM_RELEASE) };
        }
    }
}

impl Inner {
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
        let mut g = lo & !(GRAN - 1);
        while g < hi {
            let inside = (g >= self.arena.0 && g < self.arena.1)
                || self
                    .extra
                    .range(..=g)
                    .next_back()
                    .is_some_and(|(_, e)| *e > g);
            if !inside {
                // SAFETY: reserving address space at a fixed address; fails cleanly if taken.
                let p = unsafe { VirtualAlloc(g as _, GRAN as usize, MEM_RESERVE, PAGE_NOACCESS) };
                if p.is_null() {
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
        for k in keys {
            let v = self.vmas.remove(&k).unwrap();
            self.decommit(k, v.end)?;
        }
        Ok(())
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
                extra: BTreeMap::new(),
                arena: (a, a + ARENA_SIZE),
                brk_base: 0,
                brk_cur: 0,
            }),
        })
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
        for i in 0..(1u64 << 14) {
            for cand in [up.wrapping_add(i * GRAN), down.wrapping_sub(i * GRAN)] {
                if cand == 0 || cand.saturating_add(len) >= (1 << 47) {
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
        if prot == PROT_NONE {
            m.chunks(lo, hi, |a, b| {
                let mut cur = a;
                while cur < b {
                    let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
                    // SAFETY: querying our own address range into a local struct.
                    unsafe {
                        VirtualQuery(cur as _, &mut mbi, size_of::<MEMORY_BASIC_INFORMATION>())
                    };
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
            })?;
        } else {
            m.commit(lo, hi, prot)?;
        }
        m.carve(lo, hi);
        for (_, v) in m.vmas.range_mut(lo..hi) {
            v.prot = prot;
        }
        Ok(())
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
        if new < base || new > base + (1 << 30) {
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

    fn check_mapped(&self, addr: u64, len: u64) -> bool {
        self.inner.lock().unwrap().covered(addr, addr + len)
    }
}

impl Inner {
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
