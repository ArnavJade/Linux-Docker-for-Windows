//! madvise, mlock, mseal, msync, mincore and what SysV shm needs to know.
use super::*;
use windows_sys::Win32::System::ProcessStatus::{
    K32QueryWorkingSetEx, PSAPI_WORKING_SET_EX_INFORMATION,
};

/// Fills a slice from (backing, file offset).
pub type Refill<'a> = &'a mut dyn FnMut(&mut [u8], &Backing, u64);

impl Vma {
    pub fn is_anon(&self) -> bool {
        !self.shared && !self.file_like()
    }

    /// Part of a program or library that is only run and read.
    pub fn is_code_of_file(&self) -> bool {
        self.file_like() && self.prot & (PROT_EXEC | PROT_WRITE) == PROT_EXEC
    }

    /// mseal also keeps madvise from changing memory that the program cannot write.
    fn sealed_data(&self) -> bool {
        self.flags & SEALED != 0 && self.is_anon() && self.prot & PROT_WRITE == 0
    }

    /// Memory with contents from a file.
    fn file_like(&self) -> bool {
        self.backing.is_some() || self.name.starts_with('/')
    }
}

impl GuestMemory {
    /// Runs `f(from, to, vma)` on the parts of [lo, hi) up to its first error; a hole is
    /// ENOMEM at the end, after the parts behind it, as in Linux's madvise.
    fn each(
        &self,
        lo: u64,
        hi: u64,
        mut f: impl FnMut(&mut Inner, u64, u64, &Vma) -> Result<(), i32>,
    ) -> Result<(), i32> {
        let mut m = self.inner.lock().unwrap();
        for (_, a, b, v) in m.pieces(lo, hi) {
            f(&mut m, a, b, &v)?;
        }
        if m.covered(lo, hi) {
            Ok(())
        } else {
            Err(ENOMEM)
        }
    }

    /// Sets and clears `Vma::flags` in [lo, hi); `ok` may refuse a VMA.
    pub fn set_flags(
        &self,
        lo: u64,
        hi: u64,
        set: u32,
        clear: u32,
        ok: impl Fn(&Vma) -> Result<(), i32>,
    ) -> Result<(), i32> {
        self.each(lo, hi, |m, a, b, v| {
            ok(v)?;
            if set & (WIPEONFORK | DONTFORK) != 0 && v.sealed_data() {
                return Err(EPERM);
            }
            if v.flags & !clear | set != v.flags {
                m.carve(a, b);
                let v = m.vmas.get_mut(&a).unwrap();
                v.flags = v.flags & !clear | set;
            }
            Ok(())
        })
    }

    /// Fork child: the flags of the VMA [lo, hi) just made as in the parent.
    pub fn restore_flags(&self, lo: u64, hi: u64, flags: u32) {
        let mut m = self.inner.lock().unwrap();
        if flags & DONTFORK != 0 {
            let _ = m.unmap(lo, hi);
            return;
        }
        if flags & GUARD != 0 {
            let _ = m.decommit(lo, hi);
        }
        if let Some(v) = m.vmas.get_mut(&lo) {
            v.flags = flags;
            let prot = v.page_prot();
            if flags & LATER != 0 {
                m.late = true;
                let _ = m.commit_lazily(lo, hi, prot);
            }
        }
    }

    /// mseal(2): all of [lo, hi) or nothing.
    pub fn seal(&self, lo: u64, hi: u64) -> Result<(), i32> {
        if !self.check_mapped(lo, hi - lo) {
            return Err(ENOMEM);
        }
        self.set_flags(lo, hi, SEALED, 0, |_| Ok(()))
    }

    /// MADV_GUARD_INSTALL / MADV_GUARD_REMOVE.
    /// shortcut: private anonymous memory only (Linux 6.13; files since 6.15).
    pub fn guard(&self, lo: u64, hi: u64, install: bool) -> Result<(), i32> {
        self.each(lo, hi, |m, a, b, v| {
            if !v.is_anon() || v.flags & LOCKED != 0 {
                return Err(EINVAL);
            }
            if install && v.sealed_data() {
                return Err(EPERM);
            }
            if install == (v.flags & GUARD != 0) {
                return Ok(());
            }
            m.carve(a, b);
            m.vmas.get_mut(&a).unwrap().flags ^= GUARD;
            if install {
                m.decommit(a, b)
            } else if v.prot != PROT_NONE {
                m.commit(a, b, v.prot)
            } else {
                Ok(())
            }
        })
    }

    /// madvise(MADV_DONTNEED / MADV_FREE) of private memory in [lo, hi) (page
    /// aligned): anonymous pages read back as zero and their physical memory goes back
    /// to Windows (decommit + recommit, nothing is touched). Private file pages are
    /// re-read through `refill`. `free` = MADV_FREE (anonymous memory only), `locked` =
    /// mlocked memory too (MADV_DONTNEED_LOCKED). Shared pages keep their contents.
    pub fn discard(
        &self,
        lo: u64,
        hi: u64,
        free: bool,
        locked: bool,
        refill: Refill,
    ) -> Result<(), i32> {
        self.each(lo, hi, |m, a, b, v| {
            if v.flags & LOCKED != 0 && !locked || free && !v.is_anon() {
                return Err(EINVAL);
            }
            if v.sealed_data() {
                return Err(EPERM);
            }
            // Code of file/ELF mappings was rewritten in place: re-reading it would bring
            // back raw syscalls, so it (and files whose backing is unknown) keeps its bytes.
            // shortcut: no backing after fork => contents kept, not re-read.
            let refile = v.backing.as_ref().filter(|_| v.prot & PROT_EXEC == 0);
            // What an image shows was never written to, so it is still the file.
            if v.shared || v.file_like() && refile.is_none() || !m.view_parts(a, b).is_empty() {
                return Ok(());
            }
            m.decommit(a, b)?;
            if v.page_prot() == PROT_NONE {
                return Ok(()); // a later mprotect commits fresh zero pages
            }
            let Some(bk) = refile else {
                return m.commit_lazily(a, b, v.prot);
            };
            m.commit(a, b, PROT_READ | PROT_WRITE)?;
            // SAFETY: [a, b) was just committed RW, and the lock keeps it mapped.
            let dst = unsafe { std::slice::from_raw_parts_mut(a as *mut u8, (b - a) as usize) };
            let start = m.vma(a).map_or(a, |v| v.0);
            refill(dst, bk, bk.offset + (a - start));
            if v.prot != PROT_READ | PROT_WRITE {
                m.commit(a, b, v.prot)?;
            }
            Ok(())
        })
    }

    /// madvise(MADV_REMOVE): a hole in the object, so zeros in every mapping of it.
    /// shortcut: the zeros take space in the file.
    pub fn punch_hole(&self, lo: u64, hi: u64) -> Result<(), i32> {
        self.each(lo, hi, |m, a, b, v| {
            if v.flags & LOCKED != 0 || !v.shared {
                return Err(EINVAL);
            }
            if !m.view_at(a).is_some_and(|(_, v)| v.obj.write) {
                return Err(EACCES);
            }
            for (a, b, base) in m.view_parts(a, b) {
                let view = &m.views[&base];
                let end = b.min(base + view.obj.len().saturating_sub(view.offset));
                m.protect_views(a, b, PROT_READ | PROT_WRITE)?;
                if a < end {
                    // SAFETY: pages of our view inside the object, writable for now; the
                    // lock keeps them mapped.
                    unsafe { std::ptr::write_bytes(a as *mut u8, 0, (end - a) as usize) };
                }
                m.protect_views(a, b, v.page_prot())?;
            }
            Ok(())
        })
    }

    /// msync: flushes the shared views in [lo, hi) to their files, with `disk` (MS_SYNC)
    /// to the disk. `busy` (MS_INVALIDATE) refuses locked memory.
    pub fn sync(&self, lo: u64, hi: u64, disk: bool, busy: bool) -> Result<(), i32> {
        self.each(lo, hi, |m, a, b, v| {
            if busy && v.flags & LOCKED != 0 {
                return Err(EBUSY);
            }
            for (a, b, base) in m.view_parts(a, b) {
                // SAFETY: [a, b) lies in one of our mapped views (the lock keeps it).
                // Fails harmlessly for pagefile-backed sections.
                unsafe { FlushViewOfFile(a as _, (b - a) as usize) };
                if disk {
                    m.views[&base].obj.flush();
                }
            }
            Ok(())
        })
    }

    /// mlock: `limit` is RLIMIT_MEMLOCK. Without `lazy` (MLOCK_ONFAULT) every page is
    /// touched. shortcut: Windows may still write the pages to its pagefile.
    pub fn lock(&self, lo: u64, hi: u64, limit: u64, lazy: bool) -> Result<(), i32> {
        let m = self.inner.lock().unwrap();
        let new: u64 = (m.pieces(lo, hi).iter())
            .filter(|p| p.3.flags & LOCKED == 0)
            .map(|p| p.2 - p.1)
            .sum();
        if new > 0 && m.locked().saturating_add(new) > limit {
            return Err(ENOMEM);
        }
        let end = m.covered_to(lo).min(hi); // Linux stops at the first hole
        drop(m);
        if end > lo {
            self.set_flags(lo, end, LOCKED, 0, |_| Ok(()))?;
            if !lazy {
                self.populate(lo, end);
            }
        }
        if end < hi { Err(ENOMEM) } else { Ok(()) }
    }

    /// mlockall: MCL_CURRENT = `now`, MCL_FUTURE = `later`.
    pub fn lock_all(&self, now: bool, later: bool, limit: u64, lazy: bool) -> Result<(), i32> {
        let mut m = self.inner.lock().unwrap();
        // The stub areas are ours, and Linux's stack is as large as it has been used.
        let total: u64 = (m.vmas.iter())
            .filter(|(_, v)| v.name != crate::cpu::STUB_VMA)
            .map(|(s, v)| {
                if v.name == "[stack]" {
                    0x21000
                } else {
                    v.end - s
                }
            })
            .sum();
        if now && total > limit {
            return Err(ENOMEM);
        }
        m.lock_new = later;
        if !now {
            return Ok(());
        }
        let mut done = Vec::new();
        for (&s, v) in &mut m.vmas {
            if v.name != crate::cpu::STUB_VMA {
                v.flags |= LOCKED;
                if v.name != "[stack]" {
                    done.push((s, v.end));
                }
            }
        }
        drop(m);
        if !lazy {
            done.iter().for_each(|&(a, b)| self.populate(a, b));
        }
        Ok(())
    }

    /// Bytes of [lo, lo + len) that are mapped before the first hole.
    pub fn covered(&self, lo: u64, len: u64) -> u64 {
        let m = self.inner.lock().unwrap();
        (m.covered_to(lo) - lo).min(len)
    }

    pub fn unlock_all(&self) {
        let mut m = self.inner.lock().unwrap();
        m.lock_new = false;
        m.vmas.values_mut().for_each(|v| v.flags &= !LOCKED);
    }

    /// Bytes under mlock (VmLck), and whether new mappings are locked too.
    pub fn locked(&self) -> (u64, bool) {
        let m = self.inner.lock().unwrap();
        (m.locked(), m.lock_new)
    }

    /// Touches the pages of [lo, hi), so that they are in memory. As on Linux, a mapping is
    /// left at the first that cannot be read: etcd maps 10 GB of a file of 16 KB.
    pub fn populate(&self, lo: u64, hi: u64) {
        let mut m = self.inner.lock().unwrap();
        let _ = m.touch(lo, hi);
        for (_, a, b, v) in m.pieces(lo, hi) {
            if v.page_prot() != PROT_NONE {
                (a..b).step_by(PAGE as usize).all(readable);
            }
        }
    }

    /// mincore: one byte per page of [lo, hi), 1 = in memory. Pages of files count as
    /// such (they are in Windows' file cache). Err(ENOMEM) if part of it is unmapped.
    pub fn residency(&self, lo: u64, hi: u64) -> Result<Vec<u8>, i32> {
        let m = self.inner.lock().unwrap();
        if !m.covered(lo, hi) {
            return Err(ENOMEM);
        }
        Ok(m.resident(lo, hi))
    }

    /// The mapped pages of [lo, hi) as (from, to, in memory, as in the file). A private page of a
    /// file counts as changed, but for code: what we changed there is not the program's doing.
    pub fn page_runs(&self, lo: u64, hi: u64) -> Vec<(u64, u64, bool, bool)> {
        let m = self.inner.lock().unwrap();
        let mut out: Vec<(u64, u64, bool, bool)> = Vec::new();
        for (_, a, b, v) in m.pieces(lo, hi) {
            if v.name == crate::cpu::STUB_VMA {
                continue;
            }
            let mut add = |a: u64, b: u64, there: bool| {
                let same = v.shared || v.is_code_of_file();
                match out.last_mut() {
                    Some(l) if (l.1, l.2, l.3) == (a, there, there && same) => l.1 = b,
                    _ => out.push((a, b, there, there && same)),
                }
            };
            if v.page_prot() == PROT_NONE {
                add(a, b, false);
                continue;
            }
            for from in (a..b).step_by(1 << 28) {
                let pages = m.resident(from, b.min(from + (1 << 28)));
                for (i, r) in pages.iter().enumerate() {
                    let at = from + i as u64 * PAGE;
                    add(at, at + PAGE, *r != 0);
                }
            }
        }
        out
    }

    /// `residency` for each VMA: (start, VMA, resident bytes) for smaps and VmRSS.
    pub fn resident_bytes(&self) -> Vec<(u64, Vma, u64)> {
        let m = self.inner.lock().unwrap();
        let count = |a, b| m.resident(a, b).iter().map(|r| *r as u64 * PAGE).sum();
        m.vmas
            .iter()
            .map(|(&s, v)| {
                // a reservation of terabytes has nothing in memory
                let n = if v.page_prot() == PROT_NONE {
                    0
                } else {
                    count(s, v.end)
                };
                (s, v.clone(), n)
            })
            .collect()
    }

    /// Marks the mapping at `start` as an attachment of SysV segment `id`.
    pub fn set_shm(&self, start: u64, id: i32) {
        if let Some(v) = self.inner.lock().unwrap().vmas.get_mut(&start) {
            v.shm = id;
        }
    }

    /// shmdt: unmaps what is left of the segment attached at `addr`; its id.
    pub fn detach(&self, addr: u64) -> Result<Option<i32>, i32> {
        let mut m = self.inner.lock().unwrap();
        let of = m.attachments();
        let Some(id) = of.iter().find(|a| a.1 == addr).map(|a| a.0) else {
            return Ok(None);
        };
        for (_, _, lo, hi) in of.into_iter().filter(|a| (a.0, a.1) == (id, addr)) {
            m.sealed(lo, hi)?;
            m.unmap(lo, hi)?;
        }
        Ok(Some(id))
    }

    /// The SysV segments of this process (`forked`: of a child it forks now): one id for
    /// each attachment.
    pub fn attached(&self, forked: bool) -> Vec<i32> {
        let m = self.inner.lock().unwrap();
        let mut all: Vec<_> = (m.attachments().iter())
            .filter(|a| !forked || m.vmas[&a.2].flags & DONTFORK == 0)
            .map(|a| (a.0, a.1))
            .collect();
        all.sort();
        all.dedup();
        all.iter().map(|a| a.0).collect()
    }
}

impl Inner {
    fn locked(&self) -> u64 {
        (self.vmas.iter())
            .filter(|(_, v)| v.flags & LOCKED != 0)
            .map(|(s, v)| v.end - s)
            .sum()
    }

    /// End of the mapped memory that starts at `lo`.
    fn covered_to(&self, lo: u64) -> u64 {
        let mut cur = lo;
        while let Some((_, v)) = self.vma(cur) {
            cur = v.end;
        }
        cur
    }

    /// (segment id, address of its start, lo, hi) of each VMA made by shmat.
    fn attachments(&self) -> Vec<(i32, u64, u64, u64)> {
        (self.vmas.iter())
            .filter(|(_, v)| v.shm != 0)
            .filter_map(|(&s, v)| {
                let (b, view) = self.view_at(s)?;
                Some((v.shm, s.wrapping_sub(view.offset + (s - b)), s, v.end))
            })
            .collect()
    }

    fn resident(&self, lo: u64, hi: u64) -> Vec<u8> {
        let mut out = Vec::with_capacity(((hi - lo) / PAGE) as usize);
        for (_, a, b, v) in self.pieces(lo, hi) {
            let n = ((b - a) / PAGE) as usize;
            if v.file_like() && !v.name.starts_with("/dev/zero") && !v.name.starts_with("/SYSV") {
                out.resize(out.len() + n, 1);
                continue;
            }
            // SAFETY: plain integers; the call fills in the flags of our own pages.
            unsafe {
                let mut q: Vec<PSAPI_WORKING_SET_EX_INFORMATION> = vec![std::mem::zeroed(); n];
                for (i, e) in q.iter_mut().enumerate() {
                    e.VirtualAddress = (a + i as u64 * PAGE) as _;
                }
                let size = (n * size_of::<PSAPI_WORKING_SET_EX_INFORMATION>()) as u32;
                K32QueryWorkingSetEx(-1isize as _, q.as_mut_ptr().cast(), size);
                out.extend(q.iter().map(|e| (e.VirtualAttributes.Flags & 1) as u8));
            }
        }
        out
    }
}
