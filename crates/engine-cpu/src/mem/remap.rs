//! mremap.
use super::*;

const MAYMOVE: u32 = 1;
const FIXED: u32 = 2;
const DONTUNMAP: u32 = 4;

impl GuestMemory {
    /// mremap(2) with the MREMAP_* `flags`; `to` is the new address for MREMAP_FIXED.
    /// Shared pages move with their view, private ones are copied.
    pub fn remap(&self, old: u64, old_len: u64, new_len: u64, flags: u32, to: u64) -> R64 {
        let (mut old_len, new_len) = (page_up(old_len), page_up(new_len));
        let (may_move, fixed, keep) = (
            flags & MAYMOVE != 0,
            flags & FIXED != 0,
            flags & DONTUNMAP != 0,
        );
        if flags & !(MAYMOVE | FIXED | DONTUNMAP) != 0
            || (fixed || keep) && !may_move
            || keep && old_len != new_len
            || old & (PAGE - 1) != 0
            || new_len == 0
        {
            return Err(EINVAL);
        }
        let end = |a: u64, len: u64| a.checked_add(len).filter(|e| *e <= 1 << 47);
        let old_end = end(old, old_len).ok_or(EFAULT)?;
        if fixed {
            let to_end = end(to, new_len).ok_or(EINVAL)?;
            if to & (PAGE - 1) != 0 || (old < to_end && to < old_end) {
                return Err(EINVAL);
            }
        }
        let mut m = self.inner.lock().unwrap();
        let (_, v) = m.vma(old).ok_or(EFAULT)?;
        m.sealed(old, old_end.max(old + PAGE))?;
        if !fixed && !keep && new_len <= old_len {
            if new_len < old_len {
                m.unmap(old + new_len, old_end)?;
            }
            return Ok(old);
        }
        // shortcut: no MREMAP_DONTUNMAP of file pages, as before Linux 5.13 (V8 asks for its
        // code and has another way): the old ones would have to be read again, and rewritten
        // code cannot be copied, its jumps to the stubs are relative.
        if !v.shared && (old_len == 0 || keep && !v.is_anon()) {
            return Err(EINVAL);
        }
        if m.run_end(old) < old_end {
            return Err(EFAULT);
        }
        let more = new_len.saturating_sub(if keep { 0 } else { old_len });
        if m.over_limit(more, !v.shared && v.prot & PROT_WRITE != 0) {
            return Err(ENOMEM);
        }
        if fixed && m.overlaps(to, to + new_len) {
            m.sealed(to, to + new_len)?;
            m.unmap(to, to + new_len)?;
        }
        if new_len < old_len {
            m.unmap(old + new_len, old_end)?;
            old_len = new_len;
        }
        let old_end = old + old_len;
        if !fixed && !keep && old_len > 0 && !m.overlaps(old_end, old + new_len) {
            let (last, v) = m.vma(old_end - PAGE).ok_or(EFAULT)?;
            if m.ensure_reserved(old_end, old + new_len).is_ok()
                && m.add(old_end, old + new_len, &v, last, old_end).is_ok()
            {
                m.vmas.remove(&old_end);
                m.vmas.get_mut(&last).unwrap().end = old + new_len;
                return Ok(old);
            }
        }
        if !may_move {
            return Err(ENOMEM);
        }
        let new = m.place(
            if fixed { At::Fixed(to) } else { At::Any },
            new_len,
            v.shared,
        )?;
        let start = m.vma(old).ok_or(EFAULT)?.0;
        m.add(new, new + new_len, &v, start, old)?;
        if !v.shared {
            m.copy_pages(old, new, old_len, v.page_prot())?;
        }
        if !keep {
            m.unmap(old, old_end)?;
        } else if !v.shared {
            m.decommit(old, old_end)?;
            if v.page_prot() != PROT_NONE {
                m.commit(old, old_end, v.page_prot())?;
            }
        }
        Ok(new)
    }
}

type R64 = Result<u64, i32>;

impl Inner {
    pub(super) fn vma(&self, addr: u64) -> Option<(u64, Vma)> {
        let (&s, v) = self.vmas.range(..=addr).next_back()?;
        (v.end > addr).then(|| (s, v.clone()))
    }

    /// End of the mapping at `addr` as Linux sees it: neighbours that differ in nothing
    /// are one VMA there.
    fn run_end(&self, addr: u64) -> u64 {
        let Some((_, first)) = self.vma(addr) else {
            return addr;
        };
        let mut end = first.end;
        while let Some(v) = self.vmas.get(&end)
            && (v.prot, v.shared, v.flags, &v.name)
                == (first.prot, first.shared, first.flags, &first.name)
        {
            end = v.end;
        }
        end
    }

    /// Maps [lo, hi) like the VMA `v` that starts at `start`, with the contents that follow
    /// from address `at` on if it is shared (private pages are zero).
    fn add(&mut self, lo: u64, hi: u64, v: &Vma, start: u64, at: u64) -> Result<(), i32> {
        if v.shared {
            // `at` may be the end of the mapping: the view before it tells the object
            let from = if at == v.end { at - 1 } else { at };
            let (base, view) = self.view_at(from).ok_or(EFAULT)?;
            let (obj, offset) = (view.obj.clone(), view.offset + (at - base));
            self.show(lo, hi, v.page_prot(), &obj, offset)?;
        } else if v.page_prot() != PROT_NONE {
            self.commit(lo, hi, v.prot)?;
        }
        let mut v = Vma {
            end: hi,
            ..v.clone()
        };
        if let Some(b) = &mut v.backing {
            b.offset += at - start;
        }
        v.file.skip(at - start);
        self.vmas.insert(lo, v);
        Ok(())
    }

    /// Copies the committed pages of private [old, old + len) to `new` and gives them `prot`.
    fn copy_pages(&self, old: u64, new: u64, len: u64, prot: u32) -> Result<(), i32> {
        let mut cur = old;
        while cur < old + len {
            // SAFETY: querying our own address range into a local struct.
            let mbi = unsafe {
                let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
                VirtualQuery(cur as _, &mut mbi, size_of::<MEMORY_BASIC_INFORMATION>());
                mbi
            };
            let end = (mbi.BaseAddress as u64 + mbi.RegionSize as u64).clamp(cur + PAGE, old + len);
            if mbi.State == MEM_COMMIT {
                let (at, n) = (cur - old + new, end - cur);
                self.commit(at, at + n, PROT_READ | PROT_WRITE)?;
                if prot == PROT_NONE {
                    self.commit(cur, end, PROT_READ)?;
                }
                // SAFETY: both ranges are committed and readable/writable, do not overlap,
                // and the lock keeps them mapped.
                unsafe {
                    std::ptr::copy_nonoverlapping(cur as *const u8, at as *mut u8, n as usize)
                };
            }
            cur = end;
        }
        if prot == PROT_NONE {
            self.noaccess(new, new + len)
        } else {
            self.commit(new, new + len, prot)
        }
    }
}
