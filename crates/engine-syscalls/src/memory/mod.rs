//! The memory system calls: mmap, mprotect, mremap, msync, mincore, madvise, mlock, mseal,
//! membarrier, and what /proc shows of the mappings.
use crate::guest::fill;
use crate::vfs::{Dev, FileKind, OpenFile};
use crate::{Flow, Process, R};
use engine_abi::errno::*;
use engine_abi::flags::*;
use engine_cpu::elf::Library;
use engine_cpu::mem::{self, At, Backing, page_down, page_up};
use engine_cpu::section::{Bytes, Object};
use engine_vfs::Node;
use engine_vfs::overlay::Comps;
use std::fmt::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use windows_sys::Win32::System::Threading::{
    FlushProcessWriteBuffers, GetCurrentProcess, GetCurrentThread, GetProcessAffinityMask,
    SetThreadAffinityMask,
};

const MAP_SHARED_VALIDATE: u32 = 3;
const MAP_32BIT: u32 = 0x40;
const MAP_LOCKED: u32 = 0x2000;
const MAP_HUGETLB: u32 = 0x40000;
/// The flags of kernels before MAP_SHARED_VALIDATE (LEGACY_MAP_MASK).
const MAP_OLD: u32 = MAP_SHARED
    | MAP_PRIVATE
    | MAP_FIXED
    | MAP_ANONYMOUS
    | MAP_GROWSDOWN
    | MAP_32BIT
    | 0x80 // ABOVE4G
    | 0x1800 // DENYWRITE, EXECUTABLE
    | MAP_LOCKED
    | MAP_NORESERVE
    | MAP_POPULATE
    | 0x10000 // NONBLOCK
    | MAP_STACK
    | MAP_HUGETLB
    | 0x3f << 26; // huge page size

/// Files and mappings from this size on are shown instead of copied, if they are part of an
/// image: opening a file for that costs 10 ms and more (virus scanners).
pub const LARGE: u64 = 16 << 20;
/// Files of an image, or parts of one, from this size on are mapped, not read.
pub const SHOWN: u64 = 32 << 10;

fn ok() -> R<Flow> {
    Ok(Flow::Ret(0))
}

/// Reads the file from `off` on over writable guest memory [at, at + n), up to its end.
fn load(p: &Process, f: &OpenFile, off: u64, at: u64, n: u64) -> R<()> {
    let n = n.min(f.size().saturating_sub(off)) as usize;
    let (mut done, d) = (0, f.direct_io(false));
    while done < n {
        let from = Some(off + done as u64);
        match fill(&p.mem, at + done as u64, n - done, d, |b| f.read(b, from))? {
            0 => break,
            k => done += k,
        }
    }
    Ok(())
}

pub fn mmap(p: &Process, a: [u64; 6]) -> R<Flow> {
    let (addr, len, prot, flags, off) = (a[0], a[1], a[2] as u32, a[3] as u32, a[5]);
    if off & 0xfff != 0 {
        return Err(EINVAL);
    }
    let anon = flags & MAP_ANONYMOUS != 0;
    let f = (!anon).then(|| p.fd(a[4])).transpose()?;
    if f.as_ref().is_some_and(|f| f.is_path()) {
        return Err(EBADF);
    }
    if len == 0 {
        return Err(EINVAL);
    }
    if len > page_down(u64::MAX) {
        return Err(ENOMEM);
    }
    // no file has pages behind the largest offset
    if !anon
        && off
            .checked_add(page_up(len))
            .is_none_or(|e| e > i64::MAX as u64)
    {
        return Err(EOVERFLOW);
    }
    let shared = match flags & 0xf {
        MAP_PRIVATE => false,
        MAP_SHARED => true,
        // MAP_SYNC needs a DAX file system (InnoDB probes it for its redo log).
        MAP_SHARED_VALIDATE if !anon && flags & !MAP_OLD != 0 => return Err(EOPNOTSUPP),
        MAP_SHARED_VALIDATE if !anon => true,
        _ => return Err(EINVAL),
    };
    if flags & MAP_HUGETLB != 0 {
        return Err(if anon { ENOMEM } else { EINVAL }); // there are no huge pages
    }
    let at = if flags & MAP_FIXED_NOREPLACE != 0 {
        At::NoReplace(addr)
    } else if flags & MAP_FIXED != 0 {
        At::Fixed(addr)
    } else if flags & MAP_32BIT != 0 {
        At::Low(addr)
    } else {
        At::Hint(addr)
    };
    let limit = (flags & MAP_LOCKED != 0)
        .then(|| lock_limit(p))
        .transpose()?;
    let start = match &f {
        // MAP_STACK (thread stacks) is unnamed on Linux: only the main stack is
        // "[stack]", and musl Ruby takes the first "[stack]" line as its own.
        None if !shared => p.mem.map_at(at, len, prot, "")?,
        None => map_zero(p, at, len, prot, true, "/dev/zero (deleted)")?,
        Some(f) => map_file(p, at, len, prot, shared, f, off)?,
    };
    if flags & MAP_FIXED != 0 {
        crate::sysvshm::sync(p); // it may have been put over a segment
    }
    if flags & MAP_GROWSDOWN != 0 && anon && !shared {
        p.mem.grows_down(start);
        crate::watch_faults(); // the fault that makes it grow may be on this very stack
    }
    if let Some(max) = limit
        && let Err(e) = p.mem.lock(start, start + page_up(len), max, false)
    {
        let _ = p.mem.unmap(start, len);
        return Err(if e == ENOMEM { EAGAIN } else { e });
    }
    if flags & MAP_POPULATE != 0 {
        p.mem.populate(start, start + page_up(len));
    }
    Ok(Flow::Ret(start))
}

fn map_zero(p: &Process, at: At, len: u64, prot: u32, write: bool, name: &str) -> R<u64> {
    let size = page_up(len);
    let obj = Arc::new(Object {
        handle: crate::shm::anon_section(size)?,
        ino: 0,
        id: engine_cpu::section::new_id(),
        size,
        write,
        exec: true,
        image: false,
    });
    p.mem.map_shared(at, len, prot, &obj, 0, name)
}

fn map_file(
    p: &Process,
    at: At,
    len: u64,
    prot: u32,
    shared: bool,
    f: &Arc<OpenFile>,
    off: u64,
) -> R<u64> {
    if !f.readable() || shared && prot & PROT_WRITE != 0 && !f.writable() {
        return Err(EACCES);
    }
    if matches!(
        f.kind,
        FileKind::Dir { .. }
            | FileKind::Stdio(_)
            | FileKind::Pipe(_)
            | FileKind::Mq(_)
            | FileKind::Dev(Dev::Null | Dev::Full | Dev::Random | Dev::Tty)
    ) {
        return Err(ENODEV);
    }
    match &f.kind {
        FileKind::Packet(k) => return k.map(at, len, prot, off),
        FileKind::Uring(u) => return u.map(p, at, len, prot, off),
        _ => {}
    }
    let name = String::from_utf8_lossy(&p.file_path(f)).into_owned();
    // Code of a read-only file has its system calls rewritten, so it is a private copy.
    // shortcut: later changes of the file do not show there.
    let copy = prot & PROT_EXEC != 0 && !f.writable();
    let of_file = |start: u64| {
        if let FileKind::Host { node, .. } = &f.kind {
            let id = mem::FileId {
                dev: engine_vfs::Overlay::device(node),
                ino: node.st_ino(),
                offset: off,
            };
            p.mem.set_file(start, start + page_up(len), id);
        }
    };
    match &f.kind {
        FileKind::Dev(Dev::Zero) if shared => {
            return map_zero(p, at, len, prot, f.writable(), &name);
        }
        FileKind::Host { file, .. } if shared && !copy => {
            let exec = prot & PROT_EXEC != 0;
            // a sealed memfd gives no new writable mapping, also not later through mprotect
            let sealed = f.seals.as_ref().is_some_and(|s| {
                s.get() & (crate::memfd::SEAL_WRITE | crate::memfd::SEAL_FUTURE_WRITE) != 0
            });
            if sealed && prot & PROT_WRITE != 0 {
                return Err(EPERM);
            }
            let obj = Object::file(file.file()?, f.writable() && !sealed, exec).ok_or(EACCES)?;
            let start = p.mem.map_shared(at, len, prot, &obj, off, &name)?;
            of_file(start);
            return Ok(start);
        }
        _ => {} // shortcut: shared mappings of virtual files are private copies
    }
    // a file of the image is shown, until it is written to
    let whole = page_down(f.size().saturating_sub(off).min(len));
    let wine = engine_cpu::userland::is_wine(&name);
    if let At::Fixed(a) = at
        && prot & PROT_EXEC != 0
        && !(wine || p.mem.patches_late() || engine_cpu::a64::active())
        && p.mem.covered(a, len) == 0
    {
        p.mem.stubs_away();
        p.mem.patch_late(); // it may be moved before it runs
    }
    let later = prot & PROT_EXEC != 0 && p.mem.patches_late();
    let code = prot & PROT_EXEC != 0 && !later;
    let shown = match &f.kind {
        FileKind::Host { .. } if wine && code => None, // is changed more than others
        FileKind::Host { node, .. } if whole >= SHOWN && prot & PROT_WRITE == 0 => {
            show_image(p, node, at, (len, whole), code, off, &name)
        }
        _ => None,
    };
    // the rest of the last page has the file's bytes too
    let len = page_up(len);
    let done = shown.map_or(0, |_| if code { len } else { whole });
    let start = match shown {
        Some(a) => a,
        None => p.mem.map_at(at, len, PROT_READ | PROT_WRITE, &name)?,
    };
    if matches!(f.kind, FileKind::Host { .. }) {
        let backing = Backing {
            file: f.clone(),
            offset: off,
        };
        p.mem.set_backing(start, backing);
        of_file(start);
    }
    load(p, f, off + done, start + done, len - done)?;
    if wine && (code || prot & PROT_WRITE != 0) {
        engine_cpu::userland::move_page_of_wine(&p.mem, start, len, code);
    }
    if code && shown.is_none() {
        rewrite_exec(p, start, len, Some((f, off))).map_err(|e| {
            eprintln!("winlinux: rewrite of {name} failed: {e}");
            ENOMEM
        })?;
    }
    if later {
        p.mem.set_later(start, start + len, true);
    }
    if prot != PROT_READ | PROT_WRITE {
        p.mem.protect(start, len, prot)?;
    }
    let have = page_up(f.size().saturating_sub(off));
    if have < len && matches!(f.kind, FileKind::Host { .. }) {
        p.mem.beyond(start + have, start + len, true)?;
    }
    Ok(start)
}

/// Code that was left as it is in the file is about to run: now it is changed. False = the
/// program may not run what is at `addr`.
pub fn first_run(p: &Process, addr: u64) -> bool {
    static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _one = ONE.lock().unwrap();
    let Some((start, v)) = p.mem.vma_at(addr) else {
        return false;
    };
    if v.flags & mem::LATER == 0 || v.prot & PROT_EXEC == 0 {
        return v.prot & PROT_EXEC != 0; // another thread was faster
    }
    let done = p
        .mem
        .protect(start, v.end - start, PROT_READ | PROT_WRITE)
        .is_ok()
        && rewrite_mapped(p, start, v.end).is_ok();
    p.mem.run_now(start, v.end, v.prot).is_ok() && done
}

/// The guest touched the page of `addr` behind the end of a mapped file: is it there by now?
/// Only a private mapping needs that; a shared one shows it by itself.
/// shortcut: not for code, nor in a fork child, which does not know the file.
pub fn has_grown(p: &Process, addr: u64) -> bool {
    let grown = || {
        let (start, v) = p.mem.vma_at(addr)?;
        let b = v.backing.filter(|_| v.prot & PROT_EXEC == 0)?;
        let f = b.file.downcast::<OpenFile>().ok()?;
        let end = v
            .end
            .min(start + page_up(f.size().saturating_sub(b.offset)));
        if addr >= end {
            return None;
        }
        p.mem.beyond(start, end, false).ok()?;
        load(p, &f, b.offset, start, end - start).ok()?;
        p.mem.protect(start, end - start, v.prot).ok()
    };
    grown().is_some()
}

/// A file of the image, whose bytes never change.
pub struct ImageFile {
    pub bytes: Bytes,
    pub blob: [u8; 32],
    /// Large files are not copied where they need no change, so there it can be mapped to run.
    pub large: Option<Arc<Object>>,
}

pub fn image_file(p: &Process, node: &Node) -> Option<ImageFile> {
    let (f, blob) = p.vfs.ov.image_file(node).ok()??;
    let large = match node.inode.size >= LARGE {
        true => Some(Object::image(&f)?),
        false => None,
    };
    let bytes = Bytes::of(&f)?;
    Some(ImageFile { bytes, blob, large })
}

/// Maps `len` bytes of an image's file from `off` on, `whole` of them full pages, for
/// reading, or `code` with its changes, for writing still. None = copy it.
fn show_image(
    p: &Process,
    node: &Node,
    at: At,
    (len, whole): (u64, u64),
    code: bool,
    off: u64,
    name: &str,
) -> Option<u64> {
    if !code {
        let (f, _) = p.vfs.ov.image_file(node).ok()??;
        let o = Object::image_data(&f)?;
        let all = [(0, whole)];
        return p.mem.map_image(at, len, name, &o, off, &all).ok();
    }
    let f = image_file(p, node)?;
    let l = Library {
        name,
        data: &f.bytes,
        blob: &f.blob,
        image: f.large.as_ref(),
    };
    engine_cpu::elf::map_library(&p.mem, p.cpu(), at, len, &l, off)
}

/// Rewrites newly executable code; of a file mapping only its SHF_EXECINSTR
/// sections, since an executable segment may also hold .dynstr/.rela/.rodata
/// that the linear sweep would corrupt (D98).
fn rewrite_exec(
    p: &Process,
    start: u64,
    len: u64,
    file: Option<(&OpenFile, u64)>,
) -> Result<(), String> {
    let read =
        |f: &OpenFile, at: u64, b: &mut [u8]| f.read(b, Some(at)).is_ok_and(|n| n == b.len());
    // a function is what the file says; elsewhere there may be data
    let known = |a: u64, b: u64| match file {
        Some((f, off)) => engine_cpu::functions::functions(&|at, b| read(f, at, b), off + a, b - a),
        None => vec![],
    };
    let parts = file
        .and_then(|(f, off)| engine_cpu::elf::code_ranges(&|at, b| read(f, at, b), off, len))
        .unwrap_or_else(|| vec![(0, len)]);
    let for_windows = match file {
        Some((f, _)) => {
            let mut magic = [0; 4];
            read(f, 0, &mut magic) && magic != *b"\x7fELF"
        }
        None => p.mem.windows_program(start).is_some(),
    };
    for (a, b) in parts {
        if for_windows {
            engine_cpu::userland::move_page(&p.mem, start + a, b - a);
        }
        p.cpu()
            .on_exec_mapping(&p.mem, start + a, b - a, &known(a, b))?;
    }
    Ok(())
}

/// Is [lo, hi) a copy that the program made of code which it has mapped from a file (CRaC's
/// restorer moves out of the way like that)? Then our changes are in it, with jumps that lead
/// nowhere from here: it gets what is in the file, and changes that need no stubs.
fn copy_of_code(p: &Process, lo: u64, hi: u64) -> bool {
    if engine_cpu::a64::active() || p.mem.vma_at(lo).is_none_or(|(_, v)| !v.is_anon()) {
        return false;
    }
    let len = hi - lo;
    // SAFETY: both ranges are mapped and readable, checked right before.
    let bytes = |at: u64| unsafe { std::slice::from_raw_parts(at as *const u8, len as usize) };
    let of = p.mem.vmas().into_iter().find_map(|(s, v)| {
        let same = v.is_code_of_file()
            && v.end - s == len
            && p.mem.check(s, len, PROT_READ)
            && bytes(s) == bytes(lo);
        same.then_some(v.backing)?
    });
    let Some((f, off)) = of.and_then(|b| Some((b.file.downcast::<OpenFile>().ok()?, b.offset)))
    else {
        return false;
    };
    load(p, &f, off, lo, len).is_ok() && engine_cpu::rewrite::rewrite_copy(&p.mem, lo, len).is_ok()
}

/// `rewrite_exec` of what is mapped at [lo, hi) and may be written.
fn rewrite_mapped(p: &Process, lo: u64, hi: u64) -> R<()> {
    let file = p.mem.vma_at(lo).and_then(|(s, v)| {
        let b = v.backing?;
        let f = b.file.downcast::<OpenFile>().ok()?;
        Some((f, b.offset + (lo - s)))
    });
    rewrite_exec(p, lo, hi - lo, file.as_ref().map(|(f, o)| (&**f, *o))).map_err(|e| {
        eprintln!("winlinux: rewrite at {lo:#x} failed: {e}");
        ENOMEM
    })
}

pub fn mprotect(p: &Process, addr: u64, len: u64, prot: u32) -> R<Flow> {
    if addr & 0xfff != 0 {
        return Err(EINVAL);
    }
    if len > page_down(u64::MAX) || addr.checked_add(page_up(len)).is_none() {
        return Err(ENOMEM);
    }
    let len = page_up(len);
    if prot & PROT_EXEC != 0 {
        // Newly executable loaded code (loader without PROT_EXEC at mmap time):
        // rewrite only the pieces that hold it; JIT/stack memory and code that is
        // already executable are left alone (D-G4/D-G5, mem.rs exec_sweep_ranges).
        // Nothing behind a hole: mprotect stops there.
        for (lo, hi) in p.mem.exec_sweep_ranges(addr, p.mem.covered(addr, len)) {
            p.mem.protect(lo, hi - lo, PROT_READ | PROT_WRITE)?;
            if copy_of_code(p, lo, hi) {
                continue; // whether the code there has run already or not
            }
            if p.mem.patches_late() {
                p.mem.set_later(lo, hi, true);
            } else {
                rewrite_mapped(p, lo, hi)?;
            }
        }
    }
    p.mem.protect(addr, len, prot)?;
    ok()
}

/// The memory policy of the one node there is, node 0. Every policy that Linux accepts
/// means the same here. shortcut: get_mempolicy always answers MPOL_DEFAULT.
pub fn mempolicy(p: &Process, nr: u64, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
    let nodes = |at: u64, max: u64| -> R<u64> {
        let max = max.saturating_sub(1); // the kernel ignores the last bit
        if at == 0 || max == 0 {
            return Ok(0);
        }
        if max > 8 * 4096 {
            return Err(EINVAL);
        }
        let mut set = 0;
        for w in 0..max.div_ceil(64) {
            let mut v: u64 = crate::guest::read_val(m, at + w * 8)?;
            if w == max / 64 {
                v &= (1 << (max % 64)) - 1;
            }
            if w > 0 && v != 0 {
                return Err(EINVAL);
            }
            set |= v;
        }
        Ok(set)
    };
    // DEFAULT, PREFERRED, BIND, INTERLEAVE, LOCAL, PREFERRED_MANY, WEIGHTED_INTERLEAVE
    let check = |mode: u32, set: u64| {
        let flags = mode & 0xe000; // STATIC_NODES, RELATIVE_NODES, NUMA_BALANCING
        let both = flags & 0xc000 == 0xc000;
        match mode & !flags {
            _ if both || set & !1 != 0 => Err(EINVAL),
            0 | 4 if set != 0 || flags != 0 => Err(EINVAL),
            0 | 1 | 4 => Ok(()),
            2 | 3 | 5 | 6 if set != 0 => Ok(()),
            _ => Err(EINVAL),
        }
    };
    if nr == 238 {
        check(a[0] as u32, nodes(a[1], a[2])?)?;
        return ok();
    }
    if nr == 237 {
        let end = a[0].checked_add(page_up(a[1])).ok_or(EINVAL)?;
        if a[0] & 0xfff != 0 || a[5] & !7 != 0 {
            return Err(EINVAL);
        }
        if a[5] & 4 != 0 {
            return Err(EPERM); // MPOL_MF_MOVE_ALL needs CAP_SYS_NICE
        }
        check(a[2] as u32, nodes(a[3], a[4])?)?;
        if end > a[0] {
            p.mem.residency(a[0], end).map_err(|_| EFAULT)?;
        }
        return ok();
    }
    // MPOL_F_NODE 1, F_ADDR 2, F_MEMS_ALLOWED 4
    let flags = a[4];
    if flags & !7 != 0
        || flags & 4 != 0 && flags & 3 != 0
        || a[1] != 0 && a[2] < 1
        || flags & 2 == 0 && a[3] != 0
        || flags == 1
    // the next node of an interleaving that was not asked for
    {
        return Err(EINVAL);
    }
    if flags & 2 != 0 && p.mem.vma_at(a[3]).is_none() {
        return Err(EFAULT);
    }
    if a[0] != 0 && flags & 4 == 0 {
        crate::guest::write_val(m, a[0], &0u32)?; // the policy, or the node
    }
    if a[1] != 0 {
        let words = a[2].saturating_sub(1).div_ceil(64).min(512);
        for w in 0..words {
            let v = (w == 0 && flags & 4 != 0) as u64;
            crate::guest::write_val(m, a[1] + w * 8, &v)?;
        }
    }
    ok()
}

pub fn munmap(p: &Process, addr: u64, len: u64) -> R<Flow> {
    if len != 0 && page_up(len) == 0 {
        return Err(EINVAL); // so long that it wraps around
    }
    p.mem.unmap(addr, len)?;
    p.cpu().on_code_invalidate(addr, len);
    crate::sysvshm::sync(p);
    ok()
}

/// mremap(old, old_len, new_len, flags, new)
pub fn mremap(p: &Process, a: [u64; 6]) -> R<Flow> {
    let new = p.mem.remap(a[0], a[1], a[2], a[3] as u32, a[4])?;
    let (from, to) = (new + page_up(a[1]), new + page_up(a[2]));
    // what was in either place is not there any more
    p.cpu().on_code_invalidate(a[0], page_up(a[1]));
    p.cpu().on_code_invalidate(new, page_up(a[2]));
    // a private file mapping that grew shows more of its file
    if from < to
        && let Some((s, v)) = p.mem.vma_at(from)
        && let Some(b) = &v.backing
        && let Some(f) = b.file.downcast_ref::<OpenFile>()
    {
        p.mem.protect(from, to - from, PROT_READ | PROT_WRITE)?;
        load(p, f, b.offset + (from - s), from, to - from)?;
        p.mem.protect(from, to - from, v.prot)?;
    }
    Ok(Flow::Ret(new))
}

/// remap_file_pages(2), which Linux also only emulates with a new mapping.
pub fn remap_file_pages(p: &Process, a: [u64; 6]) -> R<Flow> {
    let (addr, len) = (page_down(a[0]), page_down(a[1]));
    let offset = a[3].checked_mul(mem::PAGE).ok_or(EINVAL)?;
    if a[2] != 0 || offset.checked_add(len).is_none() {
        return Err(EINVAL);
    }
    p.mem.show_other(addr, len, offset)?;
    p.cpu().on_code_invalidate(addr, len);
    ok()
}

/// msync(2): writes shared file views in the range back to their files.
pub fn msync(p: &Process, addr: u64, len: u64, flags: u64) -> R<Flow> {
    const MS_ASYNC: u64 = 1;
    const MS_INVALIDATE: u64 = 2;
    const MS_SYNC: u64 = 4;
    if addr & 0xfff != 0 || flags & !7 != 0 || flags & (MS_ASYNC | MS_SYNC) == MS_ASYNC | MS_SYNC {
        return Err(EINVAL);
    }
    let end = addr.checked_add(page_up(len)).ok_or(ENOMEM)?;
    let (disk, busy) = (flags & MS_SYNC != 0, flags & MS_INVALIDATE != 0);
    p.mem.sync(addr, end, disk, busy)?;
    ok()
}

/// mincore(2): one byte per page, 1 = resident.
pub fn mincore(p: &Process, addr: u64, len: u64, vec: u64) -> R<Flow> {
    if addr & 0xfff != 0 {
        return Err(EINVAL);
    }
    if len != 0 && page_up(len) == 0 {
        return Err(ENOMEM);
    }
    let end = addr.checked_add(page_up(len)).ok_or(ENOMEM)?;
    let v = p.mem.residency(addr, end)?;
    crate::guest::write(&p.mem, vec, &v)?;
    ok()
}

pub fn madvise(p: &Process, addr: u64, len: u64, advice: i32) -> R<Flow> {
    // KSM (12, 13), HWPOISON and SOFT_OFFLINE (100, 101) are not configured
    if !matches!(advice, 0..=4 | 8..=11 | 14..=25 | 102 | 103) {
        return Err(EINVAL);
    }
    let size = page_up(len);
    let end = addr.checked_add(size).ok_or(EINVAL)?;
    if addr & 0xfff != 0 || len > 0 && size == 0 {
        return Err(EINVAL);
    }
    if len == 0 {
        return ok();
    }
    let flag =
        |set, clear, ok: &dyn Fn(&mem::Vma) -> R<()>| p.mem.set_flags(addr, end, set, clear, ok);
    match advice {
        // DONTNEED, FREE, DONTNEED_LOCKED
        MADV_DONTNEED | MADV_FREE | 24 => {
            let refill = &mut |dst: &mut [u8], b: &Backing, off: u64| {
                let Some(f) = b.file.downcast_ref::<OpenFile>() else {
                    return;
                };
                let mut done = 0;
                while done < dst.len() {
                    match f.read(&mut dst[done..], Some(off + done as u64)) {
                        Ok(k) if k > 0 => done += k,
                        _ => break, // past EOF stays zero
                    }
                }
            };
            p.mem
                .discard(addr, end, advice == MADV_FREE, advice == 24, refill)?;
        }
        9 => p.mem.punch_hole(addr, end)?, // REMOVE
        10 => flag(mem::DONTFORK, 0, &|_| Ok(()))?,
        11 => flag(0, mem::DONTFORK, &|_| Ok(()))?, // DOFORK
        // WIPEONFORK
        18 => flag(mem::WIPEONFORK, 0, &|v| {
            if v.is_anon() { Ok(()) } else { Err(EINVAL) }
        })?,
        19 => flag(0, mem::WIPEONFORK, &|_| Ok(()))?, // KEEPONFORK
        // COLD, PAGEOUT
        20 | 21 => flag(0, 0, &|v| {
            if v.flags & mem::LOCKED != 0 {
                Err(EINVAL)
            } else {
                Ok(())
            }
        })?,
        // POPULATE_READ, POPULATE_WRITE
        22 | 23 => {
            flag(0, 0, &|_| Ok(()))?;
            p.mem.populate(addr, end);
        }
        102 | 103 => p.mem.guard(addr, end, advice == 102)?,
        _ => flag(0, 0, &|_| Ok(()))?, // hints
    }
    ok()
}

/// RLIMIT_MEMLOCK as it holds for the caller; EPERM if it may lock nothing.
pub(crate) fn lock_limit(p: &Process) -> R<u64> {
    const CAP_IPC_LOCK: u32 = 14;
    const MEMLOCK: u64 = 8;
    if p.cred.lock().unwrap().cap(CAP_IPC_LOCK) {
        return Ok(u64::MAX);
    }
    match crate::rlimit::get(MEMLOCK)?.rlim_cur {
        0 => Err(EPERM),
        n => Ok(n),
    }
}

/// mlock (149), munlock (150), mlock2 (325).
pub fn mlock(p: &Process, nr: u64, addr: u64, len: u64, flags: u64) -> R<Flow> {
    const MLOCK_ONFAULT: u64 = 1;
    if nr == 325 && flags & !MLOCK_ONFAULT != 0 {
        return Err(EINVAL);
    }
    let lo = page_down(addr);
    let hi = addr.checked_add(len).filter(|e| *e <= 1 << 47);
    let hi = page_up(hi.ok_or(if nr == 150 { EINVAL } else { ENOMEM })?);
    if nr == 150 {
        p.mem.set_flags(lo, hi, 0, mem::LOCKED, |_| Ok(()))?;
    } else {
        let limit = lock_limit(p)?;
        p.mem.lock(lo, hi, limit, nr == 325 && flags != 0)?;
    }
    ok()
}

/// mlockall(flags)
pub fn mlockall(p: &Process, flags: u64) -> R<Flow> {
    const CURRENT: u64 = 1;
    const FUTURE: u64 = 2;
    const ONFAULT: u64 = 4;
    if flags & !7 != 0 || flags & (CURRENT | FUTURE) == 0 {
        return Err(EINVAL);
    }
    let (now, later, lazy) = (
        flags & CURRENT != 0,
        flags & FUTURE != 0,
        flags & ONFAULT != 0,
    );
    p.mem.lock_all(now, later, lock_limit(p)?, lazy)?;
    ok()
}

/// mseal(addr, len, flags)
pub fn mseal(p: &Process, addr: u64, len: u64, flags: u64) -> R<Flow> {
    let end = addr.checked_add(page_up(len)).ok_or(EINVAL)?;
    if flags != 0 || addr & 0xfff != 0 || len > 0 && page_up(len) == 0 {
        return Err(EINVAL);
    }
    if len > 0 {
        p.mem.seal(addr, end)?;
    }
    ok()
}

/// This process may use MEMBARRIER_CMD_PRIVATE_EXPEDITED.
pub static BARRIER: AtomicBool = AtomicBool::new(false);

/// A barrier on the processors of other processes too: we run on each one once, and what
/// was running there was switched out for it.
/// shortcut: only the processors of our own affinity; more than 64 are not reached.
fn global_barrier() {
    // SAFETY: plain calls on our own process and thread, with locals to fill.
    unsafe {
        let (mut ours, mut system) = (0, 0);
        GetProcessAffinityMask(GetCurrentProcess(), &mut ours, &mut system);
        let mut before = 0;
        for cpu in (0..usize::BITS).filter(|c| ours >> c & 1 != 0) {
            let old = SetThreadAffinityMask(GetCurrentThread(), 1 << cpu);
            if before == 0 {
                before = old;
            }
        }
        if before != 0 {
            SetThreadAffinityMask(GetCurrentThread(), before);
        }
        FlushProcessWriteBuffers();
    }
}

/// membarrier(cmd, flags): Windows has the one for the threads of a process.
/// musl calls it without asking first, so it must work or fail.
pub fn membarrier(cmd: u64, flags: u64) -> R<Flow> {
    const GLOBAL: u64 = 1;
    const GLOBAL_EXPEDITED: u64 = 2;
    const REGISTER_GLOBAL_EXPEDITED: u64 = 4;
    const PRIVATE: u64 = 8;
    const REGISTER_PRIVATE: u64 = 16;
    match cmd as u32 as u64 {
        _ if flags as u32 != 0 => return Err(EINVAL),
        0 => {
            let global = GLOBAL | GLOBAL_EXPEDITED | REGISTER_GLOBAL_EXPEDITED;
            return Ok(Flow::Ret(global | PRIVATE | REGISTER_PRIVATE));
        }
        GLOBAL | GLOBAL_EXPEDITED => global_barrier(),
        // every process is reached, registered or not
        REGISTER_GLOBAL_EXPEDITED => {}
        REGISTER_PRIVATE => BARRIER.store(true, SeqCst),
        PRIVATE if !BARRIER.load(SeqCst) => return Err(EPERM),
        // SAFETY: no arguments; makes all processors that run our threads do a barrier.
        PRIVATE => unsafe { FlushProcessWriteBuffers() },
        _ => return Err(EINVAL),
    }
    ok()
}

/// /proc/self/map_files: a link for each mapping of a file. Gradle looks there for musl.
pub fn map_files(mem: &mem::GuestMemory) -> Vec<(String, String)> {
    (mem.vmas().into_iter())
        .filter(|(_, v)| v.file.ino != 0)
        .map(|(s, v)| (format!("{s:x}-{:x}", v.end), v.name))
        .collect()
}

/// The lines of smaps_rollup, in bytes; smaps has them too, but for the three parts of Pss.
const NUMBERS: [&str; 22] = [
    "Rss:",
    "Pss:",
    "Pss_Dirty:",
    "Pss_Anon:",
    "Pss_File:",
    "Pss_Shmem:",
    "Shared_Clean:",
    "Shared_Dirty:",
    "Private_Clean:",
    "Private_Dirty:",
    "Referenced:",
    "Anonymous:",
    "KSM:",
    "LazyFree:",
    "AnonHugePages:",
    "ShmemPmdMapped:",
    "FilePmdMapped:",
    "Shared_Hugetlb:",
    "Private_Hugetlb:",
    "Swap:",
    "SwapPss:",
    "Locked:",
];
const PARTS_OF_PSS: std::ops::Range<usize> = 3..6;

/// `NUMBERS` of a mapping with `rss` bytes in memory. There are no huge pages and no KSM here,
/// and what is shared with other processes is counted in full.
fn numbers(v: &mem::Vma, rss: u64) -> [u64; NUMBERS.len()] {
    let has = |b: bool| if b { rss } else { 0 };
    // what our changes to the code did to the pages is not said
    let clean = !v.shared && v.is_code_of_file();
    let in_memory = ["/dev/zero", "/dev/shm/", "/SYSV", "/memfd:"];
    let shmem = v.shared && (v.name.is_empty() || in_memory.iter().any(|p| v.name.starts_with(p)));
    let dirty = has(!clean);
    let mut n = [0; NUMBERS.len()];
    n[..12].copy_from_slice(&[
        rss,
        rss,
        dirty,
        has(v.is_anon()),
        has(!v.is_anon() && !shmem),
        has(shmem),
        0,
        has(v.shared),
        has(clean),
        has(!v.shared && !clean),
        rss,
        has(v.is_anon()),
    ]);
    n[21] = has(v.flags & mem::LOCKED != 0);
    n
}

/// Every mapping and its bytes in memory. Our stubs are no memory of the program: one that
/// saves itself (CRaC) puts back what it finds here, and its code gets stubs of its own then.
fn measured(mem: &mem::GuestMemory) -> Vec<(u64, mem::Vma, u64)> {
    let mut all = mem.resident_bytes();
    all.retain(|(_, v, _)| v.name != engine_cpu::cpu::STUB_VMA);
    all
}

fn number(out: &mut String, what: &str, bytes: u64) {
    let _ = writeln!(out, "{what:<16}{:8} kB", bytes / 1024);
}

/// /proc/self/smaps_rollup: the sums of smaps.
pub fn smaps_rollup(mem: &mem::GuestMemory) -> String {
    let all = measured(mem);
    let mut sum = [0; NUMBERS.len()];
    for (_, v, rss) in &all {
        let n = numbers(v, *rss);
        sum.iter_mut().zip(n).for_each(|(s, n)| *s += n);
    }
    let (lo, hi) = (
        all.first().map_or(0, |a| a.0),
        all.last().map_or(0, |a| a.1.end),
    );
    let line = format!("{lo:08x}-{hi:08x} ---p 00000000 00:00 0");
    let mut out = format!("{line:72} [rollup]\n");
    for (what, b) in NUMBERS.iter().zip(sum) {
        number(&mut out, what, b);
    }
    out
}

/// /proc/self/maps, or with `smaps` /proc/self/smaps.
pub fn maps(mem: &mem::GuestMemory, smaps: bool) -> String {
    let mut out = String::new();
    let all = if smaps {
        measured(mem)
    } else {
        mem.vmas().into_iter().map(|(s, v)| (s, v, 0)).collect()
    };
    for (s, v, rss) in all {
        let p = |b: u32, c: char| if v.prot & b != 0 { c } else { '-' };
        // Linux shows no guard VMA under the stack; a second "[stack]" line made
        // musl Ruby's get_main_stack take the guard page as the stack top.
        let name = if v.prot == 0 && v.name == "[stack]" {
            ""
        } else {
            &v.name
        };
        let (dev, ino) = (v.file.dev, v.file.ino);
        let line = format!(
            "{s:08x}-{:08x} {}{}{}{} {:08x} {:02x}:{:02x} {ino}",
            v.end,
            p(PROT_READ, 'r'),
            p(PROT_WRITE, 'w'),
            p(PROT_EXEC, 'x'),
            if v.shared { 's' } else { 'p' },
            v.file.offset,
            dev >> 8 & 0xfff,
            dev & 0xff,
        );
        // names begin in column 73
        let width = if name.is_empty() { 0 } else { 72 };
        let _ = writeln!(out, "{line:width$} {name}");
        if smaps {
            let locked = v.flags & mem::LOCKED != 0;
            number(&mut out, "Size:", v.end - s);
            number(&mut out, "KernelPageSize:", 4096);
            number(&mut out, "MMUPageSize:", 4096);
            for (i, (what, b)) in NUMBERS.iter().zip(numbers(&v, rss)).enumerate() {
                if !PARTS_OF_PSS.contains(&i) {
                    number(&mut out, what, b);
                }
            }
            out += "THPeligible:           0\nVmFlags:";
            for (on, f) in [
                (v.prot & PROT_READ != 0, " rd"),
                (v.prot & PROT_WRITE != 0, " wr"),
                (v.prot & PROT_EXEC != 0, " ex"),
                (v.shared, " sh"),
                (true, " mr mw me"),
                (locked, " lo"),
                (v.flags & mem::DONTFORK != 0, " dc"),
                (v.flags & mem::WIPEONFORK != 0, " wf"),
                (v.flags & mem::SEALED != 0, " sl"),
            ] {
                out += if on { f } else { "" };
            }
            out += " \n";
        }
    }
    if !smaps && !engine_cpu::a64::active() {
        out +=
            "ffffffffff600000-ffffffffff601000 --xp 00000000 00:00 0                  [vsyscall]\n";
    }
    out
}

/// Changes the size of an open file. Windows does not shorten one that has views, so ours
/// go for a moment. shortcut: EIO while another process has the file mapped.
pub fn set_len(p: &Process, file: &std::fs::File, len: u64) -> R<()> {
    let r = change_mapped(p, file, || file.set_len(len));
    r.map_err(|e| engine_vfs::overlay::io_errno(&e))
}

/// `change`s an open file; when Windows refuses that because of views, again without ours.
pub fn change_mapped(
    p: &Process,
    file: &std::fs::File,
    change: impl Fn() -> std::io::Result<()>,
) -> std::io::Result<()> {
    match change() {
        Err(e) if len_errno(&e) == MAPPED => {
            let id = engine_cpu::section::file_id(file);
            p.mem.without_views(id, change)
        }
        r => r,
    }
}

/// Not a Linux errno: the file has views (`len_errno`), for `open_node`.
const MAPPED: i32 = -1224;

/// The errno of a failed `File::set_len`, or MAPPED.
pub fn len_errno(e: &std::io::Error) -> i32 {
    const ERROR_USER_MAPPED_FILE: i32 = 1224;
    if e.raw_os_error() == Some(ERROR_USER_MAPPED_FILE) {
        MAPPED
    } else {
        engine_vfs::overlay::io_errno(e)
    }
}

/// `Vfs::open_node`, also with O_TRUNC of a file that is mapped here.
pub fn open_node(p: &Process, comps: Comps, node: Node, flags: u32) -> R<Arc<OpenFile>> {
    match p.vfs.open_node(comps.clone(), node.clone(), flags) {
        Err(MAPPED) => {
            let f = p.vfs.open_node(comps, node, flags & !O_TRUNC)?;
            if let FileKind::Host { file, .. } = &f.kind {
                set_len(p, file.file()?, 0)?;
            }
            Ok(f)
        }
        r => r,
    }
}
