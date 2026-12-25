//! Guest memory access. Guest addresses are host addresses (identity mapping), so
//! every access is checked against the VMA table first (EFAULT otherwise).
use engine_abi::errno::*;
use engine_abi::flags::*;
use engine_cpu::GuestMemory;

pub type R<T> = Result<T, i32>;

pub const PATH_MAX: usize = 4096;

pub fn slice(mem: &GuestMemory, addr: u64, len: usize) -> R<&[u8]> {
    if len == 0 {
        return Ok(&[]);
    }
    if !mem.check(addr, len as u64, PROT_READ) {
        return Err(EFAULT);
    }
    // SAFETY: [addr, addr+len) is mapped readable; the guest thread is stopped in a
    // syscall, so nothing unmaps it while the borrow (tied to `mem`) is alive.
    Ok(unsafe { std::slice::from_raw_parts(addr as *const u8, len) })
}

#[allow(clippy::mut_from_ref)]
pub fn slice_mut(mem: &GuestMemory, addr: u64, len: usize) -> R<&mut [u8]> {
    if len == 0 {
        return Ok(&mut []);
    }
    if !mem.check(addr, len as u64, PROT_WRITE) {
        return Err(EFAULT);
    }
    // SAFETY: as in `slice`, and the range is writable. Callers never hold two
    // overlapping guest slices at once.
    Ok(unsafe { std::slice::from_raw_parts_mut(addr as *mut u8, len) })
}

// `slice`/`slice_mut` borrows are not fault-tolerant: host code that touches them
// while another guest thread unmaps the range crashes the process (D-G13). Hand them
// only to the OS (ReadFile/WriteFile/Winsock probe the buffer and fail cleanly);
// everything host code reads or writes goes through `copy`/`fill`/`drain`.

/// The bytes from `addr` on, `len` at most, that `prot` allows: a transfer stops where the
/// buffer does. EFAULT if there is none.
pub(crate) fn usable(mem: &GuestMemory, addr: u64, len: usize, prot: u32) -> R<usize> {
    if len == 0 || mem.check(addr, len as u64, prot) {
        return Ok(len);
    }
    let first = (4096 - (addr & 0xfff)) as usize;
    let ok = (0..)
        .map(|i| first + i * 4096)
        .take_while(|&n| n < len && mem.check(addr, n as u64, prot))
        .last();
    ok.ok_or(EFAULT)
}

/// Longest bounce buffer of one `fill`/`drain` (a longer request is a short read/write).
const BOUNCE: usize = 16 << 20;

/// Guest [addr, addr+len) copied into a new Vec (EFAULT if unmapped, also concurrently).
pub fn copy(mem: &GuestMemory, addr: u64, len: usize) -> R<Vec<u8>> {
    let mut v = vec![0u8; len];
    read(mem, addr, &mut v)?;
    Ok(v)
}

/// A read into guest memory by `f`, which returns the byte count. `direct`: only the
/// OS touches the buffer, so guest memory is passed through; otherwise `f` fills a
/// host bounce buffer that is copied out fault-tolerantly. A buffer that is only partly
/// there is filled up to its hole.
pub fn fill(
    mem: &GuestMemory,
    addr: u64,
    len: usize,
    direct: bool,
    f: impl FnOnce(&mut [u8]) -> R<usize>,
) -> R<usize> {
    let len = usable(mem, addr, len, PROT_WRITE)?; // EFAULT before any side effect
    if direct && !engine_cpu::theirs::covers(mem, addr, len) {
        return f(slice_mut(mem, addr, len)?);
    }
    let mut b = vec![0u8; len.min(BOUNCE)];
    let n = f(&mut b)?;
    write(mem, addr, &b[..n.min(b.len())])?;
    Ok(n)
}

/// A write of guest memory by `f` (see `fill`).
pub fn drain(
    mem: &GuestMemory,
    addr: u64,
    len: usize,
    direct: bool,
    f: impl FnOnce(&[u8]) -> R<usize>,
) -> R<usize> {
    let len = usable(mem, addr, len, PROT_READ)?;
    if direct {
        return f(slice(mem, addr, len)?);
    }
    f(&copy(mem, addr, len.min(BOUNCE))?)
}

/// Copies guest [addr, addr+out.len()) into `out` (EFAULT if unmapped, also when it
/// is unmapped concurrently).
pub fn read(mem: &GuestMemory, addr: u64, out: &mut [u8]) -> R<()> {
    let src = slice(mem, addr, out.len())?.as_ptr();
    // SAFETY: `out` is a host buffer; the guest source faults are caught.
    if unsafe { engine_cpu::cpu::copy_guest(out.as_mut_ptr(), src, out.len()) } {
        Ok(())
    } else {
        Err(EFAULT)
    }
}

pub fn write(mem: &GuestMemory, addr: u64, b: &[u8]) -> R<()> {
    let dst = slice_mut(mem, addr, b.len())?.as_mut_ptr();
    // SAFETY: `b` is a host buffer; guest destination faults are caught.
    if unsafe { engine_cpu::cpu::copy_guest(dst, b.as_ptr(), b.len()) }
        || engine_cpu::theirs::covers(mem, addr, b.len())
    {
        Ok(())
    } else {
        Err(EFAULT)
    }
}

pub fn read_val<T: Copy>(mem: &GuestMemory, addr: u64) -> R<T> {
    let mut v = std::mem::MaybeUninit::<T>::uninit();
    // SAFETY: v has size_of::<T>() writable bytes.
    let buf = unsafe { std::slice::from_raw_parts_mut(v.as_mut_ptr() as *mut u8, size_of::<T>()) };
    read(mem, addr, buf)?;
    // SAFETY: T is a plain-old-data kernel struct, fully initialised by `read`.
    Ok(unsafe { v.assume_init() })
}

pub fn write_val<T: Copy>(mem: &GuestMemory, addr: u64, v: &T) -> R<()> {
    // SAFETY: T is a plain-old-data kernel struct (no padding we care about leaking).
    let b = unsafe { std::slice::from_raw_parts(v as *const T as *const u8, size_of::<T>()) };
    write(mem, addr, b)
}

/// NUL-terminated string of at most `max` bytes (ENAMETOOLONG beyond).
pub fn cstr(mem: &GuestMemory, addr: u64, max: usize) -> R<Vec<u8>> {
    let mut out = Vec::new();
    let mut a = addr;
    let mut page = [0u8; 4096];
    loop {
        let page_end = (a | 0xfff) + 1;
        let chunk = &mut page[..(page_end - a) as usize];
        read(mem, a, chunk)?;
        if let Some(i) = chunk.iter().position(|&c| c == 0) {
            out.extend_from_slice(&chunk[..i]);
            return Ok(out);
        }
        out.extend_from_slice(chunk);
        if out.len() > max {
            return Err(ENAMETOOLONG);
        }
        a = page_end;
    }
}

pub fn path(mem: &GuestMemory, addr: u64) -> R<Vec<u8>> {
    let p = cstr(mem, addr, PATH_MAX)?;
    if p.len() >= PATH_MAX {
        return Err(ENAMETOOLONG);
    }
    Ok(p)
}

/// NULL-terminated array of string pointers (argv / envp).
pub fn str_array(mem: &GuestMemory, addr: u64) -> R<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    if addr == 0 {
        return Ok(out);
    }
    let mut total = 0;
    for i in 0.. {
        let p: u64 = read_val(mem, addr + i * 8)?;
        if p == 0 {
            break;
        }
        let s = cstr(mem, p, 128 * 1024)?;
        total += s.len() + 1;
        if total > 2 << 20 {
            return Err(E2BIG);
        }
        out.push(s);
    }
    Ok(out)
}
