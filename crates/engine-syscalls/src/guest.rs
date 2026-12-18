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

pub fn write(mem: &GuestMemory, addr: u64, b: &[u8]) -> R<()> {
    slice_mut(mem, addr, b.len())?.copy_from_slice(b);
    Ok(())
}

pub fn read_val<T: Copy>(mem: &GuestMemory, addr: u64) -> R<T> {
    let b = slice(mem, addr, size_of::<T>())?;
    // SAFETY: T is a plain-old-data kernel struct; b has size_of::<T>() bytes.
    Ok(unsafe { std::ptr::read_unaligned(b.as_ptr() as *const T) })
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
    loop {
        let page_end = (a | 0xfff) + 1;
        let chunk = slice(mem, a, (page_end - a) as usize)?;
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
