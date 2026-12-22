//! GuestMemory semantics that need no guest code (madvise, mprotect policy helpers).
use engine_abi::errno::*;
use engine_abi::flags::*;
use engine_cpu::GuestMemory;
use engine_cpu::mem::{Backing, reserve_early};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use windows_sys::Win32::System::Memory::*;

/// One test at a time: they share the arena, so another could map into a hole just made.
fn mem() -> MutexGuard<'static, GuestMemory> {
    static M: OnceLock<Mutex<GuestMemory>> = OnceLock::new();
    M.get_or_init(|| Mutex::new(GuestMemory::new().unwrap()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

fn query(a: u64) -> MEMORY_BASIC_INFORMATION {
    // SAFETY: VirtualQuery writes into a local struct.
    unsafe {
        let mut mbi = std::mem::zeroed();
        VirtualQuery(a as _, &mut mbi, size_of::<MEMORY_BASIC_INFORMATION>());
        mbi
    }
}

fn bytes(a: u64, n: usize) -> &'static mut [u8] {
    // SAFETY: test ranges are mapped readable (and writable where written).
    unsafe { std::slice::from_raw_parts_mut(a as *mut u8, n) }
}

const P: u64 = 0x1000;

#[test]
fn dontneed_decommits_anon_and_keeps_protection() {
    let m = mem();
    let a = m
        .map(0, 8 * P, PROT_READ | PROT_WRITE, false, false, "")
        .unwrap();
    bytes(a, 8 * P as usize).fill(0x5A);
    m.protect(a, 8 * P, PROT_READ).unwrap();
    let mut never = |_: &mut [u8], _: &Backing, _: u64| panic!("anon must not refill");
    m.discard(a + 2 * P, a + 4 * P, false, &mut never).unwrap();
    assert!(bytes(a + 2 * P, 2 * P as usize).iter().all(|&b| b == 0));
    assert_eq!(bytes(a + P, 1)[0], 0x5A);
    assert_eq!(bytes(a + 4 * P, 1)[0], 0x5A);
    assert_eq!(query(a + 2 * P).Protect, PAGE_READONLY, "protection kept");
    // PROT_NONE pages: decommitted; a later mprotect(RW) sees zeros
    m.protect(a + 6 * P, 2 * P, PROT_NONE).unwrap();
    m.discard(a + 6 * P, a + 8 * P, false, &mut never).unwrap();
    assert_eq!(query(a + 6 * P).State, MEM_RESERVE);
    m.protect(a + 6 * P, 2 * P, PROT_READ | PROT_WRITE).unwrap();
    assert_eq!(bytes(a + 6 * P, 1)[0], 0);
    // gap => ENOMEM, but the mapped part is still discarded
    let b = m
        .map(0, 2 * P, PROT_READ | PROT_WRITE, false, false, "")
        .unwrap();
    bytes(b, 2 * P as usize).fill(1);
    m.unmap(b + P, P).unwrap();
    assert_eq!(m.discard(b, b + 2 * P, false, &mut never), Err(ENOMEM));
    assert_eq!(bytes(b, 1)[0], 0);
}

#[test]
fn dontneed_refills_private_file_pages() {
    let m = mem();
    let a = m
        .map(0, 4 * P, PROT_READ | PROT_WRITE, false, false, "/data/f")
        .unwrap();
    let file: Arc<dyn std::any::Any + Send + Sync> = Arc::new(7u32);
    m.set_backing(
        a,
        Backing {
            file,
            offset: 0x10000,
        },
    );
    bytes(a, 4 * P as usize).fill(0xEE);
    m.protect(a, 4 * P, PROT_READ).unwrap();
    let mut seen = Vec::new();
    let mut refill = |d: &mut [u8], b: &Backing, off: u64| {
        assert_eq!(b.file.downcast_ref::<u32>(), Some(&7));
        seen.push((off, d.len()));
        d.fill(0xF1);
    };
    m.discard(a + P, a + 3 * P, false, &mut refill).unwrap();
    assert_eq!(seen, vec![(0x10000 + P, 2 * P as usize)]);
    assert_eq!(bytes(a + P, 1)[0], 0xF1);
    assert_eq!(bytes(a, 1)[0], 0xEE);
    assert_eq!(query(a + P).Protect, PAGE_READONLY);
    // MADV_FREE (anon_only) leaves file pages alone
    let mut never = |_: &mut [u8], _: &Backing, _: u64| panic!("MADV_FREE refilled");
    m.discard(a, a + 4 * P, true, &mut never).unwrap();
    assert_eq!(bytes(a, 1)[0], 0xEE);
}

#[test]
fn exec_sweep_policy() {
    let m = mem();
    // JIT-style anonymous memory and stacks are never scanned
    let j = m
        .map(0, 2 * P, PROT_READ | PROT_WRITE, false, false, "")
        .unwrap();
    bytes(j, 2).copy_from_slice(&[0x0F, 0x05]);
    assert!(m.exec_sweep_ranges(j, 2 * P).is_empty());
    let st = m
        .map(0, P, PROT_READ | PROT_WRITE, false, false, "[stack]")
        .unwrap();
    assert!(m.exec_sweep_ranges(st, P).is_empty());
    // file mappings: only the pieces that are not executable yet
    let f = m
        .map(0, 4 * P, PROT_READ | PROT_WRITE, false, false, "/lib/x.so")
        .unwrap();
    m.protect(f, P, PROT_READ | PROT_EXEC).unwrap();
    assert_eq!(m.exec_sweep_ranges(f, 4 * P), vec![(f + P, f + 4 * P)]);
    // anonymous region that starts with an ELF header (unpacker): scanned
    let u = m
        .map(0, 4 * P, PROT_READ | PROT_WRITE, false, false, "")
        .unwrap();
    bytes(u, 4).copy_from_slice(b"\x7fELF");
    m.protect(u, P, PROT_READ).unwrap();
    assert_eq!(
        m.exec_sweep_ranges(u + 2 * P, 2 * P),
        vec![(u + 2 * P, u + 4 * P)]
    );
}

#[test]
fn mprotect_mixed_shared_private_applies_both() {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    let m = mem();
    // SAFETY: pagefile-backed section, handle handed to map_shared.
    let s = unsafe {
        CreateFileMappingW(
            INVALID_HANDLE_VALUE,
            std::ptr::null(),
            PAGE_READWRITE,
            0,
            0x10000,
            std::ptr::null(),
        )
    };
    assert!(!s.is_null());
    let v = m
        .map_shared(
            s as usize,
            0,
            0x10000,
            PROT_READ | PROT_WRITE,
            FILE_MAP_ALL_ACCESS,
            "/dev/zero (deleted)",
        )
        .unwrap();
    let p = m
        .map(v + 0x10000, P, PROT_READ | PROT_WRITE, true, false, "")
        .unwrap();
    m.protect(v + 0x10000 - P, 2 * P, PROT_READ).unwrap();
    assert_eq!(query(v + 0x10000 - P).Protect, PAGE_READONLY);
    assert_eq!(
        query(p).Protect,
        PAGE_READONLY,
        "private part applied (D-G9)"
    );
    assert_eq!(m.vma_at(p).unwrap().1.prot, PROT_READ);
}

#[test]
fn refused_shared_prot_leaves_no_vma() {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    let m = mem();
    // SAFETY: pagefile-backed non-exec section, handle handed to map_shared.
    let s = unsafe {
        CreateFileMappingW(
            INVALID_HANDLE_VALUE,
            std::ptr::null(),
            PAGE_READWRITE,
            0,
            0x1000,
            std::ptr::null(),
        )
    };
    assert!(!s.is_null());
    let r = m.map_shared(
        s as usize,
        0,
        0x1000,
        PROT_READ | PROT_EXEC,
        FILE_MAP_READ | FILE_MAP_WRITE,
        "memfd:x",
    );
    // EACCES alone; ENOMEM when a parallel test's fixed map took the window slot
    assert!(matches!(r, Err(EACCES | ENOMEM)), "{r:?}");
    let stale = m.vmas().iter().any(|(_, v)| v.name == "memfd:x");
    assert!(!stale, "no stale shared VMA for fork (BEAM)");
}

#[test]
fn residency_and_sync() {
    let m = mem();
    let a = m
        .map(0, 5 * P, PROT_READ | PROT_WRITE, false, false, "")
        .unwrap();
    m.protect(a + 3 * P, 2 * P, PROT_NONE).unwrap();
    let mut never = |_: &mut [u8], _: &Backing, _: u64| panic!("anon must not refill");
    m.discard(a + 3 * P, a + 5 * P, false, &mut never).unwrap();
    assert_eq!(m.residency(a, a + 5 * P), Ok(vec![1, 1, 1, 0, 0]));
    assert_eq!(m.sync(a, a + 3 * P), Ok(()));
    m.unmap(a + P, P).unwrap();
    assert_eq!(m.residency(a, a + 3 * P), Err(ENOMEM));
    assert_eq!(m.sync(a, a + 3 * P), Err(ENOMEM));
}

#[test]
fn copy_guest_survives_concurrent_unmap() {
    use engine_cpu::cpu::copy_guest;
    let m = mem();
    let a = m
        .map(0, 2 * P, PROT_READ | PROT_WRITE, false, false, "")
        .unwrap();
    bytes(a, 2 * P as usize).fill(0x42);
    let mut buf = vec![0u8; 2 * P as usize];
    // SAFETY: buf is ours; guest faults are caught by copy_guest.
    unsafe {
        assert!(copy_guest(buf.as_mut_ptr(), a as *const u8, buf.len()));
        assert!(buf.iter().all(|&b| b == 0x42));
        // the second page vanishes behind the VMA table's back (racing munmap)
        VirtualFree((a + P) as _, P as usize, MEM_DECOMMIT);
        buf.fill(0);
        assert!(!copy_guest(buf.as_mut_ptr(), a as *const u8, buf.len()));
        assert_eq!(
            (buf[0], buf[P as usize - 1]),
            (0x42, 0x42),
            "copied up to the fault"
        );
        assert!(
            !copy_guest((a + P) as *mut u8, buf.as_ptr(), 8),
            "write side too"
        );
        assert!(copy_guest(buf.as_mut_ptr(), a as *const u8, 0));
    }
}

#[test]
fn reserve_early_reports_a_taken_range() {
    let m = mem();
    let at = 0x7_1400_0000;
    m.map(at, 0xebe0_0000, PROT_NONE, true, false, "").unwrap();
    assert!(m.outside().contains(&(at, at + 0xebe0_0000)));
    assert!(!reserve_early(&[(at + 0x1_0000, at + 0x2_0000)]));
    // part of a reserved range commits like any other memory
    m.map(at + 0x5000, 0x2000, PROT_READ | PROT_WRITE, true, false, "")
        .unwrap();
    bytes(at + 0x5000, 0x2000).fill(1);
}
