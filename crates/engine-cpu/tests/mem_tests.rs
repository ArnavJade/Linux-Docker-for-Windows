//! GuestMemory semantics that need no guest code (madvise, mprotect policy helpers).
use engine_abi::errno::*;
use engine_abi::flags::*;
use engine_cpu::GuestMemory;
use engine_cpu::mem::{At, Backing, LATER, PAGE, reserve_early};
use engine_cpu::section::Object;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, atomic::Ordering::SeqCst};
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
    m.discard(a + 2 * P, a + 4 * P, false, false, &mut never)
        .unwrap();
    assert!(bytes(a + 2 * P, 2 * P as usize).iter().all(|&b| b == 0));
    assert_eq!(bytes(a + P, 1)[0], 0x5A);
    assert_eq!(bytes(a + 4 * P, 1)[0], 0x5A);
    assert_eq!(query(a + 2 * P).Protect, PAGE_READONLY, "protection kept");
    // PROT_NONE pages: decommitted; a later mprotect(RW) sees zeros
    m.protect(a + 6 * P, 2 * P, PROT_NONE).unwrap();
    m.discard(a + 6 * P, a + 8 * P, false, false, &mut never)
        .unwrap();
    assert_eq!(query(a + 6 * P).State, MEM_RESERVE);
    m.protect(a + 6 * P, 2 * P, PROT_READ | PROT_WRITE).unwrap();
    assert_eq!(bytes(a + 6 * P, 1)[0], 0);
    // gap => ENOMEM, but the mapped part is still discarded
    let b = m
        .map(0, 2 * P, PROT_READ | PROT_WRITE, false, false, "")
        .unwrap();
    bytes(b, 2 * P as usize).fill(1);
    m.unmap(b + P, P).unwrap();
    assert_eq!(
        m.discard(b, b + 2 * P, false, false, &mut never),
        Err(ENOMEM)
    );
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
    m.discard(a + P, a + 3 * P, false, false, &mut refill)
        .unwrap();
    assert_eq!(seen, vec![(0x10000 + P, 2 * P as usize)]);
    assert_eq!(bytes(a + P, 1)[0], 0xF1);
    assert_eq!(bytes(a, 1)[0], 0xEE);
    assert_eq!(query(a + P).Protect, PAGE_READONLY);
    // MADV_FREE (anon_only) leaves file pages alone
    let mut never = |_: &mut [u8], _: &Backing, _: u64| panic!("MADV_FREE refilled");
    assert_eq!(
        m.discard(a, a + 4 * P, true, false, &mut never),
        Err(EINVAL)
    );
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

/// A pagefile section, not executable.
fn section(size: u64) -> Arc<Object> {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    let none = std::ptr::null();
    // SAFETY: a new section, owned by the Object.
    let h = unsafe {
        CreateFileMappingW(
            INVALID_HANDLE_VALUE,
            none,
            PAGE_READWRITE,
            0,
            size as u32,
            std::ptr::null(),
        )
    };
    assert!(!h.is_null());
    Arc::new(Object {
        handle: h as usize,
        ino: 0,
        id: 0,
        size,
        write: true,
        exec: false,
        image: false,
    })
}

const RW: u32 = PROT_READ | PROT_WRITE;

fn page(at: u64) -> u8 {
    // SAFETY: a page mapped by the test.
    unsafe { (at as *const u8).read_volatile() }
}

fn fill_pages(at: u64, n: u64) {
    for i in 0..n {
        bytes(at + i * P, P as usize).fill(i as u8 + 1);
    }
}

#[test]
fn mprotect_mixed_shared_private_applies_both() {
    let m = mem();
    let v = m
        .map_shared(
            At::Any,
            0x10000,
            RW,
            &section(0x10000),
            0,
            "/dev/zero (deleted)",
        )
        .unwrap();
    let p = m.map(v + 0x10000, P, RW, true, false, "").unwrap();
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
    let m = mem();
    let r = m.map_shared(At::Any, P, PROT_READ | PROT_EXEC, &section(P), 0, "memfd:x");
    assert_eq!(r, Err(EACCES));
    let stale = m.vmas().iter().any(|(_, v)| v.name == "memfd:x");
    assert!(!stale, "no stale shared VMA for fork (BEAM)");
}

#[test]
fn shared_view_inside_private_memory() {
    let m = mem();
    let s = section(8 * P);
    let a = m.map(0, 9 * P, RW, false, false, "").unwrap();
    fill_pages(a, 9);
    // page 3 of the section over page 4 of the private mapping
    let v = m
        .map_shared(At::Fixed(a + 4 * P), P, RW, &s, 3 * P, "s")
        .unwrap();
    bytes(v, 1)[0] = 77;
    assert_eq!((page(a + 3 * P), page(v), page(a + 5 * P)), (4, 77, 6));
    let w = m.map_shared(At::Any, 8 * P, RW, &s, 0, "s").unwrap();
    assert_eq!(page(w + 3 * P), 77);
    // calls that span the cuts
    m.protect(a, 9 * P, PROT_READ).unwrap();
    m.protect(a, 9 * P, RW).unwrap();
    assert_eq!((page(a), page(v), page(a + 8 * P)), (1, 77, 9));
    // private again, zeroed, and the section keeps its data
    m.map(a + 3 * P, 3 * P, RW, true, false, "").unwrap();
    assert_eq!(
        (page(a + 2 * P), page(a + 4 * P), page(a + 6 * P)),
        (3, 0, 7)
    );
    assert_eq!(page(w + 3 * P), 77);
    m.unmap(a, 9 * P).unwrap();
    // a view over several old allocations
    let b = m.map_shared(At::Fixed(a), 8 * P, RW, &s, 0, "s").unwrap();
    assert_eq!(page(b + 3 * P), 77);
}

#[test]
fn shared_view_splits_and_moves() {
    let m = mem();
    let s = section(16 * P);
    let a = m.map_shared(At::Any, 8 * P, RW, &s, 0, "s").unwrap();
    fill_pages(a, 8);
    m.protect(a + 6 * P, P, PROT_READ).unwrap();
    m.unmap(a + 2 * P, P).unwrap();
    assert!(!m.check(a + 2 * P, P, PROT_READ));
    assert_eq!((page(a + P), page(a + 3 * P), page(a + 7 * P)), (2, 4, 8));
    assert_eq!(query(a + 6 * P).Protect, PAGE_READONLY);
    // MREMAP_MAYMOVE | MREMAP_FIXED over the hole: page 5 shows up there
    assert_eq!(m.remap(a + 5 * P, P, P, 3, a + 2 * P), Ok(a + 2 * P));
    assert_eq!(page(a + 2 * P), 6);
    assert!(!m.check(a + 5 * P, 1, PROT_READ));
    // growing moves the view or not, but never copies
    let w = m.map_shared(At::Any, 2 * P, RW, &s, 0, "s").unwrap();
    let g = m.remap(w, 2 * P, 12 * P, 1, 0).unwrap();
    assert_eq!((page(g), page(g + 7 * P), page(g + 11 * P)), (1, 8, 0));
    bytes(g, 1)[0] = 99;
    assert_eq!(page(a), 99);
    // old length 0: a second mapping
    let d = m.remap(a, 0, 2 * P, 1, 0).unwrap();
    assert_eq!((page(d), page(a)), (99, 99));
    assert_eq!(m.remap(a, P, P, 2, a), Err(EINVAL));
    assert_eq!(m.remap(a + 5 * P, P, 2 * P, 1, 0), Err(EFAULT));
}

#[test]
fn shared_pages_in_another_order() {
    let m = mem();
    let s = section(8 * P);
    let a = m.map_shared(At::Any, 4 * P, RW, &s, 0, "s").unwrap();
    fill_pages(a, 4);
    for i in 0..4 {
        m.show_other(a + i * P, P, (3 - i) * P).unwrap();
    }
    assert_eq!([0, 1, 2, 3].map(|i| page(a + i * P)), [4, 3, 2, 1]);
    let b = m.map(0, P, RW, false, false, "").unwrap();
    assert_eq!(m.show_other(b, P, 0), Err(EINVAL));
}

#[test]
fn private_remap_keeps_unreadable_pages() {
    let m = mem();
    let a = m.map(0, 4 * P, RW, false, false, "").unwrap();
    fill_pages(a, 4);
    m.protect(a, 4 * P, PROT_NONE).unwrap();
    let to = m.map(0, 64 * P, PROT_NONE, false, false, "").unwrap();
    assert_eq!(m.remap(a, 4 * P, 4 * P, 3, to + P), Ok(to + P));
    m.protect(to + P, 4 * P, PROT_READ).unwrap();
    assert_eq!((page(to + P), page(to + 4 * P)), (1, 4));
}

/// Code that waits for its first run is moved as it is, and still waits (CRaC's restorer).
#[test]
fn moved_code_waits_for_its_first_run() {
    let m = mem();
    let a = m.map(0, 2 * P, RW, false, false, "/lib/x.so").unwrap();
    fill_pages(a, 2);
    m.set_later(a, a + 2 * P, true);
    m.protect(a, 2 * P, PROT_READ | PROT_EXEC).unwrap();
    let to = m.map(0, 64 * P, PROT_NONE, false, false, "").unwrap();
    assert_eq!(m.remap(a, 2 * P, 2 * P, 3, to + P), Ok(to + P));
    let to = to + P;
    assert_eq!((page(to), page(to + P)), (1, 2));
    let (start, v) = m.vma_at(to).unwrap();
    assert_eq!((start, v.end), (to, to + 2 * P));
    assert_eq!(v.prot, PROT_READ | PROT_EXEC);
    assert_ne!(v.flags & LATER, 0);
    assert_eq!(m.fault_in(to, PROT_EXEC, to), Some(false));

    // others may come to it while it gets ready: they wait, or it is there
    let ended = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|s| {
        let other = s.spawn(|| {
            let mut n = 0;
            while !ended.load(SeqCst) {
                n += m.fault_in(to, PROT_EXEC, to).is_none() as u32;
            }
            n
        });
        for _ in 0..3000 {
            m.set_later(to, to + 2 * P, true);
            m.protect(to, 2 * P, RW).unwrap();
            m.run_now(to, to + 2 * P, PROT_READ | PROT_EXEC).unwrap();
        }
        ended.store(true, SeqCst);
        assert_eq!(other.join().unwrap(), 0);
    });
}

#[test]
fn file_views_follow_the_file() {
    let path = std::env::temp_dir().join(format!("wl-mem-{}", std::process::id()));
    let mut o = std::fs::OpenOptions::new();
    let f = o
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path)
        .unwrap();
    f.set_len(3 * P + 5).unwrap();
    let obj = Object::file(&f, true, false).unwrap();
    let m = mem();
    let a = m.map_shared(At::Any, 8 * P, RW, &obj, 0, "f").unwrap();
    let r = m.map_shared(
        At::Any,
        8 * P,
        PROT_READ,
        &Object::file(&f, false, false).unwrap(),
        P,
        "f",
    );
    let r = r.unwrap();
    fill_pages(a, 3);
    assert_eq!((page(r), page(r + P)), (2, 3));
    assert_eq!(
        m.fault_in(a + 4 * P, PROT_READ, 0),
        Some(false),
        "past the end"
    );
    assert!(f.set_len(P).is_err());
    m.without_views(obj.ino, || f.set_len(P)).unwrap();
    assert_eq!(page(a), 1);
    assert_eq!(m.fault_in(a + P, PROT_READ, 0), Some(false));
    f.set_len(6 * P).unwrap();
    for at in [a + 5 * P, r + 4 * P] {
        assert_eq!(m.fault_in(at, PROT_READ, 0), Some(true));
        assert_eq!(page(at), 0);
    }
    assert_eq!(m.fault_in(a, PROT_EXEC, 0), None);
    m.unmap(a, 8 * P).unwrap();
    m.unmap(r, 8 * P).unwrap();
    f.set_len(0).unwrap();
    drop(f);
    drop(obj);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn residency_and_sync() {
    let m = mem();
    let a = m
        .map(0, 5 * P, PROT_READ | PROT_WRITE, false, false, "")
        .unwrap();
    m.protect(a + 3 * P, 2 * P, PROT_NONE).unwrap();
    let mut never = |_: &mut [u8], _: &Backing, _: u64| panic!("anon must not refill");
    m.discard(a + 3 * P, a + 5 * P, false, false, &mut never)
        .unwrap();
    assert_eq!(m.residency(a, a + 5 * P), Ok(vec![0; 5]));
    bytes(a, 1)[0] = 1;
    m.lock(a + 2 * P, a + 3 * P, P, false).unwrap();
    assert_eq!(m.lock(a, a + P, P, false), Err(ENOMEM), "limit");
    assert_eq!(m.residency(a, a + 5 * P), Ok(vec![1, 0, 1, 0, 0]));
    assert_eq!(m.sync(a, a + 3 * P, true, false), Ok(()));
    assert_eq!(m.sync(a, a + 3 * P, true, true), Err(EBUSY));
    m.unmap(a + P, P).unwrap();
    assert_eq!(m.residency(a, a + 3 * P), Err(ENOMEM));
    assert_eq!(m.sync(a, a + 3 * P, false, false), Err(ENOMEM));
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
    // Windows may have something of its own in any one of these
    let mut places = (7..40u64).map(|i| i << 32 | 0x1400_0000);
    let at = places
        .find(|&at| (m.map(at, 0xebe0_0000, PROT_NONE, true, false, "")).is_ok())
        .unwrap();
    assert!(m.outside().contains(&(at, at + 0xebe0_0000)));
    assert!(!reserve_early(&[(at + 0x1_0000, at + 0x2_0000)]));
    // part of a reserved range commits like any other memory
    m.map(at + 0x5000, 0x2000, PROT_READ | PROT_WRITE, true, false, "")
        .unwrap();
    bytes(at + 0x5000, 0x2000).fill(1);
}

#[test]
fn stubs_keep_out_of_memory_that_the_program_divides_up() {
    let m = mem();
    let rw = PROT_READ | PROT_WRITE;
    let at = (3..60u64).map(|i| (i << 32) + 0x4_0000);
    let at = (at.into_iter())
        .find(|&at| m.map(at, 0x3000, rw, false, true, "").is_ok())
        .unwrap();
    let near = |len| m.map_near(at, at + 0x3000, len, rw, "[syscall stubs]");
    assert!(near(0x2000).unwrap() < at + (1 << 24));
    m.keep_out();
    let (a, b) = (near(0x2000).unwrap(), near(0x2_0000).unwrap());
    let top = (at & !0x7fff_ffff) + 0x8000_0000;
    assert!(
        b < a && b > top - (64 << 20) && a < top,
        "{at:x} {a:x} {b:x}"
    );
}

#[test]
fn stubs_go_behind_the_arena() {
    let m = mem();
    let rw = PROT_READ | PROT_WRITE;
    let code = m.map(0, 0x3000, rw, false, false, "").unwrap();
    m.stubs_away();
    let near = || m.map_near(code, code + 0x3000, 0x2000, rw, "[syscall stubs]");
    let (a, b) = (near().unwrap(), near().unwrap());
    assert!(
        a >= code + 0x3000 && b > a && b < code + (1 << 31),
        "{code:x} {a:x} {b:x}"
    );
    // nobody else gets the place between
    let next = m.map(0, 0x3000, rw, false, false, "").unwrap();
    assert!(next < a, "{next:x}");
}

#[test]
fn a_heap_goes_around_what_the_host_has() {
    let m = mem();
    let (at, len) = (0x6_4000_0000u64, 0x1000_0000u64);
    let theirs = at + 0x500_0000;
    // SAFETY: a page of the host's own at a free address, released at the end.
    let p = unsafe {
        VirtualAlloc(
            theirs as _,
            P as usize,
            MEM_RESERVE | MEM_COMMIT,
            PAGE_READWRITE,
        )
    };
    assert_eq!(p as u64, theirs);
    bytes(theirs, 1)[0] = 7;
    assert_eq!(m.map_at(At::Fixed(at), len, 0, ""), Ok(at));
    let rw = PROT_READ | PROT_WRITE;
    for a in [at, theirs - P, theirs + 0x1_0000, at + len - P] {
        m.protect(a, P, rw).unwrap();
        bytes(a, 1)[0] = 1;
    }
    m.unmap(at, len).unwrap();
    assert_eq!(bytes(theirs, 1)[0], 7);
    // SAFETY: what was allocated above.
    assert_ne!(unsafe { VirtualFree(p, 0, MEM_RELEASE) }, 0);
}

#[test]
fn a_place_in_a_stub_has_one_in_the_program() {
    use engine_cpu::cpu::*;
    let m = mem();
    let at = m
        .map(0, 0x1000, PROT_READ | PROT_WRITE, false, false, "")
        .unwrap();
    bytes(at, 0x1000).fill(0xCC);
    // jz 1f; nop; 1: syscall; mov r8, rax; mov r9, r10; ret
    let code = [
        0x74, 1, 0x90, 0x0F, 0x05, 0x49, 0x89, 0xC0, 0x4D, 0x89, 0xD1, 0xC3,
    ];
    let head = PATCH_BEFORE as u64;
    bytes(at + head, 12).copy_from_slice(&code);
    let st = engine_cpu::rewrite::rewrite_region(&m, at, 0x1000, &[]).unwrap();
    assert_eq!((st.syscalls, st.jmp_patched), (1, 1));
    let behind = at + head + 5;
    let all: Vec<u64> = (m.vmas().iter())
        .filter(|(_, v)| v.name == STUB_VMA)
        .flat_map(|(s, v)| *s..v.end)
        .filter(|&a| shown_rip(a) == behind)
        .collect();
    assert_eq!(all.len(), 1, "{all:x?}");
    let around = |a: u64| bytes(a - head, PATCH_AROUND)[..].try_into().unwrap();
    assert_eq!(real_rip(behind, &around(behind)), all[0]);
    // the next instruction is itself
    assert_eq!(real_rip(behind + 3, &around(behind + 3)), behind + 3);
    m.unmap(at, 0x1000).unwrap();
}

#[test]
fn copied_code_needs_no_stubs() {
    let m = mem();
    let rw = PROT_READ | PROT_WRITE;
    let at = m.map(0, 0x1000, rw, false, false, "").unwrap();
    let before = m.vmas().len();
    // mov eax, 39; syscall; ret
    let code = [0xB8, 39, 0, 0, 0, 0x0F, 0x05, 0xC3];
    // SAFETY: just mapped for writing.
    let there = unsafe { std::slice::from_raw_parts_mut(at as *mut u8, 0x1000) };
    there.fill(0xCC);
    there[..8].copy_from_slice(&code);
    let st = engine_cpu::rewrite::rewrite_copy(&m, at, 0x1000).unwrap();
    assert_eq!((st.syscalls, st.ud2_patched, st.jmp_patched), (1, 1, 0));
    assert_eq!(there[..8], [0xB8, 39, 0, 0, 0, 0x0F, 0x0B, 0xC3]);
    assert_eq!(m.vmas().len(), before);
}

#[test]
fn patched_code_is_shared() {
    use engine_cpu::prepared::{Extra, Key, SHELF, Shelf};
    use windows_sys::Win32::Foundation::*;
    let named = |key: &str| -> Vec<u16> {
        let name = format!("Local\\wl-shelf-{}-{key}", std::process::id());
        name.encode_utf16().chain([0]).collect()
    };
    static NAMED: OnceLock<fn(&str) -> Vec<u16>> = OnceLock::new();
    NAMED.get_or_init(|| named);
    let _ = SHELF.set(Shelf {
        open: |key| {
            let (name, access) = (NAMED.get().unwrap()(key), FILE_MAP_READ | FILE_MAP_EXECUTE);
            // SAFETY: NUL-terminated name.
            let h = unsafe { OpenFileMappingW(access, 0, name.as_ptr()) };
            (!h.is_null()).then_some(h as usize)
        },
        make: |key, size| {
            let (name, none) = (NAMED.get().unwrap()(key), INVALID_HANDLE_VALUE);
            let (rwx, sa) = (PAGE_EXECUTE_READWRITE, std::ptr::null());
            // SAFETY: NUL-terminated name.
            let h = unsafe { CreateFileMappingW(none, sa, rwx, 0, size as u32, name.as_ptr()) };
            Some(h as usize)
        },
        // the handle that `publish` closes is not the last one
        keep: |h| {
            let (me, mut out) = (-1isize as HANDLE, std::ptr::null_mut());
            // SAFETY: our own handle; the copy stays until the test ends.
            unsafe { DuplicateHandle(me, h as _, me, &mut out, 0, 0, DUPLICATE_SAME_ACCESS) };
        },
    });
    let m = mem();
    let at = m.map(0, 5 * P, RW, false, false, "").unwrap();
    for k in 0..5 {
        bytes(at + k * P, P as usize).fill(k as u8 + 1);
    }
    // two pages of code; stubs in the fourth; the third and the fifth are something else
    let stub = (at + 3 * P, at + 4 * P);
    let key = |len| Key::new(&[7; 32], 0, len, at, 0);
    assert!(!key(2 * P).show(&m, at, 2 * P, "/l"));
    let x = Extra {
        stubs: vec![stub],
        ud2: vec![at + 5],
    };
    // SAFETY: mapped just above.
    unsafe { key(2 * P).publish(at, 2 * P, &x) };
    // the place of the stubs is taken
    assert!(!key(2 * P).show(&m, at, 2 * P, "/l"));
    m.unmap(stub.0, P).unwrap();
    bytes(at, 2 * P as usize).fill(9);
    assert!(!key(P).show(&m, at, P, "/l"), "another length");
    assert!(key(2 * P).show(&m, at, 2 * P, "/l"));
    let all: Vec<_> = (0..5).map(|k| page(at + k * P)).collect();
    assert_eq!(all, [1, 2, 3, 4, 5]);
    assert!(engine_cpu::cpu::ud2_sites().contains(&(at + 5)));
    m.protect(at, 2 * P, PROT_READ | PROT_EXEC).unwrap();
    let running = [at, stub.0].map(|a| query(a).Protect);
    assert_eq!(running, [PAGE_EXECUTE_READ; 2]);
    // what one process writes stays its own
    m.protect(at, P, RW).unwrap();
    bytes(at, 1)[0] = 99;
    let two = m.map(0, 2 * P, PROT_READ, false, false, "").unwrap();
    m.unmap(stub.0, P).unwrap();
    assert!(key(2 * P).show(&m, two, 2 * P, "/l"));
    assert_eq!((page(two), page(at)), (1, 99));
    m.unmap(at, 5 * P).unwrap();
    m.unmap(two, 2 * P).unwrap();
}

#[test]
fn image_is_shown_until_written() {
    let path = std::env::temp_dir().join(format!("wl-image-{}", std::process::id()));
    let n = 8u64;
    let bytes: Vec<u8> = (0..n * PAGE).map(|i| (i / PAGE) as u8 + 1).collect();
    std::fs::write(&path, &bytes).unwrap();
    let o = Object::image(&std::fs::File::open(&path).unwrap()).unwrap();
    let m = mem();
    // pages 1 to 7 of the file, of which all but the third are shown
    let shown = [(0, 2 * PAGE), (3 * PAGE, 7 * PAGE)];
    let at = m
        .map_image(At::Any, 7 * PAGE, "/f", &o, PAGE, &shown)
        .unwrap();
    let all = |at: u64| (0..7).map(|k| page(at + k * PAGE)).collect::<Vec<_>>();
    assert_eq!(all(at), [2, 3, 0, 5, 6, 7, 8]);
    m.protect(at, 7 * PAGE, PROT_READ | PROT_EXEC).unwrap();
    assert!(m.check(at, 7 * PAGE, PROT_READ) && !m.check(at, 1, PROT_WRITE));
    assert!(m.shared_at(at).is_none());
    assert_eq!(m.vma_at(at).unwrap().1.end, at + 7 * PAGE, "one mapping");
    // writing takes the pages out of the file, and no others
    m.protect(at + 4 * PAGE, 2 * PAGE, RW).unwrap();
    // SAFETY: a page of ours, writable now.
    unsafe { ((at + 4 * PAGE) as *mut u8).write(99) };
    assert_eq!(all(at), [2, 3, 0, 5, 99, 7, 8]);
    m.protect(at + 4 * PAGE, 2 * PAGE, PROT_NONE).unwrap();
    m.protect(at, 7 * PAGE, PROT_READ).unwrap();
    assert_eq!(all(at), [2, 3, 0, 5, 99, 7, 8]);
    // moved, cut and replaced like any private memory
    let to = m.remap(at, 7 * PAGE, 9 * PAGE, 1, 0);
    let at = match to {
        Ok(a) => a,
        Err(e) => panic!("remap {e}"),
    };
    m.unmap(at + PAGE, PAGE).unwrap();
    m.map(at + 3 * PAGE, PAGE, RW, true, false, "").unwrap();
    assert_eq!(
        (page(at), page(at + 3 * PAGE), page(at + 6 * PAGE)),
        (2, 0, 8)
    );
    m.clear();
    drop((m, o));
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn a_large_mapping_is_committed_when_touched() {
    const MB: u64 = 1 << 20;
    let m = mem();
    let state = |at: u64| {
        // SAFETY: queries our own memory into a local.
        unsafe {
            let mut i: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
            VirtualQuery(at as _, &mut i, size_of::<MEMORY_BASIC_INFORMATION>());
            i.State == MEM_COMMIT
        }
    };
    // more than any machine has
    let len = 4 << 40;
    let at = m.map_at(At::Any, len, RW, "").unwrap();
    let mid = at + len / 2 + 5 * MB;
    assert!(!state(mid));
    assert_eq!(m.fault_in(mid, PROT_WRITE, 0), Some(true));
    assert!(state(mid) && !state(mid + 8 * MB) && !state(mid - 8 * MB));
    // SAFETY: committed for writing now.
    unsafe { (mid as *mut u8).write(7) };
    // the buffer of a system call, over the border of two pieces
    assert!(m.check(at + 8 * MB - 1, 2, PROT_WRITE));
    assert!(state(at + 8 * MB - PAGE) && state(at + 8 * MB) && !state(at + 16 * MB));
    // protection of all, of a part, and none
    m.protect(at, len, PROT_READ).unwrap();
    assert!(!state(at + 100 * MB) && page(mid) == 7);
    assert_eq!(m.fault_in(at + 100 * MB, PROT_WRITE, 0), None);
    assert_eq!(m.fault_in(at + 100 * MB, PROT_READ, 0), Some(true));
    m.protect(at + 200 * MB, MB, PROT_NONE).unwrap();
    assert_eq!(m.fault_in(at + 200 * MB, PROT_READ, 0), None);
    assert!(!m.check(at + 199 * MB, 2 * MB, PROT_READ));
    m.protect(at, len, RW).unwrap();
    assert!(m.check(at + 200 * MB, MB, PROT_WRITE) && page(mid) == 7);
    // code that the program writes itself, as V8's
    m.protect(at, len, RW | PROT_EXEC).unwrap();
    assert!(!state(at + 400 * MB));
    assert_eq!(m.fault_in(at + 400 * MB, PROT_EXEC, 0), Some(true));
    assert_eq!(page(at + 400 * MB), 0);
    m.protect(at, len, RW).unwrap();
    // moved with what is in it; given back; cut
    let to = m.remap(at, len / 2 + 64 * MB, len / 2 + 256 * MB, 1, 0);
    let to = to.unwrap();
    assert_eq!(page(to + (mid - at)), 7);
    assert!(!state(to + 160 * MB));
    m.discard(to, to + len / 2, false, false, &mut |_, _, _| ())
        .unwrap();
    m.unmap(to + 300 * MB, 10 * MB).unwrap();
    assert_eq!(m.fault_in(to + 300 * MB, PROT_READ, 0), None);
    assert!(m.check(to + 299 * MB, MB, PROT_READ));
    m.clear();
}

/// Scylla maps 32 TiB, keeps an aligned part of it and maps its memory into that. The arena
/// is smaller. (Less here: Wine has something of its own further up.)
#[test]
fn more_than_the_arena_holds() {
    const T: u64 = 1 << 40;
    let m = mem();
    let a = m.map(0, 20 * T, PROT_NONE, false, false, "").unwrap();
    let at = (a + 4 * T - 1) & !(4 * T - 1);
    if at > a {
        m.unmap(a, at - a).unwrap();
    }
    m.unmap(at + 4 * T, a + 16 * T - at).unwrap();
    let b = at + 0x200_0000;
    let rw = PROT_READ | PROT_WRITE;
    assert_eq!(m.map(b, 0x600_0000, rw, true, false, "").unwrap(), b);
    bytes(b + 0x500_0000, 1)[0] = 7;
    assert_eq!(bytes(b + 0x500_0000, 1)[0], 7);
    // what was given back is there for others
    m.unmap(at, 4 * T).unwrap();
    assert_eq!(m.map(0, 20 * T, PROT_NONE, false, false, "").unwrap(), a);
    m.unmap(a, 20 * T).unwrap();
}
