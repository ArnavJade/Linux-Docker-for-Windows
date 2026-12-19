//! GuestMemory semantics that need no guest code (madvise, mprotect policy helpers).
use engine_abi::errno::*;
use engine_abi::flags::*;
use engine_cpu::GuestMemory;
use engine_cpu::mem::Backing;
use std::sync::{Arc, OnceLock};
use windows_sys::Win32::System::Memory::*;

fn mem() -> &'static GuestMemory {
    static M: OnceLock<GuestMemory> = OnceLock::new();
    M.get_or_init(|| GuestMemory::new().unwrap())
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
