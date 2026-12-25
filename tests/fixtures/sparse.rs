// Files with holes: a terabyte that takes no space, st_blocks, SEEK_DATA and SEEK_HOLE, holes that
// a write, ftruncate and fallocate make, and such files in memory. NTFS leaves out space in units
// of 64 KiB, Linux in pages: holes here are aligned to the first, or only their contents count.
// Works in /tmp, or in the directory that DIR names. Prints "sparse OK".
use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt};

unsafe extern "C" {
    fn syscall(n: i64, ...) -> i64;
    fn mmap(a: usize, n: usize, prot: i32, flags: i32, fd: i32, off: i64) -> *mut u8;
    fn munmap(a: *mut u8, n: usize) -> i32;
}

const K: u64 = 1 << 10;
const M: u64 = 1 << 20;
const T: u64 = 1 << 40;
const UNIT: u64 = 64 * K;
const ENXIO: i32 = 6;
const EOPNOTSUPP: i32 = 95;
const DATA: i32 = 3;
const HOLE: i32 = 4;
const PUNCH: i32 = 3; // FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE

fn result(r: i64) -> Result<u64, i32> {
    match r {
        -1 => Err(std::io::Error::last_os_error().raw_os_error().unwrap()),
        r => Ok(r as u64),
    }
}

fn seek(f: &File, at: i64, whence: i32) -> Result<u64, i32> {
    // SAFETY: plain call.
    result(unsafe { syscall(8, f.as_raw_fd(), at, whence) })
}

fn fallocate(f: &File, mode: i32, at: u64, len: u64) -> Result<u64, i32> {
    // SAFETY: plain call.
    result(unsafe { syscall(285, f.as_raw_fd(), mode, at, len) })
}

/// st_blocks, which fstat, stat and statx have to agree on.
fn blocks(f: &File, path: &str) -> u64 {
    let n = f.metadata().unwrap().blocks();
    assert_eq!(fs::metadata(path).unwrap().blocks(), n, "stat");
    let mut s = [0u64; 32];
    let p = std::ffi::CString::new(path).unwrap();
    // SAFETY: NUL-terminated path, a buffer of the size of struct statx.
    result(unsafe { syscall(332, -100i64, p.as_ptr(), 0i64, 0x7ffi64, s.as_mut_ptr()) }).unwrap();
    assert_eq!(s[6], n, "statx");
    n
}

fn bytes(f: &File, at: u64, len: usize) -> Vec<u8> {
    let mut b = vec![9; len];
    f.read_exact_at(&mut b, at).unwrap();
    b
}

fn zeros(f: &File, at: u64, len: u64) -> bool {
    bytes(f, at, len as usize).iter().all(|&b| b == 0)
}

fn new(path: &str) -> File {
    let mut o = OpenOptions::new();
    o.read(true).write(true).create(true).truncate(true).open(path).unwrap()
}

/// ftruncate to a terabyte, and something at its end.
fn terabyte(path: &str) {
    let f = new(path);
    f.set_len(T).unwrap();
    assert_eq!(f.metadata().unwrap().len(), T);
    assert!(blocks(&f, path) <= 256);
    assert_eq!(seek(&f, 0, DATA), Err(ENXIO));
    assert_eq!(seek(&f, 12345, HOLE), Ok(12345));

    let at = T - 4096;
    f.write_all_at(&[7; 4096], at).unwrap();
    assert_eq!(f.metadata().unwrap().len(), T);
    let n = blocks(&f, path);
    assert!((8..=1024).contains(&n), "{n} blocks");
    assert_eq!(seek(&f, 0, HOLE), Ok(0));
    let data = seek(&f, 0, DATA).unwrap();
    assert!((T - UNIT..=at).contains(&data), "data at {data:#x}");
    assert_eq!(seek(&f, 0, 1), Ok(data)); // the position moves
    assert_eq!(seek(&f, at as i64, DATA), Ok(at));
    assert_eq!(seek(&f, at as i64, HOLE), Ok(T)); // there is always one at the end
    for bad in [T as i64, T as i64 + 1, -1] {
        assert_eq!((seek(&f, bad, DATA), seek(&f, bad, HOLE)), (Err(ENXIO), Err(ENXIO)), "{bad}");
    }
    assert!(zeros(&f, T / 2, 4096) && bytes(&f, at, 4096) == [7; 4096]);

    // truncate(2) of a file that has something, through another descriptor
    drop(f);
    fs::write(path, [5; 5000]).unwrap();
    OpenOptions::new().write(true).open(path).unwrap().set_len(T).unwrap();
    let f = File::open(path).unwrap();
    assert!((8..=1024).contains(&blocks(&f, path)));
    assert_eq!(seek(&f, 0, DATA), Ok(0));
    let hole = seek(&f, 0, HOLE).unwrap();
    assert!((5000..=UNIT).contains(&hole), "hole at {hole:#x}");
    assert!(bytes(&f, 0, 5000) == [5; 5000] && zeros(&f, 5000, 100_000));
}

/// Writes that leave gaps, and a file that is written one piece after the other.
fn gaps(path: &str) {
    let f = new(path);
    for k in 1..4 {
        f.write_all_at(b"data", k * 64 * M).unwrap();
    }
    assert_eq!(f.metadata().unwrap().len(), 192 * M + 4);
    let n = blocks(&f, path);
    assert!((24..=2048).contains(&n), "{n} blocks");
    let mut at = 0;
    for k in 1..4 {
        let mut data = seek(&f, at as i64, DATA).unwrap();
        if (k, data) == (1, 0) {
            // NTFS gives the start of an empty file space when it gets its first bytes
            let hole = seek(&f, 0, HOLE).unwrap();
            assert!((1..=UNIT).contains(&hole), "{hole:#x}");
            data = seek(&f, hole as i64, DATA).unwrap();
        }
        assert_eq!(data, k * 64 * M);
        assert!(zeros(&f, at, 4096) && bytes(&f, k * 64 * M, 4) == b"data");
        at = seek(&f, (k * 64 * M) as i64, HOLE).unwrap();
        assert!((k * 64 * M + 4..=k * 64 * M + UNIT).contains(&at), "{at:#x}");
    }
    assert_eq!(at, 192 * M + 4);

    // smaller, and larger again: what was there does not come back
    f.set_len(64 * M + 2).unwrap();
    f.set_len(256 * M).unwrap();
    assert!(bytes(&f, 64 * M, 6) == b"da\0\0\0\0" && zeros(&f, 128 * M, 4096));

    let f = new(path);
    for k in 0..32 {
        f.write_all_at(&[k as u8 + 1; 32 << 10], k * 32 * K).unwrap();
    }
    assert!(blocks(&f, path) >= 2048);
    assert_eq!((seek(&f, 0, DATA), seek(&f, 5, HOLE)), (Ok(0), Ok(M)));
}

fn is_tmpfs(f: &File) -> bool {
    let mut b = [0i64; 15];
    // SAFETY: a buffer of the size of struct statfs.
    result(unsafe { syscall(138, f.as_raw_fd(), b.as_mut_ptr()) }).unwrap();
    b[0] == 0x0102_1994
}

fn punched(path: &str) {
    let f = new(path);
    f.write_all_at(&[3; M as usize], 0).unwrap();
    let before = blocks(&f, path);
    assert!(before >= 2048, "{before} blocks");
    assert_eq!(fallocate(&f, PUNCH, 256 * K, 512 * K), Ok(0));
    let after = blocks(&f, path);
    assert!(after + 1000 <= before && after >= 1024, "{before} blocks, then {after}");
    assert_eq!(f.metadata().unwrap().len(), M);
    assert!(zeros(&f, 256 * K, 512 * K));
    assert!(bytes(&f, 0, 256 << 10) == [3; 256 << 10] && bytes(&f, 768 * K, 256 << 10) == [3; 256 << 10]);
    assert_eq!((seek(&f, 0, DATA), seek(&f, 0, HOLE)), (Ok(0), Ok(256 * K)));
    assert_eq!((seek(&f, 300_000, HOLE), seek(&f, 300_000, DATA)), (Ok(300_000), Ok(768 * K)));
    // the hole can be written again
    f.write_all_at(&[4; 128 << 10], 512 * K).unwrap();
    assert!(blocks(&f, path) >= after + 256);
    assert!(zeros(&f, 256 * K, 256 * K) && bytes(&f, 512 * K, 128 << 10) == [4; 128 << 10]);

    // any bytes, also across the end, which stays
    assert_eq!(fallocate(&f, PUNCH, 100, 200_000), Ok(0));
    assert!(bytes(&f, 0, 100) == [3; 100] && zeros(&f, 100, 200_000));
    assert_eq!(bytes(&f, 200_100, 100), [3; 100]);
    assert_eq!(fallocate(&f, PUNCH, M - 10, 5 * M), Ok(0));
    assert_eq!(fallocate(&f, PUNCH, 3 * M, M), Ok(0));
    assert_eq!(f.metadata().unwrap().len(), M);
    assert!(zeros(&f, M - 10, 10) && bytes(&f, M - 20, 10) == [3; 10]);

    // FALLOC_FL_ZERO_RANGE, which tmpfs has not
    match fallocate(&f, 0x11, 800 * K + 1, 100 * K) {
        Err(EOPNOTSUPP) => assert!(is_tmpfs(&f)),
        r => {
            assert_eq!(r, Ok(0));
            assert!(zeros(&f, 800 * K + 1, 100 * K));
            assert_eq!((bytes(&f, 800 * K, 1), bytes(&f, 900 * K + 1, 1)), (vec![3], vec![3]));
            assert_eq!(fallocate(&f, 0x10, M - 5, 105), Ok(0)); // makes it larger
            assert_eq!(f.metadata().unwrap().len(), M + 100);
            assert!(zeros(&f, M - 5, 105));
        }
    }

    // what fallocate adds has space
    let f = new(path);
    assert_eq!(fallocate(&f, 0, 0, M), Ok(0));
    assert_eq!(f.metadata().unwrap().len(), M);
    assert!(blocks(&f, path) >= 2048);
    assert!(zeros(&f, 0, M));
}

/// A file with holes in memory: both ways see what the other one does, and SEEK_DATA leaves out
/// nothing that was written through memory.
fn mapped(path: &str) {
    const LEN: u64 = 1 << 30;
    let f = new(path);
    f.set_len(LEN).unwrap();
    // SAFETY: a new mapping, PROT_READ | PROT_WRITE, MAP_SHARED.
    let m = unsafe { mmap(0, LEN as usize, 3, 1, f.as_raw_fd(), 0) };
    assert!(m as isize != -1, "mmap: {}", std::io::Error::last_os_error());
    let get = |at: u64| {
        assert!(at < LEN);
        // SAFETY: in the mapping.
        unsafe { m.add(at as usize).read_volatile() }
    };
    let put = |at: u64, b: u8| {
        assert!(at < LEN);
        // SAFETY: in the mapping.
        unsafe { m.add(at as usize).write_volatile(b) }
    };
    assert_eq!((get(0), get(LEN / 2), get(LEN - 1)), (0, 0, 0));
    let at = 300 * M + 5;
    put(at, 1);
    assert_eq!(bytes(&f, at - 1, 3), [0, 1, 0]);
    let again = File::open(path).unwrap();
    assert!(seek(&again, 0, DATA).unwrap() <= at);
    assert_eq!(seek(&again, at as i64, DATA), Ok(at));
    assert!(seek(&again, at as i64, HOLE).unwrap() > at);
    assert!(blocks(&f, path) > 0);
    f.write_all_at(&[2; 200_000], 500 * M).unwrap();
    assert_eq!((get(500 * M), get(500 * M + 199_999), get(500 * M + 200_000)), (2, 2, 0));

    // a hole below the mapping, in pages that it has changed
    for k in 0..256 {
        put(100 * M + k * 4096, 6);
    }
    assert_eq!(fallocate(&f, PUNCH, 100 * M + 256 * K, 512 * K), Ok(0));
    for k in 0..256 {
        let there = !(64..192).contains(&k);
        assert_eq!(get(100 * M + k * 4096), if there { 6 } else { 0 }, "page {k}");
    }
    assert!(zeros(&f, 100 * M + 256 * K, 512 * K));
    put(100 * M + 300 * K, 8);
    assert_eq!(bytes(&f, 100 * M + 300 * K, 1), [8]);
    assert!(seek(&again, (100 * M + 256 * K) as i64, DATA).unwrap() <= 100 * M + 300 * K);

    // larger and smaller while it is mapped
    f.set_len(2 * LEN).unwrap();
    f.set_len(200 * M).unwrap();
    f.set_len(LEN).unwrap();
    assert_eq!((get(at), get(100 * M), get(100 * M + 300 * K)), (0, 6, 8));
    put(at, 9);
    // SAFETY: the mapping made above, not used after this.
    unsafe { munmap(m, LEN as usize) };
    assert_eq!(bytes(&f, at, 1), [9]);
    assert_eq!(seek(&again, at as i64, DATA), Ok(at));
    drop(f);
    assert_eq!((bytes(&again, at, 1), bytes(&again, 100 * M + 300 * K, 1)), (vec![9], vec![8]));

    // mapped before it has a hole
    let f = new(path);
    f.write_all_at(&[3; M as usize], 0).unwrap();
    // SAFETY: as above.
    let m = unsafe { mmap(0, M as usize, 3, 1, f.as_raw_fd(), 0) };
    assert!(m as isize != -1);
    assert_eq!(fallocate(&f, PUNCH, 128 * K, 512 * K), Ok(0));
    // SAFETY: in the mapping.
    let at = |k: u64| unsafe { m.add((k * K) as usize) };
    // SAFETY: as above.
    unsafe {
        assert_eq!([127, 128, 639, 640].map(|k| at(k).read_volatile()), [3, 0, 0, 3]);
        at(200).write_volatile(5);
    }
    assert_eq!(bytes(&f, 200 * K, 2), [5, 0]);
    assert!(seek(&f, 128 << 10, DATA).unwrap() <= 200 * K);
    // SAFETY: the mapping made above, not used after this.
    unsafe { munmap(m, M as usize) };
}

fn main() {
    let dir = std::env::var("DIR").unwrap_or("/tmp".into());
    let path = format!("{dir}/sparse-{}", std::process::id());
    terabyte(&path);
    gaps(&path);
    punched(&path);
    mapped(&path);
    fs::remove_file(&path).unwrap();
    println!("sparse OK");
}
