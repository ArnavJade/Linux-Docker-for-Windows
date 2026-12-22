// A tmpfs with a size limit at /q (run with `--tmpfs /q:size=1m`): ENOSPC at the exact
// byte, partial writes, space given back by truncate and unlink, one count for all
// processes, statfs, st_dev and /proc/mounts. Prints "tmpfs OK".
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt};

unsafe extern "C" {
    fn statfs(path: *const i8, b: *mut [i64; 15]) -> i32;
    fn fstatfs(fd: i32, b: *mut [i64; 15]) -> i32;
    fn posix_fallocate(fd: i32, off: i64, len: i64) -> i32;
    fn fork() -> i32;
    fn waitpid(pid: i32, st: *mut i32, opt: i32) -> i32;
    fn _exit(c: i32) -> !;
}

const MB: usize = 1 << 20;
const ENOSPC: i32 = 28;
const TMPFS: i64 = 0x0102_1994;

/// (type, blocks, free blocks)
fn space(path: &str) -> (i64, i64, i64) {
    let mut b = [0; 15];
    let p = CString::new(path).unwrap();
    // SAFETY: NUL-terminated path; the buffer has the size of struct statfs.
    assert_eq!(unsafe { statfs(p.as_ptr().cast(), &mut b) }, 0, "statfs {path}");
    assert_eq!(b[1], 4096);
    (b[0], b[2], b[3])
}

fn fill(f: &mut File, chunk: usize) -> usize {
    let (buf, mut n) = (vec![7; chunk], 0);
    loop {
        match f.write(&buf) {
            Ok(k) => n += k,
            Err(e) => {
                assert_eq!(e.raw_os_error(), Some(ENOSPC));
                return n;
            }
        }
    }
}

fn main() {
    assert_eq!(space("/q"), (TMPFS, 256, 256));
    let mut f = File::create("/q/a").unwrap();
    assert_eq!(fill(&mut f, 3000), MB);
    assert_eq!(f.metadata().unwrap().len(), MB as u64);
    assert_eq!(space("/q"), (TMPFS, 256, 0));
    let mut b = [0; 15];
    // SAFETY: open descriptor, buffer as above.
    assert_eq!(unsafe { fstatfs(f.as_raw_fd(), &mut b) }, 0);
    assert_eq!((b[0], b[3]), (TMPFS, 0));

    // full: what is there can be overwritten, a new file can be made but not filled
    assert_eq!(f.write_at(b"xy", 5).unwrap(), 2);
    let mut g = File::create("/q/b").unwrap();
    assert_eq!(g.write(b"x").unwrap_err().raw_os_error(), Some(ENOSPC));

    // space comes back by truncate, O_TRUNC and unlink
    f.set_len(MB as u64 - 5000).unwrap();
    assert_eq!(space("/q").2, 1);
    assert_eq!(g.write(&[1; 5000]).unwrap(), 4096);
    drop(File::create("/q/a").unwrap());
    assert_eq!(space("/q").2, 255);
    // SAFETY: open descriptor.
    assert_eq!(unsafe { posix_fallocate(g.as_raw_fd(), 0, 10 * 4096) }, 0);
    assert_eq!(space("/q").2, 246);
    // SAFETY: as above.
    assert_eq!(unsafe { posix_fallocate(g.as_raw_fd(), 0, 2 * MB as i64) }, ENOSPC);
    drop(g);
    fs::remove_file("/q/b").unwrap();
    assert_eq!(space("/q").2, 256);

    // one limit for all processes, appending included
    for _ in 0..2 {
        // SAFETY: the child only writes a file and exits.
        let pid = unsafe { fork() };
        if pid == 0 {
            let mut f = OpenOptions::new().append(true).open("/q/a").unwrap();
            let r = f.write_all(&vec![3; 400_000]);
            // SAFETY: ends the child without running the parent's destructors.
            unsafe { _exit(r.is_err() as i32) };
        }
        let mut st = 0;
        // SAFETY: valid status pointer.
        assert_eq!(unsafe { waitpid(pid, &mut st, 0) }, pid);
        assert_eq!(st, 0);
    }
    assert_eq!(space("/q").2, 256 - 196); // 800,000 bytes in pages
    let mut f = OpenOptions::new().append(true).open("/q/a").unwrap();
    assert_eq!(fill(&mut f, 100_000), MB - 800_000);

    // a filesystem of its own
    let dev = |p: &str| fs::metadata(p).unwrap().dev();
    assert_ne!(dev("/q"), dev("/"));
    assert_eq!(dev("/q"), dev("/q/a"));
    assert_ne!(space("/").0, TMPFS);
    assert_eq!(space("/proc").0, 0x9fa0);
    let line = fs::read_to_string("/proc/mounts").unwrap();
    let line = line.lines().find(|l| l.contains(" /q ")).expect("/q in /proc/mounts");
    assert!(line.starts_with("tmpfs /q tmpfs rw") && line.contains("size=1024k"), "{line}");
    let info = fs::read_to_string("/proc/self/mountinfo").unwrap();
    let dev = format!(" 0:{} / /q ", dev("/q"));
    assert!(info.contains(&dev), "{dev} in {info}");
    println!("tmpfs OK");
}
