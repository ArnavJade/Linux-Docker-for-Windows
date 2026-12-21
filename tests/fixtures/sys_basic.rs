// Stage-1 syscall conformance fixture: file I/O, dirs, metadata, mmap, /proc, /dev.
// Prints "sys_basic OK" on success; panics (exit 101) with the failing check otherwise.
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

fn main() {
    let d = "/tmp/sb";
    let _ = fs::remove_dir_all(d);
    fs::create_dir_all(format!("{d}/sub/deep")).unwrap();
    std::env::set_current_dir(d).unwrap();
    assert_eq!(std::env::current_dir().unwrap().to_str().unwrap(), d);

    // write / read / seek / append / truncate
    let mut f = fs::File::create("a.txt").unwrap();
    f.write_all(b"hello world").unwrap();
    f.seek(SeekFrom::Start(6)).unwrap();
    f.write_all(b"WORLD").unwrap();
    drop(f);
    assert_eq!(fs::read_to_string("a.txt").unwrap(), "hello WORLD");
    let mut f = fs::OpenOptions::new().append(true).open("a.txt").unwrap();
    f.write_all(b"!").unwrap();
    drop(f);
    assert_eq!(fs::read("a.txt").unwrap(), b"hello WORLD!");
    let f = fs::OpenOptions::new().write(true).open("a.txt").unwrap();
    f.set_len(5).unwrap();
    assert_eq!(fs::metadata("a.txt").unwrap().len(), 5);

    // creat(2): truncates, write-only
    unsafe extern "C" {
        fn syscall(n: i64, ...) -> i64;
    }
    fs::write("c.txt", "old").unwrap();
    let fd = unsafe { syscall(85, c"c.txt".as_ptr(), 0o600) };
    assert!(fd >= 0);
    assert_eq!(unsafe { syscall(1, fd, c"new!".as_ptr(), 4u64) }, 4);
    assert_eq!(unsafe { syscall(0, fd, c"".as_ptr(), 0u64) }, -1);
    unsafe { syscall(3, fd) };
    assert_eq!(fs::read_to_string("c.txt").unwrap(), "new!");
    fs::remove_file("c.txt").unwrap();

    // metadata: chmod, symlink, hardlink, rename, unlink
    fs::set_permissions("a.txt", fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(fs::metadata("a.txt").unwrap().mode() & 0o7777, 0o600);
    symlink("a.txt", "lnk").unwrap();
    assert_eq!(fs::read_link("lnk").unwrap().to_str().unwrap(), "a.txt");
    assert_eq!(fs::read_to_string("lnk").unwrap(), "hello");
    assert!(fs::symlink_metadata("lnk").unwrap().file_type().is_symlink());
    fs::hard_link("a.txt", "hard").unwrap();
    assert_eq!(fs::metadata("a.txt").unwrap().nlink(), 2);
    fs::rename("hard", "sub/moved").unwrap();
    assert_eq!(fs::read_to_string("sub/moved").unwrap(), "hello");
    fs::remove_file("sub/moved").unwrap();
    assert!(fs::metadata("sub/moved").is_err());
    assert_eq!(fs::create_dir("sub").unwrap_err().kind(), std::io::ErrorKind::AlreadyExists);

    // readdir (getdents64)
    let mut names: Vec<String> = fs::read_dir(".").unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    names.sort();
    assert_eq!(names, ["a.txt", "lnk", "sub"]);
    fs::remove_dir("sub/deep").unwrap();
    assert!(fs::remove_dir("/tmp").is_err()); // not empty

    // lower-layer file read through the overlay
    assert!(fs::read_to_string("/etc/passwd").unwrap().starts_with("root:"));

    // /proc and /dev
    let argv0 = std::env::args().next().unwrap();
    let exe = fs::read_link("/proc/self/exe").unwrap();
    assert_eq!(exe.to_str().unwrap(), argv0);
    let cmd = fs::read("/proc/self/cmdline").unwrap();
    assert!(cmd.starts_with(format!("{argv0}\0arg1\0").as_bytes()), "{cmd:?}");
    let mut z = [1u8; 64];
    fs::File::open("/dev/zero").unwrap().read_exact(&mut z).unwrap();
    assert!(z.iter().all(|&b| b == 0));
    let mut r = [0u8; 32];
    fs::File::open("/dev/urandom").unwrap().read_exact(&mut r).unwrap();
    assert!(r.iter().any(|&b| b != 0));
    fs::write("/dev/null", b"discard").unwrap();
    assert!(fs::read_to_string("/proc/self/maps").unwrap().contains("[stack]"));

    // heap growth (brk + mmap) and threads-free big allocation
    let v: Vec<u64> = (0..2_000_000).collect();
    assert_eq!(v.iter().sum::<u64>(), 1_999_999_000_000);

    // env + time
    assert_eq!(std::env::var("SB_VAR").unwrap(), "x=1");
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap();
    assert!(t.as_secs() > 1_700_000_000);
    let i = std::time::Instant::now();
    std::thread::sleep(std::time::Duration::from_millis(20));
    assert!(i.elapsed().as_millis() >= 15);

    fs::remove_dir_all(d).unwrap();
    // chmod through an O_PATH descriptor (glibc's fchmodat fallback) and fchmodat2
    fs::write("/tmp/cm", "").unwrap();
    symlink("/tmp/cm", "/tmp/cl").unwrap();
    let mode = || fs::metadata("/tmp/cm").unwrap().mode() & 0o777;
    unsafe {
        let fd = syscall(2, c"/tmp/cm".as_ptr(), 0o10000000 /* O_PATH */);
        let p = std::ffi::CString::new(format!("/proc/self/fd/{fd}")).unwrap();
        assert_eq!((syscall(90, p.as_ptr(), 0o640), mode()), (0, 0o640));
        assert_eq!((syscall(452, -100, c"/tmp/cm".as_ptr(), 0o600, 0x100), mode()), (0, 0o600));
        assert_eq!(syscall(452, -100, c"/tmp/cl".as_ptr(), 0o644, 0x100), -1);
    }

    // a symlink inside a virtual mount, in the middle of a path (bash's <(...))
    let f = std::fs::File::open("/etc/passwd").unwrap();
    let p = format!("/dev/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&f));
    assert!(std::fs::read(&p).unwrap().starts_with(b"root:"), "{p}");
    std::env::set_current_dir("/").unwrap();
    assert!(std::fs::metadata("/proc/self/cwd/etc/passwd").is_ok());

    println!("sys_basic OK");
    std::process::exit(7);
}
