// chroot(2): absolute paths, `..` and absolute symlinks stay inside the new root;
// fork children inherit it; it needs CAP_SYS_CHROOT. Prints "chroot OK".
use std::fs;
use std::os::unix::fs::symlink;

unsafe extern "C" {
    fn chroot(p: *const i8) -> i32;
    fn setuid(u: u32) -> i32;
    fn fork() -> i32;
    fn waitpid(p: i32, st: *mut i32, o: i32) -> i32;
}

fn root(p: &std::ffi::CStr) -> i32 {
    match unsafe { chroot(p.as_ptr()) } {
        0 => 0,
        _ => std::io::Error::last_os_error().raw_os_error().unwrap(),
    }
}

fn main() {
    let _ = fs::remove_dir_all("/tmp/jail");
    fs::create_dir_all("/tmp/jail/etc").unwrap();
    fs::create_dir_all("/tmp/jail/sub").unwrap();
    fs::write("/tmp/jail/etc/name", "inner").unwrap();
    fs::write("/tmp/outer", "outer").unwrap();
    symlink("/etc/name", "/tmp/jail/abs").unwrap();
    symlink("../../../../etc/name", "/tmp/jail/sub/up").unwrap();
    assert_eq!(root(c"/tmp/nope"), 2);
    assert_eq!(root(c"/tmp/outer"), 20);
    assert_eq!(root(c"/tmp/jail"), 0);
    // cwd (/) is now outside the root
    assert!(std::env::current_dir().map_or(true, |d| d.to_str().unwrap().starts_with("(unreachable)")));
    std::env::set_current_dir("/").unwrap();
    assert_eq!(std::env::current_dir().unwrap().to_str(), Some("/"));
    let check = || {
        for p in ["/etc/name", "etc/name", "/abs", "/sub/up", "/../../etc/name", "../../etc/name", "sub/../../etc/name"] {
            assert_eq!(fs::read_to_string(p).expect(p), "inner", "{p}");
        }
        assert!(fs::read("/tmp/outer").is_err());
        assert!(fs::read("../../tmp/outer").is_err());
        assert!(fs::read_dir("/proc").is_err());
        let mut n: Vec<_> = fs::read_dir("/").unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        n.sort();
        assert_eq!(n, ["abs", "etc", "sub"]);
    };
    check();
    std::env::set_current_dir("/sub").unwrap();
    assert_eq!(std::env::current_dir().unwrap().to_str(), Some("/sub"));
    std::env::set_current_dir("/").unwrap();
    let pid = unsafe { fork() };
    if pid == 0 {
        check();
        assert_eq!(unsafe { setuid(1000) }, 0);
        assert_eq!(root(c"/sub"), 1); // EPERM
        std::process::exit(9);
    }
    let mut st = 0;
    unsafe { waitpid(pid, &mut st, 0) };
    assert_eq!(st, 9 << 8);
    println!("chroot OK");
}
