//! Runs the Linux fixtures (tests/fixtures, built by scripts/dev/build-fixtures.ps1) on a
//! scratch overlay with a tiny seeded rootfs. Fixtures missing => test fails with a hint.
use engine_syscalls::Process;
use engine_vfs::inode::Inode;
use engine_vfs::layer::Layer;
use engine_vfs::{Overlay, Store};
use std::path::PathBuf;

fn fixture(name: &str) -> Vec<u8> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/fixtures")
        .join(name);
    std::fs::read(&p)
        .unwrap_or_else(|e| panic!("{}: {e} (run scripts/dev/build-fixtures.ps1)", p.display()))
}

fn rootfs(tag: &str) -> (Overlay, PathBuf) {
    let dir = std::env::temp_dir().join(format!("winlinux-test-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let store = Store::new(&dir).unwrap();
    let upper = Layer::open_rw(&dir.join("c/upper.redb"), Some(dir.join("c/upper"))).unwrap();
    let ov = Overlay::new(store, upper, Vec::new());
    for d in ["tmp", "etc", "proc", "dev", "sys"] {
        ov.create(&[], d.as_bytes(), Inode::dir(0o1777)).unwrap();
    }
    (ov, dir)
}

fn put(p: &Process, parent: &[&str], name: &str, data: &[u8], mode: u32) {
    let parent: Vec<Vec<u8>> = parent.iter().map(|s| s.as_bytes().to_vec()).collect();
    let n = p
        .vfs
        .create_file(&parent, name.as_bytes(), mode, 0, (0, 0))
        .unwrap();
    std::fs::write(p.vfs.ov.spill(&n).unwrap(), data).unwrap();
}

fn run(fix: &str, args: &[&str], env: &[&str]) -> i32 {
    let (ov, dir) = rootfs(fix);
    let p = std::sync::Arc::new(Process::new(ov, "test", false).unwrap());
    put(&p, &[], fix, &fixture(fix), 0o755);
    put(
        &p,
        &["etc"],
        "passwd",
        b"root:x:0:0:root:/root:/bin/sh\n",
        0o644,
    );
    let mut argv = vec![format!("/{fix}").into_bytes()];
    argv.extend(args.iter().map(|a| a.as_bytes().to_vec()));
    let envp = env.iter().map(|e| e.as_bytes().to_vec()).collect();
    let ctx = p.exec(format!("/{fix}").as_bytes(), argv, envp).unwrap();
    let code = p.run(ctx).docker_code();
    drop(p);
    let _ = std::fs::remove_dir_all(dir);
    code
}

// One test (not several) because a Process owns the fixed guest arena; tests in the
// same binary would race for it.
#[test]
fn fixtures_run() {
    // first: a host process binds its guest process once, which atime and set-id bits need
    assert_eq!(run("fsem", &[], &[]), 0);
    assert_eq!(run("hello", &["x"], &[]), 0);
    assert_eq!(run("hello_nopie", &[], &[]), 0);
    assert_eq!(run("sys_basic", &["arg1"], &["SB_VAR=x=1"]), 7);
    assert_eq!(run("sys_basic_nopie", &["arg1"], &["SB_VAR=x=1"]), 7);
    assert_eq!(run("fileops", &[], &[]), 0);
    // packet sockets and what the tap shows them; the host's network has no eth0 of its own
    assert_eq!(run("packet", &[], &["PACKET_LO_ONLY=1"]), 0);
}
