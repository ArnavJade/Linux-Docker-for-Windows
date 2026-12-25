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

/// In a host process of its own, as `winlinux run` does it: the engine is bound to one guest
/// process for good (atime, set-id bits, /proc/self/cmdline).
fn run(fix: &str, args: &[&str], env: &[&str]) -> i32 {
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["one_fixture", "--exact", "--ignored", "--nocapture"])
        .env("WL_FIXTURE", fix)
        .env("WL_ARGS", args.join("\n"))
        .env("WL_ENV", env.join("\n"))
        .status();
    status.unwrap().code().unwrap() - RAN
}

/// Added to the exit code of a fixture, so that no other end of the process looks like one.
const RAN: i32 = 1000;

#[test]
#[ignore = "started by fixtures_run for each fixture"]
fn one_fixture() {
    let fix = std::env::var("WL_FIXTURE").unwrap();
    let list = |name| -> Vec<Vec<u8>> {
        let all = std::env::var(name).unwrap_or_default();
        all.lines().map(|a| a.as_bytes().to_vec()).collect()
    };
    let (ov, dir) = rootfs(&fix);
    let p = std::sync::Arc::new(Process::new(ov, "test", false).unwrap());
    put(&p, &[], &fix, &fixture(&fix), 0o755);
    put(
        &p,
        &["etc"],
        "passwd",
        b"root:x:0:0:root:/root:/bin/sh\n",
        0o644,
    );
    let path = format!("/{fix}").into_bytes();
    let mut argv = vec![path.clone()];
    argv.extend(list("WL_ARGS"));
    let ctx = p.exec(&path, argv, list("WL_ENV")).unwrap();
    let code = p.run(ctx).docker_code();
    drop(p);
    let _ = std::fs::remove_dir_all(dir);
    std::process::exit(RAN + code);
}

#[test]
fn fixtures_run() {
    let fixtures: [(&str, &[&str], &[&str], i32); 7] = [
        ("fsem", &[], &[], 0),
        ("hello", &["x"], &[], 0),
        ("hello_nopie", &[], &[], 0),
        ("sys_basic", &["arg1"], &["SB_VAR=x=1"], 7),
        ("sys_basic_nopie", &["arg1"], &["SB_VAR=x=1"], 7),
        ("fileops", &[], &[], 0),
        // packet sockets and what the tap shows them; the host's network has no eth0 of its own
        ("packet", &[], &["PACKET_LO_ONLY=1"], 0),
    ];
    // all of them, to see each that fails
    let bad: Vec<_> = fixtures
        .iter()
        .map(|&(name, args, env, want)| (name, run(name, args, env), want))
        .filter(|(_, got, want)| got != want)
        .collect();
    assert!(bad.is_empty(), "(fixture, exit code, expected): {bad:?}");
}
