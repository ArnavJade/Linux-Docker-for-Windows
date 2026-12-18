//! Tier-1 tests: layer extraction + overlay semantics on synthetic OCI layers.
use engine_abi::errno::*;
use engine_abi::flags::*;
use engine_vfs::inode::Inode;
use engine_vfs::layer::{Layer, extract_tar};
use engine_vfs::overlay::{Overlay, Resolved, split};
use engine_vfs::registry::decompress;
use engine_vfs::store::Store;
use std::io::Write;
use std::sync::atomic::{AtomicU32, Ordering};

enum E<'a> {
    Dir(&'a str),
    File(&'a str, &'a [u8]),
    Sym(&'a str, &'a str),
    Hard(&'a str, &'a str),
}

fn tar_bytes(entries: &[E]) -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    for e in entries {
        let mut h = tar::Header::new_gnu();
        let (path, data): (&str, &[u8]) = match e {
            E::Dir(p) => {
                h.set_entry_type(tar::EntryType::Directory);
                h.set_mode(0o755);
                (p, b"")
            }
            E::File(p, d) => {
                h.set_entry_type(tar::EntryType::Regular);
                h.set_mode(0o644);
                (p, d)
            }
            E::Sym(p, t) => {
                h.set_entry_type(tar::EntryType::Symlink);
                h.set_link_name(t).unwrap();
                (p, b"")
            }
            E::Hard(p, t) => {
                h.set_entry_type(tar::EntryType::Link);
                h.set_link_name(t).unwrap();
                (p, b"")
            }
        };
        // write the raw name so tests can include "..", ":" etc.
        let name = &mut h.as_gnu_mut().unwrap().name;
        name.fill(0);
        name[..path.len()].copy_from_slice(path.as_bytes());
        h.set_size(data.len() as u64);
        h.set_cksum();
        b.append(&h, data).unwrap();
    }
    b.into_inner().unwrap()
}

fn tmp_store() -> Store {
    static N: AtomicU32 = AtomicU32::new(0);
    let d = std::env::temp_dir().join(format!(
        "winlinux-test-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&d);
    Store::new(d).unwrap()
}

/// Builds an overlay from layer tars given bottom-first.
fn mount(store: &Store, layers: &[Vec<u8>]) -> Overlay {
    let mut lower = Vec::new();
    for (i, t) in layers.iter().enumerate() {
        let db = store.layer_db_path(&format!("l{i}"));
        extract_tar(store, &t[..], &db).unwrap();
        lower.push(Layer::open_ro(&db).unwrap());
    }
    lower.reverse();
    let dir = store.container_dir("c");
    let upper = Layer::open_rw(&dir.join("upper.redb"), Some(dir.join("upper"))).unwrap();
    Overlay::new(store.clone(), upper, lower)
}

fn no_mounts(_: &[Vec<u8>]) -> bool {
    false
}

fn res(o: &Overlay, p: &str) -> Result<Resolved, i32> {
    o.resolve(&[], p.as_bytes(), true, &no_mounts)
}

fn found(o: &Overlay, p: &str) -> Option<engine_vfs::Node> {
    match res(o, p) {
        Ok(Resolved::Found { node, .. }) => Some(node),
        _ => None,
    }
}

fn read(o: &Overlay, p: &str) -> Vec<u8> {
    let n = found(o, p).unwrap_or_else(|| panic!("{p} missing"));
    o.data_path(&n)
        .map(|f| std::fs::read(f).unwrap())
        .unwrap_or_default()
}

fn names(o: &Overlay, p: &str) -> Vec<String> {
    o.readdir(&found(o, p).unwrap())
        .unwrap()
        .into_iter()
        .map(|(n, _)| String::from_utf8(n).unwrap())
        .collect()
}

fn comps(p: &str) -> Vec<Vec<u8>> {
    split(p.as_bytes()).collect()
}

#[test]
fn whiteouts_and_opaque() {
    let s = tmp_store();
    let l0 = tar_bytes(&[
        E::Dir("etc"),
        E::File("etc/a", b"A"),
        E::File("etc/b", b"B"),
        E::Dir("opt"),
        E::File("opt/x", b"X"),
    ]);
    let l1 = tar_bytes(&[
        E::File("etc/.wh.a", b""),
        E::File("etc/c", b"C"),
        E::Dir("opt"),
        E::File("opt/.wh..wh..opq", b""),
        E::File("opt/y", b"Y"),
    ]);
    let o = mount(&s, &[l0, l1]);
    assert_eq!(names(&o, "/etc"), ["b", "c"]);
    assert!(found(&o, "/etc/a").is_none());
    assert_eq!(read(&o, "/etc/b"), b"B");
    assert_eq!(names(&o, "/opt"), ["y"]);
    assert!(found(&o, "/opt/x").is_none());
}

#[test]
fn symlinks_eloop_and_relative() {
    let s = tmp_store();
    let l0 = tar_bytes(&[
        E::Dir("bin"),
        E::File("bin/busybox", b"BB"),
        E::Sym("bin/sh", "busybox"),
        E::Sym("lib", "usr/lib"),
        E::Dir("usr/lib"),
        E::File("usr/lib/libc.so", b"LIBC"),
        E::Sym("loop1", "loop2"),
        E::Sym("loop2", "/loop1"),
        E::Sym("up", "../../../bin"),
    ]);
    let o = mount(&s, &[l0]);
    assert_eq!(read(&o, "/bin/sh"), b"BB");
    assert_eq!(read(&o, "/lib/libc.so"), b"LIBC");
    assert_eq!(
        read(&o, "/up/busybox"),
        b"BB",
        ".. above root stays at root"
    );
    assert_eq!(res(&o, "/loop1").unwrap_err(), ELOOP);
    // lstat semantics: no follow on last component
    let n = match o.resolve(&[], b"/bin/sh", false, &no_mounts).unwrap() {
        Resolved::Found { node, .. } => node,
        r => panic!("{r:?}"),
    };
    assert!(n.inode.is_symlink());
    assert_eq!(res(&o, "/bin/busybox/x").unwrap_err(), ENOTDIR);
    assert_eq!(res(&o, "/nope/x").unwrap_err(), ENOENT);
    match res(&o, "/bin/new").unwrap() {
        Resolved::Missing { parent, name, .. } => {
            assert_eq!((parent, name), (comps("bin"), b"new".to_vec()))
        }
        r => panic!("{r:?}"),
    }
    // relative resolution from a cwd
    match o
        .resolve(&comps("usr/lib"), b"../../bin/sh", true, &no_mounts)
        .unwrap()
    {
        Resolved::Found { comps: c, .. } => assert_eq!(c, comps("bin/busybox")),
        r => panic!("{r:?}"),
    }
}

#[test]
fn posix_names_case_and_windows_illegal() {
    let s = tmp_store();
    let l0 = tar_bytes(&[
        E::File("Makefile", b"upper"),
        E::File("makefile", b"lower"),
        E::File("a:b", b"colon"),
        E::File("CON", b"con"),
        E::File("trailing.", b"dot"),
        E::File("sp ace ", b"sp"),
    ]);
    let o = mount(&s, &[l0]);
    assert_eq!(read(&o, "/Makefile"), b"upper");
    assert_eq!(read(&o, "/makefile"), b"lower");
    assert_eq!(read(&o, "/a:b"), b"colon");
    assert_eq!(read(&o, "/CON"), b"con");
    assert_eq!(read(&o, "/trailing."), b"dot");
    assert_eq!(read(&o, "/sp ace "), b"sp");
}

#[test]
fn zipslip_rejected() {
    let s = tmp_store();
    let t = tar_bytes(&[E::File("../../evil", b"x")]);
    let e = extract_tar(&s, &t[..], &s.layer_db_path("bad")).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::InvalidData);
    let t = tar_bytes(&[E::File("ok/../../evil", b"x")]);
    assert!(extract_tar(&s, &t[..], &s.layer_db_path("bad2")).is_err());
}

#[test]
fn hardlinks_and_dedup() {
    let s = tmp_store();
    let l0 = tar_bytes(&[
        E::File("a", b"same"),
        E::File("b", b"same"),
        E::Hard("c", "a"),
    ]);
    let o = mount(&s, &[l0]);
    let (a, b, c) = (
        found(&o, "/a").unwrap(),
        found(&o, "/b").unwrap(),
        found(&o, "/c").unwrap(),
    );
    assert_eq!(a.ino, c.ino);
    assert_eq!(a.inode.nlink, 2);
    assert_ne!(a.ino, b.ino);
    assert_eq!(
        o.data_path(&a),
        o.data_path(&b),
        "identical content dedups to one blob"
    );
}

#[test]
fn gzip_and_zstd_layers() {
    let s = tmp_store();
    let t = tar_bytes(&[E::File("hello", b"compressed")]);
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(&t).unwrap();
    let zst =
        ruzstd::encoding::compress_to_vec(&t[..], ruzstd::encoding::CompressionLevel::Fastest);
    for (i, blob) in [gz.finish().unwrap(), zst, t.clone()]
        .into_iter()
        .enumerate()
    {
        let p = s.tmp_path("c");
        std::fs::write(&p, blob).unwrap();
        let db = s.layer_db_path(&format!("z{i}"));
        extract_tar(
            &s,
            decompress(std::fs::File::open(&p).unwrap()).unwrap(),
            &db,
        )
        .unwrap();
        let l = Layer::open_ro(&db).unwrap();
        assert!(l.lookup(1, b"hello").unwrap().is_some(), "variant {i}");
    }
}

#[test]
fn copy_up_create_unlink_rename() {
    let s = tmp_store();
    let l0 = tar_bytes(&[
        E::Dir("etc"),
        E::File("etc/motd", b"lower"),
        E::Dir("data"),
        E::File("data/keep", b"k"),
    ]);
    let o = mount(&s, &[l0]);
    // copy-up preserves bytes, then upper writes don't touch the blob
    let n = o.copy_up(&comps("etc/motd")).unwrap();
    assert_eq!(n.layer, 0);
    std::fs::write(o.data_path(&n).unwrap(), b"upper").unwrap();
    assert_eq!(read(&o, "/etc/motd"), b"upper");
    // create, then unlink an upper-only file: no whiteout left behind
    o.create(
        &comps("etc"),
        b"new",
        Inode {
            mode: S_IFREG | 0o600,
            nlink: 1,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(names(&o, "/etc"), ["motd", "new"]);
    assert_eq!(
        o.create(&comps("etc"), b"new", Inode::dir(0o755))
            .unwrap_err(),
        EEXIST
    );
    o.remove(&comps("etc"), b"new", false).unwrap();
    // unlink a lower file -> whiteout
    o.remove(&comps("etc"), b"motd", false).unwrap();
    assert!(names(&o, "/etc").is_empty());
    // rmdir non-empty fails, rename file across dirs works
    assert_eq!(o.remove(&[], b"data", true).unwrap_err(), ENOTEMPTY);
    o.rename(&comps("data"), b"keep", &comps("etc"), b"kept", false)
        .unwrap();
    assert_eq!(names(&o, "/etc"), ["kept"]);
    assert_eq!(read(&o, "/etc/kept"), b"k");
    assert!(names(&o, "/data").is_empty());
    o.remove(&[], b"data", true).unwrap();
    assert!(found(&o, "/data").is_none());
    // recreate dir over a whiteout -> opaque, old lower children stay hidden
    o.create(&[], b"data", Inode::dir(0o700)).unwrap();
    assert!(names(&o, "/data").is_empty());
    // renaming a lower dir is EXDEV (overlayfs without redirect_dir)
    assert_eq!(
        o.rename(&[], b"etc", &[], b"etc2", false).unwrap_err(),
        EXDEV
    );
    // hardlink in upper
    o.link(&comps("etc/kept"), &[], b"kept2").unwrap();
    assert_eq!(found(&o, "/kept2").unwrap().inode.nlink, 2);
    // chmod via copy-up metadata
    o.set_meta(&comps("etc"), |i| i.mode = S_IFDIR | 0o700)
        .unwrap();
    assert_eq!(found(&o, "/etc").unwrap().inode.mode & 0o7777, 0o700);
}

/// F31: two handles on one upper layer (like two processes) used from several
/// threads at once. Every write must land and be
/// visible through the other handle, without deadlock (a hang fails the gate).
#[test]
fn upper_layer_gate_two_handles_many_threads() {
    let d = std::env::temp_dir().join(format!("winlinux-gate-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let db = d.join("upper.redb");
    let a = std::sync::Arc::new(Layer::open_rw(&db, Some(d.join("upper"))).unwrap());
    let b = std::sync::Arc::new(Layer::open_rw(&db, Some(d.join("upper"))).unwrap());
    let nt = 6u64;
    let hs: Vec<_> = (0..nt)
        .map(|t| {
            let (w, r) = if t % 2 == 0 {
                (a.clone(), b.clone())
            } else {
                (b.clone(), a.clone())
            };
            std::thread::spawn(move || {
                for i in 0..40u64 {
                    let name = format!("t{t}-{i}");
                    let ino = w
                        .write(|x| {
                            let ino = x.alloc_ino()?;
                            x.put_inode(ino, &Inode::dir(0o755))?;
                            x.set_dirent(1, name.as_bytes(), ino)?;
                            Ok(ino)
                        })
                        .unwrap();
                    assert_eq!(r.lookup(1, name.as_bytes()).unwrap(), Some(ino));
                    assert!(r.inode(ino).unwrap().is_some());
                }
            })
        })
        .collect();
    for h in hs {
        h.join().unwrap();
    }
    assert_eq!(a.list(1).unwrap().len() as u64, 40 * nt);
}
