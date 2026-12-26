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
    std::fs::write(o.spill(&n).unwrap(), b"upper").unwrap();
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

/// A second handle on the overlay `mount` built (like another process of the container).
fn reopen(store: &Store, n_layers: usize) -> Overlay {
    let lower = (0..n_layers)
        .rev()
        .map(|i| Layer::open_ro(&store.layer_db_path(&format!("l{i}"))).unwrap())
        .collect();
    let dir = store.container_dir("c");
    let upper = Layer::open_rw(&dir.join("upper.redb"), Some(dir.join("upper"))).unwrap();
    Overlay::new(store.clone(), upper, lower)
}

fn reg() -> Inode {
    Inode {
        mode: S_IFREG | 0o644,
        nlink: 1,
        ..Default::default()
    }
}

/// C-G1: O_EXCL create and mkdir from many "processes" at once: exactly one winner,
/// everyone else EEXIST, and the winner's object is the one left in the tree.
#[test]
fn race_excl_create_and_mkdir_one_winner() {
    let s = tmp_store();
    let o = mount(&s, &[tar_bytes(&[E::Dir("etc"), E::File("etc/x", b"x")])]);
    let o2 = reopen(&s, 1);
    for round in 0..8 {
        let (f, d) = (format!("f{round}"), format!("d{round}"));
        let wins: Vec<(u64, u64)> = std::thread::scope(|sc| {
            let hs: Vec<_> = (0..8)
                .map(|t| {
                    let (o, f, d) = (if t % 2 == 0 { &o } else { &o2 }, &f, &d);
                    sc.spawn(move || {
                        let a = match o.create(&comps("etc"), f.as_bytes(), reg()) {
                            Ok(n) => n.ino,
                            Err(e) => {
                                assert_eq!(e, EEXIST);
                                0
                            }
                        };
                        let b = match o.create(&comps("etc"), d.as_bytes(), Inode::dir(0o755)) {
                            Ok(n) => n.ino,
                            Err(e) => {
                                assert_eq!(e, EEXIST);
                                0
                            }
                        };
                        (a, b)
                    })
                })
                .collect();
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let file_winners: Vec<u64> = wins.iter().map(|w| w.0).filter(|&i| i != 0).collect();
        let dir_winners: Vec<u64> = wins.iter().map(|w| w.1).filter(|&i| i != 0).collect();
        assert_eq!(file_winners.len(), 1, "round {round}: {wins:?}");
        assert_eq!(dir_winners.len(), 1, "round {round}: {wins:?}");
        assert_eq!(
            found(&o, &format!("/etc/{f}")).unwrap().ino,
            file_winners[0]
        );
        assert_eq!(
            found(&o2, &format!("/etc/{d}")).unwrap().ino,
            dir_winners[0]
        );
    }
}

/// C-G2: racing copy-ups of one lower file end on the same upper inode, so writes
/// made through every racer's node land in the one visible file.
#[test]
fn race_copy_up_no_lost_writes() {
    use std::io::Write;
    let s = tmp_store();
    let o = mount(
        &s,
        &[tar_bytes(&[E::Dir("var"), E::File("var/log", b"base\n")])],
    );
    let o2 = reopen(&s, 1);
    std::thread::scope(|sc| {
        for t in 0..8 {
            let o = if t % 2 == 0 { &o } else { &o2 };
            sc.spawn(move || {
                let n = o.copy_up(&comps("var/log")).unwrap();
                let mut f = std::fs::OpenOptions::new()
                    .append(true)
                    .open(o.spill(&n).unwrap())
                    .unwrap();
                // one write each: `writeln!` makes three, and other lines get in between
                f.write_all(format!("line{t}\n").as_bytes()).unwrap();
            });
        }
    });
    let text = String::from_utf8(read(&o2, "/var/log")).unwrap();
    assert!(text.starts_with("base\n"), "{text}");
    for t in 0..8 {
        assert!(text.contains(&format!("line{t}\n")), "line{t} lost: {text}");
    }
    let upper = s.container_dir("c").join("upper");
    let files: Vec<_> = std::fs::read_dir(upper).unwrap().collect();
    assert_eq!(files.len(), 1, "orphaned or temp copies left: {files:?}");
}

/// C-G3: rename-over-existing is atomic: readers never see the name missing.
#[test]
fn rename_over_never_enoent() {
    let s = tmp_store();
    let o = mount(
        &s,
        &[tar_bytes(&[E::Dir("etc"), E::File("etc/conf", b"v0")])],
    );
    let o2 = reopen(&s, 1);
    let done = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|sc| {
        let readers: Vec<_> = (0..3)
            .map(|t| {
                let (o, done) = (if t % 2 == 0 { &o } else { &o2 }, &done);
                sc.spawn(move || {
                    let mut n = 0;
                    while !done.load(Ordering::Relaxed) {
                        assert!(found(o, "/etc/conf").is_some(), "ENOENT during rename");
                        n += 1;
                    }
                    n
                })
            })
            .collect();
        for i in 0..60 {
            let o = if i % 2 == 0 { &o } else { &o2 };
            let tmp = format!("conf.tmp{i}");
            let n = o.create(&comps("etc"), tmp.as_bytes(), reg()).unwrap();
            std::fs::write(o.data_path(&n).unwrap(), format!("v{i}")).unwrap();
            o.rename(&comps("etc"), tmp.as_bytes(), &comps("etc"), b"conf", false)
                .unwrap();
        }
        done.store(true, Ordering::Relaxed);
        for r in readers {
            assert!(r.join().unwrap() > 0);
        }
    });
    assert_eq!(read(&o, "/etc/conf"), b"v59");
    assert_eq!(names(&o, "/etc"), ["conf"]);
    // only the live file's data remains in the upper dir
    let upper = s.container_dir("c").join("upper");
    assert_eq!(std::fs::read_dir(upper).unwrap().count(), 1);
}

/// Racing rename of one source to different names: exactly one succeeds.
#[test]
fn race_rename_one_winner() {
    let s = tmp_store();
    let o = mount(&s, &[tar_bytes(&[E::Dir("d")])]);
    let o2 = reopen(&s, 1);
    for round in 0..6 {
        let src = format!("s{round}");
        o.create(&comps("d"), src.as_bytes(), reg()).unwrap();
        let ok: usize = std::thread::scope(|sc| {
            let hs: Vec<_> = (0..6)
                .map(|t| {
                    let (o, src) = (if t % 2 == 0 { &o } else { &o2 }, &src);
                    sc.spawn(move || {
                        let dst = format!("t{round}-{t}");
                        match o.rename(
                            &comps("d"),
                            src.as_bytes(),
                            &comps("d"),
                            dst.as_bytes(),
                            false,
                        ) {
                            Ok(()) => 1,
                            Err(e) => {
                                assert_eq!(e, ENOENT);
                                0
                            }
                        }
                    })
                })
                .collect();
            hs.into_iter().map(|h| h.join().unwrap()).sum()
        });
        assert_eq!(ok, 1, "round {round}");
    }
    assert_eq!(names(&o, "/d").len(), 6);
}

/// Metadata-only copy-up: chmod/rename of a lower file copies no data; the first
/// write-open does. Renaming onto another hard link of the same inode is a no-op.
#[test]
fn metacopy_and_rename_hardlink_noop() {
    let s = tmp_store();
    let o = mount(
        &s,
        &[tar_bytes(&[
            E::Dir("usr"),
            E::File("usr/big", b"payload"),
            E::Hard("usr/big2", "usr/big"),
        ])],
    );
    let blob = o.data_path(&found(&o, "/usr/big").unwrap()).unwrap();
    let n = o
        .set_meta(&comps("usr/big"), |i| i.mode = S_IFREG | 0o600)
        .unwrap();
    assert_eq!((n.layer, o.data_path(&n).as_ref()), (0, Some(&blob)));
    o.rename(&comps("usr"), b"big", &[], b"moved", false)
        .unwrap();
    let upper = s.container_dir("c").join("upper");
    assert_eq!(
        std::fs::read_dir(&upper).unwrap().count(),
        0,
        "no data copied"
    );
    assert_eq!(read(&o, "/moved"), b"payload");
    let n = o.copy_up(&comps("moved")).unwrap();
    assert_ne!(o.spill(&n).unwrap(), blob);
    std::fs::write(o.spill(&n).unwrap(), b"changed").unwrap();
    assert_eq!(read(&o, "/moved"), b"changed");
    assert_eq!(std::fs::read(&blob).unwrap(), b"payload", "blob untouched");
    assert_eq!(found(&o, "/moved").unwrap().inode.mode & 0o777, 0o600);
    // hard links in the upper layer: rename one onto the other keeps both
    o.link(&comps("moved"), &[], b"moved2").unwrap();
    o.rename(&[], b"moved", &[], b"moved2", false).unwrap();
    assert_eq!(read(&o, "/moved"), b"changed");
    assert_eq!(read(&o, "/moved2"), b"changed");
    // rename a dir over an empty dir; over a non-empty one fails
    o.create(&[], b"a", Inode::dir(0o755)).unwrap();
    o.create(&[], b"b", Inode::dir(0o755)).unwrap();
    o.rename(&[], b"a", &[], b"b", false).unwrap();
    assert!(found(&o, "/a").is_none());
    assert_eq!(
        o.rename(&[], b"b", &[], b"usr", false).unwrap_err(),
        ENOTEMPTY
    );
}

/// C-G7: st_ino survives copy-up (metadata and data) of files and directories.
#[test]
fn st_ino_stable_across_copy_up() {
    let s = tmp_store();
    let o = mount(&s, &[tar_bytes(&[E::Dir("etc"), E::File("etc/f", b"x")])]);
    let (d0, f0) = (found(&o, "/etc").unwrap(), found(&o, "/etc/f").unwrap());
    assert_ne!(d0.layer, 0);
    o.set_meta(&comps("etc/f"), |i| i.uid = 5).unwrap();
    let f1 = found(&o, "/etc/f").unwrap();
    let f2 = o.copy_up(&comps("etc/f")).unwrap();
    let d1 = found(&o, "/etc").unwrap();
    assert_eq!((f1.layer, d1.layer), (0, 0));
    assert_eq!([f1.st_ino(), f2.st_ino()], [f0.st_ino(); 2]);
    assert_eq!(d1.st_ino(), d0.st_ino());
    // ... and through a rename; upper-only objects keep their own number
    o.rename(&comps("etc"), b"f", &[], b"g", false).unwrap();
    assert_eq!(found(&o, "/g").unwrap().st_ino(), f0.st_ino());
    let n = o.create(&[], b"new", reg()).unwrap();
    assert_eq!(n.st_ino(), n.ino);
    assert_ne!(n.st_ino(), f0.st_ino());
}

/// C-G6: writes move an upper file's mtime (from NTFS); chmod moves only ctime;
/// entry changes move the directory's mtime; utimes reaches the host file;
/// copy-up keeps the lower mtime.
#[test]
fn timestamps_follow_changes() {
    let s = tmp_store();
    let o = mount(&s, &[tar_bytes(&[E::Dir("d"), E::File("d/old", b"x")])]);
    let times = |p: &str| o.size_times(&found(&o, p).unwrap()).1;
    let lower_m = times("/d/old")[1];
    o.copy_up(&comps("d/old")).unwrap();
    assert_eq!(times("/d/old")[1], lower_m, "copy-up keeps mtime");
    let dir0 = times("/d");
    std::thread::sleep(std::time::Duration::from_millis(20));
    let n = o.create(&comps("d"), b"f", reg()).unwrap();
    let dir1 = times("/d");
    assert!(dir1[1] > dir0[1] && dir1[2] > dir0[2], "{dir0:?} {dir1:?}");
    let t0 = times("/d/f");
    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::write(o.data_path(&n).unwrap(), b"more").unwrap();
    let t1 = times("/d/f");
    assert!(
        t1[1] > t0[1] && t1[2] >= t1[1] && t1[0] == t0[0],
        "a write moves no atime: {t0:?} {t1:?}"
    );
    o.accessed(&found(&o, "/d/f").unwrap());
    let read = times("/d/f");
    assert!(read[0] > t1[0] && read[2] == t1[2], "{t1:?} {read:?}");
    o.accessed(&found(&o, "/d/f").unwrap());
    assert_eq!(times("/d/f")[0], read[0], "relatime");
    let stored = |o: &Overlay| found(o, "/d/f").unwrap().inode.atime_nsec;
    assert_ne!(stored(&o), read[0].1, "not yet stored");
    o.save_atimes();
    assert_eq!((stored(&o), times("/d/f")[0]), (read[0].1, read[0]));
    std::thread::sleep(std::time::Duration::from_millis(20));
    o.set_meta(&comps("d/f"), |i| i.mode = S_IFREG | 0o600)
        .unwrap();
    let t2 = times("/d/f");
    assert!(t2[1] == t1[1] && t2[2] > t1[2], "chmod: {t1:?} {t2:?}");
    o.set_meta(&comps("d/f"), |i| {
        (i.mtime, i.mtime_nsec) = (1_000_000_000, 5_000_000)
    })
    .unwrap();
    assert_eq!(times("/d/f")[1], (1_000_000_000, 5_000_000), "utimes");
    o.remove(&comps("d"), b"old", false).unwrap();
    assert!(times("/d")[1] > dir1[1], "unlink moves dir mtime");
}

/// A writer process (like `tar x`) killed mid-way, 4 times: the upper layer reopens,
/// every entry resolves with its data file, contents are whole or still being
/// written, and creates continue. The child mode runs when the env var is set.
#[test]
fn upper_layer_survives_killed_writer() {
    let ow = |root: &str| {
        let s = Store::new(root).unwrap();
        reopen(&s, 1)
    };
    if let Ok(root) = std::env::var("WINLINUX_CRASH_WRITER") {
        let o = ow(&root);
        let round = std::env::var("WINLINUX_CRASH_ROUND").unwrap();
        // runs until the parent kills it
        for i in 0..u64::MAX {
            let name = format!("r{round}-{i}");
            let d = format!("r{round}-{}", i / 50);
            let _ = o.create(&comps("x"), d.as_bytes(), Inode::dir(0o755));
            let n = o
                .create(&comps(&format!("x/{d}")), name.as_bytes(), reg())
                .unwrap();
            std::fs::write(o.data_path(&n).unwrap(), name.repeat(200)).unwrap();
            if i % 7 == 0 {
                o.remove(&comps(&format!("x/{d}")), name.as_bytes(), false)
                    .unwrap();
            }
            if i == 25 {
                println!("ready"); // the parent times the kill from here, not from spawn
            }
        }
        return;
    }
    let s = tmp_store();
    let root = s.root.to_string_lossy().into_owned();
    drop(mount(&s, &[tar_bytes(&[E::Dir("x")])]));
    let exe = std::env::current_exe().unwrap();
    for round in 0..4u64 {
        let mut c = std::process::Command::new(&exe)
            .args([
                "--exact",
                "upper_layer_survives_killed_writer",
                "--nocapture",
            ])
            .env("WINLINUX_CRASH_WRITER", &root)
            .env("WINLINUX_CRASH_ROUND", round.to_string())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        // Startup under load can take longer than the run itself: wait for progress.
        let mut out = std::io::BufReader::new(c.stdout.take().unwrap());
        let mut line = String::new();
        loop {
            line.clear();
            if std::io::BufRead::read_line(&mut out, &mut line).unwrap() == 0 || line == "ready\n" {
                break;
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(100 + 111 * round));
        c.kill().unwrap(); // TerminateProcess: mid-transaction or mid-write
        c.wait().unwrap();
    }
    let o = ow(&root);
    let (mut files, mut partial) = (0, 0);
    for d in names(&o, "/x") {
        for f in names(&o, &format!("/x/{d}")) {
            let body = read(&o, &format!("/x/{d}/{f}"));
            let whole = f.repeat(200);
            assert!(
                body.is_empty() || body == whole.as_bytes(),
                "{d}/{f}: torn content"
            );
            partial += body.is_empty() as u32;
            files += 1;
        }
    }
    assert!(files > 80, "writer made too little progress: {files}");
    assert!(
        partial <= 4,
        "{partial} empty files: at most one per killed round"
    );
    o.create(&comps("x"), b"after", reg()).unwrap();
    assert!(found(&o, "/x/after").is_some());
}

/// Stale container dirs (killed runs) are swept; live (locked), kept and young
/// ones stay.
#[test]
fn sweep_removes_only_dead_containers() {
    let s = tmp_store();
    let live = s.claim_container("live", false).unwrap();
    drop(s.claim_container("dead", false).unwrap());
    drop(s.claim_container("kept", true).unwrap());
    drop(s.claim_container("_inspect", false).unwrap());
    std::fs::create_dir_all(s.container_dir("legacy")).unwrap(); // no lock file
    let zero = std::time::Duration::ZERO;
    assert_eq!(s.sweep_containers(std::time::Duration::from_secs(3600)), 0);
    assert_eq!(s.sweep_containers(zero), 2);
    for (id, there) in [
        ("live", true),
        ("dead", false),
        ("kept", true),
        ("_inspect", true),
        ("legacy", false),
    ] {
        assert_eq!(s.container_dir(id).exists(), there, "{id}");
    }
    drop(live);
    assert_eq!(s.sweep_containers(zero), 1);
    assert!(!s.container_dir("live").exists());
}

/// Somebody looks at a container's lock file for a moment: the container starts all the same,
/// but not one that is in use.
#[test]
fn a_claim_waits_for_a_moment() {
    let s = tmp_store();
    let other = s.claim_container("c", false).unwrap();
    let t = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(200));
        drop(other);
    });
    let mine = s.claim_container("c", false).unwrap();
    t.join().unwrap();
    let e = s.claim_container("c", false).err().unwrap();
    assert_eq!(e.raw_os_error(), Some(32));
    drop(mine);
}

#[test]
fn volumes_are_linux_filesystems() {
    let store = tmp_store();
    let mut o = mount(
        &store,
        &[tar_bytes(&[
            E::Dir("data"),
            E::Dir("data/sub"),
            E::File("data/sub/f", b"image"),
            E::Sym("data/l", "sub/f"),
            E::Dir("empty"),
        ])],
    );
    let data = comps("data");
    o.set_meta(&data, |i| (i.uid, i.mode) = (70, S_IFDIR | 0o700))
        .unwrap();
    // a file the container wrote (its bytes are in the upper layer)
    let n = o.create(&data, b"own", reg()).unwrap();
    std::fs::write(o.data_path(&n).unwrap(), b"mine").unwrap();

    let dir = store.root.join("volumes/v/_data");
    assert!(
        engine_vfs::open_volume(&store, &dir, false)
            .unwrap()
            .is_none()
    );
    engine_vfs::create_volume(&dir).unwrap();
    let mount = |ro| engine_vfs::open_volume(&store, &dir, ro).unwrap().unwrap();
    let open = || mount(false);
    let v = open();
    o.seed_volume(&data, &v).unwrap();
    o.add_volume(data.clone(), v, false).unwrap();
    o.add_volume(comps("empty/ro"), mount(true), true).unwrap();

    // seeded: contents, links, owner and mode, and independent of the image
    let root = found(&o, "/data").unwrap();
    assert_eq!((root.inode.uid, root.inode.mode & 0o777), (70, 0o700));
    assert_eq!(names(&o, "/data"), ["l", "own", "sub"]);
    assert_eq!(
        (read(&o, "/data/l"), read(&o, "/data/own")),
        (b"image".into(), b"mine".into())
    );
    let n = o.copy_up(&comps("data/sub/f")).unwrap();
    std::fs::write(o.spill(&n).unwrap(), b"new").unwrap();
    // what bind mounts cannot do: case, chown, symlinks, names Windows forbids
    for f in [&b"File"[..], b"file", b"a:b"] {
        o.create(&data, f, reg()).unwrap();
    }
    let n = o.set_meta(&comps("data/file"), |i| {
        (i.uid, i.mode) = (999, S_IFREG | 0o600)
    });
    assert_eq!(n.unwrap().inode.uid, 999);
    o.link(&comps("data/file"), &data, b"hard").unwrap();
    assert_eq!(found(&o, "/data/File").unwrap().inode.uid, 0);
    assert_eq!(
        found(&o, "/data/hard").unwrap().st_ino(),
        found(&o, "/data/file").unwrap().st_ino()
    );
    // the same volume elsewhere: shared contents, read-only, other st_ino
    assert_eq!(read(&o, "/empty/ro/sub/f"), b"new");
    assert_ne!(
        found(&o, "/empty/ro/file").unwrap().st_ino(),
        found(&o, "/data/file").unwrap().st_ino()
    );
    let ro = comps("empty/ro");
    assert_eq!(o.create(&ro, b"x", reg()).unwrap_err(), EROFS);
    assert_eq!(o.remove(&ro, b"file", false), Err(EROFS));
    assert_eq!(o.copy_up(&comps("empty/ro/file")).unwrap_err(), EROFS);
    assert_eq!(o.set_meta(&ro, |_| ()).unwrap_err(), EROFS);
    let locked = ["empty", "empty/ro", "empty/ro/file", "data", "data/sub"];
    assert_eq!(
        locked.map(|p| o.read_only(&comps(p))),
        [false, true, true, false, false]
    );
    // mount points stay; nothing moves between filesystems
    assert_eq!(o.remove(&[], b"data", true), Err(EBUSY));
    assert_eq!(o.rename(&data, b"file", &[], b"file", false), Err(EXDEV));
    assert_eq!(o.link(&comps("data/file"), &[], b"file"), Err(EXDEV));
    o.rename(&data, b"file", &comps("data/sub"), b"g", false)
        .unwrap();
    o.remove(&data, b"own", false).unwrap();
    assert_eq!(names(&o, "/data/sub"), ["f", "g"]);
    // a used volume is not seeded again, and none of this reached the container
    o.seed_volume(&comps("empty"), &open()).unwrap();
    let plain = reopen(&store, 1);
    assert_eq!(names(&plain, "/data"), ["l", "own", "sub"]);
    assert_eq!(read(&plain, "/data/sub/f"), b"image");
}

#[test]
fn layers_survive_tar_and_copy_merges_into_the_image() {
    use engine_vfs::pack::*;
    let d = std::env::temp_dir().join(format!("wl-pack-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let store = Store::new(&d).unwrap();
    let long = "n".repeat(150);
    let mut b = tar::Builder::new(Vec::new());
    let mut add = |name: &str, et: tar::EntryType, mode: u32, link: &str, data: &[u8]| {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(et);
        h.set_mode(mode);
        h.set_uid(7);
        h.set_gid(8);
        h.set_mtime(1000);
        h.set_size(data.len() as u64);
        if !link.is_empty() {
            h.as_old_mut().linkname[..link.len()].copy_from_slice(link.as_bytes());
        }
        b.append_data(&mut h, name, data).unwrap();
    };
    use tar::EntryType as E;
    add("tmp/", E::Directory, 0o1777, "", b"");
    add("usr/lib/", E::Directory, 0o755, "", b"");
    add("lib", E::Symlink, 0o777, "usr/lib", b"");
    add(&format!("usr/{long}"), E::Regular, 0o4755, "", b"data");
    add("usr/hard", E::Link, 0o755, "usr/lib/a", b"");
    add("usr/lib/a", E::Regular, 0o640, "", b"abc");
    add("usr/lib/b", E::Link, 0o640, "usr/lib/a", b"");
    add("usr/.wh.gone", E::Regular, 0o644, "", b"");
    add("usr/lib/.wh..wh..opq", E::Regular, 0o644, "", b"");
    let f = d.join("t.tar");
    std::fs::write(&f, b.into_inner().unwrap()).unwrap();
    // tar -> layer -> tar -> layer gives the same layer
    let u = Unpacked::new(&store, std::fs::File::open(&f).unwrap()).unwrap();
    let root = u.overlay().root().unwrap();
    let empty = open_layers(&store, &[]).unwrap();
    let all = |p: &str| -> Vec<Vec<u8>> { engine_vfs::overlay::split(p.as_bytes()).collect() };
    let base = copy_layer(
        &store,
        &empty,
        &[],
        &[(u.overlay(), root, vec![], &|_| true)],
        Perm::default(),
    )
    .unwrap();
    let tar1 = d.join("1.tar");
    let l = engine_vfs::layer::Layer::open_ro(&store.layer_db_path(&base[7..])).unwrap();
    export_layer(&store, &l, std::fs::File::create(&tar1).unwrap()).unwrap();
    let bytes = std::fs::read(&tar1).unwrap();
    assert_eq!(
        base[7..],
        engine_vfs::store::hex(&engine_vfs::store::sha256_bytes(&bytes))
    );
    let db = d.join("2.redb");
    engine_vfs::layer::extract_tar(&store, &bytes[..], &db).unwrap();
    let mut again = Vec::new();
    export_layer(
        &store,
        &engine_vfs::layer::Layer::open_ro(&db).unwrap(),
        &mut again,
    )
    .unwrap();
    assert!(again == bytes, "tar round trip");
    let image = open_layers(&store, std::slice::from_ref(&base)).unwrap();
    let n = image.walk(&all(&format!("usr/{long}"))).unwrap();
    assert_eq!(
        (n.inode.mode & 0o7777, n.inode.uid, n.inode.size),
        (0o4755, 0, 4)
    );
    // COPY into it: existing directories keep their mode, files get the new owner
    let src = image.walk(&all("usr/lib")).unwrap();
    let perm = Perm {
        uid: 5,
        gid: 6,
        mode: None,
    };
    let l2 = copy_layer(
        &store,
        &image,
        &[all("made/up")],
        &[(&image, src, all("tmp"), &|_| true)],
        perm,
    )
    .unwrap();
    let top = open_layers(&store, &[base.clone(), l2]).unwrap();
    let get = |p: &str| {
        let i = top.walk(&all(p)).unwrap().inode;
        (i.mode & 0o7777, i.uid, i.gid)
    };
    assert_eq!(get("tmp"), (0o1777, 0, 0));
    assert_eq!(get("tmp/a"), (0o640, 5, 6));
    assert_eq!(get("made/up"), (0o755, 5, 6));
    let n = image.walk(&all("usr/lib/a")).unwrap();
    let e = copy_layer(
        &store,
        &image,
        &[],
        &[(&image, n, all("tmp"), &|_| true)],
        perm,
    );
    assert!(e.unwrap_err().to_string().contains("over directory"));
    // a name moved to another image leaves the old image reachable by its id
    let rec = |id: &str| serde_json::json!({"name": "x:1", "manifest_digest": id, "config": {"os": "linux", "architecture": "amd64"}, "layers": [base]});
    engine_vfs::put_image(&store, &rec("sha256:aa")).unwrap();
    engine_vfs::put_image(&store, &rec("sha256:bb")).unwrap();
    assert_eq!(
        engine_vfs::load_image(&store, "<none>@sha256:aa").unwrap()["manifest_digest"],
        "sha256:aa"
    );
    assert_eq!(engine_vfs::list_images(&store).unwrap(), ["x:1"]);
    // save -> load
    let mut ar = Vec::new();
    save(&store, &[(rec("sha256:bb"), vec!["y:2".into()])], &mut ar).unwrap();
    std::fs::write(&f, &ar).unwrap();
    let got = load(&store, std::fs::File::open(&f).unwrap()).unwrap();
    assert_eq!(got[0]["name"], "y:2");
    assert_eq!(got[0]["layers"], serde_json::json!([base]));
    drop((u, empty, image, top, l));
    let _ = std::fs::remove_dir_all(&d);
}

/// A container can put links into its own directory; whoever works on that directory from
/// outside must not follow them.
#[test]
fn planted_links_are_refused() {
    let store = tmp_store();
    let dir = store.container_dir("evil");
    let open = || Layer::open_rw(&dir.join("upper.redb"), Some(dir.join("upper")));
    let o = Overlay::new(store.clone(), open().unwrap(), Vec::new());
    let n = o.create(&[], b"f", reg()).unwrap();
    std::fs::write(o.data_path(&n).unwrap(), b"mine").unwrap();
    engine_vfs::pack::commit_container(&store, "evil").unwrap();

    let secret = store.root.join("secret");
    std::fs::create_dir_all(&secret).unwrap();
    let name = o.data_path(&n).unwrap();
    std::fs::write(secret.join(name.file_name().unwrap()), b"the user's").unwrap();
    std::fs::rename(dir.join("upper"), dir.join("old")).unwrap();
    let link = |cmd: &[&str], from: &std::path::Path, to: &std::path::Path| {
        let mut c = std::process::Command::new("cmd");
        let c = c.args(["/c", "mklink"]).args(cmd).arg(from).arg(to);
        c.output().unwrap().status.success()
    };
    assert!(link(&["/J"], &dir.join("upper"), &secret));
    let e = engine_vfs::pack::commit_container(&store, "evil").unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied, "{e}");

    // symlinks to files need a privilege or developer mode
    drop(o);
    let other = store.root.join("other.redb");
    std::fs::rename(dir.join("upper.redb"), &other).unwrap();
    if link(&[], &dir.join("upper.redb"), &other) {
        assert_eq!(
            open().err().unwrap().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert!(link(&[], &dir.join("keep"), &secret.join("k")));
        std::fs::write(secret.join("k"), "kept").unwrap();
        drop(store.claim_container("evil", true).unwrap());
        assert_eq!(std::fs::read(secret.join("k")).unwrap(), b"kept");
    } else {
        eprintln!("no right to make symlinks here: that part is not tested");
    }
    // cleaning up removes the links, not what they lead to
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(secret.join(name.file_name().unwrap()).exists());
}

/// A layer of a version without copies of small files gets them, also while it is in use.
#[test]
fn old_layers_get_small_files() {
    let s = tmp_store();
    let db = s.tmp_path("old");
    let tar = tar_bytes(&[E::Dir("d"), E::File("d/a", b"abc"), E::File("d/b", b"")]);
    extract_tar(&s, &tar[..], &db).unwrap();
    {
        let raw = redb::Database::open(&db).unwrap();
        let w = raw.begin_write().unwrap();
        let small = redb::TableDefinition::<u64, &[u8]>::new("small");
        assert!(w.delete_table(small).unwrap());
        w.commit().unwrap();
    }
    let running = Layer::open_ro(&db).unwrap();
    engine_vfs::layer::add_small(&s, &db, |n| assert_eq!(n, 1)).unwrap();
    let ino = running.lookup(1, b"d").unwrap().unwrap();
    let a = running.lookup(ino, b"a").unwrap().unwrap();
    let up = Layer::open_rw(&s.tmp_path("u"), Some(s.tmp_path("ud"))).unwrap();
    let o = Overlay::new(s.clone(), up, vec![Layer::open_ro(&db).unwrap()]);
    let n = found(&o, "/d/a").unwrap();
    assert_eq!(n.ino, a);
    std::fs::remove_file(o.data_path(&n).unwrap()).unwrap();
    let b = o.open_body(&n, false).unwrap().unwrap();
    assert_eq!(b.small(<[u8]>::to_vec).unwrap().unwrap(), b"abc");
}

/// The layers of a fork child: opened when they are needed, or when there is time.
#[test]
fn layers_opened_later() {
    let s = tmp_store();
    let tars = [
        tar_bytes(&[E::Dir("d"), E::File("d/a", b"below"), E::File("d/b", b"b")]),
        tar_bytes(&[E::Dir("d"), E::File("d/a", b"above")]),
    ];
    let dbs = [s.layer_db_path("later0"), s.layer_db_path("later1")];
    for (t, db) in tars.iter().zip(&dbs) {
        extract_tar(&s, &t[..], db).unwrap();
    }
    let mount = |name: &str| {
        let up = Layer::open_rw(&s.tmp_path(name), Some(s.tmp_path(&format!("{name}-d"))));
        let lower = dbs.iter().rev().map(|db| Layer::open_later(db)).collect();
        Overlay::new(s.clone(), up.unwrap(), lower)
    };
    let o = mount("u1");
    let both = |o: &Overlay| {
        std::thread::scope(|t| {
            for _ in 0..4 {
                t.spawn(|| {
                    assert_eq!(
                        (read(o, "/d/a"), read(o, "/d/b")),
                        (b"above".into(), b"b".into())
                    )
                });
            }
        })
    };
    both(&o);
    // a layer that cannot be opened is an error of the calls that need it, not "no such file"
    let (idle, late) = (mount("u2"), mount("u3"));
    idle.open_layers(|| false);
    drop(o);
    let away = s.tmp_path("away");
    std::fs::rename(&dbs[0], &away).unwrap();
    late.open_layers(|| true);
    for o in [&idle, &late] {
        assert_eq!(res(o, "/d/b").err(), Some(5)); // EIO
    }
    std::fs::rename(&away, &dbs[0]).unwrap();
    both(&idle);
    both(&late);
    assert!(Layer::open_ro(&away).is_err());
}

/// An unlinked file that is still open keeps its record and data until `release`.
#[test]
fn unlinked_open_file_stays_until_its_last_close() {
    let s = tmp_store();
    let o = mount(&s, &[tar_bytes(&[E::Dir("d")])]);
    let n = o.create(&comps("d"), b"f", reg()).unwrap();
    let held = o.open_body(&n, true).unwrap().unwrap();
    let data = o.data_path(&n).unwrap();
    o.remove(&comps("d"), b"f", false).unwrap();
    assert!(found(&o, "/d/f").is_none() && data.exists());
    assert_eq!(o.refresh(&comps("d/f"), &n).unwrap().inode.nlink, 0);
    assert!(!o.release(&n), "still open");
    drop(held);
    assert!(o.release(&n));
    assert!(!data.exists() && o.refresh(&comps("d/f"), &n).is_none());
}

/// A small new file is in the database, for every process, until one needs it on disk.
#[test]
fn small_file_moves_to_disk() {
    let s = tmp_store();
    let o = mount(
        &s,
        &[tar_bytes(&[E::Dir("d"), E::File("d/image", b"blob")])],
    );
    let make = |name: &[u8]| {
        let n = o.create_to_open(&comps("d"), name, reg()).unwrap();
        let (a, b) = (o.open_body(&n, true), o.open_body(&n, true));
        (n, a.unwrap().unwrap(), b.unwrap().unwrap())
    };
    let bytes = |b: &engine_vfs::body::Body| b.small(<[u8]>::to_vec).unwrap();
    let (n, a, b) = make(b"f");
    assert_eq!(a.write_at(b"one", 2), Ok(3));
    assert_eq!(b.write_at(b"two", u64::MAX), Ok(3));
    assert_eq!(bytes(&a).unwrap(), b"\0\0onetwo");
    let now = o.refresh(&comps("d/f"), &n).unwrap();
    assert_eq!((o.size_of(&now), o.read_data(&now).unwrap().len()), (8, 8));
    // the third write of a holder, a large one, a handle
    assert_eq!((a.write_at(b"3", 0), a.write_at(b"4", 1)), (Ok(1), Ok(1)));
    assert!(a.opened().is_some() && bytes(&b).is_none());
    let now = o.refresh(&comps("d/f"), &n).unwrap();
    assert_eq!(o.read_data(&now).unwrap(), b"34onetwo");
    assert_eq!((b.resize(3), b.size()), (Ok(false), 8));
    let (n2, c, _d) = make(b"g");
    let big = vec![7; engine_vfs::body::MAX + 1];
    assert_eq!(
        (c.write_at(&big, 0), c.size()),
        (Ok(big.len()), big.len() as u64)
    );
    // unlinked while open, small or not: kept until the last close
    let (m, e, e2) = make(b"h");
    assert_eq!(e.write_at(b"x", 0), Ok(1));
    for (n, name) in [(&n, b"f"), (&n2, b"g"), (&m, b"h")] {
        o.remove(&comps("d"), name, false).unwrap();
        assert!(!o.release(n), "still open");
    }
    assert_eq!(bytes(&e2).unwrap(), b"x");
    drop((e, e2));
    assert!(o.release(&m) && o.refresh(&comps("d/h"), &m).is_none());
    // an image's bytes come from its layer
    let i = found(&o, "/d/image").unwrap();
    std::fs::remove_file(o.data_path(&i).unwrap()).unwrap();
    let i = o.open_body(&i, false).unwrap().unwrap();
    assert_eq!(bytes(&i).unwrap(), b"blob");
    // and a copy of them that is written to stays in the database, without the blob
    let up = o.copy_up(&comps("d/image")).unwrap();
    assert_eq!((up.layer, o.data_path(&up)), (0, None));
    let w = o.open_body(&up, true).unwrap().unwrap();
    assert_eq!(w.write_at(b"!", u64::MAX), Ok(1));
    assert_eq!(bytes(&w).unwrap(), b"blob!");
    assert_eq!(bytes(&i).unwrap(), b"blob", "opened before the copy");
}

/// C6: a layer's hard link to a file of a layer under it names that file.
#[test]
fn hard_link_to_a_lower_layer() {
    let s = tmp_store();
    let o = mount(
        &s,
        &[
            tar_bytes(&[E::Dir("d"), E::File("d/a", b"old")]),
            tar_bytes(&[E::Hard("d/b", "./d/a"), E::Hard("c", "d/none")]),
            tar_bytes(&[E::File("d/a", b"new")]),
        ],
    );
    let b = found(&o, "/d/b").unwrap();
    assert_eq!(o.read_data(&b).unwrap(), b"old");
    assert!(found(&o, "/c").is_none());
    assert_eq!(o.readdir(&o.root().unwrap()).unwrap().len(), 1);
    let up = o.copy_up(&comps("d/b")).unwrap();
    assert_eq!(
        (up.st_ino(), o.read_data(&up).unwrap()),
        (b.st_ino(), b"old".to_vec())
    );
    // saved or pushed again, it is still a link
    let db = s.tmp_path("linked");
    let layer = tar_bytes(&[E::Hard("d/b", "d/a")]);
    engine_vfs::layer::extract_tar(&s, &layer[..], &db).unwrap();
    let mut out = Vec::new();
    let l = engine_vfs::layer::Layer::open_ro(&db).unwrap();
    engine_vfs::pack::export_layer(&s, &l, &mut out).unwrap();
    let mut ar = tar::Archive::new(&out[..]);
    let e = ar.entries().unwrap().map(Result::unwrap);
    let link = e
        .into_iter()
        .find(|e| e.header().entry_type().is_hard_link());
    assert_eq!(link.unwrap().link_name_bytes().unwrap().as_ref(), b"d/a");
}

/// A process of a paused container may have a lock on the file of an image layer: others who
/// read the layer do not wait for it.
#[test]
fn image_layers_are_read_without_locks() {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{LOCKFILE_EXCLUSIVE_LOCK, LockFileEx};
    let db = std::env::temp_dir().join(format!("winlinux-nolock-{}.redb", std::process::id()));
    drop(Layer::open_rw(&db, None).unwrap());
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&db)
        .unwrap();
    // redb's lock bytes are from 1 << 62 on
    // SAFETY: a live handle, and a zeroed OVERLAPPED with the offset.
    unsafe {
        let mut at: windows_sys::Win32::System::IO::OVERLAPPED = std::mem::zeroed();
        at.Anonymous.Anonymous.OffsetHigh = 1 << 30;
        let ok = LockFileEx(
            f.as_raw_handle(),
            LOCKFILE_EXCLUSIVE_LOCK,
            0,
            1024,
            0,
            &mut at,
        );
        assert_ne!(ok, 0, "{}", std::io::Error::last_os_error());
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let path = db.clone();
    std::thread::spawn(move || {
        let l = Layer::open_ro(&path).unwrap();
        tx.send(l.inode(engine_vfs::layer::ROOT_INO).unwrap())
            .unwrap();
    });
    let root = rx.recv_timeout(std::time::Duration::from_secs(10));
    assert!(root.expect("waits for the lock").is_some());
    drop(f);
    std::fs::remove_file(&db).unwrap();
}

/// A container that was killed while its layer was being made starts again; a layer with
/// other contents is not thrown away.
#[test]
fn unfinished_layer_is_made_again() {
    let s = tmp_store();
    let (db, dir) = (s.tmp_path("half.redb"), s.tmp_path("half"));
    let open = || Layer::open_rw(&db, Some(dir.clone()));
    for size in [5, 1 << 20] {
        std::fs::write(&db, vec![0u8; size]).unwrap();
        let l = open().unwrap();
        assert!(l.inode(engine_vfs::layer::ROOT_INO).unwrap().is_some());
        l.write(|w| w.put_inode(7, &engine_vfs::inode::Inode::dir(0o700)))
            .unwrap();
        drop(l);
        assert!(open().unwrap().inode(7).unwrap().is_some(), "kept");
    }
    std::fs::write(&db, vec![b'x'; 1 << 20]).unwrap();
    assert!(open().is_err());
    assert_eq!(std::fs::metadata(&db).unwrap().len(), 1 << 20);
}
