use engine_vfs::inode::Inode;
use engine_vfs::layer::Layer;
fn main() {
    let d = std::env::temp_dir().join(format!("winlinux-bench-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let l = Layer::open_rw(&d.join("upper.redb"), Some(d.join("upper"))).unwrap();
    let n = 2000;
    let t = std::time::Instant::now();
    for i in 0..n {
        l.write(|w| {
            let ino = w.alloc_ino()?;
            w.put_inode(ino, &Inode::dir(0o755))?;
            w.set_dirent(1, format!("f{i}").as_bytes(), ino)
        })
        .unwrap();
    }
    let e = t.elapsed();
    let t = std::time::Instant::now();
    for i in 0..n {
        l.lookup(1, format!("f{i}").as_bytes()).unwrap().unwrap();
    }
    println!(
        "{n} commits: {:?} ({:?}/commit); {n} lookups {:?}",
        e,
        e / n,
        t.elapsed()
    );
    let _ = std::fs::remove_dir_all(&d);
}
