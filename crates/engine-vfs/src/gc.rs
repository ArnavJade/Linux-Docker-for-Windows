//! Deletes file blobs that nothing refers to any more. Blobs are shared by image layers,
//! containers and volumes, and `put_blob` reuses a file that is there, so this must not run
//! while anybody adds blobs or uses a container: those hold `Store::using_blobs`.
use crate::inode::Sha256;
use crate::layer::Layer;
use crate::store::{Store, lock_held, parse_hex32};
use std::collections::HashSet;
use std::io;
use std::path::Path;

/// What `collect_blobs` deleted.
#[derive(Debug, Default, PartialEq)]
pub struct Freed {
    pub files: u64,
    pub bytes: u64,
}

/// Deletes unused blobs; None if the store is in use. Any database that cannot be read
/// ends it before the first deletion.
/// shortcut: only while no container runs, until running ones must not delay it.
pub fn collect_blobs(store: &Store) -> io::Result<Option<Freed>> {
    let Some(_alone) = store.blobs_alone()? else {
        return Ok(None);
    };
    for e in std::fs::read_dir(store.root.join("containers"))? {
        if lock_held(&e?.path().join("owner.lock")) {
            return Ok(None); // of a winlinux.exe that knows nothing of `using_blobs`
        }
    }
    let mut used = HashSet::new();
    for e in std::fs::read_dir(store.root.join("layers"))? {
        let p = e?.path();
        if p.extension().is_some_and(|x| x == "redb") {
            add(&p, Layer::open_ro(&p), &mut used)?;
        }
    }
    for e in std::fs::read_dir(&store.root)? {
        let e = e?;
        // containers with their tmpfs, volumes, and whatever may be added beside them
        let known = ["layers", "blobs", "tmp", "plans", "images"];
        if e.file_type()?.is_dir() && !known.iter().any(|k| e.file_name() == *k) {
            writable_layers(&e.path(), &mut used)?;
        }
    }
    let mut freed = Freed::default();
    for dir in std::fs::read_dir(store.root.join("blobs/sha256"))? {
        for e in std::fs::read_dir(dir?.path())? {
            let e = e?;
            let h = e.file_name().to_str().and_then(parse_hex32);
            if h.is_some_and(|h| !used.contains(&h)) {
                let n = e.metadata()?.len();
                std::fs::remove_file(e.path())?;
                freed.files += 1;
                freed.bytes += n;
            }
        }
    }
    Ok(Some(freed))
}

/// Finds the `upper.redb` files under `dir`; does not follow links.
fn writable_layers(dir: &Path, used: &mut HashSet<Sha256>) -> io::Result<()> {
    let db = dir.join("upper.redb");
    if db.exists() {
        add(&db, Layer::open_rw(&db, Some(dir.join("upper"))), used)?;
    }
    for e in std::fs::read_dir(dir)? {
        let e = e?;
        if e.file_type()?.is_dir() && e.file_name() != "upper" {
            writable_layers(&e.path(), used)?;
        }
    }
    Ok(())
}

fn add(p: &Path, l: io::Result<Layer>, used: &mut HashSet<Sha256>) -> io::Result<()> {
    l.and_then(|l| l.blobs(used))
        .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}; nothing deleted", p.display())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inode::{Data, Inode};
    use crate::layer::ROOT_INO;

    #[test]
    fn only_unused_blobs_go() {
        let root = std::env::temp_dir().join(format!("winlinux-gc-{}", std::process::id()));
        let store = Store::new(&root).unwrap();
        let blob = |s: &str| store.put_blob(&mut s.as_bytes()).unwrap().0;
        let layer = |p: &str, upper: bool, h| {
            let p = root.join(p);
            let l = Layer::open_rw(&p, upper.then(|| p.with_extension(""))).unwrap();
            let i = Inode {
                mode: 0o100644,
                data: Data::Blob(h),
                ..Default::default()
            };
            l.write(|w| w.put_inode(ROOT_INO + 1, &i)).unwrap();
        };
        let kept = [
            blob("image"),
            blob("container"),
            blob("tmpfs"),
            blob("volume"),
        ];
        layer("layers/a.redb", false, kept[0]);
        layer("containers/c/upper.redb", true, kept[1]);
        layer("containers/c/tmpfs/0/upper.redb", true, kept[2]);
        layer("volumes/v/_data/upper.redb", true, kept[3]);
        let gone = blob("nobody");

        let user = store.using_blobs().unwrap();
        assert_eq!(collect_blobs(&store).unwrap(), None);
        drop(user);
        let run = store.claim_container("c", false).unwrap();
        assert_eq!(collect_blobs(&store).unwrap(), None);
        drop(run);
        std::fs::write(root.join("layers/bad.redb"), "junk").unwrap();
        assert!(collect_blobs(&store).is_err());
        assert!(store.blob_path(&gone).exists());
        std::fs::remove_file(root.join("layers/bad.redb")).unwrap();

        let freed = Freed { files: 1, bytes: 6 };
        assert_eq!(collect_blobs(&store).unwrap(), Some(freed));
        assert!(!store.blob_path(&gone).exists());
        assert!(kept.iter().all(|h| store.blob_path(h).exists()));
        std::fs::remove_dir_all(&root).unwrap();
    }
}
