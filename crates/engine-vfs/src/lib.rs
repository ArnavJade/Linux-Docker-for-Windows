//! Container filesystem: OCI image pull, content-addressed blob store, redb layer
//! metadata and the overlay VFS (see DESIGN.md / HANDOFF.md).
pub mod acl;
pub mod archive;
pub mod body;
pub mod broker;
pub mod creds;
pub mod faults;
mod gate;
pub mod gc;
pub mod hostfs;
pub mod inode;
pub mod job;
pub mod layer;
pub mod named;
pub mod overlay;
pub mod pack;
pub mod peer;
pub mod quota;
pub mod registry;
pub mod sandbox;
pub mod spares;
pub mod sparse;
pub mod store;

pub use overlay::{Node, Overlay, Res, Resolved};
pub use store::Store;

use layer::Layer;
use serde_json::Value;
use std::io;

/// Loads an image record written by `registry::pull`.
pub fn load_image(store: &Store, image: &str) -> io::Result<Value> {
    let name = registry::ImageRef::parse(image).name();
    let p = store.image_record_path(&name);
    let b = match (patient(|| std::fs::read(&p)), name.strip_suffix("#arm64")) {
        // an arm64 image that was built here is tagged without the suffix
        (Err(_), Some(plain)) => {
            let rec = load_image(store, plain)?;
            return match rec["config"]["architecture"] == "arm64" {
                true => Ok(rec),
                false => Err(io::Error::other(format!("image {plain} is not for arm64"))),
            };
        }
        (b, _) => b,
    };
    let b = b.map_err(|e| io::Error::new(e.kind(), format!("image {name} not pulled ({e})")))?;
    serde_json::from_slice(&b).map_err(io::Error::other)
}

/// Brings the layers of the image `rec` up to date, once; the record remembers it.
/// Without that the image works too, only slower.
pub fn upgrade(store: &Store, rec: &Value) {
    if rec["small"] == true {
        return;
    }
    let layers = rec["layers"].as_array().into_iter().flatten();
    let mut done = layers.filter_map(|l| l.as_str()?.strip_prefix("sha256:"));
    let done: io::Result<()> = done.try_for_each(|h| {
        layer::add_small(store, &store.layer_db_path(h), |n| {
            if n > 5000 {
                eprintln!(
                    "winlinux: copying {n} small files into layer {}, once",
                    &h[..12]
                );
            }
        })
    });
    if done.is_ok() {
        let mut rec = rec.clone();
        rec["small"] = Value::Bool(true);
        let _ = write_record(store, &rec);
    }
}

/// Repeats a file operation that Windows refuses while another process replaces or
/// deletes the same file.
fn patient<T>(f: impl Fn() -> io::Result<T>) -> io::Result<T> {
    for _ in 0..100 {
        match f() {
            Err(e) if e.kind() != io::ErrorKind::NotFound => {
                std::thread::sleep(std::time::Duration::from_millis(5))
            }
            r => return r,
        }
    }
    f()
}

/// Name prefix of records that keep an image by its id alone: untagged images, and
/// images that containers use.
pub const PIN: &str = "<none>@";

/// Writes the record `rec` under its name. An image that loses its last name this way
/// stays as an untagged one: containers may be running on its layers.
pub fn put_image(store: &Store, rec: &Value) -> io::Result<()> {
    let name = rec["name"].as_str().unwrap_or("");
    if let Ok(old) = load_image(store, name)
        && old["manifest_digest"] != rec["manifest_digest"]
    {
        pin_image(store, &old)?;
    }
    write_record(store, rec)
}

/// Makes the by-id record of the image `rec`; returns its name.
pub fn pin_image(store: &Store, rec: &Value) -> io::Result<String> {
    let name = format!("{PIN}{}", rec["manifest_digest"].as_str().unwrap_or(""));
    if !store.image_record_path(&name).exists() {
        let mut r = rec.clone();
        r["name"] = Value::String(name.clone());
        write_record(store, &r)?;
    }
    Ok(name)
}

/// Replaces the file in one step: every fork of a container reads its record.
fn write_record(store: &Store, rec: &Value) -> io::Result<()> {
    let tmp = store.tmp_path("rec");
    std::fs::write(&tmp, serde_json::to_vec_pretty(rec)?)?;
    let to = store.image_record_path(rec["name"].as_str().unwrap_or(""));
    patient(|| std::fs::rename(&tmp, &to)).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

/// Names of all pulled images.
pub fn list_images(store: &Store) -> io::Result<Vec<String>> {
    let mut out: Vec<String> = image_records(store)?
        .iter()
        .map(|v| v["name"].as_str().unwrap_or("?").to_string())
        .filter(|n| !n.starts_with(PIN))
        .collect();
    out.sort();
    Ok(out)
}

/// All image records (one per name/tag; tags of one image share `manifest_digest`).
/// One that goes away meanwhile is left out; one that cannot be read is an error, because
/// layers no record names get deleted.
pub fn image_records(store: &Store) -> io::Result<Vec<Value>> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(store.root.join("images"))? {
        let p = e?.path();
        match patient(|| std::fs::read(&p)) {
            Ok(b) => out.push(serde_json::from_slice(&b).map_err(io::Error::other)?),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

/// Adds the name `new` for the image `rec` (docker tag): a copy of its record.
pub fn tag_image(store: &Store, rec: &Value, new: &str) -> io::Result<String> {
    let name = registry::ImageRef::parse(new).name();
    let mut r = rec.clone();
    r["name"] = Value::String(name.clone());
    put_image(store, &r)?;
    Ok(name)
}

/// Deletes the record `name` and the layer DBs no remaining record uses. Their file blobs
/// may be shared: `gc::collect_blobs` finds out.
pub fn remove_image(store: &Store, name: &str) -> io::Result<()> {
    let rec = load_image(store, name)?;
    let n = registry::ImageRef::parse(name).name();
    std::fs::remove_file(store.image_record_path(&n))?;
    let used: std::collections::HashSet<String> = image_records(store)?
        .iter()
        .flat_map(|r| r["layers"].as_array().cloned().unwrap_or_default())
        .filter_map(|l| l.as_str().map(String::from))
        .collect();
    for l in rec["layers"].as_array().into_iter().flatten() {
        let Some(l) = l.as_str().filter(|l| !used.contains(*l)) else {
            continue;
        };
        let _ = std::fs::remove_file(store.layer_db_path(l.strip_prefix("sha256:").unwrap_or(l)));
    }
    Ok(())
}

/// Uncompressed size of image layer `digest`.
pub fn layer_size(store: &Store, digest: &str) -> u64 {
    let h = digest.strip_prefix("sha256:").unwrap_or(digest);
    Layer::open_ro(&store.layer_db_path(h))
        .and_then(|l| l.total_size())
        .unwrap_or(0)
}

/// Creates a volume (see `Overlay::add_volume`) in `dir`.
pub fn create_volume(dir: &std::path::Path) -> io::Result<()> {
    Layer::open_rw(&dir.join(VOLUME_DB), Some(dir.join("upper"))).map(drop)
}

/// Runs `f` while no process is inside a transaction on a writable layer in `dirs` (of
/// containers or volumes): a process that is frozen inside one blocks all others who use
/// the layer.
pub fn while_layers_idle<R>(dirs: &[std::path::PathBuf], f: impl FnOnce() -> R) -> io::Result<R> {
    let dbs = dirs
        .iter()
        .map(|d| d.join(VOLUME_DB))
        .filter(|d| d.exists());
    let gates = dbs
        .map(|d| gate::Gate::for_db(&d))
        .collect::<io::Result<Vec<_>>>()?;
    let t = std::time::Instant::now();
    loop {
        // not waiting for one while holding others: a process may hold two the other way round
        let held: Vec<_> = gates.iter().map_while(|g| g.try_enter(50)).collect();
        if held.len() == gates.len() {
            return Ok(f());
        }
        drop(held);
        if t.elapsed().as_secs() >= 10 {
            return Err(io::Error::other(
                "a file system of the container stays busy",
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

/// Sets the mode of the volume's root directory.
pub fn chmod_volume(dir: &std::path::Path, mode: u32) -> io::Result<()> {
    Layer::open_rw(&dir.join(VOLUME_DB), Some(dir.join("upper")))?.write(|w| {
        let mut i = w.inode(layer::ROOT_INO)?.unwrap_or_default();
        i.mode = i.kind() | mode & 0o7777;
        w.put_inode(layer::ROOT_INO, &i)
    })
}

/// A directory with this file in it is a volume.
const VOLUME_DB: &str = "upper.redb";

/// Opens the volume in `dir`; None if it is an ordinary directory.
pub fn open_volume(store: &Store, dir: &std::path::Path, ro: bool) -> io::Result<Option<Overlay>> {
    let db = dir.join(VOLUME_DB);
    if !db.exists() {
        return Ok(None);
    }
    let upper = dir.join("upper");
    let l = if ro {
        Layer::open_shared_ro(&db, upper)?
    } else {
        Layer::open_rw(&db, Some(upper))?
    };
    Ok(Some(Overlay::new(store.clone(), l, Vec::new())))
}

/// Mounts an image's layers under the writable upper layer of container `id`
/// (created on first use, reused afterwards).
pub fn mount_container(store: &Store, image: &Value, id: &str) -> io::Result<Overlay> {
    mount_with(store, image, id, Layer::open_ro)
}

/// `mount_container` that opens the image's layers when they are needed (`Overlay::open_layers`):
/// for a fork child, whose parent waits for it and which may not look at any file.
pub fn mount_forked(store: &Store, image: &Value, id: &str) -> io::Result<Overlay> {
    mount_with(store, image, id, |db| Ok(Layer::open_later(db)))
}

fn mount_with(
    store: &Store,
    image: &Value,
    id: &str,
    open: impl Fn(&std::path::Path) -> io::Result<Layer>,
) -> io::Result<Overlay> {
    let dir = store.container_dir(id);
    std::fs::create_dir_all(&dir)?;
    let scratch = !dir.join("keep").exists(); // `claim_container`
    let upper = Layer::open_upper(&dir.join("upper.redb"), Some(dir.join("upper")), scratch)?;
    let mut lower = Vec::new();
    for d in image["layers"]
        .as_array()
        .ok_or_else(|| io::Error::other("bad image record"))?
        .iter()
        .rev()
    {
        let h = d
            .as_str()
            .and_then(|d| d.strip_prefix("sha256:"))
            .ok_or_else(|| io::Error::other("bad layer digest"))?;
        lower.push(open(&store.layer_db_path(h))?);
    }
    Ok(Overlay::new(store.clone(), upper, lower))
}
