//! Container filesystem: OCI image pull, content-addressed blob store, redb layer
//! metadata and the overlay VFS (see DESIGN.md / HANDOFF.md).
mod gate;
pub mod hostfs;
pub mod inode;
pub mod layer;
pub mod overlay;
pub mod registry;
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
    let b = std::fs::read(&p)
        .map_err(|e| io::Error::new(e.kind(), format!("image {name} not pulled ({e})")))?;
    serde_json::from_slice(&b).map_err(io::Error::other)
}

/// Names of all pulled images.
pub fn list_images(store: &Store) -> io::Result<Vec<String>> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(store.root.join("images"))? {
        let v: Value =
            serde_json::from_slice(&std::fs::read(e?.path())?).map_err(io::Error::other)?;
        out.push(v["name"].as_str().unwrap_or("?").to_string());
    }
    out.sort();
    Ok(out)
}

/// All image records (one per name/tag; tags of one image share `manifest_digest`).
pub fn image_records(store: &Store) -> io::Result<Vec<Value>> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(store.root.join("images"))? {
        if let Ok(v) = serde_json::from_slice::<Value>(&std::fs::read(e?.path())?) {
            out.push(v);
        }
    }
    Ok(out)
}

/// Adds the name `new` for the image `rec` (docker tag): a copy of its record.
pub fn tag_image(store: &Store, rec: &Value, new: &str) -> io::Result<String> {
    let name = registry::ImageRef::parse(new).name();
    let mut r = rec.clone();
    r["name"] = Value::String(name.clone());
    std::fs::write(
        store.image_record_path(&name),
        serde_json::to_vec_pretty(&r)?,
    )?;
    Ok(name)
}

/// Deletes the record `name` and the layer DBs no remaining record uses. Layer blobs
/// are content-addressed and shared with other layers, so they stay on disk.
// shortcut: file blobs of the deleted layers are leaked, collect them with a GC pass that
// scans every remaining layer DB when disk usage matters.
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
pub fn open_volume(store: &Store, dir: &std::path::Path) -> io::Result<Option<Overlay>> {
    let db = dir.join(VOLUME_DB);
    if !db.exists() {
        return Ok(None);
    }
    let l = Layer::open_rw(&db, Some(dir.join("upper")))?;
    Ok(Some(Overlay::new(store.clone(), l, Vec::new())))
}

/// Mounts an image's layers under the writable upper layer of container `id`
/// (created on first use, reused afterwards).
pub fn mount_container(store: &Store, image: &Value, id: &str) -> io::Result<Overlay> {
    let dir = store.container_dir(id);
    std::fs::create_dir_all(&dir)?;
    let upper = Layer::open_rw(&dir.join("upper.redb"), Some(dir.join("upper")))?;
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
        lower.push(Layer::open_ro(&store.layer_db_path(h))?);
    }
    Ok(Overlay::new(store.clone(), upper, lower))
}
