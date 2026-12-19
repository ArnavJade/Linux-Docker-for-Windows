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
