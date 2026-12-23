//! winlinux-snapshotter.exe: containerd's proxy plugins "snapshot" and "diff" on one pipe.
//!
//! containerd's own differs write files into a mounted directory, which a winlinux layer is
//! not. So the snapshotter hands out mounts of the type `winlinux`, which only our differ and
//! our shim understand: the differ unpacks a layer blob into the winlinux store, the shim runs
//! a container on the store and the snapshot named there.
//!
//! The store is one of our own, not the one of `winlinux pull`: nobody else then deletes
//! layers that containerd still uses. Each snapshot is an image record `snap-ID` in it, with the
//! layers from the bottom up and the snapshot's data under "snap"; `winlinux run snap-ID` and
//! the deletion of layers no record uses work as for any image.
use crate::pb::{Enc, Msg};
use crate::*;
use engine_vfs::Store;
use engine_vfs::store::{exists, hex, parse_hex32, sha256_bytes};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const MOUNT: &str = "winlinux";
const VIEW: u64 = 1;
const ACTIVE: u64 = 2;
const COMMITTED: u64 = 3;

pub struct Snapshots {
    store: Store,
    /// containerd's content store.
    content: PathBuf,
    /// Key (the name, once committed) -> image record.
    snaps: Mutex<BTreeMap<String, Value>>,
}

/// The image name that `winlinux run` knows the snapshot by.
pub fn image(id: &str) -> String {
    format!("snap-{id}:latest")
}

fn now() -> u64 {
    let t = SystemTime::now().duration_since(UNIX_EPOCH);
    t.unwrap_or_default().as_nanos() as u64
}

/// 12 hex digits: also the container id of winlinux for a container on this snapshot.
fn new_id(key: &str) -> String {
    static N: AtomicU64 = AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let seed = format!("{key}-{}-{}-{n}", now(), std::process::id());
    hex(&sha256_bytes(seed.as_bytes()))[..12].to_string()
}

fn text(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}

fn missing<T>(key: &str) -> Res<T> {
    fail(NOT_FOUND, format!("snapshot {key} does not exist"))
}

fn info(rec: &Value) -> Enc {
    let s = &rec["snap"];
    let time = |k: &str| UNIX_EPOCH + Duration::from_nanos(s[k].as_u64().unwrap_or(0));
    let labels = serde_json::from_value(s["labels"].clone()).unwrap_or_default();
    Enc::new()
        .str(1, text(&s["key"]))
        .str(2, text(&s["parent"]))
        .num(3, s["kind"].as_u64().unwrap_or(0))
        .time(4, time("created"))
        .time(5, time("updated"))
        .map(6, &labels)
}

/// Hashes and counts what is read through it.
struct Hashing<R>(R, Sha256, u64);

impl<R: Read> Read for Hashing<R> {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        let n = self.0.read(b)?;
        self.1.update(&b[..n]);
        self.2 += n as u64;
        Ok(n)
    }
}

impl Snapshots {
    pub fn open(store: Store, content: PathBuf) -> io::Result<Snapshots> {
        // else the first container does it, and says so on its stderr
        engine_vfs::sandbox::prepare_store(&store)?;
        let recs = engine_vfs::image_records(&store)?.into_iter();
        let recs = recs.filter(|r| r["snap"].is_object());
        let snaps = recs.map(|r| (text(&r["snap"]["key"]).to_string(), r));
        Ok(Snapshots {
            snaps: Mutex::new(snaps.collect()),
            store,
            content,
        })
    }

    pub fn handle(&self, path: &str, body: &[u8]) -> Res<Vec<u8>> {
        let m = Msg::parse(body)?;
        let (service, method) = path.rsplit_once('/').unwrap_or_default();
        let r = match (service, method) {
            ("/containerd.services.snapshots.v1.Snapshots", _) => match method {
                "Prepare" => self.prepare(ACTIVE, &m)?,
                "View" => self.prepare(VIEW, &m)?,
                "Mounts" => self.mounts(self.get(&m.str(2))?),
                "Commit" => self.commit(&m)?,
                "Remove" => self.remove(&m.str(2))?,
                "Stat" => Enc::new().msg(1, info(&self.get(&m.str(2))?)),
                "Update" => self.update(&m)?,
                "Usage" => self.usage(&m.str(2))?,
                "List" => {
                    // containerd filters by itself, from its own data
                    let snaps = lock(&self.snaps);
                    snaps.values().fold(Enc::new(), |e, r| e.msg(1, info(r)))
                }
                "Cleanup" => {
                    // None: a container runs; containerd comes back after its next collection
                    engine_vfs::gc::collect_blobs(&self.store)?;
                    Enc::new()
                }
                _ => return fail(UNIMPLEMENTED, path),
            },
            ("/containerd.services.diff.v1.Diff", "Apply") => self.apply(&m)?,
            ("/containerd.services.diff.v1.Diff", "Diff") => {
                return fail(
                    UNIMPLEMENTED,
                    "winlinux: cannot make a layer from a container",
                );
            }
            _ => return fail(UNIMPLEMENTED, path),
        };
        Ok(r.0)
    }

    fn get(&self, key: &str) -> Res<Value> {
        let rec = lock(&self.snaps).get(key).cloned();
        rec.map_or_else(|| missing(key), Ok)
    }

    fn mounts(&self, rec: Value) -> Enc {
        let s = &rec["snap"];
        let m = Enc::new()
            .str(1, MOUNT)
            .str(2, &self.store.root.to_string_lossy())
            .str(4, &format!("snapshot={}", text(&s["id"])));
        Enc::new().msg(1, if s["kind"] == VIEW { m.str(4, "ro") } else { m })
    }

    fn prepare(&self, kind: u64, m: &Msg) -> Res<Enc> {
        let (key, parent, labels) = (m.str(2), m.str(3), m.map(4)?);
        let mut snaps = lock(&self.snaps);
        if snaps.contains_key(&key) {
            return fail(ALREADY_EXISTS, format!("snapshot {key} exists already"));
        }
        let layers = match snaps.get(&parent) {
            _ if parent.is_empty() => json!([]),
            Some(p) if p["snap"]["kind"] == COMMITTED => p["layers"].clone(),
            Some(_) => return fail(INVALID_ARGUMENT, format!("{parent} is not committed")),
            None => return missing(&parent),
        };
        let (id, t) = (new_id(&key), now());
        let rec = json!({"name": image(&id), "manifest_digest": id, "config": {}, "layers": layers,
            "snap": {"id": id, "key": key, "parent": parent, "kind": kind, "labels": labels,
                "created": t, "updated": t}});
        engine_vfs::put_image(&self.store, &rec)?;
        snaps.insert(key, rec.clone());
        Ok(self.mounts(rec))
    }

    fn commit(&self, m: &Msg) -> Res<Enc> {
        let (name, key, labels, parent) = (m.str(2), m.str(3), m.map(4)?, m.str(5));
        let mut snaps = lock(&self.snaps);
        if snaps.contains_key(&name) {
            return fail(ALREADY_EXISTS, format!("snapshot {name} exists already"));
        }
        let Some(mut rec) = snaps.get(&key).cloned() else {
            return missing(&key);
        };
        let s = &mut rec["snap"];
        if s["kind"] != ACTIVE || !parent.is_empty() && s["parent"] != parent {
            return fail(FAILED_PRECONDITION, format!("cannot commit {key}"));
        }
        if self.store.container_dir(text(&s["id"])).exists() {
            // shortcut: until somebody needs `nerdctl commit`; pack::commit_container can do it
            let e = "winlinux: a container's changes cannot be committed";
            return fail(UNIMPLEMENTED, e);
        }
        s["key"] = name.clone().into();
        s["kind"] = COMMITTED.into();
        s["labels"] = json!(labels);
        s["updated"] = now().into();
        engine_vfs::put_image(&self.store, &rec)?;
        snaps.remove(&key);
        snaps.insert(name, rec);
        Ok(Enc::new())
    }

    fn remove(&self, key: &str) -> Res<Enc> {
        let mut snaps = lock(&self.snaps);
        let Some(rec) = snaps.get(key) else {
            return missing(key);
        };
        if snaps.values().any(|r| r["snap"]["parent"] == key) {
            return fail(FAILED_PRECONDITION, format!("snapshot {key} has children"));
        }
        // The files of its container. Windows does not rename a directory with open files in
        // it, so a container that runs loses nothing.
        let dir = self.store.container_dir(text(&rec["snap"]["id"]));
        let gone = self.store.tmp_path("snap");
        for i in 0.. {
            match fs::rename(&dir, &gone) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => break,
                // the processes of a container that just ended close their files a moment later
                Err(_) if i < 50 => std::thread::sleep(Duration::from_millis(100)),
                Err(e) => return fail(FAILED_PRECONDITION, format!("snapshot {key}: {e}")),
                Ok(()) => {
                    let _ = fs::remove_dir_all(&gone);
                    break;
                }
            }
        }
        engine_vfs::remove_image(&self.store, text(&rec["name"]))?;
        for l in rec["layers"].as_array().into_iter().flatten() {
            let (db, diff) = self.layer(text(l));
            if !exists(&db) {
                let _ = fs::remove_file(diff);
            }
        }
        snaps.remove(key);
        Ok(Enc::new())
    }

    fn update(&self, m: &Msg) -> Res<Enc> {
        let (new, mask) = (m.msg(2)?, m.msg(3)?);
        let (key, labels) = (new.str(1), new.map(6)?);
        let mut snaps = lock(&self.snaps);
        let Some(mut rec) = snaps.get(&key).cloned() else {
            return missing(&key);
        };
        let s = &mut rec["snap"];
        let paths: Vec<_> = mask.all(1).map(String::from_utf8_lossy).collect();
        if paths.is_empty() {
            s["labels"] = json!(labels);
        }
        for p in paths {
            match p.strip_prefix("labels.") {
                Some(k) => match (labels.get(k), s["labels"].as_object_mut()) {
                    (Some(v), Some(o)) => drop(o.insert(k.into(), v.clone().into())),
                    (None, Some(o)) => drop(o.remove(k)),
                    _ => {}
                },
                None if p == "labels" => s["labels"] = json!(labels),
                None => return fail(INVALID_ARGUMENT, format!("cannot update {p} of a snapshot")),
            }
        }
        s["updated"] = now().into();
        engine_vfs::put_image(&self.store, &rec)?;
        let r = Enc::new().msg(1, info(&rec));
        snaps.insert(key, rec);
        Ok(r)
    }

    /// Size without the parents. Inodes are only known for what a container wrote.
    fn usage(&self, key: &str) -> Res<Enc> {
        let rec = self.get(key)?;
        let layers = |r: &Value| r["layers"].as_array().map_or(0, Vec::len);
        let parent = text(&rec["snap"]["parent"]);
        let own = match lock(&self.snaps).get(parent) {
            Some(p) => layers(&rec) > layers(p),
            None => true,
        };
        let top = rec["layers"].as_array().and_then(|l| l.last());
        let (mut size, mut files) = match top.filter(|_| own) {
            Some(l) => (engine_vfs::layer_size(&self.store, text(l)), 0),
            None => (0, 0),
        };
        let upper = self.store.container_dir(text(&rec["snap"]["id"]));
        for e in fs::read_dir(upper.join("upper"))
            .into_iter()
            .flatten()
            .flatten()
        {
            size += e.metadata().map_or(0, |m| m.len());
            files += 1;
        }
        Ok(Enc::new().num(1, size).num(2, files))
    }

    /// The files of layer `digest`: the database, and its uncompressed digest and size.
    fn layer(&self, digest: &str) -> (PathBuf, PathBuf) {
        let db = self
            .store
            .layer_db_path(digest.trim_start_matches("sha256:"));
        let diff = db.with_extension("diff");
        (db, diff)
    }

    /// Unpacks a layer into a snapshot; layers that are there already are reused.
    fn apply(&self, m: &Msg) -> Res<Enc> {
        let (desc, mounts) = (m.msg(1)?, m.all(2).map(Msg::parse));
        let mounts = mounts.collect::<Res<Vec<_>>>()?;
        let [mount] = &mounts[..] else {
            return fail(UNIMPLEMENTED, "winlinux: not one mount");
        };
        if mount.str(1) != MOUNT {
            return fail(UNIMPLEMENTED, "winlinux: not our mount"); // containerd asks the next
        }
        let digest = desc.str(2);
        let blob = digest.strip_prefix("sha256:");
        let Some(blob) = blob.filter(|h| parse_hex32(h).is_some()) else {
            return fail(INVALID_ARGUMENT, format!("unsupported digest {digest}"));
        };
        if desc.str(1).contains("encrypted") {
            return fail(INVALID_ARGUMENT, "encrypted layers are not supported");
        }
        let option = mount.str(4);
        let id = option.strip_prefix("snapshot=").unwrap_or("");
        let (db, diff) = self.layer(&digest);
        loop {
            {
                let mut snaps = lock(&self.snaps);
                let rec = snaps.values_mut().find(|r| r["snap"]["id"] == id);
                let Some(rec) = rec.filter(|r| r["snap"]["kind"] == ACTIVE) else {
                    return missing(id);
                };
                if exists(&db)
                    && let Ok(d) = fs::read_to_string(&diff)
                    && let Some((hash, size)) = d.split_once(' ')
                    && let Ok(size) = size.parse()
                {
                    // from here on the record keeps `remove` from deleting the layer
                    let mut new = rec.clone();
                    if let Some(l) = new["layers"].as_array_mut() {
                        l.push(digest.into());
                    }
                    engine_vfs::put_image(&self.store, &new)?;
                    *rec = new;
                    let d = Enc::new().str(1, "application/vnd.oci.image.layer.v1.tar");
                    return Ok(Enc::new().msg(1, d.str(2, hash).num(3, size)));
                }
            }
            let path = self.content.join("blobs").join("sha256").join(blob);
            let f = File::open(&path).map_err(|e| {
                let p = path.display();
                Status(
                    NOT_FOUND,
                    format!("{p}: {e} (winlinux-snapshotter --content DIR)"),
                )
            })?;
            let mut r = Hashing(engine_vfs::registry::decompress(f)?, Sha256::new(), 0);
            if let Err(e) = engine_vfs::layer::extract_tar(&self.store, &mut r, &db)
                && !exists(&db)
            {
                return Err(e.into()); // else: somebody else was faster, and it is in use
            }
            io::copy(&mut r, &mut io::sink())?; // the padding belongs to the digest
            let hash = hex(&r.1.finalize());
            fs::write(&diff, format!("sha256:{hash} {}", r.2))?;
        }
    }
}

/// Serves `s` on `pipe` until the process ends.
pub async fn serve(s: Snapshots, pipe: &str) -> io::Result<()> {
    let first = pipe::bind(pipe)?;
    println!("listening {pipe}");
    let _ = io::stdout().flush();
    let s = Arc::new(s);
    let h: Arc<Handler> = Arc::new(move |path: &str, body: &[u8]| {
        s.handle(path, body).inspect_err(|e| {
            if e.0 == INTERNAL {
                eprintln!("winlinux-snapshotter: {path}: {}", e.1);
            }
        })
    });
    let client = move |c| drop(tokio::spawn(grpc::serve(c, h.clone())));
    pipe::accept(first, pipe, client).await
}

/// gRPC clients in Go send the percent-encoded address as `:authority`, and `h2` refuses a `%`
/// that no `@` follows. Any other pipe name needs an `@` as well.
const ADDRESS: &str = r"\\.\pipe\winlinux@snapshotter";

pub fn main() {
    let dir = |var: &str, d: &str| PathBuf::from(std::env::var_os(var).unwrap_or_default()).join(d);
    let mut address = ADDRESS.to_string();
    let mut root = dir("LOCALAPPDATA", "winlinux-containerd");
    let mut content = dir(
        "ProgramData",
        r"containerd\root\io.containerd.content.v1.content",
    );
    let mut a = std::env::args().skip(1);
    while let Some(k) = a.next() {
        match (k.as_str(), a.next()) {
            ("--address", Some(v)) => address = v,
            ("--root", Some(v)) => root = v.into(),
            ("--content", Some(v)) => content = v.into(),
            _ => {
                eprintln!(
                    "usage: winlinux-snapshotter [--address PIPE] [--root DIR] [--content DIR]"
                );
                std::process::exit(2);
            }
        }
    }
    let run = || {
        let s = Snapshots::open(Store::new(std::path::absolute(root)?)?, content)?;
        shim::runtime()?.block_on(serve(s, &address))
    };
    if let Err(e) = run() {
        eprintln!("winlinux-snapshotter: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn go_can_name_the_pipe() {
        // `encodeAuthority` of grpc-go for "npipe://" + the address with slashes
        let sent = |a: &str| format!("npipe:%2F%2F{}", a.replace('\\', "%2F"));
        let ok = |a: &str| sent(a).parse::<http::uri::Authority>().is_ok();
        assert!(ok(super::ADDRESS));
        assert!(!ok(r"\\.\pipe\winlinux-snapshotter"));
    }
}
