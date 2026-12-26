//! Making and moving layers: tar export, committing a writable layer, `COPY`, and
//! `docker save` / `docker load` archives.
use crate::inode::{Data, Inode};
use crate::layer::{Layer, ROOT_INO, WHITEOUT, Writer, extract_tar};
use crate::overlay::{Comps, Node, Overlay};
use crate::registry::{ImageRef, decompress};
use crate::sandbox;
use crate::store::{Store, copy_hashing, exists, hex, sha256_bytes};
use engine_abi::errno::*;
use engine_abi::flags::*;
use serde_json::{Value, json};
use sha2::{Digest, Sha256 as Hasher};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};

fn err(m: impl Into<String>) -> io::Error {
    io::Error::other(m.into())
}

fn errno(e: i32) -> io::Error {
    err(format!("errno {e}"))
}

/// One tar entry. Names go into the header as raw bytes (the tar crate would turn a
/// backslash into a slash on Windows) or, when too long for it, into pax records.
pub fn entry(
    b: &mut tar::Builder<impl Write>,
    path: &[u8],
    n: &Inode,
    et: tar::EntryType,
    link: &[u8],
    data: &mut dyn Read,
) -> io::Result<()> {
    let mut h = tar::Header::new_ustar();
    let mut pax: Vec<(String, Vec<u8>)> = Vec::new();
    {
        let o = h.as_old_mut();
        for (field, v, key) in [
            (&mut o.name, path, "path"),
            (&mut o.linkname, link, "linkpath"),
        ] {
            let k = v.len().min(field.len());
            field[..k].copy_from_slice(&v[..k]);
            if v.len() > k {
                pax.push((key.into(), v.to_vec()));
            }
        }
    }
    h.set_entry_type(et);
    h.set_mode(n.mode & 0o7777);
    h.set_uid(n.uid.into());
    h.set_gid(n.gid.into());
    h.set_mtime(n.mtime.max(0) as u64);
    h.set_size(if et.is_file() { n.size } else { 0 });
    if n.mtime_nsec > 0 && n.mtime >= 0 {
        let t = format!("{}.{:09}", n.mtime, n.mtime_nsec);
        pax.push(("mtime".into(), t.into()));
    }
    if matches!(et, tar::EntryType::Char | tar::EntryType::Block) {
        let major = (n.rdev >> 8 & 0xfff) | (n.rdev >> 32 & !0xfff);
        let minor = (n.rdev & 0xff) | (n.rdev >> 12 & !0xff);
        h.set_device_major(major as u32)?;
        h.set_device_minor(minor as u32)?;
    }
    for (k, v) in &n.xattrs {
        let k = String::from_utf8_lossy(k);
        pax.push((format!("SCHILY.xattr.{k}"), v.clone()));
    }
    h.set_cksum();
    if !pax.is_empty() {
        b.append_pax_extensions(pax.iter().map(|(k, v)| (k.as_str(), v.as_slice())))?;
    }
    b.append(&h, data)
}

/// Writes `l` as an OCI layer tar. The same layer always gives the same bytes.
pub fn export_layer(store: &Store, l: &Layer, w: impl Write) -> io::Result<()> {
    use tar::EntryType as E;
    let mut b = tar::Builder::new(w);
    let mut names: HashMap<u64, Vec<u8>> = HashMap::new(); // hard links
    let mut todo = vec![(b"./".to_vec(), ROOT_INO)];
    while let Some((path, ino)) = todo.pop() {
        if ino == WHITEOUT {
            entry(
                &mut b,
                &path,
                &Inode::default(),
                E::Regular,
                b"",
                &mut io::empty(),
            )?;
            continue;
        }
        let n = l
            .inode(ino)?
            .ok_or_else(|| err("layer: dangling directory entry"))?;
        if n.is_dir() {
            entry(&mut b, &path, &n, E::Directory, b"", &mut io::empty())?;
            let dir: &[u8] = if ino == ROOT_INO { b"" } else { &path };
            if n.opaque {
                let p = [dir, b".wh..wh..opq"].concat();
                entry(
                    &mut b,
                    &p,
                    &Inode::default(),
                    E::Regular,
                    b"",
                    &mut io::empty(),
                )?;
            }
            for (name, c) in l.list(ino)?.into_iter().rev() {
                let wh: &[u8] = if c == WHITEOUT { b".wh." } else { b"" };
                let is_dir = c != WHITEOUT && l.inode(c)?.is_some_and(|i| i.is_dir());
                let slash: &[u8] = if is_dir { b"/" } else { b"" };
                todo.push(([dir, wh, &name, slash].concat(), c));
            }
            continue;
        }
        if let Some(first) = names.get(&ino) {
            entry(&mut b, &path, &n, E::Link, first, &mut io::empty())?;
            continue;
        }
        if n.nlink > 1 {
            names.insert(ino, path.clone());
        }
        leaf(store, &mut b, &path, &n)?;
    }
    b.into_inner()?.flush()
}

/// The tar entry of anything but a directory.
fn leaf(store: &Store, b: &mut tar::Builder<impl Write>, path: &[u8], n: &Inode) -> io::Result<()> {
    use tar::EntryType as E;
    let none = &mut io::empty();
    match (n.kind(), &n.data) {
        (S_IFREG, Data::Blob(h)) => {
            let mut f = File::open(store.blob_path(h))?;
            entry(b, path, n, E::Regular, b"", &mut f)
        }
        // a link to a file of a lower layer (`extract_tar`)
        (S_IFREG, Data::Inline(t)) => entry(b, path, n, E::Link, t, none),
        (S_IFREG, _) => {
            let n = Inode {
                size: 0,
                ..n.clone()
            };
            entry(b, path, &n, E::Regular, b"", none)
        }
        (S_IFLNK, Data::Inline(t)) => entry(b, path, n, E::Symlink, t, none),
        (S_IFCHR, _) => entry(b, path, n, E::Char, b"", none),
        (S_IFBLK, _) => entry(b, path, n, E::Block, b"", none),
        (S_IFIFO, _) => entry(b, path, n, E::Fifo, b"", none),
        _ => Err(err("layer: entry of unknown type")),
    }
}

/// Writes the files of container `cid`, made from the image layers `layers`, as one tar
/// (`docker export`).
pub fn export_container(
    store: &Store,
    layers: &[String],
    cid: &str,
    w: impl Write,
) -> io::Result<()> {
    let _using = store.using_blobs()?;
    let tmp = Cleanup(store.tmp_path("export"));
    Layer::open_rw(&tmp.0, None)?.write(|w| container_layer(store, cid, w))?;
    let layers = layers.iter().rev();
    let lower = layers
        .map(|d| Layer::open_ro(&store.layer_db_path(d.trim_start_matches("sha256:"))))
        .collect::<io::Result<Vec<_>>>()?;
    let ov = Overlay::new(store.clone(), Layer::open_ro(&tmp.0)?, lower);
    let mut b = tar::Builder::new(w);
    let mut names: HashMap<u64, Vec<u8>> = HashMap::new(); // hard links
    let mut todo = vec![(Vec::new(), ov.root().map_err(errno)?)];
    while let Some((path, n)) = todo.pop() {
        if n.inode.is_dir() {
            if !path.is_empty() {
                let et = tar::EntryType::Directory;
                entry(&mut b, &path, &n.inode, et, b"", &mut io::empty())?;
            }
            let mut l = ov.readdir(&n).map_err(errno)?;
            l.sort_by(|a, b| b.0.cmp(&a.0));
            for (name, c) in l {
                let slash: &[u8] = if c.inode.is_dir() { b"/" } else { b"" };
                todo.push(([&path, name.as_slice(), slash].concat(), c));
            }
        } else if let Some(first) = names.get(&n.st_ino()) {
            let et = tar::EntryType::Link;
            entry(&mut b, &path, &n.inode, et, first, &mut io::empty())?;
        } else {
            if n.inode.nlink > 1 {
                names.insert(n.st_ino(), path.clone());
            }
            leaf(store, &mut b, &path, &n.inode)?;
        }
    }
    b.into_inner()?.flush()
}

/// What container `cid` changed in the image made of `layers` (`docker diff`): (path, kind)
/// with the kinds 0 changed, 1 added, 2 deleted.
pub fn changes(store: &Store, layers: &[String], cid: &str) -> io::Result<Vec<(String, u8)>> {
    let _using = store.using_blobs()?;
    let tmp = Cleanup(store.tmp_path("diff"));
    Layer::open_rw(&tmp.0, None)?.write(|w| container_layer(store, cid, w))?;
    let (up, image) = (Layer::open_ro(&tmp.0)?, open_layers(store, layers)?);
    let mut out = Vec::new();
    // directories that look as before; they count when something in them has changed
    let mut same = HashSet::new();
    let mut todo = vec![(String::new(), ROOT_INO, Some(image.root().map_err(errno)?))];
    while let Some((path, ino, below)) = todo.pop() {
        let old = match &below {
            Some(n) if n.inode.is_dir() => image.readdir(n).map_err(errno)?,
            _ => vec![],
        };
        let new = up.list(ino)?;
        let show = |name: &[u8]| format!("{path}/{}", String::from_utf8_lossy(name));
        if up.inode(ino)?.is_some_and(|n| n.opaque) {
            let gone = old.iter().filter(|(o, _)| new.iter().all(|(n, _)| n != o));
            out.extend(gone.map(|(o, _)| (show(o), 2)));
        }
        for (name, c) in new {
            let was = old.iter().find(|(o, _)| *o == name).map(|(_, n)| n.clone());
            let p = show(&name);
            match (c == WHITEOUT, &was) {
                (true, None) => continue,
                (true, _) => out.push((p, 2)),
                (false, _) => {
                    out.push((p.clone(), was.is_none() as u8));
                    if let Some(n) = up.inode(c)?.filter(|n| n.is_dir()) {
                        let meta = |n: &Inode| (n.mode, n.uid, n.gid);
                        if was.as_ref().is_some_and(|w| meta(&w.inode) == meta(&n)) {
                            same.insert(p.clone());
                        }
                        todo.push((p, c, was));
                    }
                }
            }
        }
    }
    out.sort();
    let mut kept: Vec<(String, u8)> = Vec::new();
    for (p, k) in out.into_iter().rev() {
        let inside = |c: &(String, u8)| c.0.strip_prefix(&p).is_some_and(|r| r.starts_with('/'));
        if !same.contains(&p) || kept.iter().rev().any(inside) {
            kept.push((p, k));
        }
    }
    kept.reverse();
    Ok(kept)
}

/// Stores a tar (plain, gzip or zstd) as a layer; returns its digest.
pub fn import_layer(store: &Store, open: impl Fn() -> io::Result<File>) -> io::Result<String> {
    let h = hex(&copy_hashing(&mut decompress(open()?)?, &mut io::sink())?.0);
    let db = store.layer_db_path(&h);
    if !exists(&db) {
        extract_tar(store, decompress(open()?)?, &db)?;
    }
    Ok(format!("sha256:{h}"))
}

struct HashSink(Hasher);
impl Write for HashSink {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.0.update(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Stores the layer that `fill` writes. Its digest, which is also its diff id, is the
/// hash of its tar.
pub fn new_layer(
    store: &Store,
    fill: impl FnOnce(&mut Writer) -> io::Result<()>,
) -> io::Result<String> {
    let _using = store.using_blobs()?;
    let tmp = store.tmp_path("layer");
    let r = (|| {
        Layer::open_rw(&tmp, None)?.write(fill)?;
        let mut h = HashSink(Hasher::new());
        export_layer(store, &Layer::open_ro(&tmp)?, &mut h)?;
        let h = hex(&h.0.finalize());
        let db = store.layer_db_path(&h);
        if !exists(&db) {
            fs::rename(&tmp, &db).or_else(|e| if exists(&db) { Ok(()) } else { Err(e) })?;
        }
        Ok(format!("sha256:{h}"))
    })();
    let _ = fs::remove_file(&tmp);
    r
}

/// Turns the writable layer of container `cid` into an image layer. What every
/// container gets at its start (/dev, .dockerenv, hosts, resolv.conf, hostname) stays out, as do sockets.
pub fn commit_container(store: &Store, cid: &str) -> io::Result<String> {
    new_layer(store, |w| container_layer(store, cid, w))
}

fn container_layer(store: &Store, cid: &str, w: &mut Writer) -> io::Result<()> {
    let dir = store.container_dir(cid);
    let up = Layer::open_rw(&dir.join("upper.redb"), Some(dir.join("upper")))?;
    let etc = up.lookup(ROOT_INO, b"etc")?.filter(|i| *i != WHITEOUT);
    let bad = || err("container layer: dangling directory entry");
    {
        let mut seen = HashSet::new();
        let mut todo = vec![ROOT_INO];
        while let Some(ino) = todo.pop() {
            if !seen.insert(ino) {
                continue; // another name of a hard-linked file
            }
            let mut n = up.inode(ino)?.ok_or_else(bad)?;
            n.origin = 0;
            if n.data == Data::Upper {
                let rel = format!("upper/{ino:016x}").replace('/', "\\");
                let mut f =
                    sandbox::open_in(&dir, rel.as_ref(), File::options().read(true), false)?;
                let (h, len) = store.put_blob(&mut f)?;
                n.size = len;
                n.data = if len > 0 { Data::Blob(h) } else { Data::None };
            } else if n.is_reg()
                && let Data::Inline(b) = &n.data
            {
                w.keep_small(ino, b)?;
                let h = store.put_blob(&mut &b[..])?.0;
                n.data = if n.size > 0 {
                    Data::Blob(h)
                } else {
                    Data::None
                };
            }
            w.put_inode(ino, &n)?;
            if !n.is_dir() {
                continue;
            }
            for (name, c) in up.list(ino)? {
                let generated = match name.as_slice() {
                    b"dev" | b"proc" | b"sys" | b".dockerenv" => ino == ROOT_INO,
                    b"hosts" | b"resolv.conf" | b"hostname" => Some(ino) == etc,
                    _ => false,
                };
                if generated {
                    continue;
                }
                if c != WHITEOUT {
                    if up.inode(c)?.ok_or_else(bad)?.kind() == S_IFSOCK {
                        continue;
                    }
                    todo.push(c);
                }
                w.set_dirent(ino, &name, c)?;
            }
        }
        Ok(())
    }
}

/// Opens image layers (bottom first) for reading.
pub fn open_layers(store: &Store, layers: &[String]) -> io::Result<Overlay> {
    let mut v = layers
        .iter()
        .rev()
        .map(|d| Layer::open_ro(&store.layer_db_path(d.trim_start_matches("sha256:"))))
        .collect::<io::Result<Vec<_>>>()?;
    if v.is_empty() {
        let d = new_layer(store, |_| Ok(()))?;
        v.push(Layer::open_ro(&store.layer_db_path(&d[7..]))?);
    }
    let top = v.remove(0);
    Ok(Overlay::new(store.clone(), top, v))
}

/// A tar (plain, gzip or zstd) unpacked for reading; the layer behind it goes with it.
pub struct Unpacked {
    pub ov: Option<Overlay>,
    db: std::path::PathBuf,
    /// Its database is in tmp/, where the blob collector does not look.
    _using: File,
}

impl Unpacked {
    pub fn new(store: &Store, tar: File) -> io::Result<Unpacked> {
        let _using = store.using_blobs()?;
        let db = store.tmp_path("ctx");
        extract_tar(store, decompress(tar)?, &db)?;
        let ov = Some(Overlay::new(store.clone(), Layer::open_ro(&db)?, vec![]));
        Ok(Unpacked { ov, db, _using })
    }
    /// A tree of the regular files `files`: (mode, contents), named "0", "1" and so on.
    pub fn of_files(store: &Store, files: Vec<(u32, File)>) -> io::Result<Unpacked> {
        let tmp = store.tmp_path("files");
        let _gone = Cleanup(tmp.clone());
        let mut b = tar::Builder::new(io::BufWriter::new(File::create(&tmp)?));
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
        for (k, (mode, mut f)) in files.into_iter().enumerate() {
            f.rewind()?;
            let n = Inode {
                mode: S_IFREG | mode,
                size: f.metadata()?.len(),
                mtime: now.as_ref().map_or(0, |d| d.as_secs()) as _,
                ..Default::default()
            };
            let et = tar::EntryType::Regular;
            entry(&mut b, k.to_string().as_bytes(), &n, et, b"", &mut f)?;
        }
        b.into_inner()?.flush()?;
        Unpacked::new(store, File::open(&tmp)?)
    }
    pub fn overlay(&self) -> &Overlay {
        self.ov.as_ref().expect("set until drop")
    }
}

impl Drop for Unpacked {
    fn drop(&mut self) {
        self.ov = None; // closes the file
        let _ = fs::remove_file(&self.db);
    }
}

/// Which entries below a source belong to it, by their path from there.
pub type Keep<'a> = dyn Fn(&[Vec<u8>]) -> bool + 'a;

/// Whether `keep` wants the source `n` or something below it.
pub fn wanted(ov: &Overlay, n: &Node, keep: &Keep) -> io::Result<bool> {
    any(ov, n, &vec![], keep)
}

fn any(ov: &Overlay, n: &Node, at: &Comps, keep: &Keep) -> io::Result<bool> {
    if keep(at) || !n.inode.is_dir() {
        return Ok(keep(at));
    }
    for (name, c) in ov.readdir(n).map_err(errno)? {
        if any(ov, &c, &[&at[..], &[name]].concat(), keep)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The entries of the directory `n`, which is at `at` of the source, that belong to it:
/// also a directory that `keep` refuses, if it wants something below it.
fn kept(ov: &Overlay, n: &Node, at: &Comps, keep: &Keep) -> io::Result<Vec<(Comps, Node)>> {
    let mut l = Vec::new();
    for (name, c) in ov.readdir(n).map_err(errno)? {
        let at = [&at[..], &[name]].concat();
        if any(ov, &c, &at, keep)? {
            l.push((at, c));
        }
    }
    Ok(l)
}

/// Hash of a file tree as `COPY` sees it: names, types, modes and contents, no times.
pub fn tree_hash(ov: &Overlay, n: &Node, keep: &Keep) -> io::Result<String> {
    fn add(ov: &Overlay, n: &Node, at: &Comps, keep: &Keep, h: &mut Hasher) -> io::Result<()> {
        let i = &n.inode;
        h.update(format!("{:o} {:?} {}\0", i.mode, i.data, i.rdev));
        if i.is_dir() {
            let mut l = kept(ov, n, at, keep)?;
            l.sort_by(|a, b| a.0.cmp(&b.0));
            for (at, c) in l {
                let name = &at[at.len() - 1];
                h.update((name.len() as u64).to_le_bytes());
                h.update(name);
                add(ov, &c, &at, keep, h)?;
            }
            h.update(b"end\0");
        }
        Ok(())
    }
    let mut h = Hasher::new();
    add(ov, n, &vec![], keep, &mut h)?;
    Ok(hex(&h.finalize()))
}

/// Who owns what `copy_layer` makes.
#[derive(Clone, Copy, Default)]
pub struct Perm {
    pub uid: u32,
    pub gid: u32,
    /// `--chmod`: permission bits of files and directories.
    pub mode: Option<u32>,
}

struct Copier<'a> {
    target: &'a Overlay,
    perm: Perm,
}

impl Copier<'_> {
    /// Directory `at` in the new layer, made with its parents. Directories the image has
    /// keep their owner and mode: an entry in an upper layer replaces the lower one's.
    fn dir(&self, w: &mut Writer, at: &[Vec<u8>]) -> io::Result<u64> {
        let mut ino = ROOT_INO;
        w.put_inode(ino, &self.existing(&[])?.unwrap_or_else(|| self.fresh()))?;
        for (k, c) in at.iter().enumerate() {
            ino = match w.lookup(ino, c)? {
                Some(i) if w.inode(i)?.is_some_and(|n| n.is_dir()) => i,
                _ => {
                    let n = self.existing(&at[..=k])?.unwrap_or_else(|| self.fresh());
                    if !n.is_dir() {
                        return Err(not_dir(&at[..=k]));
                    }
                    let i = w.alloc_ino()?;
                    w.put_inode(i, &n)?;
                    w.set_dirent(ino, c, i)?;
                    i
                }
            };
        }
        Ok(ino)
    }

    fn fresh(&self) -> Inode {
        let mut n = Inode::dir(0o755);
        (n.uid, n.gid) = (self.perm.uid, self.perm.gid);
        let (s, ns) = crate::overlay::unix_time(std::time::SystemTime::now());
        (n.mtime, n.atime, n.ctime) = (s, s, s);
        (n.mtime_nsec, n.atime_nsec, n.ctime_nsec) = (ns, ns, ns);
        n
    }

    fn existing(&self, at: &[Vec<u8>]) -> io::Result<Option<Inode>> {
        match self.target.walk(at) {
            Ok(n) => Ok(Some(Inode {
                origin: 0,
                opaque: false,
                ..n.inode
            })),
            Err(ENOENT | ENOTDIR) => Ok(None),
            Err(e) => Err(errno(e)),
        }
    }

    /// Copies `n`, which is at `at` of the source, to `to`; a directory's contents are merged into a directory there.
    fn copy(
        &self,
        w: &mut Writer,
        (src, n, at): (&Overlay, &Node, &Comps),
        to: &Comps,
        keep: &Keep,
    ) -> io::Result<()> {
        let old = self.existing(to)?;
        if n.inode.is_dir() {
            if old.as_ref().is_some_and(|o| !o.is_dir()) {
                return Err(not_dir(to));
            }
            let ino = self.dir(w, to)?;
            if old.is_none() {
                w.put_inode(ino, &self.owned(&n.inode))?;
            }
            for (at, c) in kept(src, n, at, keep)? {
                let to = [&to[..], &at[at.len() - 1..]].concat();
                self.copy(w, (src, &c, &at), &to, keep)?;
            }
            return Ok(());
        }
        let Some((name, dir)) = to.split_last() else {
            return Err(err("cannot replace / with a file"));
        };
        if old.is_some_and(|o| o.is_dir()) {
            return Err(err(format!(
                "cannot copy a file over directory {}",
                show(to)
            )));
        }
        let parent = self.dir(w, dir)?;
        let ino = w.alloc_ino()?;
        w.put_inode(ino, &self.owned(&n.inode))?;
        w.set_dirent(parent, name, ino)
    }

    fn owned(&self, n: &Inode) -> Inode {
        let mut n = Inode {
            uid: self.perm.uid,
            gid: self.perm.gid,
            origin: 0,
            opaque: false,
            nlink: if n.is_dir() { 2 } else { 1 },
            ..n.clone()
        };
        if let Some(m) = self.perm.mode.filter(|_| !n.is_symlink()) {
            n.mode = n.kind() | m;
        }
        n
    }
}

fn show(p: &[Vec<u8>]) -> String {
    let p: Vec<_> = p.iter().map(|c| String::from_utf8_lossy(c)).collect();
    format!("/{}", p.join("/"))
}

fn not_dir(p: &[Vec<u8>]) -> io::Error {
    err(format!("cannot copy to non-directory: {}", show(p)))
}

/// A layer for the image `target` with the directories `dirs` and copies of `items`:
/// (tree the source is in, source, where to, what of it). Paths must be free of symlinks. Sources
/// come from image layers or `Unpacked`, so files are shared blobs.
pub fn copy_layer(
    store: &Store,
    target: &Overlay,
    dirs: &[Comps],
    items: &[(&Overlay, Node, Comps, &Keep)],
    perm: Perm,
) -> io::Result<String> {
    let c = Copier { target, perm };
    new_layer(store, |w| {
        for d in dirs {
            c.dir(w, d)?;
        }
        for (src, n, to, keep) in items {
            c.copy(w, (src, n, &vec![]), to, keep)?;
        }
        Ok(())
    })
}

/// Writes a `docker load` archive with the images `recs`, each with its tags.
/// Layers are packed anew, so their diff ids and the image ids can differ from the
/// registry's; docker accepts that.
pub fn save(store: &Store, recs: &[(Value, Vec<String>)], w: impl Write) -> io::Result<()> {
    let mut b = tar::Builder::new(w);
    let mut done: HashMap<String, String> = HashMap::new();
    let mut written = HashSet::new();
    let meta = |size: u64| Inode {
        mode: S_IFREG | 0o644,
        size,
        ..Default::default()
    };
    let mut manifest = Vec::new();
    for (rec, tags) in recs {
        let mut diffs = Vec::new();
        for l in rec["layers"].as_array().into_iter().flatten() {
            let l = l.as_str().unwrap_or("").trim_start_matches("sha256:");
            if let Some(d) = done.get(l) {
                diffs.push(d.clone());
                continue;
            }
            let tmp = store.tmp_path("save");
            let r = (|| {
                let mut f = io::BufWriter::new(File::create(&tmp)?);
                export_layer(store, &Layer::open_ro(&store.layer_db_path(l))?, &mut f)?;
                drop(f);
                let (h, size) = copy_hashing(&mut File::open(&tmp)?, &mut io::sink())?;
                let h = hex(&h);
                if written.insert(h.clone()) {
                    let p = format!("blobs/sha256/{h}");
                    let mut f = File::open(&tmp)?;
                    let et = tar::EntryType::Regular;
                    entry(&mut b, p.as_bytes(), &meta(size), et, b"", &mut f)?;
                }
                Ok::<_, io::Error>(h)
            })();
            let _ = fs::remove_file(&tmp);
            let h = r?;
            done.insert(l.to_string(), h.clone());
            diffs.push(h);
        }
        let mut cfg = rec["config"].clone();
        let ids: Vec<String> = diffs.iter().map(|d| format!("sha256:{d}")).collect();
        cfg["rootfs"] = json!({"type": "layers", "diff_ids": ids});
        let cfg = cfg.to_string();
        let id = hex(&sha256_bytes(cfg.as_bytes()));
        let p = format!("blobs/sha256/{id}");
        if written.insert(id) {
            let (n, et) = (meta(cfg.len() as u64), tar::EntryType::Regular);
            entry(&mut b, p.as_bytes(), &n, et, b"", &mut cfg.as_bytes())?;
        }
        let layers: Vec<String> = diffs.iter().map(|d| format!("blobs/sha256/{d}")).collect();
        manifest.push(json!({"Config": p, "RepoTags": tags, "Layers": layers}));
    }
    let m = Value::Array(manifest).to_string();
    let (n, et) = (meta(m.len() as u64), tar::EntryType::Regular);
    entry(&mut b, b"manifest.json", &n, et, b"", &mut m.as_bytes())?;
    b.into_inner()?.flush()
}

/// Reads a `docker save` archive (plain, gzip or zstd) into the store; returns the
/// records it wrote.
/// shortcut: needs docker's manifest.json, which plain OCI layouts lack; read index.json
/// too when someone needs those.
pub fn load(store: &Store, mut f: File) -> io::Result<Vec<Value>> {
    let mut magic = [0; 4];
    let k = f.read(&mut magic)?;
    f.rewind()?;
    let mut plain = None;
    if magic[..k].starts_with(&[0x1f, 0x8b]) || magic[..k] == [0x28, 0xb5, 0x2f, 0xfd] {
        let tmp = store.tmp_path("load");
        let r = decompress(f).and_then(|mut rd| io::copy(&mut rd, &mut File::create(&tmp)?));
        plain = Some(Cleanup(tmp.clone()));
        r?;
        f = File::open(&tmp)?;
    }
    let r = load_plain(store, f);
    drop(plain);
    r
}

/// Deletes the file when dropped.
pub struct Cleanup(pub std::path::PathBuf);
impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn load_plain(store: &Store, f: File) -> io::Result<Vec<Value>> {
    enum At {
        File(u64, u64),
        Link(String),
    }
    let mut index = HashMap::new();
    let mut ar = tar::Archive::new(f);
    for e in ar.entries_with_seek()? {
        let e = e?;
        let p = String::from_utf8_lossy(&e.path_bytes())
            .trim_start_matches("./")
            .to_string();
        if e.header().entry_type().is_symlink() {
            // older dockers write a repeated layer as a link: "../<id>/layer.tar"
            let t = e.link_name_bytes().unwrap_or_default();
            let t = String::from_utf8_lossy(&t);
            index.insert(p, At::Link(t.trim_start_matches("../").to_string()));
        } else {
            index.insert(p, At::File(e.raw_file_position(), e.size()));
        }
    }
    let mut f = ar.into_inner();
    let mut open = |name: &str| -> io::Result<io::Take<File>> {
        let mut at = index.get(name);
        if let Some(At::Link(t)) = at {
            at = index.get(t);
        }
        let Some(At::File(pos, size)) = at else {
            return Err(err(format!("not a docker image archive: no {name} in it")));
        };
        f.seek(SeekFrom::Start(*pos))?;
        Ok(f.try_clone()?.take(*size)) // shares the position; one reader at a time
    };
    let mut json_file = |name: &str| -> io::Result<(Vec<u8>, Value)> {
        let mut v = Vec::new();
        open(name)?.take(64 << 20).read_to_end(&mut v)?;
        let j = serde_json::from_slice(&v).map_err(|e| err(format!("{name}: {e}")))?;
        Ok((v, j))
    };
    let (_, manifest) = json_file("manifest.json")?;
    let mut images = Vec::new();
    for m in manifest.as_array().into_iter().flatten() {
        let (raw, cfg) = json_file(m["Config"].as_str().unwrap_or(""))?;
        if cfg["os"] != "linux" || cfg["architecture"] != "amd64" {
            return Err(err(format!(
                "image is {}/{}, need linux/amd64",
                cfg["os"], cfg["architecture"]
            )));
        }
        images.push((
            m,
            format!("sha256:{}", hex(&sha256_bytes(&raw))),
            cfg,
            Vec::new(),
        ));
    }
    let mut out = Vec::new();
    for (m, id, cfg, mut layers) in images {
        for l in m["Layers"].as_array().into_iter().flatten() {
            let l = l.as_str().unwrap_or("");
            let (h, _) = copy_hashing(&mut open(l)?, &mut io::sink())?;
            let h = hex(&h);
            let db = store.layer_db_path(&h);
            if !exists(&db) {
                let tmp = Cleanup(store.tmp_path("dl"));
                io::copy(&mut open(l)?, &mut File::create(&tmp.0)?)?;
                extract_tar(store, decompress(File::open(&tmp.0)?)?, &db)?;
            }
            layers.push(json!(format!("sha256:{h}")));
        }
        let mut rec = json!({"manifest_digest": id, "config": cfg, "layers": layers});
        let tags: Vec<&str> = m["RepoTags"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|t| t.as_str())
            .collect();
        if tags.is_empty() {
            rec["name"] = json!(crate::pin_image(store, &rec)?);
            out.push(rec);
            continue;
        }
        for t in tags {
            rec["name"] = json!(ImageRef::parse(t).name());
            crate::put_image(store, &rec)?;
            out.push(rec.clone());
        }
    }
    Ok(out)
}
