//! Overlay VFS over [upper, layer_N, ..., layer_0] redb layers.
//! Errors are Linux errno values (positive i32).
use crate::body::Body;
use crate::hostfs::{self, HOST, HostMount};
use crate::inode::{Data, Inode};
use crate::layer::{Layer, ROOT_INO, WHITEOUT};
use crate::quota::Quota;
use crate::store::Store;
use engine_abi::errno::*;
use engine_abi::flags::*;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub type Res<T> = Result<T, i32>;
pub type Comps = Vec<Vec<u8>>;

pub fn io_errno(e: &io::Error) -> i32 {
    use io::ErrorKind as K;
    if let Some(Errno(n)) = e.get_ref().and_then(|x| x.downcast_ref::<Errno>()) {
        return *n;
    }
    match e.kind() {
        K::NotFound => ENOENT,
        K::PermissionDenied => EACCES,
        K::AlreadyExists => EEXIST,
        K::ReadOnlyFilesystem => EROFS,
        K::DirectoryNotEmpty => ENOTEMPTY,
        K::NotADirectory => ENOTDIR,
        K::IsADirectory => EISDIR,
        K::StorageFull => ENOSPC,
        _ => e.raw_os_error().map(win_errno).unwrap_or(EIO),
    }
}

fn win_errno(code: i32) -> i32 {
    match code {
        2 | 3 => ENOENT,
        5 | 32 | 33 => EACCES, // access denied, sharing/lock violation
        80 | 183 => EEXIST,
        112 => ENOSPC,
        145 => ENOTEMPTY,
        206 => ENAMETOOLONG,
        _ => EIO,
    }
}

fn ioe(e: io::Error) -> i32 {
    io_errno(&e)
}

/// A resolved overlay object.
#[derive(Clone, Debug)]
pub struct Node {
    pub layer: usize,
    pub ino: u64,
    pub inode: Inode,
    /// Directories: contributing (layer, ino) pairs, top-down, honoring opaque.
    pub dirs: Vec<(usize, u64)>,
}

impl Node {
    /// st_ino, stable across copy-up: a copied-up inode reports its lower origin.
    pub fn st_ino(&self) -> u64 {
        match self.inode.origin {
            0 => ((self.layer as u64) << 48) ^ self.ino,
            o => o,
        }
    }
}

/// openat2(2) `resolve` bits.
pub const RESOLVE_NO_XDEV: u64 = 1;
pub const RESOLVE_NO_MAGICLINKS: u64 = 2;
pub const RESOLVE_NO_SYMLINKS: u64 = 4;
pub const RESOLVE_BENEATH: u64 = 8;
pub const RESOLVE_IN_ROOT: u64 = 0x10;

#[derive(Debug)]
pub enum Resolved {
    Found {
        comps: Comps,
        node: Node,
    },
    /// Last component missing; its parent directory exists.
    Missing {
        parent: Comps,
        parent_node: Node,
        name: Vec<u8>,
    },
    /// Resolution reached a mount point; `rest` is left to the mount backend.
    Mount {
        at: Comps,
        rest: Comps,
    },
}

/// A volume: a small filesystem of its own (one writable layer) mounted at `at`. Unlike a
/// host bind mount it keeps owners, modes, symlinks, sockets and case-sensitive names.
struct Vol {
    at: Comps,
    ov: Overlay,
    ro: bool,
}

/// `Node::layer` of an object in volume k is `VOL * (k + 1)` + its layer there, so nodes
/// (and st_ino, which has 16 bits for it) say which filesystem they belong to. An image
/// has at most 127 layers.
const VOL: usize = 256;

/// st_dev of the root filesystem.
pub const ROOT_DEV: u64 = 0x2a;

/// A line of /proc/mounts.
#[derive(Clone, Debug)]
pub struct Mounted {
    pub at: Comps,
    pub ro: bool,
    /// Is a tmpfs, with this size limit.
    pub tmpfs: Option<Option<u64>>,
    pub dev: u64,
}

/// A volume's index, the volume, and a path inside it.
type InVol<'v, 'p> = (usize, &'v Vol, &'p [Vec<u8>]);

impl Vol {
    fn tag(k: usize, mut n: Node) -> Node {
        n.layer += VOL * (k + 1);
        n
    }
}

/// The node as its own volume knows it.
fn untag(n: &Node) -> Node {
    Node {
        layer: n.layer % VOL,
        ..n.clone()
    }
}

pub struct Overlay {
    pub store: Store,
    /// layers[0] is the writable upper layer.
    layers: Vec<Arc<Layer>>,
    /// Host bind mounts (hostfs.rs).
    mounts: Vec<HostMount>,
    vols: Vec<Vol>,
    /// Upper objects read since `save_atimes`: a commit for each would double the time of
    /// the first read of a new file. shortcut: other processes see them once we end.
    atimes: Mutex<HashMap<u64, (i64, u32)>>,
    /// The upper file made last, by inode: its creator opens it next, and a virus scanner
    /// looks at each file that is opened (1 ms).
    fresh: Mutex<Option<(u64, std::fs::File)>>,
}

pub const MAX_SYMLINK_HOPS: u32 = 40;

impl Overlay {
    /// `lower` is ordered top-most first (layer_N .. layer_0).
    pub fn new(store: Store, upper: Layer, lower: Vec<Layer>) -> Overlay {
        let layers = std::iter::once(upper).chain(lower).map(Arc::new).collect();
        Overlay {
            store,
            layers,
            mounts: Vec::new(),
            vols: Vec::new(),
            atimes: Default::default(),
            fresh: Default::default(),
        }
    }

    /// Opens the image layers of `Layer::open_later` that nobody has needed yet, as long as
    /// `idle`. An error is told to whoever needs that layer.
    pub fn open_layers(&self, idle: impl Fn() -> bool) {
        for l in self.layers.iter().take_while(|_| idle()) {
            let _ = l.open();
        }
    }

    pub fn root(&self) -> Res<Node> {
        let mut dirs = Vec::new();
        for l in 0..self.layers.len() {
            dirs.push((l, ROOT_INO));
            if self.inode_of(l, ROOT_INO)?.opaque {
                break;
            }
        }
        Ok(Node {
            layer: 0,
            ino: ROOT_INO,
            inode: self.inode_of(0, ROOT_INO)?,
            dirs,
        })
    }

    pub fn add_mount(&mut self, m: HostMount) {
        self.mounts.push(m);
    }

    /// Mounts the volume `ov`. Every process of a container adds its volumes in the same
    /// order: node layers name them by position.
    pub fn add_volume(&mut self, at: Comps, ov: Overlay, ro: bool) -> Res<()> {
        if (self.vols.len() + 2) * VOL > 1 << 16 {
            return Err(ENOSPC); // out of st_ino bits
        }
        self.vols.push(Vol { at, ov, ro });
        Ok(())
    }

    /// The volume containing `comps`, unless a host mount lies deeper.
    fn vol_of<'a>(&self, comps: &'a [Vec<u8>]) -> Option<InVol<'_, 'a>> {
        if self.mount_of(comps).is_some() {
            return None;
        }
        self.deepest_vol(comps)
    }

    fn deepest_vol<'a>(&self, comps: &'a [Vec<u8>]) -> Option<InVol<'_, 'a>> {
        let vols = self.vols.iter().enumerate();
        let (k, v) = vols
            .filter(|(_, v)| comps.starts_with(&v.at))
            .max_by_key(|(_, v)| v.at.len())?;
        Some((k, v, &comps[v.at.len()..]))
    }

    /// The volume a change of `parent`/`name` goes to; EBUSY for a mount point.
    fn vol_target<'a>(&self, parent: &'a [Vec<u8>], name: &[u8]) -> Res<Option<InVol<'_, 'a>>> {
        let Some(t) = self.vol_of(parent) else {
            return Ok(None); // host_target checks the rest
        };
        if self.is_mount_point(parent, name) {
            return Err(EBUSY);
        }
        if t.1.ro { Err(EROFS) } else { Ok(Some(t)) }
    }

    /// Does `comps` lie on a host mount or volume that is read-only?
    pub fn read_only(&self, comps: &[Vec<u8>]) -> bool {
        match self.mount_of(comps) {
            Some((m, _)) => m.ro,
            None => self.deepest_vol(comps).is_some_and(|(_, v, _)| v.ro),
        }
    }

    fn vol_node(&self, n: &Node) -> Option<(usize, &Vol)> {
        let k = (n.layer != HOST).then(|| (n.layer / VOL).checked_sub(1))??;
        Some((k, &self.vols[k]))
    }

    /// The host mount containing `comps` (at or below its mount point) and the rest below it.
    pub fn mount_of<'a>(&self, comps: &'a [Vec<u8>]) -> Option<(&HostMount, &'a [Vec<u8>])> {
        let m = self
            .mounts
            .iter()
            .filter(|m| comps.starts_with(&m.at))
            .max_by_key(|m| m.at.len())?;
        let vol = self.deepest_vol(comps).map_or(0, |(_, v, _)| v.at.len());
        (m.at.len() > vol).then(|| (m, &comps[m.at.len()..]))
    }

    fn is_mount_point(&self, parent: &[Vec<u8>], name: &[u8]) -> bool {
        let full = [parent, &[name.to_vec()]].concat();
        self.mounts.iter().any(|m| m.at == full) || self.vols.iter().any(|v| v.at == full)
    }

    /// The mounted root node if `comps` is a mount point.
    fn mount_root(&self, comps: &[Vec<u8>]) -> Option<Res<Node>> {
        if let Some(k) = self.vols.iter().position(|v| v.at == comps) {
            return Some(self.vols[k].ov.root().map(|n| Vol::tag(k, n)));
        }
        self.mounts.iter().find(|m| m.at == comps).map(hostfs::root)
    }

    /// Host path for a mutation of `parent`/`name`; EROFS on read-only mounts and
    /// EBUSY for mount points (None = not under a host mount).
    fn host_target(&self, parent: &[Vec<u8>], name: &[u8]) -> Res<Option<(PathBuf, Comps)>> {
        let Some((m, rest)) = self.mount_of(parent) else {
            return if self.is_mount_point(parent, name) {
                Err(EBUSY)
            } else {
                Ok(None)
            };
        };
        if m.ro {
            return Err(EROFS);
        }
        let mut full = rest.to_vec();
        full.push(name.to_vec());
        Ok(Some((hostfs::path(m, &full)?, m.at.clone())))
    }

    fn inode_of(&self, l: usize, ino: u64) -> Res<Inode> {
        self.layers[l].inode(ino).map_err(ioe)?.ok_or(EIO)
    }

    pub fn lookup(&self, dir: &Node, name: &[u8]) -> Res<Option<Node>> {
        if dir.layer == HOST {
            return hostfs::lookup(dir, name);
        }
        if let Some((k, v)) = self.vol_node(dir) {
            let n = v.ov.lookup(&untag(dir), name)?;
            return Ok(n.map(|n| Vol::tag(k, n)));
        }
        for (k, &(l, ino)) in dir.dirs.iter().enumerate() {
            let (child, inode) = match self.layers[l].lookup_inode(ino, name).map_err(ioe)? {
                None => continue,
                Some((WHITEOUT, _)) => return Ok(None),
                Some((c, i)) => (c, i.ok_or(EIO)?),
            };
            // a layer's hard link to a file under it (`extract_tar`)
            if l > 0
                && inode.is_reg()
                && let Data::Inline(target) = &inode.data
            {
                return self.below(l, target);
            }
            let mut dirs = Vec::new();
            if inode.is_dir() {
                dirs.push((l, child));
                if !inode.opaque {
                    for &(l2, ino2) in &dir.dirs[k + 1..] {
                        match self.layers[l2].lookup_inode(ino2, name).map_err(ioe)? {
                            None => continue,
                            Some((WHITEOUT, _)) => break,
                            Some((c2, n2)) => {
                                let n2 = n2.ok_or(EIO)?;
                                if !n2.is_dir() {
                                    break;
                                }
                                dirs.push((l2, c2));
                                if n2.opaque {
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            return Ok(Some(Node {
                layer: l,
                ino: child,
                inode,
                dirs,
            }));
        }
        Ok(None)
    }

    /// The object at `path` as the layers under `layer` show it.
    fn below(&self, layer: usize, path: &[u8]) -> Res<Option<Node>> {
        let mut at = self.root()?;
        for c in split(path) {
            at.dirs.retain(|&(l, _)| l > layer);
            match self.lookup(&at, &c)? {
                Some(n) => at = n,
                None => return Ok(None),
            }
        }
        Ok(Some(at))
    }

    /// Merged, name-sorted directory listing (excluding "." and "..").
    pub fn readdir(&self, dir: &Node) -> Res<Vec<(Vec<u8>, Node)>> {
        if !dir.inode.is_dir() {
            return Err(ENOTDIR);
        }
        if dir.layer == HOST {
            return hostfs::readdir(dir);
        }
        if let Some((k, v)) = self.vol_node(dir) {
            let l = v.ov.readdir(&untag(dir))?;
            return Ok(l.into_iter().map(|(s, n)| (s, Vol::tag(k, n))).collect());
        }
        let mut seen: BTreeMap<Vec<u8>, bool> = BTreeMap::new();
        for &(l, ino) in &dir.dirs {
            for (name, child) in self.layers[l].list(ino).map_err(ioe)? {
                seen.entry(name).or_insert(child != WHITEOUT);
            }
        }
        let mut out = Vec::new();
        for (name, visible) in seen {
            if visible && let Some(n) = self.lookup(dir, &name)? {
                out.push((name, n));
            }
        }
        Ok(out)
    }

    pub fn walk(&self, comps: &[Vec<u8>]) -> Res<Node> {
        let mut cur = self.root()?;
        for (i, c) in comps.iter().enumerate() {
            cur = match self.mount_root(&comps[..=i]) {
                Some(r) => r?,
                None => self.lookup(&cur, c)?.ok_or(ENOENT)?,
            };
        }
        Ok(cur)
    }

    /// Resolves `path` relative to canonical `cwd`, following symlinks (40-hop ELOOP).
    /// `is_mount(comps)` reports mount points, where resolution hands off.
    pub fn resolve(
        &self,
        cwd: &[Vec<u8>],
        path: &[u8],
        follow_last: bool,
        is_mount: &dyn Fn(&[Vec<u8>]) -> bool,
    ) -> Res<Resolved> {
        self.resolve_as(&[], cwd, path, follow_last, is_mount, &|_, _| Ok(()), 0)
    }

    /// `resolve` that calls `may(dir, None)` before looking a name up in each directory
    /// it walks (the caller's search-permission check), and `may(dir, Some(link))` before it
    /// follows a symlink at the end of the path (fs.protected_symlinks). The `cwd` prefix of a
    /// relative path is not re-checked: Linux starts the walk at the cwd.
    /// `root` (canonical) is the caller's chroot: absolute paths and symlinks start
    /// there and `..` stops there.
    pub fn resolve_as(
        &self,
        root: &[Vec<u8>],
        cwd: &[Vec<u8>],
        path: &[u8],
        follow_last: bool,
        is_mount: &dyn Fn(&[Vec<u8>]) -> bool,
        may: &dyn Fn(&Inode, Option<&Inode>) -> Res<()>,
        resolve: u64,
    ) -> Res<Resolved> {
        if path.is_empty() {
            return Err(ENOENT);
        }
        // openat2: the caller passes the start directory as `root` when the walk is scoped
        let has = |bit| resolve & bit != 0;
        if has(RESOLVE_BENEATH) && path[0] == b'/' {
            return Err(EXDEV);
        }
        let must_dir = path.ends_with(b"/");
        let follow_last = follow_last || must_dir;
        let mut comps: Comps = Vec::new();
        let mut nodes = vec![self.root()?];
        let mut queue: VecDeque<Vec<u8>> = split(path).collect();
        let start = if path[0] == b'/' { root } else { cwd };
        let mut trusted = start.len(); // leading root/cwd components still in the queue
        for c in start.iter().rev() {
            queue.push_front(c.clone());
        }
        let mut hops = 0;
        while let Some(c) = queue.pop_front() {
            let checked = trusted == 0;
            trusted = trusted.saturating_sub(1);
            // "file/." and "file/.." name nothing
            if (c == b"." || c == b"..") && !nodes.last().unwrap().inode.is_dir() {
                return Err(ENOTDIR);
            }
            if c == b"." {
                continue;
            }
            if c == b".." {
                if !comps.is_empty() && comps != root {
                    if has(RESOLVE_NO_XDEV)
                        && (is_mount(&comps) || self.mount_root(&comps).is_some())
                    {
                        return Err(EXDEV);
                    }
                    comps.pop();
                    nodes.pop();
                } else if has(RESOLVE_BENEATH) {
                    return Err(EXDEV);
                }
                continue;
            }
            let dir = nodes.last().unwrap();
            if !dir.inode.is_dir() {
                return Err(ENOTDIR);
            }
            if checked {
                may(&dir.inode, None)?;
            }
            let last = queue.is_empty();
            if c.len() > 255 {
                return Err(ENAMETOOLONG);
            }
            // Mount points need not exist in the overlay (virtual entries under a real dir).
            comps.push(c.clone());
            let crossing = checked && has(RESOLVE_NO_XDEV);
            if is_mount(&comps) {
                if crossing {
                    return Err(EXDEV);
                }
                return Ok(Resolved::Mount {
                    at: comps,
                    rest: queue.into(),
                });
            }
            comps.pop();
            let found =
                match self.mount_root(&[comps.as_slice(), std::slice::from_ref(&c)].concat()) {
                    Some(_) if crossing => return Err(EXDEV),
                    Some(r) => Some(r?),
                    None => self.lookup(dir, &c)?,
                };
            let Some(n) = found else {
                if last {
                    return Ok(Resolved::Missing {
                        parent: comps,
                        parent_node: dir.clone(),
                        name: c,
                    });
                }
                return Err(ENOENT);
            };
            if n.inode.is_symlink() && (!last || follow_last) {
                hops += 1;
                if hops > MAX_SYMLINK_HOPS || has(RESOLVE_NO_SYMLINKS) {
                    return Err(ELOOP);
                }
                if last {
                    may(&dir.inode, Some(&n.inode))?;
                }
                let target = self.read_link(&n)?;
                if target.first() == Some(&b'/') {
                    if has(RESOLVE_BENEATH) {
                        return Err(EXDEV);
                    }
                    comps.clear();
                    nodes.truncate(1);
                }
                for t in split(&target).collect::<Vec<_>>().into_iter().rev() {
                    queue.push_front(t);
                }
                if target.first() == Some(&b'/') {
                    trusted = root.len();
                    for c in root.iter().rev() {
                        queue.push_front(c.clone());
                    }
                }
                continue;
            }
            comps.push(c);
            nodes.push(n);
        }
        let node = nodes.pop().unwrap();
        if must_dir && !node.inode.is_dir() {
            return Err(ENOTDIR);
        }
        Ok(Resolved::Found { comps, node })
    }

    /// Has the volume nothing in it (so that `seed_volume` would fill it)?
    pub fn is_empty_volume(&self) -> Res<bool> {
        Ok(self.layers[0].list(ROOT_INO).map_err(ioe)?.is_empty())
    }

    /// Copies the directory at `at` into the empty volume `vol` (docker does this when an
    /// image has files where a new volume is mounted), in one transaction. Files of the
    /// image share its blobs; only files the container has written are copied. No-op if
    /// the volume has anything in it or `at` is no directory.
    /// shortcut: names of one hard-linked file become separate files.
    pub fn seed_volume(&self, at: &[Vec<u8>], vol: &Overlay) -> Res<()> {
        let src = match self.walk(at) {
            Ok(n) if n.inode.is_dir() => n,
            Ok(_) | Err(ENOENT) => return Ok(()),
            Err(e) => return Err(e),
        };
        let up = &vol.layers[0];
        up.write(|w| {
            if w.has_children(ROOT_INO)? {
                return Ok(());
            }
            let errno = |e| io::Error::other(Errno(e));
            let mut todo = vec![(src.clone(), ROOT_INO)];
            while let Some((n, ino)) = todo.pop() {
                let (size, [a, m, _]) = self.size_times(&n);
                let mut i = Inode {
                    opaque: false,
                    origin: 0,
                    size,
                    ..n.inode.clone()
                };
                ((i.atime, i.atime_nsec), (i.mtime, i.mtime_nsec)) = (a, m);
                (i.ctime, i.ctime_nsec) = now();
                if i.is_dir() {
                    for (name, c) in self.readdir(&n).map_err(errno)? {
                        let child = w.alloc_ino()?;
                        w.set_dirent(ino, &name, child)?;
                        todo.push((c, child));
                    }
                } else {
                    i.nlink = 1;
                }
                if i.is_reg() && !matches!(i.data, Data::Blob(_) | Data::Inline(_)) {
                    let to = vol.upper_file(ino);
                    match self.data_path(&n) {
                        Some(from) => drop(std::fs::copy(from, to)?),
                        None => drop(std::fs::File::create(to)?),
                    }
                    i.data = Data::Upper;
                }
                w.put_inode(ino, &i)?;
            }
            Ok(())
        })
        .map_err(ioe)
    }

    pub fn read_link(&self, n: &Node) -> Res<Vec<u8>> {
        match &n.inode.data {
            Data::Inline(t) if n.inode.is_symlink() => Ok(t.clone()),
            _ => Err(EINVAL),
        }
    }

    /// Host file holding a regular file's bytes (None = empty file, or a small one that
    /// `spill` would move there).
    pub fn data_path(&self, n: &Node) -> Option<PathBuf> {
        if let Some((_, v)) = self.vol_node(n) {
            return v.ov.data_path(&untag(n));
        }
        match &n.inode.data {
            Data::Blob(h) => Some(self.store.blob_path(h)),
            Data::Upper => Some(self.upper_file(n.ino)),
            Data::Inline(p) if n.layer == HOST => {
                Some(String::from_utf8_lossy(p).into_owned().into())
            }
            _ => None,
        }
    }

    /// What names `n` in every container that sees it: the directory of its volume (None =
    /// it is this container's own) and its number there.
    pub fn identity(&self, n: &Node) -> (Option<&std::path::Path>, u64) {
        let upper = self.vol_node(n).map(|(_, v)| &v.ov.layers[0]);
        let shared = upper.filter(|l| !l.quota.as_ref().is_some_and(|q| q.tmpfs));
        match shared.and_then(|l| l.upper_dir.as_ref()?.parent()) {
            Some(dir) => (Some(dir), untag(n).st_ino()),
            None => (None, n.st_ino()),
        }
    }

    /// The size limit of the layer that `n`'s bytes are in.
    pub fn quota(&self, n: &Node) -> Option<&Arc<Quota>> {
        if n.layer == HOST {
            return None;
        }
        let ov = self.vol_node(n).map_or(self, |(_, v)| &v.ov);
        ov.layers[0].quota.as_ref()
    }

    /// (is a tmpfs, size, free bytes) of the filesystem `n` is in.
    /// shortcut: a bind mount reports the disk of the store.
    pub fn space(&self, n: &Node) -> (bool, u64, u64) {
        let q = self.quota(n);
        let (size, free) = q.and_then(|q| q.space()).unwrap_or_else(|| {
            let dir = self.layers[0].upper_dir.as_deref();
            crate::quota::disk_space(dir.unwrap_or(&self.store.root))
        });
        (q.is_some_and(|q| q.tmpfs), size, free)
    }

    /// The device number of the filesystem `n` is in (st_dev).
    pub fn device(n: &Node) -> u64 {
        match n.layer {
            HOST => ROOT_DEV + 1,
            l if l < VOL => ROOT_DEV,
            l => ROOT_DEV + 1 + (l / VOL) as u64,
        }
    }

    /// The volumes, tmpfs and bind mounts, for /proc/mounts.
    pub fn mounted(&self) -> Vec<Mounted> {
        let vols = self.vols.iter().enumerate().map(|(k, v)| {
            let q = v.ov.layers[0].quota.as_ref().filter(|q| q.tmpfs);
            Mounted {
                at: v.at.clone(),
                ro: v.ro,
                tmpfs: q.map(|q| q.space().map(|s| s.0)),
                dev: ROOT_DEV + 2 + k as u64,
            }
        });
        let hosts = self.mounts.iter().map(|m| Mounted {
            at: m.at.clone(),
            ro: m.ro,
            tmpfs: None,
            dev: ROOT_DEV + 1,
        });
        vols.chain(hosts).collect()
    }

    /// The host file of a regular file, also if its bytes were in the database.
    pub fn spill(&self, n: &Node) -> Res<PathBuf> {
        if let Some((_, v)) = self.vol_node(n) {
            return v.ov.spill(&untag(n));
        }
        if n.layer == 0 && matches!(n.inode.data, Data::Inline(_)) {
            return self.layers[0].spill(n.ino);
        }
        self.data_path(n).ok_or(ENOENT)
    }

    /// Opens a regular file's bytes (None = empty file). ENOENT: unlinked meanwhile.
    pub fn open_body(&self, n: &Node, write: bool) -> Res<Option<Body>> {
        if let Some((_, v)) = self.vol_node(n) {
            return v.ov.open_body(&untag(n), write);
        }
        let l = (n.layer != HOST).then(|| &self.layers[n.layer]);
        match (&n.inode.data, l) {
            (Data::Inline(_), Some(l)) => {
                let gate = l.gate.as_ref().ok_or(EIO)?;
                let hold = gate.hold(n.ino).map_err(ioe)?;
                // An unlink that began before is over once we have the gate.
                let _g = l.gated().map_err(ioe)?;
                let i = l.inode(n.ino).map_err(ioe)?.ok_or(ENOENT)?;
                if i.data == Data::Upper {
                    let n = Node {
                        inode: i,
                        ..n.clone()
                    };
                    return self.open_data(&n, write).map(|f| f.map(Body::from));
                }
                Ok(Some(self.held_body(n, write, hold)))
            }
            (Data::Blob(h), Some(l)) if !write && n.inode.size <= crate::body::MAX as u64 => {
                Ok(match l.small_file(n.ino) {
                    Some(b) => Some(Body::image(b, self.store.blob_path(h))),
                    None => self.open_data(n, write)?.map(Body::from),
                })
            }
            _ => Ok(self.open_data(n, write)?.map(Body::from)),
        }
    }

    /// The body of a small upper file whose `hold` another process gave us.
    pub fn held_body(&self, n: &Node, write: bool, hold: crate::sandbox::Owned) -> Body {
        let ov = self.vol_node(n).map_or(self, |(_, v)| &v.ov);
        Body::upper(ov.layers[0].clone(), n.ino, write, hold)
    }

    /// Opens the host file of a regular file (None = none, see `data_path`).
    fn open_data(&self, n: &Node, write: bool) -> Res<Option<std::fs::File>> {
        if let Some((_, v)) = self.vol_node(n) {
            return v.ov.open_data(&untag(n), write);
        }
        let fresh = |f: &mut (u64, _)| n.layer == 0 && f.0 == n.ino;
        if let Some((_, f)) = self.fresh.lock().unwrap().take_if(fresh) {
            return Ok(Some(f));
        }
        let p = self.data_path(n);
        p.map(|p| {
            if n.layer == HOST {
                return hostfs::open(&p, write);
            }
            // std opens with FILE_SHARE_READ|WRITE|DELETE, so unlink-while-open works.
            let mut o = std::fs::File::options();
            o.read(true).write(write);
            o.open(&p).map_err(|e| io_errno(&e))
        })
        .transpose()
    }

    /// The file with the bytes of `n` and their hash, if nobody can ever change them: a blob
    /// of the image.
    pub fn image_file(&self, n: &Node) -> Res<Option<(std::fs::File, [u8; 32])>> {
        if let Some((_, v)) = self.vol_node(n) {
            return v.ov.image_file(&untag(n));
        }
        match n.inode.data {
            Data::Blob(h) => Ok(self.open_data(n, false)?.map(|f| (f, h))),
            _ => Ok(None),
        }
    }

    /// A regular file's bytes.
    pub fn read_data(&self, n: &Node) -> Res<Vec<u8>> {
        let mut b = Vec::new();
        if let (Data::Inline(b), true) = (&n.inode.data, n.layer != HOST) {
            return Ok(b.clone());
        }
        if let Some(mut f) = self.open_data(n, false)? {
            std::io::Read::read_to_end(&mut f, &mut b).map_err(|e| io_errno(&e))?;
        }
        Ok(b)
    }

    fn upper_file(&self, ino: u64) -> PathBuf {
        self.layers[0]
            .data_file(ino)
            .expect("upper layer has data dir")
    }

    /// Current size (upper files are measured on disk since writes bypass the DB).
    pub fn size_of(&self, n: &Node) -> u64 {
        self.size_times(n).0
    }

    /// Size and [atime, mtime, ctime] for stat. Upper data files take size and mtime
    /// from the host file (NTFS updates them on every write, from any process); ctime
    /// is the later of that and the record's; atime is the record's (`accessed`).
    pub fn size_times(&self, n: &Node) -> (u64, [(i64, u32); 3]) {
        let (size, _, times) = self.measure(n);
        (size, times)
    }

    /// `size_times`, and between them the bytes of the size that take no space (sparse.rs).
    pub fn measure(&self, n: &Node) -> (u64, u64, [(i64, u32); 3]) {
        if n.layer == HOST {
            return hostfs::measure(n);
        }
        if let Some((_, v)) = self.vol_node(n) {
            return v.ov.measure(&untag(n));
        }
        let mut holes = 0;
        let i = &n.inode;
        let (mut size, mut m, mut c) = (i.size, (i.mtime, i.mtime_nsec), (i.ctime, i.ctime_nsec));
        if i.data == Data::Upper {
            let p = self.upper_file(n.ino);
            let md = std::fs::metadata(&p);
            size = md.as_ref().map_or(0, |m| m.len());
            if let Ok(m) = &md {
                holes = crate::sparse::holes(m, || std::fs::File::open(&p));
            }
            if let Some(t) = md.ok().and_then(|m| m.modified().ok()) {
                m = unix_time(t);
                c = c.max(m);
            }
        }
        // a later change of the record has decided about it
        let read = self.atimes.lock().unwrap().get(&n.ino).copied();
        let a = read.filter(|t| n.layer == 0 && *t >= (i.ctime, i.ctime_nsec));
        (size, holes, [a.unwrap_or((i.atime, i.atime_nsec)), m, c])
    }

    /// Stores the atimes of `accessed`; before the process ends.
    pub fn save_atimes(&self) {
        self.vols.iter().for_each(|v| v.ov.save_atimes());
        let all = std::mem::take(&mut *self.atimes.lock().unwrap());
        if all.is_empty() {
            return;
        }
        let _ = self.layers[0].write(|w| {
            for (&ino, &t) in &all {
                if let Some(mut i) = w.inode(ino)?.filter(|i| t >= (i.ctime, i.ctime_nsec)) {
                    // not `set_upper`: reading changes no ctime
                    (i.atime, i.atime_nsec) = t;
                    w.put_inode(ino, &i)?;
                }
            }
            Ok(())
        });
    }

    /// `n` was read or listed: atime moves as with relatime (after a change, or once a
    /// day). Lower and host files keep theirs: a read must not copy up.
    pub fn accessed(&self, n: &Node) {
        if n.layer == HOST {
            return;
        }
        if let Some((_, v)) = self.vol_node(n) {
            if !v.ro {
                v.ov.accessed(&untag(n));
            }
            return;
        }
        if n.layer != 0 {
            return;
        }
        let Ok(Some(inode)) = self.layers[0].inode(n.ino) else {
            return;
        };
        let (_, [a, m, c]) = self.size_times(&Node { inode, ..n.clone() });
        let t = now();
        if a > m && a > c && t.0 - a.0 < 86400 {
            return;
        }
        let many = {
            let mut l = self.atimes.lock().unwrap();
            l.insert(n.ino, t);
            l.len() >= 4096
        };
        if many {
            self.save_atimes();
        }
    }

    /// Ensures the object at `comps` lives in the upper layer with its own data file
    /// (for writing); returns its upper node. The data is copied outside the database
    /// transaction (no gate held), into a temp file that the winner of a racing
    /// copy-up publishes; the loser discards its copy and uses the winner's.
    pub fn copy_up(&self, comps: &[Vec<u8>]) -> Res<Node> {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        if let Some((m, _)) = self.mount_of(comps) {
            return if m.ro { Err(EROFS) } else { self.walk(comps) }; // host files are written in place
        }
        if let Some((k, v, rest)) = self.vol_of(comps) {
            return if v.ro {
                Err(EROFS)
            } else {
                Ok(Vol::tag(k, v.ov.copy_up(rest)?))
            };
        }
        let lower = self.walk(comps)?;
        let n = self.copy_up_meta(comps)?;
        if !n.inode.is_reg() || Self::is_upper(&n) {
            return Ok(n);
        }
        let quota = self.layers[0].quota.as_ref();
        if n.inode.size <= crate::body::MAX as u64 && !quota.is_some_and(|q| q.limited()) {
            // the image's layer may have the bytes in its database, ours knows the blob only
            let same = lower.layer != 0 && lower.inode.data == n.inode.data;
            let body = same.then(|| self.open_body(&lower, false)).transpose()?;
            let bytes = match body.flatten().map(|b| b.small(<[u8]>::to_vec)) {
                Some(Ok(Some(b))) => b,
                _ => self.read_data(&n)?,
            };
            let r = self.layers[0].write(|w| {
                let Some(mut i) = w.inode(n.ino)? else {
                    return fail(ENOENT); // unlinked meanwhile
                };
                if matches!(i.data, Data::Blob(_) | Data::None) {
                    i.size = bytes.len() as u64;
                    i.data = Data::Inline(bytes);
                    w.put_inode(n.ino, &i)?;
                }
                Ok(i)
            });
            let inode = r.map_err(ioe)?;
            return Ok(Node { inode, ..n });
        }
        let dst = self.upper_file(n.ino);
        let tmp = dst.with_extension(format!(
            "{}.{}.tmp",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let src = self.data_path(&n);
        let len = src.as_ref().and_then(|s| std::fs::metadata(s).ok());
        let len = len.map_or(0, |m| m.len());
        if let Some(q) = quota {
            q.resize(0, len)?;
        }
        let copied = match &src {
            Some(s) => std::fs::copy(s, &tmp).map(drop),
            None => std::fs::File::create(&tmp).map(drop),
        };
        // the host file's LastWriteTime is the mtime from now on: keep the lower one
        let mtime = sys_time(n.inode.mtime, n.inode.mtime_nsec);
        let copied = copied.and_then(|()| {
            std::fs::File::options()
                .write(true)
                .open(&tmp)?
                .set_modified(mtime)
        });
        let r = copied.and_then(|()| {
            self.layers[0].write(|w| {
                let Some(mut i) = w.inode(n.ino)? else {
                    return fail(ENOENT); // unlinked meanwhile
                };
                if i.data != Data::Upper {
                    std::fs::rename(&tmp, &dst)?;
                    i.data = Data::Upper;
                    w.put_inode(n.ino, &i)?;
                }
                Ok(i)
            })
        });
        if std::fs::remove_file(&tmp).is_ok()
            && let Some(q) = quota
        {
            let _ = q.resize(len, 0); // the loser's (or a failed) copy
        }
        Ok(Node {
            inode: r.map_err(ioe)?,
            ..n
        })
    }

    /// Ensures every component of `comps` exists in the upper layer, metadata only:
    /// a copied-up regular file keeps referencing its lower blob (blobs are immutable
    /// and content-addressed) until `copy_up` gives it a data file.
    fn copy_up_meta(&self, comps: &[Vec<u8>]) -> Res<Node> {
        let mut cur = self.root()?;
        for c in comps {
            cur = self.up_child(&cur, c)?;
        }
        Ok(cur)
    }

    /// `copy_up_meta` for an already-resolved node at `comps`.
    fn ensure_upper(&self, comps: &[Vec<u8>], n: Node) -> Res<Node> {
        if n.layer == 0 {
            return Ok(n); // an upper object implies upper ancestors
        }
        self.copy_up_meta(comps)
    }

    /// Copies child `name` of upper directory `dir` up (metadata only) if it is lower.
    fn up_child(&self, dir: &Node, name: &[u8]) -> Res<Node> {
        let n = self.lookup(dir, name)?.ok_or(ENOENT)?;
        if n.layer == 0 {
            return Ok(n);
        }
        let mut inode = n.inode.clone();
        inode.origin = n.st_ino();
        if inode.is_reg() {
            // shortcut: the other lower names of a hard-linked file keep the same st_ino
            // while this one diverges; give lower hard links an index when an image needs it.
            inode.nlink = 1; // lower hard links split at copy-up (overlayfs without index)
        }
        if inode.is_dir() {
            inode.opaque = false;
        }
        self.layers[0]
            .write(|w| {
                if w.inode(dir.ino)?.is_none() {
                    return fail(ENOENT);
                }
                match w.lookup(dir.ino, name)? {
                    // Still the lower object (lower layers are immutable): copy it up.
                    None => {
                        let ino = w.alloc_ino()?;
                        w.put_inode(ino, &inode)?;
                        w.set_dirent(dir.ino, name, ino)
                    }
                    Some(WHITEOUT) => fail(ENOENT), // removed meanwhile
                    Some(_) => Ok(()),              // another process copied it up first
                }
            })
            .map_err(ioe)?;
        match self.lookup(dir, name)? {
            Some(n) if n.layer == 0 => Ok(n),
            _ => Err(ENOENT),
        }
    }

    /// `parent` restricted to its lower-layer parts.
    fn lower_view(parent: &Node) -> Node {
        Node {
            dirs: parent
                .dirs
                .iter()
                .copied()
                .filter(|&(l, _)| l != 0)
                .collect(),
            ..parent.clone()
        }
    }

    fn lower_has(&self, parent: &Node, name: &[u8]) -> Res<bool> {
        Ok(self.lookup(&Self::lower_view(parent), name)?.is_some())
    }

    /// Names a directory gets from its lower parts (for emptiness checks in a write).
    fn lower_children(&self, n: &Node) -> Res<Vec<Vec<u8>>> {
        if !n.inode.is_dir() {
            return Ok(Vec::new());
        }
        let v = self.readdir(&Self::lower_view(n))?;
        Ok(v.into_iter().map(|(name, _)| name).collect())
    }

    /// Runs `f` again while it reports that the state seen before its write
    /// transaction changed (another process won a race).
    fn optimistic<T>(&self, mut f: impl FnMut() -> Res<T>) -> Res<T> {
        for _ in 0..1000 {
            match f() {
                Err(RETRY) => std::thread::yield_now(),
                r => return r,
            }
        }
        Err(EIO)
    }

    /// Creates a new object `name` in directory `parent`. Regular files get an empty upper
    /// data file. The existence check and the insert are one transaction, so exactly one
    /// of racing O_EXCL / mkdir callers wins.
    pub fn create(&self, parent: &[Vec<u8>], name: &[u8], inode: Inode) -> Res<Node> {
        let n = self.create_as(parent, name, inode, false)?;
        for ov in self.vols.iter().map(|v| &v.ov).chain([self]) {
            *ov.fresh.lock().unwrap() = None; // or an unlink would take it for a file in use
        }
        Ok(n)
    }

    /// Are `n`'s bytes in a writable layer (no `copy_up` needed)?
    pub fn is_upper(n: &Node) -> bool {
        let inline = n.layer != HOST && n.inode.is_reg() && matches!(n.inode.data, Data::Inline(_));
        n.inode.data == Data::Upper || inline
    }

    /// `create` for a caller that calls `open_body` next: a file begins in the database.
    pub fn create_to_open(&self, parent: &[Vec<u8>], name: &[u8], inode: Inode) -> Res<Node> {
        self.create_as(parent, name, inode, true)
    }

    fn create_as(
        &self,
        parent: &[Vec<u8>],
        name: &[u8],
        mut inode: Inode,
        small: bool,
    ) -> Res<Node> {
        if let Some((p, _)) = self.host_target(parent, name)? {
            inode.mode &= !inode.umask; // no ACLs there
            return hostfs::create(&p, &inode);
        }
        if let Some((k, v, rest)) = self.vol_target(parent, name)? {
            return Ok(Vol::tag(k, v.ov.create_as(rest, name, inode, small)?));
        }
        let limited = self.layers[0].quota.as_ref().is_some_and(|q| q.limited());
        let t = now();
        (inode.mtime, inode.mtime_nsec) = t;
        (inode.atime, inode.atime_nsec) = t;
        (inode.ctime, inode.ctime_nsec) = t;
        self.optimistic(|| {
            let pnode = self.walk(parent)?;
            if self.lookup(&pnode, name)?.is_some() {
                return Err(EEXIST); // also spares `mkdir -p` a copy-up of existing dirs
            }
            // C7: a set-gid directory gives new entries its group; new dirs keep S_ISGID.
            let mut inode = inode.clone();
            crate::acl::inherit(&pnode.inode, &mut inode);
            if pnode.inode.mode & 0o2000 != 0 {
                inode.gid = pnode.inode.gid;
                if inode.is_dir() {
                    inode.mode |= 0o2000;
                }
            }
            let up = self.ensure_upper(parent, pnode)?;
            let in_lower = self.lower_has(&up, name)?;
            self.layers[0]
                .write(|w| {
                    touch(w, up.ino, true)?; // RETRY if the parent was removed meanwhile
                    match w.lookup(up.ino, name)? {
                        // re-creating over a whiteout: hide the lower dir's contents
                        Some(WHITEOUT) => inode.opaque = inode.is_dir() && in_lower,
                        Some(_) => return fail(EEXIST),
                        None if in_lower => return fail(EEXIST),
                        None => {}
                    }
                    let ino = w.alloc_ino()?;
                    if inode.is_reg() && small && !limited {
                        inode.data = Data::Inline(Vec::new());
                    } else if inode.is_reg() {
                        self.new_data_file(ino, &mut inode)?;
                    }
                    w.put_inode(ino, &inode)?;
                    w.set_dirent(up.ino, name, ino)?;
                    let dirs = if inode.is_dir() {
                        vec![(0, ino)]
                    } else {
                        vec![]
                    };
                    Ok(Node {
                        layer: 0,
                        ino,
                        inode,
                        dirs,
                    })
                })
                .map_err(ioe)
        })
    }

    /// An empty data file. The new record takes its times from it: NTFS stamps later
    /// writes with a coarse clock, which may be behind `now()`.
    fn new_data_file(&self, ino: u64, i: &mut Inode) -> io::Result<()> {
        let mut o = std::fs::File::options();
        let o = o.read(true).write(true).create(true).truncate(true);
        let f = o.open(self.upper_file(ino))?;
        let t = unix_time(f.metadata()?.modified()?);
        (i.mtime, i.mtime_nsec) = t;
        (i.atime, i.atime_nsec) = t;
        (i.ctime, i.ctime_nsec) = t;
        i.data = Data::Upper;
        *self.fresh.lock().unwrap() = Some((ino, f));
        Ok(())
    }

    /// O_TMPFILE: a regular file of directory `dir` without a name. `release` frees it
    /// at the last close, unless `link_open` named it first (`linkable`: not O_EXCL).
    pub fn create_unnamed(&self, dir: &[Vec<u8>], mut inode: Inode, linkable: bool) -> Res<Node> {
        if let Some((m, _)) = self.mount_of(dir) {
            return Err(if m.ro { EROFS } else { EOPNOTSUPP });
        }
        if let Some((k, v, rest)) = self.vol_of(dir) {
            return if v.ro {
                Err(EROFS)
            } else {
                Ok(Vol::tag(k, v.ov.create_unnamed(rest, inode, linkable)?))
            };
        }
        let parent = self.walk(dir)?.inode;
        crate::acl::inherit(&parent, &mut inode);
        if parent.mode & 0o2000 != 0 {
            inode.gid = parent.gid;
        }
        inode.nlink = 0;
        inode.opaque = linkable; // unused by files otherwise
        self.layers[0]
            .write(|w| {
                let ino = w.alloc_ino()?;
                self.new_data_file(ino, &mut inode)?;
                w.put_inode(ino, &inode)?;
                Ok(Node {
                    layer: 0,
                    ino,
                    inode: inode.clone(),
                    dirs: vec![],
                })
            })
            .map_err(ioe)
    }

    /// Removes `name` from `parent` (unlink / rmdir semantics checked by `dir`).
    pub fn remove(&self, parent: &[Vec<u8>], name: &[u8], dir: bool) -> Res<()> {
        if let Some((p, _)) = self.host_target(parent, name)? {
            return hostfs::remove(&p, dir);
        }
        if let Some((_, v, rest)) = self.vol_target(parent, name)? {
            return v.ov.remove(rest, name, dir);
        }
        self.optimistic(|| {
            let pnode = self.walk(parent)?;
            let n = self.lookup(&pnode, name)?.ok_or(ENOENT)?;
            match (dir, n.inode.is_dir()) {
                (true, false) => return Err(ENOTDIR),
                (false, true) => return Err(EISDIR),
                _ => {}
            }
            let kids = self.lower_children(&n)?;
            let up = self.ensure_upper(parent, pnode)?;
            let whiteout = self.lower_has(&up, name)?;
            self.layers[0]
                .write(|w| {
                    unchanged(w, up.ino, name, Some(&n))?;
                    self.drop_entry(w, up.ino, name, &n, &kids)?;
                    if whiteout {
                        w.set_dirent(up.ino, name, WHITEOUT)?;
                    }
                    touch(w, up.ino, true)
                })
                .map_err(ioe)
        })
    }

    /// Inside a write: unlinks object `n` (already validated by `unchanged`) from upper
    /// directory `dir`; a directory must be empty, counting `lower_kids` not whited out.
    fn drop_entry(
        &self,
        w: &mut crate::layer::Writer,
        dir: u64,
        name: &[u8],
        n: &Node,
        lower_kids: &[Vec<u8>],
    ) -> io::Result<()> {
        if n.inode.is_dir() {
            let upper = if n.layer == 0 { w.list(n.ino)? } else { vec![] };
            let hidden = |k: &Vec<u8>| upper.iter().any(|(m, i)| m == k && *i == WHITEOUT);
            if upper.iter().any(|&(_, i)| i != WHITEOUT) || !lower_kids.iter().all(hidden) {
                return fail(ENOTEMPTY);
            }
        }
        if n.layer == 0 {
            w.remove_dirent(dir, name)?;
            self.drop_link(w, n.ino)?;
        }
        Ok(())
    }

    /// Decrements nlink of an upper inode, deleting it (and its data/children) at zero.
    fn drop_link(&self, w: &mut crate::layer::Writer, ino: u64) -> io::Result<()> {
        let Some(mut n) = w.inode(ino)? else {
            return Ok(());
        };
        if !n.is_dir() && n.nlink > 1 {
            n.nlink -= 1;
            (n.ctime, n.ctime_nsec) = now();
            return w.put_inode(ino, &n);
        }
        if n.is_dir() {
            // Only whiteout tombstones can remain in an empty upper dir.
            for (name, _) in w.list(ino)? {
                w.remove_dirent(ino, &name)?;
            }
        }
        // Still open somewhere: record and data stay, with no name, until `release`.
        if n.is_reg() && self.in_use(&n, ino) {
            n.nlink = 0;
            (n.ctime, n.ctime_nsec) = now();
            return w.put_inode(ino, &n);
        }
        w.remove_inode(ino)?;
        if n.data == Data::Upper {
            w.doomed.push(ino); // deleted after the commit (Layer::write)
        }
        Ok(())
    }

    /// Does any process have the upper file `ino` open?
    fn in_use(&self, i: &Inode, ino: u64) -> bool {
        let gate = self.layers[0].gate.as_ref();
        gate.is_some_and(|g| g.held(ino))
            || i.data == Data::Upper && held_open(&self.upper_file(ino))
    }

    /// A descriptor of `n` was closed: true if that was the last one of an unlinked file,
    /// which is freed now.
    /// shortcut: a holder that is killed, or only maps the file, never closes; its record
    /// and data stay until the container is removed.
    pub fn release(&self, n: &Node) -> bool {
        if n.layer == HOST {
            return false;
        }
        if let Some((_, v)) = self.vol_node(n) {
            return v.ov.release(&untag(n));
        }
        let unnamed = |i: Option<Inode>| i.is_some_and(|i| i.nlink == 0 && i.is_reg());
        let last = |i: Inode| !self.in_use(&i, n.ino) && unnamed(Some(i));
        if n.layer != 0 || !matches!(self.layers[0].inode(n.ino), Ok(Some(i)) if last(i.clone())) {
            return false;
        }
        self.layers[0]
            .write(|w| {
                let mine = unnamed(w.inode(n.ino)?);
                if mine {
                    w.remove_inode(n.ino)?;
                    w.doomed.push(n.ino);
                }
                Ok(mine)
            })
            .unwrap_or(false)
    }

    /// rename(2), atomic: copy-ups first (metadata only, idempotent), then one
    /// transaction re-validates both names, replaces the destination and moves the entry.
    /// Directories that have lower-layer parts return EXDEV (like overlayfs without
    /// redirect_dir); callers such as `mv` fall back to copy+delete.
    pub fn rename(
        &self,
        sp: &[Vec<u8>],
        sn: &[u8],
        dp: &[Vec<u8>],
        dn: &[u8],
        noreplace: bool,
    ) -> Res<()> {
        let (s, d) = (self.host_target(sp, sn)?, self.host_target(dp, dn)?);
        match (s, d) {
            (Some((s, ms)), Some((d, md))) if ms == md => return hostfs::rename(&s, &d, noreplace),
            (None, None) => {}
            _ => return Err(EXDEV), // across the mount boundary
        }
        match (self.vol_target(sp, sn)?, self.vol_target(dp, dn)?) {
            (Some((ks, v, sp)), Some((kd, _, dp))) if ks == kd => {
                return v.ov.rename(sp, sn, dp, dn, noreplace);
            }
            (None, None) => {}
            _ => return Err(EXDEV),
        }
        self.optimistic(|| {
            let spn = self.walk(sp)?;
            let src = self.lookup(&spn, sn)?.ok_or(ENOENT)?;
            if src.inode.is_dir() && src.dirs.iter().any(|&(l, _)| l != 0) {
                return Err(EXDEV);
            }
            if sp == dp && sn == dn {
                return Ok(());
            }
            let mut dst_path = dp.to_vec();
            dst_path.push(dn.to_vec());
            if src.inode.is_dir() && dst_path.starts_with(&[sp, &[sn.to_vec()]].concat()) {
                return Err(EINVAL); // moving a dir into itself
            }
            let dpn = self.walk(dp)?;
            let dst = self.lookup(&dpn, dn)?;
            if let Some(d) = &dst {
                if noreplace {
                    return Err(EEXIST);
                }
                match (src.inode.is_dir(), d.inode.is_dir()) {
                    (true, false) => return Err(ENOTDIR),
                    (false, true) => return Err(EISDIR),
                    _ => {}
                }
                if (d.layer, d.ino) == (src.layer, src.ino) {
                    return Ok(()); // two hard links to one inode: a no-op
                }
            }
            let kids = dst
                .as_ref()
                .map_or(Ok(vec![]), |d| self.lower_children(d))?;
            let sup = self.ensure_upper(sp, spn)?;
            let s = self.up_child(&sup, sn)?;
            let dup = self.ensure_upper(dp, dpn)?;
            let src_whiteout = self.lower_has(&sup, sn)?;
            let dst_opaque = s.inode.is_dir() && self.lower_has(&dup, dn)?;
            self.layers[0]
                .write(|w| {
                    unchanged(w, sup.ino, sn, Some(&s))?;
                    unchanged(w, dup.ino, dn, dst.as_ref())?;
                    if let Some(d) = &dst {
                        self.drop_entry(w, dup.ino, dn, d, &kids)?;
                    }
                    w.remove_dirent(sup.ino, sn)?;
                    if src_whiteout {
                        w.set_dirent(sup.ino, sn, WHITEOUT)?;
                    }
                    if dst_opaque && let Some(mut i) = w.inode(s.ino)? {
                        i.opaque = true;
                        w.put_inode(s.ino, &i)?;
                    }
                    w.set_dirent(dup.ino, dn, s.ino)?;
                    touch(w, sup.ino, true)?;
                    if dup.ino != sup.ino {
                        touch(w, dup.ino, true)?;
                    }
                    touch(w, s.ino, false)
                })
                .map_err(ioe)
        })
    }

    /// renameat2(RENAME_EXCHANGE): two existing names swap what they point to.
    pub fn exchange(&self, ap: &[Vec<u8>], an: &[u8], bp: &[Vec<u8>], bn: &[u8]) -> Res<()> {
        let (a, b) = (self.host_target(ap, an)?, self.host_target(bp, bn)?);
        if a.is_some() || b.is_some() {
            return Err(EINVAL); // NTFS has no atomic swap
        }
        match (self.vol_target(ap, an)?, self.vol_target(bp, bn)?) {
            (Some((ka, v, ap)), Some((kb, _, bp))) if ka == kb => {
                return v.ov.exchange(ap, an, bp, bn);
            }
            (None, None) => {}
            _ => return Err(EXDEV),
        }
        self.optimistic(|| {
            let (apn, bpn) = (self.walk(ap)?, self.walk(bp)?);
            let a = self.lookup(&apn, an)?.ok_or(ENOENT)?;
            let b = self.lookup(&bpn, bn)?.ok_or(ENOENT)?;
            let under = |dir: &[Vec<u8>], p: &[Vec<u8>], n: &[u8]| {
                dir.starts_with(&[p, &[n.to_vec()]].concat())
            };
            for x in [&a, &b] {
                if x.inode.is_dir() && x.dirs.iter().any(|&(l, _)| l != 0) {
                    return Err(EXDEV);
                }
            }
            if ap == bp && an == bn {
                return Ok(());
            }
            if under(bp, ap, an) || under(ap, bp, bn) {
                return Err(EINVAL);
            }
            let aup = self.ensure_upper(ap, apn)?;
            let au = self.up_child(&aup, an)?;
            let bup = self.ensure_upper(bp, bpn)?;
            let bu = self.up_child(&bup, bn)?;
            // a directory moving onto a name of a lower layer must not merge with it
            let hide_a = au.inode.is_dir() && self.lower_has(&bup, bn)?;
            let hide_b = bu.inode.is_dir() && self.lower_has(&aup, an)?;
            self.layers[0]
                .write(|w| {
                    unchanged(w, aup.ino, an, Some(&au))?;
                    unchanged(w, bup.ino, bn, Some(&bu))?;
                    for (hide, ino) in [(hide_a, au.ino), (hide_b, bu.ino)] {
                        if hide && let Some(mut i) = w.inode(ino)? {
                            i.opaque = true;
                            w.put_inode(ino, &i)?;
                        }
                    }
                    w.set_dirent(aup.ino, an, bu.ino)?;
                    w.set_dirent(bup.ino, bn, au.ino)?;
                    touch(w, aup.ino, true)?;
                    if bup.ino != aup.ino {
                        touch(w, bup.ino, true)?;
                    }
                    touch(w, au.ino, false)?;
                    touch(w, bu.ino, false)
                })
                .map_err(ioe)
        })
    }

    /// Hard link: `target` (non-dir) gets a new name `dn` in `dp`.
    pub fn link(&self, target: &[Vec<u8>], dp: &[Vec<u8>], dn: &[u8]) -> Res<()> {
        let (tp, tn) = target.split_at(target.len().saturating_sub(1));
        let (s, d) = (
            self.mount_of(target).map(|m| m.0.at.clone()),
            self.host_target(dp, dn)?,
        );
        match (s, d) {
            (Some(ms), Some((d, md))) if ms == md => {
                let src = self.host_target(tp, &tn.concat())?.ok_or(EPERM)?.0;
                return hostfs::link(&src, &d);
            }
            (None, None) => {}
            _ => return Err(EXDEV),
        }
        match (self.vol_of(target), self.vol_target(dp, dn)?) {
            (Some((kt, v, t)), Some((kd, _, dp))) if kt == kd => return v.ov.link(t, dp, dn),
            (None, None) => {}
            _ => return Err(EXDEV),
        }
        self.optimistic(|| {
            let t = self.walk(target)?;
            if t.inode.is_dir() {
                return Err(EPERM);
            }
            if self.lookup(&self.walk(dp)?, dn)?.is_some() {
                return Err(EEXIST);
            }
            let t = self.copy_up_meta(target)?;
            self.link_ino(t.ino, dp, dn, RETRY)
        })
    }

    /// linkat of an open file (AT_EMPTY_PATH, /proc/self/fd/N). An upper one is found by
    /// its inode: it may have been renamed, or have no name at all (O_TMPFILE).
    pub fn link_open(&self, n: &Node, comps: &[Vec<u8>], dp: &[Vec<u8>], dn: &[u8]) -> Res<()> {
        if let Some((k, v)) = self.vol_node(n) {
            let rest = comps.get(v.at.len()..).unwrap_or(&[]);
            return match self.vol_target(dp, dn)? {
                Some((kd, _, dp)) if kd == k => v.ov.link_open(&untag(n), rest, dp, dn),
                _ => Err(EXDEV),
            };
        }
        if n.layer != 0 {
            return self.link(comps, dp, dn);
        }
        if self.host_target(dp, dn)?.is_some() || self.vol_target(dp, dn)?.is_some() {
            return Err(EXDEV);
        }
        self.optimistic(|| {
            if self.lookup(&self.walk(dp)?, dn)?.is_some() {
                return Err(EEXIST);
            }
            self.link_ino(n.ino, dp, dn, ENOENT)
        })
    }

    /// Gives upper inode `ino` the name `dn` in `dp`; `gone` if it was removed meanwhile.
    fn link_ino(&self, ino: u64, dp: &[Vec<u8>], dn: &[u8], gone: i32) -> Res<()> {
        let dup = self.copy_up_meta(dp)?;
        let in_lower = self.lower_has(&dup, dn)?;
        self.layers[0]
            .write(|w| {
                match w.lookup(dup.ino, dn)? {
                    Some(WHITEOUT) => {}
                    Some(_) => return fail(EEXIST),
                    None if in_lower => return fail(EEXIST),
                    None => {}
                }
                let Some(mut i) = w.inode(ino)? else {
                    return fail(gone);
                };
                if i.is_dir() {
                    return fail(EPERM);
                }
                // a file that lost its last name gets no new one
                if i.nlink == 0 {
                    if !i.opaque {
                        return fail(ENOENT);
                    }
                    i.opaque = false;
                }
                touch(w, dup.ino, true)?;
                i.nlink += 1;
                (i.ctime, i.ctime_nsec) = now();
                w.put_inode(ino, &i)?;
                w.set_dirent(dup.ino, dn, ino)
            })
            .map_err(ioe)
    }

    /// chmod/chown/utimens: metadata-only copy-up, then a read-modify-write of the
    /// record inside one transaction (concurrent chmod + chown both land).
    pub fn set_meta(&self, comps: &[Vec<u8>], f: impl FnOnce(&mut Inode)) -> Res<Node> {
        if let Some((m, rest)) = self.mount_of(comps) {
            return if m.ro {
                Err(EROFS)
            } else {
                hostfs::set_meta(&hostfs::path(m, rest)?, f)
            };
        }
        if let Some((k, v, rest)) = self.vol_of(comps) {
            return if v.ro {
                Err(EROFS)
            } else {
                Ok(Vol::tag(k, v.ov.set_meta(rest, f)?))
            };
        }
        let n = self.copy_up_meta(comps)?;
        let i = self.set_upper(n.ino, f)?;
        Ok(Node { inode: i, ..n })
    }

    /// `set_meta` for an open object (found at `comps`): an upper one by inode number,
    /// so that it survives a rename.
    pub fn set_meta_node(
        &self,
        comps: &[Vec<u8>],
        n: &Node,
        f: impl FnOnce(&mut Inode),
    ) -> Res<()> {
        if n.layer != HOST {
            if let Some((_, v)) = self.vol_node(n) {
                let rest = comps.get(v.at.len()..).unwrap_or(&[]);
                return if v.ro {
                    Err(EROFS)
                } else {
                    v.ov.set_meta_node(rest, &untag(n), f)
                };
            }
            if n.layer == 0 {
                return self.set_upper(n.ino, f).map(drop);
            }
        }
        self.set_meta(comps, f).map(drop)
    }

    /// The object `n` (found at `comps`) as it is now: by inode number for upper objects,
    /// else by path. None: it was unlinked.
    pub fn refresh(&self, comps: &[Vec<u8>], n: &Node) -> Option<Node> {
        if n.layer != HOST {
            if let Some((k, v)) = self.vol_node(n) {
                let rest = comps.get(v.at.len()..).unwrap_or(&[]);
                return v.ov.refresh(rest, &untag(n)).map(|n| Vol::tag(k, n));
            }
            if n.layer == 0 {
                return match self.layers[0].inode(n.ino) {
                    Ok(Some(inode)) => Some(Node { inode, ..n.clone() }),
                    Ok(None) => None,
                    Err(_) => Some(n.clone()),
                };
            }
        }
        match self.walk(comps) {
            Ok(w) => (n.layer == HOST || w.st_ino() == n.st_ino()).then_some(w),
            Err(ENOENT) => None,
            Err(_) => Some(n.clone()),
        }
    }

    fn set_upper(&self, ino: u64, f: impl FnOnce(&mut Inode)) -> Res<Inode> {
        let read = self.atimes.lock().unwrap().remove(&ino);
        self.layers[0]
            .write(|w| {
                let Some(mut i) = w.inode(ino)? else {
                    return fail(ENOENT);
                };
                // An upper data file's mtime lives on the host file (see `size_times`).
                let host = (i.data == Data::Upper).then(|| self.upper_file(ino));
                if let Some(p) = &host
                    && let Ok(t) = std::fs::metadata(p).and_then(|m| m.modified())
                {
                    (i.mtime, i.mtime_nsec) = unix_time(t);
                }
                if let Some(t) = read.filter(|t| *t >= (i.ctime, i.ctime_nsec)) {
                    (i.atime, i.atime_nsec) = t;
                }
                let before = (i.mtime, i.mtime_nsec);
                f(&mut i);
                (i.ctime, i.ctime_nsec) = now();
                if let Some(p) = &host
                    && before != (i.mtime, i.mtime_nsec)
                {
                    let f = std::fs::File::options().write(true).open(p)?;
                    f.set_modified(sys_time(i.mtime, i.mtime_nsec))?;
                }
                w.put_inode(ino, &i)?;
                Ok(i)
            })
            .map_err(ioe)
    }
}

/// Does any process have a handle on `p`? An open that shares nothing tells.
fn held_open(p: &std::path::Path) -> bool {
    use std::os::windows::fs::OpenOptionsExt;
    const SHARING_VIOLATION: i32 = 32;
    let alone = std::fs::File::options().read(true).share_mode(0).open(p);
    alone.is_err_and(|e| e.raw_os_error() == Some(SHARING_VIOLATION))
}

/// Inside a write: sets the ctime of upper inode `ino` (and its mtime too when
/// `entries`: a directory whose entries changed) to now; RETRY if it is gone.
fn touch(w: &mut crate::layer::Writer, ino: u64, entries: bool) -> io::Result<()> {
    let Some(mut i) = w.inode(ino)? else {
        return fail(RETRY);
    };
    let t = now();
    (i.ctime, i.ctime_nsec) = t;
    if entries {
        (i.mtime, i.mtime_nsec) = t;
    }
    w.put_inode(ino, &i)
}

pub(crate) fn now() -> (i64, u32) {
    unix_time(SystemTime::now())
}

/// SystemTime -> (seconds, nanoseconds) since the Unix epoch, nsec always positive.
pub fn unix_time(t: SystemTime) -> (i64, u32) {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => (d.as_secs() as i64, d.subsec_nanos()),
        Err(e) => {
            let d = e.duration();
            match d.subsec_nanos() {
                0 => (-(d.as_secs() as i64), 0),
                ns => (-(d.as_secs() as i64) - 1, 1_000_000_000 - ns),
            }
        }
    }
}

pub(crate) fn sys_time(s: i64, ns: u32) -> SystemTime {
    let ns = Duration::from_nanos(ns.min(999_999_999) as u64);
    match u64::try_from(s) {
        Ok(s) => UNIX_EPOCH + Duration::from_secs(s) + ns,
        Err(_) => UNIX_EPOCH - Duration::from_secs(s.unsigned_abs()) + ns,
    }
}

/// Carries an errno out of a `Layer::write` closure (aborting the transaction).
#[derive(Debug)]
struct Errno(i32);

impl std::fmt::Display for Errno {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "errno {}", self.0)
    }
}

impl std::error::Error for Errno {}

fn fail<T>(e: i32) -> io::Result<T> {
    Err(io::Error::other(Errno(e)))
}

/// Internal errno: the state a mutation was planned on changed; `optimistic` re-runs it.
const RETRY: i32 = -1;

/// Inside a write: fails with RETRY unless upper entry `dir/name` still matches the
/// pre-flight lookup `n` (lower layers are immutable, so this re-validates the name)
/// and directory `dir` still exists.
fn unchanged(w: &crate::layer::Writer, dir: u64, name: &[u8], n: Option<&Node>) -> io::Result<()> {
    let same = w.inode(dir)?.is_some()
        && match (w.lookup(dir, name)?, n) {
            (Some(i), Some(n)) => i != WHITEOUT && n.layer == 0 && n.ino == i,
            (None, Some(n)) => n.layer != 0,
            (Some(i), None) => i == WHITEOUT,
            (None, None) => true,
        };
    if same { Ok(()) } else { fail(RETRY) }
}

pub fn split(p: &[u8]) -> impl Iterator<Item = Vec<u8>> + '_ {
    p.split(|&b| b == b'/')
        .filter(|c| !c.is_empty())
        .map(|c| c.to_vec())
}

/// d_type for getdents64.
pub fn dtype(mode: u32) -> u8 {
    ((mode & S_IFMT) >> 12) as u8
}
