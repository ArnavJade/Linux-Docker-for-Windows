//! Overlay VFS over [upper, layer_N, ..., layer_0] redb layers.
//! Errors are Linux errno values (positive i32).
use crate::inode::{Data, Inode};
use crate::layer::{Layer, ROOT_INO, WHITEOUT};
use crate::store::Store;
use engine_abi::errno::*;
use engine_abi::flags::*;
use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::path::PathBuf;

pub type Res<T> = Result<T, i32>;
pub type Comps = Vec<Vec<u8>>;

pub fn io_errno(e: &io::Error) -> i32 {
    use io::ErrorKind as K;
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
    /// Stable st_ino across the overlay.
    pub fn st_ino(&self) -> u64 {
        ((self.layer as u64) << 48) ^ self.ino
    }
}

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

pub struct Overlay {
    pub store: Store,
    /// layers[0] is the writable upper layer.
    layers: Vec<Layer>,
}

pub const MAX_SYMLINK_HOPS: u32 = 40;

impl Overlay {
    /// `lower` is ordered top-most first (layer_N .. layer_0).
    pub fn new(store: Store, upper: Layer, lower: Vec<Layer>) -> Overlay {
        let mut layers = vec![upper];
        layers.extend(lower);
        Overlay { store, layers }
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

    fn inode_of(&self, l: usize, ino: u64) -> Res<Inode> {
        self.layers[l].inode(ino).map_err(ioe)?.ok_or(EIO)
    }

    pub fn lookup(&self, dir: &Node, name: &[u8]) -> Res<Option<Node>> {
        for (k, &(l, ino)) in dir.dirs.iter().enumerate() {
            let child = match self.layers[l].lookup(ino, name).map_err(ioe)? {
                None => continue,
                Some(WHITEOUT) => return Ok(None),
                Some(c) => c,
            };
            let inode = self.inode_of(l, child)?;
            let mut dirs = Vec::new();
            if inode.is_dir() {
                dirs.push((l, child));
                if !inode.opaque {
                    for &(l2, ino2) in &dir.dirs[k + 1..] {
                        match self.layers[l2].lookup(ino2, name).map_err(ioe)? {
                            None => continue,
                            Some(WHITEOUT) => break,
                            Some(c2) => {
                                let n2 = self.inode_of(l2, c2)?;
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

    /// Merged, name-sorted directory listing (excluding "." and "..").
    pub fn readdir(&self, dir: &Node) -> Res<Vec<(Vec<u8>, Node)>> {
        if !dir.inode.is_dir() {
            return Err(ENOTDIR);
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
        for c in comps {
            cur = self.lookup(&cur, c)?.ok_or(ENOENT)?;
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
        if path.is_empty() {
            return Err(ENOENT);
        }
        let must_dir = path.ends_with(b"/");
        let follow_last = follow_last || must_dir;
        let mut comps: Comps = Vec::new();
        let mut nodes = vec![self.root()?];
        let mut queue: VecDeque<Vec<u8>> = split(path).collect();
        if path[0] != b'/' {
            let rel = std::mem::take(&mut queue);
            queue.extend(cwd.iter().cloned());
            queue.extend(rel);
        }
        let mut hops = 0;
        while let Some(c) = queue.pop_front() {
            if c == b"." {
                continue;
            }
            if c == b".." {
                if !comps.is_empty() {
                    comps.pop();
                    nodes.pop();
                }
                continue;
            }
            let dir = nodes.last().unwrap();
            if !dir.inode.is_dir() {
                return Err(ENOTDIR);
            }
            let last = queue.is_empty();
            // Mount points need not exist in the overlay (virtual entries under a real dir).
            comps.push(c.clone());
            if is_mount(&comps) {
                return Ok(Resolved::Mount {
                    at: comps,
                    rest: queue.into(),
                });
            }
            comps.pop();
            let Some(n) = self.lookup(dir, &c)? else {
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
                if hops > MAX_SYMLINK_HOPS {
                    return Err(ELOOP);
                }
                let target = self.read_link(&n)?;
                if target.first() == Some(&b'/') {
                    comps.clear();
                    nodes.truncate(1);
                }
                for t in split(&target).collect::<Vec<_>>().into_iter().rev() {
                    queue.push_front(t);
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

    pub fn read_link(&self, n: &Node) -> Res<Vec<u8>> {
        match &n.inode.data {
            Data::Inline(t) if n.inode.is_symlink() => Ok(t.clone()),
            _ => Err(EINVAL),
        }
    }

    /// Host file holding a regular file's bytes (None = empty file).
    pub fn data_path(&self, n: &Node) -> Option<PathBuf> {
        match &n.inode.data {
            Data::Blob(h) => Some(self.store.blob_path(h)),
            Data::Upper => Some(self.upper_file(n.ino)),
            _ => None,
        }
    }

    fn upper_file(&self, ino: u64) -> PathBuf {
        self.layers[0]
            .upper_dir
            .as_ref()
            .expect("upper layer has data dir")
            .join(format!("{ino:016x}"))
    }

    /// Current size (upper files are measured on disk since writes bypass the DB).
    pub fn size_of(&self, n: &Node) -> u64 {
        match n.inode.data {
            Data::Upper => std::fs::metadata(self.upper_file(n.ino))
                .map(|m| m.len())
                .unwrap_or(0),
            _ => n.inode.size,
        }
    }

    /// Ensures the object at `comps` lives in the upper layer; returns its upper node.
    pub fn copy_up(&self, comps: &[Vec<u8>]) -> Res<Node> {
        let mut cur = self.root()?;
        for c in comps {
            let n = self.lookup(&cur, c)?.ok_or(ENOENT)?;
            if n.layer != 0 {
                let mut inode = n.inode.clone();
                let src = self.data_path(&n);
                let upper_parent = cur.ino;
                self.layers[0]
                    .write(|w| {
                        let ino = w.alloc_ino()?;
                        if inode.is_reg() {
                            let dst = self.upper_file(ino);
                            match &src {
                                Some(s) => {
                                    std::fs::copy(s, &dst)?;
                                }
                                None => {
                                    std::fs::File::create(&dst)?;
                                }
                            }
                            inode.data = Data::Upper;
                            inode.nlink = 1;
                        }
                        if inode.is_dir() {
                            inode.opaque = false;
                        }
                        w.put_inode(ino, &inode)?;
                        w.set_dirent(upper_parent, c, ino)
                    })
                    .map_err(ioe)?;
            }
            cur = self.lookup(&cur, c)?.ok_or(EIO)?;
            debug_assert_eq!(cur.layer, 0);
        }
        Ok(cur)
    }

    fn lower_has(&self, parent: &Node, name: &[u8]) -> Res<bool> {
        let lower = Node {
            dirs: parent
                .dirs
                .iter()
                .copied()
                .filter(|&(l, _)| l != 0)
                .collect(),
            ..parent.clone()
        };
        Ok(self.lookup(&lower, name)?.is_some())
    }

    /// Creates a new object `name` in directory `parent`. Regular files get an empty upper data file.
    pub fn create(&self, parent: &[Vec<u8>], name: &[u8], mut inode: Inode) -> Res<Node> {
        let pnode = self.walk(parent)?;
        if self.lookup(&pnode, name)?.is_some() {
            return Err(EEXIST);
        }
        if inode.is_dir() && self.lower_has(&pnode, name)? {
            inode.opaque = true; // re-creating over a whiteout: hide the lower dir's contents
        }
        let up = self.copy_up(parent)?;
        self.layers[0]
            .write(|w| {
                let ino = w.alloc_ino()?;
                if inode.is_reg() {
                    std::fs::File::create(self.upper_file(ino))?;
                    inode.data = Data::Upper;
                }
                w.put_inode(ino, &inode)?;
                w.set_dirent(up.ino, name, ino)
            })
            .map_err(ioe)?;
        self.lookup(&self.walk(parent)?, name)?.ok_or(EIO)
    }

    /// Removes `name` from `parent` (unlink / rmdir semantics checked by `dir`).
    pub fn remove(&self, parent: &[Vec<u8>], name: &[u8], dir: bool) -> Res<()> {
        let pnode = self.walk(parent)?;
        let n = self.lookup(&pnode, name)?.ok_or(ENOENT)?;
        match (dir, n.inode.is_dir()) {
            (true, false) => return Err(ENOTDIR),
            (false, true) => return Err(EISDIR),
            (true, true) if !self.readdir(&n)?.is_empty() => return Err(ENOTEMPTY),
            _ => {}
        }
        let whiteout = self.lower_has(&pnode, name)?;
        let up = self.copy_up(parent)?;
        self.layers[0]
            .write(|w| {
                if n.layer == 0 {
                    w.remove_dirent(up.ino, name)?;
                    self.drop_link(w, n.ino)?;
                }
                if whiteout {
                    w.set_dirent(up.ino, name, WHITEOUT)?;
                }
                Ok(())
            })
            .map_err(ioe)
    }

    /// Decrements nlink of an upper inode, deleting it (and its data/children) at zero.
    fn drop_link(&self, w: &mut crate::layer::Writer, ino: u64) -> io::Result<()> {
        let Some(mut n) = w.inode(ino)? else {
            return Ok(());
        };
        if !n.is_dir() && n.nlink > 1 {
            n.nlink -= 1;
            return w.put_inode(ino, &n);
        }
        if n.is_dir() {
            // Only whiteout tombstones can remain in an empty upper dir.
            for (name, _) in w.list(ino)? {
                w.remove_dirent(ino, &name)?;
            }
        }
        w.remove_inode(ino)?;
        if n.data == Data::Upper {
            // Opened with FILE_SHARE_DELETE, so open FDs keep reading the unlinked data.
            let _ = std::fs::remove_file(self.upper_file(ino));
        }
        Ok(())
    }

    /// rename(2). Directories that have lower-layer parts return EXDEV (like overlayfs
    /// without redirect_dir); callers such as `mv` fall back to copy+delete.
    pub fn rename(
        &self,
        sp: &[Vec<u8>],
        sn: &[u8],
        dp: &[Vec<u8>],
        dn: &[u8],
        noreplace: bool,
    ) -> Res<()> {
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
        if let Some(d) = self.lookup(&dpn, dn)? {
            if noreplace {
                return Err(EEXIST);
            }
            match (src.inode.is_dir(), d.inode.is_dir()) {
                (true, false) => return Err(ENOTDIR),
                (false, true) => return Err(EISDIR),
                _ => {}
            }
            self.remove(dp, dn, d.inode.is_dir())?;
        }
        let mut src_path = sp.to_vec();
        src_path.push(sn.to_vec());
        let s = self.copy_up(&src_path)?;
        let sup = self.copy_up(sp)?;
        let dup = self.copy_up(dp)?;
        let src_whiteout = self.lower_has(&self.walk(sp)?, sn)?;
        let dst_opaque = s.inode.is_dir() && self.lower_has(&self.walk(dp)?, dn)?;
        self.layers[0]
            .write(|w| {
                w.remove_dirent(sup.ino, sn)?;
                if src_whiteout {
                    w.set_dirent(sup.ino, sn, WHITEOUT)?;
                }
                if dst_opaque && let Some(mut i) = w.inode(s.ino)? {
                    i.opaque = true;
                    w.put_inode(s.ino, &i)?;
                }
                w.set_dirent(dup.ino, dn, s.ino)
            })
            .map_err(ioe)
    }

    /// Hard link: `target` (non-dir) gets a new name `dn` in `dp`.
    pub fn link(&self, target: &[Vec<u8>], dp: &[Vec<u8>], dn: &[u8]) -> Res<()> {
        let t = self.walk(target)?;
        if t.inode.is_dir() {
            return Err(EPERM);
        }
        if self.lookup(&self.walk(dp)?, dn)?.is_some() {
            return Err(EEXIST);
        }
        let t = self.copy_up(target)?;
        let dup = self.copy_up(dp)?;
        self.layers[0]
            .write(|w| {
                let mut i = w
                    .inode(t.ino)?
                    .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
                i.nlink += 1;
                w.put_inode(t.ino, &i)?;
                w.set_dirent(dup.ino, dn, t.ino)
            })
            .map_err(ioe)
    }

    /// chmod/chown/utimens: copy-up then edit metadata.
    pub fn set_meta(&self, comps: &[Vec<u8>], f: impl FnOnce(&mut Inode)) -> Res<Node> {
        let n = self.copy_up(comps)?;
        let mut i = n.inode.clone();
        f(&mut i);
        self.layers[0]
            .write(|w| w.put_inode(n.ino, &i))
            .map_err(ioe)?;
        self.walk(comps)
    }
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
