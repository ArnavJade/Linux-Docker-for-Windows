//! Host bind mounts (`docker run -v HOST:GUEST[:ro]`): a host directory (or one file)
//! appears at a guest path. Objects under a mount are overlay `Node`s with
//! `layer == HOST` whose `inode.data` is `Inline(host path)`; the overlay dispatches
//! every operation on such a node or path here. Known differences from Linux
//! (shortcuts): NTFS is case-insensitive (and case-preserving); names Windows cannot
//! store (`< > : " | ? * \`, control chars, trailing dot/space) are ENOENT on lookup
//! and EINVAL on create; every object is owned by root with mode 0777 (0555 when
//! the read-only attribute is set) like Docker Desktop's bind mounts, so a `--user`
//! container can write its volumes under the DAC checks (perm.rs); shortcut: no per-file exec bit, map it from the
//! extension if a program needs 0644 files); symlinks are followed and cannot be
//! created (EPERM); st_ino is a hash of the path; chown is ignored; chmod only maps
//! "no write bits" to the read-only attribute.
//! A sandboxed container cannot reach the host's files: each operation here then goes to
//! the supervisor (broker.rs), where `serve` checks it against the mounts and does it.
use crate::broker::{self, Msg};
use crate::inode::{Data, Inode};
use crate::overlay::{Comps, Node, Res, io_errno, sys_time, unix_time};
use crate::sandbox;
use crate::sparse;
use engine_abi::errno::*;
use engine_abi::flags::*;
use std::fs::Metadata;
use std::hash::{Hash, Hasher};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

/// `Node::layer` of objects living on the host.
pub const HOST: usize = usize::MAX;

#[derive(Clone, Debug)]
pub struct HostMount {
    pub at: Comps,
    /// Canonical (`\\?\`) host directory or file.
    pub host: PathBuf,
    pub ro: bool,
}

/// A parsed `-v` argument.
#[derive(Debug, PartialEq, Eq)]
pub struct Volume {
    pub host: PathBuf,
    pub guest: Comps,
    pub ro: bool,
}

/// Parses `HOST:GUEST[:ro|:rw]`; HOST is an absolute Windows path (drive letters
/// contain a colon), GUEST an absolute Linux path other than `/`.
pub fn parse_volume(s: &str) -> Result<Volume, String> {
    let bad = |m: &str| format!("invalid volume '{s}': {m}");
    let (rest, ro) = match s.rsplit_once(':') {
        Some((r, "ro")) => (r, true),
        Some((r, "rw")) => (r, false),
        _ => (s, false),
    };
    let (host, guest) = rest
        .rsplit_once(':')
        .ok_or_else(|| bad("expected HOST:GUEST"))?;
    let b = host.as_bytes();
    let abs = (b.len() >= 3
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && matches!(b[2], b'\\' | b'/'))
        || host.starts_with("\\\\");
    if !abs {
        return Err(bad("host path must be absolute (e.g. C:\\data)"));
    }
    if !guest.starts_with('/') {
        return Err(bad("container path must be absolute"));
    }
    let mut comps = Comps::new();
    for c in guest.split('/').filter(|c| !c.is_empty() && *c != ".") {
        if c == ".." {
            return Err(bad("container path must not contain '..'"));
        }
        comps.push(c.as_bytes().to_vec());
    }
    if comps.is_empty() {
        return Err(bad("cannot mount over '/'"));
    }
    Ok(Volume {
        host: PathBuf::from(host),
        guest: comps,
        ro,
    })
}

/// Host path of `rest` (components below the mount root), validating each name.
pub fn path(m: &HostMount, rest: &[Vec<u8>]) -> Res<PathBuf> {
    let mut p = m.host.clone();
    for c in rest {
        p.push(name_ok(c).ok_or(EINVAL)?);
    }
    Ok(p)
}

fn name_ok(c: &[u8]) -> Option<&str> {
    let s = std::str::from_utf8(c).ok()?;
    let bad = s.is_empty()
        || s.ends_with('.')
        || s.ends_with(' ')
        || s.chars().any(|ch| ch < ' ' || "<>:\"|?*\\".contains(ch));
    (!bad).then_some(s)
}

fn host_path(n: &Node) -> Res<PathBuf> {
    match &n.inode.data {
        Data::Inline(p) => Ok(PathBuf::from(String::from_utf8_lossy(p).into_owned())),
        _ => Err(EIO),
    }
}

fn bytes(p: &Path) -> Vec<u8> {
    p.to_string_lossy().into_owned().into_bytes()
}

/// Asks the supervisor for operation `op`; the nodes in its answer.
fn ask(op: &str, args: Vec<Vec<u8>>) -> Res<Vec<Node>> {
    let mut m = vec![op.as_bytes().to_vec()];
    m.extend(args);
    let r = broker::call(&m)?;
    r.iter().map(|b| from_wire(b)).collect()
}

fn ask1(op: &str, args: Vec<Vec<u8>>) -> Res<Node> {
    ask(op, args)?.pop().ok_or(ENOENT)
}

/// A node on the wire: st_ino, holes, then the inode (its data is the host path).
fn to_wire(n: &Node) -> Vec<u8> {
    let numbers = [n.ino, n.inode.holes].map(u64::to_le_bytes);
    [numbers.as_flattened(), &n.inode.encode()].concat()
}

fn from_wire(b: &[u8]) -> Res<Node> {
    let (ino, b) = b.split_first_chunk().ok_or(EIO)?;
    let (holes, inode) = b.split_first_chunk().ok_or(EIO)?;
    Ok(Node {
        layer: HOST,
        ino: u64::from_le_bytes(*ino),
        inode: Inode {
            holes: u64::from_le_bytes(*holes),
            ..Inode::decode(inode).ok_or(EIO)?
        },
        dirs: Vec::new(),
    })
}

/// The supervisor's side: runs request `m` if it stays inside `mounts`.
pub fn serve(mounts: &[HostMount], m: &[Vec<u8>]) -> Res<Msg> {
    let path = |i: usize, change: bool| -> Res<PathBuf> {
        let s = std::str::from_utf8(m.get(i).ok_or(EINVAL)?).map_err(|_| EINVAL)?;
        inside(mounts, Path::new(s), change)
    };
    let inode = |i: usize| m.get(i).and_then(|b| Inode::decode(b)).ok_or(EINVAL);
    let flag = |i: usize| m.get(i).is_some_and(|b| b[..] == [1]);
    let nodes = match &m[0][..] {
        b"stat" => stat(&path(1, false)?)?.into_iter().collect(),
        b"readdir" => {
            let l = readdir_path(&path(1, false)?)?;
            l.into_iter().map(|(_, n)| n).collect()
        }
        b"create" => vec![create(&path(1, true)?, &inode(2)?)?],
        b"remove" => {
            remove(&path(1, true)?, flag(2))?;
            Vec::new()
        }
        b"rename" => {
            rename(&path(1, true)?, &path(2, true)?, flag(3))?;
            Vec::new()
        }
        b"link" => {
            link(&path(1, true)?, &path(2, true)?)?;
            Vec::new()
        }
        b"set_meta" => {
            // the mount's root may be touched, but not replaced or removed
            let p = path(1, false)?;
            writable(mounts, &p)?;
            vec![apply_meta(&p, &inode(2)?, &inode(3)?)?]
        }
        _ => return Err(EINVAL),
    };
    Ok(nodes.iter().map(to_wire).collect())
}

/// `p` if it is a plain path in one of `mounts`; `change`: it names an entry below the
/// root of a writable one.
fn inside(mounts: &[HostMount], p: &Path, change: bool) -> Res<PathBuf> {
    let (m, rest) = mounts
        .iter()
        .find_map(|m| Some((m, p.strip_prefix(&m.host).ok()?)))
        .ok_or(EACCES)?;
    let mut out = m.host.clone();
    for c in rest.components() {
        let c = c.as_os_str().as_encoded_bytes();
        out.push(name_ok(c).filter(|c| !c.contains('/')).ok_or(EACCES)?);
    }
    if change {
        writable(mounts, &out)?;
        if out == m.host {
            return Err(EBUSY);
        }
    }
    Ok(out)
}

/// EROFS unless a writable mount holds `p` (one directory can be mounted twice).
fn writable(mounts: &[HostMount], p: &Path) -> Res<()> {
    let ok = |m: &HostMount| !m.ro && p.starts_with(&m.host);
    if mounts.iter().any(ok) {
        Ok(())
    } else {
        Err(EROFS)
    }
}

/// Supervisor's side of `open`.
pub fn serve_open(mounts: &[HostMount], p: &[u8], write: bool) -> Res<std::fs::File> {
    let p = std::str::from_utf8(p).map_err(|_| EINVAL)?;
    let p = inside(mounts, Path::new(p), false)?;
    if write {
        writable(mounts, &p)?;
    }
    open(&p, write)
}

/// Opens the bytes of a host file (shared for everything, so unlink-while-open works).
pub fn open(p: &Path, write: bool) -> Res<std::fs::File> {
    if sandbox::active() {
        return broker::open(&bytes(p), write);
    }
    std::fs::OpenOptions::new()
        .read(true)
        .write(write)
        .open(p)
        .map_err(|e| io_errno(&e))
}

/// The overlay node for host object `p` (None if it does not exist).
pub fn stat(p: &Path) -> Res<Option<Node>> {
    if sandbox::active() {
        return Ok(ask("stat", vec![bytes(p)])?.pop());
    }
    match std::fs::metadata(p) {
        Ok(md) => Ok(Some(node(p, &md))),
        Err(e) if matches!(io_errno(&e), ENOENT | ENOTDIR) => Ok(None),
        Err(e) => Err(io_errno(&e)),
    }
}

fn node(p: &Path, md: &Metadata) -> Node {
    let ro = md.permissions().readonly();
    let (mtime, mtime_nsec) = md.modified().map_or((0, 0), unix_time);
    let (atime, atime_nsec) = md.accessed().map_or((mtime, mtime_nsec), unix_time);
    let mut h = std::collections::hash_map::DefaultHasher::new();
    p.to_string_lossy().to_lowercase().hash(&mut h);
    let dir = md.is_dir();
    Node {
        layer: HOST,
        ino: h.finish(),
        inode: Inode {
            mode: if dir { S_IFDIR } else { S_IFREG } | if ro && !dir { 0o555 } else { 0o777 },
            size: md.len(),
            holes: if dir {
                0
            } else {
                sparse::holes(md, || std::fs::File::open(p))
            },
            mtime,
            mtime_nsec,
            atime,
            atime_nsec,
            ctime: mtime,
            ctime_nsec: mtime_nsec,
            nlink: if dir { 2 } else { 1 },
            data: Data::Inline(p.to_string_lossy().into_owned().into_bytes()),
            ..Default::default()
        },
        dirs: Vec::new(),
    }
}

pub fn root(m: &HostMount) -> Res<Node> {
    stat(&m.host)?.ok_or(ENOENT)
}

pub fn lookup(dir: &Node, name: &[u8]) -> Res<Option<Node>> {
    let Some(name) = name_ok(name) else {
        return Ok(None);
    };
    stat(&host_path(dir)?.join(name))
}

pub fn readdir(dir: &Node) -> Res<Vec<(Vec<u8>, Node)>> {
    let p = host_path(dir)?;
    if !sandbox::active() {
        return readdir_path(&p);
    }
    let nodes = ask("readdir", vec![bytes(&p)])?;
    let named = |n: Node| {
        let name = host_path(&n)?.file_name().ok_or(EIO)?.to_owned();
        Ok((name.into_string().map_err(|_| EIO)?.into_bytes(), n))
    };
    nodes.into_iter().map(named).collect()
}

fn readdir_path(dir: &Path) -> Res<Vec<(Vec<u8>, Node)>> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).map_err(|e| io_errno(&e))? {
        let e = e.map_err(|e| io_errno(&e))?;
        let Ok(name) = e.file_name().into_string() else {
            continue; // unpaired surrogates have no UTF-8 name
        };
        if let Some(n) = stat(&e.path())? {
            out.push((name.into_bytes(), n));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// Current size, holes and [atime, mtime, ctime] (always read from the host: any process
/// writes).
pub fn measure(n: &Node) -> (u64, u64, [(i64, u32); 3]) {
    let n = host_path(n)
        .ok()
        .and_then(|p| stat(&p).ok().flatten())
        .unwrap_or_else(|| n.clone());
    let i = &n.inode;
    (
        i.size,
        i.holes,
        [
            (i.atime, i.atime_nsec),
            (i.mtime, i.mtime_nsec),
            (i.ctime, i.ctime_nsec),
        ],
    )
}

pub fn create(p: &Path, inode: &Inode) -> Res<Node> {
    if sandbox::active() {
        return ask1("create", vec![bytes(p), inode.encode()]);
    }
    let r = match inode.kind() {
        S_IFREG => std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(p)
            .map(drop),
        S_IFDIR => std::fs::create_dir(p),
        _ => return Err(EPERM), // shortcut: no symlinks/FIFOs/sockets on the host, when needed use WSL-style reparse tags
    };
    r.map_err(|e| io_errno(&e))?;
    stat(p)?.ok_or(ENOENT)
}

pub fn remove(p: &Path, dir: bool) -> Res<()> {
    if sandbox::active() {
        return ask("remove", vec![bytes(p), vec![dir as u8]]).map(drop);
    }
    let md = std::fs::metadata(p).map_err(|e| io_errno(&e))?;
    match (dir, md.is_dir()) {
        (true, false) => return Err(ENOTDIR),
        (false, true) => return Err(EISDIR),
        _ => {}
    }
    // std deletes with POSIX semantics: the name goes at once even if the file is open
    let r = if dir {
        std::fs::remove_dir(p)
    } else {
        std::fs::remove_file(p)
    };
    r.map_err(|e| io_errno(&e))
}

pub fn rename(src: &Path, dst: &Path, noreplace: bool) -> Res<()> {
    if sandbox::active() {
        let args = vec![bytes(src), bytes(dst), vec![noreplace as u8]];
        return ask("rename", args).map(drop);
    }
    let s = std::fs::metadata(src).map_err(|e| io_errno(&e))?;
    if let Ok(d) = std::fs::metadata(dst) {
        if noreplace {
            return Err(EEXIST);
        }
        match (s.is_dir(), d.is_dir()) {
            (true, false) => return Err(ENOTDIR),
            (false, true) => return Err(EISDIR),
            _ => {}
        }
    }
    // std renames with FILE_RENAME_POSIX_SEMANTICS | REPLACE_IF_EXISTS
    std::fs::rename(src, dst).map_err(|e| io_errno(&e))
}

pub fn link(src: &Path, dst: &Path) -> Res<()> {
    if sandbox::active() {
        return ask("link", vec![bytes(src), bytes(dst)]).map(drop);
    }
    std::fs::hard_link(src, dst).map_err(|e| io_errno(&e))
}

/// chmod/utimens/chown: only mtime/atime and "no write bits" reach the host.
pub fn set_meta(p: &Path, f: impl FnOnce(&mut Inode)) -> Res<Node> {
    let n = stat(p)?.ok_or(ENOENT)?;
    let mut i = n.inode.clone();
    f(&mut i);
    if sandbox::active() {
        return ask1("set_meta", vec![bytes(p), n.inode.encode(), i.encode()]);
    }
    apply_meta(p, &n.inode, &i)
}

/// Brings the host object from `o` to `w`.
fn apply_meta(p: &Path, o: &Inode, w: &Inode) -> Res<Node> {
    if (o.mtime, o.mtime_nsec, o.atime, o.atime_nsec)
        != (w.mtime, w.mtime_nsec, w.atime, w.atime_nsec)
    {
        // FILE_WRITE_ATTRIBUTES, FILE_FLAG_BACKUP_SEMANTICS (directories)
        let h = std::fs::OpenOptions::new()
            .access_mode(0x100)
            .custom_flags(0x0200_0000)
            .open(p)
            .map_err(|e| io_errno(&e))?;
        let t = std::fs::FileTimes::new()
            .set_modified(sys_time(w.mtime, w.mtime_nsec))
            .set_accessed(sys_time(w.atime, w.atime_nsec));
        h.set_times(t).map_err(|e| io_errno(&e))?;
    }
    let (ro_old, ro_new) = (o.mode & 0o222 == 0, w.mode & 0o222 == 0);
    if !o.is_dir() && ro_old != ro_new {
        let mut perm = std::fs::metadata(p)
            .map_err(|e| io_errno(&e))?
            .permissions();
        perm.set_readonly(ro_new);
        std::fs::set_permissions(p, perm).map_err(|e| io_errno(&e))?;
    }
    stat(p)?.ok_or(ENOENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Result<(String, String, bool), String> {
        parse_volume(s).map(|v| {
            let g: Vec<_> = v
                .guest
                .iter()
                .map(|c| String::from_utf8_lossy(c).into_owned())
                .collect();
            (v.host.to_string_lossy().into_owned(), g.join("/"), v.ro)
        })
    }

    #[test]
    fn parse() {
        assert_eq!(
            v(r"C:\data:/data"),
            Ok((r"C:\data".into(), "data".into(), false))
        );
        assert_eq!(
            v(r"C:\data:/a/b/:ro"),
            Ok((r"C:\data".into(), "a/b".into(), true))
        );
        assert_eq!(
            v("D:/x y:/mnt:rw"),
            Ok(("D:/x y".into(), "mnt".into(), false))
        );
        assert_eq!(
            v(r"\\srv\share:/s:ro"),
            Ok((r"\\srv\share".into(), "s".into(), true))
        );
        for bad in [
            r"C:\data",
            r"C:\data:data",
            r"data:/x",
            "/data:/x",
            r"C:\d:/",
            r"C:\d:/a/../b",
            "x",
            "",
        ] {
            assert!(v(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn requests_stay_inside_the_mounts() {
        let m = |host: &str, ro| HostMount {
            at: vec![b"x".to_vec()],
            host: host.into(),
            ro,
        };
        let ms = [m(r"\\?\C:\rw", false), m(r"\\?\C:\ro", true)];
        let ok = |p: &str, change| inside(&ms, Path::new(p), change).map(drop);
        assert_eq!(ok(r"\\?\C:\rw\a\b", true), Ok(()));
        assert_eq!(ok(r"\\?\C:\ro\a", false), Ok(()));
        assert_eq!(ok(r"\\?\C:\ro\a", true), Err(EROFS));
        assert_eq!(ok(r"\\?\C:\rw", false), Ok(()));
        assert_eq!(ok(r"\\?\C:\rw", true), Err(EBUSY));
        for bad in [
            r"\\?\C:\rw\..\x",
            r"\\?\C:\rw\a\..\..\x",
            r"\\?\C:\rw/../x",
            r"\\?\C:\rwx",
            r"\\?\C:\",
            r"C:\rw\a",
            r"\\?\C:\rw\a:stream",
            r"\\?\C:\rw\a/../../x",
            "",
        ] {
            assert_eq!(ok(bad, false), Err(EACCES), "{bad}");
        }
        assert_eq!(serve(&ms, &[b"format".to_vec()]), Err(EINVAL));
        assert_eq!(serve(&ms, &[b"stat".to_vec()]), Err(EINVAL));
    }

    #[test]
    fn names() {
        for ok in ["a", "a b", ".hidden", "é"] {
            assert!(name_ok(ok.as_bytes()).is_some(), "{ok}");
        }
        for bad in ["a:b", "a.", "a ", "a*", "a\\b", "", "a\x01"] {
            assert!(name_ok(bad.as_bytes()).is_none(), "{bad}");
        }
        assert!(name_ok(b"\xff").is_none());
    }
}
