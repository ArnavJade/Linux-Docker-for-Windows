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
use crate::inode::{Data, Inode};
use crate::overlay::{Comps, Node, Res, io_errno, sys_time, unix_time};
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

/// The overlay node for host object `p` (None if it does not exist).
pub fn stat(p: &Path) -> Res<Option<Node>> {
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
    let mut out = Vec::new();
    for e in std::fs::read_dir(host_path(dir)?).map_err(|e| io_errno(&e))? {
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

/// Current size and [atime, mtime, ctime] (always read from the host: any process writes).
pub fn size_times(n: &Node) -> (u64, [(i64, u32); 3]) {
    let n = host_path(n)
        .ok()
        .and_then(|p| stat(&p).ok().flatten())
        .unwrap_or_else(|| n.clone());
    let i = &n.inode;
    (
        i.size,
        [
            (i.atime, i.atime_nsec),
            (i.mtime, i.mtime_nsec),
            (i.ctime, i.ctime_nsec),
        ],
    )
}

pub fn create(p: &Path, inode: &Inode) -> Res<Node> {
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
    std::fs::hard_link(src, dst).map_err(|e| io_errno(&e))
}

/// chmod/utimens/chown: only mtime/atime and "no write bits" reach the host.
pub fn set_meta(p: &Path, f: impl FnOnce(&mut Inode)) -> Res<Node> {
    let n = stat(p)?.ok_or(ENOENT)?;
    let mut i = n.inode.clone();
    f(&mut i);
    let (o, w) = (&n.inode, &i);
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
