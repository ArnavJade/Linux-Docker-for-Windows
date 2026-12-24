//! `docker cp`: a container's files as a tar stream, and back. It runs inside the
//! container's sandbox, on the file system the container itself sees (volumes and bind
//! mounts too), so the image needs no `tar`.
use crate::inode::{Data, Inode};
use crate::overlay::{Comps, Node, Overlay, Resolved, split};
use crate::pack::entry;
use engine_abi::errno::*;
use engine_abi::flags::*;
use std::collections::{HashMap, HashSet};
use std::io::{self, Read, Write};
use tar::EntryType as E;

/// Exit codes of the helper that the daemon turns into HTTP statuses.
pub const NOT_FOUND: i32 = 2;
pub const READ_ONLY: i32 = 3;

/// What failed: an errno, or an archive that cannot be unpacked.
#[derive(Debug)]
pub enum Fail {
    Errno(i32),
    Other(String),
}

impl From<i32> for Fail {
    fn from(e: i32) -> Fail {
        Fail::Errno(e)
    }
}

impl From<io::Error> for Fail {
    fn from(e: io::Error) -> Fail {
        Fail::Other(e.to_string())
    }
}

impl Fail {
    pub fn code(&self) -> i32 {
        match self {
            Fail::Errno(ENOENT | ENOTDIR | ELOOP) => NOT_FOUND,
            Fail::Errno(EROFS) => READ_ONLY,
            _ => 1,
        }
    }
}

impl std::fmt::Display for Fail {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Fail::Errno(e) => write!(f, "errno {e}"),
            Fail::Other(m) => f.write_str(m),
        }
    }
}

fn absolute(comps: &[Vec<u8>]) -> Vec<u8> {
    [b"/".as_slice(), &comps.join(&b'/')].concat()
}

/// The object at `path`. Symlinks on the way are followed inside the container, a last one
/// only with `follow` or a trailing slash.
fn find(ov: &Overlay, path: &[u8], follow: bool) -> Result<Option<(Comps, Node)>, Fail> {
    match ov.resolve(&[], path, follow, &|_| false)? {
        Resolved::Found { comps, node } => Ok(Some((comps, node))),
        _ => Ok(None),
    }
}

/// What `X-Docker-Container-Path-Stat` says of an object.
pub struct Stat {
    /// The last component of the path as asked for.
    pub name: Vec<u8>,
    pub size: u64,
    /// st_mode
    pub mode: u32,
    pub mtime: i64,
    /// Of a symlink.
    pub link: Vec<u8>,
}

/// An object found for reading.
pub struct Source {
    pub stat: Stat,
    comps: Comps,
    node: Node,
    /// `path/.` (or `/`): the archive holds what is in the directory, not the directory.
    contents: bool,
}

pub fn source(ov: &Overlay, path: &str) -> Result<Source, Fail> {
    let p = path.as_bytes();
    let (comps, node) = find(ov, &absolute(&split(p).collect::<Vec<_>>()), false)?.ok_or(ENOENT)?;
    // "file/" names nothing
    if path.ends_with('/') && !node.inode.is_dir() && !node.inode.is_symlink() {
        return Err(Fail::Errno(ENOTDIR));
    }
    let name = split(p).filter(|c| c != b".").last();
    let (size, [_, mtime, _]) = ov.size_times(&node);
    let link = match node.inode.is_symlink() {
        true => ov.read_link(&node)?,
        false => Vec::new(),
    };
    Ok(Source {
        stat: Stat {
            name: name.unwrap_or_else(|| b"/".to_vec()),
            size,
            mode: node.inode.mode,
            mtime: mtime.0,
            link,
        },
        contents: comps.is_empty() || path.ends_with("/."),
        comps,
        node,
    })
}

/// The bytes of a regular file.
fn data(ov: &Overlay, n: &Node) -> Result<Box<dyn Read>, Fail> {
    if let Data::Inline(_) = n.inode.data {
        return Ok(Box::new(io::Cursor::new(ov.read_data(n)?)));
    }
    let Some(body) = ov.open_body(n, false)? else {
        return Ok(Box::new(io::empty()));
    };
    Ok(match body.small(<[u8]>::to_vec)? {
        Some(b) => Box::new(io::Cursor::new(b)),
        None => Box::new(body.file()?.try_clone()?),
    })
}

/// Writes `src` (and all below it) as a tar, its names relative to the parent directory.
pub fn write_tar(ov: &Overlay, src: Source, out: impl Write) -> Result<(), Fail> {
    let mounted: HashSet<Comps> = ov.mounted().into_iter().map(|m| m.at).collect();
    let mut b = tar::Builder::new(out);
    let mut links: HashMap<u64, Vec<u8>> = HashMap::new(); // hard links
    let top = match src.comps.last() {
        Some(c) if !src.contents => c.clone(),
        _ => b".".to_vec(),
    };
    let mut todo = vec![(top, src.comps, src.node)];
    while let Some((path, comps, n)) = todo.pop() {
        let (size, [_, mtime, _]) = ov.size_times(&n);
        let mut i = n.inode.clone();
        // whole seconds, as a plain ustar header has them: no pax record for every file
        (i.size, i.mtime, i.mtime_nsec) = (size, mtime.0, 0);
        let none = &mut io::empty();
        if i.is_dir() {
            let dir = [&path[..], b"/"].concat();
            entry(&mut b, &dir, &i, E::Directory, b"", none)?;
            let mut list = ov.readdir(&n)?;
            list.sort_by(|a, b| b.0.cmp(&a.0));
            for (name, mut c) in list {
                let at = [comps.as_slice(), std::slice::from_ref(&name)].concat();
                if mounted.contains(&at) {
                    c = ov.walk(&at)?;
                }
                todo.push(([&dir[..], &name].concat(), at, c));
            }
            continue;
        }
        if let Some(first) = links.get(&n.st_ino()) {
            entry(&mut b, &path, &i, E::Link, first, none)?;
            continue;
        }
        if i.nlink > 1 {
            links.insert(n.st_ino(), path.clone());
        }
        match i.kind() {
            S_IFREG => {
                // a file that changes its size meanwhile must not spoil the archive
                let d = data(ov, &n)?.take(size).chain(io::repeat(0));
                entry(&mut b, &path, &i, E::Regular, b"", &mut d.take(size))?;
            }
            S_IFLNK => entry(&mut b, &path, &i, E::Symlink, &ov.read_link(&n)?, none)?,
            S_IFCHR => entry(&mut b, &path, &i, E::Char, b"", none)?,
            S_IFBLK => entry(&mut b, &path, &i, E::Block, b"", none)?,
            S_IFIFO => entry(&mut b, &path, &i, E::Fifo, b"", none)?,
            _ => {} // a socket has no place in a tar
        }
    }
    b.into_inner()?.flush()?;
    Ok(())
}

/// The components of a name in an archive, which may not climb out of the destination.
fn inside(raw: &[u8]) -> Result<Comps, Fail> {
    let comps: Comps = split(raw).filter(|c| c != b".").collect();
    if comps.iter().any(|c| c == b"..") {
        let name = String::from_utf8_lossy(raw);
        return Err(Fail::Other(format!("invalid name in the archive: {name}")));
    }
    Ok(comps)
}

/// The directory `dest`/`names`, made where missing.
fn directory(ov: &Overlay, dest: &[Vec<u8>], names: &[Vec<u8>]) -> Result<Comps, Fail> {
    let mut at = dest.to_vec();
    for name in names {
        at.push(name.clone());
        match ov.resolve(&[], &absolute(&at), true, &|_| false)? {
            Resolved::Found { comps, node } if node.inode.is_dir() => at = comps,
            Resolved::Missing { parent, name, .. } => {
                ov.create(&parent, &name, Inode::dir(0o755))?;
                at = parent;
                at.push(name);
            }
            _ => return Err(Fail::Errno(ENOTDIR)),
        }
    }
    Ok(at)
}

/// Unpacks the tar `input` into the directory `path`, as `tar -x` inside the container.
pub fn read_tar(ov: &Overlay, path: &str, input: impl Read) -> Result<(), Fail> {
    let dest = absolute(&split(path.as_bytes()).collect::<Vec<_>>());
    let (dest, node) = find(ov, &dest, true)?.ok_or(ENOENT)?;
    if !node.inode.is_dir() {
        return Err(Fail::Other("extraction point is not a directory".into()));
    }
    let mut ar = tar::Archive::new(input);
    let mut dirs = Vec::new(); // their times are set when they are filled
    for e in ar.entries()? {
        let mut e = e?;
        let mut names = inside(&e.path_bytes())?;
        let Some(name) = names.pop() else {
            continue; // "./", the destination itself
        };
        let parent = directory(ov, &dest, &names)?;
        let at = [parent.as_slice(), std::slice::from_ref(&name)].concat();
        let old = match ov.resolve(&[], &absolute(&at), false, &|_| false)? {
            Resolved::Found { node, .. } => Some(node),
            _ => None,
        };
        let et = e.header().entry_type();
        if let Some(old) = &old {
            match (et.is_dir(), old.inode.is_dir()) {
                (true, true) => {}
                (false, false) => ov.remove(&parent, &name, false)?,
                (dir, _) => {
                    let (a, b) = if dir {
                        ("non-directory", "directory")
                    } else {
                        ("directory", "non-directory")
                    };
                    let name = String::from_utf8_lossy(&e.path_bytes()).into_owned();
                    return Err(Fail::Other(format!(
                        "cannot overwrite {a} \"{name}\" with {b}"
                    )));
                }
            }
        }
        if et == E::Link {
            let to = inside(&e.link_name_bytes().unwrap_or_default())?;
            ov.link(&[dest.as_slice(), &to].concat(), &parent, &name)?;
            continue;
        }
        let h = e.header();
        // some writers leave fields empty
        let (mode, mtime) = (h.mode()? & 0o7777, h.mtime().unwrap_or(0) as i64);
        let (uid, gid) = (h.uid().unwrap_or(0) as u32, h.gid().unwrap_or(0) as u32);
        let (kind, inline) = match et {
            E::Directory => (S_IFDIR, None),
            E::Regular | E::Continuous | E::GNUSparse => (S_IFREG, None),
            E::Symlink => (S_IFLNK, e.link_name_bytes().map(|t| t.into_owned())),
            E::Char => (S_IFCHR, None),
            E::Block => (S_IFBLK, None),
            E::Fifo => (S_IFIFO, None),
            _ => continue,
        };
        // only a device has numbers, others may leave the fields empty
        let device = match kind {
            S_IFCHR | S_IFBLK => (h.device_major()?, h.device_minor()?),
            _ => (None, None),
        };
        let size = e.size();
        let mut inode = Inode {
            mode: kind | if kind == S_IFLNK { 0o777 } else { mode },
            uid,
            gid,
            nlink: if kind == S_IFDIR { 2 } else { 1 },
            ..Default::default()
        };
        let (major, minor) = (device.0.unwrap_or(0) as u64, device.1.unwrap_or(0) as u64);
        inode.rdev =
            (major & 0xfff) << 8 | (major & !0xfff) << 32 | (minor & 0xff) | (minor & !0xff) << 12;
        if let Some(target) = inline {
            inode.size = target.len() as u64;
            inode.data = Data::Inline(target);
        }
        for x in e.pax_extensions()?.into_iter().flatten() {
            let x = x?;
            if let Some(k) = x.key_bytes().strip_prefix(b"SCHILY.xattr.") {
                inode.xattrs.push((k.to_vec(), x.value_bytes().to_vec()));
            }
        }
        let node = match old.filter(|_| kind == S_IFDIR) {
            Some(n) => n,
            None => ov.create(&parent, &name, inode)?,
        };
        if kind == S_IFREG && size > 0 {
            if let Some(q) = ov.quota(&node) {
                q.resize(0, size)?;
            }
            let body = ov.open_body(&node, true)?.ok_or(EIO)?;
            io::copy(&mut e, &mut body.file()?)?;
        }
        // after the data: writing moves the time, and chown would clear set-id bits
        let meta = move |i: &mut Inode| {
            (i.uid, i.gid) = (uid, gid);
            if i.mode & S_IFMT != S_IFLNK {
                i.mode = i.mode & S_IFMT | mode;
            }
            (i.mtime, i.mtime_nsec) = (mtime, 0);
        };
        match kind {
            S_IFDIR => dirs.push((at, meta)),
            _ => drop(ov.set_meta(&at, meta)?),
        }
    }
    for (at, meta) in dirs.into_iter().rev() {
        ov.set_meta(&at, meta)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layer::Layer;
    use crate::store::Store;

    fn tar_of(entries: &[(&str, E, &str, &str)]) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        for (name, et, data, link) in entries {
            let n = Inode {
                mode: 0o640,
                uid: 7,
                size: data.len() as u64,
                mtime: 1000,
                ..Default::default()
            };
            let data = &mut data.as_bytes();
            entry(&mut b, name.as_bytes(), &n, *et, link.as_bytes(), data).unwrap();
        }
        b.into_inner().unwrap()
    }

    fn read(ov: &Overlay, path: &str) -> Vec<(String, u32, String)> {
        let mut out = Vec::new();
        write_tar(ov, source(ov, path).unwrap(), &mut out).unwrap();
        let mut ar = tar::Archive::new(out.as_slice());
        let entries = ar.entries().unwrap().map(|e| {
            let mut e = e.unwrap();
            let name = String::from_utf8_lossy(&e.path_bytes()).into_owned();
            let mut s = String::new();
            e.read_to_string(&mut s).unwrap();
            if let Some(l) = e.link_name_bytes() {
                s = format!("-> {}", String::from_utf8_lossy(&l));
            }
            (name, e.header().uid().unwrap() as u32, s)
        });
        entries.collect()
    }

    #[test]
    fn a_tar_goes_in_and_comes_out() {
        let dir = std::env::temp_dir().join(format!("wl-archive-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(&dir).unwrap();
        let upper = Layer::open_rw(&dir.join("u.redb"), Some(dir.join("u"))).unwrap();
        let ov = Overlay::new(store, upper, Vec::new());
        ov.create(&[], b"dst", Inode::dir(0o755)).unwrap();
        let big = "x".repeat(100_000);
        let input = tar_of(&[
            ("d/", E::Directory, "", ""),
            ("d/sub/f", E::Regular, &big, ""),
            ("d/s", E::Symlink, "", "/dst"),
            ("d/h", E::Link, "", "d/sub/f"),
            // through the link: stays in the container
            ("d/s/through", E::Regular, "t", ""),
        ]);
        read_tar(&ov, "/dst", input.as_slice()).unwrap();
        let s = source(&ov, "/dst/d/sub/f").unwrap().stat;
        assert_eq!(
            (s.name.as_slice(), s.size, s.mtime),
            (b"f".as_slice(), 100_000, 1000)
        );
        assert_eq!(s.mode, S_IFREG | 0o640);
        assert_eq!(source(&ov, "/dst/d/s").unwrap().stat.link, b"/dst");
        assert_eq!(
            read(&ov, "/dst/through"),
            [("through".into(), 7, "t".into())]
        );
        let got = read(&ov, "/dst/d");
        let names: Vec<&str> = got.iter().map(|e| e.0.as_str()).collect();
        assert_eq!(names, ["d/", "d/h", "d/s", "d/sub/", "d/sub/f"]);
        assert_eq!(got[1], ("d/h".into(), 7, big.clone()));
        assert_eq!(got[2].2, "-> /dst");
        assert_eq!(got[4].2, "-> d/h");
        assert_eq!(read(&ov, "/dst/d/sub/.")[0].0, "./");
        assert_eq!(source(&ov, "/nothing").err().unwrap().code(), NOT_FOUND);
        assert_eq!(
            source(&ov, "/dst/through/").err().unwrap().code(),
            NOT_FOUND
        );
        for bad in [
            ("../x", E::Regular, "", ""),
            ("d", E::Regular, "", ""),
            ("through/", E::Directory, "", ""),
            ("h2", E::Link, "", "../../x"),
        ] {
            // the tar crate refuses to write "..": patch it in
            let mut t = tar_of(&[(
                &bad.0.replace("..", "@@"),
                bad.1,
                bad.2,
                &bad.3.replace("..", "@@"),
            )]);
            for i in 0..t.len().saturating_sub(1) {
                if &t[i..i + 2] == b"@@" {
                    t[i..i + 2].copy_from_slice(b"..");
                }
            }
            fix_checksum(&mut t);
            assert!(read_tar(&ov, "/dst", t.as_slice()).is_err(), "{}", bad.0);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn fix_checksum(t: &mut [u8]) {
        let mut h = tar::Header::new_old();
        h.as_mut_bytes().copy_from_slice(&t[..512]);
        h.set_cksum();
        t[..512].copy_from_slice(h.as_bytes());
    }
}
