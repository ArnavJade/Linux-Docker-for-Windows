//! setxattr, lsetxattr, fsetxattr (188..=190) and removexattr (197..=199). The values
//! live in the overlay's inode record; get and list are at the end.
//! shortcut: bind mounts keep no xattrs (EOPNOTSUPP).
use crate::guest::{copy, cstr, write};
use crate::perm::{CAP_FOWNER, CAP_FSETID, CAP_SYS_ADMIN, MAY_WRITE, S_ISGID, S_ISVTX};
use crate::sys::ok;
use crate::vfs::{Target, VNode};
use crate::{Flow, Process, R};
use engine_abi::errno::*;
use engine_abi::flags::AT_FDCWD;
use engine_vfs::acl;
use std::sync::Arc;

const XATTR_CREATE: u64 = 1;
const XATTR_REPLACE: u64 = 2;

/// The attribute name at `at`.
pub fn name(m: &engine_cpu::mem::GuestMemory, at: u64) -> R<Vec<u8>> {
    let name = cstr(m, at, 256)?;
    if name.is_empty() || name.len() > 255 {
        return Err(ERANGE);
    }
    Ok(name)
}

/// Attributes of other spaces do not exist; said after the file has been found.
pub fn known(name: &[u8]) -> R<()> {
    let known = [&b"user."[..], b"trusted.", b"security.", b"system."];
    if !known.iter().any(|k| name.starts_with(k)) {
        return Err(EOPNOTSUPP);
    }
    Ok(())
}

/// Sets a POSIX ACL; an empty value takes it away. The flags do not count here.
fn change_acl(
    p: &Process,
    comps: &[Vec<u8>],
    node: &engine_vfs::Node,
    default: bool,
    value: &[u8],
) -> R<Flow> {
    let i = &node.inode;
    let list = acl::parse(value)?;
    if i.is_symlink() {
        return Err(EOPNOTSUPP);
    }
    if default && !i.is_dir() {
        return list.map_or(Ok(Flow::Ret(0)), |_| Err(EACCES));
    }
    p.may_own(i)?;
    let c = p.cred.lock().unwrap();
    let keeps = c.in_group(i.gid) || c.cap(CAP_FSETID);
    drop(c);
    p.vfs.ov.set_meta_node(comps, node, |i| {
        if default {
            acl::set_default(i, list.as_deref());
        } else {
            acl::set_access(i, list.as_deref());
            if !keeps {
                i.mode &= !S_ISGID;
            }
        }
    })?;
    crate::inotify::attrib(comps);
    Ok(Flow::Ret(0))
}

pub fn change(p: &Process, nr: u64, a: [u64; 6]) -> R<Flow> {
    let remove = nr >= 197;
    let flags = if remove { 0 } else { a[4] };
    if flags & !(XATTR_CREATE | XATTR_REPLACE) != 0 {
        return Err(EINVAL);
    }
    let name = name(&p.mem, a[1])?;
    let value = if remove {
        Vec::new()
    } else if a[3] > 65536 {
        return Err(E2BIG);
    } else {
        copy(&p.mem, a[2], a[3] as usize)?
    };
    let variant = nr - if remove { 197 } else { 188 };
    let (comps, node) = crate::sys::xattr_node(p, variant, a[0])?;
    known(&name)?;
    if node.layer == engine_vfs::hostfs::HOST {
        return Err(EOPNOTSUPP);
    }
    let i = &node.inode;
    if name == acl::ACCESS || name == acl::DEFAULT {
        return change_acl(p, &comps, &node, name == acl::DEFAULT, &value);
    }
    let space = name.split(|&b| b == b'.').next().unwrap_or_default();
    match space {
        b"user" => {
            // only files and directories; in a sticky directory only the owner's
            if !i.is_reg() && !i.is_dir() {
                return Err(EPERM);
            }
            p.may(i, MAY_WRITE)?;
            let c = p.cred.lock().unwrap();
            if i.is_dir() && i.mode & S_ISVTX != 0 && !c.owns(i) && !c.cap(CAP_FOWNER) {
                return Err(EPERM);
            }
        }
        b"trusted" | b"security" => {
            let need = match &name[..] {
                b"security.capability" => crate::perm::CAP_SETFCAP,
                _ => CAP_SYS_ADMIN,
            };
            if !p.cred.lock().unwrap().cap(need) {
                return Err(EPERM);
            }
            p.may_own(i)?;
        }
        _ => return Err(EOPNOTSUPP),
    }
    let have = i.xattrs.iter().any(|(k, _)| *k == name);
    if have && flags & XATTR_CREATE != 0 {
        return Err(EEXIST);
    }
    if !have && (remove || flags & XATTR_REPLACE != 0) {
        return Err(ENODATA);
    }
    p.vfs.ov.set_meta_node(&comps, &node, |i| {
        i.xattrs.retain(|(k, _)| *k != name);
        if !remove {
            i.xattrs.push((name, value));
        }
    })?;
    crate::inotify::attrib(&comps);
    Ok(Flow::Ret(0))
}

/// Node for the xattr calls: variant 0 = path (follow), 1 = lpath, 2 = fd.
pub(crate) fn xattr_node(
    p: &Process,
    variant: u64,
    arg: u64,
) -> R<(Vec<Vec<u8>>, engine_vfs::Node)> {
    if variant == 2 {
        if p.fd(arg)?.is_path() {
            return Err(EBADF);
        }
        return p.fd_node(arg).map_err(|e| match e {
            EPERM => ENODATA,
            e => e,
        });
    }
    let path = p.path_arg(arg)?;
    match p.lookup(AT_FDCWD, &path, variant == 0)? {
        Target::Ov { comps, node } => Ok((comps, node)),
        Target::OvMissing { .. } => Err(ENOENT),
        // the magic link of an O_PATH descriptor, or of any file
        Target::Virt {
            node: VNode::FdLink(fd, _),
            ..
        } if variant == 0 => p.file_node(&*p.link_file(fd)?).map_err(|_| EOPNOTSUPP),
        Target::Virt { .. } => Err(EOPNOTSUPP),
    }
}

/// getxattr (191), lgetxattr (192), fgetxattr (193)
pub(crate) fn sys_getxattr(p: &Arc<Process>, nr: u64, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
    let name = crate::xattr::name(m, a[1])?;
    let node = xattr_node(p, nr - 191, a[0])?.1;
    crate::xattr::known(&name)?;
    if name.starts_with(b"system.") && node.inode.is_symlink() {
        return Err(EOPNOTSUPP);
    }
    if name.starts_with(b"user.") {
        p.may(&node.inode, crate::perm::MAY_READ)?;
    }
    let v = node
        .inode
        .xattrs
        .iter()
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.clone())
        .ok_or(ENODATA)?;
    if a[3] != 0 {
        if (v.len() as u64) > a[3] {
            return Err(ERANGE);
        }
        write(m, a[2], &v)?;
    }
    ok(v.len())
}

/// listxattr (194), llistxattr (195), flistxattr (196)
pub(crate) fn sys_listxattr(p: &Arc<Process>, nr: u64, a: [u64; 6]) -> R<Flow> {
    let m = &p.mem;
    let node = xattr_node(p, nr - 194, a[0])?.1;
    let list: Vec<u8> = node
        .inode
        .xattrs
        .iter()
        .flat_map(|(k, _)| k.iter().copied().chain([0]))
        .collect();
    if a[2] != 0 {
        if (list.len() as u64) > a[2] {
            return Err(ERANGE);
        }
        write(m, a[1], &list)?;
    }
    ok(list.len())
}
