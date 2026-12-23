//! setxattr, lsetxattr, fsetxattr (188..=190) and removexattr (197..=199). The values
//! live in the overlay's inode record; get and list are in sys.rs.
//! shortcut: bind mounts keep no xattrs (EOPNOTSUPP).
use crate::guest::{copy, cstr};
use crate::perm::{CAP_FOWNER, CAP_SYS_ADMIN, MAY_WRITE, S_ISVTX};
use crate::{Flow, Process, R};
use engine_abi::errno::*;

const XATTR_CREATE: u64 = 1;
const XATTR_REPLACE: u64 = 2;

pub fn change(p: &Process, nr: u64, a: [u64; 6]) -> R<Flow> {
    let remove = nr >= 197;
    let flags = if remove { 0 } else { a[4] };
    if flags & !(XATTR_CREATE | XATTR_REPLACE) != 0 {
        return Err(EINVAL);
    }
    let name = cstr(&p.mem, a[1], 256)?;
    if name.is_empty() || name.len() > 255 {
        return Err(ERANGE);
    }
    let value = if remove {
        Vec::new()
    } else if a[3] > 65536 {
        return Err(E2BIG);
    } else {
        copy(&p.mem, a[2], a[3] as usize)?
    };
    let variant = nr - if remove { 197 } else { 188 };
    let (comps, node) = crate::sys::xattr_node(p, variant, a[0])?;
    if node.layer == engine_vfs::hostfs::HOST {
        return Err(EOPNOTSUPP);
    }
    let i = &node.inode;
    let space = name.split(|&b| b == b'.').next().unwrap_or_default();
    match space {
        _ if space.len() == name.len() => return Err(EOPNOTSUPP),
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
            if !p.cred.lock().unwrap().cap(CAP_SYS_ADMIN) && name != b"security.capability" {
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
