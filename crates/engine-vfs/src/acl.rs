//! POSIX access control lists: `system.posix_acl_access`, and `system.posix_acl_default` of a
//! directory for what is made in it. They are kept as attributes of the inode, in the form the
//! program gives them. A list that says no more than the mode is not kept.
use crate::inode::Inode;
use engine_abi::errno::{EINVAL, EOPNOTSUPP};

pub const ACCESS: &[u8] = b"system.posix_acl_access";
pub const DEFAULT: &[u8] = b"system.posix_acl_default";

const USER_OBJ: u16 = 1;
const USER: u16 = 2;
const GROUP_OBJ: u16 = 4;
const GROUP: u16 = 8;
const MASK: u16 = 0x10;
const OTHER: u16 = 0x20;

/// Tag, permission bits, user or group; in the order of the tags.
type Entry = (u16, u16, u32);

/// The entries of an attribute's value; None = it asks for no list.
pub fn parse(v: &[u8]) -> Result<Option<Vec<Entry>>, i32> {
    if v.is_empty() {
        return Ok(None);
    }
    let (version, rest) = v.split_first_chunk::<4>().ok_or(EINVAL)?;
    if u32::from_le_bytes(*version) != 2 {
        return Err(EOPNOTSUPP);
    }
    let (list, []) = rest.as_chunks::<8>() else {
        return Err(EINVAL);
    };
    let entry = |e: &[u8; 8]| {
        let tag = u16::from_le_bytes([e[0], e[1]]);
        let named = tag == USER || tag == GROUP;
        let id = u32::from_le_bytes([e[4], e[5], e[6], e[7]]);
        let id = if named { id } else { u32::MAX };
        (tag, u16::from_le_bytes([e[2], e[3]]), id)
    };
    let list: Vec<Entry> = list.iter().map(entry).collect();
    if list.is_empty() {
        return Ok(None);
    }
    valid(&list).then_some(Some(list)).ok_or(EINVAL)
}

/// Each tag at most once but for the named ones, in order; a mask if there are named ones.
fn valid(list: &[Entry]) -> bool {
    let count = |tag| list.iter().filter(|e| e.0 == tag).count();
    let named = count(USER) + count(GROUP) > 0;
    let known = USER_OBJ | USER | GROUP_OBJ | GROUP | MASK | OTHER;
    list.is_sorted_by_key(|e| e.0)
        && [USER_OBJ, GROUP_OBJ, OTHER].iter().all(|t| count(*t) == 1)
        && count(MASK) <= 1
        && (count(MASK) == 1 || !named)
        && list.iter().all(|&(tag, perm, id)| {
            let named = tag == USER || tag == GROUP;
            tag.is_power_of_two() && tag & known != 0 && perm < 8 && (!named || id != u32::MAX)
        })
}

fn keep(i: &mut Inode, name: &[u8], list: Option<&[Entry]>) {
    i.xattrs.retain(|(k, _)| k != name);
    if let Some(list) = list {
        let mut v = 2u32.to_le_bytes().to_vec();
        for (tag, perm, id) in list {
            v.extend(tag.to_le_bytes());
            v.extend(perm.to_le_bytes());
            v.extend(id.to_le_bytes());
        }
        i.xattrs.push((name.to_vec(), v));
    }
}

fn of(i: &Inode, name: &[u8]) -> Option<Vec<Entry>> {
    let v = i.xattrs.iter().find(|(k, _)| k == name)?;
    parse(&v.1).ok()?
}

/// Which three bits of the mode an entry shares, if any. The mask takes the group's place.
fn shift(list: &[Entry], tag: u16) -> Option<u32> {
    let mask = list.iter().any(|e| e.0 == MASK);
    match tag {
        USER_OBJ => Some(6),
        MASK => Some(3),
        GROUP_OBJ if !mask => Some(3),
        OTHER => Some(0),
        _ => None,
    }
}

/// Gives `i` the access list `list`, and the mode that goes with it.
pub fn set_access(i: &mut Inode, list: Option<&[Entry]>) {
    for e in list.unwrap_or_default() {
        if let Some(s) = shift(list.unwrap_or_default(), e.0) {
            i.mode = i.mode & !(7 << s) | (e.1 as u32) << s;
        }
    }
    keep(i, ACCESS, list.filter(|l| l.len() > 3));
}

pub fn set_default(i: &mut Inode, list: Option<&[Entry]>) {
    keep(i, DEFAULT, list);
}

/// The mode of `i` has been changed: its list follows.
pub fn follow_mode(i: &mut Inode) {
    if let Some(mut list) = of(i, ACCESS) {
        let shifts: Vec<_> = list.iter().map(|e| shift(&list, e.0)).collect();
        for (e, s) in list.iter_mut().zip(shifts) {
            e.1 = s.map_or(e.1, |s| (i.mode >> s & 7) as u16);
        }
        keep(i, ACCESS, Some(&list));
    }
}

/// What a new file in `dir` gets: the directory's default list, which its mode can only
/// narrow, or else its mode without the bits of the umask.
pub fn inherit(dir: &Inode, i: &mut Inode) {
    let umask = std::mem::take(&mut i.umask);
    if i.is_symlink() {
        return;
    }
    let Some(mut list) = of(dir, DEFAULT) else {
        i.mode &= !umask;
        return;
    };
    if i.is_dir() {
        set_default(i, Some(&list));
    }
    let shifts: Vec<_> = list.iter().map(|e| shift(&list, e.0)).collect();
    for (e, s) in list.iter_mut().zip(shifts) {
        e.1 &= s.map_or(7, |s| (i.mode >> s & 7) as u16);
    }
    set_access(i, Some(&list));
}

/// Does the list of `i` allow somebody who is not its owner all of `want`? None: it has none.
pub fn allows(i: &Inode, uid: u32, in_group: impl Fn(u32) -> bool, want: u32) -> Option<bool> {
    let list = of(i, ACCESS)?;
    let get = |tag| list.iter().find(|e| e.0 == tag).map_or(7, |e| e.1);
    let all = |perm: u16| want & !(perm as u32) & 7 == 0;
    let mask = get(MASK);
    if let Some(e) = list.iter().find(|e| e.0 == USER && e.2 == uid) {
        return Some(all(e.1 & mask));
    }
    // one of the groups must allow everything
    let ours = |e: &&Entry| match e.0 {
        GROUP_OBJ => in_group(i.gid),
        GROUP => in_group(e.2),
        _ => false,
    };
    let mut groups = list.iter().filter(ours).peekable();
    Some(match groups.peek() {
        Some(_) => groups.any(|e| all(e.1 & mask)),
        None => all(get(OTHER)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const NO: u32 = u32::MAX;

    fn raw(list: &[Entry]) -> Vec<u8> {
        let mut i = Inode::default();
        keep(&mut i, ACCESS, Some(list));
        i.xattrs.pop().unwrap().1
    }

    #[test]
    fn only_complete_lists() {
        let (u, g, o) = ((USER_OBJ, 6, NO), (GROUP_OBJ, 4, NO), (OTHER, 0, NO));
        let (named, mask) = ((USER, 6, 5), (MASK, 4, NO));
        for good in [
            &[u, g, o][..],
            &[u, named, named, g, mask, o],
            &[u, g, mask, o],
        ] {
            assert_eq!(parse(&raw(good)), Ok(Some(good.to_vec())));
        }
        let wild = (USER, 8, 5);
        let bad = [
            &[u, g][..],
            &[u, named, g, o],
            &[u, u, g, o],
            &[u, g, named, mask, o],
            &[u, wild, g, mask, o],
            &[u, (USER, 4, NO), g, mask, o],
        ];
        for bad in bad {
            assert_eq!(parse(&raw(bad)), Err(EINVAL), "{bad:?}");
        }
        assert_eq!((parse(&[]), parse(&raw(&[]))), (Ok(None), Ok(None)));
        assert_eq!(
            (parse(&[2]), parse(&[1, 0, 0, 0])),
            (Err(EINVAL), Err(EOPNOTSUPP))
        );
        assert_eq!(parse(&raw(&[u, g, o])[..27]), Err(EINVAL));
    }

    #[test]
    fn list_and_mode_go_together() {
        let list = [
            (USER_OBJ, 7, NO),
            (USER, 6, 5),
            (GROUP_OBJ, 5, NO),
            (GROUP, 7, 9),
            (MASK, 6, NO),
            (OTHER, 1, NO),
        ];
        let mut d = Inode::dir(0o2700);
        set_access(&mut d, Some(&list));
        assert_eq!(d.mode & 0o7777, 0o2761); // the mask is the group's part
        d.gid = 8;
        let may = |i: &Inode, uid, gid, want| allows(i, uid, |g| g == gid, want).unwrap();
        assert!(may(&d, 5, 0, 6) && !may(&d, 5, 9, 1));
        assert!(may(&d, 1, 8, 4) && !may(&d, 1, 8, 2) && !may(&d, 1, 8, 1));
        assert!(may(&d, 1, 9, 6) && !may(&d, 1, 9, 7));
        assert!(may(&d, 1, 1, 1) && !may(&d, 1, 1, 4));
        d.mode = d.mode & !0o777 | 0o740;
        follow_mode(&mut d);
        assert!(may(&d, 5, 0, 4) && !may(&d, 5, 0, 2) && !may(&d, 1, 1, 1));

        // files and directories made in it
        set_default(&mut d, Some(&list));
        let new = |mode| Inode {
            mode,
            umask: 0o077,
            ..Default::default()
        };
        let mut f = new(0o100644);
        inherit(&d, &mut f);
        assert_eq!((f.mode, f.umask), (0o100640, 0));
        assert!(may(&f, 5, 0, 4) && !may(&f, 5, 0, 2));
        let mut sub = new(0o040777);
        inherit(&d, &mut sub);
        assert_eq!(
            (sub.mode, of(&sub, DEFAULT)),
            (0o040761, Some(list.to_vec()))
        );
        let mut plain = new(0o100666);
        inherit(&Inode::dir(0o755), &mut plain);
        assert_eq!((plain.mode, plain.xattrs.len()), (0o100600, 0));

        // the mode says it all, or there is none
        set_access(&mut f, Some(&[list[0], list[2], list[5]]));
        assert_eq!((f.mode, f.xattrs.len()), (0o100751, 0));
        set_access(&mut d, None);
        assert_eq!((d.mode & 0o777, d.xattrs.len()), (0o740, 1));
    }
}
