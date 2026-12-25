//! POSIX inode record stored in layer redb tables, with a compact hand-rolled encoding.
use engine_abi::flags::*;

pub type Sha256 = [u8; 32];

/// Where a regular file's / symlink's bytes live.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub enum Data {
    #[default]
    None,
    /// Content-addressed blob in `<root>/blobs/sha256/<xx>/<hex>`.
    Blob(Sha256),
    /// Bytes stored inline (symlink targets).
    Inline(Vec<u8>),
    /// File in the container's upper data dir, named by this inode number.
    Upper,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Inode {
    /// Full st_mode (type bits | permission bits).
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub mtime: i64,
    pub mtime_nsec: u32,
    pub nlink: u32,
    pub rdev: u64,
    /// overlay: directory hides all lower-layer entries.
    pub opaque: bool,
    pub data: Data,
    pub xattrs: Vec<(Vec<u8>, Vec<u8>)>,
    // Encoding v2 fields (v1 records decode with atime = ctime = mtime, origin = 0).
    pub atime: i64,
    pub atime_nsec: u32,
    pub ctime: i64,
    pub ctime_nsec: u32,
    /// Upper inodes made by copy-up: the lower object's st_ino, kept so st_ino
    /// survives copy-up (0 = none).
    pub origin: u64,
    /// Of a new one only, not stored: bits that `mode` loses unless the directory has an ACL
    /// for what is made in it (acl.rs).
    pub umask: u32,
    /// Of a host file only, not stored: bytes of `size` that take no space (sparse.rs).
    pub holes: u64,
}

impl Inode {
    pub fn kind(&self) -> u32 {
        self.mode & S_IFMT
    }
    pub fn is_dir(&self) -> bool {
        self.kind() == S_IFDIR
    }
    pub fn is_symlink(&self) -> bool {
        self.kind() == S_IFLNK
    }
    pub fn is_reg(&self) -> bool {
        self.kind() == S_IFREG
    }
    pub fn dir(perm: u32) -> Self {
        Inode {
            mode: S_IFDIR | (perm & 0o7777),
            nlink: 2,
            ..Default::default()
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(64);
        b.push(2u8); // encoding version
        for v in [self.mode, self.uid, self.gid] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b.extend_from_slice(&self.size.to_le_bytes());
        b.extend_from_slice(&self.mtime.to_le_bytes());
        b.extend_from_slice(&self.mtime_nsec.to_le_bytes());
        b.extend_from_slice(&self.nlink.to_le_bytes());
        b.extend_from_slice(&self.rdev.to_le_bytes());
        b.push(self.opaque as u8);
        match &self.data {
            Data::None => b.push(0),
            Data::Blob(h) => {
                b.push(1);
                b.extend_from_slice(h);
            }
            Data::Inline(v) => {
                b.push(2);
                b.extend_from_slice(&(v.len() as u32).to_le_bytes());
                b.extend_from_slice(v);
            }
            Data::Upper => b.push(3),
        }
        b.extend_from_slice(&(self.xattrs.len() as u32).to_le_bytes());
        for (k, v) in &self.xattrs {
            b.extend_from_slice(&(k.len() as u32).to_le_bytes());
            b.extend_from_slice(k);
            b.extend_from_slice(&(v.len() as u32).to_le_bytes());
            b.extend_from_slice(v);
        }
        b.extend_from_slice(&self.atime.to_le_bytes());
        b.extend_from_slice(&self.atime_nsec.to_le_bytes());
        b.extend_from_slice(&self.ctime.to_le_bytes());
        b.extend_from_slice(&self.ctime_nsec.to_le_bytes());
        b.extend_from_slice(&self.origin.to_le_bytes());
        b
    }

    /// Decodes a record produced by `encode`; None on corruption.
    pub fn decode(mut b: &[u8]) -> Option<Self> {
        fn take<'a>(b: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
            let (h, t) = b.split_at_checked(n)?;
            *b = t;
            Some(h)
        }
        fn u32_(b: &mut &[u8]) -> Option<u32> {
            Some(u32::from_le_bytes(take(b, 4)?.try_into().ok()?))
        }
        fn u64_(b: &mut &[u8]) -> Option<u64> {
            Some(u64::from_le_bytes(take(b, 8)?.try_into().ok()?))
        }
        let ver = take(&mut b, 1)?[0];
        if ver != 1 && ver != 2 {
            return None;
        }
        let mut n = Inode {
            mode: u32_(&mut b)?,
            uid: u32_(&mut b)?,
            gid: u32_(&mut b)?,
            size: u64_(&mut b)?,
            mtime: u64_(&mut b)? as i64,
            mtime_nsec: u32_(&mut b)?,
            nlink: u32_(&mut b)?,
            rdev: u64_(&mut b)?,
            opaque: take(&mut b, 1)?[0] != 0,
            ..Default::default()
        };
        n.data = match take(&mut b, 1)?[0] {
            0 => Data::None,
            1 => Data::Blob(take(&mut b, 32)?.try_into().ok()?),
            2 => {
                let l = u32_(&mut b)? as usize;
                Data::Inline(take(&mut b, l)?.to_vec())
            }
            3 => Data::Upper,
            _ => return None,
        };
        for _ in 0..u32_(&mut b)? {
            let kl = u32_(&mut b)? as usize;
            let k = take(&mut b, kl)?.to_vec();
            let vl = u32_(&mut b)? as usize;
            n.xattrs.push((k, take(&mut b, vl)?.to_vec()));
        }
        if ver == 1 {
            (n.atime, n.atime_nsec) = (n.mtime, n.mtime_nsec);
            (n.ctime, n.ctime_nsec) = (n.mtime, n.mtime_nsec);
        } else {
            (n.atime, n.atime_nsec) = (u64_(&mut b)? as i64, u32_(&mut b)?);
            (n.ctime, n.ctime_nsec) = (u64_(&mut b)? as i64, u32_(&mut b)?);
            n.origin = u64_(&mut b)?;
        }
        Some(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn roundtrip() {
        let cases = [
            Inode::dir(0o755),
            Inode {
                mode: S_IFREG | 0o4755,
                uid: 1000,
                gid: 50,
                size: 12345,
                mtime: -5,
                mtime_nsec: 999,
                nlink: 3,
                rdev: 0,
                opaque: true,
                data: Data::Blob([7; 32]),
                xattrs: vec![
                    (b"user.a".to_vec(), vec![0, 1, 2]),
                    (b"security.capability".to_vec(), vec![]),
                ],
                atime: 7,
                atime_nsec: 8,
                ctime: -9,
                ctime_nsec: 10,
                origin: (3 << 48) ^ 77,
                umask: 0,
                holes: 0,
            },
            Inode {
                mode: S_IFLNK | 0o777,
                data: Data::Inline(b"/bin/busybox".to_vec()),
                ..Default::default()
            },
            Inode {
                mode: S_IFCHR | 0o666,
                rdev: (1 << 8) | 3,
                data: Data::Upper,
                ..Default::default()
            },
        ];
        for c in cases {
            assert_eq!(Inode::decode(&c.encode()), Some(c));
        }
        assert_eq!(Inode::decode(&[1, 2, 3]), None);
    }

    /// Upper layers written before encoding v2 still decode (times from mtime).
    #[test]
    fn decodes_v1() {
        let mut v1 = Inode {
            mode: S_IFREG | 0o644,
            mtime: 1234,
            mtime_nsec: 5,
            data: Data::Upper,
            ..Default::default()
        }
        .encode();
        v1[0] = 1;
        v1.truncate(v1.len() - 32); // drop the v2 tail
        let n = Inode::decode(&v1).unwrap();
        assert_eq!(
            (n.atime, n.ctime, n.ctime_nsec, n.origin),
            (1234, 1234, 5, 0)
        );
        assert_eq!(n.data, Data::Upper);
    }
}
