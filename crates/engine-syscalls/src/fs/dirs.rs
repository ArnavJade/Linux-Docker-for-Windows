//! getdents, and the directories a process stands in: cwd and root.
use crate::guest::write;
use crate::sys::ok;
use crate::vfs::FileKind;
use crate::{Flow, Process, R};
use engine_abi::DIRENT64_NAME_OFFSET;
use engine_abi::errno::*;
use engine_abi::flags::*;

impl Process {
    /// getdents64 and, with `old`, getdents: d_type in the last byte of the record.
    pub(crate) fn getdents(&self, fd: u64, buf: u64, count: u64, old: bool) -> R<Flow> {
        let f = self.fd(fd)?;
        if f.is_path() {
            return Err(EBADF);
        }
        let ents = self.vfs.dir_entries(&f)?;
        if let FileKind::Dir {
            comps,
            node: Some(n),
            ..
        } = &f.kind
        {
            crate::inotify::event_at(crate::inotify::IN_ACCESS, comps, n.st_ino(), true);
            self.vfs.ov.accessed(n);
        }
        let count = count as u32 as usize; // unsigned int
        if count > i32::MAX as usize {
            return Err(EINVAL);
        }
        // records go in as far as the buffer is there
        let room = crate::guest::usable(&self.mem, buf, count, PROT_WRITE).unwrap_or(0);
        let mut out = vec![0u8; count.min(1 << 20)];
        let mut pos = f.pos.lock().unwrap();
        let mut w = 0usize;
        while (*pos as usize) < ents.len() {
            let (name, ino, t) = &ents[*pos as usize];
            let at = DIRENT64_NAME_OFFSET - usize::from(old);
            let reclen = (at + name.len() + 1 + usize::from(old) + 7) & !7;
            if w + reclen > out.len() {
                if w == 0 {
                    return Err(EINVAL);
                }
                break;
            }
            if w + reclen > room {
                if w == 0 {
                    return Err(EFAULT);
                }
                break;
            }
            let e = &mut out[w..w + reclen];
            e.fill(0);
            e[0..8].copy_from_slice(&ino.to_le_bytes());
            e[8..16].copy_from_slice(&(*pos as i64 + 1).to_le_bytes());
            e[16..18].copy_from_slice(&(reclen as u16).to_le_bytes());
            e[if old { reclen - 1 } else { 18 }] = *t;
            e[at..at + name.len()].copy_from_slice(name);
            w += reclen;
            *pos += 1;
        }
        write(&self.mem, buf, &out[..w])?;
        ok(w)
    }
}
