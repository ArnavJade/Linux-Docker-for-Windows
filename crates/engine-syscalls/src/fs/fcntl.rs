//! fcntl with its record locks (locks.rs), and flock.
use crate::guest::{read_val, write_val};
use crate::sys::ok;
use crate::vfs::{FdEntry, FileKind, OpenFile};
use crate::{Flow, Process, R};
use engine_abi::errno::*;
use engine_abi::flags::*;
use std::sync::Arc;
use std::sync::atomic::Ordering;

impl Process {
    /// F_GETLK/F_SETLK/F_SETLKW and the OFD variants 36/37/38 (locks.rs).
    fn record_lock(&self, f: &OpenFile, cmd: u32, arg: u64) -> R<Flow> {
        // struct flock { i16 l_type, l_whence; i64 l_start, l_len; i32 l_pid }
        let mut fl: [u8; 32] = read_val(&self.mem, arg)?;
        let typ = i16::from_le_bytes([fl[0], fl[1]]);
        let whence = i16::from_le_bytes([fl[2], fl[3]]);
        let start = i64::from_le_bytes(fl[8..16].try_into().unwrap());
        let len = i64::from_le_bytes(fl[16..24].try_into().unwrap());
        let ofd = (36..=38).contains(&cmd);
        if ofd && i32::from_le_bytes(fl[24..28].try_into().unwrap()) != 0 {
            return Err(EINVAL);
        }
        let base = match whence as u32 {
            SEEK_SET => 0,
            SEEK_CUR => *f.pos.lock().unwrap() as i64,
            SEEK_END => f.size() as i64,
            _ => return Err(EINVAL),
        };
        let s = base.checked_add(start).ok_or(EOVERFLOW)?;
        let (lo, hi) = match len {
            0 => (s, None),
            l if l > 0 => (s, Some(s.checked_add(l).ok_or(EOVERFLOW)?)),
            l => (s.checked_add(l).ok_or(EOVERFLOW)?, Some(s)),
        };
        if lo < 0 {
            return Err(EINVAL);
        }
        let (lo, hi) = (lo as u64, hi.map_or(crate::locks::EOF, |h| h as u64));
        let wr = match typ {
            0 => Some(false), // F_RDLCK
            1 => Some(true),  // F_WRLCK
            2 => None,        // F_UNLCK
            _ => return Err(EINVAL),
        };
        if cmd == F_GETLK || cmd == 36 {
            let Some(w) = wr else { return Err(EINVAL) };
            match crate::locks::get(f, ofd, w, lo, hi)? {
                None => fl[0..2].copy_from_slice(&2i16.to_le_bytes()),
                Some(c) => {
                    fl[0..2].copy_from_slice(&(c.wr as i16).to_le_bytes());
                    fl[2..4].copy_from_slice(&0i16.to_le_bytes());
                    fl[8..16].copy_from_slice(&(c.start as i64).to_le_bytes());
                    let l = if c.end == crate::locks::EOF {
                        0
                    } else {
                        c.end - c.start
                    };
                    fl[16..24].copy_from_slice(&(l as i64).to_le_bytes());
                    fl[24..28].copy_from_slice(&c.pid.to_le_bytes());
                }
            }
            write_val(&self.mem, arg, &fl)?;
            return ok(0);
        }
        // a read lock needs the file open for reading, a write lock for writing
        if wr == Some(false) && !f.readable() || wr == Some(true) && !f.writable() {
            return Err(EBADF);
        }
        let wait = cmd == F_SETLKW || cmd == 38;
        crate::locks::set(f, false, ofd, wr, lo, hi, wait)?;
        ok(0)
    }

    pub(crate) fn fcntl(&self, fd: u64, cmd: u32, arg: u64) -> R<Flow> {
        let f = self.fd(fd)?;
        // an O_PATH descriptor has flags of its own, nothing else
        if f.is_path() && !matches!(cmd, F_DUPFD | F_DUPFD_CLOEXEC | F_GETFD | F_SETFD | F_GETFL) {
            return Err(EBADF);
        }
        if matches!(cmd, F_GETLK | F_SETLK | F_SETLKW | 36..=38) {
            return self.record_lock(&f, cmd, arg); // never under the fd table lock: may block
        }
        let mut t = self.fds.lock().unwrap();
        match cmd {
            1024 => {
                let open = t.fds.iter().flatten().map(|e| &e.file);
                crate::locks::set_lease(self, &f, arg, open).and(ok(0))
            }
            1025 => ok([2, 0, 1][f.lease.load(Ordering::SeqCst) as usize]),
            // F_NOTIFY
            1026 => crate::inotify::dnotify(self, &f, fd as i32, arg as u32).and(ok(0)),
            F_DUPFD | F_DUPFD_CLOEXEC => ok(t.insert_from(
                arg as usize,
                FdEntry {
                    file: f,
                    cloexec: cmd == F_DUPFD_CLOEXEC,
                },
            )?),
            F_GETFD => ok(t.fds[fd as i32 as usize]
                .as_ref()
                .is_some_and(|e| e.cloexec) as u64),
            F_SETFD => {
                if let Some(e) = t.fds[fd as i32 as usize].as_mut() {
                    e.cloexec = arg & FD_CLOEXEC as u64 != 0;
                }
                ok(0)
            }
            F_GETFL => ok(f.flags.load(Ordering::Relaxed) & !O_CLOEXEC),
            F_SETFL => {
                let set = O_APPEND | O_NONBLOCK | O_DIRECT | O_NOATIME | crate::sigsend::O_ASYNC;
                let keep = f.flags.load(Ordering::Relaxed) & !set;
                f.flags.store(keep | (arg as u32 & set), Ordering::Relaxed);
                ok(0)
            }
            // F_SETPIPE_SZ / F_GETPIPE_SZ
            1031 => match &f.kind {
                FileKind::Pipe(h) => {
                    const CAP_SYS_RESOURCE: u32 = 24;
                    ok(h.resize(arg as u32, self.cred.lock().unwrap().cap(CAP_SYS_RESOURCE))?)
                }
                _ => Err(EBADF),
            },
            1032 => match &f.kind {
                FileKind::Pipe(h) => ok(h.capacity()),
                _ => Err(EBADF),
            },
            1033 => crate::memfd::add(self, &f, arg).and(ok(0)),
            1034 => ok(f.seals.as_ref().ok_or(EINVAL)?.get()),
            // F_SETOWN: a pid, or a process group as a negative number
            8 => {
                let v = arg as i32;
                if v == i32::MIN {
                    return Err(EINVAL);
                }
                f.sigio.own(self, 1 + (v < 0) as u32, v.unsigned_abs())?;
                ok(0)
            }
            // F_GETOWN
            9 => {
                let id = f.sigio.id.load(Ordering::SeqCst) as i64;
                let group = f.sigio.kind.load(Ordering::SeqCst) == 2;
                ok(if group { -id } else { id })
            }
            // F_SETSIG, F_GETSIG
            10 => {
                if arg > 64 {
                    return Err(EINVAL);
                }
                f.sigio.sig.store(arg as u32, Ordering::SeqCst);
                ok(0)
            }
            11 => ok(f.sigio.sig.load(Ordering::SeqCst)),
            // F_SETOWN_EX, F_GETOWN_EX: {type, pid}
            15 => {
                let [kind, id]: [u32; 2] = read_val(&self.mem, arg)?;
                if kind > 2 {
                    return Err(EINVAL);
                }
                f.sigio.own(self, kind, id)?;
                ok(0)
            }
            16 => {
                let kind = f.sigio.kind.load(Ordering::SeqCst);
                let id = f.sigio.id.load(Ordering::SeqCst);
                write_val(&self.mem, arg, &[kind, id])?;
                ok(0)
            }
            _ => Err(EINVAL),
        }
    }
}

pub(crate) fn sys_fcntl(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    let r = p.fcntl(a[0], a[1] as u32, a[2])?;
    if a[1] as u32 == 4 {
        crate::sigsend::watch_async(p, &p.fd(a[0])?, a[0] as u32);
    }
    Ok(r)
}

pub(crate) fn sys_flock(p: &Arc<Process>, a: [u64; 6]) -> R<Flow> {
    // flock(fd, LOCK_SH 1 | LOCK_EX 2 | LOCK_UN 8, LOCK_NB 4)
    let f = p.fd(a[0])?;
    if f.is_path() {
        return Err(EBADF);
    }
    let wr = match a[1] & !4 {
        1 => Some(false),
        2 => Some(true),
        8 => None,
        _ => return Err(EINVAL),
    };
    crate::locks::set(&f, true, false, wr, 0, crate::locks::EOF, a[1] & 4 == 0)?;
    ok(0)
}
