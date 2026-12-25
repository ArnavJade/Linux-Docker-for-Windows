//! Argument checks and semantics of the file I/O calls: vectored and positional
//! read/write, sendfile, dup, close_range, sync, advice, fallocate. Lengths, counts and
//! offsets come from the guest: check them before any arithmetic.
use crate::guest::{self, cstr, drain, fill, read_val, slice, slice_mut, write, write_val};
use crate::perm::{S_ISGID, S_ISUID};
use crate::vfs::{Dev, FdEntry, FileKind, OpenFile, Target};
use crate::{Flow, Process, R};
use engine_abi::Iovec;
use engine_abi::errno::*;
use engine_abi::flags::*;
use engine_cpu::GuestMemory;
use engine_vfs::inode::Inode;
use std::sync::Arc;
use std::sync::atomic::Ordering;

/// Linux's MAX_RW_COUNT: no call moves more.
pub const MAX_RW: u64 = 0x7fff_f000;
/// Vectored calls up to this go through one buffer, as one operation.
const ONE_BUF: u64 = 4 << 20;

fn ret(v: u64) -> R<Flow> {
    Ok(Flow::Ret(v))
}

/// Where a program's addresses end (access_ok): a vector beyond it moves nothing.
const TASK_SIZE: u64 = 0x7fff_ffff_f000;

/// open(dir, O_TMPFILE): a regular file of `dir` without a name; linkat may give it one.
pub(crate) fn tmpfile(p: &Process, dirfd: u64, path: &[u8], flags: u32, mode: u32) -> R<Flow> {
    // the flag includes O_DIRECTORY, and the file is there to be written
    if flags & O_DIRECTORY == 0 || flags & O_CREAT != 0 || flags & O_ACCMODE == O_RDONLY {
        return Err(EINVAL);
    }
    let (mut comps, node) = match p.lookup(dirfd as i32, path, flags & O_NOFOLLOW == 0)? {
        Target::Ov { comps, node } => (comps, node),
        Target::OvMissing { .. } => return Err(ENOENT),
        Target::Virt { .. } => return Err(EOPNOTSUPP),
    };
    if !node.inode.is_dir() {
        return Err(ENOTDIR);
    }
    p.may_dir(&comps)?;
    let (uid, gid) = p.owner();
    let inode = Inode {
        mode: S_IFREG | (mode & 0o7777),
        umask: p.umask.load(Ordering::Relaxed),
        uid,
        gid,
        ..Default::default()
    };
    let linkable = flags & O_EXCL == 0;
    let node = p.vfs.ov.create_unnamed(&comps, inode, linkable)?;
    // what /proc/self/fd shows of it
    comps.push(format!("#{} (deleted)", node.ino).into_bytes());
    let kept = flags & !(O_TMPFILE | O_EXCL | O_TRUNC);
    let file = p.vfs.open_node_raw(comps, node, kept | O_LARGEFILE)?;
    let cloexec = flags & O_CLOEXEC != 0;
    ret(p.fds.lock().unwrap().insert(file, cloexec)? as u64)
}

/// What a change of a file's content takes from it: file capabilities whoever writes,
/// set-user-ID and (group-executable) set-group-ID unless the writer has CAP_FSETID.
pub(crate) fn drop_privs(p: &Process, comps: &[Vec<u8>], node: &engine_vfs::Node) -> R<()> {
    const CAP_FSETID: u32 = 4;
    let Some(n) = p.vfs.ov.refresh(comps, node) else {
        return Ok(());
    };
    let mut kill = 0;
    if !p.cred.lock().unwrap().cap(CAP_FSETID) {
        kill = n.inode.mode & S_ISUID;
        if n.inode.mode & 0o010 != 0 {
            kill |= n.inode.mode & S_ISGID;
        }
    }
    let caps = n.inode.xattrs.iter().any(|(k, _)| k == CAPABILITY);
    if kill != 0 || caps {
        p.vfs.ov.set_meta_node(comps, &n, |i| {
            i.mode &= !kill;
            i.xattrs.retain(|(k, _)| k != CAPABILITY);
        })?;
    }
    Ok(())
}

pub(crate) const CAPABILITY: &[u8] = b"security.capability";

/// The guest's iovec array, checked and cut to `MAX_RW` in total.
pub fn iovecs(mem: &GuestMemory, iov: u64, cnt: u64) -> R<Vec<Iovec>> {
    if cnt > 1024 {
        return Err(EINVAL);
    }
    let mut left = MAX_RW;
    let mut out = Vec::with_capacity(cnt as usize);
    for i in 0..cnt {
        let mut v: Iovec = read_val(mem, iov.wrapping_add(i * 16))?;
        if (v.iov_len as i64) < 0 {
            return Err(EINVAL);
        }
        if v.iov_base
            .checked_add(v.iov_len)
            .is_none_or(|e| e > TASK_SIZE)
        {
            return Err(EFAULT);
        }
        v.iov_len = v.iov_len.min(left);
        left -= v.iov_len;
        out.push(v);
    }
    Ok(out)
}

/// The vector up to the first byte that is not there: a transfer stops at a hole in the
/// buffers (and moves no file position beyond it), EFAULT only if nothing can move.
fn up_to_hole(mem: &GuestMemory, vs: &[Iovec], prot: u32) -> R<Vec<Iovec>> {
    let mut out: Vec<Iovec> = Vec::with_capacity(vs.len());
    for v in vs {
        match guest::usable(mem, v.iov_base, v.iov_len as usize, prot) {
            Ok(n) => {
                out.push(Iovec {
                    iov_base: v.iov_base,
                    iov_len: n as u64,
                });
                if (n as u64) < v.iov_len {
                    break;
                }
            }
            Err(e) if out.iter().all(|v| v.iov_len == 0) => return Err(e),
            Err(_) => break,
        }
    }
    Ok(out)
}

/// A position given to a positional call: EINVAL if negative, ESPIPE on a stream.
fn position(f: &OpenFile, off: i64, len: u64) -> R<u64> {
    if off < 0 {
        return Err(EINVAL);
    }
    if !f.seekable() {
        return Err(ESPIPE);
    }
    off.checked_add(len.min(MAX_RW) as i64).ok_or(EINVAL)?;
    Ok(off as u64)
}

/// read 0, write 1, pread64 17, pwrite64 18.
pub fn rw(p: &Process, nr: u64, a: [u64; 6]) -> R<Flow> {
    if nr >= 17 && (a[3] as i64) < 0 {
        return Err(EINVAL); // before the fd is looked at, as Linux
    }
    let f = p.fd(a[0])?;
    let off = match nr {
        17 | 18 => Some(position(&f, a[3] as i64, a[2])?),
        _ => None,
    };
    let n = a[2].min(MAX_RW) as usize;
    let done = if nr == 0 || nr == 17 {
        if !f.readable() {
            return Err(EBADF);
        }
        let mut done = fill(&p.mem, a[1], n, f.direct_io(false), |b| f.read(b, off))?;
        // /dev/zero and friends give a large request whole, whatever one bounce holds
        if matches!(f.kind, FileKind::Dev(Dev::Zero | Dev::Full | Dev::Random)) {
            while done < n
                && let Ok(k @ 1..) = fill(&p.mem, a[1] + done as u64, n - done, false, |b| {
                    f.read(b, off)
                })
            {
                done += k;
            }
        }
        done
    } else {
        if !f.writable() {
            return Err(EBADF);
        }
        drain(&p.mem, a[1], n, f.direct_io(true), |b| f.write(b, off))?
    };
    ret(done as u64)
}

const RWF_DSYNC: u64 = 2;
const RWF_SYNC: u64 = 4;
const RWF_APPEND: u64 = 0x10;

/// readv 19, writev 20, preadv 295, pwritev 296, preadv2 327, pwritev2 328.
pub fn vectored(p: &Process, nr: u64, a: [u64; 6]) -> R<Flow> {
    let is_write = matches!(nr, 20 | 296 | 328);
    // preadv2/pwritev2: offset -1 means the file position, like readv/writev
    let at = match nr {
        295 | 296 => Some(a[3] as i64),
        327 | 328 if a[3] as i64 != -1 => Some(a[3] as i64),
        _ => None,
    };
    if at.is_some_and(|o| o < 0) {
        return Err(EINVAL);
    }
    let f = p.fd(a[0])?;
    let off = at.map(|o| position(&f, o, 0)).transpose()?;
    if is_write && !f.writable() || !is_write && !f.readable() {
        return Err(EBADF);
    }
    let vs = iovecs(&p.mem, a[1], a[2])?;
    let flags = if nr >= 327 { a[5] } else { 0 };
    // HIPRI 1, DSYNC, SYNC, NOWAIT 8, APPEND. shortcut: HIPRI and NOWAIT are only accepted.
    if flags & !0x1f != 0 {
        return Err(EOPNOTSUPP);
    }
    let append = is_write && flags & RWF_APPEND != 0 && matches!(f.kind, FileKind::Host { .. });
    // u64::MAX = write at the end (see OpenFile::write)
    let n = transfer(
        p,
        &f,
        &vs,
        if append { Some(u64::MAX) } else { off },
        is_write,
    )?;
    if append && off.is_none() {
        *f.pos.lock().unwrap() = f.size();
    }
    if flags & (RWF_DSYNC | RWF_SYNC) != 0
        && is_write
        && let FileKind::Host { file, .. } = &f.kind
    {
        sync_body(file, true)?;
    }
    ret(n)
}

/// Moves the vector `vs` (from `iovecs`) to or from `f`.
pub(crate) fn transfer(
    p: &Process,
    f: &OpenFile,
    vs: &[Iovec],
    off: Option<u64>,
    is_write: bool,
) -> R<u64> {
    let prot = if is_write { PROT_READ } else { PROT_WRITE };
    let vs = up_to_hole(&p.mem, vs, prot)?;
    let sum: u64 = vs.iter().map(|v| v.iov_len).sum();
    // One operation for the whole vector, as on Linux: a datagram writev is one
    // datagram, a readv returns once some data arrived (not after the first iovec
    // blocks again). shortcut: above 4 MiB it goes iovec by iovec.
    if vs.len() > 1 && sum <= ONE_BUF {
        let mut buf = vec![0u8; sum as usize];
        if is_write {
            let mut at = 0;
            for v in &vs {
                let l = v.iov_len as usize;
                match slice(&p.mem, v.iov_base, l) {
                    Ok(s) => buf[at..at + l].copy_from_slice(s),
                    // unmapped meanwhile: a short write
                    Err(_) if at > 0 => break,
                    Err(e) => return Err(e),
                }
                at += l;
            }
            return Ok(f.write(&buf[..at], off)? as u64);
        }
        let n = f.read(&mut buf, off)?;
        let mut at = 0;
        for v in &vs {
            if at >= n {
                break;
            }
            let l = (v.iov_len as usize).min(n - at);
            match write(&p.mem, v.iov_base, &buf[at..at + l]) {
                Ok(()) => at += l,
                Err(_) if at > 0 => break,
                Err(e) => return Err(e),
            }
        }
        return Ok(at as u64);
    }
    let mut total = 0u64;
    for v in &vs {
        if v.iov_len == 0 {
            continue;
        }
        let at = off.map(|o| o.saturating_add(total));
        let len = v.iov_len as usize;
        let n = if is_write {
            drain(&p.mem, v.iov_base, len, f.direct_io(true), |b| {
                f.write(b, at)
            })
        } else {
            fill(&p.mem, v.iov_base, len, f.direct_io(false), |b| {
                f.read(b, at)
            })
        };
        let n = match n {
            Ok(n) => n as u64,
            Err(e) if total == 0 => return Err(e),
            Err(_) => break,
        };
        total += n;
        if n < v.iov_len {
            break;
        }
    }
    Ok(total)
}

const SPLICE_F_NONBLOCK: u64 = 2;

/// vmsplice(fd, iov, cnt, flags): into a pipe it moves what fits (and waits only for the
/// first byte); out of a read end it takes what is there.
pub fn vmsplice(p: &Process, a: [u64; 6]) -> R<Flow> {
    let f = p.fd(a[0])?;
    let FileKind::Pipe(h) = &f.kind else {
        return Err(EBADF);
    };
    if a[3] & !0xf != 0 {
        return Err(EINVAL);
    }
    let vs = iovecs(&p.mem, a[1], a[2])?;
    let want: u64 = vs.iter().map(|v| v.iov_len).sum();
    if want == 0 {
        return ret(0);
    }
    let nonblock = f.nonblock() || a[3] & SPLICE_F_NONBLOCK != 0;
    if f.writable() {
        // one pipe full at most: what does not fit is the caller's next call
        let mut buf = Vec::new();
        for v in &vs {
            let l = (v.iov_len as usize).min(h.capacity() - buf.len());
            buf.extend_from_slice(&guest::copy(&p.mem, v.iov_base, l)?);
        }
        loop {
            match h.write(&buf, true) {
                Err(EAGAIN) if !nonblock => {
                    if crate::signal::interrupted() {
                        return Err(EINTR);
                    }
                    crate::events::block_on(&f, crate::events::EPOLLOUT, None);
                }
                r => return ret(r? as u64),
            }
        }
    }
    // what cannot be stored stays in the pipe (fio tries a read-only map first)
    // shortcut: Linux moves whole pages of the pipe, and faults only once there is data
    let vs = up_to_hole(&p.mem, &vs, PROT_WRITE)?;
    let want: u64 = vs.iter().map(|v| v.iov_len).sum();
    let mut buf = vec![0u8; want.min(1 << 20) as usize];
    let n = h.read(&mut buf, nonblock)?;
    let mut at = 0;
    for v in &vs {
        if at >= n {
            break;
        }
        let l = (v.iov_len as usize).min(n - at);
        write(&p.mem, v.iov_base, &buf[at..at + l])?;
        at += l;
    }
    ret(at as u64)
}

/// sendfile(out, in, *offset, count).
pub fn sendfile(p: &Process, a: [u64; 6]) -> R<Flow> {
    let off = if a[2] != 0 {
        let o: i64 = read_val(&p.mem, a[2])?;
        slice_mut(&p.mem, a[2], 8)?; // it is written back
        Some(o)
    } else {
        None
    };
    let (out, inp) = (p.fd(a[0])?, p.fd(a[1])?);
    if !inp.readable() || !out.writable() {
        return Err(EBADF);
    }
    if (a[3] as i64) < 0 {
        return Err(EINVAL);
    }
    // the input must be a file (not a pipe or socket)
    if !matches!(
        inp.kind,
        FileKind::Host { .. } | FileKind::Empty { .. } | FileKind::Mem { .. }
    ) || out.flags.load(Ordering::Relaxed) & O_APPEND != 0
    {
        return Err(EINVAL);
    }
    let start = match off {
        Some(o) => position(&inp, o, a[3])?,
        None => *inp.pos.lock().unwrap(),
    };
    let want = a[3].min(MAX_RW);
    // A file or socket takes all of it; a pipe what it has room for.
    let pipe = matches!(out.kind, FileKind::Pipe(_) | FileKind::Stdio(_));
    let mut buf = vec![0u8; want.min(if pipe { 1 << 16 } else { 1 << 20 }) as usize];
    let mut done = 0u64;
    // The input advances only by what was sent: a short write or EAGAIN on a
    // nonblocking socket must not lose the unsent bytes.
    let res = loop {
        if done >= want {
            break Ok(());
        }
        let len = buf.len().min((want - done) as usize);
        let n = match inp.read(&mut buf[..len], Some(start + done)) {
            Ok(0) => break Ok(()),
            Ok(n) => n,
            Err(e) => break Err(e),
        };
        match out.write(&buf[..n], None) {
            Ok(w) => {
                done += w as u64;
                if w < n || pipe || crate::signal::interrupted() {
                    break Ok(());
                }
            }
            Err(e) => break Err(e),
        }
    };
    if let Err(e) = res
        && done == 0
    {
        return Err(e);
    }
    match off {
        Some(_) => write_val(&p.mem, a[2], &(start + done))?,
        None => *inp.pos.lock().unwrap() = start + done,
    }
    ret(done)
}

/// dup 32, dup2 33, dup3 292.
pub fn dup(p: &Process, nr: u64, a: [u64; 6]) -> R<Flow> {
    if nr == 32 {
        let f = p.fd(a[0])?;
        return ret(p.fds.lock().unwrap().insert(f, false)? as u64);
    }
    let flags = if nr == 292 { a[2] as u32 } else { 0 };
    let (old, new) = (a[0] as u32, a[1] as u32);
    if flags & !O_CLOEXEC != 0 || nr == 292 && old == new {
        return Err(EINVAL);
    }
    if old == new {
        p.fd(a[0])?;
        return ret(new as u64);
    }
    if new as usize >= crate::rlimit::nofile() {
        return Err(EBADF);
    }
    let file = p.fd(a[0])?;
    let cloexec = flags & O_CLOEXEC != 0;
    p.fds
        .lock()
        .unwrap()
        .set(new as i32, FdEntry { file, cloexec });
    ret(new as u64)
}

/// close_range(first, last, flags).
pub fn close_range(p: &Process, a: [u64; 6]) -> R<Flow> {
    const UNSHARE: u32 = 2; // shortcut: ignored, a thread's table is never split off
    const CLOEXEC: u32 = 4;
    let (first, last, flags) = (a[0] as u32 as usize, a[1] as u32 as usize, a[2] as u32);
    if flags & !(UNSHARE | CLOEXEC) != 0 || first > last {
        return Err(EINVAL);
    }
    let mut t = p.fds.lock().unwrap();
    let end = last.saturating_add(1).min(t.fds.len());
    for fd in first..end {
        if flags & CLOEXEC != 0 {
            if let Some(e) = t.fds[fd].as_mut() {
                e.cloexec = true;
            }
        } else if let Some(e) = t.take(fd) {
            crate::locks::fd_closed(&e.file);
        }
    }
    ret(0)
}

/// An fd that stands for a file's data or metadata (O_PATH ones do not).
fn real_fd(p: &Process, fd: u64) -> R<Arc<OpenFile>> {
    let f = p.fd(fd)?;
    if f.is_path() {
        return Err(EBADF);
    }
    Ok(f)
}

/// fsync 74, fdatasync 75, syncfs 306.
pub fn sync(p: &Process, nr: u64, a: [u64; 6]) -> R<Flow> {
    let f = real_fd(p, a[0])?;
    if nr == 306 {
        return ret(0); // shortcut: would need every open upper file
    }
    match &f.kind {
        FileKind::Host { .. }
        | FileKind::Empty { .. }
        | FileKind::Dir { .. }
        | FileKind::Mem { .. } => fsync(&f, nr == 75)?,
        // pipes, sockets, devices have nothing to flush
        _ => return Err(EINVAL),
    }
    ret(0)
}

/// fsync/fdatasync: FlushFileBuffers on the host file (durability for databases).
pub(crate) fn fsync(f: &OpenFile, data_only: bool) -> R<()> {
    if let FileKind::Host { file, .. } = &f.kind
        && f.writable()
    {
        sync_body(file, data_only)?;
    }
    Ok(())
}

fn sync_body(b: &engine_vfs::body::Body, data_only: bool) -> R<()> {
    let r = match b.opened() {
        None => return Ok(()), // its commits are written through
        Some(f) if data_only => f.sync_data(),
        Some(f) => f.sync_all(),
    };
    r.map_err(|e| engine_vfs::overlay::io_errno(&e))
}

/// sync_file_range 277, fadvise64 221, readahead 187: hints, but with Linux's checks.
pub fn advise(p: &Process, nr: u64, a: [u64; 6]) -> R<Flow> {
    let f = real_fd(p, a[0])?;
    let stream = matches!(f.kind, FileKind::Pipe(_) | FileKind::Stdio(_));
    match nr {
        277 => {
            let (off, len) = (a[1] as i64, a[2] as i64);
            if a[3] & !7 != 0 || off < 0 || len < 0 || off.checked_add(len).is_none() {
                return Err(EINVAL);
            }
            if !matches!(
                f.kind,
                FileKind::Host { .. } | FileKind::Empty { .. } | FileKind::Dir { .. }
            ) {
                return Err(ESPIPE);
            }
        }
        221 => {
            if stream {
                return Err(ESPIPE);
            }
            if (a[2] as i64) < 0 || a[3] as u32 > 5 {
                return Err(EINVAL);
            }
        }
        _ => {
            if !f.readable() {
                return Err(EBADF);
            }
            if !matches!(
                f.kind,
                FileKind::Host { .. } | FileKind::Empty { .. } | FileKind::Mem { .. }
            ) {
                return Err(EINVAL);
            }
        }
    }
    ret(0)
}

const FALLOC_KEEP_SIZE: u64 = 1;
const FALLOC_PUNCH_HOLE: u64 = 2;
const FALLOC_ZERO_RANGE: u64 = 0x10;

/// fallocate(fd, mode, offset, len). Modes 0, KEEP_SIZE, PUNCH_HOLE, ZERO_RANGE, as
/// tmpfs and ext4 have them. shortcuts: only whole 64 KiB give their space back; a sparse
/// file that is not empty gets none before it is written (ZERO_RANGE even makes a hole), only
/// ENOSPC comes at once; COLLAPSE/INSERT_RANGE are EOPNOTSUPP.
pub fn fallocate(p: &Process, a: [u64; 6]) -> R<Flow> {
    let f = real_fd(p, a[0])?;
    let (mode, off, len) = (a[1], a[2] as i64, a[3] as i64);
    if off < 0 || len <= 0 {
        return Err(EINVAL);
    }
    let punch = mode & FALLOC_PUNCH_HOLE != 0;
    let zero = mode & FALLOC_ZERO_RANGE != 0;
    if mode & !(FALLOC_KEEP_SIZE | FALLOC_PUNCH_HOLE | FALLOC_ZERO_RANGE) != 0
        || punch && (zero || mode & FALLOC_KEEP_SIZE == 0)
    {
        return Err(EOPNOTSUPP);
    }
    if matches!(f.kind, FileKind::Socket(_) | FileKind::Unix(_)) {
        return Err(ENODEV); // whatever it was opened for
    }
    if !f.writable() {
        return Err(EBADF);
    }
    let (file, comps, node, quota) = match &f.kind {
        FileKind::Host {
            file,
            comps,
            node,
            quota,
        } => (file, comps, node, quota),
        FileKind::Pipe(_) => return Err(ESPIPE),
        _ => return Err(ENODEV),
    };
    // ext4's largest file
    let end = off
        .checked_add(len)
        .filter(|&e| e <= 1 << 44)
        .ok_or(EFBIG)? as u64;
    let size = f.size();
    if let Some(s) = &f.seals {
        use crate::memfd::*;
        let s = s.get();
        if punch && s & (SEAL_WRITE | SEAL_FUTURE_WRITE) != 0 || end > size && s & SEAL_GROW != 0 {
            return Err(EPERM);
        }
    }
    drop_privs(p, comps, node)?;
    // even where nothing changes (KEEP_SIZE), the file counts as written
    file.touch()?;
    // Windows refuses what a file that is not sparse has no space for; a limit counts holes
    let limited = quota.as_ref().is_some_and(|q| q.space().is_some());
    if !punch && !limited && node.layer != engine_vfs::hostfs::HOST {
        let missing = file.missing(off as u64, end);
        if missing > 0 && missing > p.vfs.ov.space(node).2 {
            return Err(ENOSPC);
        }
    }
    if (punch || zero) && !zeroed(p, file, off as u64, end.min(size), punch)? {
        let zeros = [0u8; 1 << 16];
        let mut at = off as u64;
        while at < end.min(size) {
            let n = zeros.len().min((end.min(size) - at) as usize);
            file.write_at(&zeros[..n], at)?;
            at += n as u64;
        }
    }
    if mode & FALLOC_KEEP_SIZE == 0 && end > size {
        crate::sys::resize(p, &f, end, false)?;
    }
    ret(0)
}

/// Has Windows made [from, to) of the file zeros? With `punch` they shall take no space.
fn zeroed(p: &Process, b: &engine_vfs::body::Body, from: u64, to: u64, punch: bool) -> R<bool> {
    use engine_vfs::sparse;
    if from >= to {
        return Ok(true);
    }
    if b.small(|_| ())?.is_some() {
        return Ok(false);
    }
    let file = b.file()?;
    let unit = from.next_multiple_of(sparse::UNIT) + sparse::UNIT;
    if punch && unit <= to && crate::memory::change_mapped(p, file, || sparse::set(file)).is_ok() {
        use engine_cpu::section::{file_id, tell_mapped};
        // a mapping from before it was sparse can write into the hole
        // shortcut: not seen if only another process has one
        if p.mem.writable_view_of(file_id(file)) {
            tell_mapped(file);
        }
    }
    Ok(crate::memory::change_mapped(p, file, || sparse::zero(file, from, to)).is_ok())
}

/// cachestat(fd, *range{off, len}, *stat{5 x u64}, flags): everything counts as cached.
pub fn cachestat(p: &Process, a: [u64; 6]) -> R<Flow> {
    let f = real_fd(p, a[0])?;
    let [off, len]: [u64; 2] = read_val(&p.mem, a[1])?;
    if a[3] != 0 {
        return Err(EINVAL);
    }
    let size = f.size();
    let end = match len {
        0 => size,
        l => off.saturating_add(l).min(size),
    };
    let pages = end.saturating_sub(off & !0xfff).div_ceil(4096);
    write_val(&p.mem, a[2], &[pages, 0, 0, 0, 0])?;
    ret(0)
}

/// The filesystem types of /proc/filesystems, for sysfs(2).
const FS_TYPES: [&[u8]; 3] = [b"proc", b"tmpfs", b"overlay"];

/// sysfs(1, name) -> index, sysfs(2, index, buf), sysfs(3) -> count.
pub fn sysfs(p: &Process, a: [u64; 6]) -> R<Flow> {
    match a[0] {
        1 => {
            let name = cstr(&p.mem, a[1], 4096)?;
            let i = FS_TYPES.iter().position(|t| *t == name);
            ret(i.ok_or(EINVAL)? as u64)
        }
        2 => {
            let name = FS_TYPES.get(a[1] as usize).ok_or(EINVAL)?;
            write(&p.mem, a[2], &[name, &b"\0"[..]].concat())?;
            ret(0)
        }
        3 => ret(FS_TYPES.len() as u64),
        _ => Err(EINVAL),
    }
}

/// ustat(dev, *ustat{i32 f_tfree; u64 f_tinode; char f_fname[6], f_fpack[6]}).
pub fn ustat(p: &Process, a: [u64; 6]) -> R<Flow> {
    let dev = a[0] as u32 as u64;
    let ov = &p.vfs.ov;
    if dev != engine_vfs::overlay::ROOT_DEV && !ov.mounted().iter().any(|m| m.dev == dev) {
        return Err(EINVAL);
    }
    let (_, _, free) = ov.space(&ov.root()?);
    write_val(
        &p.mem,
        a[1],
        &[(free / 4096).min(i32::MAX as u64), 1 << 19, 0, 0],
    )?;
    ret(0)
}
