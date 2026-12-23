//! splice(275), tee(276), copy_file_range(326) (A13). vmsplice(278) is writev/readv
//! (sys.rs). No zero-copy: bytes go through a bounce buffer, the semantics
//! (which fds are allowed, offset pointers, short counts) follow Linux.
use crate::guest::{read_val, write_val};
use crate::vfs::{Dev, FileKind, OpenFile};
use crate::{Flow, Process, R};
use engine_abi::errno::*;
use engine_abi::flags::O_APPEND;
use std::sync::Arc;
use std::sync::atomic::Ordering;

const SPLICE_F_NONBLOCK: u64 = 2;
const CHUNK: usize = 1 << 20;

fn is_pipe(f: &OpenFile) -> bool {
    matches!(f.kind, FileKind::Pipe(_) | FileKind::Stdio(_))
}

fn is_file(f: &OpenFile) -> bool {
    matches!(
        f.kind,
        FileKind::Host { .. } | FileKind::Empty { .. } | FileKind::Mem { .. }
    )
}

fn ret(n: usize) -> R<Flow> {
    Ok(Flow::Ret(n as u64))
}

/// Both ends of one pipe (or FIFO)?
fn same_pipe(a: &OpenFile, b: &OpenFile) -> bool {
    matches!((&a.kind, &b.kind), (FileKind::Pipe(a), FileKind::Pipe(b)) if a.same(b))
}

/// What splice can read from (`out` false) or write to.
fn spliceable(f: &OpenFile, out: bool) -> bool {
    match f.kind {
        FileKind::Host { .. }
        | FileKind::Pipe(_)
        | FileKind::Stdio(_)
        | FileKind::Socket(_)
        | FileKind::Unix(_)
        | FileKind::Pty(_) => true,
        FileKind::Netlink(_) => out,
        FileKind::Empty { .. } | FileKind::Mem { .. } | FileKind::Dev(Dev::Zero) => !out,
        FileKind::Dev(Dev::Null) => out,
        _ => false,
    }
}

/// Offset from a guest `loff_t *` (None = use the file position).
fn off_ptr(p: &Process, f: &OpenFile, ptr: u64) -> R<Option<u64>> {
    if ptr == 0 {
        return Ok(None);
    }
    if is_pipe(f) {
        return Err(ESPIPE);
    }
    let o: i64 = read_val(&p.mem, ptr)?;
    if o < 0 {
        return Err(EINVAL);
    }
    Ok(Some(o as u64))
}

/// Moves up to `len` bytes `inp` -> `out`. A file input advances only by what was
/// written (like sendfile); bytes taken from a pipe are written whole.
fn xfer(
    p: &Process,
    inp: &Arc<OpenFile>,
    in_ptr: u64,
    out: &Arc<OpenFile>,
    out_ptr: u64,
    len: usize,
) -> R<usize> {
    let (oin, oout) = (off_ptr(p, inp, in_ptr)?, off_ptr(p, out, out_ptr)?);
    let mut buf = vec![0u8; len.min(CHUNK)];
    let start = oin.unwrap_or_else(|| *inp.pos.lock().unwrap());
    let n = if is_file(inp) {
        inp.read(&mut buf, Some(start))?
    } else {
        inp.read(&mut buf, None).map_err(|e| match e {
            ENOTCONN => EINVAL, // an unconnected socket has nothing to splice
            e => e,
        })?
    };
    if n == 0 {
        return Ok(0);
    }
    let mut w = 0;
    while w < n {
        match out.write(&buf[w..n], oout.map(|o| o + w as u64)) {
            Ok(0) => break,
            Ok(k) => w += k,
            Err(e) if w == 0 => return Err(e),
            // shortcut: pipe bytes already read are dropped if a later write fails.
            Err(_) => break,
        }
        if is_file(inp) {
            break; // the unsent rest stays in the file
        }
    }
    if let Some(o) = oout {
        write_val(&p.mem, out_ptr, &(o + w as u64))?;
    }
    if is_file(inp) {
        match oin {
            Some(o) => write_val(&p.mem, in_ptr, &(o + w as u64))?,
            None => *inp.pos.lock().unwrap() = start + w as u64,
        }
    }
    Ok(w)
}

pub fn call(p: &Process, nr: u64, a: [u64; 6]) -> R<Flow> {
    match nr {
        // splice(fd_in, off_in, fd_out, off_out, len, flags)
        275 => {
            let (inp, out) = (p.fd(a[0])?, p.fd(a[2])?);
            if !inp.readable() || !out.writable() {
                return Err(EBADF);
            }
            if a[5] & !0xf != 0
                || !is_pipe(&inp) && !is_pipe(&out)
                || !spliceable(&inp, false)
                || !spliceable(&out, true)
                || same_pipe(&inp, &out)
                || out.flags.load(Ordering::Relaxed) & O_APPEND != 0
            {
                return Err(EINVAL);
            }
            if let FileKind::Pipe(h) = &inp.kind
                && a[5] & SPLICE_F_NONBLOCK != 0
                && h.peek(&mut [0])?.is_none()
            {
                return Err(EAGAIN);
            }
            ret(xfer(p, &inp, a[1], &out, a[3], a[4] as usize)?)
        }
        // tee(fd_in, fd_out, len, flags): copy without consuming
        276 => {
            let (inp, out) = (p.fd(a[0])?, p.fd(a[1])?);
            if !inp.readable() || !out.writable() {
                return Err(EBADF);
            }
            let (FileKind::Pipe(hi), FileKind::Pipe(_)) = (&inp.kind, &out.kind) else {
                return Err(EINVAL);
            };
            if a[3] & !0xf != 0 || same_pipe(&inp, &out) {
                return Err(EINVAL);
            }
            let mut buf = vec![0u8; (a[2] as usize).min(CHUNK)];
            if buf.is_empty() {
                return ret(0);
            }
            let n = loop {
                match hi.peek(&mut buf)? {
                    Some(0) => return ret(0), // writer gone: EOF
                    Some(n) => break n,
                    None if inp.nonblock() || a[3] & SPLICE_F_NONBLOCK != 0 => {
                        return Err(EAGAIN);
                    }
                    None if crate::signal::interrupted() => return Err(EINTR),
                    None => crate::events::block_on(&inp, crate::events::EPOLLIN, None),
                }
            };
            ret(out.write(&buf[..n], None)?)
        }
        // copy_file_range(fd_in, off_in, fd_out, off_out, len, flags)
        326 => {
            if a[5] != 0 {
                return Err(EINVAL);
            }
            let (inp, out) = (p.fd(a[0])?, p.fd(a[2])?);
            let append = out.flags.load(Ordering::Relaxed) & O_APPEND != 0;
            if !inp.readable() || !out.writable() || append {
                return Err(EBADF);
            }
            if matches!(inp.kind, FileKind::Dir { .. }) || matches!(out.kind, FileKind::Dir { .. })
            {
                return Err(EISDIR);
            }
            if !is_file(&inp) || !matches!(out.kind, FileKind::Host { .. }) {
                return Err(EINVAL);
            }
            // a negative offset is one that something added to it wraps around
            let off = |f, at| match off_ptr(p, f, at) {
                Err(EINVAL) if a[4] != 0 => Err(EOVERFLOW),
                r => r,
            };
            let from = off(&inp, a[1])?.unwrap_or_else(|| *inp.pos.lock().unwrap());
            let to = off(&out, a[3])?.unwrap_or_else(|| *out.pos.lock().unwrap());
            if from.checked_add(a[4]).is_none() || to.checked_add(a[4]).is_none() {
                return Err(EOVERFLOW);
            }
            let n = a[4].min(inp.size().saturating_sub(from));
            if let (FileKind::Host { node: x, .. }, FileKind::Host { node: y, .. }) =
                (&inp.kind, &out.kind)
                && x.st_ino() == y.st_ino()
                && to < from + n
                && from < to + n
            {
                return Err(EINVAL); // onto itself
            }
            // Loop to `len` (bounded: a signal is noticed within 16 MiB).
            // xfer re-reads and advances the guest offsets (or file positions) each round.
            let (mut done, len) = (0usize, (a[4] as usize).min(16 << 20));
            while done < len {
                match xfer(p, &inp, a[1], &out, a[3], len - done) {
                    Ok(0) => break,
                    Ok(n) => done += n,
                    Err(e) if done == 0 => return Err(e),
                    Err(_) => break,
                }
            }
            ret(done)
        }
        _ => Err(ENOSYS),
    }
}
