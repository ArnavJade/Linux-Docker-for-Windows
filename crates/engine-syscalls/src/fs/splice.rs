//! splice(275), tee(276), copy_file_range(326) (A13). vmsplice(278) is writev/readv
//! (files.rs). No zero-copy: bytes go through a bounce buffer, the semantics
//! (which fds are allowed, offset pointers, short counts) follow Linux.
use crate::events::{EPOLLERR, EPOLLIN, EPOLLOUT, block_on};
use crate::guest::{read_val, write_val};
use crate::ring::Pipe;
use crate::vfs::{Dev, FileKind, OpenFile};
use crate::{Flow, Process, R};
use engine_abi::errno::*;
use engine_abi::flags::O_APPEND;
use std::sync::Arc;
use std::sync::atomic::Ordering;

const SPLICE_F_NONBLOCK: u64 = 2;
const CHUNK: usize = 1 << 20;
const MSG_PEEK: u32 = 2;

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

/// Waits for data in the input pipe and copies it, not consuming; 0 = writer gone.
fn peek_wait(inp: &Arc<OpenFile>, h: &Pipe, buf: &mut [u8], nb: bool) -> R<usize> {
    loop {
        match h.peek(buf)? {
            Some(n) => return Ok(n),
            None if nb || inp.nonblock() => return Err(EAGAIN),
            None if crate::signal::interrupted() => return Err(EINTR),
            None => block_on(inp, EPOLLIN, None),
        }
    }
}

/// Free bytes of an output pipe, waiting for some: what does not fit stays in the input.
fn room(out: &Arc<OpenFile>, h: &Pipe, nb: bool) -> R<usize> {
    loop {
        let gone = h.poll(EPOLLERR) != 0; // also maps the pipe, before its size is read
        match h.capacity() - h.len() {
            0 if gone => return Ok(1), // the write gets its EPIPE
            0 if nb || out.nonblock() => return Err(EAGAIN),
            0 if crate::signal::interrupted() => return Err(EINTR),
            0 => block_on(out, EPOLLOUT, None),
            n => return Ok(n),
        }
    }
}

/// recv() of a socket of either kind.
fn receive(inp: &OpenFile, buf: &mut [u8], flags: u32) -> R<usize> {
    match &inp.kind {
        FileKind::Socket(s) => s.recv(buf, flags, inp.nonblock(), None),
        FileKind::Unix(u) => Ok(u.recv(None, buf, flags, inp.nonblock())?.n),
        _ => Err(ENOTSOCK),
    }
}

/// Moves up to `len` bytes `inp` -> `out`. An input file, pipe or socket gives up only what
/// was written.
fn xfer(
    p: &Process,
    inp: &Arc<OpenFile>,
    in_ptr: u64,
    out: &Arc<OpenFile>,
    out_ptr: u64,
    len: usize,
    nb: bool,
) -> R<usize> {
    let (oin, oout) = (off_ptr(p, inp, in_ptr)?, off_ptr(p, out, out_ptr)?);
    let past_end = |o: u64| o.saturating_add(len as u64) > i64::MAX as u64;
    if [oin, oout].into_iter().flatten().any(past_end) {
        return Err(EINVAL);
    }
    let mut len = len.min(CHUNK);
    if len == 0 {
        return Ok(0);
    }
    if let FileKind::Pipe(h) = &out.kind {
        len = len.min(room(out, h, nb)?);
    }
    let mut buf = vec![0u8; len];
    let start = oin.unwrap_or_else(|| *inp.pos.lock().unwrap());
    let pipe = match &inp.kind {
        FileKind::Pipe(h) => Some(h),
        _ => None,
    };
    let sock = matches!(inp.kind, FileKind::Socket(_) | FileKind::Unix(_));
    let n = if let Some(h) = pipe {
        peek_wait(inp, h, &mut buf, nb)?
    } else if is_file(inp) {
        inp.read(&mut buf, Some(start))?
    } else if sock {
        receive(inp, &mut buf, MSG_PEEK).map_err(|e| match e {
            ENOTCONN => EINVAL, // an unconnected socket has nothing to splice
            e => e,
        })?
    } else {
        inp.read(&mut buf, None)?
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
            Err(_) => break,
        }
        if is_file(inp) {
            break; // the unsent rest stays in the file
        }
    }
    // shortcut: a second reader of the input pipe or socket can get the same bytes meanwhile.
    if let Some(h) = pipe
        && w > 0
    {
        h.read(&mut buf[..w], true)?;
    }
    let mut taken = 0;
    while sock && taken < w {
        match receive(inp, &mut buf[taken..w], 0) {
            Ok(0) | Err(_) => break, // reset meanwhile
            Ok(k) => taken += k,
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
            let nb = a[5] & SPLICE_F_NONBLOCK != 0;
            ret(xfer(p, &inp, a[1], &out, a[3], a[4] as usize, nb)?)
        }
        // tee(fd_in, fd_out, len, flags): copy without consuming
        276 => {
            let (inp, out) = (p.fd(a[0])?, p.fd(a[1])?);
            if !inp.readable() || !out.writable() {
                return Err(EBADF);
            }
            let (FileKind::Pipe(hi), FileKind::Pipe(ho)) = (&inp.kind, &out.kind) else {
                return Err(EINVAL);
            };
            if a[3] & !0xf != 0 || same_pipe(&inp, &out) {
                return Err(EINVAL);
            }
            if a[2] == 0 {
                return ret(0);
            }
            let nb = a[3] & SPLICE_F_NONBLOCK != 0;
            let mut buf = vec![0u8; (a[2] as usize).min(CHUNK).min(room(&out, ho, nb)?)];
            match peek_wait(&inp, hi, &mut buf, nb)? {
                0 => ret(0), // writer gone: EOF
                n => ret(out.write(&buf[..n], None)?),
            }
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
                match xfer(p, &inp, a[1], &out, a[3], len - done, false) {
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
