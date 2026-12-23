//! Linux AIO (A14). An operation is carried out at io_submit (as Linux does for buffered
//! files) and its event queued; only POLL waits, in a thread of its own. The context is a
//! real guest page with Linux's ring, since libaio also takes events from it without a call.
//! shortcuts: a read from an empty pipe or socket blocks io_submit; aio-max-nr is counted
//! per process.
use crate::events::{EPOLLERR, EPOLLHUP, readiness};
use crate::guest::{drain, fill, read_val, slice, write_val};
use crate::sys::{fsync, restore_mask, swap_mask};
use crate::vfs::{FileKind, OpenFile};
use crate::waiter::{Waiters, Wake};
use crate::{Flow, Process, R};
use engine_abi::errno::*;
use engine_abi::flags::{PROT_READ, PROT_WRITE};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const MAX_NR: u64 = 65536; // fs.aio-max-nr
/// struct aio_ring: id, nr, head, tail, magic, compat, incompat, header_length.
const HEADER: u64 = 32;
const EVENT: u64 = 32;
const HEAD: u64 = 8;
const TAIL: u64 = 12;

/// struct iocb
#[repr(C)]
#[derive(Clone, Copy)]
struct Iocb {
    data: u64,
    key: u32,
    rw_flags: u32,
    opcode: u16,
    prio: i16,
    fd: u32,
    buf: u64,
    nbytes: u64,
    offset: i64,
    reserved2: u64,
    flags: u32,
    resfd: u32,
}

#[derive(Default)]
struct Cancel {
    cancelled: AtomicBool,
    wake: OnceLock<Arc<Wake>>,
}

impl Cancel {
    fn cancel(&self) {
        self.cancelled.store(true, SeqCst);
        if let Some(w) = self.wake.get() {
            w.set();
        }
    }
}

/// A POLL that waits.
struct Poll {
    /// Guest address of its iocb, and its aio_data.
    iocb: u64,
    data: u64,
    resfd: Option<Arc<OpenFile>>,
    cancel: Arc<Cancel>,
}

#[derive(Default)]
struct State {
    tail: u32,
    /// Submitted operations without an event yet; each holds a slot of the ring.
    busy: u32,
    dead: bool,
    polls: Vec<Poll>,
}

struct Context {
    ring: u64,
    size: u64,
    /// Events the ring has room for, plus one.
    nr: u32,
    /// nr_events of io_setup.
    max: u32,
    st: Mutex<State>,
    waiters: Arc<Waiters>,
}

/// A process's contexts, by ring address. fork does not pass them on.
#[derive(Default)]
pub struct Contexts(Mutex<BTreeMap<u64, Arc<Context>>>);

impl Contexts {
    fn get(&self, id: u64) -> R<Arc<Context>> {
        self.0.lock().unwrap().get(&id).cloned().ok_or(EINVAL)
    }

    /// execve: the rings go with the old memory.
    pub fn clear(&self) {
        let old = std::mem::take(&mut *self.0.lock().unwrap());
        old.values().for_each(|c| c.kill());
    }
}

/// Adds 1 to the eventfd of IOCB_FLAG_RESFD.
fn signal(resfd: &Option<Arc<OpenFile>>) {
    if let Some(f) = resfd
        && let FileKind::EventFd(e) = &f.kind
    {
        let _ = e.write(1);
        f.edge(0);
    }
}

impl Context {
    fn kill(&self) {
        let mut st = self.st.lock().unwrap();
        st.dead = true;
        st.busy -= st.polls.len() as u32;
        st.polls.drain(..).for_each(|x| x.cancel.cancel());
        drop(st);
        self.waiters.notify();
    }

    /// Puts an event into the ring, into the slot that `reserve` held for it.
    fn post(&self, p: &Process, st: &mut State, event: [u64; 4]) {
        let at = self.ring + HEADER + st.tail as u64 * EVENT;
        let _ = write_val(&p.mem, at, &event);
        st.tail = (st.tail + 1) % self.nr;
        st.busy -= 1;
        let _ = write_val(&p.mem, self.ring + TAIL, &st.tail);
    }

    fn complete(&self, p: &Process, event: [u64; 4], resfd: &Option<Arc<OpenFile>>) {
        self.post(p, &mut self.st.lock().unwrap(), event);
        self.waiters.notify();
        signal(resfd);
    }

    /// Holds a slot for one operation. The head is the guest's: only its remainder counts.
    fn reserve(&self, p: &Process) -> R<()> {
        let mut st = self.st.lock().unwrap();
        if st.dead {
            return Err(EINVAL);
        }
        let head: u32 = read_val(&p.mem, self.ring + HEAD)?;
        let used = (st.tail + self.nr - head % self.nr) % self.nr;
        if used + st.busy >= self.nr - 1 {
            return Err(EAGAIN);
        }
        st.busy += 1;
        Ok(())
    }

    /// Gives back the slot of an operation that was not started.
    fn release(&self) {
        self.st.lock().unwrap().busy -= 1;
        self.waiters.notify();
    }

    /// io_destroy: operations that other threads are still carrying out write into the
    /// ring, so it must stay mapped until they have.
    fn drain(&self, p: &Process) {
        let _reg = self.waiters.join();
        // zapped: exec ends this thread, and takes the memory with it
        while self.st.lock().unwrap().busy > 0 && !p.zapped() {
            crate::waiter::sleep(&[], None);
        }
    }

    /// Moves at most `max` events from the ring to `out`.
    fn take(&self, p: &Process, st: &State, out: u64, max: u64) -> R<u64> {
        let mut head = read_val::<u32>(&p.mem, self.ring + HEAD)? % self.nr;
        let mut n = 0;
        while n < max && head != st.tail {
            let at = self.ring + HEADER + head as u64 * EVENT;
            let moved = read_val::<[u64; 4]>(&p.mem, at)
                .and_then(|e| write_val(&p.mem, out.wrapping_add(n * EVENT), &e));
            if let Err(e) = moved {
                if n == 0 {
                    return Err(e);
                }
                break;
            }
            head = (head + 1) % self.nr;
            n += 1;
        }
        write_val(&p.mem, self.ring + HEAD, &head)?;
        Ok(n)
    }
}

fn setup(p: &Process, nr: u32, ctxp: u64) -> R<u64> {
    let old: u64 = read_val(&p.mem, ctxp)?;
    if old != 0 || nr == 0 {
        return Err(EINVAL);
    }
    // Linux's sizes: room for twice what was asked, at least for 8 per CPU, in whole pages
    let cpus = std::thread::available_parallelism().map_or(1, |n| n.get() as u32);
    let slots = nr.max(cpus * 4).wrapping_mul(2);
    if slots as u64 > 0x1000_0000 / EVENT {
        return Err(EINVAL);
    }
    let mut all = p.aio.0.lock().unwrap();
    let used: u64 = all.values().map(|c| c.max as u64).sum();
    if used + nr as u64 > MAX_NR {
        return Err(EAGAIN);
    }
    let size = engine_cpu::mem::page_up(HEADER + EVENT * (slots as u64 + 2));
    let ring = p
        .mem
        .map(0, size, PROT_READ | PROT_WRITE, false, false, "[aio]")?;
    let events = ((size - HEADER) / EVENT) as u32;
    let header: [u32; 8] = [u32::MAX, events, 0, 0, 0xa10a10a1, 1, 0, HEADER as u32];
    if let Err(e) = write_val(&p.mem, ring, &header).and_then(|_| write_val(&p.mem, ctxp, &ring)) {
        let _ = p.mem.unmap(ring, size);
        return Err(e);
    }
    let ctx = Context {
        ring,
        size,
        nr: events,
        max: nr,
        st: Default::default(),
        waiters: Default::default(),
    };
    all.insert(ring, Arc::new(ctx));
    Ok(0)
}

fn destroy(p: &Process, id: u64) -> R<u64> {
    let ctx = p.aio.0.lock().unwrap().remove(&id).ok_or(EINVAL)?;
    ctx.kill();
    ctx.drain(p);
    let _ = p.mem.unmap(ctx.ring, ctx.size);
    Ok(0)
}

/// PREAD, PWRITE, PREADV, PWRITEV. Err = io_submit fails; Ok = the event's result.
fn rw(p: &Process, f: &OpenFile, cb: &Iocb) -> R<i64> {
    let write = matches!(cb.opcode, 1 | 8);
    // RWF_HIPRI, DSYNC, SYNC, NOWAIT, APPEND
    if cb.rw_flags & !0x1f != 0 {
        return Err(EOPNOTSUPP);
    }
    if if write { !f.writable() } else { !f.readable() } {
        return Err(EBADF);
    }
    if matches!(f.kind, FileKind::Host { .. } | FileKind::Empty { .. }) && cb.offset < 0 {
        return Err(EINVAL);
    }
    let off = Some(cb.offset as u64);
    let r = if cb.opcode >= 7 {
        if cb.nbytes > 1024 {
            return Err(EINVAL);
        }
        slice(&p.mem, cb.buf, cb.nbytes as usize * 16)?; // a bad iovec array fails the submit
        p.rw_vec(cb.fd as u64, cb.buf, cb.nbytes, off, write)
            .map(|f| match f {
                Flow::Ret(n) => n as usize,
                _ => 0,
            })
    } else if write {
        let n = cb.nbytes.min(0x7fff_f000) as usize;
        drain(&p.mem, cb.buf, n, f.direct_io(true), |b| f.write(b, off))
    } else {
        let n = cb.nbytes.min(0x7fff_f000) as usize;
        fill(&p.mem, cb.buf, n, f.direct_io(false), |b| f.read(b, off))
    };
    // RWF_DSYNC 2, RWF_SYNC 4
    let r = r.and_then(|n| {
        if write && cb.rw_flags & 6 != 0 {
            fsync(f, cb.rw_flags & 4 == 0)?;
        }
        Ok(n)
    });
    Ok(r.map_or_else(|e| -(e as i64), |n| n as i64))
}

/// IOCB_CMD_POLL: done at once if ready, else by a thread that waits.
fn poll(
    p: &Arc<Process>,
    ctx: &Arc<Context>,
    f: Arc<OpenFile>,
    at: u64,
    cb: &Iocb,
    resfd: Option<Arc<OpenFile>>,
) -> R<()> {
    if cb.buf > 0xffff || cb.offset != 0 || cb.nbytes != 0 || cb.rw_flags != 0 {
        return Err(EINVAL);
    }
    let want = cb.buf as u32 | EPOLLERR | EPOLLHUP;
    let ready = readiness(&f, want) & want;
    if ready != 0 {
        ctx.complete(p, [cb.data, at, ready as u64, 0], &resfd);
        return Ok(());
    }
    let cancel = Arc::new(Cancel::default());
    let mut st = ctx.st.lock().unwrap();
    if st.dead {
        return Err(EINVAL);
    }
    st.polls.push(Poll {
        iocb: at,
        data: cb.data,
        resfd,
        cancel: cancel.clone(),
    });
    drop(st);
    let (ctx, p) = (ctx.clone(), Arc::downgrade(p));
    std::thread::spawn(move || {
        let _ = cancel.wake.set(crate::signal::thread_sig().wake.clone());
        while !cancel.cancelled.load(SeqCst) {
            let ready = readiness(&f, want) & want;
            if ready == 0 {
                crate::events::block_on(&f, want, None);
                continue;
            }
            let Some(p) = p.upgrade() else { return };
            let mut st = ctx.st.lock().unwrap();
            // gone = cancelled meanwhile
            let mine = |x: &Poll| Arc::ptr_eq(&x.cancel, &cancel);
            if let Some(i) = st.polls.iter().position(mine) {
                let x = st.polls.swap_remove(i);
                ctx.post(&p, &mut st, [x.data, x.iocb, ready as u64, 0]);
                drop(st);
                ctx.waiters.notify();
                signal(&x.resfd);
            }
            return;
        }
    });
    Ok(())
}

fn submit_one(p: &Arc<Process>, ctx: &Arc<Context>, at: u64) -> R<()> {
    let cb: Iocb = read_val(&p.mem, at)?;
    if cb.reserved2 != 0 || (cb.nbytes as i64) < 0 {
        return Err(EINVAL);
    }
    ctx.reserve(p)?;
    start(p, ctx, at, &cb).inspect_err(|_| ctx.release())
}

/// What follows the reservation; Err = nothing was started.
fn start(p: &Arc<Process>, ctx: &Arc<Context>, at: u64, cb: &Iocb) -> R<()> {
    let f = p.fd(cb.fd as u64)?;
    let mut resfd = None;
    if cb.flags & 1 != 0 {
        let e = p.fd(cb.resfd as u64)?;
        if !matches!(e.kind, FileKind::EventFd(_)) {
            return Err(EINVAL);
        }
        resfd = Some(e);
    }
    write_val(&p.mem, at + 8, &0u32)?; // aio_key = KIOCB_KEY
    let res = match cb.opcode {
        0 | 1 | 7 | 8 => rw(p, &f, cb)?,
        // FSYNC, FDSYNC
        2 | 3 => {
            if cb.buf != 0 || cb.offset != 0 || cb.nbytes != 0 || cb.rw_flags != 0 {
                return Err(EINVAL);
            }
            if !matches!(
                f.kind,
                FileKind::Host { .. } | FileKind::Empty { .. } | FileKind::Dir { .. }
            ) {
                return Err(EINVAL);
            }
            fsync(&f, cb.opcode == 3).map_or_else(|e| -(e as i64), |_| 0)
        }
        5 => return poll(p, ctx, f, at, cb, resfd),
        // IOCB_CMD_NOOP too: Linux has no case for it
        _ => return Err(EINVAL),
    };
    ctx.complete(p, [cb.data, at, res as u64, 0], &resfd);
    Ok(())
}

fn submit(p: &Arc<Process>, id: u64, nr: i64, iocbpp: u64) -> R<u64> {
    if nr < 0 {
        return Err(EINVAL);
    }
    let ctx = p.aio.get(id)?;
    let nr = (nr as u64).min(ctx.nr as u64);
    for i in 0..nr {
        let r = read_val(&p.mem, iocbpp.wrapping_add(i * 8)).and_then(|at| submit_one(p, &ctx, at));
        if let Err(e) = r {
            return if i == 0 { Err(e) } else { Ok(i) };
        }
    }
    Ok(nr)
}

fn getevents(
    p: &Process,
    id: u64,
    min: i64,
    nr: i64,
    out: u64,
    timeout: Option<Duration>,
) -> R<u64> {
    let ctx = p.aio.get(id)?;
    if min < 0 || min > nr {
        return Err(EINVAL);
    }
    let (min, nr) = (min as u64, nr as u64);
    let deadline = crate::signal::deadline(timeout);
    let _reg = ctx.waiters.join();
    let mut got = 0;
    loop {
        let st = ctx.st.lock().unwrap();
        if st.dead {
            return if got > 0 { Ok(got) } else { Err(EINVAL) };
        }
        match ctx.take(p, &st, out.wrapping_add(got * EVENT), nr - got) {
            Ok(n) => got += n,
            Err(e) if got == 0 => return Err(e),
            Err(_) => return Ok(got),
        }
        if got >= min {
            return Ok(got);
        }
        drop(st);
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Ok(got);
        }
        if p.signal_pending() {
            return if got > 0 { Ok(got) } else { Err(EINTR) };
        }
        crate::waiter::sleep(&[], deadline);
    }
}

fn cancel(p: &Process, id: u64, iocb: u64) -> R<u64> {
    if read_val::<u32>(&p.mem, iocb.wrapping_add(8))? != 0 {
        return Err(EINVAL);
    }
    let ctx = p.aio.get(id)?;
    let mut st = ctx.st.lock().unwrap();
    let i = st.polls.iter().position(|x| x.iocb == iocb).ok_or(EINVAL)?;
    let x = st.polls.swap_remove(i);
    x.cancel.cancel();
    ctx.post(p, &mut st, [x.data, x.iocb, 0, 0]);
    drop(st);
    ctx.waiters.notify();
    signal(&x.resfd);
    Err(EINPROGRESS) // Linux: the event comes through the ring
}

fn timeout(p: &Process, addr: u64) -> R<Option<Duration>> {
    if addr == 0 {
        return Ok(None);
    }
    let [s, n]: [i64; 2] = read_val(&p.mem, addr)?;
    Ok(Some(if s < 0 {
        Duration::ZERO
    } else {
        Duration::new(s as u64, n.clamp(0, 999_999_999) as u32)
    }))
}

/// Syscalls 206 to 210 and io_pgetevents (333).
pub fn call(p: &Arc<Process>, nr: u64, a: [u64; 6]) -> R<Flow> {
    let events = |t| getevents(p, a[0], a[1] as i64, a[2] as i64, a[3], t);
    match nr {
        206 => setup(p, a[0] as u32, a[1]),
        207 => destroy(p, a[0]),
        208 => events(timeout(p, a[4])?),
        209 => submit(p, a[0], a[1] as i64, a[2]),
        210 => cancel(p, a[0], a[1]),
        _ => {
            let t = timeout(p, a[4])?;
            let mut old = None;
            if a[5] != 0 {
                // struct __aio_sigset: the mask and its size
                let [set, size]: [u64; 2] = read_val(&p.mem, a[5])?;
                if set != 0 {
                    if size != 8 {
                        return Err(EINVAL);
                    }
                    old = swap_mask(p, set)?;
                }
            }
            let r = events(t).map(Flow::Ret);
            restore_mask(old, &r);
            return r;
        }
    }
    .map(Flow::Ret)
}
