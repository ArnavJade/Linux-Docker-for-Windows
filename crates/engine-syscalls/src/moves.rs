//! Directories that were renamed. A working directory, a root or an open directory is known by
//! its path here, on Linux by its inode: every process of the container follows the renames
//! of all of them, from a log behind the process table (`proctab::moves`).
//! shortcut: renames made on the host's side of a bind mount are not in it, and a process that
//! looks up nothing while 32 directories are renamed misses some.
use crate::Process;
use crate::vfs::join;
use engine_vfs::overlay::{Comps, split};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU8, AtomicU32, Ordering::SeqCst};

const LOG: u32 = 32;
const ROOM: usize = 2032;

#[repr(C)]
pub(crate) struct Moves {
    last: AtomicU32,
    log: [Move; LOG as usize],
}

#[repr(C)]
struct Move {
    /// Its number, 0 while it is written.
    n: AtomicU32,
    exchange: AtomicU32,
    /// Lengths of the old and the new path, which follow each other in `bytes`.
    len: [AtomicU32; 2],
    bytes: [AtomicU8; ROOM],
}

/// The last move that this process has followed; None: it has not looked anything up yet.
static SEEN: Mutex<Option<u32>> = Mutex::new(None);

/// For a forked child, which gets the paths as they are after that move.
pub(crate) fn seen() -> u64 {
    SEEN.lock().unwrap().map_or(u64::MAX, u64::from)
}

pub(crate) fn inherit(seen: u64) {
    *SEEN.lock().unwrap() = u32::try_from(seen).ok();
}

/// Directory `from` is `to` now, and the other way round after an `exchange`.
pub(crate) fn note(p: &Process, from: &[Vec<u8>], to: &[Vec<u8>], exchange: bool) {
    let Some(m) = crate::proctab::moves() else {
        return;
    };
    let (from, to) = (join(from), join(to));
    if from.len() + to.len() > ROOM {
        return; // shortcut: such paths are not followed
    }
    catch_up(p); // else the first call would only learn where the log ends
    let n = m.last.fetch_add(1, SeqCst) + 1;
    let e = &m.log[(n % LOG) as usize];
    e.n.store(0, SeqCst);
    e.exchange.store(exchange as u32, SeqCst);
    e.len[0].store(from.len() as u32, SeqCst);
    e.len[1].store(to.len() as u32, SeqCst);
    for (d, s) in e.bytes.iter().zip(from.iter().chain(&to)) {
        d.store(*s, SeqCst);
    }
    e.n.store(n, SeqCst);
    catch_up(p);
}

/// Takes the renames since the last call into account.
pub(crate) fn catch_up(p: &Process) {
    let Some(m) = crate::proctab::moves() else {
        return;
    };
    let mut seen = SEEN.lock().unwrap();
    let last = m.last.load(SeqCst);
    let first = match seen.replace(last) {
        None => return,
        Some(s) if s == last => return,
        Some(s) => (s + 1).max((last + 1).saturating_sub(LOG)),
    };
    for (from, to, exchange) in (first..=last).filter_map(|n| m.log[(n % LOG) as usize].read(n)) {
        follow(p, &from, &to, exchange);
    }
}

impl Move {
    fn read(&self, n: u32) -> Option<(Comps, Comps, bool)> {
        // it has its number, but may still be on its way
        for _ in 0..100 {
            if self.n.load(SeqCst) == n {
                break;
            }
            std::thread::yield_now();
        }
        let [a, b] = [0, 1].map(|i| (self.len[i].load(SeqCst) as usize).min(ROOM));
        let all: Vec<u8> = (self.bytes.iter().take(a + b))
            .map(|c| c.load(SeqCst))
            .collect();
        let exchange = self.exchange.load(SeqCst) != 0;
        let (from, to) = all.split_at_checked(a)?;
        (self.n.load(SeqCst) == n).then(|| (split(from).collect(), split(to).collect(), exchange))
    }
}

/// `at` after the move, if it is in what moved.
fn moved(at: &[Vec<u8>], from: &Comps, to: &Comps, exchange: bool) -> Option<Comps> {
    if let Some(rest) = at.strip_prefix(from.as_slice()) {
        return Some([to, rest].concat());
    }
    let rest = at.strip_prefix(to.as_slice()).filter(|_| exchange)?;
    Some([from, rest].concat())
}

fn follow(p: &Process, from: &Comps, to: &Comps, exchange: bool) {
    let mut any = false;
    for dir in [&p.cwd, &p.root] {
        let mut dir = dir.lock().unwrap();
        if let Some(new) = moved(&dir, from, to, exchange) {
            *dir = new;
            any = true;
        }
    }
    for e in p.fds.lock().unwrap().fds.iter().flatten() {
        if let Some(new) = (e.file.comps()).and_then(|c| moved(&c, from, to, exchange)) {
            *e.file.moved.lock().unwrap() = Some(new);
        }
    }
    if any {
        crate::proctab::update(p);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(p: &str) -> Comps {
        split(p.as_bytes()).collect()
    }

    #[test]
    fn paths_follow() {
        let m = |at: &str, x| moved(&c(at), &c("/a/b"), &c("/d"), x);
        assert_eq!(m("/a/b", false), Some(c("/d")));
        assert_eq!(m("/a/b/c/e", false), Some(c("/d/c/e")));
        assert_eq!(m("/a/bc", false), None);
        assert_eq!(m("/a", false), None);
        assert_eq!(m("/d/x", false), None);
        assert_eq!(m("/d/x", true), Some(c("/a/b/x")));
    }
}
