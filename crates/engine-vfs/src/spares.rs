//! Children for fork: started, mounted and waiting for the memory of their parent. The
//! supervisor of a container keeps some ready, for all of its processes: to start one takes
//! longer than all the rest of a fork (D156).
use crate::sandbox::Owned;
use std::fs::File;
use std::io::{self, Write};
use std::os::windows::io::FromRawHandle;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::*;

/// `winlinux __fork` that has its header. When `pipe` closes it ends without a word.
pub struct Child {
    pub pid: u32,
    pub process: Owned,
    /// Where the snapshot goes.
    pub pipe: File,
}

/// Starts a child with `spawn(H)`, which must run `winlinux __fork H`, and sends it `header`.
/// `low`: the header ends with address ranges the child has to take. It tells whether it
/// got them; the host may have put memory of its own there (F79), and then another child
/// is started: each process gets another random layout.
pub fn start(
    spawn: impl Fn(HANDLE) -> io::Result<(u32, Owned)>,
    header: &[u8],
    low: bool,
) -> io::Result<Child> {
    for _ in 0..10 {
        let inherit = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: std::ptr::null_mut(),
            bInheritHandle: 1,
        };
        let (mut r, mut w) = (std::ptr::null_mut(), std::ptr::null_mut());
        // SAFETY: valid attributes and out-pointers. Our end is not to be inherited.
        unsafe {
            // room for the header: nobody reads before the child runs
            if CreatePipe(&mut r, &mut w, &inherit, (1 << 16) + header.len() as u32) == 0 {
                return Err(io::Error::last_os_error());
            }
            SetHandleInformation(w, HANDLE_FLAG_INHERIT, 0);
        }
        // SAFETY: the two handles just made.
        let (r, pipe) = (Owned(r), unsafe { File::from_raw_handle(w as _) });
        let (pid, process) = spawn(r.0)?;
        drop(r);
        let mut c = Child { pid, process, pipe };
        c.pipe.write_all(header)?;
        if !low {
            return Ok(c);
        }
        // SAFETY: an unnamed manual-reset event, copied into the child we made.
        let (ready, there) = unsafe {
            let ready = Owned(CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()));
            let (me, mut there) = (GetCurrentProcess(), std::ptr::null_mut());
            let same = DUPLICATE_SAME_ACCESS;
            DuplicateHandle(me, ready.0, c.process.0, &mut there, 0, 0, same);
            (ready, there as u64)
        };
        c.pipe.write_all(&there.to_le_bytes())?;
        let either = [ready.0, c.process.0];
        // SAFETY: two live handles; the child signals the first or exits.
        if unsafe { WaitForMultipleObjects(2, either.as_ptr(), 0, INFINITE) } == 0 {
            return Ok(c);
        }
    }
    Err(io::Error::other(
        "no child could take the parent's fixed address ranges",
    ))
}

/// Ready at most. Each is a process with about 10 MB.
const MAX: usize = 4;
/// So long after the last fork all but one are let go.
const IDLE: Duration = Duration::from_secs(5);

#[derive(Default)]
struct State {
    /// What they were started with, oldest first.
    ready: Vec<(Vec<u8>, Child)>,
    /// The keys of those on their way.
    starting: Vec<Vec<u8>>,
    /// Somebody waits to let them go.
    watched: bool,
    /// The latest forks.
    asked: Vec<(Vec<u8>, Instant)>,
}

/// How many more to start for `key`: together with those there are, as many as there were
/// forks with it lately (`asked`: the key of each). Keys share the `MAX` places, and none takes
/// that of a spare which another one is about to use: programs that fork by turns would
/// start processes only to end each other's.
fn wanted(key: &[u8], asked: &[&[u8]], ready: &[&[u8]], starting: &[&[u8]]) -> usize {
    let count = |keys: &[&[u8]]| keys.iter().filter(|k| **k == key).count();
    let keys = asked
        .iter()
        .collect::<std::collections::BTreeSet<_>>()
        .len();
    let want = count(asked).min((MAX / keys.max(1)).max(1));
    let taken = starting.len() + ready.iter().filter(|k| asked.contains(k)).count();
    let more = want.saturating_sub(count(ready) + count(starting));
    more.min(MAX.saturating_sub(taken))
}

/// Which of `ready` has to go: the oldest that nobody asked for lately, else the oldest.
fn victim(asked: &[&[u8]], ready: &[&[u8]]) -> usize {
    let unused = ready.iter().position(|k| !asked.contains(k));
    unused.unwrap_or(0)
}

fn keys<T>(list: &[(Vec<u8>, T)]) -> Vec<&[u8]> {
    list.iter().map(|(k, _)| &k[..]).collect()
}

/// The spares of one container.
#[derive(Default)]
pub struct Spares(Mutex<State>);

impl Spares {
    /// A child that was started with `key`, if there is one. `more` makes others (`wanted`).
    /// Without `room` for them in the container's limits there are none.
    pub fn take(
        self: &Arc<Self>,
        key: &[u8],
        room: bool,
        more: impl Fn() -> io::Result<Child> + Send + Sync + 'static,
    ) -> Option<Child> {
        let mut s = self.0.lock().unwrap();
        s.ready.retain(|(_, c)| {
            // SAFETY: a live process handle.
            unsafe { WaitForSingleObject(c.process.0, 0) == WAIT_TIMEOUT }
        });
        let i = s.ready.iter().position(|(k, _)| k == key);
        let found = i.map(|i| s.ready.remove(i).1);
        let now = Instant::now();
        s.asked.retain(|(_, t)| now - *t < Duration::from_secs(1));
        s.asked.push((key.to_vec(), now));
        if !room {
            s.ready.clear();
            return found;
        }
        let starting: Vec<_> = s.starting.iter().map(|k| &k[..]).collect();
        let n = wanted(key, &keys(&s.asked), &keys(&s.ready), &starting);
        let more = Arc::new(more);
        for _ in 0..n {
            let (me, k, more) = (self.clone(), key.to_vec(), more.clone());
            // no thread to be had: no spare
            let t = std::thread::Builder::new().spawn(move || me.add(k, &*more));
            if t.is_ok() {
                s.starting.push(key.to_vec());
            }
        }
        found
    }

    fn add(&self, key: Vec<u8>, start: &dyn Fn() -> io::Result<Child>) {
        let c = start(); // a failure (process limit, memory) is told by the next real fork
        {
            let mut s = self.0.lock().unwrap();
            let i = s.starting.iter().position(|k| *k == key);
            s.starting.swap_remove(i.expect("pushed under the lock"));
            s.ready.extend(c.ok().map(|c| (key, c)));
            while s.ready.len() > MAX {
                let i = victim(&keys(&s.asked), &keys(&s.ready));
                s.ready.remove(i);
            }
            if std::mem::replace(&mut s.watched, true) {
                return;
            }
        }
        loop {
            std::thread::sleep(IDLE);
            let mut s = self.0.lock().unwrap();
            if s.asked.last().is_none_or(|(_, t)| t.elapsed() >= IDLE) {
                let extra = s.ready.len().saturating_sub(1);
                s.ready.drain(..extra);
                s.watched = false;
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_share_the_places() {
        let (a, b): (&[u8], &[u8]) = (b"a", b"b");
        assert_eq!(wanted(a, &[a], &[], &[]), 1);
        assert_eq!(wanted(a, &[a; 9], &[a], &[a]), 2);
        assert_eq!(wanted(a, &[a; 9], &[b; 4], &[]), 4); // nobody needs those
        // two that fork by turns
        assert_eq!(wanted(b, &[a, a, a, b], &[a; 4], &[]), 0);
        assert_eq!(wanted(a, &[a, a, a, a, b], &[a; 3], &[]), 0);
        assert_eq!(wanted(b, &[a, a, b, b], &[a; 2], &[]), 2);
        // more than there are places: what is started is kept
        let many: [&[u8]; 6] = [b"1", b"2", b"3", b"4", b"5", b"6"];
        assert_eq!(wanted(many[5], &many, &many[..3], &[]), 1);
        assert_eq!(wanted(many[5], &many, &many[..3], &many[3..4]), 0);
        assert_eq!((victim(&[a], &[a, b, a]), victim(&[a], &[a, a])), (1, 0));
    }
}
