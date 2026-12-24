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

/// The spares of one container.
#[derive(Default)]
pub struct Spares(Mutex<State>);

impl Spares {
    /// A child that was started with `key`, if there is one. `more` makes others: as many
    /// as there were forks with this key in the last second. Without `room` for them in the container's
    /// limits there are none.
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
        let want = s.asked.iter().filter(|(k, _)| k == key).count().min(MAX);
        let have = s.ready.iter().filter(|(k, _)| k == key).count()
            + s.starting.iter().filter(|k| *k == key).count();
        let more = Arc::new(more);
        for _ in have..want {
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
            let extra = s.ready.len().saturating_sub(MAX);
            s.ready.drain(..extra);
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
