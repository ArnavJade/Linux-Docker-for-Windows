//! eventfd: the counter lies in a section that every process with the file maps (a forked
//! child is a process of its own), with an event for "not zero" and one for "a write fits".
//! Who finds nothing to do resets his event, looks once more and sleeps; if that second look
//! finds something, he sets the event again, for the others it was meant for. A third event
//! says "written again" to those who wait for an edge (EPOLLET).
use crate::pipe::Handle;
use crate::sys::ok;
use crate::vfs::{FileKind, OpenFile};
use crate::waiter::{LOOK, WaitSet};
use crate::{Flow, Process, R};
use engine_abi::errno::*;
use engine_abi::flags::{O_CLOEXEC, O_NONBLOCK, O_RDWR};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::SeqCst};
use std::time::Duration;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::System::Memory::*;
use windows_sys::Win32::System::Threading::*;

#[repr(C)]
struct Shared {
    count: AtomicU64,
    /// Every write is an edge for EPOLLET, read or not (mio's waker).
    writes: AtomicU32,
}

pub struct EventFd {
    pub semaphore: bool,
    sh: *const Shared,
    sec: Handle,
    /// [readers, writers, written]
    ev: [Handle; 3],
}

// SAFETY: the view lives as long as the EventFd and holds only atomics.
unsafe impl Send for EventFd {}
// SAFETY: as above.
unsafe impl Sync for EventFd {}

impl Drop for EventFd {
    fn drop(&mut self) {
        // SAFETY: our own view, not used any more.
        unsafe {
            UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
                Value: self.sh as _,
            })
        };
    }
}

impl EventFd {
    pub fn new(count: u64, semaphore: bool) -> Result<EventFd, i32> {
        // SAFETY: plain creation of unnamed objects; checked in `from_handles`.
        let hs = unsafe {
            [
                CreateFileMappingW(
                    INVALID_HANDLE_VALUE,
                    std::ptr::null(),
                    PAGE_READWRITE,
                    0,
                    4096,
                    std::ptr::null(),
                ),
                CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()),
                CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()),
                CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()),
            ]
        };
        let e = EventFd::from_handles(hs.map(Handle), semaphore)?;
        e.shared().count.store(count, SeqCst);
        Ok(e)
    }

    pub fn from_handles(
        [sec, rd, wr, wrote]: [Handle; 4],
        semaphore: bool,
    ) -> Result<EventFd, i32> {
        if [&sec, &rd, &wr, &wrote].iter().any(|h| h.0.is_null()) {
            return Err(ENOMEM);
        }
        // SAFETY: maps the whole section; unmapped in `drop`.
        let v = unsafe { MapViewOfFile(sec.0, FILE_MAP_ALL_ACCESS, 0, 0, 0) };
        if v.Value.is_null() {
            return Err(ENOMEM);
        }
        Ok(EventFd {
            semaphore,
            sh: v.Value as _,
            sec,
            ev: [rd, wr, wrote],
        })
    }

    /// The section and the events, for another process.
    pub fn handles(&self) -> [u64; 4] {
        [&self.sec, &self.ev[0], &self.ev[1], &self.ev[2]].map(|h| h.0 as u64)
    }

    fn shared(&self) -> &Shared {
        // SAFETY: see `Send`; the section starts zeroed, which is a valid Shared.
        unsafe { &*self.sh }
    }

    pub fn count(&self) -> u64 {
        self.shared().count.load(SeqCst)
    }

    /// How many writes there were.
    pub fn writes(&self) -> u32 {
        self.shared().writes.load(SeqCst)
    }

    fn set(&self, i: usize) {
        // SAFETY: our own event handle.
        unsafe { SetEvent(self.ev[i].0) };
    }

    /// Resets event `i` for a sleep until `ready`; false if it is ready.
    fn sleepy(&self, i: usize, ready: impl Fn(u64) -> bool) -> bool {
        // SAFETY: our own event handle.
        unsafe { ResetEvent(self.ev[i].0) };
        let r = ready(self.count());
        if r {
            self.set(i);
        }
        !r
    }

    fn wait(&self, i: usize, ready: impl Fn(u64) -> bool) -> Result<(), i32> {
        if crate::signal::interrupted() {
            return Err(EINTR);
        }
        if self.sleepy(i, ready) {
            crate::waiter::sleep(&[self.ev[i].0], None);
        }
        Ok(())
    }

    pub fn read(&self, nonblock: bool) -> Result<u64, i32> {
        loop {
            let take = |c: u64| if self.semaphore { 1 } else { c };
            let r = self
                .shared()
                .count
                .try_update(SeqCst, SeqCst, |c| c.checked_sub(take(c)).filter(|_| c > 0));
            if let Ok(c) = r {
                self.set(1);
                return Ok(take(c));
            }
            if nonblock {
                return Err(EAGAIN);
            }
            self.wait(0, |c| c > 0)?;
        }
    }

    pub fn write(&self, v: u64, nonblock: bool) -> Result<(), i32> {
        if v == u64::MAX {
            return Err(EINVAL);
        }
        let fits = |c: u64| c < u64::MAX - v;
        loop {
            let sh = self.shared();
            let add = |c| fits(c).then(|| c + v);
            if sh.count.try_update(SeqCst, SeqCst, add).is_ok() {
                sh.writes.fetch_add(1, SeqCst);
                self.set(0);
                self.set(2);
                return Ok(());
            }
            if nonblock {
                return Err(EAGAIN);
            }
            self.wait(1, fits)?;
        }
    }

    /// EPOLLIN 1, EPOLLOUT 4.
    pub fn poll(&self) -> u32 {
        let c = self.count();
        (c > 0) as u32 | ((c < u64::MAX - 1) as u32) << 2
    }

    /// Wake up when one of `want` (EPOLLIN 1, EPOLLOUT 4) comes up.
    pub fn arm(&self, want: u32, owner: &Arc<OpenFile>, wait: &mut WaitSet) {
        for (i, bit) in [(0, 1), (1, 4)] {
            if want & bit == 0 {
                continue;
            }
            let ready = |c| {
                if i == 0 { c > 0 } else { c < u64::MAX - 1 }
            };
            if self.sleepy(i, ready) {
                wait.object(owner.clone(), self.ev[i].0);
            } else {
                wait.within(Duration::ZERO);
            }
        }
    }

    /// Wake up on a write after the `seen`th one: a new edge for EPOLLET, read or not.
    /// shortcut: another waiter may reset the event in between, then `LOOK` finds it.
    pub fn arm_writes(&self, seen: u32, owner: &Arc<OpenFile>, wait: &mut WaitSet) {
        // SAFETY: our own event handle.
        unsafe { ResetEvent(self.ev[2].0) };
        if self.writes() != seen {
            return wait.within(Duration::ZERO);
        }
        wait.object(owner.clone(), self.ev[2].0);
        wait.within(LOOK);
    }
}

/// eventfd (284), eventfd2 (290)
pub(crate) fn sys_eventfd(p: &Arc<Process>, nr: u64, a: [u64; 6]) -> R<Flow> {
    let fl = if nr == 290 { a[1] as u32 } else { 0 };
    const EFD_SEMAPHORE: u32 = 1;
    if fl & !(EFD_SEMAPHORE | O_NONBLOCK | O_CLOEXEC) != 0 {
        return Err(EINVAL);
    }
    let e = crate::eventfd::EventFd::new(a[0] as u32 as u64, fl & EFD_SEMAPHORE != 0)?;
    let f = OpenFile::new(FileKind::EventFd(e), O_RDWR | (fl & O_NONBLOCK));
    ok(p.fds.lock().unwrap().insert(f, fl & O_CLOEXEC != 0)?)
}
