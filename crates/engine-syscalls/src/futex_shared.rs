//! Futexes in MAP_SHARED memory, between the processes of a container (B16): a named table
//! with one slot per waiting thread. Slot N has the named auto-reset event N. A waker marks
//! the slots of its word and sets their events; a waiter that finds its slot marked is woken.
//! The key stands for the word's section and its offset there, which every process sees alike.
//! Threads of one process wait and wake here too: whoever changes the slot from the key to
//! WOKEN has the waiter, so each is woken once and counted once.
use engine_vfs::named::{CreateEventW, CreateFileMappingW};
use std::cell::RefCell;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::SeqCst};
use std::sync::{Mutex, OnceLock};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::System::Memory::*;
use windows_sys::Win32::System::Threading::SetEvent;

const SLOTS: usize = 4096;
const FREE: u64 = 0;
/// Taken by a waiter that has not filled it in yet, or marked by a waker.
const WOKEN: u64 = 1;

#[repr(C)]
struct Slot {
    /// FREE, WOKEN or the waiter's key + 4 (never 0 or 1).
    key: AtomicU64,
    /// Windows pid of the waiter, to free the slots of dead processes; 0 = not known (yet).
    pid: AtomicU32,
    /// Of FUTEX_WAIT_BITSET; 0 = no futex, or a PI lock: FUTEX_WAKE leaves it alone.
    bitset: AtomicU32,
    /// When it began to wait, in ns: the first to come is the first to be woken.
    since: AtomicU64,
}

#[repr(C)]
struct Shared {
    /// Slots from here on were never used.
    used: AtomicU32,
    /// Processes that ended (see `died`).
    deaths: AtomicU32,
    _pad: [u32; 2],
    slots: [Slot; SLOTS],
}

pub struct Table {
    sh: &'static Shared,
    host: String,
    /// Events by slot, opened on first use and kept.
    events: Mutex<Vec<usize>>,
}

static T: OnceLock<Option<Table>> = OnceLock::new();

/// Key of those who want to know when a process ends: one that is killed says goodbye to nobody.
const DEATHS: u64 = 1 << 60;

thread_local! {
    static DEATH_WAIT: RefCell<Option<Entry>> = const { RefCell::new(None) };
}

/// How many processes of the container ended so far.
pub fn deaths() -> u32 {
    let t = T.get().and_then(|t| t.as_ref());
    t.map_or(0, |t| t.sh.deaths.load(SeqCst))
}

/// An event that is set when a process ends from now on.
pub fn death_event() -> Option<HANDLE> {
    let t = T.get()?.as_ref()?;
    DEATH_WAIT.with_borrow_mut(|w| {
        if w.as_ref().is_none_or(|e| e.woken()) {
            *w = None; // first give the slot back
            *w = t.enter(DEATHS);
        }
        w.as_ref().map(|e| e.event())
    })
}

/// Handles went away that nobody announced: whoever counts holders looks again.
pub fn recheck() {
    if let Some(t) = T.get().and_then(|t| t.as_ref()) {
        t.sh.deaths.fetch_add(1, SeqCst);
        t.wake(DEATHS);
    }
}

/// Process `winpid` of container `host` ended. Before anybody can reap it.
pub fn died(host: &[u8], winpid: u32) {
    if let Some(t) = table(host) {
        for s in t.used().iter().filter(|_| winpid != 0) {
            s.bury(winpid);
        }
    }
    recheck();
}

/// The container's table; None if it cannot be made (then waiters poll).
pub fn table(host: &[u8]) -> Option<&'static Table> {
    T.get_or_init(|| Table::open(&String::from_utf8_lossy(host)))
        .as_ref()
}

fn wide(s: String) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

impl Slot {
    /// Frees the slot of the dead process `pid`; false if it has another owner by now.
    fn bury(&self, pid: u32) -> bool {
        let ours = (self.pid.compare_exchange(pid, 0, SeqCst, SeqCst)).is_ok();
        if ours {
            self.key.store(FREE, SeqCst);
        }
        ours
    }
}

/// A waiter this old may be of a process that nobody saw die: looked at before it is woken.
const OLD: u64 = 1_000_000_000;

impl Table {
    fn open(host: &str) -> Option<Table> {
        let name = wide(format!("Local\\winlinux-futex-{host}"));
        // SAFETY: named pagefile section, mapped for the life of the process; it starts
        // zeroed and all its fields are atomics or padding.
        let sh = unsafe {
            let h = CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                engine_vfs::sandbox::private(),
                PAGE_READWRITE,
                0,
                size_of::<Shared>() as u32,
                name.as_ptr(),
            );
            if h.is_null() {
                return None;
            }
            let v = MapViewOfFile(h, FILE_MAP_ALL_ACCESS, 0, 0, size_of::<Shared>());
            if v.Value.is_null() {
                return None;
            }
            &*(v.Value as *const Shared)
        };
        Some(Table {
            sh,
            host: host.to_string(),
            events: Mutex::default(),
        })
    }

    fn event(&self, i: usize) -> HANDLE {
        let mut v = self.events.lock().unwrap();
        if v.len() <= i {
            v.resize(i + 1, 0);
        }
        if v[i] == 0 {
            let name = wide(format!("Local\\winlinux-futexev-{}-{i}", self.host));
            // SAFETY: named auto-reset event, kept for the life of the process.
            let h = unsafe { CreateEventW(engine_vfs::sandbox::private(), 0, 0, name.as_ptr()) };
            v[i] = h as usize;
        }
        v[i] as HANDLE
    }

    /// Announces that the calling thread waits for `key`. Check the state again afterwards,
    /// then sleep on `event()` until `woken()`.
    pub fn enter(&'static self, key: u64) -> Option<Entry> {
        self.enter_futex(key, 0)
    }

    /// `enter` for FUTEX_WAIT[_BITSET].
    pub fn enter_futex(&'static self, key: u64, bitset: u32) -> Option<Entry> {
        let claim = |i: usize| {
            self.sh.slots[i]
                .key
                .compare_exchange(FREE, WOKEN, SeqCst, SeqCst)
                .is_ok()
        };
        let i = (0..SLOTS).find(|&i| claim(i)).or_else(|| {
            self.free_dead();
            (0..SLOTS).find(|&i| claim(i))
        })?;
        let ev = self.event(i);
        if ev.is_null() {
            self.sh.slots[i].key.store(FREE, SeqCst);
            return None;
        }
        self.sh.used.fetch_max(i as u32 + 1, SeqCst);
        let s = &self.sh.slots[i];
        s.pid.store(std::process::id(), SeqCst);
        s.bitset.store(bitset, SeqCst);
        s.since.store(engine_cpu::vdso::monotonic(), SeqCst);
        s.key.store(key + 4, SeqCst);
        Some(Entry { t: self, i, ev })
    }

    fn used(&self) -> &[Slot] {
        &self.sh.slots[..(self.sh.used.load(SeqCst) as usize).min(SLOTS)]
    }

    /// Changes slot `i` from `key` to WOKEN and wakes its thread, or to the key `to`; false
    /// if the waiter was gone.
    fn mark(&self, i: usize, key: u64, to: Option<u64>) -> bool {
        let new = to.map_or(WOKEN, |k| k + 4);
        let k = &self.sh.slots[i].key;
        let ok = k.compare_exchange(key + 4, new, SeqCst, SeqCst).is_ok();
        if ok && to.is_none() {
            // SAFETY: event handle kept open by the table.
            unsafe { SetEvent(self.event(i)) };
        }
        ok
    }

    /// Wakes every waiter of `key`, whatever it is.
    pub fn wake(&self, key: u64) {
        // the caller's store to the state must be visible before we look for waiters
        std::sync::atomic::fence(SeqCst);
        for (i, s) in self.used().iter().enumerate() {
            if s.key.load(SeqCst) == key + 4 {
                self.mark(i, key, None);
            }
        }
    }

    /// The living waiters of futex `key`, the oldest first.
    fn queue(&self, key: u64) -> Vec<usize> {
        std::sync::atomic::fence(SeqCst); // as in `wake`
        let (me, now) = (std::process::id(), engine_cpu::vdso::monotonic());
        let mut v = Vec::new();
        for (i, s) in self.used().iter().enumerate() {
            if s.key.load(SeqCst) != key + 4 || s.bitset.load(SeqCst) == 0 {
                continue;
            }
            let (since, pid) = (s.since.load(SeqCst), s.pid.load(SeqCst));
            if pid != me && now.saturating_sub(since) > OLD && !crate::proctab::alive(pid) {
                s.bury(pid);
                continue;
            }
            v.push((since, i));
        }
        v.sort_unstable();
        v.into_iter().map(|(_, i)| i).collect()
    }

    /// FUTEX_WAKE[_BITSET]: wakes up to `n` waiters of `key`; how many.
    pub fn wake_some(&self, key: u64, n: u32, bitset: u32) -> u32 {
        let mut woke = 0;
        for i in self.queue(key) {
            if woke == n {
                break;
            }
            let wanted = self.sh.slots[i].bitset.load(SeqCst) & bitset != 0;
            woke += (wanted && self.mark(i, key, None)) as u32;
        }
        woke
    }

    /// FUTEX_[CMP_]REQUEUE: wakes up to `n` waiters of `from` and moves up to `n2` more to
    /// `to`, where they sleep on; how many of both.
    pub fn requeue(&self, from: u64, n: u32, to: u64, n2: u32) -> u32 {
        let (mut woke, mut moved) = (0, 0);
        for i in self.queue(from) {
            if woke < n {
                woke += self.mark(i, from, None) as u32;
            } else if moved < n2 {
                // to the end of the other queue
                let now = engine_cpu::vdso::monotonic();
                self.sh.slots[i].since.store(now, SeqCst);
                moved += self.mark(i, from, Some(to)) as u32;
            } else {
                break;
            }
        }
        woke + moved
    }

    /// How many wait for `key`.
    pub fn count(&self, key: u64) -> u64 {
        let all = self.used().iter();
        all.filter(|s| s.key.load(SeqCst) == key + 4).count() as u64
    }

    /// Whether a living process waits for `key`.
    pub fn waited(&self, key: u64) -> bool {
        self.used()
            .iter()
            .any(|s| s.key.load(SeqCst) == key + 4 && crate::proctab::alive(s.pid.load(SeqCst)))
    }

    fn free_dead(&self) {
        for s in &self.sh.slots {
            let pid = s.pid.load(SeqCst);
            if pid != 0 && !crate::proctab::alive(pid) {
                s.bury(pid);
            }
        }
    }
}

/// A waiting thread's slot.
pub struct Entry {
    t: &'static Table,
    i: usize,
    ev: HANDLE,
}

impl Entry {
    pub fn event(&self) -> HANDLE {
        self.ev
    }
    pub fn woken(&self) -> bool {
        self.t.sh.slots[self.i].key.load(SeqCst) == WOKEN
    }
    /// Gives up: false if a waker was faster, which has counted us.
    pub fn leave(&self) -> bool {
        let k = &self.t.sh.slots[self.i].key;
        // (a requeue may change the key meanwhile)
        k.try_update(SeqCst, SeqCst, |v| (v != WOKEN).then_some(WOKEN))
            .is_ok()
    }
    /// `leave`, but only while it still waits for `key`: false also if it was moved.
    pub fn leave_from(&self, key: u64) -> bool {
        let k = &self.t.sh.slots[self.i].key;
        k.compare_exchange(key + 4, WOKEN, SeqCst, SeqCst).is_ok()
    }
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.t.sh.slots[self.i].pid.store(0, SeqCst);
        self.t.sh.slots[self.i].key.store(FREE, SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slots_wake_and_are_reused() {
        let t: &Table = Box::leak(Box::new(
            Table::open(&format!("t{}", std::process::id())).unwrap(),
        ));
        t.wake(64);
        let (a, b, c) = (
            t.enter(64).unwrap(),
            t.enter(64).unwrap(),
            t.enter(0).unwrap(),
        );
        t.wake(64);
        assert!(a.woken() && b.woken() && !c.woken());
        let i = a.i;
        drop(a);
        assert_eq!(t.enter(8).unwrap().i, i);
        // slots left by a dead process (pid 4 bytes off any real one) are taken back
        for s in &t.sh.slots {
            let _ = s
                .key
                .compare_exchange(FREE, 100, SeqCst, SeqCst)
                .map(|_| s.pid.store(3, SeqCst));
        }
        let d = t.enter(16).unwrap();
        assert!(!b.woken() || d.i != b.i);
        t.wake(0);
        assert!(c.woken(), "the live waiter kept its slot");
    }

    #[test]
    fn futex_waiters_are_counted_once_and_in_order() {
        let t: &Table = Box::leak(Box::new(
            Table::open(&format!("f{}", std::process::id())).unwrap(),
        ));
        let lock = t.enter(64).unwrap(); // a PI lock's waiter
        let v: Vec<_> = (0..6).map(|_| t.enter_futex(64, 1).unwrap()).collect();
        let woken = || v.iter().filter(|e| e.woken()).count();
        assert_eq!(t.wake_some(64, 1, 2), 0, "other bits");
        assert_eq!(t.wake_some(64, 2, 3), 2);
        assert!(v[0].woken() && v[1].woken() && woken() == 2);
        assert!(!v[0].leave() && v[2].leave());
        // one wakes, two move
        assert_eq!(t.requeue(64, 1, 128, 5), 3);
        assert!(v[3].woken() && !v[4].woken() && !v[4].leave_from(64));
        assert_eq!(t.wake_some(64, 9, !0), 0);
        assert_eq!(t.wake_some(128, 1, !0), 1);
        assert!(v[4].woken() && !v[5].woken());
        // a dead process's waiter takes no wake-up
        let e = t.enter_futex(256, !0).unwrap();
        t.sh.slots[e.i].pid.store(3, SeqCst);
        t.sh.slots[e.i].since.store(0, SeqCst);
        assert_eq!(t.wake_some(256, 1, !0), 0);
        assert!(!lock.woken());
        t.wake(64);
        assert!(lock.woken());
    }
}
