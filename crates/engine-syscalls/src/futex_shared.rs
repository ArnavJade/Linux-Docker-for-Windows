//! Futexes in MAP_SHARED memory, between the processes of a container (B16): a named table
//! with one slot per waiting thread. Slot N has the named auto-reset event N. A waker marks
//! the slots of its word and sets their events; a waiter that finds its slot marked is woken.
//! The key is the word's offset in its section, which every process sees alike. Two sections
//! can share a key, so a wake takes ALL waiters of the key; one too many is a spurious
//! wake-up, which futex users must expect.
//! shortcut: many waiters on one word all wake up for one release, until a program with
//! hundreds of processes on one lock shows it (then: identify the section in the key).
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
    /// FREE, WOKEN or word offset + 4 (words are 4-aligned: never 0 or 1).
    key: AtomicU64,
    /// Windows pid of the waiter, to free the slots of dead processes.
    pid: AtomicU32,
    _pad: u32,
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

/// A process of container `host` ended. Before anybody can reap it.
pub fn died(host: &[u8]) {
    table(host);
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

    /// Announces that the calling thread waits for the word at `offset` of its section.
    /// Check the word again afterwards, then sleep on `event()` until `woken()`.
    pub fn enter(&'static self, offset: u64) -> Option<Entry> {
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
        self.sh.slots[i].pid.store(std::process::id(), SeqCst);
        self.sh.slots[i].key.store(offset + 4, SeqCst);
        Some(Entry { t: self, i, ev })
    }

    /// Wakes every waiter of the word at `offset`; how many are in other processes.
    pub fn wake(&self, offset: u64) -> u32 {
        // the caller's store to the word must be visible before we look for waiters
        std::sync::atomic::fence(SeqCst);
        let used = (self.sh.used.load(SeqCst) as usize).min(SLOTS);
        let (mut n, me) = (0, std::process::id());
        for i in 0..used {
            let k = &self.sh.slots[i].key;
            if k.load(SeqCst) == offset + 4
                && k.compare_exchange(offset + 4, WOKEN, SeqCst, SeqCst)
                    .is_ok()
            {
                // our own threads were counted by the caller, which knows them by address
                n += (self.sh.slots[i].pid.load(SeqCst) != me) as u32;
                // SAFETY: event handle kept open by the table.
                unsafe { SetEvent(self.event(i)) };
            }
        }
        n
    }

    /// FUTEX_[CMP_]REQUEUE for the waiters of other processes: wakes up to `n` of `from`
    /// and moves up to `n2` more to `to`, where they sleep on; how many of both. Ours, which
    /// the caller has woken or moved by address, are only woken, as by `wake`.
    pub fn requeue(&self, from: u64, n: u32, to: u64, n2: u32) -> u32 {
        std::sync::atomic::fence(SeqCst);
        let used = (self.sh.used.load(SeqCst) as usize).min(SLOTS);
        let (mut woke, mut moved, me) = (0, 0, std::process::id());
        for i in 0..used {
            let s = &self.sh.slots[i];
            if s.key.load(SeqCst) != from + 4 {
                continue;
            }
            let ours = s.pid.load(SeqCst) == me;
            let wake = ours || woke < n;
            if !wake && moved >= n2 {
                continue;
            }
            let new = if wake { WOKEN } else { to + 4 };
            if s.key
                .compare_exchange(from + 4, new, SeqCst, SeqCst)
                .is_ok()
            {
                if wake {
                    woke += !ours as u32;
                    // SAFETY: event handle kept open by the table.
                    unsafe { SetEvent(self.event(i)) };
                } else {
                    moved += 1;
                }
            }
        }
        woke + moved
    }

    /// How many wait for `offset`.
    pub fn count(&self, offset: u64) -> u64 {
        let used = (self.sh.used.load(SeqCst) as usize).min(SLOTS);
        let all = self.sh.slots[..used].iter();
        all.filter(|s| s.key.load(SeqCst) == offset + 4).count() as u64
    }

    /// Whether a living process waits for `offset`.
    pub fn waited(&self, offset: u64) -> bool {
        let used = (self.sh.used.load(SeqCst) as usize).min(SLOTS);
        self.sh.slots[..used]
            .iter()
            .any(|s| s.key.load(SeqCst) == offset + 4 && crate::proctab::alive(s.pid.load(SeqCst)))
    }

    fn free_dead(&self) {
        for s in &self.sh.slots {
            let k = s.key.load(SeqCst);
            if k != FREE && !crate::proctab::alive(s.pid.load(SeqCst)) {
                let _ = s.key.compare_exchange(k, FREE, SeqCst, SeqCst);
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
}

impl Drop for Entry {
    fn drop(&mut self) {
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
        t.sh.slots[b.i].pid.store(3, SeqCst); // as if in another process
        assert_eq!(t.wake(64), 1);
        assert!(a.woken() && b.woken() && !c.woken());
        assert_eq!(t.wake(64), 0, "woken only once");
        t.sh.slots[b.i].pid.store(std::process::id(), SeqCst);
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
}
