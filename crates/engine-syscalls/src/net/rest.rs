//! What is left of a unix socket's message that was read in part or only looked at (MSG_PEEK),
//! once several processes or descriptions hold the socket: on Linux it stays in the socket's
//! queue, and whoever reads next goes on there. A message leaves our pipe whole, so the rest
//! goes into a section that all holders have, under a mutex that also covers the read from the
//! pipe before it: nobody gets the message behind while the rest is on its way here.
//!
//! A socket that was never handed on has no `Rest`: its reader keeps what is left (unix.rs).
//! Both handles are unnamed and travel with the socket (`Unix::to_bytes`). A mutex left by a
//! dead process is normal, carry on.
use crate::pipe::Handle;
use crate::unix::Cred;
use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Memory::*;
use windows_sys::Win32::System::Threading::{
    CreateMutexW, INFINITE, ReleaseMutex, WaitForSingleObject,
};

#[repr(C)]
#[derive(Clone, Copy)]
struct Head {
    /// 0 = nothing is left (an empty datagram that was looked at has a length of 0).
    there: u32,
    /// Bytes of the message, and how many of them were read.
    len: u32,
    off: u32,
    from: u32,
    cred: Cred,
    flagged: u32,
}

/// Where the sender's address and the data begin.
const FROM: usize = size_of::<Head>();
const DATA: usize = 256;
/// Reserved only: a section gets memory for the longest rest that it held.
const SIZE: usize = DATA + (1 << 19);

pub(crate) struct Rest {
    section: Handle,
    mutex: Handle,
    at: *mut u8,
}

// SAFETY: the view lives as long as the Rest and is touched only under the mutex.
unsafe impl Send for Rest {}
// SAFETY: as above.
unsafe impl Sync for Rest {}

impl Rest {
    pub fn new() -> Option<Rest> {
        // SAFETY: a pagefile section of SIZE bytes and a mutex, both without a name.
        let (section, mutex) = unsafe {
            (
                CreateFileMappingW(
                    INVALID_HANDLE_VALUE,
                    std::ptr::null(),
                    PAGE_READWRITE | SEC_RESERVE,
                    0,
                    SIZE as u32,
                    std::ptr::null(),
                ),
                CreateMutexW(std::ptr::null(), 0, std::ptr::null()),
            )
        };
        let r = Rest::attach(section, mutex)?;
        r.commit(DATA).then_some(r) // zeros: nothing is left
    }

    /// Takes the handles that another holder sent (0 = it could not send one).
    pub fn attach(section: HANDLE, mutex: HANDLE) -> Option<Rest> {
        let own = |h: HANDLE| (!h.is_null()).then_some(Handle(h));
        let (section, mutex) = (own(section), own(mutex));
        let (section, mutex) = (section?, mutex?);
        // SAFETY: a section handle that we own; the view is unmapped in `drop`.
        let v = unsafe { MapViewOfFile(section.0, FILE_MAP_ALL_ACCESS, 0, 0, SIZE) };
        (!v.Value.is_null()).then(|| Rest {
            section,
            mutex,
            at: v.Value.cast(),
        })
    }

    pub fn handles(&self) -> [u64; 2] {
        [self.section.raw(), self.mutex.raw()]
    }

    /// Memory for the first `n` bytes, in every process that has the section.
    fn commit(&self, n: usize) -> bool {
        // SAFETY: inside our view.
        n <= SIZE
            && !unsafe { VirtualAlloc(self.at.cast(), n, MEM_COMMIT, PAGE_READWRITE) }.is_null()
    }

    /// Runs `f` with the lock, which its thread may have already. It must not sleep.
    pub fn locked<T>(&self, f: impl FnOnce(&mut Kept) -> T) -> T {
        // SAFETY: our mutex; an abandoned one (its holder died) is ours then as well.
        unsafe { WaitForSingleObject(self.mutex.0, INFINITE) };
        let r = f(&mut Kept(self));
        // SAFETY: we own it now.
        unsafe { ReleaseMutex(self.mutex.0) };
        r
    }

    pub fn is_empty(&self) -> bool {
        self.locked(|k| k.is_empty())
    }
}

impl Drop for Rest {
    fn drop(&mut self) {
        let view = MEMORY_MAPPED_VIEW_ADDRESS {
            Value: self.at.cast(),
        };
        // SAFETY: the view that `attach` mapped.
        unsafe { UnmapViewOfFile(view) };
    }
}

/// The section while its lock is held.
pub(crate) struct Kept<'a>(&'a Rest);

impl Kept<'_> {
    fn head(&self) -> Head {
        // SAFETY: committed by `new`, aligned (the start of the view); we hold the lock.
        unsafe { self.0.at.cast::<Head>().read() }
    }

    fn set(&mut self, h: Head) {
        // SAFETY: as above.
        unsafe { self.0.at.cast::<Head>().write(h) };
    }

    pub fn is_empty(&self) -> bool {
        self.head().there == 0
    }

    /// Bytes not read yet.
    pub fn left(&self) -> usize {
        let h = self.head();
        if h.there == 0 {
            0
        } else {
            (h.len - h.off) as usize
        }
    }

    /// The credentials, and whether they were sent on purpose.
    pub fn cred(&self) -> (Cred, bool) {
        (self.head().cred, self.head().flagged != 0)
    }

    pub fn set_cred(&mut self, cred: Cred) {
        self.set(Head {
            cred,
            ..self.head()
        });
    }

    pub fn from(&self) -> Vec<u8> {
        let n = self.head().from as usize;
        // SAFETY: `put` wrote these bytes, which are committed; we hold the lock.
        unsafe { std::slice::from_raw_parts(self.0.at.add(FROM), n) }.to_vec()
    }

    /// Keeps `data`; false if that does not work (there is one already, no memory).
    pub fn put(&mut self, data: &[u8], from: &[u8], (cred, flagged): (Cred, bool)) -> bool {
        if !self.is_empty() || from.len() > DATA - FROM || !self.0.commit(DATA + data.len()) {
            return false;
        }
        // SAFETY: both ranges are inside what was committed; we hold the lock.
        unsafe {
            (self.0.at.add(FROM)).copy_from_nonoverlapping(from.as_ptr(), from.len());
            (self.0.at.add(DATA)).copy_from_nonoverlapping(data.as_ptr(), data.len());
        }
        self.set(Head {
            there: 1,
            len: data.len() as u32,
            off: 0,
            from: from.len() as u32,
            cred,
            flagged: flagged as u32,
        });
        true
    }

    /// Copies the next bytes to `buf`, which has at most `left` of them.
    pub fn copy(&self, buf: &mut [u8]) {
        assert!(buf.len() <= self.left());
        let at = DATA + self.head().off as usize;
        // SAFETY: `put` wrote these bytes, which are committed; we hold the lock.
        unsafe { (self.0.at.add(at)).copy_to_nonoverlapping(buf.as_mut_ptr(), buf.len()) };
    }

    /// `n` bytes were read; with the last one the message is gone.
    pub fn skip(&mut self, n: usize) {
        let mut h = self.head();
        h.off += n as u32;
        h.there = (h.off < h.len) as u32;
        self.set(h);
    }
}
