//! Faults on small or used-up stacks. Windows writes the record of an exception, 2 to 5 KiB,
//! below the stack pointer of the thread that faulted: with Go into the stack of another
//! goroutine (B4), and after a stack overflow nowhere, which ends the process before its
//! handler. Only a debugger hears of the exception before that. So the supervisor is the
//! debugger of a process with a SIGSEGV or SIGBUS handler on another stack, and all it does with a fault of guest code
//! is to move the thread to `Entry::code`, with the record and the context in a section that
//! both have (`Board`); the rest happens there (engine-cpu, `winlinux_debug_entry`).
//!
//! It has no right to read or write the memory of the process (D161): that is what programs
//! that steal passwords ask for. The process may be hostile: of the board we only believe
//! which places are free.
use crate::overlay::Res;
use crate::peer;
use crate::sandbox::Owned;
use engine_abi::errno::*;
use std::mem::zeroed;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::SeqCst};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::System::Diagnostics::Debug::*;
use windows_sys::Win32::System::Memory::*;
use windows_sys::Win32::System::Threading::*;

/// What we have to know of the process.
#[derive(Clone, Copy)]
pub struct Entry {
    /// Offset in the TEB of the pointer to the running guest context.
    pub slot: u64,
    /// Goes on with rcx = place of the `Fault` in the board, rdx = `slot`, all else as it was.
    pub code: u64,
    /// Where a signal moves a thread that runs guest code.
    pub moved: u64,
}

#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct Fault {
    record: EXCEPTION_RECORD,
    /// The system wants a CONTEXT at a multiple of 16.
    _pad: u64,
    context: CONTEXT,
}
const _: () = assert!(std::mem::offset_of!(Fault, context) == 160);

/// Where the supervisor puts what it knows of a fault until the thread has read it.
#[repr(C)]
struct Place {
    fault: Fault,
    /// Right behind the fault (engine-cpu, `debugged`): the id of the thread it is for, until
    /// that has copied it. A signal can move the thread elsewhere before it comes to that:
    /// so its next fault takes the same place, and its end frees it.
    taken: AtomicU64,
}

#[repr(C)]
struct Board {
    /// The process runs native guest code: everything outside of Windows' programs and
    /// libraries is the guest's (the compiled code of arm64 is ours).
    native: AtomicU64,
    places: [Place; 32],
}
const _: () = assert!(std::mem::offset_of!(Place, taken) == 160 + size_of::<CONTEXT>());

/// The board of this process, once it is watched.
static OWN: AtomicUsize = AtomicUsize::new(0);
static NATIVE: AtomicBool = AtomicBool::new(true);

/// Says what the process runs from now on (see `Board::native`).
pub fn set_native(on: bool) {
    NATIVE.store(on, SeqCst);
    let b = OWN.load(SeqCst) as *const Board;
    if !b.is_null() {
        // SAFETY: `ask` has mapped it for the life of the process.
        unsafe { (*b).native.store(on as u64, SeqCst) };
    }
}

/// A view of the board.
struct View(*const Board);
// SAFETY: one thread has it, and what others touch at the same time is atomic.
unsafe impl Send for View {}

impl View {
    fn of(section: HANDLE) -> Option<View> {
        // SAFETY: the result is checked; it fails if the section is smaller.
        let v = unsafe { MapViewOfFile(section, FILE_MAP_WRITE, 0, 0, size_of::<Board>()) };
        (!v.Value.is_null()).then_some(View(v.Value as _))
    }

    /// Place `i`, and whose it is.
    fn place(&self, i: usize) -> (*const Place, &AtomicU64) {
        // SAFETY: the view is there as long as `self`; `i` is checked by the index.
        unsafe {
            let p = &raw const (*self.0).places[i];
            (p, &(*p).taken)
        }
    }
}

impl Drop for View {
    fn drop(&mut self) {
        // SAFETY: our own view, not used after this.
        unsafe { UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS { Value: self.0 as _ }) };
    }
}

impl Entry {
    /// Asks the supervisor to look after this process. `ready` hears where the board is before
    /// it is used.
    pub fn ask(&self, ready: impl FnOnce(usize)) -> Res<()> {
        let e = [self.slot, self.code, self.moved];
        let e: Vec<u8> = e.iter().flat_map(|v| v.to_le_bytes()).collect();
        let r = crate::broker::call(&[b"faults".to_vec(), e])?;
        if r.is_empty() {
            return Ok(()); // it does not watch
        }
        let section = Owned(crate::broker::handle_value(&r, 0)? as _);
        let v = View::of(section.0).ok_or(ENOMEM)?;
        ready(v.0 as usize);
        OWN.store(v.0 as usize, SeqCst);
        std::mem::forget(v); // for the life of the process
        set_native(NATIVE.load(SeqCst));
        Ok(())
    }

    pub(crate) fn from_bytes(b: &[u8]) -> Option<Entry> {
        let (v, []) = b.as_chunks::<8>() else {
            return None;
        };
        let v: Vec<u64> = v.iter().map(|b| u64::from_le_bytes(*b)).collect();
        let &[slot, code, moved] = &v[..] else {
            return None;
        };
        Some(Entry { slot, code, moved })
    }
}

/// DBGUI_WAIT_STATE_CHANGE: what happened, where, and up to 160 bytes about it.
#[repr(C)]
struct Event {
    state: u32,
    thread: [usize; 2],
    about: [u64; 20],
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtCreateDebugObject(h: *mut HANDLE, access: u32, oa: *const u8, flags: u32) -> NTSTATUS;
    fn NtDebugActiveProcess(p: HANDLE, d: HANDLE) -> NTSTATUS;
    fn NtWaitForDebugEvent(d: HANDLE, alert: u8, t: *const i64, e: *mut Event) -> NTSTATUS;
    fn NtDebugContinue(d: HANDLE, thread: *const [usize; 2], status: NTSTATUS) -> NTSTATUS;
}

/// Becomes the debugger of process `pid` (one of our container: `broker::connection`) until
/// it ends. Gives the section of the board, for the process; None if it is not watched.
pub(crate) fn watch(pid: u32, e: Entry) -> Res<Option<Owned>> {
    // for machines whose virus scanner objects to debuggers; then Go programs that recover
    // from nil pointers can damage a stack, and no handler runs after a stack overflow
    if std::env::var_os("WINLINUX_NO_DEBUGGER").is_some() {
        return Ok(None);
    }
    let p = peer::open(pid, peer::DEBUG).ok_or(EPERM)?;
    // SAFETY: plain calls; the handles are owned, the results checked. Flags 0: the process
    // lives on without its debugger.
    let (d, section) = unsafe {
        let mut d = null_mut();
        if NtCreateDebugObject(&mut d, 0x1f_000f, null(), 0) != 0 {
            return Err(EPERM);
        }
        let size = size_of::<Board>() as u32;
        let s = CreateFileMappingW(
            INVALID_HANDLE_VALUE,
            null(),
            PAGE_READWRITE,
            0,
            size,
            null(),
        );
        (Owned(d), Owned(s))
    };
    let board = View::of(section.0).ok_or(ENOMEM)?;
    // SAFETY: two live handles.
    match unsafe { NtDebugActiveProcess(p.0, d.0) } {
        0 => {}
        STATUS_PORT_ALREADY_SET => return Ok(None),
        _ => return Err(EPERM),
    }
    // without a thread `d` is closed here, and the process goes on as before
    let looped = std::thread::Builder::new().stack_size(256 << 10);
    let looped = looped.spawn(move || events(&p, &d, &e, &board));
    looped.map(|_| Some(section)).map_err(|_| EAGAIN)
}

fn events(p: &Owned, d: &Owned, e: &Entry, b: &View) {
    // Every new thread, every one that ends and every fault waits for us, and we have little to
    // do: next to busy programs we must not queue for a processor.
    // SAFETY: the pseudo handle of this thread.
    unsafe { SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST) };
    loop {
        // SAFETY: a plain structure the system fills.
        let mut ev: Event = unsafe { zeroed() };
        // SAFETY: a live handle and a local out-pointer; waits without end.
        if unsafe { NtWaitForDebugEvent(d.0, 0, null(), &mut ev) } != 0 {
            return;
        }
        let mut status = DBG_CONTINUE;
        if ev.state == 4 {
            // the end of a thread
            for i in 0..32 {
                _ = b
                    .place(i)
                    .1
                    .compare_exchange(ev.thread[1] as u64, 0, SeqCst, SeqCst);
            }
        }
        // the handles of the process, thread or file that come with an event are ours
        let handles: &[usize] = match ev.state {
            2 | 9 => &[0],
            3 => &[0, 1, 3],
            6..=8 => {
                // SAFETY: an exception's event starts with its record.
                let r = unsafe { &*(&raw const ev.about).cast::<EXCEPTION_RECORD>() };
                // CloseHandle of a bad handle is an exception only with a debugger
                let ours = r.ExceptionCode == STATUS_INVALID_HANDLE
                    || redirect(p, ev.thread[1], r, e, b).is_some();
                if !ours {
                    status = DBG_EXCEPTION_NOT_HANDLED;
                }
                &[]
            }
            _ => &[],
        };
        for &i in handles {
            // SAFETY: see above; null for a file without a handle.
            unsafe { CloseHandle(ev.about[i] as HANDLE) };
        }
        // SAFETY: a live handle and the thread of the event.
        let r = unsafe { NtDebugContinue(d.0, &ev.thread, status) };
        if r != 0 || ev.state == 5 {
            return; // the process has ended
        }
    }
}

/// A fault of guest code in thread `tid`: lets it go on in `e.code`. None: not one of guest
/// code, it goes its usual way.
fn redirect(p: &Owned, tid: usize, r: &EXCEPTION_RECORD, e: &Entry, b: &View) -> Option<()> {
    // ptrace's single step: the in-process handler keeps the trap flag, which a moved thread loses
    // shortcut: its record is written on the guest stack, matters for a debugger on Go programs
    if r.ExceptionCode == STATUS_SINGLE_STEP {
        return None;
    }
    // SAFETY: mapped as long as `b`.
    if unsafe { (*b.0).native.load(SeqCst) } == 0 {
        return None;
    }
    let access = THREAD_GET_CONTEXT | THREAD_SET_CONTEXT;
    // SAFETY: plain call; owned. The thread is stopped until we continue it.
    let t = Owned(unsafe { OpenThread(access, 0, tid as u32) });
    // SAFETY: plain structures; the pointers are locals of the right size and alignment.
    let mut f = unsafe {
        let mut f = Fault {
            record: *r,
            _pad: 0,
            context: zeroed(),
        };
        f.context.ContextFlags = CONTEXT_CONTROL_AMD64 | CONTEXT_INTEGER_AMD64;
        let mut mbi: MEMORY_BASIC_INFORMATION = zeroed();
        if GetThreadContext(t.0, &mut f.context) == 0 {
            return None;
        }
        // host code between the two sides, or the handler itself: as without us
        VirtualQueryEx(p.0, f.context.Rip as _, &mut mbi, size_of_val(&mbi));
        if mbi.Type == MEM_IMAGE {
            // moved there since the fault, to take a signal: it will come back to it
            let moved = f.context.Rip == e.moved;
            return moved.then_some(());
        }
        f
    };
    // the thread is still behind the int3; a handler gets the int3's address, as Windows
    // gives it without a debugger
    if r.ExceptionCode == STATUS_BREAKPOINT {
        f.context.Rip = r.ExceptionAddress as u64;
    }
    // (all are taken only when 32 threads have not come to run since their faults)
    // SAFETY: mapped as long as `b`; `taken` is atomic, and who sets it has the place.
    unsafe {
        let me = tid as u64;
        let free = |i: &usize| {
            let taken = b.place(*i).1;
            taken.compare_exchange(0, me, SeqCst, SeqCst).is_ok()
        };
        let own = (0..32).find(|i| b.place(*i).1.load(SeqCst) == me);
        let place = b.place(own.or_else(|| (0..32).find(free))?).0;
        (&raw const (*place).fault).cast_mut().write_volatile(f);
        let mut c = f.context;
        (c.Rip, c.Rcx, c.Rdx) = (e.code, place as u64 - b.0 as u64, e.slot);
        c.EFlags = 0x202;
        if SetThreadContext(t.0, &c) == 0 {
            (*place).taken.store(0, SeqCst);
            return None;
        }
    }
    Some(())
}
