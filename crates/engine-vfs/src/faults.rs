//! Faults on small or used-up stacks. Windows writes the record of an exception, 2 to 5 KiB,
//! below the stack pointer of the thread that faulted: with Go into the stack of another
//! goroutine (B4), and after a stack overflow nowhere, which ends the process before its
//! handler. Only a debugger hears of the exception before that. So the supervisor is the
//! debugger of a process with a SIGSEGV or SIGBUS handler on another stack, and all it does with a fault of guest code
//! is to move the thread to `Entry::code` on its own Windows stack, with the record beside
//! its context; the rest happens there (engine-cpu, `winlinux_debug_entry`).
//!
//! The process may be hostile: what it gives us is used only to read and write its own
//! memory, by the system, which checks the addresses.
use crate::overlay::Res;
use crate::sandbox::Owned;
use engine_abi::errno::*;
use std::mem::zeroed;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::System::Diagnostics::Debug::*;
use windows_sys::Win32::System::Memory::*;
use windows_sys::Win32::System::Threading::*;

/// What we have to know of the process, as offsets and addresses in its memory.
#[derive(Clone, Copy)]
pub struct Entry {
    /// Offset in the TEB of the pointer to the running guest context (null = none).
    pub slot: u64,
    /// In the context: u64, not 0 while guest code runs.
    pub in_guest: u64,
    /// In the context: the stack pointer of the host side.
    pub host_rsp: u64,
    /// In the context: room for `Fault` (engine-cpu has the same structure).
    pub fault: u64,
    /// Goes on with rcx = context, rsp = its host_rsp.
    pub code: u64,
    /// Where a signal moves a thread that runs guest code.
    pub moved: u64,
}

#[repr(C, align(16))]
struct Fault {
    record: EXCEPTION_RECORD,
    /// The system wants a CONTEXT at a multiple of 16.
    _pad: u64,
    context: CONTEXT,
}
const _: () = assert!(std::mem::offset_of!(Fault, context) == 160);

impl Entry {
    /// Asks the supervisor to look after this process.
    pub fn ask(&self) -> Res<()> {
        let e = [
            self.slot,
            self.in_guest,
            self.host_rsp,
            self.fault,
            self.code,
            self.moved,
        ];
        let e: Vec<u8> = e.iter().flat_map(|v| v.to_le_bytes()).collect();
        crate::broker::call(&[b"faults".to_vec(), e]).map(drop)
    }

    pub(crate) fn from_bytes(b: &[u8]) -> Option<Entry> {
        let (v, []) = b.as_chunks::<8>() else {
            return None;
        };
        let v: Vec<u64> = v.iter().map(|b| u64::from_le_bytes(*b)).collect();
        let &[slot, in_guest, host_rsp, fault, code, moved] = &v[..] else {
            return None;
        };
        Some(Entry {
            slot,
            in_guest,
            host_rsp,
            fault,
            code,
            moved,
        })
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
    fn NtQueryInformationThread(
        t: HANDLE,
        class: u32,
        out: *mut u64,
        len: u32,
        n: *mut u32,
    ) -> NTSTATUS;
}

/// Becomes the debugger of process `pid` (one of our container: `broker::connection`) until
/// it ends.
pub(crate) fn watch(pid: u32, e: Entry) -> Res<()> {
    // for machines whose virus scanner objects to debuggers; then Go programs that recover
    // from nil pointers can damage a stack, and no handler runs after a stack overflow
    if std::env::var_os("WINLINUX_NO_DEBUGGER").is_some() {
        return Ok(());
    }
    const SET_PORT: u32 = 0x800;
    let rights = SET_PORT
        | PROCESS_VM_READ
        | PROCESS_VM_WRITE
        | PROCESS_VM_OPERATION
        | PROCESS_QUERY_INFORMATION
        | PROCESS_SUSPEND_RESUME;
    // SAFETY: plain calls; the handles are owned, the results checked. Flags 0: the process
    // lives on without its debugger.
    let (p, d) = unsafe {
        let p = Owned(OpenProcess(rights, 0, pid));
        let mut d = null_mut();
        if p.0.is_null() || NtCreateDebugObject(&mut d, 0x1f_000f, null(), 0) != 0 {
            return Err(EPERM);
        }
        (p, Owned(d))
    };
    // SAFETY: two live handles.
    match unsafe { NtDebugActiveProcess(p.0, d.0) } {
        0 => {}
        STATUS_PORT_ALREADY_SET => return Ok(()),
        _ => return Err(EPERM),
    }
    // without a thread `d` is closed here, and the process goes on as before
    let looped = std::thread::Builder::new().stack_size(256 << 10);
    let looped = looped.spawn(move || events(&p, &d, &e));
    looped.map(drop).map_err(|_| EAGAIN)
}

fn events(p: &Owned, d: &Owned, e: &Entry) {
    loop {
        // SAFETY: a plain structure the system fills.
        let mut ev: Event = unsafe { zeroed() };
        // SAFETY: a live handle and a local out-pointer; waits without end.
        if unsafe { NtWaitForDebugEvent(d.0, 0, null(), &mut ev) } != 0 {
            return;
        }
        let mut status = DBG_CONTINUE;
        // the handles of the process, thread or file that come with an event are ours
        let handles: &[usize] = match ev.state {
            2 | 9 => &[0],
            3 => &[0, 1, 3],
            6..=8 => {
                // SAFETY: an exception's event starts with its record.
                let r = unsafe { &*(&raw const ev.about).cast::<EXCEPTION_RECORD>() };
                // CloseHandle of a bad handle is an exception only with a debugger
                let ours = r.ExceptionCode == STATUS_INVALID_HANDLE
                    || redirect(p, ev.thread[1], r, e).is_some();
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
fn redirect(p: &Owned, tid: usize, r: &EXCEPTION_RECORD, e: &Entry) -> Option<()> {
    // ptrace's single step: the in-process handler keeps the trap flag, which a moved thread loses
    // shortcut: its record is written on the guest stack, matters for a debugger on Go programs
    if r.ExceptionCode == STATUS_SINGLE_STEP {
        return None;
    }
    let read = |at: u64| {
        let mut v = 0u64;
        // SAFETY: the system checks the source; the destination is a local.
        let ok = unsafe { ReadProcessMemory(p.0, at as _, (&raw mut v).cast(), 8, null_mut()) };
        (ok != 0).then_some(v)
    };
    let access = THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_QUERY_INFORMATION;
    // SAFETY: plain call; owned. The thread is stopped until we continue it.
    let t = Owned(unsafe { OpenThread(access, 0, tid as u32) });
    let mut basic = [0u64; 6]; // THREAD_BASIC_INFORMATION: status, TEB, ...
    // SAFETY: the buffer has the size given.
    if unsafe { NtQueryInformationThread(t.0, 0, basic.as_mut_ptr(), 48, null_mut()) } != 0 {
        return None;
    }
    let ctx = read(basic[1].wrapping_add(e.slot)).filter(|c| *c != 0)?;
    read(ctx.wrapping_add(e.in_guest)).filter(|v| *v != 0)?;
    let host_rsp = read(ctx.wrapping_add(e.host_rsp))?;
    // SAFETY: plain structures; the pointers are locals of the right size and alignment.
    unsafe {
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
        // the thread is still behind the int3; a handler gets the int3's address, as Windows
        // gives it without a debugger
        if r.ExceptionCode == STATUS_BREAKPOINT {
            f.context.Rip = r.ExceptionAddress as u64;
        }
        let at = ctx.wrapping_add(e.fault);
        let from = (&raw const f).cast();
        if WriteProcessMemory(p.0, at as _, from, size_of::<Fault>(), null_mut()) == 0 {
            return None;
        }
        (f.context.Rip, f.context.Rcx, f.context.Rsp) = (e.code, ctx, host_rsp);
        f.context.EFlags = 0x202;
        (SetThreadContext(t.0, &f.context) != 0).then_some(())
    }
}
