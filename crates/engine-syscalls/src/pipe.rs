//! Linux pipes as overlapped Windows named pipes. They are not inheritable: fork
//! duplicates each fd's handle into the child explicitly (F30).
// HANDLEs are opaque kernel values typed as pointers; they are never dereferenced.
#![allow(clippy::not_unsafe_ptr_arg_deref)]
use engine_abi::errno::*;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};
use windows_sys::Win32::System::IO::OVERLAPPED;
use windows_sys::Win32::System::Pipes::PeekNamedPipe;

/// An owned Win32 handle (closed on drop).
#[derive(Debug)]
pub struct Handle(pub HANDLE);

// SAFETY: Win32 kernel handles may be used from any thread.
unsafe impl Send for Handle {}
unsafe impl Sync for Handle {}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: we own the handle.
        unsafe { CloseHandle(self.0) };
    }
}

impl Handle {
    pub fn raw(&self) -> u64 {
        self.0 as u64
    }
}

/// (read end, write end), both overlapped and not inheritable. A named pipe, not
/// CreatePipe: on a synchronous pipe, PeekNamedPipe (poll readiness) blocks
/// while another thread or process sits in ReadFile on the same handle.
pub fn pipe() -> Result<(Handle, Handle), i32> {
    use std::sync::atomic::{AtomicU32, Ordering};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, OPEN_EXISTING,
        PIPE_ACCESS_INBOUND,
    };
    use windows_sys::Win32::System::Pipes::{
        CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };
    static N: AtomicU32 = AtomicU32::new(0);
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: 0, // fork duplicates explicitly (F30)
    };
    let name: Vec<u16> = format!(
        r"\\.\pipe\winlinux-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    )
    .encode_utf16()
    .chain([0])
    .collect();
    // SAFETY: name is NUL-terminated; sa is a valid local.
    let r = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            1 << 16,
            1 << 16,
            0,
            &sa,
        )
    };
    if r == INVALID_HANDLE_VALUE {
        return Err(EMFILE);
    }
    let r = Handle(r);
    // SAFETY: as above.
    let w = unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_WRITE,
            0,
            &sa,
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED,
            std::ptr::null_mut(),
        )
    };
    if w == INVALID_HANDLE_VALUE {
        return Err(EMFILE);
    }
    Ok((r, Handle(w)))
}

/// Bytes available to read without blocking; None if the write side is gone.
pub fn available(h: HANDLE) -> Option<u32> {
    let mut avail = 0u32;
    // SAFETY: valid pipe handle; out-pointer is a local.
    let ok = unsafe {
        PeekNamedPipe(
            h,
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            &mut avail,
            std::ptr::null_mut(),
        )
    };
    (ok != 0).then_some(avail)
}

thread_local! {
    /// Manual-reset event for this thread's overlapped pipe I/O (never closed: lives as long as the thread).
    static IO_EVENT: HANDLE = {
        // SAFETY: plain event creation.
        unsafe { windows_sys::Win32::System::Threading::CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) }
    };
}

/// One ReadFile/WriteFile; `ov` = the handle is overlapped (our pipes), else synchronous
/// (host std handles, which may be files: an OVERLAPPED there would pin the offset).
/// Returns bytes transferred or the Win32 error.
pub(crate) fn io(
    h: HANDLE,
    ov: bool,
    op: impl FnOnce(*mut u32, *mut OVERLAPPED) -> i32,
) -> Result<u32, u32> {
    io_intr(h, ov, false, op)
}

/// `io`, and with `intr` a pending signal cancels a blocked overlapped operation
/// (ERROR_OPERATION_ABORTED unless it completed first). Only for reads: a cancelled
/// write's partial count is not reliable on named pipes.
pub(crate) fn io_intr(
    h: HANDLE,
    ov: bool,
    intr: bool,
    op: impl FnOnce(*mut u32, *mut OVERLAPPED) -> i32,
) -> Result<u32, u32> {
    use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult};
    use windows_sys::Win32::System::Threading::WaitForSingleObject;
    let mut n = 0u32;
    if !ov {
        // SAFETY: trivially safe error query after the call.
        return if op(&mut n, std::ptr::null_mut()) != 0 {
            Ok(n)
        } else {
            Err(unsafe { GetLastError() })
        };
    }
    // SAFETY: OVERLAPPED is plain data; zero is its valid initial state.
    let mut o: OVERLAPPED = unsafe { std::mem::zeroed() };
    o.hEvent = IO_EVENT.with(|e| *e);
    // SAFETY: `o` outlives the operation: we wait for completion before returning.
    unsafe {
        if op(&mut n, &mut o) == 0 && GetLastError() != ERROR_IO_PENDING {
            return Err(GetLastError());
        }
        // 20 ms slices like the futex wait; WAIT_OBJECT_0 = 0 = completed.
        while intr && WaitForSingleObject(o.hEvent, 20) != 0 {
            if crate::signal::interrupted() {
                CancelIoEx(h, &o);
                break;
            }
        }
        if GetOverlappedResult(h, &o, &mut n, 1) == 0 {
            return Err(GetLastError());
        }
    }
    Ok(n)
}

/// Read from one of our (overlapped) pipes.
pub fn read(h: HANDLE, buf: &mut [u8], nonblock: bool) -> Result<usize, i32> {
    read_any(h, buf, nonblock, true)
}

/// Read from a synchronous host handle (stdin).
pub fn read_std(h: HANDLE, buf: &mut [u8], nonblock: bool) -> Result<usize, i32> {
    read_any(h, buf, nonblock, false)
}

fn read_any(h: HANDLE, buf: &mut [u8], nonblock: bool, ov: bool) -> Result<usize, i32> {
    if nonblock {
        match available(h) {
            Some(0) => return Err(EAGAIN),
            None => return Ok(0),
            Some(_) => {}
        }
    }
    let len = buf.len().min(u32::MAX as usize) as u32;
    // SAFETY: buf is valid for len bytes until `io` returns.
    match io_intr(h, ov, true, |n, o| unsafe {
        ReadFile(h, buf.as_mut_ptr(), len, n, o)
    }) {
        Ok(n) => Ok(n as usize),
        Err(ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED | ERROR_HANDLE_EOF) => Ok(0),
        Err(ERROR_OPERATION_ABORTED) => Err(EINTR), // signal (above) or console Ctrl-C
        Err(_) => Err(EIO),
    }
}

/// Write to one of our (overlapped) pipes.
pub fn write(h: HANDLE, buf: &[u8]) -> Result<usize, i32> {
    write_any(h, buf, true)
}

/// Write to a synchronous host handle (stdout/stderr).
pub fn write_std(h: HANDLE, buf: &[u8]) -> Result<usize, i32> {
    write_any(h, buf, false)
}

fn write_any(h: HANDLE, buf: &[u8], ov: bool) -> Result<usize, i32> {
    let mut done = 0;
    while done < buf.len() {
        let len = (buf.len() - done).min(1 << 20) as u32;
        let p = buf[done..].as_ptr();
        // SAFETY: buf[done..] is valid for len bytes until `io` returns.
        match io(h, ov, |n, o| unsafe { WriteFile(h, p, len, n, o) }) {
            Ok(n) => done += n as usize,
            Err(_) if done > 0 => break,
            Err(ERROR_NO_DATA | ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED) => return Err(EPIPE),
            Err(_) => return Err(EIO),
        }
    }
    Ok(done)
}

/// A fresh pipe name for a FIFO inode created by mknod (stored as its inline data).
pub fn fifo_name() -> String {
    use std::sync::atomic::{AtomicU32, Ordering};
    static N: AtomicU32 = AtomicU32::new(0);
    format!(
        r"\\.\pipe\winlinux-f-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    )
}

/// open(2) of a FIFO named `name`: the reader is a named-pipe server instance and
/// blocks until a writer connects; a writer is a client and blocks until a reader
/// exists (O_NONBLOCK: ENXIO). O_RDWR opens a reader without waiting.
/// shortcut: one writer per reader open at a time (a second concurrent writer
/// waits for the next reader open, Linux would merge them); O_RDWR cannot write.
pub fn open_fifo(name: &str, write: bool, rdwr: bool, nonblock: bool) -> Result<Handle, i32> {
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, PIPE_ACCESS_INBOUND,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
        PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };
    let w: Vec<u16> = name.encode_utf16().chain([0]).collect();
    if write {
        loop {
            // SAFETY: w is NUL-terminated; no security attributes (not inheritable).
            let h = unsafe {
                CreateFileW(
                    w.as_ptr(),
                    GENERIC_WRITE,
                    0,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED,
                    std::ptr::null_mut(),
                )
            };
            if h != INVALID_HANDLE_VALUE {
                return Ok(Handle(h));
            }
            // SAFETY: plain error query.
            let e = unsafe { GetLastError() };
            if e != ERROR_FILE_NOT_FOUND && e != ERROR_PIPE_BUSY {
                return Err(EIO);
            }
            if nonblock && e == ERROR_FILE_NOT_FOUND {
                return Err(ENXIO);
            }
            if crate::signal::interrupted() {
                return Err(EINTR);
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }
    // SAFETY: w is NUL-terminated; no security attributes (not inheritable).
    let h = unsafe {
        CreateNamedPipeW(
            w.as_ptr(),
            PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            1 << 16,
            1 << 16,
            0,
            std::ptr::null(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(EIO);
    }
    let h = Handle(h);
    if nonblock || rdwr {
        return Ok(h); // reads see EOF until a writer connects
    }
    // SAFETY: the OVERLAPPED is owned by io_intr, which waits for completion.
    match io_intr(h.0, true, true, |_, o| unsafe { ConnectNamedPipe(h.0, o) }) {
        Ok(_) | Err(ERROR_PIPE_CONNECTED) => Ok(h),
        Err(ERROR_OPERATION_ABORTED) => Err(EINTR),
        Err(_) => Err(EIO),
    }
}
