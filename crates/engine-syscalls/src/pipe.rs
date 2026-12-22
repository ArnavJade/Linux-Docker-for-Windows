//! Linux pipes as overlapped Windows named pipes. They are not inheritable: fork
//! duplicates each fd's handle into the child explicitly (F30).
// HANDLEs are opaque kernel values typed as pointers; they are never dereferenced.
#![allow(clippy::not_unsafe_ptr_arg_deref)]
use engine_abi::errno::*;
use windows_sys::Win32::Foundation::*;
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
    // not inheritable: fork duplicates explicitly (F30)
    let sa = engine_vfs::sandbox::private();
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
            sa,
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
            sa,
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

/// Copies buffered bytes without consuming them (tee); None if the write side is gone.
pub fn peek(h: HANDLE, buf: &mut [u8]) -> Option<usize> {
    let mut n = 0u32;
    let len = buf.len().min(u32::MAX as usize) as u32;
    // SAFETY: valid pipe handle; buf is valid for len bytes; out-pointer is a local.
    let ok = unsafe {
        PeekNamedPipe(
            h,
            buf.as_mut_ptr().cast(),
            len,
            &mut n,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    (ok != 0).then_some(n as usize)
}

thread_local! {
    /// Manual-reset event for this thread's overlapped pipe I/O (never closed: lives as long as the thread).
    static IO_EVENT: HANDLE = {
        // SAFETY: plain event creation.
        unsafe { windows_sys::Win32::System::Threading::CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) }
    };
}

/// How long an overlapped operation may take.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Wait {
    /// It completes at once or not at all: data seen by `available` may be gone already
    /// (another thread or process read it).
    Never,
    UntilSignal,
    Done,
}

impl Wait {
    pub fn unless(nonblock: bool) -> Wait {
        if nonblock {
            Wait::Never
        } else {
            Wait::UntilSignal
        }
    }
}

/// One ReadFile/WriteFile; `ov` = the handle is overlapped (our pipes), else synchronous
/// (host std handles, which may be files: an OVERLAPPED there would pin the offset).
/// Returns bytes transferred or the Win32 error; ERROR_OPERATION_ABORTED if `wait` ended a
/// blocked overlapped operation before it completed.
pub(crate) fn io_intr(
    h: HANDLE,
    ov: bool,
    wait: Wait,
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
        while wait != Wait::Done && WaitForSingleObject(o.hEvent, 0) != 0 {
            if wait == Wait::Never || crate::signal::interrupted() {
                CancelIoEx(h, &o);
                break;
            }
            crate::waiter::sleep(&[o.hEvent], None);
        }
        if GetOverlappedResult(h, &o, &mut n, 1) == 0 {
            let e = GetLastError();
            // A cancelled write may already have handed bytes to the reader.
            return if e == ERROR_OPERATION_ABORTED && n > 0 {
                Ok(n)
            } else {
                Err(e)
            };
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
    // A pending read lowers the writer's WriteQuotaAvailable by its size: cap it so a
    // nonblocking writer still sees space (measured: 64 KiB read => quota 0).
    let len = buf.len().min(if ov { 32 << 10 } else { u32::MAX as usize }) as u32;
    // SAFETY: buf is valid for len bytes until `io` returns.
    match io_intr(h, ov, Wait::unless(nonblock), |n, o| unsafe {
        ReadFile(h, buf.as_mut_ptr(), len, n, o)
    }) {
        Ok(n) => Ok(n as usize),
        Err(ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED | ERROR_HANDLE_EOF) => Ok(0),
        Err(ERROR_OPERATION_ABORTED) if nonblock => Err(EAGAIN),
        Err(ERROR_OPERATION_ABORTED) => Err(EINTR), // signal (above) or console Ctrl-C
        Err(_) => Err(EIO),
    }
}

/// Blocking write to one of our (overlapped) pipes; a signal interrupts it
/// (partial count, else EINTR).
pub fn write(h: HANDLE, buf: &[u8]) -> Result<usize, i32> {
    write_any(h, buf, true)
}

/// O_NONBLOCK write: what fits now (PIPE_BUF-sized writes, and all with `whole` =
/// message-mode frames, are all or nothing), else EAGAIN.
pub fn write_nonblock(h: HANDLE, buf: &[u8], whole: bool) -> Result<usize, i32> {
    use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult};
    let q = write_quota(h).unwrap_or(u32::MAX) as usize;
    // q == 0 may also mean "readers are pending" (see read_any): then the write completes.
    let len = if whole || q >= buf.len() || buf.len() <= 4096 || q == 0 {
        buf.len()
    } else {
        q
    }
    .min(1 << 20) as u32;
    // SAFETY: OVERLAPPED is plain data; buf outlives the operation (we wait below).
    let mut o: OVERLAPPED = unsafe { std::mem::zeroed() };
    o.hEvent = IO_EVENT.with(|e| *e);
    let mut n = 0u32;
    // SAFETY: as above; a write that does not fit pends whole and cancels with n = 0.
    unsafe {
        if WriteFile(h, buf.as_ptr(), len, &mut n, &mut o) == 0 {
            match GetLastError() {
                ERROR_IO_PENDING => {
                    CancelIoEx(h, &o);
                }
                ERROR_NO_DATA | ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED => return Err(EPIPE),
                _ => return Err(EIO),
            }
        }
        if GetOverlappedResult(h, &o, &mut n, 1) == 0 && n == 0 {
            return match GetLastError() {
                ERROR_OPERATION_ABORTED => Err(EAGAIN),
                ERROR_NO_DATA | ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED => Err(EPIPE),
                _ => Err(EIO),
            };
        }
    }
    Ok(n as usize)
}

/// Write to a synchronous host handle (stdout/stderr).
pub fn write_std(h: HANDLE, buf: &[u8]) -> Result<usize, i32> {
    write_any(h, buf, false)
}

fn write_any(h: HANDLE, buf: &[u8], ov: bool) -> Result<usize, i32> {
    let mut done = 0;
    while done < buf.len() {
        let mut len = (buf.len() - done).min(1 << 20) as u32;
        // Like Linux, first fill what is free now: a write that does not fit pends whole,
        // and a signal would then cancel it with nothing written.
        if let Some(q @ 1..) = ov.then(|| write_quota(h)).flatten() {
            len = len.min(q);
        }
        let p = buf[done..].as_ptr();
        // SAFETY: buf[done..] is valid for len bytes until `io` returns.
        match io_intr(h, ov, Wait::UntilSignal, |n, o| unsafe {
            WriteFile(h, p, len, n, o)
        }) {
            Ok(n) => done += n as usize,
            Err(_) if done > 0 => break,
            Err(ERROR_NO_DATA | ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED) => return Err(EPIPE),
            Err(ERROR_OPERATION_ABORTED) => return Err(EINTR),
            Err(_) => return Err(EIO),
        }
    }
    Ok(done)
}

/// Engine-internal blocking write (fork snapshots): never interrupted by a pending
/// guest signal, which would fail the fork (Linux fork never fails with EINTR).
pub fn write_uninterruptible(h: HANDLE, buf: &[u8]) -> Result<usize, i32> {
    let len = buf.len().min(1 << 20) as u32;
    // SAFETY: buf is valid for len bytes until `io_intr` returns.
    match io_intr(h, true, Wait::Done, |n, o| unsafe {
        WriteFile(h, buf.as_ptr(), len, n, o)
    }) {
        Ok(n) => Ok(n as usize),
        Err(ERROR_NO_DATA | ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED) => Err(EPIPE),
        Err(_) => Err(EIO),
    }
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
            // SAFETY: w is NUL-terminated; the attributes are static (not inheritable).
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
    // SAFETY: w is NUL-terminated; the attributes are static (not inheritable).
    let h = unsafe {
        CreateNamedPipeW(
            w.as_ptr(),
            PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            1 << 16,
            1 << 16,
            0,
            engine_vfs::sandbox::private(),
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
    match io_intr(h.0, true, Wait::UntilSignal, |_, o| unsafe {
        ConnectNamedPipe(h.0, o)
    }) {
        Ok(_) | Err(ERROR_PIPE_CONNECTED) => Ok(h),
        Err(ERROR_OPERATION_ABORTED) => Err(EINTR),
        Err(_) => Err(EIO),
    }
}

/// Free bytes in the reader's buffer, queried on the write end; None if the reader is
/// gone (FILE_PIPE_CLOSING_STATE) or the query fails.
pub fn write_quota(h: HANDLE) -> Option<u32> {
    use windows_sys::Wdk::Storage::FileSystem::{
        FILE_PIPE_LOCAL_INFORMATION, FilePipeLocalInformation, NtQueryInformationFile,
    };
    // SAFETY: both structs are plain data; zero is a valid initial state.
    let mut info: FILE_PIPE_LOCAL_INFORMATION = unsafe { std::mem::zeroed() };
    let mut iosb: windows_sys::Win32::System::IO::IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    // SAFETY: out-pointers are locals of the size passed.
    let st = unsafe {
        NtQueryInformationFile(
            h,
            &mut iosb,
            (&raw mut info).cast(),
            size_of::<FILE_PIPE_LOCAL_INFORMATION>() as u32,
            FilePipeLocalInformation,
        )
    };
    (st >= 0 && info.NamedPipeState != 4).then_some(info.WriteQuotaAvailable)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_nonblock_t(h: HANDLE, b: &[u8]) -> Result<usize, i32> {
        write_nonblock(h, b, false)
    }

    #[test]
    fn nonblocking_write_fills_then_eagain() {
        let (r, w) = pipe().unwrap();
        // A pending reader must not make the pipe look full.
        let rh = r.0 as usize;
        let t = std::thread::spawn(move || read(rh as HANDLE, &mut [0u8; 65536], false).unwrap());
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert_eq!(write_nonblock_t(w.0, b"hi"), Ok(2));
        assert_eq!(t.join().unwrap(), 2);
        assert_eq!(write_nonblock_t(w.0, &[1u8; 65000]), Ok(65000));
        assert_eq!(write_nonblock_t(w.0, &[2u8; 1000]), Err(EAGAIN)); // <= PIPE_BUF: atomic
        assert_eq!(write_nonblock_t(w.0, &[3u8; 8000]), Ok(536)); // > PIPE_BUF: partial
        assert_eq!(write_nonblock_t(w.0, b"x"), Err(EAGAIN));
        assert_eq!(available(r.0), Some(65536));
        drop(r);
        assert_eq!(write_quota(w.0), None);
        assert_eq!(write_nonblock_t(w.0, b"x"), Err(EPIPE));
    }
}
