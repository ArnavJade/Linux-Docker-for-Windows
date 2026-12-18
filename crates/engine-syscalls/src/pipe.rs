//! Linux pipes as inheritable Windows anonymous pipes, so they survive fork (a
//! forked child is a new Windows process that inherits handles by value).
// HANDLEs are opaque kernel values typed as pointers; they are never dereferenced.
#![allow(clippy::not_unsafe_ptr_arg_deref)]
use engine_abi::errno::*;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};
use windows_sys::Win32::System::Pipes::{CreatePipe, PeekNamedPipe};

/// An owned, inheritable Win32 handle (closed on drop).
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

/// (read end, write end), both inheritable.
pub fn pipe() -> Result<(Handle, Handle), i32> {
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: 1,
    };
    let (mut r, mut w) = (std::ptr::null_mut(), std::ptr::null_mut());
    // SAFETY: out-pointers are valid locals.
    if unsafe { CreatePipe(&mut r, &mut w, &sa, 1 << 16) } == 0 {
        return Err(EMFILE);
    }
    Ok((Handle(r), Handle(w)))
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

pub fn read(h: HANDLE, buf: &mut [u8], nonblock: bool) -> Result<usize, i32> {
    if nonblock {
        match available(h) {
            Some(0) => return Err(EAGAIN),
            None => return Ok(0),
            Some(_) => {}
        }
    }
    let mut n = 0u32;
    let len = buf.len().min(u32::MAX as usize) as u32;
    // SAFETY: buf is valid for len bytes; synchronous handle.
    if unsafe { ReadFile(h, buf.as_mut_ptr(), len, &mut n, std::ptr::null_mut()) } == 0 {
        // SAFETY: trivially safe.
        return match unsafe { GetLastError() } {
            ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED => Ok(0),
            _ => Err(EIO),
        };
    }
    Ok(n as usize)
}

pub fn write(h: HANDLE, buf: &[u8]) -> Result<usize, i32> {
    let mut done = 0;
    while done < buf.len() {
        let mut n = 0u32;
        let len = (buf.len() - done).min(1 << 20) as u32;
        // SAFETY: buf[done..] is valid for len bytes; synchronous handle.
        if unsafe { WriteFile(h, buf[done..].as_ptr(), len, &mut n, std::ptr::null_mut()) } == 0 {
            if done > 0 {
                break;
            }
            // SAFETY: trivially safe.
            return match unsafe { GetLastError() } {
                ERROR_NO_DATA | ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED => Err(EPIPE),
                _ => Err(EIO),
            };
        }
        done += n as usize;
    }
    Ok(done)
}
