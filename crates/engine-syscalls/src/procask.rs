//! /proc/<pid>/{maps,smaps,auxv,fd,fdinfo,task} of another process: only that one knows, so
//! its mailbox listener is asked. The question and the answer are in a section of the one
//! who asks, `Local\winlinux-ask-<container>-<number>`.
use crate::vfs::VNode;
use crate::{Process, R};
use engine_abi::errno::*;
use engine_vfs::named::{CreateEventW, CreateFileMappingW, OpenEventW, OpenFileMappingW};
use std::sync::atomic::{AtomicU32, Ordering::SeqCst};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::System::Memory::*;
use windows_sys::Win32::System::Threading::*;

/// shortcut: longer answers are cut (smaps of some 1500 mappings).
const ROOM: usize = 1 << 20;
const HEAD: usize = 8;
/// A process that does not answer is ending or suspended.
const PATIENCE_MS: u32 = 2000;

/// {kind of answer, length of what follows} and the path, or the answer.
struct Page {
    view: *mut u8,
    sec: HANDLE,
    done: HANDLE,
}

impl Drop for Page {
    fn drop(&mut self) {
        // SAFETY: our own view and handles, not used after this.
        unsafe {
            UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
                Value: self.view as _,
            });
            CloseHandle(self.sec);
            CloseHandle(self.done);
        }
    }
}

impl Page {
    fn open(host: &[u8], id: u64, create: bool) -> Option<Page> {
        let name = |what: &str| -> Vec<u16> {
            let h = String::from_utf8_lossy(host);
            let s = format!("Local\\winlinux-{what}-{h}-{id:x}");
            s.encode_utf16().chain([0]).collect()
        };
        let (sec, ev) = (name("ask"), name("askev"));
        // SAFETY: named objects of our own; every handle is checked, and closed by `drop`.
        unsafe {
            let sec = if create {
                CreateFileMappingW(
                    INVALID_HANDLE_VALUE,
                    std::ptr::null(),
                    PAGE_READWRITE,
                    0,
                    ROOM as u32,
                    sec.as_ptr(),
                )
            } else {
                OpenFileMappingW(FILE_MAP_ALL_ACCESS, 0, sec.as_ptr())
            };
            if sec.is_null() {
                return None;
            }
            let done = if create {
                CreateEventW(std::ptr::null(), 0, 0, ev.as_ptr())
            } else {
                OpenEventW(EVENT_ALL_ACCESS, 0, ev.as_ptr())
            };
            let v = MapViewOfFile(sec, FILE_MAP_ALL_ACCESS, 0, 0, ROOM);
            let p = Page {
                view: v.Value as _,
                sec,
                done,
            };
            // (closing and unmapping null does nothing)
            (!done.is_null() && !v.Value.is_null()).then_some(p)
        }
    }

    fn put(&self, kind: u32, b: &[u8]) {
        let n = b.len().min(ROOM - HEAD);
        // SAFETY: the view is ROOM bytes; the other side waits for the event meanwhile.
        unsafe {
            (self.view as *mut [u32; 2]).write([kind, n as u32]);
            std::ptr::copy_nonoverlapping(b.as_ptr(), self.view.add(HEAD), n);
        }
    }

    fn take(&self) -> (u32, Vec<u8>) {
        // SAFETY: as in `put`; the length is checked, as another process wrote it.
        unsafe {
            let [kind, n] = (self.view as *const [u32; 2]).read();
            let n = (n as usize).min(ROOM - HEAD);
            let b = std::slice::from_raw_parts(self.view.add(HEAD), n);
            (kind, b.to_vec())
        }
    }
}

/// /proc/<pid>/<tail> as that process sees it.
pub fn ask(host: &[u8], pid: u32, tail: &[&[u8]]) -> R<VNode> {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let id = (std::process::id() as u64) << 32 | NEXT.fetch_add(1, SeqCst) as u64;
    let page = Page::open(host, id, true).ok_or(ENOMEM)?;
    page.put(0, &tail.join(&b'/'));
    crate::sigbox::ask(host, pid, id)?;
    // SAFETY: a live event handle.
    if unsafe { WaitForSingleObject(page.done, PATIENCE_MS) } != WAIT_OBJECT_0 {
        return Err(ENOENT);
    }
    let (kind, b) = page.take();
    match kind {
        1 => Ok(VNode::File(b)),
        2 => Ok(VNode::Symlink(b)),
        // each entry: type, name, 0
        3 => Ok(VNode::Dir(
            (b.split(|&c| c == 0))
                .filter_map(|e| Some((e.get(1..)?.to_vec(), e[0])))
                .collect(),
        )),
        _ => Err(ENOENT),
    }
}

/// Answers question `id`; on the listener thread.
pub fn answer(p: &Process, id: u64) {
    let Some(page) = Page::open(&p.hostname, id, false) else {
        return; // it did not wait
    };
    let (_, path) = page.take();
    let mut rest = vec![p.pid.to_string().into_bytes()];
    rest.extend(path.split(|&c| c == b'/').map(<[u8]>::to_vec));
    let (kind, b) = match crate::vfs::virt_lookup(b"proc", &rest, &p.proc_info()) {
        Ok(VNode::File(b)) => (1, b),
        Ok(VNode::Symlink(b) | VNode::FdLink(_, b)) => (2, b),
        Ok(VNode::Dir(l)) => {
            let line = |(name, ty): (Vec<u8>, u8)| [&[ty], &name[..], &[0]].concat();
            (3, l.into_iter().flat_map(line).collect())
        }
        _ => (0, vec![]),
    };
    page.put(kind, &b);
    // SAFETY: a live event handle.
    unsafe { SetEvent(page.done) };
}
