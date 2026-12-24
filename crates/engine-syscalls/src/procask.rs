//! /proc/<pid>/{maps,smaps,auxv,fd,fdinfo,task} and prlimit64 of another process: only that
//! one knows, so its mailbox listener is asked. The question and the answer are in a section of the one
//! who asks, `Local\winlinux-ask-<container>-<number>`.
use crate::vfs::OpenFile;
use crate::vfs::VNode;
use crate::{Process, R};
use engine_abi::Rlimit;
use engine_abi::errno::*;
use engine_vfs::named::{CreateEventW, CreateFileMappingW, OpenEventW, OpenFileMappingW};
use std::sync::Arc;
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

/// Question `kind` with its bytes to process `pid`; the answer's kind and bytes.
fn question(host: &[u8], pid: u32, kind: u32, b: &[u8]) -> R<(u32, Vec<u8>)> {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let id = (std::process::id() as u64) << 32 | NEXT.fetch_add(1, SeqCst) as u64;
    let page = Page::open(host, id, true).ok_or(ENOMEM)?;
    page.put(kind, b);
    crate::sigbox::ask(host, pid, id)?;
    // SAFETY: a live event handle.
    if unsafe { WaitForSingleObject(page.done, PATIENCE_MS) } != WAIT_OBJECT_0 {
        return Err(ENOENT);
    }
    Ok(page.take())
}

/// Question: /proc/<pid>/<path>.
const PROC: u32 = 0;
/// Question: prlimit64 with a new limit, {resource, soft, hard, the asker's capabilities}. The
/// answer's kind is an errno, its bytes the limit that was.
const LIMIT: u32 = 1;
/// Question: open file {fd}. The answer's kind is an errno, its bytes our Windows pid and the
/// file as SCM_RIGHTS sends one.
const FILE: u32 = 2;
/// Question: which open file description is {fd}? The answer's kind is an errno, its bytes a
/// number that no other description has.
const WHICH: u32 = 3;

/// Process `pid`'s open file `fd`, the same open file description.
pub fn file(p: &Process, pid: u32, fd: u64) -> R<Arc<OpenFile>> {
    let (e, b) = question(&p.hostname, pid, FILE, &fd.to_le_bytes())?;
    if e != 0 {
        return Err(e as i32);
    }
    let (win, blob) = b.split_at_checked(4).ok_or(ENOENT)?;
    let win = u32::from_le_bytes(win.try_into().unwrap());
    crate::unix::take_fds(p, win, blob).pop().ok_or(EBADF)
}

// shortcut: the handles stay behind if the asker gave up meanwhile. Its Stdio files are the
// asker's own host streams, which differ under `docker exec`.
fn answer_file(p: &Process, q: &[u8]) -> (u32, Vec<u8>) {
    let fd = <[u8; 8]>::try_from(q).map(u64::from_le_bytes);
    match fd.map_err(|_| EINVAL).and_then(|fd| p.fd(fd)) {
        Ok(f) => {
            let mut b = std::process::id().to_le_bytes().to_vec();
            b.extend(crate::unix::give_fds(&[f]));
            (0, b)
        }
        Err(e) => (e as u32, vec![]),
    }
}

/// kcmp(pid1, pid2, type, idx1, idx2): 0 = the same, 1 and 2 = some order.
/// shortcut: processes share nothing but open files, whatever CLONE_* flags made them, and
/// a thread of another process has no number here. An inherited pipe, socket or directory
/// counts as another one, only plain files keep their number over a fork.
pub fn kcmp(p: &Process, a: [u64; 6]) -> R<u64> {
    const FILE: u32 = 0;
    const SYSVSEM: u32 = 6;
    const EPOLL_TFD: u32 = 7;
    let find = |pid: u64| {
        let pid = pid as u32;
        if pid == p.pid || p.gthreads.lock().unwrap().contains_key(&pid) {
            return Ok(p.pid);
        }
        let i = crate::proctab::get(pid).filter(|i| !i.zombie());
        let i = i.ok_or(ESRCH)?;
        crate::procself::may_access(p, &i)
            .then_some(pid)
            .ok_or(EPERM)
    };
    let (one, two) = (find(a[0])?, find(a[1])?);
    let which = |pid: u32, fd: u64| {
        let fd = fd as u32 as u64;
        if pid == p.pid {
            return Ok(p.fd(fd)?.lock.id());
        }
        let (e, b) = question(&p.hostname, pid, WHICH, &fd.to_le_bytes())?;
        match (e, b.try_into()) {
            (0, Ok(b)) => Ok(u64::from_le_bytes(b)),
            (0, _) => Err(ESRCH),
            _ => Err(e as i32),
        }
    };
    let order = |a: u64, b: u64| match a.cmp(&b) {
        std::cmp::Ordering::Equal => 0,
        std::cmp::Ordering::Less => 1,
        std::cmp::Ordering::Greater => 2,
    };
    match a[2] as u32 {
        FILE => Ok(order(which(one, a[3])?, which(two, a[4])?)),
        1..=SYSVSEM => Ok(order(one.into(), two.into())),
        EPOLL_TFD => Err(EOPNOTSUPP), // as a kernel without CONFIG_KCMP's epoll part
        _ => Err(EINVAL),
    }
}

/// Sets a limit of process `pid`.
pub fn set_limit(host: &[u8], pid: u32, res: u64, new: Rlimit, caps: u64) -> R<Rlimit> {
    let q = [res, new.rlim_cur, new.rlim_max, caps].map(u64::to_le_bytes);
    let (e, b) = question(host, pid, LIMIT, q.as_flattened())?;
    if e != 0 {
        return Err(e as i32);
    }
    let v = |i: usize| {
        let b = b.get(i * 8..i * 8 + 8).and_then(|b| b.try_into().ok());
        u64::from_le_bytes(b.unwrap_or_default())
    };
    Ok(Rlimit {
        rlim_cur: v(0),
        rlim_max: v(1),
    })
}

fn answer_limit(p: &Arc<Process>, q: &[u8]) -> (u32, Vec<u8>) {
    let Ok(q) = <[u8; 32]>::try_from(q) else {
        return (EINVAL as u32, vec![]);
    };
    let [res, rlim_cur, rlim_max, caps] =
        std::array::from_fn(|i| u64::from_le_bytes(q[i * 8..i * 8 + 8].try_into().unwrap()));
    match crate::sys::set_limit(p, res, Rlimit { rlim_cur, rlim_max }, caps) {
        Ok(was) => (
            0,
            [was.rlim_cur, was.rlim_max]
                .map(u64::to_le_bytes)
                .as_flattened()
                .to_vec(),
        ),
        Err(e) => (e as u32, vec![]),
    }
}

/// /proc/<pid>/<tail> as that process sees it.
pub fn ask(host: &[u8], pid: u32, tail: &[&[u8]]) -> R<VNode> {
    let (kind, b) = question(host, pid, PROC, &tail.join(&b'/'))?;
    match kind {
        1 => Ok(VNode::File(b)),
        2 => Ok(VNode::Symlink(b)),
        4 => {
            let fd = tail
                .last()
                .and_then(|n| std::str::from_utf8(n).ok()?.parse().ok());
            Ok(VNode::FdLink((pid, fd.ok_or(ENOENT)?), b))
        }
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
pub fn answer(p: &Arc<Process>, id: u64) {
    let Some(page) = Page::open(&p.hostname, id, false) else {
        return; // it did not wait
    };
    let (kind, b) = page.take();
    let (kind, b) = match kind {
        LIMIT => answer_limit(p, &b),
        FILE => answer_file(p, &b),
        WHICH => match <[u8; 8]>::try_from(b).map(|b| p.fd(u64::from_le_bytes(b))) {
            Ok(Ok(f)) => (0, f.lock.id().to_le_bytes().to_vec()),
            Ok(Err(e)) => (e as u32, vec![]),
            Err(_) => (EINVAL as u32, vec![]),
        },
        _ => answer_proc(p, &b),
    };
    page.put(kind, &b);
    // SAFETY: a live event handle.
    unsafe { SetEvent(page.done) };
}

fn answer_proc(p: &Process, path: &[u8]) -> (u32, Vec<u8>) {
    let mut rest = vec![p.pid.to_string().into_bytes()];
    rest.extend(path.split(|&c| c == b'/').map(<[u8]>::to_vec));
    match crate::vfs::virt_lookup(b"proc", &rest, &p.proc_info()) {
        Ok(VNode::File(b)) => (1, b),
        Ok(VNode::Symlink(b)) => (2, b),
        Ok(VNode::FdLink(_, b)) => (4, b),
        Ok(VNode::Dir(l)) => {
            let line = |(name, ty): (Vec<u8>, u8)| [&[ty], &name[..], &[0]].concat();
            (3, l.into_iter().flat_map(line).collect())
        }
        _ => (0, vec![]),
    }
}
