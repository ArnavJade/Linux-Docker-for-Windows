//! Pipe between a container's sandboxed processes and its supervisor (sandbox.rs), which
//! does for them what their token does not allow (S4-03): file operations in bind mounts
//! (hostfs.rs checks every path) and starting forked children, in the same sandbox.
//!
//! Requests come from code that may be hostile. A message is a list of byte strings,
//! answered by an errno and a list. Handles travel as values: the supervisor reads them
//! out of, or puts them into, the process at the other end of the pipe.
use crate::faults;
use crate::hostfs::{self, HostMount};
use crate::overlay::Res;
use crate::peer;
use crate::sandbox::{self, Launcher, Owned, wide};
use crate::spares::{self, Spares};
use engine_abi::errno::*;
use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::windows::fs::FileExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
use windows_sys::Win32::System::Pipes::*;
use windows_sys::Win32::System::Threading::GetCurrentProcess;

pub type Msg = Vec<Vec<u8>>;

/// The largest message (`plan` sends all the code of a program), and what one supervisor
/// holds of its container's requests at any time: it runs outside the container's limits.
const MAX: usize = 512 << 20;
/// Bytes of the sections kept for a container (programs and libraries). They are outside of
/// its memory limit; the oldest have to go first.
const MAX_KEPT: u64 = 256 << 20;
/// Header and environment of a fork.
const MAX_FORK: usize = 1 << 20;
/// Threads of the container with a connection; more have to wait.
const MAX_CONNECTIONS: usize = 4096;

fn send(f: &mut File, errno: i32, m: &[impl AsRef<[u8]>]) -> io::Result<()> {
    let n: usize = m.iter().map(|s| 4 + s.as_ref().len()).sum();
    let mut f = io::BufWriter::with_capacity(4096, f);
    f.write_all(&(n as u32 + 4).to_le_bytes())?;
    f.write_all(&errno.to_le_bytes())?;
    for s in m {
        f.write_all(&(s.as_ref().len() as u32).to_le_bytes())?;
        f.write_all(s.as_ref())?;
    }
    f.flush()
}

/// A share of `MAX` in use.
struct Share(usize);

static IN_USE: (Mutex<usize>, Condvar) = (Mutex::new(0), Condvar::new());

impl Share {
    fn take(n: usize) -> Share {
        let used = IN_USE.0.lock().unwrap();
        let mut used = IN_USE.1.wait_while(used, |u| *u + n > MAX).unwrap();
        *used += n;
        Share(n)
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        *IN_USE.0.lock().unwrap() -= self.0;
        IN_USE.1.notify_all();
    }
}

fn recv(f: &mut File) -> io::Result<(i32, Msg, Share)> {
    let bad = || io::Error::from(io::ErrorKind::InvalidData);
    let mut n = [0; 4];
    f.read_exact(&mut n)?;
    let n = Some(u32::from_le_bytes(n) as usize).filter(|n| (4..=MAX).contains(n));
    let n = n.ok_or_else(bad)?;
    let share = Share::take(n);
    let mut f = io::BufReader::with_capacity(4096, f.take(n as u64));
    let mut four = [0; 4];
    f.read_exact(&mut four)?;
    let errno = i32::from_le_bytes(four);
    let mut m = Vec::new();
    let mut left = n - 4;
    while left > 0 {
        f.read_exact(&mut four)?;
        let n = u32::from_le_bytes(four) as usize;
        left = left.checked_sub(4 + n).ok_or_else(bad)?;
        // empty strings cost us more than the sender
        if m.len() >= 1 << 16 {
            return Err(bad());
        }
        let mut s = Vec::new();
        if (&mut f).take(n as u64).read_to_end(&mut s)? < n {
            return Err(bad());
        }
        m.push(s);
    }
    Ok((errno, m, share))
}

fn pipe_name(cid: &str) -> Vec<u16> {
    wide(format!(r"\\.\pipe\winlinux-broker-{cid}"))
}

/// One request to the supervisor. Every thread that waits for an answer has a connection
/// of its own; idle ones are kept.
pub fn call(m: &[impl AsRef<[u8]>]) -> Res<Msg> {
    static IDLE: Mutex<Vec<File>> = Mutex::new(Vec::new());
    let idle = IDLE.lock().unwrap().pop();
    let mut f = match idle {
        Some(f) => f,
        None => connect().map_err(|e| {
            eprintln!("winlinux: cannot reach the container's supervisor: {e}");
            EIO
        })?,
    };
    let (errno, r, _) = send(&mut f, 0, m)
        .and_then(|()| recv(&mut f))
        .map_err(|_| EIO)?;
    IDLE.lock().unwrap().push(f);
    if errno != 0 { Err(errno) } else { Ok(r) }
}

fn connect() -> io::Result<File> {
    let name = pipe_name(sandbox::cid().unwrap_or_default());
    let path = String::from_utf16_lossy(&name[..name.len() - 1]);
    loop {
        match File::options().read(true).write(true).open(&path) {
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                // SAFETY: NUL-terminated name.
                unsafe { WaitNamedPipeW(name.as_ptr(), 1000) };
            }
            r => return r,
        }
    }
}

pub(crate) fn handle_value(m: &Msg, i: usize) -> Res<u64> {
    let b = m.get(i).and_then(|b| b[..].try_into().ok()).ok_or(EIO)?;
    Ok(u64::from_le_bytes(b))
}

/// Opens a file of a bind mount.
pub fn open(path: &[u8], write: bool) -> Res<File> {
    let r = call(&[b"open".to_vec(), path.to_vec(), vec![write as u8]])?;
    // SAFETY: the supervisor put this handle into our process for us.
    Ok(unsafe { File::from_raw_handle(handle_value(&r, 0)? as _) })
}

/// The patch plan of `code`, or of `part`, with these entry points and functions (engine-cpu,
/// plan.rs `ASK`).
pub fn plan(targets: &[u8], code: &[u8], part: &[u8], known: &[u8]) -> Option<Vec<u8>> {
    call(&[b"plan", targets, code, part, known]).ok()?.pop()
}

/// `out` from `at` in `f`; false if it ends before.
fn read_at(f: &File, at: u64, out: &mut [u8]) -> bool {
    let mut done = 0;
    while done < out.len() {
        match f.seek_read(&mut out[done..], at + done as u64) {
            Ok(k @ 1..) => done += k,
            _ => return false,
        }
    }
    true
}

/// The bytes of `part` (engine-cpu, plan.rs `Part`) from the store, and the file.
fn read_part(part: &[u8]) -> Option<(Vec<u8>, File)> {
    let part: &[u8; 48] = part.try_into().ok()?;
    let (hash, at) = part.split_first_chunk::<32>()?;
    let n = |i: usize| u64::from_le_bytes(at[i..i + 8].try_into().unwrap());
    let f = File::open(crate::Store::open_default().ok()?.blob_path(hash)).ok()?;
    let len = n(8).min(f.metadata().ok()?.len().checked_sub(n(0))?);
    if len > MAX as u64 {
        return None;
    }
    let mut b = vec![0; len as usize];
    read_at(&f, n(0), &mut b).then_some((b, f))
}

/// `spares::start` by the supervisor, or one of its spares. The child has the standard
/// handles of the container's first process.
pub fn fork(header: &[u8], low: bool) -> Res<spares::Child> {
    let env = sandbox::current_environment();
    let env = env.iter().flat_map(|c| c.to_le_bytes()).collect();
    let r = call(&[b"fork".to_vec(), header.to_vec(), vec![low as u8], env])?;
    // SAFETY: the supervisor put these handles into our process for us.
    let pipe = unsafe { File::from_raw_handle(handle_value(&r, 2)? as _) };
    Ok(spares::Child {
        pid: handle_value(&r, 0)? as u32,
        process: Owned(handle_value(&r, 1)? as _),
        pipe,
    })
}

/// Keeps a section there while the container runs.
pub fn keep(section: HANDLE) -> Res<()> {
    call(&[&b"keep"[..], &(section as u64).to_le_bytes()]).map(drop)
}

/// Sends an echo request, which our token may not; the TTL of the answer.
pub fn ping(to: [u8; 4], ttl: u8, data: &[u8]) -> Option<u8> {
    let r = call(&[&b"ping"[..], &to, &[ttl], data]).ok()?;
    r.first()?.first().copied()
}

/// The bind mounts of this container, resolved by the supervisor, and the other settings
/// it hands over as JSON.
pub fn settings() -> Res<serde_json::Value> {
    let r = call(&[b"settings".to_vec()])?;
    serde_json::from_slice(r.first().ok_or(EIO)?).map_err(|_| EIO)
}

/// engine-cpu, plan.rs `serve`: entry points, code, where it is from, functions; reads the
/// file it is from.
pub type Plan = fn(&[u8], &[u8], &[u8], &[u8], &dyn Fn(u64, &mut [u8]) -> bool) -> Option<Vec<u8>>;

/// The supervisor's side.
pub struct Broker {
    pub launcher: Launcher,
    pub mounts: Vec<HostMount>,
    pub settings: String,
    /// Answers `net`: the host's adapters (engine-syscalls, netlink.rs).
    pub net: fn() -> Msg,
    /// Answers `ping`: address, TTL, data (engine-syscalls, icmp.rs); the TTL of the answer.
    pub ping: fn([u8; 4], u8, &[u8]) -> Option<u8>,
    /// Answers `plan`.
    pub plan: Plan,
    pub spares: Arc<Spares>,
    /// What `keep` brought.
    pub kept: Mutex<VecDeque<(Owned, u64)>>,
}

/// Serves container `cid` until this process ends.
pub fn serve(cid: &str, b: Broker) -> io::Result<Arc<Broker>> {
    let name = pipe_name(cid);
    let sa = sandbox::of_container(cid);
    let first = instance(&name, &sa, true)?;
    let b = Arc::new(b);
    let shared = b.clone();
    std::thread::spawn(move || {
        let mut next = Some(first);
        static OPEN: AtomicUsize = AtomicUsize::new(0);
        loop {
            while OPEN.load(Ordering::Relaxed) >= MAX_CONNECTIONS {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            let Some(f) = next.take().or_else(|| instance(&name, &sa, false).ok()) else {
                std::thread::sleep(std::time::Duration::from_millis(20));
                continue;
            };
            // SAFETY: a pipe server handle we own; synchronous wait for a client.
            let ok = unsafe { ConnectNamedPipe(f.as_raw_handle() as _, std::ptr::null_mut()) };
            // SAFETY: directly after the call.
            if ok != 0 || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED {
                struct Leave;
                impl Drop for Leave {
                    fn drop(&mut self) {
                        OPEN.fetch_sub(1, Ordering::Relaxed); // after a panic too
                    }
                }
                OPEN.fetch_add(1, Ordering::Relaxed);
                let (b, leave) = (b.clone(), Leave);
                // no thread to be had: the client sees a closed pipe
                let _ = std::thread::Builder::new().spawn(move || {
                    let _leave = leave;
                    drop(connection(f, &b))
                });
            }
        }
    });
    Ok(shared)
}

fn instance(name: &[u16], sa: &sandbox::Attributes, first: bool) -> io::Result<File> {
    const FIRST: u32 = 0x0008_0000; // FILE_FLAG_FIRST_PIPE_INSTANCE: nobody else serves it
    // SAFETY: NUL-terminated name, valid attributes; the handle is owned by the File.
    unsafe {
        let h = CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX | if first { FIRST } else { 0 },
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            1 << 16,
            1 << 16,
            0,
            sa.as_ptr(),
        );
        if h == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(File::from_raw_handle(h as _))
    }
}

fn connection(mut f: File, b: &Arc<Broker>) -> io::Result<()> {
    let mut pid = 0;
    // SAFETY: valid pipe handle and out-pointer.
    unsafe { GetNamedPipeClientProcessId(f.as_raw_handle() as _, &mut pid) };
    // The pid may meanwhile be that of a program of the user, whose handles we would then
    // pass on; from here on our handle keeps it from being reused.
    let client = peer::open(pid, peer::HANDLES | peer::LOOK);
    let client = client.filter(|c| b.launcher.owns(c));
    let client = client.ok_or(io::ErrorKind::PermissionDenied)?;
    loop {
        let (_, m, _share) = recv(&mut f)?;
        let r = match m.first().map(|m| &m[..]) {
            None => Err(EINVAL),
            Some(b"faults") => (m.get(1).and_then(|e| faults::Entry::from_bytes(e)))
                .ok_or(EINVAL)
                .and_then(|e| faults::watch(pid, e))
                .and_then(|s| s.iter().map(|s| give(&client, s.0)).collect())
                .map(|h: Vec<u64>| h.iter().map(|h| h.to_le_bytes().to_vec()).collect()),
            Some(_) => answer(b, &client, &m),
        };
        match r {
            Ok(r) => send(&mut f, 0, &r)?,
            Err(e) => send(&mut f, e, &[[]; 0])?,
        }
    }
}

fn answer(b: &Arc<Broker>, client: &Owned, m: &Msg) -> Res<Msg> {
    let value = |h: u64| h.to_le_bytes().to_vec();
    match &m[0][..] {
        b"open" => {
            let write = m.get(2).is_some_and(|w| w[..] == [1]);
            let f = hostfs::serve_open(&b.mounts, m.get(1).ok_or(EINVAL)?, write)?;
            Ok(vec![value(give(client, f.as_raw_handle() as _)?)])
        }
        b"fork" => {
            let [_, header, low, env] = &m[..] else {
                return Err(EINVAL);
            };
            if header.len() + env.len() > MAX_FORK {
                return Err(EAGAIN);
            }
            let (header, low) = (header.clone(), low[..] == [1]);
            let mut block: Vec<u16> = (env.as_chunks().0.iter())
                .map(|c| u16::from_le_bytes(*c))
                .collect();
            block.extend([0, 0]);
            let key = [&header[..], &env[..]].concat();
            let b2 = b.clone();
            // the child runs with the same token in the same job, whatever is passed here
            let start = move || {
                let run = |pipe: HANDLE| {
                    let args = format!("__fork {}", pipe as u64);
                    let c = (b2.launcher).spawn(&args, &block, sandbox::std_handles(), &[pipe])?;
                    Ok((c.pid, c.process))
                };
                spares::start(run, &header, low)
            };
            let c = match b.spares.take(&key, b.launcher.has_room(), start.clone()) {
                Some(c) => c,
                None => start().map_err(|_| EAGAIN)?, // the job's process limit, or no memory
            };
            // if the client is gone, the child ends as its pipe closes
            Ok(vec![
                value(c.pid as u64),
                value(give(client, c.process.0)?),
                value(give(client, c.pipe.as_raw_handle() as _)?),
            ])
        }
        b"net" => Ok((b.net)()),
        b"ping" => {
            let [_, to, ttl, data] = &m[..] else {
                return Err(EINVAL);
            };
            let (Ok(to), [ttl]) = (to[..].try_into(), &ttl[..]) else {
                return Err(EINVAL);
            };
            let ttl = (b.ping)(to, *ttl, data).ok_or(EHOSTUNREACH)?;
            Ok(vec![vec![ttl]])
        }
        b"keep" => {
            let h = take(client, handle_value(m, 1)?)?;
            let size = crate::named::section_size(h.0).ok_or(EINVAL)?;
            let mut kept = b.kept.lock().unwrap();
            kept.push_back((h, size));
            while kept.iter().map(|k| k.1).sum::<u64>() > MAX_KEPT {
                kept.pop_front();
            }
            Ok(vec![])
        }
        b"plan" => {
            let [_, t, code, part, known] = &m[..] else {
                return Err(EINVAL);
            };
            // one at a time: a short request makes us hold a whole program
            static ONE: Mutex<()> = Mutex::new(());
            let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
            let read = (!part.is_empty()).then(|| read_part(part).ok_or(EINVAL));
            let read = read.transpose()?;
            let (code, file) = match &read {
                Some((b, f)) => (b, Some(f)),
                None => (code, None),
            };
            let read = |at: u64, out: &mut [u8]| file.is_some_and(|f| read_at(f, at, out));
            let p = (b.plan)(t, code, part, known, &read);
            Ok(vec![p.ok_or(EINVAL)?])
        }
        b"settings" => Ok(vec![b.settings.clone().into_bytes()]),
        _ => hostfs::serve(&b.mounts, m),
    }
}

/// Copies the client's handle `v` to us.
/// Negative values are pseudo handles (the process, a thread): never what a client means.
fn take(client: &Owned, v: u64) -> Res<Owned> {
    if v == 0 || (v as i64) < 0 {
        return Err(EBADF);
    }
    let (from, mut out) = (v as HANDLE, std::ptr::null_mut());
    // SAFETY: as in `give`; the source value is only looked up in the client's table.
    let ok = unsafe {
        let same = DUPLICATE_SAME_ACCESS;
        DuplicateHandle(client.0, from, GetCurrentProcess(), &mut out, 0, 0, same)
    };
    if ok == 0 { Err(EBADF) } else { Ok(Owned(out)) }
}

/// Copies our handle `h` into the client; its value there.
fn give(client: &Owned, h: HANDLE) -> Res<u64> {
    let mut out = std::ptr::null_mut();
    // SAFETY: both process handles are valid; out-pointer is a local.
    let ok = unsafe {
        let same = DUPLICATE_SAME_ACCESS;
        DuplicateHandle(GetCurrentProcess(), h, client.0, &mut out, 0, 0, same)
    };
    if ok == 0 { Err(EIO) } else { Ok(out as u64) }
}
