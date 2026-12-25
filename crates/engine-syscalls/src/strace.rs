//! `--strace`: a line for each system call, made so that `scripts/debug/diverge.py` can lay it beside
//! a recording from Linux (`strace -X raw -y`): `[strace PID TID] name(arguments) = result`.
use crate::{Flow, Process, R, guest};
use std::fmt::Write;

/// Text that an argument points at is cut here.
const MAX: usize = 200;

/// Which arguments are paths.
fn paths(nr: u64) -> &'static [usize] {
    match nr {
        // open stat lstat access execve truncate chdir mkdir rmdir creat unlink readlink chmod
        // chown lchown utime mknod statfs chroot umount2, xattrs by path, utimes, inotify's rm
        2 | 4 | 6 | 21 | 59 | 76 | 80 | 83..=85 | 87 | 89 | 90 | 92 | 94 => &[0],
        132 | 133 | 137 | 161 | 166 | 235 => &[0],
        188 | 189 | 191 | 192 | 197 | 198 => &[0, 1],
        190 | 193 | 199 => &[1],
        194 | 195 => &[0],
        // rename link symlink mount pivot_root
        82 | 86 | 88 | 155 | 165 => &[0, 1],
        // inotify_add_watch openat mkdirat mknodat fchownat futimesat newfstatat unlinkat
        // readlinkat fchmodat faccessat utimensat name_to_handle_at execveat statx openat2
        // faccessat2 fchmodat2
        254 | 257..=263 | 267..=269 | 280 | 303 | 322 | 332 | 437 | 439 | 452 => &[1],
        // renameat linkat symlinkat renameat2
        264 | 265 | 316 => &[1, 3],
        266 => &[0, 2],
        319 => &[0], // memfd_create
        _ => &[],
    }
}

/// Is the first argument a file descriptor (or a directory's)?
fn has_fd(nr: u64) -> bool {
    matches!(nr,
        0 | 1 | 3 | 5 | 8 | 16..=20 | 32 | 33 | 40 | 42..=52 | 54 | 55 | 72..=75 | 77 | 78 | 81
        | 91 | 93 | 138 | 187 | 190 | 193 | 196 | 199 | 217 | 221 | 232 | 233 | 254 | 257..=265
        | 267..=269 | 275..=277 | 280 | 281 | 285..=288 | 292 | 295 | 296 | 299 | 306 | 307 | 322
        | 326..=328 | 332 | 437 | 439 | 452)
}

/// How many arguments are of interest.
fn count(nr: u64) -> usize {
    match nr {
        12 | 3 | 32 | 57 | 58 | 60 | 231 | 80 | 84 | 87 | 95 => 1,
        15 | 24 | 34 | 39 | 102 | 104 | 107 | 108 | 110 | 111 | 112 | 186 => 0,
        5 | 4 | 6 | 11 | 21 | 22 | 33 | 82 | 83 | 86 | 88 | 90 | 91 => 2,
        0 | 1 | 2 | 7 | 8 | 10 | 16 | 42 | 43 | 49 | 59 | 72 | 92 | 93 | 217 => 3,
        9 | 44 | 45 | 56 | 202 | 232 | 270 | 271 | 281 => 6,
        _ => 5,
    }
}

fn quoted(p: &Process, at: u64) -> Option<String> {
    Some(quote(guest::cstr(&p.mem, at, 4096).ok()?))
}

/// What a program says on its stdout or stderr: its reason to end is often there.
fn said(p: &Process, nr: u64, a: &[u64; 6]) -> Option<String> {
    let (at, len) = match nr {
        1 if a[0] <= 2 => (a[1], a[2]),
        // writev: the first part that is not empty
        20 if a[0] <= 2 => (0..a[2].min(8))
            .filter_map(|i| guest::read_val::<(u64, u64)>(&p.mem, a[1] + i * 16).ok())
            .find(|v| v.1 > 0)?,
        _ => return None,
    };
    let mut b = vec![0; len.min(MAX as u64 + 1) as usize];
    guest::read(&p.mem, at, &mut b).ok()?;
    Some(quote(b))
}

fn quote(mut b: Vec<u8>) -> String {
    let more = b.len() > MAX;
    b.truncate(MAX);
    let mut s = String::from("\"");
    for c in b {
        match c {
            b'"' | b'\\' => s.extend(['\\', c as char]),
            0x20..=0x7e => s.push(c as char),
            _ => _ = write!(s, "\\{c:o}"),
        }
    }
    s.push_str(if more { "\"..." } else { "\"" });
    s
}

/// May this process trace another call? `WINLINUX_STRACE_MAX`: so many each, for programs that
/// poll without end.
pub fn wanted() -> bool {
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
    static MAX: OnceLock<u64> = OnceLock::new();
    static DONE: AtomicU64 = AtomicU64::new(0);
    let max = MAX.get_or_init(|| {
        let v = std::env::var("WINLINUX_STRACE_MAX").ok();
        v.and_then(|v| v.parse().ok()).unwrap_or(u64::MAX)
    });
    DONE.fetch_add(1, Relaxed) < *max
}

/// The call as text. To be made before it runs: execve replaces the memory, close the descriptor.
pub fn call(p: &Process, nr: u64, a: &[u64; 6]) -> String {
    let mut s = format!("{}(", engine_abi::sysno::name(nr).unwrap_or("?"));
    for (i, v) in a.iter().enumerate().take(count(nr)) {
        s.push_str(if i > 0 { ", " } else { "" });
        if paths(nr).contains(&i)
            && let Some(q) = quoted(p, *v)
        {
            s.push_str(&q);
        } else if i == 1
            && let Some(q) = said(p, nr, a)
        {
            s.push_str(&q);
        } else if i == 0 && has_fd(nr) {
            _ = write!(s, "{}", *v as i32);
            // `try_lock`: a line of a trace is no reason to wait for another thread
            let f = p.fds.try_lock().ok().and_then(|t| t.get(*v as i32).ok());
            if let Some(f) = f {
                let name = p.file_path(&f);
                _ = write!(s, "<{}>", String::from_utf8_lossy(&name));
            }
        } else {
            _ = write!(s, "{v:#x}");
        }
    }
    s.push(')');
    s
}

/// What `watch` found out about a thread, each line with a mark that scripts look for.
pub fn busy(p: &Process, tid: u32, text: &str) {
    let lines = text.lines().map(|l| {
        let l = l.trim_start_matches("winlinux:").trim_start();
        format!("winlinux: busy {} {tid}: {l}\n", p.pid)
    });
    let _ = std::io::Write::write_all(&mut std::io::stderr(), lines.collect::<String>().as_bytes());
}

/// The last fault that is not printed yet: thread and text.
static FAULT: std::sync::Mutex<Option<(u32, String)>> = std::sync::Mutex::new(None);

/// A fault that becomes a signal, which the program may handle: a server then writes a report of
/// its own that does not say where it was. The first two are printed with their place and
/// callers, of the others only the last (`last_fault`), as a JVM has thousands.
pub fn fault(p: &Process, tid: u32, what: &str, place: impl Fn() -> String) {
    use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
    static SEEN: AtomicU32 = AtomicU32::new(0);
    line_of(p, tid, &format!("--- {what} ---"));
    let text = format!("fault, {what}, {}", place());
    if SEEN.fetch_add(1, Relaxed) < 2 {
        busy(p, tid, &text);
    } else if let Ok(mut f) = FAULT.try_lock() {
        *f = Some((tid, text));
    }
}

/// For a program that ends with an error.
pub fn last_fault(p: &Process) {
    if let Some((tid, text)) = FAULT.try_lock().ok().and_then(|mut f| f.take()) {
        busy(p, tid, &text);
    }
}

/// A trace shows calls. A thread that makes none for 15 s and does not sleep in one either is
/// asked where it is, three times: it runs in circles, or the engine does.
pub fn watch(p: &std::sync::Arc<Process>) {
    use engine_cpu::cpu::{Kick, ThreadCtx, interrupt};
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
    static ON: AtomicBool = AtomicBool::new(false);
    if ON.swap(true, SeqCst) {
        return;
    }
    let p = std::sync::Arc::downgrade(p);
    let look = move || {
        // thread -> its calls when last seen, and how often it was asked since
        let mut seen = std::collections::HashMap::<u32, (u64, u32)>::new();
        loop {
            std::thread::sleep(std::time::Duration::from_secs(15));
            let Some(p) = p.upgrade() else { return };
            let mut said = Vec::new();
            for (&tid, t) in p.gthreads.lock().unwrap().iter() {
                let (calls, doing) = (t.sig.calls.load(SeqCst), t.sig.doing.load(SeqCst));
                let s = seen.entry(tid).or_insert((u64::MAX, 0));
                if s.0 != calls {
                    *s = (calls, 0);
                    continue;
                }
                if s.1 == 3 || t.ctx == 0 || t.sig.asleep.load(SeqCst) {
                    continue;
                }
                s.1 += 1;
                if doing != 0 {
                    let name = engine_abi::sysno::name(doing - 1).unwrap_or("?");
                    said.push((tid, format!("is in {name} for long, and does not sleep")));
                    continue;
                }
                t.sig.show.store(true, SeqCst);
                // SAFETY: an entry is removed, under this lock, before its thread frees its
                // ctx or exits.
                let k = unsafe { interrupt(t.handle as _, t.ctx as *mut ThreadCtx) };
                if k != Kick::Armed {
                    t.sig.show.store(false, SeqCst);
                    // SAFETY: as above; numbers that may be old, for a human to read.
                    let (rip, at, kind) = unsafe {
                        let c = t.ctx as *const ThreadCtx;
                        let r = |f: *const u64| std::ptr::read_volatile(f);
                        (
                            r(&raw const (*c).regs.rip),
                            r(&raw const (*c).fault_addr),
                            r(&raw const (*c).fault_access),
                        )
                    };
                    said.push((
                        tid,
                        format!(
                            "is in the engine, not in a call; it left its code at {rip:#x}, \
                             last fault at {at:#x} (kind {kind})"
                        ),
                    ));
                }
            }
            // not under the lock: whoever reads our output may be slow
            said.iter().for_each(|(tid, s)| busy(&p, *tid, s));
        }
    };
    let _ = std::thread::Builder::new()
        .name("strace-watch".into())
        .spawn(look);
}

/// One write for each line: else those of several processes mix.
pub fn line(p: &Process, text: &str) {
    line_of(p, crate::current_tid(), text);
}

pub fn line_of(p: &Process, tid: u32, text: &str) {
    let line = format!("[strace {} {tid}] {text}\n", p.pid);
    let _ = std::io::Write::write_all(&mut std::io::stderr(), line.as_bytes());
}

pub fn result(r: &R<Flow>) -> String {
    match r {
        Ok(Flow::Ret(v)) if (*v as i64) < 0 && *v as i64 > -4096 => format!("-{}", -(*v as i64)),
        Ok(Flow::Ret(v)) if *v < 1 << 31 => v.to_string(),
        Ok(Flow::Ret(v)) => format!("{v:#x}"),
        Ok(Flow::Exit(c)) => format!("exit {c}"),
        Ok(Flow::ThreadExit(c)) => format!("thread exit {c}"),
        Ok(Flow::Killed(s)) => format!("killed by signal {s}"),
        Ok(Flow::Exec(_)) => "0 (exec)".into(),
        Ok(Flow::Resume) => "(sigreturn)".into(),
        Ok(Flow::Restart(n)) => format!("(sigreturn, restart syscall {n})"),
        Err(e) => format!("-{e}"),
    }
}
