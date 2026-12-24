//! containerd's task service for the one container of this shim. A container is a
//! `winlinux run` process and an exec a `winlinux exec` process, as in winlinux-dockerd; the
//! shim passes their stdio on to the named pipes of containerd's client.
use crate::pb::{Enc, Msg};
use crate::*;
use engine_syscalls::{fork, proctab, pty, sigbox};
use engine_vfs::Store;
use serde_json::Value;
use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{ChildStdin, Command, Stdio};
use std::sync::mpsc::{Sender, channel};
use std::sync::{Arc, Condvar};
use std::time::{Duration, SystemTime};

const CREATED: u64 = 1; // containerd.v1.types.Status
const RUNNING: u64 = 2;
const STOPPED: u64 = 3;
const SIGKILL: u32 = 9;

struct State {
    status: u64,
    pid: u32,
    code: u32,
    exited: SystemTime,
    size: Option<(u16, u16)>,
}

/// The container's init (exec id "") or an exec.
struct Proc {
    exec: String,
    /// Arguments for winlinux.exe.
    args: Vec<String>,
    /// stdin, stdout, stderr: names of pipes, or empty.
    io: [String; 3],
    terminal: bool,
    st: Mutex<State>,
    cv: Condvar,
    stdin: Mutex<Option<ChildStdin>>,
}

struct Task {
    /// Id of the container in winlinux.
    cid: String,
    bundle: String,
    store: Store,
    linux: bool,
    procs: HashMap<String, Arc<Proc>>,
}

/// Topic, type and body of an event for containerd.
pub type Event = (&'static str, &'static str, Vec<u8>);

/// Not for containerd: the shim ends when all events before this one are published.
pub const QUIT: Event = ("", "", Vec::new());

pub struct Shim {
    /// containerd's id of the container.
    id: String,
    exe: PathBuf,
    events: Mutex<Sender<Event>>,
    task: Mutex<Option<Task>>,
}

fn invalid<T>(e: String) -> Res<T> {
    fail(INVALID_ARGUMENT, format!("winlinux: {e}"))
}

/// The stdio fields of a request. `file://` and `binary://` need more than a pipe.
fn stdio(m: &Msg, first: u64) -> Res<[String; 3]> {
    let io = [0, 1, 2].map(|i| m.str(first + i));
    match io
        .iter()
        .find(|p| !p.is_empty() && !p.starts_with(r"\\.\pipe\"))
    {
        Some(p) => invalid(format!("stdio {p} is not supported, only named pipes")),
        None => Ok(io),
    }
}

impl Proc {
    fn new(exec: String, args: Vec<String>, io: [String; 3], tty: bool, spec: &Value) -> Arc<Proc> {
        Arc::new(Proc {
            exec,
            args,
            io,
            terminal: tty,
            st: Mutex::new(State {
                status: CREATED,
                // not 0, or containerd's client creates the task again
                pid: std::process::id(),
                code: 0,
                exited: SystemTime::now(),
                size: spec::console(spec),
            }),
            cv: Condvar::new(),
            stdin: Mutex::new(None),
        })
    }

    fn running(&self) -> bool {
        lock(&self.st).status == RUNNING
    }

    /// Copies the client's input to the process until either ends.
    fn feed(self: Arc<Self>, mut from: File) {
        let mut b = vec![0; 32768];
        while let Ok(n @ 1..) = from.read(&mut b) {
            let mut to = lock(&self.stdin);
            if !to.as_mut().is_some_and(|p| p.write_all(&b[..n]).is_ok()) {
                return;
            }
        }
        // the end of a terminal's input would hang it up
        if !self.terminal {
            *lock(&self.stdin) = None;
        }
    }
}

/// Copies output to the client; without one, or when it has gone, drops it, so that the
/// process never blocks.
fn drain(mut from: impl Read, mut to: Option<File>) {
    let mut b = vec![0; 32768];
    while let Ok(n @ 1..) = from.read(&mut b) {
        if to.as_mut().is_some_and(|t| t.write_all(&b[..n]).is_err()) {
            to = None;
        }
    }
}

impl Shim {
    pub fn new(id: String, exe: PathBuf, events: Sender<Event>) -> Arc<Shim> {
        Arc::new(Shim {
            id,
            exe,
            events: Mutex::new(events),
            task: Mutex::new(None),
        })
    }

    fn event(&self, topic: &'static str, ty: &'static str, e: Enc) {
        let _ = lock(&self.events).send((topic, ty, e.0));
    }

    /// Runs `f` on the task, which the request's first field names.
    fn with<T>(&self, m: &Msg, f: impl FnOnce(&mut Task) -> Res<T>) -> Res<T> {
        match &mut *lock(&self.task) {
            Some(t) if m.str(1) == self.id => f(t),
            _ => fail(NOT_FOUND, format!("task {} not found", m.str(1))),
        }
    }

    /// The process a request names in its first two fields; also the container's id.
    fn proc(&self, m: &Msg) -> Res<(Arc<Proc>, String)> {
        let exec = m.str(2);
        self.with(m, |t| match t.procs.get(&exec) {
            Some(p) => Ok((p.clone(), t.cid.clone())),
            None => fail(NOT_FOUND, format!("exec {exec} not found")),
        })
    }

    pub fn handle(self: &Arc<Self>, path: &str, body: &[u8]) -> Res<Vec<u8>> {
        let m = Msg::parse(body)?;
        // versions 2 and 3 have the same messages
        let method = path
            .strip_prefix("/containerd.task.v2.Task/")
            .or(path.strip_prefix("/containerd.task.v3.Task/"));
        let r = match method.unwrap_or("") {
            "Create" => self.create(&m)?,
            "Start" => self.start(&m)?,
            "State" => self.state(&m)?,
            "Wait" => {
                let p = self.proc(&m)?.0;
                let st = p.cv.wait_while(lock(&p.st), |s| s.status != STOPPED);
                let st = st.unwrap_or_else(|e| e.into_inner());
                Enc::new().num(1, st.code.into()).time(2, st.exited)
            }
            "Kill" => self.kill(&m)?,
            "Delete" => self.delete(&m)?,
            "Exec" => self.exec(&m)?,
            "ResizePty" => {
                let (p, cid) = self.proc(&m)?;
                let n = |f| m.num(f).min(u16::MAX.into()) as u16;
                lock(&p.st).size = Some((n(4), n(3)));
                self.resize(p, cid);
                Enc::new()
            }
            "CloseIO" => {
                let p = self.proc(&m)?.0;
                if m.num(3) != 0 && !p.terminal {
                    // not here: a process that does not read keeps `feed` in its write
                    std::thread::spawn(move || *lock(&p.stdin) = None);
                }
                Enc::new()
            }
            "Pids" => {
                let cid = self.with(&m, |t| Ok(t.cid.clone()))?;
                let all = proctab::peek(cid.as_bytes()).into_iter();
                all.fold(Enc::new(), |e, p| {
                    e.msg(1, Enc::new().num(1, p.winpid.into()))
                })
            }
            "Connect" => {
                let init = self.with(&m, |t| Ok(t.procs[""].clone()))?;
                let pid = lock(&init.st).pid;
                let e = Enc::new().num(1, std::process::id().into());
                e.num(2, pid.into()).str(3, env!("CARGO_PKG_VERSION"))
            }
            "Shutdown" => {
                if lock(&self.task).is_none() {
                    let _ = lock(&self.events).send(QUIT);
                }
                Enc::new()
            }
            // Pause, Resume, Checkpoint, Update, Stats
            _ => {
                return fail(
                    UNIMPLEMENTED,
                    format!("winlinux: {path} is not implemented"),
                );
            }
        };
        Ok(r.0)
    }

    fn create(&self, m: &Msg) -> Res<Enc> {
        let (id, bundle, tty) = (m.str(1), m.str(2), m.num(4) != 0);
        let rootfs = m.all(3).map(Msg::parse).collect::<Res<Vec<_>>>()?;
        let mut task = lock(&self.task);
        if task.is_some() || id != self.id {
            return fail(ALREADY_EXISTS, "a winlinux shim has one container");
        }
        let snap = rootfs.first().filter(|r| r.str(1) == snapshots::MOUNT);
        let Some((root, snap)) = snap.and_then(|r| {
            let option = r.str(4);
            // as in `Snapshots::mounts`; the id becomes part of names
            let snap = option.strip_prefix("snapshot=")?;
            let ok = !snap.is_empty() && snap.bytes().all(|b| b.is_ascii_alphanumeric());
            ok.then(|| (r.str(2), snap.to_string()))
        }) else {
            return invalid("the container needs `--snapshotter winlinux`".into());
        };
        if !m.str(8).is_empty() {
            return invalid("checkpoints are not supported".into());
        }
        let io = stdio(m, 5)?;
        let config = PathBuf::from(&bundle).join("config.json");
        let spec: Value = serde_json::from_slice(&std::fs::read(&config)?)
            .or_else(|e| invalid(format!("{}: {e}", config.display())))?;
        let args = spec::run(&spec, tty, &snap, &snapshots::image(&snap)).or_else(invalid)?;
        let init = Proc::new(String::new(), args, io, tty, &spec["process"]);
        let pid = lock(&init.st).pid;
        *task = Some(Task {
            cid: snap,
            bundle: bundle.clone(),
            store: Store::new(root)?,
            linux: spec["linux"].is_object(),
            procs: HashMap::from([(String::new(), init.clone())]),
        });
        let [i, o, e] = &init.io;
        let io = Enc::new().str(1, i).str(2, o).str(3, e).num(4, tty.into());
        let ev = Enc::new().str(1, &id).str(2, &bundle);
        let ev = m.all(3).fold(ev, |ev, r| ev.item(3, r));
        let ev = ev.msg(4, io).num(6, pid.into());
        self.event("/tasks/create", "containerd.events.TaskCreate", ev);
        Ok(Enc::new().num(1, pid.into()))
    }

    fn exec(&self, m: &Msg) -> Res<Enc> {
        let (exec, tty, io) = (m.str(2), m.num(3) != 0, stdio(m, 4)?);
        self.with(m, |t| {
            if exec.is_empty() || t.procs.contains_key(&exec) {
                return fail(ALREADY_EXISTS, format!("exec {exec:?} exists already"));
            }
            if !t.procs[""].running() {
                return fail(FAILED_PRECONDITION, "the container does not run");
            }
            let spec: Value = serde_json::from_slice(m.msg(7)?.bytes(2))
                .or_else(|e| invalid(format!("process spec: {e}")))?;
            let args = spec::exec(&spec, tty, t.linux, &t.cid).or_else(invalid)?;
            let p = Proc::new(exec.clone(), args, io, tty, &spec);
            t.procs.insert(exec.clone(), p);
            Ok(())
        })?;
        let ev = Enc::new().str(1, &self.id).str(2, &exec);
        self.event("/tasks/exec-added", "containerd.events.TaskExecAdded", ev);
        Ok(Enc::new())
    }

    fn start(self: &Arc<Self>, m: &Msg) -> Res<Enc> {
        let (p, cid) = self.proc(m)?;
        let store = self.with(m, |t| Ok(t.store.clone()))?;
        let ready = store.container_dir(&cid).join("run.json");
        if p.exec.is_empty() {
            let _ = std::fs::remove_file(&ready); // of the snapshot's previous run
        } else {
            // `winlinux exec` needs it; the container writes it a moment after its start
            for _ in 0..200 {
                if ready.exists() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        let mut st = lock(&p.st);
        if st.status != CREATED {
            return fail(FAILED_PRECONDITION, "the process was started already");
        }
        let open = |i: usize| {
            let name = &p.io[i];
            let f = || pipe::open(name, i == 0, i > 0);
            let f = (!name.is_empty()).then(f).transpose();
            f.map_err(|e| Status(INTERNAL, format!("{name}: {e}")))
        };
        let (from, out, err) = (open(0)?, open(1)?, open(2)?);
        let mut cmd = Command::new(&self.exe);
        cmd.args(&p.args).env("WINLINUX_ROOT", &store.root);
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        // a terminal without input stays open
        let input = from.is_some() || p.terminal;
        cmd.stdin(if input { Stdio::piped() } else { Stdio::null() });
        let mut child = cmd
            .spawn()
            .map_err(|e| Status(INTERNAL, format!("cannot run {}: {e}", self.exe.display())))?;
        *lock(&p.stdin) = child.stdin.take();
        if let Some(from) = from {
            let p = p.clone();
            std::thread::spawn(move || p.feed(from));
        }
        let (done, drained) = channel::<()>();
        if let Some(r) = child.stdout.take() {
            let done = done.clone();
            std::thread::spawn(move || (drain(r, out), drop(done)));
        }
        if let Some(r) = child.stderr.take() {
            std::thread::spawn(move || (drain(r, err), drop(done)));
        }
        let pid = child.id();
        (st.status, st.pid) = (RUNNING, pid);
        let ev = Enc::new().str(1, &self.id);
        if p.exec.is_empty() {
            let ev = ev.num(2, pid.into());
            self.event("/tasks/start", "containerd.events.TaskStart", ev);
        } else {
            let ev = ev.str(2, &p.exec).num(3, pid.into());
            self.event(
                "/tasks/exec-started",
                "containerd.events.TaskExecStarted",
                ev,
            );
        }
        drop(st);
        self.resize(p.clone(), cid);
        let shim = self.clone();
        std::thread::spawn(move || {
            let code = child.wait().ok().and_then(|s| s.code()).unwrap_or(255) as u32;
            // Its output first. The limit is for an exec that left somebody behind with it.
            let _ = drained.recv_timeout(Duration::from_secs(2));
            // killed by a signal: `docker_code` for a process that could not say so itself
            let killed = code & 0xffff_ff00 == fork::SIGNALED;
            shim.exited(
                &p,
                if killed {
                    128 + (code & 0x7f)
                } else {
                    code & 0xff
                },
            );
            drop(child); // until here its pid is not used again
        });
        Ok(Enc::new().num(1, pid.into()))
    }

    fn exited(&self, p: &Proc, code: u32) {
        let mut st = lock(&p.st);
        (st.status, st.code, st.exited) = (STOPPED, code, SystemTime::now());
        let id = if p.exec.is_empty() { &self.id } else { &p.exec };
        let ev = Enc::new().str(1, &self.id).str(2, id).num(3, st.pid.into());
        let ev = ev.num(4, code.into()).time(5, st.exited);
        self.event("/tasks/exit", "containerd.events.TaskExit", ev);
        p.cv.notify_all();
    }

    /// Gives the pty its size; it appears a moment after the start.
    fn resize(&self, p: Arc<Proc>, cid: String) {
        if !p.terminal {
            return;
        }
        std::thread::spawn(move || {
            for _ in 0..50 {
                let (pid, size) = match &*lock(&p.st) {
                    s if s.status != RUNNING => return,
                    s => (s.pid, s.size),
                };
                let Some((rows, cols)) = size else { return };
                if pty::resize(cid.as_bytes(), pid, rows, cols) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        });
    }

    fn state(&self, m: &Msg) -> Res<Enc> {
        let p = self.proc(m)?.0;
        let bundle = self.with(m, |t| Ok(t.bundle.clone()))?;
        let st = lock(&p.st);
        let [i, o, e] = &p.io;
        let r = Enc::new().str(1, &self.id).str(2, &bundle);
        let r = r.num(3, st.pid.into()).num(4, st.status);
        let r = r.str(5, i).str(6, o).str(7, e);
        let r = r.num(8, p.terminal.into()).num(9, st.code.into());
        let r = if st.status == STOPPED {
            r.time(10, st.exited)
        } else {
            r
        };
        Ok(r.str(11, &p.exec))
    }

    fn kill(&self, m: &Msg) -> Res<Enc> {
        let (p, cid) = self.proc(m)?;
        let (sig, all) = (m.num(3) as u32, m.num(4) != 0);
        if !(1..=64).contains(&sig) {
            return invalid(format!("signal {sig}"));
        }
        let mut last = 0;
        // The process gets its mailbox a moment after the start.
        for _ in 0..100 {
            let st = lock(&p.st);
            let pid = match st.status {
                RUNNING => st.pid,
                CREATED => {
                    drop(st);
                    self.exited(&p, 128 + sig);
                    return Ok(Enc::new());
                }
                _ if last == 0 => return fail(NOT_FOUND, "process already finished"),
                _ => {
                    return fail(
                        NOT_FOUND,
                        format!("process already finished (errno {last})"),
                    );
                }
            };
            if p.exec.is_empty() && sig == SIGKILL {
                win::kill(pid, 128 + sig); // its job takes all processes along
                return Ok(Enc::new());
            }
            drop(st);
            let procs = proctab::peek(cid.as_bytes());
            let ours = win::children(pid);
            let init = p.exec.is_empty();
            let to = |i: &&proctab::Info| {
                all && init
                    || if init {
                        i.pid == 1
                    } else {
                        ours.contains(&i.winpid)
                    }
            };
            let mut sent = false;
            for i in procs.iter().filter(to) {
                match sigbox::post(cid.as_bytes(), 0, i.pid, sig, 0) {
                    Ok(()) => sent = true,
                    Err(e) => last = e,
                }
            }
            if sent {
                return Ok(Enc::new());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        fail(INTERNAL, "the process does not take signals")
    }

    fn delete(&self, m: &Msg) -> Res<Enc> {
        let (p, _) = self.proc(m)?;
        if p.running() {
            return fail(FAILED_PRECONDITION, "the process is running");
        }
        self.with(m, |t| Ok(t.procs.remove(&p.exec)))?;
        if p.exec.is_empty() {
            *lock(&self.task) = None;
        }
        let st = lock(&p.st);
        let (pid, code) = (st.pid.into(), st.code.into());
        let ev = Enc::new().str(1, &self.id).num(2, pid).num(3, code);
        let ev = ev.time(4, st.exited).str(5, &p.exec);
        self.event("/tasks/delete", "containerd.events.TaskDelete", ev);
        Ok(Enc::new().num(1, pid).num(2, code).time(3, st.exited))
    }
}
