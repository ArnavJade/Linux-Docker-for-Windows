//! Container table: one `winlinux run` child per running container, its json-file log
//! and the exit/wait/kill/remove state machine.
use crate::http::now;
use engine_syscalls::seccomp_profile::{Profile, security_opts};
use engine_vfs::Store;
use engine_vfs::store::{hex, sha256_bytes};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

/// One output chunk: (1 = stdout / 2 = stderr, bytes, RFC 3339 time).
pub type Chunk = (u8, Vec<u8>, String);

pub const ZERO_TIME: &str = "0001-01-01T00:00:00Z";

pub struct St {
    pub status: &'static str,
    pub paused: bool,
    /// Waiting out the restart back-off.
    pub restarting: bool,
    /// `docker stop` was used since the last start (no restart policy then).
    pub manual_stop: bool,
    /// A process of the current or last run was killed for lack of memory.
    pub oom_killed: bool,
    pub pid: u32,
    pub code: i64,
    pub started: String,
    pub finished: String,
    /// Number of completed runs (`wait next-exit` waits for it to grow).
    pub runs: u64,
    pub restarts: u64,
    pub removed: bool,
    pub stdin: Option<Arc<Mutex<ChildStdin>>>,
    /// {Status, FailingStreak, Log} once a healthcheck ran; null without one.
    pub health: Value,
    /// network name -> endpoint ({IPAddress, Aliases, NetworkID, ...}).
    pub nets: Value,
    /// While it runs on a bridge: its address, and its networks for the engine to check.
    pub members: Option<(String, engine_syscalls::bridge::Members)>,
    /// Published ports of the current run: "80/tcp" -> [{HostIp, HostPort}].
    pub ports: Value,
    /// Last tty size (rows, cols) asked for.
    pub size: Option<(u16, u16)>,
    /// {Name, MaximumRetryCount}.
    pub policy: Value,
}

impl St {
    pub fn new(status: &'static str) -> St {
        St {
            status,
            paused: false,
            restarting: false,
            manual_stop: false,
            oom_killed: false,
            pid: 0,
            code: 0,
            started: ZERO_TIME.into(),
            finished: ZERO_TIME.into(),
            runs: 0,
            restarts: 0,
            removed: false,
            stdin: None,
            health: Value::Null,
            nets: json!({}),
            members: None,
            ports: Value::Null,
            size: None,
            policy: json!({"Name": "no", "MaximumRetryCount": 0}),
        }
    }

    /// docker's State.Status.
    pub fn state_name(&self) -> &'static str {
        match self.status {
            "running" if self.paused => "paused",
            "exited" if self.restarting => "restarting",
            s => s,
        }
    }
}

struct Out {
    file: Option<File>,
    subs: Vec<Sender<Chunk>>,
    /// No run is producing output: subscribers would never be closed.
    closed: bool,
}

pub struct Container {
    pub id: String,
    pub name: Mutex<String>,
    pub image: String,
    pub image_id: String,
    pub created: String,
    /// Effective create config (docker `Config` + `HostConfig`, Entrypoint/Cmd/Env merged
    /// with the image's).
    pub cfg: Value,
    pub dir: PathBuf,
    pub st: Mutex<St>,
    pub cv: Condvar,
    out: Mutex<Out>,
}

pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn strs(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|s| s.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

impl Container {
    fn new(
        dir: PathBuf,
        id: String,
        name: String,
        image: String,
        image_id: String,
        created: String,
        cfg: Value,
        st: St,
    ) -> std::io::Result<Arc<Container>> {
        fs::create_dir_all(&dir)?;
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join(format!("{id}-json.log")))?;
        let c = Arc::new(Container {
            id,
            name: Mutex::new(name),
            image,
            image_id,
            created,
            cfg,
            dir,
            st: Mutex::new(st),
            cv: Condvar::new(),
            out: Mutex::new(Out {
                file: Some(file),
                subs: Vec::new(),
                closed: false,
            }),
        });
        c.save(&lock(&c.st));
        Ok(c)
    }

    pub fn name(&self) -> String {
        lock(&self.name).clone()
    }

    /// 12-hex short id: the guest hostname and the store directory name.
    pub fn cid(&self) -> &str {
        &self.id[..12]
    }

    pub fn tty(&self) -> bool {
        self.cfg["Tty"].as_bool().unwrap_or(false)
    }

    fn auto_remove(&self) -> bool {
        self.cfg["HostConfig"]["AutoRemove"]
            .as_bool()
            .unwrap_or(false)
    }

    pub fn save(&self, st: &St) {
        let v = json!({"id": self.id, "name": self.name(), "image": self.image, "image_id": self.image_id,
            "created": self.created, "cfg": self.cfg,
            "state": {"status": st.status, "code": st.code, "started": st.started, "finished": st.finished, "runs": st.runs,
                "restarts": st.restarts, "manual_stop": st.manual_stop, "oom_killed": st.oom_killed, "nets": st.nets, "policy": st.policy}});
        let _ = fs::write(self.dir.join("config.json"), v.to_string());
    }

    fn emit(&self, stream: u8, data: &[u8]) {
        let t = now();
        let mut o = lock(&self.out);
        if let Some(f) = o.file.as_mut() {
            let line = json!({"log": String::from_utf8_lossy(data), "stream": if stream == 1 { "stdout" } else { "stderr" }, "time": t});
            let _ = writeln!(f, "{line}");
        }
        o.subs
            .retain(|s| s.send((stream, data.to_vec(), t.clone())).is_ok());
    }

    /// Past output (when `replay`) and, while a run may still produce output and
    /// `follow` is set, a channel that ends when the run does. Atomic w.r.t. `emit`.
    pub fn subscribe(&self, replay: bool, follow: bool) -> (Vec<Chunk>, Option<Receiver<Chunk>>) {
        let mut o = lock(&self.out);
        let mut old = Vec::new();
        if replay {
            // shortcut: whole log read into memory; page it if logs get huge.
            let text = fs::read_to_string(self.dir.join(format!("{}-json.log", self.id)))
                .unwrap_or_default();
            for l in text.lines() {
                if let Ok(v) = serde_json::from_str::<Value>(l) {
                    let s = if v["stream"] == "stderr" { 2 } else { 1 };
                    old.push((
                        s,
                        v["log"].as_str().unwrap_or("").as_bytes().to_vec(),
                        v["time"].as_str().unwrap_or("").to_string(),
                    ));
                }
            }
        }
        let rx = (follow && !o.closed).then(|| {
            let (tx, rx) = channel();
            o.subs.push(tx);
            rx
        });
        (old, rx)
    }

    /// Writes to the container's stdin; waits for the container to start first.
    pub fn write_stdin(&self, data: &[u8]) {
        let mut st = lock(&self.st);
        while st.status == "created" {
            st = self.cv.wait(st).unwrap_or_else(|e| e.into_inner());
        }
        let sin = st.stdin.clone();
        drop(st);
        if let Some(s) = sin {
            let mut s = lock(&s);
            let _ = s.write_all(data).and_then(|_| s.flush());
        }
    }

    pub fn close_stdin(&self) {
        let mut st = lock(&self.st);
        while st.status == "created" {
            st = self.cv.wait(st).unwrap_or_else(|e| e.into_inner());
        }
        st.stdin = None;
    }

    /// `winlinux run` arguments (everything before the image) from the create config.
    fn run_args(&self, d: &Daemon, tty: bool) -> Result<Vec<String>, String> {
        let cfg = &self.cfg;
        let hc = &cfg["HostConfig"];
        let mut a: Vec<String> = ["run", "--keep", "--cid", self.cid()]
            .map(String::from)
            .into();
        for e in strs(&cfg["Env"]) {
            a.extend(["-e".into(), e]);
        }
        for (flag, key) in [("-w", "WorkingDir"), ("-u", "User")] {
            if let Some(v) = cfg[key].as_str().filter(|v| !v.is_empty()) {
                a.extend([flag.into(), v.into()]);
            }
        }
        if tty {
            a.push("-t".into());
        }
        a.extend(d.mount_args(&self.id, cfg)?);
        for (k, v) in hc["StorageOpt"].as_object().into_iter().flatten() {
            let v = v.as_str().unwrap_or_default();
            a.extend(["--storage-opt".into(), format!("{k}={v}")]);
        }
        if let Some(m) = hc["Memory"].as_u64().filter(|m| *m > 0) {
            a.extend(["--memory".into(), m.to_string()]);
        }
        if let Some(m) = hc["ShmSize"].as_u64().filter(|m| *m > 0) {
            a.extend(["--shm-size".into(), m.to_string()]);
        }
        let cpus = match (
            hc["NanoCpus"].as_u64(),
            hc["CpuQuota"].as_u64(),
            hc["CpuPeriod"].as_u64(),
        ) {
            (Some(n), ..) if n > 0 => Some(n as f64 / 1e9),
            (_, Some(q), p) if q > 0 => {
                Some(q as f64 / p.filter(|p| *p > 0).unwrap_or(100_000) as f64)
            }
            _ => None,
        };
        if let Some(c) = cpus {
            a.extend(["--cpus".into(), format!("{c}")]);
        }
        if let Some(p) = hc["PidsLimit"].as_i64().filter(|p| *p > 0) {
            a.extend(["--pids-limit".into(), p.to_string()]);
        }
        for (flag, key) in [("--cap-add", "CapAdd"), ("--cap-drop", "CapDrop")] {
            for c in strs(&hc[key]) {
                a.extend([flag.into(), c]);
            }
        }
        let opts = strs(&hc["SecurityOpt"]);
        let opts = security_opts(opts.iter().map(String::as_str))?;
        if let Some(mut seccomp) = opts.seccomp.map(String::from) {
            // the docker CLI sends a profile file's content; `winlinux run` takes a file
            if !matches!(&*seccomp, "unconfined" | "builtin") {
                Profile::parse(&seccomp, 0)
                    .map_err(|e| format!("Decoding seccomp profile failed: {e}"))?;
                let file = self.dir.join("seccomp.json");
                fs::write(&file, &seccomp).map_err(|e| format!("seccomp profile: {e}"))?;
                seccomp = file.display().to_string();
            }
            a.extend(["--security-opt".into(), format!("seccomp={seccomp}")]);
        }
        if opts.no_new_privileges {
            a.extend(["--security-opt".into(), "no-new-privileges".into()]);
        }
        if hc["Privileged"].as_bool() == Some(true) {
            a.push("--privileged".into());
        }
        Ok(a)
    }

    /// The image name for winlinux: by id, or by name for containers of older versions.
    fn image_ref(&self) -> &str {
        let by_id = self.cfg["_ImageRef"].as_str();
        by_id
            .or(self.cfg["_ImageName"].as_str())
            .unwrap_or(&self.image)
    }

    /// `winlinux run` of `argv` on this (stopped) container's own writable layer and
    /// mounts: `docker cp` into/out of an exited container.
    pub fn oneshot(&self, d: &Daemon, argv: &[&str]) -> Result<Command, String> {
        let mut cmd = Command::new(&d.exe);
        cmd.args(self.run_args(d, false)?);
        let image = self.image_ref();
        cmd.args(["--entrypoint", "", image]).args(argv);
        Ok(cmd)
    }

    /// Spawns the container; Ok(false) if it already runs. A failed start counts as a run
    /// with exit code 128, so that waiting and attached clients (`docker run`) finish.
    pub fn start(self: &Arc<Self>, d: &Arc<Daemon>) -> Result<bool, String> {
        self.try_start(d).inspect_err(|_| {
            {
                let mut o = lock(&self.out);
                o.closed = true;
                o.subs.clear();
            }
            let mut st = lock(&self.st);
            st.code = 128;
            st.runs += 1;
            self.save(&st);
            drop(st);
            self.cv.notify_all();
            if self.auto_remove() {
                d.remove(self);
                d.remove_anonymous(self);
            }
        })
    }

    fn try_start(self: &Arc<Self>, d: &Arc<Daemon>) -> Result<bool, String> {
        let used = d.addresses(self); // before our own lock: it takes the others'
        let all = lock(&d.nets).list.clone(); // its lock comes before `st`
        let mut st = lock(&self.st);
        if st.status == "running" {
            return Ok(false);
        }
        let cfg = &self.cfg;
        // of the previous run; `exec` waits for the new one
        let _ = fs::remove_file(d.store.container_dir(self.cid()).join("run.json"));
        let oom = d.store.container_dir(self.cid());
        let oom = oom.join(engine_syscalls::cgroup::OOM_FILE);
        let _ = fs::remove_file(&oom);
        let mut cmd = Command::new(&d.exe);
        cmd.args(self.run_args(d, self.tty())?);
        let net = d.join_networks(self, &mut st.nets, &used, &all)?;
        cmd.args(net.args);
        let argv = [strs(&cfg["Entrypoint"]), strs(&cfg["Cmd"])].concat();
        // The merged argv is complete: neutralise winlinux's own image-entrypoint merge.
        let image = self.image_ref();
        cmd.args(["--entrypoint", "", image]).args(argv);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("cannot run {}: {e}", d.exe.display()))?;
        let (sin, so, se) = (
            child.stdin.take(),
            child.stdout.take().ok_or("no stdout")?,
            child.stderr.take().ok_or("no stderr")?,
        );
        lock(&self.out).closed = false;
        st.status = "running";
        st.paused = false;
        st.restarting = false;
        st.manual_stop = false;
        st.oom_killed = false;
        let hc = crate::exec::health_argv(cfg).is_some();
        st.health = if hc {
            json!({"Status": "starting", "FailingStreak": 0, "Log": []})
        } else {
            Value::Null
        };
        st.pid = child.id();
        st.ports = net.ports;
        st.members = net.members;
        st.started = now();
        st.finished = ZERO_TIME.into();
        // A tty keeps its stdin open even when not attached: EOF would hang up the pty.
        st.stdin = if cfg["OpenStdin"].as_bool().unwrap_or(false) || self.tty() {
            sin.map(|s| Arc::new(Mutex::new(s)))
        } else {
            None
        };
        let run = st.runs;
        let size = st.size.or_else(|| {
            let cs = &cfg["HostConfig"]["ConsoleSize"];
            Some((cs[0].as_u64()? as u16, cs[1].as_u64()? as u16)).filter(|s| s.0 > 0 && s.1 > 0)
        });
        self.save(&st);
        drop(st);
        self.cv.notify_all();
        if let (true, Some((r, c))) = (self.tty(), size) {
            self.resize(r, c);
        }
        d.cevent(self, "start", json!({}));
        let pumps: Vec<_> = [
            (1u8, Box::new(so) as Box<dyn Read + Send>),
            (2, Box::new(se)),
        ]
        .into_iter()
        .map(|(stream, mut r)| {
            let c = self.clone();
            std::thread::spawn(move || {
                let mut b = vec![0u8; 32768];
                while let Ok(n @ 1..) = r.read(&mut b) {
                    c.emit(stream, &b[..n]);
                }
            })
        })
        .collect();
        let (c, d2) = (self.clone(), d.clone());
        std::thread::spawn(move || {
            // the engine counts processes it kills for lack of memory
            let mut kills = 0;
            loop {
                let ended = ended_within(&child, 500);
                let n = fs::metadata(&oom).map_or(0, |m| m.len());
                if n > kills {
                    kills = n;
                    lock(&c.st).oom_killed = true;
                    d2.cevent(&c, "oom", json!({}));
                }
                if ended {
                    break;
                }
            }
            let code = child
                .wait()
                .ok()
                .and_then(|s| s.code())
                .map_or(255, i64::from);
            drop((net.dns, net.claim)); // held while it ran; free before a restart
            for p in pumps {
                let _ = p.join();
            }
            {
                let mut o = lock(&c.out);
                o.closed = true;
                o.subs.clear();
            }
            {
                let mut st = lock(&c.st);
                st.status = "exited";
                st.paused = false;
                st.pid = 0;
                st.ports = Value::Null;
                st.members = None;
                st.code = code;
                st.finished = now();
                st.runs += 1;
                st.stdin = None;
                c.save(&st);
            }
            c.cv.notify_all();
            d2.cevent(&c, "die", json!({"exitCode": code.to_string()}));
            if c.auto_remove() {
                d2.remove(&c);
                d2.remove_anonymous(&c);
            } else {
                c.maybe_restart(&d2, code);
            }
        });
        if hc {
            let (c, d) = (self.clone(), d.clone());
            std::thread::spawn(move || crate::exec::health_loop(&c, &d, run));
        }
        Ok(true)
    }

    /// Applies the restart policy after a run ended with `code` (docker's back-off:
    /// 100 ms doubling per restart).
    fn maybe_restart(self: &Arc<Self>, d: &Arc<Daemon>, code: i64) {
        let mut st = lock(&self.st);
        let max = st.policy["MaximumRetryCount"].as_u64().unwrap_or(0);
        let again = !st.manual_stop
            && !st.removed
            && match st.policy["Name"].as_str() {
                Some("always" | "unless-stopped") => true,
                Some("on-failure") => code != 0 && (max == 0 || st.restarts < max),
                _ => false,
            };
        if !again {
            return;
        }
        st.restarting = true;
        let delay = Duration::from_millis(100u64 << st.restarts.min(9));
        let (mut st, _) = self
            .cv
            .wait_timeout_while(st, delay, |s| !s.manual_stop && !s.removed)
            .unwrap_or_else(|e| e.into_inner());
        if st.manual_stop || st.removed {
            st.restarting = false;
            return;
        }
        st.restarts += 1;
        drop(st);
        if self.start(d).is_ok() {
            d.cevent(self, "restart", json!({}));
        }
    }

    /// Resizes the container's pty to rows x cols (retries for a few seconds: the pty
    /// exists only once the guest opened it).
    pub fn resize(&self, rows: u16, cols: u16) {
        let pid = {
            let mut st = lock(&self.st);
            st.size = Some((rows, cols));
            if st.status != "running" {
                return;
            }
            st.pid
        };
        crate::exec::resize_retry(self.cid(), pid, rows, cols);
    }

    /// Blocks per docker's wait conditions; returns the exit code.
    pub fn wait(&self, cond: &str) -> i64 {
        let mut st = lock(&self.st);
        let target = st.runs + 1;
        let done = |st: &St| match cond {
            "removed" => st.removed,
            "next-exit" => st.runs >= target || st.removed,
            _ => st.status != "running",
        };
        while !done(&st) {
            st = self.cv.wait(st).unwrap_or_else(|e| e.into_inner());
        }
        st.code
    }

    /// Blocks until not running or `t` elapsed; true if it stopped.
    pub fn wait_stopped(&self, t: Duration) -> bool {
        let st = lock(&self.st);
        let (st, _) = self
            .cv
            .wait_timeout_while(st, t, |s| s.status == "running")
            .unwrap_or_else(|e| e.into_inner());
        st.status != "running"
    }

    /// Delivers a Linux signal to the container's init (SIGKILL ends the host process).
    pub fn signal(&self, sig: u32) -> Result<(), String> {
        let pid = {
            let st = lock(&self.st);
            if st.status != "running" {
                return Err("not running".into());
            }
            st.pid
        };
        if sig == 9 {
            terminate(pid);
            Ok(())
        } else {
            engine_syscalls::sigbox::post(self.cid().as_bytes(), 0, 1, sig, 0)
                .map_err(|e| format!("cannot signal container (errno {e})"))
        }
    }
}

fn ended_within(child: &std::process::Child, ms: u32) -> bool {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::WAIT_TIMEOUT;
    use windows_sys::Win32::System::Threading::WaitForSingleObject;
    // SAFETY: the process handle of a child we own.
    unsafe { WaitForSingleObject(child.as_raw_handle(), ms) != WAIT_TIMEOUT }
}

/// Ends the `winlinux run` process; its kill-on-close job takes the guest processes along.
fn terminate(pid: u32) {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_TERMINATE, TerminateProcess};
    // SAFETY: plain Win32 calls; the handle is closed here. A reused pid is excluded by
    // callers checking the container is still "running" a moment before.
    unsafe {
        let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if !h.is_null() {
            TerminateProcess(h, 137);
            CloseHandle(h);
        }
    }
}

pub fn parse_signal(s: &str) -> Option<u32> {
    let n = s.trim().trim_start_matches("SIG");
    if let Ok(v) = n.parse::<u32>() {
        return (1..=64).contains(&v).then_some(v);
    }
    const T: &[(&str, u32)] = &[
        ("HUP", 1),
        ("INT", 2),
        ("QUIT", 3),
        ("ILL", 4),
        ("TRAP", 5),
        ("ABRT", 6),
        ("BUS", 7),
        ("FPE", 8),
        ("KILL", 9),
        ("USR1", 10),
        ("SEGV", 11),
        ("USR2", 12),
        ("PIPE", 13),
        ("ALRM", 14),
        ("TERM", 15),
        ("CHLD", 17),
        ("CONT", 18),
        ("STOP", 19),
        ("TSTP", 20),
        ("WINCH", 28),
    ];
    T.iter().find(|(k, _)| *k == n).map(|(_, v)| *v)
}

pub struct Daemon {
    pub store: Store,
    pub exe: PathBuf,
    pub dir: PathBuf,
    pub cs: Mutex<HashMap<String, Arc<Container>>>,
    pub hub: Mutex<crate::events::Hub>,
    pub execs: Mutex<HashMap<String, Arc<crate::exec::Exec>>>,
    pub layer_sizes: Mutex<HashMap<String, u64>>,
    pub nets: Mutex<crate::netvol::Nets>,
}

pub enum Find {
    None,
    Ambiguous,
}

impl Daemon {
    pub fn new(store: Store, exe: PathBuf, dir: PathBuf) -> std::io::Result<Arc<Daemon>> {
        fs::create_dir_all(dir.join("containers"))?;
        let d = Arc::new(Daemon {
            store,
            exe,
            nets: Mutex::new(crate::netvol::Nets::load(&dir)),
            dir,
            cs: Mutex::new(HashMap::new()),
            hub: Mutex::default(),
            execs: Mutex::default(),
            layer_sizes: Mutex::default(),
        });
        // Reload; runs that were live when the previous daemon died are lost (exit 255).
        for e in fs::read_dir(d.dir.join("containers"))?.flatten() {
            let Ok(v) = fs::read(e.path().join("config.json"))
                .map_err(|_| ())
                .and_then(|b| serde_json::from_slice::<Value>(&b).map_err(|_| ()))
            else {
                continue;
            };
            let s = |k: &str| v[k].as_str().unwrap_or("").to_string();
            let sv = &v["state"];
            let status = match sv["status"].as_str() {
                Some("created") => "created",
                _ => "exited",
            };
            let mut st = St::new(status);
            let died = sv["status"] == "running";
            st.code = if died {
                255
            } else {
                sv["code"].as_i64().unwrap_or(0)
            };
            st.started = sv["started"].as_str().unwrap_or(ZERO_TIME).to_string();
            st.finished = sv["finished"].as_str().unwrap_or(ZERO_TIME).to_string();
            if died {
                st.finished = now();
            }
            st.runs = sv["runs"].as_u64().unwrap_or(0) + died as u64;
            st.restarts = sv["restarts"].as_u64().unwrap_or(0);
            st.manual_stop = sv["manual_stop"].as_bool().unwrap_or(false);
            st.oom_killed = sv["oom_killed"].as_bool().unwrap_or(false);
            if sv["nets"].is_object() {
                st.nets = sv["nets"].clone();
            }
            if sv["policy"].is_object() {
                st.policy = sv["policy"].clone();
            }
            if let Ok(c) = Container::new(
                e.path(),
                s("id"),
                s("name"),
                s("image"),
                s("image_id"),
                s("created"),
                v["cfg"].clone(),
                st,
            ) && c.id.len() == 64
            {
                lock(&d.cs).insert(c.id.clone(), c);
            }
        }
        Ok(d)
    }

    /// Restart policies after a daemon start, oldest container first: `always` also
    /// brings back containers stopped by hand, the others do not.
    pub fn start_by_policy(self: &Arc<Self>) {
        for c in self.list().iter().rev() {
            let due = {
                let st = lock(&c.st);
                let max = st.policy["MaximumRetryCount"].as_u64().unwrap_or(0);
                st.status == "exited"
                    && st.runs > 0
                    && match st.policy["Name"].as_str() {
                        Some("always") => true,
                        Some("unless-stopped") => !st.manual_stop,
                        Some("on-failure") => {
                            !st.manual_stop && st.code != 0 && (max == 0 || st.restarts < max)
                        }
                        _ => false,
                    }
            };
            if due && let Err(e) = c.start(self) {
                eprintln!("winlinux-dockerd: cannot restart {}: {e}", c.name());
            }
        }
    }

    pub fn list(&self) -> Vec<Arc<Container>> {
        let mut v: Vec<_> = lock(&self.cs).values().cloned().collect();
        v.sort_by(|a, b| b.created.cmp(&a.created));
        v
    }

    /// By full id, name (with or without '/') or unique id prefix.
    pub fn find(&self, key: &str) -> Result<Arc<Container>, Find> {
        let cs = lock(&self.cs);
        if let Some(c) = cs.get(key) {
            return Ok(c.clone());
        }
        let n = key.trim_start_matches('/');
        if let Some(c) = cs.values().find(|c| c.name() == n) {
            return Ok(c.clone());
        }
        let mut m = cs.values().filter(|c| !n.is_empty() && c.id.starts_with(n));
        match (m.next(), m.next()) {
            (Some(c), None) => Ok(c.clone()),
            (Some(_), Some(_)) => Err(Find::Ambiguous),
            _ => Err(Find::None),
        }
    }

    pub fn create(
        &self,
        name: Option<&str>,
        image: &str,
        image_id: &str,
        cfg: Value,
    ) -> Result<Arc<Container>, (u16, String)> {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let mut cs = lock(&self.cs);
        let seed = format!(
            "{}-{}-{}",
            now(),
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        let id = hex(&sha256_bytes(seed.as_bytes()));
        let name = match name.filter(|n| !n.is_empty()) {
            Some(n) => n.trim_start_matches('/').to_string(),
            None => format!("wl_{}", &id[..8]),
        };
        if let Some(o) = cs.values().find(|c| c.name() == name) {
            return Err((
                409,
                format!(
                    "Conflict. The container name \"/{name}\" is already in use by container \"{}\". You have to remove (or rename) that container to be able to reuse that name.",
                    o.id
                ),
            ));
        }
        let mut st = St::new("created");
        st.policy = cfg["HostConfig"]["RestartPolicy"].clone();
        if !st.policy.is_object() {
            st.policy = json!({"Name": "no", "MaximumRetryCount": 0});
        }
        let c = Container::new(
            self.dir.join("containers").join(&id),
            id.clone(),
            name,
            image.to_string(),
            image_id.to_string(),
            now(),
            cfg,
            st,
        )
        .map_err(|e| (500, e.to_string()))?;
        cs.insert(id, c.clone());
        Ok(c)
    }

    /// Deletes an exited (or never started) container and its writable layer.
    pub fn remove(&self, c: &Arc<Container>) {
        lock(&c.out).file = None;
        let store_dir = self.store.container_dir(c.cid());
        for _ in 0..50 {
            // owner.lock is released a moment after the run process exits.
            if fs::remove_dir_all(&store_dir).is_ok() || !store_dir.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = fs::remove_dir_all(&c.dir);
        lock(&self.cs).remove(&c.id);
        lock(&c.st).removed = true;
        c.cv.notify_all();
        self.cevent(c, "destroy", json!({}));
    }
}
