//! Container table: one `winlinux run` child per running container, its json-file log
//! and the exit/wait/kill/remove state machine.
use crate::http::now;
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
    pub pid: u32,
    pub code: i64,
    pub started: String,
    pub finished: String,
    /// Number of completed runs (`wait next-exit` waits for it to grow).
    pub runs: u64,
    pub removed: bool,
    pub stdin: Option<Arc<Mutex<ChildStdin>>>,
}

struct Out {
    file: Option<File>,
    subs: Vec<Sender<Chunk>>,
    /// No run is producing output: subscribers would never be closed.
    closed: bool,
}

pub struct Container {
    pub id: String,
    pub name: String,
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
            name,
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
        let v = json!({"id": self.id, "name": self.name, "image": self.image, "image_id": self.image_id,
            "created": self.created, "cfg": self.cfg,
            "state": {"status": st.status, "code": st.code, "started": st.started, "finished": st.finished, "runs": st.runs}});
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

    /// Spawns the container; Ok(false) if it already runs.
    pub fn start(self: &Arc<Self>, d: &Arc<Daemon>) -> Result<bool, String> {
        let mut st = lock(&self.st);
        if st.status == "running" {
            return Ok(false);
        }
        let cfg = &self.cfg;
        let mut cmd = Command::new(&d.exe);
        cmd.args(["run", "--keep", "--cid", self.cid()]);
        for e in strs(&cfg["Env"]) {
            cmd.args(["-e", &e]);
        }
        for (flag, key) in [("-w", "WorkingDir"), ("-u", "User")] {
            if let Some(v) = cfg[key].as_str().filter(|v| !v.is_empty()) {
                cmd.args([flag, v]);
            }
        }
        if self.tty() {
            cmd.arg("-t");
        }
        for b in strs(&cfg["HostConfig"]["Binds"]) {
            cmd.args(["-v", &b]);
        }
        let argv = [strs(&cfg["Entrypoint"]), strs(&cfg["Cmd"])].concat();
        // The merged argv is complete: neutralise winlinux's own image-entrypoint merge.
        cmd.args(["--entrypoint", "", &self.image]).args(argv);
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
        st.pid = child.id();
        st.started = now();
        st.finished = ZERO_TIME.into();
        st.stdin = if cfg["OpenStdin"].as_bool().unwrap_or(false) {
            sin.map(|s| Arc::new(Mutex::new(s)))
        } else {
            None
        };
        self.save(&st);
        drop(st);
        self.cv.notify_all();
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
        let (c, d) = (self.clone(), d.clone());
        std::thread::spawn(move || {
            let code = child
                .wait()
                .ok()
                .and_then(|s| s.code())
                .map_or(255, i64::from);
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
                st.pid = 0;
                st.code = code;
                st.finished = now();
                st.runs += 1;
                st.stdin = None;
                c.save(&st);
            }
            c.cv.notify_all();
            if c.auto_remove() {
                d.remove(&c);
            }
        });
        Ok(true)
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
            dir,
            cs: Mutex::new(HashMap::new()),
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
            let st = St {
                status,
                pid: 0,
                code: if sv["status"] == "running" {
                    255
                } else {
                    sv["code"].as_i64().unwrap_or(0)
                },
                started: sv["started"].as_str().unwrap_or(ZERO_TIME).to_string(),
                finished: sv["finished"].as_str().unwrap_or(ZERO_TIME).to_string(),
                runs: sv["runs"].as_u64().unwrap_or(0),
                removed: false,
                stdin: None,
            };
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
        if let Some(c) = cs.values().find(|c| c.name == n) {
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
        if let Some(o) = cs.values().find(|c| c.name == name) {
            return Err((
                409,
                format!(
                    "Conflict. The container name \"/{name}\" is already in use by container \"{}\". You have to remove (or rename) that container to be able to reuse that name.",
                    o.id
                ),
            ));
        }
        let st = St {
            status: "created",
            pid: 0,
            code: 0,
            started: ZERO_TIME.into(),
            finished: ZERO_TIME.into(),
            runs: 0,
            removed: false,
            stdin: None,
        };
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
    }
}
