//! exec instances (`winlinux exec` children) and the container healthcheck loop.
use crate::api::{Resp, Resp::*, err, frame};
use crate::http::*;
use crate::state::*;
use engine_vfs::store::{hex, sha256_bytes};
use serde_json::{Value, json};
use std::io::{self, Read, Write};
use std::process::{Command, Stdio};
use std::sync::mpsc::channel;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

pub struct Exec {
    pub id: String,
    pub cid: String,
    pub argv: Vec<String>,
    pub env: Vec<String>,
    pub workdir: String,
    pub user: String,
    pub privileged: bool,
    pub tty: bool,
    pub attach: (bool, bool, bool),
    pub st: Mutex<ExSt>,
    pub cv: Condvar,
}

#[derive(Default)]
pub struct ExSt {
    pub started: bool,
    pub running: bool,
    pub pid: u32,
    pub code: Option<i64>,
    pub size: Option<(u16, u16)>,
}

/// Resizes the pty of host process `pid` in container `cid12`, retrying for a few
/// seconds (the guest opens its pty a moment after the process starts).
pub fn resize_retry(cid12: &str, pid: u32, rows: u16, cols: u16) {
    let cid = cid12.to_string();
    std::thread::spawn(move || {
        for _ in 0..50 {
            if engine_syscalls::pty::resize(cid.as_bytes(), pid, rows, cols) {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    });
}

/// Waits (up to 10 s) until the container's `winlinux run` has published its run state;
/// an exec right after `start` would otherwise fail with "run.json not found".
pub fn wait_ready(d: &Daemon, cid12: &str) {
    let f = d.store.container_dir(cid12).join("run.json");
    for _ in 0..100 {
        if f.exists() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The `winlinux exec` command line for `ex`.
fn command(d: &Daemon, ex: &Exec) -> Command {
    wait_ready(d, &ex.cid[..12]);
    let mut cmd = Command::new(&d.exe);
    cmd.arg("exec");
    if ex.tty {
        cmd.arg("-t");
    }
    for e in &ex.env {
        cmd.args(["-e", e]);
    }
    for (f, v) in [("-w", &ex.workdir), ("-u", &ex.user)] {
        if !v.is_empty() {
            cmd.args([f, v]);
        }
    }
    if ex.privileged {
        cmd.arg("--privileged");
    }
    cmd.arg(&ex.cid[..12]).args(&ex.argv);
    cmd
}

pub fn create(d: &Arc<Daemon>, c: &Container, req: &Req) -> io::Result<Resp> {
    let Ok(b) = serde_json::from_slice::<Value>(&req.body) else {
        return err(400, "invalid JSON body");
    };
    {
        let st = lock(&c.st);
        if st.status != "running" {
            return err(409, format!("Container {} is not running", c.id));
        }
        if st.paused {
            return err(
                409,
                format!(
                    "Container {} is paused, unpause the container before exec",
                    c.id
                ),
            );
        }
    }
    let argv = strs(&b["Cmd"]);
    if argv.is_empty() {
        return err(400, "No exec command specified");
    }
    let s = |k: &str| b[k].as_str().unwrap_or("").to_string();
    let flag = |k: &str| b[k].as_bool().unwrap_or(false);
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seed = format!(
        "exec-{}-{}-{}",
        now(),
        std::process::id(),
        N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    );
    let ex = Arc::new(Exec {
        id: hex(&sha256_bytes(seed.as_bytes())),
        cid: c.id.clone(),
        env: strs(&b["Env"]),
        workdir: s("WorkingDir"),
        user: s("User"),
        privileged: flag("Privileged"),
        tty: flag("Tty"),
        attach: (
            flag("AttachStdin"),
            flag("AttachStdout"),
            flag("AttachStderr"),
        ),
        argv,
        st: Mutex::default(),
        cv: Condvar::new(),
    });
    d.cevent(
        c,
        &format!("exec_create: {}", ex.argv.join(" ")),
        json!({"execID": ex.id}),
    );
    let id = ex.id.clone();
    lock(&d.execs).insert(id.clone(), ex);
    Ok(Json(201, json!({"Id": id})))
}

fn find(d: &Daemon, id: &str) -> Option<Arc<Exec>> {
    let m = lock(&d.execs);
    m.get(id).cloned().or_else(|| {
        let mut it = m
            .values()
            .filter(|e| !id.is_empty() && e.id.starts_with(id));
        match (it.next(), it.next()) {
            (Some(e), None) => Some(e.clone()),
            _ => None,
        }
    })
}

pub fn inspect(d: &Daemon, id: &str) -> io::Result<Resp> {
    let Some(ex) = find(d, id) else {
        return err(404, format!("No such exec instance: {id}"));
    };
    let st = lock(&ex.st);
    Ok(Json(
        200,
        json!({"ID": ex.id, "Running": st.running, "ExitCode": st.code, "ProcessConfig": {"tty": ex.tty,
            "entrypoint": ex.argv[0], "arguments": &ex.argv[1..], "privileged": ex.privileged, "user": ex.user},
            "OpenStdin": ex.attach.0, "OpenStderr": ex.attach.2, "OpenStdout": ex.attach.1, "CanRemove": !st.running,
            "ContainerID": ex.cid, "DetachKeys": "", "Pid": st.pid}),
    ))
}

pub fn resize(d: &Daemon, id: &str, req: &Req) -> io::Result<Resp> {
    let Some(ex) = find(d, id) else {
        return err(404, format!("No such exec instance: {id}"));
    };
    let n = |k: &str| req.query.get(k).and_then(|v| v.parse::<u16>().ok());
    let (Some(rows), Some(cols)) = (n("h"), n("w")) else {
        return err(400, "invalid resize");
    };
    let mut st = lock(&ex.st);
    st.size = Some((rows, cols));
    if st.running && ex.tty {
        resize_retry(&ex.cid[..12], st.pid, rows, cols);
    }
    Ok(Empty(200))
}

pub fn start(
    d: &Arc<Daemon>,
    id: &str,
    req: &mut Req,
    conn: &mut Box<dyn Duplex>,
) -> io::Result<Resp> {
    let Some(ex) = find(d, id) else {
        return err(404, format!("No such exec instance: {id}"));
    };
    let detach = serde_json::from_slice::<Value>(&req.body)
        .is_ok_and(|b| b["Detach"].as_bool().unwrap_or(false));
    let Ok(c) = d.find(&ex.cid) else {
        return err(404, format!("No such container: {}", ex.cid));
    };
    {
        let st = lock(&c.st);
        if st.status != "running" {
            return err(409, format!("Container {} is not running", c.id));
        }
        if st.paused {
            return err(
                409,
                format!(
                    "Container {} is paused, unpause the container before exec",
                    c.id
                ),
            );
        }
    }
    if std::mem::replace(&mut lock(&ex.st).started, true) {
        return err(
            409,
            format!("Error: Exec command {} is already running", ex.id),
        );
    }
    let mut cmd = command(d, &ex);
    let attach_in = !detach && ex.attach.0;
    cmd.stdin(if attach_in || (ex.tty && !detach) {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    let out = if detach { Stdio::null } else { Stdio::piped };
    cmd.stdout(out()).stderr(out());
    let mut child = match cmd.spawn() {
        Ok(ch) => ch,
        Err(e) => return err(500, format!("cannot run {}: {e}", d.exe.display())),
    };
    let (sin, so, se) = (child.stdin.take(), child.stdout.take(), child.stderr.take());
    {
        let mut st = lock(&ex.st);
        st.running = true;
        st.pid = child.id();
        if let (true, Some((r, c))) = (ex.tty, st.size) {
            resize_retry(&ex.cid[..12], st.pid, r, c);
        }
    }
    d.cevent(
        &c,
        &format!("exec_start: {}", ex.argv.join(" ")),
        json!({"execID": ex.id}),
    );
    let (ex2, d2, c2) = (ex.clone(), d.clone(), c.clone());
    let (done_tx, done_rx) = channel::<()>();
    std::thread::spawn(move || {
        let code = child
            .wait()
            .ok()
            .and_then(|s| s.code())
            .map_or(255, i64::from);
        {
            let mut st = lock(&ex2.st);
            st.running = false;
            st.code = Some(code);
        }
        ex2.cv.notify_all();
        d2.cevent(
            &c2,
            "exec_die",
            json!({"execID": ex2.id, "exitCode": code.to_string()}),
        );
        let _ = done_tx.send(());
    });
    if detach {
        return Ok(Empty(200));
    }
    if req.header("upgrade").eq_ignore_ascii_case("tcp") {
        conn.write_all(UPGRADE.as_bytes())?;
    } else {
        stream_head(conn.as_mut(), 200, "application/vnd.docker.raw-stream")?;
    }
    conn.flush()?;
    let (tx, rx) = channel::<Vec<u8>>();
    let tty = ex.tty;
    for (stream, r) in [
        (1u8, so.map(|r| Box::new(r) as Box<dyn Read + Send>)),
        (2, se.map(|r| Box::new(r) as _)),
    ] {
        let (tx, Some(mut r)) = (tx.clone(), r) else {
            continue;
        };
        let want = if stream == 1 {
            ex.attach.1
        } else {
            ex.attach.2
        };
        std::thread::spawn(move || {
            let mut b = vec![0u8; 32768];
            while let Ok(n @ 1..) = r.read(&mut b) {
                // Unattached streams are drained and dropped so the child never blocks.
                if want && tx.send(frame(tty, stream, &b[..n])).is_err() {
                    break;
                }
            }
        });
    }
    drop(tx);
    if let Some(mut sin) = sin {
        let (mut rd, pre) = (conn.dup()?, std::mem::take(&mut req.pre));
        std::thread::spawn(move || {
            if !attach_in {
                // tty without stdin: hold the pipe open until the exec is over.
                let _ = done_rx.recv();
                return;
            }
            let mut b = vec![0u8; 8192];
            if !pre.is_empty() && sin.write_all(&pre).is_err() {
                return;
            }
            // Client EOF drops (closes) the child's stdin; the process may still run.
            while let Ok(n @ 1..) = rd.read(&mut b) {
                if sin.write_all(&b[..n]).and_then(|_| sin.flush()).is_err() {
                    break;
                }
            }
        });
    }
    let mut ok = true;
    for f in rx {
        if ok {
            ok = conn.write_all(&f).and_then(|_| conn.flush()).is_ok();
        }
    }
    let mut st = lock(&ex.st);
    while st.running {
        st = ex.cv.wait(st).unwrap_or_else(|e| e.into_inner());
    }
    drop(st);
    conn.finish();
    Ok(Done)
}

// ------------------------------------------------------------ healthcheck

/// The healthcheck command from `Config.Healthcheck.Test`, None if disabled.
pub fn health_argv(cfg: &Value) -> Option<Vec<String>> {
    let t = strs(&cfg["Healthcheck"]["Test"]);
    match t.first().map(|s| s.as_str()) {
        Some("CMD") => Some(t[1..].to_vec()),
        Some("CMD-SHELL") => Some(vec!["/bin/sh".into(), "-c".into(), t.get(1)?.clone()]),
        _ => None,
    }
}

/// Runs probes while run number `run` of `c` lives; keeps `State.Health` current.
pub fn health_loop(c: &Arc<Container>, d: &Arc<Daemon>, run: u64) {
    let Some(argv) = health_argv(&c.cfg) else {
        return;
    };
    let hc = &c.cfg["Healthcheck"];
    let dur =
        |k: &str, def: u64| Duration::from_nanos(hc[k].as_u64().filter(|n| *n > 0).unwrap_or(def));
    let (interval, timeout) = (
        dur("Interval", 30_000_000_000),
        dur("Timeout", 30_000_000_000),
    );
    let start_period = Duration::from_nanos(hc["StartPeriod"].as_u64().unwrap_or(0));
    let retries = hc["Retries"].as_u64().filter(|n| *n > 0).unwrap_or(3);
    let t0 = Instant::now();
    let (mut streak, mut log, mut status) = (0u64, Vec::<Value>::new(), "starting");
    loop {
        {
            let st = lock(&c.st);
            let (st, _) =
                c.cv.wait_timeout_while(st, interval, |s| s.status == "running" && s.runs == run)
                    .unwrap_or_else(|e| e.into_inner());
            if st.status != "running" || st.runs != run {
                return;
            }
            if st.paused {
                continue;
            }
        }
        let ex = Exec {
            id: String::new(),
            cid: c.id.clone(),
            argv: argv.clone(),
            env: vec![],
            workdir: String::new(),
            user: String::new(),
            privileged: false,
            tty: false,
            attach: (false, true, true),
            st: Mutex::default(),
            cv: Condvar::new(),
        };
        let start = now();
        let (code, output) = probe(d, &ex, timeout);
        if code == 0 {
            (streak, status) = (0, "healthy");
        } else if t0.elapsed() >= start_period || status != "starting" {
            streak += 1;
            if streak >= retries {
                status = "unhealthy";
            }
        }
        log.push(json!({"Start": start, "End": now(), "ExitCode": code, "Output": output}));
        if log.len() > 5 {
            log.remove(0);
        }
        let prev = {
            let mut st = lock(&c.st);
            let prev = st.health["Status"].as_str().unwrap_or("").to_string();
            st.health = json!({"Status": status, "FailingStreak": streak, "Log": log});
            prev
        };
        if prev != status {
            d.cevent(c, &format!("health_status: {status}"), json!({}));
        }
    }
}

/// One probe: exit code (-1 on timeout) and its (trimmed) output.
fn probe(d: &Daemon, ex: &Exec, timeout: Duration) -> (i64, String) {
    let mut cmd = command(d, ex);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let Ok(mut ch) = cmd.spawn() else {
        return (-1, "cannot run probe".into());
    };
    let mut readers = Vec::new();
    for r in [
        ch.stdout
            .take()
            .map(|r| Box::new(r) as Box<dyn Read + Send>),
        ch.stderr.take().map(|r| Box::new(r) as _),
    ]
    .into_iter()
    .flatten()
    {
        let mut r = r;
        readers.push(std::thread::spawn(move || {
            let mut v = Vec::new();
            let _ = r.by_ref().take(4096).read_to_end(&mut v);
            let _ = io::copy(&mut r, &mut io::sink());
            v
        }));
    }
    let t = Instant::now();
    let code = loop {
        match ch.try_wait() {
            Ok(Some(s)) => break s.code().map_or(255, i64::from),
            Ok(None) if t.elapsed() < timeout => std::thread::sleep(Duration::from_millis(50)),
            _ => {
                let _ = ch.kill();
                let _ = ch.wait();
                break -1;
            }
        }
    };
    let out: Vec<u8> = readers
        .into_iter()
        .flat_map(|h| h.join().unwrap_or_default())
        .collect();
    (code, String::from_utf8_lossy(&out).into_owned())
}
