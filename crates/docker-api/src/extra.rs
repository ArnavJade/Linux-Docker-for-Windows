//! top, stats, pause/unpause, rename, update and `docker cp` (archive).
use crate::api::{Resp, Resp::*, err};
use crate::http::*;
use crate::state::*;
use serde_json::{Value, json};
use std::io::{self, Read, Write};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

pub fn top(c: &Container) -> io::Result<Resp> {
    {
        let st = lock(&c.st);
        if st.status != "running" {
            return err(409, format!("Container {} is not running", c.id));
        }
    }
    let stime =
        c.st.lock()
            .map(|s| s.started.get(11..16).unwrap_or("").to_string())
            .unwrap_or_default();
    // shortcut: fixed `ps -ef` columns, ps_args is ignored; TIME/C are not tracked.
    let rows: Vec<Value> = engine_syscalls::proctab::peek(c.cid().as_bytes())
        .iter()
        .map(|p| {
            let cmd = if p.cmdline.is_empty() {
                p.comm.clone()
            } else {
                p.cmdline.clone()
            };
            let cmd = String::from_utf8_lossy(&cmd)
                .trim_end_matches('\0')
                .replace('\0', " ");
            json!([
                p.uid.to_string(),
                p.pid.to_string(),
                p.ppid.to_string(),
                "0",
                stime,
                "?",
                "00:00:00",
                cmd
            ])
        })
        .collect();
    Ok(Json(
        200,
        json!({"Titles": ["UID", "PID", "PPID", "C", "STIME", "TTY", "TIME", "CMD"], "Processes": rows}),
    ))
}

// ------------------------------------------------------------------ stats

struct Sample {
    cpu_ns: u64,
    mem: u64,
    pids: usize,
    sys_ns: u64,
    read: String,
}

fn sample(c: &Container) -> Sample {
    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME};
    use windows_sys::Win32::System::ProcessStatus::{
        GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
    };
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, GetSystemTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    let ft = |f: &FILETIME| (u64::from(f.dwHighDateTime) << 32 | u64::from(f.dwLowDateTime)) * 100;
    let (mut cpu, mut mem) = (0, 0);
    let procs = if lock(&c.st).status == "running" {
        engine_syscalls::proctab::peek(c.cid().as_bytes())
    } else {
        Vec::new()
    };
    for p in &procs {
        // SAFETY: plain Win32 queries on a handle we open and close here; the structs are
        // zeroed plain data with `cb` set as the API requires.
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, p.winpid);
            if h.is_null() {
                continue;
            }
            let z = FILETIME {
                dwLowDateTime: 0,
                dwHighDateTime: 0,
            };
            let (mut cr, mut ex, mut k, mut u) = (z, z, z, z);
            if GetProcessTimes(h, &mut cr, &mut ex, &mut k, &mut u) != 0 {
                cpu += ft(&k) + ft(&u);
            }
            let mut m: PROCESS_MEMORY_COUNTERS = std::mem::zeroed();
            m.cb = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
            if GetProcessMemoryInfo(h, &mut m, m.cb) != 0 {
                mem += m.WorkingSetSize as u64;
            }
            CloseHandle(h);
        }
    }
    let sys_ns = {
        let z = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        let (mut i, mut k, mut u) = (z, z, z);
        // SAFETY: three valid out-pointers to FILETIMEs.
        if unsafe { GetSystemTimes(&mut i, &mut k, &mut u) } != 0 {
            ft(&k) + ft(&u)
        } else {
            0
        }
    };
    Sample {
        cpu_ns: cpu,
        mem,
        pids: procs.len(),
        sys_ns,
        read: now(),
    }
}

fn stats_json(c: &Container, cur: &Sample, pre: Option<&Sample>, limit: u64) -> Value {
    let ncpu = std::thread::available_parallelism().map_or(1, |n| n.get());
    let cpu = |s: &Sample| {
        json!({"cpu_usage": {"total_usage": s.cpu_ns, "percpu_usage": null, "usage_in_kernelmode": 0, "usage_in_usermode": s.cpu_ns},
        "system_cpu_usage": s.sys_ns, "online_cpus": ncpu, "throttling_data": {"periods": 0, "throttled_periods": 0, "throttled_time": 0}})
    };
    json!({"read": cur.read, "preread": pre.map_or(ZERO_TIME, |p| p.read.as_str()), "num_procs": 0, "storage_stats": {},
        "pids_stats": {"current": cur.pids, "limit": null}, "networks": {"eth0": {"rx_bytes": 0, "rx_packets": 0, "rx_errors": 0, "rx_dropped": 0, "tx_bytes": 0, "tx_packets": 0, "tx_errors": 0, "tx_dropped": 0}},
        "blkio_stats": {"io_service_bytes_recursive": null, "io_serviced_recursive": null, "io_queue_recursive": null, "io_service_time_recursive": null, "io_wait_time_recursive": null, "io_merged_recursive": null, "io_time_recursive": null, "sectors_recursive": null},
        "cpu_stats": cpu(cur), "precpu_stats": pre.map_or(json!({"cpu_usage": {"total_usage": 0, "usage_in_kernelmode": 0, "usage_in_usermode": 0}, "throttling_data": {}}), cpu),
        "memory_stats": {"usage": cur.mem, "max_usage": cur.mem, "stats": {"cache": 0, "inactive_file": 0, "active_file": 0}, "limit": limit},
        "name": format!("/{}", c.name()), "id": c.id})
}

pub fn stats(c: &Container, req: &Req, conn: &mut Box<dyn Duplex>) -> io::Result<Resp> {
    let stream = req
        .query
        .get("stream")
        .is_none_or(|v| v != "0" && v != "false");
    let limit = c.cfg["HostConfig"]["Memory"]
        .as_u64()
        .filter(|m| *m > 0)
        .unwrap_or_else(crate::api::mem_total);
    let first = sample(c);
    if !stream || req.flag("one-shot") {
        // shortcut: one-shot also takes a second sample (250 ms apart) so CPU % is real.
        std::thread::sleep(Duration::from_millis(250));
        let cur = sample(c);
        return Ok(Json(200, stats_json(c, &cur, Some(&first), limit)));
    }
    stream_head(conn.as_mut(), 200, "application/json")?;
    let gone = Arc::new(AtomicBool::new(false));
    let (mut rd, g) = (conn.dup()?, gone.clone());
    std::thread::spawn(move || {
        let mut b = [0u8; 64];
        while matches!(rd.read(&mut b), Ok(1..)) {}
        g.store(true, Ordering::SeqCst);
    });
    let mut pre: Option<Sample> = None;
    let mut cur = first;
    while !gone.load(Ordering::SeqCst) {
        writeln!(conn, "{}", stats_json(c, &cur, pre.as_ref(), limit))?;
        conn.flush()?;
        std::thread::sleep(Duration::from_secs(1));
        pre = Some(std::mem::replace(&mut cur, sample(c)));
    }
    Ok(Done)
}

// ----------------------------------------------------------- pause, rename

/// Freezes the container's job object: no guest process runs or sees a signal.
pub fn pause(d: &Daemon, c: &Container, on: bool) -> io::Result<Resp> {
    let layers = layer_dirs(d, c);
    let mut st = lock(&c.st);
    if st.status != "running" {
        return err(409, format!("Container {} is not running", c.id));
    }
    if st.restarting {
        return err(
            409,
            format!(
                "Container {} is restarting, wait until the container is running",
                c.id
            ),
        );
    }
    if on == st.paused {
        let m = if on {
            "is already paused"
        } else {
            "is not paused"
        };
        return err(409, format!("Container {} {m}", c.id));
    }
    let r = if on {
        freeze_idle(c.cid(), &layers)
    } else {
        engine_vfs::job::freeze(c.cid(), false)
    };
    if let Err(e) = r {
        let what = if on { "pause" } else { "unpause" };
        return err(500, format!("cannot {what} container {}: {e}", c.id));
    }
    st.paused = on;
    drop(st);
    d.cevent(c, if on { "pause" } else { "unpause" }, json!({}));
    Ok(Empty(204))
}

/// After a signal to a paused container: Docker thaws it when the signal is the one meant to
/// end it (SIGKILL, its StopSignal, any signal if it has none), so that it is handled.
pub fn thaw_for(d: &Daemon, c: &Container, sig: u32) {
    let own = c.cfg["StopSignal"].as_str().and_then(parse_signal);
    if sig != 9 && own.is_some_and(|s| s != sig) {
        return;
    }
    let mut st = lock(&c.st);
    if st.status == "running" && st.paused && engine_vfs::job::freeze(c.cid(), false).is_ok() {
        st.paused = false;
        drop(st);
        d.cevent(c, "unpause", json!({}));
    }
}

/// The writable layers the container's processes use: its own, its tmpfs mounts, volumes.
fn layer_dirs(d: &Daemon, c: &Container) -> Vec<std::path::PathBuf> {
    let own = d.store.container_dir(c.cid());
    let tmpfs = std::fs::read_dir(own.join("tmpfs")).into_iter().flatten();
    let mut dirs: Vec<_> = tmpfs.flatten().map(|e| e.path()).collect();
    let mounts = d.mount_specs(&c.cfg, &c.id, false).unwrap_or_default();
    dirs.extend(mounts.into_iter().map(|m| m.source.into()));
    dirs.push(own);
    dirs
}

/// Freezes while we hold the gates of all layers, so that no process is stopped inside a
/// transaction: `docker cp`, export and other containers on a volume would wait for it.
/// shortcut: the engine's other shared mutexes are held for a few instructions only; a
/// process frozen in one delays whoever needs it until `unpause`.
fn freeze_idle(cid: &str, layers: &[std::path::PathBuf]) -> io::Result<()> {
    engine_vfs::while_layers_idle(layers, || {
        engine_vfs::job::freeze(cid, true)?;
        // the call returns before every thread has stopped
        std::thread::sleep(Duration::from_millis(10));
        Ok(())
    })?
}

pub fn valid_name(n: &str) -> bool {
    n.len() > 1
        && n.as_bytes()[0].is_ascii_alphanumeric()
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

pub fn rename(d: &Daemon, c: &Container, req: &Req) -> io::Result<Resp> {
    let new = req
        .query
        .get("name")
        .map_or("", |s| s.trim_start_matches('/'));
    if !valid_name(new) {
        return err(
            400,
            format!("Invalid container name ({new}), only [a-zA-Z0-9][a-zA-Z0-9_.-] are allowed"),
        );
    }
    if let Some(o) = d.list().iter().find(|o| o.name() == new && o.id != c.id) {
        return err(
            409,
            format!(
                "Conflict. The container name \"/{new}\" is already in use by container \"{}\". You have to remove (or rename) that container to be able to reuse that name.",
                o.id
            ),
        );
    }
    let old = std::mem::replace(&mut *lock(&c.name), new.to_string());
    c.save(&lock(&c.st));
    d.cevent(c, "rename", json!({"oldName": format!("/{old}")}));
    Ok(Empty(204))
}

pub fn update(c: &Container, req: &Req) -> io::Result<Resp> {
    let Ok(b) = serde_json::from_slice::<Value>(&req.body) else {
        return err(400, "invalid JSON body");
    };
    // shortcut: only RestartPolicy is applied; resource limits need a running engine hook.
    if b["RestartPolicy"].is_object() {
        let mut st = lock(&c.st);
        st.policy = b["RestartPolicy"].clone();
        c.save(&st);
    }
    Ok(Json(200, json!({"Warnings": []})))
}

// ------------------------------------------------------------ archive (cp)

/// Runs `argv` in the container (non-tty); returns (exit code, stdout, stderr).
fn run_in(
    d: &Daemon,
    c: &Container,
    argv: &[&str],
    stdin: &[u8],
) -> io::Result<(i32, Vec<u8>, String)> {
    let running = lock(&c.st).status == "running";
    let mut cmd = if running {
        crate::exec::wait_ready(d, c.cid());
        let mut x = Command::new(&d.exe);
        x.arg("exec").arg(c.cid()).args(argv);
        x
    } else {
        c.oneshot(d, argv).map_err(io::Error::other)?
    };
    let mut ch = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut sin = ch
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("no stdin"))?;
    let (mut so, mut se) = (ch.stdout.take().unwrap(), ch.stderr.take().unwrap());
    let eh = std::thread::spawn(move || {
        let mut v = Vec::new();
        let _ = se.read_to_end(&mut v);
        v
    });
    let data = stdin.to_vec();
    let wh = std::thread::spawn(move || {
        let _ = sin.write_all(&data);
    });
    let mut out = Vec::new();
    so.read_to_end(&mut out)?;
    let _ = wh.join();
    let code = ch.wait()?.code().unwrap_or(255);
    Ok((
        code,
        out,
        String::from_utf8_lossy(&eh.join().unwrap_or_default()).into_owned(),
    ))
}

/// docker's `X-Docker-Container-Path-Stat` header value for `path`.
fn path_stat(d: &Daemon, c: &Container, path: &str) -> Result<String, (u16, String)> {
    let (code, out, _) = run_in(d, c, &["stat", "-c", "%s|%f|%Y|%F|%N", "--", path], &[])
        .map_err(|e| (500, e.to_string()))?;
    if code != 0 {
        return Err((
            404,
            format!("Could not find the file {path} in container {}", c.id),
        ));
    }
    let out = String::from_utf8_lossy(&out);
    let p: Vec<&str> = out.trim_end().splitn(5, '|').collect();
    let mode = u32::from_str_radix(p.get(1).unwrap_or(&"0"), 16).unwrap_or(0);
    let mut m = mode & 0o777;
    match mode & 0o170000 {
        0o040000 => m |= 1 << 31,
        0o120000 => m |= 1 << 27,
        _ => {}
    }
    let target = if mode & 0o170000 == 0o120000 {
        p.get(4)
            .and_then(|n| n.split_once(" -> "))
            .map_or("", |t| t.1.trim_matches('\''))
            .to_string()
    } else {
        String::new()
    };
    let secs: i64 = p.get(2).and_then(|x| x.parse().ok()).unwrap_or(0);
    let mtime = rfc3339(std::time::UNIX_EPOCH + Duration::from_secs(secs.max(0) as u64));
    let name = path.trim_end_matches('/').rsplit('/').next().unwrap_or("");
    let j = json!({"name": name, "size": p.first().and_then(|x| x.parse::<u64>().ok()).unwrap_or(0), "mode": m, "mtime": mtime, "linkTarget": target});
    Ok(engine_vfs::creds::base64(j.to_string().as_bytes()))
}

pub fn archive(
    d: &Daemon,
    c: &Container,
    req: &mut Req,
    conn: &mut Box<dyn Duplex>,
) -> io::Result<Resp> {
    // shortcut: runs `tar`/`stat` of the image inside the container (exec when running,
    // a one-shot run on its layer when stopped), so the image needs them (busybox does).
    let path = req.query.get("path").cloned().unwrap_or_default();
    if path.is_empty() {
        return err(400, "bad parameter: path cannot be empty");
    }
    let stat = match path_stat(d, c, &path) {
        Ok(s) => s,
        Err((s, m)) => return err(s, m),
    };
    match req.method.as_str() {
        "HEAD" => {
            let h = format!("X-Docker-Container-Path-Stat: {stat}\r\n");
            respond_with(conn.as_mut(), 200, "application/x-tar", &h, &[], true)?;
            Ok(Sent)
        }
        "GET" => {
            let (dir, base) = match path.strip_suffix("/.") {
                Some(p) => (
                    if p.is_empty() { "/" } else { p }.to_string(),
                    ".".to_string(),
                ),
                None => {
                    let t = path.trim_end_matches('/');
                    match t.rsplit_once('/') {
                        Some((d, b)) => (
                            if d.is_empty() { "/" } else { d }.to_string(),
                            b.to_string(),
                        ),
                        None => (".".to_string(), t.to_string()),
                    }
                }
            };
            let (code, tar, e) = run_in(d, c, &["tar", "-cf", "-", "-C", &dir, &base], &[])?;
            if code != 0 {
                return err(500, format!("tar failed: {e}"));
            }
            let h = format!("X-Docker-Container-Path-Stat: {stat}\r\n");
            respond_with(conn.as_mut(), 200, "application/x-tar", &h, &tar, false)?;
            Ok(Sent)
        }
        "PUT" => {
            let body = std::mem::take(&mut req.body);
            let (code, _, e) = run_in(d, c, &["tar", "-xf", "-", "-C", &path], &body)?;
            if code != 0 {
                return err(500, format!("tar failed: {e}"));
            }
            Ok(Empty(200))
        }
        _ => err(404, "page not found"),
    }
}
