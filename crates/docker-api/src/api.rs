//! Docker Engine API routes (v1.24 .. v1.45 shapes).
use crate::http::*;
use crate::state::*;
use engine_vfs::load_image;
use serde_json::{Value, json};
use std::io::{self, Write};
use std::sync::Arc;
use std::time::Duration;

pub enum Resp {
    Json(u16, Value),
    Empty(u16),
    /// The handler already wrote a complete response; keep the connection.
    Sent,
    /// The handler wrote the whole response itself; close the connection.
    Done,
}
use Resp::*;

type Conn = Box<dyn Duplex>;

const API: &str = "1.45";
const KERNEL: &str = "6.6.0-winlinux";

fn err(code: u16, m: impl Into<String>) -> io::Result<Resp> {
    Ok(Json(code, json!({"message": m.into()})))
}

fn no_container(k: &str) -> io::Result<Resp> {
    err(404, format!("No such container: {k}"))
}

/// Strips an optional `/v1.NN` prefix.
fn unversion(p: &str) -> &str {
    let rest = p.strip_prefix("/v").unwrap_or("");
    match rest.find('/') {
        Some(i) if rest[..i].chars().all(|c| c.is_ascii_digit() || c == '.') && i > 0 => &rest[i..],
        _ => p,
    }
}

pub fn route(d: &Arc<Daemon>, req: &mut Req, conn: &mut Conn) -> io::Result<Resp> {
    let path = unversion(&req.path).to_string();
    let s: Vec<&str> = path.split('/').filter(|x| !x.is_empty()).collect();
    let method = req.method.clone();
    let m = method.as_str();
    match (m, s.as_slice()) {
        ("GET" | "HEAD", ["_ping"]) => {
            let body = b"OK";
            respond(
                conn.as_mut(),
                200,
                "text/plain; charset=utf-8",
                body,
                m == "HEAD",
                true,
            )?;
            Ok(Sent)
        }
        ("GET", ["version"]) => Ok(Json(200, version())),
        ("GET", ["info"]) => Ok(Json(200, info(d))),
        ("GET", ["events"]) => {
            // shortcut: no events are generated; held open until the client leaves.
            stream_head(conn.as_mut(), 200, "application/json")?;
            let mut b = [0u8; 256];
            while matches!(conn.read(&mut b), Ok(1..)) {}
            Ok(Done)
        }
        ("GET", ["images", "json"]) => images_list(d),
        ("POST", ["images", "create"]) => images_create(d, req, conn),
        ("GET", ["images", rest @ .., "json"]) if !rest.is_empty() => {
            image_inspect(d, &rest.join("/"))
        }
        ("DELETE", ["images", ..]) => err(501, "image removal is not implemented yet"),
        ("POST", ["containers", "create"]) => create(d, req),
        ("GET", ["containers", "json"]) => containers_list(d, req),
        ("POST", ["containers", "prune"]) => {
            let mut gone = Vec::new();
            for c in d.list() {
                if lock(&c.st).status != "running" {
                    d.remove(&c);
                    gone.push(c.id.clone());
                }
            }
            Ok(Json(
                200,
                json!({"ContainersDeleted": gone, "SpaceReclaimed": 0}),
            ))
        }
        (_, ["exec", ..]) | ("POST", ["containers", _, "exec"]) => {
            err(501, "exec is not implemented yet")
        }
        (_, ["containers", id, rest @ ..]) => {
            let c = match d.find(id) {
                Ok(c) => c,
                Err(Find::None) => return no_container(id),
                Err(Find::Ambiguous) => {
                    return err(
                        400,
                        format!("Multiple IDs found with provided prefix: {id}"),
                    );
                }
            };
            container_op(d, &c, m, rest, req, conn)
        }
        _ => err(404, "page not found"),
    }
}

fn version() -> Value {
    json!({"Platform": {"Name": "winlinux"}, "Version": "0.1.0", "ApiVersion": API, "MinAPIVersion": "1.24",
        "GitCommit": "", "GoVersion": "", "Os": "linux", "Arch": "amd64", "KernelVersion": KERNEL, "BuildTime": "",
        "Components": [{"Name": "Engine", "Version": "0.1.0", "Details": {"ApiVersion": API, "MinAPIVersion": "1.24",
            "Os": "linux", "Arch": "amd64", "KernelVersion": KERNEL}}]})
}

fn mem_total() -> u64 {
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    // SAFETY: MEMORYSTATUSEX is plain data with dwLength set as the API requires.
    unsafe {
        let mut m: MEMORYSTATUSEX = std::mem::zeroed();
        m.dwLength = size_of::<MEMORYSTATUSEX>() as u32;
        if GlobalMemoryStatusEx(&mut m) != 0 {
            m.ullTotalPhys
        } else {
            0
        }
    }
}

fn info(d: &Daemon) -> Value {
    let cs = d.list();
    let running = cs
        .iter()
        .filter(|c| lock(&c.st).status == "running")
        .count();
    let images = engine_vfs::list_images(&d.store).map_or(0, |v| v.len());
    json!({"ID": "winlinux", "Containers": cs.len(), "ContainersRunning": running, "ContainersPaused": 0,
        "ContainersStopped": cs.len() - running, "Images": images, "Driver": "winlinux-overlay",
        "DriverStatus": [], "DockerRootDir": d.store.root.to_string_lossy(), "LoggingDriver": "json-file",
        "CgroupDriver": "cgroupfs", "CgroupVersion": "2", "Plugins": {"Volume": ["local"], "Network": ["host"], "Authorization": null, "Log": ["json-file"]},
        "MemoryLimit": false, "SwapLimit": false, "KernelVersion": KERNEL, "OperatingSystem": "winlinux",
        "OSType": "linux", "Architecture": "x86_64", "NCPU": std::thread::available_parallelism().map_or(1, |n| n.get()),
        "MemTotal": mem_total(), "Name": std::env::var("COMPUTERNAME").unwrap_or_else(|_| "winlinux".into()),
        "ServerVersion": "0.1.0", "SecurityOptions": [], "Swarm": {"LocalNodeState": "inactive"}, "Labels": [],
        "ExperimentalBuild": false, "IndexServerAddress": "https://index.docker.io/v1/"})
}

// ---------------------------------------------------------------- images

fn unix(t: &str) -> i64 {
    // "2026-04-16T23:53:26.8Z" -> unix seconds (days-from-civil inverse).
    let n = |a: usize, b: usize| t.get(a..b).and_then(|x| x.parse::<i64>().ok()).unwrap_or(0);
    let (y, mo, da) = (n(0, 4) - i64::from(n(5, 7) <= 2), n(5, 7), n(8, 10));
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if mo > 2 { mo - 3 } else { mo + 9 }) + 2) / 5 + da - 1;
    let days = era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468;
    days * 86400 + n(11, 13) * 3600 + n(14, 16) * 60 + n(17, 19)
}

fn image_summary(rec: &Value) -> Value {
    let created = rec["config"]["created"].as_str().unwrap_or("");
    json!({"Id": rec["manifest_digest"], "ParentId": "", "RepoTags": [rec["name"]], "RepoDigests": [],
        "Created": unix(created), "Size": 0, "SharedSize": -1, "VirtualSize": 0, "Labels": null, "Containers": -1})
}

fn images_list(d: &Daemon) -> io::Result<Resp> {
    let names = engine_vfs::list_images(&d.store).map_err(io::Error::other)?;
    let v: Vec<Value> = names
        .iter()
        .filter_map(|n| load_image(&d.store, n).ok())
        .map(|r| image_summary(&r))
        .collect();
    Ok(Json(200, Value::Array(v)))
}

fn image_inspect(d: &Daemon, name: &str) -> io::Result<Resp> {
    let Ok(rec) = load_image(&d.store, name) else {
        return err(404, format!("No such image: {name}"));
    };
    let cfg = &rec["config"];
    Ok(Json(
        200,
        json!({"Id": rec["manifest_digest"], "RepoTags": [rec["name"]], "RepoDigests": [], "Parent": "", "Comment": "",
            "Created": cfg["created"], "Container": "", "DockerVersion": "", "Author": "", "Config": cfg["config"],
            "Architecture": cfg["architecture"], "Os": cfg["os"], "Size": 0, "VirtualSize": 0,
            "GraphDriver": {"Name": "winlinux-overlay", "Data": null},
            "RootFS": {"Type": "layers", "Layers": cfg["rootfs"]["diff_ids"]}, "Metadata": {}}),
    ))
}

fn images_create(d: &Daemon, req: &Req, conn: &mut Conn) -> io::Result<Resp> {
    let from = req.query.get("fromImage").map_or("", |s| s.as_str());
    if from.is_empty() {
        return err(501, "image import is not implemented");
    }
    let tag = req.query.get("tag").map_or("", |s| s.as_str());
    let image = match tag {
        "" => from.to_string(),
        t if t.starts_with("sha256:") => format!("{from}@{t}"),
        t => format!("{from}:{t}"),
    };
    stream_head(conn.as_mut(), 200, "application/json")?;
    let mut line = |v: Value| writeln!(conn, "{v}");
    line(
        json!({"status": format!("Pulling from {}", from), "id": if tag.is_empty() { "latest" } else { tag }}),
    )?;
    let mut werr = None;
    let r = engine_vfs::registry::pull(&d.store, &image, &mut |m| {
        if let Err(e) = line(json!({"status": m})) {
            werr = Some(e);
        }
    });
    if let Some(e) = werr {
        return Err(e);
    }
    match r {
        Ok(rec) => {
            line(
                json!({"status": format!("Digest: {}", rec["manifest_digest"].as_str().unwrap_or(""))}),
            )?;
            line(json!({"status": format!("Status: Downloaded newer image for {image}")}))?;
        }
        Err(e) => line(json!({"errorDetail": {"message": e.to_string()}, "error": e.to_string()}))?,
    }
    Ok(Done)
}

// ------------------------------------------------------------ containers

fn create(d: &Arc<Daemon>, req: &Req) -> io::Result<Resp> {
    let Ok(Value::Object(mut b)) = serde_json::from_slice::<Value>(&req.body) else {
        return err(400, "invalid JSON body");
    };
    let image = b
        .get("Image")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if image.is_empty() {
        return err(400, "Config.Image must be specified");
    }
    let Ok(rec) = load_image(&d.store, &image) else {
        return err(404, format!("No such image: {image}"));
    };
    let icfg = &rec["config"]["config"];
    let src = b.clone();
    let given = |k: &str| src.get(k).filter(|v| !v.is_null()).cloned();
    // Docker: an Entrypoint override without a Cmd drops the image's Cmd.
    let ep_given = given("Entrypoint").map(|v| strs(&v));
    let cmd_given = given("Cmd").map(|v| strs(&v)).filter(|c| !c.is_empty());
    let mut ep = ep_given
        .clone()
        .unwrap_or_else(|| strs(&icfg["Entrypoint"]));
    if ep == [""] {
        ep.clear();
    }
    let cmd = cmd_given.unwrap_or_else(|| {
        if ep_given.is_some() {
            vec![]
        } else {
            strs(&icfg["Cmd"])
        }
    });
    if ep.is_empty() && cmd.is_empty() {
        return err(400, "No command specified");
    }
    let mut env = strs(&icfg["Env"]);
    for e in given("Env").map(|v| strs(&v)).unwrap_or_default() {
        let k = e.split('=').next().unwrap_or("");
        env.retain(|x| x.split('=').next() != Some(k));
        env.push(e);
    }
    let pick = |k: &str| {
        given(k)
            .filter(|v| v.as_str() != Some(""))
            .unwrap_or_else(|| icfg[k].clone())
    };
    b.insert("Entrypoint".into(), json!(ep));
    b.insert("Cmd".into(), json!(cmd));
    b.insert("Env".into(), json!(env));
    b.insert(
        "WorkingDir".into(),
        json!(pick("WorkingDir").as_str().unwrap_or("")),
    );
    b.insert("User".into(), json!(pick("User").as_str().unwrap_or("")));
    b.entry("Labels").or_insert(json!({}));
    b.entry("HostConfig").or_insert(json!({}));
    let c = match d.create(
        req.query.get("name").map(|s| s.as_str()),
        &image,
        rec["manifest_digest"].as_str().unwrap_or(""),
        Value::Object(b),
    ) {
        Ok(c) => c,
        Err((s, m)) => return err(s, m),
    };
    Ok(Json(201, json!({"Id": c.id, "Warnings": []})))
}

fn status_line(st: &St) -> String {
    match st.status {
        "running" => format!("Up {}", st.started),
        "created" => "Created".into(),
        _ => format!("Exited ({}) {}", st.code, st.finished),
    }
}

fn containers_list(d: &Daemon, req: &Req) -> io::Result<Resp> {
    let all = req.flag("all");
    let v: Vec<Value> = d
        .list()
        .iter()
        .filter_map(|c| {
            let st = lock(&c.st);
            (all || st.status == "running").then(|| {
                let argv = [strs(&c.cfg["Entrypoint"]), strs(&c.cfg["Cmd"])].concat();
                json!({"Id": c.id, "Names": [format!("/{}", c.name)], "Image": c.image, "ImageID": c.image_id,
                    "Command": argv.join(" "), "Created": unix(&c.created), "Ports": [], "Labels": c.cfg["Labels"],
                    "State": st.status, "Status": status_line(&st), "HostConfig": {"NetworkMode": "host"},
                    "NetworkSettings": {"Networks": {}}, "Mounts": []})
            })
        })
        .collect();
    Ok(Json(200, Value::Array(v)))
}

fn inspect(c: &Container) -> Value {
    let st = lock(&c.st);
    let argv = [strs(&c.cfg["Entrypoint"]), strs(&c.cfg["Cmd"])].concat();
    let mut cfg = c.cfg.clone();
    let hc = cfg
        .as_object_mut()
        .and_then(|o| o.remove("HostConfig"))
        .unwrap_or(Value::Null);
    let mut hc = if hc.is_object() { hc } else { json!({}) };
    hc["NetworkMode"] = json!("host");
    hc["AutoRemove"] = json!(hc["AutoRemove"].as_bool().unwrap_or(false));
    cfg["Hostname"] = json!(c.cid());
    cfg["Image"] = json!(c.image);
    json!({"Id": c.id, "Created": c.created, "Path": argv.first(), "Args": argv.get(1..).unwrap_or(&[]),
        "State": {"Status": st.status, "Running": st.status == "running", "Paused": false, "Restarting": false,
            "OOMKilled": false, "Dead": false, "Pid": st.pid, "ExitCode": st.code, "Error": "",
            "StartedAt": st.started, "FinishedAt": st.finished},
        "Image": c.image_id, "ResolvConfPath": "", "HostnamePath": "", "HostsPath": "",
        "LogPath": c.dir.join(format!("{}-json.log", c.id)).to_string_lossy(), "Name": format!("/{}", c.name),
        "RestartCount": 0, "Driver": "winlinux-overlay", "Platform": "linux", "MountLabel": "", "ProcessLabel": "",
        "AppArmorProfile": "", "ExecIDs": null, "HostConfig": hc, "Config": cfg, "Mounts": [],
        "NetworkSettings": {"Bridge": "", "Ports": {}, "Networks": {}, "IPAddress": "", "MacAddress": ""}})
}

fn container_op(
    d: &Arc<Daemon>,
    c: &Arc<Container>,
    m: &str,
    rest: &[&str],
    req: &mut Req,
    conn: &mut Conn,
) -> io::Result<Resp> {
    let not_running = || err(409, format!("Container {} is not running", c.id));
    match (m, rest) {
        ("GET", ["json"]) => Ok(Json(200, inspect(c))),
        ("POST", ["start"]) => match c.start(d) {
            Ok(true) => Ok(Empty(204)),
            Ok(false) => Ok(Empty(304)),
            Err(e) => err(500, e),
        },
        ("POST", ["wait"]) => {
            let cond = req.query.get("condition").map_or("", |s| s.as_str());
            // moby flushes the headers first so the client knows the wait is armed.
            stream_head(conn.as_mut(), 200, "application/json")?;
            conn.flush()?;
            let code = c.wait(cond);
            conn.write_all(
                json!({"StatusCode": code, "Error": null})
                    .to_string()
                    .as_bytes(),
            )?;
            Ok(Done)
        }
        ("POST", ["kill"]) => {
            let sig = req.query.get("signal").map_or(Some(9), |s| parse_signal(s));
            let Some(sig) = sig else {
                return err(400, "invalid signal");
            };
            match c.signal(sig) {
                Ok(()) => Ok(Empty(204)),
                Err(e) if e == "not running" => not_running(),
                Err(e) => err(500, e),
            }
        }
        ("POST", ["stop"]) => Ok(stop(c, req)),
        ("POST", ["restart"]) => {
            if lock(&c.st).status == "running" {
                stop(c, req);
            }
            match c.start(d) {
                Ok(_) => Ok(Empty(204)),
                Err(e) => err(500, e),
            }
        }
        ("POST", ["resize"]) => Ok(Empty(200)), // shortcut: no pty yet, nothing to resize
        ("DELETE", []) => {
            if lock(&c.st).status == "running" {
                if !req.flag("force") {
                    return err(
                        409,
                        format!(
                            "You cannot remove a running container {}. Stop the container before attempting removal or force remove",
                            c.id
                        ),
                    );
                }
                let _ = c.signal(9);
                c.wait_stopped(Duration::from_secs(30));
            }
            d.remove(c);
            Ok(Empty(204))
        }
        ("GET", ["logs"]) => logs(c, req, conn),
        ("POST", ["attach"]) => attach(c, req, conn),
        _ => err(404, "page not found"),
    }
}

fn stop(c: &Container, req: &Req) -> Resp {
    if lock(&c.st).status != "running" {
        return Empty(304);
    }
    let t = req
        .query
        .get("t")
        .and_then(|t| t.parse::<u64>().ok())
        .unwrap_or(10);
    let sig = req
        .query
        .get("signal")
        .and_then(|s| parse_signal(s))
        .unwrap_or(15);
    // shortcut: the configured StopSignal is not read from the image; SIGTERM unless given.
    let _ = c.signal(sig);
    if !c.wait_stopped(Duration::from_secs(t)) {
        let _ = c.signal(9);
        c.wait_stopped(Duration::from_secs(30));
    }
    Empty(204)
}

/// Docker's multiplexed stream frame (raw bytes for a tty).
fn frame(tty: bool, stream: u8, data: &[u8]) -> Vec<u8> {
    if tty {
        return data.to_vec();
    }
    let mut f = vec![stream, 0, 0, 0];
    f.extend_from_slice(&(data.len() as u32).to_be_bytes());
    f.extend_from_slice(data);
    f
}

/// One chunk as stream frames, one per line with `timestamps`.
fn pieces(tty: bool, ch: &Chunk, ts: bool, out: &mut Vec<u8>) {
    if !ts {
        out.extend(frame(tty, ch.0, &ch.1));
        return;
    }
    for l in ch.1.split_inclusive(|b| *b == b'\n') {
        let mut line = format!("{} ", ch.2).into_bytes();
        line.extend_from_slice(l);
        out.extend(frame(tty, ch.0, &line));
    }
}

fn logs(c: &Container, req: &Req, conn: &mut Conn) -> io::Result<Resp> {
    let (so, se) = (req.flag("stdout"), req.flag("stderr"));
    if !so && !se {
        return err(400, "you must choose at least one stream");
    }
    let (ts, tty) = (req.flag("timestamps"), c.tty());
    let follow = req.flag("follow");
    let (mut old, rx) = c.subscribe(true, follow);
    old.retain(|ch| if ch.0 == 1 { so } else { se });
    if let Some(n) = req.query.get("tail").and_then(|t| t.parse::<usize>().ok()) {
        let lines: usize = old
            .iter()
            .map(|c| c.1.split_inclusive(|b| *b == b'\n').count())
            .sum();
        // shortcut: tail counts log chunks' lines only approximately for partial lines.
        let mut skip = lines.saturating_sub(n);
        for ch in old.iter_mut() {
            let mut keep = Vec::new();
            for l in ch.1.split_inclusive(|b| *b == b'\n') {
                if skip > 0 {
                    skip -= 1;
                } else {
                    keep.extend_from_slice(l);
                }
            }
            ch.1 = keep;
        }
    }
    stream_head(conn.as_mut(), 200, "application/vnd.docker.raw-stream")?;
    let mut buf = Vec::new();
    for ch in old.iter().filter(|c| !c.1.is_empty()) {
        pieces(tty, ch, ts, &mut buf);
    }
    conn.write_all(&buf)?;
    if let Some(rx) = rx {
        for ch in rx {
            if (ch.0 == 1 && !so) || (ch.0 == 2 && !se) {
                continue;
            }
            buf.clear();
            pieces(tty, &ch, ts, &mut buf);
            conn.write_all(&buf)?;
        }
    }
    conn.finish();
    Ok(Done)
}

fn attach(c: &Arc<Container>, req: &mut Req, conn: &mut Conn) -> io::Result<Resp> {
    let (sin, so, se) = (req.flag("stdin"), req.flag("stdout"), req.flag("stderr"));
    let tty = c.tty();
    let upgrade = req.header("upgrade").eq_ignore_ascii_case("tcp");
    let (old, rx) = c.subscribe(req.flag("logs"), req.flag("stream"));
    if upgrade {
        conn.write_all(UPGRADE.as_bytes())?;
    } else {
        stream_head(conn.as_mut(), 200, "application/vnd.docker.raw-stream")?;
    }
    if sin {
        let mut rd = conn.dup()?;
        let (c, pre) = (c.clone(), std::mem::take(&mut req.pre));
        std::thread::spawn(move || {
            if !pre.is_empty() {
                c.write_stdin(&pre);
            }
            let mut b = vec![0u8; 8192];
            // EOF (client half-close) closes the container's stdin.
            while let Ok(n @ 1..) = rd.read(&mut b) {
                c.write_stdin(&b[..n]);
            }
            c.close_stdin();
        });
    }
    let mut buf = Vec::new();
    for ch in old.iter().filter(|ch| if ch.0 == 1 { so } else { se }) {
        pieces(tty, ch, false, &mut buf);
    }
    conn.write_all(&buf)?;
    if let Some(rx) = rx {
        for ch in rx {
            if (ch.0 == 1 && !so) || (ch.0 == 2 && !se) {
                continue;
            }
            buf.clear();
            pieces(tty, &ch, false, &mut buf);
            if conn.write_all(&buf).is_err() {
                break;
            }
        }
    }
    conn.finish();
    Ok(Done)
}
