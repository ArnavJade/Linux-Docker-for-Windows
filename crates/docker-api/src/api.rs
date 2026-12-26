//! Docker Engine API routes (v1.24 .. v1.45 shapes).
use crate::http::*;
use crate::images::{self, find_image, has_label};
use crate::logfile::{Limits, Past, Window};
use crate::state::*;
use crate::{build, buildkit, events, exec, extra, netvol};
use engine_syscalls::seccomp_profile::security_opts;
use engine_vfs::creds::Auth;
use engine_vfs::registry::on_platform;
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

pub type Conn = Box<dyn Duplex>;

const API: &str = "1.45";
const KERNEL: &str = "6.6.0-winlinux";

pub fn err(code: u16, m: impl Into<String>) -> io::Result<Resp> {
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
        ("POST", ["auth"]) => auth(req),
        ("GET", ["version"]) => Ok(Json(200, version())),
        ("GET", ["info"]) => Ok(Json(200, info(d))),
        ("GET", ["system", "df"]) => Ok(Json(200, df(d))),
        ("GET", ["events"]) => events::stream(d, req, conn),
        ("GET", ["images", "json"]) => images::list(d, req),
        ("POST", ["images", "create"]) => images_create(d, req, conn),
        ("POST", ["images", "load"]) => images::load(d, req, conn),
        ("POST", ["images", "prune"]) => images::prune(d, req),
        ("GET", ["images", "get"]) => images::save(d, &req.all("names"), conn),
        ("GET", ["images", rest @ .., "get"]) if !rest.is_empty() => {
            images::save(d, &[&rest.join("/")], conn)
        }
        ("POST", ["build"]) => build::build(d, req, conn),
        ("POST", ["session"]) => buildkit::session(req, conn),
        ("POST", ["grpc"]) => buildkit::grpc(d, req, conn),
        ("POST", ["build", "prune"]) => build::prune(d),
        ("POST", ["commit"]) => build::commit(d, req),
        ("GET", ["images", rest @ .., "json"]) if !rest.is_empty() => {
            images::inspect(d, &rest.join("/"))
        }
        ("GET", ["images", rest @ .., "history"]) if !rest.is_empty() => {
            images::history(d, &rest.join("/"))
        }
        ("POST", ["images", rest @ .., "push"]) if !rest.is_empty() => {
            images::push(d, &rest.join("/"), req, conn)
        }
        ("POST", ["images", rest @ .., "tag"]) if !rest.is_empty() => {
            images::tag(d, &rest.join("/"), req)
        }
        ("DELETE", ["images", rest @ ..]) if !rest.is_empty() => {
            images::delete(d, &rest.join("/"), req)
        }
        ("GET", ["networks"]) => netvol::net_list(d, req),
        ("POST", ["networks", "create"]) => netvol::net_create(d, req),
        ("POST", ["networks", "prune"]) => netvol::net_prune(d),
        ("GET", ["networks", id]) => netvol::net_inspect(d, id, req),
        ("DELETE", ["networks", id]) => netvol::net_delete(d, id),
        ("POST", ["networks", id, "connect"]) => netvol::net_attach(d, id, true, req),
        ("POST", ["networks", id, "disconnect"]) => netvol::net_attach(d, id, false, req),
        ("GET", ["volumes"]) => netvol::vol_list(d, req),
        ("POST", ["volumes", "create"]) => netvol::vol_create(d, req),
        ("POST", ["volumes", "prune"]) => netvol::vol_prune(d, req),
        ("GET", ["volumes", n]) => netvol::vol_inspect(d, n),
        ("DELETE", ["volumes", n]) => netvol::vol_delete(d, n, req.flag("force")),
        ("POST", ["exec", id, "start"]) => exec::start(d, id, req, conn),
        ("POST", ["exec", id, "resize"]) => exec::resize(d, id, req),
        ("GET", ["exec", id, "json"]) => exec::inspect(d, id),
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
        (_, ["containers", id, rest @ ..]) => {
            let c = match d.find(id) {
                Ok(c) => c,
                // buildx asks for this one before it pulls BuildKit and starts it
                Err(Find::None) if id.starts_with("buildx_buildkit_") => {
                    return err(
                        400,
                        "winlinux builds with docker's classic builder only: set DOCKER_BUILDKIT=0",
                    );
                }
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

pub fn mem_total() -> u64 {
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
    let count = |f: &dyn Fn(&St) -> bool| cs.iter().filter(|c| f(&lock(&c.st))).count();
    let (running, paused) = (
        count(&|s| s.status == "running"),
        count(&|s| s.status == "running" && s.paused),
    );
    let images = engine_vfs::image_records(&d.store).map_or(0, |v| v.len());
    json!({"ID": "winlinux", "Containers": cs.len(), "ContainersRunning": running - paused, "ContainersPaused": paused,
        "ContainersStopped": cs.len() - running, "Images": images, "Driver": "winlinux-overlay",
        "DriverStatus": [], "DockerRootDir": d.store.root.to_string_lossy(), "LoggingDriver": "json-file",
        "CgroupDriver": "cgroupfs", "CgroupVersion": "2", "Plugins": {"Volume": ["local"], "Network": ["bridge", "host", "null"], "Authorization": null, "Log": ["json-file"]},
        "MemoryLimit": true, "SwapLimit": false, "KernelVersion": KERNEL, "OperatingSystem": "winlinux",
        "OSType": "linux", "Architecture": "x86_64", "NCPU": std::thread::available_parallelism().map_or(1, |n| n.get()),
        "MemTotal": mem_total(), "Name": std::env::var("COMPUTERNAME").unwrap_or_else(|_| "winlinux".into()),
        "ServerVersion": "0.1.0", "SecurityOptions": [], "Swarm": {"LocalNodeState": "inactive"}, "Labels": [],
        "DefaultRuntime": "runc", "Runtimes": {"runc": {"path": "runc"}}, "SystemTime": now(),
        "ExperimentalBuild": false, "IndexServerAddress": "https://index.docker.io/v1/"})
}

/// `docker system df`.
fn df(d: &Daemon) -> Value {
    let recs = engine_vfs::image_records(&d.store).unwrap_or_default();
    let mut seen = Vec::new();
    let mut imgs = Vec::new();
    for r in &recs {
        if seen.contains(&r["manifest_digest"]) {
            continue;
        }
        seen.push(r["manifest_digest"].clone());
        let tags: Vec<String> = recs
            .iter()
            .filter(|o| o["manifest_digest"] == r["manifest_digest"])
            .filter_map(|o| o["name"].as_str().map(String::from))
            .collect();
        let mut v = images::summary(d, r, &tags);
        v["Containers"] = json!(
            d.list()
                .iter()
                .filter(|c| c.image_id == images::rec_id(r))
                .count()
        );
        imgs.push(v);
    }
    let total: u64 = imgs.iter().filter_map(|i| i["Size"].as_u64()).sum();
    let cs: Vec<Value> = d
        .list()
        .iter()
        .map(|c| container_summary(d, c, &lock(&c.st)))
        .collect();
    let vols: Vec<Value> = netvol::vol_list(d, &Req::empty())
        .ok()
        .and_then(|r| {
            if let Json(_, v) = r {
                Some(v["Volumes"].clone())
            } else {
                None
            }
        })
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default()
        .into_iter()
        .map(|mut v| {
            v["UsageData"] = json!({"Size": 0, "RefCount": 0});
            v
        })
        .collect();
    json!({"LayersSize": total, "Images": imgs, "Containers": cs, "Volumes": vols, "BuildCache": []})
}

// ---------------------------------------------------------------- images

pub fn unix(t: &str) -> i64 {
    // "2026-04-16T23:53:26.8Z" -> unix seconds (days-from-civil inverse).
    let n = |a: usize, b: usize| t.get(a..b).and_then(|x| x.parse::<i64>().ok()).unwrap_or(0);
    let (y, mo, da) = (n(0, 4) - i64::from(n(5, 7) <= 2), n(5, 7), n(8, 10));
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if mo > 2 { mo - 3 } else { mo + 9 }) + 2) / 5 + da - 1;
    let days = era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468;
    days * 86400 + n(11, 13) * 3600 + n(14, 16) * 60 + n(17, 19)
}

/// `docker login`: the CLI stores the credentials itself, we only try them.
fn auth(req: &Req) -> io::Result<Resp> {
    let Ok(b) = serde_json::from_slice::<Value>(&req.body) else {
        return err(400, "invalid JSON body");
    };
    let server = b["serveraddress"].as_str().unwrap_or("");
    match engine_vfs::registry::check_login(server, Auth::from_json(&b)) {
        Ok(()) => Ok(Json(
            200,
            json!({"Status": "Login Succeeded", "IdentityToken": ""}),
        )),
        Err(e) => err(401, e.to_string()),
    }
}

fn images_create(d: &Daemon, req: &Req, conn: &mut Conn) -> io::Result<Resp> {
    let from = req.query.get("fromImage").map_or("", |s| s.as_str());
    if from.is_empty() {
        return build::import(d, req, conn);
    }
    let tag = req.query.get("tag").map_or("", |s| s.as_str());
    let image = match tag {
        "" => from.to_string(),
        t if t.starts_with("sha256:") => format!("{from}@{t}"),
        t => format!("{from}:{t}"),
    };
    let image = match on_platform(&image, req.query.get("platform").map(|s| s.as_str())) {
        Ok(i) => i,
        Err(e) => return err(400, e),
    };
    stream_head(conn.as_mut(), 200, "application/json")?;
    let mut line = |v: Value| writeln!(conn, "{v}");
    line(
        json!({"status": format!("Pulling from {}", from), "id": if tag.is_empty() { "latest" } else { tag }}),
    )?;
    let mut werr = None;
    let auth = req.headers.get("x-registry-auth");
    let auth = auth.map_or(Auth::Anonymous, |h| Auth::from_header(h));
    let r = engine_vfs::registry::pull(&d.store, &image, |_| auth, &mut |m| {
        if let Err(e) = line(json!({"status": m})) {
            werr = Some(e);
        }
    });
    if let Some(e) = werr {
        return Err(e);
    }
    match r {
        Ok(rec) => {
            let name = rec["name"].as_str().unwrap_or(&image).to_string();
            d.event("image", "pull", &name, json!({"name": name}));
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
    let name = req
        .query
        .get("name")
        .map(|s| s.as_str())
        .filter(|n| !n.is_empty());
    if let Some(n) = name
        .map(|n| n.trim_start_matches('/'))
        .filter(|n| !extra::valid_name(n))
    {
        return err(
            400,
            format!("Invalid container name ({n}), only [a-zA-Z0-9][a-zA-Z0-9_.-] are allowed"),
        );
    }
    let image = match on_platform(&image, req.query.get("platform").map(|s| s.as_str())) {
        Ok(i) => i,
        Err(e) => return err(400, e),
    };
    let Some(rec) = find_image(d, &image) else {
        return err(404, format!("No such image: {image}"));
    };
    let icfg = &rec["config"]["config"];
    let src = b.clone();
    let given = |k: &str| src.get(k).filter(|v| !v.is_null()).cloned();
    // Docker: an Entrypoint override without a Cmd drops the image's Cmd.
    let ep_given = given("Entrypoint").map(|v| match v {
        Value::String(s) => vec![s],
        v => strs(&v),
    });
    let cmd_given = given("Cmd")
        .map(|v| match v {
            Value::String(s) => vec![s],
            v => strs(&v),
        })
        .filter(|c| !c.is_empty());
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
    let merge = |k: &str| {
        let mut m = icfg[k].as_object().cloned().unwrap_or_default();
        m.extend(
            given(k)
                .and_then(|v| v.as_object().cloned())
                .unwrap_or_default(),
        );
        Value::Object(m)
    };
    b.insert("Entrypoint".into(), json!(ep));
    b.insert("Cmd".into(), json!(cmd));
    b.insert("Env".into(), json!(env));
    b.insert(
        "WorkingDir".into(),
        json!(pick("WorkingDir").as_str().unwrap_or("")),
    );
    b.insert("User".into(), json!(pick("User").as_str().unwrap_or("")));
    b.insert("Labels".into(), merge("Labels"));
    b.insert("ExposedPorts".into(), merge("ExposedPorts"));
    b.insert("Volumes".into(), merge("Volumes"));
    for k in ["StopSignal", "Healthcheck"] {
        if given(k).is_none() && !icfg[k].is_null() {
            b.insert(k.into(), icfg[k].clone());
        }
    }
    b.insert("_ImageName".into(), rec["name"].clone());
    // The container keeps its image when the name moves to another one.
    let pin = engine_vfs::pin_image(&d.store, &rec)?;
    b.insert("_ImageRef".into(), json!(pin));
    b.entry("HostConfig").or_insert(json!({}));
    let opts = strs(&b["HostConfig"]["SecurityOpt"]);
    if let Err(e) = security_opts(opts.iter().map(String::as_str)) {
        return err(400, e);
    }
    if let Err(e) = Limits::parse(&b["HostConfig"]["LogConfig"]) {
        return err(400, e);
    }
    if b["HostConfig"]["ShmSize"].as_i64().is_some_and(|n| n < 0) {
        return err(400, "SHM size can not be less than 0");
    }
    let c = match d.create(
        name,
        &image,
        rec["manifest_digest"].as_str().unwrap_or(""),
        Value::Object(b),
    ) {
        Ok(c) => c,
        Err((s, m)) => return err(s, m),
    };
    // Named volumes are created now (like docker) and the networks joined.
    let r = d
        .mount_specs(&c.cfg, &c.id, true)
        .map(|_| ())
        .map_err(|e| (400, e))
        .and_then(|_| d.join_create_networks(&c));
    if let Err((s, m)) = r {
        d.remove(&c);
        return err(s, m);
    }
    d.cevent(&c, "create", json!({}));
    Ok(Json(201, json!({"Id": c.id, "Warnings": []})))
}

/// Seconds as docker's "Up 5 minutes" style duration.
fn human(secs: i64) -> String {
    let (m, h, dd) = (secs / 60, secs / 3600, secs / 86400);
    match secs {
        i64::MIN..=0 => "Less than a second".into(),
        1..=59 => format!("{secs} seconds"),
        60..=119 => "About a minute".into(),
        _ if m < 60 => format!("{m} minutes"),
        _ if h < 2 => "About an hour".into(),
        _ if h < 48 => format!("{h} hours"),
        _ if dd < 14 => format!("{dd} days"),
        _ if dd < 60 => format!("{} weeks", dd / 7),
        _ if dd < 730 => format!("{} months", dd / 30),
        _ => format!("{} years", dd / 365),
    }
}

fn now_unix() -> i64 {
    unix(&now())
}

fn status_line(st: &St) -> String {
    let health = match st.health["Status"].as_str() {
        Some("starting") => " (health: starting)",
        Some("healthy") => " (healthy)",
        Some("unhealthy") => " (unhealthy)",
        _ => "",
    };
    match st.state_name() {
        "running" => format!("Up {}{health}", human(now_unix() - unix(&st.started))),
        "paused" => format!("Up {} (Paused)", human(now_unix() - unix(&st.started))),
        "created" => "Created".into(),
        "restarting" => format!(
            "Restarting ({}) {} ago",
            st.code,
            human(now_unix() - unix(&st.finished))
        ),
        _ => format!(
            "Exited ({}) {} ago",
            st.code,
            human(now_unix() - unix(&st.finished))
        ),
    }
}

/// (inspect `Ports` map, `ps` port list) from ExposedPorts and the running container's
/// published ports.
fn ports(cfg: &Value, bound: &Value) -> (Value, Value) {
    let mut map = serde_json::Map::new();
    let mut list = Vec::new();
    for k in cfg["ExposedPorts"]
        .as_object()
        .into_iter()
        .flat_map(|o| o.keys())
    {
        map.entry(k.clone()).or_insert(Value::Null);
    }
    for (k, v) in bound.as_object().into_iter().flatten() {
        map.insert(k.clone(), v.clone());
    }
    for (k, v) in &map {
        let (p, t) = k.split_once('/').unwrap_or((k, "tcp"));
        let private: u64 = p.parse().unwrap_or(0);
        match v.as_array().filter(|a| !a.is_empty()) {
            Some(a) => list.extend(a.iter().map(|x| {
                json!({"IP": x["HostIp"].as_str().unwrap_or("0.0.0.0"), "PrivatePort": private,
                    "PublicPort": x["HostPort"].as_str().and_then(|p| p.parse::<u64>().ok()).unwrap_or(0), "Type": t})
            })),
            None => list.push(json!({"PrivatePort": private, "Type": t})),
        }
    }
    (Value::Object(map), Value::Array(list))
}

fn container_summary(d: &Daemon, c: &Container, st: &St) -> Value {
    let argv = [strs(&c.cfg["Entrypoint"]), strs(&c.cfg["Cmd"])].concat();
    let mode = c.cfg["HostConfig"]["NetworkMode"]
        .as_str()
        .filter(|m| !m.is_empty())
        .unwrap_or("default");
    let mounts: Vec<Value> = d
        .mount_specs(&c.cfg, &c.id, false)
        .unwrap_or_default()
        .iter()
        .map(|m| m.json())
        .collect();
    json!({"Id": c.id, "Names": [format!("/{}", c.name())], "Image": c.image, "ImageID": c.image_id,
        "Command": argv.join(" "), "Created": unix(&c.created), "Ports": ports(&c.cfg, &st.ports).1, "Labels": c.cfg["Labels"],
        "State": st.state_name(), "Status": status_line(st), "HostConfig": {"NetworkMode": mode},
        "NetworkSettings": {"Networks": st.nets}, "Mounts": mounts, "SizeRw": 0, "SizeRootFs": 0})
}

fn container_matches(
    d: &Daemon,
    c: &Container,
    st: &St,
    f: &std::collections::HashMap<String, Vec<String>>,
) -> bool {
    let name = c.name();
    let anc = |v: &str| {
        let n = engine_vfs::registry::ImageRef::parse(v).name();
        c.image_id
            .strip_prefix("sha256:")
            .is_some_and(|h| h.starts_with(v.strip_prefix("sha256:").unwrap_or(v)))
            || [c.cfg["_ImageName"].as_str().unwrap_or(""), &c.image]
                .iter()
                .any(|i| *i == v || engine_vfs::registry::ImageRef::parse(i).name() == n)
    };
    let rel = |v: &str| d.find(v).ok().map(|o| o.created.clone());
    f.iter().all(|(k, vs)| {
        let any = |g: &dyn Fn(&str) -> bool| vs.iter().any(|v| g(v));
        match k.as_str() {
            "label" => vs.iter().all(|l| has_label(&c.cfg["Labels"], l)),
            "name" => any(&|v| {
                name.contains(
                    v.trim_start_matches('/')
                        .trim_start_matches('^')
                        .trim_end_matches('$'),
                )
            }),
            "id" => any(&|v| c.id.starts_with(v)),
            "status" => any(&|v| st.state_name() == v),
            "ancestor" => any(&anc),
            "network" => any(&|v| {
                st.nets.as_object().is_some_and(|o| {
                    o.iter().any(|(n, e)| {
                        n == v || e["NetworkID"].as_str().is_some_and(|i| i.starts_with(v))
                    })
                })
            }),
            "exited" => st.status == "exited" && any(&|v| v.parse::<i64>().ok() == Some(st.code)),
            "health" => any(&|v| st.health["Status"].as_str().unwrap_or("none") == v),
            "volume" => any(&|v| {
                d.mount_specs(&c.cfg, &c.id, false)
                    .unwrap_or_default()
                    .iter()
                    .any(|m| m.name == v || m.target == v || m.source == v)
            }),
            "before" => any(&|v| rel(v).is_some_and(|t| c.created < t)),
            "since" => any(&|v| rel(v).is_some_and(|t| c.created > t)),
            "publish" | "expose" => true,
            _ => true,
        }
    })
}

fn containers_list(d: &Daemon, req: &Req) -> io::Result<Resp> {
    let f = req.filters();
    let limit = req
        .query
        .get("limit")
        .and_then(|l| l.parse::<usize>().ok())
        .filter(|l| *l > 0);
    let all = req.flag("all") || limit.is_some() || f.contains_key("status");
    let v: Vec<Value> = d
        .list()
        .iter()
        .filter_map(|c| {
            let st = lock(&c.st);
            (all || st.status == "running")
                .then_some(&*st)
                .filter(|st| container_matches(d, c, st, &f))
                .map(|st| container_summary(d, c, st))
        })
        .take(limit.unwrap_or(usize::MAX))
        .collect();
    Ok(Json(200, Value::Array(v)))
}

fn inspect(d: &Daemon, c: &Container) -> Value {
    let st = lock(&c.st);
    let argv = [strs(&c.cfg["Entrypoint"]), strs(&c.cfg["Cmd"])].concat();
    let mut cfg = c.cfg.clone();
    let hc = cfg
        .as_object_mut()
        .and_then(|o| o.remove("HostConfig"))
        .unwrap_or(Value::Null);
    if let Some(o) = cfg.as_object_mut() {
        o.retain(|k, _| !k.starts_with('_') && k != "NetworkingConfig");
    }
    let mut hc = if hc.is_object() { hc } else { json!({}) };
    if hc["NetworkMode"].as_str().is_none_or(str::is_empty) {
        hc["NetworkMode"] = json!("default");
    }
    hc["AutoRemove"] = json!(hc["AutoRemove"].as_bool().unwrap_or(false));
    // the default daemon value; only a size the user gave is a limit here
    let shm = hc["ShmSize"].as_u64().filter(|n| *n > 0);
    hc["ShmSize"] = json!(shm.unwrap_or(64 << 20));
    hc["RestartPolicy"] = st.policy.clone();
    if !matches!(hc["LogConfig"]["Type"].as_str(), Some("json-file")) {
        hc["LogConfig"] = json!({"Type": "json-file", "Config": hc["LogConfig"]["Config"]});
    }
    if !hc["LogConfig"]["Config"].is_object() {
        hc["LogConfig"]["Config"] = json!({});
    }
    if cfg["Hostname"].as_str().is_none_or(str::is_empty) {
        cfg["Hostname"] = json!(c.cid());
    }
    cfg["Image"] = json!(c.image);
    let first = st.nets["bridge"]
        .as_object()
        .map(|_| &st.nets["bridge"])
        .or_else(|| st.nets.as_object().and_then(|o| o.values().next()))
        .cloned()
        .unwrap_or(Value::Null);
    let mounts: Vec<Value> = d
        .mount_specs(&c.cfg, &c.id, false)
        .unwrap_or_default()
        .iter()
        .map(|m| m.json())
        .collect();
    let execs: Vec<String> = lock(&d.execs)
        .values()
        .filter(|e| e.cid == c.id)
        .map(|e| e.id.clone())
        .collect();
    let mut state = json!({"Status": st.state_name(), "Running": st.status == "running", "Paused": st.paused,
        "Restarting": st.restarting, "OOMKilled": st.oom_killed, "Dead": false, "Pid": st.pid, "ExitCode": st.code, "Error": "",
        "StartedAt": st.started, "FinishedAt": st.finished});
    if !st.health.is_null() {
        state["Health"] = st.health.clone();
    }
    json!({"Id": c.id, "Created": c.created, "Path": argv.first(), "Args": argv.get(1..).unwrap_or(&[]),
        "State": state, "Image": c.image_id, "ResolvConfPath": "", "HostnamePath": "", "HostsPath": "",
        "LogPath": c.dir.join(format!("{}-json.log", c.id)).to_string_lossy(), "Name": format!("/{}", c.name()),
        "RestartCount": st.restarts, "Driver": "winlinux-overlay", "Platform": "linux", "MountLabel": "", "ProcessLabel": "",
        "AppArmorProfile": "", "ExecIDs": if execs.is_empty() { Value::Null } else { json!(execs) },
        "HostConfig": hc, "Config": cfg, "Mounts": mounts,
        "NetworkSettings": {"Bridge": "", "SandboxID": "", "Ports": ports(&c.cfg, &st.ports).0, "Networks": st.nets,
            "IPAddress": first["IPAddress"].as_str().unwrap_or(""), "Gateway": first["Gateway"].as_str().unwrap_or(""),
            "IPPrefixLen": first["IPPrefixLen"].as_u64().unwrap_or(0), "MacAddress": first["MacAddress"].as_str().unwrap_or("")}})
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
        ("GET", ["json"]) => Ok(Json(200, inspect(d, c))),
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
                Ok(()) => {
                    extra::thaw_for(d, c, sig);
                    d.cevent(c, "kill", json!({"signal": sig.to_string()}));
                    Ok(Empty(204))
                }
                Err(e) if e == "not running" => not_running(),
                Err(e) => err(500, e),
            }
        }
        ("POST", ["stop"]) => Ok(stop(d, c, req)),
        ("POST", ["restart"]) => {
            if lock(&c.st).status == "running" {
                stop(d, c, req);
            }
            match c.start(d) {
                Ok(_) => {
                    d.cevent(c, "restart", json!({}));
                    Ok(Empty(204))
                }
                Err(e) => err(500, e),
            }
        }
        ("POST", ["resize"]) => {
            let n = |k: &str| req.query.get(k).and_then(|v| v.parse::<u16>().ok());
            let (Some(rows), Some(cols)) = (n("h"), n("w")) else {
                return err(400, "invalid resize dimensions");
            };
            if lock(&c.st).status != "running" {
                return err(
                    409,
                    format!(
                        "cannot resize a stopped container: Container {} is not running",
                        c.id
                    ),
                );
            }
            if c.tty() {
                c.resize(rows, cols);
            }
            Ok(Empty(200))
        }
        ("POST", ["exec"]) => exec::create(d, c, req),
        ("POST", ["pause"]) => extra::pause(d, c, true),
        ("POST", ["unpause"]) => extra::pause(d, c, false),
        ("POST", ["rename"]) => extra::rename(d, c, req),
        ("POST", ["update"]) => extra::update(c, req),
        ("GET", ["top"]) => extra::top(c),
        ("GET", ["changes"]) => {
            let Some(img) = find_image(d, &c.image_id) else {
                return err(404, format!("No such image: {}", c.image_id));
            };
            let l = engine_vfs::pack::changes(&d.store, &strs(&img["layers"]), c.cid())?;
            let l = l.iter().map(|(p, k)| json!({"Path": p, "Kind": k}));
            Ok(Json(200, l.collect()))
        }
        ("GET", ["export"]) => {
            let Some(img) = find_image(d, &c.image_id) else {
                return err(404, format!("No such image: {}", c.image_id));
            };
            stream_head(conn.as_mut(), 200, "application/x-tar")?;
            let w = io::BufWriter::with_capacity(1 << 18, conn);
            engine_vfs::pack::export_container(&d.store, &strs(&img["layers"]), c.cid(), w)?;
            Ok(Done)
        }
        ("GET", ["stats"]) => extra::stats(c, req, conn),
        ("GET" | "PUT" | "HEAD", ["archive"]) => extra::archive(d, c, req, conn),
        ("DELETE", []) => {
            if lock(&c.st).status == "running" {
                if !req.flag("force") {
                    if lock(&c.st).paused {
                        return err(
                            409,
                            format!(
                                "cannot remove container \"/{}\": container is paused and must be unpaused first",
                                c.name()
                            ),
                        );
                    }
                    return err(
                        409,
                        format!(
                            "You cannot remove a running container {}. Stop the container before attempting removal or force remove",
                            c.id
                        ),
                    );
                }
                lock(&c.st).manual_stop = true;
                let _ = c.signal(9);
                c.wait_stopped(Duration::from_secs(30));
            }
            d.remove(c);
            if req.flag("v") {
                d.remove_anonymous(c);
            }
            Ok(Empty(204))
        }
        ("GET", ["logs"]) => logs(c, req, conn),
        ("POST", ["attach"]) => attach(c, req, conn),
        _ => err(404, "page not found"),
    }
}

fn stop(d: &Daemon, c: &Container, req: &Req) -> Resp {
    if lock(&c.st).status != "running" {
        return Empty(304);
    }
    let t = req
        .query
        .get("t")
        .and_then(|t| t.parse::<u64>().ok())
        .or_else(|| c.cfg["StopTimeout"].as_u64())
        .unwrap_or(10);
    let sig = req
        .query
        .get("signal")
        .and_then(|s| parse_signal(s))
        .or_else(|| c.cfg["StopSignal"].as_str().and_then(parse_signal))
        .unwrap_or(15);
    lock(&c.st).manual_stop = true;
    if c.signal(sig).is_ok() {
        extra::thaw_for(d, c, sig);
        d.cevent(c, "kill", json!({"signal": sig.to_string()}));
    }
    if !c.wait_stopped(Duration::from_secs(t)) {
        let _ = c.signal(9);
        c.wait_stopped(Duration::from_secs(30));
    }
    d.cevent(c, "stop", json!({}));
    Empty(204)
}

/// Docker's multiplexed stream frame (raw bytes for a tty).
pub fn frame(tty: bool, stream: u8, data: &[u8]) -> Vec<u8> {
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

/// The past output of the wanted streams in `when`, without its first `skip` lines, in pieces.
fn replay(
    past: &Past,
    want: impl Fn(u8) -> bool,
    mut skip: usize,
    when: &Window,
    (tty, ts): (bool, bool),
    conn: &mut Conn,
) -> io::Result<()> {
    let mut buf = Vec::new();
    for mut ch in past.chunks().filter(|c| want(c.0)) {
        while skip > 0 && !ch.1.is_empty() {
            let end = ch.1.iter().position(|b| *b == b'\n');
            ch.1.drain(..end.map_or(ch.1.len(), |at| at + 1));
            skip -= 1;
        }
        if !ch.1.is_empty() && when.has(&ch) {
            pieces(tty, &ch, ts, &mut buf);
        }
        if buf.len() >= 1 << 16 {
            conn.write_all(&buf)?;
            buf.clear();
        }
    }
    conn.write_all(&buf)
}

fn logs(c: &Container, req: &Req, conn: &mut Conn) -> io::Result<Resp> {
    let (so, se) = (req.flag("stdout"), req.flag("stderr"));
    if !so && !se {
        return err(400, "you must choose at least one stream");
    }
    let (ts, tty) = (req.flag("timestamps"), c.tty());
    let follow = req.flag("follow");
    let time = |k| req.query.get(k).map(String::as_str);
    let when = match Window::parse(time("since"), time("until")) {
        Ok(w) => w,
        Err(e) => return err(400, e),
    };
    let (old, rx) = c.subscribe(true, follow);
    let want = |s| if s == 1 { so } else { se };
    let mut skip = 0;
    if let Some(n) = req.query.get("tail").and_then(|t| t.parse::<usize>().ok()) {
        // Of all lines, also of those that `when` leaves out.
        // shortcut: a line that arrived in two pieces counts as two.
        let lines: usize = (old.chunks().filter(|c| want(c.0)))
            .map(|c| c.1.split_inclusive(|b| *b == b'\n').count())
            .sum();
        skip = lines.saturating_sub(n);
    }
    stream_head(conn.as_mut(), 200, "application/vnd.docker.raw-stream")?;
    replay(&old, want, skip, &when, (tty, ts), conn)?;
    if let Some(rx) = rx
        && !old.chunks().any(|c| when.ends_before(&c))
    {
        let mut buf = Vec::new();
        for ch in rx {
            if when.ends_before(&ch) {
                break;
            }
            if !want(ch.0) || !when.has(&ch) {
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
    if lock(&c.st).paused {
        return err(
            409,
            format!(
                "container {} is paused, unpause the container before attach",
                c.id
            ),
        );
    }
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
    replay(
        &old,
        |s| if s == 1 { so } else { se },
        0,
        &Window::default(),
        (tty, false),
        conn,
    )?;
    if let Some(rx) = rx {
        let mut buf = Vec::new();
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
